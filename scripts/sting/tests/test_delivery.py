import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ai_adapter
import debug
import regression


class DeliveryTests(unittest.TestCase):
    def test_interrupted_publication_keeps_completed_case_and_stable_duplicate_name(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            worker = root / '.sting/worker'
            worker.mkdir(parents=True)
            records = [dict(id=k, path=k + '/same.elf', status='failed', evidence=k) for k in ('a', 'b')]
            (worker / 'records.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in records))
            groups = [dict(fingerprint=k, members=[k]) for k in ('a', 'b')]
            config = dict(dut={}, ai={}, paths=dict(scratch=str(root / 'scratch')))

            def interrupt(on_result):
                on_result(dict(groups[1], scope='case', error='unavailable'))
                raise KeyboardInterrupt()

            with self.assertRaises(KeyboardInterrupt):
                debug.export(root, groups, [], config, regression.diagnosis_context, analyze=interrupt)
            case, = (root / 'failures').iterdir()
            self.assertTrue(case.name.startswith('same-'))
            self.assertIn('b/same.elf', (case / 'analysis.md').read_text())
            index = (root / 'README.md').read_text()
            self.assertIn('已发布 1/2', index)
            self.assertIn('分析失败', index)
            self.assertIn(f'failures/{case.name}/analysis.md', index)
            self.assertNotIn('a/same.elf', index)
            self.assertFalse(list(root.glob('.failures-*')))

    def test_failed_case_replacement_retains_earlier_wave_and_report(self):
        with tempfile.TemporaryDirectory() as temporary:
            public, local, entry = self.publish_fixture(Path(temporary))
            debug.publish_case(public, entry, {}, 0)
            (local / 'waveform.fst').write_bytes(b'corrupt')
            with self.assertRaisesRegex(RuntimeError, 'identity changed'):
                debug.publish_case(public, entry, {}, 0)
            self.assertEqual((public / 'failures/case/waveform.fst').read_bytes(), b'real waveform fixture')
            self.assertEqual((public / 'failures/case/analysis.md').read_text(), 'case report')
            self.assertFalse(list(public.glob('.failures-*')))

    def test_replay_links_do_not_imply_original_dynamic_identity(self):
        from test_ai_adapter import DIAGNOSIS
        replay = dict(waveform=dict(format='fst'), failure_signature_check=dict(matched=True),
                      baseline_check=dict(verified=False, identical=False))
        facts = dict(analysis_scope='case', replay=replay)
        for key in ['investigation', 'adapter_investigation']:
            assessment = {key: dict(stop_reason='replay_linked_original_unverified')}
            report = debug.render_report(DIAGNOSIS, dict(path='case.elf', status='failed'), facts, assessment,
                                            True, False, True, False, None)
            self.assertIn('重放中的流水关联引用已通过检查', report)
            self.assertIn('运行基线未核实一致', report)
            self.assertIn('不能证明是同一次动态执行', report)

    def publish_fixture(self, directory):
        public = directory / 'result20261211-123456-test'
        public.mkdir()
        local = directory / 'local/failures/case'
        local.mkdir(parents=True)
        wave = local / 'waveform.fst'
        wave.write_bytes(b'real waveform fixture')
        (local / 'analysis.md').write_text('case report')
        entry = dict(directory=str(local), path='case.elf', status='failed', waveform_status='captured',
            diagnosis_generated=True, complete=False, evidence_inspected=True,
            facts=dict(replay=dict(capture_mode='lightsss', waveform=dict(sha256=ai_adapter.digest(wave)))))
        return public, local, entry

    def test_shared_wave_is_a_real_copy_and_survives_local_cleanup(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            public, local, entry = self.publish_fixture(directory)
            debug.publish(public, local.parent.parent, [entry], False, {}, '', minimum_free_gib=0)
            copied = public / 'failures/case/waveform.fst'
            self.assertTrue(copied.is_file())
            self.assertFalse(copied.is_symlink())
            shutil.rmtree(local.parent.parent)
            self.assertEqual(copied.read_bytes(), b'real waveform fixture')
            self.assertTrue(copied.with_name('analysis.md').is_file())
            self.assertNotIn('需在上述服务器', (public / 'README.md').read_text())

    def test_shared_disk_failure_preserves_previous_delivery(self):
        with tempfile.TemporaryDirectory() as temporary:
            public, local, entry = self.publish_fixture(Path(temporary))
            previous = public / 'failures/old'
            previous.mkdir(parents=True)
            (previous / 'analysis.md').write_text('previous report')
            with patch.object(debug.shutil, 'disk_usage') as usage:
                usage.return_value.free = 0
                with self.assertRaisesRegex(RuntimeError, 'insufficient shared disk space'):
                    debug.publish(public, local, [entry], False, {}, '', minimum_free_gib=0)
            self.assertEqual((previous / 'analysis.md').read_text(), 'previous report')
            self.assertFalse(list(public.glob('.failures-*')))

    def test_shared_copy_hash_mismatch_is_not_published(self):
        with tempfile.TemporaryDirectory() as temporary:
            public, local, entry = self.publish_fixture(Path(temporary))
            entry['facts']['replay']['waveform']['sha256'] = 'changed'
            with self.assertRaisesRegex(RuntimeError, 'identity changed'):
                debug.publish(public, local, [entry], False, {}, '', minimum_free_gib=0)
            self.assertFalse((public / 'failures').exists())
            self.assertFalse(list(public.glob('.failures-*')))

    def test_ai_failure_keeps_all_original_differences_and_raw_error_out_of_body(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            record = dict(id='case', path='case.elf', status='failed', seed=1, evidence=
                's1 different at pc = 0x8000, right = 0xffffffffcbc608e9, wrong = 0x00000000cbc608e9\n'
                's5 different at pc = 0x8000, right = 0x29, wrong = 0x09')
            (directory / 'worker').mkdir()
            (directory / 'worker/records.jsonl').write_text(json.dumps(record) + '\n')
            groups = [dict(fingerprint='case', members=['case'])]
            diagnoses = [dict(fingerprint='case', scope='case', error='upstream failed with internal stack')]
            exported = debug.export(directory, groups, diagnoses, dict(dut={}, ai={}), regression.diagnosis_context)
            self.addCleanup(shutil.rmtree, exported['root'])
            target = directory / 'failures/case'
            text = (target / 'analysis.md').read_text()
            self.assertIn('s1', text.split('# AI初步推理')[0])
            self.assertIn('s5', text.split('# AI初步推理')[0])
            self.assertIn('0xffffffffcbc608e9', text)
            self.assertNotIn('internal stack', text)
            self.assertEqual(text.count('## 本例信息'), 1)
            facts = json.loads((target / 'evidence.json').read_text())['case_facts']
            self.assertEqual(len(facts['differences']), 2)
            self.assertIn('internal stack', facts['adapter_error'])

    def test_only_terminal_response_failures_are_reported(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            (directory / 'worker').mkdir()
            (directory / 'worker/records.jsonl').write_text(json.dumps(
                dict(id='case', path='case.elf', status='failed', evidence='')))
            trace = [dict(outcome='failed', kind='response_too_large')]
            diagnoses = [dict(fingerprint='case', scope='case', error='failed',
                              evidence_bundle=dict(status='request_failed', request_trace=trace))]
            for recovered in (False, True):
                if recovered:
                    trace.append(dict(outcome='received'))
                    diagnoses[0]['evidence_bundle']['status'] = 'invalid_ai_output'
                result = debug.export(directory, [dict(fingerprint='case', members=['case'])], diagnoses,
                                      dict(dut={}, ai={}), regression.diagnosis_context)
                self.addCleanup(shutil.rmtree, result['root'])
                report = (directory / 'failures/case/analysis.md').read_text()
                self.assertEqual('接口响应超过 4 MiB 上限' in report, not recovered)

    def test_diagnostic_attachment_does_not_replace_original_result_path(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            records = directory / 'worker/records.jsonl'
            records.parent.mkdir()
            records.write_text(json.dumps(dict(id='case', path='case.elf', status='failed', evidence='')))
            progress = directory / 'replay-progress.jsonl'
            progress.write_text('{}\n')
            artifact = dict(path=str(progress), bytes=progress.stat().st_size, sha256=ai_adapter.digest(progress))
            replay = dict(case=dict(attempts=[dict(diagnostic_files=[artifact])]))
            diagnoses = [dict(fingerprint='case', scope='case', error='failed', evidence_bundle=dict(
                status='request_failed', request_trace=[dict(outcome='failed', kind='model_not_found', http_status=404)]))]
            exported = debug.export(directory, [dict(fingerprint='case', members=['case'])], diagnoses,
                dict(dut={}, ai={}), regression.diagnosis_context, replay_evidence=replay)
            self.addCleanup(shutil.rmtree, exported['root'])
            target = directory / 'failures/case'
            facts = json.loads((target / 'evidence.json').read_text())['case_facts']
            self.assertEqual(facts['record_path'], str(records))
            self.assertEqual(facts['replay_diagnostic_files'], ['attempt-0-replay-progress.jsonl'])
            report = (target / 'analysis.md').read_text()
            self.assertIn('模型名及访问权限', report)
            self.assertNotIn('证据不足', report)
            self.assertNotIn('AI 补充说明', report)

    def test_prefetched_candidates_are_not_presented_as_ai_conclusions(self):
        bundle = dict(candidate_transactions=[
            dict(stage='commit', tick=14, physical=54, same_physical_as_producer=False, evidence_id='E4'),
            dict(stage='execution_in', tick=10, physical=55, src0=4096, src1=0, evidence_id='E2'),
            dict(stage='writeback', tick=12, physical=55, data=123, evidence_id='E3')])
        text = debug.candidate_observations(bundle)
        self.assertIn('非 AI 结论', text)
        self.assertIn('src0=0x1000，src1=0x0', text)
        self.assertIn('需核对退休映射', text)
        self.assertLess(text.index('E2'), text.index('E3'))
        self.assertLess(text.index('E3'), text.index('E4'))

    def test_nonpass_reconciliation_unique_paths_and_explicit_missing_waveform(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            server = directory / 'server'
            server.mkdir()
            records = [dict(id=str(index), path=path, status=status, evidence='')
                       for index, (path, status) in enumerate([
                           ('a/same.elf.zst', 'failed'), ('b/same.elf.zst', 'timeout'),
                           ('../../escape.elf', 'interrupted'), ('pass.elf', 'pass')])]
            (server / 'records.jsonl').write_text('\n'.join(json.dumps(record) for record in records))
            config = dict(dut={}, ai={})
            exported = debug.export(directory, [], [], config, regression.diagnosis_context)
            root = Path(exported['root'])
            self.addCleanup(shutil.rmtree, root)
            index = json.loads(Path(exported['index']).read_text())
            self.assertEqual(index['nonpass_count'], 3)
            self.assertFalse(index['complete'])
            self.assertFalse(exported['execution_complete'])
            targets = [Path(entry['directory']) for entry in index['entries']]
            self.assertEqual(len(set(targets)), 3)
            for target in targets:
                self.assertTrue(target.is_relative_to(root / 'failures'))
                self.assertEqual({path.name for path in target.iterdir()},
                                 {'analysis.md', 'evidence.json', 'waveform-unavailable.md'})
                text = ai_adapter.validate_text((target / 'analysis.md').read_text())
                self.assertGreater(text.index('## 本例信息'), text.index('# 其它信息'))
                self.assertIn('incomplete', text)
                self.assertIn('证据不足', text)
            self.assertTrue((directory / 'README.md').is_file())
            self.assertEqual(len(list((directory / 'failures').iterdir())), 3)
            self.assertEqual(sum(path.name.startswith('same') for path in (directory / 'failures').iterdir()), 2)
            self.assertNotIn('本例事实（未知字段未提供）', text)

    def test_logs_only_delivery_does_not_require_waveform(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            server = directory / 'server'
            server.mkdir()
            record = dict(id='case', path='case.elf', status='failed', evidence='difference')
            (server / 'records.jsonl').write_text(json.dumps(record) + '\n')
            config = dict(dut={}, ai=dict(enabled=True), replay=dict(enabled=False),
                          simulation=dict(build_profile='sealed-profile.json'))
            groups = [dict(fingerprint='case', members=['case'])]
            diagnoses = [dict(fingerprint='case', scope='case', diagnosis=
                '# Bug 原因（波形和代码证据）\nsting-debug-v1 pending_human_review，日志分析，因果待确认。\n'
                '# 如何修改\n人工确认后验证，未修改。',
                evidence_assessment=dict(matched_source_inspected=True, waveform_inspected=False))]
            for inspected in [True, False]:
                diagnoses[0]['evidence_assessment']['matched_source_inspected'] = inspected
                exported = debug.export(directory, groups, diagnoses, config, regression.diagnosis_context)
                self.addCleanup(shutil.rmtree, exported['root'])
                index = json.loads(Path(exported['index']).read_text())
                self.assertEqual(index['complete'], inspected)
                entry = index['entries'][0]
                self.assertEqual(entry['waveform_status'], 'not_requested')
                target = Path(entry['directory'])
                self.assertEqual({path.name for path in target.iterdir()}, {'analysis.md', 'evidence.json'})
                text = (target / 'analysis.md').read_text()
                self.assertIn('不要求波形证据', text)
                self.assertNotIn('waveform-unavailable', text)
                snapshot = dict(not_finished=100, stop_reason='failure_limit', unfinished=0)
                exported = debug.export(directory, groups, diagnoses, config, regression.diagnosis_context,
                                           snapshot=snapshot)
                self.addCleanup(shutil.rmtree, exported['root'])
                self.assertEqual(exported['complete'], inspected)
                snapshot['unfinished'] = 1
                exported = debug.export(directory, groups, diagnoses, config, regression.diagnosis_context,
                                           snapshot=snapshot)
                self.addCleanup(shutil.rmtree, exported['root'])
                self.assertFalse(exported['complete'])

    def test_group_analysis_is_not_presented_as_case_causality(self):
        text = ai_adapter.delivery_text('# Bug 原因（波形和代码证据）\n分组建议。\n# 如何修改\n待核验。')
        result = debug.render_report(text, dict(path='case.elf', status='failed'),
                                        dict(analysis_scope='group'), {}, False, True, True, True, None)
        self.assertIn('仅有分组建议', result)
        self.assertNotIn('已通过所要求的工具关联检查', result)

    def test_source_checked_case_keeps_initial_conclusion_separate_from_waveform_chain(self):
        text = ai_adapter.delivery_text('# Bug 原因（波形和代码证据）\n源码局部错误已论证。\n# 如何修改\n待人工核验。')
        result = debug.render_report(text, dict(path='case.elf', status='failed'),
                                        dict(analysis_scope='case'), {}, False, True, True, False, None)
        self.assertIn('初轮结论见正文', result)
        self.assertIn('联合核对日志、匹配源码与可用波形', result)
        self.assertNotIn('尚未完成必要的源码/数值检查', result)

    def test_request_failure_is_visible_without_claiming_source_permission_failure(self):
        text = ai_adapter.unavailable_report('仿真失败。', '恢复接口后继续分析。')
        result = debug.render_report(text, dict(path='case.elf', status='failed'),
            dict(analysis_scope='case', adapter_status='request_failed',
                 request_failure=dict(kind='http_error', http_status=429)),
            dict(mandatory_reads=dict(complete=False, missing=['源码未读取'])),
            False, True, False, False, 'AI request failed: http_error HTTP 429')
        self.assertIn('AI 接口请求失败', result)
        self.assertIn('HTTP 429', result)
        self.assertIn('不能视为权限未开放', result)

    def test_actual_register_difference_is_unconfirmed_not_environment(self):
        evidence = ('s6 different at pc = 0x008001093c, right = 0x0000000000000040, '
                    'wrong = 0x0000000000000020\nABORT at pc = 0x8001093c')
        self.assertEqual(regression.classify('failed', evidence), '待确认（Difftest 差异）')
        context = regression.diagnosis_context(dict(evidence=evidence))
        self.assertEqual(context['first_observed_difference']['register'], 's6')
        self.assertEqual(context['first_observed_difference']['reference'], '0x0000000000000040')
        difference = regression.diagnosis_context(dict(evidence='s6 different at pc = 0x0080023448, '
            'right = 0xfffffffff8993425, wrong = 0x0000000008993425'))['first_observed_difference']
        self.assertEqual(difference['reference_low32'], '0xf8993425')
        self.assertEqual(difference['dut_low32'], '0x08993425')
        self.assertEqual(difference['xor64'], '0xfffffffff0000000')
        self.assertIsNone(regression.diagnosis_context({})['first_observed_difference'])

    def test_read_evidence_does_not_hide_unclosed_causal_links(self):
        from test_ai_adapter import DIAGNOSIS
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            server = directory / 'server'
            server.mkdir()
            (server / 'records.jsonl').write_text(json.dumps(dict(id='case', path='case.elf', status='failed')))
            config = dict(dut={}, ai=dict(enabled=True), replay=dict(enabled=False),
                          simulation=dict(build_profile='sealed-profile.json'))
            assessment = dict(matched_source_inspected=True, waveform_inspected=True,
                              causal_review_required=True, causal_chain_complete=False,
                              missing_evidence=['commit: missing supported causal link'])
            bundle = dict(tool_evidence=[dict(id='E1', result=dict(events=[]))], evidence_assessment=assessment)
            diagnoses = [dict(fingerprint='case', scope='case', diagnosis=DIAGNOSIS,
                              evidence_assessment=assessment, evidence_bundle=bundle)]
            exported = debug.export(directory, [dict(fingerprint='case', members=['case'])],
                                       diagnoses, config, regression.diagnosis_context)
            self.addCleanup(shutil.rmtree, exported['root'])
            self.assertFalse(exported['complete'])
            self.assertTrue(exported['execution_complete'])
            target = directory / 'failures/case'
            self.assertTrue((target / 'evidence.json').is_file())
            text = (target / 'analysis.md').read_text()
            self.assertIn('初轮结论见正文', text)
            self.assertIn('本用例的完整因果关联尚未闭合', text)
            self.assertNotIn('尚未均被实际检查', text)
            self.assertNotIn('commit: missing', text)
            saved = json.loads((target / 'evidence.json').read_text())
            self.assertIn('commit: missing', json.dumps(saved))

    def test_duplicate_records_rejected(self):
        record = dict(id='a', path='case.elf', status='failed')
        with tempfile.TemporaryDirectory() as temporary, patch.object(debug, 'failure_records',
                return_value=[(record, Path('record')), (record, Path('record'))]), \
                patch.object(debug.tempfile, 'mkdtemp', return_value=str(Path(temporary) / 'out')):
            (Path(temporary) / 'out').mkdir()
            with self.assertRaisesRegex(ValueError, 'duplicate'):
                debug.export(Path(temporary), [], [], dict(dut={}, ai={}), regression.diagnosis_context)
