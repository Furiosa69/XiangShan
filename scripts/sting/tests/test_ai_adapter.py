import copy
from decimal import Decimal
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ai_adapter
import regression


DIAGNOSIS = ('# 错误现象\n日志中的回归失败。\n# AI初步推理\n未知，现有证据不足。\n'
             '# 结合波形的深度分析\n未提供波形，不能验证因果。\n'
             '# 修改建议\n先增加进度观测，不直接修改RTL。\n'
             '# 其它信息\n契约：sting-debug-v1；状态：pending_human_review。')


class AdapterTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sting-ai-test-')
        self.root = Path(self.temporary.name)
        self.settings = regression.load_config(ROOT / 'config.json')['ai']
        self.settings.update(limit_enforcement=True, source_rounds=3, waveform_rounds=2,
                             evidence_rounds=0, max_completion_tokens=4096, daily_stop_usd=150)
        self.payload = dict(dut=dict(commit='a' * 40, config='DefaultConfig'),
                            group=dict(fingerprint='timeout-group', category='环境问题', evidence='T: 0'))
        self.response = dict(model='gpt-6.1-sol', choices=[dict(message=dict(content=DIAGNOSIS))],
                             usage=dict(prompt_tokens=100, completion_tokens=50, total_tokens=150))
        self.skill_path = self.root / 'SKILL.md'
        self.skill_path.write_text('诊断规则 sting-debug-v1：只能依据证据，缺少波形明确说明。')
        self.environment = patch.dict(os.environ, SUB2API_API_KEY='unit-test-secret',
                                      STING_DEBUG_SKILL=str(self.skill_path))
        self.environment.start()
        self.original_request_completion = ai_adapter.request_completion
        self.requests = patch.object(ai_adapter, 'request_completion', return_value=self.response)
        self.request = self.requests.start()
        self.sleep = patch.object(ai_adapter.time, 'sleep')
        self.sleep.start()

    def tearDown(self):
        self.sleep.stop()
        self.requests.stop()
        self.environment.stop()
        self.temporary.cleanup()

    def test_default_unlimited_ignores_legacy_caps_and_allows_many_source_queries(self):
        self.settings.pop('limit_enforcement')
        self.settings.update(max_completion_tokens=1, source_rounds=0, evidence_rounds=0,
                             daily_stop_usd=0.00000001)
        source = copy.deepcopy(self.response)
        source['choices'][0]['message']['content'] = json.dumps(dict(action='read', path='src/Alu.scala',
            line=108, reason='持续读取相关实现，不受旧轮次限制'))
        self.payload['replay'] = dict(status='logs_only')
        self.request.side_effect = [source] * 25 + [self.response]
        with patch.object(ai_adapter, 'tool_action', return_value=dict(source_identity=ai_adapter.MATCHED,
                sources=[dict(path='src/Alu.scala', first_line=108, text='108: result := input')])) as tool:
            result = self.diagnose()
        self.assertEqual(tool.call_count, 25)
        self.assertEqual(self.request.call_count, 26)
        for call in self.request.call_args_list:
            body = json.loads(call.args[1])
            self.assertNotIn('max_completion_tokens', body)
            self.assertNotIn('max_tokens', body)
        self.assertFalse(result['evidence_assessment']['investigation']['limit_enforcement'])
        self.assertTrue(result['accounting']['usage_known'])

    def test_unlimited_accounting_never_refuses_large_usage(self):
        self.settings.update(limit_enforcement=False, daily_stop_usd=0, usd_per_million_tokens=1000000)
        budget = ai_adapter.Budget(self.root / 'state', self.settings)
        request_id = budget.reserve(10 ** 12)
        result = budget.settle(request_id, dict(total_tokens=10 ** 12))
        self.assertEqual(result['charged_tokens'], 10 ** 12)
        self.assertIsNone(budget.limit)

    def test_unlimited_reviews_continue_until_real_tool_limitation_is_recorded(self):
        self.settings.update(limit_enforcement=False, source_rounds=0, waveform_rounds=0, evidence_rounds=0)
        self.payload['replay'] = dict(status='captured')
        actions = [dict(action='read', path='src/Alu.scala', line=108, reason='核对源码正文'),
                   dict(action='waveform', signals=['TOP.data'], reason='读取实际数据')]
        actions += [dict(action='assess', links=[], unresolved=['还缺生产者身份'])] * 4
        actions += [dict(action='waveform', signals=['TOP.producer'], reason='查找缺少的动态生产者'),
                    dict(action='conclude', reason='查询返回目标内部信号未被采集，需扩采后继续',
                         evidence_ids=['E3'], unresolved=['缺生产者身份，下一步采集内部ROB信号'])]
        responses = []
        for action in actions:
            response = copy.deepcopy(self.response)
            response['choices'][0]['message']['content'] = json.dumps(action)
            responses.append(response)
        self.request.side_effect = responses + [self.response]
        with patch.object(ai_adapter, 'tool_action', side_effect=[dict(source_identity=ai_adapter.MATCHED,
                sources=[dict(path='src/Alu.scala', first_line=108, text='108: result := input')]),
                dict(events=[dict(signal='TOP.data', tick=5, value='1')]),
                dict(error='producer signal not captured')]):
            result = self.diagnose()
        self.assertEqual(self.request.call_count, 9)
        self.assertFalse(result['evidence_assessment']['causal_chain_complete'])
        self.assertEqual(result['evidence_assessment']['investigation']['stop_reason'],
                         'model_reported_evidence_limitation')
        self.assertEqual(result['evidence_assessment']['investigation']['blocker']['evidence_ids'], ['E3'])
        self.assertFalse(result['protocol_repairs'])

    def test_competing_hypotheses_need_distinct_probes_and_matched_source(self):
        records = [dict(id='E1', action=dict(action='read'), result=dict(source_identity=ai_adapter.MATCHED,
                       sources=[dict(path='Unit.scala', text='1: val out = in')]))]
        for index, signal in enumerate(['TOP.input', 'TOP.select'], 2):
            records.append(dict(id=f'E{index}', action=dict(action='waveform'),
                                result=dict(events=[dict(signal=signal, tick=10, value='1')])))
        first = dict(cause='输入错误', prediction='输入位为0', finding='输入为1', evidence_ids=['E1', 'E2'])
        second = dict(cause='选择错误', prediction='选择位为1', finding='选择位为1', evidence_ids=['E2'])
        action = dict(action='compare', hypotheses=[first, second])
        self.assertFalse(ai_adapter.compare_hypotheses(action, records)['complete'])
        second['evidence_ids'] = ['E99']
        self.assertFalse(ai_adapter.compare_hypotheses(action, records)['complete'])
        second['evidence_ids'] = ['E3']
        self.assertTrue(ai_adapter.compare_hypotheses(action, records)['complete'])
        records[0]['result']['source_identity'] = 'unverified'
        self.assertFalse(ai_adapter.compare_hypotheses(action, records)['complete'])

    def test_early_conclude_cannot_skip_competing_wave_checks(self):
        self.settings.update(limit_enforcement=False)
        self.payload['replay'] = dict(status='captured', waveform=dict(path='test.fst'))
        blocked = dict(action='conclude', reason='缺少握手', evidence_ids=['E3'], unresolved=['核实握手'])
        actions = [dict(action='read', path='Unit.scala', reason='源码'),
                   dict(action='waveform', signals=['TOP.ready'], reason='核查输入'),
                   dict(action='waveform', signals=['TOP.fire'], reason='查握手'), blocked,
                   dict(action='waveform', signals=['TOP.flush'], reason='核查冲刷'),
                   dict(action='compare', hypotheses=[
                       dict(cause='输入未就绪', prediction='ready=0', finding='ready=1', evidence_ids=['E1', 'E2']),
                       dict(cause='冲刷', prediction='flush=1', finding='flush=1', evidence_ids=['E4'])]), blocked]
        self.request.side_effect = [dict(self.response, choices=[dict(message=dict(content=json.dumps(action)))])
                                    for action in actions] + [self.response]
        with patch.object(ai_adapter, 'prefetch_wave', return_value=[]), \
                patch.object(ai_adapter, 'tool_action', side_effect=[
                    dict(source_identity=ai_adapter.MATCHED, sources=[dict(path='Unit.scala', first_line=1,
                                                                         text='1: valid := ready')]),
                    dict(events=[dict(signal='TOP.ready', tick=5, value='1')]),
                    dict(error='not captured'), dict(events=[dict(signal='TOP.flush', tick=5, value='1')])]):
            result = self.diagnose()
        investigation = result['evidence_assessment']['investigation']
        self.assertTrue(investigation['competing_hypotheses']['complete'])
        self.assertEqual(investigation['followup_count'], 1)
        self.assertFalse(result['evidence_assessment']['causal_chain_complete'])

    def test_investigation_cannot_conclude_using_fabricated_or_unrelated_evidence(self):
        action = dict(reason='无法继续', evidence_ids=['E1'], unresolved=['缺少生产者'])
        with self.assertRaisesRegex(ValueError, 'unknown evidence'):
            ai_adapter.investigation_blocker(action, [])
        with self.assertRaisesRegex(ValueError, 'observed tool or capture limitation'):
            ai_adapter.investigation_blocker(action, [dict(id='E1', result=dict(events=[dict(value='1')]))])

    def diagnose(self):
        return ai_adapter.diagnose(self.payload, self.settings, self.root / 'state')

    def ledger(self):
        return json.loads((self.root / 'state' / 'budget.json').read_text())

    def test_request_model_mapping_usage_and_dedup(self):
        self.settings['model'] = 'gpt-5.5'
        result = self.diagnose()
        self.assertEqual(self.settings['model'], 'gpt-5.5')
        self.assertEqual(result['model'], 'gpt-6.3-astra')
        self.assertEqual(result['returned_model'], 'gpt-6.1-sol')
        self.assertEqual(result['accounting']['estimated_usd'], str(Decimal(150) * Decimal('0.25264') / 1000000))
        self.assertFalse(result['cached'])
        self.assertTrue(self.diagnose()['cached'])
        self.request.assert_called_once()
        self.assertEqual(json.loads(self.request.call_args.args[1])['model'], 'gpt-6.3-astra')
        day = next(iter(self.ledger()['days'].values()))
        self.assertEqual(day['estimated_tokens'], 150)
        self.assertEqual(day['requests'], 1)
        self.assertEqual(day['usage_missing_requests'], 0)

    def test_replay_reuse_marker_does_not_invalidate_same_evidence_cache(self):
        self.payload['group']['replay'] = dict(status='captured', waveform=dict(sha256='a' * 64))
        self.diagnose()
        self.payload['group']['replay']['reused_from'] = '/saved/diagnosis.json'
        self.assertTrue(self.diagnose()['cached'])
        self.request.assert_called_once()
        self.payload['group']['replay']['waveform']['sha256'] = 'b' * 64
        self.assertFalse(self.diagnose()['cached'])
        self.assertEqual(self.request.call_count, 2)

    def test_invisible_response_boundary_does_not_disable_source_tool(self):
        action = copy.deepcopy(self.response)
        action['choices'][0]['message']['content'] = '\u200b\ufeff' + json.dumps(dict(
            action='read', path='src/Alu.scala', line=1, reason='读取相关源码正文')) + '\u2060'
        self.request.side_effect = [action, self.response]
        with patch.object(ai_adapter, 'tool_action', return_value=dict(
                sources=[dict(path='src/Alu.scala', first_line=1, text='1: value')])):
            result = self.diagnose()
        self.assertEqual(result['tool_evidence'][0]['action']['action'], 'read')
        self.assertEqual(result['protocol_repairs'], [])
        self.assertEqual(self.request.call_count, 2)
        self.assertEqual(ai_adapter.validate_text('\ufeff' + DIAGNOSIS + '\u200b'), DIAGNOSIS)

    def test_invisible_character_inside_json_is_not_silently_rewritten(self):
        original = '\u200b{"reason":"保留\u200b正文"}\ufeff'
        self.assertEqual(json.loads(ai_adapter.response_text(original))['reason'], '保留\u200b正文')

    def test_debug_ai_uses_identical_messages_and_independent_caches(self):
        reference = None
        for model in regression.DEBUG_AI_MODELS:
            with self.subTest(model=model):
                self.settings['model'] = model
                self.assertFalse(self.diagnose()['cached'])
                _, payload, secret = self.request.call_args.args
                self.assertEqual(secret, 'unit-test-secret')
                body = json.loads(payload)
                self.assertEqual(body.pop('model'), model)
                if reference is None:
                    reference = body
                self.assertEqual(body, reference)
        for model in regression.DEBUG_AI_MODELS:
            self.settings['model'] = model
            self.assertTrue(self.diagnose()['cached'])
        self.assertEqual(self.request.call_count, len(regression.DEBUG_AI_MODELS))

    def test_changed_evidence_execution_or_artifact_invalidates_cache(self):
        self.diagnose()
        self.payload['group']['evidence'] = 'different failure'
        self.assertFalse(self.diagnose()['cached'])
        self.payload['group']['execution'] = dict(seed=7)
        self.assertFalse(self.diagnose()['cached'])
        self.payload['artifacts'] = dict(emu=dict(sha256='different-build'))
        self.assertFalse(self.diagnose()['cached'])
        self.assertTrue(self.diagnose()['cached'])
        self.assertEqual(self.request.call_count, 4)

    def test_separate_cache_directories_share_explicit_budget(self):
        shared = self.root / 'shared-budget'
        self.payload['budget_state_dir'] = str(shared)
        self.diagnose()
        ai_adapter.diagnose(self.payload, self.settings, self.root / 'other-cache')
        ledger = json.loads((shared / 'budget.json').read_text())
        self.assertEqual(sum(day['requests'] for day in ledger['days'].values()), 2)
        self.assertFalse((self.root / 'state' / 'budget.json').exists())

    def test_budget_rejects_changed_day_boundary(self):
        self.settings['budget_timezone'] = 'UTC'
        with self.assertRaisesRegex(ValueError, 'Asia/Shanghai'):
            self.diagnose()
        self.request.assert_not_called()

    def test_missing_key_no_request(self):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, 'missing API key'):
                self.diagnose()
        self.request.assert_not_called()

    def test_skill_is_loaded_into_system_prompt(self):
        result = self.diagnose()
        prompt = json.loads(self.request.call_args.args[1])['messages'][0]['content']
        self.assertIn(self.skill_path.read_text(), prompt)
        self.assertIn('不提供shell、仿真重放或文件写入工具', prompt)
        self.assertEqual(result['report_contract'], 'sting-debug-v1')
        self.assertEqual(len(result['skill_sha256']), 64)
        self.assertIn('签名相同只证明复现同类分歧', prompt)
        self.assertIn('指令数不能换成波形周期', prompt)
        self.assertIn('支持/反驳/缺口', prompt)
        self.assertIn('参考模型结果不是唯一合法行为的证明', prompt)

    def test_default_skill_path_without_environment_override(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(ai_adapter, 'DEBUG_SKILL', self.skill_path):
            self.assertEqual(ai_adapter.load_debug_skill()['text'], self.skill_path.read_text())

    def test_replay_audits_are_forwarded_to_model(self):
        self.payload['replay'] = dict(status='logs_only', failure_signature_check=dict(matched=False),
            baseline_check=dict(verified=False, changed=['emu']),
            temporal_check=dict(cycle_mapping='unknown', target_event_in_window=None),
            original_signature_source='hash-checked original attempt log')
        self.diagnose()
        messages = json.loads(self.request.call_args.args[1])['messages']
        context = json.loads(messages[1]['content'])
        for key in ['failure_signature_check', 'baseline_check', 'temporal_check', 'original_signature_source']:
            self.assertEqual(context['replay'][key], self.payload['replay'][key])

    def test_gsim_prompt_offers_real_commit_view_without_claiming_causality(self):
        self.payload['replay'] = dict(status='captured', debug_simulation=dict(backend='gsim', threads=1))
        self.diagnose()
        prompt = json.loads(self.request.call_args.args[1])['messages'][0]['content']
        self.assertIn('"view":"gsim-commit"', prompt)
        self.assertIn('paired_commit_data', prompt)
        self.assertIn('不要把MMIO opcode', prompt)
        self.assertIn('不能把数值读取完成等同根因已闭合', prompt)

    def test_skill_edits_invalidate_cache(self):
        first = self.diagnose()
        self.skill_path.write_text(self.skill_path.read_text() + '\n新增证据规则。')
        second = self.diagnose()
        self.assertFalse(second['cached'])
        self.assertNotEqual(first['skill_sha256'], second['skill_sha256'])
        self.assertEqual(self.request.call_count, 2)
        self.assertTrue(self.diagnose()['cached'])

    def test_missing_or_invalid_skill_fails_before_request_or_cache_reuse(self):
        self.diagnose()
        self.request.reset_mock()
        for contents in [None, b'', b'no contract', b'\xff', b'x' * 65537]:
            if contents is None:
                self.skill_path.unlink()
            else:
                self.skill_path.write_bytes(contents)
            with self.assertRaisesRegex(RuntimeError, 'cannot load STING debug skill'):
                self.diagnose()
        self.request.assert_not_called()

    def test_execution_context_filters_sensitive_fields(self):
        context = regression.diagnosis_context(dict(path='case.elf.zst', status='timeout', elapsed_seconds=3600,
            environment={'SUB2API_API_KEY': 'unit-test-secret'},
            attempts=[dict(returncode=-9, elapsed_seconds=1800, cpu_percent_mean=99.8,
                           command=['unit-test-secret'])]))
        self.payload['group']['execution'] = context
        self.diagnose()
        prompt = json.loads(self.request.call_args.args[1])['messages'][1]['content']
        self.assertIn('99.8', prompt)
        self.assertIn('3600', prompt)
        self.assertNotIn('environment', prompt)
        self.assertIn('command', prompt)
        self.assertIn('[REDACTED]', prompt)
        self.assertNotIn('unit-test-secret', prompt)

    def test_network_failure_retries_and_unknown_cost(self):
        self.request.side_effect = TimeoutError('unit-test-secret')
        with self.assertRaisesRegex(RuntimeError, 'configured attempts') as failure:
            self.diagnose()
        self.assertNotIn('unit-test-secret', str(failure.exception))
        self.assertEqual(self.request.call_count, 3)

        day = next(iter(self.ledger()['days'].values()))
        self.assertEqual(day['requests'], 3)
        self.assertEqual(day['usage_missing_requests'], 3)
        self.assertGreater(day['estimated_tokens'], 3 * self.settings['max_completion_tokens'])
        self.assertEqual(self.ledger()['reservations'], {})

    def test_two_gateway_errors_leave_both_format_corrections_available(self):
        gateway = ai_adapter.urllib.error.HTTPError('https://example.invalid', 502, 'Bad Gateway', {}, None)
        invalid = dict(choices=[dict(message=dict(content='incomplete report'))])
        self.request.side_effect = [gateway, gateway, invalid, invalid, self.response]
        result = self.diagnose()
        self.assertEqual(result['diagnosis'], DIAGNOSIS)
        self.assertEqual([r['attempt'] for r in result['request_trace']], [1, 2, 3, 4, 5])
        self.assertEqual([r['http_status'] for r in result['request_trace'][:2]], [502, 502])
        self.assertEqual(len(result['protocol_repairs']), 2)
        self.assertEqual([call.args[0] for call in ai_adapter.time.sleep.call_args_list], [5, 10, 1, 2])
        bodies = [call.args[1] for call in self.request.call_args_list]
        self.assertEqual(bodies[:3], [bodies[0]] * 3)
        self.assertIn('未通过格式校验', json.loads(bodies[3])['messages'][-1]['content'])
        self.assertEqual(next(iter(self.ledger()['days'].values()))['requests'], 5)

    def test_format_correction_does_not_consume_or_reset_network_retries(self):
        invalid = dict(choices=[dict(message=dict(content='incomplete report'))])
        self.request.side_effect = [invalid, TimeoutError(), invalid, TimeoutError(), TimeoutError()]
        with self.assertRaises(ai_adapter.EvidenceRequestError) as raised:
            self.diagnose()
        saved = json.loads(Path(raised.exception.metadata['evidence_cache']).read_text())
        self.assertEqual(saved['status'], 'request_failed')
        self.assertEqual(len(saved['protocol_repairs']), 2)
        self.assertEqual([call.args[0] for call in ai_adapter.time.sleep.call_args_list], [1, 5, 2, 10])
        self.assertEqual(self.request.call_count, 5)

    def test_response_limit_accepts_four_mib_and_retries_one_byte_over(self):
        limit = 4 * 1024 ** 2
        raw = json.dumps(self.response).encode().ljust(limit)
        self.request.side_effect = self.original_request_completion
        with patch.object(ai_adapter.urllib.request, 'build_opener') as builder:
            stream = builder.return_value.open.return_value.__enter__.return_value
            stream.read.side_effect = [raw + b' ', raw]
            result = self.diagnose()
        self.assertEqual([call.args for call in stream.read.call_args_list], [(limit + 1,)] * 2)
        failed, received = result['request_trace']
        self.assertEqual(failed['kind'], 'response_too_large')
        self.assertEqual(failed['limit_bytes'], limit)
        self.assertEqual(failed['received_bytes_at_least'], limit + 1)
        self.assertEqual(failed['retry_delay_seconds'], 5)
        self.assertEqual(received['outcome'], 'received')

    def test_response_errors_are_specific_and_bounded(self):
        self.request.side_effect = [
            ai_adapter.http.client.IncompleteRead(b'body', 12),
            UnicodeDecodeError('utf-8', b'\xff', 0, 1, 'bad encoding'), self.response]
        result = self.diagnose()
        failed, encoding, _ = result['request_trace']
        self.assertEqual((failed['kind'], failed['received_bytes']), ('incomplete_response', 4))
        self.assertEqual((encoding['kind'], encoding['byte_offset']), ('invalid_response_encoding', 0))
        self.assertEqual(encoding['retry_delay_seconds'], 10)
        self.assertNotIn('body', str(failed))

    def test_invalid_response_exhaustion_records_redacted_reason_and_retry_count(self):
        self.request.side_effect = ValueError('unexpected framing https://secret-host/?foo=1 Bearer unit-test-secret')
        with self.assertRaisesRegex(ai_adapter.EvidenceRequestError, 'unexpected framing') as raised:
            self.diagnose()
        saved = json.loads(Path(raised.exception.metadata['evidence_cache']).read_text())
        self.assertEqual([r.get('retry_delay_seconds') for r in saved['request_trace']], [5, 10, None])
        self.assertIn('unexpected framing', saved['request_trace'][-1]['reason'])
        self.assertNotIn('unit-test-secret', json.dumps(saved))
        self.assertNotIn('secret-host', json.dumps(saved))
        self.assertEqual(self.ledger()['reservations'], {})

    def tool_reply(self, query):
        content = json.dumps(dict(action='search', query=query, reason='定位源码'))
        return dict(self.response, choices=[dict(message=dict(content=content))])

    def test_resume_after_retry_exhaustion_restores_context_and_accounting(self):
        invalid = dict(choices=[dict(message=dict(content='unit-test-secret invalid'), finish_reason='length')])
        self.request.side_effect = [invalid, self.tool_reply('foo'), self.tool_reply('bar')] + [ValueError(' framing')] * 3
        with patch.object(ai_adapter, 'tool_action', return_value=dict(matches=[])):
            with self.assertRaises(ai_adapter.EvidenceRequestError):
                self.diagnose()
            failed_body = self.request.call_args.args[1]
            saved, = (self.root / 'state').glob('*.turns.json')
            self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
            self.assertNotIn('unit-test-secret', saved.read_text())
            self.assertEqual(len(json.loads(saved.read_text())['turns']), 2)
            self.request.side_effect = [self.response]
            result = self.diagnose()
        self.assertEqual(self.request.call_count, 7)
        self.assertEqual(self.request.call_args.args[1], failed_body)
        self.assertEqual(result['request_trace'][-1]['resumed_turns'], 2)
        self.assertEqual(len(result['request_trace']), 7)
        self.assertEqual(len(result['protocol_repairs']), 1)
        self.assertEqual([e['id'] for e in result['tool_evidence']], ['E1', 'E2'])
        day = next(iter(self.ledger()['days'].values()))
        self.assertEqual(day['requests'], 7)
        self.assertEqual(result['accounting']['charged_tokens'], day['estimated_tokens'])
        self.assertFalse(saved.exists())

    def test_interruption_and_changed_evidence_reuse_only_matching_prefix(self):
        self.request.side_effect = [self.tool_reply('foo'), self.tool_reply('bar'), KeyboardInterrupt()]
        with patch.object(ai_adapter, 'tool_action', return_value=dict(matches=[], version=1)):
            with self.assertRaises(KeyboardInterrupt):
                self.diagnose()
        self.request.side_effect = [self.response]
        with patch.object(ai_adapter, 'tool_action', return_value=dict(matches=[], version=2)):
            result = self.diagnose()
        self.assertEqual(result['request_trace'][-1]['resumed_turns'], 1)
        self.assertEqual(len(result['tool_evidence']), 1)
        self.assertEqual(result['tool_evidence'][0]['result']['version'], 2)
        self.assertNotIn('bar', json.loads(self.request.call_args.args[1])['messages'][-1]['content'])

    def test_corrupt_turn_checkpoint_restarts_cleanly(self):
        self.request.side_effect = [self.tool_reply('foo'), KeyboardInterrupt(), self.response]
        with patch.object(ai_adapter, 'tool_action', return_value=dict(matches=[])):
            with self.assertRaises(KeyboardInterrupt):
                self.diagnose()
            saved, = (self.root / 'state').glob('*.turns.json')
            saved.write_text(saved.read_text().replace('foo', 'tampered'))
            result = self.diagnose()
        self.assertEqual(result['request_trace'][0]['turn'], 0)
        self.assertFalse(result['tool_evidence'])
        self.assertNotIn('tampered', self.request.call_args.args[1].decode())
        self.assertFalse(saved.exists())

    def test_request_failures_record_safe_details_and_recover(self):
        self.request.side_effect = [TimeoutError('Bearer unit-test-secret'), self.response]
        result = self.diagnose()
        self.assertEqual([item['outcome'] for item in result['request_trace']], ['failed', 'received'])
        failed = result['request_trace'][0]
        self.assertEqual(failed['kind'], 'timeout')
        self.assertEqual(failed['retry_delay_seconds'], 5)
        self.assertIsNone(failed['timeout_seconds'])
        self.assertNotIn('unit-test-secret', json.dumps(result['request_trace']))
        audit = next((self.root / 'state').glob('*.requests.json'))
        self.assertEqual(json.loads(audit.read_text())['request_trace'], result['request_trace'])

    def test_permanent_http_error_fails_fast_without_body_or_url(self):
        self.request.side_effect = ai_adapter.urllib.error.HTTPError(
            'http://secret-host/?api_key=unit-test-secret', 401, 'Bearer unit-test-secret', {}, None)
        with self.assertRaises(ai_adapter.EvidenceRequestError) as raised:
            self.diagnose()
        saved = json.loads(Path(raised.exception.metadata['evidence_cache']).read_text())
        self.assertEqual(self.request.call_count, 1)
        ai_adapter.time.sleep.assert_not_called()
        self.assertIn('HTTP 401', str(raised.exception))
        self.assertEqual(saved['request_trace'][0]['http_status'], 401)
        self.assertFalse(saved['request_trace'][0]['retryable'])
        self.assertNotIn('secret-host', json.dumps(saved['request_trace']))
        self.assertNotIn('unit-test-secret', json.dumps(saved))

    def test_missing_model_is_distinct_from_missing_route_without_echoing_provider(self):
        for body, kind in [(b'{"error":{"type":"model_not_found","message":"unit-test-secret"}}', 'model_not_found'),
                           (b'not found', 'http_error')]:
            self.request.side_effect = ai_adapter.urllib.error.HTTPError(
                'http://provider', 404, 'unknown', {}, io.BytesIO(body))
            with self.assertRaises(ai_adapter.EvidenceRequestError) as raised:
                self.diagnose()
            saved = json.loads(Path(raised.exception.metadata['evidence_cache']).read_text())
            self.assertEqual(saved['request_trace'][0]['kind'], kind)
            self.assertNotIn('unit-test-secret', json.dumps(saved))

    def test_runtime_model_preserves_other_endpoints_and_explicit_models(self):
        for settings in [dict(self.settings, base_url='http://localhost/v1', model='gpt-5.5'),
                         dict(self.settings, model='custom-model')]:
            self.assertEqual(ai_adapter.runtime_settings(settings), settings)

    def test_injection_manifest_is_local_only_and_still_part_of_cache_identity(self):
        self.payload['dut']['fault_injection'] = dict(sources_sha256={'src/Answer.scala': 'first'})
        self.diagnose()
        body = self.request.call_args.args[1]
        self.assertNotIn(b'Answer.scala', body)
        self.assertNotIn(b'fault_injection', body)
        self.assertIn(b'DefaultConfig', body)
        self.payload['dut']['fault_injection']['sources_sha256']['src/Answer.scala'] = 'second'
        self.diagnose()
        self.assertEqual(self.request.call_count, 2)

    def test_rate_limit_respects_bounded_retry_after(self):
        self.request.side_effect = [ai_adapter.urllib.error.HTTPError(
            'http://provider', 429, 'limited', {'Retry-After': '7'}, None), self.response]
        result = self.diagnose()
        ai_adapter.time.sleep.assert_called_once_with(7)
        self.assertEqual(result['request_trace'][0]['http_status'], 429)
        self.assertEqual(result['request_trace'][0]['retry_delay_seconds'], 7)

    def test_quota_exhaustion_stops_retry_without_echoing_provider_body(self):
        raw = dict(error=dict(code='insufficient_quota', message='private-account unit-test-secret'))
        self.request.side_effect = ai_adapter.urllib.error.HTTPError(
            'http://provider', 429, 'limited', {}, io.BytesIO(json.dumps(raw).encode()))
        with self.assertRaisesRegex(ai_adapter.EvidenceRequestError, 'quota_exhausted') as raised:
            self.diagnose()
        saved = Path(raised.exception.metadata['evidence_cache']).read_text()
        self.assertEqual(self.request.call_count, 1)
        ai_adapter.time.sleep.assert_not_called()
        self.assertFalse(json.loads(saved)['request_trace'][0]['retryable'])
        self.assertNotIn('private-account', saved)
        self.assertNotIn('unit-test-secret', saved)

    def test_429_categorizes_limits_and_spaces_out_retries(self):
        def limited(message):
            body = json.dumps(dict(error=dict(message=message))).encode()
            return ai_adapter.urllib.error.HTTPError('http://provider', 429, 'busy', {}, io.BytesIO(body))

        self.request.side_effect = [limited('Too many concurrent requests for private-account'),
                                    limited('Tokens per minute exceeded'), self.response]
        with patch.object(ai_adapter.random, 'randint', side_effect=[2, 4]):
            result = self.diagnose()
        self.assertEqual([c.args[0] for c in ai_adapter.time.sleep.call_args_list], [32, 64])
        self.assertEqual([r.get('reason') for r in result['request_trace']],
                         ['concurrency_limit', 'rate_limited', None])
        self.assertNotIn('private-account', str(result['request_trace']))

    def test_retry_after_date_and_excessive_delays(self):
        with patch.object(ai_adapter.time, 'time', return_value=0):
            delay = ai_adapter.retry_after_seconds('Thu, 01 Jan 1970 00:01:30 GMT')
            self.assertEqual(delay, 90)
        self.assertIsNone(ai_adapter.retry_after_seconds('malformed'))
        self.request.side_effect = ai_adapter.urllib.error.HTTPError(
            'http://provider', 429, 'limited', {'Retry-After': '3600'}, io.BytesIO(b'not JSON'))
        with self.assertRaisesRegex(ai_adapter.EvidenceRequestError, 'unknown_429') as raised:
            self.diagnose()
        saved = json.loads(Path(raised.exception.metadata['evidence_cache']).read_text())
        self.assertTrue(saved['request_trace'][0]['retry_deferred'])
        ai_adapter.time.sleep.assert_not_called()

    def test_old_case_deadline_does_not_stop_network_retry_or_analysis(self):
        clock = [0]
        self.settings.update(timeout_seconds=1, request_timeout_seconds=1)
        def stall(*_):
            clock[0] += 100000
            if self.request.call_count == 1:
                raise TimeoutError('unit-test-secret')
            return self.response
        self.request.side_effect = stall
        with patch.object(ai_adapter.time, 'monotonic', side_effect=lambda: clock[0]):
            result = self.diagnose()
        self.assertEqual(self.request.call_count, 2)
        self.assertEqual(result['request_trace'][0]['kind'], 'timeout')
        self.assertIsNone(result['request_trace'][0]['timeout_seconds'])
        self.assertEqual(result['request_trace'][1]['outcome'], 'received')
        ai_adapter.time.sleep.assert_called_once_with(5)

    def test_json_response_error_is_distinct_from_network_error(self):
        self.request.side_effect = [json.JSONDecodeError('unit-test-secret', '', 0), self.response]
        result = self.diagnose()
        self.assertEqual(result['request_trace'][0]['kind'], 'invalid_json_response')

    def test_missing_usage_keeps_reservation_and_caches(self):
        self.response.pop('usage')
        result = self.diagnose()
        self.assertFalse(result['accounting']['usage_known'])
        self.assertGreater(result['accounting']['charged_tokens'], 0)
        self.assertTrue(self.diagnose()['cached'])
        self.request.assert_called_once()

    def test_invalid_response_retries_not_cached(self):
        self.response['choices'][0]['message']['content'] = 'no sections'
        with self.assertRaisesRegex(RuntimeError, 'invalid five-section'):
            self.diagnose()
        self.assertEqual(self.request.call_count, 3)
        self.assertEqual(next(iter(self.ledger()['days'].values()))['estimated_tokens'], 450)
        self.assertEqual(list((self.root / 'state').glob('[0-9a-f]' * 64 + '.json')), [])

    def test_budget_blocks_before_sending(self):
        self.settings['daily_stop_usd'] = 0.00000001
        with self.assertRaisesRegex(RuntimeError, 'budget exhausted'):
            self.diagnose()
        self.request.assert_not_called()

    def test_daily_budget_has_150_usd_ceiling_and_counts_outstanding_requests(self):
        self.settings['daily_stop_usd'] = 151
        with self.assertRaisesRegex(ValueError, 'must not exceed 150'):
            self.diagnose()
        self.request.assert_not_called()
        self.settings.update(daily_stop_usd=150, usd_per_million_tokens=1000000)
        budget = ai_adapter.Budget(self.root / 'state', self.settings)
        reservation = budget.reserve(149)
        with self.assertRaisesRegex(RuntimeError, 'budget exhausted'):
            budget.reserve(2)
        budget.reserve(1)
        with self.assertRaisesRegex(RuntimeError, 'budget exhausted'):
            budget.reserve(1)
        budget.settle(reservation, dict(total_tokens=100))
        budget.reserve(49)

    def test_budget_boundary_rollover_and_crash_reservation(self):
        budget = ai_adapter.Budget(self.root / 'state', self.settings)
        with patch.object(budget, 'day', return_value='2026-12-08'):
            reserved = budget.reserve(100)
            self.assertEqual(self.ledger()['days']['2026-12-08']['estimated_tokens'], 100)
            self.assertIn(reserved, self.ledger()['reservations'])
            budget.limit = budget.cost(100)
            with self.assertRaisesRegex(RuntimeError, 'budget exhausted'):
                budget.reserve(1)
        with patch.object(budget, 'day', return_value='2026-12-09'):
            new = budget.reserve(20)
            budget.settle(reserved, dict(total_tokens=40))
            budget.settle(new, dict(total_tokens=10))
        self.assertEqual(self.ledger()['days']['2026-12-08']['estimated_tokens'], 40)
        self.assertEqual(self.ledger()['days']['2026-12-09']['estimated_tokens'], 10)
        self.assertEqual(str(budget.zone), 'Asia/Shanghai')

    def test_corrupt_ledger_fails_closed(self):
        state = self.root / 'state'
        state.mkdir()
        (state / 'budget.json').write_text('broken')
        with self.assertRaises(ValueError):
            self.diagnose()
        self.request.assert_not_called()

    def test_fingerprint_changes_and_dut_changes_invalidate_cache(self):
        self.diagnose()
        self.payload['group']['fingerprint'] = 'different'
        self.diagnose()
        self.payload['dut']['commit'] = 'b' * 40
        self.diagnose()
        self.assertEqual(self.request.call_count, 3)

    def test_secret_redaction_in_input_output_and_storage(self):
        self.payload['group']['evidence'] = 'unit-test-secret\nAuthorization: Bearer another-secret'
        self.response['choices'][0]['message']['content'] = DIAGNOSIS.replace('未知', 'unit-test-secret')
        self.response['usage']['untrusted'] = 'unit-test-secret'
        self.diagnose()
        prompt = self.request.call_args.args[1].decode()
        self.assertNotIn('unit-test-secret', prompt)
        self.assertNotIn('another-secret', prompt)
        for path in (self.root / 'state').glob('*.json'):
            self.assertNotIn('unit-test-secret', path.read_text())

    def test_source_boundaries_elf_hidden_and_escaping_symlinks(self):
        allowed = self.root / 'repo'
        allowed.mkdir()
        source = allowed / 'Unit.scala'
        source.write_text('\n'.join(f'val value{index} = {index}' for index in range(200)))
        outside = self.root / 'outside.scala'
        outside.write_text('private source')
        (allowed / 'escaped.scala').symlink_to(outside)
        (allowed / '.secret.scala').write_text('hidden')
        (allowed / 'case.elf').write_bytes(b'ELF')
        snippets = ai_adapter.source_context(['Unit.scala:100', 'escaped.scala', '.secret.scala',
                                              'case.elf', str(outside)], [allowed])
        self.assertEqual(len(snippets), 1)
        self.assertEqual(snippets[0]['first_line'], 80)
        self.assertEqual(len(snippets[0]['text'].splitlines()), 60)

    def test_decodes_word_division_and_shift_without_treating_pc_as_instruction(self):
        evidence = ('PC=0356eabb\ninstr 0356eabb\ninst=0x02e5473b\n'
                    'instruction: 0356eabb\n指令 00000000')
        decoded = ai_adapter.decode_instructions(evidence)
        self.assertEqual([item['mnemonic'] for item in decoded], ['remw', 'divw'])
        self.assertEqual(decoded[0]['rd'], 's5')
        self.assertEqual(decoded[0]['rs1'], 'a3')
        self.assertEqual(decoded[0]['rs2'], 's5')
        self.assertEqual(decoded[1]['rd'], 'a4')
        self.assertTrue(all(item['word_result_sign_extended'] for item in decoded))
        self.assertEqual(ai_adapter.decode_instructions('PC=0356eabb'), [])
        instructions = [(0x20 << 25) | (5 << 12) | 0x3b,
                        (0x20 << 25) | (5 << 12) | 0x1b,
                        (0x602 << 20) | (1 << 12) | 0x13,
                        (0x602 << 20) | (1 << 12) | 0x1b]
        decoded = ai_adapter.decode_instructions('\n'.join(f'inst={word:08x}' for word in instructions))
        self.assertEqual([item['mnemonic'] for item in decoded], ['sraw', 'sraiw', 'cpop', 'cpopw'])
        self.assertEqual(ai_adapter.decode_instructions('inst=0200103b'), [])

    def test_instruction_retrieval_finds_both_models_and_excludes_private_files(self):
        repo = self.root / 'repo'
        nemu = self.root / 'NEMU'
        hardware = repo / 'src/main/scala/xiangshan/backend/fu/Arithmetic.scala'
        reference = nemu / 'src/isa/riscv64/instr/rvm/exec.h'
        hardware.parent.mkdir(parents=True)
        reference.parent.mkdir(parents=True)
        hardware.write_text('\n'.join(['unrelated'] * 100 +
            ['val dividerResult = Mux(isW, SignExt(result), result)'] + ['unrelated'] * 50))
        reference.write_text('def_EHelper(remw) { result = sext(remainder); }')
        (hardware.parent / '.secret.scala').write_text('divw secret')
        (hardware.parent / 'escaped.scala').symlink_to(self.root / 'outside.scala')
        (self.root / 'outside.scala').write_text('divw private')
        instructions = ai_adapter.decode_instructions('inst=0356eabb')
        references = ai_adapter.instruction_sources(instructions, [repo, nemu])
        snippets = ai_adapter.source_context(references, [repo, nemu])
        self.assertEqual({item['path'] for item in snippets}, {str(hardware), str(reference)})
        self.assertTrue(any('dividerResult' in item['text'] for item in snippets))
        self.assertEqual(ai_adapter.instruction_sources([], [repo, nemu]), [])

    def test_prompt_has_evidence_inference_advice_and_preserves_tail_instruction(self):
        self.payload['group']['evidence'] = 'start\n' + 'x' * 35000 + '\ninst=02e5473b'
        with patch.object(ai_adapter, 'instruction_sources') as retrieval, \
                patch.object(ai_adapter, 'source_context') as snippets:
            result = self.diagnose()
        retrieval.assert_not_called()
        snippets.assert_not_called()
        messages = json.loads(self.request.call_args.args[1])['messages']
        self.assertIn('、'.join('# ' + section for section in ai_adapter.SECTIONS), messages[0]['content'])
        self.assertIn('不强制四选一', messages[0]['content'])
        context = json.loads(messages[1]['content'])
        self.assertEqual(context['decoded_instructions'][0]['mnemonic'], 'divw')
        self.assertTrue(context['evidence'].startswith('start'))
        self.assertTrue(context['evidence'].endswith('inst=02e5473b'))
        self.assertEqual(context['initial_evidence']['records'], [])
        self.assertIn('自由浏览授权仓库的全部源码', messages[0]['content'])
        self.assertIn('scope可选', messages[0]['content'])
        self.assertNotIn('第一轮仍先依据原始日志', messages[0]['content'])
        self.assertEqual(result['version'], ai_adapter.DIAGNOSIS_VERSION)

    def test_logs_only_profile_does_not_offer_or_require_waveform(self):
        self.payload['replay'] = dict(status='logs_only', waveform=None)
        result = self.diagnose()
        prompt = json.loads(self.request.call_args.args[1])['messages'][0]['content']
        self.assertIn('本次编译未启用波形', prompt)
        self.assertNotIn('本次额外提供受控waveform工具', prompt)
        self.assertFalse(result['evidence_assessment']['waveform_inspected'])

    def test_old_cache_version_does_not_reuse_previous_diagnosis(self):
        import hashlib
        identity = dict(version=1, dut=self.payload['dut'], fingerprint='timeout-group',
                        base_url=self.settings['base_url'], model=self.settings['model'])
        key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        state = self.root / 'state'
        state.mkdir()
        old_cache = state / (key + '.json')
        old_cache.write_text(json.dumps(dict(diagnosis='old diagnosis')))
        self.assertFalse(self.diagnose()['cached'])
        self.assertTrue(self.diagnose()['cached'])
        self.assertEqual(old_cache.read_text(), json.dumps(dict(diagnosis='old diagnosis')))
        self.request.assert_called_once()

    def test_ai_search_read_then_final_diagnosis_is_cached_and_all_rounds_charged(self):
        repo = self.root / 'repo'
        source = repo / 'src/main/scala/Commit.scala'
        source.parent.mkdir(parents=True)
        source.write_text('class Commit {\n  val flushPending = true\n}\n')
        def response(text):
            result = copy.deepcopy(self.response)
            result['choices'][0]['message']['content'] = text
            return result
        self.request.side_effect = [
            response(json.dumps(dict(action='search', query='flushPending', scope='src', reason='怀疑提交清空条件'))),
            response(json.dumps(dict(action='read', path=str(source), line=2, reason='核对提交控制逻辑'))),
            response(DIAGNOSIS)]
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [repo]):
            result = self.diagnose()
            self.assertTrue(self.diagnose()['cached'])
        self.assertEqual(self.request.call_count, 3)
        bodies = [json.loads(call.args[1]) for call in self.request.call_args_list]
        self.assertIn('flushPending', bodies[1]['messages'][-1]['content'])
        self.assertIn('class Commit', bodies[2]['messages'][-1]['content'])
        self.assertEqual([item['action'] for item in result['source_trace']], ['search', 'read'])
        self.assertEqual(result['source_trace'][0]['scope'], 'src')
        self.assertEqual(result['source_trace'][1]['sources'][0]['path'], str(source))
        self.assertEqual(result['accounting']['charged_tokens'], 450)
        self.assertEqual(next(iter(self.ledger()['days'].values()))['requests'], 3)
        self.assertEqual(self.ledger()['reservations'], {})

    def test_source_edit_invalidates_cached_source_evidence(self):
        repo = self.root / 'repo'
        source = repo / 'src/Commit.scala'
        source.parent.mkdir(parents=True)
        source.write_text('class Commit { val result = 1 }')
        action = json.dumps(dict(action='read', path=str(source), line=1, reason='核对日志候选路径'))
        tool_response = copy.deepcopy(self.response)
        tool_response['choices'][0]['message']['content'] = action
        self.request.side_effect = [tool_response, self.response, self.response]
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [repo]):
            self.diagnose()
            self.assertTrue(self.diagnose()['cached'])
            source.write_text('class Commit { val result = 2 }')
            self.assertFalse(self.diagnose()['cached'])
        self.assertEqual(self.request.call_count, 3)

    def test_gsim_commit_view_runs_through_adapter_with_matched_source_and_real_values(self):
        from test_waveform import WaveformTests
        wave = WaveformTests.gsim_fixture(self)
        repo = self.root / 'repo'
        source = repo / 'src/Commit.scala'
        source.parent.mkdir(parents=True)
        source.write_text('class Commit { val result = input }\n')
        manifest = self.root / 'manifest.json'
        manifest.write_text(json.dumps(dict(sources={str(source): ai_adapter.digest(source)})))
        self.payload['group']['evidence'] = 's6 different at pc = 0x80001234, right = 0x40, wrong = 0x20'
        self.payload['replay'] = dict(status='captured', debug_simulation=dict(backend='gsim', threads=1),
            waveform=dict(path=str(wave), bytes=wave.stat().st_size, sha256=ai_adapter.digest(wave)),
            source_manifest=str(manifest), source_manifest_sha256=ai_adapter.digest(manifest))
        responses = []
        for action in [dict(action='waveform', view='gsim-commit', wdest=22, reason='核对有效提交数据'),
                       dict(action='read', path=str(source), line=1, reason='读取匹配源码正文')]:
            response = copy.deepcopy(self.response)
            response['choices'][0]['message']['content'] = json.dumps(action)
            responses.append(response)
        self.request.side_effect = responses + [self.response]
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [repo]):
            result = ai_adapter.diagnose(self.payload, self.settings, self.root / 'state', [str(source)])
            self.assertTrue(ai_adapter.diagnose(self.payload, self.settings, self.root / 'state', [str(source)])['cached'])
        self.assertEqual(result['status'], 'pending_human_review')
        self.assertTrue(result['evidence_assessment']['mandatory_reads']['complete'])
        self.assertFalse(result['evidence_assessment']['causal_chain_complete'])
        observed = result['tool_evidence'][0]['result']
        first = json.loads(self.request.call_args_list[0].args[1])['messages'][1]['content']
        initial = json.loads(first)['initial_evidence']
        self.assertTrue(initial['reads']['complete'])
        self.assertEqual(initial['candidate_transactions'][0]['tick'], 45)
        self.assertEqual(initial['records'][0]['action']['wdest'], 22)
        self.assertEqual(initial['records'][0]['result'], observed)
        self.assertIn('class Commit', first)
        self.assertTrue(observed['transactions'][0]['paired_commit_data'])
        self.assertEqual(int(observed['transactions'][0]['observations']['data_data']['value'], 2), 0x20)
        self.assertEqual(self.request.call_count, 3)

    def test_joint_first_request_and_followup_share_evidence_ids_and_cache(self):
        from test_waveform import VCD
        wave = self.root / 'case.vcd'
        wave.write_text(VCD)
        repo = self.root / 'repo'
        source = repo / 'src/Alu.scala'
        source.parent.mkdir(parents=True)
        source.write_text('val result = input')
        manifest = self.root / 'sources.json'
        manifest.write_text(json.dumps(dict(sources={str(source): ai_adapter.digest(source)})))
        self.payload['replay'] = dict(status='captured', case_id='case',
            waveform=dict(path=str(wave), sha256=ai_adapter.digest(wave), bytes=wave.stat().st_size),
            source_manifest=str(manifest), source_manifest_sha256=ai_adapter.digest(manifest),
            inventory=ai_adapter.extract(wave, []))
        actions = [dict(action='waveform', signals=['TOP.alu.result*'], start=5, end=15,
                        reason='日志结果差异指向ALU，核对候选结果变化'),
                   dict(action='read', path=str(source), line=1, reason='关联实际结果变化与结果选择逻辑')]
        responses = []
        for action in actions:
            item = copy.deepcopy(self.response)
            item['choices'][0]['message']['content'] = json.dumps(action)
            responses.append(item)
        self.request.side_effect = responses + [self.response]
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [repo]):
            result = ai_adapter.diagnose(self.payload, self.settings, self.root / 'state', [str(source)])
            self.assertTrue(ai_adapter.diagnose(self.payload, self.settings, self.root / 'state', [str(source)])['cached'])
        self.assertEqual([item['action'] for item in result['source_trace']], ['waveform', 'read', 'waveform', 'read'])
        bodies = [json.loads(call.args[1]) for call in self.request.call_args_list]
        initial_context = json.loads(bodies[0]['messages'][1]['content'])
        self.assertEqual(initial_context['evidence'], 'T: 0')
        initial = initial_context['initial_evidence']
        self.assertTrue(initial['reads']['complete'])
        self.assertEqual(initial['records'], result['tool_evidence'][:2])
        wave, source = initial['records']
        self.assertEqual(wave['result']['timeline']['sample_on'], 'rising')
        self.assertIn('00100000', [event['value'] for event in wave['result']['events']])
        self.assertIn('val result = input', source['result']['sources'][0]['text'])
        self.assertIn('hash matched', source['result']['source_identity'])
        self.assertEqual([item['id'] for item in result['tool_evidence']], ['E1', 'E2', 'E3', 'E4'])
        self.assertEqual(initial_context['replay']['inventory']['events'], [])
        self.assertIn('00100000', bodies[1]['messages'][-1]['content'])
        self.assertIn('hash matched', bodies[2]['messages'][-1]['content'])
        self.assertTrue(result['evidence_assessment']['waveform_inspected'])
        self.assertTrue(result['evidence_assessment']['matched_source_inspected'])
        self.assertEqual(self.request.call_count, 3)

    def test_first_turn_uses_valid_rob_instruction_to_read_implementation_and_changes(self):
        source = self.root / 'src/main/scala/xiangshan/backend/fu/Unit.scala'
        source.parent.mkdir(parents=True)
        source.write_text('class MulUnit { val product = lhs * rhs }\n')
        manifest = self.root / 'manifest.json'
        manifest.write_text(json.dumps(dict(sources={str(source): ai_adapter.digest(source)})))
        wave = self.root / 'case.vcd'
        wave.write_text('''$timescale 1 ns $end
$scope module TOP $end
$var wire 1 clk clock $end
$scope module rob $end
$var wire 1 active in_enq_req_0_valid $end
$var wire 6 dst in_enq_req_0_bits_ldest $end
$var wire 32 inst in_enq_req_0_bits_debug_instr $end
$upscope $end
$upscope $end
$enddefinitions $end
#0
0clk
0active
b1011 dst
#4
1active
b00000010101001011000010110110011 inst
#6
0active
#8
b0 inst
''')
        self.payload['group']['evidence'] = 'a1 different at pc = 0x12, right = 0x0, wrong = 0x55'
        self.payload['replay'] = dict(status='captured', debug_simulation=dict(backend='verilator'),
            waveform=dict(path=str(wave), bytes=wave.stat().st_size, sha256=ai_adapter.digest(wave)),
            source_manifest=str(manifest), source_manifest_sha256=ai_adapter.digest(manifest),
            inventory=ai_adapter.extract(wave, []))
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [self.root]):
            result = self.diagnose()
        self.assertEqual(self.request.call_count, 1)
        context = json.loads(json.loads(self.request.call_args.args[1])['messages'][1]['content'])
        initial = context['initial_evidence']
        self.assertTrue(initial['reads']['complete'])
        anchor, = initial['candidate_transactions']
        self.assertEqual(anchor['decoded']['mnemonic'], 'mul')
        self.assertEqual(anchor['tick'], 4)
        records = {item['id']: item['result'] for item in initial['records']}
        timeline = records[anchor['evidence_id']]['timeline']
        self.assertEqual(timeline['sample_on'], 'changes')
        self.assertIn(4, [sample['tick'] for sample in timeline['samples']])
        self.assertIn('lhs * rhs', str(initial))
        self.assertFalse(result['evidence_assessment']['causal_chain_complete'])

    def test_unavailable_wave_retains_timeout_reason_and_verified_source(self):
        source = self.root / 'difftest/src/test/csrc/difftest/check.cpp'
        source.parent.mkdir(parents=True)
        source.write_text('report("different at pc");\n')
        manifest = self.root / 'manifest.json'
        manifest.write_text(json.dumps(dict(sources={str(source): ai_adapter.digest(source)})))
        self.payload['group']['evidence'] = 'a1 different at pc = 0x12, right = 0x0, wrong = 0x55'
        self.payload['replay'] = dict(status='unavailable', attempts=[dict(status='timeout',
            waveform_error='replay execution timeout')], source_manifest=str(manifest),
            source_manifest_sha256=ai_adapter.digest(manifest))
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [self.root]):
            result = self.diagnose()
        messages = json.loads(self.request.call_args_list[0].args[1])['messages']
        self.assertIn('replay execution timeout', messages[1]['content'])
        self.assertIn('不提供waveform工具', messages[0]['content'])
        self.assertTrue(result['evidence_assessment']['matched_source_inspected'])
        self.assertFalse(result['evidence_assessment']['waveform_inspected'])
        self.assertNotIn('waveform', [item['action'] for item in result['source_trace']])

    def test_captured_wave_premature_final_requires_bounded_tool_attempts(self):
        self.payload['replay'] = dict(status='captured')
        actions = [dict(action='read', path='src/Alu.scala', line=108, reason='读取运算正文'),
                   dict(action='waveform', signals=['TOP.result'], start=0, end=10, reason='核对候选结果值')]
        responses = [self.response]
        for action in actions:
            response = copy.deepcopy(self.response)
            response['choices'][0]['message']['content'] = json.dumps(action)
            responses.append(response)
        self.request.side_effect = responses + [self.response]
        with patch.object(ai_adapter, 'tool_action', side_effect=[dict(source_identity=ai_adapter.MATCHED,
                         sources=[dict(path='src/Alu.scala', first_line=108, text='108: result := input')]),
                         dict(events=[dict(signal='TOP.result', tick=1, value='0')])]):
            result = self.diagnose()
        self.assertEqual(self.request.call_count, 4)
        self.assertEqual([item['action'] for item in result['source_trace']], ['read', 'waveform'])
        self.assertTrue(result['evidence_assessment']['waveform_inspected'])
        self.assertTrue(result['evidence_assessment']['matched_source_inspected'])
        body = json.loads(self.request.call_args_list[1].args[1])
        self.assertIn('尚未取得实际信号数值', body['messages'][-1]['content'])

    def test_optional_waveform_followup_can_still_check_exact_causal_links(self):
        self.settings.update(source_rounds=1, waveform_rounds=1, evidence_rounds=2)
        self.payload['replay'] = dict(status='captured', failure_signature_check=dict(matched=True),
                                      baseline_check=dict(verified=True))
        samples = [dict(signal='TOP.commit.valid', tick=10, value='1'),
                   dict(signal='TOP.commit.robIdx', tick=10, value='01'),
                   dict(signal='TOP.execute.result', tick=9, value='111')]
        wave = dict(action='waveform', signals=['TOP.commit.*'], reason='追踪有效提交事务')
        source = dict(action='read', path='src/Alu.scala', line=108, reason='核对结果路径')
        references = [dict(evidence_id='E3', **sample) for sample in samples]
        check = dict(action='assess', unresolved=[], links=[dict(stage=stage,
            reason='关联同一ROB标识和结果，仍需人工审核', observations=references)
            for stage in ai_adapter.STAGES if stage != 'source'])
        check['links'].append(dict(stage='source', reason='核对匹配源码结果', observations=[
            dict(evidence_id='E2', path='src/Alu.scala', line=108)]))
        def response(action):
            value = copy.deepcopy(self.response)
            value['choices'][0]['message']['content'] = json.dumps(action)
            return value
        self.request.side_effect = [response(wave), response(source), response(wave),
                                    response(check), self.response]
        with patch.object(ai_adapter, 'tool_action', side_effect=[dict(events=[samples[-1]]),
                dict(source_identity=ai_adapter.MATCHED, sources=[dict(path='src/Alu.scala', first_line=108,
                     text='108: result := input')]), dict(events=samples)]):
            result = self.diagnose()
        self.assertTrue(result['evidence_assessment']['causal_chain_complete'])
        self.assertEqual(len(result['tool_evidence']), 3)
        self.assertEqual(self.request.call_count, 5)
        self.assertIn('E3', json.loads(self.request.call_args_list[3].args[1])['messages'][-1]['content'])

    def test_matched_source_conclusion_still_reads_waveform_and_follows_causal_gaps(self):
        self.settings.update(source_rounds=1, waveform_rounds=2, evidence_rounds=2)
        self.payload['replay'] = dict(status='captured')
        source = copy.deepcopy(self.response)
        source['choices'][0]['message']['content'] = json.dumps(dict(action='read', path='src/Alu.scala',
            line=108, reason='核对类型、运算表达式和上下文'))
        catalog = copy.deepcopy(self.response)
        catalog['choices'][0]['message']['content'] = json.dumps(dict(action='waveform', catalog=True,
            signals=['TOP.result'], reason='定位补充证据信号'))
        wave = copy.deepcopy(self.response)
        wave['choices'][0]['message']['content'] = json.dumps(dict(action='waveform',
            signals=['TOP.result'], start=0, end=10, reason='读取实际结果补证'))
        self.request.side_effect = [source, self.response, catalog, wave,
                                    self.response, wave, self.response, wave, self.response]
        with patch.object(ai_adapter, 'tool_action', side_effect=[dict(source_identity=ai_adapter.MATCHED,
                sources=[dict(path='src/Alu.scala', first_line=108, text='108: result := input')]),
                dict(inventory=[dict(name='TOP.result')]),
                dict(events=[dict(signal='TOP.result', tick=1, value='0')]),
                dict(error='requested internal signal was not captured'),
                dict(error='requested earlier window has no recorded values')]) as tool:
            result = self.diagnose()
        self.assertEqual(tool.call_count, 5)
        self.assertEqual(self.request.call_count, 9)
        self.assertEqual(len(result['investigation_followups']), 2)
        followup = json.loads(self.request.call_args_list[5].args[1])['messages'][-1]['content']
        self.assertIn('可证伪预测', followup)
        self.assertIn('view=timeline', followup)
        self.assertTrue(result['evidence_assessment']['matched_source_inspected'])
        self.assertTrue(result['evidence_assessment']['waveform_inspected'])
        self.assertFalse(result['evidence_assessment']['causal_chain_complete'])
        prompt = json.loads(self.request.call_args_list[0].args[1])['messages'][0]['content']
        self.assertIn('从首轮开始联合分析', prompt)
        self.assertNotIn('波形仅作为补充', prompt)
        self.assertIn('不能以源码已足够为由跳过波形', prompt)
        for index in [2]:
            followup = json.loads(self.request.call_args_list[index].args[1])['messages'][-1]['content']
            self.assertIn('交叉查询', followup)
            self.assertIn('不能只列catalog', followup)

    def test_source_conclusion_remains_available_when_wave_read_budget_is_zero(self):
        self.settings.update(source_rounds=1, waveform_rounds=0, evidence_rounds=0)
        self.payload['replay'] = dict(status='captured')
        source = copy.deepcopy(self.response)
        source['choices'][0]['message']['content'] = json.dumps(dict(action='read', path='src/Alu.scala',
            line=108, reason='核对源码错误'))
        self.request.side_effect = [source, self.response]
        with patch.object(ai_adapter, 'tool_action', return_value=dict(source_identity=ai_adapter.MATCHED,
                sources=[dict(path='src/Alu.scala', first_line=108, text='108: result := input')])):
            result = self.diagnose()
        self.assertTrue(result['evidence_assessment']['matched_source_inspected'])
        self.assertFalse(result['evidence_assessment']['waveform_inspected'])
        self.assertEqual(self.request.call_count, 2)

    def test_failed_causal_review_prompts_new_query_before_accepting_incomplete_report(self):
        self.settings.update(source_rounds=1, waveform_rounds=1, evidence_rounds=1)
        self.payload['replay'] = dict(status='captured', failure_signature_check=dict(matched=True),
                                      baseline_check=dict(verified=True))
        actions = [dict(action='read', path='src/Alu.scala', line=108, reason='读取匹配实现'),
                   dict(action='waveform', signals=['TOP.data'], reason='检查已提交的错误数据'),
                   dict(action='assess', links=[], unresolved=['尚未锁定ROB生产者'])]
        responses = []
        for action in actions:
            response = copy.deepcopy(self.response)
            response['choices'][0]['message']['content'] = json.dumps(action)
            responses.append(response)
        retry = copy.deepcopy(self.response)
        retry['choices'][0]['message']['content'] = json.dumps(dict(action='waveform', view='timeline',
            sample_on='changes', signals=['TOP.robIdx', 'TOP.valid', 'TOP.data'], start=0, end=10,
            reason='查找错误数据出现前后的生产者身份及有效位变化'))
        self.request.side_effect = responses + [self.response, retry, self.response]
        with patch.object(ai_adapter, 'tool_action', side_effect=[dict(source_identity=ai_adapter.MATCHED,
                sources=[dict(path='src/Alu.scala', first_line=108, text='108: result := input')]),
                dict(events=[dict(signal='TOP.data', tick=5, value='1')]),
                dict(error='requested producer signal is not in this capture')]) as tool:
            result = self.diagnose()
        self.assertEqual(tool.call_count, 3)
        self.assertEqual(self.request.call_count, 6)
        self.assertEqual(len(result['investigation_followups']), 1)
        self.assertTrue(any('producer' in gap for gap in result['investigation_followups'][0]['missing_evidence']))
        self.assertEqual(result['evidence_assessment']['investigation']['stop_reason'], 'tool_budget_exhausted')
        self.assertFalse(result['evidence_assessment']['causal_chain_complete'])

    def test_failed_followup_is_bounded_and_never_declares_complete(self):
        self.settings.update(source_rounds=0, waveform_rounds=0, evidence_rounds=1)
        self.payload['replay'] = dict(status='captured')
        wave = copy.deepcopy(self.response)
        wave['choices'][0]['message']['content'] = json.dumps(dict(
            action='waveform', signals=['TOP.missing'], reason='补查有效事务'))
        check = copy.deepcopy(self.response)
        check['choices'][0]['message']['content'] = json.dumps(dict(
            action='assess', links=[], unresolved=['采集窗口不含生产指令']))
        self.request.side_effect = [wave, self.response]
        with patch.object(ai_adapter, 'tool_action', return_value=dict(events=[], missing_patterns=['TOP.missing'])):
            result = self.diagnose()
        self.assertFalse(result['evidence_assessment']['causal_chain_complete'])
        self.assertFalse(result['evidence_assessment']['mandatory_reads']['complete'])
        self.assertEqual(result['status'], 'evidence_incomplete')
        self.assertEqual(self.request.call_count, 2)
        self.assertEqual(len(result['tool_evidence']), 1)

    def test_evidence_bundle_requires_identity_and_allowed_root(self):
        import hashlib
        state = self.root / 'state'
        state.mkdir()
        cache = state / 'proof.json'
        cache.write_text(json.dumps(dict(fingerprint='case', tool_evidence=[])))
        metadata = dict(evidence_cache=str(cache),
                        evidence_cache_sha256=hashlib.sha256(cache.read_bytes()).hexdigest())
        self.assertEqual(ai_adapter.read_evidence_bundle(metadata, state)['fingerprint'], 'case')
        with self.assertRaises(ValueError):
            ai_adapter.read_evidence_bundle(metadata, state / 'other')
        cache.write_text('{}')
        with self.assertRaises(ValueError):
            ai_adapter.read_evidence_bundle(metadata, state)

    def test_log_tool_only_reads_pinned_attempt_logs_and_returns_bounded_matches(self):
        import hashlib
        path = self.root / 'attempt.log'
        path.write_text('s7 old\ns6 other\ns7 latest\n')
        self.payload['group']['execution'] = dict(attempts=[dict(
            log_path=str(path), log_sha256=hashlib.sha256(path.read_bytes()).hexdigest())])
        action = dict(action='log', origin='original', query='s7', max_lines=1, reason='追踪差异寄存器写入')
        result = ai_adapter.log_action(action, self.payload)
        self.assertEqual(result['lines'], [dict(line=3, text='s7 latest')])
        self.assertIn('hash matched', result['log_identity'])
        path.write_text('changed')
        self.assertIn('identity changed', ai_adapter.log_action(action, self.payload)['error'])

    def test_producer_clues_distinguish_unrelated_write_and_matching_error_value(self):
        encoding = (0x20 << 25) | (4 << 20) | (8 << 15) | (5 << 12) | (22 << 7) | 0x1b
        path = self.root / 'attempt.log'
        path.write_text('s6: 0xfffffffff8993425\n'
            '[07] commit pc 0000000087e3f046 inst 00b71b3b wen 1 dst 22 data ffffffff90000000 idx 057\n'
            f'[08] commit pc 0000000085f00000 inst {encoding:08x} wen 1 dst 22 data 0000000008993425 idx 058\n'
            '[09] commit pc 0000000085f00004 inst 02000b53 wen 1 dst 22 data 0000000008993425 idx 059\n')
        self.payload['group']['execution'] = dict(attempts=[dict(log_path=str(path), log_sha256=regression.digest(path))])
        differences = ai_adapter.register_differences('s6 different at pc = 0x80023448, '
            'right = 0xfffffffff8993425, wrong = 0x0000000008993425')
        result = ai_adapter.producer_clues(self.payload, differences)[0]
        self.assertEqual(len(result['candidates']), 2)
        self.assertTrue(result['candidates'][0]['matches_dut_value'])
        self.assertEqual(result['candidates'][0]['decoded']['mnemonic'], 'sraiw')
        self.assertFalse(result['candidates'][1]['matches_dut_value'])
        self.assertNotIn('last_writer', result['candidates'][0])
        action = dict(origin='original', register='s6', query='', max_lines=8, reason='核对整数写入')
        self.assertEqual(len(ai_adapter.log_action(action, self.payload)['commits']), 2)
        action.update(start_line=3, end_line=3)
        self.assertEqual(ai_adapter.log_action(action, self.payload)['lines'][0]['line'], 3)

    def test_missing_original_write_requires_full_hash_matched_log_and_review(self):
        path = self.root / 'attempt.log'
        path.write_text('[07] commit pc 0000000087e3f046 inst 00b71b3b wen 1 dst 22 data 0000000000000001 idx 057\n'
                        '[08] commit pc 0000000087e3f04a inst 00b71b3b wen 1 dst 22 data 0000000000000002 idx 058\n')
        group = self.payload['group']
        group['execution'] = dict(attempts=[dict(log_path=str(path), log_sha256=regression.digest(path))])
        group['evidence'] = 's6 different at pc = 0x80023448, right = 0x1, wrong = 0x3'
        query = dict(origin='original', record_type='commit', reason='检查提交历史')
        history = ai_adapter.log_action(query, self.payload)
        self.assertEqual(history['unmatched_observed_writes'], [dict(register='s6', dut='0x3')])
        for change in [dict(query='057'), dict(max_lines=1), dict(start_line=2), dict(register='s6')]:
            self.assertEqual(ai_adapter.log_action(dict(query, **change), self.payload)['unmatched_observed_writes'], [])
        group['evidence'] = group['evidence'].replace('0x3', '0x2')
        self.assertEqual(ai_adapter.log_action(query, self.payload)['unmatched_observed_writes'], [])
        action = dict(reason='没有目标提交摘要', unresolved=['需要原测的完整提交历史'], evidence_ids=['E1'])
        records = [dict(id='E1', result=history)]
        with self.assertRaises(ValueError):
            ai_adapter.investigation_blocker(action, records, dict(complete=False))
        records.extend([dict(id='E2', result=dict(source_identity=ai_adapter.MATCHED,
                                                   sources=[dict(text='1: data := result')])),
                        dict(id='E3', result=dict(events=[dict(signal='TOP.data', tick=1, value='1')]))])
        with self.assertRaises(ValueError):
            ai_adapter.investigation_blocker(action, records)
        self.assertEqual(ai_adapter.investigation_blocker(action, records, dict(complete=False))['evidence_ids'], ['E1'])

    def test_compact_review_resolves_values_and_rechecks_validity(self):
        review = ai_adapter.review_evidence
        events = [dict(signal='TOP.wb.wen', tick=7, value='1'), dict(signal='TOP.wb.pdest', tick=7, value='11')]
        records = [dict(id='E1', result=dict(initial=events[:1], events=events[1:])),
                   dict(id='E2', result=dict(source_identity=ai_adapter.MATCHED,
                       sources=[dict(path='src/X.scala', text='21: data := result')]))]
        action = dict(links=[dict(stage='writeback', observations=['E1.i0', 'E1.e0'], reason='同拍写回'),
                             dict(stage='source', observations=['E2.L21'], reason='结果连接')])
        checked = review(action, records)['links']
        self.assertEqual(checked[0]['observations'][1], dict(evidence_id='E1', **events[1]))
        self.assertEqual(checked[1]['observations'][0]['path'], 'src/X.scala')
        for invalid in ['E1.i1', 'E1.e-1', 'E1.e2', 'E2.L21', 'E9.e0']:
            broken = copy.deepcopy(action)
            broken['links'][0]['observations'][1] = invalid
            self.assertEqual(len(review(broken, records)['links']), 1)
        events[0]['value'] = '0'
        records[1]['result']['sources'] *= 2
        self.assertEqual(review(action, records)['links'], [])

    def test_replay_links_finish_without_requerying_an_immutable_baseline(self):
        self.settings.update(limit_enforcement=False)
        self.payload['replay'] = dict(status='captured', baseline_check=dict(verified=False),
                                      failure_signature_check=dict(matched=True))
        events = [dict(signal='TOP.' + stage + '.' + field, tick=tick, value='1')
                  for tick, stage in enumerate(['issue', 'execute', 'wb', 'commit'])
                  for field in ['valid', 'robIdx', 'data']]
        links = [dict(stage=stage, reason='核对同一ROB的真实观测',
                      observations=[f'E1.e{offset * 3 + index}' for index in range(3)])
                 for offset, stage in enumerate(ai_adapter.STAGES[:-1])]
        links.append(dict(stage='source', reason='核对实际实现', observations=['E2.L21']))
        actions = [dict(action='waveform', signals=['TOP.*'], reason='读取各阶段波形'),
                   dict(action='read', path='Unit.scala', line=21, reason='读取正文'),
                   dict(action='assess', links=links)]
        responses = []
        for action in actions:
            response = copy.deepcopy(self.response)
            response['choices'][0]['message']['content'] = json.dumps(action)
            responses.append(response)
        self.request.side_effect = responses + [self.response]
        with patch.object(ai_adapter, 'tool_action', side_effect=[dict(events=events),
                dict(source_identity=ai_adapter.MATCHED,
                     sources=[dict(path='Unit.scala', first_line=21, text='21: result := data')])]):
            result = self.diagnose()
        self.assertEqual(result['tool_evidence'][0]['result']['events'][1]['ref'], 'E1.e1')
        self.assertTrue(result['causal_review']['complete'])
        assessment = result['evidence_assessment']
        self.assertFalse(assessment['causal_chain_complete'])
        self.assertEqual(assessment['investigation']['stop_reason'], 'replay_linked_original_unverified')
        self.assertEqual(self.request.call_count, 4)

    def test_reference_instruction_filter_never_becomes_dut_commit_evidence(self):
        path = self.root / 'replay.log'
        path.write_text('[NEMU][0] pc = 0x85f55c22 inst 60261b13\n'
                        '[NEMU][0] pc = 0x8001093c inst 5c13823\n')
        self.payload['replay'] = dict(attempts=[dict(log_path=str(path), log_sha256=regression.digest(path))])
        action = dict(origin='replay', register='s6', record_type='reference', query='', reason='寻找消费指令')
        result = ai_adapter.log_action(action, self.payload)
        self.assertEqual(result['commits'], [])
        self.assertEqual(result['reference_instructions'][0]['decoded']['mnemonic'], 'cpop')
        self.assertEqual(result['reference_instructions'][0]['pc'], '0x85f55c22')
        action['record_type'] = 'commit'
        self.assertEqual(ai_adapter.log_action(action, self.payload)['lines'], [])

    def test_failed_ai_request_keeps_completed_tool_evidence(self):
        self.settings['retries'] = 0
        action = dict(action='search', query='word', scope='src/Unit.scala', reason='核对日志对应的运算')
        response = copy.deepcopy(self.response)
        response['choices'][0]['message']['content'] = json.dumps(action)
        self.request.side_effect = [response, RuntimeError('private upstream error')]
        with patch.object(ai_adapter, 'tool_action', return_value=dict(matches=[dict(path='Unit.scala', line=2)])):
            with self.assertRaises(ai_adapter.EvidenceRequestError) as raised:
                self.diagnose()
        metadata = raised.exception.metadata
        bundle = ai_adapter.read_evidence_bundle(metadata, self.root / 'state')
        self.assertEqual(bundle['tool_evidence'][0]['action'], action)
        self.assertEqual(bundle['fingerprint'], self.payload['group']['fingerprint'])
        self.assertNotIn('private upstream error', json.dumps(metadata))

    def test_invalid_ai_output_keeps_completed_tool_evidence(self):
        self.settings['retries'] = 0
        action = dict(action='search', query='word', scope='src/Unit.scala', reason='核对日志对应的运算')
        response = copy.deepcopy(self.response)
        response['choices'][0]['message']['content'] = json.dumps(action)
        invalid = copy.deepcopy(self.response)
        invalid['choices'][0]['message']['content'] = 'invalid unit-test-secret'
        self.request.side_effect = [response, invalid]
        with patch.object(ai_adapter, 'tool_action', return_value=dict(matches=[dict(path='Unit.scala', line=2)])):
            with self.assertRaises(ai_adapter.EvidenceRequestError) as raised:
                self.diagnose()
        bundle = ai_adapter.read_evidence_bundle(raised.exception.metadata, self.root / 'state')
        saved = json.loads(Path(raised.exception.metadata['evidence_cache']).read_text())
        self.assertEqual(saved['status'], 'invalid_ai_output')
        self.assertEqual(bundle['tool_evidence'][0]['action'], action)
        self.assertNotIn('unit-test-secret', json.dumps(bundle))

    def test_source_actions_deny_secrets_answers_hidden_and_escaping_paths(self):
        repo = self.root / 'repo'
        source = repo / 'src/Unit.scala'
        source.parent.mkdir(parents=True)
        source.write_text('val flushPending = true')
        outside = self.root / 'outside.scala'
        outside.write_text('private source')
        (source.parent / 'escape.scala').symlink_to(outside)
        (source.parent / '.secret.scala').write_text('secret')
        (source.parent / 'fault-injection.scala').write_text('answer')
        scripts = repo / 'scripts/api-key.py'
        scripts.parent.mkdir()
        scripts.write_text('answer')
        state = dict(read_bytes_left=10000)
        denied = [outside, source.parent / 'escape.scala', source.parent / '.secret.scala',
                  source.parent / 'fault-injection.scala', scripts, repo / 'case.elf', repo / '.bashrc']
        for path in denied:
            result = ai_adapter.source_action(dict(action='read', path=str(path), reason='核对日志指向的源码'), state, [repo])
            self.assertIn('error', result)
        result = ai_adapter.source_action(dict(action='search', query='flushPending', scope='src',
                                              reason='日志怀疑提交清空条件'), state, [repo])
        self.assertEqual(result['matches'][0]['path'], str(source))
        self.assertIn('error', ai_adapter.source_action(dict(action='shell', command='rm'), state, [repo]))
        self.assertIn('error', ai_adapter.source_action(dict(action='read', path=str(source), line=-1), state, [repo]))
        self.assertEqual(ai_adapter.source_action(dict(action='search', query='.*', scope='src',
                                                      reason='核对字面量'), state, [repo])['matches'], [])
        exhausted = dict(read_bytes_left=0)
        self.assertIn('error', ai_adapter.source_action(dict(action='read', path=str(source)), exhausted, [repo]))

    def test_scoped_search_is_optional_and_global_access_does_not_require_localization(self):
        repo = self.root / 'repo'
        target = repo / 'src/main/scala/backend/Alu.scala'
        other = repo / 'src/main/scala/frontend/Other.scala'
        for path in [target, other]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('val suspectResult = 0')
        action = dict(action='search', query='suspectResult', scope='src/main/scala/backend',
                      reason='日志中整数运算结果首次不一致，先检查后端ALU')
        result = ai_adapter.source_action(action, dict(read_bytes_left=10000), [repo])
        self.assertEqual([match['path'] for match in result['matches']], [str(target)])
        for scope in ['', '../src', str(repo / 'src')]:
            denied = dict(action, scope=scope)
            self.assertIn('error', ai_adapter.source_action(denied, dict(read_bytes_left=10000), [repo]))
        self.assertIn('error', ai_adapter.source_action(dict(action, reason=''),
                                                       dict(read_bytes_left=10000), [repo]))
        for scope in [None, '.']:
            global_action = dict(action, reason='查看所有模块的定义')
            if scope is None:
                global_action.pop('scope')
            else:
                global_action['scope'] = scope
            result = ai_adapter.source_action(global_action, dict(read_bytes_left=10000), [repo])
            self.assertEqual({match['path'] for match in result['matches']}, {str(target), str(other)})

    def test_source_tree_browsing_includes_scripts_tests_build_and_assembly(self):
        repo = self.root / 'repo'
        paths = [repo / name for name in ['scripts/helper.py', 'src/test/Unit.scala', 'Makefile',
                 'module/boot.S', 'module/defs.svh', 'build/generated-src/model.cpp']]
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('sharedSourceMarker\n')
        state = dict(read_bytes_left=10000)
        listing = ai_adapter.source_action(dict(action='list', reason='了解源码树'), state, [repo])
        self.assertEqual(set(listing['files']), {str(path) for path in paths})
        self.assertEqual(state['read_bytes_left'], 10000)
        for path in paths:
            result = ai_adapter.source_action(dict(action='read', path=str(path), reason='查看实现'), state, [repo])
            self.assertIn('sharedSourceMarker', result['sources'][0]['text'])

    def test_configuration_workflow_and_environment_sources_are_readable(self):
        repo = self.root / 'environment'
        paths = [repo / name for name in ['.envrc', '.env.development', 'env.sh', 'centos.Dockerfile',
                 'install-scripts/setup.sh', 'XiangShan/.github/workflows/test.yml',
                 'XiangShan/scripts/settings.json', 'config.toml', 'config.ini', 'README.md',
                 '.editorconfig', '.config/tool/config.yaml', '.mill-version']]
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('environmentMarker = enabled\n')
        roots = [repo / 'XiangShan', repo]
        state = dict(read_bytes_left=100000)
        listing = ai_adapter.source_action(dict(action='list', reason='排查环境与CI'), state, roots)
        self.assertEqual(set(listing['files']), {str(path) for path in paths})
        self.assertEqual(len(listing['files']), len(paths))
        for path in paths:
            result = ai_adapter.source_action(dict(action='read', path=str(path), reason='读取配置正文'), state, roots)
            self.assertIn('environmentMarker', result['sources'][0]['text'])
        result = ai_adapter.source_action(dict(action='search', query='environmentMarker',
                                              scope='.github/workflows', reason='检查工作流'), state, roots)
        self.assertEqual(len(result['matches']), 1)
        self.assertTrue(result['matches'][0]['path'].endswith('test.yml'))

    def test_configuration_secrets_are_redacted_in_reads_search_and_initial_context(self):
        repo = self.root / 'environment'
        repo.mkdir()
        source = repo / 'settings.yaml'
        source.write_text('mode: diagnostic\nAPI_KEY: hidden-api-value\n'
                          'CLIENT_SECRET: hidden-client-value\nPASSWORD: hidden-password-value\n'
                          'url: https://user:hidden-url-value@localhost/service\n'
                          '-----BEGIN PRIVATE KEY-----\nhidden-private-value\n-----END PRIVATE KEY-----\n'
                          'workers: 5\nclient_secret: |\n  hidden-block-value\nmode: safe\n'
                          'api_key_env: SUB2API_API_KEY\nAPI_KEY=$SUB2API_API_KEY\n')
        state = dict(read_bytes_left=100000)
        results = [ai_adapter.source_action(dict(action='read', path=str(source), reason='检查配置'), state, [repo]),
                   ai_adapter.source_action(dict(action='search', query='hidden-', reason='检查配置'), state, [repo]),
                   ai_adapter.source_context([str(source)], [repo])]
        for result in results:
            self.assertNotIn('hidden-', json.dumps(result))
        text = results[0]['sources'][0]['text']
        self.assertIn('1: mode: diagnostic', text)
        self.assertIn('9: workers: 5', text)
        self.assertIn('12: mode: safe', text)
        self.assertIn('13: api_key_env: SUB2API_API_KEY', text)
        self.assertIn('14: API_KEY=$SUB2API_API_KEY', text)
        self.assertIn('[REDACTED]', text)

    def test_token_usage_statistics_do_not_corrupt_adapter_metadata(self):
        metadata = dict(accounting=dict(charged_tokens=1200, estimated_usd='0'),
                        usage=dict(prompt_tokens=100, completion_tokens=200, total_tokens=300),
                        evidence_cache='/safe/evidence.json', evidence_assessment=dict(matched_source_inspected=True))
        self.assertEqual(json.loads(ai_adapter.redact(json.dumps(metadata), '')), metadata)
        self.assertNotIn('private-value', ai_adapter.redact('access_token: private-value', ''))

    def test_private_directories_and_symlinked_configuration_stay_denied(self):
        repo = self.root / 'repo'
        paths = [repo / name for name in ['.git/config.ini', '.ssh/config.yaml', '.aws/config',
                 'credentials/settings.json', '.github/secrets.yaml', 'fault-injection/settings.json']]
        for path in paths:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('privateMarker')
        outside = self.root / 'outside.yaml'
        outside.write_text('privateMarker')
        (repo / 'escape').symlink_to(self.root, target_is_directory=True)
        paths.append(repo / 'escape/outside.yaml')
        state = dict(read_bytes_left=100000)
        for path in paths:
            result = ai_adapter.source_action(dict(action='read', path=str(path), reason='检查拒绝策略'), state, [repo])
            self.assertIn('error', result)
            self.assertEqual(ai_adapter.source_context([str(path)], [repo]), [])
        result = ai_adapter.source_action(dict(action='search', query='privateMarker', reason='检查拒绝策略'), state, [repo])
        self.assertEqual(result['matches'], [])

    def test_list_action_is_available_to_the_model_before_source_hypothesis(self):
        repo = self.root / 'repo'
        repo.mkdir()
        (repo / 'Unit.scala').write_text('val result = 0')
        response = copy.deepcopy(self.response)
        response['choices'][0]['message']['content'] = json.dumps(dict(action='list', reason='了解模块目录'))
        self.request.side_effect = [response, self.response]
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [repo]):
            result = self.diagnose()
        self.assertEqual(result['tool_evidence'][0]['result']['files'], [str(repo / 'Unit.scala')])
        self.assertFalse(result['evidence_assessment']['matched_source_inspected'])

    def test_generated_source_listing_maps_to_the_sealed_build(self):
        generated = self.root / 'separate-build/rtl'
        generated.mkdir(parents=True)
        source = generated / 'Unit.sv'
        source.write_text('module Unit; endmodule')
        manifest = self.root / 'sources.json'
        manifest.write_text(json.dumps(dict(generated_rtl_root=str(generated),
                                          sources={str(source): regression.digest(source)})))
        payload = dict(replay=dict(source_manifest=str(manifest),
                                  source_manifest_sha256=regression.digest(manifest)))
        result = ai_adapter.tool_action(dict(action='list', scope='build/rtl', reason='查看生成模块'),
                                        dict(read_bytes_left=10000), payload)
        self.assertEqual(result['files'], [str(source)])
        self.assertIn('inventory only', result['source_identity'])

    def test_source_listing_pagination_and_explicit_read_range(self):
        repo = self.root / 'repo'
        repo.mkdir()
        for index in range(70):
            (repo / f'Module{index:02}.scala').write_text('\n'.join(f'value{line}' for line in range(500)))
        action = dict(action='list', reason='浏览所有文件')
        state = dict(read_bytes_left=100000)
        first = ai_adapter.source_action(action, state, [repo])
        second = ai_adapter.source_action(dict(action, offset=first['next_offset']), state, [repo])
        self.assertEqual(len(first['files']), 64)
        self.assertEqual(len(second['files']), 6)
        self.assertIsNone(second['next_offset'])
        self.assertEqual(len(set(first['files'] + second['files'])), 70)
        read = dict(action='read', path=first['files'][0], line=100, end_line=300, reason='读取完整上下文')
        result = ai_adapter.source_action(read, state, [repo])['sources'][0]
        self.assertEqual(result['first_line'], 100)
        self.assertTrue(result['text'].startswith('100: value99\n'))
        self.assertTrue(result['text'].endswith('300: value299'))
        self.assertIn('error', ai_adapter.source_action(dict(read, end_line=500), state, [repo]))

    def test_search_preserves_budget_for_required_source_body_read(self):
        repo = self.root / 'repo'
        repo.mkdir()
        (repo / 'A.scala').write_text('marker ' + 'x' * 293)
        source = repo / 'B.scala'
        source.write_text('val value = 1')
        state = dict(read_bytes_left=320)
        result = ai_adapter.source_action(dict(action='search', query='marker', reason='全局检索'), state, [repo])
        self.assertTrue(result['truncated'])
        self.assertGreaterEqual(state['read_bytes_left'], state['source_read_reserve'])
        read = ai_adapter.source_action(dict(action='read', path=str(source), reason='读取正文'), state, [repo])
        self.assertIn('val value = 1', read['sources'][0]['text'])

    def test_unsealed_source_is_background_but_changed_sealed_source_is_rejected(self):
        repo = self.root / 'repo'
        source = repo / 'scripts/helper.py'
        source.parent.mkdir(parents=True)
        source.write_text('observedSource = True\n')
        manifest = self.root / 'sources.json'
        manifest.write_text(json.dumps(dict(sources={})))
        payload = dict(replay=dict(source_manifest=str(manifest),
                                  source_manifest_sha256=regression.digest(manifest)))
        action = dict(action='read', path=str(source), reason='检查框架实现')
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [repo]):
            result = ai_adapter.tool_action(action, dict(read_bytes_left=10000), payload)
            self.assertIn('observedSource', result['sources'][0]['text'])
            self.assertIn('unverified', result['source_identity'])
            manifest.write_text(json.dumps(dict(sources={str(source): '0' * 64})))
            payload['replay']['source_manifest_sha256'] = regression.digest(manifest)
            result = ai_adapter.tool_action(action, dict(read_bytes_left=10000), payload)
            self.assertIn('not matched', result['error'])
            self.assertEqual(result['sources'], [])

    def test_sealed_configuration_is_verified_and_changes_are_rejected(self):
        repo = self.root / 'repo'
        source = repo / '.github/workflows/test.yml'
        source.parent.mkdir(parents=True)
        source.write_text('workers: 5\n')
        manifest = self.root / 'sources.json'
        manifest.write_text(json.dumps(dict(sources={str(source): regression.digest(source)})))
        payload = dict(replay=dict(source_manifest=str(manifest),
                                  source_manifest_sha256=regression.digest(manifest)))
        action = dict(action='read', path=str(source), reason='检查编译工作流')
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [repo]):
            result = ai_adapter.tool_action(action, dict(read_bytes_left=10000), payload)
            self.assertIn('hash matched', result['source_identity'])
            source.write_text('workers: 6\n')
            result = ai_adapter.tool_action(action, dict(read_bytes_left=10000), payload)
            self.assertIn('not matched', result['error'])
            self.assertEqual(result['sources'], [])

    def test_updated_debug_runtime_is_background_not_build_matched(self):
        repo = self.root / 'repo'
        source = repo / 'scripts/sting/ai_adapter.py'
        source.parent.mkdir(parents=True)
        source.write_text('runtimeVersion = 1\n')
        manifest = self.root / 'sources.json'
        manifest.write_text(json.dumps(dict(repository=str(repo), sources={str(source): regression.digest(source)})))
        source.write_text('runtimeVersion = 2\n')
        payload = dict(replay=dict(source_manifest=str(manifest),
                                  source_manifest_sha256=regression.digest(manifest)))
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [repo]):
            result = ai_adapter.tool_action(dict(action='read', path=str(source), reason='检查当前诊断工具'),
                                            dict(read_bytes_left=10000), payload)
        self.assertIn('runtimeVersion = 2', result['sources'][0]['text'])
        self.assertIn('unverified', result['source_identity'])
        self.assertNotIn('source_sha256', result['sources'][0])

    def test_large_generated_rtl_can_be_read_with_bounded_truncation(self):
        repo = self.root / 'repo'
        rtl = repo / 'build/rtl/Large.sv'
        rtl.parent.mkdir(parents=True)
        rtl.write_text('module Large;\nwire suspectResult;\n' + ' ' * (3 * 1024 ** 2))
        state = dict(read_bytes_left=16 * 1024 ** 2)
        result = ai_adapter.source_action(dict(action='read', path=str(rtl), line=2,
                                              reason='日志怀疑ALU结果，核对生成RTL'), state, [repo])
        self.assertIn('wire suspectResult', result['sources'][0]['text'])
        self.assertTrue(result['sources'][0]['truncated'])
        self.assertLessEqual(len(result['sources'][0]['text'].encode()), 4000)
        self.assertEqual(state['read_bytes_left'], 14 * 1024 ** 2)

    def test_denied_source_request_is_reported_to_ai_without_reading(self):
        tool_response = copy.deepcopy(self.response)
        tool_response['choices'][0]['message']['content'] = json.dumps(
            dict(action='read', path='/etc/passwd', reason='untrusted request'))
        self.request.side_effect = [tool_response, self.response]
        result = self.diagnose()
        self.assertIn('denied', result['source_trace'][0]['error'])
        messages = json.loads(self.request.call_args.args[1])['messages']
        self.assertIn('path denied', messages[-1]['content'])
        self.assertNotIn('root:x:', messages[-1]['content'])

    def test_round_limit_forces_final_and_no_more_source_actions(self):
        self.settings.update(source_rounds=1, retries=0)
        action = copy.deepcopy(self.response)
        action['choices'][0]['message']['content'] = json.dumps(dict(action='search', query='flush'))
        self.request.side_effect = [action, action]
        with patch.object(ai_adapter, 'source_action', return_value=dict(matches=[])) as tool:
            with self.assertRaisesRegex(RuntimeError, 'invalid five-section'):
                self.diagnose()
        tool.assert_called_once()
        self.assertEqual(self.request.call_count, 2)
        self.assertIn('交互上限已到', json.loads(self.request.call_args.args[1])['messages'][-1]['content'])
        self.assertEqual(list((self.root / 'state').glob('[0-9a-f]' * 64 + '.json')), [])

    def test_multiturn_budget_stops_before_next_request(self):
        self.settings['daily_stop_usd'] = 0.02
        action = copy.deepcopy(self.response)
        action['choices'][0]['message']['content'] = json.dumps(dict(action='search', query='flush'))
        action['usage'] = dict(total_tokens=1000000)
        self.request.side_effect = [action]
        with patch.object(ai_adapter, 'source_action', return_value=dict(matches=[])):
            with self.assertRaisesRegex(RuntimeError, 'budget exhausted'):
                self.diagnose()
        self.request.assert_called_once()
        self.assertEqual(self.ledger()['reservations'], {})

    def test_contract_rejects_missing_duplicate_or_extra_sections(self):
        self.assertEqual(ai_adapter.validate_text(DIAGNOSIS), DIAGNOSIS)
        for text in ['invalid', DIAGNOSIS + '\n# 修改建议\nagain', 'preface\n' + DIAGNOSIS,
                     DIAGNOSIS.replace('先增加进度观测，不直接修改RTL。', ''),
                     DIAGNOSIS + '\n# 其它部分\nextra', DIAGNOSIS.replace('sting-debug-v1', ''),
                     DIAGNOSIS.replace('pending_human_review', ''),
                     '[错误现象]\n事实\n[合理推断]\n未知\n[修改建议]\n待确认']:
            with self.assertRaises(ValueError):
                ai_adapter.validate_text(text)

    def test_every_section_is_required_nonempty_and_ordered(self):
        for section in ai_adapter.SECTIONS:
            heading = '# ' + section
            start = DIAGNOSIS.index(heading)
            end = DIAGNOSIS.find('\n# ', start + len(heading))
            end = len(DIAGNOSIS) if end < 0 else end
            with self.subTest(section=section), self.assertRaises(ValueError):
                ai_adapter.validate_text(DIAGNOSIS[:start] + heading + '\n' + DIAGNOSIS[end:])
        with self.assertRaises(ValueError):
            ai_adapter.validate_text(DIAGNOSIS.replace('# 错误现象', '# AI初步推理', 1).replace(
                '# AI初步推理\n未知', '# 错误现象\n未知', 1))

    def test_legacy_delivery_preserves_evidence_without_inventing_reasoning(self):
        legacy = ('# Bug 原因（波形和代码证据）\n原始波形分析，sting-debug-v1 pending_human_review。\n'
                  '# 如何修改\n原始修改建议。')
        with self.assertRaises(ValueError):
            ai_adapter.validate_text(legacy)
        text = ai_adapter.delivery_text(legacy)
        self.assertIn('不根据最终结论补造推理过程', text)
        self.assertIn('原始波形分析', text)
        self.assertIn('原始修改建议', text)
        self.assertEqual(ai_adapter.delivery_text(text), text)

    def test_single_trailing_del_does_not_discard_an_action_or_allow_extra_json(self):
        action = '{"action":"waveform","catalog":true}'
        self.assertEqual(ai_adapter.model_response(action + '\x7f\n'), action)
        for suffix in ['extra', '\x7fmore', action + '\x7f']:
            with self.assertRaises(ValueError):
                json.loads(ai_adapter.model_response(action + suffix))

    def test_action_noise_preserves_exact_nested_json(self):
        action = json.dumps(dict(action='waveform', signals=['top[3]'], window=dict(start=1, end=8),
                                 reason='检查带引号的 "} 和 { 字符'), ensure_ascii=False, indent=2)
        for suffix in (' smh?', ' Here?', ' fragment', '片段', '综合?', '\u2063', '\u2063?', '\ue61f?', 'ݟ?🤣?', '桜',
                       ' my output?only json.', '|im_end|assistant_thoughts? small.', '\x7f'):
            with self.subTest(suffix=suffix):
                self.assertEqual(ai_adapter.model_response(action + suffix), action)
        self.assertEqual(ai_adapter.model_response('我先核对输入。' + action + ' smh?'), action)
        self.assertEqual(ai_adapter.model_response('```json\n' + action + ' smh?\n```'), action)
        self.assertEqual(ai_adapter.model_response(DIAGNOSIS + ' smh?'), DIAGNOSIS + ' smh?')

    def test_action_noise_never_hides_another_value_or_truncation(self):
        action = '{"action":"read","path":"example"}'
        for extra in [action, '[]', '"word"', 'true', 'false', 'null', '-1', 'NaN', 'Infinity', '{',
                      ' smh?' + action, '\u2063' + action, '\n# 错误现象', ' xyz\n日志', ' ?' * 33]:
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                json.loads(ai_adapter.model_response(action + ' ' + extra))
        for broken in [action[:-1] + ' smh?', '{"action":} smh?', '{"query":"read"} smh?']:
            with self.assertRaises(ValueError):
                json.loads(ai_adapter.model_response(broken))

    def test_action_noise_does_not_consume_retry_or_pollute_history(self):
        reply = self.tool_reply('flush')
        content = reply['choices'][0]['message']['content']
        reply['choices'][0]['message']['content'] += ' smh?'
        self.request.side_effect = [reply, self.response]
        with patch.object(ai_adapter, 'source_action', return_value=dict(matches=[])) as tool:
            result = self.diagnose()
        tool.assert_called_once()
        self.assertEqual(self.request.call_count, 2)
        self.assertEqual(result['protocol_repairs'], [])
        self.assertEqual(json.loads(self.request.call_args.args[1])['messages'][-2]['content'], content)

    def test_action_noise_does_not_bypass_action_validation(self):
        invalid = dict(choices=[dict(message=dict(content='{"action":"unknown"} smh?'))])
        self.request.side_effect = [invalid, self.response]
        with patch.object(ai_adapter, 'tool_action') as tool:
            result = self.diagnose()
        tool.assert_not_called()
        self.assertEqual(result['protocol_repairs'][0]['error'], 'invalid source action')

    def test_multiline_markdown_diagnosis_and_fenced_action_are_accepted(self):
        text = DIAGNOSIS.replace('未知，现有证据不足。', 'one\ntwo\nthree\nfour\nfive\nsix\nseven')
        markdown = text.replace('# 错误现象', '## **错误现象**').replace(
            '# 修改建议', '**[修改建议]**')
        self.assertEqual(ai_adapter.validate_text('```markdown\n' + markdown + '\n```'), text)
        action = copy.deepcopy(self.response)
        action['choices'][0]['message']['content'] = '```json\n{"action":"search","query":"flush"}\n```'
        self.request.side_effect = [action, self.response]
        with patch.object(ai_adapter, 'source_action', return_value=dict(matches=[])) as tool:
            self.assertEqual(self.diagnose()['diagnosis'], DIAGNOSIS)
        tool.assert_called_once()

    def test_model_progress_sentence_does_not_discard_valid_tool_or_report(self):
        query = copy.deepcopy(self.response)
        query['choices'][0]['message']['content'] = (
            '我先核对输入。{"action":"search","query":"flush","reason":"核对冲刷"}')
        report = copy.deepcopy(self.response)
        report['choices'][0]['message']['content'] = '我会按 sting-debug 核对时序。' + DIAGNOSIS
        self.request.side_effect = [query, report]
        with patch.object(ai_adapter, 'source_action', return_value=dict(matches=[])) as tool:
            result = self.diagnose()
        self.assertEqual(result['diagnosis'], DIAGNOSIS)
        self.assertEqual(result['protocol_repairs'], [])
        tool.assert_called_once()
        for prefix in ['其他前言。', '我会核对。{"action":"log"}', '我先核对。\n# 额外标题\n继续调查。',
                       '我会核对。\n```text\n示例\n```\n继续调查。']:
            with self.assertRaises(ValueError):
                ai_adapter.validate_text(ai_adapter.model_response(prefix + DIAGNOSIS))

    def test_multisentence_progress_before_report_keeps_strict_validation(self):
        prefix = '我会核对提交与异常路径。' + '需要确认 `ROB` 和提交写入属于同一事务。' * 15 + '\n接下来检查源码。'
        for text in (DIAGNOSIS, '```markdown\n' + DIAGNOSIS + '\n```'):
            self.assertEqual(ai_adapter.model_response(prefix + text), DIAGNOSIS)
        for bad in (DIAGNOSIS.replace('# 修改建议', ''), DIAGNOSIS + '\n' + DIAGNOSIS,
                    DIAGNOSIS.replace('pending_human_review', '')):
            with self.assertRaises(ValueError):
                ai_adapter.validate_text(ai_adapter.model_response(prefix + bad))
        self.response['choices'][0]['message']['content'] = prefix + DIAGNOSIS
        self.assertEqual(self.diagnose()['diagnosis'], DIAGNOSIS)
        self.request.assert_called_once()

    def test_read_trailing_wrapper_only_removes_exact_suffix(self):
        action = json.dumps(dict(action='read', path='src/Alu.scala', line=165, end_line=260,
                                 reason='核对结果表达式'))
        self.assertEqual(ai_adapter.model_response(action + '"}'), action)
        for invalid in [action + '"}' + action, action + '"}extra', action[:-1]]:
            with self.assertRaises(ValueError):
                json.loads(ai_adapter.model_response(invalid))

    def test_assess_trailing_wrapper_does_not_enable_multiple_actions(self):
        action = '{"action":"assess","links":[]}'
        self.assertEqual(ai_adapter.model_response(action + '"}'), action)
        for invalid in [action + action, action + 'extra', '{"action":"read"}"}']:
            with self.assertRaises(ValueError):
                json.loads(ai_adapter.model_response(invalid))

    def test_invalid_format_retry_receives_correction_instead_of_identical_prompt(self):
        invalid = copy.deepcopy(self.response)
        invalid['choices'][0]['message']['content'] = 'Missing section, need source.'
        invalid['choices'][0]['finish_reason'] = 'length'
        self.request.side_effect = [invalid, self.response]
        self.assertEqual(self.diagnose()['diagnosis'], DIAGNOSIS)
        bodies = [json.loads(call.args[1]) for call in self.request.call_args_list]
        self.assertNotEqual(bodies[0]['messages'], bodies[1]['messages'])
        self.assertIn('未通过格式校验', bodies[1]['messages'][-1]['content'])
        self.assertEqual(bodies[1]['max_completion_tokens'], 8192)
        self.assertEqual(list((self.root / 'state').glob('*.failure.json')), [])

    def test_format_repair_keeps_source_and_waveform_tools_enabled(self):
        self.payload['replay'] = dict(status='captured')
        self.settings.update(source_rounds=1, waveform_rounds=1, evidence_rounds=0)
        invalid = copy.deepcopy(self.response)
        invalid['choices'][0]['message']['content'] = '先分析源码，再看波形。'
        source = copy.deepcopy(self.response)
        source['choices'][0]['message']['content'] = json.dumps(dict(action='read', path='src/Alu.scala',
            line=108, reason='核对运算正文'))
        wave = copy.deepcopy(self.response)
        wave['choices'][0]['message']['content'] = json.dumps(dict(action='waveform', signals=['TOP.result'],
            start=0, end=10, reason='读取结果数值'))
        self.request.side_effect = [invalid, source, wave, self.response]
        with patch.object(ai_adapter, 'tool_action', side_effect=[dict(source_identity=ai_adapter.MATCHED,
                sources=[dict(path='src/Alu.scala', first_line=108, text='108: result := input')]),
                dict(events=[dict(signal='TOP.result', tick=1, value='0')])]):
            result = self.diagnose()
        self.assertTrue(result['evidence_assessment']['mandatory_reads']['complete'])
        self.assertEqual(len(result['protocol_repairs']), 1)
        self.assertEqual([item['action']['action'] for item in result['tool_evidence']], ['read', 'waveform'])
        repair = json.loads(self.request.call_args_list[1].args[1])['messages'][-1]['content']
        self.assertIn('格式纠错不会关闭取证工具', repair)

    def test_zero_tool_report_is_incomplete_and_never_success_cached(self):
        self.payload['replay'] = dict(status='captured')
        self.settings.update(source_rounds=0, waveform_rounds=0, evidence_rounds=0)
        result = self.diagnose()
        self.assertEqual(result['status'], 'evidence_incomplete')
        self.assertIn('必须取证未完成', result['error'])
        self.assertFalse(result['evidence_assessment']['mandatory_reads']['complete'])
        self.assertTrue(result['evidence_cache'].endswith('.failure.json'))
        self.assertEqual(result['diagnosis'], DIAGNOSIS)
        self.diagnose()
        self.assertEqual(self.request.call_count, 2)

    def test_exhausted_invalid_output_is_redacted_bounded_and_not_success_cached(self):
        self.response['choices'][0]['message']['content'] = 'unit-test-secret\n' + 'invalid' * 4000
        self.response['choices'][0]['finish_reason'] = 'length'
        with self.assertRaisesRegex(RuntimeError, 'raw output saved'):
            self.diagnose()
        failures = list((self.root / 'state').glob('*.failure.json'))
        self.assertEqual(len(failures), 1)
        saved = json.loads(failures[0].read_text())
        self.assertNotIn('unit-test-secret', failures[0].read_text())
        self.assertLessEqual(len(saved['raw_output'].encode()), 16384)
        self.assertTrue(saved['raw_output_truncated'])
        self.assertEqual(saved['finish_reason'], 'length')
        self.assertEqual(saved['accounting']['charged_tokens'], 450)
        self.assertEqual(list((self.root / 'state').glob('[0-9a-f]' * 64 + '.json')), [])

    def test_fingerprint_lock_refuses_duplicate_request(self):
        def nested(*arguments):
            with self.assertRaisesRegex(RuntimeError, 'already being diagnosed'):
                self.diagnose()
            return self.response
        self.request.side_effect = nested
        self.diagnose()
        self.request.assert_called_once()

    def test_http_request_disables_socket_timeout_even_with_old_config(self):
        self.settings.update(timeout_seconds=1, request_timeout_seconds=1)
        with patch.object(ai_adapter.urllib.request, 'build_opener') as builder:
            response = builder.return_value.open.return_value.__enter__.return_value
            response.read.return_value = json.dumps(self.response).encode()
            result = self.original_request_completion(self.settings, b'{}', 'fixture-key')
        self.assertIsNone(builder.return_value.open.call_args.kwargs['timeout'])
        self.assertEqual(result, self.response)

    def test_invalid_settings_never_send(self):
        for key, value in [('retries', -1), ('max_completion_tokens', 0),
                           ('base_url', 'http://user:secret@host/v1'),
                           ('source_rounds', 4)]:
            settings = copy.deepcopy(self.settings)
            settings[key] = value
            with self.assertRaises(ValueError):
                ai_adapter.diagnose(self.payload, settings, self.root / 'state')
        self.request.assert_not_called()


if __name__ == '__main__':
    unittest.main()
