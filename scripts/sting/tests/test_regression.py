import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import debug
import regression


def executable_elf(payload=b'\x13\x00\x00\x00', memory_size=32, physical=0x80000000):
    header = struct.pack('<16sHHIQQQIHHHHHH', b'\x7fELF\x02\x01\x01' + b'\x00' * 9,
                         2, 243, 1, physical, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    segment = struct.pack('<IIQQQQQQ', 1, 5, 4096, physical, physical, len(payload), memory_size, 4096)
    return header + segment + b'\x00' * (4096 - len(header) - len(segment)) + payload


def temporary_debug_skill(root):
    # Exercise the real skill loader and checkpoint hash without a user's Codex installation.
    skill = root / 'SKILL.md'
    skill.write_text('STING test rules for sting-debug-v1\n')
    return patch.dict(os.environ, STING_DEBUG_SKILL=str(skill))


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sting-test-')
        self.root = Path(self.temporary.name)
        self.config = regression.load_config(ROOT / 'config.json')
        self.config['simulation'] = dict(backend='verilator', threads=1)
        self.config['ai']['enabled'] = False
        self.config['scheduling']['history_summaries'] = []
        self.config['paths'] = {key: str(self.root / key) for key in self.config['paths']}
        self.corpus = self.root / 'corpus'
        self.corpus.mkdir()
        self.hostname = __import__('socket').gethostname()
        self.config['servers'] = [dict(name=self.hostname, kind='epyc', labels=['self-hosted', 'epyc', self.hostname])]
        self.config['resources'].update(numa=False, minimum_disk_free_gib=0, memory_reserve_gib=0,
                                        sample_seconds=0.01, admission_timeout_seconds=0.2)
        self.config['execution'].update(retries=0, timeout_seconds=2, max_log_mib=1,
                                        max_decoded_mib=1, memory_bytes=1024 * 1024)
        self.emulator = self.root / 'emu'
        self.write_emu("print('HIT GOOD TRAP')")
        (self.root / 'nemu').write_bytes(b'mock reference')
        self.cpu = min(os.sched_getaffinity(0))
        self.slot = dict(cpu=self.cpu, node=0, socket='0', core=str(self.cpu))
        regression.STOP.clear()
        self.skill = temporary_debug_skill(self.root)
        self.skill.start()

    def tearDown(self):
        self.skill.stop()
        regression.STOP.clear()
        self.temporary.cleanup()

    def test_debug_skill_required_only_for_enabled_ai_with_groups(self):
        groups = [dict(fingerprint='example', members=['case'])]
        with patch.dict(os.environ, STING_DEBUG_SKILL=str(self.root / 'missing.md')):
            result = regression.analyze_groups(self.root, self.config, groups, (), 1)
            self.assertIn('AI 诊断未启用', result[0]['diagnosis'])
            self.config['ai']['enabled'] = True
            self.assertEqual(regression.analyze_groups(self.root, self.config, [], (), 1), [])
            with self.assertRaisesRegex(RuntimeError, 'cannot load STING debug skill'):
                regression.analyze_groups(self.root, self.config, groups, (), 1)

    def test_live_reports_visible_before_parallel_ai_finishes_and_reused_on_resume(self):
        state = self.root / '.sting'
        worker = state / 'worker'
        worker.mkdir(parents=True)
        records = [dict(id=key, path=key + '.elf', status='failed', evidence=key) for key in ('slow', 'fast')]
        (worker / 'records.jsonl').write_text(''.join(json.dumps(record) + '\n' for record in records))
        groups = [dict(fingerprint=r['id'], members=[r['id']]) for r in records]
        adapter = self.root / 'adapter.py'
        adapter.write_text("""
import json, sys, time
from pathlib import Path
root = Path(__file__).parent
key = json.load(sys.stdin)['group']['fingerprint']
if key == 'slow':
    deadline = time.monotonic() + 8
    while '已发布 1/2' not in (root / 'README.md').read_text():
        assert time.monotonic() < deadline
        time.sleep(0.02)
    case = root / 'failures/fast'
    assert (case / 'waveform.fst').read_bytes() == b'fast wave'
    assert (case / 'analysis.md').is_file() and (case / 'evidence.json').is_file()
    assert not (root / 'failures/slow').exists()
    assert not (root / '.sting/diagnosis.json').exists()
    (root / 'observed').touch()
print('# 错误现象\\n' + key + '\\n# AI初步推理\\n待核实。\\n# 结合波形的深度分析\\n待复核。'
      '\\n# 修改建议\\n待复核。\\n# 其它信息\\nsting-debug-v1 pending_human_review。')
""")
        wave = self.root / 'fast.fst'
        wave.write_bytes(b'fast wave')
        replay = dict(fast=dict(case_id='fast', same_difference=True, waveform=dict(
            format='fst', path=str(wave), bytes=wave.stat().st_size, sha256=regression.digest(wave))))
        self.config['ai'].update(enabled=True, command=[sys.executable, str(adapter)])
        self.config['execution']['crosscheck_diff'] = False
        with patch.object(regression, 'diagnosis_groups', return_value=(self.config, groups)), \
                patch.object(debug, 'collect', return_value=replay):
            self.assertEqual(regression.diagnose(self.root, ai_slots=2), 0)
            self.assertTrue((self.root / 'observed').exists())
            (self.root / 'failures/fast/analysis.md').unlink()
            with patch.object(regression, 'adapter_environment', side_effect=AssertionError('unexpected retry')):
                self.assertEqual(regression.diagnose(self.root, ai_slots=1), 0)
        self.assertTrue((self.root / 'failures/fast/analysis.md').is_file())
        index = (self.root / 'README.md').read_text()
        self.assertNotIn('诊断进行中', index)
        self.assertLess(index.index('slow.elf'), index.index('fast.elf'))
        self.assertEqual(regression.load(state / 'diagnosis.json')['delivery']['nonpass_count'], 2)

    def test_enabled_replay_expands_group_to_cases_and_fails_incomplete_delivery(self):
        self.cases(2)
        self.write_emu("print('s6 different at pc = 0x80000000, right = 0x40, wrong = 0x20'); raise SystemExit(1)")
        directory = self.planned()
        self.assertEqual(self.run_mock(directory), 0)
        regression.summarize(directory)
        override = self.root / 'replay.json'
        regression.write_json(override, dict(replay=dict(enabled=True)))
        with patch.object(debug, 'collect', return_value={}):
            self.assertEqual(regression.diagnose(directory, replay_config=override), 1)
        report = regression.load(directory / 'diagnosis.json')
        self.addCleanup(shutil.rmtree, report['delivery']['root'], ignore_errors=True)
        self.assertEqual(len(report['groups']), 2)
        self.assertTrue(all(item['scope'] == 'case' for item in report['groups']))
        self.assertEqual(report['delivery']['nonpass_count'], 2)
        self.assertFalse(report['delivery']['complete'])

    def write_emu(self, body):
        self.emulator.write_text('#!/usr/bin/env python3\n' +
                                 repr('Commit SHA is: ' + self.config['dut']['commit'][:10] + ', dirty: 0') +
                                 '\n' + body + '\n')
        self.emulator.chmod(0o755)

    def cases(self, count=3):
        for index in range(count):
            (self.corpus / f'{index:04d}.elf').write_bytes(executable_elf(payload=b'x' * (index + 1)))

    def planned(self, identifier='test'):
        return regression.plan(copy.deepcopy(self.config), identifier)

    def run_mock(self, directory):
        snapshot = dict(slots=[self.slot], cgroups=[])
        original = regression.read
        with patch.object(regression, 'admit', return_value=snapshot), \
                patch.object(regression, 'read', wraps=regression.read) as reader:
            reader.side_effect = lambda path, default='': 'EPYC' if path == '/proc/cpuinfo' else original(path, default)
            return regression.run(directory, self.hostname)

    def calibration(self):
        path = self.root / 'calibration.json'
        regression.write_json(path, dict(ok=True, total=100, selection='random', extrapolation_eligible=True,
                                         server_slots={s['name']: 2 for s in self.config['servers']},
                                         instructions_per_slot_second=910500, concurrency_utilization=1,
                                         instruction_counted_cases=100, total_instructions=91050000, slot_seconds=100,
                                         dut=self.config['dut'], artifacts=regression.artifact_info(self.config)))
        self.config['batch']['calibration_summary'] = str(path)
        return path

    def test_elf_validation_conversion_and_bss(self):
        path = self.corpus / 'sample.elf'
        path.write_bytes(executable_elf())
        info = regression.elf_layout(path, 0x80000000, 4096)
        self.assertEqual(info['entry'], 0x80000000)
        output = self.root / 'image.bin'
        regression.convert_elf(path, output, 0x80000000, 4096)
        self.assertEqual(output.read_bytes(), b'\x13\x00\x00\x00' + b'\x00' * 28)
        with self.assertRaises(FileExistsError):
            regression.convert_elf(path, output, 0x80000000, 4096)

    def test_invalid_elf_ranges_and_truncation(self):
        path = self.corpus / 'invalid.elf'
        for data in [b'bad', executable_elf()[:-1], executable_elf(memory_size=1),
                     executable_elf(physical=0x70000000)]:
            path.write_bytes(data)
            with self.assertRaises(regression.InputError):
                regression.elf_layout(path, 0x80000000, 4096)

    @unittest.skipUnless(shutil.which('zstd') or importlib.util.find_spec('zstandard'), 'no Zstd decoder')
    def test_zstd_validation_and_expansion_limit(self):
        import subprocess
        data = executable_elf()
        if shutil.which('zstd'):
            compressed = subprocess.check_output(['zstd', '-c'], input=data)
        else:
            import zstandard
            compressed = zstandard.ZstdCompressor().compress(data)
        path = self.corpus / 'test.elf.zst'
        path.write_bytes(compressed)
        with regression.decoded_elf(path, self.root, 1024 * 1024) as decoded:
            self.assertEqual(decoded.read_bytes(), data)
        with self.assertRaises(regression.InputError), regression.decoded_elf(path, self.root, 128):
            pass
        def refuse_write(additional):
            raise RuntimeError('disk guard')
        with self.assertRaisesRegex(RuntimeError, 'disk guard'), regression.decoded_elf(path, self.root, 1024 * 1024,
                                                                            guard=refuse_write):
            pass
        path.write_bytes(compressed[:8])
        with self.assertRaises(regression.InputError), regression.decoded_elf(path, self.root, 1024 * 1024) as decoded:
            regression.elf_layout(decoded, 0x80000000, 4096)

    def test_selection_smallest_random_and_presets(self):
        self.cases(30)
        entries = regression.inventory_entries(self.config)
        smallest = regression.preset(self.config, 'pilot10')
        chosen = regression.select(smallest, entries)
        self.assertEqual([entry['path'] for entry in chosen], [f'{index:04d}.elf' for index in range(10)])
        random_config = copy.deepcopy(self.config)
        random_config['execution'].update(selection='random', selection_seed=1, limit=20)
        self.assertEqual(regression.select(random_config, entries), regression.select(random_config, entries))
        self.assertEqual(len({entry['id'] for entry in regression.select(random_config, entries)}), 20)
        with self.assertRaises(ValueError):
            regression.preset(self.config, 'pilot20')

    def test_plan_shards_partition_and_freeze(self):
        self.cases(9)
        self.config['servers'].append(dict(name='second', kind='epyc', labels=['self-hosted', 'epyc', 'second']))
        directory = self.planned()
        _, manifest = regression.verify(directory)
        shards = [regression.load(path) for path in (directory / 'shards').glob('*.json')]
        self.assertEqual(sorted(entry['id'] for shard in shards for entry in shard), sorted(entry['id'] for entry in manifest))
        self.assertLessEqual(abs(len(shards[0]) - len(shards[1])), 1)
        with self.assertRaises(FileExistsError):
            self.planned()
        (directory / 'manifest.json').write_text('[]')
        with self.assertRaises(RuntimeError):
            regression.verify(directory)

    def test_full_mock_run_and_reconciliation(self):
        self.cases()
        directory = self.planned()
        self.assertEqual(self.run_mock(directory), 0)
        result = regression.summarize(directory)
        self.assertTrue(result['ok'])
        self.assertEqual(result['passed'], 3)
        self.assertEqual(regression.diagnose(directory), 0)
        with self.assertRaises(FileExistsError):
            self.run_mock(directory)

    def test_missing_worker_does_not_mask_invalid_records(self):
        self.cases(4)
        self.config['servers'].append(dict(name='second', kind='epyc', labels=['self-hosted', 'epyc', 'second']))
        directory = self.planned()
        self.assertEqual(self.run_mock(directory), 0)
        result = regression.summarize(directory)
        self.assertEqual(result['worker_errors'], ['second'])
        self.assertEqual(debug.count_summary(directory, 'success', batch=result, missing=['second']), 'partial')
        records = directory / self.hostname / 'records.jsonl'
        records.write_text(records.read_text() * 2)
        result = regression.summarize(directory)
        self.assertEqual(debug.count_summary(directory, 'success', batch=result, missing=['second']), 'failure')

    def test_static_shard_self_checks_before_diagnosis(self):
        self.cases(1)
        self.config['execution']['crosscheck_diff'] = True
        self.write_emu("import sys\nif '--diff' in sys.argv: print('DiffTest mismatch'); sys.exit(1)\n"
                       "assert '--no-diff' in sys.argv\nprint('HIT GOOD TRAP')")
        directory = self.planned()
        self.assertEqual(self.run_mock(directory), 0)
        result = regression.summarize(directory)
        self.assertEqual(result['failed'], 1)
        self.assertEqual(result['case_metrics'][0]['no_diff']['status'], 'pass')
        with patch.object(regression, 'no_diff_case', side_effect=AssertionError('duplicate self-check')):
            checks = regression.crosscheck_failures(directory, self.config, 1)
        self.assertEqual(checks[result['case_metrics'][0]['id']]['status'], 'pass')

    def test_no_good_trap_is_failure_and_deduplicated(self):
        self.write_emu("print('difftest mismatch at PC=0x80000000')")
        self.cases()
        directory = self.planned()
        self.run_mock(directory)
        result = regression.summarize(directory)
        self.assertFalse(result['ok'])
        self.assertEqual(result['failed'], 3)
        self.assertEqual(len(result['groups']), 1)
        self.assertEqual(regression.diagnose(directory), 0)
        diagnosis = regression.load(directory / 'diagnosis.json')
        self.assertEqual(diagnosis['status'], 'pending_human_review')

    def test_nonzero_good_trap_is_failure(self):
        self.write_emu("print('HIT GOOD TRAP')\nraise SystemExit(1)")
        self.cases(1)
        directory = self.planned()
        self.run_mock(directory)
        self.assertFalse(regression.summarize(directory)['ok'])

    def test_compact_failure_keeps_evidence_counters_and_bounded_log(self):
        self.write_emu("print('BEGIN')\nprint('x' * 100000)\n"
                       "print('Core-0 instrCnt = 1234, cycleCnt = 100')\n"
                       "print('difftest mismatch: pc=0x80001234 dut=1 ref=2')")
        self.cases(1)
        directory = self.planned()
        self.run_mock(directory)
        record = json.loads((directory / self.hostname / 'records.jsonl').read_text())
        attempt = record['attempts'][0]
        log_path = Path(attempt['log_path'])
        self.assertEqual(log_path.stat().st_size, 65536)
        self.assertTrue(attempt['log_truncated'])
        self.assertEqual(regression.digest(log_path), attempt['log_sha256'])
        self.assertNotEqual(attempt['log_sha256'], attempt['original_log_sha256'])
        self.assertIn('BEGIN', log_path.read_text())
        self.assertIn('pc=0x80001234', log_path.read_text())
        self.assertIn('pc=0x80001234', record['evidence'])
        self.assertEqual(record['category'], '待确认（Difftest 差异）')
        self.assertEqual(attempt['evidence'], '')
        self.assertTrue(attempt['evidence_in_result'])
        self.assertFalse(Path(attempt['telemetry_path']).exists())
        self.assertGreater(attempt['samples'], 0)
        self.assertEqual(regression.summarize(directory)['total_instructions'], 1234)

    def test_compact_pass_keeps_validation_marker_without_logs(self):
        self.write_emu("print('x' * 100000)\nprint('HIT GOOD TRAP')")
        self.cases(1)
        directory = self.planned()
        self.run_mock(directory)
        record = json.loads((directory / self.hostname / 'records.jsonl').read_text())
        self.assertEqual(record['evidence'], 'HIT GOOD TRAP')
        self.assertEqual(record['attempts'][0]['evidence'], 'HIT GOOD TRAP')
        self.assertFalse(Path(record['attempts'][0]['log_path']).exists())
        self.assertTrue(regression.summarize(directory)['ok'])

    def test_compact_retention_validates_limit(self):
        self.config['staging']['failure_log_bytes'] = 1024
        with self.assertRaisesRegex(ValueError, 'failure_log_bytes'):
            regression.validate(self.config)

    def test_timeout_and_log_limit(self):
        self.cases(1)
        for index, body in enumerate(["import time\ntime.sleep(5)", "print('x' * 500000)"]):
            self.write_emu(body)
            self.config['execution'].update(timeout_seconds=0.2, max_log_mib=0.01, retries=1)
            directory = self.planned(f'bounded-{index}')
            self.run_mock(directory)
            record = json.loads((directory / self.hostname / 'records.jsonl').read_text())
            self.assertEqual(record['status'], ['timeout', 'log_limit'][index])
            self.assertEqual(len(record['attempts']), [1, 2][index])

    def test_failed_case_is_not_retried_and_next_case_runs(self):
        self.write_emu("from pathlib import Path\np = Path('attempted')\n"
                       "print('HIT GOOD TRAP' if p.exists() else 'difftest mismatch')\np.touch()")
        self.config['execution']['retries'] = 1
        self.cases(2)
        directory = self.planned()
        self.run_mock(directory)
        records = [json.loads(line) for line in
                   (directory / self.hostname / 'records.jsonl').read_text().splitlines()]
        self.assertEqual(len(records), 2)
        for record in records:
            self.assertEqual(record['status'], 'failed')
            self.assertEqual(record['category'], '待确认（Difftest 差异）')
            self.assertEqual(len(record['attempts']), 1)
        self.assertFalse(regression.summarize(directory)['ok'])

    def test_changed_inputs_artifacts_duplicates_and_missing(self):
        self.cases(1)
        directory = self.planned()
        self.assertFalse(regression.summarize(directory)['ok'])
        self.run_mock(directory)
        records = directory / self.hostname / 'records.jsonl'
        records.write_text(records.read_text() * 2)
        self.assertFalse(regression.summarize(directory)['ok'])
        self.emulator.write_text('changed')
        with self.assertRaises(RuntimeError):
            regression.verify(directory, artifacts=True)
        (self.corpus / '0000.elf').write_bytes(b'changed')
        with self.assertRaises(regression.InputError):
            regression.verify(directory, inputs=True)

    def test_bad_elf_is_input_error(self):
        (self.corpus / 'invalid.elf').write_bytes(b'bad')
        directory = self.planned()
        self.run_mock(directory)
        result = regression.summarize(directory)
        self.assertEqual(result['input_errors'], 1)
        self.assertFalse(result['ok'])

    def test_resource_and_cgroup_policy(self):
        self.assertEqual(regression.cpu_set('0-2,5,8-9'), {0, 1, 2, 5, 8, 9})
        self.config['resources']['idle_core_max_utilization'] = 1.1
        with self.assertRaises(ValueError):
            regression.validate(self.config)
        self.config['resources']['idle_core_max_utilization'] = 0.15
        with patch.object(regression, 'filesystem_type', return_value='nfs4'):
            with self.assertRaises(RuntimeError):
                regression.local_scratch(self.root, 0)
        settings = copy.deepcopy(self.config['resources'])
        settings['require_cgroup'] = True
        with self.assertRaises(RuntimeError):
            regression.CaseCgroup(settings, 'case')
        with regression.HostLock(self.root):
            with self.assertRaises(RuntimeError), regression.HostLock(self.root):
                pass

    def test_multicore_case_uses_full_affinity_and_records_it(self):
        cpus = sorted(os.sched_getaffinity(0))[:2]
        if len(cpus) < 2:
            self.skipTest('requires two available CPUs')
        self.config['simulation']['threads'] = 2
        self.slot['cpus'] = cpus
        self.write_emu(f"import os\nassert os.sched_getaffinity(0) == {set(cpus)!r}\nprint('HIT GOOD TRAP')")
        self.cases(1)
        with patch.object(regression, 'inspect_binary', return_value=dict(
                threads=2, detection='mock binary')):
            directory = self.planned('multicore')
        self.assertEqual(self.run_mock(directory), 0)
        record = json.loads((directory / self.hostname / 'records.jsonl').read_text())
        self.assertEqual(record['cpus'], cpus)
        self.assertEqual(record['simulation']['threads'], 2)
        self.assertIn(','.join(map(str, cpus)), record['attempts'][0]['command'])
        summary = regression.summarize(directory)
        self.assertEqual(summary['case_metrics'][0]['cpus'], cpus)

    def test_batch_partition_and_calibration_gate(self):
        self.cases(11)
        self.config['batch'].update(expected_full_cases=11, seconds_per_case=1, job_hours=0.1)
        self.config['execution']['timeout_seconds'] = 1
        with self.assertRaises(ValueError):
            regression.prepare_batches(self.config, 'full')
        self.config['deployment']['pilot100_accepted'] = True
        self.calibration()
        root = regression.prepare_batches(self.config, 'full')
        state = regression.load(root / 'batches.json')
        selected = [entry['id'] for item in state['batches']
                    for entry in regression.load(Path(item['run_dir']) / 'manifest.json')]
        self.assertEqual(len(selected), 11)
        self.assertEqual(len(set(selected)), 11)
        regression.current_batch(root, 0, self.config['paths']['results'])
        with self.assertRaises((ValueError, OSError)):
            regression.current_batch(root, 1, self.config['paths']['results'])
        self.assertFalse(regression.aggregate_batches(root)['ok'])
        previous = Path(state['batches'][0]['run_dir']) / 'summary.json'
        summary = dict(total=2, passed=1, failed=1, input_errors=0, errors=[], missing=0, infrastructure_errors=0, ok=False)
        regression.write_json(previous, summary)
        regression.current_batch(root, 1, self.config['paths']['results'], ci=True)
        with self.assertRaises(ValueError):
            regression.current_batch(root, 1, self.config['paths']['results'])
        for changes in (dict(infrastructure_errors=1), dict(missing=1), dict(errors=['invalid']), dict(passed=0)):
            regression.write_json(previous, dict(summary, **changes))
            with self.assertRaises(ValueError):
                regression.current_batch(root, 1, self.config['paths']['results'], ci=True)

    def test_resource_admission_avoids_busy_smt_and_honors_quotas(self):
        self.config['paths']['scratch'] = str(self.root)
        self.config['resources'].update(memory_gib_per_test=1)
        group = dict(path='/fake', writable=False, values={
            'cpu.max': '400000 100000', 'memory.max': str(2 * regression.GIB),
            'memory.current': str(regression.GIB), 'cpuset.cpus.effective': '0-7',
            'cpuset.mems.effective': '0'})
        def fake_read(path, default=''):
            path = str(path)
            if path == '/proc/meminfo':
                return 'MemAvailable: 100000000 kB'
            if path.endswith('/physical_package_id'):
                return '0'
            if path.endswith('/core_id'):
                return str(int(path.split('/cpu')[-1].split('/')[0]) % 4)
            return default
        with patch.object(regression, 'cgroup_snapshot', return_value=[group]), \
                patch.object(regression.os, 'sched_getaffinity', return_value=set(range(8))), \
                patch.object(regression, 'utilization', return_value={cpu: (0.6 if cpu == 4 else 0) for cpu in range(8)}), \
                patch.object(regression, 'read', side_effect=fake_read), \
                patch.object(Path, 'glob', return_value=[Path('node0')]):
            result = regression.admit(self.config)
            self.assertEqual(len(result['slots']), 1)
            self.assertNotIn(result['slots'][0]['cpu'], [0, 4])
            self.assertEqual(result['effective_cpu_capacity'], 4)
            group['values']['cpu.max'] = '100000 100000'
            with self.assertRaises(RuntimeError):
                regression.admit(self.config)

    def test_memory_limit_terminates_mock(self):
        self.write_emu("import time\ntime.sleep(5)")
        self.cases(1)
        directory = self.planned()
        with patch.object(regression, 'rss_tree', return_value=100 * regression.GIB):
            self.run_mock(directory)
        record = json.loads((directory / self.hostname / 'records.jsonl').read_text())
        self.assertEqual(record['status'], 'memory_limit')

    def test_manifest_change_writes_failing_report(self):
        self.cases(1)
        directory = self.planned()
        (directory / 'manifest.json').write_text('[]')
        self.assertFalse(regression.summarize(directory)['ok'])
        self.assertIn('FAIL', (directory / 'report.md').read_text())

    def test_parallel_ai_bounds_workers_and_retries_only_failed_cases(self):
        adapter = self.root / 'adapter.py'
        adapter.write_text("""
import json, sys, time
from pathlib import Path
root = Path(__file__).parent
key = json.load(sys.stdin)['group']['fingerprint']
with (root / 'calls').open('a') as log:
    print(key, file=log)
if key == 'first':
    # Only the second slot can reach the third case while this slot is blocked.
    deadline = time.monotonic() + 5
    while not (root / 'third').exists():
        assert time.monotonic() < deadline
        time.sleep(0.01)
if key == 'second' and not (root / 'retry').exists():
    print('invalid response')
    sys.exit(1)
if key == 'third':
    (root / 'third').touch()
print('# 错误现象\\n' + key + '\\n# AI初步推理\\n证据不足。\\n# 结合波形的深度分析\\n未提供波形。'
      '\\n# 修改建议\\n核验后决定。\\n# 其它信息\\nsting-debug-v1 pending_human_review。')
""")
        self.config['ai'].update(enabled=True, command=[sys.executable, str(adapter)])
        labels = ['first', 'second', 'third']
        groups = [dict(fingerprint=label, members=[label]) for label in labels]
        with patch.object(regression, 'report_progress', wraps=regression.report_progress) as progress:
            result = regression.analyze_groups(self.root, self.config, groups, (), 2)
        self.assertEqual([item['fingerprint'] for item in result], labels)
        self.assertIn('first', result[0]['diagnosis'])
        self.assertIn('error', result[1])
        self.assertIn('third', result[2]['diagnosis'])
        snapshots = [call.kwargs for call in progress.call_args_list]
        self.assertEqual(max(row['active'] for row in snapshots), 2)
        self.assertTrue(any(row['failed'] == 1 and [r['case'] for r in row['running']] == ['first', 'third']
                            for row in snapshots))
        self.assertEqual(len(list((self.root / 'diagnosis-checkpoints').glob('*.json'))), 2)
        (self.root / 'retry').touch()
        with patch.object(regression, 'report_progress', wraps=regression.report_progress) as progress:
            retried = regression.analyze_groups(self.root, self.config, groups, (), 1)
        self.assertTrue(all('error' not in item for item in retried))
        self.assertEqual(max(call.kwargs['active'] for call in progress.call_args_list), 1)
        self.assertCountEqual((self.root / 'calls').read_text().splitlines(), labels + ['second'])

    def test_parallel_ai_cancel_skips_pending_adapters_and_preserves_order(self):
        self.config['ai']['enabled'] = True
        groups = [dict(fingerprint=str(i), members=[i]) for i in range(3)]
        regression.STOP.set()
        with patch.object(regression.subprocess, 'Popen') as launch:
            result = regression.analyze_groups(self.root, self.config, groups, (), 2)
        launch.assert_not_called()
        self.assertEqual([item['members'] for item in result], [[0], [1], [2]])
        self.assertTrue(all('interrupted' in item['error'] for item in result))

    def test_adapter_contract_and_rejection(self):
        self.write_emu("print('difftest mismatch')")
        self.cases(1)
        self.config['ai'].update(enabled=True, command=[sys.executable, '-c',
            "import json,sys; data=json.load(sys.stdin); assert len(data['contract']['sections']) == 5; "
            "assert data['contract']['version'] == 'sting-debug-v1'; "
            "print('# 错误现象\\n回归失败。\\n# AI初步推理\\n证据不足。"
            "\\n# 结合波形的深度分析\\n未提供波形。\\n# 修改建议\\n人工核验后决定。"
            "\\n# 其它信息\\nsting-debug-v1 pending_human_review。'); "
            "print(json.dumps(dict(trace='x'*9000, evidence_assessment=dict("
            "waveform_inspected=True, matched_source_inspected=True))), file=sys.stderr)"])
        directory = self.planned('valid-adapter')
        self.run_mock(directory)
        regression.summarize(directory)
        regression.write_json(directory / 'auto-diagnosis.json', dict(status='failed'))
        self.assertEqual(regression.diagnose(directory), 0)
        report = regression.load(directory / 'diagnosis.json')
        self.assertEqual(report['summary']['generated'], 1)
        self.assertEqual(report['summary']['request_failed'], 0)
        self.assertEqual(regression.load(directory / 'auto-diagnosis.json')['status'], 'completed')
        self.assertGreater(len(report['groups'][0]['adapter_metadata']), 4096)
        self.assertTrue(report['groups'][0]['evidence_assessment']['waveform_inspected'])
        self.assertTrue(report['groups'][0]['evidence_assessment']['matched_source_inspected'])
        self.config['ai']['command'] = [sys.executable, '-c', "print('invalid diagnosis')"]
        directory = self.planned('invalid-adapter')
        self.run_mock(directory)
        regression.summarize(directory)
        self.assertEqual(regression.diagnose(directory), 1)

    def test_profiled_adapter_declared_success_without_reads_is_rejected_but_text_is_kept(self):
        self.write_emu("print('difftest mismatch')")
        self.cases(1)
        text = ('# 错误现象\n回归失败。\n# AI初步推理\n证据不足。\n# 结合波形的深度分析\n未读取。'
                '\n# 修改建议\n待取证。\n# 其它信息\nsting-debug-v1 pending_human_review。')
        self.config['ai'].update(enabled=True, command=[sys.executable, '-c',
            'import sys,json; print(' + repr(text) + '); print(json.dumps(dict(evidence_assessment=dict('
            'waveform_inspected=True, matched_source_inspected=True))),file=sys.stderr)'])
        directory = self.planned('mandatory-adapter')
        self.run_mock(directory)
        regression.summarize(directory)
        config, groups = regression.diagnosis_groups(directory)
        config['simulation']['build_profile'] = 'sealed-profile.json'
        with patch.object(debug, 'collect', return_value={}), \
                patch.object(regression, 'diagnosis_groups', return_value=(config, groups)):
            self.assertEqual(regression.diagnose(directory), 1)
        report = regression.load(directory / 'diagnosis.json')
        self.assertIn('必须取证未完成', report['groups'][0]['error'])
        self.assertEqual(report['groups'][0]['diagnosis'], text)
        self.assertFalse(report['groups'][0]['evidence_assessment']['matched_source_inspected'])
        self.assertFalse(report['groups'][0]['evidence_assessment']['waveform_inspected'])

    def test_request_failure_is_not_replaced_by_missing_source_consequence(self):
        self.write_emu("print('difftest mismatch')")
        self.cases(1)
        message = 'AI request failed after configured attempts: timeout'
        self.config['ai'].update(enabled=True, command=[sys.executable, '-c',
            'import sys,json; print(json.dumps(dict(error=' + repr(message) + ')),file=sys.stderr); sys.exit(1)'])
        directory = self.planned('request-failed-adapter')
        self.run_mock(directory)
        regression.summarize(directory)
        config, groups = regression.diagnosis_groups(directory)
        config['simulation']['build_profile'] = 'sealed-profile.json'
        with patch.object(debug, 'collect', return_value={}), \
                patch.object(regression, 'diagnosis_groups', return_value=(config, groups)):
            self.assertEqual(regression.diagnose(directory), 1)
        error = regression.load(directory / 'diagnosis.json')['groups'][0]['error']
        self.assertTrue(error.startswith(message))
        self.assertIn('必须取证未完成', error)

    def test_batch_bounds_skewed_shards(self):
        self.cases(8)
        (self.corpus / '0000.elf').write_bytes(executable_elf() + b'\x00' * 100000)
        self.config['servers'].append(dict(name='second-epyc', kind='epyc',
                                           labels=['self-hosted', 'epyc', 'second-epyc']))
        self.config['deployment']['pilot100_accepted'] = True
        self.calibration()
        self.config['batch'].update(expected_full_cases=8, seconds_per_case=1, job_hours=0.1)
        self.config['execution']['timeout_seconds'] = 1
        root = regression.prepare_batches(self.config, 'skewed')
        state = regression.load(root / 'batches.json')
        self.assertEqual(state['max_cases_per_server'], 8)
        observed = []
        for item in state['batches']:
            directory = Path(item['run_dir'])
            regression.verify(directory)
            for server in self.config['servers']:
                shard = regression.load(directory / 'shards' / (server['name'] + '.json'))
                self.assertLessEqual(len(shard), state['max_cases_per_server'])
                observed.extend(entry['id'] for entry in shard)
        expected = [entry['id'] for entry in regression.inventory_entries(self.config)]
        self.assertCountEqual(observed, expected)
        with self.assertRaisesRegex(ValueError, 'per-server batch capacity'):
            regression.plan(self.config, 'too-large', max_cases_per_server=1)
        self.assertFalse((Path(self.config['paths']['results']) / 'too-large').exists())

    def test_batch_cli_keeps_subcommand_and_action_separate(self):
        for action in ('prepare', 'current', 'aggregate'):
            argv = ['regression.py', 'batch', action, '--config', 'test.json']
            with self.subTest(action=action), patch.object(sys, 'argv', argv), \
                    patch.object(regression, 'batch_command', return_value=0) as command:
                self.assertEqual(regression.main(), 0)
                self.assertEqual(command.call_args.args[0].batch_action, action)

    def test_ci_plans_use_shared_results_without_changing_local_runs(self):
        self.cases(10)
        self.config['deployment']['pilot100_accepted'] = True
        self.config['batch']['expected_full_cases'] = 10
        self.calibration()
        shared = self.root / 'shared'
        path = self.root / 'config.json'
        regression.write_json(path, dict(self.config, ci=dict(results=str(shared))))
        for mode, relative in [('pilot10', 'pilot10-42-2'), ('full', 'full-42-2/batch-00000')]:
            with self.subTest(mode=mode), patch.object(debug, 'DEPLOYMENT', path), \
                    patch.object(debug, 'ci_output') as output, \
                    patch.dict(os.environ, STING_MODE=mode, STING_BATCH_ROOT='', STING_BATCH_INDEX='0',
                               GITHUB_RUN_ID='42', GITHUB_RUN_ATTEMPT='2'):
                self.assertEqual(debug.static_ci('plan'), 0)
                values = dict(call.args for call in output.call_args_list)
                self.assertEqual(Path(values['run_dir']), shared / relative)
                self.assertEqual(values['matrix']['include'][0]['run_dir'], values['run_dir'])
                self.assertNotIn('ci', regression.load(shared / relative / 'config.json'))
        self.assertEqual(regression.load_config(path)['paths'], self.config['paths'])
        self.assertFalse(Path(self.config['paths']['results']).exists())

    def test_static_ci_retains_failure_log_in_shared_run_directory(self):
        self.cases(1)
        self.write_emu("print('mismatch original evidence'); raise SystemExit(1)")
        path = self.root / 'config.json'
        shared = self.root / 'shared'
        regression.write_json(path, dict(self.config, ci=dict(results=str(shared))))
        directory = regression.plan(regression.load_config(path, ci_results=True), 'pilot')
        self.assertEqual(self.run_mock(directory), 0)
        record = json.loads((directory / self.hostname / 'records.jsonl').read_text())
        log = Path(record['attempts'][0]['log_path'])
        self.assertTrue(log.is_relative_to(shared / 'pilot'))
        self.assertIn('mismatch original evidence', log.read_text())

    def test_automatic_batch_continuation_dispatch(self):
        self.cases(6)
        self.config['deployment']['pilot100_accepted'] = True
        self.calibration()
        self.config['batch'].update(expected_full_cases=6, seconds_per_case=1, job_hours=0.05)
        self.config['execution']['timeout_seconds'] = 1
        root = regression.prepare_batches(self.config, 'automated')
        state = regression.load(root / 'batches.json')
        self.assertGreater(len(state['batches']), 1)
        first = Path(state['batches'][0]['run_dir'])
        self.run_mock(first)
        environment = dict(STING_RUN_DIR=str(first), STING_BATCH_ROOT=str(root), STING_BATCH_INDEX='0',
                           STING_SLOTS='32', STING_REPLAY_SLOTS='12', STING_AI_SLOTS='3',
                           STING_NEXT_INDEX='1', GITHUB_REF_NAME='test-branch', GITHUB_REPOSITORY='owner/repo',
                           GITHUB_SHA='f' * 40)
        with patch.dict(os.environ, environment), patch.object(sys, 'argv', ['debug.py', 'ci', 'finalize']), \
                patch.object(debug.subprocess, 'run') as dispatch, \
                patch.object(regression, 'filesystem_type', return_value='ext4'):
            self.assertEqual(debug.main(), 0)
            dispatched = json.loads(dispatch.call_args.kwargs['input'])
            self.assertEqual(dispatched['inputs']['batch_index'], '1')
            self.assertEqual(dispatched['inputs']['slots'], 32)
            self.assertEqual(dispatched['inputs']['replay_slots'], 12)
            self.assertEqual(dispatched['inputs']['ai_slots'], 3)
            self.assertEqual(dispatched['inputs']['framework_ref'], 'f' * 40)
        regression.current_batch(root, 1, self.config['paths']['results'])
        self.assertTrue((root / 'first-batch-calibration.json').exists())

    def test_summary_actual_counters_throughput_and_guard(self):
        self.cases(2)
        self.config['execution'].update(selection='smallest', limit=2)
        self.write_emu("print('Core-0 instrCnt = 1,234, cycleCnt = 999, IPC = 1.2')\nprint('HIT GOOD TRAP')")
        directory = self.planned()
        self.run_mock(directory)
        result = regression.summarize(directory)
        self.assertTrue(result['ok'])
        self.assertEqual(result['total_instructions'], 2468)
        self.assertEqual(result['instruction_counted_cases'], 2)
        self.assertAlmostEqual(result['instructions_per_slot_second'], 2468 / result['slot_seconds'])
        self.assertAlmostEqual(result['effective_instructions_per_second'], 2468 / result['wall_seconds'])
        self.assertAlmostEqual(result['concurrency_utilization'], result['slot_seconds'] / result['allocated_slot_seconds'])
        self.assertFalse(result['extrapolation_eligible'])
        self.assertIn('非代表性样本禁止外推', result['extrapolation_note'])
        self.assertNotIn('full_estimate', result)
        records = [json.loads(line) for line in (directory / self.hostname / 'records.jsonl').read_text().splitlines()]
        for record in records:
            self.assertFalse(Path(record['attempts'][0]['log_path']).exists())
            self.assertEqual(record['attempts'][0]['instructions'], 1234)

    def test_summary_reads_legacy_attempt_log_and_missing_is_unknown(self):
        self.cases(1)
        self.config['staging']['retain_pass_logs'] = True
        self.write_emu("print('Core-0 instrCnt = 500, cycleCnt = 400')\nprint('HIT GOOD TRAP')")
        directory = self.planned()
        self.run_mock(directory)
        path = directory / self.hostname / 'records.jsonl'
        record = json.loads(path.read_text())
        record['attempts'][0].pop('instructions')
        path.write_text(json.dumps(record) + '\n')
        result = regression.summarize(directory)
        self.assertEqual(result['total_instructions'], 500)
        self.assertEqual(result['case_metrics'][0]['counter_source'], 'attempt-0.log')
        Path(record['attempts'][0]['log_path']).unlink()
        result = regression.summarize(directory)
        self.assertTrue(result['ok'])
        self.assertIsNone(result['total_instructions'])
        self.assertIsNone(result['instructions_per_slot_second'])
        self.assertFalse(result['extrapolation_eligible'])

    def test_ambiguous_instruction_counter_is_not_estimated(self):
        path = self.root / 'attempt-0.log'
        path.write_text('Core-0 instrCnt = 123\nCore-0 instrCnt = 456\n')
        self.assertIsNone(regression.log_counters(path)['instructions'])

    def test_instruction_cap_even_with_good_trap_is_nonpass(self):
        self.cases(1)
        self.config['execution']['instr_cap'] = 100
        self.write_emu("print('Core-0 instrCnt = 100, cycleCnt = 90')\nprint('HIT GOOD TRAP')")
        directory = self.planned()
        self.run_mock(directory)
        result = regression.summarize(directory)
        self.assertFalse(result['ok'])
        record = json.loads((directory / self.hostname / 'records.jsonl').read_text())
        self.assertEqual(record['status'], 'instr_limit')
        self.assertIn('100', record['attempts'][0]['command'])
        record['status'] = 'pass'
        record['attempts'][0]['status'] = 'pass'
        (directory / self.hostname / 'records.jsonl').write_text(json.dumps(record) + '\n')
        result = regression.summarize(directory)
        self.assertFalse(result['ok'])
        self.assertTrue(any('instruction cap' in error for error in result['errors']))
        self.write_emu("print('EXCEEDING CYCLE/INSTR LIMIT at pc = 0x80000000')\nprint('HIT GOOD TRAP')")
        directory = self.planned('limit-marker')
        self.run_mock(directory)
        self.assertFalse(regression.summarize(directory)['ok'])

    def test_batch_rejects_nonrepresentative_or_missing_calibration(self):
        self.cases(2)
        self.config['deployment']['pilot100_accepted'] = True
        self.config['batch'].update(expected_full_cases=2, seconds_per_case=1,
                                    instructions_per_slot_second=1000000)
        with self.assertRaisesRegex(ValueError, '非代表性样本禁止外推'):
            regression.prepare_batches(self.config, 'missing')
        path = self.calibration()
        summary = regression.load(path)
        summary.update(selection='smallest', total=10)
        regression.write_json(path, summary)
        with self.assertRaisesRegex(ValueError, '非代表性样本禁止外推'):
            regression.prepare_batches(self.config, 'smallest')
        self.assertFalse((Path(self.config['paths']['results']) / 'smallest').exists())

    def test_weighted_plan_uses_matching_runtime_history(self):
        self.cases(4)
        self.config['servers'].append(dict(name='second', kind='epyc', labels=['self-hosted', 'epyc']))
        entries = regression.inventory_entries(self.config)
        artifacts = regression.artifact_info(self.config)
        history = self.root / 'history.json'
        metrics = [dict(entry, status='pass', elapsed_seconds=100 if index == 0 else 1)
                   for index, entry in enumerate(entries)]
        regression.write_json(history, dict(dut=self.config['dut'], artifacts=artifacts, case_metrics=metrics))
        self.config['scheduling']['history_summaries'] = [str(history)]
        directory = self.planned()
        manifest = regression.load(directory / 'manifest.json')
        self.assertEqual(manifest[0]['measured_seconds'], 100)
        self.assertGreater(manifest[0]['shard_weight'], sum(item['shard_weight'] for item in manifest[1:]))
        shards = [regression.load(path) for path in (directory / 'shards').glob('*.json')]
        self.assertIn(1, [len(shard) for shard in shards])
        metrics[0]['mtime_ns'] += 1
        regression.write_json(history, dict(dut=self.config['dut'], artifacts=artifacts, case_metrics=metrics))
        directory = self.planned('stale-history')
        self.assertIsNone(regression.load(directory / 'manifest.json')[0]['measured_seconds'])
        regression.write_json(history, dict(dut={'commit': 'f' * 40}, artifacts=artifacts, case_metrics=metrics))
        with self.assertRaisesRegex(ValueError, 'history DUT'):
            self.planned('wrong-history')

    def test_stream_input_and_copy_cleanup_on_validation_failure(self):
        self.cases(1)
        self.config['staging']['mode'] = 'stream'
        self.write_emu("import sys\nfrom pathlib import Path\n"
                       f"assert Path(sys.argv[sys.argv.index('-i') + 1]).parent == Path({str(self.corpus)!r})\n"
                       "print('HIT GOOD TRAP')")
        directory = self.planned()
        self.run_mock(directory)
        self.assertTrue(regression.summarize(directory)['ok'])
        self.assertTrue((self.corpus / '0000.elf').exists())
        self.assertFalse(list(Path(self.config['paths']['scratch']).rglob('*.elf')))
        self.config['staging']['mode'] = 'copy'
        (self.corpus / '0000.elf').write_bytes(b'invalid ELF')
        directory = self.planned('invalid-copy')
        self.run_mock(directory)
        self.assertEqual(regression.summarize(directory)['input_errors'], 1)
        self.assertFalse(list(Path(self.config['paths']['scratch']).rglob('*.elf')))

    def test_disk_budget_reservations_and_decode_guard(self):
        disk = regression.DiskBudget(self.root, 0)
        with patch.object(regression.shutil, 'disk_usage', return_value=SimpleNamespace(free=1000)):
            self.assertEqual(disk.capacity(200), 5)
            disk.reserve(400)
            self.assertEqual(disk.capacity(200), 3)
            with self.assertRaisesRegex(RuntimeError, 'disk guard'):
                disk.reserve(601)
            disk.release(400)
            self.assertEqual(disk.reserved, 0)
        entry = dict(size=12345)
        copied = regression.case_disk_bytes(self.config, entry)
        self.config['staging']['mode'] = 'stream'
        self.assertEqual(copied - regression.case_disk_bytes(self.config, entry), 12345)

    def test_numa_spread_avoids_active_cores_and_reserves_cpu(self):
        self.config['paths']['scratch'] = str(self.root)
        self.config['resources'].update(memory_gib_per_test=1, numa_policy='spread')
        group = dict(path='/fake', values={'cpu.max': 'max 100000', 'memory.max': '',
                     'cpuset.cpus.effective': '0-7', 'cpuset.mems.effective': '0-1'})
        def fake_read(path, default=''):
            path = str(path)
            if path == '/proc/meminfo':
                return 'MemAvailable: 100000000 kB'
            if path.endswith('/physical_package_id'):
                return '0'
            if path.endswith('/core_id'):
                return str(int(path.split('/cpu')[-1].split('/')[0]) % 4)
            return default
        def fake_nodes(path, pattern):
            cpu = int(str(path).rsplit('cpu', 1)[1])
            return [Path('node' + str((cpu % 4) // 2))]
        with patch.object(regression, 'cgroup_snapshot', return_value=[group]), \
                patch.object(regression.os, 'sched_getaffinity', return_value=set(range(8))), \
                patch.object(regression, 'utilization', return_value=dict.fromkeys(range(8), 0)), \
                patch.object(regression, 'read', side_effect=fake_read), \
                patch.object(Path, 'glob', autospec=True, side_effect=fake_nodes):
            slots = regression.admit(self.config, requested=2)['slots']
            self.assertEqual({slot['node'] for slot in slots}, {0, 1})
            active = [dict(cpu=0, node=0, socket='0', core='0')]
            next_slot = regression.admit(self.config, active=active, requested=1)['slots'][0]
            self.assertNotIn(next_slot['cpu'], [0, 4])
            self.assertEqual(next_slot['node'], 1)
            group['values']['cpu.max'] = '100000 100000'
            with self.assertRaises(RuntimeError):
                regression.admit(self.config, active=active, requested=1)

    def test_small_batch_opens_only_cases_and_samples_each_slot(self):
        cpus = sorted(os.sched_getaffinity(0))
        if len(cpus) < 2:
            self.skipTest('needs two available logical CPUs for mock parallelism')
        self.cases(2)
        self.config['resources'].update(monitor_interval_seconds=0.02)
        self.config['staging'].update(retain_pass_logs=True, retain_pass_telemetry=True)
        self.write_emu("import time\ntime.sleep(0.2)\nprint('Core-0 instrCnt = 100, cycleCnt = 90')\nprint('HIT GOOD TRAP')")
        directory = self.planned()
        slots = [dict(cpu=cpu, node=0, socket='0', core=str(cpu)) for cpu in cpus[:2]]
        original = regression.read
        with patch.object(regression, 'admit', return_value=dict(slots=slots, cgroups=[])) as admission, \
                patch.object(regression, 'read', wraps=regression.read) as reader:
            reader.side_effect = lambda path, default='': 'EPYC' if path == '/proc/cpuinfo' else original(path, default)
            self.assertEqual(regression.run(directory, self.hostname), 0)
        self.assertEqual(admission.call_args.kwargs['requested'], 2)
        records = [json.loads(line) for line in (directory / self.hostname / 'records.jsonl').read_text().splitlines()]
        self.assertEqual(len({record['cpu'] for record in records}), 2)
        self.assertLess(max(record['started_at'] for record in records), min(record['finished_at'] for record in records))
        for record in records:
            attempt = record['attempts'][0]
            self.assertGreater(attempt['samples'], 1)
            samples = [json.loads(line) for line in Path(attempt['telemetry_path']).read_text().splitlines()]
            self.assertTrue(all('cpu_percent' in sample and 'rss_bytes' in sample for sample in samples))
        self.assertTrue(regression.summarize(directory)['ok'])

    def test_representative_summary_drives_batch_from_measured_throughput(self):
        self.cases(100)
        self.config['execution'].update(selection='random', limit=100)
        self.config['batch'].update(expected_full_cases=100, job_hours=0.1)
        directory = self.planned()
        output = directory / self.hostname
        output.mkdir()
        manifest = regression.load(directory / 'manifest.json')
        records = []
        for entry in manifest:
            records.append(dict(id=entry['id'], path=entry['path'], status='pass', cpu=self.cpu, node=0,
                                elapsed_seconds=1, peak_rss_bytes_sampled=1024,
                                attempts=[dict(status='pass', returncode=0, evidence='HIT GOOD TRAP',
                                               instructions=1000000, log_path=str(self.root / 'cleaned.log'))]))
        (output / 'records.jsonl').write_text(''.join(json.dumps(record) + '\n' for record in records))
        regression.write_json(output / 'started.json', dict(time=1000))
        regression.write_json(output / 'complete.json', dict(completed=100, expected=100, peak_active=2, wall_seconds=60, time=1060))
        summary = regression.summarize(directory)
        self.assertTrue(summary['extrapolation_eligible'])
        self.assertEqual(summary['total_instructions'], 100000000)
        self.assertEqual(summary['instructions_per_slot_second'], 1000000)
        self.assertAlmostEqual(summary['concurrency_utilization'], 100 / 120)
        self.assertIn('full_estimate', summary)
        self.config['deployment']['pilot100_accepted'] = True
        self.config['batch'].update(calibration_summary=str(directory / 'summary.json'), seconds_per_case=99999)
        root = regression.prepare_batches(self.config, 'calibrated-full')
        state = regression.load(root / 'batches.json')
        self.assertAlmostEqual(state['seconds_per_case'], 0.9105)
        self.assertEqual(state['instructions_per_slot_second'], 1000000)
        self.assertAlmostEqual(state['concurrency_utilization'], 100 / 120)

    def test_runtime_disk_guard_stops_process_and_copy_failure_cleans_input(self):
        self.cases(1)
        self.config['execution']['timeout_seconds'] = 2
        with patch.object(regression.DiskBudget, 'check', side_effect=RuntimeError('disk guard')):
            result = regression.execute([sys.executable, '-c', 'import time; time.sleep(5)'], self.root,
                                        os.environ.copy(), self.cpu, self.config, self.root / 'bounded.log', 'mock')
        self.assertEqual(result['status'], 'disk_limit')
        entry = regression.inventory_entries(self.config)[0]
        case_root = self.root / 'case-root'
        case_root.mkdir()
        with patch.object(regression.DiskBudget, 'check', side_effect=RuntimeError('disk guard')):
            result = regression.run_case(self.config, entry, self.slot, case_root, 'failed-copy')
        self.assertNotEqual(result['status'], 'pass')
        self.assertFalse(list(case_root.rglob('*.elf')))

    def test_resource_admits_100_unique_balanced_physical_slots(self):
        self.config['paths']['scratch'] = str(self.root)
        self.config['resources'].update(max_workers=5, memory_gib_per_test=0.25, numa_policy='spread')
        group = dict(path='/fake', values={'cpu.max': 'max 100000', 'memory.max': '',
                     'cpuset.cpus.effective': '0-255', 'cpuset.mems.effective': '0-1'})
        def fake_read(path, default=''):
            path = str(path)
            if path == '/proc/meminfo':
                return 'MemAvailable: 1000000000 kB'
            if path.endswith('/physical_package_id'):
                return str((int(path.split('/cpu')[-1].split('/')[0]) % 128) // 64)
            if path.endswith('/core_id'):
                return str(int(path.split('/cpu')[-1].split('/')[0]) % 64)
            return default
        def fake_nodes(path, pattern):
            cpu = int(str(path).rsplit('cpu', 1)[1])
            return [Path('node' + str((cpu % 128) // 64))]
        with patch.object(regression, 'cgroup_snapshot', return_value=[group]), \
                patch.object(regression.os, 'sched_getaffinity', return_value=set(range(256))), \
                patch.object(regression, 'utilization', return_value=dict.fromkeys(range(256), 0)), \
                patch.object(regression, 'read', side_effect=fake_read), \
                patch.object(Path, 'glob', autospec=True, side_effect=fake_nodes):
            slots = regression.admit(self.config, requested=100)['slots']
            self.assertEqual(len(slots), 100)
            self.assertEqual(len({(slot['socket'], slot['core']) for slot in slots}), 100)
            self.assertEqual(sum(slot['node'] == 0 for slot in slots), 50)
            active = slots[:90]
            more = regression.admit(self.config, active=active, requested=100)['slots']
            self.assertEqual(len(more), 38)
            self.assertTrue({(slot['socket'], slot['core']) for slot in active}.isdisjoint(
                {(slot['socket'], slot['core']) for slot in more}))

    def test_shard_deadline_stops_active_work_and_remains_nonpass(self):
        self.cases(1)
        self.config['execution']['shard_timeout_seconds'] = 0.15
        self.write_emu("import time\ntime.sleep(5)\nprint('HIT GOOD TRAP')")
        directory = self.planned()
        self.assertEqual(self.run_mock(directory), 1)
        complete = regression.load(directory / self.hostname / 'complete.json')
        self.assertTrue(complete['deadline_exceeded'])
        self.assertLess(complete['wall_seconds'], 2)
        result = regression.summarize(directory)
        self.assertFalse(result['ok'])
        self.assertTrue(any('shard deadline' in error for error in result['errors']))

    def test_heterogeneous_measured_capacity_and_individual_batch_sizes(self):
        self.cases(9)
        self.config['servers'].append(dict(name='second', kind='epyc', labels=['self-hosted', 'epyc']))
        self.config['deployment']['pilot100_accepted'] = True
        self.config['batch'].update(expected_full_cases=9, job_hours=0.1)
        self.config['execution']['timeout_seconds'] = 1
        calibration = self.calibration()
        summary = regression.load(calibration)
        summary['server_slots'] = {self.hostname: 8, 'second': 1}
        regression.write_json(calibration, summary)
        root = regression.prepare_batches(self.config, 'measured')
        state = regression.load(root / 'batches.json')
        self.assertEqual(state['max_cases_by_server'], {self.hostname: 32, 'second': 4})
        directory = Path(state['batches'][0]['run_dir'])
        self.assertEqual(len(regression.load(directory / 'shards' / (self.hostname + '.json'))), 8)
        self.assertEqual(len(regression.load(directory / 'shards/second.json')), 1)
        entries = regression.inventory_entries(self.config)[:5]
        caps = {self.hostname: 3, 'second': 2}
        directory = regression.plan(self.config, 'bounded-shards', entries=entries, max_cases_by_server=caps)
        for server, cap in caps.items():
            self.assertEqual(len(regression.load(directory / 'shards' / (server + '.json'))), cap)


class ProgressTests(unittest.TestCase):
    def test_progress_is_printed_and_latest_phase_is_saved(self):
        with tempfile.TemporaryDirectory() as temporary, patch('builtins.print') as output:
            regression.report_progress(temporary, 'waveform_replay', 'collecting', current=1)
            regression.report_progress(temporary, 'ai_analysis', 'analyzing', current=2)
            state = json.loads((Path(temporary) / 'diagnosis-progress.json').read_text())
        self.assertEqual(state['phase'], 'ai_analysis')
        self.assertEqual(state['current'], 2)
        self.assertEqual(output.call_count, 2)

    def test_ai_wait_heartbeat_preserves_overall_timeout(self):
        process = Mock(args=['adapter'])
        process.communicate.return_value = (None, None)
        heartbeat = Mock()
        with patch.object(regression.time, 'monotonic', side_effect=[0, 0, 31, 31, 31, 31]):
            regression.communicate_interruptibly(process, b'input', 60, heartbeat=heartbeat)
        heartbeat.assert_called_once_with(31)
        process.communicate.assert_called_once_with(b'input', timeout=0.2)


if __name__ == '__main__':
    unittest.main()
