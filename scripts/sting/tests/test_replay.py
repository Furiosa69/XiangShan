import copy
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ai_adapter
import debug
import regression
from test_waveform import VCD


DIFF = 's6 different at pc = 0x008001093c, right = 0x0000000000000040, wrong = 0x0000000000000020'


class ReplayTests(unittest.TestCase):
    def saved_fixture(self):
        self.config['replay'].update(enabled=True)
        self.config['simulation']['build_profile'] = str(self.root / 'profile.json')
        trace = self.root / 'saved.vcd'
        trace.write_text(VCD)
        evidence = dict(case_id=self.record['id'], input_sha256=self.record['input_sha256'], seed=self.record['seed'],
                        original_simulation=self.record['simulation'], original_emu=self.artifacts['emu'],
                        debug_emu_sha256=self.profile['emu_sha256'], nemu_sha256=self.artifacts['nemu']['sha256'],
                        source_manifest=self.profile['source_manifest'],
                        source_manifest_sha256=self.profile['source_manifest_sha256'], status='captured',
                        waveform=dict(path=str(trace), format='vcd', bytes=trace.stat().st_size,
                                      sha256=ai_adapter.digest(trace)))
        regression.write_json(self.root / 'diagnosis.json', dict(replay={self.record['id']: evidence}))
        regression.write_json(self.root / 'artifacts.json', self.artifacts)
        return trace, evidence

    def test_saved_replay_reuse_checks_case_and_wave_without_running_emu(self):
        trace, evidence = self.saved_fixture()
        with patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'failure_records', return_value=[(self.record, self.root / 'record.json')]), \
                patch.object(debug, 'collect_local') as execute:
            result = debug.collect_saved(self.root, self.config)
            self.assertEqual(result[self.record['id']]['waveform'], evidence['waveform'])
            execute.assert_not_called()
            trace.write_text(VCD + '\n')
            with self.assertRaisesRegex(ValueError, 'waveform missing or identity changed'):
                debug.collect_saved(self.root, self.config)
            execute.assert_not_called()

    def test_reuse_interrupted_replay_before_first_diagnosis_report(self):
        trace, evidence = self.saved_fixture()
        (self.root / 'diagnosis.json').unlink()
        case = self.root / 'replay-checkpoints' / self.record['id']
        case.mkdir(parents=True)
        wave = trace.rename(case / trace.name)
        evidence['waveform']['path'] = str(wave)
        regression.write_json(self.root / 'replay-checkpoint.json', dict(cases={self.record['id']: evidence}))
        with patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'failure_records', return_value=[(self.record, self.root / 'record.json')]), \
                patch.object(debug, 'collect_local') as execute:
            result = debug.collect_saved(self.root, self.config)
            self.assertEqual(result[self.record['id']]['waveform'], evidence['waveform'])
            wave.write_text('changed')
            with self.assertRaisesRegex(ValueError, 'identity changed'):
                debug.collect_saved(self.root, self.config)
            execute.assert_not_called()

    def test_final_job_accounts_for_live_replays_out_of_manifest_order(self):
        _, saved = self.saved_fixture()
        self.config['queue']['live_diagnosis'] = 'node-a'
        self.config['replay'].update(max_cases=1, profiles=dict(verilator='fixture'))
        saved.update(status='unavailable', waveform=None)
        other = dict(self.record, id='b' * 24)
        regression.write_json(self.root / 'replay-checkpoint.json', dict(cases={self.record['id']: saved}))
        with patch.dict(os.environ, STING_CI='1', GITHUB_JOB='diagnose'), \
                patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'failure_records', return_value=[(other, None), (self.record, None)]), \
                patch.object(regression, 'local_scratch', return_value=self.root), \
                patch.object(debug, 'capture') as capture:
            result = debug.collect_local(self.root, self.config)
            capture.assert_not_called()
            self.assertIn('budget exhausted', result[other['id']]['error'])
            self.assertEqual(result[self.record['id']], saved)
            os.environ.pop('GITHUB_JOB')
            self.assertFalse(regression.finalizing_live(self.config))

    def test_final_job_retries_limited_capture_after_disk_recovers(self):
        _, saved = self.saved_fixture()
        self.config['queue']['live_diagnosis'] = 'node-a'
        self.config['replay'].update(max_total_wave_mib=None, profiles=dict(verilator='fixture'))
        saved.update(status='unavailable', waveform=None, attempts=[dict(status='wave_limit')])
        regression.write_json(self.root / 'replay-checkpoint.json',
                              dict(cases={self.record['id']: saved}, live_wave_bytes=1280 * 1024 ** 2))
        with patch.dict(os.environ, STING_CI='1', GITHUB_JOB='diagnose'), \
                patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'failure_records', return_value=[(self.record, None)]), \
                patch.object(regression, 'local_scratch', return_value=self.root), \
                patch.object(regression.DiskBudget, 'capacity', side_effect=[0, 1]), \
                patch.object(regression.STOP, 'wait') as wait, \
                patch.object(regression, 'admit', return_value=dict(slots=[self.slot])):
            results = debug.collect_local(self.root, self.config)
        wait.assert_called_once()
        self.assertEqual(results[self.record['id']]['status'], 'captured')
        self.assertTrue(Path(results[self.record['id']]['waveform']['path']).is_file())

    def test_saved_no_diff_replay_does_not_require_nemu(self):
        _, evidence = self.saved_fixture()
        self.config['execution']['diff'] = False
        del self.config['paths']['nemu']
        del self.artifacts['nemu']
        evidence['nemu_sha256'] = None
        regression.write_json(self.root / 'artifacts.json', self.artifacts)
        regression.write_json(self.root / 'diagnosis.json', dict(replay={self.record['id']: evidence}))
        with patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'failure_records', return_value=[(self.record, self.root / 'record.json')]):
            result = debug.collect_saved(self.root, self.config)
            self.assertEqual(result[self.record['id']]['waveform'], evidence['waveform'])

    def test_saved_replay_rejects_wrong_case_without_fresh_replay(self):
        _, evidence = self.saved_fixture()
        evidence['seed'] = 99
        regression.write_json(self.root / 'diagnosis.json', dict(replay={self.record['id']: evidence}))
        with patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'failure_records', return_value=[(self.record, self.root / 'record.json')]), \
                patch.object(debug, 'collect_local') as execute:
            with self.assertRaisesRegex(ValueError, 'case/build identity mismatch'):
                debug.collect_saved(self.root, self.config)
            execute.assert_not_called()

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sting-replay-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config = regression.load_config(Path(debug.__file__).with_name('config.json'))
        self.config['simulation'] = dict(backend='verilator', threads=8)
        self.config['paths'].update(corpus=str(self.root / 'corpus'), scratch=str(self.root), nemu=str(self.root / 'nemu.so'))
        self.config['resources'].update(numa=False, minimum_disk_free_gib=0, memory_reserve_gib=0,
                                        monitor_interval_seconds=0.01)
        self.config['execution'].update(max_instr=100, instr_cap=100, timeout_seconds=1)
        (self.root / 'corpus').mkdir()
        (self.root / 'corpus/case.elf.zst').write_bytes(b'fixture input')
        (self.root / 'nemu.so').write_bytes(b'fixture reference')
        self.record = dict(id='a' * 24, path='case.elf.zst', seed=1, status='failed',
            simulation=dict(backend='verilator', threads=8), input_sha256=ai_adapter.digest(self.root / 'corpus/case.elf.zst'),
            evidence=DIFF + '\ncycleCnt = 1000')
        self.artifacts = dict(emu=dict(sha256='original'), nemu=dict(sha256=ai_adapter.digest(self.root / 'nemu.so')))
        self.emu = self.root / 'debug-emu'
        self.write_emu()
        self.manifest = self.root / 'sources.json'
        self.manifest.write_text(json.dumps(dict(dut=self.config['dut'], sources={})))
        self.profile = dict(emu=str(self.emu), emu_sha256=ai_adapter.digest(self.emu), backend='verilator',
                            threads=8, format='vcd', source_manifest=str(self.manifest),
                            source_manifest_sha256=ai_adapter.digest(self.manifest))
        self.cpu = min(os.sched_getaffinity(0))
        self.slot = dict(cpu=self.cpu, cpus=[self.cpu], node=0)
        self.limits = dict(debug.DEFAULTS, max_cycles=2000, timeout_seconds=2, memory_gib=1)
        regression.STOP.clear()
        self.addCleanup(regression.STOP.clear)

    def write_emu(self, body=None):
        if body is None:
            body = ("from pathlib import Path\nimport sys\n"
                    "if '--enable-fork' not in sys.argv:\n"
                    "    Path(sys.argv[sys.argv.index('--wave-path')+1]).write_text(" + repr(VCD) + ")\n"
                    "print(" + repr(DIFF) + ", flush=True)\nsys.exit(1)\n")
        self.emu.write_text('#!' + sys.executable + '\n' + body)
        self.emu.chmod(0o755)

    def capture(self):
        work = self.root / 'work'
        work.mkdir()
        with patch.object(regression, 'admit', return_value=dict(slots=[self.slot])):
            return debug.capture(self.record, self.config, self.artifacts, self.profile, work,
                                  self.limits, time.monotonic() + 5, 1024 ** 3)

    def gsim_capture(self, statuses, target=None):
        self.profile.update(backend='gsim', threads=1, format='fst')
        self.record['simulation'] = dict(backend='gsim', threads=1)
        self.config['simulation'] = self.record['simulation']
        self.limits['window_before_cycles'] = 400
        def execute(command, directory, environment, cpus, debug, log, *args, **kwargs):
            status = statuses.pop(0)
            log.write_text(DIFF if status == 'failed' else '')
            (directory / 'waveform.fst').write_bytes(b'test data')
            return dict(status=status, returncode=1, elapsed_seconds=0.25, command=command)
        with patch.object(regression, 'execute', side_effect=execute), \
                patch.object(ai_adapter, 'extract', return_value={}), \
                patch.object(ai_adapter, 'waveform_action', return_value=dict(view=dict(status=target))):
            return self.capture()

    def test_gsim_timeout_retries_narrow_window_with_same_limits(self):
        result = self.gsim_capture(['timeout', 'failed'])
        self.assertEqual(result['status'], 'captured')
        self.assertEqual(result['selected_attempt'], 2)
        first, second = result['attempts']
        self.assertEqual(first['requested_cycle_window'], (600, 1100))
        self.assertEqual(second['requested_cycle_window'], (800, 1100))
        self.assertIn('timeout', second['retry_reason'])
        self.assertEqual(first['requested_timeout_seconds'], second['requested_timeout_seconds'])
        for item in result['attempts']:
            self.assertNotIn('--enable-fork', item['command'])

    def test_gsim_missing_target_tries_earlier_window_and_keeps_original_on_timeout(self):
        result = self.gsim_capture(['failed', 'timeout'], 'target_not_observed')
        self.assertEqual(result['selected_attempt'], 1)
        self.assertEqual(result['requested_cycle_window'], (600, 1100))
        self.assertIn('attempt-0', result['waveform']['path'])
        self.assertEqual(result['attempts'][1]['requested_cycle_window'], (200, 1100))

    def test_gsim_incomplete_scan_does_not_trigger_new_capture(self):
        result = self.gsim_capture(['failed'], 'scan_incomplete')
        self.assertEqual(len(result['attempts']), 1)

    def test_gsim_single_attempt_budget_is_respected(self):
        self.limits['max_attempts'] = 1
        result = self.gsim_capture(['timeout'])
        self.assertEqual(len(result['attempts']), 1)
        self.assertIsNone(result['waveform'])

    def test_lightsss_missing_wave_falls_back_to_window_and_records_identity(self):
        result = self.capture()
        self.assertEqual(result['status'], 'captured')
        self.assertEqual([item['mode'] for item in result['attempts']], ['lightsss', 'window'])
        self.assertTrue(result['same_difference'])
        self.assertEqual(result['debug_simulation']['threads'], 8)
        self.assertEqual(result['original_emu']['sha256'], 'original')
        self.assertEqual(result['requested_cycle_window'], (0, 1100))
        self.assertTrue(Path(result['waveform']['path']).is_file())
        self.assertIn('--enable-fork', result['attempts'][0]['command'])
        self.assertTrue(result['failure_signature_check']['matched'])
        self.assertFalse(result['failure_signature_check']['dynamic_instance_verified'])
        self.assertIsNone(result['temporal_check']['target_event_in_window'])
        self.assertEqual(result['temporal_check']['timescale'], result['inventory']['timescale'])
        self.assertFalse(result['baseline_check']['verified'])

    def test_ci_replay_discards_staging_copies_after_recording_evidence(self):
        self.config['queue']['archive_failure_logs'] = True
        with patch.dict(os.environ, STING_CI='1'):
            result = self.capture()
        work = self.root / 'work' / self.record['id']
        for name in ('emu', 'nemu.so', 'input.elf.zst'):
            self.assertFalse((work / name).exists())
        self.assertTrue((work / 'evidence.json').is_file())
        self.assertTrue(Path(result['waveform']['path']).is_file())
        self.assertTrue(Path(result['attempts'][-1]['log_path']).is_file())
        self.assertTrue(self.emu.is_file())
        self.assertTrue((self.root / 'nemu.so').is_file())
        self.assertTrue((self.root / 'corpus/case.elf.zst').is_file())

    def test_original_parameters_override_current_config_and_keep_no_diff(self):
        self.record['attempts'] = [dict(command=['emu', '-i', 'case.elf.zst', '--no-diff',
            '-s', '1', '--max-instr=4321', '--ram-size', '4096', '-C', '2500'])]
        result = self.capture()
        command = result['attempts'][-1]['command']
        self.assertIn('--no-diff', command)
        self.assertNotIn('--diff', command)
        for option, value in [('--seed', '1'), ('--max-instr', '4321'),
                              ('--ram-size', '4096'), ('--max-cycles', '2500')]:
            self.assertEqual(command[command.index(option) + 1], value)
        self.assertEqual(result['baseline_check']['changed'], ['emu'])

    def test_build_profile_path_is_not_a_simulation_change(self):
        self.record['simulation']['build_profile'] = '/path/to/profile.json'
        self.record['attempts'] = [dict(command=['emu', '-i', 'case.elf.zst', '--diff', 'nemu.so',
            '-s', '1', '--max-instr=4321', '--ram-size', '4096'])]
        self.artifacts['emu']['sha256'] = self.profile['emu_sha256']
        _, audit = debug.baseline_parameters(self.record, self.config, self.profile, self.artifacts)
        self.assertTrue(audit['verified'])
        self.assertFalse(audit['identical'])
        self.record['simulation']['threads'] = 1
        _, audit = debug.baseline_parameters(self.record, self.config, self.profile, self.artifacts)
        self.assertEqual(audit['changed'], ['simulation'])

    def test_changed_original_log_is_rejected(self):
        log = self.root / 'original.log'
        log.write_text(DIFF)
        self.record['attempts'] = [dict(log_path=str(log), log_sha256='changed')]
        with self.assertRaisesRegex(ValueError, 'original failure log identity changed'):
            self.capture()

    def test_first_original_full_log_failure_beats_retained_excerpt(self):
        log = self.root / 'original.log'
        log.write_text(DIFF.replace('0040', '0080') + '\n' + DIFF)
        self.record['attempts'] = [dict(log_path=str(log), log_sha256=ai_adapter.digest(log))]
        result = self.capture()
        self.assertEqual(result['status'], 'unavailable')
        self.assertFalse(result['attempts'][-1]['failure_signature_check']['matched'])

    def test_core_identity_conflict_rejects_wave(self):
        self.record['evidence'] = DIFF + ' core=0\ncycleCnt = 1000'
        self.write_emu('from pathlib import Path\nimport sys\n'
            "if '--wave-path' in sys.argv:\n"
            '    Path(sys.argv[sys.argv.index("--wave-path")+1]).write_text(' + repr(VCD) + ')\n'
            'print(' + repr(DIFF + ' core=1') + ', flush=True)\nsys.exit(1)\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        result = self.capture()
        self.assertEqual(result['status'], 'unavailable')
        self.assertIn('core', result['attempts'][-1]['failure_signature_check']['mismatches'])

    def test_baseline_marks_added_cycle_cap_and_unknown_options(self):
        self.record['attempts'] = [dict(command=['emu', '-i', 'case', '-s', '1', '-I', '100',
            '--ram-size', '4096', '--diff=ref', '--load-snapshot', 'snapshot'])]
        _, audit = debug.baseline_parameters(self.record, self.config, self.profile, self.artifacts)
        self.assertFalse(audit['verified'])
        self.assertTrue(audit['extra_cycle_limit'])
        self.assertEqual(audit['unverified_options'], ['--load-snapshot'])

    def test_audited_inputs_do_not_hide_added_cycle_bound(self):
        self.record['attempts'] = [dict(command=['emu', '-i', 'case', '-s', '1', '-I', '100',
            '--ram-size', '4096', '--diff=ref'])]
        artifacts = dict(self.artifacts, emu=dict(sha256=self.profile['emu_sha256']))
        _, audit = debug.baseline_parameters(self.record, self.config, self.profile, artifacts)
        self.assertTrue(audit['verified'])
        self.assertFalse(audit['identical'])
        self.assertTrue(audit['extra_cycle_limit'])

    def test_unsupported_original_inputs_stop_before_execution(self):
        self.record['attempts'] = [dict(command=['emu', '-i', 'case', '--load-snapshot', 'snapshot'])]
        with patch.object(regression, 'execute') as execute:
            with self.assertRaisesRegex(ValueError, 'unsupported original replay options'):
                self.capture()
            execute.assert_not_called()

    def test_conflicting_seed_stops_before_execution(self):
        self.record['attempts'] = [dict(command=['emu', '-i', 'case', '--seed', '42'])]
        with patch.object(regression, 'execute') as execute:
            with self.assertRaisesRegex(ValueError, 'seed disagrees'):
                self.capture()
            execute.assert_not_called()

    def test_source_snapshot_includes_newly_allowed_untracked_sources(self):
        from types import SimpleNamespace
        source_root = self.root / 'source-repo'
        tracked = source_root / 'src/test/Unit.scala'
        untracked = source_root / 'scripts/helper.py'
        workflow = source_root / '.github/workflows/test.yml'
        configuration = source_root / 'settings.toml'
        denied = source_root / 'credentials.json'
        for path in [tracked, untracked, workflow, configuration, denied]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('sourceBody')
        listings = [SimpleNamespace(stdout=b'src/test/Unit.scala\0'),
                    SimpleNamespace(stdout=b'scripts/helper.py\0.github/workflows/test.yml\0settings.toml\0credentials.json\0')]
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [source_root]), \
                patch.object(debug.subprocess, 'run', side_effect=listings):
            snapshot = debug.source_snapshot(self.config)
        self.assertEqual(set(snapshot['sources']), {str(tracked), str(untracked), str(workflow), str(configuration)})
        self.assertEqual(snapshot['sources'][str(untracked)], ai_adapter.digest(untracked))

    def test_source_snapshot_excludes_sting_runtime_tools(self):
        from types import SimpleNamespace
        source_root = self.root / 'source-repo'
        dut = source_root / 'src/main/Core.scala'
        runtime = source_root / 'scripts/sting/ai_adapter.py'
        for path in [dut, runtime]:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('sourceBody')
        with patch.object(ai_adapter, 'REPOSITORY', source_root), \
                patch.object(ai_adapter, 'SOURCE_ROOTS', [source_root]), \
                patch.object(debug.subprocess, 'run', return_value=SimpleNamespace(
                    stdout=b'src/main/Core.scala\0scripts/sting/ai_adapter.py\0')):
            snapshot = debug.source_snapshot(self.config)
        self.assertEqual(set(snapshot['sources']), {str(dut)})

    def test_gsim_uses_native_fst_never_fork_flags(self):
        profile = dict(self.profile, backend='gsim', threads=1, format='fst')
        command = debug.replay_command(profile, self.config, self.record, self.root / 'attempt', self.slot, 'window', self.limits)
        self.assertIn('--dump-wave', command)
        self.assertNotIn('--enable-fork', command)
        self.assertNotIn('--dump-wave-full', command)
        self.assertTrue(command[command.index('--wave-path') + 1].endswith('.fst'))
        with self.assertRaisesRegex(ValueError, 'GSIM'):
            debug.replay_command(profile, self.config, self.record, self.root / 'attempt', self.slot, 'lightsss', self.limits)

    def test_replay_line_buffers_native_output_when_available_and_discloses_fallback(self):
        for executable in ['/usr/bin/stdbuf', None]:
            with patch.object(debug.shutil, 'which', return_value=executable):
                command = debug.replay_command(self.profile, self.config, self.record, self.root / 'attempt-0',
                                         self.slot, 'window', self.limits)
            self.assertEqual('-oL' in command, executable is not None)
            if executable:
                self.assertEqual(command[command.index('--') + 1:command.index('--') + 4],
                                 [executable, '-oL', '-eL'])
            self.assertEqual(command[command.index('--seed') + 1], '1')

    def test_lightsss_requires_child_difference_not_only_parent_abort(self):
        log = self.root / 'lightsss.log'
        log.write_text(DIFF + '\nthe oldest checkpoint start to dump wave\nchild stopped\n')
        self.assertIsNone(debug.observed_difference(log, 'lightsss'))
        log.write_text(log.read_text() + DIFF + '\n')
        self.assertIsNotNone(debug.observed_difference(log, 'lightsss'))

    def test_lightsss_captures_private_child_wave_without_window_fallback(self):
        self.write_emu('from pathlib import Path\nimport os,sys\n'
            'print(' + repr(DIFF) + ', flush=True)\n'
            'print("the oldest checkpoint start to dump wave", flush=True)\n'
            'Path(os.environ["NOOP_HOME"],"build","child.vcd").write_text(' + repr(VCD) + ')\n'
            'print(' + repr(DIFF) + ', flush=True)\nsys.exit(1)\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        result = self.capture()
        self.assertEqual(result['capture_mode'], 'lightsss')
        self.assertEqual(len(result['attempts']), 1)
        self.assertIn('/attempt-0/build/child.vcd', result['waveform']['path'])

    def test_cycle_anchor_uses_verified_log_and_prefers_cycle_count(self):
        log = self.root / 'original.log'
        log.write_text('Guest cycle spent: 2,804,234\n')
        record = dict(log_path=str(log), log_sha256=ai_adapter.digest(log))
        self.assertEqual(debug.cycle_anchor(record), (2804234, 'Guest cycle spent'))
        log.write_text(log.read_text() + 'cycleCnt = 2,804,229\n')
        self.assertEqual(debug.cycle_anchor(record), (None, None))
        record['log_sha256'] = ai_adapter.digest(log)
        self.assertEqual(debug.cycle_anchor(record), (2804229, 'cycleCnt'))

    def test_no_diff_trap_signature_requires_all_three_fields(self):
        trap = 'Unexpected Trap Exception: MCAUSE = 0xc MEPC = 0x123 MTVAL = 0x456'
        self.assertEqual(debug.trap_signature(trap), dict(mcause=12, mepc=0x123, mtval=0x456))
        self.assertIsNone(debug.trap_signature(trap.split(' MTVAL')[0]))

    def test_diff_selfcheck_trap_does_not_override_reference_difference(self):
        trap = 'Unexpected Trap Exception: MCAUSE = 0xc MEPC = 0x123 MTVAL = 0x456'
        self.record['evidence'] = trap + '\ncycleCnt = 1000'
        self.limits['mode'] = 'window'
        self.write_emu('from pathlib import Path\nimport sys\n'
                       'Path(sys.argv[sys.argv.index("--wave-path")+1]).write_text(' + repr(VCD) + ')\n'
                       'print(' + repr(trap + '\n' + DIFF) + ')\nsys.exit(1)\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        self.assertEqual(self.capture()['status'], 'unavailable')

    def test_unknown_cycle_and_changed_input_do_not_get_fabricated(self):
        with self.assertRaisesRegex(ValueError, 'no original cycleCnt'):
            debug.cycle_window(dict(evidence='instrCnt = 999'), self.limits)
        self.record['input_sha256'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'input identity'):
            self.capture()

    def test_unreproduced_difference_does_not_publish_waveform(self):
        self.record['evidence'] = DIFF.replace('0040', '0080') + '\ncycleCnt = 1000'
        result = self.capture()
        self.assertEqual(result['status'], 'unavailable')
        self.assertIsNone(result['waveform'])
        self.assertFalse(result['attempts'][-1]['same_difference'])

    def test_resource_admission_retries_transient_busy_sample(self):
        admitted = dict(slots=[self.slot])
        with patch.object(regression, 'admit', side_effect=[RuntimeError('host busy'), admitted]), \
                patch.object(regression.STOP, 'wait', return_value=False):
            result = debug.wait_for_admission(self.config, self.root, time.monotonic() + 1)
        self.assertEqual(result, admitted)
        self.assertEqual(regression.load(self.root / 'admission-wait.json')['error'], 'host busy')

    def test_resource_admission_remains_bounded_and_interruptible(self):
        with patch.object(regression, 'admit', side_effect=RuntimeError('host busy')):
            with self.assertRaisesRegex(RuntimeError, 'admission unavailable'):
                debug.wait_for_admission(self.config, self.root, time.monotonic())
        regression.STOP.set()
        with patch.object(regression, 'admit') as admit:
            with self.assertRaisesRegex(RuntimeError, 'admission interrupted'):
                debug.wait_for_admission(self.config, self.root, time.monotonic() + 1)
            admit.assert_not_called()

    def test_timeout_kills_group_and_does_not_claim_capture(self):
        self.write_emu('import time\ntime.sleep(60)\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        self.limits.update(timeout_seconds=0.1, max_attempts=1)
        result = self.capture()
        self.assertEqual(result['attempts'][0]['status'], 'timeout')
        self.assertIsNone(result['waveform'])

    def test_lightsss_timeout_reduces_fallback_window_not_runtime(self):
        self.write_emu('import sys, time\nif "--enable-fork" in sys.argv: time.sleep(60)\n' +
                       self.emu.read_text())
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        self.record['elapsed_seconds'] = 0.06
        result = self.capture()
        self.assertEqual(result['attempts'][0]['status'], 'timeout')
        self.assertEqual(result['status'], 'captured')
        self.assertEqual(result['requested_cycle_window'], (744, 1100))
        self.assertEqual(result['attempts'][1]['timeout_seconds'], 0.6)
        command = result['attempts'][1]['command']
        self.assertEqual(command[command.index('-b') + 1], '744')

    def test_timeout_passes_replay_without_original_cycle_and_keeps_original_status(self):
        self.write_emu('print("HIT GOOD TRAP")\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        self.record.update(status='timeout', evidence='T: 0')
        self.config['replay']['enabled'] = True
        result = self.capture()
        self.assertEqual(result['status'], 'replay_passed')
        self.assertIsNone(result['waveform'])
        self.assertEqual(len(result['attempts']), 1)
        self.assertEqual(result['attempts'][0]['status'], 'pass')
        self.assertEqual(self.record['status'], 'timeout')
        with patch.object(debug, 'failure_records', return_value=[(self.record, Path('record'))]):
            report = debug.export(self.root, [], [], self.config, regression.diagnosis_context,
                                  replay_evidence={self.record['id']: result})
        self.addCleanup(shutil.rmtree, report['root'])
        case = Path(report['cases']) / 'case'
        self.assertFalse((case / 'waveform-unavailable.md').exists())
        self.assertIn('原测超时，重放通过', (case / 'analysis.md').read_text())
        text, _ = debug.ci_tables(self.root, [self.record], 1, 0, 1)
        self.assertIn('| 1 | 0 | 0 | 0 | 1 | ➖ | 0/1 | 0/1 |', text)
        self.assertIn('原测超时，重放未复现 | ➖ | 重放通过 |', text)

    def test_missing_anchor_preserves_unsuccessful_lightsss_log(self):
        self.write_emu('print("no good trap")\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        self.record.update(status='timeout', evidence='T: 0')
        result = self.capture()
        self.assertEqual(result['status'], 'unavailable')
        self.assertIn('no original cycleCnt', result['error'])
        self.assertEqual(result['attempts'][0]['status'], 'failed')
        self.assertTrue(Path(result['attempts'][0]['log_path']).is_file())

    def test_oversize_lightsss_discards_partial_file_and_retries_short_window(self):
        self.write_emu('from pathlib import Path\nimport sys,time\nif "--enable-fork" in sys.argv:\n'
                       '    Path("partial.vcd").write_bytes(b"x" * (3 * 1024 ** 2))\n'
                       '    time.sleep(10)\n' + self.emu.read_text())
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        self.limits.update(max_wave_mib=1, max_case_disk_mib=8)
        result = self.capture()
        self.assertEqual(result['attempts'][0]['status'], 'wave_limit')
        self.assertFalse((self.root / 'work' / self.record['id'] / 'attempt-0/partial.vcd').exists())
        self.assertEqual(result['attempts'][1]['retry_reason'], 'wave_limit')
        self.assertEqual(result['requested_cycle_window'], (744, 1100))
        self.assertEqual(result['status'], 'captured')

    def test_timeout_is_exactly_original_runtime_times_ten(self):
        for elapsed in [0.02, 10, 500, 2000]:
            with self.subTest(elapsed=elapsed):
                limits, policy = debug.execution_limits(dict(self.record, elapsed_seconds=elapsed), self.limits)
                self.assertEqual(limits['timeout_seconds'], elapsed * 10)
                self.assertEqual(policy['multiplier'], 10)
                self.assertEqual(policy['original_execution_seconds'], elapsed)
                self.assertEqual(policy['basis'], 'legacy_record')
        self.assertEqual(self.limits['timeout_seconds'], 2)

    def test_timeout_uses_failure_attempt_not_staging_or_accumulated_retries(self):
        record = dict(self.record, elapsed_seconds=900,
                      attempts=[dict(elapsed_seconds=20), dict(elapsed_seconds=100)])
        limits, policy = debug.execution_limits(record, self.limits)
        self.assertEqual(limits['timeout_seconds'], 1000)
        self.assertEqual(policy['basis'], 'original_attempt')
        record['status'] = 'flaky'
        limits, policy = debug.execution_limits(record, self.limits)
        self.assertEqual(limits['timeout_seconds'], 200)
        self.assertEqual(policy['original_execution_seconds'], 20)

    def test_missing_or_invalid_runtime_uses_explicit_bounded_fallback(self):
        for elapsed in [None, 0, -1, True, '100', float('nan'), float('inf'), 10 ** 400, 1.7e308]:
            with self.subTest(elapsed=elapsed):
                record = dict(self.record, elapsed_seconds=900, attempts=[dict(elapsed_seconds=elapsed)])
                limits, policy = debug.execution_limits(record, self.limits)
                self.assertEqual(limits['timeout_seconds'], self.limits['timeout_seconds'])
                self.assertIsNone(policy['original_execution_seconds'])
                self.assertEqual(policy['basis'], 'configured_fallback')
        limits, policy = debug.execution_limits(self.record, self.limits)
        self.assertEqual(limits['timeout_seconds'], 2)
        self.assertEqual(policy['basis'], 'configured_fallback')

    def test_cycle_cap_reaches_original_failure_and_post_error_window(self):
        record = dict(self.record, elapsed_seconds=500, evidence=DIFF + '\ncycleCnt = 3,000,000')
        limits, _ = debug.execution_limits(record, self.limits)
        self.assertEqual(limits['max_cycles'], 3000101)
        command = debug.replay_command(self.profile, self.config, record, self.root / 'attempt', self.slot,
                                 'window', limits)
        self.assertEqual(command[command.index('--max-cycles') + 1], '3000101')
        self.assertEqual(command[command.index('-e') + 1], '3000100')
        record['evidence'] = DIFF
        limits, _ = debug.execution_limits(record, self.limits)
        self.assertEqual(limits['max_cycles'], self.limits['max_cycles'])

    def test_both_capture_attempts_use_dynamic_timeout_instead_of_fixed_ceiling(self):
        self.record.update(elapsed_seconds=900, attempts=[dict(elapsed_seconds=0.02), dict(elapsed_seconds=0.4)])
        self.limits['timeout_seconds'] = 0.01
        result = self.capture()
        self.assertEqual(result['status'], 'captured')
        self.assertEqual(len(result['attempts']), 2)
        self.assertEqual(result['replay_limits']['timeout_seconds'], 4)
        self.assertEqual(result['timeout_policy']['basis'], 'original_attempt')
        for attempt in result['attempts']:
            self.assertEqual(attempt['timeout_seconds'], 4)
            self.assertEqual(attempt['requested_timeout_seconds'], 4)
            self.assertFalse(attempt['total_deadline_limited'])
        adapted = debug.adapter_evidence(result)
        self.assertEqual(adapted['attempts'][0]['timeout_seconds'], 4)

    def test_total_deadline_still_bounds_dynamic_runtime_and_cleans_up(self):
        self.write_emu('import time\ntime.sleep(60)\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        self.record['attempts'] = [dict(elapsed_seconds=100)]
        self.limits['max_attempts'] = 1
        work = self.root / 'work'
        work.mkdir()
        with patch.object(regression, 'admit', return_value=dict(slots=[self.slot])):
            result = debug.capture(self.record, self.config, self.artifacts, self.profile, work,
                                    self.limits, time.monotonic() + 0.2, 1024 ** 3)
        attempt = result['attempts'][0]
        self.assertEqual(attempt['status'], 'timeout')
        self.assertEqual(attempt['requested_timeout_seconds'], 1000)
        self.assertLessEqual(attempt['timeout_seconds'], 0.2)
        self.assertTrue(attempt['total_deadline_limited'])
        self.assertIsNone(result['waveform'])

    def test_resource_wait_does_not_reduce_individual_runtime_allowance(self):
        self.record['attempts'] = [dict(elapsed_seconds=0.2)]
        self.limits['max_attempts'] = 1
        def admit(*arguments, **options):
            time.sleep(0.1)
            return dict(slots=[self.slot])
        with patch.object(debug, 'wait_for_admission', side_effect=admit):
            result = self.capture()
        self.assertEqual(result['attempts'][0]['timeout_seconds'], 2)
        self.assertFalse(result['attempts'][0]['total_deadline_limited'])

    def test_closed_stdout_and_fork_descendant_still_get_timeout_cleanup(self):
        pidfile = self.root / 'child.pid'
        self.write_emu('import os,time\nchild = os.fork()\nif child == 0:\n'
                       '    open(' + repr(str(pidfile)) + ', "w").write(str(os.getpid()))\n'
                       'os.close(1)\nos.close(2)\ntime.sleep(60)\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        # The deadline includes Python startup. Let the fixture fork before testing cleanup.
        self.limits.update(timeout_seconds=1, max_attempts=1)
        result = self.capture()
        self.assertEqual(result['attempts'][0]['status'], 'timeout')
        child = int(pidfile.read_text())
        status = Path(f'/proc/{child}/stat')
        if status.exists():
            self.assertEqual(status.read_text().rsplit(')', 1)[1].split()[0], 'Z')

    def test_wave_budget_stops_writer_and_does_not_publish_partial_file(self):
        self.write_emu('from pathlib import Path\nimport sys\n'
                       'Path("oversize.vcd").write_bytes(b"x" * (4 * 1024 ** 2))\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        self.limits.update(max_wave_mib=1, max_case_disk_mib=8, max_attempts=1)
        result = self.capture()
        self.assertIsNone(result['waveform'])
        self.assertTrue(all(path.stat().st_size <= 8 * 1024 ** 2 for path in
                            (self.root / 'work').rglob('*.vcd')))

    def test_case_disk_budget_counts_sidecars_and_unlinked_writer_files(self):
        sidecar = self.root / 'waveform.fst.hier'
        sidecar.write_bytes(b'h' * 1024)
        with tempfile.TemporaryFile(dir=self.root) as hidden:
            hidden.write(b'x' * (1024 ** 2))
            hidden.flush()
            self.assertGreaterEqual(debug.case_disk_bytes(self.root, os.getpid()), 1024 ** 2 + 1024)

    def test_temporary_writer_file_has_separate_bounded_headroom(self):
        self.write_emu('from pathlib import Path\nimport sys\n'
                       'Path("waveform.fst.hier").write_bytes(b"x" * (2 * 1024 ** 2))\n'
                       'Path("work-size").write_text(str(Path("waveform.fst.hier").stat().st_size))\n'
                       'print(' + repr(DIFF) + ', flush=True)\nsys.exit(1)\n')
        self.profile['emu_sha256'] = ai_adapter.digest(self.emu)
        self.limits.update(max_wave_mib=1, max_case_disk_mib=8, max_attempts=1)
        result = self.capture()
        self.assertEqual(result['status'], 'unavailable')
        self.assertEqual((self.root / 'work' / self.record['id'] / 'attempt-0/work-size').read_text(), str(2 * 1024 ** 2))

    def test_missing_profile_is_explicit_for_every_failure(self):
        run = self.root / 'run'
        run.mkdir()
        regression.write_json(run / 'artifacts.json', self.artifacts)
        self.config['replay'] = dict(enabled=True)
        with patch.object(debug, 'failure_records', return_value=[(self.record, Path('record'))]):
            result = debug.collect(run, self.config)
        self.assertIn('no sealed trace-capable', result[self.record['id']]['error'])

    def test_case_budget_keeps_unavailable_entries_including_interrupted(self):
        run = self.root / 'run'
        run.mkdir()
        regression.write_json(run / 'artifacts.json', self.artifacts)
        self.config['replay'] = dict(enabled=True, max_cases=1)
        records = [dict(self.record, id=str(index), status='interrupted' if index == 2 else 'failed')
                   for index in range(3)]
        with patch.object(debug, 'failure_records', return_value=[(item, Path('record')) for item in records]):
            result = debug.collect(run, self.config)
        self.assertEqual(set(result), {'0', '1', '2'})
        self.assertIn('no sealed trace-capable', result['0']['error'])
        self.assertIn('budget exhausted', result['2']['error'])

    def test_busy_host_lock_still_returns_per_case_unavailable_evidence(self):
        run = self.root / 'run'
        run.mkdir()
        regression.write_json(run / 'artifacts.json', self.artifacts)
        self.config['replay'] = dict(enabled=True)
        with patch.object(debug, 'failure_records', return_value=[(self.record, Path('record'))]), \
                patch.object(regression, 'HostLock', side_effect=RuntimeError('host busy')):
            result = debug.collect(run, self.config)
        self.assertIn('preflight/resource failure', result[self.record['id']]['error'])

    def test_invalid_config_limits_rejected(self):
        for key, value in [('max_attempts', 3),
                           ('max_wave_mib', 0), ('timeout_seconds', -1), ('mode', 'shell')]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                debug.replay_settings(dict(replay={key: value}))

    def test_proc_readonly_stdin_is_skipped_and_writable_permission_is_reported(self):
        stdin = SimpleNamespace(name='0', stat=Mock())
        stdout = SimpleNamespace(name='1', stat=Mock(side_effect=PermissionError))
        descriptors = Mock(spec=Path)
        descriptors.glob.return_value = [stdin, stdout]

        def case_path(path):
            # Leave workspace traversal to pathlib, including rglob's internal calls to glob.
            return descriptors if str(path) == '/proc/123/fd' else Path(path)

        def proc_read(path, default=''):
            return 'flags:\t01' if str(path).endswith('fdinfo/1') else ''

        warnings = set()
        with patch.object(debug, 'Path', side_effect=case_path), \
                patch.object(regression, 'read', side_effect=proc_read):
            self.assertGreater(debug.case_disk_bytes(self.root, 123, warnings), 0)
        stdin.stat.assert_not_called()
        stdout.stat.assert_called_once_with()
        self.assertTrue(any('partial' in message for message in warnings))

    def test_workspace_permission_errors_are_not_hidden(self):
        original_stat = Path.stat
        def denied(path, *arguments, **options):
            if path == self.emu:
                raise PermissionError(str(path))
            return original_stat(path, *arguments, **options)
        with patch.object(Path, 'stat', denied), self.assertRaises(PermissionError):
            debug.case_disk_bytes(self.root)

    def test_shared_reservations_remain_active_until_worker_cleanup(self):
        run = self.root / 'reschedule'
        run.mkdir()
        regression.write_json(run / 'artifacts.json', self.artifacts)
        self.config['replay'] = dict(enabled=True, max_workers=1, max_cases=3, max_case_disk_mib=1,
                                     max_wave_mib=1, profiles=dict(verilator='fixture'))
        records = [(dict(self.record, id=str(i)), Path('record')) for i in range(3)]
        barrier = threading.Barrier(2)
        observed = []
        reservations = {}
        release = threading.Event()
        def admit(config, active, requested):
            used = {slot['cpu'] for slot in active}
            observed.append(used)
            available = sorted({0, 1} - used)
            if not available:
                raise RuntimeError('host busy')
            return dict(slots=[dict(cpu=cpu) for cpu in available[:requested]])
        def capture(record, config, artifacts, profile, work, limits, deadline, allowance, reservation):
            reservations[record['id']] = reservation['slots'][0]['cpu']
            if record['id'] != '2':
                barrier.wait(timeout=3)
            if record['id'] == '0':
                self.assertTrue(release.wait(3))
            if record['id'] == '1':
                raise RuntimeError('worker failed')
            if record['id'] == '2':
                release.set()
            return dict(status='unavailable')
        with patch.object(debug, 'failure_records', return_value=records), \
                patch.object(regression, 'local_scratch', return_value=self.root), \
                patch.object(regression, 'admit', side_effect=admit), \
                patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'capture', side_effect=capture):
            results = debug.collect_local(run, self.config)
        self.assertIn('worker failed', results['1']['error'])
        self.assertIn({0}, observed)
        self.assertEqual(reservations, {'0': 0, '1': 1, '2': 1})

    def test_parallel_collection_reserves_budget_and_keeps_case_results(self):
        run = self.root / 'parallel-run'
        run.mkdir()
        regression.write_json(run / 'artifacts.json', self.artifacts)
        self.config['replay'] = dict(enabled=True, max_workers=2, max_cases=16, max_case_disk_mib=1, max_wave_mib=1,
                                    max_total_wave_mib=1, profiles=dict(verilator='fixture'))
        records = [dict(self.record, id=str(index)) for index in range(16)]
        barrier = threading.Barrier(16)
        allowances = []
        slots = []
        def admit(config, active, requested):
            self.assertEqual(requested, 16)
            return dict(slots=[dict(cpu=cpu, cpus=[cpu], node=0) for cpu in range(requested)])
        def capture(record, config, artifacts, profile, work, limits, deadline, allowance, reservation):
            allowances.append(allowance)
            slots.append(reservation['slots'][0]['cpu'])
            directory = work / regression.name(record['id'])
            directory.mkdir()
            (directory / 'wave.vcd').write_bytes(b'x' * allowance)
            barrier.wait(timeout=2)
            return dict(status='captured', case_id=record['id'], waveform=dict(path='fixture'))
        with patch.object(debug, 'failure_records', return_value=[(item, Path('record')) for item in records]), \
                patch.object(regression, 'local_scratch', return_value=self.root), \
                patch.object(regression, 'admit', side_effect=admit), \
                patch.object(debug, 'load_profile', return_value=self.profile) as profile, \
                patch.object(debug, 'capture', side_effect=capture):
            results = debug.collect_local(run, self.config)
        self.assertEqual(set(results), {str(i) for i in range(16)})
        self.assertTrue(all(item['status'] == 'captured' for item in results.values()))
        self.assertEqual(set(slots), set(range(16)))
        self.assertEqual(sum(allowances), 1024 ** 2)
        self.assertEqual(allowances, [64 * 1024] * 16)
        profile.assert_called_once()
        index = regression.load(next(self.root.glob('sting-replay-*/index.json')))
        self.assertEqual(index['waveform_bytes'], 1024 ** 2)

    def test_explicit_replay_slots_limit_reservations_but_process_all_cases(self):
        run = self.root / 'serial'
        run.mkdir()
        regression.write_json(run / 'artifacts.json', self.artifacts)
        self.config['replay'] = dict(enabled=True, max_cases=3, max_case_disk_mib=1,
                                     profiles=dict(verilator='fixture'))
        records = [(dict(self.record, id=str(i)), Path('record')) for i in range(3)]
        with patch.object(debug, 'failure_records', return_value=records), \
                patch.object(regression, 'local_scratch', return_value=self.root), \
                patch.object(regression, 'admit', return_value=dict(slots=[self.slot])) as admit, \
                patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'capture', return_value=dict(status='unavailable')) as capture:
            results = debug.collect(run, self.config, replay_slots=1)
        self.assertEqual(len(results), 3)
        self.assertEqual(capture.call_count, 3)
        self.assertEqual([c.kwargs['requested'] for c in admit.call_args_list], [1, 1, 1])
        self.assertTrue(all(not c.kwargs['active'] for c in admit.call_args_list))

    def test_parallel_collection_stop_prevents_new_work_and_releases_reservations(self):
        run = self.root / 'stopped-run'
        run.mkdir()
        regression.write_json(run / 'artifacts.json', self.artifacts)
        self.config['replay'] = dict(enabled=True, max_case_disk_mib=1, profiles=dict(verilator='fixture'))
        records = [dict(self.record, id=str(index)) for index in range(2)]
        def capture(record, config, artifacts, profile, work, limits, deadline, allowance, reservation):
            regression.STOP.set()
            raise RuntimeError('interrupted')
        with patch.object(debug, 'failure_records', return_value=[(item, Path('record')) for item in records]), \
                patch.object(regression, 'local_scratch', return_value=self.root), \
                patch.object(regression, 'admit', return_value=dict(slots=[self.slot])) as admit, \
                patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'capture', side_effect=capture) as captured:
            results = debug.collect_local(run, self.config)
        captured.assert_called_once()
        admit.assert_called_once()
        self.assertIn('interrupted', results['0']['error'])
        self.assertIn('interrupted', results['1']['error'])

    def test_seal_rejects_trace_disabled_model_and_changed_sources(self):
        build = self.root / 'build/verilator-compile'
        build.mkdir(parents=True)
        binary = build / 'emu'
        shutil.copy2(self.emu, binary)
        snapshot = self.root / 'before.json'
        source = self.root / 'source.scala'
        source.write_text('class Core')
        regression.write_json(snapshot, dict(created_at=time.time() - 10, dut=self.config['dut'],
            sources={str(source): ai_adapter.digest(source)}))
        flags = build / 'VSimTop_classes.mk'
        generated = build.parent / 'perfCCT.cpp'
        generated.write_text('void init_perfcct() {}')
        flags.write_text('VM_TRACE = 0\nVM_TRACE_FST = 0\n')
        with patch.object(regression, 'check_binary'), \
                patch.object(regression, 'inspect_binary', return_value=dict(threads=8)):
            with self.assertRaisesRegex(ValueError, 'lacks compiled trace'):
                debug.seal_profile(self.config, snapshot, binary, 'verilator', 'fst', self.root / 'profile.json', build)
            flags.write_text('VM_TRACE = 1\nVM_TRACE_FST = 1\n')
            profile = debug.seal_profile(self.config, snapshot, binary, 'verilator', 'fst', self.root / 'profile.json', build)
            self.assertEqual(profile['threads'], 8)
            manifest = regression.load(profile['source_manifest'])
            self.assertEqual(manifest['sources'][str(generated.resolve())], ai_adapter.digest(generated))
            source.write_text('class OtherCore')
            with self.assertRaisesRegex(ValueError, 'source changed'):
                debug.seal_profile(self.config, snapshot, binary, 'verilator', 'fst', self.root / 'other-profile.json', build)

    def test_trace_disabled_profile_is_valid_only_for_logs_only_diagnosis(self):
        build = self.root / 'build/verilator-compile'
        build.mkdir(parents=True)
        binary = build / 'emu'
        shutil.copy2(self.emu, binary)
        snapshot = self.root / 'before.json'
        regression.write_json(snapshot, dict(created_at=time.time() - 10, dut=self.config['dut'], sources={}))
        flags = build / 'VSimTop_classes.mk'
        flags.write_text('VM_TRACE = 0\nVM_TRACE_FST = 0\n')
        config = copy.deepcopy(self.config)
        config['replay'] = dict(enabled=False)
        destination = self.root / 'profile.json'
        with patch.object(regression, 'check_binary'), \
                patch.object(regression, 'inspect_binary', return_value=dict(threads=8, detection='fixture')):
            profile = debug.seal_profile(config, snapshot, binary, 'verilator', None, destination, build)
            self.assertIsNone(profile['format'])
            self.assertEqual(debug.load_profile(destination, config, 'verilator')['threads'], 8)
            config['replay']['enabled'] = True
            with self.assertRaisesRegex(ValueError, 'unsupported native waveform'):
                debug.load_profile(destination, config, 'verilator')
            flags.write_text('VM_TRACE = 1\nVM_TRACE_FST = 1\n')
            with self.assertRaisesRegex(ValueError, 'expected a trace-disabled'):
                debug.seal_profile(config, snapshot, binary, 'verilator', None, destination, build)

    def test_legacy_profile_allows_runtime_update_but_rejects_changed_dut(self):
        source_root = self.root / 'repo'
        runtime = source_root / 'scripts/sting/ai_adapter.py'
        documentation = source_root / 'scripts/sting/README.md'
        dut = source_root / 'src/main/Core.scala'
        build_config = source_root / 'scripts/sting/debug.mk'
        for source in [runtime, documentation, dut, build_config]:
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text('original')
        manifest = self.root / 'sealed.sources.json'
        regression.write_json(manifest, dict(repository=str(source_root), dut=self.config['dut'],
            sources={str(source): ai_adapter.digest(source) for source in [runtime, documentation, dut, build_config]}))
        profile = dict(emu=str(self.emu), emu_sha256=ai_adapter.digest(self.emu),
                       dut=self.config['dut'], backend='verilator', threads=8, format='fst',
                       source_manifest=str(manifest), source_manifest_sha256=ai_adapter.digest(manifest))
        destination = self.root / 'sealed.json'
        regression.write_json(destination, profile)
        runtime.write_text('updated runtime')
        documentation.write_text('updated documentation')
        with patch.object(regression, 'check_binary'), patch.object(regression, 'verify_simulation'):
            loaded = debug.load_profile(destination, self.config, 'verilator')
            self.assertEqual(loaded['debug_runtime_changes'][0]['path'], str(runtime))
            self.assertEqual(len(loaded['debug_runtime_changes']), 2)
            for source in [runtime, documentation]:
                source.unlink()
            changes = debug.load_profile(destination, self.config, 'verilator')['debug_runtime_changes']
            self.assertEqual({item['path'] for item in changes}, {str(runtime), str(documentation)})
            self.assertTrue(all(item['current_sha256'] is None for item in changes))
            for source in [dut, build_config]:
                source.write_text('changed')
                with self.assertRaisesRegex(ValueError, 'sources no longer match'):
                    debug.load_profile(destination, self.config, 'verilator')
                source.unlink()
                with self.assertRaises(FileNotFoundError):
                    debug.load_profile(destination, self.config, 'verilator')
                source.write_text('original')

    def test_admission_wait_is_visible_and_still_bounded(self):
        directory = self.root / 'admission-test'
        directory.mkdir()
        admitted = dict(slots=[self.slot])
        with patch.object(regression, 'admit', side_effect=[RuntimeError('NUMA memory unavailable'), admitted]), \
                patch.object(debug.time, 'monotonic', return_value=10), \
                patch.object(regression.STOP, 'wait') as sleeper, \
                patch('builtins.print') as output:
            self.assertEqual(debug.wait_for_admission(self.config, directory, 100), admitted)
        sleeper.assert_called_once_with(5)
        self.assertIn('重放等待', output.call_args.args[0])
        self.assertIn('90 秒', output.call_args.args[0])
        self.assertIn('NUMA memory unavailable', regression.load(directory / 'admission-wait.json')['error'])

    def test_logs_only_collection_supplies_source_identity_without_replaying(self):
        config = copy.deepcopy(self.config)
        config['replay'] = dict(enabled=False)
        config['simulation']['build_profile'] = str(self.root / 'profile.json')
        with patch.object(debug, 'load_profile', return_value=self.profile), \
                patch.object(debug, 'failure_records', return_value=[(self.record, self.root / 'record.json')]), \
                patch.object(debug, 'collect_local') as capture:
            evidence = debug.collect(self.root, config)
        capture.assert_not_called()
        item = evidence[self.record['id']]
        self.assertEqual(item['status'], 'logs_only')
        self.assertEqual(item['source_manifest_sha256'], self.profile['source_manifest_sha256'])
        self.assertIsNone(item['waveform'])

    @patch('regression.verify_gsim_binary')
    def test_gsim_without_print_blackbox_requires_sealed_fir_identity(self, check_symbols):
        build = self.root / 'build/gsim-compile'
        build.mkdir(parents=True)
        fir = build.parent / 'rtl/SimTop.fir'
        fir.parent.mkdir()
        fir.write_text('  module CommitIDModule :\n'
                       '    connect io.commitID, UInt<40>(0h' + self.config['dut']['commit'][:10] + ')\n'
                       '    connect io.dirty, UInt<1>(0h0)\n')
        binary = build / 'emu'
        shutil.copyfile(self.emu, binary)
        binary.chmod(0o755)
        snapshot = self.root / 'before.json'
        regression.write_json(snapshot, dict(created_at=time.time() - 10, dut=self.config['dut'], sources={}))
        config = copy.deepcopy(self.config)
        config['paths']['emu'] = str(binary)
        config['simulation'] = dict(backend='gsim', threads=1)
        with self.assertRaisesRegex(RuntimeError, 'sealed simulation.build_profile'):
            regression.check_binary(config)
        profile_path = self.root / 'profile.json'
        with patch.dict(os.environ, GSIM_BIN='custom-gsim'), patch.object(shutil, 'which', return_value=None) as which:
            profile = debug.seal_profile(config, snapshot, binary, 'gsim', 'fst', profile_path, build)
            which.assert_called_with('custom-gsim')
        check_symbols.assert_called()
        self.assertEqual(profile['gsim_identity']['fir_sha256'], ai_adapter.digest(fir))
        config['simulation']['build_profile'] = str(profile_path)
        regression.check_binary(config)
        config['replay']['enabled'] = False
        logs_profile = debug.seal_profile(config, snapshot, binary, 'gsim', None, profile_path, build)
        self.assertIsNone(logs_profile['format'])
        self.assertEqual(debug.load_profile(profile_path, config, 'gsim')['threads'], 1)
        regression.check_binary(config)
        config['replay']['enabled'] = True
        with self.assertRaisesRegex(ValueError, 'unsupported native waveform format'):
            debug.load_profile(profile_path, config, 'gsim')
        debug.seal_profile(config, snapshot, binary, 'gsim', 'fst', profile_path, build)
        binary.write_text('different binary')
        with self.assertRaisesRegex(ValueError, 'EMU identity changed'):
            regression.check_binary(config)

    def test_gsim_seal_rejects_wrong_or_missing_fir_identity(self):
        build = self.root / 'build/gsim-compile'
        build.mkdir(parents=True)
        fir = build.parent / 'rtl/SimTop.fir'
        fir.parent.mkdir()
        snapshot = self.root / 'before.json'
        regression.write_json(snapshot, dict(created_at=time.time() - 10, dut=self.config['dut'], sources={}))
        for contents in ['  module Other :\n', '  module CommitIDModule :\n'
                         '    connect io.commitID, UInt<40>(0h0000000000)\n'
                         '    connect io.dirty, UInt<1>(0h0)\n']:
            fir.write_text(contents)
            binary = build / 'emu'
            shutil.copyfile(self.emu, binary)
            binary.chmod(0o755)
            with self.assertRaisesRegex(ValueError, 'FIR commit/dirty'):
                debug.seal_profile(self.config, snapshot, binary, 'gsim', 'fst', self.root / 'profile.json', build)

    def test_delivery_cannot_borrow_another_cases_wave(self):
        captured = self.capture()
        captured['case_id'] = 'another-case'
        with patch.object(debug, 'failure_records', return_value=[(self.record, Path('record'))]):
            result = debug.export(self.root, [], [], self.config, regression.diagnosis_context,
                                     replay_evidence={self.record['id']: captured})
        self.addCleanup(shutil.rmtree, result['root'])
        index = regression.load(result['index'])
        self.assertFalse(index['entries'][0]['complete'])
        self.assertIn('mismatch', (Path(index['entries'][0]['directory']) / 'waveform-unavailable.md').read_text())

    def test_delivery_preserves_timeout_diagnostics_and_rejects_changed_attachment(self):
        captured = self.capture()
        source = self.root / 'timeout-diagnostics.json'
        source.write_text('{"reason":"replay execution timeout"}')
        captured['attempts'][-1]['diagnostic_files'].append(dict(
            path=str(source), sha256=ai_adapter.digest(source), bytes=source.stat().st_size))
        with patch.object(debug, 'failure_records', return_value=[(self.record, Path('record'))]):
            result = debug.export(self.root, [], [], self.config, regression.diagnosis_context,
                                     replay_evidence={self.record['id']: captured})
        self.addCleanup(shutil.rmtree, result['root'])
        target = Path(regression.load(result['index'])['entries'][0]['directory'])
        copied = target / 'attempt-1-timeout-diagnostics.json'
        self.assertEqual(copied.read_text(), source.read_text())
        self.assertIn(copied.name, (target / 'analysis.md').read_text())
        source.write_text('changed')
        with patch.object(debug, 'failure_records', return_value=[(self.record, Path('record'))]):
            changed = debug.export(self.root, [], [], self.config, regression.diagnosis_context,
                                      replay_evidence={self.record['id']: captured})
        self.addCleanup(shutil.rmtree, changed['root'])
        target = Path(regression.load(changed['index'])['entries'][0]['directory'])
        self.assertFalse((target / copied.name).exists())
        facts = regression.load(target / 'evidence.json')['case_facts']
        self.assertIn('identity/size mismatch', facts['diagnostic_delivery_errors'][0])

    def test_delivery_has_own_waveform_and_machine_readable_evidence(self):
        captured = self.capture()
        group = dict(fingerprint='case', members=[self.record['id']])
        diagnosis = dict(fingerprint='case', scope='case', diagnosis=(
            '# Bug 原因（波形和代码证据）\n契约：sting-debug-v1；状态：pending_human_review。\n'
            '测试替身：证据不足，不能判定真实 DUT 根因。\n# 如何修改\n补充真实构建及复现验证。'))
        diagnosis['evidence_assessment'] = dict(waveform_inspected=True, matched_source_inspected=True)
        with patch.object(debug, 'failure_records', return_value=[(self.record, Path('record'))]):
            result = debug.export(self.root, [group], [diagnosis], self.config, regression.diagnosis_context,
                                     replay_evidence={self.record['id']: captured})
        self.addCleanup(shutil.rmtree, result['root'])
        entry = regression.load(result['index'])['entries'][0]
        self.assertTrue(entry['complete'])
        expected_files = {'analysis.md', 'waveform.vcd', 'evidence.json',
                          'attempt-0-replay-progress.jsonl', 'attempt-1-replay-progress.jsonl'}
        self.assertEqual({path.name for path in Path(entry['directory']).iterdir()},
                         expected_files)
        visible = self.root / 'failures' / Path(entry['directory']).name
        self.assertEqual({path.name for path in visible.iterdir()}, expected_files)
        self.assertFalse((visible / 'waveform.vcd').is_symlink())
        self.assertEqual(ai_adapter.digest(visible / 'waveform.vcd'), captured['waveform']['sha256'])
        diagnosis.pop('evidence_assessment')
        with patch.object(debug, 'failure_records', return_value=[(self.record, Path('record'))]):
            uninspected = debug.export(self.root, [group], [diagnosis], self.config, regression.diagnosis_context,
                                         replay_evidence={self.record['id']: captured})
        self.addCleanup(shutil.rmtree, uninspected['root'])
        incomplete = regression.load(uninspected['index'])['entries'][0]
        self.assertFalse(incomplete['complete'])
        self.assertIn('调查状态：incomplete', (Path(incomplete['directory']) / 'analysis.md').read_text())
