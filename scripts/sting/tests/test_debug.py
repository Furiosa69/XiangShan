import argparse
import os
from pathlib import Path
import shutil
import sys
import tempfile
import subprocess
import threading
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import debug
import regression


class DebugEntryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='sting-debug-entry-')
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name)
        self.config = regression.load_config(debug.DEFAULT_CONFIG)
        self.config['paths']['corpus'] = str(self.state / 'corpus')
        Path(self.config['paths']['corpus']).mkdir()
        self.config['paths']['results'] = str(self.state / 'results')
        regression.write_json(self.state / 'config.json', self.config)
        patcher = patch.object(debug, 'STATE', self.state)
        patcher.start()
        self.addCleanup(patcher.stop)
        regression.STOP.clear()
        self.addCleanup(regression.STOP.clear)

    def arguments(self, **overrides):
        return argparse.Namespace(**dict(dict(num=5, selection='smallest',
                                              selection_seed=1, diagnose_only=False, run_dir=None), **overrides))

    def test_prepare_pins_profile_and_snapshot_without_changing_input(self):
        with patch.object(regression, 'verify_injected_sources'), \
                patch.object(debug, 'source_snapshot', return_value={'sources': 'fixture'}):
            debug.prepare(self.config, 'DefaultConfig', 'fst')
        config = regression.load(self.state / 'config.json')
        self.assertTrue(config['ai']['auto_diagnose'])
        self.assertEqual(config['replay']['profiles']['verilator'], str(self.state / 'profile.json'))
        self.assertEqual(regression.load(self.state / 'before.json'), {'sources': 'fixture'})
        self.assertNotEqual(self.config['replay']['profiles']['verilator'], str(self.state / 'profile.json'))

    def test_prepare_uses_selected_configuration_and_disables_unrequested_waveform(self):
        with patch.object(regression, 'verify_injected_sources'), \
                patch.object(debug, 'source_snapshot', return_value={'sources': 'fixture'}):
            debug.prepare(self.config, 'OtherConfig')
        config = regression.load(self.state / 'config.json')
        self.assertEqual(config['dut']['config'], 'OtherConfig')
        self.assertFalse(config['replay']['enabled'])
        self.assertEqual(config['ai']['waveform_rounds'], 0)
        self.assertIsNone(config['local_build']['trace_format'])
        self.assertEqual(config['simulation']['build_profile'], str(self.state / 'profile.json'))

    def test_native_trace_options(self):
        for option, expected in [('', None), ('0', None), ('1', 'vcd'), ('VCD', 'vcd'),
                                 ('vcd', 'vcd'), ('fst', 'fst'), ('FST', 'fst')]:
            self.assertEqual(debug.trace_format(option), expected)
        with self.assertRaises(ValueError):
            debug.trace_format('unknown')

    def test_gsim_prepare_pins_single_thread_native_window_and_matching_profile(self):
        self.config['replay']['mode'] = 'lightsss'
        for trace in ['fst', None]:
            with self.subTest(trace=trace), patch.object(regression, 'verify_injected_sources'), \
                    patch.object(debug, 'source_snapshot', return_value={'sources': 'fixture'}):
                debug.prepare(self.config, 'OtherConfig', trace, backend='gsim')
            config = regression.load(self.state / 'config.json')
            self.assertEqual(config['simulation'], dict(backend='gsim', threads=1,
                             build_profile=str(self.state / 'profile.json')))
            self.assertEqual(config['dut']['config'], 'OtherConfig')
            self.assertEqual(config['replay']['profiles'], {'gsim': str(self.state / 'profile.json')})
            self.assertEqual(config['replay']['mode'], 'window')
            self.assertEqual(config['replay']['enabled'], trace is not None)
            self.assertTrue(config['ai']['auto_diagnose'])
            if trace is None:
                self.assertEqual(config['ai']['waveform_rounds'], 0)
        self.assertEqual(debug.trace_format('1', 'gsim'), 'fst')
        with self.assertRaisesRegex(ValueError, 'GSIM only supports FST'):
            debug.prepare(self.config, 'DefaultConfig', 'vcd', backend='gsim')

    def test_seal_routes_to_selected_backend_build_directory(self):
        for backend in ['gsim', 'verilator']:
            config = dict(self.config, simulation=dict(backend=backend), local_build=dict(trace_format='fst'))
            regression.write_json(self.state / 'config.json', config)
            with patch.object(debug, 'seal_profile') as seal:
                debug.seal()
            self.assertEqual(seal.call_args.args[3], backend)
            self.assertEqual(seal.call_args.args[-1], debug.ROOT / ('build/' + backend + '-compile'))

    def test_gsim_run_automatically_uses_sealed_backend_and_preserves_debug_settings(self):
        with patch.object(regression, 'verify_injected_sources'), \
                patch.object(debug, 'source_snapshot', return_value={'sources': 'fixture'}):
            debug.prepare(self.config, 'DefaultConfig', 'fst', backend='gsim')
        with patch.object(debug, 'load_profile') as profile, \
                patch.object(regression, 'dispatch_queue', return_value=0) as dispatch:
            self.assertEqual(debug.run(self.arguments(selection='random', stop_after_failures=3)), 0)
        self.assertEqual(profile.call_args.args[2], 'gsim')
        config = regression.load(dispatch.call_args.args[0].config)
        self.assertEqual(config['simulation']['backend'], 'gsim')
        self.assertEqual(config['simulation']['threads'], 1)
        self.assertEqual(config['replay']['mode'], 'window')
        self.assertNotIn('max_workers', config['replay'])
        self.assertNotIn('max_workers', config['resources'])
        self.assertEqual(config['queue']['stop_after_failures'], 0)
        self.assertTrue(config['ai']['enabled'])
        self.assertTrue(config['ai']['auto_diagnose'])

    def test_legacy_build_limits_do_not_propagate_to_new_runs(self):
        self.config['resources'].update(cpu_fraction=0.5, max_workers=5)
        self.config['servers'][0]['slots'] = 5
        self.config['replay']['max_workers'] = 2
        regression.write_json(self.state / 'config.json', self.config)
        with patch.object(debug, 'load_profile'), \
                patch.object(regression, 'dispatch_queue', return_value=0) as dispatch:
            self.assertEqual(debug.run(self.arguments(num=32)), 0)
        args = dispatch.call_args.args[0]
        runtime = regression.load(args.config)
        self.assertEqual(args.num, 32)
        self.assertNotIn('max_workers', runtime['resources'])
        self.assertNotIn('cpu_fraction', runtime['resources'])
        self.assertNotIn('slots', runtime['servers'][0])
        self.assertNotIn('max_workers', runtime['replay'])
        self.assertEqual(regression.load(self.state / 'config.json'), self.config)

    def test_gsim_isolated_build_switch_and_failed_seal_preserve_previous_profile(self):
        with patch.object(regression, 'verify_injected_sources'), \
                patch.object(debug, 'source_snapshot', return_value={'sources': {}}), \
                patch.object(debug, 'seal_profile') as seal:
            for backend in ['gsim', 'verilator']:
                workspace = self.state / backend
                debug.prepare(self.config, 'DefaultConfig', 'fst', backend, workspace)
                debug.seal(workspace)
                self.assertEqual(seal.call_args.args[2], workspace / 'build/emu')
                self.assertEqual(seal.call_args.args[-1], workspace / f'build/{backend}-compile')
            failed = self.state / 'failed'
            debug.prepare(self.config, 'DefaultConfig', 'fst', 'gsim', failed)
            seal.side_effect = RuntimeError('failed')
            with self.assertRaisesRegex(RuntimeError, 'failed'):
                debug.seal(failed)
        for backend, expected in [(None, 'verilator'), ('gsim', 'gsim')]:
            with patch.object(debug, 'load_profile') as load, \
                    patch.object(regression, 'dispatch_queue', return_value=0):
                debug.run(self.arguments(backend=backend))
                self.assertEqual(load.call_args.args[0], self.state / expected / 'build/sting-debug/profile.json')

    def test_gsim_probe_restores_only_a_missing_install_include(self):
        installed = self.state / 'tool/include'
        installed.mkdir(parents=True)
        (installed / 'gsimFst.h').write_text('native FST support')
        binary = self.state / 'tool/bin/gsim'
        binary.parent.mkdir()
        binary.write_bytes(b'\x00/tmp/tmp.abcdefghij/include\x00')
        private = self.state / 'tmp.abcdefghij'
        with patch.object(regression, 'Path', return_value=private) as constructor:
            self.assertTrue(regression.restore_gsim_include(binary))
            constructor.assert_called_once_with('/tmp/tmp.abcdefghij')
            self.assertFalse(regression.restore_gsim_include(binary))
            self.assertEqual((private / 'include').resolve(), installed)
            binary.write_bytes(b'\x00/opt/unrelated/include\x00')
            self.assertFalse(regression.restore_gsim_include(binary))

    def test_gsim_probe_checks_installed_header_when_cpp_was_emitted(self):
        binary = self.state / 'bin/gsim'
        binary.parent.mkdir()
        binary.touch()
        header = self.state / 'include/gsimFst.h'
        header.parent.mkdir()
        header.write_bytes(b'installed')
        def emit(command, cwd, **kwargs):
            (Path(cwd) / 'StingCheck0.cpp').touch()
            if emitted is not None:
                (Path(cwd) / 'gsimFst.h').write_bytes(emitted)
            return subprocess.CompletedProcess(command, 0)
        with patch.object(regression.shutil, 'which', return_value=str(binary)), \
                patch.object(regression.subprocess, 'run', side_effect=emit):
            for emitted in (None, b'other'):
                with self.assertRaisesRegex(RuntimeError, 'gsimFst.h'):
                    regression.preflight_gsim_fst()
            emitted = b'installed'
            regression.preflight_gsim_fst()

    def test_gsim_probe_rejects_other_emitter_errors_without_writing_links(self):
        with patch.object(regression.shutil, 'which', return_value=sys.executable), \
                patch.object(regression.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 1, stdout=b'unsupported input', stderr=b'')), \
                patch.object(regression, 'restore_gsim_include') as restore:
            with self.assertRaisesRegex(RuntimeError, 'unsupported input'):
                regression.preflight_gsim_fst()
            restore.assert_not_called()

    def test_gsim_profile_failure_never_dispatches_tests(self):
        config = dict(self.config, simulation=dict(backend='gsim', threads=1))
        regression.write_json(self.state / 'config.json', config)
        with patch.object(debug, 'load_profile', side_effect=ValueError('DUT identity differs')), \
                patch.object(regression, 'dispatch_queue') as dispatch:
            with self.assertRaisesRegex(ValueError, 'DUT identity differs'):
                debug.run(self.arguments())
        dispatch.assert_not_called()

    def build_resource_mocks(self, available_gib=256, cpus='', quota='max 100000',
                             memory_max='max', memory_current='0', free_gib=100):
        def read(path):
            path = str(path)
            if path == '/proc/meminfo':
                return f'MemAvailable: {available_gib * 1024 ** 2} kB'
            if path.endswith('/physical_package_id'):
                return '0'
            if path.endswith('/core_id'):
                return str(int(path.split('/cpu/cpu')[1].split('/')[0]) // 2)
            raise AssertionError(path)
        patches = [patch.object(debug.subprocess, 'run'),
                   patch.object(debug.os, 'sched_getaffinity', return_value=set(range(16))),
                   patch.object(regression, 'read', side_effect=read),
                   patch.object(regression, 'cgroup_snapshot', return_value=[dict(values={
                       'cpuset.cpus.effective': cpus, 'cpu.max': quota,
                       'memory.max': memory_max, 'memory.current': memory_current})]),
                   patch.object(debug.shutil, 'disk_usage', return_value=argparse.Namespace(
                       free=free_gib * regression.GIB)),
                   patch.object(regression, 'admit', side_effect=AssertionError('simulation admission used'))]
        for patcher in patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_build_does_not_require_idle_simulation_cores(self):
        self.build_resource_mocks()
        original = self.config['resources'].copy()
        debug.check_resources(self.config, 8)
        self.assertEqual(self.config['resources'], original)

    def test_parallel_models_require_two_memory_budgets_and_two_jobs(self):
        self.build_resource_mocks(available_gib=320)
        self.assertTrue(debug.check_resources(self.config, 8))
        self.assertFalse(debug.check_resources(self.config, 1))
        self.config['resources']['memory_reserve_gib'] = 65
        self.assertFalse(debug.check_resources(self.config, 8))

    def test_build_respects_cpu_quota(self):
        self.build_resource_mocks(quota='400000 100000')
        debug.check_resources(self.config, 3)
        with self.assertRaisesRegex(RuntimeError, 'job_ceiling=3'):
            debug.check_resources(self.config, 4)

    def test_build_allows_ninety_percent_of_single_threaded_cpuset(self):
        self.build_resource_mocks(cpus='0,2,4,6,8,10,12,14')
        debug.check_resources(self.config, 7)
        with self.assertRaisesRegex(RuntimeError, 'job_ceiling=7'):
            debug.check_resources(self.config, 8)

    def test_build_respects_cpuset_and_physical_core_count(self):
        self.build_resource_mocks(cpus='0-3')
        with self.assertRaisesRegex(RuntimeError, 'job_ceiling=2'):
            debug.check_resources(self.config, 4)

    def test_build_respects_remaining_cgroup_memory(self):
        self.build_resource_mocks(memory_max=str(200 * regression.GIB),
                                  memory_current=str(20 * regression.GIB))
        with self.assertRaisesRegex(RuntimeError, 'available_memory_gib=180.0'):
            debug.check_resources(self.config, 8)

    def test_single_job_still_requires_model_generation_memory(self):
        self.build_resource_mocks(available_gib=120)
        self.config['resources']['memory_reserve_gib'] = 0
        with self.assertRaisesRegex(RuntimeError, '128 GiB model generation'):
            debug.check_resources(self.config, 1)

    def test_build_respects_disk_reserve(self):
        self.build_resource_mocks(free_gib=0)
        with self.assertRaisesRegex(RuntimeError, 'scratch disk'):
            debug.check_resources(self.config, 8)

    def test_selection_is_explicit_and_random_seed_is_forwarded(self):
        with self.assertRaisesRegex(ValueError, '--selection'):
            debug.run(self.arguments(selection=None))
        with patch.object(debug, 'load_profile'), \
                patch.object(regression, 'dispatch_queue', return_value=0) as dispatch:
            debug.run(self.arguments(selection='random', selection_seed=17))
        self.assertEqual(dispatch.call_args.args[0].selection, 'random')
        self.assertEqual(dispatch.call_args.args[0].selection_seed, 17)

    def test_cli_concurrency_is_independent_of_count_and_legacy_limits(self):
        for flags, expected in [([], (0, 0)), (['--slots', '32'], (32, 0)),
                                (['--replay-slots', '12'], (0, 12)),
                                (['--slots', '32', '--replay-slots', '12', '--ai-slots', '7'], (32, 12))]:
            argv = ['debug.py', 'run', '--num', '100', '--selection', 'random', *flags]
            with self.subTest(flags=flags), patch.object(sys, 'argv', argv), \
                    patch.object(debug, 'load_profile'), \
                    patch.object(regression, 'dispatch_queue', return_value=0) as dispatch:
                self.assertEqual(debug.main(), 0)
                args = dispatch.call_args.args[0]
                self.assertEqual((args.slots, args.replay_slots), expected)
                self.assertEqual(args.ai_slots, 7 if '--ai-slots' in flags else 2)
                self.assertEqual(args.total, 100)

    def test_run_validates_profile_then_dispatches_five_cases(self):
        self.assertEqual(self.config['ai']['model'], 'gpt-6.3-astra')
        self.config['ai']['model'] = 'gpt-5.5'
        regression.write_json(self.state / 'config.json', self.config)
        with patch.object(debug, 'load_profile') as profile, \
                patch.object(regression, 'dispatch_queue', return_value=1) as dispatch:
            self.assertEqual(debug.run(self.arguments()), 1)
        profile.assert_called_once()
        arguments = dispatch.call_args.args[0]
        self.assertEqual((arguments.num, arguments.total), (5, 5))
        self.assertEqual((arguments.slots, arguments.replay_slots), (0, 0))
        config = regression.load(arguments.config)
        self.assertEqual(config['ai']['model'], 'gpt-6.3-astra')
        self.assertEqual(regression.load(self.state / 'config.json')['ai']['model'], 'gpt-5.5')
        self.assertTrue(config['ai']['auto_diagnose'])
        self.assertEqual(config['replay']['max_cases'], 5)
        self.assertTrue(config['queue']['compact_output'])
        self.assertEqual(config['ai']['controller_hostname'], debug.socket.gethostname())
        self.assertEqual(Path(regression.load(self.state / 'latest-run.json')['run_dir']).name,
                         config['queue']['output_name'])
        self.assertEqual(config['paths']['results'], self.config['paths']['results'])
        self.assertNotEqual(config['paths']['results'], config['paths']['corpus'])
        self.assertRegex(config['queue']['output_name'], r'^result\d{8}-\d{6}-[a-f0-9]{8}$')

    def test_readonly_results_prevents_start(self):
        with patch.object(debug, 'load_profile'), \
                patch.object(debug.os, 'access', return_value=False), \
                patch.object(regression, 'dispatch_queue') as dispatch:
            with self.assertRaisesRegex(PermissionError, '结果目录不可写'):
                debug.run(self.arguments())
        dispatch.assert_not_called()

    def test_stale_profile_prevents_start(self):
        with patch.object(debug, 'load_profile', side_effect=ValueError('changed')), \
                patch.object(regression, 'dispatch_queue') as dispatch:
            with self.assertRaisesRegex(ValueError, 'changed'):
                debug.run(self.arguments())
            dispatch.assert_not_called()

    def test_failure_threshold_applies_only_to_unbounded_runs(self):
        with patch.object(debug, 'load_profile'), \
                patch.object(regression, 'dispatch_queue', return_value=1) as dispatch:
            debug.run(self.arguments(num=200000, stop_after_failures=5))
        config = regression.load(dispatch.call_args.args[0].config)
        self.assertEqual(config['queue']['stop_after_failures'], 0)
        self.assertEqual(dispatch.call_args.args[0].total, 200000)
        with patch.object(debug, 'load_profile'), \
                patch.object(regression, 'dispatch_queue', return_value=1) as dispatch:
            debug.run(self.arguments(num=0, stop_after_failures=5))
        config = regression.load(dispatch.call_args.args[0].config)
        self.assertEqual(config['queue']['stop_after_failures'], 5)
        self.assertEqual(dispatch.call_args.args[0].total, 0)
        self.assertEqual(debug.replay_settings(config)['max_cases'], 1000)

    def test_interruption_keeps_run_pointer_for_later_diagnosis(self):
        def interrupt(arguments):
            regression.STOP.set()
            return 1
        with patch.object(debug, 'load_profile'), \
                patch.object(regression, 'dispatch_queue', side_effect=interrupt):
            self.assertEqual(debug.run(self.arguments()), 1)
        self.assertTrue((self.state / 'latest-run.json').is_file())

    def test_diagnose_only_uses_partial_records_and_does_not_start_tests(self):
        self.config['ai']['model'] = 'gpt-5.5'
        directory = self.state / 'previous-run'
        directory.mkdir()
        regression.write_json(self.state / 'latest-run.json', dict(run_dir=str(directory)))
        regression.write_json(directory / 'config.json', self.config)
        def diagnose_saved(directory, **options):
            self.assertNotIn('replay_config', options)
            ai = regression.load(options['ai_config'])['ai']
            self.assertEqual(ai['model'], 'gpt-6.3-astra')
            self.assertIsNone(ai['request_timeout_seconds'])
            self.assertIsNone(ai['timeout_seconds'])
            return 0
        with patch.object(regression, 'diagnose', side_effect=diagnose_saved) as diagnose, \
                patch.object(regression, 'dispatch_queue') as dispatch:
            self.assertEqual(debug.run(self.arguments(diagnose_only=True)), 0)
        self.assertEqual(diagnose.call_args.args, (directory,))
        self.assertTrue(diagnose.call_args.kwargs['allow_incomplete'])
        dispatch.assert_not_called()

    def test_explicit_partial_run_does_not_need_build_metadata(self):
        directory = self.state / 'archived-run'
        directory.mkdir()
        regression.write_json(directory / 'config.json', self.config)
        with patch.object(regression, 'diagnose', return_value=0) as diagnose:
            self.assertEqual(debug.run(self.arguments(diagnose_only=True, run_dir=str(directory), replay_slots=17, ai_slots=3)), 0)
        self.assertEqual(diagnose.call_args.kwargs['replay_slots'], 17)
        self.assertEqual(diagnose.call_args.kwargs['ai_slots'], 3)
        self.assertEqual(diagnose.call_args.args, (directory,))
        self.assertTrue(diagnose.call_args.kwargs['allow_incomplete'])

    def test_resume_ci_uses_original_source_roots(self):
        directory = self.state / 'ci-run'
        ci = directory / '.sting/ci'
        ci.mkdir(parents=True)
        regression.write_json(ci.parent / 'config.json', self.config)
        regression.write_json(ci / 'build-identity.json', {})
        with patch.object(debug, 'bind_sources') as bind, patch.object(regression, 'diagnose', return_value=0):
            self.assertEqual(debug.run(self.arguments(diagnose_only=True, run_dir=str(directory),
                                                       reuse_replay=True)), 0)
        bind.assert_called_once_with(ci)

    def test_reuse_replay_only_retries_ai_with_existing_build_and_saved_records(self):
        directory = self.state / 'saved-wave-run'
        directory.mkdir()
        regression.write_json(directory / 'config.json', self.config)
        with patch.object(regression, 'diagnose', return_value=0) as diagnose:
            self.assertEqual(debug.run(self.arguments(diagnose_only=True, run_dir=str(directory),
                reuse_replay=True, ai_request_timeout=240, ai_timeout=1200)), 0)
        self.assertTrue(diagnose.call_args.kwargs['reuse_replay'])
        with self.assertRaisesRegex(ValueError, 'requires --diagnose-only'):
            debug.run(self.arguments(reuse_replay=True))

    def test_ai_communication_preserves_input_across_poll_timeouts(self):
        process = subprocess.Popen([sys.executable, '-c',
            'import sys,time; data=sys.stdin.buffer.read(); time.sleep(0.3); sys.stdout.buffer.write(data)'],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, start_new_session=True)
        try:
            output, _ = regression.communicate_interruptibly(process, b'fixture request', None)
            self.assertEqual(output, b'fixture request')
        finally:
            regression.kill_group(process)
            process.wait()

    def test_ai_communication_responds_to_user_stop(self):
        process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'],
                                   stdin=subprocess.PIPE, start_new_session=True)
        timer = threading.Timer(0.1, regression.STOP.set)
        timer.start()
        try:
            with self.assertRaisesRegex(RuntimeError, 'interrupted by user'):
                regression.communicate_interruptibly(process, b'fixture', None)
        finally:
            timer.cancel()
            timer.join()
            regression.kill_group(process)
            process.wait()

    def test_ai_communication_keeps_overall_deadline(self):
        process = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)'],
                                   stdin=subprocess.PIPE, start_new_session=True)
        try:
            with self.assertRaises(subprocess.TimeoutExpired):
                regression.communicate_interruptibly(process, b'fixture', 0.1)
        finally:
            regression.kill_group(process)
            process.wait()

    def test_ai_unlimited_wait_keeps_polling_and_heartbeats_after_large_elapsed_time(self):
        process = Mock(args=['fixture-adapter'])
        process.communicate.side_effect = [subprocess.TimeoutExpired('fixture-adapter', 0.2)] * 4 + [(b'ok', None)]
        heartbeat = Mock()
        clock = [0]
        def advance():
            clock[0] += 100000
            return clock[0]
        with patch.object(regression.time, 'monotonic', side_effect=advance):
            output, _ = regression.communicate_interruptibly(process, b'fixture', None, heartbeat)
        self.assertEqual(output, b'ok')
        self.assertEqual(process.communicate.call_count, 5)
        self.assertTrue(heartbeat.called)
        self.assertEqual(process.communicate.call_args_list[0].args, (b'fixture',))
        self.assertTrue(all(call.args == (None,) for call in process.communicate.call_args_list[1:]))
        self.assertTrue(all(call.kwargs['timeout'] == 0.2 for call in process.communicate.call_args_list))

    @unittest.skipUnless(shutil.which('make'), 'make unavailable')
    def test_native_make_order_and_failure_stop_without_real_build(self):
        commands = self.state / 'commands.log'
        python = self.state / 'python3'
        native = self.state / 'native-make'
        python.write_text('#!/bin/sh\nprintf "python %s\\n" "$*" >> "$COMMAND_LOG"\n')
        native.write_text('#!/bin/sh\nprintf "make %s\\n" "$*" >> "$COMMAND_LOG"\n'
                          'if [ "$FAIL_BUILD" = 1 ]; then\n'
                          '  case "$3" in emu|gsim) exit 2;; esac\nfi\n')
        python.chmod(0o755)
        native.chmod(0o755)
        environment = dict(os.environ, PATH=str(self.state) + os.pathsep + os.environ['PATH'],
                           COMMAND_LOG=str(commands), FAIL_BUILD='0')
        command = [shutil.which('make'), '-f', str(debug.ROOT / 'scripts/sting/debug.mk'),
                   'emu', 'MAKE=' + str(native), 'EMU_THREADS=6', 'STING_JOBS=4']
        success = subprocess.run(command, cwd=self.state, env=environment, capture_output=True, text=True)
        self.assertEqual(success.returncode, 0, success.stderr)
        calls = commands.read_text().splitlines()
        self.assertEqual(len(calls), 4)
        self.assertIn('check-resources', calls[0])
        self.assertNotIn('make clean', calls)
        self.assertIn('make -C ', calls[2])
        self.assertIn('/build/sting-builds/verilator-', calls[2])
        self.assertIn('prepare', calls[1])
        self.assertIn(' emu CONFIG=DefaultConfig GSIM=0 EMU_THREADS=6 EMU_TRACE= -j4', calls[2])
        self.assertIn('seal', calls[3])
        for option in ['fst', 'vcd']:
            commands.write_text('')
            selected = subprocess.run(command + ['CONFIG=OtherConfig', 'EMU_TRACE=' + option],
                                      cwd=self.state, env=environment, capture_output=True, text=True)
            self.assertEqual(selected.returncode, 0, selected.stderr)
            selected_calls = commands.read_text().splitlines()
            self.assertIn('--dut-config OtherConfig --trace-format ' + option, selected_calls[1])
            self.assertIn('CONFIG=OtherConfig', selected_calls[2])
            self.assertIn('EMU_TRACE=' + option, selected_calls[2])
        for option in ['fst', '1', '']:
            commands.write_text('')
            selected = subprocess.run(command + ['GSIM=1', 'CONFIG=OtherConfig', 'EMU_TRACE=' + option],
                                      cwd=self.state, env=environment, capture_output=True, text=True)
            self.assertEqual(selected.returncode, 0, selected.stderr)
            selected_calls = commands.read_text().splitlines()
            self.assertEqual(len(selected_calls), 4)
            self.assertIn('--backend gsim', selected_calls[1])
            self.assertIn(' gsim CONFIG=OtherConfig GSIM=1 EMU_THREADS=1', selected_calls[2])
            self.assertIn('EMU_TRACE=' + option + ' -j4', selected_calls[2])
            self.assertIn('seal', selected_calls[3])
        for options in [['GSIM=1', 'EMU_TRACE=vcd'], ['GSIM=invalid']]:
            commands.write_text('')
            rejected = subprocess.run(command + options, cwd=self.state, env=environment,
                                      capture_output=True, text=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(commands.read_text(), '')
        environment['FAIL_BUILD'] = '1'
        for backend in ['0', '1']:
            commands.write_text('')
            failure = subprocess.run(command + ['GSIM=' + backend], cwd=self.state,
                                     env=environment, capture_output=True, text=True)
            self.assertNotEqual(failure.returncode, 0)
            self.assertEqual(len(commands.read_text().splitlines()), 3)


if __name__ == '__main__':
    unittest.main()
