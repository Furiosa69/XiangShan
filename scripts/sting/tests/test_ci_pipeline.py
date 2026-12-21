import argparse
import copy
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ai_adapter
import debug
import regression


class CIPipelineTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='sting-ci-test-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.settings = regression.load(debug.DEPLOYMENT)['ci']
        self.settings['configured'] = True
        self.settings['build_labels'] = ['self-hosted', 'epyc', 'builder']
        self.settings['diagnosis_labels'] = ['self-hosted', 'epyc', 'debugger']
        self.settings['servers'] = [dict(name=name, kind='epyc',
                                         labels=['self-hosted', 'epyc', name]) for name in ['node-a', 'node-b']]
        self.settings['results'] = str(self.root)
        self.arguments = argparse.Namespace(xs_config='DefaultConfig', trace=True, num=10,
                                           selection='random', selection_seed=42,
                                           stop_after_failures=5)

    def config(self):
        return debug.runtime_config(self.settings, self.root, 'a' * 40, self.arguments)

    def test_manual_routing_selects_only_requested_hosts(self):
        with patch.dict(os.environ, dict(STING_SERVERS='node-a'), clear=True):
            plan = debug.routes()
            self.assertEqual(plan['build_labels'], ['self-hosted', 'epyc', 'node-a'])
            self.assertEqual(plan['diagnosis_labels'], plan['build_labels'])
            self.assertEqual(len(plan['servers']), 1)
            os.environ.update(STING_SERVERS='node-a, node-b', STING_BUILD_HOST='node-b',
                              STING_DIAGNOSIS_HOST='node-a')
            plan = debug.routes()
            self.assertEqual(plan['build_labels'][-1], 'node-b')
            self.assertEqual(plan['diagnosis_labels'][-1], 'node-a')
            self.assertEqual([row['name'] for row in plan['servers']], ['node-a', 'node-b'])

    def test_host_validation_rejects_ambiguous_or_unselected_hosts(self):
        for servers in ('', 'worker,', 'a, A', '../work', 'linux', 'node101', 'node1.example', 'a\nb'):
            with self.subTest(servers=servers), patch.dict(os.environ, dict(STING_SERVERS=servers), clear=True):
                with self.assertRaises(ValueError):
                    debug.routes()
        for role in ('STING_BUILD_HOST', 'STING_DIAGNOSIS_HOST'):
            with patch.dict(os.environ, {'STING_SERVERS': 'node-a', role: 'node-b'}, clear=True):
                with self.assertRaises(ValueError):
                    debug.routes()

    def test_runner_overlay_and_relative_identifiers(self):
        local = self.root / 'local.json'
        config = dict(ci=dict(results=str(self.root), corpus='/corpus'), ai=dict(base_url='https://ai.example/v1'))
        regression.write_json(local, config)
        with patch.dict(os.environ, dict(STING_CI='1', STING_SERVERS='node-a', STING_CI_CONFIG=str(local)), clear=True):
            self.assertEqual(len(debug.deployment()['servers']), 1)
            self.assertEqual(debug.ci_path('full-1/batch-00000'), self.root / 'full-1/batch-00000')
            for value in ('../case', '/root', '.', 'a/b/c', 'a/../../x'):
                with self.assertRaises(ValueError):
                    debug.ci_path(value)
            runtime = debug.runtime_config(debug.deployment(), self.root, 'a' * 40, self.arguments)
            self.assertEqual(runtime['paths']['corpus'], '/corpus')
            self.assertEqual(runtime['ai']['base_url'], 'https://ai.example/v1')
            self.assertNotEqual(regression.load_config(debug.DEPLOYMENT)['paths']['corpus'], '/corpus')
            config['ai']['api_key'] = 'invalid'
            regression.write_json(local, config)
            with self.assertRaisesRegex(ValueError, 'unsupported runner setting'):
                debug.deployment()

    def test_debug_ai_selects_only_the_model_in_frozen_config(self):
        local = self.root / 'local.json'
        settings = dict(ci=dict(results=str(self.root), corpus='/corpus'),
                        ai=dict(base_url='https://ai.example/v1', model='existing-codex'))
        regression.write_json(local, settings)
        with patch.dict(os.environ, dict(STING_CI='1', STING_CI_CONFIG=str(local)), clear=True):
            original = self.config()
            self.assertEqual(original['ai']['model'], 'existing-codex')
            os.environ['STING_DEBUG_AI'] = 'deepseek'
            expected = copy.deepcopy(original)
            expected['ai']['model'] = 'deepseek-flash'
            self.assertEqual(self.config(), expected)
            settings['ai']['deepseek_model'] = 'local-deepseek'
            regression.write_json(local, settings)
            expected['ai']['model'] = 'local-deepseek'
            self.assertEqual(self.config(), expected)
            for model in regression.DEBUG_AI_MODELS:
                with self.subTest(model=model):
                    os.environ['STING_DEBUG_AI'] = model
                    expected['ai']['model'] = model
                    self.assertEqual(self.config(), expected)
            os.environ['STING_DEBUG_AI'] = 'codex'
            self.assertEqual(self.config(), original)
            os.environ['STING_DEBUG_AI'] = 'gpt-image-2'
            for action in ['config', 'configure']:
                with self.assertRaisesRegex(ValueError, 'STING_DEBUG_AI'):
                    debug.ci_command(argparse.Namespace(ci_action=action))
            with self.assertRaisesRegex(ValueError, 'STING_DEBUG_AI'):
                self.config()

    def test_probe_is_opt_in_and_rejects_failed_or_cached_results(self):
        (self.root / 'filelist.txt').touch()
        self.settings['corpus'] = str(self.root)
        with patch.object(debug, 'deployment', return_value=self.settings), patch.object(debug, 'check_diagnosis'), \
                patch.object(regression, 'analyze_groups') as analyze, patch.dict(os.environ, {}, clear=True):
            debug.readiness(argparse.Namespace(probe_ai=False))
            analyze.assert_not_called()
            analyze.return_value = [dict(error='model_not_found')]
            with self.assertRaisesRegex(RuntimeError, 'model_not_found'):
                debug.readiness(argparse.Namespace(probe_ai=True))
            root, config, groups, sources = analyze.call_args.args
            self.assertFalse(root.exists())
            self.assertTrue(Path(sources[0]).is_relative_to(root))
            self.assertEqual(config['paths']['results'], str(root))
            self.assertEqual(groups[0]['fingerprint'], 'synthetic-adder')
            analyze.return_value = [dict(adapter_metadata='{"cached":true}')]
            with self.assertRaisesRegex(RuntimeError, 'fresh diagnosis'):
                debug.readiness(argparse.Namespace(probe_ai=True))

    def test_diagnosis_only_key_and_permissions(self):
        key = self.root / 'api-key'
        key.write_text('unit-test-value\n')
        with patch.dict(os.environ, dict(STING_CI='1', STING_API_KEY_FILE=str(key), GH_TOKEN='private'), clear=True):
            key.chmod(0o644)
            with self.assertRaisesRegex(ValueError, 'private file'):
                regression.adapter_environment({})
            key.chmod(0o600)
            child = regression.adapter_environment({})
            self.assertEqual(child['SUB2API_API_KEY'], 'unit-test-value')
            self.assertNotIn('GH_TOKEN', child)
            self.assertNotIn('STING_API_KEY_FILE', child)
            self.assertNotIn('SUB2API_API_KEY', os.environ)

    def test_single_server_ci_presets(self):
        config = self.config()
        config['servers'] = config['servers'][:1]
        for mode in ['pilot10', 'pilot20', 'pilot100']:
            self.assertEqual(len(regression.preset(config, mode, selected_hosts=True)['servers']), 1)

    def test_gsim_worker_and_diagnosis_recheck_the_frozen_backend(self):
        self.arguments.backend = 'gsim'
        self.arguments.slots = 32
        self.arguments.replay_slots = 12
        config = self.config()
        regression.write_json(self.root / 'config.json', config)
        regression.write_json(self.root / 'build-identity.json', dict(artifacts=dict(nemu=dict(sha256='ref'))))
        args = argparse.Namespace(root=str(self.root), server='node-a', ai_slots=3)
        with patch.object(debug, 'bind_sources'), \
                patch.object(debug.socket, 'gethostname', return_value='node-a.example.com'), \
                patch.object(regression, 'digest', return_value='ref'), \
                patch.object(debug, 'load_profile') as load, \
                patch.object(regression, 'SharedQueue') as queue, \
                patch.object(regression, 'queue_preflight'), patch.object(regression, 'run_queue', return_value=0) as run, \
                patch.dict(os.environ, {config['ai']['api_key_env']: 'fixture'}), \
                patch.object(ai_adapter, 'load_debug_skill'), patch.object(regression, 'diagnose', return_value=0) as diagnose:
            queue.return_value.config = config
            self.assertEqual(debug.worker(args), 0)
            self.assertEqual(debug.diagnose_ci(args), 0)
            self.assertTrue(run.call_args.kwargs['ci'])
            self.assertEqual(run.call_args.kwargs['slots'], 32)
            self.assertEqual(diagnose.call_args.kwargs['replay_slots'], 12)
            self.assertEqual(diagnose.call_args.kwargs['ai_slots'], 3)
            self.assertEqual([call.args[2] for call in load.call_args_list], ['gsim', 'gsim'])

    def test_only_the_selected_ci_worker_starts_live_analysis(self):
        self.settings['diagnosis_labels'][-1] = 'node-a'
        config = self.config()
        regression.write_json(self.root / 'config.json', config)
        regression.write_json(self.root / 'build-identity.json', dict(artifacts=dict(nemu=dict(sha256='ref'))))
        with patch.dict(os.environ, STING_CI='1', STING_SERVERS='node-a,node-b', STING_AI_SLOTS='3',
                        STING_DIAGNOSIS_HOST='node-a'), patch.object(debug, 'bind_sources'), \
                patch.object(regression, 'digest', return_value='ref'), patch.object(debug, 'load_profile'), \
                patch.object(regression, 'SharedQueue') as queue, patch.object(regression, 'queue_preflight'), \
                patch.object(debug, 'check_runner_model'), patch.object(debug, 'check_diagnosis') as check, \
                patch.object(debug, 'LiveDiagnosis') as live, patch.object(regression, 'run_queue') as run:
            queue.return_value.config = config
            for server in ['node-b', 'node-a']:
                with patch.object(debug.socket, 'gethostname', return_value=server + '.example.com'):
                    debug.worker(argparse.Namespace(root=str(self.root), server=server))
                self.assertIs(run.call_args.kwargs['live'], live.return_value if server == 'node-a' else None)
            check.assert_called_once()
            live.assert_called_once()
            self.assertEqual(live.call_args.args[-1], 3)

    def test_diagnosis_rejects_a_different_runner_model_before_using_key(self):
        config = self.config()
        regression.write_json(self.root / 'config.json', config)
        local = dict(ai=dict(config['ai'], model='other-model'))
        with patch.dict(os.environ, STING_CI='1'), patch.object(debug, 'bind_sources'), \
                patch.object(debug, 'load_profile'), patch.object(regression, 'runner_config', return_value=local), \
                patch.object(regression, 'diagnosis_key') as key:
            with self.assertRaisesRegex(ValueError, 'gateway or model'):
                debug.diagnose_ci(argparse.Namespace(root=str(self.root)))
        key.assert_not_called()

    def test_runtime_uses_clean_config_shared_artifacts_and_global_budget(self):
        config = self.config()
        self.assertNotIn('ci', config)
        self.assertNotIn('fault_injection_profile', config)
        self.assertNotIn('fault_injection', config['dut'])
        self.assertNotIn('fault_injection', config)
        self.assertEqual(config['dut']['commit'], 'a' * 40)
        self.assertEqual(config['execution']['selection_seed'], 42)
        self.assertEqual(config['queue']['stop_after_failures'], 0)
        self.assertTrue(config['queue']['archive_failure_logs'])
        self.assertTrue(config['execution']['crosscheck_diff'])
        self.assertFalse(config['ai']['auto_diagnose'])
        self.assertEqual(config['ai']['budget_state_dir'], str(self.root / 'ai-state'))
        self.assertEqual(config['ai']['command'][1], str(self.root / 'framework/scripts/sting/ai_adapter.py'))
        self.assertNotIn('max_workers', config['replay'])
        self.assertNotIn('max_workers', config['resources'])
        self.assertEqual((config['execution']['slots'], config['replay']['slots']), (0, 0))
        self.assertTrue(all('slots' not in host for host in config['servers']))
        self.assertEqual(config['replay']['max_cases'], 10)
        self.assertIsNone(debug.replay_settings(config)['max_total_wave_mib'])
        self.assertEqual(config['servers'], self.settings['servers'])

    def test_only_gsim_tests_get_a_lighter_reservation(self):
        self.assertNotIn('test_reservation_gib', self.config()['resources'])
        self.arguments.backend = 'gsim'
        config = self.config()
        self.assertEqual(config['resources']['test_reservation_gib'], 2)
        self.assertEqual(config['resources']['memory_gib_per_test'], 16)
        self.assertEqual(config['queue']['live_diagnosis'], 'debugger')
        self.assertEqual(config['replay']['memory_gib'], 16)
        self.settings['gsim_reservation_gib'] = 4
        self.assertEqual(self.config()['resources']['test_reservation_gib'], 4)
        for value in (0, True, 17, '4'):
            self.settings['gsim_reservation_gib'] = value
            with self.assertRaisesRegex(ValueError, 'reservation_gib'):
                self.config()

    def test_only_unbounded_ci_enables_failure_limit(self):
        for num, threshold, effective in [(200, 5, 0), (0, 5, 5), (0, 0, 0)]:
            self.arguments.num = num
            self.arguments.stop_after_failures = threshold
            config = self.config()
            self.assertEqual(config['execution']['limit'], num)
            self.assertEqual(config['queue']['stop_after_failures'], effective)
            self.assertEqual(debug.replay_settings(config)['max_cases'], num or 1000)

    def test_dated_ci_uses_same_public_layout_and_hides_build_files(self):
        public = self.root / 'result20261211-123456-ci-123-1'
        build = public / '.sting/ci'
        config = debug.runtime_config(self.settings, build, 'a' * 40, self.arguments)
        self.assertEqual(debug.run_directory(build), public)
        self.assertEqual(regression.queue_directory(config, 'tests'), public)
        self.assertEqual(config['paths']['emu'], str(build / 'XiangShan/build/emu'))
        self.assertTrue(config['queue']['compact_output'])

    def test_hosted_configure_needs_no_private_settings(self):
        with patch.object(regression, 'runner_config', side_effect=AssertionError('runner only')), \
                patch.object(debug, 'ci_output') as output, \
                patch.dict(os.environ, dict(GITHUB_RUN_ID='123', GITHUB_RUN_ATTEMPT='2',
                                             STING_SERVERS='node-a', STING_CI='1'), clear=True):
            debug.configure()
        values = dict(call.args for call in output.call_args_list)
        self.assertRegex(values['run_dir'], r'^result\d{8}-\d{6}_kunminghu-v3_gpt-6\.3-astra$')
        self.assertNotIn('root', values)
        self.assertEqual(values['matrix']['include'], [dict(server='node-a', labels=['self-hosted', 'epyc', 'node-a'])])

    def test_ci_result_name_uses_dut_branch_and_requested_model(self):
        env = dict(GITHUB_REF_NAME='workflow-branch', STING_DUT_REF='refs/heads/feature/ptw',
                   STING_SERVERS='node-a', GITHUB_REPOSITORY='me/xs')
        for model in regression.DEBUG_AI_MODELS:
            with self.subTest(model=model), patch.dict(os.environ, dict(env, STING_DEBUG_AI=model), clear=True), \
                    patch.object(debug, 'ci_output') as output, patch.object(debug, 'resolve_ref', return_value='a' * 40), \
                    patch.object(debug.time, 'strftime', return_value='20261217-101228'):
                debug.configure()
                values = dict(call.args for call in output.call_args_list)
                self.assertEqual(values['run_dir'], f'result20261217-101228_feature-ptw_{model}')
        self.assertTrue(debug.ci_result_name('F' * 40, 'deepseek-flash').endswith('_sha-ffffffffffff_deepseek-flash'))
        for ref in ('feature/' + 'x' * 100, '../../', '分支', 'branch+1'):
            name = debug.ci_result_name(ref, 'gpt-6-astra')
            self.assertLessEqual(len(name), 96)
            self.assertNotIn('/', name)
            self.assertTrue(name.endswith('_gpt-6-astra'))

    def test_runner_preflight_log_and_summary_are_local(self):
        config = self.root / 'local.json'
        key = self.root / 'api-key'
        skill = self.root / 'SKILL.md'
        skill.write_text(ai_adapter.REPORT_CONTRACT)
        (self.root / 'filelist.txt').touch()
        output = self.root / 'github-output'
        summary = self.root / 'github-summary'
        regression.write_json(config, dict(ci=dict(results=str(self.root), corpus=str(self.root)),
                                           ai=dict(base_url='https://ai.example/v1')))
        env = dict(os.environ, STING_CI='1', STING_CI_CONFIG=str(config), STING_API_KEY_FILE=str(key),
                   STING_DEBUG_SKILL=str(skill), STING_SERVERS=debug.socket.gethostname().split('.')[0],
                   GITHUB_OUTPUT=str(output), GITHUB_STEP_SUMMARY=str(summary), GITHUB_RUN_ID='42',
                   GITHUB_RUN_ATTEMPT='1', SUB2API_API_KEY='')
        def step(command):
            return subprocess.run(['bash', '-eo', 'pipefail', '-c', command], cwd=debug.ROOT, env=env,
                                  capture_output=True, text=True)
        command = 'python3 -B scripts/sting/debug.py ci '
        run = step(command + 'configure')
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertNotIn(str(self.root), output.read_text())
        values = dict(line.split('=', 1) for line in output.read_text().splitlines())
        self.assertEqual(len(json.loads(values['matrix'])['include']), 1)
        env['STING_RUN_DIR'] = values['run_dir']
        test = command + 'readiness 2>&1 | ' + command + 'log readiness'
        self.assertNotEqual(step(test).returncode, 0)
        key.write_text('unit-test-only')
        key.chmod(0o600)
        run = step(test)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout + run.stderr, '')
        log = self.root / env['STING_RUN_DIR'] / 'ci.log'
        self.assertIn('[readiness]', log.read_text())
        self.assertNotIn(key.read_text(), log.read_text())
        self.assertFalse(summary.exists())

    def test_runner_plan_uses_relative_names_and_selected_workers(self):
        local = self.root / 'local.json'
        regression.write_json(local, dict(ci=dict(results=str(self.root), corpus='/corpus')))
        env = dict(STING_CI='1', STING_CI_CONFIG=str(local), STING_SERVERS='node-b,node-a',
                   STING_DIAGNOSIS_HOST='node-a', STING_MODE='pilot20', STING_DEBUG_AI='gpt-6.2-sol',
                   GITHUB_RUN_ID='10',
                   GITHUB_RUN_ATTEMPT='1', GITHUB_OUTPUT=str(self.root / 'outputs'))
        def plan(config, run_id):
            self.assertEqual(config['ai']['model'], 'gpt-6.2-sol')
            self.assertEqual([s['name'] for s in config['servers']], ['node-b', 'node-a'])
            directory = self.root / run_id
            directory.mkdir()
            regression.write_json(directory / 'matrix.json', dict(include=[
                dict(server=host['name'], labels=host['labels'], run_dir=str(directory))
                for host in config['servers']]))
            return directory

        with patch.dict(os.environ, env, clear=True), patch.object(debug, 'check_diagnosis'), \
                patch.object(regression, 'plan', side_effect=plan), \
                patch.object(debug.socket, 'gethostname', return_value='node-a.domain'):
            debug.ci_command(argparse.Namespace(ci_action='plan'))
        values = dict(line.split('=', 1) for line in (self.root / 'outputs').read_text().splitlines())
        self.assertRegex(values['run_dir'], r'^result\d{8}-\d{6}_sha-[0-9a-f]{12}_gpt-6\.2-sol$')
        self.assertNotIn(str(self.root), values['matrix'])
        self.assertTrue(all(row['run_dir'] == values['run_dir'] for row in json.loads(values['matrix'])['include']))

    def test_batch_continuation_keeps_roles_without_absolute_paths(self):
        env = dict(STING_CI='1', STING_SERVERS='node-a,node-b', STING_BUILD_HOST='node-b',
                   STING_DIAGNOSIS_HOST='node-a', STING_DEBUG_AI='gpt-6-astra',
                   STING_BATCH_ROOT='full-1', STING_BATCH_INDEX='1',
                   STING_RUN_DIR='full-1/batch-00001', STING_NEXT_INDEX='2', GITHUB_REF_NAME='test',
                   GITHUB_SHA='a' * 40, GITHUB_REPOSITORY='owner/test')
        with patch.dict(os.environ, env, clear=True), patch.object(debug, 'ci_path', side_effect=lambda p: self.root / p), \
                patch.object(regression, 'summarize', return_value=dict(ok=True, total=1, passed=1, failed=0,
                    missing=0, errors=[], infrastructure_errors=0, input_errors=0)), \
                patch.object(regression, 'diagnose', return_value=0), patch.object(regression, 'aggregate_batches'), \
                patch.object(debug.subprocess, 'run') as dispatch:
            self.assertEqual(debug.static_ci('finalize'), 0)
        inputs = json.loads(dispatch.call_args.kwargs['input'])['inputs']
        self.assertEqual(inputs['batch_root'], 'full-1')
        for field in ('servers', 'build_host', 'diagnosis_host', 'debug_ai'):
            self.assertEqual(inputs[field], env['STING_' + field.upper()])

    def test_ci_pipeline_merges_output_and_preserves_failure(self):
        env = dict(os.environ, STING_RUN_DIR=str(self.root), SUB2API_API_KEY='fixture-private-key',
                   GITHUB_STEP_SUMMARY=str(self.root / 'summary'))
        command = ('(echo output; echo "error $SUB2API_API_KEY" >&2; exit 7) 2>&1 | '
                   'python3 scripts/sting/debug.py ci log worker')
        run = subprocess.run(['bash', '-eo', 'pipefail', '-c', command], cwd=debug.ROOT, env=env,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 7, run.stderr)
        self.assertEqual(run.stdout + run.stderr, '')
        log = (self.root / 'ci.log').read_text()
        self.assertIn('[worker]', log)
        self.assertIn('output', log)
        self.assertIn('error [REDACTED]', log)
        self.assertNotIn('fixture-private-key', log)
        self.assertFalse((self.root / 'summary').exists())

    def test_worker_completion_requires_successful_pipeline(self):
        host = debug.socket.gethostname().split('.')[0]
        config = self.root / 'config.json'
        regression.write_json(config, dict(ci=dict(results=str(self.root), corpus=str(self.root))))
        directory = self.root / 'run' / '.sting'
        directory.mkdir(parents=True)
        env = dict(os.environ, STING_CI='1', STING_CI_CONFIG=str(config), STING_RUN_DIR='run',
                   STING_SERVER=host, STING_WORKER_RUN='42-1', GITHUB_RUN_ID='42')
        marker = directory / f'.worker-42-1-{host}.ok'
        for pipeline in ('false | true', 'true | false', 'true | true'):
            script = pipeline + '\npython3 -B scripts/sting/debug.py ci worker-complete'
            result = subprocess.run(['bash', '-eo', 'pipefail', '-c', script], cwd=debug.ROOT, env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode == 0, pipeline == 'true | true', result.stderr)
            self.assertEqual(marker.exists(), result.returncode == 0)

    def test_parallel_log_writers_keep_all_records(self):
        def write(worker):
            for case in range(10):
                with debug.ci_log_file(self.root / 'ci.log', concurrent=True) as log:
                    log.write(f'{worker}-{case}\n'.encode())
        with debug.concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(write, range(4)))
        self.assertCountEqual((self.root / 'ci.log').read_text().splitlines(),
                              [f'{worker}-{case}' for worker in range(4) for case in range(10)])
        self.assertFalse((self.root / '.ci-log-write').exists())

    def test_ci_log_follows_directory_chosen_by_plan_or_targeted(self):
        output = self.root / 'outputs'
        output.touch()
        run = self.root / 'result'
        run.mkdir()
        def stream():
            yield 'early output\n'
            debug.ci_output('run_dir', str(run))
            yield 'running\n'
        with patch.dict(os.environ, dict(GITHUB_OUTPUT=str(output), GITHUB_RUN_ID='123',
                                         GITHUB_RUN_ATTEMPT='1'), clear=True), \
                patch.object(regression, 'load_config', return_value=dict(paths=dict(results=str(self.root)))), \
                patch.object(sys, 'stdin', stream()):
            debug.ci_log('targeted')
        text = (run / 'ci.log').read_text()
        self.assertIn('early output', text)
        self.assertIn('running', text)
        self.assertFalse((self.root / 'ci-123-1.log').exists())

    def test_progress_follows_build_then_ready_queue(self):
        directory = self.root / 'run'
        build = directory / '.sting/ci'
        build.mkdir(parents=True)
        log = directory / 'ci.log'
        args = argparse.Namespace(ci=True, run_dir=None)

        def check(expected, code=0):
            with patch.object(regression, 'load_config', return_value=dict(paths=dict(results=str(self.root)))), \
                    patch.object(sys, 'stdout', new_callable=io.StringIO) as out:
                self.assertEqual(regression.show_progress(args), code)
                self.assertIn(expected, out.getvalue())
                self.assertNotIn('STING error', out.getvalue())

        check('等待 CI')
        log.write_text('[time][readiness][host] start\n')
        check('预检')
        self.arguments.root = build
        debug.build_phase(self.arguments, '源码准备', 'XiangShan')
        log.write_text('[time][build][host] [cache] Git org/module@0123456789 from GitHub\n'
                       '[time][build][host] [retry] git fetch curl 56\n')
        check('源码准备  Git org/module')
        check('[retry]')
        debug.build_phase(self.arguments, '编译', 'EMU')
        log.write_text('[time][checkout][host] build ready @abc\n[time][build][host] [phase] 编译 EMU\n')
        check('编译  EMU')
        log.write_text('x' * 100000 + '\n[time][build][host] Compiling file.cpp\n')
        check('编译  EMU')
        check('Compiling file.cpp')
        log.write_text('[time][build][host] fatal: clone failed\n'
                       '[time][build][host] fp.h:4:10: fatal error: softfloat.h: No such file\n'
                       '[time][build][host] STING debug error: exit 2\n')
        check('fatal error: softfloat.h', 1)
        log.write_text('')
        debug.build_phase(self.arguments, '测试准备', '生成测试清单')
        check('测试准备')
        regression.write_json(build.parent / 'ready.json', dict(total=2))
        check('阶段=测试  PASS=0  non-PASS=0  已完成=0/2')
        regression.report_progress(build.parent, 'no_diff', '--no-diff 1/2')
        check('阶段=关闭差分复测')
        check('--no-diff 1/2')
        session = build.parent / 'sessions' / 'host'
        session.mkdir(parents=True)
        regression.save_progress(session, 2, 1)
        for phase, label in [('preparing_evidence', '准备诊断证据'), ('waveform_replay', '波形重放'),
                             ('ai_analysis', 'AI 分析'), ('exporting', '生成报告'), ('completed', '诊断完成'),
                             ('review_pending', '待人工复核'), ('incomplete', '诊断未完成'),
                             ('interrupted', '诊断已中断'), ('new_phase', 'new_phase')]:
            with self.subTest(phase=phase):
                regression.report_progress(build.parent, phase, f'{phase} 1/1')
                check(f'阶段={label}  原测 PASS=1  non-PASS=1  已完成=2/2  未完成=0\n{phase} 1/1')

    def test_progress_preserves_old_failed_download_after_publish(self):
        (self.root / 'ci.log').write_text(
            '[time][build][host] [cache] Git org/ready-to-run@86874aec87 from GitHub\n'
            '[time][build][host] error: RPC failed; curl 56 Recv failure: Connection reset by peer\n'
            '[time][build][host] fatal: early EOF\n'
            '[time][build][host] STING debug error: exit 128\n[time][publish][host] end\n')
        with patch.object(sys, 'stdout', new_callable=io.StringIO) as out:
            self.assertEqual(regression.show_progress(argparse.Namespace(ci=False, run_dir=self.root)), 1)
            for text in ('源码准备', '失败', 'ready-to-run', 'curl 56'):
                self.assertIn(text, out.getvalue())

    def test_remote_git_retries_only_network_failures(self):
        reset = subprocess.CalledProcessError(128, 'git', stderr='error: RPC failed; curl 56')
        timeout = subprocess.CalledProcessError(128, 'git', stderr='fatal: HTTP/2 503')
        with patch.object(debug, 'git', side_effect=[reset, timeout, 'ok']), \
                patch.object(regression.STOP, 'wait', return_value=False) as wait:
            self.assertEqual(debug.remote_git(self.root, 'fetch'), 'ok')
            self.assertEqual([item.args[0] for item in wait.call_args_list], [2, 4])
        for message, count in [('fatal: Authentication failed', 1), ('fatal: not our ref', 1),
                               ('fatal: early EOF', 4), ('fatal: Could not resolve host: github.com', 4)]:
            error = subprocess.CalledProcessError(128, 'git', stderr=message)
            with patch.object(debug, 'git', side_effect=error) as command, \
                    patch.object(regression.STOP, 'wait', return_value=False):
                with self.assertRaises(subprocess.CalledProcessError):
                    debug.remote_git(self.root, 'ls-remote')
                self.assertEqual(command.call_count, count)

    def test_ci_progress_includes_live_batch_and_completed_batches(self):
        root = self.root / debug.ci_result_name('a' * 40, 'gpt-6.2-astra')
        first, second = root / 'batch-00000', root / 'batch-00001'
        for directory in (first, second):
            directory.mkdir(parents=True)
            (directory / 'ci.log').touch()
            (directory / 'seal.json').touch()
        regression.write_json(root / 'batches.json', dict(total=10,
                              batches=[dict(run_dir=str(path)) for path in (first, second)]))
        regression.write_json(first / 'summary.json', dict(total=5, passed=5, failed=0, input_errors=0))
        regression.write_json(second / 'manifest.json', [{}] * 5)
        (second / 'host').mkdir()
        regression.save_progress(second / 'host', 3, 1)
        regression.report_progress(first, 'completed', 'previous batch')
        regression.report_progress(second, 'ai_analysis', 'current batch')
        os.utime(first / 'ci.log', (1, 1))
        with patch.object(regression, 'load_config', return_value=dict(paths=dict(results=str(self.root)))), \
                patch.object(sys, 'argv', ['regression.py', 'progress', '--ci']), \
                patch.object(sys, 'stdout', new_callable=io.StringIO) as out:
            self.assertEqual(regression.main(), 0)
            self.assertIn('PASS=7  non-PASS=1  已完成=8/10  未完成=2', out.getvalue())
            self.assertIn('阶段=AI 分析', out.getvalue())
            self.assertIn('current batch', out.getvalue())
            self.assertNotIn('previous batch', out.getvalue())

    def test_configuration_and_no_wave_are_user_selectable(self):
        self.arguments.xs_config = 'OtherConfig'
        self.arguments.trace = False
        config = self.config()
        self.assertEqual(config['dut']['config'], 'OtherConfig')
        self.assertFalse(config['replay']['enabled'])
        self.assertEqual(config['ai']['waveform_rounds'], 0)
        self.assertTrue(config['simulation']['build_profile'].endswith('profile.json'))

    def test_bind_sources_does_not_analyze_framework_as_dut(self):
        with patch.dict(os.environ), patch.object(ai_adapter, 'REPOSITORY'), patch.object(ai_adapter, 'SOURCE_ROOTS'):
            debug.bind_sources(self.root)
            self.assertEqual(ai_adapter.SOURCE_ROOTS, [self.root / 'XiangShan', self.root / 'NEMU'])
            self.assertEqual(os.environ['STING_DUT_ROOT'], str(self.root / 'XiangShan'))

    def test_dirty_source_is_rejected(self):
        with patch.object(debug, 'git', return_value=' M src/Bug.scala'):
            with self.assertRaisesRegex(ValueError, 'dirty source'):
                debug.clean_source(self.root)

    def test_wrong_submodule_revision_is_rejected(self):
        with patch.object(debug, 'git', side_effect=['', '', '+abc difftest']):
            with self.assertRaisesRegex(ValueError, 'exact initialized'):
                debug.clean_source(self.root)

    def test_worker_rejects_wrong_host_before_running(self):
        regression.write_json(self.root / 'config.json', self.config())
        arguments = argparse.Namespace(root=str(self.root), server='assigned')
        with patch.object(debug, 'bind_sources'), patch.object(debug.socket, 'gethostname', return_value='other'):
            with self.assertRaisesRegex(ValueError, 'host mismatch'):
                debug.worker(arguments)

    def test_failure_log_is_archived_before_result_publication(self):
        queue = regression.SharedQueue.__new__(regression.SharedQueue)
        queue.directory = self.root / 'queue'
        queue.config = dict(queue=dict(archive_failure_logs=True))
        queue.failure_limit = 0
        entry = dict(id='ab1234', path='case.elf.zst')
        owner = dict(session='owner', hostname='worker')
        destination = queue.directory / 'claims/ab/ab1234'
        destination.mkdir(parents=True)
        regression.write_json(destination / 'owner.json', owner)
        source = self.root / 'original.log'
        source.write_text('mismatch original evidence')
        record = dict(entry, status='failed', attempts=[dict(log_path=str(source), log_sha256=regression.digest(source))])
        original = copy.deepcopy(record)
        queue.finish(entry, owner, record)
        saved = regression.load(destination / 'result.json')
        source.unlink()
        self.assertEqual(Path(saved['attempts'][0]['log_path']).read_text(), 'mismatch original evidence')
        self.assertEqual(record, original)

    def test_wave_delivery_replaces_local_symlinks_with_shared_files(self):
        directory = self.root / 'queue-tests'
        case = directory / 'failures/case'
        case.mkdir(parents=True)
        source = self.root / 'local.fst'
        source.write_bytes(b'wave data')
        wave = case / 'wave.fst'
        wave.symlink_to(source)
        with patch.object(debug.shutil, 'disk_usage', return_value=argparse.Namespace(free=100 * 1024 ** 3)):
            debug.preserve_waves(directory)
        source.unlink()
        self.assertFalse(wave.is_symlink())
        self.assertEqual(wave.read_bytes(), b'wave data')

    def test_wave_delivery_refuses_full_shared_disk(self):
        case = self.root / 'failures/case'
        case.mkdir(parents=True)
        source = self.root / 'local.fst'
        source.write_bytes(b'wave')
        wave = case / 'wave.fst'
        wave.symlink_to(source)
        with patch.object(debug.shutil, 'disk_usage', return_value=argparse.Namespace(free=0)):
            with self.assertRaisesRegex(RuntimeError, 'shared disk'):
                debug.preserve_waves(self.root)
        self.assertTrue(wave.is_symlink())

    def test_replay_passed_only_changes_waveform_coverage(self):
        records = [dict(id=str(i), path=f'{i}.elf', status=status) for i, status in
                   enumerate(('timeout', 'timeout', 'failed', 'failed'))]
        for record, wave in zip(records, ('replay_passed', 'replay_passed', 'captured', 'unavailable')):
            case = self.root / 'failures' / record['id']
            case.mkdir(parents=True)
            facts = dict(run=self.root.name, execution=record, waveform_status=wave)
            regression.write_json(case / 'evidence.json', dict(case_facts=facts))
        text, _ = debug.ci_tables(self.root, records, 1000, 996, 4)
        self.assertIn('| 1000 | 996 | 0 | 0 | 4 | 1/2 | 0/4 | 0/4 |', text)
        self.assertEqual(text.count('原测超时，重放未复现 | ➖ | 重放通过 |'), 2)
        self.assertIn('重放通过 2 例', text)

    def test_public_summary_only_uses_safe_ai_failure_categories(self):
        for reason, label in [('quota_exhausted', '额度或余额不足'), ('rate_limited', '速率受限'),
                              ('concurrency_limit', '并发受限'), ('private text', '限流原因未明确')]:
            facts = dict(waveform_status='captured', adapter_status='request_failed',
                         request_failure=dict(http_status=429, reason=reason, message='private'))
            detail = debug.ci_case_detail(self.root / 'evidence.json', facts)
            self.assertIn('HTTP 429', detail['ai_error'])
            self.assertIn(label, detail['ai_error'])
            self.assertNotIn('private', str(detail))

    def test_summary_classification_and_fix_are_independent(self):
        records = []
        for index, (hint, repair) in enumerate([
                ('sting/pte_U', dict(status='not_run')),
                ('rtl/arithmetic', dict(status='pass', build=dict(status='pass'), returncode=0)),
                ('nemu/reference', dict(status='build_failed', build=dict(status='failed'))),
                ('unknown/unknown', dict(status='failed', build=dict(status='pass'), returncode=1)),
                ('environment/resource', dict(status='test_unavailable', build=dict(status='pass')))]):
            record = dict(id=str(index), path=f'private/{index:07d}.elf.zst', status='failed')
            records.append(record)
            case = self.root / 'failures' / str(index)
            case.mkdir(parents=True)
            facts = dict(run=self.root.name, execution=record, analysis_scope='case', ai_generated=True,
                         ci_hint=debug.ci_hint('# 其它信息\nCI_HINT=' + hint), classification_confirmed=index == 2,
                         waveform_status='captured', repair=repair,
                         no_diff=dict(status=['pass', 'failed', 'failed', 'unavailable', 'timeout'][index]))
            regression.write_json(case / 'evidence.json', dict(case_facts=facts))
        summary = self.root / 'summary'
        batch = dict(total=100, passed=95, failed=5, case_metrics=records)
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary)):
            self.assertEqual(debug.count_summary(self.root, 'success', batch=batch), 'issues')
        text = summary.read_text()
        self.assertIn('| 100 | 95 | 1 | 2 | 2 | 5/5 | 5/5 | 1/5 |', text)
        overall = text.partition('### 2. Failure Details')[0]
        for removed in ('RTL 错误', '疑似 STING', 'NEMU 问题', '环境错误'):
            self.assertNotIn(removed, overall)
        self.assertIn('仅 Diff 失败', overall)
        self.assertIn('FAIL（自检失败）', overall)
        self.assertIn('| 0000000 | 疑似 STING | 清除当前代码页 PTE 的 U 位后疑似缺少翻译同步 | ✅ | ✅ | ✅ | ➖ | ➖ |', text)
        self.assertIn('| 0000001 | 疑似 RTL 错误 | 运算结果差异 | ❌ | ✅ | ✅ | ✅ | ✅ |', text)
        self.assertIn('| 0000002 | NEMU 问题 | 参考模型或配置差异 | ❌ | ✅ | ✅ | ❌ | ➖ |', text)
        self.assertIn('| 0000003 | 待确认 | 原因待确认 | ➖ | ✅ | ✅ | ✅ | ❌ |', text)
        self.assertIn('| 0000004 | 环境错误 | 运行资源或依赖异常 | ➖ | ✅ | ✅ | ✅ | ➖ |', text)
        self.assertNotIn('private', text)

    def test_summary_handles_missing_and_failed_diagnoses_without_disclosure(self):
        records = []
        for index, status in enumerate(['invalid_ai_output', 'request_failed', 'pending_human_review', None]):
            record = dict(id=str(index), path='private/name|secret.elf', status='failed',
                          evidence='scause different at pc = 0x1, right = 0x000c, wrong = 0x2')
            records.append(record)
            case = self.root / 'failures' / str(index)
            case.mkdir(parents=True)
            facts = dict(run=self.root.name, execution=record, analysis_scope='case', adapter_status=status,
                         adapter_error='private' if index < 2 else None, waveform_status='not_requested',
                         ci_hint=['secret|x', 'https://secret'], repair=dict(status='pass'))
            regression.write_json(case / 'evidence.json', dict(case_facts=facts))
            if status is None:
                (case / 'evidence.json').write_text('{')
        summary, outputs = self.root / 'summary', self.root / 'outputs'
        batch = dict(total=4, passed=0, failed=4, case_metrics=records)
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(outputs)):
            self.assertEqual(debug.count_summary(self.root, 'success', batch=batch), 'issues')
        text = summary.read_text()
        self.assertIn('AI analysis failed 2', text)
        self.assertEqual(outputs.read_text().strip(), 'sting_warning=Issues Found · Non-PASS 4 · AI analysis failed 2')
        self.assertIn('| 4 | 0 | 0 | 0 | 4 | 0/4 | 1/4 | 0/4 |', text)
        self.assertIn('取指页故障差异，AI 输出格式异常', text)
        self.assertIn('取指页故障差异，AI 接口响应异常', text)
        self.assertEqual(text.count('| case-'), 4)
        for private in ('private', 'secret', 'different at pc', '/tmp/'):
            self.assertNotIn(private, text)

    def test_summary_matches_run_and_disambiguates_duplicate_ids(self):
        records = [dict(id=str(i), path=f'{i}/001.elf', status='failed') for i in range(2)]
        case = self.root / 'failures/001'
        case.mkdir(parents=True)
        facts = dict(run='other-run', execution=records[0], analysis_scope='case',
                     adapter_status='pending_human_review', classification_confirmed=True)
        regression.write_json(case / 'evidence.json', dict(case_facts=facts))
        (case / 'analysis.md').write_text('优先怀疑 **STING**，清除 PTE 的 V 位后缺少同步')
        (case / 'waveform.fst').touch()
        text, _ = debug.ci_tables(self.root, records, 2, 0, 2)
        self.assertEqual(text.count('| 001-'), 2)
        self.assertNotIn('1/2', text)
        facts.update(run=self.root.name, classification_confirmed=False)
        regression.write_json(case / 'evidence.json', dict(case_facts=facts))
        text, _ = debug.ci_tables(self.root, records, 2, 0, 2)
        self.assertIn('| 2 | 0 | 0 | 0 | 2 | 1/2 | 1/2 | 0/2 |', text)
        self.assertIn('PTE 的 V 位', text)

    def test_self_checks_count_without_ai_and_ignore_unrelated_or_incomplete_results(self):
        state = self.root / '.sting'
        state.mkdir()
        records = [dict(id=str(i), path=f'{i}.elf', status='failed', seed=42, input_sha256='input')
                   for i in range(8)]
        records[6]['status'] = 'timeout'
        checks = {'0': dict(status='pass', seed=42, input_sha256='input'),
                  '1': dict(status='failed', returncode=1),
                  '2': dict(status='pass', seed=0),
                  '3': dict(status='pass', input_sha256='other'),
                  '4': dict(status='failed', returncode=127),
                  '5': dict(status='unavailable'), '6': dict(status='pass'),
                  '7': dict(status='failed', log_excerpt=None), 'other': dict(status='pass')}
        regression.write_json(state / 'no-diff.json', checks)
        text, _ = debug.ci_tables(self.root, records, 10, 2, 8)
        self.assertIn('| 10 | 2 | 1 | 1 | 6 | 0/8 | 0/8 | 0/8 |', text)
        self.assertIn('| 0 | 疑似 STING | 原因待确认 | ✅ |', text)
        self.assertIn('| 1 | 待确认 | 原因待确认 | ❌ |', text)
        (state / 'no-diff.json').write_text('{')
        text, _ = debug.ci_tables(self.root, records, 10, 2, 8)
        self.assertIn('| 10 | 2 | 0 | 0 | 8 |', text)

    def test_summary_all_pass_and_large_batch(self):
        text, _ = debug.ci_tables(self.root, [], 10, 10, 0)
        self.assertIn('无失败用例', text)
        self.assertNotIn('0/0', text)
        records = [dict(id=str(i), path=f'{i}.elf', status='timeout') for i in range(20000)]
        text, _ = debug.ci_tables(self.root, records, 20000, 0, 20000)
        self.assertIn('| 20000 | 0 | 0 | 0 | 20000 |', text)
        self.assertIn('条明细，详见共享目录', text)
        self.assertLess(len(text.encode()), 1024 ** 2)

    def test_report_two_tables_without_private_markdown(self):
        directory = self.root / 'queue-tests'
        case = directory / 'failures/case'
        case.mkdir(parents=True)
        (case / 'analysis.md').write_text('private diagnosis')
        (directory / 'seal.json').touch()
        regression.write_json(directory / 'summary.json', dict(total=5, passed=3, failed=1, input_errors=1))
        summary = self.root / 'summary'
        env = dict(GITHUB_STEP_SUMMARY=str(summary), STING_BUILD_RESULT='success',
                   STING_WORKER_RESULT='success', STING_DIAGNOSIS_RESULT='success')
        with patch.dict(os.environ, env):
            self.assertEqual(debug.publish_ci(argparse.Namespace(root=str(self.root))), 0)
        text = summary.read_text()
        self.assertEqual([line for line in text.splitlines() if line.startswith('### ')],
                         ['### 1. Overall Summary', '### 2. Failure Details'])
        self.assertNotIn('根因确认', text)
        self.assertNotIn('⏳', text)
        self.assertEqual([line.count('|') - 1 for line in text.splitlines() if line.startswith('|')],
                         [8, 8, 8, 8, 8, 8])
        self.assertIn('## STING · Issues Found', text)
        self.assertIn('| 5 | 3 | 0 | 0 | 2 |', text)
        self.assertIn('明细暂不可用', text)
        self.assertNotIn('private diagnosis', text)
        self.assertNotIn('率', text)
        self.assertEqual((case / 'analysis.md').read_text(), 'private diagnosis')

    def test_report_separates_execution_from_findings(self):
        directory = self.root / 'queue-tests'
        directory.mkdir()
        (directory / 'ready.json').touch()
        args = argparse.Namespace(root=str(self.root))
        summary, outputs = self.root / 'summary', self.root / 'outputs'
        env = dict(GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(outputs), STING_BUILD_RESULT='success',
                   STING_WORKER_RESULT='success', STING_DIAGNOSIS_RESULT='success')
        cases = [
            ({}, {}, 0, 'All Passed', False),
            (dict(passed=9, failed=1), {}, 0, 'Issues Found', True),
            (dict(passed=5, failed=5, self_check_failed=5, stop_reason='failure_limit'), {}, 0, 'Threshold Reached', True),
            (dict(passed=1, failed=5, self_check_failed=5, stop_reason='failure_limit'), {}, 0, 'Threshold Reached', True),
            (dict(passed=1, failed=5, self_check_failed=5, stop_reason='failure_limit', unfinished=1), {}, 1, 'Incomplete', False),
            (dict(passed=1, failed=1, stop_reason='failure_limit'), {}, 1, 'Incomplete', False),
            (dict(passed=1, failed=5, self_check_failed=1, stop_reason='failure_limit'), {}, 1, 'Incomplete', False),
            (dict(passed=9), {}, 1, 'Incomplete', False),
            (dict(passed=9, failed=1, infrastructure_errors=1), {}, 1, 'Infrastructure Error', False),
            ({}, dict(STING_WORKER_RESULT='failure'), 1, 'Infrastructure Error', False),
            ({}, dict(STING_DIAGNOSIS_RESULT='failure'), 1, 'Infrastructure Error', False),
            ({}, dict(STING_WORKER_RESULT='cancelled'), 0, 'Cancelled', False),
        ]
        for changes, stages, code, label, warning in cases:
            counts = dict(total=10, passed=10, failed=0, unfinished=0, stop_reason=None,
                          stop_after_failures=5, self_check_failed=0, infrastructure_errors=0)
            counts.update(changes)
            summary.write_text('')
            outputs.write_text('')
            with self.subTest(changes=changes, stages=stages), patch.dict(os.environ, dict(env, **stages), clear=True), \
                    patch.object(regression, 'SharedQueue') as queue:
                queue.return_value.status.return_value = counts
                self.assertEqual(debug.publish_ci(args), code)
                self.assertIn(label, summary.read_text())
                expected = f"sting_warning={label} · Non-PASS {counts['failed']}\n" if warning else ''
                self.assertEqual(outputs.read_text(), expected)
                self.assertIn(f"Pending {10 - counts['passed'] - counts['failed']}", summary.read_text())

    def test_worker_matrix_uses_only_current_successful_hosts(self):
        directory = self.root / 'queue-tests'
        directory.mkdir()
        (directory / 'ready.json').touch()
        args = argparse.Namespace(root=str(self.root))
        summary, outputs = self.root / 'summary', self.root / 'outputs'
        env = dict(STING_CI='1', GITHUB_RUN_ID='42', STING_WORKER_RUN='42-2', STING_RUN_DIR=directory.name,
                   STING_SERVERS='node036,node037,node038', STING_SERVER='node036',
                   STING_BUILD_RESULT='success', STING_WORKER_RESULT='success', STING_DIAGNOSIS_RESULT='success',
                   GITHUB_STEP_SUMMARY=str(summary), GITHUB_OUTPUT=str(outputs))
        counts = dict(total=100, passed=94, failed=6, unfinished=0, stop_reason=None)
        def report(code, label, warning='', **changes):
            summary.write_text('')
            outputs.write_text('')
            queue.return_value.status.return_value = dict(counts, **changes)
            self.assertEqual(debug.publish_ci(args), code)
            self.assertIn('## STING · ' + label, summary.read_text())
            self.assertIn(warning, outputs.read_text())

        with patch.dict(os.environ, env, clear=True), patch.object(regression, 'SharedQueue') as queue, \
                patch.object(debug, 'ci_path', return_value=directory), \
                patch.object(debug.socket, 'gethostname', return_value='node036.example'):
            (directory / '.worker-42-1-node036.ok').write_text('ok')
            debug.worker_marker(directory, 'node039').write_text('ok')
            report(1, 'Infrastructure Error', 'Workers failed 3')
            with patch.dict(os.environ, STING_SERVERS='node036'):
                report(1, 'Infrastructure Error')
            with patch.dict(os.environ, STING_WORKER_RESULT='cancelled'):
                report(0, 'Cancelled')
            with patch.dict(os.environ, STING_SERVER='node038'), self.assertRaises(ValueError):
                debug.ci_command(argparse.Namespace(ci_action='worker-complete'))
            debug.ci_command(argparse.Namespace(ci_action='worker-complete'))
            report(0, 'All Passed', 'Workers failed 2', passed=100, failed=0)
            debug.worker_marker(directory, 'node037').write_text('ok')
            with patch.dict(os.environ, STING_WORKER_RESULT='failure'):
                report(0, 'Issues Found', 'Non-PASS 6 · Workers failed 1')
                self.assertIn('Workers failed 1 · node038', summary.read_text())
            report(0, 'Incomplete', 'Workers failed 1', passed=92, unfinished=2)
            self.assertIn('Pending 2', summary.read_text())
            report(0, 'Threshold Reached', 'Workers failed 1', passed=90, stop_reason='failure_limit',
                   stop_after_failures=5, self_check_failed=5)
            report(0, 'Incomplete', infrastructure_errors=1, worker_errors=['node038'])
            report(1, 'Infrastructure Error', infrastructure_errors=1, worker_errors=['node036'])
            with patch.dict(os.environ, STING_DIAGNOSIS_RESULT='failure'):
                report(1, 'Infrastructure Error')
            with patch.dict(os.environ, STING_BUILD_RESULT='failure'):
                report(1, 'Infrastructure Error')
            with patch.object(queue.return_value, 'status', side_effect=RuntimeError('invalid queue result')):
                report(1, 'Incomplete')
            debug.worker_marker(directory, 'node038').write_text('ok')
            report(0, 'All Passed', passed=100, failed=0)
            self.assertNotIn('Workers failed', summary.read_text())
            self.assertEqual(outputs.read_text(), '')

    def test_partial_workers_only_relax_queue_coverage_during_diagnosis(self):
        config = self.config()
        config['replay']['enabled'] = True
        config['execution']['crosscheck_diff'] = False
        def groups(directory, allow_incomplete, snapshot):
            snapshot['not_finished'] = 1
            return config, []
        with patch.dict(os.environ, STING_CI='1', GITHUB_RUN_ID='42', STING_WORKER_RUN='42-1',
                        STING_SERVERS='node-a,node-b'), patch.object(regression, 'diagnosis_groups', side_effect=groups), \
                patch.object(debug, 'collect', return_value={}), patch.object(debug, 'export') as export:
            debug.worker_marker(self.root, 'node-a').write_text('ok')
            export.return_value = dict(complete=False, ci_delivery_complete=False, ci_cases_complete=True)
            self.assertEqual(regression.diagnose(self.root, allow_incomplete=True), 0)
            export.return_value['ci_cases_complete'] = False
            self.assertEqual(regression.diagnose(self.root, allow_incomplete=True), 1)
            export.return_value['ci_cases_complete'] = True
            debug.worker_marker(self.root, 'node-b').write_text('ok')
            self.assertEqual(regression.diagnose(self.root, allow_incomplete=True), 1)

    def test_ci_requires_delivery_but_allows_pending_causal_review(self):
        config = self.config()
        config['replay']['enabled'] = True
        config['execution']['crosscheck_diff'] = False
        with patch.object(regression, 'diagnosis_groups', return_value=(config, [])), \
                patch.object(debug, 'collect', return_value={}), patch.object(debug, 'export') as export, \
                patch.object(ai_adapter, 'load_debug_skill', return_value=dict(sha256='fixture')), \
                patch.dict(os.environ, STING_CI='1'):
            export.return_value = dict(complete=False, execution_complete=True)
            self.assertEqual(regression.diagnose(self.root), 0)
            self.assertFalse(regression.load(self.root / 'diagnosis.json')['delivery']['complete'])
            export.return_value = dict(complete=False, execution_complete=False)
            self.assertEqual(regression.diagnose(self.root), 1)
            export.return_value = dict(complete=True, execution_complete=True)
            config['execution']['crosscheck_diff'] = True
            with patch.object(regression, 'crosscheck_failures', return_value={'case': dict(status='unavailable')}):
                self.assertEqual(regression.diagnose(self.root), 1)

    def test_ci_model_errors_keep_evidence_and_allow_continuation(self):
        config = dict(ai=dict(enabled=True), execution={}, dut={}, paths=dict(scratch=str(self.root)),
                      resources=dict(minimum_disk_free_gib=0), simulation=dict(build_profile='profile'))
        worker = self.root / 'worker'
        worker.mkdir()
        records = [dict(id=str(i), path=f'{i}.elf', status='failed') for i in range(2)]
        (worker / 'records.jsonl').write_text('\n'.join(map(json.dumps, records)))
        statuses = ['request_failed', 'invalid_ai_output']

        def analyze(directory, config, groups, refs, slots, publish):
            results = []
            for group, status in zip(groups, statuses):
                item = dict(group, error='private error', evidence_bundle=dict(status=status))
                results.append(item)
                publish(item)
            return results

        with patch.object(regression, 'diagnosis_groups', return_value=(config, [])), \
                patch.object(regression, 'analyze_groups', side_effect=analyze), \
                patch.object(debug, 'collect', return_value={}), \
                patch.object(regression, 'local_scratch', return_value=self.root), \
                patch.dict(os.environ, STING_CI='1'):
            self.assertEqual(regression.diagnose(self.root), 0)
            report = regression.load(self.root / 'diagnosis.json')
            self.assertEqual(report['summary']['generated'], 0)
            self.assertEqual(report['summary']['model_failed'], 2)
            self.assertFalse(report['delivery']['execution_complete'])
            self.assertTrue(report['delivery']['ci_delivery_complete'])
            self.assertEqual(regression.load(self.root / 'diagnosis-progress.json')['phase'], 'warning')
            for i, status in enumerate(statuses):
                facts = regression.load(self.root / f'failures/{i}/evidence.json')['case_facts']
                self.assertEqual(facts['adapter_status'], status)
                self.assertFalse(facts['ai_generated'])
            with patch.dict(os.environ, STING_CI=''):
                self.assertEqual(regression.diagnose(self.root), 1)
            with patch.object(regression, 'STOP') as stop:
                stop.is_set.return_value = True
                self.assertEqual(regression.diagnose(self.root), 1)
            statuses[1] = 'evidence_incomplete'
            config['replay'] = dict(enabled=True)
            output = self.root / 'outputs'
            with patch.dict(os.environ, GITHUB_JOB='diagnose', GITHUB_OUTPUT=str(output)):
                self.assertEqual(regression.diagnose(self.root), 0)
            summary = regression.load(self.root / 'diagnosis.json')['summary']
            self.assertEqual(summary['evidence_incomplete'], 1)
            self.assertEqual(summary['waveform_unavailable'], 2)
            self.assertIn('sting_warning=AI 分析未完成 2/2', output.read_text())
            self.assertIn('未采到波形 2 例', output.read_text())
            self.assertIn('AI 必要取证未完成', debug.ci_tables(self.root, records, 2, 0, 2)[0])
            statuses[1] = 'invalid_ai_output'
            self.assertEqual(regression.diagnose(self.root), 0)
            statuses[1] = 'unknown_failure'
            self.assertEqual(regression.diagnose(self.root), 1)

    def test_wave_unavailable_warns_but_invalid_delivery_still_fails(self):
        config = dict(ai=dict(enabled=True), execution={}, dut={}, paths=dict(scratch=str(self.root)),
                      resources=dict(minimum_disk_free_gib=0), replay=dict(enabled=True))
        worker = self.root / 'worker'
        worker.mkdir()
        record = dict(id='a', path='1.elf', status='failed')
        (worker / 'records.jsonl').write_text(json.dumps(record))
        analysis = ai_adapter.unavailable_report('test', 'test')
        def analyze(directory, config, groups, refs, slots, publish):
            item = dict(groups[0], diagnosis=analysis, evidence_assessment=dict(matched_source_inspected=True))
            publish(item)
            return [item]

        with patch.dict(os.environ, STING_CI='1', GITHUB_JOB='diagnose', GITHUB_OUTPUT=str(self.root / 'output')), \
                patch.object(regression, 'diagnosis_groups', return_value=(config, [])), \
                patch.object(regression, 'analyze_groups', side_effect=analyze), \
                patch.object(regression, 'local_scratch', return_value=self.root), \
                patch.object(debug, 'collect', return_value={'a': dict(status='unavailable')}) as collect:
            self.assertEqual(regression.diagnose(self.root), 0)
            self.assertIn('未采到波形 1 例', (self.root / 'output').read_text())
            self.assertFalse(regression.load(self.root / 'diagnosis.json')['delivery']['complete'])
            collect.return_value = {'a': dict(status='captured', waveform=dict(path='missing', case_id='wrong'))}
            self.assertEqual(regression.diagnose(self.root), 1)
            with patch.object(debug, 'publish_case', side_effect=OSError('disk full')):
                with self.assertRaisesRegex(OSError, 'disk full'):
                    regression.diagnose(self.root)

    def test_batch_findings_continue_but_execution_and_delivery_failures_stop_dispatch(self):
        env = dict(STING_CI='1', STING_BATCH_ROOT='full-1', STING_BATCH_INDEX='1',
                   STING_RUN_DIR='full-1/batch-00001', STING_NEXT_INDEX='2', GITHUB_REF_NAME='test',
                   GITHUB_SHA='a' * 40, GITHUB_REPOSITORY='owner/test')
        result = dict(ok=False, total=5, passed=4, failed=1, errors=[], missing=0, infrastructure_errors=0, input_errors=0)
        with patch.dict(os.environ, env, clear=True), patch.object(debug, 'ci_path', side_effect=lambda p: self.root / p), \
                patch.object(regression, 'summarize', return_value=result), patch.object(regression, 'aggregate_batches'), \
                patch.object(regression, 'diagnose', return_value=0) as diagnose, \
                patch.object(debug.subprocess, 'run') as dispatch:
            self.assertEqual(debug.static_ci('finalize'), 0)
            dispatch.assert_called_once()
            dispatch.reset_mock()
            with patch.object(regression, 'STOP', threading.Event()) as stop:
                stop.set()
                diagnose.reset_mock()
                self.assertEqual(debug.static_ci('finalize'), 130)
                diagnose.assert_not_called()
                stop.clear()
                with patch.object(debug, 'preserve_waves', side_effect=lambda _: stop.set()):
                    self.assertEqual(debug.static_ci('finalize'), 130)
                diagnose.assert_called_once()
                dispatch.assert_not_called()
            for worker, code in [('cancelled', 0), ('failure', 1)]:
                with patch.dict(os.environ, STING_WORKER_RESULT=worker):
                    self.assertEqual(debug.static_ci('finalize'), code)
            diagnose.return_value = 1
            self.assertEqual(debug.static_ci('finalize'), 1)
            diagnose.return_value = 0
            result['infrastructure_errors'] = 1
            self.assertEqual(debug.static_ci('finalize'), 1)
            directory = self.root / env['STING_RUN_DIR']
            directory.mkdir(parents=True)
            with patch.dict(os.environ, STING_WORKER_RUN='42-1', GITHUB_RUN_ID='42', STING_SERVERS='node-a,node-b'):
                result.update(passed=3, missing=1, errors=['missing shard'], worker_errors=['node-b'])
                self.assertEqual(debug.static_ci('finalize'), 1)
                debug.worker_marker(directory, 'node-a').write_text('ok')
                self.assertEqual(debug.static_ci('finalize'), 0)
                result.update(worker_errors=[])
                self.assertEqual(debug.static_ci('finalize'), 1)
            dispatch.assert_not_called()

    def test_build_failure_exposes_no_paths_or_arbitrary_status(self):
        summary = self.root / 'summary'
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary), STING_BUILD_RESULT='failure',
                        STING_DIAGNOSIS_RESULT='private diagnosis'):
            debug.publish_ci(argparse.Namespace(root=str(self.root / 'missing')))
        self.assertEqual(summary.read_text(), '## STING · Infrastructure Error\n\nCounts unavailable\n')

    def test_readiness_rejects_missing_key_before_expensive_build(self):
        with patch.object(debug, 'deployment', return_value=self.settings), \
                patch.dict(os.environ, {}, clear=True), patch.object(ai_adapter, 'load_debug_skill') as skill:
            with self.assertRaisesRegex(ValueError, 'before building'):
                debug.readiness(argparse.Namespace())
        skill.assert_not_called()

    def test_build_snapshots_before_native_nemu_and_emu_and_then_seals(self):
        self.check_backend_build('verilator')

    def test_gsim_ci_pins_native_target_profile_and_one_thread(self):
        self.check_backend_build('gsim')

    def check_backend_build(self, backend):
        dut = self.root / 'checkout-dut'
        nemu = self.root / 'checkout-nemu'
        dut.mkdir()
        nemu.mkdir()
        target = self.root / 'run'
        arguments = copy.copy(self.arguments)
        arguments.root = str(target)
        arguments.dut_checkout = str(dut)
        arguments.nemu_checkout = str(nemu)
        arguments.threads = 7
        arguments.backend = backend
        sequence = []
        simultaneous = threading.Barrier(2, timeout=5)

        def seal_model(config, before, emu, backend, trace, output, build_dir):
            profile = dict(backend=backend, threads=1 if backend == 'gsim' else 7, dut=config['dut'],
                           format=trace, emu=emu, emu_sha256='hash')
            regression.write_json(output, profile)
            return profile

        def native_build(command, **kwargs):
            self.assertTrue((target / 'before.json').is_file())
            self.assertIn('NEMU_HOME', kwargs['env'])
            self.assertNotIn('shell', kwargs)
            cwd = kwargs['cwd']
            self.assertEqual(kwargs['env']['NOOP_HOME'], str(cwd.parent / 'XiangShan'))
            if cwd.name == 'XiangShan':
                simultaneous.wait()
            sequence.append((command, cwd))

        with patch.object(debug, 'deployment', return_value=self.settings), \
                patch.object(debug, 'clean_source') as clean, \
                patch.object(debug, 'bind_sources'), \
                patch.object(debug, 'git', return_value='a' * 40), \
                patch.object(debug, 'check_resources', return_value=True) as resources, \
                patch.object(debug, 'source_snapshot', return_value={'sources': 'fixture'}), \
                patch.object(debug.subprocess, 'run', side_effect=native_build), \
                patch.object(debug, 'seal_profile', side_effect=seal_model) as seal, \
                patch.object(regression, 'artifact_info', return_value={'emu': {}, 'nemu': {},
                             'no_diff_emu': dict(sha256='hash')}), \
                patch.object(regression, 'queue_config', side_effect=lambda config, *_: config), \
                patch.object(regression.SharedQueue, 'join') as join:
            debug.build(arguments)
        self.assertEqual(clean.call_count, 2)
        resources.assert_called_once()
        self.assertEqual(sequence[0][0], ['make', self.settings['nemu_config']])
        self.assertEqual(sequence[1][1], target / 'NEMU')
        native = backend == 'gsim'
        commands = {cwd: command for command, cwd in sequence[2:]}
        self.assertEqual(set(commands), {target / 'XiangShan', target / 'no-diff/XiangShan'})
        self.assertIn('EMU_TRACE=fst', commands[target / 'XiangShan'])
        self.assertIn('EMU_TRACE=0', commands[target / 'no-diff/XiangShan'])
        for command in commands.values():
            self.assertEqual(command[1], 'gsim' if native else 'emu')
            self.assertIn('GSIM=1' if native else 'GSIM=0', command)
            self.assertIn('EMU_THREADS=1' if native else 'EMU_THREADS=7', command)
            self.assertIn('NO_DIFF=0', command)
        self.assertEqual(sum(int(command[-1][2:]) for command in commands.values()), self.settings['compiler_jobs'])
        self.assertEqual(seal.call_count, 2)
        for call in seal.call_args_list:
            self.assertEqual(call.args[3], backend)
            self.assertEqual(call.args[-1], call.args[1].parent / f'XiangShan/build/{backend}-compile')
        frozen = join.call_args.args[0]
        self.assertEqual(frozen['simulation']['backend'], backend)
        self.assertEqual(frozen['simulation']['threads'], 1 if native else 'auto')
        self.assertEqual(frozen['replay']['mode'], 'window' if native else 'auto')
        self.assertEqual(list(frozen['replay']['profiles']), [backend])
        self.assertEqual(frozen['paths']['no_diff_emu'], str(target / 'no-diff/XiangShan/build/emu'))
        join.assert_called_once()
        self.assertTrue((target / 'framework/scripts/sting/ai_adapter.py').is_file())

    def test_corrupt_log_is_not_published_as_terminal_result(self):
        queue = regression.SharedQueue.__new__(regression.SharedQueue)
        queue.directory = self.root / 'queue'
        queue.config = dict(queue=dict(archive_failure_logs=True))
        queue.failure_limit = 0
        entry = dict(id='ab1234', path='case.elf.zst')
        owner = dict(session='owner', hostname='worker')
        destination = queue.directory / 'claims/ab/ab1234'
        destination.mkdir(parents=True)
        regression.write_json(destination / 'owner.json', owner)
        source = self.root / 'original.log'
        source.write_text('changed')
        record = dict(entry, status='failed', attempts=[dict(log_path=str(source), log_sha256='0' * 64)])
        with self.assertRaisesRegex(RuntimeError, 'changed while archiving'):
            queue.finish(entry, owner, record)
        self.assertFalse((destination / 'result.json').exists())

    def test_ci_cli_routes_each_stage_to_its_handler(self):
        for action, handler, flags in [
                ('readiness', 'readiness', []),
                ('worker', 'worker', ['--root', '/fixture', '--server', 'node-a']),
                ('build', 'build', ['--root', '/fixture', '--dut-checkout', 'dut', '--nemu-checkout', 'nemu']),
                ('diagnose', 'diagnose_ci', ['--root', '/fixture']),
                ('publish', 'publish_ci', ['--root', '/fixture'])]:
            argv = ['debug.py', 'ci', action, *flags]
            with self.subTest(action=action), patch.object(sys, 'argv', argv), \
                    patch.object(debug, handler, return_value=0) as stage:
                self.assertEqual(debug.main(), 0)
                self.assertEqual(stage.call_args.args[0].ci_action, action)

    def test_debug_and_regression_workflow_configuration(self):
        workflow = (debug.ROOT / '.github/workflows/sting-debug.yml').read_text()
        self.assertIn('workflow_call:', workflow)
        hosted, runners = workflow.split('  readiness:\n', 1)
        self.assertIn('actions/checkout@', hosted)
        self.assertNotIn('actions/checkout@', runners)
        self.assertEqual(runners.count('- *sting-framework'), 4)
        self.assertEqual(runners.count('working-directory: ${{ steps.framework.outputs.path }}'), 6)
        for field in ('num', 'selection', 'threads', 'slots', 'replay_slots', 'trace', 'backend'):
            self.assertIn('inputs.' + field, runners)
        self.assertIn('inputs.test_branch', hosted)
        self.assertIn('options: [verilator, gsim]', workflow)
        self.assertIn('--backend "$BACKEND"', workflow)
        scheduler = (debug.ROOT / '.github/workflows/sting-regression.yml').read_text()
        self.assertIn('STING_NIGHTLY_BACKEND', scheduler)
        self.assertIn("debug_ai: ${{ inputs.debug_ai || vars.STING_NIGHTLY_DEBUG_AI || 'gpt-6.3-astra' }}", scheduler)
        self.assertIn('debug_ai:\n        type: string\n        default: gpt-6.3-astra', hosted)
        self.assertEqual(len(set(regression.DEBUG_AI_MODELS)), 7)
        for text in (workflow, scheduler):
            field = text.split('      debug_ai:\n', 1)[1].split('      ai_slots:', 1)[0]
            self.assertIn('type: choice', field)
            self.assertIn('default: gpt-6.3-astra', field)
            options = [line.strip()[2:] for line in field.splitlines() if line.strip().startswith('- ')]
            self.assertEqual(tuple(options), regression.DEBUG_AI_MODELS)
            self.assertIn('STING_DEBUG_AI: ${{ inputs.debug_ai', text)
        self.assertIn('--ai-slots "$STING_AI_SLOTS"', runners)
        self.assertIn('--ai-slots "$STING_AI_SLOTS"', hosted)
        for text in (workflow, scheduler):
            self.assertIn('STING_AI_SLOTS: ${{ inputs.ai_slots }}', text)
        self.assertIn("vars.STING_NIGHTLY_ENABLED == 'true'", scheduler)
        self.assertIn('uses: ./.github/workflows/sting-debug.yml', scheduler)
        self.assertIn('debug.py targeted', scheduler)
        self.assertIn('STING_DUT_REF: ${{ inputs.test_branch }}', scheduler)
        for text, stages in [(workflow, ('readiness', 'build', 'worker', 'diagnose', 'publish')),
                             (scheduler, ('plan', 'run', 'finalize', 'targeted'))]:
            self.assertIn('shell: bash', text)
            self.assertIn('if: steps.sting.outputs.sting_warning', text)
            self.assertIn('::warning title=STING::', text)
            job = 'test' if text == workflow else 'run'
            matrix = text.split('jobs:', 1)[1].split(f'  {job}:\n', 1)[1].split('    steps:', 1)[0]
            self.assertIn('continue-on-error: true', matrix)
            self.assertEqual(text.count('continue-on-error:'), 1)
            self.assertIn('fail-fast: false', matrix)
            self.assertIn('worker_run: ${{ github.run_id }}-${{ github.run_attempt }}', text)
            self.assertEqual(text.count('STING_WORKER_RUN:'), 3 if text == workflow else 2)
            stage = 'worker' if text == workflow else 'run'
            self.assertIn(f'ci log {stage}\n          python3 scripts/sting/debug.py ci worker-complete', text)
            self.assertNotIn('upload-artifact', text)
            self.assertNotIn('secrets.SUB2API_API_KEY', text)
            for key in ('servers', 'build_host', 'diagnosis_host'):
                self.assertIn('inputs.' + key, text)
            for stage in stages:
                self.assertIn('2>&1 | python3 scripts/sting/debug.py ci log ' + stage, text)
        self.assertIn("inputs.mode != 'targeted' && inputs.mode != 'nightly'", scheduler)
        self.assertNotIn('pull_request:', scheduler)
        diagnose_job = workflow.split('\n  diagnose:', 1)[1].split('\n  report:', 1)[0]
        self.assertIn('id: sting', diagnose_job)
        self.assertIn('- *sting-warning', diagnose_job)
        self.assertIn('fail-fast: false', workflow)
        self.assertNotIn('pull_request:', workflow)

    def test_followup_jobs_tolerate_worker_failure_but_skip_cancellation(self):
        workflow = (debug.ROOT / '.github/workflows/sting-debug.yml').read_text()
        scheduler = (debug.ROOT / '.github/workflows/sting-regression.yml').read_text()
        for text, job, prerequisite in [(workflow, 'diagnose', 'build'), (workflow, 'report', 'configure'),
                                        (scheduler, 'summarize', 'plan')]:
            with self.subTest(job=job):
                header = text.split(f'\n  {job}:\n', 1)[1].split('    steps:', 1)[0]
                self.assertIn("    if: ${{ !cancelled() && needs." + prerequisite + ".result == 'success' }}",
                              header.splitlines())
        worker = workflow.split('\n  test:', 1)[1].split('\n  diagnose:', 1)[0]
        self.assertNotIn('trap ', worker)
        release = worker.split('ci worker-complete', 1)[1].split('      - &sting-warning', 1)[0]
        self.assertIn("if: ${{ failure() && !cancelled() && steps.sting.outcome == 'failure' }}", release)
        self.assertIn('ci release --root "$STING_RUN_DIR" --server "$STING_SERVER"', release)

    def test_nemu_pin_and_explicit_sha_configure_without_remote(self):
        pin = regression.load(debug.DEPLOYMENT)['ci']['nemu_ref']
        self.assertRegex(pin, r'^[0-9a-f]{40}$')
        base = dict(STING_SERVERS='node-a', GITHUB_REPOSITORY='me/project', STING_DUT_REF='d' * 40)
        for ref, expected in [(None, pin), ('', pin), ('pinned', pin), ('A' * 40, 'a' * 40)]:
            env = dict(base) if ref is None else dict(base, STING_NEMU_REF=ref)
            with self.subTest(ref=ref), patch.dict(os.environ, env, clear=True), \
                    patch.object(debug, 'ci_output') as out, patch.object(debug, 'remote_git') as remote:
                debug.configure()
                self.assertEqual(dict(call.args for call in out.call_args_list)['nemu_sha'], expected)
                remote.assert_not_called()
        for ref in ('b1853da96c', '../master', '--help', 'a' * 39 + 'g', 'master\nother'):
            with self.subTest(ref=ref), patch.dict(os.environ, dict(base, STING_NEMU_REF=ref), clear=True), \
                    patch.object(debug, 'ci_output'), patch.object(debug, 'remote_git') as remote:
                with self.assertRaisesRegex(ValueError, 'nemu_ref'):
                    debug.configure()
                remote.assert_not_called()

    def test_nemu_workflow_inputs_and_nightly_forwarding(self):
        workflows = debug.ROOT / '.github/workflows'
        build = (workflows / 'sting-debug.yml').read_text()
        regression_workflow = (workflows / 'sting-regression.yml').read_text()
        for block in (*build.split('  workflow_call:', 1), regression_workflow):
            field = block.split('      nemu_ref:\n', 1)[1].split('        type:', 1)[1]
            self.assertTrue(field.startswith(' string\n        default: pinned\n'))
        self.assertIn('STING_NEMU_REF: ${{ inputs.nemu_ref }}', build)
        self.assertIn("nemu_ref: ${{ inputs.nemu_ref || vars.STING_NIGHTLY_NEMU_REF || 'pinned' }}",
                      regression_workflow)

    def test_configure_pins_dispatch_commit_and_resolves_nemu_once(self):
        env = dict(GITHUB_REPOSITORY='me/project', GITHUB_REF='refs/heads/current', GITHUB_SHA='b' * 40,
                   STING_DUT_REF='current', STING_NEMU_REF='master', STING_SERVERS='node038',
                   GITHUB_RUN_ID='42', GITHUB_RUN_ATTEMPT='1')
        with patch.dict(os.environ, env, clear=True), patch.object(debug, 'ci_output') as out, \
                patch.object(debug, 'git', return_value='c' * 40 + '\trefs/heads/master') as command:
            debug.configure()
            values = dict(call.args for call in out.call_args_list)
            self.assertEqual(values['dut_sha'], 'b' * 40)
            self.assertEqual(values['nemu_sha'], 'c' * 40)
            self.assertEqual(sum('ls-remote' in call.args for call in command.call_args_list), 1)
            self.assertEqual(debug.resolve_ref('me/project', 'a' * 40), 'a' * 40)
            with self.assertRaises(ValueError):
                debug.resolve_ref('me/project', 'other')
        text = (debug.ROOT / '.github/workflows/sting-debug.yml').read_text()
        self.assertNotIn('submodules: recursive', text)
        for name in ('dut_sha', 'nemu_sha'):
            self.assertIn('needs.configure.outputs.' + name, text)

    def commit(self, directory, filename, contents):
        directory.mkdir(exist_ok=True, parents=True)
        if not (directory / '.git').exists():
            debug.git(directory, 'init', '-q')
        (directory / filename).write_text(contents)
        debug.git(directory, 'add', '--', filename)
        debug.git(directory, '-c', 'user.name=Test', '-c', 'user.email=test@example.org',
                  '-c', 'commit.gpgsign=false', 'commit', '-qm', 'test')
        return debug.git(directory, 'rev-parse', 'HEAD')

    def framework_env(self, job='readiness'):
        config = self.root / 'runner.json'
        regression.write_json(config, dict(ci=dict(results=str(self.root))))
        self.run_dir = self.root / debug.ci_result_name('kunminghu-v3', 'gpt-6.3-astra')
        self.seed = self.root / 'seed/XiangShan-CI'
        (self.seed / 'scripts/sting').mkdir(parents=True)
        pin = self.commit(self.seed, 'scripts/sting/debug.py', 'pinned')
        self.commit(self.seed, 'scripts/sting/debug.py', 'newer')
        (self.seed / 'scripts/sting/debug.py').write_text('dirty')
        return dict(os.environ, GITHUB_JOB=job, GITHUB_RUN_ID='42', GITHUB_SHA=pin, GITHUB_REPOSITORY='example/ci',
                    STING_SOURCE_SEED=str(self.seed.parent), RUNNER_TEMP=str(self.root),
                    STING_CI_CONFIG=str(config), STING_RUN_DIR=self.run_dir.name,
                    GITHUB_OUTPUT=str(self.root / 'outputs'), GIT_ALLOW_PROTOCOL='file',
                    CHECKOUT_TOKEN='test-token-never-log', HOME=str(self.root))

    def run_framework(self, env):
        workflow = (debug.ROOT / '.github/workflows/sting-debug.yml').read_text()
        block = workflow.split('      - &sting-framework\n', 1)[1].split('      - name:', 1)[0]
        command = textwrap.dedent(block.split('        run: |\n', 1)[1])
        # Exercise all attempts without spending the backoff interval in unit tests.
        command = command.replace('time.sleep(delay)', 'pass')
        return subprocess.run(['bash', '-eo', 'pipefail', '-c', command], env=env, cwd=self.root,
                              capture_output=True, text=True, timeout=30)

    def test_framework_prefers_exact_local_commit_and_isolates_runner(self):
        env = self.framework_env()
        run = self.run_framework(env)
        self.assertEqual(run.returncode, 0, run.stderr)
        root = Path(Path(env['GITHUB_OUTPUT']).read_text().strip().removeprefix('path='))
        self.assertEqual(debug.git(root, 'rev-parse', 'HEAD'), env['GITHUB_SHA'])
        self.assertEqual((root / 'scripts/sting/debug.py').read_text(), 'pinned')
        self.assertEqual((self.seed / 'scripts/sting/debug.py').read_text(), 'dirty')
        log = (self.run_dir / 'ci.log').read_text()
        self.assertIn('readiness local XiangShan-CI@', log)
        self.assertNotIn('GitHub', log)
        self.assertNotIn(env['CHECKOUT_TOKEN'], log + (root / '.git/config').read_text())
        with patch.object(sys, 'stdout', new_callable=io.StringIO) as out:
            self.assertEqual(regression.ci_progress(self.run_dir), 0)
            self.assertIn('CI 脚本准备', out.getvalue())

    def test_framework_refuses_a_different_run_in_the_same_directory(self):
        env = self.framework_env()
        self.assertEqual(self.run_framework(env).returncode, 0)
        log = self.run_dir / 'ci.log'
        initial = log.read_bytes()
        run = self.run_framework(dict(env, GITHUB_RUN_ID='43'))
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('different run', run.stderr)
        self.assertEqual(log.read_bytes(), initial)
        run = self.run_framework(dict(env, STING_RUN_DIR='result20261217-101228_../foo_deepseek-flash'))
        self.assertNotEqual(run.returncode, 0)
        self.assertIn('Invalid STING results directory', run.stderr)

    def test_framework_remote_retry_and_failure_preserve_first_error(self):
        env = self.framework_env('build')
        env['STING_SOURCE_SEED'] = str(self.root / 'empty')
        # A local transport fixture stands in for the GitHub endpoint.
        wrapper = self.root / 'timeout'
        wrapper.write_text("""#!/bin/bash
set -eu
test -s "$STING_RUN_DIR/ci.log"
test "$1" = 110
test "$GIT_CONFIG_COUNT" = 1
test "${10}" = "https://github.com/example/ci.git"
echo attempt >> attempts
if [[ $(wc -l < attempts) -eq 1 || -n "${FAIL_ALWAYS:-}" ]]; then
  echo "Failed to connect to github.com $GIT_CONFIG_VALUE_0" >&2
  exit 128
fi
exec git -C "$4" fetch -q --depth=1 "$PWD/seed/XiangShan-CI" "$GITHUB_SHA"
""")
        wrapper.chmod(0o700)
        env['PATH'] = f"{self.root}:{env['PATH']}"
        run = self.run_framework(env)
        self.assertEqual(run.returncode, 0, run.stderr)
        log = self.run_dir / 'ci.log'
        self.assertIn('retry in 2s', log.read_text())
        self.assertIn('build ready', log.read_text())
        self.assertNotIn('AUTHORIZATION', log.read_text() + run.stderr)
        self.assertEqual(len((self.root / 'attempts').read_text().splitlines()), 2)
        Path(env['GITHUB_OUTPUT']).unlink()
        (self.root / 'attempts').unlink()
        env.update(FAIL_ALWAYS='1', GITHUB_JOB='readiness')
        run = self.run_framework(env)
        self.assertNotEqual(run.returncode, 0)
        self.assertFalse(Path(env['GITHUB_OUTPUT']).exists())
        self.assertEqual(len((self.root / 'attempts').read_text().splitlines()), 4)
        with log.open('a') as stream:
            stream.write('[time][checkout][host] report ready @abc\n[time][publish][host] [result] failure\n')
        with patch.object(sys, 'stdout', new_callable=io.StringIO) as out:
            self.assertEqual(regression.ci_progress(self.run_dir), 1)
            self.assertIn('CI 脚本准备', out.getvalue())
            self.assertIn('readiness failed Failed to connect', out.getvalue())
            self.assertNotIn('AUTHORIZATION', out.getvalue() + log.read_text() + run.stderr)

    def test_seed_uses_pinned_objects_and_reuses_nested_submodules_offline(self):
        source = self.root / 'seed'
        leaf = source / 'sub' / 'nested'
        pin = self.commit(leaf, 'Top.scala', 'committed')
        for root, child in [(source / 'sub', 'nested'), (source, 'sub')]:
            debug.git(root, 'init', '-q')
            debug.git(root, 'update-index', '--add', '--cacheinfo', f'160000,{pin},{child}')
            pin = self.commit(root, '.gitmodules', f'[submodule "{child}"]\n path = {child}\n'
                              f' url = https://github.com/example/{child}.git\n')
        (leaf / 'Top.scala').write_text('uncommitted')
        cache = self.root / 'cache'
        with patch.dict(os.environ, GIT_ALLOW_PROTOCOL='file'):
            for name, seed in [('first', source), ('second', self.root / 'absent')]:
                mirror = debug.git_objects(cache, 'example/test', pin, [seed])
                dest = self.root / name
                debug.checkout_tree(cache, mirror, pin, dest, seed)
                debug.clean_source(dest)
                self.assertEqual((dest / 'sub/nested/Top.scala').read_text(), 'committed')
                self.assertIn('sub/nested/Top.scala', debug.git(dest, 'ls-files', '--recurse-submodules'))
            with self.assertRaises(subprocess.CalledProcessError):
                debug.git_objects(cache, 'example/test', 'e' * 40, [])
        self.assertEqual((leaf / 'Top.scala').read_text(), 'uncommitted')

    def test_prefill_handles_missing_pin_pack_and_nested_checkout_offline(self):
        dut, seed = self.root / 'dut', self.root / 'old'
        leaf = self.root / 'remote.git'
        old = self.commit(leaf, 'file', 'old')
        pin = self.commit(leaf, 'file', 'pinned')
        self.commit(leaf, 'file', 'newer')
        sub = seed / 'sub'
        self.commit(sub / 'nested', 'file', 'old')
        for parent, name, sha in [(sub, 'nested', pin), (dut, 'sub', None)]:
            parent.mkdir(exist_ok=True)
            debug.git(parent, 'init', '-q')
            debug.git(parent, 'update-index', '--add', '--cacheinfo', f'160000,{sha or subpin},{name}')
            subpin = self.commit(parent, '.gitmodules', f'[submodule "{name}"]\n path = {name}\n'
                                 f' url = https://github.com/org/{name}.git\n')
        (dut / '.gitmodules').write_text('dirty')
        (sub / '.gitmodules').write_text('dirty')
        script = self.root / 'download.sh'
        args = argparse.Namespace(source=seed, repository='org/dut', dut_sha=None, download_script=script)
        env = dict(GIT_ALLOW_PROTOCOL='file', GIT_CONFIG_COUNT='1',
                   GIT_CONFIG_KEY_0=f'url.{leaf.as_uri()}.insteadOf',
                   GIT_CONFIG_VALUE_0='https://github.com/org/nested.git')
        with patch.dict(os.environ, env), patch.object(debug, 'ROOT', dut), \
                patch.object(regression, 'runner_config', return_value=dict(ci=self.settings)), \
                patch.object(debug, 'remote_git', side_effect=AssertionError('unexpected network')):
            self.assertEqual(debug.prefill(args), 1)
            self.assertIn(pin, script.read_text())
            self.assertNotIn(old, script.read_text())
            subprocess.run(['bash', script], cwd=self.root, check=True)
            args.source = self.root / 'sting-packs'
            pack = args.source / (pin + '.pack')
            payload = pack.read_bytes()
            pack.write_bytes(payload[:20])
            with self.assertRaises(subprocess.CalledProcessError):
                debug.prefill(args)
            cache = debug.shared_cache(self.settings, args.repository)
            self.assertFalse((cache / 'writer.lock').exists())
            self.assertIsNone(debug.git_objects(cache, 'org/nested', pin, [], offline=True))
            pack.write_bytes(payload)
            self.assertEqual(debug.prefill(args), 0)
            mirror = debug.git_objects(cache, 'org/dut', subpin, [dut])
            dest = self.root / 'checkout'
            debug.checkout_tree(cache, mirror, subpin, dest, self.root / 'empty')
            self.assertEqual((dest / 'sub/nested/file').read_text(), 'pinned')
            self.assertEqual((sub / '.gitmodules').read_text(), 'dirty')

    def seed_nemu_resources(self, nemu):
        pins = self.settings['nemu_dependencies']
        for repo, (relative, marker) in debug.NEMU_RESOURCES.items():
            path = nemu / relative
            (path / marker).parent.mkdir(parents=True, exist_ok=True)
            pins[repo] = self.commit(path, marker, 'pinned')
        lib = nemu / 'resource/LibCheckpoint'
        debug.git(lib, 'update-index', '--add', '--cacheinfo',
                  '160000,' + pins['nanopb/nanopb'] + ',resource/nanopb')
        pins['OpenXiangShan/LibCheckpoint'] = self.commit(
            lib, '.gitmodules', '[submodule "nanopb"]\n path = resource/nanopb\n'
            ' url = https://github.com/nanopb/nanopb.git\n')
        return pins

    def test_prefill_nemu_resources_from_history_and_detect_bad_pin(self):
        dut = self.root / 'dut'
        self.commit(dut, 'Top.scala', 'test')
        args = argparse.Namespace(source=dut, repository='example/xs', dut_sha=None,
                                  download_script=None, with_nemu=True)
        cache = debug.shared_cache(self.settings, args.repository)
        old = cache / 'builds/previous/NEMU'
        pins = self.seed_nemu_resources(old)
        seed = self.root / 'empty'
        with patch.dict(os.environ, GIT_ALLOW_PROTOCOL='file', STING_SOURCE_SEED=str(seed)), \
                patch.object(debug, 'ROOT', dut), \
                patch.object(regression, 'runner_config', return_value=dict(ci=self.settings)), \
                patch.object(debug, 'remote_git', side_effect=AssertionError('unexpected network')):
            (old / 'resource/softfloat/repo/COPYING.txt').write_text('dirty')
            self.assertEqual(debug.prefill(args), 0)
            old.rename(self.root / 'removed')
            dest = self.root / 'new'
            debug.prepare_nemu_dependencies(cache, dest, pins, seed)
            self.assertEqual((dest / 'resource/softfloat/repo/COPYING.txt').read_text(), 'pinned')
            self.assertEqual((dest / 'resource/LibCheckpoint/resource/nanopb/pb_common.c').read_text(), 'pinned')
            bad = {**pins, 'nanopb/nanopb': 'a' * 40}
            with self.assertRaisesRegex(ValueError, 'gitlink'):
                debug.nemu_objects(cache, bad, seed)
            pins['ucb-bar/berkeley-softfloat-3'] = 'b' * 40
            args.download_script = self.root / 'download.sh'
            self.assertEqual(debug.prefill(args), 1)
            self.assertIn('berkeley-softfloat-3.git ' + 'b' * 40, args.download_script.read_text())

    def test_cache_build_reuse_invalidation_and_isolated_runs(self):
        # Real Git repositories, Makefiles, checksums, queue creation and profile
        # validation. Only the simulator and its thread detection are fixtures.
        seed = self.root / 'seed'
        dut, nemu = seed / 'XiangShan', seed / 'NEMU'
        self.commit(dut, 'Top.scala', 'before')
        xs = self.commit(dut, 'Makefile', """
emu:
	mkdir -p build/verilator-compile
	printf 'Commit SHA is: %s, dirty: 0' "$$(git rev-parse HEAD)" > build/verilator-compile/emu
	chmod +x build/verilator-compile/emu
	ln -s verilator-compile/emu build/emu
	printf 'VM_TRACE = $(if $(filter fst,$(EMU_TRACE)),1,0)\\nVM_TRACE_FST = 1\\n' > build/verilator-compile/VSimTop_classes.mk
	echo emu >> "$$BUILD_LOG"
""")
        ref = self.commit(nemu, 'Makefile', """
all:
	mkdir -p build
	echo ref > build/riscv64-nemu-interpreter-so
	echo nemu >> "$$BUILD_LOG"
riscv64-xs-ref_defconfig:
	@true
""")
        pins = self.seed_nemu_resources(nemu)
        corpus = self.root / 'corpus'
        corpus.mkdir()
        (corpus / 'filelist.txt').write_text('one.elf\ntwo.elf\n')
        for name in ('one', 'two'):
            (corpus / (name + '.elf')).write_bytes(b'fixture')
        self.settings.update(corpus=str(corpus), scratch=str(self.root / 'scratch'))
        builds = self.root / 'commands'
        args = self.arguments
        args.backend, args.threads, args.num, args.dut_sha, args.nemu_sha = 'verilator', 1, 1, xs, ref
        env = dict(GIT_ALLOW_PROTOCOL='file', GITHUB_REPOSITORY='example/xs', BUILD_LOG=str(builds),
                   STING_SOURCE_SEED=str(seed))
        def run(number):
            directory = self.root / f'run{number}'
            args.root = str(directory / '.sting/ci')
            debug.build(args)
            return regression.load(Path(args.root) / 'build-identity.json')
        with patch.dict(os.environ, env), patch.object(debug, 'ROOT', dut), \
                patch.object(debug, 'deployment', return_value=self.settings), \
                patch.object(debug, 'toolchain', return_value={'cc': 'one'}) as tools, \
                patch.object(debug, 'check_resources') as resources, \
                patch.object(ai_adapter, 'REPOSITORY', dut), patch.object(ai_adapter, 'SOURCE_ROOTS', [dut]), \
                patch.object(regression, 'inspect_binary', return_value=dict(threads=1, detection='fixture')) as inspect:
            (dut / 'scripts/sting').mkdir(parents=True)
            (dut / 'scripts/sting/ai_adapter.py').write_text('# framework')
            first = run(1)
            self.assertFalse(first['cache_hit'])
            args.num, args.selection, args.slots = 2, 'smallest', 3
            with patch.object(debug, 'checkout_tree', side_effect=AssertionError('unexpected checkout')):
                with patch.dict(os.environ, STING_DEBUG_AI='deepseek-flash'):
                    self.assertTrue(run(2)['cache_hit'])
                    model = regression.load(Path(args.root) / 'config.json')['ai']['model']
                    self.assertEqual(model, 'deepseek-flash')
                args.dut_sha = self.commit(dut, 'README.md', 'documentation')
                third = run(3)
            self.assertEqual(third['dut_commit'], xs)
            self.assertEqual(third['requested_dut_commit'], args.dut_sha)
            self.assertEqual(resources.call_count, 1)
            self.assertEqual(regression.load(Path(args.root) / 'config.json')['execution']['limit'], 2)
            self.assertEqual(builds.read_text().splitlines(), ['nemu', 'emu', 'emu'])
            self.assertFalse(first['no_diff_cache_hit'])
            self.assertTrue(third['no_diff_cache_hit'])
            self.assertNotEqual(first['artifacts']['emu']['path'], first['artifacts']['no_diff_emu']['path'])
            args.dut_sha = self.commit(dut, 'Top.scala', 'new RTL')
            self.assertFalse(run(4)['cache_hit'])
            args.xs_config = 'OtherConfig'
            self.assertFalse(run(5)['cache_hit'])
            self.assertEqual(builds.read_text().splitlines(), ['nemu'] + ['emu'] * 6)
            (Path(args.root) / 'XiangShan/build/emu').write_bytes(b'corrupt')
            self.assertFalse(run(6)['cache_hit'])
            self.assertTrue(run(7)['cache_hit'])
            tools.return_value = {'cc': 'two'}
            self.assertFalse(run(8)['cache_hit'])
            self.assertEqual(builds.read_text().splitlines()[-3:], ['nemu', 'emu', 'emu'])
            args.nemu_sha = self.commit(nemu, 'ref.c', 'new reference')
            ninth = run(9)
            self.assertTrue(ninth['cache_hit'])
            self.assertFalse(ninth['nemu_cache_hit'])
            self.assertEqual(builds.read_text().splitlines()[-1], 'nemu')
            self.assertEqual(regression.load(Path(args.root) / 'profile.sources.json')['nemu_commit'], args.nemu_sha)
            self.assertEqual(builds.read_text().splitlines().count('nemu'), 3)
            self.assertEqual(regression.digest(first['artifacts']['emu']['path']), first['artifacts']['emu']['sha256'])
            Path(ninth['artifacts']['no_diff_emu']['path']).write_bytes(b'corrupt')
            with patch.object(debug, 'native_make', side_effect=RuntimeError('build stopped')):
                with self.assertRaisesRegex(RuntimeError, 'build stopped'):
                    run(10)
            refreshed = run(11)
            self.assertTrue(refreshed['cache_hit'])
            self.assertFalse(refreshed['no_diff_cache_hit'])
            args.trace = False
            untraced = run(12)
            self.assertTrue(untraced['cache_hit'])
            self.assertNotIn('no_diff_emu', untraced['artifacts'])
            args.threads = 3
            inspect.return_value = dict(threads=3, detection='fixture')
            self.assertFalse(run(13)['cache_hit'])
            self.assertTrue(run(14)['cache_hit'])
            (Path(args.root) / 'NEMU/build/riscv64-nemu-interpreter-so').write_bytes(b'corrupt')
            last = run(15)
            self.assertFalse(last['nemu_cache_hit'])
            self.assertTrue(last['cache_hit'])
            self.assertEqual(last['nemu_dependencies'], pins)
            softfloat = nemu / 'resource/softfloat/repo'
            pins['ucb-bar/berkeley-softfloat-3'] = self.commit(softfloat, 'COPYING.txt', 'updated')
            changed = run(16)
            self.assertTrue(changed['cache_hit'])
            self.assertFalse(changed['nemu_cache_hit'])
            self.assertNotEqual(last['nemu_cache_key'], changed['nemu_cache_key'])
            self.assertEqual(regression.load(Path(args.root) / 'profile.sources.json')['nemu_dependencies'], pins)
            self.assertTrue(run(17)['nemu_cache_hit'])
            (Path(args.root) / 'NEMU/resource/gcpt_restore/src/restore_rom_addr.h').write_text('changed')
            self.assertFalse(run(18)['nemu_cache_hit'])

    def test_cache_writer_excludes_concurrent_clients_and_releases_on_failure(self):
        with self.assertRaisesRegex(RuntimeError, 'busy'):
            with debug.cache_writer(self.root), patch.object(debug.time, 'monotonic', side_effect=[0, 301]):
                with debug.cache_writer(self.root):
                    self.fail('second writer admitted')
        with debug.cache_writer(self.root):
            self.assertTrue((self.root / 'writer.lock/owner').is_file())
        self.assertFalse((self.root / 'writer.lock').exists())

    def test_toolchain_fingerprint_changes_with_flags_but_ignores_secrets(self):
        with patch.object(debug.shutil, 'which', return_value=None), patch.dict(os.environ, {}, clear=True):
            first = debug.toolchain('gsim')
            os.environ.update(SUB2API_API_KEY='local-secret', GITHUB_RUN_ID='different')
            self.assertEqual(first, debug.toolchain('gsim'))
            os.environ['CXXFLAGS'] = '-O1'
            self.assertNotEqual(first, debug.toolchain('gsim'))


if __name__ == '__main__':
    unittest.main()
