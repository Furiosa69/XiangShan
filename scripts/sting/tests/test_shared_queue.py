import contextlib
import copy
import multiprocessing
import os
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ai_adapter
import debug
import regression
from test_regression import executable_elf, temporary_debug_skill


def claim_worker(directory, token):
    queue = regression.SharedQueue(directory)
    owner = dict(session=token, hostname=token, pid=os.getpid())
    while entry := queue.claim(owner):
        queue.finish(entry, owner, dict(id=entry['id'], path=entry['path'], status='failed',
                                        elapsed_seconds=1, attempts=[], no_diff=dict(status='failed')))


def join_worker(config, results):
    queue = regression.SharedQueue.join(config, 'race')
    results.put(str(queue.directory))


class SharedQueueTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sting-queue-test-')
        self.root = Path(self.temporary.name)
        self.config = regression.load_config(ROOT / 'config.json')
        self.config['simulation'] = dict(backend='verilator', threads=1)
        self.config['ai']['enabled'] = False
        self.config['paths'] = {key: str(self.root / key) for key in self.config['paths']}
        self.config['resources'].update(numa=False, sample_seconds=0.01,
                                        minimum_disk_free_gib=0, memory_reserve_gib=0,
                                        admission_timeout_seconds=0.1)
        self.config['execution'].update(retries=0, timeout_seconds=2, max_log_mib=1,
                                        max_decoded_mib=1, memory_bytes=1024 * 1024)
        self.config['scheduling']['history_summaries'] = []
        self.config['queue']['initialization_timeout_seconds'] = 0.02
        self.corpus = self.root / 'corpus'
        self.corpus.mkdir()
        (self.root / 'scratch').mkdir()
        self.emulator = self.root / 'emu'
        self.emulator.write_text('#!/usr/bin/env python3\n' +
                                  repr('Commit SHA is: ' + self.config['dut']['commit'][:10] + ', dirty: 0') +
                                  '\nprint("HIT GOOD TRAP")\nprint("Core-0 instrCnt = 123")\n')
        self.emulator.chmod(0o755)
        (self.root / 'nemu').write_bytes(b'mock nemu')
        self.cpu = min(os.sched_getaffinity(0))
        self.slot = dict(cpu=self.cpu, node=0, socket='0', core=str(self.cpu))
        regression.STOP.clear()

    def tearDown(self):
        regression.STOP.clear()
        self.temporary.cleanup()

    def cases(self, count):
        for index in range(count):
            (self.corpus / f'{index:04d}.elf').write_bytes(executable_elf())
        self.filelist = self.corpus / 'filelist.txt'
        self.filelist.write_text(''.join(str(self.corpus / f'{index:04d}.elf') + '\n' for index in range(count)))

    def queue(self, name='test', total=0):
        config = regression.queue_config(self.config, 'all', total, 1)
        return regression.SharedQueue.join(config, name)

    def run_mock(self, queue, number=0, run_case=None):
        config = copy.deepcopy(queue.config)
        with patch.object(regression, 'admit', return_value=dict(slots=[self.slot], cgroups=[])):
            if run_case is not None:
                with patch.object(regression, 'run_case', side_effect=run_case):
                    return regression.run_queue(queue, config, number)
            return regression.run_queue(queue, config, number)

    def test_live_queue_replays_peer_result_while_testing_and_reuses_both_checkpoints(self):
        self.cases(2)
        self.config['queue'].update(live_diagnosis='node-a', compact_output=True)
        self.config['resources'].update(memory_gib_per_test=16, test_reservation_gib=2)
        self.config['replay'].update(enabled=True, slots=1, max_case_disk_mib=1, profiles=dict(verilator='trace'))
        queue = self.queue()
        profile = dict(backend='verilator', threads=1, emu_sha256='trace', source_manifest_sha256='source')
        live = debug.LiveDiagnosis(queue, profile, 1)
        peer = dict(session='remote', hostname='peer')
        first = queue.claim(peer)
        self.assertFalse((queue.directory / 'diagnosis-ready').exists())
        ai_done = threading.Event()
        reservations = []
        observed = []

        def admit(config, active, requested):
            gib = config['resources']['memory_gib_per_test']
            reservations.append((gib, [s['reservation_gib'] for s in active]))
            if config is live.replay_config and reservations.count((16, [2])) <= 2:
                # Stay busy beyond the old timeout, then supply a waveform.
                raise regression.ResourceBusy('same_numa_groups=0')
            return dict(slots=[dict(self.slot, reservation_gib=gib, cpu=gib)])

        def simulate(config, entry, *args):
            observed.append(config['resources']['memory_gib_per_test'])
            queue.finish(first, peer, dict(id=first['id'], path=first['path'], seed=1, input_sha256='input',
                status='failed', evidence='t3 different at pc = 0x8000, right = 0x1, wrong = 0x2',
                attempts=[dict(status='failed', command=['--diff'], log_path='missing.log')],
                elapsed_seconds=1, no_diff=dict(status='pass')))
            if not ai_done.wait(10):
                raise RuntimeError('live analysis waited for the last test')
            return dict(id=entry['id'], path=entry['path'], status='pass', elapsed_seconds=2,
                        attempts=[dict(returncode=0, evidence='HIT GOOD TRAP', log_path='missing.log')])

        def capture(record, config, artifacts, profile, work, *args):
            case = work / record['id']
            case.mkdir()
            wave = case / 'waveform.fst'
            wave.write_bytes(b'test-wave')
            return dict(status='captured', same_difference=True, case_id=record['id'], input_sha256='input',
                        seed=1, original_emu=artifacts['emu'], debug_emu_sha256='trace',
                        nemu_sha256=artifacts['nemu']['sha256'], source_manifest_sha256='source',
                        waveform=dict(format='fst', path=str(wave), bytes=9, sha256=regression.digest(wave)))

        original = ai_adapter.unavailable_report

        def on_report(*args, **kwargs):
            ai_done.set()
            return original(*args, **kwargs)

        with patch.object(regression, 'admit', side_effect=admit), \
                patch.object(regression, 'run_checked_case', side_effect=simulate), \
                patch.object(debug, 'capture', side_effect=capture) as replay, \
                patch.object(debug, 'load_profile', return_value=profile), \
                patch.object(ai_adapter, 'unavailable_report', side_effect=on_report) as adapter, \
                patch.object(debug, 'render_report', return_value='mock report'), \
                patch.object(regression, 'local_scratch', return_value=self.root), \
                patch.object(debug, 'deliver', return_value=dict(status='complete', files={})):
            self.assertEqual(regression.run_queue(queue, queue.config, 0, slots=1, ci=True, live=live), 0)
            self.assertTrue(ai_done.is_set())
            self.assertEqual(observed, [16])
            self.assertEqual(reservations.count((16, [2])), 3)
            self.assertEqual(live.disk.reserved, 0)
            self.assertEqual(queue.status()['diff_only'], 1)
            report = queue.directory.parent / 'failures/0000'
            self.assertEqual((report / 'waveform.fst').read_bytes(), b'test-wave')
            self.assertEqual((report / 'analysis.md').read_text().strip(), 'mock report')
            self.assertEqual(regression.load(queue.directory / 'diagnosis-progress.json')['phase'], 'pipeline')
            regression.diagnose(queue.directory, allow_incomplete=True)
            replay.assert_called_once()
            adapter.assert_called_once()
            self.assertEqual(regression.load(queue.directory / 'diagnosis.partial.json')['summary']['total'], 1)

    def test_busy_diagnosis_host_gives_replay_first_use_of_released_slots(self):
        self.cases(4)
        self.config['queue']['live_diagnosis'] = 'node-a'
        self.config['replay'].update(enabled=True, slots=1, max_case_disk_mib=1)
        queue = self.queue()
        profile = dict(backend='verilator', threads=1)
        live = debug.LiveDiagnosis(queue, profile, 1)
        release_second = threading.Event()
        events = []

        def admit(config, active, requested):
            if config is live.replay_config:
                if active:
                    # The first freed slot is insufficient for replay.
                    release_second.set()
                    raise RuntimeError('waiting for more memory')
                events.append('replay')
                return dict(slots=[self.slot])
            events.append('tests')
            return dict(slots=[dict(self.slot, cpu=i) for i in range(requested)])

        def simulate(config, entry, *args):
            if entry == queue.entries[1]:
                release_second.wait(4)
            failed = entry == queue.entries[0]
            return dict(id=entry['id'], path=entry['path'], status='failed' if failed else 'pass',
                        attempts=[], elapsed_seconds=1)

        def capture(record, *args):
            raise RuntimeError('replay failed after admission')

        with patch.object(regression, 'admit', side_effect=admit), \
                patch.object(regression, 'run_checked_case', side_effect=simulate), \
                patch.object(debug, 'capture', side_effect=capture), patch.object(live, 'publish'), \
                patch.object(regression, 'case_analyzer', return_value=lambda *_: {}):
            self.assertEqual(regression.run_queue(queue, queue.config, 0, slots=2, ci=True, live=live), 0)
        self.assertTrue(release_second.is_set())
        self.assertEqual(events[:3], ['tests', 'replay', 'tests'])
        self.assertEqual(live.completed, 1)
        self.assertEqual(len(list(queue.directory.glob('claims/*/*/result.json'))), 4)

    def test_live_ci_wave_allowance_is_independent_of_other_replays(self):
        self.cases(2)
        self.config['queue']['live_diagnosis'] = 'node-a'
        self.config['replay'].update(enabled=True, max_total_wave_mib=None, max_case_disk_mib=1)
        queue = self.queue()
        live = debug.LiveDiagnosis(queue, dict(backend='verilator', threads=1), 1)
        # Previous CI run had 741 MiB saved and a 512 MiB reservation in flight.
        live.remaining -= (741 + 512) * 1024 ** 2
        live.waiting['case'] = (dict(id='case'), None)
        live.work = self.root
        live.disk = regression.DiskBudget(self.root, 0)
        with patch.object(regression, 'admit', return_value=dict(slots=[self.slot])), \
                patch.object(live, 'replays', create=True) as pool:
            live.dispatch([])
            self.assertEqual(pool.submit.call_args.args[-2], 512 * 1024 ** 2)

    def test_live_budget_exhaustion_starts_ai_while_peer_keeps_claiming(self):
        self.cases(4)
        self.config['queue']['live_diagnosis'] = 'node-a'
        self.config['replay'].update(enabled=True, max_cases=1)
        queue = self.queue()
        peer = regression.SharedQueue(queue.directory)
        owner = dict(session='remote', hostname='node-b')
        profile = dict(backend='verilator', threads=1, source_manifest='fixture', source_manifest_sha256='a')
        live = debug.LiveDiagnosis(queue, profile, 1)
        started, resume = threading.Event(), threading.Event()
        analyses = []

        def analyze(group, label):
            analyses.append((label, group['replay']))
            started.set()
            resume.wait(5)
            return {}

        def fail():
            entry = peer.claim(owner)
            peer.finish(entry, owner, dict(id=entry['id'], path=entry['path'], status='failed',
                                           attempts=[], elapsed_seconds=1))
            return entry

        with contextlib.ExitStack() as stack, patch.object(regression, 'case_analyzer', return_value=analyze), \
                patch.object(debug, 'capture') as capture, patch.object(live, 'publish'):
            live.start(stack, regression.DiskBudget(self.root, 0))
            first = fail()
            live.remaining = 0
            # A reservation is not exhausted capacity until the outstanding replay finishes.
            token = object()
            live.replaying[token] = None
            live.discover()
            live.dispatch([])
            self.assertIn(first['id'], live.waiting)
            self.assertFalse(live.analyzing)
            live.replaying.pop(token)
            live.poll([], force=True)
            self.assertTrue(started.wait(3))
            try:
                live.submitted = live.limits['max_cases']
                second = fail()
                live.poll([], force=True)
                self.assertEqual(len(live.analyzing), 2)
                self.assertTrue(peer.pending_hint())
                self.assertFalse(peer.stopped())
                self.assertIn('node-a', regression.load(queue.directory / 'diagnosis-progress.json')['message'])
            finally:
                resume.set()
            live.drain()
            self.assertEqual([label for label, _ in analyses], [first['path'], second['path']])
            self.assertIn('total waveform budget', analyses[0][1]['error'])
            self.assertIn('case/time budget', analyses[1][1]['error'])
            for _, evidence in analyses:
                self.assertEqual(evidence['status'], 'unavailable')
                self.assertIsNone(evidence['waveform'])
                self.assertEqual(evidence['source_manifest'], 'fixture')
            self.assertEqual(live.completed, 2)
            capture.assert_not_called()

    def test_waiting_ci_worker_resumes_after_local_timeout(self):
        self.cases(1)
        queue = self.queue()
        refusals = [regression.ResourceBusy('same_numa_groups=0'), regression.ResourceBusy('memory_slots=0')]
        with patch.object(regression, 'admit', side_effect=[*refusals, dict(slots=[self.slot])]), \
                patch('builtins.print') as messages:
            self.assertEqual(regression.run_queue(queue, queue.config, 0, ci=True), 0)
        self.assertIn('[资源等待]', str(messages.call_args_list))
        self.assertIn('[资源恢复]', str(messages.call_args_list))
        self.assertEqual(queue.status()['passed'], 1)
        self.assertFalse(list(queue.directory.glob('sessions/*/admission.json')))

    def test_waiting_diagnosis_worker_handles_peer_and_yields_busy_replay_to_final_job(self):
        self.cases(1)
        self.config['queue']['live_diagnosis'] = 'node-a'
        self.config['replay'].update(enabled=True, max_case_disk_mib=1)
        queue = self.queue()
        peer = regression.SharedQueue(queue.directory)
        live = debug.LiveDiagnosis(queue, dict(backend='verilator', threads=1), 1)
        owner = dict(session='remote', hostname='node-b')

        def peer_finishes(_):
            with patch('builtins.print') as messages:
                regression.show_progress(SimpleNamespace(run_dir=queue.directory, ci=False))
            self.assertIn('资源等待', str(messages.call_args_list))
            self.assertEqual(peer.status()['pending'], 1)
            entry = peer.claim(owner)
            peer.finish(entry, owner, dict(id=entry['id'], path=entry['path'], status='failed',
                                            attempts=[], elapsed_seconds=1))

        with patch.object(regression, 'admit', side_effect=regression.ResourceBusy('host busy')), \
                patch.object(regression.STOP, 'wait', side_effect=peer_finishes), \
                patch.object(live, 'submit_ai') as analyze:
            self.assertEqual(regression.run_queue(queue, queue.config, 0, ci=True, live=live), 0)
        analyze.assert_not_called()
        self.assertEqual(live.seen, {queue.entries[0]['id']})
        self.assertEqual(queue.status()['failed'], 1)
        self.assertEqual(len(list(debug.failure_records(queue.directory))), 1)
        complete = regression.load(next(queue.directory.glob('sessions/*/complete.json')))
        self.assertEqual(complete['claimed'], 0)
        self.assertFalse(regression.STOP.is_set())

    def test_ci_wait_obeys_shard_deadline_and_does_not_mask_errors(self):
        self.cases(1)
        queue = self.queue()
        with patch.object(regression, 'admit', side_effect=RuntimeError('numactl is required')):
            with self.assertRaisesRegex(RuntimeError, 'numactl'):
                regression.run_queue(queue, queue.config, 0, ci=True)
        queue.config['execution']['shard_timeout_seconds'] = 0.5
        with patch.object(regression, 'admit', side_effect=regression.ResourceBusy('host busy')):
            self.assertEqual(regression.run_queue(queue, queue.config, 0, ci=True), 1)
        self.assertTrue(regression.STOP.is_set())
        self.assertEqual(queue.status()['pending'], 1)

    def test_ci_disk_wait_recovers_and_preserves_in_flight_results(self):
        self.cases(3)
        queue = self.queue()
        reserve = regression.DiskBudget.reserve
        calls = []

        def fluctuate(budget, amount):
            calls.append(budget.reserved)
            if len(calls) == 2:
                self.assertGreater(budget.reserved, 0)
                raise regression.DiskBusy('disk guard: insufficient local scratch space')
            return reserve(budget, amount)

        with patch.object(regression.DiskBudget, 'reserve', fluctuate), \
                patch.object(regression.DiskBudget, 'capacity', side_effect=[0, 2, 2, 2, 2]), \
                patch.object(regression, 'admit', return_value=dict(slots=[self.slot] * 2)), \
                patch.object(regression.STOP, 'wait'), patch('builtins.print') as messages:
            self.assertEqual(regression.run_queue(queue, queue.config, 0, ci=True), 0)
        self.assertEqual(queue.status()['passed'], 3)
        self.assertIn('资源等待', str(messages.call_args_list))
        self.assertIn('资源恢复', str(messages.call_args_list))
        self.assertFalse(list(queue.directory.glob('sessions/*/admission.json')))

    def test_ci_disk_wait_before_staging_never_claims_until_recovered(self):
        self.cases(1)
        queue = self.queue()
        check = regression.DiskBudget.check
        def low_once(budget, amount=0):
            if not resumed.is_set():
                raise regression.DiskBusy('disk guard')
            return check(budget, amount)

        def resume(_):
            self.assertEqual(queue.status()['pending'], 1)
            resumed.set()

        resumed = threading.Event()
        with patch.object(regression.DiskBudget, 'check', low_once), \
                patch.object(regression.STOP, 'wait', side_effect=resume), \
                patch.object(regression, 'admit', return_value=dict(slots=[self.slot])):
            self.assertEqual(regression.run_queue(queue, queue.config, 0, ci=True), 0)
        self.assertEqual(queue.status()['passed'], 1)

    def test_ci_release_requires_local_exit_and_only_requeues_unfinished_owned_cases(self):
        self.cases(4)
        queue = self.queue()
        host = regression.socket.gethostname()
        owner = dict(session='lost', hostname=host)
        session = queue.directory / 'sessions/lost'
        session.mkdir()
        regression.atomic_json(session / 'started.json', dict(owner, worker_run='42-1'))
        done, lost, lost2 = [queue.claim(owner) for _ in range(3)]
        queue.finish(done, owner, dict(id=done['id'], path=done['path'], status='failed',
                                       elapsed_seconds=1, attempts=[]))
        queue.claim(dict(session='active', hostname='peer'))
        peer = regression.SharedQueue(queue.directory)
        self.assertFalse(peer.pending_hint())
        self.assertEqual(queue.release_unfinished(host, '42-2'), 0)
        self.assertEqual(queue.release_unfinished('other', '42-1'), 0)
        args = SimpleNamespace(server=host.split('.')[0], root=self.root)
        with patch.dict(os.environ, STING_WORKER_RUN='42-1', GITHUB_RUN_ID='42'), \
                patch.object(debug, 'run_directory', return_value=queue.directory), \
                patch.object(regression, 'local_scratch', return_value=self.root / 'scratch'):
            with regression.HostLock(self.root / 'scratch'), self.assertRaisesRegex(RuntimeError, 'another STING'):
                debug.release_worker(args)
            self.assertFalse(peer.pending_hint())
            debug.release_worker(args)
        self.assertTrue(peer.pending_hint())
        self.assertEqual(queue.status()['pending'], 2)
        self.assertEqual(queue.status()['unfinished'], 1)
        self.assertEqual(queue.status()['failed'], 1)
        self.assertTrue((session / 'released' / lost['id'] / 'owner.json').exists())
        successor = dict(session='new', hostname='node-b')
        self.assertEqual(peer.claim(successor), lost)
        self.assertEqual(queue.release_unfinished(host, '42-1'), 0)
        with self.assertRaisesRegex(RuntimeError, 'ownership'):
            queue.finish(lost, owner, dict(id=lost['id'], path=lost['path']))
        with patch.object(debug, 'worker_result', return_value=('success', ['node-a'])), \
                patch.object(regression, 'queue_preflight'), \
                patch.object(regression, 'admit', return_value=dict(slots=[self.slot])):
            debug.recover_queue(queue.directory)
        self.assertEqual(queue.status()['passed'], 1)
        self.assertEqual(queue.status()['unfinished'], 2)
        self.assertEqual(queue.status()['pending'], 0)
        self.assertTrue((session / 'released' / lost2['id']).exists())

    def test_ci_cleanup_only_removes_verified_historical_local_copies(self):
        host = regression.socket.gethostname()
        results = self.root / 'results'
        scratch = self.root / 'scratch'
        run = results / 'result-old'
        run.mkdir(parents=True)
        (run / '.github-run-id').write_text('42')
        key = 'd' * 24
        case = scratch / 'sting-replay-old' / key
        case.mkdir(parents=True)
        emu = case / 'emu'
        emu.write_bytes(b'old')
        wave = case / 'waveform.fst'
        wave.write_bytes(b'keep')
        (case / 'nemu.so').symlink_to(wave)
        marker = case / 'evidence.json'
        regression.atomic_json(marker, dict(case_id=key, hostname=host, debug_emu_sha256=regression.digest(emu),
            nemu_sha256=regression.digest(wave),
            original_simulation=dict(build_profile=str(run / '.sting/ci/profile.json'))))
        session = 'e' * 32
        local = scratch / run.name / host / session
        (local / key).mkdir(parents=True)
        archived = run / '.sting/claims' / key[:2] / key
        archived.mkdir(parents=True)
        state = run / '.sting/sessions' / session
        state.mkdir(parents=True)
        regression.atomic_json(state / 'complete.json', dict(session=session, hostname=host))
        log = local / key / 'attempt-0.log'
        log.write_bytes(b'original')
        remote = archived / log.name
        remote.write_bytes(b'changed')
        regression.clean_ci_scratch(self.config, 'new')
        self.assertTrue(emu.exists())
        for path in [marker, emu, log, local, wave]:
            os.utime(path, (1, 1))
        regression.clean_ci_scratch(self.config, run.name)
        self.assertTrue(emu.exists())
        regression.clean_ci_scratch(self.config, 'new')
        self.assertFalse(emu.exists())
        self.assertTrue(log.exists())
        self.assertTrue((case / 'nemu.so').is_symlink())
        self.assertEqual(wave.read_bytes(), b'keep')
        remote.write_bytes(log.read_bytes())
        regression.clean_ci_scratch(self.config, 'new')
        self.assertFalse(log.exists())
        self.assertEqual(remote.read_bytes(), b'original')

    def test_live_diagnosis_deduplicates_notifications_and_does_not_stop_on_ai_error(self):
        self.cases(3)
        self.config['queue']['live_diagnosis'] = 'node-a'
        queue = self.queue()
        owner = dict(session='remote', hostname='peer')
        for i in range(3):
            entry = queue.claim(owner)
            queue.finish(entry, owner, dict(id=entry['id'], path=entry['path'], status='failed',
                                           elapsed_seconds=1, attempts=[]))
        profile = dict(backend='verilator', threads=1, source_manifest='fixture', source_manifest_sha256='a')
        live = debug.LiveDiagnosis(queue, profile, 1)
        observed = []

        def analyze(group, label):
            observed.append((label, group['replay']['status']))
            if len(observed) == 1:
                raise RuntimeError('mock exception')
            return dict(error='mock failure')

        with contextlib.ExitStack() as stack, patch.object(regression, 'case_analyzer', return_value=analyze), \
                patch.object(debug, 'capture') as capture, patch.object(live, 'publish') as publish:
            live.start(stack, regression.DiskBudget(self.root, 0))
            live.discover()
            live.discover()
            live.drain()
            self.assertEqual(len(observed), 3)
            self.assertEqual(len(set(observed)), 3)
            self.assertEqual({status for _, status in observed}, {'logs_only'})
            self.assertEqual(publish.call_count, 2)
            capture.assert_not_called()
            self.assertFalse(regression.STOP.is_set())

    def test_targeted_reference_is_explicit_and_frozen(self):
        self.cases(1)
        ini = self.root / 'dram.ini'
        ini.touch()
        reference = self.root / 'custom-ref.so'
        reference.write_bytes(b'custom reference')
        config_path = self.root / 'test-config.json'
        shared = self.root / 'shared'
        local = self.root / 'custom-results'
        regression.write_json(config_path, dict(self.config, ci=dict(results=str(shared))))
        commit = self.config['dut']['commit']
        base = ['debug.py', 'targeted', '--config', str(config_path), '--emu', str(self.emulator),
                '--elf', str(self.corpus / '0000.elf'), '--source', str(self.root), '--commit', commit,
                '--scratch', str(self.root / 'scratch'),
                '--backend', 'verilator', '--threads', '1', '--dramsim3-ini', str(ini)]
        for options in [['--diff', str(reference), '--results', str(local)], ['--no-diff', '--ci-results']]:
            with self.subTest(options=options), patch.object(sys, 'argv', base + options), \
                    patch.object(debug, 'target_git', side_effect=[commit, '']), \
                    patch.object(ai_adapter, 'REPOSITORY'), patch.object(ai_adapter, 'SOURCE_ROOTS'), \
                    patch.dict(os.environ), patch.object(debug, 'source_snapshot', return_value={}), \
                    patch.object(regression, 'dispatch_queue', return_value=0) as dispatch:
                self.assertEqual(debug.main(), 0)
                state = Path(dispatch.call_args.args[0].config).parent
                self.assertEqual(state.parent.parent, shared if '--ci-results' in options else local)
                queue = regression.SharedQueue(state)
                self.assertEqual(queue.config['queue'].get('archive_failure_logs', False), '--ci-results' in options)
                self.assertEqual(queue.config['execution'].get('crosscheck_diff', False), '--ci-results' in options)
                identity = regression.load(state / 'build-identity.json')
                enabled = '--diff' in options
                self.assertEqual(identity['command_constraints']['diff'], enabled)
                self.assertEqual('nemu' in queue.artifacts, enabled)
                if enabled:
                    self.assertEqual(identity['nemu'], dict(path=str(reference), sha256=regression.digest(reference)))
                self.run_mock(queue)
                result = regression.load(next(state.glob('claims/*/*/result.json')))
                command = result['attempts'][0]['command']
                self.assertEqual('--diff' in command, enabled)
                self.assertEqual('--no-diff' in command, not enabled)
                if enabled:
                    self.assertTrue(command[command.index('--diff') + 1].endswith('/nemu.so'))

    def test_original_list_untouched_and_sealed(self):
        self.cases(3)
        original = self.filelist.read_bytes()
        queue = self.queue(total=2)
        self.assertEqual(len(queue.entries), 2)
        self.assertEqual((queue.directory / 'filelist.original.txt').read_bytes(), original)
        self.assertEqual(self.filelist.read_bytes(), original)
        (queue.directory / 'manifest.txt').write_text('tampered\n')
        with self.assertRaisesRegex(RuntimeError, 'frozen file changed'):
            regression.SharedQueue(queue.directory)

    def test_compact_queue_hides_state_and_public_path_remains_usable(self):
        self.cases(2)
        self.config['queue']['compact_output'] = True
        queue = self.queue()
        public = queue.directory.parent
        self.assertEqual(queue.directory.name, '.sting')
        self.assertEqual({path.name for path in public.iterdir()}, {'.sting'})
        self.assertEqual(regression.SharedQueue(public).entries, queue.entries)
        self.assertEqual(regression.output_directory(queue.directory), public)
        self.assertEqual(regression.state_directory(public), queue.directory)
        owner = dict(session='fixture', hostname='fixture', pid=os.getpid())
        entry = queue.claim(owner)
        queue.finish(entry, owner, dict(id=entry['id'], path=entry['path'], status='failed',
                                       elapsed_seconds=1, attempts=[], evidence='fixture'))
        records = list(debug.failure_records(public))
        self.assertEqual(records[0][0]['id'], entry['id'])
        self.assertTrue(records[0][1].is_relative_to(queue.directory))

    def test_dated_public_directory_is_shared_by_join_and_status(self):
        self.cases(2)
        self.config['queue'].update(compact_output=True, output_name='result20261211-123456-test')
        queue = self.queue()
        public = Path(self.config['paths']['results']) / self.config['queue']['output_name']
        self.assertEqual(queue.directory, public / '.sting')
        self.assertEqual(regression.queue_directory(self.config, 'different-logical-name'), public)
        self.assertEqual(regression.SharedQueue(public).entries, queue.entries)
        for value in ['../escape', '/absolute', '..']:
            self.config['queue']['output_name'] = value
            with self.assertRaises(ValueError):
                regression.queue_directory(self.config, 'test')

    def test_saved_delivery_is_reorganized_without_replay_or_ai(self):
        self.cases(2)
        queue = self.queue()
        public = queue.directory
        owner = dict(session='fixture', hostname='fixture', pid=os.getpid())
        groups = []
        replay_evidence = {}
        original_waves = []
        text = ('# Bug 原因（波形和代码证据）\nsting-debug-v1 pending_human_review；'
                '合成测试，真实因果待确认。\n# 如何修改\n人工复核，未执行修复。')
        while entry := queue.claim(owner):
            fingerprint = 'fixture-' + entry['id']
            record = dict(id=entry['id'], path=entry['path'], status='failed', elapsed_seconds=1,
                          seed=1, input_sha256=entry['id'], attempts=[], evidence='fixture')
            queue.finish(entry, owner, record)
            groups.append(dict(fingerprint=fingerprint, scope='case', diagnosis=text,
                               evidence_assessment=dict(waveform_inspected=True, matched_source_inspected=True)))
            wave = self.root / 'scratch' / (entry['id'] + '.vcd')
            wave.write_bytes(b'synthetic waveform')
            original_waves.append(wave)
            replay_evidence[entry['id']] = dict(case_id=entry['id'], input_sha256=entry['id'], seed=1,
                status='captured', same_difference=True, capture_mode='lightsss',
                hostname=regression.socket.gethostname(), waveform=dict(path=str(wave), format='vcd',
                    bytes=wave.stat().st_size, sha256=ai_adapter.digest(wave)))
        regression.write_json(public / 'diagnosis.json', dict(groups=groups, replay=replay_evidence))
        frozen = (public / 'config.json').read_bytes()
        with patch.object(regression, 'diagnose') as ai, patch.object(debug, 'collect') as capture:
            result = debug.organize(public)
        ai.assert_not_called()
        capture.assert_not_called()
        self.assertEqual({path.name for path in public.iterdir()}, {'README.md', 'failures', '.sting'})
        self.assertEqual((public / '.sting/config.json').read_bytes(), frozen)
        self.assertTrue(regression.SharedQueue(public).status()['complete'])
        self.assertEqual(len(list(debug.failure_records(public))), 2)
        index = regression.load(result['index'])
        self.assertTrue(Path(result['root']).is_relative_to(self.root / 'scratch/diagnoses'))
        for entry in index['entries']:
            target = public / 'failures' / Path(entry['directory']).name
            self.assertEqual({path.name for path in target.iterdir()}, {'analysis.md', 'waveform.vcd', 'evidence.json'})
            self.assertFalse((target / 'waveform.vcd').is_symlink())
            self.assertEqual((target / 'waveform.vcd').read_bytes(), b'synthetic waveform')
            self.assertEqual((target / 'analysis.md').read_text(), (Path(entry['directory']) / 'analysis.md').read_text())
            self.assertTrue(entry['diagnosis_generated'])
            self.assertNotIn('本例事实（未知字段未提供）', (target / 'analysis.md').read_text())
        self.assertTrue(all(wave.is_file() for wave in original_waves))
        previous_root = result['root']
        result = debug.organize(public)
        self.assertNotEqual(result['root'], previous_root)
        self.assertTrue(Path(previous_root).is_dir())
        self.assertEqual(len(list((public / 'failures').iterdir())), 2)

    def test_organize_refuses_unfinished_queue_and_leaves_metadata_intact(self):
        self.cases(1)
        queue = self.queue()
        regression.write_json(queue.directory / 'diagnosis.json', dict(groups=[]))
        with self.assertRaisesRegex(RuntimeError, 'unfinished queue'):
            debug.organize(queue.directory)
        self.assertFalse((queue.directory / '.sting').exists())
        self.assertTrue((queue.directory / 'ready.json').is_file())

    def test_ci_crosscheck_preserves_diff_failure_and_reports_self_check(self):
        self.cases(2)
        self.config['execution'].update(crosscheck_diff=True, seed=42)
        self.config['queue'].update(archive_failure_logs=True, stop_after_failures=1)
        self.emulator.write_text(self.emulator.read_text().split('print(')[0] +
                                 "import sys\n"
                                 "if '--diff' in sys.argv:\n"
                                 "    print('t3 different at pc = 0x8000, right = 0x1, wrong = 0x0')\n"
                                 "    sys.exit(1)\n"
                                 "assert sys.argv.count('--no-diff') == 1\n"
                                 "assert sys.argv[sys.argv.index('--seed')+1] == '42'\n"
                                 "print('HIT GOOD TRAP')\n")
        queue = self.queue()
        self.assertEqual(self.run_mock(queue), 1)
        before = queue.status()
        self.assertFalse(before['stopped'])
        self.assertEqual((before['failed'], before['pending'], before['diff_only'], before['self_check_failed']),
                         (2, 0, 2, 0))
        path = next(queue.directory.glob('claims/*/*/result.json'))
        original = regression.load(path)
        self.assertEqual(original['no_diff']['status'], 'pass')
        with patch.object(regression, 'run_case', side_effect=AssertionError('duplicate self-check')), \
                patch.object(debug, 'export', wraps=debug.export) as export:
            regression.diagnose(queue.directory, allow_incomplete=True, replay_slots=1)
        check = regression.load(queue.directory / 'no-diff.json')[original['id']]
        self.assertEqual(check['status'], 'pass')
        self.assertEqual(check['input_sha256'], original['input_sha256'])
        self.assertEqual(check['emu_sha256'], queue.artifacts['emu']['sha256'])
        self.assertEqual(check['log_sha256'], regression.digest(check['log_path']))
        self.assertIn('HIT GOOD TRAP', Path(check['log_path']).read_text())
        self.assertNotIn('--diff', check['command'])
        self.assertIn('--diff', original['attempts'][-1]['command'])
        self.assertEqual(regression.load(path), original)
        self.assertEqual(queue.status(), before)
        group = next(g for g in export.call_args.args[1] if original['id'] in g['members'])
        self.assertEqual(group['execution']['no_diff'], check)
        summary = self.root / 'summary'
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary)):
            self.assertEqual(debug.count_summary(queue.directory, 'success'), 'issues')
        self.assertIn('| 2 | 0 | 2 | 0 | 0 |', summary.read_text())
        self.assertIn('| 0000 | 疑似 STING |', summary.read_text())
        self.assertIn('Pending 0', summary.read_text())
        self.assertIn('different at pc', group['evidence'])
        report = next(queue.directory.glob('failures/*/analysis.md'))
        self.assertIn('复测 \x60--no-diff\x60 的结果为 \x60pass\x60', report.read_text())
        self.assertIn('| failed | pass |', (queue.directory / 'README.md').read_text())
        with patch.object(regression, 'run_case', side_effect=AssertionError('unexpected second self-check')):
            regression.diagnose(queue.directory, allow_incomplete=True, reuse_replay=True)

    def test_no_diff_filters_and_nonpass_outcomes(self):
        attempt = dict(command=['emu', '--diff', 'nemu.so'], status='failed')
        record = dict(status='failed', attempts=[attempt], evidence='DiffTest mismatch at PC')
        self.assertTrue(regression.needs_no_diff(record))
        for status in ['pass', 'input_error', 'timeout', 'instr_limit', 'infrastructure_error', 'interrupted']:
            self.assertFalse(regression.needs_no_diff(dict(record, status=status)))
        for text in ['HIT BAD TRAP', 'cannot open nemu.so', 'Core 0: ABORT', 'Difftest enabled']:
            self.assertFalse(regression.needs_no_diff(dict(record, evidence=text)))
        self.assertFalse(regression.needs_no_diff(dict(record, attempts=[dict(attempt, command=['emu', '--no-diff'])])))
        self.cases(1)
        self.emulator.write_text(self.emulator.read_text().split('print(')[0] +
                                 "import sys\n"
                                 "if '--diff' in sys.argv: print('difftest mismatch')\n"
                                 "else: print('HIT BAD TRAP')\n"
                                 "sys.exit(1)\n")
        queue = self.queue()
        self.assertEqual(self.run_mock(queue), 1)
        case_id = queue.entries[0]['id']
        with patch.object(debug, 'wait_for_admission', return_value=dict(slots=[self.slot])):
            check = regression.crosscheck_failures(queue.directory, queue.config, 0)[case_id]
            self.assertEqual(check['status'], 'failed')
            self.assertIn('HIT BAD TRAP', check['log_excerpt'])
            self.emulator.write_text('changed')
            self.assertEqual(regression.crosscheck_failures(queue.directory, queue.config, 0)[case_id], check)
            # Legacy records without an inline check still need the original verified binary.
            path = next(queue.directory.glob('claims/*/*/result.json'))
            legacy = regression.load(path)
            legacy.pop('no_diff')
            regression.write_json(path, legacy)
            check = regression.crosscheck_failures(queue.directory, queue.config, 0)[case_id]
            self.assertEqual(check['status'], 'unavailable')
            self.assertIn('EMU differs', check['error'])

    def test_queue_diagnosis_groups_failures_and_preserves_frozen_config(self):
        self.cases(3)
        queue = self.queue()
        def failure(config, entry, *arguments):
            return dict(id=entry['id'], path=entry['path'], status='timeout', elapsed_seconds=1,
                        attempts=[], evidence='T: 0', fingerprint='same-timeout', category='环境问题')
        self.assertEqual(self.run_mock(queue, run_case=failure), 1)
        frozen = (queue.directory / 'config.json').read_bytes()
        config, groups = regression.diagnosis_groups(queue.directory)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]['members']), 3)
        self.assertFalse(config['ai']['enabled'])
        self.assertEqual(regression.diagnose(queue.directory), 0)
        overrides = copy.deepcopy(self.config)
        overrides['ai'].update(enabled=True, command=[sys.executable, '-c',
            "import json,sys; data=json.load(sys.stdin); assert len(data['group']['members']) == 3; "
            "print('# 错误现象\\n超时。\\n# AI初步推理\\n证据不足。"
            "\\n# 结合波形的深度分析\\n未提供波形。\\n# 修改建议\\n先抓取调用栈。"
            "\\n# 其它信息\\nsting-debug-v1 pending_human_review。')"])
        override_path = self.root / 'diagnosis-config.json'
        regression.write_json(override_path, overrides)
        with temporary_debug_skill(self.root):
            self.assertEqual(regression.diagnose(queue.directory, override_path), 0)
        report = regression.load(queue.directory / 'diagnosis.json')
        self.assertTrue(report['enabled'])
        self.assertEqual(len(report['groups']), 1)
        self.assertEqual(report['status'], 'pending_human_review')
        self.assertEqual((queue.directory / 'config.json').read_bytes(), frozen)
        regression.SharedQueue(queue.directory)

    def test_queue_diagnosis_rejects_pending_or_tampered_queue(self):
        self.cases(1)
        queue = self.queue()
        with self.assertRaisesRegex(RuntimeError, 'pending or unfinished'):
            regression.diagnose(queue.directory)
        (queue.directory / 'manifest.txt').write_text('tampered')
        with self.assertRaisesRegex(RuntimeError, 'frozen file changed'):
            regression.diagnose(queue.directory)

    def test_partial_diagnosis_ignores_pending_and_interrupted_without_changing_queue(self):
        self.cases(4)
        queue = self.queue()
        def failure(config, entry, *arguments):
            interrupted = entry['path'] == '0001.elf'
            return dict(id=entry['id'], path=entry['path'],
                        status='interrupted' if interrupted else 'failed', elapsed_seconds=1,
                        attempts=[], evidence='stopped' if interrupted else 'difftest mismatch',
                        fingerprint='stopped' if interrupted else 'same-bug', category='真实 RTL 问题')
        self.assertEqual(self.run_mock(queue, number=2, run_case=failure), 1)
        before = queue.status()
        frozen = (queue.directory / 'config.json').read_bytes()
        with self.assertRaisesRegex(RuntimeError, 'pending or unfinished'):
            regression.diagnose(queue.directory)
        self.assertEqual(regression.diagnose(queue.directory, allow_incomplete=True), 0)
        report = regression.load(queue.directory / 'diagnosis.partial.json')
        self.assertEqual(report['mode'], 'partial')
        self.assertEqual(report['snapshot']['not_finished'], 2)
        self.assertEqual(report['snapshot']['interrupted_excluded'], 1)
        self.assertEqual(report['snapshot']['failures_considered'], 1)
        self.assertFalse(report['snapshot']['complete'])
        self.assertEqual(len(report['groups']), 1)
        self.assertEqual(queue.status(), before)
        self.assertEqual((queue.directory / 'config.json').read_bytes(), frozen)
        self.assertFalse((queue.directory / 'diagnosis.json').exists())
        self.assertEqual(self.run_mock(queue, run_case=failure), 1)
        self.assertEqual(regression.diagnose(queue.directory, allow_incomplete=True), 0)
        report = regression.load(queue.directory / 'diagnosis.partial.json')
        self.assertEqual(report['snapshot']['failures_considered'], 3)
        self.assertTrue(report['snapshot']['complete'])
        self.assertEqual(len(report['groups']), 1)
        self.assertEqual(regression.diagnose(queue.directory), 0)
        self.assertTrue((queue.directory / 'diagnosis.json').exists())

    def test_partial_diagnosis_handles_empty_and_abandoned_claims(self):
        self.cases(2)
        queue = self.queue()
        owner = dict(hostname='test-host', pid=os.getpid(), session='abandoned')
        queue.claim(owner)
        before = queue.status()
        self.assertEqual(regression.diagnose(queue.directory, allow_incomplete=True), 0)
        report = regression.load(queue.directory / 'diagnosis.partial.json')
        self.assertEqual(report['groups'], [])
        self.assertEqual(report['snapshot']['completed'], 0)
        self.assertEqual(report['snapshot']['not_finished'], 2)
        self.assertEqual(queue.status(), before)

    def test_partial_diagnosis_rejects_tampering_and_concurrent_diagnosis(self):
        self.cases(1)
        queue = self.queue()
        with ai_adapter.locked(queue.directory / 'diagnosis.lock'):
            with self.assertRaisesRegex(RuntimeError, 'already being diagnosed'):
                regression.diagnose(queue.directory, allow_incomplete=True)
        (queue.directory / 'manifest.txt').write_text('tampered')
        with self.assertRaisesRegex(RuntimeError, 'frozen file changed'):
            regression.diagnose(queue.directory, allow_incomplete=True)

    def test_duplicates_and_outside_paths_rejected(self):
        self.cases(1)
        self.filelist.write_text('0000.elf\n0000.elf\n')
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.queue('duplicates')
        self.filelist.write_text('/tmp/0000.elf\n')
        with self.assertRaisesRegex(ValueError, 'outside corpus'):
            self.queue('outside')

    def test_relative_list_and_missing_cases(self):
        self.cases(1)
        self.filelist.write_text('0000.elf\n')
        self.assertEqual(len(self.queue().entries), 1)
        self.filelist.write_text('missing.elf\n')
        with self.assertRaisesRegex(ValueError, 'missing'):
            self.queue('missing')

    def test_cross_process_claims_are_unique(self):
        self.cases(50)
        queue = self.queue()
        context = multiprocessing.get_context('fork')
        processes = [context.Process(target=claim_worker, args=(str(queue.directory), f'host-{index}'))
                     for index in range(6)]
        for process in processes:
            process.start()
        for process in processes:
            process.join(20)
            self.assertEqual(process.exitcode, 0)
        records = list(queue.directory.glob('claims/*/*/result.json'))
        self.assertEqual(len(records), 50)
        self.assertEqual(len({regression.load(path)['id'] for path in records}), 50)
        status = queue.status()
        self.assertTrue(status['complete'])
        self.assertFalse(status['ok'])
        self.assertEqual(status['failed'], 50)

    def test_simultaneous_initialization(self):
        self.cases(5)
        config = regression.queue_config(self.config, 'random', 3, 1)
        config['queue']['initialization_timeout_seconds'] = 10
        context = multiprocessing.get_context('fork')
        results = context.Queue()
        processes = [context.Process(target=join_worker, args=(config, results)) for _ in range(4)]
        for process in processes:
            process.start()
        for process in processes:
            process.join(20)
            self.assertEqual(process.exitcode, 0)
        self.assertEqual(len({results.get(timeout=1) for _ in processes}), 1)
        queue = regression.SharedQueue(self.root / 'results' / 'queue-race')
        self.assertEqual(len(queue.entries), 3)

    def test_rejoin_checks_config_and_artifacts(self):
        self.cases(3)
        queue = self.queue()
        config = copy.deepcopy(queue.config)
        config['resources']['max_workers'] = 33
        self.assertEqual(regression.SharedQueue.join(config, 'test').directory, queue.directory)
        config['execution']['timeout_seconds'] += 1
        with self.assertRaisesRegex(RuntimeError, 'settings differ'):
            regression.SharedQueue.join(config, 'test')
        self.emulator.write_text('changed')
        with self.assertRaisesRegex(RuntimeError, 'EMU/NEMU changed'):
            regression.SharedQueue.join(queue.config, 'test')

    def test_legacy_queue_rejoins_without_deprecated_concurrency_settings(self):
        self.cases(2)
        runtime = regression.queue_config(self.config, 'all', 2, 1)
        old = copy.deepcopy(runtime)
        old['resources'].update(cpu_fraction=0.5, max_workers=5)
        old['replay']['max_workers'] = 2
        queue = regression.SharedQueue.join(old, 'legacy')
        self.assertEqual(regression.SharedQueue.join(runtime, 'legacy').directory, queue.directory)
        runtime['execution']['seed'] += 1
        with self.assertRaisesRegex(RuntimeError, 'settings differ'):
            regression.SharedQueue.join(runtime, 'legacy')

    def test_abandoned_claim_never_reassigned(self):
        self.cases(1)
        queue = self.queue()
        owner = dict(session='dead', hostname='dead', pid=123)
        entry = queue.claim(owner)
        other = regression.SharedQueue(queue.directory)
        self.assertIsNone(other.claim(dict(session='new', hostname='new', pid=124)))
        self.assertEqual(queue.status()['unfinished'], 1)
        self.assertFalse(queue.status()['ok'])
        with self.assertRaisesRegex(RuntimeError, 'ownership'):
            queue.finish(entry, dict(session='new'), dict(id=entry['id'], path=entry['path']))

    def test_partial_claim_publication_and_stuck_initialization(self):
        self.cases(1)
        queue = self.queue()
        entry = queue.entries[0]
        destination = queue.directory / 'claims' / entry['id'][:2] / entry['id']
        destination.mkdir(parents=True)
        self.assertIsNone(queue.claim(dict(session='other')))
        self.assertEqual(queue.status()['unfinished'], 1)
        stuck = self.root / 'results' / 'queue-stuck'
        (stuck / 'initializing').mkdir(parents=True)
        with self.assertRaisesRegex(RuntimeError, 'no automatic takeover'):
            regression.SharedQueue.join(queue.config, 'stuck')

    def test_bounded_run_then_drain_without_repeats(self):
        self.cases(4)
        queue = self.queue()
        self.assertEqual(self.run_mock(queue, number=2), 0)
        self.assertEqual(queue.status()['passed'], 2)
        self.assertEqual(queue.status()['pending'], 2)
        self.assertEqual(regression.progress_counts(queue.directory), (4, 2, 0))
        self.assertEqual(self.run_mock(regression.SharedQueue(queue.directory)), 0)
        self.assertEqual(regression.progress_counts(queue.directory), (4, 4, 0))
        status = queue.status()
        self.assertTrue(status['ok'])
        self.assertEqual(status['total_instructions'], 492)
        self.assertGreater(status['instructions_per_slot_second'], 0)
        self.assertFalse(status['extrapolation_eligible'])
        self.assertEqual(self.run_mock(regression.SharedQueue(queue.directory)), 0)
        self.assertEqual(len(list(queue.directory.glob('claims/*/*/result.json'))), 4)
        self.assertFalse(list((self.root / 'scratch').rglob('*.elf')))
        self.assertFalse(list((self.root / 'scratch').rglob('emu')))

    def test_queue_can_fill_more_than_ten_cores_and_honors_local_case_count(self):
        self.cases(20)
        self.config['resources']['max_workers'] = 5  # Legacy setting has no effect.
        queue = self.queue()
        slots = [dict(self.slot, cpu=i, core=str(i)) for i in range(16)]
        barrier = threading.Barrier(len(slots))
        def run(config, entry, slot, scratch, run_id):
            barrier.wait(timeout=5)
            attempt = dict(returncode=0, evidence='HIT GOOD TRAP', instructions=123,
                           log_path=str(self.root / 'cleaned.log'))
            return dict(id=entry['id'], path=entry['path'], status='pass', attempts=[attempt], elapsed_seconds=1)
        with patch.object(regression, 'admit', return_value=dict(slots=slots)) as admit, \
                patch.object(regression, 'run_case', side_effect=run):
            self.assertEqual(regression.run_queue(queue, queue.config, 16), 0)
        self.assertEqual(admit.call_args.kwargs['requested'], 16)
        complete = regression.load(next(queue.directory.glob('sessions/*/complete.json')))
        self.assertEqual(complete['peak_active'], 16)
        self.assertEqual(queue.status()['pending'], 4)

    def test_queue_limits_in_flight_work_without_limiting_total_cases(self):
        self.cases(6)
        queue = self.queue()
        barrier = threading.Barrier(2)
        def admit(config, active, requested):
            self.assertLessEqual(requested + len(active), 2)
            return dict(slots=[dict(self.slot, cpu=i) for i in range(requested)])
        def run(config, entry, slot, scratch, run_id):
            barrier.wait(timeout=5)
            return dict(id=entry['id'], path=entry['path'], status='pass', attempts=[], elapsed_seconds=1)
        with patch.object(regression, 'admit', side_effect=admit), \
                patch.object(regression, 'run_case', side_effect=run):
            self.assertEqual(regression.run_queue(queue, queue.config, 0, slots=2), 0)
        complete = regression.load(next(queue.directory.glob('sessions/*/complete.json')))
        self.assertEqual((complete['slots'], complete['peak_active'], complete['completed']), (2, 2, 6))

    def test_failed_case_terminal_not_silently_retried(self):
        self.cases(1)
        queue = self.queue()
        def failure(config, entry, slot, scratch, run_id):
            return dict(id=entry['id'], path=entry['path'], status='failed', attempts=[], elapsed_seconds=1)
        self.assertEqual(self.run_mock(queue, run_case=failure), 1)
        self.assertEqual(queue.status()['failed'], 1)
        self.assertEqual(self.run_mock(regression.SharedQueue(queue.directory)), 0)
        self.assertFalse(queue.status()['ok'])

    def test_ci_worker_preserves_findings_but_fails_execution_errors(self):
        self.cases(3)
        self.config['queue']['stop_after_failures'] = 1
        for status, exit_code in [('failed', 0), ('timeout', 0), ('instr_limit', 0), ('input_error', 0),
                                  ('infrastructure_error', 1), ('interrupted', 1), ('disk_limit', 1),
                                  ('memory_limit', 1), ('log_limit', 1)]:
            queue = self.queue(name=status)
            def result(config, entry, *args):
                return dict(id=entry['id'], path=entry['path'], status=status, elapsed_seconds=1, attempts=[])
            with self.subTest(status=status), patch.object(regression, 'admit', return_value=dict(slots=[self.slot])), \
                    patch.object(regression, 'run_case', side_effect=result), patch.object(debug, 'ci_warning') as warning:
                self.assertEqual(regression.run_queue(queue, queue.config, 0, slots=1, ci=True), exit_code)
                snapshot = queue.status()
                self.assertFalse(snapshot['ok'])
                if exit_code:
                    self.assertGreater(snapshot['infrastructure_errors'], 0)
                    warning.assert_not_called()
                else:
                    self.assertEqual((snapshot['failed'], snapshot['pending'], snapshot['self_check_failed']), (3, 0, 0))
                    warning.assert_called_once_with(3, False)

    def test_ci_distinguishes_emu_launch_errors_from_difftest_mismatches(self):
        record = dict(status='failed', attempts=[dict(returncode=1)], evidence='Difftest mismatch')
        self.assertFalse(regression.execution_error(record))
        record['attempts'][0]['returncode'] = 127
        self.assertTrue(regression.execution_error(record))
        record.update(attempts=[], evidence='error while loading shared libraries')
        self.assertTrue(regression.execution_error(record))

    def test_fixed_total_ci_drains_queue_despite_failures_and_worker_num_zero(self):
        self.cases(5)
        self.config['queue']['stop_after_failures'] = 1
        queue = self.queue(total=4)
        self.assertEqual(queue.failure_limit, 0)

        def failure(config, entry, *args):
            return dict(id=entry['id'], path=entry['path'], status='failed', attempts=[], elapsed_seconds=1)

        outputs = self.root / 'outputs'
        with patch.object(regression, 'admit', return_value=dict(slots=[self.slot])), \
                patch.object(regression, 'run_case', side_effect=failure), \
                patch.dict(os.environ, GITHUB_OUTPUT=str(outputs)):
            self.assertEqual(regression.run_queue(queue, queue.config, 0, slots=1, ci=True), 0)
        status = regression.SharedQueue(queue.directory).status()
        self.assertEqual((status['failed'], status['pending'], status['stop_after_failures']), (4, 0, 0))
        self.assertTrue(status['complete'])
        self.assertFalse(status['stopped'])
        self.assertIn('Issues Found · Non-PASS 4', outputs.read_text())
        self.assertFalse((queue.directory / 'stop-after-failures.json').exists())

    def test_failure_limit_stops_claims_and_drains_existing_work(self):
        self.cases(5)
        self.config['queue']['stop_after_failures'] = 1
        queue = self.queue()
        other = regression.SharedQueue(queue.directory)
        owner = dict(session='threshold', hostname='test', pid=os.getpid())
        first = queue.claim(owner)
        active = other.claim(owner)
        def result(entry):
            return dict(id=entry['id'], path=entry['path'], status='failed', elapsed_seconds=1,
                        attempts=[], no_diff=dict(status='failed'))
        queue.finish(first, owner, result(first))
        self.assertTrue(other.stopped())
        self.assertIsNone(other.claim(owner))
        self.assertFalse(other.status()['diagnosis_ready'])
        self.assertFalse(regression.STOP.is_set())
        other.finish(active, owner, result(active))
        status = queue.status()
        self.assertTrue(status['diagnosis_ready'])
        self.assertFalse(status['complete'])
        self.assertEqual((status['failed'], status['pending'], status['unfinished']), (2, 3, 0))
        self.assertFalse(regression.SharedQueue(queue.directory).pending_hint())

    def test_inline_self_check_uses_separate_model_before_next_claim(self):
        self.cases(4)
        self.config['queue']['stop_after_failures'] = 1
        self.config['execution']['seed'] = 42
        log = self.root / 'order'
        header = self.emulator.read_text().split('print(')[0] + (
            "import sys, pathlib\n"
            "image = pathlib.Path(sys.argv[sys.argv.index('-i') + 1]).name\n"
            "assert sys.argv[sys.argv.index('--seed')+1] == '42'\n"
            f"with open({str(log)!r}, 'a') as f: print(image, '--diff' in sys.argv, file=f)\n")
        self.emulator.write_text(header + "assert '--diff' in sys.argv\nprint('DiffTest mismatch')\nsys.exit(1)\n")
        plain = self.root / 'plain'
        plain.write_text(header + "assert '--no-diff' in sys.argv and '--diff' not in sys.argv\n"
                         "if image == '0000.elf': print('HIT GOOD TRAP')\n"
                         "else: print('HIT BAD TRAP'); sys.exit(1)\n")
        plain.chmod(0o755)
        self.config['paths']['no_diff_emu'] = str(plain)
        queue = self.queue()
        with patch.object(regression, 'admit', return_value=dict(slots=[self.slot])):
            self.assertEqual(regression.run_queue(queue, queue.config, 0, slots=1, ci=True), 0)
        self.assertEqual(log.read_text().splitlines(), ['0000.elf True', '0000.elf False',
                                                        '0001.elf True', '0001.elf False'])
        status = queue.status()
        self.assertTrue(status['stopped'])
        self.assertEqual((status['failed'], status['diff_only'], status['self_check_failed'], status['pending']),
                         (2, 1, 1, 2))
        self.assertEqual(regression.load(queue.directory / 'stop-after-failures.json')['failed'], 1)
        checks = {}
        self.assertEqual(regression.progress_counts(queue.directory, checks), (4, 0, 2))
        self.assertEqual(checks, dict(diff_only=1, self_check_failed=1, stop_after_failures=1))
        for path in queue.directory.glob('claims/*/*/result.json'):
            record = regression.load(path)
            check = record['no_diff']
            self.assertEqual(check['emu_sha256'], regression.digest(plain))
            self.assertEqual(check['cpus'], record['cpus'])
            self.assertEqual(check['input_sha256'], record['input_sha256'])
            self.assertEqual(check['log_sha256'], regression.digest(check['log_path']))
        summary = self.root / 'summary'
        with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary)):
            self.assertEqual(debug.count_summary(queue.directory, 'success'), 'threshold')
        self.assertIn('| 4 | 0 | 1 | 1 | 0 |', summary.read_text())
        self.assertIn('Pending 2', summary.read_text())

    def test_unavailable_self_check_preserves_original_and_fails_ci_without_stopping(self):
        self.cases(2)
        self.config['queue']['stop_after_failures'] = 1
        self.emulator.write_text(self.emulator.read_text().split('print(')[0] + "print('DiffTest mismatch')\n")
        queue = self.queue()
        with patch.object(regression, 'admit', return_value=dict(slots=[self.slot])), \
                patch.object(regression, 'no_diff_case', side_effect=OSError('disk full')):
            self.assertEqual(regression.run_queue(queue, queue.config, 0, slots=1, ci=True), 1)
        status = queue.status()
        self.assertFalse(status['stopped'])
        self.assertEqual((status['failed'], status['infrastructure_errors'], status['self_check_failed']), (2, 2, 0))
        for path in queue.directory.glob('claims/*/*/result.json'):
            result = regression.load(path)
            self.assertEqual(result['no_diff']['status'], 'unavailable')
            self.assertIn('mismatch', result['evidence'])

    def test_timeout_does_not_trigger_failure_limit(self):
        self.cases(5)
        self.config['queue']['stop_after_failures'] = 2
        queue = self.queue()
        def failure(config, entry, *arguments):
            return dict(id=entry['id'], path=entry['path'], status='timeout', elapsed_seconds=1, attempts=[])
        self.assertEqual(self.run_mock(queue, run_case=failure), 1)
        self.assertEqual(queue.status()['failed'], 5)
        self.assertEqual(queue.status()['pending'], 0)
        self.assertFalse(queue.stopped())
        self.assertFalse(regression.STOP.is_set())

    def test_failure_limit_excludes_manual_interruptions(self):
        self.cases(2)
        self.config['queue']['stop_after_failures'] = 1
        queue = self.queue()
        owner = dict(session='interrupted', hostname='test', pid=os.getpid())
        entry = queue.claim(owner)
        queue.finish(entry, owner, dict(id=entry['id'], path=entry['path'], status='interrupted',
                                       elapsed_seconds=1, attempts=[]))
        self.assertFalse(queue.stopped())
        self.assertIsNotNone(queue.claim(owner))

    def test_failure_limit_is_global_across_processes(self):
        self.cases(30)
        self.config['queue']['stop_after_failures'] = 3
        queue = self.queue()
        context = multiprocessing.get_context('fork')
        workers = [context.Process(target=claim_worker, args=(str(queue.directory), f'limit-{index}'))
                   for index in range(4)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(20)
            self.assertEqual(worker.exitcode, 0)
        status = queue.status()
        self.assertTrue(status['diagnosis_ready'])
        self.assertGreaterEqual(status['failed'], 3)
        self.assertLessEqual(status['failed'], 6)
        self.assertGreater(status['pending'], 0)

    def test_failure_limit_validation(self):
        for limit in [-1, True, '5', 1.5]:
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                regression.failure_limit(dict(queue=dict(stop_after_failures=limit)))

    def test_no_claim_when_admission_or_disk_refuses(self):
        self.cases(1)
        queue = self.queue()
        with patch.object(regression, 'admit', side_effect=RuntimeError('busy')):
            with self.assertRaisesRegex(RuntimeError, 'admission timed out'):
                regression.run_queue(queue, queue.config, 1)
        self.assertEqual(queue.status()['pending'], 1)
        self.assertEqual(queue.status()['unfinished'], 0)
        with patch.object(regression.DiskBudget, 'capacity', return_value=0):
            with self.assertRaisesRegex(RuntimeError, 'admission timed out'):
                regression.run_queue(queue, queue.config, 1)
        self.assertEqual(queue.status()['pending'], 1)

    def test_stop_does_not_claim_pending_cases(self):
        self.cases(2)
        queue = self.queue()
        regression.STOP.set()
        self.assertEqual(self.run_mock(queue), 1)
        self.assertEqual(queue.status()['pending'], 2)

    def test_cli_accepts_double_zero_and_rejects_invalid_numbers(self):
        self.assertEqual(regression.nonnegative('00'), 0)
        for value in ['-1', 'bad']:
            completed = subprocess.run([sys.executable, str(ROOT / 'regression.py'), 'start', '--num=' + value],
                                       capture_output=True, text=True)
            self.assertEqual(completed.returncode, 2)
        completed = subprocess.run([sys.executable, str(ROOT / 'regression.py'), 'start', '--help'],
                                   capture_output=True, text=True)
        self.assertEqual(completed.returncode, 0)
        self.assertIn('--slots', completed.stdout)
        self.assertIn('--replay-slots', completed.stdout)

    def test_dispatch_autodetects_host_without_worker_limit(self):
        self.cases(2)
        config_path = self.root / 'config.json'
        regression.write_json(config_path, self.config)
        arguments = type('Arguments', (), dict(command='start', config=str(config_path), queue='auto',
                                              selection='all', total=2, selection_seed=1, num=1))()
        with patch.object(regression, 'queue_preflight'), patch.object(regression, 'run_queue', return_value=0) as runner, \
                patch.object(regression.socket, 'gethostname', return_value='node099.example'):
            self.assertEqual(regression.dispatch_queue(arguments), 0)
        runtime = runner.call_args.args[1]
        self.assertEqual(runtime['servers'][0]['name'], 'node099.example')
        self.assertNotIn('max_workers', runtime['resources'])
        self.assertEqual(runner.call_args.args[2:], (1,))
        self.assertEqual(runner.call_args.kwargs['slots'], 0)

    def test_join_can_inherit_selection_but_not_override_explicit_settings(self):
        self.cases(4)
        queue = self.queue(total=2)
        config = regression.queue_config(self.config, 'all', 0, 1)
        joined = regression.SharedQueue.join(config, 'test', inherit_selection=['limit'])
        self.assertEqual(len(joined.entries), 2)
        with self.assertRaisesRegex(RuntimeError, 'settings differ'):
            regression.SharedQueue.join(config, 'test')

    def automatic_queue(self):
        self.cases(1)
        self.config['ai'].update(enabled=True, auto_diagnose=True, controller_hostname='node038.example',
                                 queue_wait_timeout_seconds=1)
        return self.queue()

    def test_failure_limit_automatically_diagnoses_partial_queue_once(self):
        self.cases(3)
        self.config['queue']['stop_after_failures'] = 1
        self.config['ai'].update(enabled=True, auto_diagnose=True, controller_hostname='node038.example')
        queue = self.queue()
        def failure(config, entry, *arguments):
            return dict(id=entry['id'], path=entry['path'], status='failed', elapsed_seconds=1, attempts=[],
                        no_diff=dict(status='failed'))
        self.assertEqual(self.run_mock(queue, run_case=failure), 1)
        with patch.object(regression, 'diagnose', return_value=0) as diagnose:
            self.assertEqual(regression.auto_diagnose(queue, 'node038.example'), 0)
            diagnose.assert_called_once_with(queue.directory, allow_incomplete=True, replay_slots=0, ai_slots=2)
            self.assertEqual(regression.auto_diagnose(queue, 'node038.example'), 0)
            diagnose.assert_called_once()
        state = regression.load(queue.directory / 'auto-diagnosis.json')
        self.assertEqual(state['status'], 'completed')
        self.assertTrue(state['report'].endswith('diagnosis.partial.json'))
        self.assertFalse(queue.status()['complete'])

    def test_model_warning_does_not_mark_auto_diagnosis_complete(self):
        queue = self.automatic_queue()
        regression.write_json(queue.directory / 'diagnosis.json', dict(summary=dict(model_failed=1)))
        with patch.object(queue, 'status', return_value=dict(complete=True)), \
                patch.object(regression, 'diagnose', return_value=0):
            self.assertEqual(regression.auto_diagnose(queue, 'node038.example'), 0)
        self.assertEqual(regression.load(queue.directory / 'auto-diagnosis.json')['status'], 'incomplete')
        self.assertFalse((queue.directory / 'auto-diagnosis.complete.json').exists())

    def test_auto_diagnosis_waits_for_global_completion_and_runs_once(self):
        queue = self.automatic_queue()
        with patch.object(queue, 'status', side_effect=[dict(complete=False), dict(complete=True)]), \
                patch.object(regression.time, 'sleep') as sleeper, \
                patch.object(regression, 'diagnose', return_value=0) as diagnosis:
            self.assertEqual(regression.auto_diagnose(queue, 'node038.example', replay_slots=12, ai_slots=4), 0)
            sleeper.assert_called_once()
            diagnosis.assert_called_once_with(queue.directory, allow_incomplete=False, replay_slots=12, ai_slots=4)
            self.assertEqual(regression.auto_diagnose(queue, 'node038.example'), 0)
            diagnosis.assert_called_once()
        state = regression.load(queue.directory / 'auto-diagnosis.json')
        self.assertEqual(state['status'], 'completed')
        self.assertTrue((queue.directory / 'auto-diagnosis.complete.json').exists())

    def test_other_servers_never_start_ai(self):
        queue = self.automatic_queue()
        with patch.object(queue, 'status') as status, patch.object(regression, 'diagnose') as diagnosis:
            self.assertEqual(regression.auto_diagnose(queue, 'node039.example'), 0)
            status.assert_not_called()
            diagnosis.assert_not_called()

    def test_auto_diagnosis_wait_timeout_is_visible(self):
        queue = self.automatic_queue()
        with patch.object(queue, 'status', return_value=dict(complete=False)), \
                patch.object(regression.time, 'monotonic', side_effect=[0, 2]), \
                patch.object(regression, 'diagnose') as diagnosis:
            self.assertEqual(regression.auto_diagnose(queue, 'node038.example'), 1)
            diagnosis.assert_not_called()
        state = regression.load(queue.directory / 'auto-diagnosis.json')
        self.assertEqual(state['status'], 'failed')
        self.assertIn('timed out', state['error'])

    def test_interrupted_controller_does_not_diagnose(self):
        queue = self.automatic_queue()
        regression.STOP.set()
        with patch.object(regression, 'diagnose') as diagnosis:
            self.assertEqual(regression.auto_diagnose(queue, 'node038.example'), 1)
            diagnosis.assert_not_called()
        self.assertEqual(regression.load(queue.directory / 'auto-diagnosis.json')['status'], 'interrupted')

    def test_failed_ai_has_no_success_marker(self):
        queue = self.automatic_queue()
        with patch.object(queue, 'status', return_value=dict(complete=True)), \
                patch.object(regression, 'diagnose', return_value=1):
            self.assertEqual(regression.auto_diagnose(queue, 'node038.example'), 1)
        self.assertEqual(regression.load(queue.directory / 'auto-diagnosis.json')['status'], 'failed')
        self.assertFalse((queue.directory / 'auto-diagnosis.complete.json').exists())

    def test_missing_evidence_after_ai_response_is_incomplete_not_interface_failure(self):
        queue = self.automatic_queue()
        regression.write_json(queue.directory / 'diagnosis.json',
                              dict(groups=[dict(status='pending_human_review')], delivery=dict(complete=False)))
        with patch.object(queue, 'status', return_value=dict(complete=True)), \
                patch.object(regression, 'diagnose', return_value=1):
            self.assertEqual(regression.auto_diagnose(queue, 'node038.example'), 1)
        self.assertEqual(regression.load(queue.directory / 'auto-diagnosis.json')['status'], 'incomplete')
        self.assertFalse((queue.directory / 'auto-diagnosis.complete.json').exists())

    def test_dispatch_diagnoses_even_when_simulation_failed(self):
        self.cases(1)
        self.config['ai'].update(enabled=True, auto_diagnose=True, controller_hostname='node038.example')
        config_path = self.root / 'config.json'
        regression.write_json(config_path, self.config)
        arguments = type('Arguments', (), dict(command='start', config=str(config_path), queue='auto-failed',
                                              selection='all', total=1, selection_seed=1, num=1))()
        with patch.object(regression, 'queue_preflight'), patch.object(regression, 'run_queue', return_value=1), \
                patch.object(regression, 'auto_diagnose', return_value=0) as diagnosis, \
                patch.object(regression.socket, 'gethostname', return_value='node038.example'), \
                patch.dict(os.environ, SUB2API_API_KEY='unit-test-secret'):
            self.assertEqual(regression.dispatch_queue(arguments), 1)
            diagnosis.assert_called_once()

    def test_controller_requires_key_before_start(self):
        self.cases(1)
        self.config['ai'].update(enabled=True, auto_diagnose=True, controller_hostname='node038.example')
        config_path = self.root / 'config.json'
        regression.write_json(config_path, self.config)
        arguments = type('Arguments', (), dict(command='start', config=str(config_path), queue='no-key',
                                              selection='all', total=1, selection_seed=1, num=1))()
        with patch.object(regression, 'queue_preflight') as preflight, patch.object(regression, 'run_queue') as runner, \
                patch.object(regression.socket, 'gethostname', return_value='node038.example'), \
                patch.dict(os.environ, {}, clear=True):
            with self.assertRaisesRegex(RuntimeError, 'exported API key'):
                regression.dispatch_queue(arguments)
            preflight.assert_not_called()
            runner.assert_not_called()

    def test_controller_preserves_failures_from_other_hosts(self):
        self.cases(1)
        self.config['ai'].update(enabled=True, auto_diagnose=True, controller_hostname='node038.example')
        config_path = self.root / 'config.json'
        regression.write_json(config_path, self.config)
        arguments = type('Arguments', (), dict(command='start', config=str(config_path), queue='other-host-failed',
                                              selection='all', total=1, selection_seed=1, num=1))()
        with patch.object(regression, 'queue_preflight'), patch.object(regression, 'run_queue', return_value=0), \
                patch.object(regression, 'auto_diagnose', return_value=0), \
                patch.object(regression.SharedQueue, 'status', return_value=dict(complete=True, ok=False)), \
                patch.object(regression.socket, 'gethostname', return_value='node038.example'), \
                patch.dict(os.environ, SUB2API_API_KEY='unit-test-secret'):
            self.assertEqual(regression.dispatch_queue(arguments), 1)

    def test_status_rejects_changed_input(self):
        self.cases(1)
        queue = self.queue()
        (self.corpus / '0000.elf').write_bytes(b'changed')
        with self.assertRaises(Exception):
            queue.status()


if __name__ == '__main__':
    unittest.main()
