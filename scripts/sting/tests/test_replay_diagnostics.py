import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import debug
import regression


class ReplayDiagnosticTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='sting-replay-diagnostics-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_progress_does_not_treat_t_zero_as_guest_counter_or_stall(self):
        (self.root / 'replay.log').write_text('T: 0\n')
        observer = debug.ReplayDiagnostics(self.root, 'case', 'window')
        observer.sample(os.getpid(), 1)
        observer.sample(os.getpid(), 2)
        rows = (self.root / 'replay-progress.jsonl').read_text().splitlines()
        self.assertEqual(len(rows), 1)
        self.assertIsNone(json.loads(rows[0])['last_logged_cycle'])
        self.assertFalse(json.loads(rows[0])['first_commit_observed'])
        (self.root / 'replay.log').write_text('Difftest enabled\ninstrCnt = 1,234, cycleCnt = 567\n')
        self.assertEqual(observer.progress(3)['last_logged_instructions'], 1234)
        self.assertEqual(observer.progress(3)['last_logged_cycle'], 567)

    def test_missing_gdb_permission_failure_and_deadline_are_explicit(self):
        with patch.object(debug.shutil, 'which', return_value=None):
            self.assertEqual(debug.user_stack(1)['status'], 'unavailable')
        with patch.object(debug.shutil, 'which', return_value='/usr/bin/gdb'), \
                patch.object(debug.subprocess, 'run', return_value=subprocess.CompletedProcess(
                    [], 1, '', 'ptrace: Operation not permitted.')) as run:
            self.assertEqual(debug.user_stack(1)['status'], 'permission_denied')
            self.assertEqual(run.call_args.kwargs['timeout'], 2)
            self.assertIn('set auto-load off', run.call_args.args[0])
        with patch.object(debug.shutil, 'which', return_value='/usr/bin/gdb'), \
                patch.object(debug.subprocess, 'run', side_effect=subprocess.TimeoutExpired([], 2)):
            self.assertEqual(debug.user_stack(1)['status'], 'timeout')

    def test_timeout_snapshot_runs_once_before_termination_and_is_preserved(self):
        config = regression.load_config(Path(regression.__file__).with_name('config.json'))
        config['resources'].update(numa=False, minimum_disk_free_gib=0, monitor_interval_seconds=0.01)
        config['execution']['timeout_seconds'] = 0.15
        observer = debug.ReplayDiagnostics(self.root, 'case', 'window')
        observed = []

        def stack(pid):
            os.kill(pid, 0)
            observed.append(pid)
            return dict(status='permission_denied')

        with patch.object(debug, 'user_stack', side_effect=stack):
            result = regression.execute([sys.executable, '-c', 'import time;time.sleep(30)'], self.root,
                dict(os.environ), min(os.sched_getaffinity(0)), config, self.root / 'replay.log',
                'diagnostic-fixture', observer=observer)
        self.assertEqual(result['status'], 'timeout')
        self.assertEqual(len(observed), 1)
        data = json.loads((self.root / 'timeout-diagnostics.json').read_text())
        self.assertIn('group stopped', data['stop_status'])
        self.assertEqual(data['user_stacks'][0]['status'], 'permission_denied')
        self.assertTrue(data['proc']['processes'][0]['threads'])
        self.assertEqual(len(observer.artifacts()), 2)
        self.assertFalse(result['diagnostic_errors'])

    def test_diagnostic_failure_cannot_prevent_timeout_cleanup(self):
        config = regression.load_config(Path(regression.__file__).with_name('config.json'))
        config['resources']['minimum_disk_free_gib'] = 0
        config['execution']['timeout_seconds'] = 0.1
        observer = debug.ReplayDiagnostics(self.root, 'case', 'window')
        with patch.object(observer, 'timeout', side_effect=PermissionError('diagnostic denied')):
            result = regression.execute([sys.executable, '-c', 'import time;time.sleep(30)'], self.root,
                dict(os.environ), min(os.sched_getaffinity(0)), config, self.root / 'replay.log',
                'diagnostic-fixture', observer=observer)
        self.assertEqual(result['status'], 'timeout')
        self.assertIn('diagnostic denied', result['diagnostic_errors'])


if __name__ == '__main__':
    unittest.main()
