import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ai_adapter
import debug
import regression
import test_regression
import test_shared_queue


class ReproductionTests(unittest.TestCase):
    def fixture(self, queue=False, build=None):
        test = (test_shared_queue.SharedQueueTests if queue else test_regression.RegressionTests)()
        test.setUp()
        self.addCleanup(test.tearDown)
        test.cases(2)
        root = test.root / 'source checkout'
        (root / 'src').mkdir(parents=True)
        self.source = root / 'src/Dut.scala'
        self.source.write_text('object Dut')
        (root / 'secrets.py').write_text('not for sharing')
        (root / '.env').write_text('not for sharing')
        self.ini = test.root / 'dram config.ini'
        self.ini.write_text('memory configuration')
        test.config['execution'].update(emu_args=['-C', '70', '--stuck-check', '42', '--dramsim3-ini',
                                                 str(self.ini), '--dramsim3-outdir', str(test.root / 'old')])
        test.emulator.write_text('#!/usr/bin/env python3\n' +
            repr('Commit SHA is: ' + test.config['dut']['commit'][:10] + ', dirty: 0') + """
import sys
from pathlib import Path
args = sys.argv
assert Path(args[args.index('-i') + 1]).read_bytes().startswith(b'\\x7fELF')
assert Path(args[args.index('--dramsim3-ini') + 1]).read_text() == 'memory configuration'
if '--diff' in args:
    assert Path(args[args.index('--diff') + 1]).read_bytes().startswith(b'mock')
else:
    assert '--no-diff' in args
print('failed case', args[args.index('--stuck-check') + 1])
sys.exit(7)
""")
        if build:
            self.source = root / 'src/main/scala/xiangshan/Dut.scala'
            self.source.parent.mkdir(parents=True)
            self.source.write_text('  val result = ZeroExt(data, 64)\n')
            (root / 'Makefile').write_text(build)
            (root / 'emu.c').write_text('''
#include <stdio.h>
#include <string.h>
int _ZNK7VSimTop7threadsEv(void) { return 1; }
int main(int argc, char **argv) {
    for (int i = 1; i + 1 < argc; i++) {
        if (!strcmp(argv[i], "--seed") && strcmp(argv[i+1], "1")) return 2;
        if (!strcmp(argv[i], "-i") && fgetc(fopen(argv[i+1], "rb")) != 127) return 3;
        if (!strcmp(argv[i], "--diff") && fgetc(fopen(argv[i+1], "rb")) != 'm') return 4;
        if (!strcmp(argv[i], "--dramsim3-ini") && fgetc(fopen(argv[i+1], "rb")) != 'm') return 5;
    }
    puts(MESSAGE);
    return 0;
}
''')
        manifest = test.root / 'source.json'
        regression.write_json(manifest, dict(repository=str(root), dut=test.config['dut'],
            sources={str(p): regression.digest(p) for p in root.rglob('*') if p.is_file()}))
        profile = test.root / 'profile.json'
        regression.write_json(profile, dict(emu_sha256=regression.digest(test.emulator), dut=test.config['dut'],
            tool_version='mock-version', source_manifest=str(manifest), source_manifest_sha256=regression.digest(manifest)))
        test.config['simulation']['build_profile'] = str(profile)
        repo = patch.object(ai_adapter, 'REPOSITORY', root)
        repo.start()
        self.addCleanup(repo.stop)
        return test

    def export(self, directory, test):
        result = debug.export(directory, [], [], test.config, regression.diagnosis_context)
        self.addCleanup(shutil.rmtree, result['root'], ignore_errors=True)
        return Path(result['cases'])

    def check_command(self, case):
        report = (case / 'analysis.md').read_text()
        ai_adapter.validate_text(report)
        self.assertIn('## 测试环境与复现', report)
        self.assertIn('mock-version', report)
        script = report.split('```bash\n')[-1].split('\n```')[0]
        self.assertNotIn('dram config.ini', script)
        self.assertNotIn('attempt-', script)
        result = subprocess.run(['bash', '-c', script], cwd=case, capture_output=True, text=True, timeout=10)
        work = Path(result.stdout.splitlines()[0])
        if work.parent == Path('/tmp') and work.name.startswith('sting-repro.'):
            self.addCleanup(shutil.rmtree, work, ignore_errors=True)
        self.assertEqual(result.returncode, 7, result.stderr)
        self.assertIn('failed case 42', result.stdout)
        self.assertEqual((case / 'repro/XiangShan/src/Dut.scala').read_text(), 'object Dut')
        return report

    def test_live_repair_updates_report_without_rebuilding_or_recopying_baseline(self):
        self.verify_case(live=True)

    def test_export_after_original_files_changed_runs_from_verified_copies(self):
        test = self.fixture()
        directory = test.planned()
        self.assertEqual(test.run_mock(directory), 0)
        for path in [test.emulator, self.source, test.root / 'nemu', self.ini, *test.corpus.glob('*.elf')]:
            path.write_text('replaced')
        cases = self.export(directory, test)
        for case in cases.iterdir():
            repro = case / 'repro'
            files = {p.name for p in repro.iterdir()}
            self.assertEqual(files, {'XiangShan', 'XiangShan.sha256', 'emu', 'nemu.so', 'input.elf', 'dramsim3.ini'})
            report = self.check_command(case)
            self.assertIn('(repro/XiangShan/)', report)
            self.assertFalse((repro / 'XiangShan/secrets.py').exists())
            self.assertFalse((repro / 'XiangShan/.env').exists())
            info = json.loads((case / 'evidence.json').read_text())['case_facts']['reproduction']
            self.assertEqual(info['status'], 'complete')
            for name in files - {'XiangShan'}:
                self.assertFalse((repro / name).is_symlink())
                self.assertIn(f'(repro/{name})', report)
                self.assertEqual(regression.digest(repro / name), info['files'][name])
        self.assertTrue(os.path.samefile(cases / '0000/repro/emu', cases / '0001/repro/emu'))
        self.assertFalse(os.path.samefile(cases / '0000/repro/input.elf', cases / '0001/repro/input.elf'))

    def test_queue_no_diff_reproduces_without_reference(self):
        test = self.fixture(queue=True)
        test.config['execution']['diff'] = False
        queue = test.queue(total=1)
        self.assertEqual(test.run_mock(queue, 1), 1)
        test.emulator.unlink()
        case = next(self.export(queue.directory, test).iterdir())
        self.assertIn('--no-diff', self.check_command(case))
        self.assertFalse((case / 'repro/nemu.so').exists())

    def test_changed_source_and_corrupt_cached_binary_are_disclosed(self):
        test = self.fixture()
        directory = test.planned()
        self.source.write_text('changed')
        self.assertEqual(test.run_mock(directory), 0)
        cache = directory / '.repro' / regression.digest(test.emulator)
        cache.chmod(0o600)
        cache.write_bytes(b'invalid')
        case = next(self.export(directory, test).iterdir())
        text = (case / 'analysis.md').read_text()
        self.assertIn('源码哈希不符', text)
        self.assertIn('复现副本哈希不符', text)
        self.assertNotIn('```bash', text)
        self.assertFalse((case / 'repro/emu').exists())

    def test_compressed_fallback_and_quoting(self):
        config = dict(execution=dict(timeout_seconds=5))
        args = ['taskset', '-c', '1,2', 'numactl', '--physcpubind=1,2', '--membind=0', '/old/emu',
                '-i', '/old/decode/input.elf', '--diff', '/old/ref', '--seed', '3', '--label', 'a b; echo danger']
        files = dict.fromkeys(['input.elf.zst', 'emu', 'nemu.so'], '1' * 64)
        script = debug.reproduction_command(args, files, config)
        self.assertIn('zstd -dc', script)
        self.assertNotIn('/old/', script)
        self.assertIn("taskset -c 1,2 numactl --physcpubind=1,2 --membind=0 ./emu -i input.elf", script)
        self.assertIn("'a b; echo danger'", script)
        args[args.index('-i') + 1] += '.zst'
        self.assertNotIn('zstd -dc', debug.reproduction_command(args, files, config))

    def verify_case(self, message='HIT GOOD TRAP', reject=False, busy=False, replacement=None, live=False):
        name = 'src/main/scala/xiangshan/Dut.scala'
        makefile = f"""emu:
	test "$$PWD" = "$$NOOP_HOME"
	test -z "$$SUB2API_API_KEY"
	grep 'SignExt(data, 64)' {name}
	mkdir -p build/native
	cc -O2 -DMESSAGE='"{message}"' emu.c -o build/native/emu
	ln -s native/emu build/emu
"""
        test = self.fixture(build='emu:\n\tfalse\n' if reject else makefile)
        directory = test.planned()
        self.assertEqual(test.run_mock(directory), 0)
        record = next(debug.failure_records(directory))[0]
        before = self.source.read_text().strip()
        edit = dict(path=name, line=1, before=before, after=replacement or before.replace('ZeroExt', 'SignExt'))
        snippet = dict(path=str(self.source), source_sha256=regression.digest(self.source), text='1:   ' + before)
        tool = dict(result=dict(source_identity=ai_adapter.MATCHED, sources=[snippet]))
        diagnosis = dict(fingerprint='test', scope='case', evidence_bundle=dict(tool_evidence=[tool]),
                         evidence_assessment=dict(matched_source_inspected=True),
                         diagnosis='# 错误现象\n失败\n# AI初步推理\n推理\n# 结合波形的深度分析\n分析\n'
                                   '# 修改建议\n```sting-fix\n' + json.dumps(edit) +
                                   '\n```\n# 其它信息\nsting-debug-v1 pending_human_review')
        args = (directory, [dict(fingerprint='test', members=[record['id']])], [diagnosis], test.config,
                regression.diagnosis_context)
        def init(root, tree, commit, env):
            subprocess.run(['git', 'init', '-q', str(tree)], check=True)
        with patch.object(debug, 'check_resources'), patch.object(debug, 'prepare_git', side_effect=init), \
                patch.object(regression, 'admit', side_effect=[dict(slots=[test.slot]),
                    RuntimeError('insufficient local disk') if busy else dict(slots=[test.slot])]), \
                patch.dict(os.environ, SUB2API_API_KEY='fixture-api-key'):
            def analyze(on_result):
                on_result(diagnosis)
                first = directory / 'failures' / Path(record['path']).stem
                self.assertIn('状态 `pending`', (first / 'analysis.md').read_text())
                self.assertIn('待验证修复 1 例', (directory / 'README.md').read_text())
                self.assertFalse((first / 'repro/emu-fix').exists())
                self.baseline = (first / 'repro/emu').stat().st_ino

            with patch.object(debug, 'build_and_test', wraps=debug.build_and_test) as build:
                if live:
                    diagnosis['members'] = [record['id']]
                delivered = debug.export(*args, verify_fixes=True, analyze=analyze if live else None)
                if live:
                    build.assert_called_once()
        self.addCleanup(shutil.rmtree, delivered['root'], ignore_errors=True)
        case = Path(delivered['cases']) / Path(record['path']).stem
        if live:
            self.assertEqual((case / 'repro/emu').stat().st_ino, self.baseline)
            self.assertIn('状态 `pass`', (case / 'analysis.md').read_text())
            self.assertEqual(regression.load(case / 'evidence.json')['case_facts']['repair'], diagnosis['repair'])
            self.assertTrue((case / 'repro/emu-fix').is_file())
            self.assertTrue(os.path.samefile(case.parent / '0000/repro/emu', case.parent / '0001/repro/emu'))
        self.assertIn('XiangShan-fix.sha256', diagnosis['repair']['files'], diagnosis['repair'])
        self.assertEqual(self.source.read_text().strip(), before)
        self.assertEqual((case / 'repro/XiangShan' / name).read_text().strip(), before)
        expected = ''.join('  ' + row + '\n' for row in edit['after'].splitlines())
        self.assertEqual((case / 'repro/XiangShan-fix' / name).read_text(), expected)
        self.assertEqual((case / 'repro/emu').read_bytes(), test.emulator.read_bytes())
        self.assertEqual(next(debug.failure_records(directory))[0]['status'], 'failed')
        self.assertFalse((case / 'repro/XiangShan-fix/build').exists())
        return args, case, diagnosis, edit

    def test_multiline_fix_reaches_isolated_build_and_retest(self):
        _, case, diagnosis, _ = self.verify_case(replacement='val extended = SignExt(data, 64)\nval result = extended')
        self.assertEqual(diagnosis['repair']['status'], 'pass')
        self.assertIn('+  val result = extended', (case / 'repro/fix.diff').read_text())
        self.assertIn('HIT GOOD TRAP', (case / 'repro/fix-test.log').read_text())

    def test_multiple_rtl_edits_use_original_lines_and_require_full_evidence(self):
        self.fixture(build='emu:\n\tfalse\n')
        root = ai_adapter.REPOSITORY
        first = self.source
        second = first.with_name('Other.scala')
        first.write_text('  val valid = RegNext(in, false.B)\n  val busy = RegNext(valid, false.B)\n'
                         '  val out = RegEnable(data, valid && !busy)\n')
        second.write_text('  val x = ZeroExt(data, 64)\n  val y = x\n')
        sources = [dict(path=str(p), source_sha256=regression.digest(p), text='\n'.join(
            f'{i}: {line}' for i, line in enumerate(p.read_text().splitlines(), 1))) for p in (first, second)]
        tool = dict(result=dict(source_identity=ai_adapter.MATCHED, sources=sources))
        diagnosis = dict(evidence_bundle=dict(tool_evidence=[tool]))
        edits = [
            dict(path=str(first.relative_to(root)), line=3, before='val out = RegEnable(data, valid && !busy)',
                 after='val out = RegEnable(data, valid)'),
            dict(path=str(first.relative_to(root)), line=1, before='val valid = RegNext(in, false.B)',
                 after='val valid = RegNext(\n  in, true.B\n)'),
            dict(path=str(second.relative_to(root)), line=1, before='val x = ZeroExt(data, 64)\nval y = x',
                 after='val y = SignExt(data, 64)')]
        def candidate(items):
            return debug.repair_candidate(json.dumps(dict(edits=items)), diagnosis, root, root)
        changes, diff = candidate(edits)
        self.assertEqual(changes[edits[0]['path']], '  val valid = RegNext(\n    in, true.B\n  )\n'
                         '  val busy = RegNext(valid, false.B)\n  val out = RegEnable(data, valid)\n')
        self.assertEqual(changes[edits[2]['path']], '  val y = SignExt(data, 64)\n')
        self.assertEqual(diff.count('--- a/'), 2)
        self.assertIn('&& !busy', first.read_text())
        with self.assertRaisesRegex(ValueError, '重叠'):
            candidate(edits + [edits[0]])
        for bad in ['val y = x\nsys.exit(1)', 'val y = x\nimport sys', 'val y = x; val z = x']:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                candidate([dict(edits[2], after=bad)])
        sources[1]['text'] = sources[1]['text'].splitlines()[0]
        with self.assertRaisesRegex(ValueError, '源码证据'):
            candidate(edits)

    def test_isolated_build_run_report_and_offline_reuse(self):
        args, case, diagnosis, edit = self.verify_case()
        result = diagnosis['repair']
        self.assertEqual(result['status'], 'pass', result)
        self.assertEqual(result, regression.load(case / 'evidence.json')['case_facts']['repair'])
        report = (case / 'analysis.md').read_text()
        ai_adapter.validate_text(report)
        self.assertIn('## 修复后验证', report)
        self.assertEqual(report.count('```bash'), 2)
        script = report.split('```bash\n')[-1].split('\n```')[0]
        self.assertIn('./emu-fix -i input.elf --diff ./nemu.so --seed 1', script)
        run = subprocess.run(['bash', '-c', script], cwd=case, capture_output=True, text=True, timeout=10)
        self.addCleanup(shutil.rmtree, run.stdout.splitlines()[0], ignore_errors=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('HIT GOOD TRAP', run.stdout)
        with patch.object(debug, 'build_and_test') as build:
            delivery_result = debug.export(*args)
            self.addCleanup(shutil.rmtree, delivery_result['root'], ignore_errors=True)
            build.assert_not_called()
        self.assertEqual(regression.digest(case / 'repro/emu-fix'), result['files']['emu-fix'])
        self.assertEqual((case / 'analysis.md').read_text(), report)
        for bad in [dict(path='../Makefile'), dict(line=2), dict(after='sys.exit(1)'),
                    dict(after=[]), dict(after=edit['before'])]:
            with self.assertRaises(ValueError):
                debug.repair_candidate(json.dumps(dict(edit, **bad)), diagnosis, ai_adapter.REPOSITORY, case / 'repro/XiangShan')
        diagnosis['evidence_bundle']['tool_evidence'][0]['result']['sources'][0]['source_sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, '源码证据'):
            debug.repair_candidate(json.dumps(edit), diagnosis, ai_adapter.REPOSITORY, case / 'repro/XiangShan')

    def test_compile_failure_preserves_original_and_no_fixed_command(self):
        _, case, diagnosis, _ = self.verify_case(reject=True)
        self.assertEqual(diagnosis['repair']['status'], 'build_failed', diagnosis['repair'])
        self.assertTrue((case / 'repro/fix-build.log').exists())
        self.assertFalse((case / 'repro/emu-fix').exists())
        self.assertEqual((case / 'analysis.md').read_text().count('```bash'), 1)

    def test_fixed_emu_requires_good_trap_even_with_zero_exit(self):
        _, case, diagnosis, _ = self.verify_case(message='BAD TRAP')
        self.assertEqual(diagnosis['repair']['status'], 'failed', diagnosis['repair'])
        self.assertEqual(diagnosis['repair']['returncode'], 0)
        self.assertIn('BAD TRAP', (case / 'repro/fix-test.log').read_text())
        self.assertIn('./emu-fix', (case / 'analysis.md').read_text())

    def test_unavailable_retest_keeps_compiled_binary_and_manual_command(self):
        _, case, diagnosis, _ = self.verify_case(busy=True)
        self.assertEqual(diagnosis['repair']['status'], 'test_unavailable')
        self.assertIn('./emu-fix', (case / 'analysis.md').read_text())
        self.assertTrue((case / 'repro/emu-fix').is_file())
        self.assertFalse((case / 'repro/fix-test.log').exists())

    def test_gsim_build_respects_original_backend_and_dram(self):
        config = dict(dut=dict(config='DefaultConfig'), simulation=dict(backend='gsim', threads=1))
        self.assertEqual(debug.build_command(config, 'fst', 1, True),
                         ['make', 'gsim', 'CONFIG=DefaultConfig', 'GSIM=1', 'EMU_THREADS=1',
                          'EMU_TRACE=fst', '-j1', 'WITH_DRAMSIM3=1'])
