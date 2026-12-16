import copy
import difflib
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import ai_adapter
import regression


# Evaluator data only. The controller never imports this test module.
ANSWER_KEY = {'schema': 1,
 'id': 'ai-debug-seven-bugs-v1',
 'baseline_commit': 'bb591858e1c528044d876e585404f322fc7bf04e',
 'purpose': 'Evaluator-only answer key. Do not provide to debug AI.',
 'verification': {'rtl_elaboration': 'not_run',
                  'rtl_simulation': 'not_run',
                  'note': 'Local semantic counterexamples are not hardware reproduction or seven-bug '
                          'coverage.'},
 'warnings': ['Faults can mask one another; random corpus coverage of all seven is not guaranteed.',
              'Rebuild and reseal the EMU after injection; old EMUs and profiles are invalid for this source '
              'tree.',
              'cycle_timing means cycle-level data/control alignment, not physical setup/hold timing '
              'violations.',
              'Signal names are source-level investigation candidates, not guaranteed emitted waveform paths.'],
 'sources_sha256': {'src/main/scala/xiangshan/backend/fu/Alu.scala': '3ed9c0c3cba5c93163cd7e2fe184889acc8e36a557100c1bb91dc34f3e768167',
                    'src/main/scala/xiangshan/backend/fu/Bku.scala': '28c24a171799611d97c66a761db4484ad8e21d196167af57a29e4ab939cccfb4',
                    'src/main/scala/xiangshan/backend/fu/SRT16Divider.scala': 'd5f14020a5121236c8c27237de14907a407d57bb75a974b85acad41b64ed62fb',
                    'src/main/scala/xiangshan/backend/fu/wrapper/MulUnit.scala': '8484fc99cc947c787f683d419c6aa10c4d41e8a5a4551e3467d46c8695b948a7',
                    'src/main/scala/xiangshan/mem/pipeline/NewLoadUnit.scala': 'f2b37cbd9d109c9a90023f20e31e3bde8adbb0c59b4aec3841a052cf580c2fb7',
                    'src/main/scala/xiangshan/mem/pipeline/NewStoreUnit.scala': 'b9c4901b8faba5f9c59bffa0db6d7984e4f9563ec9823989808018ec7a3c0c10'},
 'faults': [{'id': 'F1',
             'category': 'arithmetic',
             'path': 'src/main/scala/xiangshan/backend/fu/Alu.scala',
             'original': '  io.sraw := doShiftRightArith(io.src, io.shamt)',
             'injected': '  io.sraw := io.src >> io.shamt',
             'trigger': 'Negative 32-bit SRAW/SRAIW operand with nonzero shift; arithmetic sign fill is lost.',
             'line': 108},
            {'id': 'F2',
             'category': 'arithmetic',
             'path': 'src/main/scala/xiangshan/backend/fu/Bku.scala',
             'original': '  val cpopRes = cpopLo32 +& cpopHi32',
             'injected': '  val cpopRes = cpopLo32',
             'trigger': 'RV64 CPOP with at least one set bit in bits 63:32; CPOPW is not a trigger.',
             'line': 77},
            {'id': 'F3',
             'category': 'arithmetic',
             'path': 'src/main/scala/xiangshan/backend/fu/SRT16Divider.scala',
             'original': '    SignExt(res(31, 0), len),',
             'injected': '    ZeroExt(res(31, 0), len),',
             'trigger': 'Word divide/remainder result with bit 31 set; upper 32 bits are incorrectly zero '
                        'extended.',
             'line': 398},
            {'id': 'F4',
             'category': 'cycle_timing',
             'path': 'src/main/scala/xiangshan/mem/pipeline/NewLoadUnit.scala',
             'original': '  val s3Data = RegEnable(s2Data, s2Valid)',
             'injected': '  val s3Data = RegEnable(s2Data, s2Valid && !s3Valid)',
             'trigger': 'Two consecutive valid S2 beats on the same load datapath with different data. The '
                        'second data beat is held while valid and metadata advance.',
             'waveform_signals': ['s2Valid',
                                  's3Valid',
                                  's2Data',
                                  's3Data',
                                  's3RdataTypeOH',
                                  's3RdataSelByOffset'],
             'line': 1997},
            {'id': 'F5',
             'category': 'cycle_timing',
             'path': 'src/main/scala/xiangshan/backend/fu/wrapper/MulUnit.scala',
             'original': '  mulModule.io.in.valid := io.in.valid',
             'injected': '  mulModule.io.in.valid := RegNext(io.in.valid, false.B)',
             'trigger': 'A multiplication valid transition, especially an isolated issue followed by a bubble '
                        'or a different operand pair. Only datapath valid is delayed; operands, operation and '
                        'wrapper two-cycle completion remain unchanged.',
             'waveform_signals': ['io.in.valid',
                                  'mulModule.io.in.valid',
                                  'mulModule.io.in.bits.src',
                                  'mulModule.validS0',
                                  'mulModule.validS1',
                                  'io.out'],
             'line': 21},
            {'id': 'F6',
             'category': 'memory_boundary',
             'path': 'src/main/scala/xiangshan/mem/pipeline/NewLoadUnit.scala',
             'original': '    val crossBank = upBoundBankOffset.head(1).asBool',
             'injected': '    val crossBank = upBoundBankOffset > (1 << DCacheVWordOffset).U',
             'trigger': 'An unaligned load with inclusive end offset exactly 16, e.g. 2 bytes from bank offset '
                        '15, 4 from 13, or 8 from 9. A required tail request is missed.',
             'waveform_signals': ['bankOffset',
                                  'size',
                                  'upBoundBankOffset',
                                  'crossBank',
                                  'unalignHead',
                                  'unalignTail'],
             'line': 321},
            {'id': 'F7',
             'category': 'memory_boundary',
             'path': 'src/main/scala/xiangshan/mem/pipeline/NewStoreUnit.scala',
             'original': '    val cross4KPage = inPageAddrUntil(pgIdxBits)',
             'injected': '    val cross4KPage = inPageAddrUntil > (1 << pgIdxBits).U',
             'trigger': 'An unaligned store with inclusive page-relative end exactly 4096, e.g. 2 bytes from '
                        'page offset 4095, 4 from 4093, or 8 from 4089. Use adjacent virtual pages with '
                        'different physical mappings/permissions to observe tail translation handling.',
             'waveform_signals': ['inPageAddrFrom',
                                  'inPageAddrUntil',
                                  'cross16Byte',
                                  'cross4KPage',
                                  'unalignTail'],
             'line': 203}]}


def experiment_sources():
    """Build both sides of the pinned experiment in memory without editing the DUT."""
    for relative in ANSWER_KEY['sources_sha256']:
        original = (ROOT.parents[1] / relative).read_text().splitlines(keepends=True)
        injected = original.copy()
        for fault in ANSWER_KEY['faults']:
            if fault['path'] != relative:
                continue
            index = fault['line'] - 1
            if original[index].rstrip('\n') not in (fault['original'], fault['injected']):
                raise ValueError(f"Unexpected source at {relative}:{index + 1}")
            original[index] = fault['original'] + '\n'
            injected[index] = fault['injected'] + '\n'
        yield relative, original, injected


def injection_patch():
    for relative, original, injected in experiment_sources():
        yield from difflib.unified_diff(original, injected, 'a/' + relative, 'b/' + relative)


class FaultInjectionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sting-injection-test-')
        self.binary = Path(self.temporary.name) / 'emu'
        self.config = regression.load_config(ROOT / 'config.json')
        self.config['paths']['emu'] = str(self.binary)
        self.source = 'src/main/scala/xiangshan/backend/fu/Alu.scala'
        self.pins = {self.source: regression.digest(ROOT.parents[1] / self.source)}

    def tearDown(self):
        self.temporary.cleanup()

    def binary_metadata(self, dirty, commit=None):
        commit = commit or self.config['dut']['commit'][:10]
        self.binary.write_text(f'Commit SHA is: {commit}, dirty: {dirty}')
        self.binary.chmod(0o755)

    def enable_injection(self):
        self.config['dut']['fault_injection'] = dict(id='unit-test-injection', sources_sha256=copy.deepcopy(self.pins))

    def test_production_still_rejects_dirty_binary(self):
        self.binary_metadata(1)
        with self.assertRaisesRegex(RuntimeError, 'matching clean DUT'):
            regression.check_binary(self.config)
        self.binary_metadata(0)
        regression.check_binary(self.config)

    def test_pinned_experiment_requires_dirty_binary(self):
        self.enable_injection()
        self.binary_metadata(1)
        regression.check_binary(self.config)
        self.binary_metadata(0)
        with self.assertRaisesRegex(RuntimeError, 'dirty fault-injection'):
            regression.check_binary(self.config)

    def test_wrong_baseline_still_rejected(self):
        self.enable_injection()
        self.binary_metadata(1, 'b' * 10)
        with self.assertRaisesRegex(RuntimeError, 'DUT commit metadata'):
            regression.check_binary(self.config)

    def test_changed_source_pin_rejected(self):
        self.enable_injection()
        self.config['dut']['fault_injection']['sources_sha256'][self.source] = '0' * 64
        self.binary_metadata(1)
        with self.assertRaisesRegex(RuntimeError, 'source changed'):
            regression.check_binary(self.config)

    def test_experiment_without_pins_rejected(self):
        self.enable_injection()
        self.config['dut']['fault_injection']['sources_sha256'] = {}
        with self.assertRaisesRegex(ValueError, 'pinned source hashes'):
            regression.verify_injected_sources(self.config)

    def test_non_source_absolute_and_traversal_pins_rejected(self):
        for path in ['scripts/sting/config.json', '/tmp/source.scala', '../../outside.scala']:
            self.enable_injection()
            self.config['dut']['fault_injection']['sources_sha256'] = {path: 'a' * 64}
            with self.assertRaisesRegex(ValueError, 'invalid fault injection source pin'):
                regression.verify_injected_sources(self.config)

    def test_experiment_config_is_separate_random_300_case_run(self):
        config = regression.validate(regression.load_config('fault-injection'))
        self.assertNotIn('fault_injection', self.config['dut'])
        self.assertEqual(config['execution']['selection'], 'random')
        self.assertEqual(config['execution']['limit'], 300)
        self.assertEqual(config['dut']['fault_injection']['id'], 'ai-debug-seven-bugs-v1')
        self.assertEqual(len(config['dut']['fault_injection']['sources_sha256']), 6)
        self.assertEqual(config['execution']['timeout_seconds'], 5400)

    def test_seven_fault_answer_key_matches_source_pins(self):
        config = regression.load_config('fault-injection')
        manifest = ANSWER_KEY
        self.assertEqual(manifest['id'], config['dut']['fault_injection']['id'])
        self.assertEqual(manifest['sources_sha256'], config['dut']['fault_injection']['sources_sha256'])
        self.assertEqual(len(manifest['faults']), 7)
        self.assertEqual(sum(fault['category'] == 'cycle_timing' for fault in manifest['faults']), 2)
        self.assertEqual(sum(fault['category'] == 'memory_boundary' for fault in manifest['faults']), 2)
        # Exercise the pinned experiment on temporary sources, keeping the DUT clean.
        fixture = Path(self.temporary.name)
        self.assertEqual(manifest['baseline_commit'], config['dut']['commit'])
        for relative, original, injected in experiment_sources():
            for fault in manifest['faults']:
                if fault['path'] == relative:
                    self.assertEqual(injected.count(fault['injected'] + '\n'), 1)
            target = fixture / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(''.join(injected))
        with patch.object(regression, '__file__', str(fixture / 'scripts/sting/regression.py')):
            self.assertTrue(regression.verify_injected_sources(config))

    def test_answer_key_and_mutation_tests_are_not_available_to_debug_ai(self):
        roots = [ROOT.parents[1], ROOT.parents[2]]
        for path in [ROOT / 'fault-injection-seven-bugs.json', ROOT / 'fault-injection.patch',
                     ROOT / 'config.json', Path(__file__)]:
            self.assertFalse(ai_adapter.allowed_tool_source(path, roots))
            result = ai_adapter.source_action(dict(action='read', path=str(path), reason='检查隔离'),
                                              dict(read_bytes_left=100000), roots)
            self.assertIn('error', result)

    def test_boundary_predicate_models_have_exact_end_counterexamples(self):
        for boundary in [16, 4096]:
            differences = []
            for size in [1, 2, 4, 8, 16]:
                for offset in range(boundary):
                    end = offset + size - 1
                    correct = end >= boundary
                    injected = end > boundary
                    if correct != injected:
                        differences.append((offset, size))
                        self.assertEqual(end, boundary)
            self.assertEqual(differences, [(boundary - size + 1, size) for size in [2, 4, 8, 16]])

    def test_load_capture_enable_model_loses_second_consecutive_beat(self):
        previous_valid = False
        captured = None
        observed = []
        for valid, data in [(True, 0x11), (True, 0x22), (False, 0), (True, 0x33)]:
            if valid and not previous_valid:
                captured = data
            if valid:
                observed.append(captured)
            previous_valid = valid
        self.assertEqual(observed, [0x11, 0x11, 0x33])
        self.assertNotEqual(observed, [0x11, 0x22, 0x33])

    def test_mul_valid_delay_model_samples_bubble_operands(self):
        delayed_valid = False
        sampled = []
        for valid, operands in [(True, (3, 7)), (False, (5, 11)), (False, (0, 0))]:
            if delayed_valid:
                sampled.append(operands[0] * operands[1])
            delayed_valid = valid
        self.assertEqual(sampled, [55])
        self.assertNotEqual(sampled, [21])


if __name__ == '__main__':
    if sys.argv[1:] == ['--print-patch']:
        sys.stdout.writelines(injection_patch())
    else:
        unittest.main()
