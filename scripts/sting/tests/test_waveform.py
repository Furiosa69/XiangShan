import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ai_adapter


VCD = '''$date fixture $end
$timescale 1 ns $end
$scope module TOP $end
$var wire 1 ! clock $end
$scope module alu $end
$var wire 8 " result [7:0] $end
$upscope $end
$upscope $end
$enddefinitions $end
$dumpvars
0!
bxxxxxxxx "
$end
#5
1!
b00100000 "
#10
0!
#15
1!
b01000000 "
#20
0!
'''


class WaveformTests(unittest.TestCase):
    def gsim_fixture(self):
        fields = [('commit', 'valid', 1, 0), ('commit', 'coreid', 8, 0), ('commit', 'index', 8, 3),
                  ('commit', 'pc', 64, 0x80001234), ('commit', 'instr', 32, 0x00100b13),
                  ('commit', 'rfwen', 1, 1), ('commit', 'fpwen', 1, 0), ('commit', 'wdest', 8, 22),
                  ('commit', 'wpdest', 9, 35), ('commit', 'robIdx', 10, 17),
                  ('commit_data', 'valid', 1, 0), ('commit_data', 'coreid', 8, 0),
                  ('commit_data', 'index', 8, 3), ('commit_data', 'data', 64, 0x20)]
        lines = ['$timescale 1 ns $end', '$scope module gsim $end', '$scope module gsim_top $end',
                 '$scope module endpoint $end']
        for group in ['commit', 'commit_data']:
            lines += ['$scope module ' + group + ' $end', '$scope module dpic $end', '$scope module io $end']
            lines += [f'$var wire {width} n{index} {name} $end'
                      for index, (scope, name, width, value) in enumerate(fields) if scope == group]
            lines += ['$upscope $end'] * 3
        lines += ['$upscope $end'] * 3 + ['$enddefinitions $end', '#40']
        lines += [f'b{value:0{width}b} n{index}' for index, (_, _, width, value) in enumerate(fields)]
        lines += ['#45', 'b1 n0', 'b1 n10', '#46', 'b0 n0', 'b0 n10', '#50']
        path = self.root / 'gsim.vcd'
        path.write_text('\n'.join(lines) + '\n')
        return path

    def test_gsim_view_reads_native_fst_and_pairs_only_valid_matching_endpoints(self):
        path = self.gsim_fixture()
        targets = [path]
        if shutil.which('vcd2fst') and ai_adapter.native_reader():
            fst = self.root / 'gsim.fst'
            subprocess.run(['vcd2fst', str(path), str(fst)], check=True, capture_output=True, timeout=10)
            targets.append(fst)
        for target in targets:
            with self.subTest(format=target.suffix):
                info = dict(waveform=dict(path=str(target), bytes=target.stat().st_size,
                                         sha256=ai_adapter.digest(target)), debug_simulation=dict(backend='gsim'))
                result = ai_adapter.waveform_action(dict(view='gsim-commit', lane=0, wdest=22, reason='核对有效整数提交'), info)
                self.assertNotIn('error', result)
                self.assertTrue(result['events'])
                self.assertEqual(result['view']['available_lanes'], 1)
                sample = result['transactions'][0]
                self.assertEqual(sample['tick'], 45)
                self.assertTrue(sample['paired_commit_data'])
                self.assertEqual(int(sample['observations']['pc']['value'], 2), 0x80001234)
                self.assertEqual(int(sample['observations']['data_data']['value'], 2), 0x20)
                self.assertEqual(sample['observations']['pc']['tick'], 40)
                self.assertIn('unverified', result['transaction_limitation'])
                if target.suffix == '.fst':
                    self.assertEqual(result['reader'], 'fstapi')
                    self.assertEqual(result['window'], result['trace_range'])
                excluded = ai_adapter.waveform_action(dict(view='gsim-commit', wdest=21, reason='排除无关寄存器'), info)
                self.assertEqual(excluded['transactions'], [])
                self.assertEqual(excluded['view']['status'], 'target_not_observed')
                selected = ai_adapter.waveform_action(dict(view='gsim-commit', wdest=22, reason='定位差异寄存器'), info)
                self.assertEqual(selected['view']['candidate_lanes'], [0])
                self.assertTrue(selected['transactions'][0]['paired_commit_data'])

    def test_gsim_replay_scan_covers_dense_windows_without_exposing_partial_transactions(self):
        path = self.gsim_fixture()
        changes = ''.join(f'#{tick}\nb{tick % 2} n7\n' for tick in range(51, 1251))
        path.write_text(path.read_text() + changes + '#1251\nb10101 n7\n')
        request = dict(wdest=21, max_events=512)
        ordinary = ai_adapter.gsim_commit_view(path, request)
        self.assertEqual(ordinary['view']['status'], 'scan_incomplete')
        scan = ai_adapter.gsim_commit_view(path, request, scan_only=True)
        self.assertEqual(scan['view']['status'], 'candidate')
        self.assertEqual(scan['view']['candidate_lanes'], [0])
        self.assertEqual(scan['destination_scan']['scanned'], 1202)
        self.assertEqual(scan['transactions'], [])
        self.assertLessEqual(len(scan['events']), 3)
        absent = ai_adapter.gsim_commit_view(path, dict(wdest=20), scan_only=True)
        self.assertEqual(absent['view']['status'], 'target_not_observed')
        path.write_text(path.read_text() + '#1252\nbx n7\n')
        unknown = ai_adapter.gsim_commit_view(path, dict(wdest=20), scan_only=True)
        self.assertEqual(unknown['view']['status'], 'scan_incomplete')

    def test_gsim_unknown_or_missing_destination_is_incomplete(self):
        path = self.gsim_fixture()
        original = path.read_text()
        for replacement in ['bx n7', '']:
            path.write_text(original.replace('b00010110 n7', replacement))
            result = ai_adapter.gsim_commit_view(path, dict(wdest=22))
            self.assertEqual(result['view']['status'], 'scan_incomplete')

    def test_gsim_pairing_rejects_inactive_unknown_or_other_core_and_index(self):
        path = self.gsim_fixture()
        for replacement in ['b00000100 n12', 'b00000001 n11', 'b0 n10', 'bx n10']:
            text = path.read_text()
            path.write_text(text.replace('b1 n10\n#46', replacement + '\n#46'))
            result = ai_adapter.gsim_commit_view(path, {})
            self.assertTrue(result['transactions'])
            self.assertTrue(all(not item['paired_commit_data'] for item in result['transactions']))
            self.assertTrue(all('data_data' not in item['observations'] for item in result['transactions']))
            path.write_text(text)

    def test_gsim_view_truncation_missing_lane_and_backend_are_explicit(self):
        path = self.gsim_fixture()
        result = ai_adapter.gsim_commit_view(path, dict(max_events=1))
        self.assertTrue(result['truncated'])
        self.assertEqual(result['transactions'], [])
        scan = ai_adapter.gsim_commit_view(path, dict(wdest=21, max_events=1))
        self.assertEqual(scan['view']['status'], 'scan_incomplete')
        for lane in [1, -1, True, 32]:
            with self.assertRaises(ValueError):
                ai_adapter.gsim_commit_view(path, dict(lane=lane))
        info = dict(waveform=dict(path=str(path), bytes=path.stat().st_size, sha256=ai_adapter.digest(path)),
                    debug_simulation=dict(backend='verilator'))
        self.assertIn('requires', ai_adapter.waveform_action(dict(view='gsim-commit', reason='检查后端'), info)['error'])
        path.write_text(VCD)
        with self.assertRaisesRegex(ValueError, 'not found'):
            ai_adapter.gsim_commit_view(path, {})

    def test_catalog_samples_each_pattern_and_does_not_misreport_late_signals(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            source = directory / 'catalog.vcd'
            source.write_text('$timescale 1 ns $end\n$scope module TOP $end\n' +
                ''.join(f'$var wire 1 n{number} noise{number} $end\n' for number in range(90)) +
                '$var wire 1 c commit_valid $end\n$upscope $end\n$enddefinitions $end\n#0\n1c\n')
            targets = [source]
            if shutil.which('vcd2fst') and ai_adapter.native_reader():
                converted = directory / 'catalog.fst'
                subprocess.run(['vcd2fst', str(source), str(converted)], check=True, capture_output=True, timeout=10)
                targets.append(converted)
            for target in targets:
                with self.subTest(format=target.suffix):
                    result = ai_adapter.extract(target, ['TOP.noise*', 'TOP.commit*', 'TOP.absent*'], catalog=True)
                    self.assertIn('TOP.commit_valid', result['signals'])
                    self.assertEqual(result['missing_patterns'], ['TOP.absent*'])
                    self.assertEqual([item['total'] for item in result['pattern_matches']], [90, 1, 0])
                    self.assertTrue(result['catalog_scan_complete'])
                    self.assertTrue(result['inventory_truncated'])
                    narrow = ai_adapter.extract(target, ['TOP.commit*'], catalog=True)
                    self.assertFalse(narrow['inventory_truncated'])
                    self.assertEqual(narrow['signals'], ['TOP.commit_valid'])

    def test_bus_range_is_literal_inside_signal_glob(self):
        self.assertTrue(ai_adapter.signal_matches('TOP.alu.result[63:0]', 'TOP.*.result[63:0]'))
        self.assertFalse(ai_adapter.signal_matches('TOP.alu.result6', 'TOP.*.result[63:0]'))
        self.assertTrue(ai_adapter.signal_matches('TOP.alu.result[3]', 'TOP.*.result[3]'))

    def test_bus_query_accepts_omitted_width_but_preserves_indices(self):
        self.assertTrue(ai_adapter.signal_matches('TOP.alu.result[63:0]', 'TOP.alu.result'))
        self.assertTrue(ai_adapter.signal_matches('TOP.alu.result[63:0]', 'TOP.*.result'))
        self.assertFalse(ai_adapter.signal_matches('TOP.alu.result[63:0]', 'TOP.alu.result[31:0]'))
        self.assertFalse(ai_adapter.signal_matches('TOP.alu.result[3]', 'TOP.alu.result'))

    def test_numeric_bus_read_without_width_in_vcd_and_native_fst(self):
        targets = [self.path]
        if shutil.which('vcd2fst') and ai_adapter.native_reader():
            converted = self.root / 'bus.fst'
            subprocess.run(['vcd2fst', str(self.path), str(converted)], check=True, capture_output=True, timeout=10)
            targets.append(converted)
        for target in targets:
            with self.subTest(format=target.suffix):
                result = ai_adapter.extract(target, ['TOP.alu.result'], start=5, end=15)
                self.assertEqual(result['signals'], ['TOP.alu.result[7:0]'])
                self.assertEqual(result['missing_patterns'], [])
                self.assertTrue(any(event['value'] == '00100000' for event in result['events']))

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sting-wave-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.path = self.root / 'wave.vcd'
        self.path.write_text(VCD)

    def evidence(self):
        return dict(waveform=dict(path=str(self.path), sha256=ai_adapter.digest(self.path),
                                  bytes=self.path.stat().st_size))

    def test_hierarchy_window_initial_values_and_unknowns(self):
        result = ai_adapter.extract(self.path, ['TOP.alu.result*', 'TOP.clock'], start=5, end=15)
        self.assertEqual(result['timescale'], '1ns')
        self.assertEqual(result['signals'], ['TOP.clock', 'TOP.alu.result[7:0]'])
        self.assertEqual(result['initial'][1]['value'], 'xxxxxxxx')
        self.assertTrue(all(5 <= event['tick'] <= 15 for event in result['events']))
        self.assertTrue(result['reached_window_end'])
        self.assertIn('not assumed DUT cycles', result['cycle_mapping'])

    def test_clock_edges_and_changed_wave_identity(self):
        request = dict(reason='核实候选结果与时钟沿', signals=['TOP.alu.result*'], clock='TOP.clock', start=1, end=20)
        evidence = self.evidence()
        result = ai_adapter.waveform_action(request, evidence)
        self.assertEqual(result['clock']['observed_rising_ticks'], [5, 15])
        self.path.write_text(VCD.replace('00100000', '00000000'))
        self.assertIn('identity changed', ai_adapter.waveform_action(request, evidence)['error'])

    def test_diagnosis_reuses_extraction_but_not_clock_view_or_mutable_evidence(self):
        cache = ai_adapter.WaveformCache()
        self.addCleanup(cache.close)
        payload = dict(replay=self.evidence())
        state = dict(wave_cache=cache)
        action = dict(action='waveform', reason='read', signals=['TOP.clock'], start=1, end=20)
        with patch.object(ai_adapter, 'digest', wraps=ai_adapter.digest) as digest, \
                patch.object(ai_adapter, 'extract', wraps=ai_adapter.extract) as extract:
            first = ai_adapter.tool_action(action, state, payload)
            first['events'].clear()
            clock = ai_adapter.tool_action(dict(action, clock='TOP.clock', reason='clock'), state, payload)
            self.assertEqual(clock['clock']['observed_rising_ticks'], [5, 15])
            timeline = ai_adapter.tool_action(dict(action, view='timeline', sample_on='changes'), state, payload)
            self.assertEqual(len(timeline['timeline']['samples']), 4)
            self.assertNotIn('clock', timeline)
            self.assertIn('reason', ai_adapter.tool_action(dict(action, reason=''), state, payload)['error'])
            self.assertEqual(extract.call_count, 1)
            for change in [dict(start=2), dict(end=15), dict(max_events=1), dict(catalog=True),
                           dict(signals=['TOP.alu.result*'])]:
                request = dict(action, **change)
                result = ai_adapter.tool_action(request, state, payload)
                self.assertNotIn('error', result)
                self.assertEqual(result, ai_adapter.tool_action(request, state, payload))
            self.assertEqual(extract.call_count, 6)
            self.assertEqual(digest.call_count, 13 + 6)  # every query, plus a post-read check on misses
            self.assertIn('invalid', ai_adapter.tool_action(dict(action, start=True), state, payload)['error'])

    def test_wave_cache_rechecks_same_size_rewrites_replacements_and_expected_digest(self):
        cache = ai_adapter.WaveformCache()
        self.addCleanup(cache.close)
        evidence = self.evidence()
        request = dict(reason='read', signals=['TOP.alu.result*'])
        def query(info):
            return ai_adapter.waveform_action(request, info, cache=cache)
        self.assertNotIn('error', query(evidence))
        self.assertIn('identity changed', query(dict(waveform=dict(evidence['waveform'], sha256='0' * 64)))['error'])
        self.assertNotIn('error', query(evidence))
        stamp = self.path.stat().st_mtime_ns
        self.path.write_text(VCD.replace('00100000', '10100000'))
        os.utime(self.path, ns=(stamp, stamp))
        self.assertIn('identity changed', query(evidence)['error'])
        new = self.evidence()
        self.assertEqual(query(new)['events'][1]['value'], '10100000')
        replacement = self.root / 'swap.vcd'
        replacement.write_text(VCD)
        os.utime(replacement, ns=(stamp, stamp))
        replacement.replace(self.path)
        self.assertIn('identity changed', query(new)['error'])
        self.assertNotIn('error', query(evidence))
        self.path.rename(replacement)
        self.path.symlink_to(replacement)
        self.assertIn('identity changed', query(evidence)['error'])

    def test_wave_cache_rejects_mid_read_change_retries_errors_and_bounds_results(self):
        cache = ai_adapter.WaveformCache()
        self.addCleanup(cache.close)
        request = dict(reason='read', signals=['TOP.clock'])
        evidence = self.evidence()
        def query(**options):
            return ai_adapter.waveform_action(dict(request, **options), evidence, cache=cache)
        original = ai_adapter.extract
        def replace_during_read(*args, **kwargs):
            result = original(*args, **kwargs)
            stamp = self.path.stat().st_mtime_ns
            self.path.write_text(VCD.replace('00100000', '10100000'))
            os.utime(self.path, ns=(stamp, stamp))
            return result
        with patch.object(ai_adapter, 'extract', side_effect=replace_during_read):
            self.assertIn('identity changed', query()['error'])
        self.assertFalse(cache.results)
        self.path.write_text(VCD)
        with patch.object(ai_adapter, 'extract', side_effect=RuntimeError('timeout')):
            self.assertIn('timeout', query()['error'])
        for tick in range(65):
            self.assertNotIn('error', query(start=tick))
        self.assertEqual(len(cache.results), 64)
        with patch.object(ai_adapter, 'extract', wraps=original) as extract:
            query(start=64)
            query(start=0)
            self.assertEqual(extract.call_count, 1)

    def test_wave_cache_separates_gsim_scan_from_commit_transactions(self):
        self.path = self.gsim_fixture()
        info = dict(self.evidence(), debug_simulation=dict(backend='gsim'))
        action = dict(view='gsim-commit', wdest=22, reason='commit')
        cache = ai_adapter.WaveformCache()
        self.addCleanup(cache.close)
        with patch.object(ai_adapter, 'extract', wraps=ai_adapter.extract) as extract:
            scan = ai_adapter.waveform_action(action, info, scan_only=True, cache=cache)
            full = ai_adapter.waveform_action(action, info, cache=cache)
            self.assertTrue(scan['destination_scan']['sparse_samples'])
            self.assertFalse(scan['transactions'])
            self.assertTrue(full['transactions'])
            self.assertEqual(extract.call_count, 4)  # one catalog, two destination reads, one lane
            self.assertEqual(full, ai_adapter.waveform_action(action, info, cache=cache))
            self.assertEqual(extract.call_count, 4)

    @unittest.skipUnless(shutil.which('vcd2fst'), 'GTKWave converter unavailable')
    def test_native_index_matches_direct_queries_and_supports_uncached_fallback(self):
        if not ai_adapter.native_reader():
            self.skipTest('native fstapi unavailable')
        target = self.root / 'wave.fst'
        subprocess.run(['vcd2fst', str(self.path), str(target)], check=True, capture_output=True, timeout=10)
        self.path = target
        evidence = self.evidence()
        cache = ai_adapter.WaveformCache()
        self.addCleanup(cache.close)
        for request in [dict(catalog=True, signals=['*.clock']), dict(signals=['TOP.a?u.result[7:0]']),
                        dict(signals=['TOP.[ac]*', '*result', '*absent'], catalog=True),
                        dict(signals=['TOP.clock', '*alu.*'], start=5, end=16, max_events=2)]:
            result = ai_adapter.waveform_action(dict(request, reason='query'), evidence, cache=cache)
            self.assertIsNotNone(cache.index)
            self.assertEqual(result, ai_adapter.extract(target, request['signals'],
                **{k: v for k, v in request.items() if k != 'signals'}))
        index = cache.index
        cache.close()
        self.assertTrue(index.closed)
        with patch.object(ai_adapter.tempfile, 'TemporaryFile', side_effect=OSError('no space')):
            fallback = ai_adapter.waveform_action(dict(request, reason='query'), evidence, cache=cache)
        self.assertEqual(result, fallback)

    def test_prefetch_rechecks_identity_before_using_numbers(self):
        evidence = self.evidence()
        evidence['inventory'] = ai_adapter.extract(self.path, [])
        self.path.write_text(VCD.replace('00100000', '00000000'))
        records = []

        def fetch(action):
            records.append(dict(action=action, result=ai_adapter.waveform_action(action, evidence)))
            return records[-1]

        self.assertEqual(ai_adapter.prefetch_wave(evidence, [], fetch), [])
        self.assertIn('identity changed', records[0]['result']['error'])
        self.assertFalse(ai_adapter.mandatory_reads(records, False, True)['complete'])

    def test_equal_writeback_value_on_other_physical_destination_is_not_a_match(self):
        events = [dict(signal='lane_data', value='101', tick=1),
                  dict(signal='lane_wen', value='1', tick=1),
                  dict(signal='lane_pdest', value='100', tick=2),
                  dict(signal='lane_pdest', value='110', tick=3)]
        self.assertEqual(ai_adapter.lane_match(dict(events=events), 5, '_data', '_wen', 4), (2, 'lane'))
        self.assertIsNone(ai_adapter.lane_match(dict(events=events), 5, '_data', '_wen', 3))

    def test_gsim_load_path_requires_active_rob_wrap_and_physical_match(self):
        prefix = 'gsim.cpu.memBlock.inner.LoadUnit_0.s0.'
        transaction = dict(paired_commit_data=True, tick=20, observations=dict(wpdest=dict(value='101')))
        fields = {'pipeOutValid': 1, 'pipeOutBits.uop.pdest': 5, 'pipeOutBits.uop.robIdx.value': 9,
                  'pipeOutBits.uop.robIdx.flag': 0}

        def collect(values):
            events = [dict(signal=prefix + name, value=bin(value)[2:], tick=13) for name, value in values.items()]
            reads = iter([dict(id='E1', result=dict(events=[events[1]])), dict(id='E2', result=dict(events=events)),
                          dict(id='E3', result=dict(events=[]))])
            producer = dict(stage='producer', tick=11, prefix='gsim.cpu.backend.inner.enq', instruction=3, rob=9, wrap=0)
            ai_adapter.gsim_load_path(lambda *args, **options: next(reads), transaction,
                                          [producer, dict(stage='writeback', tick=18)])
            return producer.get('load_check')

        self.assertEqual(collect(fields)['data_id'], 'E3')
        for name, value in fields.items():
            self.assertIsNone(collect({**fields, name: value ^ 1}))
        self.assertIsNone(collect(dict(list(fields.items())[:-1])))

    def test_verilator_execution_rejects_different_wrap_slot_or_inactive_port(self):
        region = 'TOP.core.inner_intRegion'
        prefix = region + '.intExuBlock.exu0.'
        producer = dict(prefix='TOP.core.inner_ctrlBlock.rob.in_enq_req_1', tick=1, rfwen=1,
                        physical=7, rob=2, wrap=0, former=1)
        writeback = dict(prefix=region + '.intDataPath.io_fromIntWb_0', tick=5, physical=7)
        fields = dict(io_in_valid=1, io_in_ready=1, io_in_bits_robIdx_flag=0, io_in_bits_robIdx_value=2,
                      io_in_bits_robIdx_isFormer=1, io_in_bits_toRF_pdest=7, io_in_bits_data_src_0=11)
        def wave(reason, **options):
            values = dict(io_out_bits_pdest=7) if len(options['signals']) == 1 else fields
            return dict(id='E1', result=dict(events=[dict(signal=prefix + name, value=bin(value)[2:], tick=3)
                                                    for name, value in values.items()]))
        anchor, = ai_adapter.verilator_execution(wave, producer, writeback, 8)
        self.assertEqual(anchor['src0'], 11)
        self.assertTrue(anchor['candidate_only'])
        for name in ['io_in_bits_robIdx_flag', 'io_in_bits_robIdx_isFormer', 'io_in_valid', 'io_in_ready',
                     'io_in_bits_toRF_pdest', 'io_in_bits_robIdx_value']:
            with self.subTest(name=name), patch.dict(fields, {name: fields[name] ^ 1}):
                self.assertEqual(ai_adapter.verilator_execution(wave, producer, writeback, 8), [])

    def test_verilator_followup_uses_observed_core_slot_and_destination_not_fused_head(self):
        producer = dict(stage='producer', prefix='core.inner_ctrlBlock.rob.in_enq_req_0',
                        tick=20, instruction=0x02a585b3, rfwen=1, physical=42)
        writeback = dict(stage='writeback', prefix='core.inner_intRegion.intDataPath.io_fromIntWb_5',
                         tick=28, physical=42)
        commit = dict(stage='commit', prefix='core.inner_ctrlBlock.rob.difftest_commit', tick=32,
                      physical=41, fused=1, same_physical_as_producer=False)
        incoming = dict(stage='execution_in', tick=23, prefix='core.inner_intRegion.intExuBlock.exu5')
        outgoing = dict(incoming, stage='execution_out', tick=28)
        records = []
        def wave(reason, **options):
            records.append(options)
            return dict(id='E' + str(len(records)))
        anchors = [producer, incoming, outgoing, writeback, commit]
        ai_adapter.verilator_followup(wave, anchors, 11, 31)
        self.assertTrue(any(name.endswith('xrf_value_42') for name in records[0]['signals']))
        self.assertTrue(any(name.endswith('intRat_11') for name in records[0]['signals']))
        self.assertEqual(records[1]['end'], 31)
        self.assertTrue(all(name.startswith(incoming['prefix'] + '.Mul.') for name in records[1]['signals']))
        self.assertEqual(commit['retirement_check_id'], 'E1')
        self.assertEqual(outgoing['unit_check_id'], 'E2')
        writeback['physical'] = 41
        ai_adapter.verilator_followup(wave, anchors, 11, 33)
        self.assertEqual(len(records), 2)

    def test_prefetch_retries_truncated_gsim_scan_at_the_trace_tail(self):
        fixture = self.gsim_fixture()
        evidence = dict(debug_simulation=dict(backend='gsim'), waveform=dict(path=str(fixture),
            sha256=ai_adapter.digest(fixture), bytes=fixture.stat().st_size),
            inventory=dict(trace_range=dict(start=0, end=50)))
        requests = []

        def fetch(action):
            requests.append(action)
            result = dict(truncated=True) if len(requests) == 1 else ai_adapter.waveform_action(action, evidence)
            return dict(id='E' + str(len(requests)), result=result)

        anchors = ai_adapter.prefetch_wave(evidence, [dict(register='s6')], fetch)
        self.assertEqual([item['start'] for item in requests], [0, 25])
        self.assertEqual(anchors[0]['evidence_id'], 'E2')
        self.assertEqual(anchors[0]['tick'], 45)
        self.assertTrue(anchors[0]['paired'])

    def test_timeline_keeps_before_after_changes_and_original_observation_ticks(self):
        request = dict(view='timeline', clock='TOP.clock', signals=['TOP.alu.result*'],
                       start=1, end=20, reason='检查跨沿结果变化，不能拼接不同时刻的值')
        result = ai_adapter.waveform_action(request, self.evidence())
        samples = result['timeline']['samples']
        self.assertEqual([sample['tick'] for sample in samples], [5, 15])
        before = {item['signal']: item for item in samples[1]['before']}
        after = {item['signal']: item for item in samples[1]['after']}
        self.assertEqual(before['TOP.alu.result[7:0]']['value'], '00100000')
        self.assertEqual(before['TOP.alu.result[7:0]']['tick'], 5)
        self.assertEqual(after['TOP.alu.result[7:0]']['value'], '01000000')
        self.assertEqual(after['TOP.alu.result[7:0]']['tick'], 15)
        self.assertIn('delta-cycle', result['timeline']['limitation'])
        self.assertTrue(result['events'])

    def test_timeline_rejects_missing_clock_and_preserves_unknowns_and_truncation(self):
        request = dict(view='timeline', clock='TOP.missing', signals=['TOP.alu.result*'],
                       start=1, end=20, reason='检查缺失时钟不能臆造周期')
        self.assertIn('exact captured clock', ai_adapter.waveform_action(request, self.evidence())['error'])
        request.update(clock='TOP.clock', max_events=1)
        result = ai_adapter.waveform_action(request, self.evidence())
        self.assertFalse(result['timeline']['complete'])
        before = result['timeline']['samples'][0]['before']
        self.assertTrue(any(item['value'] == 'xxxxxxxx' for item in before))

    def test_timeline_change_sampling_does_not_require_or_invent_clock_edges(self):
        request = dict(view='timeline', sample_on='changes', signals=['TOP.alu.result*'],
                       start=1, end=20, reason='GSIM按实际保存的变化时刻追踪，不能臆造时钟沿')
        result = ai_adapter.waveform_action(request, self.evidence())
        self.assertIsNone(result['timeline']['clock'])
        self.assertEqual(result['timeline']['sample_on'], 'changes')
        self.assertEqual([sample['tick'] for sample in result['timeline']['samples']], [5, 15])
        request['sample_on'] = 'cycles'
        self.assertIn('sample_on', ai_adapter.waveform_action(request, self.evidence())['error'])

    def test_exact_bus_name_and_multiline_comments(self):
        self.path.write_text(VCD.replace('#10\n', '#10\n$comment\nb11111111 "\n$end\n'))
        result = ai_adapter.extract(self.path, ['TOP.alu.result[7:0]'])
        self.assertFalse(result['missing_patterns'])
        self.assertNotIn('11111111', [event['value'] for event in result['events']])

    def test_event_byte_size_selection_and_input_limits(self):
        result = ai_adapter.extract(self.path, ['TOP.*'], max_events=2)
        self.assertEqual(len(result['events']), 2)
        self.assertTrue(result['truncated'])
        with self.assertRaisesRegex(RuntimeError, 'decoded-byte limit'):
            ai_adapter.extract(self.path, [], max_decoded_bytes=10)
        with self.assertRaisesRegex(ValueError, 'input size'):
            ai_adapter.extract(self.path, [], max_file_bytes=1)
        self.assertEqual(ai_adapter.extract(self.path, ['missing'])['missing_patterns'], ['missing'])
        with self.assertRaises(ValueError):
            ai_adapter.extract(self.path, ['TOP.*'], start=20, end=10)

    def test_no_waveform_and_missing_reason_are_explicit(self):
        self.assertIn('no identity-checked', ai_adapter.waveform_action({}, None)['error'])
        self.assertIn('reason', ai_adapter.waveform_action({}, self.evidence())['error'])

    @unittest.skipUnless(shutil.which('vcd2fst') and shutil.which('fst2vcd'), 'GTKWave converters unavailable')
    def test_real_fst_conversion_preserves_selected_values(self):
        target = self.root / 'wave.fst'
        subprocess.run(['vcd2fst', str(self.path), str(target)], check=True, capture_output=True, timeout=10)
        result = ai_adapter.extract(target, ['TOP.alu.result*'], start=5, end=15)
        values = [(event['tick'], event['value'].zfill(8)) for event in result['events']]
        self.assertIn((5, '00100000'), values)
        self.assertIn((15, '01000000'), values)
        self.assertEqual(result['format'], 'fst')

    @unittest.skipUnless(shutil.which('vcd2fst') and shutil.which('cc') and
                         Path('/usr/local/share/verilator/include/gtkwave/fstapi.c').exists(),
                         'native fstapi build prerequisites unavailable')
    def test_native_fst_reader_filters_unselected_signals_before_decoded_byte_limit(self):
        self.assertIsNotNone(ai_adapter.native_reader())
        variables = '\n'.join(f'$var wire 1 v{index} other_{index} $end' for index in range(200))
        source = VCD.replace('$upscope $end\n$enddefinitions', variables + '\n$upscope $end\n$enddefinitions')
        self.path.write_text(source)
        target = self.root / 'large-header.fst'
        subprocess.run(['vcd2fst', str(self.path), str(target)], check=True, capture_output=True, timeout=10)
        result = ai_adapter.extract(target, ['TOP.alu.result[7:0]'], start=12, end=18,
                                  max_decoded_bytes=1000)
        self.assertEqual(result['signals'], ['TOP.alu.result[7:0]'])
        self.assertEqual(result['initial'][0]['tick'], 5)
        self.assertEqual(result['initial'][0]['value'], '00100000')
        self.assertEqual(result['events'][0]['tick'], 15)
        self.assertTrue(result['reached_window_end'])
        self.assertEqual(result['reader'], 'fstapi')
        wildcard = ai_adapter.extract(target, ['TOP.*.result[7:0]'], start=12, end=18)
        self.assertEqual(wildcard['signals'], ['TOP.alu.result[7:0]'])
        with self.assertRaisesRegex(ValueError, 'catalog=true'):
            ai_adapter.extract(target, ['TOP.*'])
        catalog = ai_adapter.extract(target, ['*'], catalog=True)
        self.assertTrue(catalog['header_only'])
        self.assertEqual(len(catalog['inventory']), 64)
        self.assertFalse(catalog['events'])
        self.assertTrue(catalog['inventory_truncated'])

    def test_converter_timeout_and_cleanup(self):
        converter = self.root / 'slow-converter'
        converter.write_text('#!' + sys.executable + '\nimport time\ntime.sleep(60)\n')
        converter.chmod(0o755)
        target = self.root / 'wave.fst'
        target.write_bytes(b'fixture')
        original = subprocess.Popen
        spawned = []
        def launch(*args, **kwargs):
            process = original(*args, **kwargs)
            spawned.append(process)
            return process
        with patch.object(ai_adapter.shutil, 'which', return_value=str(converter)), \
                patch.object(ai_adapter, 'native_reader', return_value=None), \
                patch.object(ai_adapter.subprocess, 'Popen', side_effect=launch):
            with self.assertRaisesRegex(RuntimeError, 'timeout'):
                ai_adapter.extract(target, [], timeout_seconds=0.1)
        self.assertIsNotNone(spawned[0].poll())

    def test_mismatched_source_never_enters_tool_evidence(self):
        source = self.root / 'repo/src/Commit.scala'
        source.parent.mkdir(parents=True)
        source.write_text('val result = 1')
        manifest = self.root / 'sources.json'
        manifest.write_text(json.dumps(dict(sources={str(source): ai_adapter.digest(source)})))
        payload = dict(replay=dict(source_manifest=str(manifest), source_manifest_sha256=ai_adapter.digest(manifest)))
        request = dict(action='read', path=str(source), line=1, reason='核实提交结果')
        with patch.object(ai_adapter, 'SOURCE_ROOTS', [source.parents[1]]):
            result = ai_adapter.tool_action(request, dict(read_bytes_left=100000), payload)
            self.assertIn('hash matched', result['source_identity'])
            source.write_text('val result = 2')
            result = ai_adapter.tool_action(request, dict(read_bytes_left=100000), payload)
            self.assertIn('not matched', result['error'])
            self.assertEqual(result['sources'], [])

    def test_generated_rtl_omits_embedded_git_diff_answers(self):
        root = self.root / 'repo'
        source = root / 'build/rtl/SimTop.sv'
        source.parent.mkdir(parents=True)
        source.write_text('//commit abc123\n//diff --git a/Alu.scala b/Alu.scala\n'
                          '//-known_old_answer\n//+known_new_answer\n'
                          '// Generated by CIRCT firtool-test\nmodule SimTop;\nendmodule\n')
        result = ai_adapter.source_context([str(source)], roots=[root])
        self.assertNotIn('known_new_answer', result[0]['text'])
        self.assertEqual(result[0]['first_line'], 5)
        action = dict(action='search', scope='build/rtl', query='known_new_answer', reason='核对候选')
        result = ai_adapter.source_action(action, dict(read_bytes_left=100000), roots=[root])
        self.assertEqual(result['matches'], [])
