import copy
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import ai_adapter


class EvidenceTests(unittest.TestCase):
    def test_signature_normalizes_numbers_but_not_dynamic_identity(self):
        original = dict(register='s6', pc='0x000a', reference='0x0040', dut='0x0020')
        replay = dict(register='s6', pc='0xA', reference='0x40', dut='0x20')
        result = ai_adapter.compare_failures(original, replay)
        self.assertTrue(result['matched'])
        self.assertFalse(result['dynamic_instance_verified'])
        self.assertIn('core', result['missing_fields'])

    def test_signature_rejects_other_core_instruction_and_value(self):
        original = dict(register='s6', pc='0xa', reference='0x40', dut='0x20', core='0', instruction='0x123')
        for key, value in [('core', '1'), ('instruction', '0x456'), ('dut', '0x10')]:
            with self.subTest(key=key):
                result = ai_adapter.compare_failures(original, dict(original, **{key: value}))
                self.assertFalse(result['matched'])
                self.assertIn(key, result['mismatches'])
        self.assertFalse(ai_adapter.compare_failures(original, None)['matched'])

    def test_causal_links_reject_inactive_time_identity_and_unknown_values(self):
        for replacement in [dict(tick=11), dict(value='xxx')]:
            with self.subTest(replacement=replacement):
                records, action = copy.deepcopy(self.records), copy.deepcopy(self.action)
                records[0]['result']['events'][1].update(replacement)
                for link in action['links']:
                    if link['stage'] != 'source':
                        link['observations'][1].update(replacement)
                self.assertFalse(ai_adapter.review_evidence(action, records)['complete'])

    def test_catalog_cannot_supply_causal_observations(self):
        self.records[0]['result']['catalog'] = True
        self.assertFalse(ai_adapter.review_evidence(self.action, self.records)['complete'])

    def test_persistent_valid_requires_complete_holding_interval(self):
        self.records[0]['result']['events'][0]['tick'] = 8
        for link in self.action['links']:
            if link['stage'] != 'source':
                link['observations'][0]['tick'] = 8
        self.assertFalse(ai_adapter.review_evidence(self.action, self.records)['complete'])
        self.records[0]['result'].update(window=dict(start=8, end=12), last_tick=13, reached_window_end=True)
        self.assertTrue(ai_adapter.review_evidence(self.action, self.records)['complete'])
        self.records[0]['result']['events'].append(dict(signal='TOP.commit.valid', tick=9, value='0'))
        self.assertFalse(ai_adapter.review_evidence(self.action, self.records)['complete'])

    def test_truncated_or_out_of_window_reads_do_not_prove_holding(self):
        reference = dict(evidence_id='E1', signal='TOP.commit.valid', tick=8, value='1')
        result = dict(events=[], window=dict(start=8, end=12), last_tick=13, truncated=True)
        self.assertFalse(ai_adapter.observation_holds(reference, 10, {'E1': result}))
        result['truncated'] = False
        self.assertFalse(ai_adapter.observation_holds(reference, 14, {'E1': result}))


    def test_replay_audit_does_not_cancel_source_or_numeric_reads(self):
        review = ai_adapter.review_evidence(self.action, self.records)
        result = ai_adapter.assess_evidence(self.records, review, required=True, replay={})
        self.assertFalse(result['causal_chain_complete'])
        self.assertTrue(result['matched_source_inspected'])
        self.assertTrue(result['waveform_inspected'])
        self.assertTrue(ai_adapter.mandatory_reads(self.records, True, True)['complete'])
        verified = dict(failure_signature_check=dict(matched=True), baseline_check=dict(verified=True))
        self.assertTrue(ai_adapter.assess_evidence(self.records, review, True, verified)['causal_chain_complete'])

    def setUp(self):
        self.events = [dict(signal='TOP.commit.valid', tick=10, value='1'),
                       dict(signal='TOP.commit.robIdx', tick=10, value='001'),
                       dict(signal='TOP.execute.result', tick=9, value='111')]
        self.records = [dict(id='E1', result=dict(events=self.events)),
                        dict(id='E2', result=dict(source_identity=ai_adapter.MATCHED,
                             sources=[dict(path='src/Alu.scala', text='108: result := input')]))]
        references = [dict(evidence_id='E1', **event) for event in self.events]
        self.action = dict(action='assess', unresolved=[], links=[
            dict(stage=stage, reason='用事务标识及有效数据建立关联，仍需人工复核', observations=references)
            for stage in ai_adapter.STAGES if stage != 'source'])
        self.action['links'].append(dict(stage='source', reason='核对对应结果路径源码', observations=[
            dict(evidence_id='E2', path='src/Alu.scala', line=108)]))

    def test_control_only_differences_require_same_snapshot_not_integer_writeback(self):
        differences = [dict(register='mode', dut='0x1'), dict(register='mcause', dut='0x2')]
        targets = ai_adapter.control_targets(differences)
        self.assertEqual(targets, dict(privilegeMode=1, mcause=2))
        self.assertFalse(ai_adapter.control_targets(differences + [dict(register='a0', dut='0x3')]))
        self.events.extend([dict(signal='TOP.csr.privilegeMode', value='01', tick=10),
                            dict(signal='TOP.csr.mcause', value='10', tick=10)])
        links = [link for link in self.action['links'] if link['stage'] in ['commit', 'source']]
        links.extend([dict(stage='execution', reason='内部结果', observations=['E1.e2']),
                      dict(stage='state', reason='异常状态', tick=10, observations=['E1.e3', 'E1.e4'])])
        action = dict(links=links)
        self.assertTrue(ai_adapter.review_evidence(action, self.records, control=targets)['complete'])
        for change in [dict(tick=9), dict(value='11'), dict(signal='TOP.other.mcause')]:
            records = copy.deepcopy(self.records)
            records[0]['result']['events'][-1].update(change)
            self.assertFalse(ai_adapter.review_evidence(action, records, control=targets)['complete'])

    def test_complete_links_only_certify_exact_observations_not_independent_causality(self):
        result = ai_adapter.review_evidence(self.action, self.records)
        self.assertTrue(result['complete'])
        assessment = ai_adapter.assess_evidence(self.records, result, required=True)
        self.assertTrue(assessment['causal_chain_complete'])
        self.assertIn('pending_human_review', assessment['causal_chain'])
        self.assertIn('semantic causal interpretation', result['limitation'])

    def test_fabricated_value_or_tick_or_signal_is_rejected(self):
        for key, value in [('tick', 11), ('value', '0'), ('signal', 'TOP.missing')]:
            action = copy.deepcopy(self.action)
            action['links'][0]['observations'][0][key] = value
            with self.subTest(key=key):
                self.assertFalse(ai_adapter.review_evidence(action, self.records)['complete'])

    def test_missing_valid_transaction_or_source_line_cannot_close_review(self):
        for index in [0, 2, 3, 4]:
            action = copy.deepcopy(self.action)
            action['links'][index]['observations'] = []
            with self.subTest(stage=action['links'][index]['stage']):
                self.assertFalse(ai_adapter.review_evidence(action, self.records)['complete'])
        action = copy.deepcopy(self.action)
        action['links'][-1]['observations'][0]['line'] = 109
        self.assertFalse(ai_adapter.review_evidence(action, self.records)['complete'])

    def test_gsim_commit_requires_same_slot_and_verified_data_pair(self):
        def check(changes=None, other_lane=None):
            fields = dict(valid=1, pc=4, wdest=22, rfwen=1, coreid=0, index=1,
                          data_valid=1, data_coreid=0, data_index=1, data_data=32)
            fields.update(changes or {})
            events = []
            for key, value in fields.items():
                slot = 'commit_data' if key.startswith('data_') else 'commit'
                if key == other_lane:
                    slot += '_1'
                signal = 'gsim.gsim_top.endpoint.' + slot + '.dpic.io.' + key.removeprefix('data_')
                events.append(dict(signal=signal, value=bin(value)[2:], tick=40))
            link = dict(stage='commit', reason='same retirement', register='s6',
                        observations=[dict(event, evidence_id='E1') for event in events])
            result = ai_adapter.review_evidence(dict(links=[link]), [dict(id='E1', result=dict(events=events))])
            return bool(result['links'])
        self.assertTrue(check())
        for field in ['valid', 'pc', 'data_data', 'data_index']:
            self.assertFalse(check(other_lane=field))
        for update in [dict(valid=0), dict(data_valid=0), dict(rfwen=0), dict(wdest=23),
                       dict(data_index=2), dict(data_coreid=1)]:
            self.assertFalse(check(update))

    def test_flattened_commit_cannot_pair_two_lanes(self):
        for event, name in zip(self.events, ['TOP.commit_1_valid', 'TOP.commit_2_pc']):
            event['signal'] = name
        self.action['links'][3]['observations'] = [dict(event, evidence_id='E1') for event in self.events[:2]]
        self.assertFalse(ai_adapter.review_evidence(self.action, self.records)['complete'])

    def test_gsim_prefetch_resumes_before_trimmed_window(self):
        requests = []
        def fetch(request):
            requests.append(request)
            return dict(id='E1', result=dict(truncated=len(requests) == 1, events=[],
                                               window=dict(start=request['start'], end=request['end'])))
        replay = dict(debug_simulation=dict(backend='gsim'), inventory=dict(trace_range=dict(start=10, end=200)))
        self.assertEqual(ai_adapter.prefetch_wave(replay, [dict(register='s6', dut='0x20')], fetch), [])
        self.assertEqual([(r['start'], r['end']) for r in requests],
                         [(105, 200), (153, 200), (57, 152), (10, 56)])

    def test_gsim_pipeline_requires_valid_matching_rob_destination_and_data(self):
        root = 'gsim.test.backend.inner'
        producer = root + '.ctrlBlock.enqRob_req_0_bits_r'
        execute = root + '.intRegion.intDataPath.s1_toExuData.1.0'
        writeback = root + '.ctrlBlock.delayedNotFlushedWriteBack_delayed_bits_r_6'
        valid = [root + '.ctrlBlock.enqRob_req_0_valid_REG',
                 root + '.intRegion.intDataPath.s1_toExuValid.1.0',
                 root + '.ctrlBlock.delayedNotFlushedWriteBack_delayed_valid_last_REG_6']
        signals = {}
        for n, prefix in enumerate([producer, execute, writeback]):
            signals[valid[n]] = (n + 1, 1)
            signals[prefix + '.robIdx.value'] = (n + 1, 17)
            if prefix != writeback:
                signals[prefix + '.robIdx.flag'] = (n + 1, 0)
                signals[prefix + '.rfWen'] = (n + 1, 1)
                signals[prefix + '.pdest'] = (n + 1, 35)
        signals[producer + '.ldest'] = (1, 22)
        signals[producer + '.debug.instr'] = (1, 0x1234)
        signals[writeback + '.data'] = (3, 0x20)
        values = dict(robIdx=17, wpdest=35, wdest=22, instr=0x1234, coreid=0, data_data=0x20)
        transaction = dict(tick=4, paired_commit_data=True,
                           observations={k: dict(value=bin(v)[2:]) for k, v in values.items()})
        def wave(reason, **options):
            import fnmatch
            if options.get('catalog'):
                result = dict(inventory=[dict(name=valid[0])], catalog_scan_complete=True)
            else:
                result = dict(window=dict(start=options['start'], end=options['end']), events=[], initial=[])
                for k, (t, v) in signals.items():
                    if t <= options['end'] and any(fnmatch.fnmatchcase(k, pat) for pat in options['signals']):
                        bucket = 'initial' if t < options['start'] else 'events'
                        result[bucket].append(dict(tick=t, signal=k, value=bin(v)[2:]))
            return dict(id='E1', result=result)
        def stages():
            return [a['stage'] for a in ai_adapter.gsim_pipeline(wave, transaction, 0)]
        self.assertEqual(stages(), ['producer', 'execution_input', 'writeback'])
        for name, value, stage in [(valid[0], 0, 'producer'), (execute + '.pdest', 39, 'execution_input'),
                                   (execute + '.robIdx.flag', 1, 'execution_input'),
                                   (writeback + '.data', 0x40, 'writeback'), (valid[2], 0, 'writeback')]:
            old = signals[name]
            signals[name] = (old[0], value)
            self.assertNotIn(stage, stages())
            signals[name] = old
        transaction['paired_commit_data'] = False
        self.assertEqual(stages(), [])
        transaction.update(paired_commit_data=True, tick=145)
        self.assertEqual(stages(), [])
        transaction['observations']['instr']['value'] = bin(0x8e033303)[2:]
        signals[producer + '.debug.instr'] = (1, 0x8e033303)
        self.assertEqual(stages(), ['producer', 'execution_input', 'writeback'])
        transaction['observations']['pc'] = dict(value=bin(0x80014004)[2:])
        signals[producer + '.debug.pc'] = (1, 0x80000114)
        self.assertNotIn('producer', stages())
        signals[producer + '.debug.pc'] = (1, 0x80014004)
        self.assertIn('producer', stages())
        # Reused slot retains its ROB index but changes instruction much later.
        for key in list(signals):
            if (key.startswith(producer) and not key.endswith('robIdx.value')) or key == valid[0]:
                signals[key] = (110, signals[key][1])
        self.assertIn('producer', stages())

    def test_invalid_cycle_is_not_valid_commit(self):
        self.events[0]['value'] = '0'
        self.assertFalse(ai_adapter.review_evidence(self.action, self.records)['complete'])

    def test_write_enable_can_identify_writeback_with_held_destination_only(self):
        events = [dict(signal='TOP.wb.wen', tick=10, value='1'),
                  dict(signal='TOP.wb.pdest', tick=8, value='001')]
        record = dict(id='E3', result=dict(events=events, window=dict(start=7, end=11), reached_window_end=True))
        self.records.append(record)
        writeback = self.action['links'][2]
        writeback['observations'] = [dict(event, evidence_id='E3') for event in events]
        self.assertTrue(ai_adapter.review_evidence(self.action, self.records)['complete'])
        events.append(dict(signal='TOP.wb.pdest', tick=9, value='010'))
        self.assertFalse(ai_adapter.review_evidence(self.action, self.records)['complete'])

    def test_clock_alone_is_not_a_numeric_transaction_read(self):
        records = [dict(result=dict(events=[dict(signal='TOP.clock', tick=10, value='1')]))]
        self.assertFalse(ai_adapter.mandatory_reads(records, False, True)['complete'])

    def test_known_gap_keeps_assessment_incomplete(self):
        self.action['unresolved'] = ['尚未追踪额外寄存器差异']
        review = ai_adapter.review_evidence(self.action, self.records)
        self.assertFalse(ai_adapter.assess_evidence(self.records, review, True)['causal_chain_complete'])

    def test_every_differing_register_requires_its_own_chain(self):
        for link in self.action['links']:
            link['register'] = 's1'
        review = ai_adapter.review_evidence(self.action, self.records, ['s1', 's5'])
        self.assertFalse(review['complete'])
        self.assertTrue(any('s5/commit' in gap for gap in review['gaps']))

    def test_catalog_and_filename_hits_do_not_count_as_inspected(self):
        records = [dict(id='E1', result=dict(inventory=[dict(name='TOP.result')])),
                   dict(id='E2', result=dict(source_identity=ai_adapter.MATCHED,
                        matches=[dict(text='[filename match]')]))]
        result = ai_adapter.assess_evidence(records, required=True)
        self.assertFalse(result['waveform_inspected'])
        self.assertFalse(result['matched_source_inspected'])
        self.assertFalse(result['causal_chain_complete'])

    def test_initial_values_count_as_actual_observations(self):
        self.records[0]['result'] = dict(initial=self.events)
        self.assertTrue(ai_adapter.assess_evidence(self.records)['waveform_inspected'])

    def test_unknown_values_and_catalog_results_do_not_satisfy_numeric_reads(self):
        for result in [dict(events=[dict(signal='TOP.result', tick=1, value='xxxx')]),
                       dict(catalog=True, events=self.events)]:
            self.assertFalse(ai_adapter.mandatory_reads([dict(result=result)], False, True)['complete'])

    def test_missing_stage_or_unmatched_source_is_not_complete(self):
        self.action['links'].pop(0)
        self.assertFalse(ai_adapter.review_evidence(self.action, self.records)['complete'])
        self.records[1]['result']['source_identity'] = 'unverified'
        self.assertFalse(ai_adapter.assess_evidence(self.records)['matched_source_inspected'])

    def test_mandatory_reads_distinguish_body_values_and_inventory(self):
        result = ai_adapter.mandatory_reads([], source_required=True, waveform_required=True)
        self.assertFalse(result['complete'])
        self.assertEqual(len(result['missing']), 2)
        self.assertTrue(ai_adapter.mandatory_reads(self.records, True, True)['complete'])
        self.assertTrue(ai_adapter.mandatory_reads(self.records[1:], True, False)['complete'])
        self.assertFalse(ai_adapter.mandatory_reads(self.records[1:], True, True)['complete'])
        self.assertFalse(ai_adapter.mandatory_reads([dict(result=dict(source_identity=ai_adapter.MATCHED,
            matches=[dict(text='filename')], inventory=[dict(name='TOP.result')]))], True, True)['complete'])
