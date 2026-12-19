import copy
import os
from pathlib import Path
import platform
import shutil
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import regression


class SimulationThreadTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='sting-threads-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.config = regression.load_config(ROOT / 'config.json')
        self.config['simulation'] = dict(backend='verilator', threads=8)
        self.config['paths']['scratch'] = str(self.root)
        self.config['paths']['emu'] = str(self.root / 'emu')
        self.config['resources'].update(memory_gib_per_test=1, memory_reserve_gib=0,
                                        minimum_disk_free_gib=0, numa=False)
        self.group = dict(path='/fake', values={'cpu.max': 'max 100000', 'memory.max': '',
                          'cpuset.cpus.effective': '0-63', 'cpuset.mems.effective': '0-1'})
        self.busy = dict.fromkeys(range(64), 0)
        self.available_kib = 100000000
        self.node_info = {}

    def fake_read(self, path, default=''):
        path = str(path)
        if path == '/proc/meminfo':
            return f'MemAvailable: {self.available_kib} kB'
        if path in self.node_info:
            return self.node_info[path]
        if path.endswith('/physical_package_id'):
            return '0'
        if path.endswith('/core_id'):
            return str(int(path.split('/cpu')[-1].split('/')[0]) % 32)
        return default

    def fake_nodes(self, path, pattern):
        cpu = int(str(path).rsplit('cpu', 1)[1])
        return [Path('node' + str((cpu % 32) // 16))]

    def admit(self, active=()):
        with patch.object(regression, 'cgroup_snapshot', return_value=[self.group]), \
                patch.object(regression.os, 'sched_getaffinity', return_value=set(range(64))), \
                patch.object(regression, 'utilization', return_value=self.busy), \
                patch.object(regression, 'read', side_effect=self.fake_read), \
                patch.object(Path, 'glob', autospec=True, side_effect=self.fake_nodes):
            return regression.admit(self.config, active=active)

    def test_groups_are_same_numa_unique_physical_and_active_reserved(self):
        slots = self.admit()['slots']
        self.assertEqual(len(slots), 4)
        self.assertEqual([slot['node'] for slot in slots], [0, 1, 0, 1])
        physical = set()
        for slot in slots:
            self.assertEqual(len(slot['cpus']), 8)
            self.assertEqual({(cpu % 32) // 16 for cpu in slot['cpus']}, {slot['node']})
            keys = {(core['socket'], core['core']) for core in slot['cores']}
            self.assertTrue(physical.isdisjoint(keys))
            physical.update(keys)
        more = self.admit(active=slots[:2])['slots']
        self.assertEqual(len(more), 2)
        self.assertTrue({cpu % 32 for slot in slots[:2] for cpu in slot['cpus']}.isdisjoint(
            {cpu % 32 for slot in more for cpu in slot['cpus']}))
        with self.assertRaisesRegex(regression.ResourceBusy, 'same_numa_groups=0'):
            self.admit(active=slots)

    def test_busy_smt_and_fragmented_numa_do_not_form_groups(self):
        self.busy[32] = 0.8
        slots = self.admit()['slots']
        self.assertEqual(len(slots), 3)
        self.assertNotIn(0, [cpu % 32 for slot in slots for cpu in slot['cpus']])
        self.config['simulation']['threads'] = 17
        with self.assertRaisesRegex(regression.ResourceBusy, 'same_numa_groups=0'):
            self.admit()

    def test_quota_and_memory_are_per_emu_not_per_core(self):
        self.group['values']['cpu.max'] = '1600000 100000'
        self.assertEqual(len(self.admit()['slots']), 2)
        self.group['values']['cpu.max'] = '800000 100000'
        self.assertEqual(len(self.admit()['slots']), 1)
        self.group['values']['cpu.max'] = 'max 100000'
        self.available_kib = 2 * 1024 * 1024
        self.assertEqual(len(self.admit()['slots']), 2)

    def test_mixed_replay_and_test_reservations_share_numa_and_global_capacity(self):
        self.cached_node_memory()
        self.config['simulation'] = dict(backend='gsim', threads=1)
        replay = self.admit()['slots'][0]
        self.config['resources']['memory_gib_per_test'] = 2
        available = self.admit(active=[replay])
        self.assertEqual(available['reserved_active_gib'], 16)
        self.assertEqual(sum(s['node'] == replay['node'] for s in available['slots']), 6)
        self.available_kib = 20 * 1024 ** 2
        self.assertEqual(len(self.admit(active=[replay])['slots']), 2)
        self.config['resources']['memory_gib_per_test'] = 16
        self.assertEqual(len(self.admit(active=available['slots'][:2])['slots']), 1)
        with self.assertRaisesRegex(RuntimeError, 'memory_slots=0'):
            self.admit(active=available['slots'][:3])

    def test_thread_and_backend_validation(self):
        for value in [0, -1, True, 1.5, '8']:
            config = copy.deepcopy(self.config)
            config['simulation']['threads'] = value
            with self.assertRaises(ValueError):
                regression.validate(config)
        self.config['simulation']['backend'] = 'unknown'
        with self.assertRaises(ValueError):
            regression.validate(self.config)
        self.config['simulation']['backend'] = 'gsim'
        with self.assertRaises(ValueError):
            regression.validate(self.config)
        self.config['simulation']['threads'] = 1
        regression.validate(self.config)

    def cached_node_memory(self):
        self.config['resources']['memory_gib_per_test'] = 16
        for node in [0, 1]:
            self.node_info[f'/sys/devices/system/node/node{node}/meminfo'] = (
                f'Node {node} MemTotal: {128 * 1024 ** 2} kB\n'
                f'Node {node} MemFree: {3 * 1024 ** 2} kB\n'
                f'Node {node} Inactive(file): {40 * 1024 ** 2} kB\n'
                f'Node {node} SReclaimable: {10 * 1024 ** 2} kB\n')

    def test_numa_cache_reclaim_allows_replay_without_disabling_binding(self):
        self.cached_node_memory()
        snapshot = self.admit()
        self.assertEqual(len(snapshot['slots']), 2)
        self.assertEqual({slot['node'] for slot in snapshot['slots']}, {0, 1})
        self.assertEqual(snapshot['numa_memory_estimates'][0]['bytes'], 28 * regression.GIB)
        self.assertEqual(snapshot['numa_memory_blocked_groups'], 2)

    def test_numa_memory_estimate_does_not_override_cgroup_memory(self):
        self.cached_node_memory()
        self.group['values'].update({'memory.max': str(30 * regression.GIB),
                                     'memory.current': str(10 * regression.GIB)})
        self.assertEqual(len(self.admit()['slots']), 1)

    def test_numa_memory_estimate_respects_allowed_nodes(self):
        self.cached_node_memory()
        self.group['values']['cpuset.mems.effective'] = '1'
        slots = self.admit()['slots']
        self.assertEqual(len(slots), 1)
        self.assertEqual(slots[0]['node'], 1)

    def test_truly_low_numa_memory_is_rejected_with_explanation(self):
        self.cached_node_memory()
        for node in [0, 1]:
            self.node_info[f'/sys/devices/system/node/node{node}/meminfo'] = (
                f'Node {node} MemFree: {3 * 1024 ** 2} kB\n')
        with self.assertRaisesRegex(RuntimeError, 'numa_memory_blocked_groups=4'):
            self.admit()

    def test_auto_config_export_does_not_require_local_artifacts(self):
        self.config['simulation']['threads'] = 'auto'
        regression.validate(self.config)
        self.assertEqual(self.config['simulation']['threads'], 'auto')
        with self.assertRaises(FileNotFoundError):
            regression.resolve_simulation(self.config)

    def compiled_fixture(self, threads=8, stripped=False):
        if platform.machine() != 'x86_64' or not shutil.which('c++') or not shutil.which('objdump'):
            self.skipTest('requires x86-64 C++ compiler and objdump')
        source = self.root / 'fixture.cpp'
        source.write_text('class VSimTop { public: unsigned threads() const; };\n'
                          f'__attribute__((noinline)) unsigned VSimTop::threads() const {{ return {threads}; }}\n'
                          'int main() { return 99; }\n')
        emu = Path(self.config['paths']['emu'])
        command = ['c++', '-O2', str(source), '-o', str(emu)]
        if stripped:
            command.append('-s')
        subprocess.run(command, check=True, capture_output=True)
        source.unlink()
        return emu

    def test_binary_auto_resolution_and_explicit_thread_mismatch(self):
        self.compiled_fixture()
        self.config['simulation']['threads'] = 'auto'
        self.assertTrue(regression.verify_simulation(self.config)['build_verified'])
        self.assertEqual(self.config['simulation']['threads'], 8)
        self.config['simulation']['threads'] = 1
        with self.assertRaisesRegex(RuntimeError, 'EMU has 8 simulation threads'):
            regression.verify_simulation(self.config)

    def test_gsim_rejects_verilator_even_with_matching_commit(self):
        emu = self.compiled_fixture()
        self.config['simulation'] = dict(backend='gsim', threads=1)
        with emu.open('ab') as target:
            target.write(f"Commit SHA is: {self.config['dut']['commit'][:10]}, dirty: 0".encode())
        with self.assertRaisesRegex(RuntimeError, 'sealed simulation.build_profile'):
            regression.check_binary(self.config)
        with self.assertRaisesRegex(RuntimeError, 'Verilator'):
            regression.check_binary(self.config, gsim_profile=dict(backend='gsim'))
        with self.assertRaisesRegex(RuntimeError, 'Verilator'):
            regression.verify_simulation(self.config)

    @unittest.skipUnless(shutil.which('c++') and shutil.which('nm'), 'requires c++ and nm')
    def test_gsim_requires_native_implementation_symbol(self):
        self.config['simulation'] = dict(backend='gsim', threads=1)
        source = self.root / 'gsim.cpp'
        for name in ['GsimSim', 'Other']:
            source.write_text(f'class {name} {{public: void single_cycle();}}; '
                              f'void {name}::single_cycle() {{}} int main(){{}}')
            subprocess.run(['c++', str(source), '-o', self.config['paths']['emu']], check=True)
            if name == 'GsimSim':
                self.assertTrue(regression.verify_simulation(self.config)['build_verified'])
            else:
                with self.assertRaisesRegex(RuntimeError, 'missing native'):
                    regression.verify_simulation(self.config)

    def test_copied_and_symlinked_binary_without_generated_sources(self):
        emu = self.compiled_fixture(threads=4)
        copied = self.root / 'copied'
        shutil.copyfile(emu, copied)
        linked = self.root / 'linked'
        linked.symlink_to(copied)
        emu.unlink()
        self.assertEqual(regression.inspect_binary(linked)['threads'], 4)

    def test_replaced_binary_rejected_against_frozen_threads(self):
        self.compiled_fixture(threads=8)
        self.config['simulation']['threads'] = 'auto'
        regression.resolve_simulation(self.config)
        self.compiled_fixture(threads=2)
        with self.assertRaisesRegex(RuntimeError, 'EMU has 2 simulation threads'):
            regression.verify_simulation(self.config)

    def test_stripped_binary_fails_auto_detection(self):
        self.compiled_fixture(stripped=True)
        self.config['simulation']['threads'] = 'auto'
        with self.assertRaisesRegex(RuntimeError, 'no VSimTop::threads'):
            regression.resolve_simulation(self.config)

    def test_unrecognized_binary_never_guesses_in_auto_mode(self):
        Path(self.config['paths']['emu']).write_bytes(b'mock binary')
        self.config['simulation']['threads'] = 'auto'
        with self.assertRaisesRegex(RuntimeError, 'x86-64'):
            regression.resolve_simulation(self.config)
        self.config.pop('simulation')
        self.assertFalse(regression.verify_simulation(self.config)['build_verified'])

    def test_unrecognized_instructions_or_no_return_are_rejected(self):
        header = f'0000000000001000 <{regression.MODEL_THREADS_SYMBOL}>:\n'
        for body in ['1000: mov $0x8,%eax\n1005: call 2000\n100a: ret\n',
                     '1000: mov $0x8,%eax\n', '1000: ret\n']:
            with self.assertRaises(RuntimeError):
                regression.parse_threads(header + body)
        self.assertEqual(regression.parse_threads(header +
            '1000: endbr64\n1004: mov $0x8,%eax\n1009: ret\n'), 8)

    def test_missing_objdump_and_timeout_report_detection_failure(self):
        emu = self.compiled_fixture()
        for error in [FileNotFoundError('objdump'), subprocess.TimeoutExpired('objdump', 15)]:
            with patch.object(regression.subprocess, 'run', side_effect=error):
                with self.assertRaisesRegex(RuntimeError, 'cannot inspect EMU'):
                    regression.inspect_binary(emu)

    def test_mock_child_inherits_complete_cpu_group(self):
        cpus = sorted(os.sched_getaffinity(0))[:2]
        if len(cpus) < 2:
            self.skipTest('requires two available CPUs')
        config = copy.deepcopy(self.config)
        config['resources']['monitor_interval_seconds'] = 0.01
        config['execution']['timeout_seconds'] = 3
        config['staging'].update(retain_pass_telemetry=False, retain_failure_telemetry=False)
        code = ('import os; '
                f'assert os.sched_getaffinity(0) == {set(cpus)!r}; '
                "print('HIT GOOD TRAP')")
        with regression.bound_cpu(cpus):
            result = regression.execute([sys.executable, '-c', code], self.root, dict(os.environ),
                                        cpus, config, self.root / 'mock.log', 'mock-threads')
        self.assertEqual(result['status'], 'pass')

    def test_cgroup_quota_scales_with_group(self):
        with tempfile.TemporaryDirectory(dir=self.root) as directory:
            group = regression.CaseCgroup(self.config['resources'], 'mock', cpu_count=8)
            group.path = Path(directory) / 'case'
            group.__enter__()
            self.assertEqual((group.path / 'cpu.max').read_text(), '800000 100000')
            for path in group.path.iterdir():
                path.unlink()
            group.__exit__()


class NumaMemoryTests(unittest.TestCase):
    def estimate(self, **fields):
        text = '\n'.join(f'Node 0 {key}: {value} kB' for key, value in fields.items())
        with patch.object(regression, 'read', return_value=text):
            return regression.numa_memory_available(0)

    def test_explicit_node_available_is_preferred(self):
        result = self.estimate(MemAvailable=800, MemFree=10, MemTotal=1000, SReclaimable=500)
        self.assertEqual(result['bytes'], 800 * 1024)
        self.assertEqual(result['basis'], 'node MemAvailable')

    def test_clean_cache_and_slab_are_discounted_not_double_counted(self):
        result = self.estimate(**{'MemFree': 10, 'Active(file)': 100, 'Inactive(file)': 200,
                                  'SReclaimable': 100, 'Cached': 9000, 'Slab': 9000})
        self.assertEqual(result['bytes'], 210 * 1024)

    def test_dirty_and_writeback_pages_are_not_counted_as_clean_cache(self):
        result = self.estimate(**{'MemFree': 10, 'Inactive(file)': 100,
                                  'Dirty': 60, 'Writeback': 50, 'SReclaimable': 20})
        self.assertEqual(result['bytes'], 20 * 1024)

    def test_anonymous_and_unreclaimable_memory_do_not_inflate_budget(self):
        result = self.estimate(MemFree=10, AnonPages=9000, SUnreclaim=9000, Cached=9000)
        self.assertEqual(result['bytes'], 10 * 1024)

    def test_estimate_cannot_exceed_total_node_memory(self):
        result = self.estimate(MemTotal=100, MemFree=50, SReclaimable=1000)
        self.assertEqual(result['bytes'], 100 * 1024)

    def test_missing_node_metrics_are_explicit(self):
        self.assertIsNone(self.estimate())


if __name__ == '__main__':
    unittest.main()
