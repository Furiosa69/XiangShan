"""STING workload selection, execution and scheduling."""
import argparse
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, as_completed, wait
import contextlib
import copy
import errno
import fcntl
import hashlib
import json
import math
import mmap
import os
from pathlib import Path
import random
import re
import selectors
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

import ai_adapter


# Simulator identification and GSIM preflight
# -------------------------------------------

MODEL_THREADS_SYMBOL = '_ZNK7VSimTop7threadsEv'


def parse_threads(disassembly):
    header = re.search(r'^[0-9a-f]+ <' + MODEL_THREADS_SYMBOL + r'>:\s*$', disassembly, re.MULTILINE)
    if not header:
        raise RuntimeError('EMU has no VSimTop::threads() symbol (stripped or unsupported model)')
    body = disassembly[header.end():]
    body = re.split(r'^\s*[0-9a-f]+ <[^>]+>:', body, maxsplit=1, flags=re.MULTILINE)[0]
    instructions = re.findall(r'^\s*[0-9a-f]+:\s+([^\n]+)', body, re.MULTILINE)
    threads = None
    for instruction in instructions:
        instruction = instruction.split('#', 1)[0].strip()
        if re.fullmatch(r'endbr64|(?:data16\s+|cs\s+)*nop\w*(?:\s+.*)?', instruction):
            continue
        match = re.fullmatch(r'mov\s+\$(0x[0-9a-f]+|[0-9]+),\s*%eax', instruction)
        if match and threads is None:
            threads = int(match.group(1), 0)
            continue
        if instruction in ['ret', 'retq'] and threads is not None and threads > 0:
            return threads
        raise RuntimeError('unsupported VSimTop::threads() machine code; refusing to guess thread count')
    raise RuntimeError('incomplete VSimTop::threads() machine code; refusing to guess thread count')


def inspect_binary(emu):
    path = Path(emu).resolve(strict=True)
    with path.open('rb') as source:
        header = source.read(20)
    if header[:6] != b'\x7fELF\x02\x01' or header[18:20] != b'\x3e\x00':
        raise RuntimeError('automatic EMU thread detection currently requires an x86-64 little-endian ELF')
    try:
        result = subprocess.run(['objdump', '-d', '--no-show-raw-insn',
                                 f'--disassemble={MODEL_THREADS_SYMBOL}', str(path)],
                                check=True, capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError(f'cannot inspect EMU thread count with objdump: {error}') from error
    return dict(threads=parse_threads(result.stdout), detection='binary:VSimTop::threads()')


def resolve_simulation(config, resolve_auto=True):
    settings = config.setdefault('simulation', {})
    backend = settings.setdefault('backend', 'verilator')
    if backend not in ['verilator', 'gsim']:
        raise ValueError('simulation.backend must be verilator or gsim')
    threads = settings.setdefault('threads', 1)
    if threads == 'auto':
        if not resolve_auto:
            return settings
        if backend != 'verilator':
            raise ValueError('automatic binary thread detection supports Verilator; set GSIM threads=1')
        threads = inspect_binary(config['paths']['emu'])['threads']
    if type(threads) is not int or threads < 1:
        raise ValueError('simulation.threads must be a positive integer or auto')
    if backend == 'gsim' and threads != 1:
        raise ValueError('GSIM requires simulation.threads=1')
    settings['threads'] = threads
    return settings


def verify_gsim_binary(emu):
    """Require the native DiffTest implementation, even if the DUT commit matches."""
    try:
        symbols = subprocess.run(['nm', '--defined-only', '-P', str(Path(emu).resolve(strict=True))],
                                 capture_output=True, check=True, timeout=30).stdout
    except (OSError, subprocess.SubprocessError) as error:
        raise RuntimeError('cannot verify GSIM EMU symbols with nm') from error
    if MODEL_THREADS_SYMBOL.encode() in symbols or b'VSimTop' in symbols:
        raise RuntimeError('Verilator EMU cannot be used as GSIM')
    if not re.search(rb'(?m)^_ZN7GsimSim12single_cycleE\S* [TtWw] ', symbols):
        raise RuntimeError('missing native GsimSim::single_cycle symbol, cannot verify GSIM EMU')


def verify_simulation(config):
    settings = resolve_simulation(config)
    if settings['backend'] == 'gsim':
        verify_gsim_binary(config['paths']['emu'])
        return dict(settings, build_verified=True, detection='binary:GsimSim::single_cycle')
    try:
        detected = inspect_binary(config['paths']['emu'])
    except RuntimeError:
        if settings['threads'] != 1:
            raise
        return dict(settings, build_verified=False, detection='legacy explicit configuration')
    if detected['threads'] != settings['threads']:
        raise RuntimeError(f'EMU has {detected["threads"]} simulation threads, '
                           f'configuration requests {settings["threads"]}; use auto or correct the configuration')
    return dict(settings, build_verified=True, detection=detected['detection'])


GSIM_FST_PROBE = """FIRRTL version 7.0.0
circuit StingCheck :
  module StingCheck :
    input clock : Clock
    input in : UInt<1>
    output out : UInt<1>
    reg r : UInt<1>, clock
    connect r, in
    connect out, r
"""


def restore_gsim_include(binary):
    # Some installations retain a temporary build path in the emitter. Only fill
    # a missing path in a newly created directory, never replace existing files.
    installed = binary.parent.parent / 'include'
    if not (installed / 'gsimFst.h').is_file():
        return False
    paths = set(re.findall(rb'\x00(/tmp/tmp\.[a-zA-Z0-9]{10})/include\x00', binary.read_bytes()))
    if len(paths) != 1:
        return False
    directory = Path(paths.pop().decode('ascii'))
    try:
        directory.mkdir(mode=0o755)
    except FileExistsError:
        return False
    (directory / 'include').symlink_to(installed, target_is_directory=True)
    directory.chmod(0o755)
    print(f'[GSIM] 已将失效的临时 include 路径 {directory}/include 指向已安装的 {installed}', flush=True)
    return True


def preflight_gsim_fst():
    """Check native FST emission on a tiny circuit before elaborating DefaultConfig."""
    executable = shutil.which(os.environ.get('GSIM_BIN', 'gsim'))
    if not executable:
        raise RuntimeError('GSIM compiler not found, check GSIM_BIN or PATH')
    binary = Path(executable).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='sting-gsim-check-') as tmp:
        root = Path(tmp)
        source = root / 'StingCheck.fir'
        source.write_text(GSIM_FST_PROBE)
        for attempt in range(2):
            result = subprocess.run([str(binary), '--trace-fst', '--dir', tmp, str(source)],
                                    cwd=tmp, capture_output=True, timeout=30)
            if result.returncode == 0 and (root / 'StingCheck0.cpp').is_file():
                installed = binary.parent.parent / 'include/gsimFst.h'
                emitted = root / 'gsimFst.h'
                if installed.is_file() and not emitted.is_file():
                    raise RuntimeError('GSIM native FST probe did not emit the installed gsimFst.h')
                if installed.is_file() and installed.read_bytes() != emitted.read_bytes():
                    raise RuntimeError('GSIM generated FST header differs from the installed gsimFst.h')
                return
            output = (result.stdout + result.stderr).decode(errors='replace')
            if attempt == 0 and 'copySupportFile' in output and 'in.is_open()' in output and restore_gsim_include(binary):
                continue
            raise RuntimeError('GSIM native FST probe failed. Verify GSIM_INCLUDE_PATH and gsimFst.h. ' +
                               output[-600:])


def inspect_arguments(parser):
    parser.add_argument('--emu', required=True)


def inspect_command(arguments):
    print(json.dumps(inspect_binary(arguments.emu), ensure_ascii=False))


# Host resources, NUMA placement and process accounting
# -----------------------------------------------------

GIB = 1024 ** 3


def read(path, default=''):
    try:
        return Path(path).read_text().strip()
    except (FileNotFoundError, ProcessLookupError):
        return default


def cpu_set(text):
    result = set()
    for part in text.split(','):
        if not part:
            continue
        bounds = part.split('-')
        result.update(range(int(bounds[0]), int(bounds[-1]) + 1))
    return result


def cgroup_snapshot():
    relative = next(line.split('::', 1)[1] for line in read('/proc/self/cgroup').splitlines()
                    if line.startswith('0::'))
    root = Path('/sys/fs/cgroup')
    current = root / relative.lstrip('/')
    result = []
    while True:
        result.append(dict(path=str(current), writable=os.access(current, os.W_OK),
                           values={name: read(current / name) for name in
                                   ['cpu.max', 'memory.max', 'memory.current', 'cpuset.cpus.effective',
                                    'cpuset.mems.effective', 'cgroup.controllers']}))
        if current == root:
            break
        current = current.parent
    return result


def cpu_times():
    result = {}
    for line in read('/proc/stat').splitlines():
        fields = line.split()
        if fields[0].startswith('cpu') and fields[0][3:].isdigit():
            values = list(map(int, fields[1:9]))
            result[int(fields[0][3:])] = (sum(values), values[3] + values[4])
    return result


def utilization(interval):
    before = cpu_times()
    time.sleep(interval)
    after = cpu_times()
    return {cpu: max(0, min(1, 1 - (after[cpu][1] - idle) / max(1, after[cpu][0] - total)))
            for cpu, (total, idle) in before.items() if cpu in after}


def filesystem_type(path):
    return subprocess.check_output(['findmnt', '-n', '-T', str(path), '-o', 'FSTYPE'], text=True).strip()


def local_scratch(root, minimum_free_gib):
    root = Path(root).resolve()
    ancestor = root
    while not ancestor.exists():
        ancestor = ancestor.parent
    kind = filesystem_type(ancestor)
    if kind.startswith(('nfs', 'cifs', 'smb', 'fuse')):
        raise RuntimeError(f'scratch must be on a local filesystem, got {kind}: {root}')
    if shutil.disk_usage(ancestor).free < minimum_free_gib * GIB:
        raise RuntimeError('insufficient local scratch space')
    root.mkdir(parents=True, exist_ok=True)
    return root


def numa_memory_available(node):
    text = read(f'/sys/devices/system/node/node{node}/meminfo')
    fields = {key: int(value) * 1024 for key, value in re.findall(
        r'(MemTotal|MemAvailable|MemFree|Active\(file\)|Inactive\(file\)|SReclaimable|Dirty|Writeback):\s+(\d+)\s+kB', text)}
    if 'MemAvailable' in fields:
        return dict(bytes=min(fields['MemAvailable'], fields.get('MemTotal', fields['MemAvailable'])),
                    basis='node MemAvailable', free_bytes=fields.get('MemFree'))
    if 'MemFree' not in fields:
        return None
    clean_file = max(0, fields.get('Active(file)', 0) + fields.get('Inactive(file)', 0) -
                     fields.get('Dirty', 0) - fields.get('Writeback', 0))
    reclaimable = clean_file + fields.get('SReclaimable', 0)
    estimate = fields['MemFree'] + reclaimable // 2
    return dict(bytes=min(estimate, fields.get('MemTotal', estimate)),
                basis='estimate: MemFree plus half clean file LRU and reclaimable slab',
                free_bytes=fields['MemFree'], clean_file_bytes=clean_file,
                reclaimable_slab_bytes=fields.get('SReclaimable', 0))


class ResourceBusy(RuntimeError):
    """No CPU/NUMA or memory slot is currently available."""


class DiskBusy(RuntimeError):
    """The local scratch space guard refused a reservation."""


def admit(config, active=(), requested=None):
    settings = config['resources']
    threads = resolve_simulation(config)['threads']
    scratch = Path(config['paths']['scratch'])
    if shutil.disk_usage(scratch).free < settings['minimum_disk_free_gib'] * GIB:
        raise DiskBusy('resource admission refused: insufficient local disk space')
    allowed = set(os.sched_getaffinity(0))
    groups = cgroup_snapshot()
    capacity = float(len(allowed))
    available = int(next(line.split()[1] for line in read('/proc/meminfo').splitlines()
                         if line.startswith('MemAvailable:'))) * 1024
    allowed_nodes = None
    for group in groups:
        values = group['values']
        if values['cpuset.cpus.effective']:
            allowed &= cpu_set(values['cpuset.cpus.effective'])
        if values['cpuset.mems.effective']:
            nodes = cpu_set(values['cpuset.mems.effective'])
            allowed_nodes = nodes if allowed_nodes is None else allowed_nodes & nodes
        quota = values['cpu.max'].split()
        if quota and quota[0] != 'max':
            capacity = min(capacity, int(quota[0]) / int(quota[1]))
        if values['memory.max'] and values['memory.max'] != 'max':
            available = min(available, max(0, int(values['memory.max']) - int(values['memory.current'])))
    busy = utilization(settings['sample_seconds'])
    physical = {}
    all_physical = {}
    for cpu in sorted(busy):
        directory = Path(f'/sys/devices/system/cpu/cpu{cpu}')
        key = (read(directory / 'topology/physical_package_id'), read(directory / 'topology/core_id'))
        all_physical.setdefault(key, []).append(cpu)
        if cpu not in allowed:
            continue
        nodes = list(directory.glob('node[0-9]*'))
        node = int(nodes[0].name[4:]) if nodes else 0
        if allowed_nodes is not None and node not in allowed_nodes:
            continue
        physical.setdefault(key, []).append((cpu, node))
    candidates = []
    occupied = {(core['socket'], core['core']) for slot in active for core in slot.get('cores', [slot])}
    for key, siblings in physical.items():
        if key in occupied:
            continue
        if max(busy[cpu] for cpu in all_physical[key]) > settings['idle_core_max_utilization']:
            continue
        cpu, node = min(siblings, key=lambda item: (busy[item[0]], item[0]))
        candidates.append(dict(cpu=cpu, node=node, socket=key[0], core=key[1]))
    candidates.sort(key=lambda item: (busy[item['cpu']], item['node'], item['cpu']))
    idle_physical_cores = len(candidates)
    by_node = {}
    for candidate in candidates:
        by_node.setdefault(candidate['node'], []).append(candidate)
    candidates = []
    for node_cores in by_node.values():
        for offset in range(0, len(node_cores) - threads + 1, threads):
            cores = node_cores[offset:offset + threads]
            candidates.append(dict(cores[0], cpus=[core['cpu'] for core in cores], cores=cores))
    # Tests and trace replays share physical cores but reserve different amounts of memory.
    per_slot = settings['memory_gib_per_test']
    node_counts, reserved = {}, {}
    for slot in active:
        node = slot['node']
        node_counts[node] = node_counts.get(node, 0) + 1
        reserved[node] = reserved.get(node, 0) + slot.get('reservation_gib', per_slot)
    active_memory = sum(reserved.values())
    ordered = []
    node_memory = {}
    memory_blocked = 0
    while candidates:
        if settings.get('numa_policy', 'spread') == 'spread':
            candidate = min(candidates, key=lambda item: (node_counts.get(item['node'], 0),
                                                          busy[item['cpu']], item['node'], item['cpu']))
        else:
            candidate = min(candidates, key=lambda item: (item['node'], busy[item['cpu']], item['cpu']))
        candidates.remove(candidate)
        node = candidate['node']
        if node not in node_memory:
            node_memory[node] = numa_memory_available(node)
        node_budget = node_memory[node]
        required = reserved.get(node, 0) + per_slot
        if node_budget is not None and min(available, node_budget['bytes']) < required * GIB:
            memory_blocked += 1
            continue
        reserved[node] = required
        candidate['reservation_gib'] = per_slot
        ordered.append(candidate)
        node_counts[node] = node_counts.get(node, 0) + 1
    candidates = ordered
    ceiling = min(len(allowed), capacity)
    used = sum(busy.get(cpu, 1) for cpu in allowed)
    reserved_cpu = sum(max(0, 1 - busy.get(cpu, 0)) for slot in active
                       for cpu in slot.get('cpus', [slot['cpu']]))
    cpu_slots = max(0, math.floor((ceiling - used - reserved_cpu) / threads))
    memory_slots = max(0, math.floor((available / GIB - settings['memory_reserve_gib'] - active_memory) / per_slot))
    count = min(len(candidates), cpu_slots, memory_slots)
    if requested is not None:
        count = min(count, requested)
    snapshot = dict(time=time.time(), allowed_cpus=sorted(allowed), effective_cpu_capacity=capacity,
                    busy_logical_equivalents=used, cpu_ceiling=ceiling, memory_available_bytes=available,
                    cgroups=groups, load_average=os.getloadavg(), slots=candidates[:count],
                    memory_gib_per_test=settings['memory_gib_per_test'],
                    reserved_active_gib=active_memory, reserved_active_slots=len(active),
                    numa_policy=settings.get('numa_policy', 'spread'),
                    reserved_cpu_equivalents=reserved_cpu,
                    memory_measurement='sampled process-tree RSS; not a hard limit without delegated cgroup')
    snapshot.update(threads_per_emu=threads, idle_physical_cores=idle_physical_cores,
                    same_numa_groups=len(candidates), cpu_slots=cpu_slots, memory_slots=memory_slots,
                    numa_memory_estimates=node_memory, numa_memory_blocked_groups=memory_blocked,
                    cpu_budget_remaining=max(0, ceiling - used - reserved_cpu))
    if settings['numa'] and not shutil.which('numactl'):
        raise RuntimeError('numactl is required')
    if not count:
        raise ResourceBusy('resource admission refused: '
                           f'threads_per_emu={threads}, idle_physical_cores={idle_physical_cores}, '
                           f'same_numa_groups={len(candidates)}, cpu_slots={cpu_slots}, '
                           f'memory_slots={memory_slots}, cpu_budget_remaining='
                           f'{snapshot["cpu_budget_remaining"]:.2f}, numa_memory_blocked_groups={memory_blocked}, '
                           f'numa_available_gib={ {node: round(item["bytes"] / GIB, 2) for node, item in node_memory.items() if item} }')
    return snapshot


@contextlib.contextmanager
def bound_cpu(cpu):
    previous = os.sched_getaffinity(0)
    os.sched_setaffinity(0, {cpu} if isinstance(cpu, int) else set(cpu))
    try:
        yield
    finally:
        os.sched_setaffinity(0, previous)


class DiskBudget:
    def __init__(self, root, minimum_free_gib):
        self.root = Path(root)
        self.floor = minimum_free_gib * GIB
        self.reserved = 0
        self.lock = threading.Lock()

    def check(self, additional=0):
        free = shutil.disk_usage(self.root).free
        required = self.floor + additional
        if free < required:
            raise DiskBusy(f'disk guard: insufficient local scratch space, free={free / GIB:.2f} GiB, '
                           f'required={required / GIB:.2f} GiB')

    def capacity(self, per_case):
        with self.lock:
            return max(0, int((shutil.disk_usage(self.root).free - self.floor - self.reserved) // per_case))

    def reserve(self, amount):
        with self.lock:
            self.check(self.reserved + amount)
            self.reserved += amount

    def release(self, amount):
        with self.lock:
            self.reserved -= amount


def case_disk_bytes(config, entry):
    execution = config['execution']
    attempts = execution['retries'] + 1
    copied = entry['size'] if config.get('staging', {}).get('mode', 'copy') == 'copy' else 0
    if execution.get('crosscheck_diff') and execution.get('diff', True):
        # The original log stays on disk until the self-check finishes.
        attempts += 1
        copied = entry['size']
    return copied + int((2 * execution['max_decoded_mib'] +
                         attempts * (execution['max_log_mib'] + execution.get('max_telemetry_mib', 2)) + 1) * 1024 ** 2)


def cpu_seconds_tree(pid):
    total = 0
    pending = [pid]
    while pending:
        current = pending.pop()
        stat = read(f'/proc/{current}/stat')
        if stat:
            fields = stat.rsplit(')', 1)[1].split()
            total += int(fields[11]) + int(fields[12])
        pending.extend(int(child) for child in read(f'/proc/{current}/task/{current}/children').split())
    return total / os.sysconf('SC_CLK_TCK')


class HostLock:
    def __init__(self, scratch):
        self.path = Path(scratch) / '.sting-host.lock'

    def __enter__(self):
        self.handle = self.path.open('a')
        try:
            fcntl.flock(self.handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            self.handle.close()
            raise RuntimeError('another STING shard is using this host scratch root') from error
        return self

    def __exit__(self, *arguments):
        self.handle.close()


class CaseCgroup:
    def __init__(self, settings, name, cpu_count=1):
        self.path = None
        root = settings.get('cgroup_root')
        self.required = settings['require_cgroup']
        if root:
            parent = Path(root).resolve()
            if not str(parent).startswith('/sys/fs/cgroup/'):
                raise RuntimeError('cgroup_root must be a delegated cgroup v2 directory')
            self.path = parent / name
        elif self.required:
            raise RuntimeError('cgroup is required but no delegated cgroup_root is configured')
        self.memory_bytes = int(settings['memory_gib_per_test'] * GIB)
        self.cpu_count = cpu_count

    def __enter__(self):
        if self.path:
            self.path.mkdir()
            try:
                (self.path / 'memory.max').write_text(str(self.memory_bytes))
                (self.path / 'cpu.max').write_text(f'{100000 * self.cpu_count} 100000')
                (self.path / 'pids.max').write_text('128')
            except BaseException:
                self.path.rmdir()
                raise
        return self

    def attach(self, pid):
        if self.path:
            (self.path / 'cgroup.procs').write_text(str(pid))

    def __exit__(self, *arguments):
        if self.path:
            self.path.rmdir()


def rss_tree(pid):
    total = 0
    pending = [pid]
    while pending:
        current = pending.pop()
        status = read(f'/proc/{current}/status')
        for line in status.splitlines():
            if line.startswith('VmRSS:'):
                total += int(line.split()[1]) * 1024
        pending.extend(int(child) for child in read(f'/proc/{current}/task/{current}/children').split())
    return total


def write_snapshot(path, snapshot):
    Path(path).write_text(json.dumps(snapshot, indent=2) + '\n')


# ELF validation, decompression and conversion
# --------------------------------------------

class InputError(ValueError):
    pass


@contextlib.contextmanager
def decoded_elf(path, scratch, maximum, guard=None):
    path = Path(path)
    if not path.name.endswith('.zst'):
        if path.stat().st_size > maximum:
            raise InputError('ELF exceeds decoded size limit')
        yield path
        return
    with tempfile.TemporaryDirectory(prefix='decode-', dir=scratch) as directory:
        target = Path(directory) / 'input.elf'
        process = None
        try:
            if shutil.which('zstd'):
                process = subprocess.Popen(['zstd', '-dc', '--', str(path)], stdout=subprocess.PIPE,
                                           stderr=subprocess.DEVNULL)
                source = process.stdout
            else:
                try:
                    import zstandard
                except ImportError as error:
                    raise RuntimeError('ELF validation needs zstd CLI or Python zstandard') from error
                source = zstandard.ZstdDecompressor().stream_reader(path.open('rb'))
            with source, target.open('wb') as output:
                total = 0
                while chunk := source.read(65536):
                    total += len(chunk)
                    if total > maximum:
                        raise InputError('ELF exceeds decoded size limit')
                    if guard is not None:
                        guard(len(chunk))
                    output.write(chunk)
            if process is not None and process.wait() != 0:
                raise InputError('invalid or truncated Zstd stream')
            yield target
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.wait()


def elf_layout(path, base, memory_bytes):
    size = Path(path).stat().st_size
    with open(path, 'rb') as source:
        header = source.read(64)
        if len(header) != 64 or header[:7] != b'\x7fELF\x02\x01\x01':
            raise InputError('expected little-endian ELF64 version 1')
        fields = struct.unpack('<16sHHIQQQIHHHHHH', header)
        _, elf_type, machine, version, entry, offset, _, _, header_size, entry_size, count, *_ = fields
        if elf_type != 2 or machine != 243 or version != 1 or header_size != 64:
            raise InputError('expected executable RISC-V ELF64')
        if not count or entry_size != 56 or offset < 64 or offset + count * entry_size > size:
            raise InputError('invalid program header table')
        source.seek(offset)
        segments = []
        for _ in range(count):
            kind, flags, file_offset, virtual, physical, file_size, memory_size, alignment = struct.unpack(
                '<IIQQQQQQ', source.read(56))
            if kind != 1:
                continue
            if file_size > memory_size or file_offset + file_size > size:
                raise InputError('truncated segment or filesz exceeds memsz')
            if physical < base or physical + memory_size > base + memory_bytes:
                raise InputError('PT_LOAD outside configured physical memory')
            if alignment > 1 and (alignment & (alignment - 1) or virtual % alignment != file_offset % alignment):
                raise InputError('invalid PT_LOAD alignment')
            segments.append(dict(offset=file_offset, paddr=physical, vaddr=virtual,
                                 filesz=file_size, memsz=memory_size, flags=flags))
    if not segments:
        raise InputError('ELF has no PT_LOAD segments')
    occupied = sorted((segment['paddr'], segment['paddr'] + segment['memsz'])
                      for segment in segments if segment['memsz'])
    if any(left[1] > right[0] for left, right in zip(occupied, occupied[1:])):
        raise InputError('overlapping PT_LOAD memory ranges')
    if not any(segment['flags'] & 1 and segment['vaddr'] <= entry < segment['vaddr'] + segment['memsz']
               for segment in segments):
        raise InputError('entry is outside executable PT_LOAD segments')
    return dict(entry=entry, decoded_bytes=size, segments=segments)


def convert_elf(source, destination, base, memory_bytes):
    info = elf_layout(source, base, memory_bytes)
    destination = Path(destination)
    extent = max(segment['paddr'] + segment['memsz'] - base for segment in info['segments'])
    with open(source, 'rb') as image, destination.open('xb') as output:
        output.truncate(extent)
        for segment in info['segments']:
            image.seek(segment['offset'])
            output.seek(segment['paddr'] - base)
            remaining = segment['filesz']
            while remaining:
                chunk = image.read(min(65536, remaining))
                if not chunk:
                    raise InputError('truncated PT_LOAD')
                output.write(chunk)
                remaining -= len(chunk)
        output.flush()
        os.fsync(output.fileno())
    return info


# Run directories
# ---------------

def result_name(suffix):
    return name('result' + time.strftime('%Y%m%d-%H%M%S') + '-' + suffix)


def queue_directory(config, queue_name):
    output_name = config.get('queue', {}).get('output_name') or ('queue-' + name(queue_name))
    return Path(config['paths']['results']) / name(output_name)


def state_directory(directory):
    directory = Path(directory)
    hidden = directory / '.sting'
    return hidden if hidden.is_dir() else directory


def output_directory(directory):
    directory = Path(directory)
    return directory.parent if directory.name == '.sting' else directory


# Manifest, execution, reconciliation and diagnosis
# -------------------------------------------------

SCHEMA = 1
NAME = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$')
STOP = threading.Event()
CONTRACT = {
    'version': 'sting-debug-v1',
    'sections': list(ai_adapter.SECTIONS),
    'instructions': '按五部分顺序报告：错误现象、基于日志的AI初步推理、结合波形及匹配源码的深度分析、'
                    '修改建议、其它信息（用例身份、调查状态、可信度和缺失证据）。'
                    '无波形时第三部分明确限制，不编造证据。允许根因未定。仅由控制器在独立副本中验证明确的 sting-fix 候选。',
    'status': 'pending_human_review',
}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def digest(path):
    result = hashlib.sha256()
    with open(path, 'rb') as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()


def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=False) + '\n')
    temporary.replace(path)


DEBUG_AI_MODELS = (
    'gpt-6.3-astra', 'gpt-6.2-astra', 'gpt-6.2-sol', 'gpt-6.1-sol',
    'gpt-6-astra', 'gpt-5.6-sol', 'deepseek-flash',
)


def debug_ai():
    choice = os.environ.get('STING_DEBUG_AI', 'codex')
    if choice not in DEBUG_AI_MODELS and choice not in ('codex', 'deepseek'):
        raise ValueError('unsupported STING_DEBUG_AI, choose one of ' + ', '.join(DEBUG_AI_MODELS))
    return choice


def runner_config(path):
    """Only self-hosted stages load machine-specific overrides. Never load key material here."""
    config = load(path)
    local = Path(os.environ.get('STING_CI_CONFIG', '~/.config/sting/config.json')).expanduser()
    required = os.environ.get('STING_CI_CONFIG') or os.environ.get('STING_CI')
    overrides = load(local) if required or local.exists() else {}
    fields = {
        'ci': {'corpus', 'results', 'scratch', 'compiler_jobs', 'dramsim3_ini', 'gsim_reservation_gib'},
        'paths': {'emu', 'nemu'},
        'ai': {'base_url', 'model', 'deepseek_model'},
        'dut': {'commit', 'config'},
        'batch': {'calibration_summary', 'seconds_per_case', 'instructions_per_slot_second'},
        'deployment': {'pilot100_accepted'},
    }
    if not isinstance(overrides, dict) or set(overrides) - fields.keys():
        raise ValueError('unknown STING runner configuration section')
    for section, values in overrides.items():
        if not isinstance(values, dict) or set(values) - fields[section]:
            raise ValueError(f'unsupported runner setting in {section}')
        config[section].update(values)
    # Explicit model IDs take precedence over the two legacy runner aliases.
    ai = config['ai']
    aliases = {'codex': ai['model'], 'deepseek': ai.pop('deepseek_model', 'deepseek-flash')}
    choice = debug_ai()
    ai['model'] = aliases.get(choice, choice)
    if os.environ.get('STING_CI'):
        for key in ('corpus', 'results'):
            if not Path(overrides.get('ci', {}).get(key, '')).is_absolute():
                raise ValueError(f'configure absolute ci.{key} on each runner')
    return config


def diagnosis_key(ai):
    """Do not export a CI credential to the runner, compilers or simulators."""
    if not os.environ.get('STING_CI'):
        return os.environ.get(ai.get('api_key_env', 'SUB2API_API_KEY'), '')
    path = Path(os.environ.get('STING_API_KEY_FILE', '~/.config/sting/api-key')).expanduser()
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError('STING API key must be a private file owned by the diagnosis account')
        raw = source.read(8193)
    value = raw.strip()
    if not value or len(raw) > 8192 or any(byte <= 32 or byte >= 127 for byte in value):
        raise ValueError('invalid STING API key file')
    return value.decode('ascii')


def adapter_environment(ai):
    env = os.environ.copy()
    if os.environ.get('STING_CI'):
        for key in ('GH_TOKEN', 'GITHUB_TOKEN', 'STING_API_KEY_FILE', 'GITHUB_OUTPUT', 'GITHUB_STEP_SUMMARY'):
            env.pop(key, None)
        env['SUB2API_API_KEY'] = diagnosis_key(ai)
    return env


def load_config(path, *, ci_results=False):
    """Load an ordinary run config or explicitly select the pinned experiment."""
    experiment = str(path) == 'fault-injection'
    source = Path(__file__).with_name('config.json') if experiment else Path(path)
    default_source = Path(__file__).resolve().with_name('config.json')
    config = runner_config(source) if ci_results and source.resolve() == default_source else load(source)
    # Never freeze deployment details or inactive experiment pins into a run.
    deployment = config.pop('ci', None)
    overrides = config.pop('fault_injection_profile', None)
    if experiment:
        if not overrides or not overrides.get('dut', {}).get('fault_injection'):
            raise ValueError('missing fault injection profile')
        for key, values in overrides.items():
            config[key].update(values)
    if ci_results:
        results = (deployment or {}).get('results')
        if not isinstance(results, str) or not Path(results).is_absolute():
            raise ValueError('ci.results must be an absolute path')
        config['paths']['results'] = results
        for key in ('corpus', 'scratch'):
            if key in deployment:
                config['paths'][key] = deployment[key]
        if os.environ.get('STING_CI'):
            config['ai']['command'] = [sys.executable, str(Path(__file__).with_name('ai_adapter.py'))]
            config['ai']['api_key_env'] = 'SUB2API_API_KEY'
        config.setdefault('queue', {})['archive_failure_logs'] = True
        config.setdefault('execution', {})['crosscheck_diff'] = True
    return remove_legacy_limits(config)


def remove_legacy_limits(config):
    # Old sealed builds still contain concurrency settings. Drop them only
    # from the runtime copy, leaving the on-disk build and run records intact.
    for server in config.get('servers', []):
        server.pop('slots', None)
    config.get('resources', {}).pop('max_workers', None)
    config.get('resources', {}).pop('cpu_fraction', None)
    config.get('replay', {}).pop('max_workers', None)
    return config


def report_progress(directory, phase, message, **details):
    print(f'[诊断进度] {message}', flush=True)
    write_json(Path(directory) / 'diagnosis-progress.json',
               dict(phase=phase, time=time.time(), message=message, **details))


def load(path):
    return json.loads(Path(path).read_text())


def name(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise ValueError(f'unsafe run/server name: {value!r}')
    return value


def instruction_cap(config):
    execution = config['execution']
    return execution.get('instr_cap', execution['max_instr'])


def log_counters(path):
    counts = []
    limit_hit = False
    with Path(path).open(errors='replace') as source:
        for line in source:
            counts.extend(int(value.replace(',', '')) for value in re.findall(
                r'Core-0 instrCnt\s*=\s*([0-9]+(?:,[0-9]{3})*)', line))
            limit_hit = limit_hit or bool(re.search(r'EXCEEDING CYCLE/INSTR LIMIT|HIT MAX INSTR', line))
    return dict(instructions=counts[0] if len(counts) == 1 else None,
                instruction_counter_matches=len(counts), instruction_limit_hit=limit_hit)


def case_counters(record):
    attempts = record.get('attempts', [])
    if not attempts:
        return dict(instructions=None, instruction_limit_hit=False, counter_source='missing')
    first = attempts[0]
    path = Path(first['log_path'])
    if path.is_file() and not first.get('log_truncated', False):
        return dict(log_counters(path), counter_source='attempt-0.log')
    return dict(instructions=first.get('instructions'),
                instruction_limit_hit=first.get('instruction_limit_hit', False),
                counter_source='attempt record' if first.get('instructions') is not None else 'missing')


def validate(config):
    import debug
    debug.replay_settings(config)
    resolve_simulation(config, resolve_auto=False)
    if config.get('schema') != SCHEMA:
        raise ValueError('unsupported config schema')
    if not re.fullmatch('[0-9a-f]{40}', config['dut']['commit']):
        raise ValueError('dut.commit must be a full SHA')
    for key in ['corpus', 'emu', 'nemu', 'results', 'scratch']:
        if not Path(config['paths'][key]).is_absolute():
            raise ValueError(f'paths.{key} must be absolute')
    servers = config['servers']
    if not servers or len({name(server['name']) for server in servers}) != len(servers):
        raise ValueError('servers must be nonempty and unique')
    for server in servers:
        if server['name'].split('.')[0] in {f'node{number}' for number in range(101, 106)}:
            raise ValueError('CI servers 101–105 are excluded')
        if server.get('kind') != 'epyc' or 'epyc' not in server['labels']:
            raise ValueError('only epyc servers are allowed')
        if not all(isinstance(label, str) and label for label in server['labels']):
            raise ValueError('runner labels must be nonempty strings')
        if not {'self-hosted', 'epyc'}.issubset(server['labels']):
            raise ValueError('runner labels must include self-hosted and epyc')
    execution = config['execution']
    if execution['selection'] not in ['all', 'smallest', 'random']:
        raise ValueError('invalid selection')
    if not isinstance(execution['limit'], int) or execution['limit'] < 0:
        raise ValueError('limit must be a nonnegative integer')
    if len(servers) < execution['minimum_servers']:
        raise ValueError('this pilot needs additional verified EPYC servers and runner labels')
    if not isinstance(execution['minimum_servers'], int) or execution['minimum_servers'] < 1:
        raise ValueError('minimum_servers must be a positive integer')
    settings = config['resources']
    if settings.get('numa_policy', 'spread') not in ['spread', 'compact']:
        raise ValueError('numa_policy must be spread or compact')
    if settings.get('bind_physical_cores', True) is not True:
        raise ValueError('SMT avoidance requires bind_physical_cores=true')
    if settings.get('monitor_interval_seconds', 1) <= 0:
        raise ValueError('monitor_interval_seconds must be positive')
    if not isinstance(instruction_cap(config), int) or instruction_cap(config) <= 0:
        raise ValueError('instr_cap must be a positive integer')
    if type(execution.get('diff', True)) is not bool:
        raise ValueError('execution.diff must be a boolean')
    if not isinstance(execution.get('emu_args', []), list) or any(
            not isinstance(value, str) or '\x00' in value for value in execution.get('emu_args', [])):
        raise ValueError('execution.emu_args must be a list of strings')
    if execution.get('max_telemetry_mib', 2) <= 0:
        raise ValueError('max_telemetry_mib must be positive')
    deadline = execution.get('shard_timeout_seconds')
    if deadline is not None and (not math.isfinite(deadline) or not 0 < deadline <= 72 * 3600):
        raise ValueError('shard_timeout_seconds must be positive and at most 72 hours')
    if config.get('staging', {}).get('mode', 'copy') not in ['copy', 'stream']:
        raise ValueError('staging.mode must be copy or stream')
    retained_log_bytes = config.get('staging', {}).get('failure_log_bytes', 65536)
    if type(retained_log_bytes) is not int or retained_log_bytes < 4096:
        raise ValueError('staging.failure_log_bytes must be an integer of at least 4096 bytes')
    weights = config.get('scheduling', {})
    if any(not math.isfinite(weights.get(key, 1)) or weights.get(key, 1) < 0
           for key in ['byte_weight', 'runtime_weight']):
        raise ValueError('shard weights must be finite and nonnegative')
    if weights.get('byte_weight', 1) + weights.get('runtime_weight', 1) <= 0:
        raise ValueError('at least one shard weight must be positive')
    for key in ['memory_gib_per_test', 'sample_seconds', 'admission_timeout_seconds']:
        if settings[key] <= 0:
            raise ValueError(f'resources.{key} must be positive')
    if 'test_reservation_gib' in settings:
        reservation = settings['test_reservation_gib']
        if type(reservation) is not int or not 1 <= reservation <= settings['memory_gib_per_test']:
            raise ValueError('test_reservation_gib must be a positive integer within the per-test memory limit')
    if not 0 <= settings['idle_core_max_utilization'] <= 1:
        raise ValueError('invalid idle-core utilization threshold')
    for key in ['timeout_seconds', 'max_log_mib', 'max_decoded_mib', 'memory_bytes', 'max_instr']:
        if execution[key] <= 0:
            raise ValueError(f'execution.{key} must be positive')
    if execution['retries'] not in [0, 1, 2]:
        raise ValueError('retries must be 0, 1, or 2')
    if not isinstance(execution['memory_base'], int) or execution['memory_base'] < 0:
        raise ValueError('memory_base must be a nonnegative integer')
    if settings['memory_reserve_gib'] < 0 or settings['minimum_disk_free_gib'] < 0:
        raise ValueError('memory and disk reserves must be nonnegative')
    if not 0 < config['batch']['job_hours'] <= 72 or not 0 < config['batch']['safety_fraction'] < 1:
        raise ValueError('invalid batch time budget')
    if not math.isfinite(config['batch']['mean_instructions']) or config['batch']['mean_instructions'] <= 0:
        raise ValueError('batch.mean_instructions must be finite and positive')
    if config['ai']['enabled']:
        command = config['ai']['command']
        if not isinstance(command, list) or not command or not Path(command[0]).is_absolute():
            raise ValueError('AI command must be an argv array starting with an absolute adapter path')
        if config['ai'].get('auto_diagnose', False):
            name(config['ai'].get('controller_hostname', ''))
            timeout = config['ai'].get('queue_wait_timeout_seconds', 72 * 3600)
            if not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
                raise ValueError('AI queue completion wait timeout must be finite and positive')
    return config


def preset(config, mode, *, selected_hosts=False):
    config = json.loads(json.dumps(config))
    execution = config['execution']
    if mode == 'pilot10':
        if not selected_hosts:
            config['servers'] = config['servers'][:1]
        execution.update(selection='smallest', limit=10, minimum_servers=1)
    elif mode == 'pilot20':
        if not selected_hosts:
            config['servers'] = config['servers'][:2]
        execution.update(selection='smallest', limit=20, minimum_servers=2)
    elif mode == 'pilot100':
        execution.update(selection='random', selection_seed=1, limit=100, minimum_servers=2)
    elif mode == 'full':
        execution.update(selection='all', limit=0, minimum_servers=1)
    elif mode is not None:
        raise ValueError('unknown preset')
    if selected_hosts:
        execution['minimum_servers'] = 1
    return validate(config)


def signature(path):
    stat = Path(path).stat()
    return dict(size=stat.st_size, mtime_ns=stat.st_mtime_ns)


def inventory_entries(config):
    root = Path(config['paths']['corpus']).resolve(strict=True)
    entries = []
    with os.scandir(root) as files:
        for item in files:
            if not item.name.endswith(('.elf', '.elf.zst')):
                continue
            if not item.is_file(follow_symlinks=False):
                raise InputError(f'nonregular or symlink input: {item.name}')
            stat = item.stat(follow_symlinks=False)
            entries.append(dict(id=hashlib.sha256(item.name.encode()).hexdigest()[:24],
                                path=item.name, size=stat.st_size, mtime_ns=stat.st_mtime_ns))
    entries.sort(key=lambda entry: entry['path'])
    if not entries or len({entry['id'] for entry in entries}) != len(entries):
        raise InputError('empty corpus or case ID collision')
    return entries


def select(config, entries):
    mode = config['execution']['selection']
    limit = config['execution']['limit'] or len(entries)
    if limit > len(entries):
        raise ValueError('requested more cases than the corpus contains')
    if mode == 'smallest':
        return sorted(entries, key=lambda entry: (entry['size'], entry['path']))[:limit]
    if mode == 'random':
        return random.Random(config['execution']['selection_seed']).sample(entries, limit)
    return entries[:limit]


def verify_injected_sources(config):
    injection = config['dut'].get('fault_injection')
    if injection is None:
        return False
    if not isinstance(injection, dict) or not NAME.fullmatch(injection.get('id', '')):
        raise ValueError('fault injection requires an explicit experiment id')
    sources = injection.get('sources_sha256')
    if not isinstance(sources, dict) or not sources:
        raise ValueError('fault injection requires pinned source hashes')
    root = Path(__file__).resolve().parents[2]
    for relative, expected in sources.items():
        source = (root / relative).resolve()
        if (Path(relative).is_absolute() or not source.is_relative_to(root / 'src') or
                not isinstance(expected, str) or not re.fullmatch('[0-9a-f]{64}', expected)):
            raise ValueError('invalid fault injection source pin')
        if digest(source) != expected:
            raise RuntimeError(f'fault injection source changed: {relative}')
    return True


def check_binary(config, gsim_profile=None):
    import debug
    if config.get('external_emu', {}).get('enabled'):
        path = Path(config['paths']['emu'])
        if not path.is_file() or not os.access(path, os.X_OK):
            raise RuntimeError('external EMU is missing or not executable')
        return
    injected = verify_injected_sources(config)
    path = Path(config['paths']['emu'])
    if not os.access(path, os.X_OK):
        raise RuntimeError('EMU is not executable')
    with path.open('rb') as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as binary:
        matches = re.findall(rb'Commit SHA is: ([0-9a-f]{10,40}), dirty: ([01])', binary)
        if config.get('simulation', {}).get('backend') == 'gsim':
            profile = gsim_profile
            if profile is None:
                profile_path = config['simulation'].get('build_profile')
                if not profile_path:
                    raise RuntimeError('GSIM requires a sealed simulation.build_profile')
                profile = debug.load_profile(profile_path, config, 'gsim', verify_binary=False)
            verify_gsim_binary(path)
            identity = profile.get('gsim_identity', {})
            if (profile.get('backend') != 'gsim' or profile.get('threads') != 1 or
                    profile.get('dut') != config['dut'] or
                    profile.get('emu_sha256') != digest(path) or not identity.get('fir') or
                    digest(identity['fir']) != identity.get('fir_sha256') or
                    not identity.get('constants') or any(
                        item != dict(commitID=config['dut']['commit'][:10], dirty='1' if injected else '0')
                        for item in identity['constants'])):
                raise RuntimeError('GSIM sealed build identity does not match DUT/binary/FIR')
            if not matches:
                return
        expected = config['dut']['commit'].encode()
        required_dirty = b'1' if injected else b'0'
        if not matches or any(not expected.startswith(commit) or dirty != required_dirty for commit, dirty in matches):
            mode = 'dirty fault-injection' if injected else 'clean'
            raise RuntimeError(f'EMU lacks matching {mode} DUT commit metadata')


def artifact_info(config):
    import debug
    check_binary(config)
    result = {key: dict(path=config['paths'][key], sha256=digest(config['paths'][key]))
              for key in (['emu', 'nemu'] if config['execution'].get('diff', True) else ['emu'])}
    if 'no_diff_emu' in config['paths']:
        path = config['paths']['no_diff_emu']
        result['no_diff_emu'] = dict(path=path, sha256=digest(path))
    result['emu']['simulation'] = verify_simulation(config)
    profile = debug.profile_path(config)
    if profile and profile.is_file():
        result['emu']['profile_sha256'] = digest(profile)
    if config.get('external_emu', {}).get('enabled'):
        result['emu']['external_identity'] = config['external_emu']
    return result


def seal(directory):
    directory = Path(directory)
    paths = ['config.json', 'manifest.json', 'artifacts.json', 'matrix.json']
    paths.extend(f'shards/{path.name}' for path in sorted((directory / 'shards').glob('*.json')))
    write_json(directory / 'seal.json', {path: digest(directory / path) for path in paths})


def verify(directory, artifacts=False, inputs=False):
    directory = Path(directory)
    sealed = load(directory / 'seal.json')
    config = validate(load(directory / 'config.json'))
    expected_paths = {'config.json', 'manifest.json', 'artifacts.json', 'matrix.json'}
    expected_paths.update(f"shards/{server['name']}.json" for server in config['servers'])
    if set(sealed) != expected_paths:
        raise RuntimeError('incomplete or unexpected seal')
    for relative, expected in sealed.items():
        if digest(directory / relative) != expected:
            raise RuntimeError(f'frozen manifest/config changed: {relative}')
    manifest = load(directory / 'manifest.json')
    if artifacts:
        for info in load(directory / 'artifacts.json').values():
            if digest(info['path']) != info['sha256']:
                raise RuntimeError('EMU/NEMU changed after planning')
    if inputs:
        for entry in manifest:
            check_entry(config, entry)
    return config, manifest


def check_entry(config, entry):
    relative = Path(entry['path'])
    if relative.is_absolute() or len(relative.parts) != 1:
        raise InputError('unsafe manifest input path')
    path = Path(config['paths']['corpus']) / relative
    if path.is_symlink() or signature(path) != {key: entry[key] for key in ['size', 'mtime_ns']}:
        raise InputError(f'input changed since plan: {entry["path"]}')
    return path


def weighted_entries(config, entries, artifacts):
    scheduling = config.get('scheduling', {})
    timings = {}
    for path in scheduling.get('history_summaries', []):
        summary = load(path)
        if summary.get('dut', {}).get('commit') != config['dut']['commit']:
            raise ValueError('runtime history DUT does not match')
        if any(summary.get('artifacts', {}).get(key, {}).get('sha256') != artifacts[key]['sha256']
               for key in ['emu', 'nemu']):
            raise ValueError('runtime history EMU/NEMU does not match')
        for item in summary.get('case_metrics', []):
            seconds = item['elapsed_seconds']
            if item['status'] == 'pass' and seconds > 0 and math.isfinite(seconds):
                timings[(item['path'], item['size'], item['mtime_ns'])] = seconds
    mean_bytes = max(1, sum(entry['size'] for entry in entries) / len(entries))
    known = [timings[(entry['path'], entry['size'], entry['mtime_ns'])] for entry in entries
             if (entry['path'], entry['size'], entry['mtime_ns']) in timings]
    mean_seconds = sum(known) / len(known) if known else 1
    result = []
    for entry in entries:
        seconds = timings.get((entry['path'], entry['size'], entry['mtime_ns']))
        byte_units = entry['size'] / mean_bytes
        runtime_units = seconds / mean_seconds if seconds is not None else byte_units
        cost = (scheduling.get('byte_weight', 0.25) * byte_units +
                scheduling.get('runtime_weight', 0.75) * runtime_units)
        result.append(dict(entry, shard_weight=cost, measured_seconds=seconds))
    return result


def plan(config, run_id, entries=None, artifacts=None, max_cases_per_server=None, max_cases_by_server=None):
    validate(config)
    resolve_simulation(config)
    run_id = name(run_id)
    chosen = select(config, inventory_entries(config)) if entries is None else entries
    if not chosen:
        raise ValueError('cannot plan an empty selection')
    if max_cases_per_server is not None:
        if not isinstance(max_cases_per_server, int) or max_cases_per_server < 1:
            raise ValueError('max_cases_per_server must be a positive integer')
        if len(chosen) > max_cases_per_server * len(config['servers']):
            raise ValueError('selection exceeds per-server batch capacity')
    limits = {server['name']: max_cases_per_server for server in config['servers']}
    if max_cases_by_server is not None:
        if max_cases_per_server is not None or set(max_cases_by_server) != set(limits):
            raise ValueError('invalid per-server batch capacity map')
        if any(not isinstance(value, int) or value < 1 for value in max_cases_by_server.values()):
            raise ValueError('per-server batch capacities must be positive integers')
        limits = max_cases_by_server
        if len(chosen) > sum(limits.values()):
            raise ValueError('selection exceeds per-server batch capacity')
    artifacts = artifact_info(config) if artifacts is None else artifacts
    chosen = weighted_entries(config, chosen, artifacts)
    directory = Path(config['paths']['results']) / run_id
    directory.parent.mkdir(parents=True, exist_ok=True)
    directory.mkdir()
    (directory / 'shards').mkdir()
    write_json(directory / 'config.json', config)
    write_json(directory / 'manifest.json', chosen)
    write_json(directory / 'artifacts.json', artifacts)
    shards = {server['name']: [] for server in config['servers']}
    sizes = dict.fromkeys(shards, 0)
    # Before calibration, balance estimated work evenly. Batch sizes reflect
    # measured host capacity but never limit the number of simultaneous EMUs.
    capacities = {host: limit or 1 for host, limit in limits.items()}
    for entry in sorted(chosen, key=lambda entry: (-entry['shard_weight'], entry['path'])):
        eligible = [server for server in shards
                    if limits[server] is None or len(shards[server]) < limits[server]]
        server = min(eligible, key=lambda server: (sizes[server] / capacities[server], len(shards[server]), server))
        shards[server].append(entry)
        sizes[server] += entry['shard_weight']
    matrix = []
    for server in config['servers']:
        write_json(directory / 'shards' / (server['name'] + '.json'), shards[server['name']])
        matrix.append(dict(server=server['name'], labels=server['labels'], run_dir=str(directory)))
    write_json(directory / 'matrix.json', dict(include=matrix))
    seal(directory)
    return directory


def execution_error(record):
    """Distinguish a test finding from a broken or interrupted execution."""
    if record['status'] not in ('pass', 'failed', 'flaky', 'input_error', 'timeout', 'instr_limit'):
        return True
    if record['status'] == 'failed':
        attempts = record.get('attempts') or []
        code = (attempts[-1] if attempts else record).get('returncode')
        return code in (126, 127, -signal.SIGKILL, -signal.SIGTERM) or bool(re.search(
            r'error while loading shared libraries|permission denied|no space left on device|'
            r'cannot open shared object file|exec format error', record.get('evidence', record.get('log_excerpt', '')), re.I))
    return False


def case_execution_error(record):
    check = record.get('no_diff')
    return execution_error(record) or bool(check and execution_error(check))


def classify(status, evidence):
    lower = evidence.lower()
    if status == 'input_error':
        return '用例自检失败'
    if status in ['infrastructure_error', 'timeout', 'log_limit', 'memory_limit', 'interrupted',
                  'instr_limit', 'disk_limit']:
        return '环境问题'
    if re.search(r'cannot open|permission denied|no space left|set_mempolicy|lib.*not found', lower):
        return '环境问题'
    if re.search(r'nemu.*(unsupported|incompatib)|reference.*(unsupported|incompatib)|isa.*mismatch', lower):
        return 'NEMU 不兼容'
    if re.search(r'bad trap|self.check.*fail|assert.*test', lower) and 'difftest' not in lower:
        return '用例自检失败'
    if re.search(r'different at pc\s*=.*right\s*=.*wrong\s*=', lower):
        return '待确认（Difftest 差异）'
    if re.search(r'difftest.*(mismatch|fail)|different.*(dut|ref)|dut.*(mismatch|abort)', lower):
        return '待确认（Difftest 差异）'
    return '环境问题'


def fingerprint(status, category, evidence):
    lines = [line for line in evidence.splitlines()
             if re.search(r'fail|error|mismatch|trap|assert|unsupported|timeout|limit', line, re.I)]
    text = '\n'.join(lines[-8:]) or status
    text = re.sub(r'0x[0-9a-fA-F]+|\b\d+\b', '<value>', text)
    text = re.sub(r'/[^\s:]+', '<path>', text)
    return hashlib.sha256(canonical([status, category, text])).hexdigest()[:20]


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def communicate_interruptibly(process, payload, timeout=None, heartbeat=None):
    deadline = time.monotonic() + timeout if timeout is not None else None
    started = time.monotonic()
    next_message = started + 30
    while True:
        if STOP.is_set():
            raise RuntimeError('AI diagnosis interrupted by user')
        remaining = deadline - time.monotonic() if deadline is not None else None
        if remaining is not None and remaining <= 0:
            raise subprocess.TimeoutExpired(process.args, timeout)
        if heartbeat is not None and time.monotonic() >= next_message:
            heartbeat(time.monotonic() - started)
            next_message = time.monotonic() + 30
        try:
            return process.communicate(payload, timeout=min(0.2, remaining) if remaining is not None else 0.2)
        except subprocess.TimeoutExpired:
            payload = None


def execute(command, directory, environment, cpu, settings, log_path, cgroup_name,
            artifact_guard=None, observer=None, *, build=False):
    cpus = [cpu] if isinstance(cpu, int) else list(cpu)
    started = time.monotonic()
    peak = 0
    written = 0
    status = None
    good_trap = False
    marker_tail = b''
    interval = settings['resources'].get('monitor_interval_seconds', 1)
    next_sample = started
    samples = 0
    cpu_peak = 0
    cpu_seconds = 0
    previous_cpu = 0
    previous_time = started
    sample_elapsed = 0
    telemetry_bytes = 0
    threads_peak = 0
    observed_cpus = set()
    timeout_diagnostics = None
    observer_errors = []
    timeout_observed = False
    telemetry_path = log_path.with_suffix('.samples.jsonl')
    retain_telemetry = settings.get('staging', {}).get('retain_pass_telemetry', False) or settings.get(
        'staging', {}).get('retain_failure_telemetry', True)
    disk = DiskBudget(directory, settings['resources']['minimum_disk_free_gib'])
    with CaseCgroup(settings['resources'], cgroup_name, cpu_count=len(cpus)) as group:
        with log_path.open('wb') as log, open(telemetry_path if retain_telemetry else os.devnull, 'w') as telemetry:
            inherited = (settings['_worker_lock_fd'],) if '_worker_lock_fd' in settings else ()
            process = subprocess.Popen(command, cwd=directory, env=environment, stdout=subprocess.PIPE,
                                       stderr=subprocess.STDOUT, start_new_session=True, pass_fds=inherited)
            try:
                os.sched_setaffinity(process.pid, set(cpus))
                group.attach(process.pid)
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    while selector.get_map() or process.poll() is None:
                        now = time.monotonic()
                        elapsed = now - started
                        if now >= next_sample:
                            try:
                                threads_peak = max(threads_peak, len(list(Path(f'/proc/{process.pid}/task').iterdir())))
                                observed_cpus.update(os.sched_getaffinity(process.pid))
                            except (FileNotFoundError, ProcessLookupError):
                                pass
                            rss = rss_tree(process.pid)
                            peak = max(peak, rss)
                            current_cpu = cpu_seconds_tree(process.pid)
                            delta = max(0, current_cpu - previous_cpu)
                            percent = 100 * delta / max(now - previous_time, 0.001)
                            cpu_seconds += delta
                            cpu_peak = max(cpu_peak, percent)
                            sample_elapsed += now - previous_time
                            previous_cpu = max(previous_cpu, current_cpu)
                            previous_time = now
                            samples += 1
                            sample = json.dumps(dict(time=time.time(), elapsed_seconds=elapsed,
                                                     cpu_percent=percent, rss_bytes=rss, cpu=cpu)) + '\n'
                            telemetry_bytes += len(sample.encode())
                            if (retain_telemetry and telemetry_bytes <=
                                    settings['execution'].get('max_telemetry_mib', 2) * 1024 ** 2):
                                telemetry.write(sample)
                                telemetry.flush()
                            next_sample = now + interval
                            if observer is not None:
                                log.flush()
                                try:
                                    observer.sample(process.pid, elapsed)
                                except Exception as error:
                                    if len(observer_errors) < 4:
                                        observer_errors.append(str(error)[:300])
                            try:
                                disk.check()
                            except RuntimeError:
                                status = 'disk_limit'
                        if STOP.is_set():
                            status = 'interrupted'
                        elif elapsed > settings['execution']['timeout_seconds']:
                            status = 'timeout'
                        elif peak > group.memory_bytes:
                            status = 'memory_limit'
                        if artifact_guard is not None and status is None:
                            try:
                                status = artifact_guard(process.pid)
                            except RuntimeError:
                                status = 'disk_limit'
                        if status is not None:
                            if status == 'timeout' and observer is not None and not timeout_observed:
                                timeout_observed = True
                                log.flush()
                                try:
                                    timeout_diagnostics = observer.timeout(process.pid, elapsed)
                                except Exception as error:
                                    observer_errors.append(str(error)[:300])
                            kill_group(process)
                        for key, _ in selector.select(0.1):
                            chunk = os.read(key.fileobj.fileno(), 65536)
                            if not chunk:
                                selector.unregister(key.fileobj)
                                continue
                            marker_text = marker_tail + chunk
                            good_trap = good_trap or b'HIT GOOD TRAP' in marker_text
                            marker_tail = marker_text[-32:]
                            remaining = int(settings['execution']['max_log_mib'] * 1024 ** 2) - written
                            if len(chunk) > remaining:
                                status = 'log_limit'
                                kill_group(process)
                            if remaining > 0:
                                log.write(chunk[:remaining])
                                written += min(len(chunk), remaining)
                returncode = process.wait()
            finally:
                kill_group(process)
                process.wait()
                process.stdout.close()
    with log_path.open('rb') as log:
        beginning = log.read(4096)
        log.seek(max(0, written - 32768))
        ending = log.read(32768)
    evidence = (beginning + b'\n...\n' + ending).decode(errors='replace')
    if (settings['execution'].get('diff', True) and
            (settings.get('external_emu', {}).get('enabled') or
             (settings['execution'].get('crosscheck_diff') and not build and not status and
              (returncode != 0 or not good_trap) and written > 36864))):
        with log_path.open(errors='replace') as source:
            differences = []
            for line in source:
                if DIFF_MISMATCH.search(line):
                    differences.append(line[:512])
                    if len(differences) == 32:
                        break
        if differences and differences[0].strip() not in evidence:
            evidence = ''.join(differences) + '\n' + evidence
    if status == 'disk_limit':
        evidence += '\ndisk guard: local scratch free space fell below configured floor\n'
    if good_trap and 'HIT GOOD TRAP' not in evidence:
        evidence += '\nHIT GOOD TRAP (observed earlier in bounded log)\n'
    counters = log_counters(log_path)
    if not build and status is None:
        count = counters['instructions']
        if counters['instruction_limit_hit'] or (count is not None and count >= instruction_cap(settings)):
            status = 'instr_limit'
    if status is None:
        status = 'pass' if returncode == 0 and (build or good_trap) else 'failed'
    return dict(status=status, returncode=returncode, elapsed_seconds=time.monotonic() - started,
                timeout_diagnostics=timeout_diagnostics, diagnostic_errors=observer_errors,
                parent_threads_peak_sampled=threads_peak, parent_affinity_sampled=sorted(observed_cpus),
                peak_rss_bytes_sampled=peak, evidence=evidence, log_path=str(log_path), command=command,
                hard_cgroup=group.path is not None, **counters,
                log_sha256=digest(log_path), samples=samples, telemetry_path=str(telemetry_path),
                cpu_seconds_sampled=cpu_seconds,
                cpu_percent_mean=100 * cpu_seconds / sample_elapsed if sample_elapsed > 0 else None,
                cpu_percent_peak=cpu_peak, telemetry_truncated=retain_telemetry and telemetry_bytes >
                settings['execution'].get('max_telemetry_mib', 2) * 1024 ** 2)


def retain_case_artifacts(config, result):
    staging = config.get('staging', {})
    passed = result['status'] == 'pass'
    compact = staging.get('compact_records', False)
    for attempt in result['attempts']:
        keep_log = staging.get('retain_pass_logs', True) if passed else True
        keep_telemetry = staging.get('retain_pass_telemetry', False) if passed else staging.get(
            'retain_failure_telemetry', True)
        log_path = Path(attempt['log_path'])
        if not keep_log:
            log_path.unlink(missing_ok=True)
        elif not passed and compact and log_path.is_file():
            limit = staging.get('failure_log_bytes', 65536)
            size = log_path.stat().st_size
            if size > limit:
                marker = b'\n... [middle omitted; full log SHA256 recorded] ...\n'
                head_bytes = (limit - len(marker)) // 4
                with log_path.open('rb') as source:
                    beginning = source.read(head_bytes)
                    source.seek(-(limit - len(marker) - head_bytes), os.SEEK_END)
                    ending = source.read()
                temporary = log_path.with_suffix('.compact.tmp')
                temporary.write_bytes(beginning + marker + ending)
                temporary.replace(log_path)
                attempt.update(original_log_sha256=attempt['log_sha256'], original_log_bytes=size,
                               log_sha256=digest(log_path), log_truncated=True)
        if not keep_telemetry:
            Path(attempt['telemetry_path']).unlink(missing_ok=True)
        attempt['log_retained'] = keep_log
        attempt['telemetry_retained'] = keep_telemetry
        if compact:
            if passed:
                attempt['evidence'] = 'HIT GOOD TRAP'
            elif attempt.get('evidence') == result['evidence']:
                attempt['evidence'] = 'HIT GOOD TRAP' if 'HIT GOOD TRAP' in result['evidence'] else ''
                attempt['evidence_in_result'] = True
    if passed and compact:
        result['evidence'] = 'HIT GOOD TRAP'


def run_case(config, entry, slot, root, run_id, original=None):
    with bound_cpu(slot.get('cpus', [slot['cpu']])):
        return execute_case(config, entry, slot, root, run_id, original)


def affinity_prefix(config, slot):
    cpu_list = ','.join(map(str, slot.get('cpus', [slot['cpu']])))
    prefix = ['taskset', '-c', cpu_list]
    if config['resources']['numa']:
        prefix += ['numactl', f'--physcpubind={cpu_list}', f"--membind={slot['node']}"]
    return prefix


def execute_case(config, entry, slot, root, run_id, original=None):
    import debug
    started = time.monotonic()
    started_at = time.time()
    directory = Path(root) / entry['id']
    directory.mkdir()
    result = dict(id=entry['id'], path=entry['path'], cpu=slot['cpu'], node=slot['node'],
                  cpus=slot.get('cpus', [slot['cpu']]), simulation=config.get('simulation',
                      dict(backend='verilator', threads=1)),
                  seed=config['execution']['seed'], staging_mode=config.get('staging', {}).get('mode', 'copy'),
                  attempts=[])
    try:
        source = check_entry(config, entry)
        local = directory / source.name if result['staging_mode'] == 'copy' else source
        disk = DiskBudget(directory, config['resources']['minimum_disk_free_gib'])
        if local != source:
            with source.open('rb') as incoming, local.open('xb') as output:
                while chunk := incoming.read(1024 * 1024):
                    disk.check(len(chunk))
                    if STOP.is_set():
                        raise RuntimeError('interrupted during staging')
                    output.write(chunk)
        check_entry(config, entry)
        result['input_sha256'] = digest(local)
        check_entry(config, entry)
        maximum = config['execution']['max_decoded_mib'] * 1024 ** 2
        with decoded_elf(local, directory, maximum, guard=disk.check) as plain:
            result['elf'] = elf_layout(plain, config['execution']['memory_base'],
                                       config['execution']['memory_bytes'])
            fallback = False
            if original is not None:
                if result['input_sha256'] != original['input_sha256'] or result['seed'] != original['seed']:
                    raise InputError('no-diff input or seed changed')
                argv = original['attempts'][-1]['command']
                fallback = local.name.endswith('.zst') and argv[argv.index('-i') + 1].endswith('.elf')
            for attempt in range(config['execution']['retries'] + 1):
                image = plain if fallback else local
                cpus = slot.get('cpus', [slot['cpu']])
                prefix = affinity_prefix(config, slot)
                command = prefix + [str(Path(root) / 'emu'), '-i', str(image)]
                if config['execution'].get('diff', True):
                    command += ['--diff', str(Path(root) / 'nemu.so')]
                else:
                    command += ['--no-diff']
                command += [
                                    '--seed', str(config['execution']['seed']), '--max-instr',
                                    str(instruction_cap(config)), '--ram-size',
                                    str(config['execution']['memory_bytes'])]
                command += list(config['execution'].get('emu_args', []))
                environment = dict(os.environ, TMPDIR=str(directory), OMP_NUM_THREADS='1',
                                   NOOP_HOME=str(Path(__file__).resolve().parents[2]))
                environment.pop(config['ai'].get('api_key_env', 'SUB2API_API_KEY'), None)
                environment.pop('STING_API_KEY_FILE', None)
                ini = debug.option(command, '--dramsim3-ini')
                ini_sha = digest(ini) if ini and Path(ini).is_file() else None
                if original is not None and ini_sha != original['attempts'][-1].get('dramsim3_sha256'):
                    raise InputError('no-diff DRAMsim3 configuration changed')
                record = execute(command, directory, environment, cpus, config,
                                 directory / f'attempt-{attempt}.log', f'sting-{run_id}-{entry["id"]}-{attempt}')
                if ini_sha:
                    record['dramsim3_sha256'] = ini_sha
                result['attempts'].append(record)
                if record['status'] in ['pass', 'interrupted', 'disk_limit', 'instr_limit']:
                    break
                if record['status'] == 'timeout':
                    break
                if local.name.endswith('.zst') and re.search(
                        r'compression.*(disabled|unsupported)|zstd.*(disabled|unsupported)|unsupported.*zstd',
                        record['evidence'], re.I):
                    fallback = True
                elif record['status'] == 'failed':
                    break
            first, last = result['attempts'][0], result['attempts'][-1]
            result['status'] = ('flaky' if last['status'] == 'pass' and first['status'] != 'pass'
                                else last['status'])
            result['evidence'] = first['evidence'] if result['status'] == 'flaky' else last['evidence']
        check_entry(config, entry)
    except InputError as error:
        result.update(status='input_error', evidence=str(error))
    except Exception as error:
        status = ('interrupted' if STOP.is_set() else 'disk_limit' if
                  (isinstance(error, OSError) and error.errno == errno.ENOSPC) or 'disk guard' in str(error)
                  else 'infrastructure_error')
        result.update(status=status, evidence=f'{type(error).__name__}: {error}')
    result['elapsed_seconds'] = time.monotonic() - started
    result['started_at'] = started_at
    result['finished_at'] = time.time()
    result['peak_rss_bytes_sampled'] = max((attempt['peak_rss_bytes_sampled'] for attempt in result['attempts']),
                                          default=0)
    result['category'] = None if result['status'] == 'pass' else classify(result['status'], result['evidence'])
    result['classification_confirmed'] = False
    if result['status'] != 'pass':
        result.update(hostname=socket.gethostname(), system=' '.join(os.uname()[::2]),
                      cpu_model=next((line.partition(':')[2].strip() for line in read('/proc/cpuinfo').splitlines()
                                      if line.startswith('model name')), '未知'))
        result['fingerprint'] = fingerprint(result['status'], result['category'], result['evidence'])
    for path in directory.iterdir():
        if path.name.endswith(('.elf', '.elf.zst')):
            path.unlink()
    retain_case_artifacts(config, result)
    if not any(directory.iterdir()):
        directory.rmdir()
    return result


def archive_failure_logs(config, record, destination):
    if record['status'] == 'pass' or not config.get('queue', {}).get('archive_failure_logs'):
        return record
    record = copy.deepcopy(record)
    for number, attempt in enumerate(record.get('attempts', [])):
        if not attempt.get('log_path'):
            continue
        destination.mkdir(parents=True, exist_ok=True)
        archived = destination / f'attempt-{number}.log'
        shutil.copy2(attempt['log_path'], archived)
        if digest(archived) != attempt['log_sha256']:
            raise RuntimeError('failure log changed while archiving')
        attempt['log_path'] = str(archived)
    return record


def worker_count(cases, slots):
    # Zero selects automatic scheduling. Only admitted cases reach the executor.
    return max(1, min(cases, slots or cases))


def simulation_files(config):
    files = [('emu', 'emu')]
    if config['execution'].get('diff', True):
        files.append(('nemu', 'nemu.so'))
        if 'no_diff_emu' in config['paths']:
            files.append(('no_diff_emu', 'emu-no-diff'))
    return files


def run(directory, server_name, slots=0):
    import debug
    directory = Path(directory)
    config, manifest = verify(directory, artifacts=True)
    server = next((server for server in config['servers'] if server['name'] == server_name), None)
    if server is None:
        raise ValueError('server is not in the frozen plan')
    config = json.loads(json.dumps(config))
    if socket.gethostname().split('.')[0] != server_name.split('.')[0]:
        raise RuntimeError('run must execute on its assigned server')
    model = read('/proc/cpuinfo')
    if 'EPYC' not in model:
        raise RuntimeError('real regressions require an EPYC server')
    shard = load(directory / 'shards' / (name(server_name) + '.json'))
    expected = {entry['id']: entry for entry in manifest}
    if any(expected.get(entry['id']) != entry for entry in shard):
        raise RuntimeError('shard differs from global manifest')
    output = directory / server_name
    output.mkdir()
    started = time.monotonic()
    write_json(output / 'started.json', dict(time=time.time(), hostname=socket.gethostname(), slots=slots))
    root = local_scratch(config['paths']['scratch'], config['resources']['minimum_disk_free_gib'])
    disk = DiskBudget(root, config['resources']['minimum_disk_free_gib'])
    with HostLock(root):
        scratch = root / name(directory.name) / server_name
        scratch.mkdir(parents=True)
        artifacts = load(directory / 'artifacts.json')
        artifact_files = simulation_files(config)
        disk.check(sum(Path(config['paths'][key]).stat().st_size for key, _ in artifact_files))
        for key, local_name in artifact_files:
            shutil.copy2(config['paths'][key], scratch / local_name)
            if digest(scratch / local_name) != artifacts[key]['sha256']:
                raise RuntimeError('artifact changed during local staging')
        pending = deque(shard)
        per_case = max((case_disk_bytes(config, entry) for entry in pending), default=1)
        active = {}
        stalled = time.monotonic()
        completed = failed = 0
        deadline_exceeded = False
        peak_active = 0
        workers = worker_count(len(shard), slots)
        with (output / 'records.jsonl').open('x') as records, ThreadPoolExecutor(
                max_workers=workers) as executor:
            while pending or active:
                deadline = config['execution'].get('shard_timeout_seconds')
                if deadline is not None and time.monotonic() - started >= deadline:
                    deadline_exceeded = True
                    STOP.set()
                if STOP.is_set():
                    pending.clear()
                if pending and len(active) < workers:
                    try:
                        room = min(workers - len(active), len(pending), disk.capacity(per_case))
                        if room < 1:
                            raise RuntimeError('disk guard: no unreserved space for another case')
                        snapshot = admit(config, active=list(active.values()), requested=room)
                        snapshot['memory_enforcement'] = ('delegated cgroup' if config['resources']['cgroup_root']
                                                          else 'sampled RSS kill; no hard cgroup limit')
                        write_snapshot(output / 'resources.json', snapshot)
                        with (output / 'resource-history.jsonl').open('a') as history:
                            history.write(json.dumps(snapshot) + '\n')
                        occupied = {(slot['socket'], slot['core']) for slot in active.values()}
                        available = [slot for slot in snapshot['slots'] if (slot['socket'], slot['core']) not in occupied]
                        for slot in available[:room]:
                            if not pending:
                                break
                            entry = pending[0]
                            reservation = case_disk_bytes(config, entry)
                            disk.reserve(reservation)
                            pending.popleft()
                            slot = dict(slot, disk_reserved_bytes=reservation)
                            future = executor.submit(run_checked_case, config, entry, slot, scratch,
                                                     directory.name, directory, artifacts)
                            active[future] = slot
                        peak_active = max(peak_active, len(active))
                        if available:
                            stalled = time.monotonic()
                    except RuntimeError as error:
                        write_json(output / 'admission.json', dict(error=str(error), time=time.time()))
                    if time.monotonic() - stalled > config['resources']['admission_timeout_seconds'] and not active:
                        raise RuntimeError('resource admission timed out; remaining cases were not run')
                done, _ = wait(active, timeout=0.25, return_when=FIRST_COMPLETED) if active else (set(), set())
                for future in done:
                    slot = active.pop(future)
                    disk.release(slot['disk_reserved_bytes'])
                    record = future.result()
                    debug.capture_reproduction(directory, scratch, config, artifacts, record)
                    record = archive_failure_logs(config, record, output / 'logs' / record['id'])
                    records.write(json.dumps(record, ensure_ascii=False) + '\n')
                    records.flush()
                    completed += 1
                    failed += record['status'] != 'pass'
                    save_progress(output, completed, failed)
                    stalled = time.monotonic()
                    if completed % 1000 == 0 or completed == len(shard):
                        print(f'{server_name}: {completed}/{len(shard)} cases completed, '
                              f'PASS={completed - failed} non-PASS={failed}', flush=True)
                if not active and pending:
                    time.sleep(0.25)
        write_json(output / 'complete.json', dict(completed=completed, expected=len(shard),
                                                deadline_exceeded=deadline_exceeded, peak_active=peak_active,
                                                wall_seconds=time.monotonic() - started, time=time.time()))
        for _, local_name in artifact_files:
            (scratch / local_name).unlink()
    return 0 if completed == len(shard) and not STOP.is_set() else 1


def verification_failure(directory, error):
    result = dict(schema=SCHEMA, run_dir=str(directory), selection='unknown', total=0, passed=0, failed=0,
                  input_errors=int(isinstance(error, InputError)), infrastructure_errors=1,
                  missing=0, errors=[str(error)], slot_seconds=0, peak_rss_bytes_sampled=0,
                  total_instructions=None, instruction_counted_cases=0, case_metrics=[], wall_seconds=0,
                  instructions_per_slot_second=None, effective_instructions_per_second=None,
                  concurrency_utilization=None, average_active_slots=None,
                  extrapolation_eligible=False, extrapolation_note='非代表性样本禁止外推；冻结计划验证失败',
                  servers={}, imbalance_percent=0, groups=[], ok=False)
    write_json(directory / 'summary.json', result)
    text = f'# STING report ({directory.name})\n- FAIL: frozen plan or input verification failed: {error}\n'
    for filename in ['summary.md', 'report.md']:
        (directory / filename).write_text(text)
    print(text, end='')
    return result


def summarize(directory):
    directory = Path(directory)
    errors = []
    try:
        config, manifest = verify(directory, inputs=True)
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        return verification_failure(directory, error)
    expected = {entry['id']: entry for entry in manifest}
    seen = {}
    groups = {}
    timings = {}
    capacities = {}
    starts = []
    ends = []
    metrics = []
    worker_errors = set()
    invalid_records = False
    for server in config['servers']:
        server_name = server['name']
        shard = load(directory / 'shards' / (server_name + '.json'))
        shard_ids = {entry['id'] for entry in shard}
        capacities[server_name] = 0
        result_path = directory / server_name / 'records.jsonl'
        actual = set()
        if result_path.exists():
            with result_path.open() as source:
                for number, line in enumerate(source, 1):
                    try:
                        record = json.loads(line)
                        case_id = record['id']
                        if case_id not in shard_ids or case_id in seen or record['path'] != expected[case_id]['path']:
                            raise ValueError('duplicate, unexpected, or misassigned case')
                        if record['status'] not in ['pass', 'failed', 'flaky', 'input_error', 'infrastructure_error',
                                                    'timeout', 'log_limit', 'memory_limit', 'interrupted',
                                                    'instr_limit', 'disk_limit']:
                            raise ValueError('unknown status')
                        if record['status'] == 'pass' and (not record['attempts'] or any(
                                attempt['status'] != 'pass' or attempt['returncode'] != 0 or
                                'HIT GOOD TRAP' not in attempt['evidence'] for attempt in record['attempts'])):
                            raise ValueError('PASS record lacks successful execution evidence')
                        counters = case_counters(record)
                        if record['status'] == 'pass' and (counters['instruction_limit_hit'] or
                                (counters['instructions'] is not None and
                                 counters['instructions'] >= instruction_cap(config))):
                            raise ValueError('PASS record reached instruction cap')
                        metrics.append(dict(id=case_id, path=record['path'], server=server_name,
                                            size=expected[case_id]['size'], mtime_ns=expected[case_id]['mtime_ns'],
                                            elapsed_seconds=record['elapsed_seconds'], status=record['status'],
                                            cpu=record['cpu'], node=record['node'],
                                            cpus=record.get('cpus', [record['cpu']]),
                                            simulation=record.get('simulation', config.get('simulation')),
                                            peak_rss_bytes_sampled=record['peak_rss_bytes_sampled'],
                                            input_sha256=record.get('input_sha256'),
                                            cpu_percent_mean=record['attempts'][0].get('cpu_percent_mean')
                                            if record['attempts'] else None,
                                            **counters))
                        if 'no_diff' in record:
                            metrics[-1].update(no_diff=record['no_diff'], seed=record.get('seed'))
                        actual.add(case_id)
                        seen[case_id] = record
                        if case_execution_error(record):
                            worker_errors.add(server_name)
                        if record['status'] != 'pass':
                            key = record['fingerprint']
                            group = groups.setdefault(key, dict(fingerprint=key, category=record['category'],
                                                               members=[], representative=f'{result_path}:{number}',
                                                               evidence=record['evidence'], execution=diagnosis_context(record)))
                            group['members'].append(case_id)
                    except (ValueError, KeyError, TypeError) as error:
                        errors.append(f'{result_path}:{number}: {error}')
                        invalid_records = True
        before = len(errors)
        completion = directory / server_name / 'complete.json'
        if completion.exists():
            complete = load(completion)
            if complete.get('deadline_exceeded'):
                errors.append(f'{server_name}: shard deadline exceeded')
            timings[server_name] = complete['wall_seconds']
            # Old completed runs recorded only the configured capacity.
            legacy = config['resources'].get('max_workers', 0)
            legacy = min(legacy, server.get('slots', legacy))
            capacities[server_name] = min(len(shard), complete.get('peak_active', legacy))
            started_path = directory / server_name / 'started.json'
            if started_path.exists() and 'time' in complete:
                starts.append(load(started_path)['time'])
                ends.append(complete['time'])
            if complete['completed'] != len(shard) or complete['expected'] != len(shard):
                errors.append(f'{server_name}: inconsistent completion count')
        else:
            errors.append(f'{server_name}: missing completion marker')
        if actual != shard_ids:
            errors.append(f'{server_name}: missing {len(shard_ids - actual)} cases')
        if len(errors) != before:
            worker_errors.add(server_name)
    missing = set(expected) - set(seen)
    passed = sum(record['status'] == 'pass' for record in seen.values())
    inputs = sum(record['status'] == 'input_error' for record in seen.values())
    failed = len(seen) - passed - inputs
    slot_seconds = sum(record['elapsed_seconds'] for record in seen.values())
    peak = max((record['peak_rss_bytes_sampled'] for record in seen.values()), default=0)
    if set(seen) != set(expected):
        errors.append('global case reconciliation failed')
    infrastructure = sum(case_execution_error(record) for record in seen.values()) + len(errors)
    wall_seconds = max(ends) - min(starts) if len(starts) == len(timings) and starts else max(timings.values(), default=0)
    allocated_seconds = sum(wall * capacities[server] for server, wall in timings.items())
    counted = [item for item in metrics if item['instructions'] is not None]
    instructions = sum(item['instructions'] for item in counted) if len(counted) == len(expected) else None
    slot_throughput = instructions / slot_seconds if instructions is not None and slot_seconds > 0 else None
    effective_throughput = instructions / wall_seconds if instructions is not None and wall_seconds > 0 else None
    imbalance = (max(timings.values()) / min(timings.values()) - 1) * 100 if timings and min(timings.values()) > 0 else 0
    result = dict(schema=SCHEMA, run_dir=str(directory), selection=config['execution']['selection'],
                  selection_seed=config['execution']['selection_seed'],
                  total=len(expected), passed=passed, failed=failed, input_errors=inputs,
                  infrastructure_errors=infrastructure, missing=len(missing), errors=errors,
                  worker_errors=[] if invalid_records else sorted(worker_errors),
                  slot_seconds=slot_seconds, peak_rss_bytes_sampled=peak, servers=timings,
                  dut=config['dut'], artifacts=load(directory / 'artifacts.json'), case_metrics=metrics,
                  wall_seconds=wall_seconds, total_instructions=instructions, instruction_counted_cases=len(counted),
                  instructions_per_slot_second=slot_throughput,
                  effective_instructions_per_second=effective_throughput,
                  average_active_slots=slot_seconds / wall_seconds if wall_seconds > 0 else None,
                  allocated_slot_seconds=allocated_seconds, server_slots=capacities,
                  concurrency_utilization=slot_seconds / allocated_seconds if allocated_seconds > 0 else None,
                  imbalance_percent=imbalance, groups=list(groups.values()),
                  ok=passed == len(expected) and not errors)
    result['extrapolation_eligible'] = (result['selection'] == 'random' and len(expected) >= 100 and
                                        result['ok'] and slot_throughput is not None and slot_throughput > 0 and
                                        effective_throughput is not None and effective_throughput > 0 and
                                        result['concurrency_utilization'] is not None and
                                        0 < result['concurrency_utilization'] <= 1)
    result['extrapolation_note'] = ('representative random sample; estimate still needs margin and recalibration'
                                    if result['extrapolation_eligible'] else
                                    '非代表性样本禁止外推；须通过至少 100 例全库随机抽样且实际指令计数完整')
    if result['extrapolation_eligible']:
        seconds = config['batch']['mean_instructions'] / slot_throughput
        slots = sum(capacities.values())
        total_cases = config['batch']['expected_full_cases']
        budget = config['batch']['job_hours'] * 3600 * config['batch']['safety_fraction']
        worst_case = ((config['execution']['retries'] + 1) * config['execution']['timeout_seconds'] +
                      config['resources']['admission_timeout_seconds'] + 60)
        capacity = min(int(budget * slots * result['concurrency_utilization'] / max(seconds, 0.001)),
                       int(budget / worst_case) * slots)
        result['full_estimate'] = dict(seconds_per_case=seconds,
                                       hours=seconds * total_cases / max(1, slots) /
                                       max(result['concurrency_utilization'], 0.001) / 3600,
                                       batches=(total_cases + capacity - 1) // capacity if capacity > 0 else None,
                                       note='sample estimate; resource waiting and local storage may extend runtime')
    write_json(directory / 'summary.json', result)
    report = [f'# STING report ({directory.name})',
              f'- Selection: {result["selection"]}; total: {len(expected)}; PASS: {passed}; failed: {failed}; input errors: {inputs}; missing: {len(missing)}',
              f'- Infrastructure errors: {infrastructure}; failure groups: {len(groups)}',
              f'- Wall time: {wall_seconds:.2f} s; total case time: {slot_seconds:.2f} s; average: {slot_seconds / max(1, len(seen)):.2f} s/case',
              f'- Instructions: {instructions}; counted cases: {len(counted)}/{len(expected)}; per-slot instr/s: {slot_throughput}; effective instr/s: {effective_throughput}',
              f'- Average active slots: {result["average_active_slots"]}; concurrency utilization: {result["concurrency_utilization"]}',
              f'- Extrapolation: {result["extrapolation_note"]}',
              f'- Sampled peak RSS: {peak / GIB:.3f} GiB; imbalance: {imbalance:.1f}%',
              '- Failure classification and diagnosis: pending_human_review']
    for server_name, wall in timings.items():
        report.append(f'- Server {server_name}: {wall:.2f} s; records: {directory / server_name / "records.jsonl"}; resources: {directory / server_name / "resources.json"}')
    for group in groups.values():
        report.append(f'- Group {group["fingerprint"]}: {group["category"]}; members: {len(group["members"])}; record: {group["representative"]}')
    if 'full_estimate' in result:
        report.append(f'- Full estimate: {json.dumps(result["full_estimate"])}')
    report.extend(f'- ERROR: {error}' for error in errors)
    text = '\n'.join(report) + '\n'
    for filename in ['summary.md', 'report.md']:
        (directory / filename).write_text(text)
    print(text, end='')
    return result


DIFF_MISMATCH = re.compile(r'\bdifferent at pc\s*=.*right\s*=.*wrong\s*=|\bdifftest\s+mismatch\b', re.I)


def needs_no_diff(record):
    """Only concrete comparison failures warrant an independent self-check."""
    if record.get('status') != 'failed' or not record.get('attempts'):
        return False
    attempt = record['attempts'][-1]
    command = attempt.get('command', [])
    if ('--diff' not in command or '--no-diff' in command or attempt.get('instruction_limit_hit')
            or attempt.get('status') != 'failed'):
        return False
    return bool(DIFF_MISMATCH.search(record.get('evidence', '')))


def self_check_status(record, check):
    # The global stop marker and the published FAIL count use exactly the same predicate.
    if record['status'] != 'failed' or not isinstance(check, dict) or check.get('status') not in ('pass', 'failed'):
        return None
    if any(record.get(k) is not None and check.get(k, record[k]) != record[k] for k in ('input_sha256', 'seed')):
        return None
    try:
        if check.get('instruction_limit_hit') or execution_error(check):
            return None
    except (TypeError, AttributeError, KeyError):
        return None
    if check['status'] == 'pass' and check.get('returncode', 0) != 0:
        return None
    return check['status']


def run_checked_case(config, entry, slot, scratch, run_id, directory, artifacts):
    # Preserve the dispatch floor for new admissions. Already reserved work can
    # use the headroom, but still stop on a real disk emergency or ENOSPC.
    if '_worker_lock_fd' in config:
        floor = min(config['resources']['minimum_disk_free_gib'], case_disk_bytes(config, entry) / GIB)
        config = dict(config, resources=dict(config['resources'], minimum_disk_free_gib=floor))
    # Keep the same claim and admitted cores until both attempts have finished.
    record = run_case(config, entry, slot, scratch, run_id)
    if not config['execution'].get('crosscheck_diff') or not needs_no_diff(record) or STOP.is_set():
        return record
    key = 'no_diff_emu' if 'no_diff_emu' in artifacts else 'emu'
    print(f"[No-Diff] {entry['path']} 差分失败，立即自检。", flush=True)
    try:
        with tempfile.TemporaryDirectory(prefix='no-diff-', dir=scratch) as temp:
            work = Path(temp)
            os.link(scratch / ('emu-no-diff' if key == 'no_diff_emu' else 'emu'), work / 'emu')
            check = no_diff_case(directory, work, config, entry, record, slot)
    except Exception as error:
        check = dict(status='interrupted' if STOP.is_set() else 'unavailable', error=str(error)[:500])
    record['no_diff'] = dict(check, emu_sha256=artifacts[key]['sha256'])
    print(f"[No-Diff] {entry['path']} {check['status']}", flush=True)
    return record


def no_diff_case(directory, work, config, entry, original, slot):
    """Keep the original attempt, evidence and counters independent of this run."""
    runtime = copy.deepcopy(config)
    runtime['execution'].update(diff=False, retries=0)
    runtime['staging'] = dict(mode='copy', retain_pass_logs=True, retain_pass_telemetry=False,
                              retain_failure_telemetry=False, compact_records=False)
    args = runtime['execution'].get('emu_args', [])
    if any(arg.split('=')[0] in ('--diff', '--no-diff') for arg in args):
        raise ValueError('conflicting differential testing flags in emu_args')
    if '--dramsim3-outdir' in args:
        output = work / (entry['id'] + '-dram')
        output.mkdir()
        args[args.index('--dramsim3-outdir') + 1] = str(output)
    if entry['path'] != original['path']:
        raise ValueError('no-diff case differs from the manifest')
    result = run_case(runtime, entry, slot, work, work.name, original=original)
    check = dict(status=result['status'], elapsed_seconds=result['elapsed_seconds'],
                 seed=result['seed'], input_sha256=result.get('input_sha256'), cpus=result['cpus'],
                 hostname=socket.gethostname(), log_excerpt=result['evidence'][-1024:])
    if result['attempts']:
        attempt = result['attempts'][-1]
        dest = directory / 'no-diff' / name(entry['id'])
        dest.mkdir(parents=True, exist_ok=True)
        archived = dest / 'no-diff.log'
        shutil.copyfile(attempt['log_path'], archived)
        if digest(archived) != attempt['log_sha256']:
            raise RuntimeError('no-diff log changed while archiving')
        check.update(log_path=str(archived), log_sha256=attempt['log_sha256'],
                     command=attempt['command'], returncode=attempt['returncode'],
                     instructions=attempt['instructions'], instruction_limit_hit=attempt['instruction_limit_hit'])
    return check


def crosscheck_failures(directory, config, replay_slots):
    import debug
    pending, checks = deque(), {}
    for record, _ in debug.failure_records(directory):
        if not needs_no_diff(record):
            continue
        if 'no_diff' in record:
            checks[record['id']] = record['no_diff']
        else:
            pending.append(record)  # Older runs did not self-check on the worker.
    if not pending:
        return checks
    total = len(pending)
    workers = worker_count(total, replay_slots)
    report_progress(directory, 'no_diff', f'开始 --no-diff 交叉验证，共 {total} 例。')
    try:
        entries = {entry['id']: entry for entry in load(directory / 'manifest.json')}
        key = 'no_diff_emu' if 'no_diff_emu' in config['paths'] else 'emu'
        emu = load(directory / 'artifacts.json')[key]
        floor = config['resources']['minimum_disk_free_gib']
        root = local_scratch(config['paths']['scratch'], floor)
        disk = DiskBudget(root, floor)
        staged = dict(config, staging=dict(mode='copy'))
        per_case = max(case_disk_bytes(staged, entries[r['id']]) for r in pending)
        with HostLock(root), tempfile.TemporaryDirectory(prefix='sting-no-diff-', dir=root) as temp, \
                ThreadPoolExecutor(max_workers=workers) as pool:
            work = Path(temp)
            disk.check(Path(config['paths'][key]).stat().st_size)
            shutil.copy2(config['paths'][key], work / 'emu')
            if digest(work / 'emu') != emu['sha256']:
                raise RuntimeError('no-diff EMU differs from sealed artifact')
            while pending and not STOP.is_set():
                room = min(workers, len(pending), disk.capacity(per_case))
                if not room:
                    raise RuntimeError('insufficient scratch space for no-diff')
                slots = debug.wait_for_admission(config, work, None, requested=room)['slots']
                if not slots:
                    raise RuntimeError('no available slots for no-diff')
                batch = {}
                for slot in slots[:room]:
                    if STOP.is_set():
                        break
                    record = pending[0]
                    entry = entries[record['id']]
                    future = pool.submit(no_diff_case, directory, work, config, entry, record, slot)
                    batch[future] = pending.popleft()
                for future in as_completed(batch):
                    record = batch[future]
                    try:
                        check = future.result()
                    except Exception as error:
                        check = dict(status='unavailable', error=str(error)[:500])
                    checks[record['id']] = dict(check, emu_sha256=emu['sha256'])
                    report_progress(directory, 'no_diff', f'--no-diff {len(checks)}/{total} '
                                    f'{record["path"]} {check["status"]}，保留原始差分失败。')
    except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        report_progress(directory, 'no_diff', f'交叉验证未完成，保留原始差分失败。{error}')
        for record in pending:
            checks[record['id']] = dict(status='unavailable', error=str(error)[:500])
    return checks


def diagnosis_context(record):
    context = {key: record[key] for key in ['path', 'status', 'hostname', 'elapsed_seconds', 'cpu', 'cpus',
                                         'node', 'seed', 'simulation', 'id', 'input_sha256']
               if key in record}
    context['attempts'] = [{key: attempt[key] for key in ['status', 'returncode', 'elapsed_seconds',
                           'peak_rss_bytes_sampled', 'cpu_percent_mean', 'cpu_seconds_sampled',
                           'instructions', 'instruction_limit_hit', 'command', 'log_path', 'log_sha256',
                           'parent_threads_peak_sampled', 'parent_affinity_sampled',
                           'log_truncated', 'original_log_sha256'] if key in attempt}
                           for attempt in record.get('attempts', [])[:3]]
    evidence = record.get('evidence', '')
    difference = re.search(r'(?m)^\s*(\w+) different at pc\s*=\s*(0x[0-9a-fA-F]+),\s*'
                           r'right\s*=\s*(0x[0-9a-fA-F]+),\s*wrong\s*=\s*(0x[0-9a-fA-F]+)', evidence)
    context['first_observed_difference'] = (dict(register=difference[1], pc=difference[2],
        reference=difference[3], dut=difference[4], source='record.evidence',
        limitation='First match in retained evidence; earlier differences may be omitted.') if difference else None)
    if difference and max(len(difference[3]), len(difference[4])) <= 18:
        reference = int(difference[3], 16)
        actual = int(difference[4], 16)
        context['first_observed_difference'].update(reference_low32=f'0x{reference & 0xffffffff:08x}',
            dut_low32=f'0x{actual & 0xffffffff:08x}', xor64=f'0x{reference ^ actual:016x}')
    if difference:
        failure_line = evidence[difference.start():].splitlines()[0]
        for key, pattern in [('core', r'\b(?:core|hart)(?:id)?\s*[=: ]\s*(0x[0-9a-fA-F]+|[0-9]+)\b'),
                             ('instruction', r'\b(?:inst|instr|instruction)\s*[=:]\s*(0x[0-9a-fA-F]+)\b')]:
            match = re.search(pattern, failure_line, re.I)
            if match:
                context['first_observed_difference'][key] = str(int(
                    match[1], 16 if match[1].lower().startswith('0x') else 10))
    context['log_excerpt'] = evidence[:2048]
    return context


def diagnosis_groups(directory, allow_incomplete=False, snapshot=None):
    directory = state_directory(directory)
    if not (directory / 'ready.json').exists():
        if allow_incomplete:
            raise ValueError('--allow-incomplete currently requires a shared queue')
        config, _ = verify(directory)
        return config, load(directory / 'summary.json')['groups']
    queue = SharedQueue(directory)
    queue_status = queue.status()
    print(f'全局队列 PASS={queue_status["passed"]} non-PASS={queue_status["failed"]} '
          f'已领取未完成={queue_status["unfinished"]} 待领取={queue_status["pending"]} '
          f'总数={queue_status["total"]}', flush=True)
    if not queue_status['complete'] and not allow_incomplete:
        raise RuntimeError('queue has pending or unfinished cases; diagnosis requires completed results')
    groups = {}
    counts = dict(total=len(queue.entries), completed=0, passed=0, interrupted_excluded=0,
                  failures_considered=0, not_finished=0, scan_started_at=time.time(),
                  stop_reason=queue_status['stop_reason'], unfinished=queue_status['unfinished'])
    for entry in queue.entries:
        path = directory / 'claims' / entry['id'][:2] / entry['id'] / 'result.json'
        if allow_incomplete and not path.is_file():
            counts['not_finished'] += 1
            continue
        record = load(path)
        if record['id'] != entry['id'] or record['path'] != entry['path']:
            raise RuntimeError('queue result does not match manifest')
        if record['status'] not in ['pass', 'failed', 'flaky', 'input_error', 'infrastructure_error',
                                   'timeout', 'log_limit', 'memory_limit', 'interrupted',
                                   'instr_limit', 'disk_limit']:
            raise RuntimeError('unknown queue result status')
        counts['completed'] += 1
        if record['status'] == 'pass':
            counts['passed'] += 1
            continue
        if record['status'] == 'interrupted':
            counts['interrupted_excluded'] += 1
            continue
        counts['failures_considered'] += 1
        category = record.get('category') or classify(record['status'], record.get('evidence', ''))
        key = record.get('fingerprint') or fingerprint(record['status'], category, record.get('evidence', ''))
        group = groups.setdefault(key, dict(fingerprint=key, category=category, members=[],
                                            representative=str(path), evidence=record.get('evidence', ''),
                                            execution=diagnosis_context(record)))
        group['members'].append(entry['id'])
    counts.update(scan_finished_at=time.time(), complete=counts['not_finished'] == 0)
    if snapshot is not None:
        snapshot.update(counts)
    return queue.config, list(groups.values())


DEFAULT_AI_SLOTS = 2


def model_failure(item):
    # Only trust explicit model failures from a verified adapter evidence bundle.
    return (item.get('evidence_bundle') or {}).get('status') in ('request_failed', 'invalid_ai_output')


def diagnosis_warning(item):
    # Keep malformed bundles, mismatched identities and adapter crashes fatal.
    return model_failure(item) or (item.get('evidence_bundle') or {}).get('status') == 'evidence_incomplete'


def case_group(record, source, replay, check):
    execution = diagnosis_context(record)
    if check is not None:
        execution['no_diff'] = check
    return dict(fingerprint=(record.get('fingerprint') or 'case') + '-' + record['id'],
                category=classify(record['status'], record.get('evidence', '')),
                members=[record['id']], representative=str(source),
                evidence=record.get('evidence', ''), execution=execution, replay=replay, scope='case')


def diagnose(directory, ai_config=None, source_references=(), allow_incomplete=False, replay_config=None,
             reuse_replay=False, replay_slots=0, ai_slots=DEFAULT_AI_SLOTS):
    directory = state_directory(directory)
    with ai_adapter.locked(directory / 'diagnosis.lock', nonblocking=True):
        return diagnose_snapshot(directory, ai_config, source_references, allow_incomplete,
                                 replay_config, reuse_replay, replay_slots, ai_slots)


def diagnose_snapshot(directory, ai_config, source_references, allow_incomplete, replay_config=None,
                      reuse_replay=False, replay_slots=0, ai_slots=DEFAULT_AI_SLOTS):
    import debug
    directory = Path(directory)
    if type(ai_slots) is not int or ai_slots < 1:
        raise ValueError('ai_slots must be a positive integer')
    snapshot = {}
    config, groups = diagnosis_groups(directory, allow_incomplete, snapshot)
    if ai_config is not None:
        config['ai'] = validate(load_config(ai_config))['ai']
    if replay_config is not None:
        config['replay'] = load(replay_config)['replay']
        debug.replay_settings(config)
    report_progress(directory, 'preparing_evidence', '队列记录已读取，正在准备诊断证据。')
    checks = {}
    if config['execution'].get('crosscheck_diff') and config['execution'].get('diff', True):
        if not reuse_replay:
            checks = crosscheck_failures(directory, config, replay_slots)
            if checks:
                atomic_json(directory / 'no-diff.json', checks)
        elif (directory / 'no-diff.json').is_file():
            checks = load(directory / 'no-diff.json')
        else:
            checks = {r['id']: r['no_diff'] for r, _ in debug.failure_records(directory) if 'no_diff' in r}
            if checks:
                atomic_json(directory / 'no-diff.json', checks)
    replay_evidence = (debug.collect_saved(directory, config) if reuse_replay
                       else debug.collect(directory, config, replay_slots=replay_slots))
    if checks or debug.replay_settings(config)['enabled'] or config.get('simulation', {}).get('build_profile'):
        groups = [case_group(record, source, replay_evidence.get(record['id']), checks.get(record['id']))
                  for record, source in debug.failure_records(directory)]
    result = []

    def analyze(on_result):
        # Serialize NFS writes without tying up an AI slot while copying large artifacts.
        with ThreadPoolExecutor(max_workers=1) as writer:
            pending = None

            def publish(item):
                nonlocal pending
                if pending is not None:
                    pending.result()
                pending = writer.submit(on_result, item)

            result.extend(analyze_groups(directory, config, groups, source_references, ai_slots, publish))
            report_progress(directory, 'exporting', '正在核对逐例报告并验证可执行的修复候选。')
            if pending is not None:
                pending.result()

    report_path = directory / ('diagnosis.partial.json' if allow_incomplete else 'diagnosis.json')
    delivered = debug.export(directory, groups, result, config, diagnosis_context, snapshot, replay_evidence,
                             verify_fixes=config['ai']['enabled'], analyze=analyze)
    if report_path.exists():
        history = directory / 'history'
        history.mkdir(exist_ok=True)
        shutil.copy2(report_path, history / f'{report_path.stem}-{time.time_ns()}.json')
    summary = dict(total=len(result), generated=sum(bool(item.get('diagnosis')) and 'error' not in item
                                                  for item in result),
                   processing_failed=sum('error' in item for item in result),
                   model_failed=sum(model_failure(item) for item in result),
                   evidence_incomplete=sum((item.get('evidence_bundle') or {}).get('status') == 'evidence_incomplete'
                                           for item in result),
                   waveform_unavailable=delivered.get('waveform_unavailable', 0),
                   request_failed=sum((item.get('evidence_bundle') or {}).get('status') == 'request_failed'
                                      for item in result))
    write_json(report_path, dict(status='pending_human_review', enabled=config['ai']['enabled'],
                                mode='partial' if allow_incomplete else 'complete', snapshot=snapshot,
                                groups=result, delivery=delivered, replay=replay_evidence, summary=summary))
    print(f'AI 诊断报告：{report_path}；失败分组：{len(result)}', flush=True)
    managed = bool(os.environ.get('STING_CI'))
    delivery_required = debug.replay_settings(config)['enabled'] or config.get('simulation', {}).get('build_profile')
    failed = STOP.is_set() or any('error' in item and not (managed and diagnosis_warning(item)) for item in result)
    if managed:
        failed |= any(execution_error(check) for check in checks.values())
        if delivery_required and not delivered['complete']:
            delivered_ok = delivered.get('ci_delivery_complete', delivered.get('execution_complete', False))
            # The report accounts for abandoned claims. Still require evidence for every recorded case.
            if allow_incomplete and snapshot.get('not_finished') and delivered.get('ci_cases_complete'):
                worker, missing = debug.worker_result(directory)
                delivered_ok = delivered_ok or (worker == 'success' and bool(missing))
            failed |= not delivered_ok
    warning = managed and not failed and (summary['processing_failed'] or summary['waveform_unavailable'])
    review_pending = bool(not failed and delivery_required and not delivered['complete'])
    if failed:
        phase = 'interrupted' if STOP.is_set() else 'incomplete'
        message = '存在中断、处理错误或证据缺失。'
    elif warning:
        phase = 'warning'
        message = (f"AI 分析未完成 {summary['processing_failed']}/{summary['total']} 组，"
                   f"其中必要取证未完成 {summary['evidence_incomplete']} 组。"
                   f"未采到波形 {summary['waveform_unavailable']} 例。已保留报告和可用证据，CI 继续执行。")
        if os.environ.get('GITHUB_JOB') == 'diagnose' and os.environ.get('GITHUB_OUTPUT'):
            debug.ci_output('sting_warning', message)
    elif review_pending:
        phase = 'review_pending'
        message = '报告已生成；交付或因果关联仍待补充/复核，不等于接口失败。'
    else:
        phase, message = 'completed', '报告已生成，待人工复核。'
    report_progress(directory, phase,
                    f'诊断结束：{report_path}；' + message,
                    report=str(report_path))
    auto_path = directory / 'auto-diagnosis.json'
    if auto_path.is_file():
        previous = load(auto_path)
        if previous.get('status') != 'running':
            write_json(auto_path, dict(previous, status='incomplete' if warning or review_pending else
                       'failed' if failed else 'completed', report=str(report_path), summary=summary,
                       time=time.time(), updated_by='manual_diagnose'))
    return int(failed or (review_pending and not managed))


def finalizing_live(config):
    return bool(config.get('queue', {}).get('live_diagnosis') and os.environ.get('STING_CI')
                and os.environ.get('GITHUB_JOB') == 'diagnose')


def case_analyzer(directory, config, source_references, *, live=False):
    """Use the same adapter and identity checks for streaming and final diagnosis."""
    import debug
    ai = config['ai']
    checkpoint_root = directory / 'diagnosis-checkpoints'
    checkpoint_root.mkdir(exist_ok=True)
    skill_identity = ai_adapter.load_debug_skill()['sha256'] if ai['enabled'] else None

    def analyze(group, label):
        group_identity = hashlib.sha256(canonical(dict(group=group, ai=ai_adapter.runtime_settings(ai),
                                                       diagnosis_version=ai_adapter.DIAGNOSIS_VERSION,
                                                       dut=config['dut'], skill_sha256=skill_identity))).hexdigest()
        checkpoint_path = checkpoint_root / (hashlib.sha256(group['fingerprint'].encode()).hexdigest() + '.json')
        if checkpoint_path.is_file() and not checkpoint_path.is_symlink():
            saved = load(checkpoint_path)
            saved_item = saved.get('item', {})
            if (saved.get('group_identity') == group_identity and saved_item.get('fingerprint') == group['fingerprint']
                    and saved_item.get('members') == group['members'] and (
                        (saved_item.get('diagnosis') and 'error' not in saved_item) or
                        (saved.get('live') and finalizing_live(config) and model_failure(saved_item)))):
                print(f'[AI 续诊] {label}：复用已完成的诊断。', flush=True)
                return saved_item
        item = new_item(group)
        if STOP.is_set():
            item['error'] = 'AI diagnosis interrupted by user; saved evidence can be diagnosed later'
            return item
        analysis_started = time.monotonic()
        if not config['ai']['enabled']:
            item['diagnosis'] = ai_adapter.unavailable_report(
                'AI 诊断未启用；具体错误现象请查看代表记录。',
                '先核对日志与源码并按需补充波形，再决定是否修改；未自动应用修复。')
        else:
            with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as error:
                environment = adapter_environment(config['ai'])
                external = config.get('external_emu', {})
                if external.get('enabled'):
                    environment['STING_DUT_ROOT'] = external['source_checkout']
                    environment['STING_NEMU_ROOT'] = external.get('nemu_checkout', external['source_checkout'])
                process = subprocess.Popen(config['ai']['command'], stdin=subprocess.PIPE, stdout=output, stderr=error,
                                           start_new_session=True, env=environment)
                try:
                    adapter_group = {key: value for key, value in group.items() if key != 'replay'}
                    communicate_interruptibly(process, canonical(dict(contract=CONTRACT, group=adapter_group, ai=config['ai'],
                                                       dut=config['dut'], source_references=list(source_references),
                                                       run=output_directory(directory).name,
                                                       replay=debug.adapter_evidence(group.get('replay')),
                                                       artifacts=load(directory / 'artifacts.json') if
                                                       (directory / 'artifacts.json').is_file() else None,
                                                       budget_state_dir=config['ai'].get('budget_state_dir',
                                                           str(Path(config['paths']['results']) / 'ai-state')),
                                                       state_dir=str(Path(config['paths']['results']) / 'ai-state'))),
                                        timeout=None)
                    output.seek(0)
                    text = output.read(65537).decode(errors='replace')
                    error.seek(0)
                    raw_details = error.read(262145)
                    if len(raw_details) > 262144:
                        raise ValueError('adapter metadata exceeded 256 KiB; refusing truncated evidence status')
                    details = ai_adapter.redact(raw_details.decode(errors='replace'),
                                                environment.get(config['ai'].get('api_key_env', 'SUB2API_API_KEY'), ''))
                    metadata = {}
                    if details.strip():
                        item['adapter_metadata'] = details.strip()
                        try:
                            metadata = json.loads(details)
                        except ValueError:
                            metadata = {}
                        if isinstance(metadata, dict) and isinstance(metadata.get('evidence_assessment'), dict):
                            item['evidence_assessment'] = metadata['evidence_assessment']
                        if isinstance(metadata, dict) and metadata.get('evidence_cache_sha256'):
                            bundle = ai_adapter.read_evidence_bundle(
                                metadata, Path(config['paths']['results']) / 'ai-state')
                            if bundle.get('fingerprint') != group['fingerprint']:
                                raise ValueError('adapter evidence belongs to a different case')
                            item['evidence_bundle'] = bundle
                            item['evidence_assessment'] = bundle['evidence_assessment']
                    if text.strip() and len(text.encode()) <= 65536:
                        item['diagnosis'] = ai_adapter.validate_text(ai_adapter.redact(
                            text, environment.get(config['ai'].get('api_key_env', 'SUB2API_API_KEY'), '')))
                    if (config.get('simulation', {}).get('build_profile') or debug.replay_settings(config)['enabled']):
                        bundle = item.get('evidence_bundle', {})
                        records = bundle.get('tool_evidence', [])
                        mandatory = ai_adapter.mandatory_reads(records,
                            source_required=True, waveform_required=(group.get('replay') or {}).get('status') == 'captured')
                        observed = ai_adapter.assess_evidence(records, bundle.get('causal_review'),
                            required=item.get('evidence_assessment', {}).get('causal_review_required') is True,
                            replay=group.get('replay'))
                        observed['mandatory_reads'] = mandatory
                        investigation = (bundle.get('evidence_assessment') or {}).get('investigation')
                        if isinstance(investigation, dict):
                            observed['adapter_investigation'] = investigation
                            comparison = investigation.get('competing_hypotheses')
                            if comparison is not None and not comparison.get('complete'):
                                observed['causal_chain_complete'] = False
                                observed['missing_evidence'].append('竞争假设证据未闭合')
                        item['evidence_assessment'] = observed
                        if bundle:
                            item['evidence_bundle'] = dict(bundle, evidence_assessment=observed)
                        if not mandatory['complete']:
                            cause = str(metadata.get('error') or '')
                            raise RuntimeError((cause + '；' if cause else '') +
                                               '必须取证未完成：' + '；'.join(mandatory['missing']))
                    if process.returncode or len(text.encode()) > 65536:
                        raise RuntimeError('adapter failed or output exceeded 64 KiB: ' +
                                           str(metadata.get('error') or details))
                    item['diagnosis'] = ai_adapter.validate_text(ai_adapter.redact(
                        text, environment.get(config['ai'].get('api_key_env', 'SUB2API_API_KEY'), '')))
                except Exception as failure:
                    item['error'] = str(failure)
                finally:
                    kill_group(process)
                    process.wait()
        item['analysis_elapsed_seconds'] = round(time.monotonic() - analysis_started, 3)
        if (item.get('diagnosis') and 'error' not in item) or (live and model_failure(item)):
            write_json(checkpoint_path, dict(group_identity=group_identity, item=item, saved_at=time.time(), live=live))
        print(f'[AI 结果] {label}：' + ('失败，详见报告。' if 'error' in item else
              '建议已生成，根因结论仍需核验。'), flush=True)
        return item

    return analyze


def new_item(group):
    return dict(fingerprint=group['fingerprint'], status='pending_human_review',
                scope=group.get('scope', 'group'), members=group['members'])


def analyze_groups(directory, config, groups, source_references, ai_slots, on_result=None):
    """Run independent adapters with a single progress writer and stable report ordering."""
    if not groups:
        return []
    ai = config['ai']
    analyze = case_analyzer(directory, config, source_references)
    # Keep at most ai_slots futures in flight, including on large static regressions.
    workers = min(ai_slots, len(groups)) if ai['enabled'] else 1
    result = [None] * len(groups)
    active = {}
    submitted = failed = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        while active or submitted < len(groups):
            while len(active) < workers and submitted < len(groups) and not STOP.is_set():
                group = groups[submitted]
                label = group.get('execution', {}).get('path') or group['fingerprint']
                active[pool.submit(analyze, group, label)] = (submitted, label, time.monotonic())
                submitted += 1
            if not active:
                break
            now = time.monotonic()
            running = [dict(case=label, elapsed_seconds=round(now - start)) for _, label, start in active.values()]
            completed = submitted - len(active)
            names = '、'.join(f"{row['case']} ({row['elapsed_seconds']} 秒)" for row in running)
            report_progress(directory, 'ai_analysis',
                            f'AI 分析已完成 {completed}/{len(groups)}，其中失败 {failed}，进行中 {len(active)}：{names}',
                            completed=completed, total=len(groups), failed=failed, active=len(active), running=running)
            done, _ = wait(active, timeout=30, return_when=FIRST_COMPLETED)
            for future in done:
                index, label, _ = active.pop(future)
                try:
                    item = future.result()
                except Exception as error:
                    item = new_item(groups[index])
                    item['error'] = str(error)
                    print(f'[AI 结果] {label}：诊断任务异常，详见报告。', flush=True)
                result[index] = item
                failed += 'error' in item
                if on_result is not None:
                    on_result(item)
    for index in range(submitted, len(groups)):
        result[index] = dict(new_item(groups[index]), error='AI diagnosis interrupted before launch')
    return result


def main():
    parser = argparse.ArgumentParser(description='STING frozen-manifest regression')
    commands = parser.add_subparsers(dest='command', required=True)
    add_queue_commands(commands)
    progress = commands.add_parser('progress', help='show live totals, defaulting to the latest local debug run')
    location = progress.add_mutually_exclusive_group()
    location.add_argument('--run-dir', type=Path)
    location.add_argument('--ci', action='store_true', help='use the most recently logged CI run')
    batch_arguments(commands.add_parser('batch', help='plan or advance full regression batches'))
    inspect_arguments(commands.add_parser('inspect', help='inspect Verilator EMU threads without running it'))
    for command in ['workflow-config', 'inventory', 'convert', 'plan']:
        child = commands.add_parser(command)
        child.add_argument('--config', required=True)
        child.add_argument('--preset', choices=['pilot10', 'pilot20', 'pilot100', 'full'])
        if command == 'plan':
            child.add_argument('--run-id', required=True)
        if command == 'convert':
            child.add_argument('--input', required=True)
            child.add_argument('--output', required=True)
    for command in ['run', 'summarize', 'diagnose']:
        child = commands.add_parser(command)
        child.add_argument('--run-dir', required=True)
        if command == 'run':
            child.add_argument('--server', required=True)
            add_slots_argument(child)
        if command == 'diagnose':
            add_slots_argument(child, replay=True)
            add_ai_slots_argument(child)
            child.add_argument('--allow-incomplete', action='store_true',
                               help='diagnose completed shared-queue failures while running or after interruption')
            child.add_argument('--ai-config', help='override only AI settings; leave the frozen run untouched')
            child.add_argument('--replay-config', help='override only replay settings for bounded local evidence collection')
            child.add_argument('--reuse-replay', action='store_true',
                               help='verify and reuse saved replay evidence; never start an EMU')
            child.add_argument('--source', action='append', default=[], help='bounded allowed source path[:line]')
    arguments = parser.parse_args()
    if arguments.command == 'progress':
        return show_progress(arguments)
    if arguments.command == 'batch':
        return batch_command(arguments)
    if arguments.command == 'inspect':
        return inspect_command(arguments)
    if arguments.command in ['start', 'queue-status']:
        return dispatch_queue(arguments)
    if arguments.command in ['workflow-config', 'inventory', 'convert', 'plan']:
        config = preset(load_config(arguments.config), arguments.preset)
    if arguments.command == 'workflow-config':
        print(json.dumps(dict(controller_labels=config['servers'][0]['labels'], config=config)))
    elif arguments.command == 'plan':
        print(plan(config, arguments.run_id))
    elif arguments.command == 'run':
        return run(arguments.run_dir, name(arguments.server), slots=arguments.slots)
    elif arguments.command == 'summarize':
        return 0 if summarize(arguments.run_dir)['ok'] else 1
    elif arguments.command == 'diagnose':
        return diagnose(arguments.run_dir, arguments.ai_config, arguments.source, arguments.allow_incomplete,
                        arguments.replay_config, arguments.reuse_replay, arguments.replay_slots, arguments.ai_slots)
    elif arguments.command in ['inventory', 'convert']:
        scratch = local_scratch(config['paths']['scratch'], config['resources']['minimum_disk_free_gib'])
        maximum = config['execution']['max_decoded_mib'] * 1024 ** 2
        if arguments.command == 'convert':
            destination = Path(arguments.output).resolve()
            if filesystem_type(destination.parent).startswith(('nfs', 'cifs', 'fuse')):
                raise RuntimeError('converted images must be written to local storage')
            with decoded_elf(arguments.input, scratch, maximum) as source:
                print(json.dumps(convert_elf(source, destination, config['execution']['memory_base'],
                                             config['execution']['memory_bytes'])))
        else:
            failed = False
            for entry in select(config, inventory_entries(config)):
                try:
                    with decoded_elf(Path(config['paths']['corpus']) / entry['path'], scratch, maximum) as source:
                        info = elf_layout(source, config['execution']['memory_base'], config['execution']['memory_bytes'])
                    print(json.dumps(dict(entry=entry, status='valid', elf=info)))
                except InputError as error:
                    failed = True
                    print(json.dumps(dict(entry=entry, status='validation_error', error=str(error))))
            return int(failed)
    return 0


# Static batch planning and continuation
# --------------------------------------

def prepare_batches(config, run_id):
    config = preset(config, 'full')
    if not config['deployment']['pilot100_accepted']:
        raise ValueError('full automation requires accepted pilot100 report in deployment.pilot100_accepted')
    entries = select(config, inventory_entries(config))
    if len(entries) != config['batch']['expected_full_cases']:
        raise ValueError('full corpus count differs from expected_full_cases')
    calibration_path = config['batch']['calibration_summary']
    if not calibration_path:
        raise ValueError('非代表性样本禁止外推: calibration_summary from a representative pilot100 is required')
    summary = load(calibration_path)
    if (not summary['ok'] or summary['total'] != 100 or summary['selection'] != 'random' or
            not summary.get('extrapolation_eligible')):
        raise ValueError('非代表性样本禁止外推: calibration must be a passing representative pilot100 summary')
    throughput = summary.get('instructions_per_slot_second')
    efficiency = summary.get('concurrency_utilization')
    if (throughput is None or not math.isfinite(throughput) or throughput <= 0 or
            efficiency is None or not math.isfinite(efficiency) or not 0 < efficiency <= 1):
        raise ValueError('calibration needs complete measured instruction throughput and concurrency utilization')
    total_instructions = summary.get('total_instructions')
    slot_seconds = summary.get('slot_seconds')
    if (summary.get('instruction_counted_cases') != summary['total'] or
            not isinstance(total_instructions, int) or total_instructions <= 0 or
            not isinstance(slot_seconds, (int, float)) or not math.isfinite(slot_seconds) or slot_seconds <= 0 or
            not math.isclose(throughput, total_instructions / slot_seconds, rel_tol=1e-9)):
        raise ValueError('calibration instruction coverage or throughput arithmetic is inconsistent')
    artifacts = artifact_info(config)
    if (summary.get('dut', {}).get('commit') != config['dut']['commit'] or any(
            summary.get('artifacts', {}).get(key, {}).get('sha256') != artifacts[key]['sha256']
            for key in ['emu', 'nemu'])):
        raise ValueError('calibration DUT/EMU/NEMU differs from full run')
    seconds = config['batch']['mean_instructions'] / throughput
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError('invalid calibrated seconds per case')
    budget = config['batch']['job_hours'] * 3600 * config['batch']['safety_fraction']
    measured = summary.get('server_slots', {})
    # A new host has no calibration data. Estimate one case at a time until measured.
    capacities = {server['name']: measured.get(server['name'], 1) for server in config['servers']}
    if any(type(value) is not int or value < 1 for value in capacities.values()):
        raise ValueError('invalid measured server capacity')
    slots = sum(capacities.values())
    estimated_capacity = math.floor(budget * slots * efficiency / seconds)
    worst_case = ((config['execution']['retries'] + 1) * config['execution']['timeout_seconds'] +
                  config['resources']['admission_timeout_seconds'] + 60)
    waves = math.floor(budget / worst_case)
    max_cases_by_server = {host: waves * count for host, count in capacities.items()}
    hard_capacity = sum(max_cases_by_server.values())
    capacity = min(estimated_capacity, hard_capacity)
    if capacity < len(config['servers']):
        raise ValueError('batch budget cannot fit one worst-case test per server')
    root = Path(config['paths']['results']) / name(run_id)
    root.mkdir(parents=True)
    write_json(root / 'config.json', config)
    write_json(root / 'selection.json', entries)
    chunks = [entries[index:index + capacity] for index in range(0, len(entries), capacity)]
    batch_entries = []
    for index, chunk in enumerate(chunks):
        batch_config = json.loads(json.dumps(config))
        batch_config['paths']['results'] = str(root)
        batch_config['execution']['shard_timeout_seconds'] = budget
        directory = plan(batch_config, f'batch-{index:05d}', chunk, artifacts,
                                    max_cases_by_server=max_cases_by_server)
        batch_entries.append(dict(run_dir=str(directory), seal_sha256=digest(directory / 'seal.json')))
    state = dict(schema=1, batches=batch_entries, total=len(entries), cases_per_batch=capacity,
                 max_cases_per_server=max(max_cases_by_server.values()), max_cases_by_server=max_cases_by_server,
                 shard_timeout_seconds=budget,
                 seconds_per_case=seconds, job_hours=config['batch']['job_hours'],
                 instructions_per_slot_second=throughput, concurrency_utilization=efficiency,
                 estimated_effective_instructions_per_second=throughput * slots * efficiency,
                 calibration_summary=str(calibration_path), calibration_sha256=digest(calibration_path),
                 safety_fraction=config['batch']['safety_fraction'])
    write_json(root / 'batches.json', state)
    write_json(root / 'batch-seal.json', {
        relative: digest(root / relative) for relative in ['config.json', 'selection.json', 'batches.json']})
    return root


def batch_finished(summary):
    # A fully accounted CI batch may contain findings. Keep ok for the PASS verdict.
    return (summary['total'] > 0 and not summary['errors'] and not summary['infrastructure_errors']
            and not summary['missing'] and min(summary['passed'], summary['failed'], summary['input_errors']) >= 0
            and summary['passed'] + summary['failed'] + summary['input_errors'] == summary['total'])


def current_batch(root, index, results_root, *, ci=False):
    root = Path(root).resolve()
    if root.parent != Path(results_root).resolve():
        raise ValueError('batch root must be directly under configured shared results')
    sealed = load(root / 'batch-seal.json')
    if set(sealed) != {'config.json', 'selection.json', 'batches.json'}:
        raise ValueError('incomplete or unexpected batch seal')
    for relative, expected in sealed.items():
        if digest(root / relative) != expected:
            raise ValueError('batch plan changed')
    state = load(root / 'batches.json')
    if index < 0 or index >= len(state['batches']):
        raise ValueError('batch index outside plan')
    if index:
        previous = Path(state['batches'][index - 1]['run_dir']) / 'summary.json'
        summary = load(previous)
        if not (batch_finished(summary) if ci else summary['ok']):
            raise ValueError('previous batch is not ready for continuation')
    entry = state['batches'][index]
    directory = Path(entry['run_dir'])
    if directory.parent != root or digest(directory / 'seal.json') != entry['seal_sha256']:
        raise ValueError('batch seal changed')
    config, _ = verify(directory)
    return root, state, directory, config


def aggregate_batches(root):
    root = Path(root)
    state = load(root / 'batches.json')
    groups = {}
    total = passed = finished = 0
    failures = []
    for index, entry in enumerate(state['batches']):
        path = Path(entry['run_dir']) / 'summary.json'
        if not path.exists():
            continue
        summary = load(path)
        finished += 1
        total += summary['total']
        passed += summary['passed']
        if not summary['ok']:
            failures.append(index)
        for item in summary['groups']:
            group = groups.setdefault(item['fingerprint'], dict(fingerprint=item['fingerprint'],
                                                               category=item['category'], members=[]))
            group['members'].extend(dict(batch=index, case_id=member, representative=item['representative'])
                                    for member in item['members'])
    result = dict(finished_batches=finished, planned_batches=len(state['batches']), total=total,
                  expected_total=state['total'], passed=passed, failed_batches=failures, groups=list(groups.values()),
                  ok=finished == len(state['batches']) and passed == state['total'] and not failures)
    write_json(root / 'summary.json', result)
    (root / 'summary.md').write_text(
        f'# STING full regression\n- Batches: {finished}/{len(state["batches"])}\n'
        f'- Cases summarized: {total}/{state["total"]}; PASS: {passed}\n'
        f'- Failed batches: {failures}; merged failure groups: {len(groups)}\n'
        f'- Complete and passing: {result["ok"]}\n')
    return result


def batch_arguments(parser):
    parser.add_argument('batch_action', choices=['prepare', 'current', 'aggregate'])
    parser.add_argument('--config', required=True)
    parser.add_argument('--run-id')
    parser.add_argument('--root')
    parser.add_argument('--index', type=int, default=0)


def batch_command(arguments):
    config = validate(load_config(arguments.config))
    if arguments.batch_action == 'prepare':
        if not arguments.run_id:
            raise ValueError('prepare needs --run-id')
        print(prepare_batches(config, arguments.run_id))
    else:
        if not arguments.root:
            raise ValueError(f'{arguments.batch_action} needs --root')
        root, state, directory, _ = current_batch(arguments.root, arguments.index, config['paths']['results'])
        if arguments.batch_action == 'current':
            print(json.dumps(dict(root=str(root), run_dir=str(directory),
                                  matrix=load(directory / 'matrix.json'),
                                  next_index=arguments.index + 1 if arguments.index + 1 < len(state['batches']) else None)))
        else:
            print(json.dumps(aggregate_batches(root)))
    return 0


# Multi-host work queue
# ---------------------

def atomic_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    with temporary.open('x') as output:
        json.dump(value, output, ensure_ascii=False)
        output.write('\n')
        output.flush()
        os.fsync(output.fileno())
    temporary.replace(path)


def failure_limit(config):
    value = config.get('queue', {}).get('stop_after_failures', 0)
    if type(value) is not int or value < 0:
        raise ValueError('queue.stop_after_failures must be a nonnegative integer')
    # Worker-local --num can be zero even when the global manifest is bounded.
    return 0 if config.get('execution', {}).get('limit', 0) else value


def queue_config(config, selection, total, seed):
    config = copy.deepcopy(config)
    config['servers'] = [dict(name='queue-worker', kind='epyc', labels=['self-hosted', 'epyc'])]
    config['execution'].update(selection=selection, limit=total, selection_seed=seed, minimum_servers=1)
    if config['execution'].get('diff', True) and not config.get('external_emu', {}).get('enabled'):
        config['execution']['crosscheck_diff'] = True
    resolve_simulation(config)
    return validate(config)


def contract(config):
    result = copy.deepcopy(config)
    result.pop('servers')
    result['resources'].pop('max_workers', None)
    return hashlib.sha256(canonical(result)).hexdigest()


def filelist_entries(config):
    corpus = Path(config['paths']['corpus']).resolve(strict=True)
    list_name = Path(config.get('queue', {}).get('filelist', 'filelist.txt'))
    source = list_name if list_name.is_absolute() else corpus / list_name
    contents = source.read_bytes()
    names = []
    for number, line in enumerate(contents.decode('utf-8').splitlines(), 1):
        if not line.strip():
            continue
        candidate = Path(line.strip())
        if candidate.is_absolute():
            try:
                candidate = candidate.relative_to(corpus)
            except ValueError as error:
                raise ValueError(f'filelist line {number}: path outside corpus') from error
        if len(candidate.parts) != 1 or not candidate.name.endswith(('.elf', '.elf.zst')):
            raise ValueError(f'filelist line {number}: expected a flat ELF filename')
        names.append(candidate.name)
    if not names or len(set(names)) != len(names):
        raise ValueError('filelist is empty or contains duplicate cases')
    available = {entry['path']: entry for entry in inventory_entries(config)}
    if any(filename not in available for filename in names):
        raise ValueError('filelist contains a missing, symlink, or nonregular case')
    return sorted((available[filename] for filename in names), key=lambda entry: entry['path']), contents


class SharedQueue:
    def __init__(self, directory):
        self.directory = state_directory(directory)
        ready = load(self.directory / 'ready.json')
        for filename, expected in ready['hashes'].items():
            if digest(self.directory / filename) != expected:
                raise RuntimeError(f'queue frozen file changed: {filename}')
        self.config = validate(load(self.directory / 'config.json'))
        self.failure_limit = failure_limit(self.config)
        self.entries = load(self.directory / 'manifest.json')
        self.artifacts = load(self.directory / 'artifacts.json')
        self.contract = ready['contract']
        self.cursor = 0
        self.releases = set()

    @classmethod
    def join(cls, config, queue_name, inherit_selection=()):
        directory = queue_directory(config, queue_name)
        if config.get('queue', {}).get('compact_output', False):
            directory = directory / '.sting'
        else:
            directory = state_directory(directory)
        directory.mkdir(parents=True, exist_ok=True)
        initializer = False
        try:
            (directory / 'initializing').mkdir()
            initializer = True
        except FileExistsError:
            pass
        if initializer:
            try:
                entries, original = filelist_entries(config)
                chosen = select(config, entries)
                artifacts = artifact_info(config)
                (directory / 'claims').mkdir()
                (directory / 'sessions').mkdir()
                (directory / 'filelist.original.txt').write_bytes(original)
                (directory / 'manifest.txt').write_text(''.join(entry['path'] + '\n' for entry in chosen))
                for filename, value in [('config.json', config), ('manifest.json', chosen),
                                        ('artifacts.json', artifacts)]:
                    atomic_json(directory / filename, value)
                filenames = ['config.json', 'manifest.json', 'artifacts.json',
                             'filelist.original.txt', 'manifest.txt']
                atomic_json(directory / 'ready.json', dict(
                    total=len(chosen), contract=contract(config), hashes={filename: digest(directory / filename)
                                                     for filename in filenames}))
            except Exception as error:
                atomic_json(directory / 'initialization-error.json', dict(error=str(error)))
                raise
        deadline = time.monotonic() + config.get('queue', {}).get('initialization_timeout_seconds', 300)
        while not (directory / 'ready.json').exists():
            if (directory / 'initialization-error.json').exists():
                raise RuntimeError(f'queue initialization failed; inspect {directory}; use a new queue name')
            if STOP.is_set() or time.monotonic() >= deadline:
                raise RuntimeError(f'queue initialization incomplete: {directory}; no automatic takeover')
            time.sleep(0.1)
        queue = cls(directory)
        requested = copy.deepcopy(config)
        for key in inherit_selection:
            requested['execution'][key] = queue.config['execution'][key]
        if queue.contract != contract(requested):
            # Verify the original contract before comparing an older queue
            # without the retired scheduling fields. Never rewrite frozen files.
            if (queue.contract != contract(queue.config) or
                    contract(remove_legacy_limits(copy.deepcopy(queue.config))) !=
                    contract(remove_legacy_limits(requested))):
                raise RuntimeError('queue settings differ from the frozen queue; use identical settings or a new --queue')
        for key, artifact in queue.artifacts.items():
            if digest(config['paths'][key]) != artifact['sha256']:
                raise RuntimeError('EMU/NEMU changed since queue creation; use a new queue')
        return queue

    def claim(self, owner):
        while self.cursor < len(self.entries) and not STOP.is_set():
            if self.stopped():
                return None
            entry = self.entries[self.cursor]
            self.cursor += 1
            bucket = self.directory / 'claims' / entry['id'][:2]
            bucket.mkdir(exist_ok=True)
            destination = bucket / entry['id']
            try:
                destination.mkdir()
            except FileExistsError:
                continue
            atomic_json(destination / 'owner.json', dict(owner, id=entry['id'], path=entry['path'],
                                                        claimed_at=time.time()))
            return entry
        return None

    def release_unfinished(self, hostname, worker_run):
        # Called on the original host only, after the worker exited and while
        # holding its local HostLock. NFS is mounted with nolock on the cluster.
        if not worker_run:
            raise ValueError('missing worker run identifier')
        sessions = {}
        for path in (self.directory / 'sessions').glob('*/started.json'):
            info = load(path)
            if (info.get('hostname') == hostname and info.get('worker_run') == worker_run
                    and info.get('session') == path.parent.name and not (path.parent / 'complete.json').exists()):
                sessions[path.parent.name] = path.parent
        if not sessions:
            return 0
        count = 0
        for entry in self.entries:
            claim = self.directory / 'claims' / entry['id'][:2] / entry['id']
            if (claim / 'result.json').exists():
                continue
            try:
                owner = load(claim / 'owner.json')
            except FileNotFoundError:
                # Another host may be returning its own claims concurrently.
                continue
            session = sessions.get(owner.get('session'))
            if (session is None or owner.get('hostname') != hostname or
                    owner.get('id') != entry['id'] or owner.get('path') != entry['path']):
                continue
            archive = session / 'released'
            archive.mkdir(exist_ok=True)
            # Only one host may release this session. Keep its original owner
            # record, then let workers compete with the same atomic mkdir.
            claim.rename(archive / entry['id'])
            count += 1
        for session in sessions.values():
            if (session / 'released').is_dir():
                atomic_json(session / 'released.json', dict(time=time.time(), host=hostname))
        return count

    def pending_hint(self):
        if self.stopped():
            return False
        while self.cursor < len(self.entries):
            case_id = self.entries[self.cursor]['id']
            if not (self.directory / 'claims' / case_id[:2] / case_id).exists():
                return True
            self.cursor += 1
        # A node may have returned claims behind this worker's cursor.
        released = set((self.directory / 'sessions').glob('*/released.json'))
        if released - self.releases:
            self.releases = released
            self.cursor = 0
            return self.pending_hint()
        return False

    def finish(self, entry, owner, record):
        destination = self.directory / 'claims' / entry['id'][:2] / entry['id']
        claimed = load(destination / 'owner.json')
        if claimed['session'] != owner['session'] or record['id'] != entry['id'] or record['path'] != entry['path']:
            raise RuntimeError('claim ownership/result mismatch')
        if (destination / 'result.json').exists():
            raise RuntimeError('claim already has a terminal result')
        record = archive_failure_logs(self.config, record, destination)
        atomic_json(destination / 'result.json', dict(record, hostname=owner['hostname'], session=owner['session']))
        if self.config.get('queue', {}).get('live_diagnosis') and record['status'] not in ('pass', 'interrupted'):
            # A notification is only a hint. The controller reads the atomic result from its manifest path.
            try:
                inbox = self.directory / 'diagnosis-ready'
                inbox.mkdir(exist_ok=True)
                (inbox / entry['id']).touch(exist_ok=True)
            except OSError as error:
                print(f'[诊断] 通知失败，将在汇总时补查 {entry["path"]} {error}', flush=True)
        if self.failure_limit and self_check_status(record, record.get('no_diff')) == 'failed':
            failures = self.directory / 'failure-count'
            failures.mkdir(exist_ok=True)
            (failures / entry['id']).mkdir(exist_ok=True)
            count = sum(1 for path in failures.iterdir() if path.is_dir())
            if count >= self.failure_limit and not self.stopped():
                atomic_json(self.directory / 'stop-after-failures.json', dict(
                    reason='failure_limit', limit=self.failure_limit, failed=count, time=time.time()))
                print(f'全局自检失败已达停止阈值 {self.failure_limit}；停止领取新用例，'
                      '等待在途测试和诊断完成。', flush=True)

    def stopped(self):
        return bool(self.failure_limit) and (self.directory / 'stop-after-failures.json').is_file()

    def status(self, *, failures=None):
        counts = dict(total=len(self.entries), pending=0, unfinished=0, passed=0, failed=0,
                      self_check_failed=0, diff_only=0, infrastructure_errors=0)
        worker_errors = set()
        instruction_counts = []
        elapsed = 0
        for entry in self.entries:
            check_entry(self.config, entry)
            destination = self.directory / 'claims' / entry['id'][:2] / entry['id']
            if not destination.exists():
                counts['pending'] += 1
            elif not (destination / 'result.json').exists():
                counts['unfinished'] += 1
            else:
                record = load(destination / 'result.json')
                if record['id'] != entry['id'] or record['path'] != entry['path']:
                    raise RuntimeError('queue result does not match manifest')
                passed = record['status'] == 'pass'
                if passed:
                    attempts = record.get('attempts', [])
                    if (not attempts or attempts[-1].get('returncode') != 0 or
                            'HIT GOOD TRAP' not in attempts[-1].get('evidence', '')):
                        raise RuntimeError('invalid PASS evidence in queue result')
                    if any(attempt.get('instruction_limit_hit') or
                           (attempt.get('instructions') is not None and
                            attempt['instructions'] >= instruction_cap(self.config)) for attempt in attempts):
                        raise RuntimeError('instruction-limited case cannot PASS')
                if not passed and failures is not None:
                    failures.append({key: record.get(key) for key in
                                     ('id', 'path', 'status', 'evidence', 'seed', 'input_sha256', 'no_diff')})
                counts['passed' if passed else 'failed'] += 1
                check = record.get('no_diff')
                outcome = self_check_status(record, check)
                counts['self_check_failed'] += outcome == 'failed'
                counts['diff_only'] += outcome == 'pass'
                if case_execution_error(record):
                    counts['infrastructure_errors'] += 1
                    worker_errors.add(record.get('hostname', '').split('.')[0])
                elapsed += record['elapsed_seconds']
                instruction_counts.append(case_counters(record)['instructions'])
        complete = counts['pending'] == 0 and counts['unfinished'] == 0
        stopped = self.stopped()
        measured = bool(instruction_counts) and all(value is not None for value in instruction_counts)
        total = sum(instruction_counts) if measured else None
        return dict(counts, complete=complete, ok=complete and counts['failed'] == 0,
                    worker_errors=sorted(worker_errors),
                    stopped=stopped, stop_reason='failure_limit' if stopped else None,
                    stop_after_failures=self.failure_limit,
                    diagnosis_ready=complete or (stopped and counts['unfinished'] == 0),
                    slot_seconds=elapsed, total_instructions=total,
                    instructions_per_slot_second=total / elapsed if measured and elapsed > 0 else None,
                    extrapolation_eligible=False,
                    extrapolation_note='非代表性样本禁止外推；共享队列不是冻结的 pilot100 验收',
                    unfinished_note='unfinished 包含正在运行或尚未安全释放的领取')


def clean_ci_scratch(config, current):
    """Under the local host lock, prune only recognizable, disposable CI copies."""
    root = Path(config['paths']['scratch']).resolve()
    results = Path(config['paths']['results']).resolve()
    hostname = socket.gethostname()
    cutoff = time.time() - 86400
    removed = 0

    def owned(path):
        return path.resolve() == path and path.stat().st_uid == os.getuid()

    def discard(path, expected):
        nonlocal removed
        if (expected and path.is_file() and owned(path) and path.stat().st_mtime < cutoff
                and digest(path) == expected):
            size = path.stat().st_size
            path.unlink()
            removed += size

    # Leave waveforms, reports, checkpoints and all shared files in place.
    for marker in root.glob('sting-replay-*/*/evidence.json'):
        try:
            if not owned(marker) or marker.stat().st_mtime >= cutoff or marker.stat().st_size > 4 * 1024 ** 2:
                continue
            info = load(marker)
            profile = Path(info['original_simulation']['build_profile'])
            run = profile.parents[2]
            if (run.parent != results or run.name == current or profile != run / '.sting/ci/profile.json'
                    or not (run / '.github-run-id').is_file() or info['hostname'] != hostname
                    or marker.parent.name != info['case_id']):
                continue
            for filename, key in [('emu', 'debug_emu_sha256'), ('nemu.so', 'nemu_sha256'),
                                  ('input.elf', 'input_sha256'), ('input.elf.zst', 'input_sha256')]:
                discard(marker.parent / filename, info.get(key))
        except (OSError, ValueError, TypeError, KeyError, IndexError, RuntimeError):
            continue
    for session in root.glob(f'result*/{hostname}/*'):
        try:
            run = session.parent.parent.name
            if (run == current or not re.fullmatch('[0-9a-f]{32}', session.name) or not owned(session)
                    or session.stat().st_mtime >= cutoff or not (results / run / '.github-run-id').is_file()):
                continue
            state = results / run / '.sting'
            record = load(state / 'sessions' / session.name / 'complete.json')
            if record['session'] != session.name or record['hostname'] != hostname:
                continue
            for log in session.glob('*/attempt-*.log'):
                case = log.parent.name
                if not re.fullmatch('[0-9a-f]{24}', case):
                    continue
                archived = state / 'claims' / case[:2] / case / log.name
                if archived.is_file() and not archived.is_symlink():
                    discard(log, digest(archived))
                    with contextlib.suppress(OSError):
                        log.parent.rmdir()
            with contextlib.suppress(OSError):
                session.rmdir()
        except (OSError, ValueError, TypeError, KeyError, RuntimeError):
            continue
    if removed:
        print(f'[磁盘清理] 已清理历史 CI 暂存副本 {removed / GIB:.2f} GiB。', flush=True)


def queue_preflight(config, *, ci=False):
    if 'EPYC' not in read('/proc/cpuinfo'):
        raise RuntimeError('real regressions require an EPYC server')
    for command in [['free', '-h'], ['nproc'], ['lscpu', '-e'], ['uptime']]:
        completed = subprocess.run(command, capture_output=True, text=True, check=True)
        print(completed.stdout, end='', flush=True)
    local_scratch(config['paths']['scratch'], 0 if ci else config['resources']['minimum_disk_free_gib'])


def run_queue(queue, config, number, slots=0, *, ci=False, live=None):
    import debug
    hostname = name(socket.gethostname())
    session = uuid.uuid4().hex
    owner = dict(hostname=hostname, pid=os.getpid(), session=session)
    output = queue.directory / 'sessions' / session
    output.mkdir()
    started = time.monotonic()
    claimed = 0
    completed = 0
    failed = 0
    infrastructure_errors = 0
    exhausted = False
    disk = DiskBudget(config['paths']['scratch'], config['resources']['minimum_disk_free_gib'])
    per_case = max(case_disk_bytes(config, entry) for entry in queue.entries)
    scratch = Path(config['paths']['scratch']) / output_directory(queue.directory).name / hostname / session
    peak_active = 0
    # The lighter reservation is for dispatch only. Preserve RSS and cgroup limits at execution.
    resources = config['resources']
    test_gib = resources.get('test_reservation_gib', resources['memory_gib_per_test'])
    admission = dict(config, resources=dict(resources, memory_gib_per_test=test_gib))
    case_count = min(number or len(queue.entries), len(queue.entries))
    workers = worker_count(case_count, slots)
    checks = dict(diff_only=0, self_check_failed=0, stop_after_failures=queue.failure_limit)
    session_record = dict(owner, requested=number, slots=slots, started_at=time.time())
    if ci:
        session_record['worker_run'] = os.environ.get('STING_WORKER_RUN')
    atomic_json(output / 'started.json', session_record)
    print(f'host={hostname} queue={queue.directory} num={number or "ALL"} concurrency={slots or "auto"}', flush=True)
    with HostLock(config['paths']['scratch']) as host_lock, contextlib.ExitStack() as stack:
        if ci:
            # Keep the host fenced even if the controller dies before an EMU.
            config = dict(config, _worker_lock_fd=host_lock.handle.fileno())
            clean_ci_scratch(config, output_directory(queue.directory).name)
        if live is not None:
            try:
                live.start(stack, disk)
            except (OSError, ValueError, RuntimeError) as error:
                print(f'[诊断] 并行诊断不可用，汇总时补查。{error}', flush=True)
                live = None
        heartbeat = output / 'testing'
        next_heartbeat = 0
        scratch.mkdir(parents=True)
        try:
            artifact_files = simulation_files(config)
            staging_size = sum(Path(config['paths'][key]).stat().st_size for key, _ in artifact_files)
            staging_wait = None
            while True:
                try:
                    disk.check(staging_size)
                    for key, local_name in artifact_files:
                        shutil.copy2(config['paths'][key], scratch / local_name)
                        if digest(scratch / local_name) != queue.artifacts[key]['sha256']:
                            raise RuntimeError('artifact changed during local staging')
                    if staging_wait is not None:
                        print(f'[资源恢复] {hostname} 磁盘空间已恢复，仿真器暂存完成。', flush=True)
                    break
                except (DiskBusy, OSError) as error:
                    if not ci or (isinstance(error, OSError) and error.errno != errno.ENOSPC):
                        raise
                    for _, filename in artifact_files:
                        (scratch / filename).unlink(missing_ok=True)
                    if not queue.pending_hint():
                        exhausted = True
                        break
                    deadline = config['execution'].get('shard_timeout_seconds')
                    if STOP.is_set() or (deadline is not None and time.monotonic() - started >= deadline):
                        raise RuntimeError('worker stopped while waiting for local staging space')
                    staging_wait = staging_wait or time.time()
                    atomic_json(output / 'admission.json', dict(error=str(error), time=time.time(),
                                waiting_since=staging_wait, active=0))
                    print(f'[资源等待] {hostname} 暂存仿真器所需磁盘空间不足，暂停领取。{error}', flush=True)
                    heartbeat.touch()
                    STOP.wait(15 if deadline is None else min(15, max(0, deadline - time.monotonic() + started)))
            (output / 'admission.json').unlink(missing_ok=True)
            active = {}
            notify_live = False
            waiting_since = None
            next_notice = 0
            stalled = time.monotonic()
            with ThreadPoolExecutor(max_workers=workers) as executor:
                while active or (not exhausted and claimed < case_count and not STOP.is_set()):
                    deadline = config['execution'].get('shard_timeout_seconds')
                    if deadline is not None and time.monotonic() - started >= deadline:
                        STOP.set()
                    if queue.stopped():
                        exhausted = True
                    can_claim = (not STOP.is_set() and not exhausted and
                                 claimed < case_count and len(active) < workers)
                    if can_claim and not queue.pending_hint():
                        exhausted = True
                        can_claim = False
                    if ci and time.monotonic() >= next_heartbeat:
                        with contextlib.suppress(OSError):
                            heartbeat.touch()
                        next_heartbeat = time.monotonic() + 15
                    occupied = [slot for _, slot in active.values()]
                    if live is not None:
                        occupied += live.poll(occupied, force=notify_live)
                        # Only the diagnosis host yields new claims. Let its
                        # current tests finish, and never wait for AI requests.
                        if active and live.prioritize_replay():
                            can_claim = False
                    if can_claim:
                        try:
                            room = min(workers - len(active), case_count - claimed, disk.capacity(per_case))
                            if room < 1:
                                raise DiskBusy('disk guard: no unreserved space for another case')
                            snapshot = admit(admission, active=occupied, requested=room)
                        except RuntimeError as error:
                            now = time.monotonic()
                            if ci and not isinstance(error, (ResourceBusy, DiskBusy)):
                                raise
                            # A CI worker may become useful again long after the local
                            # admission timeout. Do not claim work until it has a slot.
                            if ci:
                                stalled = now
                            elif not occupied and now - stalled > resources['admission_timeout_seconds']:
                                raise RuntimeError('resource admission timed out; '
                                                   'unclaimed cases remain pending') from error
                            if now >= next_notice:
                                idle = not active
                                if (idle or isinstance(error, DiskBusy)) and waiting_since is None:
                                    waiting_since = time.time()
                                state = dict(error=str(error), time=time.time(), waiting_since=waiting_since,
                                             active=len(active))
                                atomic_json(output / 'admission.json', state)
                                if ci and (idle or isinstance(error, DiskBusy)):
                                    print(f'[资源等待] {hostname} 暂停领取，继续检查资源。{error}', flush=True)
                                next_notice = now + (60 if idle else 15)
                        else:
                            write_snapshot(output / 'resources.json', snapshot)
                            for slot in snapshot['slots'][:room]:
                                if STOP.is_set():
                                    break
                                # Space can change during CPU sampling or staging of earlier slots.
                                try:
                                    disk.reserve(per_case)
                                except DiskBusy as error:
                                    if not ci:
                                        raise
                                    waiting_since = waiting_since or time.time()
                                    if time.monotonic() >= next_notice:
                                        atomic_json(output / 'admission.json', dict(error=str(error), time=time.time(),
                                                    waiting_since=waiting_since, active=len(active)))
                                        print(f'[资源等待] {hostname} 磁盘预留不足，暂停领取，'
                                              f'保留在途任务 {len(active)} 个。{error}', flush=True)
                                        next_notice = time.monotonic() + 15
                                    break
                                if waiting_since is not None and ci:
                                    print(f'[资源恢复] {hostname} 等待 {time.time() - waiting_since:.0f} 秒后恢复领取。',
                                          flush=True)
                                if waiting_since is not None or next_notice:
                                    waiting_since = None
                                    next_notice = 0
                                    (output / 'admission.json').unlink(missing_ok=True)
                                try:
                                    entry = queue.claim(owner)
                                except Exception:
                                    disk.release(per_case)
                                    raise
                                if entry is None:
                                    disk.release(per_case)
                                    exhausted = True
                                    break
                                claimed += 1
                                future = executor.submit(run_checked_case, config, entry, slot, scratch, session,
                                                         queue.directory, queue.artifacts)
                                active[future] = (entry, slot)
                                peak_active = max(peak_active, len(active))
                                stalled = time.monotonic()
                    if occupied:
                        stalled = time.monotonic()
                    done, _ = wait(active, timeout=0.25, return_when=FIRST_COMPLETED) if active else (set(), set())
                    if ci and done and exhausted and not queue.stopped():
                        exhausted = not queue.pending_hint()
                    notify_live = bool(done and live is not None and live.prioritize_replay())
                    for future in done:
                        entry, slot = active.pop(future)
                        disk.release(per_case)
                        try:
                            record = future.result()
                        except Exception as error:
                            record = dict(id=entry['id'], path=entry['path'], status='infrastructure_error',
                                          evidence=str(error), attempts=[], elapsed_seconds=0)
                        debug.capture_reproduction(queue.directory, scratch, config, queue.artifacts, record)
                        queue.finish(entry, owner, record)
                        notify_live |= record['status'] not in ('pass', 'interrupted')
                        completed += 1
                        failed += record['status'] != 'pass'
                        infrastructure_errors += case_execution_error(record)
                        if not active:
                            next_notice = 0
                        outcome = self_check_status(record, record.get('no_diff'))
                        checks['diff_only'] += outcome == 'pass'
                        checks['self_check_failed'] += outcome == 'failed'
                        save_progress(output, completed, failed, **checks)
                        stalled = time.monotonic()
                        print(f'{hostname}: {completed}/{number or "ALL"} {entry["path"]} {record["status"]} '
                              f'PASS={completed - failed} non-PASS={failed}', flush=True)
                    if not active and not done and can_claim and not exhausted:
                        STOP.wait(1 if ci else 0.25)
        finally:
            with contextlib.suppress(OSError):
                heartbeat.unlink(missing_ok=True)
            for _, local_name in artifact_files:
                (scratch / local_name).unlink(missing_ok=True)
        if live is not None:
            live.drain()
    atomic_json(output / 'complete.json', dict(session_record, claimed=claimed, completed=completed, failed=failed,
                                             infrastructure_errors=infrastructure_errors, peak_active=peak_active,
                                             finished_at=time.time(), interrupted=STOP.is_set()))
    print(f'本机完成 {completed} 例，非 PASS {failed}；全局状态请用 queue-status 查询。', flush=True)
    if STOP.is_set() or completed != claimed or infrastructure_errors:
        return 1
    # A targeted run publishes its own summary after automatic diagnosis.
    if ci and failed and not diagnosis_controller(config, hostname):
        debug.ci_warning(failed, queue.stopped())
    return int(bool(failed) and not ci)


def nonnegative(value):
    result = int(value, 10)
    if result < 0:
        raise argparse.ArgumentTypeError('must be nonnegative')
    return result


def positive(value):
    result = nonnegative(value)
    if result == 0:
        raise argparse.ArgumentTypeError('must be positive')
    return result


def add_slots_argument(parser, replay=False):
    flag = '--replay-slots' if replay else '--slots'
    task = 'waveform replays' if replay else 'simulations'
    parser.add_argument(flag, type=nonnegative, default=0, metavar='N',
                        help=f'concurrent {task} per host, subject to available resources (0: automatic)')


def add_ai_slots_argument(parser):
    parser.add_argument('--ai-slots', type=positive, default=DEFAULT_AI_SLOTS, metavar='N',
                        help='concurrent AI diagnoses (default: %(default)s, 1: serial)')


def add_queue_commands(commands):
    default = str(Path(__file__).with_name('config.json'))
    start = commands.add_parser('start', help='automatically join a shared queue and run on this host')
    start.add_argument('--config', default=default)
    start.add_argument('--queue', help='same name on every host; defaults to config queue.name or manual')
    start.add_argument('--num', type=nonnegative, required=True, help='local case count; 0 or 00 drains pending cases')
    add_slots_argument(start)
    add_slots_argument(start, replay=True)
    add_ai_slots_argument(start)
    start.add_argument('--total', type=nonnegative, help='global queue size; 0 selects the entire filelist')
    start.add_argument('--selection', choices=['all', 'smallest', 'random'])
    start.add_argument('--selection-seed', type=nonnegative)
    start.add_argument('--stop-after-failures', type=nonnegative,
                       help='only for global --total 0: stop claims after N failed self-checks; 0 disables')
    status = commands.add_parser('queue-status', help='reconcile a shared queue without starting simulations')
    status.add_argument('--config', default=default)
    location = status.add_mutually_exclusive_group()
    location.add_argument('--queue')
    location.add_argument('--run-dir', type=Path)


def diagnosis_controller(config, hostname):
    settings = config['ai']
    controller = settings.get('controller_hostname', '')
    return (settings['enabled'] and settings.get('auto_diagnose', False) and
            hostname.split('.')[0] == controller.split('.')[0])


def auto_diagnose(queue, hostname, replay_slots=0, ai_slots=DEFAULT_AI_SLOTS):
    config = queue.config
    if not diagnosis_controller(config, hostname):
        return 0
    marker = queue.directory / 'auto-diagnosis.complete.json'
    state_path = queue.directory / 'auto-diagnosis.json'
    if marker.exists():
        print(f'AI 自动诊断已完成：{queue.directory / "diagnosis.json"}', flush=True)
        return 0
    started = time.monotonic()
    timeout = config['ai'].get('queue_wait_timeout_seconds', 72 * 3600)
    print(f'{hostname}: 等待全局队列完成，之后自动启动 AI 诊断。', flush=True)
    atomic_json(state_path, dict(status='waiting', hostname=hostname, time=time.time()))
    try:
        while not STOP.is_set():
            status = queue.status()
            if status['complete'] or status.get('diagnosis_ready', False):
                break
            if time.monotonic() - started >= timeout:
                raise RuntimeError('waiting for global queue completion timed out; inspect pending/unfinished cases')
            time.sleep(min(5, max(0.01, timeout - (time.monotonic() - started))))
        if STOP.is_set():
            atomic_json(state_path, dict(status='interrupted', hostname=hostname, time=time.time()))
            return 1
        with ai_adapter.locked(queue.directory / 'auto-diagnosis.lock', nonblocking=True):
            if marker.exists():
                return 0
            atomic_json(state_path, dict(status='running', hostname=hostname, time=time.time()))
            partial = not status['complete']
            reason = '失败阈值已触发且在途测试已结束' if partial else '全局队列已结束'
            print(f'{hostname}: {reason}，进入诊断；开启波形时先重放采波形，再调用 AI。', flush=True)
            result = diagnose(queue.directory, allow_incomplete=partial, replay_slots=replay_slots, ai_slots=ai_slots)
            incomplete = False
            report_path = queue.directory / ('diagnosis.partial.json' if partial else 'diagnosis.json')
            report = load(report_path) if report_path.is_file() else {}
            warning = not result and report.get('summary', {}).get('model_failed', 0)
            if result and report:
                incomplete = (not any('error' in item for item in report.get('groups', [])) and
                              report.get('delivery', {}).get('complete') is False)
            state = dict(status='incomplete' if warning or incomplete else 'failed' if result else 'completed',
                         hostname=hostname, time=time.time(),
                         report=str(report_path))
            atomic_json(state_path, state)
            if state['status'] == 'completed':
                atomic_json(marker, state)
            label = ('部分分析失败，可续诊' if warning else '建议已生成，但证据交付不完整（不等于 AI 接口失败）'
                     if incomplete else '失败' if result else '完成')
            print(f'AI 自动诊断{label}：{state["report"]}', flush=True)
            if report:
                groups = report.get('groups', [])
                generated = sum(bool(item.get('diagnosis')) and 'error' not in item for item in groups)
                requests_failed = sum((item.get('evidence_bundle') or {}).get('status') == 'request_failed'
                                      for item in groups)
                print(f'AI 诊断汇总：有效报告 {generated}/{len(groups)}；接口请求失败 {requests_failed}；'
                      '必需取证与因果关联完整性分别记录在逐例报告中。', flush=True)
                delivery = report.get('delivery', {})
                if delivery.get('readme'):
                    print('逐例诊断与波形入口：' + delivery['readme'], flush=True)
            return int(bool(result))
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        secret = os.environ.get(config['ai'].get('api_key_env', 'SUB2API_API_KEY'), '')
        message = ai_adapter.redact(str(error), secret)
        atomic_json(state_path, dict(status='failed', hostname=hostname, time=time.time(), error=message))
        print('AI 自动诊断失败：' + message, flush=True)
        return 1


def print_status(directory):
    status = SharedQueue(directory).status()
    print(json.dumps(status, indent=2, ensure_ascii=False))
    return 0 if status['ok'] else 1


def save_progress(output, completed, failed, **checks):
    # One writer per session/shard. Publish only after the individual result.
    write_json(output / 'progress.json', dict(passed=completed - failed, failed=failed, **checks))


def progress_counts(directory, checks=None):
    directory = Path(directory)
    if (directory / 'batches.json').is_file():
        batches = load(directory / 'batches.json')
        counts = [progress_counts(Path(batch['run_dir'])) for batch in batches['batches']
                  if (Path(batch['run_dir']) / 'ci.log').exists() or (Path(batch['run_dir']) / 'summary.json').exists()]
        return batches['total'], sum(row[1] for row in counts), sum(row[2] for row in counts)
    state = state_directory(directory)
    if (state / 'ready.json').is_file():
        ready = load(state / 'ready.json')
        if 'total' not in ready:
            # Existing queues predate the per-session snapshots.
            status = SharedQueue(directory).status()
            return status['total'], status['passed'], status['failed']
        total = ready['total']
        snapshots = (state / 'sessions').glob('*/progress.json')
    elif (directory / 'seal.json').is_file():
        if (directory / 'summary.json').is_file():
            result = load(directory / 'summary.json')
            return result['total'], result['passed'], result['failed'] + result['input_errors']
        total = len(load(directory / 'manifest.json'))
        snapshots = directory.glob('*/progress.json')
    else:
        raise ValueError(f'尚未生成测试清单，请检查 {directory / "ci.log"}')
    counts = [load(path) for path in snapshots]
    if checks is not None and counts and all('self_check_failed' in row for row in counts):
        checks.update(diff_only=sum(row['diff_only'] for row in counts),
                      self_check_failed=sum(row['self_check_failed'] for row in counts),
                      stop_after_failures=counts[0]['stop_after_failures'])
    return total, sum(row['passed'] for row in counts), sum(row['failed'] for row in counts)


def ci_progress(directory):
    """Read a bounded log tail. Older runs have no persistent build phase."""
    log = directory / 'ci.log'
    with log.open('rb') as stream:
        stream.seek(max(0, os.fstat(stream.fileno()).st_size - 65536))
        lines = stream.read().decode(errors='replace').splitlines()
    phase_file = directory / '.sting/ci/phase.json'
    state = load(phase_file) if phase_file.is_file() else {}
    phase = state.get('phase', '源码准备')
    detail = state.get('detail', '等待构建')
    failure = reason = last = result = module = source = ''
    published = False
    for line in lines:
        message = re.sub(r'^(?:\[[^\]]+\]){3} ', '', line).strip()
        if '[checkout]' in line:
            job, _, action = message.partition(' ')
            # The report job also checks out the framework after a failure.
            # Preserve the original stage and error across that checkout.
            if not state and not failure and (job != 'report' or action.startswith('failed ')):
                phase, detail = 'CI 脚本准备', message
                if action.startswith('failed '):
                    failure = action[7:]
                    reason = ''
            continue
        if '[publish]' in line:
            published = True
            if message.startswith('[result] '):
                result = message.split()[-1]
        if message.startswith(('STING debug error:', 'STING error:')):
            failure = message
        if ': fatal error:' in message and ': fatal error:' not in reason:
            reason = message
        elif message.startswith(('error: RPC failed', 'fatal:', 'make: ***')):
            reason = reason or message
        if message.startswith('[phase] '):
            module = reason = source = ''
        if message.startswith('[source] '):
            source = message[9:]
            module = reason = ''
        if message.startswith('[cache] Git '):
            module = message[8:]
            reason = ''
        if not state:
            if '[readiness]' in line:
                phase, detail = '预检', '检查运行环境'
                if message == 'end' and not failure:
                    detail = '结束，等待构建'
            if '[build]' in line and message == 'start':
                phase, detail = '源码准备', '检查源码和构建缓存'
            if message.startswith('[cache] Git '):
                phase, detail = '源码准备', message[8:]
            elif re.match(r'(?:make(?:\[\d+\])?: |(?:g\+\+|clang\+\+|gcc) |(?:\+ )?CC )', message):
                phase, detail = '编译', '构建中'
        if '[build]' in line and message not in ('', 'start', 'end') and not message.startswith('STING '):
            last = message
    if phase == '源码准备':
        detail = module or source or detail
        if source and module:
            detail = f'{source}  {module}'
    if failure or published:
        status = '失败' if failure or result == 'failure' else '已结束，未生成测试清单'
        if result == 'cancelled':
            status = '已取消'
        print(f'阶段={phase}  {detail}  状态={status}')
        if reason or failure:
            print((reason or failure)[:240])
        print(f'日志={log}')
        return 1
    elapsed = f"  已用时={max(0, int(time.time() - state['started']))}s" if 'started' in state else ''
    print(f'阶段={phase}  {detail}{elapsed}')
    if last and not last.startswith(('[phase]', '[source]', '[cache] Git ')):
        print(f'最近输出={last[:200]}')
    return 0


DIAGNOSIS_PHASES = {
    'pipeline': '测试与诊断',
    'preparing_evidence': '准备诊断证据',
    'no_diff': '关闭差分复测',
    'waveform_replay': '波形重放',
    'ai_analysis': 'AI 分析',
    'exporting': '生成报告',
    'completed': '诊断完成',
    'review_pending': '待人工复核',
    'warning': '已生成报告，诊断有警告',
    'incomplete': '诊断未完成',
    'interrupted': '诊断已中断',
}


def show_progress(arguments):
    import debug
    directory = arguments.run_dir
    if arguments.ci:
        root = Path(load_config(debug.DEPLOYMENT, ci_results=True)['paths']['results'])
        logs = list(root.glob('*/ci.log')) + list(root.glob('*/batch-*/ci.log'))
        if not logs:
            print(f'等待 CI 生成运行日志  {root}')
            return 0
        directory = max(logs, key=lambda path: path.stat().st_mtime_ns).parent
    elif not directory:
        directory = Path(load(debug.STATE / 'latest-run.json')['run_dir'])
    # Aggregate counts across batches, but read the active batch's own diagnosis state.
    active = directory
    if arguments.ci and (directory.parent / 'batches.json').is_file():
        directory = directory.parent
    elif (directory / 'batches.json').is_file():
        latest = max(directory.glob('batch-*/ci.log'), key=lambda path: path.stat().st_mtime_ns, default=None)
        if latest:
            active = latest.parent
    print(directory)
    if ((directory / 'ci.log').is_file() and not (state_directory(directory) / 'ready.json').is_file()
            and not (directory / 'seal.json').is_file() and not (directory / 'batches.json').is_file()):
        return ci_progress(directory)
    checks = {}
    total, passed, failed = progress_counts(directory, checks)
    progress = state_directory(active) / 'diagnosis-progress.json'
    details = load(progress) if progress.is_file() else {}
    phase = details.get('phase')
    label = DIAGNOSIS_PHASES.get(phase, phase) if phase else '测试'
    prefix = '原测 ' if phase else ''
    print(f'阶段={label}  {prefix}PASS={passed}  non-PASS={failed}  已完成={passed + failed}/{total}  '
          f'未完成={total - passed - failed}')
    if checks:
        threshold = checks['stop_after_failures'] or '关闭'
        print(f"仅 Diff 失败={checks['diff_only']}  自检失败={checks['self_check_failed']}  停止阈值={threshold}")
    if passed + failed < total:
        for path in state_directory(active).glob('sessions/*/admission.json'):
            with contextlib.suppress(FileNotFoundError):
                info = load(path)
                since = info.get('waiting_since')
                if since and time.time() - (path.parent / 'testing').stat().st_mtime < 90:
                    host = load(path.parent / 'started.json')['hostname']
                    print(f"资源等待 {host} 已等待 {time.time() - since:.0f} 秒，自动重试  {info['error']}")
    if details.get('message'):
        print(details['message'])
    return 0


def dispatch_queue(arguments, *, ci=False):
    if arguments.command == 'queue-status' and getattr(arguments, 'run_dir', None):
        return print_status(arguments.run_dir)
    config = load_config(arguments.config)
    queue_name = arguments.queue or config.get('queue', {}).get('name', 'manual')
    if arguments.command == 'queue-status':
        return print_status(queue_directory(config, queue_name))
    limit = getattr(arguments, 'stop_after_failures', None)
    if limit is not None:
        config.setdefault('queue', {})['stop_after_failures'] = limit
    failure_limit(config)
    overrides = dict(selection=arguments.selection, limit=arguments.total,
                     selection_seed=arguments.selection_seed)
    values = {key: config['execution'][key] if value is None else value for key, value in overrides.items()}
    frozen = queue_config(config, values['selection'], values['limit'], values['selection_seed'])
    runtime = copy.deepcopy(frozen)
    hostname = name(socket.gethostname())
    runtime['servers'][0].update(name=hostname)
    validate(runtime)
    if diagnosis_controller(runtime, hostname) and not diagnosis_key(runtime['ai']):
        raise RuntimeError('AI controller requires its exported API key before starting the queue')
    queue_preflight(runtime)
    queue = SharedQueue.join(frozen, queue_name, inherit_selection=[key for key, value in overrides.items()
                                                                  if value is None])
    runtime['execution'] = copy.deepcopy(queue.config['execution'])
    # Hosts joining the same queue may choose different local concurrency.
    result = run_queue(queue, runtime, arguments.num, slots=getattr(arguments, 'slots', 0), ci=ci)
    diagnosis_result = auto_diagnose(queue, hostname, replay_slots=getattr(arguments, 'replay_slots', 0),
                                      ai_slots=getattr(arguments, 'ai_slots', DEFAULT_AI_SLOTS))
    if diagnosis_controller(runtime, hostname) and not diagnosis_result:
        status = queue.status()
        ok = status['diagnosis_ready'] and not status['infrastructure_errors'] if ci else status['ok']
        result = result or int(not ok)
    return int(bool(result or diagnosis_result))


if __name__ == '__main__':
    sys.modules['regression'] = sys.modules[__name__]
    for signal_number in [signal.SIGTERM, signal.SIGINT]:
        signal.signal(signal_number, lambda *_: STOP.set())
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, KeyError) as error:
        print(f'STING error: {error}', file=sys.stderr)
        sys.exit(1)
