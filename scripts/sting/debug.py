"""STING local and CI builds, replay, reproduction and delivery."""
import argparse
import concurrent.futures
import contextlib
import copy
import difflib
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import uuid


# The replay deadline includes process startup. Keep this child independent of
# the controller imports and signal handlers, including on a cold NFS checkout.
def limit_exec(argv):
    import ctypes
    import resource

    parser = argparse.ArgumentParser(description='Apply replay process limits and start the child')
    parser.add_argument('--max-file-bytes', required=True, type=int)
    parser.add_argument('--parent-pid', type=int)
    parser.add_argument('child', nargs=argparse.REMAINDER)
    arguments = parser.parse_args(argv)
    command = arguments.child[1:] if arguments.child[:1] == ['--'] else arguments.child
    if not command:
        parser.error('missing child command')
    if arguments.parent_pid is not None:
        if ctypes.CDLL(None, use_errno=True).prctl(1, 9, 0, 0, 0) != 0 or os.getppid() != arguments.parent_pid:
            raise RuntimeError('cannot bind child lifetime to its controller')
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (arguments.max_file_bytes, arguments.max_file_bytes))
    os.execvpe(command[0], command, os.environ)


if __name__ == '__main__' and sys.argv[1:3] == ['replay', 'limit-exec']:
    limit_exec(sys.argv[3:])


import ai_adapter
import regression


# Local builds and debug sessions
# -------------------------------

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / 'build/sting-debug'
DEFAULT_CONFIG = 'fault-injection'


def check_resources(config, jobs):
    for command in [['free', '-h'], ['nproc'], ['lscpu', '-e'], ['uptime']]:
        subprocess.run(command, check=True)
    settings = config['resources']
    allowed = set(os.sched_getaffinity(0))
    capacity = float(len(allowed))
    available = int(next(line.split()[1] for line in regression.read('/proc/meminfo').splitlines()
                         if line.startswith('MemAvailable:'))) * 1024
    for group in regression.cgroup_snapshot():
        values = group['values']
        if values['cpuset.cpus.effective']:
            allowed &= regression.cpu_set(values['cpuset.cpus.effective'])
        quota = values['cpu.max'].split()
        if quota and quota[0] != 'max':
            capacity = min(capacity, int(quota[0]) / int(quota[1]))
        if values['memory.max'] and values['memory.max'] != 'max':
            available = min(available, max(0, int(values['memory.max']) - int(values['memory.current'])))
    capacity = min(capacity, len(allowed))
    physical = set()
    for cpu in allowed:
        topology = Path(f'/sys/devices/system/cpu/cpu{cpu}/topology')
        socket_id = regression.read(topology / 'physical_package_id')
        core_id = regression.read(topology / 'core_id')
        if not socket_id or not core_id:
            raise RuntimeError('build resource check cannot determine physical CPU topology')
        physical.add((socket_id, core_id))
    ceiling = min(len(physical), math.floor(capacity * 0.9))
    if not 1 <= jobs <= ceiling:
        raise RuntimeError(f'build resource admission refused: compiler_jobs={jobs}, '
                           f'job_ceiling={ceiling}, effective_cpu_capacity={capacity:g}; '
                           'reduce STING_JOBS or request more allocated CPUs')
    required = (128 + settings['memory_reserve_gib']) * regression.GIB
    if available < required:
        raise RuntimeError(f'build resource admission refused: available_memory_gib={available / regression.GIB:.1f}, '
                           f'required_memory_gib={required / regression.GIB:g} '
                           '(128 GiB model generation plus configured reserve; reducing STING_JOBS is insufficient)')
    if shutil.disk_usage(config['paths']['scratch']).free < settings['minimum_disk_free_gib'] * regression.GIB:
        raise RuntimeError('build resource admission refused: insufficient local scratch disk space')
    print(f'编译资源检查通过：编译并行度 {jobs}，上限 {ceiling}；'
          f'可用内存 {available / regression.GIB:.1f} GiB。'
          '编译不要求仿真专用空闲核；共享主机繁忙时编译可能变慢。', flush=True)
    return jobs >= 2 and available >= (256 + settings['memory_reserve_gib']) * regression.GIB


def trace_format(value, backend='verilator'):
    if value in ['', '0']:
        return None
    if value == '1' and backend == 'gsim':
        return 'fst'
    if value in ['1', 'vcd', 'VCD']:
        return 'vcd'
    if value in ['fst', 'FST']:
        return 'fst'
    raise ValueError('EMU_TRACE must be empty, 0, 1, vcd/VCD or fst/FST')


def prepare(config, dut_config, trace=None, backend='verilator', workspace=None):
    if backend not in ['verilator', 'gsim']:
        raise ValueError('backend must be verilator or gsim')
    if backend == 'gsim' and trace not in [None, 'fst']:
        raise ValueError('GSIM only supports FST waveform; use EMU_TRACE=fst')
    config = copy.deepcopy(config)
    config['dut']['config'] = dut_config
    regression.verify_injected_sources(config)
    state = STATE
    if workspace:
        # Native generators write relative to cwd and NOOP_HOME. Give both a fresh root.
        workspace.mkdir(parents=True, exist_ok=False)
        for entry in ROOT.iterdir():
            if entry.name in {'build', 'out', '.git', '.codex', '.agents', '.aws'}:
                continue
            if entry.is_dir() or entry.name in {'Makefile', 'Makefile.test', 'build.mill', '.mill-version'}:
                (workspace / entry.name).symlink_to(entry)
        state = workspace / 'build/sting-debug'
    config['paths']['emu'] = str((workspace or ROOT) / 'build/emu')
    config['simulation'] = dict(backend=backend, threads=1 if backend == 'gsim' else 'auto',
                                build_profile=str(state / 'profile.json'))
    config['ai'].update(enabled=True, auto_diagnose=True, controller_hostname=socket.gethostname())
    if trace is None:
        config['ai']['waveform_rounds'] = 0
    config['local_build'] = dict(trace_format=trace)
    config['replay'].update(enabled=trace is not None, profiles={backend: str(state / 'profile.json')})
    if backend == 'gsim':
        config['replay']['mode'] = 'window'
    regression.validate(config)
    state.mkdir(parents=True, exist_ok=True)
    regression.write_json(state / 'config.json', config)
    regression.write_json(state / 'before.json', source_snapshot(config))


def seal(workspace=None):
    state = workspace / 'build/sting-debug' if workspace else STATE
    config = regression.load(state / 'config.json')
    backend = config['simulation']['backend']
    seal_profile(config, state / 'before.json', (workspace or ROOT) / 'build/emu', backend,
                        config['local_build']['trace_format'],
                        state / 'profile.json', (workspace or ROOT) / ('build/' + backend + '-compile'))
    if workspace:
        STATE.mkdir(parents=True, exist_ok=True)
        for name in [backend, 'active']:
            pointer = STATE / (name + '.json')
            temporary = pointer.with_suffix('.' + uuid.uuid4().hex)
            regression.write_json(temporary, dict(state=str(state)))
            temporary.replace(pointer)
    print(f'新 EMU 身份封存完成：{state / "profile.json"}', flush=True)


def run(arguments):
    if arguments.diagnose_only:
        directory = (Path(arguments.run_dir).resolve() if arguments.run_dir else
                     Path(regression.load(STATE / 'latest-run.json')['run_dir']))
        print(f'只分析已保存的测试记录，不领取新用例：{directory}', flush=True)
        state = regression.state_directory(directory)
        config = regression.load(state / 'config.json')
        if (state / 'ci/build-identity.json').is_file():
            bind_sources(state / 'ci')
        if getattr(arguments, 'backend', None) and arguments.backend != config['simulation']['backend']:
            raise ValueError('requested backend differs from the frozen run')
        config['ai'] = ai_adapter.runtime_settings(config['ai'])
        config['ai'].update(request_timeout_seconds=None, timeout_seconds=None)
        with tempfile.TemporaryDirectory(prefix='sting-replay-config-') as temporary:
            ai_override = Path(temporary) / 'ai.json'
            regression.write_json(ai_override, config)
            return regression.diagnose(directory, allow_incomplete=True,
                                       ai_config=str(ai_override), replay_slots=getattr(arguments, 'replay_slots', 0),
                                       ai_slots=getattr(arguments, 'ai_slots', regression.DEFAULT_AI_SLOTS),
                                       reuse_replay=getattr(arguments, 'reuse_replay', False))
    if arguments.run_dir:
        raise ValueError('--run-dir requires --diagnose-only')
    if getattr(arguments, 'reuse_replay', False):
        raise ValueError('--reuse-replay requires --diagnose-only')
    if arguments.selection is None:
        raise ValueError('请指定 --selection random（随机）或 --selection smallest（最小）')
    selected = getattr(arguments, 'backend', None)
    pointer = STATE / ((selected or 'active') + '.json')
    state = Path(regression.load(pointer)['state']) if pointer.exists() else STATE
    if not (state / 'config.json').is_file():
        raise RuntimeError('请先执行 make -f scripts/sting/debug.mk emu EMU_THREADS=8，自动创建构建记录')
    config = regression.load_config(state / 'config.json')
    if selected and config['simulation']['backend'] != selected:
        raise ValueError(f'no sealed {selected} build available')
    config['ai'] = ai_adapter.runtime_settings(config['ai'])
    config['ai'].update(request_timeout_seconds=None, timeout_seconds=None)
    load_profile(state / 'profile.json', config, config['simulation']['backend'])
    print(f'仿真后端：{config["simulation"]["backend"]}；'
          f'单 EMU 线程：{config["simulation"]["threads"]}。', flush=True)
    print('诊断模式：' + ('日志、匹配源码及波形' if config['replay']['enabled'] else
                         '日志及匹配源码；未开启波形，不采集或要求波形'), flush=True)
    config['ai']['controller_hostname'] = socket.gethostname()
    results = Path(config['paths']['results'])
    message = ('结果目录不可写：' + str(results) + '；请选择当前账号可写的结果目录，尚未启动测试。')
    try:
        results.mkdir(parents=True, exist_ok=True)
    except PermissionError as error:
        raise PermissionError(message) from error
    if not os.access(config['paths']['results'], os.W_OK | os.X_OK):
        raise PermissionError(message)
    config.setdefault('queue', {})['compact_output'] = True
    config['queue']['output_name'] = regression.result_name(uuid.uuid4().hex[:8])
    config['execution']['limit'] = arguments.num
    config['queue']['stop_after_failures'] = getattr(arguments, 'stop_after_failures', 0)
    config['queue']['stop_after_failures'] = regression.failure_limit(config)
    replay_cases = min(arguments.num or 1000, 1000)
    config['replay'].update(max_cases=replay_cases, total_timeout_seconds=7200,
                            max_total_wave_mib=min(16384, replay_cases * config['replay']['max_wave_mib']))
    token = f'debug-{time.strftime("%Y%m%d-%H%M%S")}-{uuid.uuid4().hex[:8]}'
    path = STATE / (token + '.json')
    regression.write_json(path, config)
    directory = regression.queue_directory(config, token)
    regression.write_json(STATE / 'latest-run.json', dict(run_dir=str(directory)))
    print(f'本次测试与 AI 报告目录：{directory}', flush=True)
    dispatch = argparse.Namespace(command='start', config=str(path), queue=token, num=arguments.num,
                                  slots=getattr(arguments, 'slots', 0), replay_slots=getattr(arguments, 'replay_slots', 0),
                                  ai_slots=getattr(arguments, 'ai_slots', regression.DEFAULT_AI_SLOTS),
                                  total=arguments.num, selection=arguments.selection,
                                  selection_seed=arguments.selection_seed)
    try:
        return regression.dispatch_queue(dispatch)
    finally:
        if regression.STOP.is_set():
            print('测试或诊断已中断。之后可执行以下命令分析已保存的日志：\n'
                  f'python3 scripts/sting/debug.py run --diagnose-only --run-dir {directory}', flush=True)


def main():
    parser = argparse.ArgumentParser(description='Native make build provenance and automatic STING debugging')
    commands = parser.add_subparsers(dest='command', required=True)
    targeted_arguments(commands.add_parser('targeted', help='run a supplied EMU and ELF'))
    replay_arguments(commands.add_parser('replay', help='snapshot or seal a replay build'))
    ci_arguments(commands.add_parser('ci', help='run a GitHub Actions stage'))
    commands.add_parser('delivery', help='reorganize saved reports offline').add_argument('--run-dir', required=True)
    check = commands.add_parser('check-resources')
    check.add_argument('--config', default=str(DEFAULT_CONFIG))
    check.add_argument('--jobs', type=regression.positive, default=8)
    before = commands.add_parser('prepare')
    before.add_argument('--config', default=str(DEFAULT_CONFIG))
    before.add_argument('--dut-config', default='DefaultConfig')
    before.add_argument('--trace-format', default='')
    before.add_argument('--backend', choices=['verilator', 'gsim'], default='verilator')
    before.add_argument('--workspace', type=Path)
    commands.add_parser('seal').add_argument('--workspace', type=Path)
    start = commands.add_parser('run')
    start.add_argument('--backend', choices=['verilator', 'gsim'])
    start.add_argument('--num', type=regression.nonnegative, default=5, help='global case count, 0 for the full filelist')
    regression.add_slots_argument(start)
    regression.add_slots_argument(start, replay=True)
    regression.add_ai_slots_argument(start)
    start.add_argument('--selection', choices=['smallest', 'random'])
    start.add_argument('--selection-seed', type=regression.nonnegative, default=1)
    start.add_argument('--stop-after-failures', type=regression.nonnegative, default=0,
                       help='only for --num 0: stop claims after N failed self-checks; 0 disables')
    start.add_argument('--diagnose-only', action='store_true')
    start.add_argument('--reuse-replay', action='store_true',
                       help='with --diagnose-only, verify saved waves and never start an EMU')
    start.add_argument('--run-dir')
    start.add_argument('--ai-request-timeout', type=int, help=argparse.SUPPRESS)
    start.add_argument('--ai-timeout', type=int, help=argparse.SUPPRESS)
    arguments = parser.parse_args()
    if arguments.command == 'targeted':
        return run_targeted(arguments)
    if arguments.command == 'ci':
        return ci_command(arguments)
    if arguments.command == 'replay':
        return replay_command_handler(arguments)
    if arguments.command == 'delivery':
        print(json.dumps(organize(arguments.run_dir), ensure_ascii=False, indent=2))
        return 0
    if arguments.command == 'check-resources':
        check_resources(regression.load_config(arguments.config), arguments.jobs)
    elif arguments.command == 'prepare':
        prepare(regression.load_config(arguments.config), arguments.dut_config,
                trace_format(arguments.trace_format, arguments.backend), arguments.backend, arguments.workspace)
    elif arguments.command == 'seal':
        seal(arguments.workspace)
    else:
        return run(arguments)
    return 0


# Targeted ELF runs
# -----------------

def target_git(path, *arguments):
    return subprocess.check_output(['git', '-c', f'safe.directory={path}', '-C', str(path), *arguments],
                                   text=True).strip()


def identify_backend(emu, requested, requested_threads):
    if requested:
        backend = requested
    else:
        try:
            regression.verify_gsim_binary(emu)
            backend = 'gsim'
        except RuntimeError:
            if requested is None:
                try:
                    regression.inspect_binary(emu)
                    backend = 'verilator'
                except RuntimeError as error:
                    raise ValueError('cannot identify EMU backend; pass --backend and --threads explicitly') from error
            else:
                backend = requested
    if backend == 'gsim':
        regression.verify_gsim_binary(emu)
        return backend, 1
    try:
        threads = regression.inspect_binary(emu)['threads']
    except RuntimeError:
        if requested_threads is None:
            raise ValueError('cannot inspect this Verilator EMU thread count; pass --threads explicitly')
        threads = requested_threads
    return backend, threads


def run_targeted(arguments):
    if arguments.ci_results and os.environ.get('STING_CI'):
        require_host(routes()['diagnosis_labels'][-1])
        local = regression.runner_config(DEPLOYMENT)
        arguments.config = DEPLOYMENT
        arguments.scratch = local['ci']['scratch']
        arguments.dramsim3_ini = local['ci'].get('dramsim3_ini', arguments.dramsim3_ini)
        check_diagnosis(local['ai'])
    reference = None
    if not arguments.no_diff:
        reference = Path(arguments.diff).resolve(strict=True)
        if not reference.is_file() or not os.access(reference, os.R_OK):
            raise ValueError('--diff must name a readable NEMU reference library')
    if arguments.nemu_source and reference is None:
        raise ValueError('--nemu-source requires --diff')
    source = Path(arguments.source).resolve(strict=True)
    image = Path(arguments.elf).resolve(strict=True)
    emu = Path(arguments.emu).resolve(strict=True)
    if not image.is_file() or image.is_symlink() or not image.name.endswith(('.elf', '.elf.zst')):
        raise ValueError('--elf must name a regular .elf or .elf.zst file')
    if not os.access(emu, os.X_OK):
        raise ValueError('--emu must be executable')
    if not re.fullmatch(r'[0-9a-f]{40}', arguments.commit):
        raise ValueError('--commit must be a full 40-character Git SHA')
    actual_commit = target_git(source, 'rev-parse', 'HEAD')
    if actual_commit != arguments.commit:
        raise ValueError(f'source checkout is {actual_commit}, expected {arguments.commit}')
    backend, threads = identify_backend(emu, arguments.backend, arguments.threads)
    if arguments.trace_format != 'fst':
        raise ValueError('targeted waveform capture currently supports FST')

    config = regression.load_config(arguments.config, ci_results=arguments.ci_results)
    config = copy.deepcopy(config)
    config['dut'] = dict(commit=actual_commit, config=arguments.xs_config)
    config['external_emu'] = dict(enabled=True, identity_unverified=True,
                                  source_checkout=str(source), declared_commit=actual_commit,
                                  emu_path=str(emu))
    config['paths'].update(corpus=str(image.parent), emu=str(emu))
    if not arguments.ci_results:
        config['paths']['results'] = str(Path(arguments.results).resolve())
    config['paths']['scratch'] = str(Path(arguments.scratch).resolve())
    config['simulation'] = dict(backend=backend, threads=threads)
    config['execution'].update(selection='all', limit=1, selection_seed=0, seed=arguments.seed,
                               memory_bytes=arguments.ram_size, max_instr=arguments.max_instr,
                               instr_cap=arguments.max_instr, diff=not arguments.no_diff,
                               emu_args=['-C', str(arguments.max_cycles), '--stuck-check',
                                         str(arguments.stuck_check), '--dramsim3-ini',
                                         str(Path(arguments.dramsim3_ini).resolve(strict=True))])
    if reference is not None:
        config['paths']['nemu'] = str(reference)

    if arguments.ci_results:
        run_id = ci_result_name(os.environ.get('STING_DUT_REF') or actual_commit, config['ai']['model'])
    else:
        run_id = regression.result_name('target-' + uuid.uuid4().hex[:8])
    result_root = Path(config['paths']['results']) / run_id
    result_root.mkdir(parents=True, exist_ok=False)
    if arguments.ci_results and os.environ.get('GITHUB_OUTPUT'):
        ci_output('run_dir', run_id if os.environ.get('STING_CI') else str(result_root))
    state = result_root / '.sting'
    state.mkdir()
    dramsim_out = state / 'dramsim3-original'
    dramsim_out.mkdir()
    config['execution']['emu_args'] += ['--dramsim3-outdir', str(dramsim_out)]
    config['queue'].update(name=run_id, filelist=str(state / 'filelist.txt'), compact_output=False,
                           output_name=run_id, stop_after_failures=0)
    (state / 'filelist.txt').write_text(image.name + '\n')
    config['staging']['failure_log_bytes'] = config['execution']['max_log_mib'] * 1024 ** 2
    config['resources']['memory_gib_per_test'] = arguments.memory_gib
    config['ai'].update(enabled=True, auto_diagnose=True, controller_hostname=socket.gethostname())
    config['replay'].update(enabled=True, mode='window' if backend == 'gsim' else 'auto',
                            max_cases=1, max_attempts=2, max_cycles=arguments.max_cycles,
                            timeout_seconds=1800, total_timeout_seconds=None,
                            max_wave_mib=arguments.max_wave_mib, max_total_wave_mib=arguments.max_wave_mib,
                            memory_gib=arguments.memory_gib, window_before_cycles=arguments.window_before,
                            window_after_cycles=arguments.window_after,
                            profiles={backend: str(state / 'profile.json')})
    config = regression.validate(config)
    ai_adapter.REPOSITORY = source
    ai_adapter.SOURCE_ROOTS = [source]
    os.environ['STING_DUT_ROOT'] = str(source)
    if arguments.nemu_source:
        nemu_source = Path(arguments.nemu_source).resolve(strict=True)
        if not reference.is_relative_to(nemu_source / 'build') or not (nemu_source / 'src/nemu-main.c').is_file():
            raise ValueError('--nemu-source must be the NEMU checkout containing the reference in build/')
        config['external_emu']['nemu_checkout'] = str(nemu_source)
        config['external_emu']['nemu_commit'] = target_git(nemu_source, 'rev-parse', 'HEAD')
        ai_adapter.SOURCE_ROOTS.append(nemu_source)
        os.environ['STING_NEMU_ROOT'] = str(nemu_source)
    snapshot = source_snapshot(config)
    snapshot['basis'] = 'external checkout hashes at test time; binary-to-source correspondence unverified'
    snapshot_path = state / 'source-snapshot.json'
    regression.write_json(snapshot_path, snapshot)
    manifest_path = state / 'source-manifest.json'
    regression.write_json(manifest_path, snapshot)
    profile = dict(emu=str(emu), emu_sha256=regression.digest(emu), dut=config['dut'], backend=backend,
                   threads=threads, format='fst', source_manifest=str(manifest_path),
                   source_manifest_sha256=regression.digest(manifest_path), build_dir=None,
                   sealed_at=time.time(), tool_version='external binary; build tool version unknown',
                   provenance_basis='external EMU hash recorded; binary-to-source correspondence unverified',
                   external_emu=config['external_emu'],
                   trace_capability='FST replay requested; native output will be verified per attempt')
    regression.write_json(state / 'profile.json', profile)
    regression.write_json(state / 'config.json', config)
    frozen = regression.queue_config(config, 'all', 1, 0)
    queue = regression.SharedQueue.join(frozen, run_id)
    nemu = queue.artifacts.get('nemu')
    regression.write_json(state / 'build-identity.json', dict(
        dut_commit=actual_commit, source_checkout=str(source), source_dirty=bool(
            target_git(source, 'status', '--porcelain', '--untracked-files=normal')),
        emu_path=str(emu), emu_sha256=profile['emu_sha256'], emu_identity='unverified against source',
        elf_path=str(image), elf_sha256=regression.digest(image), backend=backend, threads=threads,
        nemu=nemu, command_constraints=dict(diff=config['execution']['diff'], seed=arguments.seed,
                                 max_cycles=arguments.max_cycles,
                                 max_instr=arguments.max_instr, ram_size=arguments.ram_size,
                                 stuck_check=arguments.stuck_check, dramsim3_ini=arguments.dramsim3_ini)))
    print(f'定向诊断结果目录：{result_root}', flush=True)
    print(f'源码 commit：{actual_commit}；EMU SHA256：{profile["emu_sha256"]}（源码对应关系未验证）', flush=True)
    print(f'ELF SHA256：{regression.digest(image)}；后端：{backend}；线程：{threads}', flush=True)
    print(f'差分：--diff {nemu["path"]}；NEMU SHA256：{nemu["sha256"]}' if nemu else
          '差分：--no-diff（仅自检）', flush=True)
    managed = bool(arguments.ci_results and os.environ.get('STING_CI'))
    result = regression.dispatch_queue(argparse.Namespace(command='start', config=str(state / 'config.json'),
                                  queue=run_id, num=1, total=1, selection='all',
                                  selection_seed=0, stop_after_failures=None), ci=managed)
    if managed:
        preserve_waves(result_root)
        status = count_summary(result_root, 'failure' if result else 'success')
        return int(status not in CI_COMPLETED)
    return result


def targeted_arguments(parser):
    parser.add_argument('--emu', required=True)
    parser.add_argument('--elf', required=True)
    parser.add_argument('--source', required=True, help='read-only XiangShan checkout matching --commit')
    parser.add_argument('--commit', required=True)
    parser.add_argument('--config', default=str(DEFAULT_CONFIG))
    output = parser.add_mutually_exclusive_group()
    output.add_argument('--results', default='/tmp/sting-targeted-results')
    output.add_argument('--ci-results', action='store_true', help='write the run under ci.results')
    parser.add_argument('--scratch', default='/tmp/sting-targeted-scratch')
    parser.add_argument('--backend', choices=['gsim', 'verilator'])
    parser.add_argument('--threads', type=int, help='explicitly declare threads when EMU symbols are unavailable')
    parser.add_argument('--xs-config', default='DefaultConfig')
    parser.add_argument('--trace-format', choices=['fst'], default='fst')
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--diff', metavar='REF', help='use this NEMU reference library for the test and replay')
    parser.add_argument('--nemu-source', help='NEMU checkout containing REF in build/ for source inspection')
    mode.add_argument('--no-diff', action='store_true', help='reproduce a self-check without a reference model')
    parser.add_argument('--seed', type=int, default=0)
    parser.add_argument('--max-cycles', type=int, default=100000000)
    parser.add_argument('--max-instr', type=int, default=5000000)
    parser.add_argument('--ram-size', type=int, default=4 * 1024 ** 3)
    parser.add_argument('--stuck-check', type=int, default=100000)
    parser.add_argument('--dramsim3-ini', default='/srv/sting/workloads/DRAMsim3/configs/XiangShan.ini')
    parser.add_argument('--memory-gib', type=int, default=16)
    parser.add_argument('--max-wave-mib', type=int, default=1024)
    parser.add_argument('--window-before', type=int, default=100000)
    parser.add_argument('--window-after', type=int, default=10000)


# Replay process diagnostics
# --------------------------

def read_bounded(path, limit=4096):
    try:
        with Path(path).open('rb') as source:
            return dict(text=source.read(limit).decode(errors='replace'))
    except OSError as error:
        return dict(error=str(error)[:300])


def process_snapshot(pid):
    pending = [pid]
    seen = set()
    processes = []
    thread_budget = 256
    while pending and len(seen) < 32:
        current = pending.pop(0)
        if current in seen:
            continue
        seen.add(current)
        base = Path(f'/proc/{current}')
        item = dict(pid=current, status=read_bounded(base / 'status'), threads=[])
        try:
            tasks = sorted((base / 'task').iterdir(), key=lambda path: int(path.name))
        except OSError as error:
            item['error'] = str(error)[:300]
            tasks = []
        for task in tasks[:thread_budget]:
            item['threads'].append(dict(tid=int(task.name), **{name: read_bounded(task / name)
                for name in ['stat', 'wchan', 'schedstat', 'syscall', 'stack']}))
            children = read_bounded(task / 'children').get('text', '')
            pending.extend(int(child) for child in children.split() if child.isdigit())
        thread_budget -= len(item['threads'])
        item['threads_truncated'] = len(tasks) > len(item['threads'])
        processes.append(item)
    return dict(processes=processes, process_scan_truncated=bool(pending),
                limitation='Proc kernel stacks are not user-space stacks; permission errors are retained.')


def user_stack(pid):
    executable = shutil.which('gdb')
    if not executable:
        return dict(status='unavailable', reason='gdb not installed')
    command = [executable, '-nx', '-nh', '--batch',
               '-iex', 'set auto-load off', '-iex', 'set debuginfod enabled off',
               '-iex', 'set pagination off', '-ex', 'set print frame-arguments none',
               '-p', str(pid), '-ex', 'info threads 1-64', '-ex', 'thread apply 1-64 bt 8', '-ex', 'detach']
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=2,
                                env=dict(os.environ, DEBUGINFOD_URLS=''))
        text = (result.stdout + result.stderr)[:65536]
        denied = re.search(r'Operation not permitted|ptrace:|Permission denied', text, re.I)
        return dict(status='permission_denied' if denied else 'captured' if '#0 ' in text else 'unavailable',
                    returncode=result.returncode, text=text,
                    limitation='Best-effort user stacks, at most 64 threads and 8 frames; no inferior calls.')
    except subprocess.TimeoutExpired as error:
        text = ((error.stdout or b'') + (error.stderr or b''))[:65536].decode(errors='replace')
        return dict(status='timeout', text=text, reason='gdb exceeded 2-second diagnostic deadline')
    except OSError as error:
        return dict(status='unavailable', reason=str(error)[:300])


class ReplayDiagnostics:
    def __init__(self, directory, label, mode):
        self.directory = Path(directory)
        self.label = label
        self.mode = mode
        self.next_sample = 0

    def progress(self, elapsed):
        path = self.directory / 'replay.log'
        try:
            with path.open('rb') as source:
                head = source.read(8192)
                source.seek(max(0, path.stat().st_size - 16384))
                text = (head + source.read(16384)).decode(errors='replace')
            cycles = re.findall(r'(?:cycleCnt\s*=|Guest cycle spent:)\s*([0-9,]+)', text)
            instructions = re.findall(r'instrCnt\s*=\s*([0-9,]+)', text)
            return dict(elapsed_seconds=elapsed, log_bytes=path.stat().st_size,
                        first_commit_observed='Difftest enabled' in text,
                        last_logged_cycle=int(cycles[-1].replace(',', '')) if cycles else None,
                        last_logged_instructions=int(instructions[-1].replace(',', '')) if instructions else None,
                        log_tail=text[-2000:], limitation='Bounded log observations, not live DUT cycle counters; '
                        'buffering or sparse logging can hide progress. T:0 alone does not prove a stall.')
        except OSError as error:
            return dict(elapsed_seconds=elapsed, error=str(error)[:300])

    def sample(self, pid, elapsed):
        if elapsed < self.next_sample:
            return
        self.next_sample = elapsed + 30
        data = self.progress(elapsed)
        data['time'] = time.time()
        data['process_stat'] = read_bounded(f'/proc/{pid}/stat')
        stat = data['process_stat'].get('text', '')
        try:
            fields = stat.rsplit(')', 1)[1].split()
            data['cpu_seconds'] = (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')
        except (IndexError, ValueError):
            data['cpu_seconds'] = None
        path = self.directory / 'replay-progress.jsonl'
        if not path.exists() or path.stat().st_size < 1024 ** 2 - 32768:
            with path.open('a') as output:
                output.write(json.dumps(data) + '\n')
        print(f'[重放进度] {self.label}：{self.mode}，已运行 {elapsed:.1f} 秒，'
              f'日志 {data.get("log_bytes", 0)} 字节，'
              f'首次提交提示 {"已观察到" if data.get("first_commit_observed") else "未观察到"}；'
              f'进程累计 CPU {data["cpu_seconds"]} 秒；'
              f'日志周期 {data.get("last_logged_cycle")}（不是实时进度）。', flush=True)

    def timeout(self, pid, elapsed):
        started = time.monotonic()
        snapshot = process_snapshot(pid)
        stop_status = 'not stopped'
        try:
            if os.getpgid(pid) == pid and pid != os.getpgrp():
                os.killpg(pid, signal.SIGSTOP)
                stop_status = 'replay group stopped before debugger capture; executor must terminate it'
        except OSError as error:
            stop_status = str(error)[:300]
        stacks = [dict(pid=item['pid'], **user_stack(item['pid'])) for item in snapshot['processes'][:3]]
        data = dict(reason='replay execution timeout', progress=self.progress(elapsed),
                    proc=snapshot, user_stacks=stacks, diagnostic_seconds=time.monotonic() - started,
                    stop_status=stop_status,
                    limitation='Collected before group termination, not proof of deadlock or guest progress. '
                    'GDB may briefly pause the timed-out process; up to three 2-second stack probes.')
        path = self.directory / 'timeout-diagnostics.json'
        text = json.dumps(data, indent=2)
        if len(text.encode()) > 1024 ** 2:
            data['proc'] = dict(truncated=True, reason='1 MiB diagnostic output limit')
            text = json.dumps(data, indent=2)
        path.write_text(text)
        print(f'[重放超时诊断] {self.label}：已保存 {path}；'
              f'用户栈状态 {[item["status"] for item in stacks]}。', flush=True)
        return dict(path=str(path), sha256=ai_adapter.digest(path), bytes=path.stat().st_size,
                    stop_status=stop_status,
                    progress=data['progress'], user_stack_status=[item['status'] for item in stacks],
                    user_stack_excerpts=[dict(pid=item['pid'], status=item['status'],
                                             text=item.get('text', '')[:4000], reason=item.get('reason'))
                                         for item in stacks],
                    thread_excerpt=[dict(pid=process['pid'], tid=thread['tid'],
                        stat=thread['stat'].get('text', '')[:512],
                        **{name: {key: value[:256] for key, value in thread[name].items()}
                           for name in ['wchan', 'syscall', 'stack']})
                        for process in snapshot['processes'][:1] for thread in process['threads'][:16]],
                    diagnostic_seconds=data['diagnostic_seconds'])

    def artifacts(self):
        return [dict(path=str(path), sha256=ai_adapter.digest(path), bytes=path.stat().st_size)
                for path in [self.directory / 'replay-progress.jsonl', self.directory / 'timeout-diagnostics.json']
                if path.is_file()]


# Build provenance and waveform replay
# ------------------------------------

REPLAY_TIMEOUT_MULTIPLIER = 10.0
DEFAULTS = dict(enabled=False, max_cases=2, max_attempts=2, timeout_seconds=180,
                total_timeout_seconds=600, max_cycles=2000000, max_wave_mib=256,
                max_total_wave_mib=512, max_case_disk_mib=4096, memory_gib=16, fork_interval_seconds=1,
                window_before_cycles=2000, window_after_cycles=100, mode='auto', profiles={})


def replay_settings(config):
    result = dict(DEFAULTS, **config.get('replay', {}))
    if type(result['enabled']) is not bool or result['mode'] not in ['auto', 'lightsss', 'window']:
        raise ValueError('invalid replay enable flag or mode')
    result.pop('max_workers', None)  # Ignore legacy limits in archived runs.
    limits = dict(max_cases=1000, max_attempts=2, timeout_seconds=1800,
                  total_timeout_seconds=7200, max_cycles=100000000, max_wave_mib=1024,
                  max_total_wave_mib=16384, max_case_disk_mib=16384, memory_gib=256, fork_interval_seconds=60,
                  window_before_cycles=100000, window_after_cycles=10000)
    for key, maximum in limits.items():
        if key in ('total_timeout_seconds', 'max_total_wave_mib') and result[key] is None:
            continue
        if type(result[key]) is not int or not 1 <= result[key] <= maximum:
            raise ValueError(f'invalid replay.{key}: expected 1..{maximum}')
    if not isinstance(result['profiles'], dict) or any(key not in ['verilator', 'gsim'] for key in result['profiles']):
        raise ValueError('replay profiles must be keyed by backend')
    return result


def waveform_budget(limits):
    total = limits['max_total_wave_mib']
    return math.inf if total is None else total * 1024 ** 2


def waveform_allowance(limits, remaining, slots):
    # DiskBudget already reserved space for the entire per-case workspace.
    # Only split the remaining bytes when the caller sets an aggregate cap.
    per_case = limits['max_wave_mib'] * limits['max_attempts'] * 1024 ** 2
    return per_case if math.isinf(remaining) else min(per_case, remaining // slots)


def tracked_sources(root):
    sources = {}
    listing = subprocess.run(['git', '-c', f'safe.directory={root}', '-C', str(root),
                              'ls-files', '--recurse-submodules', '-z'],
                             capture_output=True, check=True, timeout=30).stdout
    listing += subprocess.run(['git', '-c', f'safe.directory={root}', '-C', str(root),
                               'ls-files', '--others', '--exclude-standard', '-z'],
                              capture_output=True, check=True, timeout=30).stdout
    for relative in listing.decode().split('\0'):
        path = root / relative
        if (relative and not ai_adapter.is_debug_runtime_source(path) and
                ai_adapter.allowed_tool_source(path, [root])):
            sources[str(path.resolve())] = regression.digest(path)
    return sources


def source_snapshot(config):
    sources = {}
    for root in ai_adapter.SOURCE_ROOTS:
        if root.exists():
            sources.update(tracked_sources(root))
    if ai_adapter.REPOSITORY in ai_adapter.SOURCE_ROOTS:
        for path in build_resources(ai_adapter.REPOSITORY):
            sources[str(path)] = regression.digest(path)
    if not sources:
        raise ValueError('no authorized source files in build snapshot')
    if config.get('simulation', {}).get('backend') == 'gsim' and replay_settings(config)['enabled']:
        regression.preflight_gsim_fst()
    return dict(created_at=time.time(), dut=config['dut'], sources=sources,
                repository=str(ai_adapter.REPOSITORY),
                basis='pre-build source hashes; use a fresh independent build directory')


def seal_profile(config, snapshot_path, emu, backend, trace_format, output, build_dir):
    snapshot = regression.load(snapshot_path)
    emu = Path(emu).resolve(strict=True)
    if snapshot['dut'] != config['dut'] or emu.stat().st_mtime < snapshot['created_at']:
        raise ValueError('build must follow the matching pre-build source snapshot')
    for path, expected in snapshot['sources'].items():
        if ai_adapter.digest(path) != expected:
            raise ValueError(f'source changed during build: {path}')
    debug = copy.deepcopy(config)
    debug['paths']['emu'] = str(emu)
    debug['simulation'] = dict(backend=backend, threads='auto' if backend == 'verilator' else 1)
    regression.resolve_simulation(debug)
    if backend != 'gsim':
        regression.check_binary(debug)
    build_dir = Path(build_dir).resolve(strict=True)
    if (build_dir / 'emu').resolve(strict=True) != emu:
        raise ValueError('build directory must contain this exact EMU')
    if backend == 'verilator':
        flags = (build_dir / 'VSimTop_classes.mk').read_text()
        traced = bool(re.search(r'(?m)^VM_TRACE\s*=\s*1\s*$', flags))
        if trace_format is None and not re.search(r'(?m)^VM_TRACE\s*=\s*0\s*$', flags):
            raise ValueError('expected a trace-disabled Verilator model')
        if trace_format is not None and not traced:
            raise ValueError('Verilator model lacks compiled trace support')
        fst = bool(re.search(r'(?m)^VM_TRACE_FST\s*=\s*1\s*$', flags))
        if trace_format is not None and trace_format != ('fst' if fst else 'vcd'):
            raise ValueError('trace format differs from the compiled model')
    elif trace_format not in [None, 'fst']:
        raise ValueError('GSIM only supports FST')
    snapshot = dict(snapshot, sources=dict(snapshot['sources']))
    gsim_identity = None
    if backend == 'gsim':
        fir = build_dir.parent / 'rtl/SimTop.fir'
        if fir.is_symlink() or fir.stat().st_mtime < snapshot['created_at'] or fir.stat().st_mtime > emu.stat().st_mtime:
            raise ValueError('GSIM requires fresh matching FIR input preceding the EMU')
        identities = []
        current = None
        with fir.open() as source:
            for line in source:
                if re.match(r'^  (?:public )?module ', line):
                    if current is not None:
                        identities.append(current)
                    current = {} if re.match(r'^  (?:public )?module CommitIDModule(?:_\d+)?\s*:', line) else None
                if current is not None:
                    match = re.match(r'\s+connect io\.(commitID|dirty), UInt<\d+>\(0h([0-9a-fA-F]+)\)', line)
                    if match:
                        current[match[1]] = match[2].lower()
        if current is not None:
            identities.append(current)
        dirty = '1' if regression.verify_injected_sources(config) else '0'
        if not identities or any(item != dict(commitID=config['dut']['commit'][:10], dirty=dirty) for item in identities):
            raise ValueError('GSIM FIR commit/dirty constants do not match requested DUT')
        gsim_identity = dict(fir=str(fir.resolve()), fir_sha256=ai_adapter.digest(fir), constants=identities,
                             basis='fresh build input and unchanged source snapshot; GSIM omits commit-print blackbox')
        snapshot['sources'][str(fir.resolve())] = gsim_identity['fir_sha256']
    rtl = build_dir.parent / 'rtl'
    if rtl.is_dir():
        snapshot['generated_rtl_root'] = str(rtl)
        for path in rtl.glob('*'):
            if path.is_file() and path.suffix in ['.sv', '.v'] and not path.is_symlink():
                snapshot['sources'][str(path.resolve())] = ai_adapter.digest(path)
    generated_inputs = list((build_dir.parent / 'generated-src').glob('*'))
    generated_inputs += [build_dir.parent / name for name in [
        'chisel_db.cpp', 'chisel_db.h', 'perfCCT.cpp', 'perfCCT.h',
        'constantin.cpp', 'constantin.hpp']]
    for path in generated_inputs:
        if path.is_file() and not path.is_symlink() and path.suffix in ['.cpp', '.cc', '.c', '.h', '.hpp']:
            snapshot['sources'][str(path.resolve())] = ai_adapter.digest(path)
    destination = Path(output)
    sources_path = destination.with_name(destination.stem + '.sources.json')
    regression.write_json(sources_path, snapshot)
    profile = dict(emu=str(emu), emu_sha256=ai_adapter.digest(emu), dut=config['dut'],
                   backend=backend, threads=debug['simulation']['threads'], format=trace_format,
                   source_manifest=str(sources_path.resolve()), source_manifest_sha256=ai_adapter.digest(sources_path),
                   build_dir=str(build_dir), sealed_at=time.time(),
                   trace_capability='disabled; logs/source diagnosis only' if trace_format is None else
                                    'compiled flag checked' if backend == 'verilator' else
                                    'must be confirmed by native FST output at replay',
                   provenance_basis='source snapshot unchanged across build; fresh build required; not reproducible-build attestation')
    if gsim_identity is not None:
        profile['gsim_identity'] = gsim_identity
        regression.check_binary(debug, gsim_profile=profile)
    executable = shutil.which('verilator' if backend == 'verilator' else os.environ.get('GSIM_BIN', 'gsim'))
    try:
        version = subprocess.run([executable, '--version'], capture_output=True, text=True, timeout=5, check=True)
        profile['tool_version'] = version.stdout.strip()[:512]
    except (OSError, TypeError, subprocess.SubprocessError):
        profile['tool_version'] = 'unknown'
    regression.write_json(destination, profile)
    return profile


def load_profile(path, config, backend, verify_binary=True):
    profile = regression.load(path)
    if profile['backend'] != backend or profile['dut'] != config['dut']:
        raise ValueError('debug backend/DUT identity differs from original failure')
    logs_only = profile['format'] is None and not replay_settings(config)['enabled']
    if not logs_only and (profile['format'] not in ['vcd', 'fst'] or
                          (backend == 'gsim' and profile['format'] != 'fst')):
        raise ValueError('unsupported native waveform format')
    if ai_adapter.digest(profile['emu']) != profile['emu_sha256']:
        raise ValueError('debug EMU identity changed')
    if ai_adapter.digest(profile['source_manifest']) != profile['source_manifest_sha256']:
        raise ValueError('debug source manifest changed')
    snapshot = regression.load(profile['source_manifest'])
    if snapshot['dut'] != config['dut']:
        raise ValueError('debug source manifest DUT mismatch')
    runtime_changes = []
    for source, expected in snapshot['sources'].items():
        # Older manifests also listed controller modules, tests and documentation.
        try:
            actual = ai_adapter.digest(source)
        except FileNotFoundError:
            if not ai_adapter.is_debug_runtime_source(source, snapshot.get('repository')):
                raise
            runtime_changes.append(dict(path=source, build_sha256=expected, current_sha256=None,
                                        source_identity='removed debug runtime; not matched build source'))
            continue
        if actual == expected:
            continue
        if (Path(source) == Path(snapshot.get('repository', ai_adapter.REPOSITORY)) / 'scripts/sting/debug.mk'
                and hashlib.sha256(Path(source).read_bytes().replace(
                    b'STING_CONFIG ?= fault-injection\n',
                    b'STING_CONFIG ?= scripts/sting/config.fault-injection.json\n', 1)).hexdigest() == expected):
            runtime_changes.append(dict(path=source, build_sha256=expected, current_sha256=actual,
                                        source_identity='renamed default experiment profile'))
            continue
        if not ai_adapter.is_debug_runtime_source(source, snapshot.get('repository')):
            raise ValueError(f'debug sources no longer match build: {source}')
        runtime_changes.append(dict(path=source, build_sha256=expected, current_sha256=actual,
                                    source_identity='updated debug runtime; not matched build source'))
    if runtime_changes:
        profile['debug_runtime_changes'] = runtime_changes
    debug = copy.deepcopy(config)
    debug['paths']['emu'] = profile['emu']
    debug['simulation'] = dict(backend=backend, threads=profile['threads'])
    if verify_binary and not profile.get('external_emu', {}).get('identity_unverified'):
        regression.check_binary(debug, gsim_profile=profile if backend == 'gsim' else None)
    regression.verify_simulation(debug)
    return profile


def cycle_window(record, limits):
    cycle, _ = cycle_anchor(record)
    if cycle is None:
        raise ValueError('no original cycleCnt or Guest cycle spent; cannot infer a cycle window from instruction count')
    return max(0, cycle - limits['window_before_cycles']), cycle + limits['window_after_cycles']


def cycle_anchor(record):
    texts = [record.get('evidence', '')]
    attempts = record.get('attempts') or []
    selected = attempts[0 if record.get('status') == 'flaky' else -1] if attempts else record
    log_path = selected.get('log_path')
    if log_path and selected.get('log_sha256') and Path(log_path).is_file():
        if regression.digest(log_path) == selected['log_sha256']:
            texts.insert(0, Path(log_path).read_text(errors='replace'))
    for text in texts:
        match = re.search(r'cycleCnt\s*=\s*([0-9,]+)', text)
        if match:
            return int(match[1].replace(',', '')), 'cycleCnt'
        match = re.search(r'Guest cycle spent:\s*([0-9,]+)', text)
        if match:
            return int(match[1].replace(',', '')), 'Guest cycle spent'
    return None, None


def execution_limits(record, limits):
    result = dict(limits)
    attempts = record.get('attempts') or []
    original = attempts[0 if record.get('status') == 'flaky' else -1] if attempts else record
    elapsed = original.get('elapsed_seconds')
    try:
        usable = (type(elapsed) in [int, float] and elapsed > 0 and
                  math.isfinite(elapsed) and math.isfinite(elapsed * REPLAY_TIMEOUT_MULTIPLIER))
    except OverflowError:
        usable = False
    policy = dict(multiplier=REPLAY_TIMEOUT_MULTIPLIER, original_execution_seconds=elapsed if usable else None,
                  basis=('original_attempt' if attempts else 'legacy_record') if usable else 'configured_fallback')
    if usable:
        result['timeout_seconds'] = elapsed * REPLAY_TIMEOUT_MULTIPLIER
    cycle, _ = cycle_anchor(record)
    if cycle is not None:
        result['max_cycles'] = max(result['max_cycles'], cycle + result['window_after_cycles'] + 1)
    return result, policy


def observed_difference(path, mode):
    child_started = mode != 'lightsss'
    with Path(path).open(errors='replace') as source:
        for line in source:
            if 'the oldest checkpoint start to dump wave' in line:
                child_started = True
            if child_started:
                difference = regression.diagnosis_context(dict(evidence=line))['first_observed_difference']
                if difference:
                    return difference
    return None


def trap_signature(text):
    values = {}
    for key, pattern in {
        'mcause': r'\bMCAUSE\s*[=:]\s*(0x[0-9a-fA-F]+|[0-9]+)',
        'mepc': r'\bMEPC\s*[=:]\s*(0x[0-9a-fA-F]+|[0-9]+)',
        'mtval': r'\bMTVAL\s*[=:]\s*(0x[0-9a-fA-F]+|[0-9]+)',
    }.items():
        match = re.search(pattern, text, re.I)
        if match:
            values[key] = int(match[1], 0)
    return values if len(values) == 3 else None


def baseline_parameters(record, config, profile, artifacts):
    attempts = record.get('attempts') or []
    attempt = attempts[0 if record.get('status') == 'flaky' else -1] if attempts else record
    original = attempt.get('command') or []
    values = dict(seed=str(record['seed']), max_instr=str(regression.instruction_cap(config)),
                  ram_size=str(config['execution']['memory_bytes']), diff=True, max_cycles=None)
    aliases = {'-s': 'seed', '--seed': 'seed', '-I': 'max_instr', '--max-instr': 'max_instr',
               '--ram-size': 'ram_size', '-C': 'max_cycles', '--max-cycles': 'max_cycles'}
    found = set()
    for index, token in enumerate(original):
        option, separator, value = str(token).partition('=')
        if option == '--no-diff':
            values['diff'] = False
            found.add('diff')
        elif option == '--diff':
            values['diff'] = True
            found.add('diff')
        elif option in aliases:
            if not separator:
                if index + 1 >= len(original):
                    raise ValueError('original command has a missing option value')
                value = original[index + 1]
            if not str(value).isdigit():
                raise ValueError('original command has an invalid numeric option')
            values[aliases[option]] = str(value)
            found.add(aliases[option])
    values['extra_args'] = []
    passthrough = {'--stuck-check': 1, '--dramsim3-ini': 1, '--dramsim3-outdir': 1}
    index = 0
    while index < len(original):
        option, separator, value = str(original[index]).partition('=')
        if option in passthrough:
            if not separator:
                if index + passthrough[option] >= len(original):
                    raise ValueError('original command has a missing passthrough option value')
                value = str(original[index + 1])
                index += passthrough[option]
            if option == '--dramsim3-outdir':
                value = 'REPLAY_DRAMSIM3_OUTDIR'
            values['extra_args'].extend([option, value])
        index += 1
    if int(values['seed']) != record['seed']:
        raise ValueError('original command seed disagrees with recorded seed')
    changed = []
    if artifacts['emu']['sha256'] != profile['emu_sha256']:
        changed.append('emu')
    original_simulation = record.get('simulation') or {}
    if any(original_simulation.get(key) != profile[key] for key in ['backend', 'threads']):
        changed.append('simulation')
    missing = sorted({'seed', 'max_instr', 'ram_size', 'diff'} - found)
    extra_options = []
    image_index = next((index for index, token in enumerate(original) if token in ['-i', '--image']), None)
    if image_index is not None:
        for token in original[image_index + 2:]:
            option = str(token).partition('=')[0]
            if (option.startswith('-') and option not in aliases and option not in passthrough and
                    option not in ['--diff', '--no-diff']):
                extra_options.append(option)
    else:
        missing.append('original_image_argument')
    extra_limit = values['max_cycles'] is None
    return values, dict(verified=not changed and not missing and not extra_options,
                        identical=not changed and not missing and not extra_options and not extra_limit,
                        changed=changed, missing_fields=missing, unverified_options=extra_options,
                        parameters=values, extra_cycle_limit=values['max_cycles'] is None,
                        limitation='verified checks recorded inputs; identical also requires unchanged limits. '
                                   'An added cycle cap is disclosed and must not be mistaken for an identical baseline.')


def replay_command(profile, config, record, directory, slot, mode, limits, file_limit=None):
    cpus = ','.join(map(str, slot['cpus']))
    prefix = ['taskset', '-c', cpus]
    if config['resources']['numa']:
        prefix += ['numactl', '--physcpubind=' + cpus, '--membind=' + str(slot['node'])]
    stdbuf = shutil.which('stdbuf')
    output_prefix = [stdbuf, '-oL', '-eL'] if stdbuf else []
    parameters = limits.get('baseline_parameters', {})
    result = prefix + [sys.executable, '-S', str(Path(__file__).resolve()), 'replay', 'limit-exec',
                      '--max-file-bytes', str(file_limit or limits['max_wave_mib'] * 1024 ** 2),
                      '--parent-pid', str(os.getpid()), '--'] + output_prefix + [
                      str(directory.parent / 'emu'), '-i', str(directory.parent /
                          ('input.elf.zst' if record['path'].endswith('.zst') else 'input.elf')),
                      '--seed', str(parameters.get('seed', record['seed'])),
                      '--max-instr', str(parameters.get('max_instr', regression.instruction_cap(config))),
                      '--max-cycles', str(parameters.get('max_cycles') or limits['max_cycles']),
                      '--ram-size', str(parameters.get('ram_size', config['execution']['memory_bytes']))]
    result += ['--diff', str(directory.parent / 'nemu.so')] if parameters.get('diff', True) else ['--no-diff']
    extra_args = list(parameters.get('extra_args', []))
    if 'REPLAY_DRAMSIM3_OUTDIR' in extra_args:
        dramsim_dir = directory / 'dramsim3'
        dramsim_dir.mkdir(exist_ok=True)
        extra_args = [str(dramsim_dir) if value == 'REPLAY_DRAMSIM3_OUTDIR' else value
                      for value in extra_args]
    result += extra_args
    if mode == 'lightsss':
        if profile['backend'] != 'verilator':
            raise ValueError('GSIM cannot use Verilator LightSSS')
        result += ['--enable-fork', '--fork-interval', str(limits['fork_interval_seconds'])]
    else:
        begin, end = cycle_window(record, limits)
        result += ['--dump-wave-full' if profile['backend'] == 'verilator' else '--dump-wave',
                   '--wave-path', str(directory / ('waveform.' + profile['format'])),
                   '-b', str(begin), '-e', str(end)]
    return result


def wait_for_admission(config, directory, deadline, requested=1, *, disk=None, case_bytes=None):
    admission_deadline = time.monotonic() + config['resources'].get('admission_timeout_seconds', 300)
    deadline = min(deadline, admission_deadline) if deadline is not None else admission_deadline
    next_message = 0
    while True:
        if regression.STOP.is_set():
            raise RuntimeError('replay resource admission interrupted')
        try:
            count = requested if disk is None else min(requested, disk.capacity(case_bytes))
            if not count:
                raise regression.DiskBusy('disk guard: insufficient local scratch space for replay')
            return regression.admit(config, active=(), requested=count)
        except RuntimeError as error:
            regression.write_json(directory / 'admission-wait.json', dict(time=time.time(), error=str(error)))
            remaining = deadline - time.monotonic()
            if time.monotonic() >= next_message:
                print(f'[重放等待] {directory.parent.name}：{error}；'
                      f'本次资源等待剩余 {max(0, remaining):.0f} 秒。', flush=True)
                next_message = time.monotonic() + 30
            if remaining <= 0 or (disk is None and 'insufficient local disk' in str(error)):
                raise RuntimeError('replay resource admission unavailable: ' + str(error)) from error
            regression.STOP.wait(min(5, remaining))


def case_disk_bytes(directory, pid=None, warnings=None):
    sizes = {}
    for path in Path(directory).rglob('*'):
        try:
            info = path.stat(follow_symlinks=False)
            if stat.S_ISREG(info.st_mode):
                sizes[info.st_dev, info.st_ino] = info.st_size
        except FileNotFoundError:
            pass
    pending = [pid] if pid is not None else []
    while pending:
        current = pending.pop()
        try:
            pending.extend(int(child) for child in regression.read(f'/proc/{current}/task/{current}/children').split())
        except PermissionError:
            if warnings is not None:
                warnings.add('Some owned process descendants are not visible through /proc; disk accounting is partial.')
        for descriptor in Path(f'/proc/{current}/fd').glob('*'):
            try:
                fields = regression.read(f'/proc/{current}/fdinfo/{descriptor.name}').splitlines()
                flags = next((int(line.split()[1], 8) for line in fields if line.startswith('flags:')), 0)
                if not flags & os.O_ACCMODE:
                    continue
                info = descriptor.stat()
                if stat.S_ISREG(info.st_mode):
                    sizes[info.st_dev, info.st_ino] = info.st_size
            except (FileNotFoundError, ProcessLookupError):
                pass
            except PermissionError:
                if warnings is not None:
                    warnings.add('Some owned process file descriptors are not visible through /proc; '
                                 'anonymous writable-file disk accounting is partial.')
    return sum(sizes.values())


def capture(record, config, artifacts, profile, root, limits, deadline, remaining_bytes, reservation=None):
    limits, timeout_policy = execution_limits(record, limits)
    parameters, baseline_check = baseline_parameters(record, config, profile, artifacts)
    if baseline_check['unverified_options']:
        raise ValueError('cannot preserve unsupported original replay options: ' +
                         ', '.join(baseline_check['unverified_options']))
    limits['baseline_parameters'] = parameters
    directory = root / regression.name(record['id'])
    directory.mkdir()
    original = Path(config['paths']['corpus']).resolve(strict=True)
    relative = Path(record['path'])
    image = original / relative
    if (relative.is_absolute() or '..' in relative.parts or image.is_symlink() or
            not image.resolve(strict=True).is_relative_to(original)):
        raise ValueError('unsafe replay input path')
    if not record.get('input_sha256') or ai_adapter.digest(image) != record['input_sha256']:
        raise ValueError('original input identity missing or changed')
    diff_enabled = limits.get('baseline_parameters', {}).get('diff', True)
    if diff_enabled and ai_adapter.digest(config['paths']['nemu']) != artifacts['nemu']['sha256']:
        raise ValueError('original NEMU identity changed')
    if record.get('seed') is None:
        raise ValueError('original seed is missing')
    disk = regression.DiskBudget(root, config['resources']['minimum_disk_free_gib'])
    work_limit = limits.get('max_case_disk_mib', DEFAULTS['max_case_disk_mib']) * 1024 ** 2
    staging_bytes = image.stat().st_size + Path(profile['emu']).stat().st_size
    if diff_enabled:
        staging_bytes += Path(config['paths']['nemu']).stat().st_size
    if staging_bytes >= work_limit:
        raise ValueError('replay case disk budget cannot hold staged input/debug EMU/NEMU')
    disk.check(work_limit)
    staged_input = 'input.elf.zst' if record['path'].endswith('.zst') else 'input.elf'
    staged_files = [(image, staged_input), (Path(profile['emu']), 'emu')]
    if diff_enabled:
        staged_files.append((Path(config['paths']['nemu']), 'nemu.so'))
    for incoming, destination in staged_files:
        shutil.copy2(incoming, directory / destination)
    expected_files = [(staged_input, record['input_sha256']), ('emu', profile['emu_sha256'])]
    if diff_enabled:
        expected_files.append(('nemu.so', artifacts['nemu']['sha256']))
    for destination, expected in expected_files:
        if ai_adapter.digest(directory / destination) != expected:
            raise ValueError('local replay staging hash mismatch')
    debug = replay_runtime(config, profile, limits)
    attempts = []
    monitoring_warnings = set()
    gsim = profile['backend'] == 'gsim'
    modes = ['window'] if limits['mode'] == 'window' else ['lightsss', 'window']
    if gsim:
        if limits['mode'] == 'lightsss':
            raise ValueError('GSIM cannot use Verilator LightSSS')
        modes = ['window', 'window']
    elif limits['mode'] == 'lightsss':
        modes = ['lightsss']
    original_difference = regression.diagnosis_context(record)['first_observed_difference']
    original_trap = trap_signature(record.get('evidence', '')) if not original_difference else None
    original_signature_source = 'retained record.evidence; first full-log failure not verified'
    originals = record.get('attempts') or []
    original_attempt = originals[0 if record.get('status') == 'flaky' else -1] if originals else record
    original_log = original_attempt.get('log_path')
    if original_log and original_attempt.get('log_sha256') and Path(original_log).is_file():
        if ai_adapter.digest(original_log) != original_attempt['log_sha256']:
            raise ValueError('original failure log identity changed')
        original_difference = observed_difference(original_log, 'window')
        original_trap = None if original_difference else trap_signature(Path(original_log).read_text(errors='replace'))
        original_signature_source = 'hash-checked original attempt log; first retained failure'
    evidence = dict(case_id=record['id'], input_sha256=record['input_sha256'], seed=record['seed'],
        original_simulation=record.get('simulation'), debug_simulation=debug['simulation'],
        original_emu=artifacts['emu'], debug_emu_sha256=profile['emu_sha256'],
        nemu_sha256=artifacts.get('nemu', {}).get('sha256'), source_manifest=profile['source_manifest'],
        source_manifest_sha256=profile['source_manifest_sha256'],
        provenance_basis=profile.get('provenance_basis', 'unknown'), attempts=attempts,
        timeout_policy=timeout_policy,
        baseline_check=baseline_check, original_signature_source=original_signature_source,
        replay_limits={key: value for key, value in limits.items() if key != 'profiles'},
        tool_version=profile.get('tool_version', 'unknown'),
        source_mapping='No automatic Chisel-to-generated-RTL mapping; inspect emitted source annotations.',
        generated_rtl=[path for path in regression.load(profile['source_manifest'])['sources']
                       if Path(path).suffix in ['.sv', '.v']][:12],
        status='unavailable', waveform=None, hostname=socket.gethostname())
    for mode in modes[:limits['max_attempts']]:
        if regression.STOP.is_set() or (deadline is not None and time.monotonic() >= deadline):
            break
        retry_reason = None
        if mode == 'window' and cycle_anchor(record)[0] is None:
            evidence['error'] = 'no original cycleCnt or Guest cycle spent; cannot infer a cycle window from instruction count'
            break
        if gsim and attempts:
            previous = attempts[-1]
            before = limits['window_before_cycles']
            if previous['status'] in ('timeout', 'wave_limit', 'wave_work_limit') or (
                    previous['status'] == 'failed' and previous['same_difference'] and previous.get('waveform_error')):
                retry_reason = previous.get('waveform_error') or previous['status']
                before = min(256, max(1, before // 2))
            elif previous.get('target_scan') == 'target_not_observed':
                retry_reason = 'target_not_observed'
                before = min(100000, before * 2)
            else:
                break
            revised = dict(limits, window_before_cycles=before)
            if cycle_window(record, revised) == previous['requested_cycle_window']:
                break
            limits = revised
            print(f'[重放] GSIM 调整窗口至 cycleCnt 前 {before} 周期，原因 {retry_reason}', flush=True)
        elif mode == 'window' and attempts and attempts[-1]['status'] in ('timeout', 'wave_limit', 'wave_work_limit'):
            retry_reason = attempts[-1]['status']
            limits = dict(limits, window_before_cycles=min(256, limits['window_before_cycles']))
            print(f'[重放] LightSSS {retry_reason}，回退窗口从 cycleCnt 前 {limits["window_before_cycles"]} 周期开始；'
                  '可能不覆盖更早的生产者。', flush=True)
        existing_bytes = sum(path.stat().st_size for path in directory.rglob('*')
                             if path.is_file() and path.suffix in ['.fst', '.vcd'])
        if remaining_bytes <= existing_bytes:
            break
        attempt_dir = directory / f'attempt-{len(attempts)}'
        attempt_dir.mkdir()
        (attempt_dir / 'build').mkdir()
        timing = (f'原始执行 {timeout_policy["original_execution_seconds"]:g} 秒 × {timeout_policy["multiplier"]:g}' if
                  timeout_policy['original_execution_seconds'] is not None else
                  '缺少有效原始执行耗时，使用配置的回退上限')
        print(f'[重放] {record["path"]}：尝试 {len(attempts) + 1}/{min(len(modes), limits["max_attempts"])}，'
              f'模式 {mode}；等待资源后运行，运行上限 {limits["timeout_seconds"]:g} 秒（{timing}）。', flush=True)
        try:
            snapshot = reservation or wait_for_admission(debug, attempt_dir, deadline)
        except (OSError, RuntimeError) as error:
            if evidence['status'] != 'captured':
                raise
            evidence['expansion_error'] = str(error)[:500]
            break
        slot = snapshot['slots'][0]
        slot.setdefault('cpus', [slot['cpu']])
        regression.write_json(attempt_dir / 'resources.json', snapshot)
        wave_limit = min(limits['max_wave_mib'] * 1024 ** 2, remaining_bytes - existing_bytes)
        work_peak = case_disk_bytes(directory)

        def guard(pid):
            nonlocal work_peak
            disk.check()
            work_peak = max(work_peak, case_disk_bytes(directory, pid, monitoring_warnings))
            if work_peak >= work_limit:
                return 'wave_work_limit'
            files = [path for path in attempt_dir.rglob('*')
                     if path.is_file() and path.suffix in ['.fst', '.vcd']]
            if (sum(path.stat().st_size for path in files) > remaining_bytes - existing_bytes or
                    any(path.stat().st_size > limits['max_wave_mib'] * 1024 ** 2 for path in files)):
                return 'wave_limit'
            return None

        environment = dict(os.environ, NOOP_HOME=str(attempt_dir), TMPDIR=str(attempt_dir), OMP_NUM_THREADS='1')
        for key in ('SUB2API_API_KEY', 'STING_API_KEY_FILE', 'GH_TOKEN', 'GITHUB_OUTPUT', 'GITHUB_STEP_SUMMARY'):
            environment.pop(key, None)
        effective_timeout = (limits['timeout_seconds'] if deadline is None else
                             min(limits['timeout_seconds'], deadline - time.monotonic()))
        if effective_timeout <= 0:
            evidence['error'] = 'total replay time budget exhausted before execution'
            break
        debug['execution']['timeout_seconds'] = effective_timeout
        clipped = '（受整轮剩余时间限制）' if effective_timeout < limits['timeout_seconds'] else ''
        print(f'[重放运行] {record["path"]}：NUMA {slot["node"]}，CPU {slot["cpus"]}；'
              f'实际运行上限 {effective_timeout:g} 秒{clipped}。', flush=True)
        with regression.bound_cpu(slot['cpus']):
            observer = ReplayDiagnostics(attempt_dir, record['path'], mode)
            result = regression.execute(replay_command(profile, config, record, attempt_dir, slot, mode, limits,
                                                work_limit),
                attempt_dir, environment, slot['cpus'], debug, attempt_dir / 'replay.log',
                f'sting-replay-{record["id"]}-{len(attempts)}', artifact_guard=guard, observer=observer)
        result['diagnostic_files'] = observer.artifacts()
        result['stdio_mode'] = 'line-buffered via stdbuf' if shutil.which('stdbuf') else 'native; stdbuf unavailable'
        difference = observed_difference(attempt_dir / 'replay.log', mode)
        signature_check = ai_adapter.compare_failures(original_difference, difference)
        same = signature_check['matched']
        if original_trap and not difference and mode == 'window':
            replay_trap = trap_signature(Path(attempt_dir / 'replay.log').read_text(errors='replace'))
            same = replay_trap == original_trap
            signature_check = dict(matched=same, original=original_trap, replay=replay_trap,
                                   mismatches=[] if same else ['trap_signature'], missing_fields=[],
                                   dynamic_instance_verified=False,
                                   limitation='STING trap comparison only; no register difference or dynamic identity verified.')
        item = dict(result, mode=mode, retry_reason=retry_reason, cpus=slot['cpus'], node=slot['node'], same_difference=same,
                    timeout_seconds=effective_timeout, requested_timeout_seconds=limits['timeout_seconds'],
                    total_deadline_limited=effective_timeout < limits['timeout_seconds'],
                    work_disk_peak_bytes_sampled=max(work_peak, case_disk_bytes(directory)),
                    work_disk_limit_bytes=work_limit,
                    requested_cycle_window=None if mode == 'lightsss' else cycle_window(record, limits),
                    first_observed_difference=difference, failure_signature_check=signature_check)
        attempts.append(item)
        if result['status'] == 'interrupted':
            break
        if record['status'] == 'timeout' and result['status'] == 'pass':
            # execute() already requires exit code 0 and HIT GOOD TRAP.
            evidence.update(status='replay_passed', capture_mode=mode)
            break
        candidates = list(attempt_dir.rglob('*.' + profile['format']))
        if (result['status'] == 'failed' and result['returncode'] in [1, 134] and same and len(candidates) == 1
                and 0 < candidates[0].stat().st_size < min(wave_limit, remaining_bytes - existing_bytes)):
            path = candidates[0]
            try:
                extracted = ai_adapter.extract(path, [])
                evidence.update(status='captured', waveform=dict(path=str(path), format=profile['format'],
                    bytes=path.stat().st_size, sha256=ai_adapter.digest(path)), inventory=extracted,
                    same_difference=True, capture_mode=mode, cpus=slot['cpus'], node=slot['node'])
                evidence['lightsss_child_exit_status'] = 'not exposed by native interface' if mode == 'lightsss' else None
                evidence['selected_attempt'] = len(attempts)
                evidence['requested_cycle_window'] = item['requested_cycle_window']
                evidence['failure_signature_check'] = signature_check
                _, anchor_source = cycle_anchor(record)
                evidence['temporal_check'] = dict(
                    anchor_source=anchor_source, anchor_role='retained counter; not proven error origin',
                    requested_cycle_window=item['requested_cycle_window'],
                    timescale=extracted.get('timescale'), trace_range=extracted.get('trace_range'),
                    last_tick=extracted.get('last_tick'), cycle_mapping=extracted.get('cycle_mapping'),
                    header_only=extracted.get('header_only'),
                    scan_complete=extracted.get('reached_window_end', False) and not extracted.get('truncated', False),
                    target_event_in_window=None,
                    limitation='Requested cycles and trace ticks are different coordinates until mapped.')
                if (gsim and len(attempts) < limits['max_attempts'] and
                        (deadline is None or time.monotonic() < deadline)):
                    register = (original_difference or {}).get('register')
                    if register in ai_adapter.REGISTERS:
                        scan = ai_adapter.waveform_action(dict(view='gsim-commit', max_events=512,
                            wdest=ai_adapter.REGISTERS.index(register),
                            reason='检查完整保留窗口内是否缺少目标目的寄存器，决定是否向前扩窗'), evidence, scan_only=True)
                        if 'destination_scan' in scan:
                            item['destination_scan'] = dict(scan['destination_scan'],
                                candidate_lanes=scan['view']['candidate_lanes'], window=scan['window'])
                        item['target_scan'] = scan.get('view', {}).get('status') or (
                            'error' if scan.get('error') else 'candidate')
                        if item['target_scan'] == 'target_not_observed':
                            continue
                break
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                item['waveform_error'] = str(error)
        else:
            item['waveform_error'] = (f'waveform size limit reached ({wave_limit} bytes)' if
                result['status'] == 'wave_limit' else
                'case workspace limit reached (including FST sidecars/anonymous files)' if
                result['status'] == 'wave_work_limit' else
                f'replay execution timeout after {result["elapsed_seconds"]:.1f}s '
                f'(limit {effective_timeout:.1f}s); terminated before verified failure/wave delivery' if
                result['status'] == 'timeout' else
                'same difference not reproduced, abnormal exit, limit reached, or no unique wave')
        if result['status'] in ('wave_limit', 'wave_work_limit', 'disk_limit'):
            # The writer was killed. Never charge a truncated file to the retry.
            for path in candidates:
                if path.is_file() and not path.is_symlink():
                    path.unlink()
        if result['status'] == 'disk_limit':
            break
    evidence['monitoring_warnings'] = sorted(monitoring_warnings)
    if monitoring_warnings:
        print(f'[重放监控] {record["path"]}：部分 /proc 信息无权限，匿名文件占用仅能部分统计；'
              '工作目录监控和单文件硬上限仍有效。', flush=True)
    regression.write_json(directory / 'evidence.json', evidence)
    if os.environ.get('STING_CI') and config.get('queue', {}).get('archive_failure_logs'):
        # Staged copies are only needed during replay. The originals and
        # verified reproduction bundle remain available for diagnosis.
        for _, filename in staged_files:
            with contextlib.suppress(OSError):
                (directory / filename).unlink(missing_ok=True)
    return evidence


def adapter_evidence(evidence):
    if not evidence:
        return None
    result = {key: value for key, value in evidence.items() if key != 'attempts'}
    result['attempts'] = [{key: item[key] for key in [
        'mode', 'retry_reason', 'target_scan', 'destination_scan', 'command', 'status', 'returncode', 'same_difference',
        'first_observed_difference', 'failure_signature_check',
        'parent_threads_peak_sampled', 'parent_affinity_sampled', 'peak_rss_bytes_sampled', 'elapsed_seconds',
        'work_disk_peak_bytes_sampled', 'work_disk_limit_bytes',
        'timeout_seconds', 'requested_timeout_seconds', 'total_deadline_limited',
        'requested_cycle_window', 'waveform_error', 'log_path', 'log_sha256', 'timeout_diagnostics', 'diagnostic_errors',
        'diagnostic_files', 'stdio_mode'] if key in item} for item in evidence.get('attempts', [])[:2]]
    return result


def checkpoint_case(case_directory, checkpoint_root, evidence):
    case_directory = Path(case_directory)
    persistent = checkpoint_root / evidence['case_id']
    temporary = checkpoint_root / (evidence['case_id'] + '.copying')
    if temporary.exists():
        shutil.rmtree(temporary)
    temporary.mkdir()
    path_map = {}

    def save_referenced_file(value):
        if not isinstance(value, str) or not value.startswith(str(case_directory.resolve()) + os.sep):
            return
        source = Path(value)
        try:
            resolved = source.resolve(strict=True)
            relative = resolved.relative_to(case_directory.resolve())
            if source.is_symlink() or not resolved.is_file():
                return
            destination = temporary / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(resolved, destination)
            path_map[value] = str(persistent / relative)
        except (OSError, ValueError):
            return

    def scan_paths(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key in ['path', 'log_path']:
                    save_referenced_file(item)
                else:
                    scan_paths(item)
        elif isinstance(value, list):
            for item in value:
                scan_paths(item)

    scan_paths(evidence)
    if persistent.exists():
        shutil.rmtree(persistent)
    temporary.replace(persistent)

    def persist_paths(value):
        if isinstance(value, dict):
            return {key: persist_paths(item) for key, item in value.items()}
        if isinstance(value, list):
            return [persist_paths(item) for item in value]
        if isinstance(value, str) and value in path_map:
            return path_map[value]
        return value

    saved = persist_paths(evidence)
    return saved


def replay_runtime(config, profile, limits):
    runtime = copy.deepcopy(config)
    runtime['simulation'] = dict(backend=profile['backend'], threads=profile['threads'])
    runtime['resources']['memory_gib_per_test'] = max(limits['memory_gib'],
                                                    config['resources']['memory_gib_per_test'])
    return runtime


def admit_replays(config, profile, limits, disk, case_bytes, active, remaining, work, deadline):
    runtime = replay_runtime(config, profile, limits)
    if not active:
        return wait_for_admission(runtime, work, deadline, requested=remaining, disk=disk, case_bytes=case_bytes)
    requested = min(remaining, disk.capacity(case_bytes))
    if not requested:
        raise regression.DiskBusy('disk guard: insufficient local scratch space for replay')
    return regression.admit(runtime, active=active, requested=requested)


def exhausted_replay(record, profile, reason):
    evidence = dict(status='unavailable', case_id=record['id'], waveform=None, error=reason)
    if profile and profile.get('source_manifest'):
        evidence.update(source_manifest=profile['source_manifest'],
                        source_manifest_sha256=profile['source_manifest_sha256'])
    return evidence


def collect_local(directory, config, replay_slots=0):
    limits = replay_settings(config)
    if not limits['enabled']:
        return {}
    root = regression.local_scratch(config['paths']['scratch'], config['resources']['minimum_disk_free_gib'])
    artifacts = regression.load(Path(directory) / 'artifacts.json')
    state = Path(directory)
    checkpoint_path = state / 'replay-checkpoint.json'
    checkpoint_root = state / 'replay-checkpoints'
    checkpoint_root.mkdir(exist_ok=True)
    checkpoint = regression.load(checkpoint_path) if checkpoint_path.is_file() else dict(cases={})
    if not isinstance(checkpoint, dict) or not isinstance(checkpoint.get('cases'), dict):
        raise ValueError('replay checkpoint has an invalid format')
    records = list(failure_records(directory))
    record_by_id = {record['id']: record for record, _ in records}
    profiles = {}
    evidence = {}
    consumed = 0
    for case_id, saved in checkpoint.get('cases', {}).items():
        record = record_by_id.get(case_id)
        wave = saved.get('waveform') if isinstance(saved, dict) else None
        if (record is None or not record.get('input_sha256') or not isinstance(saved, dict) or
                saved.get('case_id') != case_id or saved.get('input_sha256') != record['input_sha256'] or
                saved.get('seed') != record.get('seed') or
                saved.get('original_emu', {}).get('sha256') != artifacts['emu']['sha256']):
            continue
        backend = record.get('simulation', config.get('simulation', {})).get('backend', 'verilator')
        profile_path = limits['profiles'].get(backend)
        if not profile_path:
            continue
        if backend not in profiles:
            profiles[backend] = load_profile(profile_path, config, backend)
        profile = profiles[backend]
        if (saved.get('debug_emu_sha256') != profile['emu_sha256'] or
                saved.get('nemu_sha256') != artifacts.get('nemu', {}).get('sha256') or
                saved.get('source_manifest_sha256') != profile['source_manifest_sha256']):
            continue
        if saved.get('status') != 'captured' or not isinstance(wave, dict):
            if regression.finalizing_live(config) and not wave:
                last = (saved.get('attempts') or [{}])[-1]
                if saved.get('status') == 'unavailable' and last.get('status') in (
                        'wave_limit', 'wave_work_limit', 'disk_limit'):
                    print(f'[重放重试] {record["path"]} 上次受 {last["status"]} 限制，重新申请资源。', flush=True)
                elif saved.get('status') in ('unavailable', 'replay_passed'):
                    evidence[case_id] = saved
            continue
        path = Path(wave.get('path', ''))
        try:
            if (path.is_symlink() or not path.resolve(strict=True).is_relative_to(checkpoint_root.resolve()) or
                    not path.is_file() or path.stat().st_size != wave['bytes'] or
                    ai_adapter.digest(path) != wave['sha256']):
                continue
        except (OSError, KeyError, TypeError):
            continue
        evidence[case_id] = saved
        consumed += path.stat().st_size
    if regression.finalizing_live(config):
        # Live completions may arrive in a different order from the frozen manifest.
        # Count them first to preserve the case and byte limits across both jobs.
        records.sort(key=lambda pair: pair[0]['id'] not in evidence)
        consumed = max(consumed, checkpoint.get('live_wave_bytes', 0))
    deadline = (time.monotonic() + limits['total_timeout_seconds']
                if limits['total_timeout_seconds'] is not None else None)
    processed = 0
    disk = regression.DiskBudget(root, config['resources']['minimum_disk_free_gib'])
    case_bytes = limits['max_case_disk_mib'] * 1024 ** 2
    pending = {}
    reserved_bytes = 0
    total_bytes = waveform_budget(limits)
    case_count = min(len(records), limits['max_cases'])
    workers = regression.worker_count(case_count, replay_slots)

    with regression.HostLock(root):
        work = Path(tempfile.mkdtemp(prefix='sting-replay-', dir=root))
        # Admit before submitting. Waiting for a busy host must not consume the
        # per-case timeout or create a thread for every outstanding failure.
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
            while pending or processed < len(records):
                available = []
                admitted_backend = None
                while processed < len(records) and len(pending) < workers:
                    index = processed
                    record, _ = records[index]
                    if record['id'] in evidence:
                        processed += 1
                        continue
                    if pending and consumed + reserved_bytes >= total_bytes:
                        break
                    backend = record.get('simulation', config.get('simulation', {})).get('backend', 'verilator')
                    if index >= case_count or consumed >= total_bytes:
                        reason = ('replay case/time budget exhausted or interrupted' if index >= case_count
                                  else 'total waveform budget exhausted')
                        evidence[record['id']] = exhausted_replay(record, profiles.get(backend), reason)
                        processed += 1
                        continue
                    item = dict(status='unavailable', case_id=record['id'], waveform=None)
                    try:
                        if (deadline is not None and time.monotonic() >= deadline) or regression.STOP.is_set():
                            raise RuntimeError('replay case/time budget exhausted or interrupted')
                        profile_path = limits['profiles'].get(backend)
                        if not profile_path:
                            raise RuntimeError(f'no sealed trace-capable {backend} debug profile configured')
                        if backend not in profiles:
                            profiles[backend] = load_profile(profile_path, config, backend)
                        profile = profiles[backend]
                        if admitted_backend is not None and not available:
                            break  # Recheck host capacity after draining completed work.
                        if admitted_backend != backend:
                            try:
                                snapshot = admit_replays(config, profile, limits, disk, case_bytes,
                                                         [slot for _, _, slot in pending.values()],
                                                         min(workers - len(pending), case_count - index),
                                                         work, deadline)
                            except RuntimeError:
                                if pending:
                                    break  # Reap completed work before retrying this record.
                                raise
                            if regression.STOP.is_set():
                                raise RuntimeError('replay resource admission interrupted')
                            available = list(reversed(snapshot['slots']))
                            admitted_backend = backend
                        allowance = waveform_allowance(limits, total_bytes - consumed - reserved_bytes,
                                                       min(len(available), case_count - index))
                        if allowance <= 0:
                            raise RuntimeError('total waveform budget exhausted')
                        slot = available.pop()
                        disk.reserve(case_bytes)
                        try:
                            future = pool.submit(capture, record, config, artifacts, profile, work, limits,
                                                 deadline, allowance, dict(snapshot, slots=[slot]))
                        except Exception:
                            disk.release(case_bytes)
                            raise
                        pending[future] = (record, allowance, slot)
                        reserved_bytes += allowance
                        regression.report_progress(directory, 'waveform_replay',
                            f'并行波形重放：已提交 {index + 1} 例，进行中 {len(pending)} 例。',
                            submitted=index + 1, active=len(pending), completed=index + 1 - len(pending),
                            work_dir=str(work))
                    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
                        item['error'] = str(error)[:1000]
                        print(f'[重放结果] {record["path"]}：未采到波形：{item["error"]}', flush=True)
                    evidence[record['id']] = item
                    processed += 1
                if not pending:
                    continue
                retry = (processed < len(records) and len(pending) < workers and
                         consumed + reserved_bytes < total_bytes)
                done, _ = concurrent.futures.wait(pending, timeout=1 if retry else None,
                                                  return_when=concurrent.futures.FIRST_COMPLETED)
                if not done:
                    continue
                for future in done:
                    record, allowance, _ = pending.pop(future)
                    disk.release(case_bytes)
                    reserved_bytes -= allowance
                    try:
                        evidence[record['id']] = future.result()
                    except (OSError, ValueError, RuntimeError, KeyError, subprocess.SubprocessError) as error:
                        evidence[record['id']]['error'] = str(error)[:1000]
                    case_directory = work / regression.name(record['id'])
                    outcome = evidence[record['id']]
                    if outcome.get('status') in ('captured', 'replay_passed'):
                        try:
                            evidence[record['id']] = checkpoint_case(case_directory, checkpoint_root, outcome)
                            checkpoint['cases'][record['id']] = evidence[record['id']]
                            regression.write_json(checkpoint_path, checkpoint)
                        except (OSError, ValueError, RuntimeError) as error:
                            evidence[record['id']]['checkpoint_error'] = str(error)[:500]
                    consumed += sum(path.stat().st_size for path in case_directory.rglob('*')
                                    if path.is_file() and path.suffix in ['.fst', '.vcd'])
                    outcome = evidence[record['id']]
                    print(f'[重放结果] {record["path"]}：' +
                          ('波形已采集。' if outcome.get('status') == 'captured' else
                           '原测超时，重放通过。' if outcome.get('status') == 'replay_passed' else
                           '未采到波形：' + str(outcome.get('error') or '重放超时、未复现或达到采集限制')),
                          flush=True)
                regression.report_progress(directory, 'waveform_replay',
                    f'波形重放已处理 {processed - len(pending)}/{processed} 例，进行中 {len(pending)} 例；'
                    '完成后核对 AI 诊断。', completed=processed - len(pending), active=len(pending),
                    work_dir=str(work))
    regression.write_json(work / 'index.json', dict(run=regression.output_directory(directory).name, cases=evidence,
                                                      waveform_bytes=consumed))
    passed = sum(item.get('status') == 'replay_passed' for item in evidence.values())
    print(f'[重放完成] 已采集 {sum(item.get("status") == "captured" for item in evidence.values())}'
          f'/{processed - passed} 例波形，原测超时后重放通过 {passed} 例，' + ('任务已中断，不启动新的 AI 请求。' if regression.STOP.is_set() else
                                    '接下来进入 AI 分析。'), flush=True)
    return evidence


def collect_saved(directory, config):
    if not replay_settings(config)['enabled']:
        return collect(directory, config)
    directory = regression.state_directory(directory)
    candidates = [path for path in [directory / 'diagnosis.json', directory / 'diagnosis.partial.json']
                  if path.is_file() and not path.is_symlink()]
    # An interrupted first diagnosis may have durable waves but no final report yet.
    checkpoint = directory / 'replay-checkpoint.json'
    if not candidates and checkpoint.is_file() and not checkpoint.is_symlink():
        candidates.append(checkpoint)
    if not candidates:
        raise ValueError('no saved diagnosis/replay evidence exists; no EMU was run')
    report_path = max(candidates, key=lambda path: path.stat().st_mtime_ns)
    if report_path.stat().st_size > 32 * 1024 ** 2:
        raise ValueError('saved diagnosis exceeds 32 MiB')
    saved = regression.load(report_path).get('cases' if report_path == checkpoint else 'replay', {})
    backend = config['simulation']['backend']
    profile_path = config['simulation'].get('build_profile') or replay_settings(config)['profiles'].get(backend)
    if not profile_path:
        raise ValueError('saved replay reuse requires the matching sealed build profile')
    profile = load_profile(profile_path, config, backend)
    nemu_hash = ai_adapter.digest(config['paths']['nemu']) if config['execution'].get('diff', True) else None
    artifacts = regression.load(directory / 'artifacts.json')
    if nemu_hash != artifacts.get('nemu', {}).get('sha256'):
        raise ValueError('NEMU differs from the original run')
    results = {}
    for record, _ in failure_records(directory):
        evidence = saved.get(record['id'])
        if not evidence:
            raise ValueError('saved replay missing for case ' + record['id'] + '; no EMU was run')
        if (evidence.get('case_id') != record['id'] or evidence.get('seed') != record.get('seed') or
                evidence.get('input_sha256') != record.get('input_sha256') or
                evidence.get('original_simulation') != record.get('simulation') or
                evidence.get('original_emu', {}).get('sha256') != artifacts['emu']['sha256'] or
                evidence.get('debug_emu_sha256') != profile['emu_sha256'] or evidence.get('nemu_sha256') != nemu_hash or
                evidence.get('source_manifest') != profile['source_manifest'] or
                evidence.get('source_manifest_sha256') != profile['source_manifest_sha256']):
            raise ValueError('saved replay case/build identity mismatch: ' + record['id'])
        wave = evidence.get('waveform')
        if evidence.get('status') == 'captured':
            if not isinstance(wave, dict):
                raise ValueError('saved captured replay has no waveform')
            path = Path(wave.get('path', ''))
            if (report_path == checkpoint and
                    not path.resolve().is_relative_to((directory / 'replay-checkpoints' / record['id']).resolve())):
                raise ValueError('saved waveform outside the case checkpoint')
            if (path.is_symlink() or not path.is_file() or wave.get('format') not in ['fst', 'vcd'] or
                    path.suffix != '.' + wave['format'] or path.stat().st_size != wave.get('bytes') or
                    path.stat().st_size > 1024 ** 3 or ai_adapter.digest(path) != wave.get('sha256')):
                raise ValueError('saved waveform missing or identity changed: ' + record['id'])
        results[record['id']] = copy.deepcopy(evidence)
        results[record['id']]['reused_from'] = str(report_path)
    print(f'[取证复用] 已校验 {len(results)} 例已保存证据；不启动 EMU，也不重新采波形。', flush=True)
    return results


def logs_only_evidence(record, profile):
    return dict(status='logs_only', waveform=None, case_id=record['id'],
                source_manifest=profile['source_manifest'],
                source_manifest_sha256=profile['source_manifest_sha256'],
                error='Waveform was not requested at build time; logs/source diagnosis only.')


def collect(directory, config, replay_slots=0):
    limits = replay_settings(config)
    if not limits['enabled']:
        profile_path = config.get('simulation', {}).get('build_profile')
        if profile_path:
            profile = load_profile(profile_path, config, config['simulation']['backend'])
            return {record['id']: logs_only_evidence(record, profile) for record, _ in failure_records(directory)}
        return {}
    try:
        return collect_local(directory, config, replay_slots=replay_slots)
    except (OSError, RuntimeError) as error:
        return {record['id']: dict(status='unavailable', waveform=None, case_id=record['id'],
                    error='replay preflight/resource failure: ' + str(error)[:1000])
                for record, _ in failure_records(directory)}


def replay_arguments(parser):
    commands = parser.add_subparsers(dest='action', required=True)
    snapshot = commands.add_parser('snapshot')
    snapshot.add_argument('--config', required=True)
    snapshot.add_argument('--output', required=True)
    seal = commands.add_parser('seal')
    for key in ['config', 'snapshot', 'emu', 'output', 'build-dir']:
        seal.add_argument('--' + key, required=True)
    seal.add_argument('--backend', choices=['verilator', 'gsim'], required=True)
    seal.add_argument('--format', choices=['vcd', 'fst'], default='fst')


def replay_command_handler(arguments):
    config = regression.validate(regression.load_config(arguments.config))
    if arguments.action == 'snapshot':
        regression.write_json(arguments.output, source_snapshot(config))
    else:
        seal_profile(config, arguments.snapshot, arguments.emu, arguments.backend, arguments.format,
                     arguments.output, arguments.build_dir)


# Reproduction bundles and isolated fix verification
# --------------------------------------------------

SOURCE = 'XiangShan.sha256'
LEGACY = 'XiangShan.tar.gz'
FIX_SOURCE = 'XiangShan-fix.sha256'
FIX_FILES = {FIX_SOURCE, 'emu-fix', 'fix-build.log', 'fix-test.log', 'fix.diff'}
FILES = {SOURCE, LEGACY, 'emu', 'nemu.so', 'input.elf', 'input.elf.zst', 'dramsim3.ini'} | FIX_FILES
ERRORS = (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError)


def profile_path(config):
    simulation = config.get('simulation', {})
    path = simulation.get('build_profile')
    if not path and config.get('external_emu', {}).get('enabled'):
        path = config.get('replay', {}).get('profiles', {}).get(simulation.get('backend'))
    return Path(path) if path else None


# Files required by the root Makefile and build.mill beyond the AI source reader.
BUILD_RESOURCES = ('Makefile.test', 'scripts/Makefile.docker', 'scripts/Makefile.pdb',
                   'src/main/resources/espresso', 'ready-to-run/riscv64-nemu-interpreter-dual-so',
                   'ready-to-run/riscv64-nemu-interpreter-so', 'ready-to-run/riscv64-spike-so')


def build_resources(root):
    for name in BUILD_RESOURCES:
        path = root / name
        if path.is_file() and path.resolve() == path:
            yield path


def source_files(config, artifact):
    external = config.get('external_emu', {})
    root = Path(external.get('source_checkout', ai_adapter.REPOSITORY)).resolve(strict=True)
    profile = profile_path(config)
    if profile:
        raw = profile.read_bytes()
        if artifact.get('profile_sha256') and hashlib.sha256(raw).hexdigest() != artifact['profile_sha256']:
            raise ValueError('构建 profile 已变化')
        build = json.loads(raw)
        if build['emu_sha256'] != artifact['sha256'] or build['dut'] != config['dut']:
            raise ValueError('构建 profile 与原测 EMU 或 DUT 不符')
        raw = Path(build['source_manifest']).read_bytes()
        if hashlib.sha256(raw).hexdigest() != build['source_manifest_sha256']:
            raise ValueError('源码清单已变化')
        manifest = json.loads(raw)
        if manifest['dut'] != config['dut'] or Path(manifest['repository']).resolve() != root:
            raise ValueError('源码清单与原测仓库或 DUT 不符')
        files = {Path(path): sha for path, sha in manifest['sources'].items() if Path(path).is_relative_to(root)}
        basis = ('外部 EMU，测试时源码与二进制的对应关系未验证' if external.get('enabled')
                 else '按原测构建清单逐文件核验')
        return root, files, dict(basis=basis, trace=build.get('format'), tool_version=build.get('tool_version', '未知'),
                                 manifest_sha256=build['source_manifest_sha256'])
    # Older unprofiled runs have no proof of binary-to-source correspondence.
    def git(*args):
        return subprocess.check_output(['git', '-C', str(root), *args], timeout=60, stderr=subprocess.DEVNULL)
    if git('rev-parse', 'HEAD').decode().strip() != config['dut']['commit']:
        raise ValueError('当前 checkout 与原测 commit 不符')
    names = git('ls-files', '--recurse-submodules', '-z') + git('ls-files', '--others', '--exclude-standard', '-z')
    return root, {root / name: None for name in names.decode().split('\0') if name}, dict(
        basis='同 commit 的归档时工作树，未验证与原测二进制的对应关系')


def file_list(tree):
    for path in sorted(tree.rglob('*'), key=str):
        if path.is_symlink() or not (path.is_dir() or path.is_file()):
            raise ValueError('源码树包含符号链接或特殊文件')
        if path.is_file():
            yield path


def checksum_list(tree):
    return ''.join(f'{ai_adapter.digest(path)}  {tree.name}/{path.relative_to(tree).as_posix()}\n'
                   for path in file_list(tree)).encode()


def copy_tree(source, target, sha, floor, link=False):
    """Only read-only baseline trees in the same export may share inodes."""
    if source.is_symlink() or not source.is_dir():
        raise ValueError('源码目录无效')
    target.mkdir(mode=0o700)
    guard = regression.DiskBudget(target, floor)
    linked_all = link
    for path in file_list(source):
        dest = target / path.relative_to(source)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if link:
            try:
                os.link(path, dest)
                continue
            except OSError:
                linked_all = False
        guard.check(path.stat().st_size)
        shutil.copyfile(path, dest)
        dest.chmod(0o500 if os.access(path, os.X_OK) else 0o400)
    if not linked_all and hashlib.sha256(checksum_list(target)).hexdigest() != sha:
        raise ValueError(f'{target.name} 源码副本哈希不符')


def archive_source(config, artifact, cache, scratch, floor):
    marker = cache / 'source-tree.json'
    with ai_adapter.locked(cache / 'source.lock'):
        if marker.is_file():
            return json.loads(marker.read_text())
        root, files, identity = source_files(config, artifact)
        extras = set(build_resources(root))
        for path in extras:
            files.setdefault(path, None)
        identity['supplemental'] = [str(p.relative_to(root)) for p in sorted(extras) if not files[p]]
        guard = regression.DiskBudget(cache, floor)
        manifest = []
        size = 0
        with tempfile.TemporaryDirectory(dir=cache) as temporary:
            tree = Path(temporary) / 'XiangShan'
            for path, expected in sorted(files.items(), key=lambda item: str(item[0])):
                rel = path.relative_to(root)
                if (not rel.parts or '..' in rel.parts or rel.parts[0] in {'build', 'out'}
                        or rel.parts[:2] == ('scripts', 'sting') or any(c in str(rel) for c in '\\\r\n')):
                    continue
                code = path.suffix.lower() in {'.scala', '.sc', '.mill', '.cpp', '.cc', '.c', '.h', '.hh',
                                               '.hpp', '.sv', '.v', '.svh', '.vh', '.s', '.inc', '.mk',
                                               '.tcl', '.py', '.sh'} or path.name in {'Makefile', '.mill-version'}
                if path not in extras and not (code or rel.parts[:3] == ('src', 'main', 'resources')):
                    continue
                if path.resolve() != path or (path not in extras and not ai_adapter.allowed_tool_source(path, [root])):
                    if expected and (not path.is_file() or path.resolve() != path):
                        raise ValueError(f'封存源码缺失或路径无效 {rel}')
                    continue
                dest = tree / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                guard.check(path.stat().st_size)
                data = path.read_bytes()
                digest = hashlib.sha256(data).hexdigest()
                if expected and digest != expected:
                    raise ValueError(f'源码哈希不符 {rel}')
                dest.write_bytes(data)
                dest.chmod(0o500 if os.access(path, os.X_OK) else 0o400)
                size += len(data)
                manifest.append(f'{digest}  XiangShan/{rel.as_posix()}\n')
            if not manifest:
                raise ValueError('未找到可交付源码')
            local = Path(temporary) / SOURCE
            local.write_text(''.join(manifest))
            sha = ai_adapter.digest(local)
            store(local, cache, sha, floor)
            if not (cache / (sha + '.tree')).exists():
                tree.rename(cache / (sha + '.tree'))
        identity.update(sha256=sha, files=len(manifest), bytes=size)
        ai_adapter.atomic_json(marker, identity)
        return identity


def store(source, cache, sha, floor):
    if not re.fullmatch('[0-9a-f]{64}', sha):
        raise ValueError('缺少有效的原测 SHA256')
    target = cache / sha
    if target.is_file() and not target.is_symlink():
        return
    regression.DiskBudget(cache, floor).check(source.stat().st_size)
    with tempfile.TemporaryDirectory(dir=cache) as temporary:
        copied = Path(temporary) / 'copy'
        shutil.copyfile(source, copied)
        if ai_adapter.digest(copied) != sha:
            raise ValueError('副本与原测 SHA256 不符')
        copied.chmod(0o400)
        copied.replace(target)


def option(argv, key):
    for i, arg in enumerate(argv):
        if arg.startswith(key + '='):
            return arg.split('=', 1)[1]
        if arg == key and i + 1 < len(argv):
            return argv[i + 1]
    return None


def capture_reproduction(state, scratch, config, artifacts, record):
    """Never let an archive failure obscure the terminal test result."""
    if record['status'] == 'pass' or not record.get('attempts'):
        return
    info = record['reproduction'] = dict(files={}, errors=[])
    try:
        cache = Path(state) / '.repro'
        cache.mkdir(mode=0o700, exist_ok=True)
        if cache.is_symlink():
            raise ValueError('invalid reproduction cache')
        floor = config['resources']['minimum_disk_free_gib']
        paths = config['paths']
        attempt = record['attempts'][0 if record['status'] == 'flaky' else -1]
        argv = attempt['command']
        diff = config['execution'].get('diff', True)
        if diff != ('--diff' in argv) or diff == ('--no-diff' in argv):
            raise ValueError('原测差分模式不一致')
        image = Path(record['path'])
        if len(image.parts) != 1 or image.name in ('', '..') or not image.name.endswith(('.elf', '.elf.zst')):
            raise ValueError('非法用例路径')
        source = Path(paths['corpus']) / image
        if source.is_symlink():
            raise ValueError('用例路径指向符号链接')
        items = [('input.elf.zst' if image.suffix == '.zst' else 'input.elf', source, record['input_sha256'])]
        for key, filename in [('emu', 'emu')] + ([('nemu', 'nemu.so')] if diff else []):
            path = Path(scratch) / filename if scratch else Path(paths[key])
            items.append((filename, path, artifacts[key]['sha256']))
        ini = option(config['execution'].get('emu_args', []), '--dramsim3-ini')
        if ini:
            items.append(('dramsim3.ini', Path(ini), attempt.get('dramsim3_sha256', '')))
        for name, source, sha in items:
            try:
                store(source, cache, sha, floor)
                info['files'][name] = sha
            except ERRORS as exc:
                info['errors'].append(f'{name} 归档失败，{exc}')
        info['source'] = archive_source(config, artifacts['emu'], cache, scratch or paths['scratch'], floor)
        info['files'][SOURCE] = info['source']['sha256']
    except ERRORS as exc:
        info['errors'].append(f'复现材料归档未完成，{exc}')


def materialize(source, target, files, seen, floor, *, cached=False, append=False):
    """Share verified copies within one export only, never hardlink to the originals."""
    target.mkdir(mode=0o700, exist_ok=append)
    allowed = FIX_FILES if append else FILES
    for name, sha in files.items():
        if name not in allowed or (target / name).exists() or not re.fullmatch('[0-9a-f]{64}', sha):
            raise ValueError('invalid reproduction file identity')
        path = source / (sha if cached else name)
        if source.is_symlink() or path.is_symlink() or not path.is_file():
            raise ValueError(f'复现文件无效 {name}')
        dest = target / name
        key = (name, sha)
        if name in (SOURCE, FIX_SOURCE):
            tree = Path(name).stem
            original = source / (sha + '.tree' if cached else tree)
            reuse = key in seen and name == SOURCE
            copy_tree(seen[key].parent / tree if reuse else original, target / tree, sha, floor, link=reuse)
        if key in seen:
            try:
                os.link(seen[key], dest)
                continue
            except OSError:
                pass
        regression.DiskBudget(target, floor).check(path.stat().st_size)
        shutil.copyfile(path, dest)
        if ai_adapter.digest(dest) != sha:
            raise ValueError(f'复现副本哈希不符 {name}')
        dest.chmod(0o500 if name in ('emu', 'emu-fix') else 0o400)
        seen[key] = dest


def run_arguments(argv, files, config, fixed=False):
    """Keep original affinity and arguments, replacing only paths controlled by STING."""
    argv = list(argv)
    i = argv.index('-i')
    if i < 1 or i + 1 >= len(argv) or Path(argv[i - 1]).name != 'emu':
        raise ValueError('无法识别原测 EMU 命令')
    if i > 1 and not re.fullmatch(r'taskset -c [0-9,]+( numactl --physcpubind=[0-9,]+ --membind=[0-9]+)?',
                                  ' '.join(argv[:i - 1])):
        raise ValueError('无法识别原测绑核参数')
    argv[i - 1] = './emu-fix' if fixed else './emu'
    compressed = 'input.elf.zst' in files
    decode = compressed and not argv[i + 1].endswith('.zst')
    argv[i + 1] = 'input.elf.zst' if compressed and not decode else 'input.elf'
    for key, value in [('--diff', './nemu.so'), ('--dramsim3-ini', 'dramsim3.ini'),
                       ('--dramsim3-outdir', 'dramsim3')]:
        for j, arg in enumerate(argv):
            if arg == key:
                if j + 1 == len(argv):
                    raise ValueError('原测参数缺少取值')
                argv[j + 1] = value
            elif arg.startswith(key + '='):
                argv[j] = key + '=' + value
    if any('\n' in arg or '\r' in arg or '```' in arg for arg in argv):
        raise ValueError('原测参数无法安全显示')
    required = {'emu-fix' if fixed else 'emu', 'input.elf.zst' if compressed else 'input.elf'}
    if config['execution'].get('diff', True):
        required.add('nemu.so')
    if option(argv, '--dramsim3-ini'):
        required.add('dramsim3.ini')
    if not required.issubset(files):
        raise ValueError('缺少原测运行文件')
    if any(arg.startswith('/') or '=/' in arg for arg in argv):
        raise ValueError('原测使用了未归档的外部路径')
    return argv, required, decode


def reproduction_command(argv, files, config, fixed=False):
    argv, required, decode = run_arguments(argv, files, config, fixed)
    tree = 'XiangShan-fix' if fixed else 'XiangShan'
    inventory = FIX_SOURCE if fixed else SOURCE
    verify = required | ({inventory} if inventory in files else {LEGACY} if LEGACY in files else set())
    lines = ['(', 'set -eu', 'bundle="$PWD/repro"', 'work=$(mktemp -d /tmp/sting-repro.XXXXXXXX)',
             'echo "$work"', 'cd "$work"', 'mkdir dramsim3',
             "(cd \"$bundle\" && sha256sum --check - <<'SHA256'",
             *(f'{files[name]}  {name}' for name in sorted(verify)), 'SHA256', ')']
    lines.extend(f'cp "$bundle/{name}" .' for name in sorted(required))
    if inventory in files:
        lines += [f'(cd "$bundle" && sha256sum --quiet -c {inventory})', f'export NOOP_HOME="$bundle/{tree}"']
    elif LEGACY in files:
        lines += ['tar -xzf "$bundle/XiangShan.tar.gz"', 'export NOOP_HOME="$work/XiangShan"']
    if decode:
        lines.append('zstd -dc -- input.elf.zst > input.elf')
    lines += ['export TMPDIR="$work" OMP_NUM_THREADS=1',
              shlex.join(['timeout', '--kill-after=10s', str(config['execution']['timeout_seconds']), *argv]), ')']
    return '\n'.join(lines)


def deliver(state, target, config, artifacts, record, seen):
    if not record.get('attempts'):
        return dict(files={}, errors=[], status='no_attempt')
    if 'reproduction' not in record:
        capture_reproduction(state, None, config, artifacts, record)
    captured = record['reproduction']
    info = dict(files=captured['files'], errors=list(captured['errors']), source=captured.get('source'))
    files = info['files']
    try:
        if files:
            expected = {'emu': artifacts['emu']['sha256'], 'input.elf': record['input_sha256'],
                        'input.elf.zst': record['input_sha256'], SOURCE: (info.get('source') or {}).get('sha256'),
                        LEGACY: (info.get('source') or {}).get('sha256')}
            number = 0 if record['status'] == 'flaky' else len(record['attempts']) - 1
            attempt = record['attempts'][number]
            expected['dramsim3.ini'] = attempt.get('dramsim3_sha256')
            if config['execution'].get('diff', True):
                expected['nemu.so'] = artifacts['nemu']['sha256']
            if any(expected.get(name) != sha for name, sha in files.items()):
                raise ValueError('复现材料与本例原测身份不符')
            materialize(state / '.repro', target / 'repro', files, seen,
                        config['resources']['minimum_disk_free_gib'], cached=True)
            info['attempt'] = number
            info['command'] = reproduction_command(attempt['command'], files, config)
    except ERRORS as exc:
        if 'attempt' not in info:
            shutil.rmtree(target / 'repro', ignore_errors=True)
            seen_keys = [key for key, path in seen.items() if path.parent == target / 'repro']
            for key in seen_keys:
                del seen[key]
            info['files'] = {}
        info['errors'].append(str(exc))
    info['status'] = 'complete' if info.get('command') and (SOURCE in files or LEGACY in files) and not info['errors'] else 'incomplete'
    return info


def reproduction_report(record, facts):
    info = facts.get('reproduction', {})
    runtime = record.get('simulation') or facts.get('configured_simulation') or {}
    source = info.get('source') or {}
    dut = facts.get('dut') or {}
    lines = ['', '## 测试环境与复现', '',
             f'- 原测主机 `{record.get("hostname", "未知")}`，系统 `{record.get("system", "未知")}`，'
             f'处理器 `{record.get("cpu_model", "未知")}`。',
             f'- DUT `{dut.get("commit", "未知")}`，配置 `{dut.get("config", "未知")}`。'
             f'后端 `{runtime.get("backend", "未知")}`，工具版本 `{source.get("tool_version", "未知")}`，'
             f'单 EMU 线程数 `{runtime.get("threads", "未知")}`。',
             f'- 绑定 CPU `{record.get("cpus", "未知")}`，NUMA 节点 `{record.get("node", "未知")}`。']
    if info.get('status') == 'no_attempt':
        return lines + ['- 未记录 EMU 执行尝试，无法给出原测复现命令。']
    if source:
        lines.append('- 源码依据为' + source['basis'] + '。')
        if source.get('supplemental'):
            lines.append('- 旧清单未封存的构建资源在归档时补入，文件清单见 `evidence.json`。')
        if SOURCE in info['files']:
            lines.append('- [XiangShan 原测源码](repro/XiangShan/) 已展开，生成物由新构建独立产生。')
    if facts.get('diff_enabled') is True:
        lines.append('- 原测使用 `--diff` 比对参考模型。')
    if facts.get('diff_enabled') is False:
        lines.append('- 原测使用 `--no-diff`，未使用参考库。')
    if facts.get('limits'):
        limits = facts['limits']
        lines.append(f'- seed `{record.get("seed", "未知")}`，模拟内存 `{limits["ram_bytes"]}` 字节，'
                     f'指令上限 `{limits["instructions"]}`，超时 `{limits["seconds"]}` 秒。')
    if info.get('files'):
        lines.append(f'- 共享交付目录 `{facts["shared_case"]}`。CI 下载的报告不附带复现文件。')
        lines += ['', '| 原测文件 | 本例副本 | SHA256 |', '|---|---|---|']
        names = {SOURCE: 'XiangShan 源码校验清单', LEGACY: '历史源码包', 'emu': 'EMU', 'nemu.so': '差分参考库', 'dramsim3.ini': 'DRAMsim3 配置'}
        for key, dest in [('emu', 'emu'), ('nemu', 'nemu.so')]:
            path = (facts.get('artifacts') or {}).get(key, {}).get('path')
            if path:
                names[dest] += ' `' + Path(path).name.replace('|', '_').replace('`', '_') + '`'
        for name, sha in sorted(info['files'].items()):
            lines.append(f'| {names.get(name, "测试输入")} | [repro/{name}](repro/{name}) | `{sha}` |')
    for problem in info.get('errors', []):
        lines.append(f'\n- 复现材料不完整，{problem}。')
    if info.get('command'):
        lines += ['', f'在本例 `analysis.md` 所在目录运行以下 Bash 命令，复现原测第 {info["attempt"] + 1} 次执行。'
                  '先确认本机允许使用相同的 CPU 和 NUMA 节点，并具备原测动态库。'
                  '命令在新的本地临时目录中执行，不含控制器的资源监控，未自动验证复现结果。',
                  '', '```bash', info['command'], '```']
    else:
        lines.append('- 缺少可核验的原测命令或文件，无法直接复现。')
    return lines


# Limit generated code to RTL expressions and local wiring. Source identity and
# line coverage are checked on the original tree, before applying any edits.
RTL_NAME = r'[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*'
RTL_TOKEN = re.compile(rf'{RTL_NAME}|[0-9]+|[+\-*/<>=!&|^%:~]+|\S', re.ASCII)
RTL_OPERATORS = set('= := ! ~ + - * / % +& -& +% -% & | ^ && || === =/= == != < > <= >= << >> ( ) , { } .'.split())
RTL_CALLS = {'RegEnable', 'RegNext', 'RegInit', 'Mux', 'Mux1H', 'Cat', 'Fill', 'SignExt', 'ZeroExt',
             'UInt', 'SInt', 'Bool', 'Wire', 'WireDefault', 'when', 'elsewhen'}
RTL_CASTS = {'B', 'S', 'U', 'W', 'asUInt', 'asSInt', 'asBool', 'orR', 'andR', 'xorR'}


def validate_rtl(before, after, signals):
    if any(c in block for block in (before, after) for c in ('//', '/*', '*/', '"', "'", '`', ';', '\\')):
        raise ValueError('RTL 修改不能包含注释、字符串或语句分隔符')
    old = RTL_TOKEN.findall(before)
    new = RTL_TOKEN.findall(after)
    if old == new:
        raise ValueError('候选未改变 RTL')
    names = set(old) | signals | RTL_CALLS | {'true', 'false', 'val', 'otherwise'}
    names.update(token.rpartition('.')[0] for token in old if token.rpartition('.')[2] in RTL_CASTS)
    calls = RTL_CALLS | RTL_CASTS | {a for a, b in zip(old, old[1:]) if b == '('}
    for index, token in enumerate(new):
        if token in RTL_OPERATORS:
            if token == '=' and (index < 2 or new[index - 2] != 'val'):
                raise ValueError('仅允许局部 val 定义和 RTL 连线')
            continue
        if re.fullmatch(r'[0-9]+', token):
            continue
        if not re.fullmatch(RTL_NAME, token, re.ASCII):
            raise ValueError('候选含不支持的 RTL 符号')
        base, _, suffix = token.rpartition('.')
        if index and new[index - 1] == '.':
            if token not in RTL_CASTS | {'otherwise', 'elsewhen'}:
                raise ValueError('候选新增了非 RTL 成员访问')
        elif token not in names and not (base in names and suffix in RTL_CASTS):
            raise ValueError(f'候选引用了未核验的 RTL 信号 {token}')
        if new[index + 1:index + 2] == ['('] and token not in calls and suffix not in RTL_CASTS:
            raise ValueError(f'候选新增了非 RTL 调用 {token}')


def observed_source_lines(diagnosis, path, sha, lines):
    observed = set()
    for item in diagnosis['evidence_bundle']['tool_evidence']:
        result = item['result']
        if result.get('error') or result.get('source_identity') != ai_adapter.MATCHED:
            continue
        for snippet in result.get('sources', []):
            if Path(snippet['path']) != path or snippet.get('source_sha256') != sha:
                continue
            for row in snippet['text'].splitlines():
                number, sep, text = row.partition(': ')
                if sep and number.isdecimal() and 1 <= int(number) <= len(lines):
                    if lines[int(number) - 1].strip() == text.strip():
                        observed.add(int(number) - 1)
    return observed


def repair_candidate(block, diagnosis, root, original):
    candidate = json.loads(block)
    edits = candidate['edits'] if isinstance(candidate, dict) and set(candidate) == {'edits'} else [candidate]
    if not isinstance(edits, list) or not edits:
        raise ValueError('候选修改列表为空或无效')
    grouped = {}
    for edit in edits:
        if not isinstance(edit, dict) or set(edit) != {'path', 'line', 'before', 'after'}:
            raise ValueError('候选修改字段不完整')
        name = edit['path']
        if (not isinstance(name, str) or type(edit['line']) != int or
                not re.fullmatch(r'src/main/scala/xiangshan/(?:[\w-]+/)*[\w-]+\.scala', name)):
            raise ValueError('候选路径或行号无效')
        grouped.setdefault(name, []).append(edit)

    changes, patch = {}, []
    for name, edits in sorted(grouped.items()):
        source = original / name
        if source.resolve() != source.absolute():
            raise ValueError('候选路径含链接')
        sha = ai_adapter.digest(source)
        lines = source.read_text().splitlines(keepends=True)
        observed = observed_source_lines(diagnosis, root / name, sha, lines)
        context = ''.join(lines[i].partition('//')[0].rstrip() + '\n' for i in sorted(observed))
        signals = set(re.findall(r'(?m)^\s*val\s+(\w+)\s*[:=]', context))
        signals.update(re.findall(r'\bio(?:\.\w+)+', context))
        changed = []
        cursor = 0
        for edit in sorted(edits, key=lambda item: item['line']):
            before, after = edit['before'], edit['after']
            if not isinstance(before, str) or not before.strip() or not isinstance(after, str):
                raise ValueError('before 须包含原始代码，after 须为字符串')
            start = edit['line'] - 1
            end = start + len(before.splitlines())
            if start < cursor or end > len(lines):
                raise ValueError('候选行号越界或修改范围重叠')
            if [s.strip() for s in lines[start:end]] != [s.strip() for s in before.splitlines()]:
                raise ValueError(f'{name}:{start+1} 候选原文与封存源码不符')
            if not observed.issuperset(range(start, end)):
                raise ValueError(f'{name}:{start+1} 缺少本例已读取且哈希匹配的源码证据')
            signals.update(re.findall(r'(?m)^\s*val\s+(\w+)\s*=', after))
            validate_rtl(before, after, signals)
            changed.extend(lines[cursor:start])
            indent = re.match(r'[ \t]*', lines[start]).group()
            replacement = textwrap.dedent(after).splitlines()
            changed.extend((indent + row if row.strip() else '') + '\n' for row in replacement)
            cursor = end
        changed.extend(lines[cursor:])
        changes[name] = ''.join(changed)
        patch.extend(difflib.unified_diff(lines, changed, 'a/' + name, 'b/' + name))
    return changes, ''.join(patch)


def prepare_git(root, tree, commit, env):
    # Mill reads git HEAD, dirty state and git ls-files in difftest. No checkout or writes to the DUT.
    if not re.fullmatch('[0-9a-f]{40}', commit):
        raise ValueError('无效 DUT commit')
    for args in (['clone', '--local', '--shared', '--no-checkout', str(root), str(tree)],
                 ['-C', str(tree), 'update-ref', '--no-deref', 'HEAD', commit]):
        subprocess.run(['git', *args], env=env, check=True, timeout=120, capture_output=True)


def build_command(config, trace, jobs, dram):
    settings = config['simulation']
    gsim = settings['backend'] == 'gsim'
    dut = config['dut']['config']
    if not re.fullmatch(r'[A-Za-z_]\w*(?:\.\w+)*', dut) or trace not in (None, 'fst', 'vcd'):
        raise ValueError('无法安全还原构建配置')
    return ['make', 'gsim' if gsim else 'emu', f'CONFIG={dut}', f'GSIM={int(gsim)}',
            f'EMU_THREADS={settings["threads"]}', 'EMU_TRACE=' + (trace or ''), f'-j{jobs}'] + (
            ['WITH_DRAMSIM3=1'] if dram else [])


def environment(config, tree, work):
    names = ('PATH', 'HOME', 'USER', 'LANG', 'LD_LIBRARY_PATH', 'JAVA_HOME', 'VERILATOR_ROOT',
             'DRAMSIM3_HOME', 'GSIM_HOME', 'RISCV', 'NEMU_HOME', 'COURSIER_CACHE', 'XDG_CACHE_HOME')
    env = {k: os.environ[k] for k in names if k in os.environ and k != config['ai'].get('api_key_env')}
    return dict(env, NOOP_HOME=str(tree), TMPDIR=str(work), OMP_NUM_THREADS='1')


def build_and_test(bundle, root, work, config, argv, info, result):

    tree = work / 'XiangShan-fix'
    env = environment(config, tree, work)
    files = info['files']
    settings = config['simulation']
    jobs = min(8, settings['threads'])
    check_resources(config, jobs)
    slot = wait_for_admission(config, work, None)['slots'][0]
    cpus = slot.get('cpus', [slot['cpu']])
    regression.DiskBudget(work, config['resources']['minimum_disk_free_gib']).check(info['source']['bytes'])
    prepare_git(root, tree, config['dut']['commit'], env)
    shutil.copytree(bundle / tree.name, tree, dirs_exist_ok=True)
    subprocess.run(['git', 'add', '-f', '.'], cwd=tree, env=env, capture_output=True, check=True, timeout=120)
    build_argv = build_command(config, info['source'].get('trace'), jobs, 'dramsim3.ini' in files)
    result.update(build_command=shlex.join(build_argv), host=socket.gethostname(), status='build_failed',
                  build_cpus=cpus)
    print(f'[修复验证] {bundle.parent.name} 开始隔离编译 {result["build_command"]}', flush=True)
    build_config = dict(config, resources=dict(config['resources'], memory_gib_per_test=128),
                        execution=dict(config['execution'], timeout_seconds=14400, max_log_mib=128))
    build = regression.execute(build_argv, tree, env, cpus, build_config, work / 'fix-build.log',
                               f'sting-build-{os.getpid()}', build=True)
    result['build'] = {key: build[key] for key in ('status', 'returncode', 'elapsed_seconds')}
    if build['status'] != 'pass':
        raise RuntimeError('编译未通过，' + build['status'])
    binary = (tree / 'build/emu').resolve(strict=True)
    if not binary.is_relative_to(tree / 'build') or not binary.is_file() or not os.access(binary, os.X_OK):
        raise ValueError('构建产物无效或位于隔离构建目录外')
    verified = regression.verify_simulation(dict(config, paths=dict(config['paths'], emu=str(binary))))
    if not verified['build_verified']:
        raise ValueError('无法核验新 EMU 的后端或线程数')
    regression.DiskBudget(bundle, config['resources']['minimum_disk_free_gib']).check(binary.stat().st_size)
    shutil.copyfile(binary, bundle / 'emu-fix')
    (bundle / 'emu-fix').chmod(0o500)
    result['files']['emu-fix'] = ai_adapter.digest(bundle / 'emu-fix')
    result['status'] = 'test_unavailable'
    combined = {**files, **result['files']}
    result['command'] = reproduction_command(argv, combined, config, fixed=True)
    args, required, decode = run_arguments(argv, combined, config, fixed=True)
    for name in required:
        shutil.copyfile(bundle / name, work / name)
        if ai_adapter.digest(work / name) != combined[name]:
            raise ValueError('原测输入校验失败 ' + name)
    (work / 'emu-fix').chmod(0o500)
    if decode:
        with regression.decoded_elf(work / 'input.elf.zst', work, config['execution']['max_decoded_mib'] * 1024 ** 2) as plain:
            shutil.copyfile(plain, work / 'input.elf')
    (work / 'dramsim3').mkdir()
    slot = wait_for_admission(config, work, None)['slots'][0]
    cpus = slot.get('cpus', [slot['cpu']])
    prefix = regression.affinity_prefix(config, slot)
    original = prefix + list(argv[argv.index('-i') - 1:])
    result.update(cpus=cpus, node=slot['node'], command=reproduction_command(original, combined, config, fixed=True))
    print(f'[修复验证] {bundle.parent.name} 使用 emu-fix 复测原例', flush=True)
    run = regression.execute(prefix + args[args.index('./emu-fix'):], work, environment(config, bundle / tree.name, work),
                             cpus, config, work / 'fix-test.log', f'sting-fix-{os.getpid()}')
    result.update(status=run['status'], returncode=run['returncode'], elapsed_seconds=run['elapsed_seconds'])


def verify_repair(target, config, record, diagnosis, info, inspected, enabled, saved):
    result = dict(status='not_run', files={})
    advice = (diagnosis.get('diagnosis') or '').partition('# 修改建议')[2].partition('# 其它信息')[0]
    if '```sting-fix' not in advice:
        return dict(result, reason='未提供可执行的 RTL 修复候选')
    bundle = target / 'repro'
    try:
        floor = config['resources']['minimum_disk_free_gib']
        if (diagnosis.get('scope') != 'case' or 'error' in diagnosis or not inspected or
                info.get('status') != 'complete' or SOURCE not in info['files']):
            raise ValueError('缺少逐例诊断、匹配源码或完整原测材料')
        blocks = re.findall(r'(?ms)^```sting-fix\n(.*?)\n```$', advice)
        if len(blocks) != 1 or advice.count('```sting-fix') != 1:
            raise ValueError('需要唯一的 sting-fix 候选')
        root = Path(config.get('external_emu', {}).get('source_checkout', ai_adapter.REPOSITORY)).resolve()
        original = bundle / 'XiangShan'
        changes, patch = repair_candidate(blocks[0], diagnosis, root, original)
        argv = record['attempts'][info['attempt']]['command']
        key = hashlib.sha256(json.dumps([record['id'], info['files'], argv, patch, config['dut'],
                                         record['simulation']], sort_keys=True).encode()).hexdigest()
        previous = diagnosis.get('repair', {})
        if not enabled:
            if previous.get('key') != key:
                raise ValueError('离线整理未找到对应的修复验证记录')
            materialize(saved, bundle, previous['files'], {}, floor, append=True)
            return previous
        result['key'] = key
        fixed = bundle / 'XiangShan-fix'
        regression.DiskBudget(bundle, floor).check(info['source']['bytes'])
        shutil.copytree(original, fixed)
        for name, content in changes.items():
            path = fixed / name
            path.chmod(0o600)
            path.write_text(content)
            path.chmod(0o400)
        (bundle / 'fix.diff').write_text(patch)
        (bundle / FIX_SOURCE).write_bytes(checksum_list(fixed))
        for filename in ('fix.diff', FIX_SOURCE):
            result['files'][filename] = ai_adapter.digest(bundle / filename)
        scratch = regression.local_scratch(config['paths']['scratch'], floor)
        runtime = dict(config, simulation=dict(record['simulation']))
        regression.resolve_simulation(runtime)
        with regression.HostLock(scratch), tempfile.TemporaryDirectory(dir=scratch, prefix='sting-fix-') as temp:
            work = Path(temp)
            try:
                build_and_test(bundle, root, work, runtime, argv, info, result)
            finally:
                for filename in ('fix-build.log', 'fix-test.log'):
                    src = work / filename
                    if src.is_file() and not src.is_symlink():
                        regression.DiskBudget(bundle, floor).check(src.stat().st_size)
                        shutil.copyfile(src, bundle / filename)
                        (bundle / filename).chmod(0o400)
                        result['files'][filename] = ai_adapter.digest(bundle / filename)
    except ERRORS as exc:
        result['reason'] = str(exc)[:500]
        if result['status'] == 'pass':
            result['status'] = 'delivery_failed'
    return result


def repair_report(result):
    lines = ['', '## 修复后验证', '', f'- 状态 `{result["status"]}`。原测结果保持不变。']
    if result.get('reason'):
        lines.append('- ' + result['reason'] + '。')
    if result.get('build_command'):
        lines.append(f'- 在 `{result["host"]}` 的独立源码副本中设置 `NOOP_HOME` 为副本根目录，'
                     f'执行 `{result["build_command"]}`。')
    if result.get('build'):
        lines.append(f'- 编译状态 `{result["build"]["status"]}`，退出码 `{result["build"]["returncode"]}`，'
                     f'编译用时 {result["build"]["elapsed_seconds"]:.2f} 秒。'
                     '未记录的额外构建选项和工具链差异仍需复核。')
    if FIX_SOURCE in result['files']:
        lines.append('- [修改后的 XiangShan 源码](repro/XiangShan-fix/)')
    for name, sha in sorted(result['files'].items()):
        lines.append(f'- [repro/{name}](repro/{name}) 的 SHA256 为 `{sha}`。')
    if 'returncode' in result:
        lines.append(f'- 原例复测退出码 `{result["returncode"]}`，用时 {result["elapsed_seconds"]:.2f} 秒。'
                     '单例结果仅覆盖本次输入和配置，仍需人工复核。')
    if result.get('command'):
        binding = (f'复测分配的 CPU 为 `{result["cpus"]}`，NUMA 节点为 `{result["node"]}`。'
                   if 'cpus' in result else '尚未分配复测资源，命令保留原测绑核，请先确认本机资源可用。')
        lines += ['', '在本例报告目录执行以下 Bash 命令。沿用原测输入、seed、差分模式和运行参数。'
                  + binding, '', '```bash', result['command'], '```']
    return lines


# Report generation and offline delivery
# --------------------------------------

def failure_records(directory):
    directory = regression.state_directory(directory)
    if (directory / 'ready.json').is_file():
        queue = regression.SharedQueue(directory)
        for entry in queue.entries:
            path = directory / 'claims' / entry['id'][:2] / entry['id'] / 'result.json'
            if not path.is_file():
                continue
            record = json.loads(path.read_text())
            if record['id'] != entry['id'] or record['path'] != entry['path']:
                raise ValueError('delivery result does not match manifest')
            if record['status'] != 'pass':
                yield record, path
    else:
        for path in sorted(directory.glob('*/records.jsonl')):
            for line in path.read_text().splitlines():
                record = json.loads(line)
                if record['status'] != 'pass':
                    yield record, path


def case_phenomenon(record):
    differences = ai_adapter.register_differences(record.get('evidence', ''))
    lines = [f'`{record["path"]}` 原始结果：`{record["status"]}`。']
    if differences:
        lines += ['', '| 差异对象 | 检测 PC | 参考值 | DUT 值 |', '|---|---|---|---|']
        lines += [f'| {item["register"]} | `{item["detection_pc"]}` | `{item["reference"]}` | `{item["dut"]}` |'
                  for item in differences]
    else:
        evidence = record.get('evidence', '').strip()
        lines += ['', '```text', evidence[:1200] if evidence else '原始记录未保留错误文本。', '```']
    return '\n'.join(lines)


def candidate_observations(bundle):
    stages = dict(producer='入队', execution_in='执行输入', execution_input='执行输入',
                  execution_out='执行输出', writeback='写回', commit='提交')
    rows = []
    candidates = [item for item in bundle.get('candidate_transactions') or []
                  if isinstance(item, dict) and type(item.get('tick')) is int]
    for item in sorted(candidates, key=lambda candidate: candidate['tick']):
        if item.get('stage') not in stages or not re.fullmatch(r'E[0-9]+', str(item.get('evidence_id'))):
            continue
        values = []
        for key in ['rob', 'wrap', 'former', 'physical', 'instruction', 'src0', 'src1', 'data', 'flush', 'fused']:
            value = item.get(key)
            if type(value) is int:
                shown = hex(value) if key in ['instruction', 'src0', 'src1', 'data'] else str(value)
                values.append(f'{key}={shown}')
        if item.get('same_physical_as_producer') is False:
            values.append('与入队物理目的不同，需核对退休映射')
        rows.append(f'| {item["tick"]} | {stages[item["stage"]]} | {"，".join(values) or "详见原始证据"} | {item["evidence_id"]} |')
    if not rows:
        return ''
    return '\n'.join(['', '', '控制器预取的重放候选（非 AI 结论，未证明属于同一事务；tick 不是原测周期）：',
                      '', '| tick | 阶段 | 观测 | 证据 |', '|---:|---|---|---|', *rows])


def http_failure_label(failure):
    # Provider text and arbitrary fields from saved reports must stay out of public summaries.
    status = failure.get('http_status')
    if type(status) is not int or not 100 <= status <= 599:
        return None
    if status != 429:
        return f'AI 接口 HTTP {status}'
    labels = {'quota_exhausted': '额度或余额不足', 'concurrency_limit': '并发受限',
              'rate_limited': '请求或 Token 速率受限'}
    reason = failure.get('reason')
    return 'HTTP 429，' + labels.get(reason if isinstance(reason, str) else '', '限流原因未明确')


def render_report(text, record, facts, assessment, available, logs_only, inspected, causal_complete, error):
    text = ai_adapter.delivery_text(text)
    heading = '# ' + ai_adapter.SECTIONS[-1]
    body, notes = text.rsplit(heading, 1)
    investigation = assessment.get('adapter_investigation') or assessment.get('investigation') or {}
    if facts.get('analysis_scope') != 'case':
        state = 'incomplete：仅有分组建议或尚无逐例分析，不能视为本例根因结论'
    elif error:
        mandatory = assessment.get('mandatory_reads', {})
        state = ('AI 接口请求失败；已有日志、波形及已取得证据保留，未完成的读取不能视为权限未开放'
                 if facts.get('adapter_status') == 'request_failed' else
                 '必须取证未完成：' + '；'.join(mandatory.get('missing', [])) + '；现有局部结论保留'
                 if mandatory.get('complete') is False else
                 'AI 分析失败；现有日志与波形不因此失效，未形成完整诊断')
    elif not inspected:
        state = 'incomplete：尚未完成匹配源码正文检查'
    elif investigation.get('stop_reason') == 'replay_linked_original_unverified':
        state = '重放中的流水关联引用已通过检查；原测签名或基线未核实一致，不能据此给原测定因'
    elif not causal_complete:
        state = '已完成匹配源码检查，初轮结论见正文；本用例的完整因果关联尚未闭合'
    else:
        state = '已通过所要求的工具关联检查，仍需人工核验因果解释'
    wave = '未请求；只分析日志与匹配源码，不要求波形证据' if logs_only else (
        '原测超时，重放通过（HIT GOOD TRAP），未复现超时，无对应故障波形' if facts.get('waveform_status') == 'replay_passed' else
        '本例 `waveform.' + facts['replay']['waveform']['format'] + '`' if available else
        '采集/交付未完成，见 `waveform-unavailable.md`')
    lines = [heading, '', '## 本例信息',
             f'- 用例：`{record["path"]}`；原始结果：`{record["status"]}`；seed：`{record.get("seed", "未知")}`。',
             '- 调查状态：' + state + '。', '- 波形：' + wave + '。',
             '- 结论边界：联合核对日志、匹配源码与可用波形；源码缺陷、用例归因、修复验证分别判断。',
             '- 契约：`sting-debug-v1`；`pending_human_review`；原仓库未改动，隔离复测状态见下文。',
             '- 身份、原始日志位置、逐项工具证据和完整缺项：`evidence.json`。']
    if check := facts.get('no_diff'):
        lines.append(f'- 关闭差分复测 `--no-diff` 的结果为 `{check["status"]}`。'
                     '复测只检查用例自检，保留原始差分失败。')
        if check.get('log_path'):
            lines.append(f'- 复测日志 `{check["log_path"]}`。')
        elif check.get('error') or check.get('log_excerpt'):
            lines.append('- 复测未完成。' + (check.get('error') or check['log_excerpt'])[:300])
    if available:
        replay = facts['replay']
        signature = replay.get('failure_signature_check') or {}
        baseline = replay.get('baseline_check') or {}
        if signature or baseline:
            comparison = '首个保留差异签名一致' if signature.get('matched') is True else '差异签名未核实一致'
            inputs = ('运行基线一致' if baseline.get('identical') is True else
                      '已核对运行输入，重放额外限制周期数' if baseline.get('verified') and baseline.get('extra_cycle_limit')
                      else '运行基线未核实一致')
            lines.append(f'- 原测与重放：{comparison}；{inputs}。签名相同不能证明是同一次动态执行。')
    for name in facts.get('replay_diagnostic_files', []):
        lines.append(f'- 重放诊断附件：`{name}`。')
    if facts.get('diagnostic_delivery_errors'):
        lines.append('- 部分重放诊断附件未能交付，详情见 `evidence.json`；不冒充已取得线程栈。')
    if error:
        failure = facts.get('request_failure') or {}
        names = dict(timeout='接口请求超时', connection_error='接口连接失败',
                     model_not_found='当前接口或账号组不提供所配置的模型，请核对模型名及访问权限',
                     http_error='接口返回 HTTP 错误', invalid_json_response='接口返回非 JSON 响应',
                     response_too_large='接口响应超过 4 MiB 上限', incomplete_response='接口响应传输中断',
                     invalid_response_encoding='接口响应编码无效', invalid_response='接口响应无效，详见 evidence.json',
                     case_deadline_exceeded='单例诊断总时限已到')
        reason = names.get(failure.get('kind'), '取证或模型处理未完成，原始详细记录见 evidence.json')
        if failure.get('http_status') == 429:
            reason = http_failure_label(failure)
            if failure.get('retry_deferred'):
                reason += '，服务端要求等待超过 300 秒，本轮停止重试'
        elif type(failure.get('http_status')) is int and 100 <= failure['http_status'] <= 599:
            reason += f'（HTTP {failure["http_status"]}）'
        lines += ['- 处理失败原因：' + reason + '。',
                  '- 请求耗时、重试及完整取证记录见 `evidence.json`；不在正文复制原始异常或响应正文。']
    lines += reproduction_report(record, facts)
    if facts.get('repair'):
        lines += repair_report(facts['repair'])
    if notes.strip() and notes.strip() != '契约：sting-debug-v1；状态：pending_human_review。':
        lines += ['', '<details>', '<summary>AI 补充说明（原文保留，身份及状态以上述记录为准）</summary>',
                  '', notes.strip(), '', '</details>']
    return body.rstrip() + '\n\n' + '\n'.join(lines) + '\n'


def stage_case(entry, staging, published, minimum_free_gib):
    source = Path(entry['directory'])
    target = staging / source.name
    target.mkdir()
    for path in source.iterdir():
        destination = target / path.name
        if path.name == 'repro':
            facts = entry['facts']
            files = {**facts['reproduction']['files'], **facts.get('repair', {}).get('files', {})}
            materialize(path, destination, files, published, minimum_free_gib)
            continue
        if path.suffix in ['.fst', '.vcd']:
            if shutil.disk_usage(target).free < path.stat().st_size + minimum_free_gib * 1024 ** 3:
                raise RuntimeError('insufficient shared disk space to preserve waveform')
        shutil.copy2(path, destination)
        if path.suffix in ['.fst', '.vcd']:
            expected = entry['facts']['replay']['waveform']['sha256']
            if destination.is_symlink() or ai_adapter.digest(destination) != expected:
                raise RuntimeError('shared waveform identity changed during delivery')


def delivery_history(directory):
    history = regression.state_directory(directory)
    if history == directory:
        history = directory / '.diagnosis-history'
    else:
        history = history / 'history'
    history.mkdir(exist_ok=True)
    return history / ('failures-' + uuid.uuid4().hex[:12])


def publish_case(directory, entry, published, floor):
    """Stage one case on the destination filesystem before exposing it to readers."""
    cases = directory / 'failures'
    if cases.is_symlink():
        raise ValueError('invalid shared failures directory')
    cases.mkdir(mode=0o700, exist_ok=True)
    target = cases / Path(entry['directory']).name
    with tempfile.TemporaryDirectory(prefix='.failures-', dir=directory) as temporary:
        stage = Path(temporary)
        stage_case(entry, stage, published, floor)
        previous = None
        if target.exists() or target.is_symlink():
            previous = delivery_history(directory) / target.name
            previous.parent.mkdir()
            target.rename(previous)
        try:
            (stage / target.name).rename(target)
        except BaseException:
            if previous:
                previous.rename(target)
            raise
        # Reuse verified baseline files across cases after the staging directory moves.
        for key in entry['facts'].get('reproduction', {}).get('files', {}).items():
            path = published.get(key)
            if path is not None and path.is_relative_to(stage):
                published[key] = cases / path.relative_to(stage)


def publish_repair(directory, target, repair, floor):
    """Add only the verified repair files, then update the report that links to them."""
    case = directory / 'failures' / target.name
    if case.parent.is_symlink() or case.is_symlink() or (case / 'repro').is_symlink():
        raise ValueError('invalid shared repair directory')
    with tempfile.TemporaryDirectory(prefix='.repair-', dir=case) as temporary:
        stage = Path(temporary)
        if repair['files']:
            materialize(target / 'repro', stage / 'repro', repair['files'], {}, floor, append=True)
            for path in (stage / 'repro').iterdir():
                path.rename(case / 'repro' / path.name)
        for name in ('evidence.json', 'analysis.md'):
            shutil.copy2(target / name, stage / name)
            (stage / name).replace(case / name)


def publish(directory, root, entries, complete, snapshot, secret, minimum_free_gib=1):
    staging = Path(tempfile.mkdtemp(prefix='.failures-', dir=directory))
    published = {}
    try:
        for entry in entries:
            stage_case(entry, staging, published, minimum_free_gib)
    except BaseException:
        shutil.rmtree(staging)
        raise
    destination = directory / 'failures'
    if destination.exists() or destination.is_symlink():
        destination.rename(delivery_history(directory))
    staging.rename(destination)
    return write_readme(directory, entries, complete, snapshot, secret)


def write_readme(directory, entries, complete, snapshot, secret, *, live_total=None):
    waves = sum(entry['waveform_status'] == 'captured' for entry in entries)
    if live_total is not None:
        pending = sum(entry['facts']['repair']['status'] == 'pending' for entry in entries)
        summary = f'- 诊断进行中，已发布 {len(entries)}/{live_total} 例，已保存 {waves} 份波形，待验证修复 {pending} 例。'
    else:
        summary = (f'- 已保存非 PASS 用例：{len(entries)}；波形：{waves}；'
                   f'证据交付：{"齐全，仍待人工复核" if complete else "不完整，详见各例说明"}。')
    lines = ['# STING 逐例诊断', '',
             f'- 运行：`{directory.name}`', summary,
             '- 波形以真实文件保存在共享目录的逐例文件夹，不依赖采集服务器的本地路径。',
             '- 在每例 `analysis.md` 的“测试环境与复现”中查看原测文件副本、校验值与命令。'
             '复现材料不完整的用例数为 ' + str(sum(
                 entry['facts'].get('reproduction', {}).get('status') == 'incomplete' for entry in entries)) + '。',
             '- 在“修复后验证”中查看隔离编译、原例复测结果和运行命令。原始非 PASS 统计保持不变。',
             '- 每例文件夹内：`analysis.md` 和波形；新诊断另附 `evidence.json`（真实信号、源码及关联检查）。',
             '- 挂载该共享目录的服务器可直接打开波形与 Markdown；采波形不等于已证明根因。',
             ('- 队列状态、构建身份和机器可读报告保留在隐藏目录 `.sting/`；不应手动删除。' if
              regression.state_directory(directory) != directory else
              '- 机器可读身份和队列状态保留在本轮结果目录中；旧布局可离线整理到 `.sting/`。'), '',
             '| 用例 | 原始结果 | 关闭差分复测 | 波形模式 | 波形状态 | AI 建议 | 证据检查 | 修复验证 |',
             '|---|---|---|---|---|---|---|---|']
    if {'total', 'completed', 'passed'} <= snapshot.keys():
        lines.insert(3, f'- 全局进度 {snapshot["completed"]}/{snapshot["total"]}，'
                        f'PASS {snapshot["passed"]}，非 PASS {snapshot["completed"] - snapshot["passed"]}。')
    for entry in entries:
        name = Path(entry['directory']).name
        label = entry['path'].replace('|', '\\|').replace('\n', ' ')
        mode = entry['facts']['replay'].get('capture_mode', '未采集') if entry['facts']['replay'] else '未采集'
        check = entry['facts'].get('no_diff', {}).get('status', '未执行')
        ai = '分析失败' if entry['facts'].get('adapter_error') else '已生成' if entry['diagnosis_generated'] else '未获得'
        repair = entry['facts'].get('repair', {}).get('status', 'not_run')
        wave = '重放通过' if entry['waveform_status'] == 'replay_passed' else entry['waveform_status']
        lines.append(f'| [{label}](failures/{name}/analysis.md) | {entry["status"]} | {check} | {mode} | '
                     f'{wave} | {ai} | '
                     f'{"交付齐全，待复核" if entry["complete"] else "源码已读，用例关联未闭合" if entry["evidence_inspected"] else "不完整"} | '
                     f'{repair} |')
    if snapshot.get('not_finished'):
        lines += ['', f'另有 {snapshot["not_finished"]} 例尚未完成；这里只展示当前已保存的非 PASS 结果。']
    lines += ['', f'共享交付目录：`{directory / "failures"}`。', '']
    readme = directory / 'README.md'
    temporary = directory / ('.README-' + uuid.uuid4().hex + '.tmp')
    try:
        temporary.write_text(ai_adapter.redact('\n'.join(lines), secret))
        temporary.replace(readme)
    finally:
        temporary.unlink(missing_ok=True)
    if live_total is None:
        print(f'逐例诊断目录：{directory / "failures"}；阅读入口：{readme}', flush=True)
    return readme


def case_name(path):
    stem = re.sub(r'\.elf(?:\.zst)?$', '', Path(path).name)
    return re.sub(r'[^A-Za-z0-9_.-]', '_', stem)[:64].strip('.') or 'case'


def export(directory, groups, diagnoses, config, context, snapshot=None, replay_evidence=None, *,
           verify_fixes=False, analyze=None, preview=None):
    directory = regression.state_directory(directory)
    public = regression.output_directory(directory)
    members = {member: group['fingerprint'] for group in groups for member in group['members']}
    checks = regression.load(directory / 'no-diff.json') if (directory / 'no-diff.json').is_file() else {}
    scratch = config.get('paths', {}).get('scratch')
    storage = (regression.local_scratch(scratch, config.get('resources', {}).get('minimum_disk_free_gib', 1))
               if scratch else Path('/tmp'))
    archive = storage / 'diagnoses' / public.name
    archive.mkdir(parents=True, exist_ok=True)
    root = Path(tempfile.mkdtemp(prefix='report-', dir=archive))
    failures = root / 'failures'
    failures.mkdir()
    logs_only = (bool(config.get('simulation', {}).get('build_profile')) and not replay_settings(config)['enabled'])
    copies, published, ready = {}, {}, {}
    records = failure_records(directory)
    if preview is not None:
        record, source, (copies, published, ready), live_total = preview
        records = [(record, source)]
    pending_repairs = []
    cases = {}
    floor = config.get('resources', {}).get('minimum_disk_free_gib', 1)
    artifacts_path = directory / 'artifacts.json'
    artifacts = json.loads(artifacts_path.read_text()) if artifacts_path.is_file() else None
    secret = os.environ.get(config['ai'].get('api_key_env', 'SUB2API_API_KEY'), '')
    for record, record_path in records:
        identity = (record['id'], record['path'])
        if record['id'] in cases:
            raise ValueError('duplicate failure in delivery')
        safe = case_name(record['path'])
        target = failures / safe
        if target.exists():
            suffix = hashlib.sha256(json.dumps(identity).encode()).hexdigest()[:16]
            target = failures / f'{safe}-{suffix}'
        target.mkdir()
        cases[record['id']] = (record, record_path, target)

    def prepare_case(record, record_path, target, diagnosis):
        fingerprint = members.get(record['id'])
        evidence = (replay_evidence or {}).get(record['id'], {})
        wave = evidence.get('waveform')
        replay_passed = (record['status'] == 'timeout' and evidence.get('status') == 'replay_passed'
                         and evidence.get('case_id') == record['id'])
        wave_error = evidence.get('error') or (evidence.get('attempts', [{}]) or [{}])[-1].get(
            'waveform_error', 'No waveform acquired within configured replay budget.')
        available = False
        diagnostic_errors = []
        for index, attempt in enumerate(evidence.get('attempts', [])[:2]):
            for artifact in attempt.get('diagnostic_files', [])[:2]:
                try:
                    source = Path(artifact['path'])
                    if (source.name not in ['replay-progress.jsonl', 'timeout-diagnostics.json'] or
                            source.is_symlink() or source.stat().st_size != artifact['bytes'] or
                            source.stat().st_size > 1024 ** 2 or ai_adapter.digest(source) != artifact['sha256']):
                        raise ValueError('replay diagnostic identity/size mismatch')
                    shutil.copy2(source, target / f'attempt-{index}-{source.name}')
                except (OSError, ValueError, KeyError) as error:
                    diagnostic_errors.append(str(error)[:300])
        if wave:
            try:
                path = Path(wave['path'])
                if (evidence.get('case_id') != record['id'] or evidence.get('input_sha256') != record.get('input_sha256')
                        or evidence.get('seed') != record.get('seed') or not evidence.get('same_difference')
                        or path.is_symlink() or path.stat().st_size != wave['bytes'] or
                        path.stat().st_size > 1024 ** 3 or ai_adapter.digest(path) != wave['sha256']
                        or wave['format'] not in ['fst', 'vcd']):
                    raise ValueError('waveform/case identity mismatch')
                minimum_free = config.get('resources', {}).get('minimum_disk_free_gib', 1)
                regression.local_scratch(target, minimum_free)
                destination = target / ('waveform.' + wave['format'])
                try:
                    os.link(path, destination)
                except OSError:
                    if shutil.disk_usage(target).free < wave['bytes'] + minimum_free * 1024 ** 3:
                        raise ValueError('insufficient local disk for waveform delivery')
                    shutil.copy2(path, destination)
                available = True
            except (OSError, ValueError, RuntimeError) as error:
                wave_error = str(error)
        text = diagnosis.get('diagnosis')
        assessment = diagnosis.get('evidence_assessment', {})
        if not assessment:
            try:
                assessment = json.loads(diagnosis.get('adapter_metadata', '{}')).get('evidence_assessment', {})
            except (TypeError, ValueError, AttributeError):
                assessment = {}
        if not isinstance(assessment, dict):
            assessment = {}
        inspected = assessment.get('matched_source_inspected') is True
        causal_complete = (not assessment.get('causal_review_required') or
                           assessment.get('causal_chain_complete') is True)
        bundle = diagnosis.get('evidence_bundle')
        if not text:
            text = ai_adapter.unavailable_report(
                case_phenomenon(record),
                '恢复 AI 诊断后利用本例已保存的日志、匹配源码及波形继续调查；未执行修复或验证。',
                candidate_observations(bundle) if bundle and available else '',
                request_failed=(bundle or {}).get('status') == 'request_failed')
        text = ai_adapter.delivery_text(text)
        facts = dict(run=public.name, record_path=str(record_path), execution=context(record),
                     category_hint=record.get('category'), classification_confirmed=record.get('classification_confirmed') is True,
                     ai_generated=bool(config['ai'].get('enabled') and diagnosis.get('diagnosis') and 'error' not in diagnosis),
                     ci_hint=ci_hint(text), waveform_status='not_requested' if logs_only else
                     'replay_passed' if replay_passed else
                     'captured' if available else 'unavailable',
                     input_sha256=record.get('input_sha256'), dut=config['dut'],
                     artifacts=artifacts, configured_simulation=config.get('simulation'),
                     configured_seed=config.get('execution', {}).get('seed'),
                     replay=adapter_evidence(evidence),
                     adapter_error=diagnosis.get('error'), fingerprint=fingerprint,
                     analysis_scope=diagnosis.get('scope', 'group_or_unavailable'))
        execution = config.get('execution', {})
        facts['shared_case'] = str((public / 'failures' / target.name).absolute())
        facts['diff_enabled'] = execution.get('diff', True)
        if check := record.get('no_diff') or checks.get(record['id']):
            facts['no_diff'] = check
        facts['limits'] = dict(ram_bytes=execution.get('memory_bytes', '未知'),
                               instructions=execution.get('instr_cap', execution.get('max_instr', '未知')),
                               seconds=execution.get('timeout_seconds', '未知'))
        facts['reproduction'] = deliver(directory, target, config, artifacts, record, copies)
        facts['analysis_elapsed_seconds'] = diagnosis.get('analysis_elapsed_seconds')
        facts['adapter_metadata'] = diagnosis.get('adapter_metadata')
        facts['diagnostic_delivery_errors'] = diagnostic_errors
        facts['replay_diagnostic_files'] = sorted(path.name for path in target.glob('attempt-*-*.json*'))
        facts['adapter_status'] = (bundle or {}).get('status')
        requests = (bundle or {}).get('request_trace') or []
        facts['request_failure'] = requests[-1] if requests and requests[-1].get('outcome') == 'failed' else None
        facts['evidence_assessment'] = assessment
        facts['differences'] = ai_adapter.register_differences(record.get('evidence', ''))
        facts['original_evidence'] = record.get('evidence', '')
        evidence_bundle = dict(bundle or {}, case_facts=facts)

        def write_report():
            (target / 'evidence.json').write_text(ai_adapter.redact(
                json.dumps(evidence_bundle, ensure_ascii=False, indent=2), secret) + '\n')
            report = render_report(text, record, facts, assessment, available, logs_only, inspected,
                                   causal_complete, diagnosis.get('error'))
            (target / 'analysis.md').write_text(ai_adapter.redact(report, secret) + '\n')

        def verify():
            facts['repair'] = verify_repair(
                target, config, record, diagnosis, facts['reproduction'], inspected,
                verify_fixes, Path(facts['shared_case']) / 'repro')
            if verify_fixes and diagnosis.get('scope') == 'case':
                diagnosis['repair'] = facts['repair']
            write_report()

        # Long isolated builds must not hold up publication of other AI results.
        if (analyze or preview is not None) and verify_fixes and '```sting-fix' in text and 'error' not in diagnosis:
            facts['repair'] = dict(status='pending', files={}, reason='等待核对修复候选，核验通过后将隔离编译并复测原例')
            pending_repairs.append((target, verify, facts))
            write_report()
        else:
            verify()
        if not available and not logs_only and not replay_passed:
            (target / 'waveform-unavailable.md').write_text(ai_adapter.redact(
                '本例没有可交付的对应波形：' + wave_error + '\n需要同一输入哈希、seed、EMU/NEMU 身份'
                '和明确后端/线程的有界复现；不能用其它用例的波形替代。\n', secret))
        artifacts_ready = facts['reproduction']['status'] != 'incomplete' and (logs_only or available or replay_passed)
        case_analysis = diagnosis.get('scope') == 'case' and config['ai'].get('enabled', False)
        execution_complete = (artifacts_ready and case_analysis and 'error' not in diagnosis
                              and bool(diagnosis.get('diagnosis')) and inspected)
        # CI needs a published report, even if AI or waveform collection was inconclusive.
        # A captured file that cannot be verified or delivered is still an infrastructure error.
        ci_delivery_complete = (case_analysis and facts['reproduction']['status'] != 'incomplete'
                                and (available or (not wave and evidence.get('status') != 'captured'))
                                and (regression.diagnosis_warning(diagnosis) or
                                     ('error' not in diagnosis and bool(diagnosis.get('diagnosis')))))
        return dict(id=record['id'], path=record['path'], status=record['status'],
                    directory=str(target), waveform_status=facts['waveform_status'],
                    analysis_status='case_analysis' if diagnosis.get('scope') == 'case' else 'group_or_unavailable',
                    evidence_inspected=inspected,
                    causal_chain_complete=assessment.get('causal_chain_complete', False),
                    diagnosis_generated=bool(diagnosis.get('diagnosis')),
                    facts=facts,
                    execution_complete=execution_complete, ci_delivery_complete=ci_delivery_complete,
                    complete=execution_complete and causal_complete)

    if preview is not None:
        # Live reports never trigger a build while the worker holds the host lock.
        entry = prepare_case(*next(iter(cases.values())), diagnoses[0])
        publish_case(public, entry, published, floor)
        ready[entry['id']] = entry
        write_readme(public, list(ready.values()), False, {}, secret, live_total=live_total)
        return

    def update_index():
        entries = [ready[key] for key in cases if key in ready]
        write_readme(public, entries, False, snapshot or {}, secret, live_total=len(cases))

    def emit(key, diagnosis):
        entry = prepare_case(*cases[key], diagnosis)
        ready[key] = entry
        if analyze:
            publish_case(public, entry, published, floor)
            update_index()

    def on_result(item):
        for key in item['members']:
            if key in cases:
                emit(key, item)

    if analyze:
        if not (public / 'README.md').exists():
            update_index()
        analyze(on_result)
    # Offline exports and cases skipped by the adapter still need a per-case report.
    reports = {item['fingerprint']: item for item in diagnoses}
    for key in cases:
        if key not in ready:
            emit(key, reports.get(members.get(key), {}))
    for target, verify, facts in pending_repairs:
        if regression.STOP.is_set():
            break
        verify()
        publish_repair(public, target, facts['repair'], floor)
        update_index()
    entries = [ready[key] for key in cases]
    threshold_drained = ((snapshot or {}).get('stop_reason') == 'failure_limit' and
                         (snapshot or {}).get('unfinished') == 0)
    drained = not (snapshot or {}).get('not_finished', 0) or threshold_drained
    complete = drained and all(entry['complete'] for entry in entries)
    execution_complete = drained and all(entry['execution_complete'] for entry in entries)
    index = dict(run=public.name, status='pending_human_review', complete=complete,
                 snapshot=snapshot or {},
                 nonpass_count=len(entries), entries=entries,
                 limitation='Capture is not causal proof. Original failure states are preserved; missing evidence is explicit.')
    (root / 'index.json').write_text(ai_adapter.redact(json.dumps(index, ensure_ascii=False, indent=2), secret) + '\n')
    if analyze and entries:
        readme = write_readme(public, entries, complete, snapshot or {}, secret)
    else:
        readme = publish(public, root, entries, complete, snapshot or {}, secret, floor)
    ci_cases_complete = all(entry['ci_delivery_complete'] for entry in entries)
    return dict(root=str(root), index=str(root / 'index.json'), readme=str(readme),
                cases=str(public / 'failures'), nonpass_count=len(entries), complete=complete,
                waveform_unavailable=sum(entry['waveform_status'] == 'unavailable' for entry in entries),
                execution_complete=execution_complete,
                ci_cases_complete=ci_cases_complete, ci_delivery_complete=drained and ci_cases_complete)


def organize(directory):
    state = regression.state_directory(directory)
    public = regression.output_directory(state)
    with ai_adapter.locked(state / 'diagnosis.lock', nonblocking=True), \
            ai_adapter.locked(state / 'auto-diagnosis.lock', nonblocking=True):
        if (state / 'ready.json').is_file() and not regression.SharedQueue(state).status()['complete']:
            raise RuntimeError('cannot reorganize an unfinished queue')
        candidates = [path for path in [state / 'diagnosis.json', state / 'diagnosis.partial.json'] if path.is_file()]
        if not candidates:
            raise RuntimeError('no saved AI diagnosis to organize; no new AI request was made')
        report_path = max(candidates, key=lambda path: path.stat().st_mtime_ns)
        report = regression.load(report_path)
        for evidence in report.get('replay', {}).values():
            if evidence.get('waveform') and evidence.get('hostname') != socket.gethostname():
                raise RuntimeError('run organize on the waveform host: ' + str(evidence.get('hostname')))
        if state == public:
            hidden = public / '.sting'
            hidden.mkdir()
            names = ['.repro', 'artifacts.json', 'auto-diagnosis.json', 'auto-diagnosis.lock',
                     'auto-diagnosis.complete.json', 'claims', 'config.json', 'diagnosis.json',
                     'diagnosis.partial.json', 'diagnosis.lock', 'diagnosis-progress.json',
                     'filelist.original.txt', 'initializing', 'initialization-error.json',
                     'manifest.json', 'manifest.txt', 'ready.json', 'sessions', 'no-diff.json', 'no-diff']
            for name in names:
                incoming = public / name
                if incoming.exists():
                    incoming.rename(hidden / name)
            state = hidden
            report_path = state / report_path.name
        config = regression.load(state / 'config.json')
        records = list(failure_records(state))
        groups = []
        for item in report['groups']:
            members = item.get('members')
            if members is None:
                members = []
                for record, _ in records:
                    fingerprint = record.get('fingerprint') or regression.fingerprint(record['status'],
                        regression.classify(record['status'], record.get('evidence', '')), record.get('evidence', ''))
                    if (item.get('scope') == 'case' and item['fingerprint'].endswith('-' + record['id']) or
                            item.get('scope') != 'case' and item['fingerprint'] == fingerprint):
                        members.append(record['id'])
            groups.append(dict(fingerprint=item['fingerprint'], members=members))
        report['delivery'] = export(state, groups, report['groups'], config, regression.diagnosis_context,
                                    report.get('snapshot'), report.get('replay'))
        regression.write_json(report_path, report)
        for name in ['auto-diagnosis.json', 'auto-diagnosis.complete.json', 'diagnosis-progress.json']:
            path = state / name
            if path.is_file():
                status = regression.load(path)
                status['report'] = str(report_path)
                regression.write_json(path, status)
        return report['delivery']


# Static regression workflow
# --------------------------

def routes():
    """These public short hostnames are also the custom runner labels."""
    def host(value):
        value = value.strip().lower()
        if (not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', value) or
                value in {'self-hosted', 'epyc', 'linux', 'windows', 'macos', 'x64', 'arm', 'arm64'} or
                value in {f'node{i}' for i in range(101, 106)}):
            raise ValueError('servers must contain valid EPYC short hostnames')
        return value

    def labels(value):
        return ['self-hosted', 'epyc', value]

    hosts = [host(value) for value in os.environ.get('STING_SERVERS', '').split(',')]
    if len(set(hosts)) != len(hosts):
        raise ValueError('worker hosts must be unique')
    builder = host(os.environ.get('STING_BUILD_HOST') or hosts[0])
    diagnosis = host(os.environ.get('STING_DIAGNOSIS_HOST') or builder)
    if builder not in hosts or diagnosis not in hosts:
        raise ValueError('build_host and diagnosis_host must be selected in servers')
    return dict(build_labels=labels(builder), diagnosis_labels=labels(diagnosis),
                servers=[dict(name=value, kind='epyc', labels=labels(value)) for value in hosts])


def require_host(expected):
    if socket.gethostname().split('.')[0].lower() != expected:
        raise ValueError('runner host mismatch, check the host-specific label')


def ci_path(relative):
    """Resolve only relative run identifiers under this runner's shared results directory."""
    root = Path(regression.load_config(DEPLOYMENT, ci_results=True)['paths']['results']).resolve()
    parts = relative.split('/')
    if not 1 <= len(parts) <= 2:
        raise ValueError('invalid CI run identifier')
    path = root.joinpath(*(regression.name(part) for part in parts))
    if path.resolve() != path:
        raise ValueError('unexpected symlink in CI path')
    return path


def check_diagnosis(ai):
    if not regression.diagnosis_key(ai):
        raise ValueError('diagnosis runner must provide the configured AI API key before building')
    ai_adapter.validate_settings(ai)
    if ai['base_url'].rstrip('/') == 'https://sting-ai.example.invalid/v1':
        raise ValueError('configure ai.base_url locally on the diagnosis runner')
    ai_adapter.load_debug_skill()
    print(f'[AI] debug_ai={regression.debug_ai()} model={ai["model"]!r}', flush=True)


def ci_output(key, value):
    if isinstance(value, (dict, list)):
        value = json.dumps(value, separators=(',', ':'))
    with open(os.environ['GITHUB_OUTPUT'], 'a') as destination:
        destination.write(f'{key}={value}\n')


@contextlib.contextmanager
def ci_log_file(path, concurrent=False):
    # This NFS mount uses nolock. Serialize concurrent writers with atomic
    # mkdir, and open/close inside the critical section for NFS visibility.
    lock = path.with_name('.ci-log-write')
    if concurrent:
        deadline = time.monotonic() + 60
        while True:
            try:
                lock.mkdir()
                break
            except FileExistsError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(f'CI log writer stalled, inspect {lock}')
                time.sleep(0.02)
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
        with os.fdopen(os.open(path, flags, 0o600), 'ab') as log:
            yield log
    finally:
        if concurrent:
            lock.rmdir()


def ci_log(stage):
    """Consume merged stdout/stderr only in the CI workflow pipeline."""
    host = socket.gethostname()
    secret = os.environ.get('SUB2API_API_KEY', '')
    token = os.environ.get('GH_TOKEN', '')
    directory = os.environ.get('STING_RUN_DIR')
    if directory:
        if os.environ.get('STING_CI'):
            directory = ci_path(directory)
        path = Path(directory) / 'ci.log'
    else:
        # Plan and targeted choose run_dir during the step. Keep early errors
        # at the shared root if the run fails before it has a directory.
        base = Path(regression.load_config(DEPLOYMENT, ci_results=True)['paths']['results'])
        path = base / regression.name(f'ci-{os.environ["GITHUB_RUN_ID"]}-{os.environ["GITHUB_RUN_ATTEMPT"]}.log')
    path.parent.mkdir(parents=True, exist_ok=True)

    def messages():
        yield 'start'
        for line in sys.stdin:
            if token:
                line = line.replace(token, '[REDACTED]')
            yield ai_adapter.redact(line, secret)
        yield 'end'

    with contextlib.ExitStack() as stack:
        stream = None
        for line in messages():
            if not directory:
                outputs = Path(os.environ['GITHUB_OUTPUT']).read_text().splitlines()
                directory = next((row[8:] for row in outputs if row.startswith('run_dir=')), None)
                if directory:
                    if os.environ.get('STING_CI'):
                        directory = ci_path(directory)
                    target = Path(directory) / 'ci.log'
                    if path.exists():
                        with path.open('rb') as early, ci_log_file(target) as log:
                            shutil.copyfileobj(early, log)
                        path.unlink()
                    path = target
            stamp = time.strftime('%Y-%m-%d %H:%M:%S')
            data = f'[{stamp}][{stage}][{host}] {line.rstrip()}\n'.encode(errors='replace')
            if stage in ('worker', 'run') or not directory:
                with ci_log_file(path, concurrent=bool(directory)) as log:
                    log.write(data)
            else:
                # Build and diagnosis are sequential. Avoid reopening the NFS
                # file for every compiler message.
                if stream is None:
                    stream = stack.enter_context(ci_log_file(path))
                stream.write(data)
                stream.flush()


def ci_result_name(ref, model):
    # Keep the complete run name within regression.name's 96-character limit.
    def component(value, limit):
        label = re.sub(r'[^A-Za-z0-9_.-]+', '-', value).strip('._-')
        if not label or len(label) > limit:
            digest = hashlib.sha256(value.encode()).hexdigest()[:8]
            label = (label[:limit - 9] or 'ref') + '-' + digest
        return label

    branch = ref.removeprefix('refs/heads/')
    if re.fullmatch('[0-9a-fA-F]{40}', ref):
        branch = 'sha-' + ref[:12].lower()
    stamp = time.strftime('%Y%m%d-%H%M%S', time.gmtime())
    return regression.name(f'result{stamp}_{component(branch, 48)}_{component(model, 24)}')


def worker_marker(directory, host):
    run = os.environ['STING_WORKER_RUN']
    if not re.fullmatch(r'[0-9]+-[0-9]+', run) or run.split('-')[0] != os.environ['GITHUB_RUN_ID']:
        raise ValueError('invalid worker run identifier')
    return regression.state_directory(directory) / f'.worker-{run}-{regression.name(host)}.ok'


def worker_result(directory):
    """Job-level continue-on-error makes the matrix conclusion insufficient."""
    result = os.environ.get('STING_WORKER_RESULT', 'success')
    if 'STING_WORKER_RUN' not in os.environ or result == 'cancelled':
        return result, []
    hosts = [server['name'] for server in routes()['servers']]
    missing = []
    for host in hosts:
        marker = worker_marker(directory, host)
        try:
            complete = not marker.is_symlink() and marker.is_file() and marker.read_bytes() == b'ok'
        except OSError:
            complete = False
        if not complete:
            missing.append(host)
    return ('failure' if len(missing) == len(hosts) else 'success'), missing


def static_ci(action):
    managed = bool(os.environ.get('STING_CI'))
    if action == 'worker-complete':
        host = os.environ['STING_SERVER']
        require_host(host)
        # Bash -eo pipefail reaches this command only after both worker and logger succeed.
        marker = worker_marker(ci_path(os.environ['STING_RUN_DIR']), host)
        with marker.open('x') as output:
            output.write('ok')
    elif action == 'config':
        ci_output('labels', routes()['diagnosis_labels'])
    elif action == 'run':
        return regression.run(ci_path(os.environ['STING_RUN_DIR']), regression.name(os.environ['STING_SERVER']),
                              slots=regression.nonnegative(os.environ.get('STING_SLOTS', '0')))
    elif action == 'plan':
        config = regression.load_config(DEPLOYMENT, ci_results=True)
        if managed:
            config['servers'] = routes()['servers']
            config['ai']['auto_diagnose'] = False
            if config['ai']['enabled']:
                check_diagnosis(config['ai'])
        regression.validate(config)
        mode = os.environ['STING_MODE']
        root = os.environ.get('STING_BATCH_ROOT', '')
        index = int(os.environ.get('STING_BATCH_INDEX', '0'))
        # Static runs use a prebuilt DUT pinned by commit, independent of the workflow branch.
        run_id = (ci_result_name(config['dut']['commit'], config['ai']['model']) if managed else
                  f"{mode}-{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}")
        if mode == 'full':
            if root and managed:
                root = str(ci_path(root))
            if not root:
                if index != 0:
                    raise ValueError('new full regression must start at batch 0')
                root = str(regression.prepare_batches(config, run_id))
            root_path, state, directory, frozen = regression.current_batch(
                root, index, config['paths']['results'], ci=managed)
            if frozen['servers'] != config['servers']:
                raise ValueError('server configuration changed since full planning')
            if managed and frozen['ai']['model'] != config['ai']['model']:
                raise ValueError('AI model changed since full planning')
            ci_output('root', root_path.name if managed else str(root_path))
            ci_output('index', index)
            ci_output('next_index', index + 1 if index + 1 < len(state['batches']) else '')
        else:
            if root or index:
                raise ValueError('batch continuation applies only to full mode')
            directory = regression.plan(regression.preset(config, mode, selected_hosts=managed), run_id)
            ci_output('root', '')
            ci_output('index', '0')
            ci_output('next_index', '')
        run_id = str(directory.relative_to(config['paths']['results'])) if managed else str(directory)
        matrix = regression.load(directory / 'matrix.json')
        for entry in matrix['include']:
            entry['run_dir'] = run_id
        ci_output('run_dir', run_id)
        ci_output('matrix', matrix)
    elif action == 'finalize':
        directory = os.environ['STING_RUN_DIR']
        root = os.environ.get('STING_BATCH_ROOT')
        if managed:
            directory = ci_path(directory)
            root = ci_path(root) if root else None
        try:
            result = regression.summarize(directory)
            if regression.STOP.is_set():
                return 130
            slots = regression.nonnegative(os.environ.get('STING_SLOTS', '0'))
            replay_slots = regression.nonnegative(os.environ.get('STING_REPLAY_SLOTS', '0'))
            ai_slots = regression.positive(os.environ.get('STING_AI_SLOTS', str(regression.DEFAULT_AI_SLOTS)))
            diagnosed = regression.diagnose(directory, replay_slots=replay_slots, ai_slots=ai_slots) == 0
            if managed:
                preserve_waves(directory)
        except Exception:
            if managed:
                count_summary(directory, 'failure')
            if root:
                regression.aggregate_batches(root)
            raise
        if managed:
            worker, missing = worker_result(directory)
            status = count_summary(directory, worker if diagnosed else 'failure', batch=result, missing=missing)
        if root:
            aggregate = regression.aggregate_batches(root)
            if int(os.environ.get('STING_BATCH_INDEX', '0')) == 0:
                regression.write_json(Path(root) / 'first-batch-calibration.json', dict(
                    seconds_per_case=result['slot_seconds'] / max(1, result['total']),
                    instructions_per_slot_second=result['instructions_per_slot_second'],
                    effective_instructions_per_second=result['effective_instructions_per_second'],
                    concurrency_utilization=result['concurrency_utilization'],
                    note='observed first-batch throughput; frozen conservative batch sizes remain bounded',
                    summarized_batches=aggregate['finished_batches']))
        if managed:
            if status in ('cancelled', 'partial'):
                return 0  # Never dispatch another batch with unaccounted cases.
            if status not in CI_COMPLETED or not regression.batch_finished(result):
                return 1
        elif not result['ok'] or not diagnosed:
            return 1
        next_index = os.environ.get('STING_NEXT_INDEX')
        if root and next_index:
            payload = dict(ref=os.environ['GITHUB_REF_NAME'], inputs=dict(
                mode='full', batch_root=root.name if managed else root, batch_index=next_index,
                servers=os.environ.get('STING_SERVERS', ''), build_host=os.environ.get('STING_BUILD_HOST', ''),
                diagnosis_host=os.environ.get('STING_DIAGNOSIS_HOST', ''), slots=slots, replay_slots=replay_slots,
                debug_ai=regression.debug_ai(), ai_slots=ai_slots,
                framework_ref=os.environ.get('STING_FRAMEWORK_REF', os.environ['GITHUB_SHA'])))
            # A running finalize step may receive cancellation after diagnosis.
            if regression.STOP.is_set():
                return 130
            subprocess.run(['gh', 'api', '--method', 'POST',
                            f'repos/{os.environ["GITHUB_REPOSITORY"]}/actions/workflows/sting-regression.yml/dispatches',
                            '--input', '-'], input=json.dumps(payload), text=True, check=True)
    else:
        raise ValueError('unknown CI action')
    return 0


# Build, test and diagnose workflow
# ---------------------------------

DEPLOYMENT = ROOT / 'scripts/sting/config.json'


def run_directory(root):
    root = Path(root)
    return root.parent.parent if root.name == 'ci' and root.parent.name == '.sting' else root / 'queue-tests'


def deployment():
    settings = regression.runner_config(DEPLOYMENT)['ci']
    settings.update(routes())
    for key in ['corpus', 'results', 'scratch']:
        if not Path(settings[key]).is_absolute():
            raise ValueError(f'deployment {key} must be absolute')
    if type(settings['compiler_jobs']) is not int or settings['compiler_jobs'] < 1:
        raise ValueError('compiler_jobs must be a positive integer')
    return settings


def bind_sources(root):
    root = Path(root)
    dut, nemu = (root / 'XiangShan').resolve(), (root / 'NEMU').resolve()
    os.environ.update(STING_DUT_ROOT=str(dut), STING_NEMU_ROOT=str(nemu))
    ai_adapter.REPOSITORY = dut
    ai_adapter.SOURCE_ROOTS = [dut, nemu]


def git(path, *arguments, **options):
    return subprocess.check_output(['git', '-C', str(path), *arguments], text=True, **options).strip()


# Retry only transport errors. A bad ref, missing credentials or a local
# filesystem failure needs intervention, even when Git returns the same 128.
TRANSIENT_GIT = re.compile(
    r'curl (?:5|6|7|16|18|28|52|55|56|92)\b|connection (?:reset|timed out|refused)|'
    r'could not resolve (?:host|proxy)|failed to connect|early EOF|unexpected disconnect|'
    r'network is unreachable|TLS connection was non-properly terminated|'
    r'(?:returned error: |HTTP/\S+ )(?:408|429|5\d\d)\b', re.I)


def remote_git(path, *arguments):
    env = dict(os.environ, LC_ALL='C', GIT_TERMINAL_PROMPT='0',
               GIT_HTTP_LOW_SPEED_LIMIT='1', GIT_HTTP_LOW_SPEED_TIME='120')
    for attempt, delay in enumerate((2, 4, 8, 0), 1):
        if regression.STOP.is_set():
            raise RuntimeError('Git transfer cancelled')
        try:
            return git(path, *arguments, stderr=subprocess.PIPE, env=env, errors='replace')
        except subprocess.CalledProcessError as error:
            reason = TRANSIENT_GIT.search(error.stderr or '')
            if not delay or not reason:
                if error.stderr:
                    print(error.stderr.rstrip(), file=sys.stderr, flush=True)
                raise
            print(f'[retry] git {arguments[0]} {reason[0]}, {delay}s 后第 {attempt + 1}/4 次尝试',
                  file=sys.stderr, flush=True)
            if regression.STOP.wait(delay):
                raise RuntimeError('Git transfer cancelled') from error


def clean_source(path):
    if git(path, 'status', '--porcelain', '--untracked-files=normal'):
        raise ValueError(f'CI refuses dirty source: {path}')
    if git(path, 'submodule', 'foreach', '--recursive', '--quiet',
           'git status --porcelain --untracked-files=normal'):
        raise ValueError(f'CI refuses dirty submodules: {path}')
    if any(line.startswith(('-', '+', 'U')) for line in git(path, 'submodule', 'status', '--recursive').splitlines()):
        raise ValueError(f'CI requires exact initialized submodule revisions: {path}')


def configure():
    # GitHub-hosted planning must not depend on any local config or filesystem paths.
    settings = routes()
    public = regression.load(DEPLOYMENT)['ci']
    ref = os.environ.get('STING_DUT_REF') or os.environ.get('GITHUB_REF_NAME') or 'kunminghu-v3'
    model = regression.debug_ai()
    identifier = ci_result_name(ref, {'codex': 'gpt-6.3-astra', 'deepseek': 'deepseek-flash'}.get(model, model))
    for key in ('build_labels', 'diagnosis_labels'):
        ci_output(key, settings[key])
    if 'STING_DUT_REF' in os.environ:
        ci_output('dut_sha', resolve_ref(os.environ['GITHUB_REPOSITORY'], os.environ['STING_DUT_REF']))
        nemu_ref = os.environ.get('STING_NEMU_REF', '').strip().lower() or 'pinned'
        if nemu_ref == 'pinned':
            nemu_sha = revision(public['nemu_ref'])
        elif nemu_ref == 'master':
            nemu_sha = resolve_ref(public['nemu_repository'], nemu_ref)
        elif re.fullmatch('[0-9a-f]{40}', nemu_ref):
            nemu_sha = nemu_ref
        else:
            raise ValueError('nemu_ref must be pinned, master, or a full 40-character commit SHA')
        ci_output('nemu_sha', nemu_sha)
    ci_output('run_dir', identifier)
    ci_output('matrix', dict(include=[dict(server=server['name'], labels=server['labels'])
                                     for server in settings['servers']]))


def readiness(arguments):
    settings = deployment()
    ai = regression.load_config(DEPLOYMENT, ci_results=True)['ai']
    check_diagnosis(ai)
    corpus = Path(settings['corpus'])
    if not (corpus / 'filelist.txt').is_file():
        raise ValueError('diagnosis runner cannot access the corpus/filelist.txt')
    results = Path(settings['results'])
    results.mkdir(parents=True, exist_ok=True)
    if not os.access(results, os.W_OK):
        raise ValueError('diagnosis runner cannot write the shared result directory')
    if getattr(arguments, 'probe_ai', False):
        probe_ai(ai)


def probe_ai(ai):
    """Exercise the real adapter with isolated source roots and a fresh diagnosis cache."""
    with tempfile.TemporaryDirectory(prefix='sting-probe-') as directory:
        root = Path(directory).resolve()
        source = root / 'src/Adder.scala'
        source.parent.mkdir()
        source.write_text('object Adder { def add(a: Int, b: Int): Int = a - b }\n')
        manifest = root / 'sources.json'
        regression.write_json(manifest, dict(sources={str(source): regression.digest(source)}))
        config = dict(ai=ai, dut=dict(config='Synthetic', commit='0' * 40), paths=dict(results=str(root)),
                      replay=dict(enabled=True), external_emu=dict(enabled=True, source_checkout=str(source.parent)))
        group = dict(fingerprint='synthetic-adder', members=['synthetic'], category='unknown',
                     evidence='Synthetic unit test failed: Adder.add(5, 2) returned 3, expected 7. No waveform recorded.',
                     replay=dict(status='logs_only', source_manifest=str(manifest),
                                 source_manifest_sha256=regression.digest(manifest)))
        result, = regression.analyze_groups(root, config, [group], [str(source)], ai_slots=1)
        if result.get('error'):
            raise RuntimeError(result['error'])
        metadata = json.loads(result['adapter_metadata'])
        if metadata['cached'] or metadata['model'] != ai['model']:
            raise RuntimeError('AI probe did not receive a fresh diagnosis for the selected model')
        print(f'[AI] probe passed, returned_model={metadata["returned_model"]!r}, '
              f'elapsed={result["analysis_elapsed_seconds"]}s')


def runtime_config(settings, root, commit, arguments):
    root = Path(root)
    config = regression.load_config(DEPLOYMENT, ci_results=True)
    config.pop('fault_injection', None)
    config['dut'] = dict(commit=commit, config=arguments.xs_config)
    public = run_directory(root)
    config['paths'] = dict(corpus=settings['corpus'], results=str(public.parent), scratch=settings['scratch'],
                           emu=str(root / 'XiangShan/build/emu'),
                           nemu=str(root / 'NEMU/build/riscv64-nemu-interpreter-so'))
    config['servers'] = copy.deepcopy(settings['servers'])
    config['resources']['memory_gib_per_test'] = 16
    config['execution']['slots'] = getattr(arguments, 'slots', 0)
    config['replay']['slots'] = getattr(arguments, 'replay_slots', 0)
    config['execution'].update(selection=arguments.selection, limit=arguments.num,
                               selection_seed=arguments.selection_seed, minimum_servers=1)
    config['execution']['shard_timeout_seconds'] = 68 * 3600
    config['scheduling']['history_summaries'] = []
    profile = str(root / 'profile.json')
    backend = getattr(arguments, 'backend', 'verilator')
    if backend == 'gsim':
        config['resources']['test_reservation_gib'] = settings.get('gsim_reservation_gib', 2)
    config['simulation'] = dict(backend=backend, threads=1 if backend == 'gsim' else 'auto', build_profile=profile)
    config['queue'] = dict(name='tests', compact_output=True, filelist='filelist.txt',
                           initialization_timeout_seconds=300, stop_after_failures=arguments.stop_after_failures)
    config['queue']['stop_after_failures'] = regression.failure_limit(config)
    config['queue']['output_name'] = public.name
    config['ai'].update(enabled=True, auto_diagnose=False, controller_hostname='',
                        request_timeout_seconds=None, timeout_seconds=None,
                        budget_state_dir=str(Path(settings['results']) / 'ai-state'),
                        command=['/usr/bin/python3', str(root / 'framework/scripts/sting/ai_adapter.py')])
    if not arguments.trace:
        config['ai']['waveform_rounds'] = 0
    config['queue']['archive_failure_logs'] = True
    config['queue']['live_diagnosis'] = settings['diagnosis_labels'][-1]
    config['staging']['failure_log_bytes'] = config['execution']['max_log_mib'] * 1024 * 1024
    config['replay'].update(enabled=arguments.trace, profiles={backend: profile},
                            mode='window' if backend == 'gsim' else 'auto',
                            max_cases=min(arguments.num or 1000, 1000),
                            total_timeout_seconds=None, max_total_wave_mib=None)
    return regression.validate(config)


# A bare repository per upstream keeps pinned objects independent of the developer's
# worktree. Only the hosted configure job resolves moving branch names.
def github_url(repository):
    if not re.fullmatch(r'[\w.-]+/[\w.-]+', repository) or '..' in repository:
        raise ValueError('invalid GitHub repository')
    return f'https://github.com/{repository}.git'


def revision(value):
    if not re.fullmatch('[0-9a-f]{40}', value):
        raise ValueError('expected a full commit SHA')
    return value


def resolve_ref(repository, ref):
    if re.fullmatch('[0-9a-fA-F]{40}', ref):
        return ref.lower()
    branch = ref.removeprefix('refs/heads/')
    if (repository == os.environ.get('GITHUB_REPOSITORY') and
            os.environ.get('GITHUB_REF') == 'refs/heads/' + branch):
        return revision(os.environ['GITHUB_SHA'])
    name = 'refs/heads/' + branch
    git(ROOT, 'check-ref-format', name)
    result = remote_git(ROOT, 'ls-remote', '--exit-code', '--refs', github_url(repository), name)
    sha, actual = result.split()
    if actual != name:
        raise ValueError('unexpected remote branch')
    return revision(sha)


def cache_key(inputs):
    return hashlib.sha256(regression.canonical(inputs)).hexdigest()


def git_objects(cache, repository, commit, seeds, *, offline=False):
    """Pin the exact commit, preferring local Git objects even in a dirty checkout."""
    url = github_url(repository)
    commit = revision(commit)
    mirror = cache / 'git' / cache_key(repository.lower())
    mirror.mkdir(parents=True, exist_ok=True)
    if not (mirror / 'HEAD').exists():
        git(mirror, 'init', '--bare', '-q')
    ref = f'refs/sting/{commit}'
    if subprocess.run(['git', '-C', mirror, 'rev-parse', '--verify', '-q', ref],
                      capture_output=True, text=True).stdout.strip() == commit:
        git(mirror, 'cat-file', '-e', commit + '^{commit}')
        return mirror
    for source in (seeds if offline else [*seeds, url]):
        if isinstance(source, Path):
            if not (source / '.git').exists():
                continue
            # The workflow's sparse framework clone may only have STING blobs.
            if subprocess.run(['git', '-C', source, 'config', '--get', 'remote.origin.promisor'],
                              capture_output=True).stdout.strip() == b'true':
                continue
            if subprocess.run(
                    ['git', '-C', source, 'cat-file', '-e', commit + '^{commit}'],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
                continue
        print(f'[cache] Git {repository}@{commit[:10]} from {"local" if source != url else "GitHub"}', flush=True)
        try:
            fetch = remote_git if source == url else git
            fetch(mirror, 'fetch', '-q', '--no-tags', '--no-recurse-submodules', '--depth=1',
                  str(source), commit)
        except subprocess.CalledProcessError:
            if source == url:
                raise
            continue
        if git(mirror, 'rev-parse', 'FETCH_HEAD^{commit}') != commit:
            raise ValueError('unexpected Git object')
        git(mirror, 'update-ref', ref, commit)
        return mirror
    return None


def submodule_pins(path, commit):
    # Read both the origin and gitlink from the same commit, including in
    # bare mirrors. Never trust branch settings or a modified working tree.
    modules = revision(commit) + ':.gitmodules'
    entry = git(path, 'ls-tree', commit, '--', '.gitmodules')
    if not entry:
        return
    if not entry.startswith('100'):
        raise ValueError('invalid .gitmodules')
    if not git(path, 'cat-file', '-p', modules):
        return
    entries = git(path, 'config', '--blob', modules, '--get-regexp', r'^submodule\..*\.path$')
    for entry in entries.splitlines():
        key, relative = entry.split(maxsplit=1)
        if (not re.fullmatch(r'[\w./-]+', relative) or relative.startswith('/') or
                any(part in ('', '.', '..', '.git') for part in relative.split('/'))):
            raise ValueError('unsafe submodule path')
        record = git(path, 'ls-tree', commit, '--', relative)
        if not record.startswith('160000 commit '):
            continue
        origin = git(path, 'config', '--blob', modules, '--get', key[:-4] + 'url')
        repo = re.fullmatch(r'(?:https://github\.com/|git@github\.com:)([\w.-]+/[\w.-]+)', origin)
        if not repo:
            raise ValueError(f'unsupported submodule origin for {relative}')
        yield relative, repo[1].removesuffix('.git'), revision(record.split()[2])


def checkout_tree(cache, mirror, commit, path, seed, depth=0):
    """Materialize a standalone checkout including nested, pinned gitlinks."""
    if depth > 32:
        raise ValueError('excessive submodule nesting')
    path.mkdir(parents=True, exist_ok=True)
    git(path, 'init', '-q')
    git(path, 'fetch', '-q', '--no-tags', '--depth=1', str(mirror), 'refs/sting/' + revision(commit))
    git(path, 'checkout', '-q', '--detach', commit)
    modules = list(submodule_pins(path, commit))
    if not modules:
        return
    for index, (relative, repo, pin) in enumerate(modules, 1):
        if depth == 0:
            print(f'[source] {path.name} 子模块 {index}/{len(modules)} {relative}@{pin[:10]}', flush=True)
        child = path / relative
        if child != child.resolve():
            raise ValueError('unsafe submodule path')
        git(path, 'submodule', 'init', '-q', '--', relative)
        objects = git_objects(cache, repo, pin, [seed / relative])
        checkout_tree(cache, objects, pin, child, seed / relative, depth + 1)
    git(path, 'submodule', 'absorbgitdirs')


def dut_inputs(mirror, commit):
    # Hash the complete tracked tree, including all gitlink IDs. Only known
    # non-build files may differ from the commit embedded in a reused EMU.
    listing = []
    for row in git(mirror, 'ls-tree', '-r', revision(commit)).splitlines():
        path = row.split('\t', 1)[1]
        if path not in ('README.md', 'README.zh-cn.md') and not path.startswith(('.github/', 'scripts/sting/')):
            listing.append(row)
    if not listing:
        raise ValueError('empty DUT build tree')
    return cache_key(listing)


def toolchain(backend=None):
    tools = ['make', 'cc', 'c++', 'gcc', 'g++', 'clang', 'clang++', 'ld', 'ar']
    variables = ['CC', 'CXX', 'CFLAGS', 'CPPFLAGS', 'CXXFLAGS', 'LDFLAGS', 'LD_LIBRARY_PATH',
                 'LIBRARY_PATH', 'CPATH', 'CPLUS_INCLUDE_PATH', 'RISCV', 'CROSS_COMPILE', 'MAKEFLAGS']
    if backend:
        tools += ['java', 'mill', 'firtool']
        tools += [os.environ.get('GSIM_BIN', 'gsim')] if backend == 'gsim' else ['verilator', 'verilator_bin']
        variables += ['GSIM_HOME', 'GSIM_FLAGS', 'VERILATOR_ROOT', 'VERILATOR_FLAGS', 'FIRTOOL',
                      'JAVA_HOME', 'JAVA_TOOL_OPTIONS', 'MILL_VERSION', 'MILL_BUILD_ARGS', 'NUM_CORES',
                      'WITH_DRAMSIM3', 'DRAMSIM3_HOME', 'WITH_IOMMU', 'WITH_YUQUAN', 'WITH_MCSIM',
                      'DEBUG_ARGS', 'SIM_ARGS', 'EMU_CXXFLAGS', 'EMU_LDFLAGS', 'EMU_TRACE']
    inputs = {k: os.environ.get(k) for k in variables}
    for name in ('CC', 'CXX', 'FIRTOOL'):
        if inputs.get(name):
            tools.append(shlex.split(inputs[name])[0])
    binaries = {}
    for name in sorted(set(tools)):
        binary = shutil.which(name)
        binaries[name] = [str(Path(binary).resolve()), regression.digest(binary)] if binary else None
    cpu = regression.read('/proc/cpuinfo').split('\n\n')[0].splitlines()
    return dict(tools=binaries, environment=cache_key(inputs), arch=os.uname().machine,
                cpu=[line for line in cpu if line.startswith(('model name', 'flags'))])


# NEMU's Makefiles clone these repositories at parse time, even for defconfig.
# Match their file checks and pin the nested nanopb gitlink as well.
NEMU_RESOURCES = {
    'OpenXiangShan/LibCheckpoint': ('resource/LibCheckpoint', 'src/checkpoint.proto'),
    'nanopb/nanopb': ('resource/LibCheckpoint/resource/nanopb', 'pb_common.c'),
    'OpenXiangShan/LibCheckpointAlpha': ('resource/gcpt_restore', 'src/restore_rom_addr.h'),
    'ucb-bar/berkeley-softfloat-3': ('resource/softfloat/repo', 'COPYING.txt'),
}


def nemu_pins(settings):
    pins = settings['nemu_dependencies']
    if not isinstance(pins, dict) or pins.keys() != NEMU_RESOURCES.keys():
        raise ValueError('ci.nemu_dependencies must pin all NEMU resources')
    return {repo: revision(pins[repo]) for repo in NEMU_RESOURCES}


def nemu_objects(cache, pins, seed, packs=None):
    """Populate mirrors from the local NEMU, older builds, packs or GitHub."""
    def seeds(relative):
        # Older builds may contain shallow clones ignored by the parent repository.
        yield seed / relative
        yield from (cache / 'builds').glob('*/NEMU/' + relative)

    mirrors = {}
    for repo, pin in pins.items():
        relative, marker = NEMU_RESOURCES[repo]
        print(f'[source] NEMU {repo}@{pin[:10]}', flush=True)
        mirror = git_objects(cache, repo, pin, seeds(relative), offline=True)
        if not mirror:
            if packs is None:
                mirror = git_objects(cache, repo, pin, [])
            else:
                pack = packs / (pin + '.pack')
                if not pack.is_file():
                    continue
                mirror = import_pack(cache, repo, pin, pack)
                if not mirror:
                    raise ValueError(f'failed to import {repo}@{pin}')
        git(mirror, 'cat-file', '-e', f'{pin}:{marker}')
        if repo == 'OpenXiangShan/LibCheckpoint':
            expected = ('resource/nanopb', 'nanopb/nanopb', pins['nanopb/nanopb'])
            if list(submodule_pins(mirror, pin)) != [expected]:
                raise ValueError('LibCheckpoint nanopb gitlink differs from ci.nemu_dependencies')
        mirrors[repo] = mirror
    return mirrors


def verify_nemu_dependencies(path, pins):
    for repo, pin in pins.items():
        relative, marker = NEMU_RESOURCES[repo]
        dest = path / relative
        if (dest.resolve() != dest or not (dest / '.git').exists() or
                git(dest, 'rev-parse', 'HEAD') != pin or not (dest / marker).is_file()):
            raise ValueError(f'invalid NEMU dependency: {repo}@{pin}')
        git(dest, 'diff', '--quiet', 'HEAD', '--ignore-submodules=untracked')


def prepare_nemu_dependencies(cache, path, pins, seed):
    mirrors = nemu_objects(cache, pins, seed)
    for repo, mirror in mirrors.items():
        if repo == 'nanopb/nanopb':
            continue  # checkout_tree materializes LibCheckpoint's pinned gitlink.
        relative, _ = NEMU_RESOURCES[repo]
        dest = path / relative
        if dest.resolve() != dest or dest.exists():
            raise ValueError(f'unexpected NEMU dependency path: {dest}')
        checkout_tree(cache, mirror, pins[repo], dest, seed / relative)
    verify_nemu_dependencies(path, pins)


def cached_component(cache, inputs, settings, arguments):
    key = cache_key(inputs)
    name = inputs['component']
    index = cache / (key + '.json')
    if not index.is_file():
        return None
    try:
        record = regression.load(index)
        bundle = cache / 'builds' / regression.name(record['id'])
        if bundle.resolve() != bundle or regression.digest(bundle / 'identity.json') != record['sha256']:
            raise ValueError('invalid build index')
        identity = regression.load(bundle / 'identity.json')
        if identity['inputs'] != inputs:
            raise ValueError('build inputs changed')
        path = bundle / name
        if path.resolve() != path or git(path, 'rev-parse', 'HEAD') != identity['commit']:
            raise ValueError('cached source HEAD changed')
        git(path, 'diff', '--quiet', 'HEAD', '--ignore-submodules=untracked')
        if git(path, 'submodule', 'status', '--recursive') != identity['submodules']:
            raise ValueError('cached submodule changed')
        if name == 'NEMU':
            if (identity['commit'] != inputs['commit'] or
                    regression.digest(path / 'build/riscv64-nemu-interpreter-so') != identity['sha256']):
                raise ValueError('cached NEMU changed')
            verify_nemu_dependencies(path, inputs['dependencies'])
            verify_reference_sources(identity)
        else:
            config = runtime_config(settings, bundle, identity['commit'], arguments)
            if regression.digest(bundle / 'profile.json') != identity['sha256']:
                raise ValueError('cached EMU profile changed')
            profile = load_profile(bundle / 'profile.json', config, arguments.backend)
            if (profile['format'] != ('fst' if arguments.trace else None) or
                    profile['threads'] != inputs['threads'] or
                    Path(profile['emu']) != Path(config['paths']['emu']).resolve()):
                raise ValueError('cached EMU verification failed')
        return bundle, identity
    except ERRORS as error:
        print(f'[cache] rejected {key[:12]}: {error}', flush=True)
        return None


def verify_reference_sources(identity):
    for path, expected in identity['sources'].items():
        if regression.digest(path) != expected:
            raise ValueError(f'NEMU build input changed: {path}')


def build_phase(arguments, phase, detail):
    # Preserve the current phase even after thousands of compiler log lines.
    regression.atomic_json(Path(arguments.root) / 'phase.json', dict(phase=phase, detail=detail, started=time.time()))
    print(f'[phase] {phase} {detail}', flush=True)


def native_make(settings, root, arguments, component):
    if component == 'NEMU':
        build_phase(arguments, '编译', component)
    environment = os.environ.copy()
    for key in ('SUB2API_API_KEY', 'STING_API_KEY_FILE', 'GH_TOKEN', 'GITHUB_TOKEN', 'GITHUB_OUTPUT',
                'GITHUB_STEP_SUMMARY', 'NOOP_HOME', 'NEMU_HOME', 'STING_DUT_ROOT', 'STING_NEMU_ROOT'):
        environment.pop(key, None)
    # Cached EMUs load the independently built reference at runtime via --diff.
    for project, key in [('XiangShan', 'NOOP_HOME'), ('NEMU', 'NEMU_HOME')]:
        if (root / project).is_dir():
            environment[key] = str(root / project)
    jobs = f'-j{settings["compiler_jobs"]}'
    if component == 'NEMU':
        if getattr(arguments, 'nemu_sha', None):
            # A pinned build must never silently clone a moving upstream HEAD.
            environment['GIT_ALLOW_PROTOCOL'] = 'file'
        commands = [['make', settings['nemu_config']], ['make', jobs]]
    else:
        gsim = arguments.backend == 'gsim'
        # NO_DIFF=1 removes trap detection. Both models must retain it for HIT GOOD TRAP.
        commands = [['make', 'gsim' if gsim else 'emu', 'NO_DIFF=0', f'CONFIG={arguments.xs_config}',
                     f'GSIM={int(gsim)}', f'EMU_THREADS={1 if gsim else arguments.threads}',
                     'EMU_TRACE=fst' if arguments.trace else 'EMU_TRACE=0', jobs]]
    for command in commands:
        subprocess.run(command, cwd=root / component, env=environment, check=True)


def compile_models(settings, models, parallel, *, build_reference=False):
    # Only make runs concurrently. Source binding and profile sealing use process-global state.
    if not models:
        return
    for bundle, args, config in models:
        bind_sources(bundle)
        regression.write_json(bundle / 'before.json', source_snapshot(config))
    if build_reference:
        native_make(settings, models[0][0], models[0][1], 'NEMU')
    jobs = settings['compiler_jobs']
    workers = min(len(models), jobs) if parallel else 1
    modes = ' + '.join('Diff（带波形）' if args.trace else 'No-Diff（无波形）' for _, args, _ in models)
    build_phase(models[0][1], '编译', f'EMU ({models[0][1].backend}) {modes}，并行构建数 {workers}')
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = []
        for index, (bundle, args, _) in enumerate(models):
            share = jobs // workers + int(index < jobs % workers)
            futures.append(pool.submit(native_make, dict(settings, compiler_jobs=share), bundle, args, 'XiangShan'))
        for future in futures:
            future.result()
    for bundle, args, config in models:
        bind_sources(bundle)
        profile = seal_profile(config, bundle / 'before.json', config['paths']['emu'], args.backend,
                               'fst' if args.trace else None, bundle / 'profile.json',
                               bundle / 'XiangShan/build' / f'{args.backend}-compile')
        if profile['threads'] != (1 if args.backend == 'gsim' else args.threads):
            raise ValueError('built EMU thread count differs from requested count')


def prepare_component(cache, inputs, settings, arguments, objects, commit, seed):
    # A generation has a permanent path because the sealed profile contains
    # absolute source paths. Only publish its index after successful validation.
    bundle = cache / 'builds' / uuid.uuid4().hex
    name = inputs['component']
    path = bundle / name
    build_phase(arguments, '源码准备', f'{name}@{commit[:10]}')
    checkout_tree(cache, objects, commit, path, seed)
    clean_source(path)
    identity = dict(inputs=inputs, commit=commit, submodules=git(path, 'submodule', 'status', '--recursive'),
                    framework_commit=git(ROOT, 'rev-parse', 'HEAD'))
    if name == 'NEMU':
        pins = inputs['dependencies']
        prepare_nemu_dependencies(cache, path, pins, seed)
        identity['sources'] = tracked_sources(path)
        for repo in pins:
            if repo != 'nanopb/nanopb':
                identity['sources'].update(tracked_sources(path / NEMU_RESOURCES[repo][0]))
        native_make(settings, bundle, arguments, name)
        verify_nemu_dependencies(path, pins)
        verify_reference_sources(identity)
        binary = path / 'build/riscv64-nemu-interpreter-so'
        if not binary.stat().st_size:
            raise ValueError('empty NEMU library')
        identity['sha256'] = regression.digest(binary)
    return bundle, identity


def publish_component(cache, bundle, identity):
    inputs = identity['inputs']
    if inputs['component'] == 'XiangShan':
        identity['sha256'] = regression.digest(bundle / 'profile.json')
    regression.write_json(bundle / 'identity.json', identity)
    regression.write_json(cache / (cache_key(inputs) + '.json'), dict(
        id=bundle.name, sha256=regression.digest(bundle / 'identity.json')))
    return bundle, identity


def prepare_cached_build(settings, arguments, cache, root):
    dut_sha, nemu_sha = revision(arguments.dut_sha), revision(arguments.nemu_sha)
    seed = Path(os.environ.get('STING_SOURCE_SEED', '~/xs-env')).expanduser().resolve()
    repo = os.environ['GITHUB_REPOSITORY']
    dut = git_objects(cache, repo, dut_sha, [seed / 'XiangShan-CI', seed / 'XiangShan', ROOT])
    print(f'[source] NEMU commit {nemu_sha}', flush=True)
    nemu = dict(schema=2, component='NEMU', repository=settings['nemu_repository'], commit=nemu_sha,
                config=settings['nemu_config'], dependencies=nemu_pins(settings), toolchain=toolchain())
    emu = dict(schema=1, component='XiangShan', repo=repo, tree=dut_inputs(dut, dut_sha),
               backend=arguments.backend, config=arguments.xs_config, trace=arguments.trace,
               threads=1 if arguments.backend == 'gsim' else arguments.threads, toolchain=toolchain(arguments.backend))
    model = cached_component(cache, emu, settings, arguments)
    reference = cached_component(cache, nemu, settings, arguments)
    # A trace-disabled primary already provides the exact self-check binary.
    plain_args = copy.copy(arguments)
    plain_args.trace = False
    plain_inputs = dict(emu, trace=False)
    plain = cached_component(cache, plain_inputs, settings, plain_args) if arguments.trace else model
    commit = (model or plain)[1]['commit'] if model or plain else dut_sha
    if plain and plain[1]['commit'] != commit:
        plain = None
    for name, entry, params in [('EMU', model, emu), ('No-Diff EMU', plain, plain_inputs), ('NEMU', reference, nemu)]:
        print(f'[cache] {name} {"HIT" if entry else "MISS"} {cache_key(params)[:12]}', flush=True)
    parallel = False
    if not model or not reference or not plain:
        Path(settings['scratch']).mkdir(parents=True, exist_ok=True)
        parallel = check_resources(runtime_config(settings, root, dut_sha, arguments), settings['compiler_jobs'])
    if not reference:
        objects = git_objects(cache, settings['nemu_repository'], nemu_sha, [seed / 'NEMU'])
        ref, library = publish_component(cache, *prepare_component(
            cache, nemu, settings, arguments, objects, nemu_sha, seed / 'NEMU'))
    else:
        ref, library = reference
    # Check out pinned submodules serially to avoid concurrent writes to shared Git mirrors.
    missing = []
    if not model:
        missing.append((emu, arguments))
    if arguments.trace and not plain:
        missing.append((plain_inputs, plain_args))
    if missing and commit != dut_sha:
        dut = git_objects(cache, repo, commit, [(model or plain)[0] / 'XiangShan'])
    prepared, builds = {}, []
    for inputs, args in missing:
        target, identity = prepare_component(cache, inputs, settings, args, dut, commit, seed / 'XiangShan')
        prepared[args.trace] = (target, identity)
        builds.append((target, args, runtime_config(settings, target, commit, args)))
    compile_models(settings, builds, parallel)
    for target, identity in prepared.values():
        publish_component(cache, target, identity)
    bundle, xs = model or prepared[arguments.trace]
    if arguments.trace:
        (root / 'no-diff').symlink_to((plain or prepared[False])[0])
    (root / 'XiangShan').symlink_to(bundle / 'XiangShan')
    (root / 'NEMU').symlink_to(ref / 'NEMU')
    (root / 'before.json').symlink_to(bundle / 'before.json')
    bind_sources(root)
    # Keep both original seals intact. Each queue receives a new manifest
    # binding the verified model to this run's exact reference sources.
    profile = regression.load(bundle / 'profile.json')
    snapshot = regression.load(profile['source_manifest'])
    snapshot['sources'].update(library['sources'])
    snapshot['nemu_commit'] = nemu_sha
    snapshot['nemu_dependencies'] = nemu['dependencies']
    snapshot['nemu_sha256'] = library['sha256']
    manifest = root / 'profile.sources.json'
    regression.write_json(manifest, snapshot)
    profile.update(source_manifest=str(manifest), source_manifest_sha256=regression.digest(manifest))
    regression.write_json(root / 'profile.json', profile)
    return dict(requested_dut_commit=dut_sha, dut_commit=xs['commit'], nemu_commit=nemu_sha,
                dut_submodules=xs['submodules'], nemu_submodules=library['submodules'],
                nemu_config=settings['nemu_config'], cache_key=cache_key(emu), cache_hit=bool(model),
                no_diff_cache_key=cache_key(plain_inputs), no_diff_cache_hit=bool(plain),
                nemu_dependencies=nemu['dependencies'], nemu_cache_key=cache_key(nemu), nemu_cache_hit=bool(reference),
                build_framework_commit=xs['framework_commit'], nemu_sha256=library['sha256'])


@contextlib.contextmanager
def cache_writer(cache):
    # NFS is mounted with nolock. mkdir is atomic across clients, flock is not.
    lock = cache / 'writer.lock'
    deadline = time.monotonic() + 300
    while True:
        try:
            lock.mkdir()
            break
        except FileExistsError:
            if regression.STOP.is_set() or time.monotonic() >= deadline:
                raise RuntimeError(f'cache writer busy, check active builds and {lock}')
            time.sleep(2)
    try:
        (lock / 'owner').write_text(f'{socket.gethostname()} pid={os.getpid()} run={os.getenv("GITHUB_RUN_ID", "")}\n')
        yield
    finally:
        (lock / 'owner').unlink(missing_ok=True)
        lock.rmdir()


def shared_cache(settings, repository):
    github_url(repository)
    results = Path(settings['results'])
    if not results.is_absolute():
        raise ValueError('deployment results must be absolute')
    cache = results.resolve() / '.sting-cache' / cache_key(repository)
    cache.parent.mkdir(exist_ok=True, mode=0o700)
    cache.mkdir(exist_ok=True, mode=0o700)
    if (cache.resolve() != cache or cache.stat().st_uid != os.getuid() or cache.stat().st_mode & 0o022 or
            cache.parent.stat().st_uid != os.getuid() or cache.parent.stat().st_mode & 0o022):
        raise ValueError('unsafe shared build cache directory')
    return cache


def write_downloader(path, missing):
    # Transfer only Git objects. A pack contains no local repository config,
    # hooks, absolute gitdir pointers or uncommitted changes.
    with path.open('x') as output:
        output.write("""#!/usr/bin/env bash
set -euo pipefail
out="$PWD/sting-packs"
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
download() {
    local url=$1 sha=$2
    if test -f "$out/$sha.pack"; then return; fi
    echo "$url@$sha"
    git init -q --bare "$tmp/$sha"
    git -C "$tmp/$sha" fetch --no-tags --depth=1 "$url" "$sha"
    echo "$sha" | git -C "$tmp/$sha" pack-objects --stdout --revs > "$out/$sha.pack.tmp"
    mv "$out/$sha.pack.tmp" "$out/$sha.pack"
}
""")
        for repo, pin in sorted(missing):
            output.write(shlex.join(['download', github_url(repo), pin]) + '\n')


def import_pack(cache, repo, pin, pack):
    with tempfile.TemporaryDirectory(prefix='sting-import-') as temp:
        source = Path(temp)
        git(source, 'init', '-q')
        with pack.open('rb') as stream:
            git(source, 'index-pack', '--stdin', stdin=stream)
        # The download deliberately excludes parent history. Verify the
        # entire pinned tree in isolation before publishing into the mirror.
        (source / '.git/shallow').write_text(pin + '\n')
        git(source, 'update-ref', 'refs/heads/import', pin)
        git(source, 'fsck', '--connectivity-only', '--no-dangling', pin)
        return git_objects(cache, repo, pin, [source], offline=True)


def prefill(arguments):
    source = arguments.source.expanduser().resolve(strict=True)
    if not source.is_dir():
        raise ValueError('expected a checkout or a pack directory')
    commit = arguments.dut_sha or git(ROOT, 'rev-parse', 'HEAD')
    settings = regression.runner_config(DEPLOYMENT)['ci']
    cache = shared_cache(settings, arguments.repository)
    loaded, missing = set(), {}

    def visit(parent, sha, base, depth=0):
        if depth > 32:
            raise ValueError('excessive submodule nesting')
        for relative, repo, pin in submodule_pins(parent, sha):
            key = (repo.lower(), pin)
            if key in loaded:
                continue
            seed = base / relative
            mirror = git_objects(cache, repo, pin, [seed], offline=True)
            pack = source / (pin + '.pack')
            if not mirror and pack.is_file():
                mirror = import_pack(cache, repo, pin, pack)
            if not mirror:
                missing[key] = (repo, pin)
                continue
            loaded.add(key)
            missing.pop(key, None)
            visit(mirror, pin, seed, depth + 1)

    with cache_writer(cache):
        visit(ROOT, revision(commit), source)
        if getattr(arguments, 'with_nemu', False):
            pins = nemu_pins(settings)
            seed = Path(os.environ.get('STING_SOURCE_SEED', '~/xs-env')).expanduser().resolve() / 'NEMU'
            mirrors = nemu_objects(cache, pins, seed, packs=source)
            for repo, pin in pins.items():
                key = (repo.lower(), pin)
                if repo in mirrors:
                    loaded.add(key)
                    missing.pop(key, None)
                else:
                    missing[key] = (repo, pin)
    for repo, pin in sorted(missing.values()):
        print(f'[missing] {repo}@{pin}')
    print(f'依赖版本已就绪 {len(loaded)}，缺失 {len(missing)}，DUT {commit}')
    if missing and arguments.download_script:
        write_downloader(arguments.download_script, missing.values())
        print(f'下载脚本已生成 {arguments.download_script}')
    return int(bool(missing))


def build(arguments):
    settings = deployment()
    root = Path(arguments.root)
    root.mkdir(parents=True, exist_ok=False)
    build_phase(arguments, '源码准备', '检查源码和构建缓存')
    shutil.copytree(ROOT / 'scripts/sting', root / 'framework/scripts/sting',
                    ignore=shutil.ignore_patterns('__pycache__'))
    if getattr(arguments, 'dut_sha', None) and arguments.nemu_sha:
        cache = shared_cache(settings, os.environ['GITHUB_REPOSITORY'])
        # A single writer publishes the index only after all build checks pass.
        # Hits reference stable generations, never the mutable index or a previous run.
        with cache_writer(cache):
            identity = prepare_cached_build(settings, arguments, cache, root)
    else:
        if not arguments.dut_checkout or not arguments.nemu_checkout:
            raise ValueError('provide both pinned SHAs or two independent checkouts')
        for name, source in [('XiangShan', arguments.dut_checkout), ('NEMU', arguments.nemu_checkout)]:
            source = Path(source).resolve(strict=True)
            clean_source(source)
            shutil.move(str(source), root / name)
        identity = compile_checkout(settings, root, arguments)
    build_phase(arguments, '测试准备', '校验产物并生成测试清单')
    config = runtime_config(settings, root, identity['dut_commit'], arguments)
    if arguments.trace:
        plain = regression.load(root / 'no-diff/profile.json')
        if (plain['dut'] != config['dut'] or plain['backend'] != arguments.backend or plain['format'] is not None
                or plain['threads'] != (1 if arguments.backend == 'gsim' else arguments.threads)):
            raise ValueError('No-Diff model does not match the primary build')
        config['paths']['no_diff_emu'] = plain['emu']
    regression.write_json(root / 'config.json', config)
    identity['framework_commit'] = git(ROOT, 'rev-parse', 'HEAD')
    identity['artifacts'] = regression.artifact_info(config)
    if arguments.trace and identity['artifacts']['no_diff_emu']['sha256'] != plain['emu_sha256']:
        raise ValueError('No-Diff EMU changed before queue creation')
    if 'nemu_sha256' in identity:
        if identity['artifacts']['nemu']['sha256'] != identity['nemu_sha256']:
            raise ValueError('NEMU binary changed before queue creation')
        if identity['artifacts']['emu']['sha256'] != regression.load(root / 'profile.json')['emu_sha256']:
            raise ValueError('EMU changed before queue creation')
    regression.write_json(root / 'build-identity.json', identity)
    frozen = regression.queue_config(config, arguments.selection, arguments.num, arguments.selection_seed)
    regression.SharedQueue.join(frozen, 'tests')
    print(f'CI build and queue sealed: {root}', flush=True)


def compile_checkout(settings, root, arguments):
    bind_sources(root)
    commit = git(root / 'XiangShan', 'rev-parse', 'HEAD')
    config = runtime_config(settings, root, commit, arguments)
    Path(settings['scratch']).mkdir(parents=True, exist_ok=True)
    parallel = check_resources(config, settings['compiler_jobs'])
    identity = dict(dut_commit=commit, nemu_commit=git(root / 'NEMU', 'rev-parse', 'HEAD'),
                    nemu_config=settings['nemu_config'], framework_commit=git(ROOT, 'rev-parse', 'HEAD'),
                    dut_submodules=git(root / 'XiangShan', 'submodule', 'status', '--recursive'),
                    nemu_submodules=git(root / 'NEMU', 'submodule', 'status', '--recursive'))
    models = [(root, arguments, config)]
    if arguments.trace:
        target = root / 'no-diff'
        shutil.copytree(root / 'XiangShan', target / 'XiangShan', symlinks=True)
        (target / 'NEMU').symlink_to((root / 'NEMU').resolve())
        plain_args = copy.copy(arguments)
        plain_args.trace = False
        models.append((target, plain_args, runtime_config(settings, target, commit, plain_args)))
    compile_models(settings, models, parallel, build_reference=True)
    bind_sources(root)
    return identity


class LiveDiagnosis:
    """One scheduler on the diagnosis worker, under the worker's host lock."""

    def __init__(self, queue, profile, ai_slots):
        self.queue, self.profile, self.ai_slots = queue, profile, ai_slots
        self.host = queue.config['queue']['live_diagnosis']
        self.state, self.config = queue.directory, queue.config
        self.limits = replay_settings(self.config)
        self.replay_config = replay_runtime(self.config, profile, self.limits)
        self.capacity = regression.worker_count(self.limits['max_cases'], self.limits.get('slots', 0))
        self.case_bytes = self.limits['max_case_disk_mib'] * 1024 ** 2
        self.remaining = waveform_budget(self.limits)
        self.entries = {entry['id']: entry for entry in queue.entries}
        self.names = set()
        self.collisions = set()
        for entry in queue.entries:
            name = case_name(entry['path'])
            if name in self.names:
                self.collisions.add(name)
            self.names.add(name)
        self.seen, self.waiting = set(), {}
        self.replaying, self.analyzing, self.writing = {}, {}, set()
        self.publication = {}, {}, {}
        self.completed = self.failed = self.submitted = 0
        self.next_scan = self.next_log = self.next_admission = 0
        self.next_busy_log = 0
        self.replay_busy = False
        self.blocked_since = None

    def start(self, stack, disk):
        stack.enter_context(ai_adapter.locked(self.state / 'diagnosis.lock', nonblocking=True))
        self.disk = disk
        self.checkpoints = self.state / 'replay-checkpoints'
        self.checkpoints.mkdir(exist_ok=True)
        self.index = self.state / 'replay-checkpoint.json'
        if self.index.exists():
            # On a restarted worker, leave revalidation and resumption to the final job.
            raise RuntimeError('已有重放检查点')
        self.saved = {}
        self.used_bytes = 0
        self.work = Path(tempfile.mkdtemp(prefix='sting-replay-', dir=disk.root))
        self.analyze = regression.case_analyzer(self.state, self.config, (), live=True)
        self.writer = stack.enter_context(concurrent.futures.ThreadPoolExecutor(max_workers=1))
        self.ai = stack.enter_context(concurrent.futures.ThreadPoolExecutor(max_workers=self.ai_slots))
        self.replays = stack.enter_context(concurrent.futures.ThreadPoolExecutor(max_workers=self.capacity))
        print(f'[诊断] 开启逐例并行诊断，重放并发 {self.limits.get("slots") or "自动"}，AI 并发 {self.ai_slots}', flush=True)

    def discover(self):
        # Scan only failure notifications, never all 200k claims on each tick.
        inbox = self.state / 'diagnosis-ready'
        for marker in inbox.glob('*'):
            key = marker.name
            if key in self.seen or key not in self.entries:
                continue
            path = self.state / 'claims' / key[:2] / key / 'result.json'
            if not path.is_file():
                continue
            record = regression.load(path)
            if record['id'] != key or record['path'] != self.entries[key]['path']:
                raise ValueError('diagnosis notification does not match the frozen manifest')
            self.seen.add(key)
            self.next_log = 0
            if record['status'] in ('pass', 'interrupted'):
                continue
            if regression.needs_no_diff(record) and 'no_diff' not in record:
                continue  # A legacy result needs a self-check in the final job.
            print(f'[实时诊断] {record["path"]} 由 {record["hostname"]} 分配至 {self.host}。', flush=True)
            if not self.limits['enabled']:
                self.submit_ai(record, path, logs_only_evidence(record, self.profile))
            elif self.submitted + len(self.waiting) < self.limits['max_cases']:
                self.waiting[key] = (record, path)
            else:
                self.submit_without_wave(record, path, 'replay case/time budget exhausted or interrupted')

    def submit_without_wave(self, record, path, reason):
        # Match the final collector's evidence so a completed diagnosis is reusable.
        print(f'[实时诊断] {record["path"]} 无可用波形额度，先分析日志。', flush=True)
        self.submit_ai(record, path, exhausted_replay(record, self.profile, reason))

    def prioritize_replay(self):
        # Leave room for the next replay as running simulations finish. Once
        # the replay pool is full, spare cores can still admit ordinary tests.
        return bool(self.waiting and self.remaining > 0 and len(self.replaying) < self.capacity)

    def submit_ai(self, record, path, evidence):
        group = regression.case_group(record, path, evidence, record.get('no_diff'))
        future = self.ai.submit(self.analyze, group, record['path'])
        self.analyzing[future] = (record, path, group)

    def dispatch(self, active):
        self.replay_busy = False
        if self.remaining <= 0 and not self.replaying:
            # In-flight reservations may still return unused bytes. Only fall
            # back once the total budget has actually been consumed.
            while self.waiting and not regression.STOP.is_set():
                record, path = self.waiting.pop(next(iter(self.waiting)))
                self.submit_without_wave(record, path, 'total waveform budget exhausted')
        if not self.prioritize_replay():
            self.blocked_since = None
            return
        room = min(len(self.waiting), self.capacity - len(self.replaying),
                   self.disk.capacity(self.case_bytes))
        # Never wait for admission here: the same event loop must reap simulations.
        try:
            if not room:
                raise RuntimeError('no scratch space for replay')
            snapshot = regression.admit(self.replay_config, active=active, requested=room)
        except regression.ResourceBusy as error:
            # Keep the FIFO intact. A logs-only analysis would be invalidated
            # by the new waveform and run a second time during finalization.
            self.blocked_since = None
            self.replay_busy = True
            now = time.monotonic()
            if now >= self.next_busy_log:
                print(f'[重放等待] {len(self.waiting)} 例等待空闲资源，保留重放优先级。{error}', flush=True)
                self.next_busy_log = now + 60
            return
        except RuntimeError:
            now = time.monotonic()
            if self.blocked_since is None:
                self.blocked_since = now
            if now - self.blocked_since >= self.config['resources']['admission_timeout_seconds']:
                # A busy host can still analyze archived logs. Final collection
                # will retry the replay and re-analyze if new evidence arrives.
                self.analyze_blocked()
            return
        self.blocked_since = None
        slots = snapshot['slots']
        allowance = waveform_allowance(self.limits, self.remaining, len(slots))
        if not allowance:
            return
        for slot in slots:
            if regression.STOP.is_set():
                break
            key = next(iter(self.waiting))
            record, path = self.waiting[key]
            self.disk.reserve(self.case_bytes)
            try:
                future = self.replays.submit(capture, record, self.config, self.queue.artifacts,
                                             self.profile, self.work, self.limits, None, allowance,
                                             dict(snapshot, slots=[slot]))
            except Exception:
                self.disk.release(self.case_bytes)
                raise
            self.replaying[future] = (record, path, slot, allowance)
            del self.waiting[key]
            self.submitted += 1
            self.remaining -= allowance

    def analyze_blocked(self):
        self.blocked_since = None
        while self.waiting and not regression.STOP.is_set():
            record, path = self.waiting.pop(next(iter(self.waiting)))
            print(f'[实时诊断] {record["path"]} 重放资源不足，先分析日志和源码，汇总时补采波形。', flush=True)
            evidence = exhausted_replay(record, self.profile, 'replay resources unavailable during testing')
            self.submit_ai(record, path, evidence)

    def finish_replay(self, future):
        record, path, _, allowance = self.replaying.pop(future)
        self.disk.release(self.case_bytes)
        self.next_admission = 0
        case = self.work / record['id']
        used = sum(p.stat().st_size for p in case.rglob('*') if p.is_file() and p.suffix in ('.fst', '.vcd'))
        self.remaining += allowance - used
        self.used_bytes += used
        if regression.STOP.is_set():
            return
        try:
            outcome = future.result()
        except ERRORS as error:
            print(f'[实时诊断] {record["path"]} 重放异常，先分析已归档证据。{error}', flush=True)
            self.submit_ai(record, path, exhausted_replay(record, self.profile, 'live replay failed'))
            return
        saved = checkpoint_case(case, self.checkpoints, outcome)
        status = '原测超时，重放通过' if saved['status'] == 'replay_passed' else '未采到波形'
        if saved['status'] == 'captured':
            wave = saved['waveform']
            target = Path(wave['path'])
            if (not target.resolve(strict=True).is_relative_to(self.checkpoints.resolve() / record['id'])
                    or target.is_symlink() or target.stat().st_size != wave['bytes']
                    or ai_adapter.digest(target) != wave['sha256']):
                raise ValueError('live waveform checkpoint verification failed')
            status = '波形已保存'
        self.saved[record['id']] = saved
        regression.write_json(self.index, dict(cases=self.saved, live_wave_bytes=self.used_bytes))
        print(f'[重放结果] {record["path"]} {status}，进入 AI 队列。', flush=True)
        self.submit_ai(record, path, saved)

    def publish(self, record, path, group, item):
        if case_name(record['path']) in self.collisions:
            return  # Final export resolves colliding names in manifest order.
        export(self.state, [group], [item], self.config, regression.diagnosis_context,
               replay_evidence={record['id']: group['replay']}, verify_fixes=True,
               preview=(record, path, self.publication, len(self.seen)))

    def reap(self):
        for tasks in (self.replaying, self.analyzing, self.writing):
            for future in list(tasks):
                if not future.done():
                    continue
                try:
                    if tasks is self.replaying:
                        self.finish_replay(future)
                    elif tasks is self.analyzing:
                        record, path, group = tasks.pop(future)
                        item = future.result()
                        self.completed += 1
                        self.failed += 'error' in item
                        self.writing.add(self.writer.submit(self.publish, record, path, group, item))
                    else:
                        tasks.remove(future)
                        future.result()
                except Exception as error:
                    print(f'[诊断] 逐例处理异常，汇总时补查。{error}', flush=True)
                self.next_log = 0

    def poll(self, active, *, force=False):
        self.reap()
        now = time.monotonic()
        if not regression.STOP.is_set():
            try:
                if force or now >= self.next_scan:
                    self.next_scan = now + 1
                    self.discover()
                if self.waiting and (force or now >= self.next_admission):
                    self.next_admission = now + 2
                    self.dispatch(active + [slot for _, _, slot, _ in self.replaying.values()])
                if self.seen and now >= self.next_log:
                    self.next_log = now + 30
                    running = sum(f.running() for f in self.analyzing)
                    regression.report_progress(self.state, 'pipeline',
                        f'诊断节点 {self.host}，重放进行中 {len(self.replaying)}，待重放 {len(self.waiting)}，'
                        f'AI 分析已完成 {self.completed}，其中失败 {self.failed}，进行中 {running}，'
                        f'排队 {len(self.analyzing) - running}，已发布 {len(self.publication[2])}。')
            except ERRORS as error:
                print(f'[诊断] 并行调度异常，保留原测。{error}', flush=True)
        return [slot for _, _, slot, _ in self.replaying.values()]

    def drain(self):
        # A lost worker must not strand the controller. The final job reconciles
        # any late/missing notifications against all terminal records.
        while not regression.STOP.is_set():
            peers = False
            for path in (self.state / 'sessions').glob('*/testing'):
                with contextlib.suppress(FileNotFoundError):
                    if time.time() - path.stat().st_mtime < 90:
                        peers = True
                        break
            idle = not (peers or self.replaying or self.analyzing or self.writing)
            self.poll([], force=idle)
            if idle and not (self.replaying or self.analyzing or self.writing):
                if not self.waiting:
                    break
                if self.replay_busy:
                    # No simulations or peers left to release slots. The final
                    # collector re-reads all records and has a bounded retry.
                    print(f'[重放等待] 测试已结束，剩余 {len(self.waiting)} 例由汇总任务重试重放并分析。', flush=True)
                    break
                self.analyze_blocked()
            regression.STOP.wait(1)


def release_worker(arguments):
    # Actions runs this step only after worker failure and skips it on cancellation.
    # A disconnected host or an orphaned EMU must never lose its claim on a timer.
    require_host(arguments.server)
    directory = run_directory(arguments.root)
    worker_marker(directory, arguments.server)  # Validate run and attempt.
    queue = regression.SharedQueue(directory)
    scratch = regression.local_scratch(queue.config['paths']['scratch'], 0)
    with regression.HostLock(scratch):
        count = queue.release_unfinished(socket.gethostname(), os.environ['STING_WORKER_RUN'])
    print(f'[队列接管] {arguments.server} 已释放 {count} 个未写回结果的用例。', flush=True)


def recover_queue(directory):
    # Other workers may already have drained their queues when a host exits.
    # The matrix has ended. Only run cases available through the usual mkdir.
    state = regression.state_directory(directory)
    if not any((state / 'sessions').glob('*/released.json')):
        return
    result, missing = worker_result(directory)
    if result != 'success' or not missing:
        return
    queue = regression.SharedQueue(directory)
    if not queue.pending_hint():
        return
    runtime = copy.deepcopy(queue.config)
    runtime['servers'][0]['name'] = socket.gethostname()
    print('[队列接管] 测试节点已结束，诊断节点补跑剩余用例。', flush=True)
    regression.queue_preflight(runtime, ci=True)
    if regression.run_queue(queue, runtime, 0, slots=runtime['execution'].get('slots', 0), ci=True):
        raise RuntimeError('recovery worker failed')


def worker(arguments):
    root = Path(arguments.root)
    bind_sources(root)
    config = regression.load(root / 'config.json')
    actual = socket.gethostname().split('.')[0]
    if arguments.server.split('.')[0] != actual:
        raise ValueError(f'runner host mismatch: expected {arguments.server}, got {actual}')
    profile = load_profile(root / 'profile.json', config, config['simulation']['backend'])
    identity = regression.load(root / 'build-identity.json')
    if regression.digest(config['paths']['nemu']) != identity['artifacts']['nemu']['sha256']:
        raise ValueError('NEMU changed after build')
    queue = regression.SharedQueue(run_directory(root))
    runtime = copy.deepcopy(queue.config)
    runtime['servers'][0]['name'] = socket.gethostname()
    if not any(server['name'].split('.')[0] == actual for server in config['servers']):
        raise ValueError('runner is not in the configured server list')
    regression.queue_preflight(runtime, ci=True)
    live = None
    if (os.environ.get('STING_CI') and config['queue'].get('live_diagnosis') == actual
            and routes()['diagnosis_labels'][-1] == actual):
        try:
            if queue.config['ai'] != config['ai'] or queue.config['dut'] != config['dut']:
                raise ValueError('diagnosis settings differ from the frozen build')
            check_runner_model(queue.config)
            check_diagnosis(queue.config['ai'])
            slots = regression.positive(os.environ.get('STING_AI_SLOTS', str(regression.DEFAULT_AI_SLOTS)))
            live = LiveDiagnosis(queue, profile, slots)
        except (OSError, KeyError, RuntimeError, ValueError, argparse.ArgumentTypeError) as error:
            print(f'[诊断] 并行诊断未启动，保留测试并在 diagnose 阶段补查。{error}', flush=True)
    return regression.run_queue(queue, runtime, 0, slots=config['execution'].get('slots', 0), ci=True, live=live)


def preserve_waves(directory):
    failures = Path(directory) / 'failures'
    if not failures.is_dir():
        return
    for path in failures.glob('*/*'):
        if path.suffix not in ['.fst', '.vcd'] or not path.is_symlink():
            continue
        temporary = path.with_name(path.name + '.copying')
        try:
            source = path.resolve(strict=True)
            if shutil.disk_usage(path.parent).free < source.stat().st_size + 8 * 1024 ** 3:
                raise RuntimeError('insufficient shared disk space to preserve waveform')
            shutil.copyfile(source, temporary)
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)
    readme = Path(directory) / 'README.md'
    if readme.is_file():
        text = readme.read_text().replace('原始大波形保留在本地盘，不复制到 NFS。',
                                         'CI 已将交付波形复制到共享目录的逐例文件夹。')
        text = text.replace('波形链接需在上述服务器访问；Markdown 可直接阅读。',
                            'CI 交付波形可在挂载该共享目录的服务器访问；Markdown 可直接阅读。')
        readme.write_text(text)


def check_runner_model(config):
    local = regression.runner_config(DEPLOYMENT)['ai']
    if any(config['ai'][key] != local[key] for key in ('base_url', 'model')):
        raise ValueError('AI gateway or model differs between build and diagnosis runners')


def diagnose_ci(arguments):
    root = Path(arguments.root)
    bind_sources(root)
    directory = run_directory(root)
    config = regression.load(root / 'config.json')
    load_profile(root / 'profile.json', config, config['simulation']['backend'])
    if os.environ.get('STING_CI'):
        check_runner_model(config)
    if not regression.diagnosis_key(config['ai']):
        raise ValueError('diagnosis runner is missing the configured API key')
    ai_adapter.load_debug_skill()
    identity = regression.load(root / 'build-identity.json')
    if regression.digest(config['paths']['nemu']) != identity['artifacts']['nemu']['sha256']:
        raise ValueError('NEMU changed after build')
    if os.environ.get('STING_CI'):
        recover_queue(directory)
    try:
        return regression.diagnose(directory, allow_incomplete=True, replay_slots=config['replay'].get('slots', 0),
                                   ai_slots=getattr(arguments, 'ai_slots', regression.DEFAULT_AI_SLOTS))
    finally:
        preserve_waves(directory)


CI_LABELS = {
    'success': 'All Passed', 'issues': 'Issues Found', 'threshold': 'Threshold Reached',
    'failure': 'Infrastructure Error', 'incomplete': 'Incomplete', 'partial': 'Incomplete', 'cancelled': 'Cancelled',
}
CI_COMPLETED = {'success', 'issues', 'threshold'}


def ci_warning(failed, threshold, ai_failed=0, workers=''):
    # Raw process output stays in ci.log. Only this fixed text and the count go to Actions.
    if os.environ.get('GITHUB_OUTPUT'):
        label = CI_LABELS['threshold' if threshold else 'issues']
        message = f'{label} · Non-PASS {int(failed)}'
        if ai_failed:
            message += f' · AI analysis failed {ai_failed}'
        ci_output('sting_warning', message + workers)


# Publish only fixed labels, numbers, validated runner labels and opaque case IDs.
CI_CATEGORIES = {'rtl': 'RTL 错误', 'sting': '疑似 STING', 'nemu': 'NEMU 问题',
                 'environment': '环境错误', 'unknown': '待确认'}
CI_REASONS = {
    'translation': '地址翻译或权限检查差异', 'trap': '异常处理差异', 'arithmetic': '运算结果差异',
    'memory': '访存结果差异', 'reference': '参考模型或配置差异', 'test': '测试前提或判据待核验',
    'sync': '疑似缺少地址翻译同步', 'resource': '运行资源或依赖异常',
    **{'pte_' + bit: f'清除当前代码页 PTE 的 {bit} 位后疑似缺少翻译同步' for bit in 'VRWXUAD'},
}
CI_AI_ERRORS = {'invalid_ai_output': 'AI 输出格式异常', 'request_failed': 'AI 接口响应异常',
                'evidence_incomplete': 'AI 必要取证未完成'}


def ci_hint(text):
    """A suggestion can never assert root-cause confirmation or supply public Markdown."""
    meta = text.partition('# 其它信息')[2]
    hints = re.findall(r'(?m)^CI_HINT=([a-z]+)/([a-zA-Z_]+)[ \t]*$', meta)
    if 'CI_HINT=' in meta:
        if len(hints) == 1 and meta.count('CI_HINT=') == 1 and hints[0][0] in CI_CATEGORIES:
            return hints[0]
        return 'unknown', ''
    # Older five-section reports have no machine-readable classification.
    plain = text.replace('*', '')
    if re.search(r'优先(?:分类[为：:]?|怀疑)\s*STING', plain):
        bits = set(re.findall(r'清(?:除)?(?:了)?[^。\n]{0,24}?\b([VRWXUAD])\s*位', plain))
        if 'PTE' in plain and '同步' in plain and len(bits) == 1:
            return 'sting', 'pte_' + bits.pop()
        return 'sting', 'test'
    return 'unknown', ''


def ci_case_detail(path, facts):
    wave = facts.get('waveform_status')
    if wave is None:
        wave = 'captured' if any((path.parent / ('waveform.' + ext)).is_file()
                                 for ext in ('fst', 'vcd')) else 'unavailable'
    ai_status = facts.get('adapter_status')
    generated = facts.get('ai_generated', ai_status == 'pending_human_review')
    ai_failed = bool(facts.get('adapter_error')) or ai_status in CI_AI_ERRORS
    ai_error = CI_AI_ERRORS.get(ai_status, 'AI 分析失败') if ai_failed else None
    if ai_status == 'request_failed':
        ai_error = http_failure_label(facts.get('request_failure') or {}) or ai_error
    ai_ok = generated is True and facts.get('analysis_scope') == 'case' and not ai_failed
    category, reason = 'unknown', ''
    if ai_ok:
        report = path.with_name('analysis.md')
        if 'ci_hint' in facts:
            category, reason = facts['ci_hint']
        elif report.is_file() and not report.is_symlink():
            category, reason = ci_hint(report.read_text())
    repair = facts.get('repair') or {}
    build = (repair.get('build') or {}).get('status')
    status = repair.get('status')
    compiled = build == 'pass' and status != 'build_failed'
    retested = compiled and repair.get('returncode') is not None
    passed = retested and status == 'pass' and repair['returncode'] == 0
    return dict(category=category if category in CI_CATEGORIES else 'unknown', reason=CI_REASONS.get(reason),
                differences=facts.get('differences'), no_diff=facts.get('no_diff'),
                diff_enabled=facts.get('diff_enabled', True),
                ai_error=ai_error,
                wave='重放通过' if wave == 'replay_passed' else
                     '✅' if wave == 'captured' else '❌' if wave == 'unavailable' else '➖',
                ai='❌' if ai_failed else '✅' if ai_ok else '➖',
                confirmed=facts.get('classification_confirmed') is True,
                build='✅' if compiled else '❌' if build or status == 'build_failed' else '➖',
                test='✅' if passed else '❌' if retested else '➖')


def ci_case_details(directory, cases):
    """Match published evidence to original results, including interrupted diagnosis runs."""
    public = regression.output_directory(directory)
    root = public / 'failures'
    details = {}
    if not cases or not root.is_dir() or root.is_symlink():
        return details
    for path in root.glob('*/evidence.json'):
        try:
            if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
                continue
            facts = regression.load(path)['case_facts']
            execution = facts['execution']
            key = execution['id']
            record = cases.get(key)
            if (record and facts['run'] == public.name and execution['path'] == record['path']
                    and execution['status'] == record['status'] and key not in details):
                details[key] = ci_case_detail(path, facts)
        except (OSError, KeyError, ValueError, TypeError, AttributeError, RecursionError):
            continue
    return details


def ci_symptom(record, item):
    differences = item.get('differences') or ai_adapter.register_differences(record.get('evidence') or '')
    if any(isinstance(d, dict) and d.get('register') in ('mcause', 'scause')
           and re.fullmatch(r'0x0*[cC]', str(d.get('reference'))) for d in differences):
        return '取指页故障差异'
    if differences:
        return 'Difftest 差异'
    return {'timeout': '执行超时', 'instr_limit': '达到指令上限', 'input_error': '输入错误',
            'interrupted': '运行中断', 'flaky': '多次执行结果不一致'}.get(record['status'], '原因待确认')


def ci_self_checks(directory, cases, details):
    # Cross-checks finish before AI analysis. Use them even when publication was interrupted.
    path = regression.state_directory(directory) / 'no-diff.json'
    try:
        checks = regression.load(path) if path.is_file() and not path.is_symlink() else None
    except (OSError, ValueError, RecursionError):
        checks = None
    results = {}
    for key, record in cases.items():
        item = details.get(key, {})
        if record['status'] != 'failed':
            continue
        if item.get('diff_enabled') is False:
            results[key] = 'failed'  # A targeted --no-diff run was already a self-check.
            continue
        check = record.get('no_diff')
        if check is None:
            check = checks.get(key) if isinstance(checks, dict) else item.get('no_diff')
        outcome = regression.self_check_status(record, check)
        if outcome:
            results[key] = outcome
    return results


def ci_tables(directory, records, total, passed, failed):
    from collections import Counter

    cases = {r['id']: r for r in records if isinstance(r, dict) and r.get('status') != 'pass'
             and all(isinstance(r.get(k), str) for k in ('id', 'path', 'status'))}
    details = ci_case_details(directory, cases)
    checks = ci_self_checks(directory, cases, details)
    names, stages = Counter(), Counter()
    rows = []
    for key, record in cases.items():
        item = details.get(key, {})
        category = item.get('category', 'unknown')
        reason = item.get('reason') or ci_symptom(record, item)
        if item.get('wave') == '重放通过':
            reason = '原测超时，重放未复现'
            stages['replay_passed'] += 1
        if record['status'] in ('infrastructure_error', 'memory_limit', 'disk_limit', 'log_limit'):
            category, reason = 'environment', CI_REASONS['resource']
        if item.get('ai_error'):
            reason += '，' + item['ai_error']
        name = re.fullmatch(r'([0-9]{1,12})\.elf(?:\.zst)?', Path(record['path']).name)
        suffix = hashlib.sha256(key.encode()).hexdigest()[:10]
        case_id = name[1] if name else 'case-' + suffix
        names[case_id] += 1
        check = checks.get(key)
        states = ['✅' if check == 'pass' else '❌' if check == 'failed' else '➖']
        for stage in ('wave', 'ai', 'build', 'test'):
            state = item.get(stage, '➖')
            stages[stage] += state == '✅'
            states.append(state)
        label = CI_CATEGORIES[category]
        if check == 'pass' and not item.get('confirmed'):
            label = CI_CATEGORIES['sting']
        elif not item.get('confirmed') and category in ('rtl', 'nemu'):
            label = '疑似 ' + label
        rows.append((case_id, suffix, label, reason, *states))

    # A timeout that passes replay has no failure waveform. Keep it in the AI and original counts.
    outcomes = Counter(checks.values())
    counts = [total, passed, outcomes['pass'], outcomes['failed'], failed - len(checks)]
    for stage in ('wave', 'ai', 'test'):
        eligible = failed - stages['replay_passed'] if stage == 'wave' else failed
        counts.append(f'{stages[stage]}/{eligible}' if eligible else '➖')

    def line(cells):
        return '| ' + ' | '.join(map(str, cells)) + ' |\n'

    lines = ['### 1. Overall Summary\n\n',
             line(['测试总数', '🟢 PASS', '🟡 仅 Diff 失败', '🔴 FAIL（自检失败）', '待确认',
                   '波形采集', 'AI 分析成功', '修复复测通过']), line([':---:'] * len(counts)), line(counts),
             '\n### 2. Failure Details\n\n',
             line(['Case ID', '错误类型', '原因简述', 'No-Diff', '波形', 'AI 分析', '修复编译', '修复复测']),
             line(['---'] * 3 + [':---:'] * 5)]
    if not rows:
        lines.append(line(['➖', '➖', '明细暂不可用' if failed else '无失败用例'] + ['➖'] * 5))
    size = 0
    for i, (name, suffix, label, reason, *states) in enumerate(sorted(rows)):
        case_id = name if names[name] == 1 else name + '-' + suffix
        entry = line([case_id, label, reason, *states])
        size += len(entry.encode())
        if size > 1000 * 1024:  # Keep the full counts and leave room for the headers and footer.
            lines.append(f'\n另有 {len(rows) - i} 条明细，详见共享目录。\n')
            break
        lines.append(entry)
    if len(rows) < failed:
        lines.append(f'\n有 {failed - len(rows)} 个失败用例缺少逐例记录。\n')
    if stages['replay_passed']:
        lines.append(f'\n原测超时后重放通过 {stages["replay_passed"]} 例，保留原测结果，不计入波形采集分母。\n')
    lines.append('\n✅ 成功　❌ 失败　➖ 未执行或无记录\n')
    ai_failed = sum(item['ai'] == '❌' for item in details.values())
    return ''.join(lines), ai_failed


def count_summary(directory, status, *, batch=None, missing=()):
    """Keep CI status independent of optional per-case diagnostics."""
    destination = os.environ.get('GITHUB_STEP_SUMMARY')
    records = []
    counts = None
    try:
        threshold = False
        if batch is None and (regression.state_directory(directory) / 'ready.json').is_file():
            data = regression.SharedQueue(directory).status(failures=records if destination else None)
            threshold = (data['stop_reason'] == 'failure_limit' and data['stop_after_failures'] > 0
                         and data['self_check_failed'] >= data['stop_after_failures'] and not data['unfinished'])
        elif batch is not None:
            data = batch
        elif (Path(directory) / 'seal.json').is_file():
            data = regression.load(Path(directory) / 'summary.json')
        else:
            raise ValueError('missing STING test manifest')
        total, passed = data['total'], data['passed']
        failed = data['failed'] + data.get('input_errors', 0)
        pending = total - passed - failed
        if status == 'success':
            valid = total > 0 and min(passed, failed, pending) >= 0
            if data.get('infrastructure_errors') or data.get('errors'):
                affected = set(data.get('worker_errors', []))
                status = 'partial' if valid and affected and affected.issubset(missing) else 'failure'
            elif not valid:
                status = 'incomplete'
            elif pending and not threshold:
                status = 'partial' if missing else 'incomplete'
            elif failed:
                status = 'threshold' if threshold else 'issues'
        counts = int(total), int(passed), int(failed)
        if not records:
            records = data.get('case_metrics', [])
    except (OSError, KeyError, ValueError, TypeError, RuntimeError):
        if status == 'success':
            status = 'incomplete'
    if status not in CI_LABELS:
        status = 'incomplete'
    ai_failed = 0
    workers = f' · Workers failed {len(missing)}' if missing else ''
    if destination:
        with open(destination, 'a') as output:
            output.write(f'## STING · {CI_LABELS[status]}\n\n')
            if missing:
                output.write(f"Workers failed {len(missing)} · {', '.join(missing)}\n\n")
            if counts is None:
                output.write('Counts unavailable\n')
            else:
                tables, ai_failed = ci_tables(directory, records, *counts)
                warning = f' · AI analysis failed {ai_failed}' if ai_failed else ''
                output.write(f'Pending {int(pending)}{warning}\n\n')
                output.write(tables)
    if status in ('issues', 'threshold'):
        ci_warning(failed, threshold, ai_failed, workers)
    elif missing and os.environ.get('GITHUB_OUTPUT'):
        ci_output('sting_warning', CI_LABELS[status] + workers)
    return status


def publish_ci(arguments):
    directory = run_directory(arguments.root)
    build = os.environ.get('STING_BUILD_RESULT')
    worker, missing = worker_result(directory) if build == 'success' else ('skipped', [])
    results = [build, worker, os.environ.get('STING_DIAGNOSIS_RESULT')]
    status = 'success' if all(value == 'success' for value in results) else (
        'failure' if 'failure' in results else 'cancelled' if 'cancelled' in results else 'incomplete')
    final = count_summary(directory, status, missing=missing)
    print(f'[result] {final}', flush=True)
    return int(final not in CI_COMPLETED and final not in ('cancelled', 'partial'))


def ci_arguments(parser):
    commands = parser.add_subparsers(dest='ci_action', required=True)
    for action in ('config', 'plan', 'run', 'finalize', 'configure', 'worker-complete'):
        command = commands.add_parser(action)
        if action in ('config', 'configure'):
            # Reject invalid dispatch inputs before compiling or running cases.
            regression.add_ai_slots_argument(command)
    commands.add_parser('readiness').add_argument(
        '--probe-ai', action='store_true', help='run a live AI diagnosis on a synthetic failure')
    prefill_parser = commands.add_parser('prefill', help='seed the shared cache offline using pinned DUT submodules')
    prefill_parser.add_argument('--repository', required=True, help='GitHub owner/repository of the CI workflow')
    prefill_parser.add_argument('--source', type=Path, required=True, help='local checkout or downloaded packs')
    prefill_parser.add_argument('--dut-sha', help='full local DUT commit, defaults to HEAD')
    prefill_parser.add_argument('--with-nemu', action='store_true', help='also import pinned NEMU build dependencies')
    prefill_parser.add_argument('--download-script', type=Path, help='write a new Bash script for missing pins')
    commands.add_parser('log').add_argument('stage', choices=[
        'readiness', 'build', 'worker', 'diagnose', 'publish', 'targeted', 'plan', 'run', 'finalize'])
    build_parser = commands.add_parser('build')
    build_parser.add_argument('--root', required=True)
    build_parser.add_argument('--dut-checkout')
    build_parser.add_argument('--nemu-checkout')
    build_parser.add_argument('--dut-sha')
    build_parser.add_argument('--nemu-sha')
    build_parser.add_argument('--xs-config', default='DefaultConfig')
    build_parser.add_argument('--backend', choices=['verilator', 'gsim'], default='verilator')
    build_parser.add_argument('--threads', type=regression.positive, default=8)
    build_parser.add_argument('--trace', action='store_true')
    build_parser.add_argument('--num', type=regression.nonnegative, default=10)
    regression.add_slots_argument(build_parser)
    regression.add_slots_argument(build_parser, replay=True)
    build_parser.add_argument('--selection', choices=['random', 'smallest'], default='random')
    build_parser.add_argument('--selection-seed', type=regression.nonnegative, default=1)
    build_parser.add_argument('--stop-after-failures', type=regression.nonnegative, default=5)
    for action in ('worker', 'release'):
        worker_parser = commands.add_parser(action)
        worker_parser.add_argument('--root', required=True)
        worker_parser.add_argument('--server', required=True)
    diagnose_parser = commands.add_parser('diagnose')
    diagnose_parser.add_argument('--root', required=True)
    regression.add_ai_slots_argument(diagnose_parser)
    publish_parser = commands.add_parser('publish')
    publish_parser.add_argument('--root', required=True)


def ci_command(arguments):
    if arguments.ci_action == 'prefill':
        # Keep Git offline even for partial clones with lazy object fetching.
        os.environ['GIT_ALLOW_PROTOCOL'] = 'file'
        return prefill(arguments)
    if arguments.ci_action == 'log':
        try:
            ci_log(arguments.stage)
        except (OSError, ValueError, KeyError, RuntimeError):
            if not os.environ.get('STING_CI'):
                raise
            print('STING log unavailable. Check local runner configuration and storage.', file=sys.stderr)
            return 1
        return 0
    action = arguments.ci_action
    if action in ('config', 'configure'):
        regression.debug_ai()
    if os.environ.get('STING_CI') and action not in ('configure', 'config'):
        if action not in ('run', 'worker', 'release', 'worker-complete'):
            role = 'build_labels' if action == 'build' else 'diagnosis_labels'
            require_host(routes()[role][-1])
        if hasattr(arguments, 'root'):
            arguments.root = ci_path(arguments.root) / '.sting/ci'
    if action in ('config', 'plan', 'run', 'finalize', 'worker-complete'):
        return static_ci(action)
    if arguments.ci_action == 'configure':
        configure()
        return 0
    actions = {'readiness': readiness, 'build': build, 'worker': worker, 'release': release_worker,
               'diagnose': diagnose_ci, 'publish': publish_ci}
    return actions[arguments.ci_action](arguments) or 0


if __name__ == '__main__':
    sys.modules['debug'] = sys.modules[__name__]
    for signal_number in [signal.SIGTERM, signal.SIGINT]:
        signal.signal(signal_number, lambda *_: regression.STOP.set())
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, KeyError, subprocess.CalledProcessError) as error:
        print(f'STING debug error: {error}', file=sys.stderr)
        sys.exit(1)
