# STING 回归与调试工具 ([English](#sting-regression-and-debugging-tools))

本目录提供 STING 用例回归、失败重放和波形分析工具。以下命令均在 XiangShan 仓库根目录执行。

## 使用方法

```text
sting
├── ai_adapter.py
├── config.json
├── debug.mk
├── debug.py
├── regression.py
├── README.md
└── tests/
```

### 配置与编译

在 [config.json](config.json) 中将 `dut.commit` 设为待测源码的完整提交号，配置 `paths` 下的用例库、EMU、NEMU、结果目录和本地临时目录。
本地自动诊断需配置 `ai.command` 并设置环境变量 `SUB2API_API_KEY`。调试规则默认从 `~/.codex/skills/sting-debug/SKILL.md` 读取，可用 `STING_DEBUG_SKILL` 指定其他路径。

首次使用或更新源码后，编译支持 FST 波形的 GSIM。已有与源码匹配的 `debug.mk` 构建时，可跳过此步骤。

```shell
export NOOP_HOME="$PWD"
make -f scripts/sting/debug.mk emu STING_CONFIG=scripts/sting/config.json GSIM=1 EMU_TRACE=fst
```

使用 Verilator 时，将 `GSIM=1` 替换为 `GSIM=0 EMU_THREADS=8`，运行时指定 `--backend verilator`。

本地用 `STING_JOBS`、CI 用 `ci.compiler_jobs` 指定编译并行度。上限取可用物理核数与有效 CPU 配额的 90%（向下取整）中的较小值。

### debug.py 使用方法

按文件大小选取最小的两个用例。仿真和波形重放根据空闲物理核、单个 EMU 的线程数、可用内存、磁盘空间及 cgroup 配额动态调度。

```shell
python3 scripts/sting/debug.py run --backend gsim --selection smallest --num 2
```

用 `--slots` 指定每台主机同时运行的用例数，用 `--replay-slots` 指定诊断主机同时重放的用例数。两项均可省略或设为 `0`，表示自动调度。资源不足时，实际并发数会降低。

```shell
python3 scripts/sting/debug.py run --backend gsim --selection random --num 100 --slots 32 --replay-slots 12 --ai-slots 2
```

随机抽样时可用 `--selection-seed 1` 指定种子。GitHub Actions 的仿真和重放并发参数为 `slots` 和 `replay_slots`。

在 GitHub Actions 中用 `ai_slots` 设置每轮同时分析的用例或分组数。本地 `debug.py run`、`regression.py start` 和 `regression.py diagnose` 使用 `--ai-slots N`。默认值为 `2`，填写正整数，设为 `1` 时串行。请根据 API 并发配额调整。用 `progress --ci` 查看已完成数、失败数、进行中的用例及耗时。

使用指定的 EMU 和 ELF 运行单个用例时，将 `DUT` 指向与 EMU 对应的源码目录。仅运行用例自检时，将 `--diff` 及其参数替换为 `--no-diff`。

```shell
DUT=/path/to/XiangShan
python3 scripts/sting/debug.py targeted --backend gsim \
  --source "$DUT" --commit "$(git -C "$DUT" rev-parse HEAD)" \
  --emu /path/to/emu --elf /path/to/case.elf --diff /path/to/riscv64-nemu-interpreter-so
```

### regression.py 使用方法

多机回归时，各主机使用相同的配置、用例库、共享结果目录和队列名。在每台主机上执行 `start`，在任一主机上执行 `queue-status` 查看进度。
`--total` 指定队列总用例数，`--num` 限制本机本次领取的用例数。仅在全局 `--total 0` 时启用 `--stop-after-failures`。各主机可独立设置 `--slots`，诊断主机可设置 `--replay-slots`。

```shell
python3 scripts/sting/regression.py start --queue batch01 --total 20 --num 10 --selection smallest
python3 scripts/sting/regression.py queue-status --queue batch01
```

### GitHub Actions

在受信任的仓库中为每台服务器注册独立的自托管 Runner。添加 `epyc` 和小写短主机名两个标签，保留 `self-hosted`。
每台服务器使用独立的 Runner 安装目录和工作目录。

在各 Runner 账户的 `~/.config/sting/config.json` 配置相同的用例库和共享结果目录，可用 `STING_CI_CONFIG` 指定文件位置。路径使用绝对路径。

```json
{
  "ci": {
    "corpus": "/srv/sting/corpus",
    "results": "/srv/sting/results",
    "scratch": "/tmp/sting-ci",
    "gsim_reservation_gib": 2,
    "compiler_jobs": 8
  },
  "ai": {
    "base_url": "https://ai.example.org/v1",
    "model": "gpt-6.3-astra"
  }
}
```

编译节点的 `ci.gsim_reservation_gib` 设置共享队列中 GSIM 原测和自检每例的内存预留量，默认为 2 GiB，可填 1 至 16 的整数。设为 16 可恢复原预留量。每例运行时内存保护、Verilator 和波形重放仍按 16 GiB 配置。

编译和诊断节点使用相同的 AI 配置。各模型共用网关、密钥、提示词、调试规则和报告格式。CI 优先使用所选模型名。旧脚本中的 `codex` 和 `deepseek` 仍分别读取 `ai.model` 和 `ai.deepseek_model`，后者默认为 `deepseek-flash`。

仅在诊断账户准备 `~/.codex/skills/sting-debug/SKILL.md` 和单行密钥文件 `~/.config/sting/api-key`。
密钥文件应由当前用户拥有，权限为 `600`。若主目录跨服务器共享，使用诊断节点独有的本地文件并在启动 Runner 前设置 `STING_API_KEY_FILE`。
不要将密钥写进配置或工作流。使用独立账户或隔离的执行环境，避免其他作业读取诊断文件。

登录每台参与服务器，在各自 Runner 安装目录中运行以下命令。结束所有任务后按 `Ctrl+C` 停止 Runner。

```shell
env -u SUB2API_API_KEY ./run.sh
```

在 **Actions → STING Build Test and Debug → Run workflow** 填写参数。

- `servers` 填写一个或多个在线 Runner 的短主机名，以逗号分隔，例如 `worker-a,worker-b`。留空时使用仓库变量 `STING_SERVERS`。
- `build_host` 和 `diagnosis_host` 必须来自上述列表。编译默认使用第一台，诊断默认使用编译主机。单机只需填写 `servers`。
- `nemu_ref` 默认填 `pinned`，使用 `scripts/sting/config.json` 中 `ci.nemu_ref` 固定的提交。填 `master` 跟踪上游，或填完整的 40 位提交号指定版本。每轮只解析一次，下载失败时不会自动切换版本。
- 在 **Debug AI** 中选择 `gpt-6.3-astra`（默认）、`gpt-6.2-astra`、`gpt-6.2-sol`、`gpt-6.1-sol`、`gpt-6-astra`、`gpt-5.6-sol` 或 `deepseek-flash`。`ai_slots` 控制诊断并发数。**STING Regression** 同样支持此选项，自动续批沿用首批选择。定时任务通过仓库变量 `STING_NIGHTLY_DEBUG_AI` 填写模型名。
- 设置 `num=2`、`selection=smallest` 运行最小的两个用例。指定正数 `num` 时，非 PASS 数量不影响后续领取。
- 设置 `num=0` 读取整个用例清单。仅此模式使用 `stop_after_failures`，默认全局累计 5 个差分失败且自检仍失败的用例后停止领取，已领取的用例继续完成原测和自检。自检通过、超时、未完成或执行环境异常均不计入阈值。设为 `0` 可关闭阈值。
- **STING Regression** 的 `nightly` 复用上述流程。定时任务可通过仓库变量 `STING_NIGHTLY_NEMU_REF` 指定版本，未设置时使用 `pinned`。静态分片模式需在本地配置中补充 `paths.emu`、`paths.nemu` 和对应的 `dut.commit`。定向测试在诊断主机上执行，按需配置 `ci.dramsim3_ini`。

在诊断节点的仓库根目录执行以下命令，检查本机标签、密钥文件、调试规则及共享目录。此命令不发起模型请求。

```shell
STING_CI=1 STING_SERVERS="$(hostname -s)" python3 scripts/sting/debug.py ci readiness
```

需要实际验证模型时，追加 `--probe-ai`。该命令使用临时生成的源码和故障日志执行诊断，消耗模型额度。确认输出包含 `probe passed` 和返回的模型名。将 `STING_DEBUG_AI` 改为上面的任一模型名即可切换。

```shell
STING_CI=1 STING_SERVERS="$(hostname -s)" STING_DEBUG_AI=deepseek-flash python3 scripts/sting/debug.py ci readiness --probe-ai
```

### 复用源码和编译产物

**STING Build Test and Debug** 和夜间任务在自托管 Runner 上优先从 `~/xs-env/XiangShan-CI`、`~/xs-env/XiangShan` 读取工作流提交，在 Runner 临时目录独立检出。可设置 `STING_SOURCE_SEED` 指定其他父目录。选择 **Use workflow from** 确定脚本版本，用 `test_branch` 指定待测源码。运行参数仍在 **Run workflow** 中填写。

本地缺少该提交时从 GitHub 获取，最多尝试 4 次。首个自托管步骤在检出前写入本轮 `ci.log`，查看 `[checkout]` 确认来源和重试记录。测试节点并发检出的日志位于同一目录的 `checkout-<主机名>.log`。

手动构建和夜间任务默认使用 `ci.results/.sting-cache/`。编译节点优先从 `~/xs-env/{XiangShan-CI,XiangShan,NEMU}` 中读取匹配的 Git 提交及子模块，缺失时从 GitHub 获取。工作区未提交的改动不会进入缓存。

在本轮 `ci.log` 中搜索 `[source] NEMU commit` 核对实际提交，搜索 `[cache]`，查看 EMU、No-Diff EMU 和 NEMU 的 `HIT` 或 `MISS`。开启 `trace` 时，原测使用带波形支持的 EMU，自检使用同一提交、同一后端和线程数的无波形 EMU。缺少两版时并行编译，共用 `compiler_jobs`。可用内存扣除预留后不足 256 GiB 或只有一个编译任务时串行编译。关闭 `trace` 时两种模式共用无波形 EMU。修改用例数和并发数不影响编译缓存。

在 `.sting/ci/build-identity.json` 中查看请求的 DUT 提交 `requested_dut_commit` 和实际编译的提交 `dut_commit`。仅变更根目录 README、`.github/` 或 `scripts/sting/` 时两者可能不同。每轮创建独立队列和日志，源码与二进制链接到对应的缓存目录。保留历史任务所引用的缓存，避免修改其中的文件。

### 离线预填充依赖

`ci.nemu_dependencies` 固定 LibCheckpoint、nanopb、LibCheckpointAlpha 和 SoftFloat 的提交。构建时先从共享缓存、`$STING_SOURCE_SEED/NEMU`（默认 `~/xs-env/NEMU`）和历史构建中查找，再下载缺失的版本。更新这些提交只会触发 NEMU 重编。

下列命令使用 `--with-nemu` 同时准备这四个依赖。仅准备 XiangShan 子模块时去掉该选项。

在编译节点指定工作流仓库名和已有的 XiangShan 源码目录。默认按当前仓库的 `HEAD` 递归匹配子模块。使用其他版本时追加 `--dut-sha <完整提交号>`，该提交须已存在于当前仓库。

```shell
python3 scripts/sting/debug.py ci prefill --repository OWNER/XiangShan \
  --source ~/xs-env/XiangShan --with-nemu --download-script fetch-sting.sh
```

缺少版本时命令返回 1，已匹配的版本保留在共享缓存。将生成的脚本复制到联网机器，执行 `bash fetch-sting.sh`，再将生成的 `sting-packs/` 目录上传到编译节点。执行以下命令校验并导入。

```shell
python3 scripts/sting/debug.py ci prefill --repository OWNER/XiangShan \
  --source ./sting-packs --with-nemu --download-script fetch-next.sh
```

若新导入的模块还有缺失的嵌套依赖，使用新脚本重复下载和导入，直到缺失数为 0。脚本路径须使用新文件名。CI 拉取源码或解析分支遇到临时网络错误时，依次等待 2、4、8 秒重试，最多尝试 4 次。

### 查看结果

**STING Build Test and Debug** 和 `nightly` 在测试期间逐例诊断。各主机完成原测和必要的 No-Diff 自检后，将非 PASS 用例自动交给 `diagnosis_host`。诊断节点优先把释放的资源用于重放，其他节点继续领取测试。每例重放结束后立即进入 AI 队列。关闭 `trace` 或用完重放额度时，直接使用日志和可用源码分析。`slots`、`replay_slots` 和 `ai_slots` 分别控制三类并发。原测和重放共用物理核、内存与磁盘预算。

CI 节点暂时没有足够的同一 NUMA 节点空闲物理核或可用内存时，暂停领取并自动重试。资源恢复后继续领取，队列领完或达到停止阈值后完成在途任务并退出。用 `progress --ci` 查看等待节点和时长，在 `ci.log` 中搜索 `[资源等待]` 和 `[资源恢复]`。本地运行和磁盘空间不足仍受 `resources.admission_timeout_seconds` 限制，CI 保留任务总时限。

实时重放遇到 CPU 或内存不足时继续排队，优先使用释放的资源。测试和在途诊断结束后仍未取得资源的用例，交给 `diagnose` 限时重试，再根据可用证据进行 AI 分析。

自动 CI 按本地可用磁盘空间分配重放任务，保留 `resources.minimum_disk_free_gib` 指定的空闲空间。整轮波形不设总量上限。单个波形默认上限 256 MiB，每例工作目录默认上限 4096 MiB。LightSSS 超限时，若原测日志有周期记录，自动缩小窗口重试。实时重放仍因磁盘或波形上限失败时，`diagnose` 会重新申请资源补采。

用 `progress --ci` 同时查看测试、重放、AI 排队和报告发布进度。最后的 `diagnose` 任务核验并复用检查点，补齐遗漏用例，再处理隔离编译和修复复测。

日志中出现明确的 DiffTest 差异时，测试节点在原仿真槽位立即执行一次 `--no-diff` 自检，沿用相同的 ELF、seed 和执行限制。自检结束后该槽位才领取下一例。诊断阶段复用自检结果，波形重放仍使用原测 EMU。用 `progress --ci` 查看仅 Diff 失败数、自检失败数和停止阈值，在 `ci.log` 中搜索 `[No-Diff]` 查看每例自检进度。
在结果目录的 `README.md` 查看两次结果，在 `failures/<用例名>/analysis.md` 查看复测日志位置。自检通过不能排除 RTL 问题。

CI 回归和定向测试将每轮结果写入 `ci.results/resultYYYYMMDD-HHMMSS_待测分支_AI模型/`，例如 `result20261217-101228_kunminghu-v3_gpt-6.3-astra/`。
时间使用 UTC。分支取自 `test_branch`，其中的 `/` 替换为 `-`。指定提交或使用静态分片时，分支位置显示 `sha-` 和提交号前 12 位。
CI 将各主机的标准输出和错误输出合并到运行目录的 `ci.log`，全量分批回归每批一份。详细报告、源码、日志和波形保留在共享目录。
在 GitHub Actions 的 **Summary** 查看整体统计和失败用例详情。按 `Case ID` 在共享目录查看对应报告。非数字文件名用匿名编号代替。错误类型是初步分类。修复复测仅统计修复版 EMU 运行原例通过的数量，不计入原测 PASS。
全部通过显示 `All Passed`，有未通过用例显示 `Issues Found`，达到停止阈值显示 `Threshold Reached`。后两种情况产生警告，正常完成的任务显示成功。`Pending` 表示未执行完的用例数。

`Overall Summary` 中，`PASS` 只统计原测通过。差分失败后自检通过的用例单列为“仅 Diff 失败”，不计入 `FAIL`。自检失败计入 `FAIL`，没有有效自检结论的原测异常计入“待确认”。`Failure Details` 保留全部原测异常，用 `No-Diff` 列区分自检结果。仅 Diff 失败通常标为“疑似 STING”，具体原因仍需核查。

原测超时后重放通过的用例仍计入“待确认”，波形列显示“重放通过”。波形采集分母从原测非 PASS 数中扣除这些用例，AI 分析和修复复测的分母仍为原测非 PASS 数。

CI 已写出逐例报告时，AI 请求失败、输出格式错误、必要取证未完成或未采到波形会产生警告。用 `progress --ci` 查看诊断状态，在 `Failure Details` 中查看逐例原因。构建失败、所有测试节点失败、自检执行异常、已采集波形校验失败或报告写入失败仍会使 CI 失败。

多机测试中，至少一台测试节点正常结束时，其余节点失败只产生警告。用 `Workers failed` 查看失败节点，所有测试节点均失败时整轮显示 `Failed`。节点退出后，原节点确认 worker 和仿真进程已停止，释放本轮没有写回结果的用例。其它节点可以继续领取。测试阶段结束后，诊断节点会在分析前补跑剩余的已释放用例。整机失联、无法确认进程已结束或触发停止阈值时不会强行重派。未完成时显示 `Incomplete`，用 `Pending` 查看剩余数量。

磁盘空间不足时，CI 暂停领取，空间恢复后自动继续。在途用例继续执行和写回，磁盘严重不足时仍触发保护。用 `progress --ci` 查看等待状态，在 `ci.log` 中搜索 `[资源等待]`、`[资源恢复]` 和 `[队列接管]`。

CI 重放结束后移除重放目录中的临时 EMU、NEMU 和 ELF 副本。每轮启动时，测试节点清理本机超过 24 小时且校验匹配的历史重放副本和已归档日志副本，保留波形、报告和共享目录中的文件。

全量分批回归（`full`）在本批执行结束、核对完成且必需文件交付后继续派发下一批，保留每批的非 PASS 记录。

模型请求或输出格式错误在重试耗尽后显示 `AI analysis failed` 和受影响的用例数。其余用例继续分析，CI 保留已有证据并继续执行。预检、编译、诊断、必需文件交付或结果完整性校验独立出错时，任务仍显示失败。

在 GitHub Actions 打开本轮运行，点击 **Cancel workflow**。取消后不会再启动节点接管、补跑、诊断或汇总，分批回归也不会派发下一批。已启动的任务需要短暂时间退出，已写入共享目录的结果会保留。

本地 `debug.py run` 使用 `paths.results`，最近一次的目录记录在 `build/sting-debug/latest-run.json`。
本地 `targeted` 默认写入 `/tmp/sting-targeted-results/`，可通过 `--results` 指定目录。

使用 `progress` 查看最近一次本地测试的全局通过数。加 `--ci` 查看最近写入日志的 CI 任务，或用 `--run-dir` 固定到指定运行目录。源码准备时查看当前子模块，编译时查看组件、用时和最近输出，生成测试清单后查看通过数和剩余用例数。

```shell
python3 scripts/sting/regression.py progress
watch -n 5 python3 scripts/sting/regression.py progress --ci
python3 scripts/sting/regression.py progress --run-dir "$RUN_DIR"
tail -f "$RUN_DIR/ci.log"
```

共享队列由各主机在同一共享盘上创建用例专属目录进行领取。本地手动启动的队列不自动重派。用 `python3 scripts/sting/regression.py queue-status --run-dir "$RUN_DIR"` 逐例核对已通过、未通过、待领取和已领取未完成的数量。

AI 分析开始后，打开结果目录中的 `README.md` 查看已发布的报告数和用例链接。每完成一例就更新索引，分析失败的用例也会保留可用证据。修复验证显示 `pending` 时，可先查看分析和波形，验证结束后刷新同一份报告。中断后已发布的文件仍可查看。

以下为成功采集波形并保存复现文件后的失败用例目录。

```text
failures/<用例名>/
├── analysis.md
├── evidence.json
├── waveform.fst
└── repro/
```

重新诊断最近一次本地回归时执行以下命令。指定其他结果目录时追加 `--run-dir <目录>`。

```shell
python3 scripts/sting/debug.py run --diagnose-only
```

在原诊断节点续跑同一轮分析时，将 `RUN_DIR` 设为该轮结果目录。以下命令校验并复用已保存的波形。首次诊断中断时也可使用，需已保存所有待分析用例的重放记录。续跑 CI 任务时在命令前加 `STING_CI=1`，使用该轮保存的适配器和诊断节点的密钥文件。

```shell
python3 scripts/sting/debug.py run --diagnose-only --run-dir "$RUN_DIR" --reuse-replay
```

### ai_adapter.py 使用方法

接口响应上限为 4 MiB。每轮分析分别计算请求重试和格式纠错次数，两者上限均为 `ai.retries`，默认各 2 次，含首次请求共最多 5 次。响应超限、解码失败或传输中断时，默认等待 5 秒和 10 秒后重试。模型输出格式有误时，附带校验错误请求模型纠正。可在用例的 `evidence.json` 中查看请求记录 `request_trace` 和格式校验记录 `protocol_repairs`。

HTTP 429 的原因见 `request_trace[].reason`。服务端明确提示额度或余额不足时停止重试。临时限流优先遵循 `Retry-After`，等待时间超过 300 秒时保留进度，供后续续诊。没有有效等待时间时默认分别等待 30～35 秒和 60～65 秒。报告只记录固定原因分类和重试时间，不保存接口错误正文。

分析过程中，`<结果根目录>/ai-state/*.turns.json` 保存已完成的交互。续跑会重新读取证据，从首个请求内容发生变化或尚未完成的轮次继续。查看 `request_trace` 中的 `resumed_turns` 可确认复用轮数。报告生成后自动清理对应的交互检查点。

单次 AI 诊断自动复用最近 64 组波形提取结果，每次查询仍校验原始波形的 SHA-256。原生 FST 读取器在节点的 `/tmp` 中为每例临时保存最多 256 MiB 的信号目录，诊断结束自动释放。目录超限或无法创建时继续直接读取波形。

重放生成波形后，使用 GTKWave 确认信号全名，再从 FST 或 VCD 文件中提取指定时间范围内的信号变化。
`--start` 和 `--end` 使用波形文件的原始时间刻度，可重复指定 `--signal`。

```shell
WAVE=/path/to/waveform.fst
gtkwave "$WAVE"
python3 scripts/sting/ai_adapter.py waveform --wave "$WAVE" --signal TOP.clock --start 100 --end 200
```

---

# STING Regression and Debugging Tools

## Usage

Run the linked examples from the XiangShan repository root.

1. [Configure and build](#配置与编译). Set `dut.commit`, `paths`, and `ai.command` in [config.json](config.json). For automatic diagnosis, set `SUB2API_API_KEY`. Use `STING_DEBUG_SKILL` to override the default skill path. For Verilator, build with `GSIM=0 EMU_THREADS=8` and run with `--backend verilator`.
2. [Run cases](#debugpy-使用方法). Use `run` to select cases by size or random seed. Set `--slots` and `--replay-slots` independently for simulations and waveform replays. Omit either option or set it to `0` for automatic scheduling. Set `--ai-slots` (CI input `ai_slots`) to a positive number of concurrent diagnoses, default `2` or `1` for serial execution. Use `targeted` with a matching source checkout and EMU to run one ELF. Select `--diff REF` for differential testing or `--no-diff` for self-checks.
3. [Run CI](#github-actions) with a per-runner `~/.config/sting/config.json` and a private key file on the diagnosis host. Set `servers` to comma-separated host labels. The build host defaults to the first server and the diagnosis host defaults to the build host. Shared-queue CI starts replays and AI analysis during testing. Set `ci.gsim_reservation_gib` on the build host to reserve 1–16 GiB per GSIM test (default 2). Check `[cache]` in `ci.log` for independent EMU and NEMU hits. Retain referenced builds under `ci.results/.sting-cache/` for replay.
4. [Share a queue](#regressionpy-使用方法). Run `start` on each host with the same configuration, corpus, shared results directory, and queue name. Set `--total` for the queue and `--num` per host. Check progress with `queue-status`.
5. [Inspect results](#查看结果). Find CI runs under `ci.results` and local `run` results under `paths.results`. Use `regression.py progress --ci` for global counts and follow `ci.log` for the combined output of each run or batch. Open the run's `README.md` for individual reports. Use `run --diagnose-only` to repeat diagnosis on the latest local run.
6. [Inspect waveforms](#ai_adapterpy-使用方法). Find the full signal name in GTKWave, then use `waveform` to extract changes between two ticks in the FST or VCD file.
