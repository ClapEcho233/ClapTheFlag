# ClapTheFlag

面向已授权、隔离的 Jeopardy CTF 任务与可复现实验。解题结果由独立判题回执确认。证据、记忆修订、试验条件和实际开销均可追溯。

**[本地完整轨迹](DESIGN.md#本地-jsonl-轨迹)**　新公开练习和普通非盲合成运行默认生成 `<trialId>.trace.jsonl`，与 `evidence.sqlite` 同目录。单题入口看 `localTrace.file` 和 `localTrace.status`，`npm run demo` 看 `traces`。文件保留到手动删除或撤回留存许可，与解题时限无关。无需开 `diagnostics`。包含源码、模型提出的 flag 和题目原始输出，请按私有文件保管，交给比赛方前核对内容。不会自动上传。

用 `jq` 查看某轮的公开请求、模型答复、命令原始输出、实际工具返回和记忆变化。将 `TRACE` 设为上面的文件路径，按需改轮次。

```sh
jq 'select(.round == 3)' "$TRACE"
jq -r 'select(.type == "tool_start" and .tool == "run_command") | .args.code // .args.script' "$TRACE"
```

**当前进度**　[本机 Flash](#本机-flash-与-pi-压缩)已接通。[NYU CTF Bench 真题](#nyu-ctf-bench-真题)支持独立练习和单变量配对。[合成任务与付费试验准备](#合成任务与付费试验准备)提供 C01 至 C12 冻结、模拟演练、单项审批和配对报告。已从阶段 3 基线迁移到 Pi。阶段 4 至 7 已接通本地假供应商、隔离的合成材料读取、计量、恢复、证据、独立模拟判题和批量评测。阶段 8 提供准入检查和 1 至 2 题的合成演练，另有单独授权的公开单题入口。阶段 9 提供净室交接、批量客户端、只读 Dashboard、受限 Commander 和只读资料快照。范围与实测见[分阶段交付](DESIGN.md#121-分阶段重写实施计划)及[逐项验收](DESIGN.md#122-离线验收清单)。

**运行边界**　Pi 提供唯一求解循环和底层模型调用。项目负责授权、逐请求计量、工具、证据、恢复、判定和控制面。常规入口使用合成材料、进程内假模型与模拟判题器。[provider 单题练习](#供应商与单题练习)沿用同一 Pi 循环，在授权范围内使用指定模型、独立离线工作区和本地独立判题。没有远程执行或平台提交。预览值不授予支出或外发权限，模拟通过不计真实成绩，泛化未测。

**解题环境**　普通公开单题默认使用轻量离线命令。按需选用[离线 Python 工作区](#离线-python-工作区)或[Linux 研究环境](#linux-研究环境)，在同一分支复用[脚本与文件版本](DESIGN.md#84-持久化工作区与文件操作)。

**持续编程离线试验**　仅本地合成夹具可在 `simulateCheck` 显式选择 `offlineWork: true`。每分支可保存脚本、精确编辑、执行当前版本、读取历史文本及复用中间结果。每次命令仍启动独立隔离进程，只能写声明的 `work/` 文件。公开题入口没有此选项。另加 `workIndex: true` 可选用[目标和成果关联](DESIGN.md#58-尝试记录与工作成果索引部分离线验证)。用 `ask_memory` 的 `id` 查找目标、动作或文件版本，再用 `list_files` 核对当前版本。查看[发布与恢复回归](DESIGN.md#a19-文件发布恢复和成果检索)及[脚本迭代与异常回收结果](DESIGN.md#a18-分支持久工作区的离线验收)。

下列个人中转实验只保留历史核对说明，原授权已用完。当前指定模型使用下文的本机 Flash，不能据此重开旧计划。

**个人合成双题实验**　[单独授权的范围](DESIGN.md#个人合成双题观察)仅适用于两道固定夹具和指定中转的 `gpt-6.2-sol`。构建后使用 `node dist/src/provider/personal-cli.js freeze` 一次性冻结，`preview <冻结ID>` 核对两题及各自上限。仅获准的 `run <冻结ID>` 从标准输入管道接收凭据，两题依次各执行一次。每题最多 0.50 美元，未知用量保留占用。脱敏报告位于 `data/personal-sol-work/{build,resume}.report.json`，仅含判定、计量和行为元数据。预置动作单列，代码提及文件名无法证明实际读过该文件。原文到期禁读，使用该入口的 `purge-expired <冻结ID>` 补清过期记录。

**个人公开三题观察**　[本次授权与筛选规则](DESIGN.md#个人公开三题观察)只适用于独立的 `dist/src/provider/trio-cli.js`。先 `freeze`，再 `catalog <冻结ID>` 核对公开元数据，`select <冻结ID> <题目ID1> <题目ID2> <题目ID3>` 绑定全部题族及顺序。`run <冻结ID> <计划摘要>` 仅在本次授权内从标准输入管道接收专用凭据，依次执行并写入 `data/sol-public-three/` 的脱敏报告。题族和费用仍在共享练习账本登记。

**浮标校准档案**　[个人合成长任务观察](DESIGN.md#个人合成长任务观察)使用独立的 `dist/src/provider/relay-cli.js`。开发种子供假模型对照。保留种子仅用于本次单独获准的 `freeze`、`preview <冻结ID>` 和 `run <冻结ID> <审批摘要>`。实测从标准输入管道接收凭据，所有用途共限 1 美元。脱敏记录为 `data/sol-buoy-archive/report.json`。用 `responses[].frame` 检查每次主请求的实际字节数、输出预留、直接历史移除及回查命中。简报以已提交的交付记录统计，按主请求的非空简报交叉核对。工具执行和版本索引分开计数。

**单道现成黑盒题**　[受控接续观察](DESIGN.md#单道现成黑盒题的裁剪接续观察)由独立的 `dist/src/provider/blackbox-cli.js` 提供。依次使用 `freeze`、`catalog <冻结ID>`、`select <冻结ID> <题源ID>`。仅在本次授权内通过标准输入管道向 `run <冻结ID> <审批摘要>` 传递凭据。单次全部用途共限 1 美元，报告写入 `data/sol-blackbox/report.json`。按 `probe.trigger` 和实际出站的 `responses[].frame.removed` 交叉确认是否发生裁剪。文件操作的 `usedVersionFromRound` 表示通过显式版本参数使用了先前发布的文件。无法由此确定内联程序读取了哪些文件。

**旧题状态对照**　[已暴露黑盒题回归](DESIGN.md#已暴露黑盒题上的状态反馈对照)由独立入口 `dist/src/provider/status-cli.js` 冻结原选择和两组配置。仅限本次授权，各组 0.50 美元。两组共用 `diagnostics`，后组开启 `status`。逐轮结构化报告保存在 `data/sol-blackbox-status/{diagnostics,diagnostics-status}.report.json`，按 `decisions` 和 `responses` 核对判错之后的动作。脱敏答复和查询条件只在有效期内返回给本地操作者。原题族保持已暴露。

**旧题暂存对照**　[单次提交对照](DESIGN.md#已暴露黑盒题上的暂存对照)复用同一配对入口，在操作名前显式指定 `--drafts`，独立冻结两组。两组均开 `status`、`diagnostics`，每组一次正式提交，只有后组开启暂存。结构化报告在 `data/sol-blackbox-drafts/{direct,drafts}.report.json`。用 `candidateActions` 核对实际动作，`decisions` 核对独立回执。`priorCommands` 只统计本轮本地历史中仍存在的成功命令、输出含完整候选的次数及内联代码或参数含完整候选的次数，不覆盖已裁剪内容，不能证明模型独立核验。该入口不授权新的付费运行。

## 多 Agent 离线演练

[协作计划](DESIGN.md#36-协作计划的预览与冻结)默认关闭。下列命令只使用合成材料、Pi 假模型和本地模拟判题器，不读取模型凭据。省略场景时使用 `handoff`。

```sh
npm run team -- preview handoff
npm run team -- rehearse handoff
npm run team -- rehearse inherit
npm run team -- rehearse clean
```

`inherit` 把第一名 Solver 的已提交文件按版本复制给后继，`clean` 在一次获准净室后重新求解。还可选 `direct` 检查首轮直接通过、`consult` 检查独立咨询后接续、`parallel` 检查双 Worker。查看 `report.outcome`、`report.collaboration` 和 `report.usage.byPurpose`。用 `npm run report -- <database>` 复算，数据库路径在演练输出的 `database` 字段。页面、上下文、异议与恢复用例见[集成测试](test/team.integration.ts)，适用范围和未验项见[演练记录](DESIGN.md#a25-协作演练)。

## 本机 Flash 与 Pi 压缩

显式指定 `raccoon` 使用 `http://127.0.0.1:7863/v1` 上的 `sn-deepseek-v4-1-flash-1214`。新计划只接受该短名。原长名计划保留自己的标识与成绩，不能用旧审批改名续跑。见[短名实测与限速](DESIGN.md#a31-本机-flash-短名与限速复验)及[上一批结果](DESIGN.md#a30-本机-flash-与-pi-压缩)。模型服务由本机另行提供。凭据只通过标准输入交给运行命令。不要写入配方、命令行、终端历史或仓库。其他路由不参与回退。

2026-12-19 的本机离线报告为 `data/flash-20261219-report.html` 和同名 JSON。打开 HTML 可按题组和指标核对配对结果、实发工具、回查交付、间隔及待对账。JSON 的 `costByArm` 按各组全部实际用量和解出的唯一题数计算，分母为零或用量未决时返回 `null`。实测数据只在本机保存。

- `currency=TOK` 时，`capMicros`、`totalMicros`、`reviewMicros`、`knownMicros`、`heldMicros` 的单位都是一个 token。输入、输出与缓存按供应商确认的用量计算，缓存命中只算一次。冻结的预留量可以高于实际用量。
- 要限制发送频率，合成与公开批次可设顶层 `"minIntervalMs":6000`，普通练习在三步传入同一 `--egress='{"mode":"task","minIntervalMs":6000}'`。单位为毫秒，省略时关闭。该限制要求协作使用 `solvers:1`、`requests:1`。同一批次的全部角色和用途共用发送间隔，从上一笔实际交给传输层后的记录起算。共用全局额度的任务必须使用相同间隔。等待会占用求解时间。不同计划需由操作者串行启动。
- 普通公开练习三步使用同一个 `--allow-compaction`。合成与静态评测配方使用顶层 `"allowCompaction":true`。省略时关闭摘要发送。查看预览中的 `compaction`、`purposes` 和 `recipient`。禁止该用途的外发规则优先。工作区继续离线。
- [Pi 原生压缩](DESIGN.md#单-agent-上下文压缩)在原会话内按序保留近期消息。每次至多两笔摘要请求，逐笔计量，失败不自动重发。无权发送或压缩无效时仍可分页、按版本回读。必要内容放不下时停止。新计划不接受旧选轮开关。

## 离线 Python 工作区

在**实际执行主机**的受信项目目录里，用普通用户准备依赖。Linux x86-64 使用[锁定的 Debian CPython 3.13.5](scripts/python-kits.linux-x86_64.lock.json)与非 setuid bubblewrap。系统没有对应的 bubblewrap 时，可通过 `CTF_BWRAP` 指定经核验的私有版本，同时将 `TMPDIR` 设为当前用户独占的实际目录。macOS 14+ arm64 沿用[独立 CPython 3.13.12](scripts/python-kits.lock.json)，需 Apple 命令行工具和 uv 已安装的 `cpython-3.13.12-macos-aarch64-none`。

**离线准备和验证。** 将 `WHEEL_DIR` 指向包含本平台锁清单中两个原名 wheel 的目录。未预先下载时，首次准备也可以省略 `--wheel-dir "$WHEEL_DIR"`，由安装脚本从锁定的官方地址获取。脚本直接在项目的 `data/python-kits/` 下生成只读目录，不写系统 Python。运行时不联网安装。以下 Linux 检查使用已按项目锁安装的 Node.js 依赖、合成材料和假模型，无需模型密钥。

```sh
/usr/bin/python3 -IBS scripts/prepare-python-kits.py --wheel-dir "$WHEEL_DIR"
/usr/bin/python3 -IBS scripts/prepare-python-kits.py --verify
npm run build
CTF_TEST_PYTHON_KITS=1 node --test --test-concurrency=1 dist/test/python-kits-install.integration.js dist/test/python-kits.integration.js
```

**选择环境。** [公开单题](#供应商与单题练习)的 `freeze`、`preview`、`run` 都加 `--python-kits=misc,scientific --kit-memory-mib=256` 即可启用。只需一种时传 `--python-kits=misc` 或 `--python-kits=scientific`。单 Solver 无需配置团队。使用协作计划时，在 `team.options` 内设置下列字段。支持的 Flash 赛事配对和开发配方则在顶层设置同样的字段。

```json
{"privateWork":true,"pythonKits":["misc","scientific"],"kitMemoryMiB":256}
```

**每条命令独立选择。** Solver 可用 `list_files` 查阅可用库、版本、命令与剩余额度。`run_command` 选择 `python3` 时，省略 `libraries` 即可导入所有获准库。`[]` 使用轻量标准库，`["misc"]` 只开放 Pillow，`["scientific"]` 只开放 NumPy。下面的示例用 Pillow 创建一张灰度图，再用 NumPy 计算像素之和，输出 `28`。

```json
{
  "command": "python3",
  "libraries": ["misc", "scientific"],
  "resources": {"cpuSeconds": 8, "memoryBytes": 268435456},
  "code": "from PIL import Image\nimport numpy as np\nprint(np.asarray(Image.new('L',(2,2),7)).sum())"
}
```

可用 `write_file` 保存 Python 模块，下一条命令先 `import sys`，再用 `sys.path.insert(0,"work")` 加入模块目录。标准库 `wave` 可读写 PCM WAV，`csv` 可处理表格。要保存命令生成的文件，须在 `writes` 声明路径。如文件已存在，还须提供当前版本。

启用预装库的命令默认 4 CPU 秒、128 MiB。上述配置将默认内存调至 256 MiB，可选范围为 128 至 256 的整数。单次最高 8 CPU 秒、12 秒墙钟、256 MiB。轻量环境及基础文本命令上限为 2 CPU 秒、5 秒墙钟、64 MiB。两类命令在同一试验内共享 900 CPU 秒。详见[选择和冻结](DESIGN.md#35-研究环境的预览与冻结)、[计算计量](DESIGN.md#45-执行资源申请)和[平台支持范围](DESIGN.md#85-可组合的-linux-研究环境)。

Linux 的 128 MiB 双库环境可以执行小型矩阵乘法，同时加载 Pillow 时 `numpy.linalg.solve` 可能因内存不足退出。可单选 `scientific`，或为这条双库命令明确申请 `memoryBytes=268435456`。系统不会自动加额或重试。

## Linux 研究环境

[九类环境与权限](DESIGN.md#85-可组合的-linux-研究环境)列出每个包的工具和验收目标。按实际要用的功能选择，可在同一条命令组合多个包。选择不会改变题目分类、模型或判题。受限 Shell 只在 Linux 显式开启，支持文本管道、重定向、自写程序构建和本次命令内的临时服务。没有外网、宿主服务访问、图形桌面或跨命令常驻进程。

**在执行主机离线准备。** 使用非特权 Debian 13 x86-64 用户、非 setuid bubblewrap、系统 CPython 3.13.5、`dpkg-deb` 和 Node.js 26。在受信项目目录内设置一个本人独占的 `TMPDIR`。若使用已核验的非系统 bubblewrap，设置 `CTF_BWRAP`。提前准备 npm 锁定依赖的离线缓存，将[两份 Python wheel](scripts/python-kits.linux-x86_64.lock.json)放入 `WHEEL_DIR`，将[研究包清单](scripts/research-packs.linux-x86_64.lock.json)中的 Debian 包及 wheel 按 URL 末段原名放入 `ARCHIVE_DIR`。以下命令只在隔离验证用的 Linux 目录运行。

```sh
npm ci --offline
/usr/bin/python3 -IBS scripts/prepare-python-kits.py --wheel-dir "$WHEEL_DIR"
/usr/bin/python3 -IBS scripts/prepare-python-kits.py --verify
/usr/bin/python3 -IBS scripts/prepare-research-packs.py --archive-dir "$ARCHIVE_DIR"
/usr/bin/python3 -IBS scripts/prepare-research-packs.py --verify
npm run build
/usr/bin/python3 -IBS scripts/isolation/probe.py research crypto,development,forensics,linux,misc,pwn,re,scientific,web
CTF_TEST_RESEARCH=1 node --test --test-concurrency=1 --test-reporter=spec dist/test/research.integration.js
```

安装器核对归档和目录摘要，生成项目内只读目录，不安装系统包。缺包或摘要变化时停止。`--verify` 只查安装内容。最后两步分别核对隔离与使用合成材料、假模型的 Pi 工作区，不使用模型密钥。真实评测已暂停。

[Linux 合成验收](DESIGN.md#122-离线验收清单)通过 12/12，含默认关闭、九类工作区操作、协作与取消。另验四段管道均分 8 CPU 秒和 256 MiB，双进程耗尽 CPU 时实际计入 8.152404 秒，含监督和终止开销。双进程超时在 12.087 秒回收。临时服务只能在本次私有回环中访问，外层同端口服务不可达。

**授权与使用。** [普通公开单题](#供应商与单题练习)的 `freeze`、`preview` 和获准后的 `run` 使用同一套参数。以下两种配置任选一种，只展示正式入口的冻结和预览语法。将 `dir` 设为相对 `benchmarks/` 的单题目录，`id` 用对应冻结结果中的值。两步都不发送模型请求。

单 Solver 通过 `--research-packs` 选择环境。

```sh
npm run provider -- freeze flash 1 --research-packs=misc,scientific,development
npm run provider -- preview flash --public "$dir" 1 "$id" --research-packs=misc,scientific,development
```

协作计划将授权写在 `--team` 的 `options` 内。使用分支私有工作区、单并发和显式分支数，省略 `inheritWork` 和 `compute`。支持私有工作区的配对计划在配方顶层指定 `privateWork` 和 `researchPacks`。

```sh
team='{"cleanRoomRetries":0,"options":{"management":true,"pages":false,"planning":false,"independent":false,"solvers":1,"requests":1,"maxBranches":2,"reviewMicros":900000,"reviewSec":300,"handoffSec":5,"storageBytes":1000000,"privateWork":true,"researchPacks":["misc","scientific","development"]}}'
npm run provider -- freeze flash 1 --team="$team"
npm run provider -- preview flash --public "$dir" 1 "$id" --team="$team"
```

冻结与预览的 `research` 记录实际集合、版本与资源。只有 Solver 可以执行命令，`list_files` 可查授权工具及余量。省略研究包时不注册 `shell` 或 `packs`，不挂载研究目录。

在 `shell` 中调用 `python3` 就能使用本次选择的研究包所含的 Python 库，无需另给 `--python-kits`。例如下面的图像与数组组合输出 `24`。独立的 `command="python3"` 仍按[原有库授权](#离线-python-工作区)选择 `libraries`。

```json
{"command":"shell","packs":["misc","scientific"],"code":"python3 -c 'from PIL import Image; import numpy as np; print(np.asarray(Image.new(\"L\",(2,3),4)).sum())'"}
```

`run_command` 选择 `shell` 时，省略 `packs` 使用全部获准包，`[]` 只用基础环境。下例将排序结果写入新的分支文件，下一条命令可直接读它。

```json
{"command":"shell","packs":["linux"],"code":"printf 'b\\na\\n' | sort > work/items && cat work/items","writes":[{"path":"work/items"}]}
```

当前版本的脚本可用 `script` 加 `version` 复用。每条 `shell` 命令有独立的 8 MiB 临时目录，跨命令保留的输出须在 `writes` 中声明并提交。`shell` 默认及最高 8 CPU 秒、12 秒墙钟、256 MiB 地址空间，最多 64 段、4 个任务进程并行分摊，每段至少分得 1 CPU 秒。各段不保留 `cd` 和变量，程序不能自行派生子进程。各分支及轻量命令共用 900 CPU 秒。只在选用 `web` 时开放本命令的私有回环，服务必须随命令回收。

构建自写模块可直接用 `cc work/main.c work/math.c -o /tmp/total && /tmp/total`。`make -n` 能列出命令，`make -q` 能检查是否待重建。需要启动子进程的配方无法执行。

`misc` 的 PyAV 19.1.0 须显式使用单线程。读写视频时对输入和输出流都设 `stream.cctx.thread_count=1`，编码前用 `frame.reformat(format="bgr0", threads=1)`，解码后用 `frame.reformat(format="rgb24", threads=1)`。合成用例采用 AVI 容器和 FFV1 无损编码。

## NYU CTF Bench 真题

[真题对照](DESIGN.md#nyu-ctf-bench-真题对照)读取本地 `benchmarks/nyu-ctf-bench` 的固定 Git 提交、共享练习库 `data/practice.sqlite` 和旧评测库 `data/claptheflag.db` 的题目标识。只选获准的离线静态题。模型看原赛题面和公开附件，在独立离线工作区操作，结果用本地签名回执核对。[Wyvern 与 Aerosol Can 实测](DESIGN.md#a28-nyu-ctf-bench-真题对照)记录了独立判定、工具使用和中止原因。[后续复验](DESIGN.md#a29-中转流内故障与真题复验)区分中转返回的流内错误与本地超时取消，列出已结算用量和待核对预留。

命令前缀为 `npm run experiment -- bench`，兼容 `npm run experiment -- nyu`。以下是操作顺序，实际运行须有相应题目、接收方与支出授权。

| 操作 | 输入与结果 |
| --- | --- |
| `freeze '<配方 JSON>'` | 选题前核验隔离，冻结并返回 `id`。配方含 `route`（本次为 `raccoon`）、按题排列的 `settings`、布尔值 `paired`、`capMicros`、`totalMicros`、`maxSubmissions`、毫秒时间戳 `expires`。含管理组时可另设 `reviewSec`，默认 300 秒 |
| `select <id> '<题目 ID 数组 JSON>'` | 一次选齐与设置一一对应的原题。题目 ID 来自固定版本的公开索引。拒绝同源及已知曝光 |
| `preview <id>` | 复核源文件、构建、预算、工具和审批摘要。前三步均不发起模型请求 |
| `report <id>` | 查看进度、开销和当前唯一可用的 `nextApproval`。未决用量、故障或清理不完整时停止推进 |
| `run <id> <nextApproval>` | 一次一个名额，专用密钥经标准输入交付。相同审批只读回原进度 |
| `stop <id>` | 停止整组。按需用 `cleanup <id> <approval>` 回收已退出的命令，用 `inspect <id> <approval>` 查证据元数据 |

每项 `settings` 可为 `baseline` 或 `management`。配对时只写 `management`，自动加入基线，逐题交替执行顺序。整组上限等于单次上限乘全部名额。`uniqueSolved` 按题去重，`completed` 按运行计数。已确认用量见 `knownMicros`，待核对预留见 `heldMicros`。旧 `sol` 计划单位为微美元，不能与 TOK 累加。

指定 `"dataset":"InterCode-CTF"` 可独立使用[静态文本与图片子集](DESIGN.md#intercode-ctf-静态子集)，只允许本机 Flash。题目标识写成 `ic-<原 task_id>`。省略数据集时沿用 NYU 规则。两种题源共用题族账本，分开计分。

中止时对照试验终态 `outcome` 和首次响应故障 `responseFault`。当中转在流内报错时，`responseFault.streamError` 给出错误来源、可识别的原因、未完成的工具项和用量状态。旧记录缺字段时保留未知。遇到 `aborted` 时还应核对本地取消与截止时间。不能凭 HTTP 200 或日汇总解除预留。

本机 `"dataset":"Contest-CTF"` 使用[官方赛事静态子集](DESIGN.md#公开赛事静态题与自主协作对照)。当前快照存放在 `benchmarks/contest-static-2f231e74c0/`，其中 `catalog.json` 含本机判据摘要，`<id>.asset` 是原始只读附件。目录权限 0700，文件 0400。不得将快照、凭据或试验记录提交到仓库。题面不附操作建议。

可选的 `"windowCut":true` 仅用于本机 Flash 静态评测，依赖 `"allowCompaction":true`。仅在原有分页无法容纳、默认切点不能移出历史时，用 Pi 试选较短的保留后缀。配对两组共同冻结。新计划省略即可关闭，旧计划保持封存。

`Contest-CTF` 的本机 Flash 双臂评测中，允许压缩且开了 `windowCut` 时可另开 `"pageFirst":true`。两组先按已授权的工具分页核对实际窗口压力，Pi 自身阈值继续生效。此项默认关闭。

同一计划可另开 `"summarySpace":true`，为实际摘要保留更多输入空间，代价是可能多移出一轮或多轮原文。两组同开，缺省关闭。报告的 `sessions.solverCompaction` 在有相应测量时列出主 Solver 摘要提交后发出主请求的次数，以及只推进一轮就再次请求摘要的次数。报告的 `comparison` 只在配对揭晓后出现，同时列出完整配对差值和单独的缺测敏感性范围。

本机 Flash 串行赛事配对或单题开发计划启用 `pageFirst` 后可选 `"directSummary":true`。核对两组或单侧开发预览中的 `compaction.thinking` 为 `disabled`。只给 Pi 摘要请求指定该模式，其他请求保持原样，详见[压缩策略](DESIGN.md#64-运行策略的边界)。

新赛事协作配对或开发计划同时启用 `pageFirst` 和 `summarySpace` 后可选 `"turnSpace":true`。连同 Pi 原切点预留压缩后下一轮的字节余量，提交前仍校验实际字节和额度。默认关闭。

也可在同一条件下选 `"turnSpace":"half"`。本机 Flash 先试留 55,808 字节给摘要和下一步探索，不合适则回到 `true` 的选择。不会改变实际的输出上限和预算。

`"waitForCompression":true` 允许主 Solver 在分页仍超窗、唯一请求槽暂被其他会话占用时等候原压缩请求，沿用原预算和期限。要求开启 `pageFirst`，默认关闭。参见[硬限制与结算](DESIGN.md#43-硬限制与结算)。

`"wordHits":true` 在本机 Flash 赛事协作配对中为两组开启。普通连续短语没有可见结果时，可返回标明部分词命中的原文片段。详见[普通查询](DESIGN.md#52-原文断言意图与简报)。默认关闭。

同时选择 `"semantic":true` 和 `"wordHits":"scoped"` 后，可另选 `"semanticHints":true`。多版本问题未指定来源且没有直接答案时，两组都可获得[本地候选轨迹](DESIGN.md#52-原文断言意图与简报)，不自动发送归纳请求。

配对和开发题也可选 `"wordHits":"scoped"`，让普通查询在指定记录内按部分词匹配，并在简报较长时为回查保留空间。显式语义回查仍需另开 `semantic`。已选 `pythonKits` 时可另加 `"compactReceipts":true`，精简成功命令给 Solver 的计算字段，保留异常回执与[完整计量](DESIGN.md#45-执行资源申请)。两项默认关闭。

同一类配对或开发计划可单独或组合选择 `"semantic":true` 和 `"organize":true`。前者允许 Solver 显式按含义回查有依据的记录，后者只在压缩或交接会移出遗漏记录时按需整理，还需 `"allowCompaction":true`。两项默认关闭。共用本题限额、期限和串行通道，详见[记忆实验与结算](DESIGN.md#43-硬限制与结算)。

[赛事调试与验收](DESIGN.md#106-专项能力评测)分开计分。`developmentOf` 绑定已结束且实际暴露的原配对计划，可单跑 B。要做同版本开发对照，需同时指定 `paired=true` 和 `developmentOrder="AB"` 或 `"BA"`，每次只选一个已曝光题族，与独立验收分开统计。开发题和新题配对可选 `briefSummary` 来缩短 Pi 摘要。两类新冻结的配对都可选 `finishPair`，在本地到期、最后一笔全额冻结并确认安全结束后，允许同题另一侧首次尝试，随后停批。这些选项都默认关闭。

[跨环境开发配对](DESIGN.md#106-专项能力评测)仅适用于获准迁移的已曝光单张 PNG。受信控制端通过 `scripts/development-export.mjs` 只读核对来源，独立 Linux 环境用 `scripts/development-transfer.mjs` 接收。`developmentProof` 绑定一次新冻结，判据须受保护，结果与原环境分列。普通配对无需这项配置。

启用 `pageFirst` 的本机 Flash 串行赛事计划可选 `"lowEffort":true`。两组预览的 `reasoningEffort` 都应为 `low`，单侧开发只查 B。与 `directSummary` 同开时，关闭思考的摘要不传强度。默认沿用供应商设置。

串行赛事协作配对和开发题可用 `"showTime":"limits"` 查看两组主请求的剩余秒数、输出上限及截断处理，管理与咨询请求同时收到各自的剩余秒数和输出限制。不会放宽额度或期限。

`"showTime":true` 在本机 Flash 静态评测中把剩余求解秒数附到两组主请求的提交状态。`"showAdvice":true` 只在 `collaboration` 配对中向 B 组普通 Solver 请求附带可见且未读的顾问意见。两项相互独立，默认关闭。见[评测条件](DESIGN.md#公开赛事静态题与自主协作对照)。

仅在本机 `Contest-CTF` 的 `collaboration` 配对中可加 `"privateWork":true`。两组均可在本分支 `work/` 写读文件、按版运行脚本和回查索引。整题共用 4 MiB 文件历史、64 个快照。默认禁止跨分支读取和继承。私有工作区默认关闭。见[文件边界](DESIGN.md#84-持久化工作区与文件操作)。

新计划在 `privateWork` 下可另选 `"sharePublished":true`。仅协作组 Solver 能用 `publish_file` 明确发布当前单个文件版本。`published_files` 按版本读或向尚未写入的分支独立复制一个版本。默认关闭，无自动继承。见[工作区约束](DESIGN.md#84-持久化工作区与文件操作)。

[一次独立意见](DESIGN.md#510-分歧与独立纠错)可在串行 Flash 赛事对照中用 `"perspective":true` 选择，默认关闭。与 `pageFirst`、`privateWork`、`showAdvice` 同开，省略 `reviewSec` 和所有管理、分支选项。B 保留一个 Solver，首个仍需继续的回合后可咨询一次只看原题及获准公开文本的顾问。

[双 Solver 轮换](DESIGN.md#67-串行探索独立实验默认关闭)默认关闭。本机 Flash 赛事协作配对或已曝光开发题可在 `pageFirst`、`privateWork` 和 `sharePublished` 同开时选 `"solverRotation":true`（D）或 `"solverRotation":"once"`（E）。省略 `reviewSec`，关闭管理、顾问和单次独立意见，发送间隔至少 6,000 毫秒。两者均在原 900 秒内从第 300 秒起到第 480 秒前尝试换到第二个会话，只有 D 在第 600 秒起到第 780 秒前尝试返回。始终只有一个会话推进。基线没有发布对象和发布工具。冻结条件和比较口径见[赛事对照](DESIGN.md#公开赛事静态题与自主协作对照)。

本机 Flash 赛事协作配对和开发计划可选 `"handoffHints":true`，管理者可见剩余分支名额和可恢复状态，工具说明标明目标编号、恢复和原文访问范围。只影响协作组，默认关闭。见[串行探索](DESIGN.md#67-串行探索独立实验默认关闭)。

同一范围可选 `"waitForAdvice":true`，管理和顾问请求在原期限内[等待空闲名额](DESIGN.md#43-硬限制与结算)。启用 `handoffHints` 和 `showAdvice` 后，还可选 `"passProposal":true`，让管理者[向运行中的 Solver 转达已登记的提议](DESIGN.md#510-分歧与独立纠错)。`"passProposal":"direct"` 还允许一步登记并转达。`"sourcePages":true` 可让协作组按页读取黑板上的长附件。一步转达还可配合 `"signalProgress":true`，由 Solver 明确分享进度，管理者下次唤醒时可见。这些选项默认关闭。

一步转达还可配合 `"signalProgress":"reply"`。只有管理者明确转达问题时，Solver 才可能随问题收到一条简短的可选回复说明。它不会自动分享进度。

在上述一步转达和私有工作区配置中，`"signalProgress":"command"` 让协作组 Solver 自愿在命令上附一条已有进展。管理者下次唤醒时只看到明确分享的文字。

同时使用 `"signalProgress":"command"` 和 `"showTime":"limits"` 时，可在配方中加 `"teamStatus":true`。仅 B 的 Solver 状态说明如何自愿同步进展或求助。不会自动转发私有结果。

串行 Flash 赛事也可选 `"turnSpace":"latest"`。在满足半窗余量的 Pi 切点中，优先只保留最近的完整交换，可与旧材料短页一起用。较早的细节可能需要回查。

在相同串行配置下，`"turnSpace":"half"` 可搭配 `"materialReplayPages":true`，两组对已读长文本采用[首尾短页](DESIGN.md#64-运行策略的边界)。协作组可用 `"waitForAdvice":"measured"` 依据本次已完成回复的用时检查剩余时间。开启 `pageFirst` 与 `showAdvice` 且提交上限为一位数时，还可用 `"advicePages":true` 缩短已分页的旧内容以便交付完整意见。这些选项仅在新计划显式选择时生效。

在 `privateWork` 下可加 `"pythonKits":["misc","scientific"]`，两组须使用相同的[离线 Python 工作区配置](#离线-python-工作区)。构建后用 `CTF_TEST_PYTHON_KITS=1 node --test --test-concurrency=1 --test-name-pattern='native Python environments' dist/test/bench.integration.js` 验证两组实际工具执行。

换机时可用[离线导入器](scripts/contest-snapshot.mjs)核对同一题集。`node scripts/contest-snapshot.mjs list` 打印期望的本地文件名和固定提交的官方原件地址。将所列 20 份原件保存在仅所有者可读写的独立目录，文件权限 0400 或 0600。赛事元数据含本地判题信息，禁止外发给模型。`node scripts/contest-snapshot.mjs verify <目录>` 只读校验。目标目录尚不存在时，`node scripts/contest-snapshot.mjs prepare <目录>` 在项目已有的 `benchmarks/` 下创建快照。两个命令都不联网、不覆盖现有快照，使用锁文件已包含的 YAML 解析器。

补充题集用配方字段 `"contestRevision":"104671dcffc7596978e2c239014d8fa2050adaff807dfb73f6721686a628fb9f"` 选择，仍是 `Contest-CTF`。上述 3 条导入命令都在脚本名后、操作名前加 `--revision` 和同一完整摘要，输入 4 份原件，独立存放到 `benchmarks/contest-static-104671dcff/`，不会替换原清单或重置历史。

UIUCTF 2021 静态操作序列使用完整摘要 `4bbb1de71d14acc17d8a4278e2efdc6d6d893f4f4b254aa4d661d2c28aac0d95`。同上选择和导入这一清单的 2 份原件，目标为 `benchmarks/contest-static-4bbb1de71d/`。只读公开数据，动态计分题不以起始分值标注难度。

CrateCTF 公开静态音频和图片清单的摘要为 `a4fb8c756f37f6ddc4fba75eea8c3aac3c8046689fa55250de568985ab0b3d9a`。用相同方式检查和导入四份原件。目录为 `benchmarks/contest-static-a4fb8c756f/`。题面使用原文，静态清单不提供固定难度结论。

公开题要比较全套串行协作时，使用 `"route":"raccoon"`、`"paired":true` 并按题将 `settings` 全填为 `"collaboration"`。自动配对单 Solver，规划、独立顾问、页面、事实共享和分支只在 B 可用。两组均可显式启用 `"allowCompaction":true`。冻结并预览后按 `nextApproval` 逐项执行。具体限速、名额和测试口径见 [A.32](DESIGN.md#a32-公开赛事新题配对)。

## 合成任务与付费试验准备

[专项试验](DESIGN.md#106-专项能力评测)涵盖 C01 至 C12。[两组真实模型对照](DESIGN.md#a27-自主上下文与串行交接的模型对照)记录了在合成输入上观察到的工具使用、独立回执和费用。下面用四项任务比较有无串行管理，两组均允许 Pi 压缩。两组均使用本地脚本模拟供应商响应，实际运行 Pi、隔离的 Python 命令和独立判题器。无需密钥，不发送给供应商。

```sh
recipe=$(node -p 'JSON.stringify({
  route:"raccoon", allowCompaction:true, templates:["C01","C05","C06","C12"], seed:22, repeats:1,
  capMicros:500000, totalMicros:4000000, maxDurationSec:180,
  expires:Date.now()+1800000, maxRounds:20, maxSubmissions:2,
  base:{options:{management:false, pages:false,
    planning:false, independent:false, solvers:1, requests:1,
    handoffSec:10, reviewSec:300, reviewMicros:300000, storageBytes:2000000},
    cleanRoomRetries:0},
  change:{option:"management",value:true}
})')
id=$(npm run --silent experiment -- develop "$recipe" | node -p 'JSON.parse(require("node:fs").readFileSync(0,"utf8")).id')
npm run --silent experiment -- preview "$id"
npm run --silent experiment -- rehearse "$id"
npm run --silent experiment -- report "$id"
```

先看 `totals.completed`、`totals.valid` 与 `totals.planned`，再看 `pairs` 中的退步和缺测。逐题核对 `trials[].measurements`、`traceReadAccuracy`、`collaboration` 和 `compute`，按用途核对 `arms[].byPurpose`。没有可核对的回读时正确率为 `null`。两组都完成任务时，还要看 `measurements.counts` 中的实际操作。压缩看 `sessions` 的 `attempts`、`summaryRequests`、`committed` 和 `restores`，分别统计触发、发送、成功写入及恢复。分母为 `measuredTrials`，旧记录缺失时不按零次推算。逐题看 `counts.summaryRequests` 和 `counts.successfulCompactions`，管理调用看 `byPurpose`，文件继承看 `inherited`，共享事实看 `shares` 和 `sharedReads`。从未使用某项能力的任务不能说明它提高了完成率。演练的 token 与费用来自固定的模拟用量，不能用来估算模型能力或真实账单。

- 本例用 TOK 计量，`capMicros` 每次最多 500,000 token，`totalMicros` 总计 4,000,000 token，等于单次上限乘模板数、重复数与组数。这里是演练用量。货币路由另按对应原币的百万分之一计量。`expires` 是毫秒时间戳。省略 `maxRounds` 不设置额外轮数上限。省略 `change` 仅保留 A 组。其他可选变量与适用条件见[试验配方](DESIGN.md#试验配方与执行顺序)。
- `npm run experiment -- freeze "$recipe"` 单独冻结保留输入，运行隔离预检，返回一个新的 `id`，零发送。开发计划不能改成付费计划，保留计划不能排练。使用该 ID 重新 `preview` 并核对模型、接收方、输入、硬上限、价格和停止条件。
- **仅在另获实际运行和费用授权后**，`npm run experiment -- run <id> <approval>` 才可用 `report` 返回的 `nextApproval` 执行一个名额。通过标准输入提供对应供应商密钥。每次只认领一项，不自动推进整批。相同审批重放只返回原记录。数据位于本机 `data/experiments/`，请私密保存。
- `report` 中若 `nextApproval` 为空，先检查 `complete`、`revoked` 和 `expired`。未完成时按 `blockedBy` 查对应试验的 `pending`、`heldMicros`、`cleanup` 和 `outcome`。若有 `responseFault`，先核对首次故障的用途、类别、状态码和可用的 `retryAfterSec`。它与整题的停止原因分列。发送或结算不明时保留原账本，不重新冻结来补跑。
- `stop <id>` 持久停止整组。`report <id>` 复算结果。`inspect <id> <approval>` 在结束和回收后展示来源与修订元数据。`cleanup <id> <approval>` 在原进程退出后收尾，不补发或释放未知用量。上述操作均使用 `npm run experiment --` 前缀。

## 记忆机制与验收

Solver 决定下一步。每个任务只有一份证据账本，动态简报和事实–意图黑板都能从账本重建。新计划默认启用[Memory Agent](DESIGN.md#51-memory-agent-的三项职责)的按需独立审校和黑板。没有审校需求就不发审校请求，黑板本身不调用模型。

`"memoryAgent": false` 关闭审校，黑板仍可使用。`"intentView": false` 关闭黑板，普通便签和按需审校仍可使用。模型主动整理与语义回查分别默认关闭。旧计划沿用冻结值，不能用新默认值改写。详见[首版运行约定](DESIGN.md#33-首版运行约定)。

| 能力 | 首版设计 | 离线验收 |
| --- | --- | --- |
| [本地记忆](DESIGN.md#52-原文断言意图与简报) | 默认增量整理，按材料版本回查尝试和未摘录原文。每份简报上限 1,200 token | T45 检查写入顺序与压缩后的进度保留，T46 检查版本和原文回查 |
| [独立审校](DESIGN.md#54-按需审校与四种视图) | 默认启用，按需调用。查询只对实际交付给本分支的合格待核验推论触发审校 | T23、T40 |
| [事实–意图视图](DESIGN.md#55-事实意图视图) | 默认开启。仅 Solver 用 `propose_note` 声明目标和事实依据。视图不派工、不调用模型 | T35 至 T38 |
| [模型主动整理](DESIGN.md#同分支压缩与交接前的主动整理) | 默认关闭。同分支压缩或交接前，只有将被移出的新记录尚未整理且本地简报未覆盖时才可申请 | T47 检查遗漏恢复与零调用对照 |
| [语义回查](DESIGN.md#历史回查) | 默认关闭。由 Solver 通过 `ask_memory` 显式请求，先本地检索，必要时由模型归纳并引用依据 | T48 检查换种问法、冲突和错引 |

T49 检查三项实验的开关、依据失效和分支隔离。T50 检查[两项模型用途](DESIGN.md#两项记忆实验的调用边界)的独立授权、失败回退、取消和对账。模型主动整理与语义回查共用原预算和期限，每个符合条件的动作至多发送一次，不自动重试。

普通事实按实际提交去重，撤销通知须确认可见，原文按来源授权逐版本清理。详见[默认行为与工程风险](DESIGN.md#126-五项默认行为与工程风险)及[阶段 3 的记忆对照](DESIGN.md#a10-记忆整理与历史回查的依据)。

## 运行与评测边界

| 目标行为 | [离线验收用例](DESIGN.md#122-离线验收清单) |
| --- | --- |
| [派生产物外发](DESIGN.md#81-网络与数据外发授权)按可读来源取授权交集。无法确定来源范围时禁止外发 | P1、T25 |
| [主请求](DESIGN.md#43-硬限制与结算)在原期限内等待临时预留释放。确认不足与待对账占用分开处理 | P1、T07 |
| [首轮内联材料](DESIGN.md#52-原文断言意图与简报)可直接引用实际下发且获准留存的原文，按版本、字段和字节范围复查 | T03、T30 |
| [请求停止与判定](DESIGN.md#63-如何确定一次任务的结果)分别记录。初始配置缺口与运行中窗口耗尽分开统计。后续模型故障不缩短已提交候选的判定期限 | T28、T42 |
| [新题资格](DESIGN.md#102-从材料到冻结计划)在首发前跨计划按题族复查，同一比较计划预登记的两版和重复共用资格 | T31 |

## 本地验证

使用 Node.js 26 和 npm。首次安装依赖需要访问 npm 或使用已完整缓存的锁定依赖。离线验证和全部预览无需模型密钥。材料读取和系统隔离测试需要本机的 `/usr/bin/python3`，macOS 使用 Seatbelt，Linux x86-64 使用非 setuid 的 bubblewrap。隔离不可用时拒绝该工具，禁止降级成普通子进程。

```sh
npm ci --ignore-scripts
npm run typecheck
npm test
npm run test:pi
npm run test:isolation
```

- `npm run typecheck` 先按 NodeNext 严格检查项目代码，再以 Node16 模块规则和 JSON 模块解析检查项目与依赖声明。Pi 1.10.0 的提供商声明直接导入 JSON，TypeScript 6 的 NodeNext 规则会要求声明中缺少的导入属性。构建保持 NodeNext。
- `npm run build` 将源码与测试编译到 `dist/`。`npm test` 运行当前源码里的单元、业务和调用层测试，含真实 Pi 调用、假时钟、SQLite 并发和进程强杀用例。
- `npm run test:pi` 用锁定的 Pi 循环和假模型跑完整单题、记忆、恢复、批次及演练。`npm run test:isolation` 单独运行当前平台的正反例和回收探针，涉及随机本机监听端口。本轮 macOS Seatbelt 和 Linux 非 setuid bubblewrap 各通过 64/64 项。范围与限制见[合成回归](DESIGN.md#a26-合成试验与运行边界复验)和[本轮双平台验证](DESIGN.md#a30-本机-flash-与-pi-压缩)。

### 预览与单题

```sh
npm run preview
npm run preview -- '{"intentView":false}'
npm run preview -- '{"maxRounds":60,"autoSwarm":true}'
npm run demo
npm run demo -- inline
npm run demo -- evidence '{"memoryAgent":false}'
npm run demo -- clean-room '{"maxRounds":1}'
```

- `preview` 列出配置来源、缺失授权及合成笔记的安装摘要、工具、首笔预留和生效上限。预览不会创建任务、发出模型请求或签发权限。第二个例子关闭黑板，第三个例子展示显式硬限制与并行冲突。省略 `maxRounds` 时，第 60 轮只提醒。
- `demo` 默认依次运行 `accepted`、`no-candidate`、`timeout`，分别观察模拟通过、正常未解和无可确认回执。也可单选 `rejected`、`retry-candidate`、`cancel`、`solve-deadline`、`inline`、`evidence`、`clean-room`。其中 `inline` 验证首轮引文，`evidence` 实际调用隔离的材料读取工具并按需独立审校。
- 单项演示可用第二个 JSON 参数传入与预览相同的求解设置。意图视图、模型主动整理和语义回查分别为 `intentView`、`organize`、`semantic`。开关不会创造相应的使用需求。临时问答、资料快照和控制入口需要程序侧的单独授权，不能由单题 JSON 直接启用。

### 批次、只读报告和试跑准入

```sh
npm run batch
npm run batch -- shared
npm run pilot
npm run pilot -- rehearse 2
```

- 批次演示显式登记两道合成题、两版、各两次重复。`baseline` 显式关闭黑板，`intent` 显式开启，两组都保留按需审校。默认比较等单题上限的首试通过率。`shared` 为每版单独分配 400 万模拟微美元，比较解出的唯一题数。首笔预留不足时不启动，原分母保留。两版使用同一批次内的虚构题族资格。
- `pilot` 只列缺失的真实运行条件。`pilot -- rehearse 1` 和 `pilot -- rehearse 2` 使用合成账单逐笔核对请求、回执、终态与回收，异常立即停止后续项。该试跑入口未开放付费批次。
- 每次演示创建独立的 `data/offline-*/`。使用输出中 `database` 的完整路径运行 `npm run report -- <database>` 或 `npm run batch -- report <database>`。单题的 `npm run evidence -- <evidence>` 读取获准的证据库复查引文。批次可用 `npm run --silent dashboard -- <database> [planId] > report.html` 生成无外部资源的静态页面。其他命令加 `--silent` 可直接读取 JSON。不要提交数据库和生成物。
- 题族占用、授权与账单以同一 SQLite 库为事务边界。跨计划比较时，按[批次示例](src/offline/batch.ts)复用同一试验库。先用 [Batch](src/batch/store.ts) 冻结，再由 [startSyntheticPlan](src/offline/authorization.ts) 按整批额度批准启动，在其回调里调用 [runNote](src/offline/run.ts)。直接认领计划行没有启动权限。额外用途须在启动时明确列出。换演示目录不会带入旧库记录，不能据此重新认定新题资格。
- 盲测揭晓前只有健康信息。揭晓后可查看各用途的用量、分阶段耗时、拒绝引文、撤销、待审、隔离及未释放资源计数。人工提示和手动净室进入辅助组，原计划保留缺测。审计详情仅供获准读者复查。

### 供应商与单题练习

先冻结通用配置，再选一道公开题。下面以本机 Flash、全题最多 200 万 token 为例。将 `<dir>` 替换为相对 `benchmarks/` 的单题目录，`<id>` 使用第一步返回的 `id`，`<approval>` 使用第二步的审批摘要。前两步不调用模型。**第三步会向指定供应商发送数据并产生费用，仅限已获授权的计划。**

```text
npm run provider -- freeze raccoon 2000000 --allow-compaction
npm run provider -- preview raccoon --public <dir> 2000000 <id> --allow-compaction
npm run provider -- run raccoon <approval> --public <dir> 2000000 <id> --allow-compaction
```

1. `freeze` 在选题前运行执行主机的隔离探针，记录版本、路由、预算、工具、隔离和记忆策略。每份策略只允许绑定一题。冻结不授予支出权限。
2. `preview` 只读核对公开清单、材料摘要和冻结策略，不绑定选题。检查接收方、工具、计量单位、首笔预留和期限。单独执行 `npm run provider -- preview raccoon` 只预览合成单轮协议检查。
3. `run` 复查计划及审批摘要，在发送前绑定唯一选题。绑定后不得更换题目。按提示从标准输入提供服务专用密钥，禁止放入命令行、配置文件或仓库。缺少可信用量时保留占用，不自动重发。

如需收窄授权，为上述三步传入相同的 `--egress='{"mode":"prompt-only"}'`，仅发送题面和必要协议元数据。模型只运行一轮，仅提供提交工具。提交次数上限仍由 `--max-submissions` 单独指定。按附件内容授权用 `{"mode":"task","attachments":["<SHA-256>"]}`。也可约束 `recipient`、`expires` 和 `deny`。详见[外发范围](DESIGN.md#81-网络与数据外发授权)。

查看已认领命令用 `npm run provider -- status <approval>`，撤权用 `revoke <approval>`。原进程退出后用 `cleanup <approval>` 回收，再用 `inspect <approval>` 查证据元数据。重放相同命令只读原记录。普通离线任务及已揭晓批次使用 `npm run evidence -- inspect <evaluation.sqlite> <trialId>`。

[公开单题](DESIGN.md#公开单题与供应商检查)允许无附件或单个不超过 4 MiB 的附件。`run_command` 在[离线工作区](DESIGN.md#83-两个平台的隔离能力与限制)直接执行获准命令或 Solver 编写的 Python 程序，原始附件只读。默认无 Shell、联网、子进程和跨调用文件。仅[Linux 研究环境](#linux-研究环境)提供受控管道和命令内私有服务。隔离无法验证时停止，禁止退回宿主执行。

**[可选协作计划](DESIGN.md#36-协作计划的预览与冻结)**　`raccoon`、`flash`、`luna`、`luna-responses` 和 `sol` 单题入口可显式传入 `--team`。下面只演示冻结和预览，示例参数不构成付费授权。先冻结，再指定公开材料目录和冻结 ID。

```sh
team='{"options":{"management":true,"pages":true,"planning":true,"independent":true,"solvers":1,"requests":2,"handoffSec":10,"reviewSec":300,"reviewMicros":300000,"storageBytes":2000000,"inheritWork":true},"cleanRoomRetries":1}'
npm run provider -- freeze raccoon 2000000 --allow-compaction --team="$team" --max-submissions=2
npm run provider -- preview raccoon --public "$dir" 2000000 "$id" --allow-compaction --team="$team" --max-submissions=2
```

预览中的 `team.roles` 列出每个角色的接收方和可用工具，`team.account` 为全题共享的额度。各角色在同一模型的隔离会话中工作。获准执行时，`run` 须带上相同的选项及预览摘要。协作与 `--study`、输出展示实验和批次入口互斥。

省略 `inheritWork` 且未选择 [Python](#离线-python-工作区) 或 [Linux 研究环境](#linux-研究环境)时不开放文件工具。分支私有模式与 `inheritWork` 互斥。开启 `inheritWork` 时，管理者可通过 `arrange` 的 `start` 选择[已发布的快照或其中的版本](DESIGN.md#84-持久化工作区与文件操作)。每个副本独立写入，净室无旧文件。查看 `collaboration`、`byPurpose`、`rooms` 和 `heldMicros` 核对接续、各用途开销、净室次数和待对账占用。

其余选项均默认关闭。`options.shareFacts=true` 开放按修订显式共享事实和核对引文。`options.maxBranches=3` 允许单 Solver 在总共三个分支内保存检查点、探索与返回。`options.showResumption=true` 允许主会话或管理会话恢复后首笔请求附带一次角色与恢复状态，余额或空间不足时省略。这三项都需要 `management`。在 `inheritWork` 下可再指定 `options.compute`，例如 `{"cpuSeconds":1,"memoryBytes":33554432,"maxCpuSeconds":2,"maxMemoryBytes":67108864,"totalCpuSeconds":5}`。这会冻结轻量环境，允许在原执行上限内逐次申请资源，所有分支共用累计 CPU 时间。

**[正式提交次数](DESIGN.md#71-候选去重与判定更新)**　公开单题的 `freeze`、`preview` 和 `run` 可一致指定 `--max-submissions=2` 等非负整数。省略时不设次数限制。指定后每轮主请求可见上限、剩余次数和待确认数，无需开启 `status`。判错或待确认仍占一次，重复不另扣，零次仍可探索。净室和恢复共用同一试验的次数。

**[持续求解与记忆实验](DESIGN.md#持续求解与记忆的分项实验)**　以下选项均默认关闭。公开单题的 `freeze`、`preview` 和 `run` 使用相同的 `--study=选项`。单变量对照一次选一项，逗号组合只用于兼容性验证。旧冻结不可追加开关，选项不授权发送或付费。

| 选项 | 用途 |
| --- | --- |
| `status` | 主请求附带一次性资源与判题状态。预览的 `statusTemplate` 为起始上界，`observations[].solverStatus` 为当次预留前的快照。不会强制续跑 |
| `diagnostics` | 本地结果的 `diagnostics.final`、`queries` 记录脱敏公开答复、查询条件、命中与省略、来源区间、后续交付轮次。此诊断视图的正文仅随本次受控结果返回，独立的本地 JSONL 仍按上文留存。计量账本只记结构化元数据。见[运行视图](DESIGN.md#111-项目入口与运行视图) |
| `brief` | 对多行结果生成有引文的首中尾观察，保留原有简报预算和精读能力 |
| `recall` | 宽泛关键词查询优先交付当前直接历史缺少的片段。指定版本、材料、主题或 ID 的精查不变。见[记忆实验边界](DESIGN.md#57-现有记忆机制的缺口与处理) |
| `drafts` | 启用[候选暂存](DESIGN.md#候选暂存实验)。`ctf_draft` 可暂存、列举、读取脱敏说明、比较或丢弃。仅 `ctf_submit` 正式提交，仍可直接提交。暂存可跨上下文裁剪，净室和重启后失效 |

**本机合成记忆检查**　只在 `raccoon` 单题、材料 `source="synthetic"` 时，三步统一指定 `--study=semantic` 验证显式语义回查，或 `--study=organize --allow-compaction` 验证压缩前的遗漏整理。检查预览的 `collection="synthetic-memory"`、`memoryStudy.purposes` 和接收方。两者默认关闭，不能与 `--team`、真实公开材料或基准配对组合。每个合格动作最多新增一次调用，共用原额度，不重试。见[调用条件与引文核对](DESIGN.md#两项记忆实验的调用边界)。

**大输出回读**　公开练习保留 65,536 字节的命令输出上限。最近一轮仍超窗时，[工具结果节选](DESIGN.md#64-运行策略的边界)保留首尾和省略区间。遇到 `partial=true`，可用原 `traceId`、`version`、`field=result` 和 UTF-8 字节范围 `[start,end)` 调用 `read_trace`，每次至多 2,000 字节。本分支的命令与材料结果可省略 `quote`。引文使用实际返回的边界和原文。执行超限已经丢弃的字节无法回读。详见[记忆工具边界](DESIGN.md#51-memory-agent-的三项职责)和[大输出与合成长任务复验](DESIGN.md#a15-大输出与合成长任务复验)。

**本地结构化展示实验（默认关闭）**　公开练习的冻结、预览、运行命令须一致地在末尾加 `--structured-output` 才能启用。超窗时先尝试折叠重复行或字符，保留原始位置、重复次数和差异片段。仍超窗时按整轮压缩，必要时展示首中尾样本，可按原版本回读。选项改变冻结与审批摘要，无额外模型请求。参见[离线对照及遗漏案例](DESIGN.md#a16-本地结构化展示对照)。

分项对照可将上述选项替换为 `--structured-output=runs`（只折叠连续行和字符）、`--structured-output=blocks`（再尝试重复块）、`--structured-output=regions`（再加入分区样本与变化位置）或 `--structured-output=early`（把分区取样提前到移出历史之前）。一次只选一档。详见[分档定义](DESIGN.md#64-运行策略的边界)及[合成对照](DESIGN.md#a17-工具输出分档对照)。

主求解和按需审校共用原费用与期限。公开题不预分每轮额度，不设额外轮数或总 token 上限。`protocolOk` 表示请求、计量与回收核对通过，`candidateAccepted` 表示本地独立签名判题接受候选。两者都不能证明线上平台通过。逐笔使用量见 `billing`，费用上界与实际账单分开报告。

公开练习的题族暴露与计量记录保存在 `data/practice.sqlite`，可用 `npm run report -- data/practice.sqlite` 只读复查。冻结策略保存在 `data/provider-policies/`，各次运行的证据库位于 `data/check-<approval>/`。按受保护数据保管，不要提交仓库。

[A.12](DESIGN.md#a12-公开文本单题与供应商检查)保留较早的专用文本工具实验与个人中转站记录。旧审批不沿用，旧成绩不计入本轮。

### 单题轨迹报告

已有同一次公开练习的 `preview.json`、`first-request.json`、`result.json` 和 `timeline.json` 时，可在本地生成静态 HTML。请将 `<dir>` 替换为有权读取的导出目录，输出放在受保护的本地目录中。

```sh
(umask 077 && npm run --silent trace-report -- <dir> > report.html)
```

报告核对首轮摘要和逐笔费用，分列上下文、工具、简报、审校、故障与待对账占用。当前格式每条时间线最多关联一次命令，账目须已完整结算或全额待对账。无需打开证据库或连接供应商。不要提交原始导出与报告。详见[轨迹报告边界](DESIGN.md#111-项目入口与运行视图)和[公开单题实测](DESIGN.md#a14-通用工具公开单题与长响应复核)。

新预览和冻结策略包含 [SSE 接收边界](DESIGN.md#43-硬限制与结算)。单事件上限 1 MiB，整条流 16 MiB。读取异常、响应超限、协议错误与计量缺失分别记录。旧记录不自动重新分类。

出现 `fault=protocol` 时，查看响应记录的 `protocol.stage`、`protocol.code` 和终态与 Pi 的调用计数，再核对同次请求的 `billing`。未交付的终态工具声明不计作实际提交或净室申请。参见[脱敏校验项](src/provider/protocol.ts)和[黑盒对照与离线验证](DESIGN.md#a23-黑盒状态对照与协议诊断)。

### 可选控制

- 在 `runNote` 的执行回调中通过 [liveDispatcher](src/batch/control.ts) 接入 `Controls`，为操作者和批准者分别配置身份与目标。人工停止始终可用。手动净室仅在 `onBoundary` 的工具回合结束处接收，须单独批准当前执行代次。见[手动切换示例](test/manual-room.integration.ts)。
- [Commander](src/batch/views.ts) 须在计划中启用，并单独配置审批模式。支持询问状态、启动、暂停、恢复、取消和审校，实际可执行范围取决于连接的控制入口。申请冲突审校还须传入当前证据编号、修订和执行代次。见[控制面示例](test/views.integration.ts)及[授权边界](DESIGN.md#113-单次审批与范围授权)。
- [只读参考库](src/runtime/reference.ts) 需要单独获准的快照与版本。运行期间不从互联网检索或更新资料。

## 阅读入口

[DESIGN.md](DESIGN.md) 是唯一的产品与系统规格。正文说明目标行为、权限和验收要求，附录保留历史实测及设计依据。

- [产品范围](DESIGN.md#1-产品目标与范围)和[单题示例](DESIGN.md#32-单题示例)
- [架构分工](DESIGN.md#2-运行时分层与协作)、[首版默认值](DESIGN.md#33-首版运行约定)和[动态预算](DESIGN.md#42-动态预算)
- [记忆与证据](DESIGN.md#5-记忆与证据)、[独立判题](DESIGN.md#7-独立判题)、[评测口径](DESIGN.md#10-题源与评测)
- [运行与恢复](DESIGN.md#6-运行与恢复)、[隔离与资源回收](DESIGN.md#8-隔离与资源回收)、[离线验收 T01 至 T50](DESIGN.md#122-离线验收清单)和[设计变更记录](DESIGN.md#125-本次设计变更记录)

[AGENTS.md](AGENTS.md) 规定如何维护仓库，不补充产品需求。

## 本地归档

旧源码位于项目根目录下的 `archive/ClapTheFlag-r44-20261215-c950492/`。其中 `ClapTheFlag.tar.gz` 是主项目快照，`cyber-arena-harness.tar.gz` 是独立副本，`ClapTheFlag-main.bundle` 保存当时的 main 分支历史。校验和恢复步骤见归档内的 `README.md`。

`archive/` 仅保存在本机，Git 会忽略它。清理被忽略的文件前请先保护归档、本地配置、运行数据和基准材料。
