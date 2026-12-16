# ClapTheFlag

面向已授权、隔离的 Jeopardy CTF 任务与可复现实验。解题结果由独立判题回执确认。证据、记忆修订、试验条件和实际开销均可追溯。

**已完成阶段三的离线证据账本与独立审校验证。** Saturn 加载独立的 `claptheflag@1`，用合成笔记验证候选提交、独立模拟判定、证据账本、引文核验、动态简报与模拟独立审校。真实运行仍被阻止。工作区隔离、全路径动态预算、恢复与批量评测尚未交付。基于 Pi 的 r44 已归档。

## 本地验证

使用 Node.js 26 和 npm。在仓库根目录运行以下命令。首次安装依赖需要访问 npm，验证本身只使用本机资源。

```sh
npm ci
npm run preview
npm run preview -- '{"maxRounds":60,"autoSwarm":true}'
npm run demo
npm run demo -- evidence
npm run typecheck
npm test
npm run test:host
```

- `preview` 只解析预览选项。第二个例子会同时显示显式硬限制和 Swarm 冲突。省略 `maxRounds` 时，第 60 轮只提醒。预览不会启动 Host 或调用模型。
- `npm run demo` 依次运行同一份会议室笔记的三种情形，预期为模拟通过、正常未解、判题异常。三次的 `realPasses` 均为 0。只跑单项可用 `npm run demo -- accepted`，也可选择 `no-candidate`、`timeout`、`rejected`、`cancel` 或 `solve-deadline`。
- `npm run demo -- evidence` 运行会议室笔记的证据账本与模拟独立审校场景（不在默认三项中），预期为模拟通过（`realPasses` 为 0），在同一临时目录同时生成 `evaluation.sqlite` 与 `evidence.sqlite`。
- 每次演示创建独立的 `data/offline-*/evaluation.sqlite`。将输出中 `database` 的完整路径传给 `npm run report -- <数据库路径>` 可只读重建普通报告；将 `evidence` 的完整路径传给 `npm run evidence -- <证据库路径>` 可只读核验全部引文并重建审计简报，均不启动 Host，且不输出候选明文与受保护判定字段。加 `--silent` 可直接获取 JSON，例如 `npm run --silent demo`。两类数据库均含受保护记录，仅供本地核对。
- `npm test` 构建 Mode 并运行单元测试。`npm run test:host` 与演示使用真实 Host、临时配置和独立工作区。假模型只监听 `127.0.0.1`，需允许本地监听和进程间通信。macOS 使用系统 Python 3 提供文件锁，Linux 需要 util-linux 的 `flock`。
- `npm run build` 检查插件依赖边界并生成 `dist/claptheflag/`（9 个文件）。本地命令为 `/ctf-preview`。默认模型工具只有只读的 `ctf_status`；单题演示的临时配置仅开放本机 `ctf_submit`，证据与审校演示的临时配置另开启只读的 `ctf_material`、`ask_memory`、`read_trace`、提议工具 `propose_note` 与可选简报背景段。状态和取消走 Saturn 的公开协议，验证不改动个人 Saturn 配置。

详见[阶段三证据与审校实测](DESIGN.md#a7-阶段三证据与审校实测)、[阶段二单题验收](DESIGN.md#a6-阶段二单题实测)与[阶段一宿主能力核对](DESIGN.md#a5-阶段一宿主实测)。

## 阅读入口

[DESIGN.md](DESIGN.md) 是唯一的产品与系统规格，可以直接交给首次参与的读者。正文说明预期行为，附录记录宿主适配证据。

- [产品范围](DESIGN.md#1-产品目标与范围)和[单题示例](DESIGN.md#32-单题示例)
- [架构分工](DESIGN.md#2-运行时与-mode-的职责)、[首版默认值](DESIGN.md#33-首版运行约定)和[动态预算](DESIGN.md#42-动态预算)
- [记忆与证据](DESIGN.md#5-记忆与证据)、[独立判题](DESIGN.md#7-独立判题)、[评测口径](DESIGN.md#10-题源与评测)和[验收清单](DESIGN.md#122-离线验收清单)

[AGENTS.md](AGENTS.md) 规定如何维护仓库，不补充产品需求。

## 本地归档

旧源码位于项目根目录下的 `archive/ClapTheFlag-r44-20261215-c950492/`。其中 `ClapTheFlag.tar.gz` 是主项目快照，`cyber-arena-harness.tar.gz` 是独立副本，`ClapTheFlag-main.bundle` 保存当时的 main 分支历史。校验和恢复步骤见归档内的 `README.md`。

`archive/` 仅保存在本机，Git 会忽略它。清理被忽略的文件前请先保护归档、本地配置、运行数据和基准材料。
