## 工作流

所有工作按以下顺序推进：

1. 修改代码、配置、文档或 workflow。
2. 查看 `git diff` 确认变更内容。
3. 提交并推送到 GitHub。
4. 触发 GitHub Actions，并进行一次非阻塞状态查询。
5. CI 仍为 `queued` 或 `in_progress` 时记录 run ID 和 URL，但继续完成当前切片或下一个不依赖该结果的工作，不等待、不循环轮询。
6. CI 明确失败时暂停新增功能，只读取失败 job/step 的日志并优先修复。
7. 反复推送，直到 CI/CD 通过。

禁止用本地测试结果替代 GitHub Actions 结果。

更新日志：

- 用户可见的改动（`crates/`、`apps/`、`third_party/` 下的代码）在 `changelog.d/` 新增一个片段文件 `<PR 编号>.<category>.md`，不得直接编辑 `CHANGELOG.md` 的 Unreleased 小节；格式、检查与发布时编译见 [changelog.d/README.md](changelog.d/README.md)。

本机只负责代码和文档编写；测试、构建、编译、打包和发布验证必须在 GitHub Actions 中运行。

- 模块边界、对外接口、允许依赖和评审责任见 [docs/MAINTAINERS.md](docs/MAINTAINERS.md)，兼容与过渡代码及其移除条件见 [docs/compat-register.md](docs/compat-register.md)；新增模块或兼容代码须在同一个 PR 里更新这两个文件。
- 代码规模与临时代码（`.github/code-limits.toml`，`policy-fast` 检查）：手写源文件不超过 1500 行，超出的既有文件只能登记为只减不增的例外；`TODO`、`FIXME`、`HACK`、`XXX` 一律写成 `TODO(<负责人>, <移除条件>)`，如 `// TODO(kalijerry, remove after 1.0.0): ...`，与 `docs/compat-register.md` 互补；改动触及的函数超过 80 行或 20 个分支会收到 `check-function-size.py` 的警告（仅提示，请拆分）；构建产物（OpenWrt 软件包、静态程序）体积受 `.github/artifact-budget.toml` 约束，超预算或比最新发布版增长超过 10% 即失败，提高预算须在同一 PR 的预算文件中写明 `raise_reason`（OpenWrt 设备最小闪存 32 MB）；新增直接第三方依赖须在 `docs/dependency-register.md` 加一行（许可证与理由）；模块间依赖须先在 `docs/MAINTAINERS.md` 的「允许依赖」列登记。

## 合并队列

- `main` 使用 GitHub 合并队列。pull request 和合并队列（`merge_group`）只跑 Linux、Windows 与快速检查，不跑任何 macOS 任务（workspace-smoke / go-build-test / rust-build-test 的 macOS 项、mesh-node-desktop 的 macOS 项、script-runtime-jsc、ios-runtime-static-libs）。
- macOS 只在夜间运行（`ci.yml` 的 `workflow_dispatch`，输入 `nightly=true`，在 `main` 上由外部定时任务每天伦敦时间 04:00 触发；`ci.yml` 不使用 GitHub `schedule`，因为它会晚点 11–19 小时导致 macOS 在白天运行；完整矩阵；手动触发命令：`gh api repos/AnixOps/AnixOps-core/actions/workflows/ci.yml/dispatches -X POST -f ref=main -f 'inputs[nightly]=true'`）和发版验证（tag、`release/*` 推送、`main` 或 `release/*` 上的手动触发）运行；PR、合并队列、普通 `main` push 和其他分支的手动触发一律不跑，也没有标签可以打开它。
- 夜间 macOS 失败会自动开 issue（标签 `nightly-macos-failure`，列出运行和自上次全绿夜间运行以来合入的 PR），下一次夜间全绿自动关闭；当天修根因，不要重跑掩盖。
- 发布门禁仍要求同一提交上有完整的手动运行（不是夜间运行：夜间运行跳过 Extended checks，门禁按运行名 `CI nightly` 拒绝它）且 macOS 全绿（`main` 或维护分支上的手动运行，或维护分支的 push）；合并队列、`main` push 和夜间运行都没有 macOS，不能当作发版证据。
- 线程在 PR 其余检查全绿后用自动合并（auto-merge）把 PR 放入队列，不再直接合并；队列里的 PR 失败会被移出队列，修好后重新入队。
- 队列已验证的同一提交推送到 `main` 后，Linux 和 Windows 照常构建、写入缓存；仅当同一次队列运行有逐项成功记录时，才复用三个不写缓存的协议分片、nftables、Linux 和 Windows 设备与安装测试。证据缺失时重跑。tag、`release/*` 分支和手动触发不复用队列结果。

## 持续执行与停止条件

代理必须持续工作到当前功能切片完成，不能把进度说明当作任务结果。

以下情况不是停止条件：

- 已开始读取或审阅相关源码。
- 已确认现有基础或定位到实现缺口。
- 当前切片尚未完成。
- 工作区已有未提交的本切片改动。
- GitHub Actions 为 `queued` 或 `in_progress`。
- 暂时没有新的 CI 状态证据。
- 下一步仍可由当前目标、TODO、ROADMAP 或已确定优先级推导。

出现上述情况时，代理必须继续编辑、静态检查并完成当前切片，不得只回复“已开始”“尚未完成”“等待 CI”或重复相同的 `pending_ci` 状态。目标文件没有变化时不得反复完整读取。

只有以下情况允许暂停并请求人工输入：

- 缺少仓库、推送、workflow、签名、密钥或外部服务权限。
- 继续操作会覆盖来源不明的用户修改。
- 第三方许可或安全边界要求维护者作出无法安全推导的选择。
- GitHub Actions 已明确失败，但失败日志无法获取或证据不足以安全修复。
- 任务存在多个互斥方向，且 README、ROADMAP、TODO、已有合同和用户已给出的优先级都无法确定顺序。
- 当前目标已经完成。

当前切片已经由用户或上级任务指定时，不得再次以“需要明确优先级”为由停止。实现过程中发现缺口时，应在既定安全边界内补齐实现、入口、合同测试和必要文档，而不是仅报告缺口。

每个功能切片应形成一个可独立评审和回滚的纵向提交，通常同时包含实现、用户入口、关键合同测试、错误与脱敏处理以及必要文档。不得把已知需要的入口、测试和文档机械拆成多个微提交。

CI 异步交接信息只作为附带状态，不得替代开发结果：

```text
commit_sha: <sha>
workflow_run_id: <id>
workflow_run_url: <url>
ci_status: queued|in_progress|success|failure
