# Claude Instructions

本项目的统一代理规范见 [AGENT.md](AGENT.md)。

Claude 或其他 AI 编码助手在本仓库工作时必须遵守：

- 只在本机编辑代码、文档和 workflow。
- 不在本机执行测试、构建、编译、打包或发布。
- 通过 GitHub Actions 触发和观察所有验证结果。
- 将无法自动完成的事项记录到 `docs/manual-intervention.md`。
- 推送后只对当前 commit 的 run 做一次、最多两次非阻塞查询；不得使用 `gh run watch`、无限循环或长时间轮询。
- `queued`/`in_progress` 时记录 commit SHA、workflow、run ID、run URL 和状态；`pending_ci` 只是状态记录，不是停止条件，不等待、不轮询、不重复读取未变化文件，继续不依赖 CI 的后续工作。
- 失败时只读取失败 job/step 日志；只有对应 run `completed` 且 `success` 时才能声称 CI 通过。
- 用户可见的改动（`crates/`、`apps/`、`third_party/` 下的代码）在 `changelog.d/` 新增一个片段文件 `<PR 编号>.<category>.md`，不得直接编辑 `CHANGELOG.md` 的 Unreleased 小节；格式、检查与发布时编译见 [changelog.d/README.md](changelog.d/README.md)。
- 模块边界、对外接口、允许依赖和评审责任见 [docs/MAINTAINERS.md](docs/MAINTAINERS.md)，兼容与过渡代码及其移除条件见 [docs/compat-register.md](docs/compat-register.md)；新增模块或兼容代码须在同一个 PR 里更新这两个文件。
- 代码规模与临时代码（`.github/code-limits.toml`，`policy-fast` 检查）：手写源文件不超过 1500 行，超出的既有文件只能登记为只减不增的例外；`TODO`、`FIXME`、`HACK`、`XXX` 一律写成 `TODO(<负责人>, <移除条件>)`，如 `// TODO(kalijerry, remove after 1.0.0): ...`，与 `docs/compat-register.md` 互补；改动触及的函数超过 80 行或 20 个分支会收到 `check-function-size.py` 的警告（仅提示，请拆分）；构建产物（OpenWrt 软件包、静态程序）体积受 `.github/artifact-budget.toml` 约束，超预算或比最新发布版增长超过 10% 即失败，提高预算须在同一 PR 的预算文件中写明 `raise_reason`（OpenWrt 设备最小闪存 32 MB）；新增直接第三方依赖须在 `docs/dependency-register.md` 加一行（许可证与理由）；模块间依赖须先在 `docs/MAINTAINERS.md` 的「允许依赖」列登记。

CI 根据本次提交的修改范围选择验证任务：纯文档不构建所有平台，Linux 专属修改只运行 Linux 验证，Windows 专属修改只运行 Windows 验证，共享代码或 workflow 变化运行完整矩阵。tag 发布和手动触发始终运行完整验证。启用合并队列后，pull request 只跑快速检查，所有 macOS 任务推迟到合并队列（`merge_group`）运行；见下文「合并队列」。

`pending_ci` 只是状态记录，不是停止条件。`queued`/`in_progress` 时不等待、不轮询、不重复读取未变化文件或重复输出状态，继续不依赖该 run 的后续工作；只有明确 `failure` 才暂停新增功能并读取失败 job/step 日志。

## 合并队列

- `main` 使用 GitHub 合并队列。pull request 只跑快速检查，不占用 macOS runner（macOS 任务：workspace-smoke / go-build-test / rust-build-test 的 macOS 项、mesh-node-desktop 的 macOS 项、script-runtime-jsc、ios-runtime-static-libs）；这些任务在合并队列（`merge_group` 事件）里和其余任务一起完整运行，通过后提交才会进入 `main`。
- 线程在 PR 其余检查全绿后用自动合并（auto-merge）把 PR 放入队列，不再直接合并。
- 需要提前看 macOS 结果时，给 PR 加 `ci:apple` 标签并重新运行 CI，macOS 任务就在 PR 上运行。
- 叠放 PR（base 是另一个 PR 的工作分支：不是 `release/*`、没有规则集规则也没有分支保护）同样推迟 macOS，因为它的提交只能经指向 `main` 的 PR 和合并队列进入 `main`；base 为 `release/*` 或受保护分支、或查询失败时照常在 PR 上运行。
- 队列里的 PR 失败会被移出队列；修好后重新入队。
- 队列已验证的提交推送到 `main` 后，push 触发的 CI 照常运行 Linux 和 Windows 任务（它们写 `main` 的构建缓存，供所有 PR 恢复），只跳过 macOS 任务（`CI summary` 里记为“verified in merge queue run N”）；tag、`release/*` 分支和手动触发仍运行完整验证。
- 因此 macOS 缓存不再由 push 刷新：CI 每天 02:47 UTC 在 `main` 上以 `schedule` 运行一次完整矩阵（含 macOS，不推迟、不引用队列）刷新所有缓存；发布门禁不接受 `schedule` 的 run。
- 加 `ci:apple` 标签后需再推送或重新运行 CI 才会生效（标签是运行时实时读取的）。
- 合并队列未启用（`main` 规则集没有 `merge_queue` 规则）或查询失败时，CI 与以前完全一致，macOS 任务照常在 PR 上运行。
