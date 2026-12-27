# CI/CD Policy

## 总原则

本仓库采用 GitHub Actions 作为唯一的测试、构建、编译、打包和发布验证环境。

- 本地只负责：编写代码与文档、修改配置、查看差异、提交和推送、触发和观察 GitHub Actions。
- 本地不承担：单元/集成测试、编译、打包、发布或任何形式的构建验证。
- `Cargo.lock` 必须随源码受版本控制；CI、依赖审计与 tag 发布均使用 `--locked`，发布工作流不得临时生成或改写依赖图。
- cargo-fuzz 工作区（`crates/*/fuzz/`）各有自己的 `Cargo.lock`，同样受版本控制、以 `--locked` 构建，且与根 `Cargo.lock` 保持一致：与根锁共有的 crates.io/git 包版本必须相同，并记录路径 crate 当前的 workspace 版本与依赖集合。PR 上由 `rust-security-audit` 的 `python3 .github/scripts/fuzz_lockfiles.py check` 核对并逐个 `cargo audit -f`；根锁、workspace 版本或相关 crate 依赖变化后，运行 `python3 .github/scripts/fuzz_lockfiles.py sync`（或 `refresh-cargo-lock` 工作流，它会同时产出这些锁文件）刷新。只有 fuzz 工作区用到的包（`libfuzzer-sys`、`arbitrary` 等）`sync` 默认保持原版本，加 `--update-fuzz-only` 或用 `refresh-cargo-lock` 的 `full` 策略才升级；若根锁也引入了同名包，fuzz 锁须用同一版本。

## Workflow 分工

### CI

`.github/workflows/ci.yml` 是主验证入口。

#### Fast CI、Full CI 与路径门控

整体验证分为 Fast CI、Full CI 和下文独立的 Release CI；`ci.yml` 保留顶层 `CI summary`
作为稳定的最终门禁名称。`changes`、`policy-fast` 和 `detect-projects` 并行启动，平台任务仍等路径分类和快速策略检查通过。

1. `changes`：根据 PR base/head、push before/head 或触发类型计算变更范围，输出 `docs`、
   `governance`、`go`、`rust`、`windows`、`linux`、`ios`、`apple`、`workflow`、
   `release_sensitive` 和 `full_matrix`。无法取得可靠 diff、出现未知路径、tag 或
   `workflow_dispatch` 时安全回退到完整矩阵。
2. `policy-fast`：五分钟预算内运行 `.github/scripts/verify-repository-policy.sh fast`，检查关键治理文件和
   manifest、已提交的 `Cargo.lock`、本地构建产物、签名/私钥文件、明显凭据模式和 workflow 入口。
3. `policy-full`：运行 `.github/scripts/verify-repository-policy.sh full`，只保留脚本内的少量状态 marker；
   逐句检查文档与源码字符串的内联断言已删除（行为由 Rust 测试验证）；只依赖 `changes`，与 `policy-fast` 和平台验证并行，不作为平台 job 的串行前置条件。
4. `detect-projects` 检测 Go、Rust 项目，结合 `changes` 路径分类选择平台。
   各平台的 `rust-build-test` 在安装工具链前执行工作区检查。没有 Rust 项目时，由独立的 `workspace-smoke` 矩阵执行同一脚本。

路径门控：

| 变更路径 | 触发 |
|---|---|
| 仅 Markdown、普通 `docs/**` 或 Agent 治理文件 | fast/full policy，跳过无关三平台构建 |
| 根 `Cargo.toml`、`Cargo.lock`、共享 `crates/**`（非平台特定）、`.github/workflows/**`、CI 脚本、发布关键合同、无法分类的路径 | `full_matrix`（Linux、macOS、Windows 完整 Rust 矩阵） |
| `apps/windows-cli/**`、`crates/platform-windows/**` | Windows Rust 验证 |
| `apps/linux-cli/**`、`crates/platform-linux/**`、Linux 架构文件 | Ubuntu Rust 验证 |
| Swift/Package.swift/Xcode/entitlement/privacy manifest、Apple workflow 文件 | macOS Rust 验证与 `iOS runtime static libraries` |
| tag 与手动触发 | 始终完整验证，不允许被路径过滤跳过 |

Full CI 保留 Linux、macOS、Windows Rust 覆盖、Rust dependency audit、`iOS runtime static libraries`
（`macos-26` 上为 `aarch64-apple-ios` 构建 `engine-embedded` 与 `node-import` 静态库并检查 C header）及既有合同检查。
客户端（Windows GUI 前端、Node lint/test、Linux GUI、Windows MSI、Swift/Xcode）的验证在
[AnixOps/anixops-net](https://github.com/AnixOps/anixops-net) 的 CI 中运行。PR 矩阵使用 `fail-fast: true` 尽快反馈；
main、tag 和手动完整验证使用 `fail-fast: false`，保留全部平台兼容性结果。

#### Job 超时预算

所有 job 必须有明确 timeout：

| Job | 预算 |
|---|---|
| 范围检测、fast policy、project detection、summary | 5 分钟 |
| full policy | 15 分钟 |
| workspace smoke | 10 分钟 |
| Rust | Ubuntu 30 / macOS 40 / Windows 45 分钟 |
| dependency audit | 20 分钟 |
| iOS runtime static libraries | 45 分钟 |
| Release 轻量 policy/summary / package / attestation | 5–15 / 45 / 20 分钟 |

调整预算必须基于 GitHub Actions 运行证据，不能用无限等待规避失败。

#### CI 覆盖范围

CI 的静态治理检查（`verify-repository-policy.sh` 与 `ci.yml` 中的文本断言）覆盖以下类别。具体合同文件见
[docs/README.md](README.md) 的主题索引和 `docs/architecture/` 下的各 source contract。

- **治理与阶段**：治理文件存在性；Roadmap、TODO、CHANGELOG 等规划文件；当前阶段 source of truth
  （README、ROADMAP、TODO 和架构文档固定为 P4 Client And Platform Integration，P3 只作为 completed baseline
  或历史条目）；P4 backlog buckets（订阅/客户端兼容、MITM 数据面和证书生命周期、浏览器捕获用户闭环）在
  README、ROADMAP、TODO、Linux CLI README、`mitm-policy` README 和相关 source contract 中保持同步；架构决策记录。
- **内核与架构**：关键架构规格与接口草案；可插拔代理执行内核适配接口；公有执行内核优先与三层维护框架 ADR；
  运行层编排设计；Native engine listener/node 配置；Linux native proxy engine start；engine-native、
  engine-singbox（latest release 下载、checksum/extraction 诊断、订阅 URL 到 sing-box run、Linux CLI
  `install-sing-box`/`run-url`/`help`）和 Linux CLI crate README 与 Rust workspace 覆盖。
- **订阅与托管会话**：config-core README 与 subscription parser source contract（Trojan/VLESS/VMess URL、
  Clash YAML、sing-box JSON、Surge、Loon、Quantumult X parser gates）；subscription catalog runtime
  orchestration design 与 runtime gate；persistent subscription catalog（`CommandSubscriptionCatalogStore`
  的 add/list/remove/select/update/rollback、显式 `run-catalog` foreground handoff、无默认/后台刷新）；managed
  foreground session status/rollback/event/log 合同（`managed-status`、`managed-event`、`managed-log`
  的显式路径、expected-state transition、`liveness_verified=false`，无 PID/port/socket liveness、无
  daemon/control socket、无 runtime control）。
- **MITM**：`mitm_anixops` adapter 设计；`mitm-anixops-sys` crate、submodule 固定和 FFI version 测试；
  `mitm-policy` safe wrapper、`networkcore.adblock`、`HttpMitmEvent`/`HttpMitmOutcome` rich mutation plan、
  `NativeHttpMitmPluginHook`、native SOCKS5 CONNECT plugin reject 与 browser proof 诊断、plain HTTP live data
  plane 及 Linux CLI `mitm` 机器字段；Linux trust-file source contract（`trust-apply`/`trust-rollback`、显式
  `--trust-file`/`--snapshot`/`--confirm`、原子写入与读回、`update-ca-certificates` adapter；NSS、p11-kit、
  Firefox 等 trust backend 保持 blocked）；third-party plugin onboarding process（pinned source、license/NOTICE、
  permission、safe wrapper、CI governance、upgrade procedure）。
  - Linux MITM certificate lifecycle source contract：CA certificate/private key PEM artifact、dedicated profile CA
    PEM copy、snapshot、apply/rollback 诊断。
  - Linux MITM browser capture source contract：dedicated-profile launch-plan/session-plan/launch、target route
    verify、proof-log-token traffic proof、traffic-proof default proof binding、CONNECT authority binding mismatch、
    `--proxy-scheme socks5` native plugin proxy mode、PAC/browser policy/Firefox profile prefs apply/rollback。
  - Linux MITM HTTP rewrite source contract：explicit HTTP proxy live plain HTTP 改写、CONNECT tunnel、TLS
    ClientHello/SNI observation、controlled TLS termination plan、HTTPS request/response rewrite preview、
    content-type/body-size/buffering guard、`http_rewrite` report。
  - Gate 状态：
    - `MITM_CLI_COMMAND_GATE` partial-active
    - `MITM_CERTIFICATE_LIFECYCLE_GATE` artifact-lifecycle-active/profile-trust-artifact-active/trust-mutation-blocked
    - `MITM_BROWSER_CAPTURE_GATE` pac-policy-profile-prefs-active/system-mutation-blocked
    - `MITM_HTTP_TLS_DATA_PLANE_GATE` plain-http-live-data-plane-active/tls-decryption-blocked
- **iOS/macOS 运行时**：embedded runtime FFI boundary，以及 `engine-embedded`/`node-import` 的 C header 存在性；iOS/macOS App、Swift/Xcode、entitlement、Privacy Manifest、App Review 与 TestFlight 合同已迁到 AnixOps/anixops-net。
- **Linux 发布链路**：Linux artifact 发布前设计、platform adapter 设计与 crate README、CLI entrypoint 与 runtime
  wiring、artifact 安装/卸载/回滚、package artifact manifest、license/NOTICE confirmation source contract；
  Linux artifact release state consistency（README、ROADMAP、TODO、CHANGELOG、release strategy、license/NOTICE
  contracts、manual marker、CI governance 和 release workflow 都保持
  `linux-artifact-release-state=confirmed-release-path`）；Release CI success source contract；Linux package
  runner/toolchain/target、archive staging、checksum/manifest checksum、publish/upload boundary、
  signing/attestation policy binding、release notes/rollback policy binding、publish eligibility aggregate、
  license/NOTICE transition 和 release CI gate activation/execution/API implementation 合同；artifact job
  preflight、build command、staging file、archive creation、checksum execution、manifest generation、manifest
  checksum、workflow artifact bundle upload、attestation execution、release notes/rollback execution 和 publish
  eligibility execution validation contracts；Release workflow Linux artifact readiness gate 与 manifest output summary。
- **版本与 Windows 发布**：Alpha Release Feature Matrix（README、ROADMAP、TODO、Release Strategy 和
  `docs/alpha-release-feature-matrix.md` 同步记录各已发布版本与已拍板的版本边界）；历史 Windows CLI artifact
  source/release contract（`v0.1.1-alpha.2` zip，只作审计记录；对应 release job 已随客户端拆分删除）；
  Windows managed client MSI 与 portable ZIP 由 AnixOps/anixops-net 打包发布（其 release 从固定的内核 commit 构建
  `networkcore-windows` CLI）；Alpha placeholder release version policy、confirmed marker 与 release placeholder/summary 输出。
- **构建与测试**：Linux、macOS、Windows 基础工作区；出现对应代码后的 Go 构建与测试、Rust 构建/测试与依赖安全扫描、
  `aarch64-apple-ios` 静态库构建。

#### CI summary

CI summary job 必须显式输出 commit SHA、workflow run ID/URL、变更来源和路径分组、Go/Rust
项目检测开关，以及运行、跳过、失败的 job 和下一步建议，并写入 GitHub Step Summary。

- 无关 job 的 `skipped` 是合法结果；应运行 job 的 `skipped`、任何 `failure`、任何非并发替代 run 的
  `cancelled` 都必须使 summary 失败。
- 检测到 Rust workspace 且 Rust 路径需要验证时，summary 必须同时检查 Rust build/test 矩阵和 Rust dependency
  security audit；Go 路径需要验证时必须检查 Go job；iOS/Apple 路径或完整矩阵需要验证时必须检查 `iOS runtime static libraries`。
- Rust 路径或完整矩阵变化时，summary 还必须检查 `REALITY interop (Linux)`：该 job 在 Ubuntu runner 上下载
  Xray-core 与 sing-box 官方 release 二进制（`XRAY_VERSION`/`SINGBOX_VERSION`，workflow 固定到具体 tag，
  并写入 Step Summary；Hysteria、mihomo 同样固定，升级须同时改 `ci.yml` 与 `extended-checks.yml`），每次生成新的 REALITY 密钥、UUID 与 short id，只监听 127.0.0.1，再以 `--ignored`
  运行 `outbound-vless` 的互通测试。第三方客户端互通（`client_interop`）已移到合并后层，见下文「分层 CI」。

#### 客户端互通矩阵

`Extended checks` 的 `Client interop (third-party clients)`（合并后层，复用 `reality-interop.sh` 的下载与启动）反向验证节点入站：`crates/node-runtime/tests/client_interop.rs` 用 `anixcore`
入站配置起节点，让 Xray-core、sing-box、官方 Hysteria 客户端和 mihomo（`MIHOMO_VERSION`，workflow 固定到具体 tag；
下载不到时只告警，其用例记为 `skip`）经 SOCKS5 连入，回显 TCP 与 UDP 并核对按用户计费。四个客户端都跑完后，
测试把 协议 × 传输 × 安全层 × 客户端 的 `pass` / `fail` / `skip` / `n/a` 表追加到 Step Summary。
sing-box 的 `naive` 出站要从二进制同目录加载 release 包里的 `libcronet.so`，`reality-interop.sh` 会一并拷到
`NC_INTEROP_BIN`；release 包里没有该文件时只告警，`naive` 用例记为 `skip`。

该文件里的 `CASES` 表是兼容矩阵的唯一来源，不另设清单文件。按上游示例新增一个兼容用例：

1. 在 `CASES` 加一项 `Case`：`tag`、协议、传输、是否 TLS、多路复用，`source` 填上游示例或参考文档的链接。
2. 入站需要新设置时改 `inbound()`，再在各客户端的配置生成函数（`xray_config`、`sing_box_config`、
   `hysteria_config`、`mihomo_config`）里补上对应字段。
3. 在 `Client::supports` 里写明哪些客户端支持它；不支持的在表里是 `n/a`。

许可说明：上游示例文件（如 XTLS/Xray-examples、各客户端文档里的配置）只在 `source` 里放链接，不得把其内容复制进
本仓库；客户端配置一律按各客户端公开的配置项自行编写。参考客户端二进制只在 CI 中下载运行，不随产物分发。

CI 的 `concurrency` 只取消同一 pull request 上被新提交取代的旧 run。`main`、tag、手动触发和合并队列（`merge_group`）的 run 不会被取消，保证每个合并提交都有完整的验证结果。

macOS 的运行时机（2026-12-16 决定）：GitHub 托管的 macOS 只在夜间运行（`ci.yml` 的 `workflow_dispatch`，输入 `nightly=true`，在 `main` 上由外部定时任务每天伦敦时间 04:00 触发；`ci.yml` 不使用 GitHub `schedule`，因为它会晚点 11–19 小时导致 macOS 在白天运行；完整矩阵；手动触发命令：`gh api repos/AnixOps/AnixOps-core/actions/workflows/ci.yml/dispatches -X POST -f ref=main -f 'inputs[nightly]=true'`）和发版验证（tag、`release/*` 推送、`main` 或 `release/*` 上的手动触发）运行。pull request、合并队列（`merge_group`）、普通 `main` push 和其他分支的手动触发一律不跑，`ci:apple` 标签已取消。`changes` 作业据此输出 `macos`：为 `false` 时 `validation_matrix` 与 `mesh-node-desktop` 里没有 macOS 项，`script-runtime-jsc`、`ios-runtime-static-libs` 跳过，`CI summary` 把它们记为“macOS only runs in the nightly and release validation”；`CI summary` 同时检查 `macos` 与事件一致（夜间和发版验证必须开，其余必须关），不一致即失败。`merge_group` 与 PR 用同一分类（`base_sha..head_sha`），所有选中的 Linux 和 Windows 任务都必须通过。

夜间 macOS 任务失败时，`nightly-macos-issue` 作业开（或追加评论到）标签为 `nightly-macos-failure` 的 issue，列出该次运行和自上一次全绿夜间运行以来合入的 PR；下一次夜间 macOS 全绿时自动评论并关闭。规则：当天修根因。

`main` 的 push 照常分类。仅在同仓库、同一 SHA、来自 `gh-readonly-queue/main/` 的最新 `merge_group` CI 及其 `CI summary` 均成功时，才复用下文的 Linux 和 Windows 测试结果（`verified_by_merge_queue`）。CI 核对运行 ID、尝试编号、提交 SHA 和返回数量。API 失败、分页不完整或身份不匹配时照常执行。

Linux 和 Windows 仍执行构建、缓存写入、工作区测试、依赖审计和互通检查。若同一次队列运行还提供下列每个作业及其关键步骤唯一且成功的记录，`main` 才复用这些测试结果（`verified_tests`）。缺失、重复、跳过或未完成的步骤都会让整组测试重跑。可在 `CI summary` 查看复用范围和运行编号。

- 协议分片 `scripts`、`mitm`、`proxies`。写入共享缓存的 `mesh` 分片始终运行。
- Linux 网络命名空间中的 nftables、root 目录权限检查，以及设备身份切换、地址冲突和 systemd 安装验证。
- Windows x86_64 的设备服务与安装验证。

macOS 桌面作业（夜间和发版验证）先构建原生 arm64 程序，再并行构建 Intel 版本和验证原生程序。两个 launchd 测试仍按顺序运行，安装测试保留 8 分钟上限。任一目标或测试失败都会使该次运行失败。

tag、`release/*` 和手动触发均不复用队列结果。夜间运行（`workflow_dispatch` + `nightly=true`，仅 `main`，外部定时任务每天伦敦时间 04:00 触发，运行名 `CI nightly`）与手动触发相同的平台矩阵（含 macOS）并允许保存缓存和开夜间 issue，但与以前的 `schedule` 运行一样不跑 Extended checks。发布门禁（`release-ci-gate`）只接受 `main` 或维护分支上的手动运行、或维护分支的 push，并要求该次运行里 macOS、Linux、Windows 的 Rust `Test` 步骤和 `CI summary` 全部成功；合并队列和 `main` push 的 run 没有 macOS，夜间运行（运行名 `CI nightly`，跳过 Extended checks，不是手动发布验证）也被门禁拒绝，均不被接受。发版前在候选提交上手动派发完整 CI。

#### 分层 CI（2026-12-06 决定）

为缩短 PR 与合并队列的等待时间，验证分三层。分层只改变“何时、是否阻塞”，没有删除任何测试，也没有改动门槛与超时。

1. **阻塞层（PR 与合并队列）**：`ci.yml` 的快速检查，加上仍留在 PR 上的 `Capture gates` 的 `decrypt`（HTTPS 解密成功率）、
   `OpenWrt packages` 的软件包构建、测试软件源与 `Install on OpenWrt 25.12 (x86_64, apk)`、以及不含 client_interop 的
   `REALITY interop (Linux)`。`CI summary` 只要求这一层。
2. **合并后层（main 每次 push + 每日 03:30 UTC + 手动）**：不阻塞 PR，但每个进入 `main` 的提交都会运行，并按“失败即开 issue”处理。
   - `extended-checks.yml`（`Extended checks`）：`HTTP/2 MITM fuzz`（14 个 cargo-fuzz 目标，其中 4 个覆盖原生组网协议核心，另 1 个覆盖证书解码）、
     `Client interop`（`node-runtime` 的 `client_interop`，原 `REALITY interop (Linux)` 中的步骤）、`Capture gates (overhead)`
     （`capture-gates.yml` 的 `only: overhead`：抓包吞吐与内存）、`OpenWrt installation tests (full)`（`openwrt.yml` 的 `scope: full`：
     23.05、24.10、25.12 全部发行版与 aarch64、armv7 架构）。修改 `crates/mesh-native-core/**` 或 `crates/mesh-native-graph/**` 的 PR 也触发 Extended checks；每个 fuzz 目标在 PR 上运行 30 秒，每晚运行 60 秒。
   - `mesh-e2e.yml`（`Mesh end-to-end`）：不再在 PR 上运行；每次 push 到 `main`、`release/*`（不再按路径过滤，保证每个提交都有 run）、
     每个 `v*` tag、每日与手动运行。
   - `extended-checks-report.yml`（`Post-merge report`）：`main` 上的 push 或 schedule run 失败时，找出引入该提交的 PR（`commits/{sha}/pulls`，
     退而取 squash 标题里的 `(#N)`），与同一工作流上一次成功的 run 比较列出嫌疑提交，开一个带标签 `post-merge-failure`、标题含工作流名与 PR 号的
     issue（每个工作流同时只有一个打开的 issue，后续失败在其下评论）；之后同一工作流在 `main` 上变绿时评论并关闭。规则：**当天修根因**。
     上一次成功的 run 与失败的 run 是同一提交时，正文写明代码未变、疑似外部依赖变化或偶发失败，标题不带 PR 号（`test-post-merge-report.sh` 覆盖）。
     该工作流与 `extended-checks.yml` 分开，因为后者还被 `ci.yml` 调用，而被调用的工作流不能申请调用方没有的 `issues: write`。
3. **发布前全绿层（任何 tag，含 rc 与正式版）**：`release-tag.yml` 的 `Verify release candidate`（`release-tag.sh` 的 `check_extended_checks`）要求
   在发布提交上存在 `Extended checks` 与 `Mesh end-to-end` 的 run 且最新一次为 `completed` / `success`；没有 run 或最新一次失败都会以 `::error::` 失败，
   干跑（dry run）同样检查，因此不会创建 tag。缺 run 时在发布提交所在的维护分支上手动运行对应工作流（“Use workflow from” 选
   `release/X.Y`）。路径是否改动不能代替 run。此外 `ci.yml` 在 tag、`release/*` push 与手动运行时通过 `extended-checks` 作业运行 fuzz 与 client_interop，并计入
   `CI summary`；`release.yml` 仍以完整范围调用 `openwrt.yml`（`scope: full`）与 `capture-gates.yml`（`only: all`）。早于这些工作流的维护分支没有对应文件，
   其检查仍在该分支自己的 `ci.yml` 里运行，故不要求。

风险：上述检查的回归最多在合并后才发现（push 触发的 run 通常在几十分钟内给出结果，每日 run 兜底），由 issue 与“当天修根因”规则收敛，
发布前的全绿要求保证带病提交不会成为 tag。

### CI 缓存策略

缓存只能加速普通 CI，不能改变验证结论：缓存未命中时，每个 job 仍必须能从源码完整安装、构建和测试；release 必须可复现。

- 普通 CI 允许的缓存（仅限 `ci.yml` 的验证 job）：
  - Rust：`Swatinem/rust-cache` 缓存 cargo registry、git 依赖和 `target/`。key 由 job、runner OS 与架构、rustc
    版本、相关 `CARGO_*` 环境变量、`Cargo.lock`、`Cargo.toml`、`.cargo/config.toml` 与 `rust-toolchain` 决定。
    只有成功的 run 保存缓存。Rust 验证 job 设置 `CARGO_INCREMENTAL=0`。
  - Rust 缓存只由 `main` 的 push 和夜间运行（`nightly=true` 的手动运行）写入（`save-if`），pull request 只恢复不保存，避免各 PR 分支在仓库缓存配额内
    互相驱逐。Windows 的 `rust-build-test` 使用 `shared-key: windows-gnu`；格式与 clippy 在并行的 `rust-lint` 作业里运行，使用独立的缓存键（`windows-gnu-lint` / `lint`），不再串在 `rust-build-test` 之前。`rust-build-test`、`script-runtime-jsc`、`protocol-features` 和 `reality-interop` 设置 `CARGO_PROFILE_DEV_DEBUG=0`，去掉调试符号以减少编译和链接开销。测试集、debug assertions、溢出检查和发布配置保持不变。
  - CI 工具：`cargo-audit` 通过 `taiki-e/install-action` 安装预编译二进制。
  - Go：`setup-go` 的模块缓存。
- 禁止的缓存：
  - `release.yml`（含 tag 触发的打包）中的 `dist`、Rust `target`、发布产物、DerivedData 或任何编译输出。
    `ci.yml` 的 tag 触发运行属于验证，可用普通 CI 缓存，但其产物不得作为发布产物。
  - 把普通 CI 的 artifact 或 `target/` 复用到 release。
  - 缓存中保存凭据、token 或 secret 派生内容。
- `release.yml` 目前不加缓存：它的构建命令受 `ci.yml` 字符串校验约束，且只在 tag 时运行，收益小却落在发布路径上；
  以后若要引入依赖缓存须单独评估。

### Release

`.github/workflows/release.yml` 是发布入口，发布门禁、矩阵和回滚策略以 [Release Strategy](release-strategy.md) 为准。

Action 固定：所有工作流、可复用工作流和复合 Action 引用的第三方 Action 必须固定到完整 40 位提交 SHA，并在同一行用注释写出
版本标签（`uses: owner/repo@<sha> # v1.2.3`），不允许 docker Action。`.github/scripts/workflow_policy.py` 在 CI
`policy-fast` 和发布 `release-policy` 中执行该检查，升级由 Dependabot（`.github/dependabot.yml`）以 PR 提出，审阅后合并。

触发与版本：

- 只能通过 tag 或 `workflow_dispatch` 触发；不允许在本机打包 release artifact；产物必须由 GitHub-hosted
  runner 或后续配置的受控 runner 生成。
- release policy job 检查版本格式与触发来源一致性：允许稳定版本和 `alpha.N`、`beta.N`、`rc.N` 预发布，N 为无前导零的
  正整数，为让同版本号的 AnixOps/anixops-net Windows Installer 版本排序保持有效，分别限制为 `1-499`、`1-399` 和 `1-98`；`workflow_dispatch`
  placeholder release 必须从 `main` 或与版本同一 `MAJOR.MINOR` 的维护分支 `release/MAJOR.MINOR` 发起，tag release 版本必须与 tag 名一致；
  “Release version preconditions” 要求 `Cargo.toml` 的 workspace 版本等于发布版本、`CHANGELOG.md` 有该版本小节
  （`.github/scripts/release-version-check.sh`，自测在 `policy-fast` 中运行）。
- 更新日志片段：PR 不直接编辑 `CHANGELOG.md` 的 Unreleased 小节；代码改动的 PR 必须新增 `changelog.d/` 片段，`policy-fast` 的 “Changelog fragments” 步骤检查（基线含 `release/X.Y`），片段编译在发布准备 PR 中完成，见 [changelog.d/README.md](../changelog.d/README.md) 与 `docs/release-strategy.md`。
- CI 对 `main` 与 `release/MAJOR.MINOR` 的 push 都运行；`release-ci-gate` 使用 `actions: read` 读取 `main` 或该维护分支上同 commit 的成功 CI，校验 `CI summary` job，并输出 CI
  run/source 字段及 release CI gate activation/execution/API implementation 字段。
- `.github/workflows/release-tag.yml` 从 `main` 发起，检查与版本匹配的维护分支当前提交、发布前置条件和适用工作流。默认只读验证。得到确切版本和提交的发布批准后，使用 `GITHUB_TOKEN` 创建 tag，再显式派发 tag 上的 CI、Mesh end-to-end 和 Release。Release 检查 Actions 机器人、tag 名和精确提交 SHA，随后复用同一套发布门禁。分支上的手动 Release 运行保留原验证用途。具体步骤见 [Release Strategy](release-strategy.md#用-github-actions-打标签)。

产物 job（`package-linux`、`attest-linux`、`post-release-summary`、`publish-eligibility-gate`、
`publish-github-release`）全部受 GitHub Actions gates 约束；本仓库 tag 只发布 Linux CLI 四件套，Windows/Linux 桌面客户端、
MSI、portable ZIP 与 iOS App 由 [AnixOps/anixops-net](https://github.com/AnixOps/anixops-net) 发布，release body 写明该来源：

- `linux-artifact-readiness` 检查 Linux CLI 源码、platform adapter、native listener/node 配置、foreground
  stop/release 源码与合同测试、artifact manifest、license/NOTICE、release CI gate 以及上文“Linux 发布链路”列出的全部
  package 合同和安装/回滚设计；`docs/manual-intervention.md` 的 license/NOTICE marker 仍为 pending 时必须失败，且不得进入构建、打包、上传或发布。
- `package-linux` 在 GitHub Actions 中安装 Rust stable/minimal toolchain、验证已提交的 `Cargo.lock`，用
  `cargo build --locked --release --package networkcore-linux --bin networkcore-linux --target x86_64-unknown-linux-gnu`
  构建，把 pinned `mitm_anixops` 的 `libexec/anixops-runner.js` 一同放入单顶层目录 tarball；生成 archive sha256、
  manifest JSON 和 manifest sha256，并通过 `actions/upload-artifact` 上传只含这四个文件的同 run bundle。runner
  仅支持显式本地 script map，不能成为远程脚本下载通道。
- `attest-linux` 从同 run bundle 下载四个文件、重新校验 checksum，并用 GitHub artifact attestation 证明它们；权限必须包含
  `contents: read`、`id-token: write` 和 `attestations: write`。
- `publish-eligibility-gate` 聚合 license/NOTICE、同 commit CI、runner/toolchain、archive staging、
  checksum/manifest、artifact manifest、publish/upload、signing/attestation 和 release notes/rollback；只有输出
  `package_publish_eligibility_status=eligible` 后，已通过 tag 校验的 `publish-github-release` 才能创建 GitHub Release 并上传 assets。

合同与占位 job：

- `release-artifact-contract`、`release-signing-contract`、`release-rollback-contract` 分别记录 artifact checksum
  算法与输出字段、签名或 attestation 策略、发布说明回滚字段。
- release summary job 显式输出发布来源、policy、release-ci-gate、上述各合同与 readiness 状态、
  Linux artifact manifest output fields、license/NOTICE status、artifact 状态和客户端发布来源。

## 多平台目标

CI/CD 目标平台：`ubuntu-latest`、`macos-26`、`windows-latest`。

- `macos-26` 只为 iOS/macOS 运行时构建 `aarch64-apple-ios` 静态库并运行 JavaScriptCore 合同；Swift/Xcode、
  archive/export、签名、TestFlight、App Store Connect 和 App Review submission 在 AnixOps/anixops-net 执行。
- 纯文档、manual marker 和 release placeholder 的静态治理检查可以在 `ubuntu-latest` 执行，但不得读取 secret。
- 签名、证书、Provisioning Profile 必须使用 GitHub Secrets 或 Apple 官方流程，不得写入仓库；本仓库 policy 拒绝任何
  Swift、Xcode、entitlement、Privacy Manifest、签名或 archive 材料。

## 内核验证命令

以下命令只能在 GitHub Actions 中运行：

- Go：`go test ./...`、`go build ./...`
- Rust：`cargo fmt --all -- --check`、`cargo clippy --locked --workspace --all-targets -- -D warnings`、
  `cargo test --locked --workspace --all-targets`、
  `cargo metadata --locked --offline --no-deps --format-version=1`、`cargo audit`
- iOS 运行时：`cargo build --locked --release -p engine-embedded -p node-import --lib --target aarch64-apple-ios`

## Agent CI 状态交接

- 编码 Agent 推送后只能对当前 commit 的 workflow run 做一次、最多两次非阻塞查询；禁止 `gh run watch`、无限循环、长时间
  `sleep` 或重复刷新全部历史 run。
- 状态仍为 `queued` 或 `in_progress` 时，记录 commit SHA、workflow、run ID、run URL 和状态，以
  `task_state=pending_ci`、`next_action=resume_after_ci_completion` 记录；`pending_ci` 不是停止条件。不得等待、轮询、
  重复读取未变化文件或重复输出相同状态，应继续不依赖该 run 的源码、合同、文档和后续切片。
- 只有 CI 明确 `failure` 才暂停新增功能，并只读取失败 job/step 的必要日志，不重复获取成功日志。
- 只有对应 commit 的 run 已 `completed` 且 conclusion 为 `success`，才能写为 GitHub Actions 已通过；排队或运行中状态、
  本地静态检查和历史 commit 的成功 run 都不能替代该结论。

## 人工介入边界

允许人工介入的事项（完成后继续由 CI/CD 自动推进，记录在 [manual-intervention.md](manual-intervention.md)）：

- 首次创建 GitHub 仓库或配置远端、首次推送 bootstrap 文件
- GitHub CLI 登录或授权、第一次确认 GitHub Actions 权限、GitHub Secrets 配置
- Apple Developer、App Store Connect、TestFlight 与 App Review 相关人工事项随客户端迁到 AnixOps/anixops-net
- Linux artifact license/NOTICE 文本确认

## 首批运维诊断边界验证

`control-domain` 的严格 event/batch wire contract 和 `control-runtime` 的显式诊断适配由 Rust 合同测试覆盖，
随 `rust-build-test` 的 workspace 测试运行（不再有单独的 `maintenance-contracts` job）。覆盖 schema/枚举/版本/时间/UTF-8 字节/批量边界、重复及未知字段、
已认证节点匹配、坏事件隔离、共享 fixture 序列化、故障与恢复的双阈值，以及诊断凭据最小化。既有 Linux/macOS/Windows
Rust 全量测试与构建继续承担业务回归。

源码函数存在、同提交 CI 成功和真实运行时接入分别验收。该 job 不宣称 NetworkCore 进程事件已接入 Agent，不发送邮件/Telegram，
也不证明外部监控或生产环境可用。记录入口为 `docs/P4_EXECUTION_STATUS.md`。
