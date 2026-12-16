# Manual Intervention List

本文件记录当前无法由本地自动化完成、需要人工处理的事项。

## 高时延上传的真机归因

- [ ] 在受影响设备上对同一受控端点做单流直连、系统代理和包隧道对照。分别记录出站连接的实际 RTT、发送缓冲、拥塞窗口、对端通告窗口、重传增量和接收端吞吐，另记本地隧道零窗口持续时间与扩展内存峰值。只保留汇总值，排除地址、载荷和配置。CI 的延迟模拟无法取得现场连接状态。

## 闭源骨干验收门禁需要的仓库变量与读取令牌

**Release tag**（`.github/workflows/release-tag.yml`，含 `dry_run`）从 0.5 起阻断式核验同一提交的闭源骨干验收（`.github/scripts/backbone_gate.py`）。核内核工作流的 `GITHUB_TOKEN` 读不到私有的闭源仓库，现有仓库密钥也都无此权限，所以需要一次性配置；任一项未配置时门禁失败（不放行），Release tag 无法验证 0.5 及以后的版本。

- [ ] 在本仓库的 Settings → Secrets and variables → Actions → Secrets 新增仓库密钥 `BACKBONE_REPO`，值为闭源仓库的 `owner/name`。本仓库是公开仓库、Actions 日志公开：仓库变量会被步骤的 env 回显，密钥才会被掩码，所以必须用密钥而不是变量；门禁的成功与报错输出也只打印运行编号，不含仓库名或链接。公开仓库的代码和文档不记录该名称。已有的变量 `BACKBONE_REPO` 改为密钥后可删除。
- [ ] 在同处 Secrets 新增仓库密钥 `BACKBONE_READ_TOKEN`，值为只授权该闭源仓库、权限为 `Actions: Read-only` 与 `Contents: Read-only` 两项（Metadata 只读为默认）的 fine-grained PAT，两项都必须授予且都只读。令牌只能读取运行、产物与提交比较，不能写入。

配置后，对每个候选提交先在闭源仓库建一个基于当前 `main`、唯一差异是把 Cargo 内核锁定改到候选提交（只改 `Cargo.toml` / `Cargo.lock`，且只有内核锁定行（rev/version）可以不同；比较结果中的每个文件都必须是已修改状态，新增、删除、重命名、复制的文件一律拒绝）的分支，从该分支派发「Mesh backbone end-to-end」：`release_candidate=true`、`repeat=10`、`only` 留空、`core_ref` 为候选完整 SHA，成功后再运行 Release tag。门禁拒绝运行提交不承接当前 `main`（`main` 已前进则变基后重跑）的运行，也拒绝改动了锁定文件以外任何文件（含工作流、场景、测试代码）的运行。`backbone-e2e-rc` 产物保留 30 天，过期须重跑。

## 内核 0.4 RC 现场验收记录

公开与闭源命名空间实验床的 RC 十轮结果及升级/回退回执，按 [发布策略](release-strategy.md) 在受保护的发布验收记录中归档；本页不复制私有运行标识、SHA 或实验数据。公开 P01–P03 仍为待启用，不代表闭源实验结果缺失，也不作为真实异地链路证明。

闭源 P01–P03 的候选验收回执另存受保护记录。`v0.4.0-rc.1` 的[公开组网实验床](https://github.com/AnixOps/AnixOps-core/actions/runs/47291370460)中，19 个启用场景各十轮通过；同一候选的[升级与回退回执](https://github.com/AnixOps/AnixOps-core/actions/runs/47291366018)记录了旧版、原配置升级及备份回退三个阶段的双向通信。上述实验床使用隔离网络命名空间，不能证明实际异地链路。发布前仍须由维护者补录“指定大陆节点及异地测试节点”的现场验收结果、候选对应关系、操作者与日期；现场回执完成前，实际异地验收不得标为通过。

现场记录只保留脱敏结论、候选版本、操作者与日期及受保护证据引用；不得记录凭据、完整流量或内部主机别名/地址。

## 0.4 路径与宿主组独立审计

路线 #438 的 R8、R21、R25 以及外部桥接默认值（`mesh_external_bridge`）在打内核 0.4.0 正式版 tag 之前须通过独立审计，**这是阻断条件**：审计未通过不得打 tag、不得发布。
2026-12-04 维护者决定内核 0.4.0 正式版五项开关（`mesh_regions`、`mesh_host_groups`、`mesh_backbone`、`mesh_external_bridge`、`mesh_paths`）一律默认开启；这只决定默认值，不取代审计。运维可在配置中把某项写为 `false`，但这是运维的选择，不能当作审计不通过的补救，也不能代替审计签字。

打 tag 前必须完成：

- R8（#452 路径整改）、R21 与 R25（#454 宿主组整改）的独立审计，并汇总 #454 复审 6 项低危的处置。审计记录放在 `/mnt/project-files/mesh/audits/`（R8 已有审计 `2026-12-05-r8-paths-release-0.4.md`，结论有条件通过，M-1 首跳策略由 #561 修复；#454 复审 6 项低危的处置汇总仍缺）。
- 外部桥接默认值的独立审计与启用前条件（证据与决策边界见 [mesh-bridge-default-audit-evidence.md](architecture/mesh-bridge-default-audit-evidence.md)）：同宿主并发与共存（`managed_switches.py`、E15）、nftables 探测、升级回退演练（`anixcore-upgrade-rollback.py`），以及在同一候选提交上运行完整 `Mesh end-to-end`（含 P04、P07、E13、P09 的 RC 十轮）。
- 同一候选提交的完整 CI（`CI summary` 为 success）。

已满足的条件：#435 L-1 的启动前热更新回归已由 #442（`5bdd067f`）合入，`crates/outbound-mesh/src/driver.rs` 的单测 `routing_changes_sent_before_the_driver_runs_are_applied` 覆盖路径与宿主组网段通告，在 `release/0.4` 上存在；该项不再是未决门槛。

## v0.2.0 Release Acceptance Gate

This is the historical record of the last joint kernel + client release. The client moved to
[AnixOps/anixops-net](https://github.com/AnixOps/anixops-net) afterwards: future Windows MSI/portable, Linux GUI and iOS
acceptance, and the client sections referenced below (Windows GUI Daily Usability Acceptance, Windows 内置引擎真机验收,
Linux GUI Real-Desktop Acceptance, iOS), live in that repository's `docs/manual-intervention.md`. From now on a release
of this repository ships only the Linux CLI four-file set.

Result (2026-10-26): the maintainer reported Windows and Linux real-host acceptance passed on `v0.2.0-rc.2`
(tag on `a636b89`, release run 40244631348). `v0.2.0` was tagged on the same commit after a green dry-run
(run 40248295002). The record below is kept for the next release.

release-version=v0.2.0
release-final-version=v0.2.0
release-state=passed
release-tag-status=v0.2.0-published-on-a636b89
release-dry-run-status=passed
release-required-artifacts=linux-tarball-four-file-set,linux-gui-tarball-four-file-set,linux-gui-deb-four-file-set,windows-msi-four-file-set,windows-portable-zip-four-file-set
release-ci-source=main-same-commit-ci-summary-success-required
release-out-of-scope=macos,ios-release-assets

`v0.2.0-beta.5` was published as a prerelease on 2026-10-23 (tag on `e5b8632`) and its real-host acceptance was never
recorded; the features added since then make its artifacts unrepresentative, so acceptance moves to `v0.2.0-rc.1`.
The flow is: the maintainer approves and pushes the `v0.2.0-rc.1` tag (from a maintainer machine, since cloud sessions
cannot push tags); the operator runs the must items below on the rc.1 artifacts, plus "Windows 内置引擎真机验收" and the
`.deb` check under "Linux GUI Real-Desktop Acceptance"; when they pass, the maintainer tags `v0.2.0` on the same commit.
A must-item failure is fixed on main and re-tested as `v0.2.0-rc.2`. The tables below keep their beta.5 names; for
v0.2.0 they apply to the current candidate's artifacts, with its `release-version` in the evidence template.

`v0.2.0-rc.1` was published on 2026-10-25 (tag on `54adc04`). During acceptance, Windows imports turned out to go
through sing-box once "安装内核" had been used, so the embedded-engine items could not be tested on rc.1. rc.2 always
imports with the embedded engine and makes the compatibility core optional; acceptance continues on `v0.2.0-rc.2`.
A machine that installed sing-box under rc.1 needs no cleanup: after upgrading, re-import the subscription and check
that the "规则" mode is offered on the rules page.

The beta feature scope is frozen. Do not add new protocols, iOS activation, HTTP/2 or HTTP/3 MITM, JavaScript dispatch, LAN controller, Web UI, urltest automation, background subscription groups, TUN/DNS interception, or other new features for this release. Only real compile, test, package, contract, documentation, or release-gate fixes may be made before the tag.

Maintainer decision (2026-10-12, on branch `claude/ios-app-development-342512`, scope restated 2026-10-22): iOS activation is unfrozen for the contract-gated `apps/ios/Package.swift`, the Swift source gate, the XcodeGen `project.yml` spec and the fail-closed `NetworkCorePacketTunnel` extension target with its minimal entitlements and privacy manifests. This exception adds no `v0.2.0-beta.5` artifact and changes no Linux or Windows acceptance item. The beta freeze still applies to every other feature. iOS release assets, signing, TestFlight upload, App Store upload and App Review submission stay blocked until their own gates pass.

The `v0.2.0-beta.5` tag is maintainer-authorized to generate candidate artifacts. It remains `pending_manual_acceptance` until protected operator evidence records both Windows and Linux acceptance as passed; GitHub Actions validates package names, versions, checksums, manifests, attestations, and bundle contents, but does not replace real host acceptance.

### beta.5 必须项与可推迟项

beta.5 只用真实主机验收“候选工件能安全安装、跑通主路径、出错时不破坏主机、能干净卸载”。下面按编号引用本节下方的 Windows（W1–W14）和 Linux（L1–L14）步骤，以及本文件其他章节。必须项全部 passed 后才能把 `manual-acceptance-overall` 记为 passed；可推迟项不阻塞 beta.5，但必须在受保护证据中写明“未验收”，不得因省略而视为通过，也不得在发布说明中描述为已验收。

划分原则：会改动主机状态（系统代理、信任库、CA 私钥、服务、systemd unit、安装与卸载）的路径，以及主路径（安装、导入订阅、连接）属于必须项，因为出错会伤害主机或泄露凭据；覆盖面矩阵（DPI/主题、睡眠/重启等环境组合）、依赖外部材料的项目（签名驱动包、Authenticode）和可选试用功能属于可推迟项。

必须项（阻塞 beta.5 验收）：

| 编号 | 内容 | 范围说明 |
| --- | --- | --- |
| W1–W3 | 同一 run 的 MSI 与 portable ZIP 四件套下载、checksum、manifest 与文件清单 | 全部 |
| W4 | 干净的提权 Windows 上安装 MSI、WebView2Loader、服务注册与异步启动 | 全部 |
| W5（部分） | GUI 在 100% 和 150% DPI、浅色模式下渲染起始页并能进入六个页面 | 其余 DPI 与深色模式见可推迟项 |
| W6 | 导入本地 profile 与 HTTP(S) 订阅；更新失败保留现有配置、不切换节点、不重启 core | 全部 |
| W7–W8 | 通过 GUI 显式安装外部 sing-box core；只有全部就绪证据通过才显示 Connected | 全部 |
| W9（部分） | invalid config、missing core、occupied listener、非管理员启动四种失败：保留 profile、显示真实错误、恢复代理快照 | 其余失败场景见可推迟项 |
| W10（部分） | Disconnect、Restart service、强制终止服务、强制 core 退出后的 PID/监听清理与代理恢复 | 睡眠、重启等见可推迟项 |
| W11 | HTTPS MITM 启用/停用、CA 私钥严格 ACL、CA 撤销、监听快照恢复；JavaScript dispatch 被阻止；HTTP/2 与 HTTP/3 报告不支持 | 全部（GUI 日常验收第 10、11 条为细化步骤） |
| W13 | MSI 升级与卸载只移除 NetworkCore 自己的服务、文件和 Run 项；portable 解压不注册、不启动服务 | 全部 |
| L1–L5 | Linux 四件套 checksum、manifest、tarball 内容、非 root 只读命令与平台边界诊断 | 全部 |
| L6–L7 | 命名 systemd unit 的安装、快照、幂等重装、拒绝覆盖外部修改、connect/disconnect/restart/reload/强制停止/卸载均需 `--confirm` | 全部 |
| L8 | 安装和移除一个订阅刷新 timer，不隐式重启 core 或切换节点 | 全部 |
| L9 | MITM 证书 apply/rollback 与 trust-file trust-apply/trust-rollback；私钥 `0600`、冲突检测、回滚恢复 | 全部 |
| L10（部分） | 显式确认的 HTTP/1.1 MITM 会话：SNI 匹配与不匹配、上游 web-PKI 校验、停用与回滚清理 | 脚本沙箱细项见可推迟项 |
| L11 | pinning 绕过、HTTP/2、HTTP/3/QUIC 报告不支持并在适用处失败关闭；无 UDP 监听、TUN、DNS、防火墙或默认信任库改动 | 全部 |
| L13 | 卸载命名服务后快照保留，无关 unit、状态目录、信任文件和代理设置不受影响 | 全部 |

可推迟项（不阻塞 beta.5；验收前保持未验收状态）：

| 编号或章节 | 内容 | 推迟到 |
| --- | --- | --- |
| W5（其余） | 125%/200% DPI、深色模式、长节点名、长错误、空状态、数百节点目录 | 下一个 Windows 发布前 |
| W9（其余） | 无网络、selector 切换被拒、缺失 PID | 下一个 Windows 发布前 |
| W10（其余） | 睡眠/唤醒、重启、托盘恢复、Explorer 重启、DPI 变化、登录启动、单实例恢复 | 下一个 Windows 发布前 |
| W12 | 签名 INF 驱动包生命周期：没有维护者批准的驱动包时记录为未验收 | 获得签名驱动包后 |
| L10（其余） | 脚本哈希漂移、无网络沙箱、超时后子进程退出等脚本 dispatch 细项（Linux HTTP/1.1 MITM Acceptance 第 4、6 条） | 下一个 Linux 发布前 |
| L12 | 用第二个归档升级并回滚到旧二进制 | 第一个稳定版前 |
| Windows GUI Daily Usability Acceptance 第 1–9、12、14 条 | 日常可用性覆盖矩阵、选择器组编辑、待处理操作期间的重绘 | 下一个 Windows 发布前 |
| Windows GUI Daily Usability Acceptance 第 13 条 | Bilibili 推广请求拦截试用（默认关闭的可选功能） | 不设期限 |
| Windows managed client | Authenticode 签名（未签名警告是 beta 已知限制） | 维护者提供签名材料后 |
| Mieru Native Outbound Acceptance | 内置 Mieru 出站对远端 mita 的真机互通 | Mieru 宣称可用前 |
| 当前待处理中的运维上线环境与诊断运行时接线 | 告警渠道、独立监控、跨地域设备 | 运维上线前 |
| iOS 各章节 | iOS 不产生 beta.5 工件，按自己的门禁推进 | 不属于 beta.5 |

真实主机验收中发现必须项失败时，只修复该问题（编译、测试、打包、合同、文档或发布门禁修复），tag 之前在同一版本上重新生成候选工件，tag 之后改用下一个 beta 序号，并重做受影响的必须项；不得借机加入新功能。

### Windows Beta Acceptance

Record all detailed screenshots, raw logs, route tables, process IDs, local paths, subscription URLs, CA material, driver package evidence, and service diagnostics outside Git. Commit only the redacted status markers if a maintainer later decides to update this file.

1. Download the dry-run or tag-candidate Windows MSI, MSI sha256, MSI manifest, MSI manifest sha256, portable ZIP, portable ZIP sha256, portable manifest, and portable manifest sha256 from the same GitHub Actions run.
2. Verify both checksum files and both manifest checksum files on Windows. Confirm the manifest version is `v0.2.0-beta.5`, schema version is `2`, target is `x86_64-pc-windows-gnu`, installer format is `msi`, and the portable ZIP declares manual-extract with no extraction-time service registration.
3. Inspect the MSI and portable ZIP file lists. Confirm GUI, app-local x64 `WebView2Loader.dll`, service, CLI, installer metadata, license material, default managed config, and expected WiX product version are present; confirm no bundled or silently downloaded third-party core, signing private key, CA private key, production subscription, or secret is present.
4. On a clean elevated Windows desktop, install the MSI. Confirm `WebView2Loader.dll` is installed beside the GUI executable, the Microsoft Edge WebView2 Evergreen Runtime is available, service registration, install-time asynchronous service start behavior, uninstall metadata, and expected unsigned-installer warning if Authenticode signing is still unavailable.
5. Launch the GUI at 100%, 125%, 150%, and 200% DPI in the light, dark, and pure-black (OLED) appearances and with the system appearance switched while the window is open. Confirm the Tauri start page renders rather than remaining blank or loading indefinitely, then exercise 概览, 代理, 规则, 扩展, 活动, and 设置 with long node names, long errors, empty state, and a large catalog.
6. Import a local profile and an operator-entered HTTP(S) subscription URL. Confirm load, update, failure retention, redacted status, node diff counts, and that failed refresh does not overwrite current config, switch node, restart core, or retry the same failure.
7. Install or stage the approved external sing-box core through the explicit GUI/operator path. Confirm `sing-box check -c`, service-owned run, PID, exit, bounded log tail, and diagnostics use only service-owned paths.
8. Connect a generated NodeCatalog profile. Confirm Connected is shown only after SCM running, service-owned `check -c`, loopback listener, service-owned sing-box PID, generated selector active-outbound/default readback, and exact current-user proxy evidence all pass.
9. Force failures for invalid config, missing core, occupied listener, no network, rejected selector switch, missing PID, and non-admin launch. Confirm the GUI preserves usable profile state, shows truthful unavailable/error states, restores proxy snapshots, and does not submit duplicate mutations.
10. Test Disconnect, Restart service, forced service termination, forced core exit, sleep/resume, reboot, tray restore, Explorer restart, display DPI change, login startup, and single-instance restore. Confirm owned PID/listener cleanup and exact GUI-owned proxy recovery.
11. Exercise HTTPS MITM enable/disable for native JSON and generated profiles. Confirm service-owned CA lifecycle, strict private-key ACL, snapshot restore, CA revoke/remove, native mixed-in listener snapshot/restore, and blocked JavaScript dispatch. Confirm HTTP/2 and HTTP/3/QUIC MITM remain unsupported.
12. Exercise driver lifecycle only with an operator-provided signed INF package. Confirm NewDev install/remove boundaries and license/NOTICE evidence. If no approved driver package exists, record that driver lifecycle remains unaccepted rather than passing it by omission.
13. Verify MSI upgrade/uninstall removes only NetworkCore-owned service, files, and matching Run entry. Verify portable extraction does not register or start a service and that portable login startup is explicitly disabled before moving the directory.
14. Record Windows acceptance as passed only if install, GUI, service, proxy, CA, driver-package boundary, portable, failure, rollback, and cleanup evidence all pass on a real Windows host.

### Linux Beta Acceptance

1. Download the Linux tarball, tarball sha256, manifest, and manifest sha256 from the same GitHub Actions run as the Windows artifacts.
2. Verify both checksum files on Linux. Confirm the manifest version is `v0.2.0-beta.5`, target is `x86_64-unknown-linux-gnu`, package is `networkcore-linux`, install model is manual-extract, and rollback policy is manual version switch.
3. Inspect the tarball before extraction. Confirm one top-level directory, `bin/networkcore-linux`, license material, pinned `libexec/anixops-runner.js`, and no installer, systemd unit, private key, CA material, bundled third-party proxy core, production subscription, or secret.
4. Extract into a versioned user-selected directory on a supported Ubuntu LTS/systemd host. Run only read-only/version/help commands from the extracted `bin` path without root and record stable output.
5. Confirm plain platform status remains read-only and unsupported or non-systemd environments return documented stable boundary diagnostics without daemon discovery or host mutation.
6. Install one named NetworkCore systemd unit using explicit executable, state directory, snapshot path, and `--confirm`. Record unit pre-write snapshot, exact readback, daemon reload, bounded restart policy, and idempotent reinstall.
7. Introduce an external unit-file change and verify reinstall refuses to overwrite it. Exercise connect, disconnect, restart, status with service unit, reload, forced stop, and uninstall. Confirm each mutation requires explicit confirmation and affects no unrelated unit.
8. Install and remove one explicit subscription refresh timer with redacted test source. Confirm timer/service names, daemon reload, one bounded refresh result, retained refresh status, and no implicit core restart or node switch.
9. Exercise MITM certificate artifact apply/rollback and Ubuntu-style trust-file trust-apply/trust-rollback with explicit cert, key, trust-file, snapshot, and `--confirm`. Confirm private key mode `0600`, precise trust-file readback, refresh result, conflict detection, and rollback restoration.
10. Start an explicitly confirmed HTTP/1.1 MITM session with generated CA material. Record authority/SNI match, SNI mismatch failure, web-PKI upstream verification, bounded request/response rewrite, fail-open script behavior, script hash drift, no-network sandbox, and disable/rollback cleanup.
11. Confirm certificate/public-key pinning bypass, HTTP/2 MITM, and HTTP/3/QUIC MITM are reported unsupported and fail closed where applicable. Confirm no UDP/QUIC listener, browser hijack, system PAC, TUN, DNS, firewall, or default trust backend mutation is introduced.
12. Upgrade by extracting a second verified archive to a separate directory, repointing the named unit through the documented snapshot-protected path, then restoring the previous binary. Confirm service and selected explicit configuration recover.
13. Uninstall the named service and remove only the extracted version directory manually after rollback. Confirm snapshots remain and unrelated units, state directories, trust files, and proxy settings are untouched.
14. Record Linux acceptance as passed only if archive, systemd, subscription refresh, trust-file, MITM HTTP/1.1, upgrade, rollback, and cleanup evidence all pass on a real supported Linux host.

### Protected Evidence Template

```text
release-version=v0.2.0-beta.5
release-state=pending_manual_acceptance|passed|failed
candidate-commit=[commit-sha]
ci-run=[github-actions-ci-url]
release-dry-run=[github-actions-release-url]
linux-artifacts=[redacted-file-list-and-sha256-pass|fail]
windows-artifacts=[redacted-file-list-and-sha256-pass|fail]
windows-msi-acceptance=[pending|passed|failed]
windows-portable-acceptance=[pending|passed|failed]
windows-gui-service-proxy-ca-driver-acceptance=[pending|passed|failed]
linux-archive-systemd-acceptance=[pending|passed|failed]
linux-trust-mitm-acceptance=[pending|passed|failed]
manual-acceptance-overall=[pending|passed|failed]
deferred-items-unaccepted=[comma-separated-item-ids-from-the-deferred-table]
operator=[operator-id]
recorded-at=[utc-timestamp]
```

Keep `release-state=pending_manual_acceptance` until every required Windows and Linux row is passed. A failed or missing row blocks production-ready acceptance and must be fixed or explicitly documented before promotion beyond the maintainer-authorized beta tag. For beta.5, each row covers only the must items in "beta.5 必须项与可推迟项"; for example `windows-gui-service-proxy-ca-driver-acceptance` may pass while W12 is listed in `deferred-items-unaccepted`.

## 客户端人工事项（已迁移）

客户端已连同历史迁到 [AnixOps/anixops-net](https://github.com/AnixOps/anixops-net)。以下人工事项及其状态 marker 现在记录在该仓库的
`docs/manual-intervention.md`，本仓库不再维护：

- Windows managed client（MSI Authenticode 签名、签名 INF 驱动包）、Windows GUI Daily Usability Acceptance、
  Windows 内置引擎与去除第三方内核/SD-WAN 隧道后的真机验收、Windows Tauri/pnpm lockfile 刷新、Alpha Windows Manual Smoke Test；
- Linux GUI Real-Desktop Acceptance（`anixops-net` tarball 与 `.deb`）；
- iOS Activation Status、iOS 真机验收（M1a、WireGuard、全协议导入、订阅规则与策略组、订阅链接与节点切换）、
  iOS Widget And Control Center Setup、iOS App Review Manual Confirmation、iOS TestFlight/App Store Connect Upload Workflow；
- macOS App Signing And TestFlight。

本仓库只保留内核相关的人工事项：Linux artifact 与 managed-service、Linux HTTP/1.1 MITM、HTTP/2/HTTP/3 依赖刷新、
协议出站真机互通，以及 Linux artifact license/NOTICE 确认。

## Linux HTTP/1.1 MITM Acceptance

GitHub Actions covers source contracts, disposable loopback TLS exchanges, and
the Ubuntu-style trust-file command boundary. It cannot certify a supported
Ubuntu LTS host's trust database, browser behavior, certificate pinning, or
real HTTP/2/HTTP/3 application behavior. Before describing Linux HTTPS MITM as
operational, retain the following protected operator evidence without CA keys,
subscription URLs, or full traffic contents:

1. On a supported Ubuntu/systemd baseline, use `networkcore-linux mitm
   certificate apply --confirm` with explicit artifact and snapshot paths.
   Record that the generated CA private key is a regular `0600` file and that
   certificate artifact rollback removes only the matching NetworkCore-created
   files. Do not record the private key or its PEM content.
2. Use explicit `mitm certificate trust-apply --cert-file`, `--trust-file`,
   `--snapshot`, and `--confirm`; capture the before/after trust-file and
   refresh evidence. Use `trust-rollback` and confirm snapshot-verified removal
   restores the prior trust-file state without touching unrelated certificates.
3. Start only an explicitly confirmed HTTP/1.1 MITM session with the generated
   CA material. Record authority/SNI match success, a controlled SNI mismatch
   failure, web-PKI upstream verification, bounded request/response exchange,
   and disable/rollback evidence. A failed start must not leave a new trust-file
   or proxy mutation behind.
4. Send bounded HTTP/1.1 request and response rewrite fixtures through the
   explicit proxy. Capture reject, redirect, header, and allowed content-type/
   body-size rewrite evidence, plus one oversized or disallowed-content failure
   that leaves the original response unmodified.
5. Preserve the JSON report values
   `certificate_pinning_bypass_supported=false`, `http2_mitm_supported=false`,
   and `http3_quic_mitm_supported=false`. Test an application with certificate
   or public-key pinning and confirm its handshake fails closed: NetworkCore
   must not claim a bypass. Confirm HTTP/2 and HTTP/3/QUIC traffic remains out
   of scope and that no UDP/QUIC listener or HTTP/2 interception behavior is
   introduced.
6. For an explicitly configured local script asset, retain its authorized
   SHA-256 and one successful bounded dispatch. Confirm the runner can read only
   its mapped local asset and staged body, is capped at 64 MiB V8 old-space,
   cannot write a file, spawn a child process, load an addon, or reach a network
   endpoint. Trigger a timeout and preserve evidence that its sandboxed Node
   child also exits and the fail-open result is reported as `script_dispatch_failed`,
   not deferred. Replace the asset while the runtime remains active,
   repeat the matching request, and record the deferred fail-open result with no
   Node execution.

## Linux Artifact And Managed-Service Acceptance

GitHub Actions verifies the Linux archive layout, checksum/manifest pair,
attestation request, and injected systemd contracts. It cannot prove a real
Ubuntu LTS/systemd host's privilege boundary, service manager behavior, desktop
proxy restoration, or operator-controlled upgrade and removal. Before treating
the Linux artifact or managed-service path as operational, retain the following
protected operator evidence without subscription URLs, credentials, CA private
keys, or complete log content:

1. Download one tagged Linux archive and its four release files (archive,
   archive checksum, manifest, and manifest checksum). Verify both checksums,
   inspect the manifest file list, and extract into a versioned user-selected
   directory. Confirm the archive has no installer, systemd unit, private key,
   or third-party core binary and that `networkcore-linux version` runs from the
   extracted `bin` path without root.
2. On a supported Ubuntu LTS host with systemd, confirm plain `status` remains
   platform-only and that unsupported or non-systemd environments return the
   documented stable boundary instead of discovering a daemon or modifying host
   state. Preserve only command exit codes and stable diagnostic codes.
3. With a disposable non-root service account, install one named NetworkCore
   unit using explicit executable, state directory, and `--confirm`. Record the
   pre-write unit snapshot, exact readback verification, `systemctl` action
   result, and the unit's bounded restart policy. Reinstall unchanged content
   to prove idempotence, then introduce an external unit-file change and prove
   the operation refuses to overwrite it.
4. Exercise `connect`, `disconnect`, `restart`, `status --service-unit`, and
   `service reload` against that same named unit. Record that each mutation
   requires explicit confirmation, affects no other unit, and that failure does
   not claim a running runtime. Force-stop the service and record the cleanup
   of its owned listener/process and any explicit environment-proxy rollback.
5. Install one explicit subscription refresh timer with a redacted test source.
   Record daemon reload, timer activation, one bounded refresh result, stop,
   and uninstall. Confirm the timer/service pair removal retains the refresh
   status record and does not restart a core or switch a node.
6. Upgrade by extracting a second verified archive to a separate versioned
   directory, preserving the prior directory and its checksum evidence. Point
   the explicitly managed unit at the new binary only through the documented
   snapshot-protected update path, then restore the previous binary and verify
   the service and selected explicit configuration recover. Do not replace an
   archive in place.
7. Uninstall using the original unit name and state directory with
   `uninstall-service --confirm`. Verify only the NetworkCore-owned unit is
   removed, its non-overwriting snapshot remains, no unrelated unit or state
   directory is deleted, and the extracted version directory can then be
   removed manually. If trust-file mutation was exercised, run the matching
   `mitm certificate trust-rollback --confirm` first and retain its readback
   evidence.

These proofs complement the GitHub Actions contracts; their absence means the
Linux artifact and managed-service paths remain source/CI validated rather than
manually accepted on the target host.

## HTTP/2 and HTTP/3 MITM Dependency Lock Refresh

The native MITM path now contains an HTTP/2 data plane
(`crates/engine-native/src/h2_mitm.rs`, design in
`docs/architecture/http2-mitm-design.md`) built on the maintained `h2`, `http`,
`bytes`, `tokio`, and `tokio-rustls` crates. HTTP/3/QUIC is not intercepted;
UDP/443 to MITM hostnames is refused through `plan_native_udp_mitm_decision`
so clients fall back to TCP TLS. Until the steps below are recorded, the
`http2_mitm_supported` and `http3_quic_mitm_supported` markers stay `false`.

Lock refresh for this slice: dispatch `.github/workflows/refresh-cargo-lock.yml`
on the feature branch with `strategy=add-missing`, which resolves only the new
dependencies and keeps existing pins, then commit the downloaded artifact.

Real-host acceptance still required: on Linux and Windows, point Chrome and
Firefox at the explicit HTTP proxy with the MITM CA trusted, open an HTTPS site
in the plugin hostname list that serves HTTP/2, and confirm the browser reports
`h2`, a reject rule blocks its URL, a header rewrite is visible, and a large
download completes unmodified (passthrough). Repeat against an HTTP/1.1-only
origin to confirm the fallback. Record the result and any pinned-certificate
failures here.

The original constraints below still apply. A live HTTP/2/HTTP/3
implementation must use maintained protocol crates for HTTP/2
framing/HPACK and HTTP/3/QUIC/QPACK; it must not add hand-written protocol
parsers to the blocking listener. The maintainer must resolve and commit the
Cargo.lock changes from an authorized GitHub Actions dependency-refresh run,
then run the locked Linux, macOS, and Windows Rust matrix before source or
release markers can claim H2/H3 support. The refresh must also record the
selected crate versions, license/NOTICE review, ALPN behavior, QUIC UDP
listener boundary, bounded stream/body limits, and rollback behavior. No local
dependency resolution, build, or protocol runtime smoke test is allowed.

## Mieru Native Outbound Acceptance

`outbound-mieru` is the built-in Mieru client, written clean-room from
`docs/protocols/mieru.md`. The external Mieru core and its binary allowlist are
gone. CI checks it two ways:

- Loopback contract tests.
- The `REALITY interop (Linux)` job, which runs it against the official `mita`
  package. The package is installed on the runner from the enfein/mieru GitHub
  release and is never redistributed.

CI cannot prove behaviour against a real remote server. Before calling Mieru
production-ready on a platform:

1. Import a test `mierus://` simple share link (or a Clash `type: mieru`
   entry) for a TCP port binding on a remote `mita` server.
2. Browse and download through it on iOS, Windows and Linux.
3. Record the platform, the `mita` version and the result here. Leave out
   addresses and credentials.
4. Confirm that UDP-only links and nodes are reported as unsupported rather
   than failing silently. The UDP transport, multiplexing and low-entropy
   segments are not implemented yet.

## VLESS + REALITY Outbound Acceptance (M1b)

`tls-mimic` and `outbound-vless` are validated in CI only: contract tests, a
direct TLS 1.3 handshake against OpenSSL, and the `REALITY interop (Linux)` job
against Xray-core and sing-box REALITY servers on loopback. CI cannot prove
that a real server survives active probing or that the ClientHello passes a
real-world network filter.

Before describing VLESS + REALITY as usable on iOS, the maintainer records here
(no keys, UUIDs, short ids or server addresses):

- the server software and version, the camouflage target domain class, and
  whether Vision was enabled;
- a capture or JA3/JA4 comparison showing the outbound ClientHello matches the
  current desktop Chrome release it claims to imitate;
- a multi-hour transfer on the target network with no resets or blocks, once
  through `engine-embedded` on an iPhone after M1a wires the outbound in.

## 当前待处理

- 维护分支 `release/*` 的分支保护（[Release Strategy](release-strategy.md#维护分支)）：仓库管理员在 GitHub 设置中为 `release/*` 新建规则集，禁止强推与删除、合并前要求 PR 且 `CI summary` 通过，与 `main` 一致。发布工作流只接受这些分支上成功的 CI，分支保护缺失时维护分支可被直接推送改写。首个维护分支 `release/0.3` 创建前完成。
- 标签保护（[Release Strategy](release-strategy.md#打-rc-标签)）：仓库管理员在 GitHub 设置中为 `v*` 新建标签规则集，只允许 Actions（`Release tag` 工作流）创建标签，禁止他人直接推送、改写与删除。`release.yml` 已对直接推送的 `v0.5.*` 标签要求 `release/0.5` 同一提交上的精确升级/回退证据，但标签保护缺失时仍可绕过 `Release tag` 的发布顺序与工作流检查。首个 `v0.5.0-rc.*` 之前完成。
- Core 0.5 门禁演练：切出 `release/0.5` 前，在 `main`（或将合并的分支）手动派发 `CI` 并勾选 `mesh_upgrade05_rehearsal`，确认升级/回退回执生成；同时确认 `Mesh end-to-end` 中 `v0.4.0` 正式版的 `anixcore` 升级/回退演练通过。
- 内核小版本候选版验收（[Release Strategy](release-strategy.md#候选版rc流程)）：每个 `vX.Y.Z-rc.N` 需要内核维护者用脱敏的上一个小版本配置验证加载、启动、实际连接与回退，客户端维护者把测试构建固定到 RC 提交并在受影响平台验证构建、启动、连接、断开。实际连接与各平台客户端验证无法在本仓库 CI 中完成，结果与负责人记录在该版本发布说明中。
- 发布批准（[Release Strategy](release-strategy.md#用-github-actions-打标签)）：发布负责人在创建每个 tag 前批准准确的版本与提交。0.4 起，负责人核对闭源组网骨干实验床的固定提交与全场景十轮结果，记录验证证据后再批准 RC。正式版批准还需对应最后一个 RC 的验收记录及提交差异。
- 0.3.1 R28 N-7：独立评审人复核嵌入式引擎与独立节点的短名重名标记，记录结论与日期。维护者回挑修复后，在包含该修复的候选提交上完成上述 RC 验收，并核验同一网络内短名解析与状态标记。
- `anixcore` 管理接口默认只许回环（第三方审计 2026-11-25 CORE-01）：升级到包含该修改的内核前，部署方需确认各节点 `management.listen` 是 `127.0.0.1` / `::1`；确需跨主机管理的，改为经 SSH 或 VPN 访问本机回环，过渡期才显式设置 `"insecure_public": true`。同时复核已暴露过的管理令牌是否需要轮换。该项属于实际部署检查，CI 无法证明。
- 首批运维上线环境尚未提供：真实邮件/Telegram 接收渠道、第三方独立 Control 监控、跨地域节点和设备以及维护负责人。当前自动化只能运行测试适配器与代码 CI，不能证明这些真实环境门槛。维护负责人补齐渠道与部署范围后，记录投递/监控/网络/设备及回滚演练证据，再由 CI/CD 推进获准的灰度发布；真实地址与密钥仅放部署系统或密码库。
- 节点内核的地址段拦截（`PUT /v1/rules` 的 `block_cidrs`、`GET /v1/rules/counters`、feature `block_cidrs`）需要重新发布：内核发布包必须从包含 `block_cidrs` 的 networkcore 版本重新构建。发布前出口节点开启“拒绝中国大陆目标”时，Agent 只记一条警告，不下发、不计数。
- Windows TUN 模式（`platform-windows::tun` + `engine-outbound::protect`）只能在真机验收：CI 没有 Wintun 驱动和管理员网络栈。需要在 Windows 10/11 x64 上以管理员运行客户端，确认 Wintun 网卡 `AnixOps Net` 出现、`route print` 有 `0.0.0.0/1`、`128.0.0.0/1`（及 IPv6 `::/1`、`8000::/1`）走该网卡、浏览器与命令行流量经代理、代理服务器连接不回环（任务管理器无 CPU 飙升、连接可用）、断开后网卡与路由消失、默认路由仍在。DNS 防泄漏验收：TUN 开启后 `Get-DnsClientServerAddress` 显示该网卡 IPv4 DNS `172.19.0.2`、IPv6 DNS `fdfe:dcba:9876::2`；`Resolve-DnsName example.com -Server <路由器或运营商 DNS>` 失败，`nslookup example.com`（走网卡 DNS）返回 Fake-IP 或经代理解析的结果；`netsh wfp show filters` 中有名为 `AnixOps Net DNS guard` 的过滤器；断开或结束客户端进程后过滤器消失、物理网卡 DNS 恢复可用；客户端界面在过滤器未能安装（`outside_dns_blocked() == false`）时有提示。换网验收（需要客户端已接入 `WindowsTun::physical_interface_handle` 与 `on_physical_interface_change`）：TUN 开启后从 Wi-Fi 切到有线（插扩展坞后关 Wi-Fi）、再切到手机 USB 共享，以及先在纯 IPv4 网络开启、之后网络获得 IPv6，每次约 1～3 秒内浏览器与命令行流量恢复，不需要断开重连；`Get-NetTCPConnection` 中代理服务器连接的本地地址换到新网卡；拔掉所有网络时连接明确失败（不回环、CPU 不飙升），恢复网络后自动可用；睡眠唤醒后同样恢复。
- 24 h 长稳（`.github/workflows/soak.yml`，F7）需要一台本仓库可用的自托管 Linux runner：GitHub 托管 job 6 h 即被终止，所以每周定时只跑 5.5 h。本仓库是公开仓库，需在组织的 runner group 设置里允许公开仓库使用该 runner（或专门给一台隔离机器打标签，例如 `soak`），runner 用户需要免密 sudo 来创建 TUN 设备（`ip tuntap`）。准备好后手动触发 `Tunnel soak`：`runner=self-hosted`、`hours=24`、`runner_label=<标签>`。门槛：预热后 RSS 斜率 ≤ 1 MiB/h、连接失败率 ≤ 0.1%、结束后无残留 TCP 流和文件描述符。
- 证书固定（`pinned_certificate_sha256` / `pinned_public_key_sha256`，见 `crates/engine-embedded/README.md`「Server certificates」）只对重新生成的出站生效：客户端（AnixOps/anixops-net）保存的出站 JSON 来自旧版导入，不带固定，升级内核后需要客户端重新导入订阅或在启动时用 node-import 重新生成出站，并升级客户端引用的内核版本。内核对“`insecure` 且没有固定”的出站只经 `tracing` 发一条警告，本仓库的可执行文件和客户端目前都没有安装 tracing subscriber，接入日志之前这条警告看不到；客户端最好在节点详情里也标出这类节点。
- WireGuard 换网恢复（整机隧道与路由节点，`crates/outbound-wireguard/src/path.rs`）在 CI 里只用回环 UDP relay 模拟旧路径失效（`crates/engine-embedded/tests/wireguard_packets.rs`、`crates/outbound-wireguard/tests/loopback.rs`），真实的源地址失效（`EADDRNOTAVAIL`）、`IP_BOUND_IF` 换网卡和 IPv6-only/NAT64 网络只能真机确认。需要在 iOS 真机上让整机 WireGuard 隧道在 Wi-Fi 与蜂窝之间来回切换、锁屏休眠后唤醒，在 macOS 上切换 Wi-Fi、插拔网线、断网后恢复：隧道应在几秒内恢复，诊断日志记 `network change: reset 1 sessions, closed 0 connections in … ms`，不再出现 `engine has no network reset`。该项的执行与证据记录在客户端仓库的真机验收清单里。
- 局域网共享的目标检查（`crates/engine-embedded/src/lan_guard.rs`）只覆盖经共享监听端口进来的流（`LanClients`、`LanDecrypting`）。尚未覆盖的后续项：macOS 包隧道充当局域网网关时（其他设备把本机设为网关）进入的流不带 `lan_peer` 标记，不受检查；分流到“服务器在本机”的节点（如本机 127.0.0.1:7890 上另一个代理程序）的流，可由该程序把回环目标直连出去，当前不检查节点自己的服务器地址；局域网设备的 DIRECT 域名在有 `dns` 段时只由该段解析，只有系统或局域网解析器知道的名字（mDNS `*.local`、路由器下发的 `nas.lan`、企业分离 DNS）对手机会解析失败。客户端升级内核引用后，客户端仓库 `docs/phone-debugging.md` 的「安全边界」需说明：手机经共享不能访问电脑的回环、本机各网卡地址（共享端口除外）和链路本地地址，以及可选的 `block_private_networks` 开关（如界面提供）。
- HTTPS 解密的超大消息体（mitm-scripts-12 的剩余部分）：engine-embedded 在消息体超过 `MAX_BODY_BYTES` 时（`crates/engine-embedded/src/mitm/mod.rs` 的 `Body::TooLarge` 分支、`http2.rs` 的 `Collected::TooLarge`）仍把这条消息原样转发，不应用不需要正文的计划（URL 拒绝/重定向、header 规则、`requires-body=false` 的脚本），HTTP/1 连接上之后的请求也全部直通。修法：先用不带正文的计划处理头部与 URL 动作，正文按流式转发，连接继续走解密路径；需要补 HTTP/1 与 HTTP/2 的回归测试（超大正文 + URL 拒绝、header 改写、同一连接上的下一个请求仍被处理）。该项改动 engine-embedded 的转发路径，未在 fix/k5-mitm-policy 中实现。
- 组网节点部署（`apps/mesh-node`，[docs/deploy/mesh-node.md](deploy/mesh-node.md)）：识别现有组网程序的接管数据文件不进本仓库，由私有部署仓库维护，运行时用 `--profile` 传入；新增或修改该文件后需在一台测试机上先 `takeover --dry-run`、再正式接管并 `rollback` 一次，确认报告与恢复结果。`anixops-mesh` 随每个 `v*` 标签发布为静态程序（x86_64、aarch64 musl）与安装脚本，各带 `.sha256` 和制品证明；面板据此生成安装命令中的下载地址与 SHA-256，并在下发前核对证明。节点运行子命令 `run` 合入前，安装脚本只做导入预检和安装，不接管、不启动。真实接管（服务、自启行、手动进程三种装法）只能在真机验收，CI 只用模拟主机覆盖。回滚某一步一直以退出码 7 失败时（同名进程读不到、或进程曾在其他网络命名空间运行），由操作员按报告手工启动该进程后执行 `rollback --forget-process <pid> --confirm` 移除该记录，步骤见部署文档。在其他网络命名空间运行的旧程序不会被接管，需要先手工停止。
- NetworkCore 的首批诊断库不含宿主运行时事件接线。后续实现真实观察源、宿主认证身份和持久化发送适配后，需在 CI 中补 Agent/Control 的端到端验收，再安排环境演练。


## 已完成的人工/外部事项

1. 已确认 GitHub 远端地址：`https://github.com/AnixOps/networkcore_anixops.git`。
2. 已初始化本地仓库并绑定远端。
3. 已为 GitHub CLI 授权 `workflow` scope，使其可以推送 GitHub Actions workflow。
4. 已推送 bootstrap 文件并打通 CI。
5. 已确认 `v0.1.0-alpha.1` alpha Windows 手工 smoke 测试通过；候选 commit 为
   `67e86a84388023df77e53537f3f209b5a05c1682`，CI run 为 `28901464670`，release run 为
   `28901692913`，确认环境为 Windows 11 24H2 x64，且未运行本地构建或测试。
6. 已确认 Linux CLI artifact 使用仓库 `LICENSE` 的 `Apache-2.0`，`NOTICE=not-required`，
   artifact files 为 `LICENSE`；该确认只解除 license/NOTICE 人工门禁，真实二进制仍必须由
   GitHub Actions 的 CI、checksum、manifest、attestation、release notes、rollback 和 publish
   eligibility gates 生成、校验和发布。

## 后续 CI 观察命令

需要观察 CI 时运行：

```bash
gh workflow run ci.yml
gh run list --workflow ci.yml --commit <commit-sha> --limit 2
```

编码 Agent 对当前 commit 只允许进行一次、最多两次上述非阻塞查询。不得使用 `gh run watch`、
无限循环或长时间 sleep。若 run 仍为 `queued`/`in_progress`，记录 commit SHA、workflow、run ID、
run URL 和状态，以 `task_state: pending_ci`、`next_action: resume_after_ci_completion` 交接；失败时
只读取失败 job/step 日志，成功 job 日志不重复下载。

如果 GitHub CLI 不可用，可在 GitHub 网页端进入 `Actions`，选择 `CI`，手动触发 `workflow_dispatch`。

## 客户端跟进：订阅导入保留 TLS/传输层参数（fix/k2-import-tls-fields）

客户端按 git rev 固定内核，以下事项需在 AnixOps/anixops-net 的客户端 PR 中完成，内核无法代做：

- 升级客户端固定的内核 rev 到包含本分支的提交。
- Windows/Linux Tauri 应用（`apps/windows-gui/src/gui/tauri_ui.rs` 选单节点处）：按 `profile_node_id` 过滤已保存选择时同时要求 `outbound_for_node(node).is_ok()`，已保存的节点现在变为不支持时回落到 `single_node_envelope(.., None)`（内核已改为取第一个可运行节点），而不是整份配置失败。
- iOS：`TunnelNodeImport.swift` 保留更具体的 `unsupportedPlugin` 提示。
- 发布说明提示用户刷新订阅或重新导入：已保存的出站是旧导入结果，不会自动更新。
- Surge `sni=off` 目前仍按服务器名发送 SNI（读取器文档注释已说明），是否改为报不支持待定。

## 客户端跟进：分享链接端口后的 `/`、省略端口与 SIP002 百分号解码（fix/k2-share-link）

- 升级客户端固定的内核 rev 到包含本分支的提交。
- 发布说明提示：之前以 `ss://2022-...:<百分号编码密钥>@...` 导入的 SS-2022 节点保存的是未解码的密钥，刷新订阅或重新导入后才能连接；桌面 `embedded_nodes` 缓存的出站 JSON 与 iOS 节点库保存的导入报告不会自动更正。
- iOS/Android 若有各自的分享链接解析器（如 Swift `ShadowsocksNodeLink`），应与内核保持一致：接受 `host:port/?query`、Hysteria2 省略端口为 443、SIP002 明文 userinfo 百分号解码。
- node-import 的 hysteria2 出站目前不读 `hysteria2.server_ports`，端口跳跃列表只作为元数据保留，节点使用连接端口。

## 客户端跟进：订阅节点稳定 id（fix/k2-node-id）

订阅节点的 id 改为与名称、位置无关的稳定 id（规则见 `docs/architecture/subscription-node-ids.md`），升级内核后所有订阅节点的 id 都会变。客户端（AnixOps/anixops-net）按 git rev 固定内核，以下事项必须在客户端 PR 中完成，否则升级后第一次加载就会丢失用户的选择：

- 升级客户端固定的内核 rev 到包含本分支的提交。
- 迁移（必须，保留一个版本即 1.0.x）：升级后第一次加载**本地已保存的订阅内容**时（刷新之前），对保存的旧 id 用 `config_core::node_id::find_node`（或 node-import 报告里的 `ImportedNode.legacy_id`）找到节点，把新 id 写回。旧 id 依赖位置，刷新后的新内容不要再按旧 id 查找。要迁移的位置：
  - client-core：`state.selected_node`、`group_choices`、按 id 保存的 NodeEdits（`changed`/`removed`）。
  - Windows/Linux Tauri：`profile_node_id`、`embedded/profile.json` 里的策略组默认值、`embedded_nodes` 缓存、`node-edits.json`、`profile_node_catalog`。`single_node_envelope` 已按旧 id 回退并返回带新 id 的节点，调用方要把返回节点的 id 写回 `profile_node_id`。
  - iOS/macOS：`NodeLibrary.selectedID`、`groupSelections`、联动组 default、保存的 `nodes[].id`、延迟缓存的键。iOS 保存的是导入报告而非原文时，可按 `legacy_id`，或按名称 + server + port 与保存的节点匹配。
- 刷新后的兜底（建议）：所选 id 不在新节点列表里时回退默认节点并提示用户“所选节点已不在订阅中，已改用 X”，不要静默切换；提示文案进三端字符串目录（简中、繁中、英文）。
- 客户端测试：刷新时在列表开头插入节点、重排、改名后所选节点和策略组选择不变；旧 id 迁移测试。
- 发布说明提示：节点 id 格式改变；更换服务器地址、端口、传输或 SNI 的节点会被当作新节点。

## 客户端跟进：Windows 托管文件、系统代理与 TUN DNS（fix/k5-platform）

客户端（AnixOps/anixops-net）按 git rev 固定 platform-windows，以下事项必须在客户端 PR 中完成：

- 升级客户端固定的内核 rev 到包含本分支的提交。
- `WindowsProxySnapshot` 新增 `winhttp_untouched`、`applied`、`connections`：客户端里手写该结构体的地方（如 `startup.rs` 的字面量）要补上字段；已保存的旧快照照常反序列化。
- 托管文件：客户端读取 envelope、插件等托管目录下的文件改用 `platform_windows::managed_files::read_managed_file`；HTTPS 解密插件库（`write_library` 等）及其他“写 `.tmp` 再改名”的写入改用 `write_managed_file_atomic`；启动时对用到的托管子目录调用 `ensure_managed_directory`。托管配置里引用的 envelope、根证书与私钥路径必须在 `%ProgramData%\AnixOps` 内，否则 `read_managed_config` / `write_managed_config` 报错。
- 系统代理：连接改用 `WindowsSystemIntegration::apply_system_proxy` / `restore_system_proxy`（按连接保存与恢复，含 PAC、自动检测与拨号/VPN 条目），不再调用 `apply_winhttp_proxy`；`apply_current_user_system_proxy` 只处理 LAN 平铺值，保留给旧路径。断开、恢复与 `uninstall --purge` 时对旧版本留下的 WinHTTP 残留调用 `restore_winhttp_proxy_if_unchanged`（只在仍是旧版写入的值时恢复，残留清为无代理）。
- 连接后用 `read_current_user_effective_proxy` 与 `WindowsEffectiveProxy::routes_through` 判断浏览器是否真的经过本地代理；为假（自动配置脚本、自动检测或组策略 `per_machine_policy`）时提示用户并建议改用 TUN 模式。提示文案进三端字符串目录（简中、繁中、英文），不要把“已验证”状态建立在注册表值上。
- TUN：`WindowsTunSettings` 新增 `dns6`、`block_outside_dns`（客户端用 `..Default::default()` 无需改动）；连接后读取 `WindowsTun::outside_dns_blocked()`，为假时显示 `outside_dns_block_error()` 的提示（文案进三端字符串目录）。
- Tauri 退出（`RunEvent::Exit` / 关机）时先恢复系统代理、关闭 TUN，再退出进程；WFP 过滤器在进程退出时由系统移除，WinINet 设置不会自动恢复。
- 发布说明提示：Windows 连接不再修改机器级 WinHTTP 代理；TUN 模式下显式查询局域网 DNS（如 `nslookup name 192.168.1.1`）会被阻止。

## 客户端跟进：iOS 脚本内存预算与内存压力（fix/k6-scripts-mitm）

内核在 iOS 上把 MITM 脚本的内存预算降到 16 MiB（单次调度堆 6 MiB，大脚本的堆不超过预算总额），调度连同正文副本（正文的 4 倍）一起计入预算，字节码缓存与源码缓存各降到 2 MiB，并新增运行时控制 `memory_pressure`。以下事项需在客户端（AnixOps/anixops-net）完成：

- 升级客户端固定的内核 rev 到包含本分支的提交。
- iOS `PacketTunnelProvider.watchMemoryPressure`：收到 `DispatchSource` 的 `.warning` / `.critical` 时经 `networkcore_ios_runtime_control` 发送 `{"cmd":"memory_pressure","level":"warning"}` / `"critical"`，压力解除（或之后一段时间没有新事件）时发送 `"normal"`；目前只记日志。配置没有插件脚本时内核返回 `this config runs no plugin scripts`，客户端忽略即可。
- `critical` 期间脚本不运行、报文原样放行（`skipped_runs` 计数），客户端可在脚本诊断里显示该计数与当前级别；文案进 iOS 字符串目录（简中、繁中、英文）。
- iOS 上源码超过约 2 MiB 的脚本可能因堆上限解析失败（失败码 `script.memory_limit`），App 仍接受最多 4 MiB 的脚本（`MitmScript.swift`）：导入时提示该脚本在 iOS 上可能无法运行，文案进字符串目录。
- 真机验收：开启 4 个改写约 1 MiB JSON 响应的 `requires-body` 脚本，同时触发 4 个响应，记录 NE 的峰值 phys_footprint，确认低于系统限制且不被 jetsam 结束；在 Xcode 的 Simulate Memory Warning 下确认脚本暂停、恢复后照常运行。

## 后续预计人工事项

iOS/macOS（Apple Developer、App Store Connect、TestFlight、App Review）与 Windows 代码签名相关的人工事项随客户端在 AnixOps/anixops-net 跟踪。

后续涉及新的平台 release artifact、artifact 范围扩大或 license/NOTICE 来源变化时，还需要人工处理：

- 对应平台或新增 artifact 文件集合的 license/NOTICE 文本确认；Linux `networkcore-linux` 当前范围已确认，
  但范围变化前不得复用旧确认绕过 release gates
- GitHub Environments、protected tags、branch protection 和 release approval policy 配置
- 第三方发布渠道账号、API token、税务或合规材料确认

## Linux Artifact License/NOTICE Confirmation

以下字段是 release readiness 读取的机器状态。license/NOTICE 人工确认已完成；
该确认只允许进入后续 GitHub Actions gates，不表示可跳过 CI、checksum、manifest、
attestation、release notes、rollback 或 publish eligibility。

```text
linux-artifact-release-state=confirmed-release-path
linux-artifact-license-notice-status=confirmed
linux-artifact-license-notice-source-contract=docs/architecture/linux-artifact-license-notice-confirmation.md
linux-artifact-license-notice-transition-contract=docs/architecture/linux-package-license-notice-transition-validation-contract.md
linux-artifact-license-notice-transition-commit=independent-manual-confirmation-commit
linux-artifact-license-notice-confirmed-at=2026-07-08
linux-artifact-license-notice-confirmed-by=operator
linux-artifact-license-notice-scope=networkcore-linux
linux-artifact-license-notice-license-source=LICENSE
linux-artifact-license-notice-notice-source=not-required
linux-artifact-license-notice-artifact-files=LICENSE
linux-artifact-license-notice-package-linux=eligible-after-ci-and-release-gates
linux-artifact-license-notice-release-assets=eligible-after-package-signing-checksum-and-rollback-gates
```

`package-linux` 和 release assets 仍必须遵守
`docs/architecture/linux-package-license-notice-transition-validation-contract.md`、同 commit CI、
checksum/manifest、attestation、release notes、rollback 和 publish eligibility gates。

## 组网模块黑盒互通对端（M3 前完成）

`docs/architecture/mesh-module.md` 的黑盒互通测试需要对方官方发布的二进制作为测试对端。为了不在仓库里出现对方名称，下载信息放在仓库变量里，由维护者在 Settings → Secrets and variables → Actions → Variables 中设置：

- `MESH_PEER_URL`：固定版本的 Linux x86_64 发布包下载地址。
- `MESH_PEER_SHA256`：该发布包的 SHA-256。
- `MESH_PEER_EXE`：发布包解压后，节点可执行文件的文件名（工作流按它在解压目录里查找，必须恰好一个匹配；仓库里因此不出现该名称）。

当前固定的版本是 2.6.4（Linux x86_64 发布包，约 25.5 MB）。升级版本时三项一起更新，并核对 `docs/protocols/intranet-mesh.md` 中对该版本行为的记录。

使用这些变量的是独立的工作流 `.github/workflows/mesh-interop.yml`（说明见 `docs/mesh-interop.md`）：它是额外的互通测试，不是必需检查，不阻碍合并。变量缺失时该工作流的下载步骤失败并提示本节，不会跳过；下载的发布包必须通过 `sha256sum -c` 才会使用。该二进制只在 CI 中作为独立进程运行，不链接、不复制、不随产物分发。

维护者还需要知道：

- 该工作流在拉取请求上默认不运行；给拉取请求加标签 `ci:interop`（标签不存在时先在仓库里创建）后才运行。
- 定时、手动与 `main` 推送的运行失败时，会在带标签 `mesh-interop` 的问题单里追加评论或新建「组网原版互通测试失败」；问题单由维护者读完日志后手动关闭。

## 超大旧网不能直接建桥（机主与管理员）

组网规范 §11.2：桥接节点的旧网实例只能接收不超过 8 MiB 的全量同步，连接图最多 4096 个节点。旧网超过 4096 个节点，或估算全量同步超过 8 MiB 时，部署层拒绝建桥，并在面板给出原因（节点数或估算大小）。我方不改原版节点的配置，也不拆分旧网。处理方式：先挑一部分节点由我方节点程序接管（需要机主同意安装 Agent 或独立安装命令），迁入区域网络，等旧网缩小到上限以内再建桥。上限是否需要调整，等现网实测原版全量同步的大小后再定。

## 安全模式旧网中原版节点的防火墙（机主手工）

组网规范 §19.2 第 5 条：原版节点以安全模式参与网络时，参考实现会在对端认证之前下发会话根密钥。负责人已决定（2026-11-25）禁止原版节点直接加入区域网络（规范 §8.3.1、§15.11.1），所以这只涉及以安全模式运行的旧网（`kind = legacy` 且 `secure_mode = true`）。原版节点不由我方接管，部署层不能替它配置防火墙；需要时由机主手工把组网监听端口（TCP 与 UDP）只开放给本网络成员的地址。使用动态地址的成员无法列入白名单，只能放宽到其所在网段或不做限制。界面对这类旧网显示「含原版节点，保密性受限」。原版节点要加入区域网络，必须先改由我方节点程序接管。

## 外部网络桥接节点的主机防火墙与 IPv6 转发（管理员）

组网规范 §15.12（需求 R36），实现见 `docs/architecture/mesh-bridge.md`。桥接节点的规则放在独立的 nftables 表中，只放行或丢弃自己涉及的流量。nftables 中一张表的放行不能推翻另一张表的丢弃，所以：

- 主机上另有防火墙在 forward 方向默认丢弃时（例如某些容器运行时把 forward 默认策略设为丢弃，或主机防火墙未放行转发），需要管理员在该防火墙中放行「组网网卡 → 外部网卡」及其回程，否则桥接流量被它丢弃。内核不替其他防火墙改配置。
- 内核只在需要时打开 IPv4 转发，并在最后一个桥接拆除后恢复原值；IPv6 转发从不修改（打开后 Linux 会在默认设置的网卡上忽略路由通告）。桥接带 IPv6 外部地址时，状态中出现告警 `external_bridge_ipv6_forwarding_off`，需要管理员确认主机 IPv6 地址来自静态配置或已设置 `accept_ra = 2` 后，手工打开 `net.ipv6.conf.all.forwarding`。
- 外部网络桥接（内核 0.4.0 起默认开启，2026-12-04 维护者决定；写 `false` 可逐项关闭）：省略 `mesh_external_bridge` 时，Linux 上的 `anixcore` 启动只探测 nftables（不取主机锁）并检查主机目录，成功后声明 `mesh_external_bridge`；主机锁只在经认证的 `PUT /v1/mesh` 装入带 `external_bridge` 的网络时才取，没有桥接时放开，所以同一主机上的 `anixops-mesh run` 子网路由或第二个节点程序不受影响，不必为此写 `false`：子网路由持锁并保留活动标记时，先运行的路由与后启动或升级重启的 `anixcore` 互不影响，`anixcore` 启动只试一次锁，不清理、不等待、不告警，照常声明能力。锁被占时只有带 `external_bridge` 的网络被拒绝并带 `external_bridge_lock_held`，其余网络与节点状态不变。非 root 或主机目录不存在时不声明能力，只有带 `external_bridge` 的网络带 `external_bridge_lock_held`（没有桥接的网络与顶层不带）；没有 `nft` 的主机启动时打印一行说明。需要保持旧行为（不探测、不声明）的运维在 `anixcore` 配置中写 `"mesh_external_bridge": false`。面板只有在节点声明 `mesh_external_bridge` 后才能下发 `external_bridge`。
- 把 `mesh_external_bridge` 从开改回关后，内核在下次启动时按标记清除桥接表，但不再声明能力，Agent 观察不到这次清理，该网络在 Agent 一侧会一直带着 `external_bridge_downgrade_residue`，面板也不释放地址保留（#395 审计 M1）。确认 `nft list tables` 中已没有 `anixops_bridge_` 开头的 `inet` 表后，由运维删除 Agent 状态目录中 `/var/lib/anixops-agent/mesh/bridged.json` 里对应的记录（只有这一个网络时可删除整个文件）。另外，v0.3.0 起内核的配置已认识 `mesh_external_bridge` 等五个开关字段，回退到 0.3.x 不会因这些字段拒绝配置；回退的风险是 0.3.x 与 0.4.0-rc.1 默认关闭，没有写 `true` 时能力消失，Agent 重写 `anixcore` 配置时要保留已写的开关（#395 审计 I2，#559 审计 M-4）。
- 节点程序崩溃后，下次启动会清除残留的桥接规则（规范 §15.12 第 9 条；依据主机级标记 `/run/anixops-mesh-host/bridge-active`（没有 `/run` 的主机如 OpenWrt 上为 `/var/run/anixops-mesh-host/bridge-active`，`anixops-mesh host-dir` 打印主机目录），任何节点程序启动时持锁清理，与开关无关），但不改 IPv4 转发：它无法判断主机原先是否打开。若主机原本不转发，且该节点不再承担桥接，由管理员把 `net.ipv4.ip_forward` 改回 0。内核降级到不声明 `mesh_external_bridge` 的版本前，应先停掉旧内核（退出时清除规则），否则由运维删除名称以 `anixops_bridge_` 开头的 `inet` 表；删表前先用 `nft list table inet <表名>` 记下其中的 `allow`、`routes` 名单，删表后按来源和目的删除经桥接的连接跟踪条目（如对每对网段执行 `conntrack -D -s <来源> -d <目的>`），否则已建立的连接会继续通信直到超时（规范 §15.12，#357 复核 Y3）。
- 桥接节点需要安装 nftables（`nft` 位于 `/usr/sbin`、`/sbin` 或 `/usr/bin`），内核版本需支持 `inet` 表的源地址转换（Linux 5.2 及以上）。缺少时应用失败，告警 `external_bridge_apply_failed`。
- 状态中出现 `external_bridge_lock_held`：同一主机上另有节点程序持有 `/run/anixops-mesh-host/host.lock`。启动清理只试一次锁，不等待，也不给出该告警（标记在、锁被活着的进程占着时，标记归持锁者）；装入桥接网络时等约 1 秒（6 次），之后不再自行重试：装入取不到锁时只有该网络带告警，下一次 `PUT /v1/mesh` 再试，取到后告警消除。用 `fuser -v /run/anixops-mesh-host/host.lock`（或 `lsof`）找出持锁进程；`detail` 若是主机目录 `/run/anixops-mesh-host/` 的问题（目录缺失而节点不是 root、是符号链接、组或其他用户可写、属主不符），按 `detail` 修正：目录应为 0700，属主为节点运行的用户；它是多余的实例时停掉它，然后重启本节点程序。同一主机只应有一个承担桥接的节点程序。同宿主说明：持有主机锁的子网路由（`anixops-mesh run` 在进程退出前一直持有；受管模式的子网通告在路由器运行期间持有，其网络被删除或替换、且没有带桥接的网络时放开）期间同一主机上另一个进程的桥接网络被拒绝（`start_refused`，`external_bridge_lock_held`），这是预期行为，不是故障；要让另一个进程桥接，须先停掉该子网路由，或把桥接放到持锁的进程里。`detail` 若指出锁文件 `host.lock` 属于其他用户、无法打开：在目录属主不是 root 的主机（OpenWrt）上，新版的 root 进程会把自己建的锁文件交给目录属主，所以这通常是旧版本或手工操作留下的 root 属主文件；以 root 删除该文件后重启节点程序。`detail` 若指出文件有多个硬链接或属主不符，同样检查是谁放入的，删除后重启。
- 状态中出现 `external_bridge_cleanup_failed`：启动时有活动标记（或放开主机锁时），但清理没有完成（放开时失败则本进程保留锁与标记，下次放开或装桥接时重试），`detail` 为原因（找不到 `nft`、删表失败、删除连接跟踪条目失败，或标记内容无法读取）。按原因修复（安装 nftables 与 conntrack 工具、确认以 root 运行）后重启节点程序，清理成功后告警消除、标记删除。标记内容无法读取时，内核已删除全部 `anixops_bridge_` 表，但不知道哪些连接还要删除：运维按上文删除经桥接的连接跟踪条目（或重启主机），确认后删除 `/run/anixops-mesh-host/bridge-active` 并重启节点程序。告警期间面板不释放该网络的地址保留。
  - 标记含 `"lost"`（`detail` 说明桥接表的名单读不出）：内核已删除桥接表，但不知道要删除哪些连接跟踪条目，此后启动清理即使成功也不删除标记，告警持续，桥接保持拒绝，直到运维手工删除标记。步骤：先 `cat /run/anixops-mesh-host/bridge-active` 读出标记；再按外部网络的网段与虚拟子网列出连接跟踪条目，`conntrack -L -s <外部网段 CIDR>` 与 `conntrack -L -d <外部网段 CIDR>`；用 `conntrack -D -s <来源> -d <目的>` 删除（该主机可以接受时也可 `conntrack -F` 清空全部）；然后 `rm /run/anixops-mesh-host/bridge-active` 并重启节点程序。也可以直接重启主机，它同时清空连接跟踪与 `/run` 下的标记与主机目录。
- 活动标记在 `/run`（挂载命名空间），桥接表在网络命名空间：在容器或独立网络命名空间中运行节点程序时，同一网络命名空间里的所有节点程序必须看到同一个 `/run`，各命名空间之间也不要共享 `/run`，否则一个命名空间的标记会让另一个命名空间的进程去清理（或漏掉清理）（#395 审计 R6）。
- 开发构建：#347 至 #395 之间（未发布）的节点程序崩溃时不写标记，留下的 `anixops_bridge_` 表不会被新内核自动清除，需按上文手工删除（#395 审计 L4）。正式发布的内核 0.3.0 起都写标记。

## 组网区域间骨干默认开启（运维，内核 0.4.0）

- 区域间骨干（规范 §17.3，内核 0.4）（内核 0.4.0 起默认开启，2026-12-04 维护者决定；写 `false` 可逐项关闭）。省略 `mesh_backbone` 时节点声明该能力，但只有收到含 `backbone` 节的 `PUT /v1/mesh` 才成为边界节点；写 `"mesh_backbone": false` 则不声明并拒绝该节。面板只有在节点声明 `mesh_backbone` 后才能下发 `backbone` 节。v0.3.0 起的内核已认识该字段（回退到 0.3.x 不会拒绝配置），但 0.3.x 与 0.4.0-rc.1 省略时默认关闭、不声明该能力；Agent 重写 `anixcore` 配置时也要保留该字段。

## 组网自定义路径默认开启（运维，内核 0.4.0）

- 自定义路径（`routing.paths`，规范 §17.2）（内核 0.4.0 起默认开启，2026-12-04 维护者决定；写 `false` 可逐项关闭）。省略 `mesh_paths` 时节点声明该能力，仍只有收到 `routing.paths` 才应用路径；写 `"mesh_paths": false` 时节点不声明 `mesh_paths`，带 `routing.paths` 或 `node.waypoint_relay: true` 的 `PUT /v1/mesh` 整份返回 400（`paths_disabled`），运行中的网络不变。独立运行的 `anixops-mesh run` 不受该开关约束。面板与 Agent 只在节点声明 `mesh_paths` 后下发路径。v0.3.0 起的内核已认识该字段（回退到 0.3.x 不会拒绝配置），但 0.3.x 与 0.4.0-rc.1 省略时默认关闭、不声明该能力；Agent 重写 `anixcore` 配置时也要保留该字段。

## 组网宿主组默认开启（运维，内核 0.4.0）

- 宿主组（`host_groups`，规范 §15.7，内核 0.4）（内核 0.4.0 起默认开启，2026-12-04 维护者决定；写 `false` 可逐项关闭）。省略 `mesh_host_groups` 时节点声明该能力；写 `"mesh_host_groups": false` 时节点不声明 `mesh_host_groups`，任一网络带非空 `host_groups` 的 `PUT /v1/mesh` 整份返回 400（`host_groups_disabled`），运行中的网络不变，组地址段不通告、不进入 DNS 应答与反向区。设备模式不声明该能力。面板与 Agent 只在节点声明 `mesh_host_groups` 后下发 `host_groups`。v0.3.0 起的内核已认识该字段（回退到 0.3.x 不会拒绝配置），但 0.3.x 与 0.4.0-rc.1 省略时默认关闭、不声明该能力；Agent 重写 `anixcore` 配置时也要保留该字段。

## 组网宿主组的部署要求（面板与机主）

- 自定义路径按全网宿主组校验（面板，需求 R25）：内核只按本机收到的 `host_groups` 拒绝落在组地址段内的 `to_subnet`。未声明 `mesh_host_groups` 的节点收不到 `host_groups`，它上面的路径不受这条约束，所以面板下发 `routing.paths` 前须按本网络全部宿主组自行校验，不论该节点是否声明 `mesh_host_groups`。
- 虚拟机的下一跳随通告切换（机主，规范 §15.7 第 5、6 条）：其他节点只认当前通告组地址段的网关为组内源地址的来源。部署了备用网关的组，宿主网桥上虚拟机的默认网关须跟随当前通告者（例如两台网关共用一个随通告迁移的网关地址），否则切换后、以及网关停机撤回后的 3 秒内，虚拟机发出的包会被对端丢弃。
- 有宿主组的网络，所有完整节点都应开启 `mesh_host_groups`（运维与面板，需求 R25）：未开启的节点收不到 `host_groups`，不会把其他成员通告的组内更长前缀（如单台虚拟机的 /32）记为冲突，仍按最长前缀选中。另外，非网关成员精确通告整个组地址段，或通告包含组地址段的更宽前缀时，接收方无法与真正的网关区分（路由信息不带实例 ID）：精确通告与网关并列选择，更宽前缀只在两台网关都离线时生效。这与普通子网通告的信任模型相同，彻底解决需先改规范（路由信息带网关身份），列为待定。面板分配组地址段时也须避开其他区域的汇总网段（规范 §15.7 第 1 条），否则边界节点自己到不了本区的组。
- 本机当前是否在通告某组可从状态读出（机主）：`GET /v1/mesh` 的 `networks[].hostGroups[]` 给出每个组的 `role`、`advertising` 与 `withheld`。部署工具（例如 keepalived 的 track 脚本）可据 `advertising` 切换虚拟机的下一跳，不必只靠观察路由。独立节点状态行仍不含该字段。升级前核对（运维，需求 R21）：每个网络的 `subnets.advertise`、`external_bridge.routes` 与本机担任网关或备用网关的宿主组数合计须不超过 256；原先超限、靠截断运行的配置，升级后独立节点不会启动，受管 `PUT /v1/mesh` 返回 `Invalid`（400，`subnets_over_limit`）。
- macOS 网关对宿主组只转发、不做地址转换，Windows 节点不能担任宿主组网关（机主与面板，需求 R21，审计 L-6）：macOS 的 pf `nat` 规则只针对普通通告子网，组地址段只开转发，所以组内虚拟机或主机必须把区域虚拟子网的路由指回该网关（通常就是它们的默认网关），否则回程到不了。Windows 的 WinNAT 按内部前缀转换、不能排除目的地，Windows 节点无法在不转换地址的前提下承载组地址段，因此让出全部组地址段（告警 `advertise_withdrawn`：Windows cannot carry host group ranges without address translation; this node does not advertise them, so the group needs a gateway on another platform），该组须有另一平台的网关承载；普通通告子网的 WinNAT 行为不变。macOS 与 Windows 的主机侧告警随 `host_groups` 的变化更新，已从组中删除的地址段不再列出。面板后续：不要选 Windows 节点作为宿主组的网关或备用网关；Windows 网关会在状态 `hostGroups[].withheld = true` 中显示该组地址段，并带告警 `advertise_withdrawn`，面板可据此提示。

## 组网区域测量默认开启（运维，内核 0.4.0）

- 区域归属与迁区测量（实现附录 D.9，内核 0.4）（内核 0.4.0 起默认开启，2026-12-04 维护者决定；写 `false` 可逐项关闭）。省略 `mesh_regions` 时节点声明该能力，仍只有收到 `region` 才启动测量；写 `"mesh_regions": false` 时节点不声明 `mesh_region_probe` 与 `mesh_region_request_state`，带顶层 `region` 或任一网络带 `region_request`（均含 `null`）的 `PUT /v1/mesh` 整份返回 400（`regions_disabled`），运行中的网络不变，不启动区域测量与边界探测应答器，`region_probe` 恒为 `null`。无 Agent 设备模式在 `enroll --regions` 之后声明 `mesh_region_probe` 与 `mesh_region_request_state`（设备自行启用，不读 `anixcore` 配置）。面板与 Agent 只在节点声明 `mesh_region_probe` 后下发 `region`。v0.3.0 起的内核已认识该字段（回退到 0.3.x 不会拒绝配置），但 0.3.x 与 0.4.0-rc.1 省略时默认关闭、不声明该能力；Agent 重写 `anixcore` 配置时也要保留该字段。

## Windows 组网主机锁跨会话互斥（维护者实机确认）

组网主机锁（`platform-windows` 的 `create_host_wide_object`）放在私有命名空间 `AnixOps` 中，边界只含 Administrators SID、不含会话号。按微软「Object Namespaces」文档，私有命名空间只由名称与边界确定，所以会话 0 的服务与用户会话中以管理员身份运行的客户端应打开同一个对象、相互排斥。CI 只能在单个会话内验证，需在一台 Windows 实机上确认一次：先启动组网服务（会话 0），再在交互会话中以管理员身份启动客户端的组网，客户端应因主机锁已被持有而拒绝接管（反之亦然）；非提升的进程无法进入该命名空间（Administrators SID 在其令牌中为仅拒绝），应同样被拒。结果记录在本节下方。

## 独立运行的路由器无法覆盖子网路由（机主）

组网规范 §15.4：子网与本机已有路由重叠时，该子网判为本地、不经组网转发；管理员可用 `PUT /v1/mesh/subnet_route` 把它改为经组网转发。覆盖只保存在 Agent 管理模式的状态目录中，独立 `run`（OpenWrt 上只装网页插件、不装 Agent 的方式）不提供覆盖。OpenWrt 默认为私有前缀下发 `unreachable` 路由，这类路由器上的成员子网可能因此一直判为本地，目前无法补救。处理方式：需要这些子网经组网转发的路由器改用 Agent 管理模式；或由机主手工删除对应的 `unreachable` 路由（重启或网络重载后会恢复）。独立模式是否支持覆盖在 0.3.1 再定。

## macOS 完整节点取不到 pf 令牌时手工释放（机主）

`anixops-mesh run` 在 macOS 上用 `pfctl -E` 取得 pf 引用令牌，退出时用 `pfctl -X` 释放。如果 `pfctl -E` 成功了，但输出里读不到令牌，节点会启动失败，并报 `pfctl -E gave no token`。这时 pf 的这个引用会一直保留到重启。不想重启的话，可以手工释放：

1. 运行 `sudo pfctl -s References`，找到时间与这次启动相符的令牌。
2. 运行 `sudo pfctl -X <令牌>` 释放它。

如果 pf 原本就是开着的，或者还有其他程序持有令牌，不要释放别人的令牌。

## 旧版节点程序读不出新版主机标记（运维）

内核 0.4 起，Linux 完整节点（`anixops-mesh run`）在开启 IPv4 转发前，会在主机标记 `/run/anixops-mesh-host/bridge-active` 中写入字段 `ipv4_forward_was_off`，以便崩溃后的清理或 `restore-host` 把转发恢复为 0。旧版节点程序（包括旧版 `anixcore` 的外部网络桥接）不认识这个字段，会把标记当作读不出：表照常删除，但标记保留，外部网络桥接一直被拒绝启动（`external_bridge_cleanup_failed`）。同一台主机上新旧版本混用，或从新版降级到旧版时，先停止所有节点程序，确认没有进程持有 `/run/anixops-mesh-host/host.lock`，再执行新版的 `anixops-mesh restore-host`（会按标记恢复转发并删除标记）；没有新版程序时手工删除该标记文件，并按需自行确认 `net.ipv4.ip_forward` 的取值。标记位于 `/run`，重启主机后也会消失。

## 旧式主机锁与活动标记清理（运维）

从 0.6 起，节点只使用主机目录内的锁和活动标记。仅使用旧锁的进程与新版在同一主机上运行时无法互斥。若同机曾有节点仅使用旧式路径，或发现 `/run/anixops-mesh-host.lock`、`/run/anixops-mesh-bridge-active`、`/var/run/anixops-mesh-host.lock` 或 `/var/run/anixops-mesh-bridge-active`，升级前按以下步骤处理。

1. 停止同机所有节点服务和手工运行的节点进程，暂停服务管理器、容器编排器等负责拉起它们的管理程序或相关自动重启配置，确认所有节点进程已退出。
2. 在原节点的挂载与网络命名空间中，以 root 使用与主机架构匹配的 **0.5.x 系列的最新正式版（不低于 v0.5.2）** 二进制。它在 `/run` 为目录时选择 `/run`，否则选择 `/var/run`。若所选目录有旧锁、旧标记或主机目录内的活动标记，执行 `/path/to/recovery/anixops-mesh restore-host`。它持锁清理主机规则、连接跟踪条目和标记中记录的转发状态。仅剩无人持有的旧锁文件时可保留。
3. 若两个目录独立且 `/var/run/anixops-mesh-bridge-active` 仍存在（含悬空链接），在原节点网络命名空间内执行下列命令。将示例路径换成第 2 步所用的同一恢复二进制的绝对路径，确保该路径位于两个运行时目录之外。私有挂载命名空间中的 `/run` 将指向原来的 `/var/run`。

   ```sh
   unshare -m -- sh -ec '
       mount --make-rprivate /
       mount -o bind /var/run /run
       exec /path/to/recovery/anixops-mesh restore-host
   '
   ```

4. 确认执行过的恢复命令均退出为 0、输出含 `"restored": true`，并在原挂载命名空间确认 `/run/anixops-mesh-bridge-active` 与 `/var/run/anixops-mesh-bridge-active` 均不存在（含符号链接），再启动新版。若命令失败或任一标记仍存在，保持服务停止。按诊断检查锁、标记可读性、nftables、连接跟踪和 IPv4 转发恢复情况。若诊断含 `lost`，还须按[外部网络桥接清理步骤](#外部网络桥接节点的主机防火墙与-ipv6-转发管理员)处理残留连接，旧标记中的记录可能已转移到本次所清理运行时目录内的 `anixops-mesh-host/bridge-active`。

回退到仅使用旧式标记的节点前，先停止 0.6 节点及其自动重启。在原节点的挂载与网络命名空间内，以 root 运行仍安装的 0.6 `anixops-mesh restore-host`。确认命令退出码为 0 后，再替换程序并启动旧节点。若清理失败，保持服务停止并按诊断处理。

## 合并队列的一次性设置（机主）

CI 已支持合并队列（`merge_group` 事件；见 `AGENT.md`「合并队列」）。在仓库设置里做一次下列操作后才会生效：

1. Settings → General → Pull Requests：开启 Allow auto-merge。
2. Settings → Rules → Rulesets：给 `main` 的规则集开启 Require status checks to pass，只需列入 `CI summary`；并开启 Require merge queue，参数：合并方式 Squash，build concurrency 3，min group size 1，max group size 5，wait time 5 分钟，timeout 120 分钟，只合并不失败的 PR（Only merge non-failing pull requests）。

macOS 与合并队列无关：只在夜间运行（main 上 `ci.yml` 的 `workflow_dispatch`，`nightly=true`，外部定时任务每天伦敦时间 04:00 触发；定时任务停了就手动触发：`gh api repos/AnixOps/AnixOps-core/actions/workflows/ci.yml/dispatches -X POST -f ref=main -f 'inputs[nightly]=true'`）和发版验证运行，PR 与合并队列不跑；夜间失败由 CI 自动开 `nightly-macos-failure` issue，当天修。

## OpenWrt 签名软件源的一次性设置（机主）

从 0.5 起，发布流程可以把最新的正式版本发布为签名的软件源（GitHub Pages；用法见 `docs/deploy/openwrt.md`「签名的软件源」）。仓库是公开的，签名只在 GitHub 托管的 runner 上进行，私钥放在受保护的环境里。下列操作做完之前，仓库变量 `OPENWRT_FEED` 不应设为 `1`（未设置时发布流程完全不涉及软件源）；设为 `1` 后，缺私钥、缺公钥或签名不能用已提交的公钥验证都会使发布流程失败，而不是跳过。

1. 在离线的机器上生成密钥（需要 Docker 与 OpenSSL），私钥离线备份两份，不要放进仓库、聊天或 CI 日志：

   ```sh
   mkdir feed-keys && cd feed-keys
   # opkg（OpenWrt 23.05、24.10）：usign（Ed25519）密钥对，用 OpenWrt 根文件系统里的 usign
   IMAGE=openwrt/rootfs@sha256:9972a4b4747cd136abd597475d7b88c51a49fd849d0d53f069a2f4bf446061b9
   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w" "$IMAGE" \
     usign -G -c "AnixOps OpenWrt feed" -s /w/usign.sec -p /w/usign.pub
   docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/w" "$IMAGE" usign -F -p /w/usign.pub   # 指纹
   # apk（OpenWrt 25.12 起）：ECDSA P-256 私钥（PEM）与公钥
   (umask 077 && openssl ecparam -name prime256v1 -genkey -noout -out apk.pem)
   openssl ec -in apk.pem -pubout -out apk.pub.pem
   openssl pkey -pubin -in apk.pub.pem -outform DER | sha256sum   # apk 公钥的指纹
   ```

2. 提交公钥（也可以把 `usign.pub` 与 `apk.pub.pem` 交给 Claude 提交）：`usign.pub` 复制为 `apps/mesh-node/openwrt/keys/usign/<上面输出的指纹>`（文件名必须是指纹），`apk.pub.pem` 复制为 `apps/mesh-node/openwrt/keys/apk/anixops-mesh-feed.pem`。把两个指纹另行记录（例如发布说明、官网），用户首次安装时据此带外核对。
3. 创建环境 `openwrt-feed`（Settings → Environments）：Deployment branches and tags 选 Selected branches and tags，只加入标签规则 `v*`；在该环境的 Secrets 中添加 `OPENWRT_USIGN_SECRET_KEY`（`usign.sec` 的完整文件内容）与 `OPENWRT_APK_SIGNING_KEY`（`apk.pem` 的完整 PEM，含 BEGIN/END 行）。可按需给该环境加必需的审批人。不要把这两个值设为仓库级或组织级机密。
4. Settings → Pages → Build and deployment → Source 选 GitHub Actions。环境 `github-pages`（首次部署时自动创建）默认只允许默认分支部署：在 Settings → Environments → github-pages 的 Deployment branches and tags 中加入标签规则 `v*`，否则标签触发的部署被拒绝。
5. Settings → Secrets and variables → Actions → Variables 新增仓库变量 `OPENWRT_FEED`，值为 `1`。
6. 从 `v0.5.0` 正式标签起，检查 Actions 里的 `Build signed OpenWrt feed` 与 `Deploy OpenWrt feed` 两个任务成功，并在一台 OpenWrt 设备上按 `docs/deploy/openwrt.md` 首次安装一遍（opkg 与 apk 各一次）。Pages 地址形如 `https://anixops.github.io/AnixOps-core/`，与仓库名一致；仓库改名后地址随之变化，需同步文档中的地址。

密钥泄露或丢失：把变量 `OPENWRT_FEED` 设回非 `1`，生成新密钥对，替换环境机密与提交的公钥（旧公钥是否保留取决于是否泄露，泄露则移除），发布新版本；设备上需要带外更换公钥（密钥环不能为已泄露的旧密钥提供更换通道）。

## 内核 0.6 与客户端 1.4.0 发布验收

范围见 [0.6 路线图](roadmap-0.6.md)。以下事项待维护者处理。

| 事项 | 完成证据 | 状态 |
|---|---|---|
| 独立审计 | 记录候选范围的独立审计结论和需要复审的问题，并按发布策略确认发布范围。 | 待安排 |
| 候选版真机验收 | 按发布平台记录设备验收结论，覆盖本机路径诊断、桌面本地代理共存、两种组网模式的状态展示及相关平台的直连和转发行为。 | 待验收，不阻断发布 |
| 候选版与正式版发布审批 | 分别记录维护者对内核与客户端各候选版、正式版打 tag 和发布的明确批准，附版本和提交。 | 待审批 |

本节仅保存脱敏结论和可公开的证据链接。
