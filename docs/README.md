# 文档索引

按主题列出 `docs/` 下全部文档。项目概览见 [README](../README.md)，阶段与计划见 [ROADMAP](../ROADMAP.md) 和 [TODO](../TODO.md)。

客户端文档（Windows GUI 日常可用性、Windows managed client MSI 发布合同、Windows 真机冒烟、iOS/macOS App、TestFlight 与 App Review 合同）已随客户端迁到 [AnixOps/anixops-net](https://github.com/AnixOps/anixops-net)。

## 治理、发布与运维

- [CI/CD Policy](ci-cd-policy.md)：本地与 GitHub Actions 的职责、按改动范围选择验证任务、客户端互通矩阵与新增兼容用例的方法
- [性能与长稳 CI](performance-ci.md)：规则决策、5000 并发（含 9 种出站的全出站压测结果）、10 万 UDP 会话、24 h 长稳与 IPC 模糊测试的门槛和所在 workflow
- [发展路线：内核 0.3 → 0.5](roadmap-0.5.md)：内核 0.3.x / 0.4 / 0.5、客户端 1.1 / 1.2 / 1.3 与 ANX 交付边界的全部功能需求和打开条件
- [Release Strategy](release-strategy.md)：tag 发布门禁、产物矩阵与回滚，版本节奏、候选版（RC）流程、维护分支与补丁维护
- [兼容性承诺清单](compatibility-surface.md)：Rust 公共 API、C ABI、Linux CLI、`anixops-mesh`、`anixcore` 管理接口与配置升级行为的承诺，以及 0.x 期间仍可能变化的部分
- [模块维护清单](MAINTAINERS.md)：每个模块的路径、对外接口、允许依赖、验证它的 CI 作业和负责人
- [兼容与过渡代码登记表](compat-register.md)：现存兼容代码的位置、原因和移除条件
- [Alpha Release Feature Matrix](alpha-release-feature-matrix.md)：每个 alpha/beta/rc/stable 版本的能力边界
- [Manual Intervention List](manual-intervention.md)：需要人工处理的事项
- [公开版不带预设规则和插件](no-presets.md)：去掉的预设模式、内置插件，保留项与 CI 防回归
- [P0 维护手册](MAINTENANCE_P0.md)、[交付证据](P4_EXECUTION_STATUS.md)、[维护事件 schema](contracts/maintenance-event.schema.json) 与 [fixture](contracts/maintenance-event.fixture.json)
- [归档](archive/README.md)：已完成的历史计划与设计

## 架构与决策

- [ADR 0001: Initial Core Stack](architecture/adr-0001-initial-core-stack.md)
- [ADR 0002: Public Engine Adapter First](architecture/adr-0002-public-engine-adapter-first.md)
- [Control Kernel Domain Specification](architecture/control-kernel-domain.md)
- [Control Kernel Interface Draft](architecture/control-kernel-interfaces.md)
- [Control Runtime Orchestration Design](architecture/control-runtime-orchestration.md)
- [Proxy Engine Adapter Interface](architecture/proxy-engine-adapter.md)
- [规则与策略组模型（M2）](architecture/routing-policy-group-model.md)
- [内嵌引擎 DNS：上游、hosts、按域名分流与 fake-ip](architecture/embedded-dns.md)
- [节点体检：延迟、吞吐与负载下延迟](architecture/node-checkup.md)
- [前置节点（`via`）与入口 → 传输 → 出口模型](architecture/outbound-via.md)
- [出站多路复用（`multiplex`）与连接复用](architecture/outbound-multiplex.md)
- [Pro 版开关（`engine-embedded::pro`）](architecture/pro-edition.md)
- [Public Core Client Reference](architecture/public-core-client-reference.md)
- [组网节点部署：接管、导入与安装](deploy/mesh-node.md)：`anixops-mesh` 的检测、导入报告、接管与回滚、Linux 一条命令安装和接管数据文件格式

## 协议规格

- [Snell 协议规格（净室实现用）](protocols/snell.md)：v1–v6 线上格式、复用、UDP、v4 整形与 v6 画像派生
- [Mieru 协议规格（净室实现用）](protocols/mieru.md)：TCP 密钥派生、nonce、分段格式与会话流程，含官方 mita 黑盒实测
- [Panabit iWAN 协议规格（净室实现用）](protocols/iwan.md)：UDP 三层隧道的握手、签名、XOR 数据面、ECHO、IPFRAG，作为可分流出站的集成约定，以及服务端入站（地址池、节点 DNS 域名映射、面板分流）
- [XHTTP 传输规格（净室实现用）](protocols/xhttp.md)：Xray XHTTP/SplitHTTP 的会话、`packet-up`/`stream-up`/`stream-one` 三种模式、HTTP 版本选择与 `x_padding` 填充
- [内网组网协议规格（净室实现用）](protocols/intranet-mesh.md)：点对点虚拟局域网的 TCP/UDP 传输、旧握手与静态密钥、前向保密模式（Noise XX/IK）、对端 RPC、路由同步与选路、中转、子网通告、自定义路径扩展、打洞与测试向量

## 订阅

- [Subscription URL To sing-box Run Source Contract](architecture/subscription-url-to-sing-box-run-source-contract.md)
- [Subscription Catalog Runtime Orchestration Design](architecture/subscription-catalog-runtime-orchestration.md)
- [Persistent Subscription Catalog Source Contract](architecture/subscription-catalog-persistence-source-contract.md)
- [Subscription Background Refresh Source Contract](architecture/subscription-background-refresh-source-contract.md)

## 原生引擎与 managed 会话

- [Native Engine Listener And Node Config Design](architecture/native-engine-listener-node-config.md)
- [Linux Native Proxy Engine Start Design](architecture/linux-native-proxy-engine-start.md)
- [Managed Foreground Session Status Source Contract](architecture/managed-foreground-session-status-source-contract.md)
- [Managed Foreground Session Event Source Contract](architecture/managed-foreground-session-event-source-contract.md)
- [Managed Foreground Session Log Source Contract](architecture/managed-foreground-session-log-source-contract.md)

## MITM 与插件

- [mitm_anixops Adapter Design](architecture/mitm-anixops-adapter.md)
- [MITM 高级协议：HTTP/3、解压、流式、WebSocket、HTTP/2 帧](architecture/mitm-advanced-protocols.md)：现状、排期、门槛与待拍板项
- [MITM Policy Ad Block Plugin Source Contract](architecture/mitm-policy-ad-block-plugin-source-contract.md)
- [Managed SD-WAN MITM Policy Gate Source Contract](architecture/managed-sdwan-mitm-policy-gate-source-contract.md)
- [Third-Party Plugin Onboarding Process](architecture/third-party-plugin-onboarding-process.md)
- [Linux MITM Certificate Lifecycle Source Contract](architecture/linux-mitm-certificate-lifecycle-source-contract.md)
- [Linux MITM Browser Capture Source Contract](architecture/linux-mitm-browser-capture-source-contract.md)
- [Linux MITM HTTP Rewrite Source Contract](architecture/linux-mitm-http-rewrite-source-contract.md)
- [Linux Trust-File Source Contract](architecture/linux-trust-file-source-contract.md)

## Linux 平台与 CLI

- [Linux Platform Adapter Design](architecture/linux-platform-adapter.md)
- [Linux CLI Entrypoint Design](architecture/linux-cli-entrypoint.md)
- [Linux CLI Runtime Wiring Design](architecture/linux-cli-runtime-wiring.md)
- [Linux CLI Artifact Installation And Rollback Design](architecture/linux-cli-artifact-installation-rollback.md)
- [Linux Environment Proxy Source Contract](architecture/linux-environment-proxy-source-contract.md)
- [Linux Managed Service Unit Source Contract](architecture/linux-managed-service-unit-source-contract.md)
- [Linux Managed Control Socket Source Contract](architecture/linux-managed-control-socket-source-contract.md)
- [Linux Managed Runtime Health Source Contract](architecture/linux-managed-runtime-health-source-contract.md)

## Windows

- [Windows CLI Artifact Source Release Contract](architecture/windows-cli-artifact-source-release-contract.md)
- [Windows Platform Integration](architecture/windows-platform-integration.md)：托管文件、登录任务、系统代理与 TUN DNS 的写入规则

## iOS/macOS 运行时

- [iOS Embedded Runtime FFI Boundary Design](architecture/ios-embedded-runtime-ffi-boundary-design.md)：`engine-embedded`/`node-import` 的 C ABI 静态库边界

## Linux 发布流水线合同

- [Linux Artifact License Notice Confirmation Design](architecture/linux-artifact-license-notice-confirmation.md)
- [Linux Artifact Pre-Release Design](architecture/linux-artifact-pre-release-design.md)
- [Linux Package Archive Staging Contract](architecture/linux-package-archive-staging-contract.md)
- [Linux Package Artifact Archive Creation Validation Contract](architecture/linux-package-artifact-archive-creation-validation-contract.md)
- [Linux Package Artifact Attestation Execution Validation Contract](architecture/linux-package-artifact-attestation-execution-validation-contract.md)
- [Linux Package Artifact Build Command Validation Contract](architecture/linux-package-artifact-build-command-validation-contract.md)
- [Linux Package Artifact Checksum Execution Validation Contract](architecture/linux-package-artifact-checksum-execution-validation-contract.md)
- [Linux Package Artifact Job Preflight Validation Contract](architecture/linux-package-artifact-job-preflight-validation-contract.md)
- [Linux Package Artifact Manifest Design](architecture/linux-package-artifact-manifest.md)
- [Linux Package Artifact Manifest Checksum Validation Contract](architecture/linux-package-artifact-manifest-checksum-validation-contract.md)
- [Linux Package Artifact Manifest Generation Validation Contract](architecture/linux-package-artifact-manifest-generation-validation-contract.md)
- [Linux Package Artifact Staging File Validation Contract](architecture/linux-package-artifact-staging-file-validation-contract.md)
- [Linux Package Checksum Manifest Contract](architecture/linux-package-checksum-manifest-contract.md)
- [Linux Package License Notice Transition Validation Contract](architecture/linux-package-license-notice-transition-validation-contract.md)
- [Linux Package Publish Eligibility Aggregate Contract](architecture/linux-package-publish-eligibility-aggregate-contract.md)
- [Linux Package Publish Eligibility Execution Validation Contract](architecture/linux-package-publish-eligibility-execution-validation-contract.md)
- [Linux Package Publish Upload Boundary Contract](architecture/linux-package-publish-upload-boundary-contract.md)
- [Linux Package Release CI Gate Activation Validation Contract](architecture/linux-package-release-ci-gate-activation-validation-contract.md)
- [Linux Package Release Notes Rollback Execution Validation Contract](architecture/linux-package-release-notes-rollback-execution-validation-contract.md)
- [Linux Package Release Notes Rollback Policy Binding Contract](architecture/linux-package-release-notes-rollback-policy-binding-contract.md)
- [Linux Package Runner Toolchain Target Contract](architecture/linux-package-runner-toolchain-target-contract.md)
- [Linux Package Signing Attestation Policy Binding Contract](architecture/linux-package-signing-attestation-policy-binding-contract.md)
- [Linux Package Workflow Artifact Bundle Upload Validation Contract](architecture/linux-package-workflow-artifact-bundle-upload-validation-contract.md)
- [Release CI Gate API Implementation Plan](architecture/release-ci-gate-api-implementation-plan.md)
- [Release CI Gate Execution Validation Contract](architecture/release-ci-gate-execution-validation-contract.md)
- [Release CI Success Source Contract](architecture/release-ci-success-source-contract.md)
