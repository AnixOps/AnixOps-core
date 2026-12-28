# 兼容与过渡代码登记表

本表登记仓库里现存的兼容、遗留（legacy）和过渡代码：为旧版本数据、旧版本进程、外部配置格式或迁移期而存在的实现。每一项写明位置、存在原因和移除条件，防止兼容代码无期限累积。模块边界与评审责任见 [MAINTAINERS.md](MAINTAINERS.md)，对外承诺见 [compatibility-surface.md](compatibility-surface.md)。

## 规则

1. 新增兼容或过渡代码（旧格式读取、旧路径回落、版本判断、迁移步骤、`#[deprecated]`、字段别名）必须在同一个 PR 里在本表新增一行，写明位置、原因和移除条件。
2. 移除条件写成可判断的事实：某个版本、某个日期、或某类对端全部退役。没有依据时写「待定」，并在 PR 描述里说明为什么现在定不了；「待定」项每个小版本发布前复查一次。
3. 移除条件满足后，删除代码、测试和本表对应行，在 `changelog.d/` 写 `removed` 片段，并在发布说明「从上一个小版本升级」里写明影响。
4. 条件已满足而代码仍在的行，状态写「已逾期」，由负责人安排移除；不得悄悄延期，要延期先改本表的条件并说明原因。
5. 本表只登记有代码或文档依据的条件；「依据」一列给出来源。
6. 源码里的临时标记（`TODO`、`FIXME`、`HACK`、`XXX`）必须写成 `TODO(<负责人>, <移除条件>)`，由 `.github/scripts/check-code-limits.py` 检查；它与本表互补：本表登记兼容与过渡实现，标记登记代码内的待办。过渡实现若同时有标记，两处的移除条件须一致。

## 登记

| 路径 | 为什么存在 | 移除条件 | 状态 | 依据 |
| --- | --- | --- | --- | --- |
| `crates/outbound-mesh/src/node/registration/authority.rs`、`driver/waypoint.rs`、`waypoint/nat.rs`、`waypoint/nat/packet.rs` | 每次授权替换、撤销、过期和路由复核后，在同一把锁内同步清除失效登记的映射并留下退役记录。转换表、连接表、入口复核、种类 5、7、8 的线格式（`bidir_wire`）及末端途经点的去程转换、回程种类 7、容量错误、ICMP 错误引用还原和按原因计数已接入收发；发起端的种类 7、8 接收见下一行，种类 6 探测与网关取样（明文种类 9）的线格式、末端校验、诊断映射、发起端调度与匹配已实现但尚未被选路与逐跳探测调用，撤销前尽力送出种类 8 代码 1 已实现，端口轮转从 49152 顺序开始，不核验入向校验和。能力位 `bidirectional` 在安全模式、`node.relay`、`node.waypoint_relay` 与 `node.bidirectional_waypoint.enabled` 都开启时声明，开关热更新后随下一次查询生效 | 发起端、探测与网关取样接入并暴露诊断原因计数后，移除本过渡说明 | 过渡中 | [组网协议 §17.2.9](protocols/intranet-mesh.md) |
| `crates/outbound-mesh/src/node/bidir.rs`、`paths.rs` | 发起端数据面（登记客户端、流表、种类 5 发送、种类 7、8 接收）已接入节点，路径引擎按实际目的判定双向路径，`active` 时由 `Node::send_data` 调用 `Node::route_bidirectional`：登记生效则经 `Node::send_bidirectional` 转换发送，登记未完成、被拒绝或不可用、以及路径层面未生效（等待、回落）时（`Route::BidirectionalFallback`，由 `Node::route_bidirectional_fallback` 处理），新流按默认路径发送并固定该流的模式（回切、登记完成后不改用转换），已固定的流保持默认路径，已转换的流冻结丢弃而不改为普通数据（授权撤销或明确缺少能力的原因先清除该目的的登记与流；能力查询未完成、失败或超时只冻结），仅容量回落拒绝新流（本地额度耗尽同样报告容量回落并保持 30 秒）；固定表（4096 项）满时新流不被固定，其后续非首包在登记生效后会在本地被丢弃；种类 6 探测、预热与回切判定（`want_bidirectional_probe`、`bidirectional_verdict`）已实现但选路尚未调用，确认全部有效途经点的能力即视为生效；网关取样（`start_gateway_sample`）尚未由逐跳探测调用。路径层面回落（含能力查询失败）时，去程丢弃已转换流的包，回包同样不交付，计时不刷新，路径恢复生效后解冻；`to_peer` 的所有者与本包的 B 不一致时作废旧登记并按流固定默认选路，不绕过固定表。路径不可用（错误码 2）冻结该范围的流（保留登记与映射、至少 30 秒拒绝新流、丢弃冻结流的包与回包，保持期后登记与范围仍有效才恢复），拒绝（错误码 1）仍撤销登记并清除流（§17.2.9 回落） | T17 第 9d 部分由选路调用种类 6 探测、预热与回切判定，逐跳探测在 N=G 调用网关取样后，移除本过渡说明 | 过渡中 | [组网协议 §17.2.9](protocols/intranet-mesh.md) |
| `crates/outbound-mesh/src/routes/bidirectional.rs`、`node/registration/route.rs` | 普通子网与外部桥接共用路由通告字段，无法核实访问权限的远端子网登记一律拒绝 | 有可信的逐目的依据可区分普通子网与外部桥接，且能核实原成员对外部桥接目的的当前授权后，允许通过核实的目的登记 | 过渡中 | [组网协议 §17.2.9、§19.5](protocols/intranet-mesh.md) |
| `crates/outbound-mesh/src/paths.rs`、`waypoint.rs`、`waypoint/leases.rs`、`waypoint/leases/initiator.rs` | 解析并缓存中转对端的字段 4，缺少字段按关闭处理。末端已限制登记容量和速率，发起端状态表管理逐目的租约、配额、续期与撤销动作，待接入运行时。本机应答按配置声明字段 4，对端缺少字段 4 或应答缺失时业务路径按能力未确认回落 | 按目的登记、双向转发和探测齐备并通过协议验证后，按实际结果判定路径，保留对旧应答的回落行为 | 过渡中 | [组网协议 §17.2.4、§17.2.9](protocols/intranet-mesh.md) |
| `crates/node-runtime/src/mesh.rs`、`apps/mesh-node/src/device_run.rs` | 受管接口同时声明 `mesh_paths` 和 `mesh_path_bidirectional` 才接受双向配置。设备接入入口未声明路径能力，继续拒绝显式双向字段 | 设备接入入口支持并声明两项能力后，改为按协商结果校验 | 过渡中 | [组网状态接口](architecture/mesh-status.md) |
| `apps/mesh-node/openwrt/anixops-mesh/files/etc/init.d/anixops-mesh`、`apps/mesh-node/install/install-linux.sh` | 旧式活动标记尚在时阻止服务启动或安装，保留现场供运维恢复 | 发布的升级支持范围已排除所有仅写旧式标记的版本，且其余受支持的升级路径均要求先完成旧标记清理（含跨版本升级） | 迁移中 | [安装与升级](deploy/mesh-node.md)、[主机目录](deploy/openwrt.md#主机目录)、[清理步骤](manual-intervention.md#旧式主机锁与活动标记清理运维) |
| `crates/engine-embedded/src/lib.rs`（能力应答）、`crates/engine-embedded/src/local_proxy.rs`（本地代理控制入口） | 普通 `capabilities` 查询保留三字段应答。没有暂存入口的宿主及临时代理收到扩展查询时也沿用该形状，使客户端继续按旧模式处理 | 支持范围内依赖旧应答的调用方全部退役，且已发布的接口版本承诺允许移除 | 保留 | [T23 配置与能力上报](architecture/mesh-module.md#配置与能力上报)、[对外承诺](compatibility-surface.md) |
| `crates/engine-embedded/src/mesh.rs`、`mesh/staged.rs`（不带 `staged` 的 `mesh_join` 与未进入暂存模式的直接发布） | 尚未接入暂存确认的宿主沿用读到即安装的旧行为 | 所有受支持的宿主都改用暂存加入后（待定：宿主侧尚未接入，发布版本未定） | 过渡中 | [暂存加入](architecture/mesh-status.md#暂存加入) |
| `crates/outbound-mesh/src/legacy_forwarding.rs`；`crates/outbound-mesh/src/config.rs` 与 `docs/architecture/mesh-module.md` 中的 `network.kind = "legacy"` | 迁移期间加入旧网（通常是桥接节点上的旧网实例）：旧网可用默认握手或不加密，并由 Linux 迁移网桥在旧网与托管网络之间转发 | 面板确认没有 legacy 网络、迁移网桥全部退役（以面板迁移记录为准） | 迁移中 | `docs/architecture/mesh-module.md`；`legacy_forwarding.rs` 模块注释 |
| `crates/script-runtime/src/store.rs`（`remove_stale_temporaries` 对旧版本固定临时文件 `<store>.tmp` 的清理） | 旧版本写存储时崩溃会留下固定名的临时文件，新版本启动时清掉 | 升级支持范围不再包含 v0.2.x（最迟内核 1.0.0） | 保留 | `store.rs` 注释；`crates/script-runtime/tests/conformance.rs` |
| `crates/config-core/src/routing.rs`（逻辑规则接受 `no-resolve` 选项）；`crates/config-core/src/routing_import.rs`（Clash 等外部规则导入） | 导入外部规则文本时接受其常见写法，导入后按本项目语义处理 | 无移除计划 | 长期保留 | `routing.rs` 注释 |
| 字段别名：`crates/outbound-vmess/src/factory.rs`、`crates/outbound-trojan/src/factory.rs`、`crates/inbound-transport/src/transport.rs`（`splithttp`、`http_upgrade`）；`crates/config-core/src/raw_documents.rs`（`alter-id`） | 接受外部配置和订阅里的常见别名，避免导入后改名 | 无移除计划 | 长期保留 | 各处 `#[serde(alias = ...)]` |
| `crates/outbound-mesh/src/node.rs`（`VERSION_STRING = "2.6.4-compat"`） | 路由信息里通告的版本字符串，带 `-compat` 后缀以便与组网规格 §12.3 的对端互通 | 兼容平面退役：内核 1.0.0 之后，自研协议全面替代、不再支持与原版实现互通时 | 保留，退役前任何版本字符串变更须先通过 `mesh-interop` 验证 | `node.rs` 注释（规格 §12.3） |
| `third_party/quinn-proto/`（`src/connection/assembler.rs`）、根 `Cargo.toml` 与 `crates/engine-inbound/fuzz/Cargo.toml` 的 `[patch.crates-io]`、`ci.yml` 的 `Test patched quinn-proto stream reassembly` 步骤 | quinn-proto 0.11.19 在丢包产生大量空洞时以 `too many gaps in stream buffer` 关闭连接。补丁把单流段数上限从 1024 提到 8192，整理时最多原样保留 256 段。补丁版本不带 registry 来源，`cargo audit` 与 Dependabot 不再覆盖它 | 上游发布修复 [quinn-rs/quinn#2955](https://github.com/quinn-rs/quinn/issues/2955) 的版本并升级到该版本时，连同两处 `[patch]`、CI 步骤、MAINTAINERS 行与 THIRD_PARTY_NOTICES 小节一起删除；在此之前升级 quinn 须重新 vendor 并移植补丁（版本不匹配时 `[patch]` 会静默失效），quinn-proto 有新的安全公告时须人工跟进 | 过渡中 | #787；`assembler.rs` 注释 |
| `crates/engine-outbound/src/lib.rs`（`TcpOutbound::ping_hop`） | 默认实现调用已有的终点 Echo 接口，使仅实现终点回显的出站继续可用 | 无移除计划 | 长期保留 | 接口注释 |
| `crates/engine-outbound/src/lib.rs`（`DatagramRecv::recv_event`） | 默认实现只转发 `recv`，使不听取目的端端口不可达的出站和消费者继续可用；组网 UDP 流覆盖它 | 无移除计划 | 长期保留 | 接口注释 |
| `crates/engine-outbound/src/lib.rs`（`TcpOutbound::transport_hop`） | 默认实现交还原包给常规入口，供未实现中间跳取样的出站沿用正常处理 | 无移除计划 | 长期保留 | 接口注释 |
| `crates/engine-outbound/src/lib.rs`（`TcpOutbound::is_mesh_broadcast`） | 默认返回 `false`，只有能核实定向广播的组网出站报告匹配 | 无移除计划 | 长期保留 | 接口注释 |
| `crates/outbound-mesh/src/profile_address.rs`、`profile_address/**`、`route/profile.rs`、`route/arbitration.rs`、`rpc/snapshot.rs`、`route/sync/initial.rs`、`node/rpc.rs` | 分阶段引入 Profile 自动选址、通告、仲裁与初始路由同步。初始快照已接入节点认证直连 RPC；`MeshConfig::validate_profile_auto` 与 `profile_address::Runtime` 已接入节点计时与屏障，发布入口 `validate` 继续要求固定地址。过渡开关 `profile-auto-address`（`outbound-mesh`、`apps/mesh-node`、`engine-embedded`、`node-runtime`、`apps/anixcore`）同时放开空地址、让固定地址的 Profile 成员提供初始快照；`apps/mesh-node/src/auto_host.rs` 在独立节点宿主上跟随内核地址；嵌入式引擎由 `crates/outbound-mesh/src/outbound/auto.rs`、`outbound/stack/own.rs` 在自己的网络栈上跟随内核地址，在状态里给出 `self.address`、`self.addressAcquisition` 与 `tunnel.addresses`（宿主据此改网卡地址），并在 `capabilities.mesh_features` 列出 `mesh_auto_address`，保存目录由运行配置 `mesh_state_dir` 给出；`anixcore` 的同名开关（`apps/anixcore`、`node-runtime`、`apps/mesh-node`）让 `PUT /v1/mesh` 接受空地址，由 `apps/mesh-node/src/auto_host.rs` 在 `mesh_state_dir` 的 `addr/` 下为每个网络建私有目录，`GET /v1/mesh` 给出当前地址与 `address_acquisition`，`GET /v1/status` 列出 `mesh_auto_address`；受管网络之间的占用检查（`apps/mesh-node/src/managed/subnets.rs`）与共享路由声明（`auto_host::Follower`）按内核实际装上的网段计，不按占位地址；mesh-e2e 与 mesh-interop 的构建同时打开 `mesh-node` 与 `anixcore` 的开关，E32 覆盖 `PUT /v1/mesh`；原版邻居的全量单批兼容规则只由 `Node::attest_legacy_snapshots` 这个独立标记开启，目前没有任何构建设置它，RPC 错误本身不构成证明 | 完成宿主配置、数据面及地址安装接入，并通过 I22 后移除过渡登记；移除开关（默认启用）与设置 `attest_legacy_snapshots` 须各有记录 I22 绿色运行的变更 | 分阶段接入 | [组网协议 §12.3](protocols/intranet-mesh.md#123-routepeerinfo)、[组网协议 §15.10.3](protocols/intranet-mesh.md#15103-自行添加网络profile的自动地址-扩展)、[互通用例 I22](mesh-interop.md#i22-自行添加网络的混合选址r29t14-实现) |
| `crates/mitm-anixops-sys/src/lib.rs`（`AnixOpsCompatProfile`：Portable、Loon、Surge、QuantumultX 严格档）；`crates/mitm-policy/src/loon_plugin.rs`（M3 P0 兼容档） | 按外部脚本和插件生态的行为差异提供兼容档位 | 无移除计划 | 长期保留 | 两处模块注释 |
| `.github/workflows/openwrt.yml`（`flash32` 任务的 Image Builder 步骤） | 固定的 OpenWrt 25.12.6 Image Builder 的 `GetABISuffix` 把同一行里的多个包标签当成 ABI 后缀，`openwrt:section` 进入 apk 的 world 导致镜像无法构建；在解包后回移上游修复（openwrt-25.12 提交 2781973f34） | 固定的 25.12 Image Builder 换成包含该修复的发布版（25.12.7 或更高）后删除这一步；该步骤在构建器已含修复时输出提示 | 过渡中 | [openwrt/openwrt#21660](https://github.com/openwrt/openwrt/pull/21660)、[openwrt/asu#1684](https://github.com/openwrt/asu/issues/1684) |

原生证书续签与密钥轮换的过渡项是 v1 协议的常规授权规则，生命周期与 §2.6、§3.8 相同，实现在 `crates/mesh-native-graph`。

实时路径查询遵循当前路由与路径状态。按报文长度采用默认路径属于[组网协议 §14.1](protocols/intranet-mesh.md#141-路径探测) 的常规选路行为，无迁移期或移除条件。

驱动就绪等待和回显后复核路径属于实时查询的常规生命周期，无临时兼容分支。

`outbound-mesh/src/paths/diagnostic.rs` 按 §14.1 和 §17.2.6 将单向途经点取样与预热及周期探测分别关联。取样沿用类型 40 Probe/Echo 线格式，无迁移期或移除条件。

通告子网的 Echo 跳数与下游错误匹配遵循同一协议章节，见 `outbound-mesh/src/outbound/stack/echo.rs` 和 `outbound-mesh/src/outbound/ping/error.rs`。普通 Echo 接口继续按现有回执合同处理。两者均无迁移期。

`outbound-mesh/src/node/data.rs` 按 §14.1 关联通告子网的下游 ICMP 错误。关联只使用现有 Data 报文，无迁移期或移除条件。

`engine-embedded/src/echo/transport/` 的 UDP 与 TCP 探测分类遵循 §14.1。跳数预算足以覆盖协议终点跳数上界的 UDP 报文直接交给本地栈，组网子网定向广播沿用普通转发；到达终点的初始 TCP SYN 先完成出站握手再交本地栈（`echo/transport/handshake.rs`）。这些均为常规行为，无迁移期或移除条件。

组网 UDP 流收到真实目的端的端口不可达后，由 `engine-embedded/src/icmp.rs` 向本机来源回同族错误并重建引用（`tunnel.rs` 的流循环调用），该路径遵循 §14.1 UDP 行，无迁移期或移除条件。

`outbound-mesh/src/node/registration/route.rs` 与 `routes/bidirectional.rs` 按 §17.2.9 和 §19.5 处理通告子网登记：B 声明 `external_bridge` 时 W 一律拒绝，名单核实留到后续版本。B 回 Error 3（没有 `MeshPathRpc`）按非桥接节点放行是依据原版节点没有桥接功能（§15.12），不是兼容分支；桥接名单下发 W 之后收紧该拒绝，届时在本文件登记。已知过渡风险：0.6 之前的桥接节点不认识字段 5，开着路径功能时应答里没有该字段、关着时回 Error 3，W 都会当作非桥接节点放行；只有 W 自己在该桥接的成员名单内时才会让其他成员借 W 的地址经桥接访问。移除条件：全部桥接节点升到 0.6（桥接节点由我方以 ansible 部署，升级时一并处理）。

## 版本承诺中的例外（不是代码，供移除时对照）

- `anixcore` 配置文件的 `mesh_regions`、`mesh_host_groups`、`mesh_backbone`、`mesh_external_bridge`、`mesh_paths` 在 0.4.0 把省略时的默认值从 `false` 改为 `true`，登记于 [compatibility-surface.md](compatibility-surface.md)；回退到 0.3.x 的处理见 0.4.0 发布说明。
