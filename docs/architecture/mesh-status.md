# 组网状态快照与控制命令

本页是客户端、Agent 与安装器读取组网状态、发出组网命令的接口正本。客户端界面说明在 anixops-net 仓库 `docs/architecture/mesh-client.md`，两边不一致时以本页为准。模块结构见 [`mesh-module.md`](mesh-module.md)。

## 通道

- 组网与代理在同一个引擎实例里运行（需求 R23，手机上共用一个 VPN），命令走现有控制通道：iOS、macOS 为 `networkcore_ios_runtime_control`，Android、Windows、Linux 为 `client-core` / `client-ipc` 的同名命令。
- 请求是 JSON，命令名放在 `cmd` 字段，用下划线命名，与现有命令一致，例如 `{"cmd":"mesh_status"}`。
- 对外组网命令的可用性以 `capabilities.mesh` 和 `capabilities.mesh_commands` 为准。`networkcore_ios_feature_set_version` 自 8 起不论是否编入 `mesh` feature 都为 8（7 加入 `capabilities` 命令，8 加入原生隧道内替换运行时的 `networkcore_ios_runtime_init_replacing`），只表示 FFI 接口集（含 `capabilities` 命令），不表示组网可用。控制命令 `{"cmd":"capabilities"}` 返回 `{"capabilities":{"mesh":true|false,"mesh_features":[…],"mesh_commands":[…]}}`，`mesh` 表示这个运行实例是否回答 `mesh_*` 命令：VPN 运行实例（任何隧道，WireGuard 隧道也一样）在引擎编入 `mesh` feature 且配置 `allow_mesh` 为 `true` 时为 `true`，未支持共存的桌面本地代理始终为 `false`，T23 组合模式仅在组网入口就绪（`mesh_adapter.state` 为 `ready`）时为 `true`。它由编译期 feature、运行模式、配置的 `allow_mesh` 和组合模式的就绪状态决定，与节点上 anixcore `/v1/status` 的 features 无关。为 `false` 时所有 `mesh_*` 命令返回 `{"ok":false,"error":{"code":"unsupported"}}`。`mesh_features` 为能力名数组，`mesh` 为 `false` 时为空数组；`mesh_native_protocol_v1` 表示本实例接受受管网络的 `native` 节（条件见 [`mesh-module.md`](mesh-module.md)「原生协议的接入约定」）；`mesh_region_info` 表示组网配置接受 `region_info`（见 [`mesh-module.md`](mesh-module.md)），除组合模式首次暂存外，客户端只在 `mesh_features` 列出该名时才向网络配置注入 `region_info`，未列出时不注入。不认识的能力名忽略。组合模式首次暂存时，客户端通过附带 `"include_mesh_adapter":true` 的查询确认 `mesh_local_proxy` 为 `true`，并按 `mesh_local_proxy_features` 选择可注入的配置节。见 [T23 共存要求](mesh-module.md#配置与能力上报)。`mesh_features` 只列出配置节，不列出命令。`mesh_commands`（内核 0.5）列出引擎实际运行（不返回 `unsupported`）的全部 `mesh_*` 命令，`mesh` 为 `false` 时为空数组；引擎不运行的命令（如 `mesh_advertise`）不列出。客户端只在字段存在且列出对应命令时才显示编辑控件：列出 `mesh_set_paths` 时显示路径编辑，列出 `mesh_set_policy` 时显示选路策略切换，列出 `mesh_set_relay`（内核 1.4）时才显示中转开关；字段不存在（内核 0.4 及更早）时只读展示。`mesh_features` 与 `mesh_commands` 只出现在嵌入式引擎的 `capabilities` 应答中；anixcore 的 `GET /v1/status` 不列出 `mesh_region_info`。`capabilities` 与其他短命令一样，请求长度上限 4096 字节；未编入时的 `mesh_*` 与组网命令一样，上限 1 MiB；超出时按长度错误拒绝。命令名用 JSON 转义写出（如 `capabilit\u0069es`）的请求不保证识别。
- 嵌入式引擎在允许组网时也声明 `mesh_native_keys` 和 `mesh_address_allocations`。前者接受 `network.native_keys` 并用于准入，受管网络仍须由客户端注入 `node.private_key`。后者接受与 `region_info` 同级的地址证据，供状态快照使用。发送端按接收端实际声明的能力下发对应可选节。
- 内核 0.6 的嵌入式引擎在编入 `profile-auto-address`（发布构建默认关闭，见 `docs/compat-register.md`）时在 `mesh_features` 另列 `mesh_auto_address`：用户自行添加的网络可以把 `node.address` 留空，由内核自动选址（规范 §15.10.3）。选定的地址在状态里以 `self.address`、`self.addressAcquisition` 与 `tunnel.addresses` 给出。保存地址需要一个应用私有目录，客户端在运行配置的 `mesh_state_dir`（绝对路径，只给本应用访问，权限 0700）里给出；没有该目录时自动地址的网络报告 `unavailable`、不取得地址。未列出该能力时客户端仍要求填写固定地址。
- 内核 0.6 的 T17 规格要求嵌入式引擎在 `mesh_features` 列出 `mesh_path_bidirectional` 时接受 `routing.paths[].bidirectional` 与 `node.bidirectional_waypoint`。路径编辑还须检查 `mesh_commands` 列出 `mesh_set_paths`。该能力只表示本地配置支持，途经点能力按规范 §17.2.9 单独判定。
- 默认构建编入组网，运行时由配置的 `allow_mesh` 控制（见下一条）。允许时，profile 里没有 `"type": "mesh"` 出站则组网引擎不启动、不读网卡、不分流，完全惰性；profile 含组网出站时，隧道启动后提交并启动组网引擎。未编入 `mesh` 的旧默认构建（0.3.0-rc.1 及以前）会把这类出站当作未知类型拒绝。
- 运行配置 `allow_mesh`（布尔，缺省 `false`，0.3.0-rc.2 起接受）是内核侧的闸门，缺省即关闭：客户端漏发时组网配置直接报错，而不是静默放行。为 `false` 或缺省时，任何组网出站（顶层 `outbound`、`routing.outbounds`、内联 `via` 链的任一层）都使整个配置被拒绝，错误码 `config_rejected`，消息固定为 `mesh outbounds are not allowed by this config`；该实例的 `capabilities.mesh` 为 `false`，所有 `mesh_*` 命令返回 `unsupported`。这样的 profile 没有组网出站，隧道启动时与不含组网出站的 profile 相同：不持有组网引擎，同进程里上一个 profile 未经 `mesh_save_network` 保存的网络随之停止，已保存的网络继续运行到持有引擎的运行时放手；流量不会进入组网。这样的实例上 `mesh_engine_stop` 同样返回 `unsupported`，不能提前停止其他实例持有的或宽限期中的组网引擎。C ABI 初始化（`networkcore_ios_runtime_*`）被拒绝时只返回 `NETWORKCORE_IOS_ERR_CONFIG_REJECTED`，看不到具体消息。客户端在组网发布门槛打开时才发送 `allow_mesh: true`，且只向 0.3.0-rc.2 及以后的内核发送（能力集 7 的过渡提交 cbb3c844 不认识该字段，未发布）。
- 不新增任何网络监听端口（需求 R11）。独立节点程序 `anixops-mesh` 在本机 Unix 域套接字上回答同样的 `mesh_status`（Windows 上为命名管道），文件权限只允许 root 与指定组访问；不监听任何 TCP 或 UDP 端口，回环地址也不行（OpenWrt LuCI 插件使用，需求 R35）。

## 快照

`mesh_status` 一次返回完整快照。快照按网络给出：`network`、`self`、`members`、`subnets`、`refusedAdvertisements` 都属于请求的那个网络（命令参数 `network`；省略时依次取第一个正在运行的网络、第一个已加入且不是因 `instance_id_changed` 停下的网络、第一个已保存的网络。省略时选中哪个网络会随网络启停变化，客户端以 `networks[]` 列出全部网络，展示某个网络时应显式传 `network`；`self` 同样属于所选网络，选中的网络没有 `node.instance_id` 时 `self.id` 为 `null`）。`tunnel` 属于整个引擎：一台设备只有一个隧道，它汇总所有已加入的网络，在每个网络的快照里取值相同。顶层 `networks` 列出所有已保存的网络 `{ "id", "name", "state" }`，供多网络时逐个读取。字段名用 lowerCamelCase。读取方忽略未知字段，枚举遇到未知取值按 `other` 处理；某个内核版本尚未提供的字段直接缺省。

| 对象 | 字段 | 自哪个内核版本 |
|---|---|---|
| 顶层 | `statusVersion`（固定 1）、`networks`、`network`、`self`、`members`、`subnets`、`refusedAdvertisements`、`tunnel` | 0.3 |
| 顶层 | `regions`、`links` | 0.4（`links` 只在边界节点上非空；嵌入式引擎恒为空数组） |
| `regions[]` | `code`、`name`、`local`、`prefixes`、`borders`、`remoteBorders`、`reachable` | 0.4（嵌入式引擎由配置 `region_info` 给出；节点程序不给出快照） |
| `links[]` | `region`、`borders`、`localBorder`、`remoteBorder`、`latencyMs`、`loss`、`state`、`reason` | 0.4（规划中，内核尚未给出；只在边界节点上非空） |
| 顶层 | `paths` | 0.5 |
| `network` | `id`（即配置里的 `network.name`）、`name`、`state`、`security`、`failure`、`joining`、`deviceManaged`、`routingPolicy`、`dnsSuffix`、`dnsEnabled`；内核 0.6 起另有 `bidirectionalWaypointEnabled` | 0.3 |
| `self` | `id`、`name`、`role`、`address`、`addressV6`、`domain`、`relay`、`listen`、`advertised`、`suggestedSubnets`、`ipForwarding` | 0.3 |
| `self` | `staticKey` | 0.3 |
| `self` | `nat` | 0.5.x 之后（可选：本节点测得的 NAT；没有结果时没有该对象） |
| `self` | `region`、`regionBasis`、`regionState`、`hostMode` | 0.4 |
| `self` | `backbone` | 0.4（规划中，内核尚未给出；只在边界节点上给出） |
| `self` | `regionRequest`、`regionSuggestion` | 0.4（`regionRequest` 的 `rejected` 需能力 `mesh_region_request_state`） |
| `members[]` | `id`、`name`、`role`、`state`、`address`、`domain`、`connection`、`hops`、`transport`、`latencyMs`、`path`、`pathState`、`unreachable`、`subnets`、`duplicateOf` | 0.3 |
| `members[]` | `authenticatedStaticKey` | 0.6（仅本机快照，驱动停止、失败或重启后尚未重新认证时省略） |
| `members[]` | `direct` | 0.5.x 之后（可选：节点自己尝试直连成员的状态；旧客户端忽略未知字段，没有该对象的成员按原样显示） |
| `members[]` | `region`、`vms` | 0.4 |
| `self`、`members[]` | `addressManaged` | 0.4（能力 `mesh_address_allocations`） |
| `members[]` | `bridgesExternal` | 0.4（能力 `mesh_external_routes`） |
| `network` | `kind`、`limitations` | 0.3 |
| `members[]` | `implementation` | 0.3 |
| `subnets[]` | `cidr`、`advertisers[{member,inUse}]`、`latencyMs`、`path`、`state`、`overlaps`、`localOverlap`、`route` | 0.3 |
| `subnets[]` | `region` | 0.4 |
| `subnets[]` | `kind`、`hostGroup` | 0.4 |
| `subnets[]` | `overlapSource` | 0.5.x |
| `subnets[]` | `bridge`、`name`（`kind` 为 `external` 时） | 0.4（能力 `mesh_external_routes`） |
| `tunnel` | `routes`、`routesVersion`、`dns` | 0.3 |
| `externalBridge` | `allowDigest`、`allowCount`、`routesDigest`、`appliedAt` | 0.4（能力 `mesh_external_bridge`） |
| `hostGroups[]` | `cidr`、`role`、`advertising`、`withheld` | 0.4（本机担任网关或备用网关的网络才有） |
| 顶层 | `names`、`refusedNames` | 0.3（嵌入式引擎 0.3.1 起给出，0.3.0 不给出） |
| `names[]` | `duplicateNetworks`（可省） | 0.3.1（嵌入式引擎） |
| 顶层 | `regionRequests` | 0.4 |

### 取值

| 字段 | 取值 |
|---|---|
| `network.state` | `joined`、`joining`、`partial`（部分成员不可达）、`not_joined`、`failed` |
| `network.security` | `forward_secrecy`（安全模式）、`standard`（默认模式，未启用前向保密）、`none`（显式选择的不加密，需求 R14） |
| `network.kind` | `managed`、`legacy`（配置里的 `network.kind`，规范 §5.2） |
| `self.staticKey` | 本机在该网络的安全模式静态公钥：32 字节 X25519 公钥的标准 base64（RFC 4648 §4，带填充，44 个字符）。按网络各一份（规范 §8.1），保存网络配置时即生成，网络未加入时也给出；旧模式网络为 `null`。没有 Agent 的设备在登记时或首次上报时提交这个值，供面板列入 `network.native_keys`（规范 §8.3.1 第 7 条） |
| `self.addressAcquisition` | 仅申请自动地址（规范 §15.10.3）的网络有该对象：`{ "state", "reason" }`。`state`：`acquiring`（正在取得虚拟地址，Data 关闭）、`ready`（已启用）；`reason` 只在 `acquiring` 时有值，取值见规范 §15.10.3 第 5 条（`need_range` 等待或指定网段、`ambiguous_range`、`exhausted` 没有可用地址、`initial_sync` 等待初始路由同步、`conflict` 冲突改选、`save_failed` 保存失败、`unavailable` 无法取得）。客户端界面只在 `client-view` 统一生成「正在取得虚拟地址」及原因文案。独立节点 `anixops-mesh run` 的状态行已给出同一对象（键为 `address_acquisition`，开关打开的构建才可能有值）；引擎 `mesh_status` 的 `self.addressAcquisition` 自内核 0.6 起在嵌入式引擎的 `profile-auto-address` 构建给出（`reason` 在 `ready` 时为 `null`；网络尚无状态时为 `acquiring` 与 `initial_sync`）；该构建在 `capabilities.mesh_features` 列出 `mesh_auto_address`，只有列出时才接受留空的 `node.address`，客户端据此判断并在未列出时仍要求填写地址。本机尚在选择某一协议族的地址时（`acquiring`），路由表没有虚拟子网可据以核对成员地址，`members[].address` 对该协议族给出成员通告的地址，仅供显示，Data 保持关闭；`GET /v1/mesh` 的 `peers[]` 此时也列出这些成员。`GET /v1/mesh` 的对应字段为 `networks[].address_acquisition`（见下文），`anixcore` 带 `profile-auto-address` 构建时给出 |
| `self.nat` | `{ "type", "code", "mappedV4", "mappedV6", "checkedAt" }`（规范 §20.1.1）。`type`：`unknown`（没有两个不同服务器 IP 的应答）、`open`（没有 NAT）、`cone`（端点无关映射，可以打洞）、`symmetric`（每个目的地一个映射，不能打洞）；`code` 是写入路由信息的 `NatType` 数值（1、5、6 或 0）；`mappedV4`、`mappedV6` 是探测到的映射地址（`ip:port` 字符串），没有时为 `null`；`checkedAt` 为最近一次测量的 Unix 时间（秒）。测量约每 5 分钟、网络变化时重新进行。节点程序的状态行中同一对象的键用下划线（`mapped_v4`、`mapped_v6`、`checked_at`） |
| `self.addressManaged`、`members[].addressManaged` | 用快照当前显示的 IPv4 地址查本网络未过期的 `address_allocations.entries`。明确分配为 `true`，明确未分配为 `false`。缺少证据、已过期、无对应地址或显示 IPv6 时省略该字段。此值表示地址在面板分配表中的分类，不证明某成员拥有该地址。原始证据不出现在状态中 |
| `network.limitations` | 字符串列表，空列表表示没有限制；只在安全模式网络上给出，旧模式网络为空列表（旧模式另由 `security` 标出）。`reference_peers`：`network.kind` 为 `legacy` 且为安全模式（旧网本来就由原版节点组成）；与原版节点之间的会话保密性以参考实现为上限（规范 §19.2 第 5 条），界面显示「含原版节点，保密性受限」。`managed` 网络按规范 §8.3.1 只接纳 `native_keys` 中的我方节点，不会出现该值。`unverified_peers`：保留值，当前不再产生（原用于 `managed` 网络中实现无法判定的成员）；客户端仍应能显示它，提示「无法确认对端实现」 |
| `members[].implementation` | `native`（我方节点程序）、`reference`（原版实现）、`unknown`（尚不能判断）。判定用的是**经握手认证**的对端静态公钥：直连邻居取 Noise XX 握手中认证的静态公钥，经中继的成员取已建立的中继会话（Noise IK）中认证的静态公钥；还没有会话的成员只有路由信息字段 18 中的自报公钥，一律为 `unknown`。认证后的公钥与配置 `network.native_keys`（面板经 Agent 下发的我方节点静态公钥清单，见 `mesh-module.md`）比较：在清单中为 `native`；清单存在但不在其中为 `reference`；配置没有该清单时为 `unknown`。`managed` 网络必须有清单，且不在清单中的对端握手被拒（规范 §8.3.1），所以已有会话的成员一律为 `native`，`reference` 只出现在带清单的 `legacy` 网络中。旧模式网络没有静态公钥认证，一律为 `unknown` |
| `network.failure` | `null` 或 `{ "code", "detail" }`，`code` 见下表；`detail` 只给人看。只有一个值，按优先级取：使网络无法运行的原因（`native_keys_pending`、`instance_id_changed`、`port_in_use`、`tun_in_use`、`route_overlap`、`address_in_use`、`identity_online`、`permission_denied` 等）优先，其次网络没有邻居时的被拒记录（`security_mismatch`、`secret_mismatch`、`handshake_refused`、`unencrypted_refused`，同一时刻只有一条记录），再其次 `unreachable_peers`，最后 `peer_not_native`（见下文「握手阶段被拒的记录」）。本机有邻居时 `unencrypted_refused` 不进入 `network.failure`，改为告警 `unencrypted_refused`（见下文告警表）。`peer_not_native` 在以下情况清除：被拒对端此后握手成功（中继握手以会话实际生效为准，应答方的待定会话要等第一个数据包）；10 分钟内没有新的被拒；`native_keys` 更新（新清单使被拒退避复位并立即重拨，对端仍不在清单中时几秒内重新报告，告警会短暂消失一次） |
| `network.joining` | `null` 或 `{ "stage": "connecting" \| "assigning_address" \| "measuring_regions", "peersConnected" }` |
| `network.bidirectionalWaypointEnabled`（0.6） | 本网络是否已启用双向途经点；未启用为 `false`，旧内核省略。授权名单从设备所有者保存的网络配置读取，状态快照不回传名单 |
| `network.deviceManaged` | 布尔，恒有：网络由设备受管（`mesh_apply_managed_generation`）时为 `true`，否则为 `false`；只读，与 `kind: managed`（前向保密类型）无关 |
| `routingPolicy` | `hops`、`latency` |
| `role` | 0.3：`server`（完整节点）、`client`（接入节点）；0.4 起另有 `border`、`gateway`、`host`。成员的 `border` 来自配置 `region_info.border_addresses`（规范 §15.6 第 8 条），没有该配置时不给出 |
| `id`（成员与本机） | 不透明字符串，客户端不解析其格式。`self.id` 为本设备的设备实例 ID（规范 §1，持久保存，等于 `GET /v1/mesh` 的 `instance_id`）；嵌入式引擎取所选网络的 `node.instance_id`，该网络没有配置时为 `null`。`members[].id`：设备实例 ID 不上线，内核从线上只能得到对端的线上实例 UUID（规范 §12.3 字段 2，对端每次启动重新生成），所以取该 UUID 的小写连字符文本，只保证在该成员进程的一次运行内不变，**对端重启后改变**；不用静态公钥派生（旧模式网络没有公钥，且会引入跨会话可关联的标识）。同一次运行内成员第一次出现在快照时就给出最终 `id`，此后不变。客户端不得用成员 `id` 作为需要跨重启保存的设置键（本机设置按网段、虚拟地址保存）。不用每次启动都会变的数字节点号 |
| `member.state` | `online`、`unreachable` |
| `connection` | `self`、`direct`、`relay`（`hops` 为中转次数）、`unreachable`；0.4 起另有 `cross_region`、`via_host`、`via_gateway`。`cross_region` 为保留值：区域之间不传递节点信息（规范 §15.6 第 8 条），`members[]` 只列本区域成员，0.4 内核不产生该值；其他地区只以 `subnets[]` 中 `kind = summary` 的汇总网段出现（`path` 止于出口边界节点），其他地区的主机名只经 `names[]` 出现，不进入 `members[]`。客户端遇到该值时按「经边界节点」显示 |
| `transport` | `tcp`、`udp`：与该成员直连的链路承载（0.3 列入，0.5.x 起实际给出）；同时有 TCP 与 UDP 连接时取往返时间较小的一条（都未测到时取先建立的一条）；经中继的成员、`unreachable` 的成员为 `null` |
| `direct`（可选） | 本节点对该成员主动直连的状态（规范 `docs/protocols/intranet-mesh.md` §20.2「我方策略」）：`{ "state", "reason", "failures", "method" }`。`state`：`connected`（已有直连，此时 `connection` 为 `direct`）、`trying`（正在取对端地址或拨号）、`backoff`（上次尝试失败，等待下一次；等待从 30 秒起每次翻倍，最长 10 分钟）、`disabled`（对端声明不接受直连，或双方都在对称 NAT 后，或本节点配置了 `node.p2p = false`）、`not_attempted`（现在不尝试）。`reason`：`peer_disable_p2p`、`local_disable_p2p`（本节点配置 `node.p2p = false`，不对任何成员尝试直连或打洞，规范 §20.2.1 第 7 条；对每个尚未直连的成员都是这个原因，`failures` 为 0）、`symmetric_nat`（双方都在对称 NAT 后，或对端在对称 NAT 后且不接受直连；此时不尝试，`failures` 为 0）（`disabled`）；`no_candidates`（对端给出的地址没有可用的）、`all_candidates_failed`（所有候选都连不上或握手失败）、`rpc_failed`（取不到对端的地址列表）、`connection_ended`（直连曾建立又断开，稍后重试）、`punch_failed`（候选都失败后的打洞没有成功，规范 §20.3.1：Syn 发出后没有握手完成）、`punch_no_socket`（打洞前本节点没有测得映射地址的套接字）、`punch_select_failed`（对端对 `SelectPunchListener` 超时、返回错误或给出不可用的地址）、`punch_cone_failed`（对端对 `SendPunchPacketCone` 超时或返回错误）、`nat_unknown`（本节点的 NAT 类型尚未测出，对方在 NAT 后，不知道该告诉对方往哪发）（`backoff`）；`on_demand_idle`（按需网络里近 60 秒没有发往或来自该成员的数据包）、`no_route_info`（该成员的路由信息还没到）、`queued`（同时尝试的成员已满 8 个，排队）（`not_attempted`）；其余状态为 `null`。`failures`：连续失败的次数，建立直连后清零。旧网（`kind = legacy`）的完整节点对所有成员尝试，旧网的接入端在预算内主动尝试（最多 8 条、同时 2 个，规范 §20.2.1 第 8 条；预算外的成员为 `not_attempted`、`on_demand_idle`）；受管网络与接入端只对近 60 秒有流量的成员尝试，所以没有流量时 `not_attempted` 与 `on_demand_idle` 是正常状态。`method`：当前承载该成员直连的那条连接怎么来的，只在 `state` 为 `connected` 时有值。`punch`：经打洞建立，不论是本节点主动发的 Syn，还是本节点应该成员的请求（`SendPunchPacketCone`）向其打洞后由对方的 Syn 建立的被动连接；两边同时打洞时，只要连接是由打洞产生的就报 `punch`。`listener`：本节点拨对端监听端口（直连候选）建立。对端连入本节点自己监听端口的被动连接、经配置的引导对端建立的连接，以及不知道时为 `null`。成员尚未被本节点记录（刚出现）时没有该对象。`connection` 为 `relay` 而 `direct.state` 为 `backoff` 说明经中继可达但直连没有成功，不是故障 |
| `latencyMs` | 整数毫秒；未测到为 `null`。直连成员为该链路的往返时间；经中继的成员为当前路径（即 `path`）上各段链路延迟之和，任何一段未测到（延迟中心尚未给出该段，或本机到第一跳的往返时间还没有）则为 `null`。各段延迟取自延迟中心的全网延迟表（规范 §13.3），只用于显示，不改变选路（选路策略为 `hops` 时同样按所选路径求和） |
| `path` | 成员 `id` 列表，从第一跳到目的 |
| `pathState` | `auto`；0.5 起另有 `custom`、`fallback`（`unreachable` 为连不上的成员 `id`，需求 R9）、`first_hop_only` |
| `paths[]`（0.5） | 本网络配置的自定义路径（规范 §17.2），按配置顺序：`{ "id", "target", "via", "state", "unreachable", "reason" }`。`id` 由目标生成：`peer:<虚拟地址>` 或 `subnet:<网段>`，路径列表改变时同一目标的 `id` 不变。`target` 为 `{ "peer": 成员 id }` 或 `{ "subnet": 网段 }`；`via` 为成员 `id` 列表，与配置顺序相同。目标或途经点的虚拟地址当前没有对应成员时，该项给出虚拟地址原文 |
| `paths[].bidirectional`（0.6） | 配置是否要求双向路径（布尔）；旧内核省略。`state` 与 `reason` 报告实际状态和双向不可用的原因，见规范 §17.2.7、§17.2.9 |
| `paths[].destinationStates`（双向，0.6） | 双向路径（`to_subnet`，以及 `to_peer` 借该成员访问的子网目的）的已跟踪目的按网关、状态及原因汇总；`to_peer` 路径没有借它访问的子网目的时为空数组，成员本身不列在其中，其顶层 `state`、`reason` 取该成员的登记结果（见下），每项为 `{ "gateway", "state", "reason", "unreachable", "count" }`。`gateway` 为实际通告者的成员 ID，无法解析网关时为 `null`；`state` 为 `active` 或 `fallback`；`reason`、`unreachable` 与路径状态同义；`count` 为对应目的数。不列访问的主机地址、端口、未跟踪的目的或绑定的流。支持此字段的内核在无已跟踪目的时给出空数组。已跟踪目的按路径判定列出：路径回落时按路径的原因与涉及节点；路径生效时按该目的的登记结果，已登记为 `active`，被拒绝、不可用或容量不足时为 `fallback`，`unreachable` 为末端途经点；收到末端种类 8 的拒绝或不可用错误而撤销登记的目的，以及处于容量保持期的目的，在保持期内同样列为 `fallback`（`bidirectional_denied`、`bidirectional_unavailable`、`bidirectional_capacity`），不列为 `active`；等待登记响应、尚无登记结果的目的不列出，空闲 60 秒且未登记的目的不再列出。`to_peer` 路径判定生效时，顶层状态取该成员的登记结果：已登记或尚未尝试登记为 `active`；登记未完成为 `fallback`（`bidirectional_unavailable`，不带涉及节点）；被拒绝、不可用或容量不足为 `fallback` 并带对应原因，`unreachable` 为末端途经点。非容量回落的新流按默认选路并保持该模式，容量回落拒绝新流 |
| `path.state` | `pending`（能力查询尚未全部有结果，或途经点序列正在预热；不排队时通常不超过 11 + k 秒（k 为封装途经点数），因探测预算或查询排队顺延的时间另计；按默认选路发送，界面不提示；规范 §17.2.3、§17.2.6 第 7 条；最长 60 秒，超时转为 `fallback`（`pending_timeout`））、`active`（严格按途经点）、`first_hop_only`（只保证开头一段，规范 §17.2.3）、`fallback`（已回落默认选路）。内核 0.6 起，双向 `to_subnet` 另有 `scoped`、`mixed`，含义见下。客户端遇到不认识的取值时不提示回落 |
| `path.unreachable` | `fallback` 与 `first_hop_only` 时为涉及的成员 `id`（需求 R9，规范 §17.2.7）：`fallback` 时为连不上或不支持的节点，`first_hop_only` 时：（a）前缀策略为第一个不再被封装的途经点，（b）首跳策略为第一个不能封装的途经点，可以是 `via[0]` 本身（它仍是必经的首跳，因此同样出现在 `members[].path` 中）；`active` 与 `first_hop_only` 时目的本身不可达（单向路径的种类 2 错误码 2 且本机同样到不了目的）为目的成员 `id`（`first_hop_only` 时此项优先于第一个不再保证的途经点）；其余为 `null` |
| `path.reason` | `fallback` 时为 `unreachable`（途经点不可达、能力查询超时、途经点报告下一段或目的不可达）、`no_echo`（路径探测连续缺失回显，而拓扑中仍可达；界面提示"途经节点 C 未响应路径探测"，与连不上区分）、`pending_timeout`（能力查询或预热 60 秒仍未完成；界面提示"途经节点 C 未完成路径准备，已改用默认路径"）、`unsupported`（第一个途经点不支持封装且不是直连邻居，或安全模式下目的与本机直连且不是我方节点，此时 `unreachable` 为目的成员）、`not_relay`（第一个途经点不中转且不是直连邻居）、`hop_limit`（按本机拓扑预估超过 8 段）；`first_hop_only` 时为第一个不再保证经过的途经点的原因（`unsupported`、`not_relay` 或 `unreachable`）；其余为 `null`。规范 §17.2.7。客户端不认识的取值按 `unreachable` 显示 |
| `members[].pathState` 取值规则（0.5） | 该成员有 `to_peer` 路径时取该路径的 `state`：`active` 记为 `custom`，`pending` 记为 `auto`，`first_hop_only`、`fallback` 原样；`unreachable` 同该路径。只被 `to_subnet` 路径覆盖的成员仍为 `auto`，子网的路径状态看 `paths[]`。`custom` 与 `first_hop_only` 时 `path` 为按本机拓扑展开的预计路径（经各途经点，途经点之间取默认选路），`connection` 与 `hops` 同样按这条预计路径给出（`hops` 为其中的中转次数，不含最后一段）；`latencyMs` 按这条预计路径各段之和给出，规则同上；`first_hop_only` 只展开到最后一个保证经过的途经点，之后按本机拓扑的默认选路估计 |
| 宿主组（0.5） | 组内虚拟机（`members[].vms`）没有单独的路径状态。组地址段在 `subnets[]` 中的 `path` 按该地址段匹配到的路径给出：有包含它的 `to_subnet` 路径时按最长前缀的那一条，否则按到网关的路径（规范 §17.2.2 第 6 条，需求 R25） |
| `subnet.state` | `ok`、`unreachable`、`refused`（内网范围外，列出但不装路由，需求 R17） |
| `subnet.route` | `mesh`、`local`（与本机网络重叠时默认 `local`） |
| `subnet.overlapSource`（0.5.x） | 只在 `overlaps = true` 时给出，其余为 `null`：保持 `route = local` 的原因所在的本机来源 `{ "kind", "interface", "prefix" }`。`kind` 为 `interface_address`（另一张网卡上的地址网段，对应 `localOverlap = true`）或 `route`（另一张网卡承载的路由，即其他组网软件的路由，对应 `localOverlap = false`，规范 §15.4）；`interface` 为网卡名（Windows 为网络连接里显示的别名，读不到名称时为网卡索引），`prefix` 为与该通告子网重叠的那个网段（路由的目的前缀，或地址所在的网段）。同一子网有多个来源时取最具体的前缀，同前缀取网卡名较小者；`localOverlap = true` 时地址来源优先于路由来源。与本进程中其他组网网络的认领重叠、或来源未读到时为 `null`。只在嵌入式引擎于 Windows 上给出，其他平台一律 `null`。客户端用它写明冲突来源，缺省或不认识的 `kind` 只显示 `prefix` |
| `refusedAdvertisements` | 整数：该网络被拒绝的子网通告条数（内网范围外、与虚拟网段重叠等，不装路由），与 `GET /v1/mesh` 的 `rejected_advertisements` 同值；被拒的网段本身以 `subnets[]` 中 `state = refused` 列出 |
| `subnet.kind`（0.4） | `lan`（成员通告的局域网子网，缺省值）、`host_group`（宿主组地址段）、`external`（外部网络地址，规范 §15.12）、`summary`（边界节点通告的其他地区汇总网段，规范 §15.6 第 3 条）。按下列顺序取第一条成立的：① `cidr` 与本网络配置 `host_groups[].cidr` 完全相同 → `host_group`；② `cidr` 与配置 `external_routes[].cidr` 完全相同 → `external`；③ 当前在用的通告者全部是本区域的边界节点（`role = border`，即虚拟地址列在配置 `region_info.border_addresses` 中），且 `cidr` 不在本网络虚拟网段内、且 `cidr` 被 `region_info.directory` 中其他地区（`code` 不等于本网络地区代码）的虚拟子网覆盖 → `summary`；边界节点的其他通告（例如同时担任旧网桥接时通告的旧网网段和业务网段）不被任何其他地区的虚拟子网覆盖，因此显示为 `lan`；④ 其余 → `lan`。内核无法把配置中的设备实例 ID 对应到线上成员（成员 `id` 见上），所以 ①② 只按 `cidr` 完全相同判断；本机就是配置中的网关或桥接节点时，以本机实际是否在通告为准。这只是显示分类，不作为身份判断，界面不据此提示冒用。缺省或不认识的取值，客户端按 `lan` 显示（这是「未知枚举按 `other`」的例外） |
| `subnet.hostGroup`（0.4） | 只在 `kind = host_group` 时给出：`{ "gateway", "backupGateway" }`，为配置中的设备实例 ID，与成员 `id` 不是同一命名空间；界面显示当前网关时用 `advertisers[]` 中在用的成员；没有备用网关时 `backupGateway` 为 `null`。组内设备列表见 `members[].vms` |
| `subnet.region`（0.4） | `kind = summary` 时为该网段所属的其他地区代码：边界节点上取骨干汇总路由交换（规范 §17.3.3）中通告者所在地区；普通成员（嵌入式引擎）上取 `region_info.directory` 中覆盖该网段的其他地区（多个覆盖时取前缀最长者），按规则 ③ 的条件必能取到，因此这里不为 `null`；边界节点上仍保留查不到时为 `null` 的情形。其他 `kind` 为本区域代码或 `null` |
| `regions[]`（0.4） | 嵌入式引擎由配置 `region_info` 给出（没有该配置时为空数组）；节点程序不给出快照。本网络所知的每个地区一项，本地区在前，其余按 `code` 的字节序排列。`code` 为地区代码（实现附录 A.1 的区域 ID 规则）；`name` 为显示名，内核不下发地区显示名，恒为空串，客户端按 `code` 本地化显示；`local` 为布尔，本网络所属地区为 `true`。地区来源：本网络的地区（`self.region`，嵌入式引擎取配置 `region_info.code`）、区域目录（节点程序取实现附录 D.2.2 的 `regions[].code`，嵌入式引擎取配置 `region_info.directory`；两者都没有时没有目录）、`subnets[]` 中 `kind = summary` 的网段的 `region`，取并集。`prefixes`：本地区为本网络的虚拟网段；其他地区为目录中的虚拟子网（`regions[].subnet` 或 `region_info.directory[].subnet`）与该地区 `kind = summary` 的网段的并集，去重后按地址排序。`borders`：本地区为本网络中 `role = border` 的成员 `id`（虚拟地址在 `region_info.border_addresses` 中、当前在线的成员），其他地区为空数组（区域之间不传递节点信息，规范 §15.6 第 8 条）。`remoteBorders`：只在边界节点上给出该地区的边界节点骨干 ID（十进制字符串，取自骨干状态 `regions[].borders[].id`，实现附录 C.1），本地区与普通成员上为空数组。`reachable`：本地区为 `true`；其他地区在边界节点上为骨干对该地区至少有一条可用路径（没有 `backbone_region_unreachable` 告警），在普通成员上为该地区至少一个 `kind = summary` 的网段 `state = ok`；普通成员上尚未见到该地区任何汇总网段时为 `null`，边界节点上恒为布尔值 |
| `links[]`（0.4，规划中） | 嵌入式引擎恒给出 `links: []`（0.4 不作边界节点）；边界节点上的取值尚未给出，以下为约定的取值。只在本机是边界节点且骨干在运行时非空，普通成员与嵌入式引擎（0.4 不作边界节点）上为空数组。每条骨干链路一项，取自骨干状态 `links[]`（实现附录 C.1），按 `region`、`remoteBorder` 排序。`region` 为对端地区代码；`localBorder` 为本机成员 `id`，`remoteBorder` 为对端骨干 ID（十进制字符串，对端不是本网络成员，没有显示名）；`borders` 为 `[localBorder, remoteBorder]`，保留供 1.1 的读取方使用。`latencyMs` 为 `rtt_ms` 取整，未测到为 `null`；`loss` 为丢包率，0 到 1 的小数（`loss_ppm` / 1000000，保留 4 位小数），未测到为 `null`。`state`：链路 `usable` 为 `ok`；链路不可用但对端地区经中转仍有可用路径（骨干状态 `routes[]` 中该地区有 `via` 不为 `null` 的路径）为 `detour`；否则为 `down`。`reason`：`state = ok` 时为 `null`，否则为 `link_down`（链路未建立）、`insecure`（当前会话不具备前向保密，同时有告警 `backbone_link_insecure`）、`settling`（已建立，但尚未有测量结果，或满足可用条件未满 10 秒）之一，按此顺序取第一条成立的；以后可能出现其他取值，按 `other` 处理。链路参数、密钥与证书不出现在快照中 |
| `self.backbone`（0.4，规划中） | 嵌入式引擎不给出该字段（不作边界节点）；以下为约定的取值。只在边界节点上给出，其他节点省略该字段。`{ "state", "linksUp", "linksTotal", "failure" }`：`linksTotal` 为骨干配置中到其他成员的链路数，`linksUp` 为其中 `state = ok` 的条数；`state` 为 `unavailable`（骨干没有运行，`failure` 说明原因）、`down`（运行中但没有任何可用链路，此时本机已撤回汇总网段，规范 §15.6 第 6 条）、`partial`（部分链路不可用，或有其他地区 `reachable = false`）、`ok`，按此顺序取第一条成立的。`failure` 为 `null` 或 `{ "code", "detail" }`，取值同骨干状态的 `failure`（`backbone_kind_unavailable`、`backbone_link_refused`、`backbone_stopped`），`detail` 只含字段路径与固定原因。骨干相关的度量只在边界节点上存在：普通成员不跑骨干，也收不到其他地区的节点信息（规范 §15.6 第 8 条），不给出这些字段 |
| `subnet.bridge`、`subnet.name`（0.4，能力 `mesh_external_routes`） | 只在 `kind = external` 时给出：`bridge` 为配置中的桥接节点设备实例 ID（与成员 `id` 不是同一命名空间，界面用 `advertisers[]` 显示当前通告者），`name` 为配置中的显示名，未配置时为 `null`。只用于显示，不影响路由与访问控制 |
| `members[].bridgesExternal`（0.4，能力 `mesh_external_routes`） | 布尔：该成员是本网络某个 `kind = external` 子网的当前在用通告者时为 `true`，否则为 `false`。不与顶层 `externalBridge`（本机桥接配置摘要）混用 |
| `self.regionRequest`（0.4） | `null`，或 `{ "id", "region", "state", "reason", "rejectReason" }`：本机在该网络最新一次迁区申请（需求 R24，规范 §15.8 第 5 条）。`state` 为 `pending`（已提交、等待网络管理者处理）或 `rejected`（被拒绝，`rejectReason` 为管理者填写的原因，没有填写时为空串；`pending` 时为 `null`）。来源：本机 `mesh_request_region` 记下的申请在被 Agent 取走前直接给出 `pending`；取走之后由面板经 Agent 下发的网络配置 `region_request`（见 `mesh-module.md`）给出，内核未列出 `mesh_region_request_state` 时 Agent 不下发该节，此时申请被取走后为 `null`。申请被批准后迁移开始，面板不再下发该节，字段为 `null`；撤回（`mesh_withdraw_region_request`）后立即为 `null`。界面提示「迁区后虚拟地址将变化」 |
| `self.regionSuggestion`（0.4） | `null`，或 `{ "region", "currentMedianMs", "suggestedMedianMs", "since" }`：规范 §15.8 第 5 条的迁移建议，`region` 为建议的地区代码，两项为最近一次测量的中位 RTT（整数毫秒），`since` 为条件开始连续成立的时间（RFC 3339，UTC）。条件不再成立、已有 `pending` 申请或节点已在该地区时为 `null`。只是提示，不会自动迁移 |
| `suggestedSubnets` | `[{ "cidr", "interface", "public" }]`：只在桌面与服务器的完整节点给出；`public` 为 `true` 的不可通告 |
| `ipForwarding` | `on`、`off`、`not_needed`；只在完整节点给出。Linux 上 `run` 与受管模式都用路由器开启并报告 IPv4 转发（受管模式只在需要主机改动的网络里给出，见 `docs/architecture/mesh-module.md`「Linux 主机改动」） |
| `tunnel.routes` | 应进入隧道的网段（CIDR 列表）：所有已加入网络的虚拟网段，加上当前路由到组网的通告子网（与本机网络冲突、内网范围外、或用户设为 `local` 的不在内），再按 `routing.system_routes` 限制。本机网卡网段在网络启动后成功读取之前，通告子网一律不列入（规范 §15.4）。去重，顺序稳定 |
| `self.address`、`self.addressV6`（自动地址） | 申请自动地址的族给出节点已启用的当前地址（不带前缀）；尚未取得或已撤回时 `address` 为空串、`addressV6` 为 `null`，地址随冲突改选而变化。固定地址的族仍为配置值。申请自动 IPv4 的网络的 `address` 不再取 `0.0.0.0` 之类的占位值 |
| `tunnel.addresses`（内核 0.6，能力 `mesh_auto_address`） | CIDR 文本数组：节点自行选定并已启用的虚拟地址（带前缀长度），按网络顺序，IPv4 在前；只含申请自动地址的族，固定地址由客户端从自己的配置得知；网络未运行、尚未取得或已撤回时不列出，没有时为空数组。宿主据此给组网网卡设置或撤回地址：桌面直接改网卡地址，Apple 的 `setTunnelNetworkSettings` 与 Android 的 `VpnService.Builder` 要重新提交隧道设置。`routesVersion` 在此数组变化时同样加一，宿主发现版本变化就重新读取 |
| `tunnel.routesVersion` | 整数，引擎重启后从 1 起。每次发布快照时，若 `routes`、`addresses` 或 `dns` 有效设置发生变化则加一，同一次发布只加一次。有效设置包括 `dns` 在对象与 `null` 间切换，以及 `servers`、`matchDomains` 或 `searchDomains` 任一列表的内容或顺序变化。0.3.1 起随 `matchDomains` 变化，1.4.0 设计同时随 `searchDomains` 变化 |
| `names[]` | `{ "name", "addresses": [地址], "source": "panel" \| "member", "duplicate", "answerable" }`：本网络的内网域名名单（不含后缀），一个名字的每种来源各一条。`duplicate` 为 `true` 时该名对应多个成员或条目，解析返回全部地址，下发来源在前（需求 R28）。嵌入式引擎（0.3.1 起）还标出跨网络的重名：隧道里能查到该条目已应答地址的任一查询名（`名.地区.后缀`；该名在本机地区、或本机地区没有该名时的短名 `名.后缀`；该名在本机地区时的单标签 `名`），只要另一个运行中、内网域名开启的网络也以地址应答（不论后缀与地区），隧道就合并两边的地址，此时 `duplicate` 为 `true`，可省字段 `duplicateNetworks` 列出这些网络的 `id`，按 `id` 的字节序排列（没有时省略）。条目只有部分地址可应答（`answerable` 为 `false`）时，按其已应答的地址同样标注；没有任何地址被应答的条目不标跨网络重名；同名中有 `member` 来源时界面提示可能冒名。`answerable` 为 `false` 时有地址不在可应答的网段内，这些地址不会应答（其余地址照常应答）。`source` 以后可能出现 `backbone`、`gateway`，按 `other` 处理 |
| `refusedNames[]` | `{ "name", "address", "reason": "not_intranet" \| "invalid_name" }`：配置里跳过的名字条目，原因分别为地址在内网范围外、名字不是规范化后的 `名.地区代码` |
| `regionRequests[]` | `{ "id", "network", "region", "reason" }`：本机 `mesh_request_region` 记下、尚未被取走的入区申请；每个网络最多一条，新申请替换旧的。0.4 起另有可省的 `withdraw`：为 `true` 时表示撤回该网络的申请（由 `mesh_withdraw_region_request` 记下，此时 `region` 为空串、`reason` 为空串），面板取消该网络待处理的申请 |
| `hostGroups[]`（0.4） | 本机担任网关或备用网关的宿主组，每项 `cidr`（组地址段）、`role`（`gateway` 或 `backup`）、`advertising`（该网段此刻是否在本机的路由信息中）、`withheld`（本机因主机不承载该网段而让出，见 `advertise_withdrawn`）；本机不担任任何组的网关时整个键省略（为空即省略）。部署层可据 `advertising` 切换虚拟机的下一跳（`docs/manual-intervention.md`「组网宿主组的部署要求」） |
| `externalBridge` | 三态：**对象**为本机已生效的桥接配置摘要（见下）；**显式 `null`** 表示内核确知本网络当前没有桥接（未配置 `external_bridge`、配置中移除该节、网络停止，或桥接规则已全部撤除），面板以此作为释放桥接相关资源的依据之一；**键缺省**表示状态未知（内核读取防火墙状态失败、配置被拒、网络暂缓等），面板不得据此释放地址占用，也不得视为已应用。Agent 转发规则：内核给出对象或显式 `null` 时原样上报；Agent 已读到内核状态、且内核 `features` 未列出 `mesh_external_bridge` 时，为每个网络（含 `legacy` 与被扣下的网络）上报显式 `null`，只有面板向该网络下发过 `external_bridge` 节时另附告警 `external_bridge_unsupported`（这样的内核不会装桥接规则；Agent 合成的 `null` 以规范 §15.12 第 9 条的规则清理为前提）；网络带告警 `external_bridge_downgrade_residue`、`external_bridge_lock_held` 或 `external_bridge_cleanup_failed` 时（见下文 `features` 一行）Agent 省略该键，不合成 `null`，也不附 `external_bridge_unsupported`；内核列出该能力但省略该键，或 Agent 读取内核状态失败时，上报中省略该键。面板把「缺少该键且同一网络带告警 `external_bridge_unsupported`」按显式 `null` 处理，这是「键缺省即未知」的唯一例外（规范 §15.12 第 8 条）。对象即本机已生效的桥接配置摘要（规范 §15.12 第 4 条）：`allowDigest` 为 `allow` 名单的摘要，`routesDigest` 为 `routes` 的摘要，`allowCount` 为名单条目数，`appliedAt` 为生效时间（RFC 3339，UTC）。摘要算法：把各条目规范化为 CIDR 文本（IPv4 点分十进制，IPv6 按 RFC 5952 小写压缩，单个地址也写出前缀长度），去重后按字节序排序，以换行符 `\n` 连接（末尾无换行），取 SHA-256 的小写十六进制。只在新配置的防火墙规则全部装好后才更新；装失败时保持旧值并告警。Agent 原样上报，面板对自己下发的名单按同样算法计算，相等即视为桥接节点已应用；判断「已应用」时，时间以面板收到该上报的观测时间为准（须晚于名单变更时刻），不比较节点时钟给出的 `appliedAt`，`appliedAt` 只供展示 |
| `tunnel.dns` | `null`，或 `{ "servers": [地址], "matchDomains": [域], "searchDomains": [域] }`（需求 R28）。`matchDomains` 含后缀和内核推算的反向解析区（规范 §15.9.2 第 1 条），小写、不带前导与末尾的点，去重，按名单顺序（managed 网络在前，其余按网络加入引擎的顺序）；客户端只使用这里给出的域，不自行推算。列出的域一律由隧道应答，不论 profile 有没有该网络的组网出站。`servers` 固定为嵌入式引擎在隧道内自己应答的 DNS 地址 `["198.18.0.2", "fd00::53"]`（IPv4 在前，只有 IP 字面量），从不是成员地址或外部 DNS。隧道应答所有进入隧道的 UDP/53 查询，所以客户端必须把 `servers` 中的两个地址（`198.18.0.2/32`、`fd00::53/128`）路由进隧道；`fd00::/64` 是常见的家用局域网前缀，不加这条主机路由时 IPv6 查询可能发到局域网。没有运行中且内网域名开启的网络时为 `null`；运行时的隧道不应答内网域名时（WireGuard 隧道，或运行配置没有 `allow_mesh`）也为 `null`（嵌入式引擎自 0.3.1 起给出；0.3.0 恒为 `null`）。`searchDomains` 按下文的系统搜索域合同给出 |

**系统搜索域（1.4.0 设计）**。运行中且启用内网域名的网络各贡献一个搜索域。有本地区 ID 时为 `<区域ID>.<后缀>`，无区域的 Profile 使用实际后缀。按与 `matchDomains` 相同的网络顺序收集，使用规范化的小写域名且去掉首尾的点，重复项保留首次出现的位置。反向区只用于分流。支持搜索域的平台按此顺序设置组网搜索域，展开的查询仍按 `matchDomains` 分流。内核在 `dns` 对象中始终发布 `searchDomains`，没有搜索域时发布空数组。旧内核省略此字段时，客户端按空数组处理，并继续使用旧内核的 `matchDomains` 与 `servers`。收到空数组或 `dns: null` 时，撤销此前安装的组网搜索域。客户端只更新自身安装的设置，保留普通 DNS。

例如，两个已启用内网域名的网络共用 `mesh.internal`，本地区 ID 不同，搜索域列表包含两个地区对应的条目。离开其中一个网络时，即使路由、服务器和去重后的分流域均相同，内核也移除退出网络独占的搜索域、递增 `routesVersion` 并发出状态变化通知。客户端读取新快照后撤销该搜索域，保留另一网络的搜索域、共用分流域和解析设置。

**双向路径快照与客户端显示（内核 0.6、客户端 1.4，T18 待实现）**

`paths[].bidirectional` 为配置的布尔值，缺少该字段视为单向。实际状态以 `state` 为准，`fallback` 显示内核的 `reason` 和涉及的成员（规范 §17.2.7、§17.2.9）。某一目的的双向必要条件不满足时，在该目的的结果中显示「双向不可用」及原因，并按 §17.2.9 说明新流的处理。未知状态显示「状态未知」，不触发回落通知。

双向 `to_subnet` 只按实际目的登记（规范 §17.2.9）。已跟踪目的为空或各项状态和原因相同，路径项为 `scoped`；已跟踪目的的状态或原因有差异则为 `mixed`。这两种顶层状态的 `reason` 和 `unreachable` 为 `null`，各项结果看 `destinationStates`。双向 `to_peer` 的顶层状态只描述成员虚拟地址，借该路径访问的子网目标看 `destinationStates`；其结果不改变成员自身的 `pathState`。

| 路径状态 | 路径页、成员详情的文字 |
| --- | --- |
| `pending` | 待确认；路径页保留行内状态，不发通知；成员的 `auto` 显示「自动」 |
| `active` | 已生效；开启双向时显示「双向已生效」。成员的 `custom` 对照同一目标的 `paths[]` 条目显示 |
| `first_hop_only` | 仅保证路径前段；首跳策略写「仅保证第一跳」，并按 `unreachable` 显示涉及的途经点及原因。路径页和成员详情均不得显示「生效」或使用完整生效的状态标记 |
| `fallback` | 单向显示「已改用默认路径」。双向显示「双向不可用」和原因；普通回落提示新流走默认路径，`bidirectional_capacity` 提示「新连接被拒，已有映射继续使用」 |

`scoped` 显示「按目的确认」，`mixed` 显示「不同目的状态不一」，展开按网关展示已跟踪目的的生效或回落数量及原因。无已跟踪目的时显示「尚未确认目的」。两种状态均不显示整段「生效」，也不把某一目的的回落提示用作整段告警。

添加和编辑路径时提供「双向」选项，新增默认关闭，编辑读取原值。发送 `mesh_set_paths` 前用本地引擎能力 `mesh_path_bidirectional` 判断能否保存双向配置，包含空路径列表的新建场景。旧引擎不提供双向编辑；已有双向条目在缺少能力时保留配置并提示「当前内核不支持双向路径」，不发送省略该选项的替代列表。设备管理或配置文件网络仍按原有规则只读。

开启时在保存前显示「对端看到的来源是最后一个途经点的组网虚拟地址。对端的日志和按地址设置的访问规则都以该地址为准，单凭对端日志无法区分使用同一途经点的成员。」若目的需经外部桥接，再提示外部主机看到桥接出口地址。详情保留来源说明，并注明回包从该途经点按默认组网选路送回本机。

双向路径设置与详情注明「超过路径 MTU 的包会被丢弃，IPv4 即使允许分片也一样。请按提示的 MTU 减小报文。」去程和回程分别按规范 §17.2.9 通告 MTU。`bidirectional_mtu` 为包级诊断，不触发路径回落提示。

途经点设备所有者在本机网络设置中启用「作为双向途经点」，并按成员及目标范围添加、修改或移除授权。成员选择器使用本网络已验证的身份：0.6 本机快照的 `members[].authenticatedStaticKey` 只在直连或中继握手确认对端静态公钥后给出，编码同 `self.staticKey`。界面显示名称，保存所选公钥与一个成员地址或子网范围；缺少已验证身份时不按名称、虚拟地址或路由自报值授权。默认关闭且授权名单为空。只有本机为安全模式的完整节点且已启用 `node.relay` 和 `node.waypoint_relay` 时才允许启用，保存不会更改这两项。关闭或收回授权时说明相关连接将中断。设备管理与配置文件网络只读，分别从管理端或配置文件更改。可编辑设备须同时声明 `mesh_path_bidirectional` 和命令 `mesh_set_bidirectional_waypoint`；保存失败沿用原配置并显示原因。

T18 在共享 Rust 层实现配置解析、保存校验（`client-core`）、状态映射和文案选择（`client-view`）。客户端 CI 用共享用例覆盖旧快照、空列表、未知状态、单向和双向的生效与回落、`first_hop_only`、原因展示及保存往返；容量回落须显示新流被拒；按目的结果不一时，验证同一网关及不同网关的汇总，路径页不得显示整段生效。途经点入口覆盖默认关闭、缺少前提、按成员身份和范围授权、移除授权以及只读状态。五个平台（三个桌面端、两个移动端）各从本平台的添加和编辑入口验证开关、说明、保存后重开与回落展示，并验证路径页和成员详情均不会把 `first_hop_only` 标为生效。

**`externalBridge` 摘要测试向量**（面板与内核共用；`routesDigest` 用同一算法）。输入是已通过配置校验的条目，主机位非零的网段（如 `192.168.1.5/24`）在校验时已被拒绝，不进入摘要。规范化时没有前缀长度的单个地址补 /32 或 /128，IPv6 改为 RFC 5952 小写压缩形式，去重后按字节序排序，各条以单个换行符（0x0A）连接，末尾不加换行，对 UTF-8 字节取 SHA-256：

| 输入（下发顺序） | 规范化后（`\n` 表示换行） | `allowDigest` |
|---|---|---|
| （空名单） | 空串 | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `10.0.0.5` | `10.0.0.5/32` | `65078d8a7bd32b6934150b573cfa67ab5eace9b47601e86deb978ac3be4ba6fc` |
| `10.0.0.5/32`、`192.168.1.0/24`、`10.0.0.5` | `10.0.0.5/32` `\n` `192.168.1.0/24` | `f8eb52bad06ba0dc556b78371a449a2fea20c61b8810fff1fff7fc5877065d06` |
| `FD7A:115C:A1E0:0:0:0:0:1`、`10.150.0.7/32`、`fd7a:115c:a1e0::1/128`、`192.168.10.0/24`、`FD00:AA:0:0::/64` | `10.150.0.7/32` `\n` `192.168.10.0/24` `\n` `fd00:aa::/64` `\n` `fd7a:115c:a1e0::1/128` | `f4843004a47d48528d070b5e98e8526e14e22a0b73c7b907f2622f0c009e947b` |
| `10.150.0.2/32`、`10.127.0.0/24`、`fd7a:115c:a1e0::5/128`、`10.150.0.128/32`（面板实现所用） | `10.127.0.0/24` `\n` `10.150.0.128/32` `\n` `10.150.0.2/32` `\n` `fd7a:115c:a1e0::5/128` | `c2125301582f23d00252ec7ea3ae881359c66f9333fcae94ba95c64931257366` |

### 失败与冲突原因

`network.failure.code` 与 `anixops-mesh run` 退出时 stderr 末行 JSON 的 `conflict`（见 `mesh-module.md`）用同一套取值：

| code | 含义 |
|---|---|
| `secret_mismatch` | 握手阶段识别出对端的网络名或密钥与本机不一致，`detail` 为对端的底层地址（`IP:端口`，来源地址不可知时为空串；不含任何密钥材料）。默认模式：作服务端时，对端的网络名不同，或同名而摘要不同（规范 §6.2 第 2、3 条）；作拨号方时，应答的网络名与本机不同，或应答同名网络但摘要全零而本机摘要不为零（规范 §6.2 第 2 条；凭据节点同样回全零，§6.4，所以单凭应答不下结论），随后连接在没有收到对端任何包时被关闭或 Ping 连续无应答。安全模式：只有校验证明的一方能识别（规范 §8.2）：拨号方在 msg2 中校验服务端的证明，服务端在 msg3 中校验客户端的证明；拨号方发现不符即关闭、不发 msg3，所以服务端一方看到的是 `handshake_refused`，不是本码。只在网络没有邻居时给出，对端之后成功收发包即清除；见下文「握手阶段被拒的记录」 |
| `security_mismatch` | 对端的安全模式与本网络不一致（规范 §5.2，不回退），`detail` 同上。只有作服务端的一方能确认：按收到的第一个包的类型判定（旧握手 2 或安全 msg1 13，规范 §5.2 第 2 条）。拨号方只会看到对端直接关闭连接，不知道原因，报 `handshake_refused`；仅当对端真的回了另一种模式的握手包（规范 §5.2 第 1 段，旧模式服务端收到 13、安全模式服务端收到 2 时都不应答，所以原版对端不会这样）才在拨号方确认为本码。给出条件与清除同 `secret_mismatch` |
| `unencrypted_refused` | 对端不加密而本机未显式选择 `none`：本机丢弃了该对端发来的未加密 Data 或 RPC（规范 §7.1、§7.6），`detail` 为对端的底层地址（`IP:端口`，来源地址不可知时为空串）。该对端 60 秒内没有再发未加密包即清除。**只在网络没有邻居时作为 `network.failure` 给出**（与前三个码一致）；对端能完成握手，所以通常是有邻居的：本机有邻居时网络已经可用，`network.failure` 不含此码，改为同名告警（见下一行），客户端不得把它显示成「已拒绝加入」 |
| `unencrypted_refused`（告警） | 告警，不是网络失败：本机有邻居（网络已经可用），同时丢弃了某个对端发来的未加密流量（条件与清除同上一行）。出现在 `networks[].alerts[]`（受管节点），`detail` 为对端的底层地址，`address`、`peer` 为空串；不含密钥材料。界面可显示「已丢弃 X 的未加密流量」，不给放开加密要求的操作。嵌入式引擎的 `mesh_status` 快照没有 `alerts` 字段，有邻居时该情形只写 stderr 告警，快照不出现任何标记 |
| `port_in_use` | 监听端口被占用，`detail` 为传输与端口 |
| `tun_in_use` | 虚拟网卡名称已被占用 |
| `native_keys_pending` | `managed` 网络暂缓：`network.native_keys` 缺省、为空或不含本机在该网络的静态公钥（规范 §8.3.1 第 1 条）。`detail` 为 `empty`（缺省或为空）或 `self_missing`（不含本机公钥）。此时 `network.state` 为 `not_joined`，不建链路、不启动虚拟网卡；`self.staticKey` 与 `static_keys` 照常给出，供 Agent 上报。只影响该网络，不使 `anixops-mesh run` 退出；面板下发含本机公钥的清单后自动启动 |
| `instance_id_changed` | 嵌入式引擎：已保存网络的 `node.instance_id` 与之后提交的 profile 不同，停下不运行（`state` 为 `not_joined`），以当前值重新保存或 profile 恢复原值后自动恢复 |
| `peer_not_native` | `managed` 网络中，对端经握手认证的静态公钥不在 `network.native_keys` 中，握手被拒（规范 §8.3.1）。只记录最近一次，`detail` 为对端节点 ID；不改变 `network.state`，不使 `anixops-mesh run` 退出。通常是原版节点或尚未列入清单的新节点，后者在清单下发后自动恢复 |
| `route_overlap` | 虚拟网段或要装的路由与本机已有路由冲突，`detail` 为网段 |
| `address_in_use` | 虚拟地址已被本机其他接口使用 |
| `identity_online` | 同一节点身份已在别处在线 |
| `permission_denied` | 没有创建虚拟网卡或修改路由的权限 |
| `unreachable_peers` | 所有初始对端都连不上 |
| `external_bridge_lock_held` | 告警，不是网络失败：Linux 节点程序取不到主机级锁 `/run/anixops-mesh-host/host.lock`（没有 `/run` 的主机如 OpenWrt 上为 `/var/run/anixops-mesh-host/host.lock`；同一主机上另有持锁的进程（运行桥接或子网通告）；锁文件属于其他用户而 `EACCES`、是符号链接或 `flock` 失败；或主机目录 `/run/anixops-mesh-host/` 不可用：缺失且本进程不是 root、是符号链接、组或其他用户可写、属主不符），`detail` 为原因，因此不装桥接、不清理桥接表（规范 §15.12 第 9 条）。内核 0.4.0 起外部桥接默认开启，进程只在装入带 `external_bridge` 的网络时取这把锁，所以该告警只挂在带 `external_bridge` 的网络上（那个网络同时 `start_refused`，下一次 `PUT` 重试，取到后告警消除），没有桥接的网络与顶层 `alerts` 不带。顶层 `alerts` 与每个网络只在启动时主机目录不可用且有残留标记（无法取锁清理）时出现，那种情形进程退出前不消除；标记在、锁被另一个活着的进程占着（如同宿主子网路由）不是这种情形，不告警（标记归持锁者） |
| `external_bridge_cleanup_failed` | 告警，不是网络失败：Linux 节点程序启动时有活动标记 `/run/anixops-mesh-host/bridge-active`、取到了主机级锁（或装入的桥接都撤下后放开锁时），但桥接表或其连接跟踪条目没有清除完（找不到 `nft`、删表或删除连接跟踪条目失败，或标记内容无法读取，或无法删除活动标记），`detail` 为错误。放开锁时的清理失败，本进程保留锁与标记，下次放开或下一个桥接装入时重试（装入先重试，仍失败则该网络被拒），告警在成功后消除。标记保留，尚待删除的连接跟踪名单写入标记，下次启动再清理；残留规则可能仍在桥接，所以各网络省略 `externalBridge`，Agent 与面板按 `external_bridge_lock_held` 同样处理（规范 §15.12 第 9 条）。出现位置同 `external_bridge_lock_held`，到下次启动清理成功前不消除；Linux 受管模式下，之后第一个需要路由器的网络取到主机锁、清理成功（标记已删）时也消除，但桥接能力仍不列出，要重启进程才恢复；此后配置了桥接的网络被拒，原因写为 `external_bridge_unsupported: …restart the node program to bridge`，说明需要重启 |
| `subnet_router_lock_held` | 告警，不是网络失败：（Linux 上 `anixops-mesh run` 与受管模式都给出；受管模式在第一个需要路由器的网络启动时取锁，取不到则该进程直到重启都不做路由）Linux 节点程序重试 10 次（间隔 200 毫秒）仍取不到主机级锁 `/run/anixops-mesh-host/host.lock`（或主机目录不可用，原因写在 `detail` 的原因部分），因此不安装子网通告的转发规则、不清理路由表（`docs/architecture/mesh-module.md`「Linux 主机改动」），本机配置的通告子网不发出（不通告无法转发的网段）。出现位置：受管模式只放在各网络自己的 `alerts` 中（不进顶层 `alerts`，也不省略 `externalBridge`），持续到该网络重启，与 `external_bridge_lock_held`（顶层加每个网络，到进程退出才消除）不同。Windows 上无 Agent 设备的受管网络（`docs/deploy/mesh-device.md`）取不到主机锁（客户端或其他节点持有）时同样给出，`detail` 列出未通告的网段与原因，持续到该网络重启 |
| `advertise_withdrawn` | 告警，不是网络失败：受管完整节点（Linux、macOS、Windows）有本机不承载的通告网段（转发未开、没有本机接口在该网段上、macOS 上的 IPv6 网段、Linux 上系统 IPv6 转发未开时的 IPv6 网段、路由规则安装失败、该网络上次运行的主机改动仍在撤销），这些网段不通告，其余照常。`detail` 为 `网段, 网段: 原因`。启动时判定，持续到该网络重启 |
| `ipv6_forwarding_off` | 告警（Linux 上 `anixops-mesh run` 给出；受管模式只写日志，这些网段随 `advertise_withdrawn` 告警一起列出；macOS 同名）：Linux 完整节点配置了 IPv6 通告子网，而系统 IPv6 转发未开启。内核不改 IPv6 转发设置，这些 IPv6 子网不通告，IPv4 子网照常；`detail` 列出未通告的网段。运维开启 IPv6 转发后，须重启节点才开始通告，节点启动后不再重新检查 |
| `reverse_zones_truncated` | 告警，不是网络失败：该网络推算出的反向解析区超过 256 个，超出部分不推算、不应答，`detail` 为未推算的区数，`address`、`peer` 为空串（规范 §15.9.2 第 1 条） |
| `subnets_left_out` | 告警，不是网络失败：边界汇总网段在路由信息字段 5 里放不下，超出部分不通告，`detail` 为 `N advertised prefixes are not sent: route information has no room left for them`，`address`、`peer` 为空串。边界汇总网段的余量是 256 减去本机通告的网段数（`subnets.advertise` 含 `external_bridge.routes`）与本机担任网关或备用网关的全部组的地址段数，备用组即使当前没有接替通告也占位，所以字段 5 不足 256 条时也可能有汇总网段未发送；本机通告的网段与担任网关或备用网关的组合计超过 256 的配置在加载时即被拒，`PUT /v1/mesh` 整份返回 400，`error` 以 `subnets_over_limit: networks[i] (tag): ` 开头 |

#### 握手阶段被拒的记录

`secret_mismatch`、`security_mismatch`、`handshake_refused` 与 `unencrypted_refused` 来自内核对每个网络保存的一条记录：最近一次握手没有完成的原因、对端的底层地址与时间，不含密钥材料。它只用来说明为什么网络一直是「正在加入」，不改变 `network.state`，也不是 `anixops-mesh run` 的退出原因。

- 四个码都只在网络没有邻居时作为 `network.failure` 报告；本机有邻居时网络已经可用，记录写入 stderr 告警（`mesh: warning: network N: refused ADDR: CODE …`，同一来源同一原因 30 秒内最多一条），前三个码不再有别的表现，`unencrypted_refused` 另在受管节点的 `alerts[]` 给出同名告警。
- 在 `unreachable_peers`（所有初始对端都连不上）与被拒记录同时成立时，报告被拒记录；只有连接根本没有建立才报 `unreachable_peers`。`peer_not_native` 的优先级不变（排在 `unreachable_peers` 之后）。
- 清除：任一对端之后完成握手（拨号方收到的应答带全零摘要时不算，要等到收到它的包），或在已建立的连接上收到第一个包，前三个码立即清除（记录是「最近一次尚未解决的拒绝」，所以别的对端正常工作也会清除它；持续配错的对端会在下次尝试时重新写入）；否则保留 10 分钟（对端仍在重试时随每次尝试刷新）。`unencrypted_refused` 保留 60 秒（清除时，告警同时消失）。
- 每个网络只保留最近一条。`anixops-mesh run` 的状态行用 `refused` 字段给出同一内容：`null`，或 `{"code": 码, "address": 对端地址或 null}`；状态行的 `refused` 只是记录，不是失败，不受「没有邻居」限制，也不随 `network.failure` 的取舍变化。

新增取值属于兼容变更。表中不是告警的取值（`network.failure.code`）遇到未知取值按失败处理；告警码（上表标明「告警」的取值，以及 `alerts[].code`）遇到未知取值原样显示其码，不当作网络失败。

## 同一网络内的短名重名（R28 N-7）

嵌入式引擎与独立节点共用同一网络内的短名重名规则。短名 `名.后缀` 优先使用本地区的可应答记录。本地区没有可应答记录且短名合并其他多个地区的记录时，各参与应答的 `names[]` 条目都标 `duplicate: true`。`duplicateNetworks` 只列出参与跨网络合并的其他网络。

## 隧道生命周期（需求 R23）

组网的加入开关与代理的连接开关互相独立，任一开启即建立 VPN。

- **只开组网**：客户端照常下发普通 profile，不需要专门的模式标记。profile 里只有组网出站、没有代理出站时，路由规则只把 `tunnel.routes` 指向组网，其余流量不进隧道（手机上 `includedRoutes` 只放 `tunnel.routes`，桌面只装这些路由）。
- **加入与退出是热操作**：`mesh_save_network`、`mesh_join`、`mesh_leave`、`mesh_remove_network` 都不重启引擎，也不影响代理出站。
- **代理开关不打断组网**：代理连上或断开时，客户端重新下发 profile（增加或去掉代理出站）。只要网络配置没变，组网实例按 `network.id` 保留，会话与成员连接不断；配置变了才重建该网络。
- **路由由引擎给出**：客户端不自己算网段，通告子网是动态的。客户端在组网加入期间读取 `mesh_status`（前台每 2 秒、后台每 10 秒，或在现有状态变化通知到来时）。增量变更使 `tunnel.routesVersion` 递增时，内核在新快照可读后通过现有状态通知通道通知客户端，单独改变搜索域也须通知。客户端读取最新完整快照，在版本变化时重新应用隧道网络设置（路由、DNS 服务器、匹配域及搜索域）；重新应用之间至少间隔 1 秒，间隔内的多次通知可合并为一次，以最新快照为准。
- 组网与代理都关闭时，客户端关闭 VPN。
- **嵌入式引擎的组网引擎**：组网网络由进程内的组网引擎持有（自有线程与运行时），不属于某一份 profile。每份 profile 的引擎运行时在隧道启动后提交其中的组网网络，停止隧道时放手；最后一份放手后组网引擎再保留 5 秒，供下一份 profile 接手（先停旧再起新、先起新再停旧都不打断组网）。用户关闭 VPN 时，客户端在停止隧道前发 `mesh_engine_stop`，组网引擎立即停止（`allow_mesh` 为 `false` 的实例上返回 `unsupported`，见「通道」）；不发时组网会多运行最多 5 秒，期间仍用本机网络与成员通信。组网引擎停止后，`mesh_save_network`、`mesh_leave`、`mesh_set_subnet_route` 的本机状态随之清除，客户端须自己保存，在下次启动后重新下发。引擎按 `tunnel.routes` 自动分流：目的地址落在某个已加入网络的虚拟网段内（网络暂未运行也算，连接在该网络失败，不回落到规则），或落在某个运行中网络当前持有的通告子网内（多网重叠取最长前缀），流量直接交给 profile 中该网络的组网出站，先于 profile 规则，全局与直连模式下同样如此，用户规则也不能把这些地址改走别处，连接列表的 `rule` 为 `MESH`；profile 中没有该网络的组网出站时按规则走。同名网络有多个组网出站时取标识符排序最前的一个；该出站的配置与组网引擎采用的配置不一致（例如草稿 profile）时连接以 `NotConnected` 失败，不回落到规则。只按 IP 目的地址分流：域名目标交给规则（内网域名随组网 DNS 解析为内网地址后再分流；Fake-IP 模式下未经组网 DNS 的域名按规则走，可能经代理发出）。IPv4 映射的 IPv6 地址按其 IPv4 地址查找。以下情况流量按规则走：网络因 `instance_id_changed` 停下（它不以任何身份运行，虚拟网段一并让出，客户端以当前 ID 重新保存后恢复）、网络离开或删除、网络未能启动（例如 `managed` 网络缺少私钥）。网络因配置变化重建时新实例先登记再撤下旧实例，中间不回落。同一进程的多个网络按规范 §15.4 共用一张认领表：各网络启动时登记自己的虚拟网段，其他网络立即看到且不能认领；通告子网同类网络先认领者保留，`managed` 网络优先于 `legacy` 网络并立即收回 `legacy` 网络已认领的重叠子网；每个网络把其他网络登记与认领的内容当作本机网段（状态里该网段为 `route = local`）。本机网卡网段在组网引擎线程上读取：隧道启动和客户端发 `set_network`、`reset_network` 时立即读一次，此后每 30 秒重读，成功读取之前每 5 秒重试；单次最长 10 秒，上一次未结束时跳过本轮；读取失败时保留上一次的结果。读取时排除隧道自身的网卡和回环网卡，并忽略比 /8（IPv4）、/7（IPv6）更宽的地址段（含掩码为空的地址）。隧道自身的网卡按「带有任一组网虚拟地址」识别；物理网卡上若有与组网虚拟地址冲突的地址，整张网卡同样被排除。这是对 §15.4 的有意偏离：快照不提供隧道地址，客户端也不把组网虚拟地址设到隧道网卡上，所以按现有客户端，隧道网卡始终识别不出，它自己的地址段一直算本机网段，与之重叠的通告子网一直为 `route = local`、不分流。受影响的地址段：iOS 与 macOS 隧道的 `198.18.0.1/24`（不在内网白名单内，无实际影响）与 `fd00:4e43::1/64`（与 `fd00:4e43::/64` 重叠的通告子网，含其超网，不分流）；Windows 隧道的 `172.19.0.1/30` 与 `fdfe:dcba:9876::1/126` 同样适用（Windows 读 `GetUnicastIpAddressTable`，网卡以索引区分，状态为已选用或已弃用的地址才算）。这一保守行为已与客户端确认（2026-11-27，#423 审计 N2）：客户端不下发隧道地址，隧道网卡地址段永久算作本机网段，代价只是这些地址段内的通告子网不分流，不会把本机流量劫持进组网。Windows 上另有一路独立的读取（周期与失败处理同上，一方失败不影响另一方）：读取完整路由表（`GetIpForwardTable2`）与网卡表（`GetIfTable2`），去掉隧道自身网卡（同上按组网虚拟地址识别）、回环、默认路由及其拆分（比 /8、/7 更宽）、组播与链路本地目的，得到其他网卡承载的路由：虚拟网卡（点对点、软件适配器或带隧道类型的网卡，如 Tailscale 的 Wintun）的全部路由，以及物理网卡上带网关的路由（物理网卡的本机直连地址网段已由上面的读取覆盖）。这些路由与本机网卡网段同样当作本机网络：与之重叠的通告子网保持 `route = local`、不安装系统路由、不分流，状态中 `localOverlap = false`，并在 `subnet.overlapSource` 给出来源；隧道自身网卡的路由不参与，避免自己装的路由被当成冲突而震荡。嵌入式引擎只安装通告子网的精确前缀，不改默认路由，离开或停止时只撤销自己装的路由（后者由客户端按自己添加过的路由集合执行）。路由表读取失败时保留上一次的结果，首次读取成功之前（或失败时）仅按本机网卡网段判断，不因此阻塞路由安装。不读取网卡的平台（iOS、macOS、Linux、Android、Windows 以外）上本机网段一直未读取，通告子网不进入隧道也不分流，只有虚拟网段分流。延迟测试、体检中的组网出站返回 `unsupported`，不启动、不替换任何网络，组网出站因此不宜放进按公网 URL 测速的分组。只开代理的 profile 提交空列表、不持有组网引擎：未经 `mesh_save_network` 保存的网络随之停止，已保存的网络只在某个运行时持有组网引擎时继续运行（经该运行时发出的 `mesh_save_network` 或 `mesh_join` 即持有）。
- **受管路由交接**。原生隧道发布受管前缀后，内核按原始 IP 目的地址拒绝旧普通连接的后续传输操作。系统或下层传输在发布前已经接受的数据仍可能发送。共享承载上的复用帧尚未写出时只撤销相应子流。已经部分写入的帧可能需要关闭承载连接。守卫同样覆盖代理拦截后按请求重新拨号，以及等待写入系统隧道的数据报。
- **嵌入式引擎的内网域名**（0.3.1 起，规范 §15.9.2 第 8 条第一种入口）：运行配置带 `allow_mesh: true` 的隧道（WireGuard 隧道除外），把发往 53 端口的 UDP 查询先交给组网名单应答，再走 hosts、DNS 规则、Fake-IP 与上游。参与应答的是引擎中所有运行中、内网域名开启（网络配置 `dns.enabled`，或本机覆盖 `mesh_set_dns`）的网络，与 `tunnel.dns.matchDomains` 列出的范围相同，不按 profile 的组网出站过滤；连接仍按 `tunnel.routes` 与规则走。应答范围：后缀下的名字、推算出的反向区内的名字、本地区的单标签主机名；查不到的后缀下名字与反向区内名字返回 NXDOMAIN（单标签主机名在本地区查不到时不属于组网，交给原有解析链，可能外发），读不懂的后缀下或反向区内的查询返回 FORMERR（其他操作码 NOTIMP），都不向网络或上游发出；其他名字交给原有的解析链。
  - **多个网络有同一名字**（需求 R28「返回全部」）：应答合并各网络的全部记录，去重，每种记录类型至多 32 条（超出时 UDP 置 TC）。名单的顺序为 managed 网络在前（与 §15.4 的路由认领一致），其余按网络加入引擎的顺序；这个顺序属于网络本身，网络因配置变化重建、离开后再加入都不变，删除后重新加入排到最后。所有网络都没有记录时，名字在某个网络中存在（NOERROR、无记录）优先于 NXDOMAIN。DNS 应答本身不能标出重名；快照的 `names[]` 标出重名，跨网络的重名（含短名与单标签查询造成的合并）以 `duplicateNetworks` 列出其他网络。内网域名关闭时 `names`、`refusedNames` 为空列表；网络未运行时 `names` 为空，`refusedNames` 只列出配置里跳过的条目。
  - **组网出站的域名目标**：经组网出站连接一个内网域名（例如规则把后缀交给组网节点），地址取自同一名单（同样的合并与顺序），只取该网络可达的地址，从不交给系统解析器；名单中没有该名字时连接失败，后缀下或反向区内的畸形名字（空标签、超过 63 字节的标签）也直接失败。单标签名在本地区名单中查不到时，与其他域名一样交给系统解析器。其他域名照旧经系统解析器解析，结果只取该网络可达的地址。
  - 名单随成员变化（TTL 5 秒）。网络重建时，新实例在旧实例退场前登记已启用的后缀和反向解析范围，保持分流域连续。新名单还未就绪时，内核对这些 UDP 查询在本机回复 SERVFAIL（查询类别不是 IN 或 ANY 时回复 REFUSED）；其他运行中的网络有匹配的记录时照常应答。第一份名单就绪后，当前没有记录的成员名字按原规则应答。关闭内网域名、退出网络、移除网络或启动失败时放掉该范围。裸名仍须有运行中的名单记录才由组网应答。
  - 只在隧道内应答 UDP。经 TCP 发出的 DNS 查询（包括应答置 TC 后客户端改用 TCP 的重试）作为普通 TCP 连接按规则转发，可能经代理发出；名字超过 32 个地址、或没有 EDNS 且应答超过 512 字节时才会置 TC。
  - 对进入隧道的 UDP/53，内网名单的本地应答优先。普通转发以应用原先查询的解析器地址检查受管路由保留范围，原解析器不同的请求不合用同一次待完成查询。查询请求每次推进和普通应答交给系统隧道写入端时都检查该地址。已交给外部系统解析器或传输后台任务的操作无法由查询协程撤回。
  - 上游 DNS 服务器的出站选择不经组网分流：profile 的 `dns.servers` 指向组网地址时，查询按直连、规则或全局模式发出，不走组网（已知限制）。

## 节点程序管理 API

服务器、OpenWrt 等由 Agent 驱动的节点，Agent 经 `anixcore` 现有的本机管理 API 读写组网（字段名与 `anix-agent` 的 `docs/mesh.md`「内核接口」、`anix-control` 的 `agent-contract.md` 一致）：

| 接口 | 内容 | 自哪个内核版本 |
|---|---|---|
| `GET /v1/status` 的 `features` | `mesh`；`mesh_native_protocol_v1`（接受网络的 `native` 节与 `/v1/mesh/native/` 接口，见下「原生协议状态」，内核 1.5）；`mesh_dns`（网络配置接受 `dns` 节）；`mesh_host_groups`（接受 `host_groups` 节，规范 §15.7，内核 0.4；只在 `anixcore` 运维开关 `mesh_host_groups` 开启（内核 0.4.0 起默认开启，配置写 `false` 关闭）时列出；未列出时任一网络带非空 `host_groups` 的 `PUT /v1/mesh` 整份返回 400（`host_groups_disabled`），运行中的网络不变）；`mesh_external_bridge`（接受 `external_bridge` 配置，规范 §15.12，内核 0.4；只在 `anixcore` 运维开关 `mesh_external_bridge` 开启（内核 0.4.0 起默认开启，配置写 `false` 关闭）且试装成功时列出；内核未列出时 Agent 扣下该网络的 `external_bridge` 节，其余配置照常下发，并向面板上报告警 `external_bridge_unsupported`；Linux 上的 Agent 记录过某网络曾在声明该能力的内核上实际作为桥接生效，而当前内核未列出 `mesh_external_bridge` 时，对该网络上报告警 `external_bridge_downgrade_residue`（可能有残留桥接规则）。告警存在期间，Agent 对该网络省略 `externalBridge`（未知），不合成显式 `null`，也不附 `external_bridge_unsupported`；面板不得以任何依据（包括连续两次上报）释放该网络的地址保留。声明该能力的内核运行并完成清理后，或运维手工清除桥接表并删除 Agent 的该项记录后，告警消除。）；`mesh_backbone`（`PUT /v1/mesh` 接受顶层 `backbone` 节，`GET /v1/mesh` 给出顶层 `backbone` 状态，规范 §17.3 与实现附录 B、C，内核 0.4；只在 `anixcore` 运维开关 `mesh_backbone` 开启（内核 0.4.0 起默认开启，配置写 `false` 关闭）时列出；未列出时 Agent 不下发该节，内核收到含非 `null` 的 `backbone` 对象时整份返回 400（`backbone_disabled`））；`mesh_resolver_address`（`dns` 节接受 `resolver_address`，规范 §15.9.2 第 8 条，内核 0.3；未列出时 Agent 或面板省略该字段）；`mesh_native_keys`（按规范 §8.3.1 处理 `network.kind` 与 `native_keys`：准入、清单未就绪时暂缓并报 `native_keys_pending`、拒绝清单外对端并报 `peer_not_native`，并给出 `static_keys` 与 `self.staticKey`）；`mesh_paths`（按规范 §17.2 应用 `routing.paths`：途经点封装、能力查询服务 `MeshPathRpc`、回落与 `paths[]` 状态，接受 `mesh_set_paths`；实现自内核 0.3 起已在，但只在 `anixcore` 运维开关 `mesh_paths` 开启（内核 0.4.0 起默认开启，配置写 `false` 关闭）时列出；未列出时带非空 `routing.paths` 或 `node.waypoint_relay: true` 的 `PUT /v1/mesh` 整份返回 400（`paths_disabled`），运行中的网络不变；独立运行（`anixops-mesh run`）不受该开关约束，按配置文件原样应用，Agent 与面板不向它下发路径，客户端不显示路径编辑；客户端的嵌入式引擎同样不受该开关约束，按自身配置中的 `routing.paths` 原样应用，面板与 Agent 不向它下发路径）。Agent 只向列出 `mesh_native_keys` 的内核下发 `kind = managed` 的网络；内核未列出时不下发该网络，向面板上报告警 `native_keys_unsupported`（`legacy` 网络照常下发）；面板下发的 `kind` 不是 `managed` 或 `legacy` 时不下发该网络，上报告警 `invalid_kind`。所有能力都以 `features` 实际列出为准，不按内核版本号推断 | `mesh`、`mesh_dns`、`mesh_resolver_address`、`mesh_native_keys` 0.3；`mesh_paths` 实现自 0.3 起已在，0.3 与 0.4.0-rc.1 默认关闭，0.4.0 起默认开启（配置写 `false` 才不列出）；其余 0.4 |
| `PUT /v1/mesh` | 每个网络一份 `config_version: 1` 配置，`dns`、`host_groups` 与 `subnets`、`routing` 同级 | 0.3 |
| `GET /v1/mesh` 顶层 `instance_id` | 本设备的实例 ID：1–64 位 ASCII 字母、数字或连字符，首字符必须是字母或数字（`^[0-9A-Za-z][0-9A-Za-z-]{0,63}$`，规范 §1），由内核生成，等于快照的 `self.id`；整台设备一个、各网络共用，与节点静态密钥一起持久保存，只有删除节点数据重新入网才变；网络暂缓或未运行时也给出 | 0.3 |
| `GET /v1/mesh` 顶层 `static_keys` | `[{ "network", "static_key" }]`：本机各网络的安全模式静态公钥，`network` 为该网络配置的 `network.name`，`static_key` 编码同快照的 `self.staticKey`；旧模式网络不列出。Agent 在每个网络实例的状态上报中原样带上 `static_key`，面板只采信 Agent 通道的值来生成 `native_keys`（规范 §8.3.1 第 7 条） | 0.3 |
| `GET /v1/mesh` 的 `networks[].address_acquisition`（内核 0.6，能力 `mesh_auto_address`） | 仅申请自动地址（规范 §15.10.3）且正在运行的网络有该对象：`{ "state": "ready" }` 或 `{ "state": "acquiring", "reason" }`，取值与快照的 `self.addressAcquisition` 相同，`reason` 只在 `acquiring` 时给出；独立节点状态行的 `address_acquisition` 同形。网络尚无状态时为 `acquiring` 与 `initial_sync`；固定地址的网络、暂缓或被拒的网络不给出该字段。同一网络的 `address` 是节点已启用的当前地址（带前缀长度），尚未取得或已撤回时为空串，随冲突改选而变化。该字段与 `PUT /v1/mesh` 接受留空的 `node.address` 只在 `anixcore` 的 `profile-auto-address` 构建（发布构建默认关闭，见 `docs/compat-register.md`）里出现，该构建的 `GET /v1/status` 在 `features` 另列 `mesh_auto_address`；未列出时 `PUT /v1/mesh` 仍拒绝留空的地址。自动地址只在 Linux 上运行，只支持 IPv4。保存的地址在状态目录（`mesh_state_dir`）的 `addr/<网络名摘要>/` 下，权限 0700，不属于网络配置，随该目录一起备份与清除 | 0.6 |
| `GET /v1/mesh` 的 `networks[].failure` | `{ "code", "detail" }` 或 `null`，与该网络快照的 `network.failure` 同值（例如 `native_keys_pending`、`peer_not_native`）；Agent 转为告警上报 | 0.3 |
| `GET /v1/mesh` 的 `networks[].paths` | 与该网络快照的 `paths[]` 同结构，成员标识改用虚拟地址（`{ "id", "target", "via", "state", "unreachable", "reason" }`，0.6 起另有 `bidirectional`、`destinationStates`（其中 `gateway` 和 `unreachable` 用虚拟地址），按配置顺序；未配置路径时为空数组）。当前 HTTP 实现始终给出该字段，关闭时为空数组；Agent 原样转述给面板，内核未列出 `mesh_paths` 时 Agent 下发 `routing.paths = []`，不读取该字段 | 0.5 |
| `GET /v1/mesh` 顶层 `region_requests` | `[{ "id", "network", "region", "reason" }]`，`network` 为该网络配置的 `network.name`，即快照的 `network.id`；每个网络最多一条待处理申请，新申请替换旧的，保留到被删除为止 | 规划 |
| `GET /v1/mesh` 顶层 `alerts` | 可选，节点级告警：元素格式与 `networks[].alerts` 相同（`{ "code", "address", "peer", "detail" }`，与网络无关的告警 `address`、`peer` 为空串），缺省或空数组表示没有。用于与具体网络无关、内核没有运行任何网络时也要让 Agent 看到的状态；目前有 `external_bridge_lock_held` 与 `external_bridge_cleanup_failed`。内核在告警期间把它同时放在顶层 `alerts` 与每个网络的 `alerts` 中；Agent 在任一处看到即按持锁处理（规范 §15.12 第 9 条） | 0.4 |
| `DELETE /v1/mesh/region_requests/{id}` | 删除一条申请；`id` 由内核在记下申请时生成，为 1–64 位 ASCII 字母、数字或连字符，首字符必须是字母或数字（`^[0-9A-Za-z][0-9A-Za-z-]{0,63}$`），不存在时返回 404 | 规划 |

### 节点 HTTP 接口的当前实现

成功的 `GET /v1/mesh` 和 `PUT /v1/mesh` 都返回 [`ManagedStatus`](../../crates/outbound-mesh/src/status.rs)。顶层始终序列化 `instance_id`、`networks`、`static_keys`、`backbone` 和 `region_probe`，只有顶层 `alerts` 为空时省略。当前 anixcore 的 `GET /v1/status` 不声明 `mesh_region_requests`：它是区域迁移规划中的能力名（见[路线 #438](../roadmap-0.5.md)），对应表中规划的 `region_requests` 状态字段和删除路由，当前 HTTP 接口均未提供；Agent 节点的迁区申请由网络管理者在面板发起。`mesh_region_request_state` 与 `mesh_region_probe` 同受运维开关 `mesh_regions` 控制、一起列出：此时节点程序接受各网络配置中的 `region_request`（见 [mesh-module.md](mesh-module.md)），只用来在当前区域网络的申请为 `pending` 时让 `region_probe.suggestion` 为 `null`（附录 D.9.2），不改变网络运行，也不出现在应答中；撤回命令属于客户端控制通道。能力未声明时，Agent 省略该配置，客户端不显示撤回按钮。管理接口的 `networks[].paths` 始终序列化，关闭自定义路径时为空数组。路径记录里的对端、途经点和不可达点使用虚拟地址。

网络状态的 `names` 和 `refusedNames` 在各自为空时省略。`networks[].externalBridge` 有三种形态：状态未知时省略，已知没有桥接时为 `null`，桥接生效时为包含摘要、计数和应用时间的对象。

`external_routes` 配置自内核 0.4 起由组网配置解析接受（嵌入式引擎与节点程序共用），校验见 [`mesh-module.md`](mesh-module.md)。嵌入式引擎的 `mesh_status` 据此给出 `subnets[].kind`、`kind = host_group` 时的 `hostGroup`、`kind = external` 时的 `bridge` 与 `name`，以及 `members[].bridgesExternal`；只改动 `external_routes` 时网络不重建。规则 ③（`summary`）所需的成员角色从配置 `region_info.border_addresses` 得知（规范 §15.6 第 8 条，线上没有边界标志），所需的其他地区虚拟子网从 `region_info.directory` 得知（边界节点通告的、不被其他地区虚拟子网覆盖的网段按 `lan` 给出）；没有 `region_info` 时这类网段按 `lan` 给出，与缺省时客户端的显示相同，`regions` 为空数组。有 `region_info` 时另给出 `self.region`、`members[].role = border`、`subnets[].kind = summary` 与 `subnets[].region`、`regions[]`（`links` 恒为空数组）；只改动 `region_info` 时网络同样不重建。`region_info` 与 `external_routes` 的下发方式相同：由组网配置解析接受，客户端随网络配置注入；嵌入式引擎经 `capabilities.mesh_features`（含 `mesh_region_info`）声明接受；anixcore 的 `GET /v1/status` 不声明 `mesh_region_info`（节点不提供成员快照），Agent 不下发，若仍收到则照常接受、不重建网络。

anixcore 的 `GET /v1/status` 不声明 `mesh_external_routes`：节点不提供成员快照，这一节对节点没有用处，Agent 据此不下发。若仍收到，节点照常接受并随设置保存，不重启网络，也不改变路由、通告与访问控制。能力未声明时，Agent 省略该配置节且不告警，客户端把这些网段显示为 `lan`。

安装组网控制器后，`GET /v1/status` 的 `features` 会声明 `mesh`、`mesh_dns`、`mesh_resolver_address`、`mesh_native_keys` 和 `mesh_address_allocations`，带原生平面的构建另声明 `mesh_native_protocol_v1`。以下 anixcore 运维开关缺省均为 `false`。关闭时省略对应能力名，Agent 据实际声明决定下发内容。

| 运维开关 | `features` 中的能力 | 能力缺失时触发拒绝的 `PUT /v1/mesh` 配置 | `error` 字符串前缀 |
|---|---|---|---|
| `mesh_backbone` | `mesh_backbone` | 顶层非 `null` 的 `backbone`，允许省略或显式 `null` | `backbone_disabled` |
| `mesh_regions` | `mesh_region_probe`、`mesh_region_request_state` | 顶层出现 `region`，或任一网络出现 `region_request`，均包括显式 `null` | `regions_disabled` |
| `mesh_host_groups` | `mesh_host_groups` | 任一网络的 `host_groups` 非空，允许空列表 | `host_groups_disabled` |
| `mesh_paths` | `mesh_paths` | 任一网络的 `routing.paths` 非空或 `node.waypoint_relay: true`，允许空列表及 `false` | `paths_disabled` |
| `mesh_legacy_forwarding` | `mesh_legacy_forwarding_v1` | 顶层非空的 `legacy_forwarding`（`pairs` 非空；省略、`null` 或空计划仍接受，用于撤销授权）；另需本机管理接口认证，见下「`legacy_forwarding`」条 | `legacy_forwarding_disabled` |

内核 0.6 的受管接口在 `mesh_paths` 启用且支持双向配置时，于 `GET /v1/status` 的 `features` 另列 `mesh_path_bidirectional`，不按版本号推断。此能力接受 `routing.paths[].bidirectional` 和 `node.bidirectional_waypoint`，与任何网络当前的授权和途经点能力无关。在支持协商的节点上，能力缺失且请求包含双向配置字段时，`PUT /v1/mesh` 整份返回 HTTP 400（`mesh_path_bidirectional_unsupported`），运行配置保持原状。

面板保留原始期望配置；Agent 在发送前读取能力。能力缺失或未确认时，只允许省略没有行为的默认字段（`bidirectional: false`、`bidirectional_waypoint: {enabled: false, grants: []}`）。若整份期望配置包含启用双向的路径、启用途经点或任何授权条目，Agent 停止该次同步，不发任何部分或替代 `PUT`，保留已应用配置，并以 `mesh_path_bidirectional_unsupported` 回报面板。面板标示待应用及原因，保留期望供有能力后原样重试。能力检查失败不能证明既有授权已经撤销。

另有一种与开关无关的整份拒绝：某个网络的 `subnets.advertise`（含 `external_bridge.routes`，不含等于组地址段的条目）与本机担任网关或备用网关的组数合计超过 256 时，`error` 以 `subnets_over_limit: networks[i] (tag): ` 开头，整份不应用，现有网络保持原状。

这些拒绝均返回 HTTP 400 和含字符串字段 `error` 的 JSON 对象。整份配置不应用，现有网络保持原状，错误不回显密钥。关闭骨干、区域探测时，状态仍分别给出 `backbone: null`、`region_probe: null`。没有安装组网控制器时，`features` 不列出 `mesh`，这两个接口均返回 404。见 [HTTP 实现](../../crates/node-runtime/src/mesh.rs)和[契约测试](../../crates/node-runtime/tests/mesh_api.rs)。

`PUT /v1/mesh` 与 `GET /v1/mesh` 的具体形态（networkcore issue #300，实现见 node-runtime `mesh`、outbound-mesh `status`）：

- 请求体 `{"networks": [网络配置]}`：每项是上面的 `config_version: 1` 配置，另带同级的 `tag`，取值 `mesh-<地区代码>`（地区代码与面板一致：2–16 位小写字母、数字或连字符，字母开头，不以连字符结尾）。边界节点同时加入多个网络，所以是数组（需求 R18、R19），最多 64 项。请求体上限 32 MiB（64 项、每项 4096 个 `native_keys` 约 13 MiB）。
- 整体替换：这组网络取代当前运行的全部网络，未变的网络不中断；`{"networks": []}` 停止全部。请求体中任一对象的字段名重复，或任一项无效（字段缺失或未知、配置校验不过、`tag` 不合规或重复、`network.name` 重复）时返回 400，整个请求体都不应用，与 `/v1/network`、`/v1/egress` 一致。网络启动不了（R12：端口占用、虚拟网卡或路由冲突、同一节点身份已在线）不算请求无效：应答 200，该网络 `running` 为 `false`，带 `start_refused` 告警。
- 应答与 `GET` 相同：`{"instance_id", "alerts", "networks": [...]}`（`alerts` 为可选的节点级告警，见上表），每项依请求顺序给出 `tag`、`running`、`error`（运行时为空串）、`address`（本机虚拟地址带前缀长度，如 `10.150.0.5/16`，没有时为空串）、`forward_secrecy`、`peers[{ "address", "subnets", "via", "hops", "latency_ms", "forward_secrecy" }]`（`via` 为途经的中继虚拟地址，直连为空；`hops` 为链路段数（直连为 1，等于 `via` 的个数加 1，与快照 `members[].hops` 的中转次数相差 1）；成员有 `active` 或 `first_hop_only` 的自定义路径时，`via` 与 `hops` 取自按本机拓扑展开的预计路径，`latency_ms` 仍按默认选路；`latency_ms` 未测到为 `null`，需求 R16）、`failure`（同快照的 `network.failure`：`null` 或 `{ "code", "detail" }`，取值与优先级见上；暂缓的网络 `running` 为 `false`、`failure.code` 为 `native_keys_pending`，**不**发 `start_refused` 告警，Agent 只把 `failure` 转为同码告警上报面板）、`rejected_advertisements`（被拒的子网通告数）、`overlaps`（重叠网段，R16、R17）、`alerts[{ "code", "address", "peer", "detail" }]`。内核给出的 `code`：`address_conflict`、`address_unmanaged`（R29）、`start_refused`（`detail` 写原因）、`resolver_address_conflict`（`dns.resolver_address` 等于本机虚拟地址，不拦截，`address` 为该地址；需求 R28）、`system_routes_truncated`（可路由网段超过系统路由上限，成员按跳数由近到远公平分配，`detail` 为未安装的条数）、`peer_key_changed`（成员路由信息中的公钥与其节点 ID 已绑定的公钥不同，未采用，`detail` 为节点 ID，即「节点公钥变更被拒」）、`rpc_oversize`（超过 4 MiB 的 RPC 未发送，`detail` 为累计次数）、`sync_oversize`（同步超限，网络运行期间各类各自保留最后一次，同一网络可同时带多条：规范 §11.2 经认证直连从邻居收到的路由同步调用 body 超过 8 MiB 被丢弃，`detail` 以 `received:` 开头，写已达到的字节数与该邻居节点 ID（其他服务的超限调用、或包头 `from` 不是该连接认证的邻居时只计数、不告警，以免成员冒用他人 ID 触发告警或干扰建桥前的规模判断）；或 §12.2 连接图截短一半后仍未在第二个 60 秒内送达、与邻居的同步会话被关闭，`detail` 以 `undelivered:` 开头，列出最近一次检查中被关闭的全部邻居节点 ID，并注明也可能由链路或对端应答错误引起，附错误应答累计次数；或节点信息表已满（4095 条，§12.3、§12.4）而拒收新节点、为直连邻居淘汰可达节点，或超过 16 MiB 存储预算而拒收，`detail` 以 `capacity:` 开头，写两类累计次数，此时成员数不会超过上限，不能据此判断规模；或发出的连接图截去了最远的行（§12.4 上限或 §12.2 截半），`detail` 以 `cut:` 开头，写累计次数，被截去的行之后重发。前两种附累计次数。独立运行（`anixops-mesh run`）的状态行同样输出 `sync_oversize` 及上述计数，供建桥前实测旧网规模）；`address`、`peer`（成员实例 ID）不适用时为空串。字段名与面板 `mesh.status` 一致，Agent 把 `tag` 换回地区代码后原样上报。
- 每项另有 `names`、`refusedNames`（需求 R28，能力 `mesh_dns`）：字段与取值同上文快照的 `names[]`、`refusedNames[]`。只在本网络 `dns.enabled` 为 `true` 时给出，列表为空时省略；未运行（等待名单、启动被拒）的网络只给 `refusedNames`，因为它只取决于配置。Agent 原样上报，面板据此显示重名、可能冒名与被跳过的条目。
- `PUT /v1/mesh/subnet_route`：请求体 `{"tag", "cidr", "route"}`，`route` 为 `local` 或 `mesh`，`cidr` 须带前缀长度、不能是 `/0`，按网络地址保存（`192.168.10.7/24` 存为 `192.168.10.0/24`）。保存为该网络的本机覆盖（规范 §15.4），立即交给运行中的网络，网络重启、移出列表再加回都保留，不改网络配置；每个网络最多 256 条 `mesh` 覆盖。成功应答与 `GET` 相同；没有该 `tag` 的网络 404，请求体无效或超出条数 400，保存失败 500（覆盖不变）。与 `PUT /v1/mesh` 依次执行，不并发。
- 边界节点（规范 §15.6、§17.3，需求 R18、R19、R22）的请求体另有与 `networks` 同级的顶层 `backbone` 对象，每台边界节点一份，字段与校验见 `docs/protocols/intranet-mesh-appendix.md` B；其 `region` 必须对应 `networks` 中 `tag` 为 `mesh-<region>` 的网络。省略或为 `null` 表示不是边界节点。字段无效时整个请求体返回 400；链路实现未编入（`backbone_kind_unavailable`）不算无效，骨干不运行，区域网络照常。应答与 `GET` 的顶层同样有 `backbone`（附录 C.1，字段名用下划线），不是边界节点时为 `null`。`members[].link.params` 中的密钥由 Agent 从钥匙串注入，`params` 不出现在任何应答、错误信息和日志中，错误只报字段路径。只在列出 `mesh_backbone` 的内核上下发；未列出该能力的内核（运维开关 `mesh_backbone` 写为 `false`；内核 0.4.0 前默认如此）收到含非 `null` 的 `backbone` 对象时整份返回 400，错误以 `backbone_disabled` 开头，正在运行的网络不变，节点不进入边界模式。
- 区域归属（规范 §15.8，需求 R20、R24，实现附录 D.9，能力 `mesh_region_probe`）：请求体可带与 `networks` 同级的顶层 `region` 对象 `{ "current", "basis", "directory", "responder" }`（`current` 不为 `null` 时必须有 `tag` 为 `mesh-<current>` 的网络；`responder` 只给边界节点）。内核据目录每 6 小时测量各区域并给出迁区建议，边界节点开探测应答器。应答与 `GET` 的顶层有 `region_probe`（附录 D.9.2：`measured_at`、`next_at`、`regions[{region, rtt_ms}]`、`unreachable`、`rejected`、`suggestion`、`responder`），没有目录也没有应答器时为 `null`。该能力只在 `anixcore` 运维开关 `mesh_regions` 开启（内核 0.4.0 起默认开启，配置写 `false` 关闭）时列出；未列出时请求体带 `region`（含 `null`）整份返回 400（`regions_disabled`），运行中的网络不变，`region_probe` 恒为 `null`，Agent 不下发。设备模式（`anixops-mesh device`）默认不声明该能力；`enroll --regions` 之后声明 `mesh_region_probe` 与 `mesh_region_request_state`（不声明 `responder`：设备从不是边界节点，带 `responder` 的 `region` 整份被拒），见 [`mesh-device.md`](../deploy/mesh-device.md)「地区测量」。
- 内核不持久化这些网络：重启后 Agent 重新发送最后一次 `PUT`。内核只在状态目录（`anixcore` 配置的 `mesh_state_dir`，缺省 `/var/lib/anixcore/mesh`，权限 0700）保存本设备的 `instance_id` 与各网络的静态密钥（`keys/` 下按 `network.name` 的摘要命名，0600；配置带 `node.private_key` 时用它）与子网路由覆盖（`overrides/` 下同样命名，0600）。网络移出列表时密钥保留，再次加入仍用同一密钥，面板已列入的 `native_keys` 不失效。状态目录不可用时内核不列 `mesh`。
- 实现（Linux，`apps/mesh-node` 的 `managed`）：每个运行中的网络各有一组监听、一块虚拟网卡（`anixmesh-<n>`，取最小未用编号）和一个驱动。`PUT` 中与上次相同的网络不中断；只有 `native_keys` 变化的运行中网络把新清单交给驱动，不重启：清单外对端的直连与中继会话断开、路由信息删除，其余照常；新清单不再含本机公钥时该网络停下并转为暂缓。启动失败的网络在下一次 `PUT` 时重试。端口占用、网卡占用、无权限分别给出 `failure.code` `port_in_use`、`tun_in_use`、`permission_denied`，其余为 `start_refused`，都带 `start_refused` 告警。
- `mesh_set_paths` 与 `mesh_set_policy` 自内核 0.5 起可用（0.4 及更早返回 `unsupported`），按 `mesh_set_dns` 的方式处理：覆盖（路径列表、选路策略）只保存在运行中的组网引擎里，引擎停止后清除；按网络保存，随网络一起删除（`mesh_remove_network`，或未保存的网络被 profile 撤下），该网络以后再加入时回到网络配置的取值；不作用于其他网络。网络配置本身不变：宿主要让列表或策略在引擎重启后仍在，须同时写进保存的网络配置（`routing.paths`、`routing.policy`）。同一网络用 `mesh_save_network` 再保存时，只有 `routing.paths`、`routing.policy`（及仅供显示的标签）与运行中的设置不同则不重启，新的有效取值即时交给运行中的网络；配置里的 `routing.paths` 与上次不同时，本机路径列表覆盖被新配置值取代，`routing.policy` 与上次不同时，本机策略覆盖被取代；取值未变则覆盖保留。其他设置变化而重启该网络时规则相同，路径列表覆盖另在不再通过新设置的校验时丢弃。没有组网引擎运行或网络不存在返回 `not_found`（不启动引擎）；参数缺失、类型不对或 `policy` 不是 `latency`、`hops` 返回 `invalid_argument`；设备受管网络（`mesh_apply_managed_generation` 管理的）返回 `managed_owner_conflict`。驱动开始运行前设置的取值，驱动启动时即用（读取与订阅在同一把锁下），不会先按旧值运行；managed 网络等待 `native_keys` 期间驱动不处理变化，新取值在驱动开始运行后生效。两条命令受 `capabilities.mesh_commands` 约束：客户端只在该字段存在且列出 `mesh_set_paths` 时显示路径编辑，只在列出 `mesh_set_policy` 时显示选路策略切换；字段不存在（0.4 及更早）时只读展示。客户端对 `network.deviceManaged` 为 `true` 的网络只读展示路径与选路策略（这两条命令对其返回 `managed_owner_conflict`）。嵌入式引擎不受节点程序的 `mesh_paths` 运维开关约束：该开关只决定受管节点的管理接口是否接受 `routing.paths`，设备上的网络配置与 `mesh_set_paths` 始终按规范 §17.2 处理。
- 双向途经点（`mesh_path_bidirectional`，内核 0.6 规格）：`PUT /v1/mesh` 按网络整体替换 `node.bidirectional_waypoint`，省略等同关闭及空名单。全部校验成功后，单独更改此节在运行中热应用，不重启网络；关闭或收窄授权立即撤销不再获准的登记及对应连接映射（规范 §17.2.9）。任何校验失败均整份拒绝。该设置的应答和错误不回显授权名单及其中的成员公钥。受管内核不持久化授权，重启后由管理端重新下发。
- 自定义路径（`mesh_paths`，实现自内核 0.3 起已在，运维开关内核 0.4.0 起默认开启，见上表）：`routing.paths` 随 `PUT /v1/mesh` 下发，`mesh_set_paths` 即用新列表重发 `PUT`。与上次相比只有 `native_keys` 与 `routing.paths` 变化的运行中网络不重启，新路径列表交给驱动立即生效（规范 §17.2.8）；校验失败按 `PUT` 整体返回 400，旧列表保留。0.5 受管节点（anixcore 的 `PUT /v1/mesh`）上，热生效只覆盖 `native_keys`、`dns`、`routing.paths` 与 `host_groups`；`routing.policy` 变化仍会重启该网络（连接重建，配置不丢），只有嵌入式引擎的 `mesh_set_policy` 与 `mesh_save_network` 才热生效。受管节点热更换选路策略规划为 0.5 正式版之后的可选改进（受管侧接收端已有，只需让热分支不再因策略变化而重启并调用 `set_route_policy`）。应答中每个网络多一个 `paths[{ "id", "target", "via", "state", "unreachable", "reason" }]`（0.6 起另有 `bidirectional`、`destinationStates`（其中 `gateway` 和 `unreachable` 用虚拟地址）；字段取值同快照的 `paths[]`；`target` 为 `{"peer": 虚拟地址}` 或 `{"subnet": 网段}`，`via`、`unreachable` 也用虚拟地址；Agent 原样转述，由面板按成员地址换成成员 `id`，同上表 `networks[].paths` 一行），`peers[]` 每项多 `path_state`（`auto`、`custom`、`first_hop_only`、`fallback`，规则同 `members[].pathState`）与 `unreachable`（虚拟地址或 `null`）。
- `legacy_forwarding`（旧网迁移转发，运维开关 `mesh_legacy_forwarding`，缺省关闭；能力 `mesh_legacy_forwarding_v1`）：请求体可带与 `networks` 同级的顶层 `legacy_forwarding` 对象 `{ "version": 1, "pairs": [...] }`，`version` 只接受 1。每个 `pairs[]` 项描述一对（地区网络, 旧网）的桥接转发授权，字段如下，均不允许未知字段：`bridge_id`（`bridge-<正整数>`）；`managed`、`legacy`（各为 `{ "id", "tag" }`，`id` 分别为 `region-<正整数>`、`legacy-<正整数>`，`tag` 为同一请求体 `networks` 中的网络，`managed` 项的网络须显式写 `network.kind = managed` 且 `secure_mode = true`，`legacy` 项的网络须显式写 `network.kind = legacy`，两者 `tag` 不同；同一请求体中网络配置不得有重复键）；`to_managed`（旧网到地区网络方向的授权，`[{ "class", "cidr" }]`，`class` 为 `legacy_virtual` 或 `legacy_subnet`）；`to_legacy`（地区网络到旧网方向的授权，`class` 为 `region` 或 `host_group_supernet`，同一地址族至多一条 `host_group_supernet`）；可省的 `managed_gateways`（面板登记的目的网段与网关，`[{ "kind", "id", "cidr", "key" }]`，`kind` 为 `remote_region`（`id` 为 `region-<正整数>`）或 `host_group`（`id` 为 `group-<正整数>`），`key` 为网关静态公钥的标准 base64，须在该地区网络的 `native_keys` 中）；`digest`（小写十六进制 SHA-256，对上述声明值按规范化顺序计算，内核重算后须一致，不一致则整份拒绝）。`cidr` 均须为规范写法的内网网段，前缀长度不为 0。限制：该节原文不超过 64 KiB，`pairs` 不超过 32 对，`to_managed` 与 `to_legacy` 合计不超过 256 条，`managed_gateways` 合计不超过 256 条。只接受已认证的本机管理接口请求（`anixcore` 的管理接口监听回环地址，且运维开关 `mesh_legacy_forwarding` 开启，仅 Linux）；其他入口带非空计划时整份返回 400。省略、`null` 或 `pairs` 为空表示空计划，空计划撤销已有的转发授权，随整份 `PUT` 一起替换，不依赖能力是否列出。任一项无效时整份返回 400，不应用，现有网络保持原状。`error` 字符串：`legacy_forwarding: authenticated management request required`（非认证的管理请求带非空计划）、`legacy_forwarding_disabled: forwarding is unavailable on this build`（能力未列出；节点程序内部因转发不可用拒绝时末尾为 `on this node`）、`legacy_forwarding: section exceeds 64 KiB`，其余校验失败为 `legacy_forwarding: <规则>`，只写规则，不回显请求中的取值。授权由桥接节点上的 Linux 转发规则落实（`mesh-bridge` 的 nftables 表 `anixops_legacy_forwarding`，状态保存在主机目录 `/run/anixops-mesh-host`）；非 Linux 的 `anixcore` 不列出该能力。`anixcore version` 的 `features` 行在 Linux 上为 `features: config-stdin, mesh-legacy-forwarding-config`（表示该构建接受 `mesh_legacy_forwarding` 配置项），其他平台为 `features: config-stdin`；该行只表示配置项存在，运行时是否启用以 `GET /v1/status` 的 `features` 是否列出 `mesh_legacy_forwarding_v1` 为准。
- `peers[]` 每项取该成员的第一个虚拟地址；`latency_ms` 同 `members[].latencyMs`（直连为链路往返时间，经中继为所选路径各段之和，任何一段未测到为 `null`）；`alerts` 中的 `address_conflict` 为声称本机虚拟地址的成员。`peer` 为已知的成员实例 ID，成员未知或实例 ID 为全零时为空串；`detail` 格式为 `node_id=N`，成员有非空的通告主机名时为 `node_id=N, hostname=<主机名>`，主机名按 Rust `escape_debug` 转义（换行写作 `\n`，引号与反斜杠加反斜杠，不加外层引号）。`foreign_route_overlap` 为与本机上其他组网程序的路由重叠、因而保持 `route = local` 的通告子网（`detail` 为该子网；与本机网卡网段重叠的不报此告警，规范 §15.4）。`address_unmanaged` 针对当前对端明确未分配的 IPv4 地址生成，只查有效的 `address_allocations` 中的 `allocated: false`。告警给出该地址，`peer` 与 `detail` 为空串。证据缺失或过期时省略该告警；地址冲突仍单独报告。
- `secret` 不出现在任何应答、错误信息和日志中：错误信息只指出第几项、哪条规则或哪个字段名，不回显取值。
- 组网控制器未安装时（例如状态目录不可用），`features` 不列 `mesh`，`GET`、`PUT /v1/mesh` 都返回 404。

### Agent 告警码

Agent 自己产生、上报面板的告警（不经内核），与内核给出的 `failure.code`、`alerts[].code` 并列：

| `code` | 含义 |
|---|---|
| `native_keys_unsupported` | 内核 `features` 不含 `mesh_native_keys`：`kind = managed` 的网络不下发（包括内核重启后的重发），`legacy` 网络照常 |
| `invalid_kind` | 面板下发的 `network.kind` 不是 `managed` 或 `legacy`：Agent 扣下该网络，不交给内核 |
| `peer_not_native` | 由内核 `failure.code = peer_not_native` 转来，另带 `peer`（内核给出的 `detail`，被拒对端的节点 ID） |
| `external_bridge_unsupported` | 网络带 `external_bridge`，但内核 `features` 不含 `mesh_external_bridge`：Agent 照常下发该网络，去掉 `external_bridge` 节，并对该网络上报此告警（面板 #647 审计 M-2，anix-agent #203） |
| `paths_unsupported` | 网络配置了 `routing.paths`，但内核 `features` 不含 `mesh_paths`：Agent 对该网络下发 `routing.paths = []`，其余配置照常，并对该网络上报此告警（anix-agent #211） |

`mesh.status` 中每个网络的 `externalBridge` 有三种情况（anix-agent #202 审计 M1、#203）：

- 摘要对象：内核给出的桥接摘要，原样上报。
- `null`：内核明确给出 `null`，表示该网络没有运行桥接，原样上报。
- 不带该键：Agent 不知道内核当前的桥接情况（网络被扣下、下发失败、等待接管、读不到内核、内核应答没有这个键）。缺省**不能**当作「无桥接」。

## 命令

| 命令 | 参数 | 自哪个内核版本 |
|---|---|---|
| `mesh_status` | `network`（可省略，见「快照」） | 0.3 |
| `mesh_join` / `mesh_leave` | `network` | 0.3 |
| `mesh_join`（暂存） | `network`、`staged: true`（仅嵌入式引擎，见「暂存加入」） | 能力集 9 |
| `mesh_confirm` / `mesh_abort` | `generation`（仅嵌入式引擎，见「暂存加入」） | 能力集 9 |
| `mesh_engine_stop` | 无；用户关闭 VPN 时在停止隧道前发送，立即停止组网引擎（仅嵌入式引擎，见「隧道生命周期」）；应答 `{"ok":true,"stopped":布尔}`，`stopped` 为 `false` 表示另一份运行中的 profile 仍持有组网引擎 | 0.3 |
| `mesh_save_network` | `config`：`config_version: 1` 网络配置（见 `mesh-module.md`；密钥由钥匙串注入） | 0.3 |
| `mesh_remove_network` | `network` | 0.3 |
| `mesh_set_dns` | 可省的 `network`、`enabled`、可省的 `suffix`；`network` 省略时作用于本设备全部网络（已有的按网络覆盖一并清除），给出时只作用于该网络，按网络的覆盖优先于全部网络的覆盖。本机覆盖，优先于网络配置的 `dns`，`suffix` 须位于 `internal` 之下且至少两个标签（规范 §15.9.2 第 1 条，见 `mesh-module.md`），不合规时拒绝该次设置。省略 `network` 的覆盖也作用于之后加入的网络；运行中的网络不重启，按新的取值重建名单；快照的 `dnsSuffix`、`dnsEnabled` 给出覆盖后的取值 | 0.3（嵌入式引擎 0.3.1 起） |
| `mesh_set_subnet_route` | `network`、`cidr`、`route`（`local` \| `mesh`）；作为本机覆盖保存，不改网络配置。`mesh` 使与本机网段（或其他组网软件路由）重叠、因而为 `route = local` 的已接受通告子网（与 `cidr` 完全相同的网段）照常路由并装入系统路由；`local` 撤销覆盖。内核入口为节点程序管理 API 的 `PUT /v1/mesh/subnet_route`（见下）；独立运行（`anixops-mesh run`）没有覆盖 | 0.3 |
| `mesh_set_relay` | `network`、`enabled`（布尔）；仅完整节点。作为本机覆盖保存，不改网络配置，不重新加入，运行中的网络即时改变中转生效值并重新发布路由信息（规范 §14.2、§12.3 `avoid_relay_data`），快照的 `self.relay` 给出覆盖后的取值。开启不改变 `node.waypoint_relay`；`node.waypoint_relay` 为 `true` 时关闭返回 `invalid_argument`（须先在网络配置里关闭它）。接入端返回 `invalid_argument`；网络不存在或没有组网引擎返回 `not_found`；设备受管网络返回 `managed_owner_conflict`；`enabled` 缺失或不是布尔返回 `invalid_argument`。内核不持久化：引擎停止、网络删除或网络配置的 `node.relay` 变化即回到配置值，客户端须在每次加入后重新应用自己保存的取值 | 1.4（嵌入式引擎，能力 `mesh_set_relay`） |
| `mesh_set_host_mode` | `network`、`enabled`；仅完整节点 | 0.4 |
| `mesh_advertise` / `mesh_withdraw` | `network`、`cidr`；仅完整节点，须在内网范围内 | 0.4 |
| `mesh_request_region` | `network`、`region`、可省的 `reason`（去掉首尾空白后截到 500 个字符）；由网络管理者批准。内核生成申请 `id`，每个网络只保留最新一条 | 0.4 |
| `mesh_withdraw_region_request` | `network`；撤回本机在该网络的迁区申请：替换未被取走的申请记录为一条 `withdraw: true` 的记录（没有记录时新建一条），由 Agent 取走后转给面板。没有待处理申请时返回 `not_found` | 0.4（能力 `mesh_region_request_state`） |
| `mesh_set_policy` | `network`、`policy`（`latency` \| `hops`，同 `routing.policy`；其他取值返回 `invalid_argument`）。作为本机覆盖保存，不改网络配置；运行中的网络不重启、不断开，清空路由缓存后按新策略重新选路，并重新评估自定义路径；快照的 `network.routingPolicy` 给出覆盖后的取值。只作用于该网络 | 0.5（嵌入式引擎，能力 `mesh_set_policy`） |
| `mesh_set_paths` | `network`、`paths`（与该网络配置的 `routing.paths` 同结构：`[{ "to_peer" \| "to_subnet", "via": [...] }]`；内核 0.6 起每项可带布尔 `bidirectional`，缺省为 `false`）。用整份新列表替换该网络的自定义路径，`[]` 表示没有自定义路径。校验与 `routing.paths` 完全相同（`to_peer` 须为他人的虚拟地址，`to_subnet` 须在内网范围内且不与虚拟网段重叠、不得落在宿主组地址段内且前缀更长，条数、途经点数和重复的限制同配置），不合规返回 `invalid_argument`，旧列表保留。作为本机覆盖保存，不改网络配置；运行中的网络不重启，新列表交给驱动立即生效（规范 §17.2.8；双向流的处置见 §17.2.9），快照的 `paths[]` 随之更新。只作用于该网络 | 0.5（嵌入式引擎，能力 `mesh_set_paths`） |
| `mesh_set_bidirectional_waypoint` | `network`、`bidirectional_waypoint`（同 `node.bidirectional_waypoint`，见 `mesh-module.md`）。整体替换指定网络的授权设置，关闭及空名单用于清除。内核校验失败返回 `invalid_argument` 并保留原设置，设备受管网络返回 `managed_owner_conflict`。拥有本地保存配置的客户端将成功设置写回该网络；写回失败按本机选路修改流程尝试恢复原设置，并报告结果。运行中的网络热应用并立即撤销失去授权的登记与连接映射，恢复原设置也须重新登记和建流。只有声明此命令及 `mesh_path_bidirectional` 时才可调用 | 0.6（嵌入式引擎） |
| `mesh_join_credential` | `credential`：一次性入网凭据 | 0.5 |
| `mesh_managed_generation` | 无；读取设备受管网络的运行时代次，应答 `{"ok":true,"epoch","revision"}`。没有组网引擎时启动引擎。没有可路由的组网隧道时返回 `unsupported`（`detail` 为 `managed generation requires a running routed mesh tunnel`），不启动引擎 | 0.4（无单独能力标志） |
| `mesh_apply_managed_generation` | `epoch`、`owner`、`expected_revision`、`request_id`、可省的 `retire`（缺省 `false`）、`networks`（`[{ "id", "config" }]`）；整份替换设备受管网络，成功应答 `{"ok":true,"revision"}`。校验与错误见 `mesh-module.md`「设备受管网络的运行时代次」。没有可路由的组网隧道时同样返回 `unsupported` | 0.4（无单独能力标志） |

成功返回 `{"ok":true}`，`mesh_status` 返回快照。失败返回 `{"ok":false,"error":{"code","detail"}}`。`code` 为 `unsupported`、`invalid_argument`、`not_found`、`not_allowed`（例如接入节点通告子网）、`engine_unavailable`（嵌入式引擎：组网引擎未运行且无法由该运行时启动，见下）、`managed_owner_conflict`、`managed_revision_conflict`、`resource_exhausted`，或上面的失败原因之一。后三者见下表。

| `code` | 含义 |
|---|---|
| `managed_owner_conflict` | 受管网络的归属冲突：`detail` 为 `a mesh owner or network conflicts with the managed inventory`。`mesh_apply_managed_generation` 的 `owner` 与已有受管清单的归属者不同；清单中的网络与非受管的同名网络重名，或虚拟网段与之重叠；对受管网络再发 `mesh_join`、`mesh_leave`、`mesh_remove_network`、`mesh_save_network` 等，或 profile 提交的网络与受管网络重名、虚拟网段重叠、设备实例 ID 不同 |
| `managed_revision_conflict` | `epoch`、`expected_revision` 与当前代次不符，或同一 `request_id` 的重放内容与已应用的清单不一致，或代次计数溢出：`detail` 为 `the managed inventory epoch, revision or request does not match`。调用方重新读取 `mesh_managed_generation` 后重试 |
| `resource_exhausted` | 受管网络的隧道路由历史已满：`detail` 为 `managed tunnel route history is full`（`mesh_apply_managed_generation` 带路由抓取时） |

嵌入式引擎的补充约定：
- 任一运行时的控制通道都可发 `mesh_*` 命令。没有组网引擎在运行时，`mesh_save_network` 与 `mesh_join` 启动组网引擎，并由收到命令的运行时持有到它停止（只开代理时保存的网络因此继续运行）；已停止的运行时在隧道再次启动前不再持有组网引擎，这两条命令返回 `engine_unavailable`（组网引擎线程无法启动时同样），宿主停止隧道后不应再经它发 `mesh_*` 命令，同一运行时再次启动隧道后恢复；其余命令返回 `not_found`，`mesh_status` 返回空快照 `{"statusVersion":1,"networks":[],"network":null,"self":null,"members":[],"subnets":[],"refusedAdvertisements":0,"tunnel":{"routes":[],"routesVersion":0,"dns":null}}`（带 `network` 参数时返回 `not_found`）。
- `mesh_save_network` 的 `config` 不合规、`kind = managed` 缺 `node.private_key`（`detail` 以 `private_key_required` 开头）、`node.instance_id` 与其他网络不同，都返回 `invalid_argument`，不保存。profile 中组网出站的 `node.instance_id` 彼此不同时该 profile 构建失败（构建只看 profile 本身）；设备的 `node.instance_id` 只与有运行实例的网络比较（启动后报 `port_in_use` 等失败、实例仍在的网络也算）：用户已退出、或因下述原因停下的网络不算，没有 `node.instance_id` 的网络与任何网络都不冲突（只用于 `mesh_save_network`、`mesh_join` 与下面的提交；profile 构建时同一 profile 内有 ID 与无 ID 的组网出站仍视为不同，构建失败），`mesh_join` 一个 `node.instance_id` 与运行中网络不同的网络同样返回 `invalid_argument`。profile 提交后以它的 `node.instance_id` 为准，未列在其中、带有不同 `node.instance_id`、用户未退出的已保存网络停下（保留配置，`state` 为 `not_joined`，`failure.code` 为 `instance_id_changed`，与用户退出区分），以当前值重新 `mesh_save_network`、或之后的 profile 再次使用它的 `node.instance_id` 时自动恢复；profile 中的组网出站都没有 `node.instance_id` 时不停任何已保存网络，没有 `node.instance_id` 的已保存网络也不会因任何 profile 停下。参数不合规（配置校验不过、超出上限、`cidr` 主机位不为零）的命令先返回 `invalid_argument`，不启动组网引擎；已停止的运行时同样如此。
- 宿主把配置编码成 JSON 时不得把 `/` 转义为 `\/`（iOS 用 `JSONSerialization` 的 `.withoutEscapingSlashes`）：带转义的字符串要先解到临时缓冲区，那份私钥、密钥的明文副本不会被清零。同理，`network.secret` 含 `"`、`\` 或控制字符时 JSON 必须转义，也会留下不清零的副本；客户端生成密钥时只用可打印 ASCII 且不含这两个字符，导入的外部网络密钥无法保证。
- 只有承载用户 profile 的运行时会在隧道启动后提交其组网网络；同一进程中为其他用途（如诊断）启动的运行时也会提交，会停掉未保存的网络，其组网出站带 `node.instance_id` 时还会以 `instance_id_changed` 停掉带有其他 ID 的已保存网络，因此不得在同一进程中这样启动。
- 私钥只由运行引擎的进程注入（#408）：引擎无法分辨 `mesh_save_network` 的配置来自哪个进程，网络扩展、VPN 服务收到 App 经进程间通道转来的、带 `node.private_key` 的配置时应拒绝，只用自己专用安全存储中的私钥填入。
- `mesh_set_subnet_route` 的 `cidr` 须为主机位为零的网段。
- `mesh_set_dns` 自 0.3.1 起可用（0.3.0 返回 `unsupported`）。覆盖只保存在运行中的组网引擎里，引擎停止后清除；按网络设置的覆盖随网络一起删除（`mesh_remove_network`，或未保存的网络被 profile 撤下），该网络以后再加入时只继承对全部网络的覆盖。没有组网引擎运行时返回 `not_found`，不启动引擎。managed 网络等待 `native_keys` 期间，驱动不处理 `dns` 的变化，新取值在驱动开始运行后生效（快照的 `dnsEnabled`、`dnsSuffix` 已显示新值）。上表 0.4、0.5 中尚未列入能力的命令（`mesh_set_host_mode`、`mesh_join_credential` 等）与未知的 `mesh_*` 命令返回 `unsupported`。

#### 暂存加入

供须先把系统路由装好、组网才可认领范围的宿主使用。`capabilities.mesh_commands` 列出 `mesh_confirm`、`mesh_abort` 表示支持；不支持的内核对带 `staged` 的 `mesh_join` 返回 `invalid_argument`。不带 `staged`（或 `staged: false`）的 `mesh_join` 与从未暂存过的隧道上的全部应答不变。

- `{"cmd":"mesh_join","network":"office","staged":true}` 要求运行中的路由模式组网隧道，否则返回 `unsupported`。成功应答 `{"ok":true,"candidate":候选或 null}`；`null` 表示该网络没有扩大已确认的范围。
- 候选为 `{"generation":1,"routes":["10.144.0.0/24"],"addresses":[],"dns":{"servers":["198.18.0.2","fd00:4e43::2"],"matchDomains":["mesh.internal"]}}`，字段含义同 `tunnel`，是宿主应装入的完整范围（含已确认部分）；`dns` 可为 `null`。
- 首次暂存加入起，本条原生隧道（含其中的运行时替换）一直处于暂存模式：`mesh_status` 的 `tunnel` 只给出已确认部分，并多一个 `candidate` 字段（候选或 `null`）。对端通告扩大范围同样进入候选；范围缩小直接反映到 `tunnel`。进入暂存模式前 `mesh_status` 已给出的范围视为已确认。
- `{"cmd":"mesh_confirm","generation":1}`：宿主已装好该代次的设置。`{"cmd":"mesh_abort","generation":1}`：放弃该候选，由本候选的暂存加入启动的网络随之退出，已确认范围保留；放弃的部分不再提出，也不再阻断（按规则走），直到下一次 `mesh_join`。两者成功应答 `{"ok":true}`；没有候选返回 `not_found`，代次不是当前候选返回 `stale_candidate`（重新读 `mesh_status`），缺少 `generation` 返回 `invalid_argument`。
- 确认前，经引擎代理或进入隧道、目的地址落在候选范围内的连接被拒绝（连接列表出站为 `mesh-candidate`），不改走普通出站；候选新增的内网域名后缀下的域名目标同样被拒绝。新通告的地址在宿主读到 `mesh_status` 之前就已被拒绝，新域名后缀与已建立的普通连接要到读到之后。隧道内的组网 DNS 仍应答这些名字，查询不外发。
- 限制：从不进入隧道、也不经引擎代理的数据包，内核无法拦截；本接口不能单独封住系统拒绝安装路由时的流量。
- 用户退出或移除网络后，不再有网络路由的范围失去确认，以后重新出现时须再次确认。

## 原生协议状态

列出 `mesh_native_protocol_v1` 的内核，在 `GET /v1/mesh` 与 `mesh_status` 的受管网络项中给出 `native`；没有 `native` 配置的网络省略该键。字段、失败码与样例见 anix-control `docs/design/mesh-regions/agent-contract.md` 第 7 节。

`anixcore` 以 cargo feature `mesh-native`（1.5 起默认开启）构建时列出 `mesh_native_protocol_v1`、接受 `native` 节，并提供 `POST /v1/mesh/native/request`、`PUT /v1/mesh/native/certificate`、`GET`/`PUT /v1/mesh/native/graph`。原生平面支持内网 DNS、`subnets.accept`、`routing.system_routes` 与 `routing.policy`，尚不支持子网通告、宿主组、外部桥接和自定义路径：网络带这些设置时 `native.failure` 为 `feature_unsupported`（`detail` 为 `subnets`、`host_groups`、`external_bridge` 或 `paths`），面板按未就绪处理。节点在 `active` 状态下仍运行原生引擎但不承载这些功能；嵌入式引擎在 `preparing` 时即报告，`active` 时不启动引擎（该网络状态 `failed`、不可达，不回落兼容协议）。跨地区骨干转发同样尚未支持，节点不自行检测，由面板预检拒绝；状态目录读不出时为 `state_unreadable`，两个平面都不启动，只有显式 `off` 恢复兼容协议。

- `state` 是内核的实际状态：`off`、`preparing`、`active`、`failed`、`left`。`off` 表示原生平面已卸载、兼容平面已恢复。
- `failure.code` 与兼容协议的 `network.failure` 分开给出，读取方对未知代码按「其他」处理。
- 不含私钥、令牌、随机数与外网候选地址。
