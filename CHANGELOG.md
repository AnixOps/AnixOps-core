# Changelog

本文件记录项目可审计变更。格式遵循轻量级 `Keep a Changelog` 风格，但所有验证结论以 GitHub Actions 为准。

## Unreleased

本节不直接编辑：未发布的条目以片段文件放在 [`changelog.d/`](changelog.d/README.md)，发布准备时编译进版本小节。

## v0.6.2 - 2026-12-28

缺陷修复补丁版，从维护分支 `release/0.6` 发布。相对 `v0.6.1` 只有下面这一项传输修复，配置、命令行、C ABI 与管理接口不变，可直接替换升级或回退。建议使用 QUIC 传输、经常在丢包链路上传输大流量的用户升级。

### Fixed

- QUIC 传输在丢包后不再因 `too many gaps in stream buffer`（`INTERNAL_ERROR`）关闭连接、中断大流量传输（#787；原因在 quinn-proto 0.11.19 的流重组缓冲，上游问题 quinn-rs/quinn#2955，本版随仓库附带打过补丁的 quinn-proto 0.11.19）。该故障在实验环境中于本项目自有的 QUIC 传输上复现；Hysteria2 与 TUIC 使用同一 quinn-proto，未单独复现。以 git 依赖方式引用本内核的工程须在自己的根 `Cargo.toml` 加同样的 `[patch.crates-io]` 才能获得此修复。

## v0.6.1 - 2026-12-27

安全补丁版，从维护分支 `release/0.6` 发布。相对 `v0.6.0` 只有下列依赖安全修复，配置、命令行、C ABI 与管理接口不变，可直接替换升级或回退。建议所有启用插件脚本的用户升级。

### Security

- 脚本引擎依赖 rquickjs / rquickjs-sys 从 0.13 升级到 0.15（自带的 quickjs-ng 从 0.16.2 升到 0.18.0），修复公告 RUSTSEC-2026-0709（`rquickjs-sys` 低于 0.15.0 的释放后使用漏洞）。受影响的是运行用户导入插件脚本的 QuickJS 引擎，v0.6.0 及更早版本使用受影响的版本。
- 网络包解析依赖 etherparse 从 0.16.1 升级到 0.16.2，修复公告 RUSTSEC-2026-0721（IP 分片重组可能暴露未初始化内存）。内核没有调用该重组接口。

## v0.6.0 - 2026-12-18

内核 0.6 正式版，从维护分支 `release/0.6` 发布，内容与 `v0.6.0-rc.2` 相同（`v0.6.0-rc.1` 的 tag 未通过抓包门禁 F8，没有发布预发布版）。相对 `v0.5.x` 的变化见下列各节。主要内容：双向自定义路径与双向途经点（配置、热更新与撤销见下）、组网路径探测、原生组网协议核心（独立 crate，尚未接入运行时）、自行添加网络的自动虚拟地址（仅限编入 `profile-auto-address` 的功能构建，发布构建默认关闭）、本地代理旁的组网适配器生命周期（尚无宿主启用），以及移除对主机目录外旧式主机锁与活动标记的兼容。

### 从上一个小版本升级

- 若主机曾使用旧式主机锁或活动标记，升级前须停止所有节点及其自动重启。若 `/run` 或 `/var/run` 下仍有 `anixops-mesh-host.lock` 或 `anixops-mesh-bridge-active`，以 root 运行 0.5.x 系列最新正式版（不低于 v0.5.2）的 `anixops-mesh restore-host`，确认成功且两处旧活动标记均已清除后再启动新版。回退到仅使用旧式标记的版本前，先停止 0.6 节点及其自动重启，以 root 运行仍安装的 0.6 `anixops-mesh restore-host`，确认成功后再替换程序并启动旧节点。详见 `docs/manual-intervention.md` 的「旧式主机锁与活动标记清理」。
- 配置：不改任何现有字段，已有的 0.5 配置原样可用。新增两项可选字段，缺省都是关闭，行为不变：`routing.paths[].bidirectional`（布尔，缺省 `false`）与网络配置 `node.bidirectional_waypoint`（`enabled` 缺省 `false`，`grants` 缺省空列表）。开启双向途经点须已满足安全模式、完整节点以及 `node.relay`、`node.waypoint_relay` 两个中转开关的条件。内核 `NodeConfig` 带 `deny_unknown_fields`，0.5 不认识这两个字段，回退到 0.5 前须先删掉。示例（途经点 W 只授权某成员访问通告子网，发起端把该子网配为双向路径）：
  - 升级前（0.5，发起端）：`"routing": {"paths": [{"to_subnet": "198.51.100.0/24", "via": ["203.0.113.2"]}]}`
  - 升级后（0.6，途经点 W 的 `node`）：`"node": {"relay": true, "waypoint_relay": true, "bidirectional_waypoint": {"enabled": true, "grants": [{"member_key": "<成员认证静态公钥>", "to_subnet": "198.51.100.0/24"}]}}`
  - 升级后（0.6，发起端）：`"routing": {"paths": [{"to_subnet": "198.51.100.0/24", "via": ["203.0.113.2"], "bidirectional": true}]}`
  - 途经点或授权不满足时，路径回落到默认选路并在路径状态里报告原因（如 `bidirectional_unsupported`），不会断流。
- 命令行：`anixops-mesh` 与 `anixcore` 的命令、参数与退出码不变。`anixops-mesh run` 的状态行只在编入 `profile-auto-address` 的功能构建里增加 `address_acquisition`，发布构建不出现。`anixops-mesh restore-host` 保持原用法，是上面升级前置步骤使用的命令。
- C ABI：不变。导出函数集合不增不删，`networkcore_ios_feature_set_version()` 仍为 8；新增能力只经 `{"cmd":"capabilities"}` 应答的 `mesh_features`、`mesh_commands` 字段列出，客户端按这两个字段判断而不按版本号推断。示例：支持双向配置时 `mesh_features` 多出 `mesh_path_bidirectional`，`mesh_commands` 多出 `mesh_set_bidirectional_waypoint`。
- 嵌入式引擎控制命令：新增 `mesh_set_relay`（`{"cmd":"mesh_set_relay","network":"<网络>","enabled":false}`，运行中切换为他人中转，不重新加入）与 `mesh_set_bidirectional_waypoint`（`network` 加 `bidirectional_waypoint`，整体替换授权设置，关闭与空名单用于清除）。0.5 的引擎对这两个命令返回 `unsupported`；客户端只在 `mesh_commands` 列出时才显示对应控件。
- 管理接口（`anixcore`）：`GET /v1/status` 的 `features` 在支持双向配置时另列 `mesh_path_bidirectional`；`PUT /v1/mesh` 按网络整体替换 `node.bidirectional_waypoint`（省略等同关闭），单独变更该节时热应用，关闭或收窄授权立即撤销失去授权的登记与连接映射。能力缺失且请求包含双向配置字段时整份返回 HTTP 400（`mesh_path_bidirectional_unsupported`），运行配置保持原状。既有接口的字段与错误码不变。
- 回退到 0.5：先停止 0.6 节点及其自动重启，删掉上述两个新字段，以 0.6 的 `anixops-mesh restore-host` 清理主机状态，再换回 0.5 程序（旧式主机锁与活动标记的处理见本节第一条与 `docs/manual-intervention.md`）。

### Changed

- 内部整理：把 `outbound-mesh` 的 `node.rs`、`driver.rs` 与 `mesh-node` 的 `managed.rs` 按职责拆成子模块（纯搬移，行为与对外接口不变）。
- 增加包隧道单流双向吞吐回归检查，在出站往返时延 170 毫秒下检测上传窗口受限，并覆盖本地接收窗口重新打开的情况。

### Fixed

- Windows TUN 适配器创建后关闭 DHCP 的 netsh 调用失败时，错误信息现在包含 netsh 退出码与输出；适配器尚未就绪的瞬时失败会在 3 秒内重试，成功后回读确认地址为静态。
- TUN 模式下，对用户自行保存的组网成员发出的 ping（ICMP 回显）现在会得到应答；此前只有面板下发的组网成员能应答，保存的组网成员 ping 会超时（TCP 不受影响）。
- Windows TUN 适配器的 IPv4 地址现在只由 netsh 创建；netsh 报“对象已存在”时先删除该地址再重试，不再导致 TUN 开启偶发失败。
- 性能门禁「170 ms 单流吞吐」上传方向不再随机失败：测试用服务端的接收缓冲改为固定 8 MiB，避免新内核接收自动调优在回环突发路径上停滞（门槛 192 KiB/RTT 不变）。
- Windows 上结束一个已退出但仍有句柄的进程时，不再报“拒绝访问”，按进程已不存在处理。
- 用户态 TCP/IP 栈：隧道先关闭的连接在 TIME-WAIT 只保留套接字的 ACK 延迟加 10 ms（原固定 100 ms）。同时占着收发窗口的套接字数等于连接速率乘保留时间，短连接风暴的内存峰值原先随机器速度升高（快 runner 上约 32 MiB，逼近 F8 门槛）；现在只够发出最后的 ACK 就释放。

### Removed

- 内核 0.6 移除了对主机目录外的组网锁与活动标记的兼容。仅使用旧锁的进程与新版在同一主机上运行时无法互斥。

### Mesh

- 只连一个邻居的接入端（如手机）测得映射地址但分不出锥形与对称时，对非对称的成员也尝试打洞，不再因 NAT 类型未知而一直走中继。
- 旧网里的接入端（手机）现在也主动直连成员，不再只在有流量时才尝试：直连总数（含配置的对端）加进行中的尝试，空闲成员最多占 8 条、同时进行的主动尝试最多 2 个，优先接入点（能中转的完整节点）与往返时间短的成员；有流量的成员优先且不受预算限制，预算之外的成员仍经中转。受管网络里的接入端不变，仍只按需直连（规范 §20.2.1 第 8 条）。
- 新增原生组网协议的独立核心 crate 骨架，CI 检查 6000 行代码上限和模块依赖边界。
- 为原生组网协议核心加入固定套件的密码学封装，包括 Noise 密钥派生、ChaCha20-Poly1305、X25519 与 ML-KEM-768。
- `mesh-native-core` 新增 Noise IKhfs 发起方与响应方握手状态机，按原生协议 v1 编解码两条握手消息，绑定网络 ID 并派生双向传输密钥。
- 响应方复用预先计算的 X25519 公钥，先解出对端静态公钥供调用方检查成员身份、连接绑定及节点限速，通过后才执行第二次 DH 并认证载荷。
- 原生组网协议核心新增握手分片与有界重组，校验承载长度、分片覆盖与超时。每个已开槽的后续分片在写入前都须通过准入回调。
- 原生组网核心提供握手对端授权回调，将证书与 Noise 身份交给组网层验证。只有回调接受后才继续握手，拒绝或回调失败时静默丢弃。
- 原生组网核心加入 v1 加密数据报、填充与保活、4096 位重放防护、端点验证和承载 MTU 预算。响应方收到首个有效数据包后才可发送，只有计数器创新高的匹配 AddrPong 才能改变当前端点。
- 原生组网核心新增会话切换、重握手退避、密钥到期清理和保活计时器。响应方晋升新会话时，其他待确认会话在最多 10 秒内确认后可转为备用，会话释放时归还接收索引，每条新握手消息 1 可单独响应一次有效 cookie 挑战。
- 双方竞速选中不同会话时，发起方收到备用会话上的有效非保活数据后切换到该会话，使双方后续发送使用同一会话。
- 原生组网握手新增分片认证、负载下的 cookie 校验、分层握手限速和时间戳防重放。去重缓存按完整十秒窗口为已知对端预留 cookie 回复额度。同一地址上的不同 QUIC 连接各自重组分片，TCP／QUIC 在收到待确认会话的首个有效包后才绑定对端。各平台的握手限额集中配置，组网层通过回调提供来源所属的配额组和成员编号。握手队列、公平调度与反压由共享的 mesh-native-driver 承担，协议核心按阶段给出执行所需的动作。
- 修复 mesh-native 重组池已满时无法返回限速 Cookie 的问题，并让连接绑定与响应方会话从回复释放时起同时到期。
- 原生握手将响应绑定到准入和时间戳提交，丢弃伪造响应后仍可接收真实响应；核心通过宿主随机源生成临时密钥与 cookie 盐，并加强会话索引、重密钥与到期清理。
- 握手首分片按分配前的占用量确定整条消息的 MAC2 要求。负载随后升高时，已获准的握手仍可用原有方式完成。
- 新增原生组网证书验证库，握手授权回调核对证书与已采纳网络图，并将待采纳的吊销和暂停立即用于判定。
- 证书轮换支持单独更换静态密钥或签名密钥。重复握手复用已准入的签名公钥，并按当前时间和网络图重新验证证书与授权。
- 自定义路径新增默认关闭的双向选项，路径快照显示配置方向。双向能力未确认时使用默认选路并报告回落原因。受管节点未声明双向配置能力时，拒绝包含双向字段的整份更新。
- 嵌入式引擎支持双向路径配置和双向途经点授权。途经点默认关闭，快照仅显示开关状态。整表替换授权时，若目标为本机虚拟地址或授权子网与虚拟网段重叠，则拒绝更新并保留原设置。
- 启用自定义路径的受管节点支持双向路径配置和途经点授权热更新。请求含重复字段或校验失败时，整份配置保持原状。本机快照直接从当前已认证会话读取成员静态公钥，避免逐一重复扫描准入名单。驱动停止或失败后不再展示成员公钥。
- 内核新增自行添加网络的自动地址选址、持久化和状态接口，为后续运行时接入提供基础。
- 增加组网路径的实时查询，提供可见跳序、同族组网虚拟地址及已有的链路往返时延，供本机路径探测使用。
- 组网节点可解析并缓存对端声明的双向途经点能力，并加入已认证会话绑定的登记消息和租约处理。双向能力通告与业务转发仍待启用。
- 内核新增自行添加网络的自动地址通告编解码和冲突仲裁，为运行时接入提供接口。
- 定义本地代理组网扩展能力应答，并提供候选配置预检。普通能力查询、旧宿主和临时代理沿用原有行为，桌面组网共存尚未启用。
- 本机 ICMP 探测可通过托管组网或配置内组网测量默认路径上的中继，支持 IPv4 与 IPv6。仅在收到匹配的回显后返回中间跳。
- 收紧双向途经点的登记校验。重复请求返回原登记的剩余有效期，发起方丢弃过期响应，其余重复响应须先续期才可使用。登记响应沿原认证会话返回。途经点应用新授权时清除失去授权的登记。当前版本的双向线上能力仍关闭。
- 双向登记设有每网络每成员及全进程容量上限，登记、续期及撤销共用按认证成员计的速率上限。
- 双向登记拒绝无法核实来源授权的远端子网。末端途经点按通告前缀拒绝定向广播，目的网关按实际局域网接口的前缀再次检查。网关首次成功读取接口后才向局域网交付发往通告子网的包，后续读取失败时沿用最近一次成功结果。
- 内核新增自行添加网络的初始路由快照编解码与同步屏障接口。
- 通告子网的 ICMP 路径探测支持 IPv4 和 IPv6。探测经过网关后按剩余跳数继续转发，并将匹配的下游 ICMP 错误连同实际应答来源返回本机。
- 内核为自行添加网络的初始路由快照接入节点认证直连 RPC，供后续自动地址启用使用。
- 双向途经点授权热更新在返回前撤销失效登记。立即恢复授权也须重新登记。末端途经点复查实际目的、目的节点静态公钥及成员准入，清除变更所影响的登记。双向线上能力仍关闭。
- 托管组网和配置内组网支持 IPv4 与 IPv6 的 UDP 高位端口及初始 TCP SYN 中间跳探测。仅在真实回显通过匹配后返回带原包引用的超时应答。
- 新增双向路径发起端逐目的登记状态表，管理租约、续期、配额和网关变更时的撤销。双向线上能力仍关闭。
- 与邻居的会话号记忆满 4096 个后淘汰最早的一个，不再让该邻居的全部路由同步被拒，长期丢包链路不会因此停摆。
- 路径探测的终点处理：对组网目的地址的 TCP 连接先完成真实的出站握手，再向本机回 SYN-ACK；对端拒绝时回 RST，组网无法到达时回 ICMP 主机不可达，超时不答。重传的 SYN 合并为一次拨号，已建立的连接不受影响。
- 新增双向路径末端途经点的地址转换报文层：解析并改写 TCP、UDP、ICMP Echo 的源或目的地址与端口，修正各层校验和。双向线上能力仍关闭。
- 新增双向路径末端途经点的连接表：按协议超时、成员与全局额度、新连接限速、退役记录保护及回包还原。双向线上能力仍关闭。
- 双向路径末端途经点的转换入口只处理持有有效登记的成员发往其登记目标的包；撤销、过期或授权失效时同步清除映射。双向线上能力仍关闭。
- 新增本地代理旁的组网适配器生命周期（建卡、入站防火墙、路由、分域 DNS 的固定顺序，模式切换与失败回退），路由只限组网范围、不含默认路由，DNS 只解析组网后缀；尚无宿主启用，既有行为不变。
- 内核为自行添加网络接入自动虚拟地址的运行时：留空地址的配置入口（发布版本尚未启用）、按网络和设备持久化选址、初始同步完成前只开放控制面、冲突后撤回并改选。
- 路径探测：真实目的端对 UDP 探测回 ICMP 端口不可达时，映射回对应的 UDP 流并向本机应用返回等价错误（源为原目的地址，引用原数据报），覆盖 Managed 与 Profile 路由的 IPv4 与 IPv6；仅对本机单播来源回复，每个数据报至多一次，记录有数量与时间上界。
- 本地代理旁的组网适配器新增独立于适配器存续的范围阻断（`block_scope` / `unblock_scope`）：失败时先阻断再关闭适配器，仅在防火墙、路由、DNS 全部装好后、全量 TUN 确认接管（`tun_took_over`）或用户停止组网时撤销；阻断无法就位时适配器保持打开，不静默回到空闲；宿主可用 `with_existing_block` 报告上次遗留的阻断。阻断失败报告 `block_failed`。尚无宿主启用，既有行为不变。
- 托管组网和配置内组网支持单向封装路径的途经点取样。匹配本次专用 Probe 的回显后，向本机探测者返回超时应答。
- 组网：环境变量 `ANIXOPS_MESH_DEBUG` 含 `sync`（或 `punch`）时，在标准错误输出路由同步的诊断行 `mesh: debug: sync:`：每个发出的 `SyncRouteInfo` 请求（邻居、会话 ID、`is_initiator`、节点信息数量与前 16 个节点 ID、连接图行数与边数）、收到的应答（会话 ID、错误码）、收到的请求及处理结果（接受或拒绝及原因），以及对某邻居的 `initiates` 翻转；只写 ID、数量与错误码。
- 新增组网路径探测的进程内端到端测试（真实引擎、延迟链路），覆盖直连、中继、途经点三种路径的逐跳应答、UDP 端口不可达映射、TCP 先握手再回 SYN-ACK 及建连耗时对比。
- 组网出站对本网虚拟网段内无人持有的地址立即失败为主机不可达（此前等到连接超时；仅在成员列表稳定后，刚启动或路由同步未收敛时仍按原样等待），路径探测的 TCP SYN 因此得到 ICMP 主机不可达。
- 嵌入式引擎新增 `mesh_set_relay` 命令（`network`、`enabled`）：完整节点运行中即时开关为他人中转，无需重新加入；关闭后成员改走其他中转，开启后恢复。接入端和 `waypoint_relay` 开启时的关闭请求返回 `invalid_argument`，开启不改变 `waypoint_relay`。取值只保存在运行中的引擎里，网络配置的 `node.relay` 变化即取代它；客户端须在每次加入后重新应用。`capabilities.mesh_commands` 列出该命令后才应显示中转开关。
- 组网端到端测试的逐跳往返时间改为取多次探测的最小值，避免一次调度停顿让首跳慢于末跳而误报失败；同时补上自定义路径末跳的真实下限（去程经途经节点、回程经中继）。
- 组网：双向路径的数据面开始落地第一块：类型 40 种类 5、7、8 的线格式与大小上限、超限时的 ICMP 反馈（需要分片、Packet Too Big），以及带用途标签的内层会话加密。尚未接入收发，双向能力位仍关闭，双向路径继续显示回落原因 `bidirectional_unsupported`。
- 独立节点 `anixops-mesh run` 在带 `profile-auto-address` 开关的构建中支持自行添加网络的自动虚拟地址（仅 Linux、IPv4）：地址为空时由内核选址，已保存地址放在配置旁的 `<配置>.addr` 目录，状态行增加 `address_acquisition`。发布构建在互通用例 I22 通过前保持关闭，行为不变。
- 带 `profile-auto-address` 开关的构建中，固定地址的自行添加网络成员也提供初始快照，使选择自动地址的邻居能结束初始同步。邻居报告不支持快照方法本身不再被视为原版兼容证明：原版兼容规则只在调用方另行确认邻居属于互通验证范围时开启，目前没有构建开启它。发布构建行为不变。
- 自动虚拟地址的端到端用例纳入网络命名空间测试，覆盖地址的选取、保存与重启后沿用；仅涉及测试脚本与文档，发布构建行为不变。
- 用例 E27 改为真实检查：初始同步未完成的节点网卡没有地址，引导成员对其候选地址得不到应答。
- 仅限启用自动虚拟地址的功能构建：自动虚拟地址已安装后，邻居对本节点最新信息的应答稍有延迟（高延迟链路）不再导致地址被撤回；只有新邻居、会话重建、冲突或网段失效才重新验证。
- 组网：双向路径的末端途经点数据面接入收发：接收类型 40 种类 5（中间途经点只转发密文），末端解密、核对登记与授权后转换并以普通 Data 送往目的；目的的回包经转换表还原后以种类 7 送回发起方，ICMP 错误按引用还原，回程超过 1360 字节时回送 Packet Too Big；新流容量不足时回种类 8，既有映射继续。已认证撤销或授权整表替换清除登记前，尽力向仍有有效会话的发起方送出代码 1 的种类 8（按路径错误限速，失败只计数）；地址归属与路由变化在处理下一包之前同步重验登记。双向能力位仍关闭，双向路径继续显示回落原因 `bidirectional_unsupported`。
- 组网：双向路径发起端数据面接入节点：登记与撤销客户端、有界流表（全进程 4096、每途经点 256）、类型 40 种类 5 的发送（MSS 调低与超限 ICMP 反馈）、种类 7 的来源校验与交付、种类 8 的容量与授权错误处理。授权或可用性错误、容量错误后至少 30 秒才重新登记或分配新流；ICMP 反馈与路径错误共用全进程每秒 64 个的预算。选路尚未接入，双向路径仍显示回落原因 `bidirectional_unsupported`，能力位仍关闭。
- 组网：双向路径目的暂不可用（种类 8 代码 2）时冻结已建立的流而不再撤销登记：保留登记与映射，至少 30 秒内拒绝新流，丢弃冻结流的包与回包，保持期后登记仍有效才恢复；授权拒绝仍立即撤销。同时补充发起端登记索引、待通知登记超限计数与转换端口范围内无映射的 ICMP 错误丢弃。
- 组网：双向路径的探测与网关取样接入数据面：途经点处理种类 6 Probe 并回显带双向标志的 Echo（状态 0–3，与单向共用限速），发起端按（目的节点，途经点序列）调度预热、周期探测与回切，网关取样（明文种类 9）由发起端构造、末端校验并只测网关。选路尚未调用，能力位仍关闭。
- 组网：双向路径接入选路。路径引擎按实际目的判定双向路径（`to_peer` 按成员，`to_subnet` 按实际通告网关，有效途经点在网关处截短），生效时经发起端数据面发送；登记未完成、被拒绝、不可用或路径层面未生效（等待、回落）的新流按默认选路并固定该流的模式（固定表有界，随流的空闲计时回收），已转换的流在回落期间冻结丢弃而不改为普通数据包，仅容量回落拒绝新流（本地额度耗尽同样报告 `bidirectional_capacity` 并保持 30 秒）；种类 2 路径错误不改变双向路径。状态快照与 `GET /v1/mesh` 给出按网关、状态与原因汇总的 `paths[].destinationStates`，`to_subnet` 路径顶层为 `scoped` 或 `mixed`，被拒绝或处于容量保持期的目的列为 `fallback`，`to_peer` 路径顶层取该成员的登记结果。能力位 `bidirectional` 仍关闭，探测与预热尚未实现，对端不会声明支持双向，双向路径仍显示回落。
- 仅限编入 `profile-auto-address` 的功能构建（发布构建默认关闭，行为不变）：嵌入式引擎接受留空的虚拟地址，由内核自动选址并保存到运行配置 `mesh_state_dir` 给出的私有目录；状态给出 `self.address`、`self.addressAcquisition` 与新增的 `tunnel.addresses`，`routesVersion` 随地址变化，宿主据此在入网后更新网卡地址；`capabilities.mesh_features` 列出 `mesh_auto_address` 供客户端判断。
- 仅限编入 `profile-auto-address` 的功能构建（发布构建默认关闭，行为不变）：`anixcore` 的 `PUT /v1/mesh` 接受留空的 `node.address`，内核为每个网络在 `mesh_state_dir` 的 `addr/` 下建私有保存目录；`GET /v1/mesh` 的网络给出当前 `address`（取得前为空串）与 `address_acquisition`，`GET /v1/status` 的 `features` 列出 `mesh_auto_address`。
- 同一台 `anixcore` 可同时运行多个自动地址网络：占用检查按内核实际装上的网段计，占位地址不再被当成地址（不再误报 `address_in_use`），所选网段与固定地址网络重叠时拒绝启动；所选网段同时通知同进程其他网络的路由声明；启动失败的原因不含本机目录路径。仅限功能构建。
- 停止或重启的嵌入式网络不再保留上一轮装上的地址：`self.address`、`self.addressAcquisition` 与 `tunnel.addresses` 在停止后与重启的第一刻都为空。仅限功能构建。
- 固定子网路径的网关取样保留原目的选出的途经点：网关前有封装途经点时，到网关的 Echo 沿原目的的路由发出，不再因默认路径不同而显示 `*`；补跨区入口边界与 IPv6 路径测试（1.4 T2 收尾）。
- 双向路径：途经点在安全模式、`node.relay`、`node.waypoint_relay` 与 `node.bidirectional_waypoint.enabled` 都开启时声明能力字段 4；路径层面回落时已转换流的回包同样不交付、路径恢复后解冻；`to_peer` 所有者变化时作废旧登记而不绕过固定表。
- 组网双向途经点：到通告子网的登记不再被一律拒绝。能力应答新增字段 5 `external_bridge`（节点装有 `external_bridge` 配置时为真），途经点据最终节点的声明处理：非桥接或没有该服务时按普通子网放行，声明为桥接时拒绝，尚不可知时答不可用并由发起端重试；映射存续期间最终节点变为桥接时撤销登记。装有桥接配置的节点现在即使未开启途经点也应答能力查询。
- 嵌入式引擎组网测试的延迟中转关闭 Nagle（`TCP_NODELAY`），与节点链路一致，消除 macOS 上延迟确认偶发叠加在握手上的计时超限（#750）。仅测试改动，行为不变。

### Release process

- Release tag 的验证（含 dry run）从 0.5 起阻断式核验闭源仓库同一提交的「Mesh backbone end-to-end」RC 验收（P01–P03、repeat=10、release_candidate=true、core_ref 等于候选 SHA、运行 success）；证据运行须来自闭源仓库 `main`（分支、工作流引用及提交为 `main` 祖先）；缺失，或未配置仓库变量 `BACKBONE_REPO` / 密钥 `BACKBONE_READ_TOKEN` 时失败。
- 受控 TLS 会话的脚本测试在交换超过 3 秒未完成时打印 node 脚本进程的状态（CPU 时间、I/O 计数、线程等待原因），用于定位 Windows CI 上偶发的脚本进程卡住；测试判定与超时不变。

## v0.5.3 - 2026-12-11

内核 0.5 的补丁版，从维护分支 `release/0.5` 发布。相对 `v0.5.2` 只含两项修复（`main` 上的 #645 回移为 #646，#648 回移为 #649），不含其他变化；本节合并了 `v0.5.3-rc.1`、`v0.5.3-rc.2` 的发布说明，代码与 `v0.5.3-rc.2` 相同，只改了版本号与发布说明。

验收：正式版的 tag 要求在确切的提交上通过与候选版相同的门禁，且以该提交的运行为准，候选版的运行记录不用于本版验收。（1）`release/0.5` 上 CI 全绿，包括 Core 0.5 升级/回退门禁的四个步骤（`release.yml` 的 `--exact-mesh` 逐一要求）、Linux、macOS、Windows 三个 Rust 测试作业与 CI summary。（2）Mesh end-to-end 手动触发（`workflow_dispatch`，`repeat=10`，`only` 留空）全部场景各十轮成功。（3）Mesh interop、OpenWrt packages 与 Extended checks 工作流在该提交上成功。（4）骨干验收：`core_ref` 为该提交完整 SHA 的「Mesh backbone end-to-end」RC 运行（`release_candidate=true`、`repeat=10`）成功，由 Release tag 的骨干门禁核验（见 `docs/manual-intervention.md`）；候选版的骨干运行不沿用。

### 升级与回退

- 从 0.5.2 升级：不需要改配置、命令行、C ABI 或管理接口，没有新增或改名的配置字段。
- 回退到 0.5.2：直接换回 0.5.2 的程序，不需要改配置；回退后保存的组网成员的 ping 又会超时，NAT 类型未知但已测得映射地址的节点又会一直走中继。

### Fixed

- TUN 模式下，对用户自行保存的组网成员发出的 ping（ICMP 回显）现在会得到应答；此前只有面板下发的组网成员能应答，保存的组网成员 ping 会超时（TCP 不受影响）。

### Mesh

- NAT 类型未知但已测得映射地址的节点（常见于只连一个邻居的手机等接入端）分不出锥形与对称时，对非对称的成员也尝试打洞，不再因 NAT 类型未知而一直走中继。

## v0.5.2 - 2026-12-10

内核 0.5 的补丁版，从维护分支 `release/0.5` 发布；代码与 `v0.5.2-rc.1` 相同，只改了版本号与发布说明，本节即 `v0.5.2-rc.1` 的发布说明定稿。本版是维护分支破例带入的新功能：把 `main` 上的组网直连与打洞（#618、#620）回移到 0.5 稳定线并先发 RC（用户 2026-12-09 08:39 London 决定）。按发布策略补丁版「不收」新功能，本版是用户批准的例外，一次性，不作先例；例外的范围是 #618、#620，以及随它们一起带入、让这些行为可以在现场关闭的开关 `node.p2p`（负责人 2026-12-09 决定，打 tag 前加入，默认值不变），除此之外不含其他变化。默认行为：

- 旧网完整节点主动直连：对路由表里没有直连的成员尝试直连。
- 受管网络与接入端按需直连：只对近 60 秒有流量的成员尝试。
- STUN 不内置第三方服务器：`node.stun` 未配置时只用已连接对端的 UDP 监听端口探测。
- 只做锥形 NAT 打洞，不做对称 NAT 与 TCP 打洞。
- 桌面客户端默认不为其他成员中转（客户端侧行为，由 AnixOps/anixops-net 实现，本仓库不变）。
- 以上直连、打洞与 STUN 应答默认开启（受管网络也是），可用 `node.p2p = false` 在现场关闭，见下文「升级与回退」。

验收：正式版的 tag 要求在确切的提交上通过与候选版相同的门禁，且以该提交的运行为准，`v0.5.2-rc.1` 的运行记录不用于本版验收。（1）`release/0.5` 上 CI 全绿，包括 Core 0.5 升级/回退门禁的四个步骤（`release.yml` 的 `--exact-mesh` 逐一要求）、Linux、macOS、Windows 三个 Rust 测试作业与 CI summary。（2）Mesh end-to-end 手动触发（`workflow_dispatch`，`repeat=10`，`only` 留空）全部场景各十轮成功，包含 E16–E22。（3）Mesh interop、OpenWrt packages 与 Extended checks 工作流在该提交上成功。（4）闭源骨干验收：`core_ref` 为该提交完整 SHA 的「Mesh backbone end-to-end」RC 运行（`release_candidate=true`、`repeat=10`）成功，由 Release tag 的骨干门禁核验（见 `docs/manual-intervention.md`）；`v0.5.2-rc.1` 的骨干运行不沿用。

### 升级与回退

- 从 0.5.1 升级：不需要改配置、命令行或接口；新增的 `node.stun`、`node.p2p` 都是可选项，缺省行为见上。状态 JSON 与 `anixops-mesh` 状态行新增的 `members[].direct`、`self.nat`、状态行 `members` 与 `nat` 是兼容的新增字段；路由信息的 `disable_p2p`、`udp_nat` 会变化：与 0.5.1 节点混跑时，0.5.1 节点仍声明 `disable_p2p`，新节点不会主动直连它们，它们之间仍经中转互通。
- 回退到 0.5.1：先从配置里删掉 `node.stun` 与 `node.p2p`，再换回 0.5.1 的程序。内核 `NodeConfig` 带 `deny_unknown_fields`，0.5.1 不认识这两个字段，带着它们回退会在解析配置时被拒绝：本地配置文件时节点起不来，受管下发时整份下发（所有网络）被拒。没有写过这两个字段的配置可以直接回退。
- 在现场关闭直连与 STUN：在节点配置的 `node` 里写 `"p2p": false`（布尔，缺省 `true`），重启节点或让网络按新设置重建后生效。关闭后该节点不对成员尝试直连，不发也不应答打洞请求，UDP 监听端口不应答 STUN，不测量 NAT，也不把对端当 STUN 服务器，并在路由信息里置 `disable_p2p`，别的新节点因此不会对它直连或打洞；状态里 `members[].direct` 为 `disabled`、原因 `local_disable_p2p`，对端看到的原因是 `peer_disable_p2p`。配置的对端与经中转的收发不受影响，成员之间走中转。要整网关闭，在每个 0.5.2 及以上的节点上写 `"p2p": false`；0.5.1 节点本来就声明 `disable_p2p`，不要给它们下发这个字段，否则整份下发被拒。回退到 0.5.1 前同样要先删掉这个字段。

### Mesh

- 组网：主动直连（规范 §20.2）。完整节点对路由表里没有直连的成员经 `DirectConnectorRpc.GetIpList` 取地址并逐个拨号：旧网完整节点对所有成员尝试，受管网络与接入端只对近 60 秒有流量的成员尝试；候选跳过回环、链路本地、本机地址与组网自己的地址空间，失败后 30 秒起指数退避（上限 10 分钟），同时最多尝试 8 个成员。完整节点且有监听时路由信息不再置 `disable_p2p`，原版节点也会来连；新增服务端 `GetIpList` 与带限速、只发一个包的 `SendUdpHolePunchPacket`。状态新增可选的 `members[].direct`（`state`、`reason`、`failures`），`anixops-mesh` 状态行新增 `members`。STUN 与锥形打洞见下一条。
- 组网：STUN 探测与锥形 NAT 打洞（规范 §20.1、§20.3）。UDP 监听端口应答 STUN Binding（同一来源每秒最多 5 个，畸形与含未知必需属性的请求直接丢弃）；节点用 `node.stun` 与已连接对端的 UDP 监听端口探测映射地址并判断 NAT 类型（开放、锥形、对称），定时与网络变化时重测，结果写入路由信息的 `udp_nat` 与 `GetIpList` 的公网地址；直连的 UDP 候选在 Syn 之前调用 `SendUdpHolePunchPacket`。候选都失败后，至少一方在锥形 NAT 后且双方不都是对称时经 `UdpHolePunchRpc`（方法 1、2；3–5 返回错误 2）打洞，没有监听的节点只在按需窗口内、且只接受该次打洞对端的 Syn。状态新增 `self.nat`、`members[].direct.method` 与原因 `symmetric_nat`、`punch_failed`、`nat_unknown`；配置新增 `node.stun`。对称 NAT 与 TCP 打洞不实现。打洞拨号在第一个 Syn 之前先从同一套接字向对端映射地址发 2 个 HolePunch 包，收到 Sack 前每 200 毫秒重发同一个 Syn（最长 3 秒，规范 §20.3.1 第 7 条），避免 Syn 先于对端的打洞包到达其 NAT 而被丢弃；设置环境变量 `ANIXOPS_MESH_DEBUG=punch` 时在标准错误输出打洞步骤。
- 组网：直连状态的 `reason` 在打洞失败时细分为 `punch_no_socket`、`punch_select_failed`、`punch_cone_failed`（原先都是 `punch_failed`）；`ANIXOPS_MESH_DEBUG=punch` 额外输出直连各步的 RPC 结果、NAT 类型原始值与未应答的 STUN 请求。
- 组网：UDP 监听端口的 STUN 应答接受带 `CHANGE-REQUEST` 的 Binding 请求（规范 §20.1.1）：change-IP、change-port 两位都为 0 时照常应答，并同时带 `XOR-MAPPED-ADDRESS` 与 `MAPPED-ADDRESS`；任一位为 1（我方没有备用地址）、值长度不是 4 或带 `RESPONSE-ADDRESS` 等其他必需属性时仍不应答。
- 组网：修正 `members[].direct.method` 的归因。拨号任务在连接建立后立即报告成功，先于状态轮询看到邻居，成功记录把尝试阶段清掉，导致经打洞或经监听口建立的直连也报 `null`；现在成功记录时按尝试阶段记下 `punch` 或 `listener`，被动接受对端打洞的连接一律为 `punch`。
- 组网：新增配置 `node.p2p`（布尔，缺省 `true`，行为不变），可在现场关闭直连与打洞（规范 §20.1.1 第 7 条、§20.2.1 第 7 条、§20.3.1 第 8 条）。设为 `false` 时本节点不对成员尝试直连、不发也不应答打洞请求（`DirectConnectorRpc`、`UdpHolePunchRpc` 的调用返回 RPC 错误 2）、UDP 监听端口不应答 STUN、不测量 NAT 也不把对端当 STUN 服务器，并在路由信息里置 `disable_p2p`，其他我方节点因此不对它直连或打洞；配置的对端与经中转的收发不受影响。成员状态 `members[].direct` 新增原因 `local_disable_p2p`（本节点关闭），对端看到的是 `peer_disable_p2p`。不认识该字段的旧内核（0.5.1 及更早）会拒收带 `node.p2p` 的配置，回退前先删掉。

## v0.5.1 - 2026-12-09

内核 0.5 的补丁版，从维护分支 `release/0.5` 发布；代码与 `v0.5.1-rc.1` 相同，只改了版本号与发布说明，本节即 `v0.5.1-rc.1` 的发布说明定稿。本版只含修复与组网状态的补充字段，相对 `v0.5.0` 的变化见下列条目，主要是 Windows 桌面客户端纯组网模式的修复（本机网段、系统主机名、ping 组网成员、与其他组网软件共存）。

验收：正式版的 tag 要求在确切的提交上通过与候选版相同的门禁，且以该提交的运行为准，`v0.5.1-rc.1` 的运行记录不用于本版验收。（1）`release/0.5` 上 CI 全绿，包括 Core 0.5 升级/回退门禁的四个步骤（`release.yml` 的 `--exact-mesh` 逐一要求）、Linux、macOS、Windows 三个 Rust 测试作业与 CI summary。（2）Mesh end-to-end 手动触发（`workflow_dispatch`，`repeat=10`，`only` 留空）全部场景各十轮成功。（3）Mesh interop、OpenWrt packages 与 Extended checks 工作流在该提交上成功。

### Mesh

- 组网状态：`members[].transport` 现在给出（直连成员为链路承载 `tcp` 或 `udp`，经中继的成员为 `null`）；经中继成员的 `latencyMs` 改为所选路径各段延迟之和（延迟中心表与本机到第一跳的往返时间），任何一段未测到仍为 `null`；托管接口 `peers[].latency_ms` 同步。不改变选路。
- 修复 Windows 桌面客户端的纯组网模式下成员通告的子网始终不进入隧道：嵌入式引擎现在在 Windows 上读取本机网卡网段（`GetUnicastIpAddressTable`），与其他平台一样排除隧道自身网卡、回环与比 /8（IPv4）、/7（IPv6）更宽的地址段，并随隧道启动、网络变化与每 30 秒的定时读取更新。
- 组网：节点配置未写 `node.hostname` 时，现在读取系统主机名（整个进程只读一次，规整为 DNS 标签：已合法则原样保留，否则替换非法字符、去掉域名部分并截断到 63 字节；读不到或为 `localhost` 时仍为空），路由同步随之带上主机名，兼容的原版对端不再显示空主机名；显式配置的 `hostname` 优先。
- 组网：桌面客户端（嵌入式引擎的 TUN）现在可以 ping 通组网成员。TUN 上发往组网路由内地址的 ICMPv4/ICMPv6 回显请求由该网络的组网协议栈代发，收到应答后向 TUN 写入回显应答，超时则丢弃；发往本节点自己虚拟地址的请求立即应答。出站特性 `TcpOutbound::ping` 与网络实例的 `Instance::ping` 为新增接口；`platform-windows` 的 `WindowsTun::set_extra_addresses` 可把额外的单播地址（如本节点的虚拟地址）配置到 TUN 网卡。
- Windows 桌面客户端的纯组网模式与其他组网软件（Tailscale 等）长期共存：嵌入式引擎在 Windows 上除本机网卡网段外，还读取其他网卡承载的路由（`GetIpForwardTable2`，去掉隧道自身网卡、默认路由及其拆分、组播与链路本地），与这些路由或网卡网段重叠的通告子网保持 `route = local`、不装系统路由；`mesh_status` 的 `subnets[]` 新增 `overlapSource`（`kind`、`interface`、`prefix`），写明冲突来源的网卡名与网段，新增 `engine_embedded::mesh_host::claim_own_interface` 供宿主登记自己的隧道网卡，读取时不把它当作其他程序的路由；`mesh_host::route_conflicts` 供宿主在安装路由前核对，与其他网卡的路由或地址网段重叠的路由不安装。

## v0.5.0 - 2026-12-08

内核 0.5 的正式版，从维护分支 `release/0.5` 发布；代码与 `v0.5.0-rc.1` 相同，只改了版本号与发布说明，本节即 `v0.5.0-rc.1` 的发布说明定稿。0.5 的发布验收范围：自定义路径（运行中替换路径与选路策略）、OpenWrt 软件包与 LuCI（最低支持闪存 32 MiB）、无 Agent 安装器（Linux、macOS、Windows）、受管 `anixcore` 节点从 `v0.4.0` 正式版升级再回退的门禁。OpenWrt 软件包与 LuCI、自定义路径、无 Agent 安装器的功能已随 `v0.4.0` 发布，0.5 完成其发布验收；本版包含 `v0.4.1` 的全部修复。本版相对 `v0.4.1` 的变化：

- 嵌入式组网引擎在运行中替换自定义路径与选路策略，保存网络时路径与策略变化即时生效。
- 发布的 `anixops-mesh` 变小，OpenWrt 最低支持闪存为 32 MiB。
- 无 Agent 安装器重装与升级不再拆除运行中的节点，失败时回滚，暂存目录受保护。

验收：正式版的 tag 要求在确切的提交上通过与候选版相同的门禁，且以该提交的运行为准，`v0.5.0-rc.1` 的运行记录不用于本版验收。（1）`release/0.5` 上 CI 全绿，包括 Core 0.5 升级/回退门禁的四个步骤：`Build static anixops-mesh`、`Verify the published Core 0.4.0 mesh baseline`、`Verify Core 0.5 mesh upgrade and rollback`、`Upload Core 0.5 upgrade and rollback evidence`（`release.yml` 的 `--exact-mesh` 逐一要求），以及 Linux、macOS、Windows 三个 Rust 测试作业与 CI summary。（2）Mesh end-to-end 手动触发（`workflow_dispatch`，`repeat=10`，`only` 留空）全部场景各十轮成功，包含 P11。（3）Mesh interop 工作流成功。

### Security

- Windows 节点与设备安装器不再在用户 `%TEMP%` 中暂存与运行已校验的程序：暂存目录建在 `%ProgramData%\AnixOps\Mesh` 下并先设为只含 SYSTEM 与 Administrators 的访问列表，复制到安装位置后再核对一次程序与 `wintun.dll` 的 SHA-256，`-BinaryFile`、`-WintunFile`、`-Config` 先复制进受保护目录再校验；下载必须终止于 https 地址，跳转到 http 时拒绝。

### Fixed

- 组网节点安装器（Linux、macOS）：macOS 节点安装器在已运行的节点上重新运行不再拆除该节点（先备份并卸载旧守护进程再安装；失败时只回滚本次新执行的接管：运行前接管记录已有未回滚步骤（此前已接管过）则不回滚、保留原接管并在报错中说明；接管退出码 7 时恢复旧文件与服务定义、不启动，并关闭开机自启（Linux `systemctl disable` / OpenRC `rc-update del`；macOS `launchctl disable system/<label>`），避免重启后旧节点与未回滚的接管并存；报错提示按报告完成回滚后重新启用：Linux `systemctl enable --now anixops-mesh` 或 `rc-update add anixops-mesh default && rc-service anixops-mesh start`，macOS `launchctl enable system/<label>` 再 `launchctl bootstrap system <plist>`；正常安装与重装会重新启用）；Linux 节点安装器在服务已运行时重启服务，并核对运行进程的可执行文件与版本确为新程序；macOS 节点 plist 设 `ExitTimeOut` 60（卸载等待放宽到 75 秒）；Linux、macOS 节点与 macOS 设备安装器在覆盖前备份旧程序、配置与服务定义，启动失败时恢复并重启旧服务，仅全新安装失败才删除服务，报错如实说明恢复结果；`previous` 目录已存在（上次未能完全恢复）时拒绝运行且不改动任何东西，需按其内容恢复或加 `--discard-previous`；Linux、macOS 节点卸载在 `restore-host` 与回滚之后删除程序，`--purge` 另删配置与状态；Linux 卸载在停止服务后调用 `restore-host`；macOS 节点的 plist 增加 `Umask` 63，日志预建为 root:admin 0640；macOS 设备安装器的凭据输入被中断时恢复终端回显。CI 在 Linux（systemd）与 macOS（launchd）上真实运行节点安装器，替身实现 `import`、`takeover`、`rollback` 并记录调用，覆盖接管回滚（全新安装回滚一次、已接管机器不回滚）、接管退出码 7（自启已关闭、旧文件已恢复，重装后重新启用）与 `previous` 拒绝用例。
- 组网节点 Windows 安装器（`install-windows.ps1`）可在服务运行时升级：先备份旧程序、`wintun.dll`、配置与接管档案到受保护的 `previous` 目录，再停止并等待服务真正删除后复制；新版本无法启动时放回旧文件、重新注册并启动旧服务，确认运行后才报错，提示语如实说明恢复结果。启动确认改为间隔两秒两次读取服务进程号（须相同且非零）并核对进程映像的 SHA-256 等于所装程序。全新安装失败时删除新服务与本次创建的程序、`wintun.dll`、配置（原已存在的文件放回原样；设备接入状态保留）。`-Uninstall` 同样等待服务删除，并在 `restore-host` 与回滚之后删除程序与 `wintun.dll`，新增 `-Purge` 删除配置与节点状态。
- Windows 节点安装器启动失败时只回滚本次运行实际新做的接管：运行前接管记录没有未回滚的步骤、接管后有步骤才回滚；机器已接管过（重装、再次带 `-ProfileUrl`）时不回滚，提示早先的接管保留。接管回滚本身失败时不再中途退出，继续放回旧版本与旧服务，并在最后的提示里报告回滚未完成（全新安装时保留程序，以便按报告完成 `rollback`）。接管退出码 7 时放回旧文件与服务定义但不启动旧服务（与 Unix 安装器一致），旧服务以手动启动类型登记（不随开机自启，避免重启后与未回滚完的接管并存），提示按报告完成回滚后执行 `Set-Service AnixOpsMesh -StartupType Automatic; Start-Service AnixOpsMesh`。
- Windows 节点与设备安装器发现上一次失败留下的 `previous`/`previous-device` 备份时拒绝运行且不改动任何文件，需先按其内容恢复，或显式加 `-DiscardPrevious` 删除；此前重新运行会先删掉这份唯一的旧版本与旧配置。
- Windows 设备安装器升级时先备份旧程序与 `wintun.dll`，新版本状态管道不应答时恢复旧程序与旧服务并确认应答，全新安装失败时删除本次放下的程序与 `wintun.dll`（接入保留）；等待服务删除后才复制；终端输入的一次性凭据以可清零的字符与字节写入文件，不再经托管字符串。
- 修复转发测试用“绑定后释放”的端口充当拒绝连接的目标，并行测试或转发自身监听可能拿到该端口而偶发失败；改为保持绑定但不监听，直到测试结束。

### Mesh

- 组网：嵌入式引擎支持 `mesh_set_paths` 与 `mesh_set_policy`，不重启、不断开即可替换网络的自定义路径与选路策略（本机覆盖，规则同 `routing.paths`），并新增 `capabilities.mesh_commands`，列出引擎实际运行的全部 `mesh_*` 命令（`mesh_features` 仍只列配置节），客户端只在该字段列出 `mesh_set_paths` / `mesh_set_policy` 时显示对应编辑控件。
- 组网：嵌入式引擎保存网络时，只有 `routing.paths` / `routing.policy` 变化不再重启网络，新取值即时生效；配置里的新取值取代对应的本机覆盖（`mesh_set_paths` / `mesh_set_policy`），取值未变则覆盖保留。`mesh_status` 的 `network` 新增只读 `deviceManaged`，设备受管网络为 `true`，客户端据此只读展示路径与选路策略。
- 测试：新增嵌入式引擎的进程内集成测试，三个引擎在回环上，一条用户态协议栈 TCP 流跨过 `mesh_set_paths`、`mesh_set_policy` 的运行中变更仍不断；`MeshOutbound::from_instance`（`doc(hidden)`）供测试使用，无行为变化。
- 组网：发布的 `anixops-mesh` 去掉符号表并启用全程序链接时优化（单代码生成单元），程序明显变小，便于装进 32 MiB 闪存的路由器（OpenWrt 最低支持闪存由 16 MiB 放宽到 32 MiB）；优化级别与 panic 策略不变，行为不变。

### Release process

- 受管 `anixcore` 升级/回退门禁（#555、#596）：以已发布的 `v0.4.0` 为基线，按发布默认值验证升级与回退并产出证据；演练模式不能作为发布证据。
- 组网 e2e 启用 P11（#607）：在官方 OpenWrt rootfs 容器中安装后入网并通告局域网，不是整机镜像。
- 组网 e2e 新增 P14、P15（#593）：自定义路径与默认选路在受管 `anixcore` 链路上运行。
- 打 tag 前要求同一提交的完整 CI 成功（#541、#584），慢速检查移到合并后层。
- 回归测试覆盖本机关闭外部桥接时的管理请求：添加等待密钥的网络并清空后，节点都不声明桥接能力，且不会调用桥接主机接口。此项不改变运行时行为或默认值。

## v0.4.1 - 2026-12-08

内核 0.4 的第一个补丁版，从维护分支 `release/0.4` 发布；补丁版只含修复，相对 `v0.4.0` 没有新功能，也没有配置或接口的不兼容变更。代码与 `v0.4.1-rc.2` 相同，只改了版本号与发布说明；本节合并 `v0.4.1-rc.1`、`v0.4.1-rc.2` 的发布说明。变化：

- 握手阶段被拒时，`network.failure` 给出具体原因（`secret_mismatch`、`security_mismatch`、`handshake_refused`、`unencrypted_refused`），`detail` 为对端底层地址；其中 `unencrypted_refused` 只在网络没有邻居时作为失败上报，有邻居时在受管节点上降为告警 `networks[].alerts[]`。
- Fake-IP 开启时，引擎自身的域名解析（节点服务器地址、iwan / 组网对端、直连域名）改走 `dns` 配置，不再经过系统解析器，避免桌面端 TUN 把系统 DNS 指向引擎后节点连接回环。
- serde_json 升级到 1.0.157（RUSTSEC-2026-0649）。
- 新增独立的原版节点互通工作流 `mesh-interop`（不是必需检查，不挡合并），不影响内核代码。

升级与回退：无需改配置；回退到 0.4.0 时，客户端遇到不认识的失败码按失败处理，新取值属于兼容变更；回退到 0.4.1 的候选版或 0.4.0 不涉及状态或接口变化。

### 验收结果

- 验收提交：`v0.4.1-rc.2`（`86a3b146c7301aa2d0754ab878841fcf4230418b`）。正式版与它的差异只有版本号与发布说明；`v0.4.1-rc.1` 的运行记录不用于本版验收。
- 该提交在 `release/0.4` 上的 CI 运行 47958307518、Mesh end-to-end 运行 47958307492、Mesh interop 运行 47958307604 均成功；手动触发的「Mesh end-to-end (10 rounds, all scenarios)」运行 47958315660 成功。

### Security

- serde_json 升级到 1.0.157，修复 RUSTSEC-2026-0649：从 `serde_json::Map` 反序列化 `RawValue` 时可能得到不是单个合法 JSON 值的内容（随 `v0.4.1-rc.1` 发布，#591）。

### 引擎

- 开启 Fake-IP 时，引擎自身的域名解析（节点服务器地址、iwan / 组网（mesh）对端、直连域名）改为通过 dns 配置同时查询 A 与 AAAA、经直连受保护套接字取得全部地址，不再经过系统解析器；解析结果落在 Fake-IP 地址段内的地址逐个丢弃，没有真实地址时才拒绝，避免桌面端 TUN 把系统 DNS 指向引擎后节点连接回环。仍走系统解析器的路径：WireGuard 端点、无 dns 配置的 SystemResolver、dns 中的系统上游；以域名配置的 DoH/DoT 上游在 Fake-IP 下会明确报错而非回环，请改用 IP 地址。

### Mesh

- 组网：握手阶段被拒不再沉默。加密模式不一致、网络名或密钥不一致、对端没有完成握手就关闭连接，节点现在为每个网络记录最近一次的原因与对端底层地址（不含密钥材料）：`GET /v1/mesh` 与嵌入式引擎 `mesh_status` 的 `network.failure.code` 给出 `security_mismatch`、`secret_mismatch`、新增的 `handshake_refused`（拨号方只看到对端直接关闭连接，无法区分模式不一致与其他原因时的最具体取值，第一次被拒后立即给出，不再等 30 秒的 `unreachable_peers`）与 `unencrypted_refused`，`detail` 为对端地址；网络没有邻居时优先于 `unreachable_peers`，对端之后完成握手并收发包即清除。`anixops-mesh run` 的状态行新增 `refused` 字段，stderr 写限频告警（`mesh: warning: network N: refused ADDR: CODE: …`，同一来源同一原因 30 秒一条）。客户端遇到未知的失败码按失败处理，新取值属于兼容变更。
- 组网：有邻居、网络正常时，`unencrypted_refused` 不再作为 `network.failure` 上报，客户端不会再把已加入且在工作的网络显示成「已拒绝加入」。该码现在与其他被拒原因一致，只在网络没有邻居时进入 `network.failure`；有邻居时，受管节点在 `networks[].alerts[]` 给出同名告警 `unencrypted_refused`（`detail` 为对端地址），嵌入式引擎只写 stderr 告警。`anixops-mesh run` 状态行的 `refused` 仍是记录，不受影响。

## v0.4.0 - 2026-12-06

内核 0.4 正式版，从维护分支 `release/0.4` 发布，随客户端 1.2.0 发布。代码与 `v0.4.0-rc.3` 相同，只改了版本号与发布说明；本节合并 `v0.4.0-rc.1`、`v0.4.0-rc.2`、`v0.4.0-rc.3` 的发布说明。0.4 的范围：区域、边界节点、区域间骨干、宿主组、地址分配、大陆中继、自定义路径与外部网络桥接。兼容性承诺见 [docs/compatibility-surface.md](docs/compatibility-surface.md)。

### 验收结果

- 验收提交：`v0.4.0-rc.3`（`26b61543d9d66a76ea8c082bb3009320ad0607b0`）。正式版与它的差异只有版本号与发布说明；rc.1、rc.2 的运行记录不用于本版验收。
- 升级与回退演练：`release/0.4` 分支 CI 运行 47612240750，回执 `mesh-upgrade-rollback-47612240750-1`：v0.3.0 → 0.4.0-rc.3 → 回退，每个阶段双向组网均通。
- 公开「Mesh end-to-end」`repeat=10`：运行 47612248025，10 轮通过。
- 闭源「Mesh backbone end-to-end」固定到 rc.3 提交，`repeat=10`：运行 47613878956，P01、P02、P03 各 10/10 通过。
- `v0.4.0-rc.3` 标签：Release tag 工作流运行 47618937529 创建；标签上的 CI 运行 47618966235、Mesh end-to-end 运行 47618968754、Release 运行 47618971128 均成功。
- 受管组网的五项开关（`mesh_regions`、`mesh_host_groups`、`mesh_backbone`、`mesh_external_bridge`、`mesh_paths`）在本版默认开启，以上验收均在默认值下进行。

### 从上一个小版本升级

- 默认值变化：`anixcore` 配置里 `mesh_regions`、`mesh_host_groups`、`mesh_backbone`、`mesh_external_bridge`、`mesh_paths` 五个字段（v0.3.0 起已存在）省略时的默认值由 `false` 改为 `true`。从 0.3.x 或 0.4.0-rc.1 升级且配置没有写这些字段的节点，升级后声明对应能力；不想要的写 `"…": false` 逐项关闭。旧网转发（`mesh_legacy_forwarding`）与 `node.waypoint_relay` 不变，仍须显式开启。
- 升级后，Agent 与面板此前因节点未声明能力而扣下的 `region`、`backbone`、`routing.paths`、`host_groups`、`external_bridge` 配置段，会在节点声明能力后自动下发并生效，不需要运维再操作；升级前先在面板里核对这些配置段，不想生效的先撤下，或在节点配置里把对应开关写成 `false`。
- 同一主机上运行 `anixops-mesh run` 子网路由或多个节点程序时，不必为此写 `"mesh_external_bridge": false`：节点只在装入带 `external_bridge` 的网络时才取主机锁，没有桥接时不持有；子网路由先运行、`anixcore` 后启动或升级重启时，路由持锁并保留的活动标记属于它，`anixcore` 不清理、不等待、不告警，照常声明能力。同一主机上两个节点程序都要装桥接时，后到者的桥接网络会被拒绝（`external_bridge_lock_held`），其余网络不受影响。
- 回退：v0.3.0 起内核的配置已认识这五个字段，回退到 0.3.x 或 0.4.0-rc.1 不会因字段而拒绝配置；风险是能力消失（旧版省略即关闭）：面板已下发的这类配置段，在旧版上会整份返回 400（`*_disabled`），既有网络保持原状。回退前先由 Agent 或面板撤下这些配置段，或在回退时的配置里显式写 `true`；先正常停止 0.4.0 节点，让它清理外部桥接的规则与活动标记，异常退出后先用 0.4 的 `restore-host` 清理再启动旧版本。回退演练见工作流 `Mesh end-to-end` 的 `anixcore-upgrade-rollback.py`（0.3.0、0.4.0-rc.1 → 本版本 → 回退）。
- 自定义路径（`mesh_paths`）在本版默认可用，P07、P08 在本版验收，结果以候选提交的实验床运行为准。回退到 0.3 时，除了清理主机规则，还要注意 0.4.0 默认开启的能力在 0.3 上不存在。
- 嵌入式组网默认关闭（省略 `allow_mesh` 等同于 `"allow_mesh": false`），客户端按运行实例的 `capabilities.mesh` 判断组网是否可用。Apple C 接口保留 ABI 1 和配置 schema 1。能力集 8 提供同一次原生隧道内的运行实例替换接口，客户端随正式内核 pin 更新握手。
- Agent 读取 `GET /v1/status` 的能力列表，再下发区域、迁区、宿主组、骨干或外部桥接配置，请求字段与拒绝行为见[组网状态接口](docs/architecture/mesh-status.md#节点-http-接口的当前实现)。启用区域或骨干前，核对节点构建、区域目录、边界节点和链路；Linux 完整节点升级和回退前，按[运维说明](docs/manual-intervention.md)核对主机锁、旧活动标记和转发状态。

### 回退到 0.3

- 升级前备份现有运行配置和状态目录。回退时停止 0.4 节点，以原版本和升级前的备份启动，再确认 Agent 下发的配置受旧版本支持；回退到 0.3.x 时五项开关的处理见上文「从上一个小版本升级」。
- Linux 主机使用外部网络桥接或子网转发时，停止 0.4 节点并确认主机规则已撤销。异常退出后，先按运维说明用 0.4 的 `restore-host` 清理，再启动旧版本。
- 回退演练由工作流 `Mesh end-to-end` 的 `anixcore-upgrade-rollback.py` 覆盖，已对 rc.3 提交通过（见「验收结果」）。

### 验收范围

- P01–P03 由私有骨干实验床验证区域分区、跨区域绕行与回切；P04 宿主组、P07、P08 自定义路径、P09 外部桥接、P10 内网解析及 E14 旧网迁移授权与撤回由公开组网实验床验证。各项结论以对应提交的 Actions 运行记录为准。
- P05 旧网双模式互通和 P06 旧网经桥接迁移的兼容对端测试夹具及执行记录仍待补充，P11 OpenWrt 镜像入网随 0.5 验收，对应功能不计入本版验收。OpenWrt 的 ARMv5 和 MIPS 构建暂缓。
- 自定义路径（`mesh_paths`）在本版默认可用；OpenWrt 软件包及 LuCI、无 Agent 安装器的发布验收在 0.5 进行。
- 嵌入式隧道的 TCP DNS 及 UDP 截断后的 TCP 重试仍走常规转发。原生客户端迁区操作还需运行实例声明申请能力，并接入受管设备的认证请求链路。

### 正式版发布后的可选自测

- 确认桥接节点同时加入外部组网和我方组网。
- 在面板中仅授权指定成员或宿主组。
- 手机只开启我方客户端，确认可以访问外部组网中的目标服务。
- 确认未授权成员访问被拒。
- 确认外部组网看不到我方组网网段。
- 确认未导入默认路由。

### Security

- tokio 升级到 1.53.3，修复 RUSTSEC-2026-0386；组网节点的 TUN 设备随之改用 tokio 新的文件描述符注册接口，行为不变。
- 组网、VLESS 入站与出站、TLS 外观模块改用 x25519-dalek 3（curve25519-dalek 5），不再经自有代码引入受 RUSTSEC-2026-0620 影响的 curve25519-dalek 4；X25519 计算结果不变。WireGuard 协议模块的依赖链仍使用 x25519-dalek 2，对应的审计忽略项保留。
- 用户态 TCP/IP 协议栈升级到 smoltcp 0.13.1，使用修复了 RustSec 内存安全与并发问题的 heapless 0.9.4。保留原有的 IPv4 与 IPv6 ICMP 回显行为。

### Fixed

- 防止 SOCKS 上游应答稍慢时，原生 HTTP CONNECT 隧道提前断开。
- 修复多个测试用“绑定后释放”的端口充当拒绝连接的目标，并行测试可能抢到该端口而偶发失败；改为保持绑定但不监听，直到测试结束。
- 受管组网的主机锁按使用者计数，不再让子网路由器把锁与活动标记留到进程退出（Core #559，Mesh e2e 升级回滚演练暴露）：带 `external_bridge` 的网络同时会启动 Linux 子网路由器，原先桥接网络被删除后路由器仍占着锁与标记，另一个节点程序的桥接一直被拒绝。现在最后一个使用者（带桥接的网络、运行中的子网路由器）结束后，进程清理桥接表与标记并释放锁，之后的桥接或路由器重新取锁并先清理；路由器仍在运行时锁与标记保留。
- Windows TUN 适配器现在先把 IPv4 地址设为静态（关闭 DHCP 与 169.254 自动配置）、清除 169.254/16 地址并确认地址为 Preferred 后才安装捕获路由，修复偶发的流量从 169.254 地址发出。

### Mesh

- 内核 0.4.0 正式版把受管组网的五项开关 `mesh_regions`、`mesh_host_groups`、`mesh_backbone`、`mesh_external_bridge`、`mesh_paths` 全部改为默认开启（2026-12-04 维护者决定；0.3 与 0.4.0-rc.1 默认关闭）。`anixcore` 配置省略这些字段时声明对应能力并接受对应配置段，写 `false` 可逐项关闭，关闭时的拒绝行为（`*_disabled`）不变。开启只表示能力可用：没有区域、骨干、宿主组、`routing.paths` 或 `external_bridge` 配置段时不启动任何东西，旧网转发（`mesh_legacy_forwarding`）与 `node.waypoint_relay` 仍须显式开启。
- 外部桥接默认开启时不再因此占用主机锁（Core #559 审计 H-1、H-2）：Linux 上 `anixcore` 启动只做一次 nftables 探测（不取锁）并检查主机目录，成功才声明 `mesh_external_bridge`；主机锁只在 `PUT /v1/mesh` 装入至少一个带 `external_bridge` 的网络时才取，没有网络带桥接时释放，退出时也释放，启动从不为取锁等待：有残留标记时只试一次锁，取到才清理（崩溃残留）；锁被另一个活着的进程占着时，标记归持锁者（同宿主的 `anixops-mesh run` 子网路由运行期间一直持锁并保留标记），不清理、不告警、不等待，照常探测并声明能力。装入时锁被另一进程短暂占着（启动清理、刚启动的子网通告）会先等约 1 秒再拒绝，不依赖 Agent 重推。锁仍被占着时，只有带 `external_bridge` 的网络被拒绝并带 `external_bridge_lock_held`，其余网络与节点级状态不带该告警，不装桥接规则；非 root 或主机目录不存在时不声明能力，只有带 `external_bridge` 的网络带 `external_bridge_lock_held`（没有桥接的网络与顶层不带）；没有 `nft` 的主机启动时只打印一行说明。同宿主的 `anixops-mesh run` 子网路由和第二个节点程序因此不受默认值影响：它们先于或后于 `anixcore` 启动都一样，`anixcore` 启动不阻塞、不告警，能力照常声明。放开锁时的清理失败会给出 `external_bridge_cleanup_failed`，并保留锁与标记等待重试（复审 N-3）；本进程因桥接持锁后，此前被拒的子网路由可以再装（N-4）；管理接口请求超时取消的 `PUT` 不再让锁滞留（N-2）。
- 自定义路径的首跳策略（`first_hop_only`（b））只会选用会中转的直连邻居：路径探测与能力查询无法区分“不中转”与“不认识该服务”（`relay: false` 的完整节点或没有自己路径的接入节点回 Error 3），现在改按邻居路由信息中的 `avoid_relay_data` 判断。`via[0]` 是不中转的直连邻居时路径回落为 `fallback`（`not_relay`），并指明该节点，流量走默认选路，不再被静默丢弃（审计 R8 M-1）。
- 组网：走自定义路径的成员不再显示直连链路的延迟（只有显示为直连的成员给出 `latencyMs`）；状态刷新时自定义路径的预计路线一次算完，每个起点的路由只计算一次。
- 外部网络桥接：桥接表名单读不出时活动标记记下 `lost` 并持续告警，需运维清除残留连接后手工删除标记；规范更正主机锁为重试约 2 秒；外部路由显示名不能只由不可见字符组成（#460 复审 L-B、L-C、N-2）。
- 组网保活：节点收到自己 Ping 的回显（Pong 保持原包头，to 为对端）时不再当作中继包转发，此前保活只在双方 seq 碰巧一致时成立，seq 错开后连接会在约 10 秒后以超时关闭，不中继的节点收不到任何应答；保活延迟随之恢复为真实往返时间。已建立的连接关闭时在 stderr 输出 warning 及原因。
- Linux 路由对宿主组地址段只转发、不做地址转换（需求 R21，规范 §15.7 第 3 条）：路由表的 `forward` 链仍放行全部承载网段（`routes_*`），`postrouting` 的 masquerade 只针对普通通告子网（新增 `nat_*` 集合），组地址段不再被源地址转换；连接跟踪清理按 `nat_*` 选择带转换标记的条目，崩溃清理与活动标记不变。
- 宿主组网关在 macOS 上只转发、不再对组地址段做源地址转换（需求 R21，审计 L-6）：pf `nat` 规则只含普通通告子网，没有普通子网需要转换时只改转发开关，不要求 pf 的 `com.apple` 锚点，也不启用 pf、不取令牌；Windows 节点无法在不转换地址的前提下承载组地址段（WinNAT 不能排除目的地），让出全部组地址段并告警 `advertise_withdrawn`（每段只告警一次），该组须有另一平台的网关承载，普通子网行为不变；只担任组地址段、没有监听端口的 Windows 节点不改主机、不长期持主机锁：每个进程只做一次遗留改动回收（转发记录、防火墙规则、地址转换对象，不依赖转发记录是否存在，成功或失败都只试一次），只在回收期间持主机锁，随后释放并不带锁运行。macOS 与 Windows 受管网络的主机侧告警随 `host_groups` 的变化更新，已删除的组地址段不再出现在状态中（复审 F-L2）。
- 无 Agent 设备地区测量的后续修正（#451 审计 L-1、L-3、L-5，#467 复核 L-1、L-2、N-1、N-2）：接入测量到 60 秒总时限时不再丢弃全部结果，已测完的边界节点照常计入（`outbound_mesh::region::round::measure_within`，新增 `RoundResult.skipped`、`timed_out`，记录 `measure_partial`）；一轮至多探测 384 个边界节点（`MAX_PROBE_TARGETS`，按地区轮流取、次序固定），并在选目标时再次排除广播、组播、未指定地址；非 `region-request` 的子命令带 `--region`、`--reason`、`--withdraw` 时以退出码 2 拒绝；补测试：地区被拒时不应用任何网络、传输错误与超时的降级、关闭地区测量时不发目录请求；`mesh-status.md` 改正设备模式的能力声明，`mesh-device.md` 改为五个命令。
- 无 Agent 设备（Linux）：状态目录归非 root 用户时，root 启动的 `device`、`enroll`、`device-status`、`subnet-request`、`region-request` 先切换为该用户再打开状态目录（`setgroups(0)`、`setgid`、`setuid`，`PR_SET_NO_NEW_PRIVS`，切换后自检，任何一步失败即退出），`device` 只保留 `CAP_NET_ADMIN`（bounding 集一并收窄），其余子命令不保留能力；状态目录归 root 或不存在时行为不变；`enroll --token-file` 在切换前读入。`capabilities` 增加 `identity_switch` 与命令 `device-config`。新子命令 `device-config --state-dir DIR` 切换后经目录描述符读取 `config.json`（不跟随链接、只读普通文件、至多 1 MiB，以非阻塞方式打开，命名管道不再使读取挂住），只打印防火墙需要的 `role`、`listen`（`transport`、`port`）与 `subnets.advertise`。状态套接字交给 `anixops-mesh` 组时被系统拒绝（`EPERM`）改为保持进程自己的组、权限 0600。见 `docs/deploy/mesh-device.md`「运行身份」。
- 骨干链路探测在定时器略早触发时仍保持每秒一次：此前距上次实际发送不足 1 秒（如 0.998 秒）的触发被跳过，实际间隔趋近 1.5–2 秒，30 个探测的窗口跨度约 45 秒，抖动要在恢复后 43–50 秒才清除，回切超过 72 秒上限。现按每秒一次的节拍推算发送时刻，早到不超过 250 毫秒照常发送，晚到或停顿后只补发一个，平均速率不超过每秒一个（规格 §17.3.4、附录 A.4）。
- Linux 受管网络接入主机改动（需求 R10）：通告子网的完整节点在 `anixcore` 管理的网络里也装 nftables 路由表并开启 IPv4 转发（与 `anixops-mesh run` 同一套规则），同一进程的网络共用桥接用的主机锁、活动标记与转发开关，停止网络只删自己的表，进程退出时在持锁且标记存在时清理并写回转发原值；第一个需要路由器的网络才取主机锁（取不到时该进程直到重启都不做路由，不通告子网并告警 `subnet_router_lock_held`），不影响 `mesh_external_bridge` 能力是否列出。活动标记在路由器与桥接安装前都改为合并写入（记录 `ip_forward` 原值为 0 的标志只增不减，标记的读改写在进程内串行）；最后一个持有者把转发写回 0 后清除该标志，运维之后自己打开转发时，退出或崩溃清理不会再把它改回 0；启动清理失败后路由器清理成功时告警 `external_bridge_cleanup_failed` 随之消除；`subnet_router_lock_held` 在受管模式下只出现在各网络的 `alerts` 中，到该网络重启。承载网段（含宿主组地址段）变化时所有平台都重启该网络，宿主组的转发不再按 Linux 当前的转发开关热判断（IPv4 转发未开时受管 Linux 节点改为开启转发，而不是让出组地址段）。
- 组网：骨干状态 `counters` 新增 `bad_message_reasons`，按 `unknown_link`、`link_not_secure`、`decode`、`not_member`、`region_mismatch`、`prefix_conflict`、`unknown_neighbor`、`seq_duplicate` 给出 `bad_message` 的原因分解（键固定、始终全部给出），`bad_message` 保持为各项之和。
- OpenWrt：`anixops-mesh` 以非 root 服务用户 `anixops-mesh` 运行。软件包建用户与组，状态目录 `/etc/anixops-mesh` 为 0700 属该用户；init 脚本每次启动把 root 所有（或属主已不存在）的旧目录迁移给它，属其他现存用户时拒绝启动。防火墙脚本与 LuCI 不再直接读取状态目录中的文件，改经 `anixops-mesh device-config`（限时；`device-config` 新增顶层 `regions`）。`device` 的 `CAP_NET_ADMIN` 同时进入 inheritable 与 ambient 集，供 `nft` 子进程使用。
- OpenWrt：init 脚本启动程序前以 root 预建主机目录（`anixops-mesh host-dir` 给出：有 `/run` 时在其下，OpenWrt 没有 `/run`，为 `/var/run/anixops-mesh-host/`）（0700，属服务用户；链接、其他属主、权限不符时拒绝启动），并对旧版本留下的旧锁与旧标记先执行 `anixops-mesh restore-host`，再删除无人持有的旧锁；卸载时一并清理。服务用户下通告子网的 full 节点因此照常建路由表、开启转发并通告。
- 组网：骨干初次选路时，若到目的区域出口的直达链路已建立但仍在 10 秒稳定期内，且尚无健康直达路径，最多等待该稳定期再选路，不再先选区域内中转并被 60 秒切换间隔锁住；已有路由的路径消失时仍立即重选。
- 组网主机目录在没有 `/run` 的主机（OpenWrt：`/var` 指向 `/tmp`，`/var/run` 在 tmpfs 上）上改用 `/var/run`：`/run` 是目录（跟随符号链接）时仍用 `/run/anixops-mesh-host/`，否则用 `/var/run/anixops-mesh-host/`；旧路径的锁 `anixops-mesh-host.lock` 与标记 `anixops-mesh-bridge-active` 同此规则。此前 OpenWrt 上目录无法创建，子网通告永远取不到主机锁（`subnet_router_lock_held`）。新增子命令 `anixops-mesh host-dir`：打印本机的主机目录路径（一行，退出码 0，仅 Linux），供 OpenWrt 的 init 脚本预建目录（规范 §15.12 第 9 条）。
- OpenWrt：服务停止时以 root 手动执行 `anixops-mesh restore-host` 后，主机目录只含无人持有的 `host.lock` 时，init 脚本在启动时把它交给服务用户，不再拒绝启动；含活动标记 `bridge-active` 时仍拒绝，并提示先执行 `restore-host`。
- OpenWrt：网页插件新增地区变更申请入口（开启地区测量后在设置页提交、查看与撤回申请）；`device-config` 新增当前地区代码 `region` 与各网络的申请状态 `region_requests`。
- OpenWrt：网页插件的 `enroll`（最长约 120 秒）改为在后台运行：立即返回 `started`，由 `status` 的 `enroll_task` 报告结果（上限 180 秒，重复接入返回 `busy`），不依赖 rpcd 的延迟应答；其余调用仍为同步，受程序自身 30 秒请求限制约束。
- OpenWrt：发布流程可把最新的正式版本发布为签名软件源（GitHub Pages）：opkg 的 `Packages` 用 usign 签名，apk 的 `packages.adb` 用 ECDSA P-256 签名，新增可选的 `anixops-mesh-keyring` 软件包用于安装与轮换公钥；由仓库变量 `OPENWRT_FEED=1` 开启，私钥只在受保护环境 `openwrt-feed` 的标签发布任务中使用。CI 用一次性密钥构建软件源，并在 OpenWrt 23.05、24.10、25.12 容器中从软件源安装（保持签名校验开启），同时检查无公钥、陌生公钥、被篡改的索引与软件包均被拒绝。
- OpenWrt：提交签名软件源的公钥（usign 指纹 `6b603fedeeea8645`，apk 公钥 SHA-256 `e5953388…a1e6`），发布版本随附 `anixops-mesh-keyring` 软件包；部署文档列出完整指纹供首次安装核对。
- 受管组网配置按代际应用和撤回。原生隧道更换内核运行实例时保留受管路由，避免已撤回流量走普通出站。受管路由发布后，按原始目的地址拒绝新的普通传输操作，并检查等待写回的数据报。
- 向 Apple 客户端提供可选的组网设备编解码 C ABI，复用 Control 的接入和配置校验，并编码类型化的受管网络上报。接入和配置投影只接受允许的设备地区配置，并检查请求与运行时双方的原生密钥能力。
- 组网地址来源（R29）：内核支持可选的 `mesh_address_allocations` 地区地址证据。有效证据给出快照的 `addressManaged`，节点程序对明确未分配的对端地址报告 `address_unmanaged`；缺省和过期均为未知。证据更新不重启网络。
- 受管组网的虚拟地址冲突告警包含对端节点 ID。已知对端信息时，同时提供其成员实例 ID 和通告的主机名。
- 共享 Control 设备接入、目录与配置编解码，保留独立设备程序的状态处理。嵌入式客户端可按内核声明接收地区显示信息。
- 嵌入式配置按内核能力保护受管网络准入和地址分配信息，并避免错误日志泄露未知字段名。
- 无 Agent 设备发现本机受管接入地址冲突时，可向支持此接口的面板申请更换 IPv4，并从新配置恢复网络。
- 修复 OpenWrt LuCI 接入超时后，后台任务可能重新留下临时任务文件的问题。
- 组网主机级锁与活动标记迁入主机目录（规范 §15.12 第 9 条）：锁为 `/run/anixops-mesh-host/host.lock`，标记为 `/run/anixops-mesh-host/bridge-active`，取代 `/run/anixops-mesh-host.lock` 与 `/run/anixops-mesh-bridge-active`。目录权限 0700：OpenWrt 的 init 脚本以 root 预先创建并交给服务用户，其他 Linux 上由 root 进程自行创建，非 root 进程从不创建（缺失按取不到锁处理）。打开目录带 `O_NOFOLLOW | O_DIRECTORY` 并校验：必须是目录、组和其他用户不可写、属主为当前有效用户（root 除外），否则按取不到锁处理，原因写进告警 `external_bridge_lock_held` 或 `subnet_router_lock_held` 的 `detail`；目录内的文件经目录描述符 `openat`/`unlinkat` 访问，带 `O_NOFOLLOW` 且必须是普通文件。目录内的文件还须硬链接数为 1、属主为当前有效用户或目录属主，打开时不带 `O_TRUNC`，核对通过后才 `ftruncate`（目录属主放入的硬链接不会让 root 截断别处的文件）；root 在属主不是 root 的目录中新建的文件用 `fchown` 交给目录属主，使服务用户仍能取到锁，任何取不到锁的原因（含锁文件 `EACCES`）都带原因告警。旧路径兼容（旧路径读取到 0.4.x，0.5.0 移除）：先取新锁再取旧锁，两把都取到才算持有（旧锁不存在时，root 在非 root 属主的目录中不创建、无权创建的降权进程也不创建，只用新锁；存在但打不开则取不到锁，原因写进告警）；旧标记按残留处理，清理成功后删除，无权删除（或读不出）时错误写进 `external_bridge_cleanup_failed` 的 `detail`，由 root 的 `restore-host`（OpenWrt 的 init 脚本在启动服务前执行）清理；新版本只写新标记。
- Linux 完整节点可按明确授权在旧网和地区网络之间转发。内核核对实际接口、当前路由与网关身份，确认主机转发规则后才通告网段。撤回授权时先阻断旧路径，再撤回通告并清理本次迁移的连接状态。此功能默认关闭。
- `external_routes`（#450 审计 M-1、L-1–L-4）：只改标注后旧 profile 的组网出站照常连接；`name` 拒绝空白与控制字符，`cidr` 拒绝默认路由与虚拟网段重叠；暂缓中的网络与桥接放行名单同时改动时也不因标注重建。
- 外部网络桥接的启动清理（#347/#395 审计低危项）：有活动标记但清理没有完成时（找不到 `nft`、删表失败、删除连接跟踪条目失败、标记读不出），标记保留，并在顶层与每个网络的 `alerts` 中给出新告警 `external_bridge_cleanup_failed`，各网络省略 `externalBridge`；此前只写日志，找不到 `nft` 时还会删除标记。删表后未能删除的连接跟踪名单写入标记，下次启动一并删除。主机锁被占用时重试约 2 秒，避免与开关关闭进程的短暂清理撞上后整个生命周期都处于 `external_bridge_lock_held`。文档补充命名空间前提、持锁与清理失败的处理步骤和 Agent 状态文件的完整路径。
- 边界节点不再把落在本网络某组地址段内（含相等）的其他区域汇总网段通告进本区，组变化时立即重算；本机承载网段变化（如热更新增组）后汇总网段按剩余名额重新裁剪，字段 5 合计不超过 256 条（本机设置的通告在前）。受管网络停机改为先撤回通告、等节点停止后再拆除外部网络桥接规则，撤回等待期间桥接路由不再被黑洞（规范 §15.7 第 6 条）。
- 宿主组的组地址段不再能被拆开（需求 R25）：其他节点通告的、落在某组地址段内且前缀更长的网段（如组内单台虚拟机的 /32）记为冲突，列入 `overlaps`，不选路、不装系统路由，也不用于入站来源检查，以免任意成员截走或冒用组内单台虚拟机的流量。规范 §15.7 第 5、6 条改为与实现一致：备用网关只在网关不在线时通告；虚拟机发出的包须经当前通告者转出，部署层须让虚拟机的下一跳随通告切换。
- 宿主组网关只通告本机承载的组地址段（需求 R10、R21），独立节点（`anixops-mesh run`）与受管网络（`anixcore`）相同：组地址段找不到承载它的本机接口、或该地址族不转发时，本节点不再充当该组的网关或备用网关（不通告、不代为通告、不接收该段流量），并告警 `advertise_withdrawn`（受管网络写在标准错误），由另一台网关接管。主机的转发设置在网络启动和组变化时读取，内核不修改它。此前 Linux 网关在 `ip_forward=0` 时仍通告组地址段，流量被丢弃，并压住备用网关。
- 无 Agent 设备支持地区申请与撤回：打开地区测量（`enroll --regions`）时额外列出 `mesh_region_request_state`；配置中的网络可带 `region_request`（按内核校验，未打开时仍为多余字段使整份无效），保存在 `config.json` 但不交给内核网络配置；当前地区所在网络有待处理申请时地区对象的 `request_pending` 置位，不再给出迁区建议。新增子命令 `region-request --region CODE [--reason TEXT]` 与 `--withdraw`（`POST`/`DELETE /api/v5/mesh/device/region-change`），未打开地区测量时退出码 2（`regions_off`），其余退出码与 `subnet-request` 一致，面板拒绝（400、404、409、413）为 10。设备拒绝带 `responder` 的 `region`（整份配置不应用）；接入时除 401、409 外的目录问题（含 60 秒测量超时）记录 `directory_unavailable` 后不带时延继续，开始测量前输出 `measuring_regions`；接入应答中不合规的 `region` 丢弃并记录 `region_rejected`；关闭地区测量后遗留的 `region` 与 `region_request` 被忽略（`region_ignored`）。
- 无 Agent 设备（Linux）：程序新建的状态目录在 `anixops-mesh` 组存在时为 0710、属组 `anixops-mesh`，组员可以使用 `device-status`（此前目录为 0700，只有 root 能穿过目录访问 0660 的 `status.sock`）；目录中的文件仍为 0600，组员不能列出目录。组不存在时仍为 0700，已存在的目录不改动。属组与权限经以 `O_NOFOLLOW` 打开的目录描述符修改。
- 无 Agent 设备的上报带接管摘要：状态目录下 `takeover/takeover.json` 有未撤销的步骤时，`POST /api/v5/mesh/device/report` 另带 `takeover: {"found","stopped","error"}`，`stopped` 为停止的服务、启动项与进程名（去重排序，至多 64 项，每项至多 256 字节）；记录无法读取时只带固定文本 `takeover record unreadable`，不含路径与错误详情；没有记录或已全部回滚时不带。记录出现或变化也算上报内容的变化，随之提前上报。
- 无 Agent 设备服务的停止有总时限：关闭运行时最多等 5 秒，主机改动的撤销卡住也不阻塞退出（未撤销的由下次启动放回）；macOS 守护进程定义设 `ExitTimeOut` 60 秒，Windows 停止等待提示改为 60 秒。
- 无 Agent 设备的受管网络在 macOS、Windows 上接入主机改动（需求 R10，与 `anixops-mesh run` 共用 `start_host`）：Windows 上监听的完整节点加入站规则；完整节点通告子网时开转发与源地址转换，停止时撤销；只有需要主机改动的网络才做；上次异常退出留下的改动在 macOS 上于设备启动时、在 Windows 上于第一个需要主机改动的网络启动前放回，每个进程只成功放回一次；停止网络时最多等 30 秒撤销完成。本机不承载的通告网段不再通告，新增告警 `advertise_withdrawn`；Windows 主机锁被其他进程持有时告警 `subnet_router_lock_held`。设备卸载脚本停止服务后调用 `restore-host`。Linux 受管网络不变。
- 组网端到端 P04 增加两项断言：网关主机 `ip_forward=0` 时网关不通告组地址段并告警 `advertise_withdrawn`、备用网关 10 秒内接管且流量经备用网关（开启转发并重启后网关重新通告、备用网关退出）；非网关成员通告组内 /32 时不被装为路由，流量仍经网关（需求 R10、R21、R25）。
- 组网端到端启用宿主组（P04）、自定义路径与回落（P07、P08）、内网域名（P10）四个场景；`anixops-mesh run` 状态行新增 `advertising`、`standing_in` 与 `paths`（取值同 `GET /v1/mesh`），独立节点也能看到宿主组接管与路径回落（R9 要求报告不可达的途经点）。
- 无 Agent 设备支持地区测量（默认关闭）：`enroll --regions` 在 `device.json` 记下 `regions`，设备列出 `mesh_region_probe`，接受配置（与接入应答）中的 `region` 并交给受管组网（先按内核的地区校验检查，不合规则整份不应用），每 6 小时测量一轮并在上报中带 `region_probe`；未打开时 `region` 仍使整份应答无效。接入时没有 `--latency` 且打开地区测量，用接入凭据读取 `GET /api/v5/mesh/device/directory` 并测一轮作为接入时延（404 则不带时延继续）。地区申请与撤回见前述设备子命令。
- 外部网络地址的显示信息（内核 0.4，需求 R36，规范 §15.12）：组网配置接受 `external_routes: [{cidr, bridge, name?}]`（最多 256 项；`cidr` 须为规范文本且不重复，`bridge` 为设备实例 ID，`name` 为 1–64 个字符），不改变路由、通告与访问控制。嵌入式引擎的 `mesh_status` 新增 `subnets[].kind`（`host_group`、`external`、`lan`；`summary` 需成员角色，暂按 `lan` 给出）、`hostGroup`、`bridge`、`name` 与 `members[].bridgesExternal`；只改这一节时网络不重建。anixcore 不声明 `mesh_external_routes`（节点不提供成员快照），收到时照常接受、不重启网络。
- 嵌入式引擎接入内网域名（0.3.1，用户批准的补丁版例外）：运行配置带 `allow_mesh: true` 的隧道（WireGuard 隧道除外）中，发往 53 端口的 UDP 查询里组网网络的内网域名（后缀、推算的反向区、本地区单标签主机名）由组网模块直接应答，先于 hosts、DNS 规则、Fake-IP 与上游；查不到返回 NXDOMAIN，读不懂的这类查询返回 FORMERR，都不外发。参与应答的是所有运行中且内网域名开启的网络，与 `tunnel.dns.matchDomains` 范围相同。快照 `tunnel.dns` 给出 `{"servers": ["198.18.0.2", "fd00::53"], "matchDomains": [...]}`（客户端须把这两个地址路由进隧道），`network.dnsSuffix`、`network.dnsEnabled` 给出实际取值；`tunnel.routesVersion` 也随 `matchDomains` 变化。多个网络有同一名字时合并全部地址（managed 网络在前，其余按网络加入引擎的顺序，重建后不变）。组网出站的内网域名目标改从同一名单取地址，不再交给系统解析器。只应答 UDP：经 TCP 的 DNS 查询（含 TC 后的重试）仍按规则转发；上游 DNS 服务器的出站选择不经组网分流（已知限制）。
- 嵌入式引擎支持 `mesh_set_dns`（0.3.0 返回 `unsupported`）：可省的 `network`、`enabled`、可省的 `suffix`，本机覆盖网络配置的 `dns.enabled` 与 `suffix`；`network` 省略时作用于全部网络（含之后加入的）并清除按网络的覆盖；`suffix` 按配置同一规则校验，不合规返回 `invalid_argument`；运行中的网络不重启。覆盖在引擎停止后清除，没有引擎运行时返回 `not_found`。
- 组网驱动启动前发出的 `dns` 变化不再被丢弃（独立节点与嵌入式引擎相同）。
- 组网驱动启动前发出的 `native_keys`、`paths`、`host_groups` 热更新不再被丢弃：此前独立节点在启动窗口内（扫描网卡期间，最长约 10 秒）收到的这些更新会被丢掉，面板在节点启动后几秒内从 `native_keys` 撤下的密钥会一直被接纳，直到网络重启。
- 嵌入式引擎的 `mesh_status` 快照给出名字视图 `names[]`、`refusedNames[]`（需求 R28，字段同节点管理 API）；隧道会把某个名字与其他运行中网络的地址合并应答时（全名、短名或单标签查询，不论后缀与地区），`duplicate` 为 `true`，新增可省字段 `duplicateNetworks` 按 id 字节序列出这些网络。
- 节点程序（内核 0.4，`mesh_regions` 开启时）接受各网络配置中的 `region_request`（面板回送的迁区申请状态，附录 D.7 第 3 条），同时声明 `mesh_region_request_state`；当前区域网络的申请为 `pending` 时 `region_probe.suggestion` 为 `null`（D.9.2）。该字段不属于网络设置，只有它变化时网络不重启；`mesh_regions` 关闭时任一网络带该键（含 `null`）整份返回 400（`regions_disabled`）。
- 嵌入式引擎的 `mesh_status` 快照据组网配置新增的 `region_info`（内核 0.4，能力 `mesh_region_info`，规范 §15.6 第 8 条）给出 `self.region`、边界成员的 `members[].role = border`、`subnets[].kind = summary` 与 `subnets[].region`（其他 `kind` 为本区域代码或 `null`）、顶层 `regions[]`（本地区在前，其余按代码字节序；`name` 恒为空串）与恒为空数组的 `links`；不给出 `self.backbone`。配置 `region_info: null | {code, directory[{code, subnet}] (≤256), border_addresses[] (≤64)}` 逐项校验（地区代码、规范化 CIDR、本地区网段须等于本网络虚拟网段、边界地址须在虚拟网段内且不重复），`kind = legacy` 的网络带非 `null` 值被拒；只显示，不改变路由、通告与访问控制，只改动这一节时运行中的网络不重建。控制命令 `capabilities` 新增 `capabilities.mesh_features`（`mesh` 为 `true` 时为 `["mesh_region_info"]`，否则为空数组），客户端只在列出 `mesh_region_info` 时注入 `region_info`。
- 嵌入式引擎的 `subnets[].kind = summary` 判定增加条件：`cidr` 须被 `region_info.directory` 中其他地区的虚拟子网覆盖，否则按 `lan` 给出。边界节点同时担任旧网桥接时通告的旧网网段和业务网段不再被标成 `summary`（`region` 为 `null`）。规则见 `docs/architecture/mesh-status.md`（#468 审计 L-1）。
- 宿主组网关不再静默超出路由信息字段 5 的上限（需求 R21，审计低危）：`subnets.advertise`（不含组地址段）与本机担任网关或备用网关的组数合计超过 256 时，配置被拒（独立节点）或整份 `PUT /v1/mesh` 返回 400（受管）；边界汇总网段放不下或合计被截断时，状态给出告警 `subnets_left_out`；`GET /v1/mesh` 的每个网络新增 `hostGroups[]`（`cidr`、`role`、`advertising`、`withheld`），部署层可据此跟随通告切换虚拟机的下一跳。受管拒绝的 `error` 以 `subnets_over_limit: networks[i] (tag): ` 开头；`external_bridge.routes` 与 `subnets.advertise` 一并计入上限。升级须知：原先 `subnets.advertise`、`external_bridge.routes` 与本机担任网关的组合计超过 256、靠截断仍能运行的配置，升级后会被整份拒绝（独立节点不再启动，受管 `PUT /v1/mesh` 返回 400，没有网络运行）；升级前请逐个网络核对这三项合计不超过 256。
- 共享设备编解码提供受管客户端的类型化状态上报编码，供原生客户端登记网络公钥。
- 嵌入式组网：网络重建时保留已启用的内网域名后缀和反向解析范围。新名单尚未就绪时，内核在本机回答暂时失败，避免把这些 UDP 查询交给上游 DNS。

### 引擎

- 嵌入式引擎：普通连接在路由发布栅栏内轮询任意 future（连接、解析等）时，栅栏仍对每次轮询在捕获表读锁内检查，直接套接字在该次轮询中发出的字节同样受检。同一线程内的嵌套栅栏检查通过线程局部的重入标记复用外层读守卫的视图，不再重复获取读锁，因此写者排队时不会死锁；写者仍等到外层守卫释放（core #535 深度审计 L-1）。写栅栏与受管代际应用的拒绝路径补充了测试（L-4、L-6）。
- 新增控制命令 `path_latency`（`docs/architecture/connection-details.md` §5）：只在客户端发出请求时探测，不在后台探测、不写日志。对 `set_network` 给出的 `router` 发一次不需要特权的 ICMP Echo（Linux / macOS / iOS / Android 用 `SOCK_DGRAM` ICMP 套接字并经套接字保护离开物理网络，Windows 用 `IcmpSendEcho`；没有 `router` 时 `gateway` 为 `null`），对配置中前 4 个上游 DNS 服务器各发一次根域 `NS` 查询（按服务器平时的路径，不经缓存），返回 `{measured_at_ms, gateway, dns}`；失败用 `error`：`timeout`、`unreachable`、`not_permitted`（Linux 的 `ping_group_range` 不含本进程等）、`unsupported`。`timeout_ms` 默认 1000，超出 100–3000 时取边界值；同一时间只探测一次，距上次探测不到 2 秒的请求返回上次结果。
- 连接列表（`connections`）新增可省字段（`docs/architecture/connection-details.md` §3、§4），旧字段不变，没有值时省略：`process_path`、`pid`（与 `process` 同一次进程查找得到；`PROCESS-NAME` 仍只匹配文件名）、`source`（`{"kind": "local"}`，或局域网共享设备 `{"kind": "lan", "address", "device"}`，`device` 取自 `set_devices`；`process` 对局域网设备仍写 `LAN <地址>`）、`remote_ip`（引擎已知的目标地址：IP 目标、为规则或直连解析出的地址、Fake-IP 还原后解析出的地址；经代理且未在本地解析的域名没有）、`remote_geo`（`remote_ip` 落在已加载的 `geoip-<cc>` / `asn-<number>` 规则集里的国家与 AS 号，确定地址时算一次；不做在线查询，不新增地址库）、`route_trace`（判定轨迹：试过未命中的规则最多保留最后 16 条与总数、被域名索引越过的规则数、命中的规则、策略组及选择原因、最终出口）。新增控制命令 `connection_details` / `set_connection_details`（`process`、`route_trace` 两个开关，默认都关闭，只影响之后新建的连接，到引擎停止为止有效）：`process` 打开后桌面端对每条连接都查进程，即使配置里没有 `PROCESS-NAME` 规则；`route_trace` 打开后每次规则判定才记录轨迹，关闭时不分配。开关关闭时进程查找与规则判定的行为和性能与之前相同。
- 路径延迟的网关 ICMP 探测（`path_latency`）只接受来自被探测地址、且回显载荷与本次发送一致的应答：每次探测带独立的随机载荷并用 `recvfrom` 核对来源，修复 macOS 上无特权 ICMP 套接字会收到其他探测应答而给出错误延迟的问题。

### Release process

- 0.4 维护分支补充了受管组网节点启动时省略五项开关、逐项显式关闭以及桥接主机锁被占用的回归测试。该项只涉及测试与 CI。

## v0.3.0 - 2026-11-27

内核 0.3 正式版，从维护分支 `release/0.3` 发布，随客户端 1.1 发布。代码与 `v0.3.0-rc.2` 相同，只改了版本号与发布说明。0.3 的组网范围：互通、TCP/UDP、前向保密、只走内网、成员与子网视图、内网域名。兼容性承诺见 [docs/compatibility-surface.md](docs/compatibility-surface.md)，补丁版 0.3.x 只含修复。以下为自 `v0.2.0` 以来的全部变更，由 `v0.3.0-rc.1`、`v0.3.0-rc.2` 两个候选版小节合并而成。

### 验收结果

- 内核（Linux，2026-11-27，`v0.3.0-rc.2` 发布产物，先核对 `.sha256`）：用脱敏的 0.2.0 订阅 profile 实际验证。0.3 读取同一 profile 并以内置引擎连接（SOCKS 与 HTTP 两种方式均成功），收到 SIGTERM 干净退出、无残留进程；不改写 0.2.0 的 profile（sha256、文件列表、修改时间、大小均与升级前一致，无新文件）；profile 不含组网出站时组网完全惰性（无新网卡、无 UDP 监听）；回退到 0.2.0 后再次连接成功。`v0.3.0-rc.1` 已按同样步骤验收通过。
- 客户端（iOS，2026-11-27）：固定到 `v0.3.0-rc.2` 的 TestFlight 构建真机启动、连接、断开正常；组网发布门槛关闭时行为与 rc.1 一致。

### 回退到 0.2.0

1. 停止 0.3 的进程。用 `anixops-mesh takeover` 接管过的设备，先运行 `anixops-mesh rollback`。
2. 用 0.2.0 的二进制直接运行原 profile 目录。0.3 不改写 0.2.0 的 profile，无需恢复备份；仍建议升级前备份一份。
3. 0.2.0 收到 SIGTERM 时，它拉起的外部子进程不退出、继续占用端口。回退后停止 0.2.0 时，需要一并停掉该子进程（0.2.0 自身的行为；0.3 只用内置引擎，没有外部子进程）。
4. 0.3 只用内置引擎，内置引擎不支持的节点类型直接报错；遇到这类节点时，可回退到 0.2.0 继续使用。

### 从 0.2.0 升级

- 仓库拆分：客户端迁到 AnixOps/anixops-net，本仓库只发布 Linux CLI（`networkcore-linux`）、`anixops-mesh` 与 `anixcore` 相关产物；客户端以 git 提交固定引用内核 crate，升级时把固定提交改到本版的提交。
- 不再内置第三方内核与预设规则：`networkcore-linux` 删除安装外部内核的命令、`core install|start|stop|status mieru`、`node switch`、`node health`，`run-url`/`run-catalog` 去掉 `--engine`、`--install-dir`、`--force`、`--binary`、`--sha256`；内置引擎不支持的节点直接报错。`engine-embedded::profile::RoutingMode` 只剩 `rule`/`direct`；MITM 不带内置插件，需要时用 `--mitm-plugin <path>` 加载用户插件。依赖这些命令或参数的脚本需要改写。
- Windows 托管配置与状态里旧的 `tunnel` 字段被忽略；旧版本拉起的隧道进程需先用旧版本停止。
- `/v1/mesh` 只新增字段，唯一收紧的是 `dns.suffix`：必须在 `internal` 之下且至少两个标签（`home.arpa`、单独的 `internal` 会使整份配置返回 400）。管理接口请求体上限为 32 MiB。
- `anixops-mesh run` 失败时 stderr 最后一行：启动冲突为 `{"error":"conflict","conflict":"port_in_use"|"tun_in_use","detail"}`，其他运行错误为 `"error":"runtime"`；退出码不变。`run` 启动时输出 `ip_forwarding` 对象（[docs/deploy/mesh-node.md](docs/deploy/mesh-node.md)「`run` 的输出」）。
- 指纹包：带 `hybrid_x25519` 的指纹包会被 0.2.0 整包拒绝，含 Firefox 指纹的包需按接收方版本分别下发（见下文 Fixed 中 `tls-mimic` 一条）。
- 回退：见上文「回退到 0.2.0」。
- 组网出站需要运行配置 `allow_mesh: true`（缺省 `false`，失败时关闭），能否使用组网以控制命令 `capabilities` 返回的 `capabilities.mesh` 为准，详见下文「从 0.3.0-rc.1 升级」。

### 从 0.3.0-rc.1 升级

- 运行配置新增 `allow_mesh`，缺省 `false`（失败时关闭）。组网发布门槛打开的客户端必须发送 `allow_mesh: true`，否则带 `"type": "mesh"` 出站的配置整份返回 `config_rejected`。
- `engine-embedded` 默认 feature 加入 `mesh`，`networkcore_ios_feature_set_version` 升到 7。（rc.1 中不在默认 feature。）
- 判断某个运行实例能否使用组网，以控制命令 `capabilities` 返回的 `capabilities.mesh` 为准；为 `false` 时所有 `mesh_*` 命令返回 `unsupported`（rc.1 中为 `invalid_argument`）。
- `mesh_set_dns` 在内网域名接入嵌入式引擎之前返回 `unsupported`。
- `feature_set_version` 7 只说明接口集，不代表组网可用；`allow_mesh` 从 rc.2 起才被接受，rc.1 不认识这个字段。
- `anixcore` 与独立节点 `anixops-mesh` 的行为不变，默认组网能力集仍正好是 `mesh`、`mesh_dns`、`mesh_resolver_address`、`mesh_native_keys`。

从 `v0.3.0-rc.2` 升级：无代码变化。

### 已知未完成

以下各项不影响本版；客户端打开组网发布门槛之前，必须先处理前两项。

- 嵌入式引擎的组网内网域名（第二步 2e）。
- 隧道网卡地址段始终算作本机网段（审计 N2，处理方案待客户端确认）。
- 分流跟随任务超时中止时的竞态（审计 N14）与 L10。
- 独立节点从 `legacy` 网络收回子网，留到后续版本。

### 未启用与未审计功能

以下功能已在代码中，但默认关闭、未纳入本轮审计，不属于 0.3 的承诺范围（[docs/compatibility-surface.md](docs/compatibility-surface.md) 第 7 节）。默认配置下组网能力正好是 `mesh`、`mesh_dns`、`mesh_resolver_address`、`mesh_native_keys`，有防回归测试固定。

- 组网区域间骨干（`mesh_backbone`）、外部网络桥接（`mesh_external_bridge`）、自定义路径与途经点中继（`mesh_paths`、`node.waypoint_relay`）、区域测量（`mesh_regions`）、宿主组（`mesh_host_groups`）：`anixcore` 运维开关默认 `false`，关闭时不声明能力，带对应配置的 `PUT /v1/mesh` 整份返回 400。
- 上述开关只约束 `anixcore` 受管组网。独立运行的 `anixops-mesh run` 按本地配置原样应用，不受这些开关约束；只有在本地配置里写了对应字段才会启用。
- macOS 与 Windows 版 `anixops-mesh` 为实验性，未审计。
- 内网域名的解析地址依赖面板为它保留（审计 L-5），需要与支持保留的面板版本一起使用。
- 本轮审计的低危遗留项在 0.3.x 补丁中处理，不阻断本版。

### Mesh

- 运行配置新增 `allow_mesh`（布尔，缺省 `false`，0.3.0-rc.2 起接受）：为 `false` 或缺省时任何 `"type": "mesh"` 出站（顶层 `outbound`、`routing.outbounds`、内联 `via` 链任一层）都使整个配置被拒绝，错误码 `config_rejected`、消息固定为 `mesh outbounds are not allowed by this config`；该运行实例 `capabilities.mesh` 为 `false`，所有 `mesh_*` 命令返回 `unsupported`。缺省关闭，客户端只在组网发布门槛打开时发送 `true`，闸门落在内核一处。
- 嵌入式组网进入默认构建（第二步 2f）：`engine-embedded` 默认 feature 加入 `mesh`，`networkcore_ios_feature_set_version` 升为 7（FFI 接口集含 `capabilities` 控制命令；不随 `mesh` feature 变化）。客户端以 `capabilities.mesh` 判断组网可用；profile 不含组网出站时组网完全惰性；组网界面仍按客户端发布门槛控制。
- 嵌入式组网分流审计修复（#421 审计 M1–M6、L1–L9；#423 审计 H1、H2、N1–N4、N6–N13、N15–N17）：同一进程的多个网络按规范 §15.4 共用认领表（`outbound_mesh::claims::HostRoutes`，由独立节点的 `serve` 移入共用；虚拟网段登记后立即生效且不能被认领，加入时收回其他网络已认领的重叠子网，`managed` 网络看待 `legacy` 网络的子网时不当作本机网段，以便收回）（M1）；独立节点仍用原口径（`HostRoutes::default`，managed 不从 legacy 收回、加入时不收回，系统路由交接另行处理），嵌入式用 `HostRoutes::reclaiming`（H2）；未加入或已释放的 owner 认领不到任何子网（N1）；跟随任务只在驱动给出的子网、运行状态、他网认领或本机网段变化时重算（N3）；配置重建时新实例先登记再撤旧实例（N4）；分流查找改为认领变化时重建的查找表，查找不再取登记表锁、不复制快照（M2）；本机网卡网段改在组网引擎线程读取，每 30 秒重读、成功前每 5 秒重试、单次最长 10 秒、失败保留上次结果（M3）；读取时排除带有组网虚拟地址的隧道网卡并忽略前缀长度 0 的地址（M4）；已加入但未运行的网络的虚拟网段仍交给该网络，不回落到规则，`tunnel.routes` 列出所有已加入网络的虚拟网段（M5）；补测直连、全局模式分流、认领与本机网段联动、读取周期与排除隧道网卡（M6）；IPv4 映射的 IPv6 地址按 IPv4 查找（L7）；文档写明域名目标、同名出站、Windows 不读网卡、用户规则不能改走等行为（L1–L9）。
- 嵌入式引擎新增控制命令 `capabilities`，返回 `{"capabilities": {"mesh": bool}}`，任何隧道（含 WireGuard）与桌面本地代理都可问；`mesh` 表示该运行实例是否回答 `mesh_*` 命令（本地代理始终为 `false`），为 `false` 时所有 `mesh_*` 命令返回 `unsupported`（此前为 `invalid_argument`）。
- 嵌入式组网自动分流（第二步 2d）：目的地址落在已加入且运行中的组网网络 `tunnel.routes` 内时（重叠取最长前缀），流量直接交给 profile 中该网络的组网出站，先于规则与全局、直连模式，连接列表规则名为 `MESH`；域名目标仍按规则。隧道启动及客户端发 `set_network`、`reset_network` 时读取本机网卡网段交给组网网络，读不到时通告子网不进入隧道（规范 §15.4）。`mesh` feature 仍不在默认集合中。
- 组网私钥放到堆上（#417 审计 Q5）：`MeshSettings.private_key` 改为 `Box<Zeroizing<[u8; 32]>>`，解码直接写入堆上，设置在装箱、拆箱、登记表赋值时只移动指针，不再在栈上留下未清零的私钥副本；新增 `KeyPair::from_private_ref` 按引用取私钥（按值传参的临时副本与运算库内部副本仍不保证清零，见 mesh-module.md），`mesh_status` 等状态查询复制设置时先移开私钥，不再复制私钥；修复 `apps/mesh-node` 随之的编译。文档收尾（#418 审计 R1–R3）：去掉把「无 ID」等同于 `legacy` 的说法，写明 `self.id` 属于所选网络，`mesh-module.md` 的 `node.instance_id` 一行同步比较口径。
- 嵌入式组网控制命令审计修复（第二步 2c-5，#417 审计）：提交带 `node.instance_id` 的 profile 不再停下没有 ID 的已保存网络（Q1）；mesh-status.md 与代码注释写明 `mesh_status` 默认网络的三档选择顺序，客户端以 `networks[]` 与显式 `network` 为准（Q2）；写明「无 ID 不冲突」只用于保存、加入与提交（Q3）。补测：失败网络排在运行中网络之前时仍选运行中的网络、无 ID 的已保存网络在任何 profile 下继续运行。
- 嵌入式组网控制命令审计修复（第二步 2c-4，#416 审计）：不带 `network` 的 `mesh_status` 优先选运行中的网络，其次不是因 `instance_id_changed` 停下的已加入网络（P1）；没有 `node.instance_id` 的网络与任何网络都不冲突（P2）。mesh-status.md 补充密钥含 `"`、`\`、控制字符时的残留副本（P3）、辅助运行时可能以 `instance_id_changed` 停网（P4）、`failure` 优先级列入 `instance_id_changed`（P5），并注明 ID 比较按有无实例判断。
- 嵌入式组网控制命令审计修复（第二步 2c-3，#414 审计）：`node.instance_id` 只与运行中的网络比较，已退出的不算（N1）；`mesh_join` 同样检查（N2）；profile 没有 `node.instance_id` 时不停已保存的网络（N3）；同一运行时再次启动隧道后可重新持有组网引擎（N4）；命令参数先校验再查找组网引擎，不合规的 `mesh_save_network` 不启动引擎、已停止的运行时同样返回 `invalid_argument`，命令名读取只保留一份（N5）。被 profile 停下的已保存网络不再标为用户退出，改为 `failure.code` `instance_id_changed`，以当前值重新保存或 profile 恢复原值后自动恢复。mesh-status.md 写明宿主 JSON 不得转义 `/`、辅助运行时不得在同一进程中启动（#410 L2）。补测：两个网络被停下、停下后直接加入、超限配置、先起新再停旧、空 profile 提交、停止后再启动（#410 L3）。
- 嵌入式组网控制命令审计修复（第二步 2c-2，#413 审计）：profile 构建只检查自身各网络 `node.instance_id` 一致，提交后以 profile 为准，`node.instance_id` 不同的已保存网络退出（M1）；已停止的运行时不再因 `mesh_save_network`、`mesh_join` 重新持有组网引擎（M2）；新增错误码 `engine_unavailable`，持有的引擎已停止时重新启动一次，其余命令遇引擎已停止返回 `not_found`（L1）；请求直接解析到命令参数，`mesh_save_network` 的密钥与私钥不经中间 JSON 值、释放时清零，只接受 JSON 对象（L2）；mesh-status.md 写明扩展应拒绝 App 转来的带私钥配置（D1）。
- 嵌入式组网引擎控制命令（第二步 2c-1）：任一运行时的控制通道可发 `mesh_status`、`mesh_join`、`mesh_leave`、`mesh_save_network`、`mesh_remove_network`、`mesh_set_subnet_route`（`outbound_mesh::outbound::control`）。没有组网引擎时 `mesh_save_network`、`mesh_join` 启动它并由该运行时持有，`mesh_status` 返回空快照；`mesh_set_dns`、0.4/0.5 命令与未知 `mesh_*` 命令返回 `unsupported`。网络配置新增 `node.instance_id`（规范 §1 格式，快照 `self.id`）：同一引擎内各网络不同值时 `mesh_save_network` 返回 `invalid_argument`、profile 构建失败；`managed` 缺私钥返回 `invalid_argument`（`private_key_required`）。快照在登记表锁外取各网络驱动状态的副本，`tunnel.routesVersion` 在路由变化时加 1。`mesh_engine_stop` 应答增加 `stopped`。
- 宿主组默认关闭（0.3 RC 门槛，审计结论：宿主组属内核 0.4）：`anixcore` 新增运维开关 `mesh_host_groups`（默认 `false`）。关闭时不声明 `mesh_host_groups`（设备模式同样不声明），任一网络带非空 `host_groups` 的 `PUT /v1/mesh` 整份返回 400（`host_groups_disabled`），node-runtime 与受管组网两层拦截，运行中的网络不变，组地址段不通告、不进入 DNS 应答与反向区。`mesh-status.md` 把 `mesh_resolver_address` 更正为 0.3 能力。
- 区域测量默认关闭（0.3 RC 门槛，审计复核 #385 16eb8338）：`anixcore` 新增运维开关 `mesh_regions`（默认 `false`）。关闭时不声明 `mesh_region_probe`（设备模式同样不声明），带顶层 `region`（含 `null`）的 `PUT /v1/mesh` 整份返回 400（`regions_disabled`），运行中的网络不变；交给受管组网的区域对象被丢弃，不启动每 6 小时的区域测量与边界探测应答器，`GET /v1/mesh` 的 `region_probe` 恒为 `null`。此前四组能力表无条件声明 `mesh_region_probe`，面板推送 `region` 即打开 0.4 路径。新增防回归测试：所有开关取默认值时，受管组网与 `anixcore` 声明的组网能力正好等于写死的 0.3 集合（`mesh`、`mesh_dns`、`mesh_resolver_address`、`mesh_native_keys`）。
- 自定义路径默认关闭（0.3 RC 门槛，审计 2026-11-26-dns-350「复核 1e7433f」）：`anixcore` 新增运维开关 `mesh_paths`（默认 `false`）。关闭时不声明 `mesh_paths`，带 `routing.paths` 或 `node.waypoint_relay: true` 的 `PUT /v1/mesh` 整份返回 400（`paths_disabled`），运行中的网络不变，途经点代码不对远端开放（独立运行 `anixops-mesh run` 不受此开关约束）；此前四组能力表无条件声明 `mesh_paths`，面板与 Agent 会把路径推给 0.3 完整节点。`MeshControl::features` 改为返回 `Vec`。文档更正「`mesh_paths` 属于 0.5」的说法。
- 嵌入式组网引擎（第二步 2b-1）：组网网络改由组网引擎持有，引擎有自己的单线程运行时和线程，驱动只跑在它上面；网络登记表按 `network.name` 记采用的设置、实例、退出状态与子网路由覆盖。构建出站不再启动或停止网络（延迟测试、体检、草稿 profile 不影响运行中的网络），引擎采用 profile 后提交：设置不变的网络保留会话，变了的替换，profile 不再列出且未经 `mesh_save_network` 保存的停止，`mesh_leave` 过的网络再次提交不自动加入，后写者生效，提交不失败。未注入 `node.private_key` 的 `legacy` 网络由登记表按网络保存同一把静态密钥；`managed` 网络缺私钥不启动，失败码 `private_key_required`。`mesh_save_network` 拒绝缺私钥的 `managed` 网络；profile 去掉的网络保留密钥，`mesh_remove_network` 才删除；同一 profile 里同名网络只取第一个；对外的网络状态不带私钥。持有引擎用守卫，各持有者只释放一次；最后一个持有者释放后引擎等 5 秒交接期再停（新持有者接手即撤销，到期判断与接手在同一把锁内），也可立即停止；停止时不等阻塞池里的域名解析。不连引擎的组网出站（延迟测试、体检）返回 unsupported。嵌入式引擎的接入在 2b-2。
- 嵌入式组网引擎接入（第二步 2b-2，`engine-embedded` feature `mesh`）：每个引擎运行时的组网出站绑定进程内的组网引擎，隧道启动后提交 profile 中的网络，停止隧道时放手（5 秒交接期）；不含组网出站的 profile 提交空列表，停掉上一份的网络（`mesh_save_network` 保存的除外）。新增控制命令 `mesh_engine_stop`：用户关闭 VPN 时立即停止组网引擎。`mesh-status.md`「隧道生命周期」写明交接期与停止后状态清除。
- 修复：同一子网有多个通告者时，数据面按节点 ID 最小选通告者，不看距离，也不跳过不可达的通告者（规范 §15.2、需求 R7）。现在选最少跳数且可达的通告者（不随延迟策略变化，下一跳仍按策略），距离相同时再取节点 ID 最小。审计 #405 复核发现。
- 宿主组网关（规范 §15.7，需求 R21、R25、R26，内核 0.4，能力 `mesh_host_groups`）：网络配置新增 `host_groups`（最多 256 组；组地址段须在内网范围、主机位为零、不与虚拟网段、本机 `subnets.advertise` 中的汇总网段及其他组重叠；网关与备用网关为设备实例 ID）。网关自动通告组地址段；备用网关只在没有其他可达成员通告该段、且自身有邻居满 3 秒时通告，网关回来即撤回；两台网关都承载该段的转发。`routing.paths` 的 `to_subnet` 落在组地址段内且前缀更长时整份配置被拒（审计 F-01），`check_paths_against_host_groups` 供路径热更新共用。`host_groups` 变化不重启网络。
- 正常停机先撤回通告（规范 §15.7 第 6 条、§15.8 第 6 条）：通告了子网的网络停止时先从字段 5 删除全部子网、version 加 1 并立即同步，继续转发 3 秒再断开；`PUT /v1/mesh` 中要停止的网络并行撤回；`anixcore` 退出前停止全部受管网络。
- 新增组网端到端实验床（`docs/mesh-e2e.md`、`.github/scripts/mesh-e2e/`、工作流 `mesh-e2e.yml`）：每台机器一个网络命名空间，运行本仓库构建的 `anixops-mesh run`，场景按需求编号登记；12 个场景启用，0.4、0.5 的 11 个场景待对应功能合并后启用。内核 0.4 起 RC 必须该工作流全绿。
- 修复：面板在同一网段内改了本机组网地址（如 10.144.0.5/24 改为 10.144.0.6/24）时，节点判定配置未变、不重启网络，继续使用旧地址。配置比较现在按写出的地址比较本机 IPv4、IPv6 地址，其余字段不变；新增字段必须加入比较，否则编译失败。
- `anixops-mesh run` 失败时 stderr 最后一行改为符合设计文档的退出约定：启动冲突为 `{"error":"conflict","conflict":"port_in_use"|"tun_in_use","detail"}`（此前为 `{"error":"busy"}`、无冲突代码），其他运行错误为 `"error":"runtime"`（此前为 `"run"`）。退出码不变（2、3、1）。端到端场景 E10 发现。
- 嵌入式引擎可把组网网络作为 `"type": "mesh"` 出站（`engine-embedded` feature `mesh`，`outbound-mesh` feature `outbound`）：每个网络一个私有 TCP/IP 协议栈，只连本网络成员与当前路由的通告子网，其余目的地址在发包前拒绝；同一 `network.name` 且配置相同的重新构建沿用运行中的网络。暂不进入默认 feature，控制命令与自动分流随后补上。

### Release process

- 发布策略加入版本节奏、候选版（RC）流程、维护分支 `release/X.Y` 与补丁维护规则（`docs/release-strategy.md`），新增兼容性承诺清单（`docs/compatibility-surface.md`）。
- 发布工作流新增 “Release version preconditions”（`.github/scripts/release-version-check.sh`）：手动验证与标签发布都要求 `Cargo.toml` workspace 版本等于发布版本、`CHANGELOG.md` 有该版本小节；自测在 CI `policy-fast` 中运行。
- CI 对 `release/MAJOR.MINOR` 的 push 运行；`release-policy` 与 `release-ci-gate` 接受 `main` 或与版本同一 `MAJOR.MINOR` 的维护分支，其他分支仍拒绝。

### Added

- 组网外部网络桥接（规范 §15.12，需求 R36，内核 0.4）新增独立 crate `mesh-bridge`：`external_bridge { interface, routes, allow }` 的配置校验（单个地址可在 100.64.0.0/10 与 fd7a:115c:a1e0::/48 内，网段须在白名单内且不与这两个范围重叠，拒绝默认路由、主机位非零、名单与通告重叠，各原因码见 `docs/architecture/mesh-bridge.md`）；每个组网网卡一张 nftables 表、整表原子替换：只放行名单内来源到通告地址并做源地址转换，外部网络进来的新连接与名单外来源丢弃并计数；IPv4 转发按需打开并在最后一个桥接拆除后恢复，IPv6 转发只告警不修改；`externalBridge` 状态摘要（`docs/architecture/mesh-status.md` 共用测试向量）只在规则全部装好后更新。CI 新增作业「Mesh external bridge (nftables)」在网络命名空间中用真实 nftables 验证。已接入组网配置与节点程序：`external_bridge` 为每个网络的顶层可选字段（只接受 Linux 完整节点），`routes` 并入本节点的子网通告；节点程序先取主机级锁 `/run/anixops-mesh-host.lock`、探测 nftables 并清除上次运行残留的桥接表，都成功后才声明能力 `mesh_external_bridge`；网络启动后安装桥接、停止时拆除，只改 `allow` 时不重启网络；`GET /v1/mesh` 每个网络给出 `externalBridge`（对象、`null` 或省略），另有节点级 `alerts`（取不到锁时为 `external_bridge_lock_held`）。启动与退出清理、名单收窄时删除经桥接源地址转换的连接跟踪条目。

### Security

- 组网外部网络桥接改为默认关闭（内核 0.3 发布策略：未审计功能默认不可达）：`anixcore` 配置新增 `mesh_external_bridge`（默认 `false`）。关闭时节点程序不取主机锁、不探测、不调用 `nft`、不碰转发开关与连接跟踪，不声明 `mesh_external_bridge`；启动与退出清理只在主机级标记 `/run/anixops-mesh-bridge-active`（第一次安装桥接前写入、清理成功后删除，与表一样重启即消失）存在时持锁运行；任何节点程序（无论开关）看到标记都先清理再建网卡，取不到锁时不清理、保留标记并告警 `external_bridge_lock_held`。
- 组网区域间骨干（规范 §17.3，内核 0.4，尚未审计）改为默认关闭（内核 0.3 发布策略：未审计功能默认不可达）：`anixcore` 配置新增 `mesh_backbone`（默认 `false`）。关闭时不声明 `mesh_backbone`，`PUT /v1/mesh` 带 `backbone` 节时整份请求体返回 400（`backbone_disabled`），运行中的网络不变，节点不承载其他区域的汇总网段。同时修正节点程序能桥接时少报 `mesh_backbone` 的问题：能力列表按桥接与骨干两个条件给出。
- 组网自定义路径（规范 §17.2，内核 0.5，尚未审计）在默认配置下对远端不可达：新增 `node.waypoint_relay`（默认 `false`，需要 `node.relay`）。为 `false` 且网络没有 `routing.paths` 时，节点对 `MeshPathRpc` 回 Error 3，丢弃全部类型 40 包并计数；只有打开该开关的节点才作为途经点（`Capabilities.relay`）。
- anixops-mesh 接管按 #330 复审修复（mesh-node `winstart`、`takeover`）：用户注销后回滚登录自启项时，临时加载该用户的 `NTUSER.DAT` 恢复后卸载，加载不了则该步骤失败并保留，不再当作「已被他人改动」而静默留在关闭状态（L1）；停用计划任务前导出任务定义存入记录，回滚后比较，不同时在报告中注明（L3）；文档写明未检测的自启位置（L2）。L4、L5 留待下一个小版本。

- anixops-mesh 接管按 #329 复审修复（mesh-node `detect`、`takeover`、`host`、`winsvc`、`launchd`，三个安装脚本）：K1 数据来源按所运行的系统选择，Windows 上不再读取 `/proc`、`/etc`、`/var/spool/cron`、`/run/systemd`（在 Windows 上是任何用户可建的 `C:\proc` 等目录，可伪造进程、自启行与导入配置）；K2 Windows 安装脚本对 `%ProgramData%\AnixOps`、`Mesh`、`state` 逐级拒绝链接与非管理员属主，属主设为 Administrators 并整体替换访问列表，程序在 Windows 上读写状态与锁之前逐级检查目录属主、访问列表与联接；K3 macOS 程序改放 `/Library/AnixOps/mesh/bin`；K4 Windows 记录手动进程的 SID，回滚账户不同时不启动；K5 包装服务与 K6 launchd 任务按进程树认领进程；K7 缺少延迟启动标志时从注册表读取；K8 安装脚本区分退出码 1 与 7、文档修正、补 `save record` 测试与 Windows 状态目录的实机测试。
- anixops-mesh 接管按 #321 复审修复（mesh-node `takeover`、`main`、安装脚本）：改动前检查跳过程序自身服务中的进程，带独立网络命名空间的单元由服务管理器停止与恢复（J1）；改动前预估记录大小，结束进程后会超过读取上限时直接拒绝，撤销或回滚后记录保存失败时报告「save record」并以退出码 7 结束（J2）；`--dry-run` 做同样的检查，拒绝时 `outcome` 为新增的 `refused`（退出码 1、不写记录），三个安装脚本在写入任何文件之前先预检（J3）；`forgotten` 只保留最近 64 条（J4）；文档补子命令参数、清空记录的确切含义与 `native_keys_pending` 期间不判失败（J5、J6a）。`detect`、`import`、`takeover`、`rollback` 在 macOS 与 Windows 上开放。
- anixops-mesh 接管按 #318 复审收口（mesh-node `takeover`）：在其他网络命名空间运行的进程改在第一步改动之前检查，发现即失败，不再先停服务、注释自启行后才拒绝（H1）；`rollback --forget-process` 移除的进程保留在记录的 `forgotten` 列表中（H2）；记录超过读取上限 1 MiB 时不写入，避免回滚无法读回（H3）。
- anixops-mesh 接管按 #316 复审修复（mesh-node `takeover`、`host`、命令行）：状态目录从 `/` 起逐级以不跟随链接的方式打开并检查，上级目录必须属于 root 或本用户且他人不可写（粘滞目录除外），`takeover.json` 与备份的读取也经该目录句柄，伪造的记录不能让 rollback 以 root 启动程序（G1）；在其他网络命名空间运行的进程不再被结束，接管报告后失败并回滚，回滚也不会把这类记录的进程启动到主机网络（G2）；结束失败顺序测试改用 pid 10，状态文件的临时文件残留时先删除再写（G3）；新增 `rollback --forget-process PID --confirm`，操作员手工启动进程后移除卡住的记录（G4）。
- anixops-mesh 接管按 #314 复审修复（mesh-node `takeover`、`host`）：撤销与回滚判断副本时不再比较挂载命名空间，宿主单元开了 `PrivateTmp=`、`ProtectSystem=` 等选项或回滚由此类服务执行时不再误判后多启动一份；网络命名空间改为与接管时记录的原进程比较，旧记录与 PID 1 比较（F1）；某个进程结束不了时，其后已结束的进程也全部记录，撤销会把它们重新启动，不再只报告已回滚（F2）；命令行相同但其余信息读不到的进程不再当作“不是副本”，此时不启动、保留步骤待重试（F3）；重启间隔同时读取 `RestartUSecNext`，设了 `RestartSteps=` 时取 `RestartMaxDelayUSec`（F4）；`takeover.json` 与备份经已检查的状态目录句柄写入并改名，不跟随符号链接（F5）。
- anixops-mesh 接管按 #311 复审修复（mesh-node `takeover`、`host`、`detect`，发布流程）：宿主单元重启间隔的判定移到结束进程之前，间隔未知或过长时不结束任何进程；结束进程途中失败时先等过该间隔再撤销，撤销不会与宿主单元各起一份（E1）；判定「已在运行」要求同一用户、不在容器内、同一挂载与网络命名空间，读不到的进程不算（E2）；等待新进程报告时被信号打断按剩余时间继续（E3）；锁文件经已打开的状态目录描述符检查并 `openat`（E4）；发布校验 buildinfo 的文件、目标、版本与提交，新增 scope 名与等待启动、锁的真实系统测试（E5）。
- anixops-mesh 接管按 #309 复审修复（mesh-node `takeover`、`host`，发布流程）：宿主单元已把程序重新拉起时，撤销与回滚不再按原命令行再启动一份（D1）；`RestartUSec` 带小数（如 `1.500000s`）时正确解析（D2）；锁文件打开时不跟随符号链接，状态目录须为本用户所有且他人不可写（D3）；发布与 CI 构建为每个程序生成 `.buildinfo.json`，记录确切的 `rustc -V` / `cargo -V`，随程序一起证明与发布（D4）；mesh-node 声明 `rust-version = "1.89"`（D5）；回滚重启的进程在执行程序前先进入独立的 systemd scope（D6）。
- anixops-mesh 接管按 #305 复审修复（mesh-node `takeover`、`host`、`detect`）：状态目录的锁改为固定文件上的内核建议锁，持有进程退出即释放，不再判断与删除陈旧锁，两次接管不会同时持锁（N1）；宿主单元会重启程序时，等待其重启间隔后再确认，间隔未知或过长时接管失败并回滚（N3）；回滚重启的进程保留附加组，并在 systemd 主机上放入独立的临时 scope（N4）；文档改正宿主单元中进程的回滚说明（N2）。
- anixops-mesh 接管与导入按 2026-11-25 内部审计（#297）修复（mesh-node `detect`、`takeover`、`cmdline`、`source`、`convert`、`net`、`host`）：手动进程所在的宿主 systemd 单元（如 `cron.service`）不再被停用或停止，只结束该进程（H1）；无法展开的启动参数只报告位置，不输出取值（M1）；回滚失败后记录只保留没撤销成功的步骤，`rollback` 只重试这些步骤（M2）；持有进程已不存在或不是本程序的陈旧锁自动清除（M3）；手动进程以原环境变量、用户和组重启（M4）；备份不可读时只还原被注释的行，已手工还原的行视为已恢复（L1）；没写端口的对端需确认，不再假定默认端口（L2）；报告中的地址去掉凭据、路径与参数（L3）；单个文件 1 MiB、配置目录 64 个文件上限（L4）；`--address` 与原固定地址不同时需确认（L8）；OpenRC 服务只在运行时才计划停止（L5）；安装脚本 GNU wget 只走 https（L9），CI 新增 `sh -n` 与 shellcheck（L7）。

- `anixcore` 管理接口默认只许回环地址（node-runtime `ManagementSettings::check` / `bind`，第三方审计 2026-11-25 CORE-01）：管理接口是明文 HTTP，Bearer 令牌可以改入站、用户、出站与规则，此前配置层允许绑定任意地址，绑到其他设备可达的网络且未另加加密时，能观察链路的一方可取得可复用的管理令牌。现在 `management.listen` 不是回环地址（含 `0.0.0.0`、`::` 和 IPv4 映射的非回环地址）时 `anixcore run` 与 `anixcore check` 拒绝启动，错误信息不含令牌；确需跨主机管理时经 SSH 或 VPN 落到本机回环，或显式设置 `"insecure_public": true`（启动时打印警告）。空令牌也在启动前拒绝。行为变化：已有把管理接口绑在非回环地址上的部署升级后需要改成回环或加 `insecure_public`。测试：`config::tests::management_*`。
- 全部工作流的第三方 Action 固定到完整提交 SHA 并注明版本标签（第三方审计 2026-11-25 REL-02）：此前发布、证明等持有写权限或证明签发权限的作业使用 `actions/checkout@v4`、`actions/download-artifact@v4`、`actions/attest@v4` 等可变标签，标签被改指会改变发布时执行的代码。现在新增 `.github/scripts/workflow_policy.py`（带自测），在 CI `policy-fast` 与发布 `release-policy` 中检查所有工作流和复合 Action：未固定完整 SHA、缺版本注释或使用 docker Action 一律失败；`.github/dependabot.yml` 每周以 PR 形式提出 Action 更新。固定的版本与之前各标签当时解析到的版本相同，不升级大版本。

- 脚本 `$httpClient` / `$task.fetch` 的 `method` 必须是 HTTP token（script-runtime、engine-embedded `mitm::http_client`）：此前方法名只转成大写就写进请求行，带空格或 CRLF 的方法能在同一条连接上拼出第二个请求或改写请求头。现在方法名必须满足 RFC 9110 token 规则且不超过 32 字节，否则脚本收到 `networkcore: invalid $httpClient method`，不建立连接。合法的自定义方法照常发送。测试：host 与隧道客户端单元测试、conformance 用例 `http-client-method-injection`、`http-client-method-override`。（engine-native-01）
- 显式 HTTP 代理的 `CONNECT` 只解密 `[MITM] hostname` 命中的主机（engine-native `forward_http_connect_tunnel_via_socks_outbound`）：此前开启 HTTPS 解密后，经显式代理的所有 TLS 连接都被终止并用本地 CA 签发证书，不在列表里的银行、系统服务等也被解密；签发失败时连接直接关闭。现在先按插件的 hostname 列表判定，不在列表里的主机原样中继（新状态码 `engine.native.runtime.http_proxy_tls_mitm_hostname_bypassed`），无法终止时也改为中继（`..._tls_mitm_passthrough`）。行为变化：linux-cli 的 `--enable-https-mitm` 不再解密插件没有列出的主机。测试：`http_proxy_connect_outside_the_mitm_hostname_list_is_relayed_without_decryption`、`http_proxy_connect_that_cannot_be_terminated_is_relayed_instead_of_closed`。（engine-native-11）
- Windows TUN 模式不再经其他网卡泄漏 DNS（platform-windows `tun`，新模块 `dns_guard`）：此前只给 TUN 网卡设了 IPv4 DNS，没有 IPv6 DNS，也没有阻止其他网卡的 DNS；Windows 会同时向各网卡的 DNS 服务器查询，以物理网卡地址发出的查询绕过隧道，运营商或路由器能看到所有域名，先到的真实答案还会让按域名分流失效。现在 TUN 有 IPv6 地址时同时设置 IPv6 DNS（`WindowsTunSettings::dns6`，默认 `fdfe:dcba:9876::2`，必须是网卡 IPv6 子网内的另一个地址，由隧道应答）；`block_outside_dns`（默认开启）在 Windows 筛选平台的动态会话里于 IPv4/IPv6 连接层只放行经 TUN 网卡、本进程（引擎自己的上游查询）和回环的 53 端口，其余一律阻止，网卡关闭前先移除，进程退出时系统自动移除。安装失败不影响隧道，`WindowsTun::outside_dns_blocked`、`outside_dns_block_error` 报告状态。显式向局域网 DNS 发起的查询同样被阻止。说明见 `crates/platform-windows/README.md`「TUN mode」。
- Windows 系统代理不再改机器级 WinHTTP，并完整保存与恢复 WinINet（platform-windows `system_integration`）：此前 `apply_system_proxy` 把机器级 WinHTTP 代理也设成本机端口，客户端崩溃或被结束后 Windows Update、Defender、证书吊销检查等系统服务一直指向不存在的端口，且该设置在“设置”里看不到；WinINet 只保存 `ProxyEnable`/`ProxyServer`/`ProxyOverride` 三个值，开着自动配置脚本（PAC）或自动检测的网络里浏览器根本不走代理，恢复后 PAC 也不会回来，拨号 / VPN 连接各自的代理从未处理。现在应用只写当前用户的 WinINet：LAN 与每个 RAS 条目分别记录标志、服务器、例外列表与 PAC 地址，写入代理并关闭 PAC 与自动检测；恢复时只写回仍保持写入值的连接，用户之后改过的不覆盖；WinHTTP 只读不写。`WindowsProxySnapshot` 新增 `winhttp_untouched`、`applied`、`connections`（均带默认值，旧快照照常读取）；旧快照恢复 WinHTTP 前核对它仍是当时写入的值，“原值”本身是残留时改为无代理。新增 `read_winhttp_proxy`、`restore_winhttp_proxy_if_unchanged`、`read_current_user_connection_proxies`、`read_current_user_effective_proxy` 与 `WindowsEffectiveProxy::routes_through`，客户端可据此清理旧版本残留、在 PAC 或组策略让流量绕过代理时提示改用 TUN。说明见 `docs/architecture/windows-platform-integration.md`「系统代理」。
- 用户经节点转发的 DNS 回包不再影响其他用户的路由（node-runtime `domains`、`egress`）：此前经节点转发、源端口为 53 的任何 UDP 回包都会写进所有用户共享的地址到域名映射，既不核对本会话是否发过对应查询，也不限制条数；任何用户都能用自己控制的 DNS 服务器把常用 IP 映射成命中阻断或中转规则的域名，让其他用户按 IP 发起的连接被误阻断或送往错误出口，还能持续写入挤掉其他用户的映射；满载后每插入一条都要在全局锁下两次全表扫描。现在转发的 DNS 回包只写进该 UDP 会话自己的映射（每会话最多 512 条），只用于该会话自己的 UDP 路由与阻断；节点共享映射只接受自带解析器的入站经 `DomainCache::record` 写入的答案，任何用户都写不进去，按 IP 查名时先查节点映射、再查会话映射，会话自己的答案不能改掉节点已知地址的名字来绕过阻断。会话内仍只记录与本会话转发的查询（服务器地址、事务 ID、问题名，最多 64 个、10 秒超时）匹配的回包且只接受一次，一个回包最多记录 16 个地址；两种映射满载时都按写入先后淘汰，均摊 O(1)。行为变化：没有 SNI / Host 的按 IP TCP 连接不再按客户端经节点转发的 DNS 答案选路（TCP 连接与 UDP 会话之间没有可信的归属关系），只按节点映射或只按 IP 路由；会话映射只在 DNS 查询与后续数据走同一 UDP 会话时生效（例如一个 Shadowsocks UDP 关联），每个目的地址单开 UDP 会话的协议（VLESS / Trojan / VMess 的 UDP over TCP）几乎命不中会话映射，按 IP 发起的 UDP 流因此通常只按节点映射或 IP 路由；`EgressStatus::mapped_addresses` 只统计节点映射。客户端选用的解析器本身是否可信无法由节点判断，会话映射只保证一个用户的答案只影响他自己。测试：未请求、来源不符、事务 ID 或问题名不符、超时的回包都不入表；一个会话学到的映射不改变另一会话和节点映射的路由，节点映射优先；一个会话灌满自己的映射不淘汰节点映射和其他会话的条目；单个回包的记录上限，满载插入耗时与淘汰顺序。
- 直连 UDP 每个会话对同一域名和端口只解析一次（node-runtime `direct`）：此前每个数据报都调用一次系统解析，阻塞线程池被占满，轮换 A 记录还会让同一个 QUIC 流发往不同服务器。现在会话内第一次解析的地址一直沿用（每会话最多 1024 个目标，先进先出淘汰），解析失败记 5 秒；私有地址过滤和 `block_cidrs` 仍对每个数据报检查。
- Linux 信任证书只安装 CERTIFICATE 块（platform-linux `trust`）：此前只拒绝 `BEGIN PRIVATE KEY`，RSA / EC / ENCRYPTED 私钥与证书合并的 PEM 会以 0644 写入系统信任目录和快照。现在出现任何其他 PEM 块整体拒绝，信任文件显式 0644、快照 0600。
- 局域网共享不再让其他设备经 DIRECT 访问本机（engine-embedded，新模块 `lan_guard`）：此前 `LanClients` 把手机请求的目标原样交给分流器，规则（如 `IP-CIDR,127.0.0.0/8,DIRECT`、`GEOIP,LAN,DIRECT`）或直连模式让目标走 DIRECT 时，同一网络的任何设备都能用 `CONNECT 127.0.0.1:<端口>` 访问本机只监听回环的服务（数据库、Docker API、开发服务器、客户端控制与指标端口），也能经本机其他网卡（Docker 网桥、VPN、mesh）进入内部网段；HTTPS 解密接管的连接同样绕过。现在来自非回环对端的共享流（含解密接管路径）在路由之后、拨号之前检查：拒绝回环、未指定、链路本地、组播与广播地址（含 IPv4 映射形式），`localhost` 与 `*.localhost`，以及本机全部网卡地址（含手机连到共享所用的那个地址：主机防火墙挡住该网络的、监听所有网卡的服务，如 SMB、RPC、只对专用网络开放的开发服务器，不能经代理从本机绕过防火墙访问；该地址上只放行共享自己的端口，供设置页使用）；域名先由内核解析（有 `dns` 段用它，否则系统解析），检查解析结果并按检查过的地址拨号，挡住 DNS 重绑定；解析到 Fake-IP 段的地址也拒绝。拒绝以 `PermissionDenied` 返回，连接列表错误为 `lan_share_local_target`。本机程序（回环客户端）、经代理节点的流、以及用户 `redirects` 显式改写主机的流不受影响（需要让手机访问本机开发服务器时，用 `redirects` 显式写出）。`start_lan_share` 新增可选 `block_private_networks`（默认 `false`），开启后也拒绝 RFC 1918、`100.64.0.0/10` 与 IPv6 ULA 目标，`LanShareStatus` 回报该开关。
- 常见格式导入不再丢掉 TLS、REALITY、传输层与 Shadowsocks 插件参数（config-core、node-import）：这些格式的读取器此前只取协议名、地址、端口和凭据，`tls: true`、`servername`、`skip-cert-verify`、`reality-opts`、`network: ws` + `ws-opts`、某种格式的 `tls=true`/`ws=true`、另一种格式的 `over-tls=true`/`transport=ws`、第三种格式的 `obfs=wss`/`over-tls` 等全部被忽略，VLESS 节点因此生成为明文 TCP 出站（UUID 与目标地址明文发出），VMess 变成无 TLS、Trojan 丢掉 SNI 与 skip-cert-verify，却都被报告为可运行；带插件的 Shadowsocks 节点（`ss://...?plugin=`、YAML 订阅格式的 `plugin`、常见格式的 `obfs=`、另一种格式的 `obfs-name=`）以裸 SS 运行。现在各读取器把这些选项拼成等价分享链接的字段，走与分享链接相同的映射，同一节点从任一格式导入得到与分享链接相同的出站；无法承载的选项（HTTP/1.1 头部混淆、未知传输、ECH、未知 XHTTP 设置）写入 `proxy.unsupported_option`，Shadowsocks 插件按名字写入 `shadowsocks.plugin`（不存插件参数），node-import 把这些节点放进 `unsupported` 并给出固定原因，不再降级运行；SIP002 `@host:port/?plugin=` 链接不再因端口后的 `/` 被跳过。Trojan、VMess 带 REALITY 设置的节点报不支持（此前以普通 TLS 连接）。VMess `none`/`zero` 加密按 `auto` 运行。客户端已保存的出站是旧导入结果，需要刷新订阅或重新导入才会更新；订阅里出现不支持的节点时 `routing` 照旧不导出。因此 `engine-embedded::nodes::single_node_envelope` 在没有选中节点时改用第一个本构建能运行的节点（此前固定取第一个节点，订阅首个节点不支持就整份配置失败），全都不能运行时返回第一个节点的原因；显式选中的节点仍按原样报错。Shadowsocks 插件的不支持原因改为 `shadowsocks plugins (obfs, websocket, shadow-tls) are not implemented yet`。字段对照见 `docs/architecture/` 下的订阅运行源契约文档。
- 证书固定端到端生效（config-core、node-import、transport-tls 与 TLS/QUIC 出站）：订阅里的证书固定此前到不了引擎。Hysteria2 `pinSHA256` 与另一种写法的 `pcs`（整张证书的摘要）被存进公钥固定的元数据键，`certificate_public_key_sha256` 存下了却没有代码读取，`certificate_sha256`、`fingerprint`、`server-cert-fingerprint-sha256`、`tls-cert-sha256` 与 `tls-pubkey-sha256` 没有解析；node-import 不输出固定，`TlsSettings` 没有固定字段，`insecure` 直接接受任何证书。于是“`insecure=1` + 固定”的自签节点实际不校验证书，路径上的中间人可以冒充服务端，拿到 Hysteria2 密码、TUIC UUID 与令牌、Trojan 密码和 VLESS / VMess UUID。现在：
  - config-core 新模块 `certificate_pin` 解析两种写法（64 位十六进制，大小写均可、字节间可带 `:` 或 `-`；base64，标准或 URL 字母表、带不带填充）。整张证书的摘要存入新键 `tls.certificate_sha256`（逗号分隔的小写十六进制），公钥（SubjectPublicKeyInfo）摘要存入 `tls.certificate_public_key_sha256`（逗号分隔的标准 base64），上面各格式都解析；不是 SHA-256 摘要的值原样保留，交给导入时拒绝。旧目录在 `tls.certificate_public_key_sha256` 下存的十六进制值仍按整张证书的固定读取。
  - node-import 把两类固定写成出站的 `pinned_certificate_sha256` / `pinned_public_key_sha256`（十六进制列表；没有固定的节点出站 JSON 与之前相同）。值不是 SHA-256 摘要、或节点没开 TLS 却带固定时，该节点报不支持，不会去掉固定运行。分享链接导出写出 `pcs` / `pinSHA256`；公钥固定没有分享链接写法，导出报错而不是丢掉。
  - transport-tls：`TlsSettings` 新增 `pinned_certificate_sha256`、`pinned_public_key_sha256` 与 `parse_sha256_pins`，`client_config` 改用 `CertificateCheck` 校验：有固定时叶子证书必须命中其中一个（只认叶子证书，链上其他证书谁都能附上）；不带 `insecure` 时先过 WebPKI 再比固定，带 `insecure` 时固定取代 WebPKI。`insecure` 不带固定仍接受任何证书（握手签名照样校验），构建这样的客户端时记一条 `tracing` 警告，只含服务器名，每个名字每个进程一次。QUIC（Hysteria2、TUIC、XHTTP over HTTP/3）用同一份配置。
  - `trojan`、`vless` / `vmess` 的 `tls`、`hysteria2`、`tuic` 与 `http`（`"tls": true`）出站接受这两个列表，值不是摘要时构建失败（`<类型> certificate pins are invalid`）；`http` 不开 TLS 却带固定也构建失败。REALITY 不受影响。说明见 `crates/engine-embedded/README.md`「Server certificates」。
  - 客户端已保存的出站 JSON 是旧导入的结果，不带固定；重新导入订阅后才会带上。
  - 测试：transport-tls 单元测试（带 / 不带 `insecure` 时固定命中与不命中、只认叶子证书、公钥固定、证书解析失败、摘要解析、警告去重）与真实 TLS 握手测试；Hysteria2、TUIC 进程内服务端验证固定命中时能连、不命中时服务端收不到密码或 UUID，工厂接受与拒绝固定；HTTP 工厂；config-core 各格式的解析；node-import 导入、旧数据兼容、拒绝与分享链接往返。
- tls-mimic 的 ECH GREASE 与真实浏览器一致（`fingerprint`、`profile`、`ja`）：
  - 封装密钥 `enc` 此前是 32 个随机字节，约一半连接最高位为 1、其余又约一半落在扭曲曲线上，真实浏览器（真实 X25519 密钥对）不可能这样发，单条 ClientHello 就能被看出伪造。现在每条连接生成新的 X25519 密钥对，`enc` 是规范的曲线上公钥，且不复用 key_share 的密钥。
  - Firefox / Firefox ESR 此前沿用 Chrome 的负载长度（从 144、176、208、240 中随机取，AEAD 恒为 AES-128-GCM），约 3/4 的连接与同版本 Firefox 不一致，ESR 每条都不一致（真实为 239）。`ech_grease` 现在是 profile 数据（`EchGreaseShape`）：`payload_lengths` 随机取长度（Chrome、Edge，裸 `"ech_grease"` 即此形态，旧 profile 与 bundle 不受影响），或 `inner_padding`（`max_name_len`、`rounding`：`rfc9849` / `legacy`）按浏览器会加密的 ClientHelloInner 计算长度（服务器名补到 100 字节、按 32 取整、加 16 字节标签，续连时计入 pre_shared_key）；`aeads` 每条连接随机取一个。内置 Firefox 用 `rfc9849` 并在 AES-128-GCM 与 ChaCha20-Poly1305 间随机，ESR 用 `legacy`；首连且服务器名不超过 100 字节时分别恒为 240、239，与 `tests/data` 抓包一致。
  - 带新键的 profile 会被不认识这些键的旧版本整包拒绝（与 `hybrid_x25519` 相同）；下发 Firefox profile 的 bundle 需按客户端版本制作。
  - `ja` 新增 `Hello::ech_outer`、`is_x25519_public_key`、`ech_grease_from_hello`；`spec_from_hello` 从抓包推出 ECH 的负载长度规则与 AEAD。抓包对照（`browser_fingerprints`）新增：ECH 的 AEAD 与负载长度须是 profile 规则对该 ClientHello 能产生的值、我们的 `enc` 须是 X25519 公钥、长度不含随机成分的 profile（Firefox、Safari）整条 ClientHello 长度须与浏览器相等。
  - 测试：各带 ECH 的指纹多次生成 `enc` 均为曲线上的规范公钥且互不相同；Chromium 系长度与 AEAD；Firefox / ESR 服务器名 1–100 字节、长名字与续连时的长度和 AEAD 分布；JSON 解析、往返与非法取值；曲线判定的已知点与抓包；从抓包推出的规则与内置 profile 一致。

### Added

- 组网内网域名反向区（规范 §15.9.2 第 1、7 条；outbound-mesh `dns::reverse`）：反向区由虚拟网段推算，与私有地址白名单取交集、按标签边界展开、每个网络至多 256 个，超出时告警 `reverse_zones_truncated`；PTR 只在这些区内应答，区内查不到为 NXDOMAIN 或空应答，区外交还原有解析链；`Names::match_domains` 给出后缀与反向区供 `tunnel.dns.matchDomains`。
- 组网内网域名解析（需求 R28，规范 §15.9.2；outbound-mesh `dns`，mesh-node `managed`、`serve`）：网络配置接受 `dns` 节（`enabled`、`suffix`、`region`、`names`、`resolver_address`），不合规的名字条目跳过并列入 `refused`；名字规范化内嵌面板同一份 Unicode 15.1.0 表（SHA-256 校验，规范 §22.5 全部向量写成测试）；名单由下发条目与成员自报主机名组成，重名返回全部地址并标出、下发在前；应答 A、AAAA、PTR，短名先本地区后其他地区，单标签只查本地区，TTL 5 秒，每种记录最多 32 个地址（UDP 置 TC），对 `mesh.internal` 与网络内的反向域从不外发。完整节点在虚拟网卡上应答发往 `resolver_address` 53 端口的 UDP 与 TCP 查询，其他名字回 REFUSED；地址等于本机时不拦截并告警 `resolver_address_conflict`。`dns` 变化不重启网络。`GET /v1/status` 的 `features` 增加 `mesh_dns` 与 `mesh_resolver_address`。
- 组网内网域名与宿主组、状态（需求 R28）：`host_groups` 各组地址段跟在虚拟网段之后纳入可应答网段与反向区，`host_groups` 变化时立即重建名单；`PUT`/`GET /v1/mesh` 每个网络另给 `names` 与 `refusedNames`（只在 `dns.enabled` 时给出，空时省略）。
- anixops-mesh 无 Agent 设备扩展到 macOS 与 Windows（R31）：受管组网、`enroll`、`device`、`device-status`、`subnet-request` 在 Linux、macOS、Windows 构建中都编译并列入 `capabilities`，行为与退出码相同。macOS 状态目录 `/Library/Application Support/AnixOps/mesh/device`（安装器建为 root:admin 0710，程序自建为 0700；`instance_id` 等文件一律 0600），状态套接字属组 `admin`；Windows 状态目录 `%ProgramData%\AnixOps\Mesh\device` 由 `enroll` 一次性创建并只对 SYSTEM 与 Administrators 开放，状态接口为按状态目录命名的命名管道（本机 Users 只能连接与读写请求，拒绝远程客户端，以首个实例创建；客户端只请求 `FILE_GENERIC_READ | FILE_WRITE_DATA`，非管理员也能读取状态；只信任 SYSTEM、Administrators 或本人所有的管道，并禁止服务端冒充）。状态接口绑定失败时记录 `status_socket` 后每 10 秒重试，成功时记录 `status_socket_bound`。macOS 以 launchd 守护进程 `com.anixops.mesh.device` 运行（`KeepAlive` 以 `token` 存在为条件，令牌失效后不再拉起；`Umask` 077；日志 `/Library/Logs/anixops-mesh-device.log` 为 root:admin 0640，`--purge` 一并删除）；Windows 以服务 `AnixOpsMeshDevice` 运行（复用 `service_windows`，退出码 8 报告为正常停止使恢复操作不重启，标准错误写入状态目录的 `device.log`）。新增安装器 `install-device-macos.sh`、`install-device-windows.ps1`（放置程序、接入、注册并启动服务，`--uninstall`/`-Uninstall` 删除服务与程序，状态目录默认保留），CI 在 macos-26 与 windows-latest 上以模拟面板（私有 CA）冒烟测试安装、接入、上报、重复安装、令牌吊销与卸载。受管组网在这两个平台上暂不做主机转发与防火墙改动（与 Linux 相同）。
- anixops-mesh 无 Agent 设备（R31、R32、R35，仅 Linux 与 OpenWrt 构建；`capabilities` 在这些构建中列出下列命令）：`enroll` 以一次性凭据接入并保存设备令牌与首份配置；`device` 常驻服务在同一进程运行受管组网，每 60 秒（加 0–5 秒随机偏移）读取配置、每 60 秒以及状态变化时（至多每 10 秒）上报，401 时停止网络并删除令牌后以退出码 8 结束，面板不可达时退避至 10 分钟，429 按 `Retry-After`；`subnet-request` 申请通告局域网网段；`device-status` 经本机状态套接字（`status.sock`，0660，属组 `anixops-mesh`，读写超时 3 秒）读取快照。传输只用 HTTPS，证书按内置公共根证书或 `--ca-file` 校验，连接 10 秒、整个请求 30 秒超时，不跟随重定向，应答体上限 1 MiB。`device_key` 在发出接入请求前写入 `device.json`，应答丢失后重试沿用同一值。
- anixops-mesh 无 Agent 设备与面板交换的数据层（mesh-node `device`，R31）：接入与读取配置的应答按固定字段白名单整份校验（多余字段、非 `managed` 网络、名称不是 `mesh-<地区>` 一律拒绝，拒绝原因只含字段名与规则）；面板网络转为与 Agent 相同的 `PUT /v1/mesh` 分层配置（按本机能力决定 `dns` 与 `resolver_address`）；上报体由受管组网状态生成（`tag` 换回地区代码、按网络名附静态公钥、顶层 `features`、不报入区申请）；`--control` 只接受 `https://主机[:端口]`；凭据、令牌、时延参数校验；失败退避 60 秒起至 10 分钟与 `Retry-After`；通告网段申请体（至多 16 个内网网段，主机位非零拒绝，不做规范化）与已批准网段（各网络 `subnets.advertise` 的并集）。传输与常驻服务随后接入。
- anixops-mesh Windows 发布随附 `wintun.dll`（amd64、arm64，Wintun 0.14.1 原样，固定 SHA-256，附许可证；CI 核对 PE 架构），`install-windows.ps1` 新增 `-WintunUrl`/`-WintunSha256` 并装到程序旁边，服务设 `sc.exe failureflag` 使失败重启对服务专用错误生效；macOS 文档注明网卡为 `utunN`（配合 #344）。
- 文档 `docs/deploy/mesh-device.md`：无 Agent 组网设备（R31、R32、R35）的程序侧约定，即 `enroll`、`device`、`device-status` 子命令、状态目录、配置读取与上报、字段白名单校验、令牌失效与退避、本机状态套接字、OpenWrt 软件包与 LuCI 插件。
- 部署文档补超大旧网不建桥的检查（#321 复审 J6b，规范 §11.2、§15.11.1）：桥接节点先以普通成员加入旧网、实测成员数与同步超限告警，超过 4096 个节点或 8 MiB 时不建桥并报告 `legacy_network_too_large`。
- anixops-mesh 接管 Windows 计划任务与登录自启项（mesh-node `winstart`、`detect`、`takeover`，R12 内核 0.4）：计划任务以 `schtasks.exe /End` 结束、`/Change /DISABLE` 关闭，回滚 `/ENABLE` 后 `/Run`；`Run` 键与启动文件夹的自启项按 Windows 自己的启动项设置（`Explorer\StartupApproved`）关闭，回滚恢复原值，已被他人改动时保留现状；未登录用户的启动文件夹只报告。
- anixops-mesh 接管支持 Windows（mesh-node `winsvc`、`detect`、`takeover`、`host`、`cmdline`，R12/R32 内核 0.4）：进程从系统进程表读取（命令行、工作目录、完整环境变量与运行账户），检测以该程序运行或在数据文件中点名的服务；接管先 `sc.exe stop` 再禁用，回滚逆序恢复启动方式后启动，服务进程不单独重启；其他账户运行的手动进程在任何改动之前报告并失败。新增 `install-windows.ps1`（服务 `AnixOpsMesh`，数据目录仅 SYSTEM 与 Administrators 可访问）。
- anixops-mesh 接管支持 macOS（mesh-node `launchd`、`detect`、`takeover`、`host`，R12/R32 内核 0.4）：进程从系统进程表读取（`proc_pidpath`、`KERN_PROCARGS2`、`proc_pidinfo`），检测 `/Library/LaunchDaemons` 与各用户 `~/Library/LaunchAgents` 的 launchd 任务；接管先 `launchctl bootout` 再 `disable`，回滚逆序 `enable` 后 `bootstrap`，任务自己的进程不再单独重启；所有用户共用的代理只报告。新增 `install-macos.sh`（launchd 系统守护进程，状态放在不经符号链接的 `/Library/AnixOps/mesh`）。
- anixops-mesh 的 macOS 与 Windows 发布产物（`build-mesh-node.sh`、release、CI，R32 内核 0.4）：每个标签附带 `aarch64-apple-darwin`、`x86_64-apple-darwin`、`x86_64-pc-windows-msvc.exe`、`aarch64-pc-windows-msvc.exe` 程序与 macOS、Windows 安装脚本，各有 `.sha256`、构建信息与制品证明；CI 新增「Mesh node desktop build」，检查 macOS 只链接系统库、Windows 不依赖 C 运行库 DLL。
- 组网 Agent 托管接口 `GET` / `PUT /v1/mesh`（node-runtime 新模块 `mesh`，outbound-mesh 新模块 `status`；issue #300）：`PUT` 收 `{"networks": [网络配置 + "tag"]}`，每项是 `config_version` 1 的组网配置加 `tag`（`mesh-<地区代码>`，地区代码 2–16 位小写字母、数字或连字符），整体替换当前网络，`{"networks": []}` 停止全部；任一项无效（含重复的 `tag` 或 `network.name`、超过 64 个网络、未知字段）整份 400，不应用任何部分。应答与 `GET` 相同：`instance_id` 与每个网络的 `tag`、`running`、`error`、`address`、`forward_secrecy`、`peers[{address, subnets, via, hops, latency_ms, forward_secrecy}]`、`rejected_advertisements`、`overlaps`、`alerts[{code, address, peer, detail}]`（`address_conflict`、`address_unmanaged`、`start_refused`），字段名与面板 `mesh.status` 一致。应答与错误信息都不含网络密钥：JSON 错误只给字段名与位置，不回显取值。内核经 `Node::with_mesh` 装入 `MeshControl` 后，`GET /v1/status` 的 `features` 才列出 `mesh`（及实现给出的 `mesh_dns` 等）；未装入时两个接口回 404，Agent 继续上报 `unsupported`。本次只有接口层，组网驱动实现 `MeshControl` 后接入。测试：`tests/mesh_api.rs`（替换、读取、整份拒绝、不含密钥、未装入时 404）与两个模块的单元测试。
- 组网节点程序 `anixops-mesh`（`apps/mesh-node`，[docs/deploy/mesh-node.md](docs/deploy/mesh-node.md)）：检测、导入、接管与回滚现有组网程序，Linux 一条命令安装脚本。发布附带 x86_64 与 aarch64 的静态 musl 程序和安装脚本，各有 `.sha256` 与制品证明；CI 新增「Mesh node static build」用同一构建脚本验证两种架构。
- 内网 SOCKS5 入站与入站到期（新 crate `inbound-socks`，node-runtime `SOCKS_TYPE`、`InboundConfig::expires_at_ms`）：面板可经 Agent 在出口节点上临时开启一个 SOCKS5 入站，让同一内网（组网虚拟地址、局域网）的设备经它访问外网。`"type": "socks"` 强制用户名密码认证（RFC 1929，密码 16–255 字节，至少一个用户），只服务 `CONNECT`（`BIND`、`UDP ASSOCIATE` 回复“命令不支持”），只应答来自内网地址的客户端；节点只允许它监听内网地址（回环、RFC 1918、`100.64.0.0/10`、链路本地、IPv6 ULA，不接受 `0.0.0.0` / `::` 或公网地址），并且必须带 `expires_at_ms`，最多七天后。任何入站都可以带 `expires_at_ms`（Unix 毫秒，必须在未来）：到期时节点关闭监听和全部连接，从 `GET /v1/inbounds` 中移除（列表显示该字段），标签可以再次使用。`GET /v1/status` 的 `features` 新增 `inbound_expiry`，`types` 列出 `socks`。测试：`inbound-socks` 单元与回环测试（认证、错误凭据、方法协商、不支持的命令与地址类型、连接失败回复、移除用户断开连接、流量计入用户），node-runtime `tests/socks.rs`（监听地址与到期规则、到期断开并释放标签、任意入站到期）。
- 断开后查看抓包与打包导出（engine-embedded `capture_viewer`、`capture::archive`、`capture::storage`、`control`、`ffi`）：新的抓包查看器在客户端自己的进程里、不启动引擎打开已保存的会话：同一套抓包命令（`set_capture_storage`、`capture_sessions`、`load_capture`、`delete_capture`、`clear_capture`、`capture`、`capture_requests`、`capture_connection`、`capture_exchange`、`capture_h2_frames`、`export_capture`）加上 `connections`（由会话内容拼出，全部列为已结束，规则与出站留空），拒绝开启实时抓包和 `save_capture`；Rust 入口 `control::handle_capture_viewer`、`capture_viewer::control`，C 入口 `networkcore_ios_capture_viewer`（feature set 6，请求最长 96 MiB，失败时 `out` 带固定文案 `{"error"}`）。隧道自己保管密钥的平台（Apple）用新引擎命令 `copy_capture`（`session`、`key_base64`）把会话用 App 的密钥重新封装后取走，查看器用 `import_capture`（`session`、`data_base64`）收下：新密钥打不开或损坏的文件不落盘，同 id 覆盖；运行中的引擎拒绝 `import_capture`。每次引擎运行有自己的会话 id（`capture` 状态新增 `run_session`）：`copy_capture` 不带 `session` 时把内存里的当前抓包直接按 App 的密钥封装成这个 id（不需要隧道的存储），`save_capture` 新增 `run`，把当前抓包存成这个 id（覆盖）；这样 App 在连接期间取走的副本和隧道断开时的保存是同一个会话，后者随后覆盖前者。查看器的 `load_capture` 保留会话里的连接 id，App 断开前看到的连接断开后还能找到。`export_capture` 新增 `zip` 格式：`README.txt`（中英说明、是否已遮盖）、`connections.json`（每条连接的目标、时间、流量与其中请求的方法、URL、状态和大小）、`capture.har`（有解密请求时）、`capture.pcapng`，遵循同一 `redact`；ZIP 自己写（deflate，UTF-8 文件名，不需要 ZIP64），不新增依赖。
- 节点体检（engine-embedded 新模块 `checkup`，`local-proxy` feature，见 `docs/architecture/node-checkup.md`）：经节点出站测多轮“连接 + TLS 握手”（冷 / 热分开）与 HTTP 请求的中位数、抖动和失败率；可选多连接下载吞吐（每秒曲线、峰值、到量即停）与下载期间的负载下延迟（`bloat_ms`）。口径与 AnixOps Speedtest 一致，只在用户发起时运行，失败只给固定代码。
- 规则类型补齐，兼容常见规则语法（config-core `routing`/`routing_import`/`redirect`、engine-embedded `routing`/`control`/`dns`/`config`）：新规则 `SRC-PORT`（发起连接的源端口，单个或 `起-止`；隧道是应用的源端口，本地代理是客户端端口）、`HOSTNAME-TYPE`（`IPV4`、`IPV6`、`DOMAIN` 带点的域名、`SIMPLE` 不带点的名字；连接带域名时按域名算，IPv4 映射地址算 IPv4）、`SUBNET`（`SSID:`、`BSSID:`、`ROUTER:`、`TYPE:WIFI|WIRED|CELLULAR` 或网段，按 `set_network` 报告的网络匹配，网络未知时不命中）、`DEVICE-NAME`（按来源地址查用户给设备起的名字，不区分大小写）、`CELLULAR-RADIO`（蜂窝网络的制式，如 `LTE`、`NR`），`PROTOCOL` 新增 `STUN`（UDP 到 3478、3479、5349、19302–19309）、`DOH`、`DOQ`（与常见规则语法一致，只匹配内核自己经代理发出的 DoH/DoQ 查询，用来挑它们走哪个出口，应用的连接不命中）。`FINAL,<目标>,dns-failed`：IP 规则需要解析而解析失败时交给 FINAL 的目标（`RouteMatch::FinalAfterResolveFailed`，连接列表与命中计数记为 `FINAL (dns-failed)`），不带时照旧拒绝。设备名来自配置 `routing.devices`（`{IP: 名字}`，最多 256 个）或新控制命令 `set_devices`（可超过 4 KiB 短请求上限），`devices` 读回；`set_network` 新增 `radio`；`test_route` 新增 `source_port`。订阅导入接受这些规则类型与 `PROTOCOL`，保留 `FINAL` 的 `dns-failed`。`SUBNET`、`DEVICE-NAME`、`CELLULAR-RADIO` 不能用于目标改写。`RouteQuery` 新增 `source_port`、`dns`，`NetworkContext` 新增 `radio`，`RoutingModel` 新增 `final_dns_failed`，`RuleLine::Final` 新增 `dns_failed`，`RoutingEnvironment` 新增 `device_name`，`FlowSource` 新增 `port`，`RoutedOutbound` 新增 `dns_outbound_as`、`set_devices`、`devices`、`parse_devices`，`Dispatcher` 新增 `dns_outbound_as`，`dns::Upstream` 新增 `rule_protocol`。
- 规则测试器与每条规则的命中计数（engine-embedded `routing`/`control`）：运行时控制新增 `test_route`（`host`、可选 `port`、`network`、`address`、`process`、`url`、`user_agent`、`source`），用当前生效的规则和策略组判定这样一条连接由哪条规则决定、经哪些策略组到哪个出站，不建连接、不计数；域名遇到需要地址的规则而没给 `address` 时返回 `needs_address`，规则脚本不运行、按不命中算。`rule_hits` 按顺序列出每条规则（插件规则在前）和 FINAL 的目标、命中次数与最近命中时间，`clear_rule_hits` 清零；计数在 `RoutingTable::hits` 里用原子计数、不加锁，热重载规则后从零开始（看 `generation`）。新增 `RoutedOutbound::{test_route, rule_hits, clear_rule_hits}`、`RouteTest`、`RuleHitsView`、`RuleHit`。
- 包隧道支持 `PROCESS-NAME`（engine-embedded `process`/`tunnel`，Linux 与 Windows）：隧道里的 TCP 流按应用套接字的两端（`/proc/net/tcp{,6}`、`GetExtendedTcpTable`）、UDP 流按应用绑定的本地地址（新 `process::udp_process_name`：`/proc/net/udp{,6}`、`GetExtendedUdpTable`，精确地址优先于通配地址）查出进程名交给分流，此前隧道流量从不带进程名。仅在配置用到 `PROCESS-NAME` 时在阻塞线程上查；macOS/iOS（Network Extension）与 Android 的隧道仍查不到（`process::TUNNEL_LOOKUP` 为假），客户端据此提示规则不生效。
- `IP-ASN` 规则与缺数据提示（config-core `routing`/`rule_set`/`routing_import`、engine-embedded `routing`/`control`）：新规则 `IP-ASN,<号>`（`13335` 或 `AS13335`，可带 `no-resolve`），`RuleMatcher::IpAsn` 经新的 `RoutingEnvironment::ip_asn_matches` 匹配，引擎在名为 `asn-<号>` 的规则集网段里查地址；订阅导入常见格式的 `IP-ASN` 规则。下载的规则集里 `GEOIP`、`IP-ASN` 行不再计入 `skipped`，作为集内规则保留。内核不内置 GeoIP/ASN 数据（只有客户端按需引用的 `geoip-cn`），所以运行时控制 `rule_sets` 新增 `missing`：规则和规则集里 `GEOIP`、`IP-ASN` 用到但配置里没有的 `geoip-<cc>`/`asn-<号>` 集名（`RoutedOutbound::missing_data_sets`，最多 64 个），客户端据此提示用户按 URL 导入，不再静默不命中。
- 规则集行为兼容常见规则语法（config-core `routing`/`rule_set`/`routing_import`、engine-embedded `rule_sets`）：①集里有网段时，只有域名的连接先按集里的域名匹配，没命中再解析一次域名匹配网段（此前从不解析，“国内 IP 列表 → 直连”这类规则对域名连接不生效），`RULE-SET,<名>,<策略>,no-resolve` 关闭解析；解析失败同 IP 规则一样拒绝。`RoutingEnvironment` 新增 `rule_set_needs_address`、`rule_set_rules`，`RuleMatcher` 新增 `wants_address`、`accepts_no_resolve`。②内置某种格式的 `LAN` 集（`localhost`、`.local`、私有/共享/环回/链路本地网段），配置同名集时以配置为准；导入某种格式配置时 `RULE-SET,LAN` 指向它，`RULE-SET,SYSTEM`（内容未公开）跳过并给出诊断；导入的 `RULE-SET` 保留 `no-resolve`。③下载的 classical 列表里 `DOMAIN-WILDCARD`、`PROCESS-NAME`、`USER-AGENT`、`URL-REGEX`、`DST-PORT`、`SRC-IP`、`IN-PORT`、`PROTOCOL` 及其逻辑组合不再丢弃，作为 `RuleSet::rules` 按整条连接匹配（每集最多 4096 条），并相应开启进程查找与解密后按请求分流；集容纳不了的行（`IP-ASN`、`SCRIPT`、`RULE-SET`、`GEOIP`、`GEOSITE`、格式错误）按类型计入 `rule_sets` 状态的新字段 `skipped`，客户端可据此提示，不再静默失效。`RuleSetStore::replace` 多一个 `skipped` 参数。导入订阅时被跳过的规则（不支持的类型、`SYSTEM` 等）也不再只留在内部诊断里：`node-import` 的报告新增 `routing_warnings`（最多 32 行），客户端可直接显示。另修复桌面与 Android 的订阅分流丢规则集的问题：`engine_embedded::nodes::routing_envelope` 只写规则与策略组，订阅里的 `RULE-SET` 指向的远程集没有进入配置，引擎因此拒绝整份分流配置，客户端静默退回单节点；新增 `routing_envelope_with_sets` 把 `ImportedRouting::rule_sets` 一并写入 `routing.rule_sets`。
- 本地混合入站支持 SOCKS5 `UDP ASSOCIATE`（`inbound-mixed`）：`MixedSettings::udp`（默认关闭）打开后，在监听地址上开一个中继 UDP 套接字，按目标经新的 `ClientConnector::open_client_udp` 建 `UdpFlow`（每个关联最多 64 个目标），只接受客户端 IP 与首个源端口的数据报，回包带客户端请求的目标地址（域名保持域名），丢弃分片，TCP 控制连接断开即结束。`engine-embedded` 的本地代理把它交给 `Dispatcher::open_udp_flow`，与隧道 UDP 同样走分流规则、`block_quic` 和连接列表。统计新增 `udp_associations`。用途：测速端经 anx-proxy 做 HTTP/3（QUIC）延迟探测。
- 桌面隧道多线程运行时（engine-embedded `tunnel`）：包隧道原本整个跑在一个 current-thread tokio runtime 上，桌面多核吞吐从未测过、也用不上多核。新增 `limits.worker_threads`（0 = 按平台默认，1–16）：macOS、Windows、Linux 默认每个 CPU 一个工作线程（最多 4 个），各条流的转发、加解密与出站 I/O 分到多个核上；iOS、Android 恒为 1 个线程，构建里不含多线程调度器，内存不变。`tunnel_bench` 新增 `--workers`，`perf.yml` 的隧道基准新增同一 runner 上 1 线程对 4 线程的对比表（“Tunnel threads”）；F2/F3/F7 门槛按桌面默认的多线程运行时测。
- 服务端先发言协议不再等首包（engine-embedded 新模块 `first_payload`）：包隧道里新 TCP 连接原本在 80/443 以外的端口上都要等应用首包最多 100 ms 再连出口，SMTP、FTP、POP3、IMAP、MySQL、VNC 这类服务端先发言的协议每条连接白白多 100 ms。现在 21、25、110、119、143、587、3306、5900 端口直接连出；其他目的地址加端口若整段等待里应用一个字节都没发，就记住 30 分钟（最多 1024 个，满了丢最早的），之后的连接不再等。80/443 照旧等首包（最多 1 s）且从不记入，保证 SNI / Host 嗅探与 HTTPS 解密不受影响。隧道统计新增 `tcp_first_wait_skipped`（跳过等待的连接数）。
- MITM 解密后按请求路由（engine-embedded `mitm::request_route`，HTTP/1.1 与 HTTP/2）：规则里有 `URL-REGEX` 或 `USER-AGENT`（含插件规则与逻辑规则内）时，解密连接里的每个请求都按自己的 URL 与 `User-Agent` 重新分流（此前只对明文 HTTP 的首个请求生效）：与连接相同的出站走已开的源站连接；`REJECT` 在本地回 `403` 不出设备（记 `rejected`）；其他出站时 HTTP/1.1 换一条经该出站的源站连接，HTTP/2 为该出站另开一条源站连接（每个 App 连接最多 4 条），只把这个流送过去，其他流不受影响；连不上回 `502`（记 `connect_failed`）。新连接照常出现在连接列表里并带命中的规则。没有这类规则的配置每个请求零额外开销。单独一行的 `URL-REGEX,<正则>,<节点或策略组>`（某种格式写法）现在是合法的分流规则，订阅导入和插件 `[Rule]` 里的这种行也随之导入；指向 `REJECT`/`REJECT-*` 的 `URL-REGEX` 照旧归 HTTPS 解密的拦截处理。`engine_outbound` 新增 `RequestRouter` 与 `TcpOutbound::request_router`（缺省 `None`），`Dispatcher` 新增 `request_route`。
- 策略组自愈（engine-embedded `routing`、config-core `routing`）：连接经 url-test / fallback / load-balance / round-robin 组的成员建立失败时立即只重测该成员（同一成员 10 秒一次），失败即换成员、通过则不动；`reset_network` 清空全部测速结果与 url-test 当前成员（回答新增 `health_forgotten`），之后有连接经过没有结果的组时立即测它，切网前开始的测速结果作废；测速组新增 `evaluate_before_use`（组没有结果时连接最多等 6 秒测完再选成员，某种格式的 `evaluate-before-use` 可导入）；url-test 的 `tolerance_ms` 生效（此前只校验不使用）：当前成员不比最快的慢超过容差就不换，避免相近节点来回切换。新策略组类型 `subnet`：`default` 加有序的 `network_rules`（`SSID:`、`BSSID:`、`ROUTER:`、`SUBNET:`、`TYPE:WIFI|WIRED|CELLULAR`、`CELLULAR`），按客户端经新控制命令 `set_network`（`type`、`ssid`、`bssid`、`router`、`addresses`）报告的当前网络选目标，可包含其他组；某种格式的 `subnet` 与旧 `ssid` 组可导入。Wi-Fi 名与 BSSID 不进日志、列表与导出。`PolicyGroupSpec` 新增 `evaluate_before_use`、`network_rules` 并实现 `Default`；引擎配置的 `members` 改为可省略（`subnet` 组不写）。
- `SCRIPT` 分流规则（兼容常见规则语法的规则脚本）：`routing.scripts` 按名称配置本地脚本文件（`path`、`argument`、`timeout_secs` 1–3 秒），`SCRIPT,<名称>,<策略>` 在走到该规则时运行脚本，`$request` 给出 `hostname`、`destIP`、`destPort`、`sourceIP`、`inPort`、`processName`、`protocol`、`userAgent`、`url`，`$done({matched: true})` 即命中，失败或超时按不命中。脚本在阻塞线程池运行（同时最多 2 个，堆 4 MiB，无网络）。`config_core::routing` 新增 `RuleMatcher::Script`、`RouteMatch::ScriptPending` 与 `RoutingEnvironment::script_matches`；script-runtime 新增 `ScriptPhase::Rule`、`ScriptRuleRequest`、`ScriptInvocation::rule` 与 `ScriptMutation::matched`；engine-embedded 新增 `rule_scripts`、`RoutedOutbound::with_rule_scripts` 与热重载拒绝码 `unknown_script`。
- 绑定网卡的直连（兼容常见配置的 `direct, interface=...` 写法，公司 VPN 场景）：`{"type":"direct","interface":"<名称>"}` 让该直连出站的每个连接只从指定网卡出去（Linux/Android `SO_BINDTODEVICE`，macOS/iOS `IP_BOUND_IF`/`IPV6_BOUND_IF`，Windows 按适配器别名 `IP_UNICAST_IF`/`IPV6_UNICAST_IF`）。网卡每次连接时查找，VPN 后起也能用上；网卡不存在时连接失败（`NotFound`），绝不改走其他网卡。域名用系统解析器解析。此类出站不能再套 `via`。新增 `engine_embedded::interface`。
- `SRC-IP`（别名 `SRC-IP-CIDR`）与 `IN-PORT` 分流规则：`SRC-IP` 按发起连接的客户端/应用地址（地址或网段）匹配，`IN-PORT` 按客户端连上的本地监听端口匹配（包隧道不命中）；也可用在逻辑规则、`redirects` 与订阅导入里。`RouteQuery` 新增 `source`、`in_port`；`Dispatcher` 新增 `connect_origin_flow`、`open_origin_udp_flow`、`with_origin_request` 与 `FlowOrigin`，`RoutedOutbound::route_network_flow` 多一个 `FlowSource` 参数。
- 嵌入式 DNS 能力补齐（engine-embedded，见 `docs/architecture/embedded-dns.md`）：
  - 新上游 `udp://host[:53]`（随机 id、1 秒重发至多 3 次、丢弃 id / 问题不符的数据报、截断或出站不支持 UDP 时改走 TCP）与 `quic://host[:853]`（DNS over QUIC，RFC 9250，ALPN `doq`，证书始终校验；握手跑在出站的 UDP 流上，可直连也可经节点，连接按上游与出站复用、多查询并发、无 keep-alive）。新 cargo feature `dns-quic`（默认开启，含 `dns-tls`），engine-embedded 新增对 `transport-quic` 的依赖（`Cargo.lock` 没有新包）。`transport-quic` 新增 `flow::FlowSocket`（quinn 跑在 `UdpFlow` 上）、`QuicConnector::connect_over` 与 `without_keep_alive`。
  - 多上游竞速：`default` 与 `rules[].server` 可以写 2–4 个上游的列表，同时发出，第一个 NOERROR 立即采用；NXDOMAIN 等其他上游都结束才采用，所以公网与公司解析器放在一起也能解析公司域名。
  - 回退：新字段 `fallback`（一个上游或列表），选中的上游全部失败或只回 SERVFAIL / REFUSED 时再问；NXDOMAIN 不回退。
  - 设备解析器：`url` 写 `system` 的上游始终直连，问 `system_servers`（客户端填入的物理网络解析器地址，最多 8 个，竞速）或在没有地址时用系统解析器（只答 A / AAAA）。用于公司 VPN 的分流 DNS 与回退。
  - Fake-IP IPv6：`dns.fake_ip.range6`（如 `fc00::/18`，`/8`–`/96`）配了之后 `AAAA` 也回假地址（同一槽位、TTL 1 秒），`Dispatcher` 同样还原；不配时与之前一样回空应答。`FakeIpPool` 新增 `assign6`、`has_ipv6`。
  - 新模块 `dns_client`（竞速与回退，隧道与 `PolicyResolver` 共用）、`dns_quic`；`dns::exchange` 的连接池参数改为 `dns_cache::DnsPools`，`Upstream::target` 改为返回 `Option`，`DnsServerView` 新增 `fallback`，`DnsRuleConfig.server` / `DnsConfig.default` 改为 `DnsServerRef`（单个名字的旧配置不变）。
  - CI：engine-embedded 的单 feature 矩阵新增 `dns-quic`。
- 苹果平台系统代理监听（engine-embedded 新模块 `system_proxy`，`local-proxy` feature）：包隧道运行时新增控制命令 `system_proxy`、`start_system_proxy`（可选 `port`，缺省 8890，被占用时自动换空闲端口并在回答里报告实际端口，`0` 总是自动选）、`stop_system_proxy`，回答 `{"running","host","port","https_decryption","accepted","rejected","active","accept_errors"}`。监听只绑 `127.0.0.1`、不要凭据，连接走隧道同一个分发器（分流、连接列表、抓包、HTTPS 解密都一样），可在隧道启动前打开（客户端先拿到端口再应用接口设置），运行时停止或释放时一并关闭；整机 WireGuard 隧道不支持。iOS / macOS 的隧道用它注册系统 HTTP 代理（`NEProxySettings`），遵守代理设置的 App 不再经过用户态 TCP/IP 栈。macOS 上配置有 `PROCESS-NAME` 规则时按本机进程名分流。
- 代理监听上的明文 HTTP 请求也能匹配 `URL-REGEX` 与 `USER-AGENT`：inbound-mixed 的 `ClientConnector` 新增带缺省实现的 `connect_client_with_first`（建连前已知的首包：明文 HTTP 的 origin-form 请求头，或隧道请求随带的首段载荷），engine-embedded 的分发器新增 `connect_client_flow`。桌面本地代理与新的系统代理监听都用它，此前经代理的明文 HTTP 只按目标匹配。
- REJECT 系列分流策略（兼容常见规则语法）：规则目标新增 `REJECT-NO-DROP`、`REJECT-DROP`、`REJECT-TINYGIF`（另一种格式的 `REJECT-IMG` 同义），订阅与插件导入不再把它们并成 `REJECT`。`REJECT-DROP` 不回应（包隧道 TCP 保持到应用关闭或 60 秒，同时最多占 `max_tcp_connections` 的 1/8；UDP 不回 ICMP；本地代理不回复），`REJECT-TINYGIF` 对明文 HTTP 请求和 HTTPS 解密后的请求回 1x1 GIF。防重试风暴：同一主机 30 秒内被 `REJECT` 拒绝超过 10 次后按 `REJECT-DROP` 应答，`REJECT-NO-DROP` 不升级。`config_core::routing::PolicyTarget::Reject` 与 `RouteOutcome::Reject` 改为带 `RejectKind`；`RouteInfo` 新增不序列化的 `reject` 字段；新增 `engine_outbound::reject`（`rejected`/`rejection`/`hold`/`tiny_gif_response`）与 `engine_embedded::reject`。
- 分流（`egress`）故障转移：`PUT /v1/egress` 的路由新增可选的 `fallbacks`（与 `server` 同结构的中转出口列表）。连接按 `server`、`fallbacks` 顺序尝试，每个出口连接限时 3 秒，失败即换下一个；失败的出口跳过 30 秒（`EXIT_DOWN`），到期后重新尝试、连上即恢复。全部被跳过时仍按顺序逐个尝试。UDP 流走第一个未被跳过的出口。没有 `fallbacks` 的路由行为不变（只多了 3 秒的出口连接限时）。
- 重放用本机代理（engine-embedded 新模块 `replay_proxy`，`local-proxy` feature）：桌面本地代理与包隧道运行时新增控制命令 `replay_proxy`、`start_replay_proxy`（可选 `decrypt`，缺省 `true`：`mitm` 主机表内的 HTTPS 也解密，客户端需信任 `mitm` 根证书）与 `stop_replay_proxy`，都回答 `ReplayProxyStatus`（`running`、`host`、`port`、`username`、`password`、`https_decryption`、计数）。监听只绑 `127.0.0.1`、端口由系统选、凭据每次启动随机生成且必须带（SOCKS5 或 HTTP Basic），其他 App 借不到；连接走同一个 `Dispatcher`，以进程名 `Replay` 出现在连接列表与抓包里。用于 Android 等客户端自身流量不经隧道的平台重放抓到的请求；停止运行时同时停止该监听。
- 抓包会话加密落盘（engine-embedded `capture::storage`）：新控制命令 `set_capture_storage`（`dir`、`key_base64` 为客户端保存在 Keychain / 系统密钥库里的 32 字节密钥，内核不落盘；可选 `retention_days`，缺省 7，1–365）、`save_capture`（可选 `name`）、`capture_sessions`、`load_capture`（`session`，用该会话替换内存中的抓包并关闭实时抓包，交换重新编号，`dropped_before_seq` 覆盖之前的行）与 `delete_capture`。会话文件 `<保存时刻毫秒>-<随机>.anxcap`，元数据（名称、时间、连接数、请求数）与连接内容分两段各自用 ChaCha20-Poly1305 封装，列表只解元数据；换了密钥打不开的会话标 `unreadable`。超过保留期的文件按文件名里的时间在设置存储、每次保存与每次列出时删除，打不开的也照删。会话 id 只能是数字、`-` 与十六进制，不能指向别的路径。`ring` 改为 engine-embedded 常驻依赖（`Cargo.lock` 不变）。
- 嵌入式 MITM 支持 HTTP/2（engine-embedded `mitm::http2`，iOS / macOS / Windows / Linux / Android 共用）：App 的 ClientHello 提供 `h2` 时，先以 `h2`、`http/1.1` 连源站，再按源站选中的协议给 App 证书握手，所以请求不在两个版本之间转换；`h2` 两侧都用已有的 `h2` crate，每个流与 HTTP/1.1 消息走同一套改写钩子与抓包（`http_version` 为 `HTTP/2`）：没有规则读取的 body 按流控逐帧转发（含 trailers，gRPC 双向流照常），规则读取的 body 整块持有至 1 MiB，更大的不改写原样转发（`too_large`），`text/event-stream` 边到边转（`streaming`）；请求其他 authority 回 `421`，`CONNECT` 回 `405`。为守住 Network Extension 内存，每条连接最多 16 个并发流、每流接收窗口 128 KiB、连接窗口 1 MiB、每流发送缓冲 128 KiB，所有流在本连接的任务里运行不另起任务。`engine_outbound::sniff` 新增 `client_hello_alpn`。engine-embedded 的 `mitm` feature 新增依赖 `h2`、`http`、`bytes`（均已在 `Cargo.lock` 中）。
- 抓包导出补齐与请求列表（engine-embedded `capture`）：`export_capture` 的 `format` 新增 `curl`（shell 脚本）、`code`（`language`：`python` requests / `javascript` fetch / `swift` URLSession / `kotlin` OkHttp / `go` net/http）、`postman`（Collection v2.1）与 `insomnia`（export v4），可选 `exchange`（与 `id` 一起，只导该连接 `http` 列表里的一条）；所有格式默认脱敏（`redact`，缺省 `true`，应答新增 `redacted`）：`Cookie`、`Set-Cookie`、`Authorization`、`Proxy-Authorization` 及名字含 token / secret / password / passwd / api-key / apikey / api_key / session / signature / credential 的请求头、查询参数、JSON 与表单字段值换成 `<redacted>`，pcapng 里解密连接的 HTTP 文本与明文 HTTP/1 连接的头部同样处理。新控制命令 `capture_requests`（可选 `since_seq`、`limit` 缺省 500 最多 2000、`filter`）一行一个解密的 HTTP 交换（`seq`、`connection_id`、`index`、`method`、`url`、`host`、`status`、`note`、`http_version`、时间、两侧 body 大小、响应类型），附 `last_seq` 与 `dropped_before_seq` 供增量刷新；`filter` 是各客户端共用的表达式（`host:`、`url:`、`path:`、`method:`、`status:`（`4xx`、`>=400`、`none`）、`type:`、`version:`、`note:`、`size:`（`>10k`）、`header:`、`body:`、裸词、`-` 取反、`OR`、引号），解析失败回 `{"error": {"code": "invalid_filter", "at"}}`。`capture_connection` 的 `http` 项新增 `seq` 与 `http_version`。抓包仍只含应用自己的数据与解密后的 HTTP，出站协议（含 ANX）的线上字节不会进入抓包与任何导出。
- 手机连电脑抓包（engine-embedded 新模块 `lan_share`，`local-proxy` feature）：桌面本地代理与包隧道运行时新增控制命令 `lan_share`、`start_lan_share`（可选 `port`，缺省 8899，`0` 自动选；可选 `username` + `password`）与 `stop_lan_share`，都回答 `LanShareStatus`（`running`、`port`、本机局域网 IPv4 `addresses`、二维码用的 `url`、`https_decryption`、`certificate`、计数）。共享是在 `0.0.0.0` 上的第二个 SOCKS5/HTTP 监听，走同一个 `Dispatcher`，所以分流、抓包、连接列表和 MITM 解密都对手机生效；手机的连接以进程名 `LAN <手机地址>` 出现。只应答回环、RFC 1918、100.64/10、链路本地和 IPv6 ULA 来源（`inbound_mixed::PeerFilter::PrivateNetworks`）。同一端口提供设置页：浏览器直接打开 `http://<电脑>:<端口>/` 或经代理打开 `http://cert.anixops/`（后者显示“代理已生效”），页面给出要填的代理地址、iOS / Android 步骤，以及 `mitm` 段根证书的下载：`/ca.mobileconfig`（iOS 描述文件）、`/ca.crt`（DER）、`/ca.pem` 和 SHA-256 指纹；只给证书，不给私钥。`inbound-mixed` 新增 `MixedSettings.peers`、`MixedSettings.pages`（`ClientPages`、`PageRequest`、`PageResponse`）和 `MixedStats.pages`；原有调用方不受影响。Linux 上 engine-embedded 新增对 `libc` 的依赖（`Cargo.lock` 不变）。
- 抓包查看与导出（engine-embedded，新模块 `capture`，默认关闭）：控制命令新增 `capture`、`set_capture`（`enabled`，可选 `max_total_bytes`）、`clear_capture`、`capture_connection`（`id`）与 `export_capture`（`format` 为 `pcapng` 或 `har`，可选 `id`，文件以 base64 放在应答里，直接写进一个缓冲区，不经 JSON 值）。打开后每条新的 TCP 连接 / UDP 流保留每个方向前 64 KiB 的应用负载，被 MITM 接管的连接改为保留解密后的 HTTP 请求与响应（body 各 64 KiB，流式转发的 body 经 `Conn` 的 tap 边转发边保留，不改变转发方式）；全部内容共用一个内存预算（缺省 2 MiB，最多 16 MiB），超出先丢最早的连接。连接列表新增 `captured`（只在为 `true` 时出现）。pcapng 用合成的 IPv4/IPv6 TCP、UDP 包和名字解析块，Wireshark 可直接打开；HAR 1.2 给浏览器开发者工具、Charles、Proxyman 导入。MITM 连接经 tokio task-local 关联到它连向源站的那条连接。`base64` 改为常驻依赖（`Cargo.lock` 不变）。见 `docs/architecture/ios-embedded-runtime-ffi-boundary-design.md`「Runtime Control」。
- 屏蔽 QUIC 开关（engine-embedded）：运行时配置顶层新增 `block_quic`（缺省 `false`），控制命令新增 `block_quic` 与 `set_block_quic`（`{"cmd":"set_block_quic","enabled":true}`，回答 `{"block_quic": bool}`），运行中切换不重启隧道、已建立的流不变。打开后所有模式（含 `direct`）下发往 UDP 443 的新流都被拒绝，连接列表显示规则 `BLOCK-QUIC`、出站 `REJECT`、错误 `quic_blocked`（指标的 `result` 同名）；包隧道对被拒数据报回 ICMP 端口不可达，浏览器与 App 立即回落 TCP，从而经过 MITM 解密和域名规则。判断用应用请求的端口，`redirects` 改写不影响。见 `docs/architecture/ios-embedded-runtime-ffi-boundary-design.md`「Runtime Control」。
- 引擎指标（Prometheus 文本格式 0.0.4）：engine-embedded 新增 `metrics` 模块与控制命令 `{"cmd":"metrics"}`，回答 `{"content_type", "text"}`。内容为流量总量与速率、按 TCP/UDP 的活动 / 已开 / 已关连接数（已关按结果 `ok`、`rejected`、`connect_failed` 分列）、路由模式、策略组当前选择与 url-test 延迟、规则集条目数与远程下载失败、运行时长和版本；不含主机、地址、进程和出站设置。`"anonymous": true` 时策略组、成员和规则集名换成序号（`group_1`、`member_2`），供 iOS / macOS 诊断导出使用；桌面客户端在本机回环端口提供同一文本。手写格式，不引入指标库。`ConnectionTracker` 新增 `counters()`。
- 规则热重载（双缓冲）：engine-embedded 控制命令新增 `reload_rules`（`{"cmd":"reload_rules","rules":[…],"dry_run":false}`），运行中整份替换路由规则行，不重启隧道。编译好的规则放在一个 `RoutingTable` 里，`RoutedOutbound` 只持有指向当前表的指针；每次分流取一次当前表直到描述完这条连接，新表在旁边按启动时同样的检查编译好后一步换上（`RoutedOutbound::reload_rules`）。节点、策略组、select 选择、延迟、规则集和所有已打开的连接都不动，所以不断连接、不丢包；换表前开的连接保留原出站，之后的连接按新规则。新规则只能引用已配置的节点、策略组和规则集，必须以 `FINAL` 结尾；不合格的列表不改变运行中的规则，回答 `{"reloaded": false, "error": {"line", "code"}}`，`line` 是第一条坏行的下标（0 起），`code` 为 `syntax`、`unknown_target`、`unknown_rule_set`、`final_not_last`、`final_missing`、`too_many_rules`、`line_too_long` 之一，不回显规则文本。`dry_run` 只做检查，供客户端编辑器标错行。MITM 插件规则和全局目标在新表上照旧生效。`reload_rules` 是唯一可以超过 4 KiB 的控制请求，上限 1 MiB（`control::MAX_RELOAD_REQUEST_LEN`，iOS FFI 同步）。
- `tls-mimic` 指纹扩到 6 个并用真实浏览器校验：新增 `Fingerprint::Edge`（`edge`，Edge 157）、`Fingerprint::Firefox`（`firefox`，Firefox 160：无 GREASE、固定扩展顺序、`X25519MLKEM768` + `X25519` + `P-256` 三个 key share、delegated_credentials、record_size_limit）与 `Fingerprint::FirefoxEsr`（`firefox-esr`，Firefox 153 ESR），`chrome` 按 Chrome 157.0.8103.78 稳定版补上 `0xca34` 扩展；客户端新增 `P-256`（secp256r1）ECDH key share。新模块 `tls_mimic::ja` 计算 JA3、JA3N（扩展排序后的 JA3）与 JA4，并能从抓到的首包反推出指纹 JSON（`spec_from_hello`）；`examples/fp_capture` 在本地端口收浏览器的首包并打印这三个值。新 workflow `browser-fingerprints.yml`（每周、tls-mimic 改动时、手动）在 ubuntu 上抓 Chrome / Edge / Firefox / Firefox ESR，在 macOS 上抓 Safari（`nscurl`）与 iOS 模拟器，逐个比对 JA4、JA3N 与（不打乱扩展的浏览器）JA3，不一致即失败并打印由首包得出的指纹，抓到的首包作为 artifact 保留 3 天。导入分享链接时 `fp=firefox`、`fp=edge` 用各自的指纹（此前回落 Chrome）。`chrome-nopq` 没有可抓的浏览器（Chrome 已不认 `--disable-features=PostQuantumKyber`），只由合同测试检查。
- WireGuard 可作为按规则使用的出站（新 crate `outbound-wireguard`，engine-embedded 的 `wireguard` feature 同时注册它）：`routing.outbounds` 里的 `"type": "wireguard"` 节点不再被拒绝，能和其他节点一样放进规则与策略组、经 `via` 被别的节点借道（它自己不能走 `via`）。每个节点一个 boringtun 会话、一个受保护的 UDP 套接字和一套私有 smoltcp 协议栈（地址取自必填的 `local_address`，IPv4 / IPv6 各取第一个），TCP 与 UDP 都在这套栈里打开，不动系统路由；没有连接 60 秒后停止驱动。`allowed_ips` 按 WireGuard 的 cryptokey routing 双向生效：目标不在其中的连接 / UDP 流直接失败（`PermissionDenied`），隧道里出来的包源地址不在其中就丢弃；缺省为 `0.0.0.0/0, ::/0`，可写成 wg-quick 的逗号分隔行。域名目标走 `dns`（隧道内的 DNS 服务器，必须在 `allowed_ips` 内），没配时用系统解析。另有 `reserved`（WARP 的 3 个保留字节）、`mtu`、`persistent_keepalive_secs`、`tcp_buffer_bytes`；健康信息只报是否在跑、上次握手距今秒数和最近的错误。单个 `outbound` 的整机 WireGuard 隧道不变。订阅导入：`wireguard://` 链接新增 `allowedips`、`reserved` 参数（`control-domain` 新增 `wireguard.allowed_ips`、`wireguard.reserved`），`node-import` 把 WireGuard 节点转成出站（此前报“未实现”）。测试：`outbound-wireguard/tests/loopback.rs` 用进程内 boringtun 中心节点，覆盖两个节点之间 IPv4 / IPv6 的 TCP 往返、UDP 回射、`allowed_ips` 拒绝目标与丢弃来源。
- Fake-IP（engine-embedded，`dns.fake_ip`，默认关闭）：包隧道对 `A` 查询立刻回 `range`（默认 `198.18.0.0/15`，前 256 个地址留给隧道接口与 DNS）里的假地址，TTL 1 秒，`AAAA` 与 `HTTPS` 查询回空应答；`hosts` 优先，内置例外名单（局域网、NTP、STUN、captive portal、Apple 推送等，`default_filter`）和自定义 `filter`（`name`、`+.name`、`time.*.com`）里的名字照常解析。`Dispatcher` 在改写与分流前把连到假地址的 TCP / UDP 换回 `域名:端口`，域名规则因此对所有协议生效，走代理时由节点解析；分到 DIRECT 时用 `dns` 段（`PolicyResolver`）解析真实地址再直连，结果落在假网段内则拒绝。映射表（新模块 `fake_ip`）最多 `max_entries` 条（默认 65536），满后按 CLOCK（近似 LRU）回收，随运行时保留、跨隧道重启；未命中（有嗅探名字时用它继续）、嗅探名与映射不符、回收了 10 分钟内用过的地址都计数，见 `RuntimeStatus.fake_ip`，假应答计入 `TunnelStatsSnapshot.dns_fake`。`tests/fake_ip_memory.rs` 用计数分配器验证 10 万条映射低于 50 MB。见 `docs/architecture/embedded-dns.md`「fake-ip」。
- 多路回落（常见的 `fallbacks` 写法）：VLESS、Trojan、AnyTLS 入站新增 `"fallbacks"` 列表，每项 `{"name", "alpn", "path", "dest", "xver"}`，把不是本协议用户的连接按 TLS 握手的 SNI（`name`，不区分大小写）、协商出的 ALPN（`alpn`）以及首包是 HTTP/1.x 请求时的路径（`path`，不含 query）送到不同的回落目标。`dest` 是 `host:port`（IPv6 地址须带方括号，否则拒绝配置）或本机端口（数字或字符串）；`xver` 为 1 / 2 时先向目标写一条 PROXY protocol 头（复用 `engine_inbound::proxy_protocol` 的编码，地址是客户端地址与它连到的入站地址），缺省 0 不写。条件全部成立的规则里条件最多的胜出，一样多时取靠前的；没有条件的规则是默认项，原有的单个 `"fallback"` 照常可用，就是这条默认项（两处都给默认项时拒绝配置）；没有规则命中时连接照旧保持并丢弃输入。实现只有一处 `engine_inbound::fallback`（`Fallbacks`、`FallbackRule`、`ConnInfo`）：服务循环改调 `StreamInbound::accept_with`（默认转给 `accept`），整连接入站用 `ConnectionContext::conn()`，`inbound-transport` 的 TLS 层把 SNI 与 ALPN 填进去。REALITY 之下，通过 REALITY 认证但不是 VLESS 用户的连接同样按规则回落（没通过认证的仍去 `handshake` 站点）；WS / gRPC 等传输层之后只有 `path` 与默认项能命中。节点的私网目标过滤放行 `fallbacks` 的 `dest`，`GET /v1/status` 的 `features` 列出 `fallbacks`。不支持 Unix socket 目标。
- 服务端 XHTTP over HTTP/3：VLESS、VMess、Trojan 入站配了 XHTTP `transport` 且 `tls` 的 `alpn` 含 `h3` 时，除 TCP 上的 HTTP/1.1、HTTP/2 外，还在同一端口号的 UDP 上以 QUIC 提供 HTTP/3（证书相同，复用 `transport-quic` 与已有的 `h3` 依赖）；没有新的配置项，TCP 一侧提供 `alpn` 中其余的协议（只写 `h3` 时为 `h2`、`http/1.1`）。三种模式（`packet-up`、`stream-up`、`stream-one`）与会话表都沿用现有的 XHTTP 服务端，同一会话的请求可以分别走 HTTP/3 和 HTTP/2；用户流量、限速、设备数、XUDP、多路复用与 TCP 一侧相同。`transport-xhttp` 新增 `XhttpServer::serve_quic`，`engine-inbound` 新增 `StreamInbound::packet`（入站在同端口 UDP 上的 QUIC 一侧）和 `ConnectionContext::new`，`inbound-transport` 新增对 `transport-quic` 的依赖（`Cargo.lock` 没有新包）。`GET /v1/status` 的 `features` 新增 `xhttp_h3`。限制：REALITY 上不提供；TCP 监听总是保留；`accept_proxy_protocol` 与 `max_connections` 只作用于 TCP 一侧。顺带修复：HTTP/2 连接在下载未结束时断开，其 XHTTP 会话此前留在会话表里，现在随代理流一起移除。客户端互通表新增主流实现的 `vless-tls-xhttp-h3`、`vless-tls-xhttp-h3-stream-up`、`vless-tls-xhttp-h3-stream-one`。
- 服务端多路复用（mux）支持 `h2mux` 与 padding：常见客户端实现的 `multiplex`、`smux` 在未指定 `protocol` 时用的就是 `h2mux`，此前这类连接会被关闭，客户端必须显式选 `smux` 或 `yamux`；现在三种协议都可用，入站仍无需配置。`h2mux` 是会话请求之后直接在该连接上跑的 HTTP/2（没有自己的 TLS 或升级）：客户端每开一条流发一个 CONNECT 请求，服务端立即回 200，请求体与响应体承载流数据，流内的请求与状态字节和 smux / yamux 的流相同；HTTP/2 用 `Cargo.lock` 里已有的 `h2` crate（`engine_inbound::mux::h2mux`），每流接收窗口 256 KiB、随转发读取归还，连接窗口按 256 条流留足，互不拖累；非 CONNECT 请求回 400，无法服务的流被 reset。会话请求带 padding 标志（版本 1）时跳过请求自带的填充，并按 padding 约定处理双方各自的前 16 次写入（`LENGTH PADDING DATA 填充` 记录，之后为原始字节），对三种协议都生效（`engine_inbound::mux::padding`）。每条流仍走同一套转发、限速、计费与 QoS，每条连接最多 256 条流。仍不协商 TCP Brutal。`GET /v1/status` 的 `features` 新增对应的 h2mux 能力项。客户端互通表新增 `vless-reality-h2mux`、`trojan-tls-h2mux`、`ss2022-h2mux`、`trojan-tls-mux-default`（开启多路复用但不设 `protocol`）、`vless-reality-h2mux-padding`、`ss2022-smux-padding`，由常见客户端实现运行。
- 服务端 ShadowTLS v3：Shadowsocks 入站（2022 与 AEAD）加 `"shadow_tls": {…}` 即在其 TCP 侧前面放一个 ShadowTLS v3 服务端（`engine_inbound::shadow_tls`，包装任意流式入站的 `shadow_tls::wrap`，目前由 `shadowsocks` 工厂接入；`GET /v1/status` 的 `features` 列出 `shadow_tls`）。客户端经本端口与 `handshake` 指定的真实站点完成 TLS 1.3 握手：服务端按记录转发握手，用 ClientHello session id 末 4 字节的 HMAC-SHA1（以密码为密钥）认出客户端，把站点返回的 ApplicationData 记录改写为「与 SHA-256(密码 ‖ ServerRandom) 异或 + 以 ServerRandom 起头的滚动 HMAC 前 4 字节」，密钥取自 ServerHello 的 ServerRandom（第一条是 HelloRetryRequest 时取其后的那条，此后形似 ServerHello 的记录不再改动密钥），客户端第一条带 `ServerRandom ‖ "C"` 链标签的记录到达后切换，此后两个方向都在带 4 字节 HMAC 链标签的 ApplicationData 记录里承载内层协议；标签不对的记录回一条形似加密 alert 的记录并断开。不是 ShadowTLS 客户端的连接（非 TLS、ClientHello 没有已知密码的签名、`strict_mode` 下站点没有以 TLS 1.3 应答）原样转发给握手站点，主动探测看到的就是那个站点；握手站点地址与 REALITY 的 `handshake` 一样不受私网目标过滤限制。配置键：`password`（所有客户端共用，用户仍是内层协议的用户，Shadowsocks UDP 照旧在同端口、不经 ShadowTLS）或 `users`（每个用户一个 ShadowTLS 密码，此时入站的用户就是这些用户——运行时增删、计费、限速、设备数、在线 IP 都按它们算，内层必须没有自己的用户，UDP 端口不开，UDP 走 常见多路复用协议 流）、`handshake`（`server`、`server_port`）、`strict_mode`、可选的 `version`（只接受 3）。未实现：v1 / v2、按 SNI 选握手站点、wildcard SNI。协议细节依据公开的 ShadowTLS v3 协议文档自行实现，没有引入第三方代码或新依赖。测试：`engine-inbound` 的单元测试（ClientHello 签名、ServerHello 解析、三条 HMAC 链与记录改写的已知答案）与 `tests/shadow_tls.rs`（按协议文档写的客户端 + 脚本化握手站点，经 serve 循环验证握手转发、切换、按 ShadowTLS 用户计费、各种回落和 alert）；客户端互通表新增 `ss2022-shadowtls`（常见客户端实现，`plugin: shadow-tls`）与 `ss2022-shadowtls-smux`（常见客户端实现的 `shadowtls` 出站作 `detour`，ShadowTLS 用户 + 严格模式）。这两个用例里客户端对握手站点证书用 insecure / `skip-cert-verify`：TLS 握手的对端是 CI 的伪装目标（证书没有可校验的名字），客户端对本服务端的校验靠 ShadowTLS 的握手标签。
- `inbound-shadowsocks`：服务端内置 SIP003 插件的对端，不起外部插件进程，Shadowsocks-2022 与 AEAD 两种入站都可用。simple-obfs（`obfs-local`；常见客户端写作 `plugin: obfs` 或 `"plugin": "obfs-local"`）用入站键 `"obfs": {"type": "http" | "tls", "host": …}`：`http` 模式剥掉伪装的 `GET` 升级请求，第一段下行数据前带一个 `101 Switching Protocols` 应答（同一次写出），之后是原始流；`tls` 模式解析伪 ClientHello，从 session ticket 扩展取出首段数据，第一段下行数据跟在伪 ServerHello + ChangeCipherSpec 之后，其后按 ApplicationData 记录分帧；`host` 非空时要求客户端的 `obfs-host`（`Host` 头或 SNI）与之一致，不符的连接像握手失败一样挂起丢弃。WebSocket 插件 的 `websocket` 模式复用现有传输层：`"transport": {"type": "ws", "path": …, "host": …}`，加 `"tls": {…}` 即 wss（此前 Shadowsocks 入站不接受这两个键；只接受 `ws`）。只支持不带多路复用的 WebSocket 插件：参考客户端默认开启 mux（插件的 `mux=1`、常见客户端的 `mux: true`，多数实现皆然），需要显式设 `mux=0` / `mux: false`；`quic` 模式不支持。`obfs` 不能与 `tls`、`transport` 同时出现，`tls` 只能配在 `ws` 之上（单独出现时拒绝配置），三者也都不能与 `shadow_tls` 同用；`"transport": {"type": "tcp"}` 等同于不设传输层。插件只管 TCP，同端口的 UDP 仍是原样的 Shadowsocks 包。`GET /v1/status` 的 `features` 新增 `shadowsocks_plugins`。客户端互通表新增 `ss-aead-obfs-http`、`ss2022-obfs-tls`（主流实现）与两个 WebSocket 插件用例（部分实现走插件，另一些用自带的 `ws` 传输）。`inbound-shadowsocks` 新增依赖 `inbound-transport`（工作区已有）。
- NaiveProxy 服务端入站（新 crate `inbound-naive`，node-runtime 默认 feature `naive`，`"type": "naive"`）：TLS 内的 HTTP/2 `CONNECT` 代理，兼容 NaiveProxy 客户端与常见客户端的 `naive` 出站，仅 TCP（不含 HTTP/3、UDP）。每个 `CONNECT` 用 `proxy-authorization: Basic` 认证，登录名取用户的 `username`（缺省为 `name`），多用户、按用户计流量、限速与设备数限制同其他入站，一条连接上最多 256 条隧道。载荷 padding 按协议公开描述自行实现（`src/padding.rs`）：每个方向前 8 次读写按 `载荷长度(u16) | padding 长度(u8) | 载荷 | 零填充` 成帧，padding 0–255 字节；客户端用 `padding-type-request` 协商（服务端回 `padding-type-reply`），旧客户端只带 `padding` 头也按成帧处理，两者都不带则是普通隧道；每个 `200` 带 30–62 个随机符号的 `padding` 响应头。目标连不上回 `502`。其余流量按诱饵处理：不以 HTTP/2 前言开头的连接原样转 `fallback`（没有 fallback 时拖住并丢弃输入）；HTTP/2 连接上不是已知用户 `CONNECT` 的请求，转发给 fallback（明文 HTTP/2）并回传其响应，没有 fallback 时挂起 `reject_hold` 后重置，所以 fallback 端口需同时接受 HTTP/1.1 与明文 HTTP/2；客户端自己重置请求时挂起与转发立即结束，fallback 的连接和应答各限 `handshake_timeout`，一条连接上处理中的请求满 256 个后新请求被拒绝（`REFUSED_STREAM`）。未配置 `tls.alpn` 时提供 `h2`、`http/1.1`。HTTP/2 用已有依赖 `h2`，没有新增第三方依赖。测试：padding 成帧的单元测试，`tests/naive_inbound.rs` 用按协议手写的最小客户端（`h2` 客户端加手工 padding）覆盖三种 padding 协商、计费、`502`、两种诱饵路径与删除用户；客户端互通表新增常见客户端的 `naive` 用例（不跑 UDP；`reality-interop.sh` 把 release 包里的 `libcronet.so` 拷到二进制旁，缺失时该用例记为 `skip`）。
- 客户端互通矩阵：`client_interop` 的 `CASES` 表成为兼容矩阵的唯一来源，每个用例带 `source`（上游示例或参考文档的链接，只放链接、不复制内容），四个客户端跑完后把 协议 × 传输 × 安全层 × 客户端 的 pass / fail / skip / n/a 表写入 Step Summary。新增第四个参考客户端（`reality-interop.sh` 下载其最新 linux-amd64 release，可用版本环境变量指定；下载不到只告警并跳过），该客户端的用例覆盖 VLESS REALITY（含 Vision、gRPC）、VLESS/VMess/Trojan 的 TLS、WS、gRPC、Shadowsocks-2022 与 AEAD、Hysteria2（含 salamander）、TUIC、AnyTLS、Snell v4 以及多路复用的 smux / yamux；证书用指纹（`NC_SERVER_CERT_SHA256`）固定，不用 insecure 选项。新增兼容用例的步骤与许可说明见 `docs/ci-cd-policy.md`「客户端互通矩阵」。
- 服务端多路复用（常见客户端实现的 `multiplex`、`smux` 设置）：VLESS、VMess、Trojan、Shadowsocks 入站（含 REALITY / TLS / 各传输层）都可用，无需配置；自己拨号的 AnyTLS、Snell 入站不支持，Hysteria2、TUIC 的流内只能跑 TCP 流。客户端请求多路复用约定的保留地址后在该连接上跑 `smux`（v1）或 `yamux`，帧编解码、流控和会话请求均为自己实现（`engine_inbound` 的多路复用模块，与 Mux.Cool 并列挂在转发路径上）。每条流像独立连接一样转发：TCP 经节点出站，UDP（固定目标或逐包地址）经 UDP 出站，流量、限速、访问统计与 QoS 都计到该用户；每条连接最多 256 条流，yamux 客户端 RST 的流立即结束。`h2mux` 与 padding 见上一条；不协商 TCP Brutal。`GET /v1/status` 的 `features` 新增对应的多路复用能力项。客户端互通表新增常见客户端的 `vless-reality-smux`、`vless-reality-yamux`、`trojan-tls-smux`、`trojan-tls-yamux`、`ss2022-smux`、`ss2022-yamux`。
- 节点入站接受 PROXY protocol：入站键 `"accept_proxy_protocol": true`（node-runtime，`GET /v1/status` 的 `features` 列出同名能力）用于前面有中转或负载均衡的节点——每条 TCP 连接必须先带 v1 或 v2 头，在 TLS / REALITY / 传输层之前读出，其中的地址作为客户端地址用于设备数限制、在线 IP 和 `forward` 自己的 `proxy_protocol`；没有合法头的连接直接关闭并计入握手失败，所以该端口只应对那台中转开放。实现只有一处，在 `engine-inbound` 的 accept 路径（`ServeSettings::accept_proxy_protocol`、`proxy_protocol::read_header`），`inbound-forward` 的头编码一并移到 `engine_inbound::proxy_protocol`。UDP 套接字入站（Hysteria2、TUIC）拒绝此键。
- `inbound-vless`：REALITY 之内可以跑 gRPC 传输（此前只接受 XHTTP），`{"type": "vless", "reality": {…}, "transport": {"type": "grpc", "service_name": …}}`；客户端互通表新增 `vless-reality-grpc`（主流实现）。
- `tls-mimic`：新增 Safari / Apple 网络栈形态的 ClientHello（`Fingerprint::Safari`，配置名 `safari`、`ios`），取自 macOS 26.7.2 上 Safari 26.6.2 的真实首包（同机 `nscurl` / NSURLSession 逐项一致）：自己的套件顺序（含 CBC 与 3DES）、固定扩展顺序、`X25519MLKEM768` + `X25519`、zlib 证书压缩、没有 ALPS / ECH GREASE / session_ticket；合同测试与抓到的首包逐项比对（`tests/data/`）。新增配置名 `auto`（`Fingerprint::platform_default()`）：iOS / macOS 上是 Safari，其余平台是 Chrome——苹果设备的 TCP/IP 指纹配桌面 Chrome 的 ClientHello 并不常见。VLESS REALITY 出站的 `fingerprint` 缺省值由 `chrome` 改为 `auto`；导入分享链接时 `fp=safari` / `fp=ios` 用 Safari，不带 `fp` 用 `auto`，其余名字仍回落 Chrome（此前一律 Chrome），导出时 `auto` 不写 `fp`。
- `tls-mimic`：指纹定义改为数据。内置指纹是 `crates/tls-mimic/fingerprints/*.json`（套件、按序的扩展及其参数、`"grease"` 占位、是否逐连接打乱、BoringSSL 式 `padding`、未命名扩展用 `raw`；格式见 `src/profile.rs`），`tls_mimic::install_profiles` 可在运行中用下发的指纹包（`{"format": 1, "revision": …, "profiles": {"chrome": …, "safari": …}}`）整体替换，浏览器改版时推新数据即可，不必发内核新版。指纹包整体校验：有未知键、这一版编码不了的扩展类型、或本客户端无法据此完成握手（没有 TLS 1.3 套件 / X25519 key share 等）即拒绝并保留原状态；不认识的指纹名跳过；包里没有的指纹回到内置数据。下发入口：`node-runtime` 的节点配置成员 `tls_fingerprints` 与管理接口 `GET` / `PUT /v1/tls-fingerprints`（`GET /v1/status` 的 `features` 多了 `tls_fingerprints`），`engine-embedded` 运行时配置顶层 `tls_fingerprints`（客户端；这一版用不了的包只跳过，不影响隧道启动）。`tls-mimic` 新增依赖 `serde_json`。
- 目标改写 `redirects`（engine-embedded 运行时配置顶层）：规则行加新目的地（`host`、`host:port`、`[v6]:port`、`:port`），把命中的 TCP 连接和 UDP 流改发到另一个地址，再按新目的地分流，例如把自家游戏写死的服务器 IP 劫持到开发服务器。UDP 回包对应用仍来自原地址；连接列表新增 `redirect` 字段。见 `docs/architecture/routing-policy-group-model.md`。
- 嵌入式 MITM 不再整块缓存没有规则读取的 body：每条消息先问策略引擎（`AnixOpsMitmPluginService::needs_body`），有没有 body 改写（含 jq）或脚本匹配这个 URL 和阶段。都没有时只规划消息头，body 边收边转发（`Conn::copy_body`，保持原有的分帧），超过 1 MiB 也不会让这条连接停止改写，请求也不再强制 `Accept-Encoding: identity`。此前每个被拦截的请求和响应都会先整块读进内存（最多 1 MiB），并发连接多时，VPN 扩展的内存会被大量占用。
- MITM 策略引擎复用：此前每个 HTTP 请求和响应都新建一个 mitm_anixops 引擎，把合并后的整份插件策略重新解析、把所有规则重新编译一遍，插件有几 MB 时，每条消息都要付出这笔开销。现在已加载的引擎按策略（长度和哈希）放在池里复用，最多留 2 个空闲的；出过错的引擎不会放回池里。
- QuickJS 脚本字节码缓存：不小于 16 KiB 的脚本只在第一次运行时编译，编译出的字节码由同一个运行时的后续运行复用（每次运行仍用全新的运行时和全局对象），缓存总量 8 MiB，满了就清空重来。大脚本因此不必每个请求都重新解析一遍，省下解析的 CPU 和那段时间的内存峰值。编译失败的脚本不进缓存，照常报 `script.exception`。`JsEngineContext` 新增 `eval_script`，默认实现照旧每次编译。
- 超过 1 MiB 的 MITM 插件与脚本：单个插件上限由 1 MiB 提到 8 MiB（插件大小上限常量，iOS 检查插件的 FFI 同步），嵌入式 MITM 一次交给隧道的插件总量由 512 KiB 提到 8 MiB。脚本仍以 4 MiB 为上限，但 QuickJS 的堆上限会按脚本大小放大（每字节源码 6 字节加 4 MiB，最多 32 MiB，`engine_native::scaled_memory_limit`），否则几 MiB 的脚本在 8 MiB 堆里连解析都过不了。新增 `NativeQuickJsScriptExecutor::with_memory_budget`：同时运行的脚本，堆上限之和不超过预算，放不下的排队等前面的跑完；嵌入式 MITM 设为 32 MiB，也就是四个普通脚本并行，或者一个大脚本单独跑，免得扩展超出约 50 MB 的内存额度。
- 包隧道（engine-embedded）的 MITM 现在也处理明文 HTTP：任意端口上以常见方法（GET/POST/PUT/DELETE/HEAD/OPTIONS/PATCH/TRACE）开头、带 `Host` 的 TCP 流交给改写钩子，`http://` 的改写、Map Local 和脚本按常见插件语法生效，不需要该主机在 `[MITM] hostname` 里（例如脚本管理工具使用的假域名）。此前只接管 443 端口带 SNI 的 TLS，明文请求直接转发、插件不生效。接管的明文流仍按首个请求的 `User-Agent`/URL 分流。`CONNECT` 和其他协议不受影响。
- MITM 插件定时与事件脚本：另一种格式的 `cron "表达式" script-path=...`、`network-changed`/`generic`，某种格式的 `type=cron|event|generic`（事件只认 `network-changed`），第三种格式的 `[task_local]` 的 cron 行与 `event-network` 现在导入为 插件导入器的 `scheduled_scripts`（原 `script.type_unsupported`），脚本路径进入 `remote_resources`，`enable=false` 的行忽略，cron 表达式（5 或 6 段、名字、步长、7=周日）不合法的判为 `script.cron_invalid`。脚本运行时新增阶段 `Cron`/`Event`/`Generic`：没有 `$request`/`$response`（签到脚本据此走签到分支），`$script.type` 为阶段名，事件脚本有 `$event.name`，`$done` 的参数被忽略。engine-embedded 在隧道运行时按本地时间执行 cron 脚本（一次一个，设备睡过的那次醒来补跑一次），控制命令新增 `scripts`、`script_notifications`、`network_changed`、`run_script`；所有脚本（含 HTTP 脚本）的 `$notification` 进入队列（最多 64 条）等客户端取走，此前一律丢弃。`engine-native` 新增 `NativeQuickJsScriptExecutor::execute_scheduled`、`drain_notifications`。
- MITM 插件 jq 改写：`mitm_anixops` 核心不带 libjq，核心照常匹配 `request-body-jq`/`response-body-jq` 行，过滤器改由 Rust 的 jaq（MIT）执行。同时读取另一种格式的 `http-response-jq`、某种格式的 `response-body-json-jq`、第三种格式的 `url jsonjq-response-body`，以及 `response-body-json-del`/`-json-add`/`-json-replace`（写成等价 jq）。`mitm-policy` 新增依赖 `jaq-core`、`jaq-std`、`jaq-json`（MIT）与 `jiff`（MIT/Unlicense）。
- 分流规则 `PROTOCOL,TCP|UDP|QUIC|HTTP|HTTPS`：按传输层与目标端口判断（QUIC = UDP 443，HTTPS = TCP 443，HTTP = TCP 80）；engine-embedded 的 UDP 流按 UDP 分流。分流规则 `USER-AGENT,<通配>`（`*`/`?`，不区分大小写）：匹配明文 HTTP 请求首包里的 `User-Agent`（`sniff::http_user_agent`），其他连接（含 HTTPS）不匹配。插件里只有两段、不写策略的规则（另一种格式的 `DOMAIN-SUFFIX,x`）按 `PROXY`。
- 分流规则 `URL-REGEX,<正则>`（多用于逻辑规则内，如 `AND,((URL-REGEX,...),(USER-AGENT,...)),REJECT`）：匹配明文 HTTP 请求的 URL（请求行 + `Host`，`sniff::http_request_head`）；单独一行的 URL-REGEX 仍由 MITM 核心处理。
- 某种格式脚本行 `pattern="..."` 带引号时，核心取值会去掉所有反斜杠（`\?` 变 `?`，`\.` 变任意字符）；导入器现在把引号内的反斜杠加倍再交给核心，正则原样生效。
- 第三种格式整块请求头/响应头正则 `<url> url request-header <正则> request-header <替换>`（原 `rewrite.header_block_unsupported`）：导入器把规则放进核心会跳过的 `[AnixOps Header Block]` 段，运行时由核心匹配 URL，并把 `GET /path HTTP/1.1\r\nHost: ...\r\n...` 形式的头部块当作 body 做正则替换（与其他正则规则同一套 PCRE2 与 `$1` 语义），再读回：变化的头部转为头部改写，请求行路径或 `Host` 变了的请求以 302 重定向到新地址（数据面没有改发请求目标的动作，这是最接近的效果）。
- 超长 URL 正则：核心只读得下约 510 字节的 pattern，更长的（如 Adblock4limbo 里列了上百个域名的脚本 pattern）此前被判为 `pattern.regex_invalid`。导入器现在把顶层分支（整个 pattern 的 `a|b|…`，或不带量词、不是前后查找的顶层分组 `^https?://(a|b|…)/`）拆到多条同样的规则里，每条不超过 480 字节，含义不变；拆不开的仍判为不支持。
- 另一种格式的 `<url> header <新 URL>` 与某种格式的 `[URL Rewrite]` 的 `<url> <新 URL> header`（把请求改发到新地址）此前判为 `rewrite.action_unsupported`；数据面不能改发请求，现在按 302 重定向处理（`rewrite.header_redirect`）。
- MITM 插件导入：hostname 里核心读不了且永远匹配不到的条目只丢弃该项、不再降级插件；`[Rewrite]` 里误放的 `http-request|http-response ... script-path=` 行移到 `[Script]`，`[Script]` 里误放的 `<url> reject-dict` 等改写行移到 `[Rewrite]`；`[Map Local]` 的 `data-type=file` 远程数据按 `application/octet-stream` 处理，本地文件路径判为 `map_local.data_type_unsupported`。
- 公开插件语料报告按 App 的方式下载 Map Local 远程数据（两遍：先列出数据 URL，下载后再评分；数据 URL 不固定版本，下载失败的仍记为 `map_local.remote_data_missing`）。
- MITM 插件：某种格式的 `[General] force-http-engine-hosts` 并入 MITM 主机名（脚本管理工具的假域名因此能进脚本），其他 `[General]` 选项忽略；第三种格式的 `script-echo-response`/`script-analyze-echo-response` 转为带 body 的 `http-request` 脚本，脚本运行时把请求阶段带 `status`、不带 `response` 的 `$done` 当作直接应答；另一种格式条件写法 `request if ${url} ~= /re/i then script("url") with ...` 转为普通 `http-request` 行。
- MITM 插件分流规则真正生效：此前插件 `[Rule]` 的分流规则只在报告里出现，生产路径（engine-embedded）从未应用。现在插件规则排在用户规则之前进入分流（仅分流模式；单出站配置不受影响）。`PROXY` 和其他策略名按用户配置解析：同名策略组，否则 FINAL 指向的节点或组，否则第一个组。新增 `DOMAIN-WILDCARD`（`*`/`?` 通配），某种格式的 `pre-matching`、`extended-matching` 选项被接受并忽略；`AND`/`OR`/`NOT` 逻辑规则按整体解析；URL-REGEX 的 `REJECT-DROP`/`REJECT-NO-DROP` 按 REJECT 交给核心，并且保留在合并后的运行时策略里（此前被丢掉）。某种格式模块参数 `#!arguments=` 的默认值替换 `{{{参数}}}`，默认值为 `#` 时该行注释掉。
- 节点内核按地址段拦截（feature `block_cidrs`）：`PUT /v1/rules` 新增 `block_cidrs`（`a.b.c.d/n`、`x::/n` 或单个地址，最多 100 000 条，有一条无效则整体 400、规则不变；为空时 `GET`/`PUT` 的应答不含该字段）。直连出站在解析目标后拒绝落在这些地址段里的地址：TCP 连接按次计数（一次连接只计一次），UDP 数据报逐个计数；范围是整个进程的直连，包括本节点上的中转（relay）和端口转发目标。新增 `GET /v1/rules/counters[?reset=true]` 返回 `{"blocked_cidrs": n}`。出口节点据此可以拒绝中国大陆目标（默认关闭，由面板逐节点开启，地址列表随 Agent 发布）；旧内核忽略该字段。
- 脚本运行时支持 `binary-body-mode`：`ScriptInvocation::binary_body` 打开时，`$request.body`/`$response.body` 是 `Uint8Array`，第三种格式的 `bodyBytes` 是 `ArrayBuffer`；`$done` 接受 `Uint8Array`、`ArrayBuffer`、`bodyBytes`，文本按 UTF-8 写回。Rust 与引擎之间用字节串（每字节一个 U+0000–U+00FF 字符）传递，`binary_body_string`/`binary_body_bytes` 转换。`HttpMitmScriptDispatch` 新增 `binary_body_mode`，QuickJS 执行器据此不再要求 body 是 UTF-8。protobuf 类脚本（YouTube、Spotify 等）需要这一项。`mitm_anixops` 升级到 `v1.4.9` 后核心按 dispatch 报告该属性（`MitmPolicyScriptDispatch::binary_body_mode`），导入器把这类脚本行标为支持（原 `script.binary_body_unsupported` 不再出现）。
- `mitm_anixops` 子模块升级到 distribution release `v1.4.8`（`3f26049`）：`[MITM] hostname` 支持在标签内任意位置写 `*`（任意字符，含点）和 `?`（单个字符），如 `*spclient.spotify.com`、`*.flyert.*`、`ad?.example.com`、排除项 `-redirector*.googlevideo.com`。导入器不再跳过这些写法，只跳过核心仍不认的（只有通配符、空标签、非主机字符）；普通主机名也按核心的标签规则预检，列表里混进的坏条目（如 `a-zA-Z0-9_-.admobile.top`）只跳过这一项，不再让核心拒掉整行 hostname。报告原因改名为 `mitm.hostname_pattern_unsupported`。
- MITM 插件逐行隔离：`mitm_anixops` 核心拒绝的某一行（不认识的主机名写法、编不过的正则、cron 任务等）现在只注释掉这一行并在报告里标为 unsupported，插件其余部分照常生效，不再整个丢弃。`[MITM] hostname` 里核心读不了的通配写法（`*spclient.spotify.com`、`*.flyert.*`）被跳过并标为 partial；读不了的排除项会让整行失效，避免多解密。
- 修复：第三种格式片段里没有 `[MITM]` 节的 `hostname =` 行此前不经核心校验，带通配（`*.xima*.*`）的主机进了合并后的运行时策略，会让核心加载整个 MITM 策略失败；现在同样跳过核心读不了的写法。
- 公开插件语料库（M-A0）：35 个常见格式插件按 commit + SHA-256 固定，`MITM plugin corpus` workflow 下载评分并输出覆盖率报告；完全支持比例门槛 97%（v1.4.8 后 5/35，v1.4.9 支持 binary-body-mode 后 10/35，插件分流规则、模块参数、[General]、第三种格式 echo、另一种格式条件脚本后 19/35，jq、定时/事件脚本、PROTOCOL/USER-AGENT、第三种格式头部块、超长 pattern 拆分、`header` 重定向后 32/35，某种格式引号 pattern 与逻辑规则内 URL-REGEX 后 34/35（剩下 1 条是插件作者写坏的行）；第三种格式片段里的 hostname 通配此前被误判为完全支持，见下条）。
- `anixcore run -c -` 从 stdin 读配置，节点上不再需要写着协议与密钥的配置文件；`anixcore version` 多打一行 `features: config-stdin`，供 anix-agent 判断。

### Removed

- 公开版不带预设规则和插件（[docs/no-presets.md](docs/no-presets.md)）：`engine-embedded::profile::RoutingMode` 只剩 `rule`/`direct`，删除三种预设名单分流模式和 `RuleList`，`envelope_for_mode` 不再接收列表；`mitm-policy` 删除内置 `networkcore.adblock` 与 Bilibili 网页去广告插件，改由 `user_plugin_package` 加载用户插件；`platform-windows` 删除 `bilibili_web_ad_block_enabled`；`networkcore-linux` 新增 `--mitm-plugin <path>`（`start`、`mitm http-rewrite preview`），不带插件时没有 MITM 钩子，`--enable-https-mitm`/`--enable-script-runtime` 需要插件。Repository policy (fast) 检查源码里不再出现预设列表地址、预设模式名和内置插件名。
- CI：`protocol-features`（engine-embedded 逐 feature 的 clippy + test）和 `script-runtime-jsc`（macOS）改为与其他 Rust job 相同的改动范围条件，纯文档改动不再运行；PR 上 HTTP/2 MITM fuzz 每个目标 30 秒（main、tag、手动仍为 60 秒）；`push` 触发去掉不存在的 `master`、`develop` 分支。
- CI：删除 Repository policy 里约 1,600 行内联断言（逐句检查文档和源码字符串是否存在，不验证行为），`policy-fast` 里与 `verify-repository-policy.sh fast` 重复的内联步骤，重复运行 workspace 已有测试且每次冷编译的 `maintenance-contracts` job，以及 `rust-build-test` 在 test 之后多余的 `cargo build`。`ci.yml` 从 2,772 行减到约 1,080 行；iOS 源码/签名材料的检查移入策略脚本。
- 删除 `crates/platform-ios`：工作区内没有任何 crate 依赖它，iOS 的 FFI 边界在 `engine-embedded`/`node-import`。workspace member、`Cargo.lock` 条目、CI 的文件存在性检查和文档引用一并去掉。

### Fixed

- Windows 托管配置接受桌面客户端开启的 HTTPS 解密（platform-windows `managed`）：`WindowsManagedConfig::validate` 仍带着已移除的 Windows 服务的规则，开启 `native_mitm` 时要求 `system_proxy_owner` 是 `service`。桌面客户端由窗口运行嵌入式引擎、在系统代理端口上进程内解密、自己保存并恢复当前用户的代理快照，写的是 `desktop`，于是 `read_managed_config` / `write_managed_config` 拒绝它（`windows.managed.config_invalid: enabled native HTTPS MITM requires service-owned system proxy lifecycle`），客户端只好另写一份跳过该规则、也绕过受信文件打开与托管目录文件引用检查的读写。现在 `desktop` 所有者在有启用的 `embedded` 块时可以开启解密；`desktop` 而没有启用的嵌入式引擎时仍拒绝（没有谁解密，也没有谁恢复代理），`service` 不变。测试：`desktop_owned_https_mitm_with_an_embedded_engine_is_valid_and_round_trips`、`desktop_owned_https_mitm_without_an_embedded_engine_is_refused`。
- 包隧道 TCP 稳健性（netstack-smoltcp、engine-embedded，ee-dataplane-05 / perf-resource-07 / ee-dataplane-06 / ee-dataplane-10）：
  - 重传的 SYN 不再多开一条连接：用户态协议栈此前对每个 SYN 都新建 socket 并立刻交出 `TcpStream`，应用在 SYN-ACK 前重传的 SYN 会多出一条永远收不到数据的流（占一个连接许可、按 IP 建出站、还会把目的地址误学成服务端先发言），并留下一个 LISTEN 状态的 socket，接走之后发往同一目的地址的连接（新连接的数据走旧流，域名规则与嗅探失效）。现在 socket 由协议栈循环按（应用地址, 目的地址）建立，SYN 只经该循环交给 smoltcp，已有连接的重传 SYN 直接丢弃（smoltcp 会自行重发 SYN-ACK），不会被同一目的地址上为另一连接新建的 LISTEN socket 接走、在同一四元组上开出第二条连接并 RST 掉另一连接；`TcpStream` 等 socket 离开 LISTEN 后才交出，地址取 smoltcp 实际连上的两端；在 SYN-RECEIVED 被应用 RST、退回 LISTEN 的 socket 立即移除并结束其流；SYN 被 smoltcp 拒收（如校验和错）的 socket 在队列排空 2 秒后移除。
  - 出错的连接以 RST 结束：出站连不上或超时、首包写失败、转发出错、空闲超时、在连接列表关闭、`reset_network`、满额时被替换的空闲连接，以及满额被拒的新连接，此前都只丢掉流、给应用发 FIN，以连接关闭为结束标志的响应（HTTP/1.0、无 Content-Length 的下载）会被当成完整。现在这些情况发 RST（新增 `TcpStream::abort`、`TcpAbortHandle`）；两边都正常结束的连接、应用先关闭的连接、`REJECT` 系列的应答和 HTTPS 解密接管的连接照旧以 FIN 关闭。
  - 流被丢弃后的 socket 不再卡在零窗口：此前应用继续发送的数据填满缓冲后窗口归零，应用的 FIN 进不来，keep-alive 又让连接一直存活，每个约 160 KiB 且不受连接上限约束。现在丢弃后收到的数据直接丢弃、窗口保持打开，丢弃 60 秒后仍未关闭的 socket 发 RST 回收。
  - 服务端先发言的学习更保守：此前 80/443 以外的端口只要一次 100 ms 内没等到首包就把目的地址记 30 分钟，期间该地址的连接都不嗅探 SNI / Host（域名规则、`USER-AGENT`、`URL-REGEX` 与明文 HTTP 改写失效）。现在同一目的地址 10 分钟内连续两次静默才记住，中间应用先发数据即重新计数；465、853、993、995、2053、2083、2087、2096、5223、5228、8080、8443 与 80/443 一样等首包（最多 1 s）且从不记入；学到的地址移到分发器上，`reset_network` 时清空，应答新增 `first_wait_forgotten`。
- HTTP/1 chunked 解码不再因超大块长度溢出 panic（engine-embedded `http1`，ee-dataplane-08）：块长度为 `ffffffffffffffff` 时 `size + 2` 回绕后越界切片，DoH 交换任务 panic 后同名查询的 in-flight 表项永不释放（该域名本次会话再也解析不出），规则集下载 panic 会连带停掉同一 `join!` 里的健康检查，桌面本地代理整个线程退出。现在块长度只接受 1 到 16 位十六进制（拒绝 `+`、空值），先按剩余上限检查再计算，块尾必须是 CRLF；DoH 交换以 drop guard 保证 in-flight 表项释放；健康检查与规则集更新各自在独立任务里运行。

- 重建运行时后 Fake-IP 地址不再被分给别的域名（engine-embedded `fake_ip`、`config`，ee-routing-dns-06）：此前切节点、切策略组或改 DNS 设置重建运行时时都新建一张空的 Fake-IP 表，槽位从 0 重新分配，应用手里的旧假地址很快映射到重建后最先查询的另一个域名，服务器先发言的 TCP（SSH、SMTP 等）和全部 UDP（含 QUIC）因此按错误的域名和规则出站。现在运行时经 `RuntimeConfig::runtime_fake_ip_pool` / `FakeIpPool::retained` 取池：同一进程内 `range`、`range6`、`max_entries` 不变时沿用上一张表，名字保持原地址；必须新建表时槽位从网段内随机位置开始，旧地址大概率映射不到名字、按 misses 拒绝。只校验配置不影响保留的表，`FakeIpPool::release_retained` 可释放它。
- YAML 订阅格式中的 `MATCH` 不再让 IP 规则解析失败直接拒绝连接（config-core `routing` / `routing_import`、engine-embedded `routing`，ee-routing-dns-04）：此前 YAML 订阅格式的 `MATCH` 与某种格式的 `FINAL` 一样导入为 `FINAL,<目标>`，`GEOIP,CN,DIRECT` 这类规则在弱网 DNS 超时或名字只有代理端能解析时直接 REJECT，而 常见实现会让这条 IP 规则不匹配、继续往下匹配。现在 FINAL 新增选项 `dns-continue`（`RoutingModel::final_dns_continue`，`RuleLine::Final::dns_continue`），YAML 订阅格式的 `MATCH` 导入为 `FINAL,<目标>,dns-continue`：engine-embedded 真的解析一次失败后，以“解析失败”再判定一遍（`RoutingEnvironment::resolve_failed`），IP 规则不命中、后面的规则照常匹配，都不命中时落到 FINAL。INI 风格格式不变（不带选项仍拒绝，`dns-failed` 仍交给 FINAL）。已保存的分流配置在订阅下次刷新或重新导入时生效。
- 测速去重并限制并发（engine-embedded `routing::run_health_checks`，ee-routing-dns-08）：此前首轮把所有测速组的每个成员同时发起探测，没有任何上限，同一节点出现在多个组里会被重复探测（150 节点、Auto + 4 个地区组 + Fallback 的订阅启动瞬间约 420 次代理握手，其中 270 次重复），带宽与 CPU 争用让延迟虚高、部分探测超时，url-test 选错节点、fallback 误切换，iOS 网络扩展的内存也有风险。现在每轮按（成员, 测速 URL）去重，结果分给所有组；同时最多 `MAX_CONCURRENT_PROBES`（16）个探测，有连接在等的组排在最前，组的成员测完即结算；等待名额不计入延迟；切网后本轮未开始的探测不再拨号。
- 远程规则集下载跟随 HTTP 跳转（engine-embedded `fetch`，ee-routing-dns-07）：此前下载不跟随跳转，`github.com/<owner>/<repo>/raw/...`、`/releases/latest/download/...`、http→https 这类回 3xx 的规则集地址永远记 `http_status`，集合一直为空，对应 RULE-SET 规则从不命中。现在跟随带 `Location` 的 301/302/303/307/308 最多 5 次（`fetch::MAX_REDIRECTS`），支持绝对、协议相对、绝对路径与相对路径的 `Location`，每跳经同一出站新建连接、按新主机建立 TLS，整条链共用一个超时，读到跳转的响应头即停止读取；`https` 跳到 `http` 拒绝（新错误码 `redirect_insecure`），超过次数记 `too_many_redirects`，缺 `Location` 仍记 `http_status`。签名文件同样跟随跳转，默认地址仍由原始 URL 推导。DNS over HTTPS 仍不跟随跳转。
- `reset_network` 清理 DNS 缓存与上游连接池（engine-embedded `dns_cache`、`dns_quic`、`dns_resolver`、`connections`、`control`，ee-routing-dns-10）：此前换网只做 `forget_health`、`reset_sessions` 与关闭连接，隧道的 DNS 缓存与连接池是 DNS 任务的局部变量，`PolicyResolver` 的地址缓存与连接池也没有清理入口；换网后池里经旧路径的 TCP / DoT / DoH / DoQ 连接让查询先白等一半超时（默认 2.5 秒），旧网络的分区 DNS 与运营商 CDN 应答最长沿用 1 小时（之后还以 stale 方式返回），Fake-IP 直连流最长 10 分钟沿用旧地址。现在隧道启动时把缓存与连接池挂到 `Dispatcher`（`attach_dns`），`reset_network` 调用 `Dispatcher::reset_dns` 清空缓存、丢弃全部连接（DoQ 连接直接关闭），并经新的 `DomainResolver::reset_network`（默认无操作）清空 `PolicyResolver`；缓存与连接池各带代数，复位前开始的查询不回灌（`DnsCache::insert_since`，`UpstreamPool::put` 新增代数参数）。应答新增 `dns_flushed`、`dns_connections_dropped`，旧客户端忽略即可。
- DNS 缓存加字节上限（engine-embedded `dns_cache`，perf-resource-04）：此前只限 4096 条，每条原样保存上游应答（TCP / DoT 最多 64 KiB，DoH 更多），远端权威服务器给大量随机子域名返回超大应答，几百条就能让 iOS 网络扩展超过约 50 MB 的内存上限被系统终止；满了以后每次插入还要两遍 O(n) 扫描。现在超过 `MAX_CACHED_RESPONSE`（8 KiB）的应答照常回给应用但不缓存，全部条目合计不超过 `MAX_CACHE_BYTES`（2 MiB），按到期时间索引淘汰最早到期的条目（O(log n)）；新增 `DnsCache::bytes`。
- 导入时按 `via` 链剔除不可运行节点改为一次图遍历（node-import `report`，config-import-09）：此前每轮克隆全部 id、线性查找每个节点的 `via`、只移除一个节点，长度为 n 的链需要约 n³/6 次字符串比较，恶意订阅（数千条首尾相接的 `?via=` 链接）可让 iOS / macOS 主线程卡死数十秒到永久。现在建反向边一次传播，线性复杂度；判定语义不变（`via` 只要仍有同 id 的可运行节点即可运行，全部可运行节点组成的环仍保留由引擎拒绝），被剔除的节点在 `unsupported` 中按原始顺序排列（此前多级链为倒序）。
- 带 `dns-failed` 的 FINAL 不再让节点切换失效（engine-embedded `profile`，ee-routing-dns-05）：`final_target` 此前把 `FINAL,` 之后的整段当作目标，导入器保留的某种格式的 `FINAL,Proxy,dns-failed` 得到名为 `Proxy,dns-failed` 的组，`selected_node` 与 `switch_group_for_node` 都返回空，使用 client-core 的客户端（Android、Linux）标不出当前节点、无法切换节点，跨订阅切换也不更新主组。现在用 `config_core::routing::parse_rule_line` 解析 FINAL，与分流模型一致。
- 脚本 `$done({headers})` 不再把多个 `Set-Cookie` 合并成一个（script-runtime `restore_joined_headers`、engine-native Node 执行器）：交给脚本的头部按名字合并，脚本原样返回时多个 `Set-Cookie` 被拼成一行，浏览器只认第一个。现在与交给脚本时相同的合并值还原为原来的多个字段，脚本改过的值按脚本给的写出。conformance 的头部支持重复字段。测试：`unchanged_repeated_fields_come_back_as_they_were`、`done_headers_keep_unchanged_set_cookie_fields`、`quickjs_header_script_keeps_every_set_cookie_field`，用例 `response-set-cookie-roundtrip`、`response-set-cookie-rewrite`、`request-cookie-fields`。（engine-native-03）
- 脚本持久化存储的临时文件改用唯一名（`<文件>.tmp-<pid>-<序号>`），同一进程内打开同一文件的多个运行时共享一个 store（script-runtime `JsonFileScriptStore`）：此前并发写入共用一个 `.tmp` 文件会互相覆盖，各运行时各自缓存一份内容，后写的覆盖先写的键。打开时删除 60 秒以前留下的临时文件（含旧版 `.tmp`）。测试：`runtimes_opening_one_store_file_share_it`。（engine-native-05）
- iOS 脚本内存按 Network Extension 限制核算（engine-native `quickjs_script`、engine-embedded `mitm`、script-runtime）：iOS 上单次脚本堆 6 MiB、并发总预算 16 MiB，预算计入每次执行的正文副本（`QUICKJS_BODY_COPIES_PER_DISPATCH`），堆上限不超过总预算，源码与字节码缓存上限 2 MiB。新增运行时控制命令 `memory_pressure`（`level`: `normal` / `warning` / `critical`，省略时只查询）：`warning` 与 `critical` 都清空源码与字节码缓存，`warning` 时一次只执行一个脚本，`critical` 时跳过脚本（消息原样转发，定时脚本记 `memory_pressure`），回报 `level` 与 `skipped_runs`。客户端需要转发系统内存压力，见 `docs/manual-intervention.md`。测试：`critical_memory_pressure_skips_scripts_until_it_eases`、`a_dispatch_heap_never_exceeds_the_memory_budget`。（engine-native-06）
- 显式代理按 RFC 9112 解析上游 HTTP/1 响应（engine-native）：HEAD、1xx、204、304 不再读正文，`100 Continue` 等中间响应转给客户端后继续读最终响应（最多 8 个，`101` 按失败），没有长度的响应读到关闭并在之后关闭客户端连接，转发请求时去掉 `Expect`。此前 HEAD 响应会等一个永远不来的正文直到超时，中间响应被当成最终响应。新增 `read_plain_http_proxy_response_for_request`。测试：`http1_response_framing_tests`。（engine-native-12）
- HTTPS 解密为规则持有的正文增加引擎级总预算（engine-embedded `mitm`，`MAX_ENGINE_HELD_BODY_BYTES`：iOS 6 MiB，其他 16 MiB）：此前只有每条 HTTP/2 连接 2 MiB 的上限，HTTP/1.1 读正文前不预留，多条连接同时命中需要正文的规则时内存可叠加到超过 Network Extension 上限。现在每条 HTTP/2 连接的额度从总预算扣，HTTP/1.1 在读正文前按长度预留；放不下时不等待，原样转发，条目记 `busy`、`rules_skipped`。测试：`connections_share_the_engines_budget_and_give_it_back`。（ee-capture-mitm-07）
- WireGuard / iWAN 私有协议栈（outbound-wireguard、outbound-iwan，outbounds-b-04、outbounds-b-05、outbounds-b-06）：
  - 本地端口不再与仍存活的连接重复（b-04）：端口计数器在 49152–65535 内递增回绕，此前回绕后不检查占用，长时间的通话或游戏占着的端口会被新的 UDP 流（DNS、HTTP/3）或 TCP 连接再次绑定，smoltcp 只把入站包交给第一个匹配的 socket，新流收不到回包、老流收到别人的数据。现在分配时扫描协议栈里存活的 UDP（已绑定）与 TCP（已连接或监听）socket 的本地端口并跳过，整段都被占用时返回 `AddrInUse`；显式端口的 UDP 绑定遇到已占用的端口同样返回 `AddrInUse`。iWAN 按当前协议栈分配。
  - WireGuard 每个包不再分配并清零两块 64 KiB 缓冲（b-05）：`Node::receive` 与 `Node::poll` 改用驱动任务里一块复用的工作缓冲（仍为 65 684 字节，boringtun 在消息放不下时会 panic，不能缩小），空闲一分钟驱动退出时随之释放。
  - 私有栈 TCP 默认接收缓冲按平台放大（b-06）：此前收发缓冲默认都是 64 KiB，单连接下载被限制在约 64 KiB / RTT（150 ms 时约 3.5 Mbit/s）。现在不设 `tcp_buffer_bytes` 时接收缓冲在 macOS / Windows / Linux 为 512 KiB、Android 为 256 KiB、iOS 保持 64 KiB（NE 内存预算），发送缓冲仍为 64 KiB（私有栈没有拥塞控制）；显式设置 `tcp_buffer_bytes` 时收发两个方向都用该值，与此前含义相同，旧配置照常加载。`WireGuardSettings` / `IwanSettings` 的 `tcp_buffer_bytes` 改为 `tcp_receive_buffer_bytes` 与 `tcp_send_buffer_bytes`，新增 `DEFAULT_TCP_RECEIVE_BUFFER`。
  - 测试：端口分配跳过存活的 UDP 与监听 TCP、回绕、整段占用报错（两个 crate）；65 507 字节的伪造数据报经复用缓冲处理不 panic；各平台默认值与显式设置同时作用于收发两个方向。
- 休眠唤醒或换网时 Hysteria2 / TUIC 不再打断已打开的流（transport-quic 新模块 `shared`，outbound-hysteria2、outbound-tuic，outbounds-b-03）：`reset_network` 每次都调用 `reset_sessions`，客户端短暂休眠后特意发 `close_connections: false` 以保留已有连接，但这两个出站直接对共享 QUIC 连接发 CONNECTION_CLOSE，下载、SSH、通话全部中断，而 Trojan / VLESS 不受影响。现在共享连接改为“退役”：新流建立新连接，已有的 TCP 流（QUIC 流）与 UDP 会话各持一个 `Hold`，继续使用旧连接，最后一个结束后约 1 秒关闭旧连接（让最后的数据送达），没有流时立即关闭；`close_connections: true` 时引擎关闭这些流，旧连接随之关闭。旧连接的路径真的断了时由 QUIC 空闲超时结束（可见变化：`close_connections: false` 且旧路径确已失效时，旧连接上的流最多停顿约 30 s 后才结束，而不是在重置时立即中断）。拨号时发现代数已变的旧连接同样退役而不是直接关闭。测试：两个协议的进程内服务端上，重置后旧流仍可收发、新流走新连接、旧流结束后服务端看到旧连接关闭、无流时重置立即关闭、重复重置不新建连接。
- 连接代理服务器尝试全部解析地址（engine-outbound 新模块 `happy_eyeballs`、transport-quic、engine-embedded `direct`，outbounds-a-04、outbounds-b-07、transports-tls-07）：此前 TCP 按系统解析顺序串行连接、单个地址没有超时，IPv6 路由是黑洞时每条连接卡在 IPv6 的 SYN 上直到 10 s 整体超时，IPv4 根本轮不到；UDP（Shadowsocks、SOCKS5、直连）与 QUIC（Hysteria2、TUIC、XHTTP over HTTP/3）只用第一个地址。现在按 RFC 8305 去重并交替地址族排序（上次连通该主机的地址族优先，只调整顺序、不丢地址，NAT64 网络照常可用）；TCP 第一个尝试 250 ms 内没完成就并发下一个，先连上的胜出、其余丢弃，同时在途最多 4 个，每个尝试照旧经过 socket protector；QUIC 逐个地址握手，非最后一个地址最多 3 s，最后一个用满剩余的 10 s；最后一个地址从不单独限时，慢但可用的链路不会被误杀。所有尝试都在调用方任务内运行，外层超时取消时一并丢弃。地址族按“主机 + 传输（TCP / UDP）”分别记住：IPv6 TCP 可用而 IPv6 UDP 被丢弃的网络上，同一服务器的 Trojan / VLESS 走 IPv6 成功不会让下一次 Hysteria2 / TUIC / XHTTP-H3 握手或 Shadowsocks UDP 又先试 IPv6；QUIC 与 UDP 流先看 UDP 记录，没有时沿用 TCP 记录。表满（1024 项）时先丢过期项，再丢最旧的一项，直连浏览大量域名不会清空代理服务器的记录。记住的地址族在 `protect::path_changed`、换 protector 与 `reset_network`（`Dispatcher::reset_sessions`）时清空，10 分钟过期。protector 的调用次数变为“每个启动的尝试一次”。可见变化：双栈节点在 IPv6 不通的网络上延迟测试与 url-test 不再超时。测试：排序、交错启动、失败立即换下一个、慢的首个尝试仍可胜出、在途上限、在途已满时一个失败即启动第五个地址、TCP 与 UDP 的记录互不覆盖、表满时只丢最旧项、逐个模式丢弃停滞尝试且不限制最后一个、错误选择（`tokio` 暂停时钟）；真实套接字下黑洞地址后接本地监听；Hysteria2 进程内服务端前面放一个不读的 UDP 地址，握手在 7 s 内完成。
- 空闲 UDP 流不再常驻 64 KiB 接收缓冲（engine-outbound、engine-embedded `direct`、outbound-hysteria2、outbound-tuic，outbounds-a-03）：直连、Shadowsocks、SOCKS5、VMess、Hysteria2、TUIC 的每条 UDP 流此前在建流时分配并一直持有 64 KiB 清零缓冲，iOS 默认 256 条流仅此一项约 16 MiB。现在已连接 UDP 套接字在可读后用每线程一块的 64 KiB 临时缓冲读出再按长度拷出（新 `UdpFlow::connected_socket`，直连复用），VMess 的 `message_stream` 每个数据报按需分配（不清零），Hysteria2/TUIC 直接交出调度器已持有的负载（新 `recv_owned`，`recv_from` 保留）。数据报大小上限与报文边界不变。
- WebSocket 传输的 TLS ALPN 只提供 HTTP/1.1（transport-ws `alpn_for_websocket`，VLESS / VMess / Trojan 工厂，transports-tls-05）：分享链接常带 `alpn=h2,http/1.1`，开了 HTTP/2 的 nginx、Caddy 或 CDN 选中 h2 后把 WebSocket 升级请求当作非法的 HTTP/2 前言，节点完全不可用。现在构建出站时去掉 `h2`、`h3` 等非 HTTP/1.x 项，去掉后为空时用 `http/1.1`；没配 ALPN 时仍不发 ALPN 扩展。导入与已保存的节点不变，XHTTP 仍按原始 ALPN 选择 HTTP 版本。rustls 会拒绝服务器选中未提供的协议，所以协商结果只可能是 HTTP/1.1 或没有。测试：规整函数单测；Trojan + ws 在偏好 h2 的服务端上连通。
- 服务器地址是 IPv6 字面量时 URI 与 `Host` 加方括号（engine-outbound `uri_host`，transport-grpc、transport-ws、transport-xhttp，transports-tls-11）：没有 SNI / authority 的 gRPC 节点此前构建失败（`grpc authority is invalid`），ws 发出 `Host: 2001:db8::1` 被服务器按 RFC 7230 拒绝，XHTTP 在默认端口下同样缺方括号。测试：三个传输的 IPv6 字面量用例。
- 标准 TLS 不再暗示应用了浏览器指纹（node-import、transport-xhttp，transports-tls-06）：`fp` / `client-fingerprint` / `utls` 只对 REALITY 生效，标准 TLS 与 QUIC 一律发 rustls 的 ClientHello，此前导入不提示，XHTTP 却默认带 Windows Chrome 的 `User-Agent`，形成真实流量里不存在的组合。现在带指纹、实际走标准 TLS 的节点（Trojan、VLESS/VMess `security=tls`、HTTP over TLS、Hysteria2、TUIC）在 `ImportedNode::notes` 里带 `tls_fingerprint_not_applied`（为空时不输出，旧客户端照常解析），出站 JSON 不写指纹字段；XHTTP 只在握手模仿浏览器（REALITY 等 `Security::Custom`）时默认带浏览器 UA，明文、标准 TLS 与 HTTP/3 不再默认发送 `User-Agent`，`headers` 里显式设置的照常发送。客户端需按该代码显示提示（另行跟进）。
- HTTPS 解密的脚本与拒绝应答（script-runtime、engine-native、engine-embedded、mitm-policy，mitm-scripts-04/08/09/13/15/16）：
  - `reject-dict`、`reject-array`、`reject-img`（`reject-tinygif`）、`reject-video` 此前与 `reject` 一样只回空正文，依赖 `{}` / `[]` / 图片解码的应用解析失败或反复重试。现在分别回 `200` 的 `application/json; charset=utf-8` `{}` / `[]`、1x1 `image/gif` 与空的 `video/mp4`（`HttpMitmAction::Respond`）；`reject`、`reject-200`、`reject-<状态码>` 仍无正文。`MitmPolicyRewriteResult` 新增 `reject_body`（`MitmPolicyRejectBody`），kind 仍为 `Reject`。HTTP/1 本地应答遇到 HEAD 时保留 Content-Length、不写正文。可见变化：linux-cli 对这些变体报告的动作名由 `reject` 变为 `respond`；engine-native 的 SOCKS5 CONNECT 预检查只对无正文的拒绝断开连接，命中 `reject-dict` 等变体的目标不再在 CONNECT 阶段被拒绝，连接照常建立；只有该连接被解密时，其中的请求才得到上述本地应答。
  - `http-response` 脚本此前看不到对应请求：`$request.headers` 是响应头、`$request.body` 为空。`NativePlainHttpMessage` 新增 `request_headers`、`request_body`，HTTP/1 与 HTTP/2 数据面在响应阶段带上已发送的请求头与（已缓冲时的）请求正文，QuickJS 与 Node 执行器据此构造 `$request`。HTTP/2 按 RFC 9113 §8.2.3 拆开的多条 `cookie` 字段，交给脚本与规则时按 `; ` 合并为一条，转发到源站时再拆开。
  - 第三种格式正文脚本在文本模式下同时提供 `body` 与 `bodyBytes`（惰性、不可枚举），`$done({bodyBytes})` 在文本模式下生效；非 UTF-8 正文在脚本读 `bodyBytes` 时以字节传入。
  - `$httpClient` / `$task.fetch` 跟随重定向（最多 5 跳，共用一次超时；303 与 POST 的 301/302 改为 GET；`Authorization`、`Cookie` 与脚本设置的 `Host` 只发往同源），`auto-redirect: false` / `opts.redirection: false` 关闭；支持 `binary-mode` 应答与 `bodyBytes` 字节请求体。
  - 持久化存储（`$persistentStore` / `$prefs`）文件损坏时不再让脚本执行器无法启动：原文件改名为 `.corrupt` 备份、以空存储继续（`ScriptStoreRecovery` 回报，`persistent_store_recovery()` 可读）；写入先写临时文件并 `fsync`，再替换原文件（Windows 上对共享冲突重试），内容未变不写盘。
  - 测试：mitm-policy 拒绝变体契约（含常见格式`[Rule]` 写法），engine-embedded 端到端 GET / HEAD 与响应脚本读取请求头、HTTP/2 Cookie 合并，engine-native QuickJS 响应脚本读请求、存储隔离，script-runtime 一致性用例（重定向、binary-mode、`bodyBytes` 双视图、存储损坏）。
- HTTPS 解密不再为每个主机或每条消息重新编译整份策略（mitm-policy、engine-embedded，mitm-scripts-07/11）：此前每个新的 TLS/QUIC 主机在连接路径上都要新建引擎并加载整份合并策略（上限 8 MiB，编译全部正则），iOS/Android 单线程隧道在此期间停顿；判定缓存满 512 条整表清空；Map Local 与 header-block 每个请求重新扫描策略并新建引擎，引擎池只留 2 个空闲引擎。现在策略按修订（长度与文本哈希）编译一次：主机名判定每个修订保留一个引擎，Map Local、header-block 的匹配与改写引擎和 jq 规则（含每条过滤器编译后的 jaq 程序，首次命中时编译）按修订缓存；规划用引擎按修订限量：每个修订已借出与空闲的引擎合计不超过 2 MiB 策略文本可容纳的数量（至少 1 个、至多 4 个），嵌入式数据面在阻塞线程池上规划带脚本的消息时（`plan_waiting_for_engines`），引擎全部借出则等待归还而不再重新编译整份策略，3 MiB 策略在网页并行发出几十个请求时也只加载一次；异步线程上不等待，`needs_body` 改用每个修订一个共享引擎；引擎池空闲上限 4 个且合计不超过 2 MiB 策略文本（至少保留 1 个），优先丢弃已替换策略的引擎；判定缓存改为两代，满时只丢较旧一代。编译结果与策略同生命周期：engine-embedded 的 `MitmEngine` 持有 `CompiledPolicyRelease`，重载或停止时释放该修订的空闲引擎、主机名引擎、`needs_body` 引擎及 Map Local、header-block、jq 编译结果（`release_compiled_policy`），各缓存最多 4 个修订（当前策略、重载后仍被长连接使用的旧策略、桌面本地代理与临时探测代理同时存在时不互相挤出），只作为未释放调用方的上限，不会在重载后长期保留旧策略的编译副本。判定与规划结果不变（对照测试 `tests/policy_cache_contracts.rs`；并行规划的加载次数见 `tests/engine_pool_contracts.rs`）。
- HTTPS 解密的改写计划不再失效或误用（mitm-anixops-sys、mitm-policy、engine-native、engine-embedded，mitm-scripts-02/03/05/06/12/14）：
  - Rust 的 `AnixOpsRewriteAction` 缺少 C 的 `ANIXOPS_REWRITE_URL_REWRITE_200 = 28`，`<pattern> <url> 200` 规则命中时读到未声明的枚举值（未定义行为）。现补齐该值，按“不改写、照常放行”处理；插件导入时 `200` 改写行评为不支持并注释掉，不再让内核在它处停止查找而遮住同一 URL 后面的拒绝或重定向；新增单元测试解析 C header，任一 enum 或缓冲区容量与 Rust 不一致即失败。
  - `header-replace-regex` 在生产路径上写入未展开的替换模板（计划构建时传入空的 header 值）。现在逐个 header 值按规则顺序求值，只替换命中的值（多个 `Set-Cookie` 只改命中的那个）；值超出内核容量时保持原值并给出警告。
  - 消息体含 NUL 字节时整个计划失败，`binary-body-mode` 脚本在二进制响应上从不运行；非 UTF-8 消息体被有损转换插入 U+FFFD。现在计划不再携带消息体，正文规则只在 UTF-8 且无 NUL 的正文上运行，其余原样保留并给出警告，脚本调度不受影响。
  - 合并后的策略没有 `[Argument]`，内核把脚本 `argument={X}` 解析为空并吞掉 JSON，`enable={X}` 让脚本恒为关闭。现在导入时按插件声明的默认值解析 `argument=` 与 `enable=`（`[Argument]` 在 `[Script]` 之后也可），未声明的花括号（如 JSON）原样保留并编码以免内核再次解析；解析为关闭的脚本注释掉（`script.disabled`），引用未声明参数的开关保持开启并评为部分支持（`script.enable_unresolved`）。属性值的读取与内核完全一致（按引号与括号外的逗号分段，首尾为同一引号时才去掉外层引号），某种格式的 `argument="{"a":"b",...}"`（内层引号未转义）整段读取；写回后 `argument=` 段达到内核 4096 字节缓冲时评为部分支持（`script.argument_too_long`）。各插件的同名参数互不影响。
  - 只要命中脚本就强制缓冲消息体，忽略 `requires-body=false`。现在只有正文规则和 `requires-body=true` 的脚本才缓冲；不读正文的脚本返回的 body 被忽略并给出 `engine.native.runtime.http_script_body_ignored`；流式转发时恢复原始的 `Content-Length` / `Transfer-Encoding` / `Content-Encoding`。已知限制：消息体超过缓冲上限时 engine-embedded 仍整条原样转发，不应用不需要正文的 URL 拒绝/重定向、header 规则和脚本，HTTP/1 连接之后的请求也一并直通（见 `docs/manual-intervention.md`）。
  - 正文改写链超出 16 条记录或输出比输入多出 2048 字节以上时整条改写被静默丢弃。现在输出超出缓冲时以更大缓冲重试（上限 4 MiB），超过 16 条规则时仍应用全部正则规则并警告其后的 jq 步骤未运行；确实无法整体改写时保持原文并警告，不影响同一消息的其他改写。
- 抓包内存预算按连接分摊，不再因一条连接整体清空（engine-embedded `capture`，ee-capture-mitm-01、08）：此前一条连接的原始字节或解密内容超过预算时，整份抓包被清掉，且该连接被永久拉黑、之后的交换再也不记录；`clear_capture` 后仍在进行的连接也不再记录，交换下标会被重复使用，`load_capture` 读入的会话沿用存档里的连接 id，可能与正在记录的连接冲突。现在每条连接最多占预算的一半，超出部分只计数不保存并标记截断；腾空间时依次丢弃已结束交换的正文、HTTP/2 帧时间线、最早的已结束交换，再到其他连接，最后才动当前连接自己；被移出预算或被清空的未结束连接只保留外壳，下一次交换照常记录，交换下标保持稳定（新增 JSON 字段 `index`）；单条连接超过交换数上限时滚动丢弃最旧的已结束交换。状态新增只增字段 `dropped_exchanges`、`dropped_bodies`；读入的会话改用从 `1<<52` 起的新连接 id。测试覆盖单连接占满预算只丢自己的旧正文、超出份额的原始字节只计数、清空后继续记录、交换滚动、被移出的连接重新记录、读入会话不与实时连接冲突。
- 明文 HTTP/1 解析放宽并为分块编码设界（engine-embedded `mitm::http1`、`mitm`，ee-capture-mitm-02、03）：此前头部含非 UTF-8 字节（如 GBK 文件名）、只用 LF 结尾、折行、ICY 状态行等常见偏差都会让连接失败；分块大小用未检查的算术累加，超长的十六进制大小可溢出，块扩展与 trailer 没有上限，转发时缓存的分块帧可无限增长。现在非 UTF-8 字节按可逆转义原样转发，裸 LF 与折行可读，读不懂的请求头或非 HTTP/1.x 状态行改为原样透传，只拒绝不安全转发的写法（互相矛盾的 `Content-Length` 返回 502）；分块大小只接受 1–16 位十六进制且用检查过的算术，缓存的分块帧不超过正文上限加头部上限，trailer 不超过头部数上限，超限按过大处理而不是报错。测试覆盖溢出的分块大小、分块缓存上界、GBK 头部、裸 LF 与折行、读不懂的头部透传、重复 `Content-Length`，以及端到端的 GBK、ICY、冲突长度与不可读请求。
- 脱敏导出覆盖更多凭据（engine-embedded `capture::redact`，ee-capture-mitm-04）：此前超过解析上限的 JSON、NDJSON、带 `)]}'` 前缀的 JSON、multipart 与 XML 正文、`Location`/`Referer`/`Link`/`Refresh` 里的网址、URL 片段，以及 `access_key`、`private_key`、`jwt`、`sig`、`otp` 等常见凭据参数都原样导出；解码失败或解码输出达到上限的压缩正文会以原始编码字节导出。现在被截断的 JSON 按词法逐项脱敏，multipart 按字段名、XML 按元素名脱敏，网址类头部与片段参数一并处理，敏感词按单词切分匹配（`code` 只在查询与表单参数里脱敏）；无法完整解码的编码正文在脱敏导出中省略并加 `X-AnixOps-Redacted-Body` 头。测试覆盖截断 JSON、NDJSON、multipart 与 XML、网址头部、凭据名与无害词、非 UTF-8 头部。
- HTTP/2 解密连接处理源站 GOAWAY 并限制缓存正文总量（engine-embedded `mitm::http2`，ee-capture-mitm-06、07）：此前源站发 GOAWAY 后，App 侧新流被以 `INTERNAL_ERROR` 重置、App 不会重试；每条连接上所有流缓存的正文没有总量上限，并发大请求可耗尽内存。现在源站 GOAWAY 后向 App 发送 GOAWAY，未发往源站的流以 `REFUSED_STREAM` 重置供 App 重试，已在进行的流在空闲超时内完成；每条连接缓存正文总量上限为单个正文上限的两倍，超出的流改为流式转发并在抓包里标注 `busy`。测试覆盖源站 GOAWAY 后已有流完成、App 收到 GOAWAY 并在新连接上重试。
- pcapng 导出的解密文本与写入的正文一致（engine-embedded `capture`，ee-capture-mitm-09）：此前写入的正文是解码或截断后的内容，却保留原始 `Content-Length`、`Transfer-Encoding`、`Content-Encoding`，抓包分析工具按原长度读会错位，未应答的请求也会打乱响应顺序。现在原框架头改名为 `X-AnixOps-Original-*`，按写入字节补 `Content-Length`，截断时加 `X-AnixOps-Truncated`；1xx、204、304 与 HEAD 的响应保持无正文，未应答的交换排在最后。测试覆盖框架头改写与响应逐条读回。

- 包隧道连接与 UDP 流上限按平台设定、满额时回收空闲（engine-embedded `tunnel`、`config`）：`limits.max_tcp_connections` 此前在所有平台默认 128（按 iOS Network Extension 约 50 MB 内存预算定的），满额时新 TCP 连接握手后立即被关闭，占着名额的往往是 300–600 s 才释放的空闲 keep-alive 连接，桌面多标签浏览和网关模式下网页资源随机失败；UDP 流表满（默认 256）后新流的数据报一律丢弃且每个数据报都 O(n) 遍历全表，BT/DHT 占满后语音与游戏的新 UDP 流连不上。现在默认值按平台取：TCP iOS 128、Android 512、桌面 1024（系统代理同值），UDP iOS 256、其他 4096；iOS 不变，显式配置照旧生效，但都不超过进程的文件描述符预算：Linux、Android、macOS、iOS 上启动时把 `RLIMIT_NOFILE` 软限制提到硬限制（Apple 平台不超过 `kern.maxfilesperproc`），再把 TCP、UDP 上限压到预算内（预留 1/4、64–512 个描述符，TCP 不超过余下的一半，UDP 取 TCP 剩下的；硬限制 1024 时为 384/384），避免描述符先于上限耗尽、新连接以 EMFILE 失败而空闲回收不触发。TCP 满额时新连接关闭最久没有载荷且空闲至少 30 s 的连接并接替它（MITM 解密的连接按 App 侧读写计活动），只有全部活跃时才拒绝。UDP 满额时一次扫描先清掉已结束的流，再关闭一批（上限的 1/16）空闲至少 15 s 的流，空闲最久的先关；没有空闲流时，占用超过表 1/4 的应用套接字让出它最不活跃、且至少 2 s 没有数据报的流（正在收发的游戏与通话流不会被换掉 NAT 映射）；仍无空位才丢弃，并在 250 ms 内不再扫描。活动时间同时计上下行。TCP 中继的空闲超时改为按最后一次载荷精确计时（此前为 1–2 个 `idle_timeout`）。`TunnelSettings` 新增 `tcp_evict_idle`、`udp_evict_idle`，新增常量 `DEFAULT_MAX_TCP_CONNECTIONS`、`DEFAULT_TCP_EVICT_IDLE`、`DEFAULT_UDP_EVICT_IDLE`，`DEFAULT_MAX_UDP_FLOWS` 按平台取值；隧道统计新增 `tcp_evicted`、`udp_evicted`（只增字段）。
- 监听器不再因一次瞬时 accept 错误整体退出（engine-outbound 新模块 `accept`，inbound-mixed、engine-inbound、node-runtime 管理接口、engine-native 回环监听）：`serve_intercepted` 等 accept 循环此前用 `accept().await?`，macOS/iOS 上客户端在被接受前 RST（`ECONNABORTED`）、Windows 的 `WSAECONNRESET`、或文件描述符耗尽（`EMFILE`/`ENFILE`，Linux 默认软限制 1024）一次就让本地代理、系统代理、局域网共享和回放代理永久停止，界面仍显示已连接。现在单个连接的错误直接跳过，资源类错误（`EMFILE`、`ENFILE`、`ENOBUFS`、`ENOMEM` 及未知错误）退避 50 ms 起、倍增至 1 s 后重试，不会忙循环；只有监听套接字本身失效（`EINVAL`、`EBADF`、`ENOTSOCK`）才返回错误。重试过的错误计入新计数 `MixedStats::accept_errors` / `InboundStats::accept_errors`（只增字段），系统代理、局域网共享、回放代理的状态回答新增同名字段 `accept_errors`；engine-native 回环监听同样把 `EBADF`/`ENOTSOCK` 视为监听失效，资源类错误首次出现时给出一次警告诊断 `engine.native.runtime.accept_loop_retrying`。

- 经代理监听解密的 HTTPS 也按请求分流（engine-embedded `connections`/`local_proxy`/`lan_share`/`replay_proxy`，ee-dataplane-02）：桌面本地代理、包隧道的系统代理监听（iOS/macOS 默认接管模式下 Safari 与大多数 App 走这里）、局域网共享和回放代理解密 HTTPS 时，交给拦截器的出站视图没有实现 `request_router`，解密后的请求一律沿用按主机名选出的出站，`URL-REGEX`、`USER-AGENT` 及包含它们的 AND/OR/NOT 规则（含指向 `REJECT` 的）都不生效，与包隧道行为不一致。现在代理监听与包隧道共用 `HostedDispatcher`（新 `Dispatcher::with_requested_target`），每个解密请求的分流与隧道相同；客户端按域名请求时连接与每个请求都按该域名路由，不会按拦截器的占位地址 `0.0.0.0` 匹配或连接。解密连接也带上该监听的进程名（本地进程、`LAN <地址>`、`Replay`），`PROCESS-NAME` 规则与未解密时一致。局域网共享与回放代理的明文 HTTP 首个请求此前不交给分流，现在与本地代理一样匹配 `URL-REGEX`、`USER-AGENT`；回放代理的连接也带上客户端地址与监听端口（`SRC-IP`、`IN-PORT`）。局域网共享上其他设备的解密连接及其每个按请求分流的连接都带上该设备的 `LanPeer`，按请求分到 DIRECT 时仍经 `lan_guard` 检查，不能借 `URL-REGEX` 访问本机回环与接口地址。测试：系统代理监听上解密 HTTPS（域名与地址两种请求）的换出站、`403` 拒绝与源站连接数；局域网共享与回放代理上明文 HTTP 的 `URL-REGEX`、`USER-AGENT` 拒绝；局域网设备的解密请求经 `URL-REGEX` 分到 DIRECT `127.0.0.1` 时被拒绝（`502`，DIRECT 未拨号）。

- 订阅规则与策略组不再因一个节点被整体丢弃（node-import、engine-embedded，见 `docs/architecture/routing-policy-group-model.md`「引擎出站上限与不能运行的节点」）：`import_text` 此前只要有一个节点不支持、超过 64 个节点或有一个 id 不合法，就静默不输出 `routing`，订阅退回单节点且没有任何提示。现在新的 `node_import::fit_subscription_routing` 只把不能运行的节点（及 `via` 链不能运行或超过 4 跳的节点）从规则导入里去掉，引用它们的组成员与规则按“目标未导入”跳过并各给一条 `routing_warnings`，开头一行按原因汇总被排除的节点数。引擎每份配置 64 个出站的上限不变（iOS 包隧道内存预算）；节点超过 64 个时只写规则、组成员、默认成员、网络规则目标和规则集下载 `via` 引用的节点及其链，报告新增 `routed_node_ids` 列出 `routing.outbounds` 必须包含的节点，被引用的节点超过 60 个（给全局模式选中节点及其链留位）时不输出 `routing`。凡是不输出 `routing`（规则或组超限、`subnet` 组网络规则超限、没有能运行的节点、导入本身无效），`routing_warnings` 第一行都说明原因，且不会被 32 行的上限截掉。新增 `engine_embedded::nodes::subscription_routing_envelope`（按用户编辑后的节点判断能否运行、补上选中节点、用引擎自己的校验检查结果）供客户端替代各自的拼装逻辑；`MAX_NETWORK_RULES`、`MAX_VIA_CHAIN` 改由 node-import 导出、引擎共用。测试：node-import 不支持节点只去掉自身、无节点可运行、100 个节点只写被引用节点、超过 60 个被引用节点；engine-embedded 用户编辑后的可运行性、选中节点补入、无规则订阅。
- 订阅规则导入设上限并去掉二次方开销（config-core `routing_import`、`routing`）：规则行数、策略组数、组成员总数此前不设上限，组的取舍每轮重扫全部组（长链组为组数平方），逻辑规则内每个规则集引用都把剩余正文整体大写一次，`RoutingModel::from_spec` 的组成环检查按组递归、组成员去重为平方。现在超过 65536 行规则、512 个组或 65536 个组成员时在开始工作前整体不导入并给出原因；单组超过 4096 个成员跳过该组，单条规则超过 64 KiB 跳过该规则；警告最多 1024 条，其余计数为一条；组的取舍只重查受影响的成员，规则集引用一次扫描改写，成环检查改用显式栈，成员去重用集合。测试：513 个组被拒绝、512 层组链导入与逐层丢弃、超大组跳过、警告计数、2000 个引用的逻辑规则与超长规则、10 万层组链的成环检查。
- YAML 订阅格式的 `GEOIP,LAN` 与 `GEOIP,private` 不再永不命中（config-core `routing_import`）：它们此前按国家代码导入为 `GEOIP,LAN`，而内核没有 `geoip-lan` 数据，私有网络流量于是落到后面的规则（通常是代理）。现在（含逻辑规则内、带引号、不区分大小写）改写为内核内置的 `RULE-SET,LAN`，不会指向同名的规则提供者。测试覆盖改写结果与 `192.168.1.1` 直连、公网地址走代理的判定。
- 订阅里的 HTTP 与 SOCKS5 代理节点可以导入（config-core、control-domain、node-import，见 `docs/architecture/subscription-catalog-runtime-orchestration.md`「HTTP 与 SOCKS5 代理节点」）：引擎早有 `outbound-http`（含 HTTPS）与 `outbound-socks`，但所有订阅格式都把这类条目当作不支持跳过。现在链接（`http://`、`https://`、`socks5://`、`socks5h://`、`socks://`）、各常见订阅格式都读出这类节点，凭据存入新键 `proxy.username`、`proxy.password`，HTTPS 带 TLS 服务器名、`insecure` 与证书固定；node-import 生成对应出站。SOCKS5 over TLS、HTTP 额外请求头或请求路径、只有密码没有用户名等引擎不能承载的设置报不支持，不会降级运行。凭据只在节点带有时参与节点 id 的凭据哈希（`node_id::LATER_CREDENTIAL_KEYS`），已有节点的 id 不变。不是代理的网址行（订阅地址、规则列表）在链接列表里照旧忽略。测试：各格式导入得到相同出站、链接的百分号与 base64 凭据、网址行不被误认、不能承载的设置、同一服务器不同用户的 id 与跨格式 id、注册表构建出站。
- 订阅节点 id 改为稳定 id（config-core 新模块 `node_id`、control-domain、node-import、engine-embedded）：此前 id 是 `{格式}-{协议}-{ASCII 化的名称}`，重复时后缀取已出现的 id 数，非 ASCII 名称全部折叠（「🇭🇰 香港 01」「🇯🇵 日本 01」都折叠成同一个以格式名开头的 id，纯中文名同样相互重复），订阅服务商在前面插入或调整节点后，客户端按 id 保存的选中节点和策略组选择会静默指向另一个国家或地区的节点。现在各常见订阅格式与分享链接的节点 id 为 `{协议}-{主机}-{端口}-{端点哈希}`（SHA-256，覆盖协议、主机、端口、传输、TLS 服务器名与所经节点），同一端点上凭据不同的节点加凭据哈希后缀（不含凭据本身），完全相同的条目加 `-2`、`-3`；名称和位置不参与，重排、插入、改名都不改变其他节点的 id，同一台 Shadowsocks 服务器从任一格式导入得到相同 id（带 TLS 的协议因各格式填写 SNI 的方式不同不作此保证）。旧 id 保存在元数据 `subscription.legacy_id`（`NODE_METADATA_LEGACY_ID`）与 `ImportedNode.legacy_id`，`config_core::node_id::find_node` 先按新 id、再按旧 id 查找，`single_node_envelope` 已改用它；旧 id 查找保留一个版本，只对生成旧 id 时的同一份订阅内容准确，客户端须在升级后首次加载已保存内容时把保存的选择迁移到新 id（见 `docs/architecture/subscription-node-ids.md` 与 `docs/manual-intervention.md`）。测试：`node_id` 单元测试固定 id 格式与旧 id 算法，`tests/node_id_contracts.rs` 覆盖六种格式的重排、插入、改名、同名不同节点、同端点不同凭据与重复条目、长主机名、链式节点改名，engine-embedded 覆盖按旧 id 选中节点。
- 订阅导入逐条容错（config-core、node-import）：链接列表及各常见订阅格式的解析器此前对每个条目用 `?` 传播错误，一个不支持的类型（如 YAML 订阅格式的 `type: hysteria2`、JSON 订阅格式的 `socks`）、一条格式错误的链接，甚至某种格式的 `[Proxy]` 首行的 `DIRECT = direct`，都会让整份订阅零节点、客户端只见“无法识别”。现在坏条目逐条跳过，在 `SubscriptionDocument.diagnostics` 记一条 `Warning`（沿用原错误 code，固定英文写格式、序号、条目名与类型和原因，不含条目原文与凭据），其余节点照常导入；只有一个可用节点都没有时才返回第一条的原错误。YAML 订阅格式的 `proxies` 与 JSON 订阅格式的 `outbounds` 逐条反序列化，单条字段类型不对不再让整份格式识别失败。内置策略条目（常见格式的 `X = direct`、`reject*` 及 `Home = direct, interface=en0` 别名，YAML 订阅格式的 `type: direct`/`reject`/`dns`，第三种格式的 `direct`/`reject`）不是节点，静默跳过；规则与策略组引用这些名称时按 `DIRECT`/对应 `REJECT` 导入，别名选项不导入并给出 `option_ignored` 警告。另一种格式只在至少一行按位置参数解析成节点时认领 `[Proxy]` 段，否则交给某种格式。`node-import` 报告新增 `skipped`（`[{code, message}]`，最多 32 条）与 `skipped_count`，没有跳过时不输出；跳过的条目不像 `unsupported` 那样关闭 `routing`，引用它们的规则与组成员照旧在 `routing_warnings` 里说明。说明见 `docs/architecture/subscription-catalog-runtime-orchestration.md`「条目级容错」。
- 另一种格式密码带 `=` 不再被当成某种格式写法（config-core）：判断另一种格式位置参数与某种格式的 `key=value` 时此前只看字段里有没有 `=`，SS-2022 的 base64 密钥（`"AAAAAAAAAAAAAAAAAAAAAA=="`）、带填充的 Trojan 密码让整份另一种格式订阅失败（首行交给某种格式后报 `option must use key=value`，非首行报“不能混用写法”）。现在只看端口后第一个字段：加引号的、或 `=` 前不是单词、或 `=` 后只有填充的都是位置参数，密码原样保留 `=`。
- XHTTP 走 HTTP/3 不再绕过 `via` 与宿主拨号器（transport-xhttp、transport-quic、engine-outbound）：VLESS、VMess、Trojan 出站在 TLS ALPN 恰好为 `h3` 时，QUIC 此前总是自己用系统解析器解析服务器、开受保护的 UDP 套接字直连，节点写的 `via` 被静默忽略，落地机看到用户真实 IP，本地网络能看到 SNI 与 DNS 查询。现在 QUIC 连接经出站的拨号器建立（新 `QuicConnector::connect_through`）：只有系统拨号器（新 `Dialer::is_system`，仅 `TcpDialer` 为真）才自己开套接字，其他拨号器的数据报走 `Dialer::open_datagram`，服务器域名交给前置节点或宿主拨号器解析；前置节点不转发 UDP 时连接报 `Unsupported`，不回退直连。

### Added

- MITM 插件兼容（常见格式）：插件导入器识别第三种格式的 `[rewrite_local]`/`[mitm]`（含注释段头 `#[rewrite_local]` 与无段头 snippet），`<url> url script-*` 转为 `[Script]` 行、`url response-body` 转为 url-first body 改写；某种格式的 `[URL Rewrite]` 的 `<url> <replacement> <type>` 与带阶段前缀的 `[Header Rewrite]` 转为核心语法；第三种格式的 `echo-response`、header 整块正则、`[task_local]` 判为不支持且不交给核心，`[Panel]` 忽略（#161）。脚本运行时新增第三种格式 API：`$prefs`、`$notify`、`$response.statusCode`，以及只给第三种格式专用脚本（用到 `$task` 且不出现某种格式专用的全局变量）的 `$task.fetch`，避免 Env.js 一类跨端脚本误走第三种格式分支。
- iOS C ABI feature set 3：新增 `networkcore_ios_mitm_inspect_plugin`，无需 runtime handle，主 App 导入插件时传入插件文本，得到 JSON（名称、支持等级、hostname/排除项、行计数、`resources` 远程资源清单 `script`/`map_local_data` 与行号、文本报告）。App 可据此下载常见格式转换来的脚本与 Map Local 数据，不必自己解析插件。
- MITM 插件的远程资源：导入器新增 插件导入器的 `remote_resources`，列出插件用到的全部 `script-path`（含第三种格式转换来的脚本）与 `[Map Local]` 远程 `data` URL，供 App 下载；带资源的插件导入函数 把已下载的数据（单个 ≤256 KiB）以 base64 内联进 `[Map Local]` 行并保留 `data-type` 对应的 Content-Type，未提供时判为 `map_local.remote_data_missing`。第三种格式的 `url echo-response <mime> echo-response <url>` 转为同样的 `[Map Local]` 行（原为不支持）。iOS/嵌入式 MITM 配置新增 `resource_assets`（URL → 本地文件，启动时读取，总计 ≤2 MiB）。
- MITM 规则正则改用 PCRE2：`mitm-anixops-sys` 默认 feature `pcre2` 以 `ANIXOPS_ENABLE_PCRE2` 编译 C 核心，PCRE2 由 `pcre2-sys`（固定 `=0.2.9`，MIT/Unlicense，PCRE2 本身 BSD-3）静态编译链接，`vendor/pcre2/pcre2.h` 为同版本头文件；`.cargo/config.toml` 设 `PCRE2_SYS_STATIC=1` 不链接系统库。`mitm-policy` 每次加载配置前切到 PCRE2 后端，插件里的前瞻 `(?!…)`、`\b`、反向引用、惰性量词、`(?i)` 等写法按常见格式的语义匹配；新增 `AnixOpsMitmPolicyEngine::uses_pcre2_regex`。
- iOS/嵌入式 MITM 脚本的 `$httpClient`（及 `$task.fetch`）不再禁用：每个请求经隧道的 dispatcher 开一条连接（与设备自身连接同样走路由），HTTP/1.1、`Connection: close`、应答上限 1 MiB、不跟随重定向，错误为固定文案。`engine-native` 新增 `NativeQuickJsScriptExecutor::with_http_client` 并转出 `ScriptHttpClient` 类型；`FlowInterceptor` 新增 `set_script_outbound`（默认忽略）。
- 访问统计补齐 UDP 与 Mux.Cool：每个用户的 UDP 会话（VLESS/VMess/Trojan 的 UDP、XUDP、Shadowsocks UDP、TUIC/Hysteria 2 等 QUIC 会话）按目标计数，协议为 `quic`（首个数据报是 QUIC Initial）或 `udp`；目标是地址时解密 QUIC v1/v2 Initial 包（RFC 9001/9369，只需 DCID）重组 CRYPTO 帧读出 ClientHello 的 SNI，最多看 4 个数据报，名字出来前的流量挂在该流上一并计入。回包按来源地址归到对应流，域名目标归到会话最近的流；每个会话最多 64 个流，其余计为“其他”。Mux.Cool 的 TCP 会话像连接一样计数，UDP 会话像流一样计数。`engine-inbound` 新增依赖 `ring`（工作区已有）。
- 按用户、按目标的访问统计（`engine_inbound::destinations`，管理 API `GET /v1/inbounds/{tag}/destinations[?reset=true]`）：有用户的 TCP 连接在第一个字节时按目标主机与嗅探协议（`tls`/`http`/`bittorrent`）开一个计数，主机取客户端请求的域名，地址目标优先用首包的 TLS SNI / HTTP Host，否则用地址；每用户每个窗口最多 256 个主机，其余计为空主机（其他）。anix-agent 读取后折算成可注册域名并经 `destinations.v1` 上报，恢复面板“访问统计”（换用 anx-node 后一直无数据）。Mux.Cool 会话与 UDP 暂不计入。
- 流量优先级与按类别限速（`engine_inbound::qos`，管理 API `GET`/`PUT /v1/qos`，feature `qos`）：面板把流量类别（视频、下载……）的优先级（high/normal/low）和每用户上限（如 Steam 下载 5 Mbit/s）下发为类别的域名、网段与嗅探协议。连接在转发时按目标名称/地址或客户端首包（TLS SNI、HTTP Host、BitTorrent 握手）归类，只调度下载方向：节点调度器以 `egress_mbps` 为容量、每个限速用户以其限速为容量，按短窗口测量各优先级速率，低优先级只用高优先级剩下的部分（至少 `min_share_percent`，默认 10%），空闲时可跑满；有 `limit_mbps` 的类别对每个用户的该类连接合计限速。Mux.Cool 会话与 UDP 暂不调度。管理 API 请求体上限提高到 32 MiB 以容纳规则列表。

### Changed

- 仓库拆分：客户端连同 git 历史迁到公开仓库 [AnixOps/anixops-net](https://github.com/AnixOps/anixops-net)，本仓库只保留 AnixOps Net 的网络内核（`crates/*`、`apps/anixcore`、`apps/linux-cli`、`apps/windows-cli`、`third_party/mitm_anixops` 与内核文档）。客户端仓库固定引用本仓库的一个内核 commit，并有自己的 CI（UI、Linux GUI、Windows 构建与 MSI、Swift、iOS/macOS Xcode）、`ios-testflight.yml` 和 `release.yml`（Windows MSI 与 portable ZIP，内含由固定内核 commit 构建的 `networkcore-windows` CLI；Linux 桌面 tarball 与 `.deb`）。
  - 删除 `apps/windows-gui`、`apps/windows-service`、`apps/linux-gui`、`apps/ios`、`installer/windows`，workspace 去掉对应 member，`Cargo.lock` 只删去不再使用的依赖。
  - 删除 `ios-testflight.yml`、`refresh-pnpm-lock.yml`、`refresh-windows-icon.yml` 以及 iOS 清单校验、iOS 合同字段、XCFramework 打包和 Windows `windres`/`rc` 兼容 shim 脚本。
  - CI 去掉 Windows GUI 前端、Linux GUI、Windows MSI、Node、Swift、iOS Xcode 和 Apple project smoke 任务，以及对客户端文件的 policy 检查；路径分类器去掉 `node` 组和客户端路径。新增 macOS 任务 “iOS runtime static libraries”：为 `aarch64-apple-ios` 构建 `engine-embedded` 与 `node-import` 静态库并检查两个 C header，iOS/Apple 路径或完整矩阵变化时由 CI summary 要求通过。
  - Release 只发布 Linux CLI 四件套；删除 Linux 桌面客户端、Windows 打包/attestation/release notes/publish eligibility 和 iOS upload readiness 任务，release body 注明客户端由 AnixOps/anixops-net 发布。
  - 客户端文档（iOS App/扩展/上架合同、Windows GUI 日常可用性、Windows managed client 发布合同、Windows 真机冒烟）和客户端人工事项迁到客户端仓库；`ios-embedded-runtime-ffi-boundary-design.md` 作为内核 FFI 边界保留。

### Added

- `engine-embedded` 新增 `protocols::register_extra_outbound`：本仓库之外的出站工厂可在第一个运行时创建前登记一次，之后 `default_registry()` 构建的每个注册表（C ABI 运行时、节点导入的支持判断、延迟测试、桌面本地代理）都带上它，同名类型覆盖。下游构建可原样链接本库再加自己的协议；公开构建行为不变。
- 反向代理入站（新 crate `inbound-reverse-proxy`，node-runtime 默认 feature `reverse_proxy`，`"type": "reverse_proxy"`，`GET /v1/status` 的 `features` 含 `reverse_proxy`）：HTTP/1.1，按 `Host` 匹配站点（精确名、最长 `*.` 通配、`*`），按路径前缀（按段边界、最长优先，可 `strip_prefix`）匹配路由，上游池沿用 `forward` 的均衡、主动健康检查与熔断，经入站的基础出站拨号（上游可走 ANX 路由）。补 `X-Forwarded-For`/`X-Real-IP`/`X-Forwarded-Proto`/`X-Forwarded-Host`，`Host` 可取客户端、上游或固定值，可设附加请求头；去掉逐跳头和 `Connection` 点名的头；请求体与响应体按帧流式转发，`Transfer-Encoding` 与 `Content-Length` 并存、长度冲突或非 chunked 编码一律 `400` 防走私；`101` 后裸流转发（WebSocket），透传 `1xx`；同路由复用上游长连接，复用连接已关闭时无请求体的请求重试一次。自身应答 `421`/`404`/`502`/`504`/`431`/`308`（`redirect_https`）。TLS 由 `tls` 设置终结。测试覆盖按 Host/路径分发、同连接多请求、chunked、走私拒绝、重定向、升级与上游不可达。
- 反向代理入站补 TLS：设置新增 `tls`（与其他入站相同，支持内联 PEM 或证书文件），ALPN 默认且只允许 `http/1.1`；有 `tls` 时 `forwarded_proto` 默认 `https`。TLS 包装层现转发 `background` 与 `target_health`，TLS 下上游健康检查照常运行并上报。node-runtime 中 `reverse_proxy` 入站像 `forward` 一样只经基础出站拨号（不走 egress 路由），其上游计入私网目标放行名单。

- 出站探测接口 `TcpOutbound::probe(target, timeout)`：返回经该出站到目标的往返时间。默认实现仍是对 `connect` 计时；`connect` 在对端拨号前就返回的出站（复用会话上开流，如 ANX-Line）可覆盖它，等对端应答并报告路径往返。`forward` 入站的主动健康检查改用 `probe`，`rtt_us` 由此不再只是本机开流时间；`egress:`/`ingress:` 出站把探测转给实际出站。

- 转发目标健康上报：管理 API 新增 `GET /v1/inbounds/{tag}/targets`，按配置顺序返回 `forward` 入站每个目标的 `state`（`unknown`/`healthy`/`unhealthy`/`circuit_open`）、连续失败数、熔断截止时间，以及最近一次主动检查的连接往返 `rtt_us`（失败为 0）和检查时间 `checked_at_unix_ms`；其他入站返回空列表。主动健康检查现在对单目标转发也运行（只要不是纯 UDP 且未 `disabled`），以便面板得到 ANX 路由的健康、延迟历史、诊断和 DNS 入口切换依据；单目标无论状态都照常拨号。

- HTTPUpgrade 服务端传输：入站 `"transport": {"type": "httpupgrade"}`（别名 `http_upgrade`，成员同 `ws`：`path`、`host`、`max_early_data`、`early_data_header_name`），VLESS、VMess、Trojan 入站可用。`transport_ws::server::HttpUpgradeAcceptor` 校验路径与 Host，接受 `Sec-WebSocket-Protocol` 早期数据，回 `101` 后直接传原始字节（无 WebSocket 帧），兼容主流实现的 httpupgrade 客户端。

- AnyTLS 服务端入站（新 crate `inbound-anytls`，node-runtime 默认 feature `anytls`，`"type": "anytls"`）：协议版本 2，与常见客户端兼容。用户按 `password` 的 SHA-256 认证，多用户、按用户计流量、限速与设备数限制同其他入站；客户端设置先于第一个 SYN，否则回 Alert；客户端 padding MD5 不同时下发服务端方案（`padding_scheme`，默认与客户端默认方案相同），v2 客户端收到 `v=2` 服务端设置，每个流在目标连上后收到 SYNACK（连不上时带错误信息）；心跳请求有应答。流目标 `sp.v2.udp-over-tcp.arpa` 走 sing UDP over TCP v2（地址模式与 connect 模式）经节点 UDP 出口。未知用户转 `fallback` 或被拖住。TLS 由 `tls` 设置终结。测试用按协议写的最小客户端覆盖多流、计费、SYNACK、padding 下发、Alert、UoT、fallback 和删除用户。

- 面板拦截规则：管理 API 新增 `GET`/`PUT /v1/rules`（`RulesConfig`：`block_domains` 用与分流路由相同的域名匹配写法，`block_protocols` 可选 `bittorrent`、`http`、`tls`，按客户端首包识别）。被拦截的域名（TCP 与 UDP）和协议在所有入站上直接拒绝，转发入站除外；有效规则替换旧规则，任一条无效则整体拒绝（400）并保留旧规则；已建立的连接不受影响。`GET /v1/status` 的 `features` 新增 `block_rules`。

- 用户限速与设备数限制：入站用户新增 `speed_limit`（Mbit/s，上下行各一个令牌桶，用户所有连接共享，最多一秒突发）和 `device_limit`（同时在线的客户端 IP 上限，再来一个新 IP 的连接被拒绝），默认 0 不限。限速作用于经 serve 循环转发的 TCP 流（含 Hysteria2/TUIC 的流和协议自管连接的 `ConnectionContext::relay`），UDP 报文暂不限速；设备数限制作用于 serve 循环和 Snell。`InboundStats` 与 `GET /v1/inbounds` 新增 `device_limited` 计数。

- 常规 Shadowsocks（SIP004 AEAD）服务端入站：`"type": "shadowsocks"` 的 `method` 为 `aes-128-gcm`、`aes-256-gcm` 或 `chacha20-ietf-poly1305` 时建 SIP004 入站（`inbound_shadowsocks::AeadInbound`），2022 方法照旧。始终多用户：用户 `password` 为明文密码（EVP_BytesToKey），可在运行中增删用户、按用户计流量和在线 IP；可选的入站 `password` 是不计入任何用户的匿名密钥。协议不带用户标识，服务端按首个长度块（UDP 为整包）逐个试用户密钥，同一客户端 IP 上次匹配的密钥先试。TCP 已认证 salt 记 10 分钟拒绝重放，认证失败的连接挂起排空。同端口 UDP：会话 = 客户端地址 + 其密钥。测试对本仓库客户端出站与 shadowsocks-rust 客户端（TCP、UDP、多用户）互通。

- 固定目标端口转发入站 `"type": "forward"`（新 crate `inbound-forward`，node-runtime 默认 feature `forward`）：监听端口的 TCP 连接和 UDP 报文原样转到配置的 `server:server_port`，`network` 可选 `tcp`、`udp`、`tcp,udp`（默认）。面板转发规则 = 一个 forward 入站 + `outbound`（anx-node 上如 `anx-line:<link_id>`）。转发目标是运营方配置的，可以是内网地址；forward 只走自己的基础出站，不套用分流 egress 路由；不接受用户。`GET /v1/inbounds/{tag}/traffic` 新增 `inbound` 成员：整个入站自上次 `reset=true` 以来的字节数，与用户流量一起清零，所有入站都有。

- XHTTP 客户端支持 HTTP/3：TLS ALPN 恰好为 `h3` 时，每条代理流走一条 QUIC 连接（`transport-quic`，`h3`/`h3-quinn`），三种模式都支持，VLESS、VMess、Trojan 出站均可用。互通测试新增主流实现的 VLESS-XHTTP-H3 入站（UDP），覆盖三种模式。服务端 HTTP/3 暂不支持。
- VMess、Trojan 出站支持 XHTTP：`"transport": {"type": "xhttp", ...}`（也接受 `splithttp`），HTTP 版本按 TLS ALPN 选择，与 VLESS 相同。订阅导入和分享链接导出支持 VMess（`net: "xhttp"`、`mode`、`extra`）和 Trojan（`type=xhttp`）的 XHTTP 节点。互通测试新增主流实现的 VMess、Trojan + XHTTP + TLS 入站（本内核作客户端，四种组合）和主流实现客户端以 VMess、Trojan + XHTTP 连接本内核入站。
- REALITY 上的 XHTTP：VLESS 出站可同时配置 `reality` 和 `{"type": "xhttp", ...}`（每条连接先做 REALITY 握手再跑 HTTP/2，`auto` 为 `stream-one`，与主流实现相同）；VLESS 入站可同时配置 `reality` 和 XHTTP 传输，未认证连接照常转给 `handshake` 站点。订阅导入接受 `security=reality&type=xhttp`。互通测试新增主流实现的 VLESS-REALITY-XHTTP 入站（本内核作客户端）和主流实现客户端连接本内核同类入站，各三种模式。
- 订阅导入 XHTTP 节点：`vless://` 链接的 `type=xhttp`（或 `splithttp`）连同 `path`、`host`、`mode` 和 `extra` 中的请求头、填充与上传分段设置导入为 VLESS-XHTTP 出站，`xmux` 和仅服务端的设置忽略；`downloadSettings` 和 VMess/Trojan 的 XHTTP 暂标为不支持。分享链接导出写回同样的字段。
- XHTTP 服务端传输：`transport-xhttp` 新增 `server::XhttpServer`（连接以 HTTP/2 前言开头按 HTTP/2/h2c，否则按 HTTP/1.1；入站内共享会话表，同一会话的请求可来自不同连接；`packet-up` 按 `seq` 重排、最多领先 30 段并以延后应答反压，`stream-up`、`stream-one` 走 HTTP/2；检查 Host、路径和 `x_padding` 长度，分别以 `404`/`400` 拒绝；会话 30 秒等不到下载即丢弃）。VLESS、VMess、Trojan 入站的 `transport` 新增 `{"type": "xhttp", ...}`（也接受 `splithttp`），TLS 未配置 ALPN 时提供 `h2` 和 `http/1.1`。客户端互通测试新增主流实现客户端到本内核 VLESS-XHTTP 入站的五种组合，`transport-xhttp` 新增本实现客户端与服务端的回环测试。
- 自研 XHTTP 传输：新增 `transport-xhttp`（按 [docs/protocols/xhttp.md](docs/protocols/xhttp.md) 净室实现，与主流实现的 XHTTP/SplitHTTP 线上兼容）。HTTP/1.1 支持 `packet-up`，HTTP/2 支持 `packet-up`、`stream-up`、`stream-one`；版本按 TLS ALPN 选择（无 TLS 或仅 `http/1.1` 为 HTTP/1.1，否则 HTTP/2，空 ALPN 时提供 `h2`）；每个请求在 `Referer` 中带随机长度的 `x_padding`。VLESS（非 REALITY）出站支持 `"transport": {"type": "xhttp", "path": ..., "mode": ...}`（也接受 `splithttp` 和主流实现的字段名）。CI 互通测试新增主流实现的 VLESS-XHTTP 入站（无 TLS 和 TLS 两个），覆盖上述五种组合的下载与回显。服务端传输、HTTP/3、REALITY 上的 XHTTP 和订阅导入后续补上。

- 分享链接列表支持 iWAN 线路和前置节点：新增 `iwan://用户名:口令@主机:端口?mtu=&encrypt=#名字` 链接，任一链接的查询参数 `via=<前置节点名>` 由导入器取走并解析为 `via`（`vmess://` 写在 base64 之后）。面板发给 App 的订阅仍用分享链接。
- 订阅导入支持 iWAN 节点和前置节点：
  - JSON 订阅格式新增 AnixOps 扩展类型 `iwan`（`username`、`password`，可选 `mtu`、`encrypt`），对应 `control_domain::Protocol::Iwan` 和 `iwan.*` 元数据。
  - JSON 订阅格式的 `detour` 按 tag 解析为节点 id（`proxy.via` 元数据），`node-import` 输出为出站的 `via`。
  - `detour` 指向的不是导入的节点，或前置节点本身无法运行时，该节点报为无法运行。
- 前置节点（代理链）`via`，设计见 `docs/architecture/outbound-via.md`（入口 → 传输 → 出口模型）。
  - `engine-embedded` 的出站配置新增保留字段 `via`：写字符串时指向 `routing.outbounds` 里的另一个节点，多个节点共用同一个实例（同一 iWAN 会话）；写对象时是内联出站，单出站模式只接受这种写法。
  - 节点按依赖顺序构建，拒绝不存在的节点、成环和超过 4 层的链。
  - `engine-outbound` 新增：
    - `OutboundDialer`：把出站当作拨号器使用。
    - `Dialer::open_datagram`：协议发往服务器的 UDP 走这里，默认仍是系统 UDP 套接字。
    - `TargetAddr::from_host`。
    - `OutboundFactory::supports_via`：`hysteria2`、`tuic`、`iwan` 自己开套接字，写 `via` 会被拒绝。
  - Shadowsocks（SIP004/2022）和 SOCKS5 的 UDP 改为经 `open_datagram` 发送，所以经由前置节点时 UDP 也走前置节点。
  - 第一个场景是 App 先登录 Panabit iWAN 线路，再经由它连接落地机。测试用进程内的 `inbound-iwan` 模拟线路及其 NAT 出口，验证 Shadowsocks-2022 落地节点的 TCP 和 UDP。
- iWAN 第三方互通 CI：REALITY interop 作业按 `docs/protocols/iwan.md` §10.2 在固定 commit 9f6a0e3 构建 iwand 客户端（黑盒，只构建运行），由 `.github/scripts/iwan-tun-interop.sh` 在网络命名空间里经 TUN 登录 `anixcore` 的 iWAN 入站：明文与 XOR、动态与固定地址、MTU 协商、网关 ping 与 DNS、按域名的 2 MiB HTTP 下载、超过会话 MTU 的 UDP 回包、管理 API 的在线与计费、SIGTERM 时的 CLOSE，以及错误口令被拒。
- 新增 Panabit iWAN 服务端入站 `inbound-iwan`（`node-runtime` cargo feature `iwan`，默认开启，配置 `"type": "iwan"`），按 `docs/protocols/iwan.md` §12 净室实现，复用 `outbound-iwan` 的包编解码、口令块与 XOR 掩码。一个 UDP 端口服务所有用户：OPEN 校验签名和 TLV，口令块常数时间比较，失败一律回 OPENREJ；成功时 token / session_id 用安全随机数，有效 MTU 取节点与客户端的较小值，OPENACK 带 MTU、分配地址、DNS（网关地址）和加密模式；同一用户或同一源地址再次登录替换旧会话；ECHOREQ 原样回显，CLOSE 移除会话，60 秒无包或用户被删除时会话结束。地址池（`pool`，/8–/30）的第一个可用地址是网关，用户重连拿回原地址，释放 10 分钟后回收；用户可设固定地址（`address`），固定地址不参与动态分配。每个入站一个用户态 TCP/IP 栈（`netstack-smoltcp`）接受任意目的地址，终结出的 TCP 连接和 UDP 流带着所属用户交给节点的路由和出站并按用户计费，因此面板的域名分流（SNI / HTTP Host 嗅探和经节点转发的 DNS 应答映射）对 iWAN 用户同样生效。网关只回应 ping 和 UDP 53（转发到 `dns_upstream`，默认 `1.1.1.1:53`），源地址不是分配地址的包丢弃，用户之间互访默认禁止（`allow_client_to_client`），发往客户端的包按会话 MTU 分片。另有 `mtu`（默认 1400，576–1600）和 `allow_encrypt`（默认 true）。`engine-inbound` 的 `User` 新增可选字段 `username`（客户端填写的登录名，缺省为 `name`）和 `address`（固定隧道地址），`UserStore::with_unique_keys` 让协议声明不可重复的字段：iWAN 的登录名和固定地址在一个入站内唯一，重复的用户（含管理 API 添加）报错拒绝。按真实 Panabit 的行为，OPENREJ 在签名后带 ASCII 原因：口令错误或请求格式错误为 `INVPASS`，地址池耗尽为 `NO_FREEIP_INPOOL`；`outbound-iwan` 的 `Output::Rejected` 带上原因文本，连接错误据此区分口令错误（`PermissionDenied`）和服务端地址池耗尽（`AddrNotAvailable`）。测试用 `outbound-iwan` 当客户端端到端跑 TCP、隧道内 DNS 解析和 UDP，并用原始数据报覆盖拒绝、固定地址、网关 ping、伪造源、重复登录、CLOSE、删除用户和客户端互访。
- 桌面 `PROCESS-NAME`：`engine-embedded` 新增 `process::process_name`，按客户端连接两端地址找出发起连接的本机进程（Linux 读 `/proc/net/tcp{,6}` 与 `/proc/<pid>/fd`，Windows 用 `GetExtendedTcpTable` 的 owner-PID 表与 `QueryFullProcessImageNameW`，macOS 遍历 `proc_pidfdinfo` 的 socket 描述符），名称为可执行文件名。local proxy 只在规则模式且配置含 `PROCESS-NAME`（包括逻辑规则内）时在阻塞线程上查询，结果交给规则匹配并显示在连接列表的新字段 `process`（没有时不输出）。`inbound-mixed` 新增 `ClientConnector`、`ClientAddrs` 与 `serve_clients`，`serve` 不变；`Dispatcher` 新增 `connect_process_flow`、`wants_process`，`RoutedOutbound::route_flow` 新增 `process` 参数与 `uses_process`。新依赖：macOS `libc`，Windows `windows-sys`（IpHelper、Threading）。iOS 隧道无法得知进程，`PROCESS-NAME` 规则在那里不命中。
- 订阅导入的规则补齐：`config-core` 的 `routing_import` 现在保留 `GEOSITE`、`PROCESS-NAME`、`RULE-SET`、某种格式的 `DOMAIN-SET` 和 `AND`/`OR`/`NOT` 规则。常见格式的规则集 URL、另一种格式的 `[Remote Rule]` 与 YAML 订阅格式的 `rule-providers`（`type: http`）变成新的 `ImportedRouting::rule_sets`（`ImportedRuleSet`：`id`、`url`、`format`、`interval_secs`、`via`），规则改写为 `RULE-SET,<id>,<target>`；`node-import` 的导入结果在 `routing.rule_sets` 中按 engine 配置形状输出这些规则集，新增 `rule_sets_json`。
- 节点分享链接导出：`node-import` 新增 `share_link(name, outbound)` 与 C ABI `networkcore_import_share_link`（输入 JSON `{"name", "outbound"}`，输出 UTF-8 链接；新错误码 `NETWORKCORE_IMPORT_ERR_UNSUPPORTED = 7`，ABI 版本不变）。Shadowsocks 输出 SIP002 `ss://`（base64url 凭据），VLESS/Trojan 输出常见 query 形式（含 REALITY、TLS、WS、gRPC），VMess 输出 常见的 `vmess://` JSON，Hysteria2 与 TUIC 输出各自链接，Snell 没有链接格式，输出某种格式的 `[Proxy]` 行；Mieru 暂不支持。测试保证导出再导入得到相同的出站配置与名称。
- 负载均衡策略组与节点名过滤：`config-core` 新增 `PolicyGroupKind::LoadBalance`（`load-balance`，按目的主机在健康成员间做 rendezvous 哈希，同一站点固定一个成员）和 `RoundRobin`（`round-robin`，健康成员轮流），两者与 fallback 一样做健康检查、不接受 `tolerance_ms`；`RoutingEnvironment` 新增 `round_robin`，`engine-embedded` 的 `RoutedOutbound` 提供计数。订阅导入支持常见格式的 `load-balance` 组（`strategy`/`algorithm` 为 `round-robin` 或 `random` 时为轮询），以及某种格式的 `include-all-proxies` + `policy-regex-filter`、YAML 订阅格式的 `include-all`/`include-all-proxies` + `filter`/`exclude-filter` 的正则节点过滤（`config-core` 新依赖 `regex`）。
- 新增 Panabit iWAN 出站 `outbound-iwan`（`engine-embedded` cargo feature `iwan`，默认开启，配置 `"type": "iwan"`），只依据 `docs/protocols/iwan.md` 净室实现：协议层是无 I/O 的包编解码（MD5 头签名、TLV、AES-128-ECB 口令块、8 字节 XOR 掩码、ECHO、IPFRAG 重组、不加密的 SEGRT）和 §5 会话状态机；出站层按 §11 做成可分流的逐连接出站，每个节点在首条连接时建立 UDP 会话，自带一个地址取自 OPENACK 的 smoltcp 私有栈，TCP 与 UDP 都在栈内发起，域名经隧道内 DNS（OPENACK 下发或配置 `dns`）解析，空闲 60 秒后发 CLOSE 释放，不修改平台网络设置。互通 CI 在固定 commit 9f6a0e3 构建 `iwand-server` 作黑盒，覆盖握手下发、口令错误、明文与掩码回显、ECHO RTT、CLOSE 后会话移除，以及两个节点经服务端转发的 TCP/UDP。iWAN 没有保密和认证（规格 §9）。
- 可配置 DNS：`engine-embedded` 的 `dns` 段新增 `servers`（具名上游：`tcp://` / 纯 IP、DNS over TLS `tls://`、DNS over HTTPS `https://`，可选 `server_name`，`via` 为 `proxy` 或 `direct`）、`default`、`hosts`（精确域名或 `*.` 子域名，本地应答 A/AAAA）和按域名选上游的 `rules`（`domain`、`domain_suffix`、`domain_keyword`、`rule_set`，首条命中生效）。不写 `servers` 时保持原来的 `upstream` 经 TCP 走代理。DoT/DoH 由新的 cargo feature `dns-tls`（默认开启）提供；HTTP/1.x 响应解析从 `fetch` 移到共用的 `http1` 模块。`Dispatcher` 新增 `direct()`，`TunnelSettings` 的 `dns_upstream`/`dns_timeout` 换成 `dns: Arc<DnsPolicy>`。fake-ip 的评估与建议见 `docs/architecture/embedded-dns.md`（本次不实现）。
- 规则扩展：`config-core` 新增 `GEOSITE`、`DST-PORT`（别名 `DEST-PORT`，端口或范围）、`PROCESS-NAME` 规则和某种格式写法的 `AND`/`OR`/`NOT` 逻辑规则（可嵌套 8 层，含 IP 子规则时可带 `no-resolve`），`RouteQuery` 新增 `port`、`process`，`RoutingEnvironment` 新增 `geoip_matches`、`geosite_matches`；订阅导入新增 `DST-PORT`。`RuleSet` 新增精确域名与关键字，`RuleSetEntries::parse_list` 读取常见格式 classical、YAML 订阅格式的 `payload:` YAML 和纯域名/网段列表。`engine-embedded` 的规则集新增 `domain`、`domain_keyword` 和远程下载（`url`、`format`、`interval_secs`、`via`；`fetch` 模块经出站做 HTTP/1.1 GET），按间隔在后台刷新、失败保留旧内容；`GEOSITE,<c>` 与 `GEOIP,<CC>` 匹配名为 `geosite-<c>`、`geoip-<cc>` 的规则集；规则集上限改为 32 个。运行时控制新增 `rule_sets` 与 `update_rule_sets`。`PROCESS-NAME` 由桌面 local proxy 的进程查询提供（见下条）。
- 模式切换与策略组运行时切换：`engine-embedded` 新增 `connections::Mode`（`rule` / `global` / `direct`），运行时控制新增 `mode`、`set_mode`、`groups`（每组当前成员与成员延迟）和 `select`（切换 select 组，不重启隧道）。配置新增顶层 `mode`（启动模式）与 `routing.global`（全局模式的目标：策略组、节点或 `DIRECT`，缺省第一个策略组，否则第一个节点）；单出站配置同样支持直连模式。`config-core` 的 `RoutingModel` 新增 `route_to`、`group_member`、`target_named`，`PolicyGroupKind` 新增 `as_str`；`RoutedOutbound` 的路由环境实现 `selected_member`，新增 `with_global`、`select`、`groups`、`route_global`。
- 连接记录与实时流量：`engine-embedded` 新增 `connections::Dispatcher`，隧道与桌面 local proxy 的每条 TCP 连接和 UDP 流都经它选路、登记并按连接计数，活动连接与最近 128 条已关闭连接可列出（目标、域名、命中规则、策略组链、出站、起止时间、上下行字节、`rejected` / `connect_failed`），可按 id 或全部关闭。新增运行时控制入口：C ABI `networkcore_ios_runtime_control`（JSON `{"cmd": ...}`，命令 `traffic`、`connections`、`close_connection`、`close_all`，feature set 升为 2），桌面为 `EmbeddedRuntime::control_json` / `LocalProxy::control_json`。隧道从 TCP 首包嗅探 TLS SNI 或 HTTP `Host`（`sniff` 模块，原 `mitm::sni`），连接列表显示该域名，域名规则也按它匹配（IP 规则仍匹配目的地址，连接仍发往原地址），iOS 隧道内的 DOMAIN 类规则因此开始生效。`RuleMatcher` 实现 `Display`，输出不带目标的规则行。
- 服务端 Mux.Cool / XUDP：VLESS 与 VMess 入站支持 mux 命令（3，不带地址）。同一条客户端连接上的 TCP 会话经节点出站连接，UDP 会话（XUDP，Keep 帧携带每个数据报的地址，回包带来源地址）各用一个 UDP 套接字，每条连接最多 128 个会话，New/Keep/End/KeepAlive 与错误 End 按主流实现处理，全局 ID 忽略。VLESS 的 mux 可不带 flow 或带用户的 flow（主流实现把 Vision 用户的 XUDP 放在 Vision 内）。`engine_inbound::Accepted` 新增多路复用标记字段。反向互通 CI 现在对所有协议测 UDP，包括 常见实现的 VLESS/VMess（含 XUDP）。
- 客户端隧道转发 UDP：`engine-outbound` 的 `TcpOutbound` 新增 `open_udp`，返回发往单一目标的 `UdpFlow`（`DatagramSend` / `DatagramRecv`），不支持 UDP 的协议默认返回 `Unsupported`；`UdpFlow::message_stream` 适配每次读写对应一个数据报的流。`engine-embedded` 隧道把 53 以外端口的 UDP 按（应用套接字，目标）建流转发（最多 256 条，60 秒无流量关闭），回包从应用请求的目标地址发回；出站不支持 UDP 时照旧丢弃，QUIC 回落 TCP。支持 UDP 的出站：`direct`（独立 UDP 套接字）、规则分流与策略组（按目标选路）、VMess、Hysteria2、TUIC、Snell、Trojan（`UDP ASSOCIATE`，包格式 `ATYP ADDR PORT LENGTH CRLF` + 负载）和 VLESS（UDP 命令 2、不带 flow，`u16` 长度前缀，TCP/TLS/WS/gRPC 与 REALITY 均可），每条流一条代理连接；Shadowsocks（SIP004 AEAD 与 Shadowsocks-2022，含 AES 方法的多用户身份头和 ChaCha 方法的 XChaCha20-Poly1305）每条流一个连到服务器的 UDP 套接字，测试对照 shadowsocks-rust 服务端与本仓库入站；SOCKS5 出站使用 `UDP ASSOCIATE`（TCP 连接存续期间有效，中继地址为未指定地址时改用服务器地址，丢弃分片回包）。统计新增 `udp_flows` 与 `udp_failed`。
- 反向互通 CI：`node-runtime` 新增 `client_interop` 测试（`#[ignore]`，由 REALITY interop 作业运行），用 `anixcore` 入站配置起节点，让多种常见客户端实现（含官方 Hysteria 客户端）经 SOCKS5 连入并回显 256 KiB 数据，同时核对按用户计费。覆盖 VLESS REALITY（含 Vision）、VLESS TLS+WS/gRPC、VMess TCP/WS/TLS+gRPC、Trojan TLS/TLS+WS/TLS+gRPC、Shadowsocks-2022 多用户、Hysteria2（含 salamander）和 TUIC；客户端按名称校验自签证书，不使用 insecure 选项。UDP 也经 SOCKS5 UDP ASSOCIATE 回显（部分实现测 Trojan 与 Shadowsocks；另一些测除 VLESS 以外的协议；Hysteria 全测），VLESS 与 VMess 的 UDP 走 XUDP，入站暂不支持，只测 TCP。
- 服务端 WebSocket 与 gRPC 传输：`inbound-transport` 新增 `WsInbound`、`GrpcInbound` 和 `wrap_all`，Trojan、VLESS、VMess 入站配置新增与出站相同的 `transport` 对象（`ws`：`path`、可选 `host` 校验、常见的 `?ed=` 早期数据经 `Sec-WebSocket-Protocol` 并回显；`grpc`：`service_name`，同一连接上的多个调用各自作为一条客户端流，最多 256 个并发；`tcp` 等同不设）。其他路径回 `404`、非升级请求回 `400`；TLS 下使用 gRPC 且未配置 `alpn` 时提供 `h2`。`transport-ws` 新增服务端握手 `server::WsAcceptor`（服务端帧不加掩码），`transport-grpc` 新增 `server::serve_connection` 和 `tun_path`；`engine_inbound::server::ConnectionContext` 新增 `handle`，供一条连接承载多条客户端流的传输使用，`TlsInbound` 现在会把 `serves_connections` 和 `datagram` 透传给协议。VLESS REALITY（以及 Vision）不接受 transport。
- 服务端 UDP 转发：`engine-inbound::udp` 在已有的 `UdpOutbound` 之上新增 `DatagramCodec` / `relay_datagrams`（连接内携带的 UDP，按用户计费，空闲两分钟或删除用户时结束），被拒绝的目标只丢弃该包；`PacketInbound::serve` 新增 UDP 出站参数；Trojan 入站支持 `UDP ASSOCIATE`，VLESS 与 VMess 入站支持 UDP 命令（VMess 客户端新增 `connect_udp`）。Hysteria2 入站经 QUIC datagram 转发 UDP（有 UDP 出站时声明 `hysteria-udp: true`，每个客户端会话 ID 一个套接字，分片重组、回包按 datagram 上限分片），Hysteria2 客户端新增 `udp_session`。TUIC 入站支持 UDP（native 模式经 QUIC datagram 并分片、quic 模式经单向流，回包沿用该关联的模式，支持 Dissociate），TUIC 客户端新增 native 模式的 `udp_session`。QUIC 协议共用 `engine_inbound::udp::SessionRelay`（按会话 ID 一个套接字）。Shadowsocks-2022 入站在同一端口提供 UDP（`StreamInbound::datagram`，`node-runtime` 自动绑定同端口 UDP）：AES 方法的分离头与多用户身份头、ChaCha 方法的 XChaCha20-Poly1305，每个客户端会话一个套接字，30 秒时间戳窗口和每会话 1024 包防重放窗口，测试用 shadowsocks-rust 客户端验证单密钥与多用户。
- VLESS 服务端支持 XTLS Vision（`xtls-rprx-vision`，需配合 REALITY）：Vision 用户的连接使用填充帧；内层流量为 TLS 1.3 时，上下行各自在 `direct` 命令后离开外层 TLS，按原始连接拷贝内层记录，与主流实现一致。客户端请求的 flow 必须与用户配置一致。测试覆盖普通流量、内层 TLS 1.3 直连拷贝和 flow 不匹配的拒绝。
- 新增 Mieru 出站 `outbound-mieru`，cargo feature 为 `mieru`，配置为 `"type": "mieru"`。
  - 只依据 `docs/protocols/mieru.md` 净室实现。规格的来源是公开协议说明，加上 CI 上官方 mieru 客户端与 mita 服务端之间的黑盒抓包，没有阅读或移植上游源码。
  - 支持的部分：TCP 传输，XChaCha20-Poly1305 与按 2 分钟时间槽派生的密钥，带用户提示的 nonce，会话与数据分段、随机填充，每条连接一个会话，可选 `port_range` 端口段（每条连接随机选一个端口）。
  - 暂不支持：UDP 传输、多路复用、低熵分段。
  - 导入：`mierus://` 支持官方简单分享链接格式，即成对的 `port`/`protocol` 参数，端口可以是端口段，`multiplexing` 可取 `MULTIPLEXING_*`；原有的 `host:port` 写法继续可用。另外新增 YAML 订阅格式的 `type: mieru`（`port` 或 `port-range`、`transport`、`username`、`password`、`multiplexing`）。只有 UDP 的节点会报不支持。
  - 互通 CI 安装官方 mita 发布包（只在 CI 中运行，不随产物分发），测试：按 IP 和按域名拉取、端口段、3 MB 双向回显、服务端先说话场景下的会话建立、不可达目标的拒绝回复，以及错误密码收不到可读数据。
  - 人工验收章节改为内置 Mieru 出站。
- 新增 Snell 出站 `outbound-snell`（cargo feature `snell`，配置 `"type": "snell"`），只依据 `docs/protocols/snell.md` 净室实现：支持 v1–v4 与 v6（v5 按 v4 运行，不实现 QUIC 代理模式），v6 的 `default`（PSK 派生画像整形、salt 块、填充混排）、`unshaped`、`unsafe-raw` 三种模式，v4 首包整形与比特配平，v1–v4 的 `obfs = http`，CONNECTv2 连接复用（最多 10 条空闲、180 秒），以及 crate API 里的 UDP over TCP（v3+）和 PING。帧编解码与请求解析与方向无关，供后续 `inbound-snell` 复用。导入支持某种格式的 `snell` 节点行和 YAML 订阅格式的 `type: snell`（`psk`、`version`、`obfs-opts`；缺省 version 为 1），`obfs = tls` 暂报不支持。互通 CI 下载官方 snell-server v4.1.1、v5.0.1、v6.0.0rc2（只在 CI 中运行，不随产物分发）做 TCP、复用、UDP、错误回复和 PING 黑盒测试；v3.0.1 没有可下载的官方构建，暂时跳过。官方 v5.0.1 会把新会话上超过当前帧上限的下行 UDP 数据报截断，互通测试对 v5 的这一项只记录不判失败。
- 新增 Snell 服务端入站 `inbound-snell`（`node-runtime` cargo feature `snell`，默认开启，配置 `"type": "snell"`），复用 `outbound-snell` 的帧编解码与请求解析：支持 v1–v4（v1–v3 自动识别客户端的加密方式，v4 服务端同时接受 v5 客户端）和 v6 三种模式，v1–v4 的 `obfs: "http"`，单用户或按 clientID（某种格式的 `userkey`）区分的多用户，按用户统计流量和在线 IP。解密失败、请求格式错误、未知用户和重放的首个 salt（30 分钟内）直接关闭、不回复；PING 回 PONG；TCP 回复惰性发送，目标连不上或未发数据就关闭时回 ERROR（连接被拒为 `0x06`，未发数据为 `0x65` / `0xFF`）。CONNECTv2 连接按 §4 在同一连接上依次承载多个请求，空闲 240 秒关闭；UDP over TCP（v3+）经节点的 UDP 出口转发。为此 `engine-inbound` 新增 `StreamInbound::serves_connections` / `serve_connection`（由协议自己处理整条连接，经 `server::ConnectionContext` 获取出站、计数和限时）和 `udp::UdpOutbound` UDP 出口接口，`server::serve_with_udp` 传入 UDP 出口；`node-runtime` 的直连出站实现 UDP（双栈套接字，私网目标策略与 TCP 相同）。
- 节点服务端入站（第一步）：新增 `engine-inbound`（服务端入站接口 `StreamInbound`、按名称管理的用户表 `UserStore`、`server::serve` 服务循环和入站 `registry`）和 `inbound-shadowsocks`（Shadowsocks-2022 TCP 服务端）。用户可在运行中增删，删除或替换用户会断开其现有连接；`traffic(reset)` 按用户报告上下行字节（已删除用户未取走的流量保留到下次读取），`online()` 按用户和来源 IP 报告在线连接数，供 anix-agent 这类节点代理驱动。SS-2022 支持三种 2022 方法、单密钥和多用户（iPSK:uPSK 身份头，仅 AES），30 秒时间戳窗口、60 秒盐值防重放，握手失败的连接保持打开并丢弃输入而不是立即关闭。测试用自研客户端和 shadowsocks-rust 客户端连接服务端。同时新增 `inbound-transport`（服务端 TLS，证书文件变化时自动重新加载，坏证书保留旧的）、`inbound-trojan` 和 `inbound-vless`（按用户密码哈希 / UUID 认证，认证失败转给 `fallback` 网站或保持丢弃），以及 `inbound-vmess`（VMess AEAD，aes-128-gcm / chacha20-poly1305 / none，支持 ChunkMasking 和 GlobalPadding，AuthID 120 秒窗口与防重放）。防重放缓存移到 `engine_inbound::replay`。新增 QUIC 类入站接口 `PacketInbound`（registry 按 `Inbound::Stream` / `Inbound::Packet` 区分）、`server::relay_accepted` 和 `transport_quic::server_endpoint`，并新增 `inbound-hysteria2`（自带最小 HTTP/3 与 QPACK 静态表实现处理 `/auth`，认证失败返回 404 伪装成网站，可选 Salamander 混淆）与 `inbound-tuic`（TUIC v5，按 UUID 和 TLS 导出密钥令牌认证，cubic / new_reno / bbr 拥塞控制），删除用户会关闭其 QUIC 连接。`inbound-vless` 新增 REALITY 服务端（`tls-mimic` 新增最小 TLS 1.3 服务端 `tls_mimic::server`）：校验 ClientHello 会话 ID 中的 REALITY 标记（私钥、short id、SNI、时间窗口），通过的客户端拿到绑定认证密钥的临时 Ed25519 证书，其余连接（包括非 TLS 探测）原样转发到伪装站点。新增 `node-runtime` 与节点内核程序 `apps/anixcore`（`anixcore run|check -c config.json`）：按 tag 运行和增删入站，提供带 Bearer 令牌的本地 HTTP/JSON 管理接口（增删入站、增删用户、按用户流量含清零、在线 IP），供 anix-agent 驱动；直连出站默认拒绝回环、内网、CGNAT 和链路本地目标（入站自己的 fallback / REALITY 伪装站点除外），可用 `allow_private_targets` 放开。UDP 转发、VLESS Vision 后续提供。
- 新增 Snell 出站 `outbound-snell`（cargo feature `snell`，配置 `"type": "snell"`），只依据 `docs/protocols/snell.md` 净室实现：支持 v1–v4 与 v6（v5 按 v4 运行，不实现 QUIC 代理模式），v6 的 `default`（PSK 派生画像整形、salt 块、填充混排）、`unshaped`、`unsafe-raw` 三种模式，v4 首包整形与比特配平，v1–v4 的 `obfs = http`，CONNECTv2 连接复用（最多 10 条空闲、180 秒），以及 crate API 里的 UDP over TCP（v3+）和 PING。帧编解码与请求解析与方向无关，供后续 `inbound-snell` 复用。导入支持某种格式的 `snell` 节点行和 YAML 订阅格式的 `type: snell`（`psk`、`version`、`obfs-opts`；缺省 version 为 1），`obfs = tls` 暂报不支持。互通 CI 下载官方 snell-server v3.0.1、v4.1.1、v5.0.1、v6.0.0rc2（只在 CI 中运行，不随产物分发）做 TCP、复用、UDP、错误回复和 PING 黑盒测试。
- Linux 图形客户端支持分流模式、订阅规则和策略组：新增共享模块 `engine_embedded::profile`，包含五种分流模式（三种预设名单、直连、规则）、公共规则列表的地址和解析，以及策略组的当前选择、select 组切换和“节点切换落到主策略组”。订阅带规则和策略组、且全部节点都能运行时，Linux 版用全部节点加订阅规则启动，规则页和首页列出策略组并可切换 select 组成员（连接中会重启引擎）；切换节点会改主策略组的选择，选择按订阅保存。分流模式的规则列表在切换模式或连接前下载到 `$XDG_CONFIG_HOME/anixops-net/rules/`，“刷新规则资源”重新下载。规则页、首页分流模式和策略组卡片不再对 Linux 隐藏；默认模式为“规则”，与之前全部流量走所选节点的行为一致。

### Removed

- Windows 客户端移除第三方内核：服务、托管配置和图形界面不再启动、安装或校验兼容内核和 Mieru 外部内核，节点、策略组、分流模式和 DNS 只走内置引擎。HTTPS 解密改为把本机 MITM（`127.0.0.1:7890`，系统代理指向它）的上游接到内置引擎的本地代理（`127.0.0.1:7891`）。设置页去掉“兼容内核”和“附加协议内核”卡片，规则页去掉策略组 JSON 编辑和 DNS JSON（DNS 卡片固定说明系统 DNS 行为），旧的 Win32 窗口代码一并删除。托管配置和状态文件里的旧字段会被忽略；用兼容内核导入的旧配置需要重新导入订阅。Linux 图形客户端同步去掉对应的占位命令。
- Linux 命令行移除第三方内核：删除安装外部内核的命令、`core install|start|stop|status mieru`，以及依赖兼容内核控制接口的 `node switch` 和 `node health`。`run-url` 和 `run-catalog` 只用内置引擎（去掉 `--engine`、`--install-dir`、`--force`、`--binary`、`--sha256`），内置引擎不支持的节点直接报错，不再退回外部内核；`core list` 只列出原生适配器。`mitm browser-capture session-plan` 直接从订阅取第一个节点，不再生成兼容内核配置。
- 删除外部内核适配 crate（`engine-mieru` 及另一个外部内核适配 crate）、控制域的 `PublicEngineKind`/`PublicEngineRunPlan` 以及 `ProxyEngineKind` 里的第三方内核名称，CI 去掉与外部内核的路由等价性检查任务和针对这两个 crate 的守卫；路由行为仍由 `testdata/routing-snapshot/decisions.json` 快照固定。订阅里的 JSON 订阅格式和 `mierus://` 链接仍可作为格式导入。
- 文档不再把第三方内核写成当前能力：README、ROADMAP、TODO、功能矩阵、Windows 安装与发布合约、Windows GUI 日常可用性合约和各 crate README 改为描述内置引擎；两份第三方内核 adapter 合约移到 `docs/archive/2026-10-removed-engines/`，对应 CI 文档检查改为新的内置引擎标记。
- Windows 删除前台隧道和外部组网程序适配：`networkcore-windows tunnel prepare-storage|start|status|stop` 命令、托管配置的 `tunnel` 字段和状态的 `tunnel_running`、服务里的隧道启动/停止/回滚、GUI 设置页的 TUN 配置，以及 `platform-windows` 的隧道运行时、安全存储和 `config-core::windows_tunnel` 规划器都已移除；SD-WAN 下发校验只接受 `ikev2` 传输。旧配置里的 `tunnel` 字段会被忽略，旧版本拉起的隧道进程需先用旧版本停止。SD-WAN 组网等 ANX 私有协议重新提供；对应的人工验收计划移到 `docs/archive/2026-10-removed-engines/`。

### Fixed

- `tls-mimic`：Chrome、Edge、Safari 指纹的 `X25519MLKEM768` 混合 key share 改用自己的 X25519 密钥。此前 `KeyShareSecrets` 只有一把 X25519 密钥，混合份额末 32 字节与独立 `X25519` 份额是同一个公钥；而 `tests/data` 里真实 Chrome 157、Edge 157、Safari（macOS 与 iOS 模拟器）的两个份额各用一把密钥，只有 Firefox / Firefox ESR 复用。被动观察者看单个 ClientHello、比较两段字节即可零误报地认出默认指纹（`auto`：苹果平台 Safari、其余 Chrome）下的 REALITY 与 ANX 连接。指纹数据的 `key_share` 新增 `"hybrid_x25519": "separate" | "shared"`（缺省 `separate`，写出时省略），只有 `firefox`、`firefox-esr` 写 `shared`；`shared` 而没有 `X25519MLKEM768` 份额的指纹校验不通过。新增 `ja::Hello::hybrid_x25519` 从首包读出这一关系，`ja::spec_from_hello` 据此生成指纹，浏览器比对测试（含每周的 `browser-fingerprints` workflow）把它与 JA4 / JA3N / JA3 一起比较并列入报告。服务端选中 `X25519MLKEM768` 时，握手改用混合份额自己的 X25519 私钥（新 `KeyShareSecrets::hybrid_x25519_shared` / `hybrid_x25519_public`）；REALITY 的 auth key 与 ANX 外衣经 `HelloContext::x25519_shared` 仍取独立 `X25519` 份额，REALITY / ANX 服务端本就优先读它，互通不变。测试：合同测试改正把复用固定下来的断言（Chrome / Edge / Safari 断言两段不同，Firefox / Firefox ESR 断言相同），与 Safari 抓包的形态比较纳入这一关系；`tls_mimic::server` 内部把密钥交换拆成可替换的一步（对外行为不变，仍只选 X25519），新增服务端选 `X25519MLKEM768` 的完整握手与会话恢复测试（Chrome、Safari、Firefox）；`REALITY interop (Linux)` 新增 Safari 与 Firefox 指纹连主流实现。指纹包兼容：带 `hybrid_x25519` 的指纹包会被此前的版本整包拒绝（保留原状态）；为旧版本写的 Firefox 指纹（没有这个键）在新版本上按 `separate` 生成，含 Firefox 指纹的包需按接收方版本分别下发。

- 直连模式真正直连，DNS 不再经节点（engine-embedded `profile`/`connections`/`dns_resolver`/`routing`，见 `docs/architecture/embedded-dns.md`「直连模式不经节点」）：`profile::envelope_for_mode` 生成的直连信封此前只把规则换成 `FINAL,DIRECT`、不带 `mode`，引擎仍按规则模式运行，`via: proxy` 的 DNS 上游（包括不写 `dns` 段时内置的 `1.1.1.1:53`）照旧经全局目标选出的节点查询：节点不可用时直连模式下经隧道的查询全部失败，全局路径上带测速的策略组也一直被定期测速。现在直连信封带顶层 `"mode": "direct"`，引擎按直连模式启动，隧道的查询直连各上游，不看分流规则。另外，直连模式下（包括运行中用 `set_mode` 切到直连）Fake-IP 连接还原域名后的解析此前不看模式，`proxy` 上游仍经节点：`DomainResolver` 新增默认方法 `resolve_direct`（缺省即 `resolve`），`Dispatcher` 在直连模式下改用它，`PolicyResolver` 经直连出站问各上游，并按是否经代理分开缓存，切回规则模式后 IP 规则不会用到直连期间的应答；一条连接从分流到解析只读一次模式。客户端升级内核后生效；自己拼直连信封的客户端需改用 `envelope_for_mode` 或补上 `"mode": "direct"`。
- 远程规则集每次启动都从空集开始（engine-embedded `rule_sets`、`routing`、`config`，新模块 `rule_set_cache`）：内核从不把下载的列表写到磁盘，客户端也不传内联副本，所以每次启动远程集都是空的、要等下载完成才生效；下载失败（列表地址不可达、`via` 节点不通、签名不对）时集一直为空，引用它的 `RULE-SET` 规则一直不命中。新增可选配置 `routing.rule_set_cache_dir`（客户端自有的绝对路径，相对路径整个配置被拒绝）：每次通过全部检查（签名、非空、条目上限）的下载都原子写入该目录（临时文件、fsync、改名替换，写入在阻塞线程池上），启动时在第一个连接之前读回、重新校验摘要并用当前公钥重新校验签名，集以上次成功下载的内容开始，下载失败时继续使用，到那次下载满一个间隔才再下载；没有可用副本时立即下载。副本按 URL（与签名设置）的 SHA-256 命名，与集名无关、不含 URL；没有集使用的副本保留 30 天、合计不超过 64 MiB，目录里的其他文件不动。`rule_sets` 状态新增 `from_cache`、`cache_error`（`cache_write_failed`：写不进时下载照常生效）；`RuleSetStore` 新增 `with_cache`、`cache`、`first_update_delay`、`replace_downloaded`，`rule_sets::MAX_LIST_BYTES` 改为公开。不设该字段的配置行为不变；各客户端在引擎配置里填入该目录后才生效。
- 包隧道的 UDP 不再因一个坏包整体停摆（`netstack-smoltcp` `udp`/`stack`，新模块 `reassembly`、`stats`；engine-embedded `tunnel`）：用户态协议栈的 UDP 读端遇到一个 UDP 头解析失败的包（截断、长度字段与包不符）就结束整条流，隧道的 UDP 任务随之退出，之后所有 UDP（含 DNS）都不再处理，直到隧道重建；系统把大于 MTU 的 UDP 数据报拆成 IPv4 分片时，第一个分片就会触发这一点，IPv6 分片则一直被静默丢弃。现在解析失败的包丢弃并计数、继续读下一个；同一 UDP 数据报的 IPv4 / IPv6 分片在协议栈里重组后整体送出（同时最多 32 个数据报、256 KiB，每个最多等 15 s，重叠分片整个数据报丢弃），其他协议的分片与畸形分片丢弃并计数；写端遇到无法组成一个 IP 包的回包（超过 IP 包上限，或源与目的地址族不同）也改为丢弃并计数，不再让回包循环退出；IHL 小于 5 的 IPv4 包按无效包拒绝。隧道统计新增 `udp_malformed`、`udp_unsendable`、`ip_fragments_dropped`、`udp_reassembled`（只增字段，旧客户端不受影响）。
- `mitm_anixops` 子模块升级到 distribution release `v1.4.7`（`ee95223`）：Node 脚本运行器在 Windows 上替换持久化存储文件时，遇到 `EPERM`、`EACCES` 或 `EBUSY`（文件仍被其他进程占用）会短暂重试。`engine-native` 的 `controlled_tls_connect_session_bounds_persistent_exchanges_over_live_sockets` 在 Windows 上偶发未改写请求体，根因是测试给脚本的 1 秒超时短于 Windows runner 上 Node 冷启动的时间：脚本超时改为 5 秒，测试套接字超时相应放宽到 15 秒。
- WireGuard 换网后自动恢复（整机 WireGuard 隧道与 WireGuard 路由节点）：此前两者都只在启动时解析一次端点、`connect` 一个 UDP socket，之后不再重建。已连接的 socket 固定了当时的源地址（macOS 上还被保护器钉在当时的网卡），Wi-Fi 与蜂窝切换后发包一律失败（`EADDRNOTAVAIL`、`ENETUNREACH`），错误又被忽略，隧道显示已连接却整机断网，只能手动重连；端点 DDNS 换 IP 后同样无法恢复。整机模式对 `reset_network` 一律返回 `INVALID_ARGUMENT`，路由节点的 `reset_sessions` 未实现（恒为 0）。现在两种模式共用 `outbound_wireguard::path::Path`：收到 `reset_network`（换网、唤醒）、`networkcore_ios_set_bound_interface` 换了网卡（`engine_outbound::protect::path_generation` 变化，与 `reset_network` 先后无关）、收发遇到路径错误（`EADDRNOTAVAIL`、Linux 与 Android 上源地址失效时已连接 IPv4 socket 返回的 `EINVAL`、`ENETUNREACH`、`EHOSTUNREACH`、`ENETDOWN`、`EPIPE`、`ENOTCONN`，1 s 起指数退避到 30 s）或握手连续 20 s 无应答（翻倍到 320 s，优先换到域名的其他地址）时，在后台重新解析端点、逐个地址新建并保护 socket，成功后立即发起新握手，让对端随新地址漫游；会话密钥、路由节点的用户态协议栈和已建立的连接都保留，解析失败则继续用旧 socket。保护器被移除期间（macOS 断网）不会换成未保护的 socket，避免流量绕回隧道。整机模式的 `reset_network` 立即返回 `{"reset": 1, "closed": 0, "health_forgotten": 0}`（隧道未运行时 `reset` 为 0），`set_network` 返回 `{"changed": false}`，其他命令仍返回 `INVALID_ARGUMENT`；路由节点运行时计为一次 reset。端点解析结果改为 IPv4 优先、逐个尝试，IPv6 端点可带方括号。见 `crates/outbound-wireguard/src/path.rs`。

## v0.2.0 - 2026-10-26

正式版，tag 在 `a636b89`，与通过 Windows/Linux 真机验收的 `v0.2.0-rc.2` 同一提交（`v0.2.0-rc.1` 在 `54adc04`）。以下为自 `v0.2.0-alpha.21` 以来的全部变更。

### Security

- 修复 Actions 依赖审计发现的 RUSTSEC-2026-0385（`ctutils` 掩码生成与 `u128` 比较非常数时间）：将 `ctutils` lock 提升到 `0.4.4`。未添加漏洞忽略规则。
- 修复 Actions 依赖审计发现的 RUSTSEC-2026-0346、RUSTSEC-2026-0347、RUSTSEC-2026-0348、RUSTSEC-2026-0349（`rustls`）、RUSTSEC-2026-0382（`rustls-webpki`）和 RUSTSEC-2026-0381（`webpki-roots`）：将 `rustls` 最低版本与 lock 提升到 `0.23.46`，`rustls-webpki` lock 提升到 `0.103.16`，`webpki-roots` lock 提升到 `1.0.10`。未添加漏洞忽略规则。
- 修复 Actions 依赖审计发现的 [RUSTSEC-2026-0285](https://rustsec.org/advisories/RUSTSEC-2026-0285.html)：将 `rustls` 最低版本与 lock 提升到 `0.23.45`，相应 `rustls-webpki` lock 提升到 `0.103.15`。保留依赖审计与全平台 TLS 回归，未添加漏洞忽略规则。

### Added

- iOS/macOS 包隧道也运行 url-test 和 fallback 策略组的健康检查：`EmbeddedRuntime` 对 `routing` 配置保留规则出站，`Tunnel::start_with_background` 在隧道的运行时里跑 `run_health_checks`，测速和本地代理相同（逐成员经各自出站请求组的 URL，最短间隔 30 秒），隧道停止时一起结束。之前隧道里的这类组没有测速结果，一直用第一个成员。
- iOS 隧道支持订阅规则和策略组：`node-import` 的导入结果新增 `routing`（订阅的规则和 select/url-test/fallback 策略组，节点按 id 引用）。只有全部节点都能运行、节点 id 合法、数量不超过引擎上限时才提供；上限常量移到 `node-import`，由引擎共用，`engine_embedded::nodes::routing_envelope` 也改用 `node_import::routing_json`。App 把规则和策略组跟节点列表一起存在钥匙串里，隧道配置里只有一个“按规则分流”的标记。扩展启动时从钥匙串读取节点列表，生成带全部节点的 `routing` 配置；读不到节点列表或运行时拒绝这份配置时，退回只用所选节点，原因记入诊断。新的“规则”页可以开关按订阅规则分流，也可以切换 select 策略组的成员（连接中会自动重连）。按规则分流时，代理页的节点不可点选。刷新订阅时保留规则开关和仍然有效的策略组选择。
- 发布流程加入 Linux 图形客户端：tag 发布新增 `package-linux-gui` 与 `attest-linux-gui` 任务，在 Ubuntu 上构建共用界面和 `anixops-net`，产出 tarball（`bin/`、桌面入口、图标、LICENSE、CHANGELOG、INSTALL.md）和 Debian 包（`/usr/bin/anixops-net`、菜单项与图标，依赖 `libwebkit2gtk-4.1-0`），各带 manifest 与 sha256，统一做 GitHub artifact attestation 后随 Release 发布。`gui` feature 现在包含 `tauri/custom-protocol`，直接 `cargo build --release` 得到的窗口也内嵌界面而不是去连开发服务器。
- Windows 内置引擎支持订阅自带的规则和策略组：导入带 `[Rule]`/`[Proxy Group]` 或 YAML 订阅格式的 `rules`/`proxy-groups` 的订阅后，节点列表不再为空，新增“规则”分流模式（导入这类订阅时自动选中，只对内置引擎提供）按订阅规则分流；“规则”页列出订阅的策略组，可切换手动选择组的出口（已连接时自动重启内核），节点页切换节点改主策略组的出口，“选择最快节点”只在主策略组成员里挑，刷新订阅保留原选择。其他四种分流模式下 FINAL 的策略组选择同样生效。
- `engine-embedded` 的自动测速组生效：桌面本地代理（Windows 桌面/服务模式、Linux）运行路由配置时在后台对 url-test/fallback 组的每个成员按组的 URL 测速（`RoutedOutbound::run_health_checks`，间隔取各组最短值且不少于 30 秒，单次超时 5 秒），url-test 选延迟最低的成员，fallback 选第一个测通的成员；首次测速完成前用第一个成员。新增 `delay::probe` 在调用方运行时里测一次 URL。iOS 隧道暂不运行测速。
- `engine-embedded` 的规则路由支持 DNS：域名目标遇到未写 `no-resolve` 的 IP 规则时，用系统解析器（`DomainResolver`，默认 `SystemResolver`）解析一次，并用该地址匹配后续 IP 规则；连接本身仍按域名发出，经节点时由节点服务器解析；解析失败拒绝连接（与主流实现一致）。此前这类连接一律被拒绝。Windows 设置里的 DNS 卡片在内置引擎下说明这一行为，不再显示只对外部内核生效的 DNS JSON。
- iOS 订阅链接、多节点列表与切换：导入框粘贴一个 http(s) 订阅链接时，App 下载订阅（30 秒超时、最多 4 MB，只接受 2xx），保存全部可运行节点并选中第一个；节点列表连同出站参数只存在钥匙串里。代理页列出全部节点，点选即切换，已连接时自动断开并用新节点重连；订阅链接导入的列表支持下拉更新，更新后仍选中原节点（不在列表里时选第一个）。延迟测试在 App 内测 TCP 握手耗时（每批 8 个并发，5 秒超时），Hysteria2、TUIC 等 QUIC 节点标为 UDP、不测。
- iOS 导入接入自研协议栈：新增 `node-import` crate（订阅文本 → 自研引擎出站，不含协议实现和隧道引擎），带 `networkcore_import_*` C 接口，App 只链接它构建出的 `NetworkCoreImport.xcframework`，隧道引擎仍只在扩展里（CI 检查 App 含导入符号、不含 `networkcore_ios_runtime_init`）。App 现在可以粘贴 Trojan、VMess、VLESS（TLS/WS/gRPC）、Shadowsocks AEAD、Hysteria2、TUIC 链接，或订阅内容（base64 链接列表、YAML 订阅格式、JSON 出站配置、常见格式节点行），取第一个可运行节点；非 Shadowsocks/REALITY 节点作为通用出站保存，出站参数整体存入钥匙串，隧道配置里只留类型和地址。`engine-embedded::nodes::outbound_for_node` 改为调用 `node_import::outbound_json`。
- Linux 图形客户端（P4）：新增 `apps/linux-gui`（可执行文件 `anixops-net`），复用 Windows 的 Tauri + React 界面和中英文文案，在进程内运行自研引擎，所选节点在 `127.0.0.1:7890` 提供 SOCKS5/HTTP 本地代理。连接时把 GNOME（`gsettings`）或 KDE（`kwriteconfig6/5`）的系统代理指向本地端口，断开、退出或下次启动时改回原来的设置；支持导入订阅链接、分享链接或本地文件，切换节点、延迟测试和选择最快节点，“登录后启动”写入 XDG 自启动项，配置保存在 `$XDG_CONFIG_HOME/anixops-net`（文件权限 0600）。界面根据快照里的 `platform` 隐藏 Windows 服务、附加内核、驱动、TUN、分流规则和 HTTPS 解密等 Linux 版暂未提供的功能。窗口依赖 WebKitGTK，放在 `gui` feature 后面，工作区任务只编译和测试后端；新增 CI 任务“Linux GUI build”在 Ubuntu 上构建共用界面、lint 并编译窗口。AppImage/deb 打包、托盘、TUN 和分流模式留待后续。
- Windows 客户端支持英文界面：中文仍是源语言，界面文案通过 `t()` 在 `i18n-en.ts` 英文表中查找，设置页“外观与语言”可选跟随系统、中文或 English（保存在本机），切换后立即生效；`i18n.test.ts` 检查界面里每条中文都有英文翻译，并禁止模板字符串和裸 JSX 文本里出现未翻译的中文。内核和服务返回的原始提示保持原样。
- macOS 客户端（P4）：新增 SwiftUI 的 `NetworkCoreMac` App 和 `NetworkCoreMacTunnel` 包隧道扩展（复用 iOS 的隧道、导入流程、品牌组件和中英文文案）。主窗口左侧导航为概览、代理、规则、扩展、活动、设置六页，概览页用“路由 N”连接按钮和连接时长；菜单栏常驻图标可随时连接或断开；⌘I 导入节点，⇧⌘C 连接或断开，⌘, 打开设置；支持跟随系统、浅色、深色、纯黑外观和登录后自动打开。节点密钥在 macOS 上写入数据保护钥匙串，App 与扩展通过共享钥匙串组读取。运行时 XCFramework 增加 arm64 + x86_64 的 macOS 切片，CI 无签名构建并检查扩展链接了运行时。规则页和扩展页暂为说明页；签名和 TestFlight 上传见 `docs/manual-intervention.md`。
- iOS 小组件与控制中心开关：新增 `NetworkCoreWidget` 扩展，主屏幕小号/中号小组件和锁屏小组件显示连接状态、当前节点和协议，轻点路由线即可连接或断开；iOS 18 起可在控制中心、锁屏和操作按钮添加“连接 AnixOps Net”开关。小组件直接读取已保存的 VPN 配置（不读取节点密钥），App 内状态变化时立即刷新。TestFlight 上传在配置小组件描述文件前会跳过该扩展（见 `docs/manual-intervention.md`）。
- iOS App 支持英文界面：中文为源语言，新增 `Localizable.xcstrings` 提供全部界面文案、错误提示和开发者模式文案的英文翻译，跟随 iPhone 系统语言切换；代码里拼出的文案改用 `String(localized:)`。
- Windows 客户端在内置引擎下支持节点切换和延迟测试（Phase 2c-3）：`engine-embedded` 新增 `delay::measure_delay`，用配置信封自建出站，测量连接 HTTP(S) URL 并收到响应状态行的耗时（与 YAML 订阅格式的 `url-test` 口径一致，不经系统代理，错误信息不含节点参数）。单节点导入时保存全部受支持节点的出站（`embedded/nodes.json`）并填充节点列表；切换节点重写配置信封、重新套用当前分流模式，已连接时重启内核；延迟测试和“选择最快节点”在 GUI 进程内进行（每批 16 个并发、单节点 5 秒超时），未连接时也可用。订阅带规则和策略组的配置暂不提供节点列表。
- 自研路由支持 `RULE-SET` 规则集（Phase 2c-2）：`config-core` 新增 `rule_set::RuleSet`（域名后缀哈希查找 + 合并后的网段二分查找，十万级条目每次匹配开销不变；网段只匹配本身就是 IP 的目标，不为它解析域名，与主流实现对无 resolve 动作的 rule_set 的处理一致），路由规则新增 `RULE-SET,<名称>,<目标>`。`engine-embedded` 配置信封的 `routing.rule_sets` 携带具名列表（最多 16 个、合计 50 万条），引用未配置的规则集会被拒绝。订阅导入仍跳过 `RULE-SET` 行。Windows 客户端在内置引擎下支持全部四种分流模式（三种预设名单、直连）：导入时保留原始配置信封，切换模式时用下载的规则列表重新生成路由；导入时也会按当前模式生成（规则列表下载失败时退回全局代理并记录日志）。
- Windows 客户端接入自研引擎（Phase 2c-1）：托管配置新增 `embedded`（配置信封路径和回环监听地址，与外部内核、Mieru 三者只能启用一个），托管状态新增 `embedded_running`、`embedded_listener`、`embedded_last_error`。Windows 服务在进程内启动 `engine-embedded` 本地代理并纳入健康检查和回滚；GUI 桌面模式由 GUI 进程自己运行它，不再需要外部内核进程。未安装外部内核时导入订阅会直接生成自研引擎配置（全部节点都支持时带上订阅规则和策略组，否则运行选中或第一个节点），不再要求先安装外部内核；已安装外部内核的现有用法不变。分流模式、DNS、HTTPS 解密和节点切换仍只支持外部内核配置，后续补齐后再把 Windows 默认切到自研引擎。
- Hysteria2 支持 Salamander 混淆：`transport-quic` 新增 `salamander` 模块，以包装 quinn UDP 套接字的方式给每个数据报加 8 字节随机 salt，并与 BLAKE2b-256(密码‖salt) 循环异或；接收端支持系统合并的多数据报（GRO）缓冲，过短的数据报直接丢弃，同时把 MTU 探测上限下调 8 字节。配置写法为 `"obfs": {"type": "salamander", "password": ...}`，订阅中带 `obfs=salamander` 的节点现在可由自研引擎运行（`gecko` 仍明确拒绝）。CI 互通新增带混淆的外部内核与官方 Hysteria 服务端。
- 自研 TUIC v5 出站：新增 `outbound-tuic`。QUIC 连接建立后在单向流上发送 Authenticate（UUID + 以 UUID 为 label、密码为 context 导出的 32 字节 TLS keying material，密码本身不上线），每个 TCP 连接是一条双向流，以 Connect 命令（域名/IPv4/IPv6 + 端口）开头后直接转发数据；同一出站共享一条连接，断开后自动重连。支持 `congestion_control` `cubic`/`new_reno`/`bbr`。QUIC 客户端部分抽为公共的 `transport-quic`（解析服务器、按地址族绑定 UDP、窗口/keepalive/空闲超时、拥塞控制、`QuicStream`），Hysteria2 改用它。`engine-embedded` 新增 `tuic` feature（默认开启），订阅中的 TUIC v5 节点可由自研引擎直接运行；只有 token 的 TUIC v4 节点明确拒绝，UDP 转发尚未实现。测试包含进程内 TUIC 服务端（用服务端自己的 TLS exporter 校验 token），以及 CI 中对外部内核 TUIC 入站的互通下载与错误密码校验。
- 自研 Hysteria2 出站：新增 `outbound-hysteria2`，基于 `quinn`（QUIC）与 `h3`（HTTP/3）：以 ALPN `h3` 建立 QUIC 连接，`POST https://hysteria/auth` 携带 `Hysteria-Auth` 与随机 `Hysteria-Padding` 认证，服务端返回 233 才算成功（其他状态视为伪装站点并报认证失败）；每个 TCP 连接是一条 QUIC 双向流，请求为 `0x401` + 目标地址 + 随机填充，等待服务端状态后再转发数据。同一出站共享一条已认证连接，断开后自动重连。`transport-tls` 新增 `client_config` 供 QUIC 复用同一套证书校验与 `insecure` 逻辑。`engine-embedded` 新增 `hysteria2` feature（默认开启），订阅中的 Hysteria2 节点可由自研引擎直接运行；Salamander 混淆暂明确拒绝，端口跳跃范围忽略并连接主端口，拥塞控制使用 QUIC 默认算法（未实现 Brutal），UDP 转发尚未实现。测试包含进程内 QUIC/HTTP/3 服务端，以及 CI 中对外部内核与官方 Hysteria 服务端的互通下载和错误密码校验。
- Windows 客户端按 AnixOps Net 品牌 VI 重做界面（P2）：左侧导航改为概览、代理、规则、扩展、活动、设置六页，全部中文；概览页用和 iOS 相同的“路由 N”连接按钮（连接中路由线循环生长，连上后点亮琥珀色终点），旁边直接切换分流模式（三种预设名单、直连），下方是当前节点、内核、系统代理、服务状态卡和策略组、订阅摘要；代理页改为可筛选的节点卡片网格加订阅管理，空状态直接给出导入框；规则页放分流模式、策略组和 DNS，扩展页放 HTTPS 解密、根证书和脚本，活动页放会话详情和诊断报告（逐条请求记录等内核提供数据后再开放）。外观可选跟随系统、浅色、深色和纯黑，标题栏随之切换；成功提示自动消失，错误提示保留；支持 Ctrl+Shift+C 连接或断开，并遵循系统“减少动画”。页面文案不再写第三方内核名称（Mieru 只在附加内核的说明里出现；内核返回的原始提示暂时保持英文原样）。窗口标题、托盘提示和 Tauri 产品名改为 AnixOps Net；可执行文件名、服务名和安装包名不变。
- iOS App 按 AnixOps Net 品牌 VI 重做界面（P1）：底部五个标签（首页、代理、规则、扩展、设置）；首页连接卡用图标里的“路由 N”做连接按钮，连接中路由线循环生长、连上后点亮琥珀色终点并有触感反馈，显示连接时长；新的三步导入流程（系统粘贴按钮或文件 → 预览协议和打码后的服务器地址 → 完成），预览阶段不保存任何内容；设置里可选跟随系统、浅色、深色和纯黑 OLED 外观；规则和扩展页先说明即将提供的功能，不显示假数据。颜色、圆角和动效时长来自新的 `apps/ios/Design/tokens.json`。App 显示名和 VPN 配置名改为 AnixOps Net。
- 另一种格式插件 P1 的 `[Map Local]` 与 `[Body Rewrite]`：`[Map Local]`（以及 `[Rewrite]` 里的 `mock-response-body`）命中时直接在本地返回响应、不连源站（新增 `HttpMitmAction::Respond`，数据面终止动作 `local-response`），支持 `data-type` 为 text/json/html/base64/tiny-gif、`status-code` 与 `header`，远程 `data` URL 不拉取；另一种格式 action-first 的 `http-request`/`http-response` body 重写翻译为 core 的 url-first 规则，每对替换一条，同一 URL 的 body 规则按顺序全部应用；jq 行因 core 未编入 jq 而定级 unsupported。
- 自研 gRPC 传输：新增 `transport-grpc`（基于 `h2` 的主流实现风格 gun 客户端：每个连接一次 `/<service_name>/Tun` 双向流调用，数据封装为 protobuf `Hunk` 的 gRPC 帧，按 HTTP/2 流控发送，支持主流实现的 `/` 自定义路径写法）。VLESS（非 REALITY）、VMess、Trojan 均支持 `"transport": {"type": "grpc", "service_name": ...}`，TLS 未指定 ALPN 时自动使用 `h2`；订阅中的 gRPC 节点现在可由自研引擎直接运行。CI 互通测试新增主流实现的 VMess-gRPC 入站。
- 自研 Shadowsocks AEAD（SIP004）出站：`outbound-shadowsocks` 新增 `AeadOutbound`，支持 `aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`（别名 `chacha20-poly1305`）：密码经 `EVP_BytesToKey` 得到主密钥，每个方向以随机 salt 和 HKDF-SHA1 派生会话密钥，长度与数据分别 AEAD 封装，目标地址随首包发送（应用先读时单独发送）。`"type": "shadowsocks"` 按 `method` 自动选择 2022 或 AEAD 协议；订阅中的这些旧版 SS 节点现在可由自研引擎直接运行，流加密（如 `aes-256-cfb`、`rc4-md5`）仍明确拒绝。测试使用 shadowsocks-rust 服务端互通。
- 自研 VMess 出站：新增 `outbound-vmess`，实现 VMess AEAD（alterId 0，当前主流实现默认）：AuthID + AES-128-GCM 封装的请求头与首包合并发送，正文为 AES-128-GCM 或 ChaCha20-Poly1305 分块，长度经 SHAKE128 掩码（ChunkStream + ChunkMasking），响应头 AEAD 校验，关闭时发送空块。可跑在明文 TCP、标准 TLS（`transport-tls`）与 WebSocket（`transport-ws`）上。`engine-embedded` 新增 `vmess` feature（默认开启），订阅中 alterId 为 0 的 VMess（TCP/TLS/WS）节点可由自研引擎直接运行；alterId 非 0 的旧版 MD5 头和 `none`/`zero` 加密明确拒绝。测试包含按协议描述独立编写的进程内服务端，以及在 CI 中对真实主流实现VMess 服务端（TCP、WS，两种加密）的互通下载校验。
- VLESS 不再只支持 REALITY：`outbound-vless` 新增 `VlessTlsOutbound`，支持 VLESS over 明文 TCP、标准 TLS（`transport-tls`），以及可选的 WebSocket（`transport-ws`）。请求头与首包合并发送，响应头（含 addons）在第一个数据字节之前剥离。配置写法为 `"tls": {...}` 和/或 `"transport": {"type": "ws"}`；`reality` 不能与 `tls`/ws 同时配置。Vision 流控目前仍要求 REALITY。订阅中的 VLESS-TLS、VLESS-WS(-TLS) 和无加密 VLESS 节点现在可以由自研引擎直接运行。
- 自研 WebSocket 传输层：新增 `transport-ws`（RFC 6455 客户端：握手校验 `Sec-WebSocket-Accept`，每次写入一个带掩码的二进制帧，读取时把数据帧按序拼成字节流，自动回应 ping，close 帧视为流结束；path/Host/自定义头拒绝可注入的字符），测试以独立实现 `tokio-tungstenite` 作为服务端。Trojan 支持 `"transport": {"type": "ws", "path", "host"}`（TLS 内跑 WebSocket），订阅中的 Trojan-WS 节点可由自研引擎直接运行。
- 自研 SOCKS5 与 HTTP 代理出站：新增 `outbound-socks`（RFC 1928 `CONNECT`，可选 RFC 1929 用户名/密码，完整读取应答绑定地址，不吞掉目标先发的数据）与 `outbound-http`（`CONNECT` 隧道，可选 Basic 认证与 TLS（HTTPS 代理，复用 `transport-tls`），响应头逐字节读取到空行为止，目标域名拒绝控制字符以防头注入）；`engine-embedded` 新增 `socks`、`http` feature（默认开启），可作为上游代理或代理链出口，CI 协议 feature 矩阵同步覆盖。测试使用仓库自己的 `inbound-mixed` 作为服务端。
- 自研 Trojan 出站：新增 `transport-tls`（rustls + WebPKI 根证书的标准 TLS 客户端，`insecure` 仅跳过证书校验、仍校验握手签名，可供后续 VMess/VLESS-TLS 复用）与 `outbound-trojan`（SHA-224 密码头与首包合并发送，支持服务端先发数据的目标）；`engine-embedded` 新增 `trojan` feature（默认开启），订阅中的 TCP Trojan 节点可由自研引擎直接运行，`run-url --engine auto` 不再为 Trojan 回退到外部内核。
- `networkcore-linux run-url` 新增 `--engine`（可选 `auto`、`embedded` 与外部内核，默认 `auto`）：自研引擎（`engine-embedded` 本地代理）能运行订阅时直接在进程内提供 SOCKS5/HTTP 代理，不再下载和启动外部内核；目前支持 Shadowsocks-2022 与 VLESS + REALITY，全部节点都支持时同时应用订阅规则与策略组；其他协议在 `auto` 下回退到外部内核，`embedded` 下报告不支持的节点（不含密钥）。`engine-embedded::nodes` 把 `config-core` 节点转换为配置信封，`config-core` 的 `ImportedRouting` 新增 `spec` 字段。
- 自研桌面本地代理：新增 `inbound-mixed` crate（同一端口上的 SOCKS5 `CONNECT`（可选用户名/密码）与 HTTP 代理（`CONNECT` 隧道和绝对 URI 明文请求，可选 `Proxy-Authorization: Basic`），按首字节区分协议，请求头上限 16 KiB，统计不含地址）；`engine-embedded` 新增 `local-proxy` feature 与 `local_proxy::LocalProxy`，用与 iOS 相同的配置信封（单出站或 `routing`）在本地端口提供代理，域名规则可直接匹配。这是替换桌面端外部引擎 mixed 入站的第一步，现有 CLI 与 Windows 服务尚未切换。
- 协议模块化第一步：`engine-outbound` 新增协议注册表（`registry::OutboundRegistry` + `OutboundFactory`），出站按配置里的 `type` 名查找对应协议的工厂构建，协议自己的字段只由协议 crate 解析。Shadowsocks-2022 从 `engine-embedded` 拆为独立的 `outbound-shadowsocks` crate；`engine-embedded` 的每个协议都是一个 cargo feature（`shadowsocks`、`vless`、`wireguard`，默认全开，`direct` 始终内置），关掉 feature 即从构建中去掉该协议，未编入的 `type` 返回 `config_rejected`。`EmbeddedRuntime::with_registry` 可传入自建注册表。新增 CI 任务 `Protocol feature matrix`，逐个单独开启每个协议做 clippy 和 C ABI 契约测试。iOS 侧配置 JSON 不变。
- 另一种格式插件 P1 脚本：新增 `script-runtime` crate，`$request`/`$response`/`$argument`/`$done`/`$persistentStore`/`$notification`/`$httpClient`/`console`/定时器只在 Rust 里实现一份（`ScriptHost`），JS 引擎只绑定一个宿主函数并执行共享 prelude；桌面端绑定 QuickJS-ng（rquickjs），用 QuickJS 堆上限和中断回调实现另一种格式的 `timeout`/`max-size`。`tests/fixtures/conformance` 是引擎无关的一致性夹具，M4 的 JavaScriptCore 绑定复用同一套。`engine-native` 新增进程内 `NativeQuickJsScriptExecutor`（脚本按 SHA-256 固定、`$httpClient` 默认关闭），请求阶段脚本可用 `$done({response})` 直接返回响应；`networkcore-linux start --enable-script-runtime` 不带 `--script-runner` 时使用 QuickJS，并允许 `--script-store`。另一种格式导入器把 `[Script]` `http-request`/`http-response` 行定级为支持。
- iOS App 新增隐藏的开发者模式：在“关于”里连点版本号 7 次开启，显示扩展内存占用、运行时长、运行时 ABI 版本、上次停止原因（含完整 domain/code 链）、格式化的运行状态 JSON（每 2 秒自动刷新）和扩展最近 200 条事件（启动步骤、停止原因、睡眠唤醒、内存压力），并可一键复制不含节点名称、地址和密钥的诊断信息。App 通过 `TunnelAppMessage.diagnostics` 请求诊断，空消息仍返回运行状态 JSON。App 隐私清单声明 UserDefaults（CA92.1）。
- `engine-embedded` 运行状态新增 `dns_last_failure` 与 `tcp_last_failure`：只记录失败阶段和错误类别（如 `connect_timeout`、`reply_closed`、`reply_rejected`），不含地址或内容，用于在真机上区分连不上代理服务器、代理不回应和代理拒绝认证。
- `engine-embedded` 的 Shadowsocks-2022 出站支持多用户 identity header（SIP022 EIH，`iPSK:uPSK` 形式的密码，仅 AES 方法），身份头用 RustCrypto `aes` 分组加密；节点密钥同时接受标准与 URL-safe base64，填充可省略。此前这类节点在 iOS 上导入后启动隧道会被内核拒绝（code 6）。
- iOS 隧道启动失败时，App 显示扩展返回的失败原因，扩展把启停和失败原因写入系统日志（子系统 `networkcore.packet-tunnel`）。

- iOS App 支持导入 `vless://` 分享链接（`security=reality`、TCP、可选 `flow=xtls-rprx-vision`），生成 `engine-embedded` 的 `vless` 出站；uuid 与其他节点密钥一样只存入 Keychain，App 侧配置不含 uuid。`fp` 参数忽略，固定使用 Chrome 指纹。

- Windows Tauri GUI 导入含规则和策略组的订阅时生成路由配置，策略组在原生分组界面中查看和修改默认成员；不含规则或导入失败时保持原来的单选择器配置。

- `engine-embedded` 运行时配置支持 `routing` 段（与 `outbound` 二选一）：多个命名出站加 `config-core` 规则与策略组，`RoutedOutbound` 按连接选择直连、拒绝或节点。iOS App 尚未生成该段，现有配置行为不变。

- 订阅规则与策略组导入：`config-core::routing_import` 从常见格式的 `[Proxy Group]`/`[Rule]` 与 YAML 订阅格式的 `proxy-groups`/`rules` 构建路由模型，不支持的规则和组跳过并警告；外部内核适配 crate 新增本地代理分流配置的生成函数；`networkcore-linux run-url` 未指定 `--node` 时按订阅规则和策略组生成外部内核路由，导入失败时退回单节点。

- 路由规则支持 `DOMAIN-KEYWORD`：`config-core` 按域名子串匹配，外部内核适配 crate 翻译为外部内核的 `domain_keyword`；共享路由快照与外部内核等价性测试覆盖该规则。
- `engine-embedded` 新增 WireGuard 模式：用 boringtun 的 Noise 状态机（BSD-3-Clause，不启用 `device` 特性）把 TUN 包直接封装到一个对端，不经过用户态 TCP/IP 栈；附带与进程内 boringtun 对端的回环测试。iOS App 可粘贴单 Peer 的 `wg-quick` 配置导入，私钥和预共享密钥存入钥匙串，隧道地址、路由、DNS 和 MTU 按配置下发。

- iOS 节点密钥改存钥匙串：App 导入 `ss://` 节点时把密钥写入共享 keychain access group（`$(AppIdentifierPrefix)networkcore.shared`），隧道配置只保存 `passwordReference` 和不含密钥的运行时配置；隧道扩展启动时从钥匙串取回密钥再交给内核。

- iOS 隧道扩展接入原生内核（M1a）：CI 在 `macos-26` 上用 `.github/scripts/build-ios-runtime-xcframework.sh` 把 `engine-embedded` 编成 `NetworkCoreRuntime.xcframework`（不提交），只由 `NetworkCorePacketTunnel` 链接；`PacketTunnelProvider` 校验运行时握手后经 C ABI 启动隧道，全量 IPv4/IPv6 路由与 DNS 进隧道；App 可粘贴 Shadowsocks-2022 `ss://` 链接保存为 VPN 配置并连接/断开、查看脱敏运行状态。隧道扩展的隐私清单声明 System Boot Time `35F9.1`。节点密钥暂存于 `providerConfiguration`，仅限内部 TestFlight。

- 新增 `engine-embedded` crate（M1a）：iOS Network Extension 进程内内核。Shadowsocks-2022 TCP 出站（`2022-blake3-aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305`，基于 `ring` + `blake3` 自实现，暂不支持多用户 identity header），smoltcp 用户态 TCP/IP 栈（`netstack-smoltcp`），UDP/53 经出站转 DNS-over-TCP、其余 UDP 丢弃，按 NE 内存预算设定连接数、窗口与空闲超时上限；`networkcore_ios_*` C ABI 与 `include/networkcore_ios_runtime.h`。与 shadowsocks-rust 服务端的互通测试只作为 Unix dev-dependency，不进入 NE 二进制。尚未接入 Xcode 工程和 PacketTunnelProvider。

- `engine-embedded` 新增 `vless` 出站配置（M1b）：iOS 隧道可使用 VLESS + REALITY（可选 XTLS Vision）节点，配置字段为 `uuid`、`flow` 与 `reality.server_name/public_key/short_id/fingerprint`，非法 uuid、flow、公钥或 short id 在初始化时以 `config_rejected` 拒绝，状态输出不含 uuid、公钥、short id 或服务器地址。App 端 `vless://` 链接导入尚未接入。

- 新增 `tls-mimic` 与 `outbound-vless`（M1b）：`tls-mimic` 生成 Chrome 形态 TLS 1.3 ClientHello（GREASE、扩展逐连接乱序、X25519MLKEM768 + X25519 key share、ECH GREASE、新 ALPS 码位）并提供带 ClientHello 改写与证书信任 hook 的最小 TLS 1.3 客户端；`outbound-vless` 在其上实现 REALITY 客户端认证、VLESS 请求头与 XTLS Vision 填充/直通，并实现 `engine-outbound::TcpOutbound`。新增 `REALITY interop (Linux)` CI job，在 Ubuntu runner 上与 OpenSSL、主流实现的 REALITY 服务端做互通测试；真实网络下的抗干扰验收记录在 `docs/manual-intervention.md`。

- 新增 `engine-outbound` crate：`engine-embedded` 与各协议 crate 共用的出站接口（`TargetAddr`、`BoxStream`、构造时注入的 `Dialer` 与默认 `TcpDialer`、`TcpOutbound`），只含接口，不含平台代码；UDP 接口待 TUN 层需要时再定义。

- 新增手动触发的 `.github/workflows/ios-testflight.yml`：在 `ios-app-store-connect` protected environment 中以手动签名 archive 并上传到内部 TestFlight；在维护者启用 `ios-upload-workflow-status` 和确认 `ios-upload-internal-confirmation-status` 前 fail closed，不产生 workflow artifact 或 release asset。

- 编写首批维护事件 v1 严格字段/时间/大小/身份校验、JSON 与逐事件批量序列化边界及显式诊断适配器；原始诊断文本不进入适配结果，自动动作契约移除 rollback。新增 Rust 合同与共享 fixture，[源码 CI](https://github.com/AnixOps/networkcore_anixops/actions/runs/35650045804) 的维护合同、三平台全量回归与依赖审计已通过，尚未接入 NetworkCore 实际运行时通信。

- 完成 `v0.1.2-alpha.2` managed foreground event 第十三个 source-only list 切片：新增 `ManagedForegroundSessionEventListRequest`、`ManagedForegroundSessionEventListEntry`、`ManagedForegroundSessionEventListReport` 和 `CommandManagedForegroundSessionEventStore::list_events`，从调用方显式 directory 只读取直接常规 `.json` event record，按路径确定性排序、校验每个候选并输出 event count/entries 与 `liveness_verified=false`；跳过非 JSON、symbolic link 和嵌套目录，损坏或无效候选保留既有稳定读取/校验错误且不修改文件，不接入 `managed-event list` CLI、实时 event stream 或 runtime control；本轮回归已通过，确切 SHA 与 [CI 记录](https://github.com/AnixOps/networkcore_anixops/actions/runs/35650045804) 见交付证据。

Current Windows/Linux Beta release candidate: `v0.2.0-beta.5`. It is in
`pending_manual_acceptance`: the same commit requires GitHub Actions release
validation and protected Windows/Linux system acceptance before it may be
described as production-ready. A maintainer may explicitly authorize a beta tag
to generate candidate artifacts for that acceptance.

```text
current-main-release-state=released
current-main-source-candidate=v0.2.0
current-main-latest-published-tag=v0.2.0
current-main-latest-stable-tag=v0.2.0
current-main-subscription-foreground=embedded-engine-run-url-and-run-catalog-active
current-main-subscription-refresh=explicit-http-single-source-status-stop-active
current-main-subscription-background=linux-systemd-oneshot-timer-and-windows-opt-in-single-source-active
current-main-managed-reload=explicit-foreground-control-socket-active
current-main-linux-node-switch=explicit-loopback-selector-active
current-main-subscription-refresh-scheduling=linux-systemd-oneshot-timer-and-windows-opt-in-single-source-active
current-main-cross-platform-run-plan=public-engine-run-plan-active

- Added the platform-neutral `PublicEngineRunPlan`: SS, Trojan, VLESS, VMess,
  Hysteria2, and TUIC route to external core while `mierus://` routes to engine-mieru.
  Linux `run-url` and `run-catalog` now require explicit Mieru binary/digest,
  atomically render config, apply/start, verify official status, and verify its
  loopback listener. Explicit Linux `core start mieru` follows the same
  status/listener order and stops Mieru on failed readback.
  Windows NodeCatalog import uses the same routing plan and an already enabled
  managed Mieru configuration. Failures are redacted, stable, and retain the
  prior configured core.
```

### Changed

- 版本号统一为 `0.2.0`，为 v0.2.0 正式版做准备：工作区 `Cargo.toml`（及 `Cargo.lock` 中的工作区成员）、Windows/Linux 图形客户端的 `tauri.conf.json`、共用界面 `package.json`，以及 iOS/macOS 的 `MARKETING_VERSION`。命令行 `version` 输出和脚本环境字符串随之变为 `0.2.0`。
- `config-core` now parses optional `rules` and `policy_groups` fields into a
  routing model (DOMAIN/DOMAIN-SUFFIX/IP-CIDR/GEOIP/FINAL rules and
  select/url-test/fallback groups), and the external-core adapter crate can translate it to a
  external core route section. In `v0.2.0-beta.5` no Windows or Linux client uses
  it: a config that sets these fields is accepted, but its rules and groups are
  ignored at runtime. Configs without them behave as before.
- CI validation jobs now restore Rust build caches (registry, git deps, and
  `target/`) and pnpm store caches, and `cargo-audit` installs from a prebuilt
  binary instead of compiling from source on every run. Rust validation jobs
  also set `CARGO_INCREMENTAL=0`. Release workflows are unchanged. The cache policy is recorded in `docs/ci-cd-policy.md` under
  "CI 缓存策略".
- Windows HTTPS MITM now offers an opt-in first-party Bilibili web promotional
  request-blocking trial. It is disabled by default, uses no third-party script
  runtime or response-body rewriting, and records only its fixed policy ID in
  the native MITM startup log. The trial is limited to four independent
  promotional endpoints; HTTP/2, HTTP/3/QUIC, streaming, and full page/video
  ad filtering remain unsupported.

- Linux sandboxed native MITM scripts now pass a fixed 64 MiB V8 old-space cap
  in addition to the existing bounded body and execution timeout limits.

- Linux native MITM scripts now run only in a fresh no-network namespace with
  Node read permission limited to the explicit runner, mapped asset, and staged
  body. Persistent stores and write, child-process, addon, and network access
  are denied; Windows GUI/service reject script execution until an equivalent
  Windows sandbox is available.

- Manual intervention now requires Ubuntu/systemd trust-file lifecycle, bounded
  HTTP/1.1 rewrite, pinning fail-closed, HTTP/2/HTTP/3 exclusion, and local
  script-hash drift evidence before HTTPS MITM is described as operational.

- Linux MITM HTTP rewrite reports now explicitly mark certificate/public-key
  pinning bypass, HTTP/2 MITM, and HTTP/3/QUIC MITM unsupported. These states
  are machine-readable fields and blocked operations; NetworkCore does not
  claim to bypass them.

- The shared native HTTPS MITM Node executor now records a SHA-256 digest for
  every explicitly mapped local script asset at creation and rechecks it before
  each dispatch. Missing, symbolic-link, unreadable, or changed assets remain
  fail-open and never start the Node runner.

- Linux MITM CA artifact creation now writes its private key with Unix `0600`
  permissions at creation time, syncs and reads the mode back before use, and
  removes it when the protected write cannot be verified.
  Explicit Linux TLS MITM start also rejects symbolic links, non-regular keys,
  and key modes other than `0600` before reading private material.

- Windows HTTPS MITM now protects the fixed NetworkCore-owned CA private key
  before committing managed configuration. It rejects reparse paths and ACL
  readback mismatches, revalidates the exact DACL before trust installation and
  during managed runtime health checks, removes the private key on protection failure,
  reports failed certificate or private-key cleanup only after restoring a stopped
  service, revokes the managed CA when a later ACL drift is found, and leaves only
  the generating account plus LocalSystem access with inherited ACL entries removed.

- Windows `Connected` now requires independent SCM, the external core check command,
  loopback listener, generated selector active-outbound/default readback,
  service-owned PID, and exact current-user proxy evidence. The Service repeats
  bounded listener and selector health checks while running; a failed check
  records the managed failure and follows the existing proxy rollback/stop
  path. This is pending manual Windows/Linux acceptance before the formal
  `v0.2.0-beta.5` tag.

- Windows HTTPS MITM private-key ACL protection now reuses the managed MITM
  directory resolved by the Rust host instead of independently requiring a
  PowerShell `CommonApplicationData` value. The fixed-path, reparse-point,
  owner, and exact ACL checks remain fail-closed.

- Windows profile import now stages a external core plan transactionally: it clears
  the mutually exclusive Mieru plan before managed-config commit, and restores
  the prior external-core JSON if that commit fails. The platform-level double-core
  rejection remains the boundary for externally supplied configuration.

- Windows GUI runtime status now evaluates the selected core. Mieru reaches
  `Connected` only from Service-verified official status plus its exact SOCKS5
  listener and the existing SCM/current-user proxy evidence; it neither
  fabricates a PID nor requires external core's selector API.

- 完成 Windows 单 HTTP(S) subscription refresh 状态闭环：GUI 显式启用 hourly refresh 后，持久记录脱敏
  `last_attempt`、`last_success`、`next_attempt`、`result`、节点新增/删除/变化数量与稳定 `error_code`，并在
  Subscriptions 页展示当前状态。手动导入、选择 source 和后台触发共享排他 operation guard；失败保留既有
  config、节点选择和运行配置，错误文本不回显 URL、token 或凭据，也不重启核心或切换节点。

- 完成 Linux managed foreground control socket reload slice：`reload --managed-control-socket <absolute-path> --confirm`
  复用显式路径、owner-only `0600`、两秒 I/O 上限和当前前台进程，成功后调用
  `RuntimeOrchestrator::reload_runtime` 并恢复 lifecycle wait；reload 失败会释放当前 runtime 并让 managed
  recording 进入 `failed`。`managed-status rollback` 仍是显式文件快照恢复，未引入默认 socket、PID/status 或后台控制。
- 完成 Linux managed foreground control socket stop slice：显式 managed `start` 可创建不覆盖已有路径的
  owner-only `0600` Unix socket，`stop --managed-control-socket <absolute-path> --confirm` 通过 bounded
  `stop`/`accepted` 协议进入既有 interruption、runtime release 和 `running -> stopped` 记录路径；默认
  socket、PID fallback、reload、status 与非 Unix fallback 保持 blocked。
- 完成 Linux managed foreground lifecycle recording slice：`start` 在同时提供
  `--managed-status`、`--managed-snapshot` 和 `--managed-events` 时写入 `starting`/`running`/`stopped`/`failed`
  status、非覆盖 snapshot 与 schema version 1 lifecycle events；默认未提供路径时保持 foreground-only 行为，
  记录不声称 PID、端口或 control socket liveness。
- 完成 Linux controlled CONNECT persistent HTTP/1.1 slice：同一 downstream/upstream TLS session 最多
  处理 4 次有界 request/response exchange，保留 keep-alive framing，并在 `Connection: close`、HTTP/1.0
  默认关闭、terminal rewrite、解析失败或预算耗尽时结束；普通明文代理的既有 close 行为不变。
- 完成 Linux persistent subscription catalog 的显式 `subscription update` 纵向切片：HTTP(S)、绝对
  `file://` 和 inline/share-link 候选先经受限 fetch 与 `CoreSubscriptionService` parse/normalize，成功后
  才写不可覆盖 rollback snapshot 和新 location；失败保留旧 catalog，report 只输出脱敏字段、验证节点数及新增/删除/改变节点数量。
- 新增 Linux `node switch` 运行时切片：对 NetworkCore 生成的 loopback 外部内核 selector 执行显式
  PATCH/readback，写 selection snapshot，并在 selection 写入失败时尝试恢复此前 outbound；非回环
  controller、native JSON、缺少授权和已有 snapshot 均拒绝。
- 新增 Linux `node list` 结构化 NodeCatalog 输出：显式 config-core 解析结果同时进入脱敏 text/JSON
  `node_catalog`，输出稳定节点 id、名称、协议和 tags，并固定只读、无 snapshot、无 endpoint/credential
  泄漏边界；选择和 rollback 不被该命令隐式触发。
- 新增 Linux `node health` loopback selector 证据入口：显式端口执行一次 adapter GET/readback，报告
  当前 outbound、selector tag 和 outbound 数量；只确认 selector readback，不宣称完整代理健康，不修改
  selection 或写 snapshot。

- Linux CLI now exposes explicit Ubuntu-style CA trust-file apply and rollback
  commands with confirmation, snapshot verification, refresh, recovery, and
  external-change conflict protection. Default trust-store discovery, NSS,
  p11-kit, and browser-profile trust mutation remain blocked.

- Linux CLI now exposes `core list` and an explicit local Mieru verification
  command, `core install mieru --binary <path> --sha256 <digest>`. The command
  verifies the operator-provided executable and reports its digest without
  downloading, spawning, or installing a service; Mieru runtime wiring and
  system proxy mutation remain deferred.

- Linux `run-catalog <catalog-path> <source-id>` now resolves one saved
  catalog source into the existing foreground external core path. It supports the
  same explicit inline, file, and HTTP(S) inputs as `run-url`, without exposing
  source locations, modifying the catalog, or enabling refresh/background
  runtime behavior.
- Linux `run-url` now accepts `--node-id <id>` to select one normalized
  subscription catalog node for its foreground external core invocation. Omission
  retains the first supported-node selection; this does not add persistence or
  runtime node switching.
- Linux `run-url` now accepts an explicitly requested HTTP(S) subscription.
  The foreground request uses a 15-second timeout, five redirect limit,
  successful-response requirement, and 1 MiB UTF-8 response limit before using
  the existing parser and external core path. It does not enable background refresh
  or persistent remote subscription state.
- Linux `run-url` now accepts a caller-selected absolute `file://` URI. Its
  UTF-8 contents use the existing subscription parser and foreground external core
  path; remote fetching, path discovery, and background refresh remain absent.
- Linux `managed-log` reports now include `returned_byte_count` in text and JSON,
  counting the UTF-8 bytes of returned line contents while excluding discarded
  content and line separators. The explicit-path, 65536-byte file limit,
  bounded-line, and `liveness_verified=false` boundaries are unchanged.
- Linux CLI now exposes `core status mieru --binary <path> --sha256 <digest> --config <path>`
  and routes Mieru start/stop/status through the library entrypoints. Status verifies the
  caller-supplied executable and invokes only the official client's explicit status command;
  it does not claim listener readiness or mutate the system proxy.
- `NativeProxyEngineService::reload` now performs an in-process runtime
  replacement instead of returning an unwired lifecycle error. It retains the
  last successful configuration, restores it when the replacement listener
  cannot start, and reports stable reload/rollback diagnostics without adding a
  daemon or cross-process control protocol.
- Linux CLI now includes an explicit read-only managed foreground log slice:
  `CommandManagedForegroundSessionLogStore::read_tail` and
  `networkcore-linux managed-log <log-file-path> [--tail-lines <1-1000>]`
  read only one caller-selected UTF-8 regular file, cap input at 65536 bytes,
  return a bounded tail report, and keep `liveness_verified=false`. The command
  does not create default paths, search logs, stream live output, or control a
  runtime.
- Windows managed configuration schema 2 introduces an explicit system-proxy
  owner. Existing schema 1 files migrate in memory to `service`, preserving
  CLI/service behavior; GUI profile imports use `desktop`, making the
  interactive session the sole owner of its current-user proxy snapshot.
- Windows GUI connection status now requires the observed current-user proxy
  server and bypass to exactly match the active managed profile, not merely an
  enabled proxy flag.
- The Windows GUI now restores the last successfully generated NodeCatalog
  after restart without re-fetching a local or HTTP(S) subscription, but only
  when the current managed external-core JSON has the saved exact SHA-256 and its
  loopback selector still has the saved ordered outbound tags. Native JSON and
  externally changed configs stay unhydrated instead of showing stale nodes.
- A successful generated-profile node switch now updates the generated
  external core selector's startup default atomically after controller API readback, so
  the selected node remains active across a service restart. If that config
  commit fails, the GUI requests a rollback to the previously observed active
  outbound and leaves its saved node selection unchanged.
- The Windows GUI now permits one instance per current Windows session. A
  second launch restores the existing tray-hidden window instead of creating a
  competing GUI that could issue duplicate service or proxy operations.
- The Windows GUI now re-adds its notification-area icon when Explorer rebuilds
  the taskbar, including a primary-display DPI rebuild, and refreshes the icon
  from the same runtime state used by the visible window.
- A login-startup launch now registers the shared tray icon and stays hidden
  until the user opens it, avoiding a main-window interruption after sign-in.

### Fixed

- Windows 客户端导入订阅一律走内置引擎：rc.1 里一旦用过设置页的“安装内核”，之后导入就改走外部内核，内置引擎的分流模式、订阅规则和策略组都不生效。现在装了外部内核也先用内置引擎导入，只有外部内核原生 JSON 配置和内置引擎一个节点都跑不了的订阅才交给外部内核。设置页去掉“安装内核”主按钮和“安装并校验内核后再导入配置”的旧文案，改为可选的“兼容内核”卡片（目前只有 HTTPS 解密依赖它）。
- The Linux managed foreground control socket now sets each accepted
  connection back to blocking before its bounded read. On BSD-derived kernels
  such as macOS the accepted socket inherited the listener's non-blocking mode,
  so a request that arrived after `accept` was rejected as unreadable.
- GUI connect now waits in its background task for SCM, the live external core PID,
  the configured loopback listener, and the generated NodeCatalog selector API
  before changing the current-user proxy. The proxy snapshot is atomically
  persisted before a successful connection is reported; persistence failure
  restores the proxy and stops the service.
- The Windows service now assigns its external core child to a private Windows Job
  Object with kill-on-close semantics. An unexpected Service-process exit
  therefore terminates that owned core instead of leaving its listener behind
  for the next managed start.
- Removed the legacy direct `Enable proxy` controls that bypassed readiness
  checks. `Restore network settings` remains available for a GUI-owned
  snapshot, and a partial Windows proxy write now attempts to restore its
  captured pre-change settings before reporting the failure.
- A profile import now updates GUI desktop state only after managed config
  persistence succeeds. If that persistence fails after the generated
  `config.json` write, the prior managed external core config is restored; a failed
  subscription update therefore retains its prior usable profile.
- Interrupted GUI-owned proxy recovery is now attempted once per connection
  cycle. A failed attempt remains visible with explicit restore and diagnostics
  actions instead of being retried by each periodic status refresh.
- Advanced `Restart service` now performs the same preflight and readiness
  checks as daily Connect for a desktop-owned profile. It restores the
  GUI-owned proxy before stopping the core and reapplies it only after the
  restarted service, core, listener, and generated selector are ready.

## v0.2.0-alpha.21 - 2026-07-24

### Added

- Windows GUI now has a system tray with shared real runtime status, node,
  connect/disconnect, refresh, restore-window, and safe-exit actions. Closing
  the main window hides it; explicit exit restores a proxy snapshot only while
  the current setting still exactly matches this GUI session, then stops the
  service before the process ends.
- Settings now controls current-user Windows login startup, auto-connect, and
  one controlled core restart. The Run entry quotes the resolved GUI path,
  refuses conflicting ownership, and MSI uninstall invokes the restricted GUI
  cleanup path; portable packages support the same opt-in setting without
  creating it on extraction.

### Changed

- Windows GUI daily usability has been reorganized into Home, Nodes,
  Subscriptions, Settings, Diagnostics, and Advanced. Runtime connection state
  now combines SCM, service-owned external core PID, and current interactive-user
  proxy observations rather than trusting managed JSON or desktop state.
- Service/core/profile/node/delay operations use a single background command
  dispatcher with duplicate-operation protection. Failed HTTP(S) subscription
  updates persist their error while retaining the previous managed profile.

### Fixed

- Windows service now supervises its owned external core process after SCM startup.
  An unexpected exit records a durable failed transition and error, rolls back
  runtime resources including the service-owned proxy snapshot, and returns SCM
  to `Stopped` instead of leaving a dead loopback proxy enabled.
- Windows GUI `Start` and `Restart` no longer apply managed system-proxy
  settings before the SCM request. The service remains the single owner of the
  managed runtime proxy snapshot, so an asynchronous core startup failure rolls
  back the actual pre-service settings instead of a GUI-preapplied proxy.
- Windows service startup now completes the SCM `Running` handshake before
  applying managed runtime configuration. GUI/CLI `start` returns the immediate
  observed SCM state instead of waiting up to 30 seconds for runtime readiness;
  invalid configuration is logged and returns the service to `Stopped`. The
  Windows CI smoke test covers this regression path.

### Added
- Linux managed foreground event history now has an explicit bounded audit query:
  `CommandManagedForegroundSessionEventStore::list_event_history` and
  `networkcore-linux managed-event list <event-directory> [--session-id <id>]
  [--event-kind <kind>] [--state <state>] [--cursor <offset>] [--limit <1-100>]`.
  It validates direct regular JSON records before exact filtering, sorts by
  `(recorded_at, event_id, event_path)`, returns offset pages, and caps page,
  directory, and record sizes at 100, 256, and 65536 bytes. It remains an
  explicit read-only history interface, not a liveness check, runtime event
  stream, daemon, or control surface.
- Windows GUI now exposes `Check core` for generated NodeCatalog profiles. It
  makes one read-only loopback controller API selector request, displays the active
  outbound plus node count, and records the result in the local GUI log. It does
  not persist a node choice, switch the selector, alter managed configuration,
  or change the service lifecycle; native pass-through external-core JSON remains
  outside this generated selector control surface.
- Windows GUI now exposes an editable HTTPS `Delay URL` and `Test delay` action
  for the selected generated external core outbound. It makes one loopback controller API
  `/proxies/{tag}/delay` request with a 10-second timeout, displays the returned
  milliseconds, and records the action in the local GUI log. It does not change
  the active selector, managed config, or service lifecycle, and does not add
  `urltest`, automatic latency selection, or background measurement.
- NodeCatalog-based Windows profile imports now retain every translatable node
  behind a generated external core `selector`. The GUI can explicitly switch the
  active node through a `127.0.0.1:9091` controller API controller and confirms the
  selected outbound after the switch. Native external-core JSON remains pass-through;
  no LAN controller, Web UI, `urltest`, automatic latency selection, background
  refresh, or automatic service restart is enabled.
- Windows GUI now exposes `Load nodes` for local profiles and explicit HTTP(S)
  subscription URLs. It shows parsed NodeCatalog names and stable IDs in the
  profile selector without changing managed configuration; import persists the
  selected node. Native external-core JSON remains pass-through.
- Windows GUI now provides `Update URL` for a successful HTTP(S) `Profile / URL`
  import. It explicitly refetches only that saved URL through the existing
  parser/native JSON pipeline; a failed update retains the current configuration
  and does not trigger a background refresh or service restart.
- Windows GUI `Profile / URL` now accepts an operator-entered HTTP(S)
  subscription URL as well as a local file. Import downloads that payload only
  for the explicit action and reuses the native external-core JSON/NodeCatalog
  pipeline. It does not add background refresh, subscription catalog/group,
  remote route/rule fetch, or automatic service restart.
- Windows GUI now exposes `Open JSON`, a non-mutating `Validate` action, and
  `Diagnostics`. Validation uses the same managed JSON parsing and
  the external core check command preflight as the service without starting it or changing
  system state. Diagnostics writes a local status/log-tail report; failed GUI
  actions create the same report and surface its path. GUI debug activity and
  explicit external core core debug configuration are now documented separately.
- Common share-link compatibility subset: operator-selected Windows local
  `trojan://`, `vless://`, and `vmess://` profiles, plus catalog-imported
  external core outbounds, now retain the explicit TLS, REALITY, uTLS, VLESS Vision,
  VMess security/alter-id, and WebSocket/gRPC/HTTP/HTTPUpgrade/QUIC
  fields supported by the managed external core renderer. This does not infer
  arbitrary XHTTP/ECH/multiplex transport fields and does not enable HTTP/3
  MITM.
- Hysteria2/TUIC share-link parser gate: operator-selected Windows local profiles
  may now import `hysteria2://`/`hy2://` and `tuic://` nodes, including the
  documented credential, TLS, Hysteria2 port-hopping/obfuscation, and TUIC
  congestion-control fields. The external core adapter renders only those retained
  fields into direct QUIC proxy outbounds; this does not enable HTTP/3 MITM.
- Native external-core JSON catalog import now recognizes Hysteria2 and TUIC
  outbounds. Direct native JSON GUI import remains pass-through and is never
  rewritten by this catalog conversion path.
- Windows GUI can explicitly install the official external core Windows core through
  the existing release/digest/extraction adapter, then persist the executable
  path under `%ProgramData%\\AnixOps\\NetworkCore` for the managed service.
- Windows GUI can explicitly import an operator-selected local profile file,
  select a node, render its managed external-core JSON, and configure the service
  owned core plus `127.0.0.1:7890` system proxy.
- The external core adapter renders basic Shadowsocks plus the documented
  Trojan/VLESS/VMess TLS and transport compatibility subset.
- Windows GUI can explicitly enable a service-owned HTTPS MITM path. It
  generates a local CA, moves external core to `127.0.0.1:7891` as a SOCKS upstream,
  starts the native HTTP listener on `127.0.0.1:7890`, and installs/removes the
  matching LocalMachine ROOT certificate through the managed lifecycle.
- Windows capability/status output now exposes active controlled HTTPS MITM;
  the service contract test owns the native listener lifecycle and CA trust
  action.
- Windows GUI now detects an operator-selected native external-core JSON document,
  copies it unchanged into the managed service config, and discovers a local
  `mixed` or `http` inbound for the system proxy. This preserves external core-owned
  TLS/REALITY/WebSocket/gRPC/multiplex/routing/DNS fields instead of reducing
  them to the basic node renderer.
- Windows GUI now has an `Open core log` action for the managed external core
  `check -c` and runtime stdout/stderr log.
- Native external-core JSON with an explicit `type: mixed`, `tag: mixed-in` inbound
  can now enter the GUI HTTPS MITM lifecycle. The original JSON is snapshotted
  before only that listener is moved to `127.0.0.1:7891`, then restored when
  HTTPS MITM is disabled.

### Changed

- Windows documentation and release readiness contract now distinguish the
  explicit GUI core install/profile import path from the MSI's non-bundled,
  non-silent third-party-core boundary. Remote subscription fetch,
  XHTTP/ECH/multiplex transport inference, JavaScript dispatch, HTTP/2,
  HTTP/3/QUIC MITM, streaming, and multi-request CONNECT remain unavailable.
- Native external-core JSON remains pass-through for normal import. The only GUI
  MITM mutation is a documented, reversible rewrite of a native
  `type: mixed`, `tag: mixed-in` listener.

## v0.2.0-alpha.3 - 2026-07-23

### Fixed

- Windows MSI no longer waits for `AnixOpsNetworkCore` to reach `Running` during
  installation. The service start request remains automatic but asynchronous;
  stop and uninstall still wait before `purge` runs.

### Added

- Every Windows tag release now includes an independent portable ZIP containing
  the GUI, service, CLI, inert managed configuration, and portable instructions,
  plus its SHA-256, manifest, manifest SHA-256, and GitHub artifact attestation.
- GitHub Actions now performs bounded silent MSI install/uninstall smoke in the
  Windows validation job, including SCM registration and removal checks.

## v0.2.0-alpha.2 - 2026-07-23

### Added

- Windows managed client follow-up: MSI now uses the WiX standard install-directory
  wizard and completion page; GUI/service diagnostics are persisted under
  `%ProgramData%\\AnixOps\\NetworkCore\\logs`, with GUI debug toggle and
  `networkcore-windows-gui.exe --debug` entrypoint.
- Installer documentation now includes the inert default configuration and a
  minimal system-proxy JSON example, including the required absolute-path rules.
- 开始把 Windows managed client 的外部内核支持从 capability 描述推进到真实进程生命周期：新增 `managed-config.json` 的外部内核配置块，服务启动前执行外部内核的配置预检，再托管外部内核的运行命令，持久化 PID/exit code，并将 stdout/stderr 写入显式 core log；adapter 已支持官方 Windows ZIP 中外部内核可执行文件的 digest 校验和安全提取。当前 MSI 仍要求操作员显式配置或安装经过验证的外部内核可执行文件，core install orchestration、订阅 runnable path、MITM data plane 和 reload 继续推进。验证仍只通过 GitHub Actions。

- 固定 `mitm_anixops` distribution release `v1.4.6` 的 source commit `6382f0147e02a8653343571791ef61b8cc885cb1`，保留 linked C core version `0.45.10`，并新增纯 `ManagedSdwanMitmPolicyGate`。它只接收 verifier 产生的不可变 Plan B client delivery capability，公开构造只快照 linked C core，并在每次授权时以调用方提供的受信任当前时钟重新检查 expiry；V1 capability query、client/profile coherence、exact DNS suffix boundary、用户 consent、trusted certificate、非 QUIC 和无 pinned TLS observation 条件全部满足时返回非秘密 admission grant；不启动代理、不连接 POP、不执行脚本、不安装或信任 CA、不改变主机状态。GitHub Actions 覆盖 ABI、拒绝、expiry 和无 payload 泄漏合同。
- 完成 `v0.1.2-alpha.2` managed foreground status `rollback_status` 源切片：新增 `ManagedForegroundSessionStatusRollbackRequest`、`ManagedForegroundSessionStatusRollbackReport` 和 `CommandManagedForegroundSessionStore::rollback_status`，仅在显式 status/snapshot 路径不同、current state 匹配 expected state 且 snapshot session/engine identity 匹配时，将 snapshot 原始 JSON 写回 status record 并保留 snapshot；report 固定 previous/restored state、`snapshot_retained=true` 与 `liveness_verified=false`。stale state 返回 state-conflict，snapshot 无法读取或解析返回 snapshot-read-failed，不控制 runtime；合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground status rollback CLI 切片：新增 `LinuxCliCommand::ManagedStatusRollback`、`networkcore-linux managed-status rollback <status-record-path> <snapshot-path> <expected-state>`、`handle_managed_foreground_status_rollback` 和 `managed_foreground_session_status_cli_rolls_back_matching_snapshot` 合同测试，调用同一 expected-state/identity-protected snapshot restore，输出 text/JSON previous/restored state、`snapshot_retained=true` 与 `liveness_verified=false`；stale expected state 保留 state-conflict 且不修改 record 或 snapshot，不检查 live process 或控制 runtime；合同测试已通过 GitHub Actions 全量 CI。

## v0.2.0-alpha.1 - 2026-07-23

### Added

- 发布 Windows managed client：原生 Win32 GUI、SCM service host、schema-versioned ProgramData 配置/状态、signed INF driver package lifecycle、WinINet/WinHTTP system proxy apply/restore、CryptoAPI LocalMachine ROOT certificate apply/remove，以及 WiX 4.0.6 per-machine MSI。
- GitHub Actions 新增 Windows GNU 构建、MSI/WiX validation、checksum、schema-version-2 manifest 和 artifact attestation；GitHub Release 上传 Linux CLI 四件套和 Windows managed-client MSI 四件套。
- Windows service 在 stop/purge 路径执行托管 apply/rollback；JavaScript script dispatch、Windows subscription runnable path 和远程订阅拉取仍不在本版本范围内。
- 历史 `v0.1.1-alpha.2` manual-extract Windows CLI ZIP 保留为审计记录，不再作为当前安装入口。

## v0.1.2-alpha.3 - 2026-07-10

### Added

- 发布 `v0.1.2-alpha.3` 的真实 TLS/session 实现：`engine-native` 在 controlled TLS
  termination plan ready、CONNECT authority/SNI 一致且 CA PEM 可解析时签发 authority-bound、server-auth
  EKU leaf，并建立固定 TLS 1.2/1.3 rustls downstream server 与 web-PKI-verified upstream client；显式
  CA material 沿 engine → accept loop → CONNECT path 传递，在 bounded HTTP/1.1 request/response 上执行
  live rewrite hook。Linux CLI 只有 `start --enable-https-mitm --mitm-ca-cert --mitm-ca-key --confirm` 才
  读取 material，默认保持 pass-through，私钥不进入 `Debug`。
- 同一运行时现接入本地 Node script executor：`NativeNodeScriptExecutor` 只执行显式
  `--script-map <script-url>=<local-file>` 映射的 local asset，要求
  `--enable-script-runtime --script-runner <local-runner> --confirm`；它限制 UTF-8 body、大小、超时、
  headers/status output 和 URL authority，未映射、超时、失败或无效 output 均 fail-open。新增 hook-level
  contract，确认插件 `HttpMitmScriptDispatch` 的输出会写回真实 rewrite report；不下载远程脚本，也不把
  受信本地 Node process 描述为 sandbox。
- Rust CI matrix 现固定 Node 22 并 checkout pinned `mitm_anixops` submodule，以运行 TLS live-socket 和
  local runner 合同；`Cargo.lock`、CI/release `--locked` 规则仍是发行的前置条件。上述内容只有同 commit
  GitHub Actions 全量通过后才可进入后续 alpha 发行，未声称当前本地环境已完成验证。
- 固定可复现发布依赖：`Cargo.lock` 现在受版本控制，CI 的 clippy/test/build 和 tag-release artifact
  build 均使用 `--locked`；dependency audit 先以 `cargo metadata --locked --offline` 验证已提交 lockfile，
  再执行 `cargo audit`；release workflow 不再临时生成 lockfile。该门禁必须由 GitHub Actions 验证后才能进入发行。
- 完成 `v0.1.2-alpha.3` TLS CONNECT authority/SNI hardening：
  `plan_explicit_http_connect_controlled_tls_termination` 现在要求 observed
  ClientHello SNI 与 CONNECT authority 一致，才可报告 controlled downstream
  TLS termination plan ready；不一致或缺失 SNI 必须保持 deferred 并输出稳定
  diagnostics。合同测试和 CI governance anchor 已加入，并已由同 commit GitHub Actions
  全量 CI 验证。
- 完成 `v0.1.2-alpha.1` persistent subscription catalog 首个 source-only 切片：新增 `SubscriptionCatalogAddRequest`、`SubscriptionCatalogAddReport` 和 `CommandSubscriptionCatalogStore::add_source`，使用显式 catalog/snapshot 路径写入 schema version 1 本地 JSON catalog，生成写前 rollback snapshot，拒绝重复 source id，并以 `location_kind`/`location_redacted` 输出脱敏报告；合同测试覆盖 source 持久化、snapshot、secret location 不进入 report 和 duplicate 不覆盖。该增量不执行默认路径扫描、远程/file fetch、节点选择、运行时接入或 managed lifecycle，已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.1` persistent subscription catalog 第二个 source-only `list` 切片：新增 `SubscriptionCatalogListRequest`、`SubscriptionCatalogListEntry`、`SubscriptionCatalogListReport` 和 `CommandSubscriptionCatalogStore::list_sources`，显式读取 schema version 1 本地 JSON catalog，输出 source 数量与脱敏 location kind，不修改 catalog、不执行默认路径扫描、远程/file fetch、节点选择、运行时接入或 managed lifecycle；合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.1` persistent subscription catalog 第三个 source-only `remove` 切片：新增 `SubscriptionCatalogRemoveRequest`、`SubscriptionCatalogRemoveReport` 和 `CommandSubscriptionCatalogStore::remove_source`，在显式 catalog 中删除 source id，生成写前 snapshot，拒绝不存在的 source id，并输出不含 location 的 report；合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.1` persistent subscription catalog 第四个 source-only `select` 切片：新增 `SubscriptionCatalogSelectRequest`、`SubscriptionCatalogSelectReport` 和 `CommandSubscriptionCatalogStore::select_source`，从显式 catalog 读取匹配 source id，拒绝不存在的 source id，并输出不含 location 的脱敏 report；合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.1` persistent subscription catalog 第五个 source-only `update` 切片：新增 `SubscriptionCatalogUpdateRequest`、`SubscriptionCatalogUpdateReport` 和 `CommandSubscriptionCatalogStore::update_source`，更新显式 catalog 中已有 source 的 location，保持 source id，生成写前 snapshot，拒绝不存在的 source id，并输出不含 location 的脱敏 report；合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.1` persistent subscription catalog 第六个 source-only `rollback` 切片：新增 `SubscriptionCatalogRollbackRequest`、`SubscriptionCatalogRollbackReport` 和 `CommandSubscriptionCatalogStore::rollback_catalog`，将显式指定且已校验的 snapshot 原始 JSON 复原到 catalog，并保留 snapshot；snapshot 缺失或无效时拒绝修改 catalog，report 不含 location；合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground status 首个 source-only `read_status` 切片：新增 `ManagedForegroundSessionStatusRequest`、`ManagedForegroundSessionStatusReport` 和 `CommandManagedForegroundSessionStore::read_status`，从显式 schema version 1 JSON record 读取 session id、engine id 和 recorded state，并固定 `liveness_verified=false`；它不验证 live process、不写 record、不接入 CLI 或 runtime control，合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground status 第二个 source-only `write_status` 切片：新增 `ManagedForegroundSessionStatusWriteRequest`、`ManagedForegroundSessionStatusWriteReport` 和 `CommandManagedForegroundSessionStore::write_status`，非覆盖写入显式 schema version 1 JSON record，固定 `record_written=true` 与 `liveness_verified=false`；目标路径已存在时拒绝覆盖，不验证 live process、不接入 CLI 或 runtime control，合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground status 第三个 source-only `transition_status` 切片：新增 `ManagedForegroundSessionStatusTransitionRequest`、`ManagedForegroundSessionStatusTransitionReport` 和 `CommandManagedForegroundSessionStore::transition_status`，只有 expected state 与显式 schema version 1 JSON record 匹配时才保留原始 record snapshot 并迁移状态；仅允许 `starting -> running/failed` 与 `running -> stopped/failed`，固定 `snapshot_written=true` 与 `liveness_verified=false`；stale expected state 或已存在 snapshot 时拒绝修改 status record，不验证 live process、不接入 CLI 或 runtime control，合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground status 第四个只读 CLI 切片：新增 `LinuxCliCommand::ManagedStatus`、`networkcore-linux managed-status <status-record-path>` 和 `handle_managed_foreground_status`，从显式 schema version 1 JSON record 输出 text/JSON recorded state 与 `liveness_verified=false`；record 缺失保留 read-failed 错误，查询不修改 record、不创建 snapshot、不验证 live process，也不接入 CLI 写入/迁移或 runtime control，合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground status 第五个 CLI 初始写入切片：新增 `LinuxCliCommand::ManagedStatusInit`、`networkcore-linux managed-status init <status-record-path> <session-id> <engine-id> <state>` 和 `handle_managed_foreground_status_init`，调用 `CommandManagedForegroundSessionStore::write_status` 非覆盖创建显式 schema version 1 JSON record，并输出 text/JSON `record_written=true` 与 `liveness_verified=false`；目标 record 已存在时保留 write-failed 错误且不覆盖原内容，不验证 live process，也不接入 CLI 状态迁移或 runtime control，合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground status 第六个 CLI 状态迁移切片：新增 `LinuxCliCommand::ManagedStatusTransition`、`networkcore-linux managed-status transition <status-record-path> <snapshot-path> <expected-state> <next-state>` 和 `handle_managed_foreground_status_transition`，调用 `CommandManagedForegroundSessionStore::transition_status` 执行 expected-state 保护的显式 schema version 1 JSON record 迁移，并输出 text/JSON previous/next state、`snapshot_written=true` 与 `liveness_verified=false`；它只允许 `starting -> running/failed` 与 `running -> stopped/failed`，stale expected state 保留 state-conflict 错误且不修改 record 或创建 snapshot，不验证 live process，也不接入 runtime control，合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground event 首个 source-only `read_event` 切片：新增 `ManagedForegroundSessionEventRequest`、`ManagedForegroundSessionEventReport` 和 `CommandManagedForegroundSessionEventStore::read_event`，从显式 schema version 1 JSON record 读取 session/engine/event 标识、允许的 event kind、recorded state 与 recorded_at，固定 `liveness_verified=false`；它不写入或扫描 event、不中转日志、不接入 CLI 或 runtime event stream，合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground event 第二个只读 CLI 切片：新增 `LinuxCliCommand::ManagedEvent`、`networkcore-linux managed-event <event-record-path>` 和 `handle_managed_foreground_event`，从显式 schema version 1 JSON event record 输出 text/JSON event id、event kind、recorded state、recorded_at 与 `liveness_verified=false`；record 缺失保留 read-failed 错误，查询不写入、删除、列出或扫描 event，不接入 runtime event stream 或 runtime control，合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground event 第三个 source-only `write_event` 切片：新增 `ManagedForegroundSessionEventWriteRequest`、`ManagedForegroundSessionEventWriteReport` 和 `CommandManagedForegroundSessionEventStore::write_event`，非覆盖写入显式 schema version 1 JSON event record，固定 `record_written=true` 与 `liveness_verified=false`；目标路径已存在时拒绝覆盖，不验证 live process、不接入 event CLI 写入或 runtime event stream，合同测试已通过 GitHub Actions 全量 CI。
- 完成 `v0.1.2-alpha.2` managed foreground event 第四个 CLI 初始写入切片：新增 `LinuxCliCommand::ManagedEventInit`、`networkcore-linux managed-event init <event-record-path> <session-id> <engine-id> <event-id> <event-kind> <state> <recorded-at>` 和 `handle_managed_foreground_event_init`，调用 `CommandManagedForegroundSessionEventStore::write_event` 非覆盖创建显式 schema version 1 JSON event record，并输出 text/JSON `record_written=true` 与 `liveness_verified=false`；目标 record 已存在时保留 write-failed 错误且不覆盖原内容，不验证 live process，也不接入 event 列表、实时流或 runtime control，合同测试已通过 GitHub Actions 全量 CI。
- 开始 `v0.1.1-alpha.3` 订阅格式扩展：`CoreSubscriptionService` 新增 Trojan/VLESS/VMess URL parser gates、YAML 订阅格式 parser gate、JSON 订阅格式 parser gate、某种格式 proxy line parser gate、另一种格式 proxy line parser gate 和第三种格式 proxy/server line parser gate，可把 `trojan://password@host:port?...#name`、`vless://uuid@host:port?...#name`、`vmess://base64(json)`、受支持的 YAML 订阅格式的 `proxies` 子集、JSON 订阅格式的 `outbounds` 子集、常见格式的 `[Proxy]` line 子集以及第三种格式的 `[server_local]` line 子集归一化为 `Protocol::Trojan`/`Protocol::Vless`/`Protocol::Vmess`/`Protocol::Shadowsocks` 等 `SubscriptionDocument`/`NodeCatalog` 节点，并新增合同测试固定 password/uuid/source-format metadata。YAML 订阅格式、JSON 订阅格式、常见格式目前仅作为 catalog import gate，分别使用 各来源格式对应的 `NODE_METADATA_SOURCE_FORMAT` 取值 固定来源；该增量不启用 `run-url` Trojan/VLESS/VMess/YAML 订阅格式/JSON 订阅格式/常见格式运行、节点选择、远程订阅拉取、文件订阅读取、默认路径扫描、daemon/service 或系统代理 mutation。
- 同步 `v0.1.1-alpha.2` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix 和 CI policy 现在把 `v0.1.1-alpha.2` 记录为最新 prerelease/tag release，并把下一步推进到 `v0.1.1-alpha.3` 订阅格式扩展；`v0.1.1-alpha.2` 发布 Linux CLI 四件套和 Windows manual-extract CLI zip 四件套，仍不启用 Windows service、driver、installer、system proxy mutation、system trust store mutation、JavaScript script dispatch 或 managed lifecycle。

## v0.1.1-alpha.2 - 2026-07-10

### Added

- 发布 `v0.1.1-alpha.2` Windows CLI package/publish path：新增 `apps/windows-cli`、`platform-windows`、`package-windows`、`attest-windows`、Windows release notes/rollback gate 和 Windows publish eligibility gate；GitHub Actions tag release 生成并发布 `networkcore-windows` manual-extract zip、sha256、manifest 和 manifest sha256，同时继续发布 Linux CLI 四件套。service、driver、installer、system proxy mutation、system trust store mutation、JavaScript script dispatch 和 managed lifecycle 仍 blocked，订阅格式扩展顺延到 `v0.1.1-alpha.3`。

## v0.1.1-alpha.1 - 2026-07-10

### Added

- 新增 `v0.1.1-alpha.1` Windows CLI artifact source/release contract：新增 Windows CLI artifact source release contract，固定 `windows-latest`、`x86_64-pc-windows-gnu`、zip、sha256、manifest、attestation、release notes、rollback 和 signing policy 的后续边界；release workflow 新增 `windows-cli-artifact-readiness` 只输出 contract-only/blocked summary，继续不定义 `package-windows`、不生成 Windows zip、不上传 Windows release asset，不启用 Windows service、driver、installer、system proxy mutation、system trust store mutation 或 JavaScript script dispatch。

- 同步 `v0.1.1-alpha.1` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、`mitm-policy` README 和 Linux browser capture source contract 当时把 `v0.1.1-alpha.1` 记录为 prerelease/tag release，并把下一步推进到 `v0.1.1-alpha.2` Windows CLI package/publish path；`v0.1.1-alpha.1` 仍只发布 Linux CLI 四件套和 Windows contract-only/blocked summary。
- 同步 `v0.1.0` 正式发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、Linux CLI README、`mitm-policy` README 和 Linux browser capture source contract 当时把 `v0.1.0` 记录为已发布 Linux artifact，并把下一步推进到 `v0.1.1-alpha.1` Windows CLI artifact source/release contract；`v0.1.1` 仍不包含 HTTPS rewrite、JavaScript script dispatch、system trust store mutation 或 system proxy mutation。
- 同步 `v0.1.0-rc.1` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、Linux CLI README、`mitm-policy` README 和 Linux browser capture source contract 现在把 `v0.1.0-rc.1` 记录为最新已发布 Linux artifact，并把后续 `v0.1.0` 切片推进到正式发布候选。
- 同步 `v0.1.0-alpha.20` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、Linux CLI README、`mitm-policy` README 和 Linux browser capture source contract 现在把 `v0.1.0-alpha.20` 记录为最新已发布 Linux artifact，并把后续 `v0.1.0` 切片推进到 `v0.1.0-rc.1` 功能冻结候选。
- 同步 `v0.1.0-alpha.19` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、Linux CLI README、`mitm-policy` README 和 Linux browser capture source contract 现在把 `v0.1.0-alpha.19` 记录为最新已发布 Linux artifact，并把后续 `v0.1.0` 切片推进到 alpha.20 release hardening。
- 同步 `v0.1.0-alpha.18` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、Linux CLI README 和 `mitm-policy` README 现在把 `v0.1.0-alpha.18` 记录为最新已发布 Linux artifact，并把后续 `v0.1.0` 切片推进到 alpha.19 live browser proof hardening 起。

## v0.1.0 - 2026-07-10

### Added

- 发布 Linux-only explicit HTTPS rewrite preview 正式版：包含 Linux CLI tarball、sha256、manifest 和 manifest sha256；保留 alpha.14 到 rc.1 已发布能力边界，包括 explicit HTTP proxy live plain HTTP data plane、TLS MITM readiness、controlled TLS termination plan/report、caller-provided HTTPS request/response rewrite preview、browser traffic proof hardening、traffic-proof text CONNECT authority 输出，以及 rc.1 HTTPS request preview 回归冻结合同。该版本仍不发布 Windows artifact，不执行 live HTTPS decryption、live CONNECT-stream HTTPS rewrite、system trust store mutation、system proxy mutation 或 JavaScript script dispatch。

## v0.1.0-rc.1 - 2026-07-10

### Added

- 新增 `v0.1.0-rc.1` 回归冻结合同：Linux CLI `mitm http-rewrite preview --confirm --url https://... --phase request` 的合同测试现在明确固定 caller-provided HTTPS request preview 只能输出 preview/reject 边界，继续保持 `tls_decryption_ready=false`、`https_response_rewrite_ready=false`、`script_dispatch_ready=false`，并保留 `decrypt-https` 与 `mutate-live-https-traffic` blocked operations。该增量不启用 live TLS decryption、live CONNECT-stream rewrite、system trust store mutation、system proxy mutation 或 JavaScript script dispatch。

## v0.1.0-alpha.20 - 2026-07-10

### Added

- 新增 `v0.1.0-alpha.20` release hardening：`networkcore-linux mitm browser-capture traffic-proof --confirm [--target-url <url>] [--proxy-scheme http|socks5]` 的 text 输出现在显式打印 CONNECT authority，和 JSON/report 中的 `proof_connect_authority` 对齐。新增合同测试 `mitm_browser_capture_traffic_proof_text_output_includes_connect_authority`，并补充 CI governance 与 source contract anchor。该版本仍不写 browser/system proxy，不安装 system PAC，不生成或安装 CA，不证明 HTTPS MITM 或 rewrite 应用。

## v0.1.0-alpha.19 - 2026-07-09

### Added

- 新增 `v0.1.0-alpha.19` proof binding hardening：`networkcore-linux mitm browser-capture traffic-proof --confirm [--target-url <url>] [--proxy-scheme http|socks5]` 现在输出 `proof_connect_authority`，并要求同一 proof log 行同时包含 proof token、计划 proxy URL 和 CONNECT authority；未绑定时返回 `cli.linux.mitm.browser_capture.traffic_proof.binding_mismatch` 和 `binding_mismatch` report status。新增合同测试 `mitm_browser_capture_traffic_proof_requires_bound_proxy_and_connect_authority`。该版本仍不证明 HTTPS 解密、live rewrite、system trust store mutation 或 system proxy mutation。

## v0.1.0-alpha.18 - 2026-07-09

### Added

- 新增 `v0.1.0-alpha.18` HTTPS response rewrite preview：`engine-native` 新增 `NativeHttpsResponseRewritePreviewReport`、`plan_and_apply_https_response_rewrite_preview`、`engine.native.runtime.http_proxy_https_response_rewrite_preview_ready`、`engine.native.runtime.http_proxy_https_response_rewrite_preview_deferred` 和 `engine.native.runtime.http_proxy_https_response_rewrite_script_deferred`，在 controlled TLS termination plan ready 且输入为 response-phase `https://` message 时预览 response header mutation 和通过 content-type/body-size/buffering guard 的 response body mutation；Linux CLI `http_rewrite` report/JSON 新增 `https_response_rewrite_preview_ready`，同时保持 `https_response_rewrite_ready=false`、`script_dispatch_ready=false` 和 `tls_decryption_ready=false`。新增 `explicit_https_response_rewrite_preview_applies_headers_body_and_defers_script` 合同测试。该版本仍不执行 live HTTPS decryption、live CONNECT 后 HTTPS request/response rewrite、完整 live HTTPS response rewrite、CA trust mutation、browser/system proxy mutation 或 JavaScript script dispatch。

## v0.1.0-alpha.17 - 2026-07-09

### Added

- 新增 `v0.1.0-alpha.17` HTTPS request rewrite preview：`engine-native` 新增 `NativeHttpsRequestRewritePreviewReport`、`plan_and_apply_https_request_rewrite_preview`、`engine.native.runtime.http_proxy_https_request_rewrite_preview_ready`、`engine.native.runtime.http_proxy_https_request_rewrite_preview_deferred` 和 `engine.native.runtime.http_proxy_https_request_rewrite_script_deferred`，在 controlled TLS termination plan ready 且输入为 request-phase `https://` message 时预览 reject、redirect 和 request header mutation；Linux CLI `http_rewrite` report/JSON 新增 `https_request_rewrite_preview_ready`、`https_response_rewrite_ready` 和 `script_dispatch_ready`。新增 `explicit_https_request_rewrite_preview_applies_headers_and_defers_body_and_script` 合同测试。该版本仍不执行 live HTTPS decryption、live CONNECT 后 HTTPS request/response rewrite、HTTPS response rewrite、body mutation、CA trust mutation、browser/system proxy mutation 或 JavaScript script dispatch。
- 同步 `v0.1.0-alpha.16` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、Linux CLI README 和 `mitm-policy` README 现在把 `v0.1.0-alpha.16` 记录为最新已发布 Linux artifact，并把后续 `v0.1.0` 切片推进到 alpha.17 HTTPS request rewrite preview 起。

## v0.1.0-alpha.16 - 2026-07-09

### Added

- 新增 `v0.1.0-alpha.16` controlled TLS termination plan：`engine-native` 新增 `NativeControlledTlsTerminationPlanReport`、`plan_explicit_http_connect_controlled_tls_termination`、`engine.native.runtime.http_proxy_tls_termination_plan_ready` 和 `engine.native.runtime.http_proxy_tls_termination_deferred`，在 explicit HTTP `CONNECT` tunnel、bounded ClientHello/SNI observation 和 NetworkCore CA certificate/private key PEM material 同时具备时输出 controlled downstream TLS termination plan；`networkcore-linux mitm http-rewrite plan/preview` 的 report/JSON 新增 `controlled_tls_termination_plan_ready`、`downstream_tls_termination_plan_ready` 和 `upstream_tls_forwarding_ready`，同时保持 `tls_decryption_ready=false`；新增 `explicit_http_connect_tls_termination_plan_keeps_rewrite_deferred`、`explicit_http_connect_tls_termination_plan_defers_without_material_or_hello` 和 `mitm_http_rewrite_plan_reports_controlled_tls_termination_plan_without_decryption` 合同测试。该版本仍不执行 live HTTPS decryption、HTTPS request/response rewrite、CA trust mutation、browser/system proxy mutation 或 JavaScript script dispatch。
- 同步 `v0.1.0-alpha.15` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、Linux CLI README、`mitm-policy` README 和相关 source contract 现在把 `v0.1.0-alpha.15` 记录为最新已发布 Linux artifact，并把后续 `v0.1.0` 切片推进到 alpha.16 controlled TLS termination foundation 起。

## v0.1.0-alpha.15 - 2026-07-09

### Added

- 新增 `v0.1.0-alpha.15` certificate material step：`networkcore-linux mitm certificate apply --confirm --cert-file <path> --key-file <path> [--profile-trust-file <path>] --snapshot <path>` 现在生成 TLS 可消费 CA certificate PEM、private key PEM，并把 dedicated profile trust artifact 写成同一 CA PEM copy；新增 `cli.linux.mitm.certificate.material.failed` 诊断、`mitm_certificate_apply_writes_tls_usable_ca_pem_without_trust_store_mutation` 合同测试和 store-level profile CA PEM copy/private key material invariant 拒绝测试。该版本仍不安装或信任 CA，不修改 system/browser/profile trust store，不启用 TLS termination、HTTPS decryption、HTTPS request/response rewrite、browser/system proxy mutation 或 JavaScript script dispatch。
- 新增 `v0.1.0-alpha.15` explicit HTTP CONNECT tunnel step：`engine-native` explicit HTTP proxy `CONNECT host:443` 现在可通过既有 SOCKS outbound primitive 建立标准 `HTTP/1.1 200 Connection Established` tunnel、bounded TLS ClientHello/SNI observation 并进行有限双向 relay；新增 `NativeTlsMitmFoundationReport`、`NativeTlsClientHelloObservationReport`、`plan_explicit_http_connect_tls_mitm_foundation`、`observe_explicit_http_connect_tls_client_hello`、`write_http_connect_established_response`、`engine.native.runtime.http_proxy_tls_foundation_ready`、`engine.native.runtime.http_proxy_tls_client_hello_observed` 和 `engine.native.runtime.http_proxy_tls_connect_tunnel_established` 合同锚点。该版本仍不执行 downstream TLS termination、HTTPS decryption、HTTPS request/response rewrite、CA trust mutation、browser/system proxy mutation 或 JavaScript script dispatch。
- 同步 `v0.1.0-alpha.14` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、Linux CLI README 和 `mitm-policy` README 现在把 `v0.1.0-alpha.14` 记录为最新已发布 Linux artifact，并把后续 `v0.1.0` 切片推进到 alpha.15 起。

## v0.1.0-alpha.14 - 2026-07-09

### Added

- 新增 `v0.1.0-alpha.14` Linux explicit HTTP proxy live plain HTTP data plane source 增量：`engine-native` 允许 `ListenerKind::Http` loopback listener 解析 bounded HTTP/1.x explicit proxy request，新增 `NativeExplicitHttpProxyRequest`、`NativePlainHttpProxyResponse`、`read_explicit_http_proxy_request`、`apply_http_mitm_outcome_to_live_plain_http_request`、`serialize_explicit_http_proxy_request_for_upstream` 和 `engine.native.runtime.http_proxy_plain_rewrite_applied` 诊断；真实 `http://` request/response 可在 explicit proxy 路径应用 reject、redirect、header/body rewrite，并经既有 SOCKS outbound primitive 转发。
- `networkcore-linux mitm http-rewrite plan` 的 `MITM_HTTP_TLS_DATA_PLANE_GATE` 推进为 `plain-http-live-data-plane-active/tls-decryption-blocked`，`http_rewrite` report 现在声明 `mutation_ready=true`、`live_traffic_ready=true`、`tls_decryption_ready=false`。本增量仍不解密 HTTPS、不终止 TLS、不安装/信任 CA、不修改 browser/system proxy、system PAC、TUN、DNS 或 firewall，不执行 JavaScript script dispatch。
- 同步 `v0.1.0-alpha.13` 发布后的 source-of-truth：README、ROADMAP、TODO、Release Strategy、Alpha Release Feature Matrix、CI policy、Linux CLI README、`mitm-policy` README 和相关 source contract 现在把 `v0.1.0-alpha.13` 记录为最新已发布 Linux artifact，并把后续 `v0.1.0` 切片推进到 alpha.14 起。

## v0.1.0-alpha.13 - 2026-07-09

### Added

- 新增 `v0.1.0-alpha.13` Linux dedicated profile CA trust foundation 源码切片：`networkcore-linux mitm certificate apply --confirm --cert-file <path> --key-file <path> --profile-trust-file <path> --snapshot <path>` 可将生成的 CA artifact 写入调用方显式指定的 dedicated profile trust artifact 路径，并在 NetworkCore snapshot 中记录 fingerprint 以便 rollback 删除；`certificate_lifecycle` JSON/text report 新增 `profile_trust_file_path`、`profile_trust_content` 和 `profile_trust_fingerprint`。本增量不执行 NSS DB、p11-kit、Firefox trust store、system trust store 或 profile trust state mutation，不解密 HTTPS，也不应用 live HTTP/TLS rewrite。
- 固定 `v0.1.0` 到 `v0.1.2` 的拍板版本节奏：`v0.1.0` 目标为 Linux-only explicit HTTPS rewrite preview，`v0.1.1` 正式引入 Windows CLI artifact 并推进订阅兼容，`v0.1.2` 推进 managed lifecycle，并在 alpha 切片中相继推出 JavaScript script dispatch、system trust store mutation 和 system proxy mutation。该条目只更新规划 source of truth，不代表未发布能力已经进入用户 artifact。

## v0.1.0-alpha.12 - 2026-07-09

### Added

- 新增 Linux MITM plain HTTP rewrite foundation：`engine-native` 提供 `NativePlainHttpMessage`、`NativePlainHttpRewriteReport`、`plan_and_apply_plain_http_mitm` 和 `apply_http_mitm_outcome_to_plain_http_message`，可把 caller-provided HTTP message 映射为 `HttpMitmEvent`，调用 `MitmPluginService::handle_http_mitm_event`，并把 `HttpMitmOutcome` 的 reject、redirect、header mutation 和 body mutation 应用到该合成输入；script dispatch 只记录 deferred，不执行脚本。
- 新增 Linux CLI `networkcore-linux mitm http-rewrite plan` / `preview --confirm --url <url>` 命令面和 `http_rewrite` JSON/text report，输出 source contract、authorization、request、outcome、output headers/body、blocked operations、`mutation_ready=true`、`live_traffic_ready=false` 和 `tls_decryption_ready=false`。
- 新增 [Linux MITM HTTP Rewrite Source Contract](docs/architecture/linux-mitm-http-rewrite-source-contract.md)，并把 `MITM_HTTP_TLS_DATA_PLANE_GATE` 推进为 `plain-http-rewrite-foundation-active/tls-decryption-blocked`。本增量不解密 HTTPS，不安装或信任 CA，不修改 browser/system proxy、system PAC、TUN、DNS、firewall 或路由状态，不拦截真实浏览器/系统流量，也不承诺完整 HTTPS rewrite。

## v0.1.0-alpha.11 - 2026-07-09

### Added

- 新增 Linux MITM certificate artifact lifecycle foundation：`networkcore-linux mitm certificate apply --confirm --cert-file <path> --key-file <path> --snapshot <path>` 可写入调用方显式指定的 NetworkCore certificate/private-key artifact 和 rollback snapshot；`mitm certificate rollback --snapshot <path>` 会在 snapshot fingerprint 仍匹配时删除 NetworkCore 管理的 artifact。新增 `certificate_lifecycle` JSON report、trust-plan blocked operations、`LinuxMitmCertificate*` request/report/outcome 类型、`MitmCertificateArtifactStore`/`CommandMitmCertificateArtifactStore`、诊断 code 和 [Linux MITM Certificate Lifecycle Source Contract](docs/architecture/linux-mitm-certificate-lifecycle-source-contract.md)。本增量只推进 `MITM_CERTIFICATE_LIFECYCLE_GATE=artifact-lifecycle-active/trust-mutation-blocked`，不执行 `update-ca-certificates`、NSS DB、p11-kit、Firefox trust store 或发行版 trust command，不解密 HTTPS，也不应用 HTTP/TLS rewrite。

## v0.1.0-alpha.10 - 2026-07-09

### Added

- 新增授权 dedicated Firefox profile prefs apply/rollback：`networkcore-linux mitm browser-capture apply --confirm --pac-file <path> [--policy-file <path>] [--profile-prefs-file <path>] --snapshot <path>` 现在可写入用户指定 Firefox profile `user.js` 的显式代理设置；`--proxy-scheme socks5` 会写 SOCKS5 proxy 和 remote DNS prefs，rollback 会在未被外部修改时恢复原内容或删除 NetworkCore 新建文件。该增量仍不修改系统代理、system PAC、TUN、DNS、firewall 或 CA，也不承诺静默/全自动 browser hijack、HTTPS 解密或 HTTP/TLS rewrite。
- 固定后续 alpha 切片：`v0.1.0-alpha.11` 只推进 CA artifact lifecycle foundation，不做 HTTPS rewrite；当时规划 `v0.1.0-alpha.12` 作为 HTTP/TLS rewrite 候选切片，后续已由 alpha.12 以 plain HTTP rewrite foundation 发布。CI governance 同步恢复对 `v0.1.0-alpha.9`、`v0.1.0-alpha.10`、`v0.1.0-alpha.11` 和 `v0.1.0-alpha.12` 的逐版本矩阵检查。

## v0.1.0-alpha.9 - 2026-07-09

说明：本节顶部的 `Changed` 条目描述当前仓库状态；下方较早的 `Added` 条目保留了当时增量的
placeholder/blocked 语境时，以 README、ROADMAP、TODO 和对应 source contract 的当前状态说明为准。

### Changed

- `mitm browser-capture traffic-proof --confirm` 现在支持可选 `--target-url <url>`，并在省略 `--proof-token`/`--proof-log` 时使用与 `session-plan`/`launch --confirm` 一致的默认 proof token、`proof_target_url` 和 `MITM_BROWSER_CAPTURE_DEFAULT_PROOF_LOG_PATH`；默认 token 改为由 CONNECT endpoint 和计划 proxy URL 派生，可与 native SOCKS5 CONNECT 诊断对齐，让 dedicated browser proof 会话和后续 proof log 检查更容易关联；该增量仍只读取 operator-provided proof log，不写系统代理、不安装浏览器 policy、system PAC、TUN、DNS、firewall 或 CA。
- 新增 [Alpha Release Feature Matrix](docs/alpha-release-feature-matrix.md)，逐版本记录 `v0.1.0-alpha.1` 到 `v0.1.0-alpha.8` 的已发布能力边界，并把 `v0.1.0-alpha.9`、`v0.1.0-alpha.10`、`v0.1.0-alpha.11` 和 `v0.1.0-alpha.12` 的规划切片写入 README、ROADMAP、TODO、Release Strategy、Linux CLI README、`mitm-policy` README、Linux MITM browser capture source contract、CI policy 和 workflow 静态门禁。
- `networkcore-linux start` 现在通过 `native_proxy_engine_service_with_builtin_mitm_plugin` 注入内置 `networkcore.adblock` MITM hook；`engine-native` 在 SOCKS5 CONNECT 进入 outbound 前调用 `NativeHttpMitmPluginHook`，插件返回 `Reject` 时写 SOCKS5 general failure response 并记录 `engine.native.runtime.http_mitm_connect_reject_applied`，同时输出 `engine.native.runtime.http_mitm_connect_browser_proof_observed` 记录默认 browser proof token、CONNECT target 和本地 socks5 proxy URL。该增量只覆盖 explicit proxy CONNECT 阻断和 proof 诊断，不解密 HTTPS，不安装 CA，不写 browser/system proxy，也不应用 redirect/header/body/script rewrite 到真实 HTTP 请求/响应。
- README、TODO、Linux CLI README、`mitm-policy` README、Linux CLI entrypoint 设计、Linux MITM browser capture source contract、CI policy 和 workflow 现在把当前源码状态同步为 `MITM_BROWSER_CAPTURE_GATE=pac-policy-profile-prefs-active/system-mutation-blocked`：current main 可写 operator-provided NetworkCore PAC artifact、可选 Chromium/Chrome managed proxy policy artifact 和 rollback snapshot，但仍不安装 browser policy、系统代理、system PAC、TUN、DNS、firewall 或 CA 状态。
- README、ROADMAP、TODO、Linux CLI README、`mitm-policy` README 和 Linux CLI entrypoint 设计进一步明确当前仓库阶段只能判定为 P4 Client And Platform Integration；P3 只保留为 completed baseline、历史 TODO 或 CHANGELOG 审计语境，不能再作为当前开发、发布或 source contract 阶段。
- README、ROADMAP、TODO、Linux CLI README、`mitm-policy` README、Linux CLI entrypoint 设计、Linux MITM browser capture source contract 和 CI policy 现在固定 `P4 backlog buckets`：订阅/客户端兼容、MITM 数据面和证书生命周期、浏览器捕获用户闭环；P3 只保留为 completed baseline 或历史条目。
- README、ROADMAP、TODO、Release Strategy 和 Linux artifact 合同文档进一步拆清当前 P4 状态、`v0.1.0-alpha.8` artifact 边界、`mitm browser-capture verify --confirm`/`session-plan`/`--target-url` 已进入可下载 Linux CLI artifact 的语境，以及历史 placeholder 合同字段的审计语境；P3 仅保留为 completed baseline。
- README、ROADMAP、TODO 和相关架构文档现在把阶段入口进一步固定为 P4 Client And Platform Integration；P3 只作为 completed baseline 或历史条目保留，不再作为当前仓库阶段描述。
- README 和 TODO 现在把最新已发布 Linux artifact 同步为 `v0.1.0-alpha.8`，并明确 `mitm browser-capture launch --confirm`、`verify --confirm`、`verify --confirm --target-url <url>`、`session-plan` 和 `--target-url` 已进入当前 Linux CLI artifact 边界，但只启动 dedicated browser profile、探测计划代理端点/目标代理通路或输出脱敏会话计划，不启用 live MITM 或系统代理 mutation。
- Linux artifact release 状态现在统一为 `linux-artifact-release-state=confirmed-release-path`：Release Strategy、Linux license/NOTICE confirmation contract、transition validation contract、pre-release design、manual intervention marker、README、ROADMAP 和 TODO 都记录 license/NOTICE 已 confirmed，但 Linux tag release 仍必须通过同 commit CI、checksum、manifest、attestation、release notes、rollback 和 publish eligibility gates。
- README、ROADMAP、TODO、`mitm-policy` README 和 MITM source contract 现在把 MITM 用户入口状态更新为 `mitm-cli-command-gate-status=partial-active`：Linux CLI 已有 status/diagnostics/certificate-plan/browser-plan 和 browser-capture blocked report 命令面，但 live MITM、CA mutation lifecycle、HTTP/TLS data plane 和 browser capture mutation 仍 deferred/blocked。
- ROADMAP、README 和 TODO 现在把当前阶段统一为 P4 Client And Platform Integration。
- P3 Runtime Capability Baseline 作为已完成 baseline 保留，后续订阅格式、managed lifecycle 和 MITM 真实流量能力作为 P4 集成阶段 backlog 继续推进。
- README、ROADMAP、TODO、`mitm-policy` README 和 MITM source contract 现在明确记录当前仓库源码没有用户可启用的 live MITM：`networkcore-linux mitm status/diagnostics/certificate-plan/browser-plan` 只输出 policy-only 状态、证书计划和浏览器捕获计划，`networkcore-linux mitm browser-capture plan/launch-plan/launch/apply/rollback/verify` 只输出 `browser_capture` manual launch-plan、dedicated-profile launch report、本地代理端点 verify report 和 blocked report，没有 CA 生成/安装/信任 mutation 路径，没有 HTTP/TLS 解密改写数据面，也没有浏览器/系统代理 mutation；后续工作固定为 `MITM_CLI_COMMAND_GATE`、`MITM_CERTIFICATE_LIFECYCLE_GATE`、`MITM_HTTP_TLS_DATA_PLANE_GATE` 和 `MITM_BROWSER_CAPTURE_GATE` 四个门禁。
- README、ROADMAP、TODO、`mitm-policy` README 和 MITM source contract 现在补充 `mitm browser-capture verify --confirm` 的本地代理端点探测边界：该命令只检查计划代理 `http://127.0.0.1:7890` 是否可达，不证明浏览器真实流量、HTTPS MITM 或 rewrite 应用。
- 已完成 runtime baseline 的策略现在固化为 public engine adapter first：NetworkCore 维护控制层，`engine-*` 维护 adapter 层，外部内核等公有执行内核先承担 VLESS、Shadowsocks、Trojan、VMess、Hysteria 等协议数据面；`engine-native` 保留为自研执行内核实验线，但私有协议实现暂缓。
- Release workflow 已完成 Linux CLI 二进制发布路径：首个真实发布路径从 `v0.1.0-alpha.2` 打通，当前最新 GitHub Release 是 `v0.1.0-alpha.8`；对应 tag release 通过 GitHub Actions 生成 lockfile、执行 locked release build、组装 tarball、sha256、manifest 与 manifest sha256，`attest-linux` 生成 GitHub artifact attestation，`publish-eligibility-gate` 聚合发布门禁，tag 触发的 `publish-github-release` 创建 GitHub Release 并上传 Linux assets。
- CI governance 改为检查真实 Linux release job、artifact/attestation/publish gates、iOS upload 阻断、license marker 和本地产物禁止提交，不再要求 `package-linux` 永久保持未定义。
- ROADMAP、README 和 TODO 将 P2 Core Kernel Skeleton 标记为 completed；iOS `Package.swift` manifest-only activation validation contract 已作为 alpha 发布前停止边界补齐。
- Release policy 现在允许 `vMAJOR.MINOR.PATCH-alpha.N` 作为 release 版本；手动 `workflow_dispatch` 只做验证，真实 GitHub Release asset 上传只允许 tag 触发，iOS upload job 仍保持 blocked。
- Release placeholder 与 release summary 现在显式输出 alpha Windows 手工 smoke 测试清单、`docs/manual-intervention.md` confirmed marker、`passed` 结果、Windows 11 24H2 x64 环境、未运行本地构建/测试记录和 `not-produced-placeholder` artifact 状态；该输出只记录用户侧 Windows 手工确认，不替代 GitHub Actions Windows 矩阵。
- `release-ci-gate` 现在在 job 级启用 `actions: read`，通过 GitHub Actions workflow runs API 查询同 repository、同 commit、`main` 分支 completed CI run，并通过 workflow jobs API 校验 `CI summary` job 成功；release summary 输出被选中的 `ci_workflow_name`、`ci_run_id`、`ci_run_url`、`ci_head_sha`、`ci_checked_at` 等字段，activation/execution/API implementation 状态切换为 active，并被当前 Linux CLI artifact 发布路径复用。

### Added

- 新增 source-only native SOCKS5 CONNECT browser proof 诊断：`engine-native` 提供 `native_socks5_connect_browser_capture_proof_token` 和 `browser_capture_proof_token_from_connect_authority`，accept loop 在 MITM hook 处理 CONNECT target 后输出 `ENGINE_NATIVE_RUNTIME_HTTP_MITM_CONNECT_BROWSER_PROOF_OBSERVED_CODE`；Linux CLI 默认 proof token 生成规则改为 CONNECT endpoint + proxy URL。该增量让 captured `networkcore-linux start` 诊断日志可以作为 `traffic-proof --proof-log` 输入，但仍不解密 HTTPS、不写系统或浏览器代理状态。
- 新增 source-only browser capture native SOCKS5 proxy scheme：当前 `main` 源码支持 `networkcore-linux mitm browser-capture session-plan/launch/apply/verify/traffic-proof --proxy-scheme socks5`，在 `browser_capture` request/report 中输出 `proxy_scheme=socks5`，生成 `--proxy-server=socks5://127.0.0.1:7890` dedicated browser command、`SOCKS5 127.0.0.1:7890; DIRECT` PAC artifact、socks5 verify request 和 traffic-proof request，用于让显式授权 dedicated 浏览器会话走到 native SOCKS5 CONNECT MITM hook。该增量不在 `v0.1.0-alpha.8` artifact 中，不写系统代理、不安装浏览器 policy、system PAC、TUN、DNS、firewall 或 CA 状态，也不证明 HTTPS MITM 解密或 rewrite 应用。
- 新增 source-only browser capture proof session binding：`mitm browser-capture session-plan` 和 `launch --confirm` 现在可接收 `--proof-token`/`--proof-log`，在 report 中输出 `proof_target_url`、`networkcore_proof_token` 和 `traffic_proof_command`，并把 dedicated 浏览器启动命令的 target URL 替换为带 proof token 的 URL，便于后续 `traffic-proof` 从 operator-provided proof log 验证同一会话。该增量不写系统或浏览器代理状态，不证明 HTTPS MITM 或 rewrite 应用。
- 新增 native SOCKS5 CONNECT MITM plugin hook 源码增量：`engine-native` 提供 `NativeHttpMitmPluginHook`、`plan_socks5_connect_http_mitm`、`ENGINE_NATIVE_RUNTIME_HTTP_MITM_CONNECT_REJECT_APPLIED_CODE` 和 accept loop `Reject` 应用合同；Linux CLI 提供 `native_proxy_engine_service_with_builtin_mitm_plugin` 并在 `networkcore-linux start` 路径加载内置 `networkcore.adblock`。合同测试覆盖 plan 映射和 reject 先于 outbound 生效；验证仍只通过 GitHub Actions。
- 新增 source-only MITM rich mutation plan：`control-domain` 定义 `HttpMitmEvent`、`HttpMitmOutcome`、`HttpMitmAction`、`HttpHeaderMutation`、`HttpBodyMutation`、`HttpMitmScriptDispatch` 和 `MitmPluginService::handle_http_mitm_event`；`mitm-policy` 的 `AnixOpsMitmPluginService` 会保留 loaded plugin source，并把 `mitm_anixops v0.45.10-alpha` 的 URL reject/redirect、header/body rewrite 和 script dispatch 映射为 NetworkCore-owned `HttpMitmOutcome`。该增量只生成 policy plan，不接入 HTTP/TLS 数据面，不生成或安装 CA，不改写真实请求/响应，也不进入 `v0.1.0-alpha.8` artifact。
- 新增 source-only browser capture PAC/browser policy artifact apply/rollback gate：当前 `main` 源码支持 `networkcore-linux mitm browser-capture apply --confirm --pac-file <path> [--policy-file <path>] --snapshot <path>`，通过 `BrowserCapturePacFileStore` 写入 operator-provided NetworkCore PAC 文件、可选 Chromium/Chrome managed proxy policy artifact 和 rollback snapshot，并输出 `LinuxBrowserCapturePacRequest`、`LinuxBrowserCapturePacApplyOutcome`、`cli.linux.mitm.browser_capture.apply.ready`、`pac_file_path`、`pac_url`、`policy_file_path`、`policy_url` 和 `networkcore-created` snapshot；`rollback --snapshot <path>` 读取 NetworkCore snapshot 并删除对应 PAC/policy artifact，输出 `LinuxBrowserCapturePacRollbackOutcome` 和 `cli.linux.mitm.browser_capture.rollback.ready`。该增量不在 `v0.1.0-alpha.8` artifact 中，不安装系统 PAC，不安装 browser policy、系统代理、TUN、DNS、firewall 或 CA，也不证明 live browser traffic、HTTPS MITM 或 rewrite 应用。
- 新增 source-only browser capture traffic proof gate：当前 `main` 源码支持 `networkcore-linux mitm browser-capture traffic-proof --confirm [--target-url <url>] [--proof-token <token>] [--proof-log <path>]`，通过 `BrowserCaptureTrafficProofProbe` 检查 operator-provided proof log 中是否出现 token，并输出 `traffic_proof_report`、`proof-log-token`、proxy URL、target URL、proof target URL、proof token、proof log path 和 `networkcore.adblock` 插件元数据；该增量不在 `v0.1.0-alpha.8` artifact 中，不写系统代理、不安装浏览器 policy、PAC、TUN、DNS、firewall 或 CA 状态，也不证明 HTTPS MITM 解密或 rewrite 应用。
- 新增 browser capture target URL proxy route verify：`networkcore-linux mitm browser-capture verify --confirm --target-url <url>` 会通过 `BrowserCaptureEndpointProbe` 先连接计划代理 `http://127.0.0.1:7890`，再向目标 URL 的 host:port 发起 HTTP CONNECT 探测，成功时输出 `cli.linux.mitm.browser_capture.verify.target_reachable`、`probe=http-connect-target`、`target_url`、`target_reachable` verify report 和 JSON/text 字段；该增量只证明计划代理能打开目标通路，不证明 dedicated browser 真实流量、HTTPS MITM 解密或 rewrite 应用，也不写系统代理、不安装浏览器 policy、PAC、TUN、DNS、firewall 或 CA 状态。
- 新增 browser capture `--target-url <url>` dedicated profile 参数：`networkcore-linux mitm browser-capture session-plan <ss://url> --target-url <url>` 会把目标页面写入脱敏会话计划和 dedicated browser command，`networkcore-linux mitm browser-capture launch --confirm --target-url <url>` 会通过 `BrowserCaptureProcessRunner` 把目标页面作为浏览器参数打开，并在 `LinuxBrowserCaptureLaunchRequest`、`LinuxBrowserCaptureLaunchReport` 和 JSON/text 输出中记录 target URL；该增量不写系统代理、不安装浏览器 policy、PAC、TUN、DNS、firewall 或 CA 状态，也不证明 live browser traffic、HTTPS MITM 或 rewrite 应用。
- 新增 `networkcore-linux mitm browser-capture session-plan <ss://url>` 会话计划入口：Linux CLI 通过 `CoreSubscriptionService` 解析单条订阅链接，复用外部内核适配 crate 本地代理配置渲染合同，输出脱敏 URL 来源、选中节点、本地代理监听、`run-url <subscription-url>` 命令模板、dedicated 浏览器命令、`verify --confirm` 命令、`LinuxBrowserCaptureSessionPlanRequest`、`LinuxBrowserCaptureSessionPlanReport`、`browser_capture.session_plan` JSON 字段和 `networkcore.adblock` 插件元数据；该命令不下载或启动外部内核，不启动浏览器，不写 browser/system proxy、PAC、TUN、DNS、firewall 或 CA 状态，也不证明 live browser traffic 或 HTTPS MITM。
- 新增 `networkcore-linux mitm browser-capture plan/launch-plan/launch/apply/rollback/verify` manual launch-plan、dedicated-profile launch、本地代理端点 verify 与 blocked report 命令面：Linux CLI 输出 `browser_capture` 机器字段、`LinuxBrowserCaptureManualLaunch`、`LinuxBrowserCaptureLaunchReport`、`LinuxBrowserCaptureVerifyReport`、`BrowserCaptureAuthorization`、`BrowserCaptureRollbackSnapshot`、apply/rollback/verify report、`cli.linux.mitm.browser_capture.launch_plan.ready`、verify endpoint diagnostics 和 `cli.linux.mitm.browser_capture.*.blocked` 诊断；`launch-plan` 只输出手动 dedicated-profile 浏览器启动命令模板、计划代理 URL 和 `networkcore.adblock` 插件元数据，`apply --confirm` 只记录显式授权，`rollback --snapshot <path>` 只保留 snapshot 路径，全部不写入 browser/system proxy、PAC、TUN、DNS、firewall 或 CA 状态，也不启用 live browser capture。
- 新增 `networkcore-linux mitm browser-capture launch --confirm`：Linux CLI 通过注入的 `BrowserCaptureProcessRunner` 启动 dedicated browser profile，传入 `--user-data-dir` 和 `--proxy-server=http://127.0.0.1:7890`，并在 `browser_capture.launch_report` 输出 status、pid、profile、proxy、命令参数和 `networkcore.adblock` 插件元数据；缺少 `--confirm` 时返回 `cli.linux.mitm.browser_capture.launch.authorization_required` 且不调用 runner。该命令不写系统代理、不安装浏览器 policy、PAC、TUN、DNS、firewall 或 CA 状态，不验证 live MITM，也不应用 rewrite plan 到真实流量。
- 新增 `networkcore-linux mitm browser-capture verify --confirm` 本地代理端点探针：Linux CLI 通过注入的 `BrowserCaptureEndpointProbe` 对计划代理 `http://127.0.0.1:7890` 做 TCP connect timeout 探测，并在 `browser_capture.verify_report` 输出 status、verified、proxy URL、probe 类型和 `networkcore.adblock` 插件元数据；缺少 `--confirm` 时返回 `cli.linux.mitm.browser_capture.verify.authorization_required` 且不调用 probe，端点不可达时返回 `cli.linux.mitm.browser_capture.verify.proxy_unreachable`。该命令不证明浏览器真实流量捕获、HTTPS MITM 或 rewrite 应用，也不写系统或浏览器状态。
- 新增 Linux MITM Browser Capture Source Contract：固定 `mitm-browser-capture-source-contract-status=active`、当前 `MITM_BROWSER_CAPTURE_GATE=plan-only/mutation-blocked`、`BrowserCaptureEndpointProbe`、`BrowserCaptureAuthorization`、`BrowserCaptureRollbackSnapshot`、apply/rollback/verify 命令面、显式授权、snapshot、rollback、诊断 code 和 CI governance；当前源码只提供 dedicated-profile launch、本地代理端点 verify 和 blocked report，不写入 browser/system proxy、PAC、TUN、DNS、firewall 或 CA 状态，也不启用 live browser capture。
- 新增 `networkcore-linux mitm browser-plan` 入口：Linux CLI 在现有 `mitm_status` JSON 下输出 `browser_plan` 机器字段、默认显式代理计划 `127.0.0.1:7890`、计划步骤、blocked operations、`mutation_ready=false`、`cli.linux.mitm.browser_plan.ready` 和 `cli.linux.mitm.browser_capture_mutation.blocked` 诊断；`MITM_BROWSER_CAPTURE_GATE` 当前为 plan-only，仍不写入浏览器策略、系统代理、PAC、TUN、DNS 或 firewall 状态，也不验证 live browser capture 或执行回滚。
- 新增 Linux artifact release-state consistency CI/release gate，防止文档或 workflow 回退到 license/NOTICE pending placeholder 描述，并要求 release readiness 读取同一 confirmed release path marker。
- 新增 `networkcore-linux mitm certificate-plan` 入口：Linux CLI 在现有 `mitm_status` JSON 下输出 `certificate_plan` 机器字段、当前证书状态、计划步骤、blocked operations、`mutation_ready=false`、`cli.linux.mitm.certificate_plan.ready` 和 `cli.linux.mitm.certificate_mutation.blocked` 诊断；`MITM_CERTIFICATE_LIFECYCLE_GATE` 当前为 plan-only，仍不生成私钥/CA、不安装或信任证书、不撤销或回滚 trust store。
- 新增 `networkcore-linux mitm status` 和 `networkcore-linux mitm diagnostics` 最小 CLI 入口：Linux CLI 通过 `mitm-policy` 加载内置 `networkcore.adblock` policy，输出 `mitm_status` JSON 字段、`MITM_CLI_COMMAND_GATE`/`MITM_CERTIFICATE_LIFECYCLE_GATE`/`MITM_HTTP_TLS_DATA_PLANE_GATE` gate 状态和 browser hijack deferred 诊断；该条目已由后续 `certificate-plan` 与 `browser-plan` 增量扩展，当前 marker 为 `mitm-cli-command-gate-status=partial-active`，真实 CA lifecycle、browser capture mutation 和 HTTP/TLS mutation 仍未启用。
- 新增 Third-Party Plugin Onboarding Process，并把它纳入 CI governance：后续第三方 plugin、plugin parser、script runtime 或兼容核心必须先有 source contract、pinned source、license/NOTICE gate、permission gate、safe wrapper gate、CI governance gate 和 upgrade procedure；现有 `networkcore.adblock` source contract 已挂接该流程。
- 新增 `mitm-policy` safe wrapper 和 NetworkCore MITM plugin adapter：`mitm_anixops` 子模块固定到 `v0.45.10-alpha` (`a3ee0fca6376ddccc333bdfe06ac5b5e75ed23e0`)，`mitm-anixops-sys` 扩展 config/rule diagnostic/MITM/URL rewrite/rewrite plan/header/body chain/script/JQ guard FFI，`mitm-policy` 提供 `AnixOpsMitmPolicyEngine`、`AnixOpsMitmPluginService`、manifest/permission gate、内置 `networkcore.adblock` alpha 去广告插件包、0.45.10 rewrite plan/header/body/script 合同测试和 `mitm.policy.http_event.mutation_deferred` 诊断；该条目后续已由 source-only `HttpMitmOutcome` rich plan 扩展，真实 HTTP/TLS request/response mutation 仍等待数据面应用。
- 新增 `networkcore-linux run-url <ss://url>` 最小可用代理闭环：CLI 通过 `CoreSubscriptionService` 解析单条 Shadowsocks URL、明文 `ss://` 链接列表或 base64 链接列表，归一化为 `NodeCatalog`，由外部内核适配 crate 渲染本地 `mixed` inbound + Shadowsocks outbound JSON，写入 engine runtime cache，并以前台外部内核的前台运行命令 启动默认 `127.0.0.1:7890` 本地代理；JSON 输出新增外部内核运行信息字段，文本输出显示 node、local proxy、config 和 process exit code。
- `control-domain::NodeDescriptor` 新增通用 `metadata`，并固定 `NODE_METADATA_SHADOWSOCKS_METHOD`、`NODE_METADATA_SHADOWSOCKS_PASSWORD` 和 `NODE_METADATA_SOURCE_FORMAT`，作为多订阅格式进入统一模型后的协议参数承载边界。
- 新增 Subscription URL To External Core Run source contract，固定多客户端/多订阅格式路线：各种订阅输入先进入 `SubscriptionService`/`NodeCatalog`，再由 engine adapter 生成执行内核配置，平台客户端不直接维护各格式解析器。
- 新增外部内核适配 crate public engine adapter source contract 和源码 crate，覆盖外部内核 descriptor identity、官方 GitHub latest release metadata 解析、host asset selection、runtime cache layout、`sha256:` digest 校验、`.tar.gz` 中只提取外部内核 executable、Unix `0755` 权限和稳定下载诊断；当前仍不 bundle 第三方 binary，managed daemon/status/logs/reload 仍不在本增量内。
- `networkcore-linux` 新增 `help`/`--help` 命令表，以及安装外部内核的命令及其别名；安装命令通过注入的外部内核发布包安装器 自动下载 latest 外部内核，文本输出展示版本、资产、archive、executable 和 downloaded 状态，JSON 输出新增外部内核安装状态的机器字段。
- 新增 ADR 0002 Public Engine Adapter First，定义 NetworkCore 控制层、执行内核 adapter 层、公有执行内核层的三层维护框架，固定外部内核为首个 public engine adapter 目标，要求 operator-provided binary path 优先于捆绑第三方二进制，并明确私有协议实现 deferred。
- 新增 alpha Windows 手工 smoke 测试清单和 marker，固定 `v0.1.0-alpha.1`、release run head SHA、same-commit CI run、release run、placeholder artifact status 的记录方式和 marker update contract；该 marker 不替代 GitHub Actions Windows 矩阵，完成后需要独立更新 confirmed 字段并重新触发 CI/release workflow。
- 新增 P3 `control-runtime` subscription catalog runtime gate 源码合同，提供 `prepare_runtime_request_with_subscription_catalogs`、`start_runtime_with_subscription_catalogs` 和 `reload_runtime_with_subscription_catalogs`，只接受调用方显式传入的 `SubscriptionSource`，把 inline `NodeCatalog.nodes` 编排进 `RuntimeConfigRequest.nodes`，用 `runtime.subscription.node_id_duplicate` 拒绝与 `ConfigSnapshot.nodes`、已有 `RuntimeConfigRequest.nodes` 或其他 catalog nodes 重复的 id，用 `runtime.subscription.rules_deferred` 保持 subscription rules deferred，并继续阻止远程/文件订阅、系统 DNS/TUN mutation、daemon/control socket、release artifact 和本地验证；CI governance 现在静态检查源码 API、诊断 code 和 runtime 合同测试 anchors。
- 新增 iOS `Package.swift` manifest-only activation validation contract，固定未来独立提交引入 `apps/ios/Package.swift` 前的 manifest-only source scan、target list verification、no Swift source before source gate、`macos-26` Swift package validation hook、Xcode project blocked、upload workflow enabled marker blocked、release/upload blocked 和 `ios-package-swift-manifest-only-*` release summary 字段；CI/release governance 现在静态检查该合同和三处 blocked 输出，仍不引入真实 `Package.swift`、Swift source、Swift/Xcode project、Network Extension target、archive/export、签名、TestFlight/App Store upload、App Review submission 或 iOS release asset。
- 新增 P3 Subscription Catalog Runtime Orchestration Design，定义 `CoreSubscriptionService` 产出的 `NodeCatalog` 如何进入 `RuntimeConfigRequest.nodes`，如何与 `ConfigSnapshot.nodes` 和其他 catalog nodes 做重复 id 拒绝，如何保持 `NodeCatalog.rules` deferred，并固定 no remote/file subscription、no system DNS/TUN mutation、no daemon/control socket 和 no release artifact 边界；CI governance 现在静态检查该设计的 runtime/catalog/diagnostic anchors。
- 新增 `config-core::CoreSubscriptionService` 最小 inline subscription parser，实现 `SubscriptionService`，只接受显式 `inline:` source，把最小 subscription TOML `nodes`/`routes` 子集解析为 `SubscriptionDocument` 并归一化为 `NodeCatalog`；远程订阅拉取、文件订阅读取、认证、secret、重复 id 和 listener/node 图校验仍不进入 P2。`control-domain` 与 `config-core` 合同测试覆盖 subscription port、inline fetch、subscription parse、unsupported location 和 secret 不泄露，CI governance 现在静态检查该 P2 完成证据。
- 新增 iOS `Package.swift` source ownership activation preflight contract，固定未来 `apps/ios/Package.swift` 引入前的 target ownership、source directory guard、no Swift source until package gate、`macos-26` Swift package validation hook、Xcode project blocked、upload workflow enabled marker blocked 和 release/upload blocked 输出；CI governance 与 release workflow 现在检查并输出 `ios-package-swift-ownership-*` blocked placeholder 字段，仍不引入真实 `Package.swift`、Swift source、Swift/Xcode project、Network Extension target、archive/export、签名、TestFlight/App Store upload、App Review submission 或 iOS release asset。
- 新增 `apps/ios/README.md` source tree governance placeholder，固定未来 iOS Swift package ownership、source directory guard、`macos-26` source scan hook、no `Package.swift`/no Swift source/no Xcode project boundary 和 upload workflow enabled marker blocked 状态；release workflow 现在把 source tree preflight root status 输出为 `readme-placeholder` 并新增 `ios-source-tree-preflight-readme-placeholder=present`，仍不引入 Swift/Xcode source、archive/export、签名、TestFlight/App Store upload、App Review submission 或 iOS release asset。
- 新增 iOS Swift/Xcode source tree activation preflight contract，定义未来真实 `apps/ios` source tree、`Package.swift`、Xcode project、Network Extension target、`PrivacyInfo.xcprivacy`、entitlement/provisioning、`macos-26` source scan 和 upload workflow enabled marker 的前置门禁；`ios-upload-readiness`、release placeholder 与 release summary 现在输出 `ios-source-tree-preflight-*` blocked placeholder 字段，并继续阻止 Swift/Xcode source、archive/export、签名、TestFlight/App Store upload、App Review submission 或 iOS release asset 进入当前阶段。
- 新增 iOS upload workflow activation validation contract，定义 `ios-upload-readiness` blocked placeholder、release workflow placeholder/summary 字段、`ios-upload-workflow` manual marker 读取、protected environment/manual approval blocked 状态、App Store Connect API secret status `not-read-blocked`、archive/export/upload/submission/release asset blocked 输出和 GitHub Actions 静态门禁；release workflow 现在输出 iOS upload activation safe summary，仍不引入 Swift/Xcode project、`PrivacyInfo.xcprivacy`、ExportOptions.plist、`.ipa`、`.xcarchive`、`.xcresult`、dSYM bundle、真实签名、TestFlight upload、App Store upload、App Review submission 或 iOS release asset。
- 新增 iOS TestFlight/App Store Connect upload workflow source contract，定义后续 archive/export、App Store Connect API、TestFlight group、manual approval、protected environment、build processing status、App Review submission gate、GitHub Actions `macos-26` 验证入口和 `docs/manual-intervention.md` marker；CI governance 现在静态检查该合同、pending/blocked marker 和 archive/export artifact 禁止项，仍不引入 ExportOptions.plist、`.ipa`、`.xcarchive`、`.xcresult`、dSYM bundle、真实签名、TestFlight upload、App Store upload、App Review submission 或 iOS release asset。
- 新增 iOS App Review manual confirmation source contract，定义 App Privacy answers、privacy policy URL、App Review Notes、demo account、demo mode、review attachment、VPN compliance marker、TestFlight group、App Store Connect app record、export compliance、beta app review、App Review submission 和 `docs/manual-intervention.md` 机器可读 marker；CI governance 现在静态检查该合同和 pending/blocked marker，仍不引入 `PrivacyInfo.xcprivacy`、Swift/Xcode project、Network Extension target、真实签名、TestFlight upload、App Store upload 或 iOS release asset。
- 新增 iOS Privacy Manifest source contract，定义后续 `PrivacyInfo.xcprivacy` 文件位置、`NSPrivacyCollectedDataTypes`、`NSPrivacyAccessedAPITypes`、Required Reason API、App Privacy answer source、third-party SDK privacy manifest、SDK signature 和 GitHub Actions `macos-26` 静态验证入口；CI governance 现在静态检查该合同，仍不引入 `PrivacyInfo.xcprivacy`、Swift/Xcode project、Network Extension target、真实签名、TestFlight upload、App Store upload 或 iOS release asset。
- 新增 iOS App Review/privacy release readiness design，定义后续 Privacy Manifest、`PrivacyInfo.xcprivacy`、App Privacy disclosure、privacy policy、App Review Notes、VPN compliance、demo account、review attachment、TestFlight/App Store Connect manual intervention 和 GitHub Actions `macos-26` 静态门禁；CI governance 现在静态检查该设计，并继续阻止 `PrivacyInfo.xcprivacy`、Swift/Xcode project、Network Extension target、真实签名、TestFlight upload、App Store upload 或 iOS release asset 进入当前阶段。
- 新增 iOS entitlement/provisioning source contract，定义后续 `.entitlements`、App ID、Network Extension capability、Provisioning Profile、GitHub Secrets、signing asset redaction、`IosNetworkExtensionEntitlementState` 诊断映射和 GitHub Actions `macos-26` 上的 `swift build`/`swift test`/`xcodebuild` 验证入口；CI governance 现在静态检查该合同，仍不引入 Swift/Xcode project、Network Extension target、Provisioning Profile、签名、TestFlight 上传或 iOS release asset。
- 新增 iOS MITM certificate lifecycle design，定义后续 CA generation、installation prompt、user trust confirmation、`fingerprint_sha256` 校验、expiration/revocation 检测、`CertificateTrustState` mapping、`IosMitmCertificateProbe`/`MitmCertificateStatus` 映射和 GitHub Actions `macos-26` 上的 `swift test`/`xcodebuild` 验证入口；CI governance 现在静态检查该设计，仍不引入 Swift/Xcode project、Network Extension target、configuration profile、CA certificate、private key、entitlement、签名、TestFlight 上传或 iOS release asset。
- 新增 iOS embedded runtime FFI boundary design，定义后续 Rust `staticlib`/XCFramework、`networkcore_ios_*` C ABI symbol、ABI/schema version negotiation、owned string/buffer、opaque runtime handle、panic boundary、error mapping、`IosEmbeddedRuntimeProbe` 映射和 GitHub Actions `macos-26` 上的 `cargo build`/`swift build`/`swift test`/`xcodebuild` 验证入口；CI governance 现在静态检查该设计，仍不引入 Rust FFI crate、Swift/Xcode project、Network Extension target、entitlement、签名、TestFlight 上传或 iOS release asset。
- 新增 iOS Swift/Xcode bridge source contract，定义后续 `Package.swift`、`NetworkCorePacketTunnel`、`PacketTunnelProvider.swift`、`IosPlatformSnapshotDTO`、FFI/DTO handoff、GitHub Actions `macos-26` 上的 `swift build`/`swift test`/`xcodebuild` 验证入口和 signing/provisioning secret 禁止提交规则；CI governance 现在静态检查该合同，仍不引入 Swift/Xcode project、Network Extension target、entitlement、签名、TestFlight 上传或 iOS release asset。
- 新增 iOS Swift/Network Extension bridge design，定义后续 Apple SDK 层如何采集 `NEPacketTunnelProvider`、`NETunnelProviderManager`、App Group、Keychain、embedded runtime 和 MITM 证书状态事实，去敏后映射为 `IosPlatformSnapshot`、`IosNetworkExtensionProbe`、`IosSharedStorageProbe`、`IosEmbeddedRuntimeProbe`、`IosMitmCertificateProbe` 与稳定 `platform.ios.*` diagnostics；CI governance 现在静态检查该设计，仍不引入 Swift/Xcode project、Network Extension target、entitlement、签名、TestFlight 上传或 iOS release asset。
- 新增最小 `platform-ios` crate，提供纯 Rust `StaticIosPlatformCapabilityService`、`IosPlatformSnapshot`、Network Extension/VPN/embedded runtime/MITM certificate/shared storage probe、稳定 `platform.ios.*` diagnostic code 和合同测试；CI governance 现在检查 crate README、workspace 成员、核心源码类型和 iOS 合同测试，仍不引入 Swift/Xcode project、Network Extension target、签名、TestFlight 上传或 iOS release asset。
- 新增 iOS platform adapter source contract，定义 `platform-ios` crate 的纯 Rust source layout、`StaticIosPlatformCapabilityService`/`IosPlatformSnapshot` 规划、`PlatformCapabilityService`/`PlatformCapabilityStatus` 映射、Network Extension entitlement 和 VPN authorization 诊断、MITM 证书状态读取边界、remote script 禁用策略、`macos-26` GitHub Actions 验证入口和 iOS release 阻断条件；CI governance 现在静态检查该合同，仍不引入 Swift/Xcode project、签名或 iOS release asset。
- 新增 iOS Network Extension design，定义 `NEPacketTunnelProvider`/`NETunnelProviderManager` 拓扑、配置下发、App Group/Keychain secret 边界、`PlatformCapabilityService`/`MitmCertificateStatus` 映射、MITM 证书信任、远程脚本禁用、App Review 风险和 `macos-26` GitHub Actions 验证入口；CI governance 现在静态检查该设计，仍不引入 Swift/Xcode project、iOS 签名、TestFlight 上传或 release asset。
- 新增 `mitm-anixops-sys` crate 和 `third_party/mitm_anixops` submodule，Rust CI 现在在 Linux/macOS/Windows Rust build/test 矩阵中编译 vendored `mitm_anixops` C core，并通过 `linked_c_core_reports_pinned_version` 测试调用 `anixops_version()` 验证 NetworkCore 已链接该 C ABI；Windows Rust CI 切换到 GNU target 并安装 MSYS2 MINGW64 `libsystre` 以满足 POSIX regex 依赖。
- 新增 `mitm_anixops` adapter 设计，定义该 C ABI core 在 NetworkCore 中的接入边界、`mitm-anixops-sys`/`mitm-policy` crate 规划、`MitmPluginService` adapter 阶段、真实 rewrite 前的领域 plan 门槛、`engine-native` HTTP/TLS 数据面门槛和 Linux/macOS/Windows/iOS platform adapter 责任，明确在 CI/CD 证明前不得宣称完整全平台 MITM 可用。
- 新增 Release CI gate API implementation plan，定义 `release-ci-gate` 启用 `actions: read` 后的 workflow runs API endpoint、workflow jobs API endpoint、same-sha/main/success run 选择规则、`CI summary` job 校验、输出字段和失败回滚边界；该计划现在由 active API read 实现消费，继续不定义 `package-linux` 或上传 Linux release asset。
- 新增 Release CI gate execution validation contract，定义 release workflow 必须自动读取同 repository、同 commit、`main` 成功 CI run 的 API 字段、`actions: read` 权限、CI summary 成功校验、manual input blocked 和失败边界；`release-ci-gate`、`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 execution active status、required permission、queried API status、same-release-sha、required fields、CI summary success、`package-linux` not-defined 和 release asset blocked 字段，继续不定义 `package-linux` 或上传 Linux release asset。
- 新增 Linux package publish eligibility execution validation contract，定义未来 release notes/rollback execution 完成后必须聚合全部 required gates、校验 `package_publish_eligibility_status=eligible` 前的 required fields、拒绝 missing/unknown/blocked gates 和 publish without eligible；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 publish eligibility execution blocked status、required job、upstream job、required gates、eligible status field、publish blocking、release asset blocked 和 next action，继续不定义 `publish-eligibility-gate`、`publish-github-release` 或上传 Linux release asset。
- 新增 Linux package release notes/rollback execution validation contract，定义未来 attestation/provenance 完成后必须校验 release notes required fields、rollback required fields、withdrawal-not-overwrite、new-version-tag-required、缺失 rollback summary 阻断和 publish without release notes/rollback 阻断；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 release notes/rollback execution blocked status、required job、upstream attestation job/status、release notes/rollback fields、withdrawal/replacement policy、publish blocking 和 next action，继续不定义 `post-release-summary`、不创建 GitHub Release 或上传 Linux release asset。
- 新增 Linux package artifact attestation execution validation contract，定义未来 `attest-linux` job 必须从同一 release run workflow artifact bundle 对 archive、archive checksum、manifest 和 manifest checksum 四个 explicit subject files 生成 GitHub artifact attestation/provenance，固定 `actions/attest`、required permissions、blocked action/status、旧 run/外部 artifact 拒绝和 release asset upload blocked 边界；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 artifact attestation execution blocked status、download source、bundle name、subjects、permissions、attestation/provenance status 和 next action，继续不定义 `attest-linux`、不启用 attestation permissions 或上传 Linux release asset。
- 新增 Linux package workflow artifact bundle upload validation contract，定义未来 `package-linux` job 在 manifest checksum sidecar 完成后必须校验 `dist/linux/${target}/artifacts` 中 archive、archive checksum、manifest 和 manifest checksum 四文件集合，固定同一 release run workflow artifact bundle 名称、retention days、`actions/upload-artifact` blocked 状态和 release asset upload blocked 边界；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 workflow artifact bundle upload blocked status、source dir、bundle name、required files、same-run requirement、upload action 和 next action，继续不定义 `package-linux`、不上传 workflow artifact 或 Linux release asset。
- 新增 Linux package artifact manifest checksum validation contract，定义未来 `package-linux` job 在 manifest JSON 稳定写入后必须使用 `sha256sum` 计算 `networkcore-linux-${version}-${target}.manifest.json.sha256`、写入 two-space manifest checksum record、校验 manifest checksum sidecar 路径和格式，并继续阻断 workflow artifact/release asset upload；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 manifest checksum blocked status、algorithm、manifest/checksum name/path、record format 和 next action，继续不定义 `package-linux`、不生成 manifest checksum 文件或上传 Linux release asset。
- 新增 Linux package artifact manifest generation validation contract，定义未来 `package-linux` job 在 archive checksum sidecar 写入后生成 `networkcore-linux-${version}-${target}.manifest.json` 前必须满足的 schema version、artifact kind、manifest name/path、必需 JSON 字段、archive/checksum 交叉引用、失败条件和 manifest checksum/upload blocked 边界；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 manifest generation blocked status、schema/package fields、manifest/archive/checksum name/path、required fields、cross-check fields 和 next action，继续不定义 `package-linux`、不写 manifest 或上传 Linux release asset。
- 新增 Linux package artifact checksum execution validation contract，定义未来 `package-linux` job 在 archive 创建后必须使用 `sha256sum` 计算 `networkcore-linux-${version}-${target}.tar.gz.sha256`、写入 two-space checksum record、校验 checksum 值格式和 checksum sidecar 路径，并继续阻断 manifest/upload；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 checksum execution blocked status、algorithm、archive/checksum name/path、record format 和 next action，继续不定义 `package-linux`、不生成 checksum 文件或上传 Linux release asset。
- 新增 Linux package artifact archive creation validation contract，定义未来 `package-linux` job 在 staging file 校验通过后创建 `networkcore-linux-${version}-${target}.tar.gz` 前必须满足的 archive name/path、`tar.gz` 格式、单顶层目录、required files、失败条件和 checksum/manifest/upload blocked 边界；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 archive creation blocked status、output dir、top-level dir、archive name/path、required files 和 next action，继续不定义 `package-linux`、不创建 archive 或上传 Linux release asset。
- 新增 Linux package artifact staging file validation contract，定义未来 `package-linux` job 在 build output 通过后复制 `bin/networkcore-linux`、`INSTALL.md`、`LICENSE`/可选 `NOTICE` 和 `CHANGELOG.md` 进入 staging 目录前必须满足的来源、目标路径、binary `0755` 权限、失败条件和 archive/upload blocked 边界；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 staging file blocked status、binary source/destination/permission、install doc、license/changelog source 和 next action，继续不定义 `package-linux`、不创建 archive 或上传 Linux release asset。
- 新增 Linux package artifact build command validation contract，定义未来 `package-linux` job 在 preflight 通过后必须使用的 target 安装策略、`cargo build --locked --release --package networkcore-linux --bin networkcore-linux --target x86_64-unknown-linux-gnu` 命令、binary path 校验和 upload blocked 边界；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 build command blocked status、target install blocked、cargo args、binary path 和 next action，继续不定义 `package-linux` 或上传 Linux release asset。
- 新增 Linux package artifact job preflight validation contract，定义未来 `package-linux` job 在真实加入 release workflow 前必须满足的 `needs`、license/NOTICE confirmed、release CI gate active、checkout SHA、Rust toolchain、build output、staging root 和 upload blocked 前置顺序；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 preflight blocked status、required job、required needs、checkout/toolchain/build/staging blocked 和 next action，继续不定义 `package-linux` 或上传 Linux release asset。
- 新增 Linux package release CI gate activation validation contract，定义 `release-ci-gate` 从 placeholder 切换到自动读取同 commit 成功 CI 前必须具备的 `actions-read` 权限、GitHub Actions runs API 查询字段、same-release-sha 校验和失败条件；`release-ci-gate`、`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 activation active status、required permission、queried API status、package-linux not-defined 和 artifact blocked 字段，继续不定义 `package-linux` 或上传 Linux release asset。
- 新增 Linux package license/NOTICE transition validation contract，定义首个 Linux artifact 从 pending 切换到 confirmed 时必须使用的独立人工确认提交字段、`LICENSE`/可选 `NOTICE` 文件存在性检查、artifact files 清单、release workflow future confirmed marker 校验和当前 blocked-pending 状态；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 transition blocked status、required commit、future confirmed marker、license file check 和 next action，继续不定义 `package-linux` 或上传 Linux release asset。
- 新增 Linux package publish eligibility aggregate contract，汇总首个 Linux artifact 的 license/NOTICE、同 commit CI、runner/toolchain、archive/checksum/manifest、publish/upload、signing/attestation、release notes/rollback eligible/blocked 状态；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出 aggregate blocked status、blocking reason、required gates 和 next action，继续不定义 `package-linux`、`publish-github-release`、`post-release-summary` 或上传 Linux release asset。
- 新增 Linux package release notes/rollback policy binding contract，定义首个 Linux artifact 的 release notes required fields、manual-extract rollback policy、withdrawal-not-overwrite、new-version-tag replacement policy、blocked status 和 publish without rollback 阻断；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出该合同字段，继续不定义 `package-linux`、`publish-github-release`、`post-release-summary` 或上传 Linux release asset。
- 新增 Linux package signing/attestation policy binding contract，定义首个 Linux artifact 的 `unsigned-no-detached-signature` 签名策略、GitHub artifact attestation/provenance required 策略、attestation subjects、provenance reference、blocked status 和 publish without attestation 阻断；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出该合同字段，继续不定义 `package-linux`、`attest-linux`、`sign-linux`、`publish-github-release` 或上传 Linux release asset。
- 新增 Linux package publish/upload boundary contract，定义真实 `package-linux` 前必须遵守的 workflow artifact bundle 名称、upload source dir、required files、retention days、publish job/download source、release asset set、禁止覆盖策略和 blocked status；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出该合同字段，继续不定义 `package-linux`、`publish-github-release` 或上传 Linux release asset。
- 新增 Linux package checksum/manifest checksum contract，定义真实 `package-linux` 前必须使用的 `networkcore-linux-${version}-${target}.tar.gz.sha256`、`networkcore-linux-${version}-${target}.manifest.json`、`networkcore-linux-${version}-${target}.manifest.json.sha256` sidecar 文件命名与路径、`sha256` 计算顺序、checksum record 格式和 manifest 交叉校验字段；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出该合同字段，继续不定义 `package-linux` 或生成 Linux release asset。
- 新增 Linux package archive staging contract，定义真实 `package-linux` 前必须声明的 `dist/linux/${target}` dist dir、staging root、`networkcore-linux-${version}-${target}` 顶层目录、archive output/path、`bin/networkcore-linux` binary archive path、`INSTALL.md` 文档、license/NOTICE confirmed 来源和 `CHANGELOG.md` 文件来源；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出该 archive staging 合同字段，继续不定义 `package-linux` 或生成 Linux release asset。
- 新增 Linux package runner/toolchain/target contract，定义真实 `package-linux` 前必须声明的 `ubuntu-latest` GitHub-hosted runner、Rust `stable`/`minimal` toolchain、`x86_64-unknown-linux-gnu` target triple、`apps/linux-cli` crate、`networkcore-linux` binary、`tar.gz` package format、manual-extract install model 和 no system mutation policy；`linux-artifact-readiness`、release placeholder 与 release summary 现在输出该平台输入合同字段，继续不定义 `package-linux` 或生成 Linux release asset。
- 新增 Release CI success source contract，定义真实 `package-linux` 或其他 artifact job 前必须从 GitHub Actions 读取的同 repository、同 commit、`main` 分支、`completed`/`success` CI run/source 字段；`release-ci-gate` 现在 checkout 仓库、检查该合同，并在 placeholder summary 与 release summary 中输出 `ci_workflow_name`、`ci_workflow_file`、`ci_run_id`、`ci_run_attempt`、`ci_run_url`、`ci_run_status`、`ci_run_conclusion`、`ci_head_sha`、`ci_head_branch`、`ci_event`、`ci_repository` 和 `ci_checked_at` required fields，继续不定义 `package-linux` 或生成 Linux release asset。
- 在 release placeholder summary 中补充 Linux artifact license/NOTICE source contract 状态；`release-placeholder` 现在 checkout 仓库并读取 `docs/manual-intervention.md` 中的 `linux-artifact-license-notice-status=pending`、source contract、`package-linux=blocked` 和 release asset blocked marker，GitHub Step Summary 会输出 source contract、source of truth、pending 状态和 blocked 状态，CI governance 与 `linux-artifact-readiness` 静态检查该 placeholder summary 标识，继续不定义 `package-linux` 或生成 Linux release asset。
- 新增 Linux artifact license/NOTICE confirmation source contract，定义 `docs/manual-intervention.md` 中 pending/confirmed 机器字段、当前 `linux-artifact-license-notice-status=pending` marker、confirmed 后的最小人工确认字段、release readiness 读取边界和 manifest 映射要求；CI governance 与 `linux-artifact-readiness` 现在检查该合同和 pending marker，继续拒绝在 license/NOTICE 与 artifact 门禁完成前定义 `package-linux` 或生成 Linux release asset。
- 在 release placeholder summary 中补充 Linux artifact manifest output contract 摘要；`release-placeholder` 和 `release-summary` 现在显式列出 `artifact_manifest_name`、`artifact_manifest_path`、`artifact_manifest_checksum_file` 和 `artifact_manifest_checksum_value`，CI governance 与 `linux-artifact-readiness` 静态检查该 summary 标识，继续拒绝在 license/NOTICE 与 artifact 门禁完成前定义 `package-linux` 或生成 Linux release asset。
- 新增 Linux package artifact manifest 设计，定义未来 `package-linux` 必须输出 sidecar `networkcore-linux-${version}-${target}.manifest.json`、manifest checksum、archive/checksum/manifest job outputs、JSON schema version、target/version/commit/CI/release metadata、安装模型、system mutation policy、signing/attestation/provenance 状态、回滚字段和文件清单边界；CI governance 与 `linux-artifact-readiness` 现在检查该设计存在和关键 manifest 输出字段，但继续拒绝在 license/NOTICE 与 artifact 门禁完成前定义 `package-linux` 或生成 Linux release asset。
- 在 release workflow 的 `linux-artifact-readiness` gate 中纳入 `networkcore-linux start` foreground stop/release 合同检查；placeholder release 现在静态检查 CLI source cleanup 函数、当前进程内 `stop_runtime` 调用、`cli.linux.start.runtime_stop_failed`、native `engine.native.runtime.accept_loop_stopped`/`engine.native.runtime.released` 诊断和对应合同测试，并显式拒绝在 license/NOTICE 与 artifact 门禁完成前定义 `package-linux` job 或生成 Linux release asset。
- 为 `networkcore-linux start` 前台 interruption 后的 runtime stop/release 诊断聚合补充显式合同；foreground host 返回 `Interrupted` 后会通过当前进程内 `RuntimeOrchestrator::stop_runtime` 停止已启动的 native runtime，聚合 `engine.native.runtime.accept_loop_stopped` 与 `engine.native.runtime.released` 释放诊断，stop 失败时追加稳定 `cli.linux.start.runtime_stop_failed` 诊断，并继续保持 `stop` 命令和后台 `status` 无 daemon/control socket 边界；合同测试覆盖真实 native accept loop 释放、端口可复用和 stop 失败映射。
- 为 `networkcore-linux start` 的 current-process foreground lifecycle 接入真实 Unix OS signal source；默认 `CurrentProcessForegroundLifecycleHost::new()` 在 Unix 上监听 `SIGINT`/`SIGTERM`，将收到的 OS signal 映射为 `cli.linux.start.signal_received` source 诊断、既有 `cli.linux.start.lifecycle_interrupted` warning 和 130 退出码，非 Unix 构建继续保留 parking fallback，并继续保持无 daemon/control socket 边界；合同测试覆盖 SIGINT/SIGTERM 到稳定 interruption 诊断的纯映射。
- 为 `networkcore-linux start` 前台 lifecycle host 新增 signal/interruption 处理源码合同；`CurrentProcessForegroundLifecycleHost` 现在可注入 `ForegroundLifecycleInterruptionSource`，将 interruption 映射为 `cli.linux.start.lifecycle_interrupted` warning 诊断和 130 退出码，并保留 current-process 前台持有的无 daemon/control socket 边界；合同测试覆盖 interruption source 诊断聚合、`cli.linux.start.foreground_only` 保留和 `Interrupted` exit code。
- 将 `networkcore-linux start` binary 接入 `NativeProxyEngineService` 与前台 lifecycle host；二进制入口现在组合 `CoreConfigurationService`、只读 Linux platform service、原生 engine service 和 current-process lifecycle host，`start` 可从有效 listener/node 配置启动当前进程内 loopback TCP accept loop 并进入前台持有路径；合同测试覆盖 `engine.native.start.running`、`engine.native.runtime.foreground_handoff_ready`、`engine.native.runtime.accept_loop_ready` 与 `cli.linux.start.foreground_only` 诊断聚合，`stop` 和后台 `status` 继续保持无 daemon/control socket 边界。
- 在 `engine-native` 中新增 service-owned runtime state 与 foreground lifecycle handoff 源码合同；`NativeProxyEngineService` 现在持有当前进程内的 `NativeRuntimeHandle`，`start` 会从有效配置启动 loopback TCP accept loop 并返回 `engine.native.start.running`、`engine.native.runtime.foreground_handoff_ready` 和 `engine.native.runtime.accept_loop_ready`，重复 `start` 在 runtime 运行中保持幂等，`status`/`events`/`stop` 可观察和释放 runtime，停止路径记录 `engine.native.runtime.accept_loop_stopped` 与 `engine.native.runtime.released`；`networkcore-linux start` binary 继续保持未接线。
- 在 `engine-native` 中新增 service start readiness gate 诊断合同；该增量当时让 `assess_native_proxy_engine_start_readiness` 先复用结构化配置校验，再确认有效配置可生成 native runtime assembly plan 并记录 `engine.native.start.runtime_assembly_ready`，随后用 `engine.native.start.service_runtime_owner_missing` 明确阻断 `NativeProxyEngineService::start` 返回 `Running`，因为 service-owned runtime state 与 foreground lifecycle handoff 尚未接线；`networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT accept loop client success response 与 data relay 接线诊断合同；上游 CONNECT response accepted 后，accept loop 现在记录 relay/data relay/client success response/write plan ready 诊断，写入 client success response frame，随后对有限 TCP stream 执行 client-to-outbound 与 outbound-to-client relay 并记录 `engine.native.runtime.socks5_outbound_connect_data_relay_completed` 或失败诊断；上游 rejected、连接失败或 plan 不完整路径继续写 CONNECT general failure response；`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT data relay 执行诊断合同，`relay_socks5_outbound_connect_data` 可在源码合同边界对有限 `Read`/`Write` stream 执行 client-to-outbound 与 outbound-to-client 复制，返回双向字节数并记录 `engine.native.runtime.socks5_outbound_connect_data_relay_completed` 或 `engine.native.runtime.socks5_outbound_connect_data_relay_failed`；该增量当时仍未接入 accept loop，`NativeProxyEngineService::start` 与 `networkcore-linux start` 保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT client success response write 诊断合同，`write_socks5_outbound_connect_client_success_response` 会基于有效的上游 SOCKS5 CONNECT success response 生成并写入 client success response frame，记录 `engine.native.runtime.socks5_outbound_connect_client_success_response_written` 或 `engine.native.runtime.socks5_outbound_connect_client_success_response_write_failed`；该增量当时仍保持源码合同和单元合同测试边界，双向数据转发、`NativeProxyEngineService::start` 与 `networkcore-linux start` 保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT client success response write plan 诊断合同，`plan_socks5_outbound_connect_client_success_response_write` 覆盖 client success response readiness 的 blocked/rejected 诊断边界；该增量当时仍不写入 SOCKS5 success response、不进行双向数据转发，`NativeProxyEngineService::start` 与 `networkcore-linux start` 保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT client success response readiness 诊断合同，`assess_socks5_outbound_connect_client_success_response_readiness` 覆盖 data relay plan 的 blocked/rejected 诊断边界；该增量当时仍不写入 client success response、不进行双向数据转发，`NativeProxyEngineService::start` 与 `networkcore-linux start` 保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT data relay plan 诊断合同，`plan_socks5_outbound_connect_data_relay` 覆盖 relay readiness 的 blocked/rejected 诊断边界；该增量当时仍不写入 client success response、不进行双向数据转发，`NativeProxyEngineService::start` 与 `networkcore-linux start` 保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT relay readiness 诊断合同，`assess_socks5_outbound_connect_relay_readiness` 覆盖 accepted/rejected 上游 CONNECT response 的 relay readiness 诊断边界；该增量当时仍不写入 client success response、不进行双向数据转发，`NativeProxyEngineService::start` 与 `networkcore-linux start` 保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT response decision 诊断合同，`decide_socks5_outbound_connect_response` 将上游 success reply 归类为 accepted，将非成功或 invalid response 归类为 rejected，并记录 `engine.native.runtime.socks5_outbound_connect_response_accepted` 或 `engine.native.runtime.socks5_outbound_connect_response_rejected`；该增量当时在 response read 后记录 decision，随后仍记录 route/outbound 未接入、向 client 写入 CONNECT general failure response 并关闭 accepted/outbound 连接；SOCKS outbound relay readiness、双向数据转发、SOCKS5 success response 写入、`NativeProxyEngineService::start` 与 `networkcore-linux start` 当时保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT response read 诊断合同，`read_socks5_outbound_connect_response` 读取上游 SOCKS5 response header、bound address 和 bound port，并记录 `engine.native.runtime.socks5_outbound_connect_response_read`、`engine.native.runtime.socks5_outbound_connect_response_invalid` 或 `engine.native.runtime.socks5_outbound_connect_response_read_failed`；该增量当时在 outbound CONNECT request 写入成功后读取上游响应，随后仍记录 route/outbound 未接入、向 client 写入 CONNECT general failure response 并关闭 accepted/outbound 连接；SOCKS outbound CONNECT response decision、双向数据转发、SOCKS5 success response 写入、`NativeProxyEngineService::start` 与 `networkcore-linux start` 当时保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT request write 诊断合同，`write_socks5_outbound_connect_request` 将 connection plan 中已生成的 request frame 写入可用 outbound TCP stream，并记录 `engine.native.runtime.socks5_outbound_connect_request_written` 或 `engine.native.runtime.socks5_outbound_connect_request_write_failed`；该增量当时在 outbound TCP connection attempt 成功后写入上游 SOCKS5 CONNECT request，随后仍记录 route/outbound 未接入、向 client 写入 CONNECT general failure response 并关闭 accepted/outbound 连接；SOCKS outbound CONNECT response 读取、双向数据转发、SOCKS5 success response 写入、`NativeProxyEngineService::start` 与 `networkcore-linux start` 当时保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound TCP connection attempt 诊断合同，`attempt_socks5_outbound_tcp_connection` 基于 connection plan 对 IP endpoint 执行有界 `TcpStream::connect_timeout`，并记录 `engine.native.runtime.socks5_outbound_tcp_connection_attempt_succeeded` 或 `engine.native.runtime.socks5_outbound_tcp_connection_attempt_failed`；该增量当时在 plan 生成后尝试 outbound TCP 连接，随后仍记录 route/outbound 未接入、写入 CONNECT general failure response 并关闭 accepted connection；SOCKS outbound CONNECT request 写入、双向数据转发、SOCKS5 success response 写入、`NativeProxyEngineService::start` 与 `networkcore-linux start` 当时保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound TCP connection plan 诊断合同，`plan_socks5_outbound_tcp_connection` 基于 `ProxyViaSocksOutbound` 与 request frame 记录 outbound handler endpoint、CONNECT 目标和 frame，并记录 `engine.native.runtime.socks5_outbound_tcp_connection_planned` 或 `engine.native.runtime.socks5_outbound_tcp_connection_plan_invalid`；该增量当时在 frame 生成后创建 plan 诊断，随后仍记录 route/outbound 未接入、写入 CONNECT general failure response 并关闭连接；真实 outbound TCP connection attempt、数据转发、SOCKS5 success response 写入、`NativeProxyEngineService::start` 与 `networkcore-linux start` 当时保持未接线。
- 在 `engine-native` 中新增 SOCKS5 outbound CONNECT request frame 生成诊断合同，`build_socks5_outbound_connect_request_frame` 可为 IPv4、domain 和 IPv6 CONNECT 目标生成上游 SOCKS5 request frame，并记录 `engine.native.runtime.socks5_outbound_connect_request_frame_generated` 或 `engine.native.runtime.socks5_outbound_connect_request_frame_invalid`；该增量当时在 route/outbound 行为选择后生成该 frame 的诊断，随后仍记录 route/outbound 未接入、写入 CONNECT general failure response 并关闭连接；真实 outbound TCP 连接、数据转发、SOCKS5 success response 写入、`NativeProxyEngineService::start` 与 `networkcore-linux start` 当时保持未接线。
- 在 `engine-native` 中新增 SOCKS5 CONNECT route/outbound 行为选择诊断合同，accept loop 会在有效 no-auth CONNECT 目标后用当前配置的 SOCKS outbound handler 生成 `NativeSocks5RouteOutboundBehavior::ProxyViaSocksOutbound` 并记录 `engine.native.runtime.socks5_route_outbound_selected`；该增量当时随后仍记录 `engine.native.runtime.socks5_route_outbound_unwired`、写入 CONNECT general failure response 并关闭连接；真实 outbound TCP 连接、SOCKS outbound request frame、数据转发、SOCKS5 success response 写入、`NativeProxyEngineService::start` 与 `networkcore-linux start` 当时保持未接线。
- 在 `engine-native` 中新增 SOCKS5 route/outbound 未接入时的 CONNECT failure response 写入诊断合同，accept loop 会在有效 no-auth CONNECT 目标后记录 `engine.native.runtime.socks5_route_outbound_unwired`，写入 `[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]` 并记录 `engine.native.runtime.socks5_connect_failure_response_written` 或 `engine.native.runtime.socks5_connect_failure_response_write_failed`，随后关闭连接；该增量当时仍没有 route/outbound 行为选择、route/outbound 数据面、SOCKS5 success response 写入、`NativeProxyEngineService::start` 与 `networkcore-linux start` 接线。
- 在 `engine-native` 中新增 SOCKS5 CONNECT 目标地址读取与 route/outbound 未接入拒绝诊断合同，accept loop 会在 no-auth CONNECT 命令头后读取 IPv4、domain 或 IPv6 目标地址和端口并记录 `engine.native.runtime.socks5_connect_target_read`、`engine.native.runtime.socks5_connect_target_invalid` 或 `engine.native.runtime.socks5_connect_target_read_failed`，随后记录 `engine.native.runtime.socks5_route_outbound_unwired` 并关闭连接；该增量当时仍不写入 SOCKS5 failure response，route/outbound 数据面、`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增 SOCKS5 命令头读取与 unsupported command 拒绝诊断合同，accept loop 会在 no-auth 响应写入后读取 `[VER, CMD, RSV, ATYP]` 命令头并记录 `engine.native.runtime.socks5_command_header_read`、`engine.native.runtime.socks5_command_header_invalid` 或 `engine.native.runtime.socks5_command_header_read_failed`，对非 CONNECT 命令记录 `engine.native.runtime.socks5_command_unsupported`；该增量当时仍关闭连接且不解析 CONNECT 目标地址、不进入 route/outbound 数据面，`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增 SOCKS5 认证方法响应写入诊断合同，accept loop 会在 auth 方法选择后写入 `[0x05, method]` 响应并记录 `engine.native.runtime.socks5_auth_method_response_written` 或 `engine.native.runtime.socks5_auth_method_response_write_failed`；该增量当时仍关闭连接且不解析 SOCKS5 命令、不进入 route/outbound 数据面，`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增 SOCKS5 no-auth 方法选择与 unsupported auth 方法拒绝诊断合同，accept loop 会在读取有效 greeting 后记录 `engine.native.runtime.socks5_auth_method_selected` 或 `engine.native.runtime.socks5_auth_method_unsupported`；该增量当时仍关闭连接且不写入 SOCKS5 方法响应、不进入 route/outbound 数据面，`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增首个 SOCKS5 greeting 版本/认证方法读取诊断合同，accept loop 会在 accepted loopback TCP connection 上读取 greeting 并记录 `engine.native.runtime.socks5_greeting_read`、`engine.native.runtime.socks5_greeting_invalid` 或 `engine.native.runtime.socks5_greeting_read_failed` 诊断，随后仍关闭连接且不进入 route/outbound 数据面；`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增 accepted TCP connection 的协议前置关闭诊断合同，accept loop 会在完整 proxy protocol 尚未实现时显式关闭连接并记录 `engine.native.runtime.connection_pre_protocol_closed` 诊断和计数；完整 proxy protocol 解析、route/outbound 数据面、`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增首个 loopback TCP accept loop 源码合同，覆盖受控关闭、accepted connection 计数、runtime release 停止报告和 accept loop ready/stopped 诊断；完整 proxy protocol、route/outbound 数据面、`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增 `NativeRuntimeAssemblyPlan`，可从有效 listener/node/route 配置图选择 loopback TCP listener 与 SOCKS outbound handler，并将绑定失败或 lifecycle handoff 失败映射为带资源释放报告的 startup failure；`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增真实 loopback TCP listener 绑定/释放实现，runtime assembly 可持有并释放当前进程内的 listener resource，覆盖绑定失败和端口释放合同测试；`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增首个 native runtime handle 源码合同，覆盖 loopback listener handle、SOCKS outbound handler handoff、启动失败释放报告、runtime events 和 foreground lifecycle handoff status；`NativeProxyEngineService::start` 与 `networkcore-linux start` 继续保持未接线。
- 在 `engine-native` 中新增 listener/node/route 结构化图校验，明确 `ConfigSnapshot.nodes` 与运行请求 nodes 的合并和重复 id 拒绝边界；`networkcore-linux start` 继续保持未接线。
- 在 `config-core` 中解析最小 listener/node/route TOML 子集，将本地 nodes 标准化进 `ConfigSnapshot`，并补充稳定诊断合同测试；`networkcore-linux start` 继续保持未接线。
- 在 `control-domain` 中新增 listener 配置领域类型，将 `ConfigSnapshot` 扩展为显式携带 listeners，并补充合同测试；`networkcore-linux start` 继续保持未接线。
- 新增 Native engine listener/node 配置设计文档，定义原生 runtime handle 前的 listener、node、route、DNS 图、诊断 code 和源码接线门槛，并纳入 CI/release readiness governance；`networkcore-linux start` 继续保持未接线。
- 新增 `networkcore-linux` 前台 lifecycle host 源码合同，覆盖 running handoff、默认 unavailable host、非 running 拒绝和诊断聚合；二进制入口的 `start` 继续保持未接线。
- 新增最小 `engine-native` crate，提供原生 `ProxyEngineService` descriptor、配置拒绝、生命周期诊断和 secret 不泄露合同测试；`networkcore-linux start` 继续保持未接线。
- 新增 Linux native proxy engine start 设计文档，明确首个原生 `ProxyEngineService` adapter、前台 lifecycle host、`networkcore-linux start` 接线门槛和继续保持未接线诊断的条件。
- 新增最小 `config-core` crate，提供纯 TOML 配置服务、schema/profile 解析、secret 不泄露诊断合同测试，并将 `networkcore-linux prepare-config` 接入二进制入口；`start` 继续保持未接线诊断。
- 新增 Linux CLI runtime wiring 设计文档，明确 `prepare-config`/`start` 接入运行层前的配置服务、代理引擎服务和前台生命周期 host 边界，并纳入 CI governance 检查。
- 将 `networkcore-linux capabilities/status/diagnostics` 接入 `HostLinuxReadOnlyProbe`，通过 `PlatformCapabilityService` 输出只读 Linux 平台诊断，并保留 `start` 等运行层命令未接线诊断。
- 在 `platform-linux` 中新增只读 Linux 平台探测服务，提供 `HostLinuxReadOnlyProbe`、可注入 probe 边界、TUN/权限/DNS/service 诊断映射和 `/proc/self/status` 解析合同测试。
- 补充 release workflow 的 `linux-artifact-readiness` job，检查 Linux CLI 源码、platform adapter、安装/回滚设计和 license/NOTICE 人工事项，并继续阻止 release asset 上传。
- 新增 Linux CLI artifact 安装、卸载与回滚设计文档，明确首个 `networkcore-linux` 压缩包的手动解压模型、卸载清单、用户侧回滚和 `package-linux` 前置门禁。
- 补充真实 release artifact 前的 license 或 NOTICE 文本人工确认事项。
- 新增最小 `networkcore-linux` CLI crate，提供命令解析、配置读取抽象、平台能力/status/stop/start 诊断映射和 JSON 输出合同测试。
- 新增最小 `platform-linux` crate，提供 `PlatformCapabilityService` 静态测试替身、Linux 诊断 code 常量和 TUN、权限、DNS、服务管理、证书状态映射合同测试。
- 新增 Linux CLI entrypoint 设计文档，明确首个 `networkcore-linux` 入口的命令、配置加载、启动/停止、状态查询、输出和退出码边界。
- 新增 Linux platform adapter 设计文档，定义 TUN、权限、DNS、服务管理、证书和诊断探测边界。
- 新增 Linux artifact 发布前设计文档，明确首个平台产物的源码、packaging、checksum、签名/证明和回滚前置条件。
- 补充 release rollback contract 占位 job，定义真实 artifact 发布说明必须输出的回滚字段。
- 补充 release signing/attestation contract 占位 job，定义真实平台 artifact 发布前的签名或证明进入条件。
- 补充 release artifact checksum contract 占位 job，定义首个真实 artifact job 的 checksum 输出字段。
- 补充 release-ci-gate 占位 job，记录真实 artifact 前必须关联 `main` CI 成功结果。
- 补充 release workflow summary job，输出 placeholder 发布状态和后续 artifact 门禁。
- 补充 release workflow 发布来源 summary，记录 workflow_dispatch 版本输入、触发事件、ref、commit SHA 和 actor。
- 补充 release workflow 版本格式与触发来源一致性 policy gate，约束手动 placeholder release 来源和 tag 版本。
- 补充 CI summary GitHub Step Summary 表格，汇总项目类型检测开关和关键 job 结果。
- 补充 CI summary 项目类型检测输出，每次记录 Go、Rust、Node、Swift 和 Apple 检测开关。
- 补强 CI summary Go、Node、Swift 和 Apple 条件门禁，显式输出并在对应项目出现时检查语言与平台 job 结果。
- 补强 CI summary Rust 门禁，显式输出并检查 Rust build/test 矩阵结果和 Rust dependency security audit 结果。
- 补充 `control-runtime` MITM gate 权限拒绝诊断顺序合同测试，覆盖平台、证书、manifest 非错误诊断和 runtime 权限拒绝诊断按聚合顺序输出。
- 补充 `control-runtime` MITM gate manifest 错误拒绝诊断顺序合同测试，覆盖平台、证书、manifest 和 runtime 诊断按聚合顺序输出。
- 补充 `control-runtime` MITM gate manifest 错误优先于权限拒绝合同测试，覆盖 manifest 错误会在缺失权限前短路并返回 manifest 错误拒绝原因。
- 补充 `control-runtime` MITM gate manifest 错误拒绝证书诊断保留合同测试，覆盖证书诊断会保留在 manifest 错误拒绝决策输出中。
- 补充 `control-runtime` MITM gate manifest 错误拒绝平台诊断保留合同测试，覆盖平台诊断会保留在 manifest 错误拒绝决策输出中。
- 补充 `control-runtime` MITM gate manifest 错误拒绝审计合同测试，覆盖 manifest 错误拒绝 reason、审计和禁止调用插件 `load`/`handle_http_event`/`audit` 端口。
- 补充 `control-runtime` MITM gate 远程脚本拒绝诊断聚合合同测试，覆盖平台诊断会保留在远程脚本拒绝决策输出中。
- 补充 `control-runtime` MITM gate 证书拒绝诊断聚合合同测试，覆盖证书状态诊断会保留在证书拒绝决策输出中。
- 补充 `control-runtime` MITM gate 权限拒绝诊断聚合合同测试，覆盖 manifest 非错误诊断会保留在权限拒绝决策输出中。
- 补充 `control-runtime` MITM gate 平台诊断拒绝路径合同测试，覆盖平台能力诊断会保留在平台拒绝决策输出中。
- 补充 `control-runtime` MITM gate 平台诊断聚合合同测试，覆盖平台能力与证书诊断会进入允许决策输出。
- 补充 `control-runtime` MITM gate 插件结果诊断聚合合同测试，覆盖插件执行返回 warning/info 诊断会进入允许决策输出。
- 补充 `control-runtime` MITM gate manifest 警告诊断放行合同测试，覆盖 warning/info 诊断不会阻断插件执行且会聚合到输出。
- 补充 `control-runtime` MITM gate 权限拒绝审计合同测试，覆盖缺失权限 reason 和禁止调用插件 `load`/`handle_http_event`/`audit` 端口。
- 补充 `control-runtime` MITM gate 远程脚本未知状态合同测试，覆盖未知状态拒绝原因、诊断、审计和禁止调用插件端口。
- 补充 `control-runtime` MITM gate 证书状态拒绝矩阵合同测试，覆盖证书未安装、已安装未信任、已撤销和未知状态，并确认拒绝路径不会调用插件端口。
- 补充 `control-runtime` MITM gate 平台 MITM 不可用合同测试，覆盖平台拒绝原因和禁止调用插件端口。
- 补充 `control-runtime` MITM gate 审计事件聚合合同测试，覆盖 gate 审计、插件结果审计和 `audit` 端口审计的输出边界。
- 补充 `control-runtime` MITM gate manifest validation 合同测试，覆盖 manifest 诊断拒绝路径。
- 扩展 `control-runtime` MITM gate，新增远程脚本执行禁用拒绝路径，并覆盖插件加载与事件处理端口错误传播。
- 新增 `control-runtime` MITM gate 初始用例，组合平台能力与 MITM 插件端口，并覆盖证书未信任、权限拒绝和授权通过路径。
- 新增最小 `control-runtime` crate，组合配置、平台能力和代理引擎领域端口，并覆盖启动成功、平台拒绝和引擎错误传播路径。
- 新增运行层编排设计文档，定义 `control-runtime` 的职责、生命周期、端口组合和首个源码增量验收条件。
- 在 `control-domain` 中新增平台能力状态、MITM 证书状态和 `PlatformCapabilityService` 领域端口。
- 新增发布策略文档，定义真实平台产物进入 release workflow 前的门禁、矩阵和回滚路径。
- 新增 iOS 平台风险评估，覆盖 Network Extension、证书信任、插件脚本权限和 App Review 门禁。
- 新增 Rust dependency/security scan CI job，在 GitHub Actions 中生成 lockfile 并执行 `cargo audit`。
- 新增可插拔代理执行内核适配接口规格，并在 `control-domain` 中加入 `ProxyEngineService` 领域端口。
- 新增最小 Rust workspace 与 `control-domain` crate，提供领域共享类型、端口 trait、单元测试和集成测试。
- 新增控制内核接口草案，覆盖配置、订阅、策略路由、DNS、MITM 插件和控制 API 的首批契约。
- 新增 ADR 0001，选择 Rust 作为首个统一控制内核实现栈，并记录后续 CI/CD 验证策略。
- 新增统一控制内核领域与架构规格，定义首批上下文、端口和后续源码骨架验收条件。
- 建立 `ROADMAP.md`，明确 bootstrap、架构规格、内核骨架、运行能力和客户端集成阶段。
- 建立 `TODO.md`，记录当前最小增量待办和维护规则。
- 将规划治理文件纳入 README 与 CI policy 约束。

## 2026-07-06

### Added

- 完成 Linux systemd 订阅刷新调度切片：新增 `subscription refresh schedule install/status/stop/uninstall`，安装必须显式提供 catalog/status/snapshot 绝对路径、source ID、>=300 秒间隔、unit base name 和 `--confirm`；生成 NetworkCore-owned oneshot service 与 persistent timer，daemon-reload 后启动并验证 timer。同内容重装幂等，外部修改、非 owned unit 和不完整 pair 均拒绝覆盖或卸载；unit 不包含 URL、token、密码或节点凭据，stop/uninstall 保留最后刷新状态且不重启核心、切换节点或修改系统代理。
- 建立 bootstrap 阶段的代理规范、贡献规则、CI/CD policy、GitHub Actions skeleton 和人工介入记录。
- 完成 Linux 单 source 后台订阅刷新切片：新增显式 `subscription refresh start/status/stop`、固定 300 秒最小间隔、HTTP(S) source 限制、`--confirm` 授权、显式 catalog/status/snapshot 路径、候选 fetch 后 parse/normalize 校验、原子 catalog 替换、失败保留 catalog/选择/运行配置、脱敏状态记录和并发 active 拒绝；不重启核心、不切换节点、不修改系统设置。
