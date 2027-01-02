# 组网端到端实验床

各线程已有模块单元测试与进程内集成测试；本实验床用真实拓扑验收组网程序 `anixops-mesh`，是内核 0.4、0.5 打候选版（RC）前的必过项（见 [发布策略](release-strategy.md)「候选版（RC）流程」）。需求编号见 [组网内核需求](mesh-requirements.md) 与项目需求表。

## 原理

- 每台机器是一个 Linux 网络命名空间；底层网段（代替站点之间的公网）是交换命名空间里的网桥，机器经 veth 接入，可用 netem 加延迟与丢包；网关后面的局域网是网关与局域网主机之间的 veth。
- 节点就是 CI 构建的 `anixops-mesh run`；需要受管模式的场景（E13、E14、P09、P12、P13、P14、P15）另用 CI 构建的 `anixcore`，经本命名空间回环上的管理接口 `PUT /v1/mesh` 下发配置（`mgmt.py`），与 Agent 的做法相同。每个命名空间一个进程，配置格式见 [组网模块设计](architecture/mesh-module.md)「配置」。实验床只搭线、启动程序，并从外部观察：ping、标准输出的状态行、退出码与 stderr 最后一行 JSON。不模拟任何组网行为。
- 底层地址用 198.18.0.0/15（基准测试保留段，不在内网白名单内，节点不会把它当作重叠网段）；区域虚拟网段 10.144.1.0/24；局域网 192.168.10.0/24；双向路径场景的对照子网 192.168.20.0/24。
- 每个场景新建一套命名空间，结束即删除，场景之间互不影响。失败时打印全部节点的标准输出与 stderr。
- 代码：[`.github/scripts/mesh-e2e/`](../.github/scripts/mesh-e2e/)（`lab.py` 实验床，`scenarios.py` 场景与登记表，`pending.py` 待启用登记，`bidir.py` 与 `udp_flows.py` 双向路径场景及其 UDP 回显辅助）。只用 Python 标准库与 `ip`、`ping`、`tc`、`sysctl`、`nstat`、`openssl`；P11 另用 `docker`、`curl` 与 `nft`。

## 运行位置与触发

- 工作流 [`mesh-e2e.yml`](../.github/workflows/mesh-e2e.yml)，跑在 GitHub 托管的 `ubuntu-24.04` 上。本仓库是公开仓库，按项目规则公开仓库不用自托管 runner（fork 的拉取请求可以在自托管机器上执行任意代码）；托管 runner 对公开仓库不计费，且有免密 sudo，可以创建命名空间。
- 该工作流不在 PR 上运行：每次 push 到 `main`、`release/*`、每个 `v*` tag、每日与手动运行；失败由 `Post-merge report` 开 issue，任何 tag 发布前 `release-tag.sh` 要求发布提交上有成功的一次（见 [CI/CD Policy](ci-cd-policy.md#分层-ci2026-12-06-决定)）。
- 每次工作流在构建后单独检查受管组网开关，不改动下方场景编号或十轮账本。真实 `anixcore run` 在隔离命名空间中分别使用省略、全开、全关、逐项显式关闭的配置；通过回环管理 API 核对能力、拒绝码与未配置网络时的主机状态。省略或显式开启外部桥接时，节点没有带桥接的网络就不持有主机锁（独立的 `flock` 能取到），两个默认节点可同宿主运行；另一进程占着主机锁时节点照常启动并声明能力，只有带 `external_bridge` 的网络被拒绝并带 `external_bridge_lock_held`，其余网络与节点级状态不带；旧网迁移不是这五项之一。公开构建的能力声明不代替闭源骨干实链、数据面或独立审计。当某发布线通过审计并改变生产默认值时，在同一个 PR 更新独立期望表 `DEFAULT_ON`。内核 0.4.0 正式版的五项默认开启是 `DEFAULT_ON` 的当前取值；数据面场景 E13、E15、P09 不写任何开关，在发布默认值下运行。
- 同一工作流还运行 `anixcore-upgrade-rollback.py`：用 `v0.3.0` 与 `v0.4.0` 正式版两个标签现场构建的 `anixcore`（`v0.4.0` 的标签必须解出审计过的提交 `96e6503a`），以不含任何开关的同一份配置和状态目录，依次运行旧版、本构建、旧版。`v0.3.0` 的旧版不声明五项能力并扣下 `routing.paths`；`v0.4.0` 正式版起五项默认开启，旧版、升级后与回退后三个阶段都核对五项能力均已声明、主机组、`routing.paths`、地区与骨干配置段被接受、既有网络（含带主机组与路径的网络）的静态公钥不变、仅在带桥接的网络存在时持有主机锁并装规则、去掉桥接后放锁并清除规则与标记。以下对两种旧版共同适用：升级后五项能力出现、被扣下的配置段自动生效、既有网络的静态公钥不变、无桥接网络时不持锁、带桥接网络时持锁装规则、桥接去掉后放锁并清除规则与标记、崩溃残留由下次启动清理；回退后能力消失、状态可读、没有残留桥接表。
- Core 0.5 升级/回退门禁（`core05_upgrade.py`，在 `ci.yml` 的 `Mesh node static build` 作业中，只在 `release/0.5` 的 push 或手动派发上产出发布证据）可在发布分支切出前演练：在任意其他分支手动派发 `CI` 并勾选 `mesh_upgrade05_rehearsal`，同一套流程以 `--rehearsal` 运行，回执的 schema 为 `core05-mesh-upgrade-rollback-rehearsal-v1`，工件名带 `-rehearsal`。演练不在 PR 上默认运行，也不满足 `release-ci-gate.sh --exact-mesh`（它只接受 `release/0.5` 分支的运行）；切 `release/0.5` 前须先在 `main` 上演练通过一次。托管路径检查按候选自己的发布默认值运行（配置不写任何 `mesh_*` 开关，五项默认开启），离线测试 `test_core05_upgrade.py` 断言这一点。
- 按改动范围触发：`apps/mesh-node/**`（含 `apps/mesh-node/openwrt/**`）、`.github/scripts/package-openwrt.sh`、`.github/scripts/build-mesh-node.sh`、`crates/outbound-mesh/**`、`crates/engine-outbound/**`、`crates/mesh-bridge/**`、`crates/node-runtime/**`、`apps/anixcore/**`、`Cargo.lock`、`Cargo.toml`、实验床脚本、本文与工作流自身。另在 `v*` 标签、手动触发与每日定时运行；定时与手动可设重复轮数（默认定时 3 轮），用来发现偶发失败。
- 手动以 `repeat=10` 且留空 `only` 验收候选版时，本次运行先构建一次，再由五台托管 runner 各执行两轮。本次尝试的每个启用场景在十轮中均有且仅有一份通过结果后，工作流才上传汇总产物 `mesh-e2e`。重试时请选择重跑全部作业或重新手动触发，确保十轮证据来自同一次尝试。
- P11 的输入由同一工作流产生：用 `build-mesh-node.sh`（musl 静态程序）与 `package-openwrt.sh`（apk，Alpine 镜像按摘要固定）打出 `dist/openwrt`；用 `openwrt-prepare.sh` 把官方 OpenWrt rootfs 镜像（摘要与 `openwrt.yml` 相同，工作流核对两处一致）装上发布源的依赖，提交为本地镜像 `anixops-p11-router:ci`（`openwrt-deps.sh`，apk 签名校验开启）。每轮 P11 从该镜像起一个新容器，所以软件包安装在每轮都实际执行。十轮验收的各台 runner 随构建产物取得同一份 `dist/openwrt`，并各自准备镜像。准备镜像要从 OpenWrt 发布源下载依赖；发布源长时间不可用时 P11 会失败，并因此挡住要求 mesh-e2e 成功的 tag 发布，此时按失败处理、等发布源恢复后重跑，不跳过 P11。
- 骨干链路的实现由闭源构建登记，不进公开仓库的 CI。需要实际骨干链路的场景（P01–P03）在闭源构建中运行，复用本目录的实验床。本仓库的 P01–P03 只在开源构建有骨干链路实现（规范 §17.3 的可选开源回落）时验证选路与绕行；没有时这三项按闭源构建的结果在 RC 清单中判定。
- 本工作流的 `anixops-mesh` 与 `anixcore` 带 `profile-auto-address` 开关构建（E24–E27 与 E32 需要它；`anixcore` 另带 `anixcore/profile-auto-address`，E32 用），发布构建没有这个开关。开关打开后，**所有**固定地址的 `legacy` 节点（E01–E23、P 系列里的旧网成员也一样）都会运行 Profile 路由同步：与原版邻居建会话、发证据，并在认证直连上提供初始快照。所以本工作流的结果证明的是带开关构建的行为，不带开关的发布构建没有在这里单独运行；开关打开进入发布构建的时机见 `docs/compat-register.md` 第 34 行。
- 嵌入式引擎的同一开关（`engine-embedded` 的 `profile-auto-address`）由 `ci.yml` 的 `protocol-features` 作业带开关再跑 clippy 与单元测试，另有一条进程内的两节点用例（`crates/outbound-mesh/tests/outbound.rs`：留空地址的节点取得地址后，栈上装上地址并连通固定地址的节点）；实验床本身仍只运行独立节点。

## 场景

状态只有两种：实验床脚本另有 `dnsq.py`（标准库 DNS 查询）。「启用」的场景每次都跑，任何失败都让工作流失败；「待启用」的场景依赖的功能尚未合并，结果文件中列为 pending，不计为通过。功能合并后由本线程把场景改为启用，断言不因启用而放宽。`scenarios.py --check-docs` 在每次运行时核对下表与登记表的编号、需求与状态，不一致即失败。

| 编号 | 场景 | 需求 | 状态 | 说明 |
|---|---|---|---|---|
| E01 | 同区两完整节点经 TCP 直连互访（安全模式） | R2、R3、R30 | 启用 | 区域网络（`kind = managed`），成员公钥清单含双方 |
| E02 | 同区两完整节点经 UDP 直连互访（安全模式） | R2、R3、R30 | 启用 | 同 E01，对端走 UDP |
| E03 | 底层不通的两节点经完整节点中转互访 | R7、R10 | 启用 | B、C 在不同底层网段，只有 A 同时接入两段 |
| E04 | 关闭中转的完整节点只作目的、不替他人转发 | R10 | 启用 | E03 拓扑，A 设 `relay: false`：B、C 仍能到 A，B、C 之间不通 |
| E05 | 接入节点经完整节点入网，且不能监听 | R10 | 启用 | 接入节点到达全部成员；带 `listen` 的接入节点配置退出码 2 |
| E06 | 完整节点通告局域网子网，远端节点经组网访问局域网主机 | R10、R17 | 启用 | 局域网主机删除默认路由，回程只能靠网关的源地址转换；远端状态行 `system_routes` 含该网段后 ping 局域网主机。网关起始 `ip_forward` 为 0：到达后断言网关有表 `anixops_router_<网卡名十六进制>` 且 `ip_forward` 为 1；正常停止后表已删、`ip_forward` 回到 0；再启动并强杀（崩溃）后表与 `ip_forward` 1 仍在，在网关命名空间执行 `anixops-mesh restore-host` 后表已删、`ip_forward` 回到 0 |
| E07 | 通告公网网段的配置被拒绝 | R5、R17 | 启用 | 退出码 2，`{"error":"config"}` |
| E08 | 网络密钥不同的节点无法入网 | R2、R30 | 启用 | 双向 15 秒无应答，错误密钥一方状态无邻居；同时有一个密钥正确的对照节点能到达 A；错误密钥的 B 在 60 秒内的状态行 `refused.code` 为 `secret_mismatch`（安全模式的拨号方在 msg2 中校验服务端的证明，规范 §5.2 第 6 条） |
| E09 | 不在成员公钥清单中的节点被拒并在状态中标出 | R30 | 启用 | 被拒节点无法到达任何成员；A 的状态行 `not_native` 非空（规范 §8.3.1） |
| E10 | 端口或虚拟网卡被占用时拒绝启动并给出冲突原因 | R12 | 启用 | 退出码 3，stderr 最后一行 `{"error":"conflict","conflict":"port_in_use"}` 与 `tun_in_use`；已运行的节点不受影响 |
| E11 | 旧网（默认模式）中我方节点互访 | R2 | 启用 | `kind = legacy`、`secure_mode = false`、`aes-gcm` |
| E12 | 未加密网络须显式选择，未选择的节点丢弃明文流量 | R14 | 启用 | 显式 `cipher: none` 的两节点互通；未选择的第三个节点 15 秒无应答 |
| E13 | 受管网络的完整节点通告局域网子网，远端节点经组网访问局域网主机 | R10、R17 | 启用 | 同 E06，网关改为 anixcore 受管节点（经 `PUT /v1/mesh` 下发，先取本机静态公钥再下发含本机的成员清单）：网关起始 `ip_forward` 为 0，局域网主机没有回程路由；到达后断言表 `anixops_router_<anixmesh-0 的十六进制>` 存在、`ip_forward` 为 1、活动标记 `anixops-mesh-host/bridge-active` 记录原值为关；`PUT` 空网络列表后表已删、`ip_forward` 回到 0；anixcore 退出后标记已删 |
| E14 | 第一方旧网与受管网络按授权迁移转发并撤销 | R30 | 启用 | 第一方旧模式节点和安全受管节点分别连接双网络桥；无授权时不互通，显式配对后双向可达，撤销后仍保持两个网络与普通 LAN 且阻断跨网流量。旧版黑盒场景另见 P05、P06 |
| E15 | 默认开关的 anixcore 与独立子网路由同宿主共存，路由不被撤销 | R10、R17、R36 | 启用 | 同 E06 的拓扑，网关主机上先启动一个不配置任何网络、不写任何开关的 anixcore（声明 `mesh_external_bridge`、不持有主机锁）；之后启动独立 `anixops-mesh run` 子网路由：远端经组网到达局域网主机，表 `anixops_router_<网卡名十六进制>` 存在、`ip_forward` 为 1，anixcore 的 `GET /v1/mesh` 没有网络也没有告警；路由停止后表删除、`ip_forward` 回到 0，重启后路由再次建立；anixcore 全程存活。反向顺序（复审 N-1）：路由运行期间（持主机锁并保留活动标记）停止并重新启动 anixcore 两次：启动不被阻塞（不超过 10 秒）、`features` 列出 `mesh_external_bridge`、`GET /v1/mesh` 没有网络也没有任何告警（尤其没有 `external_bridge_lock_held`），路由表仍在、`ip_forward` 仍为 1、局域网主机仍可达 |
| E16 | 旧网三完整节点只配一个引导对端，其余成员自动直连 | R1、R7 | 启用 | A、B、C 在同一底层网段，旧网（默认模式），都监听 TCP 与 UDP；B、C 的引导对端只写 A。60 秒内：B 的状态行 `members` 里 C 为 `connection = direct`、`hops = 0`，`direct.state = connected`，C 里的 B 同样，B↔C 互相 ping 通。随后停止 A 的进程：B 的邻居只剩 C，B↔C 仍然 ping 通且仍为直连，证明不是经 A 中转（规范 §20.2「我方策略」第 1 条：旧网完整节点对所有成员主动尝试） |
| E17 | 受管网络按需直连：无流量保持中转，有流量后直连 | R7、R18 | 启用 | 同 E16 的拓扑，受管网络（安全模式，成员公钥清单含三方）。B 在状态里看到 C 之后、没有任何发往 C 的流量时的 10 秒内：`connection = relay`，`direct.state = not_attempted`、`reason = on_demand_idle`，没有直连。B 持续 ping C：60 秒内 B 的状态行里 C 变为 `direct`（`hops = 0`，`direct.state = connected`）（规范 §20.2「我方策略」第 1 条：受管网络与接入端只对近 60 秒有流量的成员尝试） |
| E18 | 候选不可达时保持中转、退避重试且不刷屏 | R7 | 启用 | 旧网，A 在两个网段上，B 只在 wan1、C 只在 wan2，三者都监听。B↔C 经 A 中转互相 ping 通；B 对 C 的尝试失败两次后（不超过 120 秒），状态为 `direct.state = backoff`、`reason = all_candidates_failed`（C 的地址列表为空时为 `no_candidates`），`failures` 不超过 3（等待 30 秒起每次翻倍，不是每秒重试），`connection = relay`、`hops = 1`；B、C 的 stderr 各不超过 10 行 |
| E19 | 两个锥形 NAT 后的无监听节点经打洞直连，A 停止后仍可达 | R7 | 启用 | A、D 在公网段（D 是第二个 STUN 服务器，列入 B、C 的 `node.stun`），B、C 各在一台 nft 伪装路由器后（保留源端口，即锥形映射；路由器像家用路由器一样丢弃 WAN 入口未经请求的入站，规范 §20.3.1 第 7 条），都不监听、只配 A 为引导对端。先用普通 UDP 套接字对 A、D 各发 Binding 请求，两个映射端口必须相同，否则场景失败并说明 NAT 不是锥形。B、C 的状态 `nat.type = cone` 且有 `nat.mapped_v4`；B、C 互相 ping 后 90 秒内双方都是 `connection = direct`、`hops = 0`、`direct.state = connected`、`direct.method = punch`；A 停止后 B↔C 仍可达且仍为直连。失败时输出两台路由器的 nft 规则、conntrack 表与接口计数，参与场景的节点以 `ANIXOPS_MESH_DEBUG=punch` 运行（只有 E19、E20 与互通 I13 开启，其他场景不开，所以“stderr 无输出/行数有上限”的断言不被诊断行影响；这类断言统一经 `Node.stderr_lines()`，它不计 `mesh: debug:` 开头的行），打洞步骤随节点日志输出 |
| E20 | 对称 NAT 后的节点保持中转并说明原因；两个对称 NAT 不尝试直连 | R7 | 启用 | 同 E19 的拓扑，C 与 E 的路由器用 `masquerade random`（每个目的地随机源端口，即对称映射；场景先自检）。C 的 `nat.type = symmetric`；C 对 B 的尝试在 120 秒内为 `direct.reason = punch_failed`；B 看 C 为 `disabled`、`symmetric_nat`（或 `peer_disable_p2p`）；B↔C 经 A 中转仍可达（`connection = relay`、`hops = 1`）。C 与 E 都是对称 NAT 时双方 `direct.state = disabled`、`reason = symmetric_nat`、`failures = 0`，不发打洞请求，经 A 中转仍可达 |
| E21 | STUN 反射对同一来源限速，洪泛请求不被放大 | R7 | 启用 | A 监听 UDP；同一网段的另一台机器 3 秒内尽快发 Binding 请求。至少收到 1 个应答，请求数不少于 100，应答数不超过 `6 × 用时（秒）+ 6` |
| E22 | 关闭 `node.p2p` 的节点与成员保持中转，说明原因，不应答 STUN，配置的对端不受影响 | R7 | 启用 | 旧网，A、B、C 在同一网段都监听 TCP 与 UDP，B、C 只配 A 为引导对端；C 配 `node.p2p = false`，A、B 为默认。B、C 互相 ping 通（经 A 中转），并在 15 秒内保持 `connection = relay`、`hops = 1`；B 看 C 为 `direct.state = disabled`、`reason = peer_disable_p2p`，C 看 B 为 `disabled`、`reason = local_disable_p2p`，`failures` 都为 0；C 与 A 的配置对端连接为 `direct`。同网段另一台机器对 C 的 UDP 监听口发 Binding 请求，3 秒内无应答，对 A 发同样的请求则有应答 |
| E23 | 旧网接入端不发任何包就把直连补到预算（8 条含配置对端）后停止，有流量的成员仍可直连 | R7、R10 | 启用 | 旧网，A（引导）与 F0–F10 共 12 个完整节点在同一网段都监听，F 只配 A 为引导对端；D（`role = access`，不监听）只配 A。D 不向任何成员发包：120 秒内与成员自己建立的直连（`direct.method` 为 `listener` 或 `punch`）达到 7 条（预算 8 条含配置的对端 A）且从不超过 7；之后 40 秒内保持 7 条，其余 4 个成员 `connection = relay`、`direct.state = not_attempted`。再从 D ping 其中一个：60 秒内它变为 `direct`，自建直连数为 8（有流量的成员不受预算限制）。规范 §20.2.1 第 8 条 |
| E24 | 自行添加网络中两个留空地址的节点同时加入且首选地址相同：各得不同地址，任何时刻不装同一地址 | R29 | 启用 | 旧网，引导成员 BOOT 固定 `10.144.1.1/24` 监听；A、B 留空 `node.address`、只配 BOOT 为对端，两者的 `node.instance_id` 经搜索使首选地址同为 `10.144.1.6`（规范 §15.10.3 第 3 条），同时启动。60 秒内两端的网卡都有地址且状态行 `address_acquisition` 为 `ready`，期间每 0.2 秒读取两端网卡，任何时刻不得出现同一地址；之后再观察 8 秒。两个地址互不相同、都在 `10.144.1.0/24`、不是 BOOT 的地址，争用的 `10.144.1.6` 由其中一端持有；A、B、BOOT 互相 ping 通。需要带 `profile-auto-address` 开关的构建（工作流已打开）；仅 Linux、IPv4 |
| E25 | 固定地址的节点占用自动地址后，自动地址的节点撤回并改选，固定节点保持原地址 | R29 | 启用 | 同 E24 的网络；A 留空地址取得地址后，固定地址节点 F 以同一地址加入。60 秒内 A 的网卡换成另一个地址且重新为 `ready`，F 的网卡保持原地址；A 能 ping 通该地址（对端是 F），F、BOOT 能 ping 通 A 的新地址。规范 §15.10.3 第 4 条 |
| E26 | 自动地址的节点重启后取回保存的地址，期间其他节点占用的地址不受影响 | R29 | 启用 | 同 E24 的网络；A、B 留空地址且首选地址相同，A 先取得地址，B 取得下一个。配置旁的 `<配置>.addr` 目录里有 `profile-address-` 开头的保存文件。停止 A 再用同一配置启动：A 取回原地址，与 B 仍互相 ping 通。规范 §15.10.3 第 3、5 条 |
| E27 | 没有地址前不收发 Data：不知道网段的自动地址节点没有地址，用户给出网段后才取得；初始同步未完成的节点网卡没有地址，引导成员对其候选地址得不到应答 | R29 | 启用 | 同 E24 的网络。其一，A 没有任何对端也不配置 `node.auto_network`：15 秒内 A 的网卡始终没有地址，状态行 `address_acquisition` 为 `acquiring`、原因 `need_range`；以 `node.auto_network = 10.144.1.0/24` 重启后 60 秒内取得该网段内的地址并为 `ready`（没有邻居时只有给出网段才算完成屏障）。其二，C 留空地址、只配 BOOT 为对端，C 一侧链路带 1 秒延迟使初始同步持续数秒，`node.instance_id` 使首选地址为 `10.144.1.41`：状态为 `initial_sync` 或 `conflict` 期间每 0.05 秒检查，C 的网卡无地址，BOOT 向 `10.144.1.41` 的 ping 无应答，C 向 BOOT 的 ping 无应答；必须观察到这一阶段，否则用例失败。之后 C 取得网段内的地址并为 `ready`，与 BOOT 互相 ping 通。规范 §15.10.3 第 2、5 条 |
| E28 | 双向路径：子网主机的回程经途经点，途经点网卡两个方向都有计数 | R8、R17 | 启用 | A（受管的 `anixcore` 节点，经 `PUT /v1/mesh` 配置）、W（途经点）、G（通告 `192.168.10.0/24` 与 `192.168.20.0/24`，各有一台局域网主机）在同一底层网段，互相直连。W 配 `node.bidirectional_waypoint`，只授权 A 到 `192.168.10.0/24`；A 配两条路径：到 `192.168.10.0/24` 经 W 且 `bidirectional = true`，到 `192.168.20.0/24` 经 W 的单向路径作对照。A 的 `GET /v1/mesh` 快照中 `paths[0].destinationStates` 出现经 G、`active` 的项后，A 向 `192.168.10.10` 发 20 个 1000 字节 ping：W 上行网卡的收、发字节都不少于 36000（去程与回程都经 W）；向 `192.168.20.10` 发同样的 ping，W 网卡的收、发都低于 30000（回程不经 W）且去程确实经过 W。规范 §17.2.9。 |
| E29 | 途经点不支持双向时回落默认路由，并报告原因与涉及的途经点 | R9 | 启用 | 同 E28 的拓扑，只有 `192.168.10.0/24` 一条双向路径，W 不配 `node.bidirectional_waypoint`（仍开 `waypoint_relay`）。A 到局域网主机照常可达；A 快照的 `destinationStates` 出现 `state = fallback`、`reason = bidirectional_unsupported`、`unreachable` 为 W 的项；路径顶层状态为 `scoped` 或 `mixed`；A 向局域网主机发 20 个 ping 时 W 上行网卡收、发都低于 5000 字节（新流走默认路由，不经 W）。规范 §17.2.7、§17.2.9。 |
| E30 | 连接表满载只拒新流，已有流不受影响并报告容量原因 | R8 | 启用 | 同 E28 的 W 与授权，只有一条双向路径。路径 `active` 后先等 35 秒，使访问时的 ICMP 映射（空闲 30 秒）全部回收。局域网主机起 UDP 回显；A 用 280 个不同源端口的流依次访问（256 个名额加 24 个被拒的流），每个流发一次、等 0.2 秒再重发一次，使被拒阶段远短于 30 秒的容量回落与映射超时；流 0 每 10 秒保活一次（UDP 空闲超时 60 秒）。A 本地的每途经点额度与 W 的（网络、成员）连接表上限都是 256 项，两者相等，实际由 A 的本地额度先拒绝新流（A 在本地额度耗尽时也须报告并保持 `bidirectional_capacity`）：应答的流不超过 256 个，编号小于 240 的流全部应答；编号不小于 256 的流不到达局域网主机（主机日志里没有），也不改走默认路由；表满后再开的新流同样被拒；流 0 仍能回显；A 快照的 `destinationStates` 出现 `reason = bidirectional_capacity`。规范 §17.2.9「连接表与超时」。 |
| E31 | 途经点中断时已有流冻结（丢弃，不改为普通 Data），新流走默认路由，恢复后原流继续并经途经点 | R8、R9 | 启用 | 同 E28 的 W 与授权，只有一条双向路径。局域网主机起 UDP 回显；A 的一个套接字每秒 5 次发 1000 字节的回显，流建立后（至少 10 次应答）使 W 的上行网卡 down。A 快照的 `destinationStates` 出现 `state = fallback`、`unreachable` 为 W 的项（40 秒内）后，A 新开一条 UDP 流到局域网主机，经默认路由得到应答；随即恢复 W 的网卡（整段中断不超过 45 秒，在 UDP 映射 60 秒空闲超时之内）。中断期间（掉线 1 秒后到恢复前）原流发出的包一个都不应答，局域网主机日志里也没有这些包（不得改为普通 Data 绕过 W）。`destinationStates` 重新出现 `active` 的项后 30 秒内原流重新应答，并在随后 6 秒内 W 上行网卡的收、发字节都不少于应答数 × 1000 字节 × 1.7（回程经 W）。规范 §17.2.9「回落、回切及审计」。 |
| E32 | anixcore 经 PUT /v1/mesh 同时下发两个自动地址网络：互不拒绝、各得一个地址并装在网卡上，固定地址网络与所选网段重叠时被拒，重启后取回原地址 | R29 | 启用 | 两个旧网（`eu-auto-1`、`eu-auto-2`），各有固定地址的引导成员 `10.144.1.1/24`、`10.144.2.1/24`；受管的 anixcore（`anixcore/profile-auto-address` 构建，状态接口列出 `mesh_auto_address`）在同一次 `PUT /v1/mesh` 里下发两个留空 `node.address` 的网络。两个网络都不被拒（不得因占位地址 `0.0.0.0` 报 `address_in_use`），60 秒内 `GET /v1/mesh` 里各自的 `address` 为所在网段内的地址（带前缀、不是引导成员的地址）、`address_acquisition` 为 `ready`，两块 `anixmesh-` 网卡上的地址与之一致，与引导成员互相 ping 通；状态目录 `addr/` 下每个网络一个 0700 目录。再下发第三个固定地址 `10.144.1.77/24` 的网络：它因与第一个网络所选网段重叠被拒（`route_overlap`，地址恰为 `10.144.1.77` 时为 `address_in_use`），两个自动地址网络的地址与状态不变。停止并重新启动 anixcore、再次下发后，两个网络取回原来的地址。仅 Linux、IPv4；规范 §15.10.3 第 3、5 条、§15.4 |
| P01 | 两地区各两台边界节点经骨干互联，跨地区互访 | R18、R19、R22 | 待启用 | 骨干逻辑已合并（#342），但开源构建没有骨干链路实现（`engine-outbound` 只有注册接口），实际链路场景在闭源构建中运行；边界节点只能由 anixcore 受管模式启动 |
| P02 | 一台边界节点下线后跨地区流量改走同区另一台边界节点 | R19 | 待启用 | 同 P01 |
| P03 | 地区间直连劣化时经第三地区绕行，恢复后切回 | R19 | 待启用 | 同 P01，另需第三地区；netem 制造劣化 |
| P04 | 宿主组网关通告组地址段，网关下线后改走备用网关 | R10、R21、R25 | 启用 | 网关在线时备用网关不通告、流量不经备用网关；网关主机崩溃（进程强杀、网卡断开）后备用网关在状态行 `standing_in` 中出现，成员 90 秒内重新到达组内主机且流量经备用网关；网关主机的主机锁被另一进程占用（告警 `subnet_router_lock_held`，`ip_forward` 保持 0）或网关无法开启转发（`/proc/sys` 只读）时，网关状态行 `advertising`、`standing_in` 不含组地址段并在标准错误告警 `advertise_withdrawn`，备用网关 10 秒内（3 秒稳定等待加状态刷新）出现在 `standing_in` 与 `advertising`、流量经备用网关而不经网关；两者都解除并重启网关后，网关自己开启 IPv4 转发、重新通告、备用网关退出；网关主机未开 IPv6 转发时，IPv6 组地址段由网关告警 `ipv6_forwarding_off` 并留给备用网关，成员经备用网关到达组内 IPv6 主机；不识别该组的成员通告组内的 /32 时，认识该组的节点不将其装为系统路由（冲突不选路），到该地址的流量仍经网关、不流向该成员 |
| P05 | 旧版节点与我方节点黑盒互通（两种模式） | R1、R2 | 待启用 | 已在独立的互通工作流中运行（[组网互通测试](mesh-interop.md) 的 I01–I04），不进入本工作流的必过项；该工作流需要的仓库变量见[人工介入](manual-intervention.md) |
| P06 | 旧版节点留在旧网，经我方桥接节点访问区域网络 | R1、R30 | 待启用 | 等 P05 与桥接迁移（规范 §15.11）；旧版节点不得加入区域网络 |
| P07 | 自定义路径：全为我方途经点时严格按路径转发 | R8 | 启用 | A 到 B 指定经 C；以 C 的底层网卡字节数确认流量经 C，A 的状态行 `paths` 为 `active`；对照：A 到 D 不经 C |
| P08 | 自定义路径途经点不可达时回落默认路由并报告 | R9 | 启用 | 路径生效后强杀途经点：A 仍到达 B，状态行 `paths` 为 `fallback` 且 `unreachable` 为途经点地址 |
| P09 | 外部网络桥接：白名单成员经桥接节点访问外部网段，其余被丢弃 | R36 | 启用 | 桥接节点是 anixcore 受管节点（配置不写任何开关：外部桥接自内核 0.4.0 起默认开启，节点只在装入带桥接的网络时持有主机锁），经 `PUT /v1/mesh` 下发，先取本机静态公钥再下发含本机的成员清单；`GET /v1/mesh` 的 `externalBridge.allowCount` 为 1；白名单成员到达外部主机（外部主机没有回组网的路由，只能靠桥接的地址转换应答）；白名单外成员 15 秒无应答；外部主机即使有回组网的路由也不能新建连接 |
| P12 | 受管节点经认证的 PUT 下发自定义路径与途经点开关，热更换路径后经途经点转发 | R8 | 启用 | A 与途经点 C 都是 anixcore 受管节点（配置不写任何开关：自定义路径自内核 0.4.0 起默认开启），先确认 `GET /v1/status` 的 `features` 含 `mesh_paths`；`routing.paths`（A）与 `node.waypoint_relay`（C）经 `PUT /v1/mesh` 下发，先取静态公钥再下发含全体成员的清单；`GET /v1/mesh` 的路径状态为 `active` 且 A 到 B 的流量经过 C 的上行；去 D 的流量不经 C；第二次 PUT 把路径换成 D 后，路径状态仍为 `active`，去 D 的流量改经 C，去 B 的不再经 C |
| P13 | 受管节点运行中热更换自定义路径，同一 TCP 连接不断且流量随路径改道 | R8 | 启用 | 拓扑同 P12，但 A 起初没有路径。A 到 B 开一条 TCP 连接（`tcp_stream.py`：每 50 ms 发一条带序号的 1000 字节记录，B 回显并逐条核对），全程只连一次；无路径时流量不经 C 的上行；`PUT /v1/mesh` 加上 A 到 B 经 C 的路径后同一连接的流量改经 C 且路径状态为 `active`；再 PUT 把路径换成 D 后 B 的流量离开 C；连接不复位、不关闭、回显不错乱，单条记录往返不超过 1 s；两次 PUT 前后 A 的 `anixmesh-<n>` 网卡 ifindex 不变，证明网络没有被重建（只看间隙分不清热更新与几秒内完成的快速重启）。`routing.policy` 的变更会重启受管网络，不在此场景内；内嵌引擎的 `mesh_set_paths` / `mesh_set_policy` 无法从实验床驱动，由进程内集成测试 `crates/outbound-mesh/tests/hot_paths.rs` 覆盖（三个嵌入式引擎在回环上，一条用户态协议栈 TCP 流跨过改路径、改策略、清路径，断言流不断、实例未重启、`paths[]` 与成员 `pathState` 随之变化） |
| P14 | 受管链路（全部节点 anixcore，发布默认值）上自定义路径严格按路径转发 | R8 | 启用 | P07 的受管对应：A、B、C、D 四个节点都是 anixcore 受管节点，配置不写任何开关（自定义路径自内核 0.4.0 起默认开启），先确认每个节点的 `GET /v1/status` 的 `features` 含 `mesh_paths`；`routing.paths`（A 到 B 经 C）经 A 的 `PUT /v1/mesh`、`node.waypoint_relay: true` 经 C 的 `PUT /v1/mesh` 下发，各节点先取静态公钥再下发含全体成员的清单。逐项对应 P07：以 C 的底层网卡字节数确认 A 到 B 的流量经 C，同时 A 的 `GET /v1/mesh` 中该网络 `paths` 的 `state` 为 `active`（轮询到截止时间，每轮重新读取字节数与状态）；对照：A 到 D 不经 C。P07 的全部断言都在 anixcore 上复现，没有只能独立运行才有的项 |
| P15 | 受管链路上自定义路径途经点不可达时回落默认路由并报告 | R9 | 启用 | P08 的受管对应，拓扑与下发方式同 P14：路径 `active` 后强杀途经点 C 的 anixcore 进程并断开其网卡：A 仍到达 B；A 的 `GET /v1/mesh` 中该网络 `paths` 恰为一项，`state` 为 `fallback` 且 `unreachable` 为 C 的虚拟地址（轮询到 90 秒截止）。逐项对应 P08，P08 的全部断言都在 anixcore 上复现。P07/P08 本身不覆盖、因此本场景也不覆盖的情形：途经点未开 `waypoint_relay`、热更换（热更换由 P12、P13 覆盖） |
| P10 | 内网域名：节点按后缀本机应答成员名字 | R28 | 启用 | 向固定解析地址查询：`名.地区.后缀`、`名.后缀`、裸名、面板下发名、重名返回全部地址、TCP、反向解析；不存在的名字 NXDOMAIN，后缀以外 REFUSED |
| P11 | OpenWrt 设备（官方 x86_64 rootfs 容器）安装软件包后入网并通告局域网 | R32、R35 | 启用 | 环境：官方 OpenWrt 25.12.6 x86_64 根文件系统容器（与 `openwrt.yml` 同一镜像摘要），共用宿主内核，非整机模拟、不走内核引导；无 netifd，procd 与 ubusd 在容器内运行（procd 非 PID 1，只作服务管理器）。容器不加 AppArmor 配置（`apparmor=unconfined`，路由器本身没有 AppArmor；docker 的默认配置禁止写 `/proc/sys` 下除 `kernel/` 以外的项，程序就无法切换 `ip_forward`），seccomp 保持 docker 默认，能力只加 `NET_ADMIN`。容器的网络命名空间接入实验床：一条 veth 到底层网段，一条到局域网主机（删除默认路由，回程只能靠路由器的源地址转换），网关起始 `ip_forward` 为 0。用设备自带的 `apk add --allow-untrusted` 本地安装 CI 构建的 `anixops-mesh` 与 `luci-app-anixops-mesh`（本地包未经 OpenWrt 密钥签名，依赖按发布源签名校验安装）；安装后断言文件、服务用户 `anixops-mesh`、状态目录 0700 属服务用户、默认关闭、防火墙区域 `anixmesh` 与开机自启。再用同一个本地测试面板（`test-panel.py`，在容器命名空间的回环上）以 `anixops-mesh enroll` 接入，设置 UCI 并经 `/etc/init.d/anixops-mesh start` 由 procd 启动；面板先下发无成员公钥的网络，取到设备的静态公钥后再下发含设备与远端节点的成员清单（受管网络，通告 `192.168.10.0/24`）。远端节点是普通 `anixops-mesh run`：状态行 `system_routes` 含该网段后 ping 局域网主机与路由器的组网地址；设备有表 `anixops_router_<网卡名十六进制>` 且 `ip_forward` 为 1；运行中的程序 `Uid`、`Gid` 为服务用户、无附加组、五组能力集只有 `CAP_NET_ADMIN`、`NoNewPrivs` 为 1；procd 的 `device` 与 `firewall` 两个实例在运行；防火墙规则出现且恰为 5 条（ping、tcp 与 udp 监听端口只自 wan、到通告网段与自通告网段只经 lan 区），`fw4 print` 能渲染出对应规则。`/etc/init.d/anixops-mesh stop` 后程序、虚拟网卡与路由表消失，`ip_forward` 回到 0，防火墙规则删除而区域保留，远端节点的该路由撤销且不可达；再启动后重新入网并可达，且没有再次 enroll、`device_id` 与静态公钥不变，程序仍以服务用户运行、五组能力集只有 `CAP_NET_ADMIN`。不加载 fw4 规则集（容器无 netifd，加载会改写其包过滤），规则以 UCI 与 `fw4 print` 校验；不断言崩溃重启与 LuCI 页面（后者见 `openwrt.yml`）；需要 `docker`、`--openwrt-image`、`--openwrt-packages` |

### 0.4 目标拓扑（P01–P04、P06、P09）

```text
 地区 eu（10.144.1.0/24）                 地区 ap（10.144.2.0/24）
   成员 e1 ── 边界 eb1 ═══╗       ╔═══ 边界 ab1 ── 成员 a1
          └── 边界 eb2 ═══╬═骨干══╬═══ 边界 ab2 ──┘
                          ╚═══════╝
   宿主组 172.20.0.0/24：网关 e1、备用网关 eb2，组内主机 vm1
   旧网 legacy：旧版节点 old1 ── 我方桥接节点 br1（同时在 eu）
   外部网络 172.30.0.0/24：桥接节点 eb1 的外部网卡（routes 不得落在 100.64.0.0/10 内，规范 §15.12）
   自定义路径：e1 → a1 经 eb2（eb2 下线后回落并报告）
```

每条骨干链路是两地区边界节点之间独立的底层网段，netem 可单独控制每条链路的延迟与丢包。

### 路径探测的进程内端到端（内核 0.6）

路径探测（规范 §14.1）在嵌入式引擎的隧道入口实现，命名空间实验床运行的 `anixops-mesh` 不含该入口，所以这部分的端到端用例在进程内运行，随 `engine-embedded` 的测试执行（`crates/engine-embedded/src/echo/transport/mesh_e2e_tests.rs`，需要 `mesh` 特性）：每个节点是一个真实的组网引擎（回环上，网段 10.144.0.0/24），链路经会逐块延迟转发的中继，隧道原始入口接在发起节点前。覆盖：

- 直连、默认中继、专用途经点（自定义路径）三种路径下，ICMP、UDP 高端口、TCP SYN 三种探测的逐跳应答：第 N 跳的来源只是路径上节点的组网虚拟地址（不在路径上的中继从不出现），终点应答来自目的成员；测得的往返不低于注入的链路延迟，且远跳大于近跳；
- UDP 端口不可达映射回发出数据报的流（载荷长度一致）；
- TCP SYN 先完成真实出站握手再释放：重传只拨号一次，释放时刻不早于真实握手可能完成的时刻；对端拒绝返回 RST，不可达返回 ICMP 主机不可达；
- 建连耗时配对比较（规范 §22.6 的 T3 验收第二项）：基线是 SYN 直接交给本地栈，候选是等待真实握手；每对断言「候选 − 基线 ≤ 同对路径往返 + 本地容差」。路径往返取该对前后两次 Echo 往返的较大者（出站 SYN 到 SYN-ACK 的往返在进程内无法单独取得，Echo 走同一路径）；本地容差固定为 60 ms，是本地调度两次开销（保存 SYN、释放 SYN）的宽松取值，相对注入的 60 ms 路径往返。

未覆盖：通告子网后的目的（网关经宿主内核转发，进程内引擎没有）与跨区（边界与骨干在闭源构建）；IPv6 由入口的单元测试覆盖。

## 原生协议

`mesh-native-e2e.yml` 跑默认构建（含 feature `mesh-native`）的 `anixcore`，`native.py` 先核对 `mesh_native_protocol_v1` 已列出、未下发 `native` 节时原生协议不启动，再：经管理接口下发 `native` 节、证书与网络图，`native_signer.py` 代替面板签发（编码器是 `mesh-native-graph` 向量的 Python 参考实现，CA 密钥是公开的测试标签）。不在场景表内，不进 `mesh-e2e` 的结果；改动相关路径的 PR 触发，不是必需检查。

| 场景 | 拓扑 | 通过条件 |
|---|---|---|
| `direct` | 两节点同网段 | 兼容平面 → `preparing`（证书与图生效，兼容平面不中断）→ `active`（只监听原生端口；ping、TCP、内网域名经原生平面）→ `off`（回到兼容平面并互通） |
| `relay` | 三节点，A、B 底层互不可达，C 为中继 | 同上，`active` 时 A、B 的会话路径为 `relay` |
| `embedded`（`--host`） | 客户端嵌入式引擎（仅测试用的宿主程序 `mesh_native_host`，engine-embedded 的 example，不发布）与一个节点；另有带假解析器和同地址诱饵的上游机器 | 兼容平面 → `preparing` → 请求、证书、网络图 → `active`（ping、TCP、UDP、内网域名经原生平面）→ 迟到的 `preparing` 不降级 → 引擎无法启动时隧道外无任何组网地址或域名的包 → 恢复 → `off`。客户端的虚拟网卡移入只跑应用的命名空间，引擎套接字留在隧道外 |

`active` 后 `relay` 场景不先发业务流量，只等 A、B 的状态各出现一条与 C 的 `udp` 会话：引擎须主动与中继建立链路会话，经 C 的路由由此而来。

仍用测试签名器：面板真实签发字节的验收（组网任务清单 K11）未覆盖。

## 本地运行

需要 root。先构建节点程序（CI 之外仅供排查）：

```sh
cargo build --release -p mesh-node --bin anixops-mesh
sudo python3 .github/scripts/mesh-e2e/scenarios.py --binary target/release/anixops-mesh --only E01,E03
python3 .github/scripts/mesh-e2e/scenarios.py --list
```

`--repeat N` 重复全部选中场景 N 轮；`--results F` 写出 JSON 结果（含待启用场景及其等待项）；`--keep` 保留配置与日志目录；P11 另需 `--openwrt-image` 与 `--openwrt-packages`（见上，镜像由 `openwrt-prepare.sh` 准备）。

## 完成标准

- 工作流合并到 `main`，定时运行连续多轮无偶发失败。
- 项目需求表各条的审计列引用对应场景编号。
- 内核 0.4 RC 清单把「组网端到端」列为必过项；某场景仍为待启用时，对应功能在发布说明中标为未启用。
