# 组网外部网络桥接（`crates/mesh-bridge`）

规范：`docs/protocols/intranet-mesh.md` §15.12（需求 R36，内核 0.4）。配置字段见 `docs/architecture/mesh-module.md`，状态字段 `externalBridge` 与摘要算法见 `docs/architecture/mesh-status.md`。

本文只说明内核侧的实现。公开文本与界面中统一称「外部网络」，不出现任何第三方组网软件的名称。

## 范围

- 只用于 Linux 完整节点：源地址转换与连接跟踪用系统的 nftables 实现。其他平台不列出能力 `mesh_external_bridge`，Agent 不向它们下发 `external_bridge`。
- 本 crate 负责规则、转发、连接跟踪、锁与探测；配置类型与校验放在 `outbound-mesh`，接入网络配置、路由通告、启停、状态与能力名见下文「接入」。

## 配置校验（`config`）

`external_bridge { interface, routes, allow }` 是每个网络的顶层字段（与 `subnets`、`routing` 同级，规范 #332 V4），拒绝未知字段。任何一项不合规，整份网络配置以 `invalid_argument` 拒绝，原因码如下：

| 原因码 | 条件 |
|---|---|
| `external_bridge_interface` | 网卡名为空、超过 15 字节、为 `.` 或 `..`，或含 ASCII 字母、数字、`-`、`_`、`.` 以外的字节 |
| `external_bridge_no_routes` | `routes` 为空 |
| `external_bridge_too_many_routes` | `routes` 超过 64 项（与面板上限相同） |
| `external_bridge_too_many_allow` | `allow` 超过 1024 项（面板至多 256 个来源，每个展开为一个前缀，留余量） |
| `external_bridge_syntax` | 不是地址或 `地址/前缀`，或为 IPv4 映射的 IPv6 地址 |
| `external_bridge_host_bits` | 前缀以下的主机位不为零（如 `192.168.1.5/24`） |
| `external_bridge_default_route` | 前缀长度为 0 |
| `external_bridge_not_intranet` | 不在 §15.4 白名单内（10/8、172.16/12、192.168/16、100.64/10、fc00::/7） |
| `external_bridge_overlay_range` | `routes` 中的网段（非单个地址）与 100.64.0.0/10 或 fd7a:115c:a1e0::/48 重叠或覆盖它们；这两个范围内只允许单个地址（/32、/128） |
| `external_bridge_allow_overlaps_route` | `allow` 中的条目与某条 `routes` 重叠 |
| `external_bridge_same_interface` | 外部网卡就是本网络的组网网卡 |
| `external_bridge_route_overlaps_mesh` | `routes` 与本网络的虚拟子网或本机虚拟地址重叠 |
| `external_bridge_not_supported` | 本节点不是 Linux 完整节点（`role = full`） |

不带前缀的单个地址按 /32、/128 处理。通过校验后两份名单按规范化 CIDR 文本去重排序，即摘要使用的顺序。

`routes` 并入字段 5 时仍走组网模块对 `subnets.advertise` 的既有检查（白名单、与虚拟子网不重叠）；100.64.0.0/10 内单个地址的例外只属于桥接配置，不放宽 `subnets.advertise` 本身。

## 防火墙规则（`ruleset`）

每个组网网卡一张 `inet` 表，名为 `anixops_bridge_` 加网卡名字节的十六进制（不同网卡名不会共用一张表）。每次应用都在一个 `nft -f` 事务中整表替换：新名单要么全部生效，要么加载失败、旧规则原样保留。

| 链 | 钩子 | 规则 |
|---|---|---|
| `forward` | filter forward | 组网网卡 → 外部网卡：来源在 `allow`、目的在 `routes` 的放行；其余全部丢弃并计入 `source_denied`。外部网卡 → 组网网卡：只放行我方发起连接的回程（`established,related`），其余丢弃并计入 `inbound_denied` |
| `input` | filter input | 从外部网卡进来、目的为本机在该网络中的虚拟地址的新连接丢弃并计入 `inbound_denied` |
| `postrouting` | nat postrouting（srcnat） | 组网网卡 → 外部网卡、来源在 `allow`、目的在 `routes` 的流量做 `masquerade`，源地址变为本节点在外部网络中的地址；回程由连接跟踪还原 |

- 来源检查在 `forward` 链，先于源地址转换（规范 §15.12 第 4 条）。检查对每个包生效，不只是新连接：名单去掉某个来源后，该来源已有的连接也随即中断。
- 名单中被其他条目覆盖的条目（如宿主组地址段内的单个成员地址）在集合中省略，因为 nftables 区间集合不接受重叠元素；摘要仍按下发的完整名单计算。
- 规则只放行或丢弃本表涉及的流量，从不修改其他表与链。nftables 中一张表的放行不能推翻另一张表的丢弃：主机上若另有防火墙在 forward 方向默认丢弃（例如某些容器运行时或主机防火墙的默认策略），桥接流量会被它丢弃，见 `docs/manual-intervention.md`「外部网络桥接节点的主机防火墙与 IPv6 转发」。
- 桥接节点不在外部网络中通告我方任何网段，也不修改外部组网软件的配置（规范 §15.12 第 2 条）。

## 应用、转发与状态（`apply`、`status`）

- `Bridge::apply` 先检查与本网络的冲突，再按需打开 IPv4 转发，然后加载规则。只有规则全部加载成功后才更新 `status()`（即 `externalBridge`）；失败时保留旧规则与旧状态，并给出告警 `external_bridge_apply_failed`（附 nft 的错误输出）。
- 一个 `Bridge` 第一次应用时，若本机已有同一组网网卡的表（同一节点上一个进程留下、未经启动清理），读出其中名单作为旧名单，整表替换后按下文删除收窄部分的连接跟踪条目，此后由该 `Bridge` 负责拆除。
- `Bridge::remove` 删除整张表；之后 `status()` 为 `None`（状态接口中为 `null`），面板以此释放桥接相关资源。`Bridge` 被丢弃时也会尽力删除。
- IPv4 转发由全进程共用的 `Forwarding` 管理：第一个带 IPv4 `routes` 的桥接安装时，若 `/proc/sys/net/ipv4/ip_forward` 为 0 则置 1；最后一个桥接拆除后，只有当初是本进程打开的才恢复为 0。原本就打开的保持不变。转发原值为 0 且桥接带 IPv4 `routes` 时，安装桥接前先把标志 `ipv4_forward_was_off` 合并写入活动标记（只增不减，已有内容保留），崩溃后清理据此写回 0；受管模式下最后一个持有者写回 0 成功后，在持锁状态下清除标记里的该标志（标记读写在进程内串行），以免之后运维自己打开转发（如 Docker）时，退出或崩溃清理把它改回 0。
- IPv6 转发从不修改：打开 `net.ipv6.conf.all.forwarding` 会让 Linux 在 `accept_ra = 1` 的网卡上忽略路由通告，主机自己的 IPv6 默认路由可能因此失效。桥接带 IPv6 `routes` 而 IPv6 转发未打开时，给出告警 `external_bridge_ipv6_forwarding_off`，IPv6 条目在运维人员打开转发前不生效。
- **连接跟踪（#356 复核 X3）**：源地址转换与「只放行回程」都依赖连接跟踪。名单或通告地址收窄、桥接拆除时，删除做过源地址转换（连接跟踪状态带 `IPS_SRC_NAT`，即经桥接 `masquerade`）、原始方向来源属于被移出来源（或仍在名单内的来源、目的属于被移出的通告地址）的连接跟踪条目，否则已建立的连接会继续经桥接通信直到条目超时。内核经 ctnetlink 直接读取并按条目自己的原始元组与 zone 删除，不依赖 `conntrack` 程序。删除失败时新规则已生效（逐包来源检查照常丢弃），但 `externalBridge` 保持旧值并告警 `external_bridge_apply_failed`（详情以 `conntrack:` 开头），待删除的范围保留到下一次应用或拆除时重试；拆除时同样在条目删除成功后才置为 `null`。启动清理先读出残留表中的名单再删表，然后删除对应的条目；残留表的名单读不出时照样删表，并报错而不扩大删除范围。
- **规则清理（规范 §15.12 第 9 条）**：`cleanup_all` 列出本机全部 nftables 表，删除 `inet` 族中名称为 `anixops_bridge_` 加偶数位小写十六进制（至多 30 位）的表，即本模块的标记，全部在一个事务中完成；其他表（包括名称相近但不符合该格式的表、其他族中同名的表）一律不动。没有安装 `nft` 的主机视为没有残留。节点程序在主机级标记 `/run/anixops-mesh-host/bridge-active` 存在时（即本机装过桥接）于启动时、建立任何组网网卡之前持锁调用一次，清除上一次运行（含崩溃）残留的规则；退出时先丢弃各 `Bridge`，有标记时再调用一次。没有标记时不调用，本机从未桥接时节点不碰 nftables 与连接跟踪（见「接入」第 3、4 条）。崩溃后的 IPv4 转发：活动标记记有 `ipv4_forward_was_off` 时（桥接安装前转发为 0），清理在表与连接跟踪条目都清除之后把转发写回 0，写不回则标记保留（不含待删名单）等待下次清理；标记没有该标志（转发原本就开着、没有记录的旧标记，或转发已由本进程写回并清除了标志）时不改转发，见 `docs/manual-intervention.md`。
- `Bridge::counters` 读取两个丢弃计数（`source_denied`、`inbound_denied`），供状态与诊断使用。
- **能力探测（#357 复核 Y1）**：`probe` 在一个事务中建立并随即删除测试表 `anixops_bridge_probe`（不符合标记格式，清理不会动它），表中含 `inet` 族源地址转换（`masquerade`）、`ct state` 与区间集合。内核不支持（如 5.2 之前没有 `inet` 族 NAT）或没有 `nft` 时失败，此时不声明能力。
- **主机目录（规范 §15.12 第 9 条）**：锁文件 `host.lock` 与活动标记 `bridge-active` 都放在目录 `/run/anixops-mesh-host/` 中，目录权限 0700。OpenWrt 的 init 脚本以 root 预先创建，属主为服务用户；其他 Linux 上由 root 进程自行创建（0700，属主 root）；非 root 进程从不创建，目录缺失按取不到锁处理。打开目录时带 `O_NOFOLLOW | O_DIRECTORY`，再 `fstat` 校验：必须是目录、组和其他用户不可写、属主为当前有效用户（有效用户为 root 时不查属主）；否则按取不到锁处理，原因写进告警 `detail`。目录内的文件一律经目录描述符以 `openat`/`unlinkat` 访问，带 `O_NOFOLLOW`，打开时不带 `O_TRUNC`，并用 `fstat` 校验为普通文件、硬链接数为 1、属主为当前有效用户或目录属主（替换写入在校验通过后才 `ftruncate`）；root 在属主不是 root 的目录中新建（或写入、加锁 root 先前留下的）文件时用 `fchown` 交给目录属主，使服务用户仍能打开（`judge_owner`）（`mesh_bridge::hostdir::HostDir`，首次使用时才打开，什么都不需要的进程不碰主机）。旧路径兼容（本变更之前的版本使用旧路径，0.4.x 内仍读取，0.5.0 移除）：旧路径 `/run/anixops-mesh-host.lock` 与 `/run/anixops-mesh-bridge-active` 仍被识别。取锁顺序固定为先新锁后旧锁，持有需两把都取到；旧锁文件不存在时：root 在属主不是 root 的主机目录中不创建旧锁，无权创建（非 root、`EACCES`）时也不创建，只用新锁；旧锁文件存在但打不开（例如降权进程遇到 root 的旧锁）则按取不到锁处理，`detail` 写明路径与处理办法。任何取不到锁的情形（含主机目录内锁文件的 `EACCES`、`flock` 失败）都带原因告警 `external_bridge_lock_held` / `subnet_router_lock_held`。旧标记按残留处理：持锁清理成功后删除（降权进程读不了也删不了 root 留下的旧标记，错误写明原因，须由 root 执行 `restore-host`，OpenWrt 的 init 脚本在启动服务前执行它）；无权删除时错误写进 `external_bridge_cleanup_failed` 的 `detail`，下次启动再清理。旧标记含 `lost`（桥接表的名单读不出，见下）时，清理先把它并入新标记并落盘，之后才删除旧标记；新标记写不下则旧标记保留。新版本只写新标记。
  - 运行时根目录：`/run` 是目录时用 `/run`，否则（OpenWrt）用 `/var/run`；旧锁与旧标记同此规则；`anixops-mesh host-dir` 打印本机的主机目录路径。以下写作 `/run/...` 的路径在没有 `/run` 的主机上均指 `/var/run/...`。
- **主机锁（#357 复核 Y2）**：`HostLock::acquire` 对 `/run/anixops-mesh-host/host.lock` 加 `flock`（单次不等待；等待由调用方决定：启动清理用 `acquire_waiting`，装入桥接用 `take_bridge_lock_waiting`，见启动与网络），进程结束时由内核释放，崩溃不留死锁。取不到锁说明同一主机上另有节点程序在持锁（运行桥接或子网通告），或主机目录不可用：该进程不装桥接、不做清理，并对带 `external_bridge` 的网络告警 `external_bridge_lock_held`，避免第二个进程悄悄删掉第一个进程的表。持锁的时间只有桥接存在的时间（见启动与网络），不与进程同寿，所以只做代理或子网通告的 `anixcore` 不会挡住同宿主的 `anixops-mesh run`。
- `nft` 只从固定路径查找（`/usr/sbin/nft`、`/sbin/nft`、`/usr/bin/nft`），以空环境运行，不经 `PATH`。

## 接入（`outbound-mesh`、`apps/mesh-node`）

1. 配置：`external_bridge` 的类型与校验在 `outbound_mesh::bridge`（`mesh_bridge::config` 为其别名，避免两个 crate 互相依赖）。网络配置 `MeshConfig.external_bridge` 为顶层可选字段；只有 `role = full` 的 Linux 节点接受，其他情况整份配置以 `external_bridge_not_supported` 拒绝；其余原因码见上表。
2. 通告：校验通过后 `routes` 与 `subnets.advertise` 合并去重，作为本节点路由信息字段 5，并照常检查不与虚拟子网重叠；`MeshSettings.external_bridge` 保存校验后的结果。
3. 开关：外部网络桥接自内核 0.4.0 起默认开启（2026-12-04 维护者决定；0.3 与 0.4.0-rc.1 默认关闭）：`anixcore` 省略 `mesh_external_bridge` 即等同 `true`（`ManagedMesh::open_with_options(dir, true)`）。开启不等于生效：没有网络带 `external_bridge` 节时不安装任何规则，也不持有主机锁。Linux 上进程启动时只做一次 nftables 探测（单个事务，不取锁）并检查主机目录可用，成功后声明 `mesh_external_bridge`；主机锁只在一次经认证的 `PUT /v1/mesh` 装入至少一个带 `external_bridge` 的网络时才取，没有任何网络带桥接时释放，退出时也释放（见下文启动）。运维写 `"mesh_external_bridge": false` 可恢复旧行为。关闭时不探测、不调用 `nft`、不读写转发开关与连接跟踪，不列出 `mesh_external_bridge`，带 `external_bridge` 的网络以 `start_refused`（`external_bridge_unsupported`）失败。开关只决定是否探测与声明能力：`HostLock` 同时保护 Linux 子网通告（#379 的 `anixops_router_` 表），由子网通告按自己的条件获取，与桥接开关无关；同一进程内桥接与子网通告须共用同一把锁（`flock` 按打开的文件计，同进程再开一次也会取不到）。
4. 启动：主机级标记文件 `/run/anixops-mesh-host/bridge-active`（`mesh_bridge::lock::ACTIVE_MARK_PATH`）表示本机可能装有桥接表。它与 nftables 表同样在重启后消失；任何节点程序在第一次安装桥接之前写入并落盘（0600，不跟随链接），只在 `cleanup_all` 成功后删除，所以可能留表时标记一定存在。节点程序启动时：
   - 没有标记且开关关闭：不取锁，不碰主机（开关开启而没有标记：不取锁清理，只做探测）。
   - 有标记（无论开关）：先取 `HostLock`，取到后调用 `cleanup_all` 并删除标记，再建立任何组网网卡。这样上一个进程（可能用另一个状态目录）崩溃留下的表，不会按旧名单桥接本进程同名网卡上的流量。只试一次锁，不等待。取不到锁且错误是锁被占用（`WouldBlock`）时，标记归持锁者：每个持锁者在取锁时先清理，并只在持锁期间保留标记，所以「标记在、锁被活着的进程占着」就是同宿主的子网路由（或另一个节点程序的桥接）运行中，本进程不清理、不删标记、不等待、不告警，继续探测并声明能力。只有主机目录不可用才在顶层给出 `external_bridge_lock_held`。
   - 开关开启（默认）：有标记时先取锁清理，再调用 `probe`（单个事务建表删表，只用自己的探测表 `anixops_bridge_probe`，不是桥接表，所以不取锁）并检查主机目录可用（尝试取一次锁并立刻放开，不等待）；成功才在 `features` 中列出 `mesh_external_bridge`。探测失败只在启动时打印一行说明（没有 `nft` 时是 `nft was not found`），主机目录不可用（非 root 且目录缺失等）只打印一行并不声明能力，二者启动时都不给任何网络加告警；主机目录不可用时，带 `external_bridge` 的网络在状态里带 `external_bridge_lock_held`（`detail` 为目录问题），没有桥接的网络与顶层不带。启动从不等锁。探测之后不持锁。
   - 取锁与释放：`PUT /v1/mesh` 里的某个网络（含已运行的网络重启）要装桥接时，进程才取主机锁（锁已被本进程的子网通告持有时共用，不等）。锁被另一个进程占着时，在 `spawn_blocking` 线程里等待约 1 秒（间隔约 200 毫秒，共 6 次，只在锁忙时重试；`take_bridge_lock_waiting`），以免另一个进程的启动清理、刚启动的子网通告造成该网络一直拒绝到下一次 `PUT`；仍取不到则该网络 `start_refused`（`external_bridge_lock_held`），内核不再自行重试，也不依赖 Agent 重推，下一次 `PUT` 再试。多个桥接网络各自最多等一次。两种等待的区别：启动清理约 2 秒（10×200 毫秒），装入约 1 秒（6 次）。新取到锁时若有标记，先清理再装。锁按使用者计数，使用者是带桥接的网络与运行中的子网路由器（每个路由器一张凭据，其路由表删除之后才归还）：同一次替换后没有任何网络带桥接、也没有仍在运行的子网路由器时，先清理标记与表再释放锁，并忘掉路由器取锁的缓存结果，之后的桥接或路由器重新取锁（先清理再装）；子网路由器仍在运行时锁与标记保留，由最后一个路由器结束时释放（它与它的桥接同属一个网络时，网络被删除后两者一并释放）；进程退出时无论如何释放。放开时的清理失败不丢弃：设 `cleanup_failed`（`external_bridge_cleanup_failed`），锁与标记保留在本进程（更安全：别的节点程序不会取到锁后以为主机干净），下一次放开或下一个桥接装入（先重试清理，仍失败则该网络被拒）、重启时再清理。`PUT` 被管理接口的 15 秒请求超时取消时，已取到或稍后才取到的锁由守卫或取锁任务自己放开，不滞留到下一次 `PUT`。本进程因桥接取到锁后，此前因锁被占而被拒的子网路由的缓存拒绝被重置，之后的路由器共用该锁。
   - 取不到锁（另一进程持有，或主机目录不可用）时，只有带 `external_bridge` 的网络失败：`start_refused`（详情 `external_bridge_lock_held`），其 `alerts` 含 `external_bridge_lock_held`（`detail` 为原因：持锁的锁文件路径，或主机目录不可用的原因）、`externalBridge` 省略（未知）；没有桥接的网络与顶层 `alerts` 不带该告警，也不受影响。不带锁不装桥接规则。下一次 `PUT` 重试，取到后告警消除。
   - 启动清理取锁时（只在有标记时）只试一次（#559 复审 N-1：此前重试 10 次约 2 秒并在取不到时给出顶层告警，同宿主的子网路由持锁并保留标记时会被误当作崩溃残留）。锁被占用就是标记归持锁者，什么都不做；崩溃残留（标记在、锁空闲，`flock` 随进程退出由内核释放）则取到锁，清理。
   - 清理走 `cleanup_marked`：与 `cleanup_all` 相同，但找不到 `nft` 时报错而不是当作没有表（表可能仍在内核中，L2）；删表后连接跟踪条目删除失败时，返回尚待删除的来源与目的名单，由节点程序写入标记（`{"pending": [{"sources": [...], "destinations": [...]}]}`），下次清理连同当时读到的表一起处理（L3）。标记读不出时照常删除全部桥接表，但标记保留并报错。
   - 清理失败时标记保留（放开锁时的清理失败还保留锁，下次放开或装桥接时重试；#559 复审 N-3），在顶层与每个网络的 `alerts` 中给出 `external_bridge_cleanup_failed`（`detail` 为错误），各网络省略 `externalBridge`（L1、R3）。桥接表的名单读不出时（`CleanupError::lost`），表照常删除，标记写入 `lost`（错误说明）并保留：之后的启动清理即使成功也不删除标记、告警不消除，直到运维清除残留连接并手工删除标记（#460 复审 L-B）。
5. 网络：网络启动成功后以其组网网卡名、虚拟子网与本机虚拟地址调用 `Bridge::apply`；失败时停止该网络，失败码 `start_refused`，详情为原因码（安装失败为 `external_bridge_apply_failed: <nft 或内核的错误>`，本进程不能桥接时为 `external_bridge_lock_held` 或 `external_bridge_unsupported`）。配置更新只改 `allow` 时网络不重启，就地再次调用 `Bridge::apply`；失败时旧规则与 `externalBridge` 保留并告警 `external_bridge_apply_failed`，下一次 `PUT` 重试。其他改动（含 `routes`、`interface`）照常重启该网络。网络停止或被替换时先调用 `Bridge::remove`，再停网络；丢弃路径由 `Bridge` 的 `Drop` 尽力删除；进程退出时先丢弃全部网络（及其 `Bridge`），持锁且有标记时再调用一次 `cleanup_all` 并删除标记。
6. 状态：`networks[].externalBridge` 运行中为 `Bridge::status()`（尚未生效为 `null`），没有桥接或启动失败为 `null`，暂缓与锁被占用时省略；桥接的告警 `external_bridge_apply_failed`、`external_bridge_ipv6_forwarding_off` 并入该网络的 `alerts`。

## 验证

- 单元测试：配置校验（各原因码、面板示例、规范化）、摘要（`mesh-status.md` 的共用测试向量）、规则脚本、转发开关的引用计数与恢复、失败时状态不变。
- CI 作业「Mesh external bridge (nftables)」（`.github/scripts/mesh-bridge-netns.sh`）：在三个网络命名空间（成员、桥接节点、外部网络）中把规则加载进真实的 nftables，检查名单内来源可达外部地址且经过源地址转换（外部网络没有回到我方网段的路由）、名单外来源与非通告地址被丢弃并计数、外部网络即使有路由也不能发起到成员和桥接节点虚拟地址的连接、新名单整体替换、越界配置被拒且不影响已装规则、拆除幂等；模拟崩溃留下两张表后，清理只删除这两张，其他程序的表（含名称相近的表与 `ip` 族的同名表）保留，第二次清理无事可做；名单收窄后被移出来源的连接跟踪条目被删除、外部网络自身的条目保留，崩溃残留的条目在启动清理时删除（脚本用 `conntrack -L` 观察）。单元测试另覆盖启动清理（崩溃残留）、退出清理、能力探测与主机锁，以及开关关闭且无标记时对主机零调用、有标记时只清理一次、锁被占用时不清理并保留标记、开启时只在有标记后清理；CI 另检查探测成功且不留表。
