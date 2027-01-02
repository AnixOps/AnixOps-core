# 组网节点部署：接管、导入与安装

`anixops-mesh`（`apps/mesh-node`）是只含组网模块的独立程序。Agent、无 Agent 机器的一条命令安装和 OpenWrt 软件包都用它，接管与导入逻辑只有这一份（需求 R12、R13、R15、R31、R32、R35）。节点运行子命令 `run` 由组网模块提供，见 [组网模块设计](../architecture/mesh-module.md)。

本程序不包含任何其他组网程序的名称、路径或配置格式。识别一种现有程序所需的全部信息写在**接管数据文件**（profile）里，由部署层维护并在运行时用 `--profile` 传入。公开仓库只带一份虚构程序 `demo-meshd` 的样例：[`apps/mesh-node/testdata/demo-profile.json`](../../apps/mesh-node/testdata/demo-profile.json)。

## 子命令

| 子命令 | 作用 | 退出码 |
| --- | --- | --- |
| `run --config F [--interface N]` | 运行节点（Linux、macOS、Windows；macOS 网卡为系统分配的 `utunN`；Windows 网卡为 Wintun 适配器，`wintun.dll` 须与程序同目录，由服务管理器启动时以服务运行；监听的完整节点自动添加规则组 `AnixOps Mesh` 中的入站规则，通告子网时开接口级转发并以 WinNAT 转换 IPv4 虚拟网段，退出时撤销）：读取导入或面板写入的组网配置，绑定监听端口，创建 TUN 网卡（默认 `anixmesh0`），直到 SIGTERM/SIGINT。静态私钥取配置的 `node.private_key`，没有时用配置旁的 `<配置>.key`（首次运行生成，0600）。`managed` 网络的 `native_keys` 缺省、为空或不含本机公钥时暂缓（规范 §8.3.1）：不监听、不建网卡，输出一行 `{"state":"not_joined","reason":"native_keys_pending","static_key":…}` 后等待信号，退出码 0；Agent 上报公钥、面板下发含本机公钥的清单后重启服务即入网。状态行带 `static_key`（旧模式为 `null`）、最近一次被拒的非我方节点 `not_native`、已安装的子网路由 `system_routes`、`local_networks_read`（本机网卡网段是否已成功读取过；为 `false` 时不安装子网路由，规范 §15.4）与 `foreign_overlaps`（因与其他组网软件的路由重叠而保留在本地的通告子网）。与第三方节点的互通测试在 CI 中通过前，`run` 不列入 `capabilities`，安装器因此不会接管现有网络 | 0 收到信号正常停止；1 运行错误；2 用法或配置错误；3 端口或网卡被占用 |
| `restore-host` | 放回异常退出的节点留在主机上的改动：macOS 的转发开关与 pf 锚点、令牌；Windows 的接口转发、防火墙规则与地址转换对象；Linux 的桥接表与路由表、待清理的连接跟踪条目，以及标记记录开启前为 0 时的 `net.ipv4.ip_forward`（写回 0）。卸载脚本在停止服务后调用（Windows 在节点进程退出前会重试几次）。Linux 上有节点持有主机锁时拒绝执行，须先停止节点 | 0 完成（告警列在输出的 `warnings`）；2 失败 |
| `capabilities` | 输出版本、本构建支持的子命令（`commands`）和 `enroll` 除必选项外接受的选项（`enroll_options`：`ca-file`、`latency`、`regions`）、Linux 构建的设备子命令是否在状态目录归非 root 用户时切换身份（`identity_switch`，见 [`mesh-device.md`](mesh-device.md)「运行身份」）（JSON）。安装器只有在列表含 `run` 时才执行接管 | 0 |
| `detect --profile F` | 列出本机的现有安装（服务、启动脚本、自启行、手动进程、容器）。只输出参数名，不输出任何取值 | 0；2 用法错误 |
| `import --profile F [--out-dir D] [--report R] [--allow-unencrypted] [--address CIDR] [-- ARGS…]` | 按检测结果（或 `--` 后手动给出的命令行）生成我方配置和导入报告 | 0 全部可用；3 未发现；5 有需确认项；6 有无法自动迁移的实例 |
| `takeover --profile F --state-dir S [--dry-run] [--report R]` | 停用并停止现有安装，记录到 `S/takeover.json`。`--dry-run` 只列计划，但同样做改动前的检查 | 0 完成、已计划或无事可做；1 失败且已回滚，或在任何改动之前拒绝（`outcome` 为 `refused`，不写记录）；7 失败且回滚也失败 |
| `rollback --state-dir S [--forget-process PID… --confirm] [--report R]` | 按记录逆序恢复；`--forget-process` 见下文 | 0；7 部分步骤失败或记录无法保存 |

用法错误、数据文件错误和状态目录错误的退出码为 2，标准错误最后一行是一行 JSON：`{"error":"<类别>","detail":"…"}`。`detail` 只给人看。

## `run` 的输出

`run` 的标准输出是逐行的 JSON 对象，每行一个，标准错误同样每行一个 JSON 对象。消费方（Agent、安装器、OpenWrt 软件包、服务日志采集）按对象中出现的键区分种类，**必须忽略不认识的对象和不认识的字段**；新版本只新增对象种类与字段，不删除、不改义已有的（`docs/compatibility-surface.md` §4）。

标准输出：

| 对象 | 何时输出 | 字段 |
| --- | --- | --- |
| 转发状态 | 启动时一次，在第一条状态行之前 | `ip_forwarding`：`on`（已为通告子网打开本机转发）、`off`（需要转发但没有打开，原因见 `detail`）、`not_needed`（本节点不通告子网，或不是完整节点）；`detail`：字符串或 `null`，只给人看。Linux 的 `run` 用 nftables 路由通告的子网（需安装 `nft`）：取得主机级锁 `/run/anixops-mesh-host/host.lock` 后安装本网络的路由表并开启 IPv4 转发，此时为 `on`；退出时只要开启转发的是本节点，就把 `net.ipv4.ip_forward` 写回 0，即使运维在节点运行期间自己开启过；只转换并放行来源在本节点虚拟网段内的流量，且只对普通通告子网转换：宿主组地址段在 `forward` 链放行（`routes_*` 集合）、不在 `postrouting` 的转换集合（`nat_*`）内，只转发不做地址转换（规范 §15.7 第 3 条，组内虚拟机须把区域虚拟子网的路由指回本网关）；其他节点路由进组网的网段不转换，其内的主机需要回程路由；本节点的规则不能覆盖其他表或旧版 iptables `FORWARD` 链（例如容器运行时把策略设为 `DROP`）的丢弃，须在那套防火墙中放行组网网卡与局域网接口之间的转发；对宿主组地址段，运维须在宿主机防火墙中双向放行转发：组内主机发起、发往组网的新连接只由本表链的 accept 策略放行，宿主机的 `FORWARD` 策略为 DROP（例如 Docker）时这类连接会被丢弃；受管模式（`anixcore`）在 Linux 上做同样的事（共用同一把主机锁、活动标记与转发开关，见 `docs/architecture/mesh-module.md`「Linux 主机改动」），宿主组地址段同样只转发不转换；IPv6 子网只在系统已开 IPv6 转发时通告，否则告警 `ipv6_forwarding_off`，启动后才开启需重启节点；取不到锁（重试 10 次、间隔 200 毫秒）时告警 `subnet_router_lock_held`，为 `off`。没有局域网接口在其上的网段撤销通告并告警 `advertise_withdrawn`。宿主组地址段（本节点是该组网关或备用网关时）按同一规则判断：不承载时本节点不充当该组的网关，由另一台网关接管。macOS 对组地址段只开转发、不做地址转换（pf `nat` 规则只含普通通告子网，组内虚拟机须把区域虚拟子网的路由指回本网关，通常就是其默认网关；没有普通子网要转换时只改转发开关，不要求主规则集有 `nat-anchor "com.apple/*"`，也不启用 pf、不取令牌，运行中换来源也不改 pf）；Windows 节点不能承载宿主组（WinNAT 无法排除目的地），启动时让出全部组地址段并告警 `advertise_withdrawn`（同一段只告警一次，原因为 Windows 无法在不转换地址时承载，该组须有另一平台的网关），普通通告子网仍按 WinNAT 转换，行为不变；只有组地址段且没有监听端口的 Windows 节点不做主机改动，每个进程做一次遗留改动回收（只在回收期间持主机锁，随后释放并不带锁运行）。通告哪些网段按启动时的结果决定，启动后才开 IPv6 转发需要重启节点；节点每 30 秒重读转发开关，变化时告警 `forwarding_changed` |
| 状态行 | 状态变化时，内容不变不重复输出 | `interface`、`peer_id`、`neighbours`、`reachable`、`duplicate_id`、`static_key`、`not_native`、`address_acquisition`（仅申请自动地址的网络有值，取值同 `mesh-status.md` 的 `self.addressAcquisition`，其余为 `null`）、`refused`（握手阶段被拒的最近一条记录：`null`，或 `{"code": "security_mismatch"｜"secret_mismatch"｜"handshake_refused"｜"unencrypted_refused", "address": 对端底层地址或 null}`，不含密钥材料，见 `mesh-status.md`「握手阶段被拒的记录」）、`system_routes`、`local_networks_read`、`foreign_overlaps`（含义见 `docs/architecture/mesh-status.md`）；`advertising`（本机当前通告的网段，含担任网关的宿主组地址段）与 `standing_in`（作为备用网关代为通告的宿主组地址段，规范 §15.7）；`paths`：自定义路径状态，每项 `{id, to, via, state, reason, unreachable}`，取值同 `GET /v1/mesh` 的 `paths[]`（`mesh-status.md`）；`sync_oversize`：建桥前实测旧网规模用（规范 §11.2），`received`（`null` 或 `{"peer", "bytes"}`，收到的超限同步）、`undelivered`（120 秒内未取走连接图而关闭同步的邻居 ID 列表）以及累计计数 `oversize_calls`、`graph_timeouts`、`sync_errors`、`cut_graphs`、`refused_at_capacity`、`refused_over_budget` |
| 等待公钥 | `managed` 网络的 `native_keys` 不含本机时，代替状态行输出一次 | `state`：`not_joined`；`reason`：`native_keys_pending`；`static_key`：本机静态公钥 |

标准错误：运行中的告警为 `{"warning":"<种类>","detail":"…"}`（例如 `forwarding`、`firewall`、`host_changes`），不影响退出码；退出前的错误按上一节，最后一行为 `{"error":"<类别>","detail":"…"}`。`detail` 一律只给人看，不作解析依据。

## 检测（Linux）

| 来源 | 方法 |
| --- | --- |
| systemd 服务 | 单元目录中名称在 `detect.services` 里、或 `ExecStart` 运行 `detect.executables` 的单元；模板单元按 `*.wants/` 中已启用的实例展开。用 `systemctl show` 取单元文件、drop-in、`UnitFileState`、`ActiveState` |
| OpenRC / SysV / procd 脚本 | `/etc/init.d/` 下名称匹配或内容引用程序名的脚本；OpenRC 读 `command`、`command_args` 和 `/etc/conf.d/<名称>`，运行级别取自 `rc-update show -v`；procd 脚本（OpenWrt，首行含 `/etc/rc.common` 且含 `USE_PROCD=1`）的运行状态与进程号取自 `ubus call service list`，开机自启取自 `/etc/rc.d/S<数字><名称>`，所属软件包取自 opkg 或 apk 的文件清单，详见 [OpenWrt](openwrt.md) |
| 自启行 | `/etc/rc.local`、`/etc/crontab`、`/etc/cron.d/*`、`/var/spool/cron/**` 中启动该程序的行 |
| 手动进程 | `/proc/*/exe` 与命令行匹配、且不属于以上任何一项的进程。进程所在的 systemd 单元不是程序自己的服务（名称不在 `detect.services` 里，`ExecStart` 也不运行该程序，例如 `cron.service`、`rc-local.service`）时，只记为宿主单元，接管时只结束该进程，绝不停用或停止宿主单元 |
| 容器 | cgroup 属于容器的进程，以及镜像名匹配 `detect.images` 的容器。只报告，不接管 |

命令行优先取自正在运行的进程（最准确），其次取自服务定义。服务定义里有无法确定的变量展开、或服务启动的是包装脚本时，该实例标为「无法确定启动参数」，需人工处理；报告只给出参数位置，不输出参数取值。

读取的配置文件、单元文件和脚本单个不超过 1 MiB，配置目录不超过 64 个文件；超出时该文件或目录记为无法读取。

数据来源按程序所运行的系统选择，而不是看某个路径是否存在：`/proc`、`/etc`、`/var/spool/cron`、`/run/systemd` 只在 Linux 上读取（init 脚本、自启行与容器在其他 Unix 上也读取），macOS 只读进程表与 launchd，Windows 只读进程表、服务、计划任务与登录自启项。Windows 上这些 Unix 路径是系统盘根目录下的普通目录（如 `C:\proc`、`C:\etc`），任何本地用户都能创建，读取它们会让该用户伪造进程、自启行与导入的配置。

## 检测（macOS）

macOS 没有 `/proc`，进程从系统进程表读取：程序路径用 `proc_pidpath`，命令行与环境变量用 `KERN_PROCARGS2`（与内核保存的完全一致），实际用户与组用 `proc_pidinfo`，附加组按该用户登录时的组（`getgrouplist`，与 launchd 和登录 shell 给进程的组一致）。进程表中没有容器、cgroup 与网络命名空间，相关检查在 macOS 上不适用。

| 来源 | 方法 |
| --- | --- |
| 系统守护进程 | `/Library/LaunchDaemons/*.plist`，域 `system` |
| 用户代理 | `/Users/<用户>/Library/LaunchAgents/*.plist`（按用户安装的软件包管理器把服务放在这里），域为文件属主的 `gui/<uid>`；属主为 root 的文件忽略 |
| 所有用户共用的代理 | `/Library/LaunchAgents/*.plist`：每个登录用户各加载一份，只报告，不接管，列入需人工处理 |
| 手动进程 | 进程表中程序名匹配、且不属于以上任何任务的进程 |

任务文件用 `plutil -convert json` 读取（XML 与二进制格式都支持），读不出的文件跳过。`Program` 或 `ProgramArguments[0]` 的文件名在 `detect.executables` 里、`sh`/`bash`/`zsh`/`dash -c` 的命令以该程序开头、或 `Label` 在 `detect.services` 里时视为该程序的任务。是否已加载及其进程取自 `launchctl print <域>/<Label>`；是否被关闭取自 `launchctl print-disabled <域>`（`launchctl disable`/`enable` 的覆盖值优先于任务文件的 `Disabled` 键）。命令行优先取自任务的进程，其次取自任务文件。任务的进程是 launchd 给出的 pid 及其子孙进程（如 shell 启动的程序）；以相同命令行手工启动的另一份不算任务的进程。

## 检测（Windows）

进程从系统进程表读取：`CreateToolhelp32Snapshot` 列出进程与父进程，程序路径用 `QueryFullProcessImageNameW`，命令行用 `NtQueryInformationProcess`（按 C 运行库规则拆分），工作目录与完整环境变量从进程参数块读取（64 位），运行账户取自进程令牌（SID）。程序名比较不区分大小写，`name.exe` 与 `name` 相同。

| 来源 | 方法 |
| --- | --- |
| 服务 | 一次 PowerShell 查询 `Win32_Service`（名称、命令行、启动方式、状态、进程）。命令行运行该程序、或服务名在 `detect.services` 里（以包装程序启动的服务）时视为该程序的服务；服务的进程是服务进程及其子孙进程（包装程序可能经 `cmd` 再启动程序）。查询结果没有延迟启动标志时（较旧的系统），从服务注册表项的 `DelayedAutostart` 读取 |
| 计划任务 | 一次 PowerShell 查询 `Get-ScheduledTask`（路径、名称、状态、可执行操作）与任务计划程序服务的进程。某个操作的程序名匹配、或任务名在 `detect.services` 里时视为该程序的任务；运行中任务的进程是任务计划程序服务的直接子进程（数据文件点名的包装任务为其子孙进程） |
| 登录自启项 | 一次 PowerShell 查询：本机 `Run` 键（64 位与 32 位）、已加载配置的每个用户的 `Run` 键、公共启动文件夹与每个用户配置文件的启动文件夹（快捷方式读取目标、参数与工作目录），以及各项在 `Explorer\StartupApproved` 下的当前值。命令行的程序名匹配时视为该程序的自启项。不检测：未登录用户（配置未加载）的 `Run` 键、`RunOnce`、`Policies\Explorer\Run` 与 Winlogon 的 `Userinit`/`Shell`（后两者不受 `StartupApproved` 控制）；这些位置启动的原程序需人工停用（#330 复审 L2，下一个小版本补报告） |
| 手动进程 | 进程表中程序名匹配、且不属于以上任何一项的进程 |

未登录用户的 `Run` 键不在已加载的注册表中，不读取；其启动文件夹中的项只报告，列入需人工处理。经 `cmd /c` 等包装的自启项不识别，它启动的进程按手动进程处理。

## 导入（R13、R14、R15）

导入是单向转换，输出 `"type": "mesh"` 出站的 config v1（`config_version: 1`），每个网络实例一个文件，写入 `--out-dir`，权限 0600（含网络密钥）。设置的来源按「配置文件 → 环境变量 → 命令行」合并，后者覆盖前者；数据文件可声明列表项追加（`merge: append`）。一个目录中的多个配置文件各是一个实例，命令行只覆盖网络名相同的那个实例。

| 我方字段 | 规则 |
| --- | --- |
| `network.name` / `network.secret` | 原样导入；缺失或为空时无法迁移。密钥不进报告 |
| `network.kind` | 一律写 `legacy`（迁移中的现有网络，允许默认握手模式）。导入与接管不产生 `managed` 网络，也不提供把原版节点直接迁入 `managed` 网络的路径 |
| `network.secure_mode` | 原样导入；同一网络的各实例不一致时整网停止导入 |
| `network.cipher` | 规范化为 `aes-gcm`、`aes-256-gcm`、`chacha20`；没有完整性保护（如 xor）或无法识别的算法拒绝导入 |
| 关闭加密 | 默认拒绝；`--allow-unencrypted` 显式选择后以 `cipher: none` 导入并标为需确认 |
| `node.address` / `address_v6` | 必须在内网范围（10/8、172.16/12、192.168/16、100.64/10、fc00::/7），不能是网络地址或广播地址；未写前缀按 /24 并标为需确认；自动分配地址的节点无法迁移，除非用 `--address` 给出当前实际地址（R29）；`--address` 与原配置的固定地址不同时按 `--address` 导入并标为需确认（`address_overridden`） |
| `node.listen` | 只保留 TCP 和 UDP，简写（只写端口、地址或传输名）按数据文件的 `listener_shorthand` 展开 |
| `peers` | 只保留 TCP 和 UDP；没写端口且数据文件没有默认端口的对端需确认并跳过（`peer_port_unknown`）；地址在主机和端口之后还有路径或参数时，这部分不导入并标为需确认（`peer_options_dropped`）；同一主机另有其他传输地址时只记录；没有可用对端但有监听地址时按只等待连接的节点导入，两者都没有时无法迁移 |
| `subnets.advertise` | 只保留内网网段（规范化为网络地址）；带映射网段的实例无法自动迁移（R15）；公网网段不通告并标为需确认 |
| `routing.policy` | 延迟优先为 `latency`，否则 `hops` |
| `node.hostname` | 是一个 DNS 标签（字母、数字、连字符，最长 63 字节）时导入，否则需确认并使用系统主机名 |
| `node.mtu` | 1280–9000 时导入（等于默认值 1380 时不写），超出范围需确认 |
| `node.relay` | 原节点关闭中转时写 `false` |
| `routing.system_routes` | 只保留内网网段（规范化为网络地址）；其他网段需确认 |

原版节点（未换成我方内核的节点）一律留在 `legacy` 网络，经我方桥接节点与区域网络互通；换成我方内核之后，才能加入 `managed` 网络。部署层不提供跳过桥接、把原版节点直接加入 `managed` 网络的做法。

旧网不拆分，超大旧网不建桥（规范 §11.2「接收」与 §15.11.1）。桥接节点的旧网实例要接收原版节点对整个旧网的全量同步，上限为 4096 个节点、8 MiB。规模在桥接节点上实测，不在导入时估算（`import` 只看到本机一个原版节点的配置，看不到整个旧网）：

1. 桥接节点先以普通成员加入旧网：只加入 `legacy` 网络，不通告任何区域网段，也不加入区域网络。
2. 同步稳定后（加入后至少 5 分钟，且最近 2 分钟成员数没有变化），读取该网络在 `GET /v1/mesh` 应答中的 `networks[].alerts[]`。出现任意一条 `code` 为 `sync_oversize` 的告警即判定为超大旧网，不比较成员数：节点信息表最多保存 4095 个其他节点（规范 §12.3），超过上限的旧网在快照里也只显示到上限。该告警的 `detail` 前缀区分三种情况：`received:`（收到的同步重组或解压后超过 8 MiB 被丢弃，规范 §11.2）、`undelivered:`（连接图截短后仍送达不了、同步会话被关闭，规范 §12.2）、`capacity:`（节点信息表已满而拒收新节点或连接行、为直连邻居淘汰可达节点，或超过 16 MiB 存储预算，规范 §12.3）。同一网络可同时有多条。
3. 超大旧网：不启用桥接，桥接节点退出该旧网，向面板报告原因 `legacy_network_too_large`，`detail` 原样带上各条 `sync_oversize` 告警的 `detail`；不改原版节点的配置，也不尝试拆分。处理方式见 `docs/manual-intervention.md`「超大旧网不能直接建桥」：先挑一部分节点接管、迁入区域网络，旧网缩小到上限以内再建桥。
4. 未超限：再加入区域网络并通告区域网段，开始桥接。桥接期间出现 `sync_oversize` 告警时，同样报告 `legacy_network_too_large`，由管理员决定是否停用桥接。

部署层上报给面板的原因码：

| 码 | 含义 |
| --- | --- |
| `legacy_network_too_large` | 旧网超出单网规模（出现 `sync_oversize` 告警），不建桥或建议停用桥接；`detail` 为告警原文 |

这项检查由建桥的一方执行（Agent 按面板下发的桥接配置执行，或管理员手工操作时按上面的步骤）。`anixops-mesh` 的接管与导入不建桥，不做这项检查。

换成我方内核的节点加入区域网络时，在面板把本机的静态公钥列入该网络的 `native_keys` 之前，该网络处于 `native_keys_pending`（见 `docs/architecture/mesh-status.md`）：不建立链路，但 `anixops-mesh run` 不退出，服务保持运行。部署层、安装脚本与运维不应据此判定安装失败或回滚；以面板列入公钥后网络转为正常为准。

数据文件 `drop` 列出的设置按原因归类：出口、端口转发、本机代理、VPN 接入网关、访问规则为需确认；远程配置服务器和凭据入网为无法迁移；管理接口、压缩、原有内网域名、打洞、限速等只记录。数据文件未覆盖的键、参数和带 `env_prefix` 的环境变量一律列为需确认，不会被默默忽略。位置参数只按位置报告，不输出取值。报告中的对端和监听地址去掉用户名、密码和主机端口之后的部分。

### 导入报告

```json
{
  "report_version": 1,
  "tool_version": "0.2.0",
  "profile_label": "现有组网程序",
  "instances": [
    {
      "id": "systemd:example.service",
      "status": "ready | needs_confirmation | blocked",
      "origin": { "kind": "systemd", "unit": "example.service", "unit_file_state": "enabled", "active": true },
      "config_file": "/etc/example/a.toml",
      "output": "/etc/anixops-mesh/imported/systemd_example.service.json",
      "network": { "name": "office", "secure_mode": false, "encrypted": true, "cipher": "aes-gcm" },
      "items": [
        { "field": "network.secret", "status": "imported", "code": "imported", "message": "已导入（不在报告中显示）。", "source": "file /etc/example/a.toml: identity.secret" }
      ]
    }
  ],
  "notes": []
}
```

`items[].status` 取 `imported`、`dropped`、`needs_confirmation`、`blocked`；`code` 是稳定的原因代码，`message` 只给人看。`network` 供 Agent 跨机器比较同一网络各节点的模式是否一致。同一网络和地址被发现两次（例如服务和它的进程）时，后一个实例只带 `duplicate_of`。

## 自动地址的保存目录

仅在带 `profile-auto-address` 开关的构建里，自行添加网络可以把 `node.address` 留空，由节点自动选址（规范 §15.10.3；只支持 Linux 与 IPv4，其他系统拒绝这样的配置）。选定的地址保存在配置文件旁的 `<配置路径>.addr` 目录，例如配置为 `office.json` 时是 `office.json.addr`。

- **内容与权限**：目录由节点创建，权限 0700，属于运行节点的用户；其中 `profile-address-` 开头的文件按网络与设备实例 ID 各存一份，只含虚拟地址与前缀，没有密钥。目录是符号链接、不属于运行用户或对其他用户开放时，节点拒绝启动并写明原因，不会自动改权限；改回 0700 或删除该目录后再启动。
- **部署与迁移**：只复制配置不会带走地址；要保留同一个地址，连同该目录和同一个 `node.instance_id` 一起复制，并保证新位置的用户与权限符合上一条。设备实例 ID 不同时，保存的地址被忽略，节点重新选址。
- **升级与重装**：保留该目录，重启后取回原地址（E26）。
- **卸载**：`install-linux.sh --uninstall` 保留配置目录，该目录随之保留，重装后沿用原地址；`--uninstall --purge` 连同配置一起删除该目录，之后节点重新选址，地址可能与以前不同。
- **回滚**：`takeover` 的 `rollback` 只放回被接管的程序，不读写该目录；回到不带开关的构建后，该目录不再使用，也不会被删除，需要时手工删除。
- **手工删除**：停止节点后删除目录即可，下次启动重新选址，期间其他成员的地址不受影响。

由 `anixcore` 的 `PUT /v1/mesh` 下发的自动地址网络（`anixcore` 带 `profile-auto-address` 构建，仅 Linux、IPv4）不用配置旁的目录：每个网络的保存目录是 `mesh_state_dir`（缺省 `/var/lib/anixcore/mesh`）下的 `addr/<网络名摘要>/`，由内核创建，权限 0700，属于运行 `anixcore` 的用户，规则同上（符号链接或对其他用户开放时该网络启动被拒，状态 `failure.code` 为 `start_refused`）。它随 `mesh_state_dir` 一起备份、迁移与清除；`anixcore` 的卸载、回滚不单独处理它，删除 `mesh_state_dir` 才会丢失已选地址。

## 接管与回滚（R12）

顺序：备份将要修改的文件 → 关闭全部开机自启（`systemctl disable`，仍可被拉起的单元再 `mask`；`rc-update del`；`update-rc.d`、`chkconfig` 或 procd 脚本的 `disable`；自启行改为以 `#[anixops-mesh takeover] ` 开头的注释）→ 停止服务 → 对仍在运行的进程先 TERM、10 秒后 KILL → 确认没有残留进程。程序文件和原配置不删除，容器不碰。

每一步完成后立即写入 `state-dir/takeover.json`（0600，含被结束进程的命令行、完整环境变量、用户和组，以便回滚时以原身份原样重启）。任一步失败时，本次已做的步骤按逆序撤销，退出码 1；撤销也失败时退出码 7，记录只保留没撤销成功的步骤（以及它们需要的备份），之后的 `rollback` 只重试这些步骤。状态目录必须是本用户所有、其他用户不可写的真实目录（不是符号链接），而且从 `/` 到它的每一级上级目录都必须属于 root 或本用户、其他用户不可写（带粘滞位的目录如 `/tmp` 除外），否则拒绝执行。状态目录应使用默认的 `/var/lib/anixops-mesh/takeover` 这类只有 root 可写的路径，不要放在 `/tmp` 下或经符号链接的路径上（后者会被拒绝）。记录文件超过 1 MiB 时不会写入（否则回滚无法读回），该步骤按失败处理并回滚。每次读写锁文件、`takeover.json` 与 `backup/` 下的备份时，都从 `/` 起逐级以不跟随符号链接的方式打开目录并检查，再相对最后得到的目录句柄打开文件（写入先建临时文件，再经同一句柄改名；上次崩溃留下的同名临时文件会先删除），检查与读写之间无法替换。同一状态目录有锁（固定文件 `takeover.lock` 上的内核建议锁，打开时不跟随符号链接），不能并发执行；持有进程退出时锁由内核释放，锁文件保留，不存在需要判断或删除的陈旧锁。

OpenRC 服务只在有运行中的进程时才计划停止。宿主单元的 `Restart=` 不是 `no` 时，结束进程后先等待该单元的重启间隔再加 2 秒（取 `RestartUSec` 与下一次间隔 `RestartUSecNext` 中较大者；设了 `RestartSteps=` 递增间隔时取上限 `RestartMaxDelayUSec`，上限为 infinity 即视为未知），然后确认程序没有被再次启动；这项判定在结束任何进程之前完成，间隔未知或超过 60 秒时不作猜测，不结束任何进程即失败并回滚；结束进程途中失败时（某个进程结束不了），其余进程照常结束并全部记录，然后先等过该间隔再撤销（systemd 默认间隔为 100 毫秒，包装服务常见 1–30 秒；等待期间原网络已中断，上限 1 分钟以限制中断时长）。此类以包装命令启动程序的服务应写进数据文件的 `detect.services`，按程序自己的服务接管。`takeover` 本身不读取导入报告：R15 的拦截（远程配置、映射网段等无法迁移的实例）由调用方负责。安装脚本在导入退出码为 6 时终止；Agent 调用时也必须先执行 `import`，退出码为 6 时不得执行 `takeover`。

`rollback` 逆序恢复：重新启用并启动服务、恢复运行级别、恢复自启行（文件在接管后未被改动、且备份可读时从备份恢复，否则只还原被注释的那一行；该行已被手工还原时视为已恢复）、按原命令行、环境变量和身份（用户、组与附加组）重启手动进程；宿主单元（如 `cron.service`）不会再次启动它，因此宿主单元中的进程同样由本程序重启。systemd 主机上重启的进程在执行程序之前就放入独立的临时 scope（`anixops-mesh-restored-<pid>.scope`，新进程先等待，确认已进入 scope 后才继续），它和它派生的子进程都不随执行回滚的 SSH 会话或 Agent 服务一起结束；无法创建 scope 时进程照常运行，结果中注明。同一程序以相同命令行、相同用户、在容器之外且与原进程同一网络命名空间（接管时记录；旧记录与 PID 1 比较）中已在运行时（例如宿主单元已把它重新拉起）不再启动第二份。挂载命名空间不比较：带 `PrivateTmp=`、`ProtectSystem=` 等选项的单元，以及执行回滚的服务本身，都可能在独立的挂载命名空间中。命令行相同、但程序、用户、cgroup 或网络命名空间读不到（例如安全模块限制）的进程无法判断是否为副本，此时不启动，该步骤保留，之后的 `rollback` 重试。

macOS 上的顺序：备份任务文件 → 已加载的任务先 `launchctl bootout <域>/<Label>`（停止并卸载，有的系统版本卸载成功也报错，以 `launchctl print` 确认已不再加载为准）→ 开机仍会加载的任务再 `launchctl disable <域>/<Label>`（已被关闭、或覆盖值不存在且任务文件 `Disabled` 为真时跳过）→ 结束剩余进程。先卸载后关闭，是因为回滚逆序执行，而 launchd 不加载被关闭的任务：回滚先 `launchctl enable`，再 `launchctl bootstrap <域> <任务文件>`（已加载时跳过）。原来没有覆盖值的任务回滚后留下 `enable` 覆盖值，开机行为与原来一致（只有任务文件未关闭时才会被关闭）。属于已接管任务的进程由重新加载任务启动，回滚时不再单独启动；其他进程按原命令行、环境变量与身份重启。结束了任何进程后，先等 launchd 的默认限流间隔 10 秒再加 2 秒，确认没有未列入数据文件的任务把程序重新拉起。用户代理的 `bootstrap` 需要该用户已登录图形会话，否则该步骤保留，之后的 `rollback` 重试。原来没有覆盖值的任务回滚后保留 `enable` 覆盖值，此后改任务文件的 `Disabled` 键不再生效，需要关闭时用 `launchctl disable`。

Windows 上的顺序：运行中的服务先 `sc.exe stop` 并等待其停止（最长 30 秒）→ 自动、延迟自动或手动启动的服务再 `sc.exe config <名称> start= disabled` → 结束剩余进程（先 `taskkill` 请求关闭，10 秒后 `TerminateProcess`）。先停止后关闭，是因为 Windows 不启动被禁用的服务：回滚先恢复原启动方式，再 `sc.exe start`。驱动类服务（`boot`、`system`）只报告。服务的进程（含包装程序的子孙进程）由重新启动服务恢复，不单独重启；手动进程按原命令行、工作目录与环境变量重启。Windows 无法在没有密码的情况下以其他账户启动进程，因此由其他账户运行、或读不出运行账户的手动进程不会被结束：这项检查在第一步改动之前完成，发现即失败，由操作员手工停止。记录中保存手动进程的运行账户（SID），执行回滚的账户与之不同时（例如管理员接管、以 SYSTEM 运行的 Agent 回滚）不启动该进程，该步骤保留并报告，由原账户执行回滚，或手工启动后 `--forget-process`。结束了任何进程后同样先等 12 秒再确认。

计划任务：运行中的任务先 `schtasks.exe /End /TN <任务>` 并等待其不再运行（最长 30 秒）→ 未关闭的任务再 `schtasks.exe /Change /TN <任务> /DISABLE`。回滚先 `/ENABLE`，原来在运行的任务再 `/Run`（已在运行时跳过）；任务的进程由任务恢复，不单独重启。登录自启项按 Windows 自己的启动项设置关闭：在 `Explorer\StartupApproved\Run`（32 位 `Run` 键为 `Run32`，启动文件夹为 `StartupFolder`）下写入以 `03` 开头的值（`reg.exe add`），写入前再读一次，与检测时不同即失败；`Run` 值与快捷方式本身不改。回滚时该值仍是我方写入的值才恢复原值（原来没有则删除），已被他人改动时保留现状并注明。用户在接管后已注销、其配置不在注册表中时，以 `reg.exe load` 把该用户的 `NTUSER.DAT` 临时加载到 `HKU\anixops-mesh-<SID>`，在其中恢复后立即卸载；加载不了（例如配置文件夹找不到、文件被占用）时该步骤失败并保留在记录中，`rollback` 以退出码 7 结束，下次再试，不会当作「已被他人改动」。已关闭的自启项跳过。接管停用计划任务前以 `schtasks.exe /Query /XML` 导出任务定义存入记录（超过 64 KiB 不存），回滚启用后再导出比较（不计启用标志），不同时在报告中注明，需人工核对（`/Change` 会重新注册任务）。自启项启动的进程按手动进程结束与重启（同样只结束本账户的进程）。

在其他网络命名空间中运行的手动进程（例如用 `ip netns exec` 启动）不会被结束：回滚只能在主机网络中重新启动程序，无法放回原命名空间。程序自身服务中的进程不在此列（例如单元带 `NetworkNamespacePath=`、`PrivateNetwork=`，或 init 脚本以 `ip netns exec` 启动）：它们由服务管理器停止，回滚时由服务管理器在原命名空间重新启动。改动前的检查还包括：Windows 上其他账户运行的手动进程（见上文），以及记录大小，即把所有将被结束的进程（含完整环境变量）写入记录后是否仍在 1 MiB 读取上限内（留 64 KiB 余量），否则回滚无法读回。这些检查在第一步改动之前完成，`--dry-run` 也做：不通过时报告原因并以退出码 1 结束（`outcome` 为 `refused`），不备份、不停用服务、不结束任何进程，也不写记录；需要接管时先手工停止相应进程。安装脚本在安装程序、配置与服务之前先以 `--dry-run` 运行这些检查，不通过即终止并保存 `takeover-check.json`（此前已建立数据目录与状态目录，并写入导入报告）。接管返回 1（拒绝，或失败后已全部撤销）与 7（撤销也未完成）时，安装脚本给出不同的提示：后者需要按报告处理后执行 `rollback`。

回滚的某一步始终无法自动完成（例如安全模块一直隐藏同名进程，或旧记录中的进程曾在其他网络命名空间运行）时，`rollback` 每次都以退出码 7 结束并保留记录。此时由操作员手工处理：按报告中的命令行、用户和网络命名空间手工启动该进程（或确认已有副本在运行），然后执行 `anixops-mesh rollback --state-dir S --forget-process <原 pid> --confirm`。该命令把这一记录移除而不启动，再照常撤销其余步骤；不带 `--confirm` 时拒绝执行，原 pid 不在记录中时报错且不做任何改动。移除的进程（pid、程序、命令行、用户、时间）保留在 `takeover.json` 的 `forgotten` 列表里；执行时应同时加 `--report` 保存报告，供事后核对。执行回滚前先停止我方节点。全部恢复后清空记录中的步骤与运行次数，`takeover.json` 本身与 `forgotten` 列表保留（只保留最近 64 条，更早的以各次 `--report` 保存的报告为准）。接管撤销后或回滚后记录无法保存时（例如超过上限），报告中有一条 `ok` 为假的「save record」步骤，退出码 7，此时以本次报告为准手工核对。

## 安装（Linux）

[`apps/mesh-node/install/install-linux.sh`](../../apps/mesh-node/install/install-linux.sh) 是一条命令安装脚本：下载程序并校验 SHA-256（值由面板生成的安装命令给出），可选下载并校验接管数据文件，执行导入预检；程序支持 `run` 时才接管、注册 systemd 或 OpenRC 服务并启动，重新运行即升级或改配置：覆盖前把旧程序、配置、接管数据文件与服务定义备份到 `/var/lib/anixops-mesh/previous`（0700，成功后删除），服务已在运行时用 `systemctl restart`（OpenRC 为 `rc-service anixops-mesh restart`）重启，并核对运行进程的可执行文件（`/proc/<pid>/exe`）就是 `/usr/local/bin/anixops-mesh`、程序 `version` 与下载的一致、没有被服务管理器反复重启。启动失败时停止新服务，仅在本次新执行了接管时回滚接管（判据见下），再从备份恢复文件与服务定义并重启旧服务，按实际结果（旧版本已恢复并运行，或需手工启动）报错退出；接管退出码 7（撤销也未完成）时只恢复旧文件与服务定义、不回滚也不启动任何服务，并关闭开机自启（`systemctl disable`；OpenRC 为 `rc-update del anixops-mesh default`），避免重启后旧节点与未回滚的接管并存，提示按 `takeover-report.json` 完成 `rollback` 后重新启用并启动（`systemctl enable --now anixops-mesh`；OpenRC 为 `rc-update add anixops-mesh default && rc-service anixops-mesh start`）；正常安装与重装会重新 `enable`；`$STATE/previous` 已存在（上次未能完全恢复，里面是唯一的旧程序与旧配置）时拒绝运行且不改动任何东西，请按其内容恢复，或加 `--discard-previous` 明确删除；全新安装失败则删除本次创建的程序、配置与服务定义。`--uninstall` 停止并删除我方服务后调用 `restore-host`（失败只告警），再回滚接管，最后删除程序（回滚未完成则不删除、保留程序以便重试）；配置与状态默认保留，加 `--purge` 一并删除。

安装或升级前，Linux 安装脚本检查 `/run/anixops-mesh-bridge-active` 与 `/var/run/anixops-mesh-bridge-active`。任一路径存在（含悬空符号链接）时，脚本终止。完成[旧式主机标记清理](../manual-intervention.md#旧式主机锁与活动标记清理运维)后再运行安装命令。

**接管回滚的判据（Linux、macOS 节点安装器）：** `takeover` 沿用状态目录里已有的记录（`takeover.json`），已接管过的机器上再次运行时什么也没找到也退出 0，所以退出码 0 不能说明这次做了接管。安装器在执行 `takeover` 之前检查记录是否已有未回滚的步骤（`takeover.json` 存在且其中 `steps` 不是空列表；读不出的记录按有步骤处理）：此前没有步骤且执行后记录有步骤，才认定为本次新做的接管，启动失败时回滚它；此前已有步骤则无论结果都不调用 `rollback`，报错中注明「an earlier takeover was kept」，要撤销请手工运行 `anixops-mesh rollback --state-dir <状态目录>/takeover`。下载只走 https：curl 限定 `--proto =https`，GNU wget 加 `--https-only`（BusyBox wget 不支持跳转限制，由哈希校验兜底）。CI 对脚本做 `sh -n` 与 shellcheck 检查，并在 `mesh-node-static` 与 `mesh-node-desktop`（macOS）作业中真实运行安装器（`.github/scripts/mesh-node-installer-test.sh`，root、systemd/launchd，下载经本地 https 源与私有 CA）：首次安装、在运行的节点上换另一构建重装、哈希不符不改动任何东西、新构建启动失败后旧版本恢复运行（全新安装失败不留残留）、接管回滚（全新安装带数据文件且启动失败：`rollback` 恰好调用一次；已接管的机器重装且启动失败：不调用 `rollback`、记录不变、旧版本恢复运行）、接管退出码 7（替身 `takeover` 返回 7：非零退出、报错含「autostart at boot was turned off」、服务未运行且未启用 / 标签已 disabled、旧文件恢复；之后普通重装重新启用）、`previous` 残留时拒绝运行且不改动（`--discard-previous` 才继续）、卸载并在服务停止后调用 `restore-host`（程序随之删除，`--purge` 删配置与状态）；另用真实程序验证「不支持 `run` 的构建只安装程序与配置」。因真实程序尚未在 `capabilities` 列出 `run`，节点构建用一个小的替身程序（`mesh-node-installer-stub.c`，另实现 `import`、`takeover`、`rollback`，记录调用并写与真实程序同形的接管记录）；真实接管停用的宿主程序与真实 `restore-host` 撤销的 nftables 表需要运行中的节点，未覆盖。

## 安装（macOS）

[`apps/mesh-node/install/install-macos.sh`](../../apps/mesh-node/install/install-macos.sh) 与 Linux 脚本流程相同（以 root 运行）：下载并以 `shasum -a 256` 校验程序与数据文件（只走 https），执行导入预检；程序支持 `run` 时才接管，写入 launchd 系统守护进程 `/Library/LaunchDaemons/com.anixops.mesh.plist`（`plutil -lint` 校验；非正常退出时重启），`launchctl enable` 后 `bootstrap` 启动，5 秒后仍未运行则卸载我方守护进程并回滚接管。重新运行即升级或改配置：先把旧程序、配置、接管数据文件与 plist 备份到 `/Library/AnixOps/mesh/state/previous`（0700，成功后删除），守护进程已加载时先 `bootout` 并以 `launchctl print` 确认已卸载，再安装并 `bootstrap`。启动失败时卸载新守护进程，仅在本次新执行了接管时（判据见「安装（Linux）」）回滚接管，接管退出码 7 时只恢复旧文件与 plist、不加载守护进程，并 `launchctl disable system/<label>`（plist 带 `RunAtLoad`，否则重启后旧节点会与未回滚的接管并存），提示按报告完成回滚后 `launchctl enable system/<label>` 再 `launchctl bootstrap system <plist>`（正常安装在 `bootstrap` 前总是先 `enable`，曾被关闭的标签也能加载），从备份恢复文件与 plist 并重新加载旧守护进程、确认其运行后报错退出（报错如实说明恢复结果）；全新安装失败则删除本次创建的程序、配置与 plist。plist 带 `Umask` 63，日志预建为 root:admin 0640（路径是链接则拒绝）。`--uninstall` 卸载并删除守护进程后调用 `restore-host`，再回滚接管并删除程序，`--purge` 另删配置与状态；`previous` 已存在时与 Linux 相同拒绝运行（`--discard-previous`）。节点 plist 设 `ExitTimeOut` 60（节点撤销主机改动最多约 43 秒，launchd 默认 20 秒后 SIGKILL），卸载等待最长 75 秒。macOS 的 `/etc`、`/var`、`/tmp` 是符号链接，状态目录不能经过链接；`/usr/local/bin` 可能属于按用户安装软件包管理器的那个用户，放在那里的程序可被该用户替换后以 root 运行，因此程序、配置和状态都放在 `/Library/AnixOps/mesh`（root 所有，0700；程序在其下 `bin/anixops-mesh`），日志写入 `/Library/Logs/anixops-mesh.log`。CI 对脚本做 `sh -n` 与 shellcheck 检查，并在 macos-26 上真实运行（`mesh-node-installer-test.sh`，见「安装（Linux）」）。节点的虚拟网卡是系统分配的 `utunN`（不是 `anixmesh0`），`run --interface` 只接受 `utunN` 形式；守护进程配置不指定网卡名。

## 安装（Windows）

[`apps/mesh-node/install/install-windows.ps1`](../../apps/mesh-node/install/install-windows.ps1) 以管理员身份运行，流程与 Linux 脚本相同：下载并以 `Get-FileHash` 校验程序与数据文件（只走 https），执行导入预检；程序支持 `run` 时才接管，注册服务 `AnixOpsMesh`（自动启动，失败后 5 秒重启；程序以服务专用错误报告非零退出，所以同时设 `sc.exe failureflag AnixOpsMesh 1`，否则重启动作不生效），启动确认（先等 3 秒，间隔 2 秒两次读取服务进程号，须相同且非零，并核对进程映像的 SHA-256 等于所装程序）不通过时，回滚本次新做的接管并恢复先前状态（升级放回旧版本，全新安装删除新服务与本次创建的文件，见下）。`-Uninstall [-Purge]` 停止并删除服务后放回主机改动并回滚接管。程序放在 `%ProgramFiles%\AnixOps\Mesh`，旁边放 `wintun.dll`（节点只从程序所在目录加载它）：程序支持 `run` 时必须给出 `-WintunUrl` 与 `-WintunSha256`（发布中对应架构的 `wintun.dll`），脚本校验 SHA-256 并核对其 PE 机器类型与本机架构一致；虚拟网卡别名默认 `anixmesh0`。配置与状态放在 `%ProgramData%\AnixOps\Mesh`。下载、校验与运行预检都在 `%ProgramData%\AnixOps\Mesh\staging-<随机>` 下完成：脚本先把该目录设为只含 SYSTEM 与 Administrators 的受保护访问列表，再写入任何文件，不使用启动脚本的用户的 `%TEMP%`（该目录对该用户的其他进程可写，校验后可被替换，或在程序旁放入同名 DLL）；`-Config` 也先复制进该目录。下载必须终止于 https 地址（跳转到 http 的响应被拒绝并删除文件）。复制到 `%ProgramFiles%` 后对程序与 `wintun.dll` 再核对一次 SHA-256。升级（服务已存在，正在运行也可以）时：先把旧程序、`wintun.dll`、配置与接管档案备份到受保护的 `%ProgramData%\AnixOps\Mesh\previous`，再停止并删除服务、等待服务管理器真正删除（最多 30 秒，否则按原因报错而不是在 1072「已标记删除」上失败），然后复制；新版本启动确认不通过时，只撤销本次运行新做的接管，用备份放回旧程序、`wintun.dll`、配置，重新注册并启动旧服务，确认运行后才以失败退出，提示语如实写明恢复结果（恢复不完整时备份保留在 `previous`）。「本次新做的接管」的判定：运行 `takeover` 之前读取 `state\takeover\takeover.json`，没有未回滚的步骤（无记录或 `steps` 为空），且 `takeover` 之后记录里有步骤；记录无法读取时按已有步骤处理。已接管过的机器上（`takeover` 沿用旧记录并以 `NothingFound` 退出 0）重装带 `-ProfileUrl` 失败时不回滚，旧版本与旧服务照常恢复，提示早先的接管保留。接管回滚本身失败时不中途退出：继续恢复旧版本与旧服务，最后的提示报告回滚未完成并给出 `rollback` 命令（全新安装时保留程序以便执行）。`takeover` 退出码 7 时同样放回旧文件与服务定义，但不启动旧服务（即使它原本在运行）：提示写明已恢复旧文件与服务定义、没有启动任何东西，且旧服务以手动启动类型登记（关闭开机自启，重启不会让旧节点与未回滚完的接管并存）；按报告（`takeover-report.json`）用 `rollback` 命令完成回滚，再手工执行 `Set-Service AnixOpsMesh -StartupType Automatic; Start-Service AnixOpsMesh`。其余路径仍为自动启动。全新安装失败时删除新服务与本次创建的程序、`wintun.dll`、配置与接管档案（原来就有的配置等放回原样）。上一次失败留下的 `previous` 备份存在时安装器拒绝运行且不改动，需按其内容恢复，或加 `-DiscardPrevious` 删除（设备安装器的 `previous-device` 同样）。成功后备份删除。`-Uninstall` 同样等待服务删除，在 `restore-host` 与接管回滚之后删除程序与 `wintun.dll`（与设备安装器共用的 `%ProgramFiles%\AnixOps\Mesh\device` 不动，目录空了才删除 `Mesh`）；默认保留 `%ProgramData%\AnixOps\Mesh` 下的配置、接管档案与 `state`，`-Purge` 一并删除（设备状态不受影响）。CI（`mesh-node-desktop` 的「Node installer test (Windows)」）用替身程序（实现 `import`、`takeover`、`rollback` 并记录调用，标记文件可让 `takeover` 退出 7，接管记录与真实程序同形同位置）与本机 https 源（私有 CA）在 PowerShell 7 与 Windows PowerShell 5.1 下运行：首次安装、在运行中的节点上换另一个哈希的构建重装、校验和不符与跳转到 http 时无改动、新版本无法启动时恢复旧版本与旧服务、全新安装失败移除本次创建的文件、`previous` 存在时拒绝与 `-DiscardPrevious`、接管回滚（全新安装失败回滚一次；已接管的机器重装失败不回滚、记录不变、旧服务运行；回滚失败仍恢复旧版本并报告；`takeover` 退出 7 时旧服务已登记、停止、启动类型为手动，旧文件已放回）、卸载移除服务与主机改动。
任何用户都能在 `%ProgramData%` 下建目录，因此脚本对 `AnixOps`、`Mesh` 与 `state` 逐级处理：已存在的目录是链接或联接、或属主不是 Administrators、SYSTEM 或 TrustedInstaller 时拒绝安装；然后把属主设为 Administrators，并以新的访问列表整体替换（关闭继承，只有 SYSTEM 与 Administrators 完全控制），不保留原有条目。

程序在 Windows 上每次读写状态文件与锁之前检查状态目录及其每一级上级目录（直到盘符根目录）：都不能是链接或联接；属主必须是 SYSTEM、Administrators 或 TrustedInstaller；状态目录本身不允许其他账户有任何写入、删除、改权限或改属主的权限；上级目录允许其他账户新建条目（`C:\` 与 `C:\ProgramData` 默认如此，他人新建的条目属于他人，不影响我方目录），但不允许删除子项、删除自身、改权限或改属主。不满足即拒绝执行。CI 用 PowerShell 解析器检查脚本语法。

### 尚未覆盖的安全项

- 程序与数据文件只校验面板给出的 SHA-256，尚未校验发布签名；面板应以构建证明（`actions/attest`）核对发布产物后再生成安装命令。签名校验与一次性入网凭据流程在内核 0.4 与上报一起设计。
- `run` 启动前与现有程序的端口、网卡冲突检查属于节点运行侧（退出码 3），见 outbound mesh 的运行文档。

### 发布产物

每个 `v*` 标签的发布附带以下文件，各有 `.sha256` 和 GitHub 制品证明：

| 文件 | 内容 |
| --- | --- |
| `anixops-mesh-<版本>-x86_64-unknown-linux-musl` | 静态程序，无动态依赖 |
| `anixops-mesh-<版本>-aarch64-unknown-linux-musl` | 同上 |
| `anixops-mesh-<版本>-armv7-unknown-linux-musleabihf`、`-armv7-unknown-linux-musleabi`、`-arm-unknown-linux-musleabihf`、`-arm-unknown-linux-musleabi` | 同上，32 位 ARM（ARMv7、ARMv6，各含硬件浮点与软件浮点），供 OpenWrt 软件包使用 |
| `anixops-mesh_<版本>-r1_<架构>.ipk`、`.apk`，`luci-app-anixops-mesh_<版本>-r1_all.ipk`、`.apk`，`anixops-mesh-<版本>-openwrt-SHA256SUMS` | OpenWrt 软件包与网页插件，见 [`openwrt.md`](openwrt.md) |
| `anixops-mesh-<版本>-aarch64-apple-darwin` | macOS 程序（Apple 芯片），只链接系统自带的库 |
| `anixops-mesh-<版本>-x86_64-apple-darwin` | 同上（Intel） |
| `anixops-mesh-<版本>-x86_64-pc-windows-msvc.exe` | Windows 程序，C 运行库静态链接，不需要 Visual C++ 运行库 |
| `anixops-mesh-<版本>-aarch64-pc-windows-msvc.exe` | 同上（ARM64） |
| `anixops-mesh-<版本>-x86_64-pc-windows-msvc-wintun.dll`、`-aarch64-pc-windows-msvc-wintun.dll` | Wintun 0.14.1 驱动库原样随附（与客户端同一份，固定包的 SHA-256，CI 先核对架构），装在 Windows 程序旁边 |
| `anixops-mesh-<版本>-wintun-LICENSE.txt` | Wintun 许可证 |
| `anixops-mesh-<版本>-install-linux.sh` | Linux 安装脚本 |
| `anixops-mesh-<版本>-install-macos.sh` | macOS 安装脚本 |
| `anixops-mesh-<版本>-install-windows.ps1` | Windows 安装脚本 |
| `anixops-mesh-<版本>-<目标>.buildinfo.json` | 构建所用的确切工具链（`rustc -V`、`rustc -Vv`、`cargo -V`）与提交，供复现；随程序一起证明 |

构建脚本是 [`.github/scripts/build-mesh-node.sh`](../../.github/scripts/build-mesh-node.sh)。发布程序只在该脚本里用环境变量启用体积配置（`CARGO_PROFILE_RELEASE_STRIP=symbols`、`CARGO_PROFILE_RELEASE_LTO=fat`、`CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1`，工作区的配置不变，panic 策略不变；另用 `--config` 把只在入网、轮询和启动时运行的 HTTPS 客户端与 TOML 解析依赖（`rustls`、`rustls-webpki`、`tokio-rustls`、`toml`、`toml_parser`、`toml_writer`、`winnow`）按体积优化（`opt-level="z"`），数据通路的优化级别不变），为的是装进 32 MiB 闪存的路由器；程序因此不含符号表。CI 在每次 Rust 改动时用同一脚本构建全部目标：「Mesh node static build」构建全部 Linux 架构（x86_64、aarch64 与 32 位 ARM），确认静态链接、x86_64 版本可运行；「Mesh node desktop build」在 macOS 与 Windows 机器上构建，确认 macOS 程序只链接 `/usr/lib` 与 `/System/Library` 下的库、Windows 程序不导入 `vcruntime`、`msvcp`、`ucrtbase` 与 `api-ms-win-crt-*`，与机器同架构的版本可运行。发布签名（Apple 公证、Windows 代码签名）尚未提供，安装命令以面板给出的 SHA-256 与构建证明为准。32 位 ARM 随 OpenWrt 软件包提供，ARMv5 与 MIPS 随后加入（见 [`openwrt.md`](openwrt.md)）。

## 接管数据文件格式

```json
{
  "profile_version": 1,
  "label": "现有组网程序",
  "source_version": "1.0",
  "detect": { "executables": ["…"], "services": ["…"], "packages": ["…"], "images": ["…"] },
  "config": {
    "file_flags": ["-c"], "file_env": "…", "dir_flags": ["…"], "dir_env": "…",
    "stdin_name": "-", "env_prefix": "…", "ignore_file_keys": ["…"]
  },
  "fields": {
    "network_name": { "file": "a.b", "flags": ["--x"], "env": "…" },
    "peers": { "file": "peer", "file_item": "uri", "flags": ["-p"], "split": ",", "greedy": true, "merge": "append" },
    "encryption": { "file": "flags.x", "set": [{ "flags": ["-u"], "value": false }] }
  },
  "listener_shorthand": { "default_port": 0, "transports": [{ "name": "tcp", "offset": 0 }] },
  "default_listeners": ["…"],
  "default_peer_ports": { "tcp": 0 },
  "drop": [{ "file": ["…"], "flags": ["…"], "env": ["…"], "takes_value": true, "reason": "exit_node" }]
}
```

- `fields` 的键是我方字段：`network_name`、`network_secret`、`secure_mode`、`secure_private_key`、`encryption`、`cipher`、`ipv4`、`ipv6`、`auto_address`、`listeners`、`peers`、`subnets`、`latency_first`、`relay_disabled`、`system_routes`、`mtu`、`enable_ipv6`、`hostname`、`instance_name`。前三项和 `ipv4` 必填。
- 布尔字段的参数是开关（可跟 `true`/`false`）；`set` 声明「出现即设为某值」的开关，只能设布尔或空列表。
- 列表项是表时，`file_item` 指定取值的键，`file_item_mapped` 指定映射网段的键，`file_item_confirm` 列出需确认的附加键。
- 每个参数只能有一个含义，未知键一律报错，数据文件写错会在加载时失败。
- `drop[].reason` 取值：`exit_node`、`port_forward`、`local_proxy`、`vpn_portal`、`management_port`、`remote_config`、`credential_mode`、`transport_proxy`、`compression`、`name_resolution`、`access_rules`、`shared_relay`、`nat_traversal`、`rate_limit`、`local_detail`、`obsolete`、`logging`、`mapped_listeners`。

## 分阶段

| 版本 | 内容 |
| --- | --- |
| 内核 0.3 / 客户端 1.1 | 本文的检测、导入、接管与回滚（Linux）；Linux 安装脚本 |
| 内核 0.4 / 客户端 1.2 | macOS launchd 的检测、接管与安装；Windows 服务的检测、接管与安装；无 Agent 设备的接入、配置读取与只读上报（[`mesh-device.md`](mesh-device.md)） |
| 内核 0.5 / 客户端 1.3 | OpenWrt 软件包（musl 静态、procd、UCI）与网页插件；软件包安装方式的检测与停用 |
