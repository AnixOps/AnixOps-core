# 无 Agent 组网设备（R31、R32、R35）

未安装 Agent 的机器（服务器、路由器、OpenWrt）由独立程序 `anixops-mesh` 直接接入面板。面板一侧的接口见 anix-control `docs/design/mesh-regions/agent-contract.md` §4，本页是程序一侧的约定。接管与导入见 [`mesh-node.md`](mesh-node.md)，状态字段见 [`mesh-status.md`](../architecture/mesh-status.md)。

原则：设备读取本机成员信息、上报状态与时延，按本机情况提出单独的申请（R31），不新增网络监听端口（R11）。网络运行与 Agent 路径共用同一套代码：面板下发的扁平网络按与 Agent 相同的方式转为分层的 `config_version: 1` 配置并加 `tag = mesh-<id>`，即本机管理 API `PUT /v1/mesh` 的请求体（`dns`、`dns.resolver_address` 按本机能力决定是否带上），交给同进程的受管组网（`ManagedMesh::apply`）；上报取同一受管组网的状态（与 `GET /v1/mesh` 应答同构）。准入（`native_keys`）、暂缓与失败码因此与 Agent 节点完全一致。

## 子命令

| 子命令 | 作用 | 退出码 |
|---|---|---|
| `enroll --control URL --token-file FILE --state-dir DIR [--latency CODE=MS]... [--ca-file FILE] [--regions]` | 以一次性凭据接入，保存设备令牌与首份配置；`--regions` 打开地区测量（见「地区测量」），写入 `device.json` 的 `regions`，每次接入按本次是否带 `--regions` 重写（重新接入时不带即关闭） | 0 成功；2 用法或状态目录错误；8 凭据被拒（401、409）；9 面板不可达或应答无效 |
| `device --state-dir DIR` | 常驻服务：运行网络、每分钟读取配置、每分钟上报 | 0 收到停止信号；8 令牌失效（需重新接入）；1 其他错误 |
| `subnet-request --state-dir DIR [--cidr CIDR]...` | 申请通告局域网网段（仅完整节点；至多 16 个内网网段；不带 `--cidr` 为撤回），由管理员在面板批准后经配置下发；面板不提供申请状态查询，LuCI 对比下发的 `subnets.advertise` 自行判断；LuCI 经 rpcd 调用 | 0 已提交（202）；2 用法或状态目录错误（含主机位非零的网段，不做规范化）；8 令牌失效（401）；9 面板不可达或应答无效；10 面板拒绝（400 `invalid_request`，或接入端申请时 409 `mesh_conflict`），标准错误末行 JSON 的 `detail` 带面板返回的 `code` |
| `region-request --state-dir DIR --region CODE [--reason TEXT]`<br>`region-request --state-dir DIR --withdraw` | 申请把设备迁到另一地区（`POST /api/v5/mesh/device/region-change`，请求体 `{"region","reason"}`，`--reason` 省略时不带，至多 500 个字符）或撤回申请（`DELETE` 同一路径；没有可撤回的申请时面板同样返回 204）；仅 `enroll --regions` 之后可用；申请状态见配置中各网络的 `region_request`；打印 `{"ok":true}`，申请成功时附面板返回的 `id`（应答体异常不影响成功） | 0 已提交（201）或已撤回（204）；2 用法错误（`--withdraw` 与 `--region`、`--reason` 并用，`--region` 与 `--withdraw` 都没有，地区代码无效，原因超长）或状态目录错误，或未打开地区测量（`regions_off`，需先带 `--regions` 重新接入）；8 未接入、令牌缺失或失效（401）；9 面板不可达或应答无效；10 面板拒绝（400 `invalid_request`、404 `not_found` 地区不存在、409 `mesh_conflict` 已有待处理申请、413；撤回时 404、409 同样按拒绝处理），标准错误末行 JSON 的 `detail` 带面板返回的 `code`，没有时为 `http_<状态码>` |
| `device-status --state-dir DIR` | 经本机状态套接字读取快照（JSON），供 LuCI 与排障 | 0；1 服务未运行 |
| `device-config --state-dir DIR` | 读取状态目录中的 `config.json`，只把 OpenWrt 防火墙需要的字段打印为一行 JSON，并在顶层带 `regions`（地区测量是否打开，取自 `device.json`，见「状态目录」与「运行身份」）；没有 `config.json` 时为空的网络列表，没有 `device.json`、读不出或内容不合法时 `regions` 为 false（不使命令失败）；两个文件都经已打开的目录描述符读取，不跟随符号链接，只接受普通文件，`config.json` 至多 1 MiB | 0；2 状态目录错误（目录或文件不合要求、不是合法配置、超过 1 MiB） |

`capabilities` 的命令列表包含 `enroll`、`device`、`device-status` 时，安装器才走无 Agent 路径。`capabilities` 另有布尔值 `identity_switch`：Linux 构建为 `true`（含「运行身份」一节的身份切换），其他平台为 `false`。受管组网在 Linux（含 OpenWrt）、macOS、Windows 上编译，这六个命令（`enroll`、`device`、`device-status`、`device-config`、`subnet-request`、`region-request`）在这三个平台的构建中都列出，行为与退出码在三个平台上相同；平台之间只有状态目录、本机状态接口与服务管理不同（见下文）。`--state-dir` 省略时为默认状态目录。`--region`、`--reason`、`--withdraw` 只属于 `region-request`；其他子命令带这些参数时以退出码 2（`usage`）拒绝，而不是忽略（例如误写的 `enroll --region eu` 不会在没有打开地区测量的情况下接入成功）。实现见 `apps/mesh-node/src/device_run.rs`（传输 `https.rs`，本机状态接口 `local_status.rs`，Windows 访问控制 `win_security.rs`）。

凭据从文件读取（安装器写入 0600 临时文件，用后删除），不从命令行参数读取，避免出现在进程列表与 shell 历史中。

## 状态目录

| 平台 | 默认状态目录 | 权限 |
|---|---|---|
| Linux | `/var/lib/anixops-mesh/device`（OpenWrt 见下文） | 程序新建时为 0710，root 所有，属组 `anixops-mesh`（该组存在时；组员只能穿过目录访问状态套接字，不能列出目录，其中文件均为 0600）；组不存在时为 0700，只有 root 能用状态套接字。已存在的目录不改动。改动经不跟随符号链接打开的目录描述符进行 |
| macOS | `/Library/Application Support/AnixOps/mesh/device` | 安装器建为 0710，root 所有，属组 `admin`（管理员只能穿过目录访问状态套接字，不能列出目录；其中文件均为 0600，读不到内容）；程序自行创建时为 0700，此时只有 root 能用状态套接字 |
| Windows | `%ProgramData%\AnixOps\Mesh\device` | 只有 SYSTEM 与 Administrators 有访问权，不继承上级目录的权限 |

Linux 的默认目录与同机 anixcore 的 `/var/lib/anixcore/mesh` 分开，避免共用实例 ID。目录要求与接管状态目录相同：

- Linux、macOS：本用户所有、各级上级目录不可被其他用户写、不是符号链接，每次读写都以不跟随符号链接的方式逐级打开。macOS 的 `/etc`、`/var`、`/tmp` 是符号链接，所以状态目录放在 `/Library` 下。
- Windows：目录及各级上级目录不是链接或联接点，属于 SYSTEM、Administrators 或 TrustedInstaller；目录本身只有这些账户可以修改，上级目录不允许其他账户替换其中内容。`enroll` 在目录不存在时一次性创建它并带上上述访问列表（`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)`），之间没有对其他账户开放的时刻；已存在的目录不改动，由上述检查决定能否使用（安装器在接入前把访问列表改成同样的内容）。目录中的文件继承这份访问列表，表中的 0600 在 Windows 上即指此。

| 文件 | 权限 | 内容 |
|---|---|---|
| `device.json` | 0600 | `{"schema_version":1,"control":"https://…","device_id":5,"device_key":"…"}`；打开地区测量时多一项 `"regions":true`（缺省即关闭） |
| `token` | 0600 | 设备令牌 `msd_…` |
| `config.json` | 0600 | 最近一份通过校验的 `networks`（含网络密钥）；打开地区测量时还可能带 `region` |
| `region-probe.json`、`keys/region-probe` | 0600 | 仅打开地区测量时：测量历史与探测应答密钥（由受管组网维护） |
| `instance_id`、`keys/` | 0600 | 受管组网的实例 ID 与各网络静态密钥（布局同 anixcore） |
| `status.sock` | 0660，属组 `anixops-mesh`（macOS 为 `admin`） | 本机状态套接字（见下文；Windows 上不是文件，改用命名管道） |
| `device.log`、`device.log.1` | 继承目录 | 仅 Windows：服务方式运行时的标准错误输出（见「服务管理」） |
| `device.lock` | 0600 | `device` 运行期间持有的排他锁，防止同一状态目录上同时运行两个服务（由系统在进程退出时释放） |
| `takeover/` | 0700 目录 | 接管记录，执行 `takeover --state-dir <状态目录>/takeover` 时写入；设备安装脚本目前不做接管 |

`config.json` 的格式与读取配置的应答相同：`{"data":{"networks":[…]}}`，只含通过校验的网络，每个网络的字段与取值原样保留（见「配置校验」），读回时按同一规则重新校验。其他组件只读、不写该文件；OpenWrt 软件包的防火墙规则（[`openwrt.md`](openwrt.md)「防火墙」）需要每个网络的 `role`（`full` 或 `access`）、`listen`（`[{"transport":"tcp"|"udp","port":整数}]`，省略 `port` 时为 11010）与 `subnets.advertise`（面板已批准的通告网段，IPv4 CIDR），经 `device-config` 取得：

```json
{"data":{"networks":[{"role":"full","listen":[{"transport":"tcp","port":11010},{"transport":"udp","port":11010}],"subnets":{"advertise":["192.168.1.0/24"]}}]},"regions":false}
```

输出的形状与 `config.json` 相同，每个网络只保留 `role`、`listen`（每项只有 `transport` 与 `port`）和 `subnets.advertise`（只留字符串项），不含 `id`、`name`、密钥、`secret`、`native_keys`、`peers`、`dns` 与其他字段；配置中没有的字段在输出中也没有。顶层的 `regions` 与 `data` 并列，只取 `device.json` 的 `regions` 一项（缺省或关闭为 false），不输出该文件的其他字段，尤其不输出 `device_key`；LuCI 以此判断地区测量是否打开，不再自己读取 `device.json`。没有 `config.json` 时输出 `{"data":{"networks":[]},"regions":false}`（打开地区测量时为 true）。顶层另有 `region` 与 `region_requests`，供 LuCI 显示地区申请状态：`regions` 为 true 时，`region` 是配置中 `region.current`（合规的地区代码，没有时为 null），`region_requests` 列出各网络非 null 且合规的 `region_request`，每项为 `{network, id, region, state, reason, reject_reason}`（`network` 为该网络的 id，`state` 为 `pending` 或 `rejected`，`reject_reason` 没有时为空串）；`regions` 为 false 时为 null 与空列表。这些字段不含密钥。

`device_key`：首次接入时由系统随机数生成 32 字节，标准 base64 编码（44 个字符），此后一直沿用；重新接入同一设备必须使用同一值（面板以之核对）。删除状态目录即放弃该设备身份，需要管理员为新设备签发凭据。

## 运行身份（Linux）

状态目录归非 root 用户时，root 启动的设备子命令自动切换为该用户，不再以 root 读写状态目录。适用于 `device`、`enroll`、`device-status`、`subnet-request`、`region-request`、`device-config`（均带 `--state-dir`，省略时为默认目录）。macOS 与 Windows 不变。OpenWrt 软件包的服务用户、目录迁移与防火墙读取方式见 [`openwrt.md`](openwrt.md)「运行身份」，本节约定程序一侧。

在读取命令行、打开状态目录之前，程序对状态目录做 `lstat`，按下表决定：

| 状态目录 | 进程 | 结果 |
|---|---|---|
| 不存在，或属 root | 任意 | 不切换，行为与以前完全相同 |
| 是符号链接或不是目录，且属非 root 用户 | 任意 | 拒绝，退出码 2，`error` 为 `state` |
| 目录，属非 root 用户 | euid 为 0 | 切换为该用户 |
| 目录，属非 root 用户 | euid 等于该用户 | 不切换，照常运行 |
| 目录，属非 root 用户 | 其他用户 | 不切换，由后续检查（状态目录须属当前用户）拒绝 |

切换按固定顺序进行，任何一步失败即以非零退出码结束，绝不以 root 继续（`error` 为 `privilege`，退出码 1；状态目录属主在口令文件中没有条目时为 `state`，退出码 2）：

1. `getpwuid_r` 取该用户的主组。
2. 仍是 root 时清掉 bounding 集中除保留能力以外的全部能力（`PR_CAPBSET_DROP`），并清空 ambient 集。
3. 仅 `device`：`PR_SET_KEEPCAPS`，使 `setuid` 之后 permitted 集仍在。
4. `setgroups(0)`、`setgid`、`setuid`（真实、有效、保存三项全部改变）。
5. `capset`（版本 3）把 permitted、effective 与 inheritable 设为保留的能力：`device` 保留 `CAP_NET_ADMIN`，其余子命令不保留任何能力（三个集合都为空）；随后关闭 `PR_SET_KEEPCAPS`。仅 `device`：再用 `PR_CAP_AMBIENT_RAISE` 把 `CAP_NET_ADMIN` 放进 ambient 集。原因：Linux 子网路由器经外部程序 `nft` 下发规则，`PR_SET_NO_NEW_PRIVS` 之后子进程只有靠 inheritable 与 ambient 才继承到 `CAP_NET_ADMIN`；不放进去，`nft` 没有权限，规则下发失败。
6. 全部子命令 `PR_SET_NO_NEW_PRIVS`。
7. 自检：`getresuid`、`getresgid` 三项都等于目标，没有附加组，`setuid(0)` 必须失败，`capget`（permitted、effective、inheritable）与 bounding、ambient 集必须与预期完全一致：`device` 的 ambient 集恰为 `CAP_NET_ADMIN`，其余子命令的 ambient 集为空，`no_new_privs` 已设。

第 2 步在第 5 步之前：`PR_CAPBSET_DROP` 需要 `CAP_SETPCAP`，第 5 步之后进程只剩 `CAP_NET_ADMIN`。bounding 集只限制之后的 `execve` 与 inheritable 集，不影响第 3 步保留的 permitted 集；它仍然只有 `CAP_NET_ADMIN`，所以子进程拿到的也不会多于这一项。ambient 集在 `device` 的子进程（`nft`）中成为其 permitted 与 effective 集，不改变进程自身的集合；`PR_SET_NO_NEW_PRIVS` 保持设置，子进程不能靠 set-user-id 程序再提权。其余子命令不启动 `nft`，ambient 集为空。

`device` 的特权操作与所需能力（逐项核对 `tun.rs`、`host_routes/linux.rs`、`serve.rs`、`managed.rs`）：

| 操作 | 能力 |
|---|---|
| 打开 `/dev/net/tun` 并 `TUNSETIFF` 新建网卡 | `CAP_NET_ADMIN` |
| `SIOCSIFADDR`、`SIOCSIFNETMASK`、`SIOCSIFMTU`、`SIOCSIFFLAGS`，IPv6 地址 | `CAP_NET_ADMIN` |
| `SIOCADDRT`、`SIOCDELRT` 路由 | `CAP_NET_ADMIN` |
| 读路由表（`NETLINK_ROUTE` 转储）、读 `/proc/sys` 转发开关 | 无（Linux 上程序不改主机的转发设置） |
| 监听面板下发的端口 | 无：面板给每个地区网络固定的端口 11010（anix-control `internal/meshregion` 的 `Port`），不需要 `CAP_NET_BIND_SERVICE`；面板若下发 1024 以下的端口，绑定失败，该网络报告 `port_in_use`，不因此多给能力 |
| 外部桥接（conntrack netlink） | 设备模式不启用，不授予 |

状态套接字 `status.sock` 在存在 `anixops-mesh` 组时设为 0660：切换后的进程只有属于该组才能把套接字交给它。系统拒绝（`EPERM`）时套接字保持进程自己的组并改为 0600，`device-status` 同样以该用户连接，不受影响。

切换前读入内存的输入：`enroll --token-file` 的凭据文件（OpenWrt 上由 rpcd 以 root 写成 0600 的临时文件，服务用户读不到），读完后再切换，切换后不再按路径打开它。`enroll --ca-file` 保存的是路径，之后每个命令都以状态目录属主的身份读取该文件，所以它必须对该用户可读；读不到时错误信息写明 CA 文件无法被当前用户读取。切换要求进程此时只有一个线程（读取 `/proc/self/status` 的 `Threads`），否则以 `privilege` 失败，不切换。

状态目录中新写的文件属切换后的用户与其主组；目录归 root 或不存在时仍属 root。`device-config` 切换后才读取 `config.json`：经已打开的目录描述符、不跟随链接、只读普通文件、至多 1 MiB，并以非阻塞方式打开。目录归服务用户后，它把文件换成符号链接、命名管道或超大文件，读取只会失败（退出码 2），不会读到链接指向的内容，也不会挂住调用方。

防护范围：切换防止被攻破的程序改写系统文件、安装持久化程序、读取其他服务的密钥。`CAP_NET_ADMIN` 本身能改 nftables、路由和网卡，网络层面的篡改不在防护之内。CI 作业「Mesh node static build」的步骤「Device identity switch」（`.github/scripts/mesh-device-privdrop-linux.sh`）在系统用户上核对：写出文件的属主、`/proc/<pid>/status` 中的 `Uid`、`Gid`、`CapInh`、`CapPrm`、`CapEff`、`CapBnd`、`CapAmb`（`device` 五项都只含 `CAP_NET_ADMIN`，其余子命令全为空）、`NoNewPrivs`，以及 `device` 在只有 `CAP_NET_ADMIN` 时建出带地址的网卡。

## 接入

1. 读取凭据文件，去掉首尾空白后必须以 `mse_` 开头、只含 ASCII 可见字符、不超过 256 字节。
2. `POST {control}/api/v5/mesh/device/enroll`，请求体 `{"token","device_key","latencies","features"}`；不带 `static_key`（网络公钥在取得配置后才生成，由首次上报提交）。
   - `latencies`：`--latency` 给出的地区时延；未给出时为空对象。无 Agent 安装应由管理员在签发凭据时指定地区（完整节点必须指定），面板无法核实设备自报的时延。
   - `features`：本程序受管组网支持的能力名单，与 `GET /v1/status` 的 `features` 同一来源。
3. 发出请求之前先写入 `device.json`（还没有 `device_id`）：状态目录里已有 `device.json` 时沿用其中的 `device_key`，否则新生成一个。这样应答丢失后重新执行时用的是同一个 `device_key`。
4. 201：校验应答（见「配置校验」），依次写入带 `device_id` 的 `device.json`、`token`、`config.json`（各自先写临时文件再改名）。应答丢失或写入失败时，同一凭据与同一 `device_key` 在 10 分钟内可以重试（面板保证），程序不自动重试，由安装器提示重新执行。成功时标准输出为 `{"ok":true,"device_id":5,"networks":1}`。
5. 401、409：退出码 8，除第 3 步的 `device.json` 外不写任何文件。其他状态码、超时或应答无效：退出码 9。

## 常驻服务

启动时没有 `token`（从未接入或令牌已失效）即以退出码 8 结束，不建网络、不写任何文件。否则先应用 `config.json`（面板暂时不可达时网络照常运行），再进入循环：

- **读取配置**：每 60 秒（加 0–5 秒随机偏移）`GET {control}/api/v5/mesh/device/config?features=…`。通过校验的配置与当前不同时调用 `apply` 并写入 `config.json`（内容不变时不写，减少闪存写入）；`networks` 为空表示地区已停用，停止全部网络。校验不通过时保留现有配置，记录 `config_rejected`（只写字段名与规则，不写取值），下次照常读取。
- **上报**：每 60 秒，以及受管组网状态变化时（至多每 10 秒一次），`POST {control}/api/v5/mesh/device/report`。请求体为 `{"instance_id","networks":[…],"features":[…]}`：`networks` 每项取受管组网状态中的一项，把 `tag` 换回地区代码作为 `id`，并按网络名附上 `static_key`（字段与 Agent 的 `mesh.status` 相同，见 agent-contract §3）。状态目录下 `takeover/takeover.json` 有未撤销的步骤时另带 `takeover: {"found","stopped","error"}`：`found` 为 true，`stopped` 为停止的服务、启动项与进程（`process <pid>`）名，去重排序，至多 64 项；记录无法读取时 `stopped` 为空、`error` 为 `takeover record unreadable`；没有记录或已全部回滚时不带。只认 204，应答体一律忽略。
- **本机地址冲突（R29）**：在最近一次成功读取并应用的配置应答中，单个 `AnixOps-Mesh-Address-Reassignment: 1` 响应头表示面板支持更换设备地址。设备只在已运行的受管 `access` 网络报告与配置相符的本机 IPv4 冲突时，认证调用 `POST {control}/api/v5/mesh/device/address-reassignment`，请求体为 `{"region":"eu","address":"10.150.0.8"}`。面板按令牌与当前地址池分配判断是否可更换。204 后立即按正常校验流程重新读取配置，同一地址在配置更新前不再申请。409 保留当前配置，重试间隔逐步增加，最多 10 分钟。该能力不写入磁盘，自配置响应到达起 60 秒失效。
- **令牌失效**：读取配置、上报或申请更换地址返回 401 时，停止全部网络、删除 `token`，以退出码 8 结束。服务单元把 8 设为不重启（systemd `RestartPreventExitStatus=8`，procd 由 init 脚本判断），等待管理员签发新凭据重新接入。面板吊销设备时已把它的公钥移出 `native_keys`，网络本来也会被其他成员拒绝。
- **面板不可达**：超时、连接失败、5xx 时保留现有网络，按 60 秒、120 秒、240 秒直到 10 分钟的间隔退避，成功后恢复 60 秒。连续失联只记录，不停止网络。
- **限流**：429 按 `Retry-After`（至多 10 分钟）推迟，未给出时按上面的退避。

## 地区测量

默认关闭。`enroll --regions` 打开后，`device.json` 记下 `regions: true`，设备此后：

- `features` 列出 `mesh_region_probe` 与 `mesh_region_request_state`（接入请求、读取配置的查询与上报都带）；
- 面板据此在配置的 `data.region`（接入应答为 `data.config.region`）下发地区对象，由内核的地区校验检查，不合规时整份配置不应用并记录 `config_rejected`；通过后交给受管组网，由内核每 6 小时重新测量一轮，历史保存在状态目录的 `region-probe.json`；
- 上报带顶层 `region_probe`（受管组网状态中的同名字段，原样转交，不改写；没有时不带）。

未打开时，配置中出现 `region` 与其他多余字段一样使整份应答无效。接入时没有 `--latency` 且打开了地区测量，会先用接入凭据（不被消耗）`GET {control}/api/v5/mesh/device/directory` 取面板的地区目录并测一轮（不加随机等待）；开始测量前向标准错误输出一行 `measuring_regions`（带地区数），测量总时限 60 秒，到时已测完的边界节点照常计入结果（记录 `measure_partial`，带 `timed_out`、`skipped`、`measured`），未测完的地区不给时延；一轮至多探测 384 个边界节点（按地区轮流各取一个、再取下一个，次序固定，其余记入 `skipped`），广播、组播、未指定地址的目标不探测；结果作为接入的 `latencies`：200 应答必须是 `{"data":<目录>}`。只有 401、409 使接入失败（退出码 8）；其他情况（404、其他状态码、传输错误、应答超限或非 JSON、目录无效）都记录 `directory_unavailable`（`kind` 为状态码、`transport`、`invalid_directory` 或 `timeout`（请求本身超时）），不带时延继续接入。给出 `--latency` 或未打开时不发此请求。

接入应答中的 `region` 在保存前按配置校验的同一规则检查；不合规时丢弃 `region`（记录 `region_rejected`，只写字段名与规则）仍完成接入，此时凭据已被消耗，不能失败。关闭地区测量后，`config.json` 中遗留的 `region` 与网络的 `region_request` 被忽略（记录一次 `region_ignored`），不使服务退出。回退到不支持 `--regions` 的旧版本前，须先不带 `--regions` 重新接入：旧版本拒绝带 `regions` 的 `device.json`。

地区申请：设备列出 `mesh_region_request_state` 后，面板在配置的每个网络下发 `region_request`（null 或 `{id, region, state, reason, reject_reason}`，`state` 为 `pending` 或 `rejected`），按内核的 `region_request` 校验，原样保存在 `config.json`，不交给内核的网络配置。当前地区所在网络有 `pending` 的申请时，地区对象的 `request_pending` 置位，不再给出迁区建议。设备经 `region-request` 子命令申请与撤回（见「子命令」），上报不带 `region_requests`。

## 配置校验

面板不经此接口下发指令，设备也拒绝任何多余内容（R31）：

- 应答必须是 `{"data":{"networks":[…]}}`（打开地区测量时 `data` 还可带 `region`，必须是对象或 null）；接入应答为 `{"data":{"device_id","device_token","config":{"networks":[…]}}}`。其他顶层字段、`data` 中的其他字段都使整份应答无效。
- 每个网络只允许 `id`、`name`、`kind`、`native_keys`、`secret`、`secure_mode`、`cipher`、`address`、`role`、`listen`、`peers`、`subnets`、`routing`、`dns`；打开地区测量时还可带 `region_request`（必须是 null 或合规的申请状态，否则整份无效），未打开时它与其他多余字段一样使整份无效。`region.responder` 只能缺省或为 null：设备不运行探测应答器（只有边界节点才有），带 `responder` 的 `region` 整份配置被拒绝（`region.responder: not accepted on a device`，记录 `config_rejected`，不应用任何网络）。出现其他字段（包括 Agent 才有的 `host_groups` 与顶层 `takeover`）即整份无效。
- `id` 为地区代码（2–16 位小写字母、数字或连字符，字母开头，不以连字符结尾），不重复，至多 64 项；`name` 必须等于 `mesh-<id>`；`kind` 必须是 `managed`（设备只加入受管地区网络，不加入旧网络）。
- 其余字段的取值规则由受管组网的配置校验负责（与 `PUT /v1/mesh` 相同，任一项无效则整份不应用）。
- 应答体上限 1 MiB；状态码不是 200（接入为 201）时不解析应答体。

### 共享设备编解码

`outbound_mesh::control_device` 是设备接口的方法、路径、状态码与应答解析的 Rust 实现。调用方负责 HTTPS、认证、轮询、退出和凭据存储。

Apple 客户端可以通过 `crates/node-import/include/networkcore_import.h` 中的 `networkcore_import_mesh_device_codec` 使用同一实现。
适配器提供 HTTP 端点和状态分类、接入请求编码、目录检查以及接入和配置应答的分层内核配置投影。设备接到的应答原样交给编解码器；
`reply_features` 必须与发给 Control 的能力表一致，`runtime_features` 由接收配置的运行时报告。两份能力表都必须含 `mesh_native_keys`，
空清单也遵守此要求。地区配置拒绝设备探测响应器，去掉无效或重复的目录节点；若有地区不再有可用节点，则拒绝整份配置。
`request_pending` 由独立设备或管理端在应用时计算，地区配置的 JSON 不含此字段。接入和配置结果含秘密，宿主不得记录，组网私钥和
实例 ID 由接收配置的一方补入后再完整校验。

原生设备上报使用 `NETWORKCORE_MESH_DEVICE_REPORT_REQUEST`。传入 `args={}`，在 `body` 中提供当前已应用的受管网络的
类型化状态（可选实例 ID、运行时能力及各网络的地区代码、运行状态、可选接口地址和可选静态公钥）。网络未获准加入时也可以上报
已取得的公钥。编解码器返回 HTTP 请求体，宿主选择当前配置对应的状态、附上认证并发送。

编解码器版本独立于节点导入 ABI。它复用节点导入的缓冲区和释放函数，失败只返回错误码与空缓冲区。独立构建 `node-import`
时启用 `control-device-codec` 可获得符号；默认的无运行时依赖不变。嵌入式引擎的 `mesh` 特性已包含适配器，Apple 现有
静态库构建无需额外库。该入口不发起网络请求、不持有凭据状态，也不应用路由。
首次接入和配置刷新使用同一份字段约定。`ReplySections::from_features` 按请求声明的能力接收地区测量、迁区状态与地区显示信息。
`region_info` 只在声明 `mesh_region_info` 后接收。独立设备程序沿用原来的能力集。
`kernel_config` 按接收内核的能力生成单网络配置，缺少 `mesh_native_keys` 时拒绝受管网络；只有声明 `mesh_address_allocations` 时才包含地址分配证据。调用方处理拒绝并加入设备身份与私钥。`kernel_body` 为独立程序添加标签并生成 `PUT /v1/mesh` 请求体。
Rust 辅助接口随固定的内核提交使用。公开协议范围以 Control 设备合同及 Core 兼容性清单为准。

## 传输

- 只用 HTTPS。`--control` 必须是 `https://主机[:端口]`，不带路径、查询、用户信息；不跟随重定向。
- 证书按内置的公共根证书校验（静态程序不依赖系统证书库，OpenWrt 上也可用）；面板使用私有 CA 时以 `--ca-file` 指定，接入时写入 `device.json` 的 `ca_file`，此后只信任该文件中的证书。
- 连接超时 10 秒，整个请求 30 秒。`User-Agent` 为 `anixops-mesh/<版本>`。
- 令牌、凭据、网络密钥不出现在日志、错误信息与 `device-status` 输出中。

## 本机状态接口

`device` 在本机状态接口上回答一行 JSON 请求 `{"cmd":"mesh_status"}`：

- Linux、macOS：状态目录中的 `status.sock`（Unix 域套接字，0660，属组 Linux 为 `anixops-mesh`、macOS 为 `admin`）。上次运行留下的套接字会被替换，同名的其他文件则拒绝绑定。
- Windows：命名管道 `\\.\pipe\anixops-mesh-device-<16 位十六进制>`，十六进制为 `<状态目录>\status.sock` 的绝对路径转小写后 SHA-256 的前 8 字节（管道名是全机共用的命名空间，按状态目录区分）。访问列表 `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x12008b;;;BU)`：SYSTEM 与 Administrators 完全控制；本机 Users 只能连接、读取和写入请求（`FILE_GENERIC_READ | FILE_WRITE_DATA`），不能创建管道实例、修改访问列表或取得所有权。拒绝远程客户端。服务以「首个实例」方式创建管道；管道已存在（已有服务在运行，或服务停止期间被其他程序抢先创建）时记录一次 `status_socket`，此后每 10 秒重试，网络照常运行（其他平台绑定失败时同样重试）。客户端只请求 `FILE_GENERIC_READ | FILE_WRITE_DATA` 打开管道，不请求通用写权限（其中的追加权限对管道即创建实例）。`device-status` 只接受所有者为 SYSTEM、Administrators 或调用者本人的管道，并以 `SECURITY_IDENTIFICATION` 连接，服务端只能识别、不能冒充调用者。

应答为受管组网状态加上设备字段：

```json
{"ok":true,"device":{"device_id":5,"control":"https://…","last_config":"2026-11-25T21:00:00Z","last_report":"2026-11-25T21:00:03Z","control_state":"ok","advertise":["192.168.1.0/24"]},"mesh":{"instance_id":"…","networks":[…]}}
```

`control_state`：`ok`、`unreachable`（最近一次读取或上报失败）、`rejected`（最近一份配置未通过校验）。`advertise`：`config.json` 各网络 `subnets.advertise` 的并集，即面板已批准并下发的通告网段（按网段排序去重；未接入或没有配置时为空数组），LuCI 据此区分「已批准」与「待管理员批准」。`device-status` 连接时读写超时各 3 秒，服务未运行或无应答时以退出码 1 结束，不会挂住调用方（rpcd 同步调用）。只接受这一条命令，其他请求回 `{"ok":false,"error":{"code":"unsupported"}}`；不监听 TCP 或 UDP 端口（R11）。实现放在 `apps/mesh-node/src/local_status.rs`，`run` 路径以同一文件经 `serve_with` 的观察回调提供 `mesh-status.md` 的快照。

## 服务管理

`device` 收到停止请求（SIGTERM、SIGINT、Ctrl+C，或 Windows 服务管理器的停止与关机通知）时停止全部网络、删除状态套接字并以 0 退出。令牌失效（退出码 8）不应被自动重启：

| 平台 | 服务 | 退出码 8 |
|---|---|---|
| Linux | systemd：`Restart=on-failure`，`RestartPreventExitStatus=8` | 不重启 |
| OpenWrt | procd（见下文） | init 脚本判断后不再拉起 |
| macOS | launchd 系统守护进程 `com.anixops.mesh.device`（`/Library/LaunchDaemons/com.anixops.mesh.device.plist`），`RunAtLoad`，`KeepAlive` 为 `PathState`：`<状态目录>/token` 存在时保持运行，`ThrottleInterval` 30 秒；`Umask` 077；标准错误写入 `/Library/Logs/anixops-mesh-device.log`（安装器建为 root:admin 0640，`--purge` 删除；日志只在出错与退避时写入，不轮转） | 程序已删除 `token`，launchd 不再拉起；重新接入写回 `token` 后由 launchd 自动启动。`token` 存在但内容无效时同样以 8 退出，launchd 每 30 秒重试一次，直至重新接入 |
| Windows | 服务 `AnixOpsMeshDevice`（LocalSystem，自动启动），恢复操作为失败后 5 秒重启，`sc failureflag 1` | 程序向服务管理器报告为正常停止（`WIN32_EXIT_CODE` 0），恢复操作不生效；从控制台运行时退出码仍为 8 |

Windows 服务没有控制台：由服务管理器启动时，`device` 把标准错误改写到状态目录的 `device.log`（追加；每次启动时超过 1 MiB 的旧日志改名为 `device.log.1`，覆盖更早的一份）。日志内容与其他平台的标准错误相同，不含令牌、凭据与网络密钥。

受管组网的主机改动（需求 R10）：macOS、Windows 上与完整节点 `run` 用同一套做法（`serve.rs` 的 `start_host`，接 `forward_macos.rs`、`forward_windows.rs`），每个网络启动时各做一次，停止时在网络报告停止之前撤销。只有需要主机改动的网络（通告子网的完整节点，Windows 上另有监听端口的完整节点）才做；不需要的网络不改主机，也不长期持主机锁，以免同机客户端因此无法做自己的改动；Windows 上只有组地址段、没有监听端口的节点每个进程做一次完整的遗留改动回收（不依赖转发记录是否存在，成功或失败都只试一次，主机锁被占时不告警），只在回收期间持锁，随后释放并不带锁运行。上次异常退出留下的改动在 macOS 上于设备启动时放回，在 Windows 上于第一个需要主机改动的网络启动前放回（放回会取主机锁，持有到进程退出）；每个进程只成功放回一次，之后的网络不再做，以免撤掉已在运行的网络的改动；因主机锁被占或放回失败而未放回时，下一个需要主机改动的网络启动时重试。Windows 上监听端口的完整节点加本网络的入站规则；完整节点通告子网时开转发与源地址转换，规则与限制同 `run`（见 [`mesh-module.md`](../architecture/mesh-module.md) 独立节点一行）。本机不承载的通告网段（转发未开、没有本机接口在该网段上、macOS 上的 IPv6 网段）不通告，网络带告警 `advertise_withdrawn`，`detail` 列出网段与原因；Windows 上主机锁被其他进程（通常是客户端）持有时不做任何主机改动、不通告子网，告警为 `subnet_router_lock_held`。逐条的警告写入标准错误（macOS 为 `/Library/Logs/anixops-mesh-device.log`，Windows 为 `device.log`）。受管网络只在启动时决定通告哪些网段：之后才开转发或接上局域网，需要重启服务；承载网段（含宿主组网关的组地址段）变化时网络重启。停止网络时等待主机改动撤销完成（最多 30 秒）后才启动替换它的网络；超时仍未撤销完时，同名网络再启动不做主机改动、不通告子网（告警 `advertise_withdrawn`），直到撤销完成后的下一次重启。同一进程中两个都通告子网的网络共用主机转发：一个网络的成员能否经本机到达另一个网络的通告网段，只由引擎收包检查（只交付本机地址与本网络通告网段）拦住，系统层面不另加限制。Windows 服务停止时等待仍在进行的防火墙与地址转换撤销（最多 10 秒），剩下的由下次启动或卸载放回。服务停止的总时长有上限：撤回通告最多 3 秒、停止网络最多 5 秒、撤销主机改动最多 30 秒、关闭运行时最多 5 秒，合计最多 43 秒；Windows 上再加等待防火墙与地址转换撤销的 10 秒，共 53 秒。macOS 的守护进程定义设 `ExitTimeOut` 为 60 秒（launchd 默认 20 秒，超时即 SIGKILL），Windows 的停止等待提示为 60 秒。撤销卡住时进程最迟在上述时间内退出，未撤销完的改动由下次启动放回。卸载脚本在停止服务后调用 `anixops-mesh restore-host`。Linux 上的受管组网也做主机改动：需要它的网络在启动时用 nftables 路由器（`mesh-module.md`「Linux 主机改动」）路由通告的子网并开启 IPv4 转发，与桥接共用同一把主机锁、活动标记与转发开关；停止网络时只删该网络自己的路由表，转发原值与标记在进程退出时放回。主机锁被 `run` 节点等其他进程占着时，该进程直到重启都不做路由，不通告子网并告警 `subnet_router_lock_held`；本机不承载的网段（没有局域网接口在其上、系统 IPv6 转发未开）告警 `advertise_withdrawn`。

## 安装（macOS、Windows）

安装器把程序放到独立位置，接入后注册并启动服务；已接入（状态目录中有 `token` 与 `device.json`）时不再接入，只替换程序并重启服务。凭据只从文件读取或在终端隐藏输入，不出现在命令行中；安装器用后即删除临时凭据文件。面板使用私有 CA 时，CA 文件复制到状态目录旁（macOS `/Library/Application Support/AnixOps/mesh/control-ca.pem`，Windows `%ProgramData%\AnixOps\Mesh\device-control-ca.pem`）再传给 `--ca-file`。

- macOS（root 运行）：`install-device-macos.sh (--binary-url URL | --binary-file FILE) --binary-sha256 HEX --control URL [--token-file FILE] [--latency CODE=MS]... [--ca-file FILE]`。程序在 `/Library/Application Support/AnixOps/mesh/bin/anixops-mesh`。已接入时重新运行只替换程序：先把旧程序与 plist 备份到 `/Library/Application Support/AnixOps/mesh/previous`（0700），`bootout` 并确认已卸载后再安装；新守护进程在 10 秒内不应答（或 launchd 拒绝加载）时，恢复旧程序与 plist 并重新加载旧守护进程，按实际结果报错，全新安装失败则只删除本次创建的程序与 plist（接入结果保留）。凭据提示被中断时恢复终端回显。
- Windows（管理员运行）：`install-device-windows.ps1 (-BinaryUrl URL | -BinaryFile FILE) -BinarySha256 HEX (-WintunUrl URL | -WintunFile FILE) -WintunSha256 HEX -Control URL [-TokenFile FILE] [-Latency CODE=MS,...] [-CaFile FILE]`。程序与 `wintun.dll`（核对架构）在 `%ProgramFiles%\AnixOps\Mesh\device`，程序只从自身目录加载 `wintun.dll`。下载与 `-BinaryFile`/`-WintunFile` 的输入先放进 `%ProgramData%\AnixOps\Mesh\staging-<随机>`（先设为只含 SYSTEM 与 Administrators 的访问列表，不用用户的 `%TEMP%`），在那里校验并运行预检，复制到安装位置后再核对一次 SHA-256；下载必须终止于 https 地址。已安装时先把旧程序与 `wintun.dll` 备份到受保护的 `%ProgramData%\AnixOps\Mesh\previous-device`，新版本的状态管道不应答时放回旧程序、重新注册并启动旧服务，确认应答后才以失败退出（全新安装失败删除新服务与本次放下的程序、`wintun.dll`，接入保留）。上一次失败留下的 `previous-device` 备份存在时拒绝运行且不改动，需按其内容恢复，或加 `-DiscardPrevious` 删除。等待服务管理器真正删除服务后才复制。

下载只接受 https，并核对 SHA-256；程序的 `capabilities` 必须列出 `enroll`、`device`、`device-status`。接入退出码 8 时提示向管理员索取新凭据，9 时提示在 10 分钟内用同一凭据重试。服务启动后以 `device-status` 确认在 10 秒内应答，否则停止并删除服务（接入结果保留，可重新运行安装器）。

卸载：`install-device-macos.sh --uninstall [--purge]`、`install-device-windows.ps1 -Uninstall [-Purge]`：停止并删除服务与程序；状态目录（设备身份）默认保留，`--purge`/`-Purge` 一并删除。卸载不通知面板，管理员需在面板吊销该设备。

CI（`mesh-node-desktop` 作业）在 macos-26 与 windows-latest 上以模拟面板（私有 CA）走完安装、接入、上报、重复安装、令牌吊销与卸载，并检查状态目录权限与状态接口（`.github/scripts/mesh-device-smoke-macos.sh`、`mesh-device-smoke-windows.ps1`）。Windows 作业另在 PowerShell 7 与 Windows PowerShell 5.1 下，经本机 https 源（私有 CA）以下载安装覆盖运行中的设备，并检查校验和不符、跳转到 http 时无改动，以及新版本无法启动时恢复旧程序与旧服务（替身构建 `.github/scripts/mesh-installer-standin.cs`）。

Linux 的 `mesh-node-static` 作业另用两个网络命名空间里的真实设备验证 R29。接入端和独立配置的固定地址完整节点在同一区域报告相同的本机 IPv4 冲突。HTTPS 模拟面板随后接受接入端的认证申请并返回 204，设备在下一次常规轮询前读取新配置，保存替换地址并恢复双向组网连通。完整节点保持原地址，且没有申请换址。两个节点恢复后的报告均无地址冲突。Control 的实际地址池、租约和事务由其 API 与 PostgreSQL 测试另行覆盖。

## OpenWrt（R35，内核 0.5）

软件包、UCI、procd 服务、防火墙与网页插件的细节以 [`openwrt.md`](openwrt.md) 为准，这里只列与本程序相关的约定：

- 软件包 `anixops-mesh`（ipk 与 apk）含本程序、procd 脚本、防火墙规则维护与默认 UCI 配置；musl 静态构建，已提供与暂缓的架构见 `openwrt.md`。闪存占用的上限在各架构的实际大小出来后设定。
- 状态目录固定为 `/etc/anixops-mesh`（OpenWrt 的 `/var` 在内存中），不是 UCI 选项；列入 `/lib/upgrade/keep.d/anixops-mesh`，系统升级后保留设备身份。UCI `/etc/config/anixops-mesh` 只有 `enabled`、`control` 与 LuCI 记录的 `advertise`。
- procd 服务经包装脚本运行 `anixops-mesh device --state-dir /etc/anixops-mesh`：退出码 8 时包装脚本记录日志并停止服务，不再拉起；其他退出码由 procd 每 5 秒重启。
- LuCI 插件 `luci-app-anixops-mesh`：页面经 rpcd 调用 `anixops-mesh device-status` 读取成员、子网、路径与时延，以查看为主；填入凭据时调用 `enroll`（凭据经 rpcd 写入 0600 临时文件）。插件不新增监听端口。通告哪些局域网网段由管理员在面板确认（`PUT /api/v4/kernel/mesh/devices/{id}/subnets`），设备经 `subnet-request`（面板 `POST /api/v5/mesh/device/subnet-request`）提交申请，批准前 LuCI 显示为「待管理员批准」；设备不能自行通告。
- 接管原程序的三种装法（软件包、自写启动脚本、手动运行）沿用 `takeover`；OpenWrt 的 procd 与 `/etc/init.d` 检测随 0.5 加入。

## 卸载

`anixops-mesh rollback --state-dir <接管状态目录>` 恢复原程序，然后删除服务、程序与设备状态目录。卸载不通知面板：管理员在面板吊销或删除该设备，其公钥随之移出准入清单。
