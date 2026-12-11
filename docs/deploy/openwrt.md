# OpenWrt 软件包与网页插件（R32、R35）

OpenWrt 路由器以无 Agent 设备接入组网：软件包只含独立组网程序 `anixops-mesh`、procd 服务、防火墙规则维护与默认 UCI 配置，网页插件在路由器后台显示状态、接入设备、申请通告网段。设备的网络、地址、对端与通告网段全部由面板下发（见 [`mesh-device.md`](mesh-device.md)），UCI 不保存任何组网配置。源文件在 [`apps/mesh-node/openwrt/`](../../apps/mesh-node/openwrt/)。

## 软件包

| 软件包 | 架构 | 内容 | 依赖 |
|---|---|---|---|
| `anixops-mesh` | 每个 OpenWrt 架构一份，见 [`arches.txt`](../../apps/mesh-node/openwrt/arches.txt) | `/usr/bin/anixops-mesh`（musl 静态构建，去符号、全程序链接时优化，见 `build-mesh-node.sh`）、`/etc/init.d/anixops-mesh`、`/usr/libexec/anixops-mesh/service`、`/usr/libexec/anixops-mesh/firewall`、`/usr/share/anixops-mesh/firewall.uc`、`/etc/uci-defaults/90-anixops-mesh`、`/lib/upgrade/keep.d/anixops-mesh` | `kmod-tun`、`firewall4`、`ucode`、`ucode-mod-fs`、`ucode-mod-ubus`、`ucode-mod-uci`（除 `kmod-tun` 外，默认固件均已带有） |
| `luci-app-anixops-mesh` | `all` | 两个页面（状态、设置）、菜单、权限、rpcd 后端、简体中文翻译 | `luci-base`、`rpcd-mod-ucode`、`anixops-mesh` |
| `anixops-mesh-keyring` | `all` | 软件源的公钥：ipk 装入 `/etc/opkg/keys/<指纹>`，apk 装入 `/etc/apk/keys/`；用于接收密钥轮换，可选（程序包不依赖它）；仓库提交了公钥后才会生成 | 无 |

每个软件包提供 ipk（opkg，OpenWrt 23.05、24.10）与 apk（OpenWrt 25.12 起）两种格式，由 [`.github/scripts/package-openwrt.sh`](../../.github/scripts/package-openwrt.sh) 生成：ipk 由脚本直接写出（归档内容按名称排序、属主 root、时间取提交时间，文件与目录权限由脚本设定、不取构建机的 umask，可重复构建），apk 由 apk-tools 3 的 `apk mkpkg` 写出（文件时间同样取提交时间，可重复构建）（与 OpenWrt 构建系统在主机上使用的工具相同；设备上的 apk 不含 mkpkg），架构无关的包按 apk 的约定标记为 `noarch`，并在 25.12 设备上实际安装验证。安装与卸载脚本与 OpenWrt 自身构建系统生成的模板相同，由设备的 `/lib/functions.sh` 处理用户组、开机自启与 `uci-defaults`。

程序是静态构建，同一指令集的所有 OpenWrt 架构共用一份构建，只是包的架构标记不同（OpenWrt 只安装架构在本机列表中的包）。当前提供：

| OpenWrt 架构 | 程序构建 |
|---|---|
| `x86_64` | `x86_64-unknown-linux-musl` |
| `aarch64_generic`、`aarch64_cortex-a53`、`aarch64_cortex-a72`、`aarch64_cortex-a76` | `aarch64-unknown-linux-musl` |
| 带浮点单元的 ARMv7：`arm_cortex-a5_vfpv4`、`arm_cortex-a7_neon-vfpv4`、`arm_cortex-a7_vfpv4`、`arm_cortex-a8_vfpv3`、`arm_cortex-a9_neon`、`arm_cortex-a9_vfpv3-d16`、`arm_cortex-a15_neon-vfpv4` | `armv7-unknown-linux-musleabihf`（硬件浮点） |
| 不带浮点单元的 ARMv7：`arm_cortex-a7`、`arm_cortex-a9` | `armv7-unknown-linux-musleabi`（软件浮点） |
| `arm_arm1176jzf-s_vfp` | `arm-unknown-linux-musleabihf`（ARMv6，硬件浮点） |
| `arm_mpcore` | `arm-unknown-linux-musleabi`（ARMv6，软件浮点） |

ARMv5（`arm_arm926ej-s`、`arm_xscale`）与 MIPS（`mips_24kc`、`mipsel_24kc`）随后加入：这两类处理器没有 64 位原子操作，组网模块需先改为不依赖它；MIPS 在 Rust 中为三级目标，需要 nightly 与 `build-std`。ARMv4（`arm_fa526`）没有对应的 Rust 目标，不提供。

### 版本

软件包版本是发布版本的第 1 版（`0.5.0-r1`）。预发布版本须排在正式版本之前，两种格式的写法不同：ipk 为 `0.5.0~rc.1-r1`（opkg 中 `~` 排在最前），apk 为 `0.5.0_rc1-r1`（apk 的预发布后缀）。文件名统一使用发布标签中的写法（`anixops-mesh_0.5.0-rc.1-r1_<架构>.ipk`），因为发布附件的文件名不能含 `~`。

### 安装

OpenWrt 软件包与签名软件源从 0.5 开始发布；0.4 系列（含候选版）继续在 GitHub Actions 打包、校验和运行安装测试。适用版本的发布附件包括各架构的 ipk 与 apk、网页插件，以及列出全部软件包的 `anixops-mesh-<版本>-openwrt-SHA256SUMS`，均有构建证明。可下载后以本地文件安装。发布流程先检查该版本的程序是否提供 `enroll`、`device`、`device-status`、`device-config` 与 `subnet-request`，缺任何一项时该版本不附带 OpenWrt 软件包（发布说明注明原因），避免发出无法接入的软件包。发布流程还先运行本页「CI」一节的全部检查（`openwrt.yml` 以 `workflow_call` 被发布流程调用，含对本地测试面板的真实程序测试），任何一项失败则不打包、不发布。

```sh
# OpenWrt 23.05、24.10
opkg update
opkg install ./anixops-mesh_<版本>_<架构>.ipk ./luci-app-anixops-mesh_<版本>_all.ipk

```

25.12 起的 apk 对未签名的本地文件会拒绝安装（本地包未经 OpenWrt 构建密钥签名），不要为此加 `--allow-untrusted`；请使用下面的签名软件源安装。

安装后服务默认关闭；在「服务 → 内网组网 → 设置」中接入设备后自动启用并启动。

### 签名的软件源

从 0.5 起，最新的正式版本发布在 GitHub Pages，由发布流程在打标签后生成并签名。软件源按 OpenWrt 架构分目录，每个目录同时含该架构的 `anixops-mesh`、与架构无关的 `luci-app-anixops-mesh` 和 `anixops-mesh-keyring`，所以每台设备只需一行软件源配置：

| 包管理器 | 适用 | 软件源地址 | 配置文件 |
|---|---|---|---|
| opkg | OpenWrt 23.05、24.10 | `src/gz anixops https://anixops.github.io/AnixOps-core/openwrt/opkg/<架构>` | `/etc/opkg/customfeeds.conf` |
| apk | OpenWrt 25.12 起 | `https://anixops.github.io/AnixOps-core/openwrt/apk/<架构>/packages.adb` | `/etc/apk/repositories.d/customfeeds.list` |

`<架构>` 是 `opkg print-architecture`（apk 为 `cat /etc/apk/arch`）列出的、`arches.txt` 中有的那个，例如 `aarch64_generic`。

两种格式使用不同的密钥，私钥只存在于发布流程的受保护环境，不在仓库中：

- opkg：`Packages` 用 usign（Ed25519）签名，签名文件为 `Packages.sig`，设备上的公钥放在 `/etc/opkg/keys/<指纹>`（`check_signature` 为 OpenWrt 默认开启）。
- apk：`packages.adb` 索引用 ECDSA P-256 私钥签名，设备上的公钥（PEM）放在 `/etc/apk/keys/`。软件包本身不单独签名，其内容由已签名的索引中的摘要保证。

公钥提交在 [`apps/mesh-node/openwrt/keys/`](../../apps/mesh-node/openwrt/keys/README.md)，并发布在软件源根目录的 `keys/`，指纹列在 `fingerprints.txt`。首次安装必须带外核对指纹：以本仓库（提交的公钥与发布说明）为准，不要只凭软件源上的文件。usign 指纹是 `usign -F -p <公钥文件>` 的输出（也是文件名）；apk 公钥的指纹是其 DER 公钥的 SHA-256：`openssl pkey -pubin -in <公钥.pem> -outform DER | sha256sum`。

当前的公钥指纹：

| 用途 | 文件 | 指纹 |
| --- | --- | --- |
| opkg（usign） | `keys/usign/6b603fedeeea8645` | `6b603fedeeea8645` |
| apk（ECDSA P-256） | `keys/apk/anixops-mesh-feed.pem` | `e5953388386ff38f1f589f9e23facbc35b009d17c90757485349b731323fa1e6` |

首次安装（以 aarch64_generic 为例；密钥文件先从仓库取得并核对指纹，再复制到设备）：

```sh
# OpenWrt 23.05、24.10
cp <指纹> /etc/opkg/keys/<指纹>
echo 'src/gz anixops https://anixops.github.io/AnixOps-core/openwrt/opkg/aarch64_generic' >> /etc/opkg/customfeeds.conf
opkg update
opkg install anixops-mesh luci-app-anixops-mesh

# OpenWrt 25.12 起
cp anixops-mesh-feed.pem /etc/apk/keys/manual-anixops-mesh-feed.pem
echo 'https://anixops.github.io/AnixOps-core/openwrt/apk/aarch64_generic/packages.adb' >> /etc/apk/repositories.d/customfeeds.list
apk update
apk add anixops-mesh luci-app-anixops-mesh
```

不要使用 `--allow-untrusted`、不要关闭 `check_signature`：签名校验失败时（密钥不符、索引被改动）`update` 或安装应当失败。可选地再安装 `anixops-mesh-keyring`（`opkg install anixops-mesh-keyring` 或 `apk add anixops-mesh-keyring`），之后密钥由软件包管理；apk 上可以删除手工放入的 `manual-anixops-mesh-feed.pem`，opkg 的密钥文件同名，由密钥环接管，所以在 opkg 上卸载密钥环也会删除手工放入的同名公钥（文件名即指纹），之后 `opkg update` 会因缺少公钥而失败（失败是安全方向），需要重新手工放入公钥。程序包不依赖密钥环，本地文件安装不受影响。

密钥轮换通过密钥环完成：先把新公钥加入 `keys/`（旧公钥保留），发布一个仍由旧私钥签名、密钥环含新旧两把公钥的版本；设备升级后信任新旧两把，再换用新私钥签名，最后在后续版本中移除旧公钥。私钥泄露时不能走这条路径（攻击者可用旧私钥签发密钥环），需要在发布说明中通知并让用户按首次安装的方式带外更换公钥。

软件源只含最新的正式版本；较旧的补丁线（例如在最新版本之后发布旧系列的补丁）不会替换它，旧版本从发布附件下载。0.4 系列以及程序缺少所需子命令的版本都保留原有软件源。软件源由仓库变量 `OPENWRT_FEED=1` 开启；开启后缺少私钥、公钥，或签名不能用已提交的公钥验证时，发布流程失败而不是跳过（设置步骤见 `docs/manual-intervention.md`）。

### 升级与卸载

- 回滚：从签名软件源安装旧版本（opkg 加 `--force-downgrade`，apk 指定旧版本号），或安装已用发布附件中的 SHA-256 清单与构建证明校验过的本地文件。不要用 `--allow-untrusted` 绕过签名校验；CI 的回滚测试只对测试自己构建的本地文件使用该参数。
- 升级（opkg 安装更高版本的 ipk、`apk add` 更高版本的 apk）保留 UCI 配置、状态目录（设备身份）与防火墙区域；sysupgrade 同样保留状态目录（`/lib/upgrade/keep.d/anixops-mesh`）。CI 以同一构建打出 99.0.0 版本，测试从当前版本升级。
- 卸载时先停止服务，再删除防火墙规则与 `anixmesh` 区域，并删除整个状态目录 `/etc/anixops-mesh`（设备令牌、设备密钥、各网络密钥），避免转让或返修的路由器上留下有效凭据；UCI 配置 `/etc/config/anixops-mesh` 按 OpenWrt 惯例保留。
- 重装：opkg 的 `--force-reinstall` 等同卸载后重新安装，同样删除设备身份，之后需要重新接入；apk 的 `apk fix --reinstall` 只替换文件，不执行卸载脚本，保留设备身份与防火墙区域。两者都保留 UCI 配置，CI 分别检查。
- 卸载不通知面板：面板上的设备仍然存在，管理员应在面板吊销该设备（吊销同时把它的公钥移出 `native_keys`）。

## UCI 配置

`/etc/config/anixops-mesh`，首次安装时由 `uci-defaults` 创建；已存在时不覆盖（升级、重装与 sysupgrade 均保留）。

```
config device 'main'
	option enabled '0'
	option control ''
	# list advertise '192.168.1.0/24'
```

| 选项 | 含义 |
|---|---|
| `enabled` | 服务是否运行。未接入（状态目录中没有设备令牌）时即使为 `1` 也不启动 |
| `control` | 接入时使用的面板地址，仅作显示；接入后程序以状态目录中的 `device.json` 为准 |
| `advertise` | 本机最近一次提交成功的通告网段申请，只供网页插件显示「待管理员批准」；是否生效以面板下发为准 |

网页插件对 UCI 有写权限（设置页的启用开关需要），该权限覆盖整个 `anixops-mesh` 配置，经 LuCI 的通用 UCI 接口或命令行写入的值不经插件校验。因此：

- 设备状态目录固定为 `/etc/anixops-mesh`，不是 UCI 选项：其中有设备令牌与密钥，若可配置，持有该权限的账户可把它改到网页根目录 `/www` 下而被未认证下载，或改到 `/tmp` 而在重启后丢失设备身份。OpenWrt 的 `/var` 位于内存中，因此放在 `/etc` 下，并列入 `/lib/upgrade/keep.d/anixops-mesh`，sysupgrade 后保留设备身份。早期软件包写入的 `state_dir` 选项在升级时删除，任何位置都不读取它。
- rpcd 后端读取 `control` 与 `advertise` 后重新按接入与申请时的规则校验，不符合的不返回给页面。
## procd 服务

`/etc/init.d/anixops-mesh`（`START=95`）在 `enabled=1` 且状态目录中有设备令牌时启动两个实例：`device` 运行 `/usr/libexec/anixops-mesh/service /etc/anixops-mesh`，后者运行 `anixops-mesh device --state-dir /etc/anixops-mesh`；`firewall` 维护防火墙规则（见下节）。未启用或没有令牌时不启动实例，并删除防火墙规则。修改 UCI 配置后 procd 自动重新加载服务。

- 程序异常退出时由 procd 重启：每次间隔 5 秒，不限次数（路由器须在上游网络等原因消除后自行恢复；有限次数用尽后服务会一直停止直到重启或手工操作）。状态页区分「已启用，未运行」与「已停用」。
- 退出码 8 表示面板已吊销设备令牌（程序已删除令牌）。重启无济于事，因此包装脚本停止服务、不再重启，并写一条系统日志；重新接入后服务再次启动。开机时没有令牌同样不启动。
- 停止服务时 procd 向包装脚本发送 SIGTERM，包装脚本转发给程序，等待程序关闭网络后退出。程序 25 秒内未退出时包装脚本自行强制结束它；procd 的等待上限（`term_timeout`）为 30 秒，超时后只强制结束包装脚本本身，因此程序必须先于此结束，否则会带着虚拟网卡与监听端口留在系统中。
- 包装脚本 `service` 与 procd 仍以 root 启动，未使用 ujail（多数固件没有它，容器测试也无法覆盖）；降权由程序自己完成，见下节「运行身份」。

## 运行身份

程序以服务用户 `anixops-mesh` 运行，不再是 root。root 只负责启动（procd、包装脚本 `service`）和下述迁移；程序被攻破时，攻击者拿不到改写系统文件、安装持久化程序、读取其他服务密钥的能力。

- **用户与组**：软件包以 OpenWrt 自带的 `Require-User: anixops-mesh:anixops-mesh`（ipk 在控制文件中，apk 在 `lib/apk/packages/anixops-mesh.rusers`）声明。安装时 `/lib/functions.sh` 的 `default_postinst`（apk 的 post-install 先调用 `add_group_and_user`）调用 `add_group_and_user`，它用 `group_exists`、`group_add_next`、`user_exists`、`user_add` 与 `group_add_user` 建组与用户：已存在则不改；用户无登录 shell（`/bin/false`）、家目录 `/var/run/anixops-mesh`、不属于其他组。这几个函数的签名与行为在 OpenWrt 23.05、24.10 与 25.12 的 `package/base-files/files/lib/functions.sh` 中一致。
- **状态目录**：`/etc/anixops-mesh` 为 0700，属 `anixops-mesh:anixops-mesh`。新装时由 uci-defaults 建立（先 0700 再改属主）；从网页接入时 rpcd 在目录不存在时同样建立。其中的文件全部属服务用户。
- **程序内降权**：root 启动的 `device`、`enroll`、`device-status`、`subnet-request`、`region-request`、`device-config` 在打开状态目录之前，看到目录属非 root 用户，就切换为该用户（规则与顺序见 [`mesh-device.md`](mesh-device.md)「运行身份（Linux）」）。接入时网页插件写的凭据文件是 root 的 0600 临时文件，程序在切换前读入内存。
- **能力**：只有 `device` 保留 `CAP_NET_ADMIN`（虚拟网卡、地址与路由），同时放进 inheritable 与 ambient 集，使子网路由器启动的外部程序 `nft` 在 `no_new_privs` 下也有它；bounding 集只有这一项。其余子命令没有任何能力。`PR_SET_NO_NEW_PRIVS` 对全部子命令设置。不授予 `CAP_NET_BIND_SERVICE`（面板给每个网络固定的端口 11010）。
- **防护边界**：`CAP_NET_ADMIN` 本身能改 nftables、路由和网卡，所以本机制**不**防护网络层面的篡改；防护的是文件系统、进程与持久化：程序不能改写系统文件、不能装持久化程序、读不到其他服务的密钥，也不能再变回 root。
- **root 一侧不读服务用户可写的文件**：防火墙脚本经 `device-config` 取配置，rpcd 经 `device-config` 取地区测量开关，令牌用 `lstat` 判断（见「防火墙」与「网页插件」）。

### 状态目录迁移

早期软件包的状态目录属 root。init 脚本在每次启动时（`enabled=1`，读取任何内容之前，可重复执行）检查目录：

| 状态目录 | 动作 |
| --- | --- |
| 不存在 | 不做什么（接入时建立） |
| 符号链接或不是目录 | 拒绝启动，`daemon.err` 记录，删除防火墙规则 |
| 真实目录，属主 uid 为 0，或属主 uid 在 `/etc/passwd` 中没有条目（sysupgrade 之后数字 uid 变了，原用户已不存在） | `chmod 0700`，再由内向外逐项 `find -depth -exec chown -h ... \;` 到服务用户（顶层目录最后改），完成后再 `chmod 0700` 顶层目录，并记 `daemon.notice`。这样的目录此前只有 root（或已不存在的用户）能写，递归改属主是安全的。属主 uid 不存在（不是 0）时另有条件：该 uid 的旧进程可能写过这棵树，其中指向 root 文件（如 `/etc/shadow`）的硬链接会被一并改属主，`-h` 防不住硬链接，所以须 `/proc/sys/fs/protected_hardlinks` 为 1（此时该用户不能对不属于它的文件建硬链接）；不是 1 或读不出时拒绝启动，`daemon.err` 提示管理员检查目录后自行执行 `chown -R -h anixops-mesh:anixops-mesh /etc/anixops-mesh` |
| 属服务用户 | 什么也不做。此后 root **永远不**对该目录做递归操作：服务用户可能在其中放了链接 |
| 属其他现存用户 | 拒绝启动，`daemon.err` 记录，目录不改动 |
| 服务用户不存在 | 拒绝启动，`daemon.err` 记录，目录不改动（重装软件包） |

`chown -R` 必须带 `-h`：BusyBox 的 `chown` 不带 `-h` 时，`-R` 虽不跟随链接去遍历，但对遇到的链接仍调用 `chown(2)`，改的是链接指向的文件（源码 `coreutils/chown.c`：无 `-h` 时 `chown_func = chown`，有 `-h` 时为 `lchown`）。CI 在目录中放一个指向 root 文件的链接，迁移后该文件仍属 root。

迁移用 `find "$dir" -depth -exec chown -h uid:gid {} \;` 而不是 `chown -R`：`-depth` 让顶层目录最后才改属主，期间服务用户拿不到目录的写权限。BusyBox 的 `FEATURE_FIND_DEPTH` 与 `FEATURE_FIND_EXEC` 在 OpenWrt 23.05、24.10、25.12 的默认配置中均为开启；`-exec ... +`（`FEATURE_FIND_EXEC_PLUS`）在 23.05 中关闭，所以用 `\;`。

### 运行目录

服务用户的家目录是 `/var/run/anixops-mesh`，与 root 一侧的运行目录相同：`Require-User` 没有家目录字段，`user_add` 默认把家目录设为 `/var/run/用户名`，不手工创建用户就无法改为 `/var/empty`。因此防火墙脚本和 `firewall.uc` 在使用该目录前先检查：不存在时以 `mkdir -m 0755` 创建；已存在时必须是真实目录（不是链接）、属主 uid 为 0、组和其他用户不可写，否则拒绝运行，不改动规则。CI 把它换成链接、改属主为其他用户或服务用户、改成组或其他用户可写，均要求同步失败，并要求缺失时自动重建。

### 主机目录

主机锁 `host.lock` 与活动标记 `bridge-active` 位于主机目录 `<运行时根目录>/anixops-mesh-host/`。`/run` 存在且为目录时（包括指向目录的符号链接），采用 `/run`，否则采用 `/var/run`。OpenWrt 的主机目录为 `/var/run/anixops-mesh-host/`，防火墙运行目录为 `/var/run/anixops-mesh/`，后者归 root 所有。init 脚本通过 `anixops-mesh host-dir` 获取主机目录的绝对路径，命令失败或返回的路径无效时拒绝启动。脚本处理状态目录后，以 root 准备主机目录，再启动程序。

目录缺失时，脚本以 `mkdir -m 0700` 创建，并用 `chown -h` 将目录交给服务用户。创建前后均检查符号链接。现有目录须为真实目录，归服务用户所有，权限为 `0700`。对于归 root 所有的空目录，脚本将权限设为 `0700` 后移交。若目录只包含归 root 所有、硬链接数为 1 且当前无人持有的普通锁文件 `host.lock`，脚本先获取锁并移交锁文件，再将目录权限设为 `0700` 并移交。若归 root 所有的目录包含活动标记 `bridge-active`，应先运行 `anixops-mesh restore-host` 清理并移除标记，再启动服务。目录为链接、属主不符、服务用户目录权限不符，或 root 目录不满足上述移交条件时，脚本拒绝启动并记录 `daemon.err`。

`device` 以服务用户身份在主机目录中获取锁和写入活动标记。`nft` 子进程通过继承的 ambient `CAP_NET_ADMIN` 建立路由表，支持通告子网的 full 节点以服务用户身份运行。

从 0.6 起，软件包只使用主机目录内的锁和活动标记。仅使用旧锁的进程与新版在同一主机上运行时无法互斥。升级前若主机曾有节点仅使用旧式路径，或发现 `/run/anixops-mesh-host.lock`、`/run/anixops-mesh-bridge-active`、`/var/run/anixops-mesh-host.lock` 或 `/var/run/anixops-mesh-bridge-active`，先停用节点服务及其自动重启（包括 procd 管理的实例），并确认所有节点进程已退出。存在旧文件时，以 root 从绝对路径运行适配本机的 0.5.x 系列最新正式版（不低于 v0.5.2）的 `anixops-mesh restore-host`，确认命令退出码为 0 且上述两个旧活动标记路径均无残留后，再升级并启动新版。完整步骤与失败处理见[旧式主机锁与活动标记清理](../manual-intervention.md#旧式主机锁与活动标记清理运维)。

服务启用时，init 脚本检查 `/run/anixops-mesh-bridge-active` 和 `/var/run/anixops-mesh-bridge-active`。任一路径仍有活动标记或符号链接（包括悬空链接）时，脚本拒绝启动，日志会给出标记路径。按上文完成清理后再试。清理成功后若仅剩旧锁文件，可正常启动服务。

回退到仅使用旧式标记的节点前，先停止 0.6 节点及其自动重启，由 root 运行当前已安装的 0.6 `/usr/bin/anixops-mesh restore-host`。确认命令退出码为 0 后，再替换软件包并启动旧节点。

软件包卸载（`prerm` 的 remove）先以 root 尝试执行 `restore-host`，再删除 `host-dir` 返回的主机目录和 `/var/run/anixops-mesh/`。升级时保留这两个目录。CI 容器测试验证主机目录路径及缺失、链接、属主不符、权限不符和 root 所有的目录交接等场景。测试还验证 full 节点已创建 `anixops_router_*` 表并开启转发，状态无 `advertise_withdrawn` 或锁相关告警，且锁文件和活动标记均归服务用户所有。容器通过 `--security-opt systempaths=unconfined` 使 `/proc/sys` 可写，以验证转发开关。

### sysupgrade

`/lib/upgrade/keep.d/anixops-mesh` 保留状态目录，sysupgrade 按数字 uid 还原属主。新固件重新创建用户后，uid 可能与之前不同；这时目录属主是一个 `/etc/passwd` 中没有条目的 uid，满足上表第三行，下次启动在 `protected_hardlinks` 为 1 时自动迁移到现在的服务用户。若该 uid 恰好被另一个现存用户占用，则按「属其他现存用户」拒绝启动，需手工处理（`chown -R -h anixops-mesh:anixops-mesh /etc/anixops-mesh` 之前先确认没有其他用途）。

## 防火墙

OpenWrt 默认防火墙（fw4）拒绝转发和 WAN 入站；不在任何区域中的虚拟网卡也无法与局域网互通。软件包依赖 `firewall4`；没有 fw4 或 `/etc/config/firewall` 时服务不启动并记录原因。软件包维护以下规则，均写在 `/etc/config/firewall` 中（fw4 的标准配置），只改动名为 `anixmesh` 的区域与名称以 `anixmesh_` 开头的规则：

| 规则 | 内容 | 何时存在 |
|---|---|---|
| 区域 `anixmesh` | 设备 `anixmesh-+`（全部组网虚拟网卡，编号在启动时分配）；`input` REJECT（组网成员不能访问路由器自身的网页后台、SSH、DNS 等服务）；`output` ACCEPT；`forward` REJECT（同一区域内也不转发：路由器不在两个组网网络之间转发流量，网络之间互相隔离） | 安装时创建（安装时未能创建的，服务启动前创建），此后保留（管理员修改的选项不被覆盖），卸载时删除 |
| `anixmesh_ping` | 接受组网成员发往路由器组网地址的 ping（IPv4 echo-request），用于路径与延迟排查；其他服务仍不可访问 | 服务运行时 |
| `anixmesh_wan_<协议>_<端口>` | 从上游区域接受面板下发的监听端口（`network.listen`，未给出端口时为 11010），只此端口与协议。上游区域为持有 IPv4 默认路由的接口所在的区域（取自 netifd）；netifd 不可用时为名为 `wan` 的区域；都找不到时不开放并记录告警。上游区域不是 `wan` 时规则名中加区域名 | 本机在某个网络中是完整节点时 |
| `anixmesh_in_<网段>` | 从 `anixmesh` 转发到该网段所在接口的区域，目的地址限于该网段 | 完整节点，且该网段是面板已批准下发的通告网段（`subnets.advertise`） |
| `anixmesh_out_<网段>` | 从该网段所在接口的区域转发到 `anixmesh`，源地址限于该网段 | 同上 |

网段所在的区域按路由器自己的接口确定：取包含该网段、前缀最长的 IPv4 接口网络（netifd 的当前地址，含 DHCP；netifd 不可用时取 `/etc/config/network` 中的静态地址），再取该接口所属的防火墙区域。确定不了时（网段不在任何接口上，或接口不属于任何区域）不猜测、不开放，记录告警。

组网成员访问路由器组网地址上的其他服务（包括 DNS）一律拒绝。内网域名的固定解析地址（`dns.resolver_address`）由程序在虚拟网卡上直接应答，不经过路由器的入站规则，因此不受影响。

规则由 `/usr/libexec/anixops-mesh/firewall`（`firewall.uc`，经 UCI 接口修改）按状态目录中的 `config.json`（格式见 [`mesh-device.md`](mesh-device.md)）生成：这是程序校验通过后保存的面板应答，含网络密钥。状态目录归服务用户（见「运行身份」），它可以把文件换成符号链接、命名管道或超大文件，所以 root 的防火墙脚本不再自己打开该文件，而是运行 `anixops-mesh device-config --state-dir /etc/anixops-mesh`：程序先成为服务用户，再经目录描述符、不跟随链接、只读普通文件（至多 1 MiB）读出，只把防火墙需要的字段（`role`、`listen`、`subnets.advertise`）以 JSON 打印到标准输出，不含密钥，也不复制到其他位置。该命令限时 20 秒：镜像有 `timeout` 时用 `timeout -s KILL`，没有时（23.05 默认固件没有）由 shell 起一个定时器杀掉它；输出先写入 `/var/run/anixops-mesh/` 下 root 所有的文件再读，因此残留的子进程也不会挂住读取。命令失败、超时或输出不是合法 JSON，都与以前配置读不出一样，计为一次同步失败，连续失败触发关闭。管理员在网页后台暂存而尚未应用的防火墙修改（`/tmp/.uci`）不会被一并提交：libuci 加载配置时总会合并这些暂存修改，与游标的暂存目录无关，所以每次同步把已提交的 `/etc/config/firewall` 与 `/etc/config/network` 复制到本次运行独有的目录（`/var/run/anixops-mesh/uci.XXXXXX`），以无人暂存的包名修改，再整体写回，写回前确认防火墙文件在此期间未被修改；若已被修改则本次同步失败，下一次同步按新内容重做。比较与替换之间仍有数毫秒的窗口，管理员恰在此刻提交的修改会丢失，这是已知的残留风险。写回时先以 `mktemp` 在 `/etc` 下生成本次运行独有的临时文件（保留原文件的权限与属主），核对写入字节数并 `sync` 后读回比对，一致才以 `rename` 替换；写入失败（例如 overlay 空间已满）时原文件保持不变并报错。每次运行都持有 `/var/lock/anixops-mesh-firewall` 的 `flock` 锁，服务停止时的清理与下一次启动的同步不会同时修改防火墙文件。锁不决定先后：watcher 启动时把自己的 pid 写入 `/var/run/anixops-mesh/firewall-watcher`，停止时只有该文件仍是自己的 pid 才删除规则，所以重启时旧 watcher 的清理不会撤销新 watcher 已同步的规则。系统缺少 busybox 的 `flock` 时，`sync` 与 `watch` 拒绝执行（服务不启动），`clear`、`remove`、`zone` 不加锁照常执行并告警。服务启动时先同步一次，失败则不启动程序；之后 procd 实例 `firewall` 每 30 秒同步一次（面板配置每分钟读取一次），只有规则变化时才提交并重新加载防火墙；重新加载失败时记下待重载标记（`/var/run/anixops-mesh/firewall-reload-pending`），之后即使规则未变也会重新加载，成功前每次同步都计为失败，连续失败照常触发关闭；防火墙被禁用时同步仍成功，但首次发现时告警一次；服务停止时删除全部 `anixmesh_*` 规则（区域保留），不留开放的端口。接入端（`role` 为 `access`）只有 `anixmesh_ping`，组网流量全部由程序主动外连。

同步失败（`config.json` 无法读取或解析、`/etc/config/firewall` 无法读写、防火墙重新加载失败）每次都记入系统日志。连续 3 次失败时按失败即关闭处理：删除全部 `anixmesh_*` 规则（转发与监听端口随之关闭），系统日志记录严重级别告警，状态页显示「防火墙规则无法生效」提示；之后一次同步成功即恢复规则并消除提示。

## 网页插件

菜单「服务 → 内网组网」，两个页面：

- **状态**：每 5 秒刷新。设备的接入状态、面板地址、服务状态、面板连接状态、最近读取配置与最近上报时间；每个网络的运行状态与失败原因、虚拟地址、前向保密、告警、重叠网段，以及成员列表（虚拟地址、网段、路径、跳数、延迟、前向保密）。字段与 `GET /v1/mesh` 应答一致，见 [`mesh-status.md`](../architecture/mesh-status.md)。未知的失败码与告警码显示为「未知故障：代码」「未知告警：代码」。防火墙规则连续同步失败而关闭时，页面顶部显示提示（见「防火墙」）。
- 页面中来自页面以外的值（UCI、状态快照、接口名与网段）一律以文本节点插入：LuCI 的 `E()` 把数组中的字符串转为文本节点，单独的字符串子节点则写入 `innerHTML`。CI 以每个字段都含 HTML 标记的数据渲染两个页面，检查没有任何标记写入 `innerHTML`。
- **设置**：启用服务开关；接入设备（填写面板地址与一次性入网凭据）；通告的局域网网段申请。

后端是 rpcd 的 ucode 插件 `luci.anixops-mesh`，只在本机运行 `anixops-mesh` 子命令，不监听任何端口（R11）；面板只由程序自己访问。

| 方法 | 权限 | 作用 |
|---|---|---|
| `status` | 读 | 读取 UCI、程序能力与 `anixops-mesh device-status` 的快照；地区测量是否打开（`regions`）取自 `anixops-mesh device-config` 的顶层字段，rpcd 不再自己读取 `device.json`；令牌是否存在以 `lstat` 判断，必须是普通文件，符号链接不算。程序能力按程序文件（inode、大小、修改时间）缓存，不在每次刷新时运行程序；`device-status` 读写超时各 3 秒 |
| `lan_networks` | 读 | 本机各接口的私有 IPv4 网段，作为申请候选 |
| `enroll` | 写 | 接入设备 |
| `request_subnets` | 写 | 提交或撤回通告网段申请 |
| `request_region` | 写 | 提交地区变更申请（参数 `region`、可选 `reason`） |
| `withdraw_region` | 写 | 撤回待处理的地区变更申请 |

除 `enroll` 外，rpcd 后端同步调用程序（与改动前相同）：`status`、`request_subnets`、`request_region`、`withdraw_region` 的运行时间由程序自身的限制约束（面板请求最长约 30 秒，见 `apps/mesh-node/src/https.rs` 的 `REQUEST_TIMEOUT`），低于 uhttpd 的 ubus 网关默认的 60 秒。`enroll` 最长约 120 秒（目录请求 30 秒 + 测量 `MEASURE_LIMIT` 60 秒 + 登记请求 30 秒），在后台运行，不依赖 rpcd 的事件循环或延迟应答（各版本的 rpcd 行为不一致）：校验通过后，后端以一次立即返回的同步调用启动一个脱离的 shell 任务，立即返回 `{ "result": "started" }`（校验错误与 `busy` 仍立即返回）。任务在 `/var/run/anixops-mesh` 下由 `mktemp -d` 创建的 0700 目录中运行（该目录须通过与防火墙脚本相同的检查：root 所属的真实目录、仅 root 可写，否则返回 `error`），程序的参数以位置参数传入（不拼接命令行），输出写入该目录的 `OUT`，程序结束后原子地写入退出码 `RC`。任务的完成由 `status` 与新的 `enroll` 调用惰性处理：发现 `RC` 即读取输出（至多 1 MiB）、按原有规则映射结果、同步执行后续步骤（写 UCI、`init enable`、`init restart`）、删除凭据文件与任务目录；无 `RC` 且运行超过 180 秒（内存中的起始时间，rpcd 重启后取目录内的 `STARTED`）则校验 `/proc/PID/cmdline` 仍是该程序后以 SIGKILL 结束，结果为 `timeout`。网页每 2 秒轮询 `status`，其 `enroll_task` 为 `null`（无任务）、`{ "state": "running" }` 或 `{ "state": "done", "result": … }`，`result` 即原先 `enroll` 返回的对象（`ok`、`rejected`、`unreachable`、`timeout` 等）。180 秒不小于程序自身的最坏情况 120 秒，避免在面板已消耗一次性凭据、本机状态尚未写入时被强杀；凭据文件在任何结果下都会删除。rpcd 重启后，`status` 按任务目录中的文件接管未完成的任务。已有接入在进行时再次调用 `enroll` 返回 `busy`，不运行程序。不需要 `ucode-mod-uloop`。

后台任务在脱离前于任务目录内打开输出文件与 PID、退出码的暂存文件。后台 shell 通过已有描述符写入，并将暂存文件原子改名。清理时先删除每个暂存名，再删除最终名，因此后台 shell 迟到的写入不会重新留下结果文件。接入程序本身只继承用于记录输出的标准输出和标准错误。首次发现超时，后端在 root 专用目录记录该进程的 PID 和启动时钟计数，删除凭据，并在进程身份匹配时发送终止信号。进程尚未回收时任务仍显示为运行中，下一次新接入返回 `busy`。下一次轮询或 rpcd 重启接管时，取得后台 shell 在回收后写入的退出码，或确认原进程已消失，即返回 `timeout` 并清理任务。

### 接入

面板地址只接受 `https://主机[:端口]`，与程序的 `--control` 相同（见 [`mesh-device.md`](mesh-device.md)），不含路径、用户名、查询参数与需要转义的字符；入网凭据须以 `mse_` 开头、只含可见 ASCII 字符、不超过 256 字节。凭据写入 `/tmp`（内存）中权限 0600 的临时文件，以 `--token-file` 交给 `anixops-mesh enroll`，调用结束立即删除，不出现在任何命令行中，也不写入闪存。成功后保存面板地址、启用并重启服务。程序退出码 8 显示「面板拒绝了该入网凭据」，9 显示「无法连接面板」。程序的 `capabilities` 在 `enroll_options` 中列出 `regions` 时，接入对话框提供「测量到各地区的时延」选项（默认关闭；重新接入时按设备当前状态预先勾选），勾选后 `enroll` 的可选参数 `regions` 为 `true`，后端在命令行追加 `--regions`；`regions` 不是布尔值时返回 `invalid_regions`，程序不支持时返回 `unsupported`。状态方法另返回 `supported.regions` 与 `regions`（仅由状态目录中 `device.json` 的 `regions` 是否为 `true` 得出，不返回该文件的其他内容），接入表格据此显示「地区测量」的开关状态。

### 通告网段申请

设备的配置只来自面板，设备拒绝面板配置之外的内容（R31），因此网页插件不能直接修改通告网段，而是向面板提交申请（`anixops-mesh subnet-request`，面板接口 `POST /api/v5/mesh/device/subnet-request`），由管理员在面板批准后随下一次配置下发生效。

- 每次申请是完整的网段列表，覆盖此前待批准的申请；空列表撤回申请。批准即替换设备当前的通告网段。
- 只能申请私有 IPv4 网段（10/8、172.16/12、192.168/16 之内），前缀 8–30，主机位必须为零，至多 16 项，不得重复；插件先在本机检查，面板按其规则再次校验（与地区网段、宿主组地址范围、其他完整节点网段等的重叠）。
- 只有完整节点可以申请；面板以 `not_full_node` 拒绝时插件显示「仅完整节点可通告网段」。
- 状态列：面板下发的通告网段（`device-status` 的 `device.advertise`）中包含的为「已批准」；本机申请过但尚未下发的为「待管理员批准」。

### 地区变更申请

设置页在地区测量打开且程序列出 `region-request` 时多一节「地区变更」，显示当前地区与申请状态（待处理，或被拒绝及拒绝原因），并提供地区代码与可选原因的表单；有待处理的申请时另有「撤回申请」按钮。这些值来自 `status` 方法：`supported.region_request`，以及取自 `anixops-mesh device-config` 的 `region`（当前地区）与 `region_requests`（各网络的申请，字段见 [`mesh-device.md`](mesh-device.md)），rpcd 不自己读取状态目录。`request_region` 与 `withdraw_region` 调用 `anixops-mesh region-request`：地区代码须为 2–16 个小写字母、数字或连字符，以字母开头且不以连字符结尾，原因至多 500 个字符，校验不通过时不运行程序（`invalid_region`、`invalid_reason`），所有参数都经引号处理后传给程序。其他结果：`unsupported`（程序没有该子命令）、`not_enrolled`、`regions_off`（地区测量未打开，需带 `--regions` 重新接入）、`revoked`（退出码 8）、`unreachable`（9）、`refused`（10，`reason` 为面板返回的错误码，如 `mesh_conflict`）、`error`。

### 文案

界面源文本为英文，简体中文翻译在 `po/zh_Hans/anixops-mesh.po`，打包时转为网页界面读取的 `.lmo` 目录文件（`anixops-mesh.zh-cn.lmo`）。CI 检查每条界面文本都有翻译、模板与翻译一致、没有多余条目。

## CI

[`.github/workflows/openwrt.yml`](../../.github/workflows/openwrt.yml) 在 `apps/mesh-node/**`、组网模块、`Cargo.lock` 或打包脚本变化时运行，各项检查是并行的独立任务：

安装测试的范围由 `scope` 决定：PR 与 push 只在 OpenWrt 25.12（x86_64，apk）上安装；`full` 覆盖全部发行版与架构，由 `extended-checks.yml`（main 每次 push、每日、手动）和 `release.yml` 运行，见 [CI/CD Policy](../ci-cd-policy.md#分层-ci2026-12-06-决定)。

| 任务 | 内容 |
|---|---|
| 软件包文件与网页插件 | 脚本 `sh -n` 与 shellcheck；JSON 有效；页面按网页界面的方式（函数体）解析；页面渲染测试（外部值只以文本节点插入）；权限文件与 rpcd 后端方法一一对应（读写分开）；翻译完整；目录文件的散列与 luci-base 的 C 实现逐条一致 |
| 静态程序 | x86_64、aarch64、ARMv7 与 ARMv6（各含硬件浮点与软件浮点）musl 静态构建（与发布同一脚本），其他架构的程序在用户态模拟下运行 `capabilities`，在任务摘要中报告程序与压缩后大小；压缩后（gzip -9，近似 overlay 上的占用）超过 5 MiB 即失败（目前约 4 MiB），提高上限须另行决定；程序能否装进 32 MiB 闪存的路由器以下一行的真实固件构建为准 |
| 32 MiB 闪存固件 | 最低支持闪存为 32 MiB（机主 2026-12-08 决定，原为 16 MiB）。环境：官方 OpenWrt Image Builder（按版本与 sha256 固定，并与发行版的 `sha256sums` 核对）为真实设备 Pakedge WR-1（`ipq40xx/generic`，软件包架构 `arm_cortex-a7_neon-vfpv4`，32 MiB SPI NOR 闪存）构建固件，不是容器测量，也不在设备上运行。先构建该设备的默认固件加 LuCI（官方发行版固件自带 LuCI，Image Builder 的默认镜像没有，所以基线按发行版清单补上：25.12.6 为 `luci luci-ssl luci-app-package-manager luci-app-attendedsysupgrade`，24.10.8 为前三项；出处见 `https://downloads.openwrt.org/releases/25.12.6/targets/ipq40xx/generic/openwrt-25.12.6-ipq40xx-generic.manifest` 与 24.10.8 同路径清单），再加入 `anixops-mesh` 与 `luci-app-anixops-mesh`（本次构建的软件包放入 Image Builder 的本地软件包目录，依赖取自该发行版的软件源）重新构建；构建本身会按设备的 `IMAGE_SIZE`（31232k，即 31981568 字节）拒绝超限的固件，CI 另检查固件清单含两个软件包、与 `profiles.json` 声明的上限一致，并分两种情形检查固件分区（`qcom-ipq4018-wr-1.dts` 中 `firmware` 的 `reg` 为 `<0x0180000 0x1e80000>`，即 31981568 字节，止于 0x2000000（32 MiB 闪存末尾），与 `IMAGE_SIZE` 相同，在 25.12.6 与 24.10.8 两个标签上一致）。擦除块按 64 KiB 计，镜像向上取整；JFFS2 垃圾回收预留按 5 个擦除块（320 KiB，经验值，未实测）扣除；512 KiB 是本项目自定的状态与配置预算，没有外部出处。「预置进固件」：分区减含软件包的固件（取整）再减预留，须不小于 512 KiB（即原始剩余不少于 832 KiB）。「在默认固件上用 opkg/apk 安装」：分区减默认固件（取整）再减预留，须不小于两个软件包及其新增依赖的解包大小（取 Image Builder 组装的根文件系统在两次构建间的文件大小之差，不压缩，偏保守）加 512 KiB。后者以同一设备的默认 OpenWrt 固件加 LuCI（即官方发行版固件的软件包集合）代替原厂固件，因此根文件系统之差只含我们的软件包新增的内容；未测量真实 JFFS2 的压缩与元数据开销。任何一项不满足都使任务失败，不调低数值。任务摘要报告默认固件、含软件包的固件、软件包及其依赖带来的增量、距上限与两种情形的剩余字节数。PR 与 push 只构建 OpenWrt 25.12.6（apk），`full` 范围另构建 24.10.8（ipk）；23.05 的 Image Builder 不含该设备，不构建 |
| 打包 | 生成全部 ipk 与 apk，第二次打包的 ipk 与 apk 必须逐字节相同；检查归档内容属主为 root、只安装到 `/etc`、`/lib`、`/usr`、`/www`；以预发布版本再打包一次，检查 ipk 版本写法与 apk 接受其版本；以 99.0.0 再打包一次供升级测试 |
| 安装测试 | 在 OpenWrt 23.05、24.10（opkg）与 25.12（apk）的官方根文件系统镜像中安装（x86_64；aarch64 与 ARMv7 `arm_cortex-a15_neon-vfpv4` 在用户态模拟下运行），检查文件、属主与目录权限、默认配置、用户组、开机自启、procd 服务定义（关闭或未接入时不启动实例，UCI 无法改变状态目录）、包装脚本对退出码 8、其他退出码、SIGTERM 与不响应 SIGTERM 的程序（30 秒内强制结束）的处理、防火墙规则（安装即创建区域；经 fw4 生成规则集，核对区域、ping、监听端口、转发网段按接口所在区域确定、无法确定的网段不开放，接入端只有 ping 规则，暂存的管理员修改不被提交，重新加载失败即同步失败、规则未变时也补做重新加载，防火墙被禁用时告警一次，并发的同步与清理各自成功且不留临时文件，重启时旧 watcher 的停止不撤销新 watcher 的规则，连续失败时关闭并在恢复后重开，停止时删除）、服务用户与组（一次、无登录 shell、无其他组）、状态目录 0700 属服务用户、目录迁移（root 所有的旧目录连同令牌、`device.json`、密钥全部归服务用户且迁移不跟随链接，第二次启动不再改动，属一个已不存在的 uid 时同样迁移，属其他现存用户、服务用户缺失、目录是链接、令牌是链接时拒绝启动且不改动）、防火墙脚本对 `config.json` 被换成指向 `/etc/shadow` 的链接、命名管道与超过 1 MiB 的文件时同步失败而不挂住、不泄露内容，管道使 watcher 关闭网络，`device-config` 挂住时同步在限时内失败（有 `timeout` 与没有 `timeout` 的两条路径）、经真实 ubusd 与 rpcd 调用后端的全部方法（含输入校验、凭据文件的权限与删除、命令行中不出现凭据、地区测量选项的校验与 `--regions` 传递、状态不返回 `device.json` 的设备密钥、UCI 中的非法值不返回给页面）、经网页界面自身的目录加载器核对全部翻译、重装保留配置（opkg 强制重装删除设备身份，apk 重装保留）、升级保留配置与设备身份、回滚（从 99.0.0 装回升级前的版本，opkg 用 `--force-downgrade`，apk 直接安装旧版本文件）后版本回到升级前，配置、设备令牌与密钥、服务用户与状态目录属主、防火墙区域与自启不变，程序仍可运行、防火墙同步成功、卸载后不留程序、自启、防火墙规则与设备身份；另在容器内（带 `CAP_NET_ADMIN` 与 `/dev/net/tun`）以真实程序（非桩程序）对本地测试面板（`apps/mesh-node/openwrt/tests/test-panel.py`，HTTPS，私有 CA 与 `127.0.0.1` 证书由工作流即时生成）依次检查：构建的 `capabilities` 列出 `enroll`、`device`、`device-status`、`subnet-request`，并在 `enroll_options` 中列出 `regions`；以未知凭据接入退出 8 且不写令牌；以正确凭据（经 `--token-file`）接入退出 0，`device.json`、`token`、`config.json` 均为 0600；直接运行 `device`，面板收到配置读取与上报，`device-status` 返回 `ok: true` 并带上报时间；`subnet-request` 提交 `192.168.1.0/24` 退出 0 且面板记录了请求体，面板拒绝的网段退出 10；SIGTERM 后 30 秒内以 0 退出并删除状态套接字。状态目录属服务用户，上述程序由 root 启动并自行降权（身份切换只在原生 x86_64 镜像上核对：用户态模拟（qemu-user）下模拟器有自己的线程，且按宿主线程执行 `setuid` 与 `capset`，切换按设计拒绝——程序不是单线程；模拟作业断言这一拒绝，然后在容器根文件系统里把服务用户的 uid、gid 改为 0，使程序不切换，其余检查照常运行）：写出的文件全属服务用户；运行中的 `device` 在 `/proc/<pid>/status` 中 `Uid`、`Gid` 为服务用户、没有附加组，`CapInh`、`CapPrm`、`CapEff`、`CapBnd`、`CapAmb` 都只有 `CAP_NET_ADMIN`（`0000000000001000`），`NoNewPrivs` 为 1，并在面板下发一个带通告网段的完整节点网络后建出虚拟网卡（子网路由与通告待 core #501 与主机锁目录改动合入后再断言）；经网页界面的 `enroll`（rpcd 写 root 的 0600 凭据文件、新建状态目录）以真实程序成功，写出的文件全属服务用户，随后地区测量开关经 `device-config` 读出，状态页不返回 `/etc/shadow` 的内容。依赖从官方发布源安装：opkg 的每个下载失败时先重试，再转用 OpenWrt 项目的镜像（`mirror-03.infra.openwrt.org`、`ftp.snt.utwente.nl`），列表签名与软件包校验和照常核对（测试先断言 opkg 开启了 `check_signature`、apk 带有发布密钥，依赖安装不使用 `--allow-untrusted`），最终仍缺依赖即判失败。ARM 作业在模拟下运行，超时放宽到 45 分钟 |
| 签名软件源 | 任务中用一次性密钥（usign 与 ECDSA P-256 各两对：软件源的和陌生人的，即时生成，不含任何机密）以发布用的脚本 [`openwrt-feed.sh`](../../.github/scripts/openwrt-feed.sh) 构建并签名软件源，并验证：构建用的签名密钥必须对应提交的公钥——陌生人的 usign 或 apk 密钥、缺失的密钥、没有公钥目录都使构建失败；索引在用公钥验证时通过、不带公钥时被拒绝。随后每个安装任务（OpenWrt 23.05、24.10、25.12，与安装测试同一容器）在本机回环 HTTP 上从该软件源安装，包管理器的签名校验保持开启（不用 `--allow-untrusted`）：不放公钥、只放陌生人的公钥时，`update`/安装被拒绝且包未装上；手工放入公钥后 `update` 成功，并安装 `anixops-mesh` 与 `luci-app-anixops-mesh`，程序可运行；再安装、核对并卸载 `anixops-mesh-keyring`（公钥与软件源的一致，卸载后移除）；公钥可信时，索引被篡改（opkg 的 `Packages` 被改而签名不变，apk 的 `packages.adb` 换成同一批包生成、未签名的索引）被拒绝，索引正确但软件包被换成另一个结构完好的包（以原文件名放入 99.0.0 升级包，只有摘要校验能拒绝）被拒绝，二者都不装上包 |

## 尚未完成

- ARMv5 与 MIPS 构建（见上文「软件包」）。
- 签名的软件源已实现（见「签名的软件源」），在机主生成密钥、设置环境与仓库变量（`docs/manual-intervention.md`）之前不生效，仍以本地文件安装，校验发布附带的 SHA-256 与构建证明。
- 体积：32 MiB 闪存的验收以 Pakedge WR-1 的真实固件构建为准（见上文「CI」，环境为官方 Image Builder，不在设备上运行）；程序的 5 MiB（gzip -9）上限只是辅助限制。其他架构（ARMv7、MIPS 等）没有对应的 32 MiB 设备固件构建，其程序大小只由上述上限约束。验收范围与未覆盖项见 [OpenWrt 验收回执](openwrt-acceptance.md)。
- 服务的权限收敛（见「procd 服务」）。
- rpcd 后端同步调用程序（`enroll` 除外，见「网页插件」）：`device-status` 最长 3 秒，面板请求最长约 30 秒，期间占用 rpcd。
- 子网路由覆盖（已知限制）：`PUT /v1/mesh/subnet_route` 只在由 Agent 管理的模式下生效，独立 `run` 不读取覆盖。只装网页插件、不装 Agent 的路由器上，因本机已有路由（含 `unreachable` 私有前缀）而被判为本地的网段无法改为经组网转发；需要时改用 Agent 管理模式。见 `docs/manual-intervention.md`「独立运行的路由器无法覆盖子网路由」。

## 接管软件包安装的原程序（R35 第 3 条）

原程序以软件包安装、服务由 procd 管理时（`/etc/init.d/` 下首行含 `/etc/rc.common` 且含 `USE_PROCD=1` 的脚本），检测与接管按下列方式处理：

- 服务状态取自 procd（`ubus call service list`）：是否运行、各实例的进程号和命令行；进程以进程号关联到脚本，不再按命令行猜测。所属软件包取自 opkg 或 apk 的文件清单（`/usr/lib/opkg/info/*.list`、`/lib/apk/packages/*.list`），记入检测结果的说明。
- 开机自启只在原来已开启（`/etc/rc.d` 中有对应的 `S` 链接）时才关闭；原来未开启的服务不执行关闭，回滚也就不会把它开启。
- 服务经 procd 停止（执行脚本的 `stop`），procd 不会再将其拉起；回滚时启动脚本，并精确恢复接管前的状态。
- 升级或重装原软件包会再次启动其服务（软件包的安装脚本执行 `start`）。接管后不要升级或重装原软件包；确认不再需要回滚后，可将其卸载。
