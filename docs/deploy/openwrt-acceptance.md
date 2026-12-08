# OpenWrt 验收回执（R35）

本页说明 OpenWrt 软件包（`anixops-mesh`、`luci-app-anixops-mesh`，见 [openwrt.md](openwrt.md)）在 CI 中验证了什么、验证环境是什么，以及没有验证什么。CI 任务的完整清单见 [openwrt.md 的「CI」一节](openwrt.md#ci)，实现见 [`.github/workflows/openwrt.yml`](../../.github/workflows/openwrt.yml) 与 [`container-test.sh`](../../apps/mesh-node/openwrt/tests/container-test.sh)。

## 环境

| 环境 | 用于 | 不能说明的 |
|---|---|---|
| 官方 OpenWrt 根文件系统 Docker 镜像（23.05.6、24.10.8、25.12.6，按摘要固定）里的安装测试：x86_64 在宿主机内核上原生运行；aarch64 与 ARMv7 在用户态模拟（qemu-user）下运行 | 安装、升级、回滚、重装、卸载、服务定义、防火墙规则、rpcd 后端、网页插件、对本地测试面板的真实程序测试 | 设备的内核、真实闪存与 overlay 文件系统、sysupgrade、procd 在真实启动序列下的行为、真实网卡与无线；模拟作业不核对身份切换（见 openwrt.md） |
| 官方 OpenWrt Image Builder（按版本与 sha256 固定）为 Pakedge WR-1（`ipq40xx/generic`，`arm_cortex-a7_neon-vfpv4`，32 MiB SPI NOR）构建固件 | 32 MiB 闪存上软件包预置进固件时的体积是否装得下，以及在默认固件上安装时的空间估算 | 固件没有在设备上运行；`arm_cortex-a7_neon-vfpv4` 的软件包由与 arm_cortex-a15_neon-vfpv4 安装测试相同的 ARMv7 硬件浮点静态程序打包，但没有对应的根文件系统安装测试 |

两类环境都不是真实硬件。按机主决定，真实设备验收是可选项，不阻塞发布。

## 已验证

- 安装：全新安装后文件、属主、模式、默认配置、服务用户、自启与防火墙区域符合预期，程序可运行。
- 升级：从当前版本装上更新的版本（99.0.0）后，配置、设备令牌与密钥、服务用户（uid 不变）、状态目录属主、防火墙区域与自启保持。
- 回滚：升级后再装回升级前的版本（opkg 用 `--force-downgrade`，apk 直接安装旧版本文件，测试专用的 `--allow-untrusted` 仅用于本地测试文件），版本回到升级前，配置、设备令牌与密钥、服务用户（uid 不变）、状态目录属主、防火墙区域与自启保持，程序可运行，防火墙同步成功。原生与模拟作业的断言相同，身份相关断言取各作业的服务用户属主。
- 重装：配置保留；设备身份的去留按包管理器（opkg 强制重装会删除，apk 保留），测试断言这一差异。
- 卸载：不留程序、自启、防火墙规则与设备身份。
- 签名软件源：包管理器的签名与摘要校验保持开启，篡改的索引与被替换的软件包被拒绝。
- 32 MiB 闪存（最低支持规格，机主 2026-12-08 决定，原为 16 MiB），预置进固件：以 Pakedge WR-1 的真实固件构建验证两个软件包连同依赖预置进固件（squashfs，xz 压缩）时装得进该设备的固件上限（31981568 字节），且分区减固件（按 64 KiB 擦除块向上取整）再减 JFFS2 回收预留（5 个擦除块）后不少于 512 KiB（原始剩余不少于 832 KiB）。
- 32 MiB 闪存，在默认固件上用 opkg/apk 安装：以同一设备的默认 OpenWrt 固件加 LuCI（官方发行版固件的软件包集合）代替原厂固件，验证分区减默认固件（取整）再减同一预留后，不小于两个软件包及其新增依赖的解包大小（不压缩，偏保守）加 512 KiB。这是空间估算，没有在设备上安装。
- 上两项的字节数见任务摘要。分区大小来源于 `qcom-ipq4018-wr-1.dts`（`firmware` 的 `reg` 为 `<0x0180000 0x1e80000>`，31981568 字节，止于 0x2000000，即 32 MiB 闪存末尾），固件上限来源于 `target/linux/ipq40xx/image/generic.mk`（`IMAGE_SIZE := 31232k`，同为 31981568 字节），均在 OpenWrt 25.12.6 与 24.10.8 标签上核对；Image Builder 构建时按同一上限检查。JFFS2 预留为经验值，512 KiB 为本项目自定预算，二者没有外部出处。
- 架构：x86_64、aarch64_generic、arm_cortex-a15_neon-vfpv4 有安装测试；其余 `arches.txt` 列出的架构只有打包，没有安装测试。

## 未验证

- 真实硬件上的安装、升级、回滚与开机（可选，见上）。
- sysupgrade 保留列表在真实固件升级中的效果（只检查保留列表文件存在且列出状态目录）。
- ARMv5 与 MIPS（构建尚未提供，见 openwrt.md「尚未完成」）。
- 在真实设备的原厂固件上经包管理器安装到 overlay 的可用空间，以及真实 JFFS2 的压缩率与元数据开销（上面的安装情形是不压缩的估算）。
- 32 MiB 闪存只验证了上述一款设备的固件；其他 32 MiB 设备的默认固件大小不同，剩余空间会不同。
- 回滚在 apk 上依赖 `apk add` 对本地旧版本文件的行为，以 CI 结果为准。

## 本次验收的 CI 运行

| 项 | 值 |
|---|---|
| 提交 | `546a83ee`（PR #607 的最后一个提交）。与合并提交 `44faccd8` 的差别只有 `CHANGELOG.md` 与 `changelog.d/`，软件包、构建脚本、工作流与代码相同 |
| 运行（workflow `OpenWrt packages`） | [run 47974915355](https://github.com/AnixOps/AnixOps-core/actions/runs/47974915355)，全部任务成功 |
| 范围 | primary（拉取请求；32 MiB 固件只跑 25.12.6 apk） |
| 32 MiB 固件，预置进固件 | 默认固件（含 LuCI）8,258,083 字节；含两个软件包 10,813,987 字节；固件上限 31,981,568 字节；可写 overlay 剩余 20,774,912 字节（要求 524,288） |
| 32 MiB 固件，在默认固件上安装 | overlay 可用 23,330,816 字节；需要 7,127,012 字节（解包新增 6,602,724 + 状态预算 524,288）；装后剩余 16,203,804 字节 |
| P11（官方 x86_64 rootfs 容器，真实 procd） | [run 47974904845](https://github.com/AnixOps/AnixOps-core/actions/runs/47974904845)，同一提交 `546a83ee`，`only=P11`，通过；环境与边界见 [mesh-e2e.md](../mesh-e2e.md) 的 P11 |
