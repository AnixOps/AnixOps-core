# OpenWrt 验收回执（R35）

本页说明 OpenWrt 软件包（`anixops-mesh`、`luci-app-anixops-mesh`，见 [openwrt.md](openwrt.md)）在 CI 中验证了什么、验证环境是什么，以及没有验证什么。CI 任务的完整清单见 [openwrt.md 的「CI」一节](openwrt.md#ci)，实现见 [`.github/workflows/openwrt.yml`](../../.github/workflows/openwrt.yml) 与 [`container-test.sh`](../../apps/mesh-node/openwrt/tests/container-test.sh)。

## 环境

| 环境 | 用于 | 不能说明的 |
|---|---|---|
| 官方 OpenWrt 根文件系统 Docker 镜像（23.05.6、24.10.8、25.12.6，按摘要固定）里的安装测试：x86_64 在宿主机内核上原生运行；aarch64 与 ARMv7 在用户态模拟（qemu-user）下运行 | 安装、升级、回滚、重装、卸载、服务定义、防火墙规则、rpcd 后端、网页插件、对本地测试面板的真实程序测试 | 设备的内核、真实闪存与 overlay 文件系统、sysupgrade、procd 在真实启动序列下的行为、真实网卡与无线；模拟作业不核对身份切换（见 openwrt.md） |
| 官方 OpenWrt Image Builder（按版本与 sha256 固定）为 Cudy WR3000 v1（`mediatek/filogic`，`aarch64_cortex-a53`，16 MiB SPI NOR）构建固件 | 16 MiB 闪存上软件包的体积是否装得下 | 固件没有在设备上运行；`aarch64_cortex-a53` 的软件包由与 aarch64_generic 安装测试相同的静态程序打包，但没有对应的根文件系统安装测试 |

两类环境都不是真实硬件。按机主决定，真实设备验收是可选项，不阻塞发布。

## 已验证

- 安装：全新安装后文件、属主、模式、默认配置、服务用户、自启与防火墙区域符合预期，程序可运行。
- 升级：从当前版本装上更新的版本（99.0.0）后，配置、设备令牌与密钥、服务用户（uid 不变）、状态目录属主、防火墙区域与自启保持。
- 回滚：升级后再装回升级前的版本（opkg 用 `--force-downgrade`，apk 直接安装旧版本文件），版本回到升级前，配置、设备令牌与密钥、服务用户（uid 不变）、状态目录属主、防火墙区域与自启保持，程序可运行，防火墙同步成功。原生与模拟作业的断言相同，身份相关断言取各作业的服务用户属主。
- 重装：配置保留；设备身份的去留按包管理器（opkg 强制重装会删除，apk 保留），测试断言这一差异。
- 卸载：不留程序、自启、防火墙规则与设备身份。
- 签名软件源：包管理器的签名与摘要校验保持开启，篡改的索引与被替换的软件包被拒绝。
- 16 MiB 闪存：以 Cudy WR3000 v1 的真实固件构建验证两个软件包连同依赖装得进该设备的固件上限（15794176 字节），且固件分区剩余不少于 512 KiB 给 overlay；各项字节数见任务摘要。设备的闪存大小、固件分区与上限来源于官方 OpenWrt 源码（`target/linux/mediatek/image/filogic.mk`、`mt7981b-cudy-wr3000-v1.dts`），Image Builder 构建时按同一上限检查。
- 架构：x86_64、aarch64_generic、arm_cortex-a15_neon-vfpv4 有安装测试；其余 `arches.txt` 列出的架构只有打包，没有安装测试。

## 未验证

- 真实硬件上的安装、升级、回滚与开机（可选，见上）。
- sysupgrade 保留列表在真实固件升级中的效果（只检查保留列表文件存在且列出状态目录）。
- ARMv5 与 MIPS（构建尚未提供，见 openwrt.md「尚未完成」）。
- 16 MiB 闪存只验证了上述一款设备的固件；其他 16 MiB 设备的默认固件大小不同，剩余空间会不同。
- 回滚在 apk 上依赖 `apk add` 对本地旧版本文件的行为，以 CI 结果为准。

## 本次验收的 CI 运行

| 项 | 值 |
|---|---|
| 提交 | _待填：运行完成后补充_ |
| 运行（workflow `OpenWrt packages`） | _待填：运行 URL_ |
| 范围 | _待填：primary 或 full_ |
| 16 MiB 固件（默认固件 / 含软件包 / 剩余） | _待填：取自 `16 MiB flash image` 任务摘要_ |
