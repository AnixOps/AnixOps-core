# 软件源的公钥

签名软件源（`docs/deploy/openwrt.md`「签名的软件源」）的公钥，提交在此目录；私钥不进仓库（见 `docs/manual-intervention.md`）。

- `usign/<指纹>`：opkg 用的 usign 公钥，文件名必须是 `usign -F -p <文件>` 输出的 16 位十六进制指纹。
- `apk/*.pem`：apk 用的 ECDSA P-256 公钥（PEM）。

目录中全部公钥都会随 `anixops-mesh-keyring` 软件包安装，并发布在软件源根目录的 `keys/`。轮换时先加入新公钥并发布一个仍用旧私钥签名的版本，待设备装上密钥环后再换用新私钥，最后移除旧公钥。

软件源构建（`.github/scripts/openwrt-feed.sh`）要求签名用的私钥对应本目录中的某个公钥，且签名能用本目录的公钥验证；任何一项不满足都使发布失败。
