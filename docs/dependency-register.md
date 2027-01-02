# 第三方直接依赖登记

本文登记本仓库所有直接第三方依赖（Cargo.toml 中非 `path` 的条目，`[workspace.dependencies]` 只算一次；`go.mod` 的直接 `require`、`package.json`、`Package.swift` 同样适用）。CI 检查（`.github/scripts/check-dependency-register.py`，`policy-fast` 作业）核对每个直接依赖都有一行；新增依赖没有对应行即失败。

规则：

1. 新增直接依赖须在同一个 PR 里在本表新增一行，写明许可证与引入理由；许可证须符合 `deny.toml` 的允许清单。
2. 「使用方」列出声明该依赖的模块，只作信息用途，不由 CI 逐项核对。
3. 许可证与安全公告的扫描仍由 `cargo-deny`（`rust-security-audit`）与 `govulncheck` 负责，本表只登记评审结论。
4. 许可证列为 `待补` 的行须在下次触及该依赖时补全；依赖被移除时同时删除对应行。

| 生态 | 名称 | 使用方 | 许可证 | 理由 |
| --- | --- | --- | --- | --- |
| cargo | aes | `inbound-shadowsocks`、`inbound-vmess`、`outbound-iwan`、`outbound-shadowsocks`、`outbound-vmess` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | arbitrary | `crates/*/fuzz` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | argon2 | `outbound-snell` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | base64 | `config-core`、`engine-embedded`、`inbound-naive`、`inbound-shadowsocks`、`outbound-http`、`outbound-mesh`、`outbound-shadowsocks`、`outbound-snell`、`outbound-wireguard`、`transport-ws` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | blake2 | `mesh-native-core`、`mesh-native-graph`、`mesh-native-node`、`outbound-snell`、`transport-quic` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入）；原生握手的 BLAKE2s-256 与 HMAC/HKDF、原生证书与网络图哈希、原生路由公告的前缀摘要 |
| cargo | blake3 | `inbound-shadowsocks`、`outbound-shadowsocks` | CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception | 既有依赖（2026-12-09 前引入） |
| cargo | boringtun | `engine-embedded`、`outbound-wireguard` | BSD-3-Clause | 既有依赖（2026-12-09 前引入） |
| cargo | brotli-decompressor | `engine-embedded` | BSD-3-Clause OR MIT | 既有依赖（2026-12-09 前引入） |
| cargo | bytes | `engine-embedded`、`engine-inbound`、`engine-native`、`crates/*/fuzz`、`inbound-naive`、`outbound-hysteria2`、`outbound-tuic`、`transport-grpc`、`transport-xhttp` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | cc | `mitm-anixops-sys` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | chacha20poly1305 | `inbound-shadowsocks`、`mesh-native-core`、`outbound-mieru`、`outbound-shadowsocks` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入）；原生握手与传输的 AEAD |
| cargo | crc32fast | `inbound-vmess`、`outbound-vmess` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | ed25519-dalek | `mesh-native-graph`、`mesh-native-node` | BSD-3-Clause | 原生证书与网络图的 Ed25519 公钥子群准入与严格单签验证（§2.2、§11.2）；`mesh-native-node` 仅作开发依赖，测试里为 CandidateSet 签名（§8.4）与路由公告（§10） |
| cargo | etherparse | `engine-embedded`、`netstack-smoltcp` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | flate2 | `engine-embedded` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | futures | `engine-embedded`、`inbound-iwan`、`netstack-smoltcp`、`outbound-trojan`、`outbound-vless`、`transport-ws` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | futures-util | `engine-inbound`、`inbound-anytls`、`inbound-forward`、`inbound-naive`、`inbound-reverse-proxy` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | h2 | `engine-embedded`、`engine-inbound`、`engine-native`、`crates/*/fuzz`、`inbound-naive`、`transport-grpc`、`transport-xhttp` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | h3 | `outbound-hysteria2`、`transport-xhttp` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | h3-quinn | `outbound-hysteria2`、`transport-xhttp` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | http | `engine-embedded`、`engine-inbound`、`engine-native`、`crates/*/fuzz`、`inbound-naive`、`outbound-hysteria2`、`transport-grpc`、`transport-xhttp` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | httparse | `inbound-reverse-proxy` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | jaq-core | `mitm-policy` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | jaq-json | `mitm-policy` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | jaq-std | `mitm-policy` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | jiff | `mitm-policy` | Unlicense OR MIT | 既有依赖（2026-12-09 前引入） |
| cargo | libc | `engine-embedded`、`mesh-bridge`、`mesh-node`、`outbound-mesh` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | libfuzzer-sys | `crates/*/fuzz` | (MIT OR Apache-2.0) AND NCSA | 既有依赖（2026-12-09 前引入） |
| cargo | md-5 | `inbound-anytls`、`outbound-iwan`、`outbound-shadowsocks`、`outbound-vmess` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | ml-kem | `mesh-native-core`、`tls-mimic` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入）；原生握手的 ML-KEM-768 |
| cargo | pcre2-sys | `mitm-anixops-sys` | Unlicense OR MIT | 既有依赖（2026-12-09 前引入） |
| cargo | quinn | `outbound-hysteria2`、`outbound-tuic`、`transport-quic` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | rand | `netstack-smoltcp` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | rand_core | `mesh-native-core`、`tls-mimic` | MIT OR Apache-2.0 | 将宿主提供的随机源适配为 ML-KEM 的 CryptoRng；复用既有版本 0.6 |
| cargo | rcgen | `engine-embedded`、`engine-native`、`inbound-anytls`、`inbound-hysteria2`、`inbound-naive`、`inbound-reverse-proxy`、`inbound-shadowsocks`、`inbound-transport`、`inbound-trojan`、`inbound-tuic`、`inbound-vless`、`linux-cli`、`node-runtime`、`outbound-hysteria2`、`outbound-trojan`、`outbound-tuic`、`outbound-vless`、`transport-tls` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | regex | `config-core`、`node-runtime` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | reqwest | `linux-cli` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | ring | `config-core`、`engine-embedded`、`engine-inbound`、`engine-outbound`、`inbound-hysteria2`、`inbound-iwan`、`inbound-naive`、`inbound-shadowsocks`、`inbound-vless`、`inbound-vmess`、`mesh-node`、`outbound-hysteria2`、`outbound-mesh`、`outbound-mieru`、`outbound-shadowsocks`、`outbound-snell`、`outbound-tuic`、`outbound-vless`、`outbound-vmess`、`platform-windows`、`tls-mimic`、`transport-quic`、`transport-tls`、`transport-ws`、`transport-xhttp` | Apache-2.0 AND ISC | 既有依赖（2026-12-09 前引入） |
| cargo | rquickjs | `script-runtime` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | rustls | `engine-embedded`、`engine-native`、`inbound-transport`、`mesh-node`、`outbound-hysteria2`、`outbound-trojan`、`outbound-tuic`、`outbound-vless`、`transport-tls` | Apache-2.0 OR ISC OR MIT | 既有依赖（2026-12-09 前引入） |
| cargo | ruzstd | `engine-embedded`、`outbound-mesh` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | serde | `config-core`、`control-domain`、`engine-embedded`、`engine-inbound`、`engine-native`、`engine-outbound`、`inbound-anytls`、`inbound-forward`、`inbound-hysteria2`、`inbound-iwan`、`inbound-naive`、`inbound-reverse-proxy`、`inbound-shadowsocks`、`inbound-snell`、`inbound-socks`、`inbound-transport`、`inbound-trojan`、`inbound-tuic`、`inbound-vless`、`inbound-vmess`、`linux-cli`、`mesh-bridge`、`mesh-node`、`node-import`、`node-runtime`、`outbound-http`、`outbound-hysteria2`、`outbound-iwan`、`outbound-mesh`、`outbound-mieru`、`outbound-shadowsocks`、`outbound-snell`、`outbound-socks`、`outbound-trojan`、`outbound-tuic`、`outbound-vless`、`outbound-vmess`、`outbound-wireguard`、`platform-linux`、`platform-windows`、`script-runtime`、`transport-xhttp`、`windows-cli` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | serde-saphyr | `config-core` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | serde_json | `anixcore`、`config-core`、`control-domain`、`engine-embedded`、`engine-inbound`、`engine-native`、`engine-outbound`、`crates/*/fuzz`、`inbound-anytls`、`inbound-forward`、`inbound-hysteria2`、`inbound-iwan`、`inbound-naive`、`inbound-reverse-proxy`、`inbound-shadowsocks`、`inbound-snell`、`inbound-socks`、`inbound-transport`、`inbound-trojan`、`inbound-tuic`、`inbound-vless`、`inbound-vmess`、`linux-cli`、`mesh-bridge`、`mesh-node`、`node-import`、`node-runtime`、`outbound-http`、`outbound-hysteria2`、`outbound-iwan`、`outbound-mesh`、`outbound-mieru`、`outbound-shadowsocks`、`outbound-snell`、`outbound-socks`、`outbound-trojan`、`outbound-tuic`、`outbound-vless`、`outbound-vmess`、`outbound-wireguard`、`platform-linux`、`platform-windows`、`script-runtime`、`tls-mimic`、`transport-tls`、`transport-xhttp`、`windows-cli` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | sha2 | `engine-native`、`inbound-anytls`、`linux-cli`、`mesh-bridge`、`mesh-node`、`outbound-trojan`、`outbound-vmess` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | sha3 | `outbound-vmess` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | shadowsocks | `inbound-shadowsocks`、`outbound-shadowsocks` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | signal-hook | `linux-cli` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | smoltcp | `netstack-smoltcp`、`outbound-iwan`、`outbound-mesh`、`outbound-wireguard` | 0BSD | 既有依赖（2026-12-09 前引入） |
| cargo | socket2 | `node-runtime`、`outbound-mesh` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | spin | `netstack-smoltcp` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | subtle | `mesh-native-core`、`mesh-native-graph` | BSD-3-Clause | 常量时间检查 X25519 共享密钥是否全零、比对证书哈希与公钥 |
| cargo | time | `config-core`、`control-domain`、`engine-embedded`、`mitm-policy`、`platform-windows` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | tokio | `anixcore`、`engine-embedded`、`engine-inbound`、`engine-native`、`engine-outbound`、`crates/*/fuzz`、`inbound-anytls`、`inbound-forward`、`inbound-hysteria2`、`inbound-iwan`、`inbound-mixed`、`inbound-naive`、`inbound-reverse-proxy`、`inbound-shadowsocks`、`inbound-snell`、`inbound-socks`、`inbound-transport`、`inbound-trojan`、`inbound-tuic`、`inbound-vless`、`inbound-vmess`、`mesh-native-node`、`mesh-node`、`netstack-smoltcp`、`node-runtime`、`outbound-http`、`outbound-hysteria2`、`outbound-iwan`、`outbound-mesh`、`outbound-mieru`、`outbound-shadowsocks`、`outbound-snell`、`outbound-socks`、`outbound-trojan`、`outbound-tuic`、`outbound-vless`、`outbound-vmess`、`outbound-wireguard`、`tls-mimic`、`transport-grpc`、`transport-quic`、`transport-tls`、`transport-ws`、`transport-xhttp` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | tokio-rustls | `engine-embedded`、`engine-native`、`inbound-transport`、`mesh-node`、`outbound-trojan`、`outbound-vless`、`transport-tls` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | tokio-tungstenite | `outbound-trojan`、`outbound-vless`、`transport-ws` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | tokio-util | `netstack-smoltcp` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | toml | `config-core`、`mesh-node`、`platform-windows` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | tracing | `netstack-smoltcp`、`transport-tls` | MIT | 既有依赖（2026-12-09 前引入） |
| cargo | webpki-roots | `engine-native`、`mesh-node`、`transport-tls` | CDLA-Permissive-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | windows-sys | `engine-embedded`、`mesh-node`、`outbound-mesh`、`platform-windows` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入） |
| cargo | x25519-dalek | `inbound-vless`、`mesh-native-core`、`outbound-mesh`、`outbound-vless`、`tls-mimic` | BSD-3-Clause | 既有依赖（2026-12-09 前引入）；原生握手的 X25519 |
| cargo | zeroize | `engine-embedded`（feature `mesh-native`）、`mesh-native-core`、`mesh-native-graph`、`mesh-node`、`outbound-mesh`、`tls-mimic` | MIT OR Apache-2.0 | 既有依赖（2026-12-09 前引入）；清除原生握手的密钥材料及证书验证中的临时缓冲 |

原生握手 V4 的 Linux CI 向量校验使用 Debian 的 `python3-cryptography`（Apache-2.0 OR BSD-3-Clause）独立计算 X25519 和 ChaCha20-Poly1305 结果。此依赖仅安装在 CI 向量校验容器中。
