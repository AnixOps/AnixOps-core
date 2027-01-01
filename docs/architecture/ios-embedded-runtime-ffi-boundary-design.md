# iOS Embedded Runtime FFI Boundary Design

本文件定义后续 iOS Network Extension 内嵌 Rust runtime 的 FFI boundary，是本内核仓库与
[AnixOps/anixops-net](https://github.com/AnixOps/anixops-net) 中 iOS/macOS App 之间的边界。iOS Network Extension、
Swift bridge、Xcode、entitlement/provisioning、MITM 证书、隐私清单、App Review 与 TestFlight 上传等客户端设计和合同已随客户端
迁到该仓库的 `docs/architecture/`。

> 客户端拆分后的实现现状：`engine-embedded` 与 `node-import` 已声明 `staticlib`，C header 分别为
> `crates/engine-embedded/include/networkcore_ios_runtime.h` 和 `crates/node-import/include/networkcore_import.h`；
> CI 的 `iOS runtime static libraries` job 为 `aarch64-apple-ios` 构建两个静态库。XCFramework 组装、Swift/Xcode 构建与签名在
> AnixOps/anixops-net 完成。下文保留最初的 design-only 记录。

当前状态：design-only。仓库仍不包含 iOS runtime FFI crate、C header、generated bindings、Swift source、
`Package.swift`、Xcode project、Network Extension target、staticlib、XCFramework、entitlement、
Provisioning Profile、签名配置、TestFlight/App Store 上传 job 或 iOS release asset。本地仍不得运行
`cargo build`、`swift build`、`swift test`、`xcodebuild`、签名、打包或发布验证。

## Goals

- 固定后续 Rust staticlib、XCFramework、C ABI symbol、owned string/buffer 和 opaque handle 边界。
- 定义 Swift bridge 与 Rust embedded runtime 的 ABI version negotiation、schema version negotiation 和错误映射。
- 约束 FFI 只能传递去敏配置、诊断、状态和 buffer，不跨越 Apple SDK object、Keychain value、证书私钥或用户流量样本。
- 规定 Rust panic、Swift error、OSStatus、resource exhaustion 和 lifecycle failure 如何映射到
  `IosEmbeddedRuntimeProbe`、`IosEmbeddedRuntimeState` 和稳定 `platform.ios.embedded_runtime.*` diagnostics。
- 定义 GitHub Actions `macos-26` 上的未来 `cargo build`、`swift build`、`swift test`、`xcodebuild` 验证入口。

## Non-Goals

- 不新增 Rust FFI crate、C header、Swift source、generated bindings、`Package.swift`、Xcode project 或 target。
- 不生成 staticlib、XCFramework、`.a`、`.framework`、`.xcframework`、archive、TestFlight upload 或 iOS release asset。
- 不实现 packet processing、tun/device IO、proxy runtime、DNS runtime、MITM data plane 或 plugin execution。
- 不申请或配置 Apple Developer Program、Network Extension entitlement、Provisioning Profile、signing certificate、
  App Store Connect、GitHub Secrets 或 App Review workflow。

## Boundary Position

后续 runtime embedding 必须保持以下层次：

1. `control-domain` 定义领域类型、诊断、能力状态和证书状态。
2. `control-runtime` 编排配置、平台能力、MITM gate 和代理内核端口，不依赖 Apple SDK 或 Swift。
3. future iOS runtime FFI crate 只暴露 C ABI facade，内部复用可移植 Rust runtime 组件。
4. `platform-ios` 只接收 sanitized `IosPlatformSnapshot`，表达 runtime 可用性和拒绝原因。
5. Swift bridge 的 `NetworkCoreRuntimeFFI.swift` 只负责 C ABI 调用、buffer ownership、error mapping 和 lifecycle handoff。
6. `NetworkCorePacketTunnel` 的 `PacketTunnelProvider.swift` 只在 Extension 进程内调用 Swift bridge，不启动外部进程。

FFI boundary 不得跨越 `NEPacketTunnelProvider`、`NETunnelProviderManager`、`SecTrust`、`SecCertificate`、
Keychain item reference、App Group file URL、Swift object reference、file descriptor、socket、private key、
certificate payload、Provisioning Profile、Team ID、Bundle ID、subscription secret 或用户流量内容。

## Future Source Shape

后续源码可以采用以下形态。该布局是未来验收目标，不代表当前仓库已经存在这些文件：

```text
crates/ios-runtime-ffi/
  Cargo.toml
  build.rs
  include/networkcore_ios_runtime.h
  src/lib.rs
  tests/ios_runtime_ffi_contracts.rs

apps/ios/            # 现位于 AnixOps/anixops-net
  Sources/NetworkCoreBridge/
    NetworkCoreRuntimeFFI.swift
    NetworkCoreRuntimeBuffers.swift
    NetworkCoreRuntimeErrors.swift
  Sources/NetworkCorePacketTunnel/
    PacketTunnelProvider.swift
```

Rust crate 的 `crate-type` 只能在对应 source contract 完成后声明为 `staticlib` 或 Apple 允许的等价嵌入形态。
XCFramework 只能由 GitHub Actions `macos-26` runner 从同一 commit 的受控 build output 组装，不能提交到仓库。

## C ABI Surface

未来最小 C ABI 必须是 stable、versioned、panic-safe 的函数集合。建议 symbol：

| symbol | 方向 | 责任 |
| --- | --- | --- |
| `networkcore_ios_abi_version` | Swift -> Rust | 返回当前 C ABI version |
| `networkcore_ios_schema_version` | Swift -> Rust | 返回 runtime config schema version |
| `networkcore_ios_runtime_init` | Swift -> Rust | 创建 opaque runtime handle |
| `networkcore_ios_runtime_init_replacing` | Swift -> Rust | 在同一次原生隧道连接内创建后继句柄并保留受管路由保护 |
| `networkcore_ios_runtime_start_tunnel` | Swift -> Rust | 在 Extension 进程内启动 runtime |
| `networkcore_ios_runtime_stop_tunnel` | Swift -> Rust | 幂等停止并释放 runtime resources |
| `networkcore_ios_runtime_collect_status` | Swift -> Rust | 返回去敏 status/diagnostic buffer |
| `networkcore_ios_runtime_free_buffer` | Swift -> Rust | 释放 Rust-owned output buffer |
| `networkcore_ios_runtime_free_handle` | Swift -> Rust | 释放 opaque runtime handle |
| `networkcore_ios_measure_delay` | Swift -> Rust | 节点 HTTP 真连接延迟：经节点出站请求测试 URL，返回到首个响应行的毫秒数；不需要 handle，主 App 在隧道未启动时也可调用 |
| `networkcore_ios_runtime_control` | Swift -> Rust | 运行时控制（feature set 2）：一个 JSON 请求 `{"cmd": ...}`，JSON 应答写入 Rust-owned buffer；见下节 |
| `networkcore_ios_mitm_inspect_plugin` | Swift -> Rust | MITM 插件检查（feature set 3）：导入一份 Loon / Surge / Quantumult X 插件文本，JSON 写入 Rust-owned buffer：名称、支持等级、hostname、行计数与需下载的远程资源（`script` 需用户同意，`map_local_data` 下载后经 `mitm.resource_assets` 传入）；不需要 handle，主 App 导入插件时调用 |
| `networkcore_ios_runtime_start_tunnel_batched` | Swift -> Rust | 批量写包（feature set 4）：与 `start_tunnel` 相同，但同一时刻就绪的出包（1–64 个）一次交给 `NetworkCorePacketBatchWriter`，Extension 每批只调一次 `writePackets` |
| `networkcore_ios_runtime_input_packets` | Swift -> Rust | 批量读包（feature set 4）：一次 `readPackets` 回调的全部包在一次调用、一次加锁内入队，`out_accepted` 返回入队个数 |
| `networkcore_ios_checkup` | Swift -> Rust | 节点体检（feature set 5）：`CheckupOptions` JSON（空为默认，最长 4096 字节）进，`CheckupReport` JSON 写入 Rust-owned buffer；延迟、可选吞吐与负载下延迟，节点不通也返回 OK 并在报告里记丢包与失败码；不需要 handle，阻塞调用线程，只由用户触发，见 `node-checkup.md` |

所有 exported symbol 必须使用明确前缀 `networkcore_ios_`，避免和 Apple SDK、系统库或第三方内核冲突。所有 ABI
struct 必须采用 C-compatible layout，字段必须固定大小、对齐和 ownership；Swift-only object layout 不得作为 ABI。

### Runtime Control

`networkcore_ios_runtime_control(handle, request, request_len, out)` 是隧道运行期间客户端读取和调整 runtime 的唯一入口，
之后新增的命令只扩展 JSON，不再新增 symbol。请求最长 4096 字节；不是 JSON、缺少 `cmd` 或命令未知时返回
`NETWORKCORE_IOS_ERR_INVALID_ARGUMENT`，`out` 保持为空 buffer。handle 创建后、隧道启动前和停止后都可调用。
桌面 local proxy 通过 `LocalProxy::control_json` 接受同样的请求。命令表以 `crates/engine-embedded/src/control.rs` 为准：

局域网共享（手机连电脑抓包）：`lan_share`、`start_lan_share`、`stop_lan_share` 由桌面 local proxy 和包隧道运行时在进入 `control` 模块之前处理（`local-proxy` feature），命令表、设置页路径与访问限制见 `crates/engine-embedded/src/lan_share.rs`。

系统代理监听：`system_proxy`、`start_system_proxy`、`stop_system_proxy` 只由包隧道运行时处理（`local-proxy` feature，可在隧道启动前打开，运行时停止或释放时关闭）。监听只绑 `127.0.0.1`，iOS / macOS 的隧道把它注册为系统 HTTP 代理（`NEProxySettings`），连接走隧道同一个分发器；命令表与端口规则见 `crates/engine-embedded/src/system_proxy.rs`。

| `cmd` | 请求字段 | 应答 |
| --- | --- | --- |
| `traffic` | | `upload_total`、`download_total`（字节）、`upload_rate`、`download_rate`（字节/秒，按两次调用间隔采样，间隔不足 500 ms 时沿用上次速率）、`active` |
| `connections` | | `traffic`，`active`（最早的在前）与 `closed`（最新的在前，最多 128 条；满了先淘汰最旧的小连接，传输 ≥1 MiB 的大连接最多保留 64 条）连接列表 |
| `close_connection` | `id` | `{"closed": bool}`，连接不在活动列表时为 `false` |
| `close_all` | | `{"closed": 关闭数量}` |
| `mode` | | `{"mode": "rule" \| "global" \| "direct"}` |
| `set_mode` | `mode` | `{"mode": ...}`；之后的新连接按新模式选路，已建立的连接不变 |
| `redirects` | | `{"redirects": [{"line", "direct", "plugin"?, "hits", "failures", "last_error", "last_at_ms"}]}`：按匹配顺序每条目标改写行一项（先用户的 `redirects`，再插件的行，后者带 `plugin`），自引擎启动起累计（不受连接列表裁剪影响）；最近一次结果成功时 `last_error` 为 `null`，尚无结果时 `last_at_ms` 也为 `null`（能力集 11） |
| `probe_target` | `host`（域名或 IP）、`port`，可选 `direct`（缺省 `true`）、`timeout_ms`（缺省 3000，限制在 100–10000） | `{"ok", "elapsed_ms", "error"}`：做一次 TCP 连接后立即关闭。`direct: true` 经直连出站（组网地址仍走组网）；`false` 按应用连接的实际路径（含改写与分流）。不进连接列表，不计入任何改写行（能力集 11） |
| `block_quic` | | `{"block_quic": bool}` |
| `set_block_quic` | `enabled` | `{"block_quic": bool}`；之后的新 UDP 流按新设置处理，已建立的流不变 |
| `groups` | | `{"groups": [{"id", "type", "now", "members": [{"name", "latency_ms"}]}]}`，单出站配置为空列表 |
| `select` | `group`、`member` | `{"now": member}`；只用于 select 组，未知组、非 select 组或非成员返回 `INVALID_ARGUMENT` |
| `capture` | | `{"enabled", "max_total_bytes", "max_connection_bytes", "used_bytes", "connections", "dropped_exchanges", "dropped_bodies"}`：后两项为上次清空以来因预算或每连接上限放掉的交换数、放掉正文的交换数 |
| `set_capture` | `enabled`，可选 `max_total_bytes`、`max_connection_bytes` | 同上；打开后新建的连接开始抓包，关闭后已抓到的保留 |
| `clear_capture` | | 同上；清空已抓到的内容，仍打开的连接之后的交换照常记录（交换下标接着往后编，不复用） |
| `capture_connection` | `id` | `{"capture": {…} \| null}`：该连接抓到的字节块与 MITM 解密后的 HTTP 请求 / 响应 |
| `capture_exchange` | `id`、`index`，可选 `since_message` | `{"exchange": {…} \| null}`：一个解密交换（含 `state`、`rules_skipped`）及 `since_message` 之后保留的流内消息（SSE 事件、WebSocket 消息） |
| `capture_h2_frames` | `id`，可选 `since` | `{"h2_frames": {"seen", "dropped", "frames": […]} \| null}`：解密 `h2` 连接两条链路的帧头时间线（最近 512 帧） |
| `export_capture` | `format`（`pcapng` \| `har`），可选 `id` | `{"format", "file_name", "content_type", "size", "data_base64"}` |

整机 WireGuard 隧道（配置只有一个 `wireguard` 出站）没有连接可管理，只接受两条命令：`reset_network` 让运行中的隧道在后台重新解析端点、
换到一个新建并经保护器处理的 UDP socket，并立即发起新握手（会话密钥保留，对端随新源地址漫游），应答
`{"reset": 1, "closed": 0, "health_forgotten": 0, "first_wait_forgotten": 0, "dns_flushed": 0, "dns_connections_dropped": 0}`（隧道未运行时 `reset` 为 0）；`set_network` 只做校验并应答 `{"changed": false}`。
其他命令返回 `NETWORKCORE_IOS_ERR_INVALID_ARGUMENT`。路由配置里的 WireGuard 节点在 `reset_network` 时同样换 socket，运行中计为一次
reset。`networkcore_ios_set_bound_interface` 换了网卡时，运行中的 WireGuard 隧道和节点也会换到新网卡上的 socket，与 `reset_network`
到达的先后无关；发包遇到源地址或路由失效的错误、握手持续无应答时，内核也会自己换 socket，规则见
`crates/outbound-wireguard/src/path.rs`。

模式：`rule` 按配置的规则与策略组；`global` 全部发往 `routing.global`（策略组 id、节点 id 或 `DIRECT`，缺省为第一个策略组，
没有策略组时为第一个节点），单出站配置走该出站；`direct` 全部直连，DNS 也不经节点（隧道的查询与 Fake-IP 直连连接的解析都直连各上游，`via: proxy` 的也一样，见 `embedded-dns.md`「直连模式不经节点」）。启动模式取配置顶层的 `mode`（缺省 `rule`）。运行时切换的模式和
select 组选择只保留到 runtime 停止，客户端应把它们写回 profile（`mode`、select 组的 `default`）供下次启动使用。

屏蔽 QUIC：配置顶层 `block_quic`（缺省 `false`）或运行时 `set_block_quic` 打开后，所有模式（含 `direct`）下发往 UDP 443
的新流都被拒绝，连接列表显示 `rule` 为 `BLOCK-QUIC`、`outbound` 为 `REJECT`、`error` 为 `quic_blocked`。隧道对被拒的数据报
回 ICMP 端口不可达，应用立即回落到 TCP（HTTP/2、HTTP/1.1），从而经过 MITM 解密与域名规则。判断用应用请求的端口，`redirects`
改写后的端口不影响。客户端应把开关写回 profile（`block_quic`）供下次启动使用。

每条连接包含 `id`、`network`（`tcp`/`udp`）、`host`（请求的域名，或隧道从 TLS SNI / HTTP `Host` 嗅探到的名字）、
`destination`、`rule`（命中的规则如 `DOMAIN-SUFFIX,example.com`，无规则命中时为 `FINAL`，单出站配置为 `DEFAULT`）、
`chain`（经过的策略组与最终出站）、`outbound`（节点 id、`DIRECT` 或 `REJECT`）、`started_at_ms` / `ended_at_ms`
（Unix 毫秒）、`upload`、`download`、`error`（`rejected`、`quic_blocked` 或 `connect_failed`）。

连接列表包含用户访问的目的地址，只保存在内存中，只在显式的 `connections` 请求中返回，不写入 status、日志或错误；
负载内容与出站配置（密钥、UUID、密码）不会进入列表。隧道自身的 DNS 查询不列为连接。

抓包（`crates/engine-embedded/src/capture.rs`）默认关闭，客户端用 `set_capture` 打开，只保留到 runtime 停止。打开后每条
新连接保留每个方向前 64 KiB（`max_connection_bytes` 可调，见下）的应用负载（出站协议加密之前：明文协议是明文，HTTPS 是 TLS 记录；TCP 同方向连续的读写合并成一块，
UDP 每个数据报一块，每条连接最多 512 块，上限调大时按同一倍数放大），连接列表里这类连接带 `"captured": true`。被 MITM 接管的连接不保留重新加密后的字节，
改为保留解密后的 HTTP/1.1 请求（应用发出的原样）与响应（应用收到的），body 各保留前 64 KiB，每条连接最多 64 次交换，
`note` 标出 `answered_locally`（改写规则直接应答）、`streaming`（升级或事件流，不留 body）、`too_large`（之后不再解密）、
`unparsed`（响应头读不懂，之后原样透传；或分帧冲突，回 502）、`busy`（同一 HTTP/2 连接或整个引擎持有的待改写正文已到上限，本条原样转发；HTTP/1.1 之后整条连接透传）。
全部内容共用一个内存预算（缺省 2 MiB，`max_total_bytes` 可设 64 KiB–16 MiB），Network Extension 不会因此超出内存上限。
`set_capture` 的 `max_connection_bytes` 是单连接每个方向保留的原始字节：缺省 64 KiB，收窄到 64 KiB–4 MiB（iOS 为
64 KiB–1 MiB），不给时保持原值。大于 64 KiB 时实际预算至少是它的 4 倍（不超过 16 MiB）：给的或缺省的 `max_total_bytes`
更小就抬到这个值，上限调回后恢复；状态里的 `max_total_bytes` 是实际值。只影响原始字节，解密后的 HTTP body 仍是 64 KiB。
调小时已保留的字节不删；已经漏掉字节的 TCP 方向不会在调大后续上。
单条连接最多占预算的一半：超出时先放掉它自己最早的已结束交换的正文（行保留，正文标 `truncated`），再放掉最早的已结束交换；
原始字节超出份额的部分只计数不保留。整体超预算时依次丢弃：加载的会话连接、已关闭的连接（最早的先丢）、其他打开连接的正文，
最后才是打开的连接本身；被丢弃或被清空的打开连接下一次有解密交换时重新开始记录，不会在余下的生命周期里被永久漏掉。
每条连接超过 64 次交换时滚动丢弃最早的已结束交换；交换下标（`capture_requests` 的 `index`、`capture_exchange`、导出的
`exchange`）在连接存续期间不变、不复用。`dropped_before_seq` 只覆盖真正连续丢掉的前缀，不会让客户端删掉仍保留的行。
`load_capture` 加载的连接重新编号为 2^52 起，与本次运行的连接 id 不重叠，进行中的实时交换不会写进加载的数据。导出：`pcapng` 把每条连接写成 raw IP 上的合成 TCP（含三次握手与 FIN）或 UDP 流，客户端地址固定为
`10.7.0.1` / `fd00::1`，域名目标从 `198.18.0.0/15` 取地址并写进名字解析块，Wireshark 可直接“追踪流”；MITM 连接里放的是解密后的
HTTP 文本：头部按写出的正文改写分帧（`Content-Length` 等于写出的字节数，原 `Content-Length` / `Transfer-Encoding` 改名为
`X-AnixOps-Original-…`，正文只保留一部分时加 `X-AnixOps-Truncated: <写出>/<原长>` 并改名 `Content-Encoding`；HEAD、1xx、
204、304 的头部不变），尚无响应的请求放在最后，抓包分析工具能逐条配对。`har` 是 HAR 1.2，只含 MITM 解密的 HTTP 交换。抓到的内容只在 `capture_connection` / `export_capture` 中返回，
不写入 status、日志或错误。

## ABI Version Negotiation

Swift bridge 在调用 `networkcore_ios_runtime_init` 前必须完成 version negotiation：

1. 读取 `networkcore_ios_abi_version`。
2. 读取 `networkcore_ios_schema_version`。
3. 比对 Swift bridge 编译时声明的 minimum/current ABI version 和 DTO schema version。
4. ABI 不兼容时不得继续初始化 runtime，必须映射为 `IosEmbeddedRuntimeState::AbiMismatch`。
5. Schema 不兼容时不得尝试 best-effort 解析，必须输出 `platform.ios.embedded_runtime.abi_mismatch`。

ABI version mismatch、missing symbol、header/generated binding version mismatch 和 XCFramework slice mismatch 都属于
`platform.ios.embedded_runtime.abi_mismatch`。Artifact 缺失、link target 缺失或 symbol lookup 失败前置不可恢复时，
映射为 `platform.ios.embedded_runtime.missing`。

## Buffer Ownership

FFI 只能使用明确 ownership 的 string/buffer 模型：

- Swift 输入 buffer 由 Swift 拥有，Rust 只能在调用期间读取，不得保存 pointer。
- Rust 输出 buffer 由 Rust 分配，Swift 必须调用 `networkcore_ios_runtime_free_buffer` 释放。
- Opaque runtime handle 由 Rust 创建，Swift 必须调用 `networkcore_ios_runtime_free_handle` 释放。
- 能力集 8 的替换接口接受同一原生隧道内的前一个句柄。提供程序在替换期间须隔离旧的数据包回调与系统设置更新，保留旧句柄直到创建完成，并分别释放两个句柄。后继句柄保留此前捕获的受管前缀，直到该次原生隧道结束。捕获的前缀只能由当前受管组网所有者处理，失去所有者时拒绝转发。新的原生隧道使用普通初始化接口。没有栈派发的包隧道模式需要新建原生隧道。
- 字符串必须使用 UTF-8 bytes 加长度，不依赖 NUL terminator。
- 空 buffer、null pointer、长度溢出、非 UTF-8、schema 不匹配必须返回结构化 error，不得 panic。

返回给 Swift 的 output buffer 只能包含去敏 JSON、CBOR 或后续设计指定的稳定二进制 envelope。Envelope 不得包含
Keychain value、private key、certificate DER/PEM、完整 subscription URL、用户账号 token、Bundle ID、Team ID、
Provisioning Profile UUID、absolute path 或用户流量内容。

## Runtime Config Envelope

`networkcore_ios_runtime_init` 和 `networkcore_ios_runtime_start_tunnel` 的输入必须来自已验证的 tunnel profile：

- `profile_id`：可展示、可审计的配置 id，不包含账号 secret。
- `schema_version`：配置 envelope schema。
- `content_hash`：用于回滚和 last-known-good 校验。
- `listener_mode`：iOS Extension 内允许的 packet/tunnel mode。
- `node_refs`：只允许引用已由 Keychain/App Group 解析并授权的节点引用，不传 secret value。
- `mitm_policy`：用户显式 MITM 开关和证书状态摘要。
- `diagnostic_context`：不含 secret 的 safe correlation id。

当前实现（`crates/engine-embedded/src/config.rs`）的出站二选一：`outbound` 为所有连接使用一个出站；`routing` 为 `{ outbounds: { <节点 id>: <出站> }, rules: [...], groups: [...] }`，规则与策略组使用 `config-core` 的同一路由模型（见 [规则与策略组模型](routing-policy-group-model.md)），两者同时出现或都缺失时返回 `config_rejected`。路由错误只返回固定信息，状态中出站显示为 `routed`，不包含规则文本或节点参数。

输入 envelope 必须由 Swift bridge 在调用前完成 schema、profile id、content hash 和 required field 校验。Rust 仍必须重复校验，
并在失败时返回 stable error code；任何失败都不能让 Extension fallback 到 daemon、CLI、helper process 或外部代理二进制。

## Error Mapping

未来 FFI error enum 必须可稳定映射到 iOS platform diagnostics：

| FFI error | `platform-ios` state | diagnostic |
| --- | --- | --- |
| `ok` | `IosEmbeddedRuntimeState::Available` | `platform.ios.embedded_runtime.available` |
| `artifact_missing` | `IosEmbeddedRuntimeState::Missing` | `platform.ios.embedded_runtime.missing` |
| `missing_symbol` | `IosEmbeddedRuntimeState::AbiMismatch` | `platform.ios.embedded_runtime.abi_mismatch` |
| `abi_mismatch` | `IosEmbeddedRuntimeState::AbiMismatch` | `platform.ios.embedded_runtime.abi_mismatch` |
| `schema_mismatch` | `IosEmbeddedRuntimeState::AbiMismatch` | `platform.ios.embedded_runtime.abi_mismatch` |
| `invalid_argument` | `IosEmbeddedRuntimeState::InitializationFailed` | `platform.ios.embedded_runtime.initialization_failed` |
| `config_rejected` | `IosEmbeddedRuntimeState::InitializationFailed` | `platform.ios.embedded_runtime.initialization_failed` |
| `resource_exhausted` | `IosEmbeddedRuntimeState::InitializationFailed` | `platform.ios.embedded_runtime.initialization_failed` |
| `panic_caught` | `IosEmbeddedRuntimeState::InitializationFailed` | `platform.ios.embedded_runtime.initialization_failed` |
| `internal_error` | `IosEmbeddedRuntimeState::InitializationFailed` | `platform.ios.embedded_runtime.initialization_failed` |

FFI error message 可以面向 UI 或 debug，但只能包含 safe message、stable code、source 和 retry hint。不得包含 secret、
absolute path、Apple account identity、Keychain key、raw config payload、certificate payload 或 traffic sample。

## Panic And Unwind Boundary

Rust panic 不能跨 C ABI unwinding。未来 FFI facade 必须：

- 在所有 exported symbol 边界 catch panic。
- 将 panic 映射为 `panic_caught` 和 `platform.ios.embedded_runtime.initialization_failed`。
- 清理已分配但未交给 Swift ownership 的 buffer 和 runtime resource。
- 不把 panic message 原样返回给 Swift；只返回 safe diagnostic。
- 不在 panic 后继续复用状态未知的 runtime handle。

Swift `throw`、Objective-C exception、OSStatus failure 和 Network Extension lifecycle callback error 必须先在 Swift bridge
转成 FFI-safe error envelope，再进入 `platform-ios` snapshot；不能让 exception 穿透到 Rust。

## Lifecycle Contract

Extension 内 runtime lifecycle 必须显式可重入：

1. `PacketTunnelProvider.startTunnel` 采集 Apple facts 和 active profile。
2. Swift bridge 完成 ABI/schema negotiation。
3. Swift bridge 调用 `networkcore_ios_runtime_init` 创建 opaque handle。
4. Swift bridge 调用 `networkcore_ios_runtime_start_tunnel` 启动 runtime。
5. Runtime start 成功后，`IosEmbeddedRuntimeProbe` 映射为 available。
6. `stopTunnel`、系统回收或 start 失败必须调用 stop/free，并记录 safe diagnostics。
7. 重复 stop/free 必须幂等，不能 double free、panic 或泄露 resource。

Runtime 可用性只表示 Extension 进程内 embedded runtime 可加载且 ABI/schema 兼容，不代表 Network Extension entitlement、
VPN authorization、MITM certificate 或 remote script policy 已通过；MITM certificate lifecycle 必须遵守
AnixOps/anixops-net 中的 iOS MITM Certificate Lifecycle Design，entitlement/provisioning 边界必须遵守
该仓库的 iOS Entitlement Provisioning Source Contract，这些状态仍由 `IosPlatformSnapshot`
和 `control-runtime` gate 独立判断。

## GitHub Actions Validation Entry

当前本设计只通过 `.github/workflows/ci.yml` Repository policy 静态检查：

- 本文件存在，标题为 `iOS Embedded Runtime FFI Boundary Design`。
- 包含 `staticlib`、`XCFramework`、`C ABI`、`networkcore_ios_abi_version`、
  `networkcore_ios_runtime_init`、`networkcore_ios_runtime_start_tunnel`、
  `networkcore_ios_runtime_stop_tunnel`、`networkcore_ios_runtime_free_buffer`、
  `ABI version negotiation`、`owned string`、`owned buffer`、`panic boundary`、`error mapping`、
  `IosEmbeddedRuntimeProbe`、`IosEmbeddedRuntimeState`、
  `platform.ios.embedded_runtime.abi_mismatch`、`platform.ios.embedded_runtime.initialization_failed`,
  `NetworkCoreRuntimeFFI.swift`、`macos-26`、`cargo build`、`swift build`、`swift test`、`xcodebuild`
  和 no iOS release asset。
- 仓库仍不包含 iOS runtime FFI crate、C header、Swift source、`Package.swift`、Xcode project、workspace、
  entitlement、Provisioning Profile、signing 配置、TestFlight/App Store upload job 或 iOS release asset。

后续出现 FFI crate、Swift bridge 或 Xcode project 后，验证只能在 GitHub Actions 中运行：

- Rust iOS staticlib build 使用 `cargo build`，只在 GitHub Actions `macos-26` runner 执行。
- Swift bridge 使用 `swift build` 和 `swift test`，只在 GitHub Actions runner 执行。
- Xcode project 或 Network Extension target 使用 `xcodebuild`，只在 GitHub Actions `macos-26` runner 执行。
- XCFramework packaging、signing、TestFlight 或 App Store Connect upload 必须先有独立 release/signing workflow design
  和 manual-intervention 记录。

## Acceptance Criteria

本设计增量完成时必须满足：

- README、ROADMAP、TODO、CHANGELOG、CI/CD policy 和 release strategy 同步记录本文件。
- `.github/workflows/ci.yml` 检查本文件存在和关键锚点。
- 相关 iOS design/source contract 指向本 FFI boundary。
- 不新增 Rust FFI crate、C header、Swift source、`Package.swift`、`.xcodeproj`、`.xcworkspace`、`.entitlements`、
  Provisioning Profile、signing config、TestFlight/App Store upload job 或 iOS release asset。
- Linux artifact 继续等待 license/NOTICE confirmed marker；期间不得定义 `package-linux` 或发布 release asset。

## Release Boundary

本设计不允许发布 iOS artifact。iOS release workflow 在以下条件满足前不得定义 artifact、signing、
TestFlight upload 或 App Store upload job：

- 本设计和相关 iOS contracts 已通过 GitHub Actions static governance。
- iOS entitlement/provisioning source contract 已完成并通过 GitHub Actions static governance。
- iOS App Review/privacy release readiness design 已完成并通过 GitHub Actions static governance。
- iOS Privacy Manifest source contract 已完成并通过 GitHub Actions static governance。
- iOS App Review manual confirmation source contract 已完成并通过 GitHub Actions static governance。
- iOS TestFlight/App Store Connect upload workflow source contract 已完成并通过 GitHub Actions static governance。
- Rust staticlib、XCFramework、Swift bridge、Network Extension target 和 FFI contract tests 已在 GitHub Actions
  `macos-26` runner 通过验证。
- Apple Developer、App ID、Network Extension entitlement、Provisioning Profile、GitHub Secrets、App Privacy disclosure、
  隐私政策、App Review Notes、demo account、review attachment、TestFlight/App Store Connect 人工确认 marker、
  export compliance、beta app review 和目标地区 VPN compliance 已完成。
- MITM certificate lifecycle design 已完成；对应 CA generation、installation prompt、trust confirmation、
  fingerprint validation、expiration/revocation handling 和 source contract tests 已通过 GitHub Actions。

Linux artifact 发布继续受 license/NOTICE confirmed marker、`package-linux` preflight 和后续 artifact gates 阻断。

## References

- Apple Developer Documentation: Network Extension, `https://developer.apple.com/documentation/networkextension`
- Apple Developer Documentation: Packet Tunnel Provider, `https://developer.apple.com/documentation/networkextension/packet-tunnel-provider`
- Apple Developer Documentation: `NEPacketTunnelProvider`, `https://developer.apple.com/documentation/networkextension/nepackettunnelprovider`
- Apple Developer Documentation: `NETunnelProviderManager`, `https://developer.apple.com/documentation/networkextension/netunnelprovidermanager`
- Rust Reference: FFI, `https://doc.rust-lang.org/reference/items/external-blocks.html`
- Rust Nomicon: FFI, `https://doc.rust-lang.org/nomicon/ffi.html`
