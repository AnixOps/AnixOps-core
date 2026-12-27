# 连接详情与链路时延（活动页、请求列表数据）

状态：设计已定，随下一个次版本（main）发布；`release/0.3` 不收。

客户端的活动页和请求列表（设计规范见 anixops-design `guidelines/live-data.md`）
需要内核提供以下数据。全部字段都是**新增**的：旧客户端忽略它们，旧字段的名字、
类型和含义不变。

## 1. 隐私边界

- 所有数据只在内存里，只在客户端明确发出 `connections` / `path_latency` 请求时返回，
  不写入状态、日志、错误、指标或导出文件（抓包导出照旧不含这些字段）。
- 地区与 ASN 只用设备上已加载的规则集查（`geoip-<cc>`、`asn-<number>`），
  **不做任何在线查询**，也不新增内置地址库。
- 链路时延探测只在客户端发出 `path_latency` 时进行，引擎不在后台自行探测。

## 2. 开关：`connection_details` / `set_connection_details`

| `cmd` | 请求字段 | 回答 |
| --- | --- | --- |
| `connection_details` | | `{"process": bool, "route_trace": bool}` |
| `set_connection_details` | 可选 `process`、`route_trace`（bool） | 同上，为设置后的值 |

- 两个开关默认都是 `false`，到引擎停止为止有效，只影响之后新建的连接。
- `process`：开着时，桌面端（Linux、Windows、macOS 本地代理）对每条连接都查进程，
  即使配置里没有 `PROCESS-NAME` 规则。没有该规则且开关关闭时，行为与现在相同（不查）。
  macOS / iOS 的隧道（Network Extension）与 Android 看不到其他进程的套接字，开关打开也没有进程字段。
- `route_trace`：开着时，每次规则判定都记录判定轨迹（第 4 节）。关着时不分配、不记录。

## 3. `connections` 中每条连接的新增字段

全部在没有值时省略（`skip_serializing_if`）。

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| `process_path` | string | 进程可执行文件的完整路径。与现有 `process`（文件名）同一次查找得到。 |
| `pid` | number | 进程号。 |
| `source` | object | 连接从哪里来，见下。 |
| `remote_ip` | string | 引擎已知的目标地址：IP 目标本身、为规则或直连解析出的地址、Fake-IP 还原后解析出的地址。经代理且未在本地解析的域名没有此字段。 |
| `remote_geo` | object | `{"country": "CN"}`、`{"asn": 13335}` 或两者都有：`remote_ip` 落在哪个已加载的 `geoip-<cc>` / `asn-<number>` 规则集里（按规则集名字排序取第一个）。在 `remote_ip` 确定时算一次并缓存。 |
| `route_trace` | object | 判定轨迹，见第 4 节；仅 `route_trace` 开关打开后新建的连接有。 |

`source`：

- `{"kind": "local"}`：本机应用。
- `{"kind": "lan", "address": "192.168.1.23"}`：局域网共享（网关模式）中其他设备的连接；
  该地址在 `set_devices` 里有名字时加上 `"device": "<名字>"`（名字与 `set_devices` 存下的一致，即小写）。

现有 `process` 字段对局域网设备仍写 `LAN <地址>`，保持旧客户端的显示不变；新客户端改用 `source`。

## 4. 判定轨迹 `route_trace`

```json
{
  "mode": "rule",
  "checked": [
    {"index": 3, "rule": "GEOIP,CN", "result": "no_match"},
    {"index": 7, "rule": "IP-CIDR,10.0.0.0/8,no-resolve", "result": "skipped_no_address"}
  ],
  "checked_total": 12,
  "skipped_by_index": 3480,
  "matched": {"index": 3491, "rule": "DOMAIN-SUFFIX,example.com"},
  "groups": [
    {"group": "Proxy", "kind": "select", "picked": "Auto", "reason": "selected"},
    {"group": "Auto", "kind": "url-test", "picked": "node-a", "reason": "fastest"}
  ],
  "outbound": "node-a"
}
```

- `mode`：判定时的模式（`rule` / `global` / `direct`）；全局、直连模式和组网路由没有 `checked`。
- `checked`：逐条试过且没有命中的规则（按顺序），**最多保留最后 16 条**；`checked_total` 是试过的总数。
  `result` 为 `no_match`（不匹配）或 `skipped_no_address`（需要地址、标了 `no-resolve` 而连接没有地址，所以跳过）。
- `skipped_by_index`：被域名索引直接越过、没有逐条试的规则数（这些规则都排在命中规则之前且不匹配，按先命中语义等价于未命中）。
- `matched`：命中的规则序号（与 `rule_hits` 的序号一致）和规则文本（写法与 `checked` 相同，规则带 `no-resolve` 时文本末尾也带 `,no-resolve`）；命中 FINAL 时为 `{"index": null, "rule": "FINAL"}`。
- `groups`：从命中目标开始逐层经过的策略组：组名、类型、选中的成员与原因。原因：
  `selected`（用户选择或默认成员）、`fastest`（url-test 最快）、`first_healthy`（fallback 第一个可用）、
  `balanced`（load-balance / round-robin 按连接分配）、`subnet`（按当前网络选择）、`unavailable`（无可用成员，走兜底）。
- `outbound`：最终出口（节点 id、`DIRECT` 或 REJECT 策略），与连接的 `outbound` 相同。
- 按请求重新判定（MITM 解密后的 HTTP 请求）时，轨迹记录**最后一次**判定。

规则文本与 `rule_hits` 中的写法相同。轨迹中不含 DNS 答案以外的任何载荷。

## 5. 链路时延：`path_latency`

| `cmd` | 请求字段 | 回答 |
| --- | --- | --- |
| `path_latency` | 可选 `timeout_ms`（默认 1000，范围 100–3000） | 见下 |

```json
{
  "measured_at_ms": 1764380000000,
  "gateway": {"address": "192.168.1.1", "ms": 2},
  "dns": [
    {"server": "223.5.5.5", "ms": 14},
    {"server": "https://dns.example/dns-query", "error": "timeout"}
  ]
}
```

- `gateway`：对 `set_network` 给出的 `router` 发一次 ICMP Echo（不需要特权的方式：
  Linux / macOS / iOS 用 `SOCK_DGRAM` + `IPPROTO_ICMP`(V6)，Windows 用 `IcmpSendEcho2`）。
  探测走物理网络，不进隧道。没有 `router` 时为 `null`。
- `dns`：对配置中的每个上游 DNS 服务器（按配置顺序，最多 4 个）发一次查询，
  按该服务器平时的路径（直连或经代理，与 `DnsVia` 一致），不经缓存，查询内容为根域 `.` 的 `NS` 记录；
  记录从发出到收到任意应答的毫秒数。
- 失败时用 `error` 代替 `ms`，取值：`timeout`、`unreachable`、`not_permitted`（系统不允许无特权 ICMP）、`unsupported`。
- 同一时间只进行一次探测；距上次探测不到 2 秒的请求直接返回上次结果。
- 探测只阻塞发出请求的线程，不占用运行时：同一 handle 上的数据包与其他控制命令照常处理。
- 节点时延沿用现有的 `groups` / `outbound_health`；“节点 → 目标”一段内核不提供，客户端显示为无法测量。

## 6. 兼容与测试

- 字段全部新增、可省略；旧客户端不发送新命令时，引擎行为、性能与现在相同（开关默认关闭）。
- 合同测试覆盖：开关默认值与设置；进程开关打开后无 `PROCESS-NAME` 规则也有进程字段（Linux CI 上用本机套接字验证）；
  `source` 区分本机与局域网；`remote_ip` / `remote_geo` 的有无；轨迹的 `checked` 上限、`skipped_by_index`、
  `no-resolve` 跳过、FINAL、策略组原因；`path_latency` 的无网关、超时、节流与 DNS 错误码。
