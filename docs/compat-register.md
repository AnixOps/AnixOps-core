# 兼容与过渡代码登记表

本表登记仓库里现存的兼容、遗留（legacy）和过渡代码：为旧版本数据、旧版本进程、外部配置格式或迁移期而存在的实现。每一项写明位置、存在原因和移除条件，防止兼容代码无期限累积。模块边界与评审责任见 [MAINTAINERS.md](MAINTAINERS.md)，对外承诺见 [compatibility-surface.md](compatibility-surface.md)。

## 规则

1. 新增兼容或过渡代码（旧格式读取、旧路径回落、版本判断、迁移步骤、`#[deprecated]`、字段别名）必须在同一个 PR 里在本表新增一行，写明位置、原因和移除条件。
2. 移除条件写成可判断的事实：某个版本、某个日期、或某类对端全部退役。没有依据时写「待定」，并在 PR 描述里说明为什么现在定不了；「待定」项每个小版本发布前复查一次。
3. 移除条件满足后，删除代码、测试和本表对应行，在 `changelog.d/` 写 `removed` 片段，并在发布说明「从上一个小版本升级」里写明影响。
4. 条件已满足而代码仍在的行，状态写「已逾期」，由负责人安排移除；不得悄悄延期，要延期先改本表的条件并说明原因。
5. 本表只登记有代码或文档依据的条件；「依据」一列给出来源。
6. 源码里的临时标记（`TODO`、`FIXME`、`HACK`、`XXX`）必须写成 `TODO(<负责人>, <移除条件>)`，由 `.github/scripts/check-code-limits.py` 检查；它与本表互补：本表登记兼容与过渡实现，标记登记代码内的待办。过渡实现若同时有标记，两处的移除条件须一致。

## 登记

| 路径 | 为什么存在 | 移除条件 | 状态 | 依据 |
| --- | --- | --- | --- | --- |
| `crates/mesh-bridge/src/hostdir.rs`、`lock.rs`、`mark.rs`（`legacy_lock_path`、`legacy_mark_path`、`Legacy`、`LEGACY_LOCK_NAME`、`LEGACY_MARK_NAME`） | 引入主机目录之前的版本使用裸锁文件 `/run/anixops-mesh-host.lock` 和旧活动标记；新进程先取新锁再取旧锁、读取并清理旧标记，使新旧版本同机运行时互相排斥 | 0.5.0 移除（0.4.x 内仍读取） | 已逾期：v0.5.0、v0.5.1 已发布，代码与测试仍在 | 三个文件的模块注释；`docs/protocols/intranet-mesh.md`「旧路径兼容」 |
| `crates/outbound-mesh/src/legacy_forwarding.rs`；`crates/outbound-mesh/src/config.rs` 与 `docs/architecture/mesh-module.md` 中的 `network.kind = "legacy"` | 迁移期间加入旧网（通常是桥接节点上的旧网实例）：旧网可用默认握手或不加密，并由 Linux 迁移网桥在旧网与托管网络之间转发 | 待定（文档只说明用于迁移期间，没有写结束条件） | 待定 | `docs/architecture/mesh-module.md`；`legacy_forwarding.rs` 模块注释 |
| `crates/script-runtime/src/store.rs`（`remove_stale_temporaries` 对旧版本固定临时文件 `<store>.tmp` 的清理） | 旧版本写存储时崩溃会留下固定名的临时文件，新版本启动时清掉 | 待定（代码和测试只说明是「旧版本」留下的，没有写版本） | 待定 | `store.rs` 注释；`crates/script-runtime/tests/conformance.rs` |
| `crates/config-core/src/routing.rs`（逻辑规则接受 `no-resolve` 选项）；`crates/config-core/src/routing_import.rs`（Clash 等外部规则导入） | 导入外部规则文本时接受其常见写法，导入后按本项目语义处理 | 待定（外部格式兼容，没有写移除条件） | 长期，待定 | `routing.rs` 注释 |
| 字段别名：`crates/outbound-vmess/src/factory.rs`、`crates/outbound-trojan/src/factory.rs`、`crates/inbound-transport/src/transport.rs`（`splithttp`、`http_upgrade`）；`crates/config-core/src/raw_documents.rs`（`alter-id`） | 接受外部配置和订阅里的常见别名，避免导入后改名 | 待定（外部格式兼容，没有写移除条件） | 长期，待定 | 各处 `#[serde(alias = ...)]` |
| `crates/outbound-mesh/src/node.rs`（`VERSION_STRING = "2.6.4-compat"`） | 路由信息里通告的版本字符串，带 `-compat` 后缀以便与组网规格 §12.3 的对端互通 | 待定（没有写移除条件） | 待定 | `node.rs` 注释（规格 §12.3） |
| `crates/mitm-anixops-sys/src/lib.rs`（`AnixOpsCompatProfile`：Portable、Loon、Surge、QuantumultX 严格档）；`crates/mitm-policy/src/loon_plugin.rs`（M3 P0 兼容档） | 按外部脚本和插件生态的行为差异提供兼容档位 | 待定（功能档位而非过渡代码，没有写移除条件） | 长期，待定 | 两处模块注释 |

原生证书续签与密钥轮换的过渡项是 v1 协议的常规授权规则，生命周期与 §2.6、§3.8 相同，实现在 `crates/mesh-native-graph`。

## 版本承诺中的例外（不是代码，供移除时对照）

- `anixcore` 配置文件的 `mesh_regions`、`mesh_host_groups`、`mesh_backbone`、`mesh_external_bridge`、`mesh_paths` 在 0.4.0 把省略时的默认值从 `false` 改为 `true`，登记于 [compatibility-surface.md](compatibility-surface.md)；回退到 0.3.x 的处理见 0.4.0 发布说明。
