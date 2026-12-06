# 外部桥接默认值：审计证据与语义

本文随 `release/0.4` 的内核 0.4.0 正式版修订（Core #559 的审计修复）。`main` 上同名文档（#545）写的是尚未实现的提议（缺省不长期持锁、不声明桥接就绪）；本文把"缺省不长期持锁"改为已实现的语义，并把"缺省不声明"改为"缺省声明能力"，因为 2026-12-04 维护者决定五项开关（含 `mesh_external_bridge`）在 0.4.0 正式版默认开启。`main` 合并 #559 后须同步同样的改动（`managed_switches.py` 的省略、全开断言与 #544 的"省略时不声明桥接"断言，以及本文）。

## 已验证

[Core #544](https://github.com/AnixOps/AnixOps-core/pull/544) 的候选提交 `452db83a61df356b1966b237c7ab990f3cf67726` 通过 [PR CI](https://github.com/AnixOps/AnixOps-core/actions/runs/47407559191) 和 [Mesh E2E](https://github.com/AnixOps/AnixOps-core/actions/runs/47407559029/job/145302062750)：在隔离 Linux 宿主上，空配置节点运行期间，独立进程能取得共享宿主锁。当时显式开启会在未配置网络时就占锁，这正是 0.4.0 默认开启之前要消除的行为。

P04、P07、E13、P09 各通过一轮，未运行 RC 十轮。规则表为空不证明没有尝试调用 nftables。[R8 路径整改](https://github.com/AnixOps/AnixOps-core/pull/452)、[R21/R25 宿主组整改](https://github.com/AnixOps/AnixOps-core/pull/454) 和 [启动前路径与宿主组更新回归](https://github.com/AnixOps/AnixOps-core/actions/runs/46102542691/job/140848123775) 是复审输入，不是新默认值的独立签字（R8 已有[审计](https://github.com/AnixOps/AnixOps-core/pull/561)结论「有条件通过」：首跳策略 M-1 由 #561 修复；其余阻断项见 [manual-intervention.md](../manual-intervention.md)）。

## 语义（`release/0.4` 已实现）

配置只有 `mesh_external_bridge` 一个布尔值：省略与显式 `true` 相同（默认开启），显式 `false` 关闭。下表的"桥接网络"指 `PUT /v1/mesh` 里带 `external_bridge` 节的网络。

| 情形 | 启动 | 宿主锁 | 告警 |
| --- | --- | --- | --- |
| `false`，没有残留标记 | 不探测、不取锁、不碰宿主，不声明能力 | 不取 | 无；带 `external_bridge` 的网络以 `external_bridge_unsupported` 失败 |
| 缺省或 `true`，没有标记 | 一次 nftables 探测（单个事务，用自己的探测表）和主机目录可用性检查（取一次锁并立刻放开，不等待）；成功才声明 `mesh_external_bridge` | 启动后不持有 | 无 |
| 缺省或 `true`，主机目录不可用（非 root 或目录缺失等）或 `nft` 缺失 | 不声明能力，只打印一行说明 | 不持有 | 只有带 `external_bridge` 的网络：失败并带 `external_bridge_lock_held`（`detail` 为目录问题）；没有桥接的网络与顶层不带 |
| 缺省或 `true`，装入至少一个桥接网络 | — | 装桥接时取（锁忙时等约 1 秒，6 次×约 200 毫秒，不占异步线程）；本进程的子网通告已持锁时共用；新取到锁且有标记时先清理 | 无 |
| 缺省或 `true`，锁被另一进程占着 | 启动照常，声明能力 | 取不到 | 只有桥接网络：`start_refused`（`external_bridge_lock_held`），其 `alerts` 含 `external_bridge_lock_held`，`externalBridge` 省略；没有桥接的网络与顶层 `alerts` 不带；装入时已等约 1 秒；内核不再自行重试，下一次 `PUT` 再试，取到后告警消除 |
| 一次替换后没有桥接网络 | — | 放开（先清理标记；子网通告仍在用锁时不放；清理失败则锁与标记保留，下次放开或装桥接时重试） | 清理失败：顶层 `external_bridge_cleanup_failed`，成功后消除 |
| 有残留标记，锁空闲（崩溃残留；任何开关值） | 只试一次锁，取到后清理再继续 | 清理完放开 | 清理失败：`external_bridge_cleanup_failed` |
| 有标记，锁被另一个活着的进程占着（如同宿主的 `anixops-mesh run` 子网路由） | 不等待、不清理、不告警：标记归持锁者，持锁者取锁时已清理，并只在持锁期间保留标记；照常探测并声明能力 | 不取；之后本进程的桥接装入时取不到锁则同上一行拒绝，取到则先清理再装 | 无 |

同宿主的 `anixops-mesh run` 子网路由和另一个 `anixcore` 因此不受默认值影响，不论谁先启动：只做代理或子网通告的 `anixcore` 从不为桥接持有这把锁（子网通告按自己的条件取，与桥接无关）；子网路由先运行时它持锁并保留标记，后启动或升级重启的 `anixcore` 把这个标记当作持锁者的，不清理、不等待、不告警，复审 N-1 修复前这里会被当作崩溃残留，启动阻塞约 2 秒并带节点级告警。两个节点程序都要装桥接时，后到者的桥接网络失败并重试，这是预期行为。

## 覆盖

- 单测（`apps/mesh-node/src/managed.rs`、`crates/node-runtime/src/config.rs`）：默认值与逐项关闭；启动不持锁；锁被占时仍声明能力且没有告警；持锁者同时写标记时启动不等待、不清理、不告警、声明能力；标记配空闲锁时清理；桥接网络取锁、共享、放开与清理；放开时清理失败保留锁并告警；请求被取消后锁不滞留；本进程持锁后子网路由的拒绝被重置；锁被占时告警只挂在桥接网络上；主机目录不可用时告警只挂在带桥接的网络上。
- `managed_switches.py`：省略、全开、全关时独立 `flock` 能取到；两个默认节点同宿主；锁被另一进程占着时节点仍声明能力，两个网络（一个带桥接）中只有桥接网络被拒绝并带告警。
- E15：默认开关的 anixcore 先于独立 `anixops-mesh run` 子网路由启动，路由不被撤销，重启后可再建；E16：子网路由先运行，再启动并重启 anixcore，没有 `external_bridge_lock_held`，能力照常列出，路由不受影响。E13、P09 不写开关，在发布默认值下跑数据面。
- `anixcore-upgrade-rollback.py`：`v0.3.0`、`v0.4.0-rc.1` 的省略配置 → 本构建 → 回退。

## 仍须完成

独立审计（R8、R21、R25 与桥接默认值）、在同一候选提交上运行含 RC 十轮的完整 `Mesh end-to-end`，见 [manual-intervention.md](../manual-intervention.md)。本文不代替审计。
