# formal/mesh-native：组网原生协议握手的形式化模型

本目录是 [`docs/protocols/mesh-native.md`](../../docs/protocols/mesh-native.md) §16「形式化验证计划」的实现：用 [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05 在符号模型（Dolev-Yao 攻击者：完全控制网络，密码原语视为理想）下检查握手的认证、保密、前向保密、混合（经典 + ML-KEM）性质与证书验证逻辑。

它回答「协议逻辑有没有洞」，不回答「实现有没有写错」「侧信道」「计数器与窗口细节」「资源耗尽」。后两类见 §3.7 与测试向量（§17）。

## 1. 目录

| 路径 | 内容 |
| --- | --- |
| `lib/prims.pvl` | 类型、X25519（DH 等式）、ML-KEM-768 抽象、哈希 / HKDF / AEAD、签名、证书与网络图记录的编码、有效期窗口、泄露用的表、事件 |
| `lib/handshake.pvl` | Noise IKhfs 的发起方与响应方进程（§3.3、§3.4）与证书验证（§3.8）；布尔参数只用于对照组 |
| `models/*.pv` | 场景。每个模型是一个独立的 ProVerif 输入，由 `run.sh` 拼上两个库文件；每条 `query` 的前一行写 `(* EXPECT: true|false *)` |
| `run.sh` | 运行模型，逐条比对结论与 EXPECT 标注 |
| `install-proverif.sh` | 安装固定版本的 ProVerif |
| `spec-pin.sh`、`SPEC-PIN` | 规格与模型的同步闸门 |
| `../../.github/workflows/formal-mesh-native.yml` | CI |

## 2. 建模内容

**参与者**：网络 CA（私钥 `kca`）、诚实节点 A、B（`hs-base`、`hs-insider-bidi`、`hs-fs`、`hs-pq-*` 里各自既是发起方也是响应方；其余场景的拓扑见 §3 第 16 条；进程可复制任意多次）、按场景加入的内部成员 C（泄露了静态私钥的合法成员：`hs-insider-bidi`、`hs-insider`、`hs-insider-rev`、`hs-fs-insider`、`f8-identity`）、响应方 R 与带吊销状态的节点 F、G、H、E（证书与网络图场景）。攻击者控制全部信道，知道所有公开数据（证书、成员记录、过渡项都是网络 CA 的签名数据），除场景明确泄露的以外没有任何私钥。

**握手**（§3.3、§3.4）：`<- s … -> e, es, e1, s, ss <- e, ee, ekem1, se` 的全部 token，以及 `MixHash`、`MixKey`（HKDF 输出的链密钥与 AEAD 密钥分开建模）、`EncryptAndHash`（AEAD 的 nonce、AD 为当前 `h`；`e1` 与 `s` 使用 nonce 0 与 1，与 §3.3 一致）、`Split`。prologue 为 `"mesh-native" ‖ version ‖ suite_id ‖ network_id`（§3.4.1），标签与版本字节是固定常量。消息 1 载荷含 `suite_id`、`sender_index`、`timestamp`、证书；消息 2 载荷含 `suite_id`、`sender_index`、`receiver_index`、证书；包头 `sender_index` / `receiver_index` 与载荷中的认证值逐一核对。密钥确认（§3.10）：发起方发出第一个用新密钥加密的包，响应方收到后才发送数据。

**证书验证**（§3.8）：CA 验签、`network_id`、有效期窗口、`cert.static_pub` 等于握手静态公钥（第 3 点）、节点 ID 与成员记录一致、`cert_hash` / `core_hash` / `auth_hash` 与记录一致（第 5 点 (a)），或存在续签项 / 轮换项并满足第 5 点 (b) 的全部条件（`auth_hash` 相同；续签项 `core_hash` 相同；轮换项公钥与项一致且 `core_hash` 不同）。成员记录与过渡项由 CA 签名，经攻击者控制的信道到达，节点只采纳版本号等于自己已采纳图版本的记录。

**密码原语**：

- X25519：`dh(pubof(a), b) = dh(pubof(b), a)`；点（`point`）与 DH 共享秘密（`shared`）是两个类型，DH 输出只用作 MixKey 输入，不会被当作点再参与 DH（Noise 从不这样做）。
- ML-KEM-768：`decaps(sk, kct(kempub(sk), r)) = kss(kempub(sk), r)`，即 §16 所说的 `encaps` / `decaps` 抽象；密文被改动时解封装在模型里直接失败（隐式拒绝得到的伪随机密钥使后续 AEAD 失败，二者对结论等价）。
- Ed25519：带消息恢复的抽象，验签通过取回被签内容。`sign` 是**私有函数**（攻击者不能自己调用，只能验签并转发进程发出的签名）；CA 私钥泄露的场景用 `CASignOracle`（攻击者可让 CA 对任意内容签名），见 §3 第 13 条。
- 哈希、KDF、AEAD：理想（单向、无碰撞、无关联）。

**泄露与阶段**（§16 建模范围第 3 点）：ProVerif 的 `phase`。握手在相位 0 进行；进入相位 1 后，进程把指定的秘密输出到公开信道。秘密登记在表 `tab_static`（静态 X25519 标量）、`tab_eph`（每次握手的临时 X25519 标量）、`tab_kem`（发起方的临时 ML-KEM 私钥），网络 CA 签名私钥是 `kca`。相位 0 就泄露的场景（`hs-classical-realtime`、`hs-ca-compromise`、`hs-kci-*`）表示握手进行时已被攻破。

**保密目标**：发起方用「发起 → 响应」传输密钥加密私有名 `sec_i`，响应方用「响应 → 发起」传输密钥加密 `sec_r`；查询 `attacker(sec_i)`、`attacker(sec_r)`。只对诚实对端发送。

## 3. 抽象与限制

读结论时必须带着这些：

1. **时间戳规则（F5）是假设，不是被证明的**。ProVerif 不能表达「不在已见集合里」这类带状态的检查，也不能表达大小比较。模型的 `restriction TsAccept` 表达的**不变式**是：

   > 对同一个响应方实例纪元、同一个响应方、同一个发起方、同一个时间戳，至多被接受一次。

   规格 §3.7 第 2 点用「下界 `floor` + 最近 4 个已接受值」保证这个不变式：任一已接受的值 `v` 之后要么仍在集合里（被「不在集合里」拒绝），要么已被移出，此时 `floor ≥ v`（被 `timestamp > floor` 拒绝），`floor` 单调不减。所以规格的规则**蕴含**这个不变式；反过来，只保留「最近 4 个」而没有 `floor` 的规则不蕴含它（5 秒内被接受 5 条以上时，最早的值会被再次接受），这是审计发现的规格缺陷，已在 §3.7 修正，V22 有对应负例。模型证明的是：在该不变式成立的前提下，没有别的途径让同一条消息 1 再建立一个会话；不变式本身靠规格论证与 V22 测试，不由 ProVerif 证明。去掉规则的对照组与「响应方重启、状态丢失」的残余见 `hs-replay-ctrl`、`hs-replay-restart`。±1 小时的绝对时间窗口在符号模型里没有时间，不建模（重启场景假设重放落在窗口内）。

   **内射查询的孪生查询**：ProVerif 的内射性检查能否利用二元事件 restriction 取决于实现细节，结果可能是 `cannot be proved`。所以 `hs-base` 的 F1a、F1b、`f7-binding`、`hs-kci-init` 里每条内射查询旁边都有一条非内射的孪生查询（认证结论：存在对应的发起事件，不依赖 restriction 的处理方式）。首次运行若内射查询得到 cannot：由「孪生查询为 true」加 F5 的 `RSess` 唯一性（同一 `sender_index` 至多一个会话）推出内射性（每次接受对应唯一的会话，每个会话对应一次发起），在这里写明推理，**不要直接把标注改成 cannot**。
2. **吊销与授权收回（F6、F9、F10）用正向签名记录表达**。ProVerif 的表只能表达「存在」，不能表达「不存在」，所以吊销表的否定检查不能照字面建模。模型改为：
   - `cert-graph`：节点只采纳版本号等于已采纳图版本的、网络 CA 签名的成员记录与过渡项；被吊销的节点在新版本里没有记录；授权收窄后新记录的 `auth_hash` 与旧证书不同。旧版本的记录与证书是公开数据，攻击者可任意重放，由版本号核对挡住。
   - `cert-revoke`（`min_generation` 与按密钥哈希的吊销）：面板对每个图版本为每个节点签 `rvk(ver, node, mingen)`（没有吊销时 `mingen = gen0`），对节点用到的每个静态公钥哈希签 `krv(ver, keyhash, kok | krevoked)`；被吊销的哈希在该版本里只有 `krevoked` 记录，攻击者拿不到 `kok` 记录。响应方要求 `cert.generation ≥ mingen`（代数号是有限常量 `gen0 < gen1 < gen2 < gen3`，比较用 `geq`）与 `kok`；检查在当前证书与过渡项两条路径之前。三个**最坏情形**：F（过渡项错误地列出了代数号低于 `min_generation` 的旧证书，只有 `min_generation` 能挡）、G（面板为已吊销的密钥又签发了证书，只有密钥哈希记录能挡）、H（轮换的旧密钥已吊销，轮换项仍列着旧证书）；`cert-revoke-ctrl` 把检查拿掉，三者都被接受，证明结论来自这两项检查；E 是正常轮换的可达性对照。
   - 证明范围的限度：证明的是「响应方采纳了含该吊销状态的图版本之后」的性质，不是事件时间序（§16 F6 的措辞已据此修正）；版本单调规则（§11.4）本身、吊销表容量与对等传播、待采纳项（§11.7）不在证明范围内；发起方一侧不检查吊销状态（响应方一侧足以表达 F6、F9、F10；发起方侧的同一检查与它对称，由测试向量 V18、V23 覆盖）。
3. **有效期与代数号是抽象**：有效期是常量窗口（`wOld` 只覆盖 `t1`，`wBoth` 覆盖 `t1`、`t2`，`wNew` 只覆盖 `t2`）加一个对窗口外失败的 `inwin`；代数号 `gen` 在 `cert-revoke` 之外只出现在证书里，不参与比较。300 秒时钟偏差与 `now = max(…)` 规则（§2.5）不建模。
4. **只建模一个网络 CA 密钥**（无 `ca_key_id` 轮换、无离线根，P2）。没有离线根的网络里 CA 密钥泄露等于网络失陷，`hs-ca-compromise` 记录这一点（§15.1 T2）。
5. **小阶点、非规范编码、全 0 DH 输出的拒绝**（§2.2 规则 11、§3.6）不建模；DH 在符号模型里是理想群。`sign_pub` 只进入证书与 `core_hash`，握手不使用（§2.1：它签的是候选集等握手之外的消息）。
6. **不建模**：分片与重组、MAC1 / MAC2 / cookie 与限速（§3.5、§3.7）、会话计时器与重握手（§3.10）、计数器与重放窗口（§4.4）、同时发起（glare）、握手载荷里的 `graph_version` 与保留字段、转发帧。§16「局限」已写明这些由测试与限速证明，不由 ProVerif 证明。MAC1 只依赖公开信息，不提供认证，不影响本目录的任何结论。
7. **`es` / `se` token 按 Noise 约定**：`es = DH(e_I, s_R)`（发起方 `DH(e, rs)`，响应方 `DH(s, re)`），`se = DH(s_I, e_R)`（发起方 `DH(s, re)`，响应方 `DH(e, rs_I)`）。§3.3 的表格已按两侧视角写明，模型的每个 DH 与表格一一对应。
8. **会话数不设上限，但参与者数量固定**（每个场景至多 6 个节点）。
9. **不建模的 §3.8 检查**：第 5 点末尾「`rec` 已启用的通告前缀被证书 `advertise` 包含」（前缀是授权内容 `auth` 的一部分，模型把授权内容抽象成一个常量，包含关系无从表达）；第 5 点 (a) 里「`role`、`caps`、虚拟地址与记录中的副本相同」（并入 `auth_hash` 的抽象：`auth_hash` 相等即视为这些相同）。这两项由测试向量 V23 覆盖。
10. **prologue 里 `"mesh-native"` 标签与 version 字节是固定常量**，建模为进入 prologue 的两个常量；v1 里它们不变，所以不影响结论，版本升级才有意义。
11. **只检查符号层面**：结论为 `true` 表示在该抽象与场景里没有攻击，不是计算安全性证明。
12. **内部成员 C**：`hs-insider-bidi`、`hs-insider`、`hs-insider-rev`、`hs-fs-insider`、`f8-identity` 里 C 是持有有效证书与记录、静态私钥对攻击者公开的合法成员；A、B 主动连 C、也接受 C 的握手，但不向 C 发送秘密（`tell = false`，响应方的 `hn1` / `hn2` 只含 A、B）。认证查询限定在诚实节点常量 A、B 上（ProVerif 不便表达「节点不等于 C」，所以按节点各写一条）。
13. **ProVerif 设置与签名抽象（让饱和终止，不改变攻击者能力）**。第一版模型在最小的场景里也饱和不终止（几万条子句、内存耗尽）。定位用二分法在 CI 里做：只有同时做下面两件事才终止，单做一件都不行，所以两者缺一不可：
    - `set preciseActions = yesWithoutArgsInNames.`（`lib/prims.pvl`）：ProVerif 默认让 `new` 出来的名字带上此前**全部输入**作参数（`new er[st2 = …, srec = …, c3 = …]`），多轮输入的握手里每条子句因此带着层层嵌套的项，攻击者对每个输入的各种实例化相乘。该设置去掉名字的输入参数（仍保留会话号），输入的依赖改由 ProVerif 的「精确动作」事件记录；这是 ProVerif 自带的设置，不是对模型的削弱。
    - `sign` 是私有函数，CA 泄露场景改用签名预言机。`kca` 在非泄露场景里从不进入攻击者知识，攻击者没有它就造不出签名，所以「sign 公开」与「sign 私有」等价；但 `sign` 公开时 ProVerif 为「攻击者自造签名」生成大量带 `attacker(kca)` 假设的子句，这些子句永远不可满足却被不断扩展。泄露场景（`hs-ca-compromise`、`hs-ca-compromise-init`、`hs-fs`、`hs-fs-insider`、`hs-pq-classical-broken`、`hs-pq-both-broken-ctrl`）里原来的 `out(c, kca)` 换成 `CASignOracle(kca)`：攻击者可让 CA 对任意内容签名。`kca` 在模型里只用来签名和导出验签公钥，所以二者等价（攻击者持有 `kca` 的全部用处就是签名）。
14. **证书与网络图场景的发起方化简**。`cert-graph`、`cert-graph-ctrl`、`cert-revoke`、`cert-revoke-ctrl` 的查询都只问响应方 R 接受了什么证书（`RAcceptC`，在 R 处理完消息 1 与图记录时就已发生），所以场景里的诚实发起方用 `InitM1`：只做到发出消息 1。发起方之后的步骤（验 R 的证书、处理消息 2、密钥确认包）不影响 R 对消息 1 的判定，也不泄露影响该判定的秘密。发起方一侧的证书检查由 `hs-base`、`cert-rot-old-graph` 等完整的 `Initiator` 覆盖。
15. **过渡项路径开关 `trans`**。`Initiator` / `Responder` 的最后一个布尔参数控制是否包含「过渡项」路径（§3.8 第 5 点 (b)）。`cert-*` 场景为真；没有过渡项的场景（`hs-*`、`f7-*`、`f8-*`）为假：这些场景里攻击者没有任何 `mtrans` 签名，该路径不可达，去掉只是少生成永不可满足的子句。当前证书路径对成员记录的四项比较写成一次元组相等，避免 `&&` 的 else 分支被复制四份。
    **对照组用的两个旋钮**：`InitiatorX` / `ResponderX` 多一个末位参数 `authchk`（过渡项路径里的 `auth_hash` 相等检查，`Initiator` / `Responder` 固定传真，只有 `cert-graph-ctrl` 直接用 `ResponderX`、`cert-init-trans-auth-ctrl` 直接用 `InitiatorX` 传假）；常量 `tAny` 让 `inwin` 对任何窗口都成功（等价于关掉有效期检查）。
    **被吊销节点的密钥已泄露**：`cert-graph` 里被吊销的 B、`cert-revoke*` 里 G 与 H 的旧静态私钥交给攻击者（它们被吊销往往正是因为失陷）：攻击者可用这些密钥自己构造消息 1，响应方的接受判定仍只取决于成员记录与吊销状态。
16. **拓扑与饱和代价（实测证据）**。同一份模型里「双向拓扑（A、B 互为发起方与响应方）」叠加「攻击者持有至少一把静态私钥或 CA 私钥」，ProVerif 的饱和代价高。证据分两段：
    - **旧预算（7 GiB / 25 分钟）下的实验运行**（run 48293694131、48293698677、48293703389，已删除的实验模型 `x-*`）：双向 + 内部成员 C 的 F1b（发起方认证响应方）与双向 + 内部成员 C 的前向保密（`x-fs`）以内存耗尽告终；双向 + 阶段泄露的 F4（`x-pqc`、`x-pqk`，各约 9–10 分钟、≤ 4.6 GiB）在旧预算内**已经证出 true**；只有预期为 `false` 的实时破解（`x-pqb`）超时。所以「双向 + 阶段泄露不终止」不是实验结论，早先把带泄露的模型一律改成单向并写「这不是削弱攻击者」是错的：诚实进程就是攻击者的预言机，去掉一个方向后，`true` 结论覆盖的执行更少，是覆盖面的收窄。
    - **当前预算（单条 query 14 GiB / 60 分钟）下的运行**（run 48374914367，head `8f3fddac`，142 条全部与 EXPECT 相符；更早的 run 48353640839 在 head `0e89b732` 上 141 条相符，那时双向版叫 `hs-fs-insider-bidi`，与当时仍为单向、后来删除的 `hs-fs-insider`（3 条）并存，所以是 141 条；`f237f58a` 把双向版改名为 `hs-fs-insider` 并删去单向版，run 48364346134 在该 head 上 138 条相符）：下面所有双向场景都终止，没有一条需要退回单向。恢复后的双向场景：
      - `hs-pq-classical-broken`（F4a）、`hs-pq-kem-broken`（F4b）：A→B、B→A 两个方向、两个响应方，各约 6–11 分钟、≤ 4.7 GiB；可达性对照两个方向各一条；
      - `hs-fs`（F3，无内部成员）：双向，各约 5–8 分钟、≤ 4.2 GiB；
      - `hs-fs-insider`（F3，A、B 都连内部成员 C 并接受 C 的握手）：双向，#1 约 37 分钟（2201 秒）、峰值约 9.6 GiB（9781 MiB），#2 约 32 分钟（1946 秒）；可达性对照 #3、#4 峰值约 10.1 GiB（10393 MiB），#3 最长约 51 分钟（3056 秒），#4 约 34 分钟（2026 秒）。离原 60 分钟时限的余量只有约 15%，所以矩阵 job 的单条时限已提高到 120 分钟（余量约 58%）（比 `f237f58a` 上的运行 48364346134 少，同一模型各次运行的用时随 runner 波动，最慢一条 2322 至 3056 秒），内存离 14 GiB 上限约 26%；是全部 query 里最慢、最占内存的，改动模型或 ProVerif 版本后须先看这一条，若 #3 超时，应把可达性对照放进单独的较小场景，不得放宽查询；
      - `hs-insider-bidi`（F1a 含内射、密钥确认、F2、F5、F8、可达性，以及 F1b 含内射）：A、B 各自既是发起方也是响应方且都连 C。**F1b（#18–#21）在 14 GiB / 60 分钟下终止并证出 true**（634–973 秒、约 7.2 GiB），其余各条 ≤ 125 秒、≤ 2.6 GiB。所以 F1b 在内部成员在场时也有双向证明，不再只是单向。
    - 因此：没有泄露的双向场景有 `hs-base`；含内部成员 C 的认证与保密有 `hs-insider-bidi`（双向，覆盖 C 利用节点作为发起方的会话去攻击它作为响应方的会话，以及相反）；`hs-insider`（A 发起、B 响应）与 `hs-insider-rev`（B 发起、A 响应）是它的单向子场景，查询相同，保留作较小、较快的对照。
    - **仍为单向的场景**（对 `true` 结论是覆盖面的收窄，对 `false` 结论无影响）：`hs-kci-init`（发起方侧 KCI，A 发起、B 响应，A 的静态私钥泄露）、`hs-kci-resp`（只有响应方）、`hs-classical-realtime`、`hs-ca-compromise*`（以上预期为 `false` 或只问一个方向，攻击迹按单调性在更大场景里同样存在）。其中只有 `hs-kci-init` 的 `true` 结论受影响：B 发起、A 响应的方向与同一节点兼任两种角色的组合没有在 KCI 场景里证明，靠两个节点的证书与记录同构、进程是同一个宏的对称性论证，**没有**再跑一遍；未试过双向 `hs-kci-init`。
17. **`sender_index` 与内部成员**：内部成员（攻击者持有其静态私钥）可以自选 `sender_index`，用同一个 index 发两条不同的消息 1（时间戳不同，不违反时间戳规则）。那是该成员自己的行为，不是对诚实发起方消息的重放。所以「一条消息 1 至多一个会话」的查询（`RSess`）只限定在诚实发起方（证书里的节点名为 `nodeA` 或 `nodeB`）上，事件 `RSess(sender_index, 证书节点名, 标记)` 带着节点名；`hs-insider-bidi` 对 A、B 各写一条，`hs-insider`、`hs-insider-rev` 各只问自己方向的诚实发起方（`RSess` 的节点参数写成常量）。
18. **ProVerif 设置与场景裁剪（让饱和终止的其余手段）**：
    - `noselect a: scalar; attacker(pubof(a)).`（`lib/prims.pvl`）：ProVerif 对每次运行都提示「选择函数在 `attacker(pubof(a))` 上不终止，试试 noselect」。该声明只改变规则选择的求解策略，不增删规则，也就不改变攻击者能力与查询含义。
    - 证书 / 网络图场景的 `InitM1`、`tail` 开关、`trans` 开关见第 14、15 条。`tail = false` 的依据不是「查询只涉及已发生的接受事件」，而是：被去掉的输出（消息 2、密钥确认的处理、`sec_r`）只含响应方临时公钥与用本会话密钥加密的内容；用到 `tail = false` 的场景（`cert-graph*`、`cert-revoke*`、`hs-kci-resp`、`hs-replay-restart`、`f8-identity-ctrl`）的查询只问响应方在消息 1 上接受了什么；构造一条会被接受的消息 1 需要的是发起方的密钥与响应方的静态公钥，响应方的临时公钥与会话密文对此没有帮助，所以去掉这些输出不增加攻击者的能力，也不改变 `RAccept*` 的可达集合（`hs-kci-resp` 里泄露的是响应方静态私钥：攻击者本来就能自己造消息 1，同样不依赖这些输出）。凡是有发起方侧查询或保密查询的模型都保持 `tail = true`。
    - **否定结论的单调性**：查询预期为 `false`（找到攻击）时，在更弱的攻击者（或更少的诚实进程）里就找到的攻击，在更强的攻击者里同样存在。下面两处据此裁剪，只对 `false` 结论使用，从不用于 `true` 结论：
      - `hs-classical-realtime`：只交出双方静态 X25519 标量；不再交出握手临时标量和 CA 私钥（交出它们时每条查询耗尽 4–7 GiB）。三条攻击（冒充发起方、冒充响应方、作为中间人读出 `sec_i`）只需静态私钥即可完成，所以结论仍是 `false`。CA 私钥的泄露由 `hs-ca-compromise*` 单独记录。
      - `hs-ca-compromise` 与 `hs-ca-compromise-init`：CA 私钥泄露（`CASignOracle`）时，「响应方被冒充」与「会话秘密泄露」放在有响应方的场景；「发起方被冒充」拆到只有发起方 A 的场景：攻击只经过 A 的进程，加上响应方 B 的进程后 ProVerif 饱和耗尽 7 GiB（该查询单独约 8 秒）。拆开不削弱攻击者，只是去掉与该攻击无关的诚实进程。
    - 单条 query 的默认时限是 15 分钟（`FORMAL_TIMEOUT`）：最慢的 `true` 查询在 CI 里约 9–10 分钟（两个进程并行）。矩阵 job 的默认时限为 120 分钟（`timeout_min` 输入可改）。

## 4. 性质 → 模型 → 查询 → 预期

查询序号是该模型内 `query` 出现的顺序（`run.sh` 的输出用同一序号）。`true` 表示 ProVerif 证明了性质；`false` 表示 ProVerif 找到反例，是对照组、已接受的残余、可达性对照或 §16 要求记录的负面结果。认证查询里的 A、B 是诚实节点常量，两个方向各一条（见 §3 第 12 条）。

| 性质 | 模型与查询 | 预期 |
| --- | --- | --- |
| **F1** 双向认证（限定在攻击者不能破解经典 DH 与签名的模型内） | `hs-base` #1–#2 响应方认证发起方（非内射，A→B、B→A）、#3–#4 同上的内射版；#5–#6 发起方认证响应方（非内射）、#7–#8 内射版；#9–#10 密钥确认（响应方收到第一个包 ⇒ 发起方以同一对传输密钥完成握手） | true |
| F1 含内部成员 C（双向，A、B 各自既是发起方也是响应方且都连 C） | `hs-insider-bidi` #1–#2 响应方认证发起方（非内射，A→B、B→A）、#3–#4 内射版；#5–#6 密钥确认；#18–#19 发起方认证响应方（非内射）、#20–#21 内射版（F1b，见 §3 第 16 条） | true |
| F1 含内部成员 C（单向，补充） | `hs-insider`（A 发起、B 响应）与 `hs-insider-rev`（B 发起、A 响应）各 #1–#5：响应方认证发起方（非内射、内射）、发起方认证响应方（非内射、内射）、密钥确认 | true |
| F1 的负面结果（§16 要求记录） | `hs-classical-realtime` #1、#2（握手时双方静态 X25519 私钥已泄露，攻击者可冒充任一方，见 §3 第 18 条）；#3（会话秘密也泄露） | false |
| F1 的补充：CA 密钥泄露（T2） | `hs-ca-compromise` #1（响应方被冒充）、#2（新会话的秘密泄露）；`hs-ca-compromise-init` #1（发起方被冒充） | false |
| F1 的补充：KCI | `hs-kci-init` #1（内射）、#2（非内射孪生）：发起方静态密钥泄露，仍不能在其发起的会话里冒充响应方；`hs-kci-resp` #1：响应方静态密钥泄露，可向它冒充任一发起方（Noise IK 消息 1 的认证级别，已接受的残余，§15.3 第 23 点） | true / false |
| **F2** 密钥保密 | `hs-base` #11（`sec_i`）、#12（`sec_r`）；含内部成员 C：`hs-insider-bidi` #7、#8（双向）；`hs-insider`、`hs-insider-rev` 各 #6、#7 | true |
| **F3** 前向保密：握手后泄露双方静态密钥（以及 CA 签名私钥） | `hs-fs` #1、#2（双向，A、B 各自既是发起方也是响应方）；场景含内部成员 C：`hs-fs-insider` #1、#2（双向，A、B 都连 C） | true |
| **F4** 混合：经典全部破解、ML-KEM 安全 | `hs-pq-classical-broken` #1、#2（双向；相位 1 泄露全部 X25519 标量与 CA 私钥） | true |
| F4：ML-KEM 私钥泄露、X25519 安全 | `hs-pq-kem-broken` #1、#2（双向） | true |
| F4 对照：两者同时泄露 | `hs-pq-both-broken-ctrl` #1、#2 | false |
| **F5** 抗重放（一条消息 1 至多建立一个会话；以时间戳不变式 restriction 为前提，见 §3 第 1 条） | `hs-base` #13；`hs-insider-bidi` #9（发起方 A）、#10（发起方 B）；`hs-insider` #8、`hs-insider-rev` #8（限定诚实发起方，§3 第 17 条） | true |
| F5 对照与残余 | `hs-replay-ctrl` #1（无时间戳规则，重放得第二个会话）；`hs-replay-restart` #1（响应方重启丢失状态，§15.3 第 13 点） | false |
| **F6** 吊销后不可建连 | `cert-graph` #1（已吊销节点的证书不被接受，其静态私钥已泄露）、#2（过期窗口的证书不被接受，含有过渡项的节点）；`cert-revoke` #1（代数号低于 `min_generation` 的旧证书，即使续签项错误地列出它） | true |
| F6 对照 | `cert-revoke-ctrl` #1（不检查吊销状态，旧证书经续签项被接受）；`cert-graph-ctrl` #2（有效期检查关掉，过期证书经续签项被接受）；`cert-graph-ctrl` #1 仍为 true（B 没有成员记录，与这两项检查无关） | false（#1 为 true） |
| **F7** 套件与网络绑定 | `f7-binding` #1（内射）、#2（非内射孪生）（证书网络 ID 检查与记录检查都关掉，仅靠 prologue） | true |
| F7 对照 | `f7-binding-ctrl` #1（prologue 不绑定网络与套件） | false |
| **F8** 身份映射 | `hs-base` #14、#15（节点与静态公钥确由 CA 签发）、#16（同一次接受里握手静态公钥等于证书静态公钥，F8 的字面形式）；`hs-insider-bidi` #11–#13、`hs-insider`、`hs-insider-rev` 各 #9–#11（同三条，含内部成员 C）；`f8-identity` #1（含合法内部成员 C 拿 A 的证书配自己的静态密钥） | true |
| F8 对照 | `f8-identity-ctrl` #1（关掉第 3 点与第 5 点的检查） | false |
| **F9** 证书与网络图一致 | `cert-graph` #5（被接受的证书只能是当前记录的证书，或过渡项列出的旧证书）；`cert-revoke` #2（被吊销的静态公钥不能靠换证书建立会话）、#3（被吊销的旧密钥不能经轮换项复活旧证书） | true |
| F9 对照 | `cert-revoke-ctrl` #2、#3 | false |
| **F10** 授权收回后旧证书不可用 | `cert-graph` #3（A：授权内容为旧值的证书，既不能经当前证书路径，也不能经被错误写入的续签过渡项路径；`core_hash` 与 `auth_hash` 两道屏障）、#4（F：授权收窄并轮换密钥，轮换项错误地列着旧证书；只有 `auth_hash` 相等检查能挡）；`cert-revoke` #1（`min_generation` 一支） | true |
| F10 对照 | `cert-graph-ctrl` #4（关掉 `auth_hash` 相等检查，F 的旧证书被接受）；#3 仍为 true（续签项的 `core_hash` 检查也挡得住 A 的旧证书，两道屏障） | false（#3 为 true） |
| 过渡项路径的发起方侧（§3.8 第 5 点 (b)） | `cert-init-trans` #1（D：纯续签，响应方仍出示旧证书，发起方经续签项接受，可达性）、#2（A：授权收窄、续签项错误地列着旧证书，发起方不接受）、#3（S：只轮换签名密钥，`prev_static_pub` 等于当前 `static_pub`，发起方经轮换项接受，可达性）、#4（T：只轮换签名密钥并收窄授权、轮换项错误地列着旧证书，发起方不接受，只有 `auth_hash` 检查能挡）；对照 `cert-init-trans-ctrl` #1（发起方没有 (b) 路径时 D 的旧证书不被接受，证明 #1 的可达性来自 (b)）、#2（同 #2）；`cert-init-trans-auth-ctrl` #1（S 仍可达）、#2（发起方用 `InitiatorX` 去掉 `auth_hash` 检查，T 的旧证书经轮换项被接受） | cert-init-trans #1、#3 false（可达）、#2、#4 true；ctrl 两条 true；auth-ctrl 两条 false |
| 轮换期间的发起方侧（§2.6 第 4 点补充） | `cert-rot-old-graph` #1（旧图的发起方接受轮换节点：节点按 `rs` 对应的旧证书出示）；#2（被接受的静态公钥确由 CA 签发） | false / true |
| 同上的对照（补充前的行为） | `cert-rot-old-graph-ctrl` #1（节点出示新证书，旧图发起方在 §3.8 第 3 点拒绝）；#2（节点作为响应方确实接受了消息 1，保证 #1 不是别处断了） | true / false |
| 可达性对照（保证上面的 true 不是空真） | `hs-base` #17–#18（A→B、B→A 握手走得完）；`hs-insider*` 各 #12（诚实握手）、#13（与内部成员 C 的握手也走得通）；`hs-fs` #3、#4、`hs-fs-insider` #3、#4（A→B、B→A 各一条）；`hs-insider-bidi` #14–#17；`hs-kci-init` #3；`hs-pq-classical-broken` #3、#4、`hs-pq-kem-broken` #3、#4（A→B、B→A 各一条）；`f7-binding` #3–#5（三个（网络, 套件）组合各自的诚实握手）；`f8-identity` #2、#3；`cert-graph` #6（A 的新证书被接受）、#7（续签过渡项让旧证书可用）、#8（轮换项让旧证书与旧密钥可用）、#9（F 的新证书被接受）；`cert-revoke` #4–#6（F 的新证书、H 的新证书、E 经轮换项的旧证书）；`cert-revoke-ctrl` #4–#6（同三条，保证对照组没有断在别处） | false |

与 §16 的出入：

- §16 把 F6 写成「吊销事件与接受事件的顺序性质」，本模型用「正向签名记录 + 图版本」表达，见 §3 第 2 条；§16 的 F6、F9、F10 行已按此修正措辞。
- §16 的 F1 写「限定在攻击者不能破解经典 DH 与签名的模型内」，模型据此把 F1 放在 `hs-base`，把破解后的 F1 放在 `hs-classical-realtime` 作负面结果。
- §16 的 F5 含「时间戳绝对窗口与接受即更新的单调规则」；模型只含后者的不变式，并且以 restriction 作为假设，见 §3 第 1 条。
- 版本单调规则（§11.4）、吊销表容量与待采纳项（§11.7）不在证明范围内（§3 第 2 条）。
- KCI 与 CA 泄露不是 §16 单列的性质，作为补充场景。

## 5. 运行

CI 是 [`formal-mesh-native.yml`](../../.github/workflows/formal-mesh-native.yml)（GitHub 托管的 `ubuntu-latest`）：

- **Spec pin**（几秒）：`docs/protocols/mesh-native.md` 的 §2、§3、§11.2（页、校验规则）、§11.4、§16 与 `SPEC-PIN` 不一致时失败。
- **ProVerif**：三段式。`ProVerif plan` 用 `run.sh --list` 列出全部 (模型, query 序号) 并生成矩阵（不超过 GitHub 的 256 项上限，超出即失败），同时编好 ProVerif 2.05 并按安装脚本的哈希缓存；`ProVerif <模型> #<序号>` 是矩阵 job，**每条 query 一个 job**（`fail-fast: false`，`max-parallel: 64`），各自一台 16 GiB 的 runner，内存上限 14 GiB、单条时限 120 分钟（job 超时 135 分钟），缓存未命中时在 job 内回退到现场编译；最后名为 `ProVerif` 的汇总 job（`if: always()`）下载各 job 的 `results.tsv`，用 `summary.sh` 对照计划生成表写入 step summary，任何一条不符、超时、内存不足、出错或没有结果（job 被取消、被杀）都使它失败。整个运行的墙钟时间约等于最慢的那一条加排队。改 `formal/mesh-native/**`、`docs/protocols/mesh-native.md` 或该 workflow 的 PR、`main` 上的 push、每周一次的定时和手动触发都会运行。手动触发可以只跑指定模型与 query 序号、打印完整输出（含攻击迹）或调整单条时限与内存上限。每个 job 的日志与结果行总是上传（`if: always()`，artifact 名 `formal-<模型>-q<序号>`）。
- **不是 required check**，也没有 `merge_group` 触发：路径过滤不适用于合并队列，加了触发就会让每个队列条目都跑一遍完整证明；设为 required 前须同时加 `merge_group` 触发与对不相关改动的快速退出。

本仓库的约定是只在 CI 里验证；下面是在自己的机器上看模型时的用法：

```
PROVERIF="$(bash formal/mesh-native/install-proverif.sh | tail -n 1)" bash formal/mesh-native/run.sh
PROVERIF=... FORMAL_VERBOSE=1 bash formal/mesh-native/run.sh hs-base cert-graph
```

`run.sh` 的环境变量：`PROVERIF`、`FORMAL_TIMEOUT`（单条 query 秒数，默认 900）、`FORMAL_DEADLINE`（全部 query 的总预算秒数，默认不限；单 job 本地运行时用，CI 的矩阵 job 每条一个进程，不设）、`FORMAL_MEM_KB`（单个进程的 `ulimit -v`，默认 4 GiB）、`FORMAL_JOBS`、`FORMAL_MODELS`、`FORMAL_QUERIES`、`FORMAL_VERBOSE`；`run.sh --list` 只解析模型、打印 JSON 计划（不需要 proverif），运行后 `build/results.tsv` 每条 query 一行，`summary.sh` 汇总它们。每条 query 单独起一个 ProVerif 进程，其余 query 删去、声明与 restriction 保留；拆开不改变结论，但内存不跨 query 累积，也能并行。

书写约定：每条 `query` 的紧邻上一行（中间只许有空行）必须是 EXPECT 标注，`run.sh` 检查这一点；query 的切分依赖「行尾为 `.`」，所以 query 内部不得出现以 `.` 结尾的注释行。

**ProVerif 版本**：2.05，官方源码包，SHA-256 `4871f53c…ceabc4`（`install-proverif.sh` 里固定并校验，校验不符即放弃）。ProVerif 采用 GPL，只在 CI 里作为外部程序运行，不进仓库、不链接进任何产物。构建需要 OCaml：Ubuntu 24.04 上装 `ocaml`（4.14，含 `ocamlopt`、`ocamllex`、`ocamlyacc`）；过渡包 `ocaml-nox` 在 24.04 已不存在，只作为旧系统的回退。图形界面（需要 GTK）不编。

## 6. 改规格时

`SPEC-PIN` 记录 `docs/protocols/mesh-native.md` 下列各段的 SHA-256：§2（身份与证书）、§3（握手）、§11.2 的「页」与「校验规则」（成员记录、续签页、轮换页、吊销页的结构，F6、F9、F10 编码的对象）、§11.4（版本单调与防回滚）、§16（本计划）。这些章节任何改动都会使 CI 的 Spec pin 失败，处理办法：

1. 改动影响握手 token、密钥派生、证书验证、吊销或授权收回、prologue、套件 → 先改 `lib/` 与 `models/`，必要时同步更新本文的性质表与 EXPECT，让 CI 的 ProVerif job 全部相符；
2. 只是措辞、排版、与握手无关的补充 → 不用改模型；
3. 然后运行 `bash formal/mesh-native/spec-pin.sh --update`，把更新后的 `SPEC-PIN` 与改动一起提交。

§15.3（已知局限）不进 pin：只有第 1、7、13、23 点与模型直接相关，由本文逐条引用。

新增模型：在 `models/` 加 `.pv`，每条 `query` 前一行写 EXPECT；`run.sh` 对「query 条数」与「EXPECT 条数」不一致、EXPECT 不紧邻 query 直接报错。预期是 `false` 的查询必须写明理由（对照组、已接受的残余、可达性对照或负面结果），并在上表登记。

## 7. 验证状态

每条 query 都在 CI 里逐条运行并与 EXPECT 比对（`ProVerif` 汇总 job，step summary 里有每条的结论、用时与峰值内存）；最近一次完整运行里全部 query 与 EXPECT 相符，没有任何 EXPECT 被翻转或放宽。耗时与内存的量级：绝大多数 query 在 3 分钟内、≤ 4.7 GiB；最慢的是 `hs-fs-insider`（最长约 51 分钟、约 10 GiB），其次是 `hs-insider-bidi` 的 F1b（约 10–16 分钟、约 7.2 GiB），见 §3 第 16 条。出现不符时，先判断是模型笔误、ProVerif 版本的行为差异，还是推演有误，再决定改模型还是改标注，**不要为了通过而把 `false` 与 `true` 对调**；某条 query 超时或内存耗尽时不得放宽查询，把该组合保留在较小的场景里并在 §3 第 16 条如实记录。
