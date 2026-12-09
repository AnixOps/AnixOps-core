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

**参与者**：网络 CA（私钥 `kca`）、诚实节点 A、B（各自既是发起方也是响应方，进程可复制任意多次）、按场景加入的内部成员 C、响应方 R（证书与网络图场景）。攻击者控制全部信道，知道所有公开数据（证书、成员记录、过渡项都是网络 CA 的签名数据），除场景明确泄露的以外没有任何私钥。

**握手**（§3.3、§3.4）：`<- s … -> e, es, e1, s, ss <- e, ee, ekem1, se` 的全部 token，以及 `MixHash`、`MixKey`（HKDF 输出的链密钥与 AEAD 密钥分开建模）、`EncryptAndHash`（AEAD 的 nonce、AD 为当前 `h`；`e1` 与 `s` 使用 nonce 0 与 1，与 §3.3 一致）、`Split`。prologue 为 `pro(network_id, suite_id)`。消息 1 载荷含 `suite_id`、`sender_index`、`timestamp`、证书；消息 2 载荷含 `suite_id`、`sender_index`、`receiver_index`、证书；包头 `sender_index` / `receiver_index` 与载荷中的认证值逐一核对。密钥确认（§3.10）：发起方发出第一个用新密钥加密的包，响应方收到后才发送数据。

**证书验证**（§3.8）：CA 验签、`network_id`、有效期窗口、`cert.static_pub` 等于握手静态公钥（第 3 点）、节点 ID 与成员记录一致、`cert_hash` / `core_hash` / `auth_hash` 与记录一致（第 5 点 (a)），或存在续签项 / 轮换项并满足第 5 点 (b) 的全部条件（`auth_hash` 相同；续签项 `core_hash` 相同；轮换项公钥与项一致且 `core_hash` 不同）。成员记录与过渡项由 CA 签名，经攻击者控制的信道到达，节点只采纳版本号等于自己已采纳图版本的记录。

**密码原语**：

- X25519：`dh(dh(g, a), b) = dh(dh(g, b), a)`。
- ML-KEM-768：`decaps(sk, kct(kempub(sk), r)) = kss(kempub(sk), r)`，即 §16 所说的 `encaps` / `decaps` 抽象；密文被改动时解封装在模型里直接失败（隐式拒绝得到的伪随机密钥使后续 AEAD 失败，二者对结论等价）。
- Ed25519：带消息恢复的抽象，验签通过取回被签内容。
- 哈希、KDF、AEAD：理想（单向、无碰撞、无关联）。

**泄露与阶段**（§16 建模范围第 3 点）：ProVerif 的 `phase`。握手在相位 0 进行；进入相位 1 后，进程把指定的秘密输出到公开信道。秘密登记在表 `tab_static`（静态 X25519 标量）、`tab_eph`（每次握手的临时 X25519 标量）、`tab_kem`（发起方的临时 ML-KEM 私钥），网络 CA 签名私钥是 `kca`。相位 0 就泄露的场景（`hs-classical-realtime`、`hs-ca-compromise`、`hs-kci-*`）表示握手进行时已被攻破。

**保密目标**：发起方用「发起 → 响应」传输密钥加密私有名 `sec_i`，响应方用「响应 → 发起」传输密钥加密 `sec_r`；查询 `attacker(sec_i)`、`attacker(sec_r)`。只对诚实对端发送。

## 3. 抽象与限制

读结论时必须带着这些：

1. **时间戳规则（F5）是假设，不是被证明的**。ProVerif 不能表达「不在已见集合里」这类带状态的检查，也不能表达大小比较。§3.7 的「同一发起方的同一时间戳至多被接受一次」（接受即更新的单调规则）在模型里写成 `restriction`（按响应方实例纪元计）。模型证明的是：在遵守该规则的前提下，没有别的途径让同一条消息 1 再建立一个会话；规则本身的正确实现靠测试。去掉规则的对照组与「响应方重启、状态丢失」的残余见 `hs-replay-ctrl`、`hs-replay-restart`。±1 小时的绝对时间窗口在符号模型里没有时间，不建模（重启场景假设重放落在窗口内）。
2. **吊销与授权收回（F6、F10）用「正向记录」表达**。ProVerif 的表只能表达「存在」，不能表达「不存在」，所以吊销表的否定检查（`min_generation`、密钥哈希项）无法直接建模。模型改为：节点只采纳版本号等于已采纳图版本的、网络 CA 签名的成员记录；被吊销的节点在新版本里没有记录；授权收窄后新记录的 `auth_hash` 与旧证书不同。旧版本的记录与证书是公开数据，攻击者可任意重放，由版本号核对挡住。§16 要求的「吊销事件与接受事件的顺序」因此表达为「已采纳新版本之后」，不是事件时间序。版本单调规则（§11.4）本身不在证明范围内。
3. **有效期与代数号是抽象**：有效期是常量窗口（`wOld` 只覆盖 `t1`，`wBoth` 覆盖 `t1`、`t2`，`wNew` 只覆盖 `t2`）加一个对窗口外失败的 `inwin`；代数号 `gen` 只出现在证书里，不参与比较。300 秒时钟偏差与 `now = max(…)` 规则（§2.5）不建模。
4. **只建模一个网络 CA 密钥**（无 `ca_key_id` 轮换、无离线根，P2）。没有离线根的网络里 CA 密钥泄露等于网络失陷，`hs-ca-compromise` 记录这一点（§15.1 T2）。
5. **小阶点、非规范编码、全 0 DH 输出的拒绝**（§2.2 规则 11、§3.6）不建模；DH 在符号模型里是理想群。`sign_pub` 只进入证书与 `core_hash`，握手不使用（§2.1：它签的是候选集等握手之外的消息）。
6. **不建模**：分片与重组、MAC1 / MAC2 / cookie 与限速（§3.5、§3.7）、会话计时器与重握手（§3.10）、计数器与重放窗口（§4.4）、同时发起（glare）、握手载荷里的 `graph_version` 与保留字段、转发帧。§16「局限」已写明这些由测试与限速证明，不由 ProVerif 证明。MAC1 只依赖公开信息，不提供认证，不影响本目录的任何结论。
7. **`se` token 按 Noise 约定**：`se = DH(发起方静态, 响应方临时)`。§3.3 的表格以各自视角写成 `DH(s, re)`，对响应方字面读来会与 `es` 重合；实现与模型都按 Noise 的 IK 约定取发起方静态密钥。
8. **会话数不设上限，但参与者数量固定**（每个场景至多 6 个节点）。
9. **只检查符号层面**：结论为 `true` 表示在该抽象与场景里没有攻击，不是计算安全性证明。

## 4. 性质 → 模型 → 查询 → 预期

查询序号是该模型内 `query` 出现的顺序（`run.sh` 的输出用同一序号）。`true` 表示 ProVerif 证明了性质；`false` 表示 ProVerif 找到反例，是对照组、已接受的残余或 §16 要求记录的负面结果。

| 性质 | 模型与查询 | 预期 |
| --- | --- | --- |
| **F1** 双向认证（内射一致性，含密钥一致与密钥确认；限定在攻击者不能破解经典 DH 与签名的模型内） | `hs-base` #1 响应方认证发起方；#2 发起方认证响应方；#3 密钥确认（响应方收到第一个包 ⇒ 发起方以同一对传输密钥完成握手） | true |
| F1 的负面结果（§16 要求记录） | `hs-classical-realtime` #1、#2（握手时 X25519 与 Ed25519 已被实时破解，攻击者可冒充任一方）；#3（会话秘密也泄露） | false |
| F1 的补充：CA 密钥泄露（T2） | `hs-ca-compromise` #1、#2、#3（新会话可被中间人） | false |
| F1 的补充：KCI | `hs-kci-init` #1（发起方静态密钥泄露，仍不能在其发起的会话里冒充响应方）；`hs-kci-resp` #1（响应方静态密钥泄露，可向它冒充任一发起方：Noise IK 消息 1 的认证级别，已接受的残余） | true / false |
| **F2** 密钥保密 | `hs-base` #4（`sec_i`）、#5（`sec_r`） | true |
| **F3** 前向保密：握手后泄露双方静态密钥（以及 CA 签名私钥） | `hs-fs` #1、#2 | true |
| **F4** 混合：经典全部破解、ML-KEM 安全 | `hs-pq-classical-broken` #1、#2（相位 1 泄露全部 X25519 标量与 CA 私钥） | true |
| F4：ML-KEM 私钥泄露、X25519 安全 | `hs-pq-kem-broken` #1、#2 | true |
| F4 对照：两者同时泄露 | `hs-pq-both-broken-ctrl` #1、#2 | false |
| **F5** 抗重放（一条消息 1 至多建立一个会话；以时间戳 restriction 为前提，见 §3 第 1 条） | `hs-base` #6 | true |
| F5 对照与残余 | `hs-replay-ctrl` #1（无时间戳规则，重放得第二个会话）；`hs-replay-restart` #1（响应方重启丢失状态，§15.3 第 13 点） | false |
| **F6** 吊销后不可建连 | `cert-graph` #1（已吊销节点的证书不被接受）；#2（过期窗口的证书不被接受，含有过渡项的节点） | true |
| **F7** 套件与网络绑定 | `f7-binding` #1（证书网络 ID 检查与记录检查都关掉，仅靠 prologue） | true |
| F7 对照 | `f7-binding-ctrl` #1（prologue 不绑定网络与套件） | false |
| **F8** 身份映射 | `hs-base` #7、#8；`f8-identity` #1（含合法内部成员 C 拿 A 的证书配自己的静态密钥） | true |
| F8 对照 | `f8-identity-ctrl` #1（关掉第 3 点与第 5 点的检查） | false |
| **F9** 证书与网络图一致 | `cert-graph` #4（被接受的证书只能是当前记录的证书，或过渡项列出的旧证书） | true |
| **F10** 授权收回后旧证书不可用 | `cert-graph` #3（授权内容为旧值的证书，既不能经当前证书路径，也不能经被错误写入的续签过渡项路径） | true |
| 可达性对照（保证上面的 true 不是空真） | `hs-base` #9（握手走得完）；`cert-graph` #5（新证书被接受）、#6（续签过渡项让旧证书可用）、#7（轮换项让旧证书与旧密钥可用） | false |

与 §16 的出入：

- §16 把 F6 写成「吊销事件与接受事件的顺序性质」，本模型用「正向记录 + 图版本」表达，见 §3 第 2 条。
- §16 的 F1 写「限定在攻击者不能破解经典 DH 与签名的模型内」，模型据此把 F1 放在 `hs-base`，把破解后的 F1 放在 `hs-classical-realtime` 作负面结果。
- §16 的 F5 含「时间戳绝对窗口与接受即更新的单调规则」；模型只含后者，并且以 restriction 作为假设，见 §3 第 1 条。
- F9 的「被吊销的静态公钥哈希不能通过换证书重新建立会话」没有单独的查询：吊销表的否定检查不可表达（§3 第 2 条）；诚实 CA 不会为被吊销的密钥再签发证书，CA 被攻陷时整个网络失陷（`hs-ca-compromise`）。该条的前提由 `cert-graph` #1 与 #4 的正向记录核对覆盖。
- KCI 与 CA 泄露不是 §16 单列的性质，作为补充场景。

## 5. 运行

CI 是 [`formal-mesh-native.yml`](../../.github/workflows/formal-mesh-native.yml)（GitHub 托管的 `ubuntu-latest`）：

- **Spec pin**（几秒）：`docs/protocols/mesh-native.md` 的 §2、§3、§16 与 `SPEC-PIN` 不一致时失败。
- **ProVerif**：安装固定版本，运行全部模型，结论与 EXPECT 不符、超时、内存不足、出错都使 job 失败。改 `formal/mesh-native/**`、`docs/protocols/mesh-native.md` 或该 workflow 的 PR、`main` 上的 push、每周一次的定时和手动触发都会运行。手动触发可以只跑指定模型、打印完整输出（含攻击迹）或调整单条时限。

本仓库的约定是只在 CI 里验证；下面是在自己的机器上看模型时的用法：

```
PROVERIF="$(bash formal/mesh-native/install-proverif.sh | tail -n 1)" bash formal/mesh-native/run.sh
PROVERIF=... FORMAL_VERBOSE=1 bash formal/mesh-native/run.sh hs-base cert-graph
```

`run.sh` 的环境变量：`PROVERIF`、`FORMAL_TIMEOUT`（单条 query 秒数，默认 1800）、`FORMAL_MEM_KB`（单个进程的 `ulimit -v`，默认 4 GiB）、`FORMAL_JOBS`、`FORMAL_MODELS`、`FORMAL_VERBOSE`。每条 query 单独起一个 ProVerif 进程，其余 query 删去、声明与 restriction 保留；拆开不改变结论，但内存不跨 query 累积，也能并行。

**ProVerif 版本**：2.05，官方源码包，SHA-256 `4871f53c…ceabc4`（`install-proverif.sh` 里固定并校验，校验不符即放弃）。ProVerif 采用 GPL，只在 CI 里作为外部程序运行，不进仓库、不链接进任何产物。

## 6. 改规格时

`SPEC-PIN` 记录 `docs/protocols/mesh-native.md` 三段的 SHA-256：§2（身份与证书）、§3（握手）、§16（本计划）。这些章节任何改动都会使 CI 的 Spec pin 失败，处理办法：

1. 改动影响握手 token、密钥派生、证书验证、吊销或授权收回、prologue、套件 → 先改 `lib/` 与 `models/`，必要时同步更新本文的性质表与 EXPECT，让 CI 的 ProVerif job 全部相符；
2. 只是措辞、排版、与握手无关的补充 → 不用改模型；
3. 然后运行 `bash formal/mesh-native/spec-pin.sh --update`，把更新后的 `SPEC-PIN` 与改动一起提交。

新增模型：在 `models/` 加 `.pv`，每条 `query` 前一行写 EXPECT；`run.sh` 对「query 条数」与「EXPECT 条数」不一致直接报错。预期是 `false` 的查询必须写明理由（对照组、已接受的残余或负面结果），并在上表登记。

## 7. 验证状态

模型的初稿写于没有 ProVerif 的环境，EXPECT 标注来自对协议的推演，尚未经 CI 的第一次运行确认。第一次运行出现的不符，先判断是模型笔误、ProVerif 版本的行为差异，还是推演有误，再决定改模型还是改标注，不要为了通过而把 `false` 与 `true` 对调。
