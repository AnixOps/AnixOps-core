#!/usr/bin/env bash
# 规格与模型的同步闸门。SPEC-PIN 记录模型所依据的规格章节的 SHA-256；这些章节的文字一变，CI 就在这里失败，
# 提醒改规格的人同时检查 formal/mesh-native/ 的模型：
#   - 改动影响握手、密钥派生、证书验证或吊销 / 授权收回 → 先改 lib/ 与 models/，让 run.sh 全部相符，再更新 pin；
#   - 只是措辞、排版或与握手无关的补充 → 直接更新 pin。
#
#   bash formal/mesh-native/spec-pin.sh            校验（CI 用）
#   bash formal/mesh-native/spec-pin.sh --update   重新生成 SPEC-PIN
#
# 除 §2、§3、§16 外，还 pin 了 §11.2 的「页」（成员记录、续签页、轮换页、吊销页的结构，F6、F9、F10 编码的对象）与「校验规则」、
# §11.4（版本单调与防回滚，cert-graph 的版本假设）。§15.3 不 pin：它是已知局限的清单，只有第 1、7、13、23 点与模型直接相关，
# 这几点由 README 逐条引用，整节 pin 会让无关条目的改动也触发 CI。
#
# 取章方式：从「起始标题」所在行起，到「结束标题」所在行之前（不含），逐行原样取出再求 SHA-256。
# 起止标题按行首前缀匹配；标题改名会让脚本报「找不到章节」，同步修改下面的 sections 即可。
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
pin="$here/SPEC-PIN"
spec="docs/protocols/mesh-native.md"

# 名字 | 起始标题前缀（含） | 结束标题前缀（不含）
sections=(
  "s2-identity|## 2. 身份与证书|## 3. 握手"
  "s3-handshake|## 3. 握手|## 4. 数据面"
  "s16-formal|## 16. 形式化验证计划|## 17. 测试向量清单"
  "s11-2-pages|#### 页|#### 大小计算"
  "s11-2-validation|#### 校验规则|#### 未加载页的语义"
  "s11-4-freshness|### 11.4 缓存、新鲜度与防回滚|### 11.5 控制接口的数据内容"
)

current() {
  local entry name from to text
  for entry in "${sections[@]}"; do
    IFS='|' read -r name from to <<< "$entry"
    text="$(awk -v from="$from" -v to="$to" '
      index($0, to) == 1 { on = 0 }
      index($0, from) == 1 { on = 1 }
      on { print }
    ' "$root/$spec")"
    if [ -z "$text" ]; then
      echo "error: $spec 里找不到以「$from」开头的章节（标题改名了就同步修改 formal/mesh-native/spec-pin.sh）" >&2
      exit 1
    fi
    printf '%s  %s\n' "$(printf '%s\n' "$text" | sha256sum | cut -d' ' -f1)" "$name"
  done
}

now="$(current)"
if [ "${1:-}" = "--update" ]; then
  printf '%s\n' "$now" > "$pin"
  echo "已更新 $pin"
  exit 0
fi

if [ ! -f "$pin" ]; then
  echo "::error::缺少 $pin，运行 bash formal/mesh-native/spec-pin.sh --update 生成。"
  exit 1
fi
if [ "$now" = "$(cat "$pin")" ]; then
  echo "规格章节与 formal/mesh-native/SPEC-PIN 一致"
  exit 0
fi

echo "::error::模型所依据的规格章节有改动，formal/mesh-native/SPEC-PIN 没有跟上。"
echo "改动的章节："
{ diff <(cat "$pin") <(printf '%s\n' "$now") || true; } | sed -n 's/^> [0-9a-f]*  /  - /p'
last="$(git -C "$root" log -1 --format=%H -- formal/mesh-native/SPEC-PIN 2>/dev/null || true)"
if [ -n "$last" ]; then
  echo "SPEC-PIN 上次更新（${last:0:7}）之后动过规格的提交（不一定都碰了上面的章节）："
  git -C "$root" log --format='  %h %s' "$last"..HEAD -- "$spec" 2>/dev/null | head -n 20 || true
fi
echo "处理办法见 formal/mesh-native/README.md「改规格时」：影响握手、密钥派生、证书验证或吊销的改动先更新模型并让 run.sh 全部相符；"
echo "然后运行 bash formal/mesh-native/spec-pin.sh --update 并提交 formal/mesh-native/SPEC-PIN。"
exit 1
