#!/usr/bin/env bash
# 汇总并行矩阵里每个 job 上传的 results.tsv（格式见 run.sh 的头注释）。
#
#   PLAN_JSON='[{"model":"hs-base","query":1,"expect":"true"},...]' bash formal/mesh-native/summary.sh <结果目录>
#
# <结果目录> 下递归查找所有 results.tsv。计划（PLAN_JSON，即 run.sh --list 的输出）里的每条 query 必须有一行结果，
# 且期望与得到一致；缺失、重复、不符都使退出码为 1。Markdown 表写到标准输出，调用方可重定向到 $GITHUB_STEP_SUMMARY。
set -euo pipefail

dir="${1:?用法：summary.sh <结果目录>}"
plan="${PLAN_JSON:?需要环境变量 PLAN_JSON}"

all="$(mktemp)"
trap 'rm -f "$all"' EXIT
find "$dir" -name results.tsv -type f -print0 | xargs -0 -r cat > "$all"

bad=0
missing=0
total=0
echo "### ProVerif（组网原生协议握手，每条 query 一个并行 job）"
echo
echo "| 模型 | # | 期望 | 得到 | 用时 | 内存 | 结论 |"
echo "| --- | --- | --- | --- | --- | --- | --- |"
while IFS=$'\t' read -r model q want; do
  total=$(( total + 1 ))
  rows="$(awk -F'\t' -v m="$model" -v q="$q" '$1 == m && $2 == q' "$all")"
  n="$(printf '%s' "$rows" | grep -c . || true)"
  if [ "$n" -eq 0 ]; then
    echo "| $model | $q | $want | 无结果 | | | **缺失** |"
    echo "::error::$model #$q: 没有结果（job 被取消、被杀或未能上传）"
    missing=$(( missing + 1 ))
    continue
  fi
  IFS=$'\t' read -r _ _ w got secs mem <<< "$(printf '%s\n' "$rows" | head -n 1)"
  if [ "$n" -gt 1 ]; then
    echo "| $model | $q | $want | $got（重复 $n 行） | ${secs}s | ${mem:+${mem} MiB} | **重复** |"
    echo "::error::$model #$q: 有 $n 行结果（重复上传）"
    bad=$(( bad + 1 ))
    continue
  fi
  if [ "$w" = "$want" ] && [ "$got" = "$want" ]; then
    verdict="相符"
  else
    verdict="**不符**"
    echo "::error::$model #$q: 期望 $want，得到 $got"
    bad=$(( bad + 1 ))
  fi
  echo "| $model | $q | $want | $got | ${secs}s | ${mem:+${mem} MiB} | $verdict |"
done < <(echo "$plan" | jq -r '.[] | [.model, (.query|tostring), .expect] | @tsv')

echo
echo "共 $total 条 query：不符 $bad，缺失 $missing。"
[ "$bad" -eq 0 ] && [ "$missing" -eq 0 ]
