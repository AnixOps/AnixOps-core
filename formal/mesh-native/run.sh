#!/usr/bin/env bash
# 逐条运行 formal/mesh-native/models/ 下的 ProVerif 模型，并把每条 query 的结论与模型里的 EXPECT 标注逐条比对。
#
#   bash formal/mesh-native/run.sh                    运行全部模型
#   bash formal/mesh-native/run.sh hs-base cert-graph  只运行指定模型（不带 .pv）
#   FORMAL_MODELS="hs-base hs-fs" bash formal/mesh-native/run.sh   同上，用环境变量指定
#   FORMAL_VERBOSE=1 bash formal/mesh-native/run.sh    同时打印每条 query 的完整 ProVerif 输出（含攻击迹）
#   bash formal/mesh-native/run.sh --list              只解析模型，在标准输出打印 JSON：[{"model":"hs-base","query":1,"expect":"true"},...]
#                                                      （遵守 FORMAL_MODELS / FORMAL_QUERIES，不需要 proverif；CI 用它生成并行矩阵）
#
# 环境变量：
#   PROVERIF         ProVerif 可执行文件，默认取 PATH 里的 proverif
#   FORMAL_TIMEOUT   单条 query 的时限（秒），默认 900（15 分钟）；超时记为「超时」，算不符
#   FORMAL_DEADLINE  全部 query 的总预算（秒），默认 0（不限）；超出后不再派发新的 query，已派发的时限缩到剩余时间，
#                    没来得及运行的记为「预算」，算不符。CI 用它保证整个 job 在 timeout-minutes 内跑完并留出收尾时间
#   FORMAL_MEM_KB    单个 ProVerif 进程的虚拟内存上限（KiB，ulimit -v），默认 4194304（4 GiB）
#   FORMAL_JOBS      并行进程数；默认取 CPU 数与「物理内存的 3/4 ÷ 单进程上限」中较小者，至少 1
#   FORMAL_MODELS    空格分隔的模型名；命令行参数优先
#   FORMAL_QUERIES   空格分隔的 query 序号（每个模型内从 1 起）；只运行这些，其余不运行也不比对（CI 的每个矩阵 job 用它只跑一条）
#
# 运行后 build/results.tsv 每条 query 一行（制表符分隔）：模型、序号、期望、得到、用时秒、最大常驻内存 MiB（未知为空）；
# summary.sh 汇总各矩阵 job 的这个文件。
#
# 拼装方式：每个模型 = lib/prims.pvl + lib/handshake.pvl + models/<名字>.pv。
# 模型里每条 query 的**紧邻上一行**（中间只许有空行）写 (* EXPECT: true *)、(* EXPECT: false *) 或 (* EXPECT: cannot *)：
#   true    ProVerif 证明了该性质；
#   false   ProVerif 找到了反例（用于已接受的残余、对照组与规格要求记录的负面结果）；
#   cannot  ProVerif 既证不出也找不到反例（只在确有记录的情形下使用，目前没有）。
# 每条 query 单独起一个 ProVerif 进程：其余 query 从拼好的模型里删去，声明、restriction 与进程原样保留。
# 结论取该进程输出里第一条以 "RESULT " 开头的行（以 "RESULT (" 开头的补充说明不算）。
# query 的切分依赖「行尾为 `.`」：query 内部不得出现以 `.` 结尾的注释行。
# 退出码：全部相符为 0；有任何一条不符、超时、超预算、内存不足、出错或标注条数与 query 条数对不上、EXPECT 不紧邻 query，为 1；缺少 proverif 为 2。
set -u

list_mode=0
if [ "${1:-}" = "--list" ]; then
  list_mode=1
  shift
  # 标准输出只留给 JSON：其余输出（含 ::error::）改走标准错误。
  exec 3>&1 1>&2
fi

here="$(cd "$(dirname "$0")" && pwd)"
export PROVERIF="${PROVERIF:-proverif}"
export FORMAL_TIMEOUT="${FORMAL_TIMEOUT:-900}"
case "$FORMAL_TIMEOUT" in ""|*[!0-9]*) echo "error: FORMAL_TIMEOUT 必须是非负整数（秒）" >&2; exit 2 ;; esac
FORMAL_TIMEOUT=$(( 10#$FORMAL_TIMEOUT ))
export FORMAL_TIMEOUT
FORMAL_DEADLINE="${FORMAL_DEADLINE:-0}"
case "$FORMAL_DEADLINE" in ""|*[!0-9]*) echo "error: FORMAL_DEADLINE 必须是非负整数（秒）" >&2; exit 2 ;; esac
FORMAL_DEADLINE=$(( 10#$FORMAL_DEADLINE ))
export FORMAL_MEM_KB="${FORMAL_MEM_KB:-4194304}"

if [ "$list_mode" -eq 0 ] && ! command -v "$PROVERIF" >/dev/null 2>&1; then
  echo "error: 找不到 proverif（PROVERIF=$PROVERIF）。先运行 formal/mesh-native/install-proverif.sh，见 README.md。" >&2
  exit 2
fi

cpus="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
mem_total_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)"
jobs_by_mem=$(( mem_total_kb > 0 ? mem_total_kb * 3 / 4 / FORMAL_MEM_KB : cpus ))
[ "$jobs_by_mem" -lt 1 ] && jobs_by_mem=1
jobs="${FORMAL_JOBS:-$(( cpus < jobs_by_mem ? cpus : jobs_by_mem ))}"
[ "$jobs" -lt 1 ] && jobs=1

build="$here/build"
rm -rf "$build"
mkdir -p "$build"

# ---- 选模型 ----
names=()
if [ "$#" -gt 0 ]; then
  names=("$@")
elif [ -n "${FORMAL_MODELS:-}" ]; then
  # shellcheck disable=SC2206
  names=($FORMAL_MODELS)
else
  for f in "$here"/models/*.pv; do names+=("$(basename "$f" .pv)"); done
fi

# ---- 第一步：拼模型，按 query 拆成 build/<模型>/q<序号>.pv ----
tasks="$build/tasks.txt"
: > "$tasks"
fail=0
for name in "${names[@]}"; do
  name="${name%.pv}"
  model="$here/models/$name.pv"
  if [ ! -f "$model" ]; then
    echo "::error::没有这个模型：$name"
    fail=1
    continue
  fi
  dir="$build/$name"
  mkdir -p "$dir"
  cat "$here/lib/prims.pvl" "$here/lib/handshake.pvl" "$model" > "$dir/all.pv"
  sed -n 's/^(\* EXPECT: \(true\|false\|cannot\) \*)[[:space:]]*$/\1/p' "$model" > "$dir/expect"
  # 每条 query 的紧邻上一行（跳过空行）必须是 EXPECT 标注；标注写在别处会被静默错配，所以在这里直接拒绝
  adj="$(awk '
    /^[ \t]*$/ { next }
    /^query / { if (prev !~ /^\(\* EXPECT: (true|false|cannot) \*\)[ \t]*$/) { printf "%s ", NR; bad = 1 } }
    { prev = $0 }
    END { exit bad ? 1 : 0 }
  ' "$model")" || {
    echo "::error::$name: 第 $adj 行的 query 的上一行不是 EXPECT 标注"
    rm -f "$dir/expect"
    fail=1
    continue
  }
  nq="$(grep -c '^query ' "$model")"
  ne="$(wc -l < "$dir/expect" | tr -d ' ')"
  if [ "$nq" -ne "$ne" ] || [ "$(grep -c 'EXPECT:' "$model")" -ne "$ne" ]; then
    echo "::error::$name: $nq 条 query，$ne 条格式正确的 EXPECT 标注，数目对不上"
    fail=1
    continue
  fi
  for (( q = 1; q <= nq; q++ )); do
    if [ -n "${FORMAL_QUERIES:-}" ]; then case " $FORMAL_QUERIES " in *" $q "*) ;; *) continue ;; esac; fi
    # 保留除 query 以外的全部内容，以及第 q 条 query（query 声明从行首的 "query " 起，到第一个以 "." 结尾的行止）。
    awk -v keep="$q" '
      /^query / { n++; inq = 1 }
      { if (!inq || n == keep) print }
      inq && /\.[ \t]*$/ { inq = 0 }
    ' "$dir/all.pv" > "$dir/q$q.pv"
    awk -v want="$q" '
      /^query / { n++; inq = (n == want) }
      inq { print }
      inq && /\.[ \t]*$/ { exit }
    ' "$dir/all.pv" | tr -s ' \n' ' ' > "$dir/q$q.txt"
    echo "$dir/q$q" >> "$tasks"
  done
done

if [ "$list_mode" -eq 1 ]; then
  [ "$fail" -eq 0 ] || exit 1
  # tasks 里每行是 build/<模型>/q<序号>，期望值在 build/<模型>/expect 的第 <序号> 行。
  first=1
  printf '[' >&3
  while IFS= read -r base; do
    [ -n "$base" ] || continue
    q="${base##*/q}"
    m="$(basename "$(dirname "$base")")"
    want="$(sed -n "${q}p" "$(dirname "$base")/expect")"
    [ "$first" -eq 1 ] || printf ',' >&3
    first=0
    printf '{"model":"%s","query":%s,"expect":"%s"}' "$m" "$q" "$want" >&3
  done < "$tasks"
  printf ']\n' >&3
  exit 0
fi

# ---- 第二步：并行运行 ----
run_one() {
  local base="$1" start rc limit left
  start="$(date +%s)"
  limit="$FORMAL_TIMEOUT"
  if [ "${FORMAL_DEADLINE_AT:-0}" -gt 0 ]; then
    left=$(( FORMAL_DEADLINE_AT - start ))
    if [ "$left" -le 0 ]; then
      echo "125 0" > "$base.rc"   # 总预算用完，不再运行
      return 0
    fi
    [ "$left" -lt "$limit" ] && limit="$left"
  fi
  # ulimit 放在子 shell 里：模型发散时只有该 ProVerif 进程被杀，不拖垮 runner。
  # /usr/bin/time（若有）记下最大常驻内存到 $base.mem，供调内存上限时参考。
  local timer=()
  if [ -x /usr/bin/time ]; then timer=(/usr/bin/time -f '%M' -o "$base.mem"); fi
  ( ulimit -v "$FORMAL_MEM_KB" 2>/dev/null; exec "${timer[@]}" timeout "$limit" "$PROVERIF" "$base.pv" ) > "$base.log" 2>&1
  rc=$?
  echo "$rc $(( $(date +%s) - start ))" > "$base.rc"
}
export -f run_one

echo "机器：$cpus 个 CPU，物理内存 $(( mem_total_kb / 1024 )) MiB；ProVerif：$("$PROVERIF" -help 2>&1 | head -n 1)"
if [ "$FORMAL_DEADLINE" -gt 0 ]; then
  FORMAL_DEADLINE_AT=$(( $(date +%s) + FORMAL_DEADLINE ))
else
  FORMAL_DEADLINE_AT=0
fi
export FORMAL_DEADLINE_AT
echo "共 $(wc -l < "$tasks" | tr -d ' ') 条 query，$jobs 个进程并行，单条上限 ${FORMAL_TIMEOUT}s / $(( FORMAL_MEM_KB / 1024 )) MiB，总预算 $([ "$FORMAL_DEADLINE" -gt 0 ] && echo "${FORMAL_DEADLINE}s" || echo 不限)"
xargs -P "$jobs" -I{} bash -c 'run_one "$1"' _ {} < "$tasks"

# ---- 第三步：比对 ----
summary="$build/summary.md"
results="$build/results.tsv"
: > "$results"
{
  echo "| 模型 | 条数 | 结果 | CPU 用时 |"
  echo "| --- | --- | --- | --- |"
} > "$summary"
total=0
for name in "${names[@]}"; do
  name="${name%.pv}"
  dir="$build/$name"
  [ -f "$dir/expect" ] || continue
  mapfile -t expect < "$dir/expect"
  [ "${#expect[@]}" -eq "$(grep -c '^query ' "$here/models/$name.pv")" ] || continue
  bad=0
  secs_all=0
  lines=()
  for (( i = 0; i < ${#expect[@]}; i++ )); do
    if [ -n "${FORMAL_QUERIES:-}" ]; then case " $FORMAL_QUERIES " in *" $(( i + 1 )) "*) ;; *) continue ;; esac; fi
    base="$dir/q$(( i + 1 ))"
    rc=1; secs=0
    [ -f "$base.rc" ] && read -r rc secs < "$base.rc"
    secs_all=$(( secs_all + secs ))
    line="$(grep '^RESULT ' "$base.log" 2>/dev/null | grep -v '^RESULT (' | head -n 1)"
    case "$line" in
      *" is true.") got="true" ;;
      *" is false.") got="false" ;;
      *"cannot be proved"*) got="cannot" ;;
      "")
        if grep -qiE 'Out_of_memory|out of memory|Stack overflow|Cannot allocate memory' "$base.log" 2>/dev/null; then
          got="内存"
        else
          case "$rc" in 124) got="超时" ;; 125) got="预算" ;; 134|137|139) got="内存" ;; *) got="出错" ;; esac
        fi ;;
      *) got="未知" ;;
    esac
    want="${expect[$i]}"
    if [ "$want" = "$got" ]; then mark="ok  "; else mark="FAIL"; bad=1; fi
    rss=""; rss_mib=""
    if [ -s "$base.mem" ]; then
      rss_mib="$(( $(tail -n 1 "$base.mem") / 1024 ))"
      rss=" ${rss_mib}MiB"
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$(( i + 1 ))" "$want" "$got" "$secs" "$rss_mib" >> "$results"
    lines+=("$(printf '  %s #%-2d 期望 %-6s 得到 %-6s %5ss%s  %s' "$mark" "$(( i + 1 ))" "$want" "$got" "$secs" "$rss" "$(cut -c1-110 "$base.txt")")")
    if [ "$mark" = "FAIL" ]; then
      lines+=("       ---- $base.log 末尾 ----")
      while IFS= read -r l; do lines+=("       ${l:0:300}"); done < <(grep -v 'rules inserted' "$base.log" 2>/dev/null | tail -n 15)
    elif [ "${FORMAL_VERBOSE:-0}" = "1" ]; then
      lines+=("       ---- $base.log ----")
      while IFS= read -r l; do lines+=("       $l"); done < "$base.log"
    fi
  done
  echo "== $name（${#expect[@]} 条，CPU ${secs_all}s）"
  printf '%s\n' "${lines[@]}"
  total=$(( total + ${#expect[@]} ))
  if [ "$bad" -ne 0 ]; then
    fail=1
    echo "::error::$name: 结论与标注不符"
    status="**不符**"
  else
    status="相符"
  fi
  echo "| $name | ${#expect[@]} | $status | ${secs_all}s |" >> "$summary"
done

echo
echo "共 ${#names[@]} 个模型、$total 条 query：$([ "$fail" -eq 0 ] && echo 全部与标注相符 || echo 有不符)"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### ProVerif（组网原生协议握手）"
    echo
    cat "$summary"
  } >> "$GITHUB_STEP_SUMMARY"
fi
exit "$fail"
