#!/usr/bin/env bash
# Nightly macOS report for ci.yml (AGENT.md「合并队列」: macOS 只在夜间运行（main 上的 workflow_dispatch，nightly=true）和发版验证运行).
# Run in the nightly run of ci.yml (workflow_dispatch with nightly=true on main, run name "CI nightly"), after the macOS jobs finished:
#   - a macOS job of this run failed: open (or comment on) the issue labelled `nightly-macos-failure`; it names this
#     run and the pull requests merged since the last green nightly. Rule: 当天修根因.
#   - all macOS jobs passed: comment on and close the open issue.
#   - no macOS job ran: leave the issue as it is.
# Needs GH_TOKEN, REPO, SHA, RUN_ID, RUN_URL.
set -euo pipefail

label=nightly-macos-failure
jobs_json="$(gh api --method GET "repos/${REPO}/actions/runs/${RUN_ID}/jobs" -f filter=latest -f per_page=100)"
# macOS jobs: matrix entries whose name carries macos, and the two jobs that only run on macOS.
macos='[.jobs[] | select((.name | test("macos"; "i")) or .name == "JavaScriptCore script conformance" or .name == "iOS runtime static libraries")]'
failed="$(jq -r "${macos} | map(select(.conclusion == \"failure\" or .conclusion == \"cancelled\") | .name) | join(\", \")" <<< "${jobs_json}")"
passed="$(jq -r "${macos} | map(select(.conclusion == \"success\")) | length" <<< "${jobs_json}")"

open_issue() {
  gh api --method GET "repos/${REPO}/issues" -f labels="${label}" -f state=open -f per_page=50 \
    --jq '[.[] | select(.pull_request == null)] | first | .number // empty'
}
existing="$(open_issue)"

if [[ -z "${failed}" ]]; then
  if [[ "${passed}" -gt 0 && -n "${existing}" ]]; then
    gh api --method POST "repos/${REPO}/issues/${existing}/comments" \
      -f body="夜间 macOS 任务在 ${SHA:0:7} 上全部通过：${RUN_URL}。关闭这条 issue。" > /dev/null
    gh api --method PATCH "repos/${REPO}/issues/${existing}" -f state=closed -f state_reason=completed > /dev/null
    echo "Closed issue #${existing}"
  else
    echo "No failed macOS job (passed: ${passed}); nothing to change."
  fi
  exit 0
fi

# Pull requests merged since the last green nightly (older runs and this one excluded).
last_green="$(gh api --method GET "repos/${REPO}/actions/workflows/ci.yml/runs" \
  -f branch=main -f status=success -f per_page=50 \
  --jq "[.workflow_runs[] | select(.id != ${RUN_ID} and (.event == \"schedule\" or (.event == \"workflow_dispatch\" and .display_title == \"CI nightly\")))] | first | .head_sha // empty" 2> /dev/null || true)"
if [[ -n "${last_green}" ]]; then
  commits="$(gh api --method GET "repos/${REPO}/compare/${last_green}...${SHA}" --jq '.commits[].sha' 2> /dev/null || true)"
  scope="自上一次全绿的夜间运行（${last_green:0:7}）之后"
else
  commits="$(gh api --method GET "repos/${REPO}/commits" -f sha="${SHA}" -f per_page=10 --jq '.[].sha' 2> /dev/null || true)"
  scope="没有找到更早的全绿夜间运行，列出最近 10 个提交"
fi
suspects=""
seen=" "
for commit in ${commits:-${SHA}}; do
  numbers="$(gh api "repos/${REPO}/commits/${commit}/pulls" --jq '.[].number' 2> /dev/null || true)"
  if [[ -z "${numbers}" ]]; then
    suspects+="- 提交 ${commit:0:7}（没有对应的 PR）"$'\n'
    continue
  fi
  for number in ${numbers}; do
    [[ "${seen}" == *" ${number} "* ]] && continue
    seen+="${number} "
    title="$(gh api "repos/${REPO}/pulls/${number}" --jq '.title' 2> /dev/null || true)"
    suspects+="- #${number} ${title}"$'\n'
  done
done

body="夜间 macOS 任务失败：${failed}

- 提交：${SHA}
- 运行：${RUN_URL}
- 嫌疑 PR（${scope}合入的）：
${suspects:-- 未能确定}
规则：**当天修根因**。macOS 不在 PR 和合并队列里运行，所以这里是唯一的发现点；不要重跑掩盖，也不要放宽断言、容差或超时。下一次夜间 macOS 全绿时会自动在此评论并关闭这条 issue。发版需要一个完整的手动运行（不是夜间运行）里 macOS 全绿。"

gh api --method POST "repos/${REPO}/labels" -f name="${label}" -f color=B60205 \
  -f description="夜间 macOS 任务失败；当天修根因" > /dev/null 2>&1 || true
if [[ -n "${existing}" ]]; then
  gh api --method POST "repos/${REPO}/issues/${existing}/comments" -f body="${body}" > /dev/null
  echo "Commented on issue #${existing}"
else
  gh api --method POST "repos/${REPO}/issues" -f title="${label}: ${SHA:0:7} 上 macOS 任务失败" \
    -f body="${body}" -f "labels[]=${label}" --jq '"Opened issue #\(.number)"'
fi
