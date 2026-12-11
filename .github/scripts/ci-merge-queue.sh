#!/usr/bin/env bash
# Merge queue helpers for ci.yml (AGENT.md「合并队列」). Both modes write one
# output line to GITHUB_OUTPUT and FAIL CLOSED: any API failure, malformed
# answer or missing evidence yields the behaviour that runs everything.
#
#   ci-merge-queue.sh defer
#     macos_defer=true  only for a pull request while the main ruleset has a
#                       merge_queue rule and the PR has no ci:apple label, and the PR
#                       targets main or a stacked PR's working branch: a base that
#                       is not release/*, has no ruleset rules and no branch
#                       protection, so its commits reach main only through the queue.
#   ci-merge-queue.sh verified
#     verified_run_id=<id>  only for a push to main whose exact commit already has
#                       a completed, successful merge_group CI run whose
#                       "CI summary" job succeeded. Empty otherwise.
#
# Environment: GITHUB_OUTPUT, GH_TOKEN, REPOSITORY, EVENT_NAME, and per mode
#   defer:    BASE_REF, PR_NUMBER, PR_LABELS (JSON array of names from the event)
#   verified: REF_TYPE, REF_NAME, SHA

set -euo pipefail

: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"
mode="${1:-}"
event_name="${EVENT_NAME:-}"
repository="${REPOSITORY:-}"

emit() {
  echo "$1" >> "${GITHUB_OUTPUT}"
  echo "$1"
}

case "${mode}" in
  defer)
    result=false
    base="${BASE_REF:-}"
    base_queued=false
    if [[ "${event_name}" == pull_request && -n "${repository}" && -n "${base}" &&
          "${PR_NUMBER:-}" =~ ^[0-9]+$ ]]; then
      if [[ "${base}" == main ]]; then
        base_queued=true
      elif [[ "${base}" != release/* ]] &&
           base_rules="$(gh api --method GET "repos/${repository}/rules/branches/${base}" 2>/dev/null)" &&
           jq -e 'type == "array" and length == 0' <<< "${base_rules}" > /dev/null 2>&1 &&
           base_json="$(gh api --method GET "repos/${repository}/branches/${base}" 2>/dev/null)" &&
           jq -e --arg base "${base}" '.name == $base and .protected == false' <<< "${base_json}" > /dev/null 2>&1; then
        # A stacked pull request whose base is another PR's unprotected working branch.
        # main's ruleset still lets its commits in only through the merge queue, which
        # runs macOS; release/* and protected bases are excluded above. The name check
        # makes sure the answer is about this branch (a '#' or a rename redirect could
        # otherwise make the API answer for another one).
        echo "Base ${base} is an unprotected working branch: treated like a pull request into main."
        base_queued=true
      else
        echo "Base ${base} is protected, a release branch or could not be checked: macOS jobs run on this pull request."
      fi
    fi
    if [[ "${base_queued}" == true ]]; then
      rules=""
      pr_json=""
      if rules="$(gh api --method GET "repos/${repository}/rules/branches/main" 2>/dev/null)" &&
         jq -e 'type == "array" and any(.[]; .type == "merge_queue")' <<< "${rules}" > /dev/null 2>&1 &&
         pr_json="$(gh api --method GET "repos/${repository}/pulls/${PR_NUMBER}" 2>/dev/null)" &&
         jq -e '(.labels | type) == "array"' <<< "${pr_json}" > /dev/null 2>&1; then
        # The live label list wins over the event payload, so adding ci:apple and
        # re-running the workflow is enough; either one carrying the label runs macOS.
        if jq -e 'any(.labels[]; .name == "ci:apple")' <<< "${pr_json}" > /dev/null 2>&1 ||
           jq -e 'type == "array" and any(.[]; . == "ci:apple")' <<< "${PR_LABELS:-[]}" > /dev/null 2>&1; then
          echo "Label ci:apple is set: macOS jobs run on this pull request."
        else
          result=true
        fi
      else
        echo "No merge queue rule confirmed (or API failure): macOS jobs run on this pull request."
      fi
    fi
    emit "macos_defer=${result}"
    ;;
  verified)
    run_id=""
    if [[ "${event_name}" == push && "${REF_TYPE:-}" == branch && "${REF_NAME:-}" == main &&
          -n "${repository}" && "${SHA:-}" =~ ^[0-9a-f]{40}$ ]]; then
      if runs_json="$(gh api --method GET "repos/${repository}/actions/workflows/ci.yml/runs" \
          -f event=merge_group -f status=completed -f head_sha="${SHA}" -f per_page=50 2>/dev/null)"; then
        candidates="$(jq -r --arg sha "${SHA}" '
          [ .workflow_runs[]?
            | select(.name == "CI" and .path == ".github/workflows/ci.yml")
            | select(.event == "merge_group" and .head_sha == $sha)
            | select(.head_branch | startswith("gh-readonly-queue/main/"))
            | select(.status == "completed" and .conclusion == "success") ]
          | sort_by(.created_at, .run_attempt) | reverse | .[].id' <<< "${runs_json}" 2>/dev/null || true)"
        for candidate in ${candidates}; do
          if jobs_json="$(gh api --method GET "repos/${repository}/actions/runs/${candidate}/jobs" \
              -f filter=latest -f per_page=100 2>/dev/null)" &&
             [[ "$(jq -r '.total_count // 0' <<< "${jobs_json}")" -le "$(jq -r '.jobs | length' <<< "${jobs_json}")" ]] &&
             jq -e '[.jobs[] | select(.name == "CI summary" and .status == "completed" and .conclusion == "success")] | length > 0' \
               <<< "${jobs_json}" > /dev/null 2>&1; then
            run_id="${candidate}"
            break
          fi
        done
      fi
    fi
    emit "verified_run_id=${run_id}"
    ;;
  *)
    echo "usage: $0 defer|verified" >&2
    exit 2
    ;;
esac
