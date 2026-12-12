#!/usr/bin/env bash
# Merge queue helpers for ci.yml (AGENT.md「合并队列」). Both modes write to
# GITHUB_OUTPUT and FAIL CLOSED: any API failure, malformed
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
#     verified_tests=true   only when the same attempt also passed every
#                       Linux/Windows test the push would otherwise repeat.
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
          -n "${repository}" && "${SHA:-}" =~ ^[0-9a-f]{40}$ ]] &&
       runs_json="$(gh api --method GET "repos/${repository}/actions/workflows/ci.yml/runs" \
          -f event=merge_group -f head_sha="${SHA}" -f per_page=50 2>/dev/null)" &&
       candidate="$(jq -er --arg sha "${SHA}" --arg repo "${repository}" '
          select(.total_count == (.workflow_runs | length))
          | [.workflow_runs[]
            | select(.name == "CI" and .path == ".github/workflows/ci.yml")
            | select(.repository.full_name == $repo and .head_repository.full_name == $repo)
            | select(.event == "merge_group" and .head_sha == $sha)
            | select(.head_branch | startswith("gh-readonly-queue/main/"))]
          | max_by(.id) | select(.status == "completed" and .conclusion == "success")
          | [.id, .run_attempt] | @tsv' <<< "${runs_json}" 2>/dev/null)" &&
       [[ "${candidate}" =~ ^[1-9][0-9]*[[:space:]][1-9][0-9]*$ ]]; then
      read -r id attempt <<< "${candidate}"
      if jobs_json="$(gh api --method GET "repos/${repository}/actions/runs/${id}/attempts/${attempt}/jobs" \
          -f per_page=100 2>/dev/null)" &&
         jq -e --argjson id "${id}" --argjson attempt "${attempt}" --arg sha "${SHA}" '
           .total_count == (.jobs | length)
           and all(.jobs[]; .run_id == $id and .run_attempt == $attempt and .head_sha == $sha)
           and ([.jobs[] | select(.name == "CI summary")] as $summary
                | ($summary | length) == 1 and $summary[0].status == "completed"
                  and $summary[0].conclusion == "success")
         ' <<< "${jobs_json}" >/dev/null 2>&1; then
        run_id="${id}"
        # A queue group may have a narrower diff than the push. Never infer
        # Linux/Windows coverage from the summary or a matrix result alone.
        if jq -e '
          def passed($items; $name):
            [$items[] | select(.name == $name)] as $matches
            | ($matches | length) == 1 and $matches[0].status == "completed"
              and $matches[0].conclusion == "success";
          def checked($jobs; $name; $steps):
            [$jobs[] | select(.name == $name)] as $job
            | passed($jobs; $name)
              and all($steps[]; . as $step | passed($job[0].steps; $step));
          .jobs as $jobs
          | all(["scripts", "mitm", "proxies"][]; . as $shard |
            checked($jobs; "Protocol feature matrix (\($shard))"; ["Lint and test each protocol feature alone"]))
          and checked($jobs; "Mesh external bridge (nftables)";
            ["Install nftables", "Build the bridge driver", "Bridge in network namespaces", "Host directory tests as root"])
          and checked($jobs; "Mesh node static build";
            ["Build static anixops-mesh", "Device identity switch (root, system user)",
             "Device address conflict and reassignment (namespaces)", "Node installer (Linux, systemd)"])
          and checked($jobs; "Mesh node desktop build (x86_64-pc-windows-msvc)";
            ["Build anixops-mesh", "Fetch Wintun", "Device service smoke certificates (Windows)",
             "Device service smoke test (Windows)", "Node installer certificates (Windows)",
             "Node installer test (Windows)"])
        ' <<< "${jobs_json}" >/dev/null 2>&1; then
          emit "verified_tests=true"
        fi
      fi
    fi
    emit "verified_run_id=${run_id}"
    ;;
  *)
    echo "usage: $0 defer|verified" >&2
    exit 2
    ;;
esac
