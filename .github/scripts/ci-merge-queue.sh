#!/usr/bin/env bash
# Merge queue helper for ci.yml (AGENT.md「合并队列」). Writes to GITHUB_OUTPUT and FAILS
# CLOSED: any API failure, malformed answer or missing evidence yields the behaviour that
# runs everything. macOS is not involved: it never runs in the merge queue.
#
#   ci-merge-queue.sh verified
#     verified_run_id=<id>  only for a push to main whose exact commit already has
#                       a completed, successful merge_group CI run whose
#                       "CI summary" job succeeded. Empty otherwise.
#     verified_tests=true   only when the same attempt also passed every
#                       Linux/Windows test the push would otherwise repeat.
#
# Environment: GITHUB_OUTPUT, GH_TOKEN, REPOSITORY, EVENT_NAME, REF_TYPE, REF_NAME, SHA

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
    echo "usage: $0 verified" >&2
    exit 2
    ;;
esac
