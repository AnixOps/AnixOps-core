#!/usr/bin/env bash

set -euo pipefail
test -f docs/architecture/release-ci-success-source-contract.md
test -f docs/architecture/release-ci-gate-execution-validation-contract.md

# The CI run may come from main or from this version's maintenance branch
# release/MAJOR.MINOR (docs/release-strategy.md「维护分支」); no other branch counts.
# A commit that reached main through the merge queue also counts by its merge_group
# run (branch gh-readonly-queue/main/...), which ran every job before the merge; the
# push run of main may then have skipped the jobs the queue already ran.
[[ "${RELEASE_VERSION}" =~ ^v([0-9]+)\.([0-9]+)\. ]]
maintenance_branch="release/${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"

runs_json="$(gh api --method GET "repos/${RELEASE_REPOSITORY}/actions/workflows/ci.yml/runs" \
  -f status=completed \
  -f head_sha="${RELEASE_SHA}" \
  -f per_page=50)"
run_total="$(jq -r '.total_count // 0' <<< "${runs_json}")"
run_count="$(jq -r '.workflow_runs | length' <<< "${runs_json}")"
if [ "${run_total}" -gt "${run_count}" ]; then
  echo "::error::CI workflow runs query returned paginated results."
  exit 1
fi

ci_run_json="$(jq -c --arg sha "${RELEASE_SHA}" --arg repo "${RELEASE_REPOSITORY}" --arg maintenance "${maintenance_branch}" '
  [
    .workflow_runs[]
    | select(.name == "CI")
    | select(.path == ".github/workflows/ci.yml")
    | select(
        ((.head_branch == "main" or .head_branch == $maintenance) and (.event == "push" or .event == "workflow_dispatch"))
        or (.event == "merge_group" and (.head_branch | startswith("gh-readonly-queue/main/")))
      )
    | select(.head_sha == $sha)
    | select(.status == "completed")
    | select(.conclusion == "success")
    | select(.repository.full_name == $repo)
  ]
  | sort_by(.created_at, .run_attempt)
  | last // empty
' <<< "${runs_json}")"
if [ -z "${ci_run_json}" ]; then
  echo "::error::No successful completed CI run on main, its merge queue or ${maintenance_branch} was found for ${RELEASE_REPOSITORY}@${RELEASE_SHA}."
  exit 1
fi

ci_run_id="$(jq -r '.id' <<< "${ci_run_json}")"
ci_run_attempt="$(jq -r '.run_attempt' <<< "${ci_run_json}")"
ci_run_url="$(jq -r '.html_url' <<< "${ci_run_json}")"
ci_run_status="$(jq -r '.status' <<< "${ci_run_json}")"
ci_run_conclusion="$(jq -r '.conclusion' <<< "${ci_run_json}")"
ci_head_sha="$(jq -r '.head_sha' <<< "${ci_run_json}")"
ci_head_branch="$(jq -r '.head_branch' <<< "${ci_run_json}")"
ci_event="$(jq -r '.event' <<< "${ci_run_json}")"
ci_repository="$(jq -r '.repository.full_name' <<< "${ci_run_json}")"

jobs_json="$(gh api --method GET "repos/${RELEASE_REPOSITORY}/actions/runs/${ci_run_id}/jobs" \
  -f filter=latest \
  -f per_page=100)"
job_total="$(jq -r '.total_count // 0' <<< "${jobs_json}")"
job_count="$(jq -r '.jobs | length' <<< "${jobs_json}")"
if [ "${job_total}" -gt "${job_count}" ]; then
  echo "::error::CI workflow jobs query returned paginated results."
  exit 1
fi
if ! jq -e '[.jobs[] | select(.name == "CI summary") | select(.status == "completed") | select(.conclusion == "success")] | length > 0' <<< "${jobs_json}" >/dev/null; then
  echo "::error::Selected CI run does not contain a successful CI summary job."
  exit 1
fi

ci_checked_at="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
{
  echo "ci_workflow_name=CI"
  echo "ci_workflow_file=.github/workflows/ci.yml"
  echo "ci_run_id=${ci_run_id}"
  echo "ci_run_attempt=${ci_run_attempt}"
  echo "ci_run_url=${ci_run_url}"
  echo "ci_run_status=${ci_run_status}"
  echo "ci_run_conclusion=${ci_run_conclusion}"
  echo "ci_head_sha=${ci_head_sha}"
  echo "ci_head_branch=${ci_head_branch}"
  echo "ci_event=${ci_event}"
  echo "ci_repository=${ci_repository}"
  echo "ci_checked_at=${ci_checked_at}"
} >> "${GITHUB_OUTPUT}"

{
  echo "### Release CI Gate"
  echo
  echo "| Item | Value |"
  echo "| --- | --- |"
  echo "| CI run | ${ci_run_id} |"
  echo "| CI URL | ${ci_run_url} |"
  echo "| CI branch | ${ci_head_branch} |"
  echo "| CI commit | ${ci_head_sha} |"
  echo "| CI conclusion | ${ci_run_conclusion} |"
  echo "| CI summary job | success |"
} >> "${GITHUB_STEP_SUMMARY}"
