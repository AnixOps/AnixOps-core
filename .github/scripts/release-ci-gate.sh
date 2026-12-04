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

exact_mesh=false
if [[ "${1:-}" == --exact-mesh ]]; then
  exact_mesh=true
fi

# Only Release tag opts in. The packaging gate continues accepting the historical sources.
if [[ "${exact_mesh}" == true ]]; then
  runs_json="$(gh api --method GET --paginate --slurp \
    "repos/${RELEASE_REPOSITORY}/actions/workflows/ci.yml/runs" \
    -f status=completed -f head_sha="${RELEASE_SHA}" -f branch="${maintenance_branch}" -f per_page=100 |
    jq -ce '
      [.[].workflow_runs[]] as $runs
      | if length == 0 or .[0].total_count != ($runs | length)
        then error("incomplete CI workflow runs response")
        else {total_count: ($runs | length), workflow_runs: $runs} end')"
else
  runs_json="$(gh api --method GET "repos/${RELEASE_REPOSITORY}/actions/workflows/ci.yml/runs" \
    -f status=completed \
    -f head_sha="${RELEASE_SHA}" \
    -f per_page=50)"
fi
run_total="$(jq -r '.total_count // 0' <<< "${runs_json}")"
run_count="$(jq -r '.workflow_runs | length' <<< "${runs_json}")"
if [ "${run_total}" -gt "${run_count}" ]; then
  echo "::error::CI workflow runs query returned paginated results."
  exit 1
fi

matching_runs="$(jq -c --arg sha "${RELEASE_SHA}" --arg repo "${RELEASE_REPOSITORY}" \
  --arg maintenance "${maintenance_branch}" --argjson exact "${exact_mesh}" '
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
    | select(($exact | not)
        or (.head_branch == $maintenance and .head_repository.full_name == $repo
          and (.event == "push" or .event == "workflow_dispatch")))
  ]
  | if $exact then sort_by(.created_at, .id, .run_attempt)
    else sort_by(.created_at, .run_attempt) end
' <<< "${runs_json}")"

select_exact_mesh_ci() {
  local run id attempt mesh_steps
  case "${maintenance_branch}" in
    release/0.4)
      mesh_steps='["Build static anixops-mesh", "Rehearse Core 0.4 mesh upgrade and rollback", "Upload upgrade and rollback evidence"]'
      ;;
    release/0.5)
      mesh_steps='["Build static anixops-mesh", "Verify the published Core 0.4.0 mesh baseline", "Verify Core 0.5 mesh upgrade and rollback", "Upload Core 0.5 upgrade and rollback evidence"]'
      ;;
    *)
      echo "::error::Exact mesh CI selection requires release/0.4 or release/0.5."
      return 1
      ;;
  esac
  while IFS= read -r run; do
    id="$(jq -er '.id | select(type == "number" and . > 0 and floor == .)' <<< "${run}")" || return 1
    attempt="$(jq -er '.run_attempt | select(type == "number" and . > 0 and floor == .)' <<< "${run}")" || return 1
    if ! jobs_json="$(gh api --method GET --paginate --slurp \
      "repos/${RELEASE_REPOSITORY}/actions/runs/${id}/attempts/${attempt}/jobs" -f per_page=100 |
      jq -ce '
        [.[].jobs[]] as $jobs
        | if length == 0 or .[0].total_count != ($jobs | length)
          then error("incomplete CI workflow job response")
          else {total_count: ($jobs | length), jobs: $jobs} end')"; then
      return 1
    fi
    if jq -e --argjson id "${id}" --argjson attempt "${attempt}" \
      --arg sha "${RELEASE_SHA}" --argjson mesh_steps "${mesh_steps}" '
      def passed($items; $name):
        [$items[] | select(.name == $name)] as $named
        | ($named | length) == 1 and $named[0].status == "completed"
          and $named[0].conclusion == "success";
      def job_passed($name; $steps):
        [.jobs[] | select(.name == $name)] as $named
        | passed(.jobs; $name)
          and $named[0].run_id == $id and $named[0].run_attempt == $attempt and $named[0].head_sha == $sha
          and all($steps[]; . as $step | passed($named[0].steps; $step));
      job_passed("CI summary"; [])
      and job_passed("Rust build and test (ubuntu-latest, 30)"; ["Test"])
      and job_passed("Rust build and test (macos-26, 40)"; ["Test"])
      and job_passed("Rust build and test (windows-latest, 45)"; ["Test"])
      and job_passed("Mesh node static build"; $mesh_steps)
    ' <<< "${jobs_json}" >/dev/null; then
      ci_run_json="${run}"
      return 0
    fi
  done < <(jq -c 'reverse[]' <<< "${matching_runs}")
  echo "::error::No completed CI attempt on ${maintenance_branch} for ${RELEASE_SHA} passed Linux, macOS and Windows Rust tests, static mesh build, and the required upgrade/rollback evidence steps. Dispatch full CI on the candidate branch."
  return 1
}

if [[ "${exact_mesh}" == true ]]; then
  select_exact_mesh_ci
else
  ci_run_json="$(jq -c 'last // empty' <<< "${matching_runs}")"
fi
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

if [[ "${exact_mesh}" == false ]]; then
  jobs_json="$(gh api --method GET "repos/${RELEASE_REPOSITORY}/actions/runs/${ci_run_id}/jobs" \
    -f filter=latest \
    -f per_page=100)"
fi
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
