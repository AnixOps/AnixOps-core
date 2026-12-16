#!/usr/bin/env bash
# Exercise the Release tag CI picker with offline GitHub API responses.
set -euo pipefail

fixture="$(mktemp -d)"
trap 'rm -rf -- "${fixture}"' EXIT
export fixture
export RELEASE_REPOSITORY=fixture/project
export RELEASE_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
export RELEASE_VERSION=v0.4.0-rc.2
export GITHUB_OUTPUT="${fixture}/output" GITHUB_STEP_SUMMARY="${fixture}/summary"

gh() {
  local arg
  for arg in "$@"; do
    case "${arg}" in
      repos/fixture/project/actions/workflows/ci.yml/runs)
        if [[ " $* " == *" --slurp "* ]]; then
          cat "${fixture}/runs.json"
        else
          jq '.[0]' "${fixture}/runs.json"
        fi
        return
        ;;
      repos/fixture/project/actions/runs/*/attempts/*/jobs)
        local rest="${arg#repos/fixture/project/actions/runs/}"
        local run="${rest%%/*}"
        rest="${rest#*/attempts/}"
        cat "${fixture}/jobs-${run}-${rest%%/*}.json"
        return
        ;;
      repos/fixture/project/actions/runs/*/jobs)
        jq '.[0]' "${fixture}/jobs-3-1.json"
        return
        ;;
    esac
  done
  return 1
}
export -f gh

run_metadata() {
  jq -cn --argjson id "$1" --arg branch "$2" --arg event "$3" --argjson attempt "$4" \
    --arg sha "${RELEASE_SHA}" --arg repo "${RELEASE_REPOSITORY}" '
    {id: $id, run_attempt: $attempt, name: "CI", path: ".github/workflows/ci.yml",
     head_branch: $branch, head_sha: $sha, event: $event, status: "completed",
     conclusion: "success", repository: {full_name: $repo}, head_repository: {full_name: $repo},
     html_url: "https://example.invalid/run", created_at: ("2026-12-01T00:00:0" + ($id | tostring) + "Z")}'
}

write_runs() {
  jq -sn '[{total_count: ($ARGS.positional | length),
             workflow_runs: ($ARGS.positional | map(fromjson))}]' --args "$@" > "${fixture}/runs.json"
}

write_jobs() {
  local id="$1" attempt="$2"
  shift 2
  jq -sn --argjson id "${id}" --argjson attempt "${attempt}" --arg sha "${RELEASE_SHA}" '
    def passed($name): {name: $name, status: "completed", conclusion: "success"};
    def job($name; $steps): passed($name) + {run_id: $id, run_attempt: $attempt, head_sha: $sha,
                                          steps: [$steps[] | passed(.)]};
    (if ($ARGS.positional | length) == 0 then [job("CI summary"; [])]
     else [job("CI summary"; []),
           job("Rust build and test (ubuntu-latest, 30)"; ["Test"]),
           job("Rust build and test (macos-26, 40)"; ["Test"]),
           job("Rust build and test (windows-latest, 45)"; ["Test"]),
           job("Mesh node static build"; $ARGS.positional)] end) as $jobs
    | [{total_count: ($jobs | length), jobs: $jobs}]
  ' --args "$@" > "${fixture}/jobs-${id}-${attempt}.json"
}

fail() {
  echo "::error::exact release CI contract: $*" >&2
  exit 1
}

expect_pass() {
  local id="$1"
  shift
  : > "${GITHUB_OUTPUT}"
  bash .github/scripts/release-ci-gate.sh "$@"
  grep -Fxq "ci_run_id=${id}" "${GITHUB_OUTPUT}" || fail "expected CI run ${id}"
}

expect_rejection() {
  local reason="$1" output
  if output="$(bash .github/scripts/release-ci-gate.sh --exact-mesh 2>&1)"; then
    fail "accepted ${reason}"
  fi
  [[ "${output}" == *"No completed CI attempt"* ]] || fail "unexpected rejection for ${reason}: ${output}"
}

expect_gate_rejection() {
  local reason="$1" output
  if output="$(bash .github/scripts/release-ci-gate.sh 2>&1)"; then
    fail "accepted ${reason}"
  fi
  [[ "${output}" == *"No completed CI attempt"* ]] || fail "unexpected rejection for ${reason}: ${output}"
}

mesh04=("Build static anixops-mesh" "Rehearse Core 0.4 mesh upgrade and rollback" "Upload upgrade and rollback evidence")
mesh05=("Build static anixops-mesh" "Verify the published Core 0.4.0 mesh baseline"
        "Verify Core 0.5 mesh upgrade and rollback" "Upload Core 0.5 upgrade and rollback evidence")

docs="$(run_metadata 3 release/0.4 push 1)"
write_jobs 3 1
write_runs "${docs}"
expect_rejection 'docs-only CI summary'
# A summary without macOS Rust tests is no release evidence, exact mesh or not.
expect_gate_rejection 'docs-only CI summary without macOS'

# Only a manual run on main or a run on the maintenance branch with macOS green counts;
# merge queue and push to main never have macOS, and the nightly run (a dispatch named "CI nightly")
# skips Extended checks, so none of them is accepted.
write_jobs 4 1 "${mesh04[@]}"
for kind in "main push" "main merge_group" "main schedule" "main nightly"; do
  case "${kind}" in
    "main push") write_runs "$(run_metadata 4 main push 1)" ;;
    "main merge_group") write_runs "$(run_metadata 4 gh-readonly-queue/main/pr-7-abc merge_group 1)" ;;
    "main schedule") write_runs "$(run_metadata 4 main schedule 1)" ;;
    "main nightly") write_runs "$(run_metadata 4 main workflow_dispatch 1 | jq -c '. + {display_title: "CI nightly"}')" ;;
  esac
  expect_gate_rejection "${kind} run"
done
write_runs "$(run_metadata 4 release/0.4 push 1)"
expect_pass 4
write_runs "$(run_metadata 4 main workflow_dispatch 1)"
expect_pass 4
write_runs "$(run_metadata 4 release/0.4 workflow_dispatch 1)"
expect_pass 4
jq '.[0].jobs[] |= (if .name | contains("macos") then .steps[0].conclusion = "skipped" else . end)' \
  "${fixture}/jobs-4-1.json" > "${fixture}/changed"
mv "${fixture}/changed" "${fixture}/jobs-4-1.json"
expect_gate_rejection 'skipped macOS Test step'
write_runs "${docs}"

manual="$(run_metadata 2 release/0.4 workflow_dispatch 2)"
write_runs "${manual}" "${docs}"
write_jobs 2 2 "${mesh04[@]}"
expect_pass 2 --exact-mesh
RELEASE_VERSION=v0.4.0 expect_pass 2 --exact-mesh
jq '.[0].jobs[] |= (if .name | contains("macos") then .steps[0].conclusion = "skipped" else . end)' \
  "${fixture}/jobs-2-2.json" > "${fixture}/changed"
mv "${fixture}/changed" "${fixture}/jobs-2-2.json"
expect_rejection 'skipped macOS Test step'

write_runs "$(run_metadata 2 main workflow_dispatch 2)"
write_jobs 2 2 "${mesh04[@]}"
expect_rejection 'full CI from main instead of the maintenance branch'
write_runs "$(run_metadata 2 release/0.4 workflow_dispatch 2 | jq -c '.head_sha = "different"')"
expect_rejection 'full CI on a different SHA'
write_runs "${manual}"
jq '.[0].jobs[1].run_attempt = 1' "${fixture}/jobs-2-2.json" > "${fixture}/changed"
mv "${fixture}/changed" "${fixture}/jobs-2-2.json"
expect_rejection 'mixed-attempt jobs'

RELEASE_VERSION=v0.5.0
write_runs "$(run_metadata 2 release/0.5 workflow_dispatch 2)"
write_jobs 2 2 "${mesh04[@]}"
expect_rejection '0.4 evidence for a 0.5 release'
write_jobs 2 2 "${mesh05[@]}"
expect_pass 2 --exact-mesh
RELEASE_VERSION=v0.5.0-rc.1 expect_pass 2 --exact-mesh
jq '.[0].jobs[-1].steps[-1].conclusion = "skipped"' "${fixture}/jobs-2-2.json" > "${fixture}/changed"
mv "${fixture}/changed" "${fixture}/jobs-2-2.json"
expect_rejection 'skipped 0.5 rollback evidence upload'

echo 'Exact Release tag CI contracts passed.'
