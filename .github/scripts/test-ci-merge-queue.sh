#!/usr/bin/env bash
# Pure-shell contract tests for ci-merge-queue.sh (against a stand-in gh) and for the
# workflow text that the merge queue flow depends on (AGENT.md「合并队列」).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
script="${root}/.github/scripts/ci-merge-queue.sh"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/bin"

fail() { echo "::error::merge queue contract failed: $*" >&2; exit 1; }

# Stand-in gh: answers from files named after the request path; a missing file is an API failure.
cat > "${work}/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
path=""
for arg in "$@"; do
  case "${arg}" in repos/*) path="${arg}" ;; esac
done
file="${GH_FIXTURES}/$(tr '/' '_' <<< "${path}")"
[[ -f "${file}" ]] || { echo "gh: ${path}: HTTP 404" >&2; exit 1; }
cat "${file}"
GH
chmod +x "${work}/bin/gh"

fx="${work}/fixtures"
mkdir -p "${fx}"
repo=o/r
sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

run_mode() {
  local out="${work}/out"
  : > "${out}"
  env PATH="${work}/bin:${PATH}" GH_FIXTURES="${fx}" GITHUB_OUTPUT="${out}" REPOSITORY="${repo}" "$@" \
    bash "${script}" "${MODE}" > /dev/null
  cat "${out}"
}

expect() {
  local want="$1" got="$2" what="$3"
  [[ "${got}" == "${want}" ]] || fail "${what}: wanted '${want}', got '${got}'"
}

# verified
MODE=verified
rm -f "${fx}"/*
push_env=(EVENT_NAME=push REF_TYPE=branch REF_NAME=main SHA="${sha}")
expect 'verified_run_id=' "$(run_mode "${push_env[@]}")" "API failure is not verified"
runs() { # conclusion branch event
  printf '{"total_count":1,"workflow_runs":[{"repository":{"full_name":"o/r"},"head_repository":{"full_name":"o/r"},"id":42,"name":"CI","path":".github/workflows/ci.yml","event":"%s","head_sha":"%s","head_branch":"%s","status":"completed","conclusion":"%s","created_at":"2026-01-01T00:00:00Z","run_attempt":1}]}' "$3" "${sha}" "$2" "$1"
}
runs_path="repos_o_r_actions_workflows_ci.yml_runs"
runs success gh-readonly-queue/main/pr-7-abc merge_group > "${fx}/${runs_path}"
jobs_path="${fx}/repos_o_r_actions_runs_42_attempts_1_jobs"
jq -n --arg sha "${sha}" '
  def ok($name): {name: $name, status: "completed", conclusion: "success"};
  def job($name; $steps): ok($name) + {run_id: 42, run_attempt: 1, head_sha: $sha,
                                      steps: [$steps[] | ok(.)]};
  [job("CI summary"; []),
   (["scripts", "mitm", "proxies"][] | job("Protocol feature matrix (\(.))"; ["Lint and test each protocol feature alone"])),
   job("Mesh external bridge (nftables)"; ["Install nftables", "Build the bridge driver", "Bridge in network namespaces", "Host directory tests as root"]),
   job("Mesh node static build"; ["Build static anixops-mesh", "Device identity switch (root, system user)",
       "Device address conflict and reassignment (namespaces)", "Node installer (Linux, systemd)"]),
   job("Mesh node desktop build (x86_64-pc-windows-msvc)";
       ["Build anixops-mesh", "Fetch Wintun", "Device service smoke certificates (Windows)",
        "Device service smoke test (Windows)", "Node installer certificates (Windows)",
        "Node installer test (Windows)"])]
  | {jobs: ., total_count: length}
' > "${work}/all-jobs"
cp "${work}/all-jobs" "${jobs_path}"
expect $'verified_tests=true\nverified_run_id=42' "$(run_mode "${push_env[@]}")" "same attempt passed all repeated steps"
for mutation in '.jobs[0].conclusion="failure"' '.jobs[0].name="Other"' '.jobs[0].run_id=41' \
                '.jobs[1].run_attempt=2' '.jobs[1].head_sha="other"' '.total_count+=1'; do
  jq "${mutation}" "${work}/all-jobs" > "${jobs_path}"
  expect 'verified_run_id=' "$(run_mode "${push_env[@]}")" "invalid queue evidence: ${mutation}"
done
for mutation in '.jobs[1].conclusion="skipped"' '.jobs[2].steps=[]' '.jobs[3].steps[0].conclusion="failure"' \
                '.jobs[4].steps[1].status="in_progress"' '.jobs[5].steps[-1].conclusion="skipped"' \
                '.jobs[6].steps+=.jobs[6].steps' '.jobs=[.jobs[0]] | .total_count=1'; do
  jq "${mutation}" "${work}/all-jobs" > "${jobs_path}"
  expect 'verified_run_id=42' "$(run_mode "${push_env[@]}")" "summary alone cannot verify repeated tests: ${mutation}"
done
cp "${work}/all-jobs" "${jobs_path}"
for mutation in '.workflow_runs[0].head_sha="other"' '.workflow_runs[0].head_repository.full_name="fork/r"' \
                '.workflow_runs[0].run_attempt=2' '.total_count=2' \
                '.workflow_runs+=[(.workflow_runs[0] | .id=43 | .conclusion="failure")] | .total_count=2'; do
  runs success gh-readonly-queue/main/pr-7-abc merge_group | jq "${mutation}" > "${fx}/${runs_path}"
  expect 'verified_run_id=' "$(run_mode "${push_env[@]}")" "invalid CI run: ${mutation}"
done
runs failure gh-readonly-queue/main/pr-7-abc merge_group > "${fx}/${runs_path}"
expect 'verified_run_id=' "$(run_mode "${push_env[@]}")" "failed run is not verified"
runs success feature merge_group > "${fx}/${runs_path}"
expect 'verified_run_id=' "$(run_mode "${push_env[@]}")" "run outside the queue branch is not verified"
runs success gh-readonly-queue/main/pr-7-abc pull_request > "${fx}/${runs_path}"
expect 'verified_run_id=' "$(run_mode "${push_env[@]}")" "non merge_group run is not verified"
runs success gh-readonly-queue/main/pr-7-abc merge_group > "${fx}/${runs_path}"
expect 'verified_run_id=' "$(run_mode EVENT_NAME=push REF_TYPE=tag REF_NAME=v1.0.0 SHA="${sha}")" "tags are never verified"
expect 'verified_run_id=' "$(run_mode EVENT_NAME=push REF_TYPE=branch REF_NAME=release/1.0 SHA="${sha}")" "release branches are never verified"
expect 'verified_run_id=' "$(run_mode EVENT_NAME=workflow_dispatch REF_TYPE=branch REF_NAME=main SHA="${sha}")" "manual runs are never verified"

# Workflow text the flow depends on.
ci="${root}/.github/workflows/ci.yml"
release="${root}/.github/workflows/release.yml"
need() { grep -Fq -- "$1" "$2" || fail "missing '$1' in $2"; }
need 'merge_group:' "${ci}"
need 'checks_requested' "${ci}"
need 'ci-merge-queue.sh verified' "${ci}"
need 'github.event.merge_group.base_sha' "${ci}"
need 'github.event.merge_group.head_sha' "${ci}"
need 'desktop_matrix: ${{ steps.changes.outputs.desktop_matrix }}' "${ci}"
need 'matrix: ${{ fromJSON(needs.changes.outputs.desktop_matrix) }}' "${ci}"
need 'actions: read' "${ci}"
need 'verified_tests: ${{ steps.verified.outputs.verified_tests }}' "${ci}"
need '["mesh","scripts","mitm","proxies"]' "${ci}"
need 'run: python3 .github/scripts/ci-mesh-macos.py' "${ci}"
for job in workspace-smoke rust-build-test; do
  body="$(awk -v name="${job}:" '$1 == name {f=1;next} f&&/^  [a-z]/{exit} f' "${ci}")"
  grep -Fq 'run: bash .github/scripts/verify-ci-workspace.sh' <<< "${body}" || fail "missing workspace smoke in ${job}"
done
# macOS never runs in a pull request or the merge queue (only nightly and release validation).
if grep -n 'ci:apple\|macos_defer\|macos_deferred' "${ci}"; then
  fail "ci.yml still handles ci:apple or macOS deferral"
fi
need 'bash .github/scripts/nightly-macos-issue.sh' "${ci}"
# Every macOS-only job is gated on changes.outputs.macos (JavaScriptCore, iOS libraries).
jsc_job="$(awk '/^  script-runtime-jsc:/{f=1;next} f&&/^  [a-z]/{exit} f' "${ci}")"
ios_job="$(awk '/^  ios-runtime-static-libs:/{f=1;next} f&&/^  [a-z]/{exit} f' "${ci}")"
grep -Fq "needs.changes.outputs.macos == 'true'" <<< "${jsc_job}" || fail "script-runtime-jsc is not gated on changes.outputs.macos"
grep -Fq "needs.changes.outputs.macos == 'true'" <<< "${ios_job}" || fail "ios-runtime-static-libs is not gated on changes.outputs.macos"
# No runner label other than a matrix value may name macOS outside these jobs.
if awk '/^  [a-z-]+:/{job=$1} /runs-on: macos/{print job}' "${ci}" | grep -vxE 'script-runtime-jsc:|ios-runtime-static-libs:'; then
  fail "a macOS job in ci.yml is not gated on changes.outputs.macos"
fi
release_ci_gate="${root}/.github/scripts/release-ci-gate.sh"
need 'run: bash .github/scripts/release-ci-gate.sh' "${release}"
# The nightly run is a workflow_dispatch with nightly=true on main, triggered every day at 04:00
# London time by an external task. ci.yml has no `schedule:` trigger: GitHub fired it 11-19 hours
# late, so macOS ran in the daytime.
if grep -nE '^[[:space:]]*schedule:' "${ci}"; then
  fail "ci.yml must not have a schedule trigger (the nightly is a dispatch with nightly=true)"
fi
need 'nightly:' "${ci}"
need 'Run as the nightly validation (04:00 London, triggered externally)' "${ci}"
need "run-name: \${{ inputs.nightly && github.ref == 'refs/heads/main' && 'CI nightly' || '' }}" "${ci}"
# The release gate never accepts the nightly run (it skips Extended checks) or a schedule run.
if grep -n 'schedule' "${release_ci_gate}" | grep -v '^\s*[0-9]*:\s*#'; then
  fail "release CI gate must not accept scheduled CI runs"
fi
need '"CI nightly"' "${release_ci_gate}"
# Every cache save that main's push run does must also be done by the nightly run.
if grep -n 'save-if:' "${ci}" | grep "refs/heads/main" | grep -v "github.event_name == 'workflow_dispatch' && inputs.nightly"; then
  fail "a cache save-if in ci.yml does not allow the nightly run"
fi
# The nightly failure issue runs only in the nightly run.
need "if: \${{ always() && github.event_name == 'workflow_dispatch' && inputs.nightly && github.ref == 'refs/heads/main' }}" "${ci}"
echo "Merge queue contracts passed."
