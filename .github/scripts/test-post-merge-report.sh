#!/usr/bin/env bash
# Contract tests for the script of .github/workflows/extended-checks-report.yml: the run
# block is taken from the workflow and run against a stand-in gh that applies the --jq
# filters to fixtures and records what would be written.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir -p "${work}/bin"
script="${work}/report.sh"

fail() { echo "::error::post-merge report contract failed: $*" >&2; exit 1; }

awk '/^        run: \|$/ { run = 1; next } run { sub(/^          /, ""); print }' \
  "${root}/.github/workflows/extended-checks-report.yml" > "${script}"
[[ -s "${script}" ]] || fail "no run block found in the workflow"

# Stand-in gh: a read answers from a file named after the request path (a missing file is
# an API failure); creating an issue records its title and body.
cat > "${work}/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
path="" method=GET filter="." title="" body=""
while (($#)); do
  case "$1" in
    repos/*) path="$1" ;;
    --method) method="$2"; shift ;;
    --jq) filter="$2"; shift ;;
    -f | -F)
      case "$2" in
        title=*) title="${2#title=}" ;;
        body=@*) body="${2#body=@}" ;;
      esac
      shift ;;
  esac
  shift
done
if [[ "${method}" != GET ]]; then
  if [[ "${path}" == */issues ]]; then
    printf '%s\n' "${title}" > "${GH_OUT}/title"
    cp "${body}" "${GH_OUT}/body"
    echo 1
  fi
  exit 0
fi
file="${GH_FIXTURES}/$(tr '/' '_' <<< "${path}")"
[[ -f "${file}" ]] || { echo "gh: ${path}: HTTP 404" >&2; exit 1; }
jq -r "${filter}" "${file}"
GH
chmod +x "${work}/bin/gh"

fx="${work}/fixtures"
out="${work}/out"
mkdir -p "${fx}" "${out}"
sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
old=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
green_url=https://example.invalid/runs/1

echo '[]' > "${fx}/repos_o_r_issues"
echo '[{"number":7,"merged_at":"2026-01-01T00:00:00Z"}]' > "${fx}/repos_o_r_commits_${sha}_pulls"
echo '{"commit":{"message":"change (#7)"}}' > "${fx}/repos_o_r_commits_${sha}"
printf '{"commits":[{"sha":"%s","commit":{"message":"change (#7)"}}]}' "${sha}" \
  > "${fx}/repos_o_r_compare_${old}...${sha}"
echo '{"jobs":[{"name":"interop","conclusion":"failure"}]}' > "${fx}/repos_o_r_actions_runs_2_jobs"

# green_on <sha>: the last green run of the workflow was on this commit.
green_on() {
  printf '{"workflow_runs":[{"event":"schedule","created_at":"2026-01-01T00:00:00Z","head_sha":"%s","html_url":"%s"}]}' \
    "$1" "${green_url}" > "${fx}/repos_o_r_actions_workflows_3_runs"
}

report() {
  rm -f "${out}"/*
  env PATH="${work}/bin:${PATH}" GH_FIXTURES="${fx}" GH_OUT="${out}" RUNNER_TEMP="${work}" \
    REPOSITORY=o/r WORKFLOW_NAME="Extended checks" WORKFLOW_ID=3 CONCLUSION=failure RUN_ID=2 \
    RUN_URL=https://example.invalid/runs/2 RUN_SHA="${sha}" RUN_EVENT=schedule \
    RUN_CREATED=2026-01-02T00:00:00Z bash "${script}" > /dev/null
}

has() { grep -qF -- "$2" "${out}/$1" || fail "$3: the $1 lacks '$2'"; }
lacks() { ! grep -qF -- "$2" "${out}/$1" || fail "$3: the $1 has '$2'"; }

# The commit that fails has passed before.
green_on "${sha}"
report
what="same commit"
has title "代码未变" "${what}"
lacks title "#" "${what}"
has body "external dependency or an intermittent failure" "${what}"
has body "Last green run: ${sha:0:9} (the same commit), ${green_url}" "${what}"
lacks body "Introduced by" "${what}"
lacks body "#7" "${what}"
lacks body "not found" "${what}"

# The last green run was on an earlier commit.
green_on "${old}"
report
what="new commit"
has title "（PR #7）" "${what}"
has body "Introduced by (most likely): #7" "${what}"
has body "Commits since the last green run (${old:0:9}):" "${what}"

# No green run among the recent ones.
echo '{"workflow_runs":[]}' > "${fx}/repos_o_r_actions_workflows_3_runs"
report
what="no green run"
has title "（PR #7）" "${what}"
has body "Last green run: not found" "${what}"

echo "post-merge report contracts passed"
