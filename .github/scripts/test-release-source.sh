#!/usr/bin/env bash
# Contract fixtures. No GitHub API calls or tag writes are needed.
set -euo pipefail

source .github/scripts/release-source.sh

fail() {
  echo "::error::release source contract: $*" >&2
  exit 1
}

expect_rejection() {
  local description="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    fail "accepted ${description}"
  fi
}

for version in v0.4.0 v0.4.0-alpha.499 v0.4.0-beta.399 v0.4.0-rc.98; do
  parse_release_version "${version}"
  [[ "${maintenance_branch}" == release/0.4 ]] || fail "wrong release branch for ${version}"
done
for version in v0.4.0-alpha.500 v0.4.0-beta.400 v0.4.0-rc.99 v0.4.0-rc.01 v0.4.0-rc.18446744073709551617; do
  expect_rejection "${version}" parse_release_version "${version}"
done

export RELEASE_VERSION=v0.4.0-rc.1
export RELEASE_SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
parse_release_version "${RELEASE_VERSION}"
RELEASE_EVENT=workflow_dispatch
RELEASE_REF_TYPE=branch
RELEASE_EXPECTED_SHA=''
for RELEASE_REF_NAME in main release/0.4; do
  validate_release_source
  [[ "${is_tag_release}" == false ]] || fail 'branch validation can publish'
done
RELEASE_REF_NAME=release/0.5
expect_rejection 'unrelated maintenance branch' validate_release_source

RELEASE_REF_TYPE=tag
RELEASE_REF_NAME="${RELEASE_VERSION}"
RELEASE_ACTOR='github-actions[bot]'
RELEASE_EXPECTED_SHA="${RELEASE_SHA}"
validate_release_source
[[ "${is_tag_release}" == true ]] || fail 'valid tag dispatch cannot publish'
RELEASE_EXPECTED_SHA=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
expect_rejection 'wrong dispatch SHA' validate_release_source
RELEASE_EXPECTED_SHA="${RELEASE_SHA}"
RELEASE_REF_NAME=v0.4.0-rc.2
expect_rejection 'wrong dispatch tag' validate_release_source
RELEASE_REF_NAME="${RELEASE_VERSION}"
RELEASE_ACTOR=maintainer
expect_rejection 'direct tag dispatch' validate_release_source

RELEASE_EVENT=push
RELEASE_EXPECTED_SHA=''
validate_release_source
[[ "${is_tag_release}" == true ]] || fail 'existing tag push cannot publish'

git() {
  [[ "$1" == ls-remote ]]
  printf '%s\trefs/tags/%s\n' "${TAG_OBJECT}" "${RELEASE_VERSION}"
  if [[ -n "${TAG_PEELED}" ]]; then
    printf '%s\trefs/tags/%s^{}\n' "${TAG_PEELED}" "${RELEASE_VERSION}"
  fi
}
TAG_OBJECT="${RELEASE_SHA}" TAG_PEELED=''
[[ "$(resolve_release_tag "${RELEASE_VERSION}" origin)" == "${RELEASE_SHA}" ]] || fail 'lightweight tag resolution'
TAG_OBJECT=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb TAG_PEELED="${RELEASE_SHA}"
[[ "$(resolve_release_tag "${RELEASE_VERSION}" origin)" == "${RELEASE_SHA}" ]] || fail 'annotated tag resolution'

export GITHUB_REF=refs/heads/main GITHUB_REPOSITORY=fixture/project GITHUB_SERVER_URL=https://example.invalid
expect_rejection 'dry run entering write path' env DRY_RUN=true RELEASE_APPROVAL='' bash .github/scripts/release-tag.sh create
expect_rejection 'unapproved write path' env DRY_RUN=false RELEASE_APPROVAL='' bash .github/scripts/release-tag.sh create

source .github/scripts/release-tag.sh

fixture_run() {
  local id="$1" workflow_id="$2" name="$3" file="$4" event="$5" branch="$6" conclusion="$7"
  shift 7
  jq -cn --argjson id "${id}" --argjson workflow_id "${workflow_id}" --arg name "${name}" \
    --arg path ".github/workflows/${file}" --arg event "${event}" --arg branch "${branch}" \
    --arg conclusion "${conclusion}" --arg title "${1:-${name}}" --arg sha "${RELEASE_SHA}" \
    --arg repo "${GITHUB_REPOSITORY}" '
    {id: $id, workflow_id: $workflow_id, name: $name, display_title: $title, path: $path,
      event: $event, head_branch: $branch, conclusion: $conclusion, head_sha: $sha,
      status: "completed", created_at: "2026-12-03T12:00:00Z", run_attempt: 1,
      html_url: ("https://example.invalid/run/" + ($id | tostring)), repository: {full_name: $repo}}'
}

load_runs() { printf '%s\n' "${fixture}"; }
gh() { printf '[[]]\n'; }
verify_candidate() { check_workflow_runs; }

ci="$(fixture_run 1 1 CI ci.yml push release/0.4 success)"
mesh_title='Mesh end-to-end (10 rounds, all scenarios)'
mesh="$(fixture_run 2 2 Mesh mesh-e2e.yml workflow_dispatch release/0.4 success "${mesh_title}")"
mesh_failed="$(fixture_run 3 2 Mesh mesh-e2e.yml workflow_dispatch release/0.4 failure "${mesh_title}")"
mesh_selective="$(fixture_run 4 2 Mesh mesh-e2e.yml workflow_dispatch release/0.4 success)"
mesh_fixed="$(fixture_run 5 2 Mesh mesh-e2e.yml workflow_dispatch release/0.4 success "${mesh_title}")"
scheduled="$(fixture_run 6 3 'Browser fingerprints' browser-fingerprints.yml schedule main failure)"
openwrt_cancelled="$(fixture_run 7 4 OpenWrt openwrt.yml pull_request release-prep cancelled)"
openwrt_passed="$(fixture_run 8 4 OpenWrt openwrt.yml pull_request release-prep success)"
openwrt_manual="$(fixture_run 9 4 OpenWrt openwrt.yml workflow_dispatch main success)"

fixture="$(jq -sc '.' <<< "${ci}${mesh}${scheduled}${openwrt_cancelled}${openwrt_passed}")"
DRY_RUN=true RELEASE_APPROVAL='' release_tag_main verify
fixture="$(jq -sc '.' <<< "${ci}${mesh}${openwrt_cancelled}${openwrt_manual}")"
expect_rejection 'failed PR check masked by a different event and ref' check_workflow_runs
fixture="$(jq -sc '.' <<< "${ci}${mesh_selective}")"
expect_rejection 'selective Mesh run as RC evidence' check_workflow_runs
fixture="$(jq -sc '.' <<< "${ci}${mesh}${mesh_failed}${mesh_selective}")"
expect_rejection 'recent full Mesh failure masked by a selective pass' check_workflow_runs
fixture="$(jq -sc '.' <<< "${ci}${mesh}${mesh_failed}${mesh_selective}${mesh_fixed}")"
check_workflow_runs

echo 'Release source and tag contracts passed.'
