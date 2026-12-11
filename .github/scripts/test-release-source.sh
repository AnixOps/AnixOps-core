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

# Mesh interop is label-opt-in on pull requests: only its skipped pull_request run is excused.
interop_pr_skipped="$(fixture_run 10 5 'Mesh interop (reference peer)' mesh-interop.yml pull_request release-prep skipped)"
interop_pr_failed="$(fixture_run 11 5 'Mesh interop (reference peer)' mesh-interop.yml pull_request release-prep failure)"
interop_push="$(fixture_run 12 5 'Mesh interop (reference peer)' mesh-interop.yml push release/0.4 success)"
interop_push_skipped="$(fixture_run 13 5 'Mesh interop (reference peer)' mesh-interop.yml push release/0.4 skipped)"
other_pr_skipped="$(fixture_run 14 6 OpenWrt openwrt.yml pull_request release-prep skipped)"
fixture="$(jq -sc '.' <<< "${ci}${mesh}${interop_pr_skipped}${interop_push}")"
check_workflow_runs
fixture="$(jq -sc '.' <<< "${ci}${mesh}${interop_pr_skipped}${other_pr_skipped}")"
expect_rejection 'skipped PR run of another workflow' check_workflow_runs
fixture="$(jq -sc '.' <<< "${ci}${mesh}${interop_pr_failed}${interop_push}")"
expect_rejection 'failed PR interop run' check_workflow_runs
fixture="$(jq -sc '.' <<< "${ci}${mesh}${interop_pr_skipped}${interop_push_skipped}")"
expect_rejection 'skipped interop push run on the release SHA' check_workflow_runs

stable_fixture="$(mktemp -d)"
trap 'rm -rf "${stable_fixture}"' EXIT

git() {
  case "$1" in
    ls-remote)
      printf '%s\trefs/tags/%s-rc.1\n' "${fixture_rc_sha}" "${RELEASE_VERSION}"
      printf '%s\trefs/tags/%s\n' "${fixture_rc_sha}" "${fixture_rc_tag}"
      ;;
    fetch)
      [[ "$*" == "fetch --no-tags origin refs/tags/${fixture_rc_tag}" ]] || return 1
      printf '%s\t\ttag %s\n' "${fixture_rc_sha}" "${fixture_rc_tag}" > "${GIT_DIR}/FETCH_HEAD"
      ;;
    *) command git "$@" ;;
  esac
}

gh() {
  case "$1:$2" in
    "api:${api_root}/releases/tags/${fixture_rc_tag}")
      printf '{"draft":false,"prerelease":true,"published_at":"2026-12-03T12:00:00Z"}\n'
      ;;
    "api:${api_root}/releases/tags/v0.4.0")
      printf '{"draft":false,"prerelease":false,"published_at":"2026-12-03T12:00:00Z"}\n'
      ;;
    *) return 1 ;;
  esac
}

fixture_commit() {
  git -C "${fixture_repo}" add --all
  git -C "${fixture_repo}" commit --quiet -m "$1"
  RELEASE_SHA="$(git -C "${fixture_repo}" rev-parse HEAD)"
}

check_fixture_release_order() (
  export GIT_DIR="${fixture_repo}/.git"
  check_release_order
)

reject_stable_delta() {
  local description="$1" diagnostic="$2" output
  fixture_commit "${description}"
  if output="$(check_fixture_release_order 2>&1)"; then
    fail "accepted ${description} after ${fixture_rc_tag}"
  fi
  [[ "${output}" == *"${diagnostic}"* ]] || fail "wrong error for ${description}: ${output}"
  git -C "${fixture_repo}" reset --hard --quiet "${fixture_stable_sha}"
}

for RELEASE_VERSION in v0.4.0 v0.5.0; do
  fixture_repo="${stable_fixture}/${RELEASE_VERSION}"
  fixture_rc_tag="${RELEASE_VERSION}-rc.2"
  fixture_rc_version="${fixture_rc_tag#v}"
  fixture_stable_version="${RELEASE_VERSION#v}"
  mkdir -p "${fixture_repo}/kernel" "${fixture_repo}/vendor" "${fixture_repo}/.github/workflows" "${fixture_repo}/crates/x/fuzz"
  git -C "${fixture_repo}" init --quiet
  git -C "${fixture_repo}" config user.name release-order-fixture
  git -C "${fixture_repo}" config user.email release-order-fixture@example.invalid
  git -C "${fixture_repo}" config core.fileMode true
  cat > "${fixture_repo}/Cargo.toml" <<EOF
[workspace]
members = ["kernel", "vendor"]
[workspace.package]
version = "${fixture_rc_version}"
[workspace.dependencies]
kernel-registry = { package = "kernel", version = "9.0.0" }
EOF
  cat > "${fixture_repo}/kernel/Cargo.toml" <<'EOF'
[package]
name = "kernel"
version.workspace = true
EOF
  cat > "${fixture_repo}/vendor/Cargo.toml" <<EOF
[package]
name = "vendor"
version = "${fixture_rc_version}"
EOF
  cat > "${fixture_repo}/Cargo.lock" <<EOF
version = 4

[[package]]
name = "kernel"
version = "${fixture_rc_version}"

[[package]]
name = "kernel"
version = "9.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
name = "vendor"
version = "${fixture_rc_version}"
dependencies = [
 "kernel ${fixture_rc_version}",
 "kernel 9.0.0",
]
EOF
  # A cargo-fuzz workspace lockfile: path packages inherit the workspace version too.
  cat > "${fixture_repo}/crates/x/fuzz/Cargo.lock" <<EOF
version = 4

[[package]]
name = "kernel"
version = "${fixture_rc_version}"

[[package]]
name = "kernel"
version = "9.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[package]]
name = "x-fuzz"
version = "0.0.0"
dependencies = [
 "kernel ${fixture_rc_version}",
 "kernel 9.0.0",
]
EOF
  printf '# Changelog\n\n## %s - 2026-12-03\n' "${fixture_rc_tag}" > "${fixture_repo}/CHANGELOG.md"
  printf 'runtime code\n' > "${fixture_repo}/kernel/lib.rs"
  printf 'release workflow\n' > "${fixture_repo}/.github/workflows/release.yml"
  fixture_commit "${fixture_rc_tag}"
  fixture_rc_sha="${RELEASE_SHA}"

  sed -i "s/^version = \"${fixture_rc_version}\"$/version = \"${fixture_stable_version}\"/" "${fixture_repo}/Cargo.toml"
  sed -i "0,/^version = \"${fixture_rc_version}\"$/s//version = \"${fixture_stable_version}\"/" "${fixture_repo}/Cargo.lock"
  sed -i "s/^ \"kernel ${fixture_rc_version}\",$/ \"kernel ${fixture_stable_version}\",/" "${fixture_repo}/Cargo.lock"
  fuzz_lock="${fixture_repo}/crates/x/fuzz/Cargo.lock"
  sed -i "0,/^version = \"${fixture_rc_version}\"$/s//version = \"${fixture_stable_version}\"/" "${fuzz_lock}"
  sed -i "s/^ \"kernel ${fixture_rc_version}\",$/ \"kernel ${fixture_stable_version}\",/" "${fuzz_lock}"
  printf '# Changelog\n\n## %s - 2026-12-03\n' "${RELEASE_VERSION}" > "${fixture_repo}/CHANGELOG.md"
  fixture_commit "${RELEASE_VERSION}"
  fixture_stable_sha="${RELEASE_SHA}"
  check_fixture_release_order

  for changed_path in kernel/lib.rs kernel/Cargo.toml .github/workflows/release.yml; do
    printf 'unexpected change\n' >> "${fixture_repo}/${changed_path}"
    reject_stable_delta "change to ${changed_path}" "unexpected tree change at '${changed_path}'"
  done

  chmod +x "${fixture_repo}/CHANGELOG.md"
  reject_stable_delta 'mode change to allowed file' "unexpected tree change at 'CHANGELOG.md'"

  # The cargo-fuzz lockfile may only carry the matching version bump.
  git -C "${fixture_repo}" show "${fixture_rc_sha}:crates/x/fuzz/Cargo.lock" > "${fuzz_lock}"
  reject_stable_delta 'stale fuzz lockfile version' 'crates/x/fuzz/Cargo.lock must contain only the inherited workspace version updates'

  sed -i 's/9\.0\.0/9.0.1/g' "${fuzz_lock}"
  reject_stable_delta 'fuzz lockfile registry version change' 'crates/x/fuzz/Cargo.lock must contain only the inherited workspace version updates'

  printf 'fuzz target\n' > "${fixture_repo}/crates/x/fuzz/target.rs"
  reject_stable_delta 'new file next to the fuzz lockfile' "unexpected tree change at 'crates/x/fuzz/target.rs'"

  sed -i 's/9\.0\.0/9.0.1/' "${fixture_repo}/Cargo.toml"
  reject_stable_delta 'root Cargo dependency version change' 'Cargo.toml must contain only the workspace version bump'

  sed -i '/^checksum =/s/"a/"b/' "${fixture_repo}/Cargo.lock"
  reject_stable_delta 'registry checksum change' 'Cargo.lock must contain only the inherited workspace version updates'

  sed -i 's/9\.0\.0/9.0.1/g' "${fixture_repo}/Cargo.lock"
  reject_stable_delta 'registry package and dependency version change' 'Cargo.lock must contain only the inherited workspace version updates'

  sed -i "/^name = \"vendor\"$/{n;s/${fixture_rc_version}/${fixture_stable_version}/;}" "${fixture_repo}/Cargo.lock"
  reject_stable_delta 'independently versioned local package bump' 'Cargo.lock must contain only the inherited workspace version updates'

  sed -i "s/^ \"kernel ${fixture_stable_version}\",$/ \"kernel ${fixture_rc_version}\",/" "${fixture_repo}/Cargo.lock"
  reject_stable_delta 'stale version-qualified workspace dependency' 'Cargo.lock must contain only the inherited workspace version updates'
done

echo 'Release source and tag contracts passed.'
