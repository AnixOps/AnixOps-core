#!/usr/bin/env bash
set -euo pipefail

source .github/scripts/release-source.sh
api_root="repos/${GITHUB_REPOSITORY}"
repo_url="${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}.git"

check_branch_tip() {
  local tip
  tip="$(gh api "${api_root}/git/ref/heads/${maintenance_branch}" --jq '.object.sha')"
  if [[ "${tip}" != "${RELEASE_SHA}" ]]; then
    release_error "The approved commit is no longer the tip of ${maintenance_branch}."
  fi
}

check_tag() {
  local branch
  branch="$(git ls-remote --heads "${repo_url}" "refs/heads/${RELEASE_VERSION}")"
  if [[ -n "${branch}" ]]; then
    release_error "A branch named ${RELEASE_VERSION} makes tag dispatch ambiguous."
    return 1
  fi
  tag_commit="$(resolve_release_tag "${RELEASE_VERSION}" "${repo_url}")"
  if [[ -n "${tag_commit}" && "${tag_commit}" != "${RELEASE_SHA}" ]]; then
    release_error "${RELEASE_VERSION} already tags another commit."
  fi
}

require_published_release() {
  local tag="$1" prerelease="$2" release
  if ! release="$(gh api "${api_root}/releases/tags/${tag}")" || ! jq -e --argjson prerelease "${prerelease}" \
    '.draft == false and .prerelease == $prerelease and .published_at != null' <<< "${release}" >/dev/null; then
    release_error "${tag} must already be published."
  fi
}

check_release_order() {
  if [[ "${RELEASE_VERSION}" == v0.5.0 || "${RELEASE_VERSION}" == v0.5.0-* ]]; then
    require_published_release v0.4.0 false || return 1
  fi
  case "${RELEASE_VERSION}" in
    v0.4.0|v0.5.0)
      local tags latest_rc rc_sha
      tags="$(git ls-remote --tags --refs "${repo_url}" "refs/tags/${RELEASE_VERSION}-rc.*")"
      latest_rc="$(awk -v prefix="refs/tags/${RELEASE_VERSION}-rc." '
        index($2, prefix) == 1 {
          number = substr($2, length(prefix) + 1)
          if (number ~ /^[1-9][0-9]?$/ && number <= 98) print substr($2, 11)
        }' <<< "${tags}" | sort -V | tail -n 1)"
      if [[ -z "${latest_rc}" ]]; then
        release_error "Publish a release candidate for ${RELEASE_VERSION} first."
        return 1
      fi
      require_published_release "${latest_rc}" true || return 1
      git fetch --no-tags origin "refs/tags/${latest_rc}" || return 1
      rc_sha="$(git rev-parse 'FETCH_HEAD^{commit}')" || return 1
      if ! git merge-base --is-ancestor "${rc_sha}" "${RELEASE_SHA}"; then
        release_error "The approved commit must descend from ${latest_rc}."
        return 1
      fi
      python3 .github/scripts/release_stable_delta.py "${rc_sha}" "${RELEASE_SHA}" "${latest_rc}" "${RELEASE_VERSION}"
      ;;
  esac
}

load_runs() {
  gh api --method GET --paginate --slurp "${api_root}/actions/runs" \
    -f head_sha="$1" -f per_page=100 | jq -ce '
      [.[].workflow_runs[]] as $runs
      | if length == 0 or .[0].total_count > ($runs | length)
        then error("incomplete workflow runs response") else $runs end'
}

check_workflow_runs() {
  local runs pull_shas pull_sha latest_runs blockers
  runs="$(load_runs "${RELEASE_SHA}")"
  # Squash merges can give the release branch a different SHA from the originating
  # PR. Include its path-filtered checks when GitHub identifies it as this merge.
  pull_shas="$(gh api --paginate --slurp "${api_root}/commits/${RELEASE_SHA}/pulls?per_page=100" | jq -r \
    --arg sha "${RELEASE_SHA}" --arg branch "${maintenance_branch}" '
      [.[][] | select(.merged_at != null and .merge_commit_sha == $sha)
        | select(.base.ref == $branch or .base.ref == "main") | .head.sha]
      | unique[]')"
  while IFS= read -r pull_sha; do
    [[ -n "${pull_sha}" && "${pull_sha}" != "${RELEASE_SHA}" ]] || continue
    runs="$(jq -c --argjson pull_runs "$(load_runs "${pull_sha}")" \
      '. + [$pull_runs[] | select(.event == "pull_request")]' <<< "${runs}")"
  done <<< "${pull_shas}"

  latest_runs="$(jq -c --arg branch "${maintenance_branch}" --arg repo "${GITHUB_REPOSITORY}" '
    [ .[] | select(.repository.full_name == $repo) | .path |= split("@")[0]
      | select(.path != ".github/workflows/release-tag.yml"
        and .path != ".github/workflows/artifact-cleanup.yml"
        and .path != ".github/workflows/refresh-cargo-lock.yml")
      | select(.event == "pull_request"
        or (.event == "merge_group" and ((.head_branch // "") | startswith("gh-readonly-queue/main/")))
        or ((.event == "push" or .event == "workflow_dispatch")
          and (.head_branch == $branch or .head_branch == "main"))) ]
    | group_by([.workflow_id, .event, .head_branch, .head_sha,
        (.path == ".github/workflows/mesh-e2e.yml"
          and .display_title == "Mesh end-to-end (10 rounds, all scenarios)"),
        (.path == ".github/workflows/ci.yml" and .display_title == "CI nightly")])
    | map(max_by([.created_at, .id, .run_attempt]))' <<< "${runs}")"
  # Mesh interop runs on a pull request only with the opt-in `ci:interop` label
  # (docs/mesh-interop.md); unlabelled, its pull_request run is `skipped`. That
  # skip is not a blocker. Push/dispatch runs and failed labelled runs still are.
  blockers="$(jq -r '.[] | select(.status != "completed" or .conclusion != "success")
    | select((.path == ".github/workflows/mesh-interop.yml" and .event == "pull_request"
        and .conclusion == "skipped") | not)
    | "\(.name): \(.conclusion // .status) (\(.html_url))"' <<< "${latest_runs}")"
  if [[ -n "${blockers}" ]]; then
    printf '%s\n' "${blockers}" >&2
    release_error 'The latest run of every applicable workflow must succeed.'
    return 1
  fi

  # A public Mesh run must validate the exact release SHA. The run name is set
  # by mesh-e2e.yml only for manual ten-round runs with no scenario filter.
  if [[ ! "${release_minor}" =~ ^0\.[0-3]$ ]]; then
    if ! jq -e --arg sha "${RELEASE_SHA}" --arg channel "${release_channel}" '
      any(.[]; .path == ".github/workflows/mesh-e2e.yml" and .head_sha == $sha
        and (.event == "push" or .event == "workflow_dispatch")
        and ($channel != "rc" or (.event == "workflow_dispatch"
          and .display_title == "Mesh end-to-end (10 rounds, all scenarios)"))
        and .status == "completed" and .conclusion == "success")' <<< "${latest_runs}" >/dev/null; then
      release_error 'Mesh end-to-end must pass on the exact commit. For an RC, dispatch ten rounds with no scenario filter.'
    fi
  fi
}

# The post-merge layer (docs/ci-cd-policy.md「分层 CI」) does not block pull requests, but it
# must be green on the exact release commit before any tag, release candidate or final:
# Extended checks (extended-checks.yml: HTTP/2 MITM fuzz, client interop, capture overhead
# gate, full OpenWrt installation tests) and Mesh end-to-end (mesh-e2e.yml). A run on the
# commit is required; the paths a commit changed never excuse a missing run. A maintenance
# branch cut before a workflow existed does not have it, and Extended checks then still
# run inside that branch's ci.yml.
require_post_merge_run() {
  local workflow="$1" label="$2" runs latest
  if ! git cat-file -e "${RELEASE_SHA}:.github/workflows/${workflow}" 2>/dev/null; then
    return 0
  fi
  runs="$(load_runs "${RELEASE_SHA}")"
  latest="$(jq -c --arg repo "${GITHUB_REPOSITORY}" --arg path ".github/workflows/${workflow}" '
    [.[] | select(.repository.full_name == $repo
        and (.path | split("@")[0]) == $path
        and (.event == "workflow_dispatch" or .event == "schedule" or .event == "push"))]
    | max_by([.created_at, .id, .run_attempt]) // empty' <<< "${runs}")"
  if [[ -z "${latest}" ]]; then
    release_error "No ${label} run exists for ${RELEASE_SHA}. Dispatch .github/workflows/${workflow} with \"Use workflow from\" set to ${maintenance_branch} and wait for it to succeed."
    return 1
  fi
  if ! jq -e '.status == "completed" and .conclusion == "success"' <<< "${latest}" >/dev/null; then
    release_error "The latest ${label} run for ${RELEASE_SHA} is $(jq -r '.conclusion // .status' <<< "${latest}") ($(jq -r '.html_url' <<< "${latest}")). Fix it and dispatch ${label} again on ${maintenance_branch}."
    return 1
  fi
}

check_extended_checks() {
  require_post_merge_run extended-checks.yml "Extended checks"
  require_post_merge_run mesh-e2e.yml "Mesh end-to-end"
}

# Closed-source backbone acceptance ("Mesh backbone end-to-end", P01-P03, repeat=10,
# release_candidate=true, core_ref == the exact release commit) is a blocking gate for every
# tag from 0.5 on (docs/release-strategy.md). Fails closed without BACKBONE_REPO / BACKBONE_TOKEN.
check_backbone_acceptance() {
  if [[ "${release_minor}" =~ ^0\.[0-4]$ ]]; then
    return 0
  fi
  python3 .github/scripts/backbone_gate.py verify "${RELEASE_SHA}" | tee -a "${GITHUB_STEP_SUMMARY}"
  [[ "${PIPESTATUS[0]}" == 0 ]]
}

verify_candidate() {
  local branch_tip
  check_tag
  git fetch --no-tags origin "refs/heads/${maintenance_branch}"
  branch_tip="$(git rev-parse 'FETCH_HEAD^{commit}')"
  if [[ -z "${tag_commit}" && "${branch_tip}" != "${RELEASE_SHA}" ]]; then
    release_error "A new tag must point to the current tip of ${maintenance_branch}."
    return 1
  fi
  if ! git merge-base --is-ancestor "${RELEASE_SHA}" "${branch_tip}"; then
    release_error "The approved commit is no longer on ${maintenance_branch}."
    return 1
  fi

  local candidate="${RUNNER_TEMP}/release-tag-candidate"
  mkdir -p "${candidate}"
  git show "${RELEASE_SHA}:Cargo.toml" > "${candidate}/Cargo.toml"
  git show "${RELEASE_SHA}:CHANGELOG.md" > "${candidate}/CHANGELOG.md"
  bash .github/scripts/release-version-check.sh "${RELEASE_VERSION}" "${candidate}"
  git show "${RELEASE_SHA}:.github/workflows/release.yml" > "${candidate}/release.yml"
  if ! grep -Fq '      expected_sha:' "${candidate}/release.yml"; then
    release_error 'The candidate must contain the tag dispatch support in release.yml.'
    return 1
  fi
  git cat-file -e "${RELEASE_SHA}:.github/scripts/release-source.sh"
  git cat-file -e "${RELEASE_SHA}:.github/scripts/release-ci-gate.sh"

  check_release_order
  local ci_gate_args=()
  case "${RELEASE_VERSION}" in
    v0.4.0|v0.4.0-rc.*|v0.5.*) ci_gate_args=(--exact-mesh) ;;
  esac
  bash .github/scripts/release-ci-gate.sh "${ci_gate_args[@]}"
  check_workflow_runs
  check_extended_checks
  check_backbone_acceptance

  {
    echo '### Release tag validation'
    echo
    echo "- Version: \`${RELEASE_VERSION}\`"
    echo "- Commit: \`${RELEASE_SHA}\` on \`${maintenance_branch}\`"
    echo "- Dry run: \`${DRY_RUN}\`"
    echo "- Post-merge layer (Extended checks, Mesh end-to-end): green on this commit"
    if [[ ! "${release_minor}" =~ ^0\.[0-4]$ ]]; then
      echo "- Backbone acceptance (closed-source Mesh backbone end-to-end, P01-P03 x10): passed on this commit"
    fi
  } >> "${GITHUB_STEP_SUMMARY}"
}

dispatch_tag_workflow() {
  local workflow="$1" existing response url
  shift
  # A retry after partial dispatch only starts the workflows that have no run yet.
  existing="$(load_runs "${RELEASE_SHA}" | jq -c --arg tag "${RELEASE_VERSION}" \
    --arg path ".github/workflows/${workflow}" --arg repo "${GITHUB_REPOSITORY}" '
      [.[] | select(.repository.full_name == $repo and .head_branch == $tag
        and (.event == "push" or .event == "workflow_dispatch")
        and (.path | split("@")[0]) == $path)]
      | max_by(.id) // empty')"
  if [[ -n "${existing}" ]]; then
    url="$(jq -r '.html_url' <<< "${existing}")"
    if jq -e '.status == "completed" and .conclusion != "success"' <<< "${existing}" >/dev/null; then
      release_error "Rerun the failed ${workflow} run at ${url}."
      return 1
    fi
    echo "- ${workflow}: ${url} (existing run)" >> "${GITHUB_STEP_SUMMARY}"
    return 0
  fi

  response="$(gh api --method POST -H 'X-GitHub-Api-Version: 2026-03-10' \
    "${api_root}/actions/workflows/${workflow}/dispatches" -f ref="${RELEASE_VERSION}" "$@")"
  url="$(jq -r '.html_url // empty' <<< "${response}")"
  echo "- ${workflow}: ${url:-${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/workflows/${workflow}}" >> "${GITHUB_STEP_SUMMARY}"
}

create_and_dispatch() {
  check_tag
  if [[ -z "${tag_commit}" ]]; then
    check_branch_tip
    # Create a ref atomically. This endpoint cannot move an existing tag.
    gh api --method POST "${api_root}/git/refs" \
      -f ref="refs/tags/${RELEASE_VERSION}" -f sha="${RELEASE_SHA}" >/dev/null
  fi
  if [[ "$(resolve_release_tag "${RELEASE_VERSION}" "${repo_url}")" != "${RELEASE_SHA}" ]]; then
    release_error 'The tag does not resolve to the approved commit.'
    return 1
  fi

  # A GITHUB_TOKEN tag creation does not emit workflow runs for the push.
  # Dispatch each workflow that normally runs for a version tag.
  dispatch_tag_workflow ci.yml
  dispatch_tag_workflow mesh-e2e.yml
  dispatch_tag_workflow release.yml \
    -f "inputs[version]=${RELEASE_VERSION}" -f "inputs[expected_sha]=${RELEASE_SHA}"
}

release_tag_main() {
  if [[ "${GITHUB_REF}" != refs/heads/main ]]; then
    release_error 'Run Release tag from the main branch.'
    return 1
  fi
  parse_release_version "${RELEASE_VERSION}" || return 1
  if [[ ! "${RELEASE_SHA}" =~ ^[0-9a-f]{40}$ ]]; then
    release_error 'Specify the exact 40-character commit SHA.'
    return 1
  fi
  if [[ "${DRY_RUN}" != true && "${RELEASE_APPROVAL}" != "${RELEASE_VERSION}@${RELEASE_SHA}" ]]; then
    release_error 'A real release requires explicit approval as VERSION@SHA.'
    return 1
  fi

  case "$1" in
    verify) verify_candidate ;;
    create)
      if [[ "${DRY_RUN}" != false ]]; then
        release_error 'A dry run cannot create a tag.'
        return 1
      fi
      create_and_dispatch
      ;;
    *) release_error 'Expected verify or create.' ;;
  esac
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  release_tag_main "$@"
fi
