#!/usr/bin/env bash

set -euo pipefail

: "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"
: "${RUNNER_TEMP:?RUNNER_TEMP is required}"

event_name="${EVENT_NAME:-}"
ref_type="${REF_TYPE:-}"
base_sha="${BASE_SHA:-}"
head_sha="${HEAD_SHA:-}"
ref_type_branch=false
if [[ "${ref_type}" == branch ]]; then ref_type_branch=true; fi
ref_name="${REF_NAME:-}"
# Set by ci-merge-queue.sh: the id of a successful merge_group run for this exact
# commit (push to main); only Linux/Windows test reuse depends on it.
verified_run_id="${VERIFIED_RUN_ID:-}"

docs=false
governance=false
go=false
rust=false
windows=false
linux=false
ios=false
apple=false
workflow=false
release_sensitive=false
full_matrix=false
unknown=false
change_source=diff
verified_by_merge_queue=
changed_file_count=0

mark() {
  printf -v "$1" '%s' true
}

mark_full_validation() {
  docs=true
  governance=true
  go=true
  rust=true
  windows=true
  linux=true
  ios=true
  apple=true
  workflow=true
  release_sensitive=true
  full_matrix=true
}

# A push to main whose commit the merge queue verified is classified like any push. Linux and
# Windows jobs still run so main's caches stay fresh.
if [[ "${event_name}" == push && "${ref_type_branch}" == true && "${verified_run_id}" =~ ^[0-9]+$ ]]; then
  verified_by_merge_queue="${verified_run_id}"
fi

if [[ "${event_name}" == "workflow_dispatch" ]]; then
  # Manual runs, including the nightly run (workflow_dispatch with nightly=true on main, which ci.yml
  # triggers from an external task at 04:00 London): the full matrix, macOS included on main.
  change_source=workflow_dispatch
  mark_full_validation
elif [[ "${ref_type}" == "tag" ]]; then
  change_source=tag
  mark_full_validation
else
  diff_args=()
  if [[ "${event_name}" == "pull_request" ]]; then
    diff_args=("${base_sha}...${head_sha}")
  else
    diff_args=("${base_sha}" "${head_sha}")
  fi

  if [[ -z "${base_sha}" || -z "${head_sha}" || "${base_sha}" =~ ^0+$ ]] ||
    ! git cat-file -e "${base_sha}^{commit}" 2>/dev/null ||
    ! git cat-file -e "${head_sha}^{commit}" 2>/dev/null; then
    change_source=safe-default
    mark_full_validation
  else
    changed_files="${RUNNER_TEMP}/networkcore-ci-changed-files.txt"
    if ! git diff --no-renames --name-only -z --diff-filter=ACMRDTUXB "${diff_args[@]}" > "${changed_files}"; then
      change_source=safe-default
      mark_full_validation
    else
      while IFS= read -r -d '' path; do
        [[ -n "${path}" ]] || continue
        changed_file_count=$((changed_file_count + 1))
        recognized=false

        case "${path}" in
          *.md|docs/*)
            mark docs
            recognized=true
            ;;
        esac

        # Contract fixtures and schemas under docs/contracts/ are read by Rust tests (include_bytes! in
        # crates/control-domain/tests/maintenance_contracts.rs), so a change runs the Rust jobs.
        case "${path}" in
          docs/contracts/*)
            mark rust
            recognized=true
            ;;
        esac

        case "${path}" in
          AGENT.md|AGENTS.md|CLAUDE.md|CONTRIBUTING.md|README.md|ROADMAP.md|TODO.md|CHANGELOG.md|docs/ci-cd-policy.md|.github/copilot-instructions.md)
            mark governance
            recognized=true
            ;;
        esac

        case "${path}" in
          .github/workflows/*|.github/scripts/*|.github/dependabot.yml|.github/code-limits.toml|.github/artifact-budget.toml)
            mark workflow
            mark full_matrix
            recognized=true
            ;;
        esac

        case "${path}" in
          Cargo.toml|Cargo.lock|deny.toml|rust-toolchain|rust-toolchain.toml)
            mark rust
            mark full_matrix
            recognized=true
            ;;
          crates/*|apps/*/Cargo.toml|apps/*/build.rs|apps/*/src/*|apps/*/tests/*|third_party/*)
            if [[ "${path}" != *.md ]]; then
              mark rust
              recognized=true
            fi
            ;;
        esac

        case "${path}" in
          crates/platform-windows/*|crates/platform-linux/*|crates/platform-ios/*)
            ;;
          crates/*|third_party/*)
            if [[ "${path}" != *.md ]]; then
              mark full_matrix
            fi
            ;;
        esac

        case "${path}" in
          go.mod|*/go.mod|go.sum|*/go.sum|*.go|*/go.work|go.work)
            mark go
            mark full_matrix
            recognized=true
            ;;
        esac

        case "${path}" in
          apps/windows-cli/*|crates/platform-windows/*)
            mark windows
            recognized=true
            ;;
        esac

        case "${path}" in
          apps/linux-cli/*|crates/platform-linux/*|docs/architecture/linux-*|docs/release-strategy.md|apps/mesh-node/openwrt/*)
            mark linux
            recognized=true
            ;;
        esac

        case "${path}" in
          crates/platform-ios/*|*.swift|*/Package.swift|Package.swift|*.xcodeproj/*|*.xcworkspace/*|*.entitlements|*/PrivacyInfo.xcprivacy|PrivacyInfo.xcprivacy|.github/workflows/*ios*|.github/workflows/*apple*)
            mark ios
            mark apple
            recognized=true
            ;;
        esac

        case "${path}" in
          .github/workflows/release.yml|docs/release-strategy.md|docs/manual-intervention.md|docs/architecture/*release*|docs/architecture/linux-package-*|LICENSE|Cargo.lock)
            mark release_sensitive
            mark full_matrix
            recognized=true
            ;;
        esac

        if [[ "${recognized}" == false ]]; then
          mark unknown
          mark full_matrix
        fi
      done < "${changed_files}"
    fi
  fi
fi

# A Rust path without a platform owner is shared by default and needs all runners.
if [[ "${rust}" == true && "${windows}" == false && "${linux}" == false && "${apple}" == false ]]; then
  full_matrix=true
fi

matrix_json() {
  local include_ubuntu="$1"
  local include_macos="$2"
  local include_windows="$3"
  local entries=()

  if [[ "${include_ubuntu}" == true ]]; then
    entries+=('{"os":"ubuntu-latest","timeout":30}')
  fi
  if [[ "${include_macos}" == true ]]; then
    entries+=('{"os":"macos-26","timeout":40}')
  fi
  if [[ "${include_windows}" == true ]]; then
    entries+=('{"os":"windows-latest","timeout":45}')
  fi
  if [[ "${#entries[@]}" -eq 0 ]]; then
    entries+=('{"os":"ubuntu-latest","timeout":30}')
  fi

  local joined
  joined="$(IFS=,; echo "${entries[*]}")"
  printf '{"include":[%s]}' "${joined}"
}

if [[ "${full_matrix}" == true ]]; then
  run_ubuntu=true
  run_macos=true
  run_windows=true
else
  run_ubuntu=false
  run_macos=false
  run_windows=false
  if [[ "${linux}" == true ]]; then run_ubuntu=true; fi
  if [[ "${apple}" == true || "${ios}" == true ]]; then run_macos=true; fi
  if [[ "${windows}" == true ]]; then run_windows=true; fi
fi

# GitHub-hosted macOS runs only in the nightly run and in release validation: tags,
# pushes to release/*, and manual runs on main or release/* (the nightly run is a manual run on main). Never on pull_request,
# merge_group, ordinary pushes to main or manual runs on other branches.
macos=false
if [[ "${ref_type}" == tag ]]; then
  macos=true
elif [[ "${ref_type_branch}" == true && "${ref_name}" == release/* &&
        ( "${event_name}" == push || "${event_name}" == workflow_dispatch ) ]]; then
  macos=true
elif [[ "${ref_type_branch}" == true && "${ref_name}" == main && "${event_name}" == workflow_dispatch ]]; then
  macos=true
fi
if [[ "${macos}" != true ]]; then
  run_macos=false
fi

validation_matrix="$(matrix_json "${run_ubuntu}" "${run_macos}" "${run_windows}")"

# mesh-node-desktop: one macOS job builds both Apple targets; Windows keeps one job per target.
desktop_entries=()
if [[ "${macos}" == true ]]; then
  desktop_entries+=('{"os":"macos-26","label":"macos","targets":"aarch64-apple-darwin x86_64-apple-darwin","timeout":70}')
fi
desktop_entries+=('{"os":"windows-latest","label":"x86_64-pc-windows-msvc","targets":"x86_64-pc-windows-msvc","timeout":40}')
desktop_entries+=('{"os":"windows-latest","label":"aarch64-pc-windows-msvc","targets":"aarch64-pc-windows-msvc","timeout":40}')
desktop_joined="$(IFS=,; echo "${desktop_entries[*]}")"
desktop_matrix="$(printf '{"include":[%s]}' "${desktop_joined}")"

groups=()
for group in docs governance go rust windows linux ios apple workflow release_sensitive full_matrix unknown; do
  if [[ "${!group}" == true ]]; then
    groups+=("${group}")
  fi
done
if [[ "${#groups[@]}" -eq 0 ]]; then
  groups+=(none)
fi
group_list="$(IFS=,; echo "${groups[*]}")"

{
  echo "docs=${docs}"
  echo "governance=${governance}"
  echo "go=${go}"
  echo "rust=${rust}"
  echo "windows=${windows}"
  echo "linux=${linux}"
  echo "ios=${ios}"
  echo "apple=${apple}"
  echo "workflow=${workflow}"
  echo "release_sensitive=${release_sensitive}"
  echo "full_matrix=${full_matrix}"
  echo "unknown=${unknown}"
  echo "change_source=${change_source}"
  echo "changed_file_count=${changed_file_count}"
  echo "groups=${group_list}"
  echo "validation_matrix=${validation_matrix}"
  echo "desktop_matrix=${desktop_matrix}"
  echo "macos=${macos}"
  echo "verified_by_merge_queue=${verified_by_merge_queue}"
} >> "${GITHUB_OUTPUT}"

echo "change-source=${change_source}"
echo "changed-file-count=${changed_file_count}"
echo "changed-groups=${group_list}"
echo "validation-matrix=${validation_matrix}"
echo "desktop-matrix=${desktop_matrix}"
echo "macos=${macos} verified-by-merge-queue=${verified_by_merge_queue:-none}"
