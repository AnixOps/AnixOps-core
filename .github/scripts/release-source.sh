#!/usr/bin/env bash
# Shared version and ref policy for Release and Release tag.

release_error() {
  echo "::error::$*" >&2
  return 1
}

parse_release_version() {
  local version="$1"
  local pattern='^v([0-9]+)\.([0-9]+)\.([0-9]+)(-(alpha|beta|rc)\.([1-9][0-9]*))?$'
  if [[ ! "${version}" =~ ${pattern} ]]; then
    release_error 'Release version must match vMAJOR.MINOR.PATCH or end in -alpha.N, -beta.N, or -rc.N.'
    return 1
  fi

  maintenance_branch="release/${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
  release_minor="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
  release_channel="${BASH_REMATCH[5]}"
  local sequence="${BASH_REMATCH[6]}" limit
  release_kind=stable
  case "${release_channel}" in
    '') return 0 ;;
    alpha) limit=499 ;;
    beta) limit=399 ;;
    rc) limit=98 ;;
  esac
  release_kind=prerelease
  # Bound the length before converting to a Bash integer.
  if (( ${#sequence} > ${#limit} )) || (( 10#${sequence} > limit )); then
    release_error "${release_channel} release sequence must be between 1 and ${limit} for Windows Installer version ordering."
  fi
}

resolve_release_tag() {
  local tag="refs/tags/$1" refs
  refs="$(git ls-remote "$2" "${tag}" "${tag}^{}")" || return 1
  awk -v tag="${tag}" '$2 == tag { target = $1 } $2 == tag "^{}" { peeled = $1 }
    END { print (peeled ? peeled : target) }' <<< "${refs}"
}

validate_release_source() {
  is_tag_release=false
  case "${RELEASE_EVENT}:${RELEASE_REF_TYPE}" in
    workflow_dispatch:branch)
      if [[ "${RELEASE_REF_NAME}" != main && "${RELEASE_REF_NAME}" != "${maintenance_branch}" ]]; then
        release_error "Release validation must run from main or ${maintenance_branch}."
        return 1
      fi
      if [[ -n "${RELEASE_EXPECTED_SHA}" ]]; then
        release_error 'expected_sha is reserved for tag dispatches.'
        return 1
      fi
      ;;
    workflow_dispatch:tag)
      if [[ "${RELEASE_ACTOR}" != 'github-actions[bot]' ]]; then
        release_error 'Start an Actions-created tag release from the Release tag workflow.'
        return 1
      fi
      if [[ ! "${RELEASE_EXPECTED_SHA}" =~ ^[0-9a-f]{40}$ || "${RELEASE_EXPECTED_SHA}" != "${RELEASE_SHA}" ]]; then
        release_error 'Tag dispatch must specify the exact commit of the tag.'
        return 1
      fi
      is_tag_release=true
      ;;
    push:tag) is_tag_release=true ;;
    *)
      release_error 'Release must be started by a tag push or a supported workflow dispatch.'
      return 1
      ;;
  esac

  if [[ "${is_tag_release}" == true && "${RELEASE_VERSION}" != "${RELEASE_REF_NAME}" ]]; then
    release_error 'Release version must match the tag name.'
  fi
}
