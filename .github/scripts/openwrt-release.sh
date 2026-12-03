#!/usr/bin/env bash
# OpenWrt package publication for an already validated release version.
set -euo pipefail

publish_openwrt() {
  [[ "$1" != v0.4.* ]]
}

release_assets() {
  local version="$1" directory="$2" manifest
  manifest="anixops-mesh-${version}-openwrt-SHA256SUMS"
  [[ -f "${directory}/${manifest}" ]] || return 0

  # A validation-only line still verifies the same release artifact.
  (cd "${directory}" && sha256sum -c "${manifest}") >&2 || return 1
  if publish_openwrt "${version}"; then
    printf '%s/%s\n' "${directory}" "${manifest}"
    awk -v directory="${directory}" '{ print directory "/" $2 }' "${directory}/${manifest}"
  fi
}

self_test() (
  local directory version assets manifest
  directory="$(mktemp -d)"
  trap 'rm -rf "${directory}"' EXIT
  printf 'program package\n' > "${directory}/anixops-mesh.ipk"
  printf 'web interface package\n' > "${directory}/luci-app-anixops-mesh.apk"
  for version in v0.4.0 v0.4.0-rc.1 v0.4.1 v0.5.0-rc.1 v0.5.0 v0.3.1 v0.40.0; do
    manifest="anixops-mesh-${version}-openwrt-SHA256SUMS"
    (cd "${directory}" && sha256sum anixops-mesh.ipk luci-app-anixops-mesh.apk > "${manifest}")
    assets="$(release_assets "${version}" "${directory}")"
    case "${version}" in
      v0.4.*)
        test "$(bash "$0" publish "${version}")" = false
        test -z "${assets}"
        ;;
      *)
        test "$(bash "$0" publish "${version}")" = true
        test "${assets}" = "$(printf '%s/%s\n' "${directory}" "${manifest}" \
          "${directory}" anixops-mesh.ipk "${directory}" luci-app-anixops-mesh.apk)"
        ;;
    esac
  done
  printf 'damaged\n' > "${directory}/anixops-mesh.ipk"
  if release_assets v0.4.0 "${directory}" >/dev/null 2>&1; then
    echo '::error::OpenWrt release validation accepted a corrupt 0.4 package.' >&2
    exit 1
  fi
  echo 'OpenWrt release asset contracts passed.'
)

case "${1:-}" in
  publish)
    if publish_openwrt "$2"; then echo true; else echo false; fi
    ;;
  assets) release_assets "$2" "$3" ;;
  --self-test) self_test ;;
  *) echo "usage: $0 publish VERSION | assets VERSION DIRECTORY | --self-test" >&2; exit 2 ;;
esac
