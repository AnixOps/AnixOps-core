#!/usr/bin/env bash
# Makes the OpenWrt router image of P11 (docs/mesh-e2e.md): the official
# x86_64 root file system image, pinned by digest, with the release
# dependencies of the mesh package installed (openwrt-deps.sh), committed
# under a local tag. The package itself is installed by the scenario, on a
# fresh container per round.
#
#   openwrt-prepare.sh IMAGE TAG

set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 IMAGE TAG" >&2
  exit 2
fi
image="$1"
tag="$2"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
name="anixops-p11-prepare-$$"

cleanup() {
  docker rm -f "${name}" > /dev/null 2>&1 || true
}
trap cleanup EXIT

docker run --name "${name}" -v "${here}:/lab:ro" "${image}" /bin/sh /lab/openwrt-deps.sh
docker commit "${name}" "${tag}"
docker image inspect "${tag}" > /dev/null
echo "made ${tag} from ${image}"
