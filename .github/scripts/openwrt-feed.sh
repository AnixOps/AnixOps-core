#!/usr/bin/env bash
# Builds, signs and verifies the OpenWrt package feed (docs/deploy/openwrt.md,
# "签名的软件源"), and makes throwaway keys for the feed test.
#
#   openwrt-feed.sh build PKG_DIR OUT_DIR
#   openwrt-feed.sh keygen KEY_DIR
#
# build takes the packages of package-openwrt.sh (PKG_DIR holds
# anixops-mesh_<version>_<arch>.ipk and .apk for each architecture, and the
# arch-independent luci-app-anixops-mesh and anixops-mesh-keyring in both
# formats) and writes the site that GitHub Pages serves:
#
#   OUT_DIR/openwrt/opkg/<arch>/   Packages, Packages.gz, Packages.sig, *.ipk
#   OUT_DIR/openwrt/apk/<arch>/    packages.adb (signed), *.apk
#   OUT_DIR/keys/usign/<fingerprint>, OUT_DIR/keys/apk/*.pem, fingerprints.txt
#   OUT_DIR/index.html
#
# One feed line per device is enough: each architecture directory also holds
# the arch-independent packages ("all" for opkg, "noarch" for apk).
#
# Tools (nothing is invented here; a wrong flag fails the run):
#   opkg index  Packages is written by this script in the format of OpenWrt's
#               scripts/ipkg-make-index.sh (the control file of each ipk plus
#               Filename, Size and SHA256sum); Packages.gz is gzip of it;
#               Packages.sig is `usign -S -m Packages -s KEY -x Packages.sig`
#               of the usign in an OpenWrt root file system (USIGN_IMAGE).
#   apk index   `apk mkndx --allow-untrusted --sign-key KEY.pem --output
#               packages.adb *.apk` of apk-tools 3 in APK_IMAGE (the options
#               of OpenWrt's package/Makefile; --sign-key is apk's generation
#               option of mkpkg, mkndx and adbsign).
#
# Environment (build):
#   FEED_USIGN_SECRET_KEY   file with the usign secret key
#   FEED_APK_SIGNING_KEY    file with the ECDSA P-256 private key (PEM)
#   FEED_KEYS_DIR           the public keys, usign/<fingerprint> and apk/*.pem
#                           (default apps/mesh-node/openwrt/keys)
#   USIGN_IMAGE, APK_IMAGE  digest-pinned images (OpenWrt rootfs, Alpine)
#   FEED_BASE_URL           where the site is served (index.html only)
#
# The build fails, never skips, when a key is missing, when a committed public
# key is malformed, or when a signature made here does not verify against the
# committed public keys: the verification at the end is what the clients do
# (usign -V -P KEYS_DIR, apk with --keys-dir) and it must also fail without
# the keys.

set -euo pipefail

fail() {
  echo "::error::$*" >&2
  exit 1
}

repo="$(git rev-parse --show-toplevel)"
keys_dir="${FEED_KEYS_DIR:-${repo}/apps/mesh-node/openwrt/keys}"
base_url="${FEED_BASE_URL:-https://anixops.github.io/AnixOps-core}"
base_url="${base_url%/}"

# usign_docker [DOCKER_ARGS...] -- USIGN_ARGS...: usign of the OpenWrt root
# file system, without network, as the calling user.
usign_docker() {
  local docker_args=()
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do
    docker_args+=("$1")
    shift
  done
  shift
  docker run --rm --network none --user "$(id -u):$(id -g)" \
    "${docker_args[@]}" "${USIGN_IMAGE}" usign "$@"
}

# usign_fingerprint PUBKEY_FILE: the key's fingerprint (16 hex digits).
usign_fingerprint() {
  local file="$1" fingerprint
  fingerprint="$(usign_docker -v "${file}:/key:ro" -- -F -p /key)"
  [[ "${fingerprint}" =~ ^[0-9a-f]{16}$ ]] || fail "usign -F gave '${fingerprint}' for ${file}, not a fingerprint"
  echo "${fingerprint}"
}

# spki_sha256 PEM_FILE: SHA-256 of the DER public key (the fingerprint the
# documentation gives for the apk key).
spki_sha256() {
  openssl pkey -pubin -in "$1" -outform DER | sha256sum | cut -d' ' -f1
}

# --- keygen ---------------------------------------------------------------

keygen() {
  local dir="$1" fingerprint
  : "${USIGN_IMAGE:?USIGN_IMAGE is not set}"
  mkdir -p "${dir}/keys/usign" "${dir}/keys/apk"
  dir="$(cd "${dir}" && pwd)"
  usign_docker -v "${dir}:/w" -- -G -c "AnixOps feed test key" -s /w/usign.sec -p /w/usign.pub
  fingerprint="$(usign_fingerprint "${dir}/usign.pub")"
  mv "${dir}/usign.pub" "${dir}/keys/usign/${fingerprint}"
  (umask 077 && openssl ecparam -name prime256v1 -genkey -noout -out "${dir}/apk.pem")
  openssl ec -in "${dir}/apk.pem" -pubout -out "${dir}/keys/apk/anixops-mesh-feed.pem" 2> /dev/null
  echo "wrote keys to ${dir} (usign ${fingerprint})"
}

# --- build ----------------------------------------------------------------

# apk_version FILE_VERSION: the apk spelling of the version in a file name
# (0.5.0-r1 stays, 0.5.0-rc.1-r1 is 0.5.0_rc1-r1 as package-openwrt.sh writes).
apk_version() {
  if [[ "$1" =~ ^([0-9]+\.[0-9]+\.[0-9]+)-(alpha|beta|rc)\.([0-9]+)-r1$ ]]; then
    echo "${BASH_REMATCH[1]}_${BASH_REMATCH[2]}${BASH_REMATCH[3]}-r1"
  elif [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+-r1$ ]]; then
    echo "$1"
  else
    fail "unexpected package version '$1'"
  fi
}

# split_name FILE: sets name, version and arch from NAME_VERSION_ARCH.EXT.
split_name() {
  local base rest
  base="$(basename "$1")"
  base="${base%.*}"
  name="${base%%_*}"
  rest="${base#*_}"
  version="${rest%%_*}"
  arch="${rest#*_}"
}

# opkg_index DIR: Packages, Packages.gz of the ipk files in DIR.
opkg_index() {
  (
    cd "$1"
    export LC_ALL=C
    : > Packages
    local ipk control file_name file_version file_arch want_version
    for ipk in ./*.ipk; do
      ipk="${ipk#./}"
      control="$(tar -xzOf "${ipk}" ./control.tar.gz | tar -xzOf - ./control)"
      # The control file must say what the file name says (a pre-release
      # version is spelled with a tilde in it, as package-openwrt.sh writes).
      file_name="${ipk%%_*}"
      file_version="${ipk#*_}"
      file_version="${file_version%%_*}"
      file_arch="${ipk#*_*_}"
      file_arch="${file_arch%.ipk}"
      want_version="$(printf '%s' "${file_version}" | sed -E 's/-(alpha|beta|rc)\.([0-9]+)-r1$/~\1.\2-r1/')"
      printf '%s\n' "${control}" | grep -Fxq "Package: ${file_name}" || fail "${ipk}: Package in the control file is not ${file_name}"
      printf '%s\n' "${control}" | grep -Fxq "Version: ${want_version}" || fail "${ipk}: Version in the control file is not ${want_version}"
      printf '%s\n' "${control}" | grep -Fxq "Architecture: ${file_arch}" || fail "${ipk}: Architecture in the control file is not ${file_arch}"
      {
        printf '%s\n' "${control}"
        echo "Filename: ${ipk}"
        echo "Size: $(stat -c %s "${ipk}")"
        echo "SHA256sum: $(sha256sum "${ipk}" | cut -d' ' -f1)"
        echo
      } >> Packages
    done
    gzip -9n -c Packages > Packages.gz
  )
}

build() {
  local pkg_dir="$1" out_dir="$2"
  : "${FEED_USIGN_SECRET_KEY:?FEED_USIGN_SECRET_KEY is not set}"
  : "${FEED_APK_SIGNING_KEY:?FEED_APK_SIGNING_KEY is not set}"
  : "${USIGN_IMAGE:?USIGN_IMAGE is not set}"
  : "${APK_IMAGE:?APK_IMAGE is not set}"
  [ -s "${FEED_USIGN_SECRET_KEY}" ] || fail "the usign secret key is missing or empty (${FEED_USIGN_SECRET_KEY})"
  [ -s "${FEED_APK_SIGNING_KEY}" ] || fail "the apk signing key is missing or empty (${FEED_APK_SIGNING_KEY})"
  [ -d "${pkg_dir}" ] || fail "no package directory ${pkg_dir}"
  pkg_dir="$(cd "${pkg_dir}" && pwd)"
  mkdir -p "${out_dir}"
  out_dir="$(cd "${out_dir}" && pwd)"
  if [ -n "$(find "${out_dir}" -mindepth 1 -print -quit)" ]; then
    fail "${out_dir} is not empty"
  fi
  local secret_usign secret_apk
  secret_usign="$(cd "$(dirname "${FEED_USIGN_SECRET_KEY}")" && pwd)/$(basename "${FEED_USIGN_SECRET_KEY}")"
  secret_apk="$(cd "$(dirname "${FEED_APK_SIGNING_KEY}")" && pwd)/$(basename "${FEED_APK_SIGNING_KEY}")"

  # The committed public keys: present, well formed, usign files named by
  # their fingerprint (opkg and usign -P look them up by name).
  local key fingerprint
  local usign_keys=() apk_keys=()
  [ -d "${keys_dir}/usign" ] && [ -d "${keys_dir}/apk" ] || fail "no public keys in ${keys_dir} (usign/<fingerprint>, apk/*.pem): generate the keys and commit the public parts (docs/manual-intervention.md)"
  mapfile -t usign_keys < <(find "${keys_dir}/usign" -maxdepth 1 -type f | LC_ALL=C sort)
  mapfile -t apk_keys < <(find "${keys_dir}/apk" -maxdepth 1 -type f -name '*.pem' | LC_ALL=C sort)
  [ "${#usign_keys[@]}" -gt 0 ] || fail "no usign public key in ${keys_dir}/usign"
  [ "${#apk_keys[@]}" -gt 0 ] || fail "no apk public key (*.pem) in ${keys_dir}/apk"
  for key in "${usign_keys[@]}"; do
    head -n 1 "${key}" | grep -q '^untrusted comment:' || fail "${key} is not a usign public key"
    fingerprint="$(usign_fingerprint "${key}")"
    [ "$(basename "${key}")" = "${fingerprint}" ] || fail "${key} must be named by its fingerprint ${fingerprint}"
  done
  for key in "${apk_keys[@]}"; do
    openssl pkey -pubin -in "${key}" -noout || fail "${key} is not a public key"
    openssl ec -pubin -in "${key}" -noout -text 2> /dev/null | grep -Eq 'prime256v1|P-256' || fail "${key} is not an ECDSA P-256 key"
  done
  # The signing key's public part must be one of the committed keys.
  openssl ec -in "${secret_apk}" -noout -text 2> /dev/null | grep -Eq 'prime256v1|P-256' || fail "the apk signing key is not an ECDSA P-256 private key"
  local derived known=0
  derived="$(openssl ec -in "${secret_apk}" -pubout -outform DER 2> /dev/null | sha256sum | cut -d' ' -f1)"
  for key in "${apk_keys[@]}"; do
    if [ "$(spki_sha256 "${key}")" = "${derived}" ]; then
      known=1
    fi
  done
  [ "${known}" = 1 ] || fail "the apk signing key does not match any public key committed in ${keys_dir}/apk"

  # Packages: one version, both formats, each architecture complete.
  shopt -s nullglob
  local files=() file arches=() want_version=""
  local meta
  files=("${pkg_dir}"/*.ipk "${pkg_dir}"/*.apk)
  [ "${#files[@]}" -gt 0 ] || fail "no packages in ${pkg_dir}"
  local name version arch
  for file in "${files[@]}"; do
    split_name "${file}"
    case "${name}" in
      anixops-mesh | luci-app-anixops-mesh | anixops-mesh-keyring) ;;
      *) fail "unexpected package ${file}" ;;
    esac
    if [ -z "${want_version}" ]; then
      want_version="${version}"
    fi
    [ "${version}" = "${want_version}" ] || fail "${file} is version ${version}, the feed holds ${want_version}"
    if [ "${name}" = anixops-mesh ]; then
      meta=" ${arches[*]-} "
      case "${meta}" in
        *" ${arch} "*) ;;
        *) arches+=("${arch}") ;;
      esac
    else
      [ "${arch}" = all ] || fail "${file} must be architecture all"
    fi
  done
  [ "${#arches[@]}" -gt 0 ] || fail "no anixops-mesh package in ${pkg_dir}"
  local ext all_pkg
  for ext in ipk apk; do
    for all_pkg in luci-app-anixops-mesh anixops-mesh-keyring; do
      [ -s "${pkg_dir}/${all_pkg}_${want_version}_all.${ext}" ] || fail "${all_pkg}_${want_version}_all.${ext} is missing from ${pkg_dir}"
    done
    for arch in "${arches[@]}"; do
      [ -s "${pkg_dir}/anixops-mesh_${want_version}_${arch}.${ext}" ] || fail "anixops-mesh_${want_version}_${arch}.${ext} is missing from ${pkg_dir}"
    done
  done
  local apk_ver
  apk_ver="$(apk_version "${want_version}")"

  # The feed tree.
  local opkg_dir apk_dir
  for arch in "${arches[@]}"; do
    opkg_dir="${out_dir}/openwrt/opkg/${arch}"
    apk_dir="${out_dir}/openwrt/apk/${arch}"
    mkdir -p "${opkg_dir}" "${apk_dir}"
    for file in "anixops-mesh_${want_version}_${arch}.ipk" "luci-app-anixops-mesh_${want_version}_all.ipk" "anixops-mesh-keyring_${want_version}_all.ipk"; do
      cp "${pkg_dir}/${file}" "${opkg_dir}/${file}"
    done
    # apk finds the packages of an index next to it as NAME-VERSION.apk.
    cp "${pkg_dir}/anixops-mesh_${want_version}_${arch}.apk" "${apk_dir}/anixops-mesh-${apk_ver}.apk"
    cp "${pkg_dir}/luci-app-anixops-mesh_${want_version}_all.apk" "${apk_dir}/luci-app-anixops-mesh-${apk_ver}.apk"
    cp "${pkg_dir}/anixops-mesh-keyring_${want_version}_all.apk" "${apk_dir}/anixops-mesh-keyring-${apk_ver}.apk"
    opkg_index "${opkg_dir}"
    usign_docker -v "${opkg_dir}:/w" -v "${secret_usign}:/secret:ro" -- -S -m /w/Packages -s /secret -x /w/Packages.sig
    docker run --rm --network none \
      -v "${apk_dir}:/feed" -v "${secret_apk}:/secret/key.pem:ro" \
      -e "OWNER=$(id -u):$(id -g)" "${APK_IMAGE}" /bin/sh -euc '
        cd /feed
        apk mkndx --allow-untrusted --sign-key /secret/key.pem --output packages.adb ./*.apk
        chown "${OWNER}" packages.adb
      '
  done

  # Keys, fingerprints and the front page.
  mkdir -p "${out_dir}/keys/usign" "${out_dir}/keys/apk"
  : > "${out_dir}/fingerprints.txt"
  for key in "${usign_keys[@]}"; do
    cp "${key}" "${out_dir}/keys/usign/"
    echo "usign $(basename "${key}")  keys/usign/$(basename "${key}")" >> "${out_dir}/fingerprints.txt"
  done
  for key in "${apk_keys[@]}"; do
    cp "${key}" "${out_dir}/keys/apk/"
    echo "apk sha256:$(spki_sha256 "${key}")  keys/apk/$(basename "${key}")" >> "${out_dir}/fingerprints.txt"
  done
  touch "${out_dir}/.nojekyll"
  write_index "${out_dir}" "${want_version}" "${arches[@]}"

  verify "${out_dir}"
  echo "feed of ${want_version} for ${#arches[@]} architectures written to ${out_dir}"
}

write_index() { # OUT_DIR VERSION ARCH...
  local out_dir="$1" version="$2"
  shift 2
  {
    echo '<!doctype html>'
    echo '<html lang="zh-CN"><head><meta charset="utf-8">'
    echo '<meta name="viewport" content="width=device-width, initial-scale=1">'
    echo '<title>AnixOps OpenWrt feed</title></head><body>'
    echo '<h1>AnixOps OpenWrt feed</h1>'
    echo "<p>Version ${version}. Usage, key fingerprints and key rotation: docs/deploy/openwrt.md (签名的软件源) in the repository.</p>"
    echo '<ul>'
    echo '<li><a href="fingerprints.txt">fingerprints.txt</a>, <a href="keys/">keys</a></li>'
    echo '</ul>'
    echo '<pre>'
    echo "# opkg (OpenWrt 23.05, 24.10): /etc/opkg/customfeeds.conf"
    echo "src/gz anixops ${base_url}/openwrt/opkg/&lt;arch&gt;"
    echo
    echo "# apk (OpenWrt 25.12 and later): /etc/apk/repositories.d/customfeeds.list"
    echo "${base_url}/openwrt/apk/&lt;arch&gt;/packages.adb"
    echo '</pre>'
    echo "<p>Architectures: $*</p>"
    echo '</body></html>'
  } > "${out_dir}/index.html"
}

# verify OUT_DIR: what a client does, with the committed public keys, and
# the same without them (which must fail, or the check proves nothing).
verify() {
  local out_dir="$1" dir arch nokeys
  nokeys="$(mktemp -d)"
  for dir in "${out_dir}"/openwrt/opkg/*/; do
    arch="$(basename "${dir}")"
    gzip -dc "${dir}Packages.gz" | cmp - "${dir}Packages" || fail "${arch}: Packages.gz is not Packages"
    usign_docker -v "${dir}:/f:ro" -v "${keys_dir}/usign:/keys:ro" -- -V -P /keys -m /f/Packages -x /f/Packages.sig \
      || fail "${arch}: Packages.sig does not verify against the committed usign keys"
    if usign_docker -v "${dir}:/f:ro" -v "${nokeys}:/keys:ro" -- -V -P /keys -m /f/Packages -x /f/Packages.sig; then
      fail "${arch}: Packages.sig verified without any key"
    fi
  done
  docker run --rm --network none \
    -v "${out_dir}/openwrt/apk:/feed:ro" -v "${keys_dir}/apk:/keys:ro" -v "${nokeys}:/nokeys:ro" \
    "${APK_IMAGE}" /bin/sh -euc '
      for dir in /feed/*/; do
        arch="$(basename "${dir}")"
        set -- --no-network --no-cache --repositories-file /dev/null --arch "${arch}" -X "${dir}packages.adb"
        apk --keys-dir /keys "$@" list > /tmp/list
        cat /tmp/list
        grep -q "^anixops-mesh-[0-9]" /tmp/list || { echo "::error::${arch}: anixops-mesh is not in the index"; exit 1; }
        grep -q "^luci-app-anixops-mesh-[0-9]" /tmp/list || { echo "::error::${arch}: luci-app-anixops-mesh is not in the index"; exit 1; }
        grep -q "^anixops-mesh-keyring-[0-9]" /tmp/list || { echo "::error::${arch}: anixops-mesh-keyring is not in the index"; exit 1; }
        # Without the key the index must not be accepted.
        if apk --keys-dir /nokeys "$@" list 2>&1 | grep -q "^anixops-mesh-[0-9]"; then
          echo "::error::${arch}: the index was accepted without its key"
          exit 1
        fi
      done
    ' || fail "the apk index does not verify against the committed apk keys"
  rm -rf "${nokeys}"
}

case "${1:-}" in
  build)
    [ "$#" -eq 3 ] || fail "usage: $0 build PKG_DIR OUT_DIR"
    build "$2" "$3"
    ;;
  keygen)
    [ "$#" -eq 2 ] || fail "usage: $0 keygen KEY_DIR"
    keygen "$2"
    ;;
  *)
    echo "usage: $0 build PKG_DIR OUT_DIR | keygen KEY_DIR" >&2
    exit 2
    ;;
esac
