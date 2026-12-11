#!/usr/bin/env bash
# Runs the mesh node installer (install-linux.sh on Linux, install-macos.sh on
# macOS) for real, as root, against the machine's service manager (systemd,
# launchd), with the downloads served by a local https origin whose private CA
# the installer trusts for the test (system CA store on Linux, CURL_CA_BUNDLE on macOS):
#   1. a build that cannot run the node yet (the real program: `run` is not in
#      its capabilities) is installed with its configuration and starts nothing;
#   2. first installation of a node build: service running the installed file;
#   3. installation over the running node with another build (another SHA-256):
#      the service was restarted and runs the new file;
#   4. a wrong SHA-256 ends before anything changes: files, definition and the
#      running process are the same;
#   5. a new build that does not start: the old program, configuration and
#      service definition are back and the old version runs again; on a fresh
#      machine nothing is left;
#   6. --uninstall removes the service definition and the program, runs
#      restore-host after the service has stopped, and keeps the
#      configuration; --uninstall --purge removes the configuration and state too;
#   7. takeover (the stand-in records its calls and a takeover record):
#      a. fresh machine, takeover data file, new build that does not start: the
#         takeover this run made is rolled back, exactly once;
#      b. machine already taken over (a successful install with a data file),
#         reinstall with the data file and a build that does not start: rollback
#         is NOT called, the old node runs again, the record is unchanged;
#      c. takeover exits 7: old files restored, nothing started, autostart
#         off (Linux not enabled, macOS label disabled); d. a normal
#         reinstall enables it again;
#   8. a previous/ left by an earlier run is never deleted unasked: the run is
#      refused and changes nothing; with --discard-previous it goes on.
#
# The real build does not list `run` yet, so the node builds of 2 to 6 are a
# small stand-in (mesh-node-installer-stub.c) that lists it: two good builds
# that differ in their version string (so in their SHA-256) and one whose
# `run` exits at once. The stand-in's restore-host records the service state at
# the time it runs. What the real restore-host undoes (nftables tables,
# forwarding) cannot be created without a running node, so the real program is
# only run with it (exit status) here.
#
# The stand-in also has import, takeover and rollback: they record each call
# in a log and keep a record file shaped like the real program's, so the
# installer's own checks on it run. What the real takeover stops and starts
# (other mesh programs on the host) is not covered.
# Needs passwordless sudo, cc, openssl and python3 (GitHub's runners).
#
#   mesh-node-installer-test.sh REAL_BINARY WORK_DIR

set -euo pipefail

real="${1:?usage: $0 REAL_BINARY WORK_DIR}"
work="${2:?usage: $0 REAL_BINARY WORK_DIR}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
scripts="${root}/.github/scripts"
marker=/tmp/anixops-installer-test-restore-host
takelog=/tmp/anixops-installer-test-takeover.log

case "$(uname -s)" in
  Linux)
    os=linux
    installer="${root}/apps/mesh-node/install/install-linux.sh"
    bin=/usr/local/bin/anixops-mesh
    config=/etc/anixops-mesh/mesh.json
    definition=/etc/systemd/system/anixops-mesh.service
    state=/var/lib/anixops-mesh
    status_cmd='systemctl is-active anixops-mesh.service || true'
    ;;
  Darwin)
    os=macos
    installer="${root}/apps/mesh-node/install/install-macos.sh"
    bin=/Library/AnixOps/mesh/bin/anixops-mesh
    config=/Library/AnixOps/mesh/mesh.json
    definition=/Library/LaunchDaemons/com.anixops.mesh.plist
    state=/Library/AnixOps/mesh/state
    status_cmd='if launchctl print system/com.anixops.mesh >/dev/null 2>&1; then echo loaded; else echo unloaded; fi'
    ;;
  *)
    echo "unsupported system" >&2
    exit 2
    ;;
esac

# Runs a command as root; its output is redirected by the caller into the
# runner's own log, which is meant to stay owned by the runner user.
# On macOS the installer's curl trusts the test CA through CURL_CA_BUNDLE: changing
# keychain trust (security add-trusted-cert) needs interactive authorization on
# macOS runners and hung the job, so the System keychain is never touched.
as_root() {
  if [ "${os}" = macos ]; then
    sudo env CURL_CA_BUNDLE="${work}/certs/ca.pem" "$@"
  else
    sudo "$@"
  fi
}

# bounded SECONDS COMMAND...: kills the command after the time limit (macOS has
# no timeout(1)), so cleanup can never hang the step.
bounded() {
  local secs="$1"
  shift
  if [ "${os}" = macos ]; then
    perl -e 'alarm shift; exec @ARGV' "$secs" "$@"
  else
    timeout "$secs" "$@"
  fi
}

fail() {
  echo "::error::$*"
  if [ -s "${work}/out.log" ]; then
    echo "--- last installer output"
    tail -n 30 "${work}/out.log"
  fi
  exit 1
}

sha_of() {
  if command -v sha256sum >/dev/null; then
    sha256sum | cut -d' ' -f1
  else
    shasum -a 256 | cut -d' ' -f1
  fi
}
file_sha() { sha_of <"$1"; }
root_sha() { sudo cat "$1" | sha_of; }

svc_known() {
  if [ "${os}" = linux ]; then
    systemctl cat anixops-mesh.service >/dev/null 2>&1
  else
    sudo launchctl print system/com.anixops.mesh >/dev/null 2>&1
  fi
}
svc_active() {
  if [ "${os}" = linux ]; then
    systemctl is-active --quiet anixops-mesh.service
  else
    sudo launchctl print system/com.anixops.mesh 2>/dev/null | grep -q 'state = running'
  fi
}
svc_pid() {
  if [ "${os}" = linux ]; then
    systemctl show -p MainPID anixops-mesh.service | cut -d= -f2
  else
    sudo launchctl print system/com.anixops.mesh 2>/dev/null |
      sed -n 's/^[[:space:]]*pid = \([0-9][0-9]*\)$/\1/p' | head -n 1
  fi
}
# The process runs the file that is installed now (not a replaced one).
runs_installed_file() {
  local pid="$1"
  if [ "${os}" = linux ]; then
    [ "$(sudo readlink "/proc/${pid}/exe")" = "${bin}" ]
  else
    [ "$(ps -p "${pid}" -o comm= | sed 's/[[:space:]]*$//')" = "${bin}" ]
  fi
}
installed_version() { sudo "${bin}" version; }
# Lines of the stand-in's call log that are exactly $1.
calls() {
  local n
  n="$(grep -cx -- "$1" "${takelog}" 2>/dev/null || true)"
  echo "${n:-0}"
}
profile_args() { echo "--profile-url https://localhost:$(cat "${work}/origin.port")/profile.json --profile-sha256 ${profile_sha}"; }
record="${state}/takeover/takeover.json"
# The record is pretty JSON; no steps is "steps": [].
record_steps() {
  local text
  text="$(sudo cat "${record}" | tr -d ' \n')"
  case "${text}" in
    *'"steps":[]'*) echo none ;;
    *) echo some ;;
  esac
}

# Files and process of the installation, as one line.
snapshot() {
  echo "bin=$(root_sha "${bin}") config=$(root_sha "${config}") definition=$(root_sha "${definition}") pid=$(svc_pid) active=$(svc_active && echo yes || echo no)"
}

# install_run NAME SHA [installer options...]: serves NAME from the origin.
status=0
install_run() {
  local name="$1" sum="$2"
  shift 2
  status=0
  as_root sh "${installer}" --binary-url "https://localhost:$(cat "${work}/origin.port")/${name}" \
    --binary-sha256 "${sum}" "$@" >"${work}/out.log" 2>&1 || status=$?
  cat "${work}/out.log"
}

expect_output() {
  grep -q -- "$1" "${work}/out.log" || fail "the installer did not say: $1"
}

reset_host() {
  bounded 120 sudo sh "${installer}" --uninstall >/dev/null 2>&1 || true
  if [ "${os}" = linux ]; then
    bounded 60 sudo rm -rf /etc/anixops-mesh "${state}" "${bin}" || true
  else
    bounded 60 sudo rm -rf /Library/AnixOps/mesh /Library/Logs/anixops-mesh.log || true
  fi
  bounded 60 sudo rm -f "${marker}" "${takelog}" || true
}

cleanup() {
  kill "${origin_pid:-0}" 2>/dev/null || true
  reset_host
  if [ "${os}" = linux ]; then
    bounded 60 sudo rm -f /usr/local/share/ca-certificates/anixops-installer-test.crt || true
    bounded 120 sudo update-ca-certificates --fresh >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

mkdir -p "${work}/web" "${work}/certs"

# Builds: the real program, two node builds that differ, one that fails.
cp "${real}" "${work}/web/real"
for version in 1 2; do
  cc -O1 -DVERSION="\"stub-${version}\"" -DMARKER="\"${marker}\"" -DTAKELOG="\"${takelog}\"" -DSTATUS_CMD="\"${status_cmd}\"" \
    "${scripts}/mesh-node-installer-stub.c" -o "${work}/web/stub-${version}"
done
cc -O1 -DVERSION='"stub-bad"' -DFAIL=1 -DMARKER="\"${marker}\"" -DTAKELOG="\"${takelog}\"" -DSTATUS_CMD="\"${status_cmd}\"" \
  "${scripts}/mesh-node-installer-stub.c" -o "${work}/web/stub-bad"
cc -O1 -DVERSION='"stub-take7"' -DTAKE7=1 -DMARKER="\"${marker}\"" -DTAKELOG="\"${takelog}\"" -DSTATUS_CMD="\"${status_cmd}\"" \
  "${scripts}/mesh-node-installer-stub.c" -o "${work}/web/stub-take7"
printf '{"profile_version":1}\n' >"${work}/web/profile.json"
profile_sha="$(file_sha "${work}/web/profile.json")"
real_sha="$(file_sha "${work}/web/real")"
v1_sha="$(file_sha "${work}/web/stub-1")"
v2_sha="$(file_sha "${work}/web/stub-2")"
bad_sha="$(file_sha "${work}/web/stub-bad")"
take7_sha="$(file_sha "${work}/web/stub-take7")"
[ "${v1_sha}" != "${v2_sha}" ] || fail "the two test builds are the same file"
printf '{"config_version":1,"marker":"first"}\n' >"${work}/config-1.json"
printf '{"config_version":1,"marker":"second"}\n' >"${work}/config-2.json"

# The origin and the private CA the machine trusts for this test.
"${scripts}/mesh-device-certs.sh" "${work}/certs"
if [ "${os}" = linux ]; then
  sudo cp "${work}/certs/ca.pem" /usr/local/share/ca-certificates/anixops-installer-test.crt
  sudo update-ca-certificates >/dev/null
fi
python3 -u "${scripts}/mesh-node-installer-origin.py" --cert "${work}/certs/leaf.pem" \
  --key "${work}/certs/leaf.key" --dir "${work}/web" --port-file "${work}/origin.port" \
  >"${work}/origin.log" 2>&1 &
origin_pid=$!
for _ in $(seq 60); do
  [ -s "${work}/origin.port" ] && break
  sleep 1
done
if [ ! -s "${work}/origin.port" ]; then
  echo "--- origin.log"
  cat "${work}/origin.log" || true
  ps -p "${origin_pid}" -o pid,stat,etime,command || true
  fail "the https origin did not start"
fi

reset_host

echo "::group::1. A build that cannot run the node yet"
install_run real "${real_sha}" --config "${work}/config-1.json"
[ "${status}" -eq 0 ] || fail "the installer failed for the real build (${status})"
expect_output "cannot run the node yet"
[ "$(root_sha "${bin}")" = "${real_sha}" ] || fail "the real program was not installed"
sudo test -f "${config}" || fail "the configuration was not installed"
[ ! -e "${definition}" ] || fail "a service definition was made for a build that cannot run"
svc_known && fail "a service exists for a build that cannot run"
sudo "${real}" restore-host >/dev/null || fail "the real restore-host failed"
echo "::endgroup::"
reset_host

echo "::group::2. First installation"
install_run stub-1 "${v1_sha}" --config "${work}/config-1.json"
[ "${status}" -eq 0 ] || fail "the first installation failed (${status})"
svc_active || fail "the service is not running"
pid1="$(svc_pid)"
runs_installed_file "${pid1}" || fail "the process does not run ${bin}"
[ "$(installed_version)" = stub-1 ] || fail "the installed version is not stub-1"
[ "$(root_sha "${config}")" = "$(file_sha "${work}/config-1.json")" ] || fail "the configuration differs"
sudo test ! -e "${state}/previous" || fail "the backup directory was left behind"
echo "::endgroup::"

echo "::group::3. Installation over the running node (another build)"
if [ "${os}" = linux ]; then
  before="$(snapshot)"
  for base in /run /var/run; do (
    path="${base}/anixops-mesh-bridge-active"
    if sudo test -e "${path}" || sudo test -L "${path}"; then fail "unexpected existing marker at ${path}"; fi
    if [ "${base}" = /run ]; then
      sudo sh -c 'set -C; printf "%s\n" legacy-test > "$1"' sh "${path}"
    else
      sudo ln -sT -- "${work}/missing-target" "${path}"
    fi
    trap 'sudo rm -f -- "${path}"' EXIT
    install_run stub-2 "${v2_sha}" --config "${work}/config-2.json"
    [ "${status}" -ne 0 ] || fail "the upgrade accepted a legacy marker at ${path}"
    expect_output "docs/manual-intervention[.]md#旧式主机锁与活动标记清理运维"
    [ "$(snapshot)" = "${before}" ] || fail "the refused upgrade changed the installation"
    if [ "${base}" = /run ]; then
      [ "$(sudo cat "${path}")" = legacy-test ] || fail "the legacy marker changed"
    else
      [ "$(sudo readlink "${path}")" = "${work}/missing-target" ] || fail "the legacy symlink changed"
    fi
  ); done
fi

install_run stub-2 "${v2_sha}" --config "${work}/config-2.json"
[ "${status}" -eq 0 ] || fail "the upgrade failed (${status})"
svc_active || fail "the service is not running after the upgrade"
pid2="$(svc_pid)"
[ -n "${pid2}" ] && [ "${pid2}" != "${pid1}" ] || fail "the service was not restarted (pid ${pid1} -> ${pid2})"
runs_installed_file "${pid2}" || fail "the process does not run the installed file"
[ "$(installed_version)" = stub-2 ] || fail "the installed version is not stub-2"
[ "$(root_sha "${bin}")" = "${v2_sha}" ] || fail "the program is not the new build"
[ "$(root_sha "${config}")" = "$(file_sha "${work}/config-2.json")" ] || fail "the configuration was not replaced"
sudo test ! -e "${state}/previous" || fail "the backup directory was left behind"
echo "::endgroup::"

echo "::group::4. A wrong SHA-256 changes nothing"
before="$(snapshot)"
install_run stub-1 0000000000000000000000000000000000000000000000000000000000000000 --config "${work}/config-1.json"
[ "${status}" -ne 0 ] || fail "the installer accepted a wrong SHA-256"
expect_output "checksum mismatch"
[ "$(snapshot)" = "${before}" ] || fail "the installation changed: ${before} -> $(snapshot)"
echo "::endgroup::"

echo "::group::5. A new build that does not start restores the old version"
before="$(snapshot)"
install_run stub-bad "${bad_sha}" --config "${work}/config-1.json"
[ "${status}" -ne 0 ] || fail "the installer reported success for a build that does not start"
expect_output "the previous version was restored and is running again"
svc_active || fail "the old service is not running again"
pid3="$(svc_pid)"
runs_installed_file "${pid3}" || fail "the process does not run the installed file"
[ "$(installed_version)" = stub-2 ] || fail "the old program was not put back"
after="$(snapshot)"
[ "${after%% pid=*}" = "${before%% pid=*}" ] || fail "files differ after the restore: ${before} -> ${after}"
sudo test ! -e "${state}/previous" || fail "the backup directory was left behind"
echo "::endgroup::"

echo "::group::5b. A new build that does not start on a fresh machine leaves nothing"
reset_host
install_run stub-bad "${bad_sha}" --config "${work}/config-1.json"
[ "${status}" -ne 0 ] || fail "the installer reported success for a build that does not start"
expect_output "this run created were removed"
[ ! -e "${definition}" ] || fail "the service definition was left"
svc_known && fail "the service was left"
sudo test ! -e "${bin}" || fail "the program was left"
sudo test ! -e "${config}" || fail "the configuration was left"
echo "::endgroup::"

echo "::group::6. Uninstall"
reset_host
install_run stub-1 "${v1_sha}" --config "${work}/config-1.json"
[ "${status}" -eq 0 ] || fail "the installation failed (${status})"
svc_active || fail "the service is not running"
as_root sh "${installer}" --uninstall >"${work}/out.log" 2>&1 || fail "the uninstall failed"
cat "${work}/out.log"
[ ! -e "${definition}" ] || fail "the service definition is still there"
svc_known && fail "the service is still known"
# restore-host ran, and after the service had stopped.
case "${os}" in
  linux) expected=inactive ;;
  macos) expected=unloaded ;;
esac
[ "$(sudo cat "${marker}" 2>/dev/null)" = "${expected}" ] \
  || fail "restore-host did not run after the service stopped ($(sudo cat "${marker}" 2>&1))"
sudo test -f "${config}" || fail "the configuration was not kept"
sudo test ! -e "${bin}" || fail "the program was left after the uninstall"
grep -q "configuration" "${work}/out.log" || fail "the uninstall did not say what was kept"
echo "::endgroup::"

echo "::group::6b. Uninstall --purge"
reset_host
install_run stub-1 "${v1_sha}" --config "${work}/config-1.json"
[ "${status}" -eq 0 ] || fail "the installation failed (${status})"
as_root sh "${installer}" --uninstall --purge >"${work}/out.log" 2>&1 || fail "the purging uninstall failed"
cat "${work}/out.log"
sudo test ! -e "${bin}" || fail "the program was left"
sudo test ! -e "${config}" || fail "--purge kept the configuration"
sudo test ! -e "${state}" || fail "--purge kept the state"
svc_known && fail "the service is still known"
echo "::endgroup::"

echo "::group::7a. Takeover this run made is rolled back when the new build does not start"
reset_host
# shellcheck disable=SC2046
install_run stub-bad "${bad_sha}" $(profile_args)
[ "${status}" -ne 0 ] || fail "the installer reported success for a build that does not start"
expect_output "this run created were removed"
[ "$(calls takeover)" = 1 ] || fail "takeover was called $(calls takeover) times, not once"
[ "$(calls rollback)" = 1 ] || fail "rollback was called $(calls rollback) times, not once"
[ "$(record_steps)" = none ] || fail "the takeover record still holds steps"
sudo test ! -e "${bin}" || fail "the program was left"
sudo test ! -e "${config}" || fail "the configuration was left"
echo "::endgroup::"

echo "::group::7b. An earlier takeover is kept when a reinstall does not start"
reset_host
# shellcheck disable=SC2046
install_run stub-1 "${v1_sha}" $(profile_args)
[ "${status}" -eq 0 ] || fail "the takeover installation failed (${status})"
svc_active || fail "the service is not running after the takeover installation"
[ "$(calls rollback)" = 0 ] || fail "rollback was called by a successful installation"
[ "$(record_steps)" = some ] || fail "the takeover left no record"
record_before="$(root_sha "${record}")"
before="$(snapshot)"
# shellcheck disable=SC2046
install_run stub-bad "${bad_sha}" $(profile_args)
[ "${status}" -ne 0 ] || fail "the installer reported success for a build that does not start"
expect_output "the previous version was restored and is running again"
expect_output "an earlier takeover was kept"
[ "$(calls rollback)" = 0 ] || fail "rollback undid the earlier takeover"
[ "$(root_sha "${record}")" = "${record_before}" ] || fail "the takeover record changed"
[ "$(record_steps)" = some ] || fail "the earlier takeover was undone"
svc_active || fail "the old service is not running again"
runs_installed_file "$(svc_pid)" || fail "the process does not run the installed file"
[ "$(installed_version)" = stub-1 ] || fail "the old program was not put back"
after="$(snapshot)"
[ "${after%% pid=*}" = "${before%% pid=*}" ] || fail "files differ after the restore: ${before} -> ${after}"
sudo test ! -e "${state}/previous" || fail "the backup directory was left behind"
echo "::endgroup::"

echo "::group::7c. Takeover exit 7: old files restored, nothing started, autostart off"
reset_host
install_run stub-1 "${v1_sha}" --config "${work}/config-1.json"
[ "${status}" -eq 0 ] || fail "the installation failed (${status})"
svc_active || fail "the service is not running after the installation"
before="$(snapshot)"
# shellcheck disable=SC2046
install_run stub-take7 "${take7_sha}" $(profile_args)
[ "${status}" -ne 0 ] || fail "the installer reported success after takeover exit 7"
expect_output "autostart at boot was turned off"
if [ "${os}" = linux ]; then
  expect_output "systemctl enable --now anixops-mesh"
else
  expect_output "launchctl enable system/com.anixops.mesh"
fi
svc_active && fail "the service is running after takeover exit 7"
if [ "${os}" = linux ]; then
  [ "$(systemctl is-enabled anixops-mesh.service 2>/dev/null || true)" != enabled ] || fail "the service is still enabled"
else
  sudo launchctl print-disabled system | grep -Eq '"com.anixops.mesh" => (disabled|true)' || fail "the label is not disabled"
fi
[ "$(installed_version)" = stub-1 ] || fail "the old program was not put back"
after="$(snapshot)"
[ "${after%% pid=*}" = "${before%% pid=*}" ] || fail "files differ after the restore: ${before} -> ${after}"
sudo test ! -e "${state}/previous" || fail "the backup directory was left behind"
echo "::endgroup::"

echo "::group::7d. A normal reinstall enables autostart again"
install_run stub-1 "${v1_sha}" --config "${work}/config-1.json"
[ "${status}" -eq 0 ] || fail "the reinstallation failed (${status})"
svc_active || fail "the service is not running after the reinstallation"
if [ "${os}" = linux ]; then
  [ "$(systemctl is-enabled anixops-mesh.service)" = enabled ] || fail "the service was not enabled again"
else
  sudo launchctl print-disabled system | grep -Eq '"com.anixops.mesh" => (disabled|true)' && fail "the label is still disabled"
fi
echo "::endgroup::"

echo "::group::8. A previous/ left behind is never deleted unasked"
reset_host
install_run stub-1 "${v1_sha}" --config "${work}/config-1.json"
[ "${status}" -eq 0 ] || fail "the installation failed (${status})"
sudo mkdir -m 0700 "${state}/previous"
echo precious | sudo tee "${state}/previous/keep" >/dev/null
before="$(snapshot)"
install_run stub-2 "${v2_sha}" --config "${work}/config-2.json"
[ "${status}" -ne 0 ] || fail "the installer ran over a previous/ it should have kept"
expect_output "discard-previous"
[ "$(snapshot)" = "${before}" ] || fail "the refused run changed the installation: ${before} -> $(snapshot)"
[ "$(sudo cat "${state}/previous/keep")" = precious ] || fail "the previous/ directory was changed"
[ "$(installed_version)" = stub-1 ] || fail "the program was replaced by a refused run"
install_run stub-2 "${v2_sha}" --config "${work}/config-2.json" --discard-previous
[ "${status}" -eq 0 ] || fail "the run with --discard-previous failed (${status})"
[ "$(installed_version)" = stub-2 ] || fail "the new program was not installed"
svc_active || fail "the service is not running"
sudo test ! -e "${state}/previous" || fail "the previous/ directory was left behind"
echo "::endgroup::"
echo "node installer test passed (${os})"
