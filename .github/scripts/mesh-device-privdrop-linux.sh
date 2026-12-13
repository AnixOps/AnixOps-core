#!/usr/bin/env bash
# Linux: the device commands become the owner of their state directory
# (docs/deploy/mesh-device.md, "运行身份"; apps/mesh-node/src/privdrop.rs).
# Run as root on a GitHub-hosted runner, against a stand-in for Control
# (mesh-device-mock-control.py, private CA). Checks that
#   - enrollment, configuration and reporting go through a TCP relay
#     with end-to-end TLS, and its outage leaves the applied network up;
#   - a state directory of root and a missing one leave the program as it is;
#   - on a directory of a system user, enroll (token file only root reads),
#     device-config, device-status and device write only files that stay
#     owned by that user, and a link in place of the directory is refused;
#   - device-config reads only a regular file through the directory, prints
#     only what the firewall needs, and refuses a link, a pipe and a file
#     over 1 MiB without hanging or printing the target;
#   - a short-lived device-status and the running device have, in
#     /proc/<pid>/status, the user's Uid and Gid, no supplementary groups,
#     NoNewPrivs 1, inheritable and ambient sets equal to the kept set (empty
#     except for the device, which passes CAP_NET_ADMIN on to its nft
#     child), and (device only)
#     CapPrm = CapEff = CapBnd = CAP_NET_ADMIN;
#   - that one capability is enough to create the interface, its address
#     and flags (the network is let in by listing the device's own key, as
#     Control does after the first report);
#   - a user outside the socket's group keeps a 0600 socket.
#
#   sudo mesh-device-privdrop-linux.sh BINARY WORK_DIR

set -euo pipefail

binary="$(realpath "${1:?usage: $0 BINARY WORK_DIR}")"
work="$(realpath -m "${2:?usage: $0 BINARY WORK_DIR}")"
root="$(cd "$(dirname "$0")/../.." && pwd)"
user=anixops-privdrop
group=anixops-mesh
other=anixops-privdrop2
parent=/var/lib/anixops-privdrop-test
mock="${work}/mock"
net_admin=0000000000001000
none=0000000000000000
created_group=0
background=()

if [ "$(id -u)" -ne 0 ]; then
  echo "::error::run as root"
  exit 1
fi

dump() {
  local log
  for log in "${work}"/*.log "${work}/status.json"; do
    if [ -f "${log}" ]; then
      echo "--- ${log}"
      tail -n 40 "${log}"
    fi
  done
  return 0
}

fail() {
  echo "::error::$*"
  dump
  exit 1
}

cleanup() {
  for pid in "${background[@]}"; do
    kill "${pid}" 2>/dev/null || true
  done
  userdel "${user}" 2>/dev/null || true
  userdel "${other}" 2>/dev/null || true
  if [ "${created_group}" -eq 1 ]; then
    groupdel "${group}" 2>/dev/null || true
  fi
  groupdel "${other}" 2>/dev/null || true
  rm -rf "${parent}"
}
trap cleanup EXIT

wait_for() {
  local what="$1" tries="$2"
  shift 2
  for _ in $(seq "${tries}"); do
    if "$@"; then
      return 0
    fi
    sleep 1
  done
  fail "timed out waiting for ${what}"
}

# run CMD...: sets out, err and code without stopping the script.
out=""
err=""
code=0
run() {
  code=0
  out="$("$@" 2>"${work}/stderr.txt")" || code=$?
  err="$(cat "${work}/stderr.txt")"
}

# owned_by_user DIR: nothing under DIR belongs to anyone else.
owned_by_user() {
  local stray
  stray="$(find "$1" \( ! -user "${2:-${user}}" -o ! -group "${3:-${group}}" \) -print)"
  if [ -n "${stray}" ]; then
    fail "not owned by ${2:-${user}}:${3:-${group}}: ${stray}"
  fi
}

# field NAME TEXT: the values of a /proc/<pid>/status line, space separated.
field() {
  printf '%s\n' "$2" | awk -v key="$1:" '$1 == key { out = $2; for (i = 3; i <= NF; i++) out = out " " $i; print out }'
}

# switched PID: /proc/<pid>/status once the process has no_new_privs set,
# the last step of the switch.
switched() {
  local text
  for _ in $(seq 400); do
    text="$(cat "/proc/$1/status" 2>/dev/null || true)"
    if printf '%s\n' "${text}" | grep -q '^NoNewPrivs:[[:space:]]*1$'; then
      printf '%s\n' "${text}"
      return 0
    fi
    sleep 0.05
  done
  return 1
}

# expect_process WHAT UID GID CAPS TEXT
expect_process() {
  local what="$1" uid="$2" gid="$3" caps="$4" text="$5"
  [ "$(field Uid "${text}")" = "${uid} ${uid} ${uid} ${uid}" ] || fail "${what}: Uid is $(field Uid "${text}")"
  [ "$(field Gid "${text}")" = "${gid} ${gid} ${gid} ${gid}" ] || fail "${what}: Gid is $(field Gid "${text}")"
  [ -z "$(field Groups "${text}")" ] || fail "${what}: supplementary groups $(field Groups "${text}")"
  [ "$(field CapInh "${text}")" = "${caps}" ] || fail "${what}: CapInh is $(field CapInh "${text}")"
  [ "$(field CapPrm "${text}")" = "${caps}" ] || fail "${what}: CapPrm is $(field CapPrm "${text}")"
  [ "$(field CapEff "${text}")" = "${caps}" ] || fail "${what}: CapEff is $(field CapEff "${text}")"
  [ "$(field CapBnd "${text}")" = "${caps}" ] || fail "${what}: CapBnd is $(field CapBnd "${text}")"
  [ "$(field CapAmb "${text}")" = "${caps}" ] || fail "${what}: CapAmb is $(field CapAmb "${text}")"
  [ "$(field NoNewPrivs "${text}")" = "1" ] || fail "${what}: NoNewPrivs is $(field NoNewPrivs "${text}")"
}

echo "::group::Set up"
if ! getent group "${group}" >/dev/null; then
  groupadd --system "${group}"
  created_group=1
fi
useradd --system --gid "${group}" --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin "${user}"
useradd --system --user-group --no-create-home --home-dir /nonexistent \
  --shell /usr/sbin/nologin "${other}"
uid="$(id -u "${user}")"
gid="$(getent group "${group}" | cut -d: -f3)"
other_uid="$(id -u "${other}")"
other_gid="$(id -g "${other}")"
if [ "${uid}" -eq 0 ] || [ "${other_uid}" -eq 0 ]; then
  fail "a test user got uid 0"
fi

install -d -m 0755 "${parent}" "${work}"
chmod 0755 "${work}"
"${root}/.github/scripts/mesh-device-certs.sh" "${work}/certs"
install -m 0644 "${work}/certs/ca.pem" "${parent}/ca.pem"
mkdir -p "${mock}"
rm -f "${mock}/port"
python3 "${root}/.github/scripts/mesh-device-mock-control.py" \
  --cert "${work}/certs/leaf.pem" --key "${work}/certs/leaf.key" --dir "${mock}" \
  --relay-source 127.0.0.2 \
  >"${work}/mock.log" 2>&1 &
mock_pid="$!"
background+=("${mock_pid}")
wait_for "the mock Control" 20 test -s "${mock}/port"
mock_port="$(cat "${mock}/port")"
relay_port_file="${work}/relay.port"
relay_outage="${work}/relay-outage"
rm -f "${relay_port_file}" "${relay_outage}"
# Only the backend loads the TLS certificate. The relay's source address
# allows the backend to refuse the device's ordinary direct connections.
python3 - "${mock_port}" "${relay_port_file}" "${relay_outage}" >"${work}/relay.log" 2>&1 <<'PY' &
import asyncio
import sys
from pathlib import Path

origin_port = int(sys.argv[1])
port_file, outage = map(Path, sys.argv[2:])


async def copy_stream(reader, writer):
    while data := await reader.read(64 * 1024):
        writer.write(data)
        await writer.drain()
    writer.write_eof()


async def relay(reader, writer):
    try:
        if outage.exists():
            return
        origin_reader, origin_writer = await asyncio.open_connection(
            "127.0.0.1", origin_port, local_addr=("127.0.0.2", 0)
        )
        try:
            await asyncio.gather(
                copy_stream(reader, origin_writer), copy_stream(origin_reader, writer)
            )
        finally:
            origin_writer.close()
    except OSError:
        # A failed or disconnected stream closes the paired connection.
        pass
    finally:
        writer.close()


async def main():
    server = await asyncio.start_server(relay, "127.0.0.1", 0)
    async with server:
        port_file.write_text(str(server.sockets[0].getsockname()[1]), encoding="ascii")
        await server.serve_forever()


asyncio.run(main())
PY
background+=("$!")
wait_for "the Control TCP relay" 20 test -s "${relay_port_file}"
relay_port="$(cat "${relay_port_file}")"
control="https://localhost:${relay_port}"
printf 'mse_ci-smoke\n' >"${work}/credential"
chmod 0600 "${work}/credential"
# One network that waits for the device's own key to be listed.
interface_cidr="$(
  python3 - "${mock}/networks.json" "" <<'PY'
import json, sys

path, key = sys.argv[1], sys.argv[2]
network = {
    "id": "cn",
    "name": "mesh-cn",
    "kind": "managed",
    "secret": "ci-privdrop-secret-0123456789abcdef",
    "secure_mode": True,
    "cipher": "aes-gcm",
    "address": "10.150.128.9/16",
    "role": "access",
    "listen": [],
    # An access node needs a peer to connect to: a documentation address.
    "peers": [{"server": "192.0.2.1", "port": 11010, "transport": "tcp"}],
    "subnets": {"accept": [], "advertise": []},
    "routing": {"policy": "latency", "paths": []},
}
if key:
    network["native_keys"] = [key]
json.dump([network], open(path, "w", encoding="utf-8"))
print(network["address"])
PY
)"

# The backend still answers a verified TLS handshake directly, but never
# lets that connection reach the HTTP handlers.
python3 - "${mock_port}" "${parent}/ca.pem" <<'PY'
import http.client, ssl, sys

connection = http.client.HTTPSConnection(
    "localhost", int(sys.argv[1]), timeout=5,
    source_address=("127.0.0.1", 0), context=ssl.create_default_context(cafile=sys.argv[2]),
)
connection.connect()
try:
    connection.request("GET", "/api/v5/mesh/device/config")
    connection.getresponse()
except (http.client.RemoteDisconnected, BrokenPipeError, ConnectionResetError, ssl.SSLEOFError):
    pass
else:
    raise SystemExit("mock Control accepted a direct HTTP request")
finally:
    connection.close()
PY
run "${binary}" enroll --control "https://127.0.0.1:${relay_port}" --token-file "${work}/credential" \
  --state-dir "${parent}/wrong-host" --ca-file "${parent}/ca.pem" --latency cn=30
if [ "${code}" -ne 9 ] || ! grep -qi 'certificate' <<< "${err}"; then
  fail "expected TLS rejection for the wrong host through the relay: ${code}: ${err}"
fi
echo "::endgroup::"

echo "::group::A directory of root or a missing one: nothing changes"
install -d -m 0700 "${parent}/root-state"
run "${binary}" enroll --control "${control}" --token-file "${work}/credential" \
  --state-dir "${parent}/root-state" --ca-file "${parent}/ca.pem" --latency cn=30
[ "${code}" -eq 0 ] || fail "enroll on a directory of root: ${code}: ${err}"
if find "${parent}/root-state" ! -user root -print | grep -q .; then
  fail "enroll on a directory of root wrote files of another user"
fi
run "${binary}" device-status --state-dir "${parent}/missing"
[ "${code}" -eq 1 ] || fail "device-status on a missing directory: ${code}: ${err}"
printf '%s' "${err}" | grep -q '"error":"not_running"' || fail "unexpected error: ${err}"
echo "::endgroup::"

echo "::group::enroll on a directory of ${user}"
state="${parent}/state"
install -d -m 0700 -o "${user}" -g "${group}" "${state}"
# Only root reads the credential: the program reads it before it switches.
run "${binary}" enroll --control "${control}" --token-file "${work}/credential" \
  --state-dir "${state}" --ca-file "${parent}/ca.pem" --latency cn=30
[ "${code}" -eq 0 ] || fail "enroll: ${code}: ${err}"
owned_by_user "${state}"
for file in device.json token config.json; do
  [ "$(stat -c '%U:%G %a' "${state}/${file}")" = "${user}:${group} 600" ] \
    || fail "${file} is $(stat -c '%U:%G %a' "${state}/${file}")"
done
echo "::endgroup::"

echo "::group::device-config"
run "${binary}" device-config --state-dir "${state}"
[ "${code}" -eq 0 ] || fail "device-config: ${code}: ${err}"
printf '%s' "${out}" | grep -q 'ci-privdrop-secret' && fail "device-config printed the network secret"
python3 - "${out}" <<'PY'
import json, sys

view = json.loads(sys.argv[1])
assert list(view) == ["data", "region", "region_requests", "regions"], view
assert view["regions"] is False, view
assert view["region"] is None and view["region_requests"] == [], view
assert list(view["data"]) == ["networks"], view
networks = view["data"]["networks"]
assert len(networks) == 1, view
assert set(networks[0]) <= {"role", "listen", "subnets"}, networks[0]
assert networks[0]["role"] == "access", networks[0]
PY

# The fields the firewall reads, nothing more.
rich="${parent}/rich"
install -d -m 0700 -o "${user}" -g "${group}" "${rich}"
python3 - "${rich}/config.json" <<'PY'
import json, sys

network = {
    "id": "cn",
    "name": "mesh-cn",
    "kind": "managed",
    "native_keys": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="],
    "secret": "do-not-print-this-secret",
    "secure_mode": True,
    "cipher": "aes-gcm",
    "address": "10.150.1.1/16",
    "role": "full",
    "listen": [
        {"transport": "tcp", "port": 11010},
        {"transport": "udp", "port": 11010},
    ],
    "peers": [{"server": "edge-1.example.com", "port": 11010, "transport": "tcp"}],
    "subnets": {"accept": [], "advertise": ["192.168.1.0/24"]},
    "routing": {"policy": "latency", "paths": []},
}
json.dump({"data": {"networks": [network]}}, open(sys.argv[1], "w", encoding="utf-8"))
PY
chown "${user}:${group}" "${rich}/config.json"
chmod 0600 "${rich}/config.json"
run "${binary}" device-config --state-dir "${rich}"
[ "${code}" -eq 0 ] || fail "device-config (full node): ${code}: ${err}"
python3 - "${out}" <<'PY'
import json, sys

expected = {
    "data": {
        "networks": [
            {
                "role": "full",
                "listen": [
                    {"transport": "tcp", "port": 11010},
                    {"transport": "udp", "port": 11010},
                ],
                "subnets": {"advertise": ["192.168.1.0/24"]},
            }
        ]
    },
    "region": None,
    "region_requests": [],
    "regions": False,
}
assert json.loads(sys.argv[1]) == expected, sys.argv[1]
assert "secret" not in sys.argv[1] and "edge-1" not in sys.argv[1], sys.argv[1]
PY
owned_by_user "${rich}"

# The region switch comes from device.json; nothing else of that file does.
printf '%s' '{"schema_version":1,"control":"https://panel.example.com","device_id":5,"device_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","regions":true}' \
  >"${rich}/device.json"
chown "${user}:${group}" "${rich}/device.json"
chmod 0600 "${rich}/device.json"
run "${binary}" device-config --state-dir "${rich}"
[ "${code}" -eq 0 ] || fail "device-config with regions: ${code}: ${err}"
python3 - "${out}" <<'PY'
import json, sys

view = json.loads(sys.argv[1])
assert list(view) == ["data", "region", "region_requests", "regions"] and view["regions"] is True, sys.argv[1]
assert "AAAAAAAA" not in sys.argv[1] and "device_key" not in sys.argv[1], sys.argv[1]
PY
rm -f "${rich}/device.json"

# What a process of the service user could put in place of the file.
config="${rich}/config.json"
rm -f "${config}"
ln -s /etc/shadow "${config}"
run timeout 10 "${binary}" device-config --state-dir "${rich}"
[ "${code}" -eq 2 ] || fail "device-config on a link: ${code}: ${out}${err}"
printf '%s%s' "${out}" "${err}" | grep -q 'root:' && fail "device-config printed the target of a link"
rm -f "${config}"
mkfifo "${config}"
chown "${user}:${group}" "${config}"
run timeout 10 "${binary}" device-config --state-dir "${rich}"
[ "${code}" -eq 2 ] || fail "device-config on a pipe: ${code}: ${out}${err}"
rm -f "${config}"
head -c 1100000 /dev/zero | tr '\0' ' ' >"${config}"
chown "${user}:${group}" "${config}"
run timeout 10 "${binary}" device-config --state-dir "${rich}"
[ "${code}" -eq 2 ] || fail "device-config on a large file: ${code}: ${out}${err}"
rm -f "${config}"
# No configuration yet: no networks.
run "${binary}" device-config --state-dir "${rich}"
if [ "${code}" -ne 0 ] || [ "${out}" != '{"data":{"networks":[]},"region":null,"region_requests":[],"regions":false}' ]; then
  fail "device-config without a file: ${code}: ${out}${err}"
fi
echo "::endgroup::"

echo "::group::A link in place of the directory is refused"
ln -s "${rich}" "${parent}/link"
chown -h "${user}:${group}" "${parent}/link"
run "${binary}" device-status --state-dir "${parent}/link"
[ "${code}" -eq 2 ] || fail "device-status on a link: ${code}: ${err}"
printf '%s' "${err}" | grep -q '"error":"state"' || fail "unexpected error: ${err}"
echo "::endgroup::"

echo "::group::device-status: no capability, no way back"
hold="${parent}/hold"
install -d -m 0700 -o "${user}" -g "${group}" "${hold}"
python3 - "${hold}/status.sock" "${work}/holder-ready" "${uid}" "${gid}" <<'PY' &
import os, socket, sys, time

path, ready, uid, gid = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
server = socket.socket(socket.AF_UNIX)
server.bind(path)
os.chown(path, uid, gid)
os.chmod(path, 0o660)
server.listen(1)
open(ready, "w", encoding="ascii").write("ready")
connection, _ = server.accept()
time.sleep(3)
PY
background+=("$!")
wait_for "the stand-in status socket" 10 test -s "${work}/holder-ready"
"${binary}" device-status --state-dir "${hold}" >/dev/null 2>&1 &
client="$!"
text="$(switched "${client}")" || fail "device-status never switched"
expect_process "device-status" "${uid}" "${gid}" "${none}" "${text}"
wait "${client}" 2>/dev/null || true
echo "::endgroup::"

echo "::group::device: only CAP_NET_ADMIN"
"${binary}" device --state-dir "${state}" >"${work}/device.log" 2>&1 &
device="$!"
background+=("${device}")
# shellcheck disable=SC2317,SC2329 # called through wait_for
have_status() {
  "${binary}" device-status --state-dir "${state}" >"${work}/status.json" 2>/dev/null
}
wait_for "the status socket" 60 have_status
text="$(switched "${device}")" || fail "device never switched"
expect_process "device" "${uid}" "${gid}" "${net_admin}" "${text}"
[ "$(stat -c '%U:%G %a' "${state}/status.sock")" = "${user}:${group} 660" ] \
  || fail "status.sock is $(stat -c '%U:%G %a' "${state}/status.sock")"
owned_by_user "${state}"

# Control lists the device's own key after its first report; the stand-in
# gets it from the status.
device_key() {
  "${binary}" device-status --state-dir "${state}" 2>/dev/null | python3 -c '
import json, sys
keys = json.load(sys.stdin)["mesh"].get("static_keys") or []
print(keys[0]["static_key"] if keys else "")
'
}
key=""
for _ in $(seq 30); do
  key="$(device_key || true)"
  [ -n "${key}" ] && break
  sleep 1
done
[ -n "${key}" ] || fail "the device lists no static key"
python3 - "${mock}/networks.json" "${key}" <<'PY'
import json, sys

path, key = sys.argv[1], sys.argv[2]
networks = json.load(open(path, encoding="utf-8"))
networks[0]["native_keys"] = [key]
json.dump(networks, open(path, "w", encoding="utf-8"))
PY
interface_has_address() {
  ip -o -4 addr show dev anixmesh-0 2>/dev/null \
    | awk -v expected="${interface_cidr}" '$3 == "inet" && $4 == expected { found = 1 } END { exit !found }'
}

interface_is_up() {
  ip -o link show dev anixmesh-0 2>/dev/null | grep -Eq '<([^,>]+,)*UP[,>]'
}

# The device reads its configuration once a minute. It creates the link before
# assigning its address and bringing it up.
# shellcheck disable=SC2317,SC2329 # called through wait_for
have_interface() {
  kill -0 "${device}" 2>/dev/null || fail "the device ended before it made the interface"
  "${binary}" device-status --state-dir "${state}" >"${work}/status.json" 2>&1 || true
  interface_has_address && interface_is_up
}
wait_for "the virtual interface with address ${interface_cidr} and flag UP (CAP_NET_ADMIN only)" 180 have_interface
text="$(switched "${device}")" || fail "device lost its state"
expect_process "device with interface" "${uid}" "${gid}" "${net_admin}" "${text}"
owned_by_user "${state}"

# The interface can appear just before the newly accepted config is saved.
# Wait for that exact config and an accepted report before cutting the relay.
# shellcheck disable=SC2317,SC2329 # called through wait_for
have_relay_state() {
  have_status || return 1
  python3 - "${work}/status.json" "${state}/config.json" "${control}" "${key}" <<'PY'
import json, sys

with open(sys.argv[1], encoding="utf-8") as handle:
    device = json.load(handle)["device"]
with open(sys.argv[2], encoding="utf-8") as handle:
    [network] = json.load(handle)["data"]["networks"]
ready = (
    device["control"] == sys.argv[3]
    and device["control_state"] == "ok"
    and device["last_config"] is not None
    and device["last_report"] is not None
    and network.get("native_keys") == [sys.argv[4]]
)
sys.exit(0 if ready else 1)
PY
}
wait_for "accepted configuration and report through the TCP relay" 75 have_relay_state
config_digest="$(sha256sum "${state}/config.json")"
link_index="$(ip -o link show dev anixmesh-0 | cut -d: -f1)"

touch "${relay_outage}"
# shellcheck disable=SC2317,SC2329 # called through wait_for
have_relay_outage() {
  kill -0 "${device}" 2>/dev/null || fail "the device ended while its relay was unavailable"
  have_status && grep -q '"control_state":"unreachable"' "${work}/status.json"
}
# The normal config poll is every 60 seconds with up to 5 seconds of jitter.
wait_for "the running device to observe the relay outage" 75 have_relay_outage
kill -0 "${mock_pid}" || fail "the mock Control stopped during the relay outage"
[ "$(sha256sum "${state}/config.json")" = "${config_digest}" ] || fail "relay outage changed the saved configuration"
[ "$(ip -o link show dev anixmesh-0 | cut -d: -f1)" = "${link_index}" ] || fail "relay outage replaced the interface"
interface_has_address || fail "relay outage removed the interface address"
interface_is_up || fail "relay outage brought the interface down"
rm -f "${relay_outage}"

kill -TERM "${device}"
device_code=0
wait "${device}" || device_code=$?
[ "${device_code}" -eq 0 ] || fail "device ended with ${device_code}"
owned_by_user "${state}"
echo "::endgroup::"

echo "::group::A user outside the socket's group"
state2="${parent}/state2"
install -d -m 0700 -o "${other}" -g "${other}" "${state2}"
run "${binary}" enroll --control "${control}" --token-file "${work}/credential" \
  --state-dir "${state2}" --ca-file "${parent}/ca.pem" --latency cn=30
[ "${code}" -eq 0 ] || fail "enroll (second user): ${code}: ${err}"
owned_by_user "${state2}" "${other}" "${other}"
"${binary}" device --state-dir "${state2}" >"${work}/device2.log" 2>&1 &
device2="$!"
background+=("${device2}")
# shellcheck disable=SC2317,SC2329 # called through wait_for
have_status2() {
  "${binary}" device-status --state-dir "${state2}" >/dev/null 2>&1
}
wait_for "the second status socket" 60 have_status2
[ "$(stat -c '%U:%G %a' "${state2}/status.sock")" = "${other}:${other} 600" ] \
  || fail "status.sock is $(stat -c '%U:%G %a' "${state2}/status.sock")"
text="$(switched "${device2}")" || fail "the second device never switched"
expect_process "device (second user)" "${other_uid}" "${other_gid}" "${net_admin}" "${text}"
kill -TERM "${device2}"
wait "${device2}" || true
echo "::endgroup::"

echo "device identity switch test passed"
