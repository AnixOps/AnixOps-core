"""End-to-end check of the native mesh protocol (docs/mesh-e2e.md, section
"原生协议"): `anixcore` nodes built with the feature `mesh-native`, driven over
the management API as an Agent does, with `native_signer` standing in for the
panel.

  direct  two nodes on one segment
  relay   three nodes; A and B cannot reach each other, C relays

Each goes compatibility -> preparing -> active -> off. Must run as root.

With `--host`, a third scenario runs the embedded engine of a client against a
node (`native_embedded.py`).
"""

import argparse
import base64
import json
import os
import subprocess
import time

import native_signer
from lab import Lab, LabError, wait_listening

NETWORK = "eu"
TAG = f"mesh-{NETWORK}"
WAN = "198.18.1"
ADDRESSES = {"A": "10.144.1.1", "B": "10.144.1.2", "C": "10.144.1.3"}
RESOLVER = "10.144.1.254"
COMPAT_PORT, NATIVE_PORT = 11010, 11020
CAPABILITY = "mesh_native_protocol_v1"
# Host names only the graph has: an answer for one comes from the native plane.
GRAPH_NAMES = {"A": "a-native", "B": "b-native", "C": "c-native"}
STREAM_PORT = 8080
REACH = 45
RELAY_REACH = 90  # link sessions, route announcements, then the handshake
HERE = os.path.dirname(os.path.abspath(__file__))


def compat_config(lab, name, names, hub):
    """The network item of `PUT /v1/mesh` without a `native` section. Every
    node but `hub` connects to `hub`."""
    private, _ = lab.key(name)
    peers = []
    if name != hub:
        server = lab.machines[hub.lower()].addresses["wan"]
        peers = [{"server": server, "port": COMPAT_PORT, "transport": "tcp"}]
    return {
        "tag": TAG,
        "config_version": 1,
        "network": {"name": NETWORK, "secret": "native-e2e-network-secret", "kind": "managed",
                    "native_keys": [lab.key(member)[1] for member in names]},
        "node": {"address": f"{ADDRESSES[name]}/24", "role": "full", "hostname": name,
                 "private_key": private,
                 "listen": [{"transport": "tcp", "port": COMPAT_PORT},
                            {"transport": "udp", "port": COMPAT_PORT}]},
        "peers": peers,
        "dns": {"enabled": True, "suffix": "mesh.internal", "region": NETWORK,
                "resolver_address": RESOLVER, "names": []},
    }


def section(state):
    if state == "off":
        return {"state": "off"}
    return {"state": state, "network_id": native_signer.NETWORK_ID.hex(),
            "ca_key_hash": native_signer.ca_key_hash(), "listen_port": NATIVE_PORT}


def put(node, config, state=None):
    item = dict(config) if state is None else {**config, "native": section(state)}
    return node.put_mesh({"networks": [item]})


def network(status):
    for item in status.get("networks", []):
        if item.get("tag") == TAG:
            return item
    return {}


def call(node, method, path, body=None):
    reply = node.call(method, path, body)
    if reply["status"] != 200:
        raise LabError(f"{node.name}: {method} {path} answered {reply}")
    return reply["body"]


def wait_native(node, state, timeout=REACH, healthy=True):
    def ready(status):
        native = network(status).get("native") or {}
        return native.get("state") == state and (not healthy or native.get("failure") is None)

    return node.wait_mesh(ready, timeout, f"native state {state}")


def ports(machine):
    """The listening TCP and UDP ports of a machine."""
    found = set()
    for line in machine.exec(["ss", "-H", "-lntu"]).stdout.splitlines():
        fields = line.split()
        if len(fields) >= 5:
            found.add(int(fields[4].rsplit(":", 1)[1]))
    return found


def b64(data):
    return base64.b64encode(data).decode()


def deliver(nodes, lab, relay):
    """What the panel does while a network prepares: a request from every
    node, then each node's certificate and the graph that lists them all."""
    now = int(time.time())
    certificates = {}
    for node_id, (name, node) in enumerate(nodes.items(), start=1):
        answer = call(node, "POST", "/v1/mesh/native/request", native_signer.parameters(now))
        certificates[name] = native_signer.issue(
            base64.b64decode(answer["request"]), node_id, ADDRESSES[name], now,
            relay=name == relay)
    manifest, pages = native_signer.graph(
        [(certificates[name], GRAPH_NAMES[name], lab.machines[name.lower()].addresses["wan"],
          NATIVE_PORT) for name in nodes], now)
    network_id = native_signer.NETWORK_ID.hex()
    for name, node in nodes.items():
        taken = call(node, "PUT", "/v1/mesh/native/certificate", {
            "network_id": network_id,
            "certificate": b64(native_signer.encoded(certificates[name]))})
        if not taken["in_use"]:
            raise LabError(f"{name}: the first certificate is not in use: {taken}")
        head = call(node, "PUT", "/v1/mesh/native/graph",
                    {"network_id": network_id, "manifest": b64(manifest)})
        if head["pending"] != 1 or len(head["wanted"]) != len(pages):
            raise LabError(f"{name}: expected every page of version 1 to be wanted: {head}")
        state = call(node, "PUT", "/v1/mesh/native/graph",
                     {"network_id": network_id, "pages": [b64(page) for page in pages]})
        if state["adopted"]["version"] != 1 or state["pending"] is not None or state["wanted"]:
            raise LabError(f"{name}: the graph was not adopted: {state}")
        status = wait_native(node, "preparing")
        native = network(status)["native"]
        if not native.get("certificate") or not native.get("graph"):
            raise LabError(f"{name}: preparing without certificate or graph: {native}")
        if not network(status).get("running"):
            raise LabError(f"{name}: the compatibility network stopped while preparing")


def tcp_across(lab, client, server, address):
    """One TCP connection that echoes numbered records for a few seconds."""
    script = os.path.join(HERE, "tcp_stream.py")
    base = os.path.join(lab.workdir, f"stream-{client.name}-{server.name}-{time.monotonic_ns()}")
    ready, stop, result = (f"{base}.{suffix}" for suffix in ("ready", "stop", "json"))
    processes = []
    try:
        listener = subprocess.Popen(
            ["ip", "netns", "exec", server.ns, "python3", script, "serve", str(STREAM_PORT), ready])
        processes.append(listener)
        wait_listening(listener, ready, server.name)
        sender = subprocess.Popen(
            ["ip", "netns", "exec", client.ns, "python3", script, "client", address,
             str(STREAM_PORT), stop, result])
        processes.append(sender)
        time.sleep(5)
        with open(stop, "w", encoding="utf-8"):
            pass
        sender.wait(timeout=60)
        with open(result, encoding="utf-8") as handle:
            outcome = json.load(handle)
        if outcome["error"] is not None or outcome["records"] < 10:
            raise LabError(f"TCP {client.name} -> {address}: {outcome}")
        print(f"TCP {client.name} -> {address}: {outcome}", flush=True)
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)


def expect_name(machine, name, address):
    deadline = time.monotonic() + REACH
    while True:
        got = machine.dns(RESOLVER, name)
        if got.get("rcode") == 0 and got.get("answers") == [address]:
            return
        if time.monotonic() > deadline:
            raise LabError(f"{machine.name}: A {name}: got {got}, expected {address}")
        time.sleep(1)


def traffic(lab, a, b, timeout):
    a.reach(ADDRESSES["B"], timeout)
    b.reach(ADDRESSES["A"], timeout)
    answers = a.flood(ADDRESSES["B"], 20, 1000)
    if answers < 18:
        raise LabError(f"A -> B: {answers} of 20 pings answered")
    tcp_across(lab, a, b, ADDRESSES["B"])


def expect_peer(node, address, path):
    def ready(status):
        peers = (network(status).get("native") or {}).get("peers", [])
        return any(peer["address"] == address and peer["session"] and peer["path"] == path
                   for peer in peers)

    node.wait_mesh(ready, REACH, f"a {path} session with {address}")


def check(lab, relayed):
    names = ["A", "B", "C"] if relayed else ["A", "B"]
    hub = "C" if relayed else "A"
    relay = "C" if relayed else None
    timeout = RELAY_REACH if relayed else REACH
    lab.segment("wan", WAN)
    machines = {}
    for host, name in enumerate(names, start=1):
        machines[name] = lab.machine(name.lower())
        lab.attach(machines[name], "wan", host)
    if relayed:
        # No underlay path between A and B, on either plane.
        for name, other in (("A", "B"), ("B", "A")):
            machine, source = machines[name], machines[other].addresses["wan"]
            machine.exec(["nft", "add", "table", "ip", "lab"])
            machine.exec(["nft", "add", "chain", "ip", "lab", "cut",
                          "{ type filter hook input priority 0; }"])
            machine.exec(["nft", "add", "rule", "ip", "lab", "cut", "ip", "saddr", source, "drop"])
    nodes = {name: lab.managed(machines[name], name).start() for name in names}
    configs = {name: compat_config(lab, name, names, hub) for name in names}
    a, b = machines["A"], machines["B"]

    # Default off: the capability is listed, and without a section there is
    # no native port and no `native` status.
    for name, node in nodes.items():
        if CAPABILITY not in call(node, "GET", "/v1/status")["features"]:
            raise LabError(f"{name}: {CAPABILITY} is not listed")
        put(node, configs[name])
    traffic(lab, a, b, REACH)
    for name, node in nodes.items():
        if "native" in network(node.mesh()) or NATIVE_PORT in ports(machines[name]):
            raise LabError(f"{name}: the native protocol is on without a section")
    print("compatibility plane: traffic passes", flush=True)

    for name, node in nodes.items():
        put(node, configs[name], "preparing")
    deliver(nodes, lab, relay)
    traffic(lab, a, b, REACH)
    print("preparing: certificate and graph adopted, compatibility traffic passes", flush=True)

    for name, node in nodes.items():
        put(node, configs[name], "active")
    for name, node in nodes.items():
        status = wait_native(node, "active")
        if not network(status).get("running"):
            raise LabError(f"{name}: the native network is not running: {network(status)}")
        listening = ports(machines[name])
        if NATIVE_PORT not in listening or COMPAT_PORT in listening:
            raise LabError(f"{name}: expected only the native port: {sorted(listening)}")
    if relayed:
        # No traffic yet: the engine opens the link sessions with the relay by
        # itself, and the routes between A and B come over them.
        expect_peer(nodes["A"], ADDRESSES["C"], "udp")
        expect_peer(nodes["B"], ADDRESSES["C"], "udp")
    traffic(lab, a, b, timeout)
    path = "relay" if relayed else "udp"
    expect_peer(nodes["A"], ADDRESSES["B"], path)
    expect_peer(nodes["B"], ADDRESSES["A"], path)
    expect_name(a, "b-native.mesh.internal", ADDRESSES["B"])
    expect_name(b, f"a-native.{NETWORK}.mesh.internal", ADDRESSES["A"])
    print(f"active: ping, TCP and names pass over the native plane ({path})", flush=True)

    for name, node in nodes.items():
        put(node, configs[name], "off")
    for name, node in nodes.items():
        status = wait_native(node, "off", healthy=False)
        if not network(status).get("running"):
            raise LabError(f"{name}: the compatibility network did not come back")
        listening = ports(machines[name])
        if NATIVE_PORT in listening or COMPAT_PORT not in listening:
            raise LabError(f"{name}: expected only the compatibility port: {sorted(listening)}")
    traffic(lab, a, b, REACH)
    got = a.dns(RESOLVER, "b-native.mesh.internal")
    if got.get("answers"):
        raise LabError(f"A still answers a name of the native graph: {got}")
    print("off: compatibility traffic passes again", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--anixcore", required=True, help="built with the feature mesh-native")
    parser.add_argument("--host", help="the example mesh_native_host of engine-embedded; "
                                       "adds the scenario `embedded`")
    parser.add_argument("--only", choices=("direct", "relay", "embedded"))
    args = parser.parse_args()
    if args.only == "embedded" and not args.host:
        parser.error("--only embedded needs --host")
    for scenario in ("direct", "relay"):
        if args.only not in (None, scenario):
            continue
        print(f"=== native {scenario}", flush=True)
        # No `anixops-mesh` node runs here; the lab only wants a path.
        lab = Lab(args.anixcore, anixcore=args.anixcore)
        failed = True
        try:
            check(lab, scenario == "relay")
            failed = False
        finally:
            if failed:
                for node in lab.nodes:
                    if node.process and node.process.poll() is None:
                        print(f"{node.name}: {node.call('GET', '/v1/mesh')}", flush=True)
            lab.close(failed)
    if args.host and args.only in (None, "embedded"):
        # Imported here: it imports this file's helpers.
        import native_embedded

        native_embedded.run_scenario(args.anixcore, args.host)


if __name__ == "__main__":
    main()
