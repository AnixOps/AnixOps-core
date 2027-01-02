"""The embedded engine of a client against a native `anixcore` node (a scenario
of `native.py --host`).

  a    the client: `mesh_native_host` (the example of engine-embedded) with
       its sockets; its TUN device is in `app`
  app  the client's apps: nothing but that device, with the default route
  b    an anixcore node with TCP and UDP echo servers
  up   an upstream resolver, and a decoy that holds B's mesh address: whatever
       leaves the client's tunnel for the mesh arrives there

The client goes compatibility -> preparing -> active -> a late preparing ->
an engine that cannot start -> active again -> off. Must run as root.
"""

import base64
import json
import os
import queue
import subprocess
import threading
import time

import native_signer
from lab import Lab, LabError, ManagedNode, run
from native import (ADDRESSES, COMPAT_PORT, HERE, NATIVE_PORT, NETWORK, REACH, RESOLVER, b64,
                    call, compat_config, expect_name, expect_peer, network, ports, put,
                    tcp_across, wait_native)

A, B = ADDRESSES["A"], ADDRESSES["B"]
UPSTREAM = "198.18.1.250"
# An address outside the mesh that only the decoy has: the direct path works.
OUTSIDE = "10.145.0.2"
APP = "10.200.0.1"
TUN = "meshapp"
TCP_PORT, UDP_PORT = 8080, 8081
NETWORK_ID = native_signer.NETWORK_ID.hex()
PEERS = os.path.join(HERE, "native_peers.py")


class Device:
    """One run of the host program; `lab.close` stops it and prints its log."""

    def __init__(self, lab, machine, app, binary):
        self.machine, self.app, self.name = machine, app, "device"
        self.binary = os.path.abspath(binary)
        self.state = os.path.join(lab.workdir, "device-state")
        self.config = os.path.join(lab.workdir, "device.json")
        self.stderr = os.path.join(lab.workdir, "device.stderr")
        self.process, self.lines, self.generations = None, None, 0
        os.mkdir(self.state, 0o700)
        config = {
            "schema_version": 1, "profile_id": "native-e2e", "allow_mesh": True,
            "mesh_state_dir": self.state, "mtu": 1280,
            "routing": {"outbounds": {"out": {"type": "direct"}}, "rules": ["FINAL,out"]},
            "dns": {"servers": [{"name": "up", "url": f"tcp://{UPSTREAM}:53", "via": "direct"}]},
        }
        with open(self.config, "w", encoding="utf-8") as handle:
            json.dump(config, handle)

    def start(self):
        with open(self.stderr, "a", encoding="utf-8") as stderr:
            self.process = subprocess.Popen(
                self.machine.node_command([self.binary, "--config", self.config, "--tun", TUN]),
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, text=True,
                start_new_session=True)
        self.lines = queue.Queue()

        def read(stream, lines):
            for line in stream:
                lines.put(line)
            lines.put(None)

        threading.Thread(target=read, args=(self.process.stdout, self.lines), daemon=True).start()
        if not self.answer().get("ready"):
            raise LabError("the host program did not start")
        run(["ip", "-n", self.machine.ns, "link", "set", TUN, "netns", self.app.ns])
        self.app.exec(["ip", "addr", "add", f"{APP}/32", "dev", TUN])
        self.app.exec(["ip", "link", "set", TUN, "mtu", "1280", "up"])
        self.app.exec(["ip", "route", "add", "default", "dev", TUN])

    def answer(self):
        try:
            line = self.lines.get(timeout=60)
        except queue.Empty:
            line = None
        if line is None:
            raise LabError("the host program gave no answer")
        return json.loads(line)

    def call(self, request):
        self.process.stdin.write(json.dumps(request) + "\n")
        self.process.stdin.flush()
        reply = self.answer()
        if reply.get("ok") is False:
            raise LabError(f"device: {request['cmd']} answered {reply}")
        return reply

    def apply(self, config, section):
        """One managed generation with the network and its `native` section."""
        current = self.call({"cmd": "mesh_managed_generation"})
        self.generations += 1
        self.call({
            "cmd": "mesh_apply_managed_generation", "owner": "e2e",
            "epoch": current["epoch"], "expected_revision": current["revision"],
            "request_id": f"generation-{self.generations}",
            "networks": [{"id": NETWORK, "config": {**config, "native": section}}]})

    def network(self):
        for item in self.call({"cmd": "mesh_status"}).get("networks", []):
            if item.get("id") == NETWORK:
                return item
        return {}

    def wait(self, predicate, what):
        deadline = time.monotonic() + REACH
        while True:
            item = self.network()
            if predicate(item.get("native") or {}):
                return item
            if time.monotonic() > deadline:
                raise LabError(f"device: no status with {what}: {item}")
            time.sleep(1)

    def wait_state(self, state):
        return self.wait(lambda n: n.get("state") == state and n.get("failure") is None,
                         f"native state {state}")

    def stop(self):
        if not self.process or self.process.poll() is not None:
            return
        self.process.stdin.close()
        try:
            self.process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
            print("the host program did not stop by itself", flush=True)

    def logs(self):
        if not os.path.exists(self.stderr):
            return "--- device.stderr: never started"
        with open(self.stderr, encoding="utf-8", errors="replace") as handle:
            return f"--- device.stderr\n{handle.read()}"


def probe(machine, *args):
    result = machine.exec(["python3", "-I", PEERS, *args], timeout=90)
    return json.loads(result.stdout.strip().splitlines()[-1])


def counters(machine):
    """Packets that left the client's own sockets, by rule."""
    listing = json.loads(machine.exec(["nft", "-j", "list", "table", "inet", "lab"]).stdout)
    found = {}
    for item in listing["nftables"]:
        rule = item.get("rule")
        if rule:
            for expr in rule["expr"]:
                if "counter" in expr:
                    found[rule["comment"]] = expr["counter"]["packets"]
    return found


def build(lab):
    lab.segment("wan", "198.18.1")
    a, b, up = lab.machine("a"), lab.machine("b"), lab.machine("up")
    app = lab.machine("app")
    lab.attach(a, "wan", 1)
    lab.attach(b, "wan", 2)
    lab.attach(up, "wan", 250)
    up.exec(["ip", "addr", "add", f"{B}/32", "dev", "lo"])
    up.exec(["ip", "addr", "add", f"{OUTSIDE}/32", "dev", "lo"])
    for prefix in ("10.144.0.0/16", "10.145.0.0/16"):
        a.exec(["ip", "route", "add", prefix, "via", UPSTREAM])
    # The engine knows the apps' address as one of its own machine's, as on a
    # device, where it is the tunnel interface's.
    a.exec(["ip", "addr", "add", f"{APP}/32", "dev", "lo"])
    a.exec(["nft", "add", "table", "inet", "lab"])
    a.exec(["nft", "add", "chain", "inet", "lab", "out", "{ type filter hook output priority 0; }"])
    for name, match in (
            ("leak", "ip daddr 10.144.0.0/16"),
            ("compat", f"ip daddr 198.18.1.2 meta l4proto {{ tcp, udp }} th dport {COMPAT_PORT}"),
            ("native", f"ip daddr 198.18.1.2 meta l4proto {{ tcp, udp }} th dport {NATIVE_PORT}")):
        a.exec(["nft", "add", "rule", "inet", "lab", "out", *match.split(), "counter",
                "comment", f'"{name}"'])
    return a, b, up, app


def start_servers(lab, processes, b, up):
    log = os.path.join(lab.workdir, "upstream.log")
    with open(log, "w", encoding="utf-8"):
        pass
    stream = os.path.join(HERE, "tcp_stream.py")
    for machine, args in (
            (up, [PEERS, "dns", log]),
            (up, [stream, "serve", str(TCP_PORT)]),
            (up, [PEERS, "udp-echo", str(UDP_PORT), B, OUTSIDE]),
            (b, [PEERS, "udp-echo", str(UDP_PORT), "0.0.0.0"])):
        processes.append(subprocess.Popen(
            ["ip", "netns", "exec", machine.ns, "python3", "-I", *args]))
    return log


def traffic(lab, app, b):
    """Ping, TCP and UDP from the apps to the node through the tunnel."""
    app.reach(B, REACH)
    answers = app.flood(B, 20, 1000)
    if answers < 18:
        raise LabError(f"app -> B: {answers} of 20 pings answered")
    # tcp_across has its own echo server on the node while it runs.
    tcp_across(lab, app, b, B)
    got = probe(app, "udp-check", B, str(UDP_PORT))
    if got["echoes"] < 18:
        raise LabError(f"app -> B: UDP {got}")


def native_traffic(lab, a, b, app, node, device):
    before = counters(a)
    traffic(lab, app, b)
    expect_name(app, "b-native.mesh.internal", B)
    expect_name(app, f"a-native.{NETWORK}.mesh.internal", A)
    after = counters(a)
    if after["compat"] != before["compat"] or after["native"] <= before["native"]:
        raise LabError(f"not over the native plane: {before} then {after}")
    device.wait(lambda n: any(p["address"] == B and p["session"] and p["path"] == "udp"
                              for p in n.get("peers", [])), "a udp session with the node")
    expect_peer(node, A, "udp")


def enroll(lab, node, device):
    """What the panel does while the network prepares, for both members."""
    now = int(time.time())
    parameters = native_signer.parameters(now)
    requests = (
        device.call({"cmd": "mesh_native_request", **parameters})["request"],
        call(node, "POST", "/v1/mesh/native/request", parameters)["request"])
    device_certificate = native_signer.issue(
        base64.b64decode(requests[0]), 1, A, now, access=True)
    node_certificate = native_signer.issue(base64.b64decode(requests[1]), 2, B, now)
    manifest, pages = native_signer.graph(
        [(device_certificate, "a-native", None, None),
         (node_certificate, "b-native", lab.machines["b"].addresses["wan"], NATIVE_PORT)], now)

    def send_node(method, what, body):
        return call(node, method, f"/v1/mesh/native/{what}", body)

    def send_device(_method, what, body):
        name = {"certificate": "mesh_native_certificate", "graph": "mesh_native_graph_apply"}[what]
        return device.call({"cmd": name, **body})

    for certificate, send in ((device_certificate, send_device), (node_certificate, send_node)):
        taken = send("PUT", "certificate", {
            "network_id": NETWORK_ID,
            "certificate": b64(native_signer.encoded(certificate))})
        if not taken["in_use"]:
            raise LabError(f"the first certificate is not in use: {taken}")
        send("PUT", "graph", {"network_id": NETWORK_ID, "manifest": b64(manifest)})
        state = send("PUT", "graph",
                     {"network_id": NETWORK_ID, "pages": [b64(page) for page in pages]})
        if state["adopted"]["version"] != 1 or state["wanted"]:
            raise LabError(f"the graph was not adopted: {state}")


def engine_down(app, device, config, active):
    """An active network whose engine cannot start: nothing of it leaves by
    another path."""
    device.stop()
    pin = os.path.join(device.state, "native", NETWORK, NETWORK_ID, "pin")
    with open(pin, "rb") as handle:
        saved = handle.read()
    with open(pin, "wb") as handle:
        handle.write(b"damaged")
    device.start()
    device.apply(config, active)
    device.wait(lambda n: n.get("state") == "failed"
                and (n.get("failure") or {}).get("code") == "engine_stopped", "a stopped engine")
    # The direct path and the upstream resolver work from here.
    if not probe(app, "tcp-check", OUTSIDE, str(TCP_PORT))["echoed"]:
        raise LabError("the direct path to the decoy does not work: the leak test proves nothing")
    got = app.dns("10.200.0.53", "control.example")
    if got.get("answers") != ["192.0.2.7"]:
        raise LabError(f"the upstream resolver is not asked: {got}")
    app.unreachable(B, 5)
    got = probe(app, "tcp-check", B, str(TCP_PORT))
    if got["echoed"]:
        raise LabError("TCP for the mesh left the tunnel with the engine down")
    got = probe(app, "udp-check", B, str(UDP_PORT))
    if got["echoes"]:
        raise LabError(f"UDP for the mesh left the tunnel with the engine down: {got}")
    for name in ("b-native.mesh.internal", "b.mesh.internal"):
        got = app.dns(RESOLVER, name)
        if got.get("rcode") != 2:
            raise LabError(f"{name} with the engine down: {got}, expected SERVFAIL")
    device.stop()
    with open(pin, "wb") as handle:
        handle.write(saved)
    device.start()
    device.apply(config, active)
    device.wait_state("active")


def switch_off(lab, a, b, app, node, device, node_config, config):
    """`off` on both sides: the compatibility network carries again."""
    put(node, node_config, "off")
    device.apply(config, {"state": "off"})
    wait_native(node, "off", healthy=False)
    if not network(node.mesh()).get("running"):
        raise LabError("B: the compatibility network did not come back")
    item = device.wait(lambda n: n.get("state", "off") == "off", "no native plane")
    if not item:
        raise LabError("device: the compatibility network did not come back")
    before = counters(a)
    traffic(lab, app, b)
    after = counters(a)
    if after["compat"] <= before["compat"] or after["native"] != before["native"]:
        raise LabError(f"off: not over the compatibility plane: {before} then {after}")
    got = app.dns(RESOLVER, "b-native.mesh.internal")
    if got.get("answers"):
        raise LabError(f"the client still answers a name of the native graph: {got}")
    print("off: compatibility traffic passes again", flush=True)


def check(lab, processes, host):
    a, b, up, app = build(lab)
    log = start_servers(lab, processes, b, up)
    names = ["A", "B"]
    node = lab.managed(b, "B").start()
    node_config = compat_config(lab, "B", names, "B")
    config = compat_config(lab, "A", names, "B")
    del config["tag"], config["node"]["listen"]
    config["node"].update(role="access", instance_id="device-1")
    device = Device(lab, a, app, host)
    lab.nodes.append(device)

    section = {"network_id": NETWORK_ID, "ca_key_hash": native_signer.ca_key_hash(),
               "listen_port": 0,
               "static_private_key": b64(os.urandom(32)),
               "sign_private_key": b64(os.urandom(32))}
    preparing = {**section, "state": "preparing"}
    active = {**section, "state": "active"}

    put(node, node_config, "preparing")
    device.start()
    device.apply(config, preparing)
    traffic(lab, app, b)
    enroll(lab, node, device)
    item = device.wait_state("preparing")
    if not item["native"]["certificate"] or not item["native"]["graph"]:
        raise LabError(f"preparing without certificate or graph: {item}")
    wait_native(node, "preparing")
    traffic(lab, app, b)
    if counters(a)["native"]:
        raise LabError("the native port was used while preparing")
    print("preparing: both enrolled, compatibility traffic passes", flush=True)

    put(node, node_config, "active")
    device.apply(config, active)
    wait_native(node, "active")
    device.wait_state("active")
    listening = ports(b)
    if NATIVE_PORT not in listening or COMPAT_PORT in listening:
        raise LabError(f"B: expected only the native port: {sorted(listening)}")
    # The closing packets of the compatibility connections.
    time.sleep(3)
    native_traffic(lab, a, b, app, node, device)
    print("active: ping, TCP, UDP and names pass over the native plane", flush=True)

    device.apply(config, preparing)
    device.wait_state("active")
    native_traffic(lab, a, b, app, node, device)
    print("late preparing: the client stays on the native plane", flush=True)

    engine_down(app, device, config, active)
    native_traffic(lab, a, b, app, node, device)
    print("engine down: nothing for the mesh left the tunnel; restored: active again", flush=True)

    switch_off(lab, a, b, app, node, device, node_config, config)

    if counters(a)["leak"]:
        raise LabError(f"packets for the mesh left outside the tunnel: {counters(a)}")
    with open(log, encoding="utf-8") as handle:
        asked = handle.read().split()
    leaked = [name for name in asked if name == "mesh.internal" or name.endswith(".mesh.internal")]
    if leaked or "control.example" not in asked:
        raise LabError(f"the upstream resolver was asked: {asked}")


def diagnose(lab):
    """What the client and the two machines saw, printed before they stop."""
    for node in lab.nodes:
        if isinstance(node, Device) and node.process and node.process.poll() is None:
            try:
                print(f"device: {node.call({'cmd': 'mesh_status'})}", flush=True)
                print(f"device counters: {counters(node.machine)}", flush=True)
            except (LabError, OSError, ValueError) as error:
                print(f"device: no status: {error}", flush=True)
    for name, machine in lab.machines.items():
        listing = machine.exec(["ss", "-uantp"], timeout=30).stdout
        print(f"--- sockets of {name}\n{listing}", flush=True)


def run_scenario(anixcore, host):
    print("=== native embedded", flush=True)
    lab = Lab(anixcore, anixcore=anixcore)
    processes = []
    failed = True
    try:
        check(lab, processes, host)
        failed = False
    finally:
        if failed:
            diagnose(lab)
            for node in lab.nodes:
                if isinstance(node, ManagedNode) and node.process and node.process.poll() is None:
                    print(f"{node.name}: {node.call('GET', '/v1/mesh')}", flush=True)
        for process in processes:
            process.kill()
            process.wait(timeout=5)
        lab.close(failed)
