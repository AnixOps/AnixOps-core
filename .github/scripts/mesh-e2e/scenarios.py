#!/usr/bin/env python3
"""Mesh end-to-end scenarios on the namespace testbed (docs/testing/mesh-e2e.md).

Usage:
  sudo scenarios.py --binary PATH [--only E01,E03] [--repeat N] [--first-round N] [--results FILE] [--keep]
  scenarios.py --list
  scenarios.py --check-docs docs/testing/mesh-e2e.md

Every scenario is either enabled (runs, and any failure fails the run) or
pending (its feature is not merged yet; listed in the results as pending,
never counted as passed). A pending scenario is enabled by moving it to
`ENABLED` together with its docs row; its assertions are not relaxed.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from budget import e23_access_budget  # noqa: E402
from lab import LISTEN_PORT, Lab, LabError, mesh_config, wait_listening  # noqa: E402
from p11 import p11_openwrt  # noqa: E402
from r30 import e14_r30  # noqa: E402

NETWORK = "eu"
# Underlay segments: benchmarking space, outside the intranet allow list (no mesh overlap).
WAN1, WAN2 = "198.18.1", "198.18.2"
# Virtual addresses of the region network.
VA, VB, VC, VD, VX, VE = "10.144.1.1", "10.144.1.2", "10.144.1.3", "10.144.1.4", "10.144.1.9", "10.144.1.5"
LAN = "192.168.10"

REACH = 45  # seconds for a first answer after the nodes start
TAKEOVER = 10  # seconds for a standby gateway to advertise (3 s settle plus ticks)
CONVERGE = 15  # seconds for B to drop a withdrawn route (route sync via the hub takes about 1 s)
SILENCE = 15  # seconds that a must-not-reach address stays silent


def va(address):
    return f"{address}/24"


def two_nodes(lab, transport="tcp", **extra):
    """A listens on wan1; B connects to A over `transport`."""
    a, b = lab.machine("a"), lab.machine("b")
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(b, "wan1", 2)
    # Member key lists only exist in managed networks.
    members = ["A", "B"] if extra.get("kind", "managed") == "managed" else None
    na = lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=members, **extra)).start()
    nb = lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                      peers=[(wa, transport)], **extra)).start()
    return a, b, na, nb


# -- enabled scenarios --------------------------------------------------------


def e01_tcp(lab):
    a, b, _, _ = two_nodes(lab, "tcp")
    b.reach(VA, REACH)
    a.reach(VB, REACH)


def e02_udp(lab):
    a, b, _, _ = two_nodes(lab, "udp")
    b.reach(VA, REACH)
    a.reach(VB, REACH)


def relay_topology(lab, relay=None):
    """B (wan1) and C (wan2) only reach each other's underlay through nothing;
    A sits on both segments."""
    a, b, c = lab.machine("a"), lab.machine("b"), lab.machine("c")
    lab.segment("wan1", WAN1)
    lab.segment("wan2", WAN2)
    _, wa1 = lab.attach(a, "wan1", 1)
    _, wa2 = lab.attach(a, "wan2", 1)
    lab.attach(b, "wan1", 2)
    lab.attach(c, "wan2", 3)
    members = ["A", "B", "C"]
    lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=members, relay=relay)).start()
    lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                 peers=[(wa1, "tcp")])).start()
    lab.node(c, "C", mesh_config(lab, "C", NETWORK, va(VC), members=members,
                                 peers=[(wa2, "tcp")])).start()
    return a, b, c


def e03_relay(lab):
    a, b, c = relay_topology(lab)
    # B and C share no underlay segment: only A can carry their traffic.
    b.unreachable(f"{WAN2}.3", 2)
    b.reach(VC, REACH)
    c.reach(VB, REACH)


def e04_relay_off(lab):
    a, b, c = relay_topology(lab, relay=False)
    # A still answers as a destination ...
    b.reach(VA, REACH)
    c.reach(VA, REACH)
    # ... but does not carry B <-> C.
    b.unreachable(VC, SILENCE)
    c.unreachable(VB, 3)


def e05_access_node(lab):
    a, b, d = lab.machine("a"), lab.machine("b"), lab.machine("d")
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(b, "wan1", 2)
    lab.attach(d, "wan1", 4)
    members = ["A", "B", "D"]
    lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=members)).start()
    lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                 peers=[(wa, "tcp")])).start()
    lab.node(d, "D", mesh_config(lab, "D", NETWORK, va(VD), members=members, role="access",
                                 peers=[(wa, "tcp")])).start()
    d.reach(VA, REACH)
    d.reach(VB, REACH)
    b.reach(VD, REACH)
    # An access node cannot listen (R10): such a configuration is refused.
    bad = mesh_config(lab, "D", NETWORK, va(VD), members=members, role="access",
                      peers=[(wa, "tcp")])
    bad["node"]["listen"] = [{"transport": "tcp", "port": 11011}]
    expect_config_refused(lab, d, "D-listen", bad)


def e06_subnet(lab):
    g, h, b = lab.machine("g"), lab.machine("h"), lab.machine("b")
    lab.segment("wan1", WAN1)
    _, wg = lab.attach(g, "wan1", 1)
    lab.attach(b, "wan1", 2)
    host = lab.lan(g, h, LAN)
    # The LAN host has no route back to the mesh, so its replies reach B only
    # because the gateway translates the source address to its own LAN
    # address.
    h.exec(["ip", "route", "del", "default"])
    # The gateway starts with forwarding off: the node switches IPv4
    # forwarding on itself and routes the subnet through its own nftables
    # table (mesh-module.md, Linux host changes).
    g.sysctl("net.ipv4.ip_forward", 0)
    members = ["G", "B"]
    ng = lab.node(g, "G", mesh_config(lab, "G", NETWORK, va(VA), members=members,
                                      advertise=[f"{LAN}.0/24"])).start()
    nb = lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                      peers=[(wg, "tcp")])).start()
    nb.wait_status(lambda s: f"{LAN}.0/24" in s.get("system_routes", []), REACH,
                   f"system route {LAN}.0/24")
    b.reach(host, REACH)
    # The router table is named after the node's interface (the lab passes
    # `--interface anixmesh0`): `anixops_router_` and the hex of its bytes.
    table = "anixops_router_" + ng.interface.encode().hex()

    def router_tables():
        return [name for _, name in g.nft_tables() if name.startswith("anixops_router_")]

    if table not in router_tables():
        raise LabError(f"G has no table {table}: {g.nft_tables()}")
    if g.read_sysctl("net.ipv4.ip_forward") != "1":
        raise LabError("G did not switch net.ipv4.ip_forward on")
    # A clean stop removes the table and puts forwarding back.
    ng.stop()
    if router_tables():
        raise LabError(f"G left router tables after a stop: {router_tables()}")
    if g.read_sysctl("net.ipv4.ip_forward") != "0":
        raise LabError("G did not put net.ipv4.ip_forward back after a stop")
    # A crash leaves both behind; restore-host puts them back.
    ng.start()
    b.reach(host, REACH)
    ng.kill()
    if table not in router_tables():
        raise LabError(f"G lost table {table} in a crash: {g.nft_tables()}")
    if g.read_sysctl("net.ipv4.ip_forward") != "1":
        raise LabError("G lost net.ipv4.ip_forward 1 in a crash")
    g.run_node_tool([lab.binary, "restore-host"], timeout=30)
    if router_tables():
        raise LabError(f"restore-host left router tables: {router_tables()}")
    if g.read_sysctl("net.ipv4.ip_forward") != "0":
        raise LabError("restore-host did not put net.ipv4.ip_forward back")


def e13_managed_subnet(lab):
    """E06 with the gateway an anixcore managed network (Linux host changes
    of the managed mode, mesh-module.md)."""
    g, h, b = lab.machine("g"), lab.machine("h"), lab.machine("b")
    lab.segment("wan1", WAN1)
    _, wg = lab.attach(g, "wan1", 1)
    lab.attach(b, "wan1", 2)
    host = lab.lan(g, h, LAN)
    # As in E06: the LAN host has no way back to the mesh but the gateway's
    # source address translation, and the gateway's forwarding starts off.
    h.exec(["ip", "route", "del", "default"])
    g.sysctl("net.ipv4.ip_forward", 0)
    # No switch in the config: the release defaults (kernel 0.4.0 final).
    gateway = lab.managed(g, "G", kernel_defaults=True).start()
    network = mesh_config(lab, "G", NETWORK, va(VA), members=["B"], advertise=[f"{LAN}.0/24"])
    del network["node"]["private_key"]  # the managed node keeps its own key
    network["tag"] = f"mesh-{NETWORK}"
    gateway.put_mesh({"networks": [network]})
    lab.keys["G"] = (None, gateway.static_key(NETWORK))
    members = ["G", "B"]
    network["network"]["native_keys"] = [lab.key(member)[1] for member in members]
    gateway.put_mesh({"networks": [network]})
    nb = lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                      peers=[(wg, "tcp")])).start()
    gateway.wait_mesh(lambda s: s["networks"] and s["networks"][0].get("running"),
                      REACH, "a running network")
    nb.wait_status(lambda s: f"{LAN}.0/24" in s.get("system_routes", []), REACH,
                   f"system route {LAN}.0/24")
    b.reach(host, REACH)
    # A managed network's interfaces are `anixmesh-<n>`.
    table = "anixops_router_" + "anixmesh-0".encode().hex()

    def router_tables():
        return [name for _, name in g.nft_tables() if name.startswith("anixops_router_")]

    if table not in router_tables():
        raise LabError(f"G has no table {table}: {g.nft_tables()}")
    if g.read_sysctl("net.ipv4.ip_forward") != "1":
        raise LabError("G did not switch net.ipv4.ip_forward on")
    # The original forwarding value is on record in the active mark (the
    # machine's /run is its run directory) before the table existed.
    mark = os.path.join(g.run_dir, "anixops-mesh-host", "bridge-active")
    with open(mark, encoding="utf-8") as handle:
        if "ipv4_forward_was_off" not in handle.read():
            raise LabError("the active mark does not record that forwarding was off")
    # Taking the network away removes its table and puts forwarding back.
    gateway.put_mesh({"networks": []})
    deadline = time.monotonic() + REACH
    while router_tables() and time.monotonic() < deadline:
        time.sleep(1)
    if router_tables():
        raise LabError(f"G left router tables after the network went: {router_tables()}")
    if g.read_sysctl("net.ipv4.ip_forward") != "0":
        raise LabError("G did not put net.ipv4.ip_forward back after the network went")
    # The process exit cleans up with the mark and removes it.
    gateway.stop()
    if os.path.exists(mark):
        raise LabError("the active mark is still there after anixcore exited")
    if g.read_sysctl("net.ipv4.ip_forward") != "0":
        raise LabError("G's net.ipv4.ip_forward is not 0 after anixcore exited")


def e07_public_subnet(lab):
    a = lab.machine("a")
    lab.segment("wan1", WAN1)
    lab.attach(a, "wan1", 1)
    config = mesh_config(lab, "A", NETWORK, va(VA), members=["A"], advertise=["8.8.8.0/24"])
    expect_config_refused(lab, a, "A", config)


def e08_wrong_secret(lab):
    a, b, c = lab.machine("a"), lab.machine("b"), lab.machine("c")
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(b, "wan1", 2)
    lab.attach(c, "wan1", 3)
    members = ["A", "B", "C"]
    lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=members)).start()
    nb = lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                      peers=[(wa, "tcp")], secret="another-secret")).start()
    # Control: C has the right secret, so A is up and reachable.
    lab.node(c, "C", mesh_config(lab, "C", NETWORK, va(VC), members=members,
                                 peers=[(wa, "tcp")])).start()
    c.reach(VA, REACH)
    b.unreachable(VA, SILENCE)
    a.unreachable(VB, 3)
    status = nb.last_status()
    if status and status.get("neighbours"):
        raise LabError(f"B has neighbours with a wrong network secret: {status}")
    # B knows why it stays alone: the peer's proof (secure mode) or digest
    # (default mode) does not match its secret (spec §5.2 rule 6).
    status = nb.wait_status(lambda s: (s.get("refused") or {}).get("code") == "secret_mismatch",
                            REACH, "refused.code secret_mismatch")
    if "another-secret" in json.dumps(status):
        raise LabError(f"B's status carries the network secret: {status}")


def e09_not_native(lab):
    a, b, x = lab.machine("a"), lab.machine("b"), lab.machine("x")
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(b, "wan1", 2)
    lab.attach(x, "wan1", 9)
    members = ["A", "B"]
    na = lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=members)).start()
    lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                 peers=[(wa, "tcp")])).start()
    # X knows the secret and lists itself, but A and B do not list X.
    lab.node(x, "X", mesh_config(lab, "X", NETWORK, va(VX), members=["A", "B", "X"],
                                 peers=[(wa, "tcp")])).start()
    b.reach(VA, REACH)
    x.unreachable(VA, SILENCE)
    x.unreachable(VB, 3)
    na.wait_status(lambda s: s.get("not_native") is not None, REACH, "not_native set")


def e10_startup_conflict(lab):
    a = lab.machine("a")
    lab.segment("wan1", WAN1)
    lab.attach(a, "wan1", 1)
    first = lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=["A"])).start()
    time.sleep(3)
    if not first.alive():
        raise LabError(f"A exited {first.process.returncode} on its own")
    # Same port, other interface: port_in_use.
    second = lab.node(a, "A2", mesh_config(lab, "A2", NETWORK, va(VB), members=["A2"]),
                      interface="anixmesh1").start()
    expect_exit(second, 3, {"error": "conflict", "conflict": "port_in_use"})
    # Other port, same interface: tun_in_use.
    config = mesh_config(lab, "A3", NETWORK, va(VC), members=["A3"])
    for listen in config["node"]["listen"]:
        listen["port"] = 11020
    third = lab.node(a, "A3", config).start()
    expect_exit(third, 3, {"error": "conflict", "conflict": "tun_in_use"})
    if not first.alive():
        raise LabError("the running node stopped because of a refused second start")


def e11_legacy_mode(lab):
    a, b, _, _ = two_nodes(lab, "tcp", kind="legacy", secure=False, cipher="aes-gcm")
    b.reach(VA, REACH)
    a.reach(VB, REACH)


def e12_unencrypted(lab):
    a, b, c = lab.machine("a"), lab.machine("b"), lab.machine("c")
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(b, "wan1", 2)
    lab.attach(c, "wan1", 3)
    plain = {"kind": "legacy", "secure": False, "cipher": "none"}
    lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), **plain)).start()
    lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), peers=[(wa, "tcp")], **plain)).start()
    # C has not chosen "none": it drops the network's plain traffic (R14).
    lab.node(c, "C", mesh_config(lab, "C", NETWORK, va(VC), peers=[(wa, "tcp")],
                                 kind="legacy", secure=False)).start()
    b.reach(VA, REACH)
    c.unreachable(VA, SILENCE)


# -- direct connections (spec §20.2) -----------------------------------------

DIRECT = 60  # seconds for a member to become a direct neighbour (R2, spec §20.2)
ON_DEMAND_WINDOW = 60  # seconds a member counts as in use after the last packet


def peer_id_of(node):
    """The node ID of a running node, from its status line."""
    return node.wait_status(lambda status: "peer_id" in status, REACH, "a status line")["peer_id"]


def member_of(status, peer):
    """The `members` entry of `status` for node ID `peer`, or None."""
    for member in (status or {}).get("members", []):
        if member.get("peer_id") == peer:
            return member
    return None


def is_direct(status, peer):
    """The member is a direct neighbour: connection `direct`, no relay."""
    member = member_of(status, peer)
    return bool(member) and member["connection"] == "direct" and member["hops"] == 0


def direct_state(status, peer):
    """(state, reason) of this node's own attempts to connect to `peer`."""
    member = member_of(status, peer)
    direct = (member or {}).get("direct") or {}
    return direct.get("state"), direct.get("reason")


def same_segment_row(lab, **extra):
    """A, B and C on one underlay segment, all listening; B and C name only A
    as a peer. Returns the machines and the nodes."""
    a, b, c = lab.machine("a"), lab.machine("b"), lab.machine("c")
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(b, "wan1", 2)
    lab.attach(c, "wan1", 3)
    members = ["A", "B", "C"] if extra.get("kind", "managed") == "managed" else None
    na = lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=members, **extra)).start()
    nb = lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                      peers=[(wa, "tcp")], **extra)).start()
    nc = lab.node(c, "C", mesh_config(lab, "C", NETWORK, va(VC), members=members,
                                      peers=[(wa, "tcp")], **extra)).start()
    return a, b, c, na, nb, nc


def e16_legacy_direct(lab):
    """A legacy network's full nodes connect to every member on their own."""
    a, b, c, na, nb, nc = same_segment_row(lab, kind="legacy", secure=False, cipher="aes-gcm")
    b.reach(VC, REACH)
    c.reach(VB, REACH)
    id_b, id_c = peer_id_of(nb), peer_id_of(nc)
    nb.wait_status(lambda status: is_direct(status, id_c), DIRECT, "C as a direct neighbour of B")
    nc.wait_status(lambda status: is_direct(status, id_b), DIRECT, "B as a direct neighbour of C")
    for node, peer in ((nb, id_c), (nc, id_b)):
        state, _ = direct_state(node.last_status(), peer)
        if state != "connected":
            raise LabError(f"{node.name}: direct state is {state!r}, not connected "
                           f"({node.last_status()})")
    # Without A the two still reach each other: the link is not relayed by A.
    na.stop()
    nb.wait_status(lambda status: len(status.get("neighbours", [])) == 1, 30,
                   "A gone from B's neighbours")
    b.reach(VC, 20)
    c.reach(VB, 20)
    if not is_direct(nb.last_status(), id_c):
        raise LabError(f"B's link to C changed after A stopped: {nb.last_status()}")


def e17_managed_on_demand(lab):
    """A managed network connects only to members in use."""
    a, b, c, na, nb, nc = same_segment_row(lab)
    id_c = peer_id_of(nc)
    # B learns of C through A; with no packet to C it stays on the relay.
    nb.wait_status(lambda status: member_of(status, id_c) is not None, REACH, "C in B's members")
    quiet = time.monotonic() + 10
    while time.monotonic() < quiet:
        status = nb.last_status()
        member = member_of(status, id_c)
        if member["connection"] != "relay" or direct_state(status, id_c) != ("not_attempted",
                                                                          "on_demand_idle"):
            raise LabError(f"B did not stay idle towards C without traffic: {member}")
        time.sleep(0.5)
    # Traffic from B to C: within a minute the link is direct.
    deadline = time.monotonic() + ON_DEMAND_WINDOW
    while time.monotonic() < deadline:
        b.ping(VC)
        if is_direct(nb.last_status(), id_c):
            break
        time.sleep(0.5)
    else:
        raise LabError(f"B never connected to C directly while pinging it: {nb.last_status()}")
    state, _ = direct_state(nb.last_status(), id_c)
    if state != "connected":
        raise LabError(f"B's direct state is {state!r} after the link came up")
    b.reach(VC, 10)


def e18_unreachable_candidates(lab):
    """When no candidate is reachable the member stays on the relay, is tried
    again with growing waits, and the log stays quiet."""
    a, b, c = lab.machine("a"), lab.machine("b"), lab.machine("c")
    lab.segment("wan1", WAN1)
    lab.segment("wan2", WAN2)
    _, wa1 = lab.attach(a, "wan1", 1)
    _, wa2 = lab.attach(a, "wan2", 1)
    lab.attach(b, "wan1", 2)
    lab.attach(c, "wan2", 3)
    plain = {"kind": "legacy", "secure": False, "cipher": "aes-gcm"}
    lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), **plain)).start()
    nb = lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), peers=[(wa1, "tcp")],
                                      **plain)).start()
    nc = lab.node(c, "C", mesh_config(lab, "C", NETWORK, va(VC), peers=[(wa2, "tcp")],
                                      **plain)).start()
    b.reach(VC, REACH)
    c.reach(VB, REACH)
    id_c = peer_id_of(nc)
    # B tries C's addresses, none is reachable from its segment: backoff, with
    # the wait growing (30 s, 60 s, ...) rather than a retry every second.
    nb.wait_status(lambda status: ((member_of(status, id_c) or {}).get("direct") or {}).get(
        "failures", 0) >= 2, 120, "two failed attempts towards C")
    status = nb.last_status()
    member = member_of(status, id_c)
    state, reason = direct_state(status, id_c)
    if state != "backoff" or reason not in ("all_candidates_failed", "no_candidates"):
        raise LabError(f"B's direct state towards C is {(state, reason)}: {member}")
    if member["connection"] != "relay" or member["hops"] != 1:
        raise LabError(f"B does not reach C through A: {member}")
    if member["direct"]["failures"] > 3:
        raise LabError(f"B tries C too often: {member}")
    b.reach(VC, 10)
    c.reach(VB, 10)
    # No flood of warnings in the log either.
    for node in (nb, nc):
        lines = node.stderr_lines()
        if len(lines) > 10:
            raise LabError(f"{node.name} wrote {len(lines)} lines to stderr: {lines[:12]}")


# -- NAT probing and hole punching (spec §20.1, §20.3) ------------------------

PUNCH = 90  # seconds for two nodes behind NATs to become direct neighbours
STUN_D = 4  # host number of the second public node (the second STUN server)

STUN_PROBE = r"""
import socket, struct, sys
cookie = 0x2112A442
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 40000))
sock.settimeout(3)
ports = []
for server in sys.argv[1:]:
    host, port = server.rsplit(":", 1)
    txid = bytes(range(12))
    sock.sendto(struct.pack(">HHI", 1, 0, cookie) + txid, (host, int(port)))
    data, _ = sock.recvfrom(2048)
    pos = 20
    while pos + 4 <= len(data):
        kind, length = struct.unpack(">HH", data[pos:pos + 4])
        if kind == 0x0020:
            ports.append(struct.unpack(">H", data[pos + 6:pos + 8])[0] ^ (cookie >> 16))
        pos += 4 + (length + 3) // 4 * 4
print(",".join(str(port) for port in ports))
"""


def mapped_ports(machine, servers):
    """The ports the NAT in front of `machine` shows two STUN servers for one
    local socket."""
    out = machine.exec(["python3", "-c", STUN_PROBE, *servers], timeout=20).stdout.strip()
    return [int(port) for port in out.split(",") if port]


def nat_of(status):
    return (status or {}).get("nat") or {}


def drop_unsolicited(router, wan):
    """Like a home router: what reaches the router's own WAN address unasked
    is dropped. Without this a punching packet that arrives before the
    host's own packet is confirmed as a connection of the router itself; the
    host's Syn then finds its source port taken, is masqueraded to another
    one, and no answer can find its way back (a Linux conntrack artefact,
    not part of the protocol under test; docs/protocols/intranet-mesh.md
    §20.3.1 item 7)."""
    router.exec(["nft", "add", "table", "ip", "filter"])
    router.exec(["nft", "add", "chain", "ip", "filter", "input",
                 "{ type filter hook input priority 0 ; policy accept ; }"])
    router.exec(["nft", "add", "rule", "ip", "filter", "input", "iifname", wan,
                 "ct", "state", "new", "drop"])


def dump_nat_routers(lab):
    """What the NAT routers saw, printed for a failed punch: the rules with
    their counters, the connection tracking table when `conntrack` exists,
    and the interface counters."""
    for name, router in sorted(lab.machines.items()):
        if not (name.startswith("r") and len(name) == 2):
            continue
        for title, args in (
            ("nft list ruleset", ["nft", "list", "ruleset"]),
            ("conntrack -L", ["conntrack", "-L"]),
            ("/proc/net/nf_conntrack", ["cat", "/proc/net/nf_conntrack"]),
            ("ip -s link", ["ip", "-s", "link"]),
        ):
            try:
                result = router.exec(args, check=False, timeout=10)
                text = (result.stdout or "") + (result.stderr or "")
            except (LabError, OSError, subprocess.SubprocessError) as error:
                text = f"({error})"
            print(f"--- router {name}: {title}\n{text.strip()}", flush=True)


def nat_row(lab, *, symmetric=(), third=False):
    """A and D are public (D is the second STUN server); B and C sit behind
    their own NAT routers, which masquerade on the shared segment. A router
    in `symmetric` randomises the source port per destination (a symmetric
    mapping); the others keep it (an endpoint-independent mapping).

    `third` adds a node E behind a third NAT router.

    Returns the machines (a, b, c, d) and the nodes (na, nb, nc, nd), plus
    E's machine and node when `third`."""
    a, b, c, d = (lab.machine(name) for name in "abcd")
    names = ["B", "C"] + (["E"] if third else [])
    routers = {name: lab.machine(f"r{name.lower()}") for name in names}
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    _, wd = lab.attach(d, "wan1", STUN_D)
    members = ["A", "B", "C", "D"] + (["E"] if third else [])
    stun = {"stun": [f"{wd}:{LISTEN_PORT}"]}
    hosts = {"B": b, "C": c}
    if third:
        hosts["E"] = lab.machine("e")
    for number, (name, router) in enumerate(routers.items(), start=1):
        wan, _ = lab.attach(router, "wan1", 10 + number)
        lab.lan(router, hosts[name], f"192.168.{20 + number}")
        router.sysctl("net.ipv4.ip_forward", "1")
        router.exec(["nft", "add", "table", "ip", "nat"])
        router.exec(["nft", "add", "chain", "ip", "nat", "post",
                     "{ type nat hook postrouting priority 100 ; }"])
        rule = ["nft", "add", "rule", "ip", "nat", "post", "oifname", wan, "masquerade"]
        if name in symmetric:
            rule.append("random")
        router.exec(rule)
        drop_unsolicited(router, wan)
    na = lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=members),
                  debug=True).start()
    nd = lab.node(d, "D", mesh_config(lab, "D", NETWORK, va(VD), members=members,
                                      peers=[(wa, "tcp")]), debug=True).start()
    nodes = {}
    for name, address in (("B", VB), ("C", VC), ("E", VE)):
        if name in hosts:
            nodes[name] = lab.node(hosts[name], name, mesh_config(
                lab, name, NETWORK, va(address), members=members, listen=False,
                peers=[(wa, "tcp")], node_extra=stun), debug=True).start()
    # What the NATs really do decides what the scenario means: check it with
    # a plain socket before looking at the nodes.
    servers = [f"{wa}:{LISTEN_PORT}", f"{wd}:{LISTEN_PORT}"]
    for name, host in hosts.items():
        ports = mapped_ports(host, servers)
        cone = len(ports) == 2 and ports[0] == ports[1]
        if len(ports) != 2 or cone == (name in symmetric):
            raise LabError(f"the NAT in front of {name} is not as the scenario needs "
                           f"({'symmetric' if name in symmetric else 'cone'}): "
                           f"mapped ports {ports}")
    if third:
        return a, b, c, d, na, nodes["B"], nodes["C"], nd, hosts["E"], nodes["E"]
    return a, b, c, d, na, nodes["B"], nodes["C"], nd


def wait_nat(node, kind):
    node.wait_status(lambda status: nat_of(status).get("type") == kind, 60,
                     f"{node.name}'s NAT classified {kind}")


def e19_cone_punch(lab):
    """Two nodes behind cone NATs, neither listening, connect directly by
    hole punching; the link outlives the public node. On failure the NAT
    routers' rules and connection tracking are printed."""
    try:
        e19_body(lab)
    except LabError:
        dump_nat_routers(lab)
        raise


def e19_body(lab):
    a, b, c, d, na, nb, nc, nd = nat_row(lab)
    id_b, id_c = peer_id_of(nb), peer_id_of(nc)
    wait_nat(nb, "cone")
    wait_nat(nc, "cone")
    for node in (nb, nc):
        nat = nat_of(node.last_status())
        if not nat.get("mapped_v4"):
            raise LabError(f"{node.name} shows no mapped address: {nat}")
    deadline = time.monotonic() + PUNCH
    while time.monotonic() < deadline:
        b.ping(VC)
        c.ping(VB)
        if is_direct(nb.last_status(), id_c) and is_direct(nc.last_status(), id_b):
            break
        time.sleep(1)
    else:
        raise LabError(f"B and C did not become direct neighbours: {nb.last_status()} "
                       f"{nc.last_status()}")
    for node, peer in ((nb, id_c), (nc, id_b)):
        status = node.last_status()
        state, _ = direct_state(status, peer)
        method = ((member_of(status, peer) or {}).get("direct") or {}).get("method")
        if state != "connected" or method != "punch":
            raise LabError(f"{node.name}: direct state {state!r}, method {method!r}: {status}")
    b.reach(VC, 10)
    c.reach(VB, 10)
    # The link is the punched one, not A's relay.
    na.stop()
    nb.wait_status(lambda status: id_c in status.get("neighbours", [])
                   and len(status.get("neighbours", [])) <= 2, 30, "A gone from B's neighbours")
    b.reach(VC, 20)
    c.reach(VB, 20)
    if not is_direct(nb.last_status(), id_c):
        raise LabError(f"B's link to C changed after A stopped: {nb.last_status()}")


def e20_symmetric_nat(lab):
    """A node behind a symmetric NAT stays on the relay and says why; two
    symmetric nodes do not even try."""
    a, b, c, d, na, nb, nc, nd, e, ne = nat_row(lab, symmetric=("C", "E"), third=True)
    id_b, id_c = peer_id_of(nb), peer_id_of(nc)
    wait_nat(nb, "cone")
    wait_nat(nc, "symmetric")
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        b.ping(VC)
        c.ping(VB)
        state, reason = direct_state(nc.last_status(), id_b)
        if reason == "punch_failed":
            break
        time.sleep(1)
    else:
        raise LabError(f"C never reported punch_failed towards B: {nc.last_status()}")
    for node, peer in ((nb, id_c), (nc, id_b)):
        member = member_of(node.last_status(), peer)
        if member["connection"] != "relay" or member["hops"] != 1:
            raise LabError(f"{node.name} does not reach its peer through A: {member}")
    state, reason = direct_state(nb.last_status(), id_c)
    if (state, reason) not in (("disabled", "symmetric_nat"), ("disabled", "peer_disable_p2p")):
        raise LabError(f"B's direct state towards C is {(state, reason)}")
    b.reach(VC, 10)
    c.reach(VB, 10)
    # Two symmetric nodes (C and E): neither side tries, and both say why.
    id_e = peer_id_of(ne)
    wait_nat(ne, "symmetric")
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        c.ping(VE)
        e.ping(VC)
        views = [direct_state(nc.last_status(), id_e), direct_state(ne.last_status(), id_c)]
        if all(view == ("disabled", "symmetric_nat") for view in views):
            break
        time.sleep(1)
    else:
        raise LabError(f"the two symmetric nodes do not show symmetric_nat: {views}")
    for node, peer in ((nc, id_e), (ne, id_c)):
        direct = member_of(node.last_status(), peer)["direct"]
        if direct["failures"] != 0:
            raise LabError(f"{node.name} tried to connect anyway: {direct}")
    c.reach(VE, 10)


def e21_stun_rate_limit(lab):
    """A flood of Binding requests from one address is answered only up to
    the rate limit; one request is answered."""
    a, x = lab.machine("a"), lab.machine("x")
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(x, "wan1", 5)
    lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=["A"])).start()
    flood = r"""
import select, socket, struct, sys, time
host, port = sys.argv[1], int(sys.argv[2])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 0))
start = time.monotonic()
sent = answers = 0
def drain(wait):
    global answers
    while select.select([sock], [], [], wait)[0]:
        data, _ = sock.recvfrom(2048)
        if len(data) >= 20 and data[:2] == b"\x01\x01":
            answers += 1
        wait = 0
while time.monotonic() - start < 3:
    txid = struct.pack(">I", sent) * 3
    sock.sendto(struct.pack(">HHI", 1, 0, 0x2112A442) + txid, (host, port))
    sent += 1
    drain(0)
    time.sleep(0.002)
drain(0.5)
print(sent, answers, round(time.monotonic() - start, 1))
"""
    sent, answers, seconds = x.exec(["python3", "-c", flood, wa, str(LISTEN_PORT)],
                                    timeout=20).stdout.split()
    sent, answers, seconds = int(sent), int(answers), float(seconds)
    if answers < 1:
        raise LabError(f"the STUN responder did not answer ({sent} requests)")
    if sent < 100 or answers > 6 * seconds + 6:
        raise LabError(f"{answers} answers to {sent} requests in {seconds} s: not rate limited")


BINDING_PROBE = r"""
import select, socket, struct, sys
host, port = sys.argv[1], int(sys.argv[2])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 0))
answers = 0
for index in range(3):
    txid = struct.pack(">I", index + 1) * 3
    sock.sendto(struct.pack(">HHI", 1, 0, 0x2112A442) + txid, (host, port))
    if select.select([sock], [], [], 1)[0]:
        data, _ = sock.recvfrom(2048)
        if len(data) >= 20 and data[:2] == b"\x01\x01":
            answers += 1
print(answers)
"""


def e22_p2p_off(lab):
    """A node with `node.p2p = false` tries no member, is tried by none,
    answers no STUN and keeps its configured peer; the pair stays relayed
    and the status names the reason on both sides."""
    a, b, c, x = lab.machine("a"), lab.machine("b"), lab.machine("c"), lab.machine("x")
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(b, "wan1", 2)
    _, wc = lab.attach(c, "wan1", 3)
    lab.attach(x, "wan1", 5)
    legacy = dict(kind="legacy", secure=False, cipher="aes-gcm")
    na = lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), **legacy)).start()
    nb = lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), peers=[(wa, "tcp")],
                                      **legacy)).start()
    nc = lab.node(c, "C", mesh_config(lab, "C", NETWORK, va(VC), peers=[(wa, "tcp")],
                                      node_extra={"p2p": False}, **legacy)).start()
    b.reach(VC, REACH)
    c.reach(VB, REACH)
    id_a, id_b, id_c = peer_id_of(na), peer_id_of(nb), peer_id_of(nc)
    nb.wait_status(lambda status: direct_state(status, id_c) == ("disabled", "peer_disable_p2p"),
                   DIRECT, "B to show C as peer_disable_p2p")
    nc.wait_status(lambda status: direct_state(status, id_b) == ("disabled", "local_disable_p2p"),
                   DIRECT, "C to show B as local_disable_p2p")
    # The pair stays relayed through A while both keep trying.
    quiet = time.monotonic() + 15
    while time.monotonic() < quiet:
        for node, peer in ((nb, id_c), (nc, id_b)):
            status = node.last_status()
            member = member_of(status, peer)
            direct = (member or {}).get("direct") or {}
            if (member is None or member["connection"] != "relay" or member["hops"] != 1
                    or direct.get("failures") != 0):
                raise LabError(f"{node.name} did not stay relayed with failures 0: {member}")
        time.sleep(0.5)
    b.reach(VC, 10)
    c.reach(VB, 10)
    # The configured peer is unaffected: C is a direct neighbour of A.
    nc.wait_status(lambda status: is_direct(status, id_a), DIRECT, "A as a direct neighbour of C")
    if direct_state(nc.last_status(), id_a)[0] != "connected":
        raise LabError(f"C's link to its configured peer A is not connected: {nc.last_status()}")
    # C's UDP listener answers no STUN; A's does (the probe itself works).
    asked = int(x.exec(["python3", "-c", BINDING_PROBE, wa, str(LISTEN_PORT)],
                       timeout=20).stdout.split()[0])
    if asked < 1:
        raise LabError("the control probe got no answer from A's STUN responder")
    answered = int(x.exec(["python3", "-c", BINDING_PROBE, wc, str(LISTEN_PORT)],
                          timeout=20).stdout.split()[0])
    if answered != 0:
        raise LabError(f"C answered {answered} Binding requests with p2p off")


# -- 0.4 / 0.5 scenarios ----------------------------------------------------

GROUP = "172.20.0.0/24"
VM = "172.20.0.10"
# The IPv6 host group covers two /64 links, one per gateway's LAN link.
GROUP6 = "fd10:127::/48"
VM6 = "fd10:127:0:2::20"
RESOLVER = "10.144.1.254"


def bytes_during(machine, link, action, direction=1):
    """Bytes a machine's link counted (0 = rx, 1 = tx) while `action` ran."""
    before = machine.link_bytes(link)[direction]
    action()
    return machine.link_bytes(link)[direction] - before


def wait_traffic_leaves(machine, link, probe, deadline):
    """Probe until fewer than 1000 bytes cross `link` of `machine` during one
    probe, i.e. the sender no longer uses that path. Returns the seconds taken.
    The bound hides nothing: a route that stays stale still times out."""
    start = time.monotonic()
    last = None
    while time.monotonic() - start < deadline:
        last = bytes_during(machine, link, probe)
        if last < 1000:
            return time.monotonic() - start
        time.sleep(0.5)
    raise LabError(f"B still sends to the group via the standby gateway after {deadline} s "
                   f"({last} bytes in the last probe)")


class FloodTrace:
    """One strict P04 flood with per-packet results and kernel counters
    snapshotted before and after on every machine given. Diagnostics only:
    the checks stay with the caller, who calls `fail(message)` when one trips;
    that prints the counter deltas and raises LabError with the packet-level
    summary."""

    def __init__(self, label, sender, machines, nodes):
        self.label, self.sender = label, sender
        self.machines = machines  # {name: Machine}
        self.nodes = nodes        # {name: node} for the last status lines
        self.detail = None
        self.before = self.after = None

    def run(self, address=None, count=20, size=1000):
        self.before = {n: m.net_counters() for n, m in self.machines.items()}
        self.detail = self.sender.flood_detail(address or VM, count, size)
        self.after = {n: m.net_counters() for n, m in self.machines.items()}
        return self.detail["answers"]

    def byte_deltas(self):
        """{machine: {interface: (rx, tx)}} for interfaces that moved bytes."""
        out = {}
        for name in self.machines:
            moved = {}
            for link in self.after[name]["links"]:
                rx = (self.after[name]["links"][link]["rx_bytes"]
                      - self.before[name]["links"].get(link, {}).get("rx_bytes", 0))
                tx = (self.after[name]["links"][link]["tx_bytes"]
                      - self.before[name]["links"].get(link, {}).get("tx_bytes", 0))
                if rx or tx:
                    moved[link] = (rx, tx)
            out[name] = moved
        return out

    def summary(self):
        d = self.detail
        rtts = d["rtts_ms"]
        rtt = f"{min(rtts):.2f}/{max(rtts):.2f} ms" if rtts else "none"
        moved = {n: {k: f"rx {v[0]} tx {v[1]}" for k, v in links.items()}
                 for n, links in self.byte_deltas().items()}
        return (f"[{self.label}] answers {d['answers']}, lost_seqs {d['lost_seqs']}, "
                f"outstanding {d['outstanding']}, late {d['late']}, rtt min/max {rtt}, "
                f"byte deltas {moved}")

    def dump(self):
        print(f"--- flood diagnostics [{self.label}] ---", flush=True)
        for name, machine in self.machines.items():
            note = self.after[name].get("note")
            if note:
                print(f"{name}: {note}", flush=True)
            changed = {k: v - self.before[name]["nstat"].get(k, 0)
                       for k, v in self.after[name]["nstat"].items()
                       if v != self.before[name]["nstat"].get(k, 0)}
            print(f"{name} nstat deltas: {changed}", flush=True)
            drops = {}
            for link, now in self.after[name]["links"].items():
                was = self.before[name]["links"].get(link, {})
                delta = {k: now[k] - was.get(k, 0) for k in
                         ("rx_dropped", "tx_dropped", "rx_errors", "tx_errors")
                         if now[k] != was.get(k, 0)}
                if delta:
                    drops[link] = delta
            print(f"{name} interface drop/error deltas: {drops}", flush=True)
            print(f"{name} ip -s neigh:\n{machine.neigh()}", flush=True)
        for name, node in self.nodes.items():
            for line in node.statuses()[-3:]:
                print(f"{name} status: {json.dumps(line)}", flush=True)

    def fail(self, message):
        self.dump()
        raise LabError(f"{message}; {self.summary()}")


def p04_host_group(lab):
    a, g1, g2, b, vm = (lab.machine(n) for n in ("a", "g1", "g2", "b", "vm"))
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    g1_wan, _ = lab.attach(g1, "wan1", 2)
    lab.attach(g2, "wan1", 3)
    lab.attach(b, "wan1", 4)
    # R joins later (phase 3); it carries a /32 inside the group on a link
    # to a stub machine, so that its own host check keeps it.
    r, stub = lab.machine("r"), lab.machine("rs")
    r_wan, _ = lab.attach(r, "wan1", 5)
    lab.link(r, stub, f"{VM}/32", "172.20.1.1/32")
    r.sysctl("net.ipv4.ip_forward", 1)
    # The virtual machine host sits behind both gateways (one link each).
    # A link whose peer is gone takes its routes with it, as a dead host's
    # would.
    vm.sysctl("net.ipv4.conf.all.ignore_routes_with_linkdown", 1)
    vm.sysctl("net.ipv4.conf.default.ignore_routes_with_linkdown", 1)
    g1_lan, _ = lab.link(g1, vm, "172.20.0.1/28", "172.20.0.10/28",
                         first_cidr6="fd10:127:0:1::1/64", second_cidr6="fd10:127:0:1::10/64")
    g2_lan, _ = lab.link(g2, vm, "172.20.0.17/28", "172.20.0.20/28",
                         first_cidr6="fd10:127:0:2::17/64", second_cidr6="fd10:127:0:2::20/64")
    # Phases 1 and 1b: replies must leave through the gateway that is
    # serving the group (G2). In a real deployment the group's hosts route
    # via the gateway that is actually serving, and a host that does not
    # forward would drop the replies; here G1 does not forward in either
    # phase, so G2 is preferred.
    vm.exec(["ip", "route", "add", "10.144.1.0/24", "via", "172.20.0.17", "metric", "10"])
    vm.exec(["ip", "route", "add", "10.144.1.0/24", "via", "172.20.0.1", "metric", "20"])
    g2.exec(["ip", "route", "add", f"{VM}/32", "via", "172.20.0.20"])
    # The IPv6 replies have only one way back: through G2, the one gateway
    # whose host routes IPv6 (G1 never does).
    vm.exec(["ip", "-6", "route", "add", "fd00:144::/64", "via", "fd10:127:0:2::17"])
    # G1's host starts with IPv4 forwarding off. The node switches it on
    # itself (phase 2) unless it cannot take the host lock (phase 1) or
    # cannot write the setting (phase 1b); G2 forwards throughout.
    g1.sysctl("net.ipv4.ip_forward", 0)
    g2.sysctl("net.ipv4.ip_forward", 1)
    # IPv6 is only routed when the host already forwards it: G1 never does
    # (0 is the default of a new namespace, set here so that the scenario
    # does not depend on it), G2 does.
    g1.sysctl("net.ipv6.conf.all.forwarding", 0)
    g2.sysctl("net.ipv6.conf.all.forwarding", 1)
    members = ["A", "G1", "G2", "B", "R"]
    groups = {"host_groups": [{"cidr": GROUP, "gateway": "gw1", "backup_gateway": "gw2"},
                              {"cidr": GROUP6, "gateway": "gw1", "backup_gateway": "gw2"}]}

    def node(machine, name, address, instance, peers):
        return lab.node(machine, name, mesh_config(
            lab, name, NETWORK, va(address), members=members, peers=peers,
            node_extra={"instance_id": instance}, top=groups,
            address_v6=f"fd00:144::{v6_hosts[name]}/64")).start()

    v6_hosts = {"A": 1, "G1": 0x11, "G2": 0x12, "B": 2, "R": 0x13}
    na = node(a, "A", VA, "hub", [])
    # G1's host lock is held by another process before its node starts
    # (phase 1); a lock held at start is the only way to meet it.
    holder = g1.hold_host_lock()
    n1 = node(g1, "G1", "10.144.1.11", "gw1", [(wa, "tcp")])
    n2 = node(g2, "G2", "10.144.1.12", "gw2", [(wa, "tcp")])
    nb = node(b, "B", VB, "member-b", [(wa, "tcp")])

    def wait_warning(node_, kinds, text, timeout, what):
        """Waits for a warning of one of `kinds` whose detail names `text`."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if any(w.get("warning") in kinds and text in str(w.get("detail", ""))
                   for w in node_.warnings()):
                return
            time.sleep(0.5)
        raise LabError(f"{node_.name} did not warn {what}: {node_.warnings()}")

    def expect_yielded(why):
        """G1 does not carry the group and G2 serves it, whatever the reason
        (`why` names it for the messages). Phases 1 and 1b run the same checks."""
        # The backup advertises once it has had a neighbour for STANDBY_SETTLE
        # (3 s, spec 15.7 rule 5); status lines follow the driver's 1 s tick and
        # this loop polls every 0.5 s, so about 5 s are expected. 10 s leave
        # room for the first route synchronisation without hiding a missing
        # takeover (the failover below allows 90 s for a dead gateway).
        taken = time.monotonic()
        n2.wait_status(
            lambda s: GROUP in s.get("standing_in", []) and GROUP in s.get("advertising", []),
            TAKEOVER, f"G2 standing in for {GROUP} while {why}")
        print(f"host group takeover ({why}): {time.monotonic() - taken:.1f} s", flush=True)
        status = n1.last_status()
        if status is None or any(group in status.get(field, [])
                                 for group in (GROUP, GROUP6)
                                 for field in ("advertising", "standing_in")):
            raise LabError(f"G1 advertises {GROUP} or {GROUP6} although {why}: {status}")
        wait_warning(n1, ("advertise_withdrawn",), GROUP, TAKEOVER,
                     f"advertise_withdrawn for {GROUP}")
        nb.wait_status(lambda s: GROUP in s.get("system_routes", []), REACH, f"route {GROUP}")
        b.reach(VM, REACH)
        answers = []
        tr = FloodTrace(f"expect_yielded via_g1 ({why})", b, {"B": b, "A": a, "G1": g1, "G2": g2},
                        {"B": nb, "A": na, "G1": n1, "G2": n2})
        via_g1 = bytes_during(g1, g1_lan, lambda: answers.append(tr.run()))
        if via_g1 > 5000:
            tr.fail(f"traffic to the group went through G1 although {why} "
                    f"({via_g1} bytes, {answers[-1]}/20 answers)")
        tr = FloodTrace(f"expect_yielded via_g2 ({why})", b, {"B": b, "A": a, "G1": g1, "G2": g2},
                        {"B": nb, "A": na, "G1": n1, "G2": n2})
        via_g2 = bytes_during(g2, g2_lan, lambda: answers.append(tr.run()))
        if via_g2 < 20 * 1000:
            tr.fail(f"only {via_g2} bytes reached the group through G2 while {why} "
                    f"({answers[-1]}/20 answers)")

    # Phase 1: G1's host lock is held by another process. The subnet router
    # takes that lock before it touches the host, so G1 warns
    # `subnet_router_lock_held` (stderr; the status line has no field for it),
    # changes nothing on the host and advertises nothing: it warns
    # `advertise_withdrawn` for the group and leaves it to the backup gateway.
    # The lock, not `ip_forward`, is what makes G1 yield: the node switches
    # forwarding on itself, so a host that merely has it off no longer does.
    for node_ in (n1, n2):
        node_.wait_status(lambda s: bool(s.get("neighbours")), REACH, "a neighbour")
    expect_yielded("G1's host lock is held")
    wait_warning(n1, ("subnet_router_lock_held",), "", TAKEOVER, "subnet_router_lock_held")
    # Staying at 0 shows that the node touched nothing without the lock.
    if g1.read_sysctl("net.ipv4.ip_forward") != "0":
        raise LabError("G1 changed net.ipv4.ip_forward without holding the host lock")

    # Phase 1b: the lock is free but switching forwarding on fails. The node
    # runs with /proc/sys read-only, so writing ip_forward (read as 0) fails;
    # the router is dropped as a whole, `ip_forwarding` reads off and G1
    # again advertises nothing. The lock holder goes first, so that the lock
    # is not what keeps G1 out.
    g1.release_host_lock(holder)
    n1.stop()
    n1.start(readonly_sysctl=True)
    n1.wait_status(lambda s: bool(s.get("neighbours")), REACH, "a neighbour")
    wait_warning(n1, ("advertise_withdrawn",), GROUP, REACH, f"advertise_withdrawn for {GROUP}")
    expect_yielded("switching forwarding on fails")
    if g1.read_sysctl("net.ipv4.ip_forward") != "0":
        raise LabError("G1's ip_forward changed although /proc/sys is read-only")

    # Phase 2: nothing stops G1 any more. It restarts (a running node only
    # warns `forwarding_changed`; what is advertised follows the host at
    # start), switches IPv4 forwarding on itself and advertises as gateway
    # again, and G2 stands down. G1's ip_forward is not set here.
    # G1 forwards again: restore the VM's original preference (G1 first,
    # G2 second) for phase 2, phase 3 and the crash failover.
    vm.exec(["ip", "route", "del", "10.144.1.0/24", "via", "172.20.0.17", "metric", "10"])
    vm.exec(["ip", "route", "del", "10.144.1.0/24", "via", "172.20.0.1", "metric", "20"])
    vm.exec(["ip", "route", "add", "10.144.1.0/24", "via", "172.20.0.1", "metric", "10"])
    vm.exec(["ip", "route", "add", "10.144.1.0/24", "via", "172.20.0.17", "metric", "20"])
    n1.stop()
    n1.start()
    n1.wait_status(lambda s: GROUP in s.get("advertising", []), REACH, f"G1 advertising {GROUP}")
    n2.wait_status(
        lambda s: GROUP not in s.get("standing_in", []) and GROUP not in s.get("advertising", []),
        REACH, f"G2 standing down for {GROUP}")
    # The node switched forwarding on itself.
    if g1.read_sysctl("net.ipv4.ip_forward") != "1":
        raise LabError("G1 advertises the group but did not switch net.ipv4.ip_forward on")

    nb.wait_status(lambda s: GROUP in s.get("system_routes", []), REACH, f"route {GROUP}")
    n1.wait_status(lambda s: GROUP in s.get("advertising", []), REACH, f"G1 advertising {GROUP}")
    b.reach(VM, REACH)
    status = n2.last_status()
    if status is None or GROUP in status.get("standing_in", []) or GROUP in status.get("advertising", []):
        raise LabError(f"the standby gateway advertises while the gateway is online: {status}")
    # G2's withdrawal reaches B through route sync via the hub, about a second
    # after G2 itself stands down; while both advertise B may still pick G2.
    waited = wait_traffic_leaves(g2, g2_lan, lambda: b.flood(VM, 5, 1000), CONVERGE)
    print(f"host group standby route dropped by B: {waited:.1f} s", flush=True)
    answers = []
    tr = FloodTrace("phase 2 standby", b, {"B": b, "A": a, "G1": g1, "G2": g2}, {"B": nb, "A": na, "G1": n1, "G2": n2})
    via_g2 = bytes_during(g2, g2_lan, lambda: answers.append(tr.run()))
    if via_g2 > 5000:
        tr.fail(f"traffic to the group went through the standby gateway "
                f"({via_g2} bytes, {answers[-1]}/20 answers)")

    # The IPv6 group: G1's host does not forward IPv6, so the node leaves
    # GROUP6 out and says so with `ipv6_forwarding_off` (its detail lists the
    # ranges left out) while it carries the IPv4 group, and G2, whose host
    # does, keeps it.
    wait_warning(n1, ("ipv6_forwarding_off",), GROUP6, TAKEOVER,
                 f"ipv6_forwarding_off for {GROUP6}")
    status = n1.last_status()
    if status is None or GROUP6 in status.get("advertising", []):
        raise LabError(f"G1 advertises {GROUP6} although its host does not forward IPv6: {status}")
    n2.wait_status(
        lambda s: GROUP6 in s.get("standing_in", []) and GROUP6 in s.get("advertising", []),
        TAKEOVER, f"G2 standing in for {GROUP6}")
    nb.wait_status(lambda s: GROUP6 in s.get("system_routes", []), REACH, f"route {GROUP6}")
    b.reach(VM6, REACH)
    answers = []
    mach6 = {"B": b, "A": a, "G1": g1, "G2": g2}
    nodes6 = {"B": nb, "A": na, "G1": n1, "G2": n2}
    tr_g2 = FloodTrace("ipv6 via_g2", b, mach6, nodes6)
    via_g2 = bytes_during(g2, g2_lan, lambda: answers.append(tr_g2.run(VM6)))
    tr_g1 = FloodTrace("ipv6 via_g1", b, mach6, nodes6)
    via_g1 = bytes_during(g1, g1_lan, lambda: answers.append(tr_g1.run(VM6)))
    if via_g2 < 20 * 1000:
        tr_g2.fail(f"only {via_g2} bytes reached {GROUP6} through G2 ({answers[0]}/20 answers)")
    if via_g1 > 5000:
        tr_g1.fail(f"traffic to {GROUP6} went through G1, which does not forward IPv6 "
                   f"({via_g1} bytes, {answers[-1]}/20 answers)")

    # Phase 3: a member that does not know the group advertises the VM's
    # /32 inside it (a configuration with the group would be refused: a
    # subnet in `subnets.advertise` may not overlap a host group range).
    # Nodes that know the group record the longer prefix as a conflict:
    # not routed, not installed as a route. `run` prints no `overlaps`
    # field, so this shows in `system_routes` and in where the bytes go.
    host = f"{VM}/32"
    nr = lab.node(r, "R", mesh_config(
        lab, "R", NETWORK, va("10.144.1.13"), members=members, peers=[(wa, "tcp")],
        advertise=[host], address_v6=f"fd00:144::{v6_hosts['R']}/64")).start()
    nr.wait_status(lambda s: host in s.get("advertising", []), REACH, f"R advertising {host}")
    # Route synchronisation takes a few seconds; the window then checks
    # that the /32 never becomes a route while the group's own stays.
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        for observer in (na, nb):
            routes = (observer.last_status() or {}).get("system_routes", [])
            if host in routes:
                raise LabError(f"{observer.name} routes {host} advertised inside the group: {routes}")
        time.sleep(0.5)
    nb.wait_status(lambda s: GROUP in s.get("system_routes", []), REACH, f"route {GROUP}")
    # Warm up like phases 1 and 2: R joining and the idle window above leave
    # the path cold, and the first pings of a cold path may be lost.
    b.reach(VM, REACH)
    # One flood feeds all three counters, so a loss and a capture can be told
    # apart: G1's uplink in, G1's LAN out, and R's uplink in both directions.
    rogue_before = r.link_bytes(r_wan)
    wan_before = g1.link_bytes(g1_wan)[0]
    lan_before = g1.link_bytes(g1_lan)[1]
    tr = FloodTrace("phase 3 rogue", b, {"B": b, "A": a, "G1": g1, "R": r},
                    {"B": nb, "A": na, "G1": n1, "R": nr})
    answers = tr.run()
    lan_after = g1.link_bytes(g1_lan)[1]
    wan_in = g1.link_bytes(g1_wan)[0] - wan_before
    rogue_after = r.link_bytes(r_wan)
    via_g1 = lan_after - lan_before
    rogue = max(rogue_after[0] - rogue_before[0], rogue_after[1] - rogue_before[1])
    if rogue > 5000:
        tr.fail(f"traffic to {VM} was captured by the member advertising {host} "
                f"({rogue} bytes on its uplink; {answers}/20 answers, "
                f"G1 wan in {wan_in}, LAN {via_g1})")
    if answers != 20:
        tr.fail(f"phase 3: only {answers}/20 answers (G1 wan in {wan_in}, "
                f"LAN {via_g1}, R {rogue})")
    if via_g1 < 20 * 1000 or wan_in < 20 * 1000:
        tr.fail(f"traffic to {VM} did not go through the gateway "
                f"({wan_in} bytes in on its uplink, {via_g1} to the LAN; "
                f"{answers}/20 answers, R {rogue} bytes)")

    # The gateway host dies: process, uplink and LAN link all gone.
    started = time.monotonic()
    n1.kill()
    lab.set_link(g1, g1_wan, False)
    lab.set_link(g1, g1_lan, False)
    n2.wait_status(lambda s: GROUP in s.get("standing_in", []), 90, f"G2 standing in for {GROUP}")
    b.reach(VM, 90)
    print(f"host group failover: {time.monotonic() - started:.1f} s", flush=True)
    tr = FloodTrace("post-failover via_g2", b, {"B": b, "A": a, "G2": g2, "R": r},
                    {"B": nb, "A": na, "G2": n2, "R": nr})
    via_g2 = bytes_during(g2, g2_lan, tr.run)
    if via_g2 < 20 * 1000:
        tr.fail(f"after failover only {via_g2} bytes reached the group through G2")


def path_topology(lab):
    """A, B, C, D on one segment, all reaching each other directly; A sends
    to B through C. Returns machines, A's node and C's uplink."""
    a, b, c, d = (lab.machine(n) for n in ("a", "b", "c", "d"))
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(b, "wan1", 2)
    c_wan, _ = lab.attach(c, "wan1", 3)
    lab.attach(d, "wan1", 4)
    members = ["A", "B", "C", "D"]
    na = lab.node(a, "A", mesh_config(
        lab, "A", NETWORK, va(VA), members=members,
        top={"routing": {"paths": [{"to_peer": VB, "via": [VC]}]}})).start()
    lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                 peers=[(wa, "tcp")])).start()
    nc = lab.node(c, "C", mesh_config(lab, "C", NETWORK, va(VC), members=members,
                                      peers=[(wa, "tcp")],
                                      node_extra={"waypoint_relay": True})).start()
    lab.node(d, "D", mesh_config(lab, "D", NETWORK, va(VD), members=members,
                                 peers=[(wa, "tcp")])).start()
    a.reach(VB, REACH)
    a.reach(VD, REACH)
    return a, b, c, d, na, nc, c_wan


def wait_path_active(a, c, c_wan, na):
    """Traffic A -> B crosses C's uplink and A reports the path active."""
    deadline = time.monotonic() + 90
    last = 0
    while time.monotonic() < deadline:
        last = bytes_during(c, c_wan, lambda: a.flood(VB, 20, 1000), direction=0)
        status = na.last_status() or {}
        states = [p.get("state") for p in status.get("paths", [])]
        if last >= 20 * 1000 and states == ["active"]:
            return
        time.sleep(1)
    raise LabError(f"path A -> B via C not active: {last} bytes on C, status {na.last_status()}")


def p07_custom_path(lab):
    a, b, c, d, na, nc, c_wan = path_topology(lab)
    wait_path_active(a, c, c_wan, na)
    # Control: traffic to D has no path and does not cross C.
    to_d = bytes_during(c, c_wan, lambda: a.flood(VD, 20, 1000), direction=0)
    if to_d > 5000:
        raise LabError(f"traffic A -> D crossed the waypoint ({to_d} bytes)")


def p08_path_fallback(lab):
    a, b, c, d, na, nc, c_wan = path_topology(lab)
    wait_path_active(a, c, c_wan, na)
    nc.kill()
    lab.set_link(c, c_wan, False)
    # Default routing carries the traffic on ...
    a.reach(VB, REACH)
    # ... and A names the unreachable waypoint.
    na.wait_status(
        lambda s: [(p.get("state"), p.get("unreachable")) for p in s.get("paths", [])]
        == [("fallback", VC)],
        90, f"path fallback naming {VC}")


def managed_paths(node):
    """The custom paths in the first network of a managed node's
    `GET /v1/mesh` (addresses, as the management API reports them)."""
    networks = node.mesh().get("networks") or []
    return list(networks[0].get("paths") or []) if networks else []


def managed_path_states(node):
    """The `state` of every custom path in the first network of a managed
    node's `GET /v1/mesh`."""
    return [path.get("state") for path in managed_paths(node)]


def wait_managed_path_active(a, c, c_wan, node, target):
    """Traffic A -> `target` crosses C's uplink and A's managed network
    reports its one path active."""
    deadline = time.monotonic() + 90
    last = 0
    while time.monotonic() < deadline:
        last = bytes_during(c, c_wan, lambda: a.flood(target, 20, 1000), direction=0)
        if last >= 20 * 1000 and managed_path_states(node) == ["active"]:
            return
        time.sleep(1)
    raise LabError(f"path A -> {target} via C not active: {last} bytes on C, "
                   f"states {managed_path_states(node)}")


def managed_path_topology(lab, first_target, all_managed=False):
    """A and C are anixcore nodes with no switch in their config (release
    defaults); B and D are plain nodes, or anixcore nodes too with
    `all_managed`. `routing.paths` on A (to `first_target` via C, or none when
    it is None) and `node.waypoint_relay` on C arrive through authenticated
    `PUT /v1/mesh`. Returns machines, both managed nodes, A's network config
    and C's uplink."""
    a, b, c, d = (lab.machine(n) for n in ("a", "b", "c", "d"))
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(b, "wan1", 2)
    c_wan, _ = lab.attach(c, "wan1", 3)
    lab.attach(d, "wan1", 4)
    node_a = lab.managed(a, "A", kernel_defaults=True).start()
    node_c = lab.managed(c, "C", kernel_defaults=True).start()
    managed = [node_a, node_c]
    if all_managed:
        managed += [lab.managed(b, "B", kernel_defaults=True).start(),
                    lab.managed(d, "D", kernel_defaults=True).start()]
    for node in managed:
        features = node.call("GET", "/v1/status")["body"]["features"]
        if "mesh_paths" not in features:
            raise LabError(f"{node.name}: mesh_paths is not on by default: {features}")

    net_a = mesh_config(lab, "A", NETWORK, va(VA), members=["B", "D"],
                        top=managed_path_to(first_target))
    net_c = mesh_config(lab, "C", NETWORK, va(VC), members=["B", "D"], peers=[(wa, "tcp")],
                        node_extra={"waypoint_relay": True})
    nets = {"A": net_a, "C": net_c}
    if all_managed:
        # Placeholder member keys until every static key is known.
        for name, address in (("B", VB), ("D", VD)):
            nets[name] = mesh_config(lab, name, NETWORK, va(address), members=["B", "D"],
                                     peers=[(wa, "tcp")])
    for node in managed:
        net = nets[node.name]
        del net["node"]["private_key"]  # the managed node keeps its own key
        net["tag"] = f"mesh-{NETWORK}"
        node.put_mesh({"networks": [net]})
        lab.keys[node.name] = (None, node.static_key(NETWORK))
    members = ["A", "B", "C", "D"]
    for node in managed:
        net = nets[node.name]
        net["network"]["native_keys"] = [lab.key(member)[1] for member in members]
        node.put_mesh({"networks": [net]})
    if not all_managed:
        lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                     peers=[(wa, "tcp")])).start()
        lab.node(d, "D", mesh_config(lab, "D", NETWORK, va(VD), members=members,
                                     peers=[(wa, "tcp")])).start()
    a.reach(VB, REACH)
    a.reach(VD, REACH)
    return a, b, c, d, node_a, node_c, net_a, c_wan


def managed_path_to(target):
    """The `routing` section: one path to `target` via C, or none."""
    paths = [] if target is None else [{"to_peer": target, "via": [VC]}]
    return {"routing": {"paths": paths}}


def p12_managed_paths(lab):
    """Release defaults (kernel 0.4.0): A and C are anixcore nodes with no
    switch in their config. `routing.paths` on A and `node.waypoint_relay`
    on C arrive through authenticated `PUT /v1/mesh`; a second PUT moves the
    path to another target without restarting anything by hand."""
    a, b, c, d, node_a, node_c, net_a, c_wan = managed_path_topology(lab, VB)
    wait_managed_path_active(a, c, c_wan, node_a, VB)
    # The first PUT's path is the only one: traffic to D does not cross C.
    to_d = bytes_during(c, c_wan, lambda: a.flood(VD, 20, 1000), direction=0)
    if to_d > 5000:
        raise LabError(f"traffic A -> D crossed the waypoint before D had a path ({to_d} bytes)")
    # Hot change: a second PUT names D instead of B.
    net_a.update(managed_path_to(VD))
    node_a.put_mesh({"networks": [net_a]})
    wait_managed_path_active(a, c, c_wan, node_a, VD)
    to_b = bytes_during(c, c_wan, lambda: a.flood(VB, 20, 1000), direction=0)
    if to_b > 5000:
        raise LabError(f"traffic A -> B still crossed the waypoint after the change ({to_b} bytes)")


def p14_managed_custom_path(lab):
    """P07 on the managed delivery chain: all four nodes are anixcore nodes at
    the release defaults (no switch in any config), A's `routing.paths` and
    C's `node.waypoint_relay` arrive through authenticated `PUT /v1/mesh`.
    Same assertions as P07, read from `GET /v1/mesh`: A -> B crosses C's
    uplink and the path is `active`; the control A -> D does not cross C."""
    a, b, c, d, node_a, node_c, net_a, c_wan = managed_path_topology(lab, VB, all_managed=True)
    wait_managed_path_active(a, c, c_wan, node_a, VB)
    to_d = bytes_during(c, c_wan, lambda: a.flood(VD, 20, 1000), direction=0)
    if to_d > 5000:
        raise LabError(f"traffic A -> D crossed the waypoint ({to_d} bytes)")


def p15_managed_path_fallback(lab):
    """P08 on the managed delivery chain (all four nodes anixcore at the
    release defaults, paths and `waypoint_relay` delivered by `PUT /v1/mesh`):
    once the path is active the waypoint is killed hard and its uplink cut.
    A still reaches B by default routing and its `GET /v1/mesh` reports the
    one path as `fallback` with `unreachable` naming the waypoint."""
    a, b, c, d, node_a, node_c, net_a, c_wan = managed_path_topology(lab, VB, all_managed=True)
    wait_managed_path_active(a, c, c_wan, node_a, VB)
    node_c.kill()
    lab.set_link(c, c_wan, False)
    # Default routing carries the traffic on ...
    a.reach(VB, REACH)
    # ... and A names the unreachable waypoint.
    node_a.wait_mesh(
        lambda s: [(p.get("state"), p.get("unreachable"))
                   for p in ((s.get("networks") or [{}])[0].get("paths") or [])]
        == [("fallback", VC)],
        90, f"path fallback naming {VC}")


def p13_hot_paths_same_connection(lab):
    """The same TCP connection A -> B (one connect, numbered records echoed by
    B) lives through hot `PUT /v1/mesh` changes of `routing.paths` on the
    anixcore node A: no path, then A -> B via C, then A -> D via C. It is
    never reset and never stalls (no round trip over 1 s); its bytes cross C's
    uplink only while a path to B names C. The node takes custom paths hot
    (`same_but_hot`), which is also checked directly: A's `anixmesh-<n>`
    interfaces keep their ifindex across both PUTs, so the network was not
    recreated (a restart would also come back within a few seconds, which the
    gap alone cannot tell). A change of `routing.policy` restarts the managed
    network, so it is not part of this scenario; the embedded engine's
    `mesh_set_paths` / `mesh_set_policy` are covered by the in-process test
    `crates/outbound-mesh/tests/hot_paths.rs`."""
    a, b, c, d, node_a, node_c, net_a, c_wan = managed_path_topology(lab, None)
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tcp_stream.py")
    stop = os.path.join(lab.workdir, "stream.stop")
    result = os.path.join(lab.workdir, "stream.json")
    ready = os.path.join(lab.workdir, "stream.ready")
    if os.path.exists(ready):
        os.remove(ready)
    port = "9090"
    server = subprocess.Popen(["ip", "netns", "exec", b.ns, "python3", "-I", script, "serve", port,
                               ready],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    client = None

    def via_c(seconds=2):
        return bytes_during(c, c_wan, lambda: time.sleep(seconds), direction=0)

    def wait_via_c(wanted, what):
        deadline = time.monotonic() + 60
        last = 0
        while time.monotonic() < deadline:
            last = via_c()
            if client.poll() is not None:
                raise LabError(f"the stream ended while waiting for {what}: {last_result()}")
            if (last >= 20 * 1000) == wanted and (wanted or last < 5000):
                return
        raise LabError(f"{what}: {last} bytes crossed C in the last 2 s")

    def last_result():
        try:
            with open(result, encoding="utf-8") as handle:
                return handle.read()
        except OSError:
            return "no result"

    def interfaces():
        # {name: ifindex} of the managed mesh interfaces in A's namespace.
        listing = a.exec(["ip", "-o", "link", "show"]).stdout
        return {match.group(2): int(match.group(1))
                for match in re.finditer(r"^(\d+):\s+(anixmesh-[^:@\s]+)", listing, re.M)}

    try:
        wait_listening(server, ready, b.name)
        client = subprocess.Popen(["ip", "netns", "exec", a.ns, "python3", "-I", script,
                                   "client", VB, port, stop, result],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        # No path yet: the stream goes direct, not through C.
        time.sleep(3)
        if client.poll() is not None:
            raise LabError(f"the stream did not start: {last_result()}")
        direct = via_c(3)
        if direct > 5000:
            raise LabError(f"the stream crossed the waypoint before any path ({direct} bytes)")
        before = interfaces()
        if not before:
            raise LabError("A has no anixmesh-<n> interface to tell a restart by")
        # Hot PUT 1: a path to B via C. The same connection now crosses C.
        net_a.update(managed_path_to(VB))
        node_a.put_mesh({"networks": [net_a]})
        wait_via_c(True, "the stream to cross C after the path to B arrived")
        # The reported state follows the probe round that confirms the
        # waypoint, which can land after the first records cross C (as P12
        # waits for both): it must reach `active` while the stream runs.
        deadline = time.monotonic() + 30
        states = managed_path_states(node_a)
        while states != ["active"] and time.monotonic() < deadline:
            if client.poll() is not None:
                raise LabError(f"the stream ended while waiting for the path state: {last_result()}")
            time.sleep(0.5)
            states = managed_path_states(node_a)
        if states != ["active"]:
            raise LabError(f"path to B via C not active: {states}")
        # Hot PUT 2: the path now names D; B's stream leaves C, same connection.
        net_a.update(managed_path_to(VD))
        node_a.put_mesh({"networks": [net_a]})
        wait_via_c(False, "the stream to leave C after the path moved to D")
        if client.poll() is not None:
            raise LabError(f"the stream ended after the path changes: {last_result()}")
        after = interfaces()
        if after != before:
            raise LabError(f"A's mesh interfaces changed across the hot PUTs (restarted?): "
                           f"{before} -> {after}")
    finally:
        with open(stop, "w", encoding="utf-8"):
            pass
        if client is not None:
            try:
                client.wait(timeout=60)
            except subprocess.TimeoutExpired:
                client.kill()
        server.kill()
    with open(result, encoding="utf-8") as handle:
        outcome = json.load(handle)
    if outcome["error"] is not None or client.returncode != 0:
        raise LabError(f"the connection broke across the hot changes: {outcome}")
    # 50 ms pacing: it must have kept sending through all three phases; a
    # restart of the network would show as a gap of seconds.
    if outcome["records"] < 100:
        raise LabError(f"the stream carried only {outcome['records']} records: {outcome}")
    if outcome["max_gap_s"] > 1:
        raise LabError(f"the stream stalled for {outcome['max_gap_s']} s across the changes")
    print(f"hot paths, same connection: {outcome}", flush=True)


def p10_dns(lab):
    a, b, c, d = (lab.machine(n) for n in ("a", "b", "c", "d"))
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    for machine, host in ((b, 2), (c, 3), (d, 4)):
        lab.attach(machine, "wan1", host)
    members = ["A", "B", "C", "D"]
    dns = {"dns": {"enabled": True, "suffix": "mesh.internal", "region": "eu",
                   "resolver_address": RESOLVER,
                   "names": [{"name": "files.eu", "address": VC}]}}
    lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=members, top=dns)).start()
    lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                 peers=[(wa, "tcp")], top=dns)).start()
    lab.node(c, "C", mesh_config(lab, "C", NETWORK, va(VC), members=members,
                                 peers=[(wa, "tcp")], top=dns)).start()
    # D reports the same host name as B: both addresses are answered (R28).
    lab.node(d, "D", mesh_config(lab, "D", NETWORK, va(VD), members=members,
                                 peers=[(wa, "tcp")], hostname="b", top=dns)).start()
    for address in (VA, VC, VD):
        b.reach(address, REACH)

    def expect(name, qtype, rcode, answers=None, tcp=False):
        deadline = time.monotonic() + REACH
        while True:
            got = b.dns(RESOLVER, name, qtype, tcp=tcp)
            ok = got.get("rcode") == rcode and (
                answers is None or sorted(got.get("answers", [])) == sorted(answers))
            if ok:
                return
            if time.monotonic() > deadline:
                raise LabError(f"{qtype} {name}{' (tcp)' if tcp else ''}: got {got}, "
                               f"expected rcode {rcode} answers {answers}")
            time.sleep(1)

    expect("a.eu.mesh.internal", "A", 0, [VA])
    expect("a.mesh.internal", "A", 0, [VA])
    expect("a", "A", 0, [VA])
    expect("files.eu.mesh.internal", "A", 0, [VC])
    expect("b.eu.mesh.internal", "A", 0, [VB, VD])
    expect("a.eu.mesh.internal", "A", 0, [VA], tcp=True)
    expect("1.1.144.10.in-addr.arpa", "PTR", 0, ["a.eu.mesh.internal"])
    expect("nosuch.eu.mesh.internal", "A", 3)
    expect("example.com", "A", 5)


EXTERNAL = "172.30.0"


def e15_router_beside_default_node(lab):
    """E06 with an idle anixcore of the release defaults on the gateway host:
    it advertises the bridge capability but holds no host lock, so the
    standalone `run` subnet router takes the lock, installs its table and is
    not withdrawn (`subnet_router_lock_held`). Then the other order: with the
    router running (lock held, mark kept), anixcore starts and restarts
    without alerts and still lists the capability."""
    g, h, b = lab.machine("g"), lab.machine("h"), lab.machine("b")
    lab.segment("wan1", WAN1)
    _, wg = lab.attach(g, "wan1", 1)
    lab.attach(b, "wan1", 2)
    host = lab.lan(g, h, LAN)
    h.exec(["ip", "route", "del", "default"])
    g.sysctl("net.ipv4.ip_forward", 0)
    # Started first, with no network: the order that used to take the lock.
    idle = lab.managed(g, "D", kernel_defaults=True).start()
    features = idle.call("GET", "/v1/status")["body"]["features"]
    if "mesh_external_bridge" not in features:
        raise LabError(f"the default node does not list the bridge capability: {features}")
    members = ["G", "B"]
    ng = lab.node(g, "G", mesh_config(lab, "G", NETWORK, va(VA), members=members,
                                      advertise=[f"{LAN}.0/24"])).start()
    nb = lab.node(b, "B", mesh_config(lab, "B", NETWORK, va(VB), members=members,
                                      peers=[(wg, "tcp")])).start()
    nb.wait_status(lambda s: f"{LAN}.0/24" in s.get("system_routes", []), REACH,
                   f"system route {LAN}.0/24")
    b.reach(host, REACH)
    table = "anixops_router_" + ng.interface.encode().hex()

    def router_tables():
        return [name for _, name in g.nft_tables() if name.startswith("anixops_router_")]

    if table not in router_tables():
        raise LabError(f"G has no table {table} beside the default node: {g.nft_tables()}")
    if g.read_sysctl("net.ipv4.ip_forward") != "1":
        raise LabError("G did not switch net.ipv4.ip_forward on beside the default node")
    # The idle node saw nothing wrong and raised nothing.
    status = idle.mesh()
    if status["networks"] or status.get("alerts"):
        raise LabError(f"the idle default node raised {status}")
    # A clean stop of the router leaves the default node running, and the
    # lock is free again: a restarted router takes it again.
    ng.stop()
    if router_tables() or g.read_sysctl("net.ipv4.ip_forward") != "0":
        raise LabError("G left router state after a stop")
    ng.start()
    nb.wait_status(lambda s: f"{LAN}.0/24" in s.get("system_routes", []), REACH,
                   f"system route {LAN}.0/24 after the router restarted")
    b.reach(host, REACH)
    if table not in router_tables():
        raise LabError("the restarted router has no table beside the default node")
    if idle.process.poll() is not None or idle.call("GET", "/v1/status")["status"] != 200:
        raise LabError("the default node did not survive the router")
    # The other order (recheck of #559, N-1): the router runs first, holding
    # the host lock and keeping the active mark, and anixcore starts (and
    # restarts, as an upgrade does) beside it. The mark is the router's, not
    # crash residue: no wait, no cleanup, no alert, capability listed, and
    # the router is not disturbed.
    for attempt in ("started", "restarted"):
        idle.stop()
        began = time.monotonic()
        idle.start()
        took = time.monotonic() - began
        if took > 10:
            raise LabError(f"anixcore {attempt} beside the router took {took:.1f}s")
        features = idle.call("GET", "/v1/status")["body"]["features"]
        if "mesh_external_bridge" not in features:
            raise LabError(f"anixcore {attempt} beside the router lost the bridge capability: {features}")
        status = idle.mesh()
        if status["networks"] or status.get("alerts"):
            raise LabError(f"anixcore {attempt} beside the router raised {status}")
        if "external_bridge_lock_held" in json.dumps(status):
            raise LabError(f"anixcore {attempt} beside the router says the lock is held: {status}")
        if table not in router_tables():
            raise LabError(f"the router lost its table when anixcore {attempt}")
        if g.read_sysctl("net.ipv4.ip_forward") != "1":
            raise LabError(f"anixcore {attempt} beside the router changed ip_forward")
        b.reach(host, REACH)


def p09_external_bridge(lab):
    br, m, x, e = (lab.machine(n) for n in ("br", "m", "x", "e"))
    lab.segment("wan1", WAN1)
    _, wbr = lab.attach(br, "wan1", 1)
    lab.attach(m, "wan1", 2)
    lab.attach(x, "wan1", 3)
    # The external network: only the bridge node has an interface on it,
    # and the external host has no route to the mesh.
    lab.link(br, e, f"{EXTERNAL}.1/24", f"{EXTERNAL}.10/24", first_name="ext0")
    host = f"{EXTERNAL}.10"

    # No switch in the config: the default-on external bridge of kernel
    # 0.4.0 final is what is proven here (the node holds the host lock only
    # while this network carries the bridge).
    bridge = lab.managed(br, "BR", kernel_defaults=True).start()
    network = mesh_config(lab, "BR", NETWORK, va(VA), members=["M", "X"])
    del network["node"]["private_key"]  # the managed node keeps its own key
    network["tag"] = f"mesh-{NETWORK}"
    network["external_bridge"] = {"interface": "ext0", "routes": [f"{EXTERNAL}.0/24"],
                                  "allow": [f"{VB}/32"]}
    # First PUT without this node's key: the network waits (native_keys_pending)
    # and the status gives the key, which is then listed, as the panel does.
    bridge.put_mesh({"networks": [network]})
    lab.keys["BR"] = (None, bridge.static_key(NETWORK))
    members = ["BR", "M", "X"]
    network["network"]["native_keys"] = [lab.key(member)[1] for member in members]
    bridge.put_mesh({"networks": [network]})

    lab.node(m, "M", mesh_config(lab, "M", NETWORK, va(VB), members=members,
                                 peers=[(wbr, "tcp")])).start()
    lab.node(x, "X", mesh_config(lab, "X", NETWORK, va(VC), members=members,
                                 peers=[(wbr, "tcp")])).start()
    bridge.wait_mesh(
        lambda s: s["networks"] and s["networks"][0].get("running")
        and (s["networks"][0].get("externalBridge") or {}).get("allowCount") == 1,
        REACH, "running network with externalBridge allowCount 1")
    m.reach(VA, REACH)
    x.reach(VA, REACH)
    # An allowed member reaches the external host; the answer can only come
    # back through the bridge's address translation.
    m.reach(host, REACH)
    # A member outside the allow list does not.
    x.unreachable(host, SILENCE)
    # A new connection from the external network into the mesh is dropped.
    e.exec(["ip", "route", "add", "10.144.1.0/24", "via", f"{EXTERNAL}.1"])
    e.unreachable(VB, SILENCE)
    e.unreachable(VA, 3)


# -- helpers -----------------------------------------------------------------


def expect_exit(node, code, fields):
    got = node.exit_code(REACH)
    if got != code:
        raise LabError(f"{node.name} exited {got}, expected {code}")
    line = node.stderr_json()
    if line is None:
        raise LabError(f"{node.name}: last stderr line is not JSON")
    for key, value in fields.items():
        if line.get(key) != value:
            raise LabError(f"{node.name}: stderr {line} has {key}={line.get(key)!r}, expected {value!r}")


def expect_config_refused(lab, machine, name, config):
    node = lab.node(machine, name, config, interface="anixmesh9").start()
    expect_exit(node, 2, {"error": "config"})


# -- registry ----------------------------------------------------------------

# id: (function, title, requirements)
ENABLED = {
    "E01": (e01_tcp, "同区两完整节点经 TCP 直连互访（安全模式）", ["R2", "R3", "R30"]),
    "E02": (e02_udp, "同区两完整节点经 UDP 直连互访（安全模式）", ["R2", "R3", "R30"]),
    "E03": (e03_relay, "底层不通的两节点经完整节点中转互访", ["R7", "R10"]),
    "E04": (e04_relay_off, "关闭中转的完整节点只作目的、不替他人转发", ["R10"]),
    "E05": (e05_access_node, "接入节点经完整节点入网，且不能监听", ["R10"]),
    "E06": (e06_subnet, "完整节点通告局域网子网，远端节点经组网访问局域网主机", ["R10", "R17"]),
    "E07": (e07_public_subnet, "通告公网网段的配置被拒绝", ["R5", "R17"]),
    "E08": (e08_wrong_secret, "网络密钥不同的节点无法入网", ["R2", "R30"]),
    "E09": (e09_not_native, "不在成员公钥清单中的节点被拒并在状态中标出", ["R30"]),
    "E10": (e10_startup_conflict, "端口或虚拟网卡被占用时拒绝启动并给出冲突原因", ["R12"]),
    "E11": (e11_legacy_mode, "旧网（默认模式）中我方节点互访", ["R2"]),
    "E12": (e12_unencrypted, "未加密网络须显式选择，未选择的节点丢弃明文流量", ["R14"]),
    "E13": (e13_managed_subnet, "受管网络的完整节点通告局域网子网，远端节点经组网访问局域网主机", ["R10", "R17"]),
    "E14": (e14_r30, "第一方旧网与受管网络按授权迁移转发并撤销", ["R30"]),
    "E15": (e15_router_beside_default_node, "默认开关的 anixcore 与独立子网路由同宿主共存，路由不被撤销", ["R10", "R17", "R36"]),
    "E16": (e16_legacy_direct, "旧网三完整节点只配一个引导对端，其余成员自动直连", ["R1", "R7"]),
    "E17": (e17_managed_on_demand, "受管网络按需直连：无流量保持中转，有流量后直连", ["R7", "R18"]),
    "E18": (e18_unreachable_candidates, "候选不可达时保持中转、退避重试且不刷屏", ["R7"]),
    "E19": (e19_cone_punch, "两个锥形 NAT 后的无监听节点经打洞直连，A 停止后仍可达", ["R7"]),
    "E20": (e20_symmetric_nat, "对称 NAT 后的节点保持中转并说明原因；两个对称 NAT 不尝试直连", ["R7"]),
    "E21": (e21_stun_rate_limit, "STUN 反射对同一来源限速，洪泛请求不被放大", ["R7"]),
    "E22": (e22_p2p_off, "关闭 node.p2p 的节点与成员保持中转，说明原因，不应答 STUN，配置的对端不受影响", ["R7"]),
    "E23": (e23_access_budget, "旧网接入端不发任何包就把直连补到预算（8 条含配置对端）后停止，有流量的成员仍可直连", ["R7", "R10"]),
    "P04": (p04_host_group, "宿主组网关通告组地址段，网关下线后改走备用网关", ["R10", "R21", "R25"]),
    "P07": (p07_custom_path, "自定义路径：全为我方途经点时严格按路径转发", ["R8"]),
    "P08": (p08_path_fallback, "自定义路径途经点不可达时回落默认路由并报告", ["R9"]),
    "P12": (p12_managed_paths, "受管节点经认证的 PUT 下发自定义路径与途经点开关，热更换路径后经途经点转发", ["R8"]),
    "P13": (p13_hot_paths_same_connection, "受管节点运行中热更换自定义路径，同一 TCP 连接不断且流量随路径改道", ["R8"]),
    "P14": (p14_managed_custom_path, "受管链路（全部节点 anixcore，发布默认值）上自定义路径严格按路径转发", ["R8"]),
    "P15": (p15_managed_path_fallback, "受管链路上自定义路径途经点不可达时回落默认路由并报告", ["R9"]),
    "P10": (p10_dns, "内网域名：节点按后缀本机应答成员名字", ["R28"]),
    "P11": (p11_openwrt, "OpenWrt 设备（官方 x86_64 rootfs 容器）安装软件包后入网并通告局域网", ["R32", "R35"]),
    "P09": (p09_external_bridge, "外部网络桥接：白名单成员经桥接节点访问外部网段，其余被丢弃", ["R36"]),
}

# id: (title, requirements, what it waits for)
PENDING = {
    "P01": ("两地区各两台边界节点经骨干互联，跨地区互访", ["R18", "R19", "R22"],
            "开源构建没有骨干链路实现（#342 已合并，engine-outbound 只有注册接口）；实际链路场景在闭源构建中运行"),
    "P02": ("一台边界节点下线后跨地区流量改走同区另一台边界节点", ["R19"],
            "同 P01"),
    "P03": ("地区间直连劣化时经第三地区绕行，恢复后切回", ["R19"],
            "同 P01；另需第三地区"),
    "P05": ("旧版节点与我方节点黑盒互通（两种模式）", ["R1", "R2"],
            "已在独立的互通工作流中运行（docs/mesh-interop.md 的 I01–I04），不进入本工作流的必过项；变量见 docs/manual-intervention.md"),
    "P06": ("旧版节点留在旧网，经我方桥接节点访问区域网络", ["R1", "R30"],
            "P05 与桥接迁移（规范 §15.11）"),
}


def run_one(binary, sid, keep, anixcore=None, openwrt=None):
    function = ENABLED[sid][0]
    lab = Lab(binary, keep=keep, anixcore=anixcore, openwrt=openwrt)
    started = time.monotonic()
    failed = True
    try:
        function(lab)
        failed = False
        return {"id": sid, "result": "passed", "seconds": round(time.monotonic() - started, 1)}
    except (LabError, OSError, Exception) as error:  # noqa: BLE001 - report every failure
        traceback.print_exc()
        return {"id": sid, "result": "failed", "error": str(error),
                "seconds": round(time.monotonic() - started, 1)}
    finally:
        lab.close(failed)


def check_docs(path):
    """The docs table and this registry must list the same scenarios."""
    rows = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            match = re.match(r"^\|\s*([EP]\d\d)\s*\|([^|]*)\|([^|]*)\|([^|]*)\|", line)
            if match:
                sid, _, reqs, status = (part.strip() for part in match.groups())
                rows[sid] = (sorted(re.findall(r"R\d+", reqs)), status)
    errors = []
    expected = {sid: (sorted(entry[2]), "启用") for sid, entry in ENABLED.items()}
    expected.update({sid: (sorted(entry[1]), "待启用") for sid, entry in PENDING.items()})
    for sid, (reqs, status) in expected.items():
        if sid not in rows:
            errors.append(f"{sid} missing from {path}")
            continue
        if rows[sid][0] != reqs:
            errors.append(f"{sid}: docs requirements {rows[sid][0]} != {reqs}")
        if rows[sid][1] != status:
            errors.append(f"{sid}: docs status {rows[sid][1]!r} != {status!r}")
    for sid in rows:
        if sid not in expected:
            errors.append(f"{sid} is in {path} but not in scenarios.py")
    for message in errors:
        print(message, file=sys.stderr)
    return not errors


def pending_results():
    return [{"id": sid, "result": "pending", "waits_for": entry[2]} for sid, entry in PENDING.items()]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary")
    parser.add_argument("--anixcore", help="anixcore binary for scenarios with managed nodes")
    parser.add_argument("--openwrt-image", help="local image of the OpenWrt router (openwrt-prepare.sh), for P11")
    parser.add_argument("--openwrt-packages", help="directory of the OpenWrt packages (package-openwrt.sh), for P11")
    parser.add_argument("--only", default="")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--first-round", type=int, default=1)
    parser.add_argument("--results")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--check-docs")
    args = parser.parse_args()

    if args.list:
        for sid, entry in ENABLED.items():
            print(f"{sid}  启用    {'、'.join(entry[2])}  {entry[1]}")
        for sid, entry in PENDING.items():
            print(f"{sid}  待启用  {'、'.join(entry[1])}  {entry[0]}（等待：{entry[2]}）")
        return 0
    if args.check_docs:
        return 0 if check_docs(args.check_docs) else 1
    if not args.binary:
        parser.error("--binary is required")
    if os.geteuid() != 0:
        parser.error("the testbed needs root (network namespaces)")
    if args.first_round < 1:
        parser.error("--first-round must be at least 1")

    openwrt = None
    if args.openwrt_image or args.openwrt_packages:
        if not (args.openwrt_image and args.openwrt_packages):
            parser.error("--openwrt-image and --openwrt-packages go together")
        openwrt = {"image": args.openwrt_image, "packages": args.openwrt_packages}
    selected = [sid.strip() for sid in args.only.split(",") if sid.strip()] or list(ENABLED)
    unknown = [sid for sid in selected if sid not in ENABLED]
    if unknown:
        parser.error(f"not enabled scenarios: {', '.join(unknown)}")

    results = []
    for round_number in range(args.first_round, args.first_round + args.repeat):
        for sid in selected:
            print(f"::group::{sid} round {round_number}: {ENABLED[sid][1]}", flush=True)
            result = run_one(args.binary, sid, args.keep, args.anixcore, openwrt)
            result["round"] = round_number
            print(f"{sid} round {round_number}: {result['result']} ({result['seconds']} s)", flush=True)
            print("::endgroup::", flush=True)
            results.append(result)
    if args.results:
        with open(args.results, "w", encoding="utf-8") as handle:
            json.dump({"results": results, "pending": pending_results()}, handle, ensure_ascii=False, indent=2)
    failed = [r for r in results if r["result"] != "passed"]
    for result in failed:
        print(f"FAILED {result['id']} round {result['round']}: {result['error']}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
