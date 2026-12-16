#!/usr/bin/env python3
"""E28-E30: bidirectional custom paths on the namespace testbed (spec §17.2.9).

Topology of all three: A, W (the waypoint), G (a subnet gateway advertising
192.168.10.0/24 with the LAN host H behind it) on one segment, all reaching
each other directly. A's path to the subnet goes through W with
`bidirectional = true`, so the return traffic of the subnet host must come
back through W as well. W's uplink counters tell the two directions apart: a
one-way path crosses W once per ping, a bidirectional one twice.

The scenarios are registered as pending (`pending.py`) until the capability
bit of field 4 opens (T17 step 5); they are enabled by moving them to
`ENABLED` in scenarios.py unchanged.
"""

import json
import os
import subprocess
import time

from lab import LabError, mesh_config, wait_listening

NETWORK = "eu"
WAN1 = "198.18.1"
VA, VW, VG = "10.144.1.1", "10.144.1.3", "10.144.1.4"
LAN, LAN2 = "192.168.10", "192.168.20"
REACH = 45
PING_COUNT, PING_SIZE = 20, 1000
# One direction of the flood is about 20 x 1028 bytes. Crossing W both ways
# must show twice that on both counters; crossing once stays under the line.
BOTH = 36000
ONCE = 30000
IDLE = 5000
FLOWS = 300
LIMIT = 256  # per (network, member) entries of W's connection table (§17.2.9)
UDP_PORT = "9091"


def va(address):
    return f"{address}/24"


def names(node, address):
    """The ways a status line can name a member: its virtual address or its id."""
    found = {address}
    status = node.last_status() or {}
    if status.get("peer_id") is not None:
        found.add(str(status["peer_id"]))
    return found


def topology(lab, *, waypoint_bidirectional, second_subnet=False):
    """Returns the machines (a, w, h, h2), the nodes (na, nw, ng) and W's uplink."""
    a, w, g, h = (lab.machine(n) for n in ("a", "w", "g", "h"))
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    w_wan, _ = lab.attach(w, "wan1", 3)
    lab.attach(g, "wan1", 4)
    lab.lan(g, h, LAN)
    advertise = [f"{LAN}.0/24"]
    paths = [{"to_subnet": f"{LAN}.0/24", "via": [VW], "bidirectional": True}]
    h2 = None
    if second_subnet:
        # Control: the same waypoint, a one-way path to a second subnet.
        h2 = lab.machine("h2")
        lab.lan(g, h2, LAN2)
        advertise.append(f"{LAN2}.0/24")
        paths.append({"to_subnet": f"{LAN2}.0/24", "via": [VW]})
    members = ["A", "W", "G"]
    w_extra = {"waypoint_relay": True}
    if waypoint_bidirectional:
        w_extra["bidirectional_waypoint"] = {
            "enabled": True,
            "grants": [{"member_key": lab.key("A")[1], "to_subnet": f"{LAN}.0/24"}],
        }
    na = lab.node(a, "A", mesh_config(lab, "A", NETWORK, va(VA), members=members,
                                      top={"routing": {"paths": paths}})).start()
    nw = lab.node(w, "W", mesh_config(lab, "W", NETWORK, va(VW), members=members,
                                      peers=[(wa, "tcp")], node_extra=w_extra)).start()
    ng = lab.node(g, "G", mesh_config(lab, "G", NETWORK, va(VG), members=members,
                                      peers=[(wa, "tcp")], advertise=advertise)).start()
    for subnet in advertise:
        na.wait_status(lambda s, subnet=subnet: subnet in s.get("system_routes", []), REACH,
                       f"system route {subnet}")
    return a, w, h, h2, na, nw, ng, w_wan


def crossing(machine, link, action):
    """(rx, tx) bytes a link counted while `action` ran."""
    before = machine.link_bytes(link)
    action()
    after = machine.link_bytes(link)
    return after[0] - before[0], after[1] - before[1]


def flood_via(a, w, w_wan, host):
    return crossing(w, w_wan, lambda: a.flood(host, PING_COUNT, PING_SIZE))


def destination_states(node):
    """`destinationStates` of A's first path (empty when absent)."""
    paths = (node.last_status() or {}).get("paths") or []
    return list(paths[0].get("destinationStates") or []) if paths else []


def wait_destination(node, predicate, what, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(predicate(item) for item in destination_states(node)):
            return
        time.sleep(0.5)
    raise LabError(f"A reports no destination {what} within {timeout} s: "
                   f"{(node.last_status() or {}).get('paths')}")


def e28_subnet_return_via_waypoint(lab):
    """The return traffic of a subnet host crosses the waypoint: both of W's
    counters show the echoes in both directions for the bidirectional path,
    and only the forward direction for a one-way path to a second subnet."""
    a, w, h, h2, na, nw, ng, w_wan = topology(lab, waypoint_bidirectional=True, second_subnet=True)
    a.reach(f"{LAN}.10", REACH)
    a.reach(f"{LAN2}.10", REACH)
    wait_destination(na, lambda item: item.get("state") == "active"
                     and item.get("gateway") in names(ng, VG), f"active through gateway {VG}")
    deadline = time.monotonic() + 90
    seen = (0, 0)
    while time.monotonic() < deadline:
        seen = flood_via(a, w, w_wan, f"{LAN}.10")
        if min(seen) >= BOTH:
            break
        time.sleep(1)
    else:
        raise LabError(f"the return of {LAN}.10 did not cross W: rx/tx {seen} bytes, "
                       f"paths {(na.last_status() or {}).get('paths')}")
    one_way = flood_via(a, w, w_wan, f"{LAN2}.10")
    if one_way[0] >= ONCE or one_way[1] >= ONCE:
        raise LabError(f"the one-way path to {LAN2}.0/24 crossed W both ways: {one_way} bytes")
    if one_way[0] < 20 * PING_SIZE:
        raise LabError(f"the one-way control did not cross W at all: {one_way} bytes")


def e29_waypoint_without_support(lab):
    """W does not take part in bidirectional paths (no
    `node.bidirectional_waypoint`): traffic keeps flowing by default routing,
    does not cross W, and A names the reason and W."""
    a, w, h, h2, na, nw, ng, w_wan = topology(lab, waypoint_bidirectional=False)
    a.reach(f"{LAN}.10", REACH)
    wait_destination(
        na, lambda item: item.get("state") == "fallback"
        and item.get("reason") == "bidirectional_unsupported"
        and item.get("unreachable") in names(nw, VW), f"fallback bidirectional_unsupported at {VW}")
    seen = flood_via(a, w, w_wan, f"{LAN}.10")
    if max(seen) >= IDLE:
        raise LabError(f"traffic to {LAN}.10 crossed W although it cannot be a bidirectional waypoint: "
                       f"rx/tx {seen} bytes")
    path = ((na.last_status() or {}).get("paths") or [{}])[0]
    if path.get("state") not in ("scoped", "mixed"):
        raise LabError(f"the path state is {path.get('state')!r}, expected scoped or mixed: {path}")


def e30_table_full_refuses_new_flows(lab):
    """A fills its 256 entries of W's connection table with UDP flows to H.
    Later flows are refused (the host never sees them, and the packets do not
    fall back to default routing), flows already in the table keep echoing,
    and A reports `bidirectional_capacity`."""
    a, w, h, h2, na, nw, ng, w_wan = topology(lab, waypoint_bidirectional=True)
    a.reach(f"{LAN}.10", REACH)
    wait_destination(na, lambda item: item.get("state") == "active", "active", 90)
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "udp_flows.py")
    ready = os.path.join(lab.workdir, "udp.ready")
    log = os.path.join(lab.workdir, "udp.log")
    result = os.path.join(lab.workdir, "udp.json")
    for path in (ready, log, result):
        if os.path.exists(path):
            os.remove(path)
    server = subprocess.Popen(["ip", "netns", "exec", h.ns, "python3", "-I", script, "serve",
                               UDP_PORT, ready, log],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_listening(server, ready, h.name)
        a.exec(["python3", "-I", script, "client", f"{LAN}.10", UDP_PORT, str(FLOWS), result],
               timeout=240)
        with open(result, encoding="utf-8") as handle:
            outcome = json.load(handle)
        with open(log, encoding="utf-8") as handle:
            reached = {line.strip() for line in handle}
    finally:
        server.terminate()
        server.wait(timeout=10)
    answered = outcome["answered"]
    # The entries used before the flows (the reach and wait pings) can take a
    # few of the 256, so the edge is blurred; the two ends are not.
    if len(answered) > LIMIT:
        raise LabError(f"{len(answered)} flows were answered, more than the {LIMIT} entries of the table")
    refused = sorted(set(range(LIMIT - 16)) - set(answered))
    if refused:
        raise LabError(f"flows below {LIMIT - 16} were refused: {refused[:10]}")
    leaked = [i for i in range(LIMIT + 1, FLOWS) if f"flow-{i:04d}" in reached]
    if leaked:
        raise LabError(f"flows past the table reached the host: {leaked[:10]}")
    if outcome["late_answered"] or "flow-late" in reached:
        raise LabError("a new flow after the table filled was accepted or fell back to default routing")
    if not outcome["first_alive"]:
        raise LabError("flow 0 stopped echoing once the table was full")
    wait_destination(na, lambda item: item.get("reason") == "bidirectional_capacity",
                     "bidirectional_capacity", 30)


# id: (function, title, requirements, what it waits for)
BIDIRECTIONAL = {
    "E28": (e28_subnet_return_via_waypoint,
            "双向路径：子网主机的回程经途经点，途经点网卡两个方向都有计数", ["R8", "R17"],
            "T17 第 5 步打开能力位（字段 4）并启用路由接入（§17.2.9）"),
    "E29": (e29_waypoint_without_support,
            "途经点不支持双向时回落默认路由，并报告原因与涉及的途经点", ["R9"],
            "同 E28"),
    "E30": (e30_table_full_refuses_new_flows,
            "连接表满载只拒新流，已有流不受影响并报告容量原因", ["R8"],
            "同 E28"),
}
