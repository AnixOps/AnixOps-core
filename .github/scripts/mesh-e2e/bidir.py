#!/usr/bin/env python3
"""E28-E31: bidirectional custom paths on the namespace testbed (spec §17.2.9).

Topology of all three: A, W (the waypoint), G (a subnet gateway advertising
192.168.10.0/24 with the LAN host H behind it) on one segment, all reaching
each other directly. A's path to the subnet goes through W with
`bidirectional = true`, so the return traffic of the subnet host must come
back through W as well. W's uplink counters tell the two directions apart: a
one-way path crosses W once per ping, a bidirectional one twice.

A is an `anixcore` node driven through `PUT /v1/mesh`: the per-destination
states (`destinationStates`) are part of its `GET /v1/mesh` snapshot, not of
the status line a plain `anixops-mesh run` prints. W and G are plain nodes.

The scenarios are enabled in scenarios.py (the capability bit of field 4 opens
when W sets `node.bidirectional_waypoint.enabled` in secure mode).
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
# 256 entries per (network, member): the same limit applies to A's local quota
# per waypoint and to W's connection table (§17.2.9). They are equal, so A's
# local quota refuses new flows first; the final `bidirectional_capacity`
# assertion therefore relies on A reporting the local exhaustion too.
LIMIT = 256
REFUSED = 24  # flows opened after the table is full
FLOWS = LIMIT + REFUSED
UDP_PORT = "9091"
# The ICMP entries of the reach pings idle out after 30 s; waiting a little
# longer leaves the table empty before E30 fills it.
ICMP_IDLE = 35
LOOP_PAYLOAD = 1000


def va(address):
    return f"{address}/24"


def names(node, address):
    """The ways a status can name a member: its virtual address or its id, all
    as strings (the id is a number on one side and a string on the other)."""
    found = {str(address)}
    status = node.last_status() or {}
    if status.get("peer_id") is not None:
        found.add(str(status["peer_id"]))
    return found


def topology(lab, *, waypoint_bidirectional, second_subnet=False):
    """Returns the machines (a, w, h, h2), the nodes (na, nw, ng) and W's uplink.

    A is a managed `anixcore` node (release defaults); its network arrives
    through `PUT /v1/mesh` twice, as in the managed path scenarios: first
    without A's own key being known to the others, then with all member keys."""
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
    na = lab.managed(a, "A", kernel_defaults=True).start()
    net_a = mesh_config(lab, "A", NETWORK, va(VA), members=["W", "G"],
                        top={"routing": {"paths": paths}})
    del net_a["node"]["private_key"]  # the managed node keeps its own key
    net_a["tag"] = f"mesh-{NETWORK}"
    na.put_mesh({"networks": [net_a]})
    lab.keys["A"] = (None, na.static_key(NETWORK))
    w_extra = {"waypoint_relay": True}
    if waypoint_bidirectional:
        w_extra["bidirectional_waypoint"] = {
            "enabled": True,
            "grants": [{"member_key": lab.key("A")[1], "to_subnet": f"{LAN}.0/24"}],
        }
    nw = lab.node(w, "W", mesh_config(lab, "W", NETWORK, va(VW), members=members,
                                      peers=[(wa, "tcp")], node_extra=w_extra)).start()
    ng = lab.node(g, "G", mesh_config(lab, "G", NETWORK, va(VG), members=members,
                                      peers=[(wa, "tcp")], advertise=advertise)).start()
    net_a["network"]["native_keys"] = [lab.key(member)[1] for member in members]
    na.put_mesh({"networks": [net_a]})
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
    """`destinationStates` of A's first path in its `GET /v1/mesh` snapshot
    (empty when absent)."""
    networks = node.mesh().get("networks") or []
    paths = (networks[0].get("paths") or []) if networks else []
    return list(paths[0].get("destinationStates") or []) if paths else []


def path_state(node):
    networks = node.mesh().get("networks") or []
    paths = (networks[0].get("paths") or []) if networks else []
    return paths[0] if paths else {}


def wait_states(node, predicate, what, timeout=90, drive=None):
    """Waits until `predicate(list of destination states)` holds. A registration
    is only started by a packet of a new flow once the path is judged usable
    (spec §17.2.9: packets before that take default routing and stay pinned to
    it), so `drive` sends one probe per round for the waits that need it."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate(destination_states(node)):
            return
        if drive is not None:
            drive()
        time.sleep(0.5)
    raise LabError(f"A reports no destination {what} within {timeout} s: {path_state(node)}")


def wait_destination(node, predicate, what, timeout=90, drive=None):
    wait_states(node, lambda states: any(predicate(item) for item in states), what, timeout, drive)


def same(value, wanted):
    """`value` names a member in `wanted` (strings on both sides)."""
    return value is not None and str(value) in wanted


def e28_subnet_return_via_waypoint(lab):
    """The return traffic of a subnet host crosses the waypoint: both of W's
    counters show the echoes in both directions for the bidirectional path,
    and only the forward direction for a one-way path to a second subnet."""
    a, w, h, h2, na, nw, ng, w_wan = topology(lab, waypoint_bidirectional=True, second_subnet=True)
    a.reach(f"{LAN}.10", REACH)
    a.reach(f"{LAN2}.10", REACH)
    wait_destination(na, lambda item: item.get("state") == "active"
                     and same(item.get("gateway"), names(ng, VG)), f"active through gateway {VG}",
                     drive=lambda: a.ping(f"{LAN}.10"))
    deadline = time.monotonic() + 90
    seen = (0, 0)
    while time.monotonic() < deadline:
        seen = flood_via(a, w, w_wan, f"{LAN}.10")
        if min(seen) >= BOTH:
            break
        time.sleep(1)
    else:
        raise LabError(f"the return of {LAN}.10 did not cross W: rx/tx {seen} bytes, "
                       f"paths {path_state(na)}")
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
        and same(item.get("unreachable"), names(nw, VW)), f"fallback bidirectional_unsupported at {VW}")
    seen = flood_via(a, w, w_wan, f"{LAN}.10")
    if max(seen) >= IDLE:
        raise LabError(f"traffic to {LAN}.10 crossed W although it cannot be a bidirectional waypoint: "
                       f"rx/tx {seen} bytes")
    path = path_state(na)
    if path.get("state") not in ("scoped", "mixed"):
        raise LabError(f"the path state is {path.get('state')!r}, expected scoped or mixed: {path}")


def udp_script():
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "udp_flows.py")


def start_echo_server(lab, h):
    """UDP echo on H; returns (process, log path)."""
    ready = os.path.join(lab.workdir, "udp.ready")
    log = os.path.join(lab.workdir, "udp.log")
    for path in (ready, log):
        if os.path.exists(path):
            os.remove(path)
    server = subprocess.Popen(["ip", "netns", "exec", h.ns, "python3", "-I", udp_script(), "serve",
                               UDP_PORT, ready, log],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_listening(server, ready, h.name)
    except Exception:
        server.terminate()
        raise
    return server, log


def host_log(log):
    with open(log, encoding="utf-8") as handle:
        return {line.strip() for line in handle}


def e30_table_full_refuses_new_flows(lab):
    """A fills its 256 entries of W's connection table with UDP flows to H.
    Later flows are refused (the host never sees them, and the packets do not
    fall back to default routing), flows already in the table keep echoing,
    and A reports `bidirectional_capacity`.

    Timing: the refused phase stays well inside the 30 s capacity fallback
    and the 30 s idle time of the ICMP entries (the table is emptied of them
    first, and only REFUSED flows are opened afterwards, with a short wait
    each), and flow 0 is refreshed every 10 s against its 60 s UDP idle time."""
    a, w, h, h2, na, nw, ng, w_wan = topology(lab, waypoint_bidirectional=True)
    a.reach(f"{LAN}.10", REACH)
    wait_destination(na, lambda item: item.get("state") == "active", "active", 90,
                     drive=lambda: a.ping(f"{LAN}.10"))
    time.sleep(ICMP_IDLE)
    result = os.path.join(lab.workdir, "udp.json")
    if os.path.exists(result):
        os.remove(result)
    server, log = start_echo_server(lab, h)
    try:
        a.exec(["python3", "-I", udp_script(), "client", f"{LAN}.10", UDP_PORT, str(FLOWS), result],
               timeout=120)
        with open(result, encoding="utf-8") as handle:
            outcome = json.load(handle)
        reached = host_log(log)
    finally:
        server.terminate()
        server.wait(timeout=10)
    answered = outcome["answered"]
    # The table was emptied of the reach pings, so the edge is sharp up to
    # a few entries; the two ends are not blurred.
    if len(answered) > LIMIT:
        raise LabError(f"{len(answered)} flows were answered, more than the {LIMIT} entries of the table")
    refused = sorted(set(range(LIMIT - 16)) - set(answered))
    if refused:
        raise LabError(f"flows below {LIMIT - 16} were refused: {refused[:10]}")
    leaked = [i for i in range(LIMIT, FLOWS) if f"flow-{i:04d}" in reached]
    if leaked:
        raise LabError(f"flows past the table reached the host: {leaked[:10]}")
    if outcome["late_answered"] or "flow-late" in reached:
        raise LabError("a new flow after the table filled was accepted or fell back to default routing")
    if not outcome["first_alive"]:
        raise LabError("flow 0 stopped echoing once the table was full")
    wait_destination(na, lambda item: item.get("reason") == "bidirectional_capacity",
                     "bidirectional_capacity", 30)


def read_loop(path):
    """[(time, seq, answered)] of the loop flow's log."""
    rows = []
    if os.path.exists(path):
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) == 3:
                    rows.append((float(parts[0]), int(parts[1]), parts[2] == "1"))
    return rows


def e31_waypoint_down_freezes_flow(lab):
    """One long-lived UDP flow through the bidirectional path (a loop of
    echoes from one socket). W's uplink goes down: A reports fallback naming
    W; the flow's packets are dropped, never sent as plain Data past W, so
    none reaches H and none is answered, while a new flow takes default
    routing. After the uplink is back and the path is active again the same
    flow resumes, and its return crosses W again. The whole interruption stays
    inside the 60 s UDP idle time of the mapping."""
    a, w, h, h2, na, nw, ng, w_wan = topology(lab, waypoint_bidirectional=True)
    a.reach(f"{LAN}.10", REACH)
    wait_destination(na, lambda item: item.get("state") == "active", "active", 90,
                     drive=lambda: a.ping(f"{LAN}.10"))
    server, log = start_echo_server(lab, h)
    loop_log = os.path.join(lab.workdir, "udp-loop.log")
    stop = os.path.join(lab.workdir, "udp-loop.stop")
    for path in (loop_log, stop):
        if os.path.exists(path):
            os.remove(path)
    loop = subprocess.Popen(["ip", "netns", "exec", a.ns, "python3", "-I", udp_script(), "loop",
                             f"{LAN}.10", UDP_PORT, loop_log, stop, str(LOOP_PAYLOAD)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        deadline = time.monotonic() + 60
        while sum(1 for _, _, ok in read_loop(loop_log) if ok) < 10:
            if time.monotonic() > deadline or loop.poll() is not None:
                raise LabError(f"the loop flow was not answered before the interruption: {read_loop(loop_log)[-5:]}")
            time.sleep(0.5)
        # Interruption.
        down = time.time()
        lab.set_link(w, w_wan, False)
        wait_destination(na, lambda item: item.get("state") == "fallback"
                         and same(item.get("unreachable"), names(nw, VW)), f"fallback at {VW}", 40)
        fresh = os.path.join(lab.workdir, "udp-new.json")
        a.exec(["python3", "-I", udp_script(), "client", f"{LAN}.10", UDP_PORT, "1", fresh], timeout=30)
        with open(fresh, encoding="utf-8") as handle:
            new_flow = json.load(handle)
        lab.set_link(w, w_wan, True)
        up = time.time()
        if up - down > 45:
            raise LabError(f"detecting the failure took {up - down:.0f} s, past the mapping's idle time")
        if 0 not in new_flow["answered"]:
            raise LabError("a new flow during the interruption was not carried by default routing")
        wait_destination(na, lambda item: item.get("state") == "active"
                         and same(item.get("gateway"), names(ng, VG)), "active again", 90,
                         drive=lambda: a.ping(f"{LAN}.10"))
        recovered = time.time()
        # The same socket answers again, and its return crosses W.
        deadline = time.monotonic() + 30
        while not any(ok and when > recovered for when, _, ok in read_loop(loop_log)):
            if time.monotonic() > deadline:
                raise LabError("the frozen flow did not resume after the path was active again")
            time.sleep(0.5)
        began = time.time()
        seen = crossing(w, w_wan, lambda: time.sleep(6))
        ended = time.time()
        rows = read_loop(loop_log)
        reached = host_log(log)
    finally:
        open(stop, "w", encoding="utf-8").close()
        try:
            loop.wait(timeout=10)
        except subprocess.TimeoutExpired:
            loop.kill()
        server.terminate()
        server.wait(timeout=10)
    during = [(seq, ok) for when, seq, ok in rows if down + 1 < when < up]
    if not during:
        raise LabError("the loop flow sent nothing during the interruption")
    answered = [seq for seq, ok in during if ok]
    if answered:
        raise LabError(f"the frozen flow was answered during the interruption: seq {answered[:10]}")
    leaked = [seq for seq, _ in during if f"loop-{seq:06d}" in reached]
    if leaked:
        raise LabError(f"packets of the frozen flow reached the host during the interruption: {leaked[:10]}")
    packets = sum(1 for when, _, ok in rows if ok and began <= when <= ended)
    if packets < 5:
        raise LabError(f"only {packets} echoes after the recovery")
    if min(seen) < 1.7 * packets * LOOP_PAYLOAD:
        raise LabError(f"after the recovery the return of the flow did not cross W again: "
                       f"rx/tx {seen} bytes for {packets} echoes of {LOOP_PAYLOAD} bytes")


# id: (function, title, requirements), spliced into ENABLED in scenarios.py
BIDIRECTIONAL = {
    "E28": (e28_subnet_return_via_waypoint,
            "双向路径：子网主机的回程经途经点，途经点网卡两个方向都有计数", ["R8", "R17"]),
    "E29": (e29_waypoint_without_support,
            "途经点不支持双向时回落默认路由，并报告原因与涉及的途经点", ["R9"]),
    "E30": (e30_table_full_refuses_new_flows,
            "连接表满载只拒新流，已有流不受影响并报告容量原因", ["R8"]),
    "E31": (e31_waypoint_down_freezes_flow,
            "途经点中断时已有流冻结（丢弃，不改为普通 Data），新流走默认路由，恢复后原流继续并经途经点", ["R8", "R9"]),
}
