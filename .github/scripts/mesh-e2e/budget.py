#!/usr/bin/env python3
"""E23: the direct budget of a legacy network's access node (spec §20.2.1 item 8).

Only first-party nodes. D (role access) names one peer, the hub A; eleven more
full nodes listen on the same segment. D must connect to seven of them on its
own (the budget of eight counts A) without sending a packet to any, stop
there, and still go direct to an eighth as soon as it sends traffic to it (a member in use is not limited).
"""

import time

from lab import LabError, mesh_config

NETWORK = "eu"
WAN1 = "198.18.1"
BUDGET = 8  # direct links an access node holds in all, its configured peer A among them
OWN = BUDGET - 1  # links of its own attempts: the rest of the budget
SETTLE = 120  # seconds for the budget to fill (two attempts at a time)
STEADY = 40  # seconds the count must stay put
USE = 60  # seconds for a member in use to become direct
FULL_NODES = 11


def own_links(status):
    """Members D connected to by its own attempt (a listener or a punch)."""
    return [m for m in (status or {}).get("members", [])
            if (m.get("direct") or {}).get("method") in ("listener", "punch")]


def e23_access_budget(lab):
    """The access node fills its budget unprompted, holds it, and lets a
    member in use through."""
    legacy = dict(kind="legacy", secure=False, cipher="aes-gcm")

    def address(index):
        return f"10.144.1.{index}"

    a, d = lab.machine("a"), lab.machine("d")
    lab.segment("wan1", WAN1)
    _, wa = lab.attach(a, "wan1", 1)
    lab.attach(d, "wan1", 2)
    lab.node(a, "A", mesh_config(lab, "A", NETWORK, f"{address(1)}/24", **legacy)).start()
    nodes = {}
    for index in range(FULL_NODES):
        name = f"F{index}"
        machine = lab.machine(name.lower())
        lab.attach(machine, "wan1", 10 + index)
        node = lab.node(machine, name, mesh_config(
            lab, name, NETWORK, f"{address(10 + index)}/24", peers=[(wa, "tcp")], **legacy)).start()
        nodes[name] = node
    nd = lab.node(d, "D", mesh_config(lab, "D", NETWORK, f"{address(2)}/24", peers=[(wa, "tcp")],
                                      listen=False, role="access", **legacy)).start()
    ids = {node.wait_status(lambda s: "peer_id" in s, 45, "a status line")["peer_id"]: name
           for name, node in nodes.items()}
    # The budget fills with no packet from D to any of them.
    deadline = time.monotonic() + SETTLE
    while time.monotonic() < deadline:
        count = len(own_links(nd.last_status()))
        if count > OWN:
            raise LabError(f"D holds {count} links of its own, over the budget ({OWN} besides A)")
        if count == OWN:
            break
        time.sleep(1)
    else:
        raise LabError(f"D never reached {OWN} links of its own: {nd.last_status()}")
    # It stops there; the others stay relayed and idle.
    quiet = time.monotonic() + STEADY
    while time.monotonic() < quiet:
        count = len(own_links(nd.last_status()))
        if count != OWN:
            raise LabError(f"D's own links went from {OWN} to {count} while idle")
        time.sleep(1)
    status = nd.last_status()
    left = [m for m in status["members"] if m.get("peer_id") in ids
            and (m.get("direct") or {}).get("method") not in ("listener", "punch")]
    if len(left) != FULL_NODES - OWN:
        raise LabError(f"expected {FULL_NODES - OWN} members without a link: {left}")
    for member in left:
        if member["connection"] != "relay":
            raise LabError(f"a member without a link is not relayed: {member}")
        if (member.get("direct") or {}).get("state") != "not_attempted":
            raise LabError(f"a member over the budget is being tried: {member}")
    # Traffic to one of them takes it past the budget.
    target = left[0]
    name = ids[target["peer_id"]]
    index = int(name[1:])
    deadline = time.monotonic() + USE
    while time.monotonic() < deadline:
        d.ping(address(10 + index))
        member = next((m for m in nd.last_status()["members"] if m.get("peer_id") == target["peer_id"]),
                      None)
        if member and member["connection"] == "direct" and member["hops"] == 0:
            break
        time.sleep(1)
    else:
        raise LabError(f"D never went direct to {name} while pinging it: {nd.last_status()}")
    d.exec(["ping", "-n", "-q", "-c", "2", "-W", "2", address(10 + index)])
    if len(own_links(nd.last_status())) != OWN + 1:
        raise LabError(f"the member in use was not added to the {OWN} held links")
