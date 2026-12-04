#!/usr/bin/env python3
"""Isolated Linux legacy-to-region forwarding regression (spec §15.11.3).

The two peers are first-party binaries; black-box legacy coverage remains P06.
"""

import hashlib
import json
import time

from lab import LabError, mesh_config

OLD = "r30-old"
HOME = "mesh-eu"
OLD_TAG, HOME_TAG = f"mesh-{OLD}", HOME
OLD_PREFIX, HOME_PREFIX = "10.126.40.0/24", "10.150.12.0/24"
OLD_BRIDGE, OLD_CLIENT = "10.126.40.1", "10.126.40.2"
HOME_BRIDGE, HOME_CLIENT = "10.150.12.1", "10.150.12.2"
OLD_WAN_BRIDGE, OLD_WAN_CLIENT = "198.18.41.1", "198.18.41.2"
HOME_WAN_BRIDGE, HOME_WAN_CLIENT = "198.18.42.1", "198.18.42.2"
OLD_PORT = 11011

REACH = 45
CONVERGE = 30
SILENCE = 5


def legacy_config(lab, name, address, *, peers=(), advertise=()):
    config = mesh_config(
        lab, name, OLD, f"{address}/24", kind="legacy", secure=False, cipher="aes-gcm",
        peers=peers, advertise=advertise, accept=[],
    )
    for endpoint in config["node"]["listen"] + config["peers"]:
        endpoint["port"] = OLD_PORT
    return config


def usable_network(network, address, secure, peer):
    return (
        network.get("running") is True
        and network.get("address") == f"{address}/24"
        and network.get("forward_secrecy") is secure
        and any(
            neighbour.get("address") == peer and neighbour.get("forward_secrecy") is secure
            for neighbour in network.get("peers", [])
        )
    )


def route_entries(machine, prefix):
    return json.loads(machine.exec(["ip", "-j", "-4", "route", "show", "exact", prefix]).stdout)


def wait_reciprocal_routes(old, home, present):
    deadline = time.monotonic() + CONVERGE
    observed = {}
    while time.monotonic() < deadline:
        ready = True
        for node, prefix in ((old, HOME_PREFIX), (home, OLD_PREFIX)):
            if not node.alive():
                raise LabError(f"{node.name} exited while checking {prefix}")
            status = node.last_status()
            learned = status is not None and prefix in status.get("system_routes", [])
            installed = route_entries(node.machine, prefix)
            observed[node.name] = {"prefix": prefix, "learned": learned, "kernel_routes": installed}
            if present:
                expected_device = bool(installed) and all(
                    route.get("dev") == node.interface for route in installed
                )
                ready = ready and learned and expected_device
            else:
                ready = ready and status is not None and not learned and not installed
        if ready:
            return
        time.sleep(0.5)
    expect = "installed on the peer TUNs" if present else "withdrawn from the peers"
    raise LabError(f"R30 reciprocal prefixes were not {expect}: {observed}")


def e14_r30(lab):
    # This topology needs no segment switch. Reuse the harness's namespace
    # for the bridge itself and attach each peer and the LAN directly.
    bridge_host = lab.switch
    old_host, home_host, lan_host = lab.machine("old"), lab.machine("home"), lab.machine("lan")
    lan_address = lab.lan(bridge_host, lan_host, "192.168.39")
    lan_host.exec(["ip", "route", "del", "default"])
    lab.link(bridge_host, old_host, f"{OLD_WAN_BRIDGE}/24", f"{OLD_WAN_CLIENT}/24")
    lab.link(bridge_host, home_host, f"{HOME_WAN_BRIDGE}/24", f"{HOME_WAN_CLIENT}/24")
    bridge_host.sysctl("net.ipv4.ip_forward", 0)
    old_host.unreachable(HOME_WAN_CLIENT, 1)
    home_host.unreachable(OLD_WAN_CLIENT, 1)

    # Only the ordinary LAN is advertised; cross-network authority comes
    # exclusively from the typed pair submitted below.
    old_item = legacy_config(
        lab, "BridgeOld", OLD_BRIDGE, peers=[(OLD_WAN_CLIENT, "tcp")], advertise=[],
    )
    old_item["tag"] = OLD_TAG
    home_item = mesh_config(
        lab, "BridgeHome", HOME, f"{HOME_BRIDGE}/24", secure=True, members=["Home"],
        advertise=["192.168.39.0/24"], accept=[],
    )
    home_item["tag"] = HOME_TAG
    del home_item["node"]["private_key"]  # E13: let the managed process persist its own key.

    old = lab.node(old_host, "Old", legacy_config(lab, "Old", OLD_CLIENT)).start()
    bridge = lab.managed(bridge_host, "Bridge", switches=("mesh_legacy_forwarding",)).start()
    bridge.put_mesh({"networks": [old_item, home_item]})
    bridge.wait_mesh(
        lambda s: any(n.get("tag") == HOME_TAG and n.get("running") is False
                      and (n.get("failure") or {}).get("code") == "native_keys_pending"
                      for n in s.get("networks", [])),
        REACH, "the managed home network awaiting admission of its fresh key",
    )
    lab.keys["BridgeHome"] = (None, bridge.static_key(HOME))
    members = ["BridgeHome", "Home"]
    home_item["network"]["native_keys"] = [lab.key(member)[1] for member in members]
    bridge.put_mesh({"networks": [old_item, home_item]})
    home = lab.node(home_host, "Home", mesh_config(
        lab, "Home", HOME, f"{HOME_CLIENT}/24", secure=True, members=members,
        peers=[(HOME_WAN_BRIDGE, "tcp")],
    )).start()

    def old_and_home_running(status):
        networks = {network["tag"]: network for network in status.get("networks", [])}
        return (set(networks) == {OLD_TAG, HOME_TAG}
                and usable_network(networks[OLD_TAG], OLD_BRIDGE, False, OLD_CLIENT)
                and usable_network(networks[HOME_TAG], HOME_BRIDGE, True, HOME_CLIENT))

    bridge.wait_mesh(old_and_home_running, REACH, "both bridge networks and their live peers")
    old_host.reach(OLD_BRIDGE, REACH)
    home_host.reach(HOME_BRIDGE, REACH)
    print("R30 local mesh links ready", flush=True)

    home_host.reach(lan_address, REACH)
    wait_reciprocal_routes(old, home, present=False)
    old_host.unreachable(HOME_CLIENT, SILENCE)
    home_host.unreachable(OLD_CLIENT, SILENCE)

    # Pair digest binds precisely the IDs, tags, direction classes and CIDRs.
    pair = {
        "bridge_id": "bridge-9",
        "managed": {"id": "region-4", "tag": HOME_TAG},
        "legacy": {"id": "legacy-7", "tag": OLD_TAG},
        "to_managed": [{"class": "legacy_virtual", "cidr": OLD_PREFIX}],
        "to_legacy": [{"class": "region", "cidr": HOME_PREFIX}],
    }
    record = (f"mesh_legacy_forwarding_v1\npair\tbridge-9\tregion-4\t{HOME_TAG}"
              f"\tlegacy-7\t{OLD_TAG}\nto_managed\tlegacy_virtual\t{OLD_PREFIX}\n"
              f"to_legacy\tregion\t{HOME_PREFIX}\n")
    pair["digest"] = hashlib.sha256(record.encode("utf-8")).hexdigest()
    bridge.put_mesh({"networks": [old_item, home_item],
                     "legacy_forwarding": {"version": 1, "pairs": [pair]}})
    wait_reciprocal_routes(old, home, present=True)
    old_host.reach(HOME_CLIENT, REACH)
    home_host.reach(OLD_CLIENT, REACH)
    home_host.reach(lan_address, REACH)
    print("E14 authorized transit and ordinary LAN ready", flush=True)

    # Explicit withdrawal retains both networks and their ordinary LAN.
    bridge.put_mesh({"networks": [old_item, home_item],
                     "legacy_forwarding": {"version": 1, "pairs": []}})
    bridge.wait_mesh(old_and_home_running, REACH, "both original networks and peers")
    wait_reciprocal_routes(old, home, present=False)
    old_host.unreachable(HOME_CLIENT, SILENCE)
    home_host.unreachable(OLD_CLIENT, SILENCE)
    old_host.reach(OLD_BRIDGE, REACH)
    home_host.reach(HOME_BRIDGE, REACH)
    home_host.reach(lan_address, REACH)
    if bridge.static_key(HOME) != lab.key("BridgeHome")[1] or not old.alive():
        raise LabError("E14 withdrawal changed the home key or stopped the legacy peer")
    print("E14 withdrawal blocked transit while both networks and LAN remained live", flush=True)
