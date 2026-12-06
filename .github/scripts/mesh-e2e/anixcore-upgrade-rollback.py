"""Rehearse the anixcore upgrade and rollback of kernel 0.4.0 final.

A managed node of an earlier release (built from its tag by the workflow:
0.3.0 and 0.4.0-rc.1) runs with a config that names no capability switch,
exactly what an Agent left on a host. The same config and state directory
then run under this build (the five switches are on when omitted), and
back under the earlier release. What is checked:

* before: no capability beyond the base mesh is listed, and a `PUT /v1/mesh`
  with a section the node used to hold back (`routing.paths`) is refused;
* after the upgrade: all five capabilities are listed, the same section is
  accepted, the networks' static keys carried over, the node holds no host
  lock while no network carries a bridge, takes it for one that does (rules
  appear, the lock is busy), lets go and removes its rules and mark when
  that network goes, and after a crash with a bridge installed the next
  start of this build removes the left tables and the mark;
* after the rollback: the earlier release starts on the same config and
  state, lists no default-on capability again (they disappear) and refuses
  the section again; no bridge table is left.

Run with root in the hosted lab, after `managed_switches.py`.
"""

import argparse
import hashlib
import os
from pathlib import Path
import signal
import time

from lab import Lab, LabError
from managed_switches import (CAPABILITIES, DEFAULT_ON, TRACKED, bridge_net, check_host_lock,
                              rejected_bodies)


def require(condition, message):
    if not condition:
        raise LabError(message)


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def features(node):
    reply = node.call("GET", "/v1/status")
    require(reply["status"] == 200, f"{node.name}: GET /v1/status answered {reply['status']}")
    return set(reply["body"]["features"])


def paths_body():
    (body, code), = rejected_bodies("mesh_paths")
    return body, code


def bridge_tables(machine):
    return [name for _, name in machine.nft_tables() if name.startswith("anixops_bridge_")]


def mark_path(machine):
    return Path(machine.run_dir) / "anixops-mesh-host" / "bridge-active"


def crash(node):
    os.killpg(node.process.pid, signal.SIGKILL)
    node.process.wait(timeout=5)


def phase(lab, machine, binary, name):
    """A node of `binary` on the one config and state directory of the drill."""
    lab.anixcore = str(binary)
    return lab.managed(machine, name, kernel_defaults=True)


def drill(lab, machine, tag, previous, candidate):
    name = f"drill-{tag}"
    plain = bridge_net("mesh-plain", "plain", "10.151.0", False)
    bridged = bridge_net("mesh-bridged", "bridged", "10.152.0", True, allow=["10.152.0.9/32"])
    body, code = paths_body()
    config_sha = None

    def held_back(node, label):
        reply = node.call("PUT", "/v1/mesh", body)
        error = reply["body"].get("error", "") if isinstance(reply["body"], dict) else ""
        require(reply["status"] == 400 and error.partition(":")[0] == code,
                f"{tag} {label}: routing.paths must be refused with {code}, got {reply}")
        require(not node.mesh()["networks"], f"{tag} {label}: a refused request installed a network")

    def start_network(node, net):
        node.put_mesh({"networks": [net]})
        net["network"]["native_keys"] = [node.static_key(net["network"]["name"])]
        return node.put_mesh({"networks": [net]})

    # 1. The earlier release, with no switch in its config.
    node = phase(lab, machine, previous, name)
    config_sha = digest(node.path)
    node.start()
    try:
        listed = features(node)
        require("mesh" in listed and not listed & TRACKED,
                f"{tag} previous: expected the base mesh only, got {sorted(listed)}")
        held_back(node, "previous")
        start_network(node, plain)
        old_key = node.static_key("plain")
    finally:
        node.stop()
    print(f"{tag}: previous release lists no default-on capability and holds the section back")

    # 2. This build, same config bytes and state directory.
    machine.exec(["ip", "link", "add", "ext0", "type", "dummy"], check=False)
    machine.exec(["ip", "addr", "add", "192.168.77.1/24", "dev", "ext0"], check=False)
    machine.exec(["ip", "link", "set", "ext0", "up"])
    node = phase(lab, machine, candidate, name)
    require(digest(node.path) == config_sha, f"{tag} upgrade: the config bytes changed")
    node.start()
    try:
        listed = features(node)
        wanted = set().union(*(CAPABILITIES[key] for key in DEFAULT_ON))
        require((listed & TRACKED) == wanted and "mesh_legacy_forwarding_v1" not in listed,
                f"{tag} upgrade: expected {sorted(wanted)}, got {sorted(listed)}")
        check_host_lock(machine, node, available=True)
        # What the node held back before now takes effect, with no operator step.
        reply = node.call("PUT", "/v1/mesh", body)
        require(reply["status"] == 200, f"{tag} upgrade: routing.paths must be accepted, got {reply}")
        node.put_mesh({"networks": []})
        start_network(node, plain)
        require(node.static_key("plain") == old_key,
                f"{tag} upgrade: the static key of an existing network changed")
        check_host_lock(machine, node, available=True)
        # A network with a bridge takes the lock and installs its rules...
        start_network(node, bridged)
        node.wait_mesh(lambda s: any(n["tag"] == "mesh-bridged" and n.get("running")
                                     and n.get("externalBridge") for n in s["networks"]),
                       30, "a running bridged network")
        require(bridge_tables(machine), f"{tag} upgrade: the bridge installed no table")
        require(mark_path(machine).exists(), f"{tag} upgrade: no active mark while bridged")
        check_host_lock(machine, node, available=False)
        # ...and lets go of both when no network carries one.
        node.put_mesh({"networks": [plain]})
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and (bridge_tables(machine) or mark_path(machine).exists()):
            time.sleep(0.5)
        left = bridge_tables(machine)
        marked = mark_path(machine)
        require(not left and not marked.exists(),
                f"{tag} upgrade: bridge rules or the mark stayed after the bridge went: "
                f"bridge tables={left}, all tables={machine.nft_tables()}, "
                f"mark={marked} exists={marked.exists()}")
        check_host_lock(machine, node, available=True)
        # A crash with a bridge installed leaves tables and the mark; the
        # next start of this build cleans them up under the lock.
        start_network(node, bridged)
        node.wait_mesh(lambda s: any(n["tag"] == "mesh-bridged" and n.get("running")
                                     for n in s["networks"]), 30, "a running bridged network")
        crash(node)
    finally:
        node.stop()
    require(bridge_tables(machine) and mark_path(machine).exists(),
            f"{tag} upgrade: a crash with a bridge must leave tables and the mark")
    node = phase(lab, machine, candidate, name)
    node.start()
    try:
        require(not bridge_tables(machine) and not mark_path(machine).exists(),
                f"{tag} upgrade: the restart did not clean up the left bridge")
        require(not node.mesh().get("alerts"), f"{tag} upgrade: alerts after the cleanup")
        check_host_lock(machine, node, available=True)
    finally:
        node.stop()
    print(f"{tag}: upgraded node held the lock only for the bridge and cleaned up after a crash")

    # 3. Rollback to the earlier release on the same config and state.
    node = phase(lab, machine, previous, name)
    require(digest(node.path) == config_sha, f"{tag} rollback: the config bytes changed")
    node.start()
    try:
        listed = features(node)
        require("mesh" in listed and not listed & TRACKED,
                f"{tag} rollback: the default-on capabilities must be gone, got {sorted(listed)}")
        held_back(node, "rollback")
        start_network(node, plain)
        require(node.static_key("plain") == old_key,
                f"{tag} rollback: the static key of an existing network changed")
        require(not bridge_tables(machine), f"{tag} rollback: a bridge table is left")
    finally:
        node.stop()
    machine.exec(["ip", "link", "del", "ext0"], check=False)
    print(f"{tag}: rollback lost the capabilities and kept the state")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, help="anixops-mesh of this build (the lab needs it)")
    parser.add_argument("--candidate", required=True, help="anixcore of this build")
    parser.add_argument("--previous", action="append", required=True, metavar="TAG=PATH",
                        help="anixcore built from an earlier release tag")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("the testbed needs root (network namespaces)")
    previous = [item.partition("=")[::2] for item in args.previous]
    failed = True
    lab = Lab(args.binary, anixcore=args.candidate)
    try:
        for index, (tag, path) in enumerate(previous):
            if not Path(path).is_file():
                parser.error(f"{path} is not a file")
            machine = lab.machine(f"drill{index}")
            machine.sysctl("net.ipv4.ip_forward", 0)
            drill(lab, machine, tag, path, args.candidate)
        failed = False
    finally:
        lab.close(failed)


if __name__ == "__main__":
    main()
