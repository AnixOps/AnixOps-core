"""Rehearse the anixcore upgrade and rollback of kernel 0.4.0 final and 0.5.

A managed node of an earlier release (built from its tag by the workflow:
0.3.0 and the 0.4.0 final release) runs with a config that names no
capability switch, exactly what an Agent left on a host. The same config and state directory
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

An earlier release that already ships the five switches on (a final release
from 0.4.0 on, see `ships_defaults_on`) is checked the other way round: all
five capabilities are listed before the upgrade, in the candidate and after
the rollback; each phase accepts the same host group, `routing.paths` and
region sections, keeps the static keys of both its networks (the state
directory), takes the host lock only for a network that carries a bridge
and removes its rules again; the rollback leaves no bridge table.

Run with root in the hosted lab, after `managed_switches.py`.
"""

import argparse
import hashlib
import os
from pathlib import Path
import re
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


def ships_defaults_on(tag):
    """True for a final release of 0.4.0 or later: its five switches default on."""
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", tag)
    require(match is not None or re.fullmatch(r"v\d+\.\d+\.\d+-[0-9A-Za-z.]+", tag),
            f"unsupported previous release tag {tag}")
    return match is not None and tuple(map(int, match.groups())) >= (0, 4, 0)


def state_net():
    """A network that carries a host group and a path, as a 0.4.0 node holds."""
    net = bridge_net("mesh-state", "state", "10.153.0", False)
    net["host_groups"] = [{"cidr": "10.127.1.0/24", "gateway": "gw-a", "backup_gateway": "gw-b"}]
    net["routing"] = {"policy": "latency", "paths": [{"to_peer": "10.153.0.7", "via": ["10.153.0.3"]}]}
    return net


def default_on_state(node, label, tag):
    """All five capabilities listed; the sections they guard are accepted."""
    listed = features(node)
    wanted = set().union(*(CAPABILITIES[key] for key in DEFAULT_ON))
    require("mesh" in listed and (listed & TRACKED) == wanted
            and "mesh_legacy_forwarding_v1" not in listed,
            f"{tag} {label}: expected {sorted(wanted)}, got {sorted(listed)}")
    for key in ("mesh_regions", "mesh_host_groups", "mesh_backbone", "mesh_paths"):
        for index, (body, code) in enumerate(rejected_bodies(key)):
            reply = node.call("PUT", "/v1/mesh", body)
            # Evidence: the full answer of every request, status and body.
            print(f"{tag} {label}: {key}[{index}] PUT /v1/mesh -> {reply['status']} {reply['body']}")
            require_default_on_reply(tag, label, key, index, code, reply)
            node.put_mesh({"networks": []})


# What a default-on node answers to the bodies of `rejected_bodies`, written
# out as (status, error, installed network tag). Hard-coded from the handler,
# not derived from the reply:
# * regions[0] `{"networks": [], "region": null}`: parse() accepts the null
#   section (crates/node-runtime/src/mesh.rs:417-428;
#   RegionSection::from_value(null) is Ok(None),
#   crates/outbound-mesh/src/region/directory.rs:358-361), the REGION_FEATURE
#   gate (mesh.rs:221-228) passes, the empty network list applies and set_region(None) runs (mesh.rs:257):
#   200, no network.
# * regions[1] one valid network with `region_request: null`: parse() takes the
#   null request (mesh.rs:392-399, RegionRequest::from_value(null) is
#   Ok(None) at crates/outbound-mesh/src/region/request.rs:60-61), the
#   REGION_REQUEST_FEATURE gate (mesh.rs:231-237) passes: 200, mesh-eu installed.
# * backbone[0] `{"networks": [], "backbone": {}}`: the gate (mesh.rs:146-158)
#   passes because the feature is listed, but `{}` is no valid section.
#   parse_backbone (mesh.rs:413-416, 451-453) deserializes BackboneConfig
#   (crates/outbound-mesh/src/backbone/config.rs:34-46), whose first required
#   field is `id`, and describe() (mesh.rs:469-487) keeps serde's text:
#   400 "backbone: missing field `id`" (NodeError::Mesh maps to 400 at
#   crates/node-runtime/src/api.rs:370; the text is the body's `error`). A valid
#   backbone needs a region network and a registered link kind, so the drill
#   keeps the minimal body and pins this exact refusal instead.
# * host_groups[0] / paths[0]: a valid network, 200, mesh-eu installed
#   (gates at mesh.rs:193-218 pass).
DEFAULT_ON_EXPECTED = {
    ("mesh_regions", 0): (200, None, None),
    ("mesh_regions", 1): (200, None, "mesh-eu"),
    ("mesh_backbone", 0): (400, "backbone: missing field `id`", None),
    ("mesh_host_groups", 0): (200, None, "mesh-eu"),
    ("mesh_paths", 0): (200, None, "mesh-eu"),
}


def require_baseline_reply(reply, what):
    """Any request of the default-on branch: some answer, and no server error."""
    status = reply.get("status") if isinstance(reply, dict) else None
    require(isinstance(status, int) and status != 0 and not 500 <= status <= 599,
            f"{what}: no response or a server error: {reply}")


def require_default_on_reply(tag, label, key, index, code, reply):
    """The exact answer of a default-on node, never just 'not *_disabled'."""
    what = f"{tag} {label}: {key}[{index}]"
    require_baseline_reply(reply, what)
    status, error, installed = DEFAULT_ON_EXPECTED[(key, index)]
    body = reply["body"]
    require(reply["status"] == status, f"{what}: expected status {status}, got {reply}")
    if error is not None:
        require(isinstance(body, dict) and body.get("error") == error,
                f"{what}: expected error {error!r}, got {reply}")
        return
    require(isinstance(body, dict) and isinstance(body.get("networks"), list),
            f"{what}: expected a status body with networks, got {reply}")
    tags = [network.get("tag") for network in body["networks"]]
    require((installed in tags) if installed else not tags,
            f"{what}: expected network {installed!r} installed, got tags {tags}: {reply}")


def default_on_network(node, label, tag):
    """The host-group and path network starts; returns its static key."""
    net = state_net()
    node.put_mesh({"networks": [net]})
    net["network"]["native_keys"] = [node.static_key("state")]
    status = node.put_mesh({"networks": [net]})
    require(any(n["tag"] == "mesh-state" for n in status["networks"]),
            f"{tag} {label}: the host-group network was not installed")
    return node.static_key("state")


def bridge_lifecycle(machine, node, label, tag, plain, bridged):
    """The lock is held only while a network carries a bridge; rules go with it."""
    check_host_lock(machine, node, available=True)
    node.put_mesh({"networks": [plain]})
    node.put_mesh({"networks": [bridged]})
    bridged["network"]["native_keys"] = [node.static_key("bridged")]
    node.put_mesh({"networks": [bridged]})
    node.wait_mesh(lambda s: any(n["tag"] == "mesh-bridged" and n.get("running")
                                 and n.get("externalBridge") for n in s["networks"]),
                   30, "a running bridged network")
    require(bridge_tables(machine) and mark_path(machine).exists(),
            f"{tag} {label}: the bridge installed no table or mark")
    check_host_lock(machine, node, available=False)
    node.put_mesh({"networks": [plain]})
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline and (bridge_tables(machine) or mark_path(machine).exists()):
        time.sleep(0.5)
    require(not bridge_tables(machine) and not mark_path(machine).exists(),
            f"{tag} {label}: bridge rules or the mark stayed after the bridge went")
    check_host_lock(machine, node, available=True)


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
    machine.exec(["ip", "link", "add", "ext0", "type", "dummy"], check=False)
    machine.exec(["ip", "addr", "add", "192.168.77.1/24", "dev", "ext0"], check=False)
    machine.exec(["ip", "link", "set", "ext0", "up"])
    on = ships_defaults_on(tag)
    node = phase(lab, machine, previous, name)
    config_sha = digest(node.path)
    node.start()
    state_key = None
    try:
        if on:
            default_on_state(node, "previous", tag)
            start_network(node, plain)
            old_key = node.static_key("plain")
            state_key = default_on_network(node, "previous", tag)
            bridge_lifecycle(machine, node, "previous", tag, plain, bridged)
        else:
            listed = features(node)
            require("mesh" in listed and not listed & TRACKED,
                    f"{tag} previous: expected the base mesh only, got {sorted(listed)}")
            held_back(node, "previous")
            start_network(node, plain)
            old_key = node.static_key("plain")
    finally:
        node.stop()
    print(f"{tag}: previous release "
          + ("lists all five default-on capabilities" if on
             else "lists no default-on capability and holds the section back"))

    # 2. This build, same config bytes and state directory.
    node = phase(lab, machine, candidate, name)
    require(digest(node.path) == config_sha, f"{tag} upgrade: the config bytes changed")
    node.start()
    try:
        listed = features(node)
        wanted = set().union(*(CAPABILITIES[key] for key in DEFAULT_ON))
        require((listed & TRACKED) == wanted and "mesh_legacy_forwarding_v1" not in listed,
                f"{tag} upgrade: expected {sorted(wanted)}, got {sorted(listed)}")
        check_host_lock(machine, node, available=True)
        if on:
            default_on_state(node, "upgrade", tag)
            require(default_on_network(node, "upgrade", tag) == state_key,
                    f"{tag} upgrade: the static key of the host-group network changed")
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
        if on:
            default_on_state(node, "rollback", tag)
            start_network(node, plain)
            require(default_on_network(node, "rollback", tag) == state_key,
                    f"{tag} rollback: the static key of the host-group network changed")
            bridge_lifecycle(machine, node, "rollback", tag, plain, bridged)
        else:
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
    require(not bridge_tables(machine), f"{tag} rollback: a bridge table is left after stop")
    machine.exec(["ip", "link", "del", "ext0"], check=False)
    print(f"{tag}: rollback "
          + ("kept the capabilities and the state" if on else "lost the capabilities and kept the state"))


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
