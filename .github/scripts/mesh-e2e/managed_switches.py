"""Black-box startup policy for the Linux anixcore management API.

This check runs once per workflow, separately from the numbered RC rounds.
Capability negotiation, refusal and host-lock ownership are under test
(kernel 0.4.0 defaults: all five on), not data-plane reachability: with the
bridge switch on (the default) a node holds the host lock only while a
network carries an `external_bridge`, never just because it runs.
"""

import argparse
from pathlib import Path

from lab import Lab, LabError, run


# Independent release contract: kernel 0.4.0 final ships all five switches
# on when the config omits them (maintainer decision of 2026-12-04). Writing
# a switch as false still turns exactly that capability off.
CAPABILITIES = {
    "mesh_regions": {"mesh_region_probe", "mesh_region_request_state"},
    "mesh_host_groups": {"mesh_host_groups"},
    "mesh_backbone": {"mesh_backbone"},
    "mesh_external_bridge": {"mesh_external_bridge"},
    "mesh_paths": {"mesh_paths"},
}
DEFAULT_ON = frozenset(CAPABILITIES)
TRACKED = set().union(*CAPABILITIES.values())


def rejected_bodies(key):
    # A syntactically valid network with documentation-only addresses; a
    # disabled switch must refuse the whole request before installing it.
    net = {"tag": "mesh-eu", "config_version": 1,
           "network": {"name": "eu", "secret": "fixture-net-key", "secure_mode": True,
                       "cipher": "aes-gcm"},
           "node": {"address": "10.150.0.5/16", "role": "full",
                    "listen": [{"transport": "tcp", "port": 11010}]},
           "peers": [], "subnets": {"accept": [], "advertise": []}}
    if key == "mesh_regions":
        yield {"networks": [], "region": None}, "regions_disabled"
        yield {"networks": [dict(net, region_request=None)]}, "regions_disabled"
    elif key == "mesh_backbone":
        yield {"networks": [], "backbone": {}}, "backbone_disabled"
    elif key == "mesh_host_groups":
        groups = [{"cidr": "10.127.1.0/24", "gateway": "gw-a", "backup_gateway": "gw-b"}]
        yield {"networks": [dict(net, host_groups=groups)]}, "host_groups_disabled"
    elif key == "mesh_paths":
        path = {"to_peer": "10.150.0.7", "via": ["10.150.0.3"]}
        yield {"networks": [dict(net, routing={"policy": "latency", "paths": [path]})]}, "paths_disabled"
    # P09 exercises the external bridge data plane. Its capability depends
    # on the host lock and nftables; it does not promise a '*_disabled' 400.


def check_host_lock(machine, node, *, available):
    # This is the same inode anixcore sees in the lab's private /run mount.
    # Unlike hold_host_lock(), a one-shot flock reports its own acquisition.
    lock = Path(machine.run_dir) / "anixops-mesh-host" / "host.lock"
    lock.parent.mkdir(mode=0o700, exist_ok=True)
    conflict = 73  # distinguish a busy lock from other errors from flock
    result = run(["flock", "-n", "-E", str(conflict), str(lock), "true"], check=False, timeout=5)
    wanted = 0 if available else conflict
    if node.process.poll() is not None:
        raise LabError(f"{node.name}: anixcore exited before the host-lock assertion")
    if result.returncode != wanted:
        raise LabError(f"{node.name}: while anixcore is running, independent host flock "
                       f"must return {wanted}, got {result.returncode}: {result.stderr.strip()}")
    print(f"{node.name}: independent host lock {'available' if available else 'busy'}")


def check(lab, machine, name, settings, expected, denied=None, *, host_lock_available=None):
    node = lab.managed(machine, name, settings, kernel_defaults=True)
    try:
        node.start()
        reply = node.call("GET", "/v1/status")
        if reply["status"] != 200:
            raise LabError(f"{name}: GET /v1/status returned {reply['status']}")
        features = set(reply["body"]["features"])
        wanted = set().union(*(CAPABILITIES[key] for key in expected))
        if ("mesh" not in features or "mesh_legacy_forwarding_v1" in features
                or (features & TRACKED) != wanted):
            raise LabError(f"{name}: expected {sorted(wanted)} with base mesh and no old-network "
                           f"forwarding; got {sorted(features)}")
        if node.mesh()["networks"]:
            raise LabError(f"{name}: no networks were configured")
        if node.mesh().get("alerts"):
            raise LabError(f"{name}: no alert was due: {node.mesh().get('alerts')}")
        if denied:
            for body, code in rejected_bodies(denied):
                reply = node.call("PUT", "/v1/mesh", body)
                error = reply["body"].get("error", "") if isinstance(reply["body"], dict) else ""
                if reply["status"] != 400 or error.partition(":")[0] != code:
                    raise LabError(f"{name}: expected HTTP 400 {code}, got HTTP {reply['status']}")
                if node.mesh()["networks"]:
                    raise LabError(f"{name}: rejected request installed a network")
        if machine.nft_tables() or machine.read_sysctl("net.ipv4.ip_forward") != "0":
            raise LabError(f"{name}: empty mesh left firewall tables or enabled IPv4 forwarding")
        if host_lock_available is not None:
            check_host_lock(machine, node, available=host_lock_available)
    finally:
        node.stop()


def bridge_net(tag, name, subnet, bridge, allow=()):
    """A secure managed network that waits for its native key list; with
    `bridge` it carries an external_bridge section (the checks here refuse it
    before nftables, because the lock is held elsewhere; the upgrade drill
    installs it, with `allow` members)."""
    net = {"tag": tag, "config_version": 1,
           "network": {"name": name, "secret": "fixture-net-key", "secure_mode": True,
                       "cipher": "aes-gcm"},
           "node": {"address": f"{subnet}.5/16", "role": "full",
                    "listen": [{"transport": "tcp", "port": 11010 if bridge else 11011}]},
           "peers": [], "subnets": {"accept": [], "advertise": []}}
    if bridge:
        net["external_bridge"] = {"interface": "ext0", "routes": ["192.168.77.0/24"],
                                 "allow": list(allow)}
    return net


def started_network(node, net):
    """PUTs `net`, adds this node's own static key to its native keys (as the
    panel does after the first answer) and PUTs again, so that it starts."""
    node.put_mesh({"networks": [net]})
    net["network"]["native_keys"] = [node.static_key(net["network"]["name"])]
    return node.put_mesh({"networks": [net]})


def lock_alerts(alerts):
    return [alert for alert in alerts or [] if alert.get("code") == "external_bridge_lock_held"]


def check_busy_lock_scopes_the_alert(lab, machine):
    """Another program (a `run` subnet router) holds the host lock while a
    default node gets two networks: only the one that carries an
    `external_bridge` is refused and warned; the other, and the node, are
    not."""
    holder = machine.hold_host_lock()
    node = lab.managed(machine, "busy-scope", kernel_defaults=True)
    try:
        node.start()
        reply = node.call("GET", "/v1/status")
        if "mesh_external_bridge" not in reply["body"]["features"]:
            raise LabError("busy-scope: the capability must stay while another program holds the lock")
        plain = bridge_net("mesh-plain", "plain", "10.151.0", False)
        bridged = bridge_net("mesh-bridged", "bridged", "10.152.0", True)
        node.put_mesh({"networks": [plain, bridged]})
        for net in (plain, bridged):
            net["network"]["native_keys"] = [node.static_key(net["network"]["name"])]
        status = node.put_mesh({"networks": [plain, bridged]})
        by_tag = {entry["tag"]: entry for entry in status["networks"]}
        if lock_alerts(status.get("alerts")):
            raise LabError(f"busy-scope: node-level lock alert without a bridge: {status.get('alerts')}")
        if lock_alerts(by_tag["mesh-plain"]["alerts"]) or by_tag["mesh-plain"].get("externalBridge", "absent") is not None:
            raise LabError(f"busy-scope: the network without a bridge was touched: {by_tag['mesh-plain']}")
        if not by_tag["mesh-plain"]["running"]:
            raise LabError(f"busy-scope: the network without a bridge did not start: {by_tag['mesh-plain']}")
        if by_tag["mesh-bridged"]["running"] or not lock_alerts(by_tag["mesh-bridged"]["alerts"]):
            raise LabError(f"busy-scope: the bridge network must be refused with external_bridge_lock_held: {by_tag['mesh-bridged']}")
        if "externalBridge" in by_tag["mesh-bridged"]:
            raise LabError("busy-scope: a refused bridge network must leave externalBridge unknown")
        if machine.nft_tables():
            raise LabError(f"busy-scope: bridge rules were installed without the lock: {machine.nft_tables()}")
        print("busy-scope: only the network carrying external_bridge was refused and warned")
    finally:
        node.stop()
        machine.release_host_lock(holder)


def check_shared_host(lab, machine):
    """Two default nodes on one host: both list the bridge capability and
    neither holds the lock, so a subnet router of either, or of `run`, can."""
    first = lab.managed(machine, "shared-a", kernel_defaults=True)
    second = lab.managed(machine, "shared-b", kernel_defaults=True, port=first.port + 1)

    def check_status(node):
        reply = node.call("GET", "/v1/status")
        if reply["status"] != 200 or node.process.poll() is not None:
            raise LabError(f"{node.name}: management endpoint must be live")
        if "mesh_external_bridge" not in reply["body"]["features"]:
            raise LabError(f"{node.name}: the bridge capability must be listed")
        status = node.mesh()
        if status["networks"] or status.get("alerts"):
            raise LabError(f"{node.name}: shared-host test configured no networks and expects no alert: {status}")

    try:
        first.start()
        second.start()
        for node in (first, second):
            check_status(node)
            check_host_lock(machine, node, available=True)
        second.stop()
        # The first one stays up and still holds nothing after the other exits.
        check_status(first)
        check_host_lock(machine, first, available=True)
        print("shared host: both default nodes listed the bridge capability and neither held the lock")
    finally:
        second.stop()
        first.stop()


def check_shared_bridge_host(lab, machine):
    """Coexistence of the three bridge settings on one host: an omitted
    switch and an explicit true both list the capability (the release
    default), an explicit false does not, and none of them holds the lock
    while it carries no bridge network."""
    omitted = lab.managed(machine, "shared-omitted", kernel_defaults=True)
    explicit = lab.managed(machine, "shared-explicit", {"mesh_external_bridge": True},
                           kernel_defaults=True, port=omitted.port + 1)
    disabled = lab.managed(machine, "shared-disabled", {"mesh_external_bridge": False},
                           kernel_defaults=True, port=omitted.port + 2)

    def check_status(node, *, ready):
        reply = node.call("GET", "/v1/status")
        if reply["status"] != 200 or node.process.poll() is not None:
            raise LabError(f"{node.name}: management endpoint must be live")
        features = reply["body"]["features"]
        if "mesh" not in features or ("mesh_external_bridge" in features) != ready:
            raise LabError(f"{node.name}: unexpected bridge readiness in {features}")
        if node.mesh()["networks"]:
            raise LabError(f"{node.name}: shared-host test configured no networks")

    try:
        omitted.start()
        check_status(omitted, ready=True)
        check_host_lock(machine, omitted, available=True)
        try:
            explicit.start()
            disabled.start()
            check_status(explicit, ready=True)
            check_status(disabled, ready=False)
            check_status(omitted, ready=True)
            check_host_lock(machine, explicit, available=True)
        finally:
            disabled.stop()
            explicit.stop()
        # The same omitted-switch process stays up after the others exit.
        check_status(omitted, ready=True)
        check_host_lock(machine, omitted, available=True)
        print("shared host: omitted and explicit-true nodes advertised bridge readiness, "
              "the explicit-false node did not, and none held the lock")
    finally:
        omitted.stop()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--anixcore", required=True)
    args = parser.parse_args()
    lab = Lab(args.binary, anixcore=args.anixcore)
    failed = True
    try:
        machine = lab.machine("managed")
        machine.sysctl("net.ipv4.ip_forward", 0)
        all_on = dict.fromkeys(CAPABILITIES, True)
        # With no network that carries a bridge the node never holds the
        # host lock: omitted, explicit true or false alike.
        check(lab, machine, "omitted", {}, DEFAULT_ON, host_lock_available=True)
        check(lab, machine, "all-on", all_on, CAPABILITIES, host_lock_available=True)
        check(lab, machine, "all-off", dict.fromkeys(CAPABILITIES, False), (), host_lock_available=True)
        for key in CAPABILITIES:
            check(lab, machine, f"without-{key}", {**all_on, key: False}, CAPABILITIES.keys() - {key}, key)
        # Upgrade configs usually omit every other setting: a lone false must
        # disable exactly its own capability and leave the other four on.
        for key in CAPABILITIES:
            check(lab, machine, f"default-without-{key}", {key: False}, DEFAULT_ON - {key}, key)
        check_shared_host(lab, machine)
        check_shared_bridge_host(lab, machine)
        # Another program holds the host lock (a co-located subnet router):
        # the node still starts, lists the capability and raises nothing, and
        # does not wait for the lock; the lock is for the networks that carry
        # a bridge, and only those are refused.
        holder = machine.hold_host_lock()
        try:
            check(lab, machine, "bridge-lock-busy", all_on, CAPABILITIES)
            check(lab, machine, "bridge-lock-busy-omitted", {}, DEFAULT_ON)
        finally:
            machine.release_host_lock(holder)
        check_busy_lock_scopes_the_alert(lab, machine)
        # The holder also keeps the active mark, as a running subnet router
        # does: it is the holder's, not crash residue (recheck of #559, N-1).
        holder = machine.hold_host_lock(mark=True)
        try:
            check(lab, machine, "bridge-lock-and-mark-busy", {}, DEFAULT_ON)
        finally:
            machine.release_host_lock(holder)
        failed = False
    finally:
        lab.close(failed)


if __name__ == "__main__":
    main()
