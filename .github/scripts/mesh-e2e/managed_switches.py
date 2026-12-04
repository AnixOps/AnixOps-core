"""Black-box startup policy for the Linux anixcore management API.

This check runs once per workflow, separately from the numbered RC rounds.
Capability negotiation, refusal and clean host-lock ownership are tested,
not data-plane reachability.
"""

import argparse
from pathlib import Path

from lab import Lab, LabError, run


# Independent release contract. Move a switch here only on the release line
# where the default change and its independent audit are approved.
# Cumulative 0.5 candidate only: regions, groups and backbone belong to
# the 0.4 contract; writable paths belong only to 0.5. Keep the bridge
# independent of both sets until its local-role and host-safety gate clears.
DEFAULT_ON = frozenset({"mesh_regions", "mesh_host_groups", "mesh_backbone", "mesh_paths"})
CAPABILITIES = {
    "mesh_regions": {"mesh_region_probe", "mesh_region_request_state"},
    "mesh_host_groups": {"mesh_host_groups"},
    "mesh_backbone": {"mesh_backbone"},
    "mesh_external_bridge": {"mesh_external_bridge"},
    "mesh_paths": {"mesh_paths"},
}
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
    node = lab.managed(machine, name, settings)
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
        check(lab, machine, "omitted", {}, DEFAULT_ON, host_lock_available=True)
        # Negative control: existing explicit bridge opt-in must hold the same lock.
        check(lab, machine, "all-on", all_on, CAPABILITIES, host_lock_available=False)
        check(lab, machine, "all-off", dict.fromkeys(CAPABILITIES, False), (), host_lock_available=True)
        for key in CAPABILITIES:
            check(lab, machine, f"without-{key}", {**all_on, key: False}, CAPABILITIES.keys() - {key}, key)
        # Upgrade configs usually omit every other setting. A lone false must
        # still disable exactly its own section and leave the other defaults on.
        for key in sorted(DEFAULT_ON):
            check(lab, machine, f"default-without-{key}", {key: False}, DEFAULT_ON - {key}, key)
        # Turning on a capability must not override real host availability.
        holder = machine.hold_host_lock()
        try:
            check(lab, machine, "bridge-lock-busy", all_on, CAPABILITIES.keys() - {"mesh_external_bridge"})
        finally:
            machine.release_host_lock(holder)
        failed = False
    finally:
        lab.close(failed)


if __name__ == "__main__":
    main()
