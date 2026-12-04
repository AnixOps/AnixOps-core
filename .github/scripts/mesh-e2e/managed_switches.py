"""Black-box startup policy for the Linux anixcore management API.

This check runs once per workflow, separately from the numbered RC rounds.
Capability negotiation, refusal and clean host-lock ownership are tested,
not data-plane reachability.
"""

import argparse
import re
from pathlib import Path

from lab import Lab, LabError, run


# Independent release contract. Move a switch here only on the release line
# where the default change and its independent audit are approved.
DEFAULT_ON = frozenset()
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


def check_shared_bridge_host(lab, machine):
    """The lock is shared by the host; bridge readiness belongs to one node."""
    ordinary = lab.managed(machine, "shared-omitted")
    opted_in = lab.managed(machine, "shared-explicit", {"mesh_external_bridge": True},
                          port=ordinary.port + 1)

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
        ordinary.start()
        check_status(ordinary, ready=False)
        check_host_lock(machine, ordinary, available=True)
        try:
            opted_in.start()
            check_status(opted_in, ready=True)
            check_status(ordinary, ready=False)
            check_host_lock(machine, opted_in, available=False)
        finally:
            opted_in.stop()
        # The same ordinary process stays up after the other node exits.
        check_status(ordinary, ready=False)
        check_host_lock(machine, ordinary, available=True)
        print("shared host: only the explicit node advertised bridge readiness and held the lock")
    finally:
        ordinary.stop()


def check_startup_nft(lab, name, settings, *, expect_probe):
    """Observe only this real node's descendants, never the lab's nft queries."""
    machine = lab.machine(name)
    # No prior node, marker, restored network or other consumer on this host.
    if any(Path(machine.run_dir).iterdir()):
        raise LabError(f"{name}: startup observation needs a fresh host directory")
    node = lab.managed(machine, name, settings)
    trace_base = Path(lab.workdir) / f"{name}-exec"
    try:
        node.start(exec_trace=trace_base)
        status = node.call("GET", "/v1/status")
        if status["status"] != 200 or node.mesh()["networks"]:
            raise LabError(f"{name}: expected a ready management API with no networks")
        ready = "mesh_external_bridge" in status["body"]["features"]
        if ready != expect_probe:
            raise LabError(f"{name}: bridge readiness {ready}, expected {expect_probe}")

        # strace -ff keeps concurrent lines separate. Reading the trace before
        # stopping the node excludes shutdown cleanup. Require a real startup
        # sentinel even in the zero-call cases; an absent trace is not a pass.
        calls = []
        for trace in trace_base.parent.glob(trace_base.name + ".*"):
            for line in trace.read_text(encoding="utf-8", errors="replace").splitlines():
                match = re.match(r'^(?:execve\(|execveat\([^,]+, )"([^"]+)", (.*)', line)
                if match:
                    calls.append((match[1], match[2]))
        if not any(path == lab.anixcore and args.rstrip().endswith("= 0") for path, args in calls):
            raise LabError(f"{name}: real anixcore startup not found in the exec trace")
        nft = [args for path, args in calls if Path(path).name == "nft"]
        if expect_probe:
            if not any('", "-f", "-"]' in args and args.rstrip().endswith("= 0") for args in nft):
                raise LabError(f"{name}: no successful nft -f - exec for the advertised bridge")
        elif nft:
            raise LabError(f"{name}: empty ordinary node attempted {len(nft)} nft exec(s)")
        print(f"{name}: node-tree startup nft execs={len(nft)}, bridge-ready={ready}")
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
        check_shared_bridge_host(lab, machine)
        check_startup_nft(lab, "nft-omitted", {}, expect_probe=False)
        check_startup_nft(lab, "nft-off", {"mesh_external_bridge": False}, expect_probe=False)
        check_startup_nft(lab, "nft-on", {"mesh_external_bridge": True}, expect_probe=True)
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
