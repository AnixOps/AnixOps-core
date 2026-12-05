"""Black-box startup policy for the Linux anixcore management API.

This check runs once per workflow, separately from the numbered RC rounds.
Only capability negotiation and refusal are under test (kernel 0.4.0 defaults: all five on), not data-plane proof.
"""

import argparse

from lab import Lab, LabError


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


def check(lab, machine, name, settings, expected, denied=None):
    node = lab.managed(machine, name, settings, kernel_defaults=True).start()
    try:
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
        check(lab, machine, "omitted", {}, DEFAULT_ON)
        check(lab, machine, "all-on", all_on, CAPABILITIES)
        check(lab, machine, "all-off", dict.fromkeys(CAPABILITIES, False), ())
        for key in CAPABILITIES:
            check(lab, machine, f"without-{key}", {**all_on, key: False}, CAPABILITIES.keys() - {key}, key)
        # Upgrade configs usually omit every other setting: a lone false must
        # disable exactly its own capability and leave the other four on.
        for key in CAPABILITIES:
            check(lab, machine, f"default-without-{key}", {key: False}, DEFAULT_ON - {key}, key)
        # Turning on a capability must not override real host availability.
        holder = machine.hold_host_lock()
        try:
            check(lab, machine, "bridge-lock-busy", all_on, CAPABILITIES.keys() - {"mesh_external_bridge"})
            # The omitted default must not override host availability either.
            check(lab, machine, "bridge-lock-busy-omitted", {}, DEFAULT_ON - {"mesh_external_bridge"})
        finally:
            machine.release_host_lock(holder)
        failed = False
    finally:
        lab.close(failed)


if __name__ == "__main__":
    main()
