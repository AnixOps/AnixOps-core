#!/usr/bin/env python3
"""Source-reconstructed managed gateway rollback on isolated Linux namespaces.

Uses the management API contract (a locally persisted desired PUT is replayed
like Agent would). This is not the Agent executable, a released v0.3 managed
binary, physical-router acceptance, or a release candidate receipt.
"""

import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path

from lab import Lab, LabError, mesh_config


GROUP = "172.20.0.0/24"
VM = "172.20.0.10"
GATEWAY = "10.144.1.11"
PEER = "10.144.1.2"
NET = "eu"
TAG = "mesh-eu"


def demand(condition, message):
    if not condition:
        raise LabError(message)


def digest(path):
    with open(path, "rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value), encoding="utf-8")
    path.chmod(0o600)


def desired(lab, name, address, peers):
    net = mesh_config(lab, name, NET, address + "/24", members=["bootstrap"], peers=peers)
    del net["node"]["private_key"]  # anixcore owns its device and network keys
    net["tag"] = TAG
    return {"networks": [net]}


def start(lab, node, binary):
    # ManagedNode starts exactly this program in its own net/mount namespaces.
    lab.anixcore = str(binary)
    node.start()
    # ip netns exec/unshare can retain a launcher process. Match the actual
    # executable inode in this daemon's own new process group, not its name.
    leader = node.process.pid
    matches = []
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            if os.getpgid(int(entry.name)) == leader and os.path.samefile(entry / "exe", binary):
                matches.append(entry.name)
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    demand(len(matches) == 1, f"{node.name}: cannot identify exactly one expected running executable")
    report = node.call("GET", "/v1/status")
    demand(report["status"] == 200 and "mesh_host_groups" in report["body"]["features"],
           f"{node.name}: managed host groups not available")
    demand(not node.mesh()["networks"], f"{node.name}: wanted a fresh process before topology replay")


def observe(gw, peer, peer_machine, vm, instance, key, name):
    demand(gw.mesh()["instance_id"] == instance and gw.static_key(NET) == key,
           f"{name}: gateway identity or public network key changed")
    gw.wait_mesh(lambda s: any(n["tag"] == TAG and n["running"] for n in s["networks"]),
                 60, "running gateway topology")
    # Specialised host-group status was added later. The observing peer is
    # always v0.3; check its common API and insist only the expected gateway
    # is the owner of the group prefix. Do not infer ownership from a local PUT.
    def route_owned(s):
        nets = [n for n in s["networks"] if n["tag"] == TAG and n["running"]]
        return len(nets) == 1 and [p["address"] for p in nets[0]["peers"]
                                   if GROUP in p["subnets"]] == [GATEWAY]

    peer.wait_mesh(route_owned, 90, "managed peer reporting the correct gateway for " + GROUP)
    route = peer_machine.exec(["ip", "-j", "route", "get", VM])
    routes = json.loads(route.stdout)
    demand(len(routes) == 1 and routes[0].get("dev", "").startswith("anixmesh"),
           f"{name}: peer's LAN traffic would not traverse the managed tunnel")
    peer_machine.reach(VM, 60)
    vm.reach(PEER, 60)
    demand(gw.process.poll() is None and peer.process.poll() is None, f"{name}: process exited")
    print(f"{name}: same gateway identity/key; fresh peer reports {GATEWAY} owns {GROUP}; "
          "managed tunnel route and independent peer -> LAN + LAN -> peer pings passed", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--old", required=True, type=Path)
    parser.add_argument("--candidate", required=True, type=Path)
    args = parser.parse_args()
    old, new = args.old.resolve(strict=True), args.candidate.resolve(strict=True)
    demand(digest(old) != digest(new), "source-built old and candidate executables are identical")
    # No standalone anixops-mesh node or second path between peer and VM.
    lab = Lab(str(old), anixcore=str(old))
    failed = True
    try:
        gm, pm, vm = (lab.machine(n) for n in ("gw", "peer", "vm"))
        lab.segment("wan", "198.18.1")
        _, wan = lab.attach(gm, "wan", 1)
        lab.attach(pm, "wan", 2)
        lab.link(gm, vm, "172.20.0.1/28", VM + "/28")
        vm.exec(["ip", "route", "add", "10.144.1.0/24", "via", "172.20.0.1"])
        gm.sysctl("net.ipv4.ip_forward", 1)
        gw = lab.managed(gm, "gateway", {"mesh_host_groups": True})
        peer = lab.managed(pm, "observer", {"mesh_host_groups": True})
        start(lab, gw, old)
        start(lab, peer, old)

        gbody = desired(lab, "gateway", GATEWAY, [])
        pbody = desired(lab, "observer", PEER, [(wan, "tcp")])
        # Bootstrap the real daemon-generated keys. The placeholder is a
        # locally generated test key, not a permissive/unauthenticated mode.
        for node, body in ((gw, gbody), (peer, pbody)):
            node.put_mesh(body)
        gkey, pkey, instance = gw.static_key(NET), peer.static_key(NET), gw.mesh()["instance_id"]
        demand(instance and gkey and pkey and gkey != pkey, "invalid generated gateway/peer identity")
        saved = Path(lab.workdir, "operator-snapshot")
        saved.mkdir(mode=0o700)
        for body, filename in ((gbody, "gateway-desired.json"), (pbody, "peer-desired.json")):
            cfg = body["networks"][0]
            cfg["network"]["native_keys"] = [gkey, pkey]
            cfg["host_groups"] = [{"cidr": GROUP, "gateway": instance}]
            write_json(saved / filename, body)

        def replay():
            # Only the local operator history knows topology; the saved
            # kernel state alone must never be reported as a configuration restore.
            for daemon, filename in ((gw, "gateway-desired.json"), (peer, "peer-desired.json")):
                daemon.put_mesh(json.loads((saved / filename).read_text(encoding="utf-8")))

        replay()
        observe(gw, peer, pm, vm, instance, gkey, "old-source")
        peer.stop()
        gw.stop()
        shutil.copytree(gw.state, saved / "gateway-state")
        shutil.copy2(gw.path, saved / "old-startup.json")
        original = json.loads(Path(gw.path).read_text(encoding="utf-8"))
        demand(original.pop("mesh_host_groups") is True, "old phase did not use explicit opt-in")
        write_json(Path(gw.path), original)  # the candidate is tested with omission
        start(lab, gw, new)
        start(lab, peer, old)
        replay()
        observe(gw, peer, pm, vm, instance, gkey, "candidate-source")
        peer.stop()
        gw.stop()
        # Replace, not overlay: no candidate-only state may accidentally
        # make the old node functional after reverting its executable.
        Path(gw.state).rename(saved.parent / "candidate-state-retired")
        shutil.copytree(saved / "gateway-state", gw.state)
        shutil.copy2(saved / "old-startup.json", gw.path)
        start(lab, gw, old)
        start(lab, peer, old)
        replay()
        observe(gw, peer, pm, vm, instance, gkey, "rolled-back-old-source")
        failed = False
    finally:
        # Namespace lab logs contain daemon diagnostics, never upload configs
        # or the identity snapshot. All fixture material dies with the lab.
        lab.close(failed)


if __name__ == "__main__":
    main()
