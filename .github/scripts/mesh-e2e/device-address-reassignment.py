"""Exercise R29 over HTTPS with two real standalone Linux devices.

The fixture implements the HTTP exchange. The Control repository's API and
PostgreSQL tests exercise actual allocation, quarantine and concurrency.
"""

import argparse
import base64
from contextlib import ExitStack
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from lab import LISTEN_PORT, Lab, LabError, run


SCRIPTS = Path(__file__).resolve().parent.parent
REGION = "eu"
NETWORK = f"mesh-{REGION}"
WAN = "198.18.1"
OLD = "10.144.1.136"
NEW = "10.144.1.140"
INTERFACE = "anixmesh-0"
CONFIG_INTERVAL = 60


def require(condition, reason):
    if not condition:
        raise LabError(reason)


def wait_for(what, predicate, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.5)
    raise LabError(f"timed out waiting for {what}")


def read_json(path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None


def write_json(path, value):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(path)


def events(path):
    try:
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines(keepends=True)
                if line.endswith("\n")]
    except FileNotFoundError:
        return []


def stop(process):
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)


def start_process(stack, command, log):
    with log.open("wb") as output:
        process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output,
                                   stderr=subprocess.STDOUT, start_new_session=True)
    stack.callback(stop, process)
    return process


class Device:
    def __init__(self, lab, name, role, peers=()):
        self.lab = lab
        self.name = name
        self.machine = lab.machine(name)
        self.root = Path(lab.workdir) / name
        self.root.mkdir(mode=0o700)
        self.state = self.root / "state"
        self.panel = self.root / "panel"
        self.panel.mkdir()
        self.config = {"id": REGION, "name": NETWORK, "kind": "managed", "secure_mode": True,
                       "cipher": "aes-gcm", "secret": "r29-fixture-mesh-secret", "address": f"{OLD}/24", "role": role,
                       "listen": [{"transport": "tcp", "port": LISTEN_PORT}] if role == "full" else [],
                       "peers": [{"server": host, "port": LISTEN_PORT, "transport": "tcp"} for host in peers]}
        self.deliver([])
        self.process = None

    def deliver(self, keys):
        write_json(self.panel / "networks.json", [{**self.config, "native_keys": keys}])

    def start(self, stack, certs):
        mock = start_process(stack, ["ip", "netns", "exec", self.machine.ns, "python3",
                                     SCRIPTS / "mesh-device-mock-control.py", "--r29",
                                     "--device-token", f"msd_r29-{self.name}", "--dir", self.panel,
                                     "--cert", certs / "leaf.pem", "--key", certs / "leaf.key"], self.root / "panel.log")

        def port():
            require(mock.poll() is None, f"{self.name}: the Control fixture exited")
            try:
                return int((self.panel / "port").read_text(encoding="ascii"))
            except (FileNotFoundError, ValueError):
                return None

        control = f"https://localhost:{wait_for(f'{self.name} Control listener', port, 15)}"
        token = self.root / "enrollment"
        token.write_text("mse_ci-smoke\n", encoding="ascii")
        token.chmod(0o600)
        try:
            self.machine.run_node_tool([self.lab.binary, "enroll", "--control", control,
                                        "--token-file", str(token), "--ca-file", str(certs / "ca.pem"),
                                        "--state-dir", str(self.state)], timeout=40)
        finally:
            token.unlink()
        self.process = start_process(stack, self.machine.node_command(
            [self.lab.binary, "device", "--state-dir", str(self.state)]), self.root / "device.log")

    def status(self):
        require(self.process.poll() is None, f"{self.name}: the standalone device exited")
        result = self.machine.exec([self.lab.binary, "device-status", "--state-dir", str(self.state)],
                                   check=False, timeout=10)
        if result.returncode:
            return {}
        live = json.loads(result.stdout)
        return next((network for network in live.get("mesh", {}).get("networks", [])
                     if network.get("tag") == NETWORK), {})

    def report(self):
        latest = read_json(self.panel / "report.json") or {}
        return next((network for network in latest.get("networks", []) if network.get("id") == REGION), {})

    def has_saved_address(self, address):
        config = read_json(self.state / "config.json") or {}
        return any(network.get("id") == REGION and network.get("address") == f"{address}/24"
                   for network in config.get("data", {}).get("networks", []))

    def requests(self):
        return events(self.panel / "r29-events.jsonl")

    def assert_interface(self, host):
        command = ["ip", "-4", "-j", "address", "show", "dev", INTERFACE]
        rows = json.loads(self.machine.exec(command).stdout)
        addresses = {(address["local"], address["prefixlen"]) for row in rows for address in row["addr_info"]}
        require(addresses == {(host, 24)}, f"{self.name}: wrong live interface address {addresses}")


def has_conflict(network, address):
    return any(alert.get("code") == "address_conflict" and alert.get("address") == address
               for alert in network.get("alerts", []))


def is_running(network, address):
    return network.get("running") is True and network.get("address") == f"{address}/24"


def reported_without_conflict(node, address):
    report = node.report()
    return is_running(report, address) and not any(
        alert.get("code") == "address_conflict" for alert in report.get("alerts", []))


def replacement_read(access):
    requests = access.requests()
    for index, event in enumerate(requests):
        if event["method"] != "POST":
            continue
        require(event["status"] == 204 and event.get("request") == {"region": REGION, "address": OLD},
                "the fixture did not accept the authenticated self-reassignment request")
        old_config = next((item for item in reversed(requests[:index]) if item["method"] == "GET"), None)
        require(old_config is not None and old_config["supported"] and old_config["addresses"] == [f"{OLD}/24"],
                "the request did not follow a successful supported GET for the old address")
        for reply in requests[index + 1:]:
            if reply["method"] == "GET" and reply["addresses"] == [f"{NEW}/24"]:
                elapsed = reply["time"] - old_config["time"]
                require(0 <= elapsed < CONFIG_INTERVAL,
                        "the replacement was not read before the next normal config poll")
                return {"elapsed": elapsed}
    return None


def exercise(lab):
    certs = Path(lab.workdir) / "certs"
    run(["bash", str(SCRIPTS / "mesh-device-certs.sh"), str(certs)])
    lab.segment("wan", WAN)
    # An independently configured full node deliberately shares the initial access-pool address.
    fixed = Device(lab, "fixed", "full")
    _, fixed_wan = lab.attach(fixed.machine, "wan", 1)
    access = Device(lab, "access", "access", peers=[fixed_wan])
    lab.attach(access.machine, "wan", 2)

    with ExitStack() as stack:
        fixed.start(stack, certs)
        access.start(stack, certs)
        keys = [wait_for(f"{node.name} authenticated managed key report", lambda: node.report().get("static_key"), 45)
                for node in (fixed, access)]
        require(keys[0] != keys[1] and all(len(base64.b64decode(key, validate=True)) == 32 for key in keys),
                "the real devices did not present distinct managed keys")
        for node in (fixed, access):
            node.deliver(keys)

        def both_conflicted(read):
            return all(is_running(status, OLD) and has_conflict(status, OLD)
                       for status in (read(fixed), read(access)))

        wait_for("both devices running with the same address and an actual own-conflict alert",
                 lambda: both_conflicted(Device.status), 115)
        wait_for("both devices to report their own conflict to the TLS fixture",
                 lambda: both_conflicted(Device.report), 40)
        require(not any(event["method"] == "POST" for event in access.requests() + fixed.requests()),
                "a device requested a replacement before the fixture advertised support")
        for node in (fixed, access):
            node.assert_interface(OLD)

        write_json(access.panel / "reassign.json", {"region": REGION, "address": OLD, "replacement": f"{NEW}/24"})
        receipt = wait_for("the authenticated 204 and accelerated GET for the replacement config",
                           lambda: replacement_read(access), 85)
        wait_for("the access device to apply and save the new address",
                 lambda: is_running(access.status(), NEW) and access.has_saved_address(NEW), 45)
        fixed.machine.reach(NEW, 35)
        access.machine.reach(OLD, 35)
        access.assert_interface(NEW)
        fixed.assert_interface(OLD)
        wait_for("the access device's authenticated report from its replacement address",
                 lambda: reported_without_conflict(access, NEW), 45)
        wait_for("the fixed device to report its unchanged address without the conflict",
                 lambda: reported_without_conflict(fixed, OLD) and fixed.has_saved_address(OLD), 45)
        require(sum(event["method"] == "POST" for event in access.requests()) == 1,
                "the access device posted more than one reassignment request")
        require(not any(event["method"] == "POST" for event in fixed.requests()),
                "the fixed full device requested reassignment")
    print(f"R29: replacement config read {receipt['elapsed']:.1f}s after supported old config and saved; "
          "conflict-free reports and bidirectional mesh reachability; one access request and no fixed request")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not args.binary.is_file() or os.geteuid() != 0:
        parser.error("anixops-mesh binary and root are required for the namespace lab")
    lab = Lab(args.binary)
    failed = True
    try:
        exercise(lab)
        failed = False
    except (LabError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"::error::{error}", file=sys.stderr)
        for path in sorted(Path(lab.workdir).glob("*/*.log")):
            print(f"--- {path.parent.name}/{path.name}\n{path.read_text(errors='replace')[-10000:]}", file=sys.stderr)
        for path in sorted(Path(lab.workdir).glob("*/panel/r29-events.jsonl")):
            print(f"--- {path.parent.parent.name}/{path.name}\n{path.read_text(errors='replace')[-10000:]}", file=sys.stderr)
    finally:
        lab.close(failed)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
