#!/usr/bin/env python3
"""E24-E27 and E32: automatic addresses of a user-added network (spec §15.10.3).

Only first-party nodes: a fixed-address bootstrap member and nodes that leave
`node.address` empty and choose their own. E24-E27 use `anixops-mesh run`
processes, E32 an `anixcore` driven through `PUT /v1/mesh`; both are built
with the `profile-auto-address` feature (the workflow turns it on; a release
build refuses the empty address). Every assertion is observed from outside:
the addresses on the nodes' interfaces, pings between the machines, the status
line or `GET /v1/mesh` and the saved address file.
"""

import hashlib
import os
import re
import time

from lab import LabError, mesh_config

NETWORK = "eu-auto"
WAN1 = "198.18.1"
BOOT = "10.144.1.1"
RANGE = "10.144.1.0/24"
PREFIX = "10.144.1."
# The usable addresses of the /24 (spec §15.10.3 item 2).
USABLE = 254
SETTLE = 60  # seconds for an address to be held
SILENCE = 15  # seconds that a node must stay without an address
INTERFACE = "anixmesh0"


def instance_with_first_choice(prefix, offset):
    """A device instance ID whose first choice has this offset (spec §15.10.3
    item 3: SHA-256 of the ID, big endian, modulo the usable addresses); the
    address is then PREFIX + (offset + 1) when nothing is taken."""
    for number in range(100000):
        name = f"{prefix}-{number}"
        digest = hashlib.sha256(name.encode("ascii")).digest()
        if int.from_bytes(digest, "big") % USABLE == offset:
            return name
    raise LabError("no instance ID has the wanted first choice")


def overlay_address(machine):
    shown = machine.exec(["ip", "-4", "-o", "addr", "show", "dev", INTERFACE],
                         check=False).stdout or ""
    found = re.search(r"inet (\d+\.\d+\.\d+\.\d+)/", shown)
    return found.group(1) if found else None


def reach(machine, address, timeout=SETTLE, wait=1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if machine.ping(address, wait=wait):
            return
        time.sleep(0.5)
    raise LabError(f"{machine.name} cannot reach {address} within {timeout} s")


def is_ready(status):
    return (status.get("address_acquisition") or {}).get("state") == "ready"


def wait_ready(node, what):
    return node.wait_status(is_ready, SETTLE, what)


def acquisition(node):
    status = node.last_status() or {}
    return status.get("address_acquisition")


def status_catches_up(node, timeout=0.5):
    """The node prints its status right after it acts, so a probe can see the
    effect a moment before the line that reports it. The state counted is the
    one the node reports once that line had time to arrive (milliseconds). The
    state can also go back from ready (a conflict, say), so the wait is short:
    an address installed seconds before the status flips must still fail."""
    deadline = time.monotonic() + timeout
    state = acquisition(node) or {}
    while state.get("state") != "ready" and time.monotonic() < deadline:
        time.sleep(0.1)
        state = acquisition(node) or {}
    return state


class Net:
    """The bootstrap member and the machines of one scenario."""

    def __init__(self, lab):
        self.lab = lab
        lab.segment("wan1", WAN1)
        self.boot_machine = lab.machine("boot")
        _, self.boot_wan = lab.attach(self.boot_machine, "wan1", 1)
        self.next_host = 2
        config = mesh_config(lab, "BOOT", NETWORK, f"{BOOT}/24", kind="legacy", secure=False,
                             cipher="aes-gcm", listen=True)
        self.boot = lab.node(self.boot_machine, "BOOT", config).start()

    def machine(self, name, delay_ms=None):
        machine = self.lab.machine(name.lower())
        self.lab.attach(machine, "wan1", self.next_host, delay_ms=delay_ms)
        self.next_host += 1
        return machine

    def member(self, name, address, *, extra=None, peers=True, delay_ms=None):
        """A node with `address` ("" for an automatic one); started by the caller."""
        machine = self.machine(name, delay_ms)
        node_extra = dict(extra or {})
        config = mesh_config(self.lab, name, NETWORK, address, kind="legacy", secure=False,
                             cipher="aes-gcm",
                             # A node with no peer must listen (a hub).
                             listen=not peers,
                             peers=[(self.boot_wan, "tcp")] if peers else (),
                             node_extra=node_extra)
        return machine, self.lab.node(machine, name, config)


def e24_concurrent_join(lab):
    """Two nodes join at once and both would take the same first address: the
    arbitration leaves each with its own, and no address is ever installed on
    both."""
    net = Net(lab)
    contested = f"{PREFIX}6"
    first_m, first = net.member("A", "", extra={
        "instance_id": instance_with_first_choice("e24-a", 5)})
    second_m, second = net.member("B", "", extra={
        "instance_id": instance_with_first_choice("e24-b", 5)})
    first.start()
    second.start()
    deadline = time.monotonic() + SETTLE
    settled = None
    while time.monotonic() < deadline:
        for node in (first, second):
            if not node.alive():
                raise LabError(f"{node.name} exited {node.process.returncode}")
        held = (overlay_address(first_m), overlay_address(second_m))
        if held[0] and held[0] == held[1]:
            raise LabError(f"both nodes hold {held[0]}")
        if all(held) and is_ready(first.last_status() or {}) and is_ready(second.last_status() or {}):
            settled = settled or time.monotonic()
            # Keep watching a while: a late loser must not be installed twice.
            if time.monotonic() - settled > 8:
                break
        time.sleep(0.2)
    else:
        raise LabError(f"no settled addresses: A {acquisition(first)}, B {acquisition(second)}")
    addresses = (overlay_address(first_m), overlay_address(second_m))
    if len(set(addresses)) != 2 or not all(a.startswith(PREFIX) and a != BOOT for a in addresses):
        raise LabError(f"the addresses are not distinct members of {RANGE}: {addresses}")
    if contested not in addresses:
        raise LabError(f"nobody holds the contested first choice {contested}: {addresses}")
    reach(first_m, addresses[1])
    reach(second_m, addresses[0])
    reach(first_m, BOOT)
    reach(net.boot_machine, addresses[0])
    reach(net.boot_machine, addresses[1])
    print(f"E24 addresses {addresses}", flush=True)


def e25_conflict_repick(lab):
    """A fixed address arrives on the address a node holds: the node gives it
    up, withdraws it and chooses another; the fixed node keeps its own."""
    net = Net(lab)
    mover_m, mover = net.member("A", "", extra={
        "instance_id": instance_with_first_choice("e25-a", 7)})
    mover.start()
    wait_ready(mover, "the first address")
    taken = wait_address(mover_m, mover)
    fixed_m, fixed = net.member("F", f"{taken}/24")
    fixed.start()
    deadline = time.monotonic() + SETTLE
    while time.monotonic() < deadline:
        for node in (mover, fixed):
            if not node.alive():
                raise LabError(f"{node.name} exited {node.process.returncode}")
        now = overlay_address(mover_m)
        if now and now != taken and is_ready(mover.last_status() or {}):
            break
        time.sleep(0.5)
    else:
        raise LabError(f"A still holds {taken} (acquisition {acquisition(mover)})")
    moved = overlay_address(mover_m)
    if overlay_address(fixed_m) != taken:
        raise LabError("the fixed node lost its address")
    reach(mover_m, taken)
    reach(fixed_m, moved)
    reach(net.boot_machine, moved)
    print(f"E25 {taken} stays with the fixed node, A moved to {moved}", flush=True)


def wait_address(machine, node, timeout=SETTLE):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not node.alive():
            raise LabError(f"{node.name} exited {node.process.returncode}")
        address = overlay_address(machine)
        if address:
            return address
        time.sleep(0.3)
    raise LabError(f"{node.name} holds no address within {timeout} s")


def e26_address_stable_across_restart(lab):
    """The address a node held is the one it takes again after a restart,
    although another node took the next address meanwhile."""
    net = Net(lab)
    first_m, first = net.member("A", "", extra={
        "instance_id": instance_with_first_choice("e26-a", 9)})
    first.start()
    wait_ready(first, "the first address")
    held = wait_address(first_m, first)
    second_m, second = net.member("B", "", extra={
        "instance_id": instance_with_first_choice("e26-b", 9)})
    second.start()
    wait_ready(second, "the second address")
    other = wait_address(second_m, second)
    if other == held:
        raise LabError(f"both nodes hold {held}")
    saved = first.path + ".addr"
    if not [name for name in os.listdir(saved) if name.startswith("profile-address-")]:
        raise LabError(f"no saved address in {saved}")
    first.stop()
    time.sleep(2)
    first.start()
    wait_ready(first, "an address after the restart")
    again = wait_address(first_m, first)
    if again != held:
        raise LabError(f"the address changed across the restart: {held} -> {again}")
    reach(first_m, other)
    reach(second_m, held)
    print(f"E26 {held} kept across the restart", flush=True)


def e27_no_data_before_an_address(lab):
    """No Data before an address (spec §15.10.3 item 5). First a node that
    does not know its range holds no address; with the range given by the
    user it takes one. Then a node whose neighbour link is slow, so that its
    initial sync stays open for seconds: the node has no interface address,
    the bootstrap member gets no answer from the address the node would take,
    and only after the sync does the node take it."""
    net = Net(lab)
    machine, node = net.member("A", "", extra={
        "instance_id": instance_with_first_choice("e27-a", 3)}, peers=False)
    node.start()
    deadline = time.monotonic() + SILENCE
    while time.monotonic() < deadline:
        if not node.alive():
            raise LabError(f"{node.name} exited {node.process.returncode}")
        if overlay_address(machine):
            raise LabError(f"{node.name} holds {overlay_address(machine)} without a range")
        time.sleep(0.5)
    state = acquisition(node)
    if not state or state.get("state") != "acquiring" or state.get("reason") != "need_range":
        raise LabError(f"expected acquiring/need_range, got {state}")
    node.stop()
    node.config["node"]["auto_network"] = RANGE
    node.start()
    wait_ready(node, "an address in the given range")
    address = wait_address(machine, node)
    if not address.startswith(PREFIX):
        raise LabError(f"{address} is not in {RANGE}")
    node.stop()

    # A neighbour is connected but the initial sync is still open: every
    # packet of the node waits a second, so the handshake and the snapshot
    # exchange take several seconds.
    offset = 40
    candidate = f"{PREFIX}{offset + 1}"
    slow_m, slow = net.member("C", "", extra={
        "instance_id": instance_with_first_choice("e27-c", offset)}, delay_ms=1000)
    slow.start()
    held = None
    deadline = time.monotonic() + SETTLE
    while time.monotonic() < deadline:
        if not slow.alive():
            raise LabError(f"{slow.name} exited {slow.process.returncode}")
        # Every probe is judged against a status read after it: the node may
        # become ready while a ping waits, and an address or an answer is then
        # legitimate. A violation is one that the later status still calls
        # not ready, because the state never goes back.
        address = overlay_address(slow_m)
        state = acquisition(slow) or {}
        if address and state.get("state") != "ready":
            state = status_catches_up(slow)
            if state.get("state") != "ready":
                raise LabError(f"{slow.name} holds {address} while {state}")
        if state.get("state") == "ready":
            break
        if state.get("reason") in ("initial_sync", "conflict"):
            held = held or dict(state)
            answered = net.boot_machine.ping(candidate, wait=4)
            # C's link delays by a second each way: a reply needs well over
            # the one second a default probe waits, so a probe that can fail
            # waits longer.
            reached = slow_m.ping(BOOT, wait=4)
            address = overlay_address(slow_m)
            after = acquisition(slow) or {}
            if (answered or reached or address) and after.get("state") != "ready":
                after = status_catches_up(slow)
            if after.get("state") != "ready":
                if answered:
                    raise LabError(f"{candidate} answered while {after}")
                if reached:
                    raise LabError(f"{slow.name} reached {BOOT} while {after}")
                if address:
                    raise LabError(f"{slow.name} holds an address while {after}")
        time.sleep(0.05)
    else:
        raise LabError(f"no address for {slow.name}: {acquisition(slow)}")
    if not held:
        raise LabError("the initial sync was never observed open; the check proves nothing")
    got = wait_address(slow_m, slow)
    if not got.startswith(PREFIX) or got == BOOT:
        raise LabError(f"{got} is not a member address of {RANGE}")
    # The slow link answers after a second.
    reach(slow_m, BOOT, wait=4)
    reach(net.boot_machine, got, wait=4)
    print(f"E27 no address and no answer while {held.get('reason')}, then {got}", flush=True)


def interface_addresses(machine):
    """The IPv4 addresses with prefixes on the managed tunnel interfaces."""
    shown = machine.exec(["ip", "-4", "-o", "addr", "show"], check=False).stdout or ""
    return sorted(address for name, address in re.findall(
        r"^\d+:\s+(anixmesh-\d+)\s+inet (\d+\.\d+\.\d+\.\d+/\d+)", shown, re.M))


def e32_managed_automatic_addresses(lab):
    """`anixcore` with two automatic networks in one `PUT /v1/mesh` (each with
    its own bootstrap member and range): neither is refused for the address
    the other has not chosen, both start without an address and then hold one
    each, with a private saved address and the address on the tunnel. A fixed
    network inside a chosen range is refused, the two keep their addresses,
    and the same addresses return after the process restarts."""
    lab.segment("wan1", WAN1)
    boots = []
    for index in (1, 2):
        machine = lab.machine(f"boot{index}")
        _, wan = lab.attach(machine, "wan1", index)
        config = mesh_config(lab, f"BOOT{index}", f"{NETWORK}-{index}", f"10.144.{index}.1/24",
                             kind="legacy", secure=False, cipher="aes-gcm", listen=True)
        lab.node(machine, f"BOOT{index}", config).start()
        boots.append((machine, wan))
    host = lab.machine("host")
    lab.attach(host, "wan1", 3)
    node = lab.managed(host, "H", kernel_defaults=True).start()
    features = node.call("GET", "/v1/status")["body"]["features"]
    if "mesh_auto_address" not in features:
        raise LabError(f"anixcore does not list mesh_auto_address: {features}")

    def automatic(index):
        net = mesh_config(lab, f"H{index}", f"{NETWORK}-{index}", "", kind="legacy", secure=False,
                          cipher="aes-gcm", listen=False, peers=[(boots[index - 1][1], "tcp")])
        net["tag"] = f"mesh-auto{index}"
        return net

    nets = [automatic(1), automatic(2)]
    first = node.put_mesh({"networks": nets})
    for network in first["networks"]:
        failure = network.get("failure")
        if failure:
            raise LabError(f"{network['tag']} was refused: {failure}")
        if (network.get("address") or "").startswith("0."):
            raise LabError(f"{network['tag']} shows the placeholder {network['address']}")

    def held(status):
        found = {}
        for network in status.get("networks") or []:
            state = (network.get("address_acquisition") or {}).get("state")
            if network.get("running") and state == "ready" and network.get("address"):
                found[network["tag"]] = network["address"]
        return found if len(found) == 2 else None

    def settle(what):
        deadline = time.monotonic() + SETTLE
        while time.monotonic() < deadline:
            status = node.mesh()
            for network in status.get("networks") or []:
                if network.get("failure"):
                    raise LabError(f"{network['tag']} failed: {network['failure']}")
            found = held(status)
            if found:
                return found
            time.sleep(1)
        raise LabError(f"no address for both networks {what}: {node.mesh()}")

    addresses = settle("after the first PUT")
    for index in (1, 2):
        address = addresses[f"mesh-auto{index}"]
        if not re.fullmatch(rf"10\.144\.{index}\.\d+/24", address) or address.startswith(f"10.144.{index}.1/"):
            raise LabError(f"mesh-auto{index} holds {address}, not a member address of its range")
    carried = interface_addresses(host)
    if carried != sorted(addresses.values()):
        raise LabError(f"the tunnels carry {carried}, the networks report {addresses}")
    for index, (machine, _) in enumerate(boots, start=1):
        host.reach(f"10.144.{index}.1", SETTLE)
        machine.reach(addresses[f"mesh-auto{index}"].split("/")[0], SETTLE)
    saved = os.path.join(node.state, "addr")
    directories = sorted(os.listdir(saved))
    if len(directories) != 2:
        raise LabError(f"expected one saved-address directory per network in {saved}: {directories}")
    for name in directories:
        mode = os.stat(os.path.join(saved, name)).st_mode & 0o777
        if mode != 0o700:
            raise LabError(f"{name} has mode {oct(mode)}, not 0700")

    # A fixed network that overlaps the range the first one chose is refused;
    # the two automatic networks stay as they are.
    fixed = mesh_config(lab, "H3", f"{NETWORK}-3", "10.144.1.77/24", kind="legacy", secure=False,
                        cipher="aes-gcm", listen=False, peers=[(boots[0][1], "tcp")])
    fixed["tag"] = "mesh-fixed"
    status = node.put_mesh({"networks": nets + [fixed]})
    refused = {network["tag"]: network for network in status["networks"]}["mesh-fixed"]
    code = (refused.get("failure") or {}).get("code")
    if refused.get("running") or code not in ("route_overlap", "address_in_use"):
        raise LabError(f"the overlapping fixed network was not refused: {refused}")
    if held(node.mesh()) != addresses:
        raise LabError(f"the automatic networks changed: {node.mesh()}")

    # The saved addresses come back after a restart.
    node.stop()
    node.start()
    node.put_mesh({"networks": nets})
    again = settle("after the restart")
    if again != addresses:
        raise LabError(f"the addresses changed across the restart: {addresses} -> {again}")
    print(f"E32 {addresses} held, refused {code}, kept across the restart", flush=True)


SCENARIOS = {
    "E24": (e24_concurrent_join, "自行添加网络中两个留空地址的节点同时加入且首选地址相同：各得不同地址，任何时刻不装同一地址", ["R29"]),
    "E25": (e25_conflict_repick, "固定地址的节点占用自动地址后，自动地址的节点撤回并改选，固定节点保持原地址", ["R29"]),
    "E26": (e26_address_stable_across_restart, "自动地址的节点重启后取回保存的地址，期间其他节点占用的地址不受影响", ["R29"]),
    "E27": (e27_no_data_before_an_address, "没有地址前不收发 Data：不知道网段的自动地址节点没有地址，用户给出网段后才取得；初始同步未完成的节点网卡没有地址，引导成员对其候选地址得不到应答", ["R29"]),
    "E32": (e32_managed_automatic_addresses, "anixcore 经 PUT /v1/mesh 同时下发两个自动地址网络：互不拒绝、各得一个地址并装在网卡上，固定地址网络与所选网段重叠时被拒，重启后取回原地址", ["R29"]),
}
