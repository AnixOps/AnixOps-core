#!/usr/bin/env python3
"""Interop scenarios against the original implementation (docs/mesh-interop.md).

Usage:
  sudo interop.py --binary PATH --anixcore PATH --peer PATH [--only I01,I05] [--repeat N] [--results FILE] [--keep]
  interop.py --list
  interop.py --check-docs docs/mesh-interop.md
  interop.py --summary FILE

Same testbed as scenarios.py (lab.py): every machine is a network namespace,
`--binary` is the `anixops-mesh` program under test, and `--peer` is the
original implementation's node program, downloaded and checked by the
workflow and run only as an independent process. Its configuration is a
TOML file written here. Nothing in the testbed imitates either side; the
scenarios observe from outside (ping and TCP through the overlay, status
lines, the management API's failure codes).

Unlike scenarios.py this is additional testing: the workflow is never a
required check. Enabled scenarios still fail the run on any failure;
a scenario is pending when the lab cannot test it, never skipped silently.
"""

import argparse
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from lab import LISTEN_PORT, Lab, LabError, mesh_config, wait_listening  # noqa: E402
from scenarios import LAN, REACH, WAN1, WAN2, dump_nat_routers  # noqa: E402

# Neutral lab names: the network and its secret exist only inside the lab.
NETWORK = "lab-interop"
NET_B = "lab-interop-b"
# Virtual addresses of the overlay, in the range the original uses by default.
V1, V2, V3 = "10.126.126.1", "10.126.126.2", "10.126.126.3"
VB1, VB2 = "10.126.127.1", "10.126.127.2"
STREAM_PORT = 9090
# Seconds the lab waits for an explicit failure reason: the managed API
# reports unreachable peers after 30 s, so this leaves room for it.
REASON = 60
# Seconds a stream runs: a load duration, not an assertion by waiting.
STREAM_SECONDS = 6
STREAM_MIN_RECORDS = 40


def va(address):
    return f"{address}/24"


# -- the original implementation as a process ----------------------------------


def toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        # A JSON string is a valid TOML basic string.
        return json.dumps(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(toml_value(item) for item in value) + "]"
    raise TypeError(f"no TOML form for {value!r}")


def toml_text(config):
    """TOML for a dict of scalars, lists of scalars, tables (dict) and arrays
    of tables (list of dict). Plain values come first, as TOML requires."""
    def is_table_array(value):
        return isinstance(value, list) and value and all(isinstance(item, dict) for item in value)

    lines = []
    for key, value in config.items():
        if not isinstance(value, dict) and not is_table_array(value):
            lines.append(f"{key} = {toml_value(value)}")
    for key, value in config.items():
        if isinstance(value, dict):
            lines.append(f"\n[{key}]")
            lines.extend(f"{name} = {toml_value(item)}" for name, item in value.items())
    for key, value in config.items():
        if is_table_array(value):
            for table in value:
                lines.append(f"\n[[{key}]]")
                lines.extend(f"{name} = {toml_value(item)}" for name, item in table.items())
    return "\n".join(lines) + "\n"


def peer_config(name, address, *, network=NETWORK, secret=None, listeners=("tcp", "udp"),
                dial=(), secure=False, keys=None, encryption=True, proxy=(), punch=(),
                dhcp=False):
    """The original node's configuration for one lab machine.

    `dial` is a list of (address, transport) pairs. Hole punching, UPnP and
    STUN are off: the lab has no NAT and no internet, and the scenarios must
    be deterministic. `keys` is a (private, public) pair of base64 X25519
    keys, used with `secure`. `punch`: a list of `host:port` STUN servers; when
    given, UDP hole punching is on and the node asks those servers for its
    mapping (scenario I13, the only one that needs it). `dhcp`: the node
    chooses its own address and `address` is not written (scenario I22).
    """
    config = {
        "instance_name": name,
        "hostname": name,
        "ipv4": address,
        "dhcp": bool(dhcp),
        "listeners": [f"{transport}://0.0.0.0:{LISTEN_PORT}" for transport in listeners],
        "stun_servers": [],
        "stun_servers_v6": [],
        "network_identity": {"network_name": network,
                             "network_secret": secret or f"{network}-secret"},
        "secure_mode": {"enabled": bool(secure)},
        "flags": {
            "enable_encryption": bool(encryption),
            "encryption_algorithm": "aes-gcm",
            "disable_udp_hole_punching": True,
            "disable_tcp_hole_punching": True,
            "disable_sym_hole_punching": True,
            "disable_upnp": True,
        },
    }
    if dhcp:
        del config["ipv4"]
    if punch:
        config["stun_servers"] = list(punch)
        config["flags"]["disable_udp_hole_punching"] = False
    if secure:
        if keys is None:
            raise LabError("a secure-mode peer needs its key pair")
        config["secure_mode"]["local_private_key"] = keys[0]
        config["secure_mode"]["local_public_key"] = keys[1]
    if dial:
        config["peer"] = [{"uri": f"{transport}://{host}:{LISTEN_PORT}"} for host, transport in dial]
    if proxy:
        config["proxy_network"] = [{"cidr": cidr} for cidr in proxy]
    return config


class ReferencePeer:
    """One process of the original implementation inside a machine's namespace.

    Started the way lab.Node is: in the machine's namespace and private mount
    namespace, own process group, output in per-node files that the lab prints
    when a scenario fails. The program is the one `--peer` names; it is
    downloaded by the workflow and never linked or copied.
    """

    def __init__(self, lab, machine, name, config):
        self.lab = lab
        self.machine = machine
        self.name = name
        self.config = config
        self.path = os.path.join(lab.workdir, f"{name}.toml")
        self.stdout_path = os.path.join(lab.workdir, f"{name}.stdout")
        self.stderr_path = os.path.join(lab.workdir, f"{name}.stderr")
        self.process = None

    def start(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            handle.write(toml_text(self.config))
        os.chmod(self.path, 0o600)
        stdout = open(self.stdout_path, "w", encoding="utf-8")
        stderr = open(self.stderr_path, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            self.machine.node_command([self.lab.peer, "-c", self.path]),
            stdout=stdout, stderr=stderr, start_new_session=True, cwd=self.lab.workdir)
        stdout.close()
        stderr.close()
        return self

    def stop(self):
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=5)

    def kill(self):
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=5)

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def logs(self):
        parts = []
        for path in (self.stdout_path, self.stderr_path):
            if os.path.exists(path):
                with open(path, encoding="utf-8", errors="replace") as handle:
                    parts.append(f"--- {os.path.basename(path)}\n{handle.read()}")
        return "\n".join(parts)


def start_peer(lab, machine, name, address, **options):
    node = ReferencePeer(lab, machine, name, peer_config(name, address, **options))
    lab.nodes.append(node)
    return node.start()


# -- helpers --------------------------------------------------------------------


def exited(node):
    """Whether a node ended without being retired: a node a scenario stopped
    on purpose and left behind is not an unexpected exit."""
    if getattr(node, "retired", False):
        return False
    process = getattr(node, "process", None)
    return process is not None and process.poll() is not None


def retire_all(lab):
    """Stops every node of a finished round and marks it as retired, so the
    exit checks of the next round only watch its own nodes."""
    for node in lab.nodes:
        node.stop()
        node.retired = True


def reach(lab, machine, address, timeout=REACH):
    """Pings until one answer comes back. A node that exits meanwhile is
    named at once instead of after the timeout."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if machine.ping(address):
            return
        for node in lab.nodes:
            if exited(node):
                raise LabError(f"{node.name} exited {node.process.returncode} while "
                               f"{machine.name} waited for {address}")
        time.sleep(0.5)
    raise LabError(f"{machine.name} cannot reach {address} within {timeout} s")


def both_ways(lab, first, first_address, second, second_address):
    reach(lab, first, second_address)
    reach(lab, second, first_address)


def stream(lab, client, server, address, port=STREAM_PORT):
    """One TCP connection from `client` to `server` across the overlay:
    numbered records echoed and checked by tcp_stream.py. It must carry
    records and never break."""
    script = os.path.join(HERE, "tcp_stream.py")
    stop = os.path.join(lab.workdir, f"stream-{port}.stop")
    result = os.path.join(lab.workdir, f"stream-{port}.json")
    ready = os.path.join(lab.workdir, f"stream-{port}.ready")
    # A stop file or result left by an earlier stream on this port would end
    # this one before its first record.
    for stale in (ready, stop, result):
        if os.path.exists(stale):
            os.remove(stale)
    serving = subprocess.Popen(["ip", "netns", "exec", server.ns, "python3", "-I", script,
                                "serve", str(port), ready],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    talking = None
    try:
        # The client starts only once the server listens: a gateway that
        # terminates TCP itself (I07) accepts an early connect, then its dial to
        # the host is refused and the client never sees a reset to retry on.
        wait_listening(serving, ready, server.name)
        talking = subprocess.Popen(["ip", "netns", "exec", client.ns, "python3", "-I", script,
                                    "client", address, str(port), stop, result],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(STREAM_SECONDS)
        with open(stop, "w", encoding="utf-8"):
            pass
        try:
            talking.wait(timeout=60)
        except subprocess.TimeoutExpired as error:
            raise LabError(f"the stream {client.name} -> {address} did not end") from error
    finally:
        serving.kill()
        if talking is not None and talking.poll() is None:
            talking.kill()
    try:
        with open(result, encoding="utf-8") as handle:
            outcome = json.load(handle)
    except (OSError, ValueError) as error:
        raise LabError(f"the stream {client.name} -> {address} wrote no result") from error
    if outcome["error"] is not None or talking.returncode != 0:
        raise LabError(f"the connection {client.name} -> {address} broke: {outcome}")
    if outcome["records"] < STREAM_MIN_RECORDS:
        raise LabError(f"the stream {client.name} -> {address} carried only "
                       f"{outcome['records']} records: {outcome}")
    if outcome["max_gap_s"] > 5:
        raise LabError(f"the stream {client.name} -> {address} stalled for {outcome['max_gap_s']} s")
    print(f"stream {client.name} -> {address}: {outcome}", flush=True)


def ours(lab, machine, name, address, *, network=NETWORK, secure=False, cipher="aes-gcm",
         peers=(), listen=True, relay=None, secret=None, advertise=(), debug=False,
         role="full"):
    """An `anixops-mesh run` node in the original's mode: a legacy network,
    default handshake or secure mode."""
    config = mesh_config(lab, name, network, va(address), kind="legacy", secure=secure,
                         cipher=None if secure else cipher, peers=peers, listen=listen,
                         relay=relay, secret=secret, advertise=advertise, role=role)
    return lab.node(machine, name, config, debug=debug).start()


def pair_lab(lab):
    """Two machines on one segment: the original (.1) and ours (.2)."""
    ref_machine, our_machine = lab.machine("ref"), lab.machine("ours")
    lab.segment("wan1", WAN1)
    _, ref_wan = lab.attach(ref_machine, "wan1", 1)
    _, our_wan = lab.attach(our_machine, "wan1", 2)
    return ref_machine, our_machine, ref_wan, our_wan


def require_neighbour(node, what):
    node.wait_status(lambda status: bool(status.get("neighbours")), REACH, what)


# -- enabled scenarios ------------------------------------------------------------


def ours_dials(lab, transport="tcp", *, secure=False, encryption=True, cipher="aes-gcm",
               listeners=("tcp", "udp"), with_stream=True):
    """Ours joins a network the original listens for, over `transport`."""
    ref_m, our_m, ref_wan, _ = pair_lab(lab)
    keys = lab.key("REF") if secure else None
    start_peer(lab, ref_m, "REF", va(V1), listeners=listeners, secure=secure, keys=keys,
               encryption=encryption)
    node = ours(lab, our_m, "OURS", V2, secure=secure, cipher=cipher,
                peers=[(ref_wan, transport)], listen=False)
    both_ways(lab, our_m, V2, ref_m, V1)
    require_neighbour(node, "a neighbour")
    status = node.last_status()
    if secure and not status.get("static_key"):
        raise LabError(f"the secure mode is on but OURS has no static key: {status}")
    if not secure and status.get("static_key"):
        raise LabError(f"the default mode is on but OURS reports a static key: {status}")
    if with_stream:
        stream(lab, our_m, ref_m, V1)
        stream(lab, ref_m, our_m, V2, port=STREAM_PORT + 1)


def i01_default_ours_dials(lab):
    ours_dials(lab, "tcp")


def i02_default_original_dials(lab):
    ref_m, our_m, _, our_wan = pair_lab(lab)
    ours(lab, our_m, "OURS", V2, listen=True)
    start_peer(lab, ref_m, "REF", va(V1), listeners=(), dial=[(our_wan, "tcp")])
    both_ways(lab, our_m, V2, ref_m, V1)
    stream(lab, ref_m, our_m, V2)
    stream(lab, our_m, ref_m, V1, port=STREAM_PORT + 1)


def i03_default_udp(lab):
    # The original listens on UDP only, so nothing but the UDP transport can
    # carry the connection.
    ours_dials(lab, "udp", listeners=("udp",))


def i04_secure_mode(lab):
    ours_dials(lab, "tcp", secure=True)


def i05_original_relay_ours(lab):
    """A (original) - B (ours) - C (original): A and C share no segment, B
    relays between them."""
    a, b, c = lab.machine("a"), lab.machine("b"), lab.machine("c")
    lab.segment("wan1", WAN1)
    lab.segment("wan2", WAN2)
    lab.attach(a, "wan1", 1)
    _, b1 = lab.attach(b, "wan1", 2)
    _, b2 = lab.attach(b, "wan2", 2)
    lab.attach(c, "wan2", 3)
    ours(lab, b, "B", V2, relay=True)
    start_peer(lab, a, "A", va(V1), listeners=(), dial=[(b1, "tcp")])
    start_peer(lab, c, "C", va(V3), listeners=(), dial=[(b2, "tcp")])
    reach(lab, a, V2)
    reach(lab, c, V2)
    # No underlay path between A and C: only B can carry their traffic.
    a.unreachable(f"{WAN2}.3", 2)
    both_ways(lab, a, V1, c, V3)
    stream(lab, a, c, V3)


def i06_ours_relay_through_original(lab):
    """A (ours) - B (original) - C (ours): the original relays."""
    a, b, c = lab.machine("a"), lab.machine("b"), lab.machine("c")
    lab.segment("wan1", WAN1)
    lab.segment("wan2", WAN2)
    lab.attach(a, "wan1", 1)
    _, b1 = lab.attach(b, "wan1", 2)
    _, b2 = lab.attach(b, "wan2", 2)
    lab.attach(c, "wan2", 3)
    start_peer(lab, b, "B", va(V2))
    ours(lab, a, "A", V1, peers=[(b1, "tcp")], listen=False)
    ours(lab, c, "C", V3, peers=[(b2, "tcp")], listen=False)
    reach(lab, a, V2)
    reach(lab, c, V2)
    a.unreachable(f"{WAN2}.3", 2)
    both_ways(lab, a, V1, c, V3)
    stream(lab, a, c, V3)


def i07_original_advertises_subnet(lab):
    """The original advertises a LAN (`proxy_network`); ours reaches a host
    behind it, as E06 does with our own gateway."""
    g, h, b = lab.machine("g"), lab.machine("h"), lab.machine("b")
    lab.segment("wan1", WAN1)
    _, wg = lab.attach(g, "wan1", 1)
    lab.attach(b, "wan1", 2)
    host = lab.lan(g, h, LAN)
    # The lab gives the LAN host a default route to the gateway; whether the
    # original answers through its own sockets or the kernel, the reply
    # returns through the gateway. A gateway has forwarding on.
    g.sysctl("net.ipv4.ip_forward", 1)
    start_peer(lab, g, "G", va(V1), proxy=[f"{LAN}.0/24"])
    node = ours(lab, b, "B", V2, peers=[(wg, "tcp")], listen=False)
    node.wait_status(lambda status: f"{LAN}.0/24" in status.get("system_routes", []), REACH,
                     f"system route {LAN}.0/24")
    reach(lab, b, host)
    stream(lab, b, h, host)


def i10_explicit_unencrypted(lab):
    """The network is explicitly unencrypted on both sides (the original
    with encryption off, ours with `cipher: none`)."""
    ours_dials(lab, "tcp", encryption=False, cipher="none", with_stream=False)


def i12_automatic_direct(lab):
    """X (original) and Y (ours) share a segment and name only Z (ours) as a
    peer. They still end up connected to each other: the original's own
    direct connections, and ours (spec §20.2), need no configuration. Our
    status line shows two direct neighbours, and with Z gone the two still
    reach each other."""
    x_m, y_m, z_m = lab.machine("x"), lab.machine("y"), lab.machine("z")
    lab.segment("wan1", WAN1)
    lab.attach(x_m, "wan1", 1)
    lab.attach(y_m, "wan1", 2)
    _, wz = lab.attach(z_m, "wan1", 3)
    z = ours(lab, z_m, "Z", V3, listen=True, debug=True)
    start_peer(lab, x_m, "X", va(V1), dial=[(wz, "tcp")])
    y = ours(lab, y_m, "Y", V2, peers=[(wz, "tcp")], listen=True)
    both_ways(lab, x_m, V1, y_m, V2)
    id_z = z.wait_status(lambda status: "peer_id" in status, REACH, "a status line")["peer_id"]
    status = y.wait_status(
        lambda status: len(status.get("neighbours", [])) == 2 and id_z in status["neighbours"],
        60, "X as a direct neighbour of Y next to Z")
    for member in status.get("members", []):
        if member["connection"] != "direct" or member["hops"] != 0:
            raise LabError(f"Y reaches a member through a relay: {status.get('members')}")
    stream(lab, x_m, y_m, V2)
    # Without Z the link between the two is still there.
    z.stop()
    y.wait_status(lambda status: len(status.get("neighbours", [])) == 1, 30,
                  "Z gone from Y's neighbours")
    x_m.reach(V2, 20)
    y_m.reach(V1, 20)


def access_direct(lab, x_ours, nat=False, x_listeners=("tcp", "udp"), z_listeners=("tcp", "udp"),
                  stun_server=False, proactive=False):
    """With `proactive` Y sends no packet to X at all: it must get the link
    on its own (a legacy access node tries members within its budget,
    spec §20.2.1 item 8); X's path is only checked after the link is up.

    Y (ours, role access, no listener, only peer Z) wants a direct link to
    X, a listening full node on the same segment, while Z (original, the
    bootstrap) is the only relay. Access nodes try on demand (spec §20.2): Y
    pings X, which makes X a member with recent traffic. Y's status must show
    X as connection `direct`, hops 0, `direct.state = connected`. On failure
    the error carries Y's `members`/`direct` entry and the end of Y's stderr
    (punch debug lines). With `stun_server` Y lists one public node of ours
    (a separate network, not a member) in `node.stun`, and X uses it too: the
    original Z does not answer STUN, so Y's only STUN source is that one
    server, from which its mapped address is known but cone and symmetric
    cannot be told apart."""
    x_m, z_m = lab.machine("x"), lab.machine("z")
    lab.segment("wan1", WAN1)
    _, wx = lab.attach(x_m, "wan1", 1)
    if nat:
        # Y behind a cone NAT router on wan1; X and Z are public on wan1.
        y_m = nat_router(lab, "y", 12, "192.168.22", "y")
    else:
        y_m = lab.machine("y")
        lab.attach(y_m, "wan1", 2)
    _, wz = lab.attach(z_m, "wan1", 3)
    start_peer(lab, z_m, "Z", va(V3), listeners=z_listeners)
    stun = []
    if stun_server:
        s_m = lab.machine("s")
        _, ws = lab.attach(s_m, "wan1", 4)
        ours(lab, s_m, "S", "10.126.127.4", network="lab-stun", listen=True)
        stun = [f"{ws}:{LISTEN_PORT}"]
    if x_ours:
        ours(lab, x_m, "X", V1, peers=[(wz, "tcp")], listen=True)
    else:
        # With a STUN server X also has hole punching on, as in I13.
        start_peer(lab, x_m, "X", va(V1), dial=[(wz, "tcp")], listeners=x_listeners, punch=stun)
    if stun_server:
        config = mesh_config(lab, "Y", NETWORK, va(V2), kind="legacy", secure=False,
                             cipher="aes-gcm", peers=[(wz, "tcp")], listen=False,
                             role="access", node_extra={"stun": stun})
        y = lab.node(y_m, "Y", config, debug=True).start()
    else:
        y = ours(lab, y_m, "Y", V2, peers=[(wz, "tcp")], listen=False, role="access", debug=True)
    started = time.monotonic()
    if not proactive:
        reach(lab, y_m, V1)
        status = y.last_status() or {}
        print(f"access_direct: reach {V1} took {time.monotonic() - started:.1f} s "
              f"(Y peer_id {status.get('peer_id')}, neighbours {status.get('neighbours')})",
              flush=True)

    def x_member(status):
        # Members carry no virtual address in the status line. Z is Y's
        # configured peer (direct.method null); X is the member Y reached by
        # its own attempt (direct.method listener or punch).
        for member in (status or {}).get("members", []):
            if (member.get("direct") or {}).get("method") in ("listener", "punch"):
                return member
        return None

    def is_direct_x(status):
        member = x_member(status)
        return bool(member) and member.get("connection") == "direct" and member.get("hops") == 0 \
            and (member.get("direct") or {}).get("state") == "connected"

    direct_started = time.monotonic()
    deadline = direct_started + 75
    while time.monotonic() < deadline:
        if not proactive:
            y_m.ping(V1)  # traffic keeps X inside the on-demand window
        if is_direct_x(y.last_status()):
            print(f"access_direct: direct link took {time.monotonic() - direct_started:.1f} s "
                  f"(from node start {time.monotonic() - started:.1f} s)", flush=True)
            if proactive:
                # Only now is a packet sent to X, through the direct link.
                reach(lab, y_m, V1)
            return
        if exited(y):
            raise LabError(f"Y exited {y.process.returncode}")
        time.sleep(1)
    status = y.last_status() or {}
    tail = "\n".join(y.stderr_lines_all()[-80:])
    raise LabError(
        f"Y never reached X directly within 75 s. X member entry: {json.dumps(x_member(status))}; "
        f"nat: {json.dumps(status.get('nat'))}; direct: {json.dumps(status.get('direct'))}; "
        f"neighbours: {status.get('neighbours')}; all members: {json.dumps(status.get('members'))}\n"
        f"--- last 80 stderr lines of Y\n{tail}")


def i14_access_direct_original(lab):
    """Our access node, an original relay, an original listening full node."""
    access_direct(lab, x_ours=False)


def i15_access_direct_ours(lab):
    """As I14 with X ours (full, legacy, listening): tells whether the
    problem is specific to the original peer."""
    access_direct(lab, x_ours=True)


def i20_access_proactive_original(lab):
    """As I14 but Y sends nothing to X: the legacy access node connects to
    the listening member on its own (spec §20.2.1 item 8)."""
    access_direct(lab, x_ours=False, proactive=True)


def i21_access_proactive_ours(lab):
    """As I20 with X ours."""
    access_direct(lab, x_ours=True, proactive=True)


def i16_nat_access_both(lab):
    """As I14 with Y behind a cone NAT router; X (original, tcp + udp
    listeners) and Z (original) are public on wan1."""
    access_direct(lab, x_ours=False, nat=True)


def i17_nat_access_udp(lab):
    """As I16 with X listening on UDP only."""
    access_direct(lab, x_ours=False, nat=True, x_listeners=("udp",))


def i18_nat_access_no_listener(lab):
    """As I16 with X having no listener (it only dials Z): Y needs NAT
    measurement and a punch."""
    access_direct(lab, x_ours=False, nat=True, x_listeners=(), stun_server=True)


def i19_nat_access_tcp_relay(lab):
    """As I16 with Z listening on TCP only: NAT measurement when the only
    peer link is TCP."""
    access_direct(lab, x_ours=False, nat=True, z_listeners=("tcp",))


def nat_router(lab, name, wan_host, lan_base, host_name):
    """A host behind its own masquerading router on wan1. The router keeps
    source ports (an endpoint-independent mapping, a cone NAT) and, like a
    home router, drops what reaches its own WAN address unasked. Without
    that rule a punching packet that arrives before the host's own packet
    is confirmed as a connection of the router itself; the host's Syn then
    finds its source port taken, is masqueraded to another one, and no
    answer can find its way back (a Linux conntrack artefact, not part of
    the protocol under test). Returns the host's machine."""
    router, host = lab.machine(f"r{name}"), lab.machine(host_name)
    wan, _ = lab.attach(router, "wan1", wan_host)
    lab.lan(router, host, lan_base)
    router.sysctl("net.ipv4.ip_forward", "1")
    router.exec(["nft", "add", "table", "ip", "nat"])
    router.exec(["nft", "add", "chain", "ip", "nat", "post",
                 "{ type nat hook postrouting priority 100 ; }"])
    router.exec(["nft", "add", "rule", "ip", "nat", "post", "oifname", wan, "masquerade"])
    router.exec(["nft", "add", "table", "ip", "filter"])
    router.exec(["nft", "add", "chain", "ip", "filter", "input",
                 "{ type filter hook input priority 0 ; policy accept ; }"])
    router.exec(["nft", "add", "rule", "ip", "filter", "input", "iifname", wan,
                 "ct", "state", "new", "drop"])
    return host


def i13_nat_punch(lab):
    """X (original) and Y (ours) sit behind cone NATs; Z and W (ours) are
    public, Z is the bootstrap peer of both and the two STUN servers. The
    two end up connected to each other directly (spec §20.3); with Z gone
    they still reach each other. On failure the NAT routers' rules and
    connection tracking are printed."""
    try:
        i13_body(lab)
    except LabError:
        dump_nat_routers(lab)
        raise


def i13_body(lab):
    z_m, w_m = lab.machine("z"), lab.machine("w")
    lab.segment("wan1", WAN1)
    _, wz = lab.attach(z_m, "wan1", 3)
    _, ww = lab.attach(w_m, "wan1", 4)
    x_m = nat_router(lab, "x", 11, "192.168.21", "x")
    y_m = nat_router(lab, "y", 12, "192.168.22", "y")
    stun = [f"{wz}:{LISTEN_PORT}", f"{ww}:{LISTEN_PORT}"]
    z = ours(lab, z_m, "Z", V3, listen=True, debug=True)
    w = ours(lab, w_m, "W", "10.126.126.4", peers=[(wz, "tcp")], listen=True, debug=True)
    start_peer(lab, x_m, "X", va(V1), listeners=(), dial=[(wz, "tcp")], punch=stun)
    config = mesh_config(lab, "Y", NETWORK, va(V2), kind="legacy", secure=False,
                         cipher="aes-gcm", peers=[(wz, "tcp")], listen=False,
                         node_extra={"stun": stun})
    y = lab.node(y_m, "Y", config, debug=True).start()
    both_ways(lab, x_m, V1, y_m, V2)
    id_z = z.wait_status(lambda status: "peer_id" in status, REACH, "a status line")["peer_id"]
    id_w = w.wait_status(lambda status: "peer_id" in status, REACH, "a status line")["peer_id"]
    # Direct by a punched hole: a member that is neither Z nor W (Y connects
    # to W through its listener, which proves nothing about X) is a direct
    # neighbour of Y, and its connection came up by punching. The punch is
    # given the time of a few attempts (spec §20.2.1 item 3: the first retry
    # waits 30 s).
    def punched(status):
        return any(member.get("connection") == "direct" and member.get("hops") == 0
                   and member.get("peer_id") not in (id_z, id_w)
                   and (member.get("direct") or {}).get("method") == "punch"
                   for member in status.get("members", []))

    y.wait_status(punched, 90, "X as a member Y punched a direct connection to")
    nat = (y.last_status().get("nat") or {}).get("type")
    if nat != "cone":
        raise LabError(f"Y's NAT is {nat!r}, not cone: {y.last_status()}")
    stream(lab, x_m, y_m, V2)
    z.stop()
    x_m.reach(V2, 20)
    y_m.reach(V1, 20)


# Management API: the failure codes docs/architecture/mesh-status.md lists.
MODE_CODES = {"security_mismatch"}
SECRET_CODES = {"secret_mismatch"}
# The dialing side of a mode mismatch only sees its connection closed (spec
# §5.2: the server closes without an answer), so the most specific reason it
# can give is that the handshake did not complete. A wrong secret in the
# default mode is answered with an all-zero digest and then the connection
# is closed (spec §6.2): ours reports it exactly. Never `unreachable_peers`:
# the connection was made.
DIALER_MODE_CODES = MODE_CODES | {"handshake_refused"}
DIALER_SECRET_CODES = SECRET_CODES


def tag_of(network):
    """The management API's network tag: mesh-<code>, 2-16 lowercase letters,
    digits or '-', starting with a letter."""
    return f"mesh-{network}"


def managed_ours(lab, machine, name, address, *, network, secure, secret, peers=(), listen=True):
    """An anixcore managed node holding one legacy network, which it
    reports on through `GET /v1/mesh`."""
    node = lab.managed(machine, name).start()
    config = mesh_config(lab, name, network, va(address), kind="legacy", secure=secure,
                         cipher=None if secure else "aes-gcm", secret=secret, peers=peers,
                         listen=listen)
    # The managed node keeps its own key (as in E13).
    config["node"].pop("private_key", None)
    config["tag"] = tag_of(network)
    node.put_mesh({"networks": [config]})
    return node


def expect_reason(node, tag, codes, secret, what):
    """The network's `failure.code` is one of `codes` within REASON seconds,
    and the failure never carries the network secret."""
    deadline = time.monotonic() + REASON
    last = None
    while time.monotonic() < deadline:
        for network in node.mesh().get("networks", []):
            if network.get("tag") == tag_of(tag):
                last = {"running": network.get("running"), "failure": network.get("failure")}
                failure = network.get("failure") or {}
                if failure.get("code") in codes:
                    if secret in json.dumps(failure):
                        raise LabError(f"{node.name}: the failure carries the network secret: {failure}")
                    return failure
        time.sleep(1)
    raise LabError(f"{node.name}: {what}: no failure code in {sorted(codes)} within {REASON} s "
                   f"(last: {last}); the refusal is not reported")


def mismatch_labs(lab, island_a, island_b, dialer_codes, server_codes):
    """Two islands plus a control, all on one segment. An island is two
    dicts, `ours` and `ref`, each with `secure` and `secret` (None: the
    network's own secret).

    Island A: the original listens, ours (a managed node) dials: ours is the
    one that must explain why it stays alone. Island B: ours (managed)
    listens, the original dials: ours is the refusing server. The control, a
    node of ours in the original's own mode, joins island A's original, which
    shows that it is up and reachable and that only the mismatch separates
    the pair.
    """
    lab.segment("wan1", WAN1)
    machines = {name: lab.machine(name) for name in ("ref_a", "ours_a", "ctl", "ours_b", "ref_b")}
    wan = {}
    for host, name in enumerate(machines, start=1):
        _, wan[name] = lab.attach(machines[name], "wan1", host)

    def secret_of(spec, network):
        return spec["secret"] or f"{network}-secret"

    ref_a, ours_a = island_a["ref"], island_a["ours"]
    ref_b, ours_b = island_b["ref"], island_b["ours"]
    start_peer(lab, machines["ref_a"], "REFA", va(V1), network=NETWORK, secret=ref_a["secret"],
               secure=ref_a["secure"], keys=lab.key("REFA") if ref_a["secure"] else None)
    dialer = managed_ours(lab, machines["ours_a"], "OURSA", V2, network=NETWORK,
                          secure=ours_a["secure"], secret=ours_a["secret"],
                          peers=[(wan["ref_a"], "tcp")], listen=False)
    ours(lab, machines["ctl"], "CTL", V3, network=NETWORK, secret=ref_a["secret"],
         secure=ref_a["secure"], peers=[(wan["ref_a"], "tcp")], listen=False)
    server = managed_ours(lab, machines["ours_b"], "OURSB", VB1, network=NET_B,
                          secure=ours_b["secure"], secret=ours_b["secret"])
    start_peer(lab, machines["ref_b"], "REFB", va(VB2), network=NET_B, secret=ref_b["secret"],
               secure=ref_b["secure"], keys=lab.key("REFB") if ref_b["secure"] else None,
               listeners=(), dial=[(wan["ours_b"], "tcp")])

    # The control joins; the pairs in the mismatch do not.
    reach(lab, machines["ctl"], V1)
    expect_reason(dialer, NETWORK, dialer_codes, secret_of(ours_a, NETWORK), "ours dials the original")
    expect_reason(server, NET_B, server_codes, secret_of(ours_b, NET_B), "the original dials ours")
    machines["ours_a"].unreachable(V1, 5)
    machines["ref_a"].unreachable(V2, 3)
    machines["ours_b"].unreachable(VB2, 5)
    machines["ref_b"].unreachable(VB1, 3)


def side(secure=False, secret=None):
    return {"secure": secure, "secret": secret}


def i08_mode_mismatch(lab):
    # Island A: ours secure, the original default. Island B: ours default,
    # the original secure. Same network name and secret within an island.
    mismatch_labs(lab,
                  {"ours": side(secure=True), "ref": side()},
                  {"ours": side(), "ref": side(secure=True)},
                  DIALER_MODE_CODES, MODE_CODES)


def i09_secret_mismatch(lab):
    # Same network name and mode, another secret on ours in island A and on
    # the original in island B.
    other = "a-different-secret"
    mismatch_labs(lab,
                  {"ours": side(secret=other), "ref": side()},
                  {"ours": side(), "ref": side(secret=other)},
                  DIALER_SECRET_CODES, SECRET_CODES)


# -- I22: user-added network, automatic addresses --------------------------------

OVERLAY = "10.126.126."
# The usable addresses of the lab's /24 (spec section 15.10.3 item 2).
USABLE = 254
# Seconds for both sides to hold an address and the paths to converge.
SETTLE = 90


def first_choice_id(prefix):
    """A device instance ID whose first choice (spec section 15.10.3 item 3:
    SHA-256 of the ID, big endian, modulo the usable addresses) is the lowest
    address after the fixed one: the same address the original takes first,
    so that a round with both joining at once starts from a real collision."""
    for number in range(100000):
        name = f"{prefix}-{number}"
        digest = hashlib.sha256(name.encode("ascii")).digest()
        if int.from_bytes(digest, "big") % USABLE in (0, 1):
            return name
    raise LabError("no instance ID has the wanted first choice")


def overlay_address(machine):
    """The machine's IPv4 address inside the overlay range, or None."""
    shown = machine.exec(["ip", "-4", "-o", "addr", "show"], check=False).stdout or ""
    for found in re.findall(r"inet (\d+\.\d+\.\d+\.\d+)/", shown):
        if found.startswith(OVERLAY):
            return found
    return None


def wait_overlay_address(lab, machine, what, timeout=SETTLE):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        address = overlay_address(machine)
        if address:
            return address
        for node in lab.nodes:
            if exited(node):
                raise LabError(f"{node.name} exited {node.process.returncode} while "
                               f"{what} waited for an address")
        time.sleep(0.5)
    raise LabError(f"{what} holds no overlay address within {timeout} s")


def wait_ready(node, what):
    """The node reports its address as enabled; by then the interface has
    carried it (Data opens only after the address is installed)."""
    return node.wait_status(
        lambda status: (status.get("address_acquisition") or {}).get("state") == "ready",
        SETTLE, what)


def wait_settled_addresses(lab, node, our_m, ref_m, what, hold=3.0, timeout=SETTLE):
    """Waits until our node reports its address as enabled, both machines hold
    different overlay addresses, and that has stayed so for `hold` seconds.
    A later joiner may still pick an address a member already holds; the
    conflict is settled by one side giving its address up and choosing again,
    so a single early look can see the same address on both or none on ours.
    Only a state that outlasts `timeout` is a failure."""
    deadline = time.monotonic() + timeout
    stable_since = None
    seen = None
    while time.monotonic() < deadline:
        status = node.last_status() or {}
        ready = (status.get("address_acquisition") or {}).get("state") == "ready"
        ours, ref = overlay_address(our_m), overlay_address(ref_m)
        now = (ours, ref)
        if ready and ours and ref and ours != ref:
            if seen != now:
                seen, stable_since = now, time.monotonic()
            elif time.monotonic() - stable_since >= hold:
                return now
        else:
            seen, stable_since = None, None
        for each in lab.nodes:
            if exited(each):
                raise LabError(f"{each.name} exited {each.process.returncode} while "
                               f"{what} settled")
        time.sleep(0.5)
    raise LabError(f"{what} did not settle within {timeout} s: ours {overlay_address(our_m)}, "
                   f"original {overlay_address(ref_m)}, our status "
                   f"{(node.last_status() or {}).get('address_acquisition')}")


def i22_round(lab, index, role, order):
    """One mixed network: a fixed-address bootstrap member, an original node
    that chooses its own address, and our node with an empty address."""
    tag = f"{index}"
    network = f"{NETWORK}-i22-{tag}"
    base = 10 * index
    boot_m, ref_m, our_m = (lab.machine(f"{name}{tag}") for name in ("boot", "ref", "ours"))
    _, boot_wan = lab.attach(boot_m, "wan1", base + 1)
    lab.attach(ref_m, "wan1", base + 2)
    lab.attach(our_m, "wan1", base + 3)
    lab.node(boot_m, f"BOOT{tag}", mesh_config(
        lab, f"BOOT{tag}", network, va(V1), kind="legacy", secure=False, cipher="aes-gcm",
        listen=True)).start()
    config = mesh_config(
        lab, f"OURS{tag}", network, "", kind="legacy", secure=False, cipher="aes-gcm",
        peers=[(boot_wan, "tcp")], listen=False, role=role,
        node_extra={"instance_id": first_choice_id(f"i22-{tag}")})
    ours_node = lab.node(our_m, f"OURS{tag}", config)

    def reference():
        return start_peer(lab, ref_m, f"REF{tag}", None, network=network, listeners=(),
                          dial=[(boot_wan, "tcp")], dhcp=True)

    if order == "original-first":
        ref = reference()
        wait_overlay_address(lab, ref_m, "the original")
        ours_node.start()
    elif order == "ours-first":
        ours_node.start()
        wait_ready(ours_node, "our address")
        ref = reference()
    else:
        ours_node.start()
        ref = reference()
    wait_ready(ours_node, "our address")
    ours_address, ref_address = wait_settled_addresses(
        lab, ours_node, our_m, ref_m, "both addresses")
    for who, address in (("ours", ours_address), ("the original", ref_address)):
        if address == V1:
            raise LabError(f"{who} took the bootstrap member's address {address}")
    if ours_address == ref_address:
        raise LabError(f"both hold {ours_address}")
    both_ways(lab, our_m, ours_address, ref_m, ref_address)
    reach(lab, boot_m, ours_address)
    reach(lab, our_m, V1)
    stream(lab, our_m, ref_m, ref_address)
    print(f"I22 {role} {order}: ours {ours_address}, original {ref_address}", flush=True)
    return ours_node, ref, ref_m, our_m, boot_wan, network, ours_address


def i22_mixed_selection(lab):
    lab.segment("wan1", WAN1)
    last = None
    index = 0
    for role in ("full", "access"):
        for order in ("original-first", "ours-first", "together"):
            index += 1
            last = i22_round(lab, index, role, order)
            if (role, order) != ("access", "together"):
                retire_all(lab)
    # The original now holds our saved address as a fixed one: after the
    # restart our node must pick another and keep the original's.
    ours_node, ref, ref_m, our_m, boot_wan, network, saved = last
    for stopped in (ours_node, ref):
        stopped.stop()
        stopped.retired = True
    fixed = start_peer(lab, ref_m, "REFFIXED", va(saved), network=network, listeners=(),
                       dial=[(boot_wan, "tcp")])
    wait_overlay_address(lab, ref_m, "the fixed original")
    ours_node.retired = False
    ours_node.start()
    wait_ready(ours_node, "an address after the restart")
    moved = wait_overlay_address(lab, our_m, "ours after the restart")
    if moved == saved:
        raise LabError(f"our node kept {saved}, which the original holds as a fixed address")
    both_ways(lab, our_m, moved, ref_m, saved)
    if exited(fixed):
        raise LabError("the original with the fixed address exited")


# -- registry ---------------------------------------------------------------------

# id: (function, title, requirements)
ENABLED = {
    "I01": (i01_default_ours_dials, "默认模式：我方加入原版监听的网络（TCP）", ["R1", "R2"]),
    "I02": (i02_default_original_dials, "默认模式：原版加入我方监听的网络（TCP）", ["R1", "R2"]),
    "I03": (i03_default_udp, "默认模式：我方经 UDP 加入原版监听的网络", ["R1", "R2"]),
    "I04": (i04_secure_mode, "安全模式：我方与原版双方持有静态密钥互通", ["R1", "R2"]),
    "I05": (i05_original_relay_ours, "原版 - 我方 - 原版：两端原版经我方节点中转互访", ["R1", "R7", "R10"]),
    "I06": (i06_ours_relay_through_original, "我方 - 原版 - 我方：两端我方节点经原版中转互访", ["R1", "R7"]),
    "I07": (i07_original_advertises_subnet, "原版通告局域网子网，我方节点经组网访问其后的主机", ["R1", "R17"]),
    "I08": (i08_mode_mismatch, "加密模式不一致：不通，且我方节点明确报告原因", ["R2"]),
    "I09": (i09_secret_mismatch, "网络密钥不一致：不通，且我方节点明确报告原因", ["R2"]),
    "I10": (i10_explicit_unencrypted, "显式不加密：两端都选择不加密时互通", ["R1", "R14"]),
    "I13": (i13_nat_punch, "原版节点与我方节点各在锥形 NAT 后，经打洞直连", ["R1", "R7"]),
    "I14": (i14_access_direct_original, "我方 access 节点经原版中转，自动直连原版监听的完整节点", ["R1", "R7", "R10"]),
    "I15": (i15_access_direct_ours, "我方 access 节点经原版中转，自动直连我方监听的完整节点", ["R1", "R7", "R10"]),
    "I16": (i16_nat_access_both, "我方 access 节点在锥形 NAT 后，自动直连公网上原版监听（TCP+UDP）的完整节点", ["R1", "R7", "R10"]),
    "I17": (i17_nat_access_udp, "同 I16，原版完整节点只监听 UDP", ["R1", "R7", "R10"]),
    "I18": (i18_nat_access_no_listener, "同 I16，原版完整节点无监听（只拨 Z）：需要 NAT 测量与打洞", ["R1", "R7", "R10"]),
    "I19": (i19_nat_access_tcp_relay, "同 I16，Z 只监听 TCP：唯一的对端链路为 TCP 时 NAT 测量是否可行", ["R1", "R7", "R10"]),
    "I20": (i20_access_proactive_original, "我方 access 节点不向原版完整节点发任何包，也自动直连它（旧网接入端主动直连，预算内）", ["R1", "R7", "R10"]),
    "I21": (i21_access_proactive_ours, "同 I20，对方是我方监听的完整节点", ["R1", "R7", "R10"]),
    "I22": (i22_mixed_selection, "自行添加网络的混合选址：留空地址的我方终端与自动选址的原版成员取得不同地址", ["R29"]),
    "I12": (i12_automatic_direct, "原版节点与我方节点只配同一个引导对端，仍自动直连", ["R1", "R7"]),
}

# id: (title, requirements, why it cannot run in this lab)
PENDING = {
    "I11": ("原版节点与我方节点经 NAT 打洞建立直连", ["R1"],
            "锥形 NAT 的打洞已由 I13 覆盖；对称 NAT 的打洞（规范 §20.3 方法 3–5）我方尚未实现"),
}


# -- runner -----------------------------------------------------------------------


def run_one(binary, sid, keep, anixcore, peer):
    function = ENABLED[sid][0]
    lab = Lab(binary, keep=keep, anixcore=anixcore)
    lab.peer = os.path.abspath(peer)
    started = time.monotonic()
    failed = True
    try:
        function(lab)
        failed = False
        return {"id": sid, "result": "passed", "seconds": round(time.monotonic() - started, 1)}
    except Exception as error:  # noqa: BLE001 - report every failure
        traceback.print_exc()
        return {"id": sid, "result": "failed", "error": str(error),
                "seconds": round(time.monotonic() - started, 1)}
    finally:
        lab.close(failed)


def check_docs(path):
    """The docs table and this registry must list the same scenarios."""
    rows = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            match = re.match(r"^\|\s*(I\d\d)\s*\|([^|]*)\|([^|]*)\|([^|]*)\|", line)
            if match:
                sid, _, reqs, status = (part.strip() for part in match.groups())
                rows[sid] = (sorted(re.findall(r"R\d+", reqs)), status)
    errors = []
    expected = {sid: (sorted(entry[2]), "启用") for sid, entry in ENABLED.items()}
    expected.update({sid: (sorted(entry[1]), "待启用") for sid, entry in PENDING.items()})
    for sid, (reqs, status) in expected.items():
        if sid not in rows:
            errors.append(f"{sid} missing from {path}")
            continue
        if rows[sid][0] != reqs:
            errors.append(f"{sid}: docs requirements {rows[sid][0]} != {reqs}")
        if rows[sid][1] != status:
            errors.append(f"{sid}: docs status {rows[sid][1]!r} != {status!r}")
    for sid in rows:
        if sid not in expected:
            errors.append(f"{sid} is in {path} but not in interop.py")
    for message in errors:
        print(message, file=sys.stderr)
    return not errors


def pending_results():
    return [{"id": sid, "result": "pending", "waits_for": entry[2]} for sid, entry in PENDING.items()]


def summarize(path):
    if not os.path.exists(path):
        print("No results (the run stopped before the scenarios).")
        return
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    print("| 场景 | 轮 | 结果 | 秒 |\n|---|---|---|---|")
    for row in data["results"]:
        print(f"| {row['id']} | {row['round']} | {row['result']} | {row['seconds']} |")
    failed = [row for row in data["results"] if row["result"] != "passed"]
    if failed:
        print("\n失败原因：")
        for row in failed:
            print(f"- {row['id']} 第 {row['round']} 轮：{row.get('error', '')}")
    print("\n待启用：")
    for row in data["pending"]:
        print(f"- {row['id']}：{row['waits_for']}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", help="the anixops-mesh program under test")
    parser.add_argument("--anixcore", help="anixcore, for the scenarios that read the managed API")
    parser.add_argument("--peer", help="the original implementation's node program")
    parser.add_argument("--only", default="")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--results")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--list", action="store_true")
    parser.add_argument("--check-docs")
    parser.add_argument("--summary")
    args = parser.parse_args()

    if args.list:
        for sid, entry in ENABLED.items():
            print(f"{sid}  启用    {'、'.join(entry[2])}  {entry[1]}")
        for sid, entry in PENDING.items():
            print(f"{sid}  待启用  {'、'.join(entry[1])}  {entry[0]}（原因：{entry[2]}）")
        return 0
    if args.check_docs:
        return 0 if check_docs(args.check_docs) else 1
    if args.summary:
        summarize(args.summary)
        return 0
    if not (args.binary and args.anixcore and args.peer):
        parser.error("--binary, --anixcore and --peer are required")
    for path in (args.binary, args.anixcore, args.peer):
        if not (os.path.isfile(path) and os.access(path, os.X_OK)):
            parser.error(f"{path} is not an executable file")
    if os.geteuid() != 0:
        parser.error("the testbed needs root (network namespaces)")
    if args.repeat < 1:
        parser.error("--repeat must be at least 1")

    selected = [sid.strip() for sid in args.only.split(",") if sid.strip()] or list(ENABLED)
    unknown = [sid for sid in selected if sid not in ENABLED]
    if unknown:
        parser.error(f"not enabled scenarios: {', '.join(unknown)}")

    results = []
    for round_number in range(1, args.repeat + 1):
        for sid in selected:
            print(f"::group::{sid} round {round_number}: {ENABLED[sid][1]}", flush=True)
            result = run_one(args.binary, sid, args.keep, args.anixcore, args.peer)
            result["round"] = round_number
            print(f"{sid} round {round_number}: {result['result']} ({result['seconds']} s)", flush=True)
            print("::endgroup::", flush=True)
            results.append(result)
    if args.results:
        with open(args.results, "w", encoding="utf-8") as handle:
            json.dump({"results": results, "pending": pending_results()}, handle,
                      ensure_ascii=False, indent=2)
    failed = [r for r in results if r["result"] != "passed"]
    for result in failed:
        print(f"FAILED {result['id']} round {result['round']}: {result['error']}", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
