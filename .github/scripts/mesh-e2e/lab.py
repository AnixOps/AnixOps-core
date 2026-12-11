"""Network-namespace testbed for the mesh end-to-end scenarios.

Every machine of a scenario is its own network namespace. Underlay
segments (stand-ins for the internet between sites) are Linux bridges in a
dedicated switch namespace; each machine joins a segment with a veth pair.
A LAN behind a gateway is a direct veth pair between the gateway and the
LAN host. Optional netem delay and loss sit on the machine side of a
segment link.

Nodes are real `anixops-mesh run` processes, one per namespace, started
from configurations written by the scenario. Nothing here imitates mesh
behaviour: the testbed only builds the wires, starts programs and observes
them from outside (ping, status lines on stdout, exit codes).

Must run as root (CI uses sudo). Only the standard library and the `ip`,
`ping`, `sysctl`, `unshare`, `flock`, `mount` and `openssl` programs are used.
"""

import base64
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time

UNDERLAY_PREFIX = 24
LISTEN_PORT = 11010


class LabError(Exception):
    """A scenario assertion or a testbed step failed."""


def run(args, check=True, capture=True, timeout=30):
    result = subprocess.run(
        args,
        check=False,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        text=True,
        timeout=timeout,
    )
    if check and result.returncode != 0:
        raise LabError(
            f"{' '.join(args)} exited {result.returncode}: {(result.stderr or '').strip()}"
        )
    return result


def wait_listening(process, ready_file, name, timeout=10):
    """Wait until `tcp_stream.py serve` has created `ready_file`, i.e. its socket
    is bound and listening. Raises LabError if the process exits or the wait
    runs out."""
    deadline = time.monotonic() + timeout
    while not os.path.exists(ready_file):
        code = process.poll()
        if code is not None:
            raise LabError(f"the stream server on {name} exited {code} before listening")
        if time.monotonic() >= deadline:
            raise LabError(f"the stream server on {name} did not listen within {timeout} s")
        time.sleep(0.05)


def x25519_keypair(workdir, name):
    """A static key pair as standard base64 (private, public)."""
    der = os.path.join(workdir, f"{name}.der")
    run(["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER", "-out", der])
    with open(der, "rb") as handle:
        private = handle.read()[-32:]
    # Binary DER on stdout, so not through run() (text mode).
    public = subprocess.run(
        ["openssl", "pkey", "-inform", "DER", "-in", der, "-pubout", "-outform", "DER"],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout[-32:]
    os.remove(der)
    if len(private) != 32 or len(public) != 32:
        raise LabError("openssl gave a key of the wrong length")
    return base64.b64encode(private).decode(), base64.b64encode(public).decode()


class Node:
    """One `anixops-mesh run` process inside a machine's namespace."""

    def __init__(self, lab, machine, name, config, interface, debug=False):
        self.lab = lab
        # Whether the node writes the hole punching steps to stderr
        # (`ANIXOPS_MESH_DEBUG=punch`, spec §20.3.1 item 7). Only the
        # scenarios about NAT traversal turn it on.
        self.debug = debug
        self.machine = machine
        self.name = name
        self.config = config
        self.interface = interface
        self.path = os.path.join(lab.workdir, f"{name}.json")
        self.stdout_path = os.path.join(lab.workdir, f"{name}.stdout")
        self.stderr_path = os.path.join(lab.workdir, f"{name}.stderr")
        self.process = None

    def start(self, readonly_sysctl=False):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(self.config, handle, indent=2)
        os.chmod(self.path, 0o600)
        stdout = open(self.stdout_path, "w", encoding="utf-8")
        stderr = open(self.stderr_path, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            self.machine.node_command(
                [self.lab.binary, "run", "--config", self.path, "--interface", self.interface],
                readonly_sysctl,
            ),
            stdout=stdout,
            stderr=stderr,
            start_new_session=True,
            env={**os.environ, "ANIXOPS_MESH_DEBUG": "punch"} if self.debug else None,
        )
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
        """Stops the process the hard way, as a crash or power loss would."""
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=5)

    def exit_code(self, timeout):
        """Waits for the process to end on its own and returns its exit code."""
        try:
            return self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as error:
            raise LabError(f"{self.name} still runs after {timeout} s") from error

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def statuses(self):
        """The JSON status lines written so far, oldest first."""
        lines = []
        with open(self.stdout_path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    lines.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
        return lines

    def last_status(self):
        for line in reversed(self.statuses()):
            if "peer_id" in line:
                return line
        return None

    def stderr_lines(self):
        """The non-empty stderr lines without the diagnostic ones
        (`mesh: debug: ...`), which only a node started with `debug` writes;
        every assertion about what a node says on stderr counts these."""
        with open(self.stderr_path, encoding="utf-8") as handle:
            return [line.rstrip("\n") for line in handle
                    if line.strip() and not line.startswith("mesh: debug:")]

    def stderr_lines_all(self):
        """Every non-empty stderr line, diagnostic lines included."""
        with open(self.stderr_path, encoding="utf-8", errors="replace") as handle:
            return [line.rstrip("\n") for line in handle if line.strip()]

    def stderr_json(self):
        """The last stderr line as JSON (the exit contract), or None."""
        lines = [line.strip() for line in self.stderr_lines()]
        if not lines:
            return None
        try:
            return json.loads(lines[-1])
        except json.JSONDecodeError:
            return None

    def warnings(self):
        """The warnings written to stderr so far, as {"warning", "detail"}."""
        found = []
        with open(self.stderr_path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(entry, dict) and "warning" in entry:
                    found.append(entry)
        return found

    def wait_status(self, predicate, timeout, what):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not self.alive():
                raise LabError(f"{self.name} exited {self.process.returncode} while waiting for {what}")
            status = self.last_status()
            if status is not None and predicate(status):
                return status
            time.sleep(0.5)
        raise LabError(f"{self.name}: no status with {what} within {timeout} s (last: {self.last_status()})")

    def logs(self):
        parts = []
        for path in (self.stdout_path, self.stderr_path):
            if os.path.exists(path):
                with open(path, encoding="utf-8") as handle:
                    parts.append(f"--- {os.path.basename(path)}\n{handle.read()}")
        return "\n".join(parts)


class ManagedNode:
    """An `anixcore` process driven through `PUT /v1/mesh`, as an Agent does.

    The management API listens on the namespace's own loopback. Nodes on
    different machines may reuse the default port; co-located nodes must not.

    `kernel_defaults=True` runs the node with the configuration an upgraded
    0.3.x node has, that is without any capability switch, so that it gets
    the kernel's release defaults (0.4.0 final: all five on). Without it the
    five switches are written as false first, the pre-0.4.0 setup, and only
    the named ones are turned on. Data-plane scenarios that prove the
    release configuration pass it.
    """

    PORT = 10085
    TOKEN = "mesh-e2e"

    def __init__(self, lab, machine, name, switches, kernel_defaults=False, *, port=PORT):
        self.lab = lab
        self.machine = machine
        self.name = name
        self.port = port
        self.state = os.path.join(lab.workdir, f"{name}-state")
        self.path = os.path.join(lab.workdir, f"{name}-anixcore.json")
        self.stdout_path = os.path.join(lab.workdir, f"{name}.stdout")
        self.stderr_path = os.path.join(lab.workdir, f"{name}.stderr")
        config = {"management": {"listen": f"127.0.0.1:{self.port}", "token": self.TOKEN},
                  "mesh_state_dir": self.state}
        if not kernel_defaults:
            # Kernel 0.4.0 ships these five on when omitted. Scenarios that
            # are not about the defaults keep the explicit pre-0.4.0 setup
            # (all off, then the named switches on); only managed_switches.py
            # passes kernel_defaults=True to see the shipped defaults.
            config.update(dict.fromkeys(("mesh_regions", "mesh_host_groups", "mesh_backbone",
                                         "mesh_external_bridge", "mesh_paths"), False))
        # A list enables named switches; a mapping can also explicitly opt out.
        config.update(switches if isinstance(switches, dict) else dict.fromkeys(switches, True))
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        os.chmod(self.path, 0o600)
        self.process = None

    def start(self, timeout=30):
        stdout = open(self.stdout_path, "w", encoding="utf-8")
        stderr = open(self.stderr_path, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            self.machine.node_command([self.lab.anixcore, "run", "-c", self.path]),
            stdout=stdout, stderr=stderr, start_new_session=True)
        stdout.close()
        stderr.close()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise LabError(f"{self.name}: anixcore exited {self.process.returncode}")
            if self.call("GET", "/v1/status")["status"] == 200:
                return self
            time.sleep(0.5)
        raise LabError(f"{self.name}: management API not up within {timeout} s")

    def call(self, method, path, body=None):
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mgmt.py")
        args = ["python3", "-I", script, method, path, self.TOKEN, str(self.port)]
        if body is not None:
            body_path = os.path.join(self.lab.workdir, f"{self.name}-body.json")
            with open(body_path, "w", encoding="utf-8") as handle:
                json.dump(body, handle)
            args.append(body_path)
        result = self.machine.exec(args, check=False, timeout=40)
        try:
            return json.loads(result.stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError):
            return {"status": 0, "body": result.stderr.strip()}

    def put_mesh(self, body):
        reply = self.call("PUT", "/v1/mesh", body)
        if reply["status"] != 200:
            raise LabError(f"{self.name}: PUT /v1/mesh answered {reply}")
        return reply["body"]

    def mesh(self):
        reply = self.call("GET", "/v1/mesh")
        if reply["status"] != 200:
            raise LabError(f"{self.name}: GET /v1/mesh answered {reply}")
        return reply["body"]

    def static_key(self, network):
        for entry in self.mesh().get("static_keys", []):
            if entry.get("network") == network:
                return entry["static_key"]
        raise LabError(f"{self.name}: no static key for network {network}")

    def wait_mesh(self, predicate, timeout, what):
        deadline = time.monotonic() + timeout
        status = None
        while time.monotonic() < deadline:
            status = self.mesh()
            if predicate(status):
                return status
            time.sleep(1)
        raise LabError(f"{self.name}: no GET /v1/mesh with {what} within {timeout} s (last: {status})")

    def stop(self):
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=5)

    def kill(self):
        """Stops the process the hard way, as a crash or power loss would."""
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=5)

    def logs(self):
        parts = []
        for path in (self.stdout_path, self.stderr_path):
            if os.path.exists(path):
                with open(path, encoding="utf-8") as handle:
                    parts.append(f"--- {os.path.basename(path)}\n{handle.read()}")
        return "\n".join(parts)


class Machine:
    """A network namespace standing for one host."""

    def __init__(self, lab, name, pid=None):
        self.lab = lab
        self.name = name
        self.ns = f"{lab.prefix}-{name}"
        self.addresses = {}
        self.links = 0
        # Lock holders started by hold_host_lock and not yet released; the
        # lab kills them at teardown.
        self.lock_holders = []
        self.run_dir = os.path.join(lab.workdir, f"run-{name}")
        os.mkdir(self.run_dir, 0o755)
        # mkdir honours the umask, so set the mode again.
        os.chmod(self.run_dir, 0o755)
        if pid is None:
            run(["ip", "netns", "add", self.ns])
        else:
            # The namespace of a process that already runs (the OpenWrt
            # container of P11): a name for it, so the machine is wired and
            # observed like any other.
            run(["ip", "netns", "attach", self.ns, str(pid)])
        self.exec(["ip", "link", "set", "lo", "up"])

    def exec(self, args, check=True, timeout=30):
        return run(["ip", "netns", "exec", self.ns, *args], check=check, timeout=timeout)

    def node_command(self, args, readonly_sysctl=False):
        """The command that runs `args` as this machine's node process.

        It runs in the machine's network namespace and in a private mount
        namespace with the machine's own directory bind-mounted on /run. A
        real host has its own /run, so each machine gets its own host lock
        and bridge mark, as separate hosts would; without this every
        namespace would share the lab host's /run and contend for one lock.
        With `readonly_sysctl` /proc/sys is also remounted read-only, so a
        scenario can make switching `net.ipv4.ip_forward` on fail.
        """
        if readonly_sysctl:
            script = ('mount --bind "$1" /run && mount --bind /proc/sys /proc/sys '
                      '&& mount -o remount,bind,ro /proc/sys && shift && exec "$@"')
        else:
            script = 'mount --bind "$1" /run && shift && exec "$@"'
        return ["ip", "netns", "exec", self.ns, "unshare", "--mount", "--propagation", "private",
                "sh", "-c", script, "sh", self.run_dir, *args]

    def hold_host_lock(self, mark=False):
        """Holds this machine's host lock from outside, as another process of
        the host would, and returns the holder. With `mark`, the holder also
        keeps the active mark (`bridge-active`) while it holds the lock, as a
        running subnet router does (recheck of #559, N-1).

        The holder runs on the lab host, not in the namespace: the lock file
        is the one the node sees as /run/anixops-mesh-host/host.lock. Returns once
        the lock is seen held.
        """
        # The host directory is private to the node's user (root in the lab):
        # the node refuses one that others can write, and creates it itself
        # only when it is missing.
        host_dir = os.path.join(self.run_dir, "anixops-mesh-host")
        os.makedirs(host_dir, mode=0o700, exist_ok=True)
        os.chmod(host_dir, 0o700)
        path = os.path.join(host_dir, "host.lock")
        # The holder waits for the lock (-w) instead of giving up at once
        # (-n): the probe below briefly takes the same lock with -n, and a
        # non-blocking holder that tried during that instant exited 1
        # ("the lock holder exited 1") although nobody else held the lock.
        # A real holder elsewhere still makes it exit 1 after the wait, which
        # the loop reports.
        holder = subprocess.Popen(["flock", "-w", "5", path, "sleep", "3600"], start_new_session=True)
        self.lock_holders.append(holder)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if holder.poll() is not None:
                raise LabError(f"{self.name}: the lock holder exited {holder.returncode}")
            # A second non-blocking flock fails only while the holder has it.
            if subprocess.run(["flock", "-n", path, "true"]).returncode != 0:
                holder.mark_path = None
                if mark:
                    holder.mark_path = os.path.join(host_dir, "bridge-active")
                    with open(holder.mark_path, "w", encoding="utf-8"):
                        pass
                    os.chmod(holder.mark_path, 0o600)
                return holder
            time.sleep(0.1)
        raise LabError(f"{self.name}: the host lock is not held within 5 s")

    def release_host_lock(self, holder):
        os.killpg(holder.pid, signal.SIGTERM)
        holder.wait(timeout=5)
        # The mark goes with the lock, as the holder's own exit would.
        mark_path = getattr(holder, "mark_path", None)
        if mark_path and os.path.exists(mark_path):
            os.remove(mark_path)
        if holder in self.lock_holders:
            self.lock_holders.remove(holder)

    def nft_tables(self):
        """The nftables tables of this machine, as (family, name) pairs."""
        listing = json.loads(self.exec(["nft", "-j", "list", "tables"]).stdout or "{}")
        return [(item["table"]["family"], item["table"]["name"])
                for item in listing.get("nftables", []) if "table" in item]

    def run_node_tool(self, args, timeout=30):
        """Runs `args` as a one-shot node command in this machine, as
        node_command does for `run`, and raises LabError with the standard
        error if it exits non-zero."""
        result = subprocess.run(self.node_command(args), capture_output=True, text=True,
                                timeout=timeout, check=False)
        if result.returncode != 0:
            raise LabError(f"{self.name}: {' '.join(args)} exited {result.returncode}: "
                           f"{result.stderr.strip()}")
        return result

    def read_sysctl(self, key):
        return self.exec(["sysctl", "-n", key]).stdout.strip()

    def sysctl(self, key, value):
        self.exec(["sysctl", "-q", "-w", f"{key}={value}"])

    def next_link(self):
        self.links += 1
        return f"e{self.links}"

    def ping(self, address, count=1, wait=1):
        result = self.exec(
            ["ping", *(["-6"] if ":" in address else []),
             "-n", "-q", "-c", str(count), "-W", str(wait), address],
            check=False,
            timeout=count * wait + 10,
        )
        return result.returncode == 0

    def flood(self, address, count=20, size=1000):
        """Sends `count` pings of `size` bytes quickly; returns answers received."""
        return self.flood_detail(address, count, size)["answers"]

    def flood_detail(self, address, count=20, size=1000):
        """Same flood as `flood`, without -q so every packet shows: -D adds
        timestamps, -O reports requests still unanswered. Returns {"answers",
        "lost_seqs" (icmp_seq never answered), "rtts_ms", "late" (seqs
        answered after more than 1 s), "outstanding" (seqs ping reported as
        unanswered when the next request went out)}."""
        result = self.exec(
            ["ping", *(["-6"] if ":" in address else []),
             "-n", "-D", "-O", "-c", str(count), "-s", str(size), "-i", "0.05", "-W", "1", address],
            check=False,
            timeout=count + 15,
        )
        answered, rtts, late, outstanding = set(), [], [], []
        received = None
        for line in result.stdout.splitlines():
            seq = re.search(r"icmp_seq=(\d+)", line)
            if "no answer yet" in line and seq:
                outstanding.append(int(seq.group(1)))
            elif seq and " from " in line:
                answered.add(int(seq.group(1)))
                rtt = re.search(r"time=([\d.]+)", line)
                if rtt:
                    rtts.append(float(rtt.group(1)))
                    if float(rtt.group(1)) > 1000:
                        late.append(int(seq.group(1)))
            elif "received" in line:
                try:
                    received = int(line.split(",")[1].split()[0])
                except (IndexError, ValueError):
                    pass
        return {
            "answers": received if received is not None else len(answered),
            "lost_seqs": [n for n in range(1, count + 1) if n not in answered],
            "rtts_ms": rtts,
            "late": late,
            "outstanding": outstanding,
        }

    def net_counters(self):
        """Kernel counters of this namespace: {"nstat": {name: value} from
        `nstat -az` ({} with "note" when nstat is missing or fails), "links":
        {interface: {rx_bytes, tx_bytes, rx_dropped, tx_dropped, rx_errors,
        tx_errors}} from `ip -s -j link`}."""
        counters, note = {}, None
        try:
            result = self.exec(["nstat", "-az"], check=False)
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    fields = line.split()
                    if len(fields) >= 2 and not line.startswith("#"):
                        try:
                            counters[fields[0]] = int(fields[1])
                        except ValueError:
                            pass
            else:
                note = f"nstat exited {result.returncode}: {result.stderr.strip()}"
        except (OSError, LabError) as error:
            note = f"nstat unavailable: {error}"
        links = {}
        try:
            for entry in json.loads(self.exec(["ip", "-s", "-j", "link"]).stdout):
                stats = entry.get("stats64") or entry.get("stats") or {}
                rx, tx = stats.get("rx", {}), stats.get("tx", {})
                links[entry["ifname"]] = {
                    "rx_bytes": rx.get("bytes", 0), "tx_bytes": tx.get("bytes", 0),
                    "rx_dropped": rx.get("dropped", 0), "tx_dropped": tx.get("dropped", 0),
                    "rx_errors": rx.get("errors", 0), "tx_errors": tx.get("errors", 0),
                }
        except (OSError, LabError, ValueError, KeyError) as error:
            note = (note + "; " if note else "") + f"ip -s -j link failed: {error}"
        out = {"nstat": counters, "links": links}
        if note:
            out["note"] = note
        return out

    def neigh(self):
        """`ip -s neigh` text of this namespace."""
        return self.exec(["ip", "-s", "neigh"], check=False).stdout

    def dns(self, server, name, qtype="A", tcp=False):
        """One DNS query from this machine: {"rcode", "answers"} or {"error"}."""
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dnsq.py")
        args = ["python3", "-I", script, server, name, qtype] + (["--tcp"] if tcp else [])
        result = self.exec(args, check=False, timeout=15)
        try:
            return json.loads(result.stdout.strip().splitlines()[-1])
        except (IndexError, json.JSONDecodeError):
            return {"error": result.stderr.strip()}

    def reach(self, address, timeout=30):
        """Pings until one answer comes back; fails after `timeout` seconds."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.ping(address):
                return
            time.sleep(0.5)
        raise LabError(f"{self.name} cannot reach {address} within {timeout} s")

    def unreachable(self, address, window=10):
        """No answer from `address` during the whole window."""
        deadline = time.monotonic() + window
        while time.monotonic() < deadline:
            if self.ping(address):
                raise LabError(f"{self.name} reached {address}, which must stay unreachable")
            time.sleep(0.5)

    def link_bytes(self, link):
        """(rx, tx) byte counters of one of this machine's links."""
        out = self.exec(["cat", f"/sys/class/net/{link}/statistics/rx_bytes",
                         f"/sys/class/net/{link}/statistics/tx_bytes"]).stdout.split()
        return int(out[0]), int(out[1])


class Lab:
    """Builds and tears down one scenario's machines, segments and nodes."""

    def __init__(self, binary, keep=False, anixcore=None, openwrt=None):
        self.binary = os.path.abspath(binary)
        self.anixcore = os.path.abspath(anixcore) if anixcore else None
        # {"image": local image tag, "packages": directory of the OpenWrt
        # packages} for P11, or None.
        self.openwrt = openwrt
        # Callables taking `failed`, run at teardown before the namespaces
        # go (stop helper processes and containers, print their logs).
        self.closers = []
        self.keep = keep
        # Namespace names are short and unique per run.
        self.prefix = f"me{os.getpid() % 100000}"
        self.workdir = tempfile.mkdtemp(prefix="mesh-e2e-")
        self.machines = {}
        self.nodes = []
        self.switch = Machine(self, "sw")
        self.segments = {}
        self.veths = 0
        self.keys = {}

    # -- wires -------------------------------------------------------------

    def _veth(self):
        self.veths += 1
        return f"{self.prefix}v{self.veths}a", f"{self.prefix}v{self.veths}b"

    def machine(self, name):
        machine = Machine(self, name)
        self.machines[name] = machine
        return machine

    def adopt(self, name, pid):
        """A machine that is the network namespace of the running process `pid`."""
        machine = Machine(self, name, pid)
        self.machines[name] = machine
        return machine

    def segment(self, name, cidr_base):
        """An underlay segment: `cidr_base` is the first three octets, e.g. 198.18.1."""
        bridge = f"br{len(self.segments)}"
        self.switch.exec(["ip", "link", "add", bridge, "type", "bridge"])
        self.switch.exec(["ip", "link", "set", bridge, "up"])
        self.segments[name] = {"bridge": bridge, "base": cidr_base}

    def attach(self, machine, segment, host, delay_ms=None, loss=None):
        """Puts `machine` on `segment` with address base.host; returns (link, address)."""
        seg = self.segments[segment]
        outer, inner = self._veth()
        run(["ip", "link", "add", outer, "type", "veth", "peer", "name", inner])
        run(["ip", "link", "set", outer, "netns", self.switch.ns])
        run(["ip", "link", "set", inner, "netns", machine.ns])
        link = machine.next_link()
        machine.exec(["ip", "link", "set", inner, "name", link])
        address = f"{seg['base']}.{host}"
        machine.exec(["ip", "addr", "add", f"{address}/{UNDERLAY_PREFIX}", "dev", link])
        machine.exec(["ip", "link", "set", link, "up"])
        self.switch.exec(["ip", "link", "set", outer, "master", seg["bridge"]])
        self.switch.exec(["ip", "link", "set", outer, "up"])
        if delay_ms is not None or loss is not None:
            netem = ["tc", "qdisc", "add", "dev", link, "root", "netem"]
            if delay_ms is not None:
                netem += ["delay", f"{delay_ms}ms"]
            if loss is not None:
                netem += ["loss", f"{loss}%"]
            machine.exec(netem)
        machine.addresses[segment] = address
        return link, address

    def lan(self, gateway, host, cidr_base):
        """A LAN cidr_base.0/24 behind `gateway` (.1) with `host` (.10) on it.

        The host's default route points at the gateway, as a LAN device's
        would. Returns the host's address.
        """
        outer, inner = self._veth()
        run(["ip", "link", "add", outer, "type", "veth", "peer", "name", inner])
        run(["ip", "link", "set", outer, "netns", gateway.ns])
        run(["ip", "link", "set", inner, "netns", host.ns])
        glink, hlink = gateway.next_link(), host.next_link()
        gateway.exec(["ip", "link", "set", outer, "name", glink])
        host.exec(["ip", "link", "set", inner, "name", hlink])
        gateway.exec(["ip", "addr", "add", f"{cidr_base}.1/24", "dev", glink])
        host.exec(["ip", "addr", "add", f"{cidr_base}.10/24", "dev", hlink])
        gateway.exec(["ip", "link", "set", glink, "up"])
        host.exec(["ip", "link", "set", hlink, "up"])
        host.exec(["ip", "route", "add", "default", "via", f"{cidr_base}.1"])
        return f"{cidr_base}.10"

    def link(self, first, second, first_cidr, second_cidr, first_name=None,
             first_cidr6=None, second_cidr6=None):
        """A direct veth between two machines; returns (first_link, second_link).

        `first_name` names the link on the first machine (e.g. an external
        interface a configuration refers to). The optional IPv6 addresses are
        added without duplicate address detection, so they work at once."""
        outer, inner = self._veth()
        run(["ip", "link", "add", outer, "type", "veth", "peer", "name", inner])
        run(["ip", "link", "set", outer, "netns", first.ns])
        run(["ip", "link", "set", inner, "netns", second.ns])
        flink, slink = first_name or first.next_link(), second.next_link()
        first.exec(["ip", "link", "set", outer, "name", flink])
        second.exec(["ip", "link", "set", inner, "name", slink])
        first.exec(["ip", "addr", "add", first_cidr, "dev", flink])
        second.exec(["ip", "addr", "add", second_cidr, "dev", slink])
        if first_cidr6 is not None:
            first.exec(["ip", "-6", "addr", "add", first_cidr6, "dev", flink, "nodad"])
        if second_cidr6 is not None:
            second.exec(["ip", "-6", "addr", "add", second_cidr6, "dev", slink, "nodad"])
        first.exec(["ip", "link", "set", flink, "up"])
        second.exec(["ip", "link", "set", slink, "up"])
        return flink, slink

    def set_link(self, machine, link, up):
        machine.exec(["ip", "link", "set", link, "up" if up else "down"])

    # -- nodes -------------------------------------------------------------

    def key(self, name):
        if name not in self.keys:
            self.keys[name] = x25519_keypair(self.workdir, name)
        return self.keys[name]

    def managed(self, machine, name, switches=(), *, kernel_defaults=False, port=ManagedNode.PORT):
        if not self.anixcore:
            raise LabError("this scenario needs --anixcore")
        node = ManagedNode(self, machine, name, switches, kernel_defaults, port=port)
        self.nodes.append(node)
        return node

    def node(self, machine, name, config, interface="anixmesh0", debug=False):
        node = Node(self, machine, name, config, interface, debug)
        self.nodes.append(node)
        return node

    # -- teardown ----------------------------------------------------------

    def close(self, failed):
        for node in self.nodes:
            node.stop()
        for machine in list(self.machines.values()) + [self.switch]:
            for holder in machine.lock_holders:
                if holder.poll() is None:
                    os.killpg(holder.pid, signal.SIGKILL)
                    holder.wait(timeout=5)
            machine.lock_holders.clear()
        if failed:
            for node in self.nodes:
                print(f"=== {node.name} ({node.machine.name})")
                print(node.logs())
        for closer in reversed(self.closers):
            try:
                closer(failed)
            except Exception as error:  # noqa: BLE001 - teardown must go on
                print(f"teardown step failed: {error}")
        for machine in list(self.machines.values()) + [self.switch]:
            run(["ip", "netns", "del", machine.ns], check=False)
        if self.keep:
            print(f"kept {self.workdir}")
        else:
            shutil.rmtree(self.workdir, ignore_errors=True)


def mesh_config(lab, name, network, address, *, kind="managed", secure=None, cipher=None,
                members=None, listen=True, role="full", peers=(), relay=None,
                advertise=(), accept=None, secret=None, hostname=None,
                node_extra=None, top=None, address_v6=None):
    """A node configuration in the format of docs/architecture/mesh-module.md.

    `members` names the nodes whose static keys go into `native_keys`
    (managed networks); the node's own key is always set as `private_key`.
    `peers` is a list of (address, transport) pairs. `node_extra` adds
    fields to `node`; `top` adds top-level sections (host_groups, dns,
    routing).
    """
    private, _ = lab.key(name)
    net = {"name": network, "secret": secret or f"{network}-secret", "kind": kind}
    if secure is not None:
        net["secure_mode"] = secure
    if cipher is not None:
        net["cipher"] = cipher
    if members is not None:
        net["native_keys"] = [lab.key(member)[1] for member in members]
    node = {"address": address, "role": role, "hostname": hostname or name}
    if kind == "managed" or secure:
        node["private_key"] = private
    if address_v6 is not None:
        node["address_v6"] = address_v6
    if listen and role == "full":
        node["listen"] = [{"transport": "tcp", "port": LISTEN_PORT},
                          {"transport": "udp", "port": LISTEN_PORT}]
    if relay is not None:
        node["relay"] = relay
    config = {
        "config_version": 1,
        "network": net,
        "node": node,
        "peers": [{"server": server, "port": LISTEN_PORT, "transport": transport}
                  for server, transport in peers],
    }
    subnets = {}
    if advertise:
        subnets["advertise"] = list(advertise)
    if accept is not None:
        subnets["accept"] = list(accept)
    if subnets:
        config["subnets"] = subnets
    if node_extra:
        config["node"].update(node_extra)
    if top:
        config.update(top)
    return config
