"""P11: an OpenWrt device installs the package, joins the mesh and advertises its LAN.

The router is the official OpenWrt 25.12 x86_64 root file system container
(the image pinned by digest in .github/workflows/openwrt.yml), not a whole
machine: it shares the host kernel, has no netifd and never boots (procd runs
as a service manager beside ubusd, which is what procd does when it is not
PID 1). Everything the package does is real: the CI-built apk is installed
with the device's own apk, and the UCI defaults, service user, firewall zone
and rules, the procd service of /etc/init.d/anixops-mesh and the program
enrolled at a local panel (apps/mesh-node/openwrt/tests/test-panel.py, the one
of the installation test) are the shipped ones. The container's network
namespace is wired into the lab like any machine: a veth to the underlay and a
veth to a LAN host. The testbed observes from outside, as in E06.

One thing is not loaded: fw4's ruleset (see openwrt-deps.sh). The rules the
package writes are checked as UCI and as fw4 renders them.
"""

import json
import os
import signal
import subprocess
import time

from lab import LISTEN_PORT, LabError, mesh_config, run

# The panel names a region network mesh-<id> (the device refuses any other
# name); the remote node joins it under the same name.
REGION = "eu"
NETWORK = f"mesh-{REGION}"
WAN1 = "198.18.1"
LAN = "192.168.10"
VA, VB = "10.144.1.1", "10.144.1.2"
STATE = "/etc/anixops-mesh"
PANEL_PORT = 8443
PANEL_URL = f"https://127.0.0.1:{PANEL_PORT}"
CREDENTIAL = "mse_real-test"  # the one credential test-panel.py accepts
REACH = 45
CONVERGE = 30
# The device reads its configuration once a minute.
UP = 240

HERE = os.path.dirname(os.path.abspath(__file__))
PANEL_SCRIPT = os.path.join(HERE, "..", "..", "..", "apps", "mesh-node", "openwrt", "tests", "test-panel.py")

ENVIRONMENT = "官方 OpenWrt 25.12 x86_64 rootfs 容器（共用宿主内核，非整机模拟；无 netifd，procd 以服务管理器方式运行）"


def wait_until(predicate, timeout, what, interval=1):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(interval)
    raise LabError(f"P11: {what} not within {timeout} s")


class Router:
    """The OpenWrt root file system container."""

    def __init__(self, lab):
        self.lab = lab
        self.name = f"anixops-p11-{os.getpid()}"
        self.started = False
        self.pid = None
        lab.closers.append(self.close)

    def docker(self, *args, check=True, timeout=120):
        return run(["docker", *args], check=check, timeout=timeout)

    def sh(self, script, check=True, timeout=120):
        result = run(["docker", "exec", self.name, "/bin/sh", "-c", script], check=False, timeout=timeout)
        if check and result.returncode != 0:
            raise LabError(f"router: `{script}` exited {result.returncode}\n"
                           f"{result.stdout.strip()}\n{result.stderr.strip()}")
        return result

    def expect(self, script, what):
        if self.sh(script, check=False).returncode != 0:
            raise LabError(f"router: {what} (`{script}`)")

    def start(self):
        image = self.lab.openwrt["image"]
        packages = os.path.abspath(self.lab.openwrt["packages"])
        # Own network namespace on docker's bridge: the package install may
        # use the release feed; the bridge is disconnected before the lab
        # wires the namespace.
        self.docker("run", "-d", "--name", self.name, "--cap-add", "NET_ADMIN",
                    # A router has no AppArmor: docker's default profile
                    # denies writes under /proc/sys (but kernel/), so the
                    # program could not switch net.ipv4.ip_forward.
                    "--device", "/dev/net/tun", "--security-opt", "systempaths=unconfined",
                    "--security-opt", "apparmor=unconfined",
                    "-v", f"{packages}:/pkgs:ro", image, "tail", "-f", "/dev/null")
        self.started = True
        self.pid = int(self.docker("inspect", "-f", "{{.State.Pid}}", self.name).stdout.strip())

    def boot(self):
        """ubusd, logd (for logread) and procd, which is not PID 1 here and so
        only serves the service API, as on a device."""
        self.sh("mkdir -p /var/run/ubus /var/lock")
        self.docker("exec", "-d", self.name, "/bin/sh", "-c", "exec ubusd > /tmp/ubusd.log 2>&1")
        wait_until(lambda: self.sh("[ -S /var/run/ubus/ubus.sock ]", check=False).returncode == 0,
                   30, "ubusd's socket")
        self.docker("exec", "-d", self.name, "/bin/sh", "-c", "exec logd > /tmp/logd.log 2>&1")
        self.docker("exec", "-d", self.name, "/bin/sh", "-c", "exec procd -S > /tmp/procd.log 2>&1")
        wait_until(lambda: self.sh("ubus -t 2 list service", check=False).returncode == 0,
                   30, "procd's service object")

    def device_status(self):
        result = self.sh(f"anixops-mesh device-status --state-dir {STATE}", check=False, timeout=30)
        if result.returncode != 0:
            return None
        try:
            return json.loads(result.stdout)
        except ValueError:
            return None

    def service_instances(self):
        result = self.sh("ubus call service list '{\"name\":\"anixops-mesh\"}'", check=False)
        try:
            return json.loads(result.stdout)["anixops-mesh"]["instances"]
        except (ValueError, KeyError, TypeError):
            return {}

    def program_pid(self):
        script = (r'''for p in /proc/[0-9]*; do c="$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)"; '''
                  r'''case "$c" in "/usr/bin/anixops-mesh device "*) echo "${p#/proc/}"; exit 0;; esac; done; exit 1''')
        result = self.sh(script, check=False)
        return result.stdout.strip() if result.returncode == 0 else None

    def process_fields(self, pid):
        fields = {}
        for line in self.sh(f"cat /proc/{pid}/status").stdout.splitlines():
            key, _, value = line.partition(":")
            fields[key] = value.split()
        return fields

    def close(self, failed):
        if not self.started:
            return
        if failed:
            print("=== router container")
            for script in ("cat /tmp/procd.log", "logread | tail -n 100", "ubus call service list",
                           "ip addr", "ls -la /etc/anixops-mesh /var/run/anixops-mesh-host",
                           "cat /etc/config/anixops-mesh", "uci show firewall | grep anixmesh",
                           "cat /tmp/ubusd.log",
                           # Why a sync failed: the init script's own run has
                           # no stderr to read. Last, since it writes again.
                           "/etc/init.d/firewall enabled; echo \"firewall enabled: $?\"; ls -l /etc/rc.d",
                           "ucode /usr/share/anixops-mesh/firewall.uc sync; echo \"sync exit: $?\""):
                result = self.sh(script, check=False, timeout=30)
                print(f"--- {script}\n{result.stdout}{result.stderr}")
        self.docker("rm", "-f", self.name, check=False)


class Panel:
    """test-panel.py, bound to the router namespace's own loopback."""

    def __init__(self, lab, machine):
        self.lab = lab
        self.machine = machine
        self.dir = lab.workdir
        self.log = os.path.join(self.dir, "panel-requests.log")
        self.networks_file = os.path.join(self.dir, "panel-networks.json")
        self.out = os.path.join(self.dir, "panel.out")
        self.ca = os.path.join(self.dir, "panel-ca.pem")
        self.process = None
        lab.closers.append(self.close)

    def certificates(self):
        d = self.dir
        run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
             "-nodes", "-keyout", f"{d}/ca.key", "-out", self.ca, "-days", "2",
             "-subj", "/CN=test panel authority",
             "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign"])
        run(["openssl", "req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-keyout", f"{d}/server.key", "-out", f"{d}/server.csr", "-subj", "/CN=127.0.0.1"])
        with open(f"{d}/server.ext", "w", encoding="utf-8") as handle:
            handle.write("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n"
                         "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
        run(["openssl", "x509", "-req", "-in", f"{d}/server.csr", "-CA", self.ca, "-CAkey", f"{d}/ca.key",
             "-CAcreateserial", "-out", f"{d}/server.pem", "-days", "2", "-extfile", f"{d}/server.ext"])

    def start(self):
        self.certificates()
        open(self.log, "w", encoding="utf-8").close()
        out = open(self.out, "w", encoding="utf-8")
        self.process = subprocess.Popen(
            ["ip", "netns", "exec", self.machine.ns, "python3", "-I", os.path.abspath(PANEL_SCRIPT),
             "--port", str(PANEL_PORT), "--cert", f"{self.dir}/server.pem", "--key", f"{self.dir}/server.key",
             "--log", self.log, "--networks", self.networks_file],
            stdout=out, stderr=subprocess.STDOUT, start_new_session=True)
        out.close()

        def up():
            if self.process.poll() is not None:
                raise LabError(f"the test panel exited {self.process.returncode}")
            return self.machine.exec(["curl", "--noproxy", "*", "-s", "-o", "/dev/null", "--cacert", self.ca,
                                      f"{PANEL_URL}/"], check=False).returncode == 0

        wait_until(up, 20, "the test panel")

    def write_networks(self, networks):
        temp = self.networks_file + ".tmp"
        with open(temp, "w", encoding="utf-8") as handle:
            json.dump(networks, handle)
        os.replace(temp, self.networks_file)

    def requests(self):
        found = []
        with open(self.log, encoding="utf-8") as handle:
            for line in handle:
                try:
                    found.append(json.loads(line))
                except ValueError:
                    pass
        return found

    def saw(self, path, status):
        return any(r.get("path", "").split("?")[0] == path and r.get("status") == status
                   for r in self.requests())

    def close(self, failed):
        if failed and os.path.exists(self.log):
            with open(self.log, encoding="utf-8") as handle:
                print(f"=== test panel requests\n{handle.read()}")
            with open(self.out, encoding="utf-8") as handle:
                print(f"=== test panel output\n{handle.read()}")
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)


def panel_network(keys):
    """The network as the panel sends it (docs/deploy/mesh-device.md): a full
    node that advertises the LAN."""
    network = {
        "id": REGION, "name": NETWORK, "kind": "managed", "secret": f"{NETWORK}-secret",
        "secure_mode": True, "cipher": "aes-gcm", "address": f"{VA}/24", "role": "full",
        "listen": [{"transport": "tcp", "port": LISTEN_PORT}, {"transport": "udp", "port": LISTEN_PORT}],
        "peers": [], "subnets": {"accept": [], "advertise": [f"{LAN}.0/24"]},
        "routing": {"policy": "latency", "paths": []},
    }
    if keys:
        network["native_keys"] = keys
    return [network]


def mesh_links(g):
    out = g.exec(["ip", "-o", "link", "show"]).stdout
    return [line.split(":")[1].strip().split("@")[0] for line in out.splitlines()
            if line.split(":")[1].strip().startswith("anixmesh-")]


def router_tables(g):
    return [name for _, name in g.nft_tables() if name.startswith("anixops_router_")]


def check_installed(router):
    router.expect("apk info -e anixops-mesh && apk info -e luci-app-anixops-mesh", "packages not installed")
    router.expect("[ -x /usr/bin/anixops-mesh ] && [ -x /etc/init.d/anixops-mesh ] "
                  "&& [ -x /usr/libexec/anixops-mesh/service ] && [ -x /usr/libexec/anixops-mesh/firewall ]",
                  "installed files missing")
    router.expect("/usr/bin/anixops-mesh capabilities | grep -q '\"commands\"'", "the program does not run")
    router.expect("[ \"$(grep -c '^anixops-mesh:' /etc/passwd)\" = 1 ] && id anixops-mesh > /dev/null",
                  "service user anixops-mesh missing")
    router.expect("[ \"$(uci -q get anixops-mesh.main.enabled)\" = 0 ]", "the service must be off after installation")
    router.expect("[ \"$(uci -q get firewall.anixmesh)\" = zone ]", "mesh zone must exist from installation on")
    router.expect("ls /etc/rc.d/S95anixops-mesh > /dev/null 2>&1", "init script not enabled")
    router.expect("[ \"$(ls -lnd /etc/anixops-mesh | awk '{ print $3 \":\" $4 }')\" = "
                  "\"$(id -u anixops-mesh):$(id -g anixops-mesh)\" ]", "state directory not the service user's")
    router.expect("ls -ld /etc/anixops-mesh | cut -c1-10 | grep -qx 'drwx------'", "state directory not 0700")


def check_firewall(router):
    zone = "firewall.anixmesh"
    for expression, what in (
        (f"[ \"$(uci -q get {zone})\" = zone ]", "mesh zone"),
        (f"[ \"$(uci -q get {zone}.device)\" = 'anixmesh-+' ]", "zone covers every mesh interface"),
        (f"[ \"$(uci -q get {zone}.input)\" = REJECT ]", "mesh members must not reach the router"),
        (f"[ \"$(uci -q get {zone}.forward)\" = REJECT ]", "mesh zone forward"),
        ("[ \"$(uci -q get firewall.anixmesh_ping.icmp_type)\" = echo-request ]", "ping rule"),
        ("[ \"$(uci -q get firewall.anixmesh_wan_tcp_11010.src)\" = wan ]", "listening port open from wan only"),
        ("[ \"$(uci -q get firewall.anixmesh_wan_udp_11010.src)\" = wan ]", "udp listening port"),
        ("[ \"$(uci -q get firewall.anixmesh_in_192_168_10_0_24.dest)\" = lan ]", "mesh to lan only"),
        ("[ \"$(uci -q get firewall.anixmesh_in_192_168_10_0_24.dest_ip)\" = 192.168.10.0/24 ]",
         "mesh to the advertised subnet only"),
        ("[ \"$(uci -q get firewall.anixmesh_out_192_168_10_0_24.src)\" = lan ]", "lan back to mesh"),
        ("[ \"$(uci -q get firewall.anixmesh_out_192_168_10_0_24.src_ip)\" = 192.168.10.0/24 ]",
         "from the advertised subnet only"),
        ("[ \"$(uci show firewall | grep -c '^firewall\\.anixmesh_[a-z0-9_]*=rule$')\" = 5 ]",
         "exactly the full node's five rules"),
    ):
        router.expect(expression, what)
    router.expect("fw4 print > /tmp/fw4.nft 2> /tmp/fw4.err", "fw4 cannot render the rules")
    for expression, what in (
        ("grep -q 'iifname \"anixmesh-\\*\"' /tmp/fw4.nft", "fw4: mesh interfaces not in the zone"),
        ("grep 'AnixOps-Mesh-tcp-11010' /tmp/fw4.nft | grep -q 'tcp dport 11010'", "fw4: listening port rule"),
        ("grep 'AnixOps-Mesh-to-192.168.10.0/24' /tmp/fw4.nft | grep -q 'ip daddr 192.168.10.0/24'",
         "fw4: forward to the advertised subnet"),
        ("sed -n '/chain input_anixmesh/,/}/p' /tmp/fw4.nft | grep -q 'jump reject_from_anixmesh'",
         "fw4: mesh input not rejected"),
    ):
        router.expect(expression, what)


def check_service_identity(router):
    """The program runs as the service user with CAP_NET_ADMIN alone."""
    uid = router.sh("id -u anixops-mesh").stdout.strip()
    gid = router.sh("id -g anixops-mesh").stdout.strip()

    def switched():
        pid = router.program_pid()
        if pid and router.process_fields(pid).get("NoNewPrivs") == ["1"]:
            return pid
        return None

    pid = wait_until(switched, 60, "the program switched to the service user")
    fields = router.process_fields(pid)
    if fields["Uid"] != [uid] * 4 or fields["Gid"] != [gid] * 4:
        raise LabError(f"the program runs as Uid {fields['Uid']} Gid {fields['Gid']}, not {uid}:{gid}")
    if fields.get("Groups"):
        raise LabError(f"supplementary groups {fields['Groups']}")
    for name in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
        if fields[name] != ["0000000000001000"]:
            raise LabError(f"{name} is {fields[name]}, want only CAP_NET_ADMIN")
    router.expect("[ \"$(ls -lnd /etc/anixops-mesh | awk '{ print $3 \":\" $4 }')\" = "
                  f"\"{uid}:{gid}\" ]", "state directory must stay the service user's")


def p11_openwrt(lab):
    if not lab.openwrt:
        raise LabError("P11 needs --openwrt-image and --openwrt-packages")
    print(f"P11 environment: {ENVIRONMENT}", flush=True)
    router = Router(lab)
    router.start()
    router.boot()
    # The package, as the documentation says: a local file with the device's
    # own package manager (local packages are not signed by OpenWrt's key).
    router.sh("apk add --allow-untrusted /pkgs/anixops-mesh_*_x86_64.apk /pkgs/luci-app-anixops-mesh_*_all.apk",
              timeout=300)
    check_installed(router)
    router.docker("network", "disconnect", "bridge", router.name)

    g = lab.adopt("g", router.pid)
    h, b = lab.machine("h"), lab.machine("b")
    lab.segment("wan1", WAN1)
    _, wg = lab.attach(g, "wan1", 1)
    lab.attach(b, "wan1", 2)
    host = lab.lan(g, h, LAN)
    # As in E06: the LAN host has no way back to the mesh but the router's
    # source address translation, and forwarding starts off.
    h.exec(["ip", "route", "del", "default"])
    g.sysctl("net.ipv4.ip_forward", 0)

    # The router's LAN, as UCI knows it (no netifd: the firewall script reads
    # the static address).
    router.sh("touch /etc/config/network && uci set network.lan=interface && uci set network.lan.proto=static "
              f"&& uci set network.lan.ipaddr={LAN}.1 && uci set network.lan.netmask=255.255.255.0 "
              "&& uci commit network")

    panel = Panel(lab, g)
    panel.start()
    panel.write_networks(panel_network(None))
    router.docker("cp", panel.ca, f"{router.name}:/tmp/panel-ca.pem")
    router.sh(f"chmod 0644 /tmp/panel-ca.pem && umask 077 && printf '{CREDENTIAL}\\n' > /tmp/credential")
    enrolled = json.loads(router.sh(
        f"anixops-mesh enroll --control {PANEL_URL} --token-file /tmp/credential --state-dir {STATE} "
        "--ca-file /tmp/panel-ca.pem", timeout=120).stdout)
    router.sh("rm -f /tmp/credential")
    if enrolled.get("ok") is not True or enrolled.get("device_id") != 7:
        raise LabError(f"enrolment answered {enrolled}")
    if not panel.saw("/api/v5/mesh/device/enroll", 201):
        raise LabError("the panel saw no successful enrolment")

    # Start through procd, as the web interface does after enrolment.
    router.sh(f"uci set anixops-mesh.main.control={PANEL_URL} && uci set anixops-mesh.main.enabled=1 "
              "&& uci commit anixops-mesh && /etc/init.d/anixops-mesh enable && /etc/init.d/anixops-mesh start")

    def instances_running():
        found = router.service_instances()
        return all((found.get(name) or {}).get("running") is True for name in ("device", "firewall"))

    wait_until(instances_running, 30, "procd running the device and firewall instances")
    wait_until(lambda: panel.saw("/api/v5/mesh/device/report", 204), 90, "a report at the panel")
    status = wait_until(lambda: (lambda s: s if s and s.get("ok") and
                                 (s.get("device") or {}).get("last_report") else None)(router.device_status()),
                        60, "device-status with a report")
    if status["device"].get("device_id") != 7 or status["device"].get("control") != PANEL_URL:
        raise LabError(f"device-status shows {status['device']}")

    # The panel lists the device's own key, then the member list with it.
    def static_key():
        s = router.device_status()
        keys = ((s or {}).get("mesh") or {}).get("static_keys") or []
        return keys[0].get("static_key") if keys else None

    key = wait_until(static_key, 120, "the device's static key")
    lab.keys["G"] = (None, key)
    members = ["G", "B"]
    panel.write_networks(panel_network([lab.key(m)[1] for m in members]))
    nb = lab.node(b, "B", mesh_config(lab, "B", NETWORK, f"{VB}/24", members=members, secure=True,
                                      cipher="aes-gcm", peers=[(wg, "tcp")])).start()

    link = wait_until(lambda: (mesh_links(g) or [None])[0], UP, "the mesh interface of the device")
    nb.wait_status(lambda s: f"{LAN}.0/24" in s.get("system_routes", []), UP,
                   f"system route {LAN}.0/24")
    b.reach(host, UP)
    b.reach(VA, REACH)

    # The router carries the subnet through its own table, and forwarding is on.
    table = "anixops_router_" + link.encode().hex()
    if table not in router_tables(g):
        raise LabError(f"the router has no table {table}: {g.nft_tables()}")
    if g.read_sysctl("net.ipv4.ip_forward") != "1":
        raise LabError("the router did not switch net.ipv4.ip_forward on")
    router.expect("[ \"$(uci -q get anixops-mesh.main.enabled)\" = 1 ]", "UCI enabled")
    advertised = (router.device_status() or {}).get("device", {}).get("advertise")
    if advertised != [f"{LAN}.0/24"]:
        raise LabError(f"device-status advertise is {advertised}")
    check_service_identity(router)

    # The watcher writes the rules once the configuration is in.
    wait_until(lambda: router.sh("[ \"$(uci -q get firewall.anixmesh_in_192_168_10_0_24)\" = rule ]",
                                 check=False).returncode == 0, 180, "the firewall rule for the LAN")
    check_firewall(router)

    # A clean stop: the program goes, with its interface, table and the
    # forwarding switch; the firewall rules go, the zone stays; the remote
    # node loses the route.
    router.sh("/etc/init.d/anixops-mesh stop", timeout=90)
    wait_until(lambda: router.program_pid() is None, 60, "the program to stop")
    wait_until(lambda: not mesh_links(g), 30, "the mesh interface to go")
    if router_tables(g):
        raise LabError(f"the router left tables after a stop: {router_tables(g)}")
    if g.read_sysctl("net.ipv4.ip_forward") != "0":
        raise LabError("the router did not put net.ipv4.ip_forward back after a stop")
    wait_until(lambda: router.sh("[ \"$(uci show firewall | grep -c '^firewall\\.anixmesh_')\" = 0 ]",
                                 check=False).returncode == 0, 60, "the firewall rules to go")
    router.expect("[ \"$(uci -q get firewall.anixmesh)\" = zone ]", "the zone must stay after a stop")
    nb.wait_status(lambda s: f"{LAN}.0/24" not in s.get("system_routes", []), CONVERGE,
                   f"system route {LAN}.0/24 withdrawn")
    b.unreachable(host, 5)

    # Started again, the device comes back with the stored identity.
    def enrolments():
        return sum(1 for r in panel.requests()
                   if r.get("path", "").split("?")[0] == "/api/v5/mesh/device/enroll")

    enrolled_before = enrolments()
    router.sh("/etc/init.d/anixops-mesh start")
    wait_until(lambda: mesh_links(g), UP, "the mesh interface after a restart")
    b.reach(host, UP)
    if not router_tables(g):
        raise LabError("the router has no table after a restart")
    # Same identity, not a new enrolment: same device id and static key, no
    # further enrol request; the restarted program is again the service user
    # with CAP_NET_ADMIN alone.
    if enrolments() != enrolled_before:
        raise LabError("the device enrolled again after a restart")
    status = router.device_status() or {}
    if (status.get("device") or {}).get("device_id") != 7:
        raise LabError(f"device-status after a restart shows {status.get('device')}")
    restarted_key = wait_until(static_key, 120, "the device's static key after a restart")
    if restarted_key != key:
        raise LabError(f"the static key changed across a restart: {key} -> {restarted_key}")
    check_service_identity(router)
