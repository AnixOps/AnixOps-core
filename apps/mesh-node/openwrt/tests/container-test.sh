#!/bin/sh
# Installs the OpenWrt packages in an OpenWrt root file system container
# and checks the installed result (.github/workflows/openwrt.yml):
# package scripts, procd service definition, the procd wrapper's exit-code
# handling, the firewall rules through fw4, the rpcd backend through a real
# ubusd and rpcd, translations through the web interface's own catalog
# loader, reinstall, upgrade and removal, and the real program's enrolment,
# reports, status and subnet request against a test panel.
#
#   container-test.sh PKG_DIR FORMAT ARCH
#
# The test panel (test-panel.py) runs outside the container; PANEL_URL,
# PANEL_CA (its certificate authority) and PANEL_LOG (its request log) say
# where.
#
# FORMAT is ipk (opkg) or apk. PKG_DIR holds the packages, i18n-check.uc
# (generated from the catalog by the workflow) and upgrade/ (the same
# packages with a later version).

set -eu

pkg_dir="$1"
format="$2"
arch="$3"

fail() {
	echo "::error::$*"
	exit 1
}

step() {
	echo "::group::$*"
}

end() {
	echo "::endgroup::"
}

# json FILE EXPR: one value from a JSON file.
json() {
	jsonfilter -i "$1" -e "$2"
}

case "${format}" in
	ipk)
		main_pkg="$(ls "${pkg_dir}"/anixops-mesh_*_"${arch}".ipk)"
		luci_pkg="$(ls "${pkg_dir}"/luci-app-anixops-mesh_*_all.ipk)"
		next_pkgs="$(ls "${pkg_dir}"/upgrade/anixops-mesh_*_"${arch}".ipk "${pkg_dir}"/upgrade/luci-app-anixops-mesh_*_all.ipk)"
		pm_update() { PATH="/tmp/feed-bin:${PATH}" opkg update; }
		pm_install() { PATH="/tmp/feed-bin:${PATH}" opkg install "$@"; }
		pm_install_feed() { pm_install "$@"; }
		# Lists are checked against the release keys (usign), packages
		# against the lists' checksums, wherever they were downloaded from.
		pm_verifies() { grep -q '^option check_signature' /etc/opkg.conf; }
		pm_reinstall() { opkg install --force-reinstall "${main_pkg}"; }
		pm_remove() { opkg remove "$@"; }
		pm_installed() { opkg status "$1" | grep -q '^Status: .* installed'; }
		pm_version() { opkg status "$1" | sed -n 's/^Version: //p'; }
		;;
	apk)
		main_pkg="$(ls "${pkg_dir}"/anixops-mesh_*_"${arch}".apk)"
		luci_pkg="$(ls "${pkg_dir}"/luci-app-anixops-mesh_*_all.apk)"
		next_pkgs="$(ls "${pkg_dir}"/upgrade/anixops-mesh_*_"${arch}".apk "${pkg_dir}"/upgrade/luci-app-anixops-mesh_*_all.apk)"
		pm_update() { apk update; }
		# Local packages are not signed by the OpenWrt build key.
		pm_install() { apk add --allow-untrusted "$@"; }
		# The feeds' packages are verified against the release keys.
		pm_install_feed() { apk add "$@"; }
		pm_verifies() { [ -n "$(ls /etc/apk/keys 2> /dev/null)" ]; }
		pm_reinstall() { apk fix --reinstall anixops-mesh; }
		pm_remove() { apk del "$@"; }
		pm_installed() { apk info -e "$1" > /dev/null; }
		pm_version() { apk list -I "$1" | sed -n "s/^$1-\([^ ]*\) .*/\1/p"; }
		;;
	*)
		fail "unknown format ${format}"
		;;
esac

# procd's lock and ubus's socket directories (tmpfs on a device).
mkdir -p /var/run/ubus /var/lock

# owner FILE: numeric owner:group (stat is not in every BusyBox build).
owner() {
	# shellcheck disable=SC2012 # BusyBox find has no -printf
	ls -lnd "$1" | awk '{ print $3 ":" $4 }'
}

# calls: the recorded ubus calls, with JSON's escaped slashes undone.
calls() {
	sed 's#\\/#/#g' /tmp/fakebin/calls 2> /dev/null
}

step "Install dependencies from the release feeds"
deps="kmod-tun luci-base rpcd-mod-ucode firewall4 ucode ucode-mod-fs ucode-mod-ubus ucode-mod-uci"
deps_missing() {
	for dep in ${deps}; do
		pm_installed "${dep}" || return 0
	done
	return 1
}
# The release feeds' server answers downloads from some CI runners with
# server errors (wget exit 8): now and then, and on some runners for every
# request of a whole run. opkg fetches with the wget it finds on PATH: each
# of its downloads is tried again there, a few times with a growing pause,
# and then from the OpenWrt project's own mirrors. opkg checks every list's
# signature against the release keys and every package's checksum against
# the list, wherever they came from. apk fetches by itself and has not
# shown the errors. The lists are also fetched again as a whole until every
# dependency is in; a dependency still missing fails the test.
pm_verifies || fail "the package manager must verify the release feeds' signatures"
mkdir -p /tmp/feed-bin
cat > /tmp/feed-bin/wget <<'EOF'
#!/bin/sh
real=/bin/uclient-fetch
[ -x "${real}" ] || real=/usr/bin/wget
origin=https://downloads.openwrt.org
# fetch BASE TRIES ARGS...: the download with the origin replaced by BASE.
fetch() {
	base="$1"
	tries="$2"
	shift 2
	first=1
	for arg in "$@"; do
		if [ "${first}" = 1 ]; then
			set --
			first=0
		fi
		case "${arg}" in
			"${origin}"/*) set -- "$@" "${base}${arg#"${origin}"}" ;;
			*) set -- "$@" "${arg}" ;;
		esac
	done
	n=1
	while :; do
		"${real}" "$@" && return 0
		code=$?
		[ "${n}" -lt "${tries}" ] || return "${code}"
		echo "download from ${base} failed (exit ${code}); again in ${n} s" >&2
		sleep "${n}"
		n=$((n + 1))
	done
}
fetch "${origin}" 5 "$@" && exit 0
for mirror in https://mirror-03.infra.openwrt.org https://ftp.snt.utwente.nl/pub/software/openwrt; do
	fetch "${mirror}" 2 "$@" && exit 0
done
exit 8
EOF
chmod 755 /tmp/feed-bin/wget
attempt=1
while :; do
	# A list that failed leaves only its own feed out: what is there is
	# installed, and the loop ends when nothing is missing.
	pm_update || true
	# kmod-tun's own scripts load the module, which a container cannot do;
	# the dependencies only have to be present so that our packages install.
	# shellcheck disable=SC2086 # one word per package
	pm_install_feed ${deps} || true
	deps_missing || break
	[ "${attempt}" -lt 4 ] || break
	echo "the release feeds did not answer in full; again in $((attempt * 15)) s"
	sleep $((attempt * 15))
	attempt=$((attempt + 1))
done
for dep in ${deps}; do
	pm_installed "${dep}" || fail "dependency ${dep} not installed"
done
end

step "Install the packages"
pm_install "${main_pkg}" "${luci_pkg}" || fail "package installation failed"
pm_installed anixops-mesh || fail "anixops-mesh not installed"
pm_installed luci-app-anixops-mesh || fail "luci-app-anixops-mesh not installed"
end

step "Installed files"
for file in /usr/bin/anixops-mesh /etc/init.d/anixops-mesh /usr/libexec/anixops-mesh/service \
	/usr/libexec/anixops-mesh/firewall; do
	[ -x "${file}" ] || fail "${file} missing or not executable"
	[ "$(owner "${file}")" = 0:0 ] || fail "${file} not owned by root"
done
/usr/bin/anixops-mesh capabilities | grep -q '"commands"' || fail "program does not run"
[ -f /lib/upgrade/keep.d/anixops-mesh ] || fail "sysupgrade keep list missing"
grep -qx '/etc/anixops-mesh/' /lib/upgrade/keep.d/anixops-mesh || fail "state directory not kept on sysupgrade"
[ ! -e /etc/uci-defaults/90-anixops-mesh ] || fail "uci-defaults script was not run"
[ "$(uci -q get anixops-mesh.main)" = device ] || fail "default configuration missing"
[ "$(uci -q get anixops-mesh.main.enabled)" = 0 ] || fail "service must be off by default"
[ -z "$(uci -q get anixops-mesh.main.state_dir)" ] || fail "the state directory is fixed, not a setting"
[ "$(owner /usr/share/anixops-mesh/firewall.uc)" = 0:0 ] || fail "firewall rules script missing"
# Modes come from the package, not the build machine's umask.
for dir in /etc/init.d /usr/libexec/anixops-mesh /usr/share/anixops-mesh; do
	case "$(ls -ld "${dir}")" in
		drwxr-xr-x*) ;;
		*) fail "${dir} mode" ;;
	esac
done
grep -q '^anixops-mesh:' /etc/group || fail "group anixops-mesh not created"
[ "$(uci -q get firewall.anixmesh)" = zone ] || fail "mesh zone must exist from installation on"
ls /etc/rc.d/S95anixops-mesh > /dev/null 2>&1 || fail "init script not enabled"
for file in \
	/www/luci-static/resources/view/anixops-mesh/status.js \
	/www/luci-static/resources/view/anixops-mesh/settings.js \
	/usr/share/luci/menu.d/luci-app-anixops-mesh.json \
	/usr/share/rpcd/acl.d/luci-app-anixops-mesh.json \
	/usr/share/rpcd/ucode/luci.anixops-mesh.uc \
	/usr/lib/lua/luci/i18n/anixops-mesh.zh-cn.lmo; do
	[ -f "${file}" ] || fail "${file} missing"
done
end

# A stand-in for the program, for behaviour the installed build does not
# have yet or that needs a panel. Mode and records live in /tmp/stub.
stub_install() {
	mkdir -p /tmp/stub
	cp /usr/bin/anixops-mesh /tmp/stub/real
	cat > /usr/bin/anixops-mesh <<'EOF'
#!/bin/sh
mode="$(cat /tmp/stub/mode 2> /dev/null || echo ok)"
echo "$*" >> /tmp/stub/calls
case "$1" in
	capabilities)
		echo '{"version":"0.0.0","commands":["detect","import","takeover","rollback","run","enroll","device","device-status","subnet-request"],"enroll_options":["ca-file","latency","regions"]}'
		;;
	device)
		echo "$$" > /tmp/stub/pid
		if [ "${mode}" = stubborn ]; then
			# Ignores SIGTERM: the wrapper must kill it.
			trap 'echo term > /tmp/stub/term' TERM
			while :; do sleep 1; done
		fi
		trap 'echo term > /tmp/stub/term; exit 0' TERM
		if [ "${mode}" = sleep ]; then
			sleep 60 &
			wait $!
		fi
		exit "$(cat /tmp/stub/code 2> /dev/null || echo 0)"
		;;
	device-status)
		[ "${mode}" = stopped ] && exit 1
		echo '{"ok":true,"device":{"device_id":5,"control":"https://panel.example.com","control_state":"ok","advertise":["192.168.1.0/24"]},"mesh":{"instance_id":"i","networks":[{"tag":"mesh-eu","running":true,"address":"10.150.0.5/16","peers":[]}]}}'
		;;
	enroll)
		shift
		while [ "$#" -gt 0 ]; do
			case "$1" in
				--token-file)
					cp "$2" /tmp/stub/token-copy
					ls -l "$2" | cut -c1-10 > /tmp/stub/token-mode
					echo "$2" > /tmp/stub/token-path
					shift 2
					;;
				*) shift ;;
			esac
		done
		case "${mode}" in
			rejected) exit 8 ;;
			unreachable) exit 9 ;;
		esac
		;;
	subnet-request)
		case "${mode}" in
			refused)
				echo '{"error":"refused","detail":"not_full_node"}' >&2
				exit 10
				;;
		esac
		;;
esac
exit 0
EOF
	chmod 0755 /usr/bin/anixops-mesh
}

stub_remove() {
	cp /tmp/stub/real /usr/bin/anixops-mesh
	chmod 0755 /usr/bin/anixops-mesh
	rm -rf /tmp/stub
}

# A container cannot load nftables rules: the firewall's reload renders the
# ruleset instead, and fails while /tmp/fw-reload-fail exists.
cat > /etc/init.d/firewall <<'EOF'
#!/bin/sh
case "$1" in
	enabled) [ ! -e /tmp/fw-disabled ]; exit ;;
	reload | restart | start)
		echo "$1" >> /tmp/fw-reloads
		[ ! -e /tmp/fw-reload-fail ] || exit 1
		[ ! -e /tmp/fw-reload-slow ] || sleep 3
		exec fw4 print > /dev/null
		;;
esac
exit 0
EOF
chmod 0755 /etc/init.d/firewall

# A stand-in for ubus that records the calls procd would receive.
mkdir -p /tmp/fakebin
cat > /tmp/fakebin/ubus <<'EOF'
#!/bin/sh
echo "$*" >> /tmp/fakebin/calls
exit 0
EOF
chmod 0755 /tmp/fakebin/ubus

step "procd service definition"
rm -f /tmp/fakebin/calls
PATH="/tmp/fakebin:${PATH}" /etc/init.d/anixops-mesh start
# procd_open_service always sends an "instances" object; an instance
# would add its command.
if calls | grep -q '"command"'; then
	fail "disabled service must not start an instance"
fi
uci set anixops-mesh.main.enabled=1
uci commit anixops-mesh
rm -f /tmp/fakebin/calls
PATH="/tmp/fakebin:${PATH}" /etc/init.d/anixops-mesh start
# procd_open_service always sends an "instances" object; an instance
# would add its command.
if calls | grep -q '"command"'; then
	fail "service without a device token must not start an instance"
fi
mkdir -p /etc/anixops-mesh
chmod 0700 /etc/anixops-mesh
echo msd_test > /etc/anixops-mesh/token
rm -f /tmp/fakebin/calls
PATH="/tmp/fakebin:${PATH}" /etc/init.d/anixops-mesh start
calls
calls | grep -q '"command": \[ "/usr/libexec/anixops-mesh/service", "/etc/anixops-mesh" \]' || fail "instance command"
calls | grep -q '"command": \[ "/usr/libexec/anixops-mesh/firewall", "watch" \]' || fail "firewall instance command"
calls | grep -q '"respawn": \[ "3600", "5", "0" \]' || fail "respawn without a limit"
calls | grep -q '"term_timeout": 30' || fail "term timeout"
# A UCI setting cannot move the state directory (for example under /www).
uci set anixops-mesh.main.state_dir=/www/m
uci commit anixops-mesh
rm -f /tmp/fakebin/calls
PATH="/tmp/fakebin:${PATH}" /etc/init.d/anixops-mesh start
calls | grep -q '"command": \[ "/usr/libexec/anixops-mesh/service", "/etc/anixops-mesh" \]' || fail "state directory must stay fixed"
uci delete anixops-mesh.main.state_dir
uci commit anixops-mesh
end

step "procd wrapper exit codes"
stub_install
echo 8 > /tmp/stub/code
rm -f /tmp/fakebin/calls
PATH="/tmp/fakebin:${PATH}" /usr/libexec/anixops-mesh/service /etc/anixops-mesh || fail "exit 8 must end the wrapper with 0"
calls | grep -q 'call service delete' || fail "exit 8 must stop the service"
echo 3 > /tmp/stub/code
rm -f /tmp/fakebin/calls
code=0
PATH="/tmp/fakebin:${PATH}" /usr/libexec/anixops-mesh/service /etc/anixops-mesh || code=$?
[ "${code}" = 3 ] || fail "other exit codes must pass through (got ${code})"
if calls | grep -q 'call service delete'; then
	fail "other exit codes must leave restarting to procd"
fi
echo sleep > /tmp/stub/mode
echo 0 > /tmp/stub/code
rm -f /tmp/stub/pid /tmp/stub/term
PATH="/tmp/fakebin:${PATH}" /usr/libexec/anixops-mesh/service /etc/anixops-mesh &
wrapper=$!
tries=0
while [ ! -s /tmp/stub/pid ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "program did not start"
	sleep 1
done
kill -TERM "${wrapper}"
code=0
wait "${wrapper}" || code=$?
[ -f /tmp/stub/term ] || fail "SIGTERM was not passed on to the program"
[ "${code}" = 0 ] || fail "wrapper must return the program's exit code after SIGTERM (got ${code})"
# A program that does not stop is killed by the wrapper itself, before procd
# would kill only the wrapper (term_timeout 30 s) and leave it running.
echo stubborn > /tmp/stub/mode
rm -f /tmp/stub/pid /tmp/stub/term
PATH="/tmp/fakebin:${PATH}" /usr/libexec/anixops-mesh/service /etc/anixops-mesh &
wrapper=$!
tries=0
while [ ! -s /tmp/stub/pid ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "program did not start"
	sleep 1
done
program="$(cat /tmp/stub/pid)"
started="$(date +%s)"
kill -TERM "${wrapper}"
wait "${wrapper}" || true
elapsed=$(($(date +%s) - started))
[ -f /tmp/stub/term ] || fail "SIGTERM was not passed on to the stubborn program"
if kill -0 "${program}" 2> /dev/null; then
	fail "program still running after the wrapper ended"
fi
[ "${elapsed}" -lt 30 ] || fail "wrapper took ${elapsed} s, longer than procd's term timeout"
echo ok > /tmp/stub/mode
stub_remove
end

step "rpcd backend"
ubusd &
sleep 1
rpcd &
tries=0
until ubus list luci.anixops-mesh > /dev/null 2>&1; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "rpcd did not register luci.anixops-mesh"
	sleep 1
done
ubus -v list luci.anixops-mesh

call() { # METHOD [JSON]
	args="${2:-}"
	[ -n "${args}" ] || args='{}'
	ubus call luci.anixops-mesh "$1" "${args}" > /tmp/reply.json || fail "ubus call $1 failed"
	cat /tmp/reply.json
}

# The installed build: device subcommands provided, the service not
# started (no status socket).
call status
[ "$(json /tmp/reply.json '@.supported.device_status')" = true ] || fail "real build: device_status"
[ "$(json /tmp/reply.json '@.supported.enroll')" = true ] || fail "real build: enroll"
[ "$(json /tmp/reply.json '@.service.result')" = not_running ] || fail "real build: service result"
[ "$(json /tmp/reply.json '@.enrolled')" = true ] || fail "token file means enrolled"
call lan_networks
json /tmp/reply.json '@.networks' > /dev/null || fail "lan_networks must return a list"

call enroll '{"control":"http://panel.example.com","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_control ] || fail "http panel address must be refused"
call enroll '{"control":"https://panel.example.com/x?y","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_control ] || fail "query in panel address must be refused"
call enroll '{"control":"https://panel.example.com/base","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_control ] || fail "path in panel address must be refused (the program takes none)"
call enroll "{\"control\":\"https://panel.example.com'\",\"token\":\"mse_abc\"}"
[ "$(json /tmp/reply.json '@.result')" = invalid_control ] || fail "quote in panel address must be refused"
call enroll '{"control":"https://panel.example.com","token":"abc"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_token ] || fail "credential without prefix must be refused"
call enroll '{"control":"https://panel.example.com","token":"mse_a b"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_token ] || fail "credential with space must be refused"
# A panel that refuses the connection: the real build exits 9.
call enroll '{"control":"https://127.0.0.1:1","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = unreachable ] || fail "real build: closed port is unreachable"
[ -f /etc/anixops-mesh/device.json ] || fail "real build: device.json kept for a retry"
rm -f /etc/anixops-mesh/device.json
end

# The program itself, not the stand-in, against a test panel
# (tests/test-panel.py, started by the workflow): enrolment, configuration,
# reports, the status socket and a subnet request. The panel's address and
# certificate authority come from the workflow.
step "Real program against a test panel"
[ -n "${PANEL_URL:-}" ] && [ -n "${PANEL_CA:-}" ] && [ -n "${PANEL_LOG:-}" ] ||
	fail "PANEL_URL, PANEL_CA and PANEL_LOG must be set"
program=/usr/bin/anixops-mesh
state=/etc/anixops-mesh
# A program without these commands cannot be installed as a device.
capabilities="$("${program}" capabilities)"
for command in enroll device device-status subnet-request; do
	echo "${capabilities}" | grep -q "\"${command}\"" || fail "real build: capabilities lack ${command}"
done
# The web page offers region measurement only when the program lists it.
echo "${capabilities}" | grep -q '"enroll_options":\[[^]]*"regions"' || fail "real build: enroll_options lack regions"
: > "${PANEL_LOG}"
# The earlier steps left a token behind; this one starts from nothing and
# puts it back at the end.
rm -rf "${state}"
mkdir "${state}"
chmod 0700 "${state}"
credential="$(mktemp)"

# A credential the panel does not know: exit 8, no token.
printf 'mse_wrong\n' > "${credential}"
code=0
"${program}" enroll --control "${PANEL_URL}" --token-file "${credential}" --state-dir "${state}" \
	--ca-file "${PANEL_CA}" > /tmp/enroll.json 2> /tmp/enroll.err || code=$?
cat /tmp/enroll.err
[ "${code}" = 8 ] || fail "enroll with an unknown credential must exit 8 (got ${code})"
[ ! -e "${state}/token" ] || fail "a refused enrolment must not save a token"

printf 'mse_real-test\n' > "${credential}"
code=0
"${program}" enroll --control "${PANEL_URL}" --token-file "${credential}" --state-dir "${state}" \
	--ca-file "${PANEL_CA}" > /tmp/enroll.json 2> /tmp/enroll.err || code=$?
cat /tmp/enroll.json /tmp/enroll.err
[ "${code}" = 0 ] || fail "enroll must exit 0 (got ${code})"
[ "$(json /tmp/enroll.json '@.ok')" = true ] || fail "enroll result"
[ "$(json /tmp/enroll.json '@.device_id')" = 7 ] || fail "enroll device id"
for file in device.json token config.json; do
	[ -f "${state}/${file}" ] || fail "enroll did not write ${file}"
done
for file in device.json token config.json; do
	# shellcheck disable=SC2012 # BusyBox find has no -printf
	[ "$(ls -l "${state}/${file}" | cut -c1-10)" = -rw------- ] || fail "${file} must be 0600"
done
[ "$(cat "${state}/token")" = msd_real-test-token ] || fail "device token saved"
[ "$(json "${state}/device.json" '@.device_id')" = 7 ] || fail "device.json device id"
if grep -q 'mse_real-test' "${state}/device.json" /tmp/enroll.json /tmp/enroll.err; then
	fail "the credential must not be kept or printed"
fi
grep -qF '"path":"/api/v5/mesh/device/enroll","status":201' "${PANEL_LOG}" || fail "panel saw no successful enrolment"

# The service, run directly: the first configuration read comes at once and
# the first report after 10 seconds (slower under emulation).
"${program}" device --state-dir "${state}" > /tmp/device.out 2> /tmp/device.err &
device=$!
tries=0
until grep -qF '"path":"/api/v5/mesh/device/report","status":204' "${PANEL_LOG}"; do
	kill -0 "${device}" 2> /dev/null || { cat /tmp/device.err; fail "device stopped by itself"; }
	tries=$((tries + 1))
	[ "${tries}" -lt 90 ] || { cat /tmp/device.err; fail "the panel got no report within 90 s"; }
	sleep 1
done
grep 'device/config?features=' "${PANEL_LOG}" | grep -qF '"status":200' || fail "panel saw no configuration read"
grep -F 'device/report' "${PANEL_LOG}" | grep -qF '"instance_id":"' || fail "report without an instance id"
tries=0
until "${program}" device-status --state-dir "${state}" > /tmp/status.json 2> /dev/null &&
	[ -n "$(json /tmp/status.json '@.device.last_report')" ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 30 ] || fail "device-status never showed a report"
	sleep 1
done
cat /tmp/status.json
[ "$(json /tmp/status.json '@.ok')" = true ] || fail "device-status ok"
[ "$(json /tmp/status.json '@.device.device_id')" = 7 ] || fail "device-status device id"
[ "$(json /tmp/status.json '@.device.control')" = "${PANEL_URL}" ] || fail "device-status control"
[ "$(json /tmp/status.json '@.device.control_state')" = ok ] || fail "device-status control state"

# A request is recorded by the panel and answered with 202 (exit 0); one the
# panel refuses (400 invalid_request) is exit 10 with the panel's code.
code=0
"${program}" subnet-request --state-dir "${state}" --cidr 192.168.1.0/24 > /tmp/subnet.json 2> /tmp/subnet.err || code=$?
cat /tmp/subnet.json /tmp/subnet.err
[ "${code}" = 0 ] || fail "subnet-request must exit 0 (got ${code})"
[ "$(json /tmp/subnet.json '@.ok')" = true ] || fail "subnet-request result"
grep 'device/subnet-request' "${PANEL_LOG}" | grep -qF '"status":202,"body":{"cidrs":["192.168.1.0/24"]}' ||
	fail "panel did not record the subnet request"
code=0
"${program}" subnet-request --state-dir "${state}" --cidr 10.99.0.0/16 > /tmp/subnet.json 2> /tmp/subnet.err || code=$?
cat /tmp/subnet.err
[ "${code}" = 10 ] || fail "a refused subnet request must exit 10 (got ${code})"
grep -q 'invalid_request' /tmp/subnet.err || fail "refusal code missing from the error"
if grep -v 'device/enroll' "${PANEL_LOG}" | grep -qF '"status":401'; then
	fail "the device token was refused by the panel"
fi
kill -0 "${device}" 2> /dev/null || fail "device stopped while running"

# SIGTERM: stops its networks, removes the status socket and exits 0.
kill -TERM "${device}"
tries=0
while kill -0 "${device}" 2> /dev/null; do
	tries=$((tries + 1))
	if [ "${tries}" -ge 30 ]; then
		kill -KILL "${device}"
		fail "device did not stop within 30 s of SIGTERM"
	fi
	sleep 1
done
code=0
wait "${device}" || code=$?
[ "${code}" = 0 ] || fail "device must exit 0 after SIGTERM (got ${code})"
[ ! -e "${state}/status.sock" ] || fail "status socket left behind"
code=0
"${program}" device-status --state-dir "${state}" > /dev/null 2>&1 || code=$?
[ "${code}" = 1 ] || fail "device-status without a service must exit 1 (got ${code})"

# Back to what the following steps expect: a token and nothing else.
rm -rf "${state}" "${credential}" /tmp/enroll.json /tmp/enroll.err /tmp/device.out /tmp/device.err \
	/tmp/status.json /tmp/subnet.json /tmp/subnet.err
mkdir "${state}"
chmod 0700 "${state}"
echo msd_test > "${state}/token"
end

step "rpcd backend with a stand-in program"
stub_install
call status
[ "$(json /tmp/reply.json '@.service.result')" = ok ] || fail "status through device-status"
[ "$(json /tmp/reply.json '@.service.mesh.networks[0].tag')" = mesh-eu ] || fail "snapshot passed on"
[ "$(json /tmp/reply.json '@.service.device.advertise[0]')" = 192.168.1.0/24 ] || fail "device fields passed on"
echo stopped > /tmp/stub/mode
call status
[ "$(json /tmp/reply.json '@.service.result')" = not_running ] || fail "stopped service"

echo ok > /tmp/stub/mode
uci set anixops-mesh.main.enabled=0
uci set anixops-mesh.main.control=''
uci commit anixops-mesh
call enroll '{"control":"https://panel.example.com:8443","token":"  mse_secret-1  "}'
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "enroll"
[ "$(cat /tmp/stub/token-copy)" = mse_secret-1 ] || fail "credential written to the file, trimmed"
[ "$(cat /tmp/stub/token-mode)" = -rw------- ] || fail "credential file must be 0600"
case "$(cat /tmp/stub/token-path)" in
	/tmp/anixops-mesh-enroll.*) ;;
	*) fail "credential file must be in /tmp" ;;
esac
[ ! -e "$(cat /tmp/stub/token-path)" ] || fail "credential file must be removed"
if grep -q 'mse_secret' /tmp/stub/calls; then
	fail "credential must not appear on a command line"
fi
grep -q -- "--control https://panel.example.com:8443 --token-file /tmp/anixops-mesh-enroll\.[A-Za-z0-9]* --state-dir /etc/anixops-mesh" /tmp/stub/calls ||
	fail "enroll arguments"
[ "$(uci -q get anixops-mesh.main.control)" = https://panel.example.com:8443 ] || fail "panel address saved"
[ "$(uci -q get anixops-mesh.main.enabled)" = 1 ] || fail "service enabled after enrollment"
echo rejected > /tmp/stub/mode
call enroll '{"control":"https://panel.example.com","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = rejected ] || fail "exit 8 means rejected"
echo unreachable > /tmp/stub/mode
call enroll '{"control":"https://panel.example.com","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = unreachable ] || fail "exit 9 means unreachable"
ls /tmp/anixops-mesh-enroll.* > /dev/null 2>&1 && fail "credential files left behind"

# Region measurement: offered by the program, off unless asked for.
echo ok > /tmp/stub/mode
call status
[ "$(json /tmp/reply.json '@.supported.regions')" = true ] || fail "regions supported by the stand-in"
[ "$(json /tmp/reply.json '@.regions')" = false ] || fail "regions off before enrollment"
: > /tmp/stub/calls
enroll_before="$(cat /tmp/stub/token-path)"
# A non-boolean value is refused before anything is written or run. The
# ubus layer may already refuse the wrong type, which is as good.
ubus call luci.anixops-mesh enroll '{"control":"https://panel.example.com","token":"mse_abc","regions":"yes"}' > /tmp/reply.json 2> /dev/null || : > /tmp/reply.json
[ -z "$(cat /tmp/reply.json)" ] || [ "$(json /tmp/reply.json '@.result')" = invalid_regions ] || fail "non-boolean regions must be refused"
if grep -q '^enroll' /tmp/stub/calls; then
	fail "refused regions value must not run the program"
fi
[ "$(cat /tmp/stub/token-path)" = "${enroll_before}" ] || fail "refused regions value must not write a credential file"
call enroll '{"control":"https://panel.example.com","token":"mse_abc","regions":true}'
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "enroll with regions"
grep '^enroll' /tmp/stub/calls | grep -q -- ' --regions' || fail "enroll with regions must pass --regions"
: > /tmp/stub/calls
call enroll '{"control":"https://panel.example.com","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "enroll without regions"
grep '^enroll' /tmp/stub/calls | grep -q -- '--regions' && fail "enroll without regions must not pass --regions"
: > /tmp/stub/calls
call enroll '{"control":"https://panel.example.com","token":"mse_abc","regions":false}'
grep '^enroll' /tmp/stub/calls | grep -q -- '--regions' && fail "regions false must not pass --regions"
# The state shows the setting but never the rest of device.json.
mkdir -p /etc/anixops-mesh
printf '{"schema_version":1,"control":"https://x","device_id":1,"device_key":"k-secret","regions":true}\n' > /etc/anixops-mesh/device.json
chmod 0600 /etc/anixops-mesh/device.json
call status
[ "$(json /tmp/reply.json '@.regions')" = true ] || fail "regions on from device.json"
if grep -q 'k-secret' /tmp/reply.json; then
	fail "status must not return the device key"
fi
rm -f /etc/anixops-mesh/device.json
# A program that does not list enroll_options cannot measure regions.
cp /usr/bin/anixops-mesh /tmp/stub/with-options
sed -i 's/,"enroll_options":\[[^]]*\]//' /usr/bin/anixops-mesh
call status
[ "$(json /tmp/reply.json '@.supported.regions')" = false ] || fail "no enroll_options means no regions"
: > /tmp/stub/calls
call enroll '{"control":"https://panel.example.com","token":"mse_abc","regions":true}'
[ "$(json /tmp/reply.json '@.result')" = unsupported ] || fail "regions without program support"
if grep -q '^enroll' /tmp/stub/calls; then
	fail "unsupported regions must not run the program"
fi
cp /tmp/stub/with-options /usr/bin/anixops-mesh
chmod 0755 /usr/bin/anixops-mesh

echo ok > /tmp/stub/mode
for bad in '["192.168.1.1/24"]' '["8.8.8.0/24"]' '["192.168.1.0/31"]' '["192.168.01.0/24"]' \
	'["192.168.1.0/24","192.168.1.0/24"]' '["10.0.0.0/8; reboot"]' '[1]' \
	'["10.0.1.0/24","10.0.2.0/24","10.0.3.0/24","10.0.4.0/24","10.0.5.0/24","10.0.6.0/24","10.0.7.0/24","10.0.8.0/24","10.0.9.0/24","10.0.10.0/24","10.0.11.0/24","10.0.12.0/24","10.0.13.0/24","10.0.14.0/24","10.0.15.0/24","10.0.16.0/24","10.0.17.0/24"]'; do
	call request_subnets "{\"cidrs\":${bad}}"
	[ "$(json /tmp/reply.json '@.result')" = invalid_subnets ] || fail "must refuse ${bad}"
done
call request_subnets '{"cidrs":["192.168.1.0/24","172.16.0.0/12"]}'
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "subnet request"
grep -q -- "subnet-request --state-dir /etc/anixops-mesh --cidr 192.168.1.0/24 --cidr 172.16.0.0/12" /tmp/stub/calls ||
	fail "subnet-request arguments"
[ "$(uci -q get anixops-mesh.main.advertise)" = "192.168.1.0/24 172.16.0.0/12" ] || fail "requested subnets recorded"
echo refused > /tmp/stub/mode
call request_subnets '{"cidrs":["10.1.0.0/16"]}'
[ "$(json /tmp/reply.json '@.result')" = refused ] || fail "exit 10 means refused"
[ "$(json /tmp/reply.json '@.reason')" = not_full_node ] || fail "panel reason passed on"
[ "$(uci -q get anixops-mesh.main.advertise)" = "192.168.1.0/24 172.16.0.0/12" ] || fail "refused request must not change the record"
echo ok > /tmp/stub/mode
call request_subnets '{"cidrs":[]}'
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "withdrawal"
[ -z "$(uci -q get anixops-mesh.main.advertise)" ] || fail "withdrawal clears the record"
rm /etc/anixops-mesh/token
call request_subnets '{"cidrs":["192.168.1.0/24"]}'
[ "$(json /tmp/reply.json '@.result')" = not_enrolled ] || fail "request without token"
# UCI changed outside the backend: values are checked again before the
# page gets them.
uci set anixops-mesh.main.control='<img src=x onerror=alert(1)>'
uci set anixops-mesh.main.advertise='192.168.7.0/24'
uci add_list anixops-mesh.main.advertise='<b>x</b>'
uci commit anixops-mesh
call status
[ -z "$(json /tmp/reply.json '@.control')" ] || fail "invalid panel address must not reach the page"
[ "$(json /tmp/reply.json '@.requested[0]')" = 192.168.7.0/24 ] || fail "valid subnet passed on"
[ -z "$(json /tmp/reply.json '@.requested[1]')" ] || fail "invalid subnets must not reach the page"
uci delete anixops-mesh.main.advertise
uci set anixops-mesh.main.control=''
uci commit anixops-mesh
stub_remove
end

step "Firewall rules"
mkdir -p /etc/anixops-mesh
# Without netifd (a container) the interfaces' networks come from their
# static addresses: lan 192.168.1.1/24 (address and netmask) and a guest
# network 192.168.3.1/24 (CIDR form) in a zone of its own.
touch /etc/config/network
uci set network.lan=interface
uci set network.lan.proto=static
uci set network.lan.ipaddr=192.168.1.1
uci set network.lan.netmask=255.255.255.0
uci set network.guest=interface
uci set network.guest.proto=static
uci set network.guest.ipaddr=192.168.3.1/24
uci commit network
uci set firewall.guest=zone
uci set firewall.guest.name=guest
uci set firewall.guest.network=guest
uci set firewall.guest.input=REJECT
uci set firewall.guest.output=ACCEPT
uci set firewall.guest.forward=REJECT
uci commit firewall
# The panel's answer as the program saves it (docs/deploy/mesh-device.md):
# a full node with the default listening ports and one approved subnet, and
# an access network that must add nothing. Invalid values are ignored.
cat > /etc/anixops-mesh/config.json <<'EOF'
{"data":{"networks":[
 {"id":"eu","name":"mesh-eu","role":"full","listen":[{"transport":"tcp","port":11010},{"transport":"udp"},{"transport":"sctp","port":1},{"transport":"tcp","port":70000}],
  "subnets":{"accept":[],"advertise":["192.168.1.0/24","192.168.3.0/25","192.168.9.0/24","192.168.2.0/24; drop","300.1.1.0/24"]}},
 {"id":"us","name":"mesh-us","role":"access","listen":[{"transport":"tcp","port":12000}],"subnets":{"accept":[],"advertise":["10.9.0.0/16"]}}
]}}
EOF
# An operator's change staged in the web interface but not applied: never
# committed by the rules' own changes.
uci set firewall.operator_probe=include
uci set firewall.operator_probe.path=/tmp/operator-probe
/usr/libexec/anixops-mesh/firewall sync 2> /tmp/fw-sync.err || { cat /tmp/fw-sync.err; fail "firewall sync"; }
cat /tmp/fw-sync.err
uci show firewall | grep anixmesh
if grep -q operator_probe /etc/config/firewall; then
	fail "an operator's staged change was committed"
fi
uci changes firewall | grep -q operator_probe || fail "an operator's staged change was lost"
uci revert firewall
grep -q '192.168.9.0/24 is on no interface' /tmp/fw-sync.err || fail "a subnet on no known interface must be reported"
[ "$(uci -q get firewall.anixmesh)" = zone ] || fail "mesh zone"
[ "$(uci -q get firewall.anixmesh.device)" = anixmesh-+ ] || fail "mesh zone covers every mesh interface"
[ "$(uci -q get firewall.anixmesh.input)" = REJECT ] || fail "mesh members must not reach the router"
[ "$(uci -q get firewall.anixmesh.forward)" = REJECT ] || fail "mesh zone forward"
[ "$(uci -q get firewall.anixmesh.output)" = ACCEPT ] || fail "mesh zone output"
for rule in anixmesh_ping anixmesh_wan_tcp_11010 anixmesh_wan_udp_11010 anixmesh_in_192_168_1_0_24 \
	anixmesh_out_192_168_1_0_24 anixmesh_in_192_168_3_0_25 anixmesh_out_192_168_3_0_25; do
	[ "$(uci -q get "firewall.${rule}")" = rule ] || fail "rule ${rule} missing"
done
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_[a-z0-9_]*=rule$')" = 7 ] || fail "only the full node's rules, valid values only"
[ "$(uci -q get firewall.anixmesh_ping.icmp_type)" = echo-request ] || fail "mesh members may only ping the router"
[ "$(uci -q get firewall.anixmesh_in_192_168_3_0_25.dest)" = guest ] || fail "a subnet goes to the zone of its interface"
[ "$(uci -q get firewall.anixmesh_out_192_168_3_0_25.src)" = guest ] || fail "a subnet comes from the zone of its interface"
[ "$(uci -q get firewall.anixmesh_wan_tcp_11010.src)" = wan ] || fail "listening port open from wan only"
[ "$(uci -q get firewall.anixmesh_in_192_168_1_0_24.dest)" = lan ] || fail "mesh to lan only"
[ "$(uci -q get firewall.anixmesh_in_192_168_1_0_24.dest_ip)" = 192.168.1.0/24 ] || fail "mesh to the approved subnet only"
[ "$(uci -q get firewall.anixmesh_out_192_168_1_0_24.src_ip)" = 192.168.1.0/24 ] || fail "lan to mesh from the approved subnet only"
fw4 print > /tmp/fw4.nft 2> /tmp/fw4.err || { cat /tmp/fw4.err; fail "fw4 cannot render the rules"; }
grep -n 'anixmesh\|AnixOps-Mesh' /tmp/fw4.nft
grep -q 'iifname "anixmesh-\*"' /tmp/fw4.nft || fail "fw4: mesh interfaces not in the zone"
grep 'AnixOps-Mesh-tcp-11010' /tmp/fw4.nft | grep -q 'tcp dport 11010' || fail "fw4: listening port rule"
grep 'AnixOps-Mesh-to-192.168.1.0/24' /tmp/fw4.nft | grep -q 'ip daddr 192.168.1.0/24' || fail "fw4: forward to the approved subnet"
sed -n '/chain input_anixmesh/,/}/p' /tmp/fw4.nft | grep -q 'jump reject_from_anixmesh' || fail "fw4: mesh input not rejected"
# fw4 renders the ICMP type by number (echo request = 8), in the zone's
# input chain only.
sed -n '/chain input_anixmesh/,/}/p' /tmp/fw4.nft | grep 'AnixOps-Mesh-ping' |
	grep -Eq 'meta nfproto ipv4 icmp type (8|echo-request) .*accept' || fail "fw4: ping rule"
[ "$(grep -c 'AnixOps-Mesh-ping' /tmp/fw4.nft)" = 1 ] || fail "fw4: ping rule outside the mesh input"
# No change, no rewrite.
/usr/libexec/anixops-mesh/firewall sync > /tmp/fw-sync.out || fail "second sync"
if grep -q updated /tmp/fw-sync.out; then
	fail "unchanged rules must not be rewritten"
fi
# The node becomes an access node: the rules go, the zone stays.
sed -i 's/"role":"full"/"role":"access"/' /etc/anixops-mesh/config.json
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_[a-z0-9_]*=rule$')" = 1 ] || fail "access node keeps only the ping rule"
[ "$(uci -q get firewall.anixmesh_ping)" = rule ] || fail "access node keeps the ping rule"
[ "$(uci -q get firewall.anixmesh)" = zone ] || fail "zone kept"
sed -i 's/"role":"access"/"role":"full"/' /etc/anixops-mesh/config.json
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
# A firewall that does not reload is a failure, not a success.
sed -i 's/"role":"full"/"role":"access"/' /etc/anixops-mesh/config.json
touch /tmp/fw-reload-fail
if /usr/libexec/anixops-mesh/firewall sync; then
	fail "a failed firewall reload must fail the sync"
fi
# Written but not loaded: the next sync reloads although nothing changes,
# and keeps failing while the reload does.
[ -e /var/run/anixops-mesh/firewall-reload-pending ] || fail "a failed reload must be remembered"
if /usr/libexec/anixops-mesh/firewall sync; then
	fail "an unchanged sync after a failed reload must reload, and fail with it"
fi
rm -f /tmp/fw-reload-fail
reloads="$(wc -l < /tmp/fw-reloads)"
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync after the reload recovers"
[ "$(wc -l < /tmp/fw-reloads)" -gt "${reloads}" ] || fail "the pending reload was not done"
[ ! -e /var/run/anixops-mesh/firewall-reload-pending ] || fail "a done reload must clear the mark"
reloads="$(wc -l < /tmp/fw-reloads)"
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
[ "$(wc -l < /tmp/fw-reloads)" = "${reloads}" ] || fail "unchanged rules must not reload"
# A disabled firewall is reported once, and the sync still succeeds.
touch /tmp/fw-disabled
/usr/libexec/anixops-mesh/firewall sync 2> /tmp/fw-sync.err || fail "firewall sync while disabled"
grep -q 'disabled' /tmp/fw-sync.err || fail "a disabled firewall must be reported"
/usr/libexec/anixops-mesh/firewall sync 2> /tmp/fw-sync.err || fail "firewall sync while disabled"
if grep -q 'disabled' /tmp/fw-sync.err; then
	fail "a disabled firewall is reported once"
fi
rm -f /tmp/fw-disabled
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
# Runs never overlap: syncs and clears started together all succeed, leave
# a readable firewall file and no copies behind.
pids=
for mode in sync clear sync clear sync clear; do
	/usr/libexec/anixops-mesh/firewall "${mode}" > /dev/null &
	pids="${pids} $!"
done
for pid in ${pids}; do
	wait "${pid}" || fail "overlapping firewall runs must each succeed"
done
uci -q show firewall > /dev/null || fail "overlapping runs broke /etc/config/firewall"
fw4 print > /dev/null 2>&1 || fail "overlapping runs broke the ruleset"
if ls /etc/.anixops-mesh-firewall.* > /dev/null 2>&1; then
	fail "a run left its copy of the firewall file behind"
fi
sed -i 's/"role":"access"/"role":"full"/' /etc/anixops-mesh/config.json
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
/usr/libexec/anixops-mesh/firewall clear || fail "firewall clear"
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_')" = 0 ] || fail "clear removes the rules"
# The watcher syncs, and clears when procd stops it.
ANIXOPS_MESH_FIREWALL_INTERVAL=1 /usr/libexec/anixops-mesh/firewall watch &
watcher=$!
tries=0
until [ "$(uci -q get firewall.anixmesh_wan_tcp_11010)" = rule ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "watcher did not sync"
	sleep 1
done
# Repeated failures close the mesh: an unreadable configuration three times
# in a row removes the forwarding rules and listening ports and marks it.
cp /etc/anixops-mesh/config.json /tmp/config.json.good
echo '{' > /etc/anixops-mesh/config.json
tries=0
until [ -e /var/run/anixops-mesh/firewall-failed ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "repeated failures did not close the mesh"
	sleep 1
done
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_')" = 0 ] || fail "failing closed removes every rule"
cp /tmp/config.json.good /etc/anixops-mesh/config.json
tries=0
while [ -e /var/run/anixops-mesh/firewall-failed ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "a successful sync did not reopen the mesh"
	sleep 1
done
[ "$(uci -q get firewall.anixmesh_wan_tcp_11010)" = rule ] || fail "rules restored after the failure"
kill -TERM "${watcher}"
wait "${watcher}" || true
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_')" = 0 ] || fail "stopping the watcher removes the rules"
# A restart: the new watcher has synced before the old one stops. The old
# one's clear must not undo the new one's rules; the new one's still does.
ANIXOPS_MESH_FIREWALL_INTERVAL=1 /usr/libexec/anixops-mesh/firewall watch &
old_watcher=$!
tries=0
until [ "$(cat /var/run/anixops-mesh/firewall-watcher 2> /dev/null)" = "${old_watcher}" ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "watcher did not claim the rules"
	sleep 1
done
ANIXOPS_MESH_FIREWALL_INTERVAL=1 /usr/libexec/anixops-mesh/firewall watch &
new_watcher=$!
tries=0
until [ "$(cat /var/run/anixops-mesh/firewall-watcher 2> /dev/null)" = "${new_watcher}" ] &&
	[ "$(uci -q get firewall.anixmesh_wan_tcp_11010)" = rule ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "new watcher did not take over"
	sleep 1
done
kill -TERM "${old_watcher}"
wait "${old_watcher}" || true
[ "$(uci -q get firewall.anixmesh_wan_tcp_11010)" = rule ] || fail "the old watcher's stop undid the new watcher's rules"
kill -TERM "${new_watcher}"
wait "${new_watcher}" || true
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_')" = 0 ] || fail "the current watcher's stop removes the rules"
[ ! -e /var/run/anixops-mesh/firewall-watcher ] || fail "the current watcher's stop releases the rules"
# A new watcher that starts while the old one is still clearing: its claim
# waits for the old one's release, which therefore cannot remove it, and
# stopping the new one still removes the rules.
ANIXOPS_MESH_FIREWALL_INTERVAL=1 /usr/libexec/anixops-mesh/firewall watch &
old_watcher=$!
tries=0
until [ "$(cat /var/run/anixops-mesh/firewall-watcher 2> /dev/null)" = "${old_watcher}" ] &&
	[ "$(uci -q get firewall.anixmesh_wan_tcp_11010)" = rule ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "watcher did not sync"
	sleep 1
done
touch /tmp/fw-reload-slow
kill -TERM "${old_watcher}"
sleep 1
ANIXOPS_MESH_FIREWALL_INTERVAL=1 /usr/libexec/anixops-mesh/firewall watch &
new_watcher=$!
wait "${old_watcher}" || true
rm -f /tmp/fw-reload-slow
tries=0
until [ "$(cat /var/run/anixops-mesh/firewall-watcher 2> /dev/null)" = "${new_watcher}" ] &&
	[ "$(uci -q get firewall.anixmesh_wan_tcp_11010)" = rule ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "the old watcher's release removed the new watcher's claim"
	sleep 1
done
kill -TERM "${new_watcher}"
wait "${new_watcher}" || true
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_')" = 0 ] || fail "a watcher that started during the old one's release must still remove the rules on stop"
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
end

step "Translations through the web interface's catalog loader"
ucode "${pkg_dir}/i18n-check.uc" || fail "translations"
end

step "Reinstall keeps the configuration"
uci set anixops-mesh.main.control=https://kept.example.com
uci commit anixops-mesh
mkdir -p /etc/anixops-mesh
echo msd_test > /etc/anixops-mesh/token
pm_reinstall || fail "reinstall failed"
[ "$(uci -q get anixops-mesh.main.control)" = https://kept.example.com ] || fail "configuration replaced on reinstall"
# docs/deploy/openwrt.md: opkg's forced reinstall removes the package first
# (the device identity goes with it); apk fix --reinstall replaces the files
# only and keeps it.
case "${format}" in
	ipk) [ ! -e /etc/anixops-mesh/token ] || fail "opkg --force-reinstall must remove the device identity" ;;
	apk) [ -s /etc/anixops-mesh/token ] || fail "apk fix --reinstall must keep the device identity" ;;
esac
[ "$(uci -q get firewall.anixmesh)" = zone ] || fail "mesh zone after reinstall"
end

step "Upgrade keeps the device"
mkdir -p /etc/anixops-mesh
echo msd_test > /etc/anixops-mesh/token
echo '{}' > /etc/anixops-mesh/device.json
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
# shellcheck disable=SC2086 # two file names
pm_install ${next_pkgs} || fail "upgrade failed"
[ "$(pm_version anixops-mesh)" = 99.0.0-r1 ] || fail "upgraded version (got $(pm_version anixops-mesh))"
[ "$(pm_version luci-app-anixops-mesh)" = 99.0.0-r1 ] || fail "upgraded web interface"
[ "$(cat /etc/anixops-mesh/token)" = msd_test ] || fail "device token lost on upgrade"
[ -f /etc/anixops-mesh/device.json ] || fail "device key lost on upgrade"
[ "$(uci -q get anixops-mesh.main.control)" = https://kept.example.com ] || fail "configuration replaced on upgrade"
[ "$(uci -q get firewall.anixmesh)" = zone ] || fail "firewall zone lost on upgrade"
ls /etc/rc.d/S95anixops-mesh > /dev/null 2>&1 || fail "init script not enabled after upgrade"
end

step "Removal"
pm_remove luci-app-anixops-mesh anixops-mesh || fail "removal failed"
[ ! -e /etc/anixops-mesh ] || fail "device token and keys must not stay on the flash"
[ -z "$(uci -q get firewall.anixmesh)" ] || fail "firewall zone left behind"
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_')" = 0 ] || fail "firewall rules left behind"
[ ! -e /usr/bin/anixops-mesh ] || fail "program left behind"
[ ! -e /etc/init.d/anixops-mesh ] || fail "init script left behind"
if ls /etc/rc.d/*anixops-mesh > /dev/null 2>&1; then
	fail "init script still enabled"
fi
[ ! -e /usr/share/rpcd/ucode/luci.anixops-mesh.uc ] || fail "rpcd backend left behind"
end

echo "OpenWrt ${format} package checks passed"
