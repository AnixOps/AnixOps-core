#!/bin/sh
# Installs the OpenWrt packages in an OpenWrt root file system container
# and checks the installed result (.github/workflows/openwrt.yml):
# package scripts, procd service definition, the procd wrapper's exit-code
# handling, the firewall rules through fw4, the rpcd backend through a real
# ubusd and rpcd, translations through the web interface's own catalog
# loader, reinstall, upgrade, rollback and removal, and the real program's
# enrolment, reports, status and subnet request against a test panel.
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
#
# The last step installs from the signed package feed of the workflow, with
# the package managers' signature checks on (no --allow-untrusted): FEED_URL
# is the test feed, FEED_URL_BAD_INDEX and FEED_URL_BAD_PACKAGE copies of it
# whose index and a package were tampered with, and /feed-keys holds the
# public keys of the feed (good/) and of a stranger (other/), each as
# usign/<fingerprint> and apk/*.pem.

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
		# Back to an older version: opkg refuses a downgrade without the flag.
		pm_downgrade() { PATH="/tmp/feed-bin:${PATH}" opkg install --force-downgrade "$@"; }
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
		# Test only: the locally built files are unsigned. Never advise this
		# flag to users (docs/deploy/openwrt.md).
		pm_install() { apk add --allow-untrusted "$@"; }
		# The feeds' packages are verified against the release keys.
		pm_install_feed() { apk add "$@"; }
		pm_verifies() { [ -n "$(ls /etc/apk/keys 2> /dev/null)" ]; }
		pm_reinstall() { apk fix --reinstall anixops-mesh; }
		# Back to an older version: a package file named on the command line
		# is installed as it is, newer or older than what is installed.
		# Test only (local files built by this job), see above.
		pm_downgrade() { apk add --allow-untrusted "$@"; }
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

# not_owned DIR OWNER: the entries of DIR (and DIR itself, links as such)
# whose numeric owner:group is not OWNER; empty when all are.
not_owned() {
	find "$1" -exec ls -lnd {} \; | awk -v want="$2" '$3 ":" $4 != want'
}

# proc_field PID NAME: a field of /proc/PID/status, whitespace squeezed.
proc_field() {
	sed -n "s/^$2:[[:space:]]*//p" "/proc/$1/status" | tr -s ' \t' '  '
}

# expect_process PID WHAT CAPS: the process runs as the service user with
# exactly the capabilities CAPS (hex, 16 digits) in every set, and no new
# privileges (docs/deploy/mesh-device.md, 运行身份).
expect_process() {
	[ "$(proc_field "$1" Uid)" = "${svc_uid} ${svc_uid} ${svc_uid} ${svc_uid}" ] || fail "$2: Uid is $(proc_field "$1" Uid)"
	[ "$(proc_field "$1" Gid)" = "${svc_gid} ${svc_gid} ${svc_gid} ${svc_gid}" ] || fail "$2: Gid is $(proc_field "$1" Gid)"
	[ -z "$(proc_field "$1" Groups | tr -d ' ')" ] || fail "$2: supplementary groups $(proc_field "$1" Groups)"
	for field in CapInh CapPrm CapEff CapBnd CapAmb; do
		[ "$(proc_field "$1" "${field}")" = "$3" ] || fail "$2: ${field} is $(proc_field "$1" "${field}"), want $3"
	done
	[ "$(proc_field "$1" NoNewPrivs)" = 1 ] || fail "$2: NoNewPrivs is $(proc_field "$1" NoNewPrivs)"
}

# as_service FILE...: files root wrote into the state directory become the
# service user's, 0600. In production only the program (as that user) writes
# there; a root-owned 0600 file would be unreadable to it.
as_service() {
	chown -h "${svc_owner}" "$@" && chmod 0600 "$@"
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
# The service user the program runs as (docs/deploy/openwrt.md): made by
# the package's own Require-User (add_group_and_user), no login shell, no
# group but its own, and the state directory is its.
grep -q '^anixops-mesh:' /etc/passwd || fail "service user anixops-mesh not created"
[ "$(grep -c '^anixops-mesh:' /etc/passwd)" = 1 ] || fail "service user must exist once"
[ "$(grep -c '^anixops-mesh:' /etc/group)" = 1 ] || fail "service group must exist once"
svc_uid="$(id -u anixops-mesh)"
svc_gid="$(id -g anixops-mesh)"
svc_owner="${svc_uid}:${svc_gid}"
[ "${svc_uid}" != 0 ] && [ "${svc_gid}" != 0 ] || fail "the service user must not be root"
[ "$(grep '^anixops-mesh:' /etc/passwd | cut -d: -f7)" = /bin/false ] || fail "the service user must have no login shell"
[ "$(grep '^anixops-mesh:' /etc/group | cut -d: -f3)" = "${svc_gid}" ] || fail "the service user's group"
[ "$(id -G anixops-mesh)" = "${svc_gid}" ] || fail "the service user must be in no other group"
[ -d /etc/anixops-mesh ] && [ ! -L /etc/anixops-mesh ] || fail "state directory missing after installation"
[ "$(owner /etc/anixops-mesh)" = "${svc_owner}" ] || fail "state directory must belong to the service user (is $(owner /etc/anixops-mesh))"
case "$(ls -ld /etc/anixops-mesh)" in
	drwx------*) ;;
	*) fail "state directory must be 0700" ;;
esac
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

# Under user-mode emulation (qemu-user, the aarch64 and ARMv7 jobs) the
# emulator has threads of its own and applies setuid and capset per host
# thread, so the identity switch cannot run there and its refusal (the
# process is not single-threaded) is the correct, fail-closed answer. That
# is asserted; then the service user is made uid and gid 0 in this root
# file system, so that the state directory's owner is root, the program
# does not switch, and the rest of the suite runs as on a native image. The
# switch itself (process identity, capabilities, files owned by a non-root
# service user, the hand-over) is verified on the native x86_64 jobs only.
native=1
if [ "${EMULATED:-0}" = 1 ]; then
	native=0
	step "Identity switch under user-mode emulation"
	code=0
	/usr/bin/anixops-mesh device-config --state-dir /etc/anixops-mesh > /tmp/emu.out 2> /tmp/emu.err || code=$?
	cat /tmp/emu.err
	[ "${code}" = 1 ] || fail "under emulation the identity switch must be refused with exit 1 (got ${code})"
	grep -q '"error":"privilege"' /tmp/emu.err || fail "the refusal must be a privilege error"
	grep -q 'thread check' /tmp/emu.err || fail "the refusal must come from the thread check"
	[ ! -s /tmp/emu.out ] || fail "a refused switch must print nothing"
	sed -i "s/^anixops-mesh:\([^:]*\):${svc_uid}:${svc_gid}:/anixops-mesh:\1:0:0:/" /etc/passwd
	sed -i "s/^anixops-mesh:\([^:]*\):${svc_gid}:/anixops-mesh:\1:0:/" /etc/group
	chown -R -h 0:0 /etc/anixops-mesh
	svc_uid=0
	svc_gid=0
	svc_owner=0:0
	[ "$(id -u anixops-mesh)" = 0 ] || fail "the service user is root in the emulated test"
	end
fi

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
		echo '{"version":"0.0.0","commands":["detect","import","takeover","rollback","run","enroll","device","device-status","device-config","subnet-request","region-request"],"enroll_options":["ca-file","latency","regions"]}'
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
	device-config)
		# The real program (it becomes the state directory's owner by
		# itself), or one that hangs.
		[ "${mode}" = hang ] && exec sleep 300
		exec /tmp/stub/real "$@"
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
			slow)
				# Hangs for good: only the backend's time limit ends it (it
				# kills this pid, which the test looks for afterwards).
				echo "$$" > /tmp/stub/slowpid
				sleep 300
				;;
			slow70)
				# Longer than the program's request limit, within its worst case:
				# then succeeds.
				echo "$$" > /tmp/stub/slowpid
				sleep 70
				;;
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
	region-request)
		case "${mode}" in
			refused)
				echo '{"error":"refused","detail":"mesh_conflict"}' >&2
				exit 10
				;;
			rejected) exit 8 ;;
			unreachable) exit 9 ;;
			regions_off)
				echo '{"error":"regions_off","detail":"enroll with --regions first"}' >&2
				exit 2
				;;
			failing)
				echo '{"error":"usage","detail":"/etc/anixops-mesh"}' >&2
				exit 2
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
# ... and for logger: what the init script logs, without a log daemon.
cat > /tmp/fakebin/logger <<'EOF'
#!/bin/sh
echo "$*" >> /tmp/fakebin/log
exit 0
EOF
chmod 0755 /tmp/fakebin/logger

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
as_service /etc/anixops-mesh/token
rm -f /tmp/fakebin/calls
PATH="/tmp/fakebin:${PATH}" /etc/init.d/anixops-mesh start
calls
calls | grep -q '"command": \[ "/usr/libexec/anixops-mesh/service", "/etc/anixops-mesh" \]' || {
	# What the init script logged, and the run directories it works in.
	cat /tmp/fakebin/log
	ls -ld /run /var/run "$(/usr/bin/anixops-mesh host-dir 2> /dev/null)" || true
	ls -la /var/run /run 2> /dev/null || true
	fail "instance command"
}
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

# docs/deploy/openwrt.md, 状态目录迁移: every start settles who owns the
# state directory before the program runs.
step "State directory ownership and migration"
start_logged() {
	rm -f /tmp/fakebin/calls /tmp/fakebin/log
	PATH="/tmp/fakebin:${PATH}" /etc/init.d/anixops-mesh start > /tmp/start.out 2>&1 || true
}
started() { calls | grep -q '"command": \[ "/usr/libexec/anixops-mesh/service"'; }
# An installation of an earlier package: the directory belongs to root.
rm -rf /etc/anixops-mesh
mkdir /etc/anixops-mesh
chmod 0750 /etc/anixops-mesh
mkdir /etc/anixops-mesh/keys
echo key > /etc/anixops-mesh/keys/net-key
echo msd_test > /etc/anixops-mesh/token
printf '{"schema_version":1,"control":"https://panel.example.com","device_id":5,"device_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}\n' > /etc/anixops-mesh/device.json
chmod 0600 /etc/anixops-mesh/keys/net-key /etc/anixops-mesh/token /etc/anixops-mesh/device.json
# A link inside must not be followed by the hand-over.
echo outside > /tmp/migration-target
ln -s /tmp/migration-target /etc/anixops-mesh/link
[ "$(owner /etc/anixops-mesh)" = 0:0 ] || fail "the old directory belongs to root"
start_logged
started || fail "a root-owned state directory must be handed over and the service started"
# (Native only: with the service user made root there is nothing to hand over.)
if [ "${native}" = 1 ]; then
	grep -q 'handed over' /tmp/fakebin/log || fail "the hand-over must be logged"
	case "$(ls -ld /etc/anixops-mesh)" in
		drwx------*) ;;
		*) fail "state directory must be 0700 after the hand-over" ;;
	esac
fi
[ "$(owner /etc/anixops-mesh)" = "${svc_owner}" ] || fail "state directory not handed over to the service user"
[ -z "$(not_owned /etc/anixops-mesh "${svc_owner}")" ] || fail "everything in the state directory must belong to the service user: $(not_owned /etc/anixops-mesh "${svc_owner}")"
[ "$(cat /etc/anixops-mesh/token)" = msd_test ] || fail "token kept"
[ "$(owner /tmp/migration-target)" = 0:0 ] || fail "the hand-over must not follow a link (chown -h)"
# Owned by the service user: nothing more is done, and root never recurses
# into it (a file of root's in it stays root's).
echo marker > /etc/anixops-mesh/root-file
[ "$(owner /etc/anixops-mesh/root-file)" = 0:0 ] || fail "root-file is root's"
start_logged
started || fail "a service-owned state directory must start"
if grep -q 'handed over' /tmp/fakebin/log 2> /dev/null; then
	fail "a second start must not hand over again"
fi
[ "$(owner /etc/anixops-mesh/root-file)" = 0:0 ] || fail "a second start must change nothing"
# Owned by a uid that has no password entry (sysupgrade restores owners by
# number): handed over like root's.
! grep -q ':45678:' /etc/passwd || fail "uid 45678 must be unused"
# That uid may have written the tree, so root hands it over only with
# fs.protected_hardlinks=1 (no hard links to files it did not own). The test
# names a file for the sysctl (ANIXOPS_MESH_PROTECTED_HARDLINKS, test only:
# /proc/sys is not ours to change in a container).
chown -R -h 45678:45678 /etc/anixops-mesh
export ANIXOPS_MESH_PROTECTED_HARDLINKS=/tmp/protected_hardlinks
for value in 0 ''; do
	echo "${value}" > /tmp/protected_hardlinks
	start_logged
	if started; then
		fail "a vanished uid's directory must not be handed over with protected_hardlinks '${value}'"
	fi
	grep -q 'protected_hardlinks' /tmp/fakebin/log || fail "the refusal must name protected_hardlinks"
	[ "$(owner /etc/anixops-mesh)" = 45678:45678 ] || fail "a refused directory must not be changed"
done
ANIXOPS_MESH_PROTECTED_HARDLINKS=/tmp/missing-protected-hardlinks
start_logged
if started; then
	fail "an unreadable protected_hardlinks must refuse the hand-over"
fi
echo 1 > /tmp/protected_hardlinks
ANIXOPS_MESH_PROTECTED_HARDLINKS=/tmp/protected_hardlinks
start_logged
started || fail "a directory of a vanished uid must be handed over and the service started"
unset ANIXOPS_MESH_PROTECTED_HARDLINKS
rm -f /tmp/protected_hardlinks
[ -z "$(not_owned /etc/anixops-mesh "${svc_owner}")" ] || fail "the vanished uid's files must belong to the service user"
# Owned by another existing user: refused, nothing changed.
echo 'migtest:x:40001:40001:migtest:/var/run/migtest:/bin/false' >> /etc/passwd
chown 40001:40001 /etc/anixops-mesh
start_logged
if started; then
	fail "a state directory of another existing user must not start the service"
fi
grep -q 'uid 40001' /tmp/fakebin/log || fail "the refusal must be logged"
[ "$(owner /etc/anixops-mesh)" = 40001:40001 ] || fail "a refused directory must not be changed"
[ "$(owner /etc/anixops-mesh/token)" = "${svc_owner}" ] || fail "a refused directory's files must not be changed"
sed -i '/^migtest:/d' /etc/passwd
chown -R -h "${svc_owner}" /etc/anixops-mesh
# The service user missing: refused, nothing changed.
cp /etc/passwd /tmp/passwd.keep
sed -i '/^anixops-mesh:/d' /etc/passwd
chown -R -h 0:0 /etc/anixops-mesh
start_logged
if started; then
	fail "the service must not start without its user"
fi
grep -q 'does not exist' /tmp/fakebin/log || fail "a missing service user must be logged"
[ "$(owner /etc/anixops-mesh)" = 0:0 ] || fail "nothing is changed without the service user"
cat /tmp/passwd.keep > /etc/passwd
chown -R -h "${svc_owner}" /etc/anixops-mesh
# A link in place of the directory is refused.
mv /etc/anixops-mesh /etc/anixops-mesh.real
ln -s /etc/anixops-mesh.real /etc/anixops-mesh
start_logged
if started; then
	fail "a link in place of the state directory must not start the service"
fi
grep -q 'not a real directory' /tmp/fakebin/log || fail "the refusal of a link must be logged"
rm /etc/anixops-mesh
mv /etc/anixops-mesh.real /etc/anixops-mesh
rm -f /tmp/migration-target /tmp/passwd.keep /etc/anixops-mesh/link /etc/anixops-mesh/root-file
# A token that is a link is no token.
rm -f /etc/anixops-mesh/token
ln -s /etc/shadow /etc/anixops-mesh/token
start_logged
if started; then
	fail "a token that is a link must not start the service"
fi
rm -f /etc/anixops-mesh/token
echo msd_test > /etc/anixops-mesh/token
as_service /etc/anixops-mesh/token
end

step "Host directory and leftovers of earlier versions"
# Where the program puts them: OpenWrt has no /run, so /var/run, and the
# directory is not the root-owned firewall run directory /var/run/anixops-mesh.
host_dir="$(/usr/bin/anixops-mesh host-dir)" || fail "host-dir failed"
case "${host_dir}" in
/*/anixops-mesh-host) ;;
*) fail "host-dir printed '${host_dir}'" ;;
esac
host_root="${host_dir%/anixops-mesh-host}"
old_lock="${host_root}/anixops-mesh-host.lock"
old_mark="${host_root}/anixops-mesh-bridge-active"
if [ ! -d /run ]; then
	[ "${host_dir}" = /var/run/anixops-mesh-host ] || fail "without /run the host directory must be /var/run/anixops-mesh-host, not ${host_dir}"
fi
[ "${host_dir}" != /var/run/anixops-mesh ] || fail "the host directory must not be the firewall's run directory"
host_reset() {
	[ -z "${holder:-}" ] || kill "${holder}" 2> /dev/null || true
	holder=
	rm -rf "${host_dir}" "${old_lock}" "${old_mark}" /tmp/hd-target
}
# shellcheck disable=SC2012 # BusyBox find has no -printf
host_info() { ls -lnd "${host_dir}" | while read -r p _ o _; do echo "${p} ${o}"; done; }
holder=
host_reset
# Missing: made 0700 for the service user.
start_logged
started || fail "a missing host directory must be made and the service started"
[ "$(host_info)" = "drwx------ ${svc_uid}" ] || fail "the made host directory must be 0700 of the service user: $(host_info)"
# Present and right: kept as it is.
touch "${host_dir}/keep"
start_logged
started || fail "a right host directory must start"
[ -e "${host_dir}/keep" ] || fail "a right host directory must not be touched"
# A link: refused, nothing followed.
host_reset
mkdir /tmp/hd-target
ln -s /tmp/hd-target "${host_dir}"
start_logged
if started; then fail "a link in place of the host directory must not start the service"; fi
grep -q 'is a link' /tmp/fakebin/log || fail "the refusal of a link must be logged"
[ -L "${host_dir}" ] || fail "the link must stay"
[ "$(owner /tmp/hd-target)" = 0:0 ] || fail "the link's target must not be changed"
# Another user's, or the wrong mode: refused, unchanged.
host_reset
mkdir -m 0700 "${host_dir}"
chown 45678:45678 "${host_dir}"
start_logged
if started; then fail "a host directory of another user must not start the service"; fi
grep -q 'not changed' /tmp/fakebin/log || fail "the refusal must be logged"
[ "$(owner "${host_dir}")" = 45678:45678 ] || fail "a refused host directory must stay as it is"
host_reset
mkdir -m 0755 "${host_dir}"
chown "${svc_owner}" "${host_dir}"
start_logged
if started; then fail "a host directory with mode 0755 must not start the service"; fi
[ "$(owner "${host_dir}")" = "${svc_owner}" ] || fail "a refused host directory must stay as it is"
case "$(ls -ld "${host_dir}")" in drwxr-xr-x*) ;; *) fail "a refused host directory's mode must stay" ;; esac
# Root's empty directory (restore-host of an older package made it): handed
# over. Root's with something in it: refused. (Not with a root service user:
# then it is the service user's already.)
if [ "${native}" = 1 ]; then
	host_reset
	mkdir -m 0700 "${host_dir}"
	start_logged
	started || fail "root's empty host directory must be handed over"
	[ "$(host_info)" = "drwx------ ${svc_uid}" ] || fail "the handed-over host directory: $(host_info)"
	host_reset
	mkdir -m 0700 "${host_dir}"
	echo x > "${host_dir}/other"
	start_logged
	if started; then fail "root's host directory with files in it must not start the service"; fi
	[ "$(owner "${host_dir}")" = 0:0 ] || fail "a refused host directory must stay root's"
	# Only an unheld host.lock of root (a manual restore-host as root left
	# it): handed over with the lock, empty or with content.
	for content in empty text; do
		host_reset
		mkdir -m 0700 "${host_dir}"
		if [ "${content}" = empty ]; then : > "${host_dir}/host.lock"; else echo x > "${host_dir}/host.lock"; fi
		chmod 0600 "${host_dir}/host.lock"
		start_logged
		started || { cat /tmp/fakebin/log 2> /dev/null; fail "root's host directory with only an unheld ${content} host.lock must be handed over"; }
		[ "$(host_info)" = "drwx------ ${svc_uid}" ] || fail "the handed-over host directory: $(host_info)"
		[ "$(owner "${host_dir}/host.lock")" = "${svc_owner}" ] || fail "the handed-over host.lock must belong to the service user: $(owner "${host_dir}/host.lock")"
		grep -q 'handed over' /tmp/fakebin/log || fail "the hand-over must be logged"
	done
	# A lock a process holds: refused, root's stays.
	host_reset
	mkdir -m 0700 "${host_dir}"
	: > "${host_dir}/host.lock"
	chmod 0600 "${host_dir}/host.lock"
	flock "${host_dir}/host.lock" sleep 300 &
	holder=$!
	sleep 1
	start_logged
	if started; then fail "root's host directory with a held host.lock must not start the service"; fi
	[ "$(owner "${host_dir}")" = 0:0 ] || fail "a refused host directory must stay root's"
	[ "$(owner "${host_dir}/host.lock")" = 0:0 ] || fail "a held host.lock must stay root's"
	# A link as host.lock: refused, the target is not changed.
	host_reset
	mkdir -m 0700 "${host_dir}"
	: > /tmp/hd-target
	ln -s /tmp/hd-target "${host_dir}/host.lock"
	start_logged
	if started; then fail "root's host directory with a host.lock link must not start the service"; fi
	[ -L "${host_dir}/host.lock" ] || fail "the host.lock link must stay"
	[ "$(owner "${host_dir}")" = 0:0 ] || fail "a refused host directory must stay root's"
	[ "$(owner /tmp/hd-target)" = 0:0 ] || fail "the link's target must not be changed"
	# A second hard link outside the directory (OpenWrt's /var is /tmp, one
	# file system): host.lock is the only entry, the link count refuses it.
	host_reset
	mkdir -m 0700 "${host_dir}"
	: > "${host_dir}/host.lock"
	ln "${host_dir}/host.lock" /tmp/hd-target || fail "a hard link to host.lock could not be made"
	start_logged
	if started; then fail "root's host directory with a hard-linked host.lock must not start the service"; fi
	[ "$(owner "${host_dir}")" = 0:0 ] || fail "a refused host directory must stay root's"
	[ "$(owner /tmp/hd-target)" = 0:0 ] || fail "a hard-linked host.lock must stay root's"
	# host.lock next to another file: refused.
	host_reset
	mkdir -m 0700 "${host_dir}"
	: > "${host_dir}/host.lock"
	: > "${host_dir}/other"
	start_logged
	if started; then fail "root's host directory with host.lock and another file must not start the service"; fi
	[ "$(owner "${host_dir}")" = 0:0 ] || fail "a refused host directory must stay root's"
	[ "$(owner "${host_dir}/host.lock")" = 0:0 ] || fail "host.lock must stay root's"
	# The active mark, alone or with host.lock: refused, restore-host is named.
	for with_lock in no yes; do
		host_reset
		mkdir -m 0700 "${host_dir}"
		: > "${host_dir}/bridge-active"
		if [ "${with_lock}" = yes ]; then : > "${host_dir}/host.lock"; fi
		start_logged
		if started; then fail "root's host directory with the active mark must not start the service"; fi
		grep -q 'restore-host' /tmp/fakebin/log || fail "the refusal must say to run restore-host"
		[ "$(owner "${host_dir}")" = 0:0 ] || fail "a refused host directory must stay root's"
		[ "$(owner "${host_dir}/bridge-active")" = 0:0 ] || fail "the mark must stay root's"
	done
fi
# Under user-mode emulation restore-host cannot work: qemu-user passes no
# netlink but the route, uevent and audit families, so the nftables tables
# can be neither listed nor removed. There a leftover must refuse the start
# and stay (fail-closed); the cleaning itself is verified on native jobs.
restore_works=1
if [ "${native}" = 0 ]; then
	host_reset
	code=0
	/usr/bin/anixops-mesh restore-host > /tmp/restore.out 2> /tmp/restore.err || code=$?
	cat /tmp/restore.out /tmp/restore.err
	[ "${code}" != 0 ] || fail "restore-host worked under emulation: let the restore-host cases below run here too"
	restore_works=0
fi
# The old mark (an empty one is a valid mark): restore-host removes it.
host_reset
: > "${old_mark}"
start_logged
if [ "${restore_works}" = 1 ]; then
	started || { cat /tmp/fakebin/log 2> /dev/null; fail "a leftover old mark must be cleaned and the service started"; }
	[ ! -e "${old_mark}" ] || fail "restore-host must remove the old mark"
else
	if started; then fail "a leftover old mark restore-host cannot clean must not start the service"; fi
	grep -q 'restore-host failed' /tmp/fakebin/log || fail "the refusal must be logged"
	[ -e "${old_mark}" ] || fail "an old mark restore-host could not clean must be kept"
fi
# A mark restore-host cannot read: refused, kept.
host_reset
echo 'not a mark' > "${old_mark}"
start_logged
if started; then fail "an unreadable old mark must not start the service"; fi
grep -q 'restore-host failed' /tmp/fakebin/log || fail "the refusal must be logged"
[ -e "${old_mark}" ] || fail "an unreadable old mark must be kept"
# The old lock, not held: removed after the restore. A link is removed as a
# link and its target stays.
host_reset
: > "${old_lock}"
chmod 0600 "${old_lock}"
start_logged
if [ "${restore_works}" = 1 ]; then
	started || { cat /tmp/fakebin/log 2> /dev/null; fail "an old lock nobody holds must be removed and the service started"; }
	[ ! -e "${old_lock}" ] || fail "the old lock must be removed"
else
	if started; then fail "an old lock must not start the service when restore-host fails"; fi
	[ -e "${old_lock}" ] || fail "an old lock must be kept when restore-host fails"
fi
host_reset
echo target > /tmp/hd-target
ln -s /tmp/hd-target "${old_lock}"
start_logged
[ "$(cat /tmp/hd-target)" = target ] || fail "a link as the old lock must not be followed"
if started; then
	[ ! -L "${old_lock}" ] || fail "a started service must have removed the old lock link"
else
	[ -L "${old_lock}" ] || fail "a refused start must leave the old lock link"
fi
# The old lock, held by a process: refused, kept.
host_reset
: > "${old_lock}"
flock "${old_lock}" sleep 300 &
holder=$!
sleep 1
start_logged
if started; then fail "an old lock a process holds must not start the service"; fi
grep -q 'not started' /tmp/fakebin/log || fail "the refusal must be logged"
[ -e "${old_lock}" ] || fail "a held old lock must be kept"
host_reset
# The order: the host directory comes first, so a refusal there leaves the
# old lock alone.
mkdir -m 0700 "${host_dir}"
chown 45678:45678 "${host_dir}"
: > "${old_lock}"
start_logged
if started; then fail "a wrong host directory must refuse before anything else"; fi
[ -e "${old_lock}" ] || fail "the old lock must stay while the host directory is refused"
host_reset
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

# poll_enroll SECONDS: polls `status` every 2 s until enroll_task is done
# (the result object goes to /tmp/reply.json); fails after SECONDS.
poll_enroll() {
	deadline=$(($(date +%s) + $1))
	while :; do
		ubus call luci.anixops-mesh status '{}' > /tmp/enroll-status.json || fail "status while enrolling failed"
		state="$(json /tmp/enroll-status.json '@.enroll_task.state')"
		if [ "${state}" = "done" ]; then
			json /tmp/enroll-status.json '@.enroll_task.result' > /tmp/reply.json
			return 0
		fi
		[ "${state}" = running ] || fail "enroll_task must be running or done while polling (is '${state}')"
		[ "$(date +%s)" -lt "${deadline}" ] || fail "the enrollment did not finish within $1 s"
		sleep 2
	done
}

# enroll_and_wait JSON: calls enroll. A refusal (validation, busy) answers
# at once and stays in /tmp/reply.json; otherwise the reply is started, and
# the final result (enroll_task.result) replaces it in /tmp/reply.json.
enroll_and_wait() {
	ubus call luci.anixops-mesh enroll "$1" > /tmp/reply.json || fail "ubus call enroll failed"
	cat /tmp/reply.json
	[ "$(json /tmp/reply.json '@.result')" = started ] || return 0
	poll_enroll 240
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

enroll_and_wait '{"control":"http://panel.example.com","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_control ] || fail "http panel address must be refused"
enroll_and_wait '{"control":"https://panel.example.com/x?y","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_control ] || fail "query in panel address must be refused"
enroll_and_wait '{"control":"https://panel.example.com/base","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_control ] || fail "path in panel address must be refused (the program takes none)"
enroll_and_wait "{\"control\":\"https://panel.example.com'\",\"token\":\"mse_abc\"}"
[ "$(json /tmp/reply.json '@.result')" = invalid_control ] || fail "quote in panel address must be refused"
enroll_and_wait '{"control":"https://panel.example.com","token":"abc"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_token ] || fail "credential without prefix must be refused"
enroll_and_wait '{"control":"https://panel.example.com","token":"mse_a b"}'
[ "$(json /tmp/reply.json '@.result')" = invalid_token ] || fail "credential with space must be refused"
# A panel that refuses the connection: the real build exits 9.
enroll_and_wait '{"control":"https://127.0.0.1:1","token":"mse_abc"}'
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
for command in enroll device device-status device-config subnet-request; do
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
# The state directory belongs to the service user: the program, started by
# root, becomes that user by itself (the credential file is root's, 0600,
# and read before it does).
chown "${svc_owner}" "${state}"
# The authority's certificate must be readable by that user.
ca=/tmp/panel-ca.pem
cp "${PANEL_CA}" "${ca}"
chmod 0644 "${ca}"
credential="$(mktemp)"

# A credential the panel does not know: exit 8, no token.
printf 'mse_wrong\n' > "${credential}"
code=0
"${program}" enroll --control "${PANEL_URL}" --token-file "${credential}" --state-dir "${state}" \
	--ca-file "${ca}" > /tmp/enroll.json 2> /tmp/enroll.err || code=$?
cat /tmp/enroll.err
[ "${code}" = 8 ] || fail "enroll with an unknown credential must exit 8 (got ${code})"
[ ! -e "${state}/token" ] || fail "a refused enrolment must not save a token"

printf 'mse_real-test\n' > "${credential}"
code=0
"${program}" enroll --control "${PANEL_URL}" --token-file "${credential}" --state-dir "${state}" \
	--ca-file "${ca}" > /tmp/enroll.json 2> /tmp/enroll.err || code=$?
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
for file in device.json token config.json; do
	[ "$(owner "${state}/${file}")" = "${svc_owner}" ] || fail "${file} must belong to the service user (is $(owner "${state}/${file}"))"
done
[ "$(owner "${state}")" = "${svc_owner}" ] || fail "the state directory must still belong to the service user"
[ "$(cat "${state}/token")" = msd_real-test-token ] || fail "device token saved"
[ "$(json "${state}/device.json" '@.device_id')" = 7 ] || fail "device.json device id"
if grep -q 'mse_real-test' "${state}/device.json" /tmp/enroll.json /tmp/enroll.err; then
	fail "the credential must not be kept or printed"
fi
grep -qF '"path":"/api/v5/mesh/device/enroll","status":201' "${PANEL_LOG}" || fail "panel saw no successful enrolment"

# A full node with a subnet to advertise, from the panel (test-panel.py
# serves the file's networks): the network the service runs below. It lists
# no key of this device yet; the device's own is added once it is known.
panel_networks="${PANEL_LOG%/*}/networks.json"
write_networks() { # NATIVE_KEYS: a JSON member ending in a comma, or nothing
	cat > "${panel_networks}.tmp" <<NETWORKS
[{"id":"cn","name":"mesh-cn","kind":"managed",${1}"secret":"ci-openwrt-secret-0123456789abcdef","secure_mode":true,"cipher":"aes-gcm","address":"10.150.128.9/16","role":"full","listen":[{"transport":"tcp","port":11010},{"transport":"udp","port":11010}],"peers":[{"server":"192.0.2.1","port":11010,"transport":"tcp"}],"subnets":{"accept":[],"advertise":["192.168.1.0/24"]},"routing":{"policy":"latency","paths":[]}}]
NETWORKS
	mv "${panel_networks}.tmp" "${panel_networks}"
}
write_networks ''

# What the init script does as root before it starts the program: the host
# directory (the host lock and the active mark) is the service user's. The
# machine must also carry the advertised subnet, or the program withdraws
# the advertisement: an address of 192.168.1.0/24 on a dummy interface (on
# loopback when the kernel has no dummy link type); removed again below.
host_dir="$(/usr/bin/anixops-mesh host-dir)" || fail "host-dir failed"
mkdir -p "${host_dir}"
chmod 0700 "${host_dir}"
chown "${svc_owner}" "${host_dir}"
lan_dev=anixlan0
ip link add "${lan_dev}" type dummy 2> /dev/null || lan_dev=lo
ip addr add 192.168.1.1/24 dev "${lan_dev}" || fail "no address for the advertised subnet"
ip link set "${lan_dev}" up || true
lan_remove() {
	if [ "${lan_dev}" = lo ]; then
		ip addr del 192.168.1.1/24 dev lo 2> /dev/null || true
	else
		ip link del "${lan_dev}" 2> /dev/null || true
	fi
}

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

# The service runs as the state directory's owner, with CAP_NET_ADMIN and
# nothing else (inheritable and ambient too: the nft child of the subnet
# router needs it), and cannot gain more.
if [ "${native}" = 1 ]; then
	tries=0
	until [ "$(proc_field "${device}" NoNewPrivs)" = 1 ]; do
		tries=$((tries + 1))
		[ "${tries}" -lt 30 ] || fail "the device never switched to the service user"
		sleep 1
	done
	expect_process "${device}" "the switched device" 0000000000001000
fi
[ -z "$(not_owned "${state}" "${svc_owner}")" ] || fail "the service wrote files that are not the service user's: $(not_owned "${state}" "${svc_owner}")"
# The panel lists the device's own key after its report; the network then
# comes up (the device reads its configuration once a minute).
key=""
tries=0
while [ -z "${key}" ]; do
	"${program}" device-status --state-dir "${state}" > /tmp/status.json 2> /dev/null || true
	key="$(json /tmp/status.json '@.mesh.static_keys[0].static_key' 2> /dev/null || true)"
	[ -n "${key}" ] && break
	tries=$((tries + 1))
	[ "${tries}" -lt 90 ] || { cat /tmp/device.err; fail "the device lists no static key"; }
	sleep 1
done
write_networks "\"native_keys\":[\"${key}\"],"
tries=0
# The virtual interface of the network, by name prefix.
mesh_interface() {
	for link in /sys/class/net/anixmesh-*; do
		[ -e "${link}" ] && return 0
	done
	return 1
}
until mesh_interface; do
	kill -0 "${device}" 2> /dev/null || { cat /tmp/device.err; fail "device stopped by itself"; }
	tries=$((tries + 1))
	[ "${tries}" -lt 240 ] || { cat /tmp/device.err; fail "the virtual interface was not created with CAP_NET_ADMIN alone"; }
	sleep 1
done
if [ "${native}" = 1 ]; then
	expect_process "${device}" "the switched device with its network" 0000000000001000
fi
[ -z "$(not_owned "${state}" "${svc_owner}")" ] || fail "the running service wrote files that are not the service user's"
"${program}" device-status --state-dir "${state}" > /tmp/status.json 2> /dev/null || fail "device-status of the running network"
[ "$(json /tmp/status.json '@.ok')" = true ] || fail "device-status ok with a network"
# The switched full node routes the advertised subnet (core #501): its nft
# table, the forwarding switch and the host directory's files, all made by
# the service user. The table is made by the nft child process, which has
# CAP_NET_ADMIN only through the ambient set (so this also proves that).
# Native only: under user-mode emulation nft has no netfilter netlink.
if [ "${native}" = 1 ]; then
	command -v nft > /dev/null || fail "nft is missing (firewall4 should have brought it)"
	tries=0
	until nft list tables 2> /tmp/nft.err | grep -q 'anixops_router_'; do
		kill -0 "${device}" 2> /dev/null || { cat /tmp/device.err; fail "device stopped by itself"; }
		tries=$((tries + 1))
		[ "${tries}" -lt 60 ] || { cat /tmp/nft.err /tmp/device.err; nft list tables || true; fail "the subnet router's nft table was not set up"; }
		sleep 1
	done
	[ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || fail "IPv4 forwarding must be on for the subnet router"
	"${program}" device-status --state-dir "${state}" > /tmp/status.json 2> /dev/null || fail "device-status with the subnet router"
	for code in advertise_withdrawn subnet_router_lock_held external_bridge_lock_held external_bridge_cleanup_failed; do
		if grep -q "\"${code}\"\|${code}" /tmp/status.json; then
			cat /tmp/status.json /tmp/device.err
			fail "the status must not carry ${code}"
		fi
	done
	if grep -q 'advertise_withdrawn' /tmp/device.err; then
		cat /tmp/device.err
		fail "the advertisement of 192.168.1.0/24 was withdrawn"
	fi
	for file in host.lock bridge-active; do
		[ -f "${host_dir}/${file}" ] || fail "${host_dir}/${file} missing"
		[ "$(owner "${host_dir}/${file}")" = "${svc_owner}" ] || fail "${host_dir}/${file} must belong to the service user, not $(owner "${host_dir}/${file}")"
	done
	[ "$(owner "${host_dir}")" = "${svc_owner}" ] || fail "the host directory must stay the service user's"
fi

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
lan_remove
if nft list tables 2> /dev/null | grep -q 'anixops_router_'; then
	fail "the subnet router's table must go with the service"
fi
code=0
"${program}" device-status --state-dir "${state}" > /dev/null 2>&1 || code=$?
[ "${code}" = 1 ] || fail "device-status without a service must exit 1 (got ${code})"

# Back to what the following steps expect: a token and nothing else.
rm -f "${panel_networks}"
rm -rf "${state}" "${credential}" /tmp/enroll.json /tmp/enroll.err /tmp/device.out /tmp/device.err \
	/tmp/status.json /tmp/subnet.json /tmp/subnet.err
mkdir "${state}"
chmod 0700 "${state}"
chown "${svc_owner}" "${state}"
echo msd_test > "${state}/token"
as_service "${state}/token"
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
enroll_and_wait '{"control":"https://panel.example.com:8443","token":"  mse_secret-1  "}'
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
enroll_and_wait '{"control":"https://panel.example.com","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = rejected ] || fail "exit 8 means rejected"
echo unreachable > /tmp/stub/mode
enroll_and_wait '{"control":"https://panel.example.com","token":"mse_abc"}'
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
enroll_and_wait '{"control":"https://panel.example.com","token":"mse_abc","regions":true}'
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "enroll with regions"
grep '^enroll' /tmp/stub/calls | grep -q -- ' --regions' || fail "enroll with regions must pass --regions"
: > /tmp/stub/calls
enroll_and_wait '{"control":"https://panel.example.com","token":"mse_abc"}'
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "enroll without regions"
grep '^enroll' /tmp/stub/calls | grep -q -- '--regions' && fail "enroll without regions must not pass --regions"
: > /tmp/stub/calls
enroll_and_wait '{"control":"https://panel.example.com","token":"mse_abc","regions":false}'
grep '^enroll' /tmp/stub/calls | grep -q -- '--regions' && fail "regions false must not pass --regions"
# The state shows the setting but never the rest of device.json.
mkdir -p /etc/anixops-mesh
# The program (as the service user) reads it: device-config.
printf '{"schema_version":1,"control":"https://panel.example.com","device_id":1,"device_key":"k-secret","regions":true}\n' > /etc/anixops-mesh/device.json
as_service /etc/anixops-mesh/device.json
call status
[ "$(json /tmp/reply.json '@.regions')" = true ] || fail "regions on from device.json"
if grep -q 'k-secret' /tmp/reply.json; then
	fail "status must not return the device key"
fi
# The service user can put anything in place of its files: the status
# page (root) must not read through a link or return what it points to.
rm -f /etc/anixops-mesh/device.json
ln -s /etc/shadow /etc/anixops-mesh/device.json
chown -h "${svc_owner}" /etc/anixops-mesh/device.json
call status
[ "$(json /tmp/reply.json '@.regions')" = false ] || fail "a link in place of device.json means regions off"
if grep -q 'root:' /tmp/reply.json; then
	fail "status must not return the content of a link's target"
fi
rm -f /etc/anixops-mesh/device.json
mv /etc/anixops-mesh/token /tmp/token.keep
ln -s /etc/shadow /etc/anixops-mesh/token
chown -h "${svc_owner}" /etc/anixops-mesh/token
call status
[ "$(json /tmp/reply.json '@.enrolled')" = false ] || fail "a token that is a link is not an enrollment"
if grep -q 'root:' /tmp/reply.json; then
	fail "status must not return the content of a link's target"
fi
rm -f /etc/anixops-mesh/token
mv /tmp/token.keep /etc/anixops-mesh/token
as_service /etc/anixops-mesh/token
# A program that does not list enroll_options cannot measure regions.
cp /usr/bin/anixops-mesh /tmp/stub/with-options
sed -i 's/,"enroll_options":\[[^]]*\]//' /usr/bin/anixops-mesh
call status
[ "$(json /tmp/reply.json '@.supported.regions')" = false ] || fail "no enroll_options means no regions"
: > /tmp/stub/calls
enroll_and_wait '{"control":"https://panel.example.com","token":"mse_abc","regions":true}'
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

# Region change requests: status shows what device-config prints (the
# real program reads the files as the service user), the methods check
# their arguments before the program runs, and quote every argument.
mkdir -p /etc/anixops-mesh
printf 'msd_stub-token\n' > /etc/anixops-mesh/token
printf '{"schema_version":1,"control":"https://panel.example.com","device_id":1,"device_key":"k-secret","regions":true}\n' > /etc/anixops-mesh/device.json
cat > /etc/anixops-mesh/config.json <<'EOF'
{"data":{"networks":[
 {"id":"cn","name":"mesh-cn","kind":"managed","secret":"ci-region-secret-cn","secure_mode":true,"address":"10.150.1.1/16","role":"access","listen":[],"subnets":{"accept":[],"advertise":[]},
  "region_request":{"id":"42","region":"eu","state":"rejected","reason":"moved","reject_reason":"no capacity"}},
 {"id":"eu","name":"mesh-eu","kind":"managed","secret":"ci-region-secret-eu","secure_mode":true,"address":"10.151.1.1/16","role":"access","listen":[],"subnets":{"accept":[],"advertise":[]},"region_request":null}
],"region":{"current":"cn","basis":"admin"}}}
EOF
chown -R -h "${svc_owner}" /etc/anixops-mesh
as_service /etc/anixops-mesh/token /etc/anixops-mesh/device.json /etc/anixops-mesh/config.json
echo ok > /tmp/stub/mode
call status
[ "$(json /tmp/reply.json '@.supported.region_request')" = true ] || fail "region_request supported"
[ "$(json /tmp/reply.json '@.region')" = cn ] || fail "current region from device-config"
[ "$(json /tmp/reply.json '@.region_requests[0].network')" = cn ] || fail "request network"
[ "$(json /tmp/reply.json '@.region_requests[0].region')" = eu ] || fail "requested region"
[ "$(json /tmp/reply.json '@.region_requests[0].state')" = rejected ] || fail "request state"
[ "$(json /tmp/reply.json '@.region_requests[0].reject_reason')" = "no capacity" ] || fail "reject reason"
[ "$(json /tmp/reply.json '@.region_requests[0].reason')" = moved ] || fail "request reason"
[ -z "$(json /tmp/reply.json '@.region_requests[1]')" ] || fail "a null request is not listed"
if grep -q 'k-secret\|ci-region-secret' /tmp/reply.json; then
	fail "status must not return the device key or a network secret"
fi
# Regions off: no region state, whatever config.json holds.
printf '{"schema_version":1,"control":"https://panel.example.com","device_id":1,"device_key":"k-secret"}\n' > /etc/anixops-mesh/device.json
as_service /etc/anixops-mesh/device.json
call status
[ "$(json /tmp/reply.json '@.regions')" = false ] || fail "regions off"
[ -z "$(json /tmp/reply.json '@.region')" ] || fail "no current region while regions are off"
[ -z "$(json /tmp/reply.json '@.region_requests[0]')" ] || fail "no requests while regions are off"
: > /tmp/stub/calls
call request_region '{"region":"eu"}'
[ "$(json /tmp/reply.json '@.result')" = regions_off ] || fail "request with regions off"
call withdraw_region
[ "$(json /tmp/reply.json '@.result')" = regions_off ] || fail "withdrawal with regions off"
if grep -q '^region-request' /tmp/stub/calls; then
	fail "regions off must not run the program"
fi
printf '{"schema_version":1,"control":"https://panel.example.com","device_id":1,"device_key":"k-secret","regions":true}\n' > /etc/anixops-mesh/device.json
as_service /etc/anixops-mesh/device.json

# Arguments are checked before the program runs.
: > /tmp/stub/calls
rm -f /tmp/pwned /tmp/pwned2
# shellcheck disable=SC2016 # a literal $(...) is one of the refused inputs
for bad in '"EU"' '"e"' '"1eu"' '"eu-"' '"abcdefghijklmnopq"' '"eu;touch /tmp/pwned"' \
	'"eu touch /tmp/pwned"' '"$(touch /tmp/pwned)"' "\"eu'\"" '""'; do
	call request_region "{\"region\":${bad}}"
	[ "$(json /tmp/reply.json '@.result')" = invalid_region ] || fail "must refuse region ${bad}"
done
call request_region '{}'
[ "$(json /tmp/reply.json '@.result')" = invalid_region ] || fail "a missing region is refused"
long="$(awk 'BEGIN { for (i = 0; i < 501; i++) printf "a" }')"
call request_region "{\"region\":\"eu\",\"reason\":\"${long}\"}"
[ "$(json /tmp/reply.json '@.result')" = invalid_reason ] || fail "a reason over 500 characters is refused"
# Not text: ubus itself refuses the call against the declared string
# arguments, before the method runs.
for args in '{"region":5}' '{"region":"eu","reason":5}'; do
	if ubus call luci.anixops-mesh request_region "${args}" > /tmp/reply.json 2>&1; then
		cat /tmp/reply.json
		fail "a call with ${args} must be refused"
	fi
done
# null: refused by ubus, or by the method as no region.
if ubus call luci.anixops-mesh request_region '{"region":null}' > /tmp/reply.json 2>&1; then
	[ "$(json /tmp/reply.json '@.result')" = invalid_region ] || fail "a null region must be refused"
fi
[ ! -e /tmp/pwned ] || fail "a region must never be executed"
if grep -q '^region-request' /tmp/stub/calls; then
	fail "invalid arguments must not run the program: $(cat /tmp/stub/calls)"
fi
# Characters count, not bytes: 500 letters and 500 two-byte characters
# pass, 501 two-byte characters do not.
exact="$(awk 'BEGIN { for (i = 0; i < 500; i++) printf "a" }')"
call request_region "{\"region\":\"eu\",\"reason\":\"${exact}\"}"
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "a reason of 500 characters is accepted"
wide="$(awk 'BEGIN { for (i = 0; i < 500; i++) printf "\303\251" }')"
call request_region "{\"region\":\"eu\",\"reason\":\"${wide}\"}"
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "500 multibyte characters are accepted"
wide="$(awk 'BEGIN { for (i = 0; i < 501; i++) printf "\303\251" }')"
call request_region "{\"region\":\"eu\",\"reason\":\"${wide}\"}"
[ "$(json /tmp/reply.json '@.result')" = invalid_reason ] || fail "501 multibyte characters are refused"

# Success, with and without a reason; the reason is quoted.
: > /tmp/stub/calls
call request_region '{"region":"eu"}'
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "region request"
grep -qx -- "region-request --state-dir /etc/anixops-mesh --region eu" /tmp/stub/calls ||
	fail "region-request arguments: $(cat /tmp/stub/calls)"
: > /tmp/stub/calls
reason="a; touch /tmp/pwned2 #' \$(touch /tmp/pwned2)"
call request_region "{\"region\":\"us-west\",\"reason\":\"${reason}\"}"
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "region request with a reason"
grep -qF -- "--region us-west --reason a; touch /tmp/pwned2 #' \$(touch /tmp/pwned2)" /tmp/stub/calls ||
	fail "the reason must reach the program as one argument: $(cat /tmp/stub/calls)"
[ ! -e /tmp/pwned2 ] || fail "a reason must never be executed"
: > /tmp/stub/calls
call request_region '{"region":"eu","reason":""}'
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "region request with an empty reason"
grep -qx -- "region-request --state-dir /etc/anixops-mesh --region eu" /tmp/stub/calls ||
	fail "an empty reason must not be passed: $(cat /tmp/stub/calls)"

# Withdrawal.
: > /tmp/stub/calls
call withdraw_region
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "region withdrawal"
grep -qx -- "region-request --state-dir /etc/anixops-mesh --withdraw" /tmp/stub/calls ||
	fail "withdrawal arguments: $(cat /tmp/stub/calls)"

# Exit codes.
for method in request_region withdraw_region; do
	args='{"region":"eu"}'
	[ "${method}" = withdraw_region ] && args='{}'
	echo rejected > /tmp/stub/mode
	call "${method}" "${args}"
	[ "$(json /tmp/reply.json '@.result')" = revoked ] || fail "${method}: exit 8 means revoked"
	echo unreachable > /tmp/stub/mode
	call "${method}" "${args}"
	[ "$(json /tmp/reply.json '@.result')" = unreachable ] || fail "${method}: exit 9 means unreachable"
	echo refused > /tmp/stub/mode
	call "${method}" "${args}"
	[ "$(json /tmp/reply.json '@.result')" = refused ] || fail "${method}: exit 10 means refused"
	[ "$(json /tmp/reply.json '@.reason')" = mesh_conflict ] || fail "${method}: panel code passed on"
	echo regions_off > /tmp/stub/mode
	call "${method}" "${args}"
	[ "$(json /tmp/reply.json '@.result')" = regions_off ] || fail "${method}: exit 2 regions_off"
	echo failing > /tmp/stub/mode
	call "${method}" "${args}"
	[ "$(json /tmp/reply.json '@.result')" = error ] || fail "${method}: another exit 2 is an error"
	[ "$(json /tmp/reply.json '@.error')" = usage ] || fail "${method}: error kind passed on"
	if grep -q 'anixops-mesh' /tmp/reply.json; then
		fail "${method}: the detail (a path) must not reach the page"
	fi
done
echo ok > /tmp/stub/mode

# A program without the command.
cp /usr/bin/anixops-mesh /tmp/stub/with-region
sed -i 's/,"region-request"//' /usr/bin/anixops-mesh
: > /tmp/stub/calls
call status
[ "$(json /tmp/reply.json '@.supported.region_request')" = false ] || fail "no region-request in capabilities"
call request_region '{"region":"eu"}'
[ "$(json /tmp/reply.json '@.result')" = unsupported ] || fail "request without program support"
call withdraw_region
[ "$(json /tmp/reply.json '@.result')" = unsupported ] || fail "withdrawal without program support"
if grep -q '^region-request' /tmp/stub/calls; then
	fail "an unsupported request must not run the program"
fi
cp /tmp/stub/with-region /usr/bin/anixops-mesh
chmod 0755 /usr/bin/anixops-mesh

# Not enrolled.
rm /etc/anixops-mesh/token
call request_region '{"region":"eu"}'
[ "$(json /tmp/reply.json '@.result')" = not_enrolled ] || fail "region request without token"
call withdraw_region
[ "$(json /tmp/reply.json '@.result')" = not_enrolled ] || fail "region withdrawal without token"

# The enrollment runs in the background (a detached job, completed lazily by
# status) and must be ended when it takes too long; other calls are answered
# meanwhile.
# Strict bounds on native jobs; the emulated ones are slower.
if [ "${native}" = 1 ]; then
	quick=5
else
	quick=25
fi
# timed_ok SECONDS COMMAND...: the command succeeds within SECONDS.
timed_ok() {
	limit="$1"
	shift
	t0="$(date +%s)"
	"$@" > /tmp/quick.out 2>&1 || fail "$* failed: $(cat /tmp/quick.out)"
	[ "$(($(date +%s) - t0))" -le "${limit}" ] || fail "$* took more than ${limit} s while the program ran"
}
# wait_slow: the stand-in has started (it records its pid).
wait_slow() {
	tries=0
	until [ -s /tmp/stub/slowpid ]; do
		tries=$((tries + 1))
		[ "${tries}" -lt 30 ] || fail "the slow program did not start"
		sleep 1
	done
}
# gone PID: the process has ended and been reaped.
gone() {
	[ ! -d "/proc/$1" ]
}
no_leftovers() {
	if ls -d /var/run/anixops-mesh/enroll.* > /dev/null 2>&1; then
		for left in /var/run/anixops-mesh/enroll.*; do
			echo "--- ${left}:"
			ls -l "${left}"
		done
		fail "task directories left behind: $(ls /var/run/anixops-mesh)"
	fi
	ls /tmp/anixops-mesh-enroll.* > /dev/null 2>&1 && fail "credential files left behind"
	return 0
}
enroll_args='{"control":"https://panel.example.com","token":"mse_slow"}'

# (a) An enrollment of 70 s (longer than one panel request) is within the
# program's own worst case, so it is not killed: enroll returns
# started at once, status reports the task, and the run ends with ok.
rm -f /tmp/stub/slowpid
echo slow70 > /tmp/stub/mode
start="$(date +%s)"
timed_ok "${quick}" ubus call luci.anixops-mesh enroll "${enroll_args}"
cp /tmp/quick.out /tmp/reply.json
[ "$(json /tmp/reply.json '@.result')" = started ] || fail "enroll must return started at once: $(cat /tmp/reply.json)"
wait_slow
echo ok > /tmp/stub/mode
slow_pid="$(cat /tmp/stub/slowpid)"
# (b) other calls are answered at once, the enrollment's included.
timed_ok "${quick}" ubus call luci.anixops-mesh status '{}'
[ "$(json /tmp/quick.out '@.enrolled')" != "" ] || fail "status during a slow enroll must answer"
[ "$(json /tmp/quick.out '@.enroll_task.state')" = running ] || fail "status must report the running enrollment: $(cat /tmp/quick.out)"
timed_ok "${quick}" ubus call luci.anixops-mesh lan_networks '{}'
timed_ok "${quick}" ubus call session list '{}'
# A second enrollment is refused while one runs.
t0="$(date +%s)"
ubus call luci.anixops-mesh enroll "${enroll_args}" > /tmp/reply.json || fail "second enroll call failed"
[ "$(json /tmp/reply.json '@.result')" = busy ] || fail "a second concurrent enroll must be busy: $(cat /tmp/reply.json)"
[ "$(($(date +%s) - t0))" -le "${quick}" ] || fail "busy must be answered at once"
[ "$(grep -c '^enroll' /tmp/stub/calls)" -ge 1 ] || fail "the first enroll must have run"
[ -d "/proc/${slow_pid}" ] || fail "the slow program must still be running while the others are answered"
# The age of the task is counted in seconds since boot, never by the wall
# clock (NTP moves it far forward soon after boot). rpcd restarts and finds
# a start time that is a wall-clock value, far from the seconds since boot:
# it takes the task over from now, and the running program is not killed.
task_dir=
for d in /var/run/anixops-mesh/enroll.*; do
	[ -d "${d}" ] && task_dir="${d}"
done
[ -n "${task_dir}" ] && [ -f "${task_dir}/STARTED" ] || fail "the running enrollment must have its task directory"
task_dir="$(cd "${task_dir}" && pwd -P)"
[ -f "${task_dir}/RC.tmp" ] && [ ! -e "${task_dir}/RC" ] || fail "the supervisor must reserve the result file before waiting for the child"
for fd in /proc/"${slow_pid}"/fd/*; do
	case "$(readlink "${fd}")" in
		"${task_dir}/PID.tmp"|"${task_dir}/PID"|"${task_dir}/RC.tmp") fail "the enrollment program inherited a supervisor descriptor" ;;
	esac
done
kill "$(pidof rpcd)"
sleep 1
date +%s > "${task_dir}/STARTED"
rpcd &
tries=0
until ubus list luci.anixops-mesh > /dev/null 2>&1; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "rpcd did not come back"
	sleep 1
done
timed_ok "${quick}" ubus call luci.anixops-mesh status '{}'
[ "$(json /tmp/quick.out '@.enroll_task.state')" = running ] || fail "after an rpcd restart the enrollment must be taken over as running: $(cat /tmp/quick.out)"
[ -d "/proc/${slow_pid}" ] || fail "a wall-clock start time must not get the running program killed"
poll_enroll 240
elapsed="$(($(date +%s) - start))"
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "a run of 70 s must complete, not be killed: $(cat /tmp/reply.json)"
[ "${elapsed}" -ge 65 ] || fail "the stand-in runs 70 s (took ${elapsed} s)"
gone "${slow_pid}" || fail "the slow program must have ended"
no_leftovers
# The guard is released: the next enrollment runs.
enroll_and_wait "${enroll_args}"
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "enroll after a long run"
no_leftovers

# (c) The limit of an enrollment is 180 s, the program's worst case plus a
# margin: a hanging one is killed then, its result is a timeout, nothing is
# left behind. It takes three minutes, so native jobs only.
if [ "${native}" = 1 ]; then
	rm -f /tmp/stub/slowpid
	echo slow > /tmp/stub/mode
	start="$(date +%s)"
	timed_ok "${quick}" ubus call luci.anixops-mesh enroll "${enroll_args}"
	cp /tmp/quick.out /tmp/reply.json
	[ "$(json /tmp/reply.json '@.result')" = started ] || fail "enroll must return started at once: $(cat /tmp/reply.json)"
	wait_slow
	echo ok > /tmp/stub/mode
	slow_pid="$(cat /tmp/stub/slowpid)"
	ls /tmp/anixops-mesh-enroll.* > /dev/null 2>&1 || fail "the credential file must exist while the program runs"
	supervisor="$(proc_field "${slow_pid}" PPid)"
	task_dir="$(readlink "/proc/${supervisor}/cwd")"
	task_root="$(cd /var/run/anixops-mesh && pwd -P)"
	case "${task_dir}" in
		"${task_root}"/enroll.??????) ;;
		*) fail "the enrollment supervisor must have its private task directory" ;;
	esac
	[ "$(readlink "/proc/${supervisor}/fd/9")" = "${task_dir}/RC.tmp" ] || fail "the enrollment supervisor must own the result descriptor"
	resume_supervisor() {
		case "$(readlink "/proc/${supervisor}/fd/9" 2>/dev/null)" in
			"${task_dir}/RC.tmp"|"${task_dir}/RC.tmp (deleted)") kill -CONT "${supervisor}" || true ;;
		esac
	}
	trap resume_supervisor EXIT
	kill -STOP "${supervisor}"
	while [ ! -f "${task_dir}/TIMEOUT" ]; do
		timed_ok "${quick}" ubus call luci.anixops-mesh status '{}'
		[ "$(json /tmp/quick.out '@.enroll_task.state')" = running ] || fail "timeout must stay busy until the stopped supervisor reaps the child"
		[ "$(($(date +%s) - start))" -lt 240 ] || fail "timeout was not recorded"
		[ -f "${task_dir}/TIMEOUT" ] || sleep 2
	done
	[ "$(cut -d ' ' -f 1 "${task_dir}/TIMEOUT")" = "${slow_pid}" ] || fail "timeout must record the actual enrollment process"
	! ls /tmp/anixops-mesh-enroll.* > /dev/null 2>&1 || fail "the credential must be removed at timeout"
	[ ! -e "${task_dir}/RC" ] || fail "the stopped supervisor has not published a result"
	kill "$(pidof rpcd)"
	sleep 1
	rpcd &
	tries=0
	until ubus list luci.anixops-mesh > /dev/null 2>&1; do
		tries=$((tries + 1))
		[ "${tries}" -lt 20 ] || fail "rpcd did not come back during timeout"
		sleep 1
	done
	timed_ok "${quick}" ubus call luci.anixops-mesh enroll "${enroll_args}"
	[ "$(json /tmp/quick.out '@.result')" = busy ] || fail "a cancelled enrollment must stay busy after rpcd restarts while it is being reaped"
	resume_supervisor
	trap - EXIT
	poll_enroll "$((240 - ($(date +%s) - start)))"
	elapsed="$(($(date +%s) - start))"
	[ "$(json /tmp/reply.json '@.result')" = timeout ] || fail "a run over the limit must be a timeout: $(cat /tmp/reply.json)"
	[ "${elapsed}" -ge 175 ] || fail "the limit of 180 s must be waited for (took ${elapsed} s)"
	gone "${slow_pid}" || fail "the program must be killed and reaped after the timeout"
	no_leftovers
	enroll_and_wait "${enroll_args}"
	[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "enroll after a timeout"
	no_leftovers
fi

echo ok > /tmp/stub/mode
call status
[ "$(json /tmp/reply.json '@.service.result')" = ok ] || fail "status after a timeout"
no_leftovers
stub_remove
end

# The web interface's enrollment with the real program: rpcd (root) writes
# the credential to a 0600 file, creates the state directory for the service
# user, and the program that runs becomes that user; everything it writes is
# the service user's. A wrapper gives `enroll` the test panel's authority
# (rpcd passes none).
step "LuCI enrollment runs the program as the service user"
cp /usr/bin/anixops-mesh /tmp/real-mesh
cat > /usr/bin/anixops-mesh <<'EOF'
#!/bin/sh
if [ "$1" = enroll ]; then
	exec /tmp/real-mesh "$@" --ca-file /tmp/panel-ca.pem
fi
exec /tmp/real-mesh "$@"
EOF
chmod 0755 /usr/bin/anixops-mesh
cp "${PANEL_CA}" /tmp/panel-ca.pem
chmod 0644 /tmp/panel-ca.pem
rm -rf /etc/anixops-mesh
enroll_and_wait "{\"control\":\"${PANEL_URL}\",\"token\":\"mse_real-test\",\"regions\":true}"
[ "$(json /tmp/reply.json '@.result')" = ok ] || fail "LuCI enrollment with the real program: $(cat /tmp/reply.json)"
[ "$(owner /etc/anixops-mesh)" = "${svc_owner}" ] || fail "the state directory rpcd makes must belong to the service user (is $(owner /etc/anixops-mesh))"
case "$(ls -ld /etc/anixops-mesh)" in
	drwx------*) ;;
	*) fail "the state directory rpcd makes must be 0700" ;;
esac
for file in device.json token config.json; do
	[ -f "/etc/anixops-mesh/${file}" ] || fail "enrollment did not write ${file}"
done
[ -z "$(not_owned /etc/anixops-mesh "${svc_owner}")" ] || fail "everything the enrollment wrote must belong to the service user: $(not_owned /etc/anixops-mesh "${svc_owner}")"
[ "$(cat /etc/anixops-mesh/token)" = msd_real-test-token ] || fail "device token saved"
ls /tmp/anixops-mesh-enroll.* > /dev/null 2>&1 && fail "the credential file must be removed"
call status
[ "$(json /tmp/reply.json '@.enrolled')" = true ] || fail "enrolled after the LuCI enrollment"
[ "$(json /tmp/reply.json '@.regions')" = true ] || fail "regions on after enrolling with them (read by device-config)"
if grep -q 'device_key' /tmp/reply.json; then
	fail "status must not return the device key"
fi
cp /tmp/real-mesh /usr/bin/anixops-mesh
chmod 0755 /usr/bin/anixops-mesh
rm -f /tmp/real-mesh
uci set anixops-mesh.main.control=''
uci commit anixops-mesh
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
# an access network that must add nothing. The program re-validates the
# file (device-config), so every network has the fields the panel sends;
# the invalid listen and subnet values are ones the program does not check
# and the firewall ignores.
cat > /etc/anixops-mesh/config.json <<'EOF'
{"data":{"networks":[
 {"id":"eu","name":"mesh-eu","kind":"managed","secret":"ci-firewall-secret-eu","secure_mode":true,"address":"10.150.1.1/16","role":"full","listen":[{"transport":"tcp","port":11010},{"transport":"udp"},{"transport":"sctp","port":1},{"transport":"tcp","port":70000}],
  "subnets":{"accept":[],"advertise":["192.168.1.0/24","192.168.3.0/25","192.168.9.0/24","192.168.2.0/24; drop","300.1.1.0/24"]}},
 {"id":"us","name":"mesh-us","kind":"managed","secret":"ci-firewall-secret-us","secure_mode":true,"address":"10.151.1.1/16","role":"access","listen":[{"transport":"tcp","port":12000}],"subnets":{"accept":[],"advertise":["10.9.0.0/16"]}}
]}}
EOF
# The service user owns the directory (the program reads config.json as
# that user, the firewall script never opens it itself).
chown -R -h "${svc_owner}" /etc/anixops-mesh
as_service /etc/anixops-mesh/config.json
# edit_config EXPRESSION: sed on config.json, the result the service user's.
edit_config() {
	sed "$1" /etc/anixops-mesh/config.json > /tmp/config.edit
	cat /tmp/config.edit > /etc/anixops-mesh/config.json
	as_service /etc/anixops-mesh/config.json
}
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
edit_config 's/"role":"full"/"role":"access"/'
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_[a-z0-9_]*=rule$')" = 1 ] || fail "access node keeps only the ping rule"
[ "$(uci -q get firewall.anixmesh_ping)" = rule ] || fail "access node keeps the ping rule"
[ "$(uci -q get firewall.anixmesh)" = zone ] || fail "zone kept"
edit_config 's/"role":"access"/"role":"full"/'
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
# A firewall that does not reload is a failure, not a success.
edit_config 's/"role":"full"/"role":"access"/'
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
edit_config 's/"role":"access"/"role":"full"/'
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
as_service /etc/anixops-mesh/config.json
tries=0
until [ -e /var/run/anixops-mesh/firewall-failed ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "repeated failures did not close the mesh"
	sleep 1
done
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_')" = 0 ] || fail "failing closed removes every rule"
cp /tmp/config.json.good /etc/anixops-mesh/config.json
as_service /etc/anixops-mesh/config.json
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
[ -z "$(not_owned /etc/anixops-mesh "${svc_owner}")" ] || fail "the firewall run must not change the state directory's owners"
[ ! -e /var/run/anixops-mesh/device-config.json ] || fail "the firewall run left device-config's output behind"

# The service user can put a link, a pipe or a huge file in place of
# config.json. The firewall (root) gets the configuration only from the
# program, which refuses all three: the sync fails, in bounded time, and
# nothing of the link's target appears.
config=/etc/anixops-mesh/config.json
cp "${config}" /tmp/config.json.keep
attack() { # KIND: replace config.json by it
	rm -f "${config}"
	case "$1" in
		link) ln -s /etc/shadow "${config}" ;;
		fifo) mkfifo "${config}" ;;
		big) head -c 1100000 /dev/zero | tr '\0' ' ' > "${config}" ;;
	esac
	chown -h "${svc_owner}" "${config}"
}
for kind in link fifo big; do
	attack "${kind}"
	started="$(date +%s)"
	code=0
	/usr/libexec/anixops-mesh/firewall sync > /tmp/attack.out 2> /tmp/attack.err || code=$?
	elapsed=$(($(date +%s) - started))
	[ "${code}" != 0 ] || fail "a ${kind} in place of config.json must fail the firewall sync"
	[ "${elapsed}" -lt 30 ] || fail "a ${kind} in place of config.json hung the firewall sync for ${elapsed} s"
	if cat /tmp/attack.out /tmp/attack.err | grep -q 'root:'; then
		fail "a ${kind} in place of config.json leaked the target's content"
	fi
	grep -q 'device-config' /tmp/attack.err || fail "the failure must name device-config (${kind}): $(cat /tmp/attack.err)"
done
# Repeated failures close the mesh (the watcher's fail-closed path) for a
# pipe as for an unreadable file.
cp /tmp/config.json.keep "${config}"
as_service "${config}"
ANIXOPS_MESH_FIREWALL_INTERVAL=1 /usr/libexec/anixops-mesh/firewall watch &
watcher=$!
tries=0
until [ "$(uci -q get firewall.anixmesh_wan_tcp_11010)" = rule ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "watcher did not sync"
	sleep 1
done
attack fifo
tries=0
until [ -e /var/run/anixops-mesh/firewall-failed ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 40 ] || fail "a pipe in place of config.json did not close the mesh"
	sleep 1
done
[ "$(uci show firewall | grep -c '^firewall\.anixmesh_')" = 0 ] || fail "failing closed removes every rule"
rm -f "${config}"
cp /tmp/config.json.keep "${config}"
as_service "${config}"
tries=0
while [ -e /var/run/anixops-mesh/firewall-failed ]; do
	tries=$((tries + 1))
	[ "${tries}" -lt 20 ] || fail "a successful sync did not reopen the mesh"
	sleep 1
done
kill -TERM "${watcher}"
wait "${watcher}" || true
rm -f /tmp/config.json.keep /tmp/attack.out /tmp/attack.err
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
end

step "The firewall's configuration reader is bounded in time"
# A program that does not return (a stuck device-config) must not hang the
# watcher: the run is killed after 20 s and counts as a failed sync. With
# BusyBox's timeout where the image has it, and with the shell's own timer
# where it has not (23.05 has none by default): both are run.
stub_install
echo hang > /tmp/stub/mode
bounded_run() { # WHAT PATH
	started="$(date +%s)"
	code=0
	PATH="$2" /usr/libexec/anixops-mesh/firewall sync > /tmp/hang.out 2> /tmp/hang.err || code=$?
	elapsed=$(($(date +%s) - started))
	[ "${code}" != 0 ] || fail "$1: a device-config that hangs must fail the sync"
	[ "${elapsed}" -ge 15 ] || fail "$1: the sync failed after ${elapsed} s without waiting for the program"
	[ "${elapsed}" -lt 60 ] || fail "$1: the sync took ${elapsed} s with a program that hangs"
	grep -q 'device-config failed' /tmp/hang.err || fail "$1: the failure must be reported: $(cat /tmp/hang.err)"
}
if command -v timeout > /dev/null 2>&1; then
	echo "this image has timeout"
	bounded_run "with timeout" "${PATH}"
else
	echo "this image has no timeout"
fi
# A PATH without timeout: the shell's own timer.
rm -rf /tmp/nobin
mkdir /tmp/nobin
for dir in /usr/sbin /usr/bin /sbin /bin; do
	for file in "${dir}"/*; do
		name="${file##*/}"
		if [ "${name}" != timeout ] && [ ! -e "/tmp/nobin/${name}" ]; then
			ln -s "${file}" "/tmp/nobin/${name}"
		fi
	done
done
[ -z "$(env PATH=/tmp/nobin sh -c 'command -v timeout' 2> /dev/null || true)" ] || fail "the test path must not have timeout"
bounded_run "without timeout" /tmp/nobin
# Both paths still give the configuration of a program that answers.
echo ok > /tmp/stub/mode
PATH=/tmp/nobin /usr/libexec/anixops-mesh/firewall sync || fail "the sync without timeout must succeed with a program that answers"
/usr/libexec/anixops-mesh/firewall sync || fail "the sync must succeed with a program that answers"
stub_remove
rm -rf /tmp/nobin /tmp/hang.out /tmp/hang.err
end

step "Run directory guard of the firewall"
# The service user's home is the run directory; the root-side firewall must
# refuse it unless it is a real directory of root that only root can write.
run_dir=/var/run/anixops-mesh
run_guard() {
	code=0
	/usr/libexec/anixops-mesh/firewall sync > /tmp/rd.out 2> /tmp/rd.err || code=$?
	[ "${code}" != 0 ] || fail "$1: the firewall sync must fail closed"
	grep -q "${run_dir}" /tmp/rd.err || { cat /tmp/rd.err; fail "$1: the message must name the run directory"; }
}
rm -rf /tmp/rd.real
mv "${run_dir}" /tmp/rd.real
ln -s /tmp/rd.real "${run_dir}"
run_guard "run directory as a link"
rm -f "${run_dir}"
mkdir -m 0755 "${run_dir}"
chown 45678:45678 "${run_dir}"
run_guard "run directory of another user"
if [ "${native}" = 1 ]; then
	chown anixops-mesh:anixops-mesh "${run_dir}"
	run_guard "run directory of the service user"
fi
chown 0:0 "${run_dir}"
chmod 0775 "${run_dir}"
run_guard "run directory writable by the group"
chmod 0757 "${run_dir}"
run_guard "run directory writable by everybody"
chmod 0755 "${run_dir}"
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync with a sound run directory"
rm -rf "${run_dir}"
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync must create a missing run directory"
# shellcheck disable=SC2012 # BusyBox find has no -printf
created="$(ls -lnd "${run_dir}" | while read -r mode _ owner _; do echo "${mode} ${owner}"; done)"
[ "${created}" = "drwxr-xr-x 0" ] || fail "a created run directory must be 0755 of root, got ${created}"
rm -rf /tmp/rd.real /tmp/rd.out /tmp/rd.err
end

step "Translations through the web interface's catalog loader"
ucode "${pkg_dir}/i18n-check.uc" || fail "translations"
end

step "Reinstall keeps the configuration"
uci set anixops-mesh.main.control=https://kept.example.com
uci commit anixops-mesh
mkdir -p /etc/anixops-mesh
echo msd_test > /etc/anixops-mesh/token
as_service /etc/anixops-mesh/token
pm_reinstall || fail "reinstall failed"
[ "$(uci -q get anixops-mesh.main.control)" = https://kept.example.com ] || fail "configuration replaced on reinstall"
# docs/deploy/openwrt.md: opkg's forced reinstall removes the package first
# (the device identity goes with it); apk fix --reinstall replaces the files
# only and keeps it.
case "${format}" in
	ipk)
		[ ! -e /etc/anixops-mesh/token ] || fail "opkg --force-reinstall must remove the device identity"
		# The directory is made again for the service user.
		[ "$(owner /etc/anixops-mesh)" = "${svc_owner}" ] || fail "state directory after a reinstall must belong to the service user"
		;;
	apk) [ -s /etc/anixops-mesh/token ] || fail "apk fix --reinstall must keep the device identity" ;;
esac
[ "$(uci -q get firewall.anixmesh)" = zone ] || fail "mesh zone after reinstall"
end

step "Upgrade keeps the device"
prev_version="$(pm_version anixops-mesh)"
prev_luci_version="$(pm_version luci-app-anixops-mesh)"
[ -n "${prev_version}" ] && [ "${prev_version}" != 99.0.0-r1 ] || fail "version before the upgrade (got ${prev_version})"
mkdir -p /etc/anixops-mesh
echo msd_test > /etc/anixops-mesh/token
echo '{}' > /etc/anixops-mesh/device.json
as_service /etc/anixops-mesh/token /etc/anixops-mesh/device.json
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync"
# shellcheck disable=SC2086 # two file names
pm_install ${next_pkgs} || fail "upgrade failed"
[ "$(pm_version anixops-mesh)" = 99.0.0-r1 ] || fail "upgraded version (got $(pm_version anixops-mesh))"
[ "$(pm_version luci-app-anixops-mesh)" = 99.0.0-r1 ] || fail "upgraded web interface"
[ "$(cat /etc/anixops-mesh/token)" = msd_test ] || fail "device token lost on upgrade"
[ "$(grep -c '^anixops-mesh:' /etc/passwd)" = 1 ] || fail "service user must exist once after the upgrade"
[ "$(id -u anixops-mesh)" = "${svc_uid}" ] || fail "service user's uid changed on upgrade"
[ "$(owner /etc/anixops-mesh)" = "${svc_owner}" ] || fail "state directory must still belong to the service user after the upgrade"
[ -f /etc/anixops-mesh/device.json ] || fail "device key lost on upgrade"
[ "$(uci -q get anixops-mesh.main.control)" = https://kept.example.com ] || fail "configuration replaced on upgrade"
[ "$(uci -q get firewall.anixmesh)" = zone ] || fail "firewall zone lost on upgrade"
ls /etc/rc.d/S95anixops-mesh > /dev/null 2>&1 || fail "init script not enabled after upgrade"
end

# Rollback (docs/deploy/openwrt-acceptance.md): back from the newer version
# to the one installed before, as an administrator does after a bad upgrade.
# The configuration and the device's identity stay, the program runs, and the
# service definition, the firewall zone and the service user are intact. The
# same on the native and the emulated jobs: the identity checks use the
# service user's owner as the earlier steps do.
step "Rollback keeps the device"
echo msd_rollback > /etc/anixops-mesh/token
as_service /etc/anixops-mesh/token
pm_downgrade "${main_pkg}" "${luci_pkg}" || fail "rollback failed"
[ "$(pm_version anixops-mesh)" = "${prev_version}" ] || fail "version after the rollback (got $(pm_version anixops-mesh), want ${prev_version})"
[ "$(pm_version luci-app-anixops-mesh)" = "${prev_luci_version}" ] || fail "web interface version after the rollback (got $(pm_version luci-app-anixops-mesh))"
[ "$(cat /etc/anixops-mesh/token)" = msd_rollback ] || fail "device token lost on rollback"
[ -f /etc/anixops-mesh/device.json ] || fail "device key lost on rollback"
[ "$(grep -c '^anixops-mesh:' /etc/passwd)" = 1 ] || fail "service user must exist once after the rollback"
[ "$(id -u anixops-mesh)" = "${svc_uid}" ] || fail "service user's uid changed on rollback"
[ "$(owner /etc/anixops-mesh)" = "${svc_owner}" ] || fail "state directory must still belong to the service user after the rollback"
[ "$(uci -q get anixops-mesh.main.control)" = https://kept.example.com ] || fail "configuration replaced on rollback"
[ "$(uci -q get firewall.anixmesh)" = zone ] || fail "firewall zone lost on rollback"
ls /etc/rc.d/S95anixops-mesh > /dev/null 2>&1 || fail "init script not enabled after rollback"
/usr/bin/anixops-mesh capabilities | grep -q '"commands"' || fail "program does not run after the rollback"
/usr/libexec/anixops-mesh/firewall sync || fail "firewall sync after the rollback"
for file in /usr/bin/anixops-mesh /etc/init.d/anixops-mesh /usr/libexec/anixops-mesh/service \
	/usr/libexec/anixops-mesh/firewall; do
	[ -x "${file}" ] || fail "${file} missing or not executable after the rollback"
done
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

step "Signed package feed"
[ -n "${FEED_URL:-}" ] && [ -n "${FEED_URL_BAD_INDEX:-}" ] && [ -n "${FEED_URL_BAD_PACKAGE:-}" ] || fail "FEED_URL, FEED_URL_BAD_INDEX and FEED_URL_BAD_PACKAGE must be set"
[ -d /feed-keys/good ] && [ -d /feed-keys/other ] || fail "/feed-keys/good and /feed-keys/other are missing"
# Only the test feed is read: the dependencies are installed, and the
# official lists must not decide the outcome.
rm -rf /tmp/official
mkdir -p /tmp/official
case "${format}" in
	ipk)
		for file in /etc/opkg/distfeeds.conf /etc/opkg/customfeeds.conf; do
			if [ -e "${file}" ]; then
				mv "${file}" /tmp/official/
			fi
		done
		grep -q '^option check_signature' /etc/opkg.conf || fail "opkg must check signatures"
		feed_point() {
			echo "src/gz anixops $1/openwrt/opkg/${arch}" > /etc/opkg/customfeeds.conf
			rm -rf /var/opkg-lists/*
		}
		feed_update() { opkg update; }
		feed_install() { opkg install "$@"; }
		# key_add DIR: the keys of DIR as the manual first-time installation
		# puts them (docs/deploy/openwrt.md); key_drop DIR takes them away.
		key_add() {
			mkdir -p /etc/opkg/keys
			cp "$1"/usign/* /etc/opkg/keys/
		}
		key_drop() {
			for key in "$1"/usign/*; do
				rm -f "/etc/opkg/keys/${key##*/}"
			done
		}
		keyring_files() { ls /etc/opkg/keys/"$(ls /feed-keys/good/usign)"; }
		;;
	apk)
		for file in /etc/apk/repositories /etc/apk/repositories.d/*.list; do
			if [ -e "${file}" ]; then
				mv "${file}" "/tmp/official/${file##*/}"
			fi
		done
		[ -n "$(ls /etc/apk/keys 2> /dev/null)" ] || fail "apk must have keys to check signatures with"
		mkdir -p /etc/apk/repositories.d
		feed_point() {
			echo "$1/openwrt/apk/${arch}/packages.adb" > /etc/apk/repositories.d/customfeeds.list
			rm -rf /var/cache/apk/* /etc/apk/cache/*
		}
		feed_update() { apk update; }
		feed_install() { apk add "$@"; }
		# The manual key has a name of its own: the keyring's file is the
		# package's.
		key_add() {
			for key in "$1"/apk/*.pem; do
				cp "${key}" "/etc/apk/keys/manual-${key##*/}"
			done
		}
		key_drop() {
			for key in "$1"/apk/*.pem; do
				rm -f "/etc/apk/keys/manual-${key##*/}"
			done
		}
		keyring_files() { ls /etc/apk/keys/anixops-mesh-feed.pem; }
		;;
esac

# feed_refused WHAT: neither the list nor the packages may come in.
feed_refused() {
	feed_update > /tmp/feed.out 2>&1 || true
	cat /tmp/feed.out
	if feed_install anixops-mesh luci-app-anixops-mesh > /tmp/feed.out 2>&1; then
		cat /tmp/feed.out
		fail "$1: the installation from the feed must be refused"
	fi
	cat /tmp/feed.out
	! pm_installed anixops-mesh || fail "$1: anixops-mesh was installed"
	! pm_installed luci-app-anixops-mesh || fail "$1: luci-app-anixops-mesh was installed"
}

echo "-- no key of the feed"
feed_point "${FEED_URL}"
feed_refused "no key"
echo "-- the key of another signer"
key_add /feed-keys/other
feed_point "${FEED_URL}"
feed_refused "another signer's key"
key_drop /feed-keys/other

echo "-- the key of the feed, installed by hand"
key_add /feed-keys/good
feed_point "${FEED_URL}"
feed_update || fail "update from the signed feed"
feed_install anixops-mesh luci-app-anixops-mesh || fail "installation from the signed feed"
pm_installed anixops-mesh || fail "anixops-mesh not installed from the feed"
pm_installed luci-app-anixops-mesh || fail "luci-app-anixops-mesh not installed from the feed"
/usr/bin/anixops-mesh capabilities | grep -q '"commands"' || fail "the program from the feed does not run"
pm_remove luci-app-anixops-mesh anixops-mesh || fail "removal of the packages from the feed"

echo "-- the keyring"
feed_install anixops-mesh-keyring || fail "installation of the keyring from the feed"
pm_installed anixops-mesh-keyring || fail "the keyring is not installed"
keyring_files > /dev/null || fail "the keyring did not install the feed's key"
case "${format}" in
	ipk) cmp "/etc/opkg/keys/$(ls /feed-keys/good/usign)" "/feed-keys/good/usign/$(ls /feed-keys/good/usign)" || fail "the keyring's key is not the feed's" ;;
	apk) cmp /etc/apk/keys/anixops-mesh-feed.pem /feed-keys/good/apk/anixops-mesh-feed.pem || fail "the keyring's key is not the feed's" ;;
esac
# The keyring is optional: the programs do not depend on it.
pm_remove anixops-mesh-keyring || fail "removal of the keyring"
case "${format}" in
	ipk) [ ! -e "/etc/opkg/keys/$(ls /feed-keys/good/usign)" ] || fail "the keyring's key is left behind" ;;
	apk) [ ! -e /etc/apk/keys/anixops-mesh-feed.pem ] || fail "the keyring's key is left behind" ;;
esac

echo "-- a tampered index (the key is trusted)"
# opkg's keyring wrote the manual key's file, and took it with it.
key_add /feed-keys/good
feed_point "${FEED_URL_BAD_INDEX}"
feed_refused "tampered index"

echo "-- another package under the feed's file name (the index is the feed's)"
# A valid package (the 99.0.0 upgrade) in place of the feed's: the archive is
# sound, only the digest of the index can refuse it.
feed_point "${FEED_URL_BAD_PACKAGE}"
feed_update || fail "update from the feed with a tampered package"
if feed_install luci-app-anixops-mesh > /tmp/feed.out 2>&1; then
	cat /tmp/feed.out
	fail "a tampered package must be refused"
fi
cat /tmp/feed.out
! pm_installed luci-app-anixops-mesh || fail "the tampered package was installed"
key_drop /feed-keys/good
rm -f /tmp/feed.out
end

echo "OpenWrt ${format} package checks passed"
