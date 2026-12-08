#!/bin/sh
# Runs inside the official OpenWrt 25.12 x86_64 root file system container
# (P11, docs/mesh-e2e.md): installs the release dependencies of the mesh
# package from the release feed, with apk's signature checks on, so that the
# lab installs the package itself offline of the feed's availability. The
# workflow commits the result as an image (openwrt-prepare.sh).
#
# The dependency list and the retry are those of the installation test of
# .github/workflows/openwrt.yml (apps/mesh-node/openwrt/tests/container-test.sh).

set -eu

deps="kmod-tun luci-base rpcd-mod-ucode firewall4 ucode ucode-mod-fs ucode-mod-ubus ucode-mod-uci"

fail() {
	echo "::error::$*"
	exit 1
}

deps_missing() {
	for dep in ${deps}; do
		apk info -e "${dep}" > /dev/null || return 0
	done
	return 1
}

# Signatures of the feed's index are checked against the release keys the
# image ships; nothing here is installed with --allow-untrusted.
[ -n "$(ls /etc/apk/keys 2> /dev/null)" ] || fail "the image has no apk release keys"

attempt=1
while :; do
	# The release feed's server answers some runners with errors now and
	# then: a list or package that failed is tried again as a whole.
	apk update || true
	# kmod-tun's own scripts load the module, which a container cannot do;
	# the packages only have to be present so that ours install.
	# shellcheck disable=SC2086 # one word per package
	apk add ${deps} || true
	deps_missing || break
	[ "${attempt}" -lt 4 ] || break
	echo "the release feed did not answer in full; again in $((attempt * 15)) s"
	sleep $((attempt * 15))
	attempt=$((attempt + 1))
done
for dep in ${deps}; do
	apk info -e "${dep}" > /dev/null || fail "dependency ${dep} not installed"
done

# The lab shares the host kernel: loading fw4's ruleset would rewrite the
# packet filter of the router's namespace, which has no netifd to give the
# zones their devices. The rules the package writes are checked as UCI and
# as fw4's rendering, not loaded (docs/mesh-e2e.md, P11).
# The image was never booted: /var/lock (on the /tmp that boot makes) does
# not exist, and procd's rc.common fails on its lock before it removes the
# start links, so `enabled` fails too and proves nothing. Make the lock
# directory, disable, and check the links themselves.
mkdir -p /var/lock
/etc/init.d/firewall disable
for link in /etc/rc.d/S*firewall /etc/rc.d/K*firewall; do
	if [ -e "${link}" ] || [ -L "${link}" ]; then
		fail "the firewall service must be disabled in the lab image: ${link} is still there"
	fi
done
if /etc/init.d/firewall enabled; then
	fail "the firewall service must be disabled in the lab image"
fi
echo "OpenWrt lab dependencies installed"
