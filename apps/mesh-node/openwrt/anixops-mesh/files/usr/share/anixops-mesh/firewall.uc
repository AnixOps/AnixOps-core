// Firewall rules of the mesh device (docs/deploy/openwrt.md, 防火墙),
// kept in /etc/config/firewall for fw4:
//
//   zone anixmesh   every mesh interface (anixmesh-<n>): input REJECT, so
//                   mesh members reach no service of the router (web
//                   interface, SSH, DNS); output ACCEPT; forward REJECT, so
//                   the router forwards nothing between two mesh networks
//   anixmesh_ping   echo requests from mesh members to the router's mesh
//                   addresses, for path and latency checks
//   anixmesh_wan_*  full node only: the listening ports the panel assigned,
//                   accepted from the upstream zone, nothing else
//   anixmesh_in_*   full node only: mesh to the zone of the interface the
//   anixmesh_out_*  approved advertised subnet is on, to that subnet only,
//                   and from that subnet only back to the mesh
//
// Only rules named anixmesh_* and the zone anixmesh are ever changed.
// Changes an operator has staged but not applied in the web interface
// (/tmp/.uci) are never committed here: libuci applies every staged change
// of a package to whatever cursor loads it, whatever its save directory, so
// the committed files are copied under names nothing stages, changed there
// and written back, and only if the firewall file did not change meanwhile.
// Left over is the moment between that check and the rename (a few
// milliseconds, beside the copy's sync): an operator's commit landing
// exactly then would be lost. Our own runs never overlap: the firewall
// script holds a lock around each one.
// The configuration is the panel's answer as accepted by the program,
// which validated it. The state directory belongs to the service user, who
// could put a link, a pipe or a huge file in place of config.json, so this
// root process never opens a file there: it runs `anixops-mesh
// device-config`, which becomes the service user, reads config.json through
// the directory without following links (regular file, at most 1 MiB) and
// prints only what the rules need (no keys), as JSON. The run is bounded
// in time; a failure or a timeout is a failed sync like an unreadable
// configuration was.
//
//   firewall.uc sync    rules from the configuration (creates the zone)
//   firewall.uc zone    only create the zone (package installation)
//   firewall.uc clear   remove the rules (the zone stays)
//   firewall.uc remove  remove the rules and the zone (package removal)
//
// Exit code 0 on success, 1 when the rules could not be brought in step;
// every failure is printed to stderr with its reason.

'use strict';

import { readfile, writefile, rename, stat, lstat, popen, unlink } from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const STATE_DIR = '/etc/anixops-mesh';
const PROGRAM = '/usr/bin/anixops-mesh';
// Seconds device-config may take before it is killed (it only reads one
// small file; it never waits for a panel).
const CONFIG_TIMEOUT = 20;
const RUN_DIR = '/var/run/anixops-mesh';
const FIREWALL = '/etc/config/firewall';
const NETWORK = '/etc/config/network';
// The copies' package names: never staged by anything else.
const FW = 'anixops_mesh_firewall';
const NET = 'anixops_mesh_network';
// Present from the moment new rules are written until the firewall has
// loaded them: a sync that finds nothing to change still reloads then.
const PENDING = `${RUN_DIR}/firewall-reload-pending`;
// The output of device-config, in a root-owned directory.
const CONFIG_OUT = `${RUN_DIR}/device-config.json`;
// Present while the firewall is disabled and that has been reported once.
const DISABLED = `${RUN_DIR}/firewall-disabled`;
// Each run's copy before it replaces the firewall file: beside /etc/config,
// not in it, so that no package of that name ever shows.
const TEMP = '/etc/.anixops-mesh-firewall';
const ZONE = 'anixmesh';
const PREFIX = 'anixmesh_';
// The mesh module's listening port when the panel gives none.
const DEFAULT_PORT = 11010;

function fail(reason) {
	warn(`firewall: ${reason}\n`);
	return 1;
}

// a.b.c.d/n (no leading zeros) → { n, prefix }, or null.
function parse_cidr(text) {
	if (type(text) != 'string')
		return null;
	const m = match(text, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\/([0-9]{1,2})$/);
	if (!m)
		return null;
	let n = 0;
	for (let i = 1; i <= 4; i++) {
		if (+m[i] > 255 || (length(m[i]) > 1 && substr(m[i], 0, 1) == '0'))
			return null;
		n = n * 256 + +m[i];
	}
	const prefix = +m[5];
	if (prefix > 32)
		return null;
	return { n, prefix };
}

function network_of(n, prefix) {
	const size = 1 << (32 - prefix);
	return n - (n % size);
}

// An advertised subnet the rules accept: prefix 8–32.
function valid_cidr(text) {
	const parsed = parse_cidr(text);
	return parsed != null && parsed.prefix >= 8;
}

// 255.255.255.0 → 24; null when not a netmask.
function mask_prefix(mask) {
	const parsed = parse_cidr(`${mask}/32`);
	if (!parsed)
		return null;
	for (let prefix = 0; prefix <= 32; prefix++)
		if (parsed.n == 4294967296 - (1 << (32 - prefix)))
			return prefix;
	return null;
}

// The router's IPv4 networks as { interface, n, prefix }: from netifd when
// it answers (the addresses in use, DHCP included), otherwise from the
// static addresses in /etc/config/network.
function interface_networks(uci) {
	const out = [];
	const bus = connect();
	const dump = bus?.call('network.interface', 'dump');
	if (type(dump?.interface) == 'array') {
		for (let iface in dump.interface) {
			if (!iface.up || iface.interface == 'loopback')
				continue;
			for (let addr in iface['ipv4-address'] ?? []) {
				const parsed = parse_cidr(`${addr.address}/${addr.mask}`);
				if (parsed)
					push(out, { interface: iface.interface, n: parsed.n, prefix: parsed.prefix });
			}
		}
		return { networks: out, upstream: default_route_interfaces(dump.interface) };
	}
	uci.load(NET);
	uci.foreach(NET, 'interface', function(section) {
		const name = section['.name'];
		if (name == 'loopback' || section.proto != 'static')
			return;
		let addrs = section.ipaddr;
		if (type(addrs) != 'array')
			addrs = addrs == null ? [] : [ addrs ];
		for (let addr in addrs) {
			let parsed = parse_cidr(addr);
			if (!parsed && section.netmask != null) {
				const prefix = mask_prefix(section.netmask);
				if (prefix != null)
					parsed = parse_cidr(`${addr}/${prefix}`);
			}
			if (parsed)
				push(out, { interface: name, n: parsed.n, prefix: parsed.prefix });
		}
	});
	return { networks: out, upstream: null };
}

// Interfaces holding an IPv4 default route (netifd's view).
function default_route_interfaces(interfaces) {
	const out = [];
	for (let iface in interfaces) {
		if (!iface.up)
			continue;
		for (let route in iface.route ?? [])
			if (route.target == '0.0.0.0' && +route.mask == 0)
				push(out, iface.interface);
	}
	return out;
}

// Firewall zone of each network interface.
function interface_zones(uci) {
	const zones = {};
	uci.foreach(FW, 'zone', function(section) {
		if (section.name == null || section.name == ZONE)
			return;
		let networks = section.network;
		if (type(networks) != 'array')
			networks = networks == null ? [] : split(networks, /\s+/);
		for (let network in networks)
			if (!zones[network])
				zones[network] = section.name;
	});
	return zones;
}

// The zone of the interface whose network holds the subnet (the most
// specific one), or null.
function subnet_zone(cidr, networks, zones) {
	const subnet = parse_cidr(cidr);
	let best = null;
	for (let net in networks) {
		if (subnet.prefix < net.prefix || network_of(subnet.n, net.prefix) != network_of(net.n, net.prefix))
			continue;
		if (!zones[net.interface])
			continue;
		if (best == null || net.prefix > best.prefix)
			best = net;
	}
	return best ? zones[best.interface] : null;
}

// Zones the listening ports are opened from: those of the interfaces with
// the default route; without netifd, the zone named wan.
function upstream_zones(uci, upstream, zones) {
	const out = [];
	if (upstream != null) {
		for (let iface in upstream)
			if (zones[iface] && index(out, zones[iface]) < 0)
				push(out, zones[iface]);
		return out;
	}
	let wan = false;
	uci.foreach(FW, 'zone', function(section) {
		if (section.name == 'wan')
			wan = true;
	});
	return wan ? [ 'wan' ] : [];
}

// `device-config` run with a time limit, its standard output written to
// CONFIG_OUT (a file: nothing a stuck child still holds can block the
// reading). BusyBox's `timeout` is used when the image has it; otherwise
// the program runs in the background beside a timer that kills it, and the
// shell waits for it. Standard error stays ours, for the log. The exit code
// is the program's, 137 or 143 when it was killed.
function run_device_config() {
	const command = `${PROGRAM} device-config --state-dir ${STATE_DIR}`;
	const bounded = `if command -v timeout > /dev/null 2>&1; then ` +
		`timeout -s KILL ${CONFIG_TIMEOUT} ${command} > ${CONFIG_OUT}; ` +
		`else ` +
		`${command} > ${CONFIG_OUT} & p=$!; ` +
		`( sleep ${CONFIG_TIMEOUT}; kill -KILL $p 2> /dev/null ) > /dev/null 2>&1 & k=$!; ` +
		`wait $p; c=$?; kill $k 2> /dev/null; exit $c; fi`;
	unlink(CONFIG_OUT);
	return system(bounded);
}

// The configuration from device-config, or null (with the reason printed).
function read_config() {
	// No state directory at all (nothing enrolled yet): no configuration.
	if (lstat(STATE_DIR) == null)
		return { data: { networks: [] } };
	if (!stat(PROGRAM)) {
		fail(`${PROGRAM} is missing`);
		return null;
	}
	const code = run_device_config();
	const text = code == 0 ? readfile(CONFIG_OUT, 4194304) : null;
	unlink(CONFIG_OUT);
	if (code != 0) {
		fail(`device-config failed (exit code ${code}; killed after ${CONFIG_TIMEOUT} s when it hangs)`);
		return null;
	}
	if (text == null) {
		fail('the output of device-config cannot be read');
		return null;
	}
	try {
		return json(text);
	}
	catch (e) {
		fail('the output of device-config is not valid JSON');
		return null;
	}
}

// The rules the configuration asks for, or null (with the reason printed)
// when the configuration cannot be read. No configuration yet (not
// enrolled) asks for none.
function desired_rules(uci) {
	const rules = {};
	rules[`${PREFIX}ping`] = {
		name: 'AnixOps-Mesh-ping',
		src: ZONE,
		proto: 'icmp',
		icmp_type: 'echo-request',
		family: 'ipv4',
		target: 'ACCEPT'
	};
	const doc = read_config();
	if (doc == null)
		return null;
	const networks = doc?.data?.networks;
	if (type(networks) != 'array') {
		fail('device-config returned no network list');
		return null;
	}
	const full = filter(networks, (network) => network?.role == 'full');
	if (!length(full))
		return rules;

	const found = interface_networks(uci);
	const zones = interface_zones(uci);
	const upstream = upstream_zones(uci, found.upstream, zones);
	for (let network in full) {
		for (let listen in (type(network.listen) == 'array' ? network.listen : [])) {
			const proto = listen?.transport;
			const port = listen?.port ?? DEFAULT_PORT;
			if ((proto != 'tcp' && proto != 'udp') || type(port) != 'int' || port < 1 || port > 65535)
				continue;
			if (!length(upstream))
				warn(`firewall: no upstream zone found; ${proto} port ${port} stays closed\n`);
			for (let zone in upstream) {
				const id = zone == 'wan' ? '' : `${replace(lc(zone), /[^a-z0-9_]/g, '_')}_`;
				rules[`${PREFIX}wan_${id}${proto}_${port}`] = {
					name: `AnixOps-Mesh-${proto}-${port}`,
					src: zone,
					proto,
					dest_port: `${port}`,
					target: 'ACCEPT'
				};
			}
		}
		const advertise = network.subnets?.advertise;
		for (let cidr in (type(advertise) == 'array' ? advertise : [])) {
			if (!valid_cidr(cidr))
				continue;
			const zone = subnet_zone(cidr, found.networks, zones);
			if (zone == null) {
				// Never guessed: an unknown zone leaves the subnet closed.
				warn(`firewall: ${cidr} is on no interface of a firewall zone; not forwarded\n`);
				continue;
			}
			const id = replace(cidr, /[.\/]/g, '_');
			rules[`${PREFIX}in_${id}`] = {
				name: `AnixOps-Mesh-to-${cidr}`,
				src: ZONE,
				dest: zone,
				dest_ip: cidr,
				proto: 'all',
				target: 'ACCEPT'
			};
			rules[`${PREFIX}out_${id}`] = {
				name: `AnixOps-Mesh-from-${cidr}`,
				src: zone,
				src_ip: cidr,
				dest: ZONE,
				proto: 'all',
				target: 'ACCEPT'
			};
		}
	}
	return rules;
}

// A section holds exactly these options (UCI's own .keys aside).
function same(section, options) {
	for (let key in keys(section))
		if (substr(key, 0, 1) != '.' && section[key] != options[key])
			return false;
	for (let key in keys(options))
		if (section[key] != options[key])
			return false;
	return true;
}

// The firewall file replaced by CONTENT in one rename, with the mode and
// owner kept; false (with the reason printed) leaves it as it was. The copy
// is synced to the flash and then read back (from the page cache: this
// catches a short or cut-off write, as on a full overlay; the sync is what
// puts it on the flash), so that no cut-off file ever takes its place.
function replace_firewall(content) {
	const out = popen(`mktemp ${TEMP}.XXXXXX`, 'r');
	const temp = trim(out?.read('all') ?? '');
	out?.close();
	if (temp == '') {
		fail(`no temporary file beside ${FIREWALL}`);
		return false;
	}
	let ok = system([ 'cp', '-p', FIREWALL, temp ]) == 0 &&
		writefile(temp, content) == length(content);
	if (ok) {
		system([ 'sync' ]);
		ok = readfile(temp) == content;
	}
	// Set before the rename: a run that stops between the rename and the
	// reload still leaves the reload to the next one.
	ok = ok && writefile(PENDING, '') != null && rename(temp, FIREWALL);
	if (!ok) {
		unlink(temp);
		fail(`${FIREWALL} cannot be written (is the overlay full?); left as it was`);
		return false;
	}
	system([ 'sync' ]);
	return true;
}

// Loads the firewall file into the firewall. A disabled firewall loads it
// when it is enabled; that is reported once while it stays disabled.
function reload() {
	if (system('/etc/init.d/firewall enabled') != 0) {
		unlink(PENDING);
		return 0;
	}
	if (system('/etc/init.d/firewall reload >/dev/null 2>&1') != 0)
		return fail('the firewall did not reload; the next sync tries again');
	unlink(PENDING);
	return 0;
}

// Warns once while the firewall is disabled: no rule, ours or the
// router's, is in force then.
function check_enabled() {
	if (system('/etc/init.d/firewall enabled') == 0) {
		unlink(DISABLED);
		return;
	}
	if (stat(DISABLED))
		return;
	warn('firewall: the firewall (fw4) is disabled; the mesh rules take effect only once it is enabled\n');
	writefile(DISABLED, '');
}

// rules: the anixmesh_* rules to keep, or null to leave them as they are.
// work: { conf, snapshot }: the copies' directory and the firewall file as
// it was read.
function apply(uci, work, rules, zone) {
	let changed = false;

	const existing = {};
	uci.foreach(FW, 'rule', function(section) {
		if (index(section['.name'], PREFIX) == 0)
			existing[section['.name']] = section;
	});
	for (let name in (rules == null ? [] : keys(existing))) {
		if (!rules[name] || !same(existing[name], rules[name])) {
			uci.delete(FW, name);
			changed = true;
		}
	}
	for (let name in (rules == null ? [] : keys(rules))) {
		if (existing[name] && same(existing[name], rules[name]))
			continue;
		uci.set(FW, name, 'rule');
		for (let key in keys(rules[name]))
			uci.set(FW, name, key, rules[name][key]);
		changed = true;
	}

	const have_zone = uci.get(FW, ZONE) != null;
	if (zone == 'ensure' && !have_zone) {
		// Created once; options an operator changes later are kept.
		uci.set(FW, ZONE, 'zone');
		uci.set(FW, ZONE, 'name', ZONE);
		uci.set(FW, ZONE, 'device', [ 'anixmesh-+' ]);
		uci.set(FW, ZONE, 'input', 'REJECT');
		uci.set(FW, ZONE, 'output', 'ACCEPT');
		uci.set(FW, ZONE, 'forward', 'REJECT');
		changed = true;
	}
	else if (zone == 'remove' && have_zone) {
		uci.delete(FW, ZONE);
		changed = true;
	}

	if (!changed)
		return stat(PENDING) ? reload() : 0;
	if (!uci.commit(FW))
		return fail(`the firewall rules cannot be saved: ${uci.error()}`);
	const updated = readfile(`${work.conf}/${FW}`);
	if (updated == null)
		return fail('the firewall rules cannot be saved');
	// Written back only over the file that was read: an operator's commit
	// in between is kept, and the next run (at most the watcher's interval
	// later) brings the rules in step with it.
	if (readfile(FIREWALL) != work.snapshot)
		return fail(`${FIREWALL} changed while the rules were updated`);
	if (!replace_firewall(updated))
		return 1;
	if (reload() != 0)
		return 1;
	if (rules != null)
		print(`firewall rules updated: ${length(keys(rules))} rule(s)\n`);
	else
		print('firewall zone created\n');
	return 0;
}

function run(mode, dir) {
	const snapshot = readfile(FIREWALL);
	if (snapshot == null)
		return fail(`${FIREWALL} cannot be read`);
	if (writefile(`${dir}/conf/${FW}`, snapshot) == null)
		return fail(`${dir}/conf cannot be written`);
	const network = readfile(NETWORK);
	if (network != null && writefile(`${dir}/conf/${NET}`, network) == null)
		return fail(`${dir}/conf cannot be written`);
	const work = { conf: `${dir}/conf`, snapshot: snapshot };
	const uci = cursor(work.conf, `${dir}/delta`);
	if (!uci.load(FW))
		return fail(`${FIREWALL} cannot be read: ${uci.error()}`);
	if (mode == 'sync') {
		check_enabled();
		const rules = desired_rules(uci);
		return rules == null ? 1 : apply(uci, work, rules, 'ensure');
	}
	if (mode == 'zone')
		return apply(uci, work, null, 'ensure');
	if (mode == 'clear')
		return apply(uci, work, {}, 'keep');
	return apply(uci, work, {}, 'remove');
}

function check_run_dir() {
	let st = lstat(RUN_DIR);
	if (st == null) {
		if (system([ 'mkdir', '-m', '0755', RUN_DIR ]) != 0)
			return `${RUN_DIR} could not be created`;
		st = lstat(RUN_DIR);
	}
	if (st?.type != 'directory' || st.uid != 0 || (st.mode & 18) != 0)
		return `${RUN_DIR} is not a real directory of root that only root can write; the rules are not changed`;
	return null;
}

function main(mode) {
	if (index([ 'sync', 'zone', 'clear', 'remove' ], mode) < 0) {
		warn('usage: firewall.uc sync|zone|clear|remove\n');
		return 2;
	}
	if (!stat(FIREWALL))
		return fail(`${FIREWALL} is missing (the firewall4 package)`);
	// Runs are serialised by the caller's lock (the firewall script);
	// copies a stopped run left behind go first (also the fixed name the
	// first releases used).
	// RUN_DIR is also the service user's home: it must be a real directory
	// of root that only root can write before anything is created in it.
	const problem = check_run_dir();
	if (problem != null)
		return fail(problem);
	system(`rm -rf ${TEMP} ${TEMP}.* ${RUN_DIR}/uci.*`);
	const out = popen(`mktemp -d ${RUN_DIR}/uci.XXXXXX`, 'r');
	const dir = trim(out?.read('all') ?? '');
	out?.close();
	if (dir == '' || system([ 'mkdir', `${dir}/conf`, `${dir}/delta` ]) != 0)
		return fail(`no working directory under ${RUN_DIR}`);
	const code = run(mode, dir);
	system([ 'rm', '-rf', dir ]);
	return code;
}

exit(main(ARGV[0]));
