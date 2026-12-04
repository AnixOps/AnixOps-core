// rpcd backend of the LuCI plugin (docs/deploy/openwrt.md). It only runs
// the local anixops-mesh program: status comes from the device's local
// status socket (`device-status`), so no network port is opened (R11), and
// the panel is reached only by the program itself.

'use strict';

import { popen, writefile, readfile, readlink, realpath, unlink, rmdir, rename, stat, lstat, lsdir } from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

const PROGRAM = '/usr/bin/anixops-mesh';
const INIT = '/etc/init.d/anixops-mesh';
// Fixed, as in the init script: it holds the device token and keys, so no
// setting (which LuCI's UCI write access could change) may move it.
const STATE_DIR = '/etc/anixops-mesh';
// The user the program runs as; it owns the state directory.
const SERVICE_USER = 'anixops-mesh';
// The panel takes at most 16 networks per request.
const MAX_SUBNETS = 16;
// The program's limit for a region-change reason, in characters
// (docs/deploy/mesh-device.md).
const MAX_REASON_CHARS = 500;
// Seconds the enrollment program may run before it is killed. It runs in
// the background (its request returns at once) and is killed only after the
// program's own worst case: a kill after the panel has consumed the
// one-time credential but before the state is written would leave no
// identity. `enroll --regions` takes at most the directory GET
// (REQUEST_TIMEOUT 30 s, connect included) + the measurement
// (MEASURE_LIMIT 60 s, apps/mesh-node/src/device_run.rs) + the enroll POST
// (30 s) = 120 s; 180 s leaves a margin of 60 s.
const LIMIT_ENROLL = 180;
// Output kept from the enrollment, in bytes.
const MAX_OUTPUT = 1048576;
// Root's directory of the task directories: the same real, root-only
// directory the firewall script checks (it is also the service user's home).
const RUN_DIR = '/var/run/anixops-mesh';

function quote(value) {
	return "'" + replace(`${value}`, "'", "'\\''") + "'";
}

// Runs a shell command line built only from constants and quoted values.
// Returns the exit code and the output (standard error is merged).
function run(command) {
	const proc = popen(command + ' 2>&1', 'r');
	if (!proc)
		return { code: -1, output: '' };
	const output = proc.read('all') ?? '';
	const code = proc.close();
	return { code, output };
}

// Same check as the firewall script's check_run_dir: a real directory of
// root that nobody else can write, made 0755 when missing.
function run_dir_ok() {
	let st = lstat(RUN_DIR);
	if (st == null) {
		if (system([ 'mkdir', '-m', '0755', RUN_DIR ]) != 0)
			return false;
		st = lstat(RUN_DIR);
	}
	return st?.type == 'directory' && st.uid == 0 && (st.mode & 18) == 0;
}

// Panel address as the program takes it (docs/deploy/mesh-device.md):
// https://host[:port], no path, user part, query or fragment.
function valid_control(value) {
	return type(value) == 'string' && length(value) <= 256 &&
		match(value, /^https:\/\/[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$/) != null;
}

// The program reports errors as one JSON line, the last line of standard
// error. Only its category is passed on: `detail` may name local paths.
function error_kind(output) {
	const lines = filter(split(trim(output), '\n'), length);
	if (!length(lines))
		return null;
	let parsed = null;
	try {
		parsed = json(lines[length(lines) - 1]);
	}
	catch (e) {
		return null;
	}
	if (type(parsed) != 'object')
		return null;
	const kind = parsed.error;
	return (type(kind) == 'string' && match(kind, /^[a-z0-9_]{1,64}$/)) ? kind : null;
}

// The background enrollment. Nothing here depends on rpcd's event loop: one
// synchronous call starts a detached shell job, and the job's end is
// noticed lazily by `status` and `enroll` (poll_enroll). The job lives in a
// task directory (0700, made by mktemp -d in RUN_DIR) with the files
//   CONTROL, TOKEN_PATH, STARTED  written here before the start,
//   OUT (output of the program), PID (the program), RC (exit code, made
//   atomically when the program has ended) written by the job.
// `status` reports `enroll_task`: null, or { state: 'running' }, or
// { state: 'done', result }. After an rpcd restart a task directory found
// in RUN_DIR is taken over from its files.
// Unlink each staging name before its final name. With an atomic rename,
// either the staging file is unlinked or it has already become the final file.
const TASK_FILES = [ 'CONTROL', 'TOKEN_PATH', 'STARTED', 'OUT', 'PID.tmp', 'PID', 'RC.tmp', 'RC', 'TIMEOUT.tmp', 'TIMEOUT' ];
let enrolling = false;
let enroll_task = null;
let task = null;

function task_dir_ok(dir) {
	const st = lstat(dir);
	return st != null && st.type == 'directory' && st.uid == 0 && (st.mode & 63) == 0;
}

// Seconds since boot (/proc/uptime): a monotonic clock for the task's
// age. The wall clock jumps when NTP first sets it, often right after boot
// when a first enrollment is likely; the task directory is on tmpfs and
// gone after a reboot, so a start time in seconds since boot stays valid.
function uptime() {
	const text = readfile('/proc/uptime', 64) ?? '';
	const secs = +split(trim(text), ' ')[0];
	return (secs >= 0) ? int(secs) : null;
}

// Reads a small file of the task directory; null when absent.
function task_read(dir, name, limit) {
	const info = lstat(`${dir}/${name}`);
	if (info == null || info.type != 'file')
		return null;
	return readfile(`${dir}/${name}`, limit ?? 4096);
}

function task_unlink_token(t) {
	if (t.token != null && match(t.token, /^\/tmp\/anixops-mesh-enroll\.[A-Za-z0-9]{6}$/))
		unlink(t.token);
}

// Removes the credential file and the task directory, whatever its state.
function task_cleanup(t) {
	task_unlink_token(t);
	// An older supervisor left running across an upgrade may still create
	// OUT, PID.tmp and RC.tmp by name, once each. Each unsuccessful removal
	// due to a concurrent creation consumes one of those three writes.
	for (let pass = 0; pass < 4; pass++) {
		for (let name in TASK_FILES)
			unlink(`${t.dir}/${name}`);
		if (rmdir(t.dir) || !task_dir_ok(t.dir))
			break;
	}
}

// Read the state, parent, and start ticks (fields 3, 4 and 22 of /proc/PID/stat).
// Start ticks distinguish a process awaiting reap from a replacement with its PID.
function task_process(pid) {
	if (!match(pid, /^[1-9][0-9]{0,8}$/))
		return null;
	const info = readfile(`/proc/${pid}/stat`, 4096) ?? '';
	const fields = match(info, /^[0-9]+ \(.*\) ([A-Za-z]) ([0-9]+) ([^ ]+ ){17}([0-9]+) /);
	return fields == null ? null : { pid, state: fields[1], parent: fields[2], start: fields[4] };
}

function task_exited(process) {
	return process.state == 'Z' || process.state == 'X';
}

function task_command(t, pid) {
	const cmdline = readfile(`/proc/${pid}/cmdline`, 65536);
	return t.token != null && cmdline != null && index(cmdline, `${PROGRAM}\0enroll\0`) >= 0 &&
		index(cmdline, `\0--token-file\0${t.token}\0`) >= 0;
}

// A zombie has no command line. Its root supervisor must still own this
// task, via the result descriptor or the older shell's positional arguments.
function task_supervised(t, process) {
	const parent = `/proc/${process.parent}`;
	if (lstat(parent)?.uid != 0)
		return false;
	const dir = realpath(t.dir);
	if (dir != null && readlink(`${parent}/cwd`) == dir && readlink(`${parent}/fd/9`) == `${dir}/RC.tmp`)
		return true;
	const cmdline = readfile(`${parent}/cmdline`, 65536);
	return t.token != null && cmdline != null && index(cmdline, `\0sh\0${t.dir}\0${t.token}\0${PROGRAM}\0enroll\0`) >= 0;
}

// Record the cancellation in the root-owned directory before signalling. A
// later RC, even if successful, belongs to this timeout. A restarted rpcd
// can continue waiting for this exact process to be reaped.
function task_begin_timeout(t) {
	const process = task_process(trim(task_read(t.dir, 'PID') ?? ''));
	const owned = process != null && (task_exited(process) ? task_supervised(t, process) : task_command(t, process.pid));
	const identity = owned
		? `${process.pid} ${process.start}` : '-';
	return writefile(`${t.dir}/TIMEOUT.tmp`, identity) == length(identity) && rename(`${t.dir}/TIMEOUT.tmp`, `${t.dir}/TIMEOUT`)
		? identity : null;
}

function task_wait_timeout(t, identity, rc) {
	if (rc != null)
		return false; // the supervisor published RC after wait returned
	const expected = match(identity, /^([1-9][0-9]{0,8}) ([0-9]+)$/);
	if (expected == null)
		return false;
	const process = task_process(expected[1]);
	if (process == null || process.start != expected[2])
		return false;
	if (!task_exited(process) && task_command(t, process.pid) && task_process(process.pid)?.start == process.start)
		system([ 'kill', '-KILL', process.pid ]);
	return true; // still present, possibly a zombie waiting for the supervisor
}

// The result of the enrollment from its exit code and output; the steps
// after a success run here, synchronously (local and quick).
function enroll_result(control, code, output) {
	if (code == 8)
		return { result: 'rejected' };
	if (code == 9)
		return { result: 'unreachable' };
	if (code != 0)
		return { result: 'error', error: error_kind(output) };

	const uci = cursor();
	uci.load('anixops-mesh');
	uci.set('anixops-mesh', 'main', 'control', control);
	uci.set('anixops-mesh', 'main', 'enabled', '1');
	uci.commit('anixops-mesh');
	run(`${INIT} enable`);
	run(`${INIT} restart`);
	return { result: 'ok' };
}

// Takes over a task directory left by an earlier rpcd (or a start that
// failed half way): the first valid one in RUN_DIR. Others are removed.
function adopt_task() {
	if (task != null)
		return;
	const rd = lstat(RUN_DIR);
	if (rd == null || rd.type != 'directory' || rd.uid != 0 || (rd.mode & 18) != 0)
		return;
	let names = null;
	try {
		names = lsdir(RUN_DIR);
	}
	catch (e) {
		names = null;
	}
	for (let name in names ?? []) {
		if (!match(name, /^enroll\.[A-Za-z0-9]{6}$/))
			continue;
		const dir = `${RUN_DIR}/${name}`;
		if (!task_dir_ok(dir))
			continue;
		const token = trim(task_read(dir, 'TOKEN_PATH') ?? '');
		const t = { dir, token: token != '' ? token : null,
			control: trim(task_read(dir, 'CONTROL') ?? ''), started: null };
		if (task != null || !valid_control(t.control)) {
			task_cleanup(t);
			continue;
		}
		const started = +trim(task_read(dir, 'STARTED') ?? '');
		// A start time that is not seconds since this boot (or that cannot
		// be read) counts from now: the task is never killed early.
		const now = uptime() ?? 0;
		t.started = (started >= 0 && started <= now && trim(task_read(dir, 'STARTED') ?? '') != '') ? started : now;
		task = t;
		enrolling = true;
		enroll_task = { state: 'running' };
	}
}

// Completes the background enrollment when it has ended (RC exists), or
// ends it when it has run longer than LIMIT_ENROLL (killed, `timeout`).
function poll_enroll() {
	adopt_task();
	if (task == null)
		return;
	const t = task;
	let result = null;
	const rc = task_read(t.dir, 'RC');
	let timeout = task_read(t.dir, 'TIMEOUT');
	const now = uptime();
	if (timeout != null || (rc == null && now != null && now - t.started > LIMIT_ENROLL)) {
		if (timeout == null)
			timeout = task_begin_timeout(t);
		task_unlink_token(t);
		if (timeout == null || task_wait_timeout(t, timeout, rc))
			return;
		result = { result: 'timeout' };
	}
	else if (rc != null) {
		const output = task_read(t.dir, 'OUT', MAX_OUTPUT) ?? '';
		try {
			result = enroll_result(t.control, +trim(rc), output);
		}
		catch (e) {
			result = { result: 'error' };
		}
	}
	if (result == null)
		return;
	task_cleanup(t);
	task = null;
	enrolling = false;
	enroll_task = { state: 'done', result };
}

// The program's subcommands, read once per installed program (rpcd keeps
// this script loaded): the status page polls every 5 seconds.
let capability_cache = null;

// Reads `capabilities` once per program file (KEY) into the cache.
function read_capabilities(key) {
	const result = run(`${PROGRAM} capabilities`);
	let commands = [];
	let options = [];
	if (result.code == 0) {
		try {
			const parsed = json(result.output);
			if (type(parsed?.commands) == 'array')
				commands = filter(parsed.commands, (c) => type(c) == 'string');
			if (type(parsed?.enroll_options) == 'array')
				options = filter(parsed.enroll_options, (c) => type(c) == 'string');
		}
		catch (e) {
			commands = [];
			options = [];
		}
	}
	capability_cache = { key, commands, enroll_options: options };
}

function capabilities() {
	const info = stat(PROGRAM);
	const key = info ? `${info.inode}:${info.size}:${info.mtime}` : null;
	if (key == null) {
		capability_cache = null;
		return [];
	}
	if (capability_cache?.key == key)
		return capability_cache.commands;
	read_capabilities(key);
	return capability_cache.commands;
}

// Options `enroll` accepts besides the required ones; an older program
// does not list them, so an absent key means none.
function enroll_options() {
	capabilities();
	return capability_cache?.enroll_options ?? [];
}

// One-time enrollment credential (docs/deploy/mesh-device.md): `mse_`,
// visible ASCII, at most 256 bytes.
function valid_token(value) {
	return type(value) == 'string' && length(value) <= 256 &&
		match(value, /^mse_[!-~]+$/) != null;
}

function octets(text) {
	const m = match(text, /^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\/([0-9]{1,2})$/);
	if (!m)
		return null;
	const parts = map(slice(m, 1, 5), (v) => +v);
	const prefix = +m[5];
	for (let v in parts)
		if (v > 255)
			return null;
	// No leading zeros: some parsers read them as octal.
	for (let i = 1; i <= 4; i++)
		if (length(m[i]) > 1 && substr(m[i], 0, 1) == '0')
			return null;
	if (prefix > 32)
		return null;
	return { parts, prefix };
}

function to_number(parts) {
	return ((parts[0] * 256 + parts[1]) * 256 + parts[2]) * 256 + parts[3];
}

function from_number(n) {
	return [ (n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255 ];
}

function network_of(parts, prefix) {
	const n = to_number(parts);
	const size = 1 << (32 - prefix);
	return n - (n % size);
}

// Private IPv4 ranges the panel accepts for advertised subnets.
const PRIVATE = [ [ [10, 0, 0, 0], 8 ], [ [172, 16, 0, 0], 12 ], [ [192, 168, 0, 0], 16 ] ];

function is_private(parts, prefix) {
	for (let range in PRIVATE)
		if (prefix >= range[1] && network_of(parts, range[1]) == to_number(range[0]))
			return true;
	return false;
}

// A subnet to request: private, prefix 8–30, host bits zero (the panel
// rejects host bits instead of normalising them).
function valid_subnet(text) {
	if (type(text) != 'string')
		return false;
	const parsed = octets(text);
	if (!parsed || parsed.prefix < 8 || parsed.prefix > 30)
		return false;
	if (network_of(parsed.parts, parsed.prefix) != to_number(parsed.parts))
		return false;
	return is_private(parsed.parts, parsed.prefix);
}

// UCI can also be changed outside this backend (LuCI's generic UCI access,
// the command line): values are checked again before they are returned.
function settings() {
	const uci = cursor();
	uci.load('anixops-mesh');
	let advertise = uci.get('anixops-mesh', 'main', 'advertise') ?? [];
	if (type(advertise) != 'array')
		advertise = [ advertise ];
	const control = uci.get('anixops-mesh', 'main', 'control') ?? '';
	return {
		enabled: uci.get('anixops-mesh', 'main', 'enabled') == '1',
		control: valid_control(control) ? control : '',
		advertise: filter(advertise, valid_subnet)
	};
}

// lstat, not stat: the state directory belongs to the service user, which
// could put a link there; only a regular file counts, and nothing in it is
// read here.
function token_present(state_dir) {
	const info = lstat(`${state_dir}/token`);
	return info != null && info.type == 'file' && info.size > 0;
}

// A region code as the program takes it: 2-16 lowercase letters, digits
// or '-', starting with a letter and not ending with '-'.
function valid_region(value) {
	return type(value) == 'string' &&
		match(value, /^[a-z][a-z0-9-]{0,14}[a-z0-9]$/) != null;
}

// A free-text field of the region request state: a string of bounded
// size, else empty. It is shown as text only.
function text_field(value) {
	return (type(value) == 'string' && length(value) <= 2000) ? value : '';
}

// The region state from `device-config`: the program (as the service
// user, not this root process) reads device.json and config.json and
// prints only the region measurement switch, the current region code and
// the networks' region requests (docs/deploy/mesh-device.md), never the
// device key or a network secret. This process opens no file of the state
// directory. An older program without the command, or any failure, means
// regions off and no request.
function region_state(state_dir) {
	const none = { regions: false, region: null, region_requests: [] };
	if (index(capabilities(), 'device-config') < 0)
		return none;
	const out = run(`${PROGRAM} device-config --state-dir ${quote(state_dir)}`);
	if (out.code != 0)
		return none;
	let parsed = null;
	try {
		parsed = json(out.output);
	}
	catch (e) {
		return none;
	}
	if (type(parsed) != 'object' || parsed.regions !== true)
		return none;
	const requests = [];
	if (type(parsed.region_requests) == 'array') {
		for (let item in parsed.region_requests) {
			if (type(item) != 'object' || (item.state != 'pending' && item.state != 'rejected'))
				continue;
			push(requests, {
				network: text_field(item.network),
				id: text_field(item.id),
				region: text_field(item.region),
				state: item.state,
				reason: text_field(item.reason),
				reject_reason: text_field(item.reject_reason)
			});
		}
	}
	return {
		regions: true,
		region: valid_region(parsed.region) ? parsed.region : null,
		region_requests: requests
	};
}

// A reason for a region change: a string of at most 500 characters (the
// program counts characters, not bytes). Bytes are bounded first (4 per
// character at most), then the UTF-8 lead bytes are counted.
function valid_reason(value) {
	if (type(value) != 'string' || length(value) > MAX_REASON_CHARS * 4)
		return false;
	let chars = 0;
	for (let i = 0; i < length(value); i++)
		if ((ord(value, i) & 0xC0) != 0x80)
			chars++;
	return chars <= MAX_REASON_CHARS;
}

// The panel's own code from the last line of standard error (`detail`),
// or null when it is not a plain code.
function refusal_detail(output) {
	const lines = split(trim(output), '\n');
	let detail = null;
	try {
		detail = json(lines[length(lines) - 1])?.detail;
	}
	catch (e) {
		detail = null;
	}
	return (type(detail) == 'string' && match(detail, /^[a-z0-9_]{1,64}$/)) ? detail : null;
}

// Runs `region-request` with ARGS (already quoted) and maps its exit code.
function region_request_result(args) {
	if (index(capabilities(), 'region-request') < 0)
		return { result: 'unsupported' };
	if (!token_present(STATE_DIR))
		return { result: 'not_enrolled' };
	if (!region_state(STATE_DIR).regions)
		return { result: 'regions_off' };
	const out = run(`${PROGRAM} region-request --state-dir ${quote(STATE_DIR)}${args}`);
	if (out.code == 0)
		return { result: 'ok' };
	if (out.code == 8)
		return { result: 'revoked' };
	if (out.code == 9)
		return { result: 'unreachable' };
	if (out.code == 10)
		return { result: 'refused', reason: refusal_detail(out.output) };
	const kind = error_kind(out.output);
	if (out.code == 2 && kind == 'regions_off')
		return { result: 'regions_off' };
	return { result: 'error', error: kind };
}

const methods = {
	status: {
		call: function() {
			poll_enroll();
			const conf = settings();
			const commands = capabilities();
			const region = region_state(STATE_DIR);
			const result = {
				enabled: conf.enabled,
				control: conf.control,
				enrolled: token_present(STATE_DIR),
				regions: region.regions,
				// The current region code (or null) and the networks'
				// region requests, only while region measurement is on.
				region: region.region,
				region_requests: region.region_requests,
				// Set by the firewall watcher after repeated failed syncs:
				// mesh forwarding and listening ports are closed.
				firewall_failed: stat('/var/run/anixops-mesh/firewall-failed') != null,
				requested: conf.advertise,
				// The background enrollment: null, running, or done with
				// its result.
				enroll_task,
				supported: {
					device: index(commands, 'device') >= 0,
					enroll: index(commands, 'enroll') >= 0,
					device_status: index(commands, 'device-status') >= 0,
					subnet_request: index(commands, 'subnet-request') >= 0,
					region_request: index(commands, 'region-request') >= 0,
					regions: index(enroll_options(), 'regions') >= 0
				}
			};
			if (!result.supported.device_status) {
				result.service = { result: 'unsupported' };
				return result;
			}
			const out = run(`${PROGRAM} device-status --state-dir ${quote(STATE_DIR)}`);
			if (out.code == 1) {
				result.service = { result: 'not_running' };
				return result;
			}
			let snapshot = null;
			try {
				snapshot = json(out.output);
			}
			catch (e) {
				snapshot = null;
			}
			if (out.code != 0 || type(snapshot) != 'object' || snapshot.ok !== true)
				result.service = { result: 'error', error: error_kind(out.output) };
			else
				result.service = { result: 'ok', device: snapshot.device, mesh: snapshot.mesh };
			return result;
		}
	},

	// Private IPv4 networks of the router's own interfaces, offered as
	// subnets to request. The mesh interface and WAN-like interfaces with
	// public addresses are left out by the private-range check.
	lan_networks: {
		call: function() {
			const bus = connect();
			const dump = bus?.call('network.interface', 'dump');
			const networks = [];
			for (let iface in dump?.interface ?? []) {
				if (!iface.up || iface.interface == 'loopback')
					continue;
				for (let addr in iface['ipv4-address'] ?? []) {
					const parsed = octets(`${addr.address}/${addr.mask}`);
					if (!parsed || parsed.prefix < 8 || parsed.prefix > 30)
						continue;
					const network = join('.', from_number(network_of(parsed.parts, parsed.prefix)));
					const cidr = `${network}/${parsed.prefix}`;
					if (is_private(parsed.parts, parsed.prefix))
						push(networks, { interface: iface.interface, cidr });
				}
			}
			return { networks };
		}
	},

	// One enrollment at a time: the program writes the state directory. It
	// runs in the background: the request returns { result: 'started' } at
	// once and `status` reports `enroll_task`, so that no HTTP request has to
	// wait for the panel.
	enroll: {
		args: { control: 'control', token: 'token', regions: false },
		call: function(req) {
			const control = req.args?.control;
			const token = trim(req.args?.token ?? '');
			if (!valid_control(control))
				return { result: 'invalid_control' };
			if (!valid_token(token))
				return { result: 'invalid_token' };
			const regions = req.args?.regions;
			if (regions != null && type(regions) != 'bool')
				return { result: 'invalid_regions' };
			if (index(capabilities(), 'enroll') < 0)
				return { result: 'unsupported' };
			if (regions === true && index(enroll_options(), 'regions') < 0)
				return { result: 'unsupported' };
			poll_enroll();
			if (enrolling)
				return { result: 'busy' };
			if (!run_dir_ok())
				return { result: 'error' };

			// The task directory (0700, unique name).
			const made_dir = run(`umask 077 && mktemp -d ${RUN_DIR}/enroll.XXXXXX`);
			const dir = trim(made_dir.output);
			if (made_dir.code != 0 || !match(dir, /^\/var\/run\/anixops-mesh\/enroll\.[A-Za-z0-9]{6}$/))
				return { result: 'error' };
			const t = { dir, token: null, control, started: uptime() ?? 0 };
			// The credential goes to a 0600 file in /tmp (memory, never the
			// flash) and is removed when the program has ended; it never
			// appears in a command line.
			const made = run('umask 077 && mktemp /tmp/anixops-mesh-enroll.XXXXXX');
			const path = trim(made.output);
			if (made.code != 0 || !match(path, /^\/tmp\/anixops-mesh-enroll\.[A-Za-z0-9]{6}$/)) {
				task_cleanup(t);
				return { result: 'error' };
			}
			t.token = path;
			if (!writefile(path, token + '\n') ||
			    !writefile(`${dir}/TOKEN_PATH`, path) ||
			    !writefile(`${dir}/CONTROL`, control) ||
			    !writefile(`${dir}/STARTED`, `${t.started}`)) {
				task_cleanup(t);
				return { result: 'error' };
			}
			// A new state directory is made 0700 and belongs to the service
			// user, which the program then becomes (an existing one is left
			// as it is; the init script hands it over at the next start).
			run(`umask 077 && if ! [ -e ${quote(STATE_DIR)} ] && ! [ -L ${quote(STATE_DIR)} ]; then mkdir ${quote(STATE_DIR)} && chown ${SERVICE_USER}:"$(id -gn ${SERVICE_USER})" ${quote(STATE_DIR)}; fi`);

			// One synchronous call that returns at once: a detached job runs
			// the program (arguments are positional parameters, never part of
			// the shell script), then records its exit code atomically. Open
			// all the files in the foreground. The supervisor writes only to
			// these descriptors, so cleanup can unlink them even if it has
			// not yet reaped the child. Relative renames stay in this task's
			// directory even if the original pathname is reused.
			const argv = [ PROGRAM, 'enroll', '--control', control, '--token-file', path, '--state-dir', STATE_DIR ];
			if (regions === true)
				push(argv, '--regions');
			const script = 'cd "$1" || exit 1; t=$2; shift 2; umask 077; ' +
				'exec 7>OUT 8>PID.tmp 9>RC.tmp || exit 1; ' +
				'( ( cd / && exec "$@" ) 1>&7 2>&1 7>&- 8>&- 9>&- & p=$!; exec 7>&-; ' +
				'printf "%s\\n" "$p" >&8; wrote=$?; exec 8>&-; [ "$wrote" -ne 0 ] || mv -f PID.tmp PID 9>&-; ' +
				'wait "$p"; rc=$?; rm -f "$t" 9>&-; ' +
				'if printf "%s\\n" "$rc" >&9; then exec 9>&-; mv -f RC.tmp RC; fi ) > /dev/null 2>&1 < /dev/null &';
			const args = [ '/bin/sh', '-c', script, 'sh', dir, path ];
			for (let a in argv)
				push(args, a);
			if (system(args) != 0) {
				task_cleanup(t);
				return { result: 'error' };
			}
			task = t;
			enrolling = true;
			enroll_task = { state: 'running' };
			return { result: 'started' };
		}
	},

	// Asks the panel to advertise these LAN subnets from this device; an
	// administrator approves the request there. An empty list withdraws a
	// pending request.
	request_subnets: {
		args: { cidrs: [] },
		call: function(req) {
			const cidrs = req.args?.cidrs;
			if (type(cidrs) != 'array' || length(cidrs) > MAX_SUBNETS)
				return { result: 'invalid_subnets' };
			const seen = {};
			for (let cidr in cidrs) {
				if (!valid_subnet(cidr) || seen[cidr])
					return { result: 'invalid_subnets' };
				seen[cidr] = true;
			}
			if (index(capabilities(), 'subnet-request') < 0)
				return { result: 'unsupported' };

			if (!token_present(STATE_DIR))
				return { result: 'not_enrolled' };
			let command = `${PROGRAM} subnet-request --state-dir ${quote(STATE_DIR)}`;
			for (let cidr in cidrs)
				command += ` --cidr ${quote(cidr)}`;
			const out = run(command);
			if (out.code == 8)
				return { result: 'revoked' };
			if (out.code == 9)
				return { result: 'unreachable' };
			if (out.code == 10) {
				// The panel's own reason, e.g. not_full_node.
				const lines = split(trim(out.output), '\n');
				let detail = null;
				try {
					detail = json(lines[length(lines) - 1])?.detail;
				}
				catch (e) {
					detail = null;
				}
				const known = (type(detail) == 'string' && match(detail, /^[a-z0-9_]{1,64}$/)) ? detail : null;
				return { result: 'refused', reason: known };
			}
			if (out.code != 0)
				return { result: 'error', error: error_kind(out.output) };

			const uci = cursor();
			uci.load('anixops-mesh');
			if (length(cidrs))
				uci.set('anixops-mesh', 'main', 'advertise', cidrs);
			else
				uci.delete('anixops-mesh', 'main', 'advertise');
			uci.commit('anixops-mesh');
			return { result: 'ok' };
		}
	},

	// Asks the panel to move this device to another region; the network's
	// manager decides there. Needs region measurement (`enroll --regions`).
	// The reason is optional.
	request_region: {
		args: { region: 'region', reason: '' },
		call: function(req) {
			const region = req.args?.region;
			const reason = req.args?.reason;
			if (!valid_region(region))
				return { result: 'invalid_region' };
			if (reason != null && !valid_reason(reason))
				return { result: 'invalid_reason' };
			let args = ` --region ${quote(region)}`;
			if (reason != null && reason != '')
				args += ` --reason ${quote(reason)}`;
			return region_request_result(args);
		}
	},

	// Withdraws the pending region request (none pending is not an error).
	withdraw_region: {
		call: function() {
			return region_request_result(' --withdraw');
		}
	}
};

return { 'luci.anixops-mesh': methods };
