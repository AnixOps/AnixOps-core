// rpcd backend of the LuCI plugin (docs/deploy/openwrt.md). It only runs
// the local anixops-mesh program: status comes from the device's local
// status socket (`device-status`), so no network port is opened (R11), and
// the panel is reached only by the program itself.

'use strict';

import { popen, writefile, readfile, unlink, stat, lstat } from 'fs';
import { cursor } from 'uci';
import { connect } from 'ubus';

// ucode-mod-uloop gives the asynchronous runner below. Without it, or when
// this rpcd's requests cannot be deferred (checked on the first call), the
// program is run synchronously as before, and nothing here times out.
let uloop = null;
try {
	uloop = require('uloop');
}
catch (e) {
	uloop = null;
}
let async_ok = uloop != null && type(uloop.process) == 'function' && type(uloop.timer) == 'function';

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
// Seconds a program run may take before it is killed: the local ones
// (capabilities, device-config, device-status, the init script), and the
// ones that go to the panel (subnet-request, region-request: one request of
// at most 30 s, apps/mesh-node/src/https.rs REQUEST_TIMEOUT). The latter
// stays under the 60 seconds uhttpd's ubus gateway waits by default.
const LIMIT_LOCAL = 20;
const LIMIT_PANEL = 50;
// `enroll` runs in the background (its request returns at once) and is
// killed only after the program's own worst case: a kill after the panel
// has consumed the one-time credential but before the state is written
// would leave no identity. `enroll --regions` takes at most the directory
// GET (REQUEST_TIMEOUT 30 s, connect included) + the measurement
// (MEASURE_LIMIT 60 s, apps/mesh-node/src/device_run.rs) + the enroll POST
// (30 s) = 120 s; 180 s leaves a margin of 60 s.
const LIMIT_ENROLL = 180;
// The whole background task (capabilities, enroll, init enable, restart)
// is ended with an error if it is still not done (a step failed in an
// unexpected way): longer than the sum of the limits of its steps.
const LIMIT_ENROLL_TASK = LIMIT_LOCAL + LIMIT_ENROLL + 2 * LIMIT_LOCAL + 20;
// A request not answered by now (a step failed unexpectedly) is answered
// with an error; longer than the longest chain of runs below (the
// enrollment is not one of them: it runs in the background).
const LIMIT_REQUEST = 180;
// Output kept from one run, in bytes.
const MAX_OUTPUT = 1048576;
// Root's directory of the output files: the same real, root-only directory
// the firewall script checks (it is also the service user's home).
const RUN_DIR = '/var/run/anixops-mesh';

// Only for the synchronous runs of local commands and the fallback.
function quote(value) {
	return "'" + replace(`${value}`, "'", "'\\''") + "'";
}

// Runs a shell command line built only from constants and quoted values,
// and waits for it. Returns the exit code and the output (standard error is
// merged). Used for the instant local commands (mktemp, mkdir) and as the
// fallback of run_async.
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

// Runs the program ARGV (an argument vector, never a shell string) without
// holding rpcd: DONE gets { code, output, timeout } when it has ended.
// Standard output and error go to a file that mktemp creates (0600, a
// unique name, O_EXCL) in RUN_DIR, read when the child has ended and
// removed; a child still running after LIMIT seconds is killed (SIGKILL)
// and reported with timeout set. A child that cannot be started is code -1.
function run_async(argv, limit, done) {
	if (!async_ok) {
		const out = run(join(' ', map(argv, quote)));
		out.timeout = false;
		done(out);
		return;
	}
	const failed = { code: -1, output: '', timeout: false };
	if (!run_dir_ok()) {
		done(failed);
		return;
	}
	const made = run(`umask 077 && mktemp ${RUN_DIR}/call.XXXXXX`);
	const path = trim(made.output);
	if (made.code != 0 || !match(path, /^\/var\/run\/anixops-mesh\/call\.[A-Za-z0-9]{6}$/)) {
		done(failed);
		return;
	}
	let timer = null;
	let proc = null;
	let expired = false;
	// The shell only redirects (the file is its $0) and becomes the program.
	const args = [ '-c', 'exec "$@" > "$0" 2>&1', path ];
	for (let a in argv)
		push(args, a);
	proc = uloop.process('/bin/sh', args, null, (code) => {
		timer?.cancel();
		const output = readfile(path, MAX_OUTPUT) ?? '';
		unlink(path);
		try {
			done({ code, output, timeout: expired });
		}
		catch (e) {
			// The request's own time limit answers it.
		}
	});
	if (!proc) {
		unlink(path);
		done(failed);
		return;
	}
	timer = uloop.timer(limit * 1000, () => {
		expired = true;
		system([ 'kill', '-KILL', `${proc.pid()}` ]);
	});
}

// Runs a method that may have to wait for programs. FN gets a function to
// call once with the result. When that is done before FN returns, the
// result is returned as usual; otherwise the request is deferred and
// answered by req.reply. CLEANUP runs when the result is known.
function deferred(req, fn, cleanup) {
	if (type(req?.defer) != 'function')
		async_ok = false;
	let finished = false;
	let waiting = false;
	let result = null;
	let timer = null;
	const finish = (value) => {
		if (finished)
			return;
		finished = true;
		timer?.cancel();
		if (cleanup)
			cleanup();
		if (!waiting) {
			result = value;
			return;
		}
		try {
			req.reply(value);
		}
		catch (e) {
		}
	};
	try {
		fn(finish);
	}
	catch (e) {
		finish({ result: 'error' });
	}
	if (finished)
		return result;
	if (!async_ok) {
		finish({ result: 'error' });
		return result;
	}
	waiting = true;
	timer = uloop.timer(LIMIT_REQUEST * 1000, () => finish({ result: 'error' }));
	return req.defer();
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

// The program's subcommands, read once per installed program (rpcd keeps
// this script loaded): the status page polls every 5 seconds.
let capability_cache = null;

function capability_key() {
	const info = stat(PROGRAM);
	return info ? `${info.inode}:${info.size}:${info.mtime}` : null;
}

// Reads `capabilities` once per program file into the cache, then calls
// DONE. A run that timed out or could not be started is not cached.
function ensure_capabilities(done) {
	const key = capability_key();
	if (key == null) {
		capability_cache = null;
		done();
		return;
	}
	if (capability_cache?.key == key) {
		done();
		return;
	}
	run_async([ PROGRAM, 'capabilities' ], LIMIT_LOCAL, (result) => {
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
		if (!result.timeout && result.code != -1)
			capability_cache = { key, commands, enroll_options: options };
		done();
	});
}

// The cached subcommands (after ensure_capabilities); none when unknown.
function capabilities() {
	return capability_cache?.key == capability_key() ? capability_cache.commands : [];
}

// Options `enroll` accepts besides the required ones; an older program
// does not list them, so an absent key means none.
function enroll_options() {
	return capability_cache?.key == capability_key() ? capability_cache.enroll_options : [];
}

// Panel address as the program takes it (docs/deploy/mesh-device.md):
// https://host[:port], no path, user part, query or fragment.
function valid_control(value) {
	return type(value) == 'string' && length(value) <= 256 &&
		match(value, /^https:\/\/[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?$/) != null;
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
// directory. An older program without the command, or any failure (a timeout
// too), means regions off and no request. DONE gets the state.
function region_state(state_dir, done) {
	const none = { regions: false, region: null, region_requests: [] };
	if (index(capabilities(), 'device-config') < 0) {
		done(none);
		return;
	}
	run_async([ PROGRAM, 'device-config', '--state-dir', state_dir ], LIMIT_LOCAL, (out) => {
		if (out.code != 0 || out.timeout) {
			done(none);
			return;
		}
		let parsed = null;
		try {
			parsed = json(out.output);
		}
		catch (e) {
			done(none);
			return;
		}
		if (type(parsed) != 'object' || parsed.regions !== true) {
			done(none);
			return;
		}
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
		done({
			regions: true,
			region: valid_region(parsed.region) ? parsed.region : null,
			region_requests: requests
		});
	});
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

// Runs `region-request` with ARGS (an array of arguments) and maps its exit
// code; DONE gets the result.
function region_request_result(args, done) {
	ensure_capabilities(() => {
		if (index(capabilities(), 'region-request') < 0) {
			done({ result: 'unsupported' });
			return;
		}
		if (!token_present(STATE_DIR)) {
			done({ result: 'not_enrolled' });
			return;
		}
		region_state(STATE_DIR, (state) => {
			if (!state.regions) {
				done({ result: 'regions_off' });
				return;
			}
			const argv = [ PROGRAM, 'region-request', '--state-dir', STATE_DIR ];
			for (let a in args)
				push(argv, a);
			run_async(argv, LIMIT_PANEL, (out) => {
				if (out.timeout)
					done({ result: 'timeout' });
				else if (out.code == 0)
					done({ result: 'ok' });
				else if (out.code == 8)
					done({ result: 'revoked' });
				else if (out.code == 9)
					done({ result: 'unreachable' });
				else if (out.code == 10)
					done({ result: 'refused', reason: refusal_detail(out.output) });
				else {
					const kind = error_kind(out.output);
					if (out.code == 2 && kind == 'regions_off')
						done({ result: 'regions_off' });
					else
						done({ result: 'error', error: kind });
				}
			});
		});
	});
}

// Set while an enrollment runs. `status` reports the task: null, or
// { state: 'running' }, or { state: 'done', result } with the result the
// enrollment ended with. Kept in memory while rpcd keeps this script loaded.
let enrolling = false;
let enroll_task = null;

// The enrollment itself: DONE gets its result once, whatever the outcome.
// The credential file is removed in every one.
function run_enroll(control, token, regions, done) {
	ensure_capabilities(() => {
		if (index(capabilities(), 'enroll') < 0) {
			done({ result: 'unsupported' });
			return;
		}
		if (regions === true && index(enroll_options(), 'regions') < 0) {
			done({ result: 'unsupported' });
			return;
		}

		// The credential goes to a 0600 file in /tmp (memory, never the
		// flash) and is removed right after; it never appears in a
		// command line.
		const made = run('umask 077 && mktemp /tmp/anixops-mesh-enroll.XXXXXX');
		const path = trim(made.output);
		if (made.code != 0 || !match(path, /^\/tmp\/anixops-mesh-enroll\.[A-Za-z0-9]{6}$/)) {
			done({ result: 'error' });
			return;
		}
		if (!writefile(path, token + '\n')) {
			unlink(path);
			done({ result: 'error' });
			return;
		}
		// A new state directory is made 0700 and belongs to the service
		// user, which the program then becomes (an existing one is left
		// as it is; the init script hands it over at the next start).
		run(`umask 077 && if ! [ -e ${quote(STATE_DIR)} ] && ! [ -L ${quote(STATE_DIR)} ]; then mkdir ${quote(STATE_DIR)} && chown ${SERVICE_USER}:"$(id -gn ${SERVICE_USER})" ${quote(STATE_DIR)}; fi`);
		const argv = [ PROGRAM, 'enroll', '--control', control, '--token-file', path, '--state-dir', STATE_DIR ];
		if (regions === true)
			push(argv, '--regions');
		run_async(argv, LIMIT_ENROLL, (out) => {
			unlink(path);

			if (out.timeout) {
				done({ result: 'timeout' });
				return;
			}
			if (out.code == 8) {
				done({ result: 'rejected' });
				return;
			}
			if (out.code == 9) {
				done({ result: 'unreachable' });
				return;
			}
			if (out.code != 0) {
				done({ result: 'error', error: error_kind(out.output) });
				return;
			}

			const uci = cursor();
			uci.load('anixops-mesh');
			uci.set('anixops-mesh', 'main', 'control', control);
			uci.set('anixops-mesh', 'main', 'enabled', '1');
			uci.commit('anixops-mesh');
			run_async([ INIT, 'enable' ], LIMIT_LOCAL, () => {
				run_async([ INIT, 'restart' ], LIMIT_LOCAL, () => done({ result: 'ok' }));
			});
		});
	});
}

const methods = {
	status: {
		call: function(req) {
			return deferred(req, (done) => {
				const conf = settings();
				ensure_capabilities(() => {
					const commands = capabilities();
					region_state(STATE_DIR, (region) => {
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
							// Whether programs run without holding rpcd (false: the
							// synchronous fallback of a release without deferred replies).
							async: async_ok,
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
							done(result);
							return;
						}
						run_async([ PROGRAM, 'device-status', '--state-dir', STATE_DIR ], LIMIT_LOCAL, (out) => {
							if (out.timeout) {
								result.service = { result: 'timeout' };
								done(result);
								return;
							}
							if (out.code == 1) {
								result.service = { result: 'not_running' };
								done(result);
								return;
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
							done(result);
						});
					});
				});
			});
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
			if (enrolling)
				return { result: 'busy' };
			enrolling = true;
			enroll_task = { state: 'running' };
			let finished = false;
			let timer = null;
			const finish = (value) => {
				if (finished)
					return;
				finished = true;
				timer?.cancel();
				enroll_task = { state: 'done', result: value };
				enrolling = false;
			};
			try {
				run_enroll(control, token, regions, finish);
			}
			catch (e) {
				finish({ result: 'error' });
			}
			// Done already (unsupported, or the synchronous fallback): the
			// result is returned as before.
			if (finished)
				return enroll_task.result;
			timer = uloop.timer(LIMIT_ENROLL_TASK * 1000, () => finish({ result: 'error' }));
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
			return deferred(req, (done) => {
				ensure_capabilities(() => {
					if (index(capabilities(), 'subnet-request') < 0) {
						done({ result: 'unsupported' });
						return;
					}
					if (!token_present(STATE_DIR)) {
						done({ result: 'not_enrolled' });
						return;
					}
					const argv = [ PROGRAM, 'subnet-request', '--state-dir', STATE_DIR ];
					for (let cidr in cidrs)
						push(argv, '--cidr', cidr);
					run_async(argv, LIMIT_PANEL, (out) => {
						if (out.timeout) {
							done({ result: 'timeout' });
							return;
						}
						if (out.code == 8) {
							done({ result: 'revoked' });
							return;
						}
						if (out.code == 9) {
							done({ result: 'unreachable' });
							return;
						}
						if (out.code == 10) {
							// The panel's own reason, e.g. not_full_node.
							done({ result: 'refused', reason: refusal_detail(out.output) });
							return;
						}
						if (out.code != 0) {
							done({ result: 'error', error: error_kind(out.output) });
							return;
						}

						const uci = cursor();
						uci.load('anixops-mesh');
						if (length(cidrs))
							uci.set('anixops-mesh', 'main', 'advertise', cidrs);
						else
							uci.delete('anixops-mesh', 'main', 'advertise');
						uci.commit('anixops-mesh');
						done({ result: 'ok' });
					});
				});
			});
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
			const args = [ '--region', region ];
			if (reason != null && reason != '')
				push(args, '--reason', reason);
			return deferred(req, (done) => region_request_result(args, done));
		}
	},

	// Withdraws the pending region request (none pending is not an error).
	withdraw_region: {
		call: function(req) {
			return deferred(req, (done) => region_request_result([ '--withdraw' ], done));
		}
	}
};

return { 'luci.anixops-mesh': methods };
