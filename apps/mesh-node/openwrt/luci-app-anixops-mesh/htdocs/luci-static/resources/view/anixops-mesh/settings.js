'use strict';
'require view';
'require form';
'require rpc';
'require ui';

// Settings of the intranet mesh device (docs/deploy/openwrt.md): service
// switch, enrollment with a one-time credential, requests to advertise
// LAN subnets, and (with region measurement on) region change requests. Networks themselves are assigned by the panel; a subnet
// request takes effect only after an administrator approves it there.
//
// Every value that does not come from this file is passed to E() inside an
// array: LuCI turns array items into text nodes, while a lone string child
// is assigned to innerHTML.

const callStatus = rpc.declare({
	object: 'luci.anixops-mesh',
	method: 'status',
	expect: { '': {} }
});

const callLanNetworks = rpc.declare({
	object: 'luci.anixops-mesh',
	method: 'lan_networks',
	expect: { networks: [] }
});

const callEnroll = rpc.declare({
	object: 'luci.anixops-mesh',
	method: 'enroll',
	params: [ 'control', 'token', 'regions' ],
	expect: { '': {} }
});

const callRequestSubnets = rpc.declare({
	object: 'luci.anixops-mesh',
	method: 'request_subnets',
	params: [ 'cidrs' ],
	expect: { '': {} }
});

const callRequestRegion = rpc.declare({
	object: 'luci.anixops-mesh',
	method: 'request_region',
	params: [ 'region', 'reason' ],
	expect: { '': {} }
});

const callWithdrawRegion = rpc.declare({
	object: 'luci.anixops-mesh',
	method: 'withdraw_region',
	expect: { '': {} }
});

const ENROLL_RESULTS = {
	ok: _('Enrollment completed. The service has been started.'),
	invalid_control: _('The panel address must be an https address.'),
	invalid_token: _('The enrollment credential is invalid.'),
	invalid_regions: _('The region measurement setting is invalid.'),
	unsupported: _('Not supported by the installed program version.'),
	rejected: _('The panel rejected the enrollment credential. Request a new credential from the administrator.'),
	unreachable: _('The panel is unreachable or returned an invalid response.'),
	busy: _('Another enrollment is in progress. Try again later.'),
	timeout: _('The program did not finish in time. Try again later.'),
	error: _('Enrollment failed.')
};

const REQUEST_RESULTS = {
	ok: _('Request submitted. The subnets take effect after an administrator approves them.'),
	invalid_subnets: _('Enter at most 16 private IPv4 subnets in network address form, for example 192.168.1.0/24.'),
	unsupported: _('Not supported by the installed program version.'),
	not_enrolled: _('This device is not enrolled.'),
	revoked: _('The device token has been revoked. Enroll the device again.'),
	unreachable: _('The panel is unreachable or returned an invalid response.'),
	refused: _('The panel refused the request.'),
	timeout: _('The program did not finish in time. Try again later.'),
	error: _('Request failed.')
};

const REFUSED_REASONS = {
	not_full_node: _('Only full nodes can advertise subnets.'),
	invalid_request: _('The panel rejected one or more subnets.')
};

const REGION_RESULTS = {
	ok: _('Request submitted. The change takes effect after the network manager approves it.'),
	withdrawn: _('The request has been withdrawn.'),
	invalid_region: _('Enter a region code of 2 to 16 lowercase letters, digits or hyphens, starting with a letter.'),
	invalid_reason: _('The reason must not exceed 500 characters.'),
	regions_off: _('Region measurement is off. Enroll the device again with region measurement enabled.'),
	unsupported: _('Not supported by the installed program version.'),
	not_enrolled: _('This device is not enrolled.'),
	revoked: _('The device token has been revoked. Enroll the device again.'),
	unreachable: _('The panel is unreachable or returned an invalid response.'),
	refused: _('The panel refused the request.'),
	timeout: _('The program did not finish in time. Try again later.'),
	error: _('Request failed.')
};

const REGION_REFUSED_REASONS = {
	invalid_request: _('The panel rejected the region code or the reason.'),
	not_found: _('The region does not exist.'),
	mesh_conflict: _('A request is already pending. Withdraw it first.')
};

function approvedSubnets(status) {
	const device = status.service && status.service.device;
	return (device && Array.isArray(device.advertise)) ? device.advertise : null;
}

function subnetState(cidr, requested, approved) {
	if (approved !== null && approved.indexOf(cidr) >= 0)
		return _('Approved');
	if (requested.indexOf(cidr) >= 0)
		return approved === null ? _('Requested') : _('Pending approval');
	return '';
}

return view.extend({
	load: function() {
		return Promise.all([ callStatus(), callLanNetworks() ]);
	},

	enrollDialog: function(status) {
		function finish(res) {
			const message = ENROLL_RESULTS[res.result] || ENROLL_RESULTS.error;
			ui.hideModal();
			ui.addNotification(null, E('p', {}, [ message ]), res.result === 'ok' ? 'info' : 'danger');
			if (res.result === 'ok')
				window.setTimeout(function() { location.reload(); }, 1500);
		}
		// Polls `status` every 2 seconds until the background enrollment is
		// done; a failed poll is tried again. The result is that of the program.
		function waitEnroll() {
			return new Promise(function(resolve) {
				function poll() {
					callStatus().then(function(res) {
						const task = res.enroll_task;
						if (task && task.state === 'done')
							resolve(task.result || { result: 'error' });
						else if (task && task.state === 'running')
							window.setTimeout(poll, 2000);
						else
							resolve({ result: 'error' });
					}, function() {
						window.setTimeout(poll, 2000);
					});
				}
				window.setTimeout(poll, 2000);
			});
		}
		const control = E('input', {
			'class': 'cbi-input-text', 'type': 'text', 'value': status.control || '',
			'placeholder': 'https://panel.example.com'
		});
		const token = E('input', {
			'class': 'cbi-input-password', 'type': 'password', 'autocomplete': 'off'
		});
		// Offered only when the installed program can measure regions; the
		// key is not sent otherwise, so an older program is never asked for it.
		const canRegions = !!(status.supported && status.supported.regions);
		const regions = E('input', { 'type': 'checkbox' });
		regions.checked = canRegions && status.regions === true;
		const regionsRow = canRegions ? [
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Measure the latency to the regions') ]),
				E('div', { 'class': 'cbi-value-field' }, [
					regions,
					E('p', { 'class': 'cbi-value-description' }, [ _('The device measures its latency to each region of the panel and reports it, so that the panel can place it in the nearest region. Off by default; enrolling again without it turns it off.') ])
				])
			])
		] : [];
		ui.showModal(_('Enroll device'), [
			E('p', {}, [ _('Enter the panel address and the one-time enrollment credential issued by the administrator.') ]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Panel address') ]),
				E('div', { 'class': 'cbi-value-field' }, [ control ])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Enrollment credential') ]),
				E('div', { 'class': 'cbi-value-field' }, [ token ])
			])
		].concat(regionsRow, [
			E('div', { 'class': 'right' }, [
				E('button', { 'class': 'btn', 'click': ui.hideModal }, [ _('Cancel') ]),
				' ',
				E('button', {
					'class': 'btn cbi-button-action',
					'click': ui.createHandlerFn(this, function() {
						return callEnroll(control.value.trim(), token.value.trim(), canRegions ? regions.checked : undefined).then(function(res) {
							token.value = '';
							if (res.result !== 'started')
								return finish(res);
							// The program runs in the background (a request would not
							// outlast the web server's limit): poll until it is done.
							ui.showModal(_('Enroll device'), [
								E('p', { 'class': 'spinning' }, [ _('Enrolling…') ]),
								E('p', { 'class': 'cbi-value-description' }, [ _('This may take a few minutes. Keep this page open.') ])
							]);
							return waitEnroll().then(finish);
						});
					})
				}, [ _('Enroll') ])
			])
		]));
	},

	renderSubnets: function(status, lans) {
		const requested = Array.isArray(status.requested) ? status.requested : [];
		const approved = approvedSubnets(status);
		const known = {};
		const boxes = [];

		function addRow(cidr, label) {
			if (known[cidr])
				return;
			known[cidr] = true;
			const box = E('input', { 'type': 'checkbox', 'value': cidr });
			box.checked = requested.indexOf(cidr) >= 0;
			boxes.push(box);
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'width': '1%' }, [ box ]),
				E('td', { 'class': 'td' }, [ cidr ]),
				E('td', { 'class': 'td' }, [ label || '—' ]),
				E('td', { 'class': 'td' }, [ subnetState(cidr, requested, approved) || '—' ])
			]);
		}

		const rows = [];
		lans.forEach(function(lan) { const r = addRow(lan.cidr, lan.interface); if (r) rows.push(r); });
		requested.concat(approved || []).forEach(function(cidr) { const r = addRow(cidr, null); if (r) rows.push(r); });

		const other = E('input', {
			'class': 'cbi-input-text', 'type': 'text', 'placeholder': '192.168.10.0/24, 10.20.0.0/16'
		});

		const submit = E('button', {
			'class': 'btn cbi-button-action',
			'click': ui.createHandlerFn(this, function() {
				const cidrs = boxes.filter(function(b) { return b.checked; }).map(function(b) { return b.value; });
				other.value.split(/[\s,]+/).forEach(function(v) {
					if (v !== '' && cidrs.indexOf(v) < 0)
						cidrs.push(v);
				});
				return callRequestSubnets(cidrs).then(function(res) {
					let message = REQUEST_RESULTS[res.result] || REQUEST_RESULTS.error;
					if (res.result === 'refused' && REFUSED_REASONS[res.reason])
						message = REFUSED_REASONS[res.reason];
					ui.addNotification(null, E('p', {}, [ message ]), res.result === 'ok' ? 'info' : 'danger');
					if (res.result === 'ok')
						window.setTimeout(function() { location.reload(); }, 1500);
				});
			})
		}, [ _('Submit request') ]);

		const disabled = !status.enrolled || !status.supported || !status.supported.subnet_request;
		if (disabled)
			submit.setAttribute('disabled', 'disabled');

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Advertised LAN subnets') ]),
			E('div', { 'class': 'cbi-section-descr' },
				[ _('Select the LAN subnets that other mesh members may reach through this router. The request is sent to the panel and takes effect after an administrator approves it. Submitting an empty selection withdraws a pending request.') ]),
			E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th' }, []),
					E('th', { 'class': 'th' }, [ _('Subnet') ]),
					E('th', { 'class': 'th' }, [ _('Interface') ]),
					E('th', { 'class': 'th' }, [ _('State') ])
				])
			].concat(rows.length ? rows : [
				E('tr', { 'class': 'tr placeholder' }, [ E('td', { 'class': 'td' }, [ E('em', {}, [ _('No private LAN subnet found') ]) ]) ])
			])),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Other subnets') ]),
				E('div', { 'class': 'cbi-value-field' }, [ other ])
			]),
			E('div', { 'class': 'right' }, [ submit ])
		]);
	},

	// Region change: shown only while region measurement is on and the
	// program has the command. Values from the state are inserted as text.
	renderRegion: function(status) {
		if (status.regions !== true || !status.supported || !status.supported.region_request)
			return null;
		const requests = Array.isArray(status.region_requests) ? status.region_requests : [];
		const pending = requests.some(function(r) { return r.state === 'pending'; });
		const disabled = !status.enrolled;

		function row(title, value) {
			return E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '33%' }, [ title ]),
				E('td', { 'class': 'td left' }, [ value ])
			]);
		}

		const rows = [ row(_('Current region'), typeof status.region === 'string' && status.region !== '' ? status.region : '—') ];
		if (!requests.length)
			rows.push(row(_('Request'), _('No request')));
		requests.forEach(function(r) {
			rows.push(row(_('Requested region'), r.region || '—'));
			rows.push(row(_('State'), r.state === 'pending' ? _('Pending') : _('Rejected')));
			rows.push(row(_('Reason'), r.reason || '—'));
			if (r.state === 'rejected')
				rows.push(row(_('Rejection reason'), r.reject_reason || '—'));
		});

		const region = E('input', {
			'class': 'cbi-input-text', 'type': 'text', 'placeholder': 'eu', 'maxlength': '16'
		});
		const reason = E('input', {
			'class': 'cbi-input-text', 'type': 'text'
		});

		function report(res, okMessage, refused) {
			let message = REGION_RESULTS[res.result] || REGION_RESULTS.error;
			if (res.result === 'ok')
				message = okMessage;
			if (res.result === 'refused' && refused[res.reason])
				message = refused[res.reason];
			ui.addNotification(null, E('p', {}, [ message ]), res.result === 'ok' ? 'info' : 'danger');
			if (res.result === 'ok')
				window.setTimeout(function() { location.reload(); }, 1500);
		}

		const submit = E('button', {
			'class': 'btn cbi-button-action',
			'click': ui.createHandlerFn(this, function() {
				const text = reason.value.trim();
				return callRequestRegion(region.value.trim(), text === '' ? undefined : text).then(function(res) {
					report(res, REGION_RESULTS.ok, REGION_REFUSED_REASONS);
				});
			})
		}, [ _('Submit region request') ]);

		const withdraw = E('button', {
			'class': 'btn cbi-button-negative',
			'click': ui.createHandlerFn(this, function() {
				return callWithdrawRegion().then(function(res) {
					report(res, REGION_RESULTS.withdrawn, REGION_REFUSED_REASONS);
				});
			})
		}, [ _('Withdraw request') ]);

		if (disabled) {
			submit.setAttribute('disabled', 'disabled');
			withdraw.setAttribute('disabled', 'disabled');
		}

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Region change') ]),
			E('div', { 'class': 'cbi-section-descr' },
				[ _('Request to move this device to another region. The request is sent to the panel and takes effect after the network manager approves it.') ]),
			E('table', { 'class': 'table' }, rows),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Region code') ]),
				E('div', { 'class': 'cbi-value-field' }, [ region ])
			]),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, [ _('Reason (optional)') ]),
				E('div', { 'class': 'cbi-value-field' }, [ reason ])
			]),
			E('div', { 'class': 'right' }, pending ? [ withdraw, ' ', submit ] : [ submit ])
		]);
	},

	render: function(data) {
		const status = data[0] || {};
		const lans = Array.isArray(data[1]) ? data[1] : [];
		const self = this;

		const m = new form.Map('anixops-mesh', _('Intranet mesh'),
			_('Networks, addresses and peers of this device are assigned by the panel. This page only controls the service, enrollment and subnet requests.'));
		const s = m.section(form.NamedSection, 'main', 'device', _('Service'));
		s.addremove = false;
		s.option(form.Flag, 'enabled', _('Enable service'),
			_('The service starts only after the device has been enrolled.'));

		const enrollment = E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, [ _('Enrollment') ]),
			E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '33%' }, [ _('State') ]),
					E('td', { 'class': 'td left' }, [ status.enrolled ? _('Enrolled') : _('Not enrolled') ])
				]),
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '33%' }, [ _('Panel address') ]),
					E('td', { 'class': 'td left' }, [ status.control || '—' ])
				])
			].concat(status.enrolled && status.supported && status.supported.regions ? [
				E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td left', 'width': '33%' }, [ _('Region measurement') ]),
					E('td', { 'class': 'td left' }, [ status.regions === true ? _('On') : _('Off') ])
				])
			] : [])),
			E('div', { 'class': 'right' }, [ E('button', {
				'class': 'btn cbi-button-action',
				'click': function() { self.enrollDialog(status); }
			}, [ status.enrolled ? _('Enroll again') : _('Enroll') ]) ])
		]);

		return m.render().then(function(node) {
			return E('div', {}, [ node, enrollment, self.renderSubnets(status, lans), self.renderRegion(status) ].filter(function(part) { return part !== null; }));
		});
	}
});
