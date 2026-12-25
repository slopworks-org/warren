'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require dom';

var callStatus = rpc.declare({
	object: 'luci.warren',
	method: 'status'
});

var callService = rpc.declare({
	object: 'luci.warren',
	method: 'service',
	params: ['action']
});

var callEnroll = rpc.declare({
	object: 'luci.warren',
	method: 'enroll',
	params: ['server', 'token', 'name', 'fwmark', 'force']
});

var callDisconnect = rpc.declare({
	object: 'luci.warren',
	method: 'disconnect',
	params: ['forget']
});

function formatBytes(bytes) {
	if (bytes == null || isNaN(bytes))
		return '—';
	var n = Number(bytes);
	if (n < 1024)
		return n + ' B';
	var units = ['KiB', 'MiB', 'GiB', 'TiB'];
	var idx = -1;
	while (n >= 1024 && idx < units.length - 1) {
		n /= 1024;
		idx++;
	}
	return n.toFixed(n >= 100 ? 0 : (n >= 10 ? 1 : 2)) + ' ' + units[idx];
}

function formatAge(secs) {
	if (secs == null || isNaN(secs))
		return '—';
	var s = Math.max(0, Math.floor(Number(secs)));
	if (s < 60)
		return s + 's ' + _('ago');
	if (s < 3600)
		return Math.floor(s / 60) + 'm ' + (s % 60) + 's ' + _('ago');
	if (s < 86400)
		return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm ' + _('ago');
	return Math.floor(s / 86400) + 'd ' + Math.floor((s % 86400) / 3600) + 'h ' + _('ago');
}

function formatLastContact(ts) {
	if (ts == null || isNaN(ts))
		return '—';
	var n = Number(ts);
	if (n <= 0)
		return '—';
	var localStr = new Date(n * 1000).toLocaleString();
	var nowSecs = Math.floor(Date.now() / 1000);
	var diff = nowSecs - n;
	if (diff < 0)
		return E('span', { 'title': localStr }, localStr);
	return E('span', { 'title': localStr }, formatAge(diff));
}

function formatFwmark(val) {
	if (val == null || val === '' || val === 0 || val === '0')
		return _('None');
	if (typeof val === 'number')
		return '0x' + (val >>> 0).toString(16);
	return String(val);
}

function formatFwmarkInput(val) {
	if (val == null || val === '' || val === 0 || val === '0')
		return '';
	if (typeof val === 'number')
		return '0x' + (val >>> 0).toString(16);
	return String(val);
}

function makeBadge(text, bg) {
	return E('span', {
		'class': 'label',
		'style': 'display:inline-block;padding:2px 8px;border-radius:3px;font-weight:600;font-size:90%;color:#fff;background:' + bg
	}, text);
}

function renderStateBadge(data) {
	var state = data && data.state ? String(data.state) : (data && data.registered ? (data.running ? 'connected' : 'stopped') : 'not_registered');
	switch (state) {
		case 'connected':
			return makeBadge(_('Connected'), '#2e7d32');
		case 'connecting':
			return makeBadge(_('Connecting'), '#ed6c02');
		case 'starting':
			return makeBadge(_('Starting'), '#1565c0');
		case 'disconnected':
			return makeBadge(_('Disconnected'), '#ed6c02');
		case 'stopped':
			return makeBadge(_('Stopped'), '#6c757d');
		case 'not_registered':
			return makeBadge(_('Not Registered'), '#6c757d');
		case 'error':
			return makeBadge(_('Error'), '#c62828');
		default:
			return makeBadge(state, '#6c757d');
	}
}

function renderPathBadge(peer) {
	if (peer.is_hub)
		return makeBadge(_('hub'), '#1565c0');
	if (peer.path === 'direct')
		return makeBadge(_('direct'), '#2e7d32');
	if (peer.path === 'relay')
		return makeBadge(_('relay'), '#ed6c02');
	return E('span', {}, '—');
}

function renderRouteStateBadge(state) {
	switch (state) {
		case 'active':
			return makeBadge(_('active'), '#2e7d32');
		case 'opted_out':
		case 'opted-out':
			return makeBadge(_('opted out'), '#6c757d');
		case 'route_opted_out':
			return makeBadge(_('Route opted out'), '#6c757d');
		case 'conflicted':
		case 'conflict':
			return makeBadge(_('conflicted'), '#c62828');
		case 'route_conflict':
			return makeBadge(_('Route conflict'), '#c62828');
		default:
			return makeBadge(state || '—', '#6c757d');
	}
}

function statusRow(label, value) {
	return E('div', { 'class': 'tr' }, [
		E('div', { 'class': 'td left', 'style': 'width:33%;font-weight:600' }, label),
		E('div', { 'class': 'td left' }, value)
	]);
}

function validateEnrollFields(server, token, fwmark) {
	if (!server || !/^https?:\/\/\S+/.test(server))
		return _('Server URL must start with http:// or https:// and contain no whitespace.');
	if (!token || /\s/.test(token))
		return _('Registration token is required and must contain no whitespace.');
	if (fwmark && !/^(0|off|none|[0-9]+|0[xX][0-9a-fA-F]+)$/.test(fwmark))
		return _('Invalid fwmark format. Use 0, off, decimal, or 0x... hex (for example 0x200000).');
	return null;
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return callStatus().catch(function(err) {
			return { error: String(err && err.message ? err.message : err) };
		});
	},

	refreshStatus: function() {
		var self = this;
		if (self._inFlight)
			return Promise.resolve();
		self._inFlight = true;
		return callStatus().then(function(data) {
			self._latestData = data || {};
			self.updateDisplay(self._latestData);
		}).catch(function(err) {
			self._latestData = { error: String(err && err.message ? err.message : err) };
			self.updateDisplay(self._latestData);
		}).finally(function() {
			self._inFlight = false;
		});
	},

	handleServiceAction: function(action, btn) {
		var self = this;
		if (btn)
			btn.disabled = true;
		return callService(action).then(function(res) {
			if (res && res.ok) {
				ui.addNotification(null, E('p', _('Service action "%s" completed.').format(action)), 'info');
			} else {
				var msg = (res && res.output) ? res.output : _('Service action "%s" failed.').format(action);
				ui.addNotification(_('Warren Service Error'), E('p', msg), 'danger');
			}
			return self.refreshStatus();
		}).catch(function(err) {
			ui.addNotification(_('Warren Service Error'), E('p', String(err && err.message ? err.message : err)), 'danger');
		}).finally(function() {
			if (btn)
				btn.disabled = false;
		});
	},

	openDisconnectModal: function() {
		var self = this;
		var forgetCheckbox = E('input', {
			'type': 'checkbox',
			'id': 'warren-disconnect-forget',
			'style': 'margin-right:6px'
		});
		var statusMsg = E('div', { 'style': 'margin-top:10px' });
		var confirmBtn = E('button', {
			'class': 'cbi-button cbi-button-negative',
			'click': function() {
				confirmBtn.disabled = true;
				cancelBtn.disabled = true;
				dom.content(statusMsg, E('p', { 'class': 'spinning' }, _('Disconnecting…')));
				callDisconnect(Boolean(forgetCheckbox.checked)).then(function(res) {
					if (res && res.ok) {
						ui.hideModal();
						self._modalOpen = false;
						ui.addNotification(null, E('p', forgetCheckbox.checked
							? _('Warren disconnected and local device registration removed.')
							: _('Warren disconnected.')), 'info');
						return self.refreshStatus();
					}
					dom.content(statusMsg, E('div', { 'class': 'alert-message error' },
						(res && res.output) ? res.output : _('Failed to disconnect Warren.')));
					confirmBtn.disabled = false;
					cancelBtn.disabled = false;
				}).catch(function(err) {
					dom.content(statusMsg, E('div', { 'class': 'alert-message error' },
						String(err && err.message ? err.message : err)));
					confirmBtn.disabled = false;
					cancelBtn.disabled = false;
				});
			}
		}, _('Disconnect'));

		var cancelBtn = E('button', {
			'class': 'cbi-button cbi-button-neutral',
			'click': function() {
				ui.hideModal();
				self._modalOpen = false;
			}
		}, _('Cancel'));

		self._modalOpen = true;
		ui.showModal(_('Disconnect Warren'), [
			E('p', {}, _('Stop the Warren service and tear down the WireGuard tunnel interface.')),
			E('label', { 'style': 'display:flex;align-items:center;margin:10px 0;cursor:pointer' }, [
				forgetCheckbox,
				E('span', {}, _('Also forget local device registration and keys (requires re-enrollment to reconnect)'))
			]),
			statusMsg,
			E('div', { 'class': 'right', 'style': 'margin-top:12px' }, [
				cancelBtn,
				' ',
				confirmBtn
			])
		]);
	},

	openReenrollModal: function(data) {
		var self = this;
		var policy = (data && data.policy) || {};
		var serverInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'style': 'width:100%',
			'value': (data && data.server) || '',
			'placeholder': 'https://warren.example.com'
		});
		var tokenInput = E('input', {
			'type': 'password',
			'class': 'cbi-input-text',
			'style': 'width:100%',
			'placeholder': 'wrt_…',
			'autocomplete': 'off'
		});
		var nameInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'style': 'width:100%',
			'value': (data && data.device_name) || '',
			'placeholder': _('Optional (defaults to router hostname)')
		});
		var fwmarkInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'style': 'width:100%',
			'value': formatFwmarkInput(policy.fwmark != null ? policy.fwmark : (data && data.live_fwmark)),
			'placeholder': '0x200000'
		});
		var feedback = E('div', { 'style': 'margin-top:10px' });

		var submitBtn = E('button', {
			'class': 'cbi-button cbi-button-positive',
			'click': function() {
				var server = serverInput.value.trim();
				var token = tokenInput.value.trim();
				var name = nameInput.value.trim();
				var fwmark = fwmarkInput.value.trim();

				var err = validateEnrollFields(server, token, fwmark);
				if (err) {
					dom.content(feedback, E('div', { 'class': 'alert-message error' }, err));
					return;
				}

				submitBtn.disabled = true;
				cancelBtn.disabled = true;
				dom.content(feedback, E('p', { 'class': 'spinning' }, _('Re-enrolling and restarting service…')));

				callEnroll(server, token, name, fwmark === '' ? 'off' : fwmark, true).then(function(res) {
					if (res && res.ok) {
						tokenInput.value = '';
						ui.hideModal();
						self._modalOpen = false;
						ui.addNotification(null, E('p', _('Device re-enrolled and Warren service started.')), 'info');
						return self.refreshStatus();
					}
					dom.content(feedback, E('div', { 'class': 'alert-message error' },
						(res && res.output) ? res.output : _('Re-enrollment failed.')));
					submitBtn.disabled = false;
					cancelBtn.disabled = false;
				}).catch(function(e) {
					dom.content(feedback, E('div', { 'class': 'alert-message error' },
						String(e && e.message ? e.message : e)));
					submitBtn.disabled = false;
					cancelBtn.disabled = false;
				});
			}
		}, _('Re-enroll & Restart'));

		var cancelBtn = E('button', {
			'class': 'cbi-button cbi-button-neutral',
			'click': function() {
				ui.hideModal();
				self._modalOpen = false;
			}
		}, _('Cancel'));

		self._modalOpen = true;
		ui.showModal(_('Re-enroll Device'), [
			E('p', {}, _('Replace the current device registration using a new enrollment token.')),
			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Server URL')),
					E('div', { 'class': 'cbi-value-field' }, [serverInput])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Registration Token')),
					E('div', { 'class': 'cbi-value-field' }, [tokenInput])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Device Name')),
					E('div', { 'class': 'cbi-value-field' }, [nameInput])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Firewall Mark (fwmark)')),
					E('div', { 'class': 'cbi-value-field' }, [
						fwmarkInput,
						E('div', { 'class': 'cbi-value-description' },
							_('Optional SO_MARK for PBR / NetShift / sing-box / mwan3 bypass (e.g. 0x200000).'))
					])
				])
			]),
			feedback,
			E('div', { 'class': 'right', 'style': 'margin-top:12px' }, [
				cancelBtn,
				' ',
				submitBtn
			])
		]);
	},

	buildEnrollCard: function() {
		var self = this;
		var serverInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': 'https://warren.example.com'
		});
		var tokenInput = E('input', {
			'type': 'password',
			'class': 'cbi-input-text',
			'placeholder': 'wrt_…',
			'autocomplete': 'off'
		});
		var nameInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': _('Optional (defaults to router hostname)')
		});
		var fwmarkInput = E('input', {
			'type': 'text',
			'class': 'cbi-input-text',
			'placeholder': '0x200000'
		});
		var feedback = E('div', { 'style': 'margin-top:10px' });

		var connectBtn = E('button', {
			'class': 'cbi-button cbi-button-positive',
			'click': function() {
				var server = serverInput.value.trim();
				var token = tokenInput.value.trim();
				var name = nameInput.value.trim();
				var fwmark = fwmarkInput.value.trim();

				var err = validateEnrollFields(server, token, fwmark);
				if (err) {
					dom.content(feedback, E('div', { 'class': 'alert-message error' }, err));
					return;
				}

				connectBtn.disabled = true;
				dom.content(feedback, E('p', { 'class': 'spinning' }, _('Enrolling device and starting Warren service…')));

				callEnroll(server, token, name, fwmark, false).then(function(res) {
					if (res && res.ok) {
						tokenInput.value = '';
						dom.content(feedback, []);
						ui.addNotification(null, E('p', _('Device enrolled and Warren service started.')), 'info');
						return self.refreshStatus();
					}
					dom.content(feedback, E('div', { 'class': 'alert-message error' },
						(res && res.output) ? res.output : _('Enrollment failed.')));
				}).catch(function(e) {
					dom.content(feedback, E('div', { 'class': 'alert-message error' },
						String(e && e.message ? e.message : e)));
				}).finally(function() {
					connectBtn.disabled = false;
				});
			}
		}, _('Connect & Start Service'));

		this._enrollTokenInput = tokenInput;

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Enroll Router')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Create a device registration token in your Warren server admin (Devices → Add device), then connect this router below. Warren leaves OpenWrt firewall and dnsmasq untouched by default.')),
			E('div', { 'class': 'cbi-section-node' }, [
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Server URL')),
					E('div', { 'class': 'cbi-value-field' }, [
						serverInput,
						E('div', { 'class': 'cbi-value-description' }, _('HTTPS URL of your Warren hub server.'))
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Registration Token')),
					E('div', { 'class': 'cbi-value-field' }, [
						tokenInput,
						E('div', { 'class': 'cbi-value-description' }, _('One-time token passed securely via stdin (never in process arguments).'))
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Device Name')),
					E('div', { 'class': 'cbi-value-field' }, [nameInput])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, _('Firewall Mark (fwmark)')),
					E('div', { 'class': 'cbi-value-field' }, [
						fwmarkInput,
						E('div', { 'class': 'cbi-value-description' },
							_('Optional SO_MARK for underlay UDP sockets (useful for PBR / NetShift / sing-box / mwan3 bypass without static IP lists).'))
					])
				]),
				E('div', { 'class': 'cbi-value' }, [
					E('label', { 'class': 'cbi-value-title' }, ''),
					E('div', { 'class': 'cbi-value-field' }, [
						connectBtn,
						feedback
					])
				])
			])
		]);
	},

	renderStatusCard: function(data) {
		var self = this;
		var registered = Boolean(data.registered);
		var running = Boolean(data.running);
		var enabled = Boolean(data.service_enabled);
		var policy = data.policy || {};

		var ifaceText = data.interface || 'warren0';
		if (data.mtu)
			ifaceText += ' (MTU ' + data.mtu + ')';

		var fwmarkDisplay = formatFwmark(data.live_fwmark);
		if (policy.fwmark != null && formatFwmark(policy.fwmark) !== fwmarkDisplay) {
			fwmarkDisplay += ' (' + _('configured') + ': ' + formatFwmark(policy.fwmark) + ')';
		}

		var statusCell = E('span', {}, [
			renderStateBadge(data),
			' ',
			E('span', { 'style': 'opacity:0.75;font-size:90%' },
				enabled ? _('Autostart enabled') : _('Autostart disabled'))
		]);

		var rows = [
			statusRow(_('Status'), statusCell),
			statusRow(_('Server'), data.server || '—'),
			statusRow(_('Device Name'), data.device_name || '—'),
			statusRow(_('Interface'), ifaceText),
			statusRow(_('Overlay IP'), data.address || '—'),
			statusRow(_('Listen Port'), data.listen_port ? String(data.listen_port) : '—'),
			statusRow(_('Active fwmark'), fwmarkDisplay),
			statusRow(_('Hub Handshake'), formatAge(data.handshake_age_secs)),
			statusRow(_('Transfer (RX / TX)'), formatBytes(data.rx_bytes) + ' / ' + formatBytes(data.tx_bytes)),
			statusRow(_('Last Contact'), formatLastContact(data.last_contact)),
			statusRow(_('Agent Version'), data.agent_version || '—')
		];

		var controls = [];
		if (registered) {
			var startBtn = E('button', {
				'class': 'cbi-button cbi-button-positive',
				'disabled': running ? 'disabled' : null,
				'click': function(ev) { self.handleServiceAction('start', ev.currentTarget); }
			}, _('Start'));

			var stopBtn = E('button', {
				'class': 'cbi-button cbi-button-reset',
				'disabled': !running ? 'disabled' : null,
				'click': function(ev) { self.handleServiceAction('stop', ev.currentTarget); }
			}, _('Stop'));

			var restartBtn = E('button', {
				'class': 'cbi-button cbi-button-action',
				'click': function(ev) { self.handleServiceAction('restart', ev.currentTarget); }
			}, _('Restart'));

			var autostartBtn = E('button', {
				'class': 'cbi-button cbi-button-neutral',
				'click': function(ev) { self.handleServiceAction(enabled ? 'disable' : 'enable', ev.currentTarget); }
			}, enabled ? _('Disable Autostart') : _('Enable Autostart'));

			var reenrollBtn = E('button', {
				'class': 'cbi-button cbi-button-neutral',
				'click': function() { self.openReenrollModal(data); }
			}, _('Re-enroll'));

			var disconnectBtn = E('button', {
				'class': 'cbi-button cbi-button-negative',
				'click': function() { self.openDisconnectModal(); }
			}, _('Disconnect / Forget'));

			controls.push(E('div', { 'style': 'margin-top:12px;display:flex;flex-wrap:wrap;gap:6px' }, [
				startBtn,
				stopBtn,
				restartBtn,
				autostartBtn,
				reenrollBtn,
				disconnectBtn
			]));
		}

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Status')),
			E('div', { 'class': 'table' }, rows)
		].concat(controls));
	},

	renderPeersSection: function(data) {
		var peers = Array.isArray(data.peers) ? data.peers : [];
		var rows = [
			E('div', { 'class': 'tr table-titles' }, [
				E('div', { 'class': 'th' }, _('Overlay IP')),
				E('div', { 'class': 'th' }, _('Path')),
				E('div', { 'class': 'th' }, _('Endpoint')),
				E('div', { 'class': 'th' }, _('Allowed IPs')),
				E('div', { 'class': 'th' }, _('Last Handshake')),
				E('div', { 'class': 'th' }, _('RX / TX'))
			])
		];

		if (peers.length === 0) {
			rows.push(E('div', { 'class': 'tr placeholder' }, [
				E('div', { 'class': 'td' }, E('em', {}, _('No active WireGuard peers.')))
			]));
		} else {
			peers.forEach(function(peer, idx) {
				var allowed = Array.isArray(peer.allowed_ips) ? peer.allowed_ips.join(', ') : (peer.allowed_ips || '—');
				var ipLabel = peer.overlay_ip || '—';
				var keyAttr = peer.public_key ? String(peer.public_key) : '';
				rows.push(E('div', { 'class': 'tr cbi-rowstyle-' + ((idx % 2) + 1) }, [
					E('div', { 'class': 'td', 'title': keyAttr }, ipLabel),
					E('div', { 'class': 'td' }, renderPathBadge(peer)),
					E('div', { 'class': 'td' }, peer.endpoint || '—'),
					E('div', { 'class': 'td' }, allowed),
					E('div', { 'class': 'td' }, formatAge(peer.handshake_age_secs)),
					E('div', { 'class': 'td' }, formatBytes(peer.rx_bytes) + ' / ' + formatBytes(peer.tx_bytes))
				]));
			});
		}

		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Peers')),
			E('div', { 'class': 'table' }, rows)
		]);
	},

	renderRoutesAndDnsSection: function(data) {
		var externalRoutes = Array.isArray(data.external_routes) ? data.external_routes : [];
		var gatewayRoutes = Array.isArray(data.gateway_routes) ? data.gateway_routes : [];
		var dns = data.dns || {};
		var dnsHosts = Array.isArray(dns.hosts) ? dns.hosts : [];
		var dnsRules = Array.isArray(dns.rules) ? dns.rules : [];

		var extRows = [
			E('div', { 'class': 'tr table-titles' }, [
				E('div', { 'class': 'th' }, _('CIDR')),
				E('div', { 'class': 'th' }, _('Gateway')),
				E('div', { 'class': 'th' }, _('State')),
				E('div', { 'class': 'th' }, _('Label'))
			])
		];
		if (externalRoutes.length === 0) {
			extRows.push(E('div', { 'class': 'tr placeholder' }, [
				E('div', { 'class': 'td' }, E('em', {}, _('No external subnet routes.')))
			]));
		} else {
			externalRoutes.forEach(function(r, idx) {
				extRows.push(E('div', { 'class': 'tr cbi-rowstyle-' + ((idx % 2) + 1) }, [
					E('div', { 'class': 'td' }, r.cidr || '—'),
					E('div', { 'class': 'td' }, r.gateway || '—'),
					E('div', { 'class': 'td' }, renderRouteStateBadge(r.state)),
					E('div', { 'class': 'td' }, r.label || '—')
				]));
			});
		}

		var gwRows = [
			E('div', { 'class': 'tr table-titles' }, [
				E('div', { 'class': 'th' }, _('CIDR')),
				E('div', { 'class': 'th' }, _('Label'))
			])
		];
		if (gatewayRoutes.length === 0) {
			gwRows.push(E('div', { 'class': 'tr placeholder' }, [
				E('div', { 'class': 'td' }, E('em', {}, _('No advertised gateway routes.')))
			]));
		} else {
			gatewayRoutes.forEach(function(r, idx) {
				gwRows.push(E('div', { 'class': 'tr cbi-rowstyle-' + ((idx % 2) + 1) }, [
					E('div', { 'class': 'td' }, r.cidr || '—'),
					E('div', { 'class': 'td' }, r.label || '—')
				]));
			});
		}

		var dnsSummaryRows = [
			statusRow(_('Backend'), dns.backend || _('Disabled')),
			statusRow(_('Listen Address'), dns.listen || '—'),
			statusRow(_('Domain'), dns.domain || '—'),
			statusRow(_('Hosts'), String(dnsHosts.length))
		];

		var dnsRuleRows = [
			E('div', { 'class': 'tr table-titles' }, [
				E('div', { 'class': 'th' }, _('Domain')),
				E('div', { 'class': 'th' }, _('Nameservers')),
				E('div', { 'class': 'th' }, _('State')),
				E('div', { 'class': 'th' }, _('Label'))
			])
		];
		if (dnsRules.length === 0) {
			dnsRuleRows.push(E('div', { 'class': 'tr placeholder' }, [
				E('div', { 'class': 'td' }, E('em', {}, _('No split-DNS rules.')))
			]));
		} else {
			dnsRules.forEach(function(rule, idx) {
				var ns = Array.isArray(rule.nameservers) ? rule.nameservers.join(', ') : (rule.nameservers || '—');
				dnsRuleRows.push(E('div', { 'class': 'tr cbi-rowstyle-' + ((idx % 2) + 1) }, [
					E('div', { 'class': 'td' }, rule.domain || '—'),
					E('div', { 'class': 'td' }, ns),
					E('div', { 'class': 'td' }, renderRouteStateBadge(rule.state)),
					E('div', { 'class': 'td' }, rule.label || '—')
				]));
			});
		}

		return E('div', {}, [
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Routes')),
				E('h4', {}, _('External Subnet Routes')),
				E('div', { 'class': 'table' }, extRows),
				E('h4', { 'style': 'margin-top:14px' }, _('Advertised Gateway Routes')),
				E('div', { 'class': 'table' }, gwRows)
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('DNS Summary')),
				E('div', { 'class': 'table' }, dnsSummaryRows),
				E('h4', { 'style': 'margin-top:14px' }, _('Split-DNS Rules')),
				E('div', { 'class': 'table' }, dnsRuleRows)
			])
		]);
	},

	updateDisplay: function(data) {
		var nodes = [];
		var hasError = Boolean(data && data.error);
		var registered = Boolean(data && !hasError && data.registered);

		if (hasError) {
			nodes.push(E('div', { 'class': 'alert-message error' }, [
				E('strong', {}, _('Error: ')),
				String(data.error)
			]));
		} else {
			if (data.last_error) {
				nodes.push(E('div', { 'class': 'alert-message warning' }, [
					E('strong', {}, _('Last error: ')),
					String(data.last_error)
				]));
			}
			nodes.push(this.renderStatusCard(data));
			if (registered) {
				nodes.push(this.renderPeersSection(data));
				nodes.push(this.renderRoutesAndDnsSection(data));
			}
		}

		dom.content(this._statusContainer, nodes);

		if (this._enrollContainer) {
			this._enrollContainer.style.display = (!hasError && !registered) ? '' : 'none';
			if (registered && this._enrollTokenInput)
				this._enrollTokenInput.value = '';
		}
	},

	render: function(initialData) {
		var self = this;
		this._latestData = initialData || {};
		this._inFlight = false;
		this._modalOpen = false;

		this._statusContainer = E('div', { 'id': 'warren-status-container' });
		this._enrollContainer = E('div', { 'id': 'warren-enroll-container', 'style': 'display:none' }, [
			this.buildEnrollCard()
		]);

		this.updateDisplay(this._latestData);

		if (!this._pollAdded) {
			this._pollAdded = true;
			poll.add(function() {
				if (self._modalOpen)
					return Promise.resolve();
				return self.refreshStatus();
			}, 5);
		}

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Warren')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Self-hosted WireGuard mesh VPN agent status, peers, and enrollment.')),
			this._enrollContainer,
			this._statusContainer
		]);
	}
});
