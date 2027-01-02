'use strict';
'require view';
'require rpc';
'require poll';
'require ui';
'require dom';

function rpcCall(method, params) {
	var spec = { object: 'luci.warren', method: method };
	if (params) spec.params = params;
	return rpc.declare(spec);
}

var callStatus = rpcCall('status'),
	callService = rpcCall('service', ['action']),
	callEnroll = rpcCall('enroll', ['server', 'token', 'name', 'fwmark', 'force']),
	callDisconnect = rpcCall('disconnect', ['forget']),
	callUpdateCheck = rpcCall('update_check', ['channel']),
	callUpdateApply = rpcCall('update_apply'),
	callUpdateStatus = rpcCall('update_status');

function errMsg(e) { return String(e && e.message ? e.message : e); }
function alertBox(kind, content) { return E('div', { 'class': 'alert-message ' + kind }, content); }

function formatBytes(bytes) {
	if (bytes == null || isNaN(bytes)) return '—';
	var n = Number(bytes), units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'], i = 0;
	while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
	return (i ? n.toFixed(n >= 100 ? 0 : n >= 10 ? 1 : 2) : n) + ' ' + units[i];
}

function formatAge(secs) {
	if (secs == null || isNaN(secs)) return '—';
	var s = Math.max(0, Math.floor(Number(secs))), m = Math.floor(s / 60), h = Math.floor(m / 60), d = Math.floor(h / 24);
	return (s < 60 ? s + 's' : s < 3600 ? m + 'm ' + (s % 60) + 's' : s < 86400 ? h + 'h ' + (m % 60) + 'm' : d + 'd ' + (h % 24) + 'h') + ' ' + _('ago');
}

function formatLastContact(ts) {
	var n = Number(ts);
	if (ts == null || isNaN(ts) || n <= 0) return '—';
	var local = new Date(n * 1000).toLocaleString(), diff = Math.floor(Date.now() / 1000) - n;
	return E('span', { 'title': local }, diff < 0 ? local : formatAge(diff));
}

function formatFwmark(val, empty) {
	if (val == null || val === '' || val === 0 || val === '0') return empty;
	return typeof val === 'number' ? '0x' + (val >>> 0).toString(16) : String(val);
}

function makeBadge(text, bg) {
	return E('span', { 'class': 'label', 'style': 'display:inline-block;padding:2px 8px;border-radius:3px;font-weight:600;font-size:90%;color:#fff;background:' + bg }, text);
}

var STATE_BADGES = {
	connected: ['Connected', '#2e7d32'], connecting: ['Connecting', '#ed6c02'],
	starting: ['Starting', '#1565c0'], disconnected: ['Disconnected', '#ed6c02'],
	stopped: ['Stopped', '#6c757d'], not_registered: ['Not Registered', '#6c757d'],
	error: ['Error', '#c62828']
};

var ROUTE_BADGES = {
	active: ['active', '#2e7d32'], opted_out: ['opted out', '#6c757d'], 'opted-out': ['opted out', '#6c757d'],
	route_opted_out: ['Route opted out', '#6c757d'], conflicted: ['conflicted', '#c62828'],
	conflict: ['conflicted', '#c62828'], route_conflict: ['Route conflict', '#c62828']
};

function renderStateBadge(data) {
	var st = data && data.state ? String(data.state) : (data && data.registered ? (data.running ? 'connected' : 'stopped') : 'not_registered');
	var b = STATE_BADGES[st];
	return makeBadge(b ? _(b[0]) : st, b ? b[1] : '#6c757d');
}

function renderPathBadge(peer) {
	if (peer.is_hub) return makeBadge(_('hub'), '#1565c0');
	if (peer.path === 'direct') return makeBadge(_('direct'), '#2e7d32');
	if (peer.path === 'relay') return makeBadge(_('relay'), '#ed6c02');
	return E('span', {}, '—');
}

function renderRouteStateBadge(state) {
	var b = ROUTE_BADGES[state];
	return makeBadge(b ? _(b[0]) : (state || '—'), b ? b[1] : '#6c757d');
}

function statusRow(label, value) {
	return E('div', { 'class': 'tr' }, [
		E('div', { 'class': 'td left', 'style': 'width:33%;font-weight:600' }, label),
		E('div', { 'class': 'td left' }, value)
	]);
}

function fieldRow(title, control, desc) {
	var children = Array.isArray(control) ? control : [control];
	if (desc) children.push(E('div', { 'class': 'cbi-value-description' }, desc));
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, title),
		E('div', { 'class': 'cbi-value-field' }, children)
	]);
}

function buildTable(headers, items, emptyText, mapRow) {
	var rows = [E('div', { 'class': 'tr table-titles' }, headers.map(function(h) { return E('div', { 'class': 'th' }, h); }))];
	if (!items.length) {
		rows.push(E('div', { 'class': 'tr placeholder' }, [E('div', { 'class': 'td' }, E('em', {}, emptyText))]));
	} else {
		items.forEach(function(item, i) {
			rows.push(E('div', { 'class': 'tr cbi-rowstyle-' + ((i % 2) + 1) }, mapRow(item).map(function(c) {
				return (c && c._td) ? E('div', { 'class': 'td', 'title': c.title }, c.val) : E('div', { 'class': 'td' }, c);
			})));
		});
	}
	return E('div', { 'class': 'table' }, rows);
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

function renderPrereqAlert(prereqs, pkgMgr) {
	if (!prereqs || prereqs.ready !== false) return null;
	var missing = [];
	if (!prereqs.curl) missing.push('curl');
	if (!prereqs.ca_bundle) missing.push('ca-bundle');
	if (!missing.length) missing = ['curl', 'ca-bundle'];
	var cmd = pkgMgr === 'apk'
		? 'apk add ' + missing.join(' ')
		: (pkgMgr === 'opkg' ? 'opkg update && opkg install ' + missing.join(' ') : null);
	var parts = [
		E('strong', {}, _('Update prerequisites missing: ')),
		cmd
			? _('Install %s to check for and apply Warren updates: ').format(missing.join(', '))
			: _('Install OpenWrt packages %s to check for and apply Warren updates.').format(missing.join(', '))
	];
	if (cmd) parts.push(E('code', {}, cmd));
	return alertBox('warning', parts);
}

function makeOutputBox(text) {
	return E('pre', {
		'style': 'margin-top:10px;max-height:220px;overflow-y:auto;white-space:pre-wrap;word-break:break-word;padding:10px;border-radius:4px;font-family:monospace;font-size:90%;border:1px solid rgba(128,128,128,0.3);background:rgba(128,128,128,0.08)'
	}, text);
}

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return Promise.all([
			callStatus().catch(function(err) { return { error: errMsg(err) }; }),
			callUpdateStatus().catch(function() { return { ok: true, state: 'idle' }; })
		]);
	},

	closeModal: function() {
		ui.hideModal();
		this._modalOpen = false;
	},

	isUpdating: function() {
		return Boolean(this._updateJob && this._updateJob.state === 'running');
	},

	refreshStatus: function() {
		var self = this;
		if (self._inFlight) return Promise.resolve();
		self._inFlight = true;
		return callStatus().then(function(data) {
			self._latestData = data || {};
			self.updateDisplay(self._latestData);
		}).catch(function(err) {
			if (self.isUpdating() && self._latestData && !self._latestData.error)
				return;
			self._latestData = { error: errMsg(err) };
			self.updateDisplay(self._latestData);
		}).finally(function() { self._inFlight = false; });
	},

	stopUpdatePoll: function() {
		this._updatePolling = false;
		if (this._updatePollTimer) {
			clearTimeout(this._updatePollTimer);
			this._updatePollTimer = null;
		}
	},

	startUpdatePoll: function() {
		var self = this;
		if (self._updatePolling) return;
		self._updatePolling = true;
		self._updateTransientErrors = 0;

		var scheduleNext = function() {
			if (!self._updatePolling) return;
			self._updatePollTimer = setTimeout(function() {
				self._updatePollTimer = null;
				if (!self._statusContainer || (typeof document !== 'undefined' && document.body && !document.body.contains(self._statusContainer))) {
					self.stopUpdatePoll();
					return;
				}
				self.pollUpdateJob(scheduleNext);
			}, 2000);
		};
		scheduleNext();
	},

	pollUpdateJob: function(scheduleNext) {
		var self = this;
		if (!self._updatePolling) return;

		callUpdateStatus().then(function(st) {
			if (!self._updatePolling) return;
			self._updateTransientErrors = 0;
			var state = (st && st.state) || 'idle';
			if (state === 'running') {
				self._updateJob = st;
				self.updateDisplay(self._latestData || {});
				scheduleNext();
				return;
			}
			self.stopUpdatePoll();
			if (state === 'done') {
				self._updateJob = st;
				self._updateCheck = null;
				if (!self._updateNotified) {
					self._updateNotified = true;
					ui.addNotification(null, E('p', _('Warren update completed. Reload the page to load updated LuCI views.')), 'info');
				}
				self.refreshStatus();
				return;
			}
			if (state === 'error') {
				self._updateJob = st;
				self.updateDisplay(self._latestData || {});
				if (!self._updateNotified) {
					self._updateNotified = true;
					ui.addNotification(_('Warren Update Failed'), E('p', st.output || _('Update failed.')), 'danger');
				}
				self.refreshStatus();
				return;
			}
			return callStatus().then(function(fresh) {
				if (fresh && !fresh.error) {
					self._latestData = fresh;
					if (self._preUpdateVersion && fresh.agent_version && fresh.agent_version !== self._preUpdateVersion) {
						self._updateJob = { state: 'done', output: _('Updated to v%s.').format(fresh.agent_version) };
						self._updateCheck = null;
					} else {
						self._updateJob = { state: 'idle' };
					}
					self.updateDisplay(self._latestData);
				}
			}).catch(function() {
				self._updateJob = { state: 'idle' };
				self.updateDisplay(self._latestData || {});
			});
		}).catch(function() {
			if (!self._updatePolling) return;
			self._updateTransientErrors = (self._updateTransientErrors || 0) + 1;
			callStatus().then(function(fresh) {
				if (!self._updatePolling) return;
				if (fresh && !fresh.error && self._preUpdateVersion && fresh.agent_version && fresh.agent_version !== self._preUpdateVersion) {
					self.stopUpdatePoll();
					self._latestData = fresh;
					self._updateJob = { state: 'done', output: _('Updated to v%s.').format(fresh.agent_version) };
					self._updateCheck = null;
					if (!self._updateNotified) {
						self._updateNotified = true;
						ui.addNotification(null, E('p', _('Warren update completed. Reload the page to load updated LuCI views.')), 'info');
					}
					self.updateDisplay(self._latestData);
					return;
				}
				if (self._updateTransientErrors >= 15) {
					self.stopUpdatePoll();
					self._updateJob = { state: 'error', output: _('Lost connection to LuCI while waiting for the update to finish. Reload the page to verify the installed version.') };
					self.updateDisplay(self._latestData || {});
					return;
				}
				scheduleNext();
			}).catch(function() {
				if (!self._updatePolling) return;
				if (self._updateTransientErrors >= 15) {
					self.stopUpdatePoll();
					self._updateJob = { state: 'error', output: _('Lost connection to LuCI while waiting for the update to finish. Reload the page to verify the installed version.') };
					self.updateDisplay(self._latestData || {});
					return;
				}
				scheduleNext();
			});
		});
	},

	handleUpdateCheck: function() {
		var self = this;
		if (self._updateChecking || self.isUpdating()) return Promise.resolve();
		self._updateChecking = true;
		if (self._updateJob && self._updateJob.state !== 'running')
			self._updateJob = null;
		self.updateDisplay(self._latestData || {});

		var curData = self._latestData || {};
		var forChannel = (curData.policy && curData.policy.update_channel) || 'release';
		var forVersion = curData.agent_version || '';

		return callUpdateCheck().then(function(res) {
			var checked = Object.assign({
				_forChannel: (res && res.channel) || forChannel,
				_forVersion: (res && res.current_version) || forVersion
			}, res || { ok: false, output: _('Empty response from update check.') });
			self._updateCheck = checked;
			if (self._latestData && !self._latestData.error && checked.prerequisites) {
				self._latestData.update_prerequisites = checked.prerequisites;
				if (checked.package_manager) self._latestData.package_manager = checked.package_manager;
			}
		}).catch(function(err) {
			self._updateCheck = {
				ok: false,
				output: errMsg(err),
				_forChannel: forChannel,
				_forVersion: forVersion
			};
		}).finally(function() {
			self._updateChecking = false;
			self.updateDisplay(self._latestData || {});
		});
	},

	openUpdateModal: function(data) {
		var self = this, policy = (data && data.policy) || {};
		var channel = policy.update_channel || 'release';
		var statusMsg = E('div', { 'style': 'margin-top:10px' });
		var cancelBtn = E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': function() { self.closeModal(); } }, _('Cancel'));
		var confirmBtn = E('button', {
			'class': 'cbi-button cbi-button-positive',
			'click': function() {
				confirmBtn.disabled = cancelBtn.disabled = true;
				dom.content(statusMsg, E('p', { 'class': 'spinning' }, _('Starting update…')));
				self._preUpdateVersion = (self._latestData && self._latestData.agent_version) || null;
				callUpdateApply().then(function(res) {
					if (res && res.ok) {
						self.closeModal();
						self._updateNotified = false;
						self._updateJob = { state: 'running', output: res.already_running ? (res.output || '') : '' };
						self.updateDisplay(self._latestData || {});
						self.startUpdatePoll();
						return;
					}
					dom.content(statusMsg, alertBox('error', (res && res.output) || _('Failed to start Warren update.')));
					confirmBtn.disabled = cancelBtn.disabled = false;
				}).catch(function(err) {
					dom.content(statusMsg, alertBox('error', errMsg(err)));
					confirmBtn.disabled = cancelBtn.disabled = false;
				});
			}
		}, _('Update now'));

		var summary = this._updateCheck && this._updateCheck.ok && this._updateCheck.update_available
			? _('Download, verify, and install Warren %s from the "%s" channel (and sync luci-app-warren if included). The VPN tunnel will briefly restart and LuCI may reload during the update.').format(
				this._updateCheck.latest_tag || ('v' + this._updateCheck.latest_version), channel)
			: _('Download, verify, and install the latest Warren build on the "%s" channel (and sync luci-app-warren if included). The VPN tunnel will briefly restart and LuCI may reload during the update.').format(channel);

		self._modalOpen = true;
		ui.showModal(_('Update Warren'), [
			E('p', {}, summary),
			statusMsg,
			E('div', { 'class': 'right', 'style': 'margin-top:12px' }, [cancelBtn, ' ', confirmBtn])
		]);
	},

	handleServiceAction: function(action, btn) {
		var self = this;
		if (btn) btn.disabled = true;
		return callService(action).then(function(res) {
			if (res && res.ok)
				ui.addNotification(null, E('p', _('Service action "%s" completed.').format(action)), 'info');
			else
				ui.addNotification(_('Warren Service Error'), E('p', (res && res.output) || _('Service action "%s" failed.').format(action)), 'danger');
			return self.refreshStatus();
		}).catch(function(err) {
			ui.addNotification(_('Warren Service Error'), E('p', errMsg(err)), 'danger');
		}).finally(function() { if (btn) btn.disabled = false; });
	},

	openDisconnectModal: function() {
		var self = this;
		var forgetCb = E('input', { 'type': 'checkbox', 'id': 'warren-disconnect-forget', 'style': 'margin-right:6px' });
		var statusMsg = E('div', { 'style': 'margin-top:10px' });
		var cancelBtn = E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': function() { self.closeModal(); } }, _('Cancel'));
		var confirmBtn = E('button', {
			'class': 'cbi-button cbi-button-negative',
			'click': function() {
				confirmBtn.disabled = cancelBtn.disabled = true;
				dom.content(statusMsg, E('p', { 'class': 'spinning' }, _('Disconnecting…')));
				callDisconnect(Boolean(forgetCb.checked)).then(function(res) {
					if (res && res.ok) {
						self.closeModal();
						ui.addNotification(null, E('p', forgetCb.checked
							? _('Warren disconnected and local device registration removed.')
							: _('Warren disconnected.')), 'info');
						return self.refreshStatus();
					}
					dom.content(statusMsg, alertBox('error', (res && res.output) || _('Failed to disconnect Warren.')));
					confirmBtn.disabled = cancelBtn.disabled = false;
				}).catch(function(err) {
					dom.content(statusMsg, alertBox('error', errMsg(err)));
					confirmBtn.disabled = cancelBtn.disabled = false;
				});
			}
		}, _('Disconnect'));

		self._modalOpen = true;
		ui.showModal(_('Disconnect Warren'), [
			E('p', {}, _('Stop the Warren service and tear down the WireGuard tunnel interface.')),
			E('label', { 'style': 'display:flex;align-items:center;margin:10px 0;cursor:pointer' }, [
				forgetCb,
				E('span', {}, _('Also forget local device registration and keys (requires re-enrollment to reconnect)'))
			]),
			statusMsg,
			E('div', { 'class': 'right', 'style': 'margin-top:12px' }, [cancelBtn, ' ', confirmBtn])
		]);
	},

	buildEnrollForm: function(isModal, data) {
		var self = this, policy = (data && data.policy) || {};
		var mkInput = function(type, placeholder, value, extra) {
			var attrs = { 'type': type, 'class': 'cbi-input-text', 'placeholder': placeholder };
			if (isModal) attrs.style = 'width:100%';
			if (value != null) attrs.value = value;
			if (extra) Object.keys(extra).forEach(function(k) { attrs[k] = extra[k]; });
			return E('input', attrs);
		};
		var serverIn = mkInput('text', 'https://warren.example.com', isModal ? ((data && data.server) || '') : null);
		var tokenIn = mkInput('password', 'wrt_…', null, { 'autocomplete': 'off' });
		var nameIn = mkInput('text', _('Optional (defaults to router hostname)'), isModal ? ((data && data.device_name) || '') : null);
		var fwmarkIn = mkInput('text', '0x200000', isModal ? formatFwmark(policy.fwmark != null ? policy.fwmark : (data && data.live_fwmark), '') : null);
		var feedback = E('div', { 'style': 'margin-top:10px' });
		var cancelBtn = isModal ? E('button', { 'class': 'cbi-button cbi-button-neutral', 'click': function() { self.closeModal(); } }, _('Cancel')) : null;
		var setDisabled = function(v) { submitBtn.disabled = v; if (cancelBtn) cancelBtn.disabled = v; };

		var submitBtn = E('button', {
			'class': 'cbi-button cbi-button-positive',
			'click': function() {
				var server = serverIn.value.trim(), token = tokenIn.value.trim(),
					name = nameIn.value.trim(), fwmark = fwmarkIn.value.trim();
				var err = validateEnrollFields(server, token, fwmark);
				if (err) { dom.content(feedback, alertBox('error', err)); return; }
				setDisabled(true);
				dom.content(feedback, E('p', { 'class': 'spinning' }, isModal
					? _('Re-enrolling and restarting service…')
					: _('Enrolling device and starting Warren service…')));
				callEnroll(server, token, name, isModal && fwmark === '' ? 'off' : fwmark, isModal).then(function(res) {
					if (res && res.ok) {
						tokenIn.value = '';
						if (isModal) self.closeModal(); else dom.content(feedback, []);
						ui.addNotification(null, E('p', isModal
							? _('Device re-enrolled and Warren service started.')
							: _('Device enrolled and Warren service started.')), 'info');
						return self.refreshStatus();
					}
					dom.content(feedback, alertBox('error', (res && res.output) || (isModal ? _('Re-enrollment failed.') : _('Enrollment failed.'))));
					if (isModal) setDisabled(false);
				}).catch(function(e) {
					dom.content(feedback, alertBox('error', errMsg(e)));
					if (isModal) setDisabled(false);
				}).finally(function() { if (!isModal) setDisabled(false); });
			}
		}, isModal ? _('Re-enroll & Restart') : _('Connect & Start Service'));

		var fields = [
			fieldRow(_('Server URL'), serverIn, !isModal ? _('HTTPS URL of your Warren hub server.') : null),
			fieldRow(_('Registration Token'), tokenIn, !isModal ? _('One-time token passed securely via stdin (never in process arguments).') : null),
			fieldRow(_('Device Name'), nameIn),
			fieldRow(_('Firewall Mark (fwmark)'), fwmarkIn, isModal
				? _('Optional SO_MARK for PBR / NetShift / sing-box / mwan3 bypass (e.g. 0x200000).')
				: _('Optional SO_MARK for underlay UDP sockets (useful for PBR / NetShift / sing-box / mwan3 bypass without static IP lists).'))
		];
		return { fields: fields, feedback: feedback, submitBtn: submitBtn, cancelBtn: cancelBtn, tokenIn: tokenIn };
	},

	openReenrollModal: function(data) {
		var f = this.buildEnrollForm(true, data);
		this._modalOpen = true;
		ui.showModal(_('Re-enroll Device'), [
			E('p', {}, _('Replace the current device registration using a new enrollment token.')),
			E('div', { 'class': 'cbi-section' }, f.fields),
			f.feedback,
			E('div', { 'class': 'right', 'style': 'margin-top:12px' }, [f.cancelBtn, ' ', f.submitBtn])
		]);
	},

	buildEnrollCard: function() {
		var f = this.buildEnrollForm(false, null);
		this._enrollTokenInput = f.tokenIn;
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Enroll Router')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Create a device registration token in your Warren server admin (Devices → Add device), then connect this router below. Warren leaves OpenWrt firewall and dnsmasq untouched by default.')),
			E('div', { 'class': 'cbi-section-node' }, f.fields.concat([fieldRow('', [f.submitBtn, f.feedback])]))
		]);
	},

	renderStatusCard: function(data) {
		var self = this, registered = Boolean(data.registered), running = Boolean(data.running),
			enabled = Boolean(data.service_enabled), policy = data.policy || {};
		var ifaceText = (data.interface || 'warren0') + (data.mtu ? ' (MTU ' + data.mtu + ')' : '');
		var fwmarkDisplay = formatFwmark(data.live_fwmark, _('None'));
		var policyFw = formatFwmark(policy.fwmark, _('None'));
		if (policy.fwmark != null && policyFw !== fwmarkDisplay)
			fwmarkDisplay += ' (' + _('configured') + ': ' + policyFw + ')';

		var exitBadge = !data.exit_node_advertise
			? makeBadge(_('Off'), '#6c757d')
			: (data.exit_node_approved ? makeBadge(_('Advertising (Approved)'), '#2e7d32') : makeBadge(_('Advertising (Pending Approval)'), '#ed6c02'));

		var rows = [
			statusRow(_('Status'), E('span', {}, [
				renderStateBadge(data), ' ',
				E('span', { 'style': 'opacity:0.75;font-size:90%' }, enabled ? _('Autostart enabled') : _('Autostart disabled'))
			])),
			statusRow(_('Server'), data.server || '—'),
			statusRow(_('Device Name'), data.device_name || '—'),
			statusRow(_('Interface'), ifaceText),
			statusRow(_('Overlay IP'), data.address || '—'),
			statusRow(_('Listen Port'), data.listen_port ? String(data.listen_port) : '—'),
			statusRow(_('Active fwmark'), fwmarkDisplay),
			statusRow(_('Exit Node'), exitBadge),
			statusRow(_('Hub Handshake'), formatAge(data.handshake_age_secs)),
			statusRow(_('Transfer (RX / TX)'), formatBytes(data.rx_bytes) + ' / ' + formatBytes(data.tx_bytes)),
			statusRow(_('Last Contact'), formatLastContact(data.last_contact)),
			statusRow(_('Agent Version'), data.agent_version || '—')
		];

		var children = [E('h3', {}, _('Status')), E('div', { 'class': 'table' }, rows)];
		if (registered) {
			var mkBtn = function(cls, label, fn, dis) {
				return E('button', { 'class': 'cbi-button cbi-button-' + cls, 'disabled': dis ? 'disabled' : null, 'click': fn }, label);
			};
			var svc = function(act) { return function(ev) { self.handleServiceAction(act, ev.currentTarget); }; };
			children.push(E('div', { 'style': 'margin-top:12px;display:flex;flex-wrap:wrap;gap:6px' }, [
				mkBtn('positive', _('Start'), svc('start'), running),
				mkBtn('reset', _('Stop'), svc('stop'), !running),
				mkBtn('action', _('Restart'), svc('restart')),
				mkBtn('neutral', enabled ? _('Disable Autostart') : _('Enable Autostart'), svc(enabled ? 'disable' : 'enable')),
				mkBtn('neutral', _('Re-enroll'), function() { self.openReenrollModal(data); }),
				mkBtn('negative', _('Disconnect / Forget'), function() { self.openDisconnectModal(); })
			]));
		}
		return E('div', { 'class': 'cbi-section' }, children);
	},

	renderUpdatesCard: function(data) {
		var self = this, policy = (data && data.policy) || {}, registered = Boolean(data && data.registered);
		var check = this._updateCheck, job = this._updateJob, updating = this.isUpdating();
		var prereqs = (data && data.update_prerequisites) || (check && check.prerequisites) || null;
		var pkgMgr = (data && data.package_manager) || (check && check.package_manager) || '';
		var prereqsReady = !prereqs || prereqs.ready !== false;

		var statusCell;
		if (updating) {
			statusCell = E('span', { 'class': 'spinning' }, _('Updating Warren and reloading LuCI…'));
		} else if (this._updateChecking) {
			statusCell = E('span', { 'class': 'spinning' }, _('Checking for updates…'));
		} else if (job && job.state === 'done') {
			statusCell = makeBadge(_('Updated'), '#2e7d32');
		} else if (job && job.state === 'error') {
			statusCell = makeBadge(_('Update failed'), '#c62828');
		} else if (check) {
			if (!check.ok) {
				statusCell = E('span', {}, [
					makeBadge(_('Check failed'), '#c62828'), ' ',
					E('span', {}, check.output || _('Failed to check for updates.'))
				]);
			} else if (check.update_available) {
				var availLabel = check.latest_tag || (check.latest_version ? 'v' + check.latest_version : _('Update'));
				statusCell = makeBadge(_('%s available').format(availLabel), '#1565c0');
			} else {
				statusCell = makeBadge(_('Up to date'), '#2e7d32');
			}
		} else {
			statusCell = E('span', { 'style': 'opacity:0.75' }, _('Not checked'));
		}

		var rows = [
			statusRow(_('Current Version'), data.agent_version ? 'v' + data.agent_version : '—'),
			statusRow(_('Update Channel'), policy.update_channel || 'release'),
			statusRow(_('Automatic Updates'), policy.remote_updates ? makeBadge(_('On'), '#2e7d32') : makeBadge(_('Off'), '#6c757d')),
			statusRow(_('Update Status'), statusCell)
		];

		var children = [E('h3', {}, _('Updates'))];
		var prereqAlert = renderPrereqAlert(prereqs, pkgMgr);
		if (prereqAlert) children.push(prereqAlert);
		children.push(E('div', { 'class': 'table' }, rows));

		if (job && (job.state === 'running' || job.state === 'done' || job.state === 'error')) {
			if (job.output) {
				children.push(makeOutputBox(job.output));
			} else if (job.state === 'running') {
				children.push(E('div', { 'style': 'margin-top:8px;opacity:0.75;font-size:90%' },
					_('Downloading, verifying, and installing update. The tunnel may briefly restart and LuCI may reload.')));
			}
		}

		var upToDate = Boolean(check && check.ok && !check.update_available);
		var applyDisabled = !prereqsReady || !registered || this._updateChecking || updating || upToDate;
		var buttons = [
			E('button', {
				'class': 'cbi-button cbi-button-action',
				'disabled': (this._updateChecking || updating) ? 'disabled' : null,
				'click': function() { self.handleUpdateCheck(); }
			}, _('Check for updates')),
			E('button', {
				'class': 'cbi-button cbi-button-positive',
				'disabled': applyDisabled ? 'disabled' : null,
				'click': function() { self.openUpdateModal(data); }
			}, _('Update now'))
		];
		if (job && job.state === 'done') {
			buttons.push(E('button', {
				'class': 'cbi-button cbi-button-neutral',
				'click': function() { window.location.reload(); }
			}, _('Reload LuCI')));
		}
		children.push(E('div', { 'style': 'margin-top:12px;display:flex;flex-wrap:wrap;gap:6px' }, buttons));

		if (!registered) {
			children.push(E('div', { 'style': 'margin-top:8px;opacity:0.75;font-size:90%' },
				_('Enroll this router before running an update from LuCI.')));
		}
		return E('div', { 'class': 'cbi-section' }, children);
	},

	renderPeersSection: function(data) {
		var peers = Array.isArray(data.peers) ? data.peers : [];
		return E('div', { 'class': 'cbi-section' }, [
			E('h3', {}, _('Peers')),
			buildTable(
				[_('Overlay IP'), _('Path'), _('Endpoint'), _('Allowed IPs'), _('Last Handshake'), _('RX / TX')],
				peers, _('No active WireGuard peers.'),
				function(p) {
					return [
						{ _td: 1, val: p.overlay_ip || '—', title: p.public_key ? String(p.public_key) : '' },
						renderPathBadge(p),
						p.endpoint || '—',
						Array.isArray(p.allowed_ips) ? p.allowed_ips.join(', ') : (p.allowed_ips || '—'),
						formatAge(p.handshake_age_secs),
						formatBytes(p.rx_bytes) + ' / ' + formatBytes(p.tx_bytes)
					];
				}
			)
		]);
	},

	renderRoutesAndDnsSection: function(data) {
		var ext = Array.isArray(data.external_routes) ? data.external_routes : [];
		var gw = Array.isArray(data.gateway_routes) ? data.gateway_routes : [];
		var dns = data.dns || {};
		var dnsHosts = Array.isArray(dns.hosts) ? dns.hosts : [];
		var dnsRules = Array.isArray(dns.rules) ? dns.rules : [];

		return E('div', {}, [
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Routes')),
				E('h4', {}, _('External Subnet Routes')),
				buildTable([_('CIDR'), _('Gateway'), _('State'), _('Label')], ext, _('No external subnet routes.'), function(r) {
					return [r.cidr || '—', r.gateway || '—', renderRouteStateBadge(r.state), r.label || '—'];
				}),
				E('h4', { 'style': 'margin-top:14px' }, _('Advertised Gateway Routes')),
				buildTable([_('CIDR'), _('Label')], gw, _('No advertised gateway routes.'), function(r) {
					return [r.cidr || '—', r.label || '—'];
				})
			]),
			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('DNS Summary')),
				E('div', { 'class': 'table' }, [
					statusRow(_('Backend'), dns.backend || _('Disabled')),
					statusRow(_('Listen Address'), dns.listen || '—'),
					statusRow(_('Domain'), dns.domain || '—'),
					statusRow(_('Hosts'), String(dnsHosts.length))
				]),
				E('h4', { 'style': 'margin-top:14px' }, _('Split-DNS Rules')),
				buildTable([_('Domain'), _('Nameservers'), _('State'), _('Label')], dnsRules, _('No split-DNS rules.'), function(r) {
					return [
						r.domain || '—',
						Array.isArray(r.nameservers) ? r.nameservers.join(', ') : (r.nameservers || '—'),
						renderRouteStateBadge(r.state),
						r.label || '—'
					];
				})
			])
		]);
	},

	updateDisplay: function(data) {
		var nodes = [], hasError = Boolean(data && data.error), registered = Boolean(data && !hasError && data.registered);
		if (!hasError && this._updateCheck) {
			var curChannel = (data.policy && data.policy.update_channel) || 'release';
			var curVer = data.agent_version || '';
			if ((this._updateCheck._forChannel && this._updateCheck._forChannel !== curChannel) ||
			    (this._updateCheck._forVersion && this._updateCheck._forVersion !== curVer)) {
				this._updateCheck = null;
			}
		}
		if (hasError) {
			nodes.push(alertBox('error', [E('strong', {}, _('Error: ')), String(data.error)]));
		} else {
			if (data.last_error)
				nodes.push(alertBox('warning', [E('strong', {}, _('Last error: ')), String(data.last_error)]));
			nodes.push(this.renderStatusCard(data));
			nodes.push(this.renderUpdatesCard(data));
			if (registered) {
				nodes.push(this.renderPeersSection(data));
				nodes.push(this.renderRoutesAndDnsSection(data));
			}
		}
		dom.content(this._statusContainer, nodes);
		if (this._enrollContainer) {
			this._enrollContainer.style.display = (!hasError && !registered) ? '' : 'none';
			if (registered && this._enrollTokenInput) this._enrollTokenInput.value = '';
		}
	},

	render: function(initial) {
		var self = this;
		var initialData = Array.isArray(initial) ? (initial[0] || {}) : (initial || {});
		var initialJob = Array.isArray(initial) ? (initial[1] || null) : null;
		this._latestData = initialData;
		this._inFlight = false;
		this._modalOpen = false;
		this._updateChecking = false;
		this._updateCheck = null;
		this._updateJob = (initialJob && initialJob.state && initialJob.state !== 'idle') ? initialJob : null;
		this._updatePolling = false;
		this._updatePollTimer = null;
		this._updateNotified = false;
		this._preUpdateVersion = null;
		this._statusContainer = E('div', { 'id': 'warren-status-container' });
		this._enrollContainer = E('div', { 'id': 'warren-enroll-container', 'style': 'display:none' }, [this.buildEnrollCard()]);
		this.updateDisplay(this._latestData);

		if (this.isUpdating()) {
			this._preUpdateVersion = (this._latestData && this._latestData.agent_version) || null;
			this.startUpdatePoll();
		}

		if (!this._pollAdded) {
			this._pollAdded = true;
			poll.add(function() { return self._modalOpen ? Promise.resolve() : self.refreshStatus(); }, 5);
		}
		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Warren')),
			E('div', { 'class': 'cbi-map-descr' }, _('Self-hosted WireGuard mesh VPN agent status, peers, and enrollment.')),
			this._enrollContainer,
			this._statusContainer
		]);
	}
});
