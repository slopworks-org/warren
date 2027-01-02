'use strict';
'require view';
'require rpc';
'require ui';
'require dom';

var callStatus = rpc.declare({ object: 'luci.warren', method: 'status' });
var callSetSettings = rpc.declare({
	object: 'luci.warren',
	method: 'set_settings',
	params: [
		'gateway', 'accept_routes', 'manage_firewall', 'fwmark',
		'accept_dns', 'dns_manage_os', 'dns_listen', 'exit_node',
		'update_channel', 'remote_updates'
	]
});

var BOOL_FIELDS = ['accept_routes', 'gateway', 'exit_node', 'manage_firewall', 'accept_dns', 'dns_manage_os'];

function errMsg(e) { return String(e && e.message ? e.message : e); }
function alertBox(kind, content) { return E('div', { 'class': 'alert-message ' + kind }, content); }

function formatFwmarkInput(val) {
	if (val == null || val === '' || val === 0 || val === '0') return '';
	return typeof val === 'number' ? '0x' + (val >>> 0).toString(16) : String(val);
}

function validateFwmark(val) {
	return val === '' || /^(0|off|none|[0-9]+|0[xX][0-9a-fA-F]+)$/.test(val);
}

function validateDnsListen(val) {
	if (val === '' || val === 'auto') return true;
	var m = /^127\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5]):([1-9][0-9]{0,4})$/.exec(val);
	return Boolean(m && parseInt(m[4], 10) >= 1 && parseInt(m[4], 10) <= 65535);
}

function splitHostPort(addr) {
	var i = addr.lastIndexOf(':');
	return i <= 0 ? { host: '127.0.0.1', port: '5355' } : { host: addr.slice(0, i), port: addr.slice(i + 1) };
}

function buildFieldRow(title, control, desc) {
	var children = [control];
	if (desc) children.push(E('div', { 'class': 'cbi-value-description' }, desc));
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, title),
		E('div', { 'class': 'cbi-value-field' }, children)
	]);
}

function makeCodeBlock(text) {
	return E('pre', {
		'style': 'white-space:pre-wrap;word-break:break-word;padding:10px;border-radius:4px;overflow-x:auto;font-family:monospace;font-size:90%;border:1px solid rgba(128,128,128,0.3);background:rgba(128,128,128,0.08)'
	}, text);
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

return view.extend({
	handleSave: null,
	handleSaveApply: null,
	handleReset: null,

	load: function() {
		return callStatus().catch(function(err) { return { error: errMsg(err) }; });
	},

	populateForm: function(data) {
		var policy = (data && data.policy) || {}, listenVal = policy.dns_listen ? String(policy.dns_listen) : '';
		var updateChannel = policy.update_channel === 'main' ? 'main' : 'release';
		var remoteUpdates = Boolean(policy.remote_updates);
		this._currentData = data || {};
		this._savedUpdateChannel = updateChannel;
		this._savedRemoteUpdates = remoteUpdates;
		this._inputs.fwmark.value = formatFwmarkInput(policy.fwmark);
		BOOL_FIELDS.forEach(function(k) { this._inputs[k].checked = Boolean(policy[k]); }, this);
		this._inputs.dns_listen.value = (listenVal === 'auto') ? '' : listenVal;
		this._inputs.update_channel.value = updateChannel;
		this._inputs.remote_updates.checked = remoteUpdates;
		this.updateBanner(data);
		this.updatePrereqBanner(data);
		this.updateReference();
	},

	updatePrereqBanner: function(data) {
		var alert = (data && !data.error) ? renderPrereqAlert(data.update_prerequisites, data.package_manager) : null;
		dom.content(this._updatePrereqContainer, alert ? [alert] : []);
	},

	updateBanner: function(data) {
		var nodes = [];
		if (data && data.error)
			nodes.push(alertBox('error', [E('strong', {}, _('Error: ')), String(data.error)]));
		else if (data && !data.registered)
			nodes.push(alertBox('info', _('This router is not enrolled yet. You can still configure policy defaults here before connecting on the Overview tab.')));
		dom.content(this._bannerContainer, nodes);
	},

	updateReference: function() {
		var data = this._currentData || {}, dns = data.dns || {}, iface = data.interface || 'warren0';
		var rawFw = this._inputs.fwmark.value.trim();
		var fwEx = (rawFw && rawFw !== '0' && rawFw !== 'off' && rawFw !== 'none') ? rawFw : '0x200000';
		var rawListen = this._inputs.dns_listen.value.trim();
		var listenAddr = (rawListen && rawListen !== 'auto' && validateDnsListen(rawListen)) ? rawListen : (dns.listen || '127.0.0.1:5355');
		var hp = splitHostPort(listenAddr), dnsDomain = dns.domain || 'warren.internal';

		var fwSnippet = [
			'# Create a dedicated firewall zone for ' + iface + ' without exposing router input ports:',
			'uci set firewall.warren=zone', 'uci set firewall.warren.name=\'warren\'',
			'uci add_list firewall.warren.device=\'' + iface + '\'',
			'uci set firewall.warren.input=\'REJECT\'', 'uci set firewall.warren.output=\'ACCEPT\'',
			'uci set firewall.warren.forward=\'REJECT\'',
			'# Optional: allow LAN clients to initiate connections to Warren peers:',
			'# uci add firewall forwarding', '# uci set firewall.@forwarding[-1].src=\'lan\'',
			'# uci set firewall.@forwarding[-1].dest=\'warren\'',
			'uci commit firewall', '/etc/init.d/firewall reload'
		].join('\n');

		var dnsmasqSnippet = [
			'# Forward ' + dnsDomain + ' from dnsmasq to Warren\'s local DNS stub (' + listenAddr + ')',
			'# without enabling automatic dnsmasq management:',
			'uci add_list dhcp.@dnsmasq[0].server=\'/' + dnsDomain + '/' + hp.host + '#' + hp.port + '\'',
			'uci commit dhcp', '/etc/init.d/dnsmasq reload'
		].join('\n');

		var singboxSnippet = [
			'// sing-box DNS server & rule example targeting ' + listenAddr + ':', '{', '  "dns": {',
			'    "servers": [', '      { "tag": "warren-dns", "address": "udp://' + listenAddr + '", "detour": "direct" }', '    ],',
			'    "rules": [', '      { "domain_suffix": ["' + dnsDomain + '"], "server": "warren-dns" }', '    ]',
			'  }', '}'
		].join('\n');

		var pbrSnippet = [
			'# Example: bypass PBR / NetShift / custom routing tables for Warren underlay UDP traffic',
			'# marked with fwmark ' + fwEx + ':',
			'ip rule add fwmark ' + fwEx + ' lookup main priority 100'
		].join('\n');

		dom.content(this._referenceContainer, [
			alertBox('info', _('Warren never modifies UCI firewall or dnsmasq unless you explicitly enable automatic management above. The snippets below are read-only reference examples reflecting your current interface, fwmark, and DNS stub settings.')),
			E('h4', {}, _('1. Firewall Zone (Network → Firewall or UCI)')),
			E('p', {}, _('In LuCI, open Network → Firewall → Zones and add a zone covering device "%s", or run:').format(iface)),
			makeCodeBlock(fwSnippet),
			E('h4', { 'style': 'margin-top:14px' }, _('2. Forwarding Warren DNS from dnsmasq or sing-box')),
			E('p', {}, _('Enable "Enable Warren DNS resolver" above while leaving "Manage dnsmasq automatically" off, then forward "%s" to %s:').format(dnsDomain, listenAddr)),
			makeCodeBlock(dnsmasqSnippet),
			makeCodeBlock(singboxSnippet),
			E('h4', { 'style': 'margin-top:14px' }, _('3. Bypassing Policy-Based Routing with fwmark')),
			makeCodeBlock(pbrSnippet)
		]);
	},

	handleApply: function(btn) {
		var self = this, inp = this._inputs;
		var fwmark = inp.fwmark.value.trim(), dnsListen = inp.dns_listen.value.trim();
		if (!validateFwmark(fwmark)) {
			dom.content(this._feedbackContainer, alertBox('error', _('Invalid fwmark. Leave empty, or enter 0, off, none, a decimal integer, or 0x... hex (e.g. 0x200000).')));
			return;
		}
		if (!validateDnsListen(dnsListen)) {
			dom.content(this._feedbackContainer, alertBox('error', _('Invalid DNS listen address. Leave empty / "auto", or enter a loopback address such as 127.0.0.1:5355.')));
			return;
		}
		var showErr = function(msg) {
			dom.content(self._feedbackContainer, alertBox('error', msg));
			ui.addNotification(_('Warren Settings Error'), E('p', msg), 'danger');
		};
		dom.content(this._feedbackContainer, []);
		btn.disabled = true;

		var selectedChannel = inp.update_channel.value === 'main' ? 'main' : 'release';
		var selectedRemote = Boolean(inp.remote_updates.checked);
		var sendChannel = selectedChannel !== this._savedUpdateChannel ? selectedChannel : undefined;
		var sendRemote = selectedRemote !== this._savedRemoteUpdates ? selectedRemote : undefined;

		callSetSettings(
			Boolean(inp.gateway.checked), Boolean(inp.accept_routes.checked), Boolean(inp.manage_firewall.checked),
			fwmark === '' ? 'off' : fwmark,
			Boolean(inp.accept_dns.checked), Boolean(inp.dns_manage_os.checked),
			dnsListen === '' ? 'auto' : dnsListen,
			Boolean(inp.exit_node.checked),
			sendChannel,
			sendRemote
		).then(function(res) {
			if (res && res.ok) {
				ui.addNotification(null, E('p', _('Warren settings saved and applied.')), 'info');
				return callStatus().then(function(fresh) { self.populateForm(fresh || {}); });
			}
			showErr((res && res.output) || _('Failed to save Warren settings.'));
		}).catch(function(err) { showErr(errMsg(err)); })
		.finally(function() { btn.disabled = false; });
	},

	render: function(initialData) {
		var self = this, onRefChange = function() { self.updateReference(); };
		this._bannerContainer = E('div', {});
		this._updatePrereqContainer = E('div', {});
		this._feedbackContainer = E('div', { 'style': 'margin-top:10px' });
		this._referenceContainer = E('div', {});

		this._inputs = {
			fwmark: E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '0x200000', 'input': onRefChange }),
			dns_listen: E('input', { 'type': 'text', 'class': 'cbi-input-text', 'placeholder': '127.0.0.1:5355 (empty = auto)', 'input': onRefChange }),
			update_channel: E('select', { 'class': 'cbi-input-select' }, [
				E('option', { 'value': 'release' }, _('Stable releases (release)')),
				E('option', { 'value': 'main' }, _('Development builds (main)'))
			]),
			remote_updates: E('input', { 'type': 'checkbox' })
		};
		BOOL_FIELDS.forEach(function(k) { this._inputs[k] = E('input', { 'type': 'checkbox' }); }, this);

		var saveBtn = E('button', { 'class': 'cbi-button cbi-button-save', 'click': function(ev) { self.handleApply(ev.currentTarget); } }, _('Save & Apply'));
		var reloadBtn = E('button', {
			'class': 'cbi-button cbi-button-reset',
			'click': function(ev) {
				var btn = ev.currentTarget;
				btn.disabled = true;
				dom.content(self._feedbackContainer, []);
				callStatus().then(function(fresh) { self.populateForm(fresh || {}); })
					.catch(function(err) { ui.addNotification(_('Error'), E('p', errMsg(err)), 'danger'); })
					.finally(function() { btn.disabled = false; });
			}
		}, _('Reload'));

		this.populateForm(initialData || {});

		var section = function(title, rows, topNodes) {
			var children = [E('h3', {}, title)];
			if (topNodes) children = children.concat(topNodes);
			children.push(E('div', { 'class': 'cbi-section-node' }, rows.map(function(r) { return buildFieldRow(r[0], self._inputs[r[1]], r[2]); })));
			return E('div', { 'class': 'cbi-section' }, children);
		};

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Warren Settings')),
			E('div', { 'class': 'cbi-map-descr' }, _('Configure Warren routing, firewall mark, DNS, and update behavior. Changes are saved to /etc/warren/ and signaled to the running agent without touching UCI.')),
			this._bannerContainer,
			section(_('Underlay & Routing Integration'), [
				[_('Firewall mark (fwmark)'), 'fwmark', _('Optional SO_MARK applied to Warren underlay UDP sockets (e.g. 0x200000). Allows PBR, NetShift, sing-box, or mwan3 to bypass Warren traffic without maintaining static hub or peer IP lists. Leave empty or enter 0 to disable.')]
			]),
			section(_('Subnet Routing'), [
				[_('Accept external subnet routes'), 'accept_routes', _('Off by default on OpenWrt. Warning: enabling this installs remote subnet routes directly into the router main routing table, which may affect LAN or policy-based routing.')],
				[_('Act as subnet gateway'), 'gateway', _('Off by default. Advertises subnets approved for this router to peers through the Warren hub.')],
				[_('Advertise as exit node'), 'exit_node', _('Off by default. Opts this router in to forward internet traffic for authorized Warren peers once approved on the server.')],
				[_('Manage firewall rules automatically'), 'manage_firewall', _('Off by default on OpenWrt. On OpenWrt, configuring firewall zones manually in Network → Firewall is recommended instead of automatic firewall rule management.')]
			]),
			section(_('DNS'), [
				[_('Enable Warren DNS resolver'), 'accept_dns', _('Off by default on OpenWrt. Runs a local loopback DNS stub resolver for Warren peer names and split-DNS rules.')],
				[_('Manage dnsmasq automatically'), 'dns_manage_os', _('Off by default on OpenWrt. Warning: enabling this writes a dnsmasq drop-in configuration and restarts dnsmasq.')],
				[_('Local DNS stub address'), 'dns_listen', _('Loopback bind address for Warren DNS (127.x.x.x:port, e.g. 127.0.0.1:5355). Leave empty or enter "auto" for automatic selection.')]
			]),
			section(_('Updates'), [
				[_('Update channel'), 'update_channel', _('Select whether updates track stable releases or development builds from the main branch.')],
				[_('Automatic and dashboard updates'), 'remote_updates', _('Allow automatic background updates and dashboard-triggered updates. Requires curl, ca-bundle, and HTTPS access to github.com.')]
			], [this._updatePrereqContainer]),
			this._feedbackContainer,
			E('div', { 'class': 'cbi-page-actions', 'style': 'margin-top:12px;margin-bottom:20px' }, [reloadBtn, ' ', saveBtn]),
			E('div', { 'class': 'cbi-section' }, [E('h3', {}, _('Manual OpenWrt Integration Reference')), this._referenceContainer])
		]);
	}
});
