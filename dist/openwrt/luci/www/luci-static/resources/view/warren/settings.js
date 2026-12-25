'use strict';
'require view';
'require rpc';
'require ui';
'require dom';

var callStatus = rpc.declare({
	object: 'luci.warren',
	method: 'status'
});

var callSetSettings = rpc.declare({
	object: 'luci.warren',
	method: 'set_settings',
	params: ['gateway', 'accept_routes', 'manage_firewall', 'fwmark', 'accept_dns', 'dns_manage_os', 'dns_listen']
});

function formatFwmarkInput(val) {
	if (val == null || val === '' || val === 0 || val === '0')
		return '';
	if (typeof val === 'number')
		return '0x' + (val >>> 0).toString(16);
	return String(val);
}

function validateFwmark(val) {
	if (val === '')
		return true;
	return /^(0|off|none|[0-9]+|0[xX][0-9a-fA-F]+)$/.test(val);
}

function validateDnsListen(val) {
	if (val === '' || val === 'auto')
		return true;
	var m = /^127\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5])\.([0-9]|[1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-5]):([1-9][0-9]{0,4})$/.exec(val);
	if (!m)
		return false;
	var port = parseInt(m[4], 10);
	return port >= 1 && port <= 65535;
}

function splitHostPort(addr) {
	var idx = addr.lastIndexOf(':');
	if (idx <= 0)
		return { host: '127.0.0.1', port: '5355' };
	return {
		host: addr.slice(0, idx),
		port: addr.slice(idx + 1)
	};
}

function buildFieldRow(title, control, description) {
	var fieldChildren = [control];
	if (description) {
		fieldChildren.push(E('div', { 'class': 'cbi-value-description' }, description));
	}
	return E('div', { 'class': 'cbi-value' }, [
		E('label', { 'class': 'cbi-value-title' }, title),
		E('div', { 'class': 'cbi-value-field' }, fieldChildren)
	]);
}

function makeCodeBlock(text) {
	return E('pre', {
		'style': 'white-space:pre-wrap;word-break:break-word;padding:10px;border-radius:4px;overflow-x:auto;font-family:monospace;font-size:90%;border:1px solid rgba(128,128,128,0.3);background:rgba(128,128,128,0.08)'
	}, text);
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

	populateForm: function(data) {
		var policy = (data && data.policy) || {};
		this._currentData = data || {};

		this._inputs.fwmark.value = formatFwmarkInput(policy.fwmark);
		this._inputs.accept_routes.checked = Boolean(policy.accept_routes);
		this._inputs.gateway.checked = Boolean(policy.gateway);
		this._inputs.manage_firewall.checked = Boolean(policy.manage_firewall);
		this._inputs.accept_dns.checked = Boolean(policy.accept_dns);
		this._inputs.dns_manage_os.checked = Boolean(policy.dns_manage_os);

		var listenVal = policy.dns_listen ? String(policy.dns_listen) : '';
		this._inputs.dns_listen.value = (listenVal === 'auto') ? '' : listenVal;

		this.updateBanner(data);
		this.updateReference();
	},

	updateBanner: function(data) {
		var nodes = [];
		if (data && data.error) {
			nodes.push(E('div', { 'class': 'alert-message error' }, [
				E('strong', {}, _('Error: ')),
				String(data.error)
			]));
		} else if (data && !data.registered) {
			nodes.push(E('div', { 'class': 'alert-message info' },
				_('This router is not enrolled yet. You can still configure policy defaults here before connecting on the Overview tab.')));
		}
		dom.content(this._bannerContainer, nodes);
	},

	updateReference: function() {
		var data = this._currentData || {};
		var dns = data.dns || {};
		var iface = data.interface || 'warren0';
		var rawFwmark = this._inputs.fwmark.value.trim();
		var fwmarkExample = (rawFwmark && rawFwmark !== '0' && rawFwmark !== 'off' && rawFwmark !== 'none')
			? rawFwmark
			: '0x200000';

		var rawListen = this._inputs.dns_listen.value.trim();
		var listenAddr = (rawListen && rawListen !== 'auto' && validateDnsListen(rawListen))
			? rawListen
			: (dns.listen || '127.0.0.1:5355');
		var hp = splitHostPort(listenAddr);
		var dnsDomain = dns.domain || 'warren.internal';

		var fwSnippet = [
			'# Create a dedicated firewall zone for ' + iface + ' without exposing router input ports:',
			'uci set firewall.warren=zone',
			'uci set firewall.warren.name=\'warren\'',
			'uci add_list firewall.warren.device=\'' + iface + '\'',
			'uci set firewall.warren.input=\'REJECT\'',
			'uci set firewall.warren.output=\'ACCEPT\'',
			'uci set firewall.warren.forward=\'REJECT\'',
			'# Optional: allow LAN clients to initiate connections to Warren peers:',
			'# uci add firewall forwarding',
			'# uci set firewall.@forwarding[-1].src=\'lan\'',
			'# uci set firewall.@forwarding[-1].dest=\'warren\'',
			'uci commit firewall',
			'/etc/init.d/firewall reload'
		].join('\n');

		var dnsmasqSnippet = [
			'# Forward ' + dnsDomain + ' from dnsmasq to Warren\'s local DNS stub (' + listenAddr + ')',
			'# without enabling automatic dnsmasq management:',
			'uci add_list dhcp.@dnsmasq[0].server=\'/' + dnsDomain + '/' + hp.host + '#' + hp.port + '\'',
			'uci commit dhcp',
			'/etc/init.d/dnsmasq reload'
		].join('\n');

		var singboxSnippet = [
			'// sing-box DNS server & rule example targeting ' + listenAddr + ':',
			'{',
			'  "dns": {',
			'    "servers": [',
			'      { "tag": "warren-dns", "address": "udp://' + listenAddr + '", "detour": "direct" }',
			'    ],',
			'    "rules": [',
			'      { "domain_suffix": ["' + dnsDomain + '"], "server": "warren-dns" }',
			'    ]',
			'  }',
			'}'
		].join('\n');

		var pbrSnippet = [
			'# Example: bypass PBR / NetShift / custom routing tables for Warren underlay UDP traffic',
			'# marked with fwmark ' + fwmarkExample + ':',
			'ip rule add fwmark ' + fwmarkExample + ' lookup main priority 100'
		].join('\n');

		dom.content(this._referenceContainer, [
			E('div', { 'class': 'alert-message info' },
				_('Warren never modifies UCI firewall or dnsmasq unless you explicitly enable automatic management above. The snippets below are read-only reference examples reflecting your current interface, fwmark, and DNS stub settings.')),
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
		var self = this;
		var fwmark = this._inputs.fwmark.value.trim();
		var dnsListen = this._inputs.dns_listen.value.trim();

		if (!validateFwmark(fwmark)) {
			dom.content(this._feedbackContainer, E('div', { 'class': 'alert-message error' },
				_('Invalid fwmark. Leave empty, or enter 0, off, none, a decimal integer, or 0x... hex (e.g. 0x200000).')));
			return;
		}
		if (!validateDnsListen(dnsListen)) {
			dom.content(this._feedbackContainer, E('div', { 'class': 'alert-message error' },
				_('Invalid DNS listen address. Leave empty / "auto", or enter a loopback address such as 127.0.0.1:5355.')));
			return;
		}

		dom.content(this._feedbackContainer, []);
		btn.disabled = true;

		callSetSettings(
			Boolean(this._inputs.gateway.checked),
			Boolean(this._inputs.accept_routes.checked),
			Boolean(this._inputs.manage_firewall.checked),
			fwmark === '' ? 'off' : fwmark,
			Boolean(this._inputs.accept_dns.checked),
			Boolean(this._inputs.dns_manage_os.checked),
			dnsListen === '' ? 'auto' : dnsListen
		).then(function(res) {
			if (res && res.ok) {
				ui.addNotification(null, E('p', _('Warren settings saved and applied.')), 'info');
				return callStatus().then(function(fresh) {
					self.populateForm(fresh || {});
				});
			}
			var msg = (res && res.output) ? res.output : _('Failed to save Warren settings.');
			dom.content(self._feedbackContainer, E('div', { 'class': 'alert-message error' }, msg));
			ui.addNotification(_('Warren Settings Error'), E('p', msg), 'danger');
		}).catch(function(err) {
			var msg = String(err && err.message ? err.message : err);
			dom.content(self._feedbackContainer, E('div', { 'class': 'alert-message error' }, msg));
			ui.addNotification(_('Warren Settings Error'), E('p', msg), 'danger');
		}).finally(function() {
			btn.disabled = false;
		});
	},

	render: function(initialData) {
		var self = this;

		this._bannerContainer = E('div', {});
		this._feedbackContainer = E('div', { 'style': 'margin-top:10px' });
		this._referenceContainer = E('div', {});

		var onRefChange = function() { self.updateReference(); };

		this._inputs = {
			fwmark: E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'placeholder': '0x200000',
				'input': onRefChange
			}),
			accept_routes: E('input', { 'type': 'checkbox' }),
			gateway: E('input', { 'type': 'checkbox' }),
			manage_firewall: E('input', { 'type': 'checkbox' }),
			accept_dns: E('input', { 'type': 'checkbox' }),
			dns_manage_os: E('input', { 'type': 'checkbox' }),
			dns_listen: E('input', {
				'type': 'text',
				'class': 'cbi-input-text',
				'placeholder': '127.0.0.1:5355 (empty = auto)',
				'input': onRefChange
			})
		};

		var saveBtn = E('button', {
			'class': 'cbi-button cbi-button-save',
			'click': function(ev) { self.handleApply(ev.currentTarget); }
		}, _('Save & Apply'));

		var reloadBtn = E('button', {
			'class': 'cbi-button cbi-button-reset',
			'click': function(ev) {
				var btn = ev.currentTarget;
				btn.disabled = true;
				dom.content(self._feedbackContainer, []);
				callStatus().then(function(fresh) {
					self.populateForm(fresh || {});
				}).catch(function(err) {
					ui.addNotification(_('Error'), E('p', String(err && err.message ? err.message : err)), 'danger');
				}).finally(function() {
					btn.disabled = false;
				});
			}
		}, _('Reload'));

		this.populateForm(initialData || {});

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('Warren Settings')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Configure Warren routing, firewall mark, and DNS behavior. Changes are saved to /etc/warren/ and signaled to the running agent without touching UCI.')),
			this._bannerContainer,

			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Underlay & Routing Integration')),
				E('div', { 'class': 'cbi-section-node' }, [
					buildFieldRow(
						_('Firewall mark (fwmark)'),
						this._inputs.fwmark,
						_('Optional SO_MARK applied to Warren underlay UDP sockets (e.g. 0x200000). Allows PBR, NetShift, sing-box, or mwan3 to bypass Warren traffic without maintaining static hub or peer IP lists. Leave empty or enter 0 to disable.')
					)
				])
			]),

			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Subnet Routing')),
				E('div', { 'class': 'cbi-section-node' }, [
					buildFieldRow(
						_('Accept external subnet routes'),
						this._inputs.accept_routes,
						_('Off by default on OpenWrt. Warning: enabling this installs remote subnet routes directly into the router main routing table, which may affect LAN or policy-based routing.')
					),
					buildFieldRow(
						_('Act as subnet gateway'),
						this._inputs.gateway,
						_('Off by default. Advertises subnets approved for this router to peers through the Warren hub.')
					),
					buildFieldRow(
						_('Manage firewall rules automatically'),
						this._inputs.manage_firewall,
						_('Off by default on OpenWrt. On OpenWrt, configuring firewall zones manually in Network → Firewall is recommended instead of automatic firewall rule management.')
					)
				])
			]),

			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('DNS')),
				E('div', { 'class': 'cbi-section-node' }, [
					buildFieldRow(
						_('Enable Warren DNS resolver'),
						this._inputs.accept_dns,
						_('Off by default on OpenWrt. Runs a local loopback DNS stub resolver for Warren peer names and split-DNS rules.')
					),
					buildFieldRow(
						_('Manage dnsmasq automatically'),
						this._inputs.dns_manage_os,
						_('Off by default on OpenWrt. Warning: enabling this writes a dnsmasq drop-in configuration and restarts dnsmasq.')
					),
					buildFieldRow(
						_('Local DNS stub address'),
						this._inputs.dns_listen,
						_('Loopback bind address for Warren DNS (127.x.x.x:port, e.g. 127.0.0.1:5355). Leave empty or enter "auto" for automatic selection.')
					)
				])
			]),

			this._feedbackContainer,

			E('div', { 'class': 'cbi-page-actions', 'style': 'margin-top:12px;margin-bottom:20px' }, [
				reloadBtn,
				' ',
				saveBtn
			]),

			E('div', { 'class': 'cbi-section' }, [
				E('h3', {}, _('Manual OpenWrt Integration Reference')),
				this._referenceContainer
			])
		]);
	}
});
