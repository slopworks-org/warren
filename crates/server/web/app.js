// Warren admin UI: a dependency-free single-page app over /api/v1.
// All DOM is built with h(); server data never goes through innerHTML.
'use strict';

const root = document.getElementById('app');
let me = null, server = null, refreshTimer = null, updateBanner = null, serverUpdateState = null, onServerUpdateChange = null;

// ---------- helpers ----------

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function toast(msg) {
  const t = document.getElementById('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => t.classList.remove('show'), 2600);
}

class ApiError extends Error {
  constructor(status, code, message) { super(message); this.status = status; this.code = code; }
}

async function api(method, path, body) {
  const opts = { method, headers: {}, credentials: 'same-origin' };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  if (me && me.csrf && method !== 'GET') opts.headers['X-CSRF-Token'] = me.csrf;
  const r = await fetch('/api/v1' + path, opts);
  let data = null;
  try { data = await r.json(); } catch (_) { /* empty body */ }
  if (!r.ok) throw new ApiError(r.status, data && data.error, (data && data.message) || r.statusText);
  return data;
}

async function attempt(fn, errorEl) {
  try { return await fn(); }
  catch (e) {
    if (e.status === 401 && e.code === 'unauthorized') { me = null; go('/login'); }
    else if (e.code === '2fa_required') go('/profile');
    if (errorEl) errorEl.textContent = e.message;
    else toast(e.message);
    return undefined;
  }
}

const fmtTime = (t) => (t ? new Date(t * 1000).toLocaleString() : '—');
const can = (perm) => !!me && (me.permissions.includes('*') || me.permissions.includes(perm));
const brand = () => h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '' }), 'Warren');
const badge = (cls, text, title) => h('span', { class: 'badge ' + cls, text, title });
const btn = (text, onclick, cls = 'small', extra) => h('button', { class: cls, text, onclick, ...extra });
const check = (input, text) => h('label', { class: 'check' }, input, text);
const actionsCell = (...btns) => h('td', {}, h('div', { class: 'actions' }, ...btns));
const headRow = (title, sub, action, tag = 'h2') => h('div', { class: 'head' },
  sub ? h('div', {}, h(tag, { text: title }), h('p', { class: tag === 'h1' ? 'lead' : 'hint', text: sub })) : h(tag, { text: title }), action);
const codeBlock = (text) => h('div', { class: 'copyline' }, h('div', { class: 'code', text }),
  btn('Copy', async () => { await navigator.clipboard.writeText(text); toast('Copied'); }, 'small', { type: 'button' }));
const qrImage = (svg, alt = 'QR code') => h('div', { class: 'qr' }, h('img', { alt, src: 'data:image/svg+xml;base64,' + btoa(svg) }));
const field = (label, input, hint) => h('div', {}, h('label', { text: label }), input, hint ? h('div', { class: 'hint', text: hint }) : null);
const select = (options, value) => h('select', {}, options.map(([v, t]) => h('option', { value: v, text: t, selected: String(v) === String(value) })));

function ago(t) {
  if (!t) return 'never';
  const s = Math.max(0, Math.floor(Date.now() / 1000 - t));
  if (s < 60) return s + ' s ago';
  if (s < 3600) return Math.floor(s / 60) + ' min ago';
  if (s < 86400) return Math.floor(s / 3600) + ' h ago';
  return Math.floor(s / 86400) + ' d ago';
}

function bytes(n) {
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? n.toFixed(1) : n) + ' ' + u[i];
}

function table(cols, items, rowFn, empty) {
  if (!items.length && empty) return h('div', { class: 'empty', text: empty });
  return h('div', { class: 'table-wrap' }, h('table', {},
    h('thead', {}, h('tr', {}, cols.filter(Boolean).map((c) =>
      Array.isArray(c) ? h('th', { class: c[1], text: c[0] }) : h('th', { text: c })))),
    h('tbody', {}, items.map(rowFn))));
}

function checkList(items, selectedIds, emptyText) {
  const set = new Set(selectedIds);
  const inputs = items.map(([id, label]) => {
    const input = h('input', { type: 'checkbox', value: id, checked: set.has(id) });
    return { id, input, el: check(input, label) };
  });
  const el = h('div', { class: 'checklist' }, inputs.length ? inputs.map((i) => i.el) : h('div', { class: 'hint', text: emptyText }));
  return { el, values: () => inputs.filter((i) => i.input.checked).map((i) => i.id) };
}

function modal(title, build, submitText = 'Save', opts = {}) {
  const error = h('div', { class: 'error' }), body = h('div');
  const submit = submitText ? h('button', { class: 'primary', type: 'submit', text: submitText }) : null;
  const close = () => { dlg.close(); dlg.remove(); };
  const buttons = h('div', { class: 'buttons' }, btn(opts.cancelText || 'Cancel', close, null, { type: 'button' }), submit);
  const wrap = submit
    ? h('form', { method: 'dialog' }, h('h3', { text: title }), body, error, buttons)
    : h('div', { class: 'body' }, h('h3', { text: title }), body, error, buttons);
  const dlg = h('dialog', { class: opts.wide ? 'wide' : null }, wrap);
  const onSubmit = build(body, { error, submit, close });
  if (submit) {
    wrap.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!onSubmit) return close();
      error.textContent = '';
      submit.disabled = true;
      try { if (await onSubmit()) close(); }
      catch (e) { error.textContent = e.message; }
      finally { submit.disabled = false; }
    });
  }
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  return { close, body, submit };
}

const confirmDialog = (title, text, action, danger = true) =>
  modal(title, (body) => { body.append(h('p', { text })); return async () => { await action(); return true; }; }, danger ? 'Confirm' : 'OK');

// ---------- routing and layout ----------

function parseHash() {
  const [path, query] = (location.hash.replace(/^#/, '') || '/devices').split('?');
  return { path, params: new URLSearchParams(query || '') };
}

function go(path) {
  if (location.hash !== '#' + path) location.hash = path;
  else route();
}

const NAV = [['/devices', 'Devices'], ['/users', 'Users', 'users.manage'], ['/settings', 'Settings', 'settings.manage'], ['/audit', 'Audit log'], ['/profile', 'Profile']];

function shell(active, content) {
  const nav = h('nav', { class: 'side' }, brand(),
    NAV.filter(([, , perm]) => !perm || can(perm)).map(([path, label]) =>
      h('a', { href: '#' + path, class: path === active ? 'active' : null, text: label, onclick: () => nav.classList.remove('open') })),
    h('div', { class: 'spacer' }),
    h('div', { class: 'who', text: me.user.username + ' · ' + me.user.role }),
    h('a', { href: '#', text: 'Sign out', onclick: async (e) => {
      e.preventDefault(); await attempt(() => api('POST', '/auth/logout')); me = null; go('/login');
    } }));
  const top = h('div', { class: 'topbar' }, brand(), btn('Menu', () => nav.classList.toggle('open')));
  const banner = me.must_setup_2fa
    ? h('div', { class: 'notice warn', text: 'The administrator requires two-factor authentication. Set it up below to use Warren.' }) : null;
  updateBanner = h('div');
  renderUpdateNotice();
  root.replaceChildren(top, h('div', { class: 'layout' }, nav, h('main', {}, banner, updateBanner, content)));
}

function serverUpdateButton(className = 'small primary', extraDisabled = false) {
  const text = serverUpdateState === 'downloading' ? 'Downloading…'
    : serverUpdateState === 'restarting' ? 'Restarting…'
    : serverUpdateState === 'failed' ? 'The server did not come back; check journalctl -u warren-server' : 'Update now';
  return btn(text, () => updateServer(), className, { disabled: !!serverUpdateState || extraDisabled });
}

function renderUpdateNotice() {
  if (!updateBanner) return;
  if (!server || !server.update || !can('settings.manage')) return updateBanner.replaceChildren();
  const action = server.self_update
    ? serverUpdateButton('small primary')
    : h('span', { text: 'To upgrade, rerun install.sh or pull a new container image.' });
  updateBanner.replaceChildren(h('div', { class: 'notice' },
    'Warren ' + server.update.version + ' is available; this server runs ' + server.version + '. ',
    h('a', { href: server.update.url, target: '_blank', rel: 'noopener', text: 'Release notes' }), ' ', action));
}

function syncServerUpdateUi() { renderUpdateNotice(); if (onServerUpdateChange) onServerUpdateChange(); }

async function updateServer() {
  if (serverUpdateState) return;
  serverUpdateState = 'downloading';
  syncServerUpdateUi();
  const r = await attempt(() => api('POST', '/server/update'));
  if (!r) { serverUpdateState = null; return syncServerUpdateUi(); }
  serverUpdateState = 'restarting';
  syncServerUpdateUi();
  for (let i = 0; i < 60; i++) {
    await new Promise((done) => setTimeout(done, 2000));
    const s = await api('GET', '/server').catch(() => null);
    if (s && s.version === r.version) return location.reload();
  }
  serverUpdateState = 'failed';
  syncServerUpdateUi();
}

async function loadMe() {
  try {
    me = await api('GET', '/me');
    server = await api('GET', '/server').catch(() => null);
  } catch (_) { me = null; }
  return me;
}

const PAGES = { '/devices': devicesPage, '/users': usersPage, '/settings': settingsPage, '/audit': auditPage, '/profile': profilePage };

async function route() {
  clearInterval(refreshTimer);
  onServerUpdateChange = null;
  updateBanner = null;
  const { path, params } = parseHash();
  if (path === '/login') return loginPage();
  if (path === '/setup') return setupPage(params);
  if (path === '/register') return registerPage(params);
  if (!me && !(await loadMe())) return go('/login');
  if (me.must_setup_2fa && path !== '/profile') return go('/profile');
  const content = h('div');
  shell(PAGES[path] ? path : '/devices', content);
  await (PAGES[path] || devicesPage)(content, params);
}

// ---------- sign-in pages ----------

const authCard = (title, ...children) =>
  root.replaceChildren(h('div', { class: 'auth-wrap' }, h('div', { class: 'panel auth' }, brand(), h('h1', { text: title }), ...children)));
const afterLogin = async () => { await loadMe(); go('/devices'); };

async function loginPage() {
  const status = await api('GET', '/auth/status').catch(() => ({}));
  if (status.setup_required) {
    return authCard('Welcome', h('p', { class: 'lead', text: 'No administrator exists yet. Use the setup link from the server log, or run `warren-server create-admin <name>` on the server.' }));
  }
  const error = h('div', { class: 'error' });
  const user = h('input', { autocomplete: 'username', required: true, autofocus: true });
  const pass = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const code = h('input', { inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9 ]{6,7}', placeholder: '123 456' });
  const codeField = field('Authentication code', code, 'From your authenticator app.');
  codeField.hidden = true;
  let step = 'password';
  const form = h('form', {}, field('User name', user), field('Password', pass), codeField, error,
    h('div', { class: 'buttons' }, h('button', { class: 'primary', type: 'submit', text: 'Sign in' })));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    error.textContent = '';
    try {
      if (step === 'password') {
        const r = await api('POST', '/auth/login', { username: user.value, password: pass.value });
        if (r.mfa_required) { step = 'code'; codeField.hidden = false; code.required = true; return code.focus(); }
      } else {
        await api('POST', '/auth/totp', { code: code.value });
      }
      await afterLogin();
    } catch (e) { error.textContent = e.message; }
  });
  authCard('Sign in', form, status.registration === 'invite' ? h('p', { class: 'hint', text: 'Have an invite link? Open it to create your account.' }) : null);
}

function credentialsForm(submitText, onSubmit) {
  const error = h('div', { class: 'error' });
  const user = h('input', { autocomplete: 'username', required: true, autofocus: true, maxlength: 32 });
  const pass = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
  const again = h('input', { type: 'password', autocomplete: 'new-password', required: true });
  const form = h('form', {}, field('User name', user, 'Letters, digits, dots, dashes, underscores.'),
    field('Password', pass, 'At least 10 characters.'), field('Repeat password', again), error,
    h('div', { class: 'buttons' }, h('button', { class: 'primary', type: 'submit', text: submitText })));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    error.textContent = '';
    if (pass.value !== again.value) { error.textContent = 'The passwords differ.'; return; }
    try { await onSubmit(user.value, pass.value); } catch (e) { error.textContent = e.message; }
  });
  return form;
}

const setupPage = (params) => authCard('Create the administrator',
  h('p', { class: 'lead', text: 'This account manages users, devices and settings.' }),
  credentialsForm('Create', async (username, password) => {
    await api('POST', '/auth/setup', { token: params.get('token') || '', username, password });
    await api('POST', '/auth/login', { username, password });
    await afterLogin();
  }));

const registerPage = (params) => authCard('Create your account',
  credentialsForm('Create account', async (username, password) => {
    await api('POST', '/auth/register', { invite: params.get('invite') || '', username, password });
    await api('POST', '/auth/login', { username, password });
    await afterLogin();
  }));

// ---------- devices ----------

const usersForPicker = async () => (can('users.manage') ? (await api('GET', '/users')).filter((u) => !u.disabled) : []);
const ownerSelect = (users) => (users.length ? select(users.map((u) => [u.id, u.username + (u.id === me.user.id ? ' (you)' : '')]), me.user.id) : null);

function isGatewayEligible(d) {
  if (d.kind !== 'agent') return false;
  const os = (d.os || '').trim().toLowerCase();
  return !os || /^(linux|openwrt)($|[-/])/.test(os);
}

function routeStatus(device, r) {
  if (!r.enabled) return ['plain', 'Disabled'];
  if (r.active) return ['ok', 'Active'];
  if (!isGatewayEligible(device)) return ['warn', 'Unsupported OS'];
  if (!device.enabled) return ['warn', 'Device disabled'];
  return ['warn', 'Pending opt-in'];
}

async function devicesPage(el) {
  const list = h('div', { class: 'panel' }), routesSection = h('div'), groupsPanel = h('div', { class: 'panel' });
  let devices = [], groups = [];
  el.append(
    headRow('Devices', 'Machines connected to your Warren network.', btn('Add device', () => addDeviceDialog(load), 'primary'), 'h1'),
    list, routesSection,
    headRow('Device groups', 'Devices of the same user reach each other when they share a group. A device can belong to multiple groups.',
      btn('Add group', () => groupDialog(null, devices, load), null)),
    groupsPanel);

  function updates(d) {
    if (d.kind !== 'agent') return h('td');
    const current = d.agent_version.replace(/^v/, '');
    const summary = d.agent_outdated ? badge('warn', 'v' + d.agent_latest_version + ' available')
      : d.agent_latest_version ? h('span', { class: 'sub', text: 'Up to date' }) : null;
    let detail;
    if (d.update_target) {
      detail = h('div', { class: 'sub', text: !d.enabled ? 'Queued until enabled' : d.online ? 'Update requested' : 'Queued until online' });
    } else if (d.agent_outdated && d.remote_updates && d.enabled) {
      detail = btn('Update', async (ev) => {
        const b = ev.currentTarget; b.disabled = true; b.textContent = 'Requesting…';
        const r = await attempt(() => api('POST', '/devices/' + d.id + '/update'));
        b.textContent = 'Update'; b.disabled = false;
        if (r) await load();
      });
    } else if (!d.remote_updates) {
      detail = h('div', { class: 'sub' }, d.os.startsWith('android-') ? 'Update the app on the device.'
        : d.remote_updates === null ? 'Updates are managed on the device. Run the installer to upgrade.'
        : ['Managed on the device. Run ', h('code', { text: 'warren update' }), '.']);
    }
    const channel = d.update_channel === 'main' ? h('span', { class: 'badge', text: 'main' }) : null;
    return h('td', { class: 'device-update' }, h('div', {}, current ? 'v' + current : 'Version unknown', channel && ' ', channel), summary, detail);
  }

  async function load() {
    const [nextDevices, nextGroups] = await Promise.all([attempt(() => api('GET', '/devices')), attempt(() => api('GET', '/groups'))]);
    if (!nextDevices) return;
    devices = nextDevices; groups = nextGroups || [];
    const groupById = new Map(groups.map((g) => [g.id, g]));
    const deviceById = new Map(devices.map((d) => [d.id, d]));
    const showOwner = can('devices.all');

    list.replaceChildren(table(
      ['Device', 'Groups', 'Updates', 'Status', 'Address', ['Last handshake', 'hide-sm'], ['Traffic', 'hide-sm'], showOwner && ['Owner', 'hide-sm'], ''],
      devices,
      (d) => {
        const names = (d.group_ids || []).map((id) => groupById.get(id)).filter(Boolean);
        const isAgent = d.kind === 'agent', routes = d.routes || [], eligible = isGatewayEligible(d);
        const badges = [isAgent
          ? badge(d.e2ee_peer_count ? 'ok' : 'plain',
              d.e2ee_peer_count ? `E2EE · ${d.e2ee_peer_count} ${d.e2ee_peer_count === 1 ? 'peer' : 'peers'}` : 'E2EE · No peers',
              'End-to-end encryption between mutually allowed peers.')
          : badge('warn', 'Legacy · Unsupported', 'Manual WireGuard configs are no longer supported. Re-enroll this device with an agent or the Warren Android app.')];
        if (eligible && d.gateway_enabled) badges.push(badge('ok', 'Gateway', 'Local gateway mode is enabled on this device.'));
        else if (eligible && !d.gateway_enabled && routes.some((r) => r.enabled)) {
          badges.push(badge('warn', 'Gateway pending', 'Local opt-in required: run "warren routes --gateway on" on this device.'));
        }
        if (eligible && d.exit_node_enabled && d.exit_node_approved) {
          badges.push(badge('ok', 'Exit node', 'Active exit node: locally enabled and approved.'));
        } else if (eligible && d.exit_node_approved && !d.exit_node_enabled) {
          badges.push(badge('warn', 'Exit node pending', 'Local opt-in required: run "warren exit advertise on" on this device.'));
        } else if (eligible && d.exit_node_enabled && !d.exit_node_approved) {
          badges.push(badge('warn', 'Exit node pending', 'Approval required: open Edit on this device to allow it as an exit node.'));
        } else if (!eligible && d.exit_node_approved) {
          badges.push(badge('warn', 'Exit node pending', 'Only Linux and OpenWrt devices can act as exit nodes.'));
        }
        return h('tr', {},
          h('td', {}, h('div', { text: d.name }),
            d.dns_fqdn ? h('div', { class: 'sub mono', text: d.dns_fqdn, title: 'Internal DNS name' }) : null,
            h('div', { class: 'chips' }, badges),
            h('div', { class: 'sub', text: isAgent ? ['agent', d.os].filter(Boolean).join(' · ')
              : 'Manual WireGuard configs are no longer supported; re-enroll with an agent or the Warren Android app.' }),
            routes.length ? h('div', { class: 'chips route-chips' }, routes.map((r) => {
              const [cls, txt] = routeStatus(d, r);
              return badge(cls + ' mono-chip', r.label ? `${r.cidr} · ${r.label}` : r.cidr, txt);
            })) : null),
          h('td', {}, names.length
            ? h('div', { class: 'chips' }, names.map((g) => badge('plain', g.name)))
            : h('span', { class: 'sub', text: 'None (isolated)' })),
          updates(d),
          h('td', {}, !d.enabled ? badge('warn', 'Disabled') : d.online ? badge('ok', 'Online') : badge('bad', 'Offline')),
          h('td', { class: 'mono', text: d.address }),
          h('td', { class: 'hide-sm', text: ago(d.last_handshake) }),
          h('td', { class: 'hide-sm', text: d.last_handshake ? '↓ ' + bytes(d.rx_bytes) + '  ↑ ' + bytes(d.tx_bytes) : '—' }),
          showOwner ? h('td', { class: 'hide-sm', text: d.owner }) : null,
          actionsCell(
            (eligible || routes.length > 0) ? btn('Subnets', () => subnetsDialog(d, load)) : null,
            btn('Groups', () => editDeviceGroups(d, groups, load)),
            btn('Edit', () => editDevice(d, load)),
            isAgent ? btn(d.enabled ? 'Disable' : 'Enable', async () => {
              await attempt(() => api('PATCH', '/devices/' + d.id, { enabled: !d.enabled })); load();
            }) : null,
            btn('Revoke', () => confirmDialog('Revoke ' + d.name + '?', 'The device is disconnected at once. This cannot be undone.', async () => {
              await api('DELETE', '/devices/' + d.id); toast('Device revoked'); load();
            }), 'small danger')));
      },
      'No devices yet. Add one to get started.'));

    const allRoutes = devices.flatMap((d) => (d.routes || []).map((r) => ({ d, r })));
    routesSection.replaceChildren(...(allRoutes.length ? [
      headRow('Active subnet routes', 'External IPv4 subnets routed through gateway devices. Authorized peers receive a gateway’s active subnets.'),
      h('div', { class: 'panel' }, table(['CIDR', 'Label', 'Gateway', 'Status', ''], allRoutes, ({ d, r }) => {
        const [cls, txt] = routeStatus(d, r);
        return h('tr', {},
          h('td', { class: 'mono', text: r.cidr }), h('td', { text: r.label || '—' }),
          h('td', {}, d.name, ' ', h('span', { class: 'sub mono', text: d.address })),
          h('td', {}, badge(cls, txt)),
          actionsCell((isGatewayEligible(d) || (d.routes || []).length > 0) ? btn('Subnets', () => subnetsDialog(d, load)) : null));
      })),
    ] : []));

    groupsPanel.replaceChildren(table(['Group', 'Devices', showOwner && ['Owner', 'hide-sm'], ''], groups, (g) => {
      const members = (g.device_ids || []).map((id) => deviceById.get(id)).filter(Boolean);
      return h('tr', {},
        h('td', {}, h('div', { class: 'chips' }, h('span', { text: g.name }), g.is_default ? badge('plain', 'Default') : null)),
        h('td', {}, members.length ? h('div', { class: 'chips' }, members.map((d) => badge('plain', d.name))) : h('span', { class: 'sub', text: 'No devices' })),
        showOwner ? h('td', { class: 'hide-sm', text: g.owner }) : null,
        actionsCell(
          btn('Edit', () => groupDialog(g, devices, load)),
          btn('Delete', () => confirmDialog('Delete group ' + g.name + '?', 'Devices in this group will no longer reach each other through it.', async () => {
            await api('DELETE', '/groups/' + g.id); toast('Group deleted'); load();
          }), 'small danger')));
    }, 'No device groups yet. Create a group to let devices reach each other.'));
  }
  await load();
  refreshTimer = setInterval(load, 10000);
}

function subnetsDialog(initialDevice, reload) {
  let device = initialDevice, editingId = null;
  modal('Subnets for ' + device.name, (body, ctl) => {
    const statusHost = h('div'), listHost = h('div');
    const cidrInput = h('input', { required: true, class: 'mono', placeholder: '192.168.10.0/24' });
    const labelInput = h('input', { maxlength: 64, placeholder: 'Office LAN (optional)' });
    const enabledInput = h('input', { type: 'checkbox', checked: true });
    const addBtn = h('button', { class: 'primary', type: 'submit', text: 'Add route' });
    const addForm = h('form', { class: 'route-form' },
      h('div', { class: 'row' },
        field('Subnet CIDR', cidrInput, 'IPv4 CIDR (/8–/32), canonical network address.'),
        field('Label', labelInput, 'Optional, up to 64 characters.')),
      h('div', { class: 'route-form-foot' }, check(enabledInput, 'Enabled'), addBtn));

    async function refresh() {
      const fresh = await attempt(() => api('GET', '/devices/' + device.id), ctl.error);
      if (fresh) device = fresh;
      render(); reload();
    }

    async function runAction(el, fn) {
      ctl.error.textContent = ''; el.disabled = true;
      try { await fn(); await refresh(); }
      catch (e) { ctl.error.textContent = e.message; el.disabled = false; }
    }

    function render() {
      const eligible = isGatewayEligible(device);
      addForm.hidden = !eligible;
      statusHost.replaceChildren(!eligible
        ? h('div', { class: 'notice warn', text: 'Only Linux and OpenWrt devices can act as subnet gateways. Existing routes are inactive and cannot be enabled on this device.' })
        : device.gateway_enabled
          ? h('div', { class: 'notice', text: 'Gateway mode is enabled locally on this device.' })
          : h('div', { class: 'notice warn', text: 'Local opt-in required on this device before subnets become active: run "warren routes --gateway on" on the gateway.' }));
      listHost.replaceChildren(table(['CIDR', 'Label', 'Status', ''], device.routes || [], (r) => {
        const [cls, txt] = routeStatus(device, r);
        let labelCell;
        if (editingId === r.id) {
          const input = h('input', { value: r.label, maxlength: 64, placeholder: 'Office LAN (optional)' });
          labelCell = h('td', {}, h('div', { class: 'route-edit' }, input,
            btn('Save', (ev) => runAction(ev.currentTarget, async () => {
              await api('PATCH', `/devices/${device.id}/routes/${r.id}`, { label: input.value }); editingId = null;
            }), 'small primary', { type: 'button' }),
            btn('Cancel', () => { editingId = null; ctl.error.textContent = ''; render(); }, 'small', { type: 'button' })));
        } else {
          labelCell = h('td', { text: r.label || '—' });
        }
        return h('tr', {},
          h('td', { class: 'mono', text: r.cidr }), labelCell, h('td', {}, badge(cls, txt)),
          actionsCell(
            editingId !== r.id ? btn('Edit', () => { editingId = r.id; ctl.error.textContent = ''; render(); }, 'small', { type: 'button' }) : null,
            btn(r.enabled ? 'Disable' : 'Enable',
              (ev) => (!eligible && !r.enabled) ? null : runAction(ev.currentTarget, () => api('PATCH', `/devices/${device.id}/routes/${r.id}`, { enabled: !r.enabled })),
              'small', { type: 'button', disabled: !eligible && !r.enabled, title: !eligible && !r.enabled ? 'Only Linux and OpenWrt devices can act as subnet gateways.' : null }),
            btn('Delete', (ev) => runAction(ev.currentTarget, async () => {
              await api('DELETE', `/devices/${device.id}/routes/${r.id}`);
              if (editingId === r.id) editingId = null;
              toast('Route deleted');
            }), 'small danger', { type: 'button' })));
      }, 'No subnet routes configured on this device yet.'));
    }

    addForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      await runAction(addBtn, async () => {
        await api('POST', '/devices/' + device.id + '/routes', { cidr: cidrInput.value.trim(), label: labelInput.value, enabled: enabledInput.checked });
        cidrInput.value = ''; labelInput.value = ''; enabledInput.checked = true; toast('Route added');
      });
      addBtn.disabled = false;
    });
    body.append(statusHost, listHost, addForm);
    render();
  }, null, { wide: true, cancelText: 'Close' });
}

function editDeviceGroups(d, allGroups, reload) {
  modal('Groups for ' + d.name, (body) => {
    const owned = allGroups.filter((g) => g.user_id === d.user_id);
    const picker = checkList(owned.map((g) => [g.id, g.name + (g.is_default ? ' (default)' : '')]), d.group_ids || [], 'No groups available. Create a group first.');
    body.append(field('Groups', picker.el, 'Devices sharing at least one group can reach each other.'));
    return async () => { await api('PATCH', '/devices/' + d.id, { group_ids: picker.values() }); reload(); return true; };
  });
}

async function groupDialog(g, allDevices, reload) {
  const users = g ? [] : (await attempt(usersForPicker) || []);
  modal(g ? 'Edit group ' + g.name : 'Add device group', (body) => {
    const name = h('input', { value: g ? g.name : '', required: true, maxlength: 64, placeholder: g ? null : 'e.g. home' });
    const owner = g ? null : ownerSelect(users);
    const isDef = h('input', { type: 'checkbox', checked: g ? g.is_default : false });
    const deviceHost = h('div');
    let picker = null;
    function renderDevices() {
      const uid = g ? g.user_id : (owner ? Number(owner.value) : me.user.id);
      const owned = allDevices.filter((d) => d.user_id === uid);
      picker = checkList(owned.map((d) => [d.id, d.name + ' (' + d.address + ')']), g ? (g.device_ids || []) : [], 'No devices for this user yet.');
      deviceHost.replaceChildren(field('Devices', picker.el));
    }
    if (owner) owner.addEventListener('change', renderDevices);
    renderDevices();
    body.append(field('Name', name), owner ? field('Owner', owner) : null, check(isDef, 'Default group for new devices'), deviceHost);
    return async () => {
      const payload = { name: name.value, is_default: isDef.checked, device_ids: picker ? picker.values() : [] };
      if (g) await api('PATCH', '/groups/' + g.id, payload);
      else await api('POST', '/groups', { ...payload, user_id: owner ? Number(owner.value) : undefined });
      reload(); return true;
    };
  }, g ? 'Save' : 'Create');
}

function editDevice(d, reload) {
  const eligible = isGatewayEligible(d);
  modal('Edit device', (body) => {
    const name = h('input', { value: d.name, required: true, maxlength: 64 });
    const dnsName = h('input', { class: 'mono', value: d.dns_name || '', required: true, maxlength: 63, placeholder: 'my-device' });
    const domain = server && server.dns_domain ? server.dns_domain : '';
    const preview = h('div', { class: 'hint' });
    const updatePreview = () => domain
      ? preview.replaceChildren('Resolves as ', h('code', { text: (dnsName.value.trim().toLowerCase() || 'device') + '.' + domain }))
      : (preview.textContent = 'Internal DNS naming is currently disabled in Settings.');
    dnsName.addEventListener('input', updatePreview);
    updatePreview();
    let exitApproved = null, exitSection = null;
    if (eligible || d.exit_node_approved) {
      exitApproved = h('input', { type: 'checkbox', checked: !!d.exit_node_approved, disabled: !eligible && !d.exit_node_approved });
      const exitHint = !eligible
        ? h('div', { class: 'hint', text: 'Only Linux and OpenWrt devices can act as exit nodes. Uncheck to clear approval.' })
        : d.exit_node_enabled
          ? h('div', { class: 'hint', text: 'Local opt-in is active on this device. Authorized peers can route internet traffic through it when approved.' })
          : h('div', { class: 'hint' }, 'Requires local opt-in on this device: run ', h('code', { text: 'warren exit advertise on' }), '.');
      exitSection = h('div', {}, check(exitApproved, 'Allow as exit node'), exitHint);
    }
    body.append(field('Name', name),
      field('DNS name', dnsName, '1–63 lowercase letters, digits, or hyphens, starting and ending with a letter or digit.'), preview);
    if (exitSection) body.append(exitSection);
    return async () => {
      const payload = { name: name.value }, trimmedDns = dnsName.value.trim();
      if (trimmedDns !== (d.dns_name || '')) payload.dns_name = trimmedDns;
      if (exitApproved && exitApproved.checked !== !!d.exit_node_approved) payload.exit_node_approved = exitApproved.checked;
      await api('PATCH', '/devices/' + d.id, payload); reload(); return true;
    };
  });
}

async function addDeviceDialog(reload) {
  const [users, allGroups] = await Promise.all([
    attempt(usersForPicker).then((u) => u || []), attempt(() => api('GET', '/groups')).then((g) => g || []),
  ]);
  return modal('Add device', (body, ctl) => {
    let mode = 'agent', groupPicker = null;
    const tabs = h('div', { class: 'tabs' }), pane = h('div'), groupsHost = h('div'), result = h('div');
    const name = h('input', { maxlength: 64, placeholder: 'e.g. home-router' });
    const owner = ownerSelect(users);
    const ttl = select([[15, '15 minutes'], [60, '1 hour'], [1440, '24 hours']], 60);
    function renderGroups() {
      const uid = owner ? Number(owner.value) : me.user.id;
      const owned = allGroups.filter((g) => g.user_id === uid);
      groupPicker = checkList(owned.map((g) => [g.id, g.name + (g.is_default ? ' (default)' : '')]),
        owned.filter((g) => g.is_default).map((g) => g.id), 'No groups — this device will start isolated.');
      groupsHost.replaceChildren(field('Groups', groupPicker.el));
    }
    if (owner) owner.addEventListener('change', renderGroups);
    renderGroups();
    function render() {
      tabs.replaceChildren(...[['agent', 'With the agent'], ['android', 'Warren Android app']].map(([value, text]) => btn(text,
        () => { if (!ctl.submit.disabled && mode !== value) { mode = value; ctl.error.textContent = ''; render(); } },
        mode === value ? 'on' : null, { type: 'button' })));
      result.replaceChildren();
      ctl.submit.hidden = false;
      const android = mode === 'android';
      ctl.submit.textContent = android ? 'Create QR code' : 'Create token';
      pane.replaceChildren(
        h('p', { class: 'hint', text: android ? 'Create a one-time enrollment code to scan in the Warren Android app.'
          : 'Creates a one-time token. Run the shown command on the device; it keeps its private key to itself.' }),
        field('Name (optional)', name, 'Defaults to the device’s host name.'),
        owner ? field('Owner', owner) : null, groupsHost, field('Token valid for', ttl), result);
    }
    body.append(tabs, pane);
    render();
    return async () => {
      if (ctl.submit.hidden) return false;
      const android = mode === 'android';
      const r = await api('POST', '/devices/tokens', {
        name: name.value || null, user_id: owner ? Number(owner.value) : undefined,
        group_ids: groupPicker ? groupPicker.values() : undefined, ttl_minutes: Number(ttl.value), android_qr: android || undefined,
      });
      if (android) result.replaceChildren(qrImage(r.qr_svg, 'Warren Android enrollment QR code'),
        h('div', { class: 'hint', text: 'Scan in the Warren Android app. This code works once and expires ' + fmtTime(r.expires_at) + '. To replace a used or expired code, open Add device again.' }));
      else result.replaceChildren(h('label', { text: 'On the device, run' }), codeBlock(r.command),
        h('div', { class: 'hint', text: 'The token works once and expires ' + fmtTime(r.expires_at) + '. Then start the service: on OpenWrt /etc/init.d/warren enable && /etc/init.d/warren start, with systemd systemctl enable --now warren.' }));
      ctl.submit.hidden = true; reload(); return false;
    };
  });
}

// ---------- users ----------

async function usersPage(el) {
  const list = h('div', { class: 'panel' }), invites = h('div', { class: 'panel' });
  el.append(
    headRow('Users', 'Accounts and their roles.', btn('Add user', () => createUser(), 'primary'), 'h1'), list,
    headRow('Invites', null, btn('Create invite', () => createInvite(), null)), invites);
  let roles = [];
  const roleSelect = (value) => select(roles.map((r) => [r.id, r.name]), value);

  async function load() {
    roles = await attempt(() => api('GET', '/roles')) || [];
    const users = await attempt(() => api('GET', '/users'));
    if (!users) return;
    list.replaceChildren(table(['User', 'Role', 'Status', ['Created', 'hide-sm'], ''], users, (u) => h('tr', {},
      h('td', { text: u.username + (u.id === me.user.id ? ' (you)' : '') }),
      h('td', { text: (roles.find((r) => r.id === u.role) || { name: u.role }).name }),
      h('td', {}, u.disabled ? badge('bad', 'Blocked') : badge('ok', 'Active'), u.totp_enabled ? badge('plain', '2FA') : null),
      h('td', { class: 'hide-sm', text: fmtTime(u.created_at) }),
      u.id === me.user.id ? h('td') : actionsCell(
        btn('Role', () => changeRole(u)),
        btn(u.disabled ? 'Unblock' : 'Block', async () => { await attempt(() => api('PATCH', '/users/' + u.id, { disabled: !u.disabled })); load(); }),
        btn('Reset password', () => resetPassword(u)),
        btn('Delete', () => confirmDialog('Delete ' + u.username + '?', 'Their devices are deleted too.', async () => {
          await api('DELETE', '/users/' + u.id); load();
        }), 'small danger')))));

    const inv = await attempt(() => api('GET', '/invites')) || [];
    invites.replaceChildren(table(['Role', 'Expires', 'Status', ''], inv, (i) => h('tr', {},
      h('td', { text: i.role }), h('td', { text: fmtTime(i.expires_at) }),
      h('td', { text: i.used_by ? 'used' : i.expires_at < Date.now() / 1000 ? 'expired' : 'open' }),
      actionsCell(btn('Delete', async () => { await attempt(() => api('DELETE', '/invites/' + i.id)); load(); }, 'small danger'))),
      'No invites. Invites work when registration is set to “invite” in Settings.'));
  }

  function createUser() {
    modal('Add user', (body) => {
      const name = h('input', { required: true, maxlength: 32 }), role = roleSelect('user'), result = h('div');
      const pass = h('input', { type: 'password', autocomplete: 'new-password', minlength: 10 });
      body.append(field('User name', name), field('Role', role), field('Password', pass, 'Leave empty to generate one.'), result);
      return async () => {
        const r = await api('POST', '/users', { username: name.value, role: role.value, password: pass.value || null });
        load();
        if (r.password) { result.replaceChildren(h('label', { text: 'Generated password (shown once)' }), codeBlock(r.password)); return false; }
        return true;
      };
    });
  }

  function changeRole(u) {
    modal('Role of ' + u.username, (body) => {
      const role = roleSelect(u.role); body.append(field('Role', role));
      return async () => { await api('PATCH', '/users/' + u.id, { role: role.value }); load(); return true; };
    });
  }

  function resetPassword(u) {
    modal('Reset password of ' + u.username, (body) => {
      const pass = h('input', { type: 'password', autocomplete: 'new-password', minlength: 10 });
      const twofa = h('input', { type: 'checkbox' }), result = h('div');
      body.append(field('New password', pass, 'Leave empty to generate one. All their sessions end.'),
        check(twofa, 'Also remove two-factor authentication'), result);
      return async () => {
        const r = await api('POST', '/users/' + u.id + '/password', { password: pass.value || null, reset_2fa: twofa.checked });
        load();
        if (r.password) { result.replaceChildren(h('label', { text: 'New password (shown once)' }), codeBlock(r.password)); return false; }
        toast('Password changed'); return true;
      };
    });
  }

  function createInvite() {
    modal('Create invite', (body) => {
      const role = roleSelect('user'), ttl = select([[24, '1 day'], [72, '3 days'], [168, '7 days']], 72), result = h('div');
      body.append(field('Role', role), field('Valid for', ttl), result);
      return async () => {
        const r = await api('POST', '/invites', { role: role.value, ttl_hours: Number(ttl.value) });
        result.replaceChildren(h('label', { text: 'Invite link (shown once)' }), codeBlock(r.url));
        load(); return false;
      };
    }, 'Create');
  }

  await load();
}

// ---------- settings ----------

async function settingsPage(el) {
  const [s, freshServer] = await Promise.all([attempt(() => api('GET', '/settings')), api('GET', '/server').catch(() => null)]);
  if (freshServer) { server = freshServer; renderUpdateNotice(); }
  if (!s || !el.isConnected) return;
  const registration = select([['closed', 'Closed — administrators create accounts'], ['invite', 'By invite link']], s.registration);
  const require2fa = h('input', { type: 'checkbox', checked: s.require_2fa });
  const sessionTtl = h('input', { type: 'number', min: 1, max: 2160, value: s.session_ttl_hours });
  const tokenTtl = h('input', { type: 'number', min: 5, max: 1440, value: s.token_ttl_minutes });
  const dnsDomain = h('input', { class: 'mono', value: s.dns_domain || '', maxlength: 253, placeholder: 'warren.internal' });
  const exitDns = h('input', { class: 'mono', value: (s.exit_dns || []).join(', '), placeholder: '1.1.1.1, 9.9.9.9' });
  const settingsError = h('div', { class: 'error' });
  const form = h('form', { class: 'panel pad' },
    field('Registration', registration),
    check(require2fa, 'Require two-factor authentication for everyone'),
    h('div', { class: 'row' }, field('Session lifetime (hours)', sessionTtl), field('Device token lifetime (minutes)', tokenTtl)),
    field('Internal DNS domain', dnsDomain,
      'Devices are reachable at <hostname>.<domain> (for example, laptop.warren.internal). Leave blank to disable internal naming.'),
    field('Exit node DNS', exitDns,
      'Optional IPv4 resolvers (up to 4, comma-separated) pushed to clients using an exit node. Leave blank for the default (1.1.1.1, 9.9.9.9).'),
    settingsError,
    h('div', { class: 'buttons' }, h('button', { class: 'primary', type: 'submit', text: 'Save settings' })));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    settingsError.textContent = '';
    const exitDnsList = exitDns.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    const saved = await attempt(() => api('PUT', '/settings', {
      registration: registration.value, require_2fa: require2fa.checked,
      session_ttl_hours: Number(sessionTtl.value), token_ttl_minutes: Number(tokenTtl.value),
      dns_domain: dnsDomain.value.trim(),
      exit_dns: exitDnsList,
    }), settingsError);
    if (saved) { dnsDomain.value = saved.dns_domain || ''; exitDns.value = (saved.exit_dns || []).join(', '); toast('Settings saved'); await loadMe(); renderServerInfo(); }
  });

  const dnsPanel = h('div', { class: 'panel' }), acl = h('div', { class: 'panel' });
  const serverHead = h('div', { class: 'head' }), info = h('div', { class: 'panel pad' });
  let checkingUpdate = false, savingChannel = null;

  function renderServerInfo() {
    if (!server) { serverHead.replaceChildren(h('h2', { text: 'Server' })); return info.replaceChildren(); }
    const busy = checkingUpdate || !!savingChannel || !!serverUpdateState;
    const checkBtn = btn(checkingUpdate ? 'Checking…' : 'Check for updates', async () => {
      checkingUpdate = true; renderServerInfo();
      const r = await attempt(() => api('POST', '/server/update/check'));
      checkingUpdate = false;
      if (r) {
        if (r.update_channel) server.update_channel = r.update_channel;
        server.update = r.update;
        toast(r.update ? 'Warren ' + r.update.version + ' is available' : 'Server is up to date');
        renderUpdateNotice();
      }
      renderServerInfo();
    }, null, { disabled: busy });
    serverHead.replaceChildren(h('h2', { text: 'Server' }),
      h('div', { class: 'actions' }, checkBtn, server.update && server.self_update ? serverUpdateButton('primary', !!savingChannel) : null));
    const versionCell = h('dd', {},
      h('div', { class: 'chips' }, h('span', { text: server.version }),
        server.update ? badge('warn', server.update.version + ' available') : null,
        server.update ? h('a', { href: server.update.url, target: '_blank', rel: 'noopener', text: 'Release notes' }) : null),
      server.update && !server.self_update ? h('div', { class: 'hint', text: 'To upgrade, rerun install.sh or pull a new container image.' }) : null);
    const channelSelect = select([['release', 'release — stable releases'], ['main', 'main — commit builds']], savingChannel || server.update_channel);
    channelSelect.className = 'inline'; channelSelect.setAttribute('aria-label', 'Update channel'); channelSelect.disabled = busy;
    channelSelect.addEventListener('change', async () => {
      savingChannel = channelSelect.value; renderServerInfo();
      const r = await attempt(() => api('PUT', '/server/update/channel', { channel: savingChannel }));
      savingChannel = null;
      if (r) { server.update_channel = r.update_channel; server.update = r.update; toast('Update channel set to ' + r.update_channel); renderUpdateNotice(); }
      renderServerInfo();
    });
    info.replaceChildren(h('dl', { class: 'kv' },
      h('dt', { text: 'Version' }), versionCell, h('dt', { text: 'Update channel' }), h('dd', {}, channelSelect),
      [['Admin URL', server.admin_url], ['Internal DNS domain', server.dns_domain || 'Disabled'],
        ['WireGuard endpoint', server.wg_endpoint], ['Tunnel network', server.network + ' (server ' + server.server_ip + ')'],
        ['Server public key', server.public_key], ['Tunnel backend', server.backend], ['TLS', server.tls_mode]]
        .map(([k, v]) => [h('dt', { text: k }), h('dd', { class: k.includes('key') || k.includes('DNS') ? 'mono' : null, text: v })])));
  }
  onServerUpdateChange = renderServerInfo;
  renderServerInfo();

  el.append(h('h1', { text: 'Settings' }), h('p', { class: 'lead', text: 'Server-wide policies.' }), form,
    headRow('Split DNS rules', null, btn('Add rule', () => dnsRuleDialog(null, load), null)),
    h('p', { class: 'hint', text: 'Forward queries for matching domain suffixes to upstream IPv4 resolvers. Rules pointing at private subnets require an active subnet gateway.' }),
    dnsPanel,
    headRow('Device access rules', null, btn('Add rule', () => addRule(), null)),
    h('p', { class: 'hint', text: 'Devices of the same user reach each other when they share a group. These rules allow mutual end-to-end access between additional peers.' }),
    acl, serverHead, server ? info : null);

  let devices = [], groups = [], users = [];
  const subjectName = (s) => {
    if (s === 'any') return 'any device';
    const [kind, id] = s.split(':');
    if (kind === 'user') return 'devices of ' + ((users.find((u) => String(u.id) === id) || {}).username || 'user #' + id);
    if (kind === 'group') { const g = groups.find((x) => String(x.id) === id); return g ? 'group ' + g.name + ' (' + g.owner + ')' : 'group #' + id; }
    return (devices.find((d) => String(d.id) === id) || {}).name || 'device #' + id;
  };

  async function load() {
    [devices, groups, users] = await Promise.all(['/devices', '/groups', '/users'].map((p) => attempt(() => api('GET', p)).then((r) => r || [])));
    const [dnsRules, rules] = await Promise.all(['/dns/rules', '/acl'].map((p) => attempt(() => api('GET', p)).then((r) => r || [])));

    dnsPanel.replaceChildren(table(['Domain suffix', 'Resolvers', ['Label', 'hide-sm'], 'Status', ''], dnsRules, (r) => {
      const gws = r.gateways || [];
      return h('tr', {},
        h('td', {}, badge('plain mono-chip', r.domain)),
        h('td', {},
          h('div', { class: 'chips' }, (r.nameservers || []).map((ns) => badge('plain mono-chip', ns))),
          gws.length ? h('div', { class: 'chips dns-gw-chips' }, gws.map((g) => badge(
            g.active ? 'ok' : 'warn', 'via ' + g.device_name + ' (' + g.cidr + ')' + (g.active ? '' : ' · inactive'),
            g.active ? 'Routed through active subnet gateway ' + g.device_name : 'Gateway route ' + g.cidr + ' on ' + g.device_name + ' is not currently active'))) : null),
        h('td', { class: 'hide-sm', text: r.label || '—' }),
        h('td', {}, r.enabled ? badge('ok', 'Enabled') : badge('plain', 'Disabled')),
        actionsCell(
          btn('Edit', () => dnsRuleDialog(r, load)),
          btn(r.enabled ? 'Disable' : 'Enable', async () => { if (await attempt(() => api('PATCH', '/dns/rules/' + r.id, { enabled: !r.enabled }))) load(); }),
          btn('Delete', () => confirmDialog('Delete split DNS rule ' + r.domain + '?', 'Devices will stop forwarding queries for this domain suffix.', async () => {
            await api('DELETE', '/dns/rules/' + r.id); toast('Split DNS rule deleted'); load();
          }), 'small danger')));
    }, 'No split DNS rules yet. Add one to forward a private domain to internal resolvers.'));

    acl.replaceChildren(table(['Between', 'And', ['Note', 'hide-sm'], ''], rules, (r) => h('tr', {},
      h('td', { text: subjectName(r.src) }), h('td', { text: subjectName(r.dst) }), h('td', { class: 'hide-sm', text: r.description }),
      actionsCell(btn('Delete', async () => { await attempt(() => api('DELETE', '/acl/' + r.id)); load(); }, 'small danger'))), 'No extra rules.'));
  }

  const subjects = () => [['any', 'Any device'], ...users.map((u) => ['user:' + u.id, 'Devices of ' + u.username]),
    ...groups.map((g) => ['group:' + g.id, 'Group ' + g.name + ' (' + g.owner + ')']),
    ...devices.map((d) => ['device:' + d.id, 'Device ' + d.name + ' (' + d.address + ')'])];

  function dnsRuleDialog(existing, reload) {
    modal(existing ? 'Edit split DNS rule' : 'Add split DNS rule', (body) => {
      const domain = h('input', { class: 'mono', required: true, maxlength: 253, placeholder: 'corp.example.com', value: existing ? existing.domain : '' });
      const nameservers = h('textarea', { class: 'mono dns-ns-input', required: true, placeholder: '192.168.10.53\n192.168.10.54:5353', value: existing ? (existing.nameservers || []).join('\n') : '' });
      const label = h('input', { maxlength: 64, placeholder: 'Office DNS (optional)', value: existing ? existing.label : '' });
      const enabled = h('input', { type: 'checkbox', checked: existing ? existing.enabled : true });
      body.append(
        field('Domain suffix', domain, 'Lowercase DNS domain suffix, e.g. corp.example.com or internal.'),
        field('Resolvers', nameservers, '1–4 IPv4 addresses (optional :port), separated by commas or new lines.'),
        field('Label', label, 'Optional, up to 64 characters.'), check(enabled, 'Enabled'));
      return async () => {
        const payload = { domain: domain.value.trim(), nameservers: nameservers.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean), label: label.value, enabled: enabled.checked };
        if (existing) { await api('PATCH', '/dns/rules/' + existing.id, payload); toast('Split DNS rule updated'); }
        else { await api('POST', '/dns/rules', payload); toast('Split DNS rule created'); }
        reload(); return true;
      };
    }, existing ? 'Save' : 'Add');
  }

  function addRule() {
    modal('Add access rule', (body) => {
      const src = select(subjects(), 'any'), dst = select(subjects(), 'any'), note = h('input', { maxlength: 200 });
      body.append(h('p', { class: 'hint', text: 'Access rules are mutual: matching devices can reach each other in both directions.' }),
        field('Between', src), field('And', dst), field('Note', note));
      return async () => { await api('POST', '/acl', { src: src.value, dst: dst.value, description: note.value }); load(); return true; };
    }, 'Add');
  }

  await load();
}

// ---------- profile ----------

async function profilePage(el) {
  const twofa = h('div', { class: 'panel pad' }), sessions = h('div', { class: 'panel' }), tokens = h('div', { class: 'panel' });
  const current = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const next = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
  const pwError = h('div', { class: 'error' });
  const pwForm = h('form', { class: 'panel pad' }, h('div', { class: 'row' }, field('Current password', current), field('New password', next, 'At least 10 characters.')),
    pwError, h('div', { class: 'buttons' }, h('button', { class: 'primary', type: 'submit', text: 'Change password' })));
  pwForm.addEventListener('submit', async (ev) => {
    ev.preventDefault(); pwError.textContent = '';
    if (await attempt(() => api('POST', '/me/password', { current: current.value, new: next.value }), pwError)) {
      toast('Password changed; sign in again'); me = null; go('/login');
    }
  });

  el.append(h('h1', { text: 'Profile' }), h('p', { class: 'lead', text: 'Signed in as ' + me.user.username + ' (' + me.user.role + ').' }),
    h('h2', { text: 'Two-factor authentication' }), twofa, h('h2', { text: 'Password' }), pwForm,
    headRow('Sessions', null, btn('Sign out everywhere', () => confirmDialog('Sign out everywhere?', 'Every session ends, this one included.', async () => {
      await api('POST', '/auth/logout-all'); me = null; go('/login');
    }), null)), sessions,
    headRow('API tokens', null, btn('Create token', () => createToken(), null)),
    h('p', { class: 'hint', text: 'Use with “Authorization: Bearer <token>” to call /api/v1 from scripts. Tokens act as you.' }), tokens);

  function render2fa() {
    if (me.user.totp_enabled) {
      return twofa.replaceChildren(h('p', {}, badge('ok', 'On'), ' Sign-in asks for a code from your authenticator app.'),
        me.require_2fa ? h('div', { class: 'hint', text: 'Required by the administrator.' })
          : btn('Turn off', () => modal('Turn off two-factor authentication', (body) => {
            const pass = h('input', { type: 'password', autocomplete: 'current-password', required: true });
            body.append(field('Password', pass));
            return async () => { await api('POST', '/me/totp/disable', { password: pass.value }); await loadMe(); render2fa(); return true; };
          }, 'Turn off'), null));
    }
    twofa.replaceChildren(h('p', {}, badge('warn', 'Off'), ' Protect your account with an authenticator app.'),
      btn('Set up', async () => {
        const s = await attempt(() => api('POST', '/me/totp/setup'));
        if (!s) return;
        const code = h('input', { inputmode: 'numeric', autocomplete: 'one-time-code', required: true, placeholder: '123 456' });
        const error = h('div', { class: 'error' });
        const form = h('form', {}, qrImage(s.qr_svg), h('div', { class: 'hint', text: 'Scan with an authenticator app, or enter this key:' }),
          h('div', { class: 'code', text: s.secret }), field('Code from the app', code), error,
          h('div', { class: 'buttons' }, h('button', { class: 'primary', type: 'submit', text: 'Turn on' })));
        form.addEventListener('submit', async (ev) => {
          ev.preventDefault();
          if (await attempt(() => api('POST', '/me/totp/enable', { code: code.value }), error)) {
            toast('Two-factor authentication is on'); await loadMe(); route();
          }
        });
        twofa.replaceChildren(form); code.focus();
      }, 'primary'));
  }

  async function loadSessions() {
    const list = await attempt(() => api('GET', '/me/sessions')) || [];
    sessions.replaceChildren(table(['Device', ['Address', 'hide-sm'], 'Started', ''], list, (s) => h('tr', {},
      h('td', {}, h('div', { text: s.user_agent || 'unknown' }), s.current ? h('div', { class: 'sub', text: 'this session' }) : null),
      h('td', { class: 'hide-sm mono', text: s.ip }), h('td', { text: fmtTime(s.created_at) }),
      s.current ? h('td') : actionsCell(btn('End', async () => { await attempt(() => api('DELETE', '/me/sessions/' + s.id)); loadSessions(); }, 'small danger')))));
  }

  async function loadTokens() {
    const list = await attempt(() => api('GET', '/me/tokens')) || [];
    tokens.replaceChildren(table(['Name', 'Created', ['Last used', 'hide-sm'], ''], list, (t) => h('tr', {},
      h('td', { text: t.name }), h('td', { text: fmtTime(t.created_at) }), h('td', { class: 'hide-sm', text: ago(t.last_used_at) }),
      actionsCell(btn('Delete', async () => { await attempt(() => api('DELETE', '/me/tokens/' + t.id)); loadTokens(); }, 'small danger'))), 'No API tokens.'));
  }

  function createToken() {
    modal('Create API token', (body) => {
      const name = h('input', { required: true, maxlength: 64, placeholder: 'e.g. backup script' }), result = h('div');
      body.append(field('Name', name), result);
      return async () => {
        const r = await api('POST', '/me/tokens', { name: name.value });
        result.replaceChildren(h('label', { text: 'Token (shown once)' }), codeBlock(r.secret));
        loadTokens(); return false;
      };
    }, 'Create');
  }

  render2fa();
  if (!me.must_setup_2fa) await Promise.all([loadSessions(), loadTokens()]);
}

// ---------- audit ----------

async function auditPage(el) {
  const wrap = table(['Time', 'Who', 'Action', 'Object', ['Details', 'hide-sm'], ['IP', 'hide-sm']], [], () => null);
  const body = wrap.querySelector('tbody');
  const more = h('button', { text: 'Load more' });
  el.append(h('h1', { text: 'Audit log' }),
    h('p', { class: 'lead', text: can('audit.all') ? 'Everything that happened on this server.' : 'Your own actions.' }),
    h('div', { class: 'panel' }, wrap), h('div', { class: 'buttons' }, more));
  let before = null;
  async function load() {
    const entries = await attempt(() => api('GET', '/audit?limit=100' + (before ? '&before=' + before : ''))) || [];
    body.append(...entries.map((e) => h('tr', {},
      h('td', { text: fmtTime(e.ts) }), h('td', { text: e.actor }), h('td', { class: 'mono', text: e.action }),
      h('td', { text: e.target }), h('td', { class: 'hide-sm', text: e.details }), h('td', { class: 'hide-sm mono', text: e.ip }))));
    if (entries.length) before = entries[entries.length - 1].id;
    more.hidden = entries.length < 100;
  }
  more.addEventListener('click', load);
  await load();
}

window.addEventListener('hashchange', route);
route();
