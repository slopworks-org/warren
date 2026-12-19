// Warren admin UI: a dependency-free single-page app over /api/v1.
// All DOM is built with h(); server data never goes through innerHTML.
'use strict';

const root = document.getElementById('app');
let me = null;
let server = null;
let refreshTimer = null;
let updateBanner = null;
let serverUpdateState = null;
let onServerUpdateChange = null;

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
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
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

// Runs an action, turning API errors into a toast (or a redirect).
async function attempt(fn, errorEl) {
  try {
    return await fn();
  } catch (e) {
    if (e.status === 401 && e.code === 'unauthorized') {
      me = null;
      go('/login');
    } else if (e.code === '2fa_required') {
      go('/profile');
    }
    if (errorEl) errorEl.textContent = e.message;
    else toast(e.message);
    return undefined;
  }
}

function fmtTime(t) {
  return t ? new Date(t * 1000).toLocaleString() : '—';
}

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

function can(perm) {
  return !!me && (me.permissions.includes('*') || me.permissions.includes(perm));
}

function copyButton(text) {
  return h('button', {
    class: 'small', type: 'button', text: 'Copy',
    onclick: async () => { await navigator.clipboard.writeText(text); toast('Copied'); },
  });
}

function codeBlock(text) {
  return h('div', { class: 'copyline' }, h('div', { class: 'code', text }), copyButton(text));
}

function qrImage(svg, alt = 'QR code') {
  return h('div', { class: 'qr' }, h('img', { alt, src: 'data:image/svg+xml;base64,' + btoa(svg) }));
}

function field(label, input, hint) {
  return h('div', {}, h('label', { text: label }), input, hint ? h('div', { class: 'hint', text: hint }) : null);
}

function select(options, value) {
  return h('select', {}, options.map(([v, t]) => h('option', { value: v, text: t, selected: String(v) === String(value) })));
}

function checkList(items, selectedIds, emptyText) {
  const set = new Set(selectedIds);
  const inputs = items.map(([id, label]) => {
    const input = h('input', { type: 'checkbox', value: id, checked: set.has(id) });
    return { id, input, el: h('label', { class: 'check' }, input, label) };
  });
  const el = h('div', { class: 'checklist' },
    inputs.length ? inputs.map((i) => i.el) : h('div', { class: 'hint', text: emptyText }));
  return { el, values: () => inputs.filter((i) => i.input.checked).map((i) => i.id) };
}

// A modal with a form. `build(form)` fills it and returns an async submit
// handler; returning `true` from it closes the dialog.
function modal(title, build, submitText = 'Save') {
  const error = h('div', { class: 'error' });
  const body = h('div');
  const submit = h('button', { class: 'primary', type: 'submit', text: submitText });
  const close = () => { dlg.close(); dlg.remove(); };
  const form = h('form', { method: 'dialog' }, h('h3', { text: title }), body, error,
    h('div', { class: 'buttons' }, h('button', { type: 'button', text: 'Cancel', onclick: close }), submitText ? submit : null));
  const dlg = h('dialog', {}, form);
  const onSubmit = build(body, { error, submit, close });
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!onSubmit) return close();
    error.textContent = '';
    submit.disabled = true;
    try {
      if (await onSubmit()) close();
    } catch (e) {
      error.textContent = e.message;
    } finally {
      submit.disabled = false;
    }
  });
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  return { close, body, submit };
}

function confirmDialog(title, text, action, danger = true) {
  modal(title, (body) => {
    body.append(h('p', { text }));
    return async () => { await action(); return true; };
  }, danger ? 'Confirm' : 'OK');
}

// ---------- routing and layout ----------

function parseHash() {
  const raw = location.hash.replace(/^#/, '') || '/devices';
  const [path, query] = raw.split('?');
  return { path, params: new URLSearchParams(query || '') };
}

function go(path) {
  if (location.hash !== '#' + path) location.hash = path;
  else route();
}

const NAV = [
  ['/devices', 'Devices', null],
  ['/users', 'Users', 'users.manage'],
  ['/settings', 'Settings', 'settings.manage'],
  ['/audit', 'Audit log', null],
  ['/profile', 'Profile', null],
];

function shell(active, content) {
  const nav = h('nav', { class: 'side' },
    h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '' }), 'Warren'),
    NAV.filter(([, , perm]) => !perm || can(perm)).map(([path, label]) =>
      h('a', { href: '#' + path, class: path === active ? 'active' : null, text: label,
        onclick: () => nav.classList.remove('open') })),
    h('div', { class: 'spacer' }),
    h('div', { class: 'who', text: me.user.username + ' · ' + me.user.role }),
    h('a', { href: '#', text: 'Sign out', onclick: async (e) => {
      e.preventDefault();
      await attempt(() => api('POST', '/auth/logout'));
      me = null;
      go('/login');
    } }));
  const top = h('div', { class: 'topbar' },
    h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '' }), 'Warren'),
    h('button', { class: 'small', text: 'Menu', onclick: () => nav.classList.toggle('open') }));
  const banner = me.must_setup_2fa
    ? h('div', { class: 'notice warn', text: 'The administrator requires two-factor authentication. Set it up below to use Warren.' })
    : null;
  updateBanner = h('div');
  renderUpdateNotice();
  root.replaceChildren(top, h('div', { class: 'layout' }, nav, h('main', {}, banner, updateBanner, content)));
}

function serverUpdateButton(className = 'small primary', extraDisabled = false) {
  const text = serverUpdateState === 'downloading' ? 'Downloading…'
    : serverUpdateState === 'restarting' ? 'Restarting…'
    : serverUpdateState === 'failed' ? 'The server did not come back; check journalctl -u warren-server'
    : 'Update now';
  return h('button', { class: className, text, disabled: !!serverUpdateState || extraDisabled, onclick: () => updateServer() });
}

function renderUpdateNotice() {
  if (!updateBanner) return;
  if (!server || !server.update || !can('settings.manage')) {
    updateBanner.replaceChildren();
    return;
  }
  const action = server.self_update
    ? serverUpdateButton('small primary')
    : h('span', { text: 'To upgrade, rerun install.sh or pull a new container image.' });
  updateBanner.replaceChildren(h('div', { class: 'notice' },
    'Warren ' + server.update.version + ' is available; this server runs ' + server.version + '. ',
    h('a', { href: server.update.url, target: '_blank', rel: 'noopener', text: 'Release notes' }), ' ', action));
}

function syncServerUpdateUi() {
  renderUpdateNotice();
  if (onServerUpdateChange) onServerUpdateChange();
}

async function updateServer() {
  if (serverUpdateState) return;
  serverUpdateState = 'downloading';
  syncServerUpdateUi();
  const r = await attempt(() => api('POST', '/server/update'));
  if (!r) {
    serverUpdateState = null;
    syncServerUpdateUi();
    return;
  }
  serverUpdateState = 'restarting';
  syncServerUpdateUi();
  for (let i = 0; i < 60; i++) {
    await new Promise((done) => setTimeout(done, 2000));
    const s = await api('GET', '/server').catch(() => null);
    if (s && s.version === r.version) {
      location.reload();
      return;
    }
  }
  serverUpdateState = 'failed';
  syncServerUpdateUi();
}

async function loadMe() {
  try {
    me = await api('GET', '/me');
    server = await api('GET', '/server').catch(() => null);
  } catch (_) {
    me = null;
  }
  return me;
}

const PAGES = {
  '/devices': devicesPage,
  '/users': usersPage,
  '/settings': settingsPage,
  '/audit': auditPage,
  '/profile': profilePage,
};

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
  const page = PAGES[path] || devicesPage;
  const content = h('div');
  shell(PAGES[path] ? path : '/devices', content);
  await page(content, params);
}

// ---------- sign-in pages ----------

function authCard(title, ...children) {
  root.replaceChildren(h('div', { class: 'auth-wrap' }, h('div', { class: 'panel auth' },
    h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '' }), 'Warren'),
    h('h1', { text: title }), ...children)));
}

async function afterLogin() {
  await loadMe();
  go('/devices');
}

async function loginPage() {
  const status = await api('GET', '/auth/status').catch(() => ({}));
  if (status.setup_required) {
    authCard('Welcome', h('p', { class: 'lead', text: 'No administrator exists yet. Use the setup link from the server log, or run `warren-server create-admin <name>` on the server.' }));
    return;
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
        if (r.mfa_required) {
          step = 'code';
          codeField.hidden = false;
          code.required = true;
          code.focus();
          return;
        }
      } else {
        await api('POST', '/auth/totp', { code: code.value });
      }
      await afterLogin();
    } catch (e) {
      error.textContent = e.message;
    }
  });
  const reg = status.registration === 'invite' ? h('p', { class: 'hint', text: 'Have an invite link? Open it to create your account.' }) : null;
  authCard('Sign in', form, reg);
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

function setupPage(params) {
  authCard('Create the administrator',
    h('p', { class: 'lead', text: 'This account manages users, devices and settings.' }),
    credentialsForm('Create', async (username, password) => {
      await api('POST', '/auth/setup', { token: params.get('token') || '', username, password });
      await api('POST', '/auth/login', { username, password });
      await afterLogin();
    }));
}

function registerPage(params) {
  authCard('Create your account',
    credentialsForm('Create account', async (username, password) => {
      await api('POST', '/auth/register', { invite: params.get('invite') || '', username, password });
      await api('POST', '/auth/login', { username, password });
      await afterLogin();
    }));
}

// ---------- devices ----------

async function usersForPicker() {
  return can('users.manage') ? (await api('GET', '/users')).filter((u) => !u.disabled) : [];
}

function ownerSelect(users) {
  if (!users.length) return null;
  return select(users.map((u) => [u.id, u.username + (u.id === me.user.id ? ' (you)' : '')]), me.user.id);
}

function isGatewayEligible(d) {
  if (d.kind !== 'agent') return false;
  const os = (d.os || '').trim().toLowerCase();
  if (!os) return true;
  return os === 'linux' || os.startsWith('linux-') || os.startsWith('linux/')
    || os === 'openwrt' || os.startsWith('openwrt-') || os.startsWith('openwrt/');
}

function routeStatus(device, r) {
  if (!r.enabled) return { cls: 'badge plain', text: 'Disabled' };
  if (r.active) return { cls: 'badge ok', text: 'Active' };
  if (!isGatewayEligible(device)) return { cls: 'badge warn', text: 'Unsupported OS' };
  if (!device.enabled) return { cls: 'badge warn', text: 'Device disabled' };
  return { cls: 'badge warn', text: 'Pending opt-in' };
}

async function devicesPage(el) {
  const list = h('div', { class: 'panel' });
  const routesSection = h('div');
  const groupsPanel = h('div', { class: 'panel' });
  let devices = [];
  let groups = [];
  el.append(
    h('div', { class: 'head' },
      h('div', {}, h('h1', { text: 'Devices' }), h('p', { class: 'lead', text: 'Machines connected to your Warren network.' })),
      h('button', { class: 'primary', text: 'Add device', onclick: () => addDeviceDialog(load) })),
    list,
    routesSection,
    h('div', { class: 'head' },
      h('div', {}, h('h2', { text: 'Device groups' }),
        h('p', { class: 'hint', text: 'Devices of the same user reach each other when they share a group. A device can belong to multiple groups.' })),
      h('button', { text: 'Add group', onclick: () => addGroupDialog(devices, load) })),
    groupsPanel);

  function updates(d) {
    if (d.kind !== 'agent') return h('td');
    const current = d.agent_version.replace(/^v/, '');
    const summary = d.agent_outdated ? h('span', { class: 'badge warn', text: 'v' + d.agent_latest_version + ' available' })
      : d.agent_latest_version ? h('span', { class: 'sub', text: 'Up to date' }) : null;
    let detail;
    if (d.update_target) {
      const text = !d.enabled ? 'Queued until enabled' : d.online ? 'Update requested' : 'Queued until online';
      detail = h('div', { class: 'sub', text });
    } else if (d.agent_outdated && d.remote_updates && d.enabled) {
      detail = h('button', { class: 'small', text: 'Update', onclick: async (ev) => {
        const button = ev.currentTarget;
        button.disabled = true;
        button.textContent = 'Requesting…';
        const result = await attempt(() => api('POST', '/devices/' + d.id + '/update'));
        button.textContent = 'Update';
        button.disabled = false;
        if (result) await load();
      } });
    } else if (!d.remote_updates) {
      detail = h('div', { class: 'sub' }, d.os.startsWith('android-') ? 'Update the app on the device.'
        : d.remote_updates === null ? 'Updates are managed on the device. Run the installer to upgrade.'
        : ['Managed on the device. Run ', h('code', { text: 'warren update' }), '.']);
    }
    const channel = d.update_channel === 'main' ? h('span', { class: 'badge', text: 'main' }) : null;
    return h('td', { class: 'device-update' },
      h('div', {}, current ? 'v' + current : 'Version unknown', channel && ' ', channel), summary, detail);
  }

  async function load() {
    const [nextDevices, nextGroups] = await Promise.all([
      attempt(() => api('GET', '/devices')),
      attempt(() => api('GET', '/groups')),
    ]);
    if (!nextDevices) return;
    devices = nextDevices;
    groups = nextGroups || [];
    const groupById = new Map(groups.map((g) => [g.id, g]));
    const deviceById = new Map(devices.map((d) => [d.id, d]));
    const showOwner = can('devices.all');
    if (!devices.length) {
      list.replaceChildren(h('div', { class: 'empty', text: 'No devices yet. Add one to get started.' }));
    } else {
      list.replaceChildren(h('div', { class: 'table-wrap' }, h('table', {},
        h('thead', {}, h('tr', {}, h('th', { text: 'Device' }), h('th', { text: 'Groups' }), h('th', { text: 'Updates' }), h('th', { text: 'Status' }), h('th', { text: 'Address' }),
          h('th', { class: 'hide-sm', text: 'Last handshake' }), h('th', { class: 'hide-sm', text: 'Traffic' }),
          showOwner ? h('th', { class: 'hide-sm', text: 'Owner' }) : null, h('th'))),
        h('tbody', {}, devices.map((d) => {
          const names = (d.group_ids || []).map((id) => groupById.get(id)).filter(Boolean);
          const isAgent = d.kind === 'agent';
          const encryption = d.e2ee_peer_count
            ? `E2EE · ${d.e2ee_peer_count} ${d.e2ee_peer_count === 1 ? 'peer' : 'peers'}`
            : 'E2EE · No peers';
          const badge = isAgent
            ? h('span', { class: d.e2ee_peer_count ? 'badge ok' : 'badge plain', text: encryption,
                title: 'End-to-end encryption between mutually allowed peers.' })
            : h('span', { class: 'badge warn', text: 'Legacy · Unsupported',
                title: 'Manual WireGuard configs are no longer supported. Re-enroll this device with an agent or the Warren Android app.' });
          const subtitle = isAgent
            ? ['agent', d.os].filter(Boolean).join(' · ')
            : 'Manual WireGuard configs are no longer supported; re-enroll with an agent or the Warren Android app.';
          const routes = d.routes || [];
          const eligible = isGatewayEligible(d);
          const hasPendingRoutes = eligible && !d.gateway_enabled && routes.some((r) => r.enabled);
          const badges = [badge];
          if (eligible && d.gateway_enabled) {
            badges.push(h('span', { class: 'badge ok', text: 'Gateway',
              title: 'Local gateway mode is enabled on this device.' }));
          } else if (hasPendingRoutes) {
            badges.push(h('span', { class: 'badge warn', text: 'Gateway pending',
              title: 'Local opt-in required: run "warren routes --gateway on" on this device.' }));
          }
          const routeSummary = routes.length
            ? h('div', { class: 'chips route-chips' }, routes.map((r) => {
                const st = routeStatus(d, r);
                const label = r.label ? `${r.cidr} · ${r.label}` : r.cidr;
                return h('span', { class: st.cls + ' mono-chip', text: label, title: st.text });
              }))
            : null;
          return h('tr', {},
            h('td', {}, h('div', { text: d.name }),
              d.dns_fqdn ? h('div', { class: 'sub mono', text: d.dns_fqdn, title: 'Internal DNS name' }) : null,
              h('div', { class: 'chips' }, badges),
              h('div', { class: 'sub', text: subtitle }),
              routeSummary),
            h('td', {}, names.length
              ? h('div', { class: 'chips' }, names.map((g) => h('span', { class: 'badge plain', text: g.name })))
              : h('span', { class: 'sub', text: 'None (isolated)' })),
            updates(d),
            h('td', {}, !d.enabled ? h('span', { class: 'badge warn', text: 'Disabled' })
              : d.online ? h('span', { class: 'badge ok', text: 'Online' }) : h('span', { class: 'badge bad', text: 'Offline' })),
            h('td', { class: 'mono', text: d.address }),
            h('td', { class: 'hide-sm', text: ago(d.last_handshake) }),
            h('td', { class: 'hide-sm', text: d.last_handshake ? '↓ ' + bytes(d.rx_bytes) + '  ↑ ' + bytes(d.tx_bytes) : '—' }),
            showOwner ? h('td', { class: 'hide-sm', text: d.owner }) : null,
            h('td', {}, h('div', { class: 'actions' },
              (eligible || routes.length > 0) ? h('button', { class: 'small', text: 'Subnets', onclick: () => subnetsDialog(d, load) }) : null,
              h('button', { class: 'small', text: 'Groups', onclick: () => editDeviceGroups(d, groups, load) }),
              h('button', { class: 'small', text: 'Rename', onclick: () => renameDevice(d, load) }),
              isAgent ? h('button', { class: 'small', text: d.enabled ? 'Disable' : 'Enable', onclick: async () => {
                await attempt(() => api('PATCH', '/devices/' + d.id, { enabled: !d.enabled }));
                load();
              } }) : null,
              h('button', { class: 'small danger', text: 'Revoke', onclick: () => confirmDialog('Revoke ' + d.name + '?',
                'The device is disconnected at once. This cannot be undone.', async () => {
                  await api('DELETE', '/devices/' + d.id);
                  toast('Device revoked');
                  load();
                }) }))));
        })))));
    }
    const allRoutes = [];
    for (const d of devices) {
      for (const r of (d.routes || [])) allRoutes.push({ device: d, route: r });
    }
    if (allRoutes.length) {
      routesSection.replaceChildren(
        h('div', { class: 'head' },
          h('div', {}, h('h2', { text: 'Active subnet routes' }),
            h('p', { class: 'hint', text: 'External IPv4 subnets routed through gateway devices. Authorized peers receive a gateway’s active subnets.' }))),
        h('div', { class: 'panel' }, h('div', { class: 'table-wrap' }, h('table', {},
          h('thead', {}, h('tr', {},
            h('th', { text: 'CIDR' }),
            h('th', { text: 'Label' }),
            h('th', { text: 'Gateway' }),
            h('th', { text: 'Status' }),
            h('th'))),
          h('tbody', {}, allRoutes.map(({ device: d, route: r }) => {
            const st = routeStatus(d, r);
            return h('tr', {},
              h('td', { class: 'mono', text: r.cidr }),
              h('td', { text: r.label || '—' }),
              h('td', {}, d.name, ' ', h('span', { class: 'sub mono', text: d.address })),
              h('td', {}, h('span', { class: st.cls, text: st.text })),
              h('td', {}, h('div', { class: 'actions' },
                (isGatewayEligible(d) || (d.routes || []).length > 0) ? h('button', { class: 'small', text: 'Subnets', onclick: () => subnetsDialog(d, load) }) : null)));
          }))))));
    } else {
      routesSection.replaceChildren();
    }
    groupsPanel.replaceChildren(groups.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { text: 'Group' }), h('th', { text: 'Devices' }),
        showOwner ? h('th', { class: 'hide-sm', text: 'Owner' }) : null, h('th'))),
      h('tbody', {}, groups.map((g) => {
        const members = (g.device_ids || []).map((id) => deviceById.get(id)).filter(Boolean);
        return h('tr', {},
          h('td', {}, h('div', { class: 'chips' }, h('span', { text: g.name }),
            g.is_default ? h('span', { class: 'badge plain', text: 'Default' }) : null)),
          h('td', {}, members.length
            ? h('div', { class: 'chips' }, members.map((d) => h('span', { class: 'badge plain', text: d.name })))
            : h('span', { class: 'sub', text: 'No devices' })),
          showOwner ? h('td', { class: 'hide-sm', text: g.owner }) : null,
          h('td', {}, h('div', { class: 'actions' },
            h('button', { class: 'small', text: 'Edit', onclick: () => editGroupDialog(g, devices, load) }),
            h('button', { class: 'small danger', text: 'Delete', onclick: () => confirmDialog('Delete group ' + g.name + '?',
              'Devices in this group will no longer reach each other through it.', async () => {
                await api('DELETE', '/groups/' + g.id);
                toast('Group deleted');
                load();
              }) }))));
      })))) : h('div', { class: 'empty', text: 'No device groups yet. Create a group to let devices reach each other.' }));
  }
  await load();
  refreshTimer = setInterval(load, 10000);
}

function subnetsDialog(initialDevice, reload) {
  let device = initialDevice;
  let editingId = null;
  const statusHost = h('div');
  const listHost = h('div');
  const errorEl = h('div', { class: 'error' });
  const cidrInput = h('input', { required: true, class: 'mono', placeholder: '192.168.10.0/24' });
  const labelInput = h('input', { maxlength: 64, placeholder: 'Office LAN (optional)' });
  const enabledInput = h('input', { type: 'checkbox', checked: true });
  const addBtn = h('button', { class: 'primary', type: 'submit', text: 'Add route' });
  const addForm = h('form', { class: 'route-form' },
    h('div', { class: 'row' },
      field('Subnet CIDR', cidrInput, 'IPv4 CIDR (/8–/32), canonical network address.'),
      field('Label', labelInput, 'Optional, up to 64 characters.')),
    h('div', { class: 'route-form-foot' },
      h('label', { class: 'check' }, enabledInput, 'Enabled'),
      addBtn));

  const close = () => { dlg.close(); dlg.remove(); };

  async function refresh() {
    const fresh = await attempt(() => api('GET', '/devices/' + device.id), errorEl);
    if (fresh) device = fresh;
    render();
    reload();
  }

  function render() {
    const eligible = isGatewayEligible(device);
    addForm.hidden = !eligible;
    statusHost.replaceChildren(!eligible
      ? h('div', { class: 'notice warn', text: 'Only Linux and OpenWrt devices can act as subnet gateways. Existing routes are inactive and cannot be enabled on this device.' })
      : device.gateway_enabled
        ? h('div', { class: 'notice', text: 'Gateway mode is enabled locally on this device.' })
        : h('div', { class: 'notice warn', text: 'Local opt-in required on this device before subnets become active: run "warren routes --gateway on" on the gateway.' }));
    const routes = device.routes || [];
    if (!routes.length) {
      listHost.replaceChildren(h('div', { class: 'empty', text: 'No subnet routes configured on this device yet.' }));
      return;
    }
    listHost.replaceChildren(h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {},
        h('th', { text: 'CIDR' }),
        h('th', { text: 'Label' }),
        h('th', { text: 'Status' }),
        h('th'))),
      h('tbody', {}, routes.map((r) => {
        const st = routeStatus(device, r);
        let labelCell;
        if (editingId === r.id) {
          const input = h('input', { value: r.label, maxlength: 64, placeholder: 'Office LAN (optional)' });
          const saveBtn = h('button', { class: 'small primary', type: 'button', text: 'Save', onclick: async () => {
            errorEl.textContent = '';
            saveBtn.disabled = true;
            try {
              await api('PATCH', `/devices/${device.id}/routes/${r.id}`, { label: input.value });
              editingId = null;
              await refresh();
            } catch (e) {
              errorEl.textContent = e.message;
              saveBtn.disabled = false;
            }
          } });
          const cancelBtn = h('button', { class: 'small', type: 'button', text: 'Cancel', onclick: () => {
            editingId = null;
            errorEl.textContent = '';
            render();
          } });
          labelCell = h('td', {}, h('div', { class: 'route-edit' }, input, saveBtn, cancelBtn));
        } else {
          labelCell = h('td', { text: r.label || '—' });
        }
        return h('tr', {},
          h('td', { class: 'mono', text: r.cidr }),
          labelCell,
          h('td', {}, h('span', { class: st.cls, text: st.text })),
          h('td', {}, h('div', { class: 'actions' },
            editingId !== r.id ? h('button', { class: 'small', type: 'button', text: 'Edit', onclick: () => {
              editingId = r.id;
              errorEl.textContent = '';
              render();
            } }) : null,
            h('button', {
              class: 'small',
              type: 'button',
              text: r.enabled ? 'Disable' : 'Enable',
              disabled: !eligible && !r.enabled,
              title: !eligible && !r.enabled ? 'Only Linux and OpenWrt devices can act as subnet gateways.' : null,
              onclick: async (ev) => {
                if (!eligible && !r.enabled) return;
                const btn = ev.currentTarget;
                errorEl.textContent = '';
                btn.disabled = true;
                try {
                  await api('PATCH', `/devices/${device.id}/routes/${r.id}`, { enabled: !r.enabled });
                  await refresh();
                } catch (e) {
                  errorEl.textContent = e.message;
                  btn.disabled = false;
                }
              },
            }),
            h('button', { class: 'small danger', type: 'button', text: 'Delete', onclick: async (ev) => {
              const btn = ev.currentTarget;
              errorEl.textContent = '';
              btn.disabled = true;
              try {
                await api('DELETE', `/devices/${device.id}/routes/${r.id}`);
                if (editingId === r.id) editingId = null;
                toast('Route deleted');
                await refresh();
              } catch (e) {
                errorEl.textContent = e.message;
                btn.disabled = false;
              }
            } }))));
      })))));
  }

  addForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    errorEl.textContent = '';
    addBtn.disabled = true;
    try {
      await api('POST', '/devices/' + device.id + '/routes', {
        cidr: cidrInput.value.trim(),
        label: labelInput.value,
        enabled: enabledInput.checked,
      });
      cidrInput.value = '';
      labelInput.value = '';
      enabledInput.checked = true;
      toast('Route added');
      await refresh();
    } catch (e) {
      errorEl.textContent = e.message;
    } finally {
      addBtn.disabled = false;
    }
  });

  const body = h('div', { class: 'body' },
    h('h3', { text: 'Subnets for ' + device.name }),
    statusHost,
    listHost,
    errorEl,
    addForm,
    h('div', { class: 'buttons' }, h('button', { type: 'button', text: 'Close', onclick: close })));
  const dlg = h('dialog', { class: 'wide' }, body);
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  render();
  dlg.showModal();
}

function editDeviceGroups(d, allGroups, reload) {
  modal('Groups for ' + d.name, (body) => {
    const owned = allGroups.filter((g) => g.user_id === d.user_id);
    const picker = checkList(
      owned.map((g) => [g.id, g.name + (g.is_default ? ' (default)' : '')]),
      d.group_ids || [],
      'No groups available. Create a group first.');
    body.append(field('Groups', picker.el, 'Devices sharing at least one group can reach each other.'));
    return async () => {
      await api('PATCH', '/devices/' + d.id, { group_ids: picker.values() });
      reload();
      return true;
    };
  });
}

async function addGroupDialog(allDevices, reload) {
  const users = await attempt(usersForPicker) || [];
  modal('Add device group', (body) => {
    const name = h('input', { required: true, maxlength: 64, placeholder: 'e.g. home' });
    const owner = ownerSelect(users);
    const isDef = h('input', { type: 'checkbox' });
    const deviceHost = h('div');
    let picker = null;
    function renderDevices() {
      const uid = owner ? Number(owner.value) : me.user.id;
      const owned = allDevices.filter((d) => d.user_id === uid);
      picker = checkList(owned.map((d) => [d.id, d.name + ' (' + d.address + ')']), [], 'No devices for this user yet.');
      deviceHost.replaceChildren(field('Devices', picker.el));
    }
    if (owner) owner.addEventListener('change', renderDevices);
    renderDevices();
    body.append(field('Name', name), owner ? field('Owner', owner) : null,
      h('label', { class: 'check' }, isDef, 'Default group for new devices'), deviceHost);
    return async () => {
      const user_id = owner ? Number(owner.value) : undefined;
      await api('POST', '/groups', {
        name: name.value, user_id, is_default: isDef.checked, device_ids: picker ? picker.values() : [],
      });
      reload();
      return true;
    };
  }, 'Create');
}

function editGroupDialog(g, allDevices, reload) {
  modal('Edit group ' + g.name, (body) => {
    const name = h('input', { value: g.name, required: true, maxlength: 64 });
    const isDef = h('input', { type: 'checkbox', checked: g.is_default });
    const owned = allDevices.filter((d) => d.user_id === g.user_id);
    const picker = checkList(
      owned.map((d) => [d.id, d.name + ' (' + d.address + ')']),
      g.device_ids || [],
      'No devices for this user yet.');
    body.append(field('Name', name),
      h('label', { class: 'check' }, isDef, 'Default group for new devices'),
      field('Devices', picker.el));
    return async () => {
      await api('PATCH', '/groups/' + g.id, {
        name: name.value, is_default: isDef.checked, device_ids: picker.values(),
      });
      reload();
      return true;
    };
  });
}

function renameDevice(d, reload) {
  modal('Edit device', (body) => {
    const name = h('input', { value: d.name, required: true, maxlength: 64 });
    const dnsName = h('input', {
      class: 'mono',
      value: d.dns_name || '',
      required: true,
      maxlength: 63,
      placeholder: 'my-device',
    });
    const domain = server && server.dns_domain ? server.dns_domain : '';
    const preview = h('div', { class: 'hint' });
    function updatePreview() {
      const label = dnsName.value.trim().toLowerCase();
      if (domain) {
        preview.replaceChildren('Resolves as ', h('code', { text: (label || 'device') + '.' + domain }));
      } else {
        preview.textContent = 'Internal DNS naming is currently disabled in Settings.';
      }
    }
    dnsName.addEventListener('input', updatePreview);
    updatePreview();
    body.append(
      field('Name', name),
      field('DNS name', dnsName, '1–63 lowercase letters, digits, or hyphens, starting and ending with a letter or digit.'),
      preview,
    );
    return async () => {
      const payload = { name: name.value };
      const trimmedDns = dnsName.value.trim();
      if (trimmedDns !== (d.dns_name || '')) payload.dns_name = trimmedDns;
      await api('PATCH', '/devices/' + d.id, payload);
      reload();
      return true;
    };
  });
}

async function addDeviceDialog(reload) {
  const [users, allGroups] = await Promise.all([
    attempt(usersForPicker).then((u) => u || []),
    attempt(() => api('GET', '/groups')).then((g) => g || []),
  ]);
  const dlg = modal('Add device', (body, ctl) => {
    let mode = 'agent';
    const tabs = h('div', { class: 'tabs' });
    const pane = h('div');
    const name = h('input', { maxlength: 64, placeholder: 'e.g. home-router' });
    const owner = ownerSelect(users);
    const groupsHost = h('div');
    let groupPicker = null;
    function renderGroups() {
      const uid = owner ? Number(owner.value) : me.user.id;
      const owned = allGroups.filter((g) => g.user_id === uid);
      const defaults = owned.filter((g) => g.is_default).map((g) => g.id);
      groupPicker = checkList(
        owned.map((g) => [g.id, g.name + (g.is_default ? ' (default)' : '')]),
        defaults,
        'No groups — this device will start isolated.');
      groupsHost.replaceChildren(field('Groups', groupPicker.el));
    }
    if (owner) owner.addEventListener('change', renderGroups);
    renderGroups();
    const ttl = select([[15, '15 minutes'], [60, '1 hour'], [1440, '24 hours']], 60);
    const result = h('div');
    const modes = [['agent', 'With the agent'], ['android', 'Warren Android app']];
    function render() {
      tabs.replaceChildren(...modes.map(([value, text]) => h('button', {
        type: 'button', class: mode === value ? 'on' : null, text, onclick: () => {
          if (ctl.submit.disabled || mode === value) return;
          mode = value;
          ctl.error.textContent = '';
          render();
        },
      })));
      result.replaceChildren();
      ctl.submit.hidden = false;
      const ownerField = owner ? [field('Owner', owner)] : [];
      const android = mode === 'android';
      ctl.submit.textContent = android ? 'Create QR code' : 'Create token';
      pane.replaceChildren(
        h('p', { class: 'hint', text: android ? 'Create a one-time enrollment code to scan in the Warren Android app.'
          : 'Creates a one-time token. Run the shown command on the device; it keeps its private key to itself.' }),
        field('Name (optional)', name, 'Defaults to the device’s host name.'),
        ...ownerField, groupsHost, field('Token valid for', ttl), result);
    }
    body.append(tabs, pane);
    render();
    return async () => {
      if (ctl.submit.hidden) return false;
      const user_id = owner ? Number(owner.value) : undefined;
      const group_ids = groupPicker ? groupPicker.values() : undefined;
      const android = mode === 'android';
      const r = await api('POST', '/devices/tokens', {
        name: name.value || null, user_id, group_ids, ttl_minutes: Number(ttl.value), android_qr: android || undefined,
      });
      if (android) result.replaceChildren(
        qrImage(r.qr_svg, 'Warren Android enrollment QR code'),
        h('div', { class: 'hint', text: 'Scan in the Warren Android app. This code works once and expires ' + fmtTime(r.expires_at) + '. To replace a used or expired code, open Add device again.' }));
      else result.replaceChildren(
        h('label', { text: 'On the device, run' }), codeBlock(r.command),
        h('div', { class: 'hint', text: 'The token works once and expires ' + fmtTime(r.expires_at) + '. Then start the service: on OpenWrt /etc/init.d/warren enable && /etc/init.d/warren start, with systemd systemctl enable --now warren.' }));
      ctl.submit.hidden = true;
      reload();
      return false;
    };
  });
  return dlg;
}

// ---------- users ----------

async function usersPage(el) {
  const list = h('div', { class: 'panel' });
  const invites = h('div', { class: 'panel' });
  el.append(h('div', { class: 'head' },
    h('div', {}, h('h1', { text: 'Users' }), h('p', { class: 'lead', text: 'Accounts and their roles.' })),
    h('button', { class: 'primary', text: 'Add user', onclick: () => createUser() })), list,
  h('div', { class: 'head' }, h('h2', { text: 'Invites' }), h('button', { text: 'Create invite', onclick: () => createInvite() })), invites);
  let roles = [];

  async function load() {
    roles = await attempt(() => api('GET', '/roles')) || [];
    const users = await attempt(() => api('GET', '/users'));
    if (!users) return;
    list.replaceChildren(h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { text: 'User' }), h('th', { text: 'Role' }), h('th', { text: 'Status' }), h('th', { class: 'hide-sm', text: 'Created' }), h('th'))),
      h('tbody', {}, users.map((u) => h('tr', {},
        h('td', { text: u.username + (u.id === me.user.id ? ' (you)' : '') }),
        h('td', { text: (roles.find((r) => r.id === u.role) || { name: u.role }).name }),
        h('td', {}, u.disabled ? h('span', { class: 'badge bad', text: 'Blocked' }) : h('span', { class: 'badge ok', text: 'Active' }),
          u.totp_enabled ? h('span', { class: 'badge plain', text: '2FA' }) : null),
        h('td', { class: 'hide-sm', text: fmtTime(u.created_at) }),
        h('td', {}, u.id === me.user.id ? null : h('div', { class: 'actions' },
          h('button', { class: 'small', text: 'Role', onclick: () => changeRole(u) }),
          h('button', { class: 'small', text: u.disabled ? 'Unblock' : 'Block', onclick: async () => {
            await attempt(() => api('PATCH', '/users/' + u.id, { disabled: !u.disabled }));
            load();
          } }),
          h('button', { class: 'small', text: 'Reset password', onclick: () => resetPassword(u) }),
          h('button', { class: 'small danger', text: 'Delete', onclick: () => confirmDialog('Delete ' + u.username + '?',
            'Their devices are deleted too.', async () => { await api('DELETE', '/users/' + u.id); load(); }) })))))))));
    const inv = await attempt(() => api('GET', '/invites')) || [];
    invites.replaceChildren(inv.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { text: 'Role' }), h('th', { text: 'Expires' }), h('th', { text: 'Status' }), h('th'))),
      h('tbody', {}, inv.map((i) => h('tr', {},
        h('td', { text: i.role }), h('td', { text: fmtTime(i.expires_at) }),
        h('td', { text: i.used_by ? 'used' : i.expires_at < Date.now() / 1000 ? 'expired' : 'open' }),
        h('td', {}, h('div', { class: 'actions' }, h('button', { class: 'small danger', text: 'Delete', onclick: async () => {
          await attempt(() => api('DELETE', '/invites/' + i.id));
          load();
        } })))))))) : h('div', { class: 'empty', text: 'No invites. Invites work when registration is set to “invite” in Settings.' }));
  }

  function roleSelect(value) {
    return select(roles.map((r) => [r.id, r.name]), value);
  }

  function createUser() {
    modal('Add user', (body) => {
      const name = h('input', { required: true, maxlength: 32 });
      const role = roleSelect('user');
      const pass = h('input', { type: 'password', autocomplete: 'new-password', minlength: 10 });
      const result = h('div');
      body.append(field('User name', name), field('Role', role), field('Password', pass, 'Leave empty to generate one.'), result);
      return async () => {
        const r = await api('POST', '/users', { username: name.value, role: role.value, password: pass.value || null });
        load();
        if (r.password) {
          result.replaceChildren(h('label', { text: 'Generated password (shown once)' }), codeBlock(r.password));
          return false;
        }
        return true;
      };
    });
  }

  function changeRole(u) {
    modal('Role of ' + u.username, (body) => {
      const role = roleSelect(u.role);
      body.append(field('Role', role));
      return async () => { await api('PATCH', '/users/' + u.id, { role: role.value }); load(); return true; };
    });
  }

  function resetPassword(u) {
    modal('Reset password of ' + u.username, (body) => {
      const pass = h('input', { type: 'password', autocomplete: 'new-password', minlength: 10 });
      const twofa = h('input', { type: 'checkbox' });
      const result = h('div');
      body.append(field('New password', pass, 'Leave empty to generate one. All their sessions end.'),
        h('label', { class: 'check' }, twofa, 'Also remove two-factor authentication'), result);
      return async () => {
        const r = await api('POST', '/users/' + u.id + '/password', { password: pass.value || null, reset_2fa: twofa.checked });
        load();
        if (r.password) {
          result.replaceChildren(h('label', { text: 'New password (shown once)' }), codeBlock(r.password));
          return false;
        }
        toast('Password changed');
        return true;
      };
    });
  }

  function createInvite() {
    modal('Create invite', (body) => {
      const role = roleSelect('user');
      const ttl = select([[24, '1 day'], [72, '3 days'], [168, '7 days']], 72);
      const result = h('div');
      body.append(field('Role', role), field('Valid for', ttl), result);
      return async () => {
        const r = await api('POST', '/invites', { role: role.value, ttl_hours: Number(ttl.value) });
        result.replaceChildren(h('label', { text: 'Invite link (shown once)' }), codeBlock(r.url));
        load();
        return false;
      };
    }, 'Create');
  }

  await load();
}

// ---------- settings ----------

async function settingsPage(el) {
  const [s, freshServer] = await Promise.all([
    attempt(() => api('GET', '/settings')),
    api('GET', '/server').catch(() => null),
  ]);
  if (freshServer) {
    server = freshServer;
    renderUpdateNotice();
  }
  if (!s || !el.isConnected) return;
  const registration = select([['closed', 'Closed — administrators create accounts'], ['invite', 'By invite link']], s.registration);
  const require2fa = h('input', { type: 'checkbox', checked: s.require_2fa });
  const sessionTtl = h('input', { type: 'number', min: 1, max: 2160, value: s.session_ttl_hours });
  const tokenTtl = h('input', { type: 'number', min: 5, max: 1440, value: s.token_ttl_minutes });
  const dnsDomain = h('input', {
    class: 'mono',
    value: s.dns_domain || '',
    maxlength: 253,
    placeholder: 'warren.internal',
  });
  const settingsError = h('div', { class: 'error' });
  const form = h('form', { class: 'panel pad' },
    field('Registration', registration),
    h('label', { class: 'check' }, require2fa, 'Require two-factor authentication for everyone'),
    h('div', { class: 'row' }, field('Session lifetime (hours)', sessionTtl), field('Device token lifetime (minutes)', tokenTtl)),
    field('Internal DNS domain', dnsDomain,
      'Devices are reachable at <hostname>.<domain> (for example, laptop.warren.internal). Leave blank to disable internal naming.'),
    settingsError,
    h('div', { class: 'buttons' }, h('button', { class: 'primary', type: 'submit', text: 'Save settings' })));
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    settingsError.textContent = '';
    const saved = await attempt(() => api('PUT', '/settings', {
      registration: registration.value, require_2fa: require2fa.checked,
      session_ttl_hours: Number(sessionTtl.value), token_ttl_minutes: Number(tokenTtl.value),
      dns_domain: dnsDomain.value.trim(),
    }), settingsError);
    if (saved) {
      dnsDomain.value = saved.dns_domain || '';
      toast('Settings saved');
      await loadMe();
      renderServerInfo();
    }
  });

  const dnsPanel = h('div', { class: 'panel' });
  const acl = h('div', { class: 'panel' });
  const serverHead = h('div', { class: 'head' });
  const info = h('div', { class: 'panel pad' });
  let checkingUpdate = false;
  let savingChannel = null;

  function renderServerInfo() {
    if (!server) {
      serverHead.replaceChildren(h('h2', { text: 'Server' }));
      info.replaceChildren();
      return;
    }
    const busy = checkingUpdate || !!savingChannel || !!serverUpdateState;
    const checkBtn = h('button', {
      text: checkingUpdate ? 'Checking…' : 'Check for updates',
      disabled: busy,
      onclick: async () => {
        checkingUpdate = true;
        renderServerInfo();
        const r = await attempt(() => api('POST', '/server/update/check'));
        checkingUpdate = false;
        if (r) {
          if (r.update_channel) server.update_channel = r.update_channel;
          server.update = r.update;
          toast(r.update ? 'Warren ' + r.update.version + ' is available' : 'Server is up to date');
          renderUpdateNotice();
        }
        renderServerInfo();
      },
    });
    const updateBtn = server.update && server.self_update ? serverUpdateButton('primary', !!savingChannel) : null;
    serverHead.replaceChildren(
      h('h2', { text: 'Server' }),
      h('div', { class: 'actions' }, checkBtn, updateBtn));
    const versionCell = h('dd', {},
      h('div', { class: 'chips' },
        h('span', { text: server.version }),
        server.update ? h('span', { class: 'badge warn', text: server.update.version + ' available' }) : null,
        server.update ? h('a', { href: server.update.url, target: '_blank', rel: 'noopener', text: 'Release notes' }) : null),
      server.update && !server.self_update
        ? h('div', { class: 'hint', text: 'To upgrade, rerun install.sh or pull a new container image.' })
        : null);
    const channelSelect = select(
      [['release', 'release — stable releases'], ['main', 'main — commit builds']],
      savingChannel || server.update_channel,
    );
    channelSelect.className = 'inline';
    channelSelect.setAttribute('aria-label', 'Update channel');
    channelSelect.disabled = busy;
    channelSelect.addEventListener('change', async () => {
      const next = channelSelect.value;
      savingChannel = next;
      renderServerInfo();
      const r = await attempt(() => api('PUT', '/server/update/channel', { channel: next }));
      savingChannel = null;
      if (r) {
        server.update_channel = r.update_channel;
        server.update = r.update;
        toast('Update channel set to ' + r.update_channel);
        renderUpdateNotice();
      }
      renderServerInfo();
    });
    info.replaceChildren(h('dl', { class: 'kv' },
      h('dt', { text: 'Version' }), versionCell,
      h('dt', { text: 'Update channel' }), h('dd', {}, channelSelect),
      [['Admin URL', server.admin_url],
        ['Internal DNS domain', server.dns_domain || 'Disabled'],
        ['WireGuard endpoint', server.wg_endpoint], ['Tunnel network', server.network + ' (server ' + server.server_ip + ')'],
        ['Server public key', server.public_key], ['Tunnel backend', server.backend], ['TLS', server.tls_mode]]
        .map(([k, v]) => [h('dt', { text: k }), h('dd', { class: k.includes('key') || k.includes('DNS') ? 'mono' : null, text: v })])));
  }
  onServerUpdateChange = renderServerInfo;
  renderServerInfo();

  el.append(h('h1', { text: 'Settings' }), h('p', { class: 'lead', text: 'Server-wide policies.' }), form,
    h('div', { class: 'head' }, h('h2', { text: 'Split DNS rules' }), h('button', { text: 'Add rule', onclick: () => dnsRuleDialog(null, load) })),
    h('p', { class: 'hint', text: 'Forward queries for matching domain suffixes to upstream IPv4 resolvers. Rules pointing at private subnets require an active subnet gateway.' }),
    dnsPanel,
    h('div', { class: 'head' }, h('h2', { text: 'Device access rules' }), h('button', { text: 'Add rule', onclick: () => addRule() })),
    h('p', { class: 'hint', text: 'Devices of the same user reach each other when they share a group. These rules allow mutual end-to-end access between additional peers.' }),
    acl, serverHead, server ? info : null);

  let devices = [];
  let groups = [];
  let users = [];
  const subjectName = (s) => {
    if (s === 'any') return 'any device';
    const [kind, id] = s.split(':');
    if (kind === 'user') return 'devices of ' + ((users.find((u) => String(u.id) === id) || {}).username || 'user #' + id);
    if (kind === 'group') {
      const g = groups.find((x) => String(x.id) === id);
      return g ? 'group ' + g.name + ' (' + g.owner + ')' : 'group #' + id;
    }
    return (devices.find((d) => String(d.id) === id) || {}).name || 'device #' + id;
  };

  async function load() {
    devices = await attempt(() => api('GET', '/devices')) || [];
    groups = await attempt(() => api('GET', '/groups')) || [];
    users = await attempt(() => api('GET', '/users')) || [];
    const [dnsRules, rules] = await Promise.all([
      attempt(() => api('GET', '/dns/rules')).then((r) => r || []),
      attempt(() => api('GET', '/acl')).then((r) => r || []),
    ]);
    dnsPanel.replaceChildren(dnsRules.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {},
        h('th', { text: 'Domain suffix' }),
        h('th', { text: 'Resolvers' }),
        h('th', { class: 'hide-sm', text: 'Label' }),
        h('th', { text: 'Status' }),
        h('th'))),
      h('tbody', {}, dnsRules.map((r) => {
        const gws = r.gateways || [];
        const gwBadges = gws.length
          ? h('div', { class: 'chips dns-gw-chips' }, gws.map((g) => h('span', {
              class: g.active ? 'badge ok' : 'badge warn',
              text: 'via ' + g.device_name + ' (' + g.cidr + ')' + (g.active ? '' : ' · inactive'),
              title: g.active
                ? 'Routed through active subnet gateway ' + g.device_name
                : 'Gateway route ' + g.cidr + ' on ' + g.device_name + ' is not currently active',
            })))
          : null;
        return h('tr', {},
          h('td', {}, h('span', { class: 'badge plain mono-chip', text: r.domain })),
          h('td', {},
            h('div', { class: 'chips' }, (r.nameservers || []).map((ns) => h('span', { class: 'badge plain mono-chip', text: ns }))),
            gwBadges),
          h('td', { class: 'hide-sm', text: r.label || '—' }),
          h('td', {}, r.enabled ? h('span', { class: 'badge ok', text: 'Enabled' }) : h('span', { class: 'badge plain', text: 'Disabled' })),
          h('td', {}, h('div', { class: 'actions' },
            h('button', { class: 'small', text: 'Edit', onclick: () => dnsRuleDialog(r, load) }),
            h('button', { class: 'small', text: r.enabled ? 'Disable' : 'Enable', onclick: async () => {
              const updated = await attempt(() => api('PATCH', '/dns/rules/' + r.id, { enabled: !r.enabled }));
              if (updated) load();
            } }),
            h('button', { class: 'small danger', text: 'Delete', onclick: () => confirmDialog('Delete split DNS rule ' + r.domain + '?',
              'Devices will stop forwarding queries for this domain suffix.', async () => {
                await api('DELETE', '/dns/rules/' + r.id);
                toast('Split DNS rule deleted');
                load();
              }) }))));
      })))) : h('div', { class: 'empty', text: 'No split DNS rules yet. Add one to forward a private domain to internal resolvers.' }));
    acl.replaceChildren(rules.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { text: 'Between' }), h('th', { text: 'And' }), h('th', { class: 'hide-sm', text: 'Note' }), h('th'))),
      h('tbody', {}, rules.map((r) => h('tr', {},
        h('td', { text: subjectName(r.src) }), h('td', { text: subjectName(r.dst) }),
        h('td', { class: 'hide-sm', text: r.description }),
        h('td', {}, h('div', { class: 'actions' }, h('button', { class: 'small danger', text: 'Delete', onclick: async () => {
          await attempt(() => api('DELETE', '/acl/' + r.id));
          load();
        } })))))))) : h('div', { class: 'empty', text: 'No extra rules.' }));
  }

  function subjects() {
    return [['any', 'Any device'], ...users.map((u) => ['user:' + u.id, 'Devices of ' + u.username]),
      ...groups.map((g) => ['group:' + g.id, 'Group ' + g.name + ' (' + g.owner + ')']),
      ...devices.map((d) => ['device:' + d.id, 'Device ' + d.name + ' (' + d.address + ')'])];
  }

  function dnsRuleDialog(existing, reload) {
    modal(existing ? 'Edit split DNS rule' : 'Add split DNS rule', (body) => {
      const domain = h('input', {
        class: 'mono',
        required: true,
        maxlength: 253,
        placeholder: 'corp.example.com',
        value: existing ? existing.domain : '',
      });
      const nameservers = h('textarea', {
        class: 'mono dns-ns-input',
        required: true,
        placeholder: '192.168.10.53\n192.168.10.54:5353',
        value: existing ? (existing.nameservers || []).join('\n') : '',
      });
      const label = h('input', {
        maxlength: 64,
        placeholder: 'Office DNS (optional)',
        value: existing ? existing.label : '',
      });
      const enabled = h('input', { type: 'checkbox', checked: existing ? existing.enabled : true });
      body.append(
        field('Domain suffix', domain, 'Lowercase DNS domain suffix, e.g. corp.example.com or internal.'),
        field('Resolvers', nameservers, '1–4 IPv4 addresses (optional :port), separated by commas or new lines.'),
        field('Label', label, 'Optional, up to 64 characters.'),
        h('label', { class: 'check' }, enabled, 'Enabled'),
      );
      return async () => {
        const list = nameservers.value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
        const payload = {
          domain: domain.value.trim(),
          nameservers: list,
          label: label.value,
          enabled: enabled.checked,
        };
        if (existing) {
          await api('PATCH', '/dns/rules/' + existing.id, payload);
          toast('Split DNS rule updated');
        } else {
          await api('POST', '/dns/rules', payload);
          toast('Split DNS rule created');
        }
        reload();
        return true;
      };
    }, existing ? 'Save' : 'Add');
  }

  function addRule() {
    modal('Add access rule', (body) => {
      const src = select(subjects(), 'any');
      const dst = select(subjects(), 'any');
      const note = h('input', { maxlength: 200 });
      body.append(
        h('p', { class: 'hint', text: 'Access rules are mutual: matching devices can reach each other in both directions.' }),
        field('Between', src),
        field('And', dst),
        field('Note', note),
      );
      return async () => {
        await api('POST', '/acl', { src: src.value, dst: dst.value, description: note.value });
        load();
        return true;
      };
    }, 'Add');
  }

  await load();
}

// ---------- profile ----------

async function profilePage(el) {
  const twofa = h('div', { class: 'panel pad' });
  const sessions = h('div', { class: 'panel' });
  const tokens = h('div', { class: 'panel' });

  const current = h('input', { type: 'password', autocomplete: 'current-password', required: true });
  const next = h('input', { type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
  const pwError = h('div', { class: 'error' });
  const pwForm = h('form', { class: 'panel pad' }, h('div', { class: 'row' }, field('Current password', current), field('New password', next, 'At least 10 characters.')),
    pwError, h('div', { class: 'buttons' }, h('button', { class: 'primary', type: 'submit', text: 'Change password' })));
  pwForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    pwError.textContent = '';
    const r = await attempt(() => api('POST', '/me/password', { current: current.value, new: next.value }), pwError);
    if (r) { toast('Password changed; sign in again'); me = null; go('/login'); }
  });

  el.append(h('h1', { text: 'Profile' }), h('p', { class: 'lead', text: 'Signed in as ' + me.user.username + ' (' + me.user.role + ').' }),
    h('h2', { text: 'Two-factor authentication' }), twofa,
    h('h2', { text: 'Password' }), pwForm,
    h('div', { class: 'head' }, h('h2', { text: 'Sessions' }), h('button', { text: 'Sign out everywhere', onclick: () => confirmDialog('Sign out everywhere?', 'Every session ends, this one included.', async () => {
      await api('POST', '/auth/logout-all'); me = null; go('/login');
    }) })), sessions,
    h('div', { class: 'head' }, h('h2', { text: 'API tokens' }), h('button', { text: 'Create token', onclick: () => createToken() })),
    h('p', { class: 'hint', text: 'Use with “Authorization: Bearer <token>” to call /api/v1 from scripts. Tokens act as you.' }), tokens);

  function render2fa() {
    if (me.user.totp_enabled) {
      twofa.replaceChildren(h('p', {}, h('span', { class: 'badge ok', text: 'On' }), ' Sign-in asks for a code from your authenticator app.'),
        me.require_2fa ? h('div', { class: 'hint', text: 'Required by the administrator.' })
          : h('button', { text: 'Turn off', onclick: () => modal('Turn off two-factor authentication', (body) => {
            const pass = h('input', { type: 'password', autocomplete: 'current-password', required: true });
            body.append(field('Password', pass));
            return async () => { await api('POST', '/me/totp/disable', { password: pass.value }); await loadMe(); render2fa(); return true; };
          }, 'Turn off') }));
      return;
    }
    twofa.replaceChildren(h('p', {}, h('span', { class: 'badge warn', text: 'Off' }), ' Protect your account with an authenticator app.'),
      h('button', { class: 'primary', text: 'Set up', onclick: async () => {
        const s = await attempt(() => api('POST', '/me/totp/setup'));
        if (!s) return;
        const code = h('input', { inputmode: 'numeric', autocomplete: 'one-time-code', required: true, placeholder: '123 456' });
        const error = h('div', { class: 'error' });
        const form = h('form', {}, qrImage(s.qr_svg), h('div', { class: 'hint', text: 'Scan with an authenticator app, or enter this key:' }),
          h('div', { class: 'code', text: s.secret }), field('Code from the app', code), error,
          h('div', { class: 'buttons' }, h('button', { class: 'primary', type: 'submit', text: 'Turn on' })));
        form.addEventListener('submit', async (ev) => {
          ev.preventDefault();
          const ok = await attempt(() => api('POST', '/me/totp/enable', { code: code.value }), error);
          if (ok) { toast('Two-factor authentication is on'); await loadMe(); route(); }
        });
        twofa.replaceChildren(form);
        code.focus();
      } }));
  }

  async function loadSessions() {
    const list = await attempt(() => api('GET', '/me/sessions')) || [];
    sessions.replaceChildren(h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { text: 'Device' }), h('th', { class: 'hide-sm', text: 'Address' }), h('th', { text: 'Started' }), h('th'))),
      h('tbody', {}, list.map((s) => h('tr', {},
        h('td', {}, h('div', { text: s.user_agent || 'unknown' }), s.current ? h('div', { class: 'sub', text: 'this session' }) : null),
        h('td', { class: 'hide-sm mono', text: s.ip }), h('td', { text: fmtTime(s.created_at) }),
        h('td', {}, s.current ? null : h('div', { class: 'actions' }, h('button', { class: 'small danger', text: 'End', onclick: async () => {
          await attempt(() => api('DELETE', '/me/sessions/' + s.id));
          loadSessions();
        } })))))))));
  }

  async function loadTokens() {
    const list = await attempt(() => api('GET', '/me/tokens')) || [];
    tokens.replaceChildren(list.length ? h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { text: 'Name' }), h('th', { text: 'Created' }), h('th', { class: 'hide-sm', text: 'Last used' }), h('th'))),
      h('tbody', {}, list.map((t) => h('tr', {},
        h('td', { text: t.name }), h('td', { text: fmtTime(t.created_at) }), h('td', { class: 'hide-sm', text: ago(t.last_used_at) }),
        h('td', {}, h('div', { class: 'actions' }, h('button', { class: 'small danger', text: 'Delete', onclick: async () => {
          await attempt(() => api('DELETE', '/me/tokens/' + t.id));
          loadTokens();
        } })))))))) : h('div', { class: 'empty', text: 'No API tokens.' }));
  }

  function createToken() {
    modal('Create API token', (body) => {
      const name = h('input', { required: true, maxlength: 64, placeholder: 'e.g. backup script' });
      const result = h('div');
      body.append(field('Name', name), result);
      return async () => {
        const r = await api('POST', '/me/tokens', { name: name.value });
        result.replaceChildren(h('label', { text: 'Token (shown once)' }), codeBlock(r.secret));
        loadTokens();
        return false;
      };
    }, 'Create');
  }

  render2fa();
  if (!me.must_setup_2fa) {
    await Promise.all([loadSessions(), loadTokens()]);
  }
}

// ---------- audit ----------

async function auditPage(el) {
  const body = h('tbody');
  const more = h('button', { text: 'Load more' });
  el.append(h('h1', { text: 'Audit log' }),
    h('p', { class: 'lead', text: can('audit.all') ? 'Everything that happened on this server.' : 'Your own actions.' }),
    h('div', { class: 'panel' }, h('div', { class: 'table-wrap' }, h('table', {},
      h('thead', {}, h('tr', {}, h('th', { text: 'Time' }), h('th', { text: 'Who' }), h('th', { text: 'Action' }), h('th', { text: 'Object' }), h('th', { class: 'hide-sm', text: 'Details' }), h('th', { class: 'hide-sm', text: 'IP' }))),
      body))), h('div', { class: 'buttons' }, more));
  let before = null;
  async function load() {
    const q = '/audit?limit=100' + (before ? '&before=' + before : '');
    const entries = await attempt(() => api('GET', q)) || [];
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
