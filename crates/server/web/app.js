// Warren Web Admin UI: dependency-free SPA over /api/v1.
// All HTML is built with h() and all SVG with svg(); zero raw HTML injection or inline styles.
'use strict';

const SVG_NS = 'http://www.w3.org/2000/svg';
const root = document.getElementById('app');
const toastHost = document.getElementById('toast-host');

let me = null;
let server = null;
let refreshTimer = null;
let handling2faRequired = false;
let serverUpdateState = null; // null | 'downloading' | 'restarting' | 'failed'
let onServerUpdateChange = null;
let updateBannerHost = null;
let navBadgeEls = [];
let pageKeyHandler = null;
let pageSearchInput = null;
let cachedDevices = [];
let cachedGroups = [];
let idSeq = 0;

const nextUid = (prefix = 'f') => prefix + '-' + (++idSeq);

// ---------- Theme ----------

function initTheme() {
  try {
    const saved = localStorage.getItem('warren.theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved);
    }
  } catch (_) {}
}

function effectiveDark() {
  const attr = document.documentElement.getAttribute('data-theme');
  if (attr === 'dark') return true;
  if (attr === 'light') return false;
  return !!(window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches);
}

function toggleTheme() {
  const next = effectiveDark() ? 'light' : 'dark';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('warren.theme', next); } catch (_) {}
  syncThemeButtons();
}

function syncThemeButtons() {
  const dark = effectiveDark();
  document.querySelectorAll('[data-theme-toggle]').forEach((btnEl) => {
    btnEl.setAttribute('aria-label', dark ? 'Switch to light theme' : 'Switch to dark theme');
    btnEl.setAttribute('title', dark ? 'Light theme' : 'Dark theme');
    btnEl.replaceChildren(icon(dark ? 'sun' : 'moon'));
  });
}

initTheme();

// ---------- Safe DOM & SVG Builders ----------

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = String(v);
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'disabled' || k === 'selected' || k === 'hidden' || k === 'required') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function svg(tag, attrs, ...children) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === 'text') el.textContent = String(v);
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function icon(name) {
  const base = { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' };
  switch (name) {
    case 'devices':
      return svg('svg', base, svg('rect', { x: 3, y: 4, width: 18, height: 12, rx: 2 }), svg('path', { d: 'M8 20h8M12 16v4' }));
    case 'map':
      return svg('svg', base,
        svg('circle', { cx: 12, cy: 12, r: 2.5 }),
        svg('circle', { cx: 5, cy: 6, r: 2 }),
        svg('circle', { cx: 19, cy: 6, r: 2 }),
        svg('circle', { cx: 5, cy: 18, r: 2 }),
        svg('circle', { cx: 19, cy: 18, r: 2 }),
        svg('path', { d: 'M6.8 7.4L10.1 10.4M17.2 7.4L13.9 10.4M6.8 16.6L10.1 13.6M17.2 16.6L13.9 13.6' }));
    case 'routes':
      return svg('svg', base, svg('circle', { cx: 6, cy: 6, r: 2.5 }), svg('circle', { cx: 18, cy: 18, r: 2.5 }), svg('path', { d: 'M8.5 6H15a3 3 0 0 1 3 3v6.5' }), svg('circle', { cx: 6, cy: 18, r: 2.5 }), svg('path', { d: 'M6 8.5v7' }));
    case 'access':
      return svg('svg', base, svg('path', { d: 'M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6l7-3z' }));
    case 'users':
      return svg('svg', base, svg('circle', { cx: 9, cy: 8, r: 3.5 }), svg('path', { d: 'M3 19a6 6 0 0 1 12 0' }), svg('circle', { cx: 17, cy: 9, r: 2.5 }), svg('path', { d: 'M17 14a4.5 4.5 0 0 1 4 4.5' }));
    case 'audit':
      return svg('svg', base, svg('path', { d: 'M4 6h16M4 12h16M4 18h10' }));
    case 'settings':
      return svg('svg', base, svg('circle', { cx: 12, cy: 12, r: 3 }), svg('path', { d: 'M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.08a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.08a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z' }));
    case 'search':
      return svg('svg', { ...base, class: 'search-icon' }, svg('circle', { cx: 11, cy: 11, r: 7 }), svg('path', { d: 'M20 20l-3.5-3.5' }));
    case 'copy':
      return svg('svg', base, svg('rect', { x: 9, y: 9, width: 12, height: 12, rx: 2 }), svg('path', { d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' }));
    case 'sun':
      return svg('svg', base, svg('circle', { cx: 12, cy: 12, r: 4 }), svg('path', { d: 'M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41' }));
    case 'moon':
      return svg('svg', base, svg('path', { d: 'M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z' }));
    case 'menu':
      return svg('svg', base, svg('path', { d: 'M4 7h16M4 12h16M4 17h16' }));
    case 'close':
      return svg('svg', base, svg('path', { d: 'M18 6L6 18M6 6l12 12' }));
    case 'chevronLeft':
      return svg('svg', base, svg('path', { d: 'M15 18l-6-6 6-6' }));
    case 'logout':
      return svg('svg', base, svg('path', { d: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9' }));
    case 'edit':
      return svg('svg', base, svg('path', { d: 'M12 20h9' }), svg('path', { d: 'M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4 12.5-12.5z' }));
    default:
      return svg('svg', base);
  }
}

// ---------- Toast & Clipboard ----------

function toast(msg, undoFn) {
  const item = h('div', { class: 'toast' }, h('span', { text: msg }));
  let timer = null;
  const dismiss = () => {
    clearTimeout(timer);
    item.remove();
  };
  if (typeof undoFn === 'function') {
    const undoBtn = h('button', {
      type: 'button',
      class: 'toast-undo',
      text: 'Undo',
      onclick: async () => {
        undoBtn.disabled = true;
        clearTimeout(timer);
        try { await undoFn(); } finally { dismiss(); }
      },
    });
    item.append(undoBtn);
  }
  while (toastHost.children.length >= 3) toastHost.firstElementChild.remove();
  toastHost.append(item);
  timer = setTimeout(dismiss, typeof undoFn === 'function' ? 6000 : 3200);
}

async function copyText(text, label) {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
    } else {
      throw new Error('fallback');
    }
  } catch (_) {
    const ta = h('textarea', { class: 'sr-only', value: text });
    document.body.append(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (__) {}
    ta.remove();
  }
  toast(label ? 'Copied ' + label : 'Copied');
}

// ---------- API Client ----------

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
  if (r.status !== 204) {
    try { data = await r.json(); } catch (_) { /* empty body */ }
  }
  if (!r.ok) {
    throw new ApiError(r.status, data && data.error, (data && data.message) || r.statusText || 'Request failed');
  }
  return data;
}

async function handle2faRequired() {
  if (me) me.must_setup_2fa = true;
  if (handling2faRequired) return;
  handling2faRequired = true;
  try {
    await loadMe();
    if (me) me.must_setup_2fa = true;
  } finally {
    handling2faRequired = false;
  }
  go('/profile');
}

async function attempt(fn, errorEl) {
  try {
    return await fn();
  } catch (e) {
    if (e.status === 401 && e.code === 'unauthorized') {
      clearInterval(refreshTimer);
      refreshTimer = null;
      me = null;
      go('/login');
      return undefined;
    }
    if (e.status === 403 && e.code === '2fa_required') {
      clearInterval(refreshTimer);
      refreshTimer = null;
      await handle2faRequired();
      return undefined;
    }
    const msg = (e && e.message) || 'Request failed';
    if (errorEl) errorEl.textContent = msg;
    else toast(msg);
    return undefined;
  }
}

// ---------- Formatting & Domain Helpers ----------

const can = (perm) => !!me && (me.permissions.includes('*') || me.permissions.includes(perm));
const fmtTime = (t) => (t ? new Date(t * 1000).toLocaleString() : '—');

function ago(t) {
  if (!t) return 'Never';
  const s = Math.max(0, Math.floor(Date.now() / 1000 - t));
  if (s < 60) return s + 's ago';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago';
  return Math.floor(s / 86400) + 'd ago';
}

function bytes(n) {
  const u = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let v = Number(n) || 0;
  let i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i ? v.toFixed(1) : v) + ' ' + u[i];
}

function parseUserAgent(ua) {
  if (!ua) return 'Unknown client';
  let browser = 'Browser';
  if (/Edg\//.test(ua)) browser = 'Edge';
  else if (/Firefox\//.test(ua)) browser = 'Firefox';
  else if (/Chrome\//.test(ua) && !/Chromium\//.test(ua)) browser = 'Chrome';
  else if (/Safari\//.test(ua) && !/Chrome\//.test(ua)) browser = 'Safari';
  else if (/curl\//i.test(ua)) return 'curl';

  let os = '';
  if (/iPhone|iPad|iOS/.test(ua)) os = 'iOS';
  else if (/Android/.test(ua)) os = 'Android';
  else if (/Mac OS X|Macintosh/.test(ua)) os = 'macOS';
  else if (/Windows/.test(ua)) os = 'Windows';
  else if (/Linux/.test(ua)) os = 'Linux';
  return os ? browser + ' on ' + os : browser;
}

const AUDIT_LABELS = {
  'auth.login': 'Signed in',
  'auth.login_failed': 'Failed sign-in',
  'auth.totp': 'Verified two-factor code',
  'auth.totp_failed': 'Failed two-factor verification',
  'auth.logout': 'Signed out',
  'auth.logout_all': 'Signed out all sessions',
  'auth.session_revoke': 'Ended session',
  'auth.setup': 'Created initial administrator',
  'auth.register': 'Registered via invite',
  'device.token': 'Created device enrollment token',
  'device.register': 'Enrolled device',
  'device.update': 'Updated device',
  'device.revoke': 'Revoked device',
  'device.update.request': 'Requested agent update',
  'device.route.create': 'Added subnet route',
  'device.route.update': 'Updated subnet route',
  'device.route.delete': 'Deleted subnet route',
  'group.create': 'Created device group',
  'group.update': 'Updated device group',
  'group.delete': 'Deleted device group',
  'dns.rule.create': 'Added split DNS rule',
  'dns.rule.update': 'Updated split DNS rule',
  'dns.rule.delete': 'Deleted split DNS rule',
  'acl.create': 'Added ACL rule',
  'acl.delete': 'Deleted ACL rule',
  'user.create': 'Created user',
  'user.register': 'Registered via invite',
  'user.update': 'Updated user',
  'user.delete': 'Deleted user',
  'user.password': 'Changed password',
  'user.password_reset': 'Reset user password',
  'user.2fa_enable': 'Enabled two-factor authentication',
  'user.2fa_disable': 'Disabled two-factor authentication',
  'invite.create': 'Created invite',
  'invite.delete': 'Deleted invite',
  'token.create': 'Created API token',
  'token.delete': 'Revoked API token',
  'settings.update': 'Updated settings',
  'server.update': 'Started server update',
  'server.update_channel': 'Changed update channel',
};

function formatAuditAction(raw) {
  if (AUDIT_LABELS[raw]) return AUDIT_LABELS[raw];
  return String(raw || '').replace(/[._]+/g, ' ').replace(/^\w/, (c) => c.toUpperCase());
}

function isGatewayEligible(d) {
  if (!d || d.kind !== 'agent') return false;
  const os = (d.os || '').trim().toLowerCase();
  return !os || /^(linux|openwrt)($|[-/])/.test(os);
}

function hasPendingExitApproval(d) {
  return isGatewayEligible(d) && !!d.exit_node_enabled && !d.exit_node_approved;
}

function hasPendingExitLocal(d) {
  return isGatewayEligible(d) && !!d.exit_node_approved && !d.exit_node_enabled;
}

function hasPendingGatewayOptIn(d) {
  return isGatewayEligible(d) && !d.gateway_enabled && (d.routes || []).some((r) => r.enabled);
}

function deviceNeedsAttention(d) {
  return hasPendingExitApproval(d)
    || hasPendingGatewayOptIn(d)
    || !!d.agent_outdated
    || (!isGatewayEligible(d) && !!d.exit_node_approved);
}

function routeStatus(device, r) {
  if (!r.enabled) return ['muted', 'Disabled'];
  if (r.active) return ['active', 'Active'];
  if (!isGatewayEligible(device)) return ['warn', 'Unsupported OS'];
  if (!device.enabled) return ['warn', 'Device disabled'];
  return ['warn', 'Pending opt-in'];
}

function updateNavBadges(devices) {
  const count = (devices || []).filter(deviceNeedsAttention).length;
  navBadgeEls.forEach((el) => {
    el.hidden = count === 0;
    el.textContent = String(count);
  });
}

// ---------- Exact Warren ACL Reachability Logic ----------

function isRoleGatewayOrExit(d) {
  if (!d) return false;
  return ((d.routes || []).length > 0)
    || !!d.gateway_enabled
    || !!d.exit_node_enabled
    || !!d.exit_node_approved;
}

function isDeviceMeshActive(d, usersById) {
  if (!d || d.kind !== 'agent' || !d.enabled) return false;
  if (usersById && usersById.size > 0) {
    const u = usersById.get(d.user_id);
    if (u && u.disabled) return false;
  }
  return true;
}

function aclSubjectLabel(subject, devices, groups, users) {
  if (subject === 'any') return 'Any device';
  const idx = String(subject || '').indexOf(':');
  if (idx === -1) return String(subject || '');
  const kind = subject.slice(0, idx);
  const id = Number(subject.slice(idx + 1));
  if (kind === 'user') {
    const u = (users || []).find((x) => x.id === id);
    return 'Devices of ' + (u ? u.username : 'user #' + id);
  }
  if (kind === 'group') {
    const g = (groups || []).find((x) => x.id === id);
    return g ? 'Group ' + g.name + (g.owner ? ' (' + g.owner + ')' : '') : 'group #' + id;
  }
  if (kind === 'device') {
    const d = (devices || []).find((x) => x.id === id);
    return d ? d.name + ' (' + d.address + ')' : 'device #' + id;
  }
  return String(subject || '');
}

function aclSubjectShortLabel(subject, devices, groups, users) {
  if (subject === 'any') return 'Any';
  const idx = String(subject || '').indexOf(':');
  if (idx === -1) return String(subject || '');
  const kind = subject.slice(0, idx);
  const id = Number(subject.slice(idx + 1));
  if (kind === 'user') {
    const u = (users || []).find((x) => x.id === id);
    return u ? '@' + u.username : 'user #' + id;
  }
  if (kind === 'group') {
    const g = (groups || []).find((x) => x.id === id);
    return g ? g.name : 'group #' + id;
  }
  if (kind === 'device') {
    const d = (devices || []).find((x) => x.id === id);
    return d ? d.name : 'device #' + id;
  }
  return String(subject || '');
}

function matchesAclSubject(d, subject) {
  if (subject === 'any') return true;
  const idx = String(subject || '').indexOf(':');
  if (idx === -1) return false;
  const kind = subject.slice(0, idx);
  const id = Number(subject.slice(idx + 1));
  if (kind === 'user') return d.user_id === id;
  if (kind === 'group') return (d.group_ids || []).includes(id);
  if (kind === 'device') return d.id === id;
  return false;
}

function evaluateReachability(a, b, groupsById, acls, usersById) {
  if (!a || !b) return { status: 'invalid', sharedGroups: [], matchedRules: [] };
  if (a.id === b.id) return { status: 'same', sharedGroups: [], matchedRules: [] };
  if (a.kind !== 'agent') return { status: 'legacy', device: a, sharedGroups: [], matchedRules: [] };
  if (b.kind !== 'agent') return { status: 'legacy', device: b, sharedGroups: [], matchedRules: [] };
  if (!a.enabled) return { status: 'disabled', device: a, sharedGroups: [], matchedRules: [] };
  if (!b.enabled) return { status: 'disabled', device: b, sharedGroups: [], matchedRules: [] };
  if (usersById && usersById.size > 0) {
    const ua = usersById.get(a.user_id);
    if (ua && ua.disabled) return { status: 'owner_disabled', device: a, owner: ua.username, sharedGroups: [], matchedRules: [] };
    const ub = usersById.get(b.user_id);
    if (ub && ub.disabled) return { status: 'owner_disabled', device: b, owner: ub.username, sharedGroups: [], matchedRules: [] };
  }

  const sharedGroups = [];
  if (a.user_id === b.user_id) {
    const bSet = new Set(b.group_ids || []);
    for (const gid of (a.group_ids || [])) {
      if (bSet.has(gid)) {
        const g = groupsById.get(gid);
        sharedGroups.push(g ? g.name : 'group #' + gid);
      }
    }
  }

  const matchedRules = [];
  for (const r of (acls || [])) {
    const fwd = matchesAclSubject(a, r.src) && matchesAclSubject(b, r.dst);
    const rev = matchesAclSubject(a, r.dst) && matchesAclSubject(b, r.src);
    if (fwd || rev) matchedRules.push(r);
  }

  if (sharedGroups.length > 0 || matchedRules.length > 0) {
    return { status: 'allowed', sharedGroups, matchedRules };
  }
  return { status: 'blocked', sharedGroups: [], matchedRules: [] };
}

function allowedPeerIds(dev, allDevices, groupsById, acls, usersById) {
  const peers = new Set();
  if (!dev) return peers;
  for (const other of allDevices) {
    if (other.id === dev.id) continue;
    if (evaluateReachability(dev, other, groupsById, acls, usersById).status === 'allowed') {
      peers.add(other.id);
    }
  }
  return peers;
}

// ---------- UI Primitives ----------

function btn(text, onclick, cls = 'btn', extra = {}) {
  return h('button', { type: 'button', class: cls, text, onclick, ...extra });
}

function tag(cls, text, title) {
  return h('span', { class: cls ? 'tag ' + cls : 'tag', text, title });
}

function field(labelText, inputEl, hintText) {
  if (!inputEl.id) inputEl.id = nextUid('in');
  return h('div', { class: 'field' },
    h('label', { for: inputEl.id, text: labelText }),
    inputEl,
    hintText ? h('div', { class: 'field-hint', text: hintText }) : null);
}

function selectEl(options, value, extra = {}) {
  return h('select', { class: 'select', ...extra },
    options.map(([v, t]) => h('option', { value: v, text: t, selected: String(v) === String(value) })));
}

function checkEl(input, text) {
  if (!input.id) input.id = nextUid('chk');
  return h('label', { class: 'check-label', for: input.id }, input, h('span', { text }));
}

function switchBtn(checked, ariaLabel, onclick, disabled = false) {
  return h('button', {
    type: 'button',
    class: 'switch',
    role: 'switch',
    'aria-checked': checked ? 'true' : 'false',
    'aria-label': ariaLabel,
    disabled,
    onclick,
  }, h('span', { class: 'switch-thumb', 'aria-hidden': 'true' }));
}

function copyChip(text, label) {
  return h('button', {
    type: 'button',
    class: 'copy-chip',
    title: 'Copy ' + (label || text),
    onclick: () => copyText(text, label),
  }, h('span', { text }), icon('copy'));
}

function copyBlock(text, label) {
  return h('div', { class: 'copy-block' },
    h('div', { class: 'code-box', text }),
    btn('Copy', () => copyText(text, label), 'btn btn-sm'));
}

function utf8ToBase64(str) {
  const bytes = new TextEncoder().encode(String(str || ''));
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

function qrImage(svgText, alt = 'QR code') {
  return h('div', { class: 'qr-wrap' },
    h('img', { alt, src: 'data:image/svg+xml;base64,' + utf8ToBase64(svgText) }));
}

function checkList(legendText, items, selectedIds, emptyText) {
  const set = new Set(selectedIds);
  const entries = items.map(([id, label]) => {
    const input = h('input', { type: 'checkbox', value: id, checked: set.has(id) });
    return { id, input, el: checkEl(input, label) };
  });
  const box = h('div', { class: 'checklist' },
    entries.length ? entries.map((e) => e.el) : h('div', { class: 'field-hint', text: emptyText }));
  const el = h('fieldset', { class: 'field-group' }, h('legend', { text: legendText }), box);
  return { el, values: () => entries.filter((e) => e.input.checked).map((e) => e.id) };
}

function dataTable(cols, items, rowFn, emptyEl) {
  if (!items.length && emptyEl) {
    return emptyEl instanceof Node ? emptyEl : h('div', { class: 'empty-state', text: emptyEl });
  }
  return h('div', { class: 'table-wrap' },
    h('table', {},
      h('thead', {}, h('tr', {}, cols.filter(Boolean).map((c) =>
        Array.isArray(c) ? h('th', { class: c[1], text: c[0] }) : h('th', { text: c })))),
      h('tbody', {}, items.map(rowFn))));
}

function modal(title, build, submitText = 'Save', opts = {}) {
  const titleId = nextUid('dlg-title');
  const error = h('div', { class: 'field-error', role: 'alert' });
  const body = h('div', { class: 'dialog-body' });
  const close = () => { if (dlg.open) dlg.close(); dlg.remove(); };
  const submit = submitText
    ? h('button', { class: opts.danger ? 'btn btn-danger-solid' : 'btn btn-primary', type: 'submit', text: submitText })
    : null;
  const closeIcon = h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Close dialog', onclick: close }, icon('close'));
  const head = h('div', { class: 'dialog-head' }, h('h3', { id: titleId, class: 'dialog-title', text: title }), closeIcon);
  const foot = h('div', { class: 'dialog-foot' }, btn(opts.cancelText || 'Cancel', close, 'btn'), submit);
  const shellEl = submit
    ? h('form', { class: 'dialog-shell', method: 'dialog' }, head, body, foot)
    : h('div', { class: 'dialog-shell' }, head, body, foot);
  const dlg = h('dialog', {
    class: opts.wide ? 'modal wide' : 'modal',
    role: opts.alert ? 'alertdialog' : 'dialog',
    'aria-labelledby': titleId,
  }, shellEl);

  const onSubmit = build(body, { error, submit, close, foot });
  body.append(error);
  if (submit) {
    shellEl.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      if (!onSubmit) return close();
      error.textContent = '';
      submit.disabled = true;
      try {
        if (await onSubmit()) close();
      } catch (e) {
        error.textContent = (e && e.message) || 'Action failed';
      } finally {
        submit.disabled = false;
      }
    });
  }
  dlg.addEventListener('close', () => dlg.remove());
  document.body.append(dlg);
  dlg.showModal();
  return { close, body, submit, dlg };
}

function confirmDialog(title, message, verbText, action, opts = {}) {
  return modal(title, (body) => {
    body.append(h('p', { class: 'muted', text: message }));
    return async () => { await action(); return true; };
  }, verbText, { alert: true, danger: opts.danger !== false });
}

// ---------- Routing & Shell ----------

function parseHash() {
  const raw = location.hash.replace(/^#/, '') || '/devices';
  const qIdx = raw.indexOf('?');
  const path = qIdx === -1 ? raw : raw.slice(0, qIdx);
  const query = qIdx === -1 ? '' : raw.slice(qIdx + 1);
  return { path: path || '/devices', params: new URLSearchParams(query) };
}

function go(path) {
  const target = '#' + path;
  if (location.hash !== target) location.hash = target;
  else route();
}

function replaceHashQuery(path, params) {
  const qs = params.toString();
  const next = '#' + path + (qs ? '?' + qs : '');
  if (location.hash !== next) {
    try { history.replaceState(null, '', next); } catch (_) {}
  }
}

const NAV_ITEMS = [
  { path: '/devices', label: 'Devices', icon: 'devices', hasBadge: true },
  { path: '/map', label: 'Mesh map', icon: 'map' },
  { path: '/routes', label: 'Routes & DNS', icon: 'routes' },
  { path: '/access', label: 'Groups & Access', icon: 'access' },
  { path: '/users', label: 'Users', icon: 'users', perm: 'users.manage' },
  { path: '/audit', label: 'Audit log', icon: 'audit' },
  { path: '/settings', label: 'Settings', icon: 'settings', perm: 'settings.manage' },
];

function brandLink(locked) {
  return h('a', {
    class: 'brand',
    href: locked ? '#/profile' : '#/devices',
  }, h('img', { src: '/icon.svg', alt: '' }), h('span', { text: 'Warren' }));
}

const safeHttpsUrl = (url) => (typeof url === 'string' && url.startsWith('https://') ? url : null);

function serverUpdateButton(cls = 'btn btn-sm', extraDisabled = false) {
  if (serverUpdateState === 'failed') {
    return h('span', { class: 'update-failed-wrap' },
      h('span', { class: 'update-error-msg', role: 'alert', text: 'Server did not restart. Check journalctl -u warren-server.' }),
      btn('Retry update', () => updateServer(), cls, { disabled: extraDisabled }));
  }
  const label = serverUpdateState === 'downloading' ? 'Downloading…'
    : serverUpdateState === 'restarting' ? 'Restarting…'
    : 'Update now';
  return btn(label, () => updateServer(), cls, { disabled: !!serverUpdateState || extraDisabled });
}

function renderUpdateNotice() {
  if (!updateBannerHost) return;
  if (!server || !server.update || !can('settings.manage')) {
    updateBannerHost.replaceChildren();
    return;
  }
  const releaseUrl = safeHttpsUrl(server.update.url);
  const action = server.self_update
    ? serverUpdateButton('btn btn-sm')
    : h('span', { class: 'muted', text: 'Rerun install.sh or pull a new container image to upgrade.' });
  updateBannerHost.replaceChildren(h('div', { class: 'global-banner' },
    h('span', {},
      'Warren ', h('span', { class: 'mono', text: server.update.version }),
      ' is available (running ', h('span', { class: 'mono', text: server.version }), ').'),
    h('div', { class: 'global-banner-actions' },
      releaseUrl ? h('a', { href: releaseUrl, target: '_blank', rel: 'noopener', text: 'Release notes' }) : null,
      action)));
}

function syncServerUpdateUi() {
  renderUpdateNotice();
  if (onServerUpdateChange) onServerUpdateChange();
}

async function updateServer() {
  if (serverUpdateState === 'downloading' || serverUpdateState === 'restarting') return;
  serverUpdateState = 'downloading';
  syncServerUpdateUi();
  const r = await attempt(() => api('POST', '/server/update'));
  if (!r) {
    serverUpdateState = null;
    return syncServerUpdateUi();
  }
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

async function signOut() {
  clearInterval(refreshTimer);
  refreshTimer = null;
  await attempt(() => api('POST', '/auth/logout'));
  me = null;
  cachedDevices = [];
  cachedGroups = [];
  go('/login');
}

function shell(active, content) {
  const locked = !!(me && me.must_setup_2fa);
  const visibleNav = NAV_ITEMS.filter((item) => !item.perm || can(item.perm));
  navBadgeEls = [];

  function buildNavLinks(onClickItem) {
    return visibleNav.map((item) => {
      const badgeEl = item.hasBadge ? h('span', { class: 'nav-badge', hidden: true, text: '0' }) : null;
      if (badgeEl) navBadgeEls.push(badgeEl);
      return h('a', {
        href: '#' + (locked ? '/profile' : item.path),
        class: ['nav-item', item.path === active ? 'active' : '', locked ? 'disabled-nav' : ''].filter(Boolean).join(' '),
        'aria-current': item.path === active ? 'page' : null,
        'aria-disabled': locked ? 'true' : null,
        onclick: onClickItem,
      }, h('span', { class: 'nav-item-main' }, icon(item.icon), h('span', { text: item.label })), badgeEl);
    });
  }

  const drawer = h('nav', { class: 'mobile-drawer', 'aria-label': 'Mobile navigation' });
  const closeDrawer = () => drawer.classList.remove('open');
  drawer.append(...buildNavLinks(closeDrawer),
    h('a', {
      href: '#/profile',
      class: 'nav-item' + (active === '/profile' ? ' active' : ''),
      onclick: closeDrawer,
    }, h('span', { class: 'nav-item-main' }, h('span', { class: 'avatar', text: (me.user.username[0] || '?').toUpperCase() }), h('span', { text: me.user.username }))),
    h('button', { type: 'button', class: 'nav-item', onclick: () => { closeDrawer(); signOut(); } },
      h('span', { class: 'nav-item-main' }, icon('logout'), h('span', { text: 'Sign out' }))));

  const themeBtn = () => h('button', {
    type: 'button',
    class: 'icon-btn',
    'data-theme-toggle': 'true',
    'aria-label': effectiveDark() ? 'Switch to light theme' : 'Switch to dark theme',
    title: effectiveDark() ? 'Light theme' : 'Dark theme',
    onclick: toggleTheme,
  }, icon(effectiveDark() ? 'sun' : 'moon'));

  const cmdBtn = () => locked ? null : h('button', {
    type: 'button',
    class: 'cmd-btn',
    title: 'Command palette (Cmd/Ctrl+K)',
    'aria-label': 'Open command palette',
    onclick: openCommandPalette,
  }, '⌘K');

  const rail = h('aside', { class: 'rail' },
    h('div', { class: 'rail-top' }, brandLink(locked), cmdBtn()),
    h('nav', { class: 'rail-nav', 'aria-label': 'Main navigation' }, ...buildNavLinks(null)),
    h('div', { class: 'rail-footer' },
      h('a', {
        href: '#/profile',
        class: 'user-btn' + (active === '/profile' ? ' active' : ''),
        title: me.user.username + ' (' + me.user.role + ')',
      }, h('span', { class: 'avatar', text: (me.user.username[0] || '?').toUpperCase() }),
        h('span', { class: 'truncate', text: me.user.username })),
      h('div', { class: 'rail-footer-actions' },
        themeBtn(),
        h('button', { type: 'button', class: 'icon-btn', title: 'Sign out', 'aria-label': 'Sign out', onclick: signOut }, icon('logout')))));

  const topbar = h('header', { class: 'topbar' },
    h('div', { class: 'topbar-left' },
      h('button', {
        type: 'button',
        class: 'icon-btn',
        'aria-label': 'Toggle navigation menu',
        onclick: () => drawer.classList.toggle('open'),
      }, icon('menu')),
      brandLink(locked)),
    h('div', { class: 'topbar-right' }, cmdBtn(), themeBtn()));

  const twofaBanner = locked
    ? h('div', { class: 'global-banner warn', role: 'alert' },
      h('span', { text: 'Two-factor authentication is required by the administrator. Complete setup below to unlock Warren.' }))
    : null;
  updateBannerHost = h('div');
  renderUpdateNotice();

  const viewHost = h('div', { class: 'view-host' }, content);
  root.replaceChildren(h('div', { class: 'shell' },
    rail,
    topbar,
    drawer,
    h('main', { class: 'main' }, twofaBanner, updateBannerHost, viewHost)));

  updateNavBadges(cachedDevices);
}

// ---------- Command Palette (Cmd/Ctrl+K) ----------

async function openCommandPalette() {
  if (!me || me.must_setup_2fa) return;
  if (document.querySelector('dialog[open]')) return;

  if (!cachedDevices.length) {
    const devs = await attempt(() => api('GET', '/devices'));
    if (devs) { cachedDevices = devs; updateNavBadges(cachedDevices); }
  }

  let query = '';
  let activeIdx = 0;

  const input = h('input', { type: 'search', placeholder: 'Jump to device, view, or action…', 'aria-label': 'Command palette search' });
  const listHost = h('div', { class: 'palette-list', role: 'listbox' });
  const dlg = h('dialog', { class: 'palette-dlg', 'aria-label': 'Command palette' },
    h('div', { class: 'palette-input-row' }, icon('search'), input, h('span', { class: 'kbd', text: 'Esc' })),
    listHost);

  const close = () => { if (dlg.open) dlg.close(); dlg.remove(); };

  function buildEntries() {
    const q = query.trim().toLowerCase();
    const groups = [];

    const actions = [
      { label: 'Add device', meta: 'Enroll agent or Android', run: () => { close(); addDeviceDialog(() => route()); } },
      { label: effectiveDark() ? 'Switch to light theme' : 'Switch to dark theme', meta: 'Appearance', run: () => { close(); toggleTheme(); } },
    ];
    for (const d of cachedDevices) {
      if (hasPendingExitApproval(d)) {
        actions.push({
          label: 'Approve exit node: ' + d.name,
          meta: 'Pending approval',
          run: async () => {
            close();
            if (await attempt(() => api('PATCH', '/devices/' + d.id, { exit_node_approved: true }))) {
              toast('Approved exit node on ' + d.name, async () => {
                await attempt(() => api('PATCH', '/devices/' + d.id, { exit_node_approved: false }));
                route();
              });
              route();
            }
          },
        });
      }
      if (d.kind === 'agent' && d.agent_outdated && d.remote_updates && d.enabled && !d.update_target) {
        actions.push({
          label: 'Update agent: ' + d.name,
          meta: 'v' + d.agent_latest_version,
          run: async () => {
            close();
            if (await attempt(() => api('POST', '/devices/' + d.id + '/update'))) {
              toast('Update requested for ' + d.name);
              route();
            }
          },
        });
      }
    }

    const filteredActions = actions.filter((a) => !q || (a.label + ' ' + a.meta).toLowerCase().includes(q));
    if (filteredActions.length) groups.push({ title: 'Actions', items: filteredActions });

    const devMatches = cachedDevices
      .filter((d) => !q || [d.name, d.address, d.dns_fqdn || '', d.owner || '', d.os || ''].join(' ').toLowerCase().includes(q))
      .slice(0, 8)
      .map((d) => ({
        label: d.name,
        meta: d.address + (d.online ? '' : ' · offline'),
        run: () => { close(); go('/devices?id=' + d.id); },
      }));
    if (devMatches.length) groups.push({ title: 'Devices', items: devMatches });

    const navMatches = [
      ...NAV_ITEMS.filter((i) => !i.perm || can(i.perm)),
      { path: '/profile', label: 'Profile' },
    ]
      .filter((i) => !q || i.label.toLowerCase().includes(q))
      .map((i) => ({ label: i.label, meta: 'View', run: () => { close(); go(i.path); } }));
    if (navMatches.length) groups.push({ title: 'Navigation', items: navMatches });

    return groups;
  }

  let flatItems = [];

  function renderList() {
    const groups = buildEntries();
    flatItems = groups.flatMap((g) => g.items);
    if (activeIdx >= flatItems.length) activeIdx = Math.max(0, flatItems.length - 1);

    const nodes = [];
    let idx = 0;
    for (const g of groups) {
      nodes.push(h('div', { class: 'palette-group', text: g.title }));
      for (const item of g.items) {
        const current = idx;
        nodes.push(h('button', {
          type: 'button',
          role: 'option',
          class: 'palette-item' + (current === activeIdx ? ' active' : ''),
          'aria-selected': current === activeIdx ? 'true' : 'false',
          onclick: () => item.run(),
          onmouseenter: () => { activeIdx = current; updateActiveClass(false); },
        }, h('span', { text: item.label }), h('span', { class: 'palette-item-meta', text: item.meta })));
        idx++;
      }
    }
    if (!nodes.length) nodes.push(h('div', { class: 'empty-state', text: 'No matching commands or devices.' }));
    listHost.replaceChildren(...nodes);
  }

  function updateActiveClass(scroll = false) {
    const els = listHost.querySelectorAll('.palette-item');
    els.forEach((el, i) => {
      const isActive = i === activeIdx;
      el.classList.toggle('active', isActive);
      el.setAttribute('aria-selected', isActive ? 'true' : 'false');
      if (isActive && scroll) el.scrollIntoView({ block: 'nearest' });
    });
  }

  input.addEventListener('input', () => { query = input.value; activeIdx = 0; renderList(); });
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowDown') {
      ev.preventDefault();
      if (flatItems.length) { activeIdx = (activeIdx + 1) % flatItems.length; updateActiveClass(true); }
    } else if (ev.key === 'ArrowUp') {
      ev.preventDefault();
      if (flatItems.length) { activeIdx = (activeIdx - 1 + flatItems.length) % flatItems.length; updateActiveClass(true); }
    } else if (ev.key === 'Enter') {
      ev.preventDefault();
      if (flatItems[activeIdx]) flatItems[activeIdx].run();
    }
  });
  dlg.addEventListener('click', (ev) => { if (ev.target === dlg) close(); });
  dlg.addEventListener('close', () => dlg.remove());

  renderList();
  document.body.append(dlg);
  dlg.showModal();
  input.focus();
}

// Global keyboard shortcuts
window.addEventListener('keydown', (ev) => {
  if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === 'k') {
    if (!me || me.must_setup_2fa) return;
    ev.preventDefault();
    openCommandPalette();
    return;
  }
  if (document.querySelector('dialog[open]')) return;
  const tagName = document.activeElement ? document.activeElement.tagName : '';
  const inInput = tagName === 'INPUT' || tagName === 'TEXTAREA' || tagName === 'SELECT';
  if (ev.key === '/' && !inInput && !ev.metaKey && !ev.ctrlKey && !ev.altKey && pageSearchInput && pageSearchInput.isConnected) {
    ev.preventDefault();
    pageSearchInput.focus();
    return;
  }
  if (!inInput && pageKeyHandler) pageKeyHandler(ev);
});

// ---------- Auth Pages ----------

function authCard(title, ...children) {
  root.replaceChildren(
    h('div', { class: 'auth-wrap' },
      h('div', { class: 'auth-card' },
        h('div', { class: 'brand' }, h('img', { src: '/icon.svg', alt: '' }), h('span', { text: 'Warren' })),
        h('h1', { text: title }),
        ...children)));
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

async function afterLogin() {
  await loadMe();
  go(me && me.must_setup_2fa ? '/profile' : '/devices');
}

async function loginPage() {
  const status = await api('GET', '/auth/status').catch(() => ({}));
  if (status.setup_required) {
    return authCard('Welcome to Warren',
      h('p', { class: 'muted', text: 'No administrator exists yet. Open the setup link printed in the server log, or run this command on the server:' }),
      copyBlock('warren-server create-admin <username>', 'command'));
  }
  const error = h('div', { class: 'field-error', role: 'alert' });
  const user = h('input', { class: 'input', autocomplete: 'username', required: true, autofocus: true });
  const pass = h('input', { class: 'input', type: 'password', autocomplete: 'current-password', required: true });
  const code = h('input', { class: 'input mono', inputmode: 'numeric', autocomplete: 'one-time-code', pattern: '[0-9 ]+', placeholder: '123 456' });
  const codeField = field('Authentication code', code, 'Enter the 6-digit code from your authenticator app.');
  codeField.hidden = true;
  let step = 'password';
  const submitBtn = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Sign in' });
  const form = h('form', { class: 'form-stack' },
    field('Username', user),
    field('Password', pass),
    codeField,
    error,
    h('div', { class: 'form-actions' }, submitBtn));

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    error.textContent = '';
    submitBtn.disabled = true;
    try {
      if (step === 'password') {
        const r = await api('POST', '/auth/login', { username: user.value, password: pass.value });
        if (r && r.mfa_required) {
          step = 'code';
          codeField.hidden = false;
          code.required = true;
          submitBtn.textContent = 'Verify code';
          code.focus();
          return;
        }
      } else {
        const digits = code.value.replace(/\s+/g, '');
        if (!/^\d{6}$/.test(digits)) {
          error.textContent = 'Enter a 6-digit authentication code.';
          code.focus();
          return;
        }
        await api('POST', '/auth/totp', { code: digits });
      }
      await afterLogin();
    } catch (e) {
      error.textContent = (e && e.message) || 'Sign-in failed';
    } finally {
      submitBtn.disabled = false;
    }
  });

  authCard('Sign in', form,
    status.registration === 'invite'
      ? h('p', { class: 'field-hint', text: 'Have an invite link? Open it in your browser to create your account.' })
      : null);
}

function credentialsForm(submitText, onSubmit) {
  const error = h('div', { class: 'field-error', role: 'alert' });
  const user = h('input', { class: 'input', autocomplete: 'username', required: true, autofocus: true, maxlength: 32 });
  const pass = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
  const again = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
  const submitBtn = h('button', { class: 'btn btn-primary', type: 'submit', text: submitText });
  const form = h('form', { class: 'form-stack' },
    field('Username', user, 'Letters, digits, dots, dashes, or underscores.'),
    field('Password', pass, 'At least 10 characters.'),
    field('Repeat password', again),
    error,
    h('div', { class: 'form-actions' }, submitBtn));

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    error.textContent = '';
    if (pass.value.length < 10) { error.textContent = 'Password must be at least 10 characters.'; return; }
    if (pass.value !== again.value) { error.textContent = 'Passwords do not match.'; return; }
    submitBtn.disabled = true;
    try { await onSubmit(user.value, pass.value); }
    catch (e) { error.textContent = (e && e.message) || 'Request failed'; }
    finally { submitBtn.disabled = false; }
  });
  return form;
}

function setupPage(params) {
  authCard('Create administrator',
    h('p', { class: 'muted', text: 'This account manages users, devices, access rules, and settings.' }),
    credentialsForm('Create account', async (username, password) => {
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

// ---------- Shared Pickers & Add Device Modal ----------

async function usersForPicker() {
  if (!can('users.manage')) return [];
  const list = await api('GET', '/users');
  return (list || []).filter((u) => !u.disabled);
}

function ownerSelect(users) {
  if (!users.length) return null;
  return selectEl(users.map((u) => [u.id, u.username + (u.id === me.user.id ? ' (you)' : '')]), me.user.id);
}

async function addDeviceDialog(reload) {
  const [users, allGroups] = await Promise.all([
    attempt(usersForPicker).then((u) => u || []),
    attempt(() => api('GET', '/groups')).then((g) => g || []),
  ]);

  modal('Add device', (body, ctl) => {
    let mode = 'agent';
    let groupPicker = null;
    const tabs = h('div', { class: 'tabs', role: 'tablist' });
    const pane = h('div', { class: 'form-stack' });
    const groupsHost = h('div');
    const result = h('div', { class: 'form-stack' });

    const name = h('input', { class: 'input', maxlength: 64, placeholder: 'home-router' });
    const owner = ownerSelect(users);
    const ttl = selectEl([[15, '15 minutes'], [60, '1 hour'], [1440, '24 hours']], 60);

    function renderGroups() {
      const uid = owner ? Number(owner.value) : me.user.id;
      const owned = allGroups.filter((g) => g.user_id === uid);
      groupPicker = checkList('Groups',
        owned.map((g) => [g.id, g.name + (g.is_default ? ' (default)' : '')]),
        owned.filter((g) => g.is_default).map((g) => g.id),
        'No groups yet. This device will start isolated.');
      groupsHost.replaceChildren(groupPicker.el);
    }
    if (owner) owner.addEventListener('change', renderGroups);
    renderGroups();

    function render() {
      tabs.replaceChildren(...[
        ['agent', 'Linux / macOS / OpenWrt'],
        ['android', 'Android app'],
      ].map(([val, label]) => h('button', {
        type: 'button',
        role: 'tab',
        class: 'tab' + (mode === val ? ' active' : ''),
        'aria-selected': mode === val ? 'true' : 'false',
        onclick: () => {
          if (!ctl.submit.disabled && mode !== val) {
            mode = val;
            ctl.error.textContent = '';
            render();
          }
        },
      }, label)));

      result.replaceChildren();
      ctl.submit.hidden = false;
      const android = mode === 'android';
      ctl.submit.textContent = android ? 'Create QR code' : 'Create token';
      pane.replaceChildren(
        field('Name (optional)', name, 'Defaults to the device hostname.'),
        owner ? field('Owner', owner) : null,
        groupsHost,
        field('Token valid for', ttl),
        result);
    }

    body.append(tabs, pane);
    render();

    return async () => {
      if (ctl.submit.hidden) return false;
      const android = mode === 'android';
      const r = await api('POST', '/devices/tokens', {
        name: name.value.trim() || null,
        user_id: owner ? Number(owner.value) : undefined,
        group_ids: groupPicker ? groupPicker.values() : undefined,
        ttl_minutes: Number(ttl.value),
        android_qr: android || undefined,
      });
      if (android) {
        result.replaceChildren(
          qrImage(r.qr_svg, 'Warren Android enrollment QR code'),
          h('div', { class: 'field-hint', text: 'Scan in the Warren Android app. One-time code, expires ' + fmtTime(r.expires_at) + '.' }));
      } else {
        result.replaceChildren(
          h('div', { class: 'field-label', text: 'Run on the device' }),
          copyBlock(r.command, 'enrollment command'),
          h('div', { class: 'field-hint', text: 'One-time token, expires ' + fmtTime(r.expires_at) + '. Start the service with systemctl enable --now warren (or /etc/init.d/warren enable && /etc/init.d/warren start on OpenWrt).' }));
      }
      ctl.submit.hidden = true;
      if (reload) reload();
      return false;
    };
  }, 'Create token', { cancelText: 'Close' });
}

// ---------- SVG Mesh Topology Map ----------

function truncateSvgText(str, maxWidthPx, charWidth = 7) {
  const s = String(str || '');
  const maxChars = Math.max(3, Math.floor(maxWidthPx / charWidth));
  if (s.length <= maxChars) return s;
  return s.slice(0, Math.max(2, maxChars - 1)) + '…';
}

function svgOrthoPath(rawPoints, radius = 6) {
  const pts = [];
  for (const p of rawPoints) {
    if (!pts.length || pts[pts.length - 1][0] !== p[0] || pts[pts.length - 1][1] !== p[1]) {
      pts.push(p);
    }
  }
  if (pts.length < 2) return '';
  // Remove collinear intermediate points
  const clean = [pts[0]];
  for (let i = 1; i < pts.length - 1; i++) {
    const prev = clean[clean.length - 1];
    const curr = pts[i];
    const next = pts[i + 1];
    const sameX = prev[0] === curr[0] && curr[0] === next[0];
    const sameY = prev[1] === curr[1] && curr[1] === next[1];
    if (!sameX && !sameY) clean.push(curr);
  }
  clean.push(pts[pts.length - 1]);
  if (clean.length === 2) {
    return `M ${clean[0][0]} ${clean[0][1]} L ${clean[1][0]} ${clean[1][1]}`;
  }
  let d = `M ${clean[0][0]} ${clean[0][1]}`;
  for (let i = 1; i < clean.length - 1; i++) {
    const p0 = clean[i - 1];
    const p1 = clean[i];
    const p2 = clean[i + 1];
    const dx1 = p0[0] - p1[0];
    const dy1 = p0[1] - p1[1];
    const dx2 = p2[0] - p1[0];
    const dy2 = p2[1] - p1[1];
    const l1 = Math.hypot(dx1, dy1);
    const l2 = Math.hypot(dx2, dy2);
    const r = Math.min(radius, l1 / 2, l2 / 2);
    if (r < 0.5) {
      d += ` L ${p1[0]} ${p1[1]}`;
      continue;
    }
    const ax = +(p1[0] + (dx1 / l1) * r).toFixed(1);
    const ay = +(p1[1] + (dy1 / l1) * r).toFixed(1);
    const bx = +(p1[0] + (dx2 / l2) * r).toFixed(1);
    const by = +(p1[1] + (dy2 / l2) * r).toFixed(1);
    d += ` L ${ax} ${ay} Q ${p1[0]} ${p1[1]} ${bx} ${by}`;
  }
  const last = clean[clean.length - 1];
  d += ` L ${last[0]} ${last[1]}`;
  return d;
}

function buildDeviceBuckets(list, groups, forcedGroupId) {
  if (!list.length) return [];
  const groupById = new Map(groups.map((g) => [g.id, g]));
  const nameCounts = new Map();
  groups.forEach((g) => nameCounts.set(g.name, (nameCounts.get(g.name) || 0) + 1));
  const groupLabel = (g) => (nameCounts.get(g.name) > 1 && g.owner) ? g.name + ' (' + g.owner + ')' : g.name;

  if (forcedGroupId === 'isolated') {
    return [{ key: 'isolated', groupId: null, label: 'Isolated', list }];
  }
  if (typeof forcedGroupId === 'number' && groupById.has(forcedGroupId)) {
    const g = groupById.get(forcedGroupId);
    return [{ key: 'g-' + g.id, groupId: g.id, label: groupLabel(g), list }];
  }

  const buckets = new Map();
  const isolated = [];
  for (const d of list) {
    const validGroups = (d.group_ids || []).filter((id) => groupById.has(id));
    if (!d.enabled || d.kind !== 'agent' || validGroups.length === 0) {
      isolated.push(d);
    } else {
      const primaryId = validGroups[0];
      if (!buckets.has(primaryId)) buckets.set(primaryId, []);
      buckets.get(primaryId).push(d);
    }
  }

  const out = [];
  for (const g of groups) {
    const members = buckets.get(g.id);
    if (members && members.length > 0) {
      out.push({ key: 'g-' + g.id, groupId: g.id, label: groupLabel(g), list: members });
    }
  }
  if (isolated.length > 0) {
    out.push({ key: 'isolated', groupId: null, label: 'Isolated', list: isolated });
  }
  return out;
}

function buildSvgDeviceNode(d, nx, ny, nodeW, nodeH, opts) {
  const { defsEl, clipPrefix, groupById, isSel, isPeer, isGroupPeer, isAclPeer, isDim, showRoleTags, onSelect } = opts;
  const cy = ny + nodeH / 2;
  const isPending = deviceNeedsAttention(d);
  const nodeCls = [
    'svg-node',
    !d.enabled ? 'is-disabled' : (!d.online ? 'is-offline' : ''),
    isPending ? 'is-pending' : '',
    isSel ? 'is-selected' : '',
    isPeer ? 'is-peer' : '',
    isGroupPeer ? 'is-group-peer' : '',
    isAclPeer ? 'is-acl-peer' : '',
    isDim ? 'is-dim' : '',
  ].filter(Boolean).join(' ');

  const badgeEls = [];
  let tagX = nx + nodeW - 8;

  if (showRoleTags && (d.exit_node_enabled || d.exit_node_approved)) {
    const bw = 32;
    tagX -= bw;
    const pendingExit = !(isGatewayEligible(d) && d.exit_node_enabled && d.exit_node_approved);
    badgeEls.push(svg('g', { class: pendingExit ? 'svg-tag-pending' : '' },
      svg('rect', { class: 'svg-tag-bg', x: tagX, y: ny + Math.floor((nodeH - 16) / 2), width: bw, height: 16, rx: 3 }),
      svg('text', { class: 'svg-tag-text', x: tagX + bw / 2, y: ny + Math.floor((nodeH - 16) / 2) + 11, 'text-anchor': 'middle', text: 'EXIT' })));
    tagX -= 4;
  }

  if (showRoleTags && ((isGatewayEligible(d) && d.gateway_enabled) || hasPendingGatewayOptIn(d))) {
    const bw = 26;
    tagX -= bw;
    badgeEls.push(svg('g', { class: !d.gateway_enabled ? 'svg-tag-pending' : '' },
      svg('rect', { class: 'svg-tag-bg', x: tagX, y: ny + Math.floor((nodeH - 16) / 2), width: bw, height: 16, rx: 3 }),
      svg('text', { class: 'svg-tag-text', x: tagX + bw / 2, y: ny + Math.floor((nodeH - 16) / 2) + 11, 'text-anchor': 'middle', text: 'GW' })));
    tagX -= 4;
  }

  const validGroupCount = (d.group_ids || []).filter((id) => groupById.has(id)).length;
  if (d.enabled && d.kind === 'agent' && validGroupCount > 1) {
    const bw = 24;
    tagX -= bw;
    badgeEls.push(svg('g', {},
      svg('rect', { class: 'svg-tag-bg', x: tagX, y: ny + Math.floor((nodeH - 16) / 2), width: bw, height: 16, rx: 3 }),
      svg('text', { class: 'svg-tag-text', x: tagX + bw / 2, y: ny + Math.floor((nodeH - 16) / 2) + 11, 'text-anchor': 'middle', text: '+' + (validGroupCount - 1) })));
    tagX -= 4;
  }

  const textStartX = nx + 26;
  const labelMaxW = Math.max(40, tagX - 4 - textStartX);
  const clipId = clipPrefix + '-dev-' + d.id;
  defsEl.append(svg('clipPath', { id: clipId }, svg('rect', { x: textStartX, y: ny, width: labelMaxW, height: nodeH })));

  const dotCls = !d.enabled ? 'svg-dot-disabled' : (d.online ? 'svg-dot-online' : 'svg-dot-offline');
  const groupNames = (d.group_ids || []).map((id) => (groupById.get(id) || {}).name).filter(Boolean);
  const summary = d.name + ' (' + d.address + '), ' + (!d.enabled ? 'disabled' : (d.online ? 'online' : 'offline'))
    + (groupNames.length ? ', groups: ' + groupNames.join(', ') : ', isolated');

  return svg('g', {
    class: nodeCls,
    'data-device-id': String(d.id),
    tabindex: '0',
    role: 'button',
    'aria-pressed': isSel ? 'true' : 'false',
    'aria-label': summary,
    onclick: () => onSelect(d.id),
    onkeydown: (ev) => {
      if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onSelect(d.id); }
    },
  },
    svg('title', { text: summary }),
    svg('rect', { class: 'svg-node-rect', x: nx, y: ny, width: nodeW, height: nodeH, rx: 7 }),
    svg('circle', { class: dotCls, cx: nx + 14, cy, r: 4 }),
    svg('text', { class: 'svg-node-name', x: textStartX, y: ny + 18, 'clip-path': 'url(#' + clipId + ')', text: truncateSvgText(d.name, labelMaxW, 7.1) }),
    svg('text', { class: 'svg-node-ip', x: textStartX, y: ny + 33, 'clip-path': 'url(#' + clipId + ')', text: d.address }),
    ...badgeEls);
}

function gatewayDestinationsForDevice(d, dnsRules) {
  const dests = [];
  const enabledDns = (dnsRules || []).filter((r) => r && r.enabled !== false);
  const matchedDomains = new Set();

  for (const r of (d.routes || [])) {
    const domains = [];
    for (const rule of enabledDns) {
      const viaRoute = (rule.gateways || []).some((gw) => gw.device_id === d.id && gw.cidr === r.cidr);
      if (viaRoute && !domains.includes(rule.domain)) {
        domains.push(rule.domain);
        matchedDomains.add(rule.domain);
      }
    }
    let state = 'muted';
    let statusText = '';
    if (!r.enabled) {
      state = 'muted';
      statusText = 'Disabled';
    } else if (r.active) {
      state = 'active';
      statusText = '';
    } else if (!isGatewayEligible(d)) {
      state = 'muted';
      statusText = 'Unsupported OS';
    } else if (!d.enabled) {
      state = 'muted';
      statusText = 'Device disabled';
    } else {
      state = 'pending';
      statusText = 'Pending opt-in';
    }
    const subText = r.label || statusText;
    const h = domains.length > 0 ? 44 : (subText ? 38 : 30);
    dests.push({
      kind: 'route',
      id: 'r-' + (r.id || r.cidr),
      cidr: r.cidr,
      label: r.label || '',
      statusText,
      domains,
      state,
      h,
    });
  }

  // Defensive: any Split DNS rule resolving via this gateway device not tied to a listed route
  const extraDomains = [];
  for (const rule of enabledDns) {
    if (matchedDomains.has(rule.domain)) continue;
    if ((rule.gateways || []).some((gw) => gw.device_id === d.id)) {
      if (!extraDomains.includes(rule.domain)) extraDomains.push(rule.domain);
    }
  }
  if (extraDomains.length > 0) {
    dests.push({
      kind: 'dns',
      id: 'dns-' + d.id,
      domains: extraDomains,
      state: d.enabled && d.gateway_enabled ? 'active' : 'pending',
      h: 36,
    });
  }

  if (d.exit_node_enabled || d.exit_node_approved) {
    const active = isGatewayEligible(d) && !!d.exit_node_enabled && !!d.exit_node_approved && !!d.enabled;
    let reason = '';
    if (!active) {
      if (!isGatewayEligible(d)) reason = 'Unsupported OS';
      else if (!d.enabled) reason = 'Device disabled';
      else if (!d.exit_node_approved) reason = 'Approval needed';
      else reason = 'Agent opt-in';
    }
    dests.push({
      kind: 'exit',
      id: 'exit-' + d.id,
      active,
      reason,
      state: active ? 'active' : 'pending',
      h: active ? 30 : 38,
    });
  }

  if (dests.length === 0) {
    dests.push({
      kind: 'empty',
      id: 'none-' + d.id,
      state: 'muted',
      h: 30,
    });
  }

  return dests;
}

function buildRolesMapSvg(devices, groups, dnsRules, selectedId, peerIds, onSelect, forcedGroupId = null) {
  const groupById = new Map(groups.map((g) => [g.id, g]));
  const clientDevices = devices.filter((d) => !isRoleGatewayOrExit(d));
  const gatewayDevices = devices.filter(isRoleGatewayOrExit);

  const clientClusters = buildDeviceBuckets(clientDevices, groups, forcedGroupId);
  const gwClusters = buildDeviceBuckets(gatewayDevices, groups, forcedGroupId);

  const W = 1070;
  const colHeaderY = 20;
  const contentTopY = 38;
  const marginBottom = 22;

  const clientX = 20;
  const clientClusterW = 248;
  const clientNodeW = 228;
  const nodeH = 42;
  const nodeGap = 10;
  const clusterHeadH = 30;
  const clusterPadBottom = 12;
  const clusterGap = 16;

  const hubW = 164;
  const hubH = 60;
  const hubLeft = 338;
  const hubX = hubLeft + hubW / 2;
  const hubRight = hubLeft + hubW;

  const gwClusterX = 572;
  const gwClusterW = 232;
  const gwNodeX = gwClusterX + (gwClusterW - 212) / 2;
  const gwNodeW = 212;
  const destX = 834;
  const destW = 216;
  const destGap = 7;
  const gwRowGap = 14;

  // Layout left (Clients) column
  let leftCursorY = contentTopY;
  const leftPlaceholderH = 86;
  if (clientClusters.length === 0) {
    leftCursorY += leftPlaceholderH;
  } else {
    clientClusters.forEach((c, idx) => {
      const count = Math.max(1, c.list.length);
      c.x = clientX;
      c.y = leftCursorY + (idx > 0 ? clusterGap : 0);
      c.h = clusterHeadH + count * nodeH + (count - 1) * nodeGap + clusterPadBottom;
      leftCursorY = c.y + c.h;
    });
  }
  const leftTotalH = leftCursorY - contentTopY;

  // Layout right (Gateways & exit nodes + destinations) column
  let rightCursorY = contentTopY;
  const rightPlaceholderH = 86;
  if (gwClusters.length === 0) {
    rightCursorY += rightPlaceholderH;
  } else {
    gwClusters.forEach((c, idx) => {
      c.x = gwClusterX;
      c.y = rightCursorY + (idx > 0 ? clusterGap : 0);
      let innerY = clusterHeadH;
      c.rows = c.list.map((d, rIdx) => {
        if (rIdx > 0) innerY += gwRowGap;
        const dests = gatewayDestinationsForDevice(d, dnsRules);
        const destsTotalH = dests.reduce((acc, item) => acc + item.h, 0) + Math.max(0, dests.length - 1) * destGap;
        const rowH = Math.max(nodeH, destsTotalH);
        const row = { d, dests, destsTotalH, rowRelY: innerY, rowH };
        innerY += rowH;
        return row;
      });
      c.h = innerY + clusterPadBottom;
      rightCursorY = c.y + c.h;
    });
  }
  const rightTotalH = rightCursorY - contentTopY;

  const contentH = Math.max(240, leftTotalH, rightTotalH);
  const H = contentTopY + contentH + marginBottom;
  const leftOffsetY = Math.max(0, Math.floor((contentH - leftTotalH) / 2));
  const rightOffsetY = Math.max(0, Math.floor((contentH - rightTotalH) / 2));

  clientClusters.forEach((c) => { c.y += leftOffsetY; });
  gwClusters.forEach((c) => { c.y += rightOffsetY; });

  const hubY = contentTopY + Math.floor(contentH / 2);

  const defsEl = svg('defs', {});
  const headersLayer = svg('g', {});
  const clustersLayer = svg('g', {});
  const baseLinksLayer = svg('g', {});
  const activeLinksLayer = svg('g', {});
  const nodesLayer = svg('g', {});
  const destsLayer = svg('g', {});

  // Subtle column headers (sentence case, muted, never uppercase)
  headersLayer.append(
    svg('text', { class: 'svg-col-header', x: clientX, y: colHeaderY, text: 'Clients' }),
    svg('text', { class: 'svg-col-header', x: hubX, y: colHeaderY, 'text-anchor': 'middle', text: 'Hub' }),
    svg('text', { class: 'svg-col-header', x: gwClusterX, y: colHeaderY, text: 'Gateways & exit nodes' }));

  const hasSelection = selectedId !== null && devices.some((d) => d.id === selectedId);
  const leftMidX = Math.round((clientX + clientClusterW + hubLeft) / 2);
  const rightMidX = Math.round((hubRight + gwClusterX) / 2);
  const destMidX = Math.round((gwNodeX + gwNodeW + destX) / 2);

  // Render Clients column
  if (clientClusters.length === 0) {
    const py = contentTopY + leftOffsetY;
    clustersLayer.append(
      svg('rect', { class: 'svg-placeholder', x: clientX, y: py, width: clientClusterW, height: leftPlaceholderH, rx: 8 }),
      svg('text', { class: 'svg-empty-label', x: clientX + clientClusterW / 2, y: py + leftPlaceholderH / 2 + 4, 'text-anchor': 'middle', text: 'No client devices' }));
  } else {
    for (const c of clientClusters) {
      clustersLayer.append(
        svg('rect', { class: 'svg-cluster', x: c.x, y: c.y, width: clientClusterW, height: c.h, rx: 8 }),
        svg('text', { class: 'svg-cluster-label', x: c.x + 12, y: c.y + 20, text: truncateSvgText(c.label, clientClusterW - 24, 6.6) }));

      c.list.forEach((d, idx) => {
        const nx = c.x + (clientClusterW - clientNodeW) / 2;
        const ny = c.y + clusterHeadH + idx * (nodeH + nodeGap);
        const cy = ny + nodeH / 2;
        const isSel = hasSelection && d.id === selectedId;
        const isPeer = hasSelection && peerIds.has(d.id);
        const isDim = hasSelection && !isSel && !isPeer;

        const linkCls = ['svg-link', (!d.enabled || !d.online) ? 'is-dashed' : '', (isSel || isPeer) ? 'is-peer' : '', isDim ? 'is-dim' : ''].filter(Boolean).join(' ');
        const linkPath = svg('path', {
          class: linkCls,
          d: svgOrthoPath([[nx + clientNodeW, cy], [leftMidX, cy], [leftMidX, hubY], [hubLeft, hubY]], 6),
        });
        if (isSel || isPeer) activeLinksLayer.append(linkPath);
        else baseLinksLayer.append(linkPath);

        nodesLayer.append(buildSvgDeviceNode(d, nx, ny, clientNodeW, nodeH, {
          defsEl,
          clipPrefix: 'roles',
          groupById,
          isSel,
          isPeer,
          isDim,
          showRoleTags: false,
          onSelect,
        }));
      });
    }
  }

  // Render Gateways & exit nodes + destination chips
  if (gwClusters.length === 0) {
    const py = contentTopY + rightOffsetY;
    const pw = destX + destW - gwClusterX;
    clustersLayer.append(
      svg('rect', { class: 'svg-placeholder', x: gwClusterX, y: py, width: pw, height: rightPlaceholderH, rx: 8 }),
      svg('text', { class: 'svg-empty-label', x: gwClusterX + pw / 2, y: py + rightPlaceholderH / 2 + 4, 'text-anchor': 'middle', text: 'No gateways or exit nodes' }));
  } else {
    for (const c of gwClusters) {
      clustersLayer.append(
        svg('rect', { class: 'svg-cluster', x: c.x, y: c.y, width: gwClusterW, height: c.h, rx: 8 }),
        svg('text', { class: 'svg-cluster-label', x: c.x + 12, y: c.y + 20, text: truncateSvgText(c.label, gwClusterW - 24, 6.6) }));

      for (const row of c.rows) {
        const d = row.d;
        const rowTop = c.y + row.rowRelY;
        const ny = rowTop + Math.floor((row.rowH - nodeH) / 2);
        const gwCy = ny + nodeH / 2;

        const isSel = hasSelection && d.id === selectedId;
        const isPeer = hasSelection && peerIds.has(d.id);
        const isDim = hasSelection && !isSel && !isPeer;

        // Hub -> Gateway connector
        const hubLinkCls = ['svg-link', (!d.enabled || !d.online) ? 'is-dashed' : '', (isSel || isPeer) ? 'is-peer' : '', isDim ? 'is-dim' : ''].filter(Boolean).join(' ');
        const hubLinkPath = svg('path', {
          class: hubLinkCls,
          d: svgOrthoPath([[hubRight, hubY], [rightMidX, hubY], [rightMidX, gwCy], [gwNodeX, gwCy]], 6),
        });
        if (isSel || isPeer) activeLinksLayer.append(hubLinkPath);
        else baseLinksLayer.append(hubLinkPath);

        nodesLayer.append(buildSvgDeviceNode(d, gwNodeX, ny, gwNodeW, nodeH, {
          defsEl,
          clipPrefix: 'roles',
          groupById,
          isSel,
          isPeer,
          isDim,
          showRoleTags: true,
          onSelect,
        }));

        // Destination chips + connectors
        let dy = rowTop + Math.floor((row.rowH - row.destsTotalH) / 2);
        row.dests.forEach((dest, dIdx) => {
          const destCy = dy + dest.h / 2;
          const destHighlighted = hasSelection && (isSel || (isPeer && dest.state === 'active'));
          const destDim = hasSelection && !destHighlighted;

          const connCls = [
            'svg-dest-link',
            dest.state === 'active' ? 'is-active' : (dest.state === 'pending' ? 'is-pending' : 'is-muted'),
            destHighlighted ? 'is-peer' : '',
            destDim ? 'is-dim' : '',
          ].filter(Boolean).join(' ');
          const connPath = svg('path', {
            class: connCls,
            d: svgOrthoPath([[gwNodeX + gwNodeW, gwCy], [destMidX, gwCy], [destMidX, destCy], [destX, destCy]], 5),
          });
          if (destHighlighted) activeLinksLayer.append(connPath);
          else baseLinksLayer.append(connPath);

          const chipClipId = 'roles-dest-' + d.id + '-' + dIdx;
          defsEl.append(svg('clipPath', { id: chipClipId }, svg('rect', { x: destX + 8, y: dy, width: destW - 16, height: dest.h })));

          const chipChildren = [];
          let chipCls = 'svg-dest';
          let ariaLabel = '';

          if (dest.kind === 'route') {
            chipCls += dest.state === 'active' ? ' is-route-active' : (dest.state === 'pending' ? ' is-pending' : ' is-muted');
            const dotCls = dest.state === 'active' ? 'svg-dot-accent' : (dest.state === 'pending' ? 'svg-dot-warn' : 'svg-dot-disabled');
            const hasSecondRow = dest.domains.length > 0 || dest.label || dest.statusText;
            const row1Y = hasSecondRow ? dy + 15 : dy + 19;

            chipChildren.push(svg('circle', { class: dotCls, cx: destX + 12, cy: row1Y - 4, r: 3.5 }));
            const cidrText = dest.cidr;
            const rightNote = (dest.domains.length > 0 && dest.label)
              ? dest.label
              : (dest.domains.length > 0 && dest.statusText ? dest.statusText : '');
            const cidrMaxW = rightNote ? 112 : (destW - 28);
            chipChildren.push(svg('text', {
              class: 'svg-dest-cidr',
              x: destX + 22,
              y: row1Y,
              'clip-path': 'url(#' + chipClipId + ')',
              text: truncateSvgText(cidrText, cidrMaxW, 6.4),
            }));
            if (rightNote) {
              chipChildren.push(svg('text', {
                class: dest.state === 'pending' ? 'svg-dest-sub is-warn' : 'svg-dest-sub',
                x: destX + destW - 8,
                y: row1Y,
                'text-anchor': 'end',
                text: truncateSvgText(rightNote, 74, 5.8),
              }));
            }

            if (dest.domains.length > 0) {
              let tagCursorX = destX + 10;
              const maxTagEnd = destX + destW - 8;
              const tagY = dy + 23;
              const moreBadgeW = (count) => Math.ceil(('+' + count).length * 5.8 + 10);
              for (let i = 0; i < dest.domains.length; i++) {
                const dom = dest.domains[i];
                const rem = dest.domains.length - i;
                const avail = maxTagEnd - tagCursorX;
                const reserveMore = rem > 1 ? Math.max(30, 4 + moreBadgeW(rem - 1)) : 0;
                let labelStr = dom;
                let tw = Math.max(38, Math.ceil(dom.length * 5.8 + 12));
                if (i > 0 && (avail < 38 || tagCursorX + tw + reserveMore > maxTagEnd)) {
                  if (avail >= 22) {
                    const moreTxt = '+' + rem;
                    const mw = Math.min(avail, moreBadgeW(rem));
                    chipChildren.push(
                      svg('rect', { class: 'svg-dns-pill-bg', x: tagCursorX, y: tagY, width: mw, height: 15, rx: 3 }),
                      svg('text', { class: 'svg-dns-pill-text', x: tagCursorX + mw / 2, y: tagY + 10.5, 'text-anchor': 'middle', text: moreTxt }));
                  }
                  break;
                }
                if (avail < 36) break;
                if (tagCursorX + tw + reserveMore > maxTagEnd) {
                  tw = Math.max(36, maxTagEnd - reserveMore - tagCursorX);
                  labelStr = truncateSvgText(dom, tw - 8, 5.8);
                }
                chipChildren.push(
                  svg('rect', { class: 'svg-dns-pill-bg', x: tagCursorX, y: tagY, width: tw, height: 15, rx: 3 }),
                  svg('text', { class: 'svg-dns-pill-text', x: tagCursorX + 5, y: tagY + 10.5, text: labelStr }));
                tagCursorX += tw + 4;
              }
            } else if (dest.label || dest.statusText) {
              const line2 = dest.label && dest.statusText ? dest.label + ' (' + dest.statusText + ')' : (dest.label || dest.statusText);
              chipChildren.push(svg('text', {
                class: dest.state === 'pending' ? 'svg-dest-sub is-warn' : 'svg-dest-sub',
                x: destX + 22,
                y: dy + 30,
                'clip-path': 'url(#' + chipClipId + ')',
                text: truncateSvgText(line2, destW - 30, 6),
              }));
            }

            ariaLabel = 'Subnet route ' + dest.cidr + ' via ' + d.name
              + (dest.label ? ' (' + dest.label + ')' : '')
              + ', ' + (dest.state === 'active' ? 'active' : dest.statusText.toLowerCase())
              + (dest.domains.length ? ', split DNS: ' + dest.domains.join(', ') : '');
          } else if (dest.kind === 'dns') {
            chipCls += dest.state === 'active' ? ' is-route-active' : ' is-pending';
            const dotCls = dest.state === 'active' ? 'svg-dot-accent' : 'svg-dot-warn';
            chipChildren.push(
              svg('circle', { class: dotCls, cx: destX + 12, cy: dy + 18, r: 3.5 }),
              svg('text', { class: 'svg-dest-cidr', x: destX + 22, y: dy + 22, 'clip-path': 'url(#' + chipClipId + ')', text: truncateSvgText('DNS: ' + dest.domains.join(', '), destW - 30, 6.2) }));
            ariaLabel = 'Split DNS ' + dest.domains.join(', ') + ' via ' + d.name;
          } else if (dest.kind === 'exit') {
            chipCls += dest.active ? ' is-exit-active' : ' is-pending';
            const dotCls = dest.active ? 'svg-dot-online' : 'svg-dot-warn';
            const row1Y = dest.active ? dy + 19 : dy + 15;
            chipChildren.push(
              svg('circle', { class: dotCls, cx: destX + 12, cy: row1Y - 4, r: 3.5 }),
              svg('text', { class: 'svg-dest-title', x: destX + 22, y: row1Y, text: 'Internet exit' }));
            if (dest.active) {
              chipChildren.push(svg('text', { class: 'svg-dest-sub-mono', x: destX + destW - 10, y: row1Y, 'text-anchor': 'end', text: '0.0.0.0/0' }));
            } else {
              chipChildren.push(svg('text', { class: 'svg-dest-sub is-warn', x: destX + 22, y: dy + 30, text: dest.reason }));
            }
            ariaLabel = 'Internet exit via ' + d.name + ', ' + (dest.active ? 'active' : dest.reason.toLowerCase());
          } else {
            chipCls += ' is-muted';
            chipChildren.push(svg('text', { class: 'svg-dest-sub', x: destX + 12, y: dy + 19, text: 'No routes advertised' }));
            ariaLabel = d.name + ' has gateway mode enabled with no advertised routes';
          }

          if (destHighlighted) chipCls += ' is-peer';
          if (destDim) chipCls += ' is-dim';

          const chipG = svg('g', {
            class: chipCls,
            tabindex: '0',
            role: 'button',
            'aria-label': ariaLabel,
            onclick: () => onSelect(d.id),
            onkeydown: (ev) => {
              if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onSelect(d.id); }
            },
          },
            svg('title', { text: ariaLabel }),
            svg('rect', { class: 'svg-dest-rect', x: destX, y: dy, width: destW, height: dest.h, rx: 6 }),
            ...chipChildren);

          destsLayer.append(chipG);
          dy += dest.h + destGap;
        });
      }
    }
  }

  // Hub card (center column)
  const hubHost = (server && (server.admin_host || server.domain)) || 'Warren hub';
  const hubIp = (server && server.server_ip) || '';
  const hubClipId = 'clip-roles-hub';
  defsEl.append(svg('clipPath', { id: hubClipId }, svg('rect', { x: hubLeft + 10, y: hubY - hubH / 2, width: hubW - 20, height: hubH })));

  const hubG = svg('g', {
    class: 'svg-hub',
    tabindex: '0',
    role: 'button',
    'aria-label': 'Warren hub ' + hubHost + (hubIp ? ' ' + hubIp : '') + '. Press to clear selection.',
    onclick: () => onSelect(null),
    onkeydown: (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onSelect(null); } },
  },
    svg('rect', { class: 'svg-hub-rect', x: hubLeft, y: hubY - hubH / 2, width: hubW, height: hubH, rx: 9 }),
    svg('text', { class: 'svg-hub-host', x: hubX, y: hubY - 5, 'text-anchor': 'middle', 'clip-path': 'url(#' + hubClipId + ')', text: truncateSvgText(hubHost, hubW - 20, 7.2) }),
    hubIp ? svg('text', { class: 'svg-hub-ip', x: hubX, y: hubY + 15, 'text-anchor': 'middle', text: hubIp }) : null);

  return svg('svg', {
    class: 'map-canvas',
    viewBox: `0 0 ${W} ${H}`,
    preserveAspectRatio: 'xMidYMid meet',
    role: 'group',
    'aria-label': 'Network roles topology map',
  }, defsEl, headersLayer, clustersLayer, baseLinksLayer, activeLinksLayer, hubG, nodesLayer, destsLayer);
}

function filterDisplayedAcls(acls, visibleDevices, isFiltered) {
  if (!isFiltered) return acls || [];
  if (!visibleDevices.length) return [];
  const visibleIds = new Set(visibleDevices.map((d) => d.id));
  const subjectTouchesVisible = (subj) => {
    if (subj === 'any') return true;
    const idx = String(subj || '').indexOf(':');
    if (idx === -1) return false;
    const kind = subj.slice(0, idx);
    const id = Number(subj.slice(idx + 1));
    if (kind === 'group') return visibleDevices.some((d) => (d.group_ids || []).includes(id));
    if (kind === 'device') return visibleIds.has(id);
    if (kind === 'user') return visibleDevices.some((d) => d.user_id === id);
    return false;
  };
  return (acls || []).filter((r) => subjectTouchesVisible(r.src) || subjectTouchesVisible(r.dst));
}

function buildAccessGraphSvg(opts) {
  const {
    visibleDevices, allDevices, groups, acls, users,
    selectedId, selectedRuleId, onSelectDevice, onSelectRule, forcedGroupId, isFiltered,
  } = opts;

  const groupById = new Map(groups.map((g) => [g.id, g]));
  const usersById = new Map((users || []).map((u) => [u.id, u]));
  const visibleIds = new Set(visibleDevices.map((d) => d.id));
  const allClusters = buildDeviceBuckets(visibleDevices, groups, forcedGroupId);
  if (allClusters.length === 0) {
    allClusters.push({ key: 'isolated', groupId: null, label: 'Isolated', list: [] });
  }

  // Mark clusters that provide active same-owner internal peer mesh
  for (const c of allClusters) {
    c.hasSameOwnerMesh = false;
    if (c.groupId !== null) {
      const ownerCounts = new Map();
      for (const d of c.list) {
        if (!isDeviceMeshActive(d, usersById)) continue;
        const n = (ownerCounts.get(d.user_id) || 0) + 1;
        ownerCounts.set(d.user_id, n);
        if (n > 1) { c.hasSameOwnerMesh = true; break; }
      }
    }
  }

  // Filter ACL rules relevant to current view (when unfiltered, show all; when filtered, show rules touching visible devices/groups)
  const displayedAcls = filterDisplayedAcls(acls, visibleDevices, isFiltered);

  const hasRules = displayedAcls.length > 0;
  const W = hasRules ? 960 : 720;
  const marginX = 20;
  const marginBottom = 22;
  const clusterW = hasRules ? 284 : 310;
  const nodeW = clusterW - 24;
  const nodeH = 42;
  const nodeGap = 10;
  const clusterHeadH = 30;
  const clusterPadBottom = 12;
  const clusterGap = 18;

  const leftColX = marginX;
  const rightColX = W - marginX - clusterW;
  const channelLeft = leftColX + clusterW;
  const channelRight = rightColX;
  const channelCenterX = Math.round((channelLeft + channelRight) / 2);
  const pillW = 204;
  const pillH = 28;
  const pillLeft = channelCenterX - pillW / 2;
  const pillRight = channelCenterX + pillW / 2;
  const pillGap = 10;

  // Build cluster-to-cluster affinity from ACL rules so connected groups land on opposite sides
  const clusterByGroupId = new Map();
  const deviceToCluster = new Map();
  allClusters.forEach((c) => {
    if (c.groupId !== null) clusterByGroupId.set(c.groupId, c);
    c.list.forEach((d) => deviceToCluster.set(d.id, c));
  });
  const resolveClusterForSubject = (subj) => {
    const idx = String(subj || '').indexOf(':');
    if (idx === -1) return null;
    const kind = subj.slice(0, idx);
    const id = Number(subj.slice(idx + 1));
    if (kind === 'group') return clusterByGroupId.get(id) || null;
    if (kind === 'device') return deviceToCluster.get(id) || null;
    return null;
  };
  const affinity = new Map();
  const addAff = (a, b) => {
    if (!a || !b || a === b) return;
    if (!affinity.has(a)) affinity.set(a, new Map());
    const m = affinity.get(a);
    m.set(b, (m.get(b) || 0) + 1);
  };
  for (const r of displayedAcls) {
    const ca = resolveClusterForSubject(r.src);
    const cb = resolveClusterForSubject(r.dst);
    addAff(ca, cb);
    addAff(cb, ca);
  }

  // Place clusters into 2 balanced columns
  const leftClusters = [];
  const rightClusters = [];
  let leftTotalH = 0;
  let rightTotalH = 0;

  for (const c of allClusters) {
    const count = Math.max(1, c.list.length);
    c.h = clusterHeadH + count * nodeH + (count - 1) * nodeGap + clusterPadBottom;

    let leftPartners = 0;
    let rightPartners = 0;
    const aff = affinity.get(c);
    if (aff) {
      for (const [other, weight] of aff.entries()) {
        if (other.side === 'left') leftPartners += weight;
        else if (other.side === 'right') rightPartners += weight;
      }
    }

    let chooseLeft = leftTotalH <= rightTotalH;
    if (leftPartners > rightPartners && (rightTotalH - leftTotalH) < 220) chooseLeft = false;
    else if (rightPartners > leftPartners && (leftTotalH - rightTotalH) < 220) chooseLeft = true;

    if (chooseLeft) {
      c.side = 'left';
      c.x = leftColX;
      c.relY = leftTotalH + (leftClusters.length > 0 ? clusterGap : 0);
      leftTotalH = c.relY + c.h;
      leftClusters.push(c);
    } else {
      c.side = 'right';
      c.x = rightColX;
      c.relY = rightTotalH + (rightClusters.length > 0 ? clusterGap : 0);
      rightTotalH = c.relY + c.h;
      rightClusters.push(c);
    }
  }

  // Identify top scope strip subjects (any, user:X, or off-canvas group/device subjects)
  const scopeSubjectList = [];
  const scopeSubjectSet = new Set();
  const needsScopePill = (subj) => {
    if (subj === 'any') return true;
    const idx = String(subj || '').indexOf(':');
    if (idx === -1) return true;
    const kind = subj.slice(0, idx);
    const id = Number(subj.slice(idx + 1));
    if (kind === 'user') return true;
    if (kind === 'group') return !clusterByGroupId.has(id);
    if (kind === 'device') return !deviceToCluster.has(id);
    return true;
  };
  for (const r of displayedAcls) {
    for (const s of [r.src, r.dst]) {
      if (needsScopePill(s) && !scopeSubjectSet.has(s)) {
        scopeSubjectSet.add(s);
        scopeSubjectList.push(s);
      }
    }
  }

  const scopePillLabel = (subj) => {
    if (subj === 'any') return 'Any device';
    const idx = String(subj || '').indexOf(':');
    if (idx === -1) return String(subj || '');
    const kind = subj.slice(0, idx);
    const id = Number(subj.slice(idx + 1));
    if (kind === 'user') {
      const u = usersById.get(id);
      return 'User: ' + (u ? u.username : '#' + id);
    }
    if (kind === 'group') {
      const g = groupById.get(id);
      return 'Group: ' + (g ? g.name : '#' + id);
    }
    if (kind === 'device') {
      const d = allDevices.find((x) => x.id === id);
      return 'Device: ' + (d ? d.name : '#' + id);
    }
    return String(subj);
  };

  // Layout top scope strip pills if needed
  const scopePills = [];
  const scopePillBySubject = new Map();
  let clustersTopY = 20;
  let scopeAreaBottom = 0;

  if (scopeSubjectList.length > 0) {
    const scopeH = 28;
    const scopeGapX = 10;
    const maxRowW = W - marginX * 2 - 24;
    const rows = [[]];
    let rowW = 0;

    for (const subj of scopeSubjectList) {
      const label = scopePillLabel(subj);
      const pw = Math.min(200, Math.max(96, Math.round(label.length * 6.8 + 26)));
      if (rows[rows.length - 1].length > 0 && rowW + scopeGapX + pw > maxRowW) {
        rows.push([]);
        rowW = 0;
      }
      rows[rows.length - 1].push({ subj, label, w: pw, h: scopeH });
      rowW += (rows[rows.length - 1].length > 1 ? scopeGapX : 0) + pw;
    }

    const scopeGapY = rows.length > 1 ? 12 : 8;
    let sy = 16;
    for (let rIdx = 0; rIdx < rows.length; rIdx++) {
      const row = rows[rIdx];
      const isBottomRow = rIdx === rows.length - 1;
      const totalRowW = row.reduce((acc, p) => acc + p.w, 0) + (row.length - 1) * scopeGapX;
      let sx = Math.round((W - totalRowW) / 2);
      for (const p of row) {
        p.x = sx;
        p.y = sy;
        p.isBottomRow = isBottomRow;
        p.anchorX = Math.round(sx + p.w / 2);
        p.anchorY = sy + p.h;
        scopePills.push(p);
        scopePillBySubject.set(p.subj, p);
        sx += p.w + scopeGapX;
      }
      sy += scopeH + scopeGapY;
    }
    scopeAreaBottom = sy - scopeGapY;
    clustersTopY = scopeAreaBottom + 34;
  }

  // Compute total height accommodating clusters and ACL pills
  const rulesStackH = hasRules ? (displayedAcls.length * pillH + (displayedAcls.length - 1) * pillGap) : 0;
  const bodyH = Math.max(220, leftTotalH, rightTotalH, rulesStackH + 16);
  const H = clustersTopY + bodyH + marginBottom;

  const leftOffsetY = clustersTopY + Math.max(0, Math.floor((bodyH - leftTotalH) / 2));
  const rightOffsetY = clustersTopY + Math.max(0, Math.floor((bodyH - rightTotalH) / 2));
  leftClusters.forEach((c) => { c.y = c.relY + leftOffsetY; });
  rightClusters.forEach((c) => { c.y = c.relY + rightOffsetY; });

  // Compute device card positions
  const devicePos = new Map();
  for (const c of allClusters) {
    c.list.forEach((d, idx) => {
      const nx = c.x + (clusterW - nodeW) / 2;
      const ny = c.y + clusterHeadH + idx * (nodeH + nodeGap);
      devicePos.set(d.id, { x: nx, y: ny, cy: ny + nodeH / 2, side: c.side, cluster: c });
    });
  }

  // Count how many ACL rule endpoints attach to each group cluster so we can distribute their Y cleanly
  const clusterAttachCounts = new Map();
  const countAttach = (subj) => {
    const idx = String(subj || '').indexOf(':');
    if (idx === -1) return;
    if (subj.slice(0, idx) === 'group') {
      const gid = Number(subj.slice(idx + 1));
      if (clusterByGroupId.has(gid)) {
        clusterAttachCounts.set(gid, (clusterAttachCounts.get(gid) || 0) + 1);
      }
    }
  };
  for (const r of displayedAcls) {
    countAttach(r.src);
    countAttach(r.dst);
  }
  const clusterAttachCursor = new Map();

  function resolveAnchor(subj) {
    if (scopePillBySubject.has(subj)) {
      const p = scopePillBySubject.get(subj);
      return { side: 'top', x: p.anchorX, y: p.anchorY, kind: 'scope', subj, isBottomRow: p.isBottomRow };
    }
    const idx = String(subj || '').indexOf(':');
    const kind = subj.slice(0, idx);
    const id = Number(subj.slice(idx + 1));
    if (kind === 'group' && clusterByGroupId.has(id)) {
      const c = clusterByGroupId.get(id);
      const total = clusterAttachCounts.get(id) || 1;
      const slot = clusterAttachCursor.get(id) || 0;
      clusterAttachCursor.set(id, slot + 1);
      const spread = Math.min(c.h - 44, (total - 1) * 16);
      const baseMid = c.y + c.h / 2;
      const ay = total === 1
        ? Math.round(baseMid)
        : Math.round(baseMid - spread / 2 + (spread * slot) / (total - 1));
      const clampedY = Math.max(c.y + 24, Math.min(c.y + c.h - 14, ay));
      return {
        side: c.side,
        x: c.side === 'left' ? c.x + clusterW : c.x,
        y: clampedY,
        kind: 'group',
        cluster: c,
        subj,
      };
    }
    if (kind === 'device' && devicePos.has(id)) {
      const dp = devicePos.get(id);
      return {
        side: dp.side,
        x: dp.side === 'left' ? dp.x + nodeW : dp.x,
        y: dp.cy,
        kind: 'device',
        subj,
      };
    }
    return { side: 'top', x: channelCenterX, y: clustersTopY - 12, kind: 'scope', subj };
  }

  // Pair each ACL rule with its resolved anchors and ideal Y
  const ruleLayouts = displayedAcls.map((r) => {
    const srcA = resolveAnchor(r.src);
    const dstA = resolveAnchor(r.dst);
    const yVals = [];
    if (srcA.side !== 'top') yVals.push(srcA.y);
    if (dstA.side !== 'top') yVals.push(dstA.y);
    const idealY = yVals.length
      ? yVals.reduce((a, b) => a + b, 0) / yVals.length
      : clustersTopY + pillH / 2;
    return { r, srcA, dstA, idealY };
  });

  // Sort by idealY and assign non-overlapping vertical slots in the central channel
  ruleLayouts.sort((a, b) => (a.idealY - b.idealY) || (a.r.id - b.r.id));
  const pillPitch = pillH + pillGap;
  const minPillTop = clustersTopY + 4;
  const maxPillTop = H - marginBottom - pillH;
  const stackStart = Math.max(minPillTop, clustersTopY + Math.floor((bodyH - rulesStackH) / 2));

  let prevBottom = minPillTop - pillGap;
  ruleLayouts.forEach((rl, idx) => {
    const desiredTop = Math.round(rl.idealY - pillH / 2);
    const remainingBelow = (ruleLayouts.length - 1 - idx) * pillPitch;
    const latestTop = maxPillTop - remainingBelow;
    const clampedTop = Math.max(prevBottom + pillGap, Math.min(latestTop, Math.max(minPillTop, desiredTop)));
    rl.pillY = clampedTop;
    rl.pillCy = clampedTop + pillH / 2;
    prevBottom = clampedTop + pillH;
  });
  // If rules are few and bunched near top despite all top-anchors, center cleanly
  if (ruleLayouts.length > 0 && ruleLayouts.every((rl) => rl.srcA.side === 'top' && rl.dstA.side === 'top')) {
    ruleLayouts.forEach((rl, idx) => {
      rl.pillY = stackStart + idx * pillPitch;
      rl.pillCy = rl.pillY + pillH / 2;
    });
  }

  // Compute selection & reachability highlight sets
  const selectedDev = selectedId !== null ? allDevices.find((d) => d.id === selectedId) : null;
  const selectedRule = selectedRuleId !== null ? displayedAcls.find((r) => r.id === selectedRuleId) : null;
  const hasDevSel = !!selectedDev && visibleIds.has(selectedDev.id);
  const hasRuleSel = !!selectedRule;
  const hasAnySel = hasDevSel || hasRuleSel;

  const sameGroupPeerIds = new Set();
  const aclPeerIds = new Set();
  const activeRuleIds = new Set();
  const ruleMatchedIds = new Set();
  const activeGroupClusterIds = new Set();
  const activeScopeSubjects = new Set();

  if (hasDevSel) {
    for (const other of allDevices) {
      if (other.id === selectedDev.id) continue;
      const res = evaluateReachability(selectedDev, other, groupById, acls, usersById);
      if (res.status === 'allowed') {
        if (res.sharedGroups.length > 0) sameGroupPeerIds.add(other.id);
        if (res.matchedRules.length > 0) {
          aclPeerIds.add(other.id);
          res.matchedRules.forEach((mr) => activeRuleIds.add(mr.id));
        }
      }
    }
    // Highlight clusters providing active same-owner peer access for selectedDev
    for (const c of allClusters) {
      if (c.groupId !== null && (selectedDev.group_ids || []).includes(c.groupId)) {
        if (c.list.some((d) => sameGroupPeerIds.has(d.id))) activeGroupClusterIds.add(c.groupId);
      }
    }
    for (const r of displayedAcls) {
      if (activeRuleIds.has(r.id)) {
        if (scopePillBySubject.has(r.src)) activeScopeSubjects.add(r.src);
        if (scopePillBySubject.has(r.dst)) activeScopeSubjects.add(r.dst);
      }
    }
  } else if (hasRuleSel) {
    activeRuleIds.add(selectedRule.id);
    for (const d of visibleDevices) {
      if (!isDeviceMeshActive(d, usersById)) continue;
      if (matchesAclSubject(d, selectedRule.src) || matchesAclSubject(d, selectedRule.dst)) {
        ruleMatchedIds.add(d.id);
      }
    }
    if (scopePillBySubject.has(selectedRule.src)) activeScopeSubjects.add(selectedRule.src);
    if (scopePillBySubject.has(selectedRule.dst)) activeScopeSubjects.add(selectedRule.dst);
  }

  const defsEl = svg('defs', {});
  const clustersLayer = svg('g', {});
  const scopeLayer = svg('g', {});
  const baseBridgesLayer = svg('g', {});
  const activeBridgesLayer = svg('g', {});
  const nodesLayer = svg('g', {});

  // Render top scope strip
  for (const p of scopePills) {
    const isScopeActive = activeScopeSubjects.has(p.subj);
    const isScopeDim = hasAnySel && !isScopeActive;
    const matchCount = allDevices.filter((d) => matchesAclSubject(d, p.subj)).length;
    const clipId = 'access-scope-' + nextUid('s');
    defsEl.append(svg('clipPath', { id: clipId }, svg('rect', { x: p.x + 8, y: p.y, width: p.w - 16, height: p.h })));
    const cls = ['svg-scope-pill', isScopeActive ? 'is-active' : '', isScopeDim ? 'is-dim' : ''].filter(Boolean).join(' ');
    scopeLayer.append(svg('g', { class: cls },
      svg('title', { text: p.label + ' (' + matchCount + (matchCount === 1 ? ' device' : ' devices') + ')' }),
      svg('rect', { class: 'svg-scope-rect', x: p.x, y: p.y, width: p.w, height: p.h, rx: 6 }),
      svg('text', { class: 'svg-scope-text', x: p.x + p.w / 2, y: p.y + 18, 'text-anchor': 'middle', 'clip-path': 'url(#' + clipId + ')', text: truncateSvgText(p.label, p.w - 16, 6.6) })));
  }

  // Render clusters & device cards
  for (const c of allClusters) {
    const clusterCls = ['svg-cluster', (c.groupId !== null && activeGroupClusterIds.has(c.groupId)) ? 'is-group-active' : ''].filter(Boolean).join(' ');
    const labelMaxW = c.hasSameOwnerMesh ? (clusterW - 118) : (clusterW - 24);
    clustersLayer.append(
      svg('rect', { class: clusterCls, x: c.x, y: c.y, width: clusterW, height: c.h, rx: 8 }),
      svg('text', { class: 'svg-cluster-label', x: c.x + 12, y: c.y + 20, text: truncateSvgText(c.label, labelMaxW, 6.6) }));

    if (c.hasSameOwnerMesh) {
      clustersLayer.append(svg('text', {
        class: 'svg-cluster-cue',
        x: c.x + clusterW - 12,
        y: c.y + 20,
        'text-anchor': 'end',
        text: 'Same-owner mesh',
      }));
    }

    if (!c.list.length) {
      clustersLayer.append(svg('text', { class: 'svg-empty-label', x: c.x + 12, y: c.y + 52, text: 'No devices' }));
      continue;
    }

    c.list.forEach((d) => {
      const dp = devicePos.get(d.id);
      const isSel = hasDevSel && d.id === selectedDev.id;
      const isGroupPeer = hasDevSel && sameGroupPeerIds.has(d.id);
      const isAclPeer = hasDevSel && aclPeerIds.has(d.id);
      const isRuleTarget = hasRuleSel && ruleMatchedIds.has(d.id);
      const isPeer = isGroupPeer || isAclPeer || isRuleTarget;
      const isDim = hasAnySel && !isSel && !isPeer;

      nodesLayer.append(buildSvgDeviceNode(d, dp.x, dp.y, nodeW, nodeH, {
        defsEl,
        clipPrefix: 'access',
        groupById,
        isSel,
        isPeer,
        isGroupPeer,
        isAclPeer: isAclPeer || isRuleTarget,
        isDim,
        showRoleTags: true,
        onSelect: onSelectDevice,
      }));
    });
  }

  // Render ACL bridge edges + interactive rule pills
  const buildHalfBridge = (anchor, targetSide, targetY, laneIdx, corridorIdx) => {
    const laneOffset = (laneIdx % 5) * 10;
    const laneX = targetSide === 'left'
      ? (channelLeft + 16 + laneOffset)
      : (channelRight - 16 - laneOffset);
    const pillEdgeX = targetSide === 'left' ? pillLeft : pillRight;
    if (anchor.side === 'top') {
      const corridorY = scopeAreaBottom + 10 + (corridorIdx % 4) * 5;
      if (anchor.isBottomRow === false) {
        const gapY = anchor.y + 4 + (corridorIdx % 3) * 2;
        const gutterX = targetSide === 'left'
          ? (10 + (corridorIdx % 3) * 3)
          : (W - 10 - (corridorIdx % 3) * 3);
        return svgOrthoPath([
          [anchor.x, anchor.y],
          [anchor.x, gapY],
          [gutterX, gapY],
          [gutterX, corridorY],
          [laneX, corridorY],
          [laneX, targetY],
          [pillEdgeX, targetY],
        ], 6);
      }
      return svgOrthoPath([[anchor.x, anchor.y], [anchor.x, corridorY], [laneX, corridorY], [laneX, targetY], [pillEdgeX, targetY]], 6);
    }
    return svgOrthoPath([[anchor.x, anchor.y], [laneX, anchor.y], [laneX, targetY], [pillEdgeX, targetY]], 6);
  };

  ruleLayouts.forEach((rl, idx) => {
    const r = rl.r;
    const isRuleSel = hasRuleSel && r.id === selectedRule.id;
    const isRuleActive = activeRuleIds.has(r.id);
    const isRuleDim = hasAnySel && !isRuleSel && !isRuleActive;

    // Decide which side of the pill src and dst connect to
    let srcTargetSide = rl.srcA.side === 'right' ? 'right' : 'left';
    let dstTargetSide = rl.dstA.side === 'left' ? 'left' : 'right';
    if (rl.srcA.side === 'top' && rl.dstA.side === 'left') srcTargetSide = 'right';
    else if (rl.srcA.side === 'top' && rl.dstA.side === 'right') srcTargetSide = 'left';
    if (rl.dstA.side === 'top' && rl.srcA.side === 'left') dstTargetSide = 'right';
    else if (rl.dstA.side === 'top' && rl.srcA.side === 'right') dstTargetSide = 'left';

    let srcTargetY = rl.pillCy;
    let dstTargetY = rl.pillCy;
    if (srcTargetSide === dstTargetSide) {
      srcTargetY = rl.pillCy - 4;
      dstTargetY = rl.pillCy + 4;
    }

    const dSrc = buildHalfBridge(rl.srcA, srcTargetSide, srcTargetY, idx, idx);
    const dDst = buildHalfBridge(rl.dstA, dstTargetSide, dstTargetY, idx + (srcTargetSide === dstTargetSide ? 2 : 0), idx + 1);

    const shortPair = aclSubjectShortLabel(r.src, allDevices, groups, users) + ' ↔ ' + aclSubjectShortLabel(r.dst, allDevices, groups, users);
    const pillText = (r.description && r.description.trim()) ? r.description.trim() : shortPair;
    const fullSummary = 'ACL rule: ' + aclSubjectLabel(r.src, allDevices, groups, users) + ' and ' + aclSubjectLabel(r.dst, allDevices, groups, users)
      + (r.description ? '. ' + r.description : '');

    const pillClipId = 'access-rule-' + r.id;
    defsEl.append(svg('clipPath', { id: pillClipId }, svg('rect', { x: pillLeft + 8, y: rl.pillY, width: pillW - 16, height: pillH })));

    const ruleCls = [
      'svg-acl-rule',
      isRuleSel ? 'is-selected' : '',
      isRuleActive ? 'is-active' : '',
      isRuleDim ? 'is-dim' : '',
    ].filter(Boolean).join(' ');

    const ruleG = svg('g', {
      class: ruleCls,
      'data-rule-id': String(r.id),
      tabindex: '0',
      role: 'button',
      'aria-pressed': isRuleSel ? 'true' : 'false',
      'aria-label': fullSummary,
      onclick: () => onSelectRule(r.id),
      onkeydown: (ev) => {
        if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onSelectRule(r.id); }
      },
    },
      svg('title', { text: fullSummary }),
      svg('path', { class: 'svg-acl-hit', d: dSrc }),
      svg('path', { class: 'svg-acl-hit', d: dDst }),
      svg('path', { class: 'svg-acl-bridge', d: dSrc }),
      svg('path', { class: 'svg-acl-bridge', d: dDst }),
      rl.srcA.kind === 'group' ? svg('circle', { class: 'svg-acl-anchor', cx: rl.srcA.x, cy: rl.srcA.y, r: 3 }) : null,
      rl.dstA.kind === 'group' ? svg('circle', { class: 'svg-acl-anchor', cx: rl.dstA.x, cy: rl.dstA.y, r: 3 }) : null,
      svg('rect', { class: 'svg-acl-pill', x: pillLeft, y: rl.pillY, width: pillW, height: pillH, rx: 6 }),
      svg('text', {
        class: 'svg-acl-pill-text',
        x: channelCenterX,
        y: rl.pillY + 18,
        'text-anchor': 'middle',
        'clip-path': 'url(#' + pillClipId + ')',
        text: truncateSvgText(pillText, pillW - 18, 6.4),
      }));

    if (isRuleSel || isRuleActive) activeBridgesLayer.append(ruleG);
    else baseBridgesLayer.append(ruleG);
  });

  const svgEl = svg('svg', {
    class: 'map-canvas',
    viewBox: `0 0 ${W} ${H}`,
    preserveAspectRatio: 'xMidYMid meet',
    role: 'group',
    'aria-label': 'Access graph showing group and ACL reachability',
    onclick: (ev) => {
      if (ev.target === svgEl) onSelectDevice(null);
    },
  }, defsEl, clustersLayer, baseBridgesLayer, activeBridgesLayer, scopeLayer, nodesLayer);

  return svgEl;
}

// ---------- #/map (Dedicated Full-Canvas Mesh Topology Map) ----------

async function mapPage(el, params) {
  let devices = [];
  let groups = [];
  let acls = [];
  let users = [];
  let dnsRules = [];
  let viewMode = params.get('view') === 'access' ? 'access' : 'roles';
  let selectedId = params.get('id') ? Number(params.get('id')) : null;
  let selectedRuleId = (viewMode === 'access' && params.get('rule')) ? Number(params.get('rule')) : null;
  if (selectedRuleId) selectedId = null;
  let groupFilter = params.get('group') || 'all';
  let searchQuery = params.get('q') || '';
  let userClearedSelection = false;
  let loadSeq = 0;
  let localTimer = null;
  let pollError = '';
  let lastGroupOptionsKey = null;

  const stopLocalPoll = () => {
    if (localTimer) {
      clearInterval(localTimer);
      if (refreshTimer === localTimer) refreshTimer = null;
      localTimer = null;
    }
  };

  const rolesModeBtn = h('button', {
    type: 'button',
    class: 'map-seg-btn',
    text: 'Network roles',
    onclick: () => setViewMode('roles'),
  });
  const accessModeBtn = h('button', {
    type: 'button',
    class: 'map-seg-btn',
    text: 'Access graph',
    onclick: () => setViewMode('access'),
  });
  const modeSwitcher = h('div', {
    class: 'map-segmented',
    role: 'group',
    'aria-label': 'Map view mode',
  }, rolesModeBtn, accessModeBtn);

  function isMapBusy() {
    if (document.querySelector('dialog[open]')) return true;
    const ae = document.activeElement;
    if (ae && (stageHost.contains(ae) || paneHost.contains(ae) || headBar.contains(ae))) return true;
    return false;
  }

  const pollBanner = h('div');
  const searchId = nextUid('map-search');
  const searchInput = h('input', {
    id: searchId,
    class: 'input',
    type: 'search',
    placeholder: 'Filter nodes…',
    value: searchQuery,
  });
  pageSearchInput = searchInput;

  const groupSelect = h('select', { class: 'select select-inline', 'aria-label': 'Filter by group' });
  const resetFilters = () => {
    searchQuery = '';
    searchInput.value = '';
    groupFilter = 'all';
    groupSelect.value = 'all';
    reconcileSelection({ pickFallback: true });
    syncUrl();
    renderBody();
  };
  const resetBtn = btn('Reset', resetFilters, 'btn btn-sm btn-ghost');
  resetBtn.hidden = true;

  const controlsWrap = h('div', { class: 'map-controls' },
    h('div', { class: 'search-wrap' },
      h('label', { for: searchId, class: 'sr-only', text: 'Search nodes on map' }),
      icon('search'),
      searchInput,
      h('span', { class: 'kbd search-kbd', 'aria-hidden': 'true', text: '/' })),
    groupSelect,
    resetBtn);

  const headBar = h('header', { class: 'map-head' },
    h('div', { class: 'map-head-left' },
      h('h1', { class: 'page-h1', text: 'Mesh map' }),
      modeSwitcher),
    controlsWrap);

  const emptyHost = h('div', { class: 'map-empty', hidden: true });
  const stageHost = h('section', { class: 'map-stage', 'aria-label': 'Mesh topology canvas' });
  const paneHost = h('aside', { class: 'map-pane', 'aria-label': 'Selected node summary' });
  const layoutEl = h('div', { class: 'map-layout' }, stageHost, paneHost);

  el.replaceChildren(h('div', { class: 'map-workspace' }, pollBanner, headBar, emptyHost, layoutEl));

  function syncUrl() {
    const p = new URLSearchParams();
    if (viewMode !== 'roles') p.set('view', viewMode);
    if (selectedId) p.set('id', String(selectedId));
    if (viewMode === 'access' && selectedRuleId) p.set('rule', String(selectedRuleId));
    if (groupFilter !== 'all') p.set('group', groupFilter);
    if (searchQuery.trim()) p.set('q', searchQuery.trim());
    replaceHashQuery('/map', p);
  }

  function reconcileSelection({ pickFallback = false } = {}) {
    const visible = visibleDevices();
    const isFiltered = !!(searchQuery.trim() || groupFilter !== 'all');
    const displayedRules = viewMode === 'access' ? filterDisplayedAcls(acls, visible, isFiltered) : [];

    if (selectedRuleId !== null && !displayedRules.some((r) => r.id === selectedRuleId)) {
      selectedRuleId = null;
      userClearedSelection = false;
    }
    if (selectedId !== null && !visible.some((d) => d.id === selectedId)) {
      selectedId = null;
      userClearedSelection = false;
    }
    if (pickFallback && !selectedId && !selectedRuleId && !userClearedSelection) {
      if (visible.length > 0) {
        const attentionFirst = visible.find(deviceNeedsAttention);
        selectedId = (attentionFirst || visible[0]).id;
      } else {
        selectedId = null;
      }
    }
  }

  function setViewMode(nextMode) {
    if (nextMode !== 'roles' && nextMode !== 'access') return;
    if (nextMode === viewMode) return;
    viewMode = nextMode;
    reconcileSelection({ pickFallback: true });
    syncUrl();
    renderBody();
  }

  function isIsolatedDevice(d, groupsById) {
    return !d.enabled || d.kind !== 'agent' || !(d.group_ids || []).some((id) => groupsById.has(id));
  }

  function visibleDevices() {
    const q = searchQuery.trim().toLowerCase();
    const groupsById = new Map(groups.map((g) => [g.id, g]));
    return devices.filter((d) => {
      if (groupFilter === 'isolated') {
        if (!isIsolatedDevice(d, groupsById)) return false;
      } else if (groupFilter !== 'all') {
        const gid = Number(groupFilter);
        if (!(d.group_ids || []).includes(gid)) return false;
      }
      if (q) {
        const gNames = (d.group_ids || []).map((id) => (groupsById.get(id) || {}).name || '').join(' ');
        const routeText = (d.routes || []).map((r) => r.cidr + ' ' + (r.label || '')).join(' ');
        const hay = [d.name, d.address, d.dns_fqdn || '', d.hostname || '', d.os || '', d.owner || '', gNames, routeText].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function selectNode(id, opts = {}) {
    const restoreFocus = stageHost.contains(document.activeElement);
    selectedRuleId = null;
    if (id === null) {
      selectedId = null;
      userClearedSelection = true;
    } else {
      selectedId = id;
      userClearedSelection = false;
      if (opts.ensureVisible) {
        const visible = visibleDevices();
        if (!visible.some((d) => d.id === id)) {
          searchQuery = '';
          searchInput.value = '';
          groupFilter = 'all';
          groupSelect.value = 'all';
        }
      }
    }
    syncUrl();
    renderBody();
    const targetEl = id !== null
      ? stageHost.querySelector('[data-device-id="' + id + '"]')
      : stageHost.querySelector('.svg-hub');
    if (opts.pan && targetEl && targetEl.scrollIntoView) {
      targetEl.scrollIntoView({ behavior: 'smooth', block: 'nearest', inline: 'nearest' });
    }
    if (restoreFocus && targetEl && targetEl.focus) {
      targetEl.focus({ preventScroll: true });
    }
  }

  function selectRule(ruleId) {
    const restoreFocus = stageHost.contains(document.activeElement);
    selectedId = null;
    if (ruleId === null) {
      selectedRuleId = null;
      userClearedSelection = true;
    } else {
      selectedRuleId = ruleId;
      userClearedSelection = false;
    }
    syncUrl();
    renderBody();
    const targetEl = ruleId !== null
      ? stageHost.querySelector('[data-rule-id="' + ruleId + '"]')
      : null;
    if (restoreFocus && targetEl && targetEl.focus) {
      targetEl.focus({ preventScroll: true });
    }
  }

  searchInput.addEventListener('input', () => {
    searchQuery = searchInput.value;
    reconcileSelection({ pickFallback: true });
    syncUrl();
    renderBody();
  });

  groupSelect.addEventListener('change', () => {
    groupFilter = groupSelect.value;
    reconcileSelection({ pickFallback: true });
    syncUrl();
    renderBody();
  });

  function renderPollBanner() {
    if (!pollError) { pollBanner.replaceChildren(); return; }
    pollBanner.replaceChildren(h('div', { class: 'global-banner warn' },
      h('span', { text: 'Live refresh failed: ' + pollError }),
      btn('Retry', () => load(false), 'btn btn-sm')));
  }

  function renderControls() {
    rolesModeBtn.classList.toggle('is-active', viewMode === 'roles');
    rolesModeBtn.setAttribute('aria-pressed', viewMode === 'roles' ? 'true' : 'false');
    accessModeBtn.classList.toggle('is-active', viewMode === 'access');
    accessModeBtn.setAttribute('aria-pressed', viewMode === 'access' ? 'true' : 'false');

    const groupsById = new Map(groups.map((g) => [g.id, g]));
    const nameCounts = new Map();
    groups.forEach((g) => nameCounts.set(g.name, (nameCounts.get(g.name) || 0) + 1));
    const hasIsolated = devices.some((d) => isIsolatedDevice(d, groupsById));

    const opts = [['all', 'All groups']];
    for (const g of groups) {
      const label = (nameCounts.get(g.name) > 1 && g.owner) ? g.name + ' (' + g.owner + ')' : g.name;
      opts.push([String(g.id), label]);
    }
    if (hasIsolated) opts.push(['isolated', 'Isolated']);

    if (!opts.some(([v]) => v === groupFilter)) groupFilter = 'all';
    const optsKey = JSON.stringify(opts);
    if (optsKey !== lastGroupOptionsKey) {
      lastGroupOptionsKey = optsKey;
      groupSelect.replaceChildren(...opts.map(([v, t]) => h('option', { value: v, text: t, selected: v === groupFilter })));
    }
    if (groupSelect.value !== groupFilter) groupSelect.value = groupFilter;
    groupSelect.hidden = groups.length === 0;
    resetBtn.hidden = !(searchQuery.trim() || groupFilter !== 'all');
  }

  function renderAclRulePane(rule, usersById) {
    const srcLabel = aclSubjectLabel(rule.src, devices, groups, users);
    const dstLabel = aclSubjectLabel(rule.dst, devices, groups, users);
    const shortTitle = (rule.description && rule.description.trim())
      ? rule.description.trim()
      : aclSubjectShortLabel(rule.src, devices, groups, users) + ' ↔ ' + aclSubjectShortLabel(rule.dst, devices, groups, users);

    const srcMatches = devices.filter((d) => matchesAclSubject(d, rule.src));
    const dstMatches = devices.filter((d) => matchesAclSubject(d, rule.dst));

    const renderMatchList = (title, list) => h('div', { class: 'map-pane-section' },
      h('span', { class: 'field-label', text: title + ' (' + list.length + ')' }),
      list.length
        ? h('div', { class: 'map-peer-list' }, ...list.map((d) => {
          const active = isDeviceMeshActive(d, usersById);
          const dotCls = !active ? 'dot-disabled' : (d.online ? 'dot-online' : 'dot-offline');
          return h('button', {
            type: 'button',
            class: 'map-peer-row',
            onclick: () => selectNode(d.id, { ensureVisible: true, pan: true }),
          },
            h('span', { class: 'map-peer-main' },
              h('span', { class: 'dot ' + dotCls, 'aria-hidden': 'true' }),
              h('span', { class: 'truncate', text: d.name })),
            h('span', { class: 'mono map-peer-ip', text: active ? d.address : (!d.enabled ? 'Disabled' : d.kind !== 'agent' ? 'Legacy' : 'Owner blocked') }));
        }))
        : h('div', { class: 'field-hint', text: 'No matching devices.' }));

    const head = h('div', { class: 'map-pane-head' },
      h('div', { class: 'map-pane-status' },
        h('span', { class: 'muted', text: 'Symmetric ACL rule' })),
      h('h2', { class: 'map-pane-title', text: shortTitle }));

    const meta = h('div', { class: 'map-pane-meta' },
      h('div', { class: 'map-pane-row' },
        h('span', { class: 'muted', text: 'Between' }),
        h('span', { class: 'truncate', text: srcLabel, title: srcLabel })),
      h('div', { class: 'map-pane-row' },
        h('span', { class: 'muted', text: 'And' }),
        h('span', { class: 'truncate', text: dstLabel, title: dstLabel })));

    const foot = h('div', { class: 'map-pane-foot' },
      btn('Manage in Groups & Access', () => go('/access'), 'btn btn-primary'));

    paneHost.replaceChildren(
      head,
      meta,
      renderMatchList('Side A: ' + aclSubjectShortLabel(rule.src, devices, groups, users), srcMatches),
      rule.dst !== rule.src
        ? renderMatchList('Side B: ' + aclSubjectShortLabel(rule.dst, devices, groups, users), dstMatches)
        : null,
      foot);
  }

  function renderPane(selected, peers, groupsById) {
    if (!selected) {
      const promptText = viewMode === 'access'
        ? 'Select a node or ACL rule on the map to inspect reachability.'
        : 'Select a node on the map to view its details and reachable peers.';
      paneHost.replaceChildren(h('div', { class: 'empty-state' },
        h('span', { text: promptText })));
      return;
    }

    const statusDot = !selected.enabled ? 'dot-disabled' : (selected.online ? 'dot-online' : 'dot-offline');
    const statusWord = !selected.enabled ? 'Disabled' : (selected.online ? 'Online' : 'Offline');

    const head = h('div', { class: 'map-pane-head' },
      h('div', { class: 'map-pane-status' },
        h('span', { class: 'dot ' + statusDot, 'aria-hidden': 'true' }),
        h('span', { class: 'muted', text: statusWord }),
        selected.agent_outdated ? tag('tag-warn', 'Outdated') : null),
      h('h2', { class: 'map-pane-title', text: selected.name }),
      h('div', { class: 'map-pane-chips' },
        copyChip(selected.address, 'IP address'),
        selected.dns_fqdn ? copyChip(selected.dns_fqdn, 'DNS name') : null));

    const callouts = [];
    if (hasPendingExitApproval(selected)) {
      callouts.push(h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Exit node awaiting approval' })),
        btn('Approve exit node', async (ev) => {
          const b = ev.currentTarget;
          b.disabled = true;
          const r = await attempt(() => api('PATCH', '/devices/' + selected.id, { exit_node_approved: true }));
          if (r) {
            toast('Approved exit node on ' + selected.name, async () => {
              if (await attempt(() => api('PATCH', '/devices/' + selected.id, { exit_node_approved: false }))) await load(false);
            });
            await load(false);
          } else {
            b.disabled = false;
          }
        }, 'btn btn-sm')));
    }
    if (hasPendingExitLocal(selected)) {
      callouts.push(h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Exit node requires local opt-in' }),
          h('span', { class: 'callout-sub' }, 'Run ', h('code', { text: 'warren exit advertise on' }), ' on this device.')),
        btn('Copy command', () => copyText('warren exit advertise on', 'command'), 'btn btn-sm')));
    }
    if (!isGatewayEligible(selected) && selected.exit_node_approved) {
      callouts.push(h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Exit node unsupported on this OS' }),
          h('span', { class: 'callout-sub', text: 'Only Linux and OpenWrt devices can act as exit nodes.' })),
        btn('Clear approval', async (ev) => {
          const b = ev.currentTarget;
          b.disabled = true;
          const r = await attempt(() => api('PATCH', '/devices/' + selected.id, { exit_node_approved: false }));
          if (r) {
            toast('Cleared exit node approval');
            await load(false);
          } else {
            b.disabled = false;
          }
        }, 'btn btn-sm')));
    }
    if (hasPendingGatewayOptIn(selected)) {
      callouts.push(h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Routes pending gateway opt-in' }),
          h('span', { class: 'callout-sub' }, 'Run ', h('code', { text: 'warren routes --gateway on' }), ' on this device.')),
        btn('Copy command', () => copyText('warren routes --gateway on', 'command'), 'btn btn-sm')));
    }
    if (selected.agent_outdated) {
      const versionLabel = selected.agent_latest_version
        ? 'Agent v' + selected.agent_latest_version + ' available'
        : 'Agent update available';
      let subEl = null;
      let actionEl = null;
      if (selected.update_target) {
        subEl = h('span', {
          class: 'callout-sub',
          text: !selected.enabled ? 'Update queued until enabled.' : selected.online ? 'Update requested.' : 'Update queued until online.',
        });
      } else if (selected.remote_updates && selected.enabled) {
        const updateBtnLabel = selected.agent_latest_version ? 'Update to v' + selected.agent_latest_version : 'Update agent';
        subEl = h('span', { class: 'callout-sub', text: 'Remote update is ready to install.' });
        actionEl = btn(updateBtnLabel, async (ev) => {
          const b = ev.currentTarget;
          b.disabled = true;
          b.textContent = 'Requesting…';
          const r = await attempt(() => api('POST', '/devices/' + selected.id + '/update'));
          if (r) { toast('Update requested for ' + selected.name); await load(false); }
          else { b.disabled = false; b.textContent = updateBtnLabel; }
        }, 'btn btn-sm');
      } else if (selected.remote_updates && !selected.enabled) {
        subEl = h('span', { class: 'callout-sub', text: 'Enable this device to update remotely.' });
      } else {
        const isAndroid = (selected.os || '').toLowerCase().startsWith('android-');
        subEl = isAndroid
          ? h('span', { class: 'callout-sub', text: 'Update the Warren app on this Android device.' })
          : selected.remote_updates === null
            ? h('span', { class: 'callout-sub', text: 'Remote updates are unavailable on this version. Re-run the installer on the device.' })
            : h('span', { class: 'callout-sub' }, 'Updates are managed locally. Run ', h('code', { text: 'warren update' }), ' on this device.');
        if (!isAndroid && selected.remote_updates === false) {
          actionEl = btn('Copy command', () => copyText('warren update', 'command'), 'btn btn-sm');
        }
      }
      callouts.push(h('div', { class: selected.update_target ? 'callout callout-muted' : 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: versionLabel }),
          subEl),
        actionEl));
    }

    const devGroups = (selected.group_ids || []).map((id) => groupsById.get(id)).filter(Boolean);
    const metaSection = h('div', { class: 'map-pane-meta' },
      h('div', { class: 'map-pane-row' },
        h('span', { class: 'muted', text: 'OS' }),
        h('span', { class: 'truncate', text: selected.os || '—', title: selected.os || '' })),
      h('div', { class: 'field' },
        h('span', { class: 'field-label', text: 'Groups' }),
        devGroups.length
          ? h('div', { class: 'tags-row' }, ...devGroups.map((g) => tag('', g.name)))
          : h('span', { class: 'field-hint', text: 'Isolated' })));

    let roleSection = null;
    if (isRoleGatewayOrExit(selected)) {
      const dests = gatewayDestinationsForDevice(selected, dnsRules);
      const roleRows = [];
      for (const dest of dests) {
        if (dest.kind === 'route') {
          roleRows.push(h('div', { class: 'map-dest-row' },
            h('div', { class: 'map-dest-row-top' },
              h('span', { class: 'mono', text: dest.cidr }),
              dest.state === 'active'
                ? h('span', { class: 'muted', text: 'Active' })
                : tag(dest.state === 'pending' ? 'tag-warn' : '', dest.statusText)),
            dest.label ? h('div', { class: 'muted map-dest-sub', text: dest.label }) : null,
            dest.domains.length
              ? h('div', { class: 'tags-row' }, ...dest.domains.map((dom) => tag('mono', dom)))
              : null));
        } else if (dest.kind === 'exit') {
          roleRows.push(h('div', { class: 'map-dest-row' },
            h('div', { class: 'map-dest-row-top' },
              h('span', { text: 'Internet exit' }),
              dest.active ? tag('tag-ok', 'Active') : tag('tag-warn', dest.reason))));
        }
      }
      if (roleRows.length > 0) {
        roleSection = h('div', { class: 'map-pane-section' },
          h('span', { class: 'field-label', text: 'Advertised destinations' }),
          h('div', { class: 'map-dest-list' }, ...roleRows));
      }
    }

    const peerDevices = devices.filter((x) => peers.has(x.id));
    const peerLabel = 'Reachable peers (' + peerDevices.length + ')' + (!can('settings.manage') ? ' (shared groups)' : '');
    const peersSection = h('div', { class: 'map-pane-section' },
      h('span', { class: 'field-label', text: peerLabel }),
      peerDevices.length
        ? h('div', { class: 'map-peer-list' }, ...peerDevices.map((p) =>
          h('button', {
            type: 'button',
            class: 'map-peer-row',
            onclick: () => selectNode(p.id, { ensureVisible: true, pan: true }),
          },
            h('span', { class: 'map-peer-main' },
              h('span', { class: 'dot ' + (p.online ? 'dot-online' : 'dot-offline'), 'aria-hidden': 'true' }),
              h('span', { class: 'truncate', text: p.name })),
            h('span', { class: 'mono map-peer-ip', text: p.address }))))
        : h('div', { class: 'field-hint', text: selected.enabled ? 'No reachable peers.' : 'Device is disabled.' }));

    const foot = h('div', { class: 'map-pane-foot' },
      btn('Inspect in Devices', () => go('/devices?id=' + selected.id), 'btn btn-primary'));

    paneHost.replaceChildren(
      head,
      callouts.length ? h('div', { class: 'callout-stack' }, ...callouts) : null,
      metaSection,
      roleSection,
      peersSection,
      foot);
  }

  function renderBody() {
    renderControls();
    if (!devices.length) {
      controlsWrap.hidden = true;
      modeSwitcher.hidden = true;
      layoutEl.hidden = true;
      emptyHost.hidden = false;
      emptyHost.replaceChildren(h('div', { class: 'empty-state map-empty-inner' },
        h('span', { text: 'No devices enrolled yet.' }),
        btn('Add device', () => addDeviceDialog(() => load(false)), 'btn btn-primary')));
      return;
    }

    controlsWrap.hidden = false;
    modeSwitcher.hidden = false;
    layoutEl.hidden = false;
    emptyHost.hidden = true;

    const groupsById = new Map(groups.map((g) => [g.id, g]));
    const usersById = new Map(users.map((u) => [u.id, u]));
    const visible = visibleDevices();
    const isFiltered = !!(searchQuery.trim() || groupFilter !== 'all');
    const displayedRules = viewMode === 'access' ? filterDisplayedAcls(acls, visible, isFiltered) : [];
    const selected = selectedId !== null ? (devices.find((d) => d.id === selectedId) || null) : null;
    const selectedRule = (viewMode === 'access' && selectedRuleId !== null)
      ? (displayedRules.find((r) => r.id === selectedRuleId) || null)
      : null;
    const peers = selected ? allowedPeerIds(selected, devices, groupsById, acls, usersById) : new Set();

    let stageNotice = null;
    let legendItems = [];
    if (viewMode === 'roles') {
      legendItems = [
        h('span', { class: 'map-legend-item' }, h('span', { class: 'dot dot-online', 'aria-hidden': 'true' }), 'Online'),
        h('span', { class: 'map-legend-item' }, h('span', { class: 'dot dot-offline', 'aria-hidden': 'true' }), 'Offline'),
        h('span', { class: 'map-legend-item' }, h('span', { class: 'map-legend-swatch', 'aria-hidden': 'true' }), 'Action needed'),
        h('span', { class: 'map-legend-item' }, h('span', { class: 'map-legend-line is-solid', 'aria-hidden': 'true' }), 'Active route'),
        h('span', { class: 'map-legend-item' }, h('span', { class: 'map-legend-line is-dashed', 'aria-hidden': 'true' }), 'Pending / inactive'),
      ];
    } else {
      if (!can('settings.manage')) {
        stageNotice = h('span', { class: 'map-stage-notice', text: 'Showing same-owner group access. Admin ACL rules require settings permission.' });
      } else if (acls.length === 0) {
        stageNotice = h('span', { class: 'map-stage-notice', text: 'No admin ACL rules configured.' });
      }
      legendItems = [
        h('span', { class: 'map-legend-item' }, h('span', { class: 'map-legend-swatch is-peer', 'aria-hidden': 'true' }), 'Same-group peer'),
        h('span', { class: 'map-legend-item' }, h('span', { class: 'map-legend-line is-acl', 'aria-hidden': 'true' }), 'ACL bridge'),
        h('span', { class: 'map-legend-item' }, h('span', { class: 'map-legend-swatch is-dim', 'aria-hidden': 'true' }), 'Unreachable'),
      ];
    }

    const legendBar = h('div', { class: 'map-stage-bar' },
      stageNotice,
      h('div', { class: 'map-legend' }, ...legendItems));

    if (!visible.length) {
      stageHost.replaceChildren(
        legendBar,
        h('div', { class: 'empty-state map-empty-inner' },
          h('span', { text: 'No nodes match this filter.' }),
          btn('Reset', resetFilters, 'btn btn-sm')));
    } else {
      const forcedGroupId = groupFilter === 'all' ? null : (groupFilter === 'isolated' ? 'isolated' : Number(groupFilter));
      const canvasSvg = viewMode === 'roles'
        ? buildRolesMapSvg(visible, groups, dnsRules, selectedId, peers, (id) => selectNode(id), forcedGroupId)
        : buildAccessGraphSvg({
          visibleDevices: visible,
          allDevices: devices,
          groups,
          acls,
          users,
          selectedId,
          selectedRuleId: selectedRule ? selectedRule.id : null,
          onSelectDevice: (id) => selectNode(id),
          onSelectRule: (ruleId) => selectRule(ruleId),
          forcedGroupId,
          isFiltered,
        });
      stageHost.replaceChildren(
        legendBar,
        h('div', { class: 'map-svg-wrap' }, canvasSvg));
    }

    if (selectedRule) {
      paneHost.setAttribute('aria-label', 'Selected ACL rule summary');
      renderAclRulePane(selectedRule, usersById);
    } else {
      paneHost.setAttribute('aria-label', 'Selected node summary');
      renderPane(selected, peers, groupsById);
    }
  }

  async function load(isBackground) {
    if (!el.isConnected) {
      stopLocalPoll();
      return;
    }
    if (isBackground && isMapBusy()) return;

    const seq = ++loadSeq;
    try {
      const reqs = [
        api('GET', '/devices'),
        api('GET', '/groups'),
        can('settings.manage') ? api('GET', '/acl').catch(() => []) : Promise.resolve([]),
        can('users.manage') ? api('GET', '/users').catch(() => []) : Promise.resolve([]),
        can('settings.manage') ? api('GET', '/dns/rules').catch(() => []) : Promise.resolve([]),
      ];
      const [nextDevices, nextGroups, nextAcls, nextUsers, nextDnsRules] = await Promise.all(reqs);
      if (seq !== loadSeq || !el.isConnected) {
        if (!el.isConnected) stopLocalPoll();
        return;
      }
      if (isBackground && isMapBusy()) return;
      devices = nextDevices || [];
      groups = nextGroups || [];
      acls = nextAcls || [];
      users = nextUsers || [];
      dnsRules = nextDnsRules || [];
      cachedDevices = devices;
      cachedGroups = groups;
      pollError = '';
      updateNavBadges(devices);

      renderControls();
      reconcileSelection({ pickFallback: true });
      syncUrl();
      renderPollBanner();
      renderBody();
    } catch (e) {
      if (!el.isConnected) {
        stopLocalPoll();
        return;
      }
      if (e.status === 401 && e.code === 'unauthorized') {
        stopLocalPoll();
        me = null;
        go('/login');
        return;
      }
      if (e.status === 403 && e.code === '2fa_required') {
        stopLocalPoll();
        await handle2faRequired();
        return;
      }
      if (seq !== loadSeq) return;
      pollError = (e && e.message) || 'Connection error';
      if (!isBackground) toast(pollError);
      renderPollBanner();
    }
  }

  await load(false);
  if (!el.isConnected) return;
  localTimer = setInterval(() => load(true), 10000);
  refreshTimer = localTimer;
}

// ---------- #/devices (Split Master-Detail Workbench) ----------

async function devicesPage(el, params) {
  let devices = [];
  let groups = [];
  let acls = [];
  let users = [];
  let selectedId = params.get('id') ? Number(params.get('id')) : null;
  let searchQuery = params.get('q') || '';
  let filter = ['all', 'online', 'attention', 'gateways', 'outdated'].includes(params.get('filter')) ? params.get('filter') : 'all';
  let mobilePane = selectedId ? 'detail' : 'list';

  let editingNameFor = null;
  let showAddRouteFor = null;
  let editingRouteId = null;
  let activeDnsInput = null;
  let activeDnsDeviceId = null;
  let loadSeq = 0;
  let localTimer = null;
  let pollError = '';

  const stopLocalPoll = () => {
    if (localTimer) {
      clearInterval(localTimer);
      if (refreshTimer === localTimer) refreshTimer = null;
      localTimer = null;
    }
  };

  function hasUnsavedDnsEdit() {
    if (!activeDnsInput || !activeDnsInput.isConnected || activeDnsDeviceId !== selectedId) return false;
    const dev = devices.find((x) => x.id === selectedId);
    if (!dev) return false;
    return activeDnsInput.value.trim() !== (dev.dns_name || '');
  }

  function isInspectorBusy() {
    if (document.querySelector('dialog[open]')) return true;
    if (editingNameFor !== null || showAddRouteFor !== null || editingRouteId !== null) return true;
    if (hasUnsavedDnsEdit()) return true;
    const ae = document.activeElement;
    if (ae && detailHost.contains(ae) && (ae.tagName === 'INPUT' || ae.tagName === 'TEXTAREA' || ae.tagName === 'SELECT')) return true;
    return false;
  }

  const pollBanner = h('div');
  const listHost = h('div', { class: 'device-list', role: 'listbox', 'aria-label': 'Devices' });
  const filterHost = h('div', { class: 'filter-bar', role: 'group', 'aria-label': 'Filter devices' });
  const detailHost = h('section', { class: 'detail', 'aria-label': 'Device inspector' });

  const searchId = nextUid('dev-search');
  const searchInput = h('input', {
    id: searchId,
    class: 'input',
    type: 'search',
    placeholder: 'Filter devices, IPs, OS…',
    value: searchQuery,
  });
  pageSearchInput = searchInput;

  const master = h('aside', { class: 'master' },
    h('div', { class: 'master-head' },
      h('div', { class: 'master-title-row' },
        h('h1', { class: 'page-h1', text: 'Devices' }),
        btn('Add device', () => addDeviceDialog(() => load(false)), 'btn btn-sm btn-primary')),
      h('div', { class: 'search-wrap' },
        h('label', { for: searchId, class: 'sr-only', text: 'Search devices' }),
        icon('search'),
        searchInput,
        h('span', { class: 'kbd search-kbd', 'aria-hidden': 'true', text: '/' })),
      filterHost),
    listHost);

  const split = h('div', { class: 'split', 'data-mobile': mobilePane }, master, detailHost);
  el.replaceChildren(h('div', { class: 'devices-workspace' }, pollBanner, split));

  function syncUrl() {
    const p = new URLSearchParams();
    if (selectedId) p.set('id', String(selectedId));
    if (searchQuery.trim()) p.set('q', searchQuery.trim());
    if (filter !== 'all') p.set('filter', filter);
    replaceHashQuery('/devices', p);
  }

  function filteredDevices() {
    const q = searchQuery.trim().toLowerCase();
    const groupById = new Map(groups.map((g) => [g.id, g]));
    return devices.filter((d) => {
      if (filter === 'online' && !(d.enabled && d.online)) return false;
      if (filter === 'attention' && !deviceNeedsAttention(d)) return false;
      if (filter === 'gateways' && !(d.gateway_enabled || d.exit_node_enabled || d.exit_node_approved || (d.routes && d.routes.length > 0))) return false;
      if (filter === 'outdated' && !d.agent_outdated) return false;
      if (q) {
        const gNames = (d.group_ids || []).map((id) => (groupById.get(id) || {}).name || '').join(' ');
        const hay = [d.name, d.address, d.dns_fqdn || '', d.hostname || '', d.os || '', d.owner || '', gNames].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }

  function selectDevice(id, enterMobileDetail = true) {
    selectedId = id;
    if (id && enterMobileDetail) mobilePane = 'detail';
    else if (!id) mobilePane = 'list';
    editingNameFor = null;
    showAddRouteFor = null;
    editingRouteId = null;
    split.setAttribute('data-mobile', mobilePane);
    syncUrl();
    renderAll();
  }

  searchInput.addEventListener('input', () => {
    searchQuery = searchInput.value;
    syncUrl();
    renderFilters();
    renderList();
  });

  pageKeyHandler = (ev) => {
    if (ev.key !== 'ArrowDown' && ev.key !== 'ArrowUp') return;
    const list = filteredDevices();
    if (!list.length) return;
    ev.preventDefault();
    const cur = list.findIndex((d) => d.id === selectedId);
    const next = ev.key === 'ArrowDown'
      ? (cur < 0 ? 0 : (cur + 1) % list.length)
      : (cur < 0 ? list.length - 1 : (cur - 1 + list.length) % list.length);
    selectDevice(list[next].id, false);
    const activeEl = listHost.querySelector('.device-row.selected');
    if (activeEl) activeEl.scrollIntoView({ block: 'nearest' });
  };

  function renderPollBanner() {
    if (!pollError) { pollBanner.replaceChildren(); return; }
    pollBanner.replaceChildren(h('div', { class: 'global-banner warn' },
      h('span', { text: 'Live refresh failed: ' + pollError }),
      btn('Retry', () => load(false), 'btn btn-sm')));
  }

  function renderFilters() {
    const attentionCount = devices.filter(deviceNeedsAttention).length;
    const pills = [
      ['all', 'All', 0],
      ['online', 'Online', 0],
      ['attention', 'Attention', attentionCount],
      ['gateways', 'Gateways', 0],
      ['outdated', 'Outdated', 0],
    ];
    filterHost.replaceChildren(...pills.map(([id, label, count]) => h('button', {
      type: 'button',
      class: 'pill' + (filter === id ? ' active' : ''),
      'aria-pressed': filter === id ? 'true' : 'false',
      onclick: () => { filter = id; syncUrl(); renderFilters(); renderList(); },
    }, h('span', { text: label }), count > 0 ? h('span', { class: 'pill-count', text: count }) : null)));
  }

  function renderList() {
    const visible = filteredDevices();
    if (!devices.length) {
      listHost.replaceChildren(h('div', { class: 'empty-state' },
        h('span', { text: 'No devices enrolled yet.' }),
        btn('Add device', () => addDeviceDialog(() => load(false)), 'btn btn-sm')));
      return;
    }
    if (!visible.length) {
      listHost.replaceChildren(h('div', { class: 'empty-state' },
        h('span', { text: 'No devices match this filter.' }),
        btn('Reset filters', () => {
          searchQuery = '';
          searchInput.value = '';
          filter = 'all';
          syncUrl();
          renderFilters();
          renderList();
        }, 'btn btn-sm')));
      return;
    }

    listHost.replaceChildren(...visible.map((d) => {
      const isSel = d.id === selectedId;
      const dotCls = !d.enabled ? 'dot-disabled' : (hasPendingExitApproval(d) || hasPendingGatewayOptIn(d) ? 'dot-warn' : (d.online ? 'dot-online' : 'dot-offline'));
      let cueText = '';
      let cueWarn = false;
      if (!d.enabled) cueText = 'Disabled';
      else if (hasPendingExitApproval(d)) { cueText = 'Approval'; cueWarn = true; }
      else if (hasPendingGatewayOptIn(d)) { cueText = 'Opt-in'; cueWarn = true; }
      else if (d.agent_outdated) { cueText = 'Outdated'; cueWarn = true; }
      else if (!d.online) cueText = 'Offline';

      return h('button', {
        type: 'button',
        role: 'option',
        'aria-selected': isSel ? 'true' : 'false',
        class: ['device-row', isSel ? 'selected' : '', !d.enabled ? 'is-disabled' : ''].filter(Boolean).join(' '),
        onclick: () => selectDevice(d.id, true),
      },
        h('div', { class: 'device-row-left' },
          h('span', { class: 'dot ' + dotCls, 'aria-hidden': 'true' }),
          h('div', { class: 'device-row-text' },
            h('span', { class: 'device-name', text: d.name }),
            h('span', { class: 'device-sub' }, h('span', { class: 'mono', text: d.address })))),
        h('div', { class: 'device-row-right' },
          cueText ? h('span', { class: 'row-cue' + (cueWarn ? ' row-cue-warn' : ''), text: cueText }) : null));
    }));
  }

  function renderInspector() {
    const d = devices.find((x) => x.id === selectedId) || null;
    if (!d) {
      activeDnsInput = null;
      activeDnsDeviceId = null;
      detailHost.replaceChildren(h('div', { class: 'empty-state' },
        h('span', { text: devices.length ? 'Select a device from the list to inspect it.' : 'Add your first device to build your Warren network.' }),
        !devices.length ? btn('Add device', () => addDeviceDialog(() => load(false)), 'btn') : null));
      return;
    }

    const isAgent = d.kind === 'agent';
    const eligible = isGatewayEligible(d);
    const routes = d.routes || [];
    const groupsById = new Map(groups.map((g) => [g.id, g]));
    const usersById = new Map(users.map((u) => [u.id, u]));

    // Back button (mobile)
    const backBtn = h('button', {
      type: 'button',
      class: 'mobile-back',
      onclick: () => { mobilePane = 'list'; split.setAttribute('data-mobile', 'list'); },
    }, icon('chevronLeft'), h('span', { text: 'Devices' }));

    // Title block (with optional inline rename)
    let titleBlock;
    if (editingNameFor === d.id) {
      const nameInput = h('input', { class: 'input', value: d.name, maxlength: 64, required: true, 'aria-label': 'Device name' });
      const saveBtn = h('button', { type: 'submit', class: 'btn btn-sm', text: 'Save' });
      const renameForm = h('form', { class: 'inline-rename' },
        nameInput,
        saveBtn,
        btn('Cancel', () => { editingNameFor = null; renderInspector(); }, 'btn btn-sm btn-ghost'));
      renameForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        const nextName = nameInput.value.trim();
        if (!nextName) return;
        saveBtn.disabled = true;
        const r = await attempt(() => api('PATCH', '/devices/' + d.id, { name: nextName }));
        saveBtn.disabled = false;
        if (r) { editingNameFor = null; toast('Renamed to ' + nextName); await load(false); }
      });
      titleBlock = h('div', { class: 'detail-title-block' }, renameForm);
      queueMicrotask(() => nameInput.focus());
    } else {
      const statusDot = !d.enabled ? 'dot-disabled' : (d.online ? 'dot-online' : 'dot-offline');
      const statusWord = !d.enabled ? 'Disabled' : (d.online ? 'Online' : 'Offline');
      titleBlock = h('div', { class: 'detail-title-block' },
        h('div', { class: 'detail-title-line' },
          h('span', { class: 'dot ' + statusDot, 'aria-hidden': 'true' }),
          h('h2', { class: 'detail-title', text: d.name }),
          h('button', {
            type: 'button',
            class: 'icon-btn',
            'aria-label': 'Rename device',
            title: 'Rename device',
            onclick: () => { editingNameFor = d.id; renderInspector(); },
          }, icon('edit')),
          h('span', { class: 'muted', text: statusWord })),
        h('div', { class: 'detail-meta' },
          copyChip(d.address, 'IP address'),
          d.dns_fqdn ? copyChip(d.dns_fqdn, 'DNS name') : null));
    }

    // Header actions
    let updateAction = null;
    if (isAgent && d.update_target) {
      updateAction = tag('tag-muted', !d.enabled ? 'Update queued until enabled' : d.online ? 'Update requested' : 'Update queued until online');
    } else if (isAgent && d.agent_outdated && d.remote_updates && d.enabled) {
      updateAction = btn('Update to v' + d.agent_latest_version, async (ev) => {
        const b = ev.currentTarget;
        b.disabled = true;
        b.textContent = 'Requesting…';
        const r = await attempt(() => api('POST', '/devices/' + d.id + '/update'));
        if (r) { toast('Update requested for ' + d.name); await load(false); }
        else { b.disabled = false; b.textContent = 'Update to v' + d.agent_latest_version; }
      }, 'btn btn-sm');
    }

    const toggleEnableAction = isAgent
      ? btn(d.enabled ? 'Disable' : 'Enable', async () => {
        const prev = d.enabled;
        const r = await attempt(() => api('PATCH', '/devices/' + d.id, { enabled: !prev }));
        if (r) {
          toast((!prev ? 'Enabled ' : 'Disabled ') + d.name, async () => {
            if (await attempt(() => api('PATCH', '/devices/' + d.id, { enabled: prev }))) await load(false);
          });
          await load(false);
        }
      }, 'btn btn-sm')
      : null;

    const revokeAction = btn('Revoke', () => {
      confirmDialog(
        'Revoke ' + d.name + '?',
        'This disconnects ' + d.name + ' immediately and removes its key from the hub. This cannot be undone.',
        'Revoke device',
        async () => {
          await api('DELETE', '/devices/' + d.id);
          if (selectedId === d.id) { selectedId = null; mobilePane = 'list'; split.setAttribute('data-mobile', 'list'); }
          toast('Revoked ' + d.name);
          await load(false);
        });
    }, 'btn btn-sm btn-danger');

    const head = h('div', { class: 'detail-head' },
      titleBlock,
      h('div', { class: 'detail-actions' }, updateAction, toggleEnableAction, revokeAction));

    // Contextual callouts (ONLY when action needed)
    const callouts = [];
    if (!isAgent) {
      callouts.push(h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Legacy manual device' }),
          h('span', { class: 'callout-sub', text: 'Manual WireGuard configs are no longer supported. Re-enroll this device with the Warren agent or Android app.' }))));
    }
    if (hasPendingExitApproval(d)) {
      callouts.push(h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Exit node awaiting approval' }),
          h('span', { class: 'callout-sub', text: 'This device is advertising itself as an exit node. Approve it so authorized peers can route internet traffic through it.' })),
        btn('Approve exit node', async () => {
          if (await attempt(() => api('PATCH', '/devices/' + d.id, { exit_node_approved: true }))) {
            toast('Approved exit node on ' + d.name, async () => {
              if (await attempt(() => api('PATCH', '/devices/' + d.id, { exit_node_approved: false }))) await load(false);
            });
            await load(false);
          }
        }, 'btn btn-sm')));
    }
    if (hasPendingExitLocal(d)) {
      callouts.push(h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Exit node requires local opt-in' }),
          h('span', { class: 'callout-sub' }, 'Run ', h('code', { text: 'warren exit advertise on' }), ' on this device.')),
        btn('Copy command', () => copyText('warren exit advertise on', 'command'), 'btn btn-sm')));
    }
    if (!eligible && d.exit_node_approved) {
      callouts.push(h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Exit node unsupported on this OS' }),
          h('span', { class: 'callout-sub', text: 'Only Linux and OpenWrt devices can act as exit nodes.' })),
        btn('Clear approval', async () => {
          if (await attempt(() => api('PATCH', '/devices/' + d.id, { exit_node_approved: false }))) {
            toast('Cleared exit node approval');
            await load(false);
          }
        }, 'btn btn-sm')));
    }
    if (hasPendingGatewayOptIn(d)) {
      callouts.push(h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Subnet routes pending local gateway opt-in' }),
          h('span', { class: 'callout-sub' }, 'Run ', h('code', { text: 'warren routes --gateway on' }), ' on this device.')),
        btn('Copy command', () => copyText('warren routes --gateway on', 'command'), 'btn btn-sm')));
    }
    if (isAgent && d.agent_outdated && !d.remote_updates) {
      const isAndroid = (d.os || '').toLowerCase().startsWith('android-');
      const subEl = isAndroid
        ? h('span', { class: 'callout-sub', text: 'Update the Warren app on this Android device.' })
        : d.remote_updates === null
          ? h('span', { class: 'callout-sub', text: 'Remote updates are unavailable on this version. Re-run the installer on the device.' })
          : h('span', { class: 'callout-sub' }, 'Updates are managed locally. Run ', h('code', { text: 'warren update' }), ' on this device.');
      callouts.push(h('div', { class: 'callout callout-muted' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Agent v' + d.agent_latest_version + ' available' }),
          subEl),
        (!isAndroid && d.remote_updates === false)
          ? btn('Copy command', () => copyText('warren update', 'command'), 'btn btn-sm')
          : null));
    }

    // Telemetry KV grid
    const verText = !isAgent ? 'Manual config' : (d.agent_version ? 'v' + d.agent_version.replace(/^v/, '') : 'Unknown');
    const kvItems = [
      ['Endpoint', h('span', { class: 'mono truncate', text: d.endpoint || '—', title: d.endpoint || '' })],
      ['Hostname', h('span', { class: 'mono truncate', text: d.hostname || '—', title: d.hostname || '' })],
      ['OS', h('span', { text: d.os || '—' })],
      ['Agent', h('span', { class: 'tags-row' },
        h('span', { class: isAgent ? 'mono' : 'muted', text: verText }),
        d.update_channel === 'main' ? tag('', 'main') : null,
        d.agent_outdated ? tag('tag-warn', 'Outdated') : null)],
      ['Last handshake', h('span', { class: 'num', text: ago(d.last_handshake), title: fmtTime(d.last_handshake) })],
      ['Last seen', h('span', { class: 'num', text: ago(d.last_seen_at), title: fmtTime(d.last_seen_at) })],
      ['Traffic', h('span', { class: 'num', text: d.last_handshake ? '↓ ' + bytes(d.rx_bytes) + '  ↑ ' + bytes(d.tx_bytes) : '—' })],
      ['E2EE peers', h('span', { class: 'num', text: isAgent ? (d.e2ee_peer_count + (d.e2ee_peer_count === 1 ? ' peer' : ' peers')) : 'Not supported' })],
    ];
    if (can('devices.all')) kvItems.push(['Owner', h('span', { text: d.owner || '—' })]);

    const kvGrid = h('div', { class: 'kv-grid' },
      ...kvItems.map(([label, val]) => h('div', { class: 'kv-item' }, h('span', { class: 'kv-label', text: label }), h('span', { class: 'kv-val' }, val))),
      h('div', { class: 'kv-item full' },
        h('span', { class: 'kv-label', text: 'Public key' }),
        h('span', { class: 'kv-val' },
          h('span', { class: 'mono truncate', text: d.public_key, title: d.public_key }),
          btn('Copy', () => copyText(d.public_key, 'public key'), 'btn btn-sm btn-ghost'))));

    // Inline DNS name + Exit node approval
    const dnsId = nextUid('dns');
    const dnsInput = h('input', { id: dnsId, value: d.dns_name || '', maxlength: 63, placeholder: 'my-device' });
    activeDnsInput = dnsInput;
    activeDnsDeviceId = d.id;
    const dnsSaveBtn = h('button', { type: 'submit', class: 'btn btn-sm', text: 'Save', disabled: true });
    const dnsError = h('div', { class: 'field-error' });
    const domain = server && server.dns_domain ? server.dns_domain : '';
    const dnsPreview = h('div', { class: 'field-hint' });
    const syncDnsState = () => {
      const trimmed = dnsInput.value.trim();
      dnsSaveBtn.disabled = !trimmed || trimmed === (d.dns_name || '');
      if (domain) {
        dnsPreview.replaceChildren('Resolves as ', h('code', { text: (trimmed.toLowerCase() || 'device') + '.' + domain }));
      } else {
        dnsPreview.textContent = 'Internal DNS naming is disabled in Settings.';
      }
    };
    dnsInput.addEventListener('input', syncDnsState);
    syncDnsState();

    const dnsForm = h('form', { class: 'field' },
      h('label', { for: dnsId, text: 'DNS name' }),
      h('div', { class: 'dns-input-row' },
        h('div', { class: 'dns-combo' },
          dnsInput,
          domain ? h('span', { class: 'dns-suffix', text: '.' + domain }) : null),
        dnsSaveBtn),
      dnsPreview,
      dnsError);
    dnsForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      dnsError.textContent = '';
      const trimmed = dnsInput.value.trim();
      if (!trimmed) return;
      dnsSaveBtn.disabled = true;
      const r = await attempt(() => api('PATCH', '/devices/' + d.id, { dns_name: trimmed }), dnsError);
      if (r) { toast('DNS name updated'); await load(false); }
      else syncDnsState();
    });

    let exitControl = null;
    if (eligible || d.exit_node_approved) {
      const exitStatusHint = !eligible
        ? 'Only Linux and OpenWrt devices can act as exit nodes.'
        : d.exit_node_enabled && d.exit_node_approved
          ? 'Active: locally advertising and approved.'
          : d.exit_node_approved
            ? 'Approved; waiting for local "warren exit advertise on".'
            : d.exit_node_enabled
              ? 'Advertising locally; toggle to approve.'
              : 'Allow peers to route internet traffic via this device.';
      exitControl = h('div', { class: 'field' },
        h('span', { class: 'field-label', text: 'Exit node approval' }),
        h('div', { class: 'exit-row' },
          h('span', { text: d.exit_node_approved ? 'Approved' : 'Not approved' }),
          switchBtn(!!d.exit_node_approved, 'Allow ' + d.name + ' as exit node', async () => {
            const prev = !!d.exit_node_approved;
            if (await attempt(() => api('PATCH', '/devices/' + d.id, { exit_node_approved: !prev }))) {
              toast(!prev ? 'Approved exit node on ' + d.name : 'Removed exit node approval on ' + d.name, async () => {
                if (await attempt(() => api('PATCH', '/devices/' + d.id, { exit_node_approved: prev }))) await load(false);
              });
              await load(false);
            }
          }, !eligible && !d.exit_node_approved)),
        h('div', { class: 'field-hint', text: exitStatusHint }));
    }

    const configSection = h('div', { class: 'insp-section' },
      h('div', { class: 'inline-config-grid' }, dnsForm, exitControl));

    // Inline Subnet routes section
    let routesSection = null;
    if (eligible || routes.length > 0) {
      const isAdding = showAddRouteFor === d.id;
      const addToggleBtn = eligible
        ? btn(isAdding ? 'Cancel' : 'Add route', () => {
          showAddRouteFor = isAdding ? null : d.id;
          renderInspector();
        }, 'btn btn-sm')
        : null;

      let addRouteForm = null;
      if (isAdding && eligible) {
        const cidrIn = h('input', { class: 'input mono', required: true, placeholder: '192.168.10.0/24' });
        const labelIn = h('input', { class: 'input', maxlength: 64, placeholder: 'Office LAN' });
        const enIn = h('input', { type: 'checkbox', checked: true });
        const errEl = h('div', { class: 'field-error' });
        const subBtn = h('button', { type: 'submit', class: 'btn btn-sm', text: 'Save route' });
        addRouteForm = h('form', { class: 'inline-form' },
          field('Subnet CIDR', cidrIn),
          field('Label (optional)', labelIn),
          checkEl(enIn, 'Enabled'),
          subBtn,
          errEl);
        addRouteForm.addEventListener('submit', async (ev) => {
          ev.preventDefault();
          errEl.textContent = '';
          subBtn.disabled = true;
          const r = await attempt(() => api('POST', '/devices/' + d.id + '/routes', {
            cidr: cidrIn.value.trim(),
            label: labelIn.value.trim(),
            enabled: enIn.checked,
          }), errEl);
          subBtn.disabled = false;
          if (r) { showAddRouteFor = null; toast('Route added'); await load(false); }
        });
      }

      const routeRows = routes.length
        ? h('div', { class: 'flat-list' }, ...routes.map((r) => {
          const [stKind, stLabel] = routeStatus(d, r);
          const stTag = stKind === 'active' ? null : tag(stKind === 'warn' ? 'tag-warn' : '', stLabel);
          let mainContent;
          if (editingRouteId === r.id) {
            const labIn = h('input', { class: 'input', value: r.label || '', maxlength: 64, placeholder: 'Label', 'aria-label': 'Route label' });
            const saveLab = h('button', { type: 'submit', class: 'btn btn-sm', text: 'Save' });
            const f = h('form', { class: 'inline-rename' },
              h('span', { class: 'mono', text: r.cidr }),
              labIn,
              saveLab,
              btn('Cancel', () => { editingRouteId = null; renderInspector(); }, 'btn btn-sm btn-ghost'));
            f.addEventListener('submit', async (ev) => {
              ev.preventDefault();
              saveLab.disabled = true;
              const res = await attempt(() => api('PATCH', `/devices/${d.id}/routes/${r.id}`, { label: labIn.value.trim() }));
              saveLab.disabled = false;
              if (res) { editingRouteId = null; toast('Route updated'); await load(false); }
            });
            mainContent = f;
          } else {
            mainContent = h('div', { class: 'flat-row-main' },
              h('span', { class: 'mono', text: r.cidr }),
              r.label ? h('span', { class: 'muted', text: r.label }) : null,
              stTag);
          }

          return h('div', { class: 'flat-row' },
            mainContent,
            h('div', { class: 'flat-row-actions' },
              editingRouteId !== r.id ? btn('Edit', () => { editingRouteId = r.id; renderInspector(); }, 'btn btn-sm btn-ghost') : null,
              switchBtn(r.enabled, 'Toggle route ' + r.cidr, async () => {
                const prev = r.enabled;
                if (await attempt(() => api('PATCH', `/devices/${d.id}/routes/${r.id}`, { enabled: !prev }))) {
                  toast((!prev ? 'Enabled ' : 'Disabled ') + r.cidr, async () => {
                    if (await attempt(() => api('PATCH', `/devices/${d.id}/routes/${r.id}`, { enabled: prev }))) await load(false);
                  });
                  await load(false);
                }
              }, !eligible && !r.enabled),
              btn('Delete', () => {
                confirmDialog('Delete route ' + r.cidr + '?', 'Peers will no longer route traffic for ' + r.cidr + ' through ' + d.name + '.', 'Delete route', async () => {
                  await api('DELETE', `/devices/${d.id}/routes/${r.id}`);
                  toast('Deleted route ' + r.cidr);
                  await load(false);
                });
              }, 'btn btn-sm btn-danger')));
        }))
        : h('div', { class: 'field-hint', text: 'No subnet routes configured on this device.' });

      routesSection = h('div', { class: 'insp-section' },
        h('div', { class: 'insp-section-head' }, h('h3', { class: 'section-h2', text: 'Subnet routes' }), addToggleBtn),
        addRouteForm,
        routeRows);
    }

    // Inline Groups checkboxes (filtered to owner's groups) + Reachable peers
    const ownerGroups = groups.filter((g) => g.user_id === d.user_id);
    const currentSet = new Set(d.group_ids || []);
    const groupChecks = ownerGroups.length
      ? h('div', { class: 'check-row' }, ...ownerGroups.map((g) => {
        const checked = currentSet.has(g.id);
        const inp = h('input', {
          type: 'checkbox',
          checked,
          onchange: async () => {
            const prevIds = [...(d.group_ids || [])];
            const nextIds = inp.checked
              ? [...new Set([...prevIds, g.id])]
              : prevIds.filter((id) => id !== g.id);
            const res = await attempt(() => api('PATCH', '/devices/' + d.id, { group_ids: nextIds }));
            if (res) {
              toast((inp.checked ? 'Added to ' : 'Removed from ') + g.name, async () => {
                if (await attempt(() => api('PATCH', '/devices/' + d.id, { group_ids: prevIds }))) await load(false);
              });
              await load(false);
            } else {
              inp.checked = checked;
            }
          },
        });
        return h('label', { class: 'check-chip' + (checked ? ' checked' : '') }, inp, h('span', { text: g.name }));
      }))
      : h('div', { class: 'field-hint', text: 'No groups for this owner yet. Create one in Groups & Access.' });

    const peerSet = allowedPeerIds(d, devices, groupsById, acls, usersById);
    const peerDevices = devices.filter((x) => peerSet.has(x.id));
    const peersBlock = devices.length > 1
      ? h('div', { class: 'field' },
        h('span', { class: 'field-label', text: 'Reachable peers (' + peerDevices.length + ')' + (!can('settings.manage') ? ' · shared groups' : '') }),
        peerDevices.length
          ? h('div', { class: 'tags-row' }, ...peerDevices.map((p) =>
            h('button', { type: 'button', class: 'peer-chip', onclick: () => selectDevice(p.id, true) },
              h('span', { class: 'dot ' + (p.online ? 'dot-online' : 'dot-offline') }),
              h('span', { text: p.name }))))
          : h('div', { class: 'field-hint', text: d.enabled ? 'No reachable peers.' : 'Device is disabled.' }))
      : null;

    const groupsSection = h('div', { class: 'insp-section' },
      h('fieldset', { class: 'field-group' },
        h('legend', { text: 'Groups' }),
        groupChecks),
      peersBlock);

    detailHost.replaceChildren(
      backBtn,
      head,
      callouts.length ? h('div', { class: 'callout-stack' }, ...callouts) : null,
      kvGrid,
      configSection,
      routesSection,
      groupsSection);
  }

  function renderAll() {
    renderPollBanner();
    renderFilters();
    renderList();
    renderInspector();
  }

  async function load(isBackground) {
    if (!el.isConnected) {
      stopLocalPoll();
      return;
    }
    if (isBackground && isInspectorBusy()) return;

    const seq = ++loadSeq;
    try {
      const reqs = [
        api('GET', '/devices'),
        api('GET', '/groups'),
        can('settings.manage') ? api('GET', '/acl').catch(() => []) : Promise.resolve([]),
        can('users.manage') ? api('GET', '/users').catch(() => []) : Promise.resolve([]),
      ];
      const [nextDevices, nextGroups, nextAcls, nextUsers] = await Promise.all(reqs);
      if (seq !== loadSeq || !el.isConnected) {
        if (!el.isConnected) stopLocalPoll();
        return;
      }
      if (isBackground && isInspectorBusy()) return;
      devices = nextDevices || [];
      groups = nextGroups || [];
      acls = nextAcls || [];
      users = nextUsers || [];
      cachedDevices = devices;
      cachedGroups = groups;
      pollError = '';
      updateNavBadges(devices);

      if (selectedId && !devices.some((d) => d.id === selectedId)) {
        selectedId = null;
      }
      if (!selectedId && devices.length > 0 && window.innerWidth > 640) {
        const attentionFirst = devices.find(deviceNeedsAttention);
        selectedId = (attentionFirst || devices[0]).id;
      }
      renderAll();
    } catch (e) {
      if (!el.isConnected) {
        stopLocalPoll();
        return;
      }
      if (e.status === 401 && e.code === 'unauthorized') {
        stopLocalPoll();
        me = null;
        go('/login');
        return;
      }
      if (e.status === 403 && e.code === '2fa_required') {
        stopLocalPoll();
        await handle2faRequired();
        return;
      }
      if (seq !== loadSeq) return;
      pollError = (e && e.message) || 'Connection error';
      if (!isBackground) toast(pollError);
      renderPollBanner();
    }
  }

  await load(false);
  if (!el.isConnected) return;
  localTimer = setInterval(() => load(true), 10000);
  refreshTimer = localTimer;
}

// ---------- #/routes (Routes & Split DNS) ----------

async function routesPage(el) {
  let devices = [];
  let dnsRules = [];
  let showAddRoute = false;

  const page = h('div', { class: 'page' });
  el.replaceChildren(page);

  function dnsRuleDialog(existing) {
    modal(existing ? 'Edit split DNS rule' : 'Add split DNS rule', (body) => {
      const domain = h('input', { class: 'input mono', required: true, maxlength: 253, placeholder: 'corp.example.com', value: existing ? existing.domain : '' });
      const ns = h('textarea', { class: 'textarea mono', required: true, placeholder: '192.168.10.53\n192.168.10.54:5353', value: existing ? (existing.nameservers || []).join('\n') : '' });
      const label = h('input', { class: 'input', maxlength: 64, placeholder: 'Office DNS (optional)', value: existing ? existing.label : '' });
      const enabled = h('input', { type: 'checkbox', checked: existing ? existing.enabled : true });
      body.append(
        field('Domain suffix', domain, 'Lowercase DNS domain suffix, e.g. corp.example.com.'),
        field('Nameservers', ns, '1–4 IPv4 addresses (optional :port), separated by commas or newlines.'),
        field('Label (optional)', label, 'Up to 64 characters.'),
        checkEl(enabled, 'Enabled'));
      return async () => {
        const payload = {
          domain: domain.value.trim(),
          nameservers: ns.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean),
          label: label.value.trim(),
          enabled: enabled.checked,
        };
        if (existing) {
          await api('PATCH', '/dns/rules/' + existing.id, payload);
          toast('Updated split DNS rule ' + payload.domain);
        } else {
          await api('POST', '/dns/rules', payload);
          toast('Added split DNS rule ' + payload.domain);
        }
        await load();
        return true;
      };
    }, existing ? 'Save' : 'Add rule');
  }

  function render() {
    const eligibleDevices = devices.filter(isGatewayEligible);
    const allRoutes = devices.flatMap((d) => (d.routes || []).map((r) => ({ d, r })));

    const addRouteToggle = btn(showAddRoute ? 'Cancel' : 'Add route', () => {
      showAddRoute = !showAddRoute;
      render();
    }, showAddRoute ? 'btn' : 'btn btn-primary', { disabled: !eligibleDevices.length });

    let addRouteForm = null;
    if (showAddRoute && eligibleDevices.length) {
      const gwSelect = selectEl(eligibleDevices.map((d) => [d.id, d.name + ' (' + d.address + ')']), eligibleDevices[0].id);
      const cidrIn = h('input', { class: 'input mono', required: true, placeholder: '192.168.10.0/24' });
      const labelIn = h('input', { class: 'input', maxlength: 64, placeholder: 'Office LAN' });
      const enIn = h('input', { type: 'checkbox', checked: true });
      const errEl = h('div', { class: 'field-error' });
      const subBtn = h('button', { type: 'submit', class: 'btn btn-primary', text: 'Add route' });
      addRouteForm = h('form', { class: 'inline-form' },
        field('Gateway device', gwSelect),
        field('Subnet CIDR', cidrIn),
        field('Label (optional)', labelIn),
        checkEl(enIn, 'Enabled'),
        subBtn,
        errEl);
      addRouteForm.addEventListener('submit', async (ev) => {
        ev.preventDefault();
        errEl.textContent = '';
        subBtn.disabled = true;
        const devId = Number(gwSelect.value);
        const r = await attempt(() => api('POST', '/devices/' + devId + '/routes', {
          cidr: cidrIn.value.trim(),
          label: labelIn.value.trim(),
          enabled: enIn.checked,
        }), errEl);
        subBtn.disabled = false;
        if (r) { showAddRoute = false; toast('Route added'); await load(); }
      });
    }

    const routesCard = h('section', { class: 'section-card' },
      h('div', { class: 'section-card-head' },
        h('h2', { class: 'section-h2', text: 'Subnet routes' }),
        h('span', { class: 'muted num', text: allRoutes.length + (allRoutes.length === 1 ? ' route' : ' routes') })),
      !eligibleDevices.length
        ? h('div', { class: 'field-hint', text: 'Only Linux and OpenWrt agent devices can advertise subnet routes.' })
        : null,
      addRouteForm,
      dataTable(['CIDR', 'Label', 'Gateway', 'Status', ''], allRoutes, ({ d, r }) => {
        const [stKind, stLabel] = routeStatus(d, r);
        const eligible = isGatewayEligible(d);
        return h('tr', {},
          h('td', { class: 'mono', text: r.cidr }),
          h('td', { text: r.label || '—' }),
          h('td', {},
            h('button', { type: 'button', class: 'link-btn', text: d.name, onclick: () => go('/devices?id=' + d.id) }),
            ' ',
            h('span', { class: 'muted mono', text: d.address })),
          h('td', {}, stKind === 'active'
            ? h('span', { class: 'muted', text: 'Active' })
            : tag(stKind === 'warn' ? 'tag-warn' : '', stLabel)),
          h('td', { class: 'td-actions' }, h('div', { class: 'actions-inline' },
            r.enabled && !r.active && eligible && !d.gateway_enabled
              ? btn('Copy CLI', () => copyText('warren routes --gateway on', 'command'), 'btn btn-sm')
              : null,
            switchBtn(r.enabled, 'Toggle route ' + r.cidr, async () => {
              const prev = r.enabled;
              if (await attempt(() => api('PATCH', `/devices/${d.id}/routes/${r.id}`, { enabled: !prev }))) {
                toast((!prev ? 'Enabled ' : 'Disabled ') + r.cidr, async () => {
                  if (await attempt(() => api('PATCH', `/devices/${d.id}/routes/${r.id}`, { enabled: prev }))) await load();
                });
                await load();
              }
            }, !eligible && !r.enabled),
            btn('Delete', () => {
              confirmDialog('Delete route ' + r.cidr + '?', 'Peers will stop routing ' + r.cidr + ' through ' + d.name + '.', 'Delete route', async () => {
                await api('DELETE', `/devices/${d.id}/routes/${r.id}`);
                toast('Deleted route ' + r.cidr);
                await load();
              });
            }, 'btn btn-sm btn-danger'))));
      }, 'No subnet routes configured yet.'));

    let dnsCard = null;
    if (can('settings.manage')) {
      dnsCard = h('section', { class: 'section-card' },
        h('div', { class: 'section-card-head' },
          h('h2', { class: 'section-h2', text: 'Split DNS rules' }),
          btn('Add DNS rule', () => dnsRuleDialog(null), 'btn btn-sm')),
        dataTable(['Domain suffix', 'Nameservers', ['Label', 'hide-sm'], 'Status', ''], dnsRules, (r) => {
          const gws = r.gateways || [];
          return h('tr', {},
            h('td', { class: 'mono', text: r.domain }),
            h('td', {},
              h('div', { class: 'tags-row' }, (r.nameservers || []).map((ns) => h('span', { class: 'tag mono', text: ns }))),
              gws.length
                ? h('div', { class: 'tags-row' }, gws.map((g) => h('button', {
                  type: 'button',
                  class: 'tag ' + (g.active ? 'tag-ok' : 'tag-warn'),
                  title: g.active ? 'Active subnet gateway' : 'Gateway route is inactive',
                  text: 'via ' + g.device_name + ' (' + g.cidr + ')' + (g.active ? '' : ' · inactive'),
                  onclick: () => go('/devices?id=' + g.device_id),
                })))
                : null),
            h('td', { class: 'hide-sm', text: r.label || '—' }),
            h('td', {}, r.enabled ? h('span', { class: 'muted', text: 'Enabled' }) : tag('', 'Disabled')),
            h('td', { class: 'td-actions' }, h('div', { class: 'actions-inline' },
              btn('Edit', () => dnsRuleDialog(r), 'btn btn-sm'),
              switchBtn(r.enabled, 'Toggle DNS rule ' + r.domain, async () => {
                const prev = r.enabled;
                if (await attempt(() => api('PATCH', '/dns/rules/' + r.id, { enabled: !prev }))) {
                  toast((!prev ? 'Enabled ' : 'Disabled ') + r.domain, async () => {
                    if (await attempt(() => api('PATCH', '/dns/rules/' + r.id, { enabled: prev }))) await load();
                  });
                  await load();
                }
              }),
              btn('Delete', () => {
                confirmDialog('Delete split DNS rule ' + r.domain + '?', 'Devices will stop forwarding queries for ' + r.domain + '.', 'Delete rule', async () => {
                  await api('DELETE', '/dns/rules/' + r.id);
                  toast('Deleted split DNS rule ' + r.domain);
                  await load();
                });
              }, 'btn btn-sm btn-danger'))));
        }, 'No split DNS rules configured yet.'));
    }

    page.replaceChildren(
      h('div', { class: 'page-head' },
        h('h1', { class: 'page-h1', text: 'Routes & DNS' }),
        h('div', { class: 'page-head-actions' }, addRouteToggle)),
      routesCard,
      dnsCard);
  }

  async function load() {
    const [nextDevices, nextDns] = await Promise.all([
      attempt(() => api('GET', '/devices')).then((r) => r || []),
      can('settings.manage') ? attempt(() => api('GET', '/dns/rules')).then((r) => r || []) : Promise.resolve([]),
    ]);
    if (!el.isConnected) return;
    devices = nextDevices;
    dnsRules = nextDns;
    cachedDevices = devices;
    updateNavBadges(devices);
    render();
  }

  await load();
}

// ---------- #/access (Reachability Checker, Groups & Symmetric ACLs) ----------

async function accessPage(el) {
  let devices = [];
  let groups = [];
  let acls = [];
  let users = [];
  let fromId = null;
  let toId = null;

  const page = h('div', { class: 'page' });
  el.replaceChildren(page);

  function subjectLabel(s) {
    if (s === 'any') return 'Any device';
    const [kind, rawId] = String(s || '').split(':');
    const id = Number(rawId);
    if (kind === 'user') {
      const u = users.find((x) => x.id === id);
      return 'Devices of ' + (u ? u.username : 'user #' + id);
    }
    if (kind === 'group') {
      const g = groups.find((x) => x.id === id);
      return g ? 'Group ' + g.name + (g.owner ? ' (' + g.owner + ')' : '') : 'group #' + id;
    }
    const d = devices.find((x) => x.id === id);
    return d ? d.name + ' (' + d.address + ')' : 'device #' + id;
  }

  async function groupDialog(existing) {
    const pickerUsers = existing ? [] : (await attempt(usersForPicker) || []);
    modal(existing ? 'Edit group ' + existing.name : 'Add group', (body) => {
      const name = h('input', { class: 'input', value: existing ? existing.name : '', required: true, maxlength: 64, placeholder: 'home' });
      const owner = existing ? null : ownerSelect(pickerUsers);
      const isDef = h('input', { type: 'checkbox', checked: existing ? existing.is_default : false });
      const devHost = h('div');
      let picker = null;

      function renderDevices() {
        const uid = existing ? existing.user_id : (owner ? Number(owner.value) : me.user.id);
        const owned = devices.filter((d) => d.user_id === uid);
        picker = checkList('Devices',
          owned.map((d) => [d.id, d.name + ' (' + d.address + ')']),
          existing ? (existing.device_ids || []) : [],
          'No devices for this user yet.');
        devHost.replaceChildren(picker.el);
      }
      if (owner) owner.addEventListener('change', renderDevices);
      renderDevices();

      body.append(field('Name', name), owner ? field('Owner', owner) : null, checkEl(isDef, 'Default group for new devices'), devHost);
      return async () => {
        const payload = {
          name: name.value.trim(),
          is_default: isDef.checked,
          device_ids: picker ? picker.values() : [],
        };
        if (existing) {
          await api('PATCH', '/groups/' + existing.id, payload);
          toast('Updated group ' + payload.name);
        } else {
          await api('POST', '/groups', { ...payload, user_id: owner ? Number(owner.value) : undefined });
          toast('Created group ' + payload.name);
        }
        await load();
        return true;
      };
    }, existing ? 'Save' : 'Create group');
  }

  function addAclDialog() {
    const opts = [
      ['any', 'Any device'],
      ...users.map((u) => ['user:' + u.id, 'Devices of ' + u.username]),
      ...groups.map((g) => ['group:' + g.id, 'Group ' + g.name + (g.owner ? ' (' + g.owner + ')' : '')]),
      ...devices.map((d) => ['device:' + d.id, 'Device ' + d.name + ' (' + d.address + ')']),
    ];
    modal('Add ACL rule', (body) => {
      const src = selectEl(opts, 'any');
      const dst = selectEl(opts, 'any');
      const note = h('input', { class: 'input', maxlength: 200, placeholder: 'Optional description' });
      body.append(
        h('div', { class: 'field-hint', text: 'Rules are symmetric: matching devices can reach each other in both directions with end-to-end encryption.' }),
        field('Between', src),
        field('And', dst),
        field('Note (optional)', note));
      return async () => {
        await api('POST', '/acl', { src: src.value, dst: dst.value, description: note.value.trim() });
        toast('ACL rule added');
        await load();
        return true;
      };
    }, 'Add rule');
  }

  function render() {
    const groupsById = new Map(groups.map((g) => [g.id, g]));
    const devicesById = new Map(devices.map((d) => [d.id, d]));
    const usersById = new Map(users.map((u) => [u.id, u]));
    const showOwner = can('devices.all');

    if (devices.length > 0 && !devicesById.has(fromId)) fromId = devices[0].id;
    if (devices.length > 1 && (!devicesById.has(toId) || toId === fromId)) {
      toId = (devices.find((d) => d.id !== fromId) || devices[0]).id;
    } else if (devices.length === 1) {
      toId = devices[0].id;
    }

    // Reachability Checker
    let checkerBody;
    if (devices.length < 2) {
      checkerBody = h('div', { class: 'field-hint', text: 'Add at least two devices to test peer reachability.' });
    } else {
      const devA = devicesById.get(fromId);
      const devB = devicesById.get(toId);
      const res = evaluateReachability(devA, devB, groupsById, acls, usersById);

      const fromSelect = selectEl(devices.map((d) => [d.id, d.name + ' (' + d.address + ')']), fromId);
      const toSelect = selectEl(devices.map((d) => [d.id, d.name + ' (' + d.address + ')']), toId);
      fromSelect.addEventListener('change', () => { fromId = Number(fromSelect.value); render(); });
      toSelect.addEventListener('change', () => { toId = Number(toSelect.value); render(); });

      let verdictCls = '';
      let headline = '';
      let detail = '';
      let verdictAction = null;

      if (res.status === 'same') {
        headline = 'Select two different devices';
        detail = 'Choose another device to check whether peers can exchange encrypted traffic.';
      } else if (res.status === 'legacy') {
        verdictCls = 'blocked';
        headline = devA.name + ' and ' + devB.name + ' cannot connect';
        detail = res.device.name + ' is a legacy manual device and cannot participate in the mesh.';
      } else if (res.status === 'disabled') {
        verdictCls = 'blocked';
        headline = devA.name + ' and ' + devB.name + ' cannot connect';
        detail = res.device.name + ' is currently disabled.';
        verdictAction = btn('Enable ' + res.device.name, async () => {
          if (await attempt(() => api('PATCH', '/devices/' + res.device.id, { enabled: true }))) {
            toast('Enabled ' + res.device.name, async () => {
              if (await attempt(() => api('PATCH', '/devices/' + res.device.id, { enabled: false }))) await load();
            });
            await load();
          }
        }, 'btn btn-sm');
      } else if (res.status === 'owner_disabled') {
        verdictCls = 'blocked';
        headline = devA.name + ' and ' + devB.name + ' cannot connect';
        detail = 'The owner of ' + res.device.name + ' (' + res.owner + ') is blocked.';
      } else if (res.status === 'allowed') {
        verdictCls = 'allowed';
        headline = devA.name + ' and ' + devB.name + ' can connect';
        const reasons = [];
        if (res.sharedGroups.length) reasons.push('Shared group: ' + res.sharedGroups.join(', '));
        if (res.matchedRules.length) {
          reasons.push('ACL: ' + res.matchedRules.map((r) => subjectLabel(r.src) + ' ↔ ' + subjectLabel(r.dst)).join('; '));
        }
        detail = reasons.join(' · ');
      } else if (can('settings.manage')) {
        verdictCls = 'blocked';
        headline = devA.name + ' and ' + devB.name + ' are blocked';
        detail = 'They do not share a same-owner group and no ACL rule connects them.';
        verdictAction = btn('Add rule to allow', async () => {
          const created = await attempt(() => api('POST', '/acl', {
            src: 'device:' + devA.id,
            dst: 'device:' + devB.id,
            description: 'Allow ' + devA.name + ' and ' + devB.name,
          }));
          if (created) {
            toast('Added rule allowing ' + devA.name + ' ↔ ' + devB.name, async () => {
              if (created.id && await attempt(() => api('DELETE', '/acl/' + created.id))) await load();
            });
            await load();
          }
        }, 'btn btn-sm');
      } else {
        verdictCls = '';
        headline = 'No shared group between ' + devA.name + ' and ' + devB.name;
        detail = 'They do not share a same-owner group. Administrator ACL rules are not visible to non-administrators.';
      }

      checkerBody = h('div', { class: 'form-stack' },
        h('div', { class: 'reach-controls' },
          field('From', fromSelect),
          btn('Swap', () => { const tmp = fromId; fromId = toId; toId = tmp; render(); }, 'btn'),
          field('To', toSelect)),
        h('div', { class: 'reach-result ' + verdictCls, role: 'status', 'aria-live': 'polite' },
          h('div', { class: 'reach-verdict' },
            h('span', { class: 'reach-headline', text: headline }),
            h('span', { class: 'reach-detail', text: detail })),
          verdictAction));
    }

    const checkerCard = h('section', { class: 'section-card', 'aria-label': 'Reachability checker' },
      h('div', { class: 'section-card-head' }, h('h2', { class: 'section-h2', text: 'Reachability checker' })),
      checkerBody);

    // Groups card
    const groupsCard = h('section', { class: 'section-card', 'aria-label': 'Device groups' },
      h('div', { class: 'section-card-head' },
        h('h2', { class: 'section-h2', text: 'Device groups' }),
        btn('Add group', () => groupDialog(null), can('settings.manage') ? 'btn btn-sm' : 'btn btn-sm btn-primary')),
      dataTable(['Group', 'Devices', showOwner && ['Owner', 'hide-sm'], ''], groups, (g) => {
        const members = (g.device_ids || []).map((id) => devicesById.get(id)).filter(Boolean);
        return h('tr', {},
          h('td', {}, h('div', { class: 'tags-row' },
            h('span', { text: g.name }),
            g.is_default ? tag('tag-primary', 'Default') : null)),
          h('td', {}, members.length
            ? h('div', { class: 'tags-row' }, members.map((d) => h('button', {
              type: 'button',
              class: 'peer-chip',
              text: d.name,
              onclick: () => go('/devices?id=' + d.id),
            })))
            : h('span', { class: 'muted', text: 'No devices' })),
          showOwner ? h('td', { class: 'hide-sm', text: g.owner || '—' }) : null,
          h('td', { class: 'td-actions' }, h('div', { class: 'actions-inline' },
            btn('Edit', () => groupDialog(g), 'btn btn-sm'),
            btn('Delete', () => {
              confirmDialog('Delete group ' + g.name + '?', 'Devices in ' + g.name + ' will no longer reach each other through this group.', 'Delete group', async () => {
                await api('DELETE', '/groups/' + g.id);
                toast('Deleted group ' + g.name);
                await load();
              });
            }, 'btn btn-sm btn-danger'))));
      }, 'No device groups yet.'));

    // Symmetric ACL rules (settings.manage)
    let aclCard = null;
    if (can('settings.manage')) {
      aclCard = h('section', { class: 'section-card', 'aria-label': 'Symmetric ACL rules' },
        h('div', { class: 'section-card-head' },
          h('h2', { class: 'section-h2', text: 'Symmetric ACL rules' }),
          h('span', { class: 'muted num', text: acls.length + (acls.length === 1 ? ' rule' : ' rules') })),
        dataTable(['Between', 'And', ['Note', 'hide-sm'], ''], acls, (r) => h('tr', {},
          h('td', { text: subjectLabel(r.src) }),
          h('td', { text: subjectLabel(r.dst) }),
          h('td', { class: 'hide-sm muted', text: r.description || '—' }),
          h('td', { class: 'td-actions' }, btn('Delete', () => {
            confirmDialog('Delete ACL rule?', 'Remove mutual access between ' + subjectLabel(r.src) + ' and ' + subjectLabel(r.dst) + '.', 'Delete rule', async () => {
              await api('DELETE', '/acl/' + r.id);
              toast('ACL rule deleted');
              await load();
            });
          }, 'btn btn-sm btn-danger'))), 'No extra ACL rules. Devices of the same user reach each other via shared groups.'));
    }

    page.replaceChildren(
      h('div', { class: 'page-head' },
        h('h1', { class: 'page-h1', text: 'Groups & Access' }),
        can('settings.manage') ? btn('Add ACL rule', () => addAclDialog(), 'btn btn-primary') : null),
      checkerCard,
      groupsCard,
      aclCard);
  }

  async function load() {
    const [nextDevices, nextGroups, nextAcls, nextUsers] = await Promise.all([
      attempt(() => api('GET', '/devices')).then((r) => r || []),
      attempt(() => api('GET', '/groups')).then((r) => r || []),
      can('settings.manage') ? attempt(() => api('GET', '/acl')).then((r) => r || []) : Promise.resolve([]),
      can('users.manage') ? attempt(() => api('GET', '/users')).then((r) => r || []) : Promise.resolve([]),
    ]);
    if (!el.isConnected) return;
    devices = nextDevices;
    groups = nextGroups;
    acls = nextAcls;
    users = nextUsers;
    cachedDevices = devices;
    cachedGroups = groups;
    updateNavBadges(devices);
    render();
  }

  await load();
}

// ---------- #/users (users.manage) ----------

async function usersPage(el) {
  if (!can('users.manage')) return go('/devices');
  let users = [];
  let roles = [];
  let invites = [];
  let search = '';

  const page = h('div', { class: 'page' });
  el.replaceChildren(page);
  const usersTableHost = h('div');
  const invitesTableHost = h('div');
  const searchId = nextUid('user-search');
  const searchInput = h('input', { id: searchId, class: 'input', type: 'search', placeholder: 'Filter users…' });
  pageSearchInput = searchInput;
  searchInput.addEventListener('input', () => { search = searchInput.value; renderUsersTable(); });

  const roleSelect = (value) => selectEl(roles.map((r) => [r.id, r.name]), value);

  function createUserDialog() {
    modal('Add user', (body, ctl) => {
      const name = h('input', { class: 'input', required: true, maxlength: 32, autocomplete: 'off' });
      const role = roleSelect('user');
      const pass = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', minlength: 10 });
      const result = h('div', { class: 'form-stack' });
      body.append(field('Username', name), field('Role', role), field('Password (optional)', pass, 'Leave empty to generate a one-time password.'), result);
      return async () => {
        if (ctl.submit.hidden) return false;
        const r = await api('POST', '/users', { username: name.value.trim(), role: role.value, password: pass.value || null });
        await load();
        if (r && r.password) {
          result.replaceChildren(h('div', { class: 'field-label', text: 'Generated password (shown once)' }), copyBlock(r.password, 'password'));
          name.disabled = true;
          role.disabled = true;
          pass.disabled = true;
          ctl.submit.hidden = true;
          return false;
        }
        toast('Created user ' + name.value.trim());
        return true;
      };
    }, 'Create user', { cancelText: 'Close' });
  }

  function resetPasswordDialog(u) {
    modal('Reset password for ' + u.username, (body, ctl) => {
      const pass = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', minlength: 10 });
      const reset2fa = h('input', { type: 'checkbox' });
      const result = h('div', { class: 'form-stack' });
      body.append(
        field('New password (optional)', pass, 'Leave empty to generate one. Ends all active sessions for ' + u.username + '.'),
        checkEl(reset2fa, 'Also remove two-factor authentication'),
        result);
      return async () => {
        if (ctl.submit.hidden) return false;
        const r = await api('POST', '/users/' + u.id + '/password', { password: pass.value || null, reset_2fa: reset2fa.checked });
        await load();
        if (r && r.password) {
          result.replaceChildren(h('div', { class: 'field-label', text: 'New password (shown once)' }), copyBlock(r.password, 'password'));
          pass.disabled = true;
          reset2fa.disabled = true;
          ctl.submit.hidden = true;
          return false;
        }
        toast('Password reset for ' + u.username);
        return true;
      };
    }, 'Reset password', { cancelText: 'Close' });
  }

  function createInviteDialog() {
    modal('Create invite', (body, ctl) => {
      const role = roleSelect('user');
      const ttl = selectEl([[24, '24 hours'], [72, '72 hours'], [168, '7 days']], 72);
      const result = h('div', { class: 'form-stack' });
      body.append(field('Role', role), field('Expires in', ttl), result);
      return async () => {
        if (ctl.submit.hidden) return false;
        const r = await api('POST', '/invites', { role: role.value, ttl_hours: Number(ttl.value) });
        result.replaceChildren(h('div', { class: 'field-label', text: 'Invite link (shown once)' }), copyBlock(r.url, 'invite link'));
        role.disabled = true;
        ttl.disabled = true;
        ctl.submit.hidden = true;
        await load();
        return false;
      };
    }, 'Create invite', { cancelText: 'Close' });
  }

  function renderUsersTable() {
    const q = search.trim().toLowerCase();
    const filtered = users.filter((u) => !q || (u.username + ' ' + u.role).toLowerCase().includes(q));
    usersTableHost.replaceChildren(dataTable(['User', 'Role', 'Status', ['Created', 'hide-sm'], ''], filtered, (u) => {
      const isSelf = u.id === me.user.id;
      const roleName = (roles.find((r) => r.id === u.role) || { name: u.role }).name;
      let roleCell;
      if (isSelf) {
        roleCell = h('td', { text: roleName });
      } else {
        const sel = selectEl(roles.map((r) => [r.id, r.name]), u.role, { class: 'select select-inline', 'aria-label': 'Role for ' + u.username });
        sel.addEventListener('change', async () => {
          const prevRole = u.role;
          const nextRole = sel.value;
          const res = await attempt(() => api('PATCH', '/users/' + u.id, { role: nextRole }));
          if (res) {
            toast('Updated role for ' + u.username, async () => {
              if (await attempt(() => api('PATCH', '/users/' + u.id, { role: prevRole }))) await load();
            });
            await load();
          } else {
            sel.value = prevRole;
          }
        });
        roleCell = h('td', {}, sel);
      }

      return h('tr', {},
        h('td', {}, h('div', { class: 'tags-row' }, h('span', { text: u.username }), isSelf ? tag('tag-primary', 'You') : null)),
        roleCell,
        h('td', {}, h('div', { class: 'tags-row' },
          u.disabled ? tag('tag-danger', 'Blocked') : null,
          u.totp_enabled ? tag('', '2FA') : null,
          !u.disabled && !u.totp_enabled ? h('span', { class: 'muted', text: '—' }) : null)),
        h('td', { class: 'hide-sm muted', text: fmtTime(u.created_at) }),
        isSelf
          ? h('td')
          : h('td', { class: 'td-actions' }, h('div', { class: 'actions-inline' },
            btn(u.disabled ? 'Unblock' : 'Block', async () => {
              const prev = u.disabled;
              if (await attempt(() => api('PATCH', '/users/' + u.id, { disabled: !prev }))) {
                toast((!prev ? 'Blocked ' : 'Unblocked ') + u.username, async () => {
                  if (await attempt(() => api('PATCH', '/users/' + u.id, { disabled: prev }))) await load();
                });
                await load();
              }
            }, 'btn btn-sm'),
            btn('Reset password', () => resetPasswordDialog(u), 'btn btn-sm'),
            btn('Delete', () => {
              confirmDialog('Delete user ' + u.username + '?', 'Deleting ' + u.username + ' will permanently delete all of their devices and groups too. This cannot be undone.', 'Delete user', async () => {
                await api('DELETE', '/users/' + u.id);
                toast('Deleted user ' + u.username);
                await load();
              });
            }, 'btn btn-sm btn-danger'))));
    }, 'No matching users.'));
  }

  function renderInvitesTable() {
    invitesTableHost.replaceChildren(dataTable(['Role', 'Expires', 'Status', ''], invites, (inv) => {
      const expired = !inv.used_by && inv.expires_at < Date.now() / 1000;
      const stEl = inv.used_by ? tag('', 'Used') : expired ? tag('tag-danger', 'Expired') : h('span', { class: 'muted', text: 'Open' });
      return h('tr', {},
        h('td', { text: (roles.find((r) => r.id === inv.role) || { name: inv.role }).name }),
        h('td', { text: fmtTime(inv.expires_at) }),
        h('td', {}, stEl),
        h('td', { class: 'td-actions' }, btn('Delete', () => {
          confirmDialog('Delete invite?', 'Anyone holding this invite link will no longer be able to register.', 'Delete invite', async () => {
            await api('DELETE', '/invites/' + inv.id);
            toast('Invite deleted');
            await load();
          });
        }, 'btn btn-sm btn-danger')));
    }, 'No invites. Invites work when registration is set to invite-only in Settings.'));
  }

  page.replaceChildren(
    h('div', { class: 'page-head' },
      h('h1', { class: 'page-h1', text: 'Users' }),
      btn('Add user', () => createUserDialog(), 'btn btn-primary')),
    h('section', { class: 'section-card' },
      h('div', { class: 'section-card-head' },
        h('h2', { class: 'section-h2', text: 'Accounts' }),
        h('div', { class: 'toolbar' },
          h('div', { class: 'search-wrap' },
            h('label', { for: searchId, class: 'sr-only', text: 'Search users' }),
            icon('search'),
            searchInput,
            h('span', { class: 'kbd search-kbd', 'aria-hidden': 'true', text: '/' })))),
      usersTableHost),
    h('section', { class: 'section-card' },
      h('div', { class: 'section-card-head' },
        h('h2', { class: 'section-h2', text: 'Invites' }),
        btn('Create invite', () => createInviteDialog(), 'btn btn-sm')),
      invitesTableHost));

  async function load() {
    const [nextRoles, nextUsers, nextInvites] = await Promise.all([
      attempt(() => api('GET', '/roles')).then((r) => r || []),
      attempt(() => api('GET', '/users')).then((r) => r || []),
      attempt(() => api('GET', '/invites')).then((r) => r || []),
    ]);
    if (!el.isConnected) return;
    roles = nextRoles;
    users = nextUsers;
    invites = nextInvites;
    renderUsersTable();
    renderInvitesTable();
  }

  await load();
}

// ---------- #/audit ----------

async function auditPage(el) {
  let entries = [];
  let before = null;
  let hasMore = false;
  let search = '';

  const searchId = nextUid('audit-search');
  const searchInput = h('input', { id: searchId, class: 'input', type: 'search', placeholder: 'Filter loaded entries…' });
  pageSearchInput = searchInput;
  const tableHost = h('div');
  const moreBtn = btn('Load more', () => loadMore(), 'btn');
  moreBtn.hidden = true;

  function render() {
    const q = search.trim().toLowerCase();
    const filtered = entries.filter((e) => {
      if (!q) return true;
      const hay = [formatAuditAction(e.action), e.action, e.actor, e.target, e.details, e.ip].join(' ').toLowerCase();
      return hay.includes(q);
    });
    tableHost.replaceChildren(dataTable(['Time', 'Actor', 'Action', 'Target', ['Details', 'hide-sm'], ['IP', 'hide-sm']], filtered, (e) => h('tr', {},
      h('td', { class: 'muted num', text: fmtTime(e.ts) }),
      h('td', { text: e.actor }),
      h('td', { text: formatAuditAction(e.action), title: e.action }),
      h('td', { text: e.target || '—' }),
      h('td', { class: 'hide-sm muted', text: e.details || '—' }),
      h('td', { class: 'hide-sm mono', text: e.ip || '—' })),
    entries.length ? 'No loaded audit entries match this filter.' : 'No audit entries yet.'));
    moreBtn.hidden = !hasMore;
  }

  searchInput.addEventListener('input', () => { search = searchInput.value; render(); });

  async function loadMore() {
    moreBtn.disabled = true;
    const batch = await attempt(() => api('GET', '/audit?limit=100' + (before ? '&before=' + before : ''))) || [];
    moreBtn.disabled = false;
    if (!el.isConnected) return;
    entries = entries.concat(batch);
    if (batch.length) before = batch[batch.length - 1].id;
    hasMore = batch.length === 100;
    render();
  }

  el.replaceChildren(h('div', { class: 'page' },
    h('div', { class: 'page-head' },
      h('h1', { class: 'page-h1', text: 'Audit log' }),
      h('div', { class: 'toolbar' },
        h('div', { class: 'search-wrap' },
          h('label', { for: searchId, class: 'sr-only', text: 'Search audit log' }),
          icon('search'),
          searchInput,
          h('span', { class: 'kbd search-kbd', 'aria-hidden': 'true', text: '/' })))),
    h('section', { class: 'section-card' }, tableHost, h('div', { class: 'form-actions' }, moreBtn))));

  await loadMore();
}

// ---------- #/settings (settings.manage) ----------

async function settingsPage(el) {
  if (!can('settings.manage')) return go('/devices');
  const [s, freshServer] = await Promise.all([
    attempt(() => api('GET', '/settings')),
    api('GET', '/server').catch(() => null),
  ]);
  if (freshServer) {
    server = freshServer;
    if (serverUpdateState === 'failed') serverUpdateState = null;
    renderUpdateNotice();
  }
  if (!s || !el.isConnected) return;

  const registration = selectEl([['closed', 'Closed (administrators create accounts)'], ['invite', 'Invite only']], s.registration);
  const require2fa = h('input', { type: 'checkbox', checked: !!s.require_2fa });
  const sessionTtl = h('input', { class: 'input num', type: 'number', min: 1, max: 2160, value: s.session_ttl_hours, required: true });
  const tokenTtl = h('input', { class: 'input num', type: 'number', min: 5, max: 1440, value: s.token_ttl_minutes, required: true });
  const dnsDomain = h('input', { class: 'input mono', value: s.dns_domain || '', maxlength: 253, placeholder: 'warren.internal' });
  const exitDns = h('input', { class: 'input mono', value: (s.exit_dns || []).join(', '), placeholder: '1.1.1.1, 9.9.9.9' });
  const errEl = h('div', { class: 'field-error', role: 'alert' });
  const saveBtn = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Save settings' });

  const policyForm = h('form', { class: 'section-card form-stack' },
    h('h2', { class: 'section-h2', text: 'Policy' }),
    h('div', { class: 'form-grid' },
      field('Registration', registration),
      field('Internal DNS domain', dnsDomain, 'Leave blank to disable internal device naming.'),
      field('Session lifetime (hours)', sessionTtl, '1 to 2160 hours.'),
      field('Device token lifetime (minutes)', tokenTtl, '5 to 1440 minutes.')),
    field('Exit node DNS', exitDns, 'Optional comma-separated IPv4 resolvers (up to 4) for clients using an exit node.'),
    checkEl(require2fa, 'Require two-factor authentication for all accounts'),
    errEl,
    h('div', { class: 'form-actions' }, saveBtn));

  policyForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    errEl.textContent = '';
    saveBtn.disabled = true;
    const exitDnsList = exitDns.value.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
    const saved = await attempt(() => api('PUT', '/settings', {
      registration: registration.value,
      require_2fa: require2fa.checked,
      session_ttl_hours: Number(sessionTtl.value),
      token_ttl_minutes: Number(tokenTtl.value),
      dns_domain: dnsDomain.value.trim(),
      exit_dns: exitDnsList,
    }), errEl);
    saveBtn.disabled = false;
    if (saved) {
      dnsDomain.value = saved.dns_domain || '';
      exitDns.value = (saved.exit_dns || []).join(', ');
      toast('Settings saved');
      await loadMe();
      renderServerCard();
    }
  });

  const serverCard = h('section', { class: 'section-card' });
  let checkingUpdate = false;
  let savingChannel = null;

  function renderServerCard() {
    if (!server) { serverCard.replaceChildren(); return; }
    const updating = serverUpdateState === 'downloading' || serverUpdateState === 'restarting';
    const busy = checkingUpdate || !!savingChannel || updating;

    const checkBtn = btn(checkingUpdate ? 'Checking…' : 'Check for updates', async () => {
      if (serverUpdateState === 'failed') {
        serverUpdateState = null;
        renderUpdateNotice();
      }
      checkingUpdate = true;
      renderServerCard();
      const r = await attempt(() => api('POST', '/server/update/check'));
      checkingUpdate = false;
      if (r) {
        if (r.update_channel) server.update_channel = r.update_channel;
        server.update = r.update;
        toast(r.update ? 'Warren ' + r.update.version + ' is available' : 'Server is up to date');
        renderUpdateNotice();
      }
      renderServerCard();
    }, 'btn btn-sm', { disabled: busy });

    const channelSelect = selectEl([
      ['release', 'release (stable releases)'],
      ['main', 'main (commit builds)'],
    ], savingChannel || server.update_channel, { class: 'select select-inline', 'aria-label': 'Update channel', disabled: busy });

    channelSelect.addEventListener('change', async () => {
      if (serverUpdateState === 'failed') {
        serverUpdateState = null;
        renderUpdateNotice();
      }
      savingChannel = channelSelect.value;
      renderServerCard();
      const r = await attempt(() => api('PUT', '/server/update/channel', { channel: savingChannel }));
      savingChannel = null;
      if (r) {
        server.update_channel = r.update_channel;
        server.update = r.update;
        toast('Update channel set to ' + r.update_channel);
        renderUpdateNotice();
      }
      renderServerCard();
    });

    const releaseUrl = server.update ? safeHttpsUrl(server.update.url) : null;
    const updateNotice = server.update
      ? h('div', { class: 'callout' },
        h('div', { class: 'callout-text' },
          h('span', { class: 'callout-title', text: 'Warren ' + server.update.version + ' is available' }),
          h('span', { class: 'callout-sub' },
            releaseUrl ? h('a', { href: releaseUrl, target: '_blank', rel: 'noopener', text: 'Release notes' }) : null,
            !server.self_update ? (releaseUrl ? ' · ' : '') + 'Rerun install.sh or pull a new container image to upgrade.' : '')),
        server.self_update ? serverUpdateButton('btn btn-sm', !!savingChannel) : null)
      : null;

    const infoRows = [
      ['Version', h('span', { class: 'mono', text: server.version })],
      ['Update channel', channelSelect],
      ['Admin URL', h('span', { class: 'mono truncate', text: server.admin_url })],
      ['Internal DNS domain', h('span', { class: server.dns_domain ? 'mono' : 'muted', text: server.dns_domain || 'Disabled' })],
      ['WireGuard endpoint', h('span', { class: 'mono', text: server.wg_endpoint })],
      ['Tunnel network', h('span', { class: 'mono', text: server.network + ' (' + server.server_ip + ')' })],
      ['Tunnel backend', h('span', { text: server.backend })],
      ['TLS mode', h('span', { text: server.tls_mode })],
    ];

    serverCard.replaceChildren(
      h('div', { class: 'section-card-head' },
        h('h2', { class: 'section-h2', text: 'Server & updates' }),
        h('div', { class: 'actions-inline' }, checkBtn)),
      updateNotice,
      h('div', { class: 'kv-grid' },
        ...infoRows.map(([k, v]) => h('div', { class: 'kv-item' }, h('span', { class: 'kv-label', text: k }), h('span', { class: 'kv-val' }, v))),
        h('div', { class: 'kv-item full' },
          h('span', { class: 'kv-label', text: 'Server public key' }),
          h('span', { class: 'kv-val' },
            h('span', { class: 'mono truncate', text: server.public_key, title: server.public_key }),
            btn('Copy', () => copyText(server.public_key, 'server public key'), 'btn btn-sm btn-ghost')))));
  }

  onServerUpdateChange = renderServerCard;
  renderServerCard();

  el.replaceChildren(h('div', { class: 'page' },
    h('div', { class: 'page-head' }, h('h1', { class: 'page-h1', text: 'Settings' })),
    policyForm,
    serverCard));
}

// ---------- #/profile ----------

async function profilePage(el) {
  const twofaCard = h('section', { class: 'section-card' });
  const sessionsHost = h('div');
  const tokensHost = h('div');
  const newTokenHost = h('div');

  let pwForm = null;
  if (!me.must_setup_2fa) {
    const curPw = h('input', { class: 'input', type: 'password', autocomplete: 'current-password', required: true });
    const newPw = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
    const repPw = h('input', { class: 'input', type: 'password', autocomplete: 'new-password', required: true, minlength: 10 });
    const pwErr = h('div', { class: 'field-error', role: 'alert' });
    const pwBtn = h('button', { class: 'btn', type: 'submit', text: 'Change password' });

    pwForm = h('form', { class: 'section-card form-stack' },
      h('h2', { class: 'section-h2', text: 'Password' }),
      h('div', { class: 'form-grid' },
        field('Current password', curPw),
        field('New password', newPw, 'At least 10 characters.'),
        field('Repeat new password', repPw)),
      pwErr,
      h('div', { class: 'form-actions' }, pwBtn));

    pwForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      pwErr.textContent = '';
      if (newPw.value !== repPw.value) { pwErr.textContent = 'New passwords do not match.'; return; }
      pwBtn.disabled = true;
      const ok = await attempt(() => api('POST', '/me/password', { current: curPw.value, new: newPw.value }), pwErr);
      pwBtn.disabled = false;
      if (ok) { toast('Password changed; sign in again'); me = null; go('/login'); }
    });
  }

  function render2fa() {
    if (me.user.totp_enabled) {
      twofaCard.replaceChildren(
        h('div', { class: 'section-card-head' },
          h('h2', { class: 'section-h2', text: 'Two-factor authentication' }),
          tag('tag-ok', 'Enabled')),
        h('div', { class: 'field-hint', text: me.require_2fa
          ? 'Required by server policy and cannot be turned off.'
          : 'Sign-in requires a 6-digit code from your authenticator app.' }),
        !me.require_2fa
          ? h('div', { class: 'form-actions' }, btn('Disable 2FA', () => {
            modal('Disable two-factor authentication', (body) => {
              const pass = h('input', { class: 'input', type: 'password', autocomplete: 'current-password', required: true });
              body.append(h('p', { class: 'muted', text: 'Enter your current password to turn off two-factor authentication.' }), field('Password', pass));
              return async () => {
                await api('POST', '/me/totp/disable', { password: pass.value });
                await loadMe();
                toast('Two-factor authentication disabled');
                render2fa();
                return true;
              };
            }, 'Disable 2FA', { alert: true, danger: true });
          }, 'btn btn-danger'))
          : null);
      return;
    }

    twofaCard.replaceChildren(
      h('div', { class: 'section-card-head' },
        h('h2', { class: 'section-h2', text: 'Two-factor authentication' }),
        tag('tag-warn', 'Off')),
      h('div', { class: 'field-hint', text: 'Protect your account with an authenticator app.' }),
      h('div', { class: 'form-actions' }, btn('Set up 2FA', async () => {
        const s = await attempt(() => api('POST', '/me/totp/setup'));
        if (!s) return;
        const codeIn = h('input', { class: 'input mono', inputmode: 'numeric', autocomplete: 'one-time-code', required: true, placeholder: '123 456' });
        const err = h('div', { class: 'field-error', role: 'alert' });
        const verifyBtn = h('button', { class: 'btn btn-primary', type: 'submit', text: 'Verify and enable' });
        const setupForm = h('form', { class: 'form-stack' },
          qrImage(s.qr_svg, 'Two-factor authentication QR code'),
          h('div', { class: 'field-label', text: 'Manual entry key' }),
          copyBlock(s.secret, 'secret key'),
          field('Code from authenticator app', codeIn),
          err,
          h('div', { class: 'form-actions' },
            btn('Cancel', () => render2fa(), 'btn'),
            verifyBtn));
        setupForm.addEventListener('submit', async (ev) => {
          ev.preventDefault();
          err.textContent = '';
          const digits = codeIn.value.replace(/\s+/g, '');
          if (!/^\d{6}$/.test(digits)) {
            err.textContent = 'Enter a 6-digit authentication code.';
            codeIn.focus();
            return;
          }
          verifyBtn.disabled = true;
          const ok = await attempt(() => api('POST', '/me/totp/enable', { code: digits }), err);
          verifyBtn.disabled = false;
          if (ok) { toast('Two-factor authentication enabled'); await loadMe(); route(); }
        });
        twofaCard.replaceChildren(
          h('h2', { class: 'section-h2', text: 'Set up two-factor authentication' }),
          setupForm);
        codeIn.focus();
      }, 'btn btn-primary')));
  }

  async function loadSessions() {
    const list = await attempt(() => api('GET', '/me/sessions')) || [];
    if (!el.isConnected) return;
    sessionsHost.replaceChildren(dataTable(['Client', ['IP', 'hide-sm'], 'Started', ''], list, (s) => h('tr', {},
      h('td', {}, h('div', { class: 'tags-row' },
        h('span', { text: parseUserAgent(s.user_agent), title: s.user_agent || '' }),
        s.current ? tag('tag-primary', 'This session') : null)),
      h('td', { class: 'hide-sm mono', text: s.ip || '—' }),
      h('td', { class: 'muted', text: fmtTime(s.created_at) }),
      s.current ? h('td') : h('td', { class: 'td-actions' }, btn('End', async () => {
        if (await attempt(() => api('DELETE', '/me/sessions/' + s.id))) {
          toast('Session ended');
          loadSessions();
        }
      }, 'btn btn-sm btn-danger'))), 'No active sessions.'));
  }

  async function loadTokens() {
    const list = await attempt(() => api('GET', '/me/tokens')) || [];
    if (!el.isConnected) return;
    tokensHost.replaceChildren(dataTable(['Name', 'Created', ['Last used', 'hide-sm'], ''], list, (t) => h('tr', {},
      h('td', { text: t.name }),
      h('td', { class: 'muted', text: fmtTime(t.created_at) }),
      h('td', { class: 'hide-sm muted', text: ago(t.last_used_at) }),
      h('td', { class: 'td-actions' }, btn('Revoke', () => {
        confirmDialog('Revoke token ' + t.name + '?', 'Any script using this token will immediately lose access.', 'Revoke token', async () => {
          await api('DELETE', '/me/tokens/' + t.id);
          toast('Revoked token ' + t.name);
          loadTokens();
        });
      }, 'btn btn-sm btn-danger'))), 'No API tokens created yet.'));
  }

  function createTokenDialog() {
    modal('Create API token', (body) => {
      const name = h('input', { class: 'input', required: true, maxlength: 64, placeholder: 'backup-script' });
      body.append(field('Token name', name, 'Tokens inherit your permissions and use Authorization: Bearer <token>.'));
      return async () => {
        const r = await api('POST', '/me/tokens', { name: name.value.trim() });
        newTokenHost.replaceChildren(h('div', { class: 'callout callout-ok' },
          h('div', { class: 'callout-text' },
            h('span', { class: 'callout-title', text: 'API token created (shown once)' }),
            copyBlock(r.secret, 'API token')),
          btn('Dismiss', () => newTokenHost.replaceChildren(), 'btn btn-sm')));
        loadTokens();
        return true;
      };
    }, 'Create token');
  }

  const sessionsCard = !me.must_setup_2fa
    ? h('section', { class: 'section-card' },
      h('div', { class: 'section-card-head' },
        h('h2', { class: 'section-h2', text: 'Sessions' }),
        btn('Sign out everywhere', () => {
          confirmDialog('Sign out everywhere?', 'All active sessions will end immediately, including this one.', 'Sign out everywhere', async () => {
            await api('POST', '/auth/logout-all');
            me = null;
            go('/login');
          });
        }, 'btn btn-sm btn-danger')),
      sessionsHost)
    : null;

  const tokensCard = !me.must_setup_2fa
    ? h('section', { class: 'section-card' },
      h('div', { class: 'section-card-head' },
        h('h2', { class: 'section-h2', text: 'API tokens' }),
        btn('Create token', () => createTokenDialog(), 'btn btn-sm')),
      newTokenHost,
      tokensHost)
    : null;

  el.replaceChildren(h('div', { class: 'page' },
    h('div', { class: 'page-head' },
      h('div', { class: 'tags-row' },
        h('h1', { class: 'page-h1', text: me.user.username }),
        tag('', me.user.role))),
    twofaCard,
    pwForm,
    sessionsCard,
    tokensCard));

  render2fa();
  if (!me.must_setup_2fa) {
    await Promise.all([loadSessions(), loadTokens()]);
  }
}

// ---------- Router ----------

const PAGES = {
  '/devices': devicesPage,
  '/map': mapPage,
  '/routes': routesPage,
  '/access': accessPage,
  '/users': usersPage,
  '/audit': auditPage,
  '/settings': settingsPage,
  '/profile': profilePage,
};

async function route() {
  clearInterval(refreshTimer);
  refreshTimer = null;
  onServerUpdateChange = null;
  updateBannerHost = null;
  pageKeyHandler = null;
  pageSearchInput = null;

  const { path, params } = parseHash();
  if (path === '/login') return loginPage();
  if (path === '/setup') return setupPage(params);
  if (path === '/register') return registerPage(params);

  if (!me && !(await loadMe())) return go('/login');
  if (me.must_setup_2fa && path !== '/profile') return go('/profile');

  const resolvedPath = PAGES[path] ? path : '/devices';
  const content = h('div');
  shell(resolvedPath, content);
  await PAGES[resolvedPath](content, params);
}

window.addEventListener('hashchange', route);
route();
