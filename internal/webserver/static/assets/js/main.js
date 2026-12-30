/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// App shell: session, navigation, theme and the hash router. Each page is a
// module under pages/ exporting mount(container, params, ctx), which returns
// an object with optional update(params) and unmount().

import { api, ApiError } from './api.js';
import { h, hydrateIcons, icon, setServerClock, toast, alertBox, spinner } from './util.js';

const ROUTES = {
  search: { title: 'Kayıt arama', load: () => import('./pages/search.js') },
  who: { title: 'Kim kullanıyordu?', load: () => import('./pages/who.js') },
  dhcp: { title: 'DHCP kayıtları', dhcp: true, load: () => import('./pages/dhcp.js') },
  archive: { title: 'Arşiv', load: () => import('./pages/archive.js') },
  status: { title: 'Sistem durumu', load: () => import('./pages/status.js') },
  settings: { title: 'Ayarlar', load: () => import('./pages/settings.js') },
  users: { title: 'Kullanıcılar', admin: true, load: () => import('./pages/users.js') },
  audit: { title: 'Denetim kaydı', admin: true, load: () => import('./pages/audit.js') },
};

const isAdmin = () => ctx.session?.role === 'admin';

const ctx = {
  session: null,
  /** Puts params in the URL for the current page without reloading it. */
  setParams(params, { replace = false } = {}) {
    const qs = params.toString();
    const hash = `#/${current?.name || 'search'}${qs ? '?' + qs : ''}`;
    if (hash === location.hash) return;
    lastHash = hash;
    history[replace ? 'replaceState' : 'pushState'](null, '', hash);
  },
  setWarnings,
};

let current = null; // {name, instance}
let lastHash = null;
let navSeq = 0;

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const i = raw.indexOf('?');
  const name = i < 0 ? raw : raw.slice(0, i);
  return { name, params: new URLSearchParams(i < 0 ? '' : raw.slice(i + 1)) };
}

async function route() {
  if (location.hash === lastHash) return;
  let { name, params } = parseHash();
  const r = ROUTES[name];
  if (!r || (r.admin && !isAdmin()) || (r.dhcp && !ctx.session?.dhcp)) {
    name = 'search';
    history.replaceState(null, '', '#/search');
  }
  lastHash = location.hash;

  if (current && current.name === name && current.instance.update) {
    current.instance.update(params);
    return;
  }
  current?.instance.unmount?.();
  current = null;

  const seq = ++navSeq;
  const route = ROUTES[name];
  document.title = `${route.title} · netio.logger`;
  document.getElementById('page-title').textContent = route.title;
  for (const a of document.querySelectorAll('.nav-link')) {
    if (a.dataset.route === name) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  }
  closeSidebar();

  const main = document.getElementById('main');
  main.replaceChildren(h('div', { class: 'page-loading', role: 'status' }, spinner(), 'Yükleniyor…'));
  let mod;
  try {
    mod = await route.load();
  } catch (err) {
    main.replaceChildren(alertBox('error', 'Sayfa yüklenemedi.', String(err.message || err)));
    return;
  }
  if (seq !== navSeq) return;
  const container = h('div', { class: 'page' });
  main.replaceChildren(container);
  current = { name, instance: mod.mount(container, params, ctx) || {} };
}

// ---------------------------------------------------------------------------
// Sidebar (drawer on small screens)
// ---------------------------------------------------------------------------

function openSidebar() {
  document.getElementById('sidebar').classList.add('is-open');
  document.getElementById('scrim').hidden = false;
  document.getElementById('menu-btn').setAttribute('aria-expanded', 'true');
}

function closeSidebar() {
  document.getElementById('sidebar').classList.remove('is-open');
  document.getElementById('scrim').hidden = true;
  document.getElementById('menu-btn').setAttribute('aria-expanded', 'false');
}

// ---------------------------------------------------------------------------
// Theme
// ---------------------------------------------------------------------------

const THEMES = {
  system: { next: 'light', icon: 'monitor', label: 'Tema: sistem' },
  light: { next: 'dark', icon: 'sun', label: 'Tema: açık' },
  dark: { next: 'system', icon: 'moon', label: 'Tema: koyu' },
};

function renderThemeButton() {
  const btn = document.getElementById('theme-btn');
  const t = THEMES[window.netioTheme.get()];
  btn.replaceChildren(icon(t.icon));
  btn.title = `${t.label} (değiştirmek için tıklayın)`;
  btn.setAttribute('aria-label', `${t.label}. Değiştir`);
}

// ---------------------------------------------------------------------------
// Warnings badge in the navigation
// ---------------------------------------------------------------------------

function setWarnings(warnings) {
  const el = document.getElementById('nav-warnings');
  const errors = warnings.filter((w) => w.level === 'error').length;
  const warns = warnings.filter((w) => w.level === 'warn').length;
  const n = errors + warns;
  el.hidden = n === 0;
  el.textContent = String(n);
  el.classList.toggle('is-warn', errors === 0);
  el.title = `${errors} hata, ${warns} uyarı`;
}

async function loadWarnings() {
  try {
    const st = await api('/api/status', { background: true });
    setWarnings(st.warnings || []);
  } catch {
    /* the status page shows the error */
  }
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

async function logout() {
  if (ctx.session?.method === 'basic') {
    toast('Tarayıcı Basic kimlik doğrulaması ile giriş yapılmış; çıkmak için tarayıcıyı kapatın.', 'info', 7000);
    return;
  }
  try {
    await api('/api/logout', { method: 'POST', body: {} });
  } catch (err) {
    if (!(err instanceof ApiError) || err.status !== 401) {
      toast(err.message, 'error');
      return;
    }
  }
  location.assign('/login');
}

async function start() {
  hydrateIcons();
  renderThemeButton();
  document.addEventListener('netio-theme', renderThemeButton);
  document.getElementById('theme-btn').addEventListener('click', () => {
    window.netioTheme.set(THEMES[window.netioTheme.get()].next);
  });
  document.getElementById('menu-btn').addEventListener('click', openSidebar);
  document.getElementById('scrim').addEventListener('click', closeSidebar);
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') closeSidebar();
  });
  document.getElementById('logout-btn').addEventListener('click', logout);
  document.querySelector('.nav').addEventListener('click', (e) => {
    if (e.target.closest('.nav-link')) {
      // Move focus to the content after the page is drawn.
      setTimeout(() => document.getElementById('main').focus({ preventScroll: true }), 0);
    }
  });

  let session;
  try {
    session = await api('/api/session');
  } catch (err) {
    if (err.status === 401) return; // redirected to the login page
    document.getElementById('main').replaceChildren(alertBox('error', 'Sunucuya bağlanılamadı.', err.message));
    return;
  }
  ctx.session = session;
  setServerClock(session.server_time);
  document.getElementById('system-id').textContent = session.system_id;
  document.getElementById('app-version').textContent = `Sürüm ${session.version}`;
  document.getElementById('footer-version').textContent = session.version;
  document.getElementById('user-name').textContent = session.user;
  document.getElementById('user-avatar').textContent = (session.user || '?').slice(0, 1);
  const role = session.role === 'admin' ? 'yönetici' : 'operatör';
  document.getElementById('user-chip').title =
    session.method === 'basic' ? `${session.user}, ${role} (Basic kimlik doğrulama)` : `${session.user}, ${role} (oturum)`;
  for (const el of document.querySelectorAll('[data-admin]')) el.hidden = !isAdmin();
  for (const el of document.querySelectorAll('[data-dhcp]')) el.hidden = !session.dhcp;

  window.addEventListener('hashchange', route);
  window.addEventListener('popstate', route);
  await route();
  loadWarnings();
}

start();
