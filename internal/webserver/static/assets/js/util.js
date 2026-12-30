/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// Shared helpers: DOM building, icons, formatting, the server clock, toasts
// and dialogs. Text from the server is always inserted as text, never as HTML.

// ---------------------------------------------------------------------------
// DOM
// ---------------------------------------------------------------------------

/**
 * h('button', {class: 'btn', onclick: fn}, 'Label', icon('x'))
 * Attributes: class, text, dataset, on<event> (function), boolean true sets
 * an empty attribute, null/undefined/false skips it.
 */
export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v == null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
  }
  appendChildren(el, children);
  return el;
}

export function appendChildren(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c == null || c === false) continue;
    el.append(c instanceof Node ? c : String(c));
  }
  return el;
}

export function clear(el) {
  el.replaceChildren();
  return el;
}

// ---------------------------------------------------------------------------
// Icons (24×24 stroke icons drawn for this UI; constant markup only)
// ---------------------------------------------------------------------------

const ICONS = {
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  archive: '<rect x="3" y="4" width="18" height="4" rx="1"/><path d="M5 8v11a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8"/><path d="M10 12h4"/>',
  activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  sliders: '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>',
  server: '<rect x="2" y="3" width="20" height="8" rx="2"/><rect x="2" y="13" width="20" height="8" rx="2"/><path d="M6 7h.01M6 17h.01"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>',
  moon: '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>',
  monitor: '<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>',
  logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><path d="m16 17 5-5-5-5"/><path d="M21 12H9"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
  shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>',
  refresh: '<path d="M21 12a9 9 0 0 1-15 6.7L3 16"/><path d="M3 12a9 9 0 0 1 15-6.7L21 8"/><path d="M21 3v5h-5"/><path d="M3 21v-5h5"/>',
  'chevron-left': '<path d="m15 18-6-6 6-6"/>',
  'chevron-right': '<path d="m9 18 6-6-6-6"/>',
  'chevrons-left': '<path d="m11 17-5-5 5-5M18 17l-5-5 5-5"/>',
  'chevrons-right': '<path d="m13 17 5-5-5-5M6 17l5-5-5-5"/>',
  'chevron-down': '<path d="m6 9 6 6 6-6"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  alert: '<path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><path d="M12 9v4M12 17h.01"/>',
  error: '<circle cx="12" cy="12" r="10"/><path d="M12 8v4M12 16h.01"/>',
  info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4M12 8h.01"/>',
  ok: '<circle cx="12" cy="12" r="10"/><path d="m8 12 3 3 5-5"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  clock: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
  file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/>',
  copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/>',
  eye: '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  'eye-off': '<path d="M9.9 4.24A9.1 9.1 0 0 1 12 4c6.5 0 10 8 10 8a18.5 18.5 0 0 1-2.16 3.19M6.6 6.6A18.4 18.4 0 0 0 2 12s3.5 8 10 8a9.7 9.7 0 0 0 5.4-1.6"/><path d="M14.12 14.12a3 3 0 1 1-4.24-4.24"/><path d="m2 2 20 20"/>',
  filter: '<path d="M22 3H2l8 9.46V19l4 2v-8.54L22 3z"/>',
  calendar: '<rect x="3" y="4" width="18" height="18" rx="2"/><path d="M16 2v4M8 2v4M3 10h18"/>',
  disk: '<ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14c0 1.66 4 3 9 3s9-1.34 9-3V5"/><path d="M3 12c0 1.66 4 3 9 3s9-1.34 9-3"/>',
  stamp: '<path d="M5 22h14"/><path d="M19.27 13.73A2.5 2.5 0 0 0 17.5 13h-11A2.5 2.5 0 0 0 4 15.5V17a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-1.5c0-.66-.26-1.3-.73-1.77z"/><path d="M14 13V8.5C14 7 15 7 15 5a3 3 0 0 0-6 0c0 2 1 2 1 3.5V13"/>',
  router: '<rect x="2" y="14" width="20" height="8" rx="2"/><path d="M6.01 18H6M10.01 18H10M15 10v4M17.84 7.17a4 4 0 0 0-5.66 0M20.66 4.34a8 8 0 0 0-11.31 0"/>',
  list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/>',
  table: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18"/>',
  key: '<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6M15.5 7.5l3 3L22 7l-3-3"/>',
  book: '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20V2H6.5A2.5 2.5 0 0 0 4 4.5v15z"/><path d="M4 19.5A2.5 2.5 0 0 0 6.5 22H20v-5"/>',
  external: '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><path d="M15 3h6v6M10 14 21 3"/>',
  target: '<circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/>',
  package: '<path d="m7.5 4.27 9 5.15"/><path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="m3.3 7 8.7 5 8.7-5M12 22V12"/>',
  users: '<circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 14 0"/><path d="M16 3.13a4 4 0 0 1 0 7.75M22 21a7 7 0 0 0-5-6.7"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5M12 7v5l4 2"/>',
  bell: '<path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/>',
  network: '<rect x="9" y="2" width="6" height="6" rx="1"/><rect x="2" y="16" width="6" height="6" rx="1"/><rect x="16" y="16" width="6" height="6" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3M12 12V8"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  trash: '<path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>',
  edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4z"/>',
  cloud: '<path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9z"/>',
  coins: '<circle cx="8" cy="8" r="6"/><path d="M18.09 10.37A6 6 0 1 1 10.34 18M7 6h1v4M16.71 13.88l.7.71-2.82 2.82"/>',
  pause: '<rect x="6" y="4" width="4" height="16" rx="1"/><rect x="14" y="4" width="4" height="16" rx="1"/>',
};

const SVG_NS = 'http://www.w3.org/2000/svg';

export function icon(name, cls = '') {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('class', ('icon ' + cls).trim());
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('focusable', 'false');
  svg.innerHTML = ICONS[name] || ICONS.info;
  return svg;
}

/** Replaces every <span data-icon="name"> below root with the icon. */
export function hydrateIcons(root = document) {
  for (const el of root.querySelectorAll('[data-icon]')) {
    el.replaceWith(icon(el.dataset.icon, el.dataset.iconClass || ''));
  }
}

export function svg(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v == null) continue;
    if (k === 'text') el.textContent = v;
    else el.setAttribute(k, String(v));
  }
  return el;
}

// ---------------------------------------------------------------------------
// Numbers
// ---------------------------------------------------------------------------

const intFmt = new Intl.NumberFormat('tr-TR');
const dec1Fmt = new Intl.NumberFormat('tr-TR', { maximumFractionDigits: 1 });
const compactFmt = new Intl.NumberFormat('tr-TR', { notation: 'compact', maximumFractionDigits: 1 });

export const fmtInt = (n) => (n == null || Number.isNaN(n) ? '—' : intFmt.format(n));
export const fmtDec = (n) => (n == null || Number.isNaN(n) ? '—' : dec1Fmt.format(n));
export const fmtCompact = (n) => (n == null || Number.isNaN(n) ? '—' : n < 10000 ? intFmt.format(Math.round(n)) : compactFmt.format(n));

/** A rate per second: one decimal under 100, whole numbers above. */
export function fmtRate(n) {
  if (n == null || Number.isNaN(n)) return '—';
  if (n >= 10000) return compactFmt.format(n);
  return n < 100 ? dec1Fmt.format(n) : intFmt.format(Math.round(n));
}

export function fmtBytes(n) {
  if (n == null || Number.isNaN(n)) return '—';
  if (n < 1024) return `${intFmt.format(n)} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let v = n;
  let i = -1;
  do {
    v /= 1024;
    i++;
  } while (v >= 1024 && i < units.length - 1);
  return `${dec1Fmt.format(v)} ${units[i]}`;
}

export const fmtPercent = (n) => `%${dec1Fmt.format(n)}`;

/** Seconds as "3 g 4 sa", "4 sa 12 dk", "12 dk", "45 sn". */
export function fmtDuration(sec) {
  if (sec == null || Number.isNaN(sec)) return '—';
  sec = Math.max(0, Math.round(sec));
  const d = Math.floor(sec / 86400);
  const hh = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d} g ${hh} sa`;
  if (hh > 0) return `${hh} sa ${m} dk`;
  if (m > 0) return `${m} dk`;
  return `${sec} sn`;
}

/** Parses a Go duration such as "1m0s" or "1h30m" into seconds. */
export function parseGoDuration(s) {
  let total = 0;
  const re = /(\d+(?:\.\d+)?)(h|ms|m|s)/g;
  let m;
  while ((m = re.exec(s || '')) !== null) {
    const v = parseFloat(m[1]);
    total += m[2] === 'h' ? v * 3600 : m[2] === 'm' ? v * 60 : m[2] === 's' ? v : v / 1000;
  }
  return total;
}

// ---------------------------------------------------------------------------
// Server clock. The log files and every time field in the UI use the
// server's local time, which can differ from the browser's.
// ---------------------------------------------------------------------------

const clock = { skewMs: 0, offsetMin: -new Date().getTimezoneOffset() };

/** Calibrates from an RFC 3339 server time such as 2026-03-06T12:30:00+03:00. */
export function setServerClock(rfc3339) {
  const t = Date.parse(rfc3339);
  if (Number.isNaN(t)) return;
  clock.skewMs = t - Date.now();
  const m = /([+-])(\d{2}):(\d{2})$/.exec(rfc3339);
  clock.offsetMin = m ? (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3])) : 0;
}

export function serverOffsetLabel() {
  const o = clock.offsetMin;
  const sign = o < 0 ? '−' : '+';
  const a = Math.abs(o);
  return `UTC${sign}${pad(Math.floor(a / 60))}:${pad(a % 60)}`;
}

const pad = (n, w = 2) => String(n).padStart(w, '0');

/**
 * A "wall" value is a Date whose UTC fields hold the server's local clock
 * time. It is only used for formatting and arithmetic, never as an instant.
 */
export function serverNowWall() {
  return new Date(Date.now() + clock.skewMs + clock.offsetMin * 60000);
}

/** An instant (Date, milliseconds or RFC 3339 string) as a wall Date. */
export function toWall(instant) {
  return new Date(toMs(instant) + clock.offsetMin * 60000);
}

function toMs(instant) {
  if (instant instanceof Date) return instant.getTime();
  if (typeof instant === 'number') return instant;
  return Date.parse(instant);
}

/** Wall Date → "2026-03-06T07:00:00", the value of an <input type=datetime-local>. */
export function wallToInput(w) {
  return `${w.getUTCFullYear()}-${pad(w.getUTCMonth() + 1)}-${pad(w.getUTCDate())}T${pad(w.getUTCHours())}:${pad(w.getUTCMinutes())}:${pad(w.getUTCSeconds())}`;
}

/** "2026-03-06T07:00[:00]" or "2026-03-06 07:00:00" → wall Date, or null. */
export function inputToWall(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2}))?$/.exec(String(s || '').trim());
  if (!m) return null;
  return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)));
}

export function wallDateKey(w) {
  return `${w.getUTCFullYear()}-${pad(w.getUTCMonth() + 1)}-${pad(w.getUTCDate())}`;
}

/** "06.03.2026 07:00:12" from a wall Date. */
export function fmtWall(w, { date = true, seconds = true } = {}) {
  const t = `${pad(w.getUTCHours())}:${pad(w.getUTCMinutes())}${seconds ? ':' + pad(w.getUTCSeconds()) : ''}`;
  return date ? `${pad(w.getUTCDate())}.${pad(w.getUTCMonth() + 1)}.${w.getUTCFullYear()} ${t}` : t;
}

/** Formats an instant (RFC 3339 string or Date) in server time. */
export function fmtServerTime(instant, opts) {
  if (!instant) return '—';
  const ms = toMs(instant);
  if (Number.isNaN(ms) || ms <= 0) return '—';
  return fmtWall(toWall(ms), opts);
}

/** "06.03.2026 07:00:00" from a log time string "2026-03-06 07:00:00". */
export function fmtLogTime(s) {
  const w = inputToWall(s);
  return w ? fmtWall(w) : s;
}

const rtf = new Intl.RelativeTimeFormat('tr', { numeric: 'auto' });

export function fmtAgo(instant) {
  if (!instant) return '—';
  const ms = toMs(instant);
  if (Number.isNaN(ms) || ms <= 0) return '—';
  const diff = (ms - (Date.now() + clock.skewMs)) / 1000;
  const a = Math.abs(diff);
  if (a < 45) return 'az önce';
  if (a < 3600) return rtf.format(Math.round(diff / 60), 'minute');
  if (a < 86400) return rtf.format(Math.round(diff / 3600), 'hour');
  return rtf.format(Math.round(diff / 86400), 'day');
}

export function secondsSince(instant) {
  const ms = toMs(instant);
  if (Number.isNaN(ms)) return Infinity;
  return (Date.now() + clock.skewMs - ms) / 1000;
}

const MONTHS = ['Ocak', 'Şubat', 'Mart', 'Nisan', 'Mayıs', 'Haziran', 'Temmuz', 'Ağustos', 'Eylül', 'Ekim', 'Kasım', 'Aralık'];
const DAYS = ['Pazar', 'Pazartesi', 'Salı', 'Çarşamba', 'Perşembe', 'Cuma', 'Cumartesi'];

export const monthName = (m) => MONTHS[m];
/** "6 Mart 2026, Cuma" from YYYY-MM-DD. */
export function fmtLongDate(key) {
  const [y, m, d] = key.split('-').map(Number);
  const dow = new Date(Date.UTC(y, m - 1, d)).getUTCDay();
  return `${d} ${MONTHS[m - 1]} ${y}, ${DAYS[dow]}`;
}

// ---------------------------------------------------------------------------
// Network addresses
// ---------------------------------------------------------------------------

export function endpoint(ip, port) {
  if (!ip) return '';
  if (port == null) return ip;
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

// ---------------------------------------------------------------------------
// Toasts, dialogs, clipboard
// ---------------------------------------------------------------------------

export function toast(message, kind = 'info', ms = 4500) {
  const host = document.getElementById('toasts');
  if (!host) return;
  const name = kind === 'good' ? 'ok' : kind === 'error' ? 'error' : 'info';
  const el = h('div', { class: `toast ${kind}`, role: kind === 'error' ? 'alert' : 'status' }, icon(name), h('div', { text: message }));
  host.append(el);
  setTimeout(() => el.remove(), ms);
}

let idSeq = 0;

/**
 * Returns an element id that is unique within the page, for linking
 * elements through ARIA attributes. A counter rather than a random value:
 * it cannot collide, and these ids are not secrets.
 */
export function uniqueId(prefix) {
  idSeq += 1;
  return `${prefix}-${idSeq}`;
}

/**
 * Opens a modal dialog. Returns {dialog, body, close}. The dialog is
 * removed from the page when it closes.
 */
export function openDialog({ title, content = [], actions = [], onClose } = {}) {
  const body = h('div', { class: 'dialog-body' }, content);
  const closeBtn = h('button', { class: 'btn btn-icon btn-ghost btn-sm', type: 'button', 'aria-label': 'Kapat' }, icon('x'));
  const foot = h('div', { class: 'dialog-foot' }, actions);
  const titleId = uniqueId('dlg-title');
  const dialog = h('dialog', { class: 'dialog', 'aria-labelledby': titleId },
    h('div', { class: 'dialog-head' }, h('h2', { id: titleId, text: title }), closeBtn),
    body,
    foot);
  foot.hidden = actions.length === 0;
  const close = () => dialog.open && dialog.close();
  closeBtn.addEventListener('click', close);
  dialog.addEventListener('click', (e) => {
    if (e.target === dialog) close(); // backdrop
  });
  dialog.addEventListener('close', () => {
    dialog.remove();
    onClose?.();
  });
  document.body.append(dialog);
  dialog.showModal();
  return { dialog, body, foot, close };
}

export async function copyText(text) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    /* fall through to the legacy path */
  }
  const ta = h('textarea', { class: 'sr-only', readonly: true });
  ta.value = text;
  document.body.append(ta);
  ta.select();
  let ok = false;
  try {
    ok = document.execCommand('copy');
  } catch {
    ok = false;
  }
  ta.remove();
  return ok;
}

export function copyButton(text, label = 'Kopyala') {
  return h('button', {
    class: 'btn btn-icon btn-ghost btn-sm',
    type: 'button',
    title: label,
    'aria-label': label,
    onclick: async () => {
      const ok = await copyText(text);
      toast(ok ? 'Panoya kopyalandı' : 'Kopyalanamadı', ok ? 'good' : 'error', 2000);
    },
  }, icon('copy', 'icon-sm'));
}

/** Starts a file download from a same-origin URL. */
export function download(url) {
  const a = h('a', { href: url, download: '' });
  document.body.append(a);
  a.click();
  a.remove();
}

export function spinner() {
  return h('span', { class: 'spinner', 'aria-hidden': 'true' });
}

export function emptyState(iconName, title, text) {
  return h('div', { class: 'empty' }, icon(iconName), h('strong', { text: title }), text ? h('div', { text }) : null);
}

export function alertBox(kind, title, message) {
  const ic = { error: 'error', warn: 'alert', info: 'info', good: 'ok' }[kind] || 'info';
  return h('div', { class: `alert alert-${kind}`, role: kind === 'error' ? 'alert' : null },
    icon(ic),
    h('div', { class: 'alert-body' }, title ? h('span', { class: 'alert-title', text: title }) : null, message));
}

export function badge(kind, text, iconName) {
  return h('span', { class: `badge${kind ? ' badge-' + kind : ''}` }, iconName ? icon(iconName) : null, text);
}

/**
 * Tabs: a tab list and one panel per item ({id, label, icon, panel}). The
 * arrow keys, Home and End move between the tabs. onSelect(id) runs when
 * the user picks a tab, not on select(). Returns {el, select(id), current,
 * setCount(id, n, kind, title)}.
 */
export function tabs(items, { selected, label, onSelect } = {}) {
  const base = uniqueId('tabs');
  const ids = items.map((it) => it.id);
  const parts = new Map();
  let cur = null;
  const list = h('div', { class: 'tabs', role: 'tablist', 'aria-label': label });
  const panels = items.map((it) => {
    const count = h('span', { class: 'tab-count', hidden: true });
    const tab = h('button', {
      class: 'tab', type: 'button', role: 'tab', id: `${base}-${it.id}`, 'aria-controls': `${base}-${it.id}-panel`,
    }, it.icon ? icon(it.icon) : null, h('span', { text: it.label }), count);
    const panel = h('div', { class: 'tab-panel', role: 'tabpanel', id: `${base}-${it.id}-panel`, 'aria-labelledby': tab.id }, it.panel);
    tab.addEventListener('click', () => pick(it.id));
    list.append(tab);
    parts.set(it.id, { tab, panel, count });
    return panel;
  });

  function select(id) {
    if (!parts.has(id)) id = ids[0];
    if (id === cur) return false;
    cur = id;
    for (const [key, p] of parts) {
      const on = key === id;
      p.tab.setAttribute('aria-selected', String(on));
      p.tab.tabIndex = on ? 0 : -1;
      p.panel.hidden = !on;
    }
    requestAnimationFrame(reveal);
    return true;
  }
  // On narrow screens the list scrolls: keep the selected tab in view. A
  // list that is not shown yet is revealed once it gets a size.
  function reveal() {
    const l = list.getBoundingClientRect();
    const t = parts.get(cur).tab.getBoundingClientRect();
    if (t.left < l.left) list.scrollLeft -= l.left - t.left + 16;
    else if (t.right > l.right) list.scrollLeft += t.right - l.right + 16;
  }
  new ResizeObserver(reveal).observe(list);
  function pick(id) {
    if (select(id)) onSelect?.(id);
  }
  list.addEventListener('keydown', (e) => {
    const i = ids.indexOf(cur);
    const next = { ArrowRight: ids[(i + 1) % ids.length], ArrowLeft: ids[(i - 1 + ids.length) % ids.length], Home: ids[0], End: ids[ids.length - 1] }[e.key];
    if (!next) return;
    e.preventDefault();
    pick(next);
    parts.get(next).tab.focus();
  });
  select(selected);

  return {
    el: h('div', { class: 'tabs-wrap' }, list, panels),
    select,
    get current() { return cur; },
    /** Shows n (hidden when 0) on a tab; kind is 'warn' or 'crit'. */
    setCount(id, n, kind = 'warn', title = '') {
      const p = parts.get(id);
      if (!p) return;
      p.count.hidden = !n;
      p.count.textContent = n ? String(n) : '';
      p.count.className = `tab-count${kind === 'crit' ? ' crit' : ''}`;
      p.count.title = title;
    },
  };
}
