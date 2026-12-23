/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// Archive: a month calendar and the 24 hours of the selected day, each with
// its state (archived, signed, waiting for a timestamp, being written, no
// file), its download and an on-demand integrity check.

import { api } from '../api.js';
import {
  h, icon, alertBox, emptyState, toast, download, openDialog, spinner, badge, copyButton,
  fmtInt, fmtBytes, fmtServerTime, fmtLongDate, monthName, serverNowWall, wallDateKey,
} from '../util.js';

const STATUS = {
  archived: { label: 'Arşivlendi', kind: 'good', icon: 'shield', desc: 'Zaman damgalı ve ZIP arşivinde' },
  signed: { label: 'İmzalandı', kind: 'good', icon: 'check', desc: 'Zaman damgası alındı, arşive taşınmayı bekliyor' },
  pending: { label: 'İmza bekliyor', kind: 'warn', icon: 'clock', desc: 'Saat kapandı, zaman damgası bekleniyor' },
  active: { label: 'Yazılıyor', kind: 'info', icon: 'activity', desc: 'Bu saatin kayıtları şu anda yazılıyor' },
  missing: { label: 'Kayıt yok', kind: null, icon: null, desc: 'Dosya yok: o saatte trafik gelmemiş ya da saklama süresi dolmuş' },
  future: { label: 'Henüz gelmedi', kind: null, icon: null, desc: 'Bu saat henüz başlamadı' },
};
const LEGEND = ['archived', 'signed', 'pending', 'active', 'missing'];
const TSA = {
  rfc3161: ['FreeTSA', 'RFC 3161 zaman damgası (.tsr)'],
  zamane: ['Zamane', 'TÜBİTAK Zamane zaman damgası (.zd)'],
};
const CHECK_NAMES = { file: 'Dosya', meta: 'Meta dosyası', chain: 'Hash zinciri', timestamp: 'Zaman damgası' };
const DOW = ['Pzt', 'Sal', 'Çar', 'Per', 'Cum', 'Cmt', 'Paz'];

const pad = (n) => String(n).padStart(2, '0');

export function mount(root, params, ctx) {
  const today = wallDateKey(serverNowWall());
  const state = { date: null, year: 0, month: 0, days: new Map(), dayReq: 0, monthReq: 0 };

  // -------------------------------------------------------------------------
  // Calendar
  // -------------------------------------------------------------------------

  const calTitle = h('div', { class: 'calendar-title', 'aria-live': 'polite' });
  const calGrid = h('div', { class: 'calendar', role: 'group', 'aria-label': 'Gün seçin' });
  const calCard = h('section', { class: 'card calendar-card' },
    h('div', { class: 'card-body' },
      h('div', { class: 'calendar-head' },
        h('button', { class: 'btn btn-icon btn-ghost btn-sm', type: 'button', 'aria-label': 'Önceki ay', onclick: () => shiftMonth(-1) }, icon('chevron-left')),
        calTitle,
        h('button', { class: 'btn btn-icon btn-ghost btn-sm', type: 'button', 'aria-label': 'Sonraki ay', onclick: () => shiftMonth(1) }, icon('chevron-right'))),
      calGrid,
      h('div', { class: 'legend' },
        h('span', { class: 'legend-item' }, h('span', { class: 'dot dot-archive' }), 'Arşiv var'),
        h('span', { class: 'legend-item' }, h('span', { class: 'dot dot-log' }), 'Arşivlenmemiş dosya var')),
      h('div', { class: 'form-actions calendar-actions' }, h('button', {
        class: 'btn btn-secondary btn-sm', type: 'button', onclick: () => select(today),
      }, icon('calendar', 'icon-sm'), 'Bugün'))));

  const dayCard = h('section', { class: 'card day-card' });
  root.append(
    h('div', { class: 'page-head' }, h('p', {
      text: 'Her saatlik log dosyası saat kapandığında zaman damgasıyla imzalanır ve ZIP arşivine taşınır. ' +
        'Buradan bir günün saatlerini görebilir, arşivleri indirebilir ve bütünlüklerini doğrulayabilirsiniz.',
    })),
    h('div', { class: 'archive-layout' }, calCard, dayCard));

  function shiftMonth(delta) {
    let m = state.month + delta;
    let y = state.year;
    if (m < 0) { m = 11; y--; }
    if (m > 11) { m = 0; y++; }
    loadMonth(y, m);
  }

  async function loadMonth(y, m) {
    state.year = y;
    state.month = m;
    calTitle.textContent = `${monthName(m)} ${y}`;
    const req = ++state.monthReq;
    drawCalendar();
    try {
      const data = await api(`/api/archive/days?month=${y}-${pad(m + 1)}`);
      if (req !== state.monthReq) return;
      state.days = new Map(data.days.map((d) => [d.day, d]));
    } catch (err) {
      if (req !== state.monthReq) return;
      state.days = new Map();
      toast(err.message, 'error');
    }
    drawCalendar();
  }

  function drawCalendar() {
    const { year: y, month: m } = state;
    const offset = (new Date(Date.UTC(y, m, 1)).getUTCDay() + 6) % 7;
    const count = new Date(Date.UTC(y, m + 1, 0)).getUTCDate();
    const cells = DOW.map((d) => h('div', { class: 'dow', 'aria-hidden': 'true', text: d }));
    for (let i = 0; i < offset; i++) cells.push(h('span', { class: 'day is-other', 'aria-hidden': 'true' }));
    for (let d = 1; d <= count; d++) {
      const key = `${y}-${pad(m + 1)}-${pad(d)}`;
      const info = state.days.get(d);
      const future = key > today;
      const desc = info
        ? [info.archives ? `${info.archives} arşiv` : '', info.logs ? `${info.logs} arşivlenmemiş dosya` : ''].filter(Boolean).join(', ')
        : 'kayıt yok';
      cells.push(h('button', {
        class: `day${key === today ? ' is-today' : ''}${future ? ' is-future' : ''}`,
        type: 'button',
        disabled: future,
        'aria-pressed': String(key === state.date),
        'aria-label': `${d} ${monthName(m)}: ${desc}`,
        title: desc,
        onclick: () => select(key),
      }, String(d), info ? h('span', { class: `dot ${info.logs ? 'dot-log' : 'dot-archive'}` }) : null));
    }
    calGrid.replaceChildren(...cells);
  }

  // -------------------------------------------------------------------------
  // Day
  // -------------------------------------------------------------------------

  function select(key) {
    ctx.setParams(new URLSearchParams({ date: key }));
    show(key);
  }

  function show(key) {
    state.date = key;
    const [y, m] = key.split('-').map(Number);
    if (y !== state.year || m - 1 !== state.month) loadMonth(y, m - 1);
    else drawCalendar();
    loadDay();
  }

  async function loadDay() {
    const key = state.date;
    const req = ++state.dayReq;
    dayCard.classList.add('is-loading');
    if (!dayCard.firstChild) dayCard.append(h('div', { class: 'page-loading' }, spinner(), 'Yükleniyor…'));
    let data;
    try {
      data = await api(`/api/archive?date=${key}`);
    } catch (err) {
      if (req !== state.dayReq) return;
      dayCard.classList.remove('is-loading');
      dayCard.replaceChildren(h('div', { class: 'card-body' }, alertBox('error', 'Gün bilgisi alınamadı.', err.message)));
      return;
    }
    if (req !== state.dayReq) return;
    dayCard.classList.remove('is-loading');
    renderDay(key, data);
  }

  function renderDay(key, data) {
    const hours = data.hours;
    const chips = LEGEND.filter((s) => data.counts[s]).map((s) =>
      badge(STATUS[s].kind, `${data.counts[s]} ${STATUS[s].label.toLocaleLowerCase('tr')}`, STATUS[s].icon));

    const strip = h('ol', { class: 'hour-strip', 'aria-label': 'Saatlerin durumu' },
      hours.map((x) => h('li', {
        class: `st-${x.status}`,
        title: `${pad(x.hour)}:00 – ${STATUS[x.status].label}`,
      }, h('span', { class: 'sr-only', text: `${pad(x.hour)}:00 ${STATUS[x.status].label}` }))));
    const axis = h('div', { class: 'hour-axis', 'aria-hidden': 'true' }, hours.map((x) => h('span', { text: pad(x.hour) })));
    const legend = h('div', { class: 'legend' }, LEGEND.map((s) =>
      h('span', { class: 'legend-item' }, h('span', { class: `swatch st-${s}` }), STATUS[s].label)));

    const anyFile = hours.some((x) => x.status !== 'missing' && x.status !== 'future');
    const table = anyFile
      ? h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('caption', { class: 'sr-only', text: `${fmtLongDate(key)} saatleri` }),
        h('thead', {}, h('tr', {},
          h('th', { scope: 'col', text: 'Saat' }),
          h('th', { scope: 'col', text: 'Durum' }),
          h('th', { scope: 'col', class: 'num', text: 'Kayıt' }),
          h('th', { scope: 'col', class: 'num', text: 'Boyut' }),
          h('th', { scope: 'col', class: 'hide-sm', text: 'Damga' }),
          h('th', { scope: 'col', class: 'hide-md', text: 'Saat özeti' }),
          h('th', { scope: 'col', class: 'num', text: 'İşlemler' }))),
        h('tbody', {}, hours.filter((x) => x.status !== 'future').map((x) => hourRow(key, x)))))
      : h('div', { class: 'card-body' }, emptyState('archive', 'Bu gün için dosya yok',
        key > today ? 'Bu gün henüz gelmedi.' : 'O gün exporter veri göndermemiş ya da dosyalar saklama süresi dolduğu için silinmiş olabilir.'));

    dayCard.replaceChildren(
      h('div', { class: 'card-head' },
        h('div', {}, h('h2', { class: 'card-title', text: fmtLongDate(key) }),
          h('div', { class: 'card-sub', text: `${fmtInt(data.records)} kayıt (kapanmış saatler)` })),
        h('span', { class: 'spacer' }),
        h('div', { class: 'day-stats' }, chips),
        h('button', { class: 'btn btn-icon btn-ghost btn-sm', type: 'button', 'aria-label': 'Yenile', title: 'Yenile', onclick: loadDay }, icon('refresh'))),
      h('div', { class: 'card-body' }, strip, axis, legend),
      table);
  }

  function hourRow(key, x) {
    const st = STATUS[x.status];
    const hasFile = !['missing', 'future'].includes(x.status);
    const label = `${pad(x.hour)}:00–${pad(x.hour)}:59`;
    const actions = [];
    if (hasFile) {
      const from = `${key}T${pad(x.hour)}:00:00`;
      const to = `${key}T${pad(x.hour)}:59:59`;
      actions.push(h('a', {
        class: 'btn btn-icon btn-ghost btn-sm', href: `#/search?from=${from}&to=${to}`,
        title: 'Bu saatin kayıtlarını görüntüle', 'aria-label': `${label} kayıtlarını görüntüle`,
      }, icon('search', 'icon-sm')));
    }
    // An hour written again after it was archived (e.g. the clock was set
    // back) has more than one archive: NAME.zip, NAME_2.zip, ...
    const archives = x.archives || 0;
    for (let part = 1; part <= archives; part++) {
      const name = part === 1 ? x.archive : x.archive.replace(/\.zip$/, `_${part}.zip`);
      actions.push(h('button', {
        class: `btn btn-ghost btn-sm${archives > 1 ? '' : ' btn-icon'}`, type: 'button', title: `${name} dosyasını indir`,
        'aria-label': archives > 1 ? `${label} arşivini indir, ${part}. parça` : `${label} arşivini indir`,
        onclick: () => downloadArchive(key, x.hour, part),
      }, icon('download', 'icon-sm'), archives > 1 ? String(part) : null));
    }
    if (['archived', 'signed', 'pending'].includes(x.status) || archives > 0) {
      actions.push(h('button', {
        class: 'btn btn-secondary btn-sm', type: 'button', title: 'Hash zincirini ve zaman damgasını doğrula',
        onclick: () => verify(key, x.hour),
      }, icon('shield', 'icon-sm'), 'Doğrula'));
    }
    return h('tr', { class: hasFile ? null : 'is-dim' },
      h('td', { class: 'mono nowrap', text: label }),
      h('td', { title: x.closed_at ? `${st.desc} · dosya kapanışı ${fmtServerTime(x.closed_at)}` : st.desc },
        h('div', { class: 'badges' },
          st.kind || st.icon ? badge(st.kind, st.label, st.icon) : h('span', { class: 'faint', text: st.label }),
          extraArchives(x))),
      h('td', { class: 'num', text: x.records != null ? fmtInt(x.records) : '—' }),
      h('td', { class: 'num nowrap', text: x.size ? fmtBytes(x.size) : '—' }),
      h('td', { class: 'hide-sm nowrap', title: TSA[x.tsa]?.[1] || null, text: TSA[x.tsa]?.[0] || '—' }),
      h('td', { class: 'hide-md' }, x.hour_hash
        ? h('span', { class: 'hash' }, h('code', { title: `SHA-256 hash zinciri sonu: ${x.hour_hash}`, text: `${x.hour_hash.slice(0, 10)}…` }), copyButton(x.hour_hash, 'Saat özetini kopyala'))
        : h('span', { class: 'faint', text: '—' })),
      h('td', {}, h('div', { class: 'row-actions' }, actions)));
  }

  // Archives beyond the one the status describes.
  function extraArchives(x) {
    const extra = (x.archives || 0) - (x.status === 'archived' ? 1 : 0);
    if (extra < 1) return null;
    const text = x.status === 'archived' ? `${x.archives} arşiv` : `+${extra} arşiv`;
    return h('span', {
      class: 'badge badge-outline',
      title: 'Bu saatin kayıtları birden fazla dosyada: saat arşivlendikten sonra aynı saate yeniden kayıt yazılmış (ör. sistem saati geri alınmış). Arama ve doğrulama hepsini kapsar.',
    }, text);
  }

  async function downloadArchive(key, hour, part) {
    try {
      await api('/api/session');
      download(`/api/download?date=${key}&hour=${hour}${part > 1 ? `&part=${part}` : ''}`);
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // -------------------------------------------------------------------------
  // Verification
  // -------------------------------------------------------------------------

  async function verify(key, hour) {
    const closeBtn = h('button', { class: 'btn btn-secondary', type: 'button' }, 'Kapat');
    const dlg = openDialog({
      title: `Doğrulama · ${fmtLongDate(key)}, ${pad(hour)}:00`,
      content: [h('div', { class: 'page-loading', role: 'status' }, spinner(), 'Hash zinciri ve zaman damgası doğrulanıyor…')],
      actions: [closeBtn],
    });
    closeBtn.addEventListener('click', dlg.close);
    let res;
    try {
      res = await api('/api/verify', { method: 'POST', body: { date: key, hour } });
    } catch (err) {
      dlg.body.replaceChildren(alertBox(err.status === 429 ? 'warn' : 'error', 'Doğrulama yapılamadı.', err.message));
      return;
    }
    const warned = res.reports.some((r) => r.checks.some((c) => c.status === 'WARN'));
    const summary = !res.ok
      ? alertBox('error', 'Doğrulama başarısız.', 'Dosya ile kayıtlı özet veya zaman damgası uyuşmuyor. Ayrıntılar aşağıda.')
      : warned
        ? alertBox('warn', 'Uyarılarla doğrulandı.', 'Hash zinciri tutarlı; aşağıdaki uyarıları inceleyin.')
        : alertBox('good', 'Doğrulandı.', 'Dosya, zaman damgası alındığı andan beri değiştirilmemiş.');
    const reports = res.reports.map((r) => h('div', { class: 'verify-report' },
      h('h3', {}, h('span', { class: 'mono', text: r.file }),
        r.source && r.source !== r.file ? h('span', { class: 'muted small', text: `(${r.source})` }) : null,
        badge(r.ok ? 'good' : 'crit', r.ok ? 'Geçti' : 'Başarısız', r.ok ? 'check' : 'x')),
      h('ul', { class: 'checks' }, r.checks.map((c) => h('li', {},
        checkIcon(c.status),
        h('div', {}, h('div', {}, h('strong', { text: CHECK_NAMES[c.name] || c.name }), ' ', h('span', { class: 'muted small', text: checkLabel(c.status) })),
          h('div', { class: 'detail', text: c.detail })))))));
    dlg.body.replaceChildren(summary, ...reports,
      h('p', { class: 'small faint', text: `${fmtInt(res.elapsed_ms)} ms · Komut satırından: netio.logger verify <dosya>` }));
  }

  // -------------------------------------------------------------------------
  // Start
  // -------------------------------------------------------------------------

  function load(p) {
    const d = p.get('date');
    show(/^\d{4}-\d{2}-\d{2}$/.test(d || '') ? d : today);
  }
  load(params);
  return { update: load };
}

function checkIcon(status) {
  if (status === 'OK') return h('span', { class: 'kpi-state good' }, icon('ok'));
  if (status === 'WARN') return h('span', { class: 'kpi-state warn' }, icon('alert'));
  return h('span', { class: 'kpi-state crit' }, icon('error'));
}

function checkLabel(status) {
  return status === 'OK' ? 'tamam' : status === 'WARN' ? 'uyarı' : 'hata';
}
