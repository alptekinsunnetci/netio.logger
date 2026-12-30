/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// NAT lookup: which inside address used a public (post-NAT) address and port
// at a given time. The answer to most information requests for operators with
// CGNAT or any other source NAT.

import { api } from '../api.js';
import {
  h, icon, alertBox, emptyState, toast, badge, download,
  fmtInt, endpoint, fmtLogTime, serverNowWall, wallToInput, inputToWall, serverOffsetLabel,
} from '../util.js';
import { EVENTS } from './search.js';

const LOOKBACKS = [
  ['1h', '1 saat'],
  ['6h', '6 saat'],
  ['24h', '24 saat'],
  ['72h', '3 gün'],
  ['168h', '7 gün'],
];

const VERDICTS = {
  found: ['good', 'Kullanıcı bulundu'],
  conflict: ['warn', 'Birden çok aday var'],
  possible: ['info', 'Olası kullanıcı'],
  none: ['info', 'Kesin kayıt yok'],
};

export function mount(root, params, ctx) {
  const state = { controller: null, last: null };
  const field = (id, label, input, hint) => h('div', { class: 'field' },
    h('label', { for: id, text: label }), input, hint ? h('span', { class: 'field-hint', text: hint }) : null);

  const ip = h('input', { class: 'input mono', id: 'w-ip', type: 'text', placeholder: '203.0.113.10', autocomplete: 'off', spellcheck: 'false', required: true, maxlength: 64 });
  const port = h('input', { class: 'input mono', id: 'w-port', type: 'text', inputmode: 'numeric', placeholder: '40001', autocomplete: 'off', maxlength: 5 });
  const at = h('input', { class: 'input', id: 'w-time', type: 'datetime-local', step: 1, required: true });
  const lookback = h('select', { class: 'select', id: 'w-lookback' }, LOOKBACKS.map(([v, l]) => h('option', { value: v }, l)));
  lookback.value = '24h';
  const tolerance = h('input', { class: 'input', id: 'w-tol', type: 'number', min: 0, max: 300, value: 2 });
  const formError = h('div', { hidden: true });

  const form = h('form', { class: 'search-form', novalidate: true },
    h('div', { class: 'form-grid' },
      field('w-ip', 'Genel (NAT sonrası) IP', ip, 'Şikâyette veya resmî yazıda geçen adres'),
      field('w-port', 'Kaynak port', port, 'Verilmezse adresin tüm kullanıcıları listelenir'),
      field('w-time', 'Zaman', at, `Sunucu saati (${serverOffsetLabel()}); yazıdaki saat dilimine dikkat edin`),
      field('w-lookback', 'Geriye bakış', lookback, 'Port bloğu ataması bu kadar geride aranır'),
      field('w-tol', 'Tolerans (saniye)', tolerance, 'Cihaz ile istekteki saat arasındaki fark payı')),
    formError,
    h('div', { class: 'form-actions' },
      h('button', { class: 'btn btn-primary', type: 'submit' }, icon('search'), 'Sorgula'),
      h('span', { class: 'spacer' })));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    run();
  });

  const results = h('div', { class: 'stack' });
  root.append(
    h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('div', {},
        h('h2', { class: 'card-title' }, icon('target'), 'Kim kullanıyordu?'),
        h('p', { class: 'card-sub', text: 'NAT/CGNAT arkasındaki abonenin iç IP adresini, genel IP, port ve zamandan bulur. Port bloğu (PBA) kayıtları, NAT oturum olayları ve cihaz akış zamanları kullanılır.' }))),
      h('div', { class: 'card-body' }, form)),
    results);

  function params2form(p) {
    ip.value = p.get('ip') || '';
    port.value = p.get('port') || '';
    const w = inputToWall(p.get('time'));
    at.value = w ? wallToInput(w) : '';
    if (p.get('lookback')) lookback.value = p.get('lookback');
    if (p.get('tolerance')) tolerance.value = p.get('tolerance');
  }

  function query() {
    const q = new URLSearchParams();
    q.set('ip', ip.value.trim());
    if (port.value.trim()) q.set('port', port.value.trim());
    q.set('time', /T\d{2}:\d{2}$/.test(at.value) ? `${at.value}:00` : at.value);
    q.set('lookback', lookback.value);
    q.set('tolerance', String(Number(tolerance.value) || 0));
    return q;
  }

  function validate() {
    let msg = null;
    if (!ip.value.trim()) msg = 'Genel IP adresini girin.';
    else if (!inputToWall(at.value)) msg = 'Zamanı girin.';
    formError.replaceChildren(msg ? alertBox('error', null, msg) : '');
    formError.hidden = !msg;
    return !msg;
  }

  async function run({ push = true } = {}) {
    if (!validate()) return;
    const q = query();
    if (push) ctx.setParams(q);
    state.controller?.abort();
    const controller = new AbortController();
    state.controller = controller;
    results.replaceChildren(h('div', { class: 'card' }, h('div', { class: 'card-body' }, h('div', { class: 'progress' }), 'Kayıtlar taranıyor…')));
    try {
      const data = await api(`/api/nat-lookup?${q}`, { signal: controller.signal });
      state.last = data;
      render(data);
    } catch (err) {
      if (err.name === 'AbortError') return;
      results.replaceChildren(alertBox('error', 'Sorgu yapılamadı.', err.message));
    }
  }

  function searchLink(data, insideIP) {
    const p = new URLSearchParams();
    p.set('from', data.from.replace(' ', 'T'));
    p.set('to', data.to.replace(' ', 'T'));
    if (insideIP) p.set('src_ip', insideIP);
    else {
      p.set('nat_ip', data.ip);
      if (data.port >= 0) p.set('nat_port', String(data.port));
    }
    return `#/search?${p}`;
  }

  async function evidencePackage(data) {
    const p = new URLSearchParams();
    p.set('from', data.from.replace(' ', 'T'));
    p.set('to', data.to.replace(' ', 'T'));
    p.set('nat_ip', data.ip);
    if (data.port >= 0) p.set('nat_port', String(data.port));
    p.set('lookup_time', data.time.replace(' ', 'T'));
    p.set('tolerance', String(Math.round(data.tolerance_sec)));
    try {
      await api('/api/session');
      download(`/api/evidence?${p}`);
      toast('Delil paketi hazırlanıyor; indirme birazdan başlar.', 'info');
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  function dhcpCell(d) {
    if (!d) return h('td', { class: 'faint', text: ctx.session?.dhcp ? 'kayıt yok' : '—' });
    if (d.event !== 'lease') {
      return h('td', { class: 'small', title: `${d.time} · ${d.mac}`, text: `o anda kiralık değil (${d.event})` });
    }
    return h('td', { class: 'mono small', title: `${d.time} tarihli kiralama, DHCP sunucusu ${d.source}` },
      h('a', { href: `#/dhcp?${new URLSearchParams({ mac: d.mac })}`, title: 'Bu cihazın DHCP kayıtları' }, d.mac),
      d.hostname ? ` / ${d.hostname}` : '');
  }

  function render(data) {
    const [kind, title] = VERDICTS[data.verdict.status] || ['info', ''];
    const summary = h('div', { class: 'results-summary' },
      h('span', {}, h('strong', { text: fmtInt(data.matches) }), ' eşleşen kayıt'),
      h('span', { text: `${fmtLogTime(data.from)} – ${fmtLogTime(data.to)}` }),
      h('span', { text: `${fmtInt(data.files_read)} dosya okundu${data.files_skipped ? `, ${fmtInt(data.files_skipped)} saat dizinden atlandı` : ''}` }),
      h('span', { class: 'faint', text: `${fmtInt(data.elapsed_ms)} ms` }));

    const actions = h('div', { class: 'form-actions' },
      h('a', { class: 'btn btn-secondary', href: searchLink(data) }, icon('search'), 'Kayıt aramada aç'),
      h('button', { class: 'btn btn-secondary', type: 'button', onclick: () => evidencePackage(data) }, icon('package'), 'Delil paketi indir'));

    const parts = [
      h('section', { class: 'card' }, h('div', { class: 'card-body stack' },
        alertBox(kind, title, data.verdict.message),
        data.truncated ? alertBox('warn', null, 'Çok fazla eşleşme var; yalnızca ilk kayıtlar değerlendirildi. Port girerek veya geriye bakışı kısaltarak daraltın.') : null,
        summary, actions)),
    ];

    if (data.candidates.length) {
      parts.push(h('section', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, icon('user'), 'Adaylar')),
        h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
          h('thead', {}, h('tr', {},
            h('th', { scope: 'col', text: 'İç IP' }),
            h('th', { scope: 'col', text: 'Durum' }),
            h('th', { scope: 'col', text: 'Port bloğu' }),
            h('th', { scope: 'col', class: 'num', text: 'En yakın kayıt' }),
            h('th', { scope: 'col', class: 'num', text: 'Kayıt' }),
            h('th', { scope: 'col', text: 'DHCP (MAC / ad)' }))),
          h('tbody', {}, data.candidates.map((c) => h('tr', { class: c.covers ? 'is-highlight' : null },
            h('td', { class: 'mono' }, h('a', { href: searchLink(data, c.inside_ip), title: 'Bu iç adresin kayıtlarını ara' }, c.inside_ip)),
            h('td', {}, c.covers ? badge('good', 'Bu anı kapsıyor', 'check') : h('span', { class: 'faint', text: '—' })),
            h('td', { class: 'mono', text: c.active_block || '—' }),
            h('td', { class: 'num', text: c.covers ? '0 sn' : c.nearest_sec >= 0 ? fmtSeconds(c.nearest_sec) : '—' }),
            h('td', { class: 'num', text: fmtInt(c.records) }),
            dhcpCell(c.dhcp))))))));
    }

    if (data.evidence.length) {
      parts.push(h('section', { class: 'card' },
        h('div', { class: 'card-head' }, h('div', {},
          h('h2', { class: 'card-title' }, icon('list'), 'Kanıt kayıtları'),
          h('p', { class: 'card-sub', text: 'Anı kapsayanlar önce, diğerleri zaman farkına göre. Başlangıç/bitiş cihazın bildirdiği zamanlardır; boşsa cihaz bildirmemiştir.' }))),
        h('div', { class: 'table-wrap tall' }, h('table', { class: 'table' },
          h('thead', {}, h('tr', {},
            h('th', { scope: 'col', text: 'Kayıt zamanı' }),
            h('th', { scope: 'col', text: 'Tür' }),
            h('th', { scope: 'col', text: 'İç uç' }),
            h('th', { scope: 'col', text: 'Hedef' }),
            h('th', { scope: 'col', text: 'NAT kaynak' }),
            h('th', { scope: 'col', text: 'Başlangıç' }),
            h('th', { scope: 'col', text: 'Bitiş' }),
            h('th', { scope: 'col', class: 'num', text: 'Fark' }))),
          h('tbody', {}, data.evidence.map((e) => {
            const r = e.record;
            const ev = EVENTS[r.nat_event];
            const nat = r.nat_port_start != null ? `${endpoint(r.nat_src_ip)} · ${r.nat_port_start}–${r.nat_port_end}` : endpoint(r.nat_src_ip, r.nat_src_port);
            return h('tr', { class: e.covers ? 'is-highlight' : null },
              h('td', { class: 'mono nowrap', text: fmtLogTime(r.time) }),
              h('td', { class: 'nowrap' }, e.kind === 'block' ? 'Port bloğu' : 'Oturum', ev ? h('span', { class: 'muted small', text: ` · ${ev[0]}` }) : null),
              h('td', { class: 'mono nowrap', text: endpoint(r.src_ip, r.src_port || null) }),
              h('td', { class: 'mono nowrap', text: r.dst_ip ? endpoint(r.dst_ip, r.dst_port) : '—' }),
              h('td', { class: 'mono nowrap', text: nat }),
              h('td', { class: 'mono nowrap small', text: e.start || '—' }),
              h('td', { class: 'mono nowrap small', text: e.end || (e.kind === 'block' && e.start ? 'açık' : '—') }),
              h('td', { class: 'num nowrap', text: e.covers ? 'kapsıyor' : fmtSeconds(e.distance_sec) }));
          }))))));
    } else {
      parts.push(h('section', { class: 'card' }, emptyState('search', 'Eşleşen kayıt yok',
        'Bu adres için seçilen aralıkta NAT kaydı yok. Geriye bakışı uzatın veya cihazın NAT olaylarını / port bloklarını gönderdiğini kontrol edin.')));
    }
    results.replaceChildren(...parts);
  }

  function load(p) {
    params2form(p);
    if (p.get('ip') && p.get('time')) run({ push: false });
    else {
      if (!at.value) {
        const now = serverNowWall();
        now.setUTCMilliseconds(0);
        at.value = wallToInput(now);
      }
      results.replaceChildren(h('section', { class: 'card' }, emptyState('target', 'Sorgu bekleniyor',
        'Genel IP adresini, varsa kaynak portu ve zamanı girin. Örnek: 203.0.113.10, port 40001, 06.03.2026 14:05:12.')));
    }
  }

  load(params);
  return {
    update: load,
    unmount() {
      state.controller?.abort();
    },
  };
}

function fmtSeconds(sec) {
  if (sec == null || sec < 0) return '—';
  if (sec < 120) return `${Math.round(sec)} sn`;
  if (sec < 7200) return `${Math.round(sec / 60)} dk`;
  if (sec < 172800) return `${Math.round(sec / 3600)} sa`;
  return `${Math.round(sec / 86400)} gün`;
}
