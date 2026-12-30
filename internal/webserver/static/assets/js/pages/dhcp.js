/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// DHCP leases received over syslog: which device (MAC address, host name)
// held an inside address when. Search by address, MAC address, host name or
// event; the senders and recently unrecognised messages are listed below.

import { api } from '../api.js';
import {
  h, icon, alertBox, emptyState, toast, download, badge,
  fmtInt, fmtLogTime, fmtAgo, fmtServerTime,
  serverNowWall, wallToInput, inputToWall, fmtWall, serverOffsetLabel,
} from '../util.js';

export const DHCP_EVENTS = {
  lease: ['Kiralama', 'good'],
  release: ['Bırakma', null],
  expire: ['Süre doldu', null],
  decline: ['Reddedildi', 'warn'],
};

const FORMATS = { isc: 'ISC dhcpd', kea: 'Kea', dnsmasq: 'dnsmasq', mikrotik: 'MikroTik', fortigate: 'FortiGate' };

const PRESETS = [
  { key: '1h', label: '1 saat', sec: 3600 },
  { key: '24h', label: '24 saat', sec: 24 * 3600 },
  { key: '7d', label: '7 gün', sec: 7 * 24 * 3600 },
];
const FILTERS = ['ip', 'mac', 'host', 'event'];

const withSeconds = (v) => (/T\d{2}:\d{2}$/.test(v) ? `${v}:00` : v);

export function mount(root, params, ctx) {
  const state = { page: 1, controller: null };
  const inputs = {
    from: h('input', { class: 'input', id: 'd-from', type: 'datetime-local', step: 1 }),
    to: h('input', { class: 'input', id: 'd-to', type: 'datetime-local', step: 1 }),
    ip: h('input', { class: 'input mono', id: 'd-ip', type: 'text', autocomplete: 'off', placeholder: '100.64.1.10 veya 10.0.0.0/24' }),
    mac: h('input', { class: 'input mono', id: 'd-mac', type: 'text', autocomplete: 'off', placeholder: '00:11:22:33:44:55 veya 00:11:22' }),
    host: h('input', { class: 'input', id: 'd-host', type: 'text', autocomplete: 'off', placeholder: 'laptop' }),
    event: h('select', { class: 'select', id: 'd-event' }, h('option', { value: '' }, 'Tümü'),
      Object.entries(DHCP_EVENTS).map(([v, [l]]) => h('option', { value: v }, l))),
  };
  const field = (id, label, input, hint) => h('div', { class: 'field' }, h('label', { for: id, text: label }), input,
    hint ? h('span', { class: 'field-hint', text: hint }) : null);
  const presetButtons = PRESETS.map((p) => h('button', {
    type: 'button', 'aria-pressed': 'false', dataset: { preset: p.key },
    onclick: () => {
      applyPreset(p);
      state.page = 1;
      run();
    },
  }, p.label));
  const formError = h('div', { hidden: true });
  const form = h('form', { class: 'search-form', novalidate: true },
    h('div', { class: 'time-row' },
      h('div', { class: 'field' }, h('span', { class: 'field-label', id: 'd-preset-label', text: 'Hızlı aralık' }),
        h('div', { class: 'segmented', role: 'group', 'aria-labelledby': 'd-preset-label' }, presetButtons)),
      field('d-from', 'Başlangıç', inputs.from), field('d-to', 'Bitiş', inputs.to)),
    h('div', { class: 'form-row' },
      field('d-ip', 'IP adresi', inputs.ip, 'Kiralanan (iç) adres'),
      field('d-mac', 'MAC adresi', inputs.mac, 'Başı da yazılabilir (üretici)'),
      field('d-host', 'Cihaz adı', inputs.host, 'İçinde geçen'),
      field('d-event', 'Olay', inputs.event)),
    formError,
    h('div', { class: 'form-actions' },
      h('button', { class: 'btn btn-primary', type: 'submit' }, icon('search'), 'Ara'),
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn btn-secondary', type: 'button', onclick: exportCSV }, icon('download'), 'CSV indir')),
    h('p', { class: 'field-hint', text: `Saatler sunucu saatidir (${serverOffsetLabel()}), kaydın alındığı andır. En fazla 7 gün aranabilir; bir IP adresi veya tam MAC adresi aranırken 31 güne kadar.` }));
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    for (const b of presetButtons) b.setAttribute('aria-pressed', 'false');
    state.page = 1;
    run();
  });

  const summary = h('div', { class: 'results-summary' });
  const body = h('div');
  const pager = h('div', { class: 'pager', hidden: true });
  const sources = h('div', { class: 'card-body' });
  root.append(
    h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('div', {},
        h('h2', { class: 'card-title' }, icon('network'), 'DHCP kayıtları'),
        h('p', { class: 'card-sub', text: 'DHCP sunucularının syslog ile gönderdiği kiralama kayıtları. Akış kayıtlarıyla aynı şekilde saatlik dosyalara yazılır, zaman damgası alınıp arşivlenir.' }))),
      h('div', { class: 'card-body' }, form)),
    h('section', { class: 'card' }, h('div', { class: 'results-head' }, summary), body, pager),
    h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('div', {},
        h('h2', { class: 'card-title' }, icon('server'), 'Gönderen DHCP sunucuları'),
        h('p', { class: 'card-sub', text: 'Bu çalışmada syslog gönderen sunucular ve tanınmayan son mesajlar.' }))),
      sources));

  function applyPreset(p) {
    const to = serverNowWall();
    to.setUTCMilliseconds(0);
    inputs.from.value = wallToInput(new Date(to.getTime() - p.sec * 1000));
    inputs.to.value = wallToInput(to);
    for (const b of presetButtons) b.setAttribute('aria-pressed', String(b.dataset.preset === p.key));
  }

  function query() {
    const p = new URLSearchParams();
    p.set('from', withSeconds(inputs.from.value));
    p.set('to', withSeconds(inputs.to.value));
    for (const k of FILTERS) {
      const v = inputs[k].value.trim();
      if (v) p.set(k, v);
    }
    return p;
  }

  function validate() {
    const from = inputToWall(inputs.from.value);
    const to = inputToWall(inputs.to.value);
    let msg = null;
    if (!from || !to) msg = 'Başlangıç ve bitiş zamanını girin.';
    else if (to < from) msg = 'Bitiş başlangıçtan önce olamaz.';
    formError.hidden = !msg;
    if (msg) formError.replaceChildren(alertBox('error', null, msg));
    return !msg;
  }

  async function run() {
    if (!validate()) return;
    state.controller?.abort();
    const controller = new AbortController();
    state.controller = controller;
    const p = query();
    ctx.setParams(p, { replace: true });
    p.set('page', state.page);
    body.replaceChildren(h('div', { class: 'page-loading' }, 'Aranıyor…'));
    try {
      render(await api(`/api/dhcp?${p}`, { signal: controller.signal }));
    } catch (err) {
      if (err.name === 'AbortError') return;
      summary.replaceChildren();
      pager.hidden = true;
      body.replaceChildren(h('div', { class: 'card-body' }, alertBox('error', 'Arama yapılamadı.', err.message)));
    }
  }

  function filterBy(name, value) {
    for (const k of FILTERS) inputs[k].value = '';
    inputs[name].value = value;
    state.page = 1;
    run();
  }

  function render(data) {
    const from = inputToWall(data.from);
    const to = inputToWall(data.to);
    summary.replaceChildren(
      h('span', {}, h('strong', { text: fmtInt(data.total) }), ' kayıt'),
      h('span', { text: from && to ? `${fmtWall(from)} – ${fmtWall(to)}` : '' }),
      h('span', { text: `${fmtInt(data.files_read)} dosya okundu${data.files_skipped ? `, ${fmtInt(data.files_skipped)} saat dizinden atlandı` : ''}` }),
      h('span', { class: 'faint', text: `${fmtInt(data.elapsed_ms)} ms` }));
    if (!data.records.length) {
      pager.hidden = true;
      body.replaceChildren(emptyState('network', 'Kayıt yok', data.files_read === 0 && !data.files_skipped
        ? 'Bu aralıkta DHCP log dosyası yok. DHCP sunucularınızın bu sunucuya syslog gönderdiğini aşağıdan kontrol edin.'
        : 'Filtrelere uyan DHCP kaydı bulunamadı.'));
      return;
    }
    const btn = (name, value, cls) => (value
      ? h('button', { class: `ip-btn ${cls || ''}`, type: 'button', title: `${value} ile filtrele`, onclick: () => filterBy(name, value) }, value)
      : h('span', { class: 'faint', text: '—' }));
    body.replaceChildren(h('div', { class: 'table-wrap tall' }, h('table', { class: 'table' },
      h('caption', { class: 'sr-only', text: 'DHCP kayıtları' }),
      h('thead', {}, h('tr', {},
        h('th', { scope: 'col', text: 'Zaman' }),
        h('th', { scope: 'col', text: 'Olay' }),
        h('th', { scope: 'col', text: 'IP adresi' }),
        h('th', { scope: 'col', text: 'MAC adresi' }),
        h('th', { scope: 'col', text: 'Cihaz adı' }),
        h('th', { scope: 'col', text: 'DHCP sunucusu' }),
        h('th', { scope: 'col', class: 'hide-sm', text: 'Mesaj' }))),
      h('tbody', {}, data.records.map((r) => {
        const [label, kind] = DHCP_EVENTS[r.event] || [r.event, null];
        return h('tr', {},
          h('td', { class: 'mono nowrap', text: fmtLogTime(r.time) }),
          h('td', {}, badge(kind, label)),
          h('td', {}, btn('ip', r.ip)),
          h('td', { class: 'mono' }, btn('mac', r.mac)),
          h('td', {}, r.hostname ? btn('host', r.hostname) : h('span', { class: 'faint', text: '—' })),
          h('td', { class: 'mono', text: r.source }),
          h('td', { class: 'mono small hide-sm', text: r.message }));
      })))));
    const pages = data.total_pages;
    pager.hidden = pages <= 1;
    pager.replaceChildren(
      h('span', { text: `sayfa ${fmtInt(data.page)} / ${fmtInt(pages)}` }),
      h('nav', { class: 'pager-buttons', 'aria-label': 'Sayfalar' },
        h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: data.page <= 1, onclick: () => { state.page--; run(); } }, icon('chevron-left'), 'Önceki'),
        h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: data.page >= pages, onclick: () => { state.page++; run(); } }, 'Sonraki', icon('chevron-right'))));
  }

  async function exportCSV() {
    if (!validate()) return;
    try {
      await api('/api/session');
      download(`/api/dhcp/export?${query()}`);
      toast('CSV dışa aktarma başladı.', 'info');
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function loadSources() {
    let st;
    try {
      st = await api('/api/dhcp/sources');
    } catch (err) {
      sources.replaceChildren(alertBox('error', 'Alınamadı.', err.message));
      return;
    }
    const setup = h('details', {}, h('summary', { text: 'DHCP sunucusu nasıl ayarlanır?' }),
      h('div', { class: 'stack small' },
        h('p', { text: `DHCP sunucusunun loglarını bu sunucunun UDP veya TCP ${st.port} portuna syslog ile gönderin. Tanınan biçimler: ISC dhcpd, Kea, dnsmasq, MikroTik RouterOS ve FortiGate.` }),
        h('p', {}, h('strong', { text: 'ISC dhcpd, Kea, dnsmasq (rsyslog): ' }), h('code', { text: `if $programname startswith 'dhcpd' or $programname startswith 'kea' or $programname startswith 'dnsmasq' then @@NETIO_SUNUCU:${st.port}` }), ' (TCP; UDP için tek @)'),
        h('p', {}, h('strong', { text: 'MikroTik: ' }), h('code', { text: `/system logging action add name=netio target=remote remote=NETIO_SUNUCU remote-port=${st.port}` }), ' ve ',
          h('code', { text: '/system logging add topics=dhcp action=netio' })),
        h('p', {}, h('strong', { text: 'FortiGate: ' }), h('code', { text: 'config log syslogd setting / set status enable / set server NETIO_SUNUCU' }), ` (port ${st.port}); DHCP olay logları açık olmalı.`),
        alertBox('info', null, 'DHCP logları akış loglarından ayrı saatlik dosyalara yazılır ve her biri ayrıca zaman damgası alır: DHCP kaydı gelen her saat bir damga daha harcar.')));
    const counts = h('p', { class: 'small muted', text: `${fmtInt(st.received)} mesaj alındı · ${fmtInt(st.events)} kiralama kaydı · ${fmtInt(st.ignored)} mesaj kayıt içermiyordu${st.rejected ? ` · ${fmtInt(st.rejected)} izinsiz adresten reddedildi` : ''}` });
    const list = st.sources.length
      ? h('div', { class: 'table-wrap' }, h('table', { class: 'table table-compact' },
        h('thead', {}, h('tr', {},
          h('th', { scope: 'col', text: 'Adres' }),
          h('th', { scope: 'col', text: 'Biçim' }),
          h('th', { scope: 'col', text: 'Son mesaj' }),
          h('th', { scope: 'col', class: 'num', text: 'Mesaj' }),
          h('th', { scope: 'col', class: 'num', text: 'Kiralama kaydı' }))),
        h('tbody', {}, st.sources.map((s) => h('tr', {},
          h('td', { class: 'mono', text: s.addr }),
          h('td', { text: FORMATS[s.format] || (s.events ? s.format : '—') }),
          h('td', { class: 'nowrap', title: fmtServerTime(s.last_seen), text: fmtAgo(s.last_seen) }),
          h('td', { class: 'num', text: fmtInt(s.messages) }),
          h('td', { class: 'num', text: fmtInt(s.events) }))))))
      : emptyState('server', 'Henüz mesaj gelmedi', 'Bu çalışmada hiçbir DHCP sunucusundan syslog mesajı alınmadı.');
    const unparsed = st.unparsed.length
      ? h('details', {}, h('summary', { text: `Kiralama kaydı içermeyen son mesajlar (${st.unparsed.length})` }),
        h('ul', { class: 'plain-list small' }, st.unparsed.map((u) => h('li', {},
          h('span', { class: 'faint', text: `${fmtServerTime(u.time)} · ${u.source} · ` }), h('span', { class: 'mono', text: u.message })))),
        h('p', { class: 'small muted', text: 'Teklif (OFFER), istek (REQUEST) ve keşif (DISCOVER) mesajları kiralama olmadığından kaydedilmez. Kiralama mesajları burada görünüyorsa biçim tanınmıyor demektir.' }))
      : null;
    sources.replaceChildren(h('div', { class: 'stack' }, counts, list, unparsed, setup));
  }

  function load(p) {
    for (const k of ['from', 'to', ...FILTERS]) {
      const v = p.get(k);
      if (v != null) inputs[k].value = v;
    }
    if (p.get('from') && p.get('to')) run();
    else if (FILTERS.some((k) => p.get(k))) {
      applyPreset(PRESETS[2]); // a link with only a filter: the last week
      run();
    } else {
      applyPreset(PRESETS[1]);
      summary.replaceChildren();
      body.replaceChildren(emptyState('network', 'Sorgu bekleniyor', 'Bir IP adresi, MAC adresi veya cihaz adı girip Ara’ya basın.'));
    }
  }

  load(params);
  loadSources();
  return { unmount() { state.controller?.abort(); } };
}
