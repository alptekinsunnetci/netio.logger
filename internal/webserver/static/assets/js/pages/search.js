/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// Record search: a time range of up to 24 hours plus filters. The form state
// lives in the URL (#/search?from=…&to=…&ip=…), so a search can be shared or
// bookmarked and the back button works.

import { api } from '../api.js';
import {
  h, icon, alertBox, emptyState, toast, copyText, download, badge,
  fmtInt, fmtBytes, fmtLogTime, endpoint,
  serverNowWall, wallToInput, inputToWall, fmtWall, serverOffsetLabel,
} from '../util.js';

const FILTERS = ['ip', 'port', 'proto', 'src_ip', 'src_port', 'dst_ip', 'dst_port', 'nat_ip', 'nat_port', 'event'];
const ADVANCED = ['src_ip', 'src_port', 'dst_ip', 'dst_port', 'nat_ip', 'nat_port', 'event'];

// NAT and firewall events as the collector names them (nat_event column).
export const EVENTS = {
  create: ['Oturum açıldı', 'info'],
  delete: ['Oturum kapandı', ''],
  alloc: ['Port bloğu atandı', 'info'],
  dealloc: ['Port bloğu bırakıldı', ''],
  bind: ['Adres bağlandı', 'info'],
  unbind: ['Bağlantı kaldırıldı', ''],
  exhausted: ['Havuz tükendi', 'crit'],
  quota: ['Kota aşıldı', 'warn'],
  threshold: ['Eşik aşıldı', 'warn'],
  denied: ['Reddedildi', 'warn'],
  alert: ['Uyarı', 'warn'],
  update: ['Güncelleme', ''],
};
const PRESETS = [
  { key: '15m', label: '15 dk', sec: 900 },
  { key: '1h', label: '1 saat', sec: 3600 },
  { key: '6h', label: '6 saat', sec: 6 * 3600 },
  { key: '24h', label: '24 saat', sec: 24 * 3600 },
  { key: '7d', label: '7 gün', sec: 7 * 24 * 3600 },
  { key: '30d', label: '30 gün', sec: 30 * 24 * 3600 },
];
const PROTOCOLS = [
  ['', 'Tümü'],
  ['tcp', 'TCP'],
  ['udp', 'UDP'],
  ['icmp', 'ICMP'],
  ['icmpv6', 'ICMPv6'],
];
const PAGE_SIZES = [50, 100, 200, 500];
const MAX_RANGE_SEC = 24 * 3600;
// A search for one address or a narrow prefix reads only the archived hours
// whose address index contains it, so it may cover up to 31 days.
const MAX_INDEXED_RANGE_SEC = 31 * 24 * 3600;
const IP_FILTERS = ['ip', 'src_ip', 'dst_ip', 'nat_ip'];

// Mirrors viewer.Filter.Narrow: a single address, an IPv4 /24 or narrower,
// an IPv6 /48 or narrower.
function narrowIP(v) {
  const [addr, bits] = String(v || '').trim().split('/');
  if (!addr) return false;
  if (bits === undefined) return true;
  return Number(bits) >= (addr.includes(':') ? 48 : 24);
}

export function mount(root, params, ctx) {
  const state = { page: 1, size: 100, controller: null, last: null };
  const inputs = {};

  // -------------------------------------------------------------------------
  // Form
  // -------------------------------------------------------------------------

  const textField = (name, label, { placeholder, hint, cls = '', numeric = false } = {}) => {
    const id = `f-${name}`;
    const input = h('input', {
      class: 'input mono', id, name, type: 'text', placeholder, autocomplete: 'off', spellcheck: 'false',
      inputmode: numeric ? 'numeric' : null, maxlength: numeric ? 5 : 64,
    });
    inputs[name] = input;
    return h('div', { class: `field ${cls}` }, h('label', { for: id, text: label }), input,
      hint ? h('span', { class: 'field-hint', text: hint }) : null);
  };

  const timeField = (name, label) => {
    const id = `f-${name}`;
    const input = h('input', { class: 'input', id, name, type: 'datetime-local', step: 1, required: true });
    input.addEventListener('input', () => setPreset(null));
    inputs[name] = input;
    return h('div', { class: 'field w-time' }, h('label', { for: id, text: label }), input);
  };

  const presetButtons = PRESETS.map((p) => h('button', {
    type: 'button', 'aria-pressed': 'false', dataset: { preset: p.key },
    onclick: () => {
      applyPreset(p);
      state.page = 1;
      run();
    },
  }, p.label));

  const protoSelect = h('select', { class: 'select', id: 'f-proto', name: 'proto' },
    PROTOCOLS.map(([v, l]) => h('option', { value: v }, l)));
  inputs.proto = protoSelect;

  const eventSelect = h('select', { class: 'select', id: 'f-event', name: 'event' },
    h('option', { value: '' }, 'Tümü'),
    Object.entries(EVENTS).map(([v, [l]]) => h('option', { value: v }, `${l} (${v})`)));
  inputs.event = eventSelect;

  const advToggle = h('button', {
    class: 'btn btn-ghost', type: 'button', 'aria-expanded': 'false', 'aria-controls': 'adv-filters',
    onclick: () => setAdvanced(advToggle.getAttribute('aria-expanded') !== 'true'),
  }, icon('filter'), 'Gelişmiş filtreler', icon('chevron-down', 'icon-sm'));

  const advanced = h('div', { class: 'advanced', id: 'adv-filters', hidden: true },
    h('div', { class: 'advanced-title', text: 'Yöne göre filtrele (yukarıdaki IP/port ile birlikte uygulanır)' }),
    h('div', { class: 'form-grid' },
      textField('src_ip', 'Kaynak IP', { placeholder: '192.0.2.10 veya /24' }),
      textField('src_port', 'Kaynak port', { placeholder: '51000', numeric: true }),
      textField('dst_ip', 'Hedef IP', { placeholder: '198.51.100.7' }),
      textField('dst_port', 'Hedef port', { placeholder: '443', numeric: true }),
      textField('nat_ip', 'NAT IP', { placeholder: '203.0.113.5', hint: 'NAT sonrası adres (kaynak veya hedef)' }),
      textField('nat_port', 'NAT port', { placeholder: '40001', numeric: true, hint: 'CGNAT port bloklarında aralığın içindeki port da eşleşir' }),
      h('div', { class: 'field' }, h('label', { for: 'f-event', text: 'NAT olayı' }), eventSelect)));

  const formError = h('div', { hidden: true });

  const exportBtn = h('button', { class: 'btn btn-secondary', type: 'button', onclick: exportCSV }, icon('download'), 'CSV indir');
  const evidenceBtn = h('button', {
    class: 'btn btn-secondary', type: 'button', onclick: evidencePackage,
    title: 'Eşleşen kayıtlar, kaynak arşivlerin kopyaları ve doğrulama raporuyla birlikte ZIP',
  }, icon('package'), 'Delil paketi');
  const form = h('form', { class: 'search-form', novalidate: true },
    h('div', { class: 'time-row' },
      h('div', { class: 'field' }, h('span', { class: 'field-label', id: 'preset-label', text: 'Hızlı aralık' }),
        h('div', { class: 'segmented', role: 'group', 'aria-labelledby': 'preset-label' }, presetButtons)),
      timeField('from', 'Başlangıç'),
      timeField('to', 'Bitiş')),
    h('div', { class: 'form-row' },
      textField('ip', 'IP adresi', { placeholder: '203.0.113.5 veya 10.0.0.0/24', hint: 'Kaynak, hedef veya NAT tarafında aranır' }),
      textField('port', 'Port', { placeholder: '443', cls: 'w-sm', numeric: true, hint: 'IP ile aynı uçta' }),
      h('div', { class: 'field w-md' }, h('label', { for: 'f-proto', text: 'Protokol' }), protoSelect)),
    h('div', {}, advToggle),
    advanced,
    formError,
    h('div', { class: 'form-actions' },
      h('button', { class: 'btn btn-primary', type: 'submit' }, icon('search'), 'Ara'),
      h('button', { class: 'btn btn-ghost', type: 'button', onclick: clearFilters }, 'Filtreleri temizle'),
      h('span', { class: 'spacer' }),
      exportBtn,
      evidenceBtn,
      h('button', { class: 'btn btn-ghost', type: 'button', onclick: copyLink, title: 'Bu sorgunun bağlantısını kopyala' }, icon('link'), 'Bağlantı')),
    h('p', { class: 'field-hint', text: `Saatler sunucu saatidir (${serverOffsetLabel()}). Tek sorguda en fazla 24 saat aranabilir; bir IP adresi aranırken arşivlerin IP dizini sayesinde aralık 31 güne kadar çıkabilir.` }));

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    state.page = 1;
    run();
  });

  // -------------------------------------------------------------------------
  // Results
  // -------------------------------------------------------------------------

  const summary = h('div', { class: 'results-summary', 'aria-live': 'polite' });
  const sizeSelect = h('select', { class: 'select', id: 'page-size', 'aria-label': 'Sayfa başına satır' },
    PAGE_SIZES.map((n) => h('option', { value: n }, String(n))));
  sizeSelect.addEventListener('change', () => {
    state.size = Number(sizeSelect.value);
    state.page = 1;
    run();
  });
  const body = h('div', { class: 'loading-dim' });
  const pager = h('div', { class: 'pager', hidden: true });
  const progress = h('div', { class: 'progress', hidden: true });
  const results = h('section', { class: 'card', 'aria-label': 'Sonuçlar' },
    progress,
    h('div', { class: 'results-head' }, summary, h('span', { class: 'spacer' }),
      h('label', { class: 'pager-size small muted', for: 'page-size' }, 'Satır', sizeSelect)),
    body,
    pager);

  root.append(
    h('section', { class: 'card' }, h('div', { class: 'card-body' }, form)),
    results);

  // -------------------------------------------------------------------------
  // State <-> form
  // -------------------------------------------------------------------------

  function setPreset(key) {
    for (const b of presetButtons) b.setAttribute('aria-pressed', String(b.dataset.preset === key));
  }

  function applyPreset(p) {
    const to = serverNowWall();
    to.setUTCMilliseconds(0);
    const from = new Date(to.getTime() - p.sec * 1000);
    inputs.from.value = wallToInput(from);
    inputs.to.value = wallToInput(to);
    setPreset(p.key);
  }

  function setAdvanced(open) {
    advanced.hidden = !open;
    advToggle.setAttribute('aria-expanded', String(open));
  }

  function writeForm(p) {
    inputs.from.value = normalizeTime(p.get('from')) || '';
    inputs.to.value = normalizeTime(p.get('to')) || '';
    for (const name of FILTERS) {
      const v = p.get(name) || '';
      if (name === 'proto' && v && ![...protoSelect.options].some((o) => o.value === v.toLowerCase())) {
        protoSelect.append(h('option', { value: v }, v.toUpperCase()));
      }
      if (name === 'event' && v && ![...eventSelect.options].some((o) => o.value === v.toLowerCase())) {
        eventSelect.append(h('option', { value: v.toLowerCase() }, v));
      }
      inputs[name].value = name === 'proto' || name === 'event' ? v.toLowerCase() : v;
    }
    state.page = Math.max(1, parseInt(p.get('page'), 10) || 1);
    const size = parseInt(p.get('size'), 10);
    state.size = PAGE_SIZES.includes(size) ? size : 100;
    sizeSelect.value = String(state.size);
    setPreset(null); // links carry absolute times
    if (ADVANCED.some((n) => p.get(n))) setAdvanced(true);
  }

  // Filters and range only: what /api/export and a shared link need.
  function searchParams() {
    const p = new URLSearchParams();
    p.set('from', withSeconds(inputs.from.value));
    p.set('to', withSeconds(inputs.to.value));
    for (const name of FILTERS) {
      const v = inputs[name].value.trim();
      if (v) p.set(name, v);
    }
    return p;
  }

  function validate() {
    for (const el of [inputs.from, inputs.to]) el.removeAttribute('aria-invalid');
    const from = inputToWall(inputs.from.value);
    const to = inputToWall(inputs.to.value);
    let msg = null;
    if (!from) {
      msg = 'Başlangıç zamanını girin.';
      inputs.from.setAttribute('aria-invalid', 'true');
    } else if (!to) {
      msg = 'Bitiş zamanını girin.';
      inputs.to.setAttribute('aria-invalid', 'true');
    } else if (to < from) {
      msg = 'Bitiş zamanı başlangıçtan önce olamaz.';
      inputs.to.setAttribute('aria-invalid', 'true');
    } else if ((to - from) / 1000 > MAX_INDEXED_RANGE_SEC) {
      msg = 'Zaman aralığı en fazla 31 gün olabilir.';
      inputs.to.setAttribute('aria-invalid', 'true');
    } else if ((to - from) / 1000 > MAX_RANGE_SEC && !IP_FILTERS.some((n) => narrowIP(inputs[n].value))) {
      msg = '24 saatten uzun aralıklar yalnızca bir IP adresi (veya /24’ten, IPv6’da /48’den dar bir ağ) aranırken kullanılabilir. Bir IP girin ya da aralığı kısaltın.';
      inputs.to.setAttribute('aria-invalid', 'true');
    }
    formError.replaceChildren(msg ? alertBox('error', null, msg) : '');
    formError.hidden = !msg;
    return !msg;
  }

  // -------------------------------------------------------------------------
  // Actions
  // -------------------------------------------------------------------------

  async function run({ push = true } = {}) {
    if (!validate()) return;
    const sp = searchParams();
    if (push) {
      const url = new URLSearchParams(sp);
      if (state.page > 1) url.set('page', state.page);
      if (state.size !== 100) url.set('size', state.size);
      ctx.setParams(url);
    }

    state.controller?.abort();
    const controller = new AbortController();
    state.controller = controller;
    results.classList.add('is-loading');
    progress.hidden = false;
    try {
      const qs = new URLSearchParams(sp);
      qs.set('page', state.page);
      qs.set('page_size', state.size);
      const data = await api(`/api/logs?${qs}`, { signal: controller.signal });
      state.last = data;
      state.page = data.page;
      render(data);
    } catch (err) {
      if (err.name === 'AbortError') return;
      summary.replaceChildren();
      pager.hidden = true;
      body.replaceChildren(h('div', { class: 'card-body' }, alertBox('error', 'Sorgu yapılamadı.', err.message)));
    } finally {
      if (state.controller === controller) {
        results.classList.remove('is-loading');
        progress.hidden = true;
      }
    }
  }

  function clearFilters() {
    for (const name of FILTERS) inputs[name].value = '';
    formError.hidden = true;
    inputs.ip.focus();
  }

  async function exportCSV() {
    if (!validate()) return;
    const qs = searchParams();
    exportBtn.disabled = true;
    try {
      await api('/api/session'); // the download itself cannot show a login page
      download(`/api/export?${qs}`);
      toast('CSV dışa aktarma başladı. Büyük aralıklarda dosyanın hazırlanması zaman alabilir.', 'info');
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      exportBtn.disabled = false;
    }
  }

  async function evidencePackage() {
    if (!validate()) return;
    const qs = searchParams();
    evidenceBtn.disabled = true;
    try {
      await api('/api/session');
      download(`/api/evidence?${qs}`);
      toast('Delil paketi hazırlanıyor: kaynak arşivler doğrulanıp pakete ekleniyor, indirme birazdan başlar.', 'info', 7000);
    } catch (err) {
      toast(err.message, 'error');
    } finally {
      evidenceBtn.disabled = false;
    }
  }

  async function copyLink() {
    if (!validate()) return;
    const url = `${location.origin}/#/search?${searchParams()}`;
    toast((await copyText(url)) ? 'Sorgu bağlantısı panoya kopyalandı' : 'Bağlantı kopyalanamadı', 'good', 2500);
  }

  function filterByIP(ip) {
    for (const name of FILTERS) if (name !== 'proto') inputs[name].value = '';
    inputs.ip.value = ip;
    state.page = 1;
    run();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  // -------------------------------------------------------------------------
  // Rendering
  // -------------------------------------------------------------------------

  function initial() {
    summary.replaceChildren();
    pager.hidden = true;
    body.replaceChildren(emptyState('search', 'Sorgu bekleniyor',
      'Bir zaman aralığı seçin, gerekiyorsa IP, port veya protokol filtresi ekleyin ve Ara’ya basın.'));
  }

  function ipCell(ip) {
    if (!ip) return h('td', { class: 'faint', text: '—' });
    return h('td', {}, h('button', { class: 'ip-btn', type: 'button', title: `${ip} adresiyle filtrele`, onclick: () => filterByIP(ip) }, ip));
  }

  function natCell(ip, port, block) {
    if (!ip) return h('td', { class: 'faint', text: '—' });
    const label = block ? `${endpoint(ip)} · ${block}` : endpoint(ip, port);
    return h('td', { class: 'nowrap' }, h('button', { class: 'ip-btn', type: 'button', title: `${ip} adresiyle filtrele`, onclick: () => filterByIP(ip) }, label));
  }

  function eventCell(name) {
    if (!name) return h('td', { class: 'faint', text: '—' });
    const [label, kind] = EVENTS[name] || [name, ''];
    return h('td', { class: 'nowrap', title: name }, badge(kind, label));
  }

  // The device that held the inside (source) address, from the DHCP logs,
  // looked up on request.
  function dhcpCell(r) {
    const cell = h('td', { class: 'nowrap small' });
    const btn = h('button', { class: 'btn btn-ghost btn-sm', type: 'button', title: `${r.src_ip} adresini o anda hangi cihazın kullandığını DHCP kayıtlarında ara` }, 'Bul');
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      try {
        const res = await api(`/api/dhcp/at?${new URLSearchParams({ ip: r.src_ip, time: r.time.replace(' ', 'T') })}`);
        const l = res.lease;
        if (!l) cell.replaceChildren(h('span', { class: 'faint', text: 'DHCP kaydı yok' }));
        else if (l.event !== 'lease') cell.replaceChildren(h('span', { class: 'faint', title: `${l.time} ${l.mac}`, text: `kiralık değil (${l.event})` }));
        else cell.replaceChildren(h('span', { class: 'mono', title: `${l.time} tarihli kiralama, sunucu ${l.source}`, text: [l.mac, l.hostname].filter(Boolean).join(' · ') }));
      } catch (err) {
        btn.disabled = false;
        toast(err.message, 'error');
      }
    });
    cell.append(btn);
    return cell;
  }

  const deviceTimeCell = (s) => (s
    ? h('td', { class: 'mono nowrap small', text: fmtDeviceTime(s) })
    : h('td', { class: 'faint', text: '—' }));

  function render(data) {
    const from = inputToWall(data.from);
    const to = inputToWall(data.to);
    const parts = [
      h('span', {}, h('strong', { text: fmtInt(data.total) }), ' kayıt'),
      h('span', { text: from && to ? `${fmtWall(from)} – ${fmtWall(to)}` : '' }),
      h('span', { text: `${fmtInt(data.files_read)} dosya okundu${data.files_skipped ? `, ${fmtInt(data.files_skipped)} saat dizinden atlandı` : ''}${data.files_missing ? `, ${fmtInt(data.files_missing)} saat için dosya yok` : ''}` }),
      h('span', { class: 'faint', text: `${fmtInt(data.elapsed_ms)} ms` }),
    ];
    summary.replaceChildren(...parts);

    if (!data.records.length) {
      pager.hidden = true;
      body.replaceChildren(data.files_read === 0 && !data.files_skipped
        ? emptyState('file', 'Bu aralıkta log dosyası yok', 'Seçilen saatler için ne log dosyası ne de arşiv bulundu. Exporter o saatlerde veri göndermemiş ya da dosyalar saklama süresi dolduğu için silinmiş olabilir.')
        : emptyState('search', 'Eşleşen kayıt yok', 'Zaman aralığını genişletmeyi veya filtreleri gevşetmeyi deneyin.'));
      return;
    }

    // Event and device time columns appear only when the page has them:
    // most exporters report neither.
    const showEvents = data.records.some((r) => r.nat_event);
    const showDevice = data.records.some((r) => r.flow_start || r.flow_end);
    const showDHCP = !!ctx.session?.dhcp;
    const rows = data.records.map((r) => h('tr', {},
      h('td', { class: 'mono nowrap', text: fmtLogTime(r.time) }),
      ipCell(r.src_ip),
      h('td', { class: 'num mono', text: String(r.src_port) }),
      ipCell(r.dst_ip),
      r.dst_ip ? h('td', { class: 'num mono', text: String(r.dst_port) }) : h('td', { class: 'faint num', text: '—' }),
      h('td', {}, h('span', { class: 'proto', text: r.proto })),
      h('td', { class: 'num nowrap', title: `${fmtInt(r.bytes)} bayt`, text: fmtBytes(r.bytes) }),
      h('td', { class: 'num', text: fmtInt(r.packets) }),
      natCell(r.nat_src_ip, r.nat_src_port, r.nat_port_start != null ? `${r.nat_port_start}–${r.nat_port_end}` : ''),
      natCell(r.nat_dst_ip, r.nat_dst_port),
      showEvents ? eventCell(r.nat_event) : null,
      showDevice ? deviceTimeCell(r.flow_start) : null,
      showDevice ? deviceTimeCell(r.flow_end) : null,
      showDHCP ? dhcpCell(r) : null));

    body.replaceChildren(h('div', { class: 'table-wrap tall' },
      h('table', { class: 'table' },
        h('caption', { class: 'sr-only', text: 'Akış kayıtları' }),
        h('thead', {}, h('tr', {},
          h('th', { scope: 'col', text: 'Zaman' }),
          h('th', { scope: 'col', text: 'Kaynak IP' }),
          h('th', { scope: 'col', class: 'num', text: 'K. port' }),
          h('th', { scope: 'col', text: 'Hedef IP' }),
          h('th', { scope: 'col', class: 'num', text: 'H. port' }),
          h('th', { scope: 'col', text: 'Protokol' }),
          h('th', { scope: 'col', class: 'num', text: 'Boyut' }),
          h('th', { scope: 'col', class: 'num', text: 'Paket' }),
          h('th', { scope: 'col', title: 'NAT sonrası kaynak adresi ve portu (CGNAT’ta atanan port bloğu)', text: 'NAT kaynak' }),
          h('th', { scope: 'col', title: 'NAT sonrası hedef adresi ve portu', text: 'NAT hedef' }),
          showEvents ? h('th', { scope: 'col', title: 'Cihazın bildirdiği NAT veya güvenlik duvarı olayı', text: 'Olay' }) : null,
          showDevice ? h('th', { scope: 'col', title: 'Akışın cihaz saatine göre başladığı an', text: 'Cihaz başlangıç' }) : null,
          showDevice ? h('th', { scope: 'col', title: 'Akışın cihaz saatine göre bittiği an', text: 'Cihaz bitiş' }) : null,
          showDHCP ? h('th', { scope: 'col', title: 'Kaynak IP’yi o anda kullanan cihaz (DHCP kaydından MAC adresi ve cihaz adı)', text: 'Cihaz (DHCP)' }) : null)),
        h('tbody', {}, rows))));
    renderPager(data);
  }

  function renderPager(data) {
    const { page, total_pages: pages, page_size: size, total } = data;
    pager.hidden = false;
    const go = (n) => () => {
      state.page = n;
      run();
      results.scrollIntoView({ block: 'start', behavior: 'smooth' });
    };
    const nav = (ic, label, n, disabled) => h('button', {
      class: 'btn btn-icon btn-ghost btn-sm', type: 'button', 'aria-label': label, title: label, disabled, onclick: go(n),
    }, icon(ic));
    const nums = [];
    const startN = Math.max(1, Math.min(page - 2, pages - 4));
    for (let n = startN; n <= Math.min(pages, startN + 4); n++) {
      nums.push(h('button', {
        class: 'page-num', type: 'button', 'aria-current': n === page ? 'page' : null,
        'aria-label': `Sayfa ${n}`, onclick: go(n),
      }, String(n)));
    }
    const first = (page - 1) * size + 1;
    const last = Math.min(total, page * size);
    pager.replaceChildren(
      h('span', { text: `${fmtInt(first)}–${fmtInt(last)} / ${fmtInt(total)} kayıt · sayfa ${fmtInt(page)} / ${fmtInt(pages)}` }),
      h('nav', { class: 'pager-buttons', 'aria-label': 'Sayfalar' },
        nav('chevrons-left', 'İlk sayfa', 1, page <= 1),
        nav('chevron-left', 'Önceki sayfa', page - 1, page <= 1),
        nums,
        nav('chevron-right', 'Sonraki sayfa', page + 1, page >= pages),
        nav('chevrons-right', 'Son sayfa', pages, page >= pages)));
  }

  // -------------------------------------------------------------------------
  // Start
  // -------------------------------------------------------------------------

  function load(p) {
    if (p.get('from') && p.get('to')) {
      writeForm(p);
      run({ push: false });
    } else {
      for (const name of FILTERS) inputs[name].value = p.get(name) || '';
      applyPreset(PRESETS[1]);
      initial();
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

// "2026-03-06 07:00:05.120" → "06.03.2026 07:00:05.120" (device times keep
// their milliseconds).
function fmtDeviceTime(s) {
  const m = /^(\d{4})-(\d{2})-(\d{2}) (.+)$/.exec(s);
  return m ? `${m[3]}.${m[2]}.${m[1]} ${m[4]}` : s;
}

// "2026-03-06 07:00" / "2026-03-06T07:00:05" → "2026-03-06T07:00:05".
function normalizeTime(s) {
  const w = inputToWall(s);
  return w ? wallToInput(w) : '';
}

// datetime-local drops ":00" seconds; the API accepts both, but links read
// better with a fixed format.
function withSeconds(v) {
  return /T\d{2}:\d{2}$/.test(v) ? `${v}:00` : v;
}
