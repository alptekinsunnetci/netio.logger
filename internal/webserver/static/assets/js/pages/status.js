/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// System status: warnings, headline figures, the flow rate of the last hour,
// exporters, signing and archiving, storage, the runtime and the audit log.
// Refreshes every 10 seconds while the page is visible.

import { api } from '../api.js';
import { timeChart } from '../chart.js';
import {
  h, icon, alertBox, emptyState, badge, spinner,
  fmtInt, fmtRate, fmtBytes, fmtDuration, fmtServerTime, fmtAgo, fmtPercent, fmtWall, toWall,
  parseGoDuration, secondsSince,
} from '../util.js';

const REFRESH_MS = 10000;
const ACTIVE_SEC = 300; // an exporter is active if it sent a packet in the last 5 minutes

const ACTIONS = {
  login: ['Giriş', null],
  logout: ['Çıkış', null],
  login_failed: ['Hatalı giriş', 'crit'],
  login_blocked: ['Giriş engellendi', 'crit'],
  auth_failed: ['Hatalı kimlik (Basic)', 'crit'],
  auth_blocked: ['Kimlik engellendi (Basic)', 'crit'],
  query: ['Sorgu', 'info'],
  export: ['CSV dışa aktarma', 'info'],
  download: ['Arşiv indirme', 'info'],
  verify: ['Doğrulama', 'info'],
  settings: ['Ayar değişikliği', 'warn'],
};

export function mount(root, params, ctx) {
  const state = { timer: null, chart: null, req: 0, loaded: false };

  // -------------------------------------------------------------------------
  // Frame: built once, filled on every refresh.
  // -------------------------------------------------------------------------

  const updated = h('span', { class: 'nowrap' });
  const autoBox = h('input', { type: 'checkbox', checked: true });
  autoBox.addEventListener('change', schedule);
  const refreshBtn = h('button', { class: 'btn btn-secondary btn-sm', type: 'button', onclick: () => refresh(false) }, icon('refresh', 'icon-sm'), 'Yenile');
  const progress = h('div', { class: 'progress', hidden: true });

  const warnings = h('div', { class: 'alert-list', 'aria-live': 'polite' });
  const kpis = h('div', { class: 'kpis' });
  const rateNow = h('div', { class: 'card-sub' });
  const chartHost = h('div', { class: 'chart' });
  const chartTable = h('tbody');
  const chartCard = h('section', { class: 'card' },
    h('div', { class: 'card-head' },
      h('div', {}, h('h2', { class: 'card-title' }, icon('activity'), 'Akış hızı'),
        h('div', { class: 'card-sub', text: 'Son 60 dakika · dakikalık ortalama, akış/sn' })),
      h('span', { class: 'spacer' }), rateNow),
    h('div', { class: 'card-body' }, chartHost),
    h('details', { class: 'table-view' }, h('summary', { text: 'Tablo görünümü' }),
      h('div', { class: 'table-wrap' }, h('table', { class: 'table table-compact' },
        h('thead', {}, h('tr', {},
          h('th', { scope: 'col', text: 'Dakika' }),
          h('th', { scope: 'col', class: 'num', text: 'Akış/sn' }),
          h('th', { scope: 'col', class: 'num', text: 'Paket/sn' }),
          h('th', { scope: 'col', class: 'num', text: 'Çözülemeyen paket' }))),
        chartTable))));

  const exporters = h('div');
  const exportersSub = h('div', { class: 'card-sub' });
  const signing = h('div', { class: 'card-body' });
  const storage = h('div', { class: 'card-body' });
  const system = h('div', { class: 'card-body' });
  const audit = h('div');

  const card = (iconName, title, sub, body) => h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('div', {}, h('h2', { class: 'card-title' }, icon(iconName), title), sub)), body);

  const loading = h('div', { class: 'page-loading', role: 'status' }, spinner(), 'Durum alınıyor…');
  const content = h('div', { class: 'stack', hidden: true },
    warnings,
    kpis,
    chartCard,
    card('router', 'Exporter’lar', exportersSub, exporters),
    h('div', { class: 'grid-3' },
      card('stamp', 'Zaman damgası ve arşiv', null, signing),
      card('disk', 'Depolama', null, storage),
      card('server', 'Sistem', null, system)),
    card('list', 'Denetim kaydı', h('div', { class: 'card-sub', text: 'Son 50 olay. Bellekte en fazla 500 olay tutulur; tamamı sistem günlüğüne de yazılır.' }), audit));

  const wrap = h('div', { class: 'rel' }, progress, loading, content);
  root.append(
    h('div', { class: 'page-head' },
      h('p', { text: 'Toplayıcının, imzalama ve arşivleme işlerinin ve diskin anlık durumu.' }),
      h('div', { class: 'refresh-ctl' },
        updated,
        h('label', { class: 'checkbox' }, autoBox, 'Otomatik yenile'),
        refreshBtn)),
    wrap);

  // -------------------------------------------------------------------------
  // Data
  // -------------------------------------------------------------------------

  async function refresh(background) {
    const req = ++state.req;
    progress.hidden = false;
    refreshBtn.disabled = true;
    try {
      const [st, au] = await Promise.all([
        api('/api/status', { background }),
        api('/api/audit?limit=50', { background }),
      ]);
      if (req !== state.req) return;
      render(st, au.events || []);
      ctx.setWarnings(st.warnings || []);
      updated.textContent = `Güncellendi: ${fmtWall(toWall(st.time), { date: false })}`;
    } catch (err) {
      if (req !== state.req) return;
      if (!state.loaded) {
        loading.className = '';
        loading.replaceChildren(alertBox('error', 'Durum bilgisi alınamadı.', err.message));
      }
      updated.textContent = `Yenilenemedi: ${err.message}`;
    } finally {
      if (req === state.req) {
        progress.hidden = true;
        refreshBtn.disabled = false;
        schedule();
      }
    }
  }

  function schedule() {
    clearTimeout(state.timer);
    state.timer = null;
    if (autoBox.checked && !document.hidden) state.timer = setTimeout(() => refresh(true), REFRESH_MS);
  }

  function onVisibility() {
    if (document.hidden) {
      clearTimeout(state.timer);
      state.timer = null;
    } else if (autoBox.checked) {
      refresh(true);
    }
  }
  document.addEventListener('visibilitychange', onVisibility);

  // -------------------------------------------------------------------------
  // Rendering
  // -------------------------------------------------------------------------

  function render(st, events) {
    if (!state.loaded) {
      loading.remove();
      content.hidden = false;
      state.loaded = true;
    }
    const coll = st.collector;
    const fin = st.finalizer;
    const sto = st.storage;

    renderWarnings(st.warnings || []);
    renderKpis(st, coll, sto);
    renderChart(coll, st.time);
    renderExporters(coll, st.config);
    renderSigning(st, fin, sto);
    renderStorage(sto);
    renderSystem(st);
    renderAudit(events);
  }

  function renderWarnings(list) {
    const label = { error: 'Hata', warn: 'Uyarı', info: 'Bilgi' };
    const kind = { error: 'error', warn: 'warn', info: 'info' };
    warnings.replaceChildren(...(list.length
      ? list.map((w) => alertBox(kind[w.level] || 'info', `${label[w.level] || 'Bilgi'}:`, w.message))
      : [alertBox('good', 'Her şey yolunda.', 'Sorun tespit edilmedi.')]));
  }

  function kpi(label, value, unit, sub, meter) {
    return h('div', { class: 'card kpi' },
      h('div', { class: 'kpi-label', text: label }),
      h('div', { class: 'kpi-value' }, value, unit && value !== '—' ? h('small', { text: unit }) : null),
      h('div', { class: 'kpi-sub' }, sub),
      meter || null);
  }

  function stateText(kind, iconName, text) {
    return h('span', { class: `kpi-state ${kind}` }, icon(iconName, 'icon-sm'), text);
  }

  function meterBar(usedPct) {
    const kind = usedPct >= 95 ? ' crit' : usedPct >= 85 ? ' warn' : '';
    const fill = h('span');
    fill.style.width = `${Math.min(100, Math.max(0, usedPct)).toFixed(1)}%`;
    return h('div', { class: `meter${kind}`, role: 'meter', 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-valuenow': usedPct.toFixed(0), 'aria-label': 'Disk doluluğu' }, fill);
  }

  function renderKpis(st, coll, sto) {
    const tiles = [];
    if (coll) {
      const secs = parseGoDuration(coll.interval) || 60;
      const last = coll.history?.[coll.history.length - 1];
      const flows = last ? last.flows / secs : null;
      const pkts = last ? last.packets / secs : null;
      tiles.push(kpi('Akış hızı', fmtRate(flows), '/sn', last ? `son ${fmtDuration(secs)} · toplam ${fmtInt(coll.flows)}` : 'ilk ölçüm bekleniyor'));
      tiles.push(kpi('Paket hızı', fmtRate(pkts), '/sn',
        !last ? 'ilk ölçüm bekleniyor'
          : last.errors ? stateText('warn', 'alert', `${fmtInt(last.errors)} paket çözülemedi`)
            : stateText('good', 'check', 'çözme hatası yok')));
      const allowed = coll.exporters.filter((e) => e.allowed);
      const active = allowed.filter((e) => secondsSince(e.last_seen) < ACTIVE_SEC);
      tiles.push(kpi('Aktif exporter', fmtInt(active.length), `/ ${fmtInt(allowed.length)}`,
        coll.rejected ? stateText('warn', 'alert', `${fmtInt(coll.rejected)} paket reddedildi`)
          : allowed.length && active.length === allowed.length ? stateText('good', 'check', 'hepsi veri gönderiyor')
            : allowed.length ? stateText('warn', 'alert', `${allowed.length - active.length} exporter sessiz`)
              : 'henüz paket gelmedi'));
    }
    tiles.push(kpi('İmza bekleyen dosya', fmtInt(sto.pending_files), null,
      sto.pending_files === 0 ? stateText('good', 'check', 'kuyruk boş')
        : sto.pending_files >= 3 ? stateText('warn', 'alert', `en eskisi ${sto.oldest_pending}`)
          : `en eskisi ${sto.oldest_pending}`));
    if (sto.log_disk) {
      const d = sto.log_disk;
      const used = d.total ? ((d.total - d.free) / d.total) * 100 : 0;
      tiles.push(kpi('Log diski boş', fmtBytes(d.free), null, `toplam ${fmtBytes(d.total)} · ${fmtPercent(used)} dolu`, meterBar(used)));
    }
    tiles.push(kpi('Çalışma süresi', fmtDuration(st.uptime_seconds), null, `başlangıç ${fmtServerTime(st.started, { seconds: false })}`));
    kpis.replaceChildren(...tiles);
  }

  function renderChart(coll, now) {
    if (!coll) {
      chartCard.hidden = true;
      return;
    }
    const secs = parseGoDuration(coll.interval) || 60;
    const points = (coll.history || []).map((s) => ({
      t: Date.parse(s.time), v: s.flows / secs, packets: s.packets / secs, errors: s.errors,
    }));
    const end = points.length ? points[points.length - 1].t : Date.parse(now);
    const domain = [end - 60 * secs * 1000, end];
    const last = points[points.length - 1];
    rateNow.replaceChildren(last ? h('span', {}, 'Şu an ', h('strong', { text: fmtRate(last.v) }), ' akış/sn') : '');

    if (!points.length) {
      state.chart?.destroy();
      state.chart = null;
      chartHost.replaceChildren(emptyState('clock', 'Henüz ölçüm yok', 'İlk ölçüm toplayıcı başladıktan bir dakika sonra gelir.'));
    } else if (!state.chart) {
      chartHost.replaceChildren();
      state.chart = timeChart(chartHost, {
        points,
        domain,
        gapMs: secs * 1500,
        label: `Son 60 dakikanın akış hızı. Şu an ${fmtRate(last.v)} akış/sn.`,
        tooltip: (p) => [
          h('div', { class: 'tt-time', text: fmtWall(toWall(p.t), { date: false, seconds: false }) }),
          h('div', { class: 'tt-row' }, h('span', { class: 'tt-key' }), h('strong', { text: fmtRate(p.v) }), h('span', { text: 'akış/sn' })),
          h('div', { class: 'tt-row' }, h('span', { class: 'tt-key none' }), h('strong', { text: fmtRate(p.packets) }), h('span', { text: 'paket/sn' })),
          p.errors ? h('div', { class: 'tt-row' }, h('span', { class: 'tt-key none' }), h('strong', { text: fmtInt(p.errors) }), h('span', { text: 'çözülemeyen paket' })) : null,
        ].filter(Boolean),
      });
    } else {
      state.chart.update(points, domain);
    }
    chartTable.replaceChildren(...points.slice().reverse().map((p) => h('tr', {},
      h('td', { class: 'mono', text: fmtWall(toWall(p.t), { date: false, seconds: false }) }),
      h('td', { class: 'num', text: fmtRate(p.v) }),
      h('td', { class: 'num', text: fmtRate(p.packets) }),
      h('td', { class: 'num', text: fmtInt(p.errors) }))));
  }

  function renderExporters(coll, cfg) {
    if (!coll) {
      exporters.replaceChildren(h('div', { class: 'card-body muted', text: 'Toplayıcı bilgisi yok.' }));
      return;
    }
    exportersSub.textContent = `UDP ${coll.port} · ${coll.filtered ? 'izin listesi açık' : 'izin listesi yok, her adres kabul edilir'}`;
    if (!coll.exporters.length) {
      exporters.replaceChildren(h('div', { class: 'card-body' }, emptyState('router', 'Henüz exporter’dan paket gelmedi',
        `Yönlendirici veya güvenlik duvarınızı NetFlow v5/v9 ya da IPFIX’i bu sunucunun UDP ${coll.port} portuna gönderecek şekilde ayarlayın.`)));
      return;
    }
    const rows = coll.exporters.map((e) => {
      const silent = secondsSince(e.last_seen) >= ACTIVE_SEC;
      const status = !e.allowed ? badge('crit', 'Reddedildi', 'x')
        : silent ? badge('warn', 'Sessiz', 'clock') : badge('good', 'Aktif', 'check');
      return h('tr', {},
        h('td', {}, h('div', { class: 'mono', text: e.addr }),
          e.last_error ? h('div', { class: 'small faint', title: fmtServerTime(e.last_error_at), text: `Son hata: ${e.last_error}` }) : null),
        h('td', {}, status),
        h('td', { text: (e.versions || []).join(', ') || '—' }),
        h('td', { class: 'nowrap', title: fmtServerTime(e.last_seen), text: fmtAgo(e.last_seen) }),
        h('td', { class: 'num', text: fmtInt(e.packets) }),
        h('td', { class: 'num', text: fmtInt(e.flows) }),
        h('td', { class: 'num', text: fmtInt(e.errors) }),
        h('td', { class: 'hide-sm nowrap', text: fmtServerTime(e.first_seen, { seconds: false }) }));
    });
    exporters.replaceChildren(...[
      h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
        h('thead', {}, h('tr', {},
          h('th', { scope: 'col', text: 'Adres' }),
          h('th', { scope: 'col', text: 'Durum' }),
          h('th', { scope: 'col', text: 'Biçim' }),
          h('th', { scope: 'col', text: 'Son paket' }),
          h('th', { scope: 'col', class: 'num', text: 'Paket' }),
          h('th', { scope: 'col', class: 'num', text: 'Akış' }),
          h('th', { scope: 'col', class: 'num', text: 'Hata' }),
          h('th', { scope: 'col', class: 'hide-sm', text: 'İlk görülme' }))),
        h('tbody', {}, rows))),
      coll.untracked ? h('div', { class: 'card-foot small muted', text: `Tablo sınırını aşan adreslerden ${fmtInt(coll.untracked)} paket geldi (ayrı listelenmiyor).` }) : null,
    ].filter(Boolean));
  }

  function kv(pairs) {
    return h('dl', { class: 'kv' }, pairs.filter(Boolean).map(([k, v]) =>
      k === null ? h('div', { class: 'kv-section', text: v }) : [h('dt', { text: k }), h('dd', {}, v)]));
  }

  function when(t) {
    if (!t) return h('span', { class: 'faint', text: 'henüz yok' });
    return h('span', { title: fmtServerTime(t) }, fmtServerTime(t, { seconds: false }), h('span', { class: 'faint', text: ` · ${fmtAgo(t)}` }));
  }

  function renderSigning(st, fin, sto) {
    const provider = st.tsa.provider === 'zamane' ? `TÜBİTAK Zamane${st.tsa.server ? ` (${st.tsa.server})` : ''}` : 'FreeTSA (RFC 3161)';
    const items = [h('div', {}, kv([
      ['Sağlayıcı', provider],
      fin ? ['Son zaman damgası', when(fin.last_timestamp)] : null,
      fin ? ['Son arşivlenen', fin.last_archived_file ? h('span', {}, h('span', { class: 'mono', text: fin.last_archived_file }), h('br'), when(fin.last_archive)) : when(null)] : null,
      ['İmza bekleyen', sto.pending_files ? `${fmtInt(sto.pending_files)} dosya (en eskisi ${sto.oldest_pending})` : 'yok'],
      fin ? ['Bu çalışmada', `${fmtInt(fin.timestamped)} damga · ${fmtInt(fin.archived)} arşiv · ${fmtInt(fin.failures)} hata`] : null,
      fin ? ['Son tarama', when(fin.last_sweep)] : null,
    ]))];
    if (fin?.last_timestamp_error) items.push(alertBox('error', 'Son damga hatası:', fin.last_timestamp_error));
    if (fin?.last_archive_error) items.push(alertBox('error', 'Son arşiv hatası:', fin.last_archive_error));
    signing.replaceChildren(h('div', { class: 'stack' }, items));
  }

  function diskLine(d) {
    if (!d) return h('span', { class: 'faint', text: 'bilinmiyor' });
    const used = d.total ? ((d.total - d.free) / d.total) * 100 : 0;
    return h('div', {}, `${fmtBytes(d.free)} boş / ${fmtBytes(d.total)}`, meterBar(used));
  }

  function renderStorage(sto) {
    const a = sto.archives;
    storage.replaceChildren(kv([
      ['Log dizini', h('span', { class: 'mono', text: sto.log_dir })],
      ['Log diski', diskLine(sto.log_disk)],
      ['Arşiv dizini', h('span', { class: 'mono', text: sto.archive_dir })],
      ['Arşiv diski', sto.same_disk ? 'log diskiyle aynı' : diskLine(sto.archive_disk)],
      ['Yazılan dosya', sto.active_file ? h('span', {}, h('span', { class: 'mono', text: sto.active_file }), ` · ${fmtBytes(sto.active_size)}`) : h('span', { class: 'faint', text: 'yok' })],
      ['Arşivler', `${fmtInt(a.count)} dosya · ${fmtBytes(a.bytes)}`],
      a.oldest_day ? ['Arşiv aralığı', `${a.oldest_day} – ${a.newest_day}`] : null,
      ['Saklama süresi', sto.retention_days ? `${fmtInt(sto.retention_days)} gün` : 'süresiz (otomatik silme kapalı)'],
    ]));
  }

  function renderSystem(st) {
    const rt = st.runtime;
    const web = st.web;
    system.replaceChildren(kv([
      ['Sistem kimliği', h('span', { class: 'mono', text: st.system_id })],
      ['Sürüm', st.version],
      ['Başlangıç', when(st.started)],
      ['Web arayüzü', web.tls ? h('span', {}, badge('good', 'HTTPS', 'lock'), web.cert_expires ? h('span', { class: 'muted small', text: ` sertifika bitişi ${fmtServerTime(web.cert_expires, { seconds: false })}` }) : null) : badge('warn', 'HTTP (şifresiz)', 'alert')],
      [null, 'Çalışma ortamı'],
      ['Go', rt.go_version],
      ['İşletim sistemi', `${rt.os}/${rt.arch} · ${rt.num_cpu} CPU`],
      ['Bellek', `${fmtInt(rt.memory_mb)} MB · ${fmtInt(rt.goroutines)} goroutine`],
    ]));
  }

  function renderAudit(events) {
    if (!events.length) {
      audit.replaceChildren(h('div', { class: 'card-body' }, emptyState('list', 'Henüz olay yok', 'Girişler, sorgular, dışa aktarmalar, indirmeler ve ayar değişiklikleri burada listelenir.')));
      return;
    }
    audit.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'table table-compact' },
      h('thead', {}, h('tr', {},
        h('th', { scope: 'col', text: 'Zaman' }),
        h('th', { scope: 'col', text: 'İşlem' }),
        h('th', { scope: 'col', text: 'Kullanıcı' }),
        h('th', { scope: 'col', text: 'IP adresi' }),
        h('th', { scope: 'col', text: 'Ayrıntı' }))),
      h('tbody', {}, events.map((e) => {
        const [label, kind] = ACTIONS[e.action] || [e.action, null];
        return h('tr', {},
          h('td', { class: 'mono nowrap', text: fmtServerTime(e.time) }),
          h('td', {}, badge(kind, label)),
          h('td', { text: e.user || '—' }),
          h('td', { class: 'mono', text: e.ip }),
          h('td', { class: 'mono small', text: e.detail || '' }));
      })))));
  }

  refresh(false);
  return {
    unmount() {
      state.req++;
      clearTimeout(state.timer);
      document.removeEventListener('visibilitychange', onVisibility);
      state.chart?.destroy();
    },
  };
}
