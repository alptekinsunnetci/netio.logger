/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// Audit log (administrators only): everything web UI users did, kept in
// daily files chained with SHA-256, searchable, exportable and verifiable.

import { api } from '../api.js';
import {
  h, icon, alertBox, emptyState, badge, toast, download, fmtInt, fmtServerTime, serverNowWall, wallDateKey,
} from '../util.js';
import { ACTIONS } from './status.js';

export function mount(root, params, ctx) {
  const state = { page: 1, controller: null };
  const today = wallDateKey(serverNowWall());
  const weekAgo = wallDateKey(new Date(serverNowWall().getTime() - 6 * 86400000));

  const from = h('input', { class: 'input', id: 'a-from', type: 'date', value: weekAgo });
  const to = h('input', { class: 'input', id: 'a-to', type: 'date', value: today });
  const user = h('input', { class: 'input mono', id: 'a-user', type: 'text', autocomplete: 'off', placeholder: 'admin' });
  const action = h('select', { class: 'select', id: 'a-action' },
    h('option', { value: '' }, 'Tümü'),
    Object.entries(ACTIONS).map(([v, [l]]) => h('option', { value: v }, l)));
  const text = h('input', { class: 'input', id: 'a-q', type: 'text', autocomplete: 'off', placeholder: '203.0.113.5' });
  const field = (id, label, input) => h('div', { class: 'field' }, h('label', { for: id, text: label }), input);

  const verifyResult = h('div', { hidden: true });
  const form = h('form', { class: 'search-form', novalidate: true },
    h('div', { class: 'form-grid' },
      field('a-from', 'Başlangıç günü', from), field('a-to', 'Bitiş günü', to),
      field('a-user', 'Kullanıcı', user), field('a-action', 'İşlem', action), field('a-q', 'Ayrıntıda / IP’de ara', text)),
    h('div', { class: 'form-actions' },
      h('button', { class: 'btn btn-primary', type: 'submit' }, icon('search'), 'Listele'),
      h('span', { class: 'spacer' }),
      h('button', { class: 'btn btn-secondary', type: 'button', onclick: exportCSV }, icon('download'), 'CSV indir'),
      h('button', { class: 'btn btn-secondary', type: 'button', onclick: verify }, icon('shield'), 'Zinciri doğrula')),
    verifyResult);
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    state.page = 1;
    run();
  });

  const summary = h('div', { class: 'results-summary' });
  const body = h('div');
  const pager = h('div', { class: 'pager', hidden: true });
  root.append(
    h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('div', {},
        h('h2', { class: 'card-title' }, icon('history'), 'Denetim kaydı'),
        h('p', { class: 'card-sub', text: 'Girişler, sorgular, dışa aktarmalar, NAT sorguları, delil paketleri, indirmeler, kullanıcı ve ayar değişiklikleri. Her kayıt bir öncekinin SHA-256 özetini taşır; silinen, değiştirilen veya araya eklenen kayıt doğrulamada ortaya çıkar.' }))),
      h('div', { class: 'card-body' }, form)),
    h('section', { class: 'card' }, h('div', { class: 'results-head' }, summary), body, pager));

  function qs() {
    const p = new URLSearchParams();
    p.set('from', from.value || weekAgo);
    p.set('to', to.value || today);
    if (user.value.trim()) p.set('user', user.value.trim());
    if (action.value) p.set('action', action.value);
    if (text.value.trim()) p.set('q', text.value.trim());
    return p;
  }

  async function run() {
    state.controller?.abort();
    const controller = new AbortController();
    state.controller = controller;
    const p = qs();
    p.set('page', state.page);
    p.set('page_size', 100);
    try {
      const data = await api(`/api/audit?${p}`, { signal: controller.signal });
      render(data);
    } catch (err) {
      if (err.name === 'AbortError') return;
      body.replaceChildren(h('div', { class: 'card-body' }, alertBox('error', 'Denetim kaydı alınamadı.', err.message)));
      pager.hidden = true;
    }
  }

  function render(data) {
    summary.replaceChildren(
      h('span', {}, h('strong', { text: fmtInt(data.total) }), ' olay'),
      h('span', { text: `${data.from} – ${data.to}` }),
      data.persistent ? null : badge('warn', 'Yalnızca bellekte', 'alert'));
    if (!data.events.length) {
      body.replaceChildren(emptyState('history', 'Olay yok', 'Seçilen günlerde filtrelere uyan olay bulunamadı.'));
      pager.hidden = true;
      return;
    }
    body.replaceChildren(h('div', { class: 'table-wrap tall' }, h('table', { class: 'table table-compact' },
      h('thead', {}, h('tr', {},
        h('th', { scope: 'col', class: 'num', text: '#' }),
        h('th', { scope: 'col', text: 'Zaman' }),
        h('th', { scope: 'col', text: 'İşlem' }),
        h('th', { scope: 'col', text: 'Kullanıcı' }),
        h('th', { scope: 'col', text: 'Rol' }),
        h('th', { scope: 'col', text: 'IP adresi' }),
        h('th', { scope: 'col', text: 'Ayrıntı' }))),
      h('tbody', {}, data.events.map((e) => {
        const [label, kind] = ACTIONS[e.action] || [e.action, null];
        return h('tr', {},
          h('td', { class: 'num mono small', title: `özet ${e.hash}`, text: String(e.seq) }),
          h('td', { class: 'mono nowrap', text: fmtServerTime(e.time) }),
          h('td', {}, badge(kind, label)),
          h('td', { text: e.user || '—' }),
          h('td', { class: 'small', text: e.role === 'admin' ? 'Yönetici' : e.role === 'operator' ? 'Operatör' : '—' }),
          h('td', { class: 'mono', text: e.ip }),
          h('td', { class: 'mono small', text: e.detail || '' }));
      })))));
    const pages = data.total_pages;
    pager.hidden = pages <= 1;
    pager.replaceChildren(
      h('span', { text: `sayfa ${fmtInt(data.page)} / ${fmtInt(pages)}` }),
      h('nav', { class: 'pager-buttons', 'aria-label': 'Sayfalar' },
        h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: data.page <= 1, onclick: () => { state.page--; run(); } }, icon('chevron-left'), 'Yeni'),
        h('button', { class: 'btn btn-ghost btn-sm', type: 'button', disabled: data.page >= pages, onclick: () => { state.page++; run(); } }, 'Eski', icon('chevron-right'))));
  }

  async function exportCSV() {
    try {
      await api('/api/session');
      download(`/api/audit/export?${qs()}`);
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  async function verify() {
    verifyResult.hidden = false;
    verifyResult.replaceChildren(alertBox('info', null, 'Zincir doğrulanıyor…'));
    try {
      const r = await api('/api/audit/verify', { method: 'POST', body: {} });
      verifyResult.replaceChildren(r.ok
        ? alertBox('good', 'Zincir sağlam.', `${fmtInt(r.files)} dosya, ${fmtInt(r.events)} olay${r.first ? ` (${fmtServerTime(r.first)} – ${fmtServerTime(r.last)})` : ''}. Kayıt silinmemiş, değiştirilmemiş, sırası bozulmamış.`)
        : alertBox('error', 'Zincir bozuk!', r.error));
    } catch (err) {
      verifyResult.replaceChildren(alertBox('error', 'Doğrulanamadı.', err.message));
    }
  }

  run();
  return { unmount() { state.controller?.abort(); } };
}
