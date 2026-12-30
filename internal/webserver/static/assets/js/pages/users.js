/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// Users (administrators only): accounts besides the built-in administrator
// of the configuration, with the operator or administrator role.

import { api } from '../api.js';
import { h, icon, alertBox, badge, spinner, toast, openDialog, fmtServerTime } from '../util.js';

export const ROLES = {
  admin: ['Yönetici', 'Her şey: kullanıcılar, ayarlar ve denetim kaydı dahil'],
  operator: ['Operatör', 'Arama, dışa aktarma, NAT sorgusu, DHCP, arşiv indirme, delil paketi'],
};

export function mount(root, params, ctx) {
  const list = h('div', { class: 'card-body' }, h('div', { class: 'page-loading' }, spinner(), 'Yükleniyor…'));
  const addBody = h('div', { class: 'card-body' });
  root.append(
    h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('div', {},
        h('h2', { class: 'card-title' }, icon('users'), 'Kullanıcılar'),
        h('p', { class: 'card-sub', text: 'Her kullanıcı kendi adıyla oturum açar; yaptığı her işlem denetim kaydına adıyla yazılır. Bir hesabın rolü, şifresi veya durumu değişince açık oturumları kapanır.' }))),
      list),
    h('section', { class: 'card' },
      h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, icon('plus'), 'Yeni kullanıcı')),
      addBody));

  let minPassword = 10;
  const roleSelect = (id, value) => {
    const sel = h('select', { class: 'select', id }, Object.entries(ROLES).map(([v, [l]]) => h('option', { value: v }, l)));
    sel.value = value || 'operator';
    return sel;
  };

  async function load() {
    let data;
    try {
      data = await api('/api/users');
    } catch (err) {
      list.replaceChildren(alertBox('error', 'Kullanıcılar alınamadı.', err.message));
      return;
    }
    minPassword = data.min_password;
    renderAdd(data.enabled);
    const rows = [
      h('tr', {},
        h('td', {}, h('strong', { class: 'mono', text: data.builtin }), ' ', badge('info', 'Yerleşik')),
        h('td', { text: ROLES.admin[0] }),
        h('td', {}, badge('good', 'Etkin')),
        h('td', { class: 'small muted', colspan: 2, text: 'Yapılandırmadaki WEB_USER / WEB_PASS; şifresi sunucuda değiştirilir.' }),
        h('td', {})),
      ...data.users.map((u) => h('tr', { class: u.disabled ? 'is-dim' : null },
        h('td', { class: 'mono', text: u.name }),
        h('td', { text: ROLES[u.role]?.[0] || u.role }),
        h('td', {}, u.disabled ? badge(null, 'Devre dışı') : badge('good', 'Etkin')),
        h('td', { class: 'small', text: fmtServerTime(u.created, { seconds: false }) }),
        h('td', { class: 'small', text: fmtServerTime(u.password_changed, { seconds: false }) }),
        h('td', { class: 'nowrap' }, actions(u)))),
    ];
    list.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
      h('thead', {}, h('tr', {},
        h('th', { scope: 'col', text: 'Kullanıcı' }),
        h('th', { scope: 'col', text: 'Rol' }),
        h('th', { scope: 'col', text: 'Durum' }),
        h('th', { scope: 'col', text: 'Oluşturma' }),
        h('th', { scope: 'col', text: 'Son şifre değişimi' }),
        h('th', { scope: 'col', text: '' }))),
      h('tbody', {}, rows))));
    list.classList.add('flush');
  }

  function actions(u) {
    const self = u.name === ctx.session?.user;
    const btn = (ic, label, fn, disabled) => h('button', {
      class: 'btn btn-icon btn-ghost btn-sm', type: 'button', title: label, 'aria-label': `${label}: ${u.name}`, disabled, onclick: fn,
    }, icon(ic));
    return [
      btn('edit', 'Rolü değiştir', () => editRole(u), self),
      btn('key', 'Şifre belirle', () => setPassword(u)),
      btn(u.disabled ? 'check' : 'pause', u.disabled ? 'Etkinleştir' : 'Devre dışı bırak', () => update(u, { disabled: !u.disabled }, u.disabled ? 'etkinleştirildi' : 'devre dışı bırakıldı'), self),
      btn('trash', 'Sil', () => remove(u), self),
    ];
  }

  async function update(u, body, what) {
    try {
      await api(`/api/users/${encodeURIComponent(u.name)}`, { method: 'PUT', body });
      toast(`${u.name} ${what}`, 'good');
      load();
      return true;
    } catch (err) {
      toast(err.message, 'error', 7000);
      return false;
    }
  }

  function editRole(u) {
    const sel = roleSelect('dlg-role', u.role);
    const dlg = openDialog({
      title: `${u.name}: rol`,
      content: [h('div', { class: 'field' }, h('label', { for: 'dlg-role', text: 'Rol' }), sel,
        h('span', { class: 'field-hint', text: 'Rol değişince kullanıcının açık oturumları kapanır.' }))],
      actions: [
        h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dlg.close() }, 'Vazgeç'),
        h('button', { class: 'btn btn-primary', type: 'button', onclick: async () => { if (await update(u, { role: sel.value }, 'rolü değiştirildi')) dlg.close(); } }, 'Kaydet'),
      ],
    });
  }

  function setPassword(u) {
    const p1 = h('input', { class: 'input', id: 'dlg-p1', type: 'password', autocomplete: 'new-password', minlength: minPassword });
    const p2 = h('input', { class: 'input', id: 'dlg-p2', type: 'password', autocomplete: 'new-password' });
    const err = h('div', { hidden: true });
    const dlg = openDialog({
      title: `${u.name}: yeni şifre`,
      content: [
        h('div', { class: 'field' }, h('label', { for: 'dlg-p1', text: 'Yeni şifre' }), p1, h('span', { class: 'field-hint', text: `En az ${minPassword} karakter` })),
        h('div', { class: 'field' }, h('label', { for: 'dlg-p2', text: 'Yeni şifre (tekrar)' }), p2),
        err],
      actions: [
        h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dlg.close() }, 'Vazgeç'),
        h('button', {
          class: 'btn btn-primary', type: 'button', onclick: async () => {
            if (p1.value !== p2.value) {
              err.replaceChildren(alertBox('error', null, 'Şifreler aynı değil.'));
              err.hidden = false;
              return;
            }
            if (await update(u, { password: p1.value }, 'için şifre belirlendi')) dlg.close();
          },
        }, 'Kaydet'),
      ],
    });
    p1.focus();
  }

  function remove(u) {
    const dlg = openDialog({
      title: 'Kullanıcıyı sil',
      content: [h('p', {}, h('strong', { class: 'mono', text: u.name }), ' silinsin mi? Açık oturumları hemen kapanır. Denetim kaydındaki geçmişi korunur.')],
      actions: [
        h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dlg.close() }, 'Vazgeç'),
        h('button', {
          class: 'btn btn-danger', type: 'button', onclick: async () => {
            try {
              await api(`/api/users/${encodeURIComponent(u.name)}`, { method: 'DELETE' });
              toast(`${u.name} silindi`, 'good');
              dlg.close();
              load();
            } catch (e) {
              toast(e.message, 'error', 7000);
            }
          },
        }, icon('trash'), 'Sil'),
      ],
    });
  }

  function renderAdd(enabled) {
    if (!enabled) {
      addBody.replaceChildren(alertBox('warn', 'Kullanıcı deposu açılamadı.', 'Sunucu günlüğüne bakın (USERS_FILE). Yalnızca yerleşik yönetici oturum açabilir.'));
      return;
    }
    const name = h('input', { class: 'input mono', id: 'u-name', type: 'text', autocomplete: 'off', spellcheck: 'false', maxlength: 64, required: true });
    const role = roleSelect('u-role');
    const p1 = h('input', { class: 'input', id: 'u-p1', type: 'password', autocomplete: 'new-password', required: true });
    const p2 = h('input', { class: 'input', id: 'u-p2', type: 'password', autocomplete: 'new-password', required: true });
    const result = h('div', { hidden: true });
    const roleHint = h('span', { class: 'field-hint', text: ROLES.operator[1] });
    role.addEventListener('change', () => { roleHint.textContent = ROLES[role.value][1]; });
    const form = h('form', { class: 'stack', novalidate: true },
      h('div', { class: 'form-grid' },
        h('div', { class: 'field' }, h('label', { for: 'u-name', text: 'Kullanıcı adı' }), name, h('span', { class: 'field-hint', text: 'Harf, rakam ve . _ @ -' })),
        h('div', { class: 'field' }, h('label', { for: 'u-role', text: 'Rol' }), role, roleHint),
        h('div', { class: 'field' }, h('label', { for: 'u-p1', text: 'Şifre' }), p1, h('span', { class: 'field-hint', text: `En az ${minPassword} karakter` })),
        h('div', { class: 'field' }, h('label', { for: 'u-p2', text: 'Şifre (tekrar)' }), p2)),
      result,
      h('div', { class: 'form-actions' }, h('button', { class: 'btn btn-primary', type: 'submit' }, icon('plus'), 'Ekle')));
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      result.hidden = true;
      if (p1.value !== p2.value) {
        result.replaceChildren(alertBox('error', null, 'Şifreler aynı değil.'));
        result.hidden = false;
        return;
      }
      try {
        await api('/api/users', { method: 'POST', body: { name: name.value.trim(), role: role.value, password: p1.value } });
        toast(`${name.value.trim()} eklendi`, 'good');
        form.reset();
        load();
      } catch (err) {
        result.replaceChildren(alertBox('error', 'Eklenemedi.', err.message));
        result.hidden = false;
      }
    });
    addBody.replaceChildren(form);
  }

  load();
  return {};
}
