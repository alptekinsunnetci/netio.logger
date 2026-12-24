/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// Settings: the timestamp provider (the only setting changed from the web
// UI), the theme, the session, the configuration (read only) and about.

import { api } from '../api.js';
import { h, icon, alertBox, badge, spinner, toast, fmtInt, fmtServerTime } from '../util.js';

const ZAMANE_CLIENT = 'https://yazilim.kamusm.gov.tr/sites/all/modules/pubdlcnt/pubdlcnt.php?fid=114';

export function mount(root, params, ctx) {
  const tsaBody = h('div', { class: 'card-body' }, h('div', { class: 'page-loading' }, spinner(), 'Yükleniyor…'));
  const configBody = h('div', { class: 'card-body' }, h('div', { class: 'page-loading' }, spinner(), 'Yükleniyor…'));

  const card = (iconName, title, sub, body) => h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('div', {}, h('h2', { class: 'card-title' }, icon(iconName), title),
      sub ? h('div', { class: 'card-sub', text: sub }) : null)), body);

  root.append(
    card('stamp', 'Zaman damgası sağlayıcısı', 'Her saatlik dosya, saat kapandığında seçilen sağlayıcıdan zaman damgası alınarak imzalanır. Değişiklik bir sonraki dosyadan itibaren geçerlidir.', tsaBody),
    h('div', { class: 'grid-2' },
      h('div', { class: 'stack' },
        card('monitor', 'Görünüm', null, h('div', { class: 'card-body' }, themePicker())),
        card('user', 'Oturum', null, h('div', { class: 'card-body' }, sessionInfo(ctx.session)))),
      card('book', 'Hakkında', null, h('div', { class: 'card-body' }, about(ctx.session)))),
    card('sliders', 'Yapılandırma', 'Salt okunur. Değiştirmek için sunucuda netio-logger-setup reconfigure komutunu çalıştırın veya yapılandırma dosyasını düzenleyip servisi yeniden başlatın.', configBody));

  loadTSA(tsaBody);
  loadConfig(configBody);
  return {};
}

// ---------------------------------------------------------------------------
// TSA
// ---------------------------------------------------------------------------

async function loadTSA(body) {
  let s;
  try {
    s = await api('/api/tsa-settings');
  } catch (err) {
    body.replaceChildren(alertBox('error', 'Ayarlar alınamadı.', err.message));
    return;
  }

  const field = (id, label, value, { hint, ...attrs } = {}) => {
    const input = h('input', { class: 'input', id, type: 'text', autocomplete: 'off', spellcheck: 'false', ...attrs });
    input.value = value || '';
    return [h('div', { class: 'field' }, h('label', { for: id, text: label }), input, hint ? h('span', { class: 'field-hint', text: hint }) : null), input];
  };
  const option = (value, title, text) => {
    const input = h('input', { type: 'radio', name: 'provider', value });
    input.checked = (s.provider || 'freetsa') === value;
    return [h('label', { class: 'option-card' }, input, h('div', {}, h('strong', { text: title }), h('span', { text }))), input];
  };

  const [freeCard, freeRadio] = option('freetsa', 'FreeTSA', 'Ücretsiz, RFC 3161 uyumlu zaman damgası (freetsa.org). Ek kurulum gerekmez.');
  const [zamaneCard, zamaneRadio] = option('zamane', 'TÜBİTAK Zamane', 'Kamu SM zaman damgası. Kullanıcı hesabı, Zamane istemcisi (JAR) ve Java 8 gerekir.');
  // The JAR is run on the server, so its path is only set there.
  const [jarField, jar] = field('zamane-jar', 'JAR dosya yolu', s.zamane_jar_path, {
    readonly: true, class: 'input mono', placeholder: 'Ayarlanmamış',
    hint: 'Güvenlik nedeniyle yalnızca sunucuda değiştirilir: sudo /usr/local/sbin/netio-logger-setup reconfigure',
  });
  const [userField, user] = field('zamane-user', 'Kullanıcı adı', s.zamane_user);
  const [passField, pass] = field('zamane-pass', 'Şifre', '', {
    type: 'password', autocomplete: 'new-password',
    placeholder: s.zamane_pass ? 'Kayıtlı şifre korunur' : '',
    hint: s.zamane_pass ? 'Boş bırakırsanız kayıtlı şifre değişmez. Sunucu, port, kullanıcı adı veya JAR yolu değişirse şifreyi yeniden girin.' : null,
  });
  const [serverField, server] = field('zamane-server', 'Sunucu adresi', s.zamane_server, { placeholder: 'http://zd.kamusm.gov.tr', class: 'input mono' });
  const [portField, port] = field('zamane-port', 'Port', s.zamane_port || '80', { inputmode: 'numeric', maxlength: 5, class: 'input mono' });

  // The stored password is only kept for the server, user and client it was
  // entered for; the server refuses to move it to new ones.
  const target = () => [jar.value.trim(), user.value.trim(), server.value.trim(), port.value.trim() || '80'].join('\n');
  const savedTarget = target();
  const syncPass = () => {
    if (!s.zamane_pass) return;
    const moved = target() !== savedTarget;
    pass.placeholder = moved ? 'Şifreyi yeniden girin' : 'Kayıtlı şifre korunur';
    pass.required = moved;
  };
  [jar, user, server, port].forEach((el) => el.addEventListener('input', syncPass));

  jarField.classList.add('full');
  const zamane = h('div', { class: 'stack' },
    alertBox('info', 'Zamane kurulumu:', h('span', {},
      h('a', { href: ZAMANE_CLIENT, target: '_blank', rel: 'noopener noreferrer', text: 'Zamane istemcisini' }),
      ' indirin, ZIP içindeki JAR dosyasını sunucuya çıkarın ve sunucuda Java 1.8 kurulu olduğundan emin olun. JAR yolunu sunucuda ',
      h('code', { text: 'netio-logger-setup reconfigure' }), ' ile girin; kullanıcı ve şifre buradan da değiştirilebilir.')),
    h('div', { class: 'form-grid' }, jarField, userField, passField, serverField, portField));

  const result = h('div', { hidden: true });
  const saveBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, icon('check'), 'Kaydet');
  const sync = () => {
    zamane.hidden = !zamaneRadio.checked;
  };
  freeRadio.addEventListener('change', sync);
  zamaneRadio.addEventListener('change', sync);
  sync();

  const form = h('form', { class: 'stack', novalidate: true },
    h('fieldset', { class: 'option-cards' }, h('legend', { class: 'sr-only', text: 'Sağlayıcı' }), freeCard, zamaneCard),
    zamane,
    result,
    h('div', { class: 'form-actions' }, saveBtn));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    saveBtn.disabled = true;
    result.hidden = true;
    try {
      await api('/api/tsa-settings', {
        method: 'POST',
        body: {
          provider: zamaneRadio.checked ? 'zamane' : 'freetsa',
          zamane_jar_path: jar.value.trim(),
          zamane_user: user.value.trim(),
          zamane_pass: pass.value,
          zamane_server: server.value.trim(),
          zamane_port: port.value.trim() || '80',
        },
      });
      pass.value = '';
      result.replaceChildren(alertBox('good', 'Kaydedildi.', 'Bir sonraki saatlik dosya bu sağlayıcıyla imzalanacak.'));
      toast('Zaman damgası ayarları kaydedildi', 'good');
    } catch (err) {
      result.replaceChildren(alertBox('error', 'Kaydedilemedi.', err.message));
    } finally {
      result.hidden = false;
      saveBtn.disabled = false;
    }
  });
  body.replaceChildren(form);
}

// ---------------------------------------------------------------------------
// Theme, session, about
// ---------------------------------------------------------------------------

function themePicker() {
  const choices = [['system', 'Sistem', 'monitor'], ['light', 'Açık', 'sun'], ['dark', 'Koyu', 'moon']];
  const buttons = choices.map(([value, label, ic]) => h('button', {
    type: 'button', dataset: { value }, onclick: () => window.netioTheme.set(value),
  }, icon(ic, 'icon-sm'), ` ${label}`));
  const sync = () => {
    for (const b of buttons) b.setAttribute('aria-pressed', String(b.dataset.value === window.netioTheme.get()));
  };
  sync();
  document.addEventListener('netio-theme', sync);
  return h('div', { class: 'stack' },
    h('div', { class: 'segmented', role: 'group', 'aria-label': 'Tema' }, buttons),
    h('p', { class: 'small muted', text: 'Seçim bu tarayıcıda saklanır. "Sistem", işletim sisteminin açık/koyu ayarını izler.' }));
}

function sessionInfo(s) {
  if (!s) return '';
  const basic = s.method === 'basic';
  return h('dl', { class: 'kv' },
    h('dt', { text: 'Kullanıcı' }), h('dd', { text: s.user }),
    h('dt', { text: 'Giriş yöntemi' }), h('dd', {}, basic ? badge(null, 'HTTP Basic', 'key') : badge('info', 'Oturum çerezi', 'lock')),
    basic ? null : [h('dt', { text: 'İşlem yapılmazsa bitiş' }), h('dd', { text: fmtServerTime(s.expires_at, { seconds: false }) })],
    h('dt', { text: 'Kural' }), h('dd', { text: basic ? 'Tarayıcı her istekte kullanıcı adı ve şifreyi gönderir' : '30 dakika işlem yapılmazsa ya da girişten 12 saat sonra kapanır' }));
}

function about(s) {
  return h('div', { class: 'stack' },
    h('dl', { class: 'kv' },
      h('dt', { text: 'Ürün' }), h('dd', {}, h('strong', { text: 'netio.logger' }), ' · 5651 sayılı Kanun uyumlu NetFlow/IPFIX log yönetimi'),
      h('dt', { text: 'Sürüm' }), h('dd', { class: 'mono', text: s?.version || '—' }),
      h('dt', { text: 'Lisans' }), h('dd', {}, h('a', { href: 'https://www.apache.org/licenses/LICENSE-2.0', target: '_blank', rel: 'noopener noreferrer', text: 'Apache License 2.0' })),
      h('dt', { text: 'Telif' }), h('dd', { text: '© 2026 Alptekin Sünnetci' }),
      h('dt', { text: 'Kaynak kod' }), h('dd', {}, h('a', { href: 'https://github.com/alptekinsunnetci/netio.logger', target: '_blank', rel: 'noopener noreferrer', text: 'github.com/alptekinsunnetci/netio.logger' }))),
    h('p', { class: 'small muted', text: 'Ticari kullanımlarda ve türev çalışmalarda LICENSE ve NOTICE dosyalarındaki telif bildirimi korunmalıdır.' }));
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

async function loadConfig(body) {
  let c;
  try {
    c = (await api('/api/status')).config;
  } catch (err) {
    body.replaceChildren(alertBox('error', 'Yapılandırma alınamadı.', err.message));
    return;
  }
  const yes = (v) => (v ? badge('good', 'Açık', 'check') : badge(null, 'Kapalı'));
  const rows = [
    ['Sistem kimliği', h('span', { class: 'mono', text: c.system_id }), 'Arşiv dosya adlarında kullanılır'],
    ['NetFlow/IPFIX portu', `UDP ${c.listen_port}`, null],
    ['Çözücü işçi sayısı', fmtInt(c.worker_count), null],
    ['IPv6 kaydı', yes(c.log_ipv6), null],
    ['İzinli exporter’lar', c.allowed_exporters?.length
      ? h('span', { class: 'mono', text: c.allowed_exporters.join(', ') })
      : h('span', {}, badge('warn', 'Tümü', 'alert'), ' izin listesi yok'), null],
    ['Log dizini', h('span', { class: 'mono', text: c.log_dir }), null],
    ['Arşiv dizini', h('span', { class: 'mono', text: c.archive_dir }), null],
    ['Saklama süresi', c.retention_days ? `${fmtInt(c.retention_days)} gün` : 'Süresiz', '5651 kapsamında en az 1 yıl (365 gün)'],
    ['Web portu', String(c.web_port), null],
    ['Web kullanıcısı', h('span', { class: 'mono', text: c.web_user }), null],
    ['HTTPS', yes(c.web_tls), null],
    ['Metrik adresi', h('span', { class: 'mono', text: c.metrics_addr }), '/metrics ve /health'],
  ];
  body.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
    h('tbody', {}, rows.map(([k, v, note]) => h('tr', {},
      h('th', { scope: 'row', text: k }),
      h('td', {}, v),
      h('td', { class: 'small muted hide-sm', text: note || '' })))))));
  body.classList.add('flush');
}
