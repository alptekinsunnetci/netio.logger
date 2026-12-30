/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// Settings, in tabs: general (theme, session, own password, about), the
// timestamp provider, collection and storage, and notifications (the last
// three for administrators), and the configuration in use (read only).

import { api } from '../api.js';
import { h, icon, alertBox, badge, spinner, toast, openDialog, tabs, fmtInt, fmtServerTime } from '../util.js';

const ZAMANE_CLIENT = 'https://yazilim.kamusm.gov.tr/sites/all/modules/pubdlcnt/pubdlcnt.php?fid=114';

export function mount(root, params, ctx) {
  const loadingBody = () => h('div', { class: 'card-body' }, h('div', { class: 'page-loading' }, spinner(), 'Yükleniyor…'));
  const card = (iconName, title, sub, body) => h('section', { class: 'card' },
    h('div', { class: 'card-head' }, h('div', {}, h('h2', { class: 'card-title' }, icon(iconName), title),
      sub ? h('div', { class: 'card-sub', text: sub }) : null)), body);

  const admin = ctx.session?.role === 'admin';
  const ownPassword = ctx.session && !ctx.session.builtin;
  const tsaBody = loadingBody();
  const configBody = loadingBody();
  const server = admin ? serverSettings(ctx.session) : null;
  const restartNote = 'Değişiklikler servis yeniden başlatılınca geçerli olur.';

  const items = [
    {
      id: 'general', label: 'Genel', icon: 'user', panel: h('div', { class: 'grid-2' },
        h('div', { class: 'stack' },
          card('monitor', 'Görünüm', null, h('div', { class: 'card-body' }, themePicker())),
          card('user', 'Oturum', null, h('div', { class: 'card-body' }, sessionInfo(ctx.session))),
          ownPassword ? card('key', 'Şifremi değiştir', 'Şifre değişince açık oturumlarınız kapanır; yeni şifreyle tekrar giriş yaparsınız.', h('div', { class: 'card-body' }, passwordForm())) : null),
        card('book', 'Hakkında', null, h('div', { class: 'card-body' }, about(ctx.session)))),
    },
    admin ? {
      id: 'tsa', label: 'Zaman damgası', icon: 'stamp',
      panel: card('stamp', 'Zaman damgası sağlayıcısı', 'Her saatlik dosya, saat kapandığında seçilen sağlayıcıdan zaman damgası alınarak imzalanır. Değişiklik bir sonraki dosyadan itibaren geçerlidir.', tsaBody),
    } : null,
    admin ? {
      id: 'collection', label: 'Toplama ve saklama', icon: 'router',
      panel: card('router', 'Toplama ve saklama', `${restartNote} Dizinler, portlar, HTTPS, web kullanıcısı ve yedek hedefi güvenlik nedeniyle yalnızca sunucuda (netio-logger-setup reconfigure) değiştirilir.`, server.bodies.collection),
    } : null,
    admin ? {
      id: 'alerts', label: 'Bildirimler', icon: 'bell',
      panel: card('bell', 'Bildirimler', `Sorunlar (zaman damgası hatası, susan cihaz, dolan disk, bozuk arşiv…) web arayüzünün yanı sıra bu kanallardan bildirilir. ${restartNote}`, server.bodies.alerts),
    } : null,
    {
      id: 'config', label: 'Yapılandırma', icon: 'sliders',
      panel: card('sliders', 'Yapılandırma', admin
        ? 'Servisin şu an kullandığı değerler (salt okunur). Bir kısmı Toplama ve saklama ile Bildirimler sekmelerinden, diğerleri sunucuda netio-logger-setup reconfigure ile değiştirilir.'
        : 'Servisin şu an kullandığı değerler (salt okunur).', configBody),
    },
  ].filter(Boolean);
  const tabBar = tabs(items, {
    selected: params.get('tab'),
    label: 'Ayar grupları',
    onSelect: (id) => ctx.setParams(new URLSearchParams(id === 'general' ? '' : { tab: id }), { replace: true }),
  });
  root.append(...[server?.notice, tabBar.el].filter(Boolean));

  if (admin) {
    loadTSA(tsaBody);
    server.load();
  }
  loadConfig(configBody);
  return {
    update(p) {
      tabBar.select(p.get('tab'));
    },
  };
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
// Server settings (config.env): two tabs, one form each
// ---------------------------------------------------------------------------

const RESTART_POLL_MS = 2000;
const RESTART_WAIT_MS = 10 * 60 * 1000;
const FIREWALL_HINT = 'setup.sh güvenlik duvarını yönetiyorsa yeni adresler için sunucuda netio-logger-setup reconfigure da çalıştırın.';
const SMTP_TARGET = ['SMTP_HOST', 'SMTP_PORT', 'SMTP_TLS', 'SMTP_USER'];

// confirmDialog resolves to true when the user confirms.
function confirmDialog({ title, content, ok, danger = false }) {
  return new Promise((resolve) => {
    let answer = false;
    const dlg = openDialog({
      title,
      content,
      actions: [
        h('button', { class: 'btn btn-ghost', type: 'button', onclick: () => dlg.close() }, 'Vazgeç'),
        h('button', {
          class: `btn ${danger ? 'btn-danger' : 'btn-primary'}`, type: 'button', onclick: () => {
            answer = true;
            dlg.close();
          },
        }, ok),
      ],
      onClose: () => resolve(answer),
    });
  });
}

/**
 * The settings of config.env the web UI may change, in two tabs: collection
 * and storage, and notifications. Each tab saves only its own settings; the
 * notice of a pending restart is shown above the tabs.
 */
function serverSettings(session) {
  const loadingBody = () => h('div', { class: 'card-body' }, h('div', { class: 'page-loading' }, spinner(), 'Yükleniyor…'));
  const notice = h('div');
  const bodies = { collection: loadingBody(), alerts: loadingBody() };
  const forms = {};
  let st = null;

  // render shows next. After a tab is saved the other one is rebuilt only
  // when it has no unsaved changes.
  function render(next, saved) {
    st = next;
    notice.replaceChildren(pendingNotice(st, session) || '');
    for (const group of Object.keys(bodies)) {
      if (saved && group !== saved && forms[group]?.dirty) continue;
      forms[group] = buildForm(group);
      bodies[group].replaceChildren(forms[group].el);
    }
  }

  async function load() {
    try {
      render(await api('/api/server-settings'));
    } catch (err) {
      for (const body of Object.values(bodies)) body.replaceChildren(alertBox('error', 'Ayarlar alınamadı.', err.message));
    }
  }

  // A shorter retention period deletes archives: the server asks for a
  // confirmation (409), which is given here.
  async function send(payload) {
    try {
      return await api('/api/server-settings', { method: 'POST', body: payload });
    } catch (err) {
      if (err.status !== 409) throw err;
      const ok = await confirmDialog({
        title: 'Saklama süresi kısalıyor',
        content: [
          h('p', { text: err.message.replace(/\s*Onaylayıp yeniden kaydedin\.$/, '') }),
          h('p', { class: 'small muted', text: '5651 kapsamında trafik kayıtları en az 1 yıl saklanmalıdır.' }),
        ],
        ok: 'Onayla ve kaydet',
        danger: true,
      });
      if (!ok) return null;
      return api('/api/server-settings', { method: 'POST', body: { ...payload, confirm_retention: true } });
    }
  }

  async function reset() {
    const ok = await confirmDialog({
      title: 'config.env değerlerine dönülsün mü?',
      content: [h('p', { text: 'Web arayüzünden yapılan tüm değişiklikler (iki sekmedeki ayarlar ve SMTP şifresi) silinir; servis yeniden başlatılınca yapılandırma dosyasındaki değerler geçerli olur.' })],
      ok: 'Değişiklikleri sil',
      danger: true,
    });
    if (!ok) return;
    try {
      const next = await send({ reset: true });
      if (!next) return;
      render(next);
      toast('Web arayüzündeki değişiklikler silindi', 'good');
    } catch (err) {
      toast(err.message, 'error', 8000);
    }
  }

  function buildForm(group) {
    const byKey = Object.fromEntries(st.settings.map((s) => [s.key, s]));
    const inputs = {};
    const marks = (s) => [
      s.source === 'panel' ? [' ', h('span', { title: 'Web arayüzünde değiştirildi; config.env değerinin yerine geçer' }, badge('info', 'panelden'))] : null,
      s.pending ? [' ', h('span', { title: 'Kaydedildi; servis yeniden başlatılınca geçerli olur' }, badge('warn', 'bekliyor'))] : null,
    ];
    const hintOf = (key, hint) => h('span', { class: 'field-hint' }, hint ? `${hint} ` : null, h('code', { text: key }));
    const field = (key, label, { hint, full, mono, type = 'text', ...attrs } = {}) => {
      const input = h('input', { class: mono ? 'input mono' : 'input', id: `cfg-${key}`, type, autocomplete: 'off', spellcheck: 'false', ...attrs });
      input.value = byKey[key].value;
      inputs[key] = input;
      return h('div', { class: full ? 'field full' : 'field' }, h('label', { for: input.id }, label, marks(byKey[key])), input, hintOf(key, hint));
    };
    const number = (key, label, min, max, opts = {}) => field(key, label, { type: 'number', inputmode: 'numeric', min, max, step: 1, ...opts });
    const section = (text) => h('div', { class: 'kv-section full', text });

    let fields;
    let smtpPass = null;
    if (group === 'collection') {
      const ipv6 = h('input', { type: 'checkbox', id: 'cfg-LOG_IPV6' });
      ipv6.checked = byKey.LOG_IPV6.value === 'true';
      inputs.LOG_IPV6 = { get value() { return ipv6.checked ? 'true' : 'false'; } };
      fields = [
        section('Akış toplama'),
        field('ALLOWED_EXPORTERS', 'İzin verilen cihazlar', {
          full: true, mono: true, placeholder: 'Boş: her adres kabul edilir',
          hint: `Akış gönderen router/firewall adresleri; virgülle ayrılmış IP veya CIDR. ${FIREWALL_HINT}`,
        }),
        h('div', { class: 'field' },
          h('span', { class: 'field-label' }, 'IPv6', marks(byKey.LOG_IPV6)),
          h('label', { class: 'checkbox' }, ipv6, 'IPv6 akışlarını da kaydet'),
          hintOf('LOG_IPV6')),
        number('WORKER_COUNT', 'Çözümleyici iş parçacığı', 1, 1024),
        section('Saklama'),
        number('RETENTION_DAYS', 'Saklama süresi (gün)', 0, 36500, {
          hint: '0 = süresiz. 5651 kapsamında en az 365 gün. Kısaltmak, süresi dolan imzalı arşivleri siler.',
        }),
        section('Doğrulama ve yedekleme'),
        number('VERIFY_INTERVAL_HOURS', 'Arşiv doğrulama aralığı (saat)', 0, 8760, { hint: '0 = kapalı.' }),
        number('VERIFY_FULL_DAYS', 'Yeniden doğrulama (gün)', 0, 36500, { hint: 'Doğrulanmış bir arşiv bu kadar günde bir yeniden doğrulanır.' }),
        number('BACKUP_INTERVAL_MINUTES', 'Yedekleme aralığı (dakika)', 5, 10080, {
          disabled: !st.backup, hint: st.backup ? null : 'Yedek hedefi tanımlı değil; hedef sunucuda ayarlanır.',
        }),
        section('DHCP kayıtları'),
        field('SYSLOG_ALLOWED', 'İzin verilen DHCP sunucuları', {
          full: true, mono: true, disabled: !st.syslog, placeholder: st.syslog ? 'Boş: her adres kabul edilir' : '',
          hint: st.syslog ? `Virgülle ayrılmış IP veya CIDR. ${FIREWALL_HINT}` : 'Syslog alıcısı kapalı; portu (SYSLOG_PORT) sunucuda açılır.',
        }),
      ];
    } else {
      const tls = h('select', { class: 'select', id: 'cfg-SMTP_TLS' },
        h('option', { value: 'starttls', text: 'STARTTLS (çoğunlukla 587)' }),
        h('option', { value: 'tls', text: 'Doğrudan TLS (çoğunlukla 465)' }),
        h('option', { value: 'none', text: 'Şifrelemesiz (yalnızca iç ağ, 25)' }));
      tls.value = byKey.SMTP_TLS.value || 'starttls';
      inputs.SMTP_TLS = tls;
      // The stored SMTP password is only kept for the server, port,
      // security and user it was entered for; the server refuses to move it.
      smtpPass = h('input', { class: 'input', id: 'cfg-SMTP_PASS', type: 'password', autocomplete: 'new-password' });
      fields = [
        section('Uyarılar'),
        number('EXPORTER_SILENCE_MINUTES', 'Susan cihaz uyarısı (dakika)', 0, 10080, { hint: '0 = kapalı.' }),
        number('ALERT_REPEAT_HOURS', 'Uyarı tekrarı (saat)', 0, 8760, { hint: '0 = bir kez.' }),
        section('E-posta'),
        field('ALERT_EMAIL_TO', 'Alıcılar', { full: true, mono: true, placeholder: 'Boş: e-posta gönderilmez', hint: 'Virgülle ayrılmış adresler.' }),
        field('SMTP_HOST', 'SMTP sunucusu', { mono: true, placeholder: 'smtp.ornek.com.tr' }),
        number('SMTP_PORT', 'SMTP portu', 1, 65535),
        h('div', { class: 'field' }, h('label', { for: tls.id }, 'Bağlantı güvenliği', marks(byKey.SMTP_TLS)), tls, hintOf('SMTP_TLS')),
        field('SMTP_FROM', 'Gönderen adresi', { mono: true, placeholder: 'netio@ornek.com.tr' }),
        field('SMTP_USER', 'SMTP kullanıcı adı', { mono: true, hint: 'Kimlik doğrulama yoksa boş.' }),
        h('div', { class: 'field' },
          h('label', { for: smtpPass.id }, 'SMTP şifresi', marks({ source: st.smtp_pass.source, pending: st.smtp_pass.pending })),
          smtpPass, hintOf('SMTP_PASS', st.smtp_pass.set ? 'Boş bırakılırsa kayıtlı şifre korunur.' : null)),
        section('Webhook'),
        field('ALERT_WEBHOOK_URL', 'Webhook adresi', {
          full: true, mono: true, placeholder: 'https://…',
          hint: byKey.ALERT_WEBHOOK_URL.value
            ? 'Kayıtlı adresin yolu gizlidir; değiştirmek için adresin tamamını girin, kaldırmak için boşaltın.'
            : '"text" alanı olan bir JSON POST gönderilir (Slack, Mattermost, Google Chat…).',
        }),
        section('Telegram'),
        field('ALERT_TELEGRAM_TOKEN', 'Bot token', {
          mono: true, placeholder: '123456789:AAF…',
          hint: byKey.ALERT_TELEGRAM_TOKEN.value ? 'Kayıtlı token gizlidir; değiştirmek için yenisini girin.' : '@BotFather\'ın verdiği token.',
        }),
        field('ALERT_TELEGRAM_CHAT', 'Sohbet kimliği', { mono: true, placeholder: '-100… veya @kanal' }),
      ];
      const target = () => SMTP_TARGET.map((k) => inputs[k].value.trim()).join('\n');
      const savedTarget = target();
      const syncPass = () => {
        smtpPass.placeholder = !st.smtp_pass.set ? '' : target() !== savedTarget ? 'Şifreyi yeniden girin' : 'Kayıtlı şifre korunur';
      };
      ['SMTP_HOST', 'SMTP_PORT', 'SMTP_USER'].forEach((k) => inputs[k].addEventListener('input', syncPass));
      tls.addEventListener('change', syncPass);
      syncPass();
    }

    const keys = Object.keys(inputs);
    const panelChanged = st.settings.some((s) => s.source === 'panel') || st.smtp_pass.source === 'panel';
    const result = h('div', { hidden: true });
    const saveBtn = h('button', { class: 'btn btn-primary', type: 'submit' }, icon('check'), 'Kaydet');
    const resetBtn = panelChanged
      ? h('button', { class: 'btn btn-ghost', type: 'button', title: 'Web arayüzünden yapılan değişiklikleri siler; config.env değerleri geçerli olur', onclick: reset }, icon('history'), 'config.env değerlerine dön')
      : null;
    const form = h('form', { class: 'stack', novalidate: true },
      h('div', { class: 'form-grid' }, fields),
      group === 'alerts'
        ? h('p', { class: 'small muted' }, 'Kaydedip servisi yeniden başlattıktan sonra ', h('a', { href: '#/status?tab=system', text: 'Durum › Sistem ve bildirimler' }), ' sekmesinden test bildirimi gönderebilirsiniz.')
        : null,
      result,
      h('div', { class: 'form-actions' }, saveBtn, resetBtn));
    let dirty = false;
    form.addEventListener('input', () => { dirty = true; });
    form.addEventListener('change', () => { dirty = true; });
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      saveBtn.disabled = true;
      result.hidden = true;
      try {
        const body = { values: Object.fromEntries(keys.map((k) => [k, inputs[k].value])) };
        if (smtpPass) body.smtp_pass = smtpPass.value;
        const next = await send(body);
        if (!next) return;
        render(next, group);
        toast(next.pending ? 'Kaydedildi; servis yeniden başlatılınca geçerli olur' : 'Kaydedildi; değişiklik yok', 'good');
      } catch (err) {
        result.replaceChildren(alertBox('error', 'Kaydedilemedi.', err.message));
        result.hidden = false;
      } finally {
        saveBtn.disabled = false;
      }
    });
    return { el: form, get dirty() { return dirty; } };
  }

  return { notice, bodies, load };
}

// pendingNotice tells that saved settings wait for a restart, with the
// button that restarts the service when the server can.
function pendingNotice(st, session) {
  if (!st.pending) return null;
  return h('div', { class: 'alert alert-warn' },
    icon('alert'),
    h('div', { class: 'alert-body' },
      h('span', { class: 'alert-title', text: 'Yeniden başlatma bekleniyor.' }),
      'Kaydedilen sunucu ayarları servis yeniden başlatılınca geçerli olur.',
      st.restart ? null : [' Sunucuda: ', h('code', { text: 'sudo systemctl restart netio-logger' })]),
    st.restart
      ? h('div', { class: 'alert-actions' }, h('button', { class: 'btn btn-secondary btn-sm', type: 'button', onclick: () => restartService(session) }, icon('refresh', 'icon-sm'), 'Servisi yeniden başlat'))
      : null);
}

// restartService restarts the service, then waits for the new one: the
// sessions are kept in memory, so it usually asks for the login again.
async function restartService(session) {
  const ok = await confirmDialog({
    title: 'Servis yeniden başlatılsın mı?',
    content: [
      h('p', { text: 'Servis kaydedilen ayarlarla yeniden başlar. Birkaç saniye (bekleyen saatlik dosyalar varsa daha uzun) boyunca gelen akışlar ve DHCP kayıtları kaydedilemez.' }),
      h('p', { text: 'Açık oturumlar kapanır; ardından yeniden giriş yapmanız gerekir.' }),
    ],
    ok: 'Yeniden başlat',
    danger: true,
  });
  if (!ok) return;
  try {
    await api('/api/restart', { method: 'POST', body: {} });
  } catch (err) {
    toast(err.message, 'error');
    return;
  }
  const state = h('span', { text: 'Servis yeniden başlatılıyor…' });
  openDialog({ title: 'Yeniden başlatılıyor', content: [h('div', { class: 'page-loading' }, spinner(), state)] });
  const deadline = Date.now() + RESTART_WAIT_MS;
  while (Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, RESTART_POLL_MS));
    let res;
    try {
      res = await fetch('/api/session', {
        headers: { 'X-Requested-With': 'fetch', Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store',
      });
    } catch {
      state.textContent = 'Servis yeniden başlıyor…';
      continue;
    }
    if (res.status === 401) {
      location.assign('/login');
      return;
    }
    if (!res.ok) continue;
    const now = await res.json().catch(() => null);
    if (now && now.started !== session?.started) {
      location.reload();
      return;
    }
  }
  state.textContent = 'Servis 10 dakikadır yanıt vermiyor. Sunucuda kontrol edin: journalctl -u netio-logger -n 50';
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
    h('dt', { text: 'Rol' }), h('dd', {}, s.role === 'admin' ? badge('info', 'Yönetici', 'shield') : badge(null, 'Operatör', 'user'),
      s.builtin ? h('span', { class: 'small muted', text: ' yapılandırmadaki yerleşik hesap' }) : null),
    h('dt', { text: 'Giriş yöntemi' }), h('dd', {}, basic ? badge(null, 'HTTP Basic', 'key') : badge('info', 'Oturum çerezi', 'lock')),
    basic ? null : [h('dt', { text: 'İşlem yapılmazsa bitiş' }), h('dd', { text: fmtServerTime(s.expires_at, { seconds: false }) })],
    h('dt', { text: 'Kural' }), h('dd', { text: basic ? 'Tarayıcı her istekte kullanıcı adı ve şifreyi gönderir' : '30 dakika işlem yapılmazsa ya da girişten 12 saat sonra kapanır' }));
}

function passwordForm() {
  const input = (id, label, autocomplete, hint) => {
    const el = h('input', { class: 'input', id, type: 'password', autocomplete, required: true });
    return [h('div', { class: 'field' }, h('label', { for: id, text: label }), el, hint ? h('span', { class: 'field-hint', text: hint }) : null), el];
  };
  const [curField, cur] = input('pw-current', 'Mevcut şifre', 'current-password');
  const [newField, next] = input('pw-new', 'Yeni şifre', 'new-password', 'En az 10 karakter.');
  const [againField, again] = input('pw-again', 'Yeni şifre (tekrar)', 'new-password');
  const result = h('div', { hidden: true });
  const btn = h('button', { class: 'btn btn-primary', type: 'submit' }, icon('check'), 'Şifreyi değiştir');
  const form = h('form', { class: 'stack', novalidate: true }, curField, newField, againField, result, h('div', { class: 'form-actions' }, btn));
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fail = (msg) => {
      result.replaceChildren(alertBox('error', null, msg));
      result.hidden = false;
    };
    if (!cur.value || !next.value) return fail('Mevcut ve yeni şifreyi girin.');
    if ([...next.value].length < 10) return fail('Yeni şifre en az 10 karakter olmalı.');
    if (next.value !== again.value) return fail('Yeni şifreler eşleşmiyor.');
    btn.disabled = true;
    try {
      await api('/api/account/password', { method: 'POST', body: { current: cur.value, new: next.value } });
      toast('Şifre değiştirildi; yeni şifreyle giriş yapın', 'good');
      setTimeout(() => location.assign('/login'), 1200);
    } catch (err) {
      fail(err.message);
      btn.disabled = false;
    }
  });
  return form;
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
  const off = () => badge(null, 'Kapalı');
  const a = c.alerts || {};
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
    ['Kullanıcı dosyası', h('span', { class: 'mono', text: c.users_file || '—' }), 'Yerleşik yönetici dışındaki hesaplar'],
    ['Denetim kaydı dizini', h('span', { class: 'mono', text: c.audit_dir || '—' }), 'Günlük, zincirli JSONL dosyaları'],
    ['E-posta bildirimi', a.email ? h('span', { class: 'mono', text: `${a.email} · ${a.smtp}` }) : off(), 'ALERT_EMAIL_TO, SMTP_*'],
    ['Webhook bildirimi', a.webhook ? h('span', { class: 'mono', text: a.webhook }) : off(), 'ALERT_WEBHOOK_URL (yol gizlenir)'],
    ['Telegram bildirimi', a.telegram ? badge('good', 'Açık', 'check') : off(), 'ALERT_TELEGRAM_TOKEN, ALERT_TELEGRAM_CHAT'],
    ['Bildirim tekrarı', a.repeat_hours ? `${fmtInt(a.repeat_hours)} saatte bir` : 'bir kez', 'ALERT_REPEAT_HOURS'],
    ['Sessiz cihaz uyarısı', a.silence_minutes ? `${fmtInt(a.silence_minutes)} dakika` : off(), 'EXPORTER_SILENCE_MINUTES'],
    ['Periyodik doğrulama', c.verify_hours ? `${fmtInt(c.verify_hours)} saatte bir${c.verify_full_days ? `, her arşiv ${fmtInt(c.verify_full_days)} günde bir yeniden` : ''}` : off(), 'VERIFY_INTERVAL_HOURS, VERIFY_FULL_DAYS'],
    ['Yedekleme', c.backup_target ? h('span', { class: 'mono', text: `${c.backup_target} · ${fmtInt(c.backup_minutes)} dakikada bir` }) : off(), 'BACKUP_TARGET'],
    ['DHCP syslog alıcısı', c.syslog_port ? `UDP/TCP ${c.syslog_port}` : off(), 'SYSLOG_PORT, SYSLOG_ALLOWED'],
  ];
  body.replaceChildren(h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
    h('tbody', {}, rows.map(([k, v, note]) => h('tr', {},
      h('th', { scope: 'row', text: k }),
      h('td', {}, v),
      h('td', { class: 'small muted hide-sm', text: note || '' })))))));
  body.classList.add('flush');
}
