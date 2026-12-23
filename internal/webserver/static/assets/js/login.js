/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
import { hydrateIcons, icon } from './util.js';

const form = document.getElementById('login-form');
const user = document.getElementById('username');
const pass = document.getElementById('password');
const submit = document.getElementById('login-submit');
const errorBox = document.getElementById('login-error');
const toggle = document.getElementById('toggle-password');

hydrateIcons();

// After login, return to the view the user was sent away from.
const target = () => '/' + (location.hash.startsWith('#/') ? location.hash : '');

let lockTimer = null;

function showError(message) {
  errorBox.replaceChildren(icon('error'), document.createTextNode(message));
  errorBox.hidden = false;
}

function lockFor(seconds) {
  clearInterval(lockTimer);
  let left = seconds;
  submit.disabled = true;
  const tick = () => {
    if (left <= 0) {
      clearInterval(lockTimer);
      submit.disabled = false;
      submit.textContent = 'Giriş yap';
      return;
    }
    submit.textContent = `${left} sn bekleyin`;
    left--;
  };
  tick();
  lockTimer = setInterval(tick, 1000);
}

toggle.addEventListener('click', () => {
  const show = pass.type === 'password';
  pass.type = show ? 'text' : 'password';
  toggle.setAttribute('aria-pressed', String(show));
  toggle.setAttribute('aria-label', show ? 'Şifreyi gizle' : 'Şifreyi göster');
  toggle.replaceChildren(icon(show ? 'eye-off' : 'eye'));
  pass.focus();
});

form.addEventListener('submit', async (e) => {
  e.preventDefault();
  errorBox.hidden = true;
  user.removeAttribute('aria-invalid');
  pass.removeAttribute('aria-invalid');
  if (!user.value.trim() || !pass.value) {
    (user.value.trim() ? pass : user).setAttribute('aria-invalid', 'true');
    showError('Kullanıcı adı ve şifre gerekli.');
    (user.value.trim() ? pass : user).focus();
    return;
  }

  submit.disabled = true;
  submit.textContent = 'Giriş yapılıyor…';
  let res;
  try {
    res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fetch' },
      body: JSON.stringify({ username: user.value.trim(), password: pass.value }),
      credentials: 'same-origin',
    });
  } catch {
    showError('Sunucuya ulaşılamadı. Bağlantınızı kontrol edin.');
    submit.disabled = false;
    submit.textContent = 'Giriş yap';
    return;
  }
  if (res.ok) {
    location.replace(target());
    return;
  }
  let message = `Giriş başarısız oldu (HTTP ${res.status}).`;
  try {
    message = (await res.json()).error || message;
  } catch {
    /* keep the generic message */
  }
  showError(message.endsWith('.') ? message : message + '.');
  submit.disabled = false;
  submit.textContent = 'Giriş yap';
  if (res.status === 429) {
    lockFor(Number(res.headers.get('Retry-After')) || 30);
  } else if (res.status === 401) {
    pass.value = '';
    pass.setAttribute('aria-invalid', 'true');
    pass.focus();
  }
});

// Someone with a live session does not need this page.
fetch('/api/session', { headers: { 'X-Requested-With': 'fetch' }, credentials: 'same-origin' })
  .then((res) => {
    if (res.ok) location.replace(target());
  })
  .catch(() => {});

user.focus();
