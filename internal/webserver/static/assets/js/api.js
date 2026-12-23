/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// JSON API client. Every request carries X-Requested-With so the server
// answers 401 without a Basic challenge; a 401 sends the user to the login
// page, keeping the current view in the URL fragment.

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// background: the request is made by the page on its own (auto refresh), so
// it does not count as user activity for the session's idle timeout.
export async function api(path, { method = 'GET', body, signal, background = false } = {}) {
  const headers = { 'X-Requested-With': 'fetch', Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (background) headers['X-Netio-Background'] = '1';
  let res;
  try {
    res = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal,
      credentials: 'same-origin',
      cache: 'no-store',
    });
  } catch (err) {
    if (err.name === 'AbortError') throw err;
    throw new ApiError(0, 'Sunucuya ulaşılamadı. Bağlantınızı kontrol edin.');
  }
  if (res.status === 401) {
    redirectToLogin();
    throw new ApiError(401, 'Oturumunuz sona erdi');
  }
  let data = null;
  if (res.status !== 204) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    throw new ApiError(res.status, (data && data.error) || `İstek başarısız oldu (HTTP ${res.status})`);
  }
  return data;
}

export function redirectToLogin() {
  location.assign('/login' + location.hash);
}

export function query(params) {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') qs.set(k, v);
  }
  return qs.toString();
}
