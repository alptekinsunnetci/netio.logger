/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// Loaded in <head> as a classic script so the page is painted in the right
// theme from the start. The choice ("system", "light" or "dark") is kept in
// localStorage; "system" follows the operating system setting.
(function () {
  'use strict';
  var KEY = 'netio-theme';
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function stored() {
    try {
      var v = localStorage.getItem(KEY);
      return v === 'light' || v === 'dark' ? v : 'system';
    } catch (e) {
      return 'system';
    }
  }

  function apply() {
    var choice = stored();
    var dark = choice === 'dark' || (choice === 'system' && media && media.matches);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
    document.documentElement.setAttribute('data-theme-choice', choice);
  }

  window.netioTheme = {
    get: stored,
    set: function (choice) {
      try {
        if (choice === 'light' || choice === 'dark') {
          localStorage.setItem(KEY, choice);
        } else {
          localStorage.removeItem(KEY);
        }
      } catch (e) { /* private mode: the choice lasts for this page only */ }
      apply();
      document.dispatchEvent(new CustomEvent('netio-theme'));
    }
  };

  if (media) {
    var onChange = function () {
      apply();
      document.dispatchEvent(new CustomEvent('netio-theme'));
    };
    if (media.addEventListener) {
      media.addEventListener('change', onChange);
    } else if (media.addListener) {
      media.addListener(onChange);
    }
  }
  apply();
})();
