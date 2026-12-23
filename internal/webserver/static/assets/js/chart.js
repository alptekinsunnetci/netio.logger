/* Copyright 2026 Alptekin Sünnetci · SPDX-License-Identifier: Apache-2.0 */
// A small single-series time chart in SVG: 2px line over a 10% area wash,
// hairline grid, a crosshair that snaps to the nearest sample, and a
// tooltip. Arrow keys move the crosshair when the chart has focus.

import { h, svg, toWall, fmtWall, fmtCompact } from './util.js';

const M = { top: 12, right: 16, bottom: 26 };

function niceStep(raw) {
  const p = 10 ** Math.floor(Math.log10(raw));
  const f = raw / p;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * p;
}

/**
 * Draws into host (a .chart element) and redraws on resize.
 *   points:  [{t: ms, v: number, ...}] oldest first
 *   domain:  [startMs, endMs]
 *   gapMs:   samples further apart than this are not joined
 *   label:   accessible name
 *   tooltip: point => array of nodes
 * Returns {update(points, domain), destroy()}.
 */
export function timeChart(host, { points, domain, gapMs, label, tooltip }) {
  const state = { points, domain, active: -1 };
  const root = svg('svg', { role: 'img', tabindex: '0', 'aria-label': label });
  const tip = h('div', { class: 'chart-tooltip', hidden: true });
  host.replaceChildren(root, tip);

  let layout = null;

  function draw() {
    const width = host.clientWidth;
    const height = host.clientHeight;
    if (!width || !height) return;
    root.replaceChildren();
    root.setAttribute('viewBox', `0 0 ${width} ${height}`);

    const pts = state.points;
    const [t0, t1] = state.domain;
    const max = Math.max(0, ...pts.map((p) => p.v));
    const step = niceStep(max > 0 ? max / 4 : 1);
    const top = Math.max(step, Math.ceil(max / step) * step);
    const ticks = [];
    for (let v = 0; v <= top + step / 2; v += step) ticks.push(v);
    const labels = ticks.map((v) => fmtCompact(v));
    const left = Math.max(...labels.map((s) => s.length)) * 7 + 14;

    const pw = width - left - M.right;
    const ph = height - M.top - M.bottom;
    const x = (t) => left + ((t - t0) / (t1 - t0 || 1)) * pw;
    const y = (v) => M.top + ph - (v / top) * ph;
    layout = { x, y, left, pw, ph };

    // Grid and y ticks.
    const grid = svg('g');
    ticks.forEach((v, i) => {
      const yy = Math.round(y(v)) + 0.5;
      grid.append(svg('line', { class: i === 0 ? 'base-line' : 'grid-line', x1: left, x2: left + pw, y1: yy, y2: yy }));
      grid.append(svg('text', { class: 'tick', x: left - 8, y: yy + 4, 'text-anchor': 'end', text: labels[i] }));
    });
    root.append(grid);

    // X ticks on whole server-clock minutes.
    const stepMin = pw < 360 ? 30 : pw < 560 ? 20 : 10;
    const offset = toWall(t0).getTime() - t0; // wall clock = instant + offset
    const first = Math.ceil((t0 + offset) / (stepMin * 60000)) * stepMin * 60000 - offset;
    for (let t = first; t <= t1; t += stepMin * 60000) {
      const xx = x(t);
      if (xx < left + 12 || xx > left + pw - 12) continue;
      root.append(svg('text', { class: 'tick', x: xx, y: height - 6, 'text-anchor': 'middle', text: fmtWall(toWall(t), { date: false, seconds: false }) }));
    }

    // Series, split where samples are missing.
    const segs = [];
    let seg = [];
    pts.forEach((p, i) => {
      if (i > 0 && p.t - pts[i - 1].t > gapMs) {
        segs.push(seg);
        seg = [];
      }
      seg.push(p);
    });
    if (seg.length) segs.push(seg);
    for (const s of segs) {
      const line = s.map((p, i) => `${i ? 'L' : 'M'}${x(p.t).toFixed(1)},${y(p.v).toFixed(1)}`).join('');
      if (s.length > 1) {
        const area = `${line}L${x(s[s.length - 1].t).toFixed(1)},${y(0)}L${x(s[0].t).toFixed(1)},${y(0)}Z`;
        root.append(svg('path', { class: 'series-area', d: area }));
      }
      root.append(svg('path', { class: 'series-line', d: line }));
    }
    if (pts.length) {
      const last = pts[pts.length - 1];
      root.append(svg('circle', { class: 'series-dot', cx: x(last.t), cy: y(last.v), r: 4 }));
    }

    // Crosshair layer.
    layout.cross = svg('line', { class: 'crosshair', y1: M.top, y2: M.top + ph, visibility: 'hidden' });
    layout.dot = svg('circle', { class: 'series-dot', r: 4.5, visibility: 'hidden' });
    root.append(layout.cross, layout.dot);
    if (state.active >= 0) show(state.active);
  }

  function show(i) {
    const p = state.points[i];
    if (!p || !layout) return hide();
    state.active = i;
    const xx = Math.round(layout.x(p.t)) + 0.5;
    layout.cross.setAttribute('x1', xx);
    layout.cross.setAttribute('x2', xx);
    layout.cross.setAttribute('visibility', 'visible');
    layout.dot.setAttribute('cx', layout.x(p.t));
    layout.dot.setAttribute('cy', layout.y(p.v));
    layout.dot.setAttribute('visibility', 'visible');
    tip.replaceChildren(...tooltip(p));
    tip.hidden = false;
    const w = tip.offsetWidth;
    const left = xx + 14 + w > host.clientWidth ? xx - 14 - w : xx + 14;
    tip.style.transform = `translate(${Math.max(0, left)}px, ${M.top}px)`;
  }

  function hide() {
    state.active = -1;
    tip.hidden = true;
    layout?.cross.setAttribute('visibility', 'hidden');
    layout?.dot.setAttribute('visibility', 'hidden');
  }

  function nearest(clientX) {
    const pts = state.points;
    if (!pts.length || !layout) return -1;
    const r = root.getBoundingClientRect();
    const px = clientX - r.left;
    let best = 0;
    let bestD = Infinity;
    pts.forEach((p, i) => {
      const d = Math.abs(layout.x(p.t) - px);
      if (d < bestD) {
        bestD = d;
        best = i;
      }
    });
    return best;
  }

  root.addEventListener('pointermove', (e) => show(nearest(e.clientX)));
  root.addEventListener('pointerleave', hide);
  root.addEventListener('blur', hide);
  root.addEventListener('focus', () => state.points.length && show(state.points.length - 1));
  root.addEventListener('keydown', (e) => {
    const n = state.points.length;
    if (!n) return;
    let i = state.active < 0 ? n - 1 : state.active;
    if (e.key === 'ArrowLeft') i = Math.max(0, i - 1);
    else if (e.key === 'ArrowRight') i = Math.min(n - 1, i + 1);
    else if (e.key === 'Home') i = 0;
    else if (e.key === 'End') i = n - 1;
    else if (e.key === 'Escape') return hide();
    else return;
    e.preventDefault();
    show(i);
  });

  const ro = new ResizeObserver(() => draw());
  ro.observe(host);
  draw();

  return {
    update(points, domain) {
      state.points = points;
      state.domain = domain;
      if (state.active >= points.length) state.active = -1;
      draw();
    },
    destroy() {
      ro.disconnect();
    },
  };
}
