// Hand-drawn inline SVG device icons. Original artwork, no vendor logos.
import { svg as s } from './dom.js';

export const LED = { up: '#38d77b', down: '#f0a93a', off: '#2b3340' };

// Shared gradients. Call once per <svg> that uses icons.
export function iconDefs(prefix = 'ic') {
  const stop = (o, c) => s('stop', { offset: o, 'stop-color': c });
  const lg = (id, ...stops) => s('linearGradient', { id: `${prefix}-${id}`, x1: 0, y1: 0, x2: 0, y2: 1 }, ...stops);
  return s('defs', {},
    lg('steel', stop('0', '#8b97ab'), stop('0.5', '#5c677a'), stop('1', '#3d4657')),
    lg('dark', stop('0', '#3a4252'), stop('1', '#1f2530')),
    lg('screen', stop('0', '#4aa3f0'), stop('1', '#1b5aa6')),
    lg('white', stop('0', '#f6f8fc'), stop('1', '#c3cbd9')),
    lg('rtr', stop('0', '#f0933a'), stop('1', '#b8601a')),
    lg('sw', stop('0', '#3fb98a'), stop('1', '#1c7a58')),
    lg('srv', stop('0', '#8f7af5'), stop('1', '#5238b8')));
}

// Which interface LED state to show for each slot: connected ports first.
export function portStates(lab, d, n) {
  const list = d.ifs.filter((i) => !i.parent).map((i) => {
    const p = lab.peer(d.id, i.name);
    return { name: i.name, st: !p ? 'off' : lab.linkUp(d, i.name) ? 'up' : 'down' };
  });
  list.sort((a, b) => (a.st === 'off') - (b.st === 'off'));
  return list.slice(0, n);
}

const rect = (x, y, w, h, a = {}) => s('rect', { x, y, width: w, height: h, ...a });
function ports(x0, y, states, n, gap, pw = 7, cols = 1) {
  const g = s('g', {});
  for (let k = 0; k < n; k++) {
    const st = states[k] ? states[k].st : 'off';
    const x = x0 + k * gap;
    g.append(rect(x, y, pw, 6, { rx: 1, fill: '#10141b', stroke: '#6b7587', 'stroke-width': 0.6 }), s('circle', { cx: x + pw / 2, cy: y - 3, r: 1.7, fill: LED[st], class: 'led led-' + st }));
  }
  void cols;
  return g;
}

export function deviceIcon(type, lab, d, prefix = 'ic') {
  const u = (id) => `url(#${prefix}-${id})`;
  const g = s('g', { class: 'icon icon-' + type, 'pointer-events': 'all' });
  const shadow = s('ellipse', { cx: 0, cy: 30, rx: 40, ry: 4, fill: '#000', opacity: 0.25 });
  g.append(shadow);
  if (type === 'router') {
    const st = portStates(lab, d, 5);
    g.append(rect(-46, -14, 92, 38, { rx: 8, fill: u('steel'), stroke: '#2a303c', 'stroke-width': 1.5, class: 'dev-box' }),
      rect(-46, -14, 92, 7, { rx: 4, fill: u('rtr') }),
      // vents
      ...[0, 1, 2, 3].map((k) => rect(-40 + k * 5, 6, 3, 12, { rx: 1, fill: '#222834' })),
      // routing glyph: crossed arrows
      s('g', { transform: 'translate(24,6)', stroke: '#fff', 'stroke-width': 1.8, fill: 'none', 'stroke-linecap': 'round', 'stroke-linejoin': 'round' },
        s('path', { d: 'M-9 -4h13M0 -8l4 4-4 4M9 4H-4M-0 0l-4 4 4 4' })),
      ports(-14, 12, st, 5, 9));
    g.append(s('path', { d: 'M-32 -14l-3 -9M32 -14l3 -9', stroke: '#2a303c', 'stroke-width': 3, 'stroke-linecap': 'round' }));
  } else if (type === 'switch') {
    const st = portStates(lab, d, 8);
    g.append(rect(-47, -8, 94, 30, { rx: 5, fill: u('steel'), stroke: '#2a303c', 'stroke-width': 1.5, class: 'dev-box' }),
      rect(-47, -8, 94, 5, { rx: 2.5, fill: u('sw') }),
      rect(-43, 2, 86, 14, { rx: 2, fill: u('dark') }),
      ports(-39, 8, st, 8, 10.5), s('circle', { cx: 40, cy: 1, r: 1.5, fill: LED.up }));
  } else if (type === 'pc') {
    const st = portStates(lab, d, 1);
    g.append(rect(-24, -28, 48, 34, { rx: 4, fill: '#1a1f29', stroke: '#2a303c', 'stroke-width': 1.5, class: 'dev-box' }),
      rect(-20, -24, 40, 26, { rx: 2, fill: u('screen') }),
      s('path', { d: 'M-20 -24h40v9c-14 5-28 5-40 0z', fill: '#fff', opacity: 0.14 }),
      rect(-5, 6, 10, 6, { fill: u('steel') }), rect(-14, 12, 28, 3.5, { rx: 1.5, fill: u('steel') }),
      // keyboard
      rect(-22, 19, 36, 7, { rx: 2, fill: u('white'), stroke: '#8d97a8', 'stroke-width': 0.8 }),
      ...[0, 1, 2, 3, 4, 5, 6].map((k) => rect(-19.5 + k * 4.8, 21, 3.6, 1.6, { rx: 0.5, fill: '#8d97a8' })),
      // tower
      rect(28, -14, 16, 38, { rx: 2.5, fill: u('white'), stroke: '#8d97a8', 'stroke-width': 1 }),
      rect(31, -10, 10, 3, { rx: 1, fill: '#8d97a8' }), rect(31, -5, 10, 3, { rx: 1, fill: '#8d97a8' }),
      s('circle', { cx: 36, cy: 8, r: 2.2, fill: LED[st[0] ? st[0].st : 'off'], class: 'led' }));
  } else if (type === 'server') {
    const st = portStates(lab, d, 1);
    const unit = (y) => s('g', {},
      rect(-44, y, 88, 17, { rx: 3, fill: u('srv'), stroke: '#2a2058', 'stroke-width': 1.2 }),
      ...[0, 1, 2, 3].map((k) => rect(-39 + k * 14, y + 3.5, 12, 10, { rx: 1.5, fill: '#1b1540', stroke: '#b7aaff', 'stroke-width': 0.5 })),
      s('circle', { cx: 32, cy: y + 8.5, r: 1.8, fill: LED[st[0] ? st[0].st : 'off'], class: 'led' }),
      s('circle', { cx: 38, cy: y + 8.5, r: 1.8, fill: '#38d77b' }));
    g.append(s('g', { class: 'dev-box' }, rect(-46, -29, 92, 56, { rx: 5, fill: '#14102e', stroke: '#2a2058', 'stroke-width': 1.5 })), unit(-26), unit(-7), unit(12));
  } else if (type === 'ap') {
    const up = (portStates(lab, d, 1)[0] || { st: 'off' }).st;
    g.append(
      s('g', { fill: 'none', stroke: '#8fd0ff', 'stroke-width': 2.4, 'stroke-linecap': 'round', opacity: 0.9 },
        s('path', { d: 'M-17 -12a24 24 0 0 1 34 0' }), s('path', { d: 'M-11 -6a15 15 0 0 1 22 0' }), s('path', { d: 'M-5 0a6 6 0 0 1 10 0' })),
      s('ellipse', { cx: 0, cy: 14, rx: 34, ry: 12, fill: u('white'), stroke: '#8d97a8', 'stroke-width': 1.3, class: 'dev-box' }),
      s('ellipse', { cx: 0, cy: 11, rx: 28, ry: 8, fill: 'none', stroke: '#fff', 'stroke-width': 1.5, opacity: 0.8 }),
      s('circle', { cx: 0, cy: 12, r: 3, fill: LED[up], class: 'led' }));
  }
  return g;
}

// A rack-mounted front panel for the Rack view. Returns { g, units }.
export function rackUnit(type, lab, d, w, y) {
  const units = type === 'router' ? 2 : type === 'server' ? 2 : 1;
  const hh = units * 28 - 3;
  const g = s('g', { transform: `translate(0,${y})`, class: 'rack-unit' });
  const col = { router: '#b8601a', switch: '#1c7a58', server: '#5238b8' }[type] || '#555';
  g.append(rect(0, 0, w, hh, { rx: 2, fill: '#3a4252', stroke: '#1b2029', 'stroke-width': 1.2 }), rect(0, 0, 6, hh, { fill: col }));
  [6, hh - 8].forEach((yy) => g.append(s('circle', { cx: 14, cy: yy + 2, r: 2, fill: '#10141b' }), s('circle', { cx: w - 10, cy: yy + 2, r: 2, fill: '#10141b' })));
  const n = type === 'switch' ? 16 : type === 'router' ? 6 : 1;
  const st = portStates(lab, d, n);
  const gap = type === 'switch' ? 13 : 16;
  g.append(s('text', { x: 24, y: hh / 2 + 4, class: 'rack-name' }, d.name));
  g.append(ports(w - 20 - n * gap, hh / 2 + 1, st, n, gap, 9));
  if (type === 'server') for (let k = 0; k < 4; k++) g.append(rect(130 + k * 22, hh / 2 - 8, 18, 16, { rx: 2, fill: '#1b1540', stroke: '#b7aaff', 'stroke-width': 0.5 }));
  return { g, units };
}
