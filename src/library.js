// Protocol library: searchable list, plain-language detail pages, header diagrams, animations.
import { h, svg, jumpTo } from './dom.js';
import { PROTOCOLS, BY_ID, CATS, CAT_LABEL, PATHS } from './proto/index.js';
import { createSeq } from './seq.js';
import { tf, t as tr } from './i18n.js';
import { termify, glossaryFor, GLOSS, CAT_WHY, CAT_PICTURE, PICTURE } from './glossary.js';
import { loc } from './content.js';
import { banner, protoBadge, catBadge, loopThumb, onepicture } from './art.js';

const BW = 24, RH = 38; // pixels per bit, row height
export function layoutHeader(fields) {
  const rows = [];
  let row = [], used = 0;
  const flush = () => { if (row.length) rows.push(row); row = []; used = 0; };
  for (const [label, bits] of fields) {
    if (bits === 0) { flush(); rows.push([{ label, bits: 32, v: true }]); continue; }
    if (bits > 128) { flush(); rows.push([{ label, bits: 32, big: true, tall: true }]); continue; }
    let left = bits, first = true;
    while (left > 0) {
      const take = Math.min(left, 32 - used);
      row.push({ label: first ? label : label + ' (cont.)', bits: take, cont: !first });
      used += take; left -= take; first = false;
      if (used === 32) flush();
    }
  }
  flush();
  return rows;
}
export function headerSvg(fields) {
  const rows = layoutHeader(fields);
  const W = 32 * BW, top = 22;
  const total = rows.reduce((a, r) => a + (r[0].tall ? 2 : 1), 0);
  const root = svg('svg', { viewBox: `0 0 ${W + 2} ${top + total * RH + 4}`, class: 'hdrsvg', role: 'img', 'aria-label': tr('Header layout, 32 bits per row') });
  for (const b of [0, 8, 16, 24, 31]) root.append(svg('text', { x: 1 + b * BW + (b === 31 ? BW : 0), y: 12, class: 'axis', 'text-anchor': b === 31 ? 'end' : 'start' }, String(b)));
  let y = top;
  rows.forEach((r, ri) => {
    let x = 1;
    const hh = r[0].tall ? RH * 2 : RH;
    r.forEach((f, i) => {
      const w = f.bits * BW;
      const g = svg('g', { class: 'hf h' + ((ri + i) % 6) + (f.v ? ' var' : '') + (f.cont ? ' cont' : '') });
      g.append(svg('title', null, f.v ? tr(f.label) + ' ' + tr('(variable length)') : `${tr(f.label)}: ${f.big ? tr('large block') : f.bits + ' ' + tr('bits')}`));
      g.append(svg('rect', { x, y, width: w, height: hh, rx: 4 }));
      const label = tr(f.label).replace(/ \(cont\.\)$/, '');
      const maxChars = f.bits < 3 ? Math.max(1, Math.floor(w / 5.6)) : Math.max(1, Math.floor((w - 6) / 6.4));
      let lines = [label];
      if (label.length > maxChars) {
        const words = label.split(' '); lines = []; let cur = '';
        for (const wd of words) { if ((cur + ' ' + wd).trim().length > maxChars && cur) { lines.push(cur); cur = wd; } else cur = (cur + ' ' + wd).trim(); }
        if (cur) lines.push(cur);
        lines = lines.slice(0, 2).map((l, k, a) => (l.length > maxChars ? l.slice(0, Math.max(1, maxChars - 1)) + '…' : l));
      }
      const t = svg('text', { x: x + w / 2, y: y + hh / 2 + (lines.length > 1 ? -2 : 4), 'text-anchor': 'middle', class: 'hl' + (f.bits < 3 ? ' tiny' : '') });
      lines.forEach((l, k) => t.append(svg('tspan', { x: x + w / 2, dy: k ? 13 : 0 }, f.cont ? l + ' …' : l)));
      g.append(t);
      if (!f.v && !f.big && !f.cont && f.bits >= 6) g.append(svg('text', { x: x + w - 4, y: y + hh - 4, class: 'bits', 'text-anchor': 'end' }, `${f.bits}b`));
      root.append(g);
      x += w;
    });
    y += hh;
  });
  return root;
}

export function packetBar(p) {
  const stack = p.stack.map((n) => ({ name: n.replace('*', ''), on: n.startsWith('*') }));
  if (stack[0] && /^Ethernet/.test(stack[0].name)) stack.push({ name: 'FCS', on: false, small: true });
  const bar = h('div', { class: 'pbar', role: 'img', 'aria-label': tr('Packet layers: ') + stack.map((s) => s.name).join(', ') });
  stack.forEach((s, i) => bar.append(h('div', { class: 'seg' + (s.on ? ' on' : '') + (s.small ? ' small' : '') + (/Payload|data|IP packet|Chunks|encrypted/i.test(s.name) ? ' pay' : ''), style: `--i:${i}`, title: s.name, text: s.name })));
  const wrap = h('div', { class: 'pbarwrap' }, bar, h('button', { class: 'btn small', onclick: () => { bar.classList.remove('go'); void bar.offsetWidth; bar.classList.add('go'); }, text: '↺ Replay' }));
  requestAnimationFrame(() => bar.classList.add('go'));
  return wrap;
}

export function createLibrary(app) {
  const st = { q: '', cat: 'all', path: null, id: null };
  const search = h('input', { type: 'search', id: 'lib-search', placeholder: 'Search protocols, ports or ideas (try "port 443", "vpn", "email")', 'aria-label': 'Search protocols', autocomplete: 'off', oninput: (e) => { st.q = e.target.value; st.path = null; renderList(); } });
  const catRow = h('div', { class: 'chips', role: 'group', 'aria-label': 'Categories' });
  const pathRow = h('div', { class: 'paths' });
  const count = h('div', { class: 'count', role: 'status' });
  const grid = h('div', { class: 'pgrid' });
  const listView = h('div', { class: 'liblist' },
    banner('library', 'Protocol library', tf('{0} protocols, each with a picture. Tap one.', PROTOCOLS.length)),
    h('h3', { text: 'Start with a learning path' }), pathRow, search, catRow, count, grid);
  const detail = h('div', { class: 'libdetail', hidden: true });
  const el = h('section', { class: 'sub libroot', id: 'view-library' }, listView, detail);
  let seq = null;

  function matches(p) {
    const q = st.q.trim().toLowerCase();
    if (st.cat !== 'all' && p.cat !== st.cat) return false;
    if (!q) return true;
    const L = loc(p);
    const hay = [p.id, p.name, p.full, L.sum, p.port, p.rfc, CAT_LABEL[p.cat], ...(L.facts || []).flat()].join(' ').toLowerCase();
    return q.split(/\s+/).filter((w) => !['port', 'ports', 'protocol'].includes(w)).every((w) => hay.includes(w));
  }
  function list() {
    if (st.path) return st.path[3].map((id) => BY_ID[id]).filter(Boolean);
    return PROTOCOLS.filter(matches);
  }
  function renderCats() {
    catRow.textContent = '';
    const mk = (id, label) => h('button', { class: 'chipbtn' + (st.cat === id ? ' on' : ''), 'data-cat': id, 'aria-pressed': String(st.cat === id), onclick: () => { st.cat = id; st.path = null; renderCats(); renderList(); }, text: label });
    catRow.append(mk('all', 'All'), ...CATS.map((c) => { const b = mk(c[0], c[1]); b.prepend(catBadge(c[0], 18)); return b; }));
  }
  function renderPaths() {
    pathRow.textContent = '';
    PATHS.forEach((pt) => pathRow.append(h('button', { class: 'pathcard' + (st.path === pt ? ' on' : ''), 'data-path': pt[0], onclick: () => { st.path = st.path === pt ? null : pt; st.cat = 'all'; st.q = ''; search.value = ''; renderCats(); renderPaths(); renderList(); }, title: pt[2] },
      h('div', { class: 'pico' }, ...pt[3].slice(0, 5).map((id) => BY_ID[id] ? protoBadge(BY_ID[id], 22) : null)), h('b', { text: pt[1] }), h('span', { text: pt[2] }), h('small', { text: tf('{0} steps', pt[3].length) }))));
  }
  function renderList() {
    const items = list();
    grid.textContent = '';
    count.textContent = st.path ? tf('Learning path: {0}. Read them in this order.', st.path[1]) : tf('{0} of {1} protocols', items.length, PROTOCOLS.length);
    if (!items.length) grid.append(h('p', { class: 'fine', text: 'Nothing matches. Try a shorter word, a port number, or pick "All".' }));
    items.forEach((p, i) => grid.append(h('button', { class: 'pcard', 'data-id': p.id, onclick: () => open(p.id) },
      h('div', { class: 'ph' }, protoBadge(p, 40), h('div', { class: 'pt' }, h('b', { text: (st.path ? i + 1 + '. ' : '') + p.name }), h('div', { class: 'pf', text: p.full }))),
      loopThumb(p.cat), h('div', { class: 'ps', text: loc(p).sum }), h('div', { class: 'pfoot' }, h('span', { class: 'badge c-' + p.cat, text: CAT_LABEL[p.cat] }), h('span', { class: 'pp', text: p.port })))));
  }
  function section(title, ...kids) { return h('section', { class: 'dsec' }, h('h3', { text: title }), ...kids); }
  function beginner(p) {
    let open = true;
    try { open = localStorage.getItem('pl_beginner') !== '0'; } catch (e) { /* private mode */ }
    const words = glossaryFor(p);
    const d = h('details', { class: 'begin', open: open ? '' : null },
      h('summary', null, h('b', { text: 'New to networking? Start here' }), h('span', { class: 'fine', text: ' (tap to hide or show)' })),
      h('div', { class: 'bgrid' },
        h('div', { class: 'bcard' }, h('h4', { text: 'What is it?' }), h('p', { text: p.sum })),
        h('div', { class: 'bcard' }, h('h4', { text: 'Why does it exist?' }), h('p', { text: CAT_WHY[p.cat] || '' })),
        h('div', { class: 'bcard pic' }, h('h4', { text: 'A picture from real life' }), h('p', { text: p.pic || PICTURE[p.id] || CAT_PICTURE[p.cat] || '' }))),
      words.length ? h('div', { class: 'bwords' }, h('h4', { text: 'Words you will see' }), h('dl', null, ...words.flatMap((w) => [h('dt', { text: w }), h('dd', { text: GLOSS[w] })]))) : null);
    d.addEventListener('toggle', () => { try { localStorage.setItem('pl_beginner', d.open ? '1' : '0'); } catch (e) { /* ignore */ } });
    return d;
  }
  function open(id, push = true) {
    const p = loc(BY_ID[id]);
    if (!p) return;
    if (seq) seq.stop();
    st.id = id;
    listView.hidden = true; detail.hidden = false; detail.textContent = '';
    const used = new Set();
    const order = list();
    const at = order.findIndex((x) => x.id === id);
    const nav = h('div', { class: 'dnav' },
      h('button', { class: 'btn', id: 'lib-back', onclick: close, text: '◀ All protocols' }), h('span', { class: 'sp' }),
      h('button', { class: 'btn', disabled: at <= 0, onclick: () => open(order[at - 1].id), text: '← Prev' }),
      h('button', { class: 'btn', disabled: at < 0 || at >= order.length - 1, onclick: () => open(order[at + 1].id), text: 'Next →' }));
    detail.append(nav,
      h('header', { class: 'dhead' }, protoBadge(p, 64), h('div', { class: 'dht' }, h('h2', { text: p.name }), h('div', { class: 'dfull', text: p.full }),
        h('div', { class: 'badges' }, h('span', { class: 'badge c-' + p.cat, text: CAT_LABEL[p.cat] }), h('span', { class: 'badge', text: p.port }), h('span', { class: 'badge', text: p.rfc }), h('span', { class: 'badge', text: tf('since {0}', p.year) })))),
      h('p', { class: 'dsum' }, ...termify(p.sum, used)),
      beginner(p),
      section('In one picture', h('p', { class: 'fine', text: 'Read it top to bottom. Each numbered arrow is one message between two devices. The moving dot shows the message travelling.' }), onepicture(p)),
      section('How it works', h('ol', { class: 'how' }, ...p.how.map((t) => h('li', null, ...termify(t, used))))),
      section('Where it sits in a packet', h('p', { class: 'fine', text: 'Each layer wraps the one above it. The highlighted part is this protocol.' }), packetBar(p)));
    if (p.hdr) detail.append(section('Header layout', h('p', { class: 'fine', text: 'Each row is 32 bits wide. Hover a field for its size. Dashed boxes have no fixed size.' }), h('div', { class: 'hdrwrap', tabindex: '0', 'aria-label': 'Header diagram, scrolls sideways on small screens' }, headerSvg(p.hdr)), p.hdrNote ? h('p', { class: 'fine', text: p.hdrNote }) : null));
    if (p.flow) {
      seq = createSeq();
      seq.load(p.flow);
      detail.append(section('Worked example (animated, press Play)', seq.el));
    }
    const acts = h('div', { class: 'toolbar' });
    if (p.sample) acts.append(h('button', { class: 'btn primary', 'data-open-packet': '1', onclick: () => app.openSample(p.sample[0], p.sample[1]), text: tf('See a real {0} packet', p.name) }));
    if (p.lesson) acts.append(h('button', { class: 'btn', onclick: () => app.openLesson(p.lesson), text: 'Full step-by-step lesson' }));
    if (acts.children.length) detail.append(section('Try it', acts));
    detail.append(section('Quick facts', h('dl', { class: 'facts' }, ...p.facts.flatMap(([k, v]) => [h('dt', { text: k }), h('dd', { text: v })]))),
      section('Security notes', h('p', { class: 'sec', text: p.sec })));
    if (p.rel && p.rel.length) detail.append(section('Related', h('div', { class: 'chips' }, ...p.rel.filter((r) => BY_ID[r]).map((r) => h('button', { class: 'chipbtn', 'data-rel': r, onclick: () => open(r), text: BY_ID[r].name })))));
    jumpTo(detail);
    if (push) history.replaceState(null, '', '#learn/' + id);
  }
  function close() {
    if (seq) seq.stop();
    detail.hidden = true; listView.hidden = false; st.id = null;
    history.replaceState(null, '', '#learn');
    jumpTo(el);
  }
  renderCats(); renderPaths(); renderList();
  function apply(cat, q) { if (st.id) close(); st.cat = cat || 'all'; st.q = q || ''; st.path = null; search.value = st.q; renderCats(); renderPaths(); renderList(); jumpTo(el); }
  return { el, open, close, apply, stop: () => seq && seq.stop(), get current() { return st.id; } };
}
