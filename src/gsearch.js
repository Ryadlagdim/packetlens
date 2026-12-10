// Global search bar: protocols, ports, lessons, charts and tools. Fuzzy (typo tolerant), keyboard driven, filterable by area and type.
import { h } from './dom.js';
import { PROTOCOLS, CATS, CAT_LABEL } from './proto/index.js';
import { LESSONS } from './lessons.js';
import { locLesson } from './content.js';
import { tf } from './i18n.js';
import { protoBadge, badge, mini } from './art.js';

const CHARTS = [['Where protocols live', 'layer map osi tcp/ip stack'], ['Round trips until the page starts arriving', 'latency handshake speed http3 quic'], ['Header bytes per layer', 'header size smallest'], ['Overhead of a whole packet', 'overhead payload efficiency'], ['Port numbers', 'ports well-known registered dynamic'], ['When were these protocols created', 'timeline history decade year'], ['What is in the library', 'composition categories count']];
const TOOLS = [
  ['analyze', 'Analyze', 'Open a capture file and look inside every packet', 'pcap pcapng wireshark capture file packets'],
  ['sim', 'Simulator', 'A small network with routers, switches and PCs', 'simulator lab cisco cli router switch vlan ping'],
  ['build', 'Build a packet', 'Create your own packet field by field', 'builder craft packet bytes checksum'],
  ['quiz', 'Quiz', 'Ten questions with explanations', 'test quiz exam practice'],
  ['help', 'Help and limits', 'What PacketLens can and cannot do, filter cheat sheet', 'help limits filter cheat sheet display filter'],
  ['welcome', 'Welcome guide', 'Four ways to get started', 'start guide tour onboarding'],
];
const TYPES = [['all', 'Everything'], ['protocol', 'Protocols'], ['lesson', 'Lessons'], ['chart', 'Charts'], ['tool', 'Tools']];
const TYPE_LABEL = { protocol: 'Protocol', lesson: 'Lesson', chart: 'Chart', tool: 'Tool' };

const norm = (s) => String(s || '').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '');
const words = (s) => norm(s).split(/[^a-z0-9.]+/).filter(Boolean);
export function lev(a, b, max) {
  if (Math.abs(a.length - b.length) > max) return max + 1;
  let prev = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i]; let best = i;
    for (let j = 1; j <= b.length; j++) {
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      if (cur[j] < best) best = cur[j];
    }
    if (best > max) return max + 1;
    prev = cur;
  }
  return prev[b.length];
}
// Score one query token against one item. 0 = no match.
function tokenScore(t, it) {
  if (it.nameN === t || it.id === t) return 100;
  if (it.nameN.startsWith(t)) return 80;
  if (it.titleWords.some((w) => w.startsWith(t))) return 65;
  if (it.keyWords.some((w) => w === t)) return 55;
  if (it.keyWords.some((w) => w.startsWith(t))) return 40;
  if (t.length >= 3 && it.hay.includes(t)) return 25;
  if (t.length >= 4) {
    const max = t.length <= 5 ? 1 : 2;
    for (const w of it.titleWords) if (w[0] === t[0] && lev(t, w, max) <= max) return 35;
    for (const w of it.keyWords) if (w[0] === t[0] && w.length >= 4 && lev(t, w, max) <= max) return 20;
  } else if (t.length === 3) {
    for (const w of it.titleWords) if (w.length === 3 && lev(t, w, 1) <= 1 && w[0] === t[0]) return 30;
  }
  return 0;
}
export function buildIndex() {
  const items = [];
  const add = (o) => { o.nameN = norm(o.title); o.titleWords = words(o.title + ' ' + (o.id || '')); o.keyWords = words(o.keys); o.hay = norm(o.title + ' ' + o.sub + ' ' + o.keys); items.push(o); };
  PROTOCOLS.forEach((p) => add({ type: 'protocol', id: p.id, title: p.name, sub: p.full, keys: [p.sum, p.port, p.rfc, CAT_LABEL[p.cat], p.cat, ...(p.facts || []).flat()].join(' '), cat: p.cat, p }));
  LESSONS.forEach((l) => add({ type: 'lesson', id: l.id, title: locLesson(l).title, sub: 'Step-by-step animated lesson', keys: 'lesson animation steps ' + l.id, l }));
  CHARTS.forEach((c) => add({ type: 'chart', id: c[0], title: c[0], sub: 'Chart', keys: c[1] }));
  TOOLS.forEach((t) => add({ type: 'tool', id: t[0], title: t[1], sub: t[2], keys: t[3] }));
  return items;
}
export function search(items, q, { type = 'all', cat = 'all' } = {}) {
  const toks = words(q).filter((t) => !['port', 'ports', 'protocol', 'protocols'].includes(t));
  const pool = items.filter((it) => (type === 'all' || it.type === type) && (cat === 'all' || it.cat === cat));
  if (!toks.length) return q.trim() ? pool.filter((it) => it.type === 'protocol') : pool.filter((it) => it.type === 'protocol');
  const out = [];
  for (const it of pool) {
    let tot = 0, ok = true;
    for (const t of toks) { const s = tokenScore(t, it); if (!s) { ok = false; break; } tot += s; }
    if (ok) out.push([tot + (it.type === 'protocol' ? 3 : 0), it]);
  }
  return out.sort((a, b) => b[0] - a[0] || a[1].title.length - b[1].title.length).map((x) => x[1]);
}

export function createGlobalSearch(app) {
  const items = buildIndex();
  const st = { q: '', type: 'all', cat: 'all', res: [], cur: -1 };
  const input = h('input', { type: 'search', id: 'gs-input', class: 'gs-input', placeholder: 'Search protocols, ports, lessons, tools…   ( / )', 'aria-label': 'Search protocols, ports, lessons, charts and tools', autocomplete: 'off', spellcheck: 'false', role: 'combobox', 'aria-expanded': 'false', 'aria-controls': 'gs-list', oninput: () => { st.q = input.value; run(); }, onfocus: () => run(), onkeydown: key });
  const catSel = h('select', { id: 'gs-cat', 'aria-label': 'Filter by area', title: 'Filter protocols by area', onchange: () => { st.cat = catSel.value; if (st.cat !== 'all' && st.type !== 'all' && st.type !== 'protocol') { st.type = 'protocol'; typeSel.value = 'protocol'; } run(true); } },
    h('option', { value: 'all', text: 'All areas' }), ...CATS.map((c) => h('option', { value: c[0], text: c[1] })));
  const typeSel = h('select', { id: 'gs-type', 'aria-label': 'Filter by type', title: 'Filter by type', onchange: () => { st.type = typeSel.value; if (st.type !== 'all' && st.type !== 'protocol') { st.cat = 'all'; catSel.value = 'all'; } run(true); } }, ...TYPES.map((t) => h('option', { value: t[0], text: t[1] })));
  const list = h('div', { id: 'gs-list', class: 'gs-list', role: 'listbox', hidden: true });
  const clear = h('button', { class: 'gs-clear', type: 'button', 'aria-label': 'Clear search and filters', title: 'Clear', hidden: true, onclick: () => { st.q = ''; st.cat = 'all'; st.type = 'all'; input.value = ''; catSel.value = 'all'; typeSel.value = 'all'; close(); input.focus(); update(); } }, '×');
  const el = h('div', { class: 'gsearch', role: 'search' }, h('div', { class: 'gs-box' }, mini('search', 'currentColor', 18), input, clear, h('kbd', { class: 'gs-kbd', text: '/' })), catSel, typeSel, list);

  function update() { clear.hidden = !(st.q || st.cat !== 'all' || st.type !== 'all'); }
  function run(force) {
    update();
    const active = st.q.trim() || st.cat !== 'all' || st.type !== 'all';
    if (!active && !force) { open(items.filter((i) => i.type === 'tool' || i.type === 'protocol').slice(0, 0), true); return; }
    st.res = search(items, st.q, st);
    st.total = st.res.length;
    draw();
  }
  function icon(it) {
    if (it.type === 'protocol') return protoBadge(it.p, 30);
    return badge({ lesson: 'play', chart: 'chart', tool: 'gear' }[it.type] === 'gear' ? ({ analyze: 'search', sim: 'router', build: 'cubes', quiz: 'bulb', help: 'book', welcome: 'book' }[it.id] || 'gear') : { lesson: 'play', chart: 'chart' }[it.type], it.type === 'lesson' ? 'media' : it.type === 'chart' ? 'naming' : 'link', 30);
  }
  function draw() {
    list.textContent = '';
    st.cur = st.res.length ? 0 : -1;
    const shown = st.res.slice(0, 12);
    shown.forEach((it, i) => list.append(h('div', { class: 'gs-item' + (i === 0 ? ' on' : ''), role: 'option', id: 'gs-o' + i, 'data-type': it.type, 'data-id': it.id, 'aria-selected': String(i === 0), onmousedown: (e) => { e.preventDefault(); go(it); }, onmousemove: () => mark(i) },
      icon(it), h('div', { class: 'gs-t' }, h('b', { text: it.title }), h('span', { text: it.type === 'protocol' ? it.sub + ' · ' + it.p.port : it.sub })), h('span', { class: 'gs-pill', text: TYPE_LABEL[it.type] }))));
    if (!shown.length) list.append(h('div', { class: 'gs-none', text: 'Nothing found. Try fewer letters, a port number like 443, or clear the filters.' }));
    if (st.total > shown.length && (st.type === 'all' || st.type === 'protocol')) list.append(h('button', { class: 'gs-more', type: 'button', onmousedown: (e) => { e.preventDefault(); app.openLibrary(st.cat, st.q); close(); }, text: tf('See all {0} in the library', st.total) }));
    list.hidden = false; input.setAttribute('aria-expanded', 'true');
  }
  function open() { list.hidden = false; }
  function close() { list.hidden = true; input.setAttribute('aria-expanded', 'false'); }
  function mark(i) {
    const rows = [...list.querySelectorAll('.gs-item')];
    if (!rows.length) return;
    st.cur = (i + rows.length) % rows.length;
    rows.forEach((r, k) => { r.classList.toggle('on', k === st.cur); r.setAttribute('aria-selected', String(k === st.cur)); });
    rows[st.cur].scrollIntoView({ block: 'nearest' });
    input.setAttribute('aria-activedescendant', rows[st.cur].id);
  }
  function go(it) {
    close(); input.blur();
    if (it.type === 'protocol') app.openProtocol(it.id);
    else if (it.type === 'lesson') app.openLesson(it.id);
    else if (it.type === 'chart') app.openChart(it.title);
    else app.openTool(it.id);
  }
  function key(e) {
    if (e.key === 'ArrowDown') { e.preventDefault(); if (list.hidden) run(true); else mark(st.cur + 1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); mark(st.cur - 1); }
    else if (e.key === 'Enter') { const it = st.res[st.cur]; if (it && !list.hidden) { e.preventDefault(); go(it); } }
    else if (e.key === 'Escape') { if (!list.hidden) close(); else if (input.value) { input.value = ''; st.q = ''; update(); } else input.blur(); }
  }
  document.addEventListener('keydown', (e) => {
    const t = e.target, typing = t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable);
    if ((e.key === '/' && !typing && !e.ctrlKey && !e.metaKey) || ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k')) { e.preventDefault(); input.focus(); input.select(); }
  });
  document.addEventListener('mousedown', (e) => { if (!el.contains(e.target)) close(); });
  return { el, input };
}
