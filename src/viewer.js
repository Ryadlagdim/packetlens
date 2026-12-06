// Field tree + hex dump that highlight each other.
import { h } from './dom.js';
import { hex2 } from './util.js';

export function makeViewer({ onUseFilter } = {}) {
  const treeEl = h('div', { class: 'tree', role: 'tree', 'aria-label': 'Packet details' });
  const hexEl = h('div', { class: 'hex', 'aria-label': 'Packet bytes' });
  const status = h('div', { class: 'selbar', text: 'Select a field to see its bytes.' });
  const useBtn = h('button', { class: 'btn small', disabled: true, text: 'Use as filter' });
  const expandBtn = h('button', { class: 'btn small ghost', text: 'Expand all' });
  const collapseBtn = h('button', { class: 'btn small ghost', text: 'Collapse all' });
  const tools = h('div', { class: 'tree-tools' }, expandBtn, collapseBtn, useBtn);
  const el = h('div', { class: 'viewer' },
    h('div', { class: 'pane detail' }, h('div', { class: 'pane-title' }, 'Packet details', tools), treeEl),
    h('div', { class: 'pane bytes' }, h('div', { class: 'pane-title' }, 'Packet bytes'), hexEl, status));
  let hexSpans = [], ascSpans = [], cur = null, rows = new Map(), pkt = null, curRange = null;

  function clearHl() {
    if (curRange) for (let i = curRange[0]; i < curRange[1]; i++) { hexSpans[i] && hexSpans[i].classList.remove('hl'); ascSpans[i] && ascSpans[i].classList.remove('hl'); }
    curRange = null;
  }
  function select(node, scroll = true) {
    if (cur) cur.row.classList.remove('sel');
    clearHl();
    const r = rows.get(node);
    cur = r || null;
    if (!r) { status.textContent = 'Select a field to see its bytes.'; useBtn.disabled = true; return; }
    r.row.classList.add('sel');
    r.row.setAttribute('aria-selected', 'true');
    if (node.n > 0) {
      curRange = [node.o, Math.min(node.o + node.n, hexSpans.length)];
      for (let i = curRange[0]; i < curRange[1]; i++) { hexSpans[i].classList.add('hl'); ascSpans[i].classList.add('hl'); }
      if (scroll && hexSpans[curRange[0]]) hexSpans[curRange[0]].scrollIntoView({ block: 'nearest' });
      status.textContent = `${node.n} byte${node.n === 1 ? '' : 's'} at offset ${node.o} (0x${node.o.toString(16)})`;
    } else status.textContent = 'This field is derived from other packets or has no bytes of its own.';
    useBtn.disabled = !(node.k && node.v !== undefined && node.v !== null && typeof node.v !== 'object');
    useBtn._node = node;
  }
  function openAncestors(node) {
    let p = rows.get(node);
    while (p && p.parent) { const pr = rows.get(p.parent); pr.setOpen(true); p = pr; }
  }
  function renderNode(node, depth, parent, container) {
    const kids = node.c || [];
    const row = h('div', { class: 'row', role: 'treeitem', style: `padding-left:${depth * 14 + 6}px`, tabindex: '-1' });
    const tog = h('span', { class: 'tog', text: kids.length ? '▸' : '' });
    const label = h('span', { class: 'lab', text: node.l });
    row.append(tog, label);
    const box = h('div', { class: 'kids', hidden: true });
    const entry = { row, box, parent, setOpen(o) { box.hidden = !o; tog.textContent = kids.length ? (o ? '▾' : '▸') : ''; row.setAttribute('aria-expanded', String(o)); }, kids };
    rows.set(node, entry);
    row.addEventListener('click', (e) => {
      if (kids.length && (e.target === tog)) { entry.setOpen(box.hidden); return; }
      select(node);
    });
    row.addEventListener('dblclick', () => { if (kids.length) entry.setOpen(box.hidden); });
    container.append(row, box);
    for (const k of kids) renderNode(k, depth + 1, node, box);
    return entry;
  }
  function show(d) {
    pkt = d;
    treeEl.textContent = '';
    hexEl.textContent = '';
    rows = new Map(); cur = null; curRange = null; hexSpans = []; ascSpans = [];
    if (!d) return;
    for (const n of d.tree) { const e = renderNode(n, 0, null, treeEl); e.setOpen(n.proto !== 'frame'); }
    const b = d.raw;
    for (let o = 0; o < b.length; o += 16) {
      const hx = h('span', { class: 'hx' }), as = h('span', { class: 'as' });
      for (let i = o; i < o + 16; i++) {
        if (i < b.length) {
          const c = b[i];
          const s1 = h('span', { 'data-i': i, class: 'b', text: hex2(c) });
          const s2 = h('span', { 'data-i': i, class: 'c', text: c >= 32 && c < 127 ? String.fromCharCode(c) : '.' });
          hexSpans[i] = s1; ascSpans[i] = s2;
          hx.append(s1, i % 8 === 7 && i % 16 !== 15 ? '  ' : ' ');
          as.append(s2);
        } else hx.append('   ');
      }
      hexEl.append(h('div', { class: 'hrow' }, h('span', { class: 'off', text: o.toString(16).padStart(4, '0') }), hx, as));
    }
  }
  function inner(nodes, i) {
    for (const n of nodes) {
      if (n.n > 0 && i >= n.o && i < n.o + n.n) return (n.c && inner(n.c, i)) || n;
    }
    return null;
  }
  // Layers span to the end of the frame, so look from the last layer back to the first.
  function deepestAt(nodes, i) {
    let fallback = null;
    for (let k = nodes.length - 1; k >= 0; k--) {
      const n = nodes[k];
      if (!(n.n > 0 && i >= n.o && i < n.o + n.n)) continue;
      const hit = n.c ? inner(n.c, i) : null;
      if (hit) return hit;
      fallback = fallback || n;
    }
    return fallback;
  }
  hexEl.addEventListener('click', (e) => {
    const t = e.target.closest('[data-i]');
    if (!t || !pkt) return;
    const i = Number(t.dataset.i);
    const node = deepestAt(pkt.tree.filter((n) => n.proto !== 'frame'), i);
    if (node) { openAncestors(node); select(node, false); rows.get(node).row.scrollIntoView({ block: 'nearest' }); }
  });
  expandBtn.addEventListener('click', () => rows.forEach((r) => r.kids.length && r.setOpen(true)));
  collapseBtn.addEventListener('click', () => rows.forEach((r) => r.kids.length && r.setOpen(false)));
  useBtn.addEventListener('click', () => {
    const n = useBtn._node;
    if (!n || !onUseFilter) return;
    const v = typeof n.v === 'number' || typeof n.v === 'boolean' ? (n.v === true ? '' : String(n.v)) : JSON.stringify(String(n.v));
    onUseFilter(v === '' ? n.k : `${n.k} == ${v}`);
  });
  return { el, show, select, get selectedNode() { return cur; } };
}
