import { h, svg, modal, download, toast } from './dom.js';
import { banner, picStep, badge } from './art.js';
const sampleArt = (t) => (/tls|ssl|secure/i.test(t) ? ['lock', 'security'] : /dns/i.test(t) ? ['tag', 'naming'] : /arp|ping|trace|icmp/i.test(t) ? ['search', 'internet'] : /tcp|http/i.test(t) ? ['arrows', 'transport'] : /dhcp/i.test(t) ? ['router', 'link'] : /vlan|stp|lacp/i.test(t) ? ['cable', 'link'] : ['packet', 'mgmt']);
import { makeViewer } from './viewer.js';
import { compileFilter, FilterError, FILTER_EXAMPLES } from './filter.js';
import { KNOWN_FIELDS } from './dissect.js';
import { analyzeCapture, protocolStats, conversationTable, ioGraph, followStream } from './flows.js';
import { parseCapture, writePcap } from './pcap.js';
import { parseHexText } from './util.js';
import { getSamples } from './samples.js';
import { t } from './i18n.js';

const MAX_ROWS = 3000;
const rowClass = (d) => {
  if (d.errors.some((e) => /checksum|Malformed/.test(e))) return 'bad';
  return { TCP: 'tcp', UDP: 'udp', ICMP: 'icmp', ICMPv6: 'icmp', ARP: 'arp', DNS: 'dns', HTTP: 'http', TLS: 'tls', DHCP: 'dhcp' }[d.protoLabel] || 'other';
};
const fmtT = (t) => t.toFixed(6);

export function createAnalyze(app) {
  const st = { a: null, title: '', shown: [], sel: null, filterSrc: '', matcher: null };
  const viewer = makeViewer({ onUseFilter: (f) => setFilter(f, true) });
  const filterInput = h('input', { id: 'filter', type: 'text', placeholder: 'Display filter, e.g. tcp.port == 80 && ip.addr == 10.0.0.0/8', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Display filter', list: 'fieldlist' });
  const fieldList = h('datalist', { id: 'fieldlist' });
  const filterMsg = h('div', { class: 'filter-msg', role: 'status' });
  const examples = h('select', { 'aria-label': 'Filter examples', onchange: (e) => { if (e.target.value) setFilter(e.target.value, true); e.target.value = ''; } },
    h('option', { value: '', text: 'Filter examples' }), ...FILTER_EXAMPLES.map(([f, d]) => h('option', { value: f, text: d })));
  const countEl = h('span', { class: 'count' });
  const tbody = h('tbody');
  const listWrap = h('div', { class: 'plist', tabindex: '0', 'aria-label': 'Packet list. Use arrow keys to move.' },
    h('table', null, h('thead', null, h('tr', null, ...[['No.', 'Packet number'], ['Time', 'Seconds since the first packet'], ['Source', 'Who sent it'], ['Destination', 'Who it was sent to'], ['Protocol', 'The highest protocol recognised'], ['Len', 'Size in bytes'], ['Info', 'A short summary']].map(([t, tip]) => h('th', { text: t, title: tip })))), tbody));
  const noteEl = h('div', { class: 'note', hidden: true });
  const errEl = h('div', { class: 'errs', hidden: true });
  const fileInput = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap,application/vnd.tcpdump.pcap', hidden: true, id: 'file', onchange: (e) => { if (e.target.files[0]) openFile(e.target.files[0]); e.target.value = ''; } });
  const title = h('div', { class: 'cap-title' });

  const TIPS = { 'Open capture': 'Open a .pcap or .pcapng file from your computer', 'Paste hex': 'Paste packet bytes as hex text', 'Samples': 'Go back to the built-in sample captures', 'Statistics': 'Totals by protocol, who talked to whom, and traffic over time', 'Follow stream': 'Read the conversation of the selected TCP connection', 'Export shown (.pcap)': 'Save the packets currently shown as a new capture file' };
  const btn = (text, fn, cls = '') => h('button', { class: 'btn ' + cls, onclick: fn, text, title: TIPS[text] || '' });
  const toolbar = h('div', { class: 'toolbar' },
    btn('Open capture', () => fileInput.click(), 'primary'),
    btn('Paste hex', pasteHex),
    btn('Samples', () => { st.a = null; render(); }),
    h('span', { class: 'sp' }),
    btn('Statistics', showStats),
    btn('Follow stream', followSel),
    btn('Export shown (.pcap)', exportShown));
  const filterBar = h('div', { class: 'filterbar' }, filterInput, examples, countEl);
  const empty = h('div', { class: 'empty' });
  const main = h('div', { class: 'main' }, listWrap, h('div', { class: 'below' }, noteEl, errEl, viewer.el));
  const el = h('section', { id: 'view-analyze', class: 'view' }, toolbar, title, filterBar, filterMsg, fieldList, fileInput, empty, main);

  function renderEmpty() {
    empty.textContent = '';
    const drop = h('div', { class: 'drop', tabindex: '0', role: 'button', 'aria-label': 'Open a capture file', onclick: () => fileInput.click(), onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') fileInput.click(); } },
      h('div', { class: 'big', text: 'Drop a .pcap or .pcapng file here' }),
      h('div', { class: 'small', text: 'It is read in your browser and never uploaded. Browsers cannot capture live traffic. Record with Wireshark or tcpdump, then open the file here.' }));
    const cards = h('div', { class: 'cards' }, ...getSamples().map((s) => h('button', { class: 'card sample', 'data-sample': s.id, onclick: () => app.openSample(s.id) },
      h('div', { class: 'ic' }, badge(...sampleArt(s.title), 40)), h('div', { class: 'ct', text: s.title }), h('div', { class: 'cd', text: s.blurb }), h('div', { class: 'cm', text: `${s.packets.length} packets` }))));
    const how = h('ol', { class: 'quick' }, h('li', null, h('b', { text: 'Pick a sample' }), ' or drop a capture file.'), h('li', null, h('b', { text: 'Click a packet' }), ' in the list. Its layers appear below.'), h('li', null, h('b', { text: 'Click a field' }), ' to see the exact bytes it uses.'));
    empty.append(banner('analyze', 'Look inside any network packet', 'Pick a sample. Click a packet. See every layer.'), h('div', { class: 'psteps' }, picStep(1, 'folder', '#f59e0b', 'Pick a sample', 'or drop a file'), picStep(2, 'packet', '#8b5cf6', 'Click a packet', 'in the list'), picStep(3, 'search', '#38bdf8', 'Click a field', 'see its bytes')), h('h2', { text: 'Start here' }), how, drop, h('h2', { text: 'Or explore a built-in sample' }), cards,
      h('p', { class: 'fine', text: 'Samples are generated by this app\'s packet builder (they are not recorded from a real network), so every field is predictable and every checksum is valid unless a sample breaks one on purpose.' }));
  }

  function render() {
    const loaded = !!st.a;
    empty.hidden = loaded;
    main.hidden = !loaded;
    filterBar.hidden = !loaded; filterMsg.hidden = !loaded; title.hidden = !loaded;
    if (!loaded) { renderEmpty(); return; }
    title.textContent = '';
    title.append(h('strong', { text: st.title }), h('span', { class: 'meta', text: ` ${st.a.packets.length} packets · ${st.a.format}` }));
    for (const n of st.a.notes) title.append(h('div', { class: 'warn', text: n }));
    if (!fieldList.children.length || fieldList._n !== KNOWN_FIELDS.size) {
      fieldList.textContent = '';
      [...KNOWN_FIELDS].sort().forEach((f) => fieldList.append(h('option', { value: f })));
      fieldList._n = KNOWN_FIELDS.size;
    }
    applyFilter();
  }

  function applyFilter() {
    filterMsg.textContent = ''; filterMsg.className = 'filter-msg';
    filterInput.classList.remove('err');
    let m = { test: () => true, warnings: [] };
    try { m = compileFilter(st.filterSrc); }
    catch (e) {
      if (!(e instanceof FilterError)) throw e;
      filterMsg.textContent = e.message; filterMsg.className = 'filter-msg err'; filterInput.classList.add('err');
      return;
    }
    if (m.warnings.length) { filterMsg.textContent = `No loaded packet has the field ${m.warnings.join(', ')}, so it can never match.`; filterMsg.className = 'filter-msg warn'; }
    st.matcher = m;
    st.shown = st.a.packets.filter((d) => m.test(d));
    renderRows();
  }
  function renderRows() {
    tbody.textContent = '';
    const frag = document.createDocumentFragment();
    const shown = st.shown.slice(0, MAX_ROWS);
    for (const d of shown) {
      const tr = h('tr', { class: rowClass(d) + (d === st.sel ? ' sel' : ''), 'data-n': d.number, onclick: () => select(d) },
        h('td', { text: d.number }), h('td', { text: fmtT(d.rel) }), h('td', { text: d.src }), h('td', { text: d.dst }), h('td', { text: d.protoLabel }), h('td', { text: d.origlen }), h('td', { class: 'info', text: d.info }));
      d._tr = tr;
      frag.append(tr);
    }
    tbody.append(frag);
    countEl.textContent = `${st.shown.length} of ${st.a.packets.length} shown` + (st.shown.length > MAX_ROWS ? ` (first ${MAX_ROWS} listed, narrow the filter)` : '');
    if (st.sel && st.shown.includes(st.sel)) return;
    if (st.shown.length) select(st.shown[0], false); else { st.sel = null; viewer.show(null); noteEl.hidden = true; errEl.hidden = true; }
  }
  function select(d, scroll = true) {
    if (st.sel && st.sel._tr) st.sel._tr.classList.remove('sel');
    st.sel = d;
    if (d._tr) { d._tr.classList.add('sel'); if (scroll) d._tr.scrollIntoView({ block: 'nearest' }); }
    viewer.show(d);
    noteEl.hidden = !d.note;
    noteEl.textContent = '';
    if (d.note) noteEl.append(h('strong', { text: 'What to notice: ' }), d.note);
    errEl.hidden = !d.errors.length;
    errEl.textContent = '';
    d.errors.forEach((e) => errEl.append(h('div', { text: '⚠ ' + e })));
  }
  let ft;
  filterInput.addEventListener('input', () => { clearTimeout(ft); ft = setTimeout(() => { st.filterSrc = filterInput.value; applyFilter(); }, 160); });
  listWrap.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    e.preventDefault();
    const i = st.shown.indexOf(st.sel);
    const n = st.shown[Math.max(0, Math.min(st.shown.length - 1, i + (e.key === 'ArrowDown' ? 1 : -1)))];
    if (n) select(n);
  });

  function setFilter(f, apply) { filterInput.value = f; st.filterSrc = f; if (apply && st.a) applyFilter(); }

  async function openFile(file) {
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      const cap = parseCapture(buf);
      if (!cap.packets.length) throw new Error('The file is valid but contains no packets.');
      load(analyzeCapture(cap), file.name);
      toast(`Opened ${file.name}: ${cap.packets.length} packets`);
    } catch (e) { toast(e.message || String(e), 'err'); }
  }
  function load(a, name, filter = '') {
    st.a = a; st.title = name; st.sel = null;
    setFilter(filter, false);
    render();
  }
  function pasteHex() {
    const ta = h('textarea', { rows: '10', 'aria-label': 'Packet bytes in hex', placeholder: '00 11 22 33 44 55 66 77 88 99 aa bb 08 00 45 00 ...', class: 'hexta' });
    const lt = h('select', { 'aria-label': 'Link type' }, h('option', { value: '1', text: t('Starts with an Ethernet header') }), h('option', { value: '101', text: t('Starts with an IPv4 or IPv6 header') }));
    const msg = h('div', { class: 'filter-msg' });
    const go = h('button', { class: 'btn primary', text: 'Dissect', onclick: () => {
      try {
        const bytes = parseHexText(ta.value);
        const a = analyzeCapture({ packets: [{ ts: 0, data: bytes, origlen: bytes.length, linktype: Number(lt.value) }], linktype: Number(lt.value), format: 'pasted bytes' });
        load(a, 'Pasted packet');
        m.close();
      } catch (e) { msg.textContent = e.message; msg.className = 'filter-msg err'; }
    } });
    const m = modal('Paste packet bytes', h('div', { class: 'form' }, h('p', { class: 'fine', text: 'Hex digits, with or without spaces, "0x" prefixes, or an offset column (hexdump -C and Wireshark "Copy as Hex Dump" without the ASCII column).' }), ta, lt, msg, go));
  }
  function exportShown() {
    if (!st.a || !st.shown.length) return toast('Nothing to export', 'err');
    const lt = st.shown[0].linktype;
    const same = st.shown.filter((d) => d.linktype === lt);
    download('packetlens-export.pcap', writePcap(same.map((d) => ({ ts: d.ts, data: d.raw, origlen: d.origlen })), lt));
    if (same.length < st.shown.length) toast(`Exported ${same.length} packets with the same link type as the first one`);
  }
  function showStats() {
    if (!st.a) return toast('Open a capture first', 'err');
    const ps = protocolStats(st.a.packets);
    const conv = conversationTable(st.a.streams);
    const io = ioGraph(st.a.packets);
    const max = Math.max(1, ...io.map((x) => x.n));
    const W = 560, Hh = 120;
    const bars = io.map((x, i) => svg('rect', { x: (i * W) / io.length + 1, y: Hh - (x.n / max) * (Hh - 14), width: Math.max(2, W / io.length - 2), height: (x.n / max) * (Hh - 14), class: 'bar' }));
    const g = svg('svg', { viewBox: `0 0 ${W} ${Hh + 16}`, class: 'io', role: 'img', 'aria-label': `Packets over time, peak ${max} packets per bucket` }, ...bars, svg('text', { x: 2, y: Hh + 13, class: 'axis' }, '0 s'), svg('text', { x: W - 2, y: Hh + 13, class: 'axis', 'text-anchor': 'end' }, `${(st.a.packets[st.a.packets.length - 1].rel).toFixed(2)} s`));
    const body = h('div', { class: 'stats' },
      h('h3', { text: 'Protocol hierarchy' }),
      h('table', { class: 'tbl' }, h('thead', null, h('tr', null, h('th', { text: 'Protocol' }), h('th', { text: 'Packets' }), h('th', { text: '%' }))),
        h('tbody', null, ...ps.map((p) => h('tr', null, h('td', { style: `padding-left:${p.depth * 16 + 6}px`, text: p.label }), h('td', { text: p.packets }), h('td', { text: p.pct.toFixed(1) }))))),
      h('h3', { text: 'Conversations (click to filter)' }),
      conv.length ? h('table', { class: 'tbl' }, h('thead', null, h('tr', null, ...['Type', 'Endpoint A', 'Endpoint B', 'Packets', 'Bytes', 'Duration'].map((x) => h('th', { text: x })))),
        h('tbody', null, ...conv.map((c) => h('tr', { class: 'click', tabindex: '0', onclick: () => { setFilter(`${c.proto.toLowerCase()}.stream == ${c.id}`, true); mm.close(); }, onkeydown: (e) => { if (e.key === 'Enter') e.target.click(); } },
          h('td', { text: `${c.proto} #${c.id}` }), h('td', { text: c.a }), h('td', { text: c.b }), h('td', { text: c.packets }), h('td', { text: c.bytes }), h('td', { text: c.duration.toFixed(3) + ' s' }))))) : h('p', { text: t('No TCP or UDP conversations in this capture.') }),
      h('h3', { text: 'Packets over time' }), g);
    const mm = modal('Statistics', body, { wide: true });
  }
  function followSel() {
    const d = st.sel;
    if (!d || !d.stream || d.stream.proto !== 'tcp') return toast('Select a TCP packet first', 'err');
    const segs = followStream(d.stream, st.a.packets);
    const total = segs.reduce((a, s) => a + s.data.length, 0);
    const pre = h('pre', { class: 'follow' }, ...(segs.length ? segs.map((s) => h('span', { class: s.dir === 0 ? 'cli' : 'srv', text: s.text })) : [h('em', { text: 'No payload bytes in this stream.' })]));
    modal(`Follow TCP stream ${d.stream.id}`, h('div', null,
      h('p', { class: 'fine' }, `${d.stream.a} (client, red) and ${d.stream.b} (server, blue). ${total} payload bytes, shown in capture order. Retransmissions are skipped, but out-of-order segments are not re-sorted, and TLS content is encrypted.`), pre), { wide: true });
  }
  el.addEventListener('dragover', (e) => { e.preventDefault(); });
  el.addEventListener('drop', (e) => { e.preventDefault(); const f = e.dataTransfer && e.dataTransfer.files[0]; if (f) openFile(f); });
  render();
  return { el, load, setFilter, select: (n) => { const d = st.a && st.a.packets[n]; if (d) { if (!st.shown.includes(d)) { setFilter('', true); } select(d); } }, get state() { return st; }, appendPacket(bytes) {
    const base = st.a ? st.a.packets.map((d) => ({ ts: d.ts, data: d.raw, origlen: d.origlen, linktype: 1, note: d.note })) : [];
    const last = base.length ? base[base.length - 1].ts : 1700000000;
    base.push({ ts: last + 0.001, data: bytes, origlen: bytes.length, linktype: 1 });
    const a = analyzeCapture({ packets: base, linktype: 1, format: 'built in PacketLens' });
    load(a, st.a ? st.title : 'My crafted packets', st.filterSrc);
    select(a.packets[a.packets.length - 1]);
  } };
}
