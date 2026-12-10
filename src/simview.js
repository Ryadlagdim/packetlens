import { h, svg, toast, download } from './dom.js';
import { banner } from './art.js';
import { t } from './i18n.js';
import { Lab, TYPES, isL2, ifaceUp } from './net.js';
import { createCli, hostExec, genRunning, importConfig, exportLab, importLab, SHORT, reloadDevice } from './cli.js';
import { PRESETS, buildPreset, goalStatus, cliFor } from './labs.js';
import { dissect } from './dissect.js';
import { deviceIcon, iconDefs, LED, rackUnit } from './icons.js';

const W = 900, H = 520, KEY = 'packetlens-lab-v1';
const COLORS = { ARP: '#f2b84b', ICMP: '#ff82aa', DHCP: '#46c8c8', DNS: '#5ab0ff', TCP: '#4cc38a', UDP: '#5ab0ff' };
const reduceMotion = () => typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;

export function createSim(app) {
  const st = { lab: null, preset: null, sel: null, tool: 'select', speed: 1, tab: 'terminal', bottom: 'device', sessions: new Map(), cableFrom: null, frames: [], dots: [], raf: 0 };
  let saveT = 0;

  // ---- lab lifecycle ----
  function setLab(lab, preset) {
    st.lab = lab; st.preset = preset || null; st.sel = null; st.sessions = new Map(); st.cableFrom = null; st.frames = [];
    lab.clearEvents();
    renderAll();
  }
  function save() { clearTimeout(saveT); saveT = setTimeout(() => { try { localStorage.setItem(KEY, JSON.stringify({ lab: exportLab(st.lab), preset: st.preset ? st.preset.id : null })); } catch (e) { /* storage may be blocked */ } }, 300); }
  function load() {
    try { const raw = localStorage.getItem(KEY); if (raw) { const d = JSON.parse(raw); return { lab: importLab(d.lab), preset: PRESETS.find((p) => p.id === d.preset) || null }; } } catch (e) { /* ignore a bad save */ }
    return null;
  }

  // ---- elements ----
  const svgEl = svg('svg', { viewBox: `0 0 ${W} ${H}`, class: 'sim-svg', role: 'img', 'aria-label': t('Network diagram. Drag devices to move them.') });
  const cableLayer = svg('g'), devLayer = svg('g'), animLayer = svg('g', { 'pointer-events': 'none' });
  svgEl.append(iconDefs('ic'), cableLayer, devLayer, animLayer);
  const hint = h('div', { class: 'sim-hint' });
  const goalsEl = h('div', { class: 'goals' });
  const bottom = h('div', { class: 'sim-bottom' });
  const presetSel = h('select', { id: 'sim-preset', 'aria-label': 'Load an example lab', onchange: (e) => { const v = e.target.value; e.target.value = ''; if (v) { const b = buildPreset(v); setLab(b.lab, b.preset); save(); } } },
    h('option', { value: '', text: t('Example labs…') }), ...PRESETS.map((p) => h('option', { value: p.id, text: p.title })));
  const speedSel = h('select', { id: 'sim-speed', 'aria-label': 'Animation speed', onchange: (e) => { st.speed = Number(e.target.value); } },
    ...[['Animation: off', 0], ['0.5x', 0.5], ['1x', 1], ['2x', 2], ['4x', 4]].map(([t, v]) => h('option', { value: v, text: t, selected: v === 1 })));
  const toolBtns = {};
  const tool = (id, label) => (toolBtns[id] = h('button', { class: 'btn small', id: 'tool-' + id, 'aria-pressed': 'false', onclick: () => setTool(st.tool === id ? 'select' : id), text: label }));
  const bar = h('div', { class: 'toolbar sim-bar' },
    ...Object.keys(TYPES).map((t) => h('button', { class: 'btn small', id: 'add-' + t, onclick: () => addDevice(t), text: '+ ' + TYPES[t] })),
    tool('cable', 'Cable tool'), tool('delete', 'Delete tool'), h('span', { class: 'sp' }), presetSel, speedSel,
    h('button', { class: 'btn small', id: 'sim-save-file', onclick: () => download('packetlens-lab.json', JSON.stringify(exportLab(st.lab), null, 1), 'application/json'), text: 'Save lab file' }),
    h('button', { class: 'btn small', onclick: () => fileIn.click(), text: 'Open lab file' }));
  const fileIn = h('input', { type: 'file', accept: '.json,application/json', hidden: true, id: 'sim-file', onchange: async (e) => { const f = e.target.files[0]; e.target.value = ''; if (!f) return; try { setLab(importLab(JSON.parse(await f.text())), null); save(); toast('Lab loaded'); } catch (err) { toast('Not a PacketLens lab file', 'err'); } } });

  const el = h('section', { id: 'view-sim', class: 'view' },
    banner('sim', 'A tiny network you can play with', 'Click a device. Type commands. Watch packets move.'),
    h('p', { class: 'lead', text: 'A simulated network of switches, routers, PCs and servers. Click a device to open its command line and stored configuration. Everything runs in your browser.' }),
    bar, fileIn, hint, goalsEl,
    h('div', { class: 'sim-canvas' }, svgEl), bottom);

  function setTool(t) {
    st.tool = t; st.cableFrom = null;
    for (const [k, b] of Object.entries(toolBtns)) { b.setAttribute('aria-pressed', String(k === t)); b.classList.toggle('primary', k === t); }
    hint.textContent = t === 'cable' ? 'Cable tool: click a device, then a second device. The first free port on each is used. For specific ports use the Cables tab.' : t === 'delete' ? 'Delete tool: click a device or a cable to remove it.' : '';
  }

  // ---- drawing ----
  const pos = (d) => ({ x: d.x, y: d.y });
  const devStatus = (d) => (isL2(d) ? '' : (d.ifs.find((i) => i.ip && !i.parent) || {}).ip || '');
  function renderCanvas() {
    const lab = st.lab;
    cableLayer.textContent = ''; devLayer.textContent = '';
    for (const c of lab.cables) {
      const A = lab.devices.get(c.a.dev), B = lab.devices.get(c.b.dev);
      if (!A || !B) continue;
      const ai = lab.ifOf(A, c.a.if), bi = lab.ifOf(B, c.b.if);
      const up = !ai.shutdown && !bi.shutdown;
      const wireless = ai.wireless || bi.wireless;
      const col = up ? 'var(--ok)' : 'var(--warn)';
      const g = svg('g', { class: 'cable', 'data-cable': c.id });
      g.append(svg('line', { x1: A.x, y1: A.y, x2: B.x, y2: B.y, stroke: 'transparent', 'stroke-width': 16 }), wireless ? '' : svg('line', { x1: A.x, y1: A.y, x2: B.x, y2: B.y, stroke: '#0c1016', 'stroke-width': 5.5, 'stroke-linecap': 'round', opacity: 0.55 }), svg('line', { x1: A.x, y1: A.y, x2: B.x, y2: B.y, stroke: col, 'stroke-width': 2.5, 'stroke-dasharray': wireless ? '6 5' : '', class: 'cable-line' }));
      const lbl = (D, I, other) => { const dx = other.x - D.x, dy = other.y - D.y, l = Math.hypot(dx, dy) || 1; const t = Math.min(88, l * 0.34); return svg('text', { x: D.x + (dx / l) * t, y: D.y + (dy / l) * t - 3, class: 'port-lbl', 'text-anchor': 'middle' }, SHORT(I.name)); };
      const led = (D, I, other) => { const dx = other.x - D.x, dy = other.y - D.y, l = Math.hypot(dx, dy) || 1; const t = Math.min(66, l * 0.3); return svg('circle', { cx: D.x + (dx / l) * t, cy: D.y + (dy / l) * t, r: 4.5, fill: I.shutdown || (D === A ? bi : ai).shutdown ? LED.down : LED.up, stroke: '#0c1016', 'stroke-width': 1.5, class: 'cable-led' }); };
      g.append(lbl(A, ai, B), lbl(B, bi, A), led(A, ai, B), led(B, bi, A));
      g.addEventListener('click', (e) => { if (st.tool === 'delete') { e.stopPropagation(); lab.disconnect(c.id); changed(); } });
      cableLayer.append(g);
    }
    for (const d of lab.devices.values()) {
      const g = svg('g', { class: 'dev' + (st.sel === d.id ? ' sel' : ''), 'data-id': d.id, transform: `translate(${d.x},${d.y})`, tabindex: '0', role: 'button', 'aria-label': `${d.name}, ${TYPES[d.type]}. Press Enter to open.` });
      g.append(svg('rect', { x: -62, y: -42, width: 124, height: 90, rx: 14, class: 'dev-halo' }), svg('g', { transform: 'scale(1.25)' }, deviceIcon(d.type, lab, d, 'ic')));
      g.append(svg('text', { y: 64, 'text-anchor': 'middle', class: 'dev-name' }, d.name));
      const s = devStatus(d); if (s) g.append(svg('text', { y: 79, 'text-anchor': 'middle', class: 'dev-ip' }, s));
      g.addEventListener('pointerdown', (e) => onDown(e, d));
      g.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); clickDev(d); } });
      devLayer.append(g);
    }
  }
  let drag = null;
  function svgPoint(e) { const r = svgEl.getBoundingClientRect(); return { x: ((e.clientX - r.left) / r.width) * W, y: ((e.clientY - r.top) / r.height) * H }; }
  function onDown(e, d) {
    e.preventDefault();
    const p = svgPoint(e);
    drag = { d, dx: d.x - p.x, dy: d.y - p.y, moved: false };
    const move = (ev) => { const q = svgPoint(ev); const nx = Math.max(60, Math.min(W - 60, q.x + drag.dx)), ny = Math.max(45, Math.min(H - 85, q.y + drag.dy)); if (Math.abs(nx - d.x) + Math.abs(ny - d.y) > 2) drag.moved = true; d.x = nx; d.y = ny; renderCanvas(); };
    const up = () => { window.removeEventListener('pointermove', move); window.removeEventListener('pointerup', up); const moved = drag && drag.moved; drag = null; if (moved) save(); else clickDev(d); };
    window.addEventListener('pointermove', move); window.addEventListener('pointerup', up);
  }
  function clickDev(d) {
    const lab = st.lab;
    if (st.tool === 'delete') { lab.removeDevice(d.id); if (st.sel === d.id) st.sel = null; st.sessions.delete(d.id); changed(); return; }
    if (st.tool === 'cable') {
      if (!st.cableFrom) { st.cableFrom = d.id; hint.textContent = `Cable from ${d.name}. Now click the other device.`; return; }
      if (st.cableFrom === d.id) { st.cableFrom = null; return; }
      const A = lab.devices.get(st.cableFrom), free = (D) => D.ifs.find((i) => !i.parent && !lab.cableAt(D.id, i.name) && !(i.wireless && D.type !== 'ap' && false));
      const fa = free(A), fb = free(d);
      st.cableFrom = null;
      if (!fa || !fb) { hint.textContent = 'No free port on one of those devices.'; return; }
      const err = lab.connect(A.id, fa.name, d.id, fb.name);
      hint.textContent = err || `Connected ${A.name} ${SHORT(fa.name)} to ${d.name} ${SHORT(fb.name)}.`;
      changed(); return;
    }
    st.sel = d.id; st.bottom = 'device'; renderAll();
  }
  function addDevice(type) {
    const taken = [...st.lab.devices.values()];
    let x = 120, y = 90;
    search: for (let r = 0; r < 4; r++) for (let c = 0; c < 6; c++) { x = 110 + c * 130; y = 80 + r * 115; if (!taken.some((d) => Math.abs(d.x - x) < 100 && Math.abs(d.y - y) < 95)) break search; }
    const d = st.lab.addDevice(type, undefined, x, y);
    st.sel = d.id; st.bottom = 'device'; changed();
  }
  function changed() { renderAll(); save(); }

  // ---- animation ----
  const evInfo = (evt) => {
    if (!evt.info) { try { const d = dissect(evt.bytes, 1); evt.info = { proto: (d.protocols[d.protocols.length - 1] || '').toUpperCase().replace('ETH', 'ETH'), text: d.info || '' }; } catch (e) { evt.info = { proto: '?', text: '' }; } }
    return evt.info;
  };
  function animate(startSeq) {
    const evs = st.lab.events.filter((e) => e.seq >= startSeq).slice(0, 260);
    cancelAnimationFrame(st.raf); animLayer.textContent = '';
    if (!evs.length || !st.speed || reduceMotion()) return;
    const step = 380 / st.speed, t0 = performance.now();
    const dots = evs.map((e) => {
      const A = st.lab.devices.get(e.from.dev), B = st.lab.devices.get(e.to.dev);
      if (!A || !B) return null;
      const c = svg('circle', { r: 6, fill: COLORS[evInfo(e).proto] || '#c8d0e0', stroke: '#fff', 'stroke-width': 1.5, opacity: 0 });
      animLayer.append(c);
      return { c, A, B, start: (e.depth - (evs[0].depth || 1)) * step, dur: step * 0.9 };
    }).filter(Boolean);
    const tick = (now) => {
      const t = now - t0; let live = false;
      for (const d of dots) {
        const k = (t - d.start) / d.dur;
        if (k < 0) { live = true; continue; }
        if (k > 1) { d.c.setAttribute('opacity', 0); continue; }
        live = true;
        d.c.setAttribute('cx', d.A.x + (d.B.x - d.A.x) * k); d.c.setAttribute('cy', d.A.y + (d.B.y - d.A.y) * k); d.c.setAttribute('opacity', 1);
      }
      if (live) st.raf = requestAnimationFrame(tick); else animLayer.textContent = '';
    };
    st.raf = requestAnimationFrame(tick);
  }

  // ---- bottom panel ----
  const session = (d) => { if (!st.sessions.has(d.id)) st.sessions.set(d.id, { lines: [], hist: [], hi: 0, cli: isL2(d) || d.type === 'router' ? cliFor(st.lab, d) : null }); return st.sessions.get(d.id); };
  function runLine(d, line) {
    const s = session(d);
    const seq = st.lab.evSeq;
    const prompt = s.cli ? s.cli.prompt() : `${d.cfg.hostname}>`;
    let out = '';
    try { out = s.cli ? s.cli.exec(line) : hostExec(st.lab, d, line); } catch (err) { out = 'Internal simulator error: ' + err.message; }
    s.lines.push(`${prompt} ${line}`); if (out) s.lines.push(out);
    if (line.trim()) { s.hist.push(line); s.hi = s.hist.length; }
    animate(seq);
    refreshStatus();
    save();
  }
  function refreshStatus() { renderCanvas(); renderGoals(); renderFrames(); if (st.bottom === 'device') renderStorageIfOpen(); }

  const tabsBar = (items, cur, onPick) => h('div', { class: 'subtabs', role: 'tablist' }, ...items.map(([id, label]) => h('button', { class: 'subtab' + (cur === id ? ' on' : ''), role: 'tab', 'aria-selected': String(cur === id), id: 'sub-' + id, onclick: () => onPick(id), text: label })));
  let termOut = null, storageBox = null;
  function renderBottom() {
    bottom.textContent = '';
    bottom.append(tabsBar([['device', 'Device'], ['rack', 'Rack'], ['cables', 'Cables'], ['frames', 'Frames'], ['guide', 'Guide']], st.bottom, (id) => { st.bottom = id; renderBottom(); }));
    const body = h('div', { class: 'sim-panel' });
    bottom.append(body);
    if (st.bottom === 'device') renderDevice(body);
    if (st.bottom === 'rack') renderRack(body);
    if (st.bottom === 'cables') renderCables(body);
    if (st.bottom === 'frames') renderFramesPanel(body);
    if (st.bottom === 'guide') renderGuide(body);
  }
  function renderDevice(body) {
    const d = st.sel && st.lab.devices.get(st.sel);
    termOut = null; storageBox = null;
    if (!d) { body.append(h('p', { class: 'fine', text: t('Click a device in the diagram to open its terminal, configuration and ports.') })); return; }
    body.append(h('div', { class: 'dev-head' }, h('strong', { text: d.name }), h('span', { class: 'meta', text: ` ${TYPES[d.type]}` }),
      h('span', { class: 'sp' }),
      h('button', { class: 'btn small', onclick: () => { const n = prompt('New device name', d.name); if (n && /^[\w.-]{1,24}$/.test(n)) { d.name = n; d.cfg.hostname = n; changed(); } } , text: 'Rename' }),
      h('button', { class: 'btn small', id: 'power-cycle', onclick: () => { if (isL2(d) || d.type === 'router') reloadDevice(st.lab, d); else { st.lab.clearTables(d); } session(d).lines.push('(power cycled: ' + (isL2(d) || d.type === 'router' ? 'configuration reloaded from startup-config' : 'ARP cache cleared') + ')'); st.sessions.get(d.id).cli = isL2(d) || d.type === 'router' ? cliFor(st.lab, d) : null; refreshStatus(); renderBottom(); }, text: 'Power cycle' })));
    body.append(tabsBar([['terminal', 'Terminal'], ['storage', 'Storage'], ['ports', 'Ports']], st.tab, (id) => { st.tab = id; renderBottom(); }));
    const inner = h('div', { class: 'dev-body' }); body.append(inner);
    if (st.tab === 'terminal') {
      const s = session(d);
      termOut = h('pre', { class: 'term-out', id: 'term-out', 'aria-live': 'polite', text: s.lines.join('\n') || (s.cli ? 'Type enable, then configure terminal. Try "?" for the commands available.' : 'Type help for the commands available.') });
      const promptEl = h('span', { class: 'term-prompt', id: 'term-prompt', text: s.cli ? s.cli.prompt() : `${d.cfg.hostname}>` });
      const input = h('input', { type: 'text', id: 'term-in', autocomplete: 'off', autocapitalize: 'off', spellcheck: 'false', 'aria-label': `Command line for ${d.name}` });
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') { const v = input.value; input.value = ''; runLine(d, v); termOut.textContent = s.lines.join('\n'); termOut.scrollTop = termOut.scrollHeight; promptEl.textContent = s.cli ? s.cli.prompt() : `${d.cfg.hostname}>`; input.focus(); }
        else if (e.key === 'ArrowUp') { e.preventDefault(); if (s.hi > 0) input.value = s.hist[--s.hi]; }
        else if (e.key === 'ArrowDown') { e.preventDefault(); input.value = s.hi < s.hist.length - 1 ? s.hist[++s.hi] : (s.hi = s.hist.length, ''); }
      });
      inner.append(termOut, h('div', { class: 'term-line' }, promptEl, input));
      setTimeout(() => { termOut.scrollTop = termOut.scrollHeight; }, 0);
    } else if (st.tab === 'storage') {
      storageBox = h('div', { class: 'storage', id: 'storage' }); inner.append(storageBox); renderStorage(d, storageBox);
    } else renderPorts(d, inner);
  }
  const showCmd = (d, cmds) => { const c = createCli(st.lab, d); c.st.mode = 'priv'; return cmds.map((x) => c.exec(x)).join('\n'); };
  function renderStorageIfOpen() { const d = st.sel && st.lab.devices.get(st.sel); if (storageBox && d) renderStorage(d, storageBox); }
  function renderStorage(d, box) {
    box.textContent = '';
    const sec = (title, text, id) => box.append(h('details', { open: true }, h('summary', { text: title }), h('pre', { class: 'store', id, text: text || '(empty)' })));
    if (isL2(d) || d.type === 'router') {
      sec('running-config (RAM, lost on power cycle unless saved)', genRunning(d), 'st-running');
      sec('startup-config (NVRAM, kept across reloads)', d.startup || 'startup-config is not present. Use "write memory" to save.', 'st-startup');
      if (isL2(d)) sec('MAC address table', showCmd(d, ['show mac address-table']), 'st-mac');
      if (d.type === 'router') { sec('Routing table', showCmd(d, ['show ip route']), 'st-route'); sec('ARP table', showCmd(d, ['show ip arp']), 'st-arp'); if (d.cfg.pools.length) sec('DHCP bindings', showCmd(d, ['show ip dhcp binding']), 'st-dhcp'); }
      const ta = h('textarea', { rows: '6', id: 'cfg-import', placeholder: 'Paste a configuration here (the same text "show running-config" prints). Applying it replaces the running configuration.', 'aria-label': 'Configuration to import' });
      box.append(h('div', { class: 'cfg-io' }, ta, h('div', { class: 'toolbar' },
        h('button', { class: 'btn small primary', id: 'cfg-apply', text: 'Apply to running-config', onclick: () => { const errs = importConfig(st.lab, d, ta.value); toast(errs.length ? `Applied with ${errs.length} problem${errs.length === 1 ? '' : 's'}: ${errs[0]}` : 'Configuration applied', errs.length ? 'err' : ''); changed(); renderBottom(); } }),
        h('button', { class: 'btn small', text: 'Download running-config', onclick: () => download(`${d.cfg.hostname}-confg.txt`, genRunning(d), 'text/plain') }),
        h('button', { class: 'btn small', text: 'Fill with running-config', onclick: () => { ta.value = genRunning(d); } }))));
    } else {
      sec('IP configuration', hostExec(st.lab, d, 'ipconfig /all'), 'st-ip');
      sec('ARP cache', hostExec(st.lab, d, 'arp -a'), 'st-arp');
      if (d.type === 'server') sec('DNS records', hostExec(st.lab, d, 'dns list'), 'st-dns');
    }
  }
  function renderPorts(d, inner) {
    const lab = st.lab;
    const rows = d.ifs.map((i) => {
      const p = lab.peer(d.id, i.parent || i.name);
      const status = i.shutdown ? 'admin down' : (i.parent ? (ifaceUp(d, i) ? 'up' : 'down') : (lab.linkUp(d, i.name) ? 'up' : (p ? 'down' : 'no cable')));
      const cfg = isL2(d) ? (i.mode === 'trunk' ? `trunk${i.allowed ? ' ' + [...i.allowed].join(',') : ''}` : `access VLAN ${i.accessVlan}`) : (i.ip ? `${i.ip}/${i.mask}` : '-');
      return h('tr', null, h('td', { text: i.name }), h('td', { text: status, class: status === 'up' ? 'ok' : '' }), h('td', { text: cfg }), h('td', { text: p ? `${p.dev.name} ${SHORT(p.ifname)}` : '-' }), h('td', { text: i.mac }));
    });
    inner.append(h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', null, h('tr', null, ...['Port', 'Status', isL2(d) ? 'Mode' : 'Address', 'Connected to', 'MAC'].map((t) => h('th', { text: t })))), h('tbody', null, rows))));
    if (d.type === 'pc' || d.type === 'server') {
      const f = (id, label, val) => h('label', { class: 'fld' }, label, h('input', { type: 'text', id, value: val || '', autocomplete: 'off' }));
      const ip = f('set-ip', 'IP address', d.ifs[0].ip), mk = f('set-mask', 'Subnet mask', d.ifs[0].mask), gw = f('set-gw', 'Default gateway', d.cfg.gateway), dns = f('set-dns', 'DNS server', d.cfg.dns);
      inner.append(h('div', { class: 'form-grid' }, ip, mk, gw, dns), h('div', { class: 'toolbar' },
        h('button', { class: 'btn small primary', id: 'set-apply', text: 'Apply static address', onclick: () => {
          const v = (n) => n.querySelector('input').value.trim();
          const out = hostExec(st.lab, d, `ip address ${v(ip)} ${v(mk)} ${v(gw)}`.trim());
          if (/Usage/.test(out)) toast('Enter a valid IP address and subnet mask', 'err'); else { if (v(dns)) hostExec(st.lab, d, `dns-server ${v(dns)}`); else d.cfg.dns = ''; changed(); renderBottom(); }
        } }),
        h('button', { class: 'btn small', id: 'set-dhcp', text: 'Get address by DHCP', onclick: () => { const seq = st.lab.evSeq; const out = hostExec(st.lab, d, 'ipconfig /renew'); animate(seq); toast(/\(none\)|No DHCP|not ack|Media/.test(out) ? out.split('\n').pop() : 'DHCP lease received'); changed(); renderBottom(); } })));
    }
  }
  function renderRack(body) {
    const lab = st.lab, devs = [...lab.devices.values()].filter((d) => ['router', 'switch', 'server'].includes(d.type));
    body.append(h('p', { class: 'note', text: 'Rack view: routers, switches and servers as rack-mounted front panels. LEDs show link state: green up, amber shut down, dark not cabled. Click a unit to open it.' }));
    if (!devs.length) { body.append(h('p', { class: 'note', text: t('Add a router, switch or server to see it here.') })); return; }
    const w = 380, total = devs.reduce((a, d) => a + (d.type === 'switch' ? 1 : 2), 0) + 1;
    const el = svg('svg', { viewBox: `0 0 ${w + 40} ${total * 28 + 24}`, class: 'rack-svg', role: 'img', 'aria-label': 'Rack view' });
    el.append(svg('rect', { x: 0, y: 0, width: w + 40, height: total * 28 + 24, rx: 6, fill: '#161b24', stroke: '#394152' }));
    let y = 12;
    for (const d of devs) {
      const r = rackUnit(d.type, lab, d, w, y);
      const wrap = svg('g', { transform: 'translate(20,0)', class: 'rack-click', tabindex: '0', role: 'button', 'aria-label': `Open ${d.name}` });
      wrap.append(r.g);
      const open = () => { st.sel = d.id; st.bottom = 'device'; renderAll(); };
      wrap.addEventListener('click', open); wrap.addEventListener('keydown', (e) => { if (e.key === 'Enter') open(); });
      el.append(wrap); y += r.units * 28;
    }
    body.append(h('div', { class: 'rack-wrap' }, el));
  }
  function renderCables(body) {
    const lab = st.lab, devs = [...lab.devices.values()];
    if (devs.length < 2) { body.append(h('p', { class: 'fine', text: t('Add at least two devices to connect them.') })); }
    else {
      const free = (id) => { const D = lab.devices.get(id); return D ? D.ifs.filter((i) => !i.parent && !lab.cableAt(D.id, i.name)) : []; };
      const sel = (id, label) => h('label', { class: 'fld' }, label, h('select', { id }, ...devs.map((d) => h('option', { value: d.id, text: d.name }))));
      const portSel = (id, label) => h('label', { class: 'fld' }, label, h('select', { id }));
      const sa = sel('cab-a', 'Device A'), pa = portSel('cab-pa', 'Port A'), sb = sel('cab-b', 'Device B'), pb = portSel('cab-pb', 'Port B');
      sb.querySelector('select').selectedIndex = Math.min(1, devs.length - 1);
      const fill = () => { for (const [s, p] of [[sa, pa], [sb, pb]]) { const ps = free(s.querySelector('select').value); const sp = p.querySelector('select'); sp.textContent = ''; ps.forEach((i) => sp.append(h('option', { value: i.name, text: i.name }))); if (!ps.length) sp.append(h('option', { value: '', text: t('(no free port)') })); } };
      sa.querySelector('select').onchange = fill; sb.querySelector('select').onchange = fill; fill();
      body.append(h('div', { class: 'form-grid' }, sa, pa, sb, pb), h('div', { class: 'toolbar' }, h('button', { class: 'btn small primary', id: 'cab-go', text: 'Connect', onclick: () => {
        const a = sa.querySelector('select').value, b = sb.querySelector('select').value, ia = pa.querySelector('select').value, ib = pb.querySelector('select').value;
        const err = ia && ib ? lab.connect(a, ia, b, ib) : 'No free port.';
        if (err) toast(err, 'err'); else changed(); } })));
    }
    const rows = lab.cables.map((c) => { const A = lab.devices.get(c.a.dev), B = lab.devices.get(c.b.dev); return h('tr', null, h('td', { text: `${A.name} ${c.a.if}` }), h('td', { text: `${B.name} ${c.b.if}` }), h('td', null, h('button', { class: 'btn small', text: 'Remove', onclick: () => { lab.disconnect(c.id); changed(); } }))); });
    body.append(h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl' }, h('thead', null, h('tr', null, h('th', { text: 'End A' }), h('th', { text: 'End B' }), h('th'))), h('tbody', null, rows.length ? rows : [h('tr', null, h('td', { colspan: '3', text: t('No cables yet') }))]))));
  }
  function framesTable() {
    const lab = st.lab, evs = lab.events.slice(-200);
    const nm = (x) => `${lab.devices.get(x.dev) ? lab.devices.get(x.dev).name : '?'} ${SHORT(x.if)}`;
    return h('div', { class: 'tbl-wrap' }, h('table', { class: 'tbl frames' }, h('thead', null, h('tr', null, ...['#', 'From', 'To', 'Protocol', 'Info'].map((t) => h('th', { text: t })))),
      h('tbody', null, evs.map((e, i) => { const inf = evInfo(e); return h('tr', { class: 'click', onclick: () => app.openFrames(lab.events, lab.events.indexOf(e)) }, h('td', { text: lab.events.length - evs.length + i + 1 }), h('td', { text: nm(e.from) }), h('td', { text: nm(e.to) }), h('td', { text: inf.proto }), h('td', { class: 'info', text: inf.text })); }))));
  }
  function renderFramesPanel(body) {
    const lab = st.lab;
    body.append(h('div', { class: 'toolbar' },
      h('span', { class: 'meta', id: 'frame-count', text: `${lab.events.length} frame${lab.events.length === 1 ? '' : 's'} on the wires since the log was cleared${lab.storm ? ' (a switching loop was cut off)' : ''}` }), h('span', { class: 'sp' }),
      h('button', { class: 'btn small primary', id: 'open-frames', disabled: !lab.events.length, text: 'Open all in Analyze', onclick: () => app.openFrames(lab.events, 0) }),
      h('button', { class: 'btn small', text: 'Clear log', onclick: () => { lab.clearEvents(); renderBottom(); } })),
      h('p', { class: 'fine', text: 'Each row is one Ethernet frame crossing one cable. Click a row to open it in the packet viewer with the full layer-by-layer dissection and hex view.' }), framesTable());
  }
  function renderFrames() { if (st.bottom === 'frames') renderBottom(); }
  function renderGuide(body) {
    const p = st.preset;
    if (!p) { body.append(h('p', { class: 'fine', text: t('Pick an example lab from the toolbar for a guided exercise with goals and hints.') })); return; }
    body.append(h('h3', { text: p.title }), h('p', { text: p.intro }));
    if (p.hints.length) body.append(h('details', null, h('summary', { text: 'Hints' }), h('ol', null, p.hints.map((t) => h('li', { text: t })))));
  }
  function renderGoals() {
    goalsEl.textContent = '';
    const p = st.preset;
    if (!p || !p.goals.length) { goalsEl.hidden = true; return; }
    goalsEl.hidden = false;
    const gs = goalStatus(st.lab, p), done = gs.filter((g) => g.done).length;
    goalsEl.append(h('div', { class: 'goals-head' }, h('strong', { text: p.title }), h('span', { class: 'meta', id: 'goal-count', text: ` ${done} of ${gs.length} goals met${done === gs.length ? '. Lab complete!' : ''}` })),
      h('ul', null, gs.map((g) => h('li', { class: g.done ? 'done' : '', text: (g.done ? '✔ ' : '○ ') + g.text }))));
  }
  function renderAll() { renderCanvas(); renderGoals(); renderBottom(); }

  // start state
  const saved = load();
  if (saved) setLab(saved.lab, saved.preset); else { const b = buildPreset('switch'); setLab(b.lab, b.preset); }
  svgEl.addEventListener('pointerdown', (e) => { if (e.target === svgEl && st.sel) { st.sel = null; renderAll(); } });
  return { el, state: st, setLab, refresh: renderAll, runLine, get lab() { return st.lab; } };
}
