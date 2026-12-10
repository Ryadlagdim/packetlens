import { h } from './dom.js';
import { mini, TAB_ICON } from './art.js';
import { createGlobalSearch } from './gsearch.js';
import { createAnalyze } from './analyze.js';
import { createBuild } from './build.js';
import { createLearnHub } from './learnhub.js';
import { createQuiz } from './quizview.js';
import { createSim } from './simview.js';
import { getSamples } from './samples.js';
import { analyzeCapture } from './flows.js';
import { modal } from './dom.js';
import { init as initLang, lang, setLang, t } from './i18n.js';

const TABS = [['analyze', 'Analyze', 'Open a capture file and look inside every packet'], ['sim', 'Simulator', 'Build a small virtual network and type router and switch commands'], ['build', 'Build', 'Create your own packet field by field'], ['learn', 'Learn', 'Read about network protocols, with charts and animations'], ['quiz', 'Quiz', 'Test what you know']];

function boot() {
  initLang();
  const app = {};
  const root = document.getElementById('app');
  const analyze = createAnalyze(app);
  const build = createBuild(app);
  const learn = createLearnHub(app);
  app.openProtocol = (id) => { show('learn'); learn.openProtocol(id); };
  app.openLesson = (id) => { show('learn'); learn.openLesson(id); };
  app.openLibrary = (cat, q) => { show('learn'); learn.openLibrary(cat, q); };
  app.openChart = (title) => { show('learn'); learn.openChart(title); };
  app.openTool = (id) => { if (id === 'help') help(); else if (id === 'welcome') welcome(); else show(id); };
  const quiz = createQuiz(app);
  const sim = createSim(app);
  const views = { analyze: analyze.el, sim: sim.el, build: build.el, learn: learn.el, quiz: quiz.el };
  const HOWTO = {
    analyze: ['New here? How to use Analyze', ['A "packet" is one small message on a network. A capture file is a recording of many packets.', 'Click a sample below, or open your own .pcap file. Nothing is uploaded.', 'Click a packet in the list. The middle shows its layers, like the envelope and the letter inside.', 'Click any field to see the exact bytes behind it in the bottom panel.']],
    sim: ['New here? How to use the Simulator', ['This is a small pretend network with PCs, switches and routers. Nothing real is touched.', 'Click a device, then type commands in its terminal, like "ping 10.0.0.2" to test a connection.', 'The goals list shows what to try first. Watch the packets move on the diagram.', 'Mistakes are safe. Use reset to start again.']],
    build: ['New here? How to use Build', ['A packet is made of layers stacked like boxes: Ethernet, then IP, then TCP or UDP, then data.', 'Pick the layers you want and change the fields. The bytes update at once.', 'Colours match each layer to its bytes. Send the packet to Analyze to see it decoded.']],
    quiz: ['New here? How the Quiz works', ['Short questions on the ideas from the Learn area.', 'Pick an answer to see right away if it was correct, with a plain explanation.', 'Wrong answers are fine. Read the explanation and try again.']],
  };
  const howto = (id) => { const [t, items] = HOWTO[id]; let o = true; try { o = localStorage.getItem('pl_howto_' + id) !== '0'; } catch (e) { /* private */ } const d = h('details', { class: 'howto', open: o ? '' : null }, h('summary', { text: t }), h('ul', null, ...items.map((x) => h('li', { text: x })))); d.addEventListener('toggle', () => { try { localStorage.setItem('pl_howto_' + id, d.open ? '1' : '0'); } catch (e) { /* ignore */ } }); return d; };
  for (const id of Object.keys(HOWTO)) views[id].prepend(howto(id));
  const tabBtns = {};
  const nav = h('nav', { class: 'tabs', role: 'tablist', 'aria-label': 'Sections' }, ...TABS.map(([id, label, tip]) => (tabBtns[id] = h('button', { role: 'tab', id: 'tab-' + id, class: 'tab', title: tip, onclick: () => show(id) }, mini(TAB_ICON[id][0], TAB_ICON[id][1], 18), h('span', { text: label })))));
  function show(id) {
    for (const [k, v] of Object.entries(views)) { v.hidden = k !== id; tabBtns[k].classList.toggle('on', k === id); tabBtns[k].setAttribute('aria-selected', String(k === id)); }
    if (id !== 'learn') learn.stop();
    if (id === 'build') build.update();
    if (!(id === 'learn' && location.hash.startsWith('#learn')) && location.hash !== '#' + id) history.replaceState(null, '', '#' + id);
  }
  app.openSample = (id, index = 0) => {
    const s = getSamples().find((x) => x.id === id);
    if (!s) return;
    const a = analyzeCapture({ packets: s.packets, linktype: 1, format: 'built-in sample' });
    a.packets.forEach((d) => { d.sampleId = s.id; d.sampleTitle = s.title; });
    analyze.load(a, s.title);
    show('analyze');
    analyze.select(index);
  };
  app.openFrames = (events, index = 0) => {
    const a = analyzeCapture({ packets: events.map((e, i) => ({ ts: 1700000000 + i * 0.0005, data: e.bytes })), linktype: 1, format: 'simulator' });
    analyze.load(a, 'Simulator capture');
    show('analyze');
    analyze.select(Math.max(0, Math.min(index, a.packets.length - 1)));
  };
  app.addBuilt = (bytes) => { analyze.appendPacket(bytes); show('analyze'); };
  const help = () => modal('What this tool can and cannot do', h('div', { class: 'help' },
    h('p', null, h('button', { class: 'btn small', id: 'tour-btn', onclick: () => { document.querySelector('.modal-back') && document.querySelector('.modal-back').remove(); welcome(); }, text: 'Show the welcome guide' })),
    h('p', { text: 'PacketLens reads capture files (pcap and pcapng), breaks every packet into its protocol layers, and links each field to the exact bytes behind it. It also has a packet builder, animated lessons and a quiz.' }),
    h('h3', { text: 'Honest limits' }),
    h('ul', null,
      h('li', { text: 'No live capture. A web page cannot sniff your network. Record with Wireshark or tcpdump, then open the file here.' }),
      h('li', { text: 'Everything runs locally in your browser. Files are never uploaded.' }),
      h('li', { text: 'Decoded: Ethernet, 802.1Q VLAN, ARP, IPv4, IPv6 (with extension headers), ICMP, ICMPv6, TCP, UDP, DNS, DHCP, HTTP/1.x and the TLS record and handshake layer.' }),
      h('li', { text: 'Not decoded: IP fragment reassembly, TCP stream reassembly across segments (Follow stream joins segments in capture order only), HTTP/2, QUIC, HTTP bodies that are compressed, or any TLS decryption. Certificates are listed by size, not parsed.' }),
      h('li', { text: 'Checksums marked Bad in captures taken on the sending machine are often just checksum offload, not real errors.' }),
      h('li', { text: 'The built-in samples are generated by this app, not recorded from a real network.' }),
      h('li', { text: 'The Simulator is a behaviour simulation of a small subset of networking (Ethernet switching, VLANs, IPv4 routing, ARP, ICMP, DHCP, DNS) with an IOS-like command line. It is not real device firmware. Test your configs on real hardware before relying on them.' })),
    h('h3', { text: 'Display filter cheat sheet' }),
    h('p', { text: 'Fields look like tcp.port, ip.src, dns.qry.name. Operators: == != > < >= <= contains matches. Combine with && || ! and parentheses. ip.addr == 10.0.0.0/8 matches a network, and tcp.port in {80 443} matches a set. != means no value of that field equals the right side, and the field must be present.' })), { wide: true });
  const welcome = () => {
    const go = (fn) => () => { m.close(); fn(); };
    const m = modal('Welcome to PacketLens', h('div', { class: 'welcome' },
      h('p', { text: 'PacketLens helps you see and understand what travels over a network. Everything runs in your browser. Where would you like to start?' }),
      h('div', { class: 'wopts' },
        h('button', { class: 'wopt', 'data-w': 'sample', onclick: go(() => app.openSample('http')), text: '' }, h('b', { text: 'Look inside a packet' }), h('span', { text: 'Open a sample web visit and click through its layers.' })),
        h('button', { class: 'wopt', 'data-w': 'learn', onclick: go(() => show('learn')), text: '' }, h('b', { text: 'Learn a protocol' }), h('span', { text: 'Plain explanations with pictures and animations.' })),
        h('button', { class: 'wopt', 'data-w': 'sim', onclick: go(() => show('sim')), text: '' }, h('b', { text: 'Build a network' }), h('span', { text: 'Place routers, switches and PCs, then type commands.' })),
        h('button', { class: 'wopt', 'data-w': 'quiz', onclick: go(() => show('quiz')), text: '' }, h('b', { text: 'Test yourself' }), h('span', { text: 'A short quiz on what you have learned.' }))),
      h('p', { class: 'fine', text: 'You can open this again from "Help & limits".' })));
    try { localStorage.setItem('pl_welcomed', '1'); } catch (e) { /* private mode */ }
  };
  function langSwitch() {
    return h('div', { class: 'langsw', role: 'group', 'aria-label': 'Language' },
      ...['fr', 'en'].map((l) => h('button', {
        class: 'langbtn' + (lang() === l ? ' on' : ''), 'data-lang': l, type: 'button',
        'aria-pressed': String(lang() === l), title: l === 'fr' ? 'Passer en français' : 'Switch to English',
        onclick: () => { if (lang() !== l) setLang(l); }, text: l.toUpperCase(),
      })));
  }
  app.welcome = welcome;
  root.append(h('header', { class: 'top' }, h('div', { class: 'brand' }, h('span', { class: 'logo', text: '◈' }), h('div', null, h('h1', { text: 'PacketLens' }), h('div', { class: 'tag', text: 'See inside network packets, and learn how they work' }))), nav, langSwitch(), h('button', { class: 'btn ghost', id: 'help-btn', title: 'Start guide, what this tool can and cannot do', onclick: help, text: 'Help & limits' }), createGlobalSearch(app).el),
    h('main', null, analyze.el, sim.el, build.el, learn.el, quiz.el),
    h('footer', null, 'Runs entirely in your browser. No data leaves your device.'));
  const hadHash = !!location.hash.slice(1);
  const [start, sub] = location.hash.slice(1).split('/');
  show(views[start] ? start : 'analyze');
  if (start === 'learn' && sub) learn.openProtocol(sub);
  window.__packetlens = app;
  let seen = false;
  try { seen = !!localStorage.getItem('pl_welcomed'); } catch (e) { seen = true; }
  if (!seen && !hadHash) welcome();
}
if (typeof document !== 'undefined') boot();
