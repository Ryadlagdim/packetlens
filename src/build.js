import { h, download, toast } from './dom.js';
import { banner } from './art.js';
import { makeViewer } from './viewer.js';
import * as C from './craft.js';
import { analyzeCapture } from './flows.js';
import { writePcap } from './pcap.js';
import { hexStr, parseHexText } from './util.js';
import { t } from './i18n.js';

const PRESETS = {
  'tcp-syn': { label: 'TCP SYN (open a connection)', l3: 'ipv4', l4: 'tcp', flags: ['syn'], dport: 443, payloadKind: 'none' },
  'http-get': { label: 'HTTP GET request', l3: 'ipv4', l4: 'tcp', flags: ['psh', 'ack'], dport: 80, payloadKind: 'http' },
  'dns-a': { label: 'DNS query (A record)', l3: 'ipv4', l4: 'udp', dport: 53, payloadKind: 'dns' },
  'ping': { label: 'ICMP echo request (ping)', l3: 'ipv4', l4: 'icmp', payloadKind: 'text', text: 'abcdefghijklmnop' },
  'ping6': { label: 'ICMPv6 echo request', l3: 'ipv6', l4: 'icmpv6', payloadKind: 'text', text: 'abcdefghijklmnop' },
  'arp': { label: 'ARP request (who has...?)', l3: 'arp' },
  'tls-hello': { label: 'TLS Client Hello', l3: 'ipv4', l4: 'tcp', flags: ['psh', 'ack'], dport: 443, payloadKind: 'tls' },
  'udp': { label: 'Plain UDP datagram', l3: 'ipv4', l4: 'udp', dport: 5000, payloadKind: 'text', text: 'hello udp' },
};
const FLAGS = ['cwr', 'ece', 'urg', 'ack', 'psh', 'rst', 'syn', 'fin'];

export function createBuild(app) {
  const viewer = makeViewer();
  const f = {};
  const err = h('div', { class: 'filter-msg err', role: 'alert' });
  const field = (id, label, value, opts = {}) => {
    const input = h('input', { id: 'b-' + id, type: opts.type || 'text', value, 'aria-label': label, oninput: update, ...(opts.attrs || {}) });
    f[id] = input;
    return h('label', { class: 'fld' + (opts.cls ? ' ' + opts.cls : '') }, h('span', { text: label }), input);
  };
  const select = (id, label, options, value) => {
    const s = h('select', { id: 'b-' + id, 'aria-label': label, onchange: (e) => { if (id === 'preset') applyPreset(e.target.value); update(); } }, ...options.map(([v, t]) => h('option', { value: v, text: t })));
    s.value = value;
    f[id] = s;
    return h('label', { class: 'fld' }, h('span', { text: label }), s);
  };
  const check = (id, label, checked = false) => {
    const c = h('input', { id: 'b-' + id, type: 'checkbox', checked, onchange: update });
    f[id] = c;
    return h('label', { class: 'chk' }, c, h('span', { text: label }));
  };
  const l3 = select('l3', 'Network layer', [['ipv4', 'IPv4'], ['ipv6', 'IPv6'], ['arp', 'ARP (no IP)']], 'ipv4');
  const l4 = select('l4', 'Transport / control', [['tcp', 'TCP'], ['udp', 'UDP'], ['icmp', 'ICMP (IPv4)'], ['icmpv6', 'ICMPv6 (IPv6)'], ['none', 'None']], 'tcp');
  const flagBoxes = h('div', { class: 'flags' }, ...FLAGS.map((k) => check('f-' + k, k.toUpperCase(), k === 'syn')));
  const sections = {
    eth: h('fieldset', null, h('legend', { text: 'Ethernet' }), field('esrc', 'Source MAC', '08:00:27:a1:b2:c3'), field('edst', 'Destination MAC', '52:54:00:12:35:02'), field('vlan', 'VLAN ID (optional)', '', { type: 'number', attrs: { min: 0, max: 4094 } })),
    ip: h('fieldset', null, h('legend', { text: 'IP' }), field('isrc', 'Source IP', '192.168.1.10'), field('idst', 'Destination IP', '93.184.216.34'), field('ttl', 'TTL / hop limit', '64', { type: 'number', attrs: { min: 0, max: 255 } }), check('df', "Don't fragment", true)),
    tcp: h('fieldset', null, h('legend', { text: 'TCP' }), field('sport', 'Source port', '51514', { type: 'number', attrs: { min: 0, max: 65535 } }), field('dport', 'Destination port', '443', { type: 'number', attrs: { min: 0, max: 65535 } }), field('seq', 'Sequence number', '1000', { type: 'number' }), field('ack', 'Acknowledgment number', '0', { type: 'number' }), field('win', 'Window', '64240', { type: 'number', attrs: { min: 0, max: 65535 } }), flagBoxes, field('mss', 'MSS option (0 = none)', '1460', { type: 'number' })),
    icmp: h('fieldset', null, h('legend', { text: 'ICMP' }), field('itype', 'Type', '8', { type: 'number', attrs: { min: 0, max: 255 } }), field('icode', 'Code', '0', { type: 'number' }), field('iid', 'Identifier', '1', { type: 'number' }), field('iseq', 'Sequence', '1', { type: 'number' })),
    arp: h('fieldset', null, h('legend', { text: 'ARP' }), select('aop', 'Operation', [['1', 'Request'], ['2', 'Reply']], '1'), field('asha', 'Sender MAC', '08:00:27:a1:b2:c3'), field('aspa', 'Sender IP', '192.168.1.10'), field('atha', 'Target MAC', '00:00:00:00:00:00'), field('atpa', 'Target IP', '192.168.1.1')),
    payload: h('fieldset', null, h('legend', { text: 'Payload' }), select('pk', 'Content', [['none', 'Empty'], ['text', 'Text'], ['http', 'HTTP GET request'], ['dns', 'DNS query'], ['tls', 'TLS Client Hello'], ['hex', 'Raw hex']], 'none'),
      h('label', { class: 'fld wide' }, h('span', { text: 'Text, host name, domain or hex' }), (f.ptext = h('input', { id: 'b-ptext', type: 'text', value: 'example.com', oninput: update, 'aria-label': 'Payload value' })))),
    bad: h('fieldset', null, h('legend', { text: 'Break something on purpose' }), check('badip', 'Wrong IPv4 header checksum'), check('badl4', 'Wrong TCP/UDP/ICMP checksum')),
  };
  const preset = select('preset', 'Start from', Object.entries(PRESETS).map(([k, v]) => [k, v.label]), 'tcp-syn');
  const outInfo = h('div', { class: 'build-info' });
  const hexOut = h('textarea', { class: 'hexta', rows: '3', readonly: true, 'aria-label': t('Packet as hex') });
  const importBtn = h('button', { class: 'btn', text: 'Load hex into form...', onclick: () => toast('Use Analyze > Paste hex to dissect any bytes') });
  let bytes = null;

  function applyPreset(k) {
    const p = PRESETS[k];
    f.l3.value = p.l3;
    f.l4.value = p.l4 || 'none';
    if (p.l3 === 'ipv6') { f.isrc.value = '2001:db8::10'; f.idst.value = '2606:2800:220:1:248:1893:25c8:1946'; f.itype.value = '128'; }
    else { f.isrc.value = '192.168.1.10'; f.idst.value = p.l4 === 'udp' && p.dport === 53 ? '192.168.1.1' : '93.184.216.34'; }
    if (p.l4 === 'icmp') f.itype.value = '8';
    for (const k2 of FLAGS) f['f-' + k2].checked = (p.flags || []).includes(k2);
    f.dport.value = p.dport || 80;
    f.ack.value = (p.flags || []).includes('ack') ? '1' : '0';
    f.pk.value = p.payloadKind || 'none';
    f.ptext.value = p.payloadKind === 'http' ? 'www.example.com' : p.payloadKind === 'dns' ? 'www.example.com' : p.payloadKind === 'tls' ? 'www.example.com' : p.text || '';
    f.badip.checked = false; f.badl4.checked = false;
  }
  function currentSpec() {
    const v6 = f.l3.value === 'ipv6';
    const num = (id) => Number(f[id].value || 0);
    const eth = { src: f.esrc.value, dst: f.edst.value, vlan: f.vlan.value === '' ? undefined : num('vlan') };
    if (f.l3.value === 'arp') return { eth, l3: 'arp', arp: { op: Number(f.aop.value), sha: f.asha.value, spa: f.aspa.value, tha: f.atha.value, tpa: f.atpa.value } };
    let l4v = f.l4.value;
    if (v6 && l4v === 'icmp') l4v = 'icmpv6';
    if (!v6 && l4v === 'icmpv6') l4v = 'icmp';
    let payload;
    const val = f.ptext.value;
    switch (f.pk.value) {
      case 'text': payload = val; break;
      case 'http': payload = C.httpRequest({ host: val || 'example.com' }); break;
      case 'dns': payload = C.dns({ id: 0x4242, questions: [{ name: val || 'example.com', type: 'A' }] }); break;
      case 'tls': payload = C.tlsClientHello({ sni: val || 'example.com' }); break;
      case 'hex': payload = parseHexText(val); break;
      default: payload = undefined;
    }
    const flags = {};
    FLAGS.forEach((k) => { flags[k] = f['f-' + k].checked; });
    return {
      eth, l3: v6 ? 'ipv6' : 'ipv4', l4: l4v === 'none' ? null : l4v,
      ip: { src: f.isrc.value, dst: f.idst.value, ttl: num('ttl'), df: f.df.checked, id: 0x1234, proto: 253 },
      tcp: { sport: num('sport'), dport: num('dport'), seq: num('seq'), ack: num('ack'), win: num('win'), flags, mss: num('mss') || undefined },
      udp: { sport: num('sport'), dport: num('dport') },
      icmp: { type: num('itype'), code: num('icode'), id: num('iid'), seq: num('iseq') },
      payload, badChecksum: { ip: f.badip.checked, l4: f.badl4.checked },
    };
  }
  function update() {
    const l3v = f.l3.value, l4v = f.l4.value;
    sections.ip.hidden = l3v === 'arp';
    sections.arp.hidden = l3v !== 'arp';
    sections.tcp.hidden = !(l3v !== 'arp' && l4v === 'tcp');
    sections.icmp.hidden = !(l3v !== 'arp' && (l4v === 'icmp' || l4v === 'icmpv6'));
    sections.payload.hidden = l3v === 'arp';
    // UDP reuses the TCP port fields
    if (l3v !== 'arp' && l4v === 'udp') { sections.tcp.hidden = false; flagBoxes.hidden = true; } else flagBoxes.hidden = false;
    sections.tcp.querySelector('legend').textContent = l4v === 'udp' ? 'UDP' : 'TCP';
    for (const id of ['seq', 'ack', 'win', 'mss']) f[id].closest('label').hidden = l4v === 'udp';
    sections.bad.hidden = l3v === 'arp' && true;
    try {
      bytes = C.buildPacket(currentSpec());
      err.textContent = '';
      const a = analyzeCapture({ packets: [{ ts: 0, data: bytes, origlen: bytes.length }], linktype: 1 });
      viewer.show(a.packets[0]);
      outInfo.textContent = `${bytes.length} bytes. ${a.packets[0].info}`;
      hexOut.value = hexStr(bytes).replace(/(..)/g, '$1 ').trim();
    } catch (e) {
      bytes = null;
      err.textContent = e.message;
    }
  }
  const form = h('div', { class: 'bform' }, preset, l3, l4, sections.eth, sections.ip, sections.arp, sections.tcp, sections.icmp, sections.payload, sections.bad);
  const el = h('section', { id: 'view-build', class: 'view', hidden: true },
    banner('build', 'Build your own packet', 'Stack the layers. See the bytes change.'),
    h('p', { class: 'lead', text: 'Build a packet from scratch. The right side dissects your bytes with the same engine used for captures, so you can see exactly what each setting changes. Checksums are calculated for you unless you break them on purpose.' }),
    h('div', { class: 'build-grid' }, form, h('div', { class: 'build-out' }, err, outInfo,
      h('div', { class: 'toolbar' },
        h('button', { class: 'btn primary', text: 'Add to capture and open', onclick: () => { if (bytes) { app.addBuilt(bytes); } } }),
        h('button', { class: 'btn', text: 'Download .pcap', onclick: () => { if (bytes) download('packetlens-packet.pcap', writePcap([{ ts: 1700000000, data: bytes }], 1)); } })),
      viewer.el, h('label', { class: 'fld wide' }, h('span', { text: 'Raw bytes (hex)' }), hexOut))));
  void importBtn;
  applyPreset('tcp-syn');
  update();
  return { el, update };
}
