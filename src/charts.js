// Charts and diagrams for the Learn area. All numbers are fixed protocol facts or derived from the library.
import { h } from './dom.js';
import { PROTOCOLS, BY_ID, CATS } from './proto/index.js';
import { t } from './i18n.js';

function bars(rows, { unit = '', max, note } = {}) {
  const m = max || Math.max(...rows.map((r) => r.v));
  const box = h('div', { class: 'bchart', role: 'list' });
  rows.forEach((r, i) => box.append(h('div', { class: 'brow', role: 'listitem', title: r.tip || '' },
    h('div', { class: 'bl', text: r.label }),
    h('div', { class: 'bt' }, h('div', { class: 'bf' + (r.cls ? ' ' + r.cls : ''), style: `--w:${(r.v / m) * 100}%;--d:${i * 70}ms` })),
    h('div', { class: 'bv', text: r.v + unit }))));
  return h('div', null, box, note ? h('p', { class: 'fine', text: note }) : null);
}
function card(title, intro, body) { return h('section', { class: 'chart' }, h('h3', { text: title }), h('p', { class: 'fine', text: intro }), body); }

export const RTT_ROWS = [
  { label: 'Plain HTTP over TCP', v: 2, tip: 'TCP handshake (1) + request and response (1)' },
  { label: 'HTTPS, TLS 1.3 over TCP', v: 3, tip: 'TCP handshake (1) + TLS 1.3 (1) + request and response (1)' },
  { label: 'HTTPS, TLS 1.2 over TCP', v: 4, tip: 'TCP handshake (1) + TLS 1.2 (2) + request and response (1)' },
  { label: 'HTTP/3, new connection', v: 2, tip: 'QUIC and TLS 1.3 together (1) + request and response (1)' },
  { label: 'HTTP/3, returning visitor (0-RTT)', v: 1, tip: 'Request is sent in the first packet' },
];
export const OVERHEAD = [
  ['TCP over IPv4', [['Ethernet', 14], ['IPv4', 20], ['TCP', 20]]],
  ['UDP over IPv4', [['Ethernet', 14], ['IPv4', 20], ['UDP', 8]]],
  ['TCP over IPv6', [['Ethernet', 14], ['IPv6', 40], ['TCP', 20]]],
  ['UDP over IPv6', [['Ethernet', 14], ['IPv6', 40], ['UDP', 8]]],
  ['TCP over IPv4 with VLAN tag', [['Ethernet', 14], ['VLAN', 4], ['IPv4', 20], ['TCP', 20]]],
  ['VXLAN tunnel (outer headers)', [['Ethernet', 14], ['IPv4', 20], ['UDP', 8], ['VXLAN', 8]]],
];
export const HEADER_MIN = [['Ethernet', 14], ['802.1Q tag', 4], ['ARP', 28], ['IPv4', 20], ['IPv6', 40], ['TCP', 20], ['UDP', 8], ['ICMP', 8], ['SCTP', 12], ['GRE', 4], ['VXLAN', 8], ['MPLS label', 4], ['NTP', 48], ['DNS', 12]];

export function decades() {
  const d = {};
  PROTOCOLS.forEach((p) => { const k = Math.floor(p.year / 10) * 10; (d[k] = d[k] || []).push(p); });
  return Object.keys(d).sort().map((k) => [Number(k), d[k]]);
}

export function createCharts(app) {
  const stack = h('div', { class: 'stackmap' });
  const layers = [
    ['Application', 'What programs say', ['http1', 'http2', 'http3', 'dns', 'smtp', 'imap', 'ftp', 'ssh', 'mqtt', 'sip', 'ntp', 'snmp', 'smb', 'rdp', 'websocket', 'ldap']],
    ['Security', 'Wraps the layer above', ['tls', 'ipsec', 'wireguard', 'dot1x']],
    ['Transport', 'Program to program', ['tcp', 'udp', 'quic', 'sctp']],
    ['Internet', 'Across networks', ['ipv4', 'ipv6', 'icmp', 'ndp', 'igmp', 'gre', 'vxlan', 'mpls', 'ospf', 'bgp']],
    ['Link', 'On one local network', ['ethernet', 'vlan', 'arp', 'stp', 'lacp', 'lldp', 'ppp', 'pppoe', 'wifi', 'bluetooth']],
  ];
  layers.forEach(([name, sub, ids], i) => stack.append(h('div', { class: 'layer l' + i }, h('div', { class: 'lname' }, h('b', { text: name }), h('span', { text: sub })),
    h('div', { class: 'chips' }, ...ids.filter((id) => BY_ID[id]).map((id) => h('button', { class: 'chipbtn', onclick: () => app.openProtocol(id), text: BY_ID[id].name }))))));
  stack.append(h('p', { class: 'fine', text: 'Click any protocol to open its page. Some protocols do not fit one layer exactly: routing protocols are shown where they run, and TLS sits between the application and TCP.' }));

  const ports = h('div', null,
    h('div', { class: 'portbar', role: 'img', 'aria-label': t('Port ranges: well-known 0 to 1023, registered 1024 to 49151, dynamic 49152 to 65535') },
      h('div', { class: 'pr a', style: 'flex:1024' }), h('div', { class: 'pr b', style: 'flex:48128' }), h('div', { class: 'pr c', style: 'flex:16384' })),
    h('div', { class: 'portkey' }, h('span', null, h('i', { class: 'a' }), ' ' + t('0 to 1023: well-known (servers like web, mail, DNS)')), h('span', null, h('i', { class: 'b' }), ' ' + t('1024 to 49151: registered (apps register theirs)')), h('span', null, h('i', { class: 'c' }), ' ' + t('49152 to 65535: dynamic (your device picks one for each connection)'))),
    h('div', { class: 'chips ports' }, ...[[22, 'SSH'], [25, 'SMTP'], [53, 'DNS'], [67, 'DHCP'], [80, 'HTTP'], [110, 'POP3'], [123, 'NTP'], [143, 'IMAP'], [161, 'SNMP'], [179, 'BGP'], [389, 'LDAP'], [443, 'HTTPS'], [445, 'SMB'], [587, 'Mail submission'], [853, 'DNS over TLS'], [1883, 'MQTT'], [3389, 'RDP'], [5060, 'SIP'], [5353, 'mDNS'], [5683, 'CoAP']].map(([n, t]) => h('span', { class: 'chip' }, h('b', { text: n + ' ' }), t))));

  const dec = decades();
  const timeline = bars(dec.map(([d, ps]) => ({ label: d + 's', v: ps.length, tip: ps.map((p) => p.name).join(', ') })), { note: 'Counted by the year each protocol was first published or standardized. Hover a bar to see which ones.' });
  const decList = h('div', { class: 'declist' }, ...dec.map(([d, ps]) => h('div', null, h('b', { text: d + 's: ' }), ps.map((p) => p.name).join(', '))));
  const catCount = bars(CATS.map(([id, label]) => ({ label, v: PROTOCOLS.filter((p) => p.cat === id).length })), { note: 'How the library is organised.' });

  const overhead = h('div', { class: 'ovh' }, ...OVERHEAD.map(([name, parts]) => {
    const total = parts.reduce((a, b) => a + b[1], 0);
    return h('div', { class: 'orow' }, h('div', { class: 'ol', text: name }),
      h('div', { class: 'ostack', 'aria-label': parts.map((p) => p[0] + ' ' + p[1]).join(', ') }, ...parts.map(([n, v], i) => h('div', { class: 'os s' + i, style: `flex:${v}`, title: `${n}: ${v} bytes` }, h('span', { text: `${n} ${v}` })))),
      h('div', { class: 'ot', text: total + ' bytes' }));
  }));

  const el = h('section', { class: 'sub charts', id: 'view-charts' },
    h('div', { class: 'libhero' }, h('h2', { text: t('Charts and diagrams') }), h('p', { text: t('Pictures that answer common questions: how the layers fit together, how much a header costs, why newer protocols connect faster.') })),
    card('Where protocols live', 'Networks are built in layers. Each layer uses the one below it.', stack),
    card('How many round trips until the page starts arriving?', 'A round trip (RTT) is the time for a message to go to the server and back. This counts round trips after the name is already resolved. Fewer is faster, especially on mobile and far away servers.', bars(RTT_ROWS, { unit: ' RTT', max: 4, note: 'Simple model: it ignores server time, packet loss and TCP Fast Open. TLS session resumption can save a round trip on TLS 1.2 as well.' })),
    card('Header bytes per layer (smallest size)', 'Every layer adds a header. Smaller is cheaper, but bigger headers carry more features.', bars(HEADER_MIN.map(([label, v]) => ({ label, v })), { unit: ' B', note: 'IPv4 and TCP headers can grow up to 60 bytes with options. NTP and DNS are shown at their fixed message size.' })),
    card('Overhead of a whole packet', 'Adding the headers of each layer shows what is spent before any of your data is sent.', overhead),
    card('Port numbers', 'A port tells the computer which program gets the data. Servers listen on well-known ports.', ports),
    card('When were these protocols created?', 'Numbers of protocols in this library by decade of first publication.', h('div', null, timeline, decList)),
    card('What is in the library', 'Protocols per topic.', catCount));
  return { el };
}
