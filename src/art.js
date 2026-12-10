// Original SVG artwork: colorful icons, banners and the "in one picture" explainer. No external images.
import { h } from './dom.js';

const G = {
  globe: '<circle cx="12" cy="12" r="8.5"/><ellipse cx="12" cy="12" rx="3.8" ry="8.5"/><path d="M3.5 12h17M5 7.5h14M5 16.5h14"/>',
  lock: '<rect x="5" y="11" width="14" height="9.5" rx="2.2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/><circle cx="12" cy="15.6" r="1.2" fill="#fff"/>',
  mail: '<rect x="3" y="5.5" width="18" height="13" rx="2.2"/><path d="m3.5 7 8.5 6.5L20.5 7"/>',
  router: '<rect x="3" y="13" width="18" height="6.5" rx="2"/><path d="M7 13V8M17 13V8M12 13V5"/><circle cx="7.5" cy="16.2" r="1" fill="#fff"/><circle cx="11" cy="16.2" r="1" fill="#fff"/>',
  server: '<rect x="4" y="4" width="16" height="6.5" rx="1.8"/><rect x="4" y="13.5" width="16" height="6.5" rx="1.8"/><circle cx="7.5" cy="7.2" r="1" fill="#fff"/><circle cx="7.5" cy="16.7" r="1" fill="#fff"/><path d="M11 7.2h6M11 16.7h6"/>',
  laptop: '<rect x="5" y="5" width="14" height="10" rx="1.6"/><path d="M2.5 19h19l-2-4h-15z"/>',
  phone: '<rect x="7" y="3" width="10" height="18" rx="2.4"/><path d="M10.5 18h3"/>',
  cloud: '<path d="M7 18.5a4 4 0 0 1-.6-7.95A5.5 5.5 0 0 1 17 9.4a4.6 4.6 0 0 1 .5 9.1z"/>',
  key: '<circle cx="8" cy="12" r="3.6"/><path d="M11.6 12H21M17.5 12v3M20.5 12v2.5"/>',
  shield: '<path d="M12 3 4.5 6v5.5c0 4.5 3.1 8 7.5 9.5 4.4-1.5 7.5-5 7.5-9.5V6z"/><path d="m8.8 12 2.4 2.4 4.2-4.6"/>',
  folder: '<path d="M3 7.5a2 2 0 0 1 2-2h4l2 2.2h8a2 2 0 0 1 2 2V17.5a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
  chat: '<path d="M4 5.5h16a1.5 1.5 0 0 1 1.5 1.5v8.5A1.5 1.5 0 0 1 20 17h-8l-4.5 3.5V17H4a1.5 1.5 0 0 1-1.5-1.5V7A1.5 1.5 0 0 1 4 5.5z"/><path d="M7.5 10h9M7.5 13h5.5"/>',
  video: '<rect x="3" y="6" width="13" height="12" rx="2.2"/><path d="m16 10.5 5-3v9l-5-3z"/>',
  db: '<ellipse cx="12" cy="6" rx="7.5" ry="3"/><path d="M4.5 6v12c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V6M4.5 12c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3"/>',
  wifi: '<path d="M2.8 9.2a13 13 0 0 1 18.4 0M5.9 12.5a8.6 8.6 0 0 1 12.2 0M9 15.7a4.2 4.2 0 0 1 6 0"/><circle cx="12" cy="19" r="1.4" fill="#fff"/>',
  cable: '<path d="M8 3v5M16 3v5"/><rect x="6" y="8" width="12" height="6" rx="1.6"/><path d="M12 14v3.5a3 3 0 0 0 3 3h2.5"/>',
  sensor: '<circle cx="12" cy="12" r="2.4" fill="#fff"/><path d="M7.5 7.5a6.4 6.4 0 0 0 0 9M16.5 7.5a6.4 6.4 0 0 1 0 9M4.6 4.6a10.5 10.5 0 0 0 0 14.8M19.4 4.6a10.5 10.5 0 0 1 0 14.8"/>',
  clock: '<circle cx="12" cy="12" r="8.5"/><path d="M12 7v5.5l3.6 2"/>',
  layers: '<path d="m12 3.5 9 4.5-9 4.5L3 8z"/><path d="m3 12.5 9 4.5 9-4.5M3 16.5l9 4.5 9-4.5"/>',
  search: '<circle cx="10.5" cy="10.5" r="6.2"/><path d="m15.2 15.2 5.3 5.3"/>',
  cubes: '<path d="m12 3 8 4.5v9L12 21l-8-4.5v-9z"/><path d="m4 7.5 8 4.5 8-4.5M12 12v9"/>',
  tag: '<path d="M3.5 12.2V4.5a1 1 0 0 1 1-1h7.7l8.3 8.3a1.4 1.4 0 0 1 0 2L14 20.3a1.4 1.4 0 0 1-2 0z"/><circle cx="8" cy="8" r="1.4" fill="#fff"/>',
  route: '<circle cx="5.5" cy="18" r="2.2"/><circle cx="18.5" cy="6" r="2.2"/><path d="M7.7 18H15a3.5 3.5 0 0 0 0-7H9a3.5 3.5 0 0 1 0-7h7.3"/>',
  arrows: '<path d="M4 8h14m0 0-3.5-3.5M18 8l-3.5 3.5M20 16H6m0 0 3.5-3.5M6 16l3.5 3.5"/>',
  split: '<path d="M3 12h6m0 0-2.5-2.5M9 12 6.5 14.5M21 12h-6m0 0 2.5-2.5M15 12l2.5 2.5"/>',
  browser: '<rect x="3" y="4.5" width="18" height="15" rx="2.2"/><path d="M3 9h18"/><circle cx="6" cy="6.8" r=".8" fill="#fff"/><circle cx="8.6" cy="6.8" r=".8" fill="#fff"/>',
  gear: '<circle cx="12" cy="12" r="3.2"/><path d="M12 3v2.6M12 18.4V21M3 12h2.6M18.4 12H21M5.6 5.6l1.8 1.8M16.6 16.6l1.8 1.8M18.4 5.6l-1.8 1.8M7.4 16.6l-1.8 1.8"/>',
  packet: '<path d="m12 3 8.5 4.2v9.6L12 21l-8.5-4.2V7.2z"/><path d="M3.5 7.2 12 11.5l8.5-4.3M12 11.5V21M7.7 5.1l8.6 4.3"/>',
  bulb: '<path d="M9 17.5h6M10 20.5h4M12 3.5a6 6 0 0 0-3.5 10.9c.6.5 1 1.2 1 2h4c0-.8.4-1.5 1-2A6 6 0 0 0 12 3.5z"/>',
  trophy: '<path d="M7.5 4h9v5a4.5 4.5 0 0 1-9 0zM7.5 6H4.5a2.5 2.5 0 0 0 3 3.5M16.5 6h3a2.5 2.5 0 0 1-3 3.5M12 13.5V17M8.5 20.5h7M9.5 17h5v3.5h-5z"/>',
  chart: '<path d="M4 20V4M4 20h16"/><rect x="7.5" y="12" width="3" height="5.5" fill="#fff" fill-opacity=".35"/><rect x="12.5" y="8" width="3" height="9.5" fill="#fff" fill-opacity=".35"/><rect x="17" y="14" width="2.5" height="3.5" fill="#fff" fill-opacity=".35"/>',
  queue: '<rect x="3" y="8" width="5" height="8" rx="1.2"/><rect x="9.5" y="8" width="5" height="8" rx="1.2"/><rect x="16" y="8" width="5" height="8" rx="1.2"/>',
  book: '<path d="M4 5.5A2.5 2.5 0 0 1 6.5 3H20v15H6.5A2.5 2.5 0 0 0 4 20.5zM4 20.5A2.5 2.5 0 0 0 6.5 23H20v-5"/>',
  play: '<circle cx="12" cy="12" r="9"/><path d="m10 8.5 5.5 3.5-5.5 3.5z" fill="#fff"/>',
  wrench: '<path d="M14.5 5.5a4.5 4.5 0 0 0 5 5.7L10 20.7a2.1 2.1 0 0 1-3-3l9.4-9.5a4.5 4.5 0 0 0-1.9-2.7z"/>',
  terminal: '<rect x="3" y="4.5" width="18" height="15" rx="2.2"/><path d="m7 9.5 3 2.5-3 2.5M12.5 15h4.5"/>',
};
const CAT = { link: ['cable', '#3b82f6', '#1d4ed8'], internet: ['globe', '#06b6d4', '#0e7490'], transport: ['arrows', '#8b5cf6', '#6d28d9'], naming: ['tag', '#f59e0b', '#b45309'], web: ['browser', '#10b981', '#047857'], mail: ['mail', '#ef4444', '#b91c1c'], remote: ['folder', '#f97316', '#c2410c'], routing: ['route', '#14b8a6', '#0f766e'], security: ['shield', '#22c55e', '#15803d'], media: ['video', '#ec4899', '#be185d'], iot: ['sensor', '#84cc16', '#4d7c0f'], data: ['db', '#6366f1', '#4338ca'], mgmt: ['gear', '#64748b', '#334155'], telecom: ['phone', '#f43f5e', '#9f1239'], auto: ['cable', '#eab308', '#a16207'], sat: ['sensor', '#a855f7', '#6b21a8'], storage: ['db', '#0d9488', '#115e59'], p2p: ['route', '#d946ef', '#86198f'], game: ['play', '#f97316', '#9a3412'], legacy: ['clock', '#78716c', '#44403c'], wireless: ['wifi', '#0ea5e9', '#0369a1'] };
const OVR = { tls: 'lock', ssh: 'terminal', telnet: 'terminal', ftp: 'folder', sftp: 'folder', dns: 'tag', arp: 'search', icmp: 'search', dhcp: 'tag', smtp: 'mail', imap: 'mail', pop3: 'mail', http1: 'browser', http2: 'browser', http3: 'browser', websocket: 'chat', irc: 'chat', xmpp: 'chat', sip: 'phone', rtp: 'video', webrtc: 'video', mqtt: 'queue', amqp: 'queue', kafka: 'queue', redis: 'db', kerberos: 'key', oauth: 'key', acme: 'lock', wireguard: 'lock', ipsec: 'lock', openvpn: 'lock', bluetooth: 'wifi', zigbee: 'sensor', snmp: 'chart', ntp: 'clock', ptp: 'clock', udp: 'arrows', tcp: 'arrows', ipv4: 'globe', ipv6: 'globe', ethernet: 'cable', wifi: 'wifi', nfc: 'phone' };

export function glyphName(p) { return OVR[p.id] || (CAT[p.cat] || CAT.mgmt)[0]; }
export function catColor(cat) { return (CAT[cat] || CAT.mgmt)[1]; }
const sx = (t) => { const s = document.createElement('span'); s.innerHTML = t; return s.firstChild; };
let uid = 0;

// Colorful rounded badge with a white line glyph. size in px.
export function badge(glyph, cat, size = 40) {
  const [, c1, c2] = CAT[cat] || CAT.mgmt;
  const id = 'bg' + uid++;
  const el = sx(`<svg class="bico" width="${size}" height="${size}" viewBox="0 0 40 40" aria-hidden="true" focusable="false"><defs><linearGradient id="${id}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${c1}"/><stop offset="1" stop-color="${c2}"/></linearGradient></defs><rect width="40" height="40" rx="11" fill="url(#${id})"/><g transform="translate(8 8)" fill="none" stroke="#fff" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${G[glyph] || G.packet}</g></svg>`);
  return el;
}
export const protoBadge = (p, size = 40) => badge(glyphName(p), p.cat, size);
export const catBadge = (cat, size = 28) => badge(CAT[cat] ? CAT[cat][0] : 'packet', cat, size);

// Small inline glyph for tabs and buttons.
export function mini(glyph, color = 'currentColor', size = 18) {
  return sx(`<svg class="mico" width="${size}" height="${size}" viewBox="0 0 24 24" aria-hidden="true" focusable="false" fill="none" stroke="${color}" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${(G[glyph] || G.packet).replace(/#fff/g, color)}</svg>`);
}
export const TAB_ICON = { analyze: ['search', '#38bdf8'], sim: ['router', '#fb923c'], build: ['cubes', '#a78bfa'], learn: ['book', '#34d399'], quiz: ['bulb', '#fbbf24'] };

// Card thumbnail: two endpoints with a packet looping between them.
export function loopThumb(cat) {
  const c = catColor(cat);
  return sx(`<svg class="lthumb" viewBox="0 0 120 24" aria-hidden="true" focusable="false"><line x1="14" y1="12" x2="106" y2="12" stroke="${c}" stroke-opacity=".35" stroke-width="2" stroke-dasharray="3 4"/><circle cx="12" cy="12" r="5" fill="${c}" fill-opacity=".9"/><circle cx="108" cy="12" r="5" fill="${c}" fill-opacity=".55"/><rect class="lpk" x="-4" y="8" width="8" height="8" rx="2" fill="${c}"/></svg>`);
}

const ACT = [[/client|host a|you|user|laptop|pc|browser|station|supplicant|requester|sender|ue\b/i, 'laptop'], [/router|gateway|concentrator|switch|relay|access point|ap\b|nas|bridge|hop/i, 'router'], [/broker|queue|kafka|bus/i, 'queue'], [/database|db|redis|postgres|mysql|store/i, 'db'], [/phone|caller|ua\b|callee/i, 'phone'], [/dns|resolver|name|ca\b|authority|idp|kdc|radius|ntp|time/i, 'tag'], [/cloud|internet|lan|broadcast/i, 'cloud'], [/camera|sensor|device|plc|meter|node|master|slave|server|peer|destination|host b|responder|receiver|target/i, 'server']];
const actorGlyph = (name, i) => { for (const [re, g] of ACT) if (re.test(name)) return g; return i === 0 ? 'laptop' : 'server'; };

// "In one picture": actors as icons, numbered arrows between them, packet dot looping. Text kept to a few words.
export function onepicture(p) {
  const F = p.flow;
  const c = catColor(p.cat);
  const wrap = h('div', { class: 'onepic', role: 'img', 'aria-label': `${p.name} in one picture: ${F ? F.actors.join(', ') : p.name}` });
  if (!F) { wrap.append(protoBadge(p, 64), h('div', { class: 'optext', text: p.sum })); return wrap; }
  const n = F.actors.length, W = Math.max(480, n * 150), colW = W / n;
  const x = (i) => colW * i + colW / 2;
  const steps = F.steps.slice(0, 6);
  const Hh = 118 + steps.length * 26;
  let body = '';
  F.actors.forEach((a, i) => {
    const g = actorGlyph(a, i);
    body += `<g transform="translate(${x(i) - 22} 8)"><rect width="44" height="44" rx="12" fill="${c}" fill-opacity=".18" stroke="${c}" stroke-width="1.5"/><g transform="translate(10 10)" fill="none" stroke="${c}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${(G[g] || G.server).replace(/#fff/g, c)}</g></g>`;
    body += `<text x="${x(i)}" y="70" text-anchor="middle" class="opname">${a.length > 20 ? a.slice(0, 19) + '…' : a}</text>`;
    body += `<line x1="${x(i)}" y1="78" x2="${x(i)}" y2="${Hh - 6}" stroke="${c}" stroke-opacity=".25" stroke-dasharray="3 4"/>`;
  });
  const reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
  steps.forEach((s, k) => {
    const y = 96 + k * 26, a = x(s[0]), b = x(s[1]);
    const self = s[0] === s[1];
    const lbl = String(s[2]).length > 34 ? String(s[2]).slice(0, 33) + '…' : s[2];
    if (self) body += `<path d="M${a} ${y - 6} h26 v12 h-26" fill="none" stroke="${c}" stroke-width="2"/>`;
    else body += `<line x1="${a}" y1="${y}" x2="${b + (b > a ? -7 : 7)}" y2="${y}" stroke="${c}" stroke-width="2.2"/><path d="M${b} ${y} l${b > a ? -8 : 8} -5 v10z" fill="${c}"/>`;
    body += `<circle cx="${a + (self ? 0 : (b > a ? 12 : -12))}" cy="${y}" r="9" fill="${c}"/><text x="${a + (self ? 0 : (b > a ? 12 : -12))}" y="${y + 3.6}" text-anchor="middle" class="opnum">${k + 1}</text>`;
    const tx = self ? a + 34 : (a + b) / 2;
    body += `<text x="${tx}" y="${y - 7}" text-anchor="${self ? 'start' : 'middle'}" class="oplbl">${String(lbl).replace(/&/g, '&amp;').replace(/</g, '&lt;')}</text>`;
    if (!reduce && !self) body += `<circle r="4.5" cx="${a}" cy="${y}" opacity="0" fill="#fff" stroke="${c}" stroke-width="2"><animate attributeName="cx" values="${a};${b};${b}" keyTimes="0;.35;1" dur="${steps.length * 1.1}s" begin="${(k * 1.1).toFixed(1)}s" repeatCount="indefinite"/><animate attributeName="opacity" values="0;1;1;0;0" keyTimes="0;.02;.33;.36;1" dur="${steps.length * 1.1}s" begin="${(k * 1.1).toFixed(1)}s" repeatCount="indefinite"/></circle>`;
  });
  wrap.append(sx(`<svg viewBox="0 0 ${W} ${Hh}" class="onepicsvg" aria-hidden="true" focusable="false">${body}</svg>`));
  return wrap;
}

// Top-of-page banner with a small looping scene.
const SCENES = {
  analyze: `<rect x="20" y="22" width="86" height="12" rx="4" fill="#3b82f6"/><rect x="26" y="38" width="74" height="12" rx="4" fill="#8b5cf6"/><rect x="32" y="54" width="62" height="12" rx="4" fill="#10b981"/><rect x="38" y="70" width="50" height="12" rx="4" fill="#f59e0b"/><g class="bob"><circle cx="128" cy="44" r="22" fill="#38bdf8" fill-opacity=".2" stroke="#38bdf8" stroke-width="5"/><path d="m144 61 20 20" stroke="#38bdf8" stroke-width="7" stroke-linecap="round"/></g>`,
  sim: `<line x1="40" y1="55" x2="110" y2="55" class="wire"/><line x1="110" y1="55" x2="180" y2="55" class="wire"/><circle class="dotl" cy="55" r="5" fill="#fbbf24"/><g fill="none" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><g transform="translate(18 38) scale(1.4)" stroke="#38bdf8">${G.laptop}</g><g transform="translate(94 38) scale(1.4)" stroke="#fb923c">${G.router}</g><g transform="translate(168 38) scale(1.4)" stroke="#a78bfa">${G.server}</g></g>`,
  build: `<g class="blk"><rect x="14" y="40" width="46" height="34" rx="7" fill="#3b82f6"/><rect x="64" y="40" width="46" height="34" rx="7" fill="#8b5cf6"/><rect x="114" y="40" width="46" height="34" rx="7" fill="#10b981"/><rect class="drop1" x="164" y="40" width="46" height="34" rx="7" fill="#f59e0b"/></g><text x="37" y="61" class="bt">MAC</text><text x="87" y="61" class="bt">IP</text><text x="137" y="61" class="bt">TCP</text>`,
  learn: `<g class="lay"><path d="m110 18 70 28-70 28-70-28z" fill="#10b981"/><path d="m40 56 70 28 70-28" fill="none" stroke="#8b5cf6" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/><path d="m40 72 70 28 70-28" fill="none" stroke="#3b82f6" stroke-width="12" stroke-linecap="round" stroke-linejoin="round"/></g>`,
  quiz: `<circle cx="110" cy="52" r="34" fill="#fbbf24" fill-opacity=".2" stroke="#fbbf24" stroke-width="4"/><text x="110" y="68" text-anchor="middle" class="bq">?</text><path class="star s1" d="m38 28 3 7 7 1-5 5 1 7-6-4-6 4 1-7-5-5 7-1z" fill="#34d399"/><path class="star s2" d="m180 70 3 7 7 1-5 5 1 7-6-4-6 4 1-7-5-5 7-1z" fill="#f472b6"/>`,
  library: `<g class="lay"><circle cx="50" cy="55" r="18" fill="#ef4444"/><circle cx="90" cy="35" r="14" fill="#3b82f6"/><circle cx="130" cy="62" r="20" fill="#10b981"/><circle cx="172" cy="38" r="15" fill="#f59e0b"/><circle cx="170" cy="78" r="10" fill="#8b5cf6"/></g><path d="M50 55 90 35 130 62 172 38M130 62 170 78" stroke="#9aa7c0" stroke-width="2" stroke-dasharray="4 4" fill="none"/>`,
};
export function banner(kind, title, sub) {
  const ill = sx(`<svg class="bnsvg" viewBox="0 0 220 100" aria-hidden="true" focusable="false">${SCENES[kind] || ''}</svg>`);
  return h('div', { class: 'banner b-' + kind }, h('div', { class: 'btxt' }, h('h2', { text: title }), h('p', { text: sub })), ill);
}

// Picture step card: big icon plus a few words.
export function picStep(n, glyph, color, title, sub) {
  const ic = sx(`<svg class="psico" width="46" height="46" viewBox="0 0 46 46" aria-hidden="true" focusable="false"><rect width="46" height="46" rx="13" fill="${color}" fill-opacity=".2" stroke="${color}" stroke-width="1.6"/><g transform="translate(11 11)" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${(G[glyph] || G.packet).replace(/#fff/g, color)}</g></svg>`);
  return h('div', { class: 'pstep' }, h('span', { class: 'pn', text: String(n) }), ic, h('b', { text: title }), h('span', { text: sub }));
}
export const trophy = () => sx(`<svg class="trophy" width="86" height="86" viewBox="0 0 24 24" aria-hidden="true" focusable="false" fill="#fbbf24" fill-opacity=".25" stroke="#fbbf24" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round">${G.trophy}</svg>`);
