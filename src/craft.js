// Packet crafting: builds valid frames (with correct checksums unless asked otherwise).
import { concat, checksum, enc, utf8, parseIPv4, parseIPv6, parseMac } from './util.js';

const be16 = (n) => Uint8Array.from([(n >> 8) & 255, n & 255]);
const be32 = (n) => Uint8Array.from([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
const bytes = (p) => (p instanceof Uint8Array ? p : typeof p === 'string' ? utf8(p) : Uint8Array.from(p || []));
const ip4 = (a) => (a instanceof Uint8Array ? a : parseIPv4(a));
const ip6 = (a) => (a instanceof Uint8Array ? a : parseIPv6(a));
const macb = (a) => (a instanceof Uint8Array ? a : parseMac(a));
const flip = (c) => ((c + 0x1111) & 0xffff) || 0x1111;

export function ethernet({ dst, src, type, vlan, payload }) {
  const parts = [macb(dst), macb(src)];
  if (vlan !== undefined && vlan !== null && vlan !== '') {
    parts.push(be16(0x8100), be16(Number(vlan) & 0xfff));
  }
  parts.push(be16(type), bytes(payload));
  const f = concat(...parts);
  return f.length < 60 ? concat(f, new Uint8Array(60 - f.length)) : f;
}

export function ipv4({ src, dst, proto, ttl = 64, id = 0, df = true, tos = 0, payload, badChecksum = false, mf = false, fragOffset = 0 }) {
  const pl = bytes(payload);
  const h = new Uint8Array(20);
  h[0] = 0x45; h[1] = tos;
  h.set(be16(20 + pl.length), 2);
  h.set(be16(id), 4);
  h.set(be16((df ? 0x4000 : 0) | (mf ? 0x2000 : 0) | ((fragOffset / 8) & 0x1fff)), 6);
  h[8] = ttl; h[9] = proto;
  h.set(ip4(src), 12); h.set(ip4(dst), 16);
  let c = checksum(h);
  if (badChecksum) c = flip(c);
  h.set(be16(c), 10);
  return concat(h, pl);
}

export function ipv6({ src, dst, nh, hop = 64, tc = 0, flow = 0, payload }) {
  const pl = bytes(payload);
  const h = new Uint8Array(40);
  h[0] = 0x60 | (tc >> 4); h[1] = ((tc & 15) << 4) | ((flow >> 16) & 15);
  h.set(be16(flow & 0xffff), 2);
  h.set(be16(pl.length), 4);
  h[6] = nh; h[7] = hop;
  h.set(ip6(src), 8); h.set(ip6(dst), 24);
  return concat(h, pl);
}

function pseudo(ctx, proto, len) {
  if (ctx.v === 6) return concat(ip6(ctx.src), ip6(ctx.dst), be32(len), Uint8Array.from([0, 0, 0, proto]));
  return concat(ip4(ctx.src), ip4(ctx.dst), Uint8Array.from([0, proto]), be16(len));
}

export const FLAG_BITS = { fin: 1, syn: 2, rst: 4, psh: 8, ack: 16, urg: 32, ece: 64, cwr: 128 };
export function flagsToInt(f) {
  if (typeof f === 'number') return f;
  if (typeof f === 'string') return f.split(/[,\s|]+/).filter(Boolean).reduce((a, k) => a | (FLAG_BITS[k.toLowerCase()] || 0), 0);
  return Object.keys(f || {}).reduce((a, k) => a | (f[k] ? FLAG_BITS[k] || 0 : 0), 0);
}

export function tcp({ sport, dport, seq = 0, ack = 0, flags = 'ack', win = 64240, mss, wscale, sackPerm, ts, payload, urg = 0, badChecksum = false }, ctx) {
  const opts = [];
  if (mss) opts.push(Uint8Array.from([2, 4, mss >> 8, mss & 255]));
  if (sackPerm) opts.push(Uint8Array.from([4, 2]));
  if (ts) opts.push(Uint8Array.from([8, 10, ...be32(ts[0]), ...be32(ts[1])]));
  if (wscale !== undefined && wscale !== null && wscale !== '') opts.push(Uint8Array.from([1, 3, 3, wscale]));
  let ob = concat(...opts);
  if (ob.length % 4) ob = concat(ob, new Uint8Array(4 - (ob.length % 4)));
  const pl = bytes(payload);
  const hl = 20 + ob.length;
  const h = new Uint8Array(hl);
  h.set(be16(sport), 0); h.set(be16(dport), 2);
  h.set(be32(seq >>> 0), 4); h.set(be32(ack >>> 0), 8);
  const fl = flagsToInt(flags);
  h[12] = (hl / 4) << 4; h[13] = fl & 255;
  h.set(be16(win), 14); h.set(be16(urg), 18);
  h.set(ob, 20);
  const seg = concat(h, pl);
  let c = checksum(pseudo(ctx, 6, seg.length), seg);
  if (badChecksum) c = flip(c);
  seg.set(be16(c), 16);
  return seg;
}

export function udp({ sport, dport, payload, badChecksum = false }, ctx) {
  const pl = bytes(payload);
  const seg = concat(be16(sport), be16(dport), be16(8 + pl.length), be16(0), pl);
  let c = checksum(pseudo(ctx, 17, seg.length), seg) || 0xffff;
  if (badChecksum) c = flip(c);
  seg.set(be16(c), 6);
  return seg;
}

export function icmp({ type, code = 0, id = 0, seq = 0, payload, rest, badChecksum = false }) {
  const pl = bytes(payload);
  const echo = type === 0 || type === 8;
  const body = echo ? concat(be16(id), be16(seq), pl) : concat(rest ? bytes(rest) : new Uint8Array(4), pl);
  const m = concat(Uint8Array.from([type, code, 0, 0]), body);
  let c = checksum(m);
  if (badChecksum) c = flip(c);
  m.set(be16(c), 2);
  return m;
}
export function icmpv6({ type, code = 0, id = 0, seq = 0, payload, body, badChecksum = false }, ctx) {
  const echo = type === 128 || type === 129;
  const b = echo ? concat(be16(id), be16(seq), bytes(payload)) : bytes(body);
  const m = concat(Uint8Array.from([type, code, 0, 0]), b);
  let c = checksum(pseudo(ctx, 58, m.length), m);
  if (badChecksum) c = flip(c);
  m.set(be16(c), 2);
  return m;
}

export function arp({ op = 1, sha, spa, tha = '00:00:00:00:00:00', tpa }) {
  return concat(be16(1), be16(0x0800), Uint8Array.from([6, 4]), be16(op), macb(sha), ip4(spa), macb(tha), ip4(tpa));
}

// ---- application payloads ----
function dnsNameBytes(name) {
  if (name === '.' || name === '') return Uint8Array.from([0]);
  const parts = [];
  for (const l of name.split('.')) { if (l.length > 63) throw new Error('DNS label too long'); parts.push(Uint8Array.from([l.length]), enc(l)); }
  parts.push(Uint8Array.from([0]));
  return concat(...parts);
}
export const DNS_TYPE_NUM = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, SRV: 33, ANY: 255 };
export function dns({ id = 0x1234, qr = false, rd = true, ra = false, aa = false, rcode = 0, questions = [], answers = [], authority = [] }) {
  const flags = (qr ? 0x8000 : 0) | (aa ? 0x400 : 0) | (rd ? 0x100 : 0) | (ra ? 0x80 : 0) | rcode;
  const parts = [be16(id), be16(flags), be16(questions.length), be16(answers.length), be16(authority.length), be16(0)];
  for (const q of questions) parts.push(dnsNameBytes(q.name), be16(DNS_TYPE_NUM[q.type] || q.type), be16(1));
  const rr = (a) => {
    const t = DNS_TYPE_NUM[a.type] || a.type;
    let data;
    if (a.type === 'A') data = ip4(a.data);
    else if (a.type === 'AAAA') data = ip6(a.data);
    else if (a.type === 'MX') data = concat(be16(a.data.pref), dnsNameBytes(a.data.name));
    else if (a.type === 'TXT') { const t8 = utf8(a.data); data = concat(Uint8Array.from([t8.length]), t8); }
    else if (a.type === 'SOA') data = concat(dnsNameBytes(a.data.mname), dnsNameBytes(a.data.rname), be32(a.data.serial), be32(3600), be32(600), be32(86400), be32(a.ttl || 300));
    else data = dnsNameBytes(a.data);
    const nm = a.name === '@' ? Uint8Array.from([0xc0, 0x0c]) : dnsNameBytes(a.name);
    return concat(nm, be16(t), be16(1), be32(a.ttl ?? 300), be16(data.length), data);
  };
  for (const a of answers) parts.push(rr(a));
  for (const a of authority) parts.push(rr(a));
  return concat(...parts);
}

export function httpRequest({ method = 'GET', path = '/', host = 'example.com', headers = {}, body = '' }) {
  const h = { Host: host, 'User-Agent': 'PacketLens-sample/1.0', Accept: '*/*', Connection: 'close', ...headers };
  if (body) h['Content-Length'] = utf8(body).length;
  return utf8(`${method} ${path} HTTP/1.1\r\n${Object.entries(h).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n${body}`);
}
export function httpResponse({ code = 200, phrase = 'OK', headers = {}, body = '' }) {
  const h = { Server: 'sample-server/1.0', 'Content-Type': 'text/html; charset=utf-8', 'Content-Length': utf8(body).length, Connection: 'close', ...headers };
  return utf8(`HTTP/1.1 ${code} ${phrase}\r\n${Object.entries(h).map(([k, v]) => `${k}: ${v}`).join('\r\n')}\r\n\r\n${body}`);
}

function seeded(seed) {
  let s = seed >>> 0 || 1;
  return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s & 255; };
}
export const fakeBytes = (n, seed = 1) => { const r = seeded(seed); return Uint8Array.from({ length: n }, r); };

export function tlsRecord(ct, ver, payload) {
  const p = bytes(payload);
  return concat(Uint8Array.from([ct]), be16(ver), be16(p.length), p);
}
const u24 = (n) => Uint8Array.from([(n >> 16) & 255, (n >> 8) & 255, n & 255]);
const hs = (type, body) => concat(Uint8Array.from([type]), u24(body.length), body);
const ext = (type, data) => concat(be16(type), be16(data.length), data);

export function tlsClientHello({ sni = 'example.com', tls13 = true, seed = 7, alpn = ['h2', 'http/1.1'] } = {}) {
  const ciphers = tls13 ? [0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8] : [0xc02b, 0xc02f, 0xc02c, 0xc030, 0x009c, 0x002f, 0x0035];
  const sn = enc(sni);
  const alpnBytes = concat(...alpn.map((a) => concat(Uint8Array.from([a.length]), enc(a))));
  const exts = [
    ext(0, concat(be16(sn.length + 3), Uint8Array.from([0]), be16(sn.length), sn)),
    ext(10, concat(be16(6), be16(29), be16(23), be16(24))),
    ext(11, Uint8Array.from([1, 0])),
    ext(13, concat(be16(8), be16(0x0403), be16(0x0804), be16(0x0401), be16(0x0503))),
    ext(16, concat(be16(alpnBytes.length), alpnBytes)),
  ];
  if (tls13) {
    exts.push(ext(43, Uint8Array.from([4, 3, 4, 3, 3])));
    exts.push(ext(45, Uint8Array.from([1, 1])));
    exts.push(ext(51, concat(be16(36), be16(29), be16(32), fakeBytes(32, seed + 1))));
  }
  const e = concat(...exts);
  const body = concat(be16(0x0303), fakeBytes(32, seed), Uint8Array.from([32]), fakeBytes(32, seed + 2), be16(ciphers.length * 2), ...ciphers.map(be16), Uint8Array.from([1, 0]), be16(e.length), e);
  return tlsRecord(22, 0x0301, hs(1, body));
}
export function tlsServerHello({ tls13 = true, seed = 11 } = {}) {
  const exts = tls13 ? [ext(43, be16(0x0304)), ext(51, concat(be16(29), be16(32), fakeBytes(32, seed + 1)))] : [ext(65281, Uint8Array.from([0]))];
  const e = concat(...exts);
  const body = concat(be16(0x0303), fakeBytes(32, seed), Uint8Array.from([32]), fakeBytes(32, seed + 2), be16(tls13 ? 0x1301 : 0xc02f), Uint8Array.from([0]), be16(e.length), e);
  return tlsRecord(22, 0x0303, hs(2, body));
}

export function dhcp({ op = 1, type = 1, xid = 0x3903f326, chaddr = '00:0c:29:aa:bb:cc', ciaddr = '0.0.0.0', yiaddr = '0.0.0.0', requestedIp, serverId, hostname, lease, router, dnsServers, mask }) {
  const f = new Uint8Array(240);
  f[0] = op; f[1] = 1; f[2] = 6; f[3] = 0;
  f.set(be32(xid), 4);
  f.set(be16(op === 1 ? 0x8000 : 0), 10);
  f.set(ip4(ciaddr), 12); f.set(ip4(yiaddr), 16);
  f.set(macb(chaddr), 28);
  f.set(be32(0x63825363), 236);
  const o = [Uint8Array.from([53, 1, type])];
  if (hostname) o.push(concat(Uint8Array.from([12, hostname.length]), enc(hostname)));
  if (requestedIp) o.push(concat(Uint8Array.from([50, 4]), ip4(requestedIp)));
  if (serverId) o.push(concat(Uint8Array.from([54, 4]), ip4(serverId)));
  if (lease) o.push(concat(Uint8Array.from([51, 4]), be32(lease)));
  if (mask) o.push(concat(Uint8Array.from([1, 4]), ip4(mask)));
  if (router) o.push(concat(Uint8Array.from([3, 4]), ip4(router)));
  if (dnsServers) o.push(concat(Uint8Array.from([6, dnsServers.length * 4]), ...dnsServers.map(ip4)));
  if (type === 1 || type === 3) o.push(Uint8Array.from([55, 4, 1, 3, 6, 15]));
  o.push(Uint8Array.from([255]));
  return concat(f, ...o);
}

// Whole-frame builder used by the Build tab and the samples.
export function buildPacket(spec) {
  const eth = { src: '00:11:22:33:44:55', dst: '66:77:88:99:aa:bb', ...(spec.eth || {}) };
  const bad = spec.badChecksum || {};
  if (spec.l3 === 'arp') {
    return ethernet({ ...eth, type: 0x0806, payload: arp(spec.arp) });
  }
  const v6 = spec.l3 === 'ipv6';
  const ipSpec = spec.ip || {};
  const ctx = { v: v6 ? 6 : 4, src: ipSpec.src, dst: ipSpec.dst };
  let l4 = new Uint8Array(0), proto = 0;
  if (spec.l4 === 'tcp') { proto = 6; l4 = tcp({ ...spec.tcp, payload: spec.payload, badChecksum: !!bad.l4 }, ctx); }
  else if (spec.l4 === 'udp') { proto = 17; l4 = udp({ ...spec.udp, payload: spec.payload, badChecksum: !!bad.l4 }, ctx); }
  else if (spec.l4 === 'icmp') { proto = 1; l4 = icmp({ ...spec.icmp, payload: spec.payload, badChecksum: !!bad.l4 }); }
  else if (spec.l4 === 'icmpv6') { proto = 58; l4 = icmpv6({ ...spec.icmp, payload: spec.payload, badChecksum: !!bad.l4 }, ctx); }
  else { proto = Number(ipSpec.proto || 253); l4 = bytes(spec.payload); }
  const l3 = v6
    ? ipv6({ src: ipSpec.src, dst: ipSpec.dst, nh: proto, hop: ipSpec.ttl ?? 64, payload: l4 })
    : ipv4({ src: ipSpec.src, dst: ipSpec.dst, proto, ttl: ipSpec.ttl ?? 64, id: ipSpec.id ?? 0, df: ipSpec.df ?? true, tos: ipSpec.tos ?? 0, payload: l4, badChecksum: !!bad.ip });
  return ethernet({ ...eth, type: v6 ? 0x86dd : 0x0800, payload: l3 });
}

export function tlsHandshake(type, body) { return hs(type, bytes(body)); }
export { tlsRecord as tlsRec };
export { concat as concatB };
