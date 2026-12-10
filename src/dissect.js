// Layered packet dissection. Produces a field tree (with byte ranges) and a flat
// field map used by display filters. Dissection is stateless per packet; stream
// level analysis lives in flows.js.
import { u16, u32, u24, ipv4, ipv6, mac, text, checksum, hexStr } from './util.js';
import * as N from './names.js';
import { lang, t as tr } from './i18n.js';
import { locLabel } from './lang/fr-fields.js';

export const KNOWN_FIELDS = new Set();

function reg(X, key, val) {
  if (!key) return;
  KNOWN_FIELDS.add(key);
  (X.fields[key] || (X.fields[key] = [])).push(val);
}
function add(X, parent, label, o, n, key, val) {
  const shown = lang() === 'fr' ? locLabel(label) : label;
  const node = { l: shown, o, n, k: key || null, v: val, c: null };
  (parent.c || (parent.c = [])).push(node);
  reg(X, key, val);
  return node;
}
function layer(X, proto, label, o, n) {
  const node = { l: label, o, n, k: null, v: null, c: [], proto };
  X.tree.push(node);
  X.protocols.push(proto);
  reg(X, proto, true);
  return node;
}
const hx = (n, w = 4) => '0x' + n.toString(16).padStart(w, '0');
const name = (map, v, fallback = 'Unknown') => map[v] || fallback;
const portLabel = (p) => (N.WELL_KNOWN_PORTS[p] ? `${p} (${N.WELL_KNOWN_PORTS[p]})` : `${p}`);
const bitRow = (v, mask, width) => {
  let s = '';
  for (let i = width - 1; i >= 0; i--) {
    s += (mask >> i) & 1 ? ((v >> i) & 1) : '.';
    if (i % 4 === 0 && i) s += ' ';
  }
  return s;
};

export function dissect(data, linktype = 1) {
  const X = { b: data, fields: {}, tree: [], protocols: [], info: null, src: '', dst: '', errors: [], truncated: false, tcp: null, udp: null };
  reg(X, 'frame.len', data.length);
  try {
    switch (linktype) {
      case 1: ethernet(X, 0, data.length); break;
      case 0: {
        if (data.length < 4) throw new Error('short');
        const af = data[0] === 0 && data[1] === 0 ? u32(data, 0) : (data[0] | (data[1] << 8) | (data[2] << 16) | (data[3] << 24)) >>> 0;
        const n = layer(X, 'null', 'BSD loopback', 0, 4);
        add(X, n, `Address family: ${af === 2 ? 'IPv4' : 'IPv6 (' + af + ')'}`, 0, 4, null, af);
        if (af === 2) ipv4Layer(X, 4, data.length); else ipv6Layer(X, 4, data.length);
        break;
      }
      case 12: case 101: case 228: case 229: {
        const v = data[0] >> 4;
        if (v === 4) ipv4Layer(X, 0, data.length); else if (v === 6) ipv6Layer(X, 0, data.length); else unknown(X, 0, data.length, 'Raw IP with unknown version ' + v);
        break;
      }
      case 113: {
        if (data.length < 16) throw new Error('short');
        const n = layer(X, 'sll', 'Linux cooked capture', 0, 16);
        const et = u16(data, 14);
        add(X, n, `Protocol: ${name(N.ETHERTYPES, et, hx(et))}`, 14, 2, 'eth.type', et);
        etherPayload(X, et, 16, data.length);
        break;
      }
      default:
        unknown(X, 0, data.length, `Unsupported link type ${linktype}`);
    }
  } catch (e) {
    X.errors.push('Malformed packet: ' + (e.message === 'short' ? 'ran out of bytes' : e.message));
    X.malformed = true;
  }
  const last = X.protocols[X.protocols.length - 1];
  const top = X.appProto || last || 'Frame';
  return {
    len: data.length, tree: X.tree, fields: X.fields, protocols: X.protocols,
    proto: top, src: X.src, dst: X.dst, info: X.info, errors: X.errors, tcp: X.tcp, udp: X.udp,
    flowKey: X.flowKey || null, ip: X.ip || null,
  };
}

function unknown(X, o, end, why) {
  const n = layer(X, 'data', `Data (${end - o} bytes)`, o, end - o);
  n.c = null;
  if (why) X.errors.push(why);
  if (!X.info) X.info = why || 'Data';
  return n;
}
function need(o, n, end) { if (o + n > end) throw new Error('short'); }

// ---------- Layer 2 ----------
function ethernet(X, o, end) {
  const b = X.b;
  need(o, 14, end);
  const n = layer(X, 'eth', `${tr('Ethernet II')}, Src: ${mac(b, o + 6)}, Dst: ${mac(b, o)}`, o, end - o);
  add(X, n, `Destination: ${mac(b, o)}`, o, 6, 'eth.dst', mac(b, o));
  add(X, n, `Source: ${mac(b, o + 6)}`, o + 6, 6, 'eth.src', mac(b, o + 6));
  reg(X, 'eth.addr', mac(b, o)); reg(X, 'eth.addr', mac(b, o + 6));
  X.src = mac(b, o + 6); X.dst = mac(b, o);
  let et = u16(b, o + 12);
  let p = o + 14;
  add(X, n, `Type: ${name(N.ETHERTYPES, et, hx(et))} (${hx(et)})`, o + 12, 2, 'eth.type', et);
  while ((et === 0x8100 || et === 0x88a8) && p + 4 <= end) {
    const tci = u16(b, p);
    const v = add(X, n, `802.1Q Virtual LAN, PRI: ${tci >> 13}, ID: ${tci & 0xfff}`, p, 4, null);
    add(X, v, `Priority: ${tci >> 13}`, p, 2, 'vlan.priority', tci >> 13);
    add(X, v, `Drop eligible: ${(tci >> 12) & 1}`, p, 2, null);
    add(X, v, `VLAN ID: ${tci & 0xfff}`, p, 2, 'vlan.id', tci & 0xfff);
    et = u16(b, p + 2);
    add(X, v, `Type: ${name(N.ETHERTYPES, et, hx(et))} (${hx(et)})`, p + 2, 2, 'vlan.etype', et);
    reg(X, 'vlan', true);
    p += 4;
  }
  etherPayload(X, et, p, end);
}

function etherPayload(X, et, p, end) {
  if (et === 0x0800) ipv4Layer(X, p, end);
  else if (et === 0x86dd) ipv6Layer(X, p, end);
  else if (et === 0x0806) arpLayer(X, p, end);
  else if (et < 0x600) unknown(X, p, end, `IEEE 802.3 frame, length field ${et}`);
  else unknown(X, p, end, `${name(N.ETHERTYPES, et, 'Unknown EtherType ' + hx(et))} payload (not dissected)`);
}

function arpLayer(X, o, end) {
  const b = X.b;
  need(o, 8, end);
  const hlen = b[o + 4], plen = b[o + 5], op = u16(b, o + 6);
  const n = layer(X, 'arp', `Address Resolution Protocol (${op === 1 ? 'request' : op === 2 ? 'reply' : 'op ' + op})`, o, end - o);
  add(X, n, `Hardware type: ${u16(b, o) === 1 ? 'Ethernet (1)' : u16(b, o)}`, o, 2, 'arp.hw.type', u16(b, o));
  add(X, n, `Protocol type: ${name(N.ETHERTYPES, u16(b, o + 2), hx(u16(b, o + 2)))} (${hx(u16(b, o + 2))})`, o + 2, 2, 'arp.proto.type', u16(b, o + 2));
  add(X, n, `Hardware size: ${hlen}`, o + 4, 1, 'arp.hw.size', hlen);
  add(X, n, `Protocol size: ${plen}`, o + 5, 1, 'arp.proto.size', plen);
  add(X, n, `Opcode: ${op === 1 ? 'request' : op === 2 ? 'reply' : op} (${op})`, o + 6, 2, 'arp.opcode', op);
  if (hlen !== 6 || plen !== 4) { unknown(X, o + 8, end, 'ARP with non Ethernet/IPv4 sizes'); return; }
  need(o, 28, end);
  const sha = mac(b, o + 8), spa = ipv4(b, o + 14), tha = mac(b, o + 18), tpa = ipv4(b, o + 24);
  add(X, n, `Sender MAC address: ${sha}`, o + 8, 6, 'arp.src.hw_mac', sha);
  add(X, n, `Sender IP address: ${spa}`, o + 14, 4, 'arp.src.proto_ipv4', spa);
  add(X, n, `Target MAC address: ${tha}`, o + 18, 6, 'arp.dst.hw_mac', tha);
  add(X, n, `Target IP address: ${tpa}`, o + 24, 4, 'arp.dst.proto_ipv4', tpa);
  if (spa === tpa) { X.info = `Gratuitous ARP for ${spa} (${op === 1 ? 'Request' : 'Reply'})`; reg(X, 'arp.isgratuitous', true); }
  else if (op === 1) X.info = `Who has ${tpa}? Tell ${spa}`;
  else if (op === 2) X.info = `${spa} is at ${sha}`;
  else X.info = `ARP opcode ${op}`;
  X.arp = { op, sha, spa, tha, tpa };
}

// ---------- Layer 3 ----------
const pseudoV4 = (b, o, proto, len) => Uint8Array.from([...b.subarray(o + 12, o + 20), 0, proto, len >> 8, len & 255]);
const pseudoV6 = (b, o, nh, len) => Uint8Array.from([...b.subarray(o + 8, o + 40), len >>> 24, (len >> 16) & 255, (len >> 8) & 255, len & 255, 0, 0, 0, nh]);

function checksumExpected(b, o, n, csOff) {
  const c = b.slice(o, o + n);
  c[csOff] = 0; c[csOff + 1] = 0;
  return checksum(c);
}

function ipv4Layer(X, o, end) {
  const b = X.b;
  need(o, 20, end);
  const ver = b[o] >> 4, ihl = (b[o] & 15) * 4;
  if (ver !== 4) throw new Error(`IPv4 header with version ${ver}`);
  if (ihl < 20) throw new Error(`IPv4 header length ${ihl} is below the minimum of 20`);
  const total = u16(b, o + 2), id = u16(b, o + 4), ff = u16(b, o + 6), ttl = b[o + 8], proto = b[o + 9];
  const src = ipv4(b, o + 12), dst = ipv4(b, o + 16);
  const ipEnd = Math.min(end, total >= ihl ? o + total : end);
  if (total < ihl) X.errors.push(`IPv4 total length ${total} is smaller than header length ${ihl}`);
  if (o + total > end) { X.truncated = true; X.errors.push('Captured data is shorter than the IP total length (packet truncated by snaplen)'); }
  const n = layer(X, 'ip', `${tr('Internet Protocol Version 4')}, Src: ${src}, Dst: ${dst}`, o, ipEnd - o);
  add(X, n, `${bitRow(ver, 0xf, 4)} .... = Version: 4`, o, 1, 'ip.version', 4);
  add(X, n, `.... ${bitRow(ihl / 4, 0xf, 4)} = Header Length: ${ihl} bytes (${ihl / 4})`, o, 1, 'ip.hdr_len', ihl);
  const dscp = b[o + 1] >> 2, ecn = b[o + 1] & 3;
  const d = add(X, n, `Differentiated Services Field: ${hx(b[o + 1], 2)} (DSCP ${dscp}, ECN ${ecn})`, o + 1, 1, 'ip.tos', b[o + 1]);
  add(X, d, `DSCP: ${dscp}`, o + 1, 1, 'ip.dsfield.dscp', dscp);
  add(X, d, `ECN: ${ecn}`, o + 1, 1, 'ip.dsfield.ecn', ecn);
  add(X, n, `Total Length: ${total}`, o + 2, 2, 'ip.len', total);
  add(X, n, `Identification: ${hx(id)} (${id})`, o + 4, 2, 'ip.id', id);
  const fl = add(X, n, `Flags: ${hx(ff >> 13, 2)}${ff & 0x4000 ? ", Don't fragment" : ''}${ff & 0x2000 ? ', More fragments' : ''}`, o + 6, 1, 'ip.flags', ff >> 13);
  add(X, fl, `${bitRow(ff >> 8, 0x80, 8)} = Reserved bit: ${(ff >> 15) & 1 ? 'Set' : 'Not set'}`, o + 6, 1, 'ip.flags.rb', (ff >> 15) & 1);
  add(X, fl, `${bitRow(ff >> 8, 0x40, 8)} = Don't fragment: ${(ff >> 14) & 1 ? 'Set' : 'Not set'}`, o + 6, 1, 'ip.flags.df', (ff >> 14) & 1);
  add(X, fl, `${bitRow(ff >> 8, 0x20, 8)} = More fragments: ${(ff >> 13) & 1 ? 'Set' : 'Not set'}`, o + 6, 1, 'ip.flags.mf', (ff >> 13) & 1);
  const fo = (ff & 0x1fff) * 8;
  add(X, n, `Fragment Offset: ${fo}`, o + 6, 2, 'ip.frag_offset', fo);
  add(X, n, `Time to Live: ${ttl}`, o + 8, 1, 'ip.ttl', ttl);
  add(X, n, `Protocol: ${name(N.IP_PROTOS, proto, String(proto))} (${proto})`, o + 9, 1, 'ip.proto', proto);
  need(o, ihl, end);
  const hstat = checksum(b.subarray(o, o + ihl)) === 0 ? 'Good' : 'Bad';
  const cs = add(X, n, `Header Checksum: ${hx(u16(b, o + 10))} [${hstat === 'Good' ? 'correct' : 'incorrect, should be ' + hx(checksumExpected(b, o, ihl, 10))}]`, o + 10, 2, 'ip.checksum', u16(b, o + 10));
  add(X, cs, `[Header checksum status: ${hstat}]`, o + 10, 2, 'ip.checksum.status', hstat);
  if (hstat === 'Bad') X.errors.push('IPv4 header checksum is wrong');
  add(X, n, `Source Address: ${src}`, o + 12, 4, 'ip.src', src);
  add(X, n, `Destination Address: ${dst}`, o + 16, 4, 'ip.dst', dst);
  reg(X, 'ip.addr', src); reg(X, 'ip.addr', dst);
  if (ihl > 20) add(X, n, `Options: (${ihl - 20} bytes)`, o + 20, ihl - 20, null);
  X.src = src; X.dst = dst;
  X.ip = { v: 4, src, dst, proto, ttl };
  const payload = o + ihl;
  if ((ff & 0x2000) || fo > 0) {
    X.info = `Fragmented IP protocol (proto=${name(N.IP_PROTOS, proto, proto)} ${proto}, off=${fo}, ID=${hx(id)})`;
    X.errors.push('IP fragment: upper layers are not reassembled');
    const f = layer(X, 'data', `Fragment data (${ipEnd - payload} bytes)`, payload, ipEnd - payload);
    f.c = null;
    return;
  }
  transport(X, proto, payload, ipEnd, { v: 4, o });
}

function ipv6Layer(X, o, end) {
  const b = X.b;
  need(o, 40, end);
  if (b[o] >> 4 !== 6) throw new Error('IPv6 header with wrong version');
  const tc = ((b[o] & 15) << 4) | (b[o + 1] >> 4), flow = ((b[o + 1] & 15) << 16) | u16(b, o + 2);
  const plen = u16(b, o + 4);
  let nh = b[o + 6];
  const hop = b[o + 7];
  const src = ipv6(b, o + 8), dst = ipv6(b, o + 24);
  const ipEnd = Math.min(end, o + 40 + plen);
  if (o + 40 + plen > end) { X.truncated = true; X.errors.push('Captured data is shorter than the IPv6 payload length'); }
  const n = layer(X, 'ipv6', `${tr('Internet Protocol Version 6')}, Src: ${src}, Dst: ${dst}`, o, ipEnd - o);
  add(X, n, `0110 .... = Version: 6`, o, 1, 'ipv6.version', 6);
  add(X, n, `Traffic Class: ${hx(tc, 2)}`, o, 2, 'ipv6.tclass', tc);
  add(X, n, `Flow Label: ${hx(flow, 5)}`, o + 1, 3, 'ipv6.flow', flow);
  add(X, n, `Payload Length: ${plen}`, o + 4, 2, 'ipv6.plen', plen);
  add(X, n, `Next Header: ${name(N.IP_PROTOS, nh, nh)} (${nh})`, o + 6, 1, 'ipv6.nxt', nh);
  add(X, n, `Hop Limit: ${hop}`, o + 7, 1, 'ipv6.hlim', hop);
  add(X, n, `Source Address: ${src}`, o + 8, 16, 'ipv6.src', src);
  add(X, n, `Destination Address: ${dst}`, o + 24, 16, 'ipv6.dst', dst);
  reg(X, 'ipv6.addr', src); reg(X, 'ipv6.addr', dst);
  X.src = src; X.dst = dst;
  X.ip = { v: 6, src, dst, proto: nh, ttl: hop };
  let p = o + 40;
  while ([0, 43, 60, 44].includes(nh) && p + 8 <= ipEnd) {
    const next = b[p];
    const hl = nh === 44 ? 8 : (b[p + 1] + 1) * 8;
    const title = { 0: 'Hop-by-Hop Options', 43: 'Routing', 60: 'Destination Options', 44: 'Fragment' }[nh];
    const e = add(X, n, `${title} Header (${hl} bytes), next header ${name(N.IP_PROTOS, next, next)}`, p, Math.min(hl, ipEnd - p), null);
    add(X, e, `Next Header: ${name(N.IP_PROTOS, next, next)} (${next})`, p, 1, null);
    if (nh === 44) {
      const fo = (u16(b, p + 2) >> 3) * 8, mf = u16(b, p + 2) & 1;
      add(X, e, `Offset: ${fo}, More fragments: ${mf}`, p + 2, 2, 'ipv6.fragment.offset', fo);
      if (fo > 0 || mf) {
        X.info = `Fragmented IPv6 payload (off=${fo}, id=${hx(u32(b, p + 4), 8)})`;
        X.errors.push('IPv6 fragment: upper layers are not reassembled');
        const f = layer(X, 'data', `Fragment data (${ipEnd - p - 8} bytes)`, p + 8, ipEnd - p - 8);
        f.c = null;
        return;
      }
    }
    nh = next;
    p += hl;
  }
  X.ip.proto = nh;
  transport(X, nh, p, ipEnd, { v: 6, o });
}

function transport(X, proto, o, end, ip) {
  if (proto === 6) tcpLayer(X, o, end, ip);
  else if (proto === 17) udpLayer(X, o, end, ip);
  else if (proto === 1 && ip.v === 4) icmpLayer(X, o, end);
  else if (proto === 58 && ip.v === 6) icmpv6Layer(X, o, end, ip);
  else unknown(X, o, end, `${name(N.IP_PROTOS, proto, 'IP protocol ' + proto)} payload (not dissected)`);
}

// ---------- ICMP ----------
function icmpLayer(X, o, end) {
  const b = X.b;
  need(o, 4, end);
  const type = b[o], code = b[o + 1];
  const tname = name(N.ICMP_TYPES, type, 'Type ' + type);
  const n = layer(X, 'icmp', 'Internet Control Message Protocol', o, end - o);
  add(X, n, `Type: ${type} (${tname})`, o, 1, 'icmp.type', type);
  add(X, n, `Code: ${code}${type === 3 ? ' (' + name(N.ICMP_UNREACH, code, 'other') + ')' : ''}`, o + 1, 1, 'icmp.code', code);
  const sum = X.truncated ? null : checksum(b.subarray(o, end));
  const stat = sum === null ? 'Unverified' : sum === 0 ? 'Good' : 'Bad';
  const c = add(X, n, `Checksum: ${hx(u16(b, o + 2))} [${stat.toLowerCase()}]`, o + 2, 2, 'icmp.checksum', u16(b, o + 2));
  add(X, c, `[Checksum Status: ${stat}]`, o + 2, 2, 'icmp.checksum.status', stat);
  if (stat === 'Bad') X.errors.push('ICMP checksum is wrong');
  X.info = tname;
  if (type === 0 || type === 8) {
    need(o, 8, end);
    const id = u16(b, o + 4), seq = u16(b, o + 6);
    add(X, n, `Identifier: ${id} (${hx(id)})`, o + 4, 2, 'icmp.ident', id);
    add(X, n, `Sequence Number: ${seq}`, o + 6, 2, 'icmp.seq', seq);
    if (end > o + 8) add(X, n, `Data (${end - o - 8} bytes)`, o + 8, end - o - 8, null);
    X.info = `${tname}  id=${hx(id)}, seq=${seq}, ttl=${X.ip.ttl}`;
  } else if ([3, 4, 5, 11, 12].includes(type)) {
    need(o, 8, end);
    if (type === 3) X.info = `${tname}: ${name(N.ICMP_UNREACH, code, 'code ' + code)}`;
    if (type === 11) X.info = `${tname}: ${code === 0 ? 'in transit' : 'fragment reassembly'}`;
    if (type === 5) add(X, n, `Gateway address: ${ipv4(b, o + 4)}`, o + 4, 4, 'icmp.redir_gw', ipv4(b, o + 4));
    embedded(X, n, o + 8, end);
  } else if (end > o + 4) add(X, n, `Data (${end - o - 4} bytes)`, o + 4, end - o - 4, null);
}
function embedded(X, parent, o, end) {
  const b = X.b;
  if (o + 20 > end || b[o] >> 4 !== 4) { if (end > o) add(X, parent, `Data (${end - o} bytes)`, o, end - o, null); return; }
  const ihl = (b[o] & 15) * 4, proto = b[o + 9];
  const src = ipv4(b, o + 12), dst = ipv4(b, o + 16);
  const e = add(X, parent, `Original packet that triggered this message: ${src} to ${dst}, ${name(N.IP_PROTOS, proto, proto)}`, o, end - o, null);
  add(X, e, `Source: ${src}`, o + 12, 4, 'icmp.orig.src', src);
  add(X, e, `Destination: ${dst}`, o + 16, 4, 'icmp.orig.dst', dst);
  add(X, e, `Protocol: ${name(N.IP_PROTOS, proto, proto)} (${proto})`, o + 9, 1, null);
  if ((proto === 6 || proto === 17) && o + ihl + 4 <= end) {
    add(X, e, `Source port: ${u16(b, o + ihl)}`, o + ihl, 2, 'icmp.orig.srcport', u16(b, o + ihl));
    add(X, e, `Destination port: ${u16(b, o + ihl + 2)}`, o + ihl + 2, 2, 'icmp.orig.dstport', u16(b, o + ihl + 2));
  }
}

function icmpv6Layer(X, o, end, ip) {
  const b = X.b;
  need(o, 4, end);
  const type = b[o], code = b[o + 1];
  const tname = name(N.ICMPV6_TYPES, type, 'Type ' + type);
  const n = layer(X, 'icmpv6', 'Internet Control Message Protocol v6', o, end - o);
  add(X, n, `Type: ${tname} (${type})`, o, 1, 'icmpv6.type', type);
  add(X, n, `Code: ${code}`, o + 1, 1, 'icmpv6.code', code);
  let stat = 'Unverified';
  if (!X.truncated) stat = checksum(pseudoV6(b, ip.o, 58, end - o), b.subarray(o, end)) === 0 ? 'Good' : 'Bad';
  const c = add(X, n, `Checksum: ${hx(u16(b, o + 2))} [${stat.toLowerCase()}]`, o + 2, 2, 'icmpv6.checksum', u16(b, o + 2));
  add(X, c, `[Checksum Status: ${stat}]`, o + 2, 2, 'icmpv6.checksum.status', stat);
  if (stat === 'Bad') X.errors.push('ICMPv6 checksum is wrong');
  X.info = tname;
  if (type === 128 || type === 129) {
    need(o, 8, end);
    const id = u16(b, o + 4), seq = u16(b, o + 6);
    add(X, n, `Identifier: ${hx(id)}`, o + 4, 2, 'icmpv6.echo.identifier', id);
    add(X, n, `Sequence: ${seq}`, o + 6, 2, 'icmpv6.echo.sequence_number', seq);
    X.info = `${tname} id=${hx(id)}, seq=${seq}, hop limit=${b[ip.o + 7]}`;
  } else if (type === 135 || type === 136) {
    need(o, 24, end);
    const tgt = ipv6(b, o + 8);
    if (type === 136) {
      const fl = b[o + 4];
      add(X, n, `Flags: ${hx(fl, 2)} (${[fl & 0x80 ? 'Router' : '', fl & 0x40 ? 'Solicited' : '', fl & 0x20 ? 'Override' : ''].filter(Boolean).join(', ')})`, o + 4, 1, 'icmpv6.nd.na.flag', fl);
    }
    add(X, n, `Target Address: ${tgt}`, o + 8, 16, 'icmpv6.nd.target', tgt);
    let p = o + 24;
    while (p + 8 <= end) {
      const ot = b[p], ol = b[p + 1] * 8;
      if (!ol || p + ol > end) break;
      if ((ot === 1 || ot === 2) && ol === 8) add(X, n, `ICMPv6 Option (${ot === 1 ? 'Source' : 'Target'} link-layer address): ${mac(b, p + 2)}`, p, 8, null);
      else add(X, n, `ICMPv6 Option (type ${ot}, ${ol} bytes)`, p, ol, null);
      p += ol;
    }
    X.info = type === 135 ? `Neighbor Solicitation for ${tgt}` : `Neighbor Advertisement ${tgt}`;
  } else if (end > o + 4) add(X, n, `Body (${end - o - 4} bytes)`, o + 4, end - o - 4, null);
}

// ---------- UDP ----------
function udpLayer(X, o, end, ip) {
  const b = X.b;
  need(o, 8, end);
  const sp = u16(b, o), dp = u16(b, o + 2), len = u16(b, o + 4), cs = u16(b, o + 6);
  const n = layer(X, 'udp', `${tr('User Datagram Protocol')}, Src Port: ${sp}, Dst Port: ${dp}`, o, end - o);
  add(X, n, `Source Port: ${portLabel(sp)}`, o, 2, 'udp.srcport', sp);
  add(X, n, `Destination Port: ${portLabel(dp)}`, o + 2, 2, 'udp.dstport', dp);
  reg(X, 'udp.port', sp); reg(X, 'udp.port', dp);
  add(X, n, `Length: ${len}`, o + 4, 2, 'udp.length', len);
  let stat = 'Unverified';
  if (ip.v === 4 && cs === 0) stat = 'Not present';
  else if (!X.truncated && len === end - o) {
    const pseudo = ip.v === 4 ? pseudoV4(b, ip.o, 17, len) : pseudoV6(b, ip.o, 17, len);
    stat = checksum(pseudo, b.subarray(o, end)) === 0 ? 'Good' : 'Bad';
  }
  const c = add(X, n, `Checksum: ${hx(cs)} [${stat.toLowerCase()}]`, o + 6, 2, 'udp.checksum', cs);
  add(X, c, `[Checksum Status: ${stat}]`, o + 6, 2, 'udp.checksum.status', stat);
  if (stat === 'Bad') X.errors.push('UDP checksum is wrong');
  if (len !== end - o && len >= 8 && !X.truncated) X.errors.push(`UDP length ${len} does not match the ${end - o} bytes present`);
  X.udp = { sp, dp, len: end - o - 8 };
  X.flowKey = `udp|${X.ip.src}|${sp}|${X.ip.dst}|${dp}`;
  X.info = `${sp} \u2192 ${dp} Len=${Math.max(0, end - o - 8)}`;
  const pl = o + 8;
  if (pl >= end) return;
  if (sp === 53 || dp === 53 || sp === 5353 || dp === 5353) dnsLayer(X, pl, end, false);
  else if ((sp === 67 || sp === 68) && (dp === 67 || dp === 68)) dhcpLayer(X, pl, end);
  else { const d = layer(X, 'data', `Data (${end - pl} bytes)`, pl, end - pl); d.c = null; }
}

// ---------- TCP ----------
const TCP_FLAGS = [['cwr', 0x80, 'Congestion Window Reduced'], ['ece', 0x40, 'ECN-Echo'], ['urg', 0x20, 'Urgent'], ['ack', 0x10, 'Acknowledgment'], ['psh', 0x08, 'Push'], ['rst', 0x04, 'Reset'], ['syn', 0x02, 'Syn'], ['fin', 0x01, 'Fin']];
export function tcpFlagNames(f) {
  return TCP_FLAGS.filter(([, m]) => f & m).map(([k]) => k.toUpperCase()).reverse();
}
function tcpLayer(X, o, end, ip) {
  const b = X.b;
  need(o, 20, end);
  const sp = u16(b, o), dp = u16(b, o + 2), seq = u32(b, o + 4), ack = u32(b, o + 8);
  const hl = (b[o + 12] >> 4) * 4, flags = ((b[o + 12] & 1) << 8) | b[o + 13], f8 = flags & 0xff;
  const win = u16(b, o + 14), cs = u16(b, o + 16), urg = u16(b, o + 18);
  if (hl < 20) throw new Error(`TCP header length ${hl} is below the minimum of 20`);
  need(o, hl, end);
  const plen = end - o - hl;
  const n = layer(X, 'tcp', `${tr('Transmission Control Protocol')}, Src Port: ${sp}, Dst Port: ${dp}, Seq: ${seq}, Len: ${plen}`, o, end - o);
  add(X, n, `Source Port: ${portLabel(sp)}`, o, 2, 'tcp.srcport', sp);
  add(X, n, `Destination Port: ${portLabel(dp)}`, o + 2, 2, 'tcp.dstport', dp);
  reg(X, 'tcp.port', sp); reg(X, 'tcp.port', dp);
  add(X, n, `Sequence Number (raw): ${seq}`, o + 4, 4, 'tcp.seq_raw', seq);
  add(X, n, `Acknowledgment Number (raw): ${ack}`, o + 8, 4, 'tcp.ack_raw', ack);
  add(X, n, `${bitRow(hl / 4, 0xf, 4)} .... = Header Length: ${hl} bytes (${hl / 4})`, o + 12, 1, 'tcp.hdr_len', hl);
  const names = tcpFlagNames(f8);
  const fl = add(X, n, `Flags: ${hx(flags, 3)} (${names.join(', ') || 'none'})`, o + 12, 2, 'tcp.flags', flags);
  for (const [k, m, label] of TCP_FLAGS) add(X, fl, `${bitRow(f8, m, 8)} = ${label}: ${f8 & m ? 'Set' : 'Not set'}`, o + 13, 1, `tcp.flags.${k}`, f8 & m ? 1 : 0);
  add(X, n, `Window: ${win}`, o + 14, 2, 'tcp.window_size', win);
  let stat = 'Unverified';
  if (!X.truncated) {
    const pseudo = ip.v === 4 ? pseudoV4(b, ip.o, 6, end - o) : pseudoV6(b, ip.o, 6, end - o);
    stat = checksum(pseudo, b.subarray(o, end)) === 0 ? 'Good' : 'Bad';
  }
  const c = add(X, n, `Checksum: ${hx(cs)} [${stat.toLowerCase()}]`, o + 16, 2, 'tcp.checksum', cs);
  add(X, c, `[Checksum Status: ${stat}]`, o + 16, 2, 'tcp.checksum.status', stat);
  if (stat === 'Bad') X.errors.push('TCP checksum is wrong (captures taken on the sending host often show this because of checksum offload)');
  add(X, n, `Urgent Pointer: ${urg}`, o + 18, 2, 'tcp.urgent_pointer', urg);
  const opts = { mss: null, wscale: null, sackPerm: false, ts: null };
  if (hl > 20) {
    const on = add(X, n, `Options: (${hl - 20} bytes)`, o + 20, hl - 20, null);
    let p = o + 20;
    const oe = o + hl;
    while (p < oe) {
      const k = b[p];
      if (k === 0) { add(X, on, 'TCP Option - End of Option List (EOL)', p, 1, null); break; }
      if (k === 1) { add(X, on, 'TCP Option - No-Operation (NOP)', p, 1, null); p++; continue; }
      const l = b[p + 1];
      if (l < 2 || p + l > oe) { X.errors.push('Malformed TCP option'); break; }
      if (k === 2 && l === 4) { opts.mss = u16(b, p + 2); add(X, on, `TCP Option - Maximum segment size: ${opts.mss} bytes`, p, l, 'tcp.options.mss_val', opts.mss); }
      else if (k === 3 && l === 3) { opts.wscale = b[p + 2]; add(X, on, `TCP Option - Window scale: ${b[p + 2]} (multiply by ${2 ** b[p + 2]})`, p, l, 'tcp.options.wscale.shift', b[p + 2]); }
      else if (k === 4) { opts.sackPerm = true; add(X, on, 'TCP Option - SACK permitted', p, l, 'tcp.options.sack_perm', true); }
      else if (k === 5) add(X, on, `TCP Option - SACK (${(l - 2) / 8} block${(l - 2) / 8 === 1 ? '' : 's'})`, p, l, 'tcp.options.sack', true);
      else if (k === 8 && l === 10) { opts.ts = [u32(b, p + 2), u32(b, p + 6)]; add(X, on, `TCP Option - Timestamps: TSval ${opts.ts[0]}, TSecr ${opts.ts[1]}`, p, l, 'tcp.options.timestamp.tsval', opts.ts[0]); }
      else add(X, on, `TCP Option - kind ${k} (${l} bytes)`, p, l, null);
      p += l;
    }
  }
  X.tcp = { sp, dp, seq, ack, flags: f8, win, len: plen, opts, payloadStart: o + hl, payloadEnd: end };
  X.flowKey = `tcp|${X.ip.src}|${sp}|${X.ip.dst}|${dp}`;
  if (plen > 0) add(X, n, `TCP payload (${plen} bytes)`, o + hl, plen, 'tcp.len', plen);
  else reg(X, 'tcp.len', 0);
  const pl = o + hl;
  if (plen > 0 && !tryApp(X, pl, end, sp, dp)) {
    const d = layer(X, 'data', `Data (${plen} bytes)`, pl, plen);
    d.c = null;
  }
}

function tryApp(X, pl, end, sp, dp) {
  const b = X.b;
  const head = text(b, pl, Math.min(9, end - pl));
  if (/^(GET|POST|PUT|HEAD|DELETE|OPTIONS|PATCH|CONNECT|TRACE) /.test(head) || /^HTTP\/1\.[01] /.test(head)) { httpLayer(X, pl, end); return true; }
  if (end - pl >= 5 && b[pl] >= 20 && b[pl] <= 24 && b[pl + 1] === 3 && b[pl + 2] <= 4 && u16(b, pl + 3) <= 18432) { tlsLayer(X, pl, end); return true; }
  if ((sp === 53 || dp === 53) && end - pl > 14 && u16(b, pl) === end - pl - 2) { dnsLayer(X, pl, end, true); return true; }
  if (sp === 80 || dp === 80 || sp === 8080 || dp === 8080) {
    const d = layer(X, 'http', `Hypertext Transfer Protocol (continuation, ${end - pl} bytes)`, pl, end - pl);
    d.c = null;
    X.info = `Continuation (HTTP body data, ${end - pl} bytes)`;
    X.appProto = 'HTTP';
    return true;
  }
  return false;
}

// ---------- HTTP ----------
function httpLayer(X, o, end) {
  const b = X.b;
  const t = text(b, o, end - o);
  const split = t.indexOf('\r\n\r\n');
  const headEnd = split >= 0 ? split + 4 : t.length;
  const head = t.slice(0, split >= 0 ? split : t.length);
  const lines = head.split('\r\n');
  const isResp = lines[0].startsWith('HTTP/');
  const n = layer(X, 'http', 'Hypertext Transfer Protocol', o, end - o);
  X.appProto = 'HTTP';
  let p = o;
  const l0 = add(X, n, `${lines[0]}\\r\\n`, p, lines[0].length + 2, null);
  const parts = lines[0].split(' ');
  if (isResp) {
    const code = Number(parts[1]);
    const phrase = parts.slice(2).join(' ');
    add(X, l0, `Response Version: ${parts[0]}`, p, parts[0].length, 'http.response.version', parts[0]);
    add(X, l0, `Status Code: ${code}`, p + parts[0].length + 1, 3, 'http.response.code', code);
    add(X, l0, `Response Phrase: ${phrase}`, p + parts[0].length + 5, phrase.length, 'http.response.phrase', phrase);
    reg(X, 'http.response', true);
  } else {
    const uri = parts[1] || '';
    add(X, l0, `Request Method: ${parts[0]}`, p, parts[0].length, 'http.request.method', parts[0]);
    add(X, l0, `Request URI: ${uri}`, p + parts[0].length + 1, uri.length, 'http.request.uri', uri);
    add(X, l0, `Request Version: ${parts[2] || ''}`, p + parts[0].length + 1 + uri.length + 1, (parts[2] || '').length, 'http.request.version', parts[2] || '');
    reg(X, 'http.request', true);
  }
  p += lines[0].length + 2;
  let host = '', ctype = '';
  const keys = { host: 'http.host', 'user-agent': 'http.user_agent', 'content-type': 'http.content_type', 'content-length': 'http.content_length', server: 'http.server', cookie: 'http.cookie', 'set-cookie': 'http.set_cookie', location: 'http.location', connection: 'http.connection', accept: 'http.accept', referer: 'http.referer' };
  for (let i = 1; i < lines.length; i++) {
    const ln = lines[i];
    const ci = ln.indexOf(':');
    const key = ci > 0 ? ln.slice(0, ci).toLowerCase() : '';
    const val = ci > 0 ? ln.slice(ci + 1).trim() : '';
    add(X, n, `${ln}\\r\\n`, p, ln.length + 2, keys[key] || null, key === 'content-length' ? Number(val) : val);
    if (key === 'host') host = val;
    if (key === 'content-type') ctype = val;
    p += ln.length + 2;
  }
  if (split >= 0) add(X, n, '\\r\\n', p, 2, null);
  else add(X, n, '[Headers continue in the next segment]', p, 0, null);
  if (host && !isResp) reg(X, 'http.request.full_uri', `http://${host}${parts[1] || ''}`);
  if (end - o > headEnd) {
    add(X, n, `File Data: ${end - o - headEnd} bytes${ctype ? ' (' + ctype.split(';')[0] + ')' : ''}`, o + headEnd, end - o - headEnd, 'http.file_data', end - o - headEnd);
  }
  X.info = isResp ? `${lines[0]}${ctype ? ' (' + ctype.split(';')[0] + ')' : ''}` : lines[0];
}

// ---------- DNS ----------
function dnsName(b, o, end, base = 0) {
  let p = o, jumped = false, next = o, jumps = 0;
  const out = [];
  for (;;) {
    if (p >= end) throw new Error('short');
    const l = b[p];
    if (l === 0) { if (!jumped) next = p + 1; break; }
    if ((l & 0xc0) === 0xc0) {
      if (p + 1 >= end) throw new Error('short');
      if (!jumped) next = p + 2;
      jumped = true;
      p = base + (((l & 0x3f) << 8) | b[p + 1]);
      if (++jumps > 20) throw new Error('DNS name compression loop');
      continue;
    }
    if (l > 63) throw new Error('bad DNS label length');
    if (p + 1 + l > end) throw new Error('short');
    out.push(text(b, p + 1, l));
    p += 1 + l;
  }
  return { name: out.join('.') || '<Root>', next };
}

function dnsLayer(X, o, end, tcp) {
  const b = X.b;
  const base = tcp ? o + 2 : o;
  need(base, 12, end);
  const n = layer(X, 'dns', tr('Domain Name System'), o, end - o);
  X.appProto = 'DNS';
  if (tcp) add(X, n, `Length: ${u16(b, o)}`, o, 2, null);
  o = base;
  const id = u16(b, o), fl = u16(b, o + 2);
  const qr = fl >> 15, op = (fl >> 11) & 15, aa = (fl >> 10) & 1, tc = (fl >> 9) & 1, rd = (fl >> 8) & 1, ra = (fl >> 7) & 1, rc = fl & 15;
  const qd = u16(b, o + 4), an = u16(b, o + 6), ns = u16(b, o + 8), ar = u16(b, o + 10);
  add(X, n, `Transaction ID: ${hx(id)}`, o, 2, 'dns.id', id);
  const f = add(X, n, `Flags: ${hx(fl)} ${qr ? 'Standard query response' : name(N.DNS_OPCODES, op, 'Query')}, ${name(N.DNS_RCODES, rc, 'rcode ' + rc)}`, o + 2, 2, 'dns.flags', fl);
  add(X, f, `${qr}... .... .... .... = Response: Message is a ${qr ? 'response' : 'query'}`, o + 2, 2, 'dns.flags.response', qr);
  add(X, f, `Opcode: ${name(N.DNS_OPCODES, op, op)} (${op})`, o + 2, 2, 'dns.flags.opcode', op);
  add(X, f, `Authoritative: ${aa ? 'Server is an authority' : 'Not an authority'}`, o + 2, 2, 'dns.flags.authoritative', aa);
  add(X, f, `Truncated: ${tc ? 'Message is truncated' : 'Not truncated'}`, o + 2, 2, 'dns.flags.truncated', tc);
  add(X, f, `Recursion desired: ${rd ? 'Do query recursively' : 'No'}`, o + 2, 2, 'dns.flags.recdesired', rd);
  add(X, f, `Recursion available: ${ra ? 'Server can do recursive queries' : 'No'}`, o + 2, 2, 'dns.flags.recavail', ra);
  add(X, f, `Reply code: ${name(N.DNS_RCODES, rc, rc)} (${rc})`, o + 2, 2, 'dns.flags.rcode', rc);
  add(X, n, `Questions: ${qd}`, o + 4, 2, 'dns.count.queries', qd);
  add(X, n, `Answer RRs: ${an}`, o + 6, 2, 'dns.count.answers', an);
  add(X, n, `Authority RRs: ${ns}`, o + 8, 2, 'dns.count.auth_rr', ns);
  add(X, n, `Additional RRs: ${ar}`, o + 10, 2, 'dns.count.add_rr', ar);
  let p = o + 12;
  let firstQ = null;
  const answers = [];
  try {
    if (qd > 0) {
      const qn = add(X, n, 'Queries', p, 0, null);
      const q0 = p;
      for (let i = 0; i < Math.min(qd, 50); i++) {
        const r = dnsName(b, p, end, o);
        need(r.next, 4, end);
        const type = u16(b, r.next), cls = u16(b, r.next + 2);
        const tn = name(N.DNS_TYPES, type, 'TYPE' + type);
        const q = add(X, qn, `${r.name}: type ${tn}, class ${cls === 1 ? 'IN' : cls}`, p, r.next + 4 - p, null);
        add(X, q, `Name: ${r.name}`, p, r.next - p, 'dns.qry.name', r.name);
        add(X, q, `Type: ${tn} (${type})`, r.next, 2, 'dns.qry.type', type);
        add(X, q, `Class: ${cls === 1 ? 'IN' : cls} (${hx(cls)})`, r.next + 2, 2, 'dns.qry.class', cls);
        if (!firstQ) firstQ = { name: r.name, tn };
        p = r.next + 4;
      }
      qn.n = p - q0;
      qn.l = `Queries (${qd})`;
    }
    for (const [label, cnt] of [['Answers', an], ['Authoritative nameservers', ns], ['Additional records', ar]]) {
      if (!cnt) continue;
      const sec = add(X, n, `${label} (${cnt})`, p, 0, null);
      const s0 = p;
      for (let i = 0; i < Math.min(cnt, 100); i++) {
        const r = dnsName(b, p, end, o);
        need(r.next, 10, end);
        const type = u16(b, r.next), cls = u16(b, r.next + 2), ttl = u32(b, r.next + 4), rl = u16(b, r.next + 8);
        const rd0 = r.next + 10;
        need(rd0, rl, end);
        const tn = name(N.DNS_TYPES, type, 'TYPE' + type);
        let val = '';
        let key = null;
        if (type === 1 && rl === 4) { val = ipv4(b, rd0); key = 'dns.a'; }
        else if (type === 28 && rl === 16) { val = ipv6(b, rd0); key = 'dns.aaaa'; }
        else if (type === 5 || type === 2 || type === 12) { val = dnsName(b, rd0, end, o).name; key = type === 5 ? 'dns.cname' : type === 2 ? 'dns.ns' : 'dns.ptr.domain_name'; }
        else if (type === 15) { val = `${u16(b, rd0)} ${dnsName(b, rd0 + 2, end, o).name}`; key = 'dns.mx.mail_exchange'; }
        else if (type === 16) { let q = rd0; const parts = []; while (q < rd0 + rl) { const l = b[q]; parts.push(text(b, q + 1, l)); q += 1 + l; } val = parts.join(''); key = 'dns.txt'; }
        else if (type === 6) { const m = dnsName(b, rd0, end, o); const rn = dnsName(b, m.next, end, o); val = `${m.name} ${rn.name} serial ${u32(b, rn.next)}`; }
        else if (type === 41) val = 'EDNS0 options';
        else val = `${rl} bytes`;
        const rr = add(X, sec, type === 41 ? '<Root>: type OPT' : `${r.name}: type ${tn}, class ${cls === 1 ? 'IN' : cls}, ${val}`, p, rd0 + rl - p, null);
        add(X, rr, `Name: ${r.name}`, p, r.next - p, 'dns.resp.name', r.name);
        add(X, rr, `Type: ${tn} (${type})`, r.next, 2, 'dns.resp.type', type);
        add(X, rr, `Class: ${cls === 1 ? 'IN' : cls}`, r.next + 2, 2, 'dns.resp.class', cls);
        add(X, rr, `Time to live: ${ttl} (${ttl} seconds)`, r.next + 4, 4, 'dns.resp.ttl', ttl);
        add(X, rr, `Data length: ${rl}`, r.next + 8, 2, 'dns.resp.len', rl);
        add(X, rr, `${type === 1 ? 'Address' : type === 28 ? 'AAAA Address' : 'Data'}: ${val}`, rd0, rl, key, val);
        if (label === 'Answers' && type !== 41) answers.push({ tn, val });
        p = rd0 + rl;
      }
      sec.n = p - s0;
    }
  } catch (e) {
    X.errors.push('DNS record parsing stopped: ' + (e.message === 'short' ? 'ran out of bytes' : e.message));
  }
  const qs = firstQ ? ` ${firstQ.tn} ${firstQ.name}` : '';
  if (!qr) X.info = `${name(N.DNS_OPCODES, op, 'Query')} ${hx(id)}${qs}`;
  else {
    const as = answers.slice(0, 3).map((a) => `${a.tn} ${a.val}`).join(', ');
    X.info = `Standard query response ${hx(id)} ${rc ? name(N.DNS_RCODES, rc, 'rcode ' + rc) : ''}${qs}${as ? ' ' + as : ''}${answers.length > 3 ? ', ...' : ''}`.replace(/\s+/g, ' ');
  }
}

// ---------- DHCP ----------
function dhcpLayer(X, o, end) {
  const b = X.b;
  need(o, 240, end);
  const n = layer(X, 'dhcp', 'Dynamic Host Configuration Protocol', o, end - o);
  X.appProto = 'DHCP';
  const op = b[o], xid = u32(b, o + 4);
  add(X, n, `Message type: ${op === 1 ? 'Boot Request (1)' : 'Boot Reply (2)'}`, o, 1, 'dhcp.op', op);
  add(X, n, `Hardware type: ${b[o + 1] === 1 ? 'Ethernet (0x01)' : b[o + 1]}`, o + 1, 1, null);
  add(X, n, `Hardware address length: ${b[o + 2]}`, o + 2, 1, null);
  add(X, n, `Hops: ${b[o + 3]}`, o + 3, 1, null);
  add(X, n, `Transaction ID: ${hx(xid, 8)}`, o + 4, 4, 'dhcp.xid', xid);
  add(X, n, `Client IP address: ${ipv4(b, o + 12)}`, o + 12, 4, 'dhcp.ip.client', ipv4(b, o + 12));
  add(X, n, `Your (client) IP address: ${ipv4(b, o + 16)}`, o + 16, 4, 'dhcp.ip.your', ipv4(b, o + 16));
  add(X, n, `Next server IP address: ${ipv4(b, o + 20)}`, o + 20, 4, null);
  add(X, n, `Relay agent IP address: ${ipv4(b, o + 24)}`, o + 24, 4, null);
  add(X, n, `Client MAC address: ${mac(b, o + 28)}`, o + 28, 6, 'dhcp.hw.mac_addr', mac(b, o + 28));
  const cookie = u32(b, o + 236);
  add(X, n, `Magic cookie: ${cookie === 0x63825363 ? 'DHCP' : hx(cookie, 8)}`, o + 236, 4, null);
  let p = o + 240, mt = 0;
  const on = add(X, n, 'Options', p, 0, null);
  const p0 = p;
  while (p < end) {
    const k = b[p];
    if (k === 255) { add(X, on, 'Option: (255) End', p, 1, null); p++; break; }
    if (k === 0) { p++; continue; }
    if (p + 1 >= end) break;
    const l = b[p + 1];
    if (p + 2 + l > end) break;
    const v = p + 2;
    let label = `Option: (${k}) ${l} bytes`, key = null, val = null;
    if (k === 53) { mt = b[v]; label = `Option: (53) DHCP Message Type (${name(N.DHCP_TYPES, mt, mt)})`; key = 'dhcp.option.dhcp'; val = mt; }
    else if (k === 1) label = `Option: (1) Subnet Mask (${ipv4(b, v)})`;
    else if (k === 3) { label = `Option: (3) Router (${ipv4(b, v)})`; key = 'dhcp.option.router'; val = ipv4(b, v); }
    else if (k === 6) label = `Option: (6) Domain Name Server (${Array.from({ length: l / 4 }, (_, i) => ipv4(b, v + i * 4)).join(', ')})`;
    else if (k === 12) { label = `Option: (12) Host Name (${text(b, v, l)})`; key = 'dhcp.option.hostname'; val = text(b, v, l); }
    else if (k === 50) { label = `Option: (50) Requested IP Address (${ipv4(b, v)})`; key = 'dhcp.option.requested_ip_address'; val = ipv4(b, v); }
    else if (k === 51) label = `Option: (51) IP Address Lease Time (${u32(b, v)} seconds)`;
    else if (k === 54) { label = `Option: (54) DHCP Server Identifier (${ipv4(b, v)})`; key = 'dhcp.option.dhcp_server_id'; val = ipv4(b, v); }
    else if (k === 55) label = `Option: (55) Parameter Request List (${l} items)`;
    add(X, on, label, p, 2 + l, key, val);
    p += 2 + l;
  }
  on.n = p - p0;
  X.info = `DHCP ${name(N.DHCP_TYPES, mt, 'message')} - Transaction ID ${hx(xid, 8)}`;
}

// ---------- TLS ----------
const TLS_VER = (v) => N.TLS_VERSIONS[v] || hx(v);

function tlsLayer(X, o, end) {
  const b = X.b;
  const n = layer(X, 'tls', 'Transport Layer Security', o, end - o);
  X.appProto = 'TLS';
  const infos = [];
  let p = o;
  while (p + 5 <= end) {
    const ct = b[p], ver = u16(b, p + 1), rl = u16(b, p + 3);
    if (ct < 20 || ct > 24 || b[p + 1] !== 3) break;
    const avail = Math.min(rl, end - p - 5);
    const partial = rl > end - p - 5;
    const rec = add(X, n, `${TLS_VER(ver)} Record Layer: ${name(N.TLS_CONTENT, ct, ct)}${partial ? ' (continues in next segment)' : ''}`, p, 5 + avail, null);
    add(X, rec, `Content Type: ${name(N.TLS_CONTENT, ct, ct)} (${ct})`, p, 1, 'tls.record.content_type', ct);
    add(X, rec, `Version: ${TLS_VER(ver)} (${hx(ver)})`, p + 1, 2, 'tls.record.version', ver);
    add(X, rec, `Length: ${rl}`, p + 3, 2, 'tls.record.length', rl);
    if (ct === 22) {
      let q = p + 5;
      const re = p + 5 + avail;
      let any = false;
      while (q + 4 <= re) {
        const ht = b[q], hl = u24(b, q + 1);
        if (!N.TLS_HANDSHAKE[ht] || q + 4 + hl > p + 5 + rl) break;
        any = true;
        const hlen = Math.min(hl, re - q - 4);
        const hn = add(X, rec, `Handshake Protocol: ${N.TLS_HANDSHAKE[ht]}`, q, 4 + hlen, null);
        add(X, hn, `Handshake Type: ${N.TLS_HANDSHAKE[ht]} (${ht})`, q, 1, 'tls.handshake.type', ht);
        add(X, hn, `Length: ${hl}`, q + 1, 3, 'tls.handshake.length', hl);
        infos.push(N.TLS_HANDSHAKE[ht]);
        try {
          if (hlen === hl) {
            if (ht === 1) clientHello(X, hn, q + 4, q + 4 + hl);
            else if (ht === 2) serverHello(X, hn, q + 4, q + 4 + hl);
            else if (ht === 11) certificateMsg(X, hn, q + 4, q + 4 + hl);
          }
        } catch (e) {
          X.errors.push('TLS handshake parsing stopped: ' + (e.message === 'short' ? 'ran out of bytes' : e.message));
        }
        q += 4 + hl;
      }
      if (!any) {
        add(X, rec, `Encrypted Handshake Message (${avail} bytes)`, p + 5, avail, null);
        infos.push('Encrypted Handshake Message');
      }
    } else if (ct === 23) {
      add(X, rec, `Encrypted Application Data: ${hexStr(b, p + 5, Math.min(avail, 16))}${avail > 16 ? '...' : ''}`, p + 5, avail, null);
      infos.push('Application Data');
    } else if (ct === 20) {
      add(X, rec, 'Change Cipher Spec Message', p + 5, avail, null);
      infos.push('Change Cipher Spec');
    } else if (ct === 21) {
      if (rl === 2 && avail === 2) {
        add(X, rec, `Alert Message: Level ${b[p + 5] === 2 ? 'Fatal' : 'Warning'} (${b[p + 5]}), Description: ${name(N.TLS_ALERTS, b[p + 6], b[p + 6])}`, p + 5, 2, 'tls.alert_message.desc', b[p + 6]);
        infos.push(`Alert (${b[p + 5] === 2 ? 'Fatal' : 'Warning'}, ${name(N.TLS_ALERTS, b[p + 6], b[p + 6])})`);
      } else { add(X, rec, 'Encrypted Alert', p + 5, avail, null); infos.push('Encrypted Alert'); }
    }
    p += 5 + avail;
    if (partial) break;
  }
  if (p < end) add(X, n, `Remaining bytes (${end - p}) belong to a record continued in another segment`, p, end - p, null);
  X.info = infos.length ? infos.join(', ') : 'Continuation data';
}

function clientHello(X, n, o, end) {
  const b = X.b;
  const ver = u16(b, o);
  add(X, n, `Version: ${TLS_VER(ver)} (${hx(ver)})`, o, 2, 'tls.handshake.version', ver);
  add(X, n, `Random: ${hexStr(b, o + 2, 32)}`, o + 2, 32, null);
  let p = o + 34;
  const sl = b[p];
  add(X, n, `Session ID Length: ${sl}`, p, 1, null);
  if (sl) add(X, n, `Session ID: ${hexStr(b, p + 1, sl)}`, p + 1, sl, null);
  p += 1 + sl;
  const cl = u16(b, p);
  const cn = add(X, n, `Cipher Suites (${cl / 2} suites)`, p, 2 + cl, null);
  add(X, cn, `Cipher Suites Length: ${cl}`, p, 2, null);
  for (let i = 0; i < cl; i += 2) {
    const c = u16(b, p + 2 + i);
    add(X, cn, `Cipher Suite: ${N.TLS_CIPHERS[c] || 'Unknown / GREASE'} (${hx(c)})`, p + 2 + i, 2, 'tls.handshake.ciphersuite', c);
  }
  p += 2 + cl;
  const cm = b[p];
  add(X, n, `Compression Methods Length: ${cm}`, p, 1, null);
  p += 1 + cm;
  if (p + 2 <= end) extensions(X, n, p, end, true);
}
function serverHello(X, n, o, end) {
  const b = X.b;
  const ver = u16(b, o);
  add(X, n, `Version: ${TLS_VER(ver)} (${hx(ver)})`, o, 2, 'tls.handshake.version', ver);
  add(X, n, `Random: ${hexStr(b, o + 2, 32)}`, o + 2, 32, null);
  let p = o + 34;
  const sl = b[p];
  add(X, n, `Session ID Length: ${sl}`, p, 1, null);
  if (sl) add(X, n, `Session ID: ${hexStr(b, p + 1, sl)}`, p + 1, sl, null);
  p += 1 + sl;
  const c = u16(b, p);
  add(X, n, `Cipher Suite: ${N.TLS_CIPHERS[c] || 'Unknown'} (${hx(c)})`, p, 2, 'tls.handshake.ciphersuite', c);
  add(X, n, `Compression Method: ${b[p + 2] === 0 ? 'null' : b[p + 2]} (${b[p + 2]})`, p + 2, 1, null);
  p += 3;
  if (p + 2 <= end) extensions(X, n, p, end, false);
}
function certificateMsg(X, n, o, end) {
  const b = X.b;
  let p = o;
  if (b[p] === 0 && u24(b, p + 1) + 4 === end - o) p += 1;
  const tl = u24(b, p);
  add(X, n, `Certificates Length: ${tl}`, p, 3, null);
  p += 3;
  let i = 0;
  const stop = Math.min(end, p + tl);
  while (p + 3 <= stop) {
    const cl = u24(b, p);
    add(X, n, `Certificate ${++i} (${cl} bytes, DER, not parsed by this viewer)`, p, Math.min(3 + cl, end - p), null);
    p += 3 + cl;
  }
}
function extensions(X, n, o, end, client) {
  const b = X.b;
  const tl = u16(b, o);
  add(X, n, `Extensions Length: ${tl}`, o, 2, null);
  let p = o + 2;
  const stop = Math.min(end, o + 2 + tl);
  while (p + 4 <= stop) {
    const t = u16(b, p), l = u16(b, p + 2);
    const v = p + 4;
    if (v + l > stop) break;
    const tn = N.TLS_EXT[t] || `type ${t}`;
    const ex = add(X, n, `Extension: ${tn} (len=${l})`, p, 4 + l, 'tls.handshake.extension.type', t);
    if (t === 0 && client && l >= 5) {
      const nl = u16(b, v + 3);
      const sni = text(b, v + 5, nl);
      add(X, ex, `Server Name: ${sni}`, v + 5, nl, 'tls.handshake.extensions_server_name', sni);
    } else if (t === 16 && l >= 3) {
      let q = v + 2;
      const names = [];
      while (q < v + l) { const nl = b[q]; names.push(text(b, q + 1, nl)); q += 1 + nl; }
      add(X, ex, `ALPN: ${names.join(', ')}`, v + 2, l - 2, 'tls.handshake.extensions_alpn_str', names.join(','));
    } else if (t === 43) {
      if (client) {
        const vl = b[v];
        const vs = [];
        for (let i = 0; i < vl; i += 2) vs.push(TLS_VER(u16(b, v + 1 + i)));
        add(X, ex, `Supported Versions: ${vs.join(', ')}`, v, l, 'tls.handshake.extensions.supported_version', u16(b, v + 1));
      } else {
        add(X, ex, `Selected version: ${TLS_VER(u16(b, v))}`, v, 2, 'tls.handshake.extensions.supported_version', u16(b, v));
      }
    } else if (t === 10 && client) {
      const gl = u16(b, v);
      const gs = [];
      for (let i = 0; i < gl; i += 2) gs.push(N.TLS_GROUPS[u16(b, v + 2 + i)] || hx(u16(b, v + 2 + i)));
      add(X, ex, `Supported Groups: ${gs.join(', ')}`, v + 2, gl, null);
    } else if (t === 51) {
      add(X, ex, client ? 'Key Share (client public keys)' : `Key Share: group ${N.TLS_GROUPS[u16(b, v)] || u16(b, v)}`, v, l, null);
    }
    p += 4 + l;
  }
}
