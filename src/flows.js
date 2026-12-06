// Capture-level analysis: frame numbers, streams, relative TCP sequence numbers,
// retransmission hints, statistics and "follow stream".
import { dissect, KNOWN_FIELDS, tcpFlagNames } from './dissect.js';
import { ascii } from './util.js';

function regField(d, key, val) {
  KNOWN_FIELDS.add(key);
  (d.fields[key] || (d.fields[key] = [])).push(val);
}
const find = (nodes, proto) => nodes.find((n) => n.proto === proto);

export function analyzeCapture(cap) {
  const packets = [];
  const streams = [];
  const byKey = new Map();
  const t0 = cap.packets.length ? cap.packets[0].ts : 0;
  let prevTs = t0;
  cap.packets.forEach((raw, i) => {
    const d = dissect(raw.data, raw.linktype ?? cap.linktype ?? 1);
    d.index = i;
    d.number = i + 1;
    d.ts = raw.ts;
    d.rel = raw.ts - t0;
    d.raw = raw.data;
    d.note = raw.note || '';
    d.linktype = raw.linktype ?? cap.linktype ?? 1;
    d.origlen = raw.origlen || raw.data.length;
    d.fields['frame.len'] = [d.origlen];
    regField(d, 'frame.number', i + 1);
    regField(d, 'frame.cap_len', raw.data.length);
    regField(d, 'frame.time_relative', d.rel);
    regField(d, 'frame.time_delta', raw.ts - prevTs);
    regField(d, 'frame.protocols', d.protocols.join(':'));
    if (d.origlen > raw.data.length) d.errors.push(`Packet truncated by the capture: ${raw.data.length} of ${d.origlen} bytes were saved`);
    const frame = {
      l: `Frame ${i + 1}: ${d.origlen} bytes on wire (${d.origlen * 8} bits), ${raw.data.length} bytes captured (${raw.data.length * 8} bits)`,
      o: 0, n: raw.data.length, k: null, v: null, proto: 'frame',
      c: [
        { l: `Frame Number: ${i + 1}`, o: 0, n: 0, k: 'frame.number', c: null },
        { l: `Arrival time offset: ${d.rel.toFixed(6)} seconds since first frame`, o: 0, n: 0, k: 'frame.time_relative', c: null },
        { l: `Time since previous frame: ${(raw.ts - prevTs).toFixed(6)} seconds`, o: 0, n: 0, k: 'frame.time_delta', c: null },
        { l: `Frame Length: ${d.origlen} bytes`, o: 0, n: 0, k: 'frame.len', c: null },
        { l: `Capture Length: ${raw.data.length} bytes`, o: 0, n: 0, k: 'frame.cap_len', c: null },
        { l: `Protocols in frame: ${d.protocols.join(':')}`, o: 0, n: 0, k: 'frame.protocols', c: null },
      ],
    };
    d.tree.unshift(frame);
    prevTs = raw.ts;

    if (d.flowKey) {
      const parts = d.flowKey.split('|');
      const proto = parts[0];
      const a = `${parts[1]}:${parts[2]}`, b = `${parts[3]}:${parts[4]}`;
      const key = proto + '|' + (a < b ? `${a}|${b}` : `${b}|${a}`);
      let s = byKey.get(key);
      if (!s) {
        s = { id: streams.filter((x) => x.proto === proto).length, proto, a, b, client: a, packets: [], bytes: 0, dir: {}, first: raw.ts, last: raw.ts, hasSyn: false };
        byKey.set(key, s);
        streams.push(s);
      }
      s.packets.push(i);
      s.bytes += d.origlen;
      s.last = raw.ts;
      d.stream = s;
      const dirIdx = a === s.client ? 0 : 1;
      d.dir = dirIdx;
      regField(d, proto === 'tcp' ? 'tcp.stream' : 'udp.stream', s.id);
      if (proto === 'tcp' && d.tcp) tcpAnalysis(d, s, dirIdx);
    }
    packets.push(d);
  });
  for (const d of packets) finalizeInfo(d);
  return { packets, streams, format: cap.format, notes: cap.notes || [] };
}

function tcpAnalysis(d, s, dirIdx) {
  const t = d.tcp;
  const syn = t.flags & 2, ack = t.flags & 16;
  if (syn && !(ack) && s.packets.length >= 1 && s.client !== `${d.ip.src}:${t.sp}`) {
    s.client = `${d.ip.src}:${t.sp}`;
  }
  if (syn && !ack && !s.hasSyn) { s.hasSyn = true; s.client = `${d.ip.src}:${t.sp}`; d.dir = 0; }
  d.dir = `${d.ip.src}:${t.sp}` === s.client ? 0 : 1;
  const me = s.dir[d.dir] || (s.dir[d.dir] = { isn: null, next: null });
  const other = s.dir[1 - d.dir];
  if (me.isn === null) { me.isn = t.seq; me.next = (t.seq + (syn ? 1 : 0) + t.len) >>> 0; me.first = true; }
  const rel = (t.seq - me.isn) >>> 0;
  const relAck = ack && other && other.isn !== null ? (t.ack - other.isn) >>> 0 : null;
  d.rel_tcp = { seq: rel, ack: relAck };
  let retrans = false;
  if (!me.first || me.next !== null) {
    if (t.len > 0 && me.maxSeq !== undefined && ((t.seq + t.len) >>> 0) <= me.maxSeq && !me.first) retrans = true;
  }
  const endSeq = (t.seq + t.len + (syn ? 1 : 0) + (t.flags & 1 ? 1 : 0)) >>> 0;
  if (me.maxSeq === undefined || endSeq > me.maxSeq || endSeq - me.maxSeq > 0x80000000) me.maxSeq = endSeq;
  me.first = false;
  d.retrans = retrans;
  regField(d, 'tcp.seq', rel);
  if (relAck !== null) regField(d, 'tcp.ack', relAck);
  if (retrans) { regField(d, 'tcp.analysis.retransmission', true); d.errors.push('Looks like a TCP retransmission (data already seen in this direction)'); }
  const tcp = find(d.tree, 'tcp');
  if (tcp) {
    const extra = [{ l: `[Stream index: ${s.id}]`, o: tcp.o, n: 0, k: 'tcp.stream', c: null }];
    extra.push({ l: `Sequence Number: ${rel} (relative sequence number)`, o: tcp.o + 4, n: 4, k: 'tcp.seq', c: null });
    if (relAck !== null) extra.push({ l: `Acknowledgment Number: ${relAck} (relative ack number)`, o: tcp.o + 8, n: 4, k: 'tcp.ack', c: null });
    else if (ack) extra.push({ l: `Acknowledgment Number: ${t.ack} (raw; other direction not seen)`, o: tcp.o + 8, n: 4, k: 'tcp.ack', c: null });
    extra.push({ l: `[Next Sequence Number: ${(rel + t.len + (syn ? 1 : 0) + (t.flags & 1 ? 1 : 0)) >>> 0}]`, o: tcp.o + 4, n: 4, k: null, c: null });
    if (retrans) extra.push({ l: '[TCP Analysis Flags: This frame is a (suspected) retransmission]', o: tcp.o + 4, n: 4, k: 'tcp.analysis.retransmission', c: null });
    tcp.c.splice(2, 0, ...extra);
  }
}

function finalizeInfo(d) {
  if (d.tcp && !d.info) {
    const t = d.tcp;
    const names = tcpFlagNames(t.flags);
    const parts = [`${t.sp} \u2192 ${t.dp} [${names.join(', ') || 'no flags'}]`];
    if (d.rel_tcp) {
      parts.push(`Seq=${d.rel_tcp.seq}`);
      if (t.flags & 16) parts.push(`Ack=${d.rel_tcp.ack !== null ? d.rel_tcp.ack : t.ack}`);
    }
    parts.push(`Win=${t.win}`, `Len=${t.len}`);
    if (t.opts.mss) parts.push(`MSS=${t.opts.mss}`);
    if (t.opts.wscale !== null) parts.push(`WS=${2 ** t.opts.wscale}`);
    if (t.opts.sackPerm) parts.push('SACK_PERM');
    d.info = parts.join(' ');
  }
  if (d.retrans) d.info = '[TCP Retransmission] ' + (d.info || '');
  if (!d.info) d.info = d.proto;
  d.protoLabel = d.proto === 'data' ? 'Data' : { eth: 'Ethernet', ip: 'IPv4', ipv6: 'IPv6', arp: 'ARP', icmp: 'ICMP', icmpv6: 'ICMPv6', tcp: 'TCP', udp: 'UDP', sll: 'SLL', null: 'Loopback' }[d.proto] || d.proto;
}

export function protocolStats(packets) {
  const map = new Map();
  for (const d of packets) {
    const chain = d.protocols.filter((p) => p !== 'data');
    map.set(chain.join(':') || 'unknown', (map.get(chain.join(':') || 'unknown') || 0) + 1);
  }
  const labels = { eth: 'Ethernet', ip: 'IPv4', ipv6: 'IPv6', arp: 'ARP', icmp: 'ICMP', icmpv6: 'ICMPv6', tcp: 'TCP', udp: 'UDP', dns: 'DNS', http: 'HTTP', tls: 'TLS', dhcp: 'DHCP', vlan: 'VLAN', sll: 'SLL', null: 'Loopback' };
  const count = new Map();
  for (const [chain, n] of map) {
    const ps = chain.split(':');
    for (let i = 0; i < ps.length; i++) {
      const k = ps.slice(0, i + 1).join(':');
      count.set(k, (count.get(k) || 0) + n);
    }
  }
  return Array.from(count, ([k, n]) => ({ path: k, depth: k.split(':').length - 1, label: labels[k.split(':').pop()] || k.split(':').pop(), packets: n, pct: packets.length ? (n / packets.length) * 100 : 0 })).sort((a, b) => a.path.localeCompare(b.path));
}

export function conversationTable(streams) {
  return streams.map((s) => ({ proto: s.proto.toUpperCase(), id: s.id, a: s.a, b: s.b, packets: s.packets.length, bytes: s.bytes, duration: s.last - s.first }));
}

export function ioGraph(packets, buckets = 40) {
  if (!packets.length) return [];
  const span = packets[packets.length - 1].rel || 0;
  const w = span > 0 ? span / buckets : 1;
  const out = Array.from({ length: span > 0 ? buckets : 1 }, (_, i) => ({ t: i * w, n: 0 }));
  for (const d of packets) out[Math.min(out.length - 1, w ? Math.floor(d.rel / w) : 0)].n++;
  return out;
}

export function followStream(stream, packets) {
  const segs = [];
  for (const i of stream.packets) {
    const d = packets[i];
    if (!d.tcp || d.tcp.len <= 0 || d.retrans) continue;
    const data = d.raw.subarray(d.tcp.payloadStart, d.tcp.payloadEnd);
    const last = segs[segs.length - 1];
    if (last && last.dir === d.dir) last.parts.push(data); else segs.push({ dir: d.dir, parts: [data] });
  }
  return segs.map((s) => {
    const n = s.parts.reduce((a, p) => a + p.length, 0);
    const buf = new Uint8Array(n);
    let o = 0;
    for (const p of s.parts) { buf.set(p, o); o += p.length; }
    return { dir: s.dir, data: buf, text: ascii2(buf) };
  });
}
function ascii2(b) {
  let s = '';
  for (let i = 0; i < b.length; i++) {
    const c = b[i];
    s += c === 10 || c === 13 || c === 9 || (c >= 32 && c < 127) ? String.fromCharCode(c) : '.';
  }
  return s;
}
export { ascii };
