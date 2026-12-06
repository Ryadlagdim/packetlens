// pcap and pcapng reading, plus a classic pcap writer.
import { concat } from './util.js';

export class PcapError extends Error {}

function readerFor(le) {
  return {
    u16: (b, o) => (le ? b[o] | (b[o + 1] << 8) : (b[o] << 8) | b[o + 1]),
    u32: (b, o) => (le ? (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16)) + b[o + 3] * 16777216 : b[o] * 16777216 + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3])),
  };
}

export function detectFormat(b) {
  if (b.length < 4) return null;
  const m = (b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]) >>> 0;
  if (m === 0xa1b2c3d4) return { kind: 'pcap', le: false, nano: false };
  if (m === 0xd4c3b2a1) return { kind: 'pcap', le: true, nano: false };
  if (m === 0xa1b23c4d) return { kind: 'pcap', le: false, nano: true };
  if (m === 0x4d3cb2a1) return { kind: 'pcap', le: true, nano: true };
  if (m === 0x0a0d0d0a) return { kind: 'pcapng' };
  return null;
}

export function parseCapture(b) {
  if (b.length >= 2 && b[0] === 0x1f && b[1] === 0x8b) throw new PcapError('This file is gzip-compressed. Decompress it first (gunzip) and open the .pcap inside.');
  const f = detectFormat(b);
  if (!f) throw new PcapError('Not a pcap or pcapng file (unknown magic number).');
  return f.kind === 'pcap' ? parsePcap(b, f) : parsePcapng(b);
}

function parsePcap(b, f) {
  const r = readerFor(f.le);
  if (b.length < 24) throw new PcapError('pcap file is truncated (shorter than the 24 byte header).');
  const linktype = r.u32(b, 20) & 0xfffffff;
  const snaplen = r.u32(b, 16);
  const packets = [];
  const notes = [];
  let o = 24;
  while (o + 16 <= b.length) {
    const sec = r.u32(b, o), frac = r.u32(b, o + 4), caplen = r.u32(b, o + 8), origlen = r.u32(b, o + 12);
    o += 16;
    if (caplen > 0x4000000 || o + caplen > b.length) {
      notes.push(`Capture ends with a truncated packet record (packet ${packets.length + 1}); it was skipped.`);
      o = b.length;
      break;
    }
    packets.push({ ts: sec + frac / (f.nano ? 1e9 : 1e6), caplen, origlen, data: b.slice(o, o + caplen), linktype });
    o += caplen;
  }
  if (o < b.length) notes.push('Trailing bytes after the last packet record were ignored.');
  return { format: f.nano ? 'pcap (nanosecond)' : 'pcap', linktype, snaplen, packets, notes };
}

function parsePcapng(b) {
  let le = true, r = readerFor(true);
  const ifaces = [];
  const packets = [];
  const notes = [];
  let o = 0;
  while (o + 12 <= b.length) {
    if (b[o] === 0x0a && b[o + 1] === 0x0d && b[o + 2] === 0x0d && b[o + 3] === 0x0a) {
      const bom = (b[o + 8] << 24 | b[o + 9] << 16 | b[o + 10] << 8 | b[o + 11]) >>> 0;
      if (bom === 0x1a2b3c4d) le = false; else if (bom === 0x4d3c2b1a) le = true; else throw new PcapError('pcapng section header has a bad byte-order magic.');
      r = readerFor(le);
      ifaces.length = 0;
    }
    const type = r.u32(b, o), len = r.u32(b, o + 4);
    if (len < 12 || len % 4 || o + len > b.length) {
      notes.push('Capture ends with a truncated pcapng block; it was ignored.');
      break;
    }
    const body = o + 8;
    if (type === 1) {
      let tsres = 1e-6;
      let p = body + 8;
      while (p + 4 <= o + len - 4) {
        const code = r.u16(b, p), l = r.u16(b, p + 2);
        if (code === 0) break;
        if (code === 9 && l >= 1) {
          const v = b[p + 4];
          tsres = v & 0x80 ? 2 ** -(v & 0x7f) : 10 ** -v;
        }
        p += 4 + ((l + 3) & ~3);
      }
      ifaces.push({ linktype: r.u16(b, body), snaplen: r.u32(b, body + 4), tsres });
    } else if (type === 6) {
      const ifid = r.u32(b, body);
      const hi = r.u32(b, body + 4), lo = r.u32(b, body + 8);
      const caplen = r.u32(b, body + 12), origlen = r.u32(b, body + 16);
      const itf = ifaces[ifid] || { linktype: 1, tsres: 1e-6 };
      if (body + 20 + caplen <= o + len) {
        packets.push({ ts: (hi * 4294967296 + lo) * itf.tsres, caplen, origlen, data: b.slice(body + 20, body + 20 + caplen), linktype: itf.linktype, iface: ifid });
      }
    } else if (type === 3) {
      const origlen = r.u32(b, body);
      const itf = ifaces[0] || { linktype: 1 };
      const caplen = Math.min(origlen, len - 16);
      packets.push({ ts: 0, caplen, origlen, data: b.slice(body + 4, body + 4 + caplen), linktype: itf.linktype, iface: 0 });
    } else if (type === 2) {
      notes.push('Obsolete pcapng packet blocks are not supported and were skipped.');
    }
    o += len;
  }
  const lts = new Set(ifaces.map((i) => i.linktype));
  if (lts.size > 1) notes.push('This capture mixes several link types; each packet is decoded using its own interface.');
  return { format: 'pcapng', linktype: ifaces[0] ? ifaces[0].linktype : 1, snaplen: 0, packets, notes };
}

export function writePcap(packets, linktype = 1) {
  const head = new Uint8Array(24);
  const dv = new DataView(head.buffer);
  dv.setUint32(0, 0xa1b2c3d4, true);
  dv.setUint16(4, 2, true);
  dv.setUint16(6, 4, true);
  dv.setUint32(16, 65535, true);
  dv.setUint32(20, linktype, true);
  const parts = [head];
  for (const p of packets) {
    const h = new Uint8Array(16);
    const d = new DataView(h.buffer);
    const sec = Math.floor(p.ts || 0);
    d.setUint32(0, sec, true);
    d.setUint32(4, Math.min(999999, Math.round(((p.ts || 0) - sec) * 1e6)), true);
    d.setUint32(8, p.data.length, true);
    d.setUint32(12, p.origlen || p.data.length, true);
    parts.push(h, p.data);
  }
  return concat(...parts);
}
