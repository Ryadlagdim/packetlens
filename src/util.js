// Byte helpers shared by the parser, dissector and packet builder.
export const hex2 = (n) => (n & 255).toString(16).padStart(2, '0');
export const u8 = (b, o) => b[o];
export const u16 = (b, o) => (b[o] << 8) | b[o + 1];
export const u32 = (b, o) => b[o] * 16777216 + (b[o + 1] << 16) + (b[o + 2] << 8) + b[o + 3];
export const u24 = (b, o) => (b[o] << 16) | (b[o + 1] << 8) | b[o + 2];
export const ipv4 = (b, o) => `${b[o]}.${b[o + 1]}.${b[o + 2]}.${b[o + 3]}`;
export const mac = (b, o) => Array.from(b.subarray(o, o + 6), hex2).join(':');
export function ipv6(b, o) {
  const g = [];
  for (let i = 0; i < 8; i++) g.push(u16(b, o + i * 2));
  let bestS = -1, bestL = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i++; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j++;
    if (j - i > bestL) { bestS = i; bestL = j - i; }
    i = j;
  }
  if (bestL < 2) return g.map((x) => x.toString(16)).join(':');
  const left = g.slice(0, bestS).map((x) => x.toString(16)).join(':');
  const right = g.slice(bestS + bestL).map((x) => x.toString(16)).join(':');
  return `${left}::${right}`;
}
export function ascii(b, o, n) {
  let s = '';
  for (let i = o; i < o + n && i < b.length; i++) {
    const c = b[i];
    s += c >= 32 && c < 127 ? String.fromCharCode(c) : '.';
  }
  return s;
}
export function text(b, o, n) {
  let s = '';
  for (let i = o; i < o + n && i < b.length; i++) s += String.fromCharCode(b[i]);
  return s;
}
export const hexStr = (b, o = 0, n = b.length - o) => Array.from(b.subarray(o, o + n), hex2).join('');
export function concat(...arrs) {
  let n = 0;
  for (const a of arrs) n += a.length;
  const out = new Uint8Array(n);
  let p = 0;
  for (const a of arrs) { out.set(a, p); p += a.length; }
  return out;
}
export const enc = (s) => Uint8Array.from(s, (c) => c.charCodeAt(0) & 255);
export function utf8(s) { return new TextEncoder().encode(s); }

// Internet checksum (RFC 1071) over several byte arrays treated as one stream.
export function checksum(...parts) {
  let sum = 0, odd = false, carry = 0;
  for (const p of parts) {
    for (let i = 0; i < p.length; i++) {
      if (odd) { sum += carry | p[i]; odd = false; } else { carry = p[i] << 8; odd = true; }
    }
  }
  if (odd) sum += carry;
  while (sum > 0xffff) sum = (sum & 0xffff) + (sum >>> 16);
  return (~sum) & 0xffff;
}

export function parseIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s).trim());
  if (!m) throw new Error(`Invalid IPv4 address: ${s}`);
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) throw new Error(`Invalid IPv4 address: ${s}`);
  return Uint8Array.from(o);
}
export function parseIPv6(s) {
  s = String(s).trim();
  if (!/^[0-9a-fA-F:.]+$/.test(s) || !s.includes(':')) throw new Error(`Invalid IPv6 address: ${s}`);
  let tail4 = null;
  const dot = s.lastIndexOf('.');
  if (dot >= 0) {
    const c = s.lastIndexOf(':');
    tail4 = parseIPv4(s.slice(c + 1));
    s = s.slice(0, c + 1) + '0:0';
  }
  const parts = s.split('::');
  if (parts.length > 2) throw new Error(`Invalid IPv6 address: ${s}`);
  const head = parts[0] ? parts[0].split(':') : [];
  const tail = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  const fill = 8 - head.length - tail.length;
  if ((parts.length === 1 && fill !== 0) || fill < 0 || (parts.length === 2 && fill < 1)) throw new Error(`Invalid IPv6 address: ${s}`);
  const groups = [...head, ...Array(parts.length === 2 ? fill : 0).fill('0'), ...tail].map((g) => {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) throw new Error(`Invalid IPv6 address: ${s}`);
    return parseInt(g, 16);
  });
  const out = new Uint8Array(16);
  groups.forEach((g, i) => { out[i * 2] = g >> 8; out[i * 2 + 1] = g & 255; });
  if (tail4) out.set(tail4, 12);
  return out;
}
export function parseMac(s) {
  const m = /^([0-9a-f]{2})[:-]([0-9a-f]{2})[:-]([0-9a-f]{2})[:-]([0-9a-f]{2})[:-]([0-9a-f]{2})[:-]([0-9a-f]{2})$/i.exec(String(s).trim());
  if (!m) throw new Error(`Invalid MAC address: ${s}`);
  return Uint8Array.from(m.slice(1).map((x) => parseInt(x, 16)));
}

// Accepts plain hex ("45 00 00 3c"), "0x" prefixes, or offset-prefixed dumps
// (Wireshark "Copy as Hex Dump" without the ASCII column, or hexdump -C).
export function parseHexText(src) {
  const lines = String(src).split(/\r?\n/);
  const out = [];
  for (let line of lines) {
    line = line.replace(/\|.*\|\s*$/, '').replace(/#.*/, '').replace(/[,;]/g, ' ');
    if (!line.trim()) continue;
    const toks = line.trim().split(/\s+/);
    if (toks.length > 1 && /^[0-9a-fA-F]{4,8}:?$/.test(toks[0]) && toks.slice(1).every((t) => /^(0x)?[0-9a-fA-F]{2}$/.test(t))) toks.shift();
    for (let t of toks) {
      t = t.replace(/^0x/i, '').replace(/[,:;-]/g, '');
      if (!t) continue;
      if (!/^[0-9a-fA-F]+$/.test(t) || t.length % 2) throw new Error(`Not valid hex near "${t.slice(0, 12)}"`);
      for (let i = 0; i < t.length; i += 2) out.push(parseInt(t.slice(i, i + 2), 16));
    }
  }
  if (!out.length) throw new Error('No bytes found');
  return Uint8Array.from(out);
}

export function hexdumpRows(b) {
  const rows = [];
  for (let o = 0; o < b.length; o += 16) {
    const chunk = b.subarray(o, o + 16);
    rows.push({ offset: o, hex: Array.from(chunk, hex2), ascii: ascii(chunk, 0, 16) });
  }
  return rows;
}
