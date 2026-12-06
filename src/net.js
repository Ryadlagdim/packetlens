// Network simulation engine. Devices exchange real Ethernet frames over cables.
// This is a behaviour simulation of a small subset of networking, not device firmware.
import * as C from './craft.js';
import { u16, u32, mac as macStr, ipv4 as ipStr, concat } from './util.js';

export const BCAST = 'ff:ff:ff:ff:ff:ff';
export const TYPES = { pc: 'PC', server: 'Server', switch: 'Switch', router: 'Router', ap: 'Wi-Fi AP' };
export const isL2 = (d) => d.type === 'switch' || d.type === 'ap';

// ---- address helpers ----
export const ipToInt = (s) => { const p = String(s).split('.').map(Number); return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0; };
export const intToIp = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
export const validIp = (s) => /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(s) && s.split('.').every((x) => Number(x) <= 255);
export const maskToLen = (m) => { const n = ipToInt(m); let l = 0; for (let i = 31; i >= 0; i--) { if ((n >>> i) & 1) l++; else break; } return l; };
export const validMask = (m) => { if (!validIp(m)) return false; const n = ipToInt(m); const inv = (~n) >>> 0; return ((inv + 1) & inv) === 0; };
export const lenToMask = (l) => intToIp(l === 0 ? 0 : (0xffffffff << (32 - l)) >>> 0);
export const netOf = (ip, mask) => intToIp((ipToInt(ip) & ipToInt(mask)) >>> 0);
export const inNet = (ip, net, mask) => ((ipToInt(ip) & ipToInt(mask)) >>> 0) === ((ipToInt(net) & ipToInt(mask)) >>> 0);
export const bcastOf = (ip, mask) => intToIp(((ipToInt(ip) & ipToInt(mask)) | (~ipToInt(mask))) >>> 0);

const parseEth = (b) => {
  if (b.length < 14) return null;
  const e = { dst: macStr(b, 0), src: macStr(b, 6), type: u16(b, 12), vid: null, off: 14 };
  if (e.type === 0x8100 && b.length >= 18) { e.vid = u16(b, 14) & 0xfff; e.type = u16(b, 16); e.off = 18; }
  return e;
};
const untag = (b) => (u16(b, 12) === 0x8100 ? concat(b.subarray(0, 12), b.subarray(16)) : b);
const tag = (b, vid) => concat(b.subarray(0, 12), Uint8Array.from([0x81, 0, vid >> 8, vid & 255]), b.subarray(12));
const parseIp = (b, o) => {
  if (b.length < o + 20 || (b[o] >> 4) !== 4) return null;
  const ihl = (b[o] & 15) * 4;
  const total = u16(b, o + 2);
  return { ihl, tos: b[o + 1], id: u16(b, o + 4), ttl: b[o + 8], proto: b[o + 9], src: ipStr(b, o + 12), dst: ipStr(b, o + 16), payload: b.subarray(o + ihl, Math.min(b.length, o + total)), whole: b.subarray(o, Math.min(b.length, o + total)) };
};

export class Lab {
  constructor() {
    this.devices = new Map(); this.cables = []; this.events = []; this.queue = []; this.curDepth = 0; this.n = 0; this.macCounter = 1; this.idCounter = 1; this.ipId = 1; this.dropped = 0; this.evSeq = 0;
  }
  nextMac() { const n = this.macCounter++; return `00:50:56:${((n >> 16) & 255).toString(16).padStart(2, '0')}:${((n >> 8) & 255).toString(16).padStart(2, '0')}:${(n & 255).toString(16).padStart(2, '0')}`; }
  addDevice(type, name, x = 100, y = 100, id) {
    id = id || `${type}${this.idCounter++}`;
    const count = [...this.devices.values()].filter((d) => d.type === type).length + 1;
    const base = { pc: 'PC', server: 'Server', switch: 'Switch', router: 'Router', ap: 'AP' }[type];
    const dev = { id, type, name: name || `${base}${count}`, x, y, reached: new Set(), looked: new Set(), ifs: [], arp: new Map(), pending: new Map(), mac: new Map(), leases: new Map(), waits: new Map(), startup: null, cfg: null, console: [] };
    const mkIf = (n, extra = {}) => ({ name: n, mac: this.nextMac(), shutdown: false, ...extra });
    if (type === 'pc' || type === 'server') dev.ifs = [mkIf('FastEthernet0', { ip: '', mask: '' })];
    if (type === 'router') dev.ifs = [0, 1, 2].map((i) => mkIf(`GigabitEthernet0/${i}`, { shutdown: true, ip: '', mask: '' }));
    if (type === 'switch') dev.ifs = [...Array.from({ length: 8 }, (_, i) => `FastEthernet0/${i + 1}`), 'GigabitEthernet0/1', 'GigabitEthernet0/2'].map((n) => mkIf(n, { mode: 'access', accessVlan: 1, nativeVlan: 1, allowed: null }));
    if (type === 'ap') dev.ifs = ['Ethernet0', 'Wlan1', 'Wlan2', 'Wlan3'].map((n) => mkIf(n, { mode: 'access', accessVlan: 1, nativeVlan: 1, allowed: null, wireless: n.startsWith('Wlan') }));
    resetConfig(dev);
    bindLab(dev, this);
    this.devices.set(id, dev);
    return dev;
  }
  removeDevice(id) { this.cables = this.cables.filter((c) => c.a.dev !== id && c.b.dev !== id); this.devices.delete(id); }
  cableAt(dev, ifname) { return this.cables.find((c) => (c.a.dev === dev && c.a.if === ifname) || (c.b.dev === dev && c.b.if === ifname)); }
  connect(da, ia, db, ib) {
    if (da === db) return 'Cannot connect a device to itself.';
    const A = this.devices.get(da), B = this.devices.get(db);
    if (!A || !B || !A.ifs.find((i) => i.name === ia) || !B.ifs.find((i) => i.name === ib)) return 'Unknown device or port.';
    if (this.cableAt(da, ia) || this.cableAt(db, ib)) return 'That port already has a cable.';
    this.cables.push({ id: `c${this.n++}`, a: { dev: da, if: ia }, b: { dev: db, if: ib } });
    return null;
  }
  disconnect(id) { this.cables = this.cables.filter((c) => c.id !== id); }
  peer(devId, ifname) {
    const c = this.cableAt(devId, ifname);
    if (!c) return null;
    const far = c.a.dev === devId && c.a.if === ifname ? c.b : c.a;
    return { dev: this.devices.get(far.dev), ifname: far.if, cable: c };
  }
  ifOf(dev, name) { return dev.ifs.find((i) => i.name === name); }
  linkUp(dev, ifname) {
    const p = this.peer(dev.id, ifname);
    if (!p) return false;
    return !this.ifOf(dev, ifname).shutdown && !this.ifOf(p.dev, p.ifname).shutdown;
  }
  transmit(dev, ifname, bytes) {
    if (!this.linkUp(dev, ifname)) return false;
    const p = this.peer(dev.id, ifname);
    const evt = { n: this.events.length, seq: this.evSeq++, depth: this.curDepth + 1, cable: p.cable.id, from: { dev: dev.id, if: ifname }, to: { dev: p.dev.id, if: p.ifname }, bytes };
    this.events.push(evt);
    if (this.events.length > 6000) { this.events.shift(); this.dropped++; }
    this.queue.push(evt);
    return true;
  }
  run(limit = 3000) {
    let steps = 0;
    while (this.queue.length) {
      if (++steps > limit) { this.queue = []; this.curDepth = 0; this.storm = true; return false; }
      const evt = this.queue.shift();
      const dev = this.devices.get(evt.to.dev);
      if (!dev) continue;
      this.curDepth = evt.depth;
      try { receive(this, dev, evt.to.if, evt.bytes); } catch (e) { /* a malformed frame never stops the lab */ }
    }
    this.curDepth = 0;
    return true;
  }
  clearEvents() { this.events = []; this.dropped = 0; this.storm = false; }
  // tables are cleared like a power cycle, the device keeps its configuration
  clearTables(dev) { dev.arp = new Map(); dev.pending = new Map(); dev.mac = new Map(); dev.leases = new Map(); }
}

export function resetConfig(dev) {
  const cfg = { hostname: dev.name, vlans: new Map([[1, 'default']]), routes: [], pools: [], excluded: [], gateway: '', dns: '', dnsRecords: {}, acls: new Map(), dhcp: false, ssid: 'PacketLens', domain: '' };
  dev.cfg = cfg;
  for (const i of dev.ifs) {
    i.shutdown = dev.type === 'router'; i.ip = ''; i.mask = ''; i.desc = ''; i.encap = null; i.dhcp = false; i.aclIn = ''; i.aclOut = '';
    if (isL2(dev)) { i.mode = 'access'; i.accessVlan = 1; i.nativeVlan = 1; i.allowed = null; }
  }
  dev.ifs = dev.ifs.filter((i) => !i.parent);
}

// ---- frame reception ----
function receive(lab, dev, ifname, bytes) {
  const ifc = lab.ifOf(dev, ifname);
  if (!ifc || ifc.shutdown) return;
  if (isL2(dev)) return switchRx(lab, dev, ifc, bytes);
  l3Rx(lab, dev, ifc, bytes);
}

function switchRx(lab, dev, ifc, bytes) {
  const e = parseEth(bytes);
  if (!e) return;
  let vlan;
  if (ifc.mode === 'trunk') {
    vlan = e.vid === null ? ifc.nativeVlan : e.vid;
    if (ifc.allowed && !ifc.allowed.has(vlan)) return;
  } else {
    if (e.vid !== null && e.vid !== ifc.accessVlan) return; // tagged frames on an access port are dropped (simplification)
    vlan = ifc.accessVlan;
  }
  if (!dev.cfg.vlans.has(vlan)) return; // port is inactive: the VLAN does not exist
  if (!/^(01|33|ff)/i.test(e.src) || e.src === BCAST) { /* multicast sources are invalid but harmless here */ }
  dev.mac.set(`${vlan}|${e.src}`, { vlan, mac: e.src, port: ifc.name });
  const base = untag(bytes);
  const known = dev.mac.get(`${vlan}|${e.dst}`);
  const group = e.dst === BCAST || /^[0-9a-f][13579bdf]:/i.test(e.dst);
  const out = (port) => {
    if (port.name === ifc.name || port.shutdown || !lab.peer(dev.id, port.name)) return;
    if (port.mode === 'trunk') {
      if (port.allowed && !port.allowed.has(vlan)) return;
      lab.transmit(dev, port.name, vlan === port.nativeVlan ? base : tag(base, vlan));
    } else if (port.accessVlan === vlan) lab.transmit(dev, port.name, base);
  };
  if (!group && known) { if (known.port !== ifc.name) out(lab.ifOf(dev, known.port)); return; }
  for (const p of dev.ifs) out(p);
}

function pickIface(dev, ifc, e) {
  if (e.vid !== null) return dev.ifs.find((i) => i.parent === ifc.name && i.encap === e.vid);
  return ifc.parent ? null : ifc;
}

function l3Rx(lab, dev, physIf, bytes) {
  const e = parseEth(bytes);
  if (!e) return;
  const ifc = pickIface(dev, physIf, e);
  if (!ifc || ifc.shutdown) return;
  const toMe = e.dst === physIf.mac;
  if (!toMe && e.dst !== BCAST && !/^[0-9a-f][13579bdf]:/i.test(e.dst)) return;
  if (e.type === 0x0806) return arpRx(lab, dev, ifc, bytes, e);
  if (e.type === 0x0800) ipRx(lab, dev, ifc, bytes, e, toMe);
}

const phys = (dev, ifc) => (ifc.parent ? dev.ifs.find((i) => i.name === ifc.parent) : ifc);
export function sendEth(lab, dev, ifc, dstMac, type, payload) {
  const p = phys(dev, ifc);
  const frame = C.ethernet({ dst: dstMac, src: p.mac, type, vlan: ifc.parent ? ifc.encap : undefined, payload });
  return lab.transmit(dev, p.name, frame);
}

function arpRx(lab, dev, ifc, b, e) {
  if (b.length < e.off + 28) return;
  const o = e.off, op = u16(b, o + 6);
  const sha = macStr(b, o + 8), spa = ipStr(b, o + 14), tpa = ipStr(b, o + 24);
  if (op === 1 && ifc.ip && tpa === ifc.ip) {
    dev.arp.set(spa, { mac: sha, ifname: ifc.name });
    sendEth(lab, dev, ifc, sha, 0x0806, C.arp({ op: 2, sha: phys(dev, ifc).mac, spa: ifc.ip, tha: sha, tpa: spa }));
  } else if (op === 2 && ifc.ip) {
    dev.arp.set(spa, { mac: sha, ifname: ifc.name });
    const q = dev.pending.get(spa);
    if (q) { dev.pending.delete(spa); for (const item of q) sendEth(lab, dev, item.ifc, sha, 0x0800, item.pkt); }
  }
}

// ---- routing ----
export function routeTable(dev) {
  const out = [];
  for (const i of dev.ifs) if (i.ip && i.mask && !i.shutdown && (isL2(dev) ? false : true) && ifaceUp(dev, i)) out.push({ net: netOf(i.ip, i.mask), mask: i.mask, len: maskToLen(i.mask), ifc: i, nh: null, code: 'C', local: i.ip });
  for (const r of dev.cfg.routes) {
    const via = out.find((c) => c.nh === null && inNet(r.nh, c.net, c.mask));
    if (via) out.push({ net: r.net, mask: r.mask, len: maskToLen(r.mask), ifc: via.ifc, nh: r.nh, code: 'S' });
  }
  if (dev.cfg.gateway && (dev.type === 'pc' || dev.type === 'server')) {
    const via = out.find((c) => inNet(dev.cfg.gateway, c.net, c.mask));
    if (via) out.push({ net: '0.0.0.0', mask: '0.0.0.0', len: 0, ifc: via.ifc, nh: dev.cfg.gateway, code: 'S*' });
  }
  return out;
}
export function ifaceUp(dev, i) {
  const p = i.parent ? dev.ifs.find((x) => x.name === i.parent) : i;
  return !!p && !p.shutdown && !i.shutdown && !!(globalLab(dev) && globalLab(dev).linkUp(dev, p.name));
}
const labOf = new WeakMap();
export const bindLab = (dev, lab) => labOf.set(dev, lab);
function globalLab(dev) { return labOf.get(dev); }
export function lookup(dev, dst) {
  let best = null;
  for (const r of routeTable(dev)) if (inNet(dst, r.net, r.mask) && (!best || r.len > best.len)) best = r;
  return best;
}
const isMine = (dev, ip) => dev.ifs.some((i) => i.ip && i.ip === ip);

function emit(lab, dev, ifc, nhIp, pkt) {
  const hit = dev.arp.get(nhIp);
  if (hit && hit.ifname === ifc.name) return sendEth(lab, dev, ifc, hit.mac, 0x0800, pkt);
  const q = dev.pending.get(nhIp);
  if (q) { q.push({ ifc, pkt }); return true; }
  dev.pending.set(nhIp, [{ ifc, pkt }]);
  sendEth(lab, dev, ifc, BCAST, 0x0806, C.arp({ op: 1, sha: phys(dev, ifc).mac, spa: ifc.ip, tha: '00:00:00:00:00:00', tpa: nhIp }));
  setPendingCleanup(lab, dev, nhIp);
  return true;
}
function setPendingCleanup(lab, dev, ip) { /* pending entries are dropped by the caller after run() */ void lab; void dev; void ip; }

// Build and send an IPv4 packet that originates on this device.
export function sendIp(lab, dev, { dst, proto, payload, ttl = 64, src }) {
  const r = lookup(dev, dst);
  if (!r) return { err: 'unreachable' };
  const bcast = dst === '255.255.255.255';
  const srcIp = src || r.ifc.ip;
  const pkt = C.ipv4({ src: srcIp, dst, proto, ttl, id: lab.ipId++ & 0xffff, df: false, payload });
  emit(lab, dev, r.ifc, r.nh || dst, pkt);
  void bcast;
  return { ok: true, ifc: r.ifc };
}
export function flushPending(dev) { dev.pending = new Map(); }

function icmpErr(lab, dev, ingress, orig, type, code) {
  const r = lookup(dev, orig.src);
  if (!r) return;
  const payload = orig.whole.subarray(0, Math.min(orig.whole.length, orig.ihl + 8));
  sendIp(lab, dev, { dst: orig.src, proto: 1, payload: C.icmp({ type, code, payload }), src: ingress.ip, ttl: 64 });
}


// ---- access lists ----
const wildMatch = (spec, ip) => spec.any || (spec.host ? ip === spec.host : (((ipToInt(ip) ^ ipToInt(spec.net)) & ~ipToInt(spec.wild)) >>> 0) === 0);
export function aclCheck(dev, name, ip) {
  if (!name) return true;
  const acl = dev.cfg.acls.get(name);
  if (!acl) return true; // an interface that names a missing list permits everything, as IOS does
  const l4 = ip.proto === 6 || ip.proto === 17 ? { sp: u16(ip.payload, 0), dp: u16(ip.payload, 2) } : null;
  for (const e of acl.entries) {
    if (e.ext) {
      if (e.proto !== 'ip' && (({ icmp: 1, tcp: 6, udp: 17 })[e.proto] !== ip.proto)) continue;
      if (!wildMatch(e.dst, ip.dst)) continue;
      if (e.port !== null && (!l4 || l4.dp !== e.port)) continue;
    }
    if (!wildMatch(e.src, ip.src)) continue;
    e.hits++;
    return e.action === 'permit';
  }
  return false; // implicit deny
}

function ipRx(lab, dev, ifc, b, e, toMe) {
  const ip = parseIp(b, e.off);
  if (!ip) return;
  if (dev.type === 'router' && ifc.aclIn && !aclCheck(dev, ifc.aclIn, ip)) return icmpErr(lab, dev, ifc, ip, 3, 13);
  const mine = isMine(dev, ip.dst) || ip.dst === '255.255.255.255' || (ifc.ip && ifc.mask && ip.dst === bcastOf(ifc.ip, ifc.mask));
  if (mine) return localDeliver(lab, dev, ifc, ip, e);
  if (dev.type !== 'router' || !toMe) return;
  if (ip.ttl <= 1) return icmpErr(lab, dev, ifc, ip, 11, 0);
  const r = lookup(dev, ip.dst);
  if (!r) return icmpErr(lab, dev, ifc, ip, 3, 0);
  if (r.ifc.aclOut && !aclCheck(dev, r.ifc.aclOut, ip)) return icmpErr(lab, dev, ifc, ip, 3, 13);
  const pkt = C.ipv4({ src: ip.src, dst: ip.dst, proto: ip.proto, ttl: ip.ttl - 1, id: ip.id, df: false, tos: ip.tos, payload: ip.payload });
  emit(lab, dev, r.ifc, r.nh || ip.dst, pkt);
}

function localDeliver(lab, dev, ifc, ip, e) {
  if (ip.proto === 1 && ip.payload.length >= 8) {
    const type = ip.payload[0], id = u16(ip.payload, 4), seq = u16(ip.payload, 6);
    if (type === 8) {
      const reply = C.icmp({ type: 0, id, seq, payload: ip.payload.subarray(8) });
      sendIp(lab, dev, { dst: ip.src, proto: 1, payload: reply, src: ip.dst === '255.255.255.255' ? ifc.ip : ip.dst });
    } else if (type === 0) {
      const w = dev.waits.get('icmp'); if (w && w.id === id && w.seq === seq) w.res = { kind: 'reply', from: ip.src, ttl: ip.ttl, depth: lab.curDepth };
    } else if (type === 11 || type === 3) {
      const w = dev.waits.get('icmp');
      const inner = ip.payload.length >= 8 + 28 ? ip.payload.subarray(8) : null;
      if (w && inner) { const iid = u16(inner, 24), iseq = u16(inner, 26); if (iid === w.id && iseq === w.seq) w.res = { kind: type === 11 ? 'ttl' : 'unreach', code: ip.payload[1], from: ip.src, depth: lab.curDepth }; }
    }
    return;
  }
  if (ip.proto === 17 && ip.payload.length >= 8) {
    const sp = u16(ip.payload, 0), dp = u16(ip.payload, 2), data = ip.payload.subarray(8);
    if (dp === 67) return dhcpServerRx(lab, dev, ifc, data);
    if (dp === 68) return dhcpClientRx(lab, dev, ifc, data);
    if (dp === 53 && dev.type === 'server') return dnsServerRx(lab, dev, ip, sp, data);
    if (sp === 53) { const w = dev.waits.get('dns'); if (w) w.res = parseDnsReply(data, w.id); }
  }
}

// ---- DHCP ----
const dhcpOpts = (d) => {
  const o = {};
  let i = 240;
  while (i < d.length && d[i] !== 255) { if (d[i] === 0) { i++; continue; } o[d[i]] = d.subarray(i + 2, i + 2 + d[i + 1]); i += 2 + d[i + 1]; }
  return o;
};
function dhcpServerRx(lab, dev, ifc, d) {
  if (dev.type !== 'router' || d.length < 241 || d[0] !== 1 || !ifc.ip) return;
  const pool = dev.cfg.pools.find((p) => p.net && inNet(ifc.ip, p.net, p.mask));
  if (!pool) return;
  const o = dhcpOpts(d), t = o[53] && o[53][0];
  const cmac = macStr(d, 28), xid = u32(d, 4);
  let ipAddr = dev.leases.get(cmac);
  if (!ipAddr) {
    const used = new Set([...dev.leases.values(), ifc.ip]);
    const lo = ipToInt(pool.net) + 1, hi = ipToInt(bcastOf(pool.net, pool.mask)) - 1;
    for (let n = lo; n <= hi; n++) {
      const cand = intToIp(n);
      if (used.has(cand) || dev.cfg.excluded.some(([a, z]) => n >= ipToInt(a) && n <= ipToInt(z))) continue;
      ipAddr = cand; break;
    }
  }
  if (!ipAddr || (t !== 1 && t !== 3)) return;
  if (t === 3) dev.leases.set(cmac, ipAddr);
  const reply = C.dhcp({ op: 2, type: t === 1 ? 2 : 5, xid, chaddr: cmac, yiaddr: ipAddr, serverId: ifc.ip, lease: 86400, mask: pool.mask, router: pool.router || undefined, dnsServers: pool.dns ? [pool.dns] : undefined });
  const udp = C.udp({ sport: 67, dport: 68, payload: reply }, { v: 4, src: ifc.ip, dst: '255.255.255.255' });
  const pkt = C.ipv4({ src: ifc.ip, dst: '255.255.255.255', proto: 17, ttl: 64, id: lab.ipId++ & 0xffff, df: false, payload: udp });
  sendEth(lab, dev, ifc, BCAST, 0x0800, pkt);
}
function dhcpClientRx(lab, dev, ifc, d) {
  if (d.length < 241 || d[0] !== 2 || !dev.dhcpState) return;
  const o = dhcpOpts(d), t = o[53] && o[53][0];
  if (macStr(d, 28) !== phys(dev, ifc).mac || u32(d, 4) !== dev.dhcpState.xid) return;
  const yi = ipStr(d, 16);
  if (t === 2) { dev.dhcpState.offer = { ip: yi, server: o[54] ? ipStr(o[54], 0) : '' }; }
  if (t === 5) dev.dhcpState.ack = { ip: yi, mask: o[1] ? ipStr(o[1], 0) : '255.255.255.0', router: o[3] ? ipStr(o[3], 0) : '', dns: o[6] ? ipStr(o[6], 0) : '' };
}
export function dhcpRenew(lab, dev) {
  const ifc = dev.ifs[0];
  if (!lab.linkUp(dev, ifc.name)) return { err: 'Media disconnected.' };
  const xid = (Math.floor(Math.random() * 0x7fffffff)) >>> 0;
  dev.dhcpState = { xid };
  const send = (type, extra = {}) => {
    const data = C.dhcp({ op: 1, type, xid, chaddr: ifc.mac, hostname: dev.name, ...extra });
    const udp = C.udp({ sport: 68, dport: 67, payload: data }, { v: 4, src: '0.0.0.0', dst: '255.255.255.255' });
    const pkt = C.ipv4({ src: '0.0.0.0', dst: '255.255.255.255', proto: 17, ttl: 64, id: lab.ipId++ & 0xffff, df: false, payload: udp });
    sendEth(lab, dev, ifc, BCAST, 0x0800, pkt);
    lab.run();
  };
  send(1);
  const off = dev.dhcpState.offer;
  if (!off) { dev.dhcpState = null; return { err: 'No DHCP offer received (is a DHCP server reachable on this network?).' }; }
  send(3, { requestedIp: off.ip, serverId: off.server });
  const ack = dev.dhcpState.ack;
  dev.dhcpState = null;
  if (!ack) return { err: 'DHCP request was not acknowledged.' };
  ifc.ip = ack.ip; ifc.mask = ack.mask; dev.cfg.gateway = ack.router; if (ack.dns) dev.cfg.dns = ack.dns; dev.cfg.dhcp = true;
  return { ok: true, ip: ack.ip, mask: ack.mask, gateway: ack.router, dns: ack.dns };
}

// ---- DNS ----
function parseName(d, o) {
  const labels = [];
  while (o < d.length && d[o]) { const l = d[o]; labels.push(String.fromCharCode(...d.subarray(o + 1, o + 1 + l))); o += l + 1; }
  return { name: labels.join('.'), end: o + 1 };
}
function dnsServerRx(lab, dev, ip, sp, d) {
  if (d.length < 17) return;
  const id = u16(d, 0), q = parseName(d, 12), qtype = u16(d, q.end);
  const rec = dev.cfg.dnsRecords[q.name.toLowerCase()];
  const resp = qtype === 1 && rec
    ? C.dns({ id, qr: true, ra: true, questions: [{ name: q.name, type: 'A' }], answers: [{ name: '@', type: 'A', ttl: 300, data: rec }] })
    : C.dns({ id, qr: true, ra: true, rcode: 3, questions: [{ name: q.name, type: qtype === 28 ? 'AAAA' : 'A' }] });
  const udp = C.udp({ sport: 53, dport: sp, payload: resp }, { v: 4, src: ip.dst, dst: ip.src });
  sendIp(lab, dev, { dst: ip.src, proto: 17, payload: udp, src: ip.dst });
}
function parseDnsReply(d, id) {
  if (d.length < 12 || u16(d, 0) !== id) return null;
  const rcode = d[3] & 15, an = u16(d, 6);
  if (rcode === 3) return { kind: 'nx' };
  if (!an) return { kind: 'nx' };
  const q = parseName(d, 12);
  let o = q.end + 4;
  if ((d[o] & 0xc0) === 0xc0) o += 2; else o = parseName(d, o).end;
  return { kind: 'a', ip: ipStr(d, o + 10) };
}
export function nslookup(lab, dev, name) {
  const server = dev.cfg.dns;
  if (!server) return { err: 'No DNS server configured.' };
  const id = (Math.random() * 0xffff) | 0;
  dev.waits.set('dns', { id, res: null });
  const q = C.dns({ id, questions: [{ name, type: 'A' }] });
  const udp = C.udp({ sport: 49152 + (id % 1000), dport: 53, payload: q }, { v: 4, src: (lookup(dev, server) || { ifc: { ip: '0.0.0.0' } }).ifc.ip, dst: server });
  const r = sendIp(lab, dev, { dst: server, proto: 17, payload: udp });
  if (r.err) return { err: 'DNS server is unreachable (no route).' };
  lab.run(); flushPending(dev);
  const res = dev.waits.get('dns').res; dev.waits.delete('dns');
  if (!res) return { err: `DNS request timed out (server ${server}).` };
  if (res.kind === 'nx') return { err: `Non-existent domain: ${name}`, server };
  dev.looked.add(name.toLowerCase());
  return { ok: true, ip: res.ip, server };
}

// ---- ping / traceroute ----
export function pingOnce(lab, dev, dst, { ttl = 64, seq = 1 } = {}) {
  const id = 0x2000 + (lab.ipId & 0xff);
  const w = { id, seq, res: null };
  dev.waits.set('icmp', w);
  const r = sendIp(lab, dev, { dst, proto: 1, ttl, payload: C.icmp({ type: 8, id, seq, payload: 'abcdefghijklmnopqrstuvwabcdefghi' }) });
  if (r.err) { dev.waits.delete('icmp'); return { kind: 'noroute' }; }
  lab.run(); flushPending(dev);
  dev.waits.delete('icmp');
  if (w.res && w.res.kind === 'reply') dev.reached.add(dst);
  return w.res || { kind: 'timeout' };
}
export function ping(lab, dev, dst, count = 4) {
  const res = [];
  for (let i = 1; i <= count; i++) res.push(pingOnce(lab, dev, dst, { seq: i }));
  return res;
}
export function traceroute(lab, dev, dst, maxHops = 12) {
  const hops = [];
  for (let ttl = 1; ttl <= maxHops; ttl++) {
    const r = pingOnce(lab, dev, dst, { ttl, seq: ttl });
    hops.push({ ...r, hop: ttl });
    if (r.kind === 'reply' || r.kind === 'unreach' || r.kind === 'noroute') break;
  }
  return hops;
}
