// A Cisco IOS-like command line for the simulated switches, routers and access points,
// and a small command prompt for PCs and servers. It covers a documented subset.
import { Lab, isL2, resetConfig, routeTable, ipToInt, intToIp, validIp, validMask, maskToLen, netOf, ping, traceroute, dhcpRenew, nslookup, lenToMask, bcastOf, inNet, flushPending } from './net.js';

export const SHORT = (n) => n.replace('FastEthernet', 'Fa').replace('GigabitEthernet', 'Gi').replace('Ethernet', 'Eth');
const PREFIXES = { fa: 'FastEthernet', fastethernet: 'FastEthernet', gi: 'GigabitEthernet', g: 'GigabitEthernet', gigabitethernet: 'GigabitEthernet', eth: 'Ethernet', ethernet: 'Ethernet', wlan: 'Wlan' };

export function findIface(dev, text, create = false) {
  const m = /^([a-z]+)\s*(\d+(?:\/\d+)*)(?:\.(\d+))?$/i.exec(String(text).trim());
  if (!m) return null;
  const pre = PREFIXES[m[1].toLowerCase()];
  if (!pre) return null;
  const base = dev.ifs.find((i) => !i.parent && i.name === `${pre}${m[2]}`);
  if (!base) return null;
  if (m[3] === undefined) return base;
  if (dev.type !== 'router') return null;
  const name = `${base.name}.${m[3]}`;
  let sub = dev.ifs.find((i) => i.name === name);
  if (!sub && create) {
    sub = { name, parent: base.name, mac: base.mac, shutdown: false, ip: '', mask: '', desc: '', encap: null, dhcp: false, aclIn: '', aclOut: '' };
    dev.ifs.push(sub);
  }
  return sub || null;
}

const parseVlanList = (s) => {
  const out = new Set();
  for (const part of s.split(',')) {
    const m = /^(\d+)(?:-(\d+))?$/.exec(part.trim());
    if (!m) return null;
    const a = Number(m[1]), z = m[2] ? Number(m[2]) : a;
    if (a < 1 || z > 4094 || z < a) return null;
    for (let v = a; v <= z; v++) out.add(v);
  }
  return out;
};
const fmtVlanList = (set) => {
  const v = [...set].sort((a, b) => a - b), out = [];
  for (let i = 0; i < v.length;) { let j = i; while (j + 1 < v.length && v[j + 1] === v[j] + 1) j++; out.push(j > i ? `${v[i]}-${v[j]}` : `${v[i]}`); i = j + 1; }
  return out.join(',');
};

export function genRunning(dev) {
  const c = dev.cfg, L = ['!', `hostname ${c.hostname}`, '!'];
  if (isL2(dev)) {
    if (dev.type === 'ap') L.push(`ssid ${c.ssid}`, '!');
    for (const [id, name] of [...c.vlans].sort((a, b) => a[0] - b[0])) if (id !== 1) L.push(`vlan ${id}`, ` name ${name}`, '!');
  }
  for (const i of dev.ifs) {
    L.push(`interface ${i.name}`);
    if (i.desc) L.push(` description ${i.desc}`);
    if (isL2(dev)) {
      if (i.mode === 'trunk') {
        L.push(' switchport mode trunk');
        if (i.nativeVlan !== 1) L.push(` switchport trunk native vlan ${i.nativeVlan}`);
        if (i.allowed) L.push(` switchport trunk allowed vlan ${fmtVlanList(i.allowed)}`);
      } else if (i.accessVlan !== 1) L.push(` switchport access vlan ${i.accessVlan}`);
    } else {
      if (i.encap !== null && i.encap !== undefined) L.push(` encapsulation dot1Q ${i.encap}`);
      if (i.dhcp) L.push(' ip address dhcp');
      else if (i.ip) L.push(` ip address ${i.ip} ${i.mask}`);
      else L.push(' no ip address');
      if (i.aclIn) L.push(` ip access-group ${i.aclIn} in`);
      if (i.aclOut) L.push(` ip access-group ${i.aclOut} out`);
    }
    if (i.shutdown) L.push(' shutdown');
    L.push('!');
  }
  if (dev.type === 'router') {
    for (const [a, z] of c.excluded) L.push(a === z ? `ip dhcp excluded-address ${a}` : `ip dhcp excluded-address ${a} ${z}`);
    for (const p of c.pools) {
      L.push(`ip dhcp pool ${p.name}`);
      if (p.net) L.push(` network ${p.net} ${p.mask}`);
      if (p.router) L.push(` default-router ${p.router}`);
      if (p.dns) L.push(` dns-server ${p.dns}`);
      L.push('!');
    }
    for (const r of c.routes) L.push(`ip route ${r.net} ${r.mask} ${r.nh}`);
    if (c.routes.length) L.push('!');
    for (const [name, a] of c.acls) {
      if (/^\d+$/.test(name)) for (const e of a.entries) L.push(`access-list ${name} ${fmtAcl(e)}`);
      else { L.push(`ip access-list ${a.ext ? 'extended' : 'standard'} ${name}`); for (const e of a.entries) L.push(` ${fmtAcl(e)}`); }
      L.push('!');
    }
  }
  L.push('end');
  return L.join('\n');
}


// ---- access lists (CLI side) ----
const specText = (s) => (s.any ? 'any' : s.host ? `host ${s.host}` : `${s.net} ${s.wild}`);
export const fmtAcl = (e) => (e.ext ? `${e.action} ${e.proto} ${specText(e.src)} ${specText(e.dst)}${e.port !== null ? ` eq ${e.port}` : ''}` : `${e.action} ${specText(e.src)}`);
const PORTS = { www: 80, http: 80, https: 443, domain: 53, telnet: 23, ssh: 22, ftp: 21, smtp: 25 };
function parseSpec(t, i) {
  if (t[i] === 'any') return { spec: { any: true }, next: i + 1 };
  if (t[i] === 'host' && validIp(t[i + 1])) return { spec: { host: t[i + 1] }, next: i + 2 };
  if (validIp(t[i]) && validIp(t[i + 1])) return { spec: { net: t[i], wild: t[i + 1] }, next: i + 2 };
  if (validIp(t[i])) return { spec: { host: t[i] }, next: i + 1 };
  return null;
}
export function parseAclEntry(tokens, ext) {
  const t = tokens.map((x) => x.toLowerCase());
  if (t[0] !== 'permit' && t[0] !== 'deny') return '% Invalid input detected. Start with permit or deny.';
  const e = { action: t[0], ext, hits: 0, port: null };
  let i = 1;
  if (ext) {
    if (!['ip', 'icmp', 'tcp', 'udp'].includes(t[1])) return '% Invalid protocol. Use ip, icmp, tcp or udp.';
    e.proto = t[1]; i = 2;
  }
  const s = parseSpec(t, i); if (!s) return '% Invalid source address.';
  e.src = s.spec; i = s.next;
  if (ext) {
    const d = parseSpec(t, i); if (!d) return '% Invalid destination address.';
    e.dst = d.spec; i = d.next;
    if (t[i] === 'eq') { const p = PORTS[t[i + 1]] ?? Number(t[i + 1]); if (!(p >= 0 && p <= 65535) || (e.proto !== 'tcp' && e.proto !== 'udp')) return '% Invalid port (eq works with tcp or udp).'; e.port = p; i += 2; }
  }
  if (i < t.length) return '% Invalid input detected at the end of the line.';
  return e;
}
const aclShow = (dev) => {
  if (!dev.cfg.acls.size) return '';
  return [...dev.cfg.acls].map(([name, a]) => `${a.ext ? 'Extended' : 'Standard'} IP access list ${name}\n` + a.entries.map((e, k) => `    ${(k + 1) * 10} ${fmtAcl(e)}${e.hits ? ` (${e.hits} match${e.hits === 1 ? '' : 'es'})` : ''}`).join('\n')).join('\n');
};

const pad = (s, n) => String(s).padEnd(n);
const STATUS = (lab, dev, i) => {
  const p = i.parent ? dev.ifs.find((x) => x.name === i.parent) : i;
  const wired = !!lab.peer(dev.id, p.name);
  const adminDown = i.shutdown || p.shutdown;
  const up = lab.linkUp(dev, p.name) && !i.shutdown;
  return { admin: adminDown ? 'administratively down' : 'up', line: adminDown ? 'down' : (up ? 'up' : 'down'), wired };
};

function ipBrief(lab, dev) {
  const rows = [`${pad('Interface', 26)}${pad('IP-Address', 16)}${pad('OK?', 4)}${pad('Method', 7)}${pad('Status', 23)}Protocol`];
  for (const i of dev.ifs) {
    const s = STATUS(lab, dev, i);
    rows.push(`${pad(i.name, 26)}${pad(i.ip || 'unassigned', 16)}${pad('YES', 4)}${pad(i.dhcp ? 'DHCP' : (i.ip ? 'manual' : 'unset'), 7)}${pad(s.admin === 'up' && s.line === 'down' ? 'down' : s.admin, 23)}${s.line}`);
  }
  return rows.join('\n');
}

function routeText(dev) {
  const t = routeTable(dev).filter((r) => r.code !== 'S*');
  const L = ['Codes: C - connected, S - static', ''];
  const gw = t.find((r) => r.len === 0);
  L.push(gw ? `Gateway of last resort is ${gw.nh} to network 0.0.0.0` : 'Gateway of last resort is not set', '');
  for (const r of t.sort((a, b) => ipToInt(a.net) - ipToInt(b.net))) {
    if (r.code === 'C') { L.push(`C    ${r.net}/${r.len} is directly connected, ${r.ifc.name}`); L.push(`L    ${r.local}/32 is directly connected, ${r.ifc.name}`); }
    else L.push(`S${r.len === 0 ? '*' : ' '}   ${r.net}/${r.len} [1/0] via ${r.nh}`);
  }
  return L.join('\n');
}

function pingText(lab, dev, dst) {
  const res = ping(lab, dev, dst, 5);
  const s = res.map((r) => ({ reply: '!', timeout: '.', unreach: r.code === 13 ? 'U' : 'U', ttl: 'T', noroute: '.' }[r.kind])).join('');
  const ok = res.filter((r) => r.kind === 'reply');
  const pct = Math.round((ok.length / res.length) * 100);
  const ms = ok.map((r) => r.depth);
  return `Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to ${dst}, timeout is 2 seconds:\n${s}\nSuccess rate is ${pct} percent (${ok.length}/5)${ok.length ? `, round-trip min/avg/max = ${Math.min(...ms)}/${Math.round(ms.reduce((a, b) => a + b, 0) / ms.length)}/${Math.max(...ms)} ms (simulated)` : ''}`;
}
function traceText(lab, dev, dst) {
  const hops = traceroute(lab, dev, dst);
  const L = ['Type escape sequence to abort.', `Tracing the route to ${dst}`, ''];
  for (const h of hops) L.push(`  ${h.hop}  ${h.from || '*'}  ${h.depth ? h.depth + ' msec' : ''}`.trimEnd());
  return L.join('\n');
}

// ---- command table ----
const U = ['user', 'priv'], P = ['priv'], CF = ['conf'], IF = ['if'], VL = ['vlan'], DH = ['dhcp'];
function table() {
  const T = [];
  const add = (modes, pat, fn, types) => T.push({ modes, toks: pat.split(' '), fn, types });
  const sw = ['switch', 'ap'], rt = ['router'], both = ['switch', 'ap', 'router'];
  add(['user'], 'enable', (c) => { c.st.mode = 'priv'; return ''; });
  add(['priv'], 'disable', (c) => { c.st.mode = 'user'; return ''; });
  add(['user', 'priv'], 'exit', (c) => { c.st.mode = 'user'; return ''; });
  add(['user', 'priv'], 'logout', (c) => { c.st.mode = 'user'; return ''; });
  add(U, 'ping <ip>', (c, a) => (validIp(a[0]) ? pingText(c.lab, c.dev, a[0]) : '% Unrecognized host or address, or protocol not running.'), ['router']);
  add(U, 'traceroute <ip>', (c, a) => (validIp(a[0]) ? traceText(c.lab, c.dev, a[0]) : '% Unrecognized host or address.'), ['router']);
  add(P, 'configure terminal', (c) => { c.st.mode = 'conf'; return 'Enter configuration commands, one per line.  End with CNTL/Z.'; }, both);
  add(P, 'write memory', (c) => { c.dev.startup = genRunning(c.dev); return 'Building configuration...\n[OK]'; }, both);
  add(P, 'write', (c) => { c.dev.startup = genRunning(c.dev); return 'Building configuration...\n[OK]'; }, both);
  add(P, 'copy running-config startup-config', (c) => { c.dev.startup = genRunning(c.dev); return 'Destination filename [startup-config]? \nBuilding configuration...\n[OK]'; }, both);
  add(P, 'erase startup-config', (c) => { c.dev.startup = null; return 'Erasing the nvram filesystem will remove all configuration files!\n[OK]\nErase of nvram: complete'; }, both);
  add(P, 'reload', (c) => { reloadDevice(c.lab, c.dev); return 'System configuration has been reloaded from startup-config.\n(Simulation: the device restarted with its saved configuration and empty tables.)'; }, both);
  add(U, 'show running-config', (c) => `Building configuration...\n\nCurrent configuration:\n${genRunning(c.dev)}`, both);
  add(U, 'show startup-config', (c) => (c.dev.startup ? `Using configuration saved in NVRAM:\n${c.dev.startup}` : 'startup-config is not present'), both);
  add(U, 'show ip interface brief', (c) => ipBrief(c.lab, c.dev), rt);
  add(U, 'show interfaces status', (c) => {
    const rows = [`${pad('Port', 12)}${pad('Status', 13)}${pad('Vlan', 8)}Type`];
    for (const i of c.dev.ifs) { const s = STATUS(c.lab, c.dev, i); rows.push(`${pad(SHORT(i.name), 12)}${pad(s.admin !== 'up' ? 'disabled' : (s.wired && s.line === 'up' ? 'connected' : 'notconnect'), 13)}${pad(i.mode === 'trunk' ? 'trunk' : i.accessVlan, 8)}${i.name.startsWith('Gi') ? '10/100/1000BaseTX' : '10/100BaseTX'}`); }
    return rows.join('\n');
  }, sw);
  add(U, 'show vlan brief', (c) => {
    const rows = [`${pad('VLAN', 6)}${pad('Name', 20)}${pad('Status', 10)}Ports`, `${pad('----', 6)}${pad('--------------------', 20)}${pad('------', 10)}-----`];
    for (const [id, name] of [...c.dev.cfg.vlans].sort((a, b) => a[0] - b[0])) rows.push(`${pad(id, 6)}${pad(name, 20)}${pad('active', 10)}${c.dev.ifs.filter((i) => i.mode !== 'trunk' && i.accessVlan === id).map((i) => SHORT(i.name)).join(', ')}`);
    return rows.join('\n');
  }, ['switch']);
  add(U, 'show mac address-table', (c) => {
    const rows = ['          Mac Address Table', '-------------------------------------------', `${pad('Vlan', 8)}${pad('Mac Address', 18)}${pad('Type', 10)}Ports`, `${pad('----', 8)}${pad('-----------', 18)}${pad('--------', 10)}-----`];
    const e = [...c.dev.mac.values()].sort((a, b) => a.vlan - b.vlan || a.mac.localeCompare(b.mac));
    for (const m of e) rows.push(`${pad(m.vlan, 8)}${pad(m.mac.replace(/:/g, '').replace(/(....)(....)(....)/, '$1.$2.$3'), 18)}${pad('DYNAMIC', 10)}${SHORT(m.port)}`);
    rows.push(`Total Mac Addresses for this criterion: ${e.length}`);
    return rows.join('\n');
  }, sw);
  add(U, 'show ip route', (c) => routeText(c.dev), rt);
  add(U, 'show ip arp', (c) => arpText(c.dev), rt);
  add(U, 'show arp', (c) => arpText(c.dev), rt);
  add(U, 'show ip dhcp binding', (c) => ['IP address       Client-ID', ...[...c.dev.leases].map(([m, ip]) => `${pad(ip, 17)}${m}`)].join('\n'), rt);
  add(U, 'show version', (c) => `PacketLens simulated ${c.dev.type} (not real firmware)\n${c.dev.cfg.hostname} uptime is simulated\n${c.dev.ifs.filter((i) => !i.parent).length} interfaces`, both);
  add(P, 'clear mac address-table dynamic', (c) => { c.dev.mac = new Map(); return ''; }, sw);
  add(P, 'clear arp-cache', (c) => { c.dev.arp = new Map(); return ''; }, rt);
  add(P, 'clear ip dhcp binding *', (c) => { c.dev.leases = new Map(); return ''; }, rt);
  add(['priv'], 'do <*>', null);
  // config mode
  add(CF, 'hostname <n>', (c, a) => { c.dev.cfg.hostname = a[0]; return ''; }, both);
  add(CF, 'ssid <n>', (c, a) => { c.dev.cfg.ssid = a[0]; return ''; }, ['ap']);
  add(CF, 'interface <n>', (c, a) => {
    const i = findIface(c.dev, a.join(' '), true);
    if (!i) return '% Invalid interface';
    if (c.st.importing && !i.parent) i.shutdown = false;
    c.st.ifc = i; c.st.mode = 'if'; return '';
  }, both);
  add(CF, 'vlan <id>', (c, a) => {
    const id = Number(a[0]);
    if (!(id >= 1 && id <= 4094)) return '% Invalid input detected. VLAN IDs are 1-4094.';
    if (!c.dev.cfg.vlans.has(id)) c.dev.cfg.vlans.set(id, `VLAN${String(id).padStart(4, '0')}`);
    c.st.vlan = id; c.st.mode = 'vlan'; return '';
  }, ['switch']);
  add(CF, 'no vlan <id>', (c, a) => { const id = Number(a[0]); if (id === 1) return '% Default VLAN 1 may not be deleted.'; c.dev.cfg.vlans.delete(id); return ''; }, ['switch']);
  add(CF, 'ip route <net> <mask> <nh>', (c, a) => {
    if (![a[0], a[1], a[2]].every(validIp) || !validMask(a[1])) return '% Invalid input detected.';
    if (netOf(a[0], a[1]) !== a[0]) return '%Inconsistent address and mask';
    if (!c.dev.cfg.routes.some((r) => r.net === a[0] && r.mask === a[1] && r.nh === a[2])) c.dev.cfg.routes.push({ net: a[0], mask: a[1], nh: a[2] });
    return '';
  }, rt);
  add(CF, 'no ip route <net> <mask> <nh>', (c, a) => { c.dev.cfg.routes = c.dev.cfg.routes.filter((r) => !(r.net === a[0] && r.mask === a[1] && r.nh === a[2])); return ''; }, rt);
  add(CF, 'ip dhcp pool <n>', (c, a) => { let p = c.dev.cfg.pools.find((x) => x.name === a[0]); if (!p) { p = { name: a[0], net: '', mask: '', router: '', dns: '' }; c.dev.cfg.pools.push(p); } c.st.pool = p; c.st.mode = 'dhcp'; return ''; }, rt);
  add(CF, 'no ip dhcp pool <n>', (c, a) => { c.dev.cfg.pools = c.dev.cfg.pools.filter((p) => p.name !== a[0]); return ''; }, rt);
  add(CF, 'ip dhcp excluded-address <a> <z>', (c, a) => { if (!validIp(a[0]) || (a[1] && !validIp(a[1]))) return '% Invalid input detected.'; c.dev.cfg.excluded.push([a[0], a[1] || a[0]]); return ''; }, rt);
  add(CF, 'exit', (c) => { c.st.mode = 'priv'; return ''; });
  add(CF, 'end', (c) => { c.st.mode = 'priv'; return ''; });
  add(CF, 'access-list <n> <*>', (c, a) => {
    const num = Number(a[0]);
    if (!(num >= 1 && num <= 199) || (num > 99 && num < 100)) return '% Invalid ACL number (use 1-99 standard or 100-199 extended).';
    const ext = num >= 100, e = parseAclEntry(a.slice(1), ext);
    if (typeof e === 'string') return e;
    let acl = c.dev.cfg.acls.get(a[0]); if (!acl) { acl = { ext, entries: [] }; c.dev.cfg.acls.set(a[0], acl); }
    acl.entries.push(e); return '';
  }, rt);
  add(CF, 'no access-list <n>', (c, a) => { c.dev.cfg.acls.delete(a[0]); return ''; }, rt);
  add(CF, 'ip access-list <kind> <name>', (c, a) => {
    const k = a[0].toLowerCase(); if (!'extended'.startsWith(k) && !'standard'.startsWith(k)) return '% Use standard or extended.';
    const ext = 'extended'.startsWith(k); let acl = c.dev.cfg.acls.get(a[1]);
    if (!acl) { acl = { ext, entries: [] }; c.dev.cfg.acls.set(a[1], acl); }
    c.st.acl = acl; c.st.mode = 'acl'; return '';
  }, rt);
  add(['acl'], 'permit <*>', (c, a) => { const e = parseAclEntry(['permit', ...a], c.st.acl.ext); if (typeof e === 'string') return e; c.st.acl.entries.push(e); return ''; });
  add(['acl'], 'deny <*>', (c, a) => { const e = parseAclEntry(['deny', ...a], c.st.acl.ext); if (typeof e === 'string') return e; c.st.acl.entries.push(e); return ''; });
  add(['acl'], 'exit', (c) => { c.st.mode = 'conf'; return ''; });
  add(['acl'], 'end', (c) => { c.st.mode = 'priv'; return ''; });
  add(IF, 'ip access-group <n> <dir>', (c, a) => { const d = a[1].toLowerCase(); if (d !== 'in' && d !== 'out') return '% Direction must be in or out.'; c.st.ifc[d === 'in' ? 'aclIn' : 'aclOut'] = a[0]; return c.dev.cfg.acls.has(a[0]) ? '' : `% Warning: access list ${a[0]} does not exist yet, so nothing is filtered.`; }, rt);
  add(IF, 'no ip access-group <n> <dir>', (c, a) => { c.st.ifc[a[1].toLowerCase() === 'in' ? 'aclIn' : 'aclOut'] = ''; return ''; }, rt);
  add(U, 'show access-lists', (c) => aclShow(c.dev) || '(no access lists configured)', rt);
  add(P, 'clear access-list counters', (c) => { for (const a of c.dev.cfg.acls.values()) a.entries.forEach((e) => { e.hits = 0; }); return ''; }, rt);
  // interface mode
  add(IF, 'description <*>', (c, a) => { c.st.ifc.desc = a.join(' '); return ''; });
  add(IF, 'shutdown', (c) => { c.st.ifc.shutdown = true; return ''; });
  add(IF, 'no shutdown', (c) => { c.st.ifc.shutdown = false; return ''; });
  add(IF, 'ip address dhcp', (c) => { c.st.ifc.dhcp = true; c.st.ifc.ip = ''; c.st.ifc.mask = ''; return '(Simulation: the router interface will not request an address. Static addresses only.)'; }, rt);
  add(IF, 'ip address <ip> <mask>', (c, a) => {
    if (!validIp(a[0]) || !validMask(a[1])) return '% Invalid input detected.';
    const taken = c.dev.ifs.find((i) => i !== c.st.ifc && i.ip && i.mask && inNet(a[0], i.ip, i.mask) && inNet(i.ip, a[0], a[1]));
    if (taken) return `% ${a[0]} overlaps with ${taken.name}`;
    c.st.ifc.ip = a[0]; c.st.ifc.mask = a[1]; c.st.ifc.dhcp = false; return '';
  }, rt);
  add(IF, 'no ip address', (c) => { c.st.ifc.ip = ''; c.st.ifc.mask = ''; c.st.ifc.dhcp = false; return ''; }, rt);
  add(IF, 'encapsulation dot1q <id>', (c, a) => { if (!c.st.ifc.parent) return '% Encapsulation can only be set on sub-interfaces.'; const id = Number(a[0]); if (!(id >= 1 && id <= 4094)) return '% Invalid VLAN'; c.st.ifc.encap = id; return ''; }, rt);
  add(IF, 'switchport mode access', (c) => { c.st.ifc.mode = 'access'; return ''; }, sw);
  add(IF, 'switchport mode trunk', (c) => { c.st.ifc.mode = 'trunk'; return ''; }, sw);
  add(IF, 'switchport access vlan <id>', (c, a) => {
    const id = Number(a[0]);
    if (!(id >= 1 && id <= 4094)) return '% Invalid input detected.';
    c.st.ifc.accessVlan = id; c.st.ifc.mode = 'access';
    return c.dev.cfg.vlans.has(id) ? '' : `% Access VLAN does not exist. Creating vlan ${id}`;
  }, ['switch']);
  add(IF, 'switchport trunk native vlan <id>', (c, a) => { c.st.ifc.nativeVlan = Number(a[0]); return ''; }, sw);
  add(IF, 'switchport trunk allowed vlan <list>', (c, a) => { const s = parseVlanList(a[0]); if (!s) return '% Invalid input detected.'; c.st.ifc.allowed = s; return ''; }, sw);
  add(IF, 'no switchport trunk allowed vlan', (c) => { c.st.ifc.allowed = null; return ''; }, sw);
  add(IF, 'interface <n>', (c, a) => { const i = findIface(c.dev, a.join(' '), true); if (!i) return '% Invalid interface'; if (c.st.importing && !i.parent) i.shutdown = false; c.st.ifc = i; return ''; });
  add(IF, 'exit', (c) => { c.st.mode = 'conf'; return ''; });
  add(IF, 'end', (c) => { c.st.mode = 'priv'; return ''; });
  add(VL, 'name <n>', (c, a) => { c.dev.cfg.vlans.set(c.st.vlan, a[0]); return ''; });
  add(VL, 'exit', (c) => { c.st.mode = 'conf'; return ''; });
  add(VL, 'end', (c) => { c.st.mode = 'priv'; return ''; });
  add(DH, 'network <net> <mask>', (c, a) => { if (!validIp(a[0]) || !validMask(a[1])) return '% Invalid input detected.'; c.st.pool.net = a[0]; c.st.pool.mask = a[1]; return ''; });
  add(DH, 'default-router <ip>', (c, a) => { if (!validIp(a[0])) return '% Invalid input detected.'; c.st.pool.router = a[0]; return ''; });
  add(DH, 'dns-server <ip>', (c, a) => { if (!validIp(a[0])) return '% Invalid input detected.'; c.st.pool.dns = a[0]; return ''; });
  add(DH, 'exit', (c) => { c.st.mode = 'conf'; return ''; });
  add(DH, 'end', (c) => { c.st.mode = 'priv'; return ''; });
  return T;
}
const TABLE = table();
const arpText = (dev) => [`${pad('Protocol', 10)}${pad('Address', 17)}${pad('Hardware Addr', 16)}Interface`, ...[...dev.arp].map(([ip, e]) => `${pad('Internet', 10)}${pad(ip, 17)}${pad(e.mac.replace(/:/g, '').replace(/(....)(....)(....)/, '$1.$2.$3'), 16)}${e.ifname}`)].join('\n');

export function reloadDevice(lab, dev) {
  lab.clearTables(dev);
  resetConfig(dev);
  if (dev.startup) applyConfig(lab, dev, dev.startup);
  flushPending(dev);
}

export function createCli(lab, dev) {
  const st = { mode: 'user', ifc: null, vlan: null, pool: null, importing: false };
  const ctx = { lab, dev, st };
  const promptName = () => dev.cfg.hostname;
  const prompt = () => {
    const h = promptName();
    return { user: `${h}>`, priv: `${h}#`, conf: `${h}(config)#`, if: `${h}(config-${st.ifc && st.ifc.parent ? 'subif' : 'if'})#`, acl: `${h}(config-${st.acl && st.acl.ext ? 'ext' : 'std'}-nacl)#`, vlan: `${h}(config-vlan)#`, dhcp: `${h}(dhcp-config)#` }[st.mode];
  };
  function exec(line) {
    const raw = line.trim();
    if (!raw || raw.startsWith('!')) return '';
    if (raw === '?') return help();
    const toks = raw.split(/\s+/);
    let mode = st.mode;
    if (toks[0].toLowerCase() === 'do' && mode !== 'user' && mode !== 'priv') {
      const saved = st.mode; st.mode = 'priv';
      const out = exec(toks.slice(1).join(' '));
      st.mode = saved; return out;
    }
    const cands = [];
    const collect = () => {
    for (const cmd of TABLE) {
      if (cmd.types && !cmd.types.includes(dev.type)) continue;
      if (!cmd.modes.includes(mode)) continue;
      const m = matchCmd(cmd, toks);
      if (m) cands.push(m);
    }
    };
    collect();
    if (!cands.length && (mode === 'if' || mode === 'vlan' || mode === 'dhcp' || mode === 'acl')) { mode = 'conf'; collect(); if (cands.length) st.mode = 'conf'; }
    if (!cands.length) return mode === 'user' && /^(conf|write|copy|reload|erase|clear)/i.test(raw) ? '% Invalid input detected at \'^\' marker. (Type "enable" first.)' : "% Invalid input detected at '^' marker.";
    cands.sort((a, b) => b.exact - a.exact);
    if (cands.length > 1 && cands[0].exact === cands[1].exact && cands[0].cmd.toks.join(' ') !== cands[1].cmd.toks.join(' ')) return '% Ambiguous command: "' + raw + '"';
    const best = cands[0];
    if (!best.cmd.fn) return '';
    const out = best.cmd.fn(ctx, best.args);
    return out || '';
  }
  function help() {
    const names = new Set();
    for (const cmd of TABLE) if ((!cmd.types || cmd.types.includes(dev.type)) && cmd.modes.includes(st.mode) && cmd.fn) names.add(cmd.toks.join(' '));
    return 'Commands here:\n  ' + [...names].join('\n  ');
  }
  return { st, exec, prompt, help };
}

function matchCmd(cmd, toks) {
  const args = [];
  let exact = 0;
  const p = cmd.toks;
  for (let i = 0; i < p.length; i++) {
    const pt = p[i];
    if (pt === '<*>') { if (i >= toks.length) return null; args.push(...toks.slice(i)); return { cmd, args, exact }; }
    if (i >= toks.length) { if (pt.startsWith('<') && i === p.length - 1 && cmd.toks.length - 1 === i && (pt === '<z>' || pt === '<n>' && false)) return { cmd, args, exact }; return null; }
    if (pt.startsWith('<')) args.push(toks[i]);
    else if (pt === toks[i].toLowerCase()) exact++;
    else if (!pt.startsWith(toks[i].toLowerCase())) return null;
  }
  if (toks.length > p.length) { if (p.length && p[p.length - 1] === '<n>' && cmd.toks[0] === 'interface') { args.push(...toks.slice(p.length)); return { cmd, args, exact }; } return null; }
  return { cmd, args, exact };
}

// Apply configuration text. Replaces the device configuration.
export function applyConfig(lab, dev, text) {
  const cli = createCli(lab, dev);
  cli.st.mode = 'conf'; cli.st.importing = true;
  const errors = [];
  for (const line of String(text).split(/\r?\n/)) {
    const t = line.trim();
    if (!t || t.startsWith('!') || /^(end|Building|Current|Using)/i.test(t)) { if (/^end/i.test(t)) cli.st.mode = 'conf'; continue; }
    if (!/^\s/.test(line) && cli.st.mode !== 'conf') cli.st.mode = 'conf';
    const out = cli.exec(t);
    if (/^%/.test(out) && !/Creating vlan/.test(out)) errors.push(`${t}: ${out}`);
  }
  return errors;
}

export function importConfig(lab, dev, text) {
  lab.clearTables(dev);
  resetConfig(dev);
  return applyConfig(lab, dev, text);
}

// ---- PC and server command prompt ----
const ipcfg = (dev, full) => {
  const i = dev.ifs[0], c = dev.cfg;
  const L = ['', 'Ethernet adapter FastEthernet0:', ''];
  if (full) L.push(`   Physical Address. . . . . . . . . : ${i.mac.toUpperCase().replace(/:/g, '-')}`, `   DHCP Enabled. . . . . . . . . . . : ${c.dhcp ? 'Yes' : 'No'}`);
  L.push(`   IPv4 Address. . . . . . . . . . . : ${i.ip || '(none)'}`, `   Subnet Mask . . . . . . . . . . . : ${i.mask || '(none)'}`, `   Default Gateway . . . . . . . . . : ${c.gateway || '(none)'}`);
  if (full) L.push(`   DNS Servers . . . . . . . . . . . : ${c.dns || '(none)'}`);
  return L.join('\n');
};
function resolveTarget(lab, dev, t) {
  if (validIp(t)) return { ip: t };
  const r = nslookup(lab, dev, t);
  return r.ok ? { ip: r.ip, name: t } : { err: r.err.startsWith('Non-existent') ? `Ping request could not find host ${t}. Please check the name and try again.` : r.err };
}
export function hostExec(lab, dev, line) {
  const toks = line.trim().split(/\s+/).filter(Boolean);
  if (!toks.length) return '';
  const cmd = toks[0].toLowerCase(), c = dev.cfg, i = dev.ifs[0];
  if (cmd === 'help' || cmd === '?') return ['ipconfig [/all|/renew|/release]', 'ping [-n count] <host|ip>', 'tracert <host|ip>', 'arp -a', 'nslookup <name>', 'ip address <ip> <mask> [gateway]   (static address)', 'dns-server <ip>', 'hostname <name>', dev.type === 'server' ? 'dns add <name> <ip> | dns list | dns remove <name>' : ''].filter(Boolean).join('\n');
  if (cmd === 'ipconfig') {
    const a = (toks[1] || '').toLowerCase();
    if (a === '/renew') { const r = dhcpRenew(lab, dev); return r.err ? r.err : ipcfg(dev, false); }
    if (a === '/release') { i.ip = ''; i.mask = ''; c.gateway = ''; c.dhcp = false; return ipcfg(dev, false); }
    return ipcfg(dev, a === '/all');
  }
  if (cmd === 'ip' && toks[1] === 'address') {
    if (!validIp(toks[2]) || !validMask(toks[3] || '') || (toks[4] && !validIp(toks[4]))) return 'Usage: ip address <ip> <mask> [gateway]';
    i.ip = toks[2]; i.mask = toks[3]; c.gateway = toks[4] || ''; c.dhcp = false; return ipcfg(dev, false);
  }
  if (cmd === 'dns-server') { if (!validIp(toks[1])) return 'Usage: dns-server <ip>'; c.dns = toks[1]; return ''; }
  if (cmd === 'hostname') { if (!toks[1]) return c.hostname; c.hostname = toks[1]; dev.name = toks[1]; return ''; }
  if (cmd === 'arp') return ['Interface: ' + (i.ip || '(none)'), '  Internet Address      Physical Address', ...[...dev.arp].map(([ip, e]) => `  ${pad(ip, 22)}${e.mac.replace(/:/g, '-')}`)].join('\n');
  if (cmd === 'nslookup') {
    if (!toks[1]) return 'Usage: nslookup <name>';
    const r = nslookup(lab, dev, toks[1]);
    return r.err ? r.err : `Server:  ${r.server}\n\nName:    ${toks[1]}\nAddress: ${r.ip}`;
  }
  if (cmd === 'dns' && dev.type === 'server') {
    if (toks[1] === 'add' && toks[2] && validIp(toks[3])) { c.dnsRecords[toks[2].toLowerCase()] = toks[3]; return ''; }
    if (toks[1] === 'remove') { delete c.dnsRecords[(toks[2] || '').toLowerCase()]; return ''; }
    if (toks[1] === 'list') return Object.entries(c.dnsRecords).map(([n, ip]) => `${n}  A  ${ip}`).join('\n') || '(no records)';
    return 'Usage: dns add <name> <ip> | dns list | dns remove <name>';
  }
  if (cmd === 'ping') {
    let n = 4; const a = toks.slice(1);
    if (a[0] === '-n') { n = Math.min(Math.max(Number(a[1]) || 4, 1), 20); a.splice(0, 2); }
    if (!a[0]) return 'Usage: ping [-n count] <host|ip>';
    const t = resolveTarget(lab, dev, a[0]);
    if (t.err) return t.err;
    if (!i.ip) return 'PING: transmit failed. General failure. (this PC has no IP address)';
    const res = ping(lab, dev, t.ip, n);
    const L = [`Pinging ${a[0]}${t.name ? ` [${t.ip}]` : ''} with 32 bytes of data:`];
    let ok = 0; const ms = [];
    for (const r of res) {
      if (r.kind === 'reply') { ok++; ms.push(r.depth); L.push(`Reply from ${r.from}: bytes=32 time=${r.depth}ms TTL=${r.ttl}`); }
      else if (r.kind === 'timeout') L.push('Request timed out.');
      else if (r.kind === 'ttl') L.push(`Reply from ${r.from}: TTL expired in transit.`);
      else if (r.kind === 'unreach') L.push(r.code === 13 ? `Reply from ${r.from}: Communication administratively prohibited.` : `Reply from ${r.from}: Destination ${r.code === 0 ? 'net' : 'host'} unreachable.`);
      else L.push('Destination host unreachable. (no route and no default gateway)');
    }
    L.push('', `Ping statistics for ${t.ip}:`, `    Packets: Sent = ${n}, Received = ${ok}, Lost = ${n - ok} (${Math.round(((n - ok) / n) * 100)}% loss)`);
    if (ok) L.push(`Approximate round trip times in milli-seconds (simulated):`, `    Minimum = ${Math.min(...ms)}ms, Maximum = ${Math.max(...ms)}ms, Average = ${Math.round(ms.reduce((x, y) => x + y, 0) / ms.length)}ms`);
    return L.join('\n');
  }
  if (cmd === 'tracert' || cmd === 'traceroute') {
    if (!toks[1]) return 'Usage: tracert <host|ip>';
    const t = resolveTarget(lab, dev, toks[1]);
    if (t.err) return t.err;
    const hops = traceroute(lab, dev, t.ip);
    const L = [`Tracing route to ${toks[1]}${t.name ? ` [${t.ip}]` : ''} over a maximum of 12 hops:`, ''];
    for (const h of hops) L.push(h.kind === 'timeout' || h.kind === 'noroute' ? `${pad(h.hop, 4)}*        Request timed out.` : `${pad(h.hop, 4)}${pad(h.depth + ' ms', 9)}${h.from}${h.kind === 'unreach' ? '  (destination unreachable)' : ''}`);
    L.push('', hops.length && hops[hops.length - 1].kind === 'reply' ? 'Trace complete.' : 'Trace did not reach the destination.');
    return L.join('\n');
  }
  return `'${toks[0]}' is not recognized. Type help for the list of commands.`;
}

// ---- lab save and load (browser storage and config export) ----
export function exportLab(lab) {
  return {
    v: 1, macCounter: lab.macCounter, idCounter: lab.idCounter,
    devices: [...lab.devices.values()].map((d) => ({
      id: d.id, type: d.type, name: d.name, x: d.x, y: d.y, startup: d.startup,
      macs: d.ifs.filter((i) => !i.parent).map((i) => i.mac),
      running: isL2(d) || d.type === 'router' ? genRunning(d) : null,
      host: d.type === 'pc' || d.type === 'server' ? { ip: d.ifs[0].ip, mask: d.ifs[0].mask, gateway: d.cfg.gateway, dns: d.cfg.dns, dhcp: d.cfg.dhcp, dnsRecords: d.cfg.dnsRecords, hostname: d.cfg.hostname } : null,
    })),
    cables: lab.cables.map((c) => ({ a: c.a, b: c.b })),
  };
}
export function importLab(data) {
  const lab = new Lab();
  if (!data || data.v !== 1) throw new Error('Not a PacketLens lab file');
  lab.macCounter = data.macCounter || 1; lab.idCounter = data.idCounter || 1;
  for (const d of data.devices) {
    const dev = lab.addDevice(d.type, d.name, d.x, d.y, d.id);
    lab.macCounter = Math.max(lab.macCounter, data.macCounter || 1);
    const phys = dev.ifs.filter((i) => !i.parent);
    (d.macs || []).forEach((m, k) => { if (phys[k]) phys[k].mac = m; });
    dev.startup = d.startup || null;
    if (d.running) applyConfig(lab, dev, d.running);
    if (d.host) { Object.assign(dev.cfg, { gateway: d.host.gateway || '', dns: d.host.dns || '', dhcp: !!d.host.dhcp, dnsRecords: d.host.dnsRecords || {}, hostname: d.host.hostname || dev.name }); dev.ifs[0].ip = d.host.ip || ''; dev.ifs[0].mask = d.host.mask || ''; }
  }
  for (const c of data.cables || []) lab.connect(c.a.dev, c.a.if, c.b.dev, c.b.if);
  return lab;
}
export { lenToMask, bcastOf, intToIp, maskToLen };
