import test from 'node:test';
import assert from 'node:assert/strict';
import { Lab, ping, traceroute, dhcpRenew, nslookup } from '../src/net.js';
import { createCli, hostExec, genRunning, importConfig, exportLab, importLab } from '../src/cli.js';
import { analyzeCapture } from '../src/flows.js';

function vlanLab() {
  const lab = new Lab();
  const sw = lab.addDevice('switch', 'SW1'), r = lab.addDevice('router', 'R1'), a = lab.addDevice('pc', 'PCA'), b = lab.addDevice('pc', 'PCB');
  lab.connect(a.id, 'FastEthernet0', sw.id, 'FastEthernet0/1'); lab.connect(b.id, 'FastEthernet0', sw.id, 'FastEthernet0/2'); lab.connect(r.id, 'GigabitEthernet0/0', sw.id, 'GigabitEthernet0/1');
  const run = (dev, txt) => { const c = dev._cli || (dev._cli = createCli(lab, dev)); return txt.trim().split('\n').map((l) => c.exec(l)).join('\n'); };
  return { lab, sw, r, a, b, run };
}
const SW = 'enable\nconf t\nvlan 10\n name SALES\nvlan 20\n name HR\ninterface fa0/1\n switchport access vlan 10\ninterface fa0/2\n switchport access vlan 20\ninterface gi0/1\n switchport mode trunk\nend';
const RT = 'enable\nconf t\ninterface gi0/0\n no shutdown\ninterface gi0/0.10\n encapsulation dot1q 10\n ip address 10.0.10.1 255.255.255.0\ninterface gi0/0.20\n encapsulation dot1q 20\n ip address 10.0.20.1 255.255.255.0\nend';

test('switch learns MACs, floods unknown unicast, then forwards only to the learned port', () => {
  const lab = new Lab();
  const sw = lab.addDevice('switch'), p = [1, 2, 3].map(() => lab.addDevice('pc'));
  p.forEach((d, i) => { lab.connect(d.id, 'FastEthernet0', sw.id, `FastEthernet0/${i + 1}`); d.ifs[0].ip = `192.168.0.${i + 1}`; d.ifs[0].mask = '255.255.255.0'; });
  assert.equal(ping(lab, p[0], '192.168.0.2', 1)[0].kind, 'reply');
  assert.equal(sw.mac.size, 2);
  const first = lab.events.filter((e) => e.to.dev === p[2].id).length;
  assert.ok(first >= 1, 'the ARP broadcast reached the third PC');
  lab.clearEvents();
  ping(lab, p[0], '192.168.0.2', 1);
  assert.equal(lab.events.filter((e) => e.to.dev === p[2].id).length, 0, 'known unicast no longer reaches the third PC');
});

test('VLANs isolate hosts, a router on a stick routes between them with tagged frames', () => {
  const { lab, sw, r, a, b, run } = vlanLab();
  run(sw, SW); run(r, RT);
  hostExec(lab, a, 'ip address 10.0.10.2 255.255.255.0 10.0.10.1');
  hostExec(lab, b, 'ip address 10.0.20.2 255.255.255.0 10.0.20.1');
  const res = ping(lab, a, '10.0.20.2', 2);
  assert.deepEqual(res.map((x) => x.kind), ['reply', 'reply']);
  assert.equal(res[1].ttl, 63, 'one router hop decrements TTL once');
  assert.ok(lab.events.some((e) => e.bytes[12] === 0x81 && e.bytes[13] === 0), 'trunk carries 802.1Q tagged frames');
  assert.ok(lab.events.some((e) => e.from.dev === a.id && e.bytes[12] !== 0x81), 'access ports carry untagged frames');
  const hops = traceroute(lab, a, '10.0.20.2');
  assert.deepEqual(hops.map((h) => h.from), ['10.0.10.1', '10.0.20.2']);
  assert.deepEqual(hops.map((h) => h.hop), [1, 2]);
  assert.match(hostExec(lab, a, 'tracert 10.0.20.2'), /\n2 +\d+ ms +10\.0\.20\.2/);
  // same hosts in the same VLAN need no router, in different VLANs without a router they cannot talk
  run(r, 'conf t\ninterface gi0/0\n shutdown\nend');
  assert.equal(ping(lab, a, '10.0.20.2', 1)[0].kind, 'timeout');
});

test('a VLAN that does not exist on the switch blocks its ports', () => {
  const { lab, sw, a, b, run } = vlanLab();
  run(sw, 'enable\nconf t\ninterface fa0/1\n switchport access vlan 30\ninterface fa0/2\n switchport access vlan 30\nend');
  hostExec(lab, a, 'ip address 10.1.1.1 255.255.255.0'); hostExec(lab, b, 'ip address 10.1.1.2 255.255.255.0');
  assert.equal(ping(lab, a, '10.1.1.2', 1)[0].kind, 'timeout');
  run(sw, 'conf t\nvlan 30\nend');
  assert.equal(ping(lab, a, '10.1.1.2', 1)[0].kind, 'reply');
});

test('router reports unreachable networks and expired TTL', () => {
  const { lab, sw, r, a, run } = vlanLab();
  run(sw, SW); run(r, RT);
  hostExec(lab, a, 'ip address 10.0.10.2 255.255.255.0 10.0.10.1');
  const x = ping(lab, a, '172.16.0.9', 1)[0];
  assert.equal(x.kind, 'unreach'); assert.equal(x.from, '10.0.10.1');
  assert.equal(ping(lab, a, '10.0.20.77', 1)[0].kind, 'timeout', 'a live subnet with no such host just times out');
  run(r, 'conf t\nip route 172.16.0.0 255.255.0.0 10.0.20.50\nend');
  assert.equal(ping(lab, a, '172.16.0.9', 1)[0].kind, 'timeout', 'static route to a next hop that does not exist');
});

test('static routes between two routers work in both directions', () => {
  const lab = new Lab();
  const r1 = lab.addDevice('router', 'R1'), r2 = lab.addDevice('router', 'R2'), a = lab.addDevice('pc'), b = lab.addDevice('pc');
  lab.connect(a.id, 'FastEthernet0', r1.id, 'GigabitEthernet0/0'); lab.connect(r1.id, 'GigabitEthernet0/1', r2.id, 'GigabitEthernet0/1'); lab.connect(r2.id, 'GigabitEthernet0/0', b.id, 'FastEthernet0');
  const c1 = createCli(lab, r1), c2 = createCli(lab, r2);
  for (const l of ['enable', 'conf t', 'interface gi0/0', 'ip address 10.1.0.1 255.255.255.0', 'no shutdown', 'interface gi0/1', 'ip address 10.9.0.1 255.255.255.252', 'no shutdown', 'exit', 'ip route 10.2.0.0 255.255.255.0 10.9.0.2', 'end']) c1.exec(l);
  for (const l of ['enable', 'conf t', 'interface gi0/0', 'ip address 10.2.0.1 255.255.255.0', 'no shutdown', 'interface gi0/1', 'ip address 10.9.0.2 255.255.255.252', 'no shutdown', 'exit', 'ip route 10.1.0.0 255.255.255.0 10.9.0.1', 'end']) c2.exec(l);
  hostExec(lab, a, 'ip address 10.1.0.10 255.255.255.0 10.1.0.1'); hostExec(lab, b, 'ip address 10.2.0.10 255.255.255.0 10.2.0.1');
  const r = ping(lab, a, '10.2.0.10', 1)[0];
  assert.equal(r.kind, 'reply'); assert.equal(r.ttl, 62);
  assert.deepEqual(traceroute(lab, a, '10.2.0.10').map((h) => h.from), ['10.1.0.1', '10.9.0.2', '10.2.0.10']);
  assert.match(c1.exec('show ip route'), /S {4}10\.2\.0\.0\/24 \[1\/0\] via 10\.9\.0\.2/);
});

test('DHCP server on the router and DNS on a server', () => {
  const lab = new Lab();
  const r = lab.addDevice('router', 'R1'), sw = lab.addDevice('switch'), p = lab.addDevice('pc'), q = lab.addDevice('pc'), s = lab.addDevice('server');
  lab.connect(r.id, 'GigabitEthernet0/0', sw.id, 'FastEthernet0/1'); lab.connect(p.id, 'FastEthernet0', sw.id, 'FastEthernet0/2'); lab.connect(q.id, 'FastEthernet0', sw.id, 'FastEthernet0/3'); lab.connect(s.id, 'FastEthernet0', sw.id, 'FastEthernet0/4');
  const c = createCli(lab, r);
  for (const l of ['enable', 'conf t', 'interface gi0/0', 'ip address 192.168.5.1 255.255.255.0', 'no shutdown', 'exit', 'ip dhcp excluded-address 192.168.5.1 192.168.5.10', 'ip dhcp pool LAN', 'network 192.168.5.0 255.255.255.0', 'default-router 192.168.5.1', 'dns-server 192.168.5.5', 'end']) c.exec(l);
  hostExec(lab, s, 'ip address 192.168.5.5 255.255.255.0 192.168.5.1'); hostExec(lab, s, 'dns add www.lab.test 192.168.5.5');
  assert.match(hostExec(lab, p, 'ipconfig /renew'), /192\.168\.5\.11/);
  assert.match(hostExec(lab, q, 'ipconfig /renew'), /192\.168\.5\.12/);
  assert.match(hostExec(lab, p, 'ipconfig /renew'), /192\.168\.5\.11/, 'same client keeps its lease');
  assert.equal(p.cfg.gateway, '192.168.5.1'); assert.equal(p.cfg.dns, '192.168.5.5');
  assert.match(hostExec(lab, p, 'nslookup www.lab.test'), /Address: 192\.168\.5\.5/);
  assert.match(hostExec(lab, p, 'nslookup nope.lab.test'), /Non-existent domain/);
  assert.match(hostExec(lab, p, 'ping -n 1 www.lab.test'), /Received = 1/);
  assert.match(c.exec('show ip dhcp binding'), /192\.168\.5\.12/);
});

test('CLI: abbreviations, errors, modes, no-forms', () => {
  const lab = new Lab(); const r = lab.addDevice('router', 'R1'); const c = createCli(lab, r);
  assert.equal(c.prompt(), 'R1>');
  assert.match(c.exec('conf t'), /Invalid input/, 'needs enable first');
  c.exec('en'); assert.equal(c.prompt(), 'R1#');
  c.exec('conf t'); assert.equal(c.prompt(), 'R1(config)#');
  c.exec('hostname Edge'); assert.equal(c.prompt(), 'Edge(config)#');
  c.exec('int g0/1'); assert.equal(c.prompt(), 'Edge(config-if)#');
  assert.match(c.exec('ip address 300.1.1.1 255.255.255.0'), /Invalid/);
  assert.match(c.exec('ip address 10.0.0.1 255.0.255.0'), /Invalid/);
  c.exec('ip address 10.0.0.1 255.255.255.0'); c.exec('no shutdown');
  c.exec('interface gi0/2');
  assert.match(c.exec('ip address 10.0.0.9 255.255.255.0'), /overlaps/);
  assert.match(c.exec('vlan 5'), /Invalid/, 'router has no vlan command');
  c.exec('end');
  assert.match(c.exec('sh ip int br'), /GigabitEthernet0\/1 +10\.0\.0\.1/);
  assert.match(c.exec('show run'), /ip address 10\.0\.0\.1 255\.255\.255\.0/);
  assert.match(c.exec('show startup-config'), /not present/);
  c.exec('write memory'); assert.match(c.exec('show startup-config'), /hostname Edge/);
  c.exec('conf t'); c.exec('hostname Changed'); c.exec('end');
  c.exec('reload'); assert.equal(r.cfg.hostname, 'Edge', 'reload restores the saved startup-config');
  assert.match(c.exec('show'), /Invalid/);
});

test('configs export and import as text and round trip exactly', () => {
  const { lab, sw, r, run } = vlanLab();
  run(sw, SW); run(r, RT + '\nconf t\nip route 192.0.2.0 255.255.255.0 10.0.10.9\ninterface gi0/1\n description to-isp\n ip address 203.0.113.2 255.255.255.252\n no shutdown\nip dhcp pool P\n network 10.0.10.0 255.255.255.0\n default-router 10.0.10.1\nend');
  for (const d of [sw, r]) {
    const text = genRunning(d);
    const copy = lab.addDevice(d.type, d.name);
    assert.deepEqual(importConfig(lab, copy, text), []);
    assert.equal(genRunning(copy), text);
  }
  const lab2 = importLab(JSON.parse(JSON.stringify(exportLab(lab))));
  assert.equal(genRunning(lab2.devices.get(r.id)), genRunning(r));
  assert.equal(lab2.cables.length, lab.cables.length);
  assert.equal([...lab2.devices.values()].find((d) => d.name === 'PCA').ifs[0].mac, [...lab.devices.values()].find((d) => d.name === 'PCA').ifs[0].mac);
  assert.deepEqual(importConfig(lab, lab.addDevice('router'), 'interface gi9/9\n frobnicate\n').length, 2);
});

test('every simulated frame dissects cleanly in the packet viewer', () => {
  const { lab, sw, r, a, b, run } = vlanLab();
  run(sw, SW); run(r, RT);
  hostExec(lab, a, 'ip address 10.0.10.2 255.255.255.0 10.0.10.1'); hostExec(lab, b, 'ip address 10.0.20.2 255.255.255.0 10.0.20.1');
  hostExec(lab, a, 'ping -n 2 10.0.20.2'); hostExec(lab, a, 'tracert 10.0.20.2');
  const cap = analyzeCapture({ packets: lab.events.map((e, i) => ({ ts: 1700000000 + i * 0.001, data: e.bytes })), linktype: 1, format: 'lab' });
  assert.ok(cap.packets.length > 20);
  const bad = cap.packets.filter((d) => d.errors.length);
  assert.deepEqual(bad.map((d) => d.errors), []);
  assert.ok(cap.packets.some((d) => d.protoLabel === 'ARP') && cap.packets.some((d) => d.protoLabel === 'ICMP'));
  assert.ok(cap.packets.some((d) => d.fields['vlan.id'] || d.fields['vlan.vid'] || d.fields['vlan']), 'VLAN tags are decoded');
});

test('a switching loop is cut off instead of freezing the browser', () => {
  const lab = new Lab();
  const s1 = lab.addDevice('switch'), s2 = lab.addDevice('switch'), p = lab.addDevice('pc'), q = lab.addDevice('pc');
  lab.connect(s1.id, 'FastEthernet0/1', s2.id, 'FastEthernet0/1'); lab.connect(s1.id, 'FastEthernet0/2', s2.id, 'FastEthernet0/2');
  lab.connect(p.id, 'FastEthernet0', s1.id, 'FastEthernet0/3'); lab.connect(q.id, 'FastEthernet0', s2.id, 'FastEthernet0/3');
  p.ifs[0].ip = '10.0.0.1'; p.ifs[0].mask = '255.255.255.0'; q.ifs[0].ip = '10.0.0.2'; q.ifs[0].mask = '255.255.255.0';
  const t0 = Date.now();
  ping(lab, p, '10.0.0.2', 1);
  assert.ok(lab.storm, 'storm detected');
  assert.ok(Date.now() - t0 < 2000);
});

test('ACLs: extended deny on an interface blocks ping, permits the rest, counts hits and round-trips', () => {
  const { lab, sw, r, a, b, run } = vlanLab();
  run(sw, SW); run(r, RT);
  hostExec(lab, a, 'ip address 10.0.10.2 255.255.255.0 10.0.10.1');
  hostExec(lab, b, 'ip address 10.0.20.2 255.255.255.0 10.0.20.1');
  assert.equal(ping(lab, a, '10.0.20.2', 1)[0].kind, 'reply');
  const out = run(r, 'enable\nconf t\nip access-list extended BLOCK\n deny icmp 10.0.10.0 0.0.0.255 host 10.0.20.2\n permit ip any any\nexit\ninterface gi0/0.10\n ip access-group BLOCK in\nend\nshow access-lists');
  assert.match(out, /Extended IP access list BLOCK/);
  const res = ping(lab, a, '10.0.20.2', 1)[0];
  assert.equal(res.kind, 'unreach');
  assert.equal(res.code, 13);
  assert.equal(ping(lab, b, '10.0.10.2', 1)[0].kind, 'timeout', 'the echo reply re-enters through the filtered interface, as on a real router');
  assert.match(run(r, 'show access-lists'), /2 matches/);
  const cfg = genRunning(r);
  assert.match(cfg, /ip access-list extended BLOCK/);
  assert.match(cfg, /ip access-group BLOCK in/);
  importConfig(lab, r, cfg);
  assert.equal(genRunning(r), cfg);
  run(r, 'conf t\ninterface gi0/0.10\n no ip access-group BLOCK in\nend');
  assert.equal(ping(lab, a, '10.0.20.2', 1)[0].kind, 'reply');
});

test('ACLs: numbered standard list has an implicit deny', () => {
  const { lab, sw, r, a, b, run } = vlanLab();
  run(sw, SW); run(r, RT);
  hostExec(lab, a, 'ip address 10.0.10.2 255.255.255.0 10.0.10.1');
  hostExec(lab, b, 'ip address 10.0.20.2 255.255.255.0 10.0.20.1');
  run(r, 'enable\nconf t\naccess-list 5 permit host 10.0.10.9\ninterface gi0/0.20\n ip access-group 5 out\nend');
  assert.equal(ping(lab, a, '10.0.20.2', 1)[0].code, 13);
  assert.match(run(r, 'conf t\naccess-list 100 permit tcp any any eq banana'), /Invalid port/);
});
