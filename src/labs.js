// Preset labs with goals. Goals are checked passively from device state and from
// what has actually happened in the lab (a successful ping, a saved config, a lease).
import { Lab, ifaceUp } from './net.js';
import { createCli, hostExec } from './cli.js';

const clis = new WeakMap();
export function cliFor(lab, dev) { if (!clis.has(dev)) clis.set(dev, createCli(lab, dev)); return clis.get(dev); }
export function script(lab, dev, text) {
  const cli = cliFor(lab, dev);
  for (const l of text.trim().split('\n')) {
    if (dev.type === 'pc' || dev.type === 'server') hostExec(lab, dev, l); else cli.exec(l);
  }
}
const byName = (lab, name) => [...lab.devices.values()].find((d) => d.name === name);
const reached = (lab, from, ip) => { const d = byName(lab, from); return !!d && d.reached.has(ip); };
const up = (lab, name, ifn) => { const d = byName(lab, name); const i = d && d.ifs.find((x) => x.name === ifn); return !!i && !!i.ip && !i.shutdown && ifaceUp(d, i); };
const saved = (lab, name, re) => { const d = byName(lab, name); return !!d && !!d.startup && re.test(d.startup); };

function mk(lab, spec) {
  const out = {};
  for (const [name, type, x, y] of spec) out[name] = lab.addDevice(type, name, x, y);
  return out;
}
const SW = 'FastEthernet0/', FE = 'FastEthernet0';

export const PRESETS = [
  {
    id: 'switch', title: 'Switch basics: MAC learning',
    intro: 'Three PCs on one switch. Ping between them and watch the switch learn which port each MAC address is on. The first frame to an unknown address is flooded to every port, later ones go to one port only.',
    build() {
      const lab = new Lab();
      const d = mk(lab, [['PC1', 'pc', 130, 120], ['PC2', 'pc', 130, 400], ['PC3', 'pc', 770, 260], ['SW1', 'switch', 450, 260]]);
      lab.connect(d.PC1.id, FE, d.SW1.id, SW + '1'); lab.connect(d.PC2.id, FE, d.SW1.id, SW + '2'); lab.connect(d.PC3.id, FE, d.SW1.id, SW + '3');
      ['PC1', 'PC2', 'PC3'].forEach((n, i) => script(lab, d[n], `ip address 192.168.0.${i + 1} 255.255.255.0`));
      return lab;
    },
    goals: [
      ['PC1 pings PC2 (192.168.0.2) successfully', (lab) => reached(lab, 'PC1', '192.168.0.2')],
      ['PC2 pings PC3 (192.168.0.3) successfully', (lab) => reached(lab, 'PC2', '192.168.0.3')],
      ['The switch has learned all three MAC addresses (open SW1, then "show mac address-table")', (lab) => byName(lab, 'SW1').mac.size >= 3],
    ],
    hints: ['Click PC1, open its Terminal tab and type: ping 192.168.0.2', 'Then click SW1 and type: enable, then: show mac address-table'],
    solution: [['PC1', 'ping 192.168.0.2'], ['PC2', 'ping 192.168.0.3'], ['PC3', 'ping 192.168.0.1']],
  },
  {
    id: 'router', title: 'Two networks and a router',
    intro: 'PC1 and PC2 are on different networks. The router has no configuration yet: its ports are shut down, which is how real routers start. Give each router port an address, bring it up and make the ping work.',
    build() {
      const lab = new Lab();
      const d = mk(lab, [['PC1', 'pc', 130, 260], ['R1', 'router', 450, 260], ['PC2', 'pc', 770, 260]]);
      lab.connect(d.PC1.id, FE, d.R1.id, 'GigabitEthernet0/0'); lab.connect(d.R1.id, 'GigabitEthernet0/1', d.PC2.id, FE);
      script(lab, d.PC1, 'ip address 192.168.1.10 255.255.255.0 192.168.1.1'); script(lab, d.PC2, 'ip address 192.168.2.10 255.255.255.0 192.168.2.1');
      return lab;
    },
    goals: [
      ['R1 Gi0/0 has 192.168.1.1 and is up', (lab) => up(lab, 'R1', 'GigabitEthernet0/0') && byName(lab, 'R1').ifs[0].ip === '192.168.1.1'],
      ['R1 Gi0/1 has 192.168.2.1 and is up', (lab) => up(lab, 'R1', 'GigabitEthernet0/1') && byName(lab, 'R1').ifs[1].ip === '192.168.2.1'],
      ['PC1 pings PC2 (192.168.2.10) successfully', (lab) => reached(lab, 'PC1', '192.168.2.10')],
      ['R1 configuration is saved (write memory)', (lab) => saved(lab, 'R1', /192\.168\.2\.1/)],
    ],
    hints: ['On R1: enable, configure terminal, interface gi0/0, ip address 192.168.1.1 255.255.255.0, no shutdown', 'Repeat for gi0/1 with 192.168.2.1. Router ports start shut down.', 'Finish with: end, then write memory'],
    solution: [['R1', 'enable\nconf t\ninterface gi0/0\nip address 192.168.1.1 255.255.255.0\nno shutdown\ninterface gi0/1\nip address 192.168.2.1 255.255.255.0\nno shutdown\nend\nwrite memory'], ['PC1', 'ping 192.168.2.10']],
  },
  {
    id: 'vlan', title: 'VLANs and router-on-a-stick',
    intro: 'Sales and HR PCs share one switch. Put them in separate VLANs, then let them talk through the router using one trunk cable and two sub-interfaces. Frames on the trunk carry 802.1Q tags: open them in Analyze to see the VLAN ID.',
    build() {
      const lab = new Lab();
      const d = mk(lab, [['PC-Sales', 'pc', 130, 130], ['PC-HR', 'pc', 130, 390], ['SW1', 'switch', 430, 260], ['R1', 'router', 770, 260]]);
      lab.connect(d['PC-Sales'].id, FE, d.SW1.id, SW + '1'); lab.connect(d['PC-HR'].id, FE, d.SW1.id, SW + '2'); lab.connect(d.R1.id, 'GigabitEthernet0/0', d.SW1.id, 'GigabitEthernet0/1');
      script(lab, d['PC-Sales'], 'ip address 10.0.10.2 255.255.255.0 10.0.10.1'); script(lab, d['PC-HR'], 'ip address 10.0.20.2 255.255.255.0 10.0.20.1');
      return lab;
    },
    goals: [
      ['SW1 has VLAN 10 and VLAN 20', (lab) => { const v = byName(lab, 'SW1').cfg.vlans; return v.has(10) && v.has(20); }],
      ['PC-Sales is in VLAN 10 and PC-HR in VLAN 20 (access ports Fa0/1 and Fa0/2)', (lab) => { const s = byName(lab, 'SW1'); return s.ifs[0].accessVlan === 10 && s.ifs[1].accessVlan === 20; }],
      ['PC-Sales pings PC-HR (10.0.20.2) successfully', (lab) => reached(lab, 'PC-Sales', '10.0.20.2')],
      ['SW1 and R1 configurations are saved', (lab) => saved(lab, 'SW1', /vlan 20/) && saved(lab, 'R1', /dot1Q 20/)],
    ],
    hints: ['SW1: vlan 10, vlan 20, then fa0/1 -> switchport access vlan 10, fa0/2 -> switchport access vlan 20', 'SW1 gi0/1: switchport mode trunk', 'R1: interface gi0/0 no shutdown, then interface gi0/0.10 with encapsulation dot1q 10 and ip address 10.0.10.1 255.255.255.0, and gi0/0.20 the same with 20 and 10.0.20.1', 'Save both devices with write memory'],
    solution: [['SW1', 'enable\nconf t\nvlan 10\nname SALES\nvlan 20\nname HR\ninterface fa0/1\nswitchport access vlan 10\ninterface fa0/2\nswitchport access vlan 20\ninterface gi0/1\nswitchport mode trunk\nend\nwrite memory'], ['R1', 'enable\nconf t\ninterface gi0/0\nno shutdown\ninterface gi0/0.10\nencapsulation dot1q 10\nip address 10.0.10.1 255.255.255.0\ninterface gi0/0.20\nencapsulation dot1q 20\nip address 10.0.20.1 255.255.255.0\nend\nwrite memory'], ['PC-Sales', 'ping 10.0.20.2']],
  },
  {
    id: 'dhcp', title: 'DHCP and DNS',
    intro: 'The router is up but has no DHCP pool, so PCs cannot get addresses. Create a pool, let both PCs lease an address, then look up www.lab.test from DNS on the server.',
    build() {
      const lab = new Lab();
      const d = mk(lab, [['PC1', 'pc', 130, 130], ['PC2', 'pc', 130, 390], ['SW1', 'switch', 430, 260], ['R1', 'router', 770, 130], ['DNS', 'server', 770, 390]]);
      lab.connect(d.PC1.id, FE, d.SW1.id, SW + '1'); lab.connect(d.PC2.id, FE, d.SW1.id, SW + '2'); lab.connect(d.R1.id, 'GigabitEthernet0/0', d.SW1.id, SW + '3'); lab.connect(d.DNS.id, FE, d.SW1.id, SW + '4');
      script(lab, d.R1, 'enable\nconf t\ninterface gi0/0\nip address 192.168.1.1 255.255.255.0\nno shutdown\nend');
      script(lab, d.DNS, 'ip address 192.168.1.5 255.255.255.0 192.168.1.1\ndns add www.lab.test 192.168.1.5');
      return lab;
    },
    goals: [
      ['PC1 got an address by DHCP', (lab) => { const p = byName(lab, 'PC1'); return p.cfg.dhcp && !!p.ifs[0].ip; }],
      ['PC2 got an address by DHCP', (lab) => { const p = byName(lab, 'PC2'); return p.cfg.dhcp && !!p.ifs[0].ip; }],
      ['PC1 looked up www.lab.test through DNS', (lab) => byName(lab, 'PC1').looked.has('www.lab.test')],
    ],
    hints: ['R1: ip dhcp excluded-address 192.168.1.1 192.168.1.10, then ip dhcp pool LAN with network 192.168.1.0 255.255.255.0, default-router 192.168.1.1, dns-server 192.168.1.5', 'On each PC run: ipconfig /renew. Then: nslookup www.lab.test'],
    solution: [['R1', 'enable\nconf t\nip dhcp excluded-address 192.168.1.1 192.168.1.10\nip dhcp pool LAN\nnetwork 192.168.1.0 255.255.255.0\ndefault-router 192.168.1.1\ndns-server 192.168.1.5\nend'], ['PC1', 'ipconfig /renew\nnslookup www.lab.test'], ['PC2', 'ipconfig /renew']],
  },
  {
    id: 'broken', title: 'Troubleshoot: PC1 cannot reach the server',
    intro: 'This network used to work. PC1 cannot ping the web server. There are two separate faults, one on the router and one on the server. Find them with ping, traceroute and the show commands.',
    build() {
      const lab = new Lab();
      const d = mk(lab, [['PC1', 'pc', 110, 260], ['SW1', 'switch', 330, 260], ['R1', 'router', 560, 260], ['Web', 'server', 790, 260]]);
      lab.connect(d.PC1.id, FE, d.SW1.id, SW + '1'); lab.connect(d.R1.id, 'GigabitEthernet0/0', d.SW1.id, SW + '2'); lab.connect(d.R1.id, 'GigabitEthernet0/1', d.Web.id, FE);
      script(lab, d.R1, 'enable\nconf t\ninterface gi0/0\nip address 192.168.10.1 255.255.255.0\nno shutdown\ninterface gi0/1\nip address 172.16.0.1 255.255.255.0\nend\nwrite memory');
      script(lab, d.PC1, 'ip address 192.168.10.20 255.255.255.0 192.168.10.1');
      script(lab, d.Web, 'ip address 172.16.0.10 255.255.255.0 172.16.0.254');
      return lab;
    },
    goals: [['PC1 pings the web server (172.16.0.10) successfully', (lab) => reached(lab, 'PC1', '172.16.0.10')], ['The fix on R1 is saved', (lab) => saved(lab, 'R1', /interface GigabitEthernet0\/1\n ip address 172\.16\.0\.1 255\.255\.255\.0\n(?! shutdown)/)]],
    hints: ['Run: show ip interface brief on R1. Is every interface up?', 'The reply has to come back too. What default gateway does the server use? Check with ipconfig on Web.'],
    solution: [['R1', 'enable\nconf t\ninterface gi0/1\nno shutdown\nend\nwrite memory'], ['Web', 'ip address 172.16.0.10 255.255.255.0 172.16.0.1'], ['PC1', 'ping 172.16.0.10']],
  },
  { id: 'blank', title: 'Blank lab', intro: 'An empty canvas. Add devices from the toolbar, connect them with cables and configure them.', build: () => new Lab(), goals: [], hints: [], solution: [] },
];

export function buildPreset(id) { const p = PRESETS.find((x) => x.id === id) || PRESETS[0]; return { lab: p.build(), preset: p }; }
export function runSolution(lab, preset) { for (const [dn, text] of preset.solution) script(lab, byName(lab, dn), text); }
export function goalStatus(lab, preset) { return preset.goals.map(([t, f]) => ({ text: t, done: (() => { try { return !!f(lab); } catch (e) { return false; } })() })); }
