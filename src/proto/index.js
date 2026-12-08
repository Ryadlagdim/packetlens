import { LINK } from './link.js';
import { APPS } from './apps.js';
import { MORE } from './more.js';
import { EXTRA } from './extra.js';
import { WIDE1 } from './wide1.js';
import { WIDE2 } from './wide2.js';
import { WIDE3 } from './wide3.js';
import { WIDE4 } from './wide4.js';
import { WIDE5 } from './wide5.js';
import { WIDE6 } from './wide6.js';
import { FLOWS_A } from './flowsA.js';
import { FLOWS_B } from './flowsB.js';
import { FLOWS_C } from './flowsC.js';

export const CATS = [
  ['link', 'Link and LAN', 'How devices on one local network talk'],
  ['internet', 'Internet layer', 'Addresses and packets that cross networks'],
  ['transport', 'Transport', 'How data gets from program to program'],
  ['naming', 'Names', 'Turning names into addresses'],
  ['web', 'Web', 'Pages, APIs and live connections'],
  ['mail', 'Email', 'Sending and reading mail'],
  ['remote', 'Files and remote access', 'Moving files, logging in remotely'],
  ['routing', 'Routing', 'How routers find paths'],
  ['security', 'Security and login', 'Encryption, VPNs and who-are-you checks'],
  ['media', 'Voice and video', 'Calls and live media'],
  ['iot', 'IoT and industry', 'Sensors, machines and messaging'],
  ['data', 'Databases and messaging', 'How apps talk to data stores and queues'],
  ['storage', 'Storage', 'Disks and files over networks'],
  ['p2p', 'Peer-to-peer', 'Sharing without a central server'],
  ['game', 'Gaming', 'Keeping players in sync'],
  ['legacy', 'Legacy and historic', 'Protocols that shaped today\'s networks'],
  ['telecom', 'Telecom and mobile', 'Phone networks: 4G, 5G and signalling'],
  ['auto', 'Automotive', 'Buses and diagnostics inside vehicles'],
  ['sat', 'Satellite, radio and navigation', 'Space links, ships, aircraft and ham radio'],
  ['mgmt', 'Management', 'Monitoring and running a network'],
  ['wireless', 'Wireless', 'Radio links'],
];
export const CAT_LABEL = Object.fromEntries(CATS.map((c) => [c[0], c[1]]));

export const PATHS = [
  ['web', 'A web page, step by step', 'Follow what happens when you open a site', ['dhcp', 'arp', 'dns', 'tcp', 'tls', 'http1', 'http2', 'http3']],
  ['basics', 'Network basics', 'The core stack from cable to connection', ['ethernet', 'arp', 'ipv4', 'icmp', 'udp', 'tcp', 'dns', 'dhcp']],
  ['secure', 'Staying secure', 'Encryption, VPNs and login', ['tls', 'ssh', 'ipsec', 'wireguard', 'dot1x', 'radius', 'kerberos']],
  ['routing', 'How routers decide', 'From simple to the whole internet', ['rip', 'ospf', 'isis', 'bgp', 'mpls', 'bfd', 'vrrp']],
  ['iot', 'Sensors and machines', 'Small devices and factory floors', ['mqtt', 'coap', 'amqp', 'modbus', 'lorawan', 'bluetooth']],
  ['voice', 'Calls and video', 'How live media travels', ['sip', 'rtp', 'webrtc', 'rtsp', 'rtmp', 'hls', 'quic']],
  ['mobile', 'Phone networks', 'From SIM to 5G core', ['ss7', 'sigtran', 'diameter', 's1ap', 'ngap', 'gtp', 'pfcp', 'sbi5g']],
  ['car', 'Inside a car', 'Buses and diagnostics', ['lin', 'can', 'canfd', 'flexray', 'autoeth', 'someip', 'uds', 'doip']],
  ['old', 'Network history', 'The protocols that came first', ['ncp', 'x25', 'framerelay', 'atm', 'tokenring', 'fddi', 'ipx', 'netbios']],
  ['data', 'Apps and data', 'How software talks to databases and queues', ['redis', 'postgres', 'mysql', 'kafka', 'mqtt', 'amqp', 'grpc']],
];

const FLOWS = { ...FLOWS_A, ...FLOWS_B, ...FLOWS_C };
export const PROTOCOLS = [...LINK, ...APPS, ...MORE, ...EXTRA, ...WIDE1, ...WIDE2, ...WIDE3, ...WIDE4, ...WIDE5, ...WIDE6].map((p) => (p.flow || !FLOWS[p.id] ? p : { ...p, flow: FLOWS[p.id] }));
export const BY_ID = Object.fromEntries(PROTOCOLS.map((p) => [p.id, p]));
