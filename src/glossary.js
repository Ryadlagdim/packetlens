// Beginner layer: plain-language glossary, "why it exists" and real-life pictures. Pure data plus two helpers.
import { h } from './dom.js';

export const GLOSS = {
  'packet': 'A small chunk of data sent over a network, like one envelope in the mail.',
  'frame': 'A packet on a local network cable or Wi-Fi link, with the sender and receiver hardware addresses on it.',
  'header': 'The label at the front of a packet that says where it came from, where it goes and what is inside.',
  'payload': 'The actual data inside a packet, like the letter inside an envelope.',
  'port': 'A number that picks which program on a computer gets the data, like an apartment number in a building.',
  'IP address': 'The address of a device on a network, such as 192.168.1.5.',
  'MAC address': 'The hardware address burned into a network card, such as aa:bb:cc:00:11:22. It works only on the local network.',
  'router': 'A device that passes packets between different networks.',
  'switch': 'A device that connects computers in one local network and sends frames only to the right port.',
  'gateway': 'The router a device uses to reach everything outside its own network.',
  'broadcast': 'A message sent to every device on the local network at once.',
  'multicast': 'A message sent to a group of devices that asked for it.',
  'unicast': 'A message sent from one device to exactly one other device.',
  'handshake': 'A short exchange at the start where two devices agree to talk and set the rules.',
  'TCP': 'The protocol that delivers data reliably and in order, resending anything that gets lost.',
  'UDP': 'A fast, simple way to send data with no promise it arrives. Used for video calls, games and DNS.',
  'TLS': 'The encryption layer behind the padlock in your browser. It keeps data private on the way.',
  'encryption': 'Scrambling data so only the right receiver can read it.',
  'certificate': 'A digital ID card that proves a server is who it says it is.',
  'DNS': 'The internet phone book. It turns names like example.com into IP addresses.',
  'DHCP': 'The service that hands out IP addresses automatically when a device joins a network.',
  'VLAN': 'A way to split one physical switch into separate virtual networks.',
  'tunnel': 'A way to carry one kind of traffic inside another, like a pipe through a bigger network.',
  'latency': 'The delay before data starts to arrive, usually in milliseconds.',
  'jitter': 'How much the delay changes from packet to packet. High jitter makes calls sound choppy.',
  'bandwidth': 'How much data a link can carry per second.',
  'TTL': 'Time to live. A counter that drops by one at every router so lost packets do not travel forever.',
  'checksum': 'A small number calculated from the data so the receiver can spot damage.',
  'CRC': 'A strong checksum used on links to catch transmission errors.',
  'NAT': 'A trick that lets many private devices share one public IP address.',
  'firewall': 'A filter that allows or blocks traffic by rules.',
  'VPN': 'A private encrypted tunnel across the internet.',
  'client': 'The program or device that asks for something.',
  'server': 'The program or device that answers and provides something.',
  'protocol': 'A set of rules two devices follow so they understand each other.',
  'RFC': 'A numbered document that defines an internet standard.',
  'bit': 'The smallest piece of data, a 0 or a 1.',
  'byte': 'Eight bits. One letter of text is usually one byte.',
  'hop': 'One step along the path, from one router to the next.',
  'subnet': 'A smaller network carved out of a bigger address range.',
  'prefix': 'The first part of an address that names the network, such as /24.',
  'mesh': 'A network where devices pass messages along for each other.',
  'bus': 'One shared wire pair that many devices listen to.',
  'sensor': 'A device that measures something, like temperature.',
  'PLC': 'A rugged industrial computer that controls machines.',
  'SCADA': 'Systems that monitor and control factories, power grids and pipelines.',
  'QoS': 'Quality of Service. Rules that give important traffic, like voice, priority.',
  'ACK': 'An acknowledgement. A short message that says "I got it".',
  'SYN': 'The first message of a TCP handshake, meaning "let us start a connection".',
  'session': 'A conversation between two devices that lasts for some time.',
  'token': 'A small proof of identity or permission passed between systems.',
  'hash': 'A fixed-size fingerprint of some data. Change one bit and the fingerprint changes.',
  'signature': 'A value only the real owner of a key can make, used to prove who sent something.',
  'key': 'A secret number used to lock and unlock encrypted data.',
  'IPv4': 'The older IP version with addresses like 192.168.1.5.',
  'IPv6': 'The newer IP version with very long addresses like 2001:db8::1.',
  'ICMP': 'The protocol routers and hosts use to report errors and to answer ping.',
  'HTTP': 'The protocol web browsers use to ask for pages and files.',
  'HTTPS': 'HTTP protected by TLS encryption.',
  'URL': 'A web address like https://example.com/page.',
  'loop': 'A circle in a network where traffic goes round and round and floods the links.',
  'cache': 'A saved copy kept close by so it can be reused quickly.',
  'stream': 'A steady flow of data, such as video or audio.',
  'topology': 'The shape of a network: who is connected to whom.',
  'MTU': 'The largest packet a link can carry in one piece.',
  'fragment': 'A piece of a packet that was split because it was too large for a link.',
  'multiplex': 'To share one link among many conversations.',
  'authentication': 'Proving who you are, for example with a password.',
  'wireless': 'Using radio waves instead of cables.',
};

const TERMS = Object.keys(GLOSS).sort((a, b) => b.length - a.length);
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const RE = new RegExp('\\b(' + TERMS.map(esc).join('|') + ')\\b', 'gi');
const CANON = Object.fromEntries(TERMS.map((t) => [t.toLowerCase(), t]));

// Plain text -> nodes, with the first use of each known word wrapped in a hover/tap definition. `used` is shared per page.
export function termify(text, used) {
  const out = []; let last = 0; RE.lastIndex = 0; let m;
  while ((m = RE.exec(text))) {
    const key = CANON[m[1].toLowerCase()];
    if (!key || used.has(key)) continue;
    used.add(key);
    if (m.index > last) out.push(text.slice(last, m.index));
    out.push(h('span', { class: 'gl', tabindex: '0', role: 'note', 'data-def': GLOSS[key], 'aria-label': `${m[1]}: ${GLOSS[key]}`, text: m[1] }));
    last = m.index + m[1].length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

// Which glossary words does this protocol page use? (for the "Words you will see" list)
export function glossaryFor(p) {
  const hay = [p.name, p.full, p.sum, ...p.how, ...p.facts.flat(), p.sec, ...(p.flow ? p.flow.steps.map((s) => s[2] + ' ' + s[3]) : [])].join(' ');
  const found = []; RE.lastIndex = 0; let m;
  while ((m = RE.exec(hay))) { const k = CANON[m[1].toLowerCase()]; if (k && !found.includes(k)) found.push(k); }
  return found.slice(0, 8);
}

export const CAT_WHY = {
  link: 'Devices that share one cable or one Wi-Fi network need rules for who talks when and who a frame is for.',
  internet: 'Networks need a common addressing and delivery system so a packet can cross many different networks.',
  transport: 'The network only moves packets. Something has to hand them to the right program, and decide if lost ones are resent.',
  naming: 'People remember names, computers use numbers. Something has to connect the two.',
  web: 'Browsers and apps need a shared way to ask for pages, send data and get live updates.',
  mail: 'Email crosses many companies, so every server must follow the same sending and reading rules.',
  remote: 'You often need to log in to, or copy files from, a computer that is far away.',
  routing: 'Routers must learn which way to send each packet, and change when a link breaks.',
  security: 'Networks are shared with strangers, so data and logins need privacy and proof of identity.',
  media: 'Live voice and video need steady timing more than perfect delivery.',
  iot: 'Sensors, lights and machines need small, cheap and reliable ways to talk.',
  data: 'Apps need quick, standard ways to talk to databases and message queues.',
  storage: 'Disks and files can live on another machine but still look local.',
  p2p: 'Sharing without one central server, so no single computer is in charge.',
  game: 'Players need to see the same world, with as little delay as possible.',
  legacy: 'These protocols came first. They shaped the ideas behind today\'s networks.',
  telecom: 'Phones and mobile networks need signalling to set up calls, track users and carry data.',
  auto: 'Cars have many small computers that must share data reliably on a few wires.',
  sat: 'Radio links to ships, planes and spacecraft need tough error handling and simple formats.',
  mgmt: 'Admins need to see, measure and configure thousands of devices.',
  wireless: 'Radio has no cable, so devices must find each other and share the air.',
};

export const CAT_PICTURE = {
  link: 'Think of a village street where every house has a number. A frame is a letter for one house on this street.',
  internet: 'Think of the postal system. Each packet has a destination address and every sorting office passes it closer.',
  transport: 'Think of a courier company that numbers your parcels, checks they all arrived and re-sends any that went missing.',
  naming: 'Think of a phone book: you look up a name and get a number.',
  web: 'Think of ordering at a counter: you ask for something, the shop hands it back.',
  mail: 'Think of post offices passing a letter along until it reaches the right mailbox.',
  remote: 'Think of a remote control for a computer, or a delivery van for files.',
  routing: 'Think of road signs and a GPS: each junction learns the best way to the destination.',
  security: 'Think of a sealed envelope with a signature. Only the right person can open it, and everybody can see who sent it.',
  media: 'Think of a live radio broadcast: late is worse than lost, so the show goes on.',
  iot: 'Think of small walkie-talkies sending short messages like "temperature is 21".',
  data: 'Think of a librarian: you hand over a request slip and get an answer back.',
  storage: 'Think of a warehouse down the road that you use as if it were your own shelf.',
  p2p: 'Think of neighbours swapping books with each other instead of going to one library.',
  game: 'Think of players passing a ball quickly, so everyone agrees where it is.',
  legacy: 'Think of the first telephones and telegraph lines. Old, but the ideas live on.',
  telecom: 'Think of a phone company switchboard that finds you, connects calls and keeps the bill.',
  auto: 'Think of nerves in a car body: many small sensors reporting to the brain.',
  sat: 'Think of shouting across a very wide valley: messages are short and repeated to be sure.',
  mgmt: 'Think of a building manager reading meters and changing settings from the control room.',
  wireless: 'Think of people talking in a room: take turns, speak clearly, and sometimes repeat.',
};

// A sharper picture for well-known protocols.
export const PICTURE = {
  arp: 'You shout "who lives at number 12?" down the street. The one who does waves back with their name.',
  dns: 'You look up a friend in a phone book. The name is the name, the number is the IP address.',
  dhcp: 'You arrive at a hotel and the front desk gives you a room number for your stay.',
  tcp: 'A registered parcel service. Each box is numbered, the receiver confirms each one and missing boxes are re-sent.',
  udp: 'Posting a postcard. It is fast and cheap but nobody promises it arrives.',
  ipv4: 'A street address on a letter. Each router reads it and passes the letter along.',
  ethernet: 'The street and house numbers inside one town (the local network).',
  tls: 'Sealing a letter in a tamper-proof envelope after checking the post office ID.',
  nat: 'A company switchboard: many staff share one public number, and the operator remembers who made which call.',
  vlan: 'Coloured wristbands in a hall: people with different colours cannot mix, even in the same room.',
  icmp: 'A courier calling back: "I cannot deliver, the address does not exist" or "pong" when you ping.',
  smtp: 'The post van that carries your email to the next post office.',
  bgp: 'Airlines telling each other which cities they can reach, so travellers can plan routes between countries.',
  ospf: 'Every junction sharing the same road map, so all can compute the shortest way.',
  ssh: 'A private tunnel into another computer where nobody can listen.',
  wireguard: 'A private tunnel between two offices with a very simple lock.',
  mqtt: 'A noticeboard: sensors pin notes on a topic and anyone who follows that topic reads them.',
  quic: 'A faster courier that sets up delivery and security in one visit.',
  http1: 'Asking at a shop counter: "one page please", and the shop hands it over.',
  websocket: 'A phone call that stays open, instead of repeated letters.',
  ntp: 'Everyone in the office syncing their watch to one reference clock.',
  stp: 'Closing one road at a roundabout so cars cannot circle forever.',
  can: 'A group chat on one wire in a car: everyone hears each message and the most urgent one speaks first.',
  ftp: 'A delivery van for files between two computers.',
};
