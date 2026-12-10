// Quiz: fixed questions plus questions generated from the built-in sample packets.
export const QUESTIONS = [
  { q: 'Which TCP flags are set on the first packet of a connection?', opts: ['SYN', 'SYN and ACK', 'ACK', 'FIN'], a: 0, why: 'The opener sends only SYN. SYN+ACK is the second packet.', topic: 'TCP' },
  { q: 'The server replies to a SYN with ack = x+1. Why +1?', opts: ['A SYN consumes one sequence number', 'TCP counts from 1', 'The header has one extra byte', 'It is the window size'], a: 0, why: 'SYN and FIN each use one sequence number even though they carry no data.', topic: 'TCP' },
  { q: 'What does a RST in answer to a SYN usually mean?', opts: ['Nothing is listening on that port', 'The server is busy', 'The connection is closing normally', 'The packet was too big'], a: 0, why: 'Closed ports answer a SYN with RST/ACK. Open ports answer with SYN/ACK.', topic: 'TCP' },
  { q: 'How many packets make up the normal TCP handshake?', opts: ['3', '2', '4', '1'], a: 0, why: 'SYN, SYN/ACK, ACK.', topic: 'TCP' },
  { q: 'Which transport does DNS normally use for a small query?', opts: ['UDP port 53', 'TCP port 80', 'UDP port 67', 'ICMP'], a: 0, why: 'DNS uses UDP 53 and falls back to TCP 53 for large answers or zone transfers.', topic: 'DNS' },
  { q: 'A DNS reply has reply code 3 (NXDOMAIN). What happened?', opts: ['The name does not exist', 'The server refused', 'The server crashed', 'The answer was truncated'], a: 0, why: 'NXDOMAIN means the domain name does not exist.', topic: 'DNS' },
  { q: 'What does the TTL on a DNS record control?', opts: ['How long it may be cached', 'How many hops the query may travel', 'How fast the server answers', 'The record priority'], a: 0, why: 'Resolvers keep the answer for TTL seconds.', topic: 'DNS' },
  { q: 'Which record type maps a name to an IPv6 address?', opts: ['AAAA', 'A', 'MX', 'PTR'], a: 0, why: 'AAAA ("quad A") holds a 128-bit address. A holds a 32-bit IPv4 address.', topic: 'DNS' },
  { q: 'What is the IPv4 TTL field for?', opts: ['Limiting how many routers a packet can cross', 'Measuring round-trip time', 'Counting bytes', 'Choosing the protocol'], a: 0, why: 'Each router decrements it. At zero the packet is dropped and an ICMP Time Exceeded is sent. Traceroute relies on this.', topic: 'IP' },
  { q: 'Which ICMP type is an echo request (ping)?', opts: ['8', '0', '3', '11'], a: 0, why: 'Type 8 is the request and type 0 is the reply.', topic: 'ICMP' },
  { q: 'What does an ARP request ask?', opts: ['Which MAC address owns this IP address?', 'What is the IP of this name?', 'Is this port open?', 'Who is the router?'], a: 0, why: 'ARP maps IPv4 addresses to MAC addresses on the local network.', topic: 'ARP' },
  { q: 'Why is an ARP request sent to ff:ff:ff:ff:ff:ff?', opts: ['The asker does not know the target MAC yet', 'To reach the internet', 'It is encrypted', 'To avoid routers'], a: 0, why: 'It is a broadcast to all devices on the segment.', topic: 'ARP' },
  { q: 'What is the size of the Ethernet MAC address?', opts: ['48 bits', '32 bits', '64 bits', '128 bits'], a: 0, why: 'Six bytes, written as aa:bb:cc:dd:ee:ff.', topic: 'Ethernet' },
  { q: 'Which part of TLS is sent in clear text and tells the network which site you want?', opts: ['The SNI in the Client Hello', 'The HTTP path', 'The cookie', 'The certificate private key'], a: 0, why: 'SNI (Server Name Indication) is visible unless Encrypted Client Hello is used.', topic: 'TLS' },
  { q: 'How many round trips does a TLS 1.3 full handshake need?', opts: ['1', '2', '3', '0'], a: 0, why: 'TLS 1.2 needs two. TLS 1.3 needs one.', topic: 'TLS' },
  { q: 'In a capture, which TLS record content type is encrypted application data?', opts: ['23', '22', '20', '21'], a: 0, why: '22 is handshake, 20 change cipher spec, 21 alert, 23 application data.', topic: 'TLS' },
  { q: 'DHCP DORA stands for:', opts: ['Discover, Offer, Request, Acknowledge', 'Detect, Open, Route, Assign', 'Delegate, Offer, Renew, Accept', 'Discover, Open, Release, Allocate'], a: 0, why: 'The four-message exchange to get an address.', topic: 'DHCP' },
  { q: 'What source IP does a DHCP Discover use?', opts: ['0.0.0.0', '255.255.255.255', '192.168.1.1', '127.0.0.1'], a: 0, why: 'The client has no address yet.', topic: 'DHCP' },
  { q: 'What does the IPv4 header checksum cover?', opts: ['Only the IP header', 'The whole packet', 'Only the payload', 'The Ethernet frame'], a: 0, why: 'TCP and UDP have their own checksums that cover their data and a pseudo header.', topic: 'IP' },
  { q: 'A packet is 1514 bytes in a capture with snaplen 96. How many bytes are stored?', opts: ['96', '1514', '1418', '0'], a: 0, why: 'Snaplen is the maximum bytes saved per packet. The original length is still recorded.', topic: 'Capture' },
  { q: 'Why can a live capture of your own machine show bad TCP checksums?', opts: ['Checksum offload fills them in later in the network card', 'The network is attacked', 'TCP is broken', 'Wi-Fi corrupts them'], a: 0, why: 'The OS hands the NIC a packet with a placeholder checksum and the hardware completes it after the capture point.', topic: 'Capture' },
  { q: 'Which flag combination (FIN, PSH, URG together) is the "Xmas" scan?', opts: ['FIN, PSH, URG', 'SYN, ACK', 'RST, ACK', 'SYN only'], a: 0, why: 'The packet is "lit up like a Christmas tree". Real stacks never send it.', topic: 'TCP' },
  { q: 'What is the maximum TCP port number?', opts: ['65535', '1024', '32767', '255'], a: 0, why: 'Ports are 16 bit values.', topic: 'TCP' },
  { q: 'Which well-known port does HTTPS use?', opts: ['443', '80', '8080', '22'], a: 0, why: '80 is plain HTTP, 22 is SSH.', topic: 'Ports' },
  { q: 'IPv6 replaces ARP with:', opts: ['Neighbor Discovery (ICMPv6)', 'DHCPv6', 'DNS', 'BGP'], a: 0, why: 'Neighbor Solicitation and Advertisement do the same job over ICMPv6.', topic: 'IPv6' },
];

import { lang } from './i18n.js';

export function shuffle(arr, rng = Math.random) {
  const a = arr.slice();
  for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rng() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; }
  return a;
}

// Generate "look at this packet" questions from analysed sample packets.
export function packetQuestions(packets, rng = Math.random, count = 5) {
  const out = [];
  const pool = shuffle(packets.filter((d) => d.tcp || d.udp || d.ip), rng);
  const distract = (correct, candidates, n = 3) => {
    const s = new Set(candidates.map(String));
    s.delete(String(correct));
    return shuffle(Array.from(s), rng).slice(0, n);
  };
  const fr = lang() === 'fr';
  for (const d of pool) {
    if (out.length >= count) break;
    const kind = Math.floor(rng() * 3);
    const where = fr ? `Paquet ${d.number} de « ${d.sampleTitle} »` : `Packet ${d.number} in "${d.sampleTitle}"`;
    let q = null;
    if (kind === 0 && d.tcp) {
      const correct = d.tcp.dp;
      const wrong = distract(correct, [80, 443, 22, 53, 8080, 3389, 25, d.tcp.sp]);
      q = fr
        ? { q: `${where} : quel est le port TCP de destination ?`, values: [correct, ...wrong], why: `Le port de destination est ${correct}. Le port source est ${d.tcp.sp}.` }
        : { q: `${where}: what is the destination TCP port?`, values: [correct, ...wrong], why: `Destination port is ${correct}. Source port is ${d.tcp.sp}.` };
    } else if (kind === 1 && d.ip) {
      const correct = d.ip.ttl;
      const wrong = distract(correct, [64, 128, 255, 1, 56, 32]);
      q = fr
        ? { q: `${where} : quel est le ${d.ip.v === 6 ? 'hop limit' : 'TTL'} de ce paquet ?`, values: [correct, ...wrong], why: `Le champ ${d.ip.v === 6 ? 'hop limit' : 'TTL'} vaut ${correct}.` }
        : { q: `${where}: what is the ${d.ip.v === 6 ? 'hop limit' : 'TTL'} of this packet?`, values: [correct, ...wrong], why: `The ${d.ip.v === 6 ? 'hop limit' : 'TTL'} field is ${correct}.` };
    } else if (kind === 2 && d.ip) {
      const correct = d.ip.src;
      const wrong = distract(correct, packets.map((p) => p.ip && p.ip.src).filter(Boolean), 3);
      if (wrong.length >= 2) {
        q = fr
          ? { q: `${where} : quelle adresse l'a envoyé ?`, values: [correct, ...wrong], why: `L'adresse source est ${correct}, la destination est ${d.ip.dst}.` }
          : { q: `${where}: which address sent it?`, values: [correct, ...wrong], why: `Source address is ${correct}, destination is ${d.ip.dst}.` };
      }
    }
    if (q && q.values.length >= 3) {
      const shuffled = shuffle(q.values.map((v, i) => ({ v, ok: i === 0 })), rng);
      out.push({ q: q.q, opts: shuffled.map((x) => String(x.v)), a: shuffled.findIndex((x) => x.ok), why: q.why, topic: fr ? 'Paquet' : 'Packet', ref: { sample: d.sampleId, index: d.index } });
    }
  }
  return out;
}
