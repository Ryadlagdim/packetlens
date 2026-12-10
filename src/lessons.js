// Animated protocol lessons. Each step is one message on the wire; `sample` links to a
// packet in the built-in samples so learners can open the real bytes.
export const LESSONS = [
  {
    id: 'tcp-handshake', title: 'TCP three-way handshake', icon: 'arrows',
    intro: 'Before any data flows, TCP makes both sides agree on starting sequence numbers. It takes three packets.',
    actors: ['Client', 'Server'],
    states: { Client: 'CLOSED', Server: 'LISTEN' },
    steps: [
      { from: 0, to: 1, label: 'SYN  seq=x', text: 'The client picks a random initial sequence number x and sends a segment with only the SYN flag set. It also offers options such as MSS and window scale.', state: { Client: 'SYN-SENT' }, sample: ['http', 0] },
      { from: 1, to: 0, label: 'SYN, ACK  seq=y  ack=x+1', text: 'The server picks its own number y, acknowledges x+1 (the SYN uses up one sequence number), and sets SYN and ACK together.', state: { Server: 'SYN-RECEIVED' }, sample: ['http', 1] },
      { from: 0, to: 1, label: 'ACK  ack=y+1', text: 'The client acknowledges y+1. Both sides are now ESTABLISHED and data can flow in both directions.', state: { Client: 'ESTABLISHED', Server: 'ESTABLISHED' }, sample: ['http', 2] },
    ],
    takeaway: 'Why three packets? Each side must send its own number and have it acknowledged. The middle packet does double duty (SYN + ACK).',
  },
  {
    id: 'tcp-close', title: 'TCP connection teardown', icon: 'split',
    intro: 'Each direction of a TCP connection is closed separately with a FIN. That is why closing normally takes four packets (or three when the second FIN rides along with an ACK).',
    actors: ['Client', 'Server'],
    states: { Client: 'ESTABLISHED', Server: 'ESTABLISHED' },
    steps: [
      { from: 1, to: 0, label: 'FIN, ACK', text: 'The server has nothing more to send and sets FIN. A FIN consumes one sequence number.', state: { Server: 'FIN-WAIT-1' }, sample: ['http', 7] },
      { from: 0, to: 1, label: 'FIN, ACK', text: 'The client acknowledges the FIN and, because it is done too, sets its own FIN in the same segment.', state: { Client: 'LAST-ACK', Server: 'FIN-WAIT-2' }, sample: ['http', 8] },
      { from: 1, to: 0, label: 'ACK', text: 'The server acknowledges the client FIN. It then waits (TIME-WAIT) in case that ACK is lost and the client resends its FIN.', state: { Client: 'CLOSED', Server: 'TIME-WAIT' }, sample: ['http', 9] },
    ],
    takeaway: 'A RST instead of a FIN is an abrupt close: it tears the connection down at once, with no acknowledgements.',
  },
  {
    id: 'dns', title: 'DNS: resolving a name', icon: 'book',
    intro: 'Your computer asks a recursive resolver, which walks down the DNS hierarchy on its behalf: root, then top-level domain, then the domain\'s own name server.',
    actors: ['Your device', 'Resolver', 'Root', '.com TLD', 'example.com NS'],
    steps: [
      { from: 0, to: 1, label: 'A www.example.com ?', text: 'The device sends one UDP query to its configured resolver and asks for recursion (RD flag).', sample: ['dns', 0] },
      { from: 1, to: 2, label: 'A www.example.com ?', text: 'If the answer is not cached, the resolver asks a root server. Roots do not know the answer but know who runs .com.' },
      { from: 2, to: 1, label: 'Referral: ask .com servers', text: 'The root replies with NS records for .com and their addresses. No answer yet, just directions.' },
      { from: 1, to: 3, label: 'A www.example.com ?', text: 'The resolver asks a .com server the same question.' },
      { from: 3, to: 1, label: 'Referral: ask example.com NS', text: 'The TLD server points to the name servers responsible for example.com.' },
      { from: 1, to: 4, label: 'A www.example.com ?', text: 'Finally the resolver asks the authoritative server.' },
      { from: 4, to: 1, label: 'Answer: 93.184.216.34  TTL 300', text: 'The authoritative server answers. The TTL says how many seconds the answer may be cached.' },
      { from: 1, to: 0, label: 'Answer: 93.184.216.34', text: 'The resolver returns the final answer, with RA (recursion available) set. Later queries for this name are served from cache until the TTL ends.', sample: ['dns', 1] },
    ],
    takeaway: 'Only the first and last messages are visible on your own network. The middle steps happen between the resolver and the internet.',
  },
  {
    id: 'tls13', title: 'TLS 1.3 handshake', icon: 'lock',
    intro: 'TLS 1.3 sets up an encrypted channel in one round trip. After the Server Hello, everything is encrypted, including the certificate.',
    actors: ['Client', 'Server'],
    steps: [
      { from: 0, to: 1, label: 'Client Hello (+ key share, SNI)', text: 'The client lists supported versions and cipher suites, sends the server name it wants (SNI, in clear text) and already includes its key-exchange public value.', sample: ['tls13', 3] },
      { from: 1, to: 0, label: 'Server Hello (+ key share)', text: 'The server picks TLS 1.3 and a cipher suite and sends its own key-exchange value. Both sides can now compute the same secret keys.', sample: ['tls13', 5] },
      { from: 1, to: 0, label: '{Encrypted Extensions, Certificate, Certificate Verify, Finished}', text: 'Braces mean encrypted. The server proves who it is with a certificate and a signature, then sends Finished. On the wire these look like Application Data.', sample: ['tls13', 5] },
      { from: 0, to: 1, label: '{Finished}', text: 'The client verifies the certificate chain and sends its own Finished message. The handshake is complete.', sample: ['tls13', 7] },
      { from: 0, to: 1, label: '{Application Data}', text: 'Encrypted HTTP (or any protocol) flows. An observer sees only sizes and timing.', sample: ['tls13', 8] },
    ],
    takeaway: 'TLS 1.2 needs two round trips and shows the certificate in clear text. TLS 1.3 needs one and hides it.',
  },
  {
    id: 'arp', title: 'ARP: IP address to MAC address', icon: 'wifi',
    intro: 'On an Ethernet network frames are delivered by MAC address. ARP is how a host learns the MAC address that goes with an IPv4 address on its own subnet.',
    actors: ['Host A 192.168.1.10', 'Everyone on the LAN', 'Gateway 192.168.1.1'],
    steps: [
      { from: 0, to: 1, label: 'Who has 192.168.1.1? Tell .10', text: 'Host A wants to reach the gateway but only knows its IP. It broadcasts (ff:ff:ff:ff:ff:ff) an ARP request.', sample: ['arp-icmp', 0] },
      { from: 1, to: 2, label: '(broadcast delivered)', text: 'Every device on the segment receives the broadcast. Only the owner of 192.168.1.1 answers. Others ignore it.' },
      { from: 2, to: 0, label: '192.168.1.1 is at 52:54:00:12:35:02', text: 'The gateway replies directly to Host A (unicast) with its MAC address. Host A caches the pair for a few minutes.', sample: ['arp-icmp', 1] },
    ],
    takeaway: 'ARP has no authentication: any host can claim any address. That is the basis of ARP spoofing. IPv6 replaces ARP with Neighbor Discovery.',
  },
  {
    id: 'dhcp', title: 'DHCP: DORA', icon: 'tag',
    intro: 'A device that has just joined a network has no IP address. DHCP lets it ask for one with four messages.',
    actors: ['New device', 'DHCP server'],
    steps: [
      { from: 0, to: 1, label: 'DISCOVER  (0.0.0.0 → 255.255.255.255)', text: 'The device broadcasts from address 0.0.0.0 because it has nothing else to use.', sample: ['dhcp', 0] },
      { from: 1, to: 0, label: 'OFFER  yiaddr=192.168.1.57', text: 'A server offers an address, lease time, router and DNS server.', sample: ['dhcp', 1] },
      { from: 0, to: 1, label: 'REQUEST  192.168.1.57', text: 'The device picks an offer and asks for that address. This is still a broadcast so any other servers learn they were not chosen.', sample: ['dhcp', 2] },
      { from: 1, to: 0, label: 'ACK  lease 86400s', text: 'The server confirms. The device can now configure its network stack with the given address and options.', sample: ['dhcp', 3] },
    ],
    takeaway: 'DHCP uses UDP ports 67 (server) and 68 (client). The lease is renewed halfway through its lifetime.',
  },
];
