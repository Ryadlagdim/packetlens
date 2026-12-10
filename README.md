**English** | [Français](README.fr.md)

# PacketLens

An interactive packet viewer, protocol learner and network simulator that runs entirely in your browser. Open a pcap or pcapng file, click through the layers of any packet, see exactly which bytes each field uses, filter with a Wireshark-style language, build your own packets, watch animated protocol lessons, take a quiz, and build a virtual network of switches, routers, PCs and servers that you configure from an IOS-like command line.

Live: https://ryadlagdim.github.io/packetlens/

No data leaves your device. There is no server and no tracking.

**Languages.** The whole interface and the protocol library are available in English and French. The FR / EN switch in the header changes the language; the choice is remembered, and with nothing saved the browser language decides, with French as the default. Technical names (protocol names, header fields, simulator output) stay in English, as on real hardware. The 60 most common protocols have French articles; the rest are still English, and no article is half translated. French README: [README.fr.md](README.fr.md).

## What it does

- **Analyze**: open `.pcap` / `.pcapng` (little or big endian, micro or nanosecond timestamps), paste a hex dump, or open one of 9 built-in samples. Packet list, layered details tree, hex and ASCII view. Selecting a field highlights its bytes, and clicking a byte selects its field.
- **Dissection**: Ethernet, 802.1Q VLAN, ARP, IPv4, IPv6 (with extension headers), ICMP, ICMPv6, UDP, TCP, DNS, DHCP, HTTP/1.x and TLS handshake records (ClientHello, ServerHello, extensions such as SNI, ALPN, supported versions). IPv4, TCP, UDP and ICMP checksums are verified and flagged.
- **TCP analysis**: streams, relative sequence and ack numbers, retransmission flag, follow stream (per packet payloads, not reassembled).
- **Filters**: `tcp.port == 80 && ip.addr == 10.0.0.0/8`, `dns.qry.name contains "example"`, `tcp.flags.syn == 1`, `ip.ttl in {64 128}`, `!`, `||`, parentheses. Syntax errors and unknown fields are explained. "Use as filter" builds one from the selected field.
- **Statistics**: protocol hierarchy, conversations, packets over time. Export shown packets as pcap.
- **Build**: pick a preset or set every field of Ethernet, VLAN, IPv4/IPv6, TCP, UDP, ICMP, ARP, DNS, HTTP, DHCP and TLS, with live dissection beside the fields. Checksums are computed, and you can break them on purpose. Download as pcap or add to the open capture.
- **Learn**: three parts. The **Protocol library** has 270+ protocols (Ethernet to BGP, TLS, QUIC, MQTT, WireGuard and more), each with a plain-language summary, how it works, an animated packet showing where it sits, a header bit diagram, an animated message flow, quick facts, security notes, related protocols, and a link to a real packet where a sample exists. Search, topic filters and 10 learning paths help you find your way. **Charts** shows the layer map, round trips to first byte, header sizes, whole-packet overhead, port ranges, and a timeline. **Step-by-step lessons** has 6 animated lessons that open the real packet in the viewer. It is not every protocol in the world (there are thousands); it covers the ones most people meet, and more can be added in `src/proto/`.
- **Picture-first**: every protocol has a colorful icon, a looping mini-animation on its card, and an "In one picture" diagram (who talks to whom, numbered steps, a moving packet). Each tab has an illustrated banner, picture steps on the Analyze start page, colored header-bit fields, and icons on tabs. All artwork is original inline SVG in `src/art.js` (no photos, no image files).
- **Global search**: an always-visible bar (press `/` or Ctrl/Cmd+K) searches protocols, ports, lessons, charts and tools as you type, forgives typos, and combines with an Area filter and a Type filter. Arrow keys and Enter work.
- **Easy start**: a welcome guide on first visit, "Start here" steps on the Analyze page, and tooltips on tabs, buttons and table headers.
- **Quiz**: 25 fixed questions plus questions generated from the packets in the open capture.

## Simulator (virtual lab)

Place PCs, servers, switches, routers and Wi-Fi access points on a canvas, connect them with cables, click a device to open its terminal, stored configuration and ports. Packets are animated along the cables, and every frame is a real Ethernet frame that you can open in the Analyze tab with the full dissector and hex view.

- **Switch**: MAC learning, flooding of broadcast and unknown unicast, VLANs (access ports, 802.1Q trunks with allowed list and native VLAN). A port in a VLAN that does not exist on the switch is blocked, as on real switches.
- **Router**: interfaces (shut down by default, like real routers), connected and static routes, ARP, TTL handling, ICMP time exceeded and destination unreachable, sub-interfaces with `encapsulation dot1q` (router on a stick), DHCP server pools with excluded addresses.
- **PC and server**: `ipconfig`, `ipconfig /renew` (DHCP), `ping`, `tracert`, `arp -a`, `nslookup`, static addressing. A server answers DNS (`dns add name ip`).
- **Command line** (IOS-like, abbreviations work): `enable`, `configure terminal`, `hostname`, `interface`, `ip address`, `shutdown` / `no shutdown`, `vlan`, `switchport mode|access vlan|trunk allowed vlan|trunk native vlan`, `encapsulation dot1q`, `ip route`, `ip dhcp pool`, `ip dhcp excluded-address`, `write memory`, `reload`, `erase startup-config`, `ping`, `traceroute`, and `show running-config`, `show startup-config`, `show ip interface brief`, `show interfaces status`, `show vlan brief`, `show mac address-table`, `show ip route`, `show ip arp`, `show ip dhcp binding`. Type `?` for the commands in the current mode.
- **Storage**: running-config versus startup-config (unsaved changes are lost on a power cycle), MAC table, ARP table, routing table, DHCP bindings. Configurations can be pasted in, applied, and downloaded as text. Exported configs re-import to an identical result (tested).
- **Labs**: 5 example labs with goals that are checked live (switch basics, router, VLANs with router on a stick, DHCP and DNS, a troubleshooting lab with two faults). The labs are saved in your browser automatically, and can be saved to and opened from a file.

**Icons and rack view.** Devices are original inline SVG drawings (router, switch, PC, server, Wi-Fi AP) with port LEDs that follow link state (green up, amber shut down, dark not cabled); cable ends carry the same LEDs. The Rack tab shows routers, switches and servers as rack-mounted front panels. No vendor logos or assets are used.

**ACLs.** Routers support numbered (1-99 standard, 100-199 extended) and named access lists with `permit`/`deny`, `ip access-group <list> in|out` per interface, an implicit deny, hit counters in `show access-lists`, and ICMP "administratively prohibited" replies. Stateless only: no `established`, no port ranges, no logging.

**What the simulator is not.** It is a behaviour simulation of a subset, not device firmware or a virtual machine running real IOS. Syntax and output imitate Cisco IOS but are not identical, and many commands, defaults and edge cases are missing. Timing is simulated (one millisecond per cable crossed, no queues or loss). Not simulated: spanning tree (a switching loop is cut off after a fixed number of frames instead of being blocked), routing protocols (OSPF, RIP, EIGRP), NAT, IPv6 routing, real Wi-Fi radio and security (an access point is modelled as a bridge), VTP, port security, QoS. A config that works here has passed a small, simplified model. Always verify it on real hardware or a real emulator before using it in production.

## Limits

- **It cannot capture live traffic.** Browsers do not allow raw network access. Capture with Wireshark or `tcpdump -w`, then open the file here.
- No IP fragment or TCP stream reassembly. Follow stream shows segments in order. A TLS record split over several segments is not joined.
- No TLS decryption. You see the handshake, not the content.
- No HTTP/2, HTTP/3 or QUIC. Those show as TCP or UDP payload.
- The built-in samples are generated by this project, not recorded from a real network. Handshake details are realistic but synthetic.
- Validated against a handful of real Wireshark sample captures (dns.cap, teardrop.cap) and handcrafted pcapng, not a large corpus. Expect gaps on unusual traffic. Unknown protocols are shown as raw data, not hidden.
- Large files are parsed in memory. 20,000 packets analyse in about 2 seconds on the test machine. Files of hundreds of MB will be slow or fail.
- Only the protocols listed above are dissected. Link types other than Ethernet and raw IP are not supported.

## Develop

```
npm install
npm run build     # bundles src/app.js into docs/app.js
npm test          # unit tests, node:test
npm run test:ui   # browser checks with Puppeteer (needs Chrome, set CHROME if not at /usr/bin/google-chrome)
```

The unit tests cover parsing (pcap, pcapng, bad and truncated files), dissection of every sample, build and dissect round trips, bad checksums, a fuzz run over random and truncated input, DNS compression loops, filters, lessons, quiz and a 20,000 packet scale run. The simulator tests cover MAC learning and flooding, VLAN isolation, router on a stick with tagged frames, static routing across two routers, TTL and unreachable replies, DHCP and DNS, CLI modes and abbreviations, config round trips, save and load, switching-loop protection, and that every simulated frame dissects without errors. Every example lab is solved by a scripted solution in a test. The browser tests cover the whole UI on a desktop and a 390px phone viewport, including a check for horizontal overflow.

`docs/` holds the built site, served by GitHub Pages. There are no runtime dependencies.

## License

MIT
