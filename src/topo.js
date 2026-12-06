// Topology inference from a capture. Everything here is an inference from what one
// capture point saw. A capture cannot prove that a switch exists, how many there are,
// or which cable goes where, so the switch is always marked as assumed.

const BCAST = 'ff:ff:ff:ff:ff:ff';
const isGroupMac = (m) => !m || m === BCAST || /^(01:00:5e|33:33|01:80:c2)/i.test(m);
const first = (d, k) => (d.fields[k] && d.fields[k][0]);
const isV4 = (s) => /^\d+\.\d+\.\d+\.\d+$/.test(s || '');
const prefix24 = (ip) => ip.split('.').slice(0, 3).join('.');
const specialIp = (ip) => !ip || ip === '0.0.0.0' || ip === '255.255.255.255' || /^2(2[4-9]|3\d)\./.test(ip);
const isPrivate = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.)/.test(ip);

export function inferTopology(packets) {
  const macs = new Map();
  const dev = (mac) => {
    if (!macs.has(mac)) macs.set(mac, { id: 'mac:' + mac, kind: 'host', mac, ips: new Map(), sent: 0, recv: 0, bytes: 0, hostname: '', hints: new Set(), routedFor: new Set(), protos: new Map() });
    return macs.get(mac);
  };
  const arpIps = [];
  for (const d of packets) {
    const es = first(d, 'eth.src'), ed = first(d, 'eth.dst');
    if (!es) continue;
    const s = dev(es);
    s.sent++; s.bytes += d.len;
    s.protos.set(d.protoLabel, (s.protos.get(d.protoLabel) || 0) + 1);
    const sip = first(d, 'ip.src') || first(d, 'ipv6.src');
    if (sip && !specialIp(sip)) s.ips.set(sip, (s.ips.get(sip) || 0) + 1);
    const asip = first(d, 'arp.src.proto_ipv4');
    if (asip && asip !== '0.0.0.0') { s.ips.set(asip, (s.ips.get(asip) || 0) + 100); arpIps.push(asip); }
    const hn = first(d, 'dhcp.option.hostname');
    if (hn) { s.hostname = hn; s.hints.add(`DHCP hostname "${hn}"`); }
    const dt = first(d, 'dhcp.option.dhcp');
    if (dt === 2 || dt === 5) s.hints.add('Sent a DHCP offer or ack (acts as a DHCP server)');
    if (ed && !isGroupMac(ed)) dev(ed).recv++;
  }
  const votes = new Map();
  const vote = (ip, w) => { if (isV4(ip) && isPrivate(ip)) votes.set(prefix24(ip), (votes.get(prefix24(ip)) || 0) + w); };
  arpIps.forEach((ip) => vote(ip, 5));
  for (const m of macs.values()) for (const [ip, n] of m.ips) vote(ip, Math.min(n, 3));
  let local = '';
  for (const [p, n] of votes) if (!local || n > votes.get(local)) local = p;
  const isLocalIp = (ip) => isV4(ip) && local && prefix24(ip) === local;

  const remote = new Map();
  const noteRemote = (ip, viaMac) => {
    if (!isV4(ip) || specialIp(ip) || isLocalIp(ip)) return;
    if (!remote.has(ip)) remote.set(ip, { id: 'ip:' + ip, kind: 'remote', ip, pkts: 0, via: viaMac });
    remote.get(ip).pkts++;
    dev(viaMac).routedFor.add(ip);
  };
  for (const d of packets) {
    const es = first(d, 'eth.src'), ed = first(d, 'eth.dst');
    const sip = first(d, 'ip.src'), dip = first(d, 'ip.dst');
    if (!es || !isV4(sip) || !isV4(dip) || !local) continue;
    if (!isLocalIp(sip) && !specialIp(sip)) noteRemote(sip, es);
    else if (!isLocalIp(dip) && !specialIp(dip) && ed && !isGroupMac(ed)) noteRemote(dip, ed);
  }
  let gw = null;
  for (const m of macs.values()) if (m.routedFor.size && (!gw || m.routedFor.size > gw.routedFor.size)) gw = m;
  if (gw) gw.kind = 'router';
  const evidence = [];
  if (local) evidence.push(`Most addresses on the local side share ${local}.0/24.`);
  if (gw) evidence.push(`${gw.mac} carried frames for ${gw.routedFor.size} address${gw.routedFor.size === 1 ? '' : 'es'} outside ${local}.0/24, so it is treated as the router (default gateway).`);
  const bcasts = packets.filter((d) => first(d, 'eth.dst') === BCAST).length;
  if (bcasts) evidence.push(`${bcasts} broadcast frame${bcasts === 1 ? '' : 's'} (ff:ff:ff:ff:ff:ff) seen. Broadcasts only reach devices on the same layer-2 segment.`);
  const locals = [...macs.values()].filter((m) => m.sent || m.recv).sort((a, b) => (a.kind === 'router' ? -1 : b.kind === 'router' ? 1 : b.sent - a.sent));
  const nodes = locals.map((m) => {
    const ips = [...m.ips.entries()].sort((a, b) => b[1] - a[1]).map((x) => x[0]);
    const lan = m.kind === 'router' ? ips.filter((ip) => !isV4(ip) || isLocalIp(ip)) : ips;
    if (m.kind === 'router') m.hints.add(`Frames addressed to this MAC carried ${m.routedFor.size} different outside address${m.routedFor.size === 1 ? '' : 'es'}`);
    return { id: m.id, kind: m.kind, mac: m.mac, ipList: lan.slice(0, 4), hostname: m.hostname, sent: m.sent, recv: m.recv, bytes: m.bytes, protos: [...m.protos.entries()].sort((a, b) => b[1] - a[1]), hints: [...m.hints], routedFor: [...m.routedFor] };
  });
  const remotes = [...remote.values()].sort((a, b) => b.pkts - a.pkts);
  const remoteNodes = remotes.slice(0, 10).map((r) => ({ ...r, label: r.ip }));
  const hiddenRemote = remotes.length - remoteNodes.length;
  const sw = nodes.length >= 2 ? { id: 'switch', kind: 'switch', assumed: true } : null;
  if (sw) evidence.push('A switch is drawn because two or more devices share one segment. Nothing in a capture proves a switch exists, how many there are, or which ports are used. It is an assumption.');
  const links = [];
  if (sw) for (const n of nodes) links.push({ a: 'switch', b: n.id, assumed: true });
  const gwId = gw ? gw.id : null;
  if (gwId) for (const r of remoteNodes) links.push({ a: gwId, b: r.id, routed: true });
  const topo = { nodes, remotes: remoteNodes, hiddenRemote, sw, links, gatewayId: gwId, localPrefix: local, evidence, byMac: new Map(nodes.map((n) => [n.mac, n])), remoteById: new Map(remoteNodes.map((r) => [r.ip, r])) };
  topo.flows = flowCounts(packets, topo);
  return topo;
}

// The node sequence a packet is drawn along. A frame for a remote address goes
// host -> (switch) -> router -> remote host, as the capture point saw it.
export function packetPath(topo, d) {
  const es = first(d, 'eth.src'), ed = first(d, 'eth.dst');
  if (!es) return null;
  const sNode = topo.byMac.get(es);
  if (!sNode) return null;
  const sip = first(d, 'ip.src'), dip = first(d, 'ip.dst');
  if (isGroupMac(ed)) {
    return { ids: topo.sw ? [sNode.id, 'switch'] : [sNode.id], broadcast: true, fan: topo.nodes.filter((n) => n.id !== sNode.id).map((n) => n.id) };
  }
  const dNode = topo.byMac.get(ed);
  if (!dNode) return null;
  let ids = topo.sw ? [sNode.id, 'switch', dNode.id] : [sNode.id, dNode.id];
  if (topo.gatewayId && isV4(sip) && isV4(dip)) {
    const rs = topo.remoteById.get(sip), rd = topo.remoteById.get(dip);
    if (rd && dNode.id === topo.gatewayId) ids = [...ids, rd.id];
    else if (rs && sNode.id === topo.gatewayId) ids = [rs.id, ...ids];
  }
  return { ids, broadcast: false, fan: [] };
}

export const linkKey = (a, b) => [a, b].sort().join('|');

function flowCounts(packets, topo) {
  const m = new Map();
  for (const d of packets) {
    const p = packetPath(topo, d);
    if (!p) continue;
    for (let i = 0; i + 1 < p.ids.length; i++) m.set(linkKey(p.ids[i], p.ids[i + 1]), (m.get(linkKey(p.ids[i], p.ids[i + 1])) || 0) + 1);
    if (p.broadcast) for (const f of p.fan) m.set(linkKey('switch', f), (m.get(linkKey('switch', f)) || 0) + 1);
  }
  return m;
}
