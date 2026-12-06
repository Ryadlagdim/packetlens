import test from 'node:test';
import assert from 'node:assert/strict';
import { checksum, ipv6, parseIPv6, parseIPv4, parseHexText, hexStr } from '../src/util.js';
import { parseCapture, writePcap, PcapError } from '../src/pcap.js';
import { dissect } from '../src/dissect.js';
import { analyzeCapture, followStream, protocolStats } from '../src/flows.js';
import { compileFilter, FilterError } from '../src/filter.js';
import * as C from '../src/craft.js';
import { getSamples } from '../src/samples.js';
import { LESSONS } from '../src/lessons.js';
import { QUESTIONS, packetQuestions } from '../src/quiz.js';
import { buildQuiz } from '../src/quizview.js';

const analyzeSample = (id) => analyzeCapture({ packets: getSamples().find((s) => s.id === id).packets, linktype: 1 });
const rngFrom = (seed) => () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };

test('internet checksum matches the RFC 1071 example', () => {
  assert.equal(checksum(Uint8Array.from([0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7])), 0x220d);
  assert.equal(checksum(Uint8Array.from([1, 2, 3])), checksum(Uint8Array.from([1, 2]), Uint8Array.from([3])));
});
test('IPv6 text round trips and compresses like RFC 5952', () => {
  for (const a of ['::1', '::', 'fe80::1', '2001:db8::10', '2001:db8:0:1:1:1:1:1', '1:2:3:4:5:6:7:8', 'ff02::1:ff12:3502']) assert.equal(ipv6(parseIPv6(a), 0), a);
  assert.equal(ipv6(parseIPv6('::ffff:1.2.3.4'), 0), '::ffff:102:304');
  assert.throws(() => parseIPv6('1:2:3'));
  assert.throws(() => parseIPv4('300.1.1.1'));
});
test('hex text parsing accepts the common dump styles', () => {
  assert.deepEqual([...parseHexText('de ad be ef')], [0xde, 0xad, 0xbe, 0xef]);
  assert.deepEqual([...parseHexText('0xde,0xad\n0xbe 0xef')], [0xde, 0xad, 0xbe, 0xef]);
  assert.deepEqual([...parseHexText('0000  de ad be ef\n0004  01 02')], [0xde, 0xad, 0xbe, 0xef, 1, 2]);
  assert.deepEqual([...parseHexText('00000000  de ad be ef  |....|')], [0xde, 0xad, 0xbe, 0xef]);
  assert.deepEqual([...parseHexText('deadbeef')], [0xde, 0xad, 0xbe, 0xef]);
  assert.throws(() => parseHexText('xyz'));
  assert.throws(() => parseHexText(''));
});

test('pcap write then read round trip', () => {
  const pk = getSamples()[0].packets.slice(0, 4);
  const back = parseCapture(writePcap(pk, 1));
  assert.equal(back.packets.length, 4);
  assert.equal(back.format, 'pcap');
  back.packets.forEach((p, i) => { assert.deepEqual([...p.data], [...pk[i].data]); assert.ok(Math.abs(p.ts - pk[i].ts) < 1e-5); });
});
test('big-endian and nanosecond pcap headers are understood', () => {
  const frame = getSamples()[0].packets[0].data;
  const mk = (magic, le, nano) => {
    const b = new Uint8Array(24 + 16 + frame.length); const dv = new DataView(b.buffer);
    dv.setUint32(0, magic, false); dv.setUint16(4, 2, le); dv.setUint16(6, 4, le); dv.setUint32(16, 65535, le); dv.setUint32(20, 1, le);
    dv.setUint32(24, 100, le); dv.setUint32(28, nano ? 500000000 : 500000, le); dv.setUint32(32, frame.length, le); dv.setUint32(36, frame.length, le); b.set(frame, 40);
    return b;
  };
  for (const [magic, le, nano] of [[0xa1b2c3d4, false, false], [0xd4c3b2a1, true, false], [0xa1b23c4d, false, true], [0x4d3cb2a1, true, true]]) {
    const c = parseCapture(mk(magic, le, nano));
    assert.equal(c.packets.length, 1, `magic ${magic.toString(16)}`);
    assert.equal(c.packets[0].ts, 100.5);
    assert.deepEqual([...c.packets[0].data], [...frame]);
  }
});
function pcapng(frame, { le = true, tsresol = null } = {}) {
  const parts = [];
  const blk = (type, body) => { const len = 12 + body.length; const b = new Uint8Array(len); const dv = new DataView(b.buffer); dv.setUint32(0, type, le); dv.setUint32(4, len, le); b.set(body, 8); dv.setUint32(len - 4, len, le); parts.push(b); };
  const shb = new Uint8Array(16); const sd = new DataView(shb.buffer); sd.setUint32(0, 0x1a2b3c4d, le); sd.setUint16(4, 1, le); sd.setBigInt64(8, -1n, le); blk(0x0a0d0d0a, shb);
  const opts = tsresol === null ? [] : [9, 0, 1, 0, tsresol, 0, 0, 0, 0, 0, 0, 0];
  if (opts.length) { const o = new Uint8Array(opts); const od = new DataView(o.buffer); od.setUint16(0, 9, le); od.setUint16(2, 1, le); }
  const idb = new Uint8Array(8 + opts.length); const idd = new DataView(idb.buffer); idd.setUint16(0, 1, le); idd.setUint32(4, 65535, le); idb.set(new Uint8Array(opts.length ? (() => { const o = new Uint8Array(opts); const od = new DataView(o.buffer); od.setUint16(0, 9, le); od.setUint16(2, 1, le); return o; })() : []), 8); blk(1, idb);
  const pad = (4 - (frame.length % 4)) % 4;
  const epb = new Uint8Array(20 + frame.length + pad); const ed = new DataView(epb.buffer);
  const t = tsresol === null ? 1700000000_500000n : tsresol === 9 ? 1700000000_500000000n : 0n;
  ed.setUint32(0, 0, le); ed.setUint32(4, Number(t >> 32n), le); ed.setUint32(8, Number(t & 0xffffffffn), le); ed.setUint32(12, frame.length, le); ed.setUint32(16, frame.length, le); epb.set(frame, 20); blk(6, epb);
  const out = new Uint8Array(parts.reduce((a, p) => a + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out;
}
test('pcapng blocks parse in both byte orders and with nanosecond resolution', () => {
  const frame = getSamples()[1].packets[0].data;
  for (const opt of [{ le: true }, { le: false }, { le: true, tsresol: 9 }]) {
    const c = parseCapture(pcapng(frame, opt));
    assert.equal(c.format, 'pcapng');
    assert.equal(c.packets.length, 1);
    assert.deepEqual([...c.packets[0].data], [...frame]);
    assert.ok(Math.abs(c.packets[0].ts - 1700000000.5) < 1e-3, JSON.stringify(opt));
  }
});
test('bad capture files give plain errors, truncation keeps good packets', () => {
  assert.throws(() => parseCapture(Uint8Array.from([1, 2, 3, 4, 5])), PcapError);
  assert.throws(() => parseCapture(Uint8Array.from([0x1f, 0x8b, 8, 0])), /gzip/);
  const full = writePcap(getSamples()[0].packets.slice(0, 3), 1);
  const cut = parseCapture(full.subarray(0, full.length - 10));
  assert.equal(cut.packets.length, 2);
  assert.ok(cut.notes.length > 0);
});

test('every sample dissects cleanly with valid checksums (except the deliberate ones)', () => {
  for (const s of getSamples()) {
    const a = analyzeCapture({ packets: s.packets, linktype: 1 });
    assert.equal(a.packets.length, s.packets.length);
    a.packets.forEach((d) => {
      assert.ok(!d.errors.some((e) => /Malformed/.test(e)), `${s.id} #${d.number}: ${d.errors}`);
      if (s.id !== 'anomalies') {
        assert.ok(!d.errors.some((e) => /checksum/.test(e)), `${s.id} #${d.number}: ${d.errors}`);
        assert.ok(!d.errors.length || s.id === 'dns', `${s.id} #${d.number}: ${d.errors}`);
      }
      assert.ok(d.info && d.info.length, `${s.id} #${d.number} has info`);
    });
  }
});
test('the anomalies sample flags exactly the things it claims to', () => {
  const a = analyzeSample('anomalies');
  const P = a.packets;
  assert.deepEqual(P[0].fields['ip.checksum.status'], ['Bad']);
  assert.deepEqual(P[1].fields['tcp.checksum.status'], ['Bad']);
  assert.deepEqual(P[1].fields['ip.checksum.status'], ['Good']);
  assert.deepEqual(P[2].fields['ip.ttl'], [1]);
  assert.ok(P.filter((d) => d.fields['tcp.analysis.retransmission']).length === 1);
  assert.equal(P[9].number, 10);
  assert.ok(P[9].fields['tcp.analysis.retransmission']);
  assert.equal(P[10].fields['ip.flags.mf'][0], 1);
  assert.equal(P[11].fields['ip.frag_offset'][0], 24);
  assert.equal(P[12].fields['vlan.id'][0], 20);
  assert.ok(P[13].errors.some((e) => /truncated/i.test(e)));
});
test('http sample fields, relative numbers and streams', () => {
  const a = analyzeSample('http');
  const P = a.packets;
  assert.equal(a.streams.length, 1);
  assert.deepEqual(P[0].fields['tcp.flags.syn'], [1]);
  assert.deepEqual(P[0].fields['tcp.options.mss_val'], [1460]);
  assert.deepEqual(P[1].fields['tcp.ack'], [1]);
  assert.deepEqual(P[3].fields['http.request.method'], ['GET']);
  assert.deepEqual(P[3].fields['http.host'], ['www.example.com']);
  assert.deepEqual(P[5].fields['http.response.code'], [200]);
  assert.equal(P[3].fields['tcp.seq'][0], 1);
  assert.equal(P[4].fields['tcp.ack'][0], 1 + P[3].fields['tcp.len'][0]);
  const f = followStream(a.streams[0], P);
  assert.equal(f.length, 2);
  assert.match(f[0].text, /^GET \/index.html HTTP\/1.1\r\n/);
  assert.match(f[1].text, /^HTTP\/1.1 200 OK/);
});
test('dns, tls, dhcp, icmp, arp and ipv6 fields', () => {
  let a = analyzeSample('dns');
  assert.deepEqual(a.packets[1].fields['dns.cname'], ['www.example.com.edgesuite.net']);
  assert.deepEqual(a.packets[1].fields['dns.a'], ['93.184.216.34']);
  assert.deepEqual(a.packets[7].fields['dns.flags.rcode'], [3]);
  assert.deepEqual(a.packets[5].fields['dns.mx.mail_exchange'], ['10 mail.example.com', '20 backup.example.com']);
  a = analyzeSample('tls13');
  assert.deepEqual(a.packets[3].fields['tls.handshake.extensions_server_name'], ['www.example.com']);
  assert.deepEqual(a.packets[3].fields['tls.handshake.extensions_alpn_str'], ['h2,http/1.1']);
  assert.deepEqual(a.packets[5].fields['tls.handshake.extensions.supported_version'], [0x0304]);
  assert.match(a.packets[5].info, /Server Hello, Change Cipher Spec/);
  a = analyzeSample('tls12');
  assert.match(a.packets[5].info, /Certificate/);
  a = analyzeSample('dhcp');
  assert.deepEqual(a.packets.map((d) => d.fields['dhcp.option.dhcp'][0]), [1, 2, 3, 5]);
  a = analyzeSample('arp-icmp');
  assert.equal(a.packets[0].info, 'Who has 192.168.1.1? Tell 192.168.1.10');
  assert.equal(a.packets[9].fields['icmp.orig.dst'][0], '8.8.8.8');
  assert.equal(a.packets[9].fields['icmp.orig.dstport'][0], 33434);
  a = analyzeSample('ipv6');
  assert.equal(a.packets[0].fields['ipv6.hlim'][0], 255);
  assert.equal(a.packets[0].fields['icmpv6.nd.target'][0], 'fe80::5054:ff:fe12:3502');
  assert.deepEqual(a.packets[1].fields['icmpv6.checksum.status'], ['Good']);
});
test('tree byte ranges stay inside the packet and nest properly', () => {
  for (const s of getSamples()) {
    const a = analyzeCapture({ packets: s.packets, linktype: 1 });
    for (const d of a.packets) {
      const walk = (nodes, lo, hi) => nodes.forEach((n) => {
        assert.ok(n.o >= 0 && n.o + n.n <= d.len, `${s.id}#${d.number} "${n.l}" ${n.o}+${n.n} of ${d.len}`);
        if (n.n > 0 && n.proto !== 'frame') assert.ok(n.o >= lo && n.o + n.n <= hi + 0, `${s.id}#${d.number} "${n.l}" escapes parent`);
        if (n.c) walk(n.c, n.n > 0 ? n.o : lo, n.n > 0 ? n.o + n.n : hi);
      });
      walk(d.tree, 0, d.len);
    }
  }
});

test('display filters', () => {
  const a = analyzeSample('http');
  const run = (q) => a.packets.filter(compileFilter(q).test).map((d) => d.number);
  assert.deepEqual(run('tcp.flags.syn == 1 && tcp.flags.ack == 0'), [1]);
  assert.deepEqual(run('http.request'), [4]);
  assert.deepEqual(run('http.response.code == 200'), [6]);
  assert.deepEqual(run('http.host contains "example"'), [4]);
  assert.deepEqual(run('frame.len > 100'), [4, 6]);
  assert.deepEqual(run('tcp.flags.fin == 1 || tcp.flags.syn == 1'), [1, 2, 8, 9]);
  assert.equal(run('!tcp').length, 0);
  assert.equal(run('ip.addr == 93.184.216.0/24').length, 10);
  assert.equal(run('ip.addr == 10.0.0.0/8').length, 0);
  assert.equal(run('ip.src == 192.168.1.10 and tcp.dstport == 80').length, 5);
  assert.equal(run('tcp.port in {80 443}').length, 10);
  assert.equal(run('ip.src != 192.168.1.10').length, 5);
  assert.equal(run('http.host matches "^www\\\\."').length, 1);
  assert.equal(run('').length, 10);
  assert.equal(run('not (tcp.len > 0)').length, 8);
  assert.equal(run('tcp.stream == 0').length, 10);
  assert.deepEqual(compileFilter('nosuch.field == 1').warnings, ['nosuch.field']);
  for (const bad of ['tcp ==', '(tcp', 'tcp &&', 'ip.addr == "x', '== 1', 'tcp )', 'dns.qry.name matches "("', 'tcp.port in 80']) assert.throws(() => compileFilter(bad), FilterError, bad);
});

test('crafted packets round trip through the dissector', () => {
  const rng = rngFrom(42);
  const ri = (n) => Math.floor(rng() * n);
  for (let i = 0; i < 300; i++) {
    const v6 = rng() < 0.3;
    const l4 = ['tcp', 'udp', 'icmp'][ri(3)];
    const ip = v6 ? { src: `2001:db8::${ri(999) + 1}`, dst: `fe80::${ri(999) + 1}`, ttl: ri(255) + 1 } : { src: `10.${ri(256)}.${ri(256)}.${ri(256)}`, dst: `172.16.${ri(256)}.${ri(256)}`, ttl: ri(255) + 1, id: ri(65535), df: rng() < 0.5 };
    const payload = C.fakeBytes(ri(200), ri(1000) + 1);
    const spec = { l3: v6 ? 'ipv6' : 'ipv4', ip, l4: l4 === 'icmp' && v6 ? 'icmpv6' : l4, payload };
    const sport = ri(65535) + 1, dport = ri(65535) + 1, flags = ri(256);
    spec.tcp = { sport, dport, seq: ri(2 ** 31), ack: ri(2 ** 31), flags, win: ri(65535), mss: rng() < 0.5 ? 1460 : undefined };
    spec.udp = { sport, dport };
    spec.icmp = v6 ? { type: 128, id: ri(65535), seq: ri(65535) } : { type: 8, id: ri(65535), seq: ri(65535) };
    // Avoid ports that trigger app dissectors, which would reinterpret random payloads.
    if ([53, 5353, 67, 68, 80, 8080].includes(sport) || [53, 5353, 67, 68, 80, 8080].includes(dport)) continue;
    const d = dissect(C.buildPacket(spec));
    assert.ok(!d.errors.some((e) => /checksum|Malformed/.test(e)), JSON.stringify([i, d.errors]));
    assert.equal(d.fields[v6 ? 'ipv6.src' : 'ip.src'][0], ip.src);
    assert.equal(d.fields[v6 ? 'ipv6.dst' : 'ip.dst'][0], ip.dst);
    if (l4 === 'tcp') {
      assert.deepEqual([d.fields['tcp.srcport'][0], d.fields['tcp.dstport'][0], d.fields['tcp.flags'][0] & 255, d.fields['tcp.seq_raw'][0]], [sport, dport, flags, spec.tcp.seq]);
      assert.equal(d.fields['tcp.len'][0], payload.length);
    } else if (l4 === 'udp') assert.equal(d.fields['udp.length'][0], payload.length + 8);
  }
});
test('deliberately bad checksums are detected', () => {
  const base = { l3: 'ipv4', ip: { src: '1.1.1.1', dst: '2.2.2.2' }, l4: 'udp', udp: { sport: 1000, dport: 2000 }, payload: 'x' };
  assert.deepEqual(dissect(C.buildPacket({ ...base, badChecksum: { l4: true } })).fields['udp.checksum.status'], ['Bad']);
  assert.deepEqual(dissect(C.buildPacket({ ...base, badChecksum: { ip: true } })).fields['ip.checksum.status'], ['Bad']);
  assert.deepEqual(dissect(C.buildPacket(base)).fields['udp.checksum.status'], ['Good']);
});
test('dissector never throws on truncated or random input', () => {
  const rng = rngFrom(7);
  for (const s of getSamples()) for (const p of s.packets) for (let n = 0; n <= p.data.length; n += n < 80 ? 1 : 13) {
    const d = dissect(p.data.subarray(0, n), 1);
    assert.ok(Array.isArray(d.tree));
  }
  for (let i = 0; i < 3000; i++) {
    const b = Uint8Array.from({ length: Math.floor(rng() * 200) }, () => Math.floor(rng() * 256));
    for (const lt of [1, 101, 113, 0, 999]) dissect(b, lt);
    const mutated = getSamples()[i % 9].packets[0].data.slice();
    mutated[Math.floor(rng() * mutated.length)] = Math.floor(rng() * 256);
    dissect(mutated, 1);
  }
});
test('DNS name compression loops are rejected, not followed forever', () => {
  const dnsMsg = Uint8Array.from([0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 0x0c, 0, 1, 0, 1]);
  const f = C.buildPacket({ l3: 'ipv4', ip: { src: '1.1.1.1', dst: '2.2.2.2' }, l4: 'udp', udp: { sport: 4000, dport: 53 }, payload: dnsMsg });
  const d = dissect(f);
  assert.ok(d.errors.some((e) => /loop/.test(e)));
});

test('lessons reference real sample packets', () => {
  const samples = Object.fromEntries(getSamples().map((s) => [s.id, s]));
  for (const l of LESSONS) {
    assert.ok(l.steps.length >= 3);
    for (const st of l.steps) {
      assert.ok(st.from >= 0 && st.from < l.actors.length && st.to >= 0 && st.to < l.actors.length && st.from !== st.to, `${l.id}`);
      if (st.sample) assert.ok(samples[st.sample[0]] && samples[st.sample[0]].packets[st.sample[1]], `${l.id} ${st.sample}`);
    }
  }
});
test('lesson packet links show the packet the step describes', () => {
  const syn = analyzeSample('http').packets;
  assert.equal(syn[0].fields['tcp.flags.syn'][0], 1); assert.equal(syn[0].fields['tcp.flags.ack'][0], 0);
  assert.equal(syn[1].fields['tcp.flags.syn'][0], 1); assert.equal(syn[1].fields['tcp.flags.ack'][0], 1);
  assert.equal(syn[7].fields['tcp.flags.fin'][0], 1);
  assert.equal(analyzeSample('tls13').packets[3].fields['tls.handshake.type'][0], 1);
  assert.equal(analyzeSample('tls13').packets[5].fields['tls.handshake.type'][0], 2);
});
test('quiz questions are well formed and generated ones are correct', () => {
  for (const q of QUESTIONS) {
    assert.ok(q.a >= 0 && q.a < q.opts.length);
    assert.equal(new Set(q.opts).size, q.opts.length, q.q);
    assert.ok(q.why.length > 10);
  }
  const all = [];
  for (const s of getSamples()) { const a = analyzeCapture({ packets: s.packets, linktype: 1 }); a.packets.forEach((d) => { d.sampleId = s.id; d.sampleTitle = s.title; }); all.push(...a.packets); }
  for (let seed = 1; seed < 40; seed++) {
    const qs = packetQuestions(all, rngFrom(seed), 5);
    assert.ok(qs.length >= 3);
    for (const q of qs) {
      const d = all.find((x) => x.sampleId === q.ref.sample && x.index === q.ref.index);
      const right = q.opts[q.a];
      assert.equal(new Set(q.opts).size, q.opts.length);
      if (/destination TCP port/.test(q.q)) assert.equal(right, String(d.tcp.dp));
      else if (/TTL|hop limit/.test(q.q)) assert.equal(right, String(d.ip.ttl));
      else assert.equal(right, d.ip.src);
    }
  }
  const quiz = buildQuiz(rngFrom(5), 10);
  assert.equal(quiz.length, 10);
  quiz.forEach((q) => assert.ok(q.opts[q.a] !== undefined));
  assert.deepEqual(buildQuiz(rngFrom(5), 10).map((q) => q.q), quiz.map((q) => q.q));
});
test('statistics and scale', () => {
  const a = analyzeSample('http');
  const ps = protocolStats(a.packets);
  assert.equal(ps.find((p) => p.path === 'eth').packets, 10);
  assert.equal(ps.find((p) => p.path === 'eth:ip:tcp').packets, 10);
  const big = [];
  const src = getSamples()[0].packets;
  for (let i = 0; i < 20000; i++) big.push({ ...src[i % src.length], ts: 1e9 + i * 0.001 });
  const t0 = Date.now();
  const r = analyzeCapture({ packets: big, linktype: 1 });
  const ms = Date.now() - t0;
  console.log(`20000 packets analysed in ${ms} ms`);
  assert.equal(r.packets.length, 20000);
  assert.ok(ms < 15000);
  const t1 = Date.now();
  const n = r.packets.filter(compileFilter('tcp.flags.syn == 1 || http.response').test).length;
  console.log(`filter over 20000 packets in ${Date.now() - t1} ms (${n} matches)`);
  assert.ok(hexStr(new Uint8Array(0)) === '');
});
