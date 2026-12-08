import test from 'node:test';
import assert from 'node:assert/strict';
import { PROTOCOLS, BY_ID, CATS, PATHS } from '../src/proto/index.js';
import { getSamples } from '../src/samples.js';
import { LESSONS } from '../src/lessons.js';
// library.js touches the DOM only inside functions, so layoutHeader can be tested in node.
const { layoutHeader } = await import('../src/library.js');

test('protocol entries are complete and unique', () => {
  const ids = new Set(); const cats = new Set(CATS.map((c) => c[0]));
  for (const p of PROTOCOLS) {
    assert.ok(!ids.has(p.id), 'duplicate ' + p.id); ids.add(p.id);
    for (const k of ['name', 'full', 'cat', 'port', 'rfc', 'sum', 'sec']) assert.ok(typeof p[k] === 'string' && p[k].length >= (k === 'name' ? 2 : 3), `${p.id}.${k}`);
    assert.ok(cats.has(p.cat), `${p.id} category`);
    assert.ok(Number.isInteger(p.year) && p.year >= 1960 && p.year <= 2026, `${p.id} year`);
    assert.ok(p.how.length >= 2 && p.how.every((t) => t.length > 20), `${p.id} how`);
    assert.ok(p.facts.length >= 2 && p.facts.every((f) => f.length === 2 && f[0] && f[1]), `${p.id} facts`);
    assert.ok(p.stack.length >= 1 && p.stack.some((s) => s.startsWith('*')), `${p.id} stack needs one highlighted layer`);
    assert.ok(!/[\u2014]/.test(JSON.stringify(p)), `${p.id} has an em dash`);
  }
});
test('related links, paths and sample links point at real things', () => {
  const samples = Object.fromEntries(getSamples().map((s) => [s.id, s]));
  const lessons = new Set(LESSONS.map((l) => l.id));
  for (const p of PROTOCOLS) {
    for (const r of p.rel || []) assert.ok(BY_ID[r], `${p.id} -> ${r}`);
    if (p.sample) assert.ok(samples[p.sample[0]] && samples[p.sample[0]].packets[p.sample[1]], `${p.id} sample`);
    if (p.lesson) assert.ok(lessons.has(p.lesson), `${p.id} lesson`);
  }
  for (const [, , , ids] of PATHS) for (const id of ids) assert.ok(BY_ID[id], 'path ' + id);
});
test('flows are well formed', () => {
  for (const p of PROTOCOLS.filter((x) => x.flow)) {
    const n = p.flow.actors.length;
    assert.ok(n >= 2 && p.flow.steps.length >= 2, p.id);
    for (const [a, b, label, text] of p.flow.steps) {
      assert.ok(a >= 0 && a < n && b >= 0 && b < n, `${p.id} actor index`);
      assert.ok(label && text.length >= 7, `${p.id} step text`);
    }
  }
});
test('fixed header sizes add up to whole bytes and match known sizes', () => {
  const size = (id) => { let t = 0; for (const [, b] of BY_ID[id].hdr) { if (b === 0) break; t += b; } return t; };
  for (const p of PROTOCOLS.filter((x) => x.hdr)) {
    const t = size(p.id);
    assert.equal(t % 8, 0, `${p.id} fixed part is ${t} bits`);
  }
  const exact = { ethernet: 112, arp: 224, ipv4: 160, ipv6: 320, icmp: 64, udp: 64, tcp: 160, stp: 280, pppoe: 48, igmp: 64, vxlan: 64, mpls: 32, ospf: 192, bgp: 152, vrrp: 64, bfd: 192, rtp: 96, ntp: 384, eigrp: 160, tacacs: 96, smb: 512, dns: 96, http2: 72, tls: 40, sctp: 96, coap: 0, radius: 160, netflow: 0 };
  for (const [id, bits] of Object.entries(exact)) if (BY_ID[id] && bits) assert.equal(size(id), bits, id);
  assert.equal(size('ptp'), 272); assert.equal(size('gtp'), 64); assert.equal(size('l2tp'), 64); assert.equal(size('pim'), 32);
  assert.equal(size('ipfix'), 192);
  assert.equal(size('radius'), 160);
});
test('header layout wraps at 32 bits per row', () => {
  for (const p of PROTOCOLS.filter((x) => x.hdr)) {
    const rows = layoutHeader(p.hdr);
    for (const r of rows) {
      const bits = r.reduce((a, f) => a + f.bits, 0);
      assert.ok(bits <= 32, `${p.id} row of ${bits}`);
    }
  }
  const rows = layoutHeader([['a', 48], ['b', 16]]);
  assert.deepEqual(rows.map((r) => r.map((f) => f.bits)), [[32], [16, 16]]);
});

test('every protocol has a worked example (animated flow)', () => {
  const miss = PROTOCOLS.filter((p) => !p.flow).map((p) => p.id);
  assert.deepEqual(miss, []);
});
