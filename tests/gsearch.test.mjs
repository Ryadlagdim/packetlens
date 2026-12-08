import test from 'node:test';
import assert from 'node:assert/strict';
const { buildIndex, search, lev } = await import('../src/gsearch.js');
const idx = buildIndex();
const top = (q, o) => search(idx, q, o).slice(0, 5).map((r) => r.id);

test('levenshtein', () => { assert.equal(lev('kitten', 'sitting', 5), 3); assert.equal(lev('abc', 'abc', 2), 0); assert.ok(lev('abc', 'abcdefg', 2) > 2); });
test('exact names and ids rank first', () => { assert.equal(top('tcp')[0], 'tcp'); assert.equal(top('dns')[0], 'dns'); assert.equal(top('bgp')[0], 'bgp'); });
test('ports find their protocol', () => { assert.ok(top('port 443').includes('tls') || top('443').includes('tls') || top('443').includes('http1')); assert.ok(top('port 53').includes('dns')); assert.ok(top('22').includes('ssh')); });
test('typos still find the protocol', () => { assert.ok(top('wireguad').includes('wireguard')); assert.ok(top('kerbreos').includes('kerberos')); assert.ok(top('ethernte').includes('ethernet')); assert.ok(top('hanshake').length > 0); });
test('lessons, charts and tools are searchable', () => { assert.ok(search(idx, 'handshake').some((r) => r.type === 'lesson')); assert.ok(search(idx, 'timeline').some((r) => r.type === 'chart')); assert.ok(search(idx, 'simulator').some((r) => r.type === 'tool')); });
test('type and area filters combine with the query', () => {
  const sec = search(idx, 'key', { cat: 'security' });
  assert.ok(sec.length > 0 && sec.every((r) => r.type === 'protocol' && r.cat === 'security'));
  assert.ok(search(idx, 'tcp', { type: 'lesson' }).every((r) => r.type === 'lesson'));
  assert.ok(search(idx, '', { cat: 'mail' }).length >= 3);
  assert.equal(search(idx, 'zzzzqx').length, 0);
});
