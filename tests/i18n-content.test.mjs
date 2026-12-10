// French coverage for the content pass: every lesson, every quiz question and
// the most common protocols must have French text, and the French text must
// follow the house rules (no em dash).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { LESSONS } from '../src/lessons.js';
import { QUESTIONS } from '../src/quiz.js';
import { FRL, FRQ } from '../src/lang/fr-learn.js';
import { FRC } from '../src/lang/fr-content.js';
import { PROTOCOLS } from '../src/proto/index.js';

const CORE = ['ethernet', 'arp', 'ipv4', 'ipv6', 'icmp', 'dhcp', 'tcp', 'udp', 'dns', 'http1', 'tls', 'vlan',
  'stp', 'lacp', 'lldp', 'ppp', 'pppoe', 'ndp', 'igmp', 'dhcpv6', 'gre', 'vxlan', 'mpls', 'ipsec', 'sctp', 'quic',
  'mdns', 'doh', 'http2', 'http3', 'websocket', 'smtp', 'imap', 'pop3', 'ftp', 'tftp', 'ssh', 'telnet', 'smb',
  'nfs', 'rdp', 'vnc', 'rip', 'ospf', 'isis', 'eigrp', 'bgp', 'vrrp', 'bfd', 'rtp', 'sip', 'webrtc', 'mqtt',
  'coap', 'amqp', 'modbus', 'snmp', 'ntp', 'syslog', 'ipfix', 'wpa'];

test('every lesson has French text with the same steps', () => {
  for (const l of LESSONS) {
    const fr = FRL[l.id];
    assert.ok(fr, `lesson ${l.id} has no French`);
    assert.ok(fr.title && fr.intro && fr.takeaway, `lesson ${l.id} French is incomplete`);
    assert.equal(fr.steps.length, l.steps.length, `lesson ${l.id} step count differs`);
    for (const s of fr.steps) assert.ok(s[0] && s[1], `lesson ${l.id} has an empty French step`);
  }
});

test('every fixed quiz question has French text with the same options', () => {
  for (const q of QUESTIONS) {
    const fr = FRQ[q.q];
    assert.ok(fr, `quiz question not translated: ${q.q}`);
    assert.equal(fr.opts.length, q.opts.length, `option count differs: ${q.q}`);
    assert.ok(fr.why, `no French explanation: ${q.q}`);
  }
});

test('the most common protocols have French text, aligned with the English flow', () => {
  for (const id of CORE) {
    const p = PROTOCOLS.find((x) => x.id === id);
    assert.ok(p, `unknown protocol in CORE: ${id}`);
    const fr = FRC[id];
    assert.ok(fr, `protocol ${id} has no French text`);
    assert.ok(fr.sum && fr.how && fr.facts && fr.sec && fr.pic, `protocol ${id} French is incomplete`);
    if (p.flow) {
      assert.ok(fr.steps, `protocol ${id} has no French flow steps`);
      assert.equal(fr.steps.length, p.flow.steps.length, `protocol ${id} flow step count differs`);
    }
  }
});

test('French content has no em dash', () => {
  const blob = JSON.stringify([FRL, FRQ, FRC]);
  assert.equal(blob.includes('\u2014'), false);
});

test('the built-in samples have French descriptions and notes', async () => {
  const { getSamples } = await import('../src/samples.js');
  const { FR_SAMPLES } = await import('../src/lang/fr-samples.js');
  for (const s of getSamples()) {
    const fr = FR_SAMPLES[s.id];
    assert.ok(fr && fr.blurb, `sample ${s.id} has no French description`);
    s.packets.forEach((p, i) => {
      if (!p.note) return;
      assert.ok(fr.notes[i], `sample ${s.id} packet ${i} note has no French`);
    });
  }
});
