import fs from 'node:fs';
import assert from 'node:assert/strict';
import { serve, launch } from './lib.mjs';
import { getSamples } from '../../src/samples.js';
import { writePcap } from '../../src/pcap.js';
import { hexStr } from '../../src/util.js';

const shots = new URL('./shots/', import.meta.url).pathname;
fs.mkdirSync(shots, { recursive: true });
const { s, url } = await serve();
const b = await launch();
const errs = [];
let failed = 0;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function fresh(vp = { width: 1366, height: 900 }) {
  const p = await b.newPage();
  p.on('pageerror', (e) => errs.push('pageerror: ' + e.message));
  p.on('console', (m) => { if (m.type() === 'error') errs.push('console: ' + m.text()); });
  await p.setViewport(vp);
  await p.goto(url);
  return p;
}
async function step(name, fn) {
  try { await fn(); console.log('ok   ' + name); } catch (e) { failed++; console.log('FAIL ' + name + '\n     ' + (e.stack || e).toString().split('\n').slice(0, 4).join('\n     ')); }
}
const txt = (p, sel) => p.$eval(sel, (e) => e.textContent);
const count = (p, sel) => p.$$eval(sel, (e) => e.length);

const p = await fresh();
await step('empty state lists every sample', async () => {
  assert.equal(await count(p, '.card.sample'), getSamples().length);
  await p.screenshot({ path: shots + 'desktop-empty.png' });
});
await step('open a sample, list and details render', async () => {
  await p.click('[data-sample="http"]');
  await p.waitForSelector('.plist tbody tr');
  assert.equal(await count(p, '.plist tbody tr'), 10);
  await p.click('.plist tbody tr:nth-child(4)');
  const tree = await txt(p, '.tree');
  assert.match(tree, /Hypertext Transfer Protocol/);
  assert.match(tree, /GET \/index.html HTTP\/1.1/);
  await p.screenshot({ path: shots + 'desktop-http.png' });
});
await step('selecting a field highlights exactly its bytes, and clicking bytes selects the field', async () => {
  // expand all, then pick the Request Method node
  await p.click('#view-analyze .tree-tools .btn:nth-child(1)');
  const idx = await p.$$eval('#view-analyze .tree .row', (rows) => rows.findIndex((r) => /Request Method: GET/.test(r.textContent)));
  assert.ok(idx >= 0);
  await (await p.$$('#view-analyze .tree .row'))[idx].click();
  assert.equal(await count(p, '.hex .b.hl'), 3);
  assert.equal(await p.$$eval('.hex .b.hl', (e) => e.map((x) => x.textContent).join('')), '474554');
  assert.equal(await p.$$eval('.hex .c.hl', (e) => e.map((x) => x.textContent).join('')), 'GET');
  // click the TTL byte in the hex view (Ethernet 14 + IP offset 8 => byte 22)
  await p.click('.hex .b[data-i="22"]');
  assert.match(await txt(p, '.tree .row.sel'), /Time to Live: 64/);
  assert.equal(await count(p, '.hex .b.hl'), 1);
  assert.match(await txt(p, '.selbar'), /1 byte at offset 22/);
});
await step('use as filter from a selected field', async () => {
  await p.click('#view-analyze .tree-tools .btn:nth-child(3)');
  assert.equal(await p.$eval('#filter', (e) => e.value), 'ip.ttl == 64');
  assert.match(await txt(p, '.count'), /\d of 10/);
});
await step('filter errors, warnings and examples', async () => {
  await p.$eval('#filter', (e) => { e.value = ''; });
  await p.type('#filter', 'tcp.flags.syn == 1');
  await sleep(400);
  assert.match(await txt(p, '.count'), /^2 of 10/);
  await p.$eval('#filter', (e) => { e.value = ''; });
  await p.type('#filter', 'tcp &&');
  await sleep(400);
  assert.match(await txt(p, '.filter-msg'), /Unexpected end/);
  assert.ok(await p.$eval('#filter', (e) => e.classList.contains('err')));
  await p.$eval('#filter', (e) => { e.value = ''; });
  await p.type('#filter', 'foo.bar == 1');
  await sleep(400);
  assert.match(await txt(p, '.filter-msg'), /foo\.bar/);
  await p.select('.filterbar select', 'dns');
  await sleep(300);
  assert.equal(await p.$eval('#filter', (e) => e.value), 'dns');
  assert.match(await txt(p, '.count'), /^0 of 10/);
  await p.$eval('#filter', (e) => { e.value = ''; e.dispatchEvent(new Event('input')); });
  await sleep(400);
});
await step('keyboard arrows move the selection', async () => {
  await p.click('.plist tbody tr:nth-child(1)');
  await p.focus('.plist');
  await p.keyboard.press('ArrowDown'); await p.keyboard.press('ArrowDown');
  assert.equal(await p.$eval('.plist tr.sel td', (e) => e.textContent), '3');
});
await step('statistics and follow stream', async () => {
  await p.click('.plist tbody tr:nth-child(4)');
  const btns = await p.$$('#view-analyze .toolbar .btn');
  const byText = async (t) => { for (const x of btns) if ((await x.evaluate((e) => e.textContent)) === t) return x; };
  await (await byText('Follow stream')).click();
  await p.waitForSelector('.follow');
  assert.match(await txt(p, '.follow'), /GET \/index\.html HTTP\/1\.1/);
  assert.match(await txt(p, '.follow'), /HTTP\/1\.1 200 OK/);
  await p.screenshot({ path: shots + 'desktop-follow.png' });
  await p.click('.modal-head .btn');
  await (await byText('Statistics')).click();
  await p.waitForSelector('.stats .tbl');
  assert.match(await txt(p, '.stats'), /Protocol hierarchy/);
  assert.match(await txt(p, '.stats'), /TCP #0/);
  await p.screenshot({ path: shots + 'desktop-stats.png' });
  await p.click('.stats tr.click');
  assert.equal(await p.$eval('#filter', (e) => e.value), 'tcp.stream == 0');
  await p.$eval('#filter', (e) => { e.value = ''; e.dispatchEvent(new Event('input')); });
  await sleep(300);
});
await step('open a real pcap file through the file picker, and reject a bad one', async () => {
  const dns = getSamples().find((x) => x.id === 'dns');
  fs.writeFileSync('/tmp/e2e-dns.pcap', writePcap(dns.packets, 1));
  fs.writeFileSync('/tmp/e2e-bad.pcap', 'this is not a capture file at all');
  const input = await p.$('#file');
  await input.uploadFile('/tmp/e2e-dns.pcap');
  await sleep(500);
  assert.match(await txt(p, '.cap-title'), /e2e-dns\.pcap/);
  assert.equal(await count(p, '.plist tbody tr'), 12);
  assert.match(await txt(p, '.plist tbody tr:nth-child(2) .info'), /CNAME www\.example\.com\.edgesuite\.net/);
  await input.uploadFile('/tmp/e2e-bad.pcap');
  await sleep(400);
  assert.match(await txt(p, '#toast'), /Not a pcap/);
  assert.equal(await count(p, '.plist tbody tr'), 12);
});
await step('paste hex dissects bytes', async () => {
  const btns = await p.$$('#view-analyze .toolbar .btn');
  for (const x of btns) if ((await x.evaluate((e) => e.textContent)) === 'Paste hex') await x.click();
  const frame = getSamples().find((x) => x.id === 'arp-icmp').packets[0].data;
  await p.$eval('.modal .hexta', (e, v) => { e.value = v; }, hexStr(frame).replace(/(..)/g, '$1 '));
  await p.click('.modal-body .btn.primary');
  await sleep(300);
  assert.match(await txt(p, '.cap-title'), /Pasted packet/);
  assert.match(await txt(p, '.plist tbody tr .info'), /Who has 192\.168\.1\.1\? Tell 192\.168\.1\.10/);
  const btns2 = await p.$$('#view-analyze .toolbar .btn');
  for (const x of btns2) if ((await x.evaluate((e) => e.textContent)) === 'Paste hex') await x.click();
  await p.$eval('.modal .hexta', (e) => { e.value = 'zz'; });
  await p.click('.modal-body .btn.primary');
  assert.match(await txt(p, '.modal .filter-msg'), /Not valid hex/);
  await p.click('.modal-head .btn');
});

await step('builder: preset, live dissection, bad checksum, add to capture', async () => {
  await p.click('#tab-build');
  await p.select('#b-preset', 'http-get');
  await sleep(200);
  assert.match(await txt(p, '.build-info'), /GET \/ HTTP\/1\.1/);
  assert.match(await txt(p, '#view-build .tree'), /Header Checksum: 0x[0-9a-f]+ \[correct\]/);
  await p.click('#b-badip');
  await sleep(200);
  assert.match(await txt(p, '#view-build .tree'), /incorrect, should be/);
  await p.click('#b-badip');
  await p.select('#b-preset', 'arp');
  await sleep(200);
  assert.match(await txt(p, '.build-info'), /Who has 192\.168\.1\.1/);
  await p.select('#b-preset', 'ping6');
  await sleep(200);
  assert.match(await txt(p, '.build-info'), /Echo \(ping\) request/);
  await p.screenshot({ path: shots + 'desktop-build.png' });
  await p.select('#b-preset', 'dns-a');
  await sleep(200);
  assert.match(await txt(p, '.build-info'), /Standard query 0x4242 A www\.example\.com/);
  const before = await p.evaluate(() => 0);
  void before;
  await p.click('#view-build .btn.primary');
  await sleep(400);
  assert.ok(await p.$eval('#view-analyze', (e) => !e.hidden));
  assert.equal(await count(p, '.plist tbody tr'), 2);
  assert.match(await txt(p, '.plist tbody tr:nth-child(2) .info'), /Standard query 0x4242/);
  await p.click('#tab-build');
  await p.$eval('#b-ptext', (e) => { e.value = 'a..b'; e.dispatchEvent(new Event('input')); });
  await sleep(200);
});
await step('learn: step through, play, open the real packet', async () => {
  await p.click('#tab-learn');
  await p.click('#next'); await p.click('#next');
  assert.match(await txt(p, '.cap-step'), /Step 2 of 3: SYN, ACK/);
  assert.match(await txt(p, '.states'), /SYN-RECEIVED/);
  await p.click('#next');
  assert.match(await txt(p, '.take'), /Why three packets/);
  await p.screenshot({ path: shots + 'desktop-learn.png' });
  await p.click('.lesson-btn[data-id="dns"]');
  assert.equal(await count(p, '.msg'), 0);
  await p.click('#play');
  await sleep(3200);
  assert.ok((await count(p, '.msg')) >= 2);
  await p.click('#play'); // pause
  const n1 = await count(p, '.msg');
  await sleep(3200);
  assert.equal(await count(p, '.msg'), n1);
  await p.click('.lesson-btn[data-id="tcp-handshake"]');
  await p.click('#next');
  await p.click('[data-open-packet]');
  await sleep(400);
  assert.ok(await p.$eval('#view-analyze', (e) => !e.hidden));
  assert.match(await txt(p, '.plist tr.sel .info'), /\[SYN\]/);
});
await step('quiz: answer ten questions and see a score', async () => {
  await p.click('#tab-quiz');
  await p.click('#quiz-start');
  for (let i = 0; i < 10; i++) {
    assert.match(await txt(p, '.qn'), new RegExp(`Question ${i + 1} of 10`));
    await p.click('.opt[data-k="0"]');
    assert.ok((await count(p, '.opt.right')) === 1);
    assert.ok((await txt(p, '.fb')).length > 5);
    await p.click('#quiz-next');
  }
  assert.match(await txt(p, '.quiz h2'), /You scored \d+ out of 10/);
  await p.screenshot({ path: shots + 'desktop-quiz.png' });
});
await step('every lesson renders and every sample opens without errors', async () => {
  await p.click('#tab-learn');
  const ids = await p.$$eval('.lesson-btn', (b) => b.map((x) => x.dataset.id));
  for (const id of ids) {
    await p.click(`.lesson-btn[data-id="${id}"]`);
    let n = 0;
    while (!(await p.$eval('#next', (e) => e.disabled)) && n++ < 20) await p.click('#next');
    assert.ok((await count(p, '.msg')) >= 3, id);
  }
  for (const smp of getSamples()) {
    await p.evaluate((id) => window.__packetlens.openSample(id), smp.id);
    assert.equal(await count(p, '.plist tbody tr'), smp.packets.length, smp.id);
  }
});
assert.deepEqual(errs.filter((e) => !/favicon/.test(e)), []);

// Phone layout
const m = await fresh({ width: 390, height: 844, isMobile: true, hasTouch: true, deviceScaleFactor: 2 });
const overflow = async (name) => {
  const o = await m.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
  assert.ok(o.sw <= o.cw + 1, `${name}: horizontal overflow ${o.sw} > ${o.cw}`);
};
await step('phone: no horizontal page overflow on any tab', async () => {
  await overflow('empty'); await m.screenshot({ path: shots + 'phone-empty.png' });
  await m.click('[data-sample="tls13"]'); await sleep(300);
  await overflow('analyze'); await m.screenshot({ path: shots + 'phone-analyze.png', fullPage: true });
  await m.click('#tab-build'); await sleep(200); await overflow('build'); await m.screenshot({ path: shots + 'phone-build.png', fullPage: true });
  await m.click('#tab-learn'); await m.click('#next'); await m.click('#next'); await overflow('learn'); await m.screenshot({ path: shots + 'phone-learn.png', fullPage: true });
  await m.click('#tab-quiz'); await overflow('quiz');
  await m.click('#help-btn'); await sleep(200); await m.screenshot({ path: shots + 'phone-help.png' });
});
await step('phone: tap targets are at least 36px tall', async () => {
  await m.keyboard.press('Escape');
  const small = await m.$$eval('button.btn:not(.small), .tab, .lesson-btn', (els) => els.filter((e) => e.offsetParent && e.getBoundingClientRect().height < 36).map((e) => e.textContent));
  assert.deepEqual(small, []);
});
await b.close(); s.close();
const real = errs.filter((e) => !/favicon/.test(e));
if (real.length) { console.log('Console/page errors:', real); failed++; }
console.log(failed ? `\n${failed} FAILED` : '\nAll UI checks passed');
process.exit(failed ? 1 : 0);
