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
async function fresh(vp = { width: 1366, height: 900 }, welcomed = true) {
  const p = await b.newPage();
  if (welcomed) await p.evaluateOnNewDocument(() => { try { localStorage.setItem('pl_welcomed', '1'); } catch (e) {} });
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
  await p.click('#tab-learn'); await p.click('#sub-lessons');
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

await step('library: search, filter, open a protocol, play its animated flow', async () => {
  await p.click('#tab-learn'); await p.click('#sub-library');
  await p.waitForSelector('.pcard');
  const total = await count(p, '.pcard');
  assert.ok(total >= 90, 'protocols listed: ' + total);
  await p.screenshot({ path: shots + 'desktop-library.png' });
  await p.type('#lib-search', 'port 443');
  assert.ok((await count(p, '.pcard')) < total && (await count(p, '.pcard')) >= 3);
  await p.$eval('#lib-search', (e) => { e.value = ''; e.dispatchEvent(new Event('input')); });
  await p.click('[data-cat="routing"]');
  const names = await p.$$eval('.pcard b', (b) => b.map((x) => x.textContent));
  assert.ok(names.includes('BGP') && !names.includes('TCP'), names.join());
  await p.click('[data-cat="all"]');
  await p.click('.pcard[data-id="tcp"]');
  await p.waitForSelector('.dhead h2');
  assert.equal(await txt(p, '.dhead h2'), 'TCP');
  assert.ok((await count(p, '.hdrsvg rect')) > 10);
  assert.ok((await count(p, '.pbar .seg')) >= 3);
  assert.ok((await count(p, '.seqbox .msg')) === 0);
  await p.click('.seqbox [data-act="next"]'); await p.click('.seqbox [data-act="next"]');
  assert.equal(await count(p, '.seqbox .msg'), 2);
  await p.click('.seqbox [data-act="play"]'); await sleep(2900);
  assert.ok((await count(p, '.seqbox .msg')) >= 3);
  await p.click('.seqbox [data-act="play"]');
  await p.screenshot({ path: shots + 'desktop-protocol.png', fullPage: true });
  assert.match(page_hash(await p.url()), /#learn\/tcp/);
  await p.click('[data-open-packet]'); await sleep(300);
  assert.ok(await p.$eval('#view-analyze', (e) => !e.hidden));
  assert.match(await txt(p, '.plist tr.sel .info'), /\[SYN\]/);
});
function page_hash(u) { return u.slice(u.indexOf('#')); }
await step('library: every protocol page renders without errors', async () => {
  await p.click('#tab-learn'); await p.click('#sub-library');
  const ids = await p.$$eval('.pcard', (b) => b.map((x) => x.dataset.id));
  for (const id of ids) {
    await p.evaluate((i) => window.__packetlens.openProtocol(i), id);
    assert.ok((await txt(p, '.dhead h2')).length > 0, id);
    assert.ok((await count(p, '.how li')) >= 2, id);
    if (await count(p, '.hdrsvg')) assert.ok((await count(p, '.hdrsvg rect')) >= 2, id);
    if (await count(p, '.seqbox')) assert.ok((await count(p, '.seqbox .toolbar')) === 1, id);
  }
  await p.click('#lib-back');
  assert.ok(await p.$eval('.liblist', (e) => !e.hidden));
});
await step('library: learning path lists protocols in order', async () => {
  await p.click('[data-path="web"]');
  const names = await p.$$eval('.pcard b', (b) => b.map((x) => x.textContent));
  assert.match(names[0], /^1\. DHCP/); assert.match(names[names.length - 1], /HTTP\/3/);
  await p.click('[data-path="web"]');
});
await step('charts: every chart renders', async () => {
  await p.click('#sub-charts');
  assert.equal(await count(p, '.chart'), 7);
  assert.ok((await count(p, '.bchart .brow')) > 20);
  await sleep(1500);
  await p.click('.stackmap .chipbtn');
  assert.ok(await p.$eval('#view-library', (e) => !e.hidden));
  await p.click('#sub-charts'); await sleep(1500);
  await p.screenshot({ path: shots + 'desktop-charts.png', fullPage: true });
});
await step('global search: instant results, typo tolerance, filters, keyboard', async () => {
  await p.click('#tab-analyze');
  await p.keyboard.press('/');
  assert.ok(await p.$eval('#gs-input', (e) => e === document.activeElement), 'slash focuses the search');
  await p.type('#gs-input', 'wireguad');
  await sleep(150);
  assert.ok(await p.$eval('.gs-item', (e) => e.dataset.id === 'wireguard'), 'typo finds WireGuard');
  await p.screenshot({ path: shots + 'desktop-search.png' });
  await p.keyboard.press('Enter');
  await sleep(300);
  assert.ok(await p.$eval('#view-library', (e) => !e.hidden && !!e.querySelector('.dhead')), 'enter opens the page');
  await p.$eval('#gs-input', (e) => { e.value = ''; e.dispatchEvent(new Event('input')); });
  await p.select('#gs-cat', 'mail'); await sleep(150);
  const n = await p.$$eval('.gs-item', (a) => a.length);
  assert.ok(n >= 3 && (await p.$$eval('.gs-item', (a) => a.every((x) => x.dataset.type === 'protocol'))), 'area filter lists protocols');
  await p.type('#gs-input', 'pop'); await sleep(150);
  assert.ok(await p.$$eval('.gs-item', (a) => a.some((x) => x.dataset.id === 'pop3')), 'filter combines with search');
  await p.select('#gs-cat', 'all'); await p.select('#gs-type', 'lesson'); await sleep(150);
  await p.$eval('#gs-input', (e) => { e.value = ''; e.dispatchEvent(new Event('input')); }); await p.type('#gs-input', 'dns'); await sleep(150);
  assert.ok(await p.$$eval('.gs-item', (a) => a.length > 0 && a.every((x) => x.dataset.type === 'lesson')), 'type filter');
  await p.keyboard.press('Enter'); await sleep(300);
  assert.ok(await p.$eval('#view-learn', (e) => !e.hidden));
  await p.click('#gs-input'); await p.keyboard.press('Escape');
  await p.select('#gs-type', 'all');
});
await step('welcome guide shows once for a new visitor and offers four ways in', async () => {
  const ctx = await b.createBrowserContext();
  const w = await ctx.newPage();
  await w.setViewport({ width: 1366, height: 900 });
  await w.goto(url);
  await w.waitForSelector('.welcome');
  assert.equal(await count(w, '.wopt'), 4);
  await w.screenshot({ path: shots + 'desktop-welcome.png' });
  await w.click('[data-w="learn"]');
  assert.ok(await w.$eval('#view-learn', (e) => !e.hidden));
  await w.reload();
  await sleep(300);
  assert.equal(await count(w, '.welcome'), 0);
  await ctx.close();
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
  await p.click('#tab-learn'); await p.click('#sub-lessons');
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

const clickDevice = async (pg, name) => {
  const h = await pg.evaluateHandle((n) => [...document.querySelectorAll('#view-sim .dev')].find((g) => g.querySelector('.dev-name').textContent === n).querySelector('.icon'), name);
  await h.asElement().click();
  await sleep(60);
  const t = await pg.$('#sub-terminal'); if (t) { await t.click(); await sleep(60); }
};
const term = async (pg, line) => { await pg.type('#term-in', line); await pg.keyboard.press('Enter'); await sleep(150); };
const termText = (pg) => pg.$eval('#term-out', (e) => e.textContent);
await step('simulator: ping from a PC terminal, goals update, switch learns MACs', async () => {
  await p.evaluate(() => localStorage.clear());
  await p.goto(url + '#sim'); await sleep(300);
  await p.reload(); await sleep(300);
  assert.equal(await count(p, '#view-sim .dev'), 4);
  assert.match(await txt(p, '#goal-count'), /0 of 3/);
  await clickDevice(p, 'PC1');
  await term(p, 'ping 192.168.0.2');
  assert.match(await termText(p), /Packets: Sent = 4, Received = 4, Lost = 0/);
  await term(p, 'ipconfig');
  assert.match(await termText(p), /IPv4 Address[ .]*: 192\.168\.0\.1/);
  await clickDevice(p, 'PC2'); await term(p, 'ping 192.168.0.3');
  await clickDevice(p, 'PC3'); await term(p, 'ping 192.168.0.1');
  assert.match(await txt(p, '#goal-count'), /3 of 3 goals met\. Lab complete/);
  await p.screenshot({ path: shots + 'desktop-sim.png' });
});
await step('simulator: switch CLI, abbreviations and mode prompts', async () => {
  await clickDevice(p, 'SW1');
  await term(p, 'conf t');
  assert.match(await termText(p), /Invalid input/);
  await term(p, 'en');
  assert.equal(await txt(p, '#term-prompt'), 'SW1#');
  await term(p, 'sh mac address-table');
  assert.match(await termText(p), /Total Mac Addresses for this criterion: 3/);
  await term(p, 'conf t'); await term(p, 'vlan 10');
  assert.equal(await txt(p, '#term-prompt'), 'SW1(config-vlan)#');
  await p.keyboard.press('ArrowUp'); assert.equal(await p.$eval('#term-in', (e) => e.value), 'vlan 10');
  await p.$eval('#term-in', (e) => { e.value = ''; });
  await term(p, 'end');
});
await step('simulator: storage view, config import, power cycle keeps only saved config', async () => {
  await p.click('#sub-storage'); await sleep(100);
  assert.match(await txt(p, '#st-running'), /hostname SW1/);
  assert.match(await txt(p, '#st-startup'), /not present/);
  assert.match(await txt(p, '#st-mac'), /Fa0\/1/);
  await p.type('#cfg-import', 'hostname Core\nvlan 30\n name LAB');
  await p.click('#cfg-apply'); await sleep(150);
  assert.match(await txt(p, '#st-running'), /hostname Core[\s\S]*vlan 30/);
  await p.click('#power-cycle'); await sleep(150);
  assert.match(await txt(p, '#st-running'), /hostname SW1/, 'unsaved changes are lost');
  assert.doesNotMatch(await txt(p, '#st-running'), /vlan 30/);
});
await step('simulator: frames tab and open the real frames in Analyze', async () => {
  await p.click('#sub-frames'); await sleep(100);
  assert.match(await txt(p, '#frame-count'), /\d+ frames/);
  assert.ok((await count(p, '#view-sim .frames tbody tr')) > 8);
  await p.click('#open-frames'); await sleep(400);
  assert.ok(await p.$eval('#view-analyze', (e) => !e.hidden));
  assert.match(await txt(p, '.cap-title'), /Simulator capture/);
  const protos = await p.$$eval('.plist tbody tr', (r) => [...new Set(r.map((x) => x.children[4].textContent))]);
  assert.ok(protos.includes('ARP') && protos.includes('ICMP'), protos.join());
  assert.equal(await count(p, '.plist tr.bad'), 0);
});
await step('simulator: cables form, device add, delete tool, drag, persistence', async () => {
  await p.click('#tab-sim'); await sleep(100);
  await p.click('#add-pc'); await sleep(100);
  assert.equal(await count(p, '#view-sim .dev'), 5);
  await p.click('#sub-cables'); await sleep(100);
  const names = await p.$$eval('#cab-b option', (o) => o.map((x) => x.textContent));
  assert.ok(names.includes('PC4'), names.join());
  await p.select('#cab-a', await p.$eval('#cab-a option:nth-child(4)', (o) => o.value));
  await p.select('#cab-b', await p.$eval('#cab-b option:nth-child(5)', (o) => o.value));
  await sleep(100);
  await p.click('#cab-go'); await sleep(150);
  assert.equal(await count(p, '#view-sim .cable'), 4);
  // drag PC4
  const box = await (await p.evaluateHandle(() => [...document.querySelectorAll('#view-sim .dev')].find((g) => g.querySelector('.dev-name').textContent === 'PC4').querySelector('.dev-box'))).asElement().boundingBox();
  const before = await p.$$eval('#view-sim .dev', (g) => g.map((x) => x.getAttribute('transform')).join());
  await p.mouse.move(box.x + box.width / 2, box.y + box.height / 2); await p.mouse.down(); await p.mouse.move(box.x + 120, box.y + 90, { steps: 4 }); await p.mouse.up();
  assert.notEqual(await p.$$eval('#view-sim .dev', (g) => g.map((x) => x.getAttribute('transform')).join()), before);
  // delete tool
  await p.click('#tool-delete'); await clickDevice(p, 'PC4'); await p.click('#tool-delete'); await sleep(100);
  assert.equal(await count(p, '#view-sim .dev'), 4);
  assert.equal(await count(p, '#view-sim .cable'), 3);
  await sleep(500);
  const p2 = await fresh(); await p2.goto(url + '#sim'); await sleep(300);
  assert.equal(await count(p2, '#view-sim .dev'), 4, 'the lab is restored from browser storage');
  await p2.close();
});
await step('simulator: VLAN lab can be solved from the terminal and the router tags frames', async () => {
  await p.select('#sim-preset', 'vlan'); await sleep(200);
  assert.match(await txt(p, '#goal-count'), /0 of 4/);
  await clickDevice(p, 'SW1');
  for (const l of ['enable', 'conf t', 'vlan 10', 'vlan 20', 'interface fa0/1', 'switchport access vlan 10', 'interface fa0/2', 'switchport access vlan 20', 'interface gi0/1', 'switchport mode trunk', 'end', 'write memory']) await term(p, l);
  await clickDevice(p, 'R1');
  for (const l of ['enable', 'conf t', 'interface gi0/0', 'no shutdown', 'interface gi0/0.10', 'encapsulation dot1q 10', 'ip address 10.0.10.1 255.255.255.0', 'interface gi0/0.20', 'encapsulation dot1q 20', 'ip address 10.0.20.1 255.255.255.0', 'end', 'write memory', 'show ip interface brief']) await term(p, l);
  assert.match(await termText(p), /GigabitEthernet0\/0\.10 +10\.0\.10\.1 +YES manual up +up/);
  await clickDevice(p, 'PC-Sales'); await term(p, 'tracert 10.0.20.2');
  assert.match(await termText(p), /Trace complete/);
  await term(p, 'ping 10.0.20.2');
  assert.match(await txt(p, '#goal-count'), /4 of 4 goals met/);
  await p.screenshot({ path: shots + 'desktop-sim-vlan.png' });
  await p.click('#add-ap'); await p.click('#add-server'); await p.click('#add-pc'); await sleep(200);
  assert.equal(await count(p, '#view-sim .dev svg.icon, #view-sim .dev g.icon'), (await count(p, '#view-sim .dev')), 'every device draws an icon');
  assert.ok((await count(p, '#view-sim .cable-led')) >= 2, 'cable ends have LEDs');
  await p.screenshot({ path: shots + 'desktop-sim-icons.png' });
  await p.evaluate(() => [...document.querySelectorAll('#view-sim button')].find((b) => b.textContent === 'Rack').click()); await sleep(200);
  assert.ok((await count(p, '#view-sim .rack-unit')) >= 2, 'rack view shows units');
  await (await p.$('#view-sim .rack-wrap')).screenshot({ path: shots + 'desktop-sim-rack.png' });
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
  await m.click('#tab-sim'); await sleep(300); await overflow('sim'); await m.screenshot({ path: shots + 'phone-sim.png', fullPage: true });
  await m.click('#tab-learn'); await m.click('#sub-lessons'); await m.click('#next'); await m.click('#next'); await overflow('learn'); await m.screenshot({ path: shots + 'phone-learn.png', fullPage: true });
  await m.click('#tab-quiz'); await overflow('quiz');
  await m.click('#help-btn'); await sleep(200); await m.screenshot({ path: shots + 'phone-help.png' });
});
await step('phone: library, protocol page and charts fit the screen', async () => {
  await m.keyboard.press('Escape'); await m.click('#tab-learn'); await m.click('#sub-library'); await sleep(200);
  await overflow('library'); await m.screenshot({ path: shots + 'phone-library.png' });
  await m.$eval('.pcard[data-id="dns"]', (e) => e.scrollIntoView({ block: 'center' })); await sleep(200); await m.click('.pcard[data-id="dns"]'); await sleep(900);
  await overflow('protocol'); await m.screenshot({ path: shots + 'phone-protocol.png', fullPage: true });
  await m.evaluate(() => scrollTo(0, 0)); await m.click('#sub-charts'); await sleep(900);
  await overflow('charts'); await m.screenshot({ path: shots + 'phone-charts.png', fullPage: true });
  await m.evaluate(() => scrollTo(0, 0)); await m.click('#sub-library');
});
await step('phone: tap targets are at least 36px tall', async () => {
  await m.keyboard.press('Escape');
  const small = await m.$$eval('button.btn:not(.small), .tab, .lesson-btn, .subtab, .chipbtn, .pcard', (els) => els.filter((e) => e.offsetParent && e.getBoundingClientRect().height < 36).map((e) => e.textContent));
  assert.deepEqual(small, []);
});
await b.close(); s.close();
const real = errs.filter((e) => !/favicon/.test(e));
if (real.length) { console.log('Console/page errors:', real); failed++; }
console.log(failed ? `\n${failed} FAILED` : '\nAll UI checks passed');
process.exit(failed ? 1 : 0);
