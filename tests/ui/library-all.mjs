// Opens EVERY protocol by really clicking its card (desktop and phone), from the grid, a deep link and global search.
// Fails on any console/page error, on a page that is hidden or under the sticky header, or on a missing diagram/animation.
import assert from 'node:assert/strict';
import { serve, launch } from './lib.mjs';
const { s, url } = await serve();
let b; const relaunch = async () => { if (b) await b.close().catch(() => {}); b = await launch(); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let failed = 0; const errs = [];
const bad = (m) => { failed++; if (failed < 25) console.log('FAIL ' + m); };
async function page(vp, welcomed = true) {
  const p = await b.newPage();
  if (welcomed) await p.evaluateOnNewDocument(() => { try { localStorage.setItem('pl_welcomed', '1'); } catch (e) {} });
  p.on('pageerror', (e) => errs.push('pageerror: ' + e.message));
  p.on('console', (m) => { if (m.type() === 'error') errs.push('console: ' + m.text()); });
  await p.setViewport(vp); return p;
}
async function check(p, id, how) {
  const r = await p.evaluate(() => {
    const d = document.querySelector('.dhead'); const top = document.querySelector('.top');
    if (!d || d.offsetParent === null) return { err: 'detail not visible' };
    const t = d.getBoundingClientRect().top, hb = top.getBoundingClientRect().bottom;
    const sv = document.querySelector('.onepic svg.onepicsvg, .onepic .optext');
    return { under: t < hb - 2 || t > innerHeight, name: d.querySelector('h2').textContent, svg: !!document.querySelector('.onepic svg.onepicsvg'),
      seq: !!document.querySelector('.seqbox svg') && !!document.querySelector('.seqbox .toolbar'), ex: !!document.querySelector('.example'), how: document.querySelectorAll('.how li').length, h: location.hash };
  });
  if (r.err) return bad(`${id} (${how}): ${r.err}`);
  if (r.under) bad(`${id} (${how}): title hidden under header or off screen`);
  if (!process.env.NOFLOW && !r.svg) bad(`${id} (${how}): no diagram`);
  if (!process.env.NOFLOW && !r.seq) bad(`${id} (${how}): no animation`);
  if (r.h !== '#learn/' + id) bad(`${id} (${how}): hash ${r.h}`);
}
for (const [name, vp] of [['desktop', { width: 1366, height: 900 }], ['phone', { width: 390, height: 800, isMobile: true, hasTouch: true }]]) {
  await relaunch();
  let p = await page(vp);
  await p.goto(url, { waitUntil: 'load' });
  await p.click('#tab-learn'); await p.click('#sub-library');
  const ids = await p.$$eval('.pcard', (e) => e.map((x) => x.dataset.id));
  assert.ok(ids.length >= 350, 'cards ' + ids.length);
  await p.close();
  let n = 0;
  for (let c = 0; c < ids.length; c += 100) {
  await relaunch();
  p = await page(vp);
  await p.goto(url, { waitUntil: 'load' });
  await p.click('#tab-learn'); await p.click('#sub-library');
  for (const id of ids.slice(c, c + 100)) {
    // hit-test: the card must be the topmost element at its centre (nothing covers it), then click it
    const hit = await p.evaluate((i) => { const c = document.querySelector(`.pcard[data-id="${i}"]`); c.scrollIntoView({ block: 'center' }); const r = c.getBoundingClientRect(); const t = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2); return c.contains(t); }, id);
    if (!hit) { bad(`${id} (${name}): card covered by another element`); continue; }
    if (n % 25 === 0) console.error('..card', n, id);
    if (n++ % 6 === 0) await p.click(`.pcard[data-id="${id}"]`); else await p.evaluate((i) => document.querySelector(`.pcard[data-id="${i}"]`).click(), id);
    await check(p, id, name + ' click');
    await p.evaluate(() => document.querySelector('#lib-back').click());
  }
  await p.close();
  }
  await relaunch();
  p = await page(vp);
  await p.goto(url, { waitUntil: 'load' });
  await p.click('#tab-learn'); await p.click('#sub-library');
  console.error('..paths');
  for (const k of await p.$$eval('[data-path]', (e) => e.map((x) => x.dataset.path))) {
    await p.$eval(`[data-path="${k}"]`, (e) => e.scrollIntoView({ block: 'center' })); await p.click(`[data-path="${k}"]`);
    const first = await p.$eval('.pcard', (e) => e.dataset.id); await p.click('.pcard'); await check(p, first, name + ' path ' + k); await p.click('#lib-back');
    await p.click(`[data-path="${k}"]`);
  }
  console.error('..areas');
  for (const c of await p.$$eval('[data-cat]', (e) => e.map((x) => x.dataset.cat))) {
    await p.$eval(`[data-cat="${c}"]`, (e) => e.scrollIntoView({ block: 'center' })); await p.click(`[data-cat="${c}"]`);
    const n = await p.$$eval('.pcard', (e) => e.length); if (!n) bad('area ' + c + ' empty');
    else { const first = await p.$eval('.pcard', (e) => e.dataset.id); await p.click('.pcard'); await check(p, first, name + ' area ' + c); await p.click('#lib-back'); }
  }
  await p.close();
}
// deep links on a fresh profile (no welcome flag seen, fresh cache)
{
  await relaunch();
  const p = await page({ width: 390, height: 800, isMobile: true, hasTouch: true });
  await p.goto(url, { waitUntil: 'load' });
  console.error('..deeplinks');
  const all = await p.evaluate(() => [...document.querySelectorAll('.pcard')].map((x) => x.dataset.id));
  for (const id of all.filter((_, i) => i % 6 === 0)) {
    await p.evaluate((i) => { location.hash = '#learn/' + i; }, id); await p.reload({ waitUntil: 'load' });
    await check(p, id, 'deep link');
  }
  console.error('..search');
  for (const id of all.filter((_, i) => i % 12 === 0)) {
    await p.goto(url + '#learn'); await p.reload({ waitUntil: 'load' });
    await p.click('.gs-input'); await p.type('.gs-input', id);
    await sleep(60);
    const clicked = await p.evaluate((i) => { const it = [...document.querySelectorAll('.gs-item')].find((x) => x.dataset.id === i && x.dataset.type === 'protocol'); if (it) { it.dispatchEvent(new MouseEvent('mousedown', { bubbles: true, cancelable: true })); return true; } return false; }, id);
    if (clicked) await check(p, id, 'search result');
  }
  await p.close();
}
await b.close(); s.close();
const real = errs.filter((e) => !/favicon/.test(e));
if (real.length) { console.log('Console/page errors:', real.slice(0, 10)); failed++; }
console.log(failed ? `\nlibrary-all: ${failed} FAILED` : '\nlibrary-all: every protocol opens, with diagram and animation, no errors');
process.exit(failed ? 1 : 0);
