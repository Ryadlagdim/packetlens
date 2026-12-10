// French coverage audit: opens the main views in French and reports any string
// that is still English even though the dictionary has a French version for it.
import { serve, launch } from './lib.mjs';
import { FR } from '../../src/lang/fr.js';

const { s, url } = await serve();
const b = await launch();
const p = await b.newPage();
await p.setViewport({ width: 1366, height: 1000 });
await p.goto(url, { waitUntil: 'load' });
await p.evaluate(() => { localStorage.setItem('pl_welcomed', '1'); localStorage.setItem('pl_lang', 'fr'); });
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const found = new Map();

async function collect(view) {
  const strings = await p.evaluate(() => {
    const out = [];
    const walk = (n) => {
      if (n.nodeType === 3) { const t = n.textContent.trim(); if (t) out.push(t); return; }
      if (n.nodeType !== 1) return;
      const tag = n.tagName.toLowerCase();
      if (tag === 'script' || tag === 'style') return;
      for (const a of ['placeholder', 'title', 'aria-label', 'alt']) { const val = n.getAttribute && n.getAttribute(a); if (val) out.push(val.trim()); }
      for (const c of n.childNodes) walk(c);
    };
    walk(document.body);
    return [...new Set(out)];
  });
  for (const str of strings) {
    if (Object.prototype.hasOwnProperty.call(FR, str) && FR[str] !== str) {
      if (!found.has(str)) found.set(str, new Set());
      found.get(str).add(view);
    }
  }
}

const views = ['#analyze', '#learn', '#learn/tcp', '#learn/bgp', '#lessons', '#quiz', '#build', '#sim', '#charts'];
let i = 0;
for (const v of views) {
  i++;
  await p.goto(`${url}?n=${i}${v}`, { waitUntil: 'load' });
  await wait(600);
  await collect(v);
}

// Views that only exist after a click: a protocol article, a lesson step, a quiz
// question, a built sample, the global search overlay.
async function click(sel) { await p.evaluate((s2) => { const e = document.querySelector(s2); if (e) e.click(); }, sel); await wait(500); }

await p.goto(`${url}?a1#learn`, { waitUntil: 'load' });
await wait(600);
await click('.pcard[data-id="bgp"]');
await collect('article:bgp');
await click('.pcard[data-id="tcp"]');
await collect('article:tcp');

await p.goto(`${url}?a2#learn`, { waitUntil: 'load' });
await wait(600);
await click('#sub-lessons');
await click('.lesson-list button');
await click('#next');
await wait(400);
await collect('lesson:step');

await p.goto(`${url}?a3#quiz`, { waitUntil: 'load' });
await wait(700);
await click('#quiz-start');
await collect('quiz:question');

await p.goto(`${url}?a4#build`, { waitUntil: 'load' });
await wait(700);
await p.evaluate(() => { const e = [...document.querySelectorAll('button')].find((x) => /sample|exemple/i.test(x.textContent)); if (e) e.click(); });
await wait(600);
await collect('build:sample');

await p.goto(`${url}?a5#analyze`, { waitUntil: 'load' });
await wait(700);
await p.click('#gs-input');
await p.type('#gs-input', 'bgp');
await wait(600);
await collect('search:overlay');

console.log(`untranslated strings still English: ${found.size}`);
for (const [k, v] of found) console.log(' -', JSON.stringify(k), '<-', [...v].join(','));
await b.close(); s.close();
process.exitCode = found.size ? 1 : 0;
