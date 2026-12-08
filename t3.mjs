import { serve, launch } from './tests/ui/lib.mjs';
const { s, url } = await serve(); const b = await launch();
const p = await b.newPage(); await p.evaluateOnNewDocument(()=>localStorage.setItem('pl_welcomed','1'));
await p.setViewport({width:1366,height:900}); await p.goto(url);
await p.click('#tab-learn'); await p.click('#sub-library');
const ids = await p.$$eval('.pcard', e=>e.map(x=>x.dataset.id));
let t=Date.now();
for (const id of ids.slice(0,20)) { await p.$eval(`.pcard[data-id="${id}"]`, e=>e.scrollIntoView({block:'center'})); const a=Date.now(); await p.click(`.pcard[data-id="${id}"]`); const b2=Date.now(); await p.click('#lib-back'); console.log(id, b2-a, Date.now()-b2); }
console.log('total', Date.now()-t); await b.close(); s.close();
