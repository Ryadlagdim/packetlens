import puppeteer from 'puppeteer-core';
const url = process.argv[2];
const b = await puppeteer.launch({ executablePath: '/usr/bin/google-chrome', headless: 'new', args: ['--no-sandbox'] });
for (const [name, vp] of [['desktop',{width:1366,height:900}],['phone',{width:390,height:800,isMobile:true,hasTouch:true}]]) {
  const p = await b.newPage(); await p.setViewport(vp);
  const errs=[]; p.on('pageerror',e=>errs.push(e.message)); p.on('console',m=>{if(m.type()==='error')errs.push(m.text())});
  await p.goto(url,{waitUntil:'networkidle0'});
  const modal = await p.$('.modal, #welcome, [class*=welcome]');
  console.log(name,'modal?',!!modal);
  await p.click('#tab-learn').catch(e=>console.log('tab click fail',e.message));
  await p.click('#sub-library').catch(e=>console.log('sub fail',e.message));
  await new Promise(r=>setTimeout(r,300));
  const ids = await p.$$eval('.pcard',e=>e.map(x=>x.dataset.id));
  console.log(name,'cards',ids.length);
  let bad=[];
  for (const id of ids.slice(0,300)) {
    await p.evaluate(()=>{const d=document.querySelector('#lib-back'); if(d&&d.offsetParent) d.click();});
    const ok = await p.evaluate(async (id)=>{const c=document.querySelector(`.pcard[data-id="${id}"]`); c.scrollIntoView({block:'center'}); const r=c.getBoundingClientRect(); const top=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2); return c.contains(top)?'':(top&&top.outerHTML.slice(0,80));},id);
    if (ok) {bad.push(id+' covered by '+ok);continue;}
    try{ await p.click(`.pcard[data-id="${id}"]`);}catch(e){bad.push(id+' clickfail '+e.message);continue;}
    const shown = await p.evaluate(()=>{const d=document.querySelector('.dhead'); return !!d&&d.offsetParent!==null&&d.getBoundingClientRect().height>0;});
    if(!shown) bad.push(id+' not shown');
  }
  console.log(name,'bad',bad.slice(0,10),bad.length,'errs',errs.slice(0,5));
  await p.close();
}
await b.close();
