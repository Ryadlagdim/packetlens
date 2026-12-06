import { serve, launch } from './lib.mjs';
const { s, url } = await serve(); const b = await launch(); const p = await b.newPage();
const errs=[]; p.on('pageerror',e=>errs.push(e.message)); p.on('console',m=>{if(m.type()==='error')errs.push(m.text())});
await p.setViewport({width:1366,height:900}); await p.goto(url+'#sim'); await new Promise(r=>setTimeout(r,500));
await p.screenshot({path:'/tmp/sim1.png'});
console.log(errs);
await b.close(); s.close();
