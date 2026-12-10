// Localised view of a protocol: French overrides where we have them, English
// everywhere else. Callers keep using the same field names (sum, how, facts,
// sec, pic, flow), so no screen needs to know about languages.
import { lang } from './i18n.js';
import { FRC } from './lang/fr-content.js';
import { FRL, FRQ } from './lang/fr-learn.js';

const cache = new Map();

export function loc(p) {
  if (!p || lang() !== 'fr') return p;
  const hit = cache.get(p.id);
  if (hit && hit.src === p) return hit.out;
  const fr = FRC[p.id];
  if (!fr) { cache.set(p.id, { src: p, out: p }); return p; }
  const out = Object.assign({}, p);
  if (fr.sum) out.sum = fr.sum;
  if (fr.how) out.how = fr.how;
  if (fr.facts) out.facts = fr.facts;
  if (fr.sec) out.sec = fr.sec;
  if (fr.pic) out.pic = fr.pic;
  if (p.flow && (fr.steps || fr.actors)) {
    out.flow = Object.assign({}, p.flow, {
      actors: fr.actors || p.flow.actors,
      steps: p.flow.steps.map((s, i) => {
        const tr = fr.steps && fr.steps[i];
        return [s[0], s[1], (tr && tr[0]) || s[2], (tr && tr[1]) || s[3]];
      }),
    });
  }
  cache.set(p.id, { src: p, out });
  return out;
}

// True when this protocol has French text (used by the tests and the search).
export function hasFr(id) { return !!FRC[id]; }
export function frCount() { return Object.keys(FRC).length; }

// Localised lesson: same shape, French text where we have it.
const lcache = new Map();
export function locLesson(L) {
  if (!L || lang() !== 'fr') return L;
  const hit = lcache.get(L.id);
  if (hit && hit.src === L) return hit.out;
  const fr = FRL[L.id];
  if (!fr) { lcache.set(L.id, { src: L, out: L }); return L; }
  const out = Object.assign({}, L);
  if (fr.title) out.title = fr.title;
  if (fr.intro) out.intro = fr.intro;
  if (fr.actors) out.actors = fr.actors;
  if (fr.takeaway) out.takeaway = fr.takeaway;
  if (fr.steps) {
    out.steps = L.steps.map((s, i) => {
      const tr = fr.steps[i];
      return tr ? Object.assign({}, s, { label: tr[0], text: tr[1] }) : s;
    });
  }
  lcache.set(L.id, { src: L, out });
  return out;
}

// Localised quiz question: option order is kept so the answer index still works.
export function locQ(q) {
  if (!q || lang() !== 'fr') return q;
  const fr = FRQ[q.q];
  if (!fr) return q;
  return Object.assign({}, q, { q: fr.q, opts: fr.opts.length === q.opts.length ? fr.opts : q.opts, why: fr.why });
}

// Localised lesson: same shape, French text where we have it.

// Localised quiz question: option order is kept so the answer index still works.
