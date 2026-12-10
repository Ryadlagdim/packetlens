// Reusable animated sequence diagram with Play / Back / Next, used by the protocol library.
import { h, svg } from './dom.js';
import { t, tf } from './i18n.js';


// Device labels on the diagram: keep the technical name, translate the plain words.
const ACTOR_WORDS = {
  Server: 'Serveur', Client: 'Client', Host: 'Hôte', Gateway: 'Passerelle', Router: 'Routeur',
  Switch: 'Switch', Phone: 'Téléphone', Browser: 'Navigateur', Sensor: 'Capteur', Broker: 'Courtier',
  Dashboard: 'Tableau de bord', Publisher: 'Éditeur', Consumer: 'Consommateur', Collector: 'Collecteur',
  Device: 'Appareil', Controller: 'Automate', Neighbor: 'Voisin', Viewer: 'Client', Caller: 'Appelant',
  Callee: 'Appelé', Sender: 'Émetteur', Receiver: 'Récepteur', Manager: 'Gestionnaire', Exporter: 'Exportateur',
  VM: 'VM', VTEP: 'VTEP', Root: 'racine', Backup: 'secours', Master: 'maître', New: 'Nouvel', Everyone: 'Tous',
  Mail: 'Messagerie', app: 'app', concentrator: 'concentrateur', Access: 'Accès', point: 'point',
};
function actorLabel(a) {
  if (lang() !== 'fr') return a;
  return a.split(' ').map((w) => ACTOR_WORDS[w] || w).join(' ');
}

export function createSeq(opts = {}) {
  const st = { flow: null, idx: -1, playing: false, speed: 1, timer: null };
  const stage = h('div', { class: 'stage' });
  const caption = h('div', { class: 'caption', 'aria-live': 'polite' });
  const play = h('button', { class: 'btn primary', 'data-act': 'play', onclick: toggle, text: '▶ Play' });
  const prev = h('button', { class: 'btn', 'data-act': 'prev', onclick: () => { stop(); go(st.idx - 1); }, text: '◀ Back' });
  const next = h('button', { class: 'btn', 'data-act': 'next', onclick: () => { stop(); go(st.idx + 1); }, text: 'Next ▶' });
  const restart = h('button', { class: 'btn ghost', onclick: () => { stop(); go(-1); }, text: '↺ Restart' });
  const speed = h('select', { 'aria-label': 'Animation speed', onchange: (e) => { st.speed = Number(e.target.value); } },
    h('option', { value: '0.5', text: 'Slow' }), h('option', { value: '1', text: 'Normal', selected: true }), h('option', { value: '2', text: 'Fast' }));
  const el = h('div', { class: 'seqbox' }, h('div', { class: 'toolbar' }, prev, play, next, restart, h('span', { class: 'sp' }), h('label', { class: 'inl' }, t('Speed') + ' ', speed)), stage, caption);

  function draw() {
    const F = st.flow, n = F.actors.length;
    const W = Math.max(520, n * 190), colW = W / n, top = 60, rowH = 60;
    const Hh = top + F.steps.length * rowH + 16;
    const x = (i) => colW * i + colW / 2;
    const reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
    const root = svg('svg', { viewBox: `0 0 ${W} ${Hh}`, class: 'seq', role: 'img', 'aria-label': t('Message sequence diagram') });
    root.append(svg('defs', null, svg('marker', { id: 'ah2', viewBox: '0 0 10 10', refX: '9', refY: '5', markerWidth: '7', markerHeight: '7', orient: 'auto-start-reverse' }, svg('path', { d: 'M0 0L10 5L0 10z', class: 'arrowhead' }))));
    F.actors.map(actorLabel).forEach((a, i) => {
      root.append(svg('line', { x1: x(i), y1: 44, x2: x(i), y2: Hh - 6, class: 'life' }));
      const cut = a.length > 18 ? (a.lastIndexOf(' ', 18) > 0 ? a.lastIndexOf(' ', 18) : 18) : -1;
      const lines = cut > 0 ? [a.slice(0, cut), a.slice(cut).trim()] : [a];
      const t = svg('text', { x: x(i), y: 16, class: 'actor', 'text-anchor': 'middle' });
      lines.forEach((w, k) => t.append(svg('tspan', { x: x(i), dy: k ? 15 : 0 }, w)));
      root.append(t);
    });
    F.steps.forEach((s, k) => {
      if (k > st.idx) return;
      const y = top + k * rowH + 26, x1 = x(s.from), x2 = x(s.to), cur = k === st.idx;
      const g = svg('g', { class: 'msg' + (cur ? ' cur' : '') });
      if (s.from === s.to) {
        // the actor works on its own: a small loop beside its lifeline
        g.append(svg('path', { d: `M${x1} ${y - 8} h30 v16 h-26`, class: 'arrow', fill: 'none', 'marker-end': 'url(#ah2)' }));
        g.append(svg('text', { x: x1 + 38, y: y + 4, 'text-anchor': 'start', class: 'mlabel' }, s.label.length > 22 ? s.label.slice(0, 21) + '…' : s.label));
        root.append(g);
        return;
      }
      g.append(svg('line', { x1, y1: y, x2: x2 + (x2 > x1 ? -4 : 4), y2: y, class: 'arrow', 'marker-end': 'url(#ah2)' }));
      g.append(svg('text', { x: (x1 + x2) / 2, y: y - 8, 'text-anchor': 'middle', class: 'mlabel' }, s.label));
      if (cur && !reduce) g.append(svg('circle', { cx: x1, cy: y, r: 5, class: 'dot' }, svg('animate', { attributeName: 'cx', from: x1, to: x2, dur: `${Math.max(0.5, 1.1 / st.speed)}s`, fill: 'freeze' })));
      root.append(g);
    });
    stage.textContent = '';
    stage.append(root);
    caption.textContent = '';
    const cur = st.idx >= 0 ? F.steps[st.idx] : null;
    if (cur) caption.append(h('div', { class: 'cap-step', text: tf('Step {0} of {1}: {2}', st.idx + 1, F.steps.length, cur.label) }), h('p', { text: cur.text }));
    else caption.append(h('p', { class: 'fine', text: t('Press Play to watch the messages, or step through with Next.') }));
    prev.disabled = st.idx < 0;
    next.disabled = st.idx >= F.steps.length - 1;
    play.textContent = t(st.playing ? '⏸ Pause' : st.idx >= F.steps.length - 1 && st.idx >= 0 ? '↺ Replay' : '▶ Play');
    if (opts.onStep) opts.onStep(st.idx);
  }
  function go(i) { st.idx = Math.max(-1, Math.min(st.flow.steps.length - 1, i)); draw(); }
  function stop() { st.playing = false; clearTimeout(st.timer); }
  function schedule() {
    st.timer = setTimeout(() => {
      if (!st.playing) return;
      if (st.idx >= st.flow.steps.length - 1) { stop(); draw(); return; }
      go(st.idx + 1);
      if (st.idx >= st.flow.steps.length - 1) { stop(); draw(); return; }
      schedule();
    }, 2600 / st.speed);
  }
  function toggle() {
    if (st.playing) { stop(); draw(); return; }
    if (st.idx >= st.flow.steps.length - 1) st.idx = -1;
    st.playing = true;
    go(st.idx + 1);
    schedule();
  }
  function load(flow) {
    stop();
    st.flow = { actors: flow.actors, steps: flow.steps.map(([from, to, label, text]) => ({ from, to, label, text })) };
    st.idx = -1;
    draw();
  }
  return { el, load, stop };
}
