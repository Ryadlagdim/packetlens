import { h, svg } from './dom.js';
import { LESSONS } from './lessons.js';
import { tf, t } from './i18n.js';
import { locLesson } from './content.js';
import { mini } from './art.js';

export function createLearn(app) {
  const st = { lesson: LESSONS[0], idx: -1, playing: false, speed: 1, timer: null };
  const list = h('div', { class: 'lesson-list', role: 'tablist', 'aria-label': 'Lessons' });
  const stage = h('div', { class: 'stage' });
  const caption = h('div', { class: 'caption', 'aria-live': 'polite' });
  const stateRow = h('div', { class: 'states' });
  const playBtn = h('button', { class: 'btn primary', id: 'play', onclick: toggle, text: '▶ Play' });
  const prev = h('button', { class: 'btn', id: 'prev', text: '◀ Back', onclick: () => go(st.idx - 1) });
  const next = h('button', { class: 'btn', id: 'next', text: 'Next ▶', onclick: () => { stop(); go(st.idx + 1); } });
  const restart = h('button', { class: 'btn ghost', text: '↺ Restart', onclick: () => { stop(); go(-1); } });
  const speed = h('select', { 'aria-label': 'Speed', onchange: (e) => { st.speed = Number(e.target.value); if (st.playing) { clearTimeout(st.timer); schedule(); } } },
    h('option', { value: '0.5', text: '0.5x' }), h('option', { value: '1', text: '1x', selected: true }), h('option', { value: '2', text: '2x' }));
  prev.addEventListener('click', stop);
  const intro = h('div', { class: 'intro' });
  const take = h('div', { class: 'take', hidden: true });
  const el = h('section', { id: 'view-lessons', class: 'sub', hidden: true },
    h('div', { class: 'learn-grid' }, list, h('div', { class: 'lesson' }, intro, h('div', { class: 'toolbar' }, prev, playBtn, next, restart, h('span', { class: 'sp' }), h('label', { class: 'inl' }, t('Speed') + ' ', speed)), stateRow, stage, caption, take)));

  function stateAt(i) {
    const s = { ...(st.lesson.states || {}) };
    for (let k = 0; k <= i; k++) Object.assign(s, st.lesson.steps[k].state || {});
    return s;
  }
  function draw() {
    const L = locLesson(st.lesson), n = L.actors.length;
    const W = 720, colW = W / n, top = 56, rowH = 58;
    const Hh = top + L.steps.length * rowH + 20;
    const x = (i) => colW * i + colW / 2;
    const reduce = window.matchMedia && matchMedia('(prefers-reduced-motion: reduce)').matches;
    const root = svg('svg', { viewBox: `0 0 ${W} ${Hh}`, class: 'seq', role: 'img', 'aria-label': tf('Sequence diagram: {0}', L.title) });
    root.append(svg('defs', null, svg('marker', { id: 'ah', viewBox: '0 0 10 10', refX: '9', refY: '5', markerWidth: '7', markerHeight: '7', orient: 'auto-start-reverse' }, svg('path', { d: 'M0 0L10 5L0 10z', class: 'arrowhead' }))));
    L.actors.forEach((a, i) => {
      root.append(svg('line', { x1: x(i), y1: 40, x2: x(i), y2: Hh - 8, class: 'life' }));
      const words = a.length > 16 ? [a.slice(0, a.lastIndexOf(' ', 16) > 0 ? a.lastIndexOf(' ', 16) : 16), a.slice(a.lastIndexOf(' ', 16) > 0 ? a.lastIndexOf(' ', 16) + 1 : 16)] : [a];
      const t = svg('text', { x: x(i), y: 16, class: 'actor', 'text-anchor': 'middle' });
      words.forEach((w, k) => t.append(svg('tspan', { x: x(i), dy: k ? 14 : 0 }, w)));
      root.append(t);
    });
    L.steps.forEach((s, k) => {
      if (k > st.idx) return;
      const y = top + k * rowH + 24;
      const x1 = x(s.from), x2 = x(s.to);
      const cur = k === st.idx;
      const g = svg('g', { class: 'msg' + (cur ? ' cur' : ''), 'data-step': k });
      g.append(svg('line', { x1, y1: y, x2: x2 + (x2 > x1 ? -4 : 4), y2: y, class: 'arrow', 'marker-end': 'url(#ah)' }));
      g.append(svg('text', { x: (x1 + x2) / 2, y: y - 7, 'text-anchor': 'middle', class: 'mlabel' }, s.label));
      g.append(svg('circle', { cx: x1, cy: y, r: 5, class: 'dot', ...(cur && !reduce ? {} : { display: 'none' }) }, cur && !reduce ? svg('animate', { attributeName: 'cx', from: x1, to: x2, dur: `${Math.max(0.6, 1.2 / st.speed)}s`, fill: 'freeze' }) : null));
      root.append(g);
    });
    stage.textContent = '';
    stage.append(root);
    const cur = st.idx >= 0 ? L.steps[st.idx] : null;
    caption.textContent = '';
    if (cur) {
      caption.append(h('div', { class: 'cap-step', text: tf('Step {0} of {1}: {2}', st.idx + 1, L.steps.length, cur.label) }), h('p', { text: cur.text }));
      if (cur.sample) caption.append(h('button', { class: 'btn small', 'data-open-packet': '1', text: 'Open the real packet', onclick: () => app.openSample(cur.sample[0], cur.sample[1]) }));
    } else caption.append(h('p', { class: 'fine', text: t('Press Play, or step through with Next.') }));
    stateRow.textContent = '';
    if (L.states) {
      const s = stateAt(st.idx);
      for (const a of L.actors) if (s[a]) stateRow.append(h('span', { class: 'chip' }, h('b', { text: a + ': ' }), s[a]));
    }
    take.hidden = st.idx < L.steps.length - 1;
    take.textContent = L.takeaway ? tf('Takeaway: {0}', L.takeaway) : '';
    prev.disabled = st.idx < 0;
    next.disabled = st.idx >= L.steps.length - 1;
    playBtn.textContent = st.playing ? t('⏸ Pause') : st.idx >= L.steps.length - 1 ? t('↺ Replay') : t('▶ Play');
  }
  function go(i) { st.idx = Math.max(-1, Math.min(st.lesson.steps.length - 1, i)); draw(); }
  function stop() { st.playing = false; clearTimeout(st.timer); playBtn.textContent = t('▶ Play'); }
  function schedule() {
    st.timer = setTimeout(() => {
      if (!st.playing) return;
      if (st.idx >= st.lesson.steps.length - 1) { stop(); draw(); return; }
      go(st.idx + 1);
      schedule();
    }, 2800 / st.speed);
  }
  function toggle() {
    if (st.playing) { stop(); draw(); return; }
    if (st.idx >= st.lesson.steps.length - 1) go(-1);
    st.playing = true;
    go(st.idx + 1);
    schedule();
    draw();
  }
  function pick(id) {
    stop();
    st.lesson = LESSONS.find((l) => l.id === id);
    st.idx = -1;
    intro.textContent = locLesson(st.lesson).intro;
    [...list.children].forEach((b) => { b.classList.toggle('on', b.dataset.id === id); b.setAttribute('aria-selected', String(b.dataset.id === id)); });
    draw();
  }
  LESSONS.forEach((l) => list.append(h('button', { class: 'lesson-btn', role: 'tab', 'data-id': l.id, onclick: () => pick(l.id) }, h('span', { class: 'ic' }, mini(l.icon, '#34d399', 18)), locLesson(l).title)));
  pick(LESSONS[0].id);
  return { el, pick, stop };
}
