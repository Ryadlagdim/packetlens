import { jumpTo } from './dom.js';
import { h } from './dom.js';
import { mini } from './art.js';
import { createLearn } from './learn.js';
import { createLibrary } from './library.js';
import { createCharts } from './charts.js';

export function createLearnHub(app) {
  const lessons = createLearn(app);
  const library = createLibrary(app);
  const charts = createCharts(app);
  const subs = { library: library.el, charts: charts.el, lessons: lessons.el };
  const labels = { library: ['Protocol library', 'Browse and read about each protocol'], charts: ['Charts', 'Pictures that compare and connect protocols'], lessons: ['Step-by-step lessons', 'Animated walk-throughs with real packets'] };
  const btns = {};
  const bar = h('div', { class: 'subtabs', role: 'tablist', 'aria-label': 'Learn sections' }, ...Object.keys(labels).map((k) => (btns[k] = h('button', { class: 'subtab', role: 'tab', id: 'sub-' + k, title: labels[k][1], onclick: () => show(k) }, mini({ library: 'book', charts: 'chart', lessons: 'play' }[k], { library: '#34d399', charts: '#fbbf24', lessons: '#f472b6' }[k], 16), h('span', { text: labels[k][0] })))));
  const el = h('section', { id: 'view-learn', class: 'view', hidden: true }, bar, library.el, charts.el, lessons.el);
  function show(k) {
    for (const [n, v] of Object.entries(subs)) { v.hidden = n !== k; btns[n].classList.toggle('on', n === k); btns[n].setAttribute('aria-selected', String(n === k)); }
    if (k !== 'lessons') lessons.stop();
    if (k !== 'library') library.stop();
    if (k !== 'library' && location.hash.startsWith('#learn/')) history.replaceState(null, '', '#learn');
  }
  show('library');
  return {
    el, show, stop: () => { lessons.stop(); library.stop(); },
    openProtocol: (id) => { show('library'); library.open(id); },
    openLibrary: (cat, q) => { show('library'); library.apply(cat, q); },
    openChart: (title) => { show('charts'); const t = title.toLowerCase().slice(0, 12); const s = [...charts.el.querySelectorAll('.chart h3')].find((x) => x.textContent.toLowerCase().startsWith(t)); if (s) jumpTo(s); },
    openLesson: (id) => { show('lessons'); lessons.pick(id); },
  };
}
