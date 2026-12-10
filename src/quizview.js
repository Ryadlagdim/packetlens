import { h } from './dom.js';
import { banner, trophy } from './art.js';
import { QUESTIONS, shuffle, packetQuestions } from './quiz.js';
import { getSamples } from './samples.js';
import { analyzeCapture } from './flows.js';
import { locQ } from './content.js';
import { tf } from './i18n.js';

const KEY = 'packetlens.quiz.best';
let sampleAnalyses = null;
function analysed() {
  if (!sampleAnalyses) {
    sampleAnalyses = [];
    for (const s of getSamples()) {
      const a = analyzeCapture({ packets: s.packets, linktype: 1 });
      a.packets.forEach((d) => { d.sampleId = s.id; d.sampleTitle = s.title; });
      sampleAnalyses.push(...a.packets);
    }
  }
  return sampleAnalyses;
}
export function buildQuiz(rng = Math.random, n = 10) {
  const fixed = shuffle(QUESTIONS, rng).slice(0, n - 3);
  const gen = packetQuestions(analysed(), rng, 3);
  const all = shuffle([...fixed, ...gen], rng).slice(0, n);
  // shuffle options of fixed questions too, tracking the right answer
  return all.map((q) => {
    if (q.ref) return q;
    const opts = q.opts.map((t, i) => ({ t, ok: i === q.a }));
    const s = shuffle(opts, rng);
    return { ...q, opts: s.map((x) => x.t), a: s.findIndex((x) => x.ok) };
  });
}

export function createQuiz(app) {
  const root = h('div', { class: 'quiz' });
  const el = h('section', { id: 'view-quiz', class: 'view', hidden: true }, root);
  let best = null;
  try { best = JSON.parse(localStorage.getItem(KEY)); } catch (e) { best = null; }
  function start() {
    const qs = buildQuiz();
    ask(qs, 0, 0);
  }
  function home() {
    root.textContent = '';
    root.append(banner('quiz', 'Test yourself', 'Ten quick questions. Every answer is explained.'),
      h('p', { class: 'lead', text: 'Ten questions: concepts from the lessons, plus a few about real packets from the built-in samples. Every answer comes with an explanation.' }),
      best ? h('p', { class: 'fine', text: tf('Best score on this device: {0}/{1}', best.score, best.total) }) : null,
      h('button', { class: 'btn primary', id: 'quiz-start', text: 'Start quiz', onclick: start }));
  }
  function ask(qs, i, score) {
    root.textContent = '';
    const q = locQ(qs[i]);
    const fb = h('div', { class: 'fb', 'aria-live': 'polite' });
    const next = h('button', { class: 'btn primary', id: 'quiz-next', hidden: true, text: i + 1 < qs.length ? 'Next question' : 'See result', onclick: () => (i + 1 < qs.length ? ask(qs, i + 1, score) : done(qs.length, score)) });
    let answered = false;
    const opts = h('div', { class: 'opts', role: 'group', 'aria-label': 'Answers' }, ...q.opts.map((t, k) => h('button', { class: 'opt', 'data-k': k, onclick: (e) => {
      if (answered) return;
      answered = true;
      const ok = k === q.a;
      if (ok) score++;
      e.currentTarget.classList.add(ok ? 'right' : 'wrong');
      opts.children[q.a].classList.add('right');
      fb.textContent = '';
      fb.append(h('strong', { text: ok ? 'Correct. ' : 'Not quite. ' }), q.why);
      if (q.ref) fb.append(' ', h('button', { class: 'btn small', text: 'Open this packet', onclick: () => app.openSample(q.ref.sample, q.ref.index) }));
      next.hidden = false;
      next.focus();
    } }, t)));
    root.append(h('div', { class: 'qhead' }, h('span', { class: 'qn', text: tf('Question {0} of {1}', i + 1, qs.length) }), h('span', { class: 'topic', text: q.topic })), h('h2', { class: 'q', text: q.q }), opts, fb, next);
  }
  function done(total, score) {
    if (!best || score > best.score) { best = { score, total }; try { localStorage.setItem(KEY, JSON.stringify(best)); } catch (e) { /* ignore */ } }
    root.textContent = '';
    root.append(trophy(), h('h2', { text: tf('You scored {0} out of {1}', score, total) }), h('p', { class: 'lead', text: score >= total * 0.8 ? 'Strong result. Try the Analyze tab with a capture of your own.' : 'Go back to the Learn tab and replay the lessons, then try again. The questions change each time.' }),
      h('button', { class: 'btn primary', id: 'quiz-again', text: 'Try again', onclick: start }), ' ', h('button', { class: 'btn', text: 'Back', onclick: home }));
  }
  home();
  return { el };
}
