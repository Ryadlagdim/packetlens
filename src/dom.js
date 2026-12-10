import { t as tr } from './i18n.js';

export function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = tr(v);
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (k === 'value') el.value = v;
      else if (k === 'checked' || k === 'disabled' || k === 'selected') el[k] = !!v;
      else if (k === 'title' || k === 'aria-label' || k === 'placeholder' || k === 'alt') el.setAttribute(k, tr(String(v === true ? '' : v)));
      else el.setAttribute(k, v === true ? '' : v);
    }
  }
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) el.append(k.nodeType ? k : document.createTextNode(tr(String(k))));
  return el;
}
export const svg = (tag, attrs, ...kids) => {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  for (const k of kids.flat()) if (k) el.append(k.nodeType ? k : document.createTextNode(String(k)));
  return el;
};
export function modal(title, body, { wide = false } = {}) {
  const close = () => { back.remove(); document.removeEventListener('keydown', onKey); };
  const onKey = (e) => { if (e.key === 'Escape') close(); };
  const back = h('div', { class: 'modal-back', onclick: (e) => { if (e.target === back) close(); } },
    h('div', { class: 'modal' + (wide ? ' wide' : ''), role: 'dialog', 'aria-label': tr(title) },
      h('div', { class: 'modal-head' }, h('h2', { text: tr(title) }), h('button', { class: 'btn ghost', 'aria-label': 'Close', onclick: close, text: '✕' })),
      h('div', { class: 'modal-body' }, body)));
  document.addEventListener('keydown', onKey);
  document.body.append(back);
  return { close, el: back };
}
export function download(name, bytes, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([bytes], { type }));
  const a = h('a', { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
export function toast(msg, kind = '') {
  let t = document.getElementById('toast');
  if (!t) { t = h('div', { id: 'toast', role: 'status', 'aria-live': 'polite' }); document.body.append(t); }
  t.className = 'show ' + kind;
  t.textContent = tr(msg);
  clearTimeout(toast.t);
  toast.t = setTimeout(() => { t.className = ''; }, 4200);
}
// Scroll an element to just below the sticky header so its title is never hidden.
export function jumpTo(el) {
  if (!el) return;
  const top = document.querySelector('.top');
  const off = top ? top.getBoundingClientRect().height : 0;
  const y = el.getBoundingClientRect().top + window.pageYOffset - off - 8;
  window.scrollTo(0, Math.max(0, y));
}
