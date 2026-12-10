// Language layer. English is the source of truth: every UI string is written in
// English in the code and looked up here for French. A missing entry falls back
// to English, so the app never breaks because a translation is missing.
import { FR } from './lang/fr.js';

export const LANGS = [['fr', 'Français'], ['en', 'English']];
const DICTS = { fr: FR };
const KEY = 'pl_lang';

let current = 'en';

// Follow the browser language. French when the browser says nothing useful.
export function detect() {
  let saved = null;
  try { saved = localStorage.getItem(KEY); } catch (e) { /* private mode */ }
  if (saved === 'fr' || saved === 'en') return saved;
  let tags = [];
  try {
    if (navigator.languages && navigator.languages.length) tags = [...navigator.languages];
    else if (navigator.language) tags = [navigator.language];
  } catch (e) { /* ignore */ }
  for (const tag of tags) {
    const low = String(tag).toLowerCase();
    if (low.startsWith('fr')) return 'fr';
    if (low.startsWith('en')) return 'en';
  }
  return 'fr';
}

export function lang() { return current; }

// Translate one exact string. Unknown strings come back unchanged.
export function t(s) {
  if (current === 'en') return s;
  const d = DICTS[current];
  const hit = d && d[s];
  return hit === undefined ? s : hit;
}

// Translate a template and fill {0}, {1} ... placeholders.
export function tf(s, ...args) {
  const out = t(s);
  if (!args.length) return out;
  return out.replace(/\{(\d)\}/g, (m, i) => (args[Number(i)] === undefined ? m : String(args[Number(i)])));
}

// Count-aware text: English/French both use the singular for 0 and 1.
export function tn(n, one, many) { return tf(n === 1 ? one : many, n); }

const CHROME = {
  en: ['PacketLens: packet viewer and protocol learner', 'Open pcap files, see every protocol layer linked to its bytes, build packets, and learn TCP, DNS, TLS, ARP and more with animated lessons. Runs in your browser.'],
  fr: ['PacketLens : lecteur de paquets et apprentissage des protocoles', "Ouvrez des fichiers pcap, voyez chaque couche de protocole reliée à ses octets, fabriquez des paquets et apprenez TCP, DNS, TLS, ARP et bien d'autres avec des leçons animées. Tout se passe dans votre navigateur."],
};

export function applyChrome() {
  try {
    document.documentElement.lang = current;
    const [title, desc] = CHROME[current] || CHROME.en;
    document.title = title;
    const m = document.querySelector('meta[name="description"]');
    if (m) m.setAttribute('content', desc);
  } catch (e) { /* no document (tests) */ }
}

export function setLang(l) {
  if (l !== 'fr' && l !== 'en') return;
  current = l;
  try { localStorage.setItem(KEY, l); } catch (e) { /* private mode */ }
  applyChrome();
  // A reload is the simplest way to re-render every screen in the new language.
  // The hash keeps the current screen, so nothing is lost.
  try { location.reload(); } catch (e) { /* ignore */ }
}

export function init() {
  current = detect();
  applyChrome();
  return current;
}
