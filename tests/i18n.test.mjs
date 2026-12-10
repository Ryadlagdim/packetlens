// Language layer: detection rules, placeholder filling, and dictionary sanity.
import test from 'node:test';
import assert from 'node:assert/strict';

const NAMES = ['navigator', 'localStorage', 'location', 'document'];
function setGlobal(name, value) {
  Object.defineProperty(globalThis, name, { value, configurable: true, writable: true });
}
function withGlobals(env, fn) {
  const saved = {};
  for (const n of NAMES) saved[n] = Object.getOwnPropertyDescriptor(globalThis, n);
  setGlobal('navigator', env.navigator);
  setGlobal('localStorage', env.localStorage || { getItem: () => null, setItem: () => {} });
  setGlobal('location', env.location || { reload() {} });
  setGlobal('document', env.document || undefined);
  const restore = () => {
    for (const n of NAMES) {
      if (saved[n]) Object.defineProperty(globalThis, n, saved[n]);
      else delete globalThis[n];
    }
  };
  let out;
  try { out = fn(); } catch (e) { restore(); throw e; }
  return Promise.resolve(out).finally(restore);
}

test('browser language picks French, English, or French when unsure', async () => {
  const { detect } = await import('../src/i18n.js');
  const cases = [
    [['fr-FR', 'fr'], 'fr'],
    [['fr'], 'fr'],
    [['en-GB', 'en'], 'en'],
    [['es-ES', 'es'], 'fr'],
    [['de', 'fr-FR'], 'fr'],
    [[], 'fr'],
  ];
  for (const [languages, want] of cases) {
    await withGlobals({ navigator: { languages, language: languages[0] || '' } }, async () => {
      assert.equal(detect(), want, 'languages ' + JSON.stringify(languages));
    });
  }
});

test('a saved choice wins over the browser language', async () => {
  const { detect } = await import('../src/i18n.js');
  await withGlobals({
    navigator: { languages: ['fr-FR'], language: 'fr-FR' },
    localStorage: { getItem: (k) => (k === 'pl_lang' ? 'en' : null), setItem: () => {} },
  }, async () => {
    assert.equal(detect(), 'en');
  });
});

test('translations fill placeholders and fall back to English', async () => {
  const mod = await import('../src/i18n.js');
  await withGlobals({ navigator: { languages: ['fr-FR'], language: 'fr-FR' } }, async () => {
    mod.init();
    assert.equal(mod.lang(), 'fr');
    assert.equal(mod.t('Analyze'), 'Analyser');
    assert.equal(mod.t('a string nobody translated'), 'a string nobody translated');
    assert.equal(mod.tf('{0} of {1} protocols', 351, 351), '351 protocoles sur 351');
    assert.equal(mod.tf('Step {0} of {1}: {2}', 2, 5, 'DNS'), 'Étape 2 sur 5 : DNS');
    assert.equal(mod.tn(1, '{0} packet', '{0} packets'), '1 paquet');
    assert.equal(mod.tn(3, '{0} packet', '{0} packets'), '3 paquets');
  });
});

test('the French dictionary is clean', async () => {
  const { FR } = await import('../src/lang/fr.js');
  const keys = Object.keys(FR);
  assert.ok(keys.length > 500, 'expected a full dictionary, got ' + keys.length);
  for (const [k, v] of Object.entries(FR)) {
    assert.equal(typeof v, 'string', 'value for ' + k);
    assert.ok(v.trim().length, 'empty translation for ' + k);
    assert.ok(!/[\u2014]/.test(v), 'em dash in translation of ' + k);
    assert.ok(!/[\u2014]/.test(k), 'em dash in key ' + k);
    // every placeholder in the key must survive in the value
    const inKey = (k.match(/\{\d\}/g) || []).sort();
    const inVal = (v.match(/\{\d\}/g) || []).sort();
    assert.deepEqual(inVal, inKey, 'placeholder mismatch for ' + k);
  }
});

test('core screens have a French label', async () => {
  const { FR } = await import('../src/lang/fr.js');
  const must = ['Analyze', 'Simulator', 'Build', 'Learn', 'Quiz', 'Help & limits', 'Protocol library',
    'Display filter', 'Open capture', 'Start quiz', 'New to networking? Start here', 'What is it?',
    'Why does it exist?', 'A picture from real life', 'Words you will see', 'How it works', 'In one picture',
    'Security notes', 'Quick facts', 'Language', 'Close', 'Search protocols', 'All', 'Everything'];
  for (const s of must) assert.ok(FR[s], 'missing French for: ' + s);
});

test('decoder labels translate the name and keep the value', async () => {
  const { locLabel } = await import('../src/lang/fr-fields.js');
  assert.equal(locLabel('Source Port: 443 (https)'), 'Port source: 443 (https)');
  assert.equal(locLabel('Time to Live: 64'), 'Durée de vie: 64');
  assert.equal(locLabel('0100 .... = Version: 4'), '0100 .... = Version: 4');
  assert.equal(locLabel('.... 0101 = Header Length: 20 bytes (5)'), '.... 0101 = Longueur de l\'en-tête: 20 bytes (5)');
  assert.equal(locLabel('Ethernet II, Src: 08:00:27:a1:b2:c3, Dst: 52:54:00:12:35:02'), 'Ethernet II, Src: 08:00:27:a1:b2:c3, Dst: 52:54:00:12:35:02');
  assert.equal(locLabel('Something new: 12'), 'Something new: 12');
});
