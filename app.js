/* Open Santa — UI + Web Crypto. All client-side; nothing is sent anywhere.
 * The share link carries everything in the URL fragment (#...), which is
 * never transmitted to a server. */
(function () {
  'use strict';

  const L = window.OpenSantaLogic;

  async function sha256Hex(str) {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
    return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }

  function base64UrlEncode(bytes) {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function base64UrlDecode(str) {
    const b64 = str.replace(/-/g, '+').replace(/_/g, '/');
    const bin = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  /* AES-GCM key derived from seed (+ optional passphrase shared out-of-band). */
  async function deriveKey(seedHex, passphrase) {
    const material = await sha256Hex(seedHex + '|open-santa-key|' + (passphrase || ''));
    return crypto.subtle.importKey('raw', hexToBytes(material), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  }

  function hexToBytes(hex) {
    const out = new Uint8Array(hex.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    return out;
  }

  /* Deterministic IV from the seed: same input -> identical link. */
  async function deriveIv(seedHex) {
    const h = await sha256Hex(seedHex + '|open-santa-iv');
    return hexToBytes(h).slice(0, 12);
  }

  async function encryptPayload(seedHex, passphrase, payload) {
    const key = await deriveKey(seedHex, passphrase);
    const iv = await deriveIv(seedHex);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(payload)));
    const packed = new Uint8Array(iv.length + ct.byteLength);
    packed.set(iv, 0);
    packed.set(new Uint8Array(ct), iv.length);
    return base64UrlEncode(packed);
  }

  async function decryptPayload(seedHex, passphrase, dataB64) {
    const packed = base64UrlDecode(dataB64);
    const iv = packed.slice(0, 12);
    const ct = packed.slice(12);
    const key = await deriveKey(seedHex, passphrase);
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    return JSON.parse(new TextDecoder().decode(plain));
  }

  /* ---------- DOM ---------- */

  const $ = (id) => document.getElementById(id);

  const state = {
    names: [],
    exclusions: [], // [{a, b}]
  };

  function renderNames() {
    const ul = $('name-list');
    ul.innerHTML = '';
    for (const name of state.names) {
      const li = document.createElement('li');
      li.textContent = name + ' ';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip-remove';
      btn.textContent = '×';
      btn.setAttribute('aria-label', 'Retirer ' + name);
      btn.addEventListener('click', () => {
        state.names = state.names.filter((n) => n !== name);
        state.exclusions = state.exclusions.filter((e) => e.a !== name && e.b !== name);
        renderAll();
      });
      li.appendChild(btn);
      ul.appendChild(li);
    }
    renderExclusionSelects();
    renderExclusionList();
  }

  function renderExclusionSelects() {
    for (const sel of [$('ex-a'), $('ex-b')]) {
      const prev = sel.value;
      sel.innerHTML = '<option value="">— choisir —</option>';
      for (const n of state.names) {
        const opt = document.createElement('option');
        opt.value = n;
        opt.textContent = n;
        sel.appendChild(opt);
      }
      if (state.names.includes(prev)) sel.value = prev;
    }
  }

  function renderExclusionList() {
    const ul = $('exclusion-list');
    ul.innerHTML = '';
    for (const ex of state.exclusions) {
      const li = document.createElement('li');
      li.textContent = ex.a + ' ⛔ ' + ex.b + ' ';
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'chip-remove';
      btn.textContent = '×';
      btn.addEventListener('click', () => {
        state.exclusions = state.exclusions.filter((e) => !(e.a === ex.a && e.b === ex.b));
        renderExclusionList();
      });
      li.appendChild(btn);
      ul.appendChild(li);
    }
  }

  function renderAll() {
    renderNames();
  }

  function show(el, on) {
    el.classList.toggle('hidden', !on);
  }

  async function generateLink() {
    const names = state.names;
    if (names.length < 2) {
      $('setup-error').textContent = 'Ajoutez au moins 2 personnes.';
      return;
    }
    $('setup-error').textContent = '';
    const passphrase = $('passphrase').value.trim();
    const seed = await deriveSeedAsync(names, state.exclusions);
    const result = L.draw(names, state.exclusions, seed, sha256HexSync);
    if (!result.ok) {
      $('setup-error').textContent = result.reason;
      return;
    }
    const payload = { v: 1, names: result.names, map: result.map, hasPass: !!passphrase };
    const d = await encryptPayload(seed, passphrase, payload);
    const base = location.origin + location.pathname;
    const link = base + '#s=' + seed + '&d=' + d + (passphrase ? '' : '');
    $('link-output').value = link;
    show($('result'), true);
    $('seed-output').textContent = seed;
  }

  // sha256Hex is async; logic.js expects a sync fn. Wrap via precomputed cache:
  // simplest is a tiny sync SHA-256 fallback — instead, precompute hashes lazily.
  // We use a sync wrapper around a pure-JS SHA-256 (below) for the PRNG path,
  // and Web Crypto only for AES. Both are deterministic and identical.
  function sha256HexSync(str) {
    return sha256Sync(str);
  }

  async function deriveSeedAsync(names, exclusions) {
    return sha256Hex(canonicalOf(names, exclusions));
  }

  function canonicalOf(names, exclusions) {
    return L.canonicalInput(names, exclusions);
  }

  /* ---------- Reveal mode ---------- */

  async function tryReveal(nameInput, passphrase) {
    const params = new URLSearchParams(location.hash.slice(1));
    const seed = params.get('s');
    const d = params.get('d');
    if (!seed || !d) return null;
    try {
      const payload = await decryptPayload(seed, passphrase, d);
      const norm = L.normalizeName(nameInput);
      if (!payload.map || !(norm in payload.map)) return { notFound: true, names: payload.names };
      return { found: true, giver: nameInput.trim(), recipient: payload.map[norm] };
    } catch (e) {
      return { wrongPass: true };
    }
  }

  function init() {
    const params = new URLSearchParams(location.hash.slice(1));
    const hasLink = params.get('s') && params.get('d');
    show($('setup'), !hasLink);
    show($('reveal'), hasLink);

    if (!hasLink) {
      $('add-name').addEventListener('click', () => {
        const input = $('name-input');
        const v = input.value.trim();
        if (!v) return;
        if (state.names.some((n) => L.normalizeName(n) === L.normalizeName(v))) {
          $('setup-error').textContent = '« ' + v + ' » est déjà dans la liste.';
          return;
        }
        $('setup-error').textContent = '';
        state.names.push(v);
        input.value = '';
        input.focus();
        renderAll();
      });
      $('name-input').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          $('add-name').click();
        }
      });
      $('add-exclusion').addEventListener('click', () => {
        const a = $('ex-a').value;
        const b = $('ex-b').value;
        if (!a || !b || a === b) {
          $('setup-error').textContent = 'Choisissez deux personnes différentes.';
          return;
        }
        $('setup-error').textContent = '';
        const key = (x, y) => [L.normalizeName(x), L.normalizeName(y)].sort().join('');
        if (state.exclusions.some((e) => key(e.a, e.b) === key(a, b))) return;
        state.exclusions.push({ a, b });
        renderExclusionList();
      });
      $('generate').addEventListener('click', generateLink);
      $('copy-link').addEventListener('click', async () => {
        const out = $('link-output');
        out.select();
        try {
          await navigator.clipboard.writeText(out.value);
          $('copy-link').textContent = 'Copié !';
        } catch (e) {
          document.execCommand('copy');
          $('copy-link').textContent = 'Copié !';
        }
        setTimeout(() => ($('copy-link').textContent = 'Copier le lien'), 2000);
      });
    } else {
      const form = $('reveal-form');
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const name = $('reveal-name').value;
        const pass = $('reveal-pass').value;
        $('reveal-error').textContent = '';
        show($('reveal-result'), false);
        const res = await tryReveal(name, pass);
        if (!res) return;
        if (res.notFound) {
          $('reveal-error').textContent =
            'Prénom introuvable. Participants : ' + (res.names || []).join(', ') + '.';
        } else if (res.wrongPass) {
          $('reveal-error').textContent = 'Mot de passe incorrect (ou lien invalide).';
        } else {
          $('reveal-giver').textContent = res.giver;
          $('reveal-recipient').textContent = res.recipient;
          show($('reveal-result'), true);
        }
      });
    }
  }

  document.addEventListener('DOMContentLoaded', init);

  /* Minimal pure-JS SHA-256 (sync) so logic.js PRNG works identically in
   * browser and Node without async plumbing. Public-domain style impl. */
  function sha256Sync(str) {
    // Encode as UTF-8 bytes (as a binary string) so accented names hash like Web Crypto.
    let ascii = unescape(encodeURIComponent(str));
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    let maxWord = Math.pow(2, 32);
    let result = '';
    const words = [];
    const asciiBitLength = ascii.length * 8;
    let hash = (sha256Sync.h = sha256Sync.h || []);
    const k = (sha256Sync.k = sha256Sync.k || []);
    let primeCounter = k.length;
    const isComposite = {};
    for (let candidate = 2; primeCounter < 64; candidate++) {
      if (!isComposite[candidate]) {
        for (let i = 0; i < 313; i += candidate) isComposite[i] = candidate;
        hash[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
        k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
      }
    }
    ascii += '\x80';
    while ((ascii.length % 64) - 56) ascii += '\x00';
    for (let i = 0; i < ascii.length; i++) {
      words[i >> 2] |= ascii.charCodeAt(i) << (((3 - (i & 3)) % 4) * 8);
    }
    words[words.length] = (asciiBitLength / maxWord) | 0;
    words[words.length] = asciiBitLength;
    for (let j = 0; j < words.length; ) {
      const w = words.slice(j, (j += 16));
      const oldHash = hash;
      hash = hash.slice(0, 8);
      for (let i = 0; i < 64; i++) {
        const w15 = w[i - 15], w2 = w[i - 2];
        const a = hash[0], e = hash[4];
        const temp1 =
          hash[7] +
          (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) +
          ((e & hash[5]) ^ (~e & hash[6])) +
          k[i] +
          (w[i] = i < 16 ? w[i] : (w[i - 16] + (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10))) | 0);
        const temp2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(temp1 + temp2) | 0].concat(hash);
        hash[4] = (hash[4] + temp1) | 0;
      }
      for (let i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
    }
    for (let i = 0; i < 8; i++) {
      for (let j = 3; j + 1; j--) {
        const b = (hash[i] >> (j * 8)) & 255;
        result += ((b < 16 ? '0' : '') + b.toString(16));
      }
    }
    return result;
  }
})();
