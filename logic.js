/* Pure logic for Open Santa: seed derivation, seeded PRNG, deterministic
 * derangement with exclusions. No DOM, no crypto.subtle — works in browser
 * and Node (for tests). */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.OpenSantaLogic = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  function normalizeName(name) {
    return String(name == null ? '' : name).trim().replace(/\s+/g, ' ').toLowerCase();
  }

  function uniqueSortedNames(names) {
    const seen = new Map();
    for (const n of names) {
      const norm = normalizeName(n);
      if (!norm) continue;
      if (!seen.has(norm)) seen.set(norm, String(n).trim().replace(/\s+/g, ' '));
    }
    return Array.from(seen.entries())
      .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0))
      .map((e) => e[1]);
  }

  /* Accepts both [a, b] arrays and {a, b} objects. */
  function pairAB(pair) {
    if (!pair) return null;
    if (Array.isArray(pair)) return pair.length >= 2 ? [pair[0], pair[1]] : null;
    if (pair.a !== undefined && pair.b !== undefined) return [pair.a, pair.b];
    return null;
  }

  /* Canonical exclusion pair: alphabetical by normalized name. */
  function canonicalPair(a, b) {
    const na = normalizeName(a);
    const nb = normalizeName(b);
    return na < nb ? [na, nb] : [nb, na];
  }

  function canonicalExclusions(exclusions) {
    const set = new Set();
    for (const raw of exclusions || []) {
      const pair = pairAB(raw);
      if (!pair) continue;
      const na = normalizeName(pair[0]);
      const nb = normalizeName(pair[1]);
      if (!na || !nb || na === nb) continue;
      const [x, y] = canonicalPair(pair[0], pair[1]);
      set.add(x + '' + y);
    }
    return Array.from(set).sort().map((s) => s.split(''));
  }

  function canonicalInput(names, exclusions) {
    return JSON.stringify({
      v: 1,
      names: uniqueSortedNames(names).map(normalizeName),
      exclusions: canonicalExclusions(exclusions),
    });
  }

  /* Deterministic seed: same input -> same seed, regardless of platform.
   * sha256Hex is injected (Web Crypto in browser, node:crypto in tests). */
  function deriveSeed(names, exclusions, sha256Hex) {
    return sha256Hex(canonicalInput(names, exclusions));
  }

  /* Hash-based deterministic RNG: rand() in [0,1) from seed + counter.
   * Pure string hashing keeps it identical across JS engines. */
  function makeRng(seedHex, sha256Hex) {
    let counter = 0;
    return function rand() {
      const h = sha256Hex(seedHex + '|' + counter++);
      // take first 8 hex chars -> 32-bit int
      const n = parseInt(h.slice(0, 8), 16);
      return n / 0x100000000;
    };
  }

  function shuffled(arr, rand) {
    const a = arr.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = Math.floor(rand() * (i + 1));
      const t = a[i];
      a[i] = a[j];
      a[j] = t;
    }
    return a;
  }

  /* Deterministic derangement respecting exclusions.
   * Backtracking over a seeded shuffle — finds a solution iff one exists,
   * and the same seed always yields the same assignment.
   * Returns { ok: true, map } where map[normalizedGiver] = displayRecipient,
   * or { ok: false, reason } when impossible. */
  function draw(names, exclusions, seedHex, sha256Hex) {
    const display = uniqueSortedNames(names);
    if (display.length < 2) {
      return { ok: false, reason: 'Il faut au moins 2 personnes.' };
    }
    const normOf = new Map();
    for (const d of display) normOf.set(normalizeName(d), d);
    const normNames = display.map(normalizeName);

    const banned = new Set();
    for (const raw of exclusions || []) {
      const pair = pairAB(raw);
      if (!pair) continue;
      const na = normalizeName(pair[0]);
      const nb = normalizeName(pair[1]);
      if (!na || !nb || na === nb) continue;
      if (!normOf.has(na) || !normOf.has(nb)) continue;
      banned.add(na + '' + nb);
      banned.add(nb + '' + na);
    }

    const rand = makeRng(seedHex, sha256Hex);
    const givers = shuffled(normNames, rand);

    const assignment = new Map(); // normalized giver -> normalized recipient
    const used = new Set();

    function candidatesFor(giver) {
      return shuffled(
        normNames.filter((r) => r !== giver && !banned.has(giver + '' + r) && !used.has(r)),
        rand
      );
    }

    function backtrack(i) {
      if (i === givers.length) return true;
      const giver = givers[i];
      // Last giver: only one recipient may remain; check feasibility inline.
      for (const r of candidatesFor(giver)) {
        assignment.set(giver, r);
        used.add(r);
        if (backtrack(i + 1)) return true;
        used.delete(r);
        assignment.delete(giver);
      }
      return false;
    }

    if (!backtrack(0)) {
      return {
        ok: false,
        reason:
          'Aucun tirage possible avec ces exclusions (ex. : 2 personnes qui se bloquent mutuellement). Retirez des exclusions.',
      };
    }

    const map = {};
    for (const [g, r] of assignment) map[g] = normOf.get(r);
    return { ok: true, map, names: display };
  }

  return {
    normalizeName,
    uniqueSortedNames,
    canonicalInput,
    deriveSeed,
    makeRng,
    draw,
  };
});
