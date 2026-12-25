// Looks across many calls for what the failed ones have in common and the good ones do not.

import { traits } from './compare.js';

// These describe how a call ended, so of course they differ between failed and good calls.
const OUTCOME = new Set(['Reason given', 'Software that gave the final reply', 'Time to the first reply', 'Time to the final reply', 'Connected for', 'Audio to the caller', 'Audio to the called side']);
const PORTS = new Set(['Audio port offered', 'Audio port in the answer']);
const MAX_CUTS = 200;

const logFactorials = [0];
function logFactorial(n) {
  for (let i = logFactorials.length; i <= n; i++) logFactorials.push(logFactorials[i - 1] + Math.log(i));
  return logFactorials[n];
}

/** Fisher's exact test, one-sided: the chance of at least `a` failures among the calls with a trait if it did not matter. */
export function chance(a, withIt, failed, total) {
  const choose = (n, k) => logFactorial(n) - logFactorial(k) - logFactorial(n - k);
  let p = 0;
  for (let k = a; k <= Math.min(withIt, failed); k++) {
    if (withIt - k <= total - failed) p += Math.exp(choose(failed, k) + choose(total - failed, withIt - k) - choose(total, withIt));
  }
  return Math.min(1, p);
}

const pad = (n) => String(n).padStart(2, '0');
function timeText(t, sameDay) {
  const d = new Date(t);
  const time = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return sameDay ? time : `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${time}`;
}

/** The ways calls can be grouped as "failed": every fault, each kind of failure, and calls the user marked. */
export function failureGroups(entries, marked = new Set()) {
  const kindOf = ({ verdict }) => /^\d{3}/.exec(verdict.headline)?.[0] ?? verdict.label;
  const groups = [];
  const add = (name, list) => { if (list.length) groups.push({ name, failed: new Set(list) }); };
  add('Calls I marked', entries.filter((e) => marked.has(e)));
  add('All faults', entries.filter((e) => e.verdict.status === 'bad'));
  const kinds = new Map();
  for (const e of entries) if (e.verdict.status !== 'good') kinds.set(kindOf(e), [...(kinds.get(kindOf(e)) ?? []), e]);
  for (const [name, list] of [...kinds].sort((a, b) => b[1].length - a[1].length)) add(name, list);
  return groups;
}

/**
 * Compares the failed calls with the good ones. Returns the counts and the patterns found, best first.
 * A pattern is `strong` only when it holds up after allowing for how many things were tried.
 */
export function findPatterns(entries, failed) {
  const seen = new Set();
  const unique = entries.filter((e) => !seen.has(e.call.id) && seen.add(e.call.id)); // one call from two files counts once
  const bad = unique.filter((e) => failed.has(e));
  const kinds = bad.map((e) => e.call.kind);
  const kind = [...kinds].sort((a, b) => kinds.filter((k) => k === b).length - kinds.filter((k) => k === a).length)[0];
  const isBad = (e) => failed.has(e);
  const used = unique.filter((e) => e.call.kind === kind && (isBad(e) || e.verdict.status === 'good'));
  const total = { failed: used.filter(isBad).length, good: used.filter((e) => !isBad(e)).length };
  const result = { ...total, left: entries.length - used.length, patterns: [] };
  if (!total.failed || !total.good) return result;

  const all = used.map((e) => ({ e, t: traits(e.call) }));
  const names = new Set(all.flatMap(({ t }) => [...t.keys()]));
  const found = [];
  let tried = 0;

  /** Tests one statement about the calls whose value is known. */
  const test = (known, has, name, value) => {
    const withIt = known.filter(has);
    if (withIt.length < 2 || withIt.length === known.length) return null;
    tried++;
    const f = known.filter(({ e }) => isBad(e)).length;
    const a = withIt.filter(({ e }) => isBad(e)).length;
    if (a < 2 || a / withIt.length <= (f - a) / (known.length - withIt.length)) return null;
    return { name, value, p: chance(a, withIt.length, f, known.length), with: { failed: a, total: withIt.length }, without: { failed: f - a, total: known.length - withIt.length }, known: known.length, calls: new Set(withIt.map(({ e }) => e)) };
  };
  const best = (list) => list.filter(Boolean).reduce((x, y) => (!x || y.p < x.p ? y : x), null);

  /** Finds the point above or below which calls fail, for ports and times. */
  const threshold = (name, read, text, words) => {
    const known = all.map((c) => ({ ...c, n: read(c) })).filter((c) => c.n !== null && !Number.isNaN(c.n));
    const values = [...new Set(known.map((c) => c.n))].sort((a, b) => a - b).slice(1);
    const step = Math.max(1, values.length / MAX_CUTS);
    const cuts = Array.from({ length: Math.min(values.length, MAX_CUTS) }, (_, i) => values[Math.floor(i * step)]);
    found.push(best(cuts.flatMap((cut) => [
      test(known, (c) => c.n >= cut, name, words[0].replace('#', text(cut))), test(known, (c) => c.n < cut, name, words[1].replace('#', text(cut)))])));
  };

  for (const name of names) {
    if (OUTCOME.has(name)) continue;
    if (PORTS.has(name)) {
      threshold(name, ({ t }) => (t.get(name)?.value ? Number(t.get(name).value) : null), String, ['# or higher', 'below #']);
      continue;
    }
    const isHeader = name.startsWith('Header ');
    const read = ({ e, t }) => t.get(name) ?? (isHeader && !e.call.listOnly ? { value: 'not sent', match: null } : { value: null });
    const known = all.map((c) => ({ ...c, v: read(c) })).filter((c) => c.v.value !== null);
    const values = new Map(known.map((c) => [c.v.match, c.v.value]));
    for (const [match, value] of values) found.push(test(known, (c) => c.v.match === match, name, value));
  }
  const starts = used.map((e) => e.call.start).filter((t) => t !== null);
  const sameDay = new Set(starts.map((t) => new Date(t).toDateString())).size < 2;
  threshold('Start time', ({ e }) => e.call.start, (t) => timeText(t, sameDay), ['# or later', 'before #']);

  const ranked = found.filter((r) => r && r.p < 0.05).sort((a, b) => a.p - b.p);
  for (const r of ranked) {
    r.strong = r.p * tried < 0.05; // Bonferroni: many things were tried, so one lucky match is expected
    r.also = [];
    const twin = result.patterns.find((q) => overlap(q.calls, r.calls) >= 0.9);
    if (twin) twin.also.push(r);
    else result.patterns.push(r);
  }
  return result;
}

function overlap(a, b) {
  const both = [...a].filter((x) => b.has(x)).length;
  return both / (a.size + b.size - both);
}

/** Finds the calls named in pasted text by Call-ID or by number. */
export function markCalls(entries, text) {
  const words = [...new Set(text.split(/[\s,;"']+/).filter(Boolean))];
  const found = new Set();
  const missing = [];
  for (const w of words) {
    const hits = entries.filter(({ call }) => call.id === w || call.from === w || call.to === w);
    if (hits.length) hits.forEach((e) => found.add(e));
    else missing.push(w);
  }
  return { found, missing };
}
