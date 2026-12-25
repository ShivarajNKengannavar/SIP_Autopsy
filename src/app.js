import { readInput, buildCalls } from './calls.js';
import { diagnose, statedReasons, seconds } from './diagnose.js';
import { explainStatus } from './codes.js';
import { compare, bestMatch } from './compare.js';
import { findPatterns, failureGroups, markCalls } from './patterns.js';
import { phases } from './phases.js';
import { summarise } from './summary.js';
import { renderLadder, exportSvg, svg, clock, tone, inkOn, drawWires } from './ladder.js';

const $ = (id) => document.getElementById(id);
/** Builds elements with textContent only: trace contents are untrusted and never become HTML. */
const h = (tag, props = {}, ...kids) => {
  const el = Object.assign(document.createElement(tag), props);
  el.append(...kids.filter((k) => k !== null && k !== undefined));
  return el;
};

const SAMPLES = [
  ['488-codec-mismatch.log', 'Codecs do not match', '488'], ['missing-ack-32s-drop.log', 'Drops after 32 seconds', 'no ACK'],
  ['one-way-audio.pcap', 'Only one side can hear', 'RTP'], ['407-wrong-password.log', 'Wrong password', '407'],
  ['no-response.log', 'Nobody replies', 'timeout'], ['three-calls.log', 'Three calls in one log', '200, 487, 503'],
  ['homer-silent-carrier.json', 'Homer: the carrier goes quiet', '408'], ['homer-cps-limit.json', 'Homer: refused by the carrier', '406'],
  ['one-works-one-fails.log', 'One call works, one fails', 'compare'], ['thirty-calls.log', 'Some of 30 calls fail', 'pattern'],
];
const state = { calls: [], warnings: [], call: null, message: null, lit: [], only: 'all', other: null, view: 'call', subset: null, marked: new Set(), group: '' };
const KINDS = [['all', 'All', () => true], ['bad', 'Faults', (v) => v.status === 'bad'], ['warn', 'No answer', (v) => v.status === 'warn'], ['good', 'Good', (v) => v.status === 'good']];

async function read(sources, name) {
  const parts = await Promise.all(sources.map(async (s) => readInput(await s.arrayBuffer())));
  const messages = parts.flatMap((p) => p.messages);
  if (parts.length > 1 && messages.every((m) => m.t !== null)) messages.sort((a, b) => a.t - b.t);
  const warnings = [...new Set(parts.flatMap((p) => p.warnings))];
  const calls = buildCalls({ messages, rtp: parts.flatMap((p) => p.rtp) });
  if (!calls.length) {
    throw new Error(`No SIP messages found in ${name}. ${warnings.join(' ') || 'Check that it contains whole SIP messages with headers, not just a summary line per message.'}`);
  }
  return { warnings, calls: calls.map((call) => ({ call, verdict: diagnose(call) })) };
}

async function open(sources, name) {
  $('error').textContent = '';
  $('source').textContent = `Reading ${name}…`;
  await new Promise((done) => { setTimeout(done); }); // let the message paint before a large file blocks the page
  try {
    Object.assign(state, await read(sources, name));
    Object.assign(state, { subset: null, marked: new Set(), group: '' });
    $('marks').value = $('marked').textContent = '';
    setView('call');
    $('source').textContent = name;
    $('filter').value = '';
    state.only = 'all';
    show(true);
    drawCalls();
    pick(state.calls.find((c) => c.verdict.status === 'bad') ?? state.calls[0]);
  } catch (e) {
    show(false);
    $('error').textContent = e.message;
  }
}

/** Adds calls next to the ones already open, so a good call can come from another file. */
async function addCalls(files) {
  const problem = $(state.view === 'patterns' ? 'patternerror' : 'adderror');
  problem.textContent = '';
  const name = files.map((f) => f.name).join(', ');
  try {
    const more = await read(files, name);
    state.calls.push(...more.calls);
    state.warnings = [...new Set([...state.warnings, ...more.warnings])];
    state.other = bestMatch(state.call, more.calls);
    state.subset = null;
    $('source').textContent += `, ${name}`;
    drawCalls();
    drawVerdict();
    redraw();
  } catch (e) {
    problem.textContent = e.message;
  }
}

/** Shows one call, two calls compared, or the patterns across all of them. */
function setView(view) {
  state.view = view;
  $('split').hidden = view !== 'call';
  $('compare').hidden = view !== 'compare';
  $('patterns').hidden = view !== 'patterns';
  $('verdict').hidden = view === 'patterns';
  $('find').setAttribute('aria-pressed', view === 'patterns');
  $('adderror').textContent = $('patternerror').textContent = '';
  document.body.dataset.drop = { call: 'Drop to open this trace', compare: 'Drop to add this call to the comparison', patterns: 'Drop to add these calls' }[view];
  redraw();
}

function redraw() {
  if (state.view === 'compare') drawCompare();
  if (state.view === 'patterns') drawPatterns();
}

const percent = ({ failed, total }) => `${failed} of ${total} failed (${Math.round((failed / total) * 100)}%)`;
const verdictOn = (r) => (r.strong ? 'Unlikely to be chance' : 'Could be chance');

function currentPatterns() {
  const groups = failureGroups(state.calls, state.marked);
  const group = groups.find((g) => g.name === state.group) ?? groups[0];
  return { groups, group, result: group && findPatterns(state.calls, group.failed) };
}

function patternHeadline({ failed, good, patterns }) {
  const strong = patterns.filter((r) => r.strong).length;
  if (!good) return 'Add some good calls';
  if (strong) return strong === 1 ? 'One pattern stands out' : `${strong} patterns stand out`;
  return failed < 4 || good < 4 ? 'Too few calls to be sure' : 'No clear pattern';
}

const patternScope = (r) => `${r.failed} failed and ${r.good} good ${r.failed + r.good === 1 ? 'call' : 'calls'} compared.${r.left ? ` ${r.left} left out: unanswered, another kind of failure, a different kind of request or a duplicate.` : ''}`;

function drawPatterns() {
  const { groups, group, result } = currentPatterns();
  $('group').disabled = $('copypatterns').disabled = !group;
  $('group').replaceChildren(...(groups.length ? groups : [null]).map((g) => {
    const o = h('option', { value: g?.name ?? '' }, g ? `${g.name} (${g.failed.size})` : 'None in this trace');
    o.selected = g === group;
    return o;
  }));
  if (!group) {
    $('found').replaceChildren(h('div', { className: 'lone' }, h('h3', {}, 'No failed calls found'), h('p', {}, 'If you know some of these calls went wrong, mark them below.')));
    $('marking').open = true;
    return;
  }
  const bar = (name, side) => {
    const fill = h('b');
    fill.style.width = `${(side.failed / side.total) * 100}%`;
    return h('div', { className: 'rate' }, h('span', {}, name), h('i', {}, fill), h('span', {}, percent(side)));
  };
  const known = (r) => (r.known < result.failed + result.good ? h('p', { className: 'muted' }, `Known for ${r.known} of the ${result.failed + result.good} calls.`) : null);
  const card = (r) => h('article', { className: 'pattern' },
    h('h4', {}, `${r.name}: ${r.value}`, h('span', { className: `certainty ${r.strong ? 'proven' : ''}` }, verdictOn(r))),
    bar('With this', r.with), bar('Without it', r.without), known(r),
    r.also.length ? h('p', {}, `Nearly the same calls also share: ${r.also.map((x) => `${x.name}: ${x.value}`).join('; ')}. Any one of these could be the real reason.`) : null,
    h('button', { onclick: () => { state.subset = r.calls; state.only = 'all'; $('filter').value = ''; drawCalls(); } }, `List these ${r.with.total} calls`));
  const strong = result.patterns.filter((r) => r.strong);
  const weak = result.patterns.filter((r) => !r.strong).slice(0, 5);
  $('found').replaceChildren(...[
    h('div', { className: 'gist' }, h('h3', {}, patternHeadline(result)), h('p', {}, patternScope(result)),
      h('p', { className: 'muted' }, result.good ? 'A pattern shows where to look, not why it fails. Repeated tries by the same caller can make one look stronger than it is.' : 'A pattern needs good calls to compare with. Use ones from the same customer and period.')),
    ...strong.map(card),
    weak.length ? h('details', {}, h('summary', {}, `${weak.length} weaker ${weak.length === 1 ? 'clue' : 'clues'} that could be chance`), ...weak.map(card)) : null,
  ].filter(Boolean));
}

function patternText() {
  const { group, result } = currentPatterns();
  return [`${patternHeadline(result)} (failed calls: ${group.name})`, patternScope(result), '',
    ...result.patterns.flatMap((r) => [`${r.name}: ${r.value} [${verdictOn(r)}]`, `- With this: ${percent(r.with)}`, `- Without it: ${percent(r.without)}`, ...(r.also.length ? [`- Nearly the same calls also share: ${r.also.map((x) => `${x.name}: ${x.value}`).join('; ')}`] : []), '']),
    'A pattern shows where to look, not why it fails.'].join('\n');
}

const titleOf = ({ call, verdict }) => `${call.from} → ${call.to}, ${verdict.label}${call.start !== null ? `, ${clock(call.start).slice(0, 8)}` : ''}`;

function drawCompare() {
  const others = state.calls.filter((c) => c !== state.call);
  if (!others.includes(state.other)) state.other = bestMatch(state.call, state.calls);
  $('other').disabled = $('copydiff').disabled = !others.length;
  $('other').replaceChildren(...(others.length ? others : [null]).map((c) => {
    const o = h('option', {}, c ? titleOf(c) : 'No other call open');
    o.selected = c === state.other;
    return o;
  }));
  if (!state.other) {
    $('diff').replaceChildren(h('div', { className: 'lone' }, h('h3', {}, 'Add a call that went differently'), h('p', {}, 'Use one from the same customer and route, close in time. The fewer things that differ, the clearer the clue.')));
    return;
  }
  const d = compare(state.call.call, state.other.call);
  const alike = (state.call.verdict.status === 'good') === (state.other.verdict.status === 'good');
  const head = (title, { call, verdict }) => h('div', { className: `side ${verdict.status}` }, h('span', {}, title), h('b', {}, verdict.label), h('span', {}, `${call.from} → ${call.to}`));
  const rows = (list) => list.map((r) => h('div', { className: 'pair' }, h('b', {}, r.name), h('span', {}, r.a), h('span', {}, r.b)));
  const fold = (title, list) => (list.length ? h('details', {}, h('summary', {}, title), ...rows(list)) : null);
  $('diff').replaceChildren(...[
    h('div', { className: 'gist' }, h('h3', {}, headline(d)), h('p', {}, d.split),
      h('p', { className: 'muted' }, alike ? state.call.verdict.status === 'good' ? 'Both calls worked. To find a cause, compare one of them with a call that failed.' : 'Neither call went through, so this shows how they differ, not what a working call needs. Add a good call if you have one.' : 'A difference is a clue, not proof. Try a second pair: the real cause should show up every time.'),
      d.limited ? h('p', { className: 'muted' }, 'At least one call is only a message list, so codecs, headers and logins could not be compared.') : null),
    h('div', { className: 'pair heads' }, h('span'), head('This call', state.call), head('The other call', state.other)),
    ...rows(d.check),
    fold(`${d.usual.length} more that normally differ between calls`, d.usual),
    fold(`${d.same.length} the same in both`, d.same),
  ].filter(Boolean));
}

const headline = (d) => (d.check.length ? `${d.check.length} ${d.check.length === 1 ? 'difference' : 'differences'} worth checking` : 'No setup differences found');

function comparisonText() {
  const d = compare(state.call.call, state.other.call);
  const line = (r) => `- ${r.name}: ${r.a} | ${r.b}`;
  return [`This call: ${titleOf(state.call)}, Call-ID ${state.call.call.id}`, `Other call: ${titleOf(state.other)}, Call-ID ${state.other.call.id}`, '', d.split, '',
    `${headline(d)} (this call | other call)`, ...d.check.map(line), '', 'Normally differ between calls', ...d.usual.map(line), '', 'A difference is a clue, not proof.'].join('\n');
}

function show(report) {
  $('landing').hidden = report;
  $('report').hidden = !report;
  $('another').hidden = !report;
  $('theme').hidden = !report;
  document.body.classList.toggle('working', report);
  if (!report) { $('source').textContent = ''; drawWires($('wires')); }
  scrollTo(0, 0);
}

function drawCalls() {
  const q = $('filter').value.trim().toLowerCase();
  const kinds = KINDS.map(([id, name, test]) => ({ id, name, test, n: state.calls.filter((c) => test(c.verdict)).length }));
  $('kinds').replaceChildren(...kinds.filter((k) => k.n && state.calls.length > 1).map((k) => {
    const b = h('button', { onclick: () => { state.only = k.id; drawCalls(); } }, `${k.name} `, h('b', {}, String(k.n)));
    b.setAttribute('aria-pressed', k.id === state.only);
    return b;
  }), ...(state.subset ? [h('button', { className: 'solid', onclick: () => { state.subset = null; drawCalls(); } }, 'Clear pattern ×')] : []));
  $('find').hidden = state.calls.length < 2;
  const { test } = kinds.find((k) => k.id === state.only);
  const shown = state.calls.filter((c) => !state.subset || state.subset.has(c)).filter(({ call, verdict }) => test(verdict) && [call.id, call.from, call.to, call.kind, verdict.label, verdict.headline].join(' ').toLowerCase().includes(q));
  $('count').textContent = shown.length === state.calls.length ? `${shown.length} ${shown.length === 1 ? 'call' : 'calls and exchanges'}` : `${shown.length} of ${state.calls.length}`;
  $('rate').textContent = answerRate(shown.map((c) => c.call));
  const LIMIT = 500;
  $('calls').replaceChildren(...shown.slice(0, LIMIT).map((entry) => {
    const { call, verdict } = entry;
    const b = h('button', { onclick: () => { if (state.view === 'patterns') setView('call'); pick(entry); }, title: call.id },
      h('span', { className: 'who' }, call.from === call.to ? call.from : `${call.from} → ${call.to}`),
      h('span', { className: 'sub' }, h('i', { className: verdict.status }), `${verdict.label}${call.kind === 'INVITE' ? '' : `, ${call.kind}`}`,
        h('time', {}, call.start !== null ? clock(call.start).slice(0, 8) : '')));
    b.setAttribute('aria-current', entry === state.call);
    return h('li', {}, b);
  }), ...(shown.length > LIMIT ? [h('li', { className: 'muted' }, `Showing the first ${LIMIT}. Use the filter to narrow the list.`)] : []));
}

/** Counts calls, not packets: one call is several INVITEs once retransmissions and extra hops are included. */
function answerRate(calls) {
  const placed = calls.filter((c) => c.messages.some((m) => m.method === 'INVITE' && !m.to?.tag));
  if (placed.length < 2) return '';
  const codes = new Map();
  let answered = 0;
  for (const c of placed) {
    const replies = c.messages.filter((m) => m.cseqMethod === 'INVITE' && !m.isRequest);
    if (replies.some((m) => m.status >= 200 && m.status < 300)) answered++;
    else {
      const last = replies.findLast((m) => m.status >= 300)?.status ?? 'no reply';
      codes.set(last, (codes.get(last) ?? 0) + 1);
    }
  }
  const rest = [...codes].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([code, n]) => `${code} × ${n}`).join(', ');
  return `${answered} of ${placed.length} answered (${Math.round((answered / placed.length) * 100)}%)${rest ? `. ${rest}` : ''}`;
}

function pick(entry) {
  state.call = entry;
  const { call, verdict } = entry;
  const main = verdict.findings.find((f) => f.level === 'bad' && f.evidence.length);
  const failure = call.messages.find((m) => m.status >= 400 && ![401, 407].includes(m.status))?.index;
  state.message = main?.evidence.at(-1) ?? failure ?? 0;
  state.lit = main?.evidence ?? [];
  drawCalls();
  drawVerdict();
  drawFindings();
  tab('why');
  drawLadder();
  const pane = $('ladder');
  const evidence = pane.querySelector('.row.lit .hit')?.y.baseVal.value ?? 0;
  pane.scrollTo(0, evidence > pane.clientHeight - 100 ? evidence - 110 : 0); // open at the evidence when it is far down
  sideways();
  $('calls').querySelector('[aria-current=true]')?.scrollIntoView({ block: 'nearest' });
  scrollTo(0, 0);
  $('ladder').firstChild.classList.add('enter');
  redraw();
}

function drawVerdict() {
  const { verdict, call } = state.call;
  const copies = call.copies ? [`${call.copies} ${call.copies === 1 ? 'packet was' : 'packets were'} captured twice on the same hop. The copies are hidden and not counted as retransmissions.`] : [];
  $('notices').replaceChildren(...[...state.warnings, ...copies].map((w) => h('p', {}, w)));
  const parts = phases(call);
  const total = parts.reduce((n, p) => n + p.ms, 0);
  const strip = h('div', { className: 'phases' }, ...parts.map((p) => {
    const el = h('div', {}, h('i'), h('span', {}, p.name), h('b', {}, seconds(p.ms)));
    // Short phases keep enough width to be read, so the strip is a guide rather than a scale.
    el.style.flexGrow = Math.max(0.12, p.ms / total);
    el.firstChild.style.background = `var(--${p.tone})`;
    return el;
  }));
  $('verdict').className = verdict.status;
  $('verdict').replaceChildren(
    h('div', { className: 'say' }, h('p', { className: 'label' }, verdict.label), h('h2', {}, verdict.headline), h('p', { className: 'summary' }, verdict.summary)),
    ...(parts.length ? [strip] : []));
}

function drawFindings() {
  const { verdict, call } = state.call;
  $('findings').replaceChildren(...(verdict.findings.length ? verdict.findings.map((f) => {
    const n = f.evidence.length;
    const same = n && f.evidence.join() === state.lit.join();
    return h('article', { className: same ? 'lit' : '' },
      h('h3', {}, f.title),
      h('span', { className: `certainty ${f.certainty}` }, f.certainty === 'proven' ? 'Proven' : 'Suspected'),
      h('p', {}, f.detail),
      f.fix ? h('p', { className: 'fix' }, h('b', {}, 'What to do'), f.fix) : null,
      n ? h('button', { className: 'jump', onclick: () => light(f.evidence) }, n === 1 ? `Show ${nameOf(call.messages[f.evidence[0]])} in the ladder` : `Show these ${n} messages in the ladder`) : null);
  }) : [h('p', { className: 'muted' }, 'Nothing unusual found in this exchange. Select a message in the ladder to read it.')]));
}

const nameOf = (m) => (m.isRequest ? m.method : `${m.status} ${m.reason}`);
const calm = () => (matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth');

function tab(name) {
  for (const [id, pane] of [['why', 'findings'], ['message', 'message']]) {
    $(`tab-${id}`).setAttribute('aria-selected', id === name);
    $(`tab-${id}`).tabIndex = id === name ? 0 : -1;
    $(pane).hidden = id !== name;
  }
}

/** Highlights every message behind a finding. */
function light(evidence) {
  state.lit = evidence;
  state.message = evidence.at(-1);
  if (evidence.some((i) => state.call.call.messages[i].retransmitOf !== undefined)) $('repeats').checked = true;
  drawFindings();
  drawLadder();
  sideways();
  const first = $('ladder').querySelector('.row.lit');
  if (matchMedia('(max-width: 1180px)').matches) first?.scrollIntoView({ block: 'center', behavior: calm() });
  else if (first) $('ladder').scrollTo({ left: $('ladder').scrollLeft, top: first.querySelector('.hit').y.baseVal.value - 110, behavior: calm() });
}

function select(index) {
  state.message = index;
  state.lit = [];
  drawFindings();
  drawLadder();
  tab('message');
  $('message').scrollTop = 0;
  $('ladder').querySelector('.row.on')?.focus({ preventScroll: true });
  if (matchMedia('(max-width: 1180px)').matches) $('side').scrollIntoView({ block: 'start', behavior: calm() });
}

/** The call summary under the ladder. It stays put when a wide ladder scrolls sideways. */
function facts(call, room) {
  const list = h('dl', { className: 'facts' }, ...summarise(call).map(([name, value, hint]) => h('div', {}, h('dt', {}, name),
    typeof value === 'string' ? h('dd', {}, value) : h('dd', {}, ...(value.codecs.length ? value.codecs : ['None']).map((c) => h('span', { className: value.agreed.includes(c) ? 'codec agreed' : 'codec' }, c))),
    hint ? h('dd', { className: 'hint' }, hint) : null)));
  list.style.width = `${room}px`;
  return list;
}

function drawLadder() {
  const { call } = state.call;
  const pane = $('ladder');
  const [top, left] = [pane.scrollTop, pane.scrollLeft];
  pane.replaceChildren(renderLadder(call, { showRepeats: $('repeats').checked, selected: state.message, lit: state.lit, room: pane.clientWidth, onSelect: select }), facts(call, pane.clientWidth));
  pane.scrollTo({ top, left });
  pinHosts();
  drawMessage(call.messages[state.message]);
}

/** On a ladder too wide for its panel, brings the highlighted arrow into view. */
function sideways() {
  const pane = $('ladder');
  const label = pane.querySelector('.row.lit rect:not(.hit)');
  if (!label) return;
  const [from, wide] = [label.x.baseVal.value, label.width.baseVal.value];
  if (from + wide > pane.scrollLeft + pane.clientWidth || from < pane.scrollLeft) pane.scrollLeft = from - (pane.clientWidth - wide) / 2;
}

/** Keeps the host names in view while the ladder scrolls under them. */
function pinHosts() {
  $('ladder').querySelector('.head')?.setAttribute('transform', `translate(0 ${$('ladder').scrollTop})`);
}

function drawMessage(m) {
  const at = (e) => `${e.name ? `${e.name} ` : ''}${e.ip}${e.port ? `:${e.port}` : ''}`;
  const pre = h('pre');
  const lines = m.listOnly ? ['Row from Homer\'s list. The message itself is not in this file.', '', ...m.listOnly.map(([k, v]) => `${k}: ${v}`)] : m.raw.trimEnd().split('\n');
  const title = h('h3', {}, nameOf(m));
  title.style.background = `var(--${tone(m)})`;
  title.style.color = inkOn(tone(m));
  for (const [i, line] of lines.entries()) {
    const cut = i ? /^([\w. -]+?:|[a-z]=)/.exec(line)?.[0].length ?? 0 : 0;
    pre.append(cut ? h('b', {}, line.slice(0, cut)) : '', `${line.slice(cut)}\n`);
  }
  const raw = h('button', { onclick: async () => {
    try { await navigator.clipboard.writeText(lines.join('\n')); raw.textContent = 'Copied'; } catch { raw.textContent = 'Copying was blocked'; }
  } }, 'Copy message');
  $('message').replaceChildren(...[
    title,
    h('p', { className: 'muted' }, `${at(m.src)} → ${at(m.dst)}${m.transport ? ` over ${m.transport}` : ''}`),
    m.t !== null ? h('p', { className: 'muted' }, clock(m.t, Boolean(m.clockOnly))) : null,
    m.status >= 300 ? h('p', {}, [401, 407].includes(m.status) ? 'A request for a username and password. Normal once; a problem if it repeats.' : explainStatus(m.status).what) : null,
    ...statedReasons(m).map((r) => h('p', {}, `Reason given: ${r}`)),
    raw, pre].filter(Boolean));
}

function report() {
  const { call, verdict } = state.call;
  return [verdict.headline, verdict.summary, '',
    `From ${call.from} to ${call.to}`, `Call-ID: ${call.id}`, call.start !== null ? `Start: ${clock(call.start, Boolean(call.messages[0].clockOnly))}` : '', '',
    ...verdict.findings.flatMap((f) => [`[${f.certainty}] ${f.title}: ${f.detail}`, ...(f.fix ? [`    Fix: ${f.fix}`] : [])]), '',
    ...call.messages.map((m) => `${clock(m.t)}  ${m.src.name ?? m.src.ip} -> ${m.dst.name ?? m.dst.ip}  ${nameOf(m)}${m.retransmitOf !== undefined ? ' (repeated)' : ''}`)].join('\n');
}

$('file').addEventListener('change', (e) => {
  const files = [...e.target.files];
  if (files.length) open(files, files.map((f) => f.name).join(', '));
  e.target.value = '';
});
$('read').addEventListener('click', () => open([new Blob([$('paste').value])], 'the pasted text'));
$('another').addEventListener('click', () => show(false));
$('filter').addEventListener('input', drawCalls);
$('ladder').addEventListener('scroll', pinHosts, { passive: true });
$('tab-why').addEventListener('click', () => tab('why'));
$('tab-message').addEventListener('click', () => tab('message'));
document.querySelector('.tabs').addEventListener('keydown', (e) => {
  if (!['ArrowLeft', 'ArrowRight'].includes(e.key)) return;
  const next = $('findings').hidden ? 'why' : 'message';
  tab(next);
  $(`tab-${next}`).focus();
});
addEventListener('keydown', (e) => {
  if (e.key === '/' && !$('report').hidden && !/^(INPUT|TEXTAREA)$/.test(e.target.tagName)) { e.preventDefault(); $('filter').focus(); }
});

const dark = matchMedia('(prefers-color-scheme: dark)');
function paintTheme(choice) {
  if (choice) document.documentElement.dataset.theme = choice;
  const next = (choice ?? (dark.matches ? 'dark' : 'light')) === 'dark' ? 'light' : 'dark';
  const icon = svg('svg', { viewBox: '0 0 24 24', width: 20, height: 20, fill: 'none', stroke: 'currentColor', 'stroke-width': 2.2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': true });
  icon.append(svg('path', { d: next === 'light' ? 'M12 7.500a4.500 4.500 0 100 9 4.500 4.500 0 000-9zM12 2v2M12 20v2M2 12h2M20 12h2M4.900 4.900l1.400 1.400M17.700 17.700l1.400 1.400M4.900 19.100l1.400-1.400M17.700 6.300l1.400-1.400' : 'M20 14.500A8.500 8.500 0 019.500 4a8.500 8.500 0 1010.500 10.500z' }));
  $('theme').replaceChildren(icon);
  $('theme').dataset.next = next;
  $('theme').title = `Switch to the ${next} theme`;
  $('theme').setAttribute('aria-label', $('theme').title);
}
let theme = localStorage.getItem('theme');
paintTheme(theme);
dark.addEventListener('change', () => paintTheme(theme));
$('theme').addEventListener('click', () => {
  theme = $('theme').dataset.next;
  localStorage.setItem('theme', theme);
  paintTheme(theme);
});
$('repeats').addEventListener('change', () => {
  state.lit = [];
  drawFindings();
  if (!$('repeats').checked) state.message = state.call.call.messages[state.message].retransmitOf ?? state.message;
  drawLadder();
});
for (const [id, text] of [['copy', report], ['copydiff', comparisonText], ['copypatterns', patternText]]) {
  const label = $(id).textContent;
  $(id).addEventListener('click', async () => {
    let done = 'Copied';
    try { await navigator.clipboard.writeText(text()); } catch { done = 'Copying was blocked'; }
    $(id).textContent = done;
    setTimeout(() => { $(id).textContent = label; }, 1600);
  });
}
$('versus').addEventListener('click', () => { setView('compare'); $('other').focus(); });
$('done').addEventListener('click', () => { setView('call'); drawLadder(); $('versus').focus(); });
$('find').addEventListener('click', () => { setView('patterns'); $('group').focus(); });
$('leave').addEventListener('click', () => { setView('call'); drawLadder(); $('find').focus(); });
$('group').addEventListener('change', () => { state.group = $('group').value; drawPatterns(); });
$('mark').addEventListener('click', () => {
  const { found, missing } = markCalls(state.calls, $('marks').value);
  state.marked = found;
  state.group = found.size ? 'Calls I marked' : '';
  $('marked').textContent = `${found.size} ${found.size === 1 ? 'call' : 'calls'} marked.${missing.length ? ` Not found: ${missing.slice(0, 5).join(', ')}${missing.length > 5 ? ` and ${missing.length - 5} more` : ''}.` : ''}`;
  drawPatterns();
});
$('other').addEventListener('change', () => {
  state.other = state.calls.filter((c) => c !== state.call)[$('other').selectedIndex];
  drawCompare();
});
for (const id of ['more', 'morecalls']) $(id).addEventListener('change', (e) => {
  const files = [...e.target.files];
  if (files.length) addCalls(files);
  e.target.value = '';
});
$('svg').addEventListener('click', () => {
  const url = URL.createObjectURL(new Blob([exportSvg($('ladder').firstChild)], { type: 'image/svg+xml' }));
  h('a', { href: url, download: 'call-ladder.svg' }).click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});
addEventListener('dragover', (e) => { e.preventDefault(); document.body.classList.add('over'); });
addEventListener('dragleave', (e) => { if (!e.relatedTarget) document.body.classList.remove('over'); });
addEventListener('drop', (e) => {
  e.preventDefault();
  document.body.classList.remove('over');
  const files = [...e.dataTransfer.files];
  if (files.length && !$('report').hidden && state.view !== 'call') addCalls(files);
  else if (files.length) open(files, files.map((f) => f.name).join(', '));
});

async function openSample(file) {
  const res = await fetch(`samples/${file}`);
  if (!res.ok) { $('error').textContent = `Could not load the example (${res.status}).`; return; }
  await open([await res.blob()], `Example: ${file}`);
  if (file === 'one-works-one-fails.log') setView('compare');
  if (file === 'thirty-calls.log') setView('patterns');
}
$('samples').append(...SAMPLES.map(([file, title, code]) => h('button', { onclick: () => openSample(file) }, title, h('b', {}, code))));

/** The front page's small results page. It is drawn from the first example, so it always matches the real thing. */
async function drawPreview() {
  const [file, title] = SAMPLES[0];
  const res = await fetch(`samples/${file}`).catch(() => null);
  if (!res?.ok) return;
  const { calls: [{ call, verdict }] } = await read([await res.blob()], file);
  const ladder = renderLadder(call, { showRepeats: true, lit: verdict.findings[0].evidence, room: 560, onSelect() {} });
  ladder.setAttribute('viewBox', `0 0 ${ladder.getAttribute('width')} ${ladder.getAttribute('height')}`);
  const inside = h('span', { className: 'ladder', inert: true });
  inside.append(ladder);
  $('preview').replaceChildren(h('span', { className: `said ${verdict.status}` }, h('b', {}, verdict.headline), h('span', {}, verdict.findings[0].title, ' · ', verdict.findings[0].certainty === 'proven' ? 'Proven' : 'Suspected')), inside);
  $('preview').setAttribute('aria-label', `See an example result: ${title}. ${verdict.headline}`);
  $('preview').onclick = () => openSample(file);
  $('preview').hidden = false;
}

show(false);
addEventListener('resize', () => { if ($('landing').hidden) { if (state.view === 'call') drawLadder(); } else {
  if ($('wires').classList.contains('travel')) $('wires').classList.add('still'); // the labels run in once, not on every resize
  drawWires($('wires'));
} });
// The labels wait until the cables are on screen, or nobody would see them move.
new IntersectionObserver((seen, watch) => { if (seen.some((s) => s.isIntersecting)) { $('wires').classList.add('travel'); watch.disconnect(); } }, { threshold: 0.6 }).observe($('wires'));
document.fonts.ready.then(() => {
  if (state.call) drawLadder(); else drawWires($('wires'));
  drawPreview();
}); // label widths depend on the font

// ?sample=name opens an example directly, handy for sharing a demo link.
const wanted = new URLSearchParams(location.search).get('sample');
if (SAMPLES.some(([file]) => file === wanted)) openSample(wanted);
