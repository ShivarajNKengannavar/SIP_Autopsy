// Draws a call as an SVG ladder: one vertical line per host, one arrow per message.

import { audioOf, codecLabel, header } from './sip.js';
import { seconds } from './diagnose.js';
import { rolesOf } from './summary.js';

const NS = 'http://www.w3.org/2000/svg';
const ROW = 44;
const TOP = 84;
const LEFT = 104;

export const svg = (name, attrs = {}, text) => {
  const el = document.createElementNS(NS, name);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  if (text !== undefined) el.textContent = text;
  return el;
};

export function clock(t, clockOnly) {
  if (t === null) return '';
  const d = new Date(t);
  const p = (n, w = 2) => String(n).padStart(w, '0');
  const time = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}.${p(d.getMilliseconds(), 3)}`;
  return clockOnly === undefined || clockOnly ? time : `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${time}`;
}

/** Cable colour for a message: blue asks, slate progresses, green answers, orange challenges, red fails, brown hangs up. */
export function tone(m) {
  if (m.isRequest) return ['CANCEL', 'BYE'].includes(m.method) ? 'brown' : 'blue';
  if (m.status < 200) return 'slate';
  if (m.status < 300) return 'green';
  return [401, 407].includes(m.status) || m.status < 400 ? 'orange' : 'red';
}
export const inkOn = (color) => (color === 'orange' ? 'var(--onorange)' : 'var(--on)');

const FONT = 'Archivo, "Helvetica Neue", Arial, sans-serif';
const pen = document.createElement('canvas').getContext('2d');
function textWidth(text) { pen.font = `700 13px ${FONT}`; return pen.measureText(text).width; }

function wave(x1, x2, y, size, period, flip = 1) {
  let d = `M${x1} ${y}`;
  const way = Math.sign(x2 - x1);
  for (let x = x1, s = flip; (x2 - x) * way > 0; x += (way * period) / 2, s = -s) d += `q${(way * period) / 4} ${s * size * 2} ${(way * period) / 2} 0`;
  return d;
}

const mix = (hex, to, amount) => `#${[1, 3, 5].map((i) => Math.round(parseInt(hex.slice(i, i + 2), 16) * (1 - amount) + to * amount).toString(16).padStart(2, '0')).join('')}`;

/** The front page art: five twisted pairs, each flagged with the message that wears its colour. */
export function drawWires(root) {
  // In the order of a call, each a step further right.
  const pairs = [['#0a53d6', 'INVITE', 0.06], ['#ff7a00', '401 Unauthorized', 0.25], ['#566878', '180 Ringing', 0.46], ['#007f3b', '200 OK', 0.67], ['#7d4716', 'BYE', 0.86]];
  const width = root.clientWidth || 1400;
  const step = (root.clientHeight || 250) / pairs.length;
  const thick = Math.min(17, step * 0.34);
  root.replaceChildren();
  pairs.forEach(([color, name, place], i) => {
    const y = step * (i + 0.5);
    const period = thick * 8.4;
    const shift = i * 0.37 * period; // neighbouring pairs never twist in step
    const strand = (from, to, sign) => {
      const points = [];
      for (let x = from; x <= to + 1; x += 3) points.push(`${x.toFixed(1)} ${(y + sign * thick * 0.72 * Math.sin(((x + shift) / period) * 2 * Math.PI)).toFixed(2)}`);
      return `M${points.join('L')}`;
    };
    const lay = (sign, c, into) => {
      const d = strand(-20, width + 20, sign);
      const put = (stroke, w, dy, opacity = 1) => into.append(svg('path', { d, fill: 'none', stroke, 'stroke-width': w, 'stroke-opacity': opacity, 'stroke-linejoin': 'round', transform: `translate(0 ${dy})` }));
      put(mix(c, 0, 0.42), thick, 0);
      put(c, thick * 0.8, -thick * 0.08);
      put(mix(c, 255, 0.7), thick * 0.16, -thick * 0.26, 0.75);
    };
    lay(1, color, root);
    lay(-1, '#f6f5f0', root);
    // Lift the coloured strand over the white one at every second crossing, so the pair really twists.
    // Clipping an identical copy, instead of drawing short pieces, leaves no visible joins.
    const clip = svg('clipPath', { id: `over${i}` });
    for (let x = -shift % period; x < width + period; x += period) clip.append(svg('rect', { x: Math.round(x - period * 0.25), y: y - step, width: Math.round(period * 0.5), height: step * 2 }));
    const over = svg('g', { 'clip-path': `url(#over${i})` });
    lay(1, color, over);
    root.append(clip, over);
    const wide = textWidth(name) + 26;
    const left = Math.max(16, Math.min(width - wide - 16, width * place));
    const flag = svg('g', { class: 'flag' });
    flag.append(svg('rect', { x: left, y: y - 15, width: wide, height: 30, rx: 4, fill: '#15130c' }));
    flag.append(svg('text', { x: left + wide / 2, y: y + 5, 'text-anchor': 'middle', fill: '#ffffff', 'font-size': 14, 'font-weight': 700 }, name));
    // Requests run in from the caller's side, replies from the far end, one after another.
    flag.style.setProperty('--from', `${/^\d/.test(name) ? width - left : -left - wide}px`);
    flag.style.animationDelay = `${i * 0.45}s`;
    root.append(flag);
  });
}

function labelOf(m, brief) {
  const audio = brief ? null : audioOf(m.sdp);
  const name = m.isRequest ? (m.method === 'INVITE' && m.to?.tag ? 're-INVITE' : m.method) : `${m.status} ${m.reason}`;
  const about = audio ? ` (${audio.codecs.slice(0, 3).map((c) => codecLabel(c).replace(/ \(.*/, '')).filter((c, i, a) => a.indexOf(c) === i).join(', ')}${audio.codecs.length > 3 ? '…' : ''})` : '';
  return `${name}${about}`;
}

export function renderLadder(call, { showRepeats, selected, lit = [], room = 0, onSelect }) {
  const all = call.messages;
  // Hosts are split by port only when one machine talks to itself.
  const byPort = all.some((m) => m.src.ip === m.dst.ip);
  const key = (e) => (byPort ? `${e.ip}:${e.port ?? ''}` : e.ip);
  const hosts = [];
  for (const m of all) for (const e of [m.src, m.dst]) if (!hosts.includes(key(e))) hosts.push(key(e));
  const names = {};
  for (const m of all) for (const e of [m.src, m.dst]) if (e.name) names[key(e)] ??= e.name;
  const software = {};
  for (const m of all) software[key(m.src)] ??= header(m, 'user-agent') ?? header(m, 'server');

  const roles = rolesOf(call, key);
  const rows = all.filter((m) => showRepeats || m.retransmitOf === undefined).map((m) => ({ m, t: m.t }));
  for (const f of call.media) {
    const [a, b] = [key(f.src), key(f.dst)];
    if (hosts.includes(a) && hosts.includes(b) && a !== b) rows.push({ f, a, b, t: f.first });
  }
  if (rows.every((r) => r.t !== null)) rows.sort((x, y) => x.t - y.t);

  let brief = false;
  const nameFor = ({ m, f }) => (m ? `${labelOf(m, brief)}${m.retransmitOf !== undefined ? ', repeated' : ''}` : `Audio: ${f.packets.toLocaleString('en')} packets, ${seconds(f.last - f.first)}`);
  const need = () => Math.max(150, Math.max(...rows.map((r) => textWidth(nameFor(r)))) + 46);
  const share = (room - LEFT - 150) / Math.max(1, hosts.length - 1);
  brief = need() > share; // with many hosts, drop the codec lists before making anyone scroll sideways
  const gap = Math.max(need(), Math.min(520, share)); // spread out to fill the panel
  const x = (h) => LEFT + 70 + hosts.indexOf(h) * gap;
  const width = x(hosts.at(-1)) + 78;
  const height = TOP + rows.length * ROW + 24;
  const root = svg('svg', { width, height, 'font-family': FONT, 'font-size': 13, role: 'group', 'aria-label': 'Ladder diagram of the call' });

  const head = svg('g', { class: 'head' });
  head.append(svg('rect', { width: '100%', height: TOP - 6, fill: 'var(--panel)' }));
  for (const h of hosts) {
    root.append(svg('line', { x1: x(h), x2: x(h), y1: TOP - 14, y2: height - 8, stroke: 'var(--rail)', 'stroke-width': 3 }));
    const title = names[h] ?? h;
    const note = names[h] ? h : software[h];
    const wide = textWidth(title) + 22;
    head.append(svg('rect', { x: x(h) - wide / 2, y: 28, width: wide, height: 25, rx: 4, fill: 'var(--ink)' }));
    head.append(svg('text', { x: x(h), y: 45, 'text-anchor': 'middle', 'font-weight': 700, fill: 'var(--bg)' }, title));
    if (roles[h]) head.append(svg('text', { x: x(h), y: 19, 'text-anchor': 'middle', 'font-weight': 700, fill: 'var(--ink)' }, roles[h]));
    if (note) head.append(svg('text', { x: x(h), y: 68, 'text-anchor': 'middle', 'font-size': 11, fill: 'var(--muted)' }, note.length > 34 ? `${note.slice(0, 33)}…` : note));
  }

  let before = null;
  rows.forEach((row, i) => {
    const y = TOP + i * ROW;
    const mid = y + ROW / 2;
    const { m, f } = row;
    const [from, to] = m ? [x(key(m.src)), x(key(m.dst))] : [x(row.a), x(row.b)];
    const shade = m ? tone(m) : 'violet';
    const color = `var(--${shade})`;
    const name = nameFor(row);
    const repeat = m?.retransmitOf !== undefined;
    const g = svg('g', m ? { class: `row${m.index === selected ? ' on' : ''}${lit.includes(m.index) ? ' lit' : ''}`, tabindex: 0, role: 'button', 'data-index': m.index, 'aria-label': `${name}, ${key(m.src)} to ${key(m.dst)}${lit.includes(m.index) ? ', evidence for the finding' : ''}` } : {});
    g.append(svg('rect', { class: 'hit', x: 0, y, width: '100%', height: ROW, fill: 'none' }));
    for (const h of hosts) g.append(svg('line', { x1: x(h), x2: x(h), y1: y, y2: y + ROW, stroke: 'var(--rail)', 'stroke-width': 3 })); // over the highlight
    if (row.t !== null) {
      g.append(svg('text', { x: 10, y: mid - 2, 'font-size': 12, 'font-weight': 600, fill: 'var(--ink)' }, clock(row.t)));
      if (before !== null) g.append(svg('text', { x: 10, y: mid + 12, 'font-size': 11, ...(row.t - before > 3000 ? { 'font-weight': 700, fill: 'var(--ink)' } : { fill: 'var(--muted)' }) }, `+${seconds(Math.max(0, row.t - before))}`));
      before = row.t;
    }
    if (m && lit.includes(m.index)) g.append(svg('text', { x: x(hosts.at(-1)) + 14, y: mid + 4, 'font-size': 12, 'font-weight': 700, fill: 'var(--ink)' }, 'Evidence'));
    const way = Math.sign(to - from);
    const tip = to - way * 12;
    if (f) g.append(svg('path', { d: wave(from, to - way * 22, mid, 5, 18), fill: 'none', stroke: color, 'stroke-width': 3 }));
    else g.append(svg('line', { x1: from, x2: tip, y1: mid, y2: mid, stroke: color, 'stroke-width': 3, ...(repeat ? { 'stroke-dasharray': '7 5' } : {}) }));
    g.append(svg('path', { d: `M${to - way * 1.5} ${mid}l${-way * 14} -8v16z`, fill: color }));
    const wide = textWidth(name) + 18;
    g.append(svg('rect', { x: (from + to) / 2 - wide / 2, y: mid - 12, width: wide, height: 24, rx: 4, stroke: color, 'stroke-width': 2, fill: repeat ? 'var(--panel)' : color }));
    g.append(svg('text', { x: (from + to) / 2, y: mid + 4.5, 'text-anchor': 'middle', 'font-weight': 700, fill: repeat ? 'var(--ink)' : inkOn(shade) }, name));
    if (m) {
      g.addEventListener('click', () => onSelect(m.index));
      g.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(m.index); }
        const next = { ArrowDown: 1, ArrowUp: -1 }[e.key];
        if (next) {
          e.preventDefault();
          const focusable = [...root.querySelectorAll('.row')];
          const target = focusable[focusable.indexOf(g) + next];
          if (target) { target.focus(); onSelect(Number(target.dataset.index)); }
        }
      });
    }
    root.append(g);
  });
  root.append(head);
  return root;
}

/** A standalone copy with colours resolved, so it opens correctly outside this page. */
export function exportSvg(node) {
  const copy = node.cloneNode(true);
  copy.querySelector('.head').removeAttribute('transform');
  const probe = document.body.appendChild(document.createElement('i'));
  const resolve = (name) => { probe.style.color = `var(${name})`; return getComputedStyle(probe).color; };
  const text = new XMLSerializer().serializeToString(copy).replace(/var\((--[a-z]+)\)/g, (_, name) => resolve(name));
  const background = `<rect width="100%" height="100%" fill="${resolve('--panel')}"/>`;
  probe.remove();
  return text.replace(/(<svg[^>]*>)/, `$1${background}`);
}
