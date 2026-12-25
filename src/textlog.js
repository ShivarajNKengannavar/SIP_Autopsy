// Finds SIP messages inside text logs: sngrep, ngrep, Homer, Asterisk, FreeSWITCH, or messages pasted as is.

import { METHODS, parseSip } from './sip.js';

const START = new RegExp(`(?:^|[\\s"'=|>\\]])((?:${METHODS.join('|')}) (?:sips?|tel):\\S+ SIP/2\\.0|SIP/2\\.0 \\d{3}(?: [^\\n]*)?)\\s*$`);
const HEADER = /^\s*[A-Za-z][\w.-]*\s*:/;
const ADDR = String.raw`(?:(?:udp|tcp|tls|wss?)[:/])?(\[[0-9a-f:.]+\]|\d{1,3}(?:\.\d{1,3}){3})(?::(\d+))?`;
const ARROW = new RegExp(`${ADDR}\\s*[-=]+>\\s*${ADDR}`, 'i');
const RECEIVED = new RegExp(`\\b(?:received|recv|read|rx)\\b.*?\\bfrom\\s+${ADDR}`, 'i');
const SENT = new RegExp(`\\b(?:sent|send|transmitting|transmitted|tx)\\b.*?\\bto\\s+${ADDR}`, 'i');
const DATE = /(\d{4})[-/](\d\d)[-/](\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,](\d{1,9}))? ?(Z|[+-]\d\d:?\d\d)?/;
// Homer's own screen writes the day first: 24/12/2026 14:49:18.596 +05:30
const DAY_FIRST = /(\d\d)\/(\d\d)\/(\d{4})[ ,]+(\d\d):(\d\d):(\d\d)(?:[.,](\d{1,9}))? ?(Z|[+-]\d\d:?\d\d)?/;
const CLOCK = /(?:^|[^\d:])(\d\d):(\d\d):(\d\d)(?:[.,](\d{1,9}))?(?!\d)/;

export const LOCAL = 'logging server';

export function parseText(text) {
  if (/^[A-Z]+ \S+ SIP\/2\.0\.\r?$/m.test(text) || /^SIP\/2\.0 \d{3}.*\.\r?\nVia:.*\.\r?$/m.test(text)) {
    text = text.replace(/\.(?=\r?$)/gm, ''); // ngrep prints each carriage return as a trailing dot
  }
  // Structured logs (JSON, Loki) keep a whole message on one line with escaped line breaks.
  const lines = text.replace(/\r\n?/g, '\n').split('\n')
    .flatMap((l) => (/SIP\/2\.0.*\\n/.test(l) ? unescapeLine(l) : [l]));
  const messages = [];
  let context = [];
  let day = 0;
  let lastClock = null;

  for (let i = 0; i < lines.length; i++) {
    const start = START.exec(lines[i]);
    if (!start || !HEADER.test(lines[i + 1] ?? '')) { context.push(lines[i]); continue; }

    const prefix = lines[i].slice(0, start.index);
    const out = [start[1]];
    let end = i + 1;
    while (end < lines.length && (HEADER.test(lines[end]) || /^[ \t]+\S/.test(lines[end])) && !START.test(lines[end]) && !ARROW.test(lines[end])) {
      const l = lines[end++];
      // Indented logs (FreeSWITCH) look like folded headers; only keep the indent on a real continuation.
      out.push(HEADER.test(l) ? l.trim() : ` ${l.trim()}`);
    }
    // Body: SDP lines, allowing for a blank line before them.
    let at = end;
    while (at < lines.length && at - end < 3 && /^\s*$/.test(lines[at])) at++;
    if (/^\s*v=0/.test(lines[at] ?? '')) {
      out.push('');
      while (at < lines.length && /^\s*[a-z]=/.test(lines[at])) out.push(lines[at++].trim());
      end = at;
    }

    const sip = parseSip(`${out.join('\n')}\n`);
    if (sip) {
      const hint = [...context.slice(-4), prefix];
      const clock = lastMatch(hint, DATE) ?? yearFirst(lastMatch(hint, DAY_FIRST)) ?? lastMatch(hint, CLOCK);
      let t = null;
      if (clock?.length === 9) t = fromDate(clock);
      else if (clock) {
        t = new Date(1970, 0, 1, +clock[1], +clock[2], +clock[3]).getTime() + fraction(clock[4]);
        if (lastClock !== null && t < lastClock - 432e5) day++; // clock-only log crossed midnight
        lastClock = t;
        t += day * 864e5;
      }
      messages.push({ ...direction(hint), t, transport: sip.vias[0]?.transport || '', raw: sip.raw, clockOnly: clock?.length === 5 });
    }
    context = [];
    i = end - 1;
  }
  return { messages: fillEndpoints(messages), rtp: [], warnings: notes(messages) };
}

/** Splits a one-line structured log entry; fields after the message move ahead of it so they count as its context. */
function unescapeLine(line) {
  const cut = line.search(/(?:\\r)?\\n/);
  const rest = line.slice(cut);
  const close = rest.search(/(?<!\\)"/);
  const message = line.slice(0, cut) + (close < 0 ? rest : rest.slice(0, close));
  return [close < 0 ? '' : rest.slice(close), ...message.replace(/(?:\\r)?\\n/g, '\n').replace(/\\"/g, '"').split('\n'), ''];
}

const fraction = (digits) => (digits ? Number(`0.${digits}`) * 1000 : 0);

function fromDate([, y, mo, d, h, mi, s, frac, zone]) {
  if (zone) return Date.parse(`${y}-${mo}-${d}T${h}:${mi}:${s}${zone.replace(/(\d\d):?(\d\d)$/, '$1:$2')}`) + fraction(frac);
  return new Date(+y, mo - 1, +d, +h, +mi, +s).getTime() + fraction(frac);
}

/** The date and time written in one piece of text, or null. */
export function timeIn(text) {
  const m = DATE.exec(text) ?? yearFirst(DAY_FIRST.exec(text));
  return m ? fromDate(m) : null;
}

function yearFirst(m) {
  if (!m) return null;
  const [all, day, month, year, ...time] = m;
  return [all, year, ...(Number(month) > 12 ? [day, month] : [month, day]), ...time];
}

function lastMatch(lines, re) {
  for (let i = lines.length - 1; i >= 0; i--) {
    const m = re.exec(lines[i]);
    if (m) return m;
  }
  return null;
}

const endpoint = (ip, port) => ({ ip: ip.replace(/[[\]]/g, ''), port: port ? Number(port) : null });

function direction(hint) {
  for (const line of [...hint].reverse()) {
    let m;
    if ((m = ARROW.exec(line))) return { src: endpoint(m[1], m[2]), dst: endpoint(m[3], m[4]) };
    if ((m = RECEIVED.exec(line))) return { src: endpoint(m[1], m[2]), dst: { ip: LOCAL, port: null } };
    if ((m = SENT.exec(line))) return { src: { ip: LOCAL, port: null }, dst: endpoint(m[1], m[2]) };
  }
  return {};
}

/** When the log does not say who sent what, work it out from Via and the request URI. */
function fillEndpoints(messages) {
  const requests = new Map();
  for (const m of messages) {
    if (m.src) continue;
    m.inferred = true;
    const sip = parseSip(m.raw);
    const via = sip.vias[0];
    const sender = { ip: via?.received ?? via?.host ?? 'sender', port: via?.port ?? null };
    const key = `${sip.branch}|${sip.cseq}`;
    if (sip.isRequest) {
      const target = /@?(\[[^\]]+\]|[^:;?>@]+)(?::(\d+))?(?:[;?].*)?$/.exec(sip.uri.replace(/^sips?:/i, ''));
      m.src = sender;
      m.dst = endpoint(target?.[1] ?? 'receiver', target?.[2]);
      requests.set(key, m.dst);
    } else {
      m.src = requests.get(key) ?? { ip: sip.to?.host || 'receiver', port: null };
      m.dst = sender;
    }
  }
  return messages;
}

function notes(messages) {
  const out = [];
  if (messages.some((m) => m.inferred)) out.push('Some messages had no source and destination in the log, so the arrows were worked out from the Via and request URI. Real hops may differ.');
  if (messages.some((m) => m.t === null)) out.push('Some messages have no timestamp, so timings are unavailable for them.');
  return out;
}
