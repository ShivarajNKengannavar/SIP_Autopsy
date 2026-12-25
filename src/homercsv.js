// Reads the CSV that Homer's result list downloads. It has one row per message but no message contents, so
// this module rebuilds only what the rows support, and marks every message `listOnly` so nothing else is claimed.

import { timeIn } from './textlog.js';

const COLUMNS = { date: /^date$/i, method: /^(sip )?method$/i, id: /^(session|call)[ -]?id$/i, src: /^source ip$/i, dst: /^destination ip$/i, srcPort: /^src port$/i, dstPort: /^dst port$/i, from: /^sip from user$/i, to: /^sip to user$/i };
const PHRASE = {
  100: 'Trying', 180: 'Ringing', 181: 'Call Is Being Forwarded', 183: 'Session Progress', 200: 'OK', 202: 'Accepted', 302: 'Moved Temporarily', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found',
  406: 'Not Acceptable', 407: 'Proxy Authentication Required', 408: 'Request Timeout', 480: 'Temporarily Unavailable', 481: 'Call/Transaction Does Not Exist', 483: 'Too Many Hops', 484: 'Address Incomplete', 486: 'Busy Here',
  487: 'Request Terminated', 488: 'Not Acceptable Here', 491: 'Request Pending', 500: 'Server Internal Error', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Server Time-out', 600: 'Busy Everywhere', 603: 'Decline',
};

function readCsv(text) {
  const rows = [[]];
  for (const m of text.matchAll(/("(?:[^"]|"")*"|[^,\r\n]*)(,|\r?\n|$)/g)) {
    rows.at(-1).push(m[1].startsWith('"') ? m[1].slice(1, -1).replaceAll('""', '"') : m[1]);
    if (m[2] !== ',') rows.push([]);
  }
  return rows.filter((r) => r.length > 1);
}

/** Returns null when the text is not a Homer list. */
export function parseHomerCsv(text) {
  text = text.replace(/^\uFEFF/, '');
  const firstLine = text.slice(0, text.search(/\r?\n|$/));
  if (!/source ip/i.test(firstLine) || !/method/i.test(firstLine)) return null;
  const [titles, ...body] = readCsv(text);
  const at = Object.fromEntries(Object.entries(COLUMNS).map(([key, re]) => [key, titles.findIndex((t) => re.test(t.trim()))]));
  if ([at.date, at.method, at.id, at.src, at.dst].includes(-1)) return null;

  let rows = body.map((r) => ({ ...Object.fromEntries(Object.entries(at).map(([key, i]) => [key, r[i]?.trim() ?? ''])), t: timeIn(r[at.date]), row: titles.map((t, i) => [t, r[i] ?? '']) }))
    .filter((r) => /^(\d{3}|[A-Z]+)$/.test(r.method) && r.src && r.dst);
  if (rows.length > 1 && rows[0].t > rows.at(-1).t) rows.reverse(); // newest first; keeps same-millisecond rows in order
  if (rows.every((r) => r.t !== null)) rows = rows.sort((a, b) => a.t - b.t);

  const calls = new Map();
  const messages = rows.map((r) => {
    if (!calls.has(r.id)) calls.set(r.id, { caller: r.from, answered: false, hops: new Map() });
    return rebuild(r, calls.get(r.id));
  });
  return {
    messages, rtp: [],
    warnings: ['This is Homer\'s message list, without the messages themselves. Timing, direction and result codes are real. Codecs, stated reasons, logins and audio addresses are not in it, and replies were paired with requests by order.'],
  };
}

/** Works out which request a row belongs to, separately for each direction of each hop. */
function rebuild(r, call) {
  const hop = (src, dst) => {
    const key = `${src}>${dst}`;
    if (!call.hops.has(key)) call.hops.set(key, []);
    return call.hops.get(key);
  };
  const status = Number(r.method) || null;
  let request;
  if (status) {
    const sent = hop(r.dst, r.src).filter((q) => q.method !== 'ACK');
    const open = sent.filter((q) => !q.done);
    const invite = open.findLast((q) => q.method === 'INVITE');
    const other = open.findLast((q) => q.method !== 'INVITE');
    if (status < 200) request = invite ?? other;
    else if (status < 300) request = other ?? invite;
    else request = invite ?? other;
    request ??= sent.findLast((q) => q.method === 'INVITE' && !q.acked) ?? sent.at(-1) ?? { method: 'INVITE', cseq: 1 };
    if (status >= 200) request.done = true;
    if (request.method === 'INVITE' && status >= 200 && status < 300) call.answered = true;
  } else {
    const sent = hop(r.src, r.dst);
    const last = sent.findLast((q) => q.method === (r.method === 'ACK' || r.method === 'CANCEL' ? 'INVITE' : r.method));
    if (r.method === 'ACK') { if (last) last.acked = true; request = { method: 'ACK', cseq: last?.cseq ?? 1 }; }
    else if (r.method === 'CANCEL') { request = sent.findLast((q) => q.method === 'CANCEL' && !q.done) ?? { method: 'CANCEL', cseq: last?.cseq ?? 1 }; if (!sent.includes(request)) sent.push(request); }
    else if (last && !last.done) request = last; // no reply yet, so this is the same request sent again
    else { request = { method: r.method, cseq: sent.length + 1, inside: call.answered }; sent.push(request); }
  }
  const tag = (user) => (user === call.caller ? 'caller' : 'called');
  const early = request.method === 'INVITE' && !request.inside && !status;
  const start = status ? `SIP/2.0 ${status} ${PHRASE[status] ?? ''}`.trim() : `${r.method} sip:${r.to} SIP/2.0`;
  return {
    t: r.t, src: { ip: r.src, port: Number(r.srcPort) || null }, dst: { ip: r.dst, port: Number(r.dstPort) || null }, transport: '', listOnly: r.row,
    raw: [start, `From: <sip:${r.from}@list>;tag=${tag(r.from)}`, `To: <sip:${r.to}@list>${early ? '' : `;tag=${tag(r.to)}`}`, `Call-ID: ${r.id}`, `CSeq: ${request.cseq} ${request.method}`, ''].join('\n'),
  };
}
