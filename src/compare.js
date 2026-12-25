// Puts two calls side by side and separates differences worth checking from those any two calls have.

import { header, headerList, parseUri, audioOf, codecLabel, isPrivateIp } from './sip.js';
import { statedReasons, seconds } from './diagnose.js';

const NONE = 'none';
const nameOf = (m) => (m.isRequest ? m.method : `${m.status} ${m.reason}`.trim());
const is2xx = (m) => m.status >= 200 && m.status < 300;
const isReply = (m, method) => !m.isRequest && m.cseqMethod === method;

/** Describes how a number is written, so two different numbers can still be compared. */
export function numberFormat(user) {
  if (!user) return 'empty';
  const plain = user.replace(/[\s().-]/g, '');
  const m = /^(\+|00|0)?(\d+)$/.exec(plain);
  if (!m) return /^(anonymous|restricted|unknown|unavailable)$/i.test(plain) ? plain.toLowerCase() : 'a name, not a number';
  return `${m[1] ? `${m[1]} then ` : ''}${m[2].length} digits`;
}

// Headers that change on every call, or that have a row of their own.
const SKIP = new Set(['via', 'from', 'to', 'call-id', 'cseq', 'contact', 'content-length', 'content-type', 'date', 'timestamp', 'authorization', 'proxy-authorization', 'route', 'record-route', 'max-forwards', 'p-asserted-identity', 'identity']);
const LISTS = new Set(['allow', 'supported', 'accept', 'require', 'allow-events']);

/** Hides numbers and per-call IDs inside a header value, leaving what should match between calls. */
function normal(key, value) {
  if (LISTS.has(key)) return value.toLowerCase().split(/[\s,]+/).filter(Boolean).sort().join();
  return value.replace(/\+?\b\d{7,15}\b/g, (n) => numberFormat(n)).replace(/[\w-]{12,}/g, (t) => (/\d/.test(t) ? 'id' : t));
}

/** Everything about a call that can be compared. `value` is shown, `match` decides whether two calls agree. */
export function traits(call) {
  const msgs = call.messages.filter((m) => m.retransmitOf === undefined);
  const start = msgs.find((m) => m.method === call.kind) ?? msgs.find((m) => m.isRequest) ?? msgs[0];
  const later = msgs.filter((m) => m.index > start.index);
  const reply = later.find((m) => isReply(m, start.method));
  const final = later.find((m) => isReply(m, start.method) && is2xx(m)) ?? later.findLast((m) => isReply(m, start.method) && m.status >= 300);
  const challenge = later.find((m) => isReply(m, start.method) && [401, 407].includes(m.status));
  const bye = later.find((m) => m.method === 'BYE');
  const gap = (a, b) => (a && b && a.t !== null && b.t !== null ? b.t - a.t : null);
  const out = new Map();
  const add = (name, value, { match = value, usual = false, ms = null } = {}) => out.set(name, { value: value || null, match, usual, ms });
  const time = (name, ms, usual) => add(name, ms === null ? null : seconds(ms), { ms, usual });

  add('Caller ID format', numberFormat(start.from?.user));
  add('Called number format', numberFormat(start.to?.user));
  add('Sent from', start.src.ip);
  add('Sent to', start.dst.ip);
  add('Transport', start.transport);
  if (!call.listOnly) {
    const dialled = parseUri(start.uri);
    if (start.isRequest) {
      add('Dialled number format', numberFormat(dialled.user));
      add('Dialled host', dialled.host);
    }
    const identity = headerList(start, 'p-asserted-identity').map((v) => numberFormat(parseUri(/<([^>]+)>/.exec(v)?.[1] ?? v).user)).join(', ');
    add('Asserted identity format', identity || 'not sent');
    add('Login', challenge ? (later.some((m) => m.index > challenge.index && (header(m, 'authorization') || header(m, 'proxy-authorization'))) ? 'asked for, and sent' : 'asked for, never sent') : 'not asked for');
  }

  if (!call.listOnly && call.kind === 'INVITE') {
    const offer = audioOf(start.sdp);
    const answer = later.find((m) => isReply(m, 'INVITE') && m.status < 300 && audioOf(m.sdp));
    add('Codecs offered', offer ? offer.codecs.map(codecLabel).join(', ') : 'no audio offer');
    if (offer) {
      add('Keypad tones', offer.dtmf ? 'sent as events' : 'events not offered');
      add('Encryption', offer.secure ? 'encrypted audio (SRTP)' : 'plain audio (RTP)');
      add('Audio direction', offer.dir);
      add('Packet time', offer.ptime ? `${offer.ptime} ms` : 'not stated');
      const place = offer.addr === start.src.ip ? 'same as the sender' : isPrivateIp(offer.addr) ? 'private, not the sender' : 'public, not the sender';
      add('Audio address offered', `${offer.addr} (${place})`, { match: place });
      add('Audio port offered', String(offer.port), { usual: true });
    }
    const agreed = answer && audioOf(answer.sdp);
    add('Codec in the answer', agreed ? agreed.codecs.map(codecLabel).join(', ') : null);
    add('Audio port in the answer', agreed ? String(agreed.port) : null, { usual: true });
    if (call.media.length) {
      const heard = (toCaller) => (call.media.some((f) => f.toCaller === toCaller) ? 'audio seen' : 'no audio seen');
      add('Audio to the caller', heard(true));
      add('Audio to the called side', heard(false));
    }
  }

  add('Final reply came from', final?.src.ip);
  if (!call.listOnly) {
    add('Software that gave the final reply', final && (header(final, 'server') ?? header(final, 'user-agent')));
    add('Reason given', final && statedReasons(final).join('; '));
    for (const key of new Set(start.headers.map((h) => h.key))) {
      if (SKIP.has(key)) continue;
      const value = start.headers.filter((h) => h.key === key).map((h) => h.value).join(', ');
      add(`Header ${start.headers.find((h) => h.key === key).name}`, value, { match: normal(key, value) });
    }
  }
  time('Time to the first reply', gap(start, reply));
  time('Time to the final reply', gap(start, final), true); // people answer when they like, and refusals are quicker
  time('Connected for', final && is2xx(final) ? gap(final, bye) : null, true);
  add('Caller ID', start.from?.user, { usual: true });
  add('Called number', start.to?.user, { usual: true });
  return out;
}

/** Ordinary jitter is not a difference: it takes twice as long and at least half a second. */
const slower = (a, b) => Math.abs(a - b) >= 500 && Math.max(a, b) >= 2 * Math.min(a, b);

function split(a, b) {
  const list = (call) => call.messages.filter((m) => m.retransmitOf === undefined);
  const key = (m) => (m.isRequest ? m.method : `${m.status} ${m.cseqMethod}`);
  const [x, y] = [list(a), list(b)];
  let i = 0;
  while (i < x.length && i < y.length && key(x[i]) === key(y[i])) i++;
  if (i === x.length && i === y.length) return 'Both calls have the same messages in the same order.';
  const say = (m) => (m ? `"${nameOf(m)}"` : 'nothing more');
  const both = i ? `The calls match up to "${nameOf(x[i - 1])}". Then` : 'The calls differ from the first message:';
  return `${both} this call has ${say(x[i])} and the other has ${say(y[i])}.`;
}

export function compare(a, b) {
  const [x, y] = [traits(a), traits(b)];
  const result = { split: split(a, b), check: [], usual: [], same: [], limited: a.listOnly || b.listOnly };
  for (const name of new Set([...x.keys(), ...y.keys()])) {
    const isHeader = name.startsWith('Header ');
    if (isHeader && result.limited) continue;
    const absent = { value: isHeader ? 'not sent' : null, match: null, usual: false, ms: null };
    const [p, q] = [x.get(name) ?? absent, y.get(name) ?? absent];
    if (p.value === null && q.value === null) continue;
    const row = { name, a: p.value ?? NONE, b: q.value ?? NONE };
    const timed = p.ms !== null && q.ms !== null;
    if (timed ? !slower(p.ms, q.ms) && !p.usual : p.match === q.match) result.same.push(row);
    // A failed call has no answer or talk time, so a missing value says nothing beyond the result itself.
    else if (p.usual || q.usual || p.value === null || q.value === null) result.usual.push(row);
    else result.check.push(row);
  }
  return result;
}

/** The most useful call to compare with: a different result, then the same kind and the same route. */
export function bestMatch(entry, entries) {
  const score = ({ call, verdict }) => {
    const mine = entry.call;
    return (call.kind === mine.kind ? 8 : 0) + ((verdict.status === 'good') !== (entry.verdict.status === 'good') ? 4 : 0)
      + (call.messages[0].dst.ip === mine.messages[0].dst.ip ? 2 : 0) + (call.from === mine.from || call.to === mine.to ? 1 : 0);
  };
  return entries.filter((e) => e !== entry).reduce((best, e) => (!best || score(e) > score(best) ? e : best), null);
}
