// Turns raw messages from any source into calls grouped by Call-ID.

import { parseSip, audioOf } from './sip.js';
import { extract, isCapture } from './pcap.js';
import { parseText } from './textlog.js';
import { parseHomer } from './homer.js';
import { parseHomerCsv } from './homercsv.js';

export async function readInput(buf) {
  const head = new Uint8Array(buf, 0, Math.min(2, buf.byteLength));
  if (head[0] === 0x1f && head[1] === 0x8b) {
    buf = await new Response(new Blob([buf]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();
  }
  if (isCapture(buf)) return extract(buf);
  const text = new TextDecoder().decode(buf);
  return parseHomer(text) ?? parseHomerCsv(text) ?? parseText(text);
}

// Homer and mirrored ports often record one packet at both ends of a hop. SIP never resends within 500 ms, so a
// quicker repeat is a copy. Logs that only have whole seconds cannot be judged this way.
const COPY_MS = 250;
const isCopy = (a, b) => a !== null && b !== null && b - a < COPY_MS && !(a % 1000 === 0 && b % 1000 === 0);

const at = (e) => `${e.ip}:${e.port ?? ''}`;

export function buildCalls({ messages, rtp = [] }) {
  const calls = new Map();
  for (const m of messages) {
    const sip = parseSip(m.raw);
    if (!sip) continue;
    const msg = { ...sip, t: m.t, src: m.src, dst: m.dst, transport: m.transport, clockOnly: m.clockOnly, listOnly: m.listOnly };
    const id = sip.callId || '(no Call-ID)';
    if (!calls.has(id)) calls.set(id, { id, messages: [], seen: new Map(), copies: 0 });
    const call = calls.get(id);
    const key = [at(m.src), at(m.dst), sip.startLine, sip.cseq, sip.cseqMethod, sip.branch, sip.to?.tag].join('|');
    const before = call.seen.get(key);
    if (before) {
      const copy = isCopy(before.last, m.t);
      before.last = m.t;
      if (copy) { call.copies++; continue; }
      msg.retransmitOf = before.index;
    } else call.seen.set(key, { index: call.messages.length, last: m.t });
    msg.index = call.messages.length;
    call.messages.push(msg);
  }

  return [...calls.values()].map(({ id, messages: list, copies }) => {
    const first = list.find((m) => m.isRequest) ?? list[0];
    const times = list.map((m) => m.t).filter((t) => t !== null);
    const call = {
      id, messages: list, copies, listOnly: list.some((m) => m.listOnly),
      kind: list.some((m) => m.cseqMethod === 'INVITE') ? 'INVITE' : first.cseqMethod,
      from: first.from?.user || first.from?.host || '?', to: first.to?.user || first.to?.host || '?',
      start: times.length ? Math.min(...times) : null, end: times.length ? Math.max(...times) : null,
    };
    call.media = matchMedia(call, rtp);
    return call;
  });
}

/** Links RTP streams to a call through the addresses its SDP advertised. */
function matchMedia(call, rtp) {
  const caller = new Set();
  const callee = new Set();
  const invite = call.messages.find((m) => m.method === 'INVITE');
  for (const m of call.messages) {
    const audio = audioOf(m.sdp);
    if (!audio || !audio.port) continue;
    const fromCaller = m.isRequest ? m.from?.tag === invite?.from?.tag : m.from?.tag !== invite?.from?.tag;
    (fromCaller ? caller : callee).add(`${audio.addr}:${audio.port}`);
  }
  // Audio can start long after the last SIP message, so only a finished call has an upper time limit.
  const over = call.messages.some((m) => m.method === 'BYE' || (m.cseqMethod === 'INVITE' && m.status >= 300 && ![401, 407].includes(m.status)));
  const until = over ? call.end + 5000 : Infinity;
  const streams = [];
  for (const f of rtp) {
    if (call.start !== null && (f.last < call.start || f.first > until)) continue;
    const [s, d] = [at(f.src), at(f.dst)];
    if (caller.has(d) || callee.has(s)) streams.push({ ...f, toCaller: true });
    else if (callee.has(d) || caller.has(s)) streams.push({ ...f, toCaller: false });
  }
  return streams;
}
