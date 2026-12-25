// The short facts shown under the ladder: when, how long, who ended it, and what audio was offered.

import { audioOf, codecLabel } from './sip.js';
import { seconds } from './diagnose.js';

const isReply = (m) => !m.isRequest && m.cseqMethod === 'INVITE';

/** Which hosts are the two ends of the exchange, as far as this trace can see. */
export function rolesOf(call, key) {
  const roles = {};
  if (!['INVITE', 'REGISTER'].includes(call.kind)) return roles;
  const starts = call.messages.filter((m) => m.method === call.kind && (call.kind === 'REGISTER' || !m.to?.tag));
  if (!starts.length) return roles;
  const senders = new Set(starts.map((m) => key(m.src)));
  const [near, far] = call.kind === 'INVITE' ? ['Caller side', 'Called side'] : ['Device side', 'Server side'];
  roles[key(starts[0].src)] = near;
  for (const m of starts) if (!senders.has(key(m.dst))) roles[key(m.dst)] = far;
  return roles;
}

/** Returns [name, value, hint] rows. A value is text, or { codecs, agreed } for a codec list. A hint says how to fill a gap. */
export function summarise(call) {
  const msgs = call.messages;
  const invite = msgs.find((m) => m.method === 'INVITE' && !m.to?.tag);
  const facts = [];
  const add = (name, value, ...hint) => { if (value) facts.push([name, value, ...hint]); };
  const transports = [...new Set(msgs.map((m) => m.transport).filter(Boolean))].join(', ');
  if (call.kind !== 'INVITE' || !invite) {
    if (call.end > call.start) add('Whole exchange', seconds(call.end - call.start));
    add('Transport', transports);
    return facts;
  }
  const answer = msgs.find((m) => isReply(m) && m.status >= 200 && m.status < 300);
  const refusal = answer ? null : msgs.findLast((m) => isReply(m) && m.status >= 300);
  const bye = msgs.find((m) => m.method === 'BYE');
  const cancel = msgs.find((m) => m.method === 'CANCEL');

  if (answer) {
    add('Talk time', bye ? answer.t !== null && bye.t !== null && seconds(bye.t - answer.t) : 'Still open when the trace ends');
    if (bye) add('Ended by', bye.from?.tag === invite.from?.tag ? 'The caller' : 'The called side');
  } else if (cancel) add('Ended by', 'The caller, before an answer');
  else if (refusal) add('Ended by', `${refusal.src.name ?? refusal.src.ip}, with ${refusal.status}`);
  add('Transport', transports);
  if (call.listOnly) return facts;

  const offer = audioOf(invite.sdp);
  const reply = audioOf(answer?.sdp) ?? audioOf(refusal?.sdp);
  if (offer) add('Codecs offered', { codecs: offer.codecs.map(codecLabel), agreed: answer && reply ? reply.codecs.map(codecLabel) : [] });
  // A refusal may list what the far end supports. When it does not, the trace cannot tell, so say that.
  if (reply) add(answer ? 'Codecs accepted' : 'Far end supports', { codecs: reply.codecs.map(codecLabel), agreed: answer ? reply.codecs.map(codecLabel) : [] });
  else if (refusal && [488, 606].includes(refusal.status)) add('Far end supports', 'Not stated in its reply', 'To find out, open a call to this number that connected and read the codecs in its 200 OK.');
  return facts;
}
