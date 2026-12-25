// Splits an INVITE call into the stretches of time a person would recognise.

export function phases(call) {
  const msgs = call.messages;
  const invite = msgs.find((m) => m.method === 'INVITE');
  if (call.kind !== 'INVITE' || !invite || invite.t === null) return [];
  const after = (test) => msgs.find((m) => m.index > invite.index && m.t !== null && test(m));
  const reply = (m) => !m.isRequest && m.cseqMethod === 'INVITE';
  const ringing = after((m) => reply(m) && m.status > 100 && m.status < 200);
  const answer = after((m) => reply(m) && m.status >= 200 && m.status < 300);
  const refused = msgs.findLast((m) => reply(m) && m.status >= 300 && m.t !== null);
  const bye = after((m) => m.method === 'BYE');
  const settled = answer ?? refused;
  const settledAt = settled?.t ?? call.end;

  const out = [];
  const add = (name, tone, from, to) => { if (to > from) out.push({ name, tone, ms: to - from }); };
  const rang = ringing && ringing.t < settledAt ? ringing : null;
  // The stretch that ends in a refusal says so and wears its colour, so it cannot be read as progress.
  const failed = !answer && refused;
  const last = (name, tone) => (failed ? [`${name}, then ${refused.status}`, refused.status === 487 ? 'brown' : 'red'] : [name, tone]);
  if (rang) {
    add('Setup', 'blue', invite.t, rang.t);
    add(...last(rang.status === 180 ? 'Ringing' : 'Progress', 'slate'), rang.t, settledAt);
  } else add(...(settled ? last('Setup', 'blue') : ['Waiting', 'red']), invite.t, settledAt);
  if (answer) add('Connected', 'green', answer.t, bye?.t ?? Math.max(call.end, ...call.media.map((f) => f.last)));
  return out;
}
