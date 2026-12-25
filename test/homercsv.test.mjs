import test from 'node:test';
import assert from 'node:assert/strict';
import { readInput, buildCalls } from '../src/calls.js';
import { diagnose } from '../src/diagnose.js';

const [A, B] = ['192.0.2.10', '192.0.2.20'];
const csv = (rows) => `\uFEFF"Date","Destination IP","Dst Port","SIP From user","SIP Method","SIP To user","Session ID","Source IP","Src Port"\r\n${rows.map(([time, src, method, flip]) => [`2026-12-24 ${time} +0530`, src === A ? B : A, 5060, flip ? '200' : '100', method, flip ? '100' : '200', 'list@demo', src, 5060].map((v) => `"${v}"`).join(',')).join('\r\n')}`;
const run = async (rows) => {
  const parsed = await readInput(new TextEncoder().encode(csv(rows)).buffer);
  const [call] = buildCalls(parsed);
  return { parsed, call, d: diagnose(call) };
};
const ANSWERED = [['14:49:18.596', A, 'INVITE'], ['14:49:18.617', B, '100'], ['14:49:20.110', B, '183'], ['14:49:20.110', A, 'PRACK'], ['14:49:20.349', B, '200'], ['14:49:20.351', B, '180'], ['14:49:20.351', A, 'PRACK'], ['14:49:20.374', B, '200'],
  ['14:49:32.697', B, '200'], ['14:49:32.698', A, 'ACK'], ['14:51:43.667', B, 'BYE', true], ['14:51:43.667', A, '200', true]];

test('a 200 to PRACK is not mistaken for the answer, in either sort order', async () => {
  for (const rows of [ANSWERED, [...ANSWERED].reverse()]) {
    const { call, d, parsed } = await run(rows);
    assert.deepEqual(call.messages.filter((m) => m.status === 200).map((m) => m.cseqMethod), ['PRACK', 'PRACK', 'INVITE', 'BYE']);
    assert.equal(call.messages.filter((m) => m.retransmitOf !== undefined).length, 0);
    assert.match(d.summary, /answered after 14 s\. It lasted 131 s and was ended by the answering side/);
    assert.equal(call.start, Date.parse('2026-12-24T14:49:18.596+05:30'));
    assert.match(parsed.warnings[0], /without the messages/);
  }
});

test('missing ACK and cancel are still found from the list alone', async () => {
  const lost = await run([['10:00:00.000', A, 'INVITE'], ['10:00:01.000', B, '200'], ['10:00:01.500', B, '200'], ['10:00:02.500', B, '200'], ['10:00:33.000', B, 'BYE', true]]);
  assert.ok(lost.d.findings.some((f) => f.title === 'The ACK is missing'));
  const gone = await run([['10:00:00.000', A, 'INVITE'], ['10:00:01.000', B, '180'], ['10:00:20.000', A, 'CANCEL'], ['10:00:20.010', B, '200'], ['10:00:20.020', B, '487'], ['10:00:20.030', A, 'ACK']]);
  assert.equal(gone.d.label, 'Cancelled');
});

test('never claims things the list cannot show', async () => {
  const said = (d) => JSON.stringify([d.summary, d.findings]);
  assert.doesNotMatch(said((await run([['10:00:00.000', A, 'INVITE'], ['10:00:00.050', B, '488']])).d), /no audio offer|carried no/i);
  assert.doesNotMatch(said((await run([['10:00:00.000', A, 'INVITE'], ['10:00:00.050', B, '403']])).d), /password is not the cause/);
  const { d } = await run([['10:00:00.000', A, 'INVITE'], ['10:00:00.050', B, '407'], ['10:00:00.060', A, 'ACK'], ['10:00:00.070', A, 'INVITE'], ['10:00:00.090', B, '407']]);
  assert.match(d.headline, /login did not succeed/);
  assert.ok(d.findings.every((f) => f.certainty === 'suspected'));
});
