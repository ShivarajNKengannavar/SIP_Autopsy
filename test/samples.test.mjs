import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readInput, buildCalls } from '../src/calls.js';
import { diagnose } from '../src/diagnose.js';

async function load(name) {
  const b = readFileSync(new URL(`../samples/${name}`, import.meta.url));
  const calls = buildCalls(await readInput(b.buffer.slice(b.byteOffset, b.byteOffset + b.length)));
  return calls.map((call) => ({ call, d: diagnose(call) }));
}
const has = (d, title, certainty) => assert.ok(d.findings.some((f) => title.test(f.title) && (!certainty || f.certainty === certainty)), `${title} not in ${JSON.stringify(d.findings.map((f) => f.title))}`);

test('488 with Warning 305 is a proven codec mismatch', async () => {
  const [{ call, d }] = await load('488-codec-mismatch.log');
  assert.equal(call.messages.length, 4);
  assert.match(d.headline, /^488: the two sides could not agree on audio/);
  assert.match(d.summary, /G\.729/);
  has(d, /^No codec in common/, 'proven');
});

test('missing ACK explains the 32 second drop and blames the private Contact', async () => {
  const [{ d }] = await load('missing-ack-32s-drop.log');
  assert.equal(d.status, 'bad');
  const f = d.findings.find((x) => x.title === 'The ACK is missing');
  assert.match(f.detail, /repeated it 10 time/);
  assert.match(f.fix, /10\.0\.0\.5/);
  assert.match(d.summary, /32 s and was ended by the answering side/);
});

test('second 407 means the credentials were rejected', async () => {
  const [{ d }] = await load('407-wrong-password.log');
  assert.match(d.headline, /login was rejected/);
  assert.match(d.summary, /trunk-42/);
});

test('unanswered INVITE is a reachability problem', async () => {
  const [{ d }] = await load('no-response.log');
  assert.equal(d.label, 'No response');
  assert.match(d.findings[0].detail, /7 times over 32 s/);
});

test('calls in one log are separated and judged one by one', async () => {
  const all = await load('three-calls.log');
  assert.deepEqual(all.map((x) => x.d.label), ['Connected', 'Cancelled', 'Failed']);
  assert.match(all[1].d.summary, /25 s after the INVITE/);
  assert.match(all[2].d.summary, /cause 34: no channel available/);
});

test('capture with RTP one way reports one-way audio', async () => {
  const [{ call, d }] = await load('one-way-audio.pcap');
  assert.equal(call.media[0].packets, 390);
  assert.equal(call.media[0].lost, 0);
  has(d, /^One-way audio/, 'suspected');
  has(d, /caller advertised a private audio address/);
});
