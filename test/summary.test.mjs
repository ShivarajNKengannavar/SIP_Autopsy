import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { readInput, buildCalls } from '../src/calls.js';
import { summarise, rolesOf } from '../src/summary.js';

const load = async (name) => {
  const b = await readFile(new URL(`../samples/${name}`, import.meta.url));
  return buildCalls(await readInput(b.buffer.slice(b.byteOffset, b.byteOffset + b.length)));
};

test('a refused codec offer never invents what the far end supports', async () => {
  const [call] = await load('488-codec-mismatch.log');
  const facts = Object.fromEntries(summarise(call));
  assert.deepEqual(facts['Codecs offered'], { codecs: ['G.729'], agreed: [] });
  assert.equal(facts['Far end supports'], 'Not stated in its reply');
  assert.match(summarise(call).find(([name]) => name === 'Far end supports')[2], /200 OK/, 'a gap comes with a next step');
  assert.equal(facts['Ended by'], '203.0.113.20, with 488');
  const refusal = call.messages.find((m) => m.status === 488);
  refusal.sdp = { media: [{ kind: 'audio', port: 0, codecs: ['PCMA'] }] };
  assert.deepEqual(Object.fromEntries(summarise(call))['Far end supports'].codecs, ['G.711 A-law (PCMA)']);
});

test('answered, cancelled and refused calls say who ended them', async () => {
  const calls = (await load('three-calls.log')).map((c) => Object.fromEntries(summarise(c)));
  assert.deepEqual(calls.map((f) => f['Ended by']), ['The caller', 'The caller, before an answer', '203.0.113.20, with 503']);
  assert.equal(calls[0]['Talk time'], '61 s');
});

test('only the two ends get a side, not the proxies between them', async () => {
  const [call] = await load('homer-silent-carrier.json');
  const roles = rolesOf(call, (e) => e.ip);
  assert.deepEqual(Object.values(roles).sort(), ['Called side', 'Caller side']);
  assert.ok(new Set(call.messages.flatMap((m) => [m.src.ip, m.dst.ip])).size > 2);
});
