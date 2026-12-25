import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readInput, buildCalls } from '../src/calls.js';
import { phases } from '../src/phases.js';

const load = async (name) => {
  const b = readFileSync(new URL(`../samples/${name}`, import.meta.url));
  return buildCalls(await readInput(b.buffer.slice(b.byteOffset, b.byteOffset + b.length))).map((c) => phases(c).map((p) => [p.name, Math.round(p.ms)]));
};

test('phases of answered, cancelled, refused and unanswered calls', async () => {
  assert.deepEqual(await load('three-calls.log'), [
    [['Setup', 700], ['Ringing', 3600], ['Connected', 60700]],
    [['Setup', 1000], ['Ringing, then 487', 24020]],
    [['Setup, then 503', 30]],
  ]);
  assert.deepEqual(await load('no-response.log'), [[['Waiting', 31500]]]);
});
