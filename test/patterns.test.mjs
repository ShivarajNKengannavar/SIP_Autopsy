import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { readInput, buildCalls } from '../src/calls.js';
import { diagnose } from '../src/diagnose.js';
import { findPatterns, failureGroups, markCalls, chance } from '../src/patterns.js';

const X = { ip: '198.51.100.10', port: 5060 };
const sdp = (port) => `v=0\r\nc=IN IP4 ${X.ip}\r\nm=audio ${port} RTP/AVP 8\r\n`;
/** A call that connects and ends, or is refused with a 503. */
function entry(i, { ok = true, port = 40000, answerPort = 30000, gateway = '203.0.113.20', t = i * 60000 } = {}) {
  const Y = { ip: gateway, port: 5060 };
  const msg = (ms, from, start, cseq, body = '') => ({ t: t + ms, src: from, dst: from === X ? Y : X, transport: 'UDP', raw: [start, `Via: SIP/2.0/UDP h;branch=z${cseq}`, 'From: <sip:+15550100@h>;tag=a', `To: <sip:+155501${10 + i}@h>${/^(INVITE|SIP\/2.0 100)/.test(start) ? '' : ';tag=b'}`, `Call-ID: c${i}`, `CSeq: ${cseq}`, ...(body ? ['Content-Type: application/sdp'] : []), '', body].join('\r\n') });
  const steps = [msg(0, X, `INVITE sip:+155501${10 + i}@h SIP/2.0`, '1 INVITE', sdp(port))];
  if (ok) steps.push(msg(2000, Y, 'SIP/2.0 200 OK', '1 INVITE', sdp(answerPort)), msg(2020, X, 'ACK sip:b@h SIP/2.0', '1 ACK'), msg(20000, X, 'BYE sip:b@h SIP/2.0', '2 BYE'), msg(20020, Y, 'SIP/2.0 200 OK', '2 BYE'));
  else steps.push(msg(50, Y, 'SIP/2.0 503 Service Unavailable', '1 INVITE'), msg(70, X, 'ACK sip:b@h SIP/2.0', '1 ACK'));
  const [call] = buildCalls({ messages: steps });
  return { call, verdict: diagnose(call) };
}
const faults = (entries) => failureGroups(entries).find((g) => g.name === 'All faults').failed;

test('Fisher\'s exact test matches worked values', () => {
  assert.ok(Math.abs(chance(3, 4, 4, 8) - 17 / 70) < 1e-9); // the tea-tasting table
  assert.ok(Math.abs(chance(3, 3, 3, 6) - 1 / 20) < 1e-9);
});

test('sample: the bad gateway stands out and nothing else does', async () => {
  const buf = await readFile(new URL('../samples/thirty-calls.log', import.meta.url));
  const entries = buildCalls(await readInput(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length))).map((call) => ({ call, verdict: diagnose(call) }));
  const r = findPatterns(entries, faults(entries));
  const strong = r.patterns.filter((p) => p.strong);
  assert.equal(strong.length, 1);
  assert.deepEqual([strong[0].name, strong[0].value, strong[0].with, strong[0].without], ['Sent to', '203.0.113.22', { failed: 9, total: 10 }, { failed: 1, total: 20 }]);
});

test('silent calls marked by hand reveal the bad port range', () => {
  const entries = Array.from({ length: 53 }, (_, i) => entry(i, { t: ((i * 17) % 53) * 60000, answerPort: i < 33 ? 20000 + i * 200 : 10000 + i * 100 }));
  assert.equal(failureGroups(entries).length, 0); // the SIP itself looks healthy
  const { found, missing } = markCalls(entries, [...Array.from({ length: 32 }, (_, i) => `c${i}`), 'c40', 'nope'].join('\n'));
  assert.deepEqual([found.size, missing], [33, ['nope']]);
  const [top] = findPatterns(entries, found).patterns;
  assert.deepEqual([top.name, top.value, top.strong, top.with, top.without], ['Audio port in the answer', '20000 or higher', true, { failed: 32, total: 33 }, { failed: 1, total: 20 }]);
});

test('a fault that began at a certain time is found', () => {
  const entries = Array.from({ length: 24 }, (_, i) => entry(i, { ok: i < 12 }));
  const [top] = findPatterns(entries, faults(entries)).patterns;
  assert.equal(top.name, 'Start time');
  assert.match(top.value, /or later$/);
  assert.ok(top.strong);
});

test('two traits on the same calls are reported as one pattern', () => {
  const entries = Array.from({ length: 24 }, (_, i) => entry(i, { t: ((i * 7) % 24) * 60000, ok: i % 2 === 0, gateway: i % 2 ? '203.0.113.21' : '203.0.113.20', port: i % 2 ? 50000 : 40000 }));
  const strong = findPatterns(entries, faults(entries)).patterns.filter((p) => p.strong);
  assert.equal(strong.length, 1);
  assert.ok(strong[0].also.length >= 1);
});

test('random failures rarely look like a pattern, and few calls never do', () => {
  let seed = 7;
  const random = () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };
  let alarms = 0;
  for (let round = 0; round < 60; round++) {
    const entries = Array.from({ length: 40 }, (_, i) => entry(i, { ok: random() > 0.4, port: 40000 + Math.floor(random() * 9000), gateway: `203.0.113.${20 + Math.floor(random() * 4)}` }));
    if (findPatterns(entries, faults(entries)).patterns.some((p) => p.strong)) alarms++;
  }
  assert.ok(alarms <= 6, `${alarms} false alarms in 60 rounds`);
  const few = [0, 1, 2, 3, 4, 5].map((i) => entry(i, { ok: i > 2, gateway: i > 2 ? '203.0.113.20' : '203.0.113.21' }));
  assert.ok(findPatterns(few, faults(few)).patterns.every((p) => !p.strong));
});

test('with no good calls there is nothing to claim', () => {
  const entries = [0, 1, 2].map((i) => entry(i, { ok: false }));
  assert.deepEqual(findPatterns(entries, faults(entries)), { failed: 3, good: 0, left: 0, patterns: [] });
});
