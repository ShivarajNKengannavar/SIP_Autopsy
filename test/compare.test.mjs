import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { readInput, buildCalls } from '../src/calls.js';
import { diagnose } from '../src/diagnose.js';
import { compare, bestMatch, numberFormat } from '../src/compare.js';

const [X, Y] = [{ ip: '198.51.100.10', port: 5060 }, { ip: '203.0.113.20', port: 5060 }];
const sdp = (port, fmts) => `v=0\r\nc=IN IP4 ${X.ip}\r\nm=audio ${port} RTP/AVP ${fmts}\r\n`;
/** One call: [ms, direction, start line, CSeq, body]. */
const call = (id, steps, { from = '+15550100', extra = [] } = {}) => buildCalls({ messages: steps.map(([t, way, start, cseq, body = '']) => ({
  t, src: way === '>' ? X : Y, dst: way === '>' ? Y : X, transport: 'UDP',
  raw: [start, `Via: SIP/2.0/UDP h;branch=z${id}${cseq}`, `From: <sip:${from}@h>;tag=a`, `To: <sip:+15550199@h>${way === '<' ? ';tag=b' : ''}`, `Call-ID: ${id}`, `CSeq: ${cseq}`, ...extra, ...(body ? ['Content-Type: application/sdp'] : []), '', body].join('\r\n'),
})) })[0];
const invite = (body) => [0, '>', 'INVITE sip:+15550199@h SIP/2.0', '1 INVITE', body];
const names = (rows) => rows.map((r) => r.name);

test('sample: the only difference worth checking is how the caller ID is written', async () => {
  const buf = await readFile(new URL('../samples/one-works-one-fails.log', import.meta.url));
  const entries = buildCalls(await readInput(buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.length))).map((c) => ({ call: c, verdict: diagnose(c) }));
  const bad = entries.find((e) => e.verdict.status === 'bad');
  const d = compare(bad.call, bestMatch(bad, entries).call);
  assert.deepEqual(d.check, [{ name: 'Caller ID format', a: '0 then 7 digits', b: '+ then 8 digits' }]);
  assert.match(d.split, /match up to "100 Trying"\. Then this call has "403 Forbidden" and the other has "180 Ringing"/);
  assert.ok(names(d.usual).includes('Audio port offered'));
});

test('ports, per-call IDs, numbers and small timing changes are not flagged', () => {
  const make = (id, port, ms, tail) => call(id, [invite(sdp(port, '8 0')), [ms, '<', 'SIP/2.0 486 Busy Here', '1 INVITE']], { extra: [`X-Trace: 9f8e7d6c5b4a${tail}`, `X-Dialled: +1555010${tail}`, tail === '11' ? 'Allow: INVITE, ACK' : 'Allow: ACK,INVITE'] });
  assert.deepEqual(compare(make('one', 40000, 300, '11'), make('two', 41000, 420, '22')).check, []);
});

test('codecs, headers and slow replies are flagged', () => {
  const a = call('one', [invite(sdp(40000, '18')), [5000, '<', 'SIP/2.0 488 Not Acceptable Here', '1 INVITE']], { extra: ['Session-Expires: 90'] });
  const b = call('two', [invite(sdp(40000, '8 18')), [200, '<', 'SIP/2.0 200 OK', '1 INVITE', sdp(30000, '8')]], { extra: ['Session-Expires: 1800', 'X-Plan: gold'] });
  const d = compare(a, b);
  assert.deepEqual(names(d.check), ['Codecs offered', 'Header Session-Expires', 'Time to the first reply', 'Header X-Plan']);
  assert.deepEqual(d.check.at(-1), { name: 'Header X-Plan', a: 'not sent', b: 'gold' });
  assert.ok(names(d.usual).includes('Codec in the answer'));
});

test('a message list is never compared on contents it does not have', async () => {
  const csv = '"Date","Destination IP","Dst Port","SIP From user","SIP Method","SIP To user","Session ID","Source IP","Src Port"\n"2026-12-24 10:00:00.000 +0530","203.0.113.20","5060","+15550100","INVITE","+15550199","list","198.51.100.10","5060"\n';
  const [listed] = buildCalls(await readInput(new TextEncoder().encode(csv).buffer));
  const d = compare(listed, call('one', [invite(sdp(40000, '8'))], { extra: ['User-Agent: demo'] }));
  assert.equal(d.limited, true);
  assert.deepEqual(d.check, []);
});

test('number formats', () => {
  assert.deepEqual(['+15550100', '0015550100', '05550100', '5550100', 'anonymous', 'alice', ''].map(numberFormat),
    ['+ then 8 digits', '00 then 8 digits', '0 then 7 digits', '7 digits', 'anonymous', 'a name, not a number', 'empty']);
});
