import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { readInput, buildCalls } from '../src/calls.js';
import { diagnose } from '../src/diagnose.js';

const run = async (input) => {
  const b = Buffer.from(input);
  const parsed = await readInput(b.buffer.slice(b.byteOffset, b.byteOffset + b.length));
  const calls = buildCalls(parsed);
  return { parsed, calls, call: calls[0], d: calls[0] && diagnose(calls[0]) };
};
const sample = (name) => readFileSync(new URL(`../samples/${name}`, import.meta.url), 'utf8');

test('names the hop that went silent, and ignores packets captured twice', async () => {
  const { call, d } = await run(sample('homer-silent-carrier.json'));
  assert.equal(call.messages.length, 11);
  assert.equal(call.copies, 11);
  assert.equal(call.messages.filter((m) => m.retransmitOf !== undefined).length, 4);
  assert.equal(d.headline, '408: carrier never replied');
  assert.match(d.findings[0].detail, /core-proxy \(203\.0\.113\.30\) sent it the INVITE 5 times/);
  assert.equal(d.findings[0].certainty, 'suspected');
  assert.ok(!d.findings.some((f) => f.title === 'Where the refusal started')); // would point at the wrong host
});

test('a carrier limit in a Warning header beats the meaning of the status code', async () => {
  const { d } = await run(sample('homer-cps-limit.json'));
  assert.equal(d.headline, '406: the far end hit a call limit');
  assert.ok(d.findings.some((f) => f.title === 'Where the refusal started' && /^carrier \(192\.0\.2\.40\) sent the 406 first/.test(f.detail)));
});

test('table rows, one per line, with jsonb columns as objects or text', async () => {
  const { data: { messages } } = JSON.parse(sample('homer-cps-limit.json'));
  for (const wrap of [(x) => x, JSON.stringify]) {
    const rows = messages.map(({ raw, id, ...head }) => JSON.stringify({ id, protocol_header: wrap(head), data_header: wrap({ callid: 'x' }), raw }));
    assert.equal((await run(rows.join('\n'))).call.messages.length, 7);
  }
});

test('Homer text export, even when a message lost its closing blank line', async () => {
  const { data: { messages } } = JSON.parse(sample('homer-cps-limit.json'));
  const text = (end) => messages.map((m) => `proto:UDP ${new Date(m.timeSeconds * 1000 + m.timeUseconds / 1000).toISOString()}  ${m.srcIp}:${m.srcPort} ---> ${m.dstIp}:${m.dstPort}\r\n\r\n${end(m.raw)}\r\n`).join('');
  for (const end of [(r) => r, (r) => r.trimEnd()]) {
    const { call, d } = await run(text(end));
    assert.equal(call.messages.length, 7);
    assert.match(d.headline, /call limit/);
  }
});

test('a Homer list without message contents says what to do', async () => {
  const { parsed } = await run(JSON.stringify({ data: { calldata: [{ srcIp: '192.0.2.1', dstIp: '192.0.2.2', srcPort: 5060, dstPort: 5060, method: 'INVITE' }] } }));
  assert.match(parsed.warnings[0], /without their contents/);
});

test('HEP3 inside a capture uses the inner addresses and time', async () => {
  const { data: { messages: [m] } } = JSON.parse(sample('homer-cps-limit.json'));
  const chunk = (type, body) => { const h = Buffer.alloc(6); h.writeUInt16BE(type, 2); h.writeUInt16BE(6 + body.length, 4); return Buffer.concat([h, body]); };
  const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n); return b; };
  const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };
  const chunks = Buffer.concat([chunk(1, Buffer.from([2])), chunk(2, Buffer.from([17])), chunk(3, Buffer.from(m.srcIp.split('.'))), chunk(4, Buffer.from(m.dstIp.split('.'))), chunk(7, u16(5060)), chunk(8, u16(5062)), chunk(9, u32(1700000000)), chunk(10, u32(250000)), chunk(11, Buffer.from([1])), chunk(15, Buffer.from(m.raw))]);
  const hep = Buffer.concat([Buffer.from('HEP3'), u16(chunks.length + 6), chunks]);
  const udp = Buffer.concat([u16(40000), u16(9060), u16(hep.length + 8), u16(0), hep]);
  const ip = Buffer.alloc(20); ip[0] = 0x45; ip.writeUInt16BE(20 + udp.length, 2); ip[9] = 17; ip.set([10, 0, 0, 1], 12); ip.set([10, 0, 0, 2], 16);
  const len = ip.length + udp.length;
  const { call } = await run(Buffer.concat([u32(0xa1b2c3d4), u32(0), u32(0), u32(0), u32(65535), u32(101), u32(1), u32(0), u32(len), u32(len), ip, udp]));
  assert.deepEqual([call.messages[0].src.ip, call.messages[0].dst.port, call.start], [m.srcIp, 5062, 1700000000250]);
});

test('retransmissions seen twice are still counted once each; whole-second logs keep every repeat', () => {
  const raw = 'OPTIONS sip:h SIP/2.0\r\nVia: SIP/2.0/UDP h;branch=1\r\nCall-ID: c\r\nCSeq: 1 OPTIONS\r\n\r\n';
  const at = (times) => buildCalls({ messages: times.map((t) => ({ t, raw, src: { ip: '192.0.2.1', port: 5060 }, dst: { ip: '192.0.2.2', port: 5060 } })) })[0];
  assert.deepEqual([at([1, 9, 501, 512, 1501, 1509]).messages.length, at([1, 9, 501, 512, 1501, 1509]).copies], [3, 3]);
  assert.equal(at([1000, 1000, 2000]).messages.length, 3);
});

test('messages copied from the Homer screen, day first, with provisional replies and PRACK', async () => {
  const [A, B] = ['192.0.2.10', '192.0.2.20'];
  const say = (time, src, dst, start, cseq, flip) => `24/12/2026 ${time} +05:30: ${src}:5060 -> ${dst}:5060\n${start}\nVia: SIP/2.0/UDP ${src}:5060;branch=z${cseq.replace(' ', '')}\nFrom: <sip:${flip ? '200' : '100'}@h>;tag=${flip ? 'b' : 'a'}\nTo: <sip:${flip ? '100' : '200'}@h>${/^INVITE/.test(start) ? '' : `;tag=${flip ? 'a' : 'b'}`}\nCall-ID: pasted@demo\nCSeq: ${cseq}\n\n`;
  const { call, d } = await run([
    say('14:49:18.596', A, B, 'INVITE sip:200@h SIP/2.0', '10 INVITE'), say('14:49:18.700', B, A, 'SIP/2.0 100 Trying', '10 INVITE'),
    say('14:49:20.100', B, A, 'SIP/2.0 183 Session Progress', '10 INVITE'), say('14:49:20.120', A, B, 'PRACK sip:200@h SIP/2.0', '11 PRACK'), say('14:49:20.140', B, A, 'SIP/2.0 200 OK', '11 PRACK'),
    say('14:49:20.500', B, A, 'SIP/2.0 180 Ringing', '10 INVITE'), say('14:49:32.000', B, A, 'SIP/2.0 200 OK', '10 INVITE'), say('14:49:32.020', A, B, 'ACK sip:200@h SIP/2.0', '10 ACK'),
    say('14:51:43.000', B, A, 'BYE sip:100@h SIP/2.0', '1 BYE', true), say('14:51:43.010', A, B, 'SIP/2.0 200 OK', '1 BYE', true)].join('')); 
  assert.equal(call.start, Date.parse('2026-12-24T14:49:18.596+05:30'));
  assert.equal(d.headline, 'The call connected and ended normally');
  assert.match(d.summary, /answered after 13 s\. It lasted 131 s and was ended by the answering side/);
});
