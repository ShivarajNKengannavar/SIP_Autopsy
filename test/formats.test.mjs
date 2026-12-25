import test from 'node:test';
import assert from 'node:assert/strict';
import { readInput, buildCalls } from '../src/calls.js';
import { diagnose } from '../src/diagnose.js';
import { LOCAL } from '../src/textlog.js';

const INVITE = ['INVITE sip:200@203.0.113.20 SIP/2.0', 'Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bKx', 'f: <sip:100@198.51.100.10>;tag=a',
  't: <sip:200@203.0.113.20>', 'i: abc@demo', 'CSeq: 1 INVITE', 'c: application/sdp', 'l: 92', '',
  'v=0', 'o=- 1 1 IN IP4 198.51.100.10', 's=-', 'c=IN IP4 198.51.100.10', 't=0 0', 'm=audio 4000 RTP/AVP 0'];
const REPLY = ['SIP/2.0 488 Not Acceptable Here', 'Via: SIP/2.0/UDP 198.51.100.10:5060;branch=z9hG4bKx', 'From: <sip:100@198.51.100.10>;tag=a',
  'To: <sip:200@203.0.113.20>;tag=b', 'Call-ID: abc@demo', 'CSeq: 1 INVITE', 'Content-Length: 0', ''];

const bytes = (s) => new TextEncoder().encode(s);
const run = async (input) => {
  const b = typeof input === 'string' ? bytes(input) : new Uint8Array(input);
  const calls = buildCalls(await readInput(b.buffer.slice(b.byteOffset, b.byteOffset + b.length)));
  return { calls, call: calls[0], d: calls[0] && diagnose(calls[0]) };
};
function check({ calls, call }, src = '198.51.100.10', dst = '203.0.113.20') {
  assert.equal(calls.length, 1);
  assert.deepEqual(call.messages.map((m) => m.method ?? m.status), ['INVITE', 488]);
  assert.deepEqual([call.messages[0].src.ip, call.messages[0].dst.ip, call.messages[1].src.ip, call.messages[1].dst.ip], [src, dst, dst, src]);
  assert.deepEqual(call.messages[0].sdp.media[0].codecs, ['PCMU']);
}

test('pasted messages with no addresses, and an unexplained 488 stays "suspected"', async () => {
  const r = await run([...INVITE, '', ...REPLY].join('\n'));
  check(r);
  assert.equal(r.d.findings.find((f) => /codec/i.test(f.title)).certainty, 'suspected');
});

test('Asterisk PJSIP logger', async () => {
  const r = await run(['[2026-01-15 10:30:00.100] VERBOSE[1] res_pjsip_logger.c: <--- Received SIP request (500 bytes) from UDP:198.51.100.10:5060 --->', ...INVITE, '',
    '[2026-01-15 10:30:00.150] VERBOSE[1] res_pjsip_logger.c: <--- Transmitting SIP response (300 bytes) to UDP:198.51.100.10:5060 --->', ...REPLY, ''].join('\n'));
  check(r, '198.51.100.10', LOCAL);
  assert.equal(r.call.end - r.call.start, 50);
});

test('FreeSWITCH sofia trace, indented', async () => {
  const box = (head, l) => [head, `   ${'-'.repeat(60)}`, ...l.map((x) => `   ${x}`), `   ${'-'.repeat(60)}`];
  const r = await run([...box('recv 500 bytes from udp/[198.51.100.10]:5060 at 10:30:00.100000:', INVITE), ...box('send 300 bytes to udp/[198.51.100.10]:5060 at 10:30:00.150000:', REPLY)].join('\n'));
  check(r, '198.51.100.10', LOCAL);
  assert.equal(Math.round(r.call.end - r.call.start), 50);
});

test('ngrep byline output', async () => {
  const dots = (l) => l.map((x) => `${x}.`);
  const r = await run(['U 2026/01/15 10:30:00.100000 198.51.100.10:5060 -> 203.0.113.20:5060', ...dots(INVITE), '', 'U 2026/01/15 10:30:00.150000 203.0.113.20:5060 -> 198.51.100.10:5060', ...dots(REPLY)].join('\n'));
  check(r);
});

test('JSON log lines with escaped line breaks', async () => {
  const line = (time, dir, l) => JSON.stringify({ time, msg: `${dir} ${l.join('\r\n')}` });
  check(await run([line('2026-01-15T10:30:00.100Z', '198.51.100.10:5060 -> 203.0.113.20:5060', INVITE), line('2026-01-15T10:30:00.150Z', '203.0.113.20:5060 -> 198.51.100.10:5060', REPLY)].join('\n')));
});

test('text without SIP gives no calls', async () => {
  assert.equal((await run('INVITE me to lunch\nSIP/2.0 is a protocol\n')).calls.length, 0);
});

// ---- captures ----
const wire = (l) => { const [h, b] = l.join('\r\n').split('\r\n\r\n'); return Buffer.from(`${h.replace(/^l: \d+$/m, `l: ${(b ?? '').length}`)}\r\n\r\n${b ?? ''}`); };
const SRC = [198, 51, 100, 10];
const DST = [203, 0, 113, 20];
const ports = (a, b, len) => { const h = Buffer.alloc(8); h.writeUInt16BE(a, 0); h.writeUInt16BE(b, 2); h.writeUInt16BE(len + 8, 4); return h; };
const udp = (data) => Buffer.concat([ports(5060, 5060, data.length), data]);
const tcpSeg = (seq, data, syn = 0) => { const h = Buffer.alloc(20); h.writeUInt16BE(5060, 0); h.writeUInt16BE(5060, 2); h.writeUInt32BE(seq >>> 0, 4); h[12] = 0x50; h[13] = syn ? 2 : 16; return Buffer.concat([h, data]); };
const ip4 = (src, dst, proto, data, { id = 1, offset = 0, more = false } = {}) => {
  const h = Buffer.alloc(20); h[0] = 0x45; h.writeUInt16BE(20 + data.length, 2); h.writeUInt16BE(id, 4); h.writeUInt16BE((more ? 0x2000 : 0) | (offset / 8), 6); h[9] = proto; h.set(src, 12); h.set(dst, 16);
  return Buffer.concat([h, data]);
};
const pcap = (link, packets) => {
  const h = Buffer.alloc(24); h.writeUInt32BE(0xa1b2c3d4, 0); h.writeUInt32BE(65535, 16); h.writeUInt32BE(link, 20);
  return Buffer.concat([h, ...packets.flatMap((p, i) => { const r = Buffer.alloc(16); r.writeUInt32BE(1000 + i, 0); r.writeUInt32BE(p.length, 8); r.writeUInt32BE(p.length, 12); return [r, p]; })]);
};

test('raw IP capture, big-endian, with a fragmented INVITE arriving out of order', async () => {
  const d = udp(wire(INVITE));
  check(await run(pcap(101, [ip4(SRC, DST, 17, d.subarray(160), { offset: 160 }), ip4(SRC, DST, 17, d.subarray(0, 160), { more: true }), ip4(DST, SRC, 17, udp(wire(REPLY)), { id: 2 })])));
});

test('TCP: split mid-header, out of order, retransmitted, sequence wrap, back-to-back messages', async () => {
  const d = Buffer.concat([wire(INVITE), wire(INVITE.map((l) => l.replace('abc@demo', 'second@demo')))]);
  const isn = 0xffffffff - 50;
  const seg = (a, b) => ip4(SRC, DST, 6, tcpSeg(isn + 1 + a, d.subarray(a, b)));
  const r = await run(pcap(101, [ip4(SRC, DST, 6, tcpSeg(isn, Buffer.alloc(0), 1)), seg(0, 100), seg(200, d.length), seg(100, 200), seg(100, 200), ip4(DST, SRC, 6, tcpSeg(1, wire(REPLY)))]));
  assert.equal(r.calls.length, 2);
  assert.deepEqual(r.calls.map((c) => c.messages[0].sdp.media[0].codecs[0]), ['PCMU', 'PCMU']);
});

test('pcapng with nanosecond clock, VLAN tag and IPv6', async () => {
  const block = (type, body) => { const n = 12 + body.length; const b = Buffer.alloc(n); b.writeUInt32LE(type, 0); b.writeUInt32LE(n, 4); body.copy(b, 8); b.writeUInt32LE(n, n - 4); return b; };
  const shb = Buffer.alloc(16, 0xff); shb.writeUInt32LE(0x1a2b3c4d, 0); shb.writeUInt32LE(1, 4);
  const idb = Buffer.from([1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]);
  const epb = (ns, src, dst, l) => {
    const data = udp(wire(l));
    const f = Buffer.alloc(58); f.writeUInt16BE(0x8100, 12); f.writeUInt16BE(0x86dd, 16); f[18] = 0x60; f.writeUInt16BE(data.length, 22); f[24] = 17;
    f.set([0x20, 0x01, 0x0d, 0xb8], 26); f[41] = src; f.set([0x20, 0x01, 0x0d, 0xb8], 42); f[57] = dst;
    const p = Buffer.concat([f, data]);
    const h = Buffer.alloc(20 + Math.ceil(p.length / 4) * 4); h.writeUInt32LE(Number(ns >> 32n), 4); h.writeUInt32LE(Number(ns & 0xffffffffn), 8); h.writeUInt32LE(p.length, 12); h.writeUInt32LE(p.length, 16); p.copy(h, 20);
    return block(6, h);
  };
  const t = 1768453200n * 1000000000n;
  const r = await run(Buffer.concat([block(0x0a0d0d0a, shb), block(1, idb), epb(t, 1, 2, INVITE), epb(t + 50000000n, 2, 1, REPLY)]));
  check(r, '2001:db8::1', '2001:db8::2');
  assert.equal(Math.round(r.call.end - r.call.start), 50);
});

test('a truncated file does not throw', async () => {
  const full = pcap(101, [ip4(SRC, DST, 17, udp(wire(INVITE))), ip4(DST, SRC, 17, udp(wire(REPLY)))]);
  for (let n = 24; n < full.length; n += 7) await run(full.subarray(0, n));
});
