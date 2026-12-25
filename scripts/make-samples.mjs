// Writes the demo traces in samples/. Every address and number is fictional (RFC 5737 ranges).
import { writeFileSync } from 'node:fs';

const A = '198.51.100.10';
const B = '203.0.113.20';
const T0 = new Date(2026, 0, 15, 10, 30, 0).getTime();
const CRLF = '\r\n';

const sdp = (ip, port, codecs, { proto = 'RTP/AVP' } = {}) => {
  const names = { 0: 'PCMU/8000', 8: 'PCMA/8000', 18: 'G729/8000', 9: 'G722/8000', 111: 'opus/48000/2', 101: 'telephone-event/8000' };
  return ['v=0', `o=- 1 1 IN IP4 ${ip}`, 's=-', `c=IN IP4 ${ip}`, 't=0 0', `m=audio ${port} ${proto} ${codecs.join(' ')}`,
    ...codecs.map((c) => `a=rtpmap:${c} ${names[c]}`), 'a=ptime:20', 'a=sendrecv', ''].join(CRLF);
};

/** A small two-party call script. a() sends from the caller, b() from the called side. */
function script(callId, { from = '+15550100', to = '+15550199' } = {}) {
  const out = [];
  const build = (start, cseq, toTag, extra, body, contact) => [
    start, `Via: SIP/2.0/UDP ${A}:5060;branch=z9hG4bK-${callId.slice(0, 4)}-${cseq.replace(' ', '')};rport`, 'Max-Forwards: 70',
    `From: "Demo" <sip:${from}@${A}>;tag=caller1`, `To: <sip:${to}@${B}>${toTag ? ';tag=callee1' : ''}`,
    `Call-ID: ${callId}`, `CSeq: ${cseq}`, `Contact: <sip:${contact}:5060>`, ...extra,
    ...(body ? ['Content-Type: application/sdp'] : []), `Content-Length: ${body.length}`, '', body].join(CRLF);
  const send = (src, dst, contact) => (t, start, cseq, { extra = [], body = '', toTag = !/^INVITE|^CANCEL| 100 /.test(start), via = contact } = {}) => {
    out.push({ t: T0 + t, src, dst, raw: build(start, cseq, toTag, extra, body, via) });
  };
  return { out, a: send(A, B, A), b: send(B, A, B), uri: `sip:${to}@${B}` };
}

const pad = (n, w = 2) => String(n).padStart(w, '0');
const stamp = (t) => { const d = new Date(t); return `${d.getFullYear()}/${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}000`; };
const toLog = (msgs) => msgs.map((m) => `${stamp(m.t)} ${m.src}:5060 -> ${m.dst}:5060${CRLF}${m.raw}${CRLF}${CRLF}`).join('');
const save = (name, data) => { writeFileSync(new URL(`../samples/${name}`, import.meta.url), data); console.log(name, data.length); };

{ // 488
  const s = script('488-codec-mismatch@demo');
  s.a(0, `INVITE ${s.uri} SIP/2.0`, '1 INVITE', { body: sdp(A, 40000, [18, 101]) });
  s.b(24, 'SIP/2.0 100 Trying', '1 INVITE');
  s.b(81, 'SIP/2.0 488 Not Acceptable Here', '1 INVITE', { extra: [`Warning: 305 ${B} "Incompatible media format"`] });
  s.a(102, `ACK ${s.uri} SIP/2.0`, '1 ACK');
  save('488-codec-mismatch.log', toLog(s.out));
}
{ // ACK sent to an unreachable private Contact
  const s = script('noack-32-seconds@demo');
  const ok = { body: sdp(B, 30000, [8, 101]), via: '10.0.0.5' };
  s.a(0, `INVITE ${s.uri} SIP/2.0`, '1 INVITE', { body: sdp(A, 40000, [8, 0, 101]) });
  s.b(20, 'SIP/2.0 100 Trying', '1 INVITE');
  s.b(900, 'SIP/2.0 180 Ringing', '1 INVITE');
  for (const t of [0, 500, 1500, 3500, 7500, 11500, 15500, 19500, 23500, 27500, 31500]) s.b(5200 + t, 'SIP/2.0 200 OK', '1 INVITE', ok);
  // The called side hangs up, so From and To swap.
  s.b(37200, `BYE sip:+15550100@${A} SIP/2.0`, '1 BYE', { extra: ['Reason: SIP;cause=408;text="ACK timeout"'] });
  s.out.at(-1).raw = s.out.at(-1).raw.replace('tag=caller1', 'tag=TMP').replace('tag=callee1', 'tag=caller1').replace('tag=TMP', 'tag=callee1');
  s.a(37230, 'SIP/2.0 200 OK', '1 BYE');
  s.out.at(-1).raw = s.out.at(-1).raw.replace('tag=caller1', 'tag=TMP').replace('tag=callee1', 'tag=caller1').replace('tag=TMP', 'tag=callee1');
  save('missing-ack-32s-drop.log', toLog(s.out));
}
{ // wrong password
  const s = script('407-wrong-password@demo');
  const ask = (n) => ({ extra: [`Proxy-Authenticate: Digest realm="demo.example", nonce="${n}", algorithm=MD5`] });
  s.a(0, `INVITE ${s.uri} SIP/2.0`, '1 INVITE', { body: sdp(A, 40000, [8, 0, 101]) });
  s.b(18, 'SIP/2.0 407 Proxy Authentication Required', '1 INVITE', ask('n1'));
  s.a(30, `ACK ${s.uri} SIP/2.0`, '1 ACK');
  s.a(35, `INVITE ${s.uri} SIP/2.0`, '2 INVITE', { body: sdp(A, 40000, [8, 0, 101]), extra: [`Proxy-Authorization: Digest username="trunk-42", realm="demo.example", nonce="n1", uri="${s.uri}", response="0"`] });
  s.b(60, 'SIP/2.0 407 Proxy Authentication Required', '2 INVITE', ask('n2'));
  s.a(75, `ACK ${s.uri} SIP/2.0`, '2 ACK');
  save('407-wrong-password.log', toLog(s.out));
}
{ // unanswered INVITE
  const s = script('no-response@demo');
  for (const t of [0, 500, 1500, 3500, 7500, 15500, 31500]) s.a(t, `INVITE ${s.uri} SIP/2.0`, '1 INVITE', { body: sdp(A, 40000, [8, 0, 101]) });
  save('no-response.log', toLog(s.out));
}
{ // several calls in one log
  const ok = script('normal-call@demo');
  ok.a(0, `INVITE ${ok.uri} SIP/2.0`, '1 INVITE', { body: sdp(A, 40000, [8, 0, 101]) });
  ok.b(20, 'SIP/2.0 100 Trying', '1 INVITE');
  ok.b(700, 'SIP/2.0 180 Ringing', '1 INVITE');
  ok.b(4300, 'SIP/2.0 200 OK', '1 INVITE', { body: sdp(B, 30000, [8, 101]) });
  ok.a(4330, `ACK ${ok.uri} SIP/2.0`, '1 ACK');
  ok.a(65000, `BYE ${ok.uri} SIP/2.0`, '2 BYE', { extra: ['Reason: Q.850;cause=16;text="Normal call clearing"'] });
  ok.b(65020, 'SIP/2.0 200 OK', '2 BYE');
  const no = script('cancelled-call@demo', { to: '+15550177' });
  no.a(70000, `INVITE ${no.uri} SIP/2.0`, '1 INVITE', { body: sdp(A, 40002, [8, 0, 101]) });
  no.b(70020, 'SIP/2.0 100 Trying', '1 INVITE');
  no.b(71000, 'SIP/2.0 180 Ringing', '1 INVITE');
  no.a(95000, `CANCEL ${no.uri} SIP/2.0`, '1 CANCEL');
  no.b(95015, 'SIP/2.0 200 OK', '1 CANCEL');
  no.b(95020, 'SIP/2.0 487 Request Terminated', '1 INVITE');
  no.a(95040, `ACK ${no.uri} SIP/2.0`, '1 ACK');
  const full = script('channels-full@demo', { to: '+15550188' });
  full.a(100000, `INVITE ${full.uri} SIP/2.0`, '1 INVITE', { body: sdp(A, 40004, [8, 0, 101]) });
  full.b(100030, 'SIP/2.0 503 Service Unavailable', '1 INVITE', { extra: ['Reason: Q.850;cause=34;text="No circuit available"', 'Retry-After: 10'] });
  full.a(100050, `ACK ${full.uri} SIP/2.0`, '1 ACK');
  save('three-calls.log', toLog([...ok.out, ...no.out, ...full.out]));
}
{ // one-way audio, as a real capture with RTP
  const s = script('one-way-audio@demo');
  s.a(0, `INVITE ${s.uri} SIP/2.0`, '1 INVITE', { body: sdp('192.168.1.50', 40000, [8, 0, 101]) });
  s.b(20, 'SIP/2.0 100 Trying', '1 INVITE');
  s.b(600, 'SIP/2.0 180 Ringing', '1 INVITE');
  s.b(3000, 'SIP/2.0 200 OK', '1 INVITE', { body: sdp(B, 30000, [8, 101]) });
  s.a(3020, `ACK ${s.uri} SIP/2.0`, '1 ACK');
  s.a(11000, `BYE ${s.uri} SIP/2.0`, '2 BYE');
  s.b(11020, 'SIP/2.0 200 OK', '2 BYE');
  const packets = s.out.map((m) => ({ t: m.t, src: [m.src, 5060], dst: [m.dst, 5060], data: Buffer.from(m.raw) }));
  for (let i = 0; i < 390; i++) {
    const rtp = Buffer.alloc(172, 0xd5);
    rtp.writeUInt16BE(0x8008, 0); rtp.writeUInt16BE(i, 2); rtp.writeUInt32BE(i * 160, 4); rtp.writeUInt32BE(0x1234, 8);
    packets.push({ t: T0 + 3050 + i * 20, src: [A, 40000], dst: [B, 30000], data: rtp });
  }
  save('one-way-audio.pcap', pcap(packets.sort((x, y) => x.t - y.t)));
}

// Two calls as Homer returns them: four named hops, one Call-ID, every packet recorded at both ends of a hop.
function homer(name, callId, play) {
  const hosts = { customer: ['198.51.100.10', 'customer-pbx'], edge: ['203.0.113.20', 'edge-proxy'], core: ['203.0.113.30', 'core-proxy'], carrier: ['192.0.2.40', 'carrier'] };
  const rows = [];
  const send = (t, from, to, start, extra = [], body = '') => {
    const [src, dst] = [hosts[from][0], hosts[to][0]];
    const invite = start.startsWith('INVITE');
    const asker = invite || start.startsWith('ACK') ? src : dst;
    const raw = [start, `Via: SIP/2.0/UDP ${asker}:5060;branch=z9hG4bK-${asker.replaceAll('.', '')}`, `From: <sip:+15550100@${hosts.customer[0]}>;tag=a`, `To: <sip:+15550199@demo.example>${invite || /100/.test(start) ? '' : ';tag=b'}`,
      `Call-ID: ${callId}`, `CSeq: 1 ${start.startsWith('ACK') ? 'ACK' : 'INVITE'}`, ...extra, ...(body ? ['Content-Type: application/sdp'] : []), `Content-Length: ${body.length}`, '', body].join(CRLF);
    for (const lag of [0, 3]) {
      const at = T0 + t + lag;
      rows.push({ id: rows.length + 1, protocol: 17, srcIp: src, srcPort: 5060, dstIp: dst, dstPort: 5060, timeSeconds: Math.floor(at / 1000), timeUseconds: (at % 1000) * 1000, raw });
    }
  };
  play(send);
  const alias = Object.fromEntries(Object.values(hosts).map(([ip, label]) => [`${ip}:5060`, label]));
  save(name, `${JSON.stringify({ total: rows.length, data: { messages: rows, alias } }, null, 1)}\n`);
}
const CALL = 'INVITE sip:+15550199@demo.example SIP/2.0';
const offer = sdp('198.51.100.10', 40000, [8, 0, 101]);
homer('homer-silent-carrier.json', 'silent-carrier@demo', (send) => {
  send(1, 'customer', 'edge', CALL, [], offer);
  send(6, 'edge', 'customer', 'SIP/2.0 100 Trying');
  send(11, 'edge', 'core', CALL, [], offer);
  send(17, 'core', 'edge', 'SIP/2.0 100 Trying');
  for (const t of [24, 524, 1524, 3524, 7524]) send(t, 'core', 'carrier', CALL, [], offer);
  send(8030, 'core', 'edge', 'SIP/2.0 408 Request Timeout');
  send(8041, 'edge', 'customer', 'SIP/2.0 408 Request Timeout');
});
homer('homer-cps-limit.json', 'cps-limit@demo', (send) => {
  const why = ['Warning: 399 carrier.example "Exceeded CPS limit"'];
  send(1, 'customer', 'edge', CALL, [], offer);
  send(6, 'edge', 'customer', 'SIP/2.0 100 Trying');
  send(11, 'edge', 'core', CALL, [], offer);
  send(19, 'core', 'carrier', CALL, [], offer);
  send(64, 'carrier', 'core', 'SIP/2.0 406 Not Acceptable', why);
  send(71, 'core', 'edge', 'SIP/2.0 406 Not Acceptable', why);
  send(79, 'edge', 'customer', 'SIP/2.0 406 Not Acceptable', why);
});

function pcap(packets) {
  const head = Buffer.alloc(24);
  head.writeUInt32LE(0xa1b2c3d4, 0); head.writeUInt16LE(2, 4); head.writeUInt16LE(4, 6); head.writeUInt32LE(65535, 16); head.writeUInt32LE(1, 20);
  return Buffer.concat([head, ...packets.flatMap(({ t, src, dst, data }) => {
    const f = Buffer.alloc(42);
    f.writeUInt16BE(0x0800, 12);
    f[14] = 0x45; f.writeUInt16BE(28 + data.length, 16); f[22] = 64; f[23] = 17;
    f.set(src[0].split('.'), 26); f.set(dst[0].split('.'), 30);
    f.writeUInt16BE(src[1], 34); f.writeUInt16BE(dst[1], 36); f.writeUInt16BE(8 + data.length, 38);
    const rec = Buffer.alloc(16);
    rec.writeUInt32LE(Math.floor(t / 1000), 0); rec.writeUInt32LE((t % 1000) * 1000, 4);
    rec.writeUInt32LE(42 + data.length, 8); rec.writeUInt32LE(42 + data.length, 12);
    return [rec, f, data];
  })]);
}
{ // the same trunk accepts one caller ID format and refuses the other
  const good = script('works@demo');
  const media = { body: sdp(A, 40000, [8, 0, 101]) };
  good.a(0, `INVITE ${good.uri} SIP/2.0`, '1 INVITE', media);
  good.b(20, 'SIP/2.0 100 Trying', '1 INVITE');
  good.b(1400, 'SIP/2.0 180 Ringing', '1 INVITE');
  good.b(6200, 'SIP/2.0 200 OK', '1 INVITE', { body: sdp(B, 30000, [8, 101]) });
  good.a(6230, `ACK ${good.uri} SIP/2.0`, '1 ACK');
  good.a(48000, `BYE ${good.uri} SIP/2.0`, '2 BYE');
  good.b(48020, 'SIP/2.0 200 OK', '2 BYE');
  const bad = script('fails@demo', { from: '05550100', to: '+15550188' });
  bad.a(60000, `INVITE ${bad.uri} SIP/2.0`, '1 INVITE', { body: sdp(A, 40022, [8, 0, 101]) });
  bad.b(60021, 'SIP/2.0 100 Trying', '1 INVITE');
  bad.b(60050, 'SIP/2.0 403 Forbidden', '1 INVITE');
  bad.a(60070, `ACK ${bad.uri} SIP/2.0`, '1 ACK');
  save('one-works-one-fails.log', toLog([...good.out, ...bad.out]));
}
{ // thirty calls over three gateways, one of which refuses most of them
  const all = [];
  for (let i = 0; i < 30; i++) {
    const gateway = `203.0.113.${20 + (i % 3)}`;
    const s = script(`many${pad(i)}@demo`, { to: `+155501${pad(10 + i)}` });
    const at = i * 41000;
    s.a(at, `INVITE ${s.uri} SIP/2.0`, '1 INVITE', { body: sdp(A, 40000 + ((i * 7) % 30) * 2, i % 4 ? [8, 0, 101] : [0, 8, 101]) });
    s.b(at + 20, 'SIP/2.0 100 Trying', '1 INVITE');
    if (i % 3 === 2 ? i !== 11 : i === 13) {
      s.b(at + 60, 'SIP/2.0 503 Service Unavailable', '1 INVITE');
      s.a(at + 70, `ACK ${s.uri} SIP/2.0`, '1 ACK');
    } else {
      s.b(at + 1500, 'SIP/2.0 180 Ringing', '1 INVITE');
      s.b(at + 5000, 'SIP/2.0 200 OK', '1 INVITE', { body: sdp(B, 30000 + ((i * 11) % 30) * 2, [8, 101]) });
      s.a(at + 5020, `ACK ${s.uri} SIP/2.0`, '1 ACK');
      s.a(at + 25000, `BYE ${s.uri} SIP/2.0`, '2 BYE');
      s.b(at + 25020, 'SIP/2.0 200 OK', '2 BYE');
    }
    const move = (text) => text.replaceAll(B, gateway);
    all.push(...s.out.map((m) => ({ ...m, src: move(m.src), dst: move(m.dst), raw: move(m.raw) })));
  }
  save('thirty-calls.log', toLog(all));
}
