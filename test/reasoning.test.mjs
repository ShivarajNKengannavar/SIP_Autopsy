// Regressions for wrong conclusions that real public captures exposed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { buildCalls } from '../src/calls.js';
import { diagnose } from '../src/diagnose.js';

const X = { ip: '198.51.100.10', port: 5060 };
const Y = { ip: '203.0.113.20', port: 5060 };
const req = (t, method, cseq, extra = [], body = '') => ({ t, src: X, dst: Y, transport: 'UDP', raw: [`${method} sip:200@h SIP/2.0`, `Via: SIP/2.0/UDP h;branch=z${cseq}`, 'From: <sip:100@h>;tag=a', 'To: <sip:200@h>', 'Call-ID: c', `CSeq: ${cseq} ${method}`, ...extra, ...(body ? ['Content-Type: application/sdp'] : []), '', body].join('\r\n') });
const res = (t, line, method, cseq, extra = [], body = '') => ({ t, src: Y, dst: X, transport: 'UDP', raw: [`SIP/2.0 ${line}`, `Via: SIP/2.0/UDP h;branch=z${cseq}`, 'From: <sip:100@h>;tag=a', 'To: <sip:200@h>;tag=b', 'Call-ID: c', `CSeq: ${cseq} ${method}`, ...extra, ...(body ? ['Content-Type: application/sdp'] : []), '', body].join('\r\n') });
const judge = (messages, rtp) => diagnose(buildCalls({ messages, rtp })[0]);
const ask = (n, more = '') => [`WWW-Authenticate: Digest realm="r", nonce="${n}"${more}`];
const login = (n) => [`Authorization: Digest username="u", realm="r", nonce="${n}"`];

test('an expired nonce is not reported as a wrong password', () => {
  for (const [line, more] of [['401 nonce has changed', ''], ['401 Unauthorized', ', stale=true']]) {
    const d = judge([req(0, 'REGISTER', 1), res(100, '401 Unauthorized', 'REGISTER', 1, ask('n1')), req(17000, 'REGISTER', 2, login('n1')), res(17100, line, 'REGISTER', 2, ask('n2', more))]);
    assert.match(d.headline, /token expired/);
    assert.match(d.findings[0].detail, /took 17 s/);
  }
});

test('a challenge that is never answered is "no credentials", even after an earlier login', () => {
  const d = judge([req(0, 'REGISTER', 1, login('n0')), res(50, '200 OK', 'REGISTER', 1), req(9000, 'REGISTER', 2), res(9100, '401 Unauthorized', 'REGISTER', 2, ask('n1'))]);
  assert.match(d.headline, /none was sent/);
});

test('the server\'s own reason phrase leads, timed from the retried INVITE', () => {
  const d = judge([req(0, 'INVITE', 1), res(100, '401 Unauthorized', 'INVITE', 1, ask('n1')), req(30000, 'INVITE', 2, login('n1')), res(30200, '403 Wrong password or domain', 'INVITE', 2)]);
  assert.match(d.headline, /said "Wrong password or domain"/);
  assert.match(d.findings[0].detail, /200 ms after the INVITE/);
  assert.match(d.findings[1].fix || d.findings[1].detail, /password/);
});

test('183 is progress, not ringing', () => {
  assert.doesNotMatch(judge([req(0, 'INVITE', 1), res(10, '183 Session Progress', 'INVITE', 1), res(900, '480 Temporarily Unavailable', 'INVITE', 1)]).summary, /rang/);
});

test('audio that starts long after the ACK still belongs to an open call', () => {
  const sdp = (ip, port) => `v=0\r\nc=IN IP4 ${ip}\r\nm=audio ${port} RTP/AVP 0\r\n`;
  const flow = (src, dst) => ({ src, dst, ssrc: 1, packets: 100, lost: 0, first: 60000, last: 62000 });
  const [a, b] = [{ ip: X.ip, port: 4000 }, { ip: Y.ip, port: 5000 }];
  const d = judge([req(0, 'INVITE', 1, [], sdp(a.ip, 4000)), res(900, '200 OK', 'INVITE', 1, [], sdp(b.ip, 5000)), req(950, 'ACK', 1)], [flow(a, b), flow(b, a)]);
  assert.ok(d.findings.some((f) => f.title === 'Audio flowed both ways'));
});

test('one INVITE and nothing else is an incomplete trace, not a dead server', () => {
  const d = judge([req(0, 'INVITE', 1)]);
  assert.equal(d.label, 'Incomplete');
  assert.ok(!d.findings.some((f) => f.certainty === 'proven'));
});

test('a 408 after 100 Trying and an accepted login points beyond the first server', () => {
  const d = judge([req(0, 'INVITE', 1), res(20, '100 Trying', 'INVITE', 1), res(30, '401 Unauthorized', 'INVITE', 1, ask('n1')), req(60, 'INVITE', 2, login('n1')), res(85, '100 Trying', 'INVITE', 2), res(5185, '408 Request Timeout', 'INVITE', 2)]);
  assert.equal(d.headline, `408: the call was lost beyond ${Y.ip}`);
  assert.match(d.findings[0].detail, /waited 5\.1 s/);
  assert.ok(d.findings.some((f) => /login are not the problem/.test(f.detail) && f.certainty === 'proven'));
});

test('a 403 with no login request rules out the password and shows vendor error headers', () => {
  const d = judge([req(0, 'INVITE', 1), res(32, '403 Forbidden', 'INVITE', 1, ['X-Demo-ErrorCode: 1234'])]);
  assert.ok(d.findings.some((f) => /wrong password is not the cause/.test(f.detail)));
  assert.match(d.summary, /X-Demo-ErrorCode: 1234/);
});
