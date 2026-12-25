// Explains a call. Every finding says whether the trace proves it or only suggests it.

import { header, headerList, param, audioOf, codecLabel, isPrivateIp } from './sip.js';
import { explainStatus, isCustomReason, Q850, WARNING } from './codes.js';

const PROVEN = 'proven';
const SUSPECTED = 'suspected';
const where = (e) => (e.name ? `${e.name} (${e.ip})` : e.ip);
export const seconds = (ms) => (ms < 1000 ? `${Math.round(ms)} ms` : `${(ms / 1000).toFixed(ms < 10000 ? 1 : 0)} s`);
const between = (a, b) => (a?.t != null && b?.t != null ? b.t - a.t : null);
const times = (n) => (n === 1 ? 'once' : `${n} times`);
const codecs = (m) => m.codecs.map(codecLabel).join(', ') || 'none';
const is2xx = (m) => m.status >= 200 && m.status < 300;

/** Decodes Reason and Warning headers: the far end's own words about why. */
export function statedReasons(msg) {
  const out = [];
  if (!msg.isRequest && isCustomReason(msg.reason)) out.push(`"${msg.reason}"`);
  for (const r of headerList(msg, 'reason')) {
    const cause = Number(param(r, 'cause'));
    const text = param(r, 'text');
    if (/^q\.?850/i.test(r) && cause) out.push(`Q.850 cause ${cause}: ${Q850[cause] ?? text ?? 'unknown cause'}`);
    else if (cause || text) out.push(`${r.split(/[;\s]/)[0]} ${cause || ''}${text ? `: ${text}` : ''}`.replace(/\s+/g, ' ').trim());
  }
  for (const w of headerList(msg, 'warning')) {
    const m = /^(\d{3})\s+\S+\s+"?([^"]*)/.exec(w);
    // 392 is routine debug output from SER and Kamailio, not a reason.
    if (m && m[1] !== '392') out.push(`Warning ${m[1]}: ${WARNING[m[1]] ?? m[2]}${WARNING[m[1]] && m[2] ? ` ("${m[2]}")` : ''}`);
  }
  // Vendors often put the real cause in a header of their own, such as X-Something-ErrorCode.
  if (!msg.isRequest && msg.status >= 300) {
    for (const h of msg.headers) if (/^x-.*(error|reason|cause|failure)/i.test(h.name) && h.value) out.push(`${h.name}: ${h.value}`);
  }
  return out;
}

export function diagnose(call) {
  const findings = [];
  const add = (level, title, detail, certainty, evidence = [], fix = '') => findings.push({
    level, title, detail, certainty, fix, evidence: evidence.filter(Boolean).map((m) => m.index),
  });
  const result = call.kind === 'INVITE' ? diagnoseInvite(call, add) : diagnoseOther(call, add);
  const rank = { bad: 0, warn: 1, info: 2 };
  findings.sort((a, b) => rank[a.level] - rank[b.level]);
  return { ...result, findings };
}

function diagnoseInvite(call, add) {
  const msgs = call.messages;
  const invites = msgs.filter((m) => m.method === 'INVITE' && !m.to?.tag);
  const invite = invites[0];
  if (!invite) {
    add('info', 'The start of the call is missing', 'There is no initial INVITE in this trace, so only the later part of the call can be explained.', PROVEN, [msgs[0]], 'Start the capture before the call is placed.');
  }
  const initialSeqs = new Set(invites.map((m) => m.cseq));
  const replies = msgs.filter((m) => !m.isRequest && m.cseqMethod === 'INVITE' && (!invite || initialSeqs.has(m.cseq)));
  const answer = replies.find(is2xx);
  const ringing = replies.find((m) => m.status > 100 && m.status < 200);
  const lastSeq = Math.max(...initialSeqs);
  const failures = replies.filter((m) => m.status >= 300 && m.retransmitOf === undefined);
  const final = failures.findLast((m) => !invite || m.cseq === lastSeq);
  // The first hop to send this code is closest to the real source of the failure.
  const origin = final && failures.find((m) => m.status === final.status && m.cseq === final.cseq);

  checkOffer(invite, add);
  if (answer) return answered(call, invite, answer, ringing, failures, add);
  const silent = invite && silentHop(call, invite, lastSeq);
  if (final) return failed(call, invite, origin, failures, ringing, silent, add);

  const cancel = msgs.find((m) => m.method === 'CANCEL');
  if (cancel) return { status: 'warn', label: 'Cancelled', headline: 'The caller gave up before the call was answered', summary: cancelText(invite, cancel, ringing) };
  if (replies.length) {
    if (silent) {
      blameSilentHop(silent, '', add);
      return { status: 'bad', label: 'No response', headline: `${silent.dst.name ?? silent.dst.ip} never replied to the call`, summary: `The call got as far as ${where(silent.src)}, which passed it to ${where(silent.dst)} and heard nothing before the trace ends.` };
    }
    const rang = ringing ? `It got as far as ${ringing.status} ${ringing.reason}` : 'The far end said "100 Trying"';
    return { status: 'warn', label: 'Incomplete', headline: 'The trace ends before the call was answered or refused', summary: `${rang}, and then nothing more is recorded. Either the capture stopped early or the far end went quiet.` };
  }
  if (!invite) return { status: 'warn', label: 'Partial', headline: 'Only part of this call was captured', summary: 'The call setup is not in this trace.' };

  const tries = msgs.filter((m) => m.method === 'INVITE');
  if (tries.length === 1) {
    add('warn', 'Only the INVITE is here', `The trace holds one INVITE and nothing after it. A caller that really hears nothing over UDP sends it again within a second, so the rest of the call is probably missing from this file.`, SUSPECTED, tries, 'Export or capture the whole call, including the replies.');
    return { status: 'warn', label: 'Incomplete', headline: 'This trace has the INVITE but no replies', summary: 'That is not enough to say whether the call failed.' };
  }
  const wait = between(tries[0], tries.at(-1));
  add('bad', 'INVITE went unanswered', `${where(invite.src)} sent the INVITE ${times(tries.length)}${wait ? ` over ${seconds(wait)}` : ''} and ${where(invite.dst)} never replied, not even with "100 Trying".`, PROVEN, tries,
    `Check that ${where(invite.dst)}${invite.dst.port ? ` port ${invite.dst.port}` : ''} is reachable over ${invite.transport || 'the chosen transport'}: firewall, IP whitelist, wrong port, or the server being down.`);
  if (invite.transport === 'UDP' && invite.raw.length > 1300) {
    add('warn', 'The INVITE is large for UDP', `It is about ${invite.raw.length} bytes. Above roughly 1,300 bytes it may be split into fragments, and many firewalls drop fragments silently.`, SUSPECTED, [invite], 'Remove unused codecs and headers, or switch to TCP.');
  }
  return { status: 'bad', label: 'No response', headline: `${where(invite.dst)} never replied to the call`, summary: 'The INVITE was sent and nothing came back. This is a network or reachability problem, not a refusal. This trace cannot show whether the packet was lost on the way there or the reply was lost on the way back.' };
}

function cancelText(invite, cancel, ringing) {
  const waited = between(invite, cancel);
  const why = statedReasons(cancel);
  const elsewhere = /completed elsewhere/i.test(header(cancel, 'reason') ?? '');
  return [
    `CANCEL was sent${waited !== null ? ` ${seconds(waited)} after the INVITE` : ''}.`,
    ringing ? `The far end had already replied ${ringing.status} ${ringing.reason}.` : 'The far end had not started ringing.',
    elsewhere ? 'The call was picked up on another device, so this is normal.' : why.length ? `Stated reason: ${why.join('; ')}.` : '',
  ].filter(Boolean).join(' ');
}

/** The INVITE's path, hop by hop, for its last attempt. */
function pathOf(call, cseq) {
  const hops = [];
  for (const m of call.messages) {
    if (m.method !== 'INVITE' || m.to?.tag || m.cseq !== cseq) continue;
    const hop = hops.find((h) => h.src.ip === m.src.ip && h.dst.ip === m.dst.ip);
    if (hop) hop.sent.push(m); else hops.push({ src: m.src, dst: m.dst, sent: [m] });
  }
  for (const h of hops) h.replied = call.messages.some((m) => !m.isRequest && m.cseqMethod === 'INVITE' && m.cseq === cseq && m.src.ip === h.dst.ip && m.dst.ip === h.src.ip);
  return hops;
}

/** The hop where a forwarded INVITE disappeared, if the earlier hops did answer. */
function silentHop(call, invite, cseq) {
  const hops = pathOf(call, cseq);
  const lost = hops.findLast((h) => !h.replied);
  return lost && hops.length > 1 && lost.src.ip !== invite.src.ip && !hops.some((h) => h.src.ip === lost.dst.ip) ? lost : null;
}

function blameSilentHop(hop, tail, add) {
  add('bad', `${where(hop.dst)} never replied`, `${where(hop.src)} sent it the INVITE ${times(hop.sent.length)} and this trace shows nothing coming back.${tail} This holds if the capture sees both directions on that hop.`, SUSPECTED, hop.sent,
    `Check that ${where(hop.dst)} is up and accepts traffic from ${where(hop.src)}: route, port, firewall, IP whitelist.`);
}

// A far end that is out of capacity may use almost any status code, so its own words matter more than the number.
const LIMIT = /\b(cps|cac)\b|call limit|limit (?:exceeded|reached)|exceed\w* .*limit|capacity|congest|no (?:circuit|channel)|too many calls/i;

function failed(call, invite, origin, failures, ringing, silent, add) {
  const { status, reason } = origin;
  const by = where(origin.src);
  const tried = call.messages.find((m) => m.method === 'INVITE' && m.cseq === origin.cseq) ?? invite;
  const { what, check } = explainStatus(status);
  const stated = statedReasons(origin);
  const verdict = (label, headline, summary, level = 'bad') => ({ status: level, label, headline, summary });

  const relays = new Set(failures.filter((m) => m.status === status && m.cseq === origin.cseq && m.src.ip !== origin.src.ip).map((m) => where(m.src)));
  const timedOut = silent && [408, 480, 500, 503, 504].includes(status);
  if (relays.size && !timedOut) add('info', 'Where the refusal started', `${by} sent the ${status} first. ${[...relays].join(' and ')} only passed it back, so look at ${origin.src.name ?? origin.src.ip}.`, PROVEN, [origin]);
  const limit = [403, 406, 480, 486, 500, 503, 600, 603].includes(status) && stated.find((s) => LIMIT.test(s));
  if (stated.length && !(limit && stated.length === 1)) add('info', 'What the far end said', `${stated.join('. ')}.`, PROVEN, [origin]);
  const earlier = failures.filter((m) => m !== origin && ![401, 407, status].includes(m.status));
  if (earlier.length) add('info', 'Other attempts failed first', `Earlier replies: ${[...new Set(earlier.map((m) => `${m.status} ${m.reason} from ${where(m.src)}`))].join(', ')}.`, PROVEN, earlier);

  if (status === 401 || status === 407) return authFailure(call, invite, origin, add);

  if (limit) {
    add('bad', 'A call limit was reached', `${by} replied ${status} ${reason} and explained it: ${limit}.`, PROVEN, [origin], 'Compare your calls per second and calls in progress at this moment with the limits on this trunk. Slow the dialling down, or ask the provider to raise the limit.');
    return verdict('Failed', `${status}: the far end hit a call limit`, `${by} ended the attempt with "${status} ${reason}". It gave a reason: ${limit}.`);
  }
  if (timedOut) {
    blameSilentHop(silent, ` The ${status} from ${by} is the result, not the cause.`, add);
    return verdict('Failed', `${status}: ${silent.dst.name ?? silent.dst.ip} never replied`, `The call got as far as ${where(silent.src)}, which passed it to ${where(silent.dst)} and heard nothing. ${by} then gave up with "${status} ${reason}".`);
  }

  if (status === 487) {
    const cancel = call.messages.find((m) => m.method === 'CANCEL');
    if (cancel) return verdict('Cancelled', 'The caller gave up before the call was answered', cancelText(invite, cancel, ringing), 'warn');
    return verdict('Cancelled', '487: the call was ended before it was answered', 'There is no CANCEL in this trace, so another hop or a ring timer ended it.', 'warn');
  }

  if (status === 488 || status === 606) return mediaRejected(invite, origin, stated, add);

  if ([486, 600, 603, 480].includes(status)) {
    const rang = !ringing ? '' : ringing.status === 180 ? ' It rang first.' : ` The call had reached ${ringing.status} ${ringing.reason}.`;
    add('info', 'What to check', check, SUSPECTED, [origin]);
    return verdict('Not answered', `${status}: ${lower(what)}`, `${by} replied ${status} ${reason}.${rang}`, 'warn');
  }

  const heard = call.messages.find((m) => m.status === 100 && m.cseq === origin.cseq && m.src.ip === origin.src.ip);
  const held = between(tried, origin);
  if ([408, 504].includes(status) && heard && held > 1000 && !call.messages.some((m) => m.method === 'CANCEL' && m.index < origin.index)) {
    const loggedIn = header(tried, 'authorization') || header(tried, 'proxy-authorization');
    add('bad', `The call was lost beyond ${where(origin.src)}`, `It accepted the call for processing, waited ${seconds(held)}, and then gave up with ${status}. That usually means the next server behind it did not answer.`, SUSPECTED, [tried, heard, origin], `Ask whoever runs ${where(origin.src)} which server it passed this call to, and whether that server is up and lets it in. Give them the Call-ID and the time.`);
    add('info', 'The caller\'s side looks healthy', `${where(origin.src)} replied ${between(tried, heard) !== null ? `within ${seconds(between(tried, heard))}` : 'at once'}${loggedIn ? ' and did not ask for the login again' : ''}, so ${loggedIn ? 'reachability and the login are' : 'reachability is'} not the problem.`, PROVEN, [tried, heard]);
    return verdict('Failed', `${status}: the call was lost beyond ${origin.src.name ?? origin.src.ip}`, `${by} took the call, heard nothing useful for ${seconds(held)}, and ended it with "${status} ${reason}".`);
  }

  let fix = check;
  if (status === 403 && !call.listOnly && !failures.some((m) => [401, 407].includes(m.status)) && !(tried && (header(tried, 'authorization') || header(tried, 'proxy-authorization')))) {
    add('info', 'It was refused before any login', `${by} never asked for a username or password, so a wrong password is not the cause.`, PROVEN, [origin]);
    fix = 'Refusing without asking for a login points at the source IP address, the caller ID, the number format or an account block. Compare with a call that works.';
  }
  if (/passw|credential|auth|login/i.test(origin.reason)) fix = 'The reply itself points at the login. Check the SIP username, password and domain first.';
  const gaveUp = call.messages.find((m) => m.method === 'CANCEL' && m.index < origin.index);
  if (gaveUp) add('info', 'The caller had already given up', `CANCEL was sent ${between(invite, gaveUp) !== null ? `${seconds(between(invite, gaveUp))} after the INVITE, ` : ''}before this reply arrived.`, PROVEN, [gaveUp]);
  if ([403, 404, 484, 604].includes(status) && invite) {
    fix += ` This call dialled "${invite.uri}" with caller ID "${invite.from?.user || 'none'}".`;
  }
  const minSe = status === 422 && header(origin, 'min-se');
  if (minSe) fix = `The far end needs at least ${parseInt(minSe, 10)} seconds; the INVITE offered ${parseInt(header(invite ?? origin, 'session-expires'), 10) || 'an unknown value'}.`;
  const unsupported = status === 420 && header(origin, 'unsupported');
  if (unsupported) fix = `The far end does not support: ${unsupported}. Remove it from the Require header.`;
  const retry = status === 503 && header(origin, 'retry-after');
  if (retry) fix += ` It asked callers to wait ${parseInt(retry, 10)} seconds before retrying.`;
  add('bad', `${status} ${reason}`.trim(), `${by} sent this${between(tried, origin) !== null ? ` ${seconds(between(tried, origin))} after the INVITE` : ''}.${ringing ? ` The call had already reached ${ringing.status} ${ringing.reason}.` : ''}`, PROVEN, [tried, origin]);
  add('warn', 'What to check', fix, SUSPECTED, [origin]);
  return verdict('Failed', isCustomReason(reason) ? `${status}: the far end said "${reason}"` : `${status}: ${lower(what)}`, `${by} ended the attempt with "${status} ${reason}".${stated.some((x) => !x.startsWith('"')) ? ` It gave a reason: ${stated.filter((x) => !x.startsWith('"')).join('; ')}.` : ''}`);
}

const lower = (s) => s.replace(/\.$/, '').replace(/^(The|A|An|It|No|Both|Payment|Anonymous) /, (w) => w.toLowerCase());

function mediaRejected(invite, origin, stated, add) {
  const by = where(origin.src);
  const offer = audioOf(invite?.sdp);
  const noCodec = stated.some((s) => s.startsWith('Warning 305'));
  const wants = audioOf(origin.sdp); // some servers list what they do support
  let summary = `${by} refused the audio settings offered in the INVITE.`;
  if (offer) {
    summary += ` The caller offered ${codecs(offer)}${offer.secure ? ' with encrypted audio (SRTP)' : ''}.`;
    const shared = wants?.codecs.filter((c) => offer.codecs.includes(c));
    if (wants) {
      add(shared.length ? 'warn' : 'bad', shared.length ? 'Codecs do overlap, so look elsewhere' : 'No codec in common',
        `Caller offers ${codecs(offer)}. ${by} supports ${codecs(wants)}.`, PROVEN, [invite, origin],
        shared.length ? 'Compare encryption mode (RTP or SRTP) and packet time.' : `Enable one of ${codecs(wants)} on the caller, or one of ${codecs(offer)} on ${by}.`);
    } else if (noCodec) {
      add('bad', 'No codec in common', `The far end's own Warning header says the media format is incompatible. The caller offered ${codecs(offer)}.`, PROVEN, [invite, origin], `Enable one of these on ${by}, or add a codec it supports to the caller. PCMA and PCMU are the safest shared choices.`);
    } else {
      add('bad', 'Probably no codec in common', `The caller offered only ${codecs(offer)}. The 488 does not say which part of the offer was refused.`, SUSPECTED, [invite, origin], `Compare this list with the codecs enabled on ${by}. PCMA and PCMU are the safest shared choices.`);
    }
    if (offer.secure) add('warn', 'The offer demands encrypted audio', `The media line uses ${offer.proto}. A far end that only does plain RTP will refuse it even when the codecs match.`, SUSPECTED, [invite], 'Use the same encryption mode on both sides.');
  } else if (invite && !invite.listOnly) {
    add('warn', 'The INVITE carried no audio offer', 'There is no audio SDP in the INVITE. Some endpoints refuse calls set up this way ("late offer").', SUSPECTED, [invite], 'Enable early offer on the caller.');
  }
  return { status: 'bad', label: 'Failed', headline: `${origin.status}: the two sides could not agree on audio`, summary };
}

function authFailure(call, invite, origin, add) {
  const field = origin.status === 401 ? 'authorization' : 'proxy-authorization';
  const method = origin.cseqMethod;
  const by = where(origin.src);
  const challenge = header(origin, origin.status === 401 ? 'www-authenticate' : 'proxy-authenticate');
  const realm = param(challenge, 'realm');
  if (call.listOnly) {
    const tries = call.messages.filter((m) => m.method === method && m.retransmitOf === undefined).length;
    add('bad', tries > 1 ? 'Asked for a login again after a retry' : 'Asked for a login, and no retry followed', `${by} replied ${origin.status} and the exchange ended there. This list does not show whether a login was sent or what was wrong with it.`, SUSPECTED, [origin], 'Check the SIP username and password. Export the full messages to see whether the password or an expired token is the cause.');
    return { status: 'bad', label: 'Failed', headline: `${origin.status}: the login did not succeed`, summary: `${by} asked for a username and password, and the exchange never got past that.` };
  }
  const refused = (headline, summary) => ({ status: 'bad', label: 'Failed', headline: `${origin.status}: ${headline}`, summary });
  // Judge the exact request this reply belongs to, not just any request that carried a login.
  const sent = call.messages.find((m) => m.method === method && m.cseq === origin.cseq && m.branch === origin.branch)
    ?? call.messages.find((m) => m.method === method && m.cseq === origin.cseq);
  const login = sent && header(sent, field);
  if (!login) {
    add('bad', 'No credentials were sent', `${by} asked for a login${realm ? ` for "${realm}"` : ''}, and the trace shows no retry with one.`, PROVEN, [sent, origin], 'Configure a SIP username and password on the caller, or ask the far end to whitelist its IP address instead.');
    return refused('a login was required and none was sent', `${by} challenged the request, which is a normal first step. The caller should have sent it again with credentials and did not.`);
  }
  const user = param(login, 'username');
  const asked = call.messages.findLast((m) => m.index < sent.index && !m.isRequest && [401, 407].includes(m.status) && m.cseqMethod === method);
  const slow = between(asked, sent);
  if (/true/i.test(param(challenge, 'stale') ?? '') || /nonce|stale|expired/i.test(origin.reason)) {
    add('bad', 'The login token expired', `${by} rejected the one-time token (nonce), not the password.${slow > 5000 ? ` The caller took ${seconds(slow)} to answer the login challenge, which is long enough for a token to expire.` : ''}`, PROVEN, [asked, sent, origin], 'Make the caller answer the challenge at once, and retry automatically when it is given a new nonce.');
    return refused('the login token expired', `${by} asked for a fresh login and the caller did not complete it.`);
  }
  const worked = call.messages.find((m) => !m.isRequest && m.cseqMethod === method && is2xx(m));
  if (worked) {
    add('bad', 'A login that worked before was refused', `"${user}" was accepted earlier in this trace and is now being challenged again.`, PROVEN, [worked, sent, origin], 'Check whether the password changed, or whether requests are reaching different servers.');
  } else {
    add('bad', 'Credentials were sent and rejected', `The caller logged in as "${user}"${realm ? ` for realm "${realm}"` : ''}, and ${by} challenged it again.`, PROVEN, [sent, origin], 'Reset the SIP password on both sides, and check that the username and realm match exactly.');
  }
  return refused('the login was rejected', `The caller sent credentials for "${user}" and ${by} did not accept them.`);
}

function checkOffer(invite, add) {
  const audio = audioOf(invite?.sdp);
  if (audio && isPrivateIp(audio.addr) && invite.src.ip !== audio.addr && !isPrivateIp(invite.src.ip) && /\d/.test(invite.src.ip)) {
    add('warn', 'The caller advertised a private audio address', `The SDP asks for audio at ${audio.addr}, but the INVITE came from the public address ${where(invite.src)}. Audio sent there will not arrive unless the far end corrects for NAT.`, SUSPECTED, [invite], 'Set the external or public IP on the caller, or enable NAT handling (symmetric RTP) on the far end.');
  }
}

function answered(call, invite, answer, ringing, failures, add) {
  const msgs = call.messages;
  const ack = msgs.find((m) => m.method === 'ACK' && m.cseq === answer.cseq);
  const bye = msgs.find((m) => m.method === 'BYE');
  const repeats = msgs.filter((m) => m.retransmitOf !== undefined && !m.isRequest && is2xx(m) && m.cseqMethod === 'INVITE');
  const talk = between(answer, bye);
  const setup = between(invite, answer);
  const callerHungUp = bye && invite && bye.from?.tag === invite.from?.tag;
  const problems = [];
  const failover = failures.filter((m) => ![401, 407].includes(m.status));

  if (failures.some((m) => [401, 407].includes(m.status))) add('info', 'Login challenge, handled normally', 'The first INVITE was challenged for a password and the retry was accepted. This is standard.', PROVEN, failures.filter((m) => [401, 407].includes(m.status)));
  if (failover.length) add('info', 'Another route was tried first', `${failover.map((m) => `${where(m.src)} replied ${m.status} ${m.reason}`).join(', ')}, and the call then succeeded another way.`, PROVEN, failover);

  if (!ack && (repeats.length || (talk ?? 0) > 5000)) {
    problems.push('its "200 OK" was never acknowledged');
    const contact = answer.contact?.host;
    add('bad', 'The ACK is missing', `${where(answer.src)} answered with 200 OK${repeats.length ? ` and repeated it ${times(repeats.length)}` : ''}, but no ACK appears. Without an ACK the answering side drops the call after about 32 seconds.`, PROVEN, [answer, ...repeats.slice(0, 3), bye],
      isPrivateIp(contact) && !isPrivateIp(answer.src.ip)
        ? `The 200 OK tells the caller to send its ACK to ${contact}, a private address it cannot reach. Fix the Contact address (external IP or NAT setting) on ${where(answer.src)}.`
        : 'Check the Contact and Record-Route headers in the 200 OK: they decide where the ACK goes. A SIP ALG on a router is a frequent cause.');
  } else if (ack && repeats.some((m) => m.index > ack.index + 1)) {
    add('warn', 'The ACK may not have arrived', `${where(answer.src)} kept repeating its 200 OK after the ACK was sent.`, SUSPECTED, [ack, ...repeats.filter((m) => m.index > ack.index)], 'Check the path from the caller to the address in the Contact header.');
  }

  checkAnswer(invite, answer, ack, problems, add);
  checkMedia(call, answer, bye, problems, add);

  for (const re of msgs.filter((m) => m.method === 'INVITE' && m.to?.tag && m.retransmitOf === undefined)) {
    const bad = msgs.find((m) => !m.isRequest && m.cseqMethod === 'INVITE' && m.cseq === re.cseq && m.from?.tag === re.from?.tag && m.status >= 300 && ![401, 407, 491].includes(m.status));
    if (bad) add('warn', 'A mid-call change was refused', `${where(bad.src)} replied ${bad.status} ${bad.reason} to a re-INVITE (used for hold, transfer, codec change or session refresh).`, PROVEN, [re, bad], explainStatus(bad.status).check);
  }

  if (invite && ringing && between(invite, ringing) > 5000) add('warn', 'Slow to start ringing', `It took ${seconds(between(invite, ringing))} from dialling to ${ringing.status} ${ringing.reason}. Callers often hang up in silence like this.`, PROVEN, [invite, ringing], 'Compare the timing at each hop to find where the delay is.');

  let ending = 'The trace ends while the call is still up.';
  if (bye) {
    const who = invite ? callerHungUp ? 'the caller' : 'the answering side' : where(bye.src);
    ending = `${talk !== null ? `It lasted ${seconds(talk)} and` : 'It'} was ended by ${who} (${where(bye.src)}).`;
    const why = statedReasons(bye);
    if (why.length) add(why.some((w) => /cause (16|31):/.test(w)) ? 'info' : 'warn', 'Reason given for hanging up', `${why.join('. ')}.`, PROVEN, [bye]);
    if (ack && talk > 30000 && talk < 34000) add('warn', 'The call ended close to 32 seconds', 'That is the SIP limit for an unacknowledged answer. It could be coincidence, but a cluster of calls ending at 32 seconds means the ACK is being lost beyond this capture point.', SUSPECTED, [answer, bye], 'Check whether other calls end at the same length.');
    const expires = parseInt(header(answer, 'session-expires'), 10);
    const refreshed = msgs.some((m) => m.index > answer.index && ((m.method === 'INVITE' && m.to?.tag) || m.method === 'UPDATE'));
    if (expires && !refreshed && talk > expires * 600 && talk < expires * 1050) add('warn', 'The session timer probably ended the call', `The two sides agreed to refresh the call every ${expires} seconds. No refresh appears, and the call ended after ${seconds(talk)}.`, SUSPECTED, [answer, bye], 'Check that the side named as refresher sends a re-INVITE or UPDATE, or turn session timers off.');
  }

  const answeredIn = setup !== null ? `The call was answered after ${seconds(setup)}. ` : 'The call was answered. ';
  if (problems.length) return { status: 'bad', label: 'Answered, with a fault', headline: `The call connected, but ${problems[0]}`, summary: answeredIn + ending };
  return { status: 'good', label: 'Connected', headline: bye ? 'The call connected and ended normally' : 'The call connected', summary: `${answeredIn}${ending}` };
}

function checkAnswer(invite, answer, ack, problems, add) {
  // With late offer the 200 carries the offer and the ACK carries the answer.
  const late = !invite?.sdp && ack?.sdp;
  const offered = audioOf(late ? answer.sdp : invite?.sdp);
  const replyMsg = late ? ack : answer;
  const chosen = audioOf(replyMsg.sdp);
  if (!offered || !chosen) return;
  if (chosen.port === 0) {
    problems.push('the audio stream was refused');
    add('bad', 'Audio was switched off in the answer', 'The answer sets the audio port to 0, which refuses the audio stream.', PROVEN, [replyMsg], 'Compare codecs and encryption mode on both sides.');
    return;
  }
  const shared = chosen.codecs.filter((c) => offered.codecs.includes(c));
  if (!shared.length) {
    problems.push('the two sides picked different codecs');
    add('bad', 'The answer uses a codec that was not offered', `Offered ${codecs(offered)}; answered ${codecs(chosen)}. Expect silence or noise.`, PROVEN, [invite, replyMsg], 'Fix the codec list on the answering side.');
  } else add('info', 'Agreed codec', `${codecLabel(shared[0])}${chosen.secure ? ', encrypted (SRTP)' : ''}.`, PROVEN, [invite, replyMsg]);
  if (offered.secure !== chosen.secure) {
    problems.push('only one side is encrypting audio');
    add('bad', 'Encryption mismatch', `One side uses ${offered.proto} and the other ${chosen.proto}. Neither can decode the other.`, PROVEN, [invite, replyMsg], 'Use the same encryption mode on both sides.');
  }
  if (['sendonly', 'recvonly', 'inactive'].includes(chosen.dir) && offered.dir === 'sendrecv') {
    add('warn', 'The call was answered with one-way audio', `The answer is marked "${chosen.dir}" although the offer was two-way.`, PROVEN, [replyMsg], 'Check for hold or music-on-hold settings on the answering side.');
  }
  if (offered.dtmf && !chosen.dtmf) add('warn', 'Keypad tones may not work', 'The caller offered telephone-event for keypad digits and the answer left it out, so IVR key presses may be missed.', SUSPECTED, [invite, replyMsg], 'Enable RFC 2833/4733 DTMF on the answering side.');
  if (isPrivateIp(chosen.addr) && !isPrivateIp(replyMsg.src.ip) && /\d/.test(replyMsg.src.ip)) {
    add('warn', 'The answering side advertised a private audio address', `It asks for audio at ${chosen.addr}, but its signalling comes from ${where(replyMsg.src)}. The caller's voice may never arrive.`, SUSPECTED, [replyMsg], 'Set the external or public IP on the answering side.');
  }
}

function checkMedia(call, answer, bye, problems, add) {
  if (!call.media.length) return;
  // A media relay shows the same audio on two hops, so take the busiest hop instead of adding them up.
  const count = (toCaller) => {
    const hops = {};
    for (const f of call.media) if (f.toCaller === toCaller && f.last >= answer.t) hops[`${f.src.ip}>${f.dst.ip}`] = (hops[`${f.src.ip}>${f.dst.ip}`] ?? 0) + f.packets;
    return Math.max(0, ...Object.values(hops));
  };
  const [toCaller, toCallee] = [count(true), count(false)];
  if (Boolean(toCaller) !== Boolean(toCallee)) {
    problems.push('audio flowed in one direction only');
    const deaf = toCaller ? 'the person called' : 'the caller';
    add('bad', 'One-way audio', `${(toCaller || toCallee).toLocaleString('en')} audio packets went to ${toCaller ? 'the caller' : 'the person called'} and none went the other way, so ${deaf} would hear silence. This holds if the capture point sees both directions.`, SUSPECTED, [answer, bye], 'Check the audio address in each SDP, then the firewall rules for the RTP port range.');
  } else if (toCaller) add('info', 'Audio flowed both ways', `${toCaller.toLocaleString('en')} packets to the caller, ${toCallee.toLocaleString('en')} to the person called.`, PROVEN);
  for (const f of call.media) {
    const loss = f.lost / (f.packets + f.lost);
    if (loss > 0.01 && f.packets > 50) add(loss > 0.05 ? 'bad' : 'warn', `${(loss * 100).toFixed(1)}% audio loss towards the ${f.toCaller ? 'caller' : 'person called'}`, `${f.lost} of ${f.packets + f.lost} packets from ${where(f.src)} to ${where(f.dst)} are missing at the capture point. Above about 3% it is usually audible.`, PROVEN, [], 'Check the network path before the capture point.');
  }
}

function diagnoseOther(call, add) {
  const msgs = call.messages;
  const name = call.kind;
  const requests = msgs.filter((m) => m.method === name);
  const finals = msgs.filter((m) => !m.isRequest && m.cseqMethod === name && m.status >= 200);
  const last = finals.at(-1);
  if (!last) {
    if (!requests.length) return { status: 'warn', label: 'Partial', headline: 'Only part of this exchange was captured', summary: 'Neither the request nor its final reply is in this trace.' };
    if (name === 'ACK') return { status: 'info', label: 'Partial', headline: 'A lone ACK', summary: 'The rest of this call is not in the trace.' };
    add('bad', `${name} went unanswered`, `Sent ${times(requests.length)} to ${where(requests[0].dst)} with no final reply.`, PROVEN, requests, 'Check that the destination is reachable: firewall, port, transport, server health.');
    return { status: 'bad', label: 'No response', headline: `${where(requests[0].dst)} never replied to ${name}`, summary: 'This is a reachability problem, not a refusal.' };
  }
  if (is2xx(last)) {
    const challenged = finals.some((m) => [401, 407].includes(m.status));
    const what = name === 'REGISTER' ? 'The device registered successfully' : name === 'OPTIONS' ? 'The far end is alive' : `${name} succeeded`;
    return { status: 'good', label: 'OK', headline: what, summary: `${where(last.src)} replied ${last.status} ${last.reason}.${challenged ? ' The login challenge before it is normal.' : ''}` };
  }
  if (last.status === 401 || last.status === 407) return authFailure(call, requests[0], last, add);
  if (name === 'OPTIONS') return { status: 'good', label: 'Reachable', headline: 'The far end is alive', summary: `It replied ${last.status} ${last.reason}. Any reply to an OPTIONS ping proves the path works.` };
  const { what, check } = explainStatus(last.status);
  add('bad', `${last.status} ${last.reason}`, what, PROVEN, [requests.at(-1), last]);
  add('warn', 'What to check', check, SUSPECTED, [last]);
  return { status: 'bad', label: 'Failed', headline: `${name} failed with ${last.status} ${last.reason}`, summary: what };
}
