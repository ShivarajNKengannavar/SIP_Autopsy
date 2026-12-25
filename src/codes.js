// Plain-English meaning of SIP status codes, Q.850 causes and SIP Warning codes.
// Each status: [what happened, what to check]

export const STATUS = {
  300: ['The number maps to several destinations and the caller has to choose one.', 'Check why the far end returned a choice instead of routing the call.'],
  301: ['The destination has moved permanently to a new address.', 'Use the address in the Contact header.'],
  302: ['The call was redirected to another address.', 'Check that the caller follows redirects; many trunks do not.'],
  400: ['The far end could not understand the request.', 'Look for a malformed or missing header in the request; the reason phrase often names it.'],
  401: ['The far end asked for a username and password, and the call never got past that.', 'Check the SIP username, password and realm.'],
  402: ['Payment is required.', 'Check balance or credit with the provider.'],
  403: ['The far end understood the request and refused it.', 'Usual suspects: source IP not whitelisted, caller ID not allowed on this trunk, number format not accepted, or an account block. Compare with a call that works.'],
  404: ['The far end does not know this number.', 'Check the dialled number and its format (+91…, 91…, 0…), and that it is provisioned at the far end.'],
  405: ['The far end does not allow this type of request.', 'Compare the method with the Allow header in the response.'],
  406: ['The far end cannot produce a response the caller would accept.', 'Check the Accept header and the SDP offer.'],
  407: ['A proxy asked for a username and password, and the call never got past that.', 'Check the SIP username, password and realm.'],
  408: ['A server gave up waiting for the next hop to answer.', 'Check that the next hop is up and reachable: IP, port, firewall, transport.'],
  410: ['The number used to exist here and is gone.', 'Confirm the number is still active.'],
  413: ['The request was too large.', 'Trim headers or codecs.'],
  415: ['The body type is not supported.', 'Check Content-Type; the far end lists what it takes in the Accept header.'],
  416: ['The address type in the request URI is not supported.', 'Check sip: versus sips: versus tel:.'],
  420: ['The caller required a SIP extension the far end does not support.', 'Compare Require in the request with Unsupported in the response.'],
  421: ['The far end needs a SIP extension the caller did not offer.', 'See the Require header in the response.'],
  422: ['The session timer is shorter than the far end allows.', 'Raise Session-Expires to at least the Min-SE value in the response.'],
  423: ['The registration expiry is too short.', 'Raise Expires to at least the Min-Expires value in the response.'],
  428: ['The far end wants a signed caller identity (STIR/SHAKEN).', 'Add an Identity header, or ask the provider about attestation.'],
  433: ['Anonymous calls are not accepted.', 'Send a caller ID.'],
  436: ['The caller identity certificate could not be fetched.', 'Check the info URL in the Identity header.'],
  437: ['The caller identity certificate is not trusted.', 'Check the certificate and who issued it.'],
  438: ['The caller identity signature is not valid.', 'Check that From, To and Date were not changed after signing.'],
  480: ['The number is known, but the person or device cannot be reached right now.', 'Check whether the device is registered, on do-not-disturb, or simply did not answer.'],
  481: ['The far end has no record of this call.', 'Usually a mismatch in tags or Call-ID, or one side ended the call earlier.'],
  482: ['The request looped back to a server it had already visited.', 'Check the routing rules for a loop.'],
  483: ['The request passed through too many servers.', 'Nearly always a routing loop. Check Via headers for repeats.'],
  484: ['The number is incomplete.', 'Check the number of digits and the prefix.'],
  485: ['The number matches more than one destination.', 'Dial a more specific address.'],
  486: ['The person called is busy.', 'No fault in the signalling. If it happens on every call, check the channel limit on that line.'],
  487: ['The call was cancelled before it was answered.', 'Look at who sent CANCEL and how long it rang.'],
  488: ['The far end rejected the media offer, which nearly always means no codec in common.', 'Enable a shared codec on both sides, and check that both use the same encryption mode (RTP or SRTP).'],
  489: ['The event type is not supported.', 'Check the Event header.'],
  491: ['Both sides tried to change the call at the same moment.', 'Normally clears on retry.'],
  493: ['The far end could not decrypt the message.', 'Check S/MIME settings.'],
  500: ['The far end hit an internal error.', 'Needs the far end\'s own logs. Give them the Call-ID and time.'],
  501: ['The far end does not implement this request.', 'Check the method and the far end\'s capabilities.'],
  502: ['A gateway got a bad reply from the network behind it.', 'Check the Reason header for a Q.850 cause, then ask the carrier.'],
  503: ['The far end is overloaded, down for maintenance, or out of channels.', 'Check channel limits and calls-per-second limits on the trunk, then the health of the far end.'],
  504: ['A server timed out waiting for another server, often DNS or the carrier.', 'Check DNS and the hop behind the one that replied.'],
  505: ['The SIP version is not supported.', 'Check the request line.'],
  513: ['The message is too big.', 'Trim headers or codecs, or use TCP.'],
  600: ['The person called is busy everywhere.', 'No fault in the signalling.'],
  603: ['The person called declined the call.', 'No fault in the signalling. Some carriers also send 603 when they block a call as spam.'],
  604: ['The number does not exist anywhere.', 'Check the dialled number.'],
  606: ['The far end wants to talk but cannot accept the media offered.', 'Check codecs, bandwidth and encryption mode.'],
  607: ['The person called marked this call as unwanted.', 'Check the reputation of the caller ID.'],
  608: ['A call-blocking service rejected the call.', 'Check the reputation of the caller ID.'],
};

const CLASS = { 3: 'The call was redirected.', 4: 'The far end rejected the request.', 5: 'The far end failed to handle the request.', 6: 'The call was refused everywhere.' };
export function explainStatus(code) {
  const [what, check] = STATUS[code] ?? [CLASS[Math.floor(code / 100)] ?? 'Unusual status code.', 'Look at the reason phrase, and any Reason or Warning header, in the response.'];
  return { what, check };
}

export const Q850 = {
  1: 'the number is not assigned', 2: 'no route to the transit network', 3: 'no route to the destination',
  16: 'normal hang-up', 17: 'the person called is busy', 18: 'the phone did not respond', 19: 'it rang but nobody answered',
  20: 'the subscriber is absent (phone off or out of coverage)', 21: 'the call was rejected', 22: 'the number has changed',
  27: 'the destination is out of order', 28: 'the number is incomplete or badly formatted', 29: 'the facility was rejected',
  31: 'normal, unspecified', 34: 'no channel available (all lines in use)', 38: 'the network is out of order',
  41: 'temporary network failure', 42: 'the exchange is congested', 44: 'the requested channel is not available',
  47: 'resources unavailable', 50: 'the service is not subscribed', 55: 'incoming calls are barred', 57: 'the bearer capability is not authorised',
  58: 'the bearer capability is not available right now', 63: 'the service is not available', 65: 'the bearer capability is not implemented',
  69: 'the facility is not implemented', 79: 'the service is not implemented', 87: 'the caller is not in the closed user group',
  88: 'incompatible destination (often a codec or bearer mismatch)', 95: 'invalid message', 96: 'a mandatory element is missing',
  97: 'the message type is not supported', 102: 'a network timer expired', 111: 'protocol error', 127: 'interworking, unspecified',
};

export const WARNING = {
  300: 'incompatible network protocol', 301: 'incompatible network address formats', 302: 'incompatible transport protocol',
  303: 'incompatible bandwidth units', 304: 'media type not available', 305: 'incompatible media format (no codec in common)',
  306: 'a media attribute was not understood', 307: 'a session description parameter was not understood',
  330: 'multicast is not available', 331: 'unicast is not available', 370: 'insufficient bandwidth',
};

const STANDARD = new Set(`trying|ringing|call is being forwarded|session progress|ok|accepted|multiple choices|moved permanently|moved temporarily
bad request|unauthorized|payment required|forbidden|not found|method not allowed|not acceptable|proxy authentication required|request timeout|gone
request entity too large|unsupported media type|unsupported uri scheme|bad extension|extension required|session interval too small|interval too brief
temporarily unavailable|temporarily not available|call/transaction does not exist|call leg/transaction does not exist|loop detected|too many hops|address incomplete|ambiguous
busy here|request terminated|request cancelled|not acceptable here|bad event|request pending|undecipherable|server internal error|internal server error|not implemented|bad gateway
service unavailable|server time-out|server timeout|gateway timeout|gateway time-out|version not supported|message too large|busy everywhere|decline|declined
does not exist anywhere|unwanted|rejected|error|`.split(/[|\n]/));

/** True when the server wrote its own reason phrase, which is often the best clue in the trace. */
export const isCustomReason = (phrase) => !STANDARD.has((phrase ?? '').trim().toLowerCase());
