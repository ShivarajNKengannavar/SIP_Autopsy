// SIP message and SDP parsing (RFC 3261, RFC 4566).

const COMPACT = {
  i: 'call-id', m: 'contact', e: 'content-encoding', l: 'content-length', c: 'content-type',
  f: 'from', s: 'subject', k: 'supported', t: 'to', v: 'via', o: 'event', r: 'refer-to', x: 'session-expires',
};

export const METHODS = ['INVITE', 'ACK', 'BYE', 'CANCEL', 'REGISTER', 'OPTIONS', 'PRACK', 'UPDATE', 'INFO',
  'REFER', 'NOTIFY', 'SUBSCRIBE', 'MESSAGE', 'PUBLISH'];

const REQUEST = /^([A-Z]+) (\S+) SIP\/2\.0\s*$/;
const STATUS = /^SIP\/2\.0 (\d{3}) ?(.*)$/;

export function parseSip(raw) {
  const text = raw.replace(/\r\n/g, '\n');
  const split = text.indexOf('\n\n');
  const head = split < 0 ? text : text.slice(0, split);
  const body = split < 0 ? '' : text.slice(split + 2);
  const lines = head.replace(/\n[ \t]+/g, ' ').split('\n'); // unfold continuation lines

  const msg = { raw: text, startLine: lines[0].trim(), headers: [], body };
  const req = REQUEST.exec(lines[0]);
  const res = STATUS.exec(lines[0]);
  if (req) Object.assign(msg, { isRequest: true, method: req[1], uri: req[2] });
  else if (res) Object.assign(msg, { isRequest: false, status: Number(res[1]), reason: res[2].trim() });
  else return null;

  for (const line of lines.slice(1)) {
    const colon = line.indexOf(':');
    if (colon < 1) continue;
    const name = line.slice(0, colon).trim();
    const lower = name.toLowerCase();
    msg.headers.push({ name, key: COMPACT[lower] ?? lower, value: line.slice(colon + 1).trim() });
  }

  msg.callId = header(msg, 'call-id') ?? '';
  const cseq = /^(\d+)\s+(\S+)/.exec(header(msg, 'cseq') ?? '');
  msg.cseq = cseq ? Number(cseq[1]) : null;
  msg.cseqMethod = cseq ? cseq[2].toUpperCase() : msg.method ?? '';
  msg.from = parseAddress(header(msg, 'from'));
  msg.to = parseAddress(header(msg, 'to'));
  msg.contact = parseAddress(header(msg, 'contact'));
  msg.vias = headerList(msg, 'via').map(parseVia);
  msg.branch = msg.vias[0]?.branch ?? '';

  const type = (header(msg, 'content-type') ?? '').toLowerCase();
  if (type.includes('application/sdp') || (!type && /^v=0/.test(body))) msg.sdp = parseSdp(body);
  else if (type.startsWith('multipart/')) {
    const at = body.search(/^v=0/m);
    if (at >= 0) msg.sdp = parseSdp(body.slice(at).split(/\n--/)[0]);
  }
  return msg;
}

export function header(msg, key) {
  return msg.headers.find((h) => h.key === key)?.value;
}

/** All values of a header, splitting comma-joined ones but not commas inside quotes or <>. */
export function headerList(msg, key) {
  return msg.headers.filter((h) => h.key === key)
    .flatMap((h) => h.value.match(/(?:"(?:\\.|[^"\\])*"|<[^>]*>|[^,"<])+/g) ?? [])
    .map((v) => v.trim()).filter(Boolean);
}

export function param(value, name) {
  const m = new RegExp(`[;,\\s]${name}\\s*=\\s*(?:"([^"]*)"|([^;,\\s>]+))`, 'i').exec(value ?? '');
  return m ? m[1] ?? m[2] : undefined;
}

function parseAddress(value) {
  if (!value) return null;
  const bracket = /<([^>]*)>(.*)$/.exec(value);
  const uri = bracket ? bracket[1] : value.split(';')[0].trim();
  const params = bracket ? bracket[2] : value.slice(value.split(';')[0].length);
  return { uri, ...parseUri(uri), tag: param(params, 'tag') };
}

export function parseUri(uri) {
  const tel = /^tel:([^;]+)/i.exec(uri ?? '');
  if (tel) return { user: tel[1], host: '' };
  const m = /^sips?:(?:([^@]*)@)?(\[[^\]]+\]|[^:;?>]+)(?::(\d+))?/i.exec(uri ?? '');
  if (!m) return { user: '', host: '' };
  return { user: (m[1] ?? '').split(/[;:]/)[0], host: m[2].replace(/[[\]]/g, ''), port: m[3] ? Number(m[3]) : null };
}

function parseVia(value) {
  const m = /^SIP\s*\/\s*2\.0\s*\/\s*(\S+)\s+(\[[^\]]+\]|[^:;\s]+)(?::(\d+))?/i.exec(value);
  return {
    transport: m?.[1]?.toUpperCase() ?? '', host: m?.[2]?.replace(/[[\]]/g, '') ?? '', port: m?.[3] ? Number(m[3]) : null,
    branch: param(value, 'branch') ?? '', received: param(value, 'received'), rport: Number(param(value, 'rport')) || null,
  };
}

const STATIC_PT = { 0: 'PCMU', 3: 'GSM', 4: 'G723', 8: 'PCMA', 9: 'G722', 13: 'CN', 15: 'G728', 18: 'G729', 26: 'JPEG', 31: 'H261', 34: 'H263' };
const FRIENDLY = { PCMU: 'G.711 µ-law (PCMU)', PCMA: 'G.711 A-law (PCMA)', G729: 'G.729', G722: 'G.722', OPUS: 'Opus', G723: 'G.723', ILBC: 'iLBC', AMR: 'AMR', 'AMR-WB': 'AMR-WB' };
export const codecLabel = (name) => FRIENDLY[name] ?? name;

export function parseSdp(text) {
  const sdp = { media: [] };
  let media = null;
  let addr = null;
  let dir = 'sendrecv';
  for (const line of text.split(/\r?\n/)) {
    const m = /^([a-z])=(.*)$/.exec(line.trim());
    if (!m) continue;
    const [, type, value] = m;
    if (type === 'c') {
      const ip = value.split(/\s+/)[2]?.split('/')[0];
      if (media) media.addr = ip; else addr = ip;
    } else if (type === 'm') {
      const [kind, port, proto, ...fmts] = value.trim().split(/\s+/);
      media = { kind, port: parseInt(port, 10), proto: proto ?? '', fmts, rtpmap: {}, addr, dir, crypto: false };
      sdp.media.push(media);
    } else if (type === 'a') {
      if (/^(sendrecv|sendonly|recvonly|inactive)$/.test(value)) {
        if (media) media.dir = value; else dir = value;
      } else if (media) {
        const map = /^rtpmap:(\d+)\s+([^/\s]+)/.exec(value);
        if (map) media.rtpmap[map[1]] = map[2].toUpperCase();
        if (/^(crypto|fingerprint):/.test(value)) media.crypto = true;
        const ptime = /^ptime:(\d+)/.exec(value);
        if (ptime) media.ptime = Number(ptime[1]);
      }
    }
  }
  for (const m of sdp.media) {
    const names = m.fmts.map((f) => m.rtpmap[f] ?? STATIC_PT[f] ?? `payload ${f}`);
    m.dtmf = names.includes('TELEPHONE-EVENT');
    m.codecs = [...new Set(names.filter((n) => n !== 'TELEPHONE-EVENT' && n !== 'CN'))];
    m.secure = /SAVP/.test(m.proto);
  }
  return sdp;
}

export const audioOf = (sdp) => sdp?.media.find((m) => m.kind === 'audio');

export function isPrivateIp(ip) {
  return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.|f[cd][0-9a-f]{2}:|fe80:)/i.test(ip ?? '');
}
export const isIp = (s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s ?? '') || /^[0-9a-f:.]*:[0-9a-f:.]*$/i.test(s ?? '');
