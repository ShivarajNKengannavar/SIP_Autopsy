// Reads pcap and pcapng captures; pulls out SIP messages (UDP and TCP) and RTP stream statistics.

const SIP_START = /^(?:[A-Z]{3,12} (?:sips?|tel):|SIP\/2\.0 \d{3})/i;
const latin1 = new TextDecoder('latin1');
const utf8 = new TextDecoder('utf-8');

export function isCapture(buf) {
  if (buf.byteLength < 24) return false;
  const magic = new DataView(buf).getUint32(0);
  return [0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1, 0x0a0d0d0a].includes(magic);
}

export function* readPackets(buf) {
  const magic = new DataView(buf).getUint32(0);
  if (magic === 0x0a0d0d0a) yield* readPcapng(buf);
  else yield* readPcap(buf);
}

function* readPcap(buf) {
  const view = new DataView(buf);
  const magic = view.getUint32(0);
  const le = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
  const nano = magic === 0xa1b23c4d || magic === 0x4d3cb2a1;
  const link = view.getUint32(20, le) & 0xffff;
  let at = 24;
  while (at + 16 <= buf.byteLength) {
    const t = view.getUint32(at, le) * 1000 + view.getUint32(at + 4, le) / (nano ? 1e6 : 1e3);
    const len = view.getUint32(at + 8, le);
    const orig = view.getUint32(at + 12, le);
    at += 16;
    if (at + len > buf.byteLength) return;
    yield { t, link, data: new Uint8Array(buf, at, len), cut: len < orig };
    at += len;
  }
}

function* readPcapng(buf) {
  const view = new DataView(buf);
  let le = true;
  let ifaces = [];
  let at = 0;
  while (at + 12 <= buf.byteLength) {
    const type = view.getUint32(at, le);
    if (type === 0x0a0d0d0a) { le = view.getUint32(at + 8, true) === 0x1a2b3c4d; ifaces = []; }
    const size = view.getUint32(at + 4, le);
    if (size < 12 || at + size > buf.byteLength) return;
    const end = at + size - 4;
    if (type === 1) {
      const iface = { link: view.getUint16(at + 8, le), perSecond: 1e6 };
      for (let o = at + 16; o + 4 <= end;) {
        const code = view.getUint16(o, le);
        const len = view.getUint16(o + 2, le);
        if (code === 0) break;
        if (code === 9) { const r = view.getUint8(o + 4); iface.perSecond = r & 0x80 ? 2 ** (r & 0x7f) : 10 ** r; }
        o += 4 + Math.ceil(len / 4) * 4;
      }
      ifaces.push(iface);
    } else if (type === 6 && at + 28 <= end) {
      const iface = ifaces[view.getUint32(at + 8, le)];
      const len = view.getUint32(at + 20, le);
      if (iface && at + 28 + len <= end) {
        const ticks = view.getUint32(at + 12, le) * 2 ** 32 + view.getUint32(at + 16, le);
        yield { t: (ticks / iface.perSecond) * 1000, link: iface.link, data: new Uint8Array(buf, at + 28, len), cut: len < view.getUint32(at + 24, le) };
      }
    }
    at += size;
  }
}

const u16 = (b, i) => (b[i] << 8) | b[i + 1];
const u32 = (b, i) => ((b[i] << 24) | (b[i + 1] << 16) | (b[i + 2] << 8) | b[i + 3]) >>> 0;

/** Strips the link layer; returns the IP packet, or null when it is not IP. */
function toIp(link, d) {
  let at;
  let type;
  if (link === 1) { type = u16(d, 12); at = 14; }
  else if (link === 113) { type = u16(d, 14); at = 16; }
  else if (link === 276) { type = u16(d, 0); at = 20; }
  else if (link === 0 || link === 108) at = 4;
  else if (link === 12 || link === 14 || link === 101 || link === 228 || link === 229) at = 0;
  else return null;
  while (type === 0x8100 || type === 0x88a8) { type = u16(d, at + 2); at += 4; }
  if (type !== undefined && type !== 0x0800 && type !== 0x86dd) return null;
  return d.subarray(at);
}

function ipv6Text(b, i) {
  const full = Array.from({ length: 8 }, (_, k) => u16(b, i + k * 2).toString(16)).join(':');
  const zeros = (full.match(/\b0(?::0)+\b/g) ?? []).sort((x, y) => y.length - x.length)[0];
  if (!zeros) return full;
  return zeros.length === 15 ? '::' : full.replace(new RegExp(`\\b${zeros}\\b`), ':').replace(/:{3}/, '::');
}

function parseIp(p) {
  const version = p[0] >> 4;
  if (version === 4 && p.length >= 20) {
    const ihl = (p[0] & 15) * 4;
    const total = u16(p, 2) || p.length; // 0 when segmentation offload is on
    const flags = u16(p, 6);
    return {
      src: p.subarray(12, 16).join('.'), dst: p.subarray(16, 20).join('.'), proto: p[9],
      id: u16(p, 4), offset: (flags & 0x1fff) * 8, more: Boolean(flags & 0x2000), data: p.subarray(ihl, Math.min(total, p.length)),
    };
  }
  if (version === 6 && p.length >= 40) {
    const out = { src: ipv6Text(p, 8), dst: ipv6Text(p, 24), id: 0, offset: 0, more: false };
    const end = Math.min(40 + (u16(p, 4) || p.length), p.length);
    let next = p[6];
    let at = 40;
    while ([0, 43, 44, 60].includes(next) && at + 8 <= end) {
      if (next === 44) {
        out.offset = u16(p, at + 2) & 0xfff8; out.more = Boolean(p[at + 3] & 1); out.id = u32(p, at + 4);
      }
      const size = next === 44 ? 8 : (p[at + 1] + 1) * 8;
      next = p[at];
      at += size;
    }
    return { ...out, proto: next, data: p.subarray(at, end) };
  }
  return null;
}

function concat(chunks) {
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}

/** Rejoins IP fragments. INVITEs with a large SDP often exceed the MTU, so this matters for SIP. */
function defragment(ip, pending) {
  if (!ip.more && ip.offset === 0) return ip;
  const key = `${ip.src}|${ip.dst}|${ip.proto}|${ip.id}`;
  const parts = pending.get(key) ?? new Map();
  parts.set(ip.offset, ip);
  pending.set(key, parts);
  const chunks = [];
  let at = 0;
  for (;;) {
    const part = parts.get(at);
    if (!part) return null;
    chunks.push(part.data);
    at += part.data.length;
    if (!part.more) break;
  }
  pending.delete(key);
  return { ...ip, data: concat(chunks) };
}

export function extract(buf) {
  const messages = [];
  const flows = new Map();
  const tcp = new Map();
  const fragments = new Map();
  const unknownLinks = new Set();
  let packets = 0;
  let cutSip = 0;
  let tls = 0;

  for (const pkt of readPackets(buf)) {
    packets++;
    if (pkt.data.length < 20) continue;
    const raw = toIp(pkt.link, pkt.data);
    if (!raw) { if (![1, 113, 276].includes(pkt.link)) unknownLinks.add(pkt.link); continue; }
    const parsed = parseIp(raw);
    const ip = parsed && defragment(parsed, fragments);
    if (!ip || ip.data.length < 8) continue;
    const src = { ip: ip.src, port: u16(ip.data, 0) };
    const dst = { ip: ip.dst, port: u16(ip.data, 2) };
    if (ip.proto === 17) {
      const data = ip.data.subarray(8);
      if (looksLikeSip(data)) {
        if (pkt.cut) cutSip++;
        messages.push({ t: pkt.t, src, dst, transport: 'UDP', raw: utf8.decode(data) });
      } else if (u32(data, 0) === 0x48455033) {
        const inner = readHep(data);
        if (inner) messages.push(inner);
      } else addRtp(flows, pkt.t, src, dst, data);
    } else if (ip.proto === 6 && ip.data.length >= 20) {
      const data = ip.data.subarray((ip.data[12] >> 4) * 4);
      if (data[0] === 0x16 && data[1] === 3 && [src.port, dst.port].some((p) => p === 5061 || p === 5081)) tls++;
      addTcp(tcp, pkt.t, src, dst, u32(ip.data, 4), Boolean(ip.data[13] & 2), data);
    }
  }
  for (const stream of tcp.values()) messages.push(...sipFromTcp(stream));
  messages.sort((a, b) => a.t - b.t);

  const warnings = [];
  if (cutSip) warnings.push(`${cutSip} SIP packet(s) were cut short by the capture's snap length, so headers or SDP may be missing. Capture with "tcpdump -s 0".`);
  if (tls) warnings.push('This capture has TLS traffic on a SIP port. Encrypted SIP cannot be read from a capture; use the server\'s own SIP log instead.');
  if (fragments.size) warnings.push(`${fragments.size} IP packet(s) arrived with fragments missing. A lost fragment can make a large INVITE vanish.`);
  if (unknownLinks.size) warnings.push(`Unsupported link type(s) skipped: ${[...unknownLinks].join(', ')}.`);
  return { messages, rtp: [...flows.values()].filter((f) => f.packets >= 5), warnings, packets };
}

/** Unwraps HEP3, the format capture agents such as heplify use to send SIP to Homer. */
function readHep(d) {
  const chunks = {};
  for (let at = 6; at + 6 <= d.length;) {
    const size = u16(d, at + 4);
    if (size < 6 || at + size > d.length) break;
    if (u16(d, at) === 0) chunks[u16(d, at + 2)] = d.subarray(at + 6, at + size);
    at += size;
  }
  const { 2: proto, 3: src4, 4: dst4, 5: src6, 6: dst6, 7: srcPort, 8: dstPort, 9: sec, 10: usec, 15: payload } = chunks;
  if (!payload || !looksLikeSip(payload) || !(src4 && dst4 || src6 && dst6) || !srcPort || !dstPort || !sec) return null;
  const ip = (v4, v6) => (v4 ? v4.join('.') : ipv6Text(v6, 0));
  return {
    t: u32(sec, 0) * 1000 + (usec ? u32(usec, 0) / 1000 : 0), src: { ip: ip(src4, src6), port: u16(srcPort, 0) }, dst: { ip: ip(dst4, dst6), port: u16(dstPort, 0) },
    transport: proto?.[0] === 6 ? 'TCP' : 'UDP', raw: utf8.decode(payload),
  };
}

function looksLikeSip(d) {
  return d.length > 20 && d[0] >= 65 && d[0] <= 90 && SIP_START.test(latin1.decode(d.subarray(0, 40)));
}

function addRtp(flows, t, src, dst, d) {
  if (d.length < 12 || d[0] >> 6 !== 2) return;
  const pt = d[1] & 0x7f;
  if (pt >= 64 && pt <= 95) return; // RTCP
  const ssrc = u32(d, 8);
  const seq = u16(d, 2);
  const key = `${src.ip}:${src.port}>${dst.ip}:${dst.port}/${ssrc}`;
  const f = flows.get(key);
  if (!f) {
    flows.set(key, { src, dst, ssrc, pt, packets: 1, first: t, last: t, base: seq, top: seq, get lost() { return Math.max(0, this.top - this.base + 1 - this.packets); } });
    return;
  }
  f.packets++;
  f.last = t;
  const step = ((seq - f.top) << 16) >> 16; // signed 16-bit distance survives sequence wrap
  if (step > 0) f.top += step;
}

function addTcp(tcp, t, src, dst, seq, syn, data) {
  const key = `${src.ip}:${src.port}>${dst.ip}:${dst.port}`;
  let s = tcp.get(key);
  if (!s || (syn && s.segments.length)) {
    if (s) tcp.set(`${key}#${tcp.size}`, s); // port reuse: keep the older connection
    s = { src, dst, base: syn ? (seq + 1) >>> 0 : seq, segments: [] };
    tcp.set(key, s);
  }
  if (data.length) s.segments.push({ at: (seq - s.base) | 0, t, data });
}

function sipFromTcp({ src, dst, segments }) {
  if (!segments.some((s) => looksLikeSip(s.data))) return [];
  segments.sort((a, b) => a.at - b.at);
  const runs = []; // contiguous byte ranges; a capture gap starts a new one
  for (const s of segments) {
    let run = runs.at(-1);
    if (!run || s.at > run.end) runs.push(run = { start: s.at, end: s.at, chunks: [], marks: [] });
    const fresh = s.data.subarray(run.end - s.at);
    if (!fresh.length) continue;
    run.marks.push({ at: run.end - run.start, t: s.t });
    run.chunks.push(fresh);
    run.end += fresh.length;
  }
  return runs.flatMap((run) => {
    const bytes = concat(run.chunks);
    const text = latin1.decode(bytes); // one char per byte, so Content-Length works as an index
    const start = /[A-Z]{3,12} (?:sips?|tel):\S+ SIP\/2\.0\r\n|SIP\/2\.0 \d{3}[^\r\n]*\r\n/g;
    const out = [];
    let m;
    while ((m = start.exec(text))) {
      const headEnd = text.indexOf('\r\n\r\n', m.index);
      if (headEnd < 0) break;
      const len = Number(/\r\n(?:content-length|l)\s*:\s*(\d+)/i.exec(text.slice(m.index, headEnd))?.[1] ?? 0);
      const end = Math.min(headEnd + 4 + len, text.length);
      const t = run.marks.findLast((k) => k.at <= m.index).t;
      out.push({ t, src, dst, transport: 'TCP', raw: utf8.decode(bytes.subarray(m.index, end)) });
      start.lastIndex = end;
    }
    return out;
  });
}
