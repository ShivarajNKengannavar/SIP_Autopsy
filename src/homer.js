// Reads Homer 7 data saved as JSON: API responses, or rows of its hep_proto_1_call table (one array, or one row per line).

import { parseSip } from './sip.js';

/** Returns null when the text is not Homer JSON, so the caller can try other formats. */
export function parseHomer(text) {
  if (!/^\s*[[{]/.test(text)) return null;
  const roots = readJson(text);
  if (!roots) return null;
  const messages = [];
  const names = new Map();
  let summaries = 0;

  const visit = (node) => {
    if (typeof node === 'string' && /^\s*\{/.test(node)) { // a jsonb column exported as text
      try { return visit(JSON.parse(node)); } catch { return undefined; }
    }
    if (!node || typeof node !== 'object') return undefined;
    if (Array.isArray(node)) return node.forEach(visit);
    const head = { ...node, ...asObject(node.protocol_header) };
    if (head.srcIp && head.dstIp) {
      const src = { ip: head.srcIp, port: Number(head.srcPort) || null };
      const dst = { ip: head.dstIp, port: Number(head.dstPort) || null };
      learn(names, src, node.aliasSrc);
      learn(names, dst, node.aliasDst);
      if (typeof node.raw === 'string' && parseSip(node.raw.trimStart())) {
        messages.push({ t: timeOf(head), src, dst, transport: { 6: 'TCP', 17: 'UDP' }[head.protocol] ?? '', raw: node.raw.trimStart() });
      } else if (!node.raw) summaries++;
      return undefined;
    }
    for (const [key, value] of Object.entries(node)) {
      if (key === 'alias' && value && typeof value === 'object') {
        for (const [address, name] of Object.entries(value)) if (typeof name === 'string' && name !== address) names.set(address, name);
      } else visit(value);
    }
    return undefined;
  };
  roots.forEach(visit);
  if (!messages.length && !summaries) return null;

  for (const m of messages) for (const e of [m.src, m.dst]) e.name = names.get(`${e.ip}:${e.port}`) ?? names.get(e.ip);
  if (messages.every((m) => m.t !== null)) messages.sort((a, b) => a.t - b.t);
  return {
    messages, rtp: [],
    warnings: messages.length ? [] : ['This Homer file lists the messages without their contents. Open the call in Homer and export it as PCAP or text, or save the transaction response, which includes the raw messages.'],
  };
}

function readJson(text) {
  try { return [JSON.parse(text)]; } catch { /* maybe one row per line */ }
  const rows = [];
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    try { rows.push(JSON.parse(line)); } catch { return null; }
  }
  return rows;
}

function asObject(value) {
  if (typeof value !== 'string') return value;
  try { return JSON.parse(value); } catch { return {}; }
}

function learn(names, { ip, port }, alias) {
  if (alias && alias !== ip && alias !== `${ip}:${port}`) names.set(`${ip}:${port}`, alias);
}

function timeOf(h) {
  if (h.timeSeconds) return Number(h.timeSeconds) * 1000 + Number(h.timeUseconds ?? 0) / 1000;
  const t = h.micro_ts ?? h.create_date;
  const ms = typeof t === 'number' ? t : Date.parse(t);
  return Number.isFinite(ms) ? ms : null;
}
