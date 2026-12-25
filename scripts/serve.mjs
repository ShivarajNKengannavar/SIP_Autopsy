// Tiny static server for local use. Listens on this machine only.
import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2' };
const port = Number(process.env.PORT) || 4880;

createServer(async (req, res) => {
  try {
    const path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname));
    const file = join(root, path === '/' ? 'index.html' : path);
    if (!file.startsWith(root)) throw new Error('outside root');
    const body = await readFile(file);
    res.writeHead(200, { 'content-type': types[extname(file)] ?? 'application/octet-stream', 'cache-control': 'no-store' }).end(body);
  } catch {
    res.writeHead(404).end('Not found');
  }
}).on('error', async (e) => {
  if (e.code !== 'EADDRINUSE') throw e;
  const page = await fetch(`http://127.0.0.1:${port}`, { signal: AbortSignal.timeout(2000) }).then((r) => r.text()).catch(() => '');
  if (page.includes('<title>SIP Autopsy</title>')) console.log(`SIP Autopsy is already running. Open http://localhost:${port}`);
  else {
    console.error(`Port ${port} is used by another program. Try: PORT=${port + 1} npm start`);
    process.exitCode = 1;
  }
}).listen(port, '127.0.0.1', () => console.log(`SIP Autopsy: http://localhost:${port}`));
