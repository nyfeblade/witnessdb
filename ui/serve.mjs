import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { extname } from 'node:path';
const types = {
  '.js': 'text/javascript',
  '.html': 'text/html',
  '.css': 'text/css',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
  '.md': 'text/plain',
  '.svg': 'image/svg+xml',
  '.txt': 'text/plain',
};
const port = Number(process.env.PORT || 48319);
const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  const path = url.pathname === '/' ? '/index.html' : url.pathname;
  try {
    if (!/^\/(?:fonts\/|screenshots\/)?[\w.-]+$/.test(path) || !types[extname(path)]) throw Error();
    const file = await readFile(new URL('.' + path, import.meta.url));
    res.writeHead(200, {
      'content-type': types[extname(path)] + '; charset=utf-8',
      'cache-control': 'no-cache',
      'x-content-type-options': 'nosniff',
    });
    res.end(file);
  } catch {
    res.writeHead(404);
    res.end();
  }
}).listen(port, '127.0.0.1', () => console.log('WitnessDB · http://127.0.0.1:' + server.address().port));
