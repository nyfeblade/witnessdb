// A stdio MCP read-tool allowlist for a single local Witness mount.
// node witness-read.mjs /path/to/witness /absolute/path/to/memory.witnessdb
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
const [, , binary, path] = process.argv;
if (!binary || !path) throw new Error('Expected a Witness executable and a mount path.');
const proc = spawn(binary, ['--db', path, '--role', 'contributor', 'mcp'], {
  stdio: ['pipe', 'pipe', 'inherit'],
});
proc.on('error', (e) => {
  console.error(e.message);
  process.exit(1);
});
proc.stdin.on('error', () => process.exit(1));
const allowed = new Set(['get', 'ask', 'aggregate', 'trace_lineage', 'list_gaps']);
const reader = createInterface({ input: process.stdin });
const send = (obj) => process.stdout.write(JSON.stringify(obj) + '\n');
reader.on('line', (line) => {
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
    return;
  }
  const { method, id, params } = request || {};
  if (
    method === 'initialize' ||
    method === 'ping' ||
    method === 'tools/list' ||
    method === 'notifications/initialized' ||
    (method === 'tools/call' && allowed.has(params?.name))
  ) {
    proc.stdin.write(JSON.stringify(request) + '\n');
  } else if (id !== undefined)
    send({ jsonrpc: '2.0', id, error: { code: -32601, message: 'Unavailable on a read-only mount' } });
});
reader.on('close', () => proc.stdin.end());
createInterface({ input: proc.stdout }).on('line', (line) => {
  const response = JSON.parse(line);
  if (Array.isArray(response?.result?.tools))
    response.result.tools = response.result.tools.filter((t) => allowed.has(t.name));
  send(response);
});
proc.on('close', (code) => {
  reader.close();
  process.stdin.unref?.();
  process.exitCode = code ?? 1;
});
