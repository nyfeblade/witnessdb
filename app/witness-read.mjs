#!/usr/bin/env node
/**
 * Read-only stdio MCP tool allowlist wrapper for a single local WitnessDB mount.
 *
 * Usage:
 *   node app/witness-read.mjs <witness-binary> <db-path>
 *
 * Spawns `<witness-binary> --db <db-path> --role contributor mcp` and restricts
 * `tools/list` and `tools/call` strictly to read-only epistemic tools so agents
 * mounted with `R` access cannot invoke `assert_fact`, `ingest_source`, or any
 * mutating tool on that scope.
 */

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

const [, , binary, dbPath] = process.argv;
if (!binary || !dbPath) {
  console.error("Usage: node witness-read.mjs <witness-binary> <db-path>");
  process.exit(2);
}

const READ_ONLY_TOOLS = new Set([
  "get",
  "ask",
  "aggregate",
  "trace_lineage",
  "list_gaps",
]);

const proc = spawn(binary, ["--db", dbPath, "--role", "contributor", "mcp"], {
  stdio: ["pipe", "pipe", "inherit"],
});

proc.on("error", (err) => {
  console.error(err.message);
  process.exit(1);
});
proc.stdin.on("error", () => process.exit(1));

const send = (obj) => {
  process.stdout.write(JSON.stringify(obj) + "\n");
};

const stdinReader = createInterface({ input: process.stdin });
stdinReader.on("line", (line) => {
  if (!line.trim()) return;
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    send({
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: "Parse error" },
    });
    return;
  }
  const { method, id, params } = req || {};
  const allowedMethod =
    method === "initialize" ||
    method === "ping" ||
    method === "tools/list" ||
    method === "notifications/initialized" ||
    (method === "tools/call" && READ_ONLY_TOOLS.has(params?.name));

  if (allowedMethod) {
    proc.stdin.write(JSON.stringify(req) + "\n");
  } else if (id !== undefined) {
    send({
      jsonrpc: "2.0",
      id,
      error: {
        code: -32601,
        message: `Tool or method "${params?.name ?? method}" is unavailable on a read-only (R) WitnessDB mount.`,
      },
    });
  }
});
stdinReader.on("close", () => proc.stdin.end());

createInterface({ input: proc.stdout }).on("line", (line) => {
  if (!line.trim()) return;
  try {
    const res = JSON.parse(line);
    if (Array.isArray(res?.result?.tools)) {
      res.result.tools = res.result.tools.filter((t) => READ_ONLY_TOOLS.has(t.name));
    }
    send(res);
  } catch {
    process.stdout.write(line + "\n");
  }
});

proc.on("close", (code) => {
  stdinReader.close();
  process.stdin.unref?.();
  process.exitCode = code ?? 1;
});
