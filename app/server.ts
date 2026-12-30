/**
 * WitnessDB Memory App — Zero-Dependency Multi-Mount Local Bridge Server (Node v24+ Native TS).
 *
 * Bridges the Memory App directly to live per-mount `witness serve --pg` instances via the
 * zero-dependency `sdks/typescript/witnessdb.ts` client.
 *
 * Security & Correctness Guarantees:
 *   - Strictly bound to 127.0.0.1; validates Host, Origin, Sec-Fetch-Site, and per-instance
 *     local caller token (`X-Witness-Token`). Zero wildcard CORS (`*`).
 *   - Server-enforced agent perspective isolation (`?as=<agent>` / `X-Witness-Agent` / `--as`).
 *     A URL parameter can only narrow access, never enable disabled mounts or widen `R` to `RW`.
 *   - Durable human corrections: commits human-authored revisions on `LANE 0` (axiomatic, no old
 *     quote presented as proof -> engine-enforced immunity to automatic `SUPERSEDE SOURCE` drift)
 *     linked via `REPLACE ASSERTION`, preserving proposal quarantine on Lane 2 and retaining the
 *     original wording, agent, and quote as inspectable provenance inside the Prolly Tree.
 *   - Strict SHA-256 verification of `AUDIT BELIEF` certificates against canonical Rust JSON body
 *     (zero hash-length bypass; any tampered certificate fails verification).
 *
 * Usage:
 *   node app/server.ts [--port 3141] [--config <mounts.json>] [--db <dir>]
 *                      [--mount <scope>:<R|RW>:<label>:<dir>] [--as <lockedAgent>]
 *                      [--seed-demo] [--static <dir>] [--bin <witness>]
 */

import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { resultDicts, SourceRef } from "../sdks/typescript/witnessdb.ts";
import {
  generateHarnessSetup,
  type HarnessTarget,
  type RoleProfile,
} from "./harness.ts";
import {
  canonicalAgentName,
  defaultMountsConfigPath,
  defaultScopeOrder,
  inferMemoryKind,
  loadMountsConfig,
  MountAccessError,
  MountPool,
  SCOPE_ORDER,
  saveMountsConfig,
  slugify,
  type EvidenceAxis,
  type MemoryKind,
  type MountMode,
  type MountsConfigFile,
  type ProofType,
  type ScopeKind,
  type ScopeMount,
  type StoredClaimMeta,
  type StoredTopic,
} from "./mounts.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

export interface AppServerConfig {
  httpPort: number;
  configPath: string;
  initialMounts?: ScopeMount[];
  activeProject?: string;
  lockedAgent?: string;
  agentPolicies?: MountsConfigFile["agentPolicies"];
  requireToken?: boolean;
  seedDemo: boolean;
  staticDir: string;
  witnessBin: string;
}

/**
 * Canonical compact JSON serializer matching WitnessDB's Rust `Json::to_compact_string()`
 * (`src/json.rs`): lexicographically sorted object keys, no whitespace, identical string escaping.
 */
export function canonicalCompactJson(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return "null";
    return String(value);
  }
  if (typeof value === "string") {
    let out = '"';
    for (let i = 0; i < value.length; i++) {
      const code = value.charCodeAt(i);
      const ch = value[i];
      if (ch === '"') out += '\\"';
      else if (ch === "\\") out += "\\\\";
      else if (ch === "\n") out += "\\n";
      else if (ch === "\r") out += "\\r";
      else if (ch === "\t") out += "\\t";
      else if (code === 0x08) out += "\\b";
      else if (code === 0x0c) out += "\\f";
      else if (code < 0x20) out += "\\u" + code.toString(16).padStart(4, "0");
      else out += ch;
    }
    return out + '"';
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalCompactJson(item)).join(",") + "]";
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = keys.map((k) => `${canonicalCompactJson(k)}:${canonicalCompactJson(obj[k])}`);
    return "{" + pairs.join(",") + "}";
  }
  return "null";
}

export interface SealVerificationResult {
  valid: boolean;
  certificate: { body: Record<string, unknown>; certificate_hash: string } | null;
  expectedHash: string | null;
  recomputedHash: string | null;
  error?: string;
}

/**
 * Cryptographically verify a WitnessDB `ForensicAuditCertificate` JSON string or object
 * by recomputing SHA-256 over its canonical body and comparing via timing-safe equality.
 * NEVER trusts hash length alone: any modified body or mismatched 64-char hash MUST fail.
 */
export function verifyCertificateSeal(
  rawCertificate: string | { body?: unknown; certificate_hash?: unknown } | null | undefined,
  expectedColumnHash?: string | null
): SealVerificationResult {
  if (!rawCertificate) {
    return {
      valid: false,
      certificate: null,
      expectedHash: expectedColumnHash ?? null,
      recomputedHash: null,
      error: "Certificate JSON missing from engine audit response.",
    };
  }
  let parsed: unknown;
  if (typeof rawCertificate === "string") {
    try {
      parsed = JSON.parse(rawCertificate);
    } catch (e) {
      return {
        valid: false,
        certificate: null,
        expectedHash: expectedColumnHash ?? null,
        recomputedHash: null,
        error: `Malformed certificate JSON: ${e}`,
      };
    }
  } else {
    parsed = rawCertificate;
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      valid: false,
      certificate: null,
      expectedHash: expectedColumnHash ?? null,
      recomputedHash: null,
      error: "Certificate root must be a JSON object.",
    };
  }

  const rec = parsed as Record<string, unknown>;
  const body = rec.body;
  const certHash = typeof rec.certificate_hash === "string" ? rec.certificate_hash.trim() : "";
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    return {
      valid: false,
      certificate: null,
      expectedHash: certHash || expectedColumnHash || null,
      recomputedHash: null,
      error: "Certificate body object is missing.",
    };
  }
  if (!/^[0-9a-f]{64}$/i.test(certHash)) {
    return {
      valid: false,
      certificate: null,
      expectedHash: certHash || null,
      recomputedHash: null,
      error: "Certificate hash is not a valid 64-character SHA-256 hex digest.",
    };
  }
  if (expectedColumnHash && expectedColumnHash.toLowerCase() !== certHash.toLowerCase()) {
    return {
      valid: false,
      certificate: { body: body as Record<string, unknown>, certificate_hash: certHash },
      expectedHash: expectedColumnHash,
      recomputedHash: null,
      error: "Audit column hash does not match embedded certificate_hash.",
    };
  }

  const canonical = canonicalCompactJson(body);
  const recomputed = crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
  const aBuf = Buffer.from(recomputed.toLowerCase(), "hex");
  const bBuf = Buffer.from(certHash.toLowerCase(), "hex");
  const valid = aBuf.length === bBuf.length && crypto.timingSafeEqual(aBuf, bBuf);

  return {
    valid,
    certificate: { body: body as Record<string, unknown>, certificate_hash: certHash },
    expectedHash: certHash,
    recomputedHash: recomputed,
    error: valid
      ? undefined
      : `Certificate seal mismatch: canonical SHA-256 ${recomputed.slice(0, 12)} != ${certHash.slice(0, 12)}.`,
  };
}

function parseMountFlag(spec: string): ScopeMount {
  // Format: <scope>:<R|RW>:<label>:<dbPath>[:<repoPath>]
  const parts = spec.split(":");
  if (parts.length < 4) {
    throw new Error(
      `Invalid --mount "${spec}". Expected <scope>:<R|RW>:<label>:<dbPath>`
    );
  }
  const scope = parts[0].toLowerCase() as ScopeKind;
  if (!SCOPE_ORDER.includes(scope)) {
    throw new Error(`Invalid scope "${scope}" in --mount "${spec}"`);
  }
  const mode: MountMode = parts[1].toUpperCase() === "R" ? "R" : "RW";
  const label = parts[2].trim() || scope;
  const dbPath = path.resolve(parts[3]);
  const repoPath = parts[4] ? path.resolve(parts[4]) : undefined;
  return {
    id: scope === "global" ? "global" : `${scope}:${slugify(label)}`,
    label,
    scope,
    mode,
    dbPath,
    repoPath,
    enabled: true,
    order: defaultScopeOrder(scope),
  };
}

function parseArgs(argv: string[]): AppServerConfig {
  let httpPort = 3141;
  let configPath = "";
  let singleDb = "";
  const cliMounts: ScopeMount[] = [];
  let seedDemo = false;
  let staticDir = path.join(__dirname, "public");
  let witnessBin = "";
  let activeProject = "artery";
  let lockedAgent: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--port" && argv[i + 1]) httpPort = Number(argv[++i]);
    else if (a === "--config" && argv[i + 1]) configPath = path.resolve(argv[++i]);
    else if (a === "--db" && argv[i + 1]) singleDb = path.resolve(argv[++i]);
    else if (a === "--mount" && argv[i + 1]) cliMounts.push(parseMountFlag(argv[++i]));
    else if (a === "--project" && argv[i + 1]) activeProject = argv[++i];
    else if (a === "--as" && argv[i + 1]) lockedAgent = canonicalAgentName(argv[++i]);
    else if (a === "--seed-demo") seedDemo = true;
    else if (a === "--static" && argv[i + 1]) staticDir = path.resolve(argv[++i]);
    else if (a === "--bin" && argv[i + 1]) witnessBin = argv[++i];
  }

  if (!witnessBin) {
    const localRel = path.join(REPO_ROOT, "target", "release", "witness");
    witnessBin = fs.existsSync(localRel) ? localRel : "witness";
  }

  let initialMounts: ScopeMount[] | undefined;
  if (cliMounts.length > 0) {
    initialMounts = cliMounts;
  } else if (singleDb) {
    const label = path.basename(singleDb) || "project";
    activeProject = label;
    initialMounts = [
      {
        id: `project:${slugify(label)}`,
        label,
        scope: "project",
        mode: "RW",
        dbPath: singleDb,
        enabled: true,
        order: defaultScopeOrder("project"),
      },
    ];
  } else if (!configPath) {
    const defaultPath = defaultMountsConfigPath();
    if (fs.existsSync(defaultPath) && !seedDemo) {
      configPath = defaultPath;
    } else {
      const demoRoot = fs.mkdtempSync(path.join(os.tmpdir(), "witnessdb_memory_demo_"));
      configPath = path.join(demoRoot, "mounts.json");
      seedDemo = true;
      initialMounts = buildDemoMounts(demoRoot, activeProject);
    }
  }

  return {
    httpPort,
    configPath,
    initialMounts,
    activeProject,
    lockedAgent,
    seedDemo,
    staticDir,
    witnessBin,
  };
}

export function buildDemoMounts(rootDir: string, project = "artery"): ScopeMount[] {
  return [
    {
      id: "global",
      label: "Personal",
      scope: "global",
      mode: "R",
      dbPath: path.join(rootDir, "global"),
      enabled: true,
      order: defaultScopeOrder("global"),
    },
    {
      id: `project:${slugify(project)}`,
      label: project,
      scope: "project",
      mode: "RW",
      dbPath: path.join(rootDir, "projects", slugify(project)),
      repoPath: path.join(rootDir, "repos", slugify(project)),
      enabled: true,
      order: defaultScopeOrder("project"),
    },
    {
      id: "agent:codex",
      label: "codex",
      scope: "agent",
      mode: "RW",
      dbPath: path.join(rootDir, "agents", "codex"),
      enabled: true,
      order: defaultScopeOrder("agent"),
      ownerAgent: "Codex",
    },
  ];
}

function readBodyJson(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > 10 * 1024 * 1024) {
        reject(new MountAccessError("Request payload too large.", 413));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => {
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) return resolve({});
      try {
        resolve(JSON.parse(text) as Record<string, unknown>);
      } catch (e) {
        reject(new Error(`Invalid JSON body: ${e}`));
      }
    });
    req.on("error", reject);
  });
}

function isAllowedLoopbackHost(hostHeader: string | undefined, port: number): boolean {
  if (!hostHeader) return true;
  const h = hostHeader.trim().toLowerCase();
  return (
    h === `127.0.0.1:${port}` ||
    h === `localhost:${port}` ||
    h === `[::1]:${port}` ||
    h === "127.0.0.1" ||
    h === "localhost"
  );
}

function isAllowedOrigin(origin: string | undefined, port: number): boolean {
  if (!origin) return true;
  const o = origin.trim().toLowerCase();
  return o === `http://127.0.0.1:${port}` || o === `http://localhost:${port}`;
}

function tokenMatches(provided: string | undefined, expected: string): boolean {
  if (!provided) return false;
  const a = Buffer.from(provided.trim(), "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  data: unknown,
  allowedOrigin?: string
): void {
  const payload = JSON.stringify(data);
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-WitnessDB-Bridge": "1",
    Vary: "Origin",
  };
  if (allowedOrigin) {
    headers["Access-Control-Allow-Origin"] = allowedOrigin;
  }
  res.writeHead(status, headers);
  res.end(payload);
}

function parseTypedValue(raw: unknown, fallbackText: string): string | number | boolean {
  if (typeof raw === "number" || typeof raw === "boolean") return raw;
  if (typeof raw === "string" && raw.trim() !== "") {
    const s = raw.trim();
    if (s === "true") return true;
    if (s === "false") return false;
    if (/^-?\d+(\.\d+)?$/.test(s)) return Number(s);
    return raw;
  }
  return fallbackText;
}

function defaultEntityForKind(kind: MemoryKind | undefined, claim: string): string {
  const prefix =
    kind === "Preference"
      ? "preference"
      : kind === "Decision"
        ? "decision"
        : "fact";
  const slug = slugify(claim).slice(0, 32);
  return `${prefix}:${slug}`;
}

function mintCanonicalSourceRef(rawPath: string, body: string): string {
  const clean = rawPath.trim();
  const digest = crypto.createHash("sha256").update(body, "utf8").digest("hex").slice(0, 7);
  if (/^(repo|adr|run|eval):/i.test(clean)) {
    if (clean.startsWith("repo:")) {
      const rest = clean.slice("repo:".length);
      const base = rest.includes("@") ? rest.slice(0, rest.lastIndexOf("@")) : rest;
      return SourceRef.repo(base, `rev-${digest}`);
    }
    const colon = clean.indexOf(":");
    const scheme = clean.slice(0, colon).toLowerCase();
    const stem = clean.slice(colon + 1).replace(/-rev-[a-f0-9]+$/i, "");
    return `${scheme}:${stem}-rev-${digest}`;
  }
  if (/^https?:\/\//i.test(clean)) {
    return SourceRef.adr(`web-${slugify(clean).slice(0, 40)}-${digest}`);
  }
  const rel = clean.replace(/^\.\//, "").replace(/^\/+/, "");
  if (rel && !rel.includes("..") && !rel.includes("@") && !/\s/.test(rel)) {
    return SourceRef.repo(rel, `rev-${digest}`);
  }
  return SourceRef.adr(`${slugify(clean).slice(0, 40)}-${digest}`);
}

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".woff2": "font/woff2",
  ".woff": "font/woff",
  ".ttf": "font/ttf",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

function serveStatic(
  res: http.ServerResponse,
  staticDir: string,
  urlPath: string,
  sessionToken: string
): void {
  const rel = urlPath === "/" ? "index.html" : urlPath.replace(/^\/+/, "");
  const resolved = path.resolve(staticDir, rel);
  const rootResolved = path.resolve(staticDir);
  if (resolved !== rootResolved && !resolved.startsWith(rootResolved + path.sep)) {
    res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Forbidden");
    return;
  }
  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not found");
    return;
  }
  const ext = path.extname(resolved).toLowerCase();
  if (rel === "index.html") {
    let html = fs.readFileSync(resolved, "utf8");
    const metaTag = `<meta name="witness-bridge-token" content="${sessionToken}">`;
    html = html.includes("</head>")
      ? html.replace("</head>", `    ${metaTag}\n  </head>`)
      : `${metaTag}\n${html}`;
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "X-WitnessDB-Bridge": "1",
    });
    res.end(html);
    return;
  }
  res.writeHead(200, {
    "Content-Type": MIME_TYPES[ext] ?? "application/octet-stream",
    "Cache-Control": ext === ".woff2" ? "public, max-age=31536000" : "no-cache",
    "X-Content-Type-Options": "nosniff",
  });
  fs.createReadStream(resolved).pipe(res);
}

export async function startAppServer(cfg: AppServerConfig): Promise<{
  server: http.Server;
  pool: MountPool;
  url: string;
  token: string;
  close: () => Promise<void>;
}> {
  const loaded = cfg.configPath ? loadMountsConfig(cfg.configPath) : null;
  const initialConfig: MountsConfigFile = loaded
    ? {
        ...loaded,
        lockedAgent: cfg.lockedAgent ?? loaded.lockedAgent,
        agentPolicies: cfg.agentPolicies ?? loaded.agentPolicies,
      }
    : {
        version: 1,
        activeProject: cfg.activeProject ?? "artery",
        mounts: cfg.initialMounts ?? [],
        pins: [],
        lockedAgent: cfg.lockedAgent,
        agentPolicies: cfg.agentPolicies,
      };
  if (!loaded && cfg.configPath) {
    saveMountsConfig(cfg.configPath, initialConfig);
  }

  const sessionToken = crypto.randomBytes(32).toString("hex");
  const pool = new MountPool({
    witnessBin: cfg.witnessBin,
    configPath: cfg.configPath,
    initialConfig,
  });

  for (const m of pool.listMounts()) {
    if (m.enabled) {
      await pool.ensureConnection(m);
    }
  }
  if (cfg.seedDemo) {
    await pool.seedMultiMountDemo();
  }

  let actualPort = cfg.httpPort;

  const resolveMountId = (explicit: string | undefined, agent: string): string => {
    if (explicit && explicit.trim()) return explicit.trim();
    const allowed = pool.listMountsForAgent(agent);
    const first = allowed.find((m) => m.effectiveMode === "RW") ?? allowed[0];
    if (!first) throw new MountAccessError("No authorized WitnessDB mounts available.", 403);
    return first.id;
  };

  const server = http.createServer(async (req, res) => {
    const rawOrigin = typeof req.headers.origin === "string" ? req.headers.origin : undefined;
    const allowedOrigin = rawOrigin && isAllowedOrigin(rawOrigin, actualPort) ? rawOrigin : undefined;

    try {
      // 1. Validate local caller Host / Origin / Sec-Fetch-Site strictly (zero wildcard CORS!)
      if (!isAllowedLoopbackHost(req.headers.host, actualPort)) {
        sendJson(res, 403, { error: "Forbidden host header." });
        return;
      }
      if (rawOrigin && !allowedOrigin) {
        sendJson(res, 403, { error: `Cross-origin request rejected: ${rawOrigin}` });
        return;
      }
      const fetchSite = typeof req.headers["sec-fetch-site"] === "string"
        ? req.headers["sec-fetch-site"].toLowerCase()
        : "";
      if (fetchSite && fetchSite !== "same-origin" && fetchSite !== "none") {
        sendJson(res, 403, { error: `Cross-site request rejected (${fetchSite}).` });
        return;
      }

      const url = new URL(req.url ?? "/", `http://127.0.0.1:${actualPort}`);
      const pathname = url.pathname;

      if (req.method === "OPTIONS") {
        if (!allowedOrigin) {
          res.writeHead(403);
          res.end();
          return;
        }
        res.writeHead(204, {
          "Access-Control-Allow-Origin": allowedOrigin,
          "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type, X-Witness-Token, X-Witness-Agent",
          Vary: "Origin",
        });
        res.end();
        return;
      }

      if (!pathname.startsWith("/api/")) {
        serveStatic(res, cfg.staticDir, pathname, sessionToken);
        return;
      }

      // 2. Enforce local caller token strictly on ALL private `/api/*` endpoints (except `/api/health`)
      const providedToken =
        typeof req.headers["x-witness-token"] === "string"
          ? req.headers["x-witness-token"]
          : undefined;
      if (pathname !== "/api/health" && !tokenMatches(providedToken, sessionToken)) {
        sendJson(
          res,
          403,
          { error: "Unauthorized local caller: missing or invalid X-Witness-Token." },
          allowedOrigin
        );
        return;
      }

      // 3. Resolve server-enforced agent perspective (cannot widen access or escape lockedAgent!)
      const rawAgent =
        (typeof req.headers["x-witness-agent"] === "string" ? req.headers["x-witness-agent"] : "") ||
        url.searchParams.get("as") ||
        "";
      const agent = pool.resolveAgentPerspective(rawAgent);

      // ─── Health, Capabilities & Resolved Multi-Mount State ─────────────────
      if (req.method === "GET" && pathname === "/api/health") {
        sendJson(
          res,
          200,
          {
            ok: true,
            mode: "live",
            lockedAgent: pool.getLockedAgent(),
            configPath: cfg.configPath || null,
            mountCount: pool.listMountsForAgent(agent).length,
            capabilities: pool.getCapabilities(),
          },
          allowedOrigin
        );
        return;
      }

      if (req.method === "GET" && pathname === "/api/capabilities") {
        sendJson(res, 200, pool.getCapabilities(), allowedOrigin);
        return;
      }

      if (
        req.method === "GET" &&
        (pathname === "/api/state" || pathname === "/api/snapshot")
      ) {
        const state = await pool.resolveEffectiveState(agent);
        sendJson(res, 200, state, allowedOrigin);
        return;
      }

      // ─── Composable Scope Mounts CRUD ──────────────────────────────────────
      if (req.method === "GET" && pathname === "/api/mounts") {
        const state = await pool.resolveEffectiveState(agent);
        sendJson(
          res,
          200,
          {
            activeProject: state.activeProject,
            perspective: state.perspective,
            mounts: state.mounts,
          },
          allowedOrigin
        );
        return;
      }

      if (req.method === "POST" && pathname === "/api/mounts") {
        if (agent) {
          throw new MountAccessError(
            "Switch to All agents to add or edit workspace mounts.",
            403
          );
        }
        const body = await readBodyJson(req);
        const mount = await pool.addMount({
          id: body.id ? String(body.id) : undefined,
          label: String(body.label ?? body.scope ?? "scope"),
          scope: String(body.scope ?? "project") as ScopeKind,
          mode: String(body.mode ?? "RW").toUpperCase() === "R" ? "R" : "RW",
          dbPath: body.dbPath ? String(body.dbPath) : undefined,
          repoPath: body.repoPath ? String(body.repoPath) : undefined,
          enabled: body.enabled !== false,
          order: typeof body.order === "number" ? body.order : undefined,
          ownerAgent: body.ownerAgent ? String(body.ownerAgent) : undefined,
        });
        sendJson(
          res,
          201,
          { mount, state: await pool.resolveEffectiveState(agent) },
          allowedOrigin
        );
        return;
      }

      if (pathname.startsWith("/api/mounts/")) {
        if (agent) {
          throw new MountAccessError(
            "Switch to All agents to modify workspace mounts.",
            403
          );
        }
        const mountId = decodeURIComponent(pathname.slice("/api/mounts/".length));
        if (req.method === "PATCH") {
          const body = await readBodyJson(req);
          const mount = await pool.updateMount(mountId, {
            label: body.label !== undefined ? String(body.label) : undefined,
            scope: body.scope !== undefined ? (String(body.scope) as ScopeKind) : undefined,
            mode:
              body.mode !== undefined
                ? String(body.mode).toUpperCase() === "R"
                  ? "R"
                  : "RW"
                : undefined,
            enabled: body.enabled !== undefined ? Boolean(body.enabled) : undefined,
            order: typeof body.order === "number" ? body.order : undefined,
            repoPath: body.repoPath !== undefined ? String(body.repoPath) : undefined,
            ownerAgent: body.ownerAgent !== undefined ? String(body.ownerAgent) : undefined,
          });
          sendJson(
            res,
            200,
            { mount, state: await pool.resolveEffectiveState(agent) },
            allowedOrigin
          );
          return;
        }
        if (req.method === "DELETE") {
          await pool.removeMount(mountId);
          sendJson(
            res,
            200,
            { ok: true, state: await pool.resolveEffectiveState(agent) },
            allowedOrigin
          );
          return;
        }
      }

      // ─── Cross-Mount Search & Filter (Strictly Agent-Scoped!) ──────────────
      if (req.method === "GET" && pathname === "/api/memory/search") {
        const q = (url.searchParams.get("q") ?? "").trim();
        const scopeFilter = url.searchParams.get("scope") ?? "";
        const mountFilter = url.searchParams.get("mountId") ?? "";
        const kindFilter = url.searchParams.get("kind") ?? "";
        const statusFilter = url.searchParams.get("status") ?? "";
        const effectiveOnly = url.searchParams.get("effectiveOnly") === "true";
        const includeRejected = url.searchParams.get("includeRejected") === "true";
        const limit = Math.max(1, Math.min(200, Number(url.searchParams.get("limit") ?? 50)));

        // Explicit unauthorized mount query MUST fail with HTTP 403!
        if (mountFilter) {
          pool.assertReadable(mountFilter, agent);
        }

        const state = await pool.resolveEffectiveState(agent);
        const allowedMounts = pool.listMountsForAgent(agent);

        const bm25Scores = new Map<string, number>();
        if (q) {
          const targetMounts = allowedMounts.filter(
            (m) =>
              (!mountFilter || m.id === mountFilter) &&
              (!scopeFilter || m.scope === scopeFilter)
          );
          await Promise.all(
            targetMounts.map(async (m) => {
              const { bridge } = await pool.getBridge(m.id, agent);
              const hits = await bridge.run((c) => c.searchBm25(q, limit));
              for (const h of hits) {
                const id = h.id ?? h.doc_id ?? h.assertion_id ?? "";
                const score = Number(h.score ?? 1);
                if (id) bm25Scores.set(`${m.id}:${id}`, score);
              }
            })
          );
        }

        const terms = q
          .toLowerCase()
          .split(/\s+/)
          .filter(Boolean);

        let items = state.assertions.filter((a) => {
          if (
            !includeRejected &&
            (a.trashed || a.status === "superseded" || a.status === "replaced")
          ) {
            return false;
          }
          if (effectiveOnly && !a.effective) return false;
          if (scopeFilter && a.scope !== scopeFilter) return false;
          if (mountFilter && a.mountId !== mountFilter) return false;
          if (kindFilter && a.kind.toLowerCase() !== kindFilter.toLowerCase()) return false;
          if (statusFilter && a.uiStatus !== statusFilter && a.status !== statusFilter) {
            return false;
          }
          if (terms.length === 0) return true;
          if (bm25Scores.has(a.uid)) return true;
          const haystack = [
            a.id,
            a.text,
            a.claim,
            a.entity,
            a.attribute,
            a.value,
            a.quote ?? "",
            a.clause_text ?? "",
            a.author,
            a.mountLabel,
            a.scope,
            a.topic ?? "",
            ...a.source_ids,
          ]
            .join(" ")
            .toLowerCase();
          return terms.every((t) => haystack.includes(t));
        });

        if (q) {
          items = items.sort((a, b) => {
            const sa = bm25Scores.get(a.uid) ?? 0;
            const sb = bm25Scores.get(b.uid) ?? 0;
            if (sb !== sa) return sb - sa;
            return b.tx_time_ms - a.tx_time_ms;
          });
        }

        sendJson(
          res,
          200,
          {
            query: q,
            agent: agent || "All agents",
            total: items.length,
            items: items.slice(0, limit),
          },
          allowedOrigin
        );
        return;
      }

      // ─── Engine Recall Receipt Endpoint (Honest Capability Gate) ───────────
      if (req.method === "GET" && pathname === "/api/recall") {
        const q = url.searchParams.get("q") ?? "";
        const budget = Math.max(100, Math.min(20000, Number(url.searchParams.get("budget") ?? 1200)));
        const caps = pool.getCapabilities();
        if (!caps.nativeRecallReceipt) {
          sendJson(
            res,
            200,
            {
              engineReceiptAvailable: false,
              agent: agent || "All agents",
              budget,
              reason:
                "Connected WitnessDB binary does not expose SQL RECALL ... FIT N TOKENS receipts yet (available on main). Showing local replay estimate separately.",
            },
            allowedOrigin
          );
          return;
        }
        const allowed = pool.listMountsForAgent(agent);
        if (!allowed.length) {
          sendJson(
            res,
            200,
            { engineReceiptAvailable: true, agent: agent || "All agents", budget, receipts: [] },
            allowedOrigin
          );
          return;
        }
        const primary = allowed[allowed.length - 1];
        const { bridge } = await pool.getBridge(primary.id, agent);
        const mountSpecs = allowed.map((m) => `${m.scope}:${m.effectiveMode}:${m.label}:${m.dbPath}`);
        const escapedQ = q.replace(/'/g, "''");
        const escapedMounts = mountSpecs.join(",").replace(/'/g, "''");
        const recallRows = await bridge.run(async (c) => {
          const r = await c.query(
            `RECALL '${escapedQ}' MOUNTS '${escapedMounts}' FIT ${budget} TOKENS`
          );
          return resultDicts(r[0])[0] ?? null;
        });
        sendJson(
          res,
          200,
          {
            engineReceiptAvailable: true,
            agent: agent || "All agents",
            budget,
            recall: recallRows?.recall_json ? JSON.parse(recallRows.recall_json) : null,
            receipt: recallRows?.receipt_json ? JSON.parse(recallRows.receipt_json) : null,
          },
          allowedOrigin
        );
        return;
      }

      // ─── Proof Drawer: Audit Belief (Strict SHA-256 Verification!), Graph, Witness
      if (req.method === "GET" && pathname === "/api/audit") {
        const mountId = resolveMountId(url.searchParams.get("mountId") ?? undefined, agent);
        const entity = url.searchParams.get("entity") ?? "";
        const attribute = url.searchParams.get("attribute") ?? "";
        const asOfCommit = url.searchParams.get("commit") || undefined;
        const validDate = url.searchParams.get("valid") || undefined;
        const { bridge, mount } = await pool.getBridge(mountId, agent);
        const raw = await bridge.run((c) =>
          c.auditBelief(entity, attribute, { asOfCommit, validDate })
        );
        const verified = verifyCertificateSeal(raw.certificate_json, raw.certificate_hash);
        sendJson(
          res,
          200,
          {
            mountId: mount.id,
            scope: mount.scope,
            ...raw,
            certificate: verified.certificate,
            seal_verified: verified.valid,
            seal_error: verified.error ?? null,
            recomputed_hash: verified.recomputedHash,
          },
          allowedOrigin
        );
        return;
      }

      if (req.method === "GET" && pathname === "/api/graph") {
        const mountId = resolveMountId(url.searchParams.get("mountId") ?? undefined, agent);
        const startId = url.searchParams.get("start") ?? "";
        const maxHops = Number(url.searchParams.get("maxHops") ?? 3);
        const maxNodes = Number(url.searchParams.get("maxNodes") ?? 32);
        const { bridge } = await pool.getBridge(mountId, agent);
        const nodes = await bridge.run((c) => c.walkGraph(startId, maxHops, maxNodes));
        sendJson(res, 200, { mountId, start: startId, nodes }, allowedOrigin);
        return;
      }

      if (req.method === "GET" && pathname === "/api/witness") {
        const mountId = resolveMountId(url.searchParams.get("mountId") ?? undefined, agent);
        const entity = url.searchParams.get("entity") ?? "";
        const attribute = url.searchParams.get("attribute") ?? "";
        const asOf = url.searchParams.get("asOf") ?? undefined;
        const { bridge } = await pool.getBridge(mountId, agent);
        const w = await bridge.run((c) => c.witness(entity, attribute, asOf));
        sendJson(res, 200, { mountId, ...w }, allowedOrigin);
        return;
      }

      if (req.method === "GET" && pathname === "/api/branches/diff") {
        const mountId = resolveMountId(url.searchParams.get("mountId") ?? undefined, agent);
        const base = url.searchParams.get("base") ?? "main";
        const head = url.searchParams.get("head") ?? "";
        const { bridge } = await pool.getBridge(mountId, agent);
        const entries = await bridge.run((c) => c.diffBranch(base, head));
        sendJson(res, 200, { mountId, base, head, entries }, allowedOrigin);
        return;
      }

      // ─── Harness Setup & Portable SKILL.md Generator (Agent-Scoped!) ───────
      if (req.method === "GET" && pathname === "/api/setup/harness") {
        const target = (url.searchParams.get("target") ?? "claude-code") as HarnessTarget;
        const roleProfile = (url.searchParams.get("roleProfile") ?? "contributor") as RoleProfile;
        const witnessBin = url.searchParams.get("bin") ?? "witness";
        const readAdapterPath = url.searchParams.get("readAdapterPath") ?? undefined;
        const state = await pool.resolveEffectiveState(agent);
        const bundle = generateHarnessSetup(state.mounts, {
          target,
          roleProfile,
          witnessBin,
          readAdapterPath,
          projectName: state.activeProject,
        });
        sendJson(res, 200, { ...bundle, agent: state.perspective.activeAgent }, allowedOrigin);
        return;
      }

      // ─── Mutating Operations (All Enforce Server-Side Agent + R/RW Guards!) ─
      if (req.method === "POST") {
        const body = await readBodyJson(req);

        // 1. Create Memory
        if (pathname === "/api/memory/create") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const { bridge } = await pool.getBridge(mountId, agent);

          const claim = String(body.claim ?? body.text ?? "").trim();
          if (!claim) {
            sendJson(res, 400, { error: "Memory claim text is required." }, allowedOrigin);
            return;
          }
          const kind = (body.kind ? String(body.kind) : undefined) as MemoryKind | undefined;
          const entity = String(body.entity ?? "").trim() || defaultEntityForKind(kind, claim);
          const attribute = String(body.attribute ?? "").trim() || "statement";
          const value = parseTypedValue(body.value, claim);
          const derivedFrom = Array.isArray(body.derivedFrom)
            ? body.derivedFrom.map(String).filter(Boolean)
            : undefined;
          const requestedProofType = (body.proofType ? String(body.proofType) : undefined) as
            | ProofType
            | undefined;
          const requestedStatus = body.status ? String(body.status) : "";
          const authorLabel = body.author ? String(body.author).trim() : "You";
          const topic = body.topic ? String(body.topic).trim() : undefined;
          const section = body.section ? String(body.section).trim() : undefined;
          const watch = body.watch ? String(body.watch).trim() : undefined;

          let sourceRef = body.sourceRef ? String(body.sourceRef).trim() : "";
          const sourceName = body.sourceName ? String(body.sourceName).trim() : undefined;
          const sourceBody = body.sourceBody ? String(body.sourceBody) : "";
          let quote = body.quote ? String(body.quote).trim() : "";

          // Determine commit lane:
          // - Explicit proposal -> Lane 2 (quarantined)
          // - Human-declared personal note without external source -> Lane 0 (declared, drift-immune)
          // - Source-grounded fact -> Lane 1
          const isProposal = Number(body.lane) === 2 || requestedStatus === "proposal";
          const isDeclaredPersonal =
            !sourceRef &&
            (!derivedFrom || derivedFrom.length === 0) &&
            (requestedProofType === "declared" || !requestedProofType);
          const lane: 0 | 1 | 2 = isProposal
            ? 2
            : body.lane !== undefined
              ? (Number(body.lane) as 0 | 1 | 2)
              : isDeclaredPersonal || (derivedFrom && derivedFrom.length > 0 && !sourceRef)
                ? 0
                : 1;

          const created = await bridge.run(async (c) => {
            if (sourceRef && sourceBody) {
              const existing = await c.showSources();
              if (!existing.some((s) => s.id === sourceRef)) {
                const canonicalRef = /^(repo|adr|run|eval):/i.test(sourceRef)
                  ? sourceRef
                  : mintCanonicalSourceRef(sourceRef, sourceBody);
                await c.registerSource(canonicalRef, sourceBody, sourceName || sourceRef);
                sourceRef = canonicalRef;
              }
            }
            if (sourceRef && !quote) {
              quote = claim;
            }
            const resPropose = await c.propose(entity, attribute, value, {
              claim,
              sourceRef: sourceRef || undefined,
              quote: quote || undefined,
              derivedFrom,
              lane,
            });
            const row = resultDicts(resPropose)[0] ?? null;
            const newId = row?.assertion_id ?? row?.id ?? "";
            const now = Date.now();
            const proofType: ProofType =
              requestedProofType ??
              (derivedFrom?.length ? "derived" : sourceRef ? "direct" : "declared");
            const evidence: EvidenceAxis =
              proofType === "declared"
                ? "Declared"
                : isProposal || proofType === "derived"
                  ? "Inferred"
                  : "Verified";
            const meta: StoredClaimMeta = {
              evidence,
              proofType,
              lifecycle: isProposal ? "Proposal" : proofType === "declared" ? "Edited" : "Active",
              declaredAt: proofType === "declared" && authorLabel === "You" ? now : undefined,
              authorLabel,
              kind: kind ?? inferMemoryKind(entity, attribute, claim),
              topic,
              section,
              watch,
              rootClaimId: newId,
              provenance: sourceRef
                ? {
                    sourceId: sourceRef,
                    quote: quote || null,
                    agent: authorLabel,
                    claim,
                    derivedFrom: derivedFrom ?? [],
                  }
                : undefined,
            };
            if (newId) {
              await pool.saveClaimMeta(mountId, c, newId, meta);
              await pool.appendClaimEvent(mountId, c, {
                id: crypto.randomUUID(),
                assertionId: newId,
                rootClaimId: newId,
                at: now,
                action: isProposal ? "Proposed" : "Remembered",
                note: sourceName || sourceRef || "Personal note",
                who: authorLabel,
                text: claim,
                evidence,
                proofType,
                sourceId: sourceRef || null,
                quote: quote || null,
                branch: bridge.getTrackedBranch(),
              });
            }
            return { row, newId, sourceRef };
          });

          sendJson(
            res,
            201,
            {
              mountId,
              id: created.newId,
              uid: `${mountId}:${created.newId}`,
              sourceRef: created.sourceRef || null,
              result: created.row,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        // 2. Durable Human Correction / Inline Edit
        //    - Guarantees Declared evidence + declared proofType + predecessor link.
        //    - Preserves old quote/source/agent as provenance ONLY (never proof of new sentence).
        //    - Commits active edits on LANE 0 (engine-enforced immunity to automatic source drift).
        //    - Preserves Lane 2 proposal quarantine when editing a proposal.
        //    - Rejects stale/concurrent edits on already-replaced/rejected claims (HTTP 409).
        if (pathname === "/api/memory/edit") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const oldId = String(body.id ?? "").trim();
          const newClaim = String(body.claim ?? body.text ?? "").trim();
          const actionLabel = String(body.action ?? "Edited").trim() || "Edited";
          const noteOverride = body.note !== undefined ? String(body.note) : undefined;
          if (!oldId || !newClaim) {
            sendJson(
              res,
              400,
              { error: "Both id and updated claim text are required." },
              allowedOrigin
            );
            return;
          }

          const { bridge } = await pool.getBridge(mountId, agent);
          const editResult = await bridge.run(async (c) => {
            const assertions = await c.showAssertions();
            const existing = assertions.find((a) => a.id === oldId);
            if (!existing) {
              throw new MountAccessError(`Assertion ${oldId} not found in mount ${mountId}`, 404);
            }
            if (existing.status === "replaced" || existing.status === "rejected") {
              throw new MountAccessError(
                `Assertion ${oldId} was already ${existing.status}. Refresh to see the latest revision.`,
                409
              );
            }
            if (
              typeof body.expectedText === "string" &&
              body.expectedText.trim() &&
              body.expectedText.trim() !== (existing.claim ?? "").trim()
            ) {
              throw new MountAccessError(
                `Concurrent change detected on ${oldId}. Your draft was preserved.`,
                409
              );
            }

            const metaMap = await pool.readClaimMetaMap(c);
            const oldMeta = metaMap.get(oldId) ?? null;
            const existingSources = (existing.source_ids ?? "")
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
            const existingDerived = (existing.derived_from ?? "")
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
            const rootClaimId = oldMeta?.rootClaimId ?? oldId;
            const origAgent =
              oldMeta?.provenance?.agent ||
              oldMeta?.authorLabel ||
              (existing.author && existing.author !== "witness" ? existing.author : "Claude Code");
            const origEvidence: EvidenceAxis =
              oldMeta?.evidence ??
              (existingDerived.length > 0 || existing.status === "proposed" ? "Inferred" : "Verified");
            const origProofType: ProofType =
              oldMeta?.proofType ?? (existingDerived.length > 0 ? "derived" : "direct");

            // Ensure original agent wording is captured in claim history before recording the human correction
            const existingEvents = await pool.readClaimEvents(c);
            if (!existingEvents.some((e) => e.rootClaimId === rootClaimId)) {
              await pool.appendClaimEvent(mountId, c, {
                id: crypto.randomUUID(),
                assertionId: oldId,
                rootClaimId,
                at: Number(existing.tx_time_ms ?? Date.now()) - 1,
                action: existing.status === "proposed" ? "Proposed" : "Remembered",
                note: existingSources[0] ?? "Original claim",
                who: origAgent,
                text: existing.claim ?? existing.value ?? "",
                evidence: origEvidence,
                proofType: origProofType,
                sourceId: existingSources[0] ?? null,
                quote: existing.quote ?? null,
                branch: bridge.getTrackedBranch(),
              });
            }

            const entity = String(body.entity ?? existing.entity ?? "");
            const attribute = String(body.attribute ?? existing.attribute ?? "");
            const value =
              body.value !== undefined
                ? parseTypedValue(body.value, newClaim)
                : newClaim;

            const isProposal = existing.status === "proposed";
            // CRITICAL:
            // - For proposals: keep LANE 2 so proposal quarantine is NEVER bypassed!
            //   Engine requires a non-axiomatic Lane 2 assertion to link a source; register a
            //   dedicated human-edit note source (never the old source/old quote as proof!).
            // - For active/stale/disputed claims: use LANE 0 with NO sourceRef/quote attached as proof
            //   so WitnessDB guarantees declared-rule immunity to automatic SUPERSEDE SOURCE drift
            //   and NEVER presents the old quote as proof of the new sentence!
            let proposed;
            if (isProposal) {
              const editRef = SourceRef.adr(
                `proposal-edit-${oldId.toLowerCase()}-${crypto.randomBytes(3).toString("hex")}`
              );
              await c.registerSource(editRef, newClaim, `Proposal edit (${oldId})`);
              proposed = await c.propose(entity, attribute, value, {
                claim: newClaim,
                sourceRef: editRef,
                quote: newClaim,
                lane: 2,
              });
            } else {
              proposed = await c.propose(entity, attribute, value, {
                claim: newClaim,
                lane: 0,
              });
            }
            const newId = proposed.rows[0]?.[0] ?? "";
            if (!newId) {
              throw new Error("Engine did not return a new assertion ID for human edit.");
            }

            let replaced: Record<string, string | null> | null = null;
            if (isProposal) {
              // Proposals cannot use REPLACE ASSERTION in commit.rs (requires InEffect); reject old proposal cleanly
              await c.rejectProposal(oldId, `superseded by human edit ${newId}`);
              await pool.saveClaimMeta(mountId, c, oldId, {
                ...(oldMeta ?? {}),
                rootClaimId,
                lifecycle: "Archived",
                trashed: false,
              });
            } else {
              replaced = await c.replaceAssertion(oldId, newId);
            }

            const now = Date.now();
            const provenance = {
              sourceId:
                oldMeta?.provenance?.sourceId ?? existingSources[0] ?? null,
              quote:
                oldMeta?.provenance?.quote ?? existing.quote ?? null,
              agent: origAgent,
              claim: oldMeta?.provenance?.claim ?? existing.claim ?? null,
              derivedFrom:
                oldMeta?.provenance?.derivedFrom?.length
                  ? oldMeta.provenance.derivedFrom
                  : existingDerived,
            };

            const newMeta: StoredClaimMeta = {
              evidence: "Declared",
              proofType: "declared",
              // Declared human corrections are immune to automatic drift -> Current unless explicitly disputed
              freshness: "Current",
              agreement:
                oldMeta?.agreement === "Disputed" || existing.status === "disputed"
                  ? "Disputed"
                  : "Resolved",
              lifecycle: isProposal ? "Proposal" : "Edited",
              declaredAt: now,
              authorLabel: "You",
              kind: oldMeta?.kind ?? inferMemoryKind(entity, attribute, newClaim),
              topic: body.topic !== undefined ? String(body.topic) : oldMeta?.topic,
              section: body.section !== undefined ? String(body.section) : oldMeta?.section,
              watch: oldMeta?.watch,
              branch: oldMeta?.branch,
              predecessorId: oldId,
              rootClaimId,
              provenance,
              promotion: null,
              pin: oldMeta?.pin,
            };
            await pool.saveClaimMeta(mountId, c, newId, newMeta);

            const defaultNote =
              origEvidence === "Inferred"
                ? `Replaces an inference from ${origAgent}.`
                : "Previous wording retained in history.";
            await pool.appendClaimEvent(mountId, c, {
              id: crypto.randomUUID(),
              assertionId: newId,
              rootClaimId,
              at: now,
              action: actionLabel,
              note: noteOverride ?? defaultNote,
              who: "You",
              text: newClaim,
              evidence: "Declared",
              proofType: "declared",
              sourceId: provenance.sourceId,
              quote: provenance.quote,
              branch: bridge.getTrackedBranch(),
            });

            return {
              oldId,
              newId,
              uid: `${mountId}:${newId}`,
              rootClaimId,
              evidence: "Declared",
              proofType: "declared",
              declaredAt: now,
              quarantined: isProposal,
              replaced,
            };
          });

          sendJson(
            res,
            200,
            {
              mountId,
              ...editResult,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        // 3. Delete / Move to Trash (append-only REJECT PROPOSAL preserving audit history)
        if (pathname === "/api/memory/delete") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const id = String(body.id ?? "").trim();
          const reason = String(body.reason ?? "moved to trash via memory app");
          const { bridge } = await pool.getBridge(mountId, agent);
          const out = await bridge.run(async (c) => {
            const existing = (await c.showAssertions()).find((a) => a.id === id);
            const oldMeta = (await pool.readClaimMetaMap(c)).get(id) ?? {};
            const r = await c.rejectProposal(id, reason);
            await pool.saveClaimMeta(mountId, c, id, {
              ...oldMeta,
              lifecycle: "Archived",
              trashed: true,
            });
            await pool.appendClaimEvent(mountId, c, {
              id: crypto.randomUUID(),
              assertionId: id,
              rootClaimId: oldMeta.rootClaimId ?? id,
              at: Date.now(),
              action: "Moved to trash",
              note: reason,
              who: "You",
              text: existing?.claim ?? "",
              evidence: oldMeta.evidence ?? "Verified",
              proofType: oldMeta.proofType ?? "direct",
              sourceId: existing?.source_ids?.split(",")[0]?.trim() || oldMeta.provenance?.sourceId || null,
              quote: existing?.quote ?? oldMeta.provenance?.quote ?? null,
              branch: bridge.getTrackedBranch(),
            });
            return resultDicts(r)[0] ?? null;
          });
          sendJson(
            res,
            200,
            {
              mountId,
              id,
              result: out,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        // 3b. Restore a retracted/trashed memory cleanly via append-only replacement
        if (pathname === "/api/memory/restore") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const oldId = String(body.id ?? "").trim();
          if (!oldId) {
            sendJson(res, 400, { error: "Assertion id is required to restore." }, allowedOrigin);
            return;
          }
          const { bridge } = await pool.getBridge(mountId, agent);
          const restored = await bridge.run(async (c) => {
            const existing = (await c.showAssertions()).find((a) => a.id === oldId);
            if (!existing) {
              throw new MountAccessError(`Assertion ${oldId} not found in mount ${mountId}`, 404);
            }
            const oldMeta = (await pool.readClaimMetaMap(c)).get(oldId) ?? {};
            const sourceIds = (existing.source_ids ?? "")
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
            const rawVal = existing.value ?? "";
            const val = parseTypedValue(rawVal, existing.claim ?? rawVal);
            const useLane0 = oldMeta.proofType === "declared" || sourceIds.length === 0;
            const proposed = await c.propose(
              existing.entity ?? "",
              existing.attribute ?? "",
              val,
              {
                claim: existing.claim || undefined,
                sourceRef: useLane0 ? undefined : sourceIds[0],
                quote: useLane0 ? undefined : existing.quote || undefined,
                lane: useLane0 ? 0 : 1,
              }
            );
            const newId = proposed.rows[0]?.[0] ?? "";
            if (existing.status === "in_effect") {
              await c.replaceAssertion(oldId, newId);
            }
            // Mark old trashed record as superseded so Trash doesn't show a duplicate!
            await pool.saveClaimMeta(mountId, c, oldId, {
              ...oldMeta,
              trashed: false,
              lifecycle: "Archived",
            });
            await pool.saveClaimMeta(mountId, c, newId, {
              ...oldMeta,
              trashed: false,
              lifecycle: oldMeta.declaredAt ? "Edited" : "Active",
              predecessorId: oldId,
              rootClaimId: oldMeta.rootClaimId ?? oldId,
            });
            await pool.appendClaimEvent(mountId, c, {
              id: crypto.randomUUID(),
              assertionId: newId,
              rootClaimId: oldMeta.rootClaimId ?? oldId,
              at: Date.now(),
              action: "Restored",
              note: `Restored from ${oldId}`,
              who: "You",
              text: existing.claim ?? rawVal,
              evidence: oldMeta.evidence ?? (useLane0 ? "Declared" : "Verified"),
              proofType: oldMeta.proofType ?? (useLane0 ? "declared" : "direct"),
              sourceId: sourceIds[0] ?? oldMeta.provenance?.sourceId ?? null,
              quote: existing.quote ?? oldMeta.provenance?.quote ?? null,
              branch: bridge.getTrackedBranch(),
            });
            return { oldId, newId, uid: `${mountId}:${newId}` };
          });
          sendJson(
            res,
            200,
            {
              mountId,
              ...restored,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        // 4. Promote Fact Across Scopes (copies SourceArtifacts + quote + clause anchor!)
        if (pathname === "/api/memory/promote") {
          const fromMountId = String(body.fromMountId ?? "").trim();
          const toMountId = String(body.toMountId ?? "").trim();
          const assertionId = String(body.id ?? body.assertionId ?? "").trim();
          const lane =
            body.lane !== undefined ? (Number(body.lane) as 0 | 1 | 2) : undefined;
          const promoted = await pool.promoteAssertion({
            fromMountId,
            assertionId,
            toMountId,
            lane,
            agent,
          });
          sendJson(
            res,
            201,
            {
              ...promoted,
              uid: `${toMountId}:${promoted.promotedId}`,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        // 4b. Request or decline promotion metadata on a writable mount
        if (pathname === "/api/memory/promotion-request") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const id = String(body.id ?? "").trim();
          const targetMountId = body.targetMountId ? String(body.targetMountId).trim() : null;
          if (targetMountId) {
            pool.assertWritable(targetMountId, agent);
          }
          const { bridge } = await pool.getBridge(mountId, agent);
          await bridge.run(async (c) => {
            const existing = (await c.showAssertions()).find((a) => a.id === id);
            if (!existing) throw new MountAccessError(`Assertion ${id} not found`, 404);
            const oldMeta = (await pool.readClaimMetaMap(c)).get(id) ?? {};
            await pool.saveClaimMeta(mountId, c, id, {
              ...oldMeta,
              promotion: targetMountId,
            });
            await pool.appendClaimEvent(mountId, c, {
              id: crypto.randomUUID(),
              assertionId: id,
              rootClaimId: oldMeta.rootClaimId ?? id,
              at: Date.now(),
              action: targetMountId ? "Promotion requested" : "Promotion declined",
              note: targetMountId ? `Requested ${targetMountId}` : "Declined",
              who: "You",
              text: existing.claim ?? "",
              evidence: oldMeta.evidence ?? "Verified",
              proofType: oldMeta.proofType ?? "direct",
              sourceId: existing.source_ids?.split(",")[0]?.trim() || null,
              quote: existing.quote ?? null,
              branch: bridge.getTrackedBranch(),
            });
          });
          sendJson(
            res,
            200,
            { mountId, id, promotion: targetMountId, state: await pool.resolveEffectiveState(agent) },
            allowedOrigin
          );
          return;
        }

        // 5. Pin Toggle (Enforces write access on owning mount!)
        if (pathname === "/api/memory/pin") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          const id = String(body.id ?? "").trim();
          const pinned = pool.togglePin(mountId, id, agent);
          const { bridge } = await pool.getBridge(mountId, agent);
          await bridge.run(async (c) => {
            const oldMeta = (await pool.readClaimMetaMap(c)).get(id) ?? {};
            await pool.saveClaimMeta(mountId, c, id, { ...oldMeta, pin: pinned });
          });
          sendJson(
            res,
            200,
            {
              mountId,
              id,
              pinned,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        // 5b. Move Memory to Topic / Section (Durable in Prolly Tree!)
        if (pathname === "/api/memory/topic") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const id = String(body.id ?? "").trim();
          const topic = body.topic ? String(body.topic).trim() : undefined;
          const section = body.section ? String(body.section).trim() : undefined;
          const { bridge } = await pool.getBridge(mountId, agent);
          await bridge.run(async (c) => {
            const oldMeta = (await pool.readClaimMetaMap(c)).get(id) ?? {};
            await pool.saveClaimMeta(mountId, c, id, { ...oldMeta, topic, section });
          });
          sendJson(
            res,
            200,
            { mountId, id, topic: topic ?? null, section: section ?? null, state: await pool.resolveEffectiveState(agent) },
            allowedOrigin
          );
          return;
        }

        // 5c. Custom Topic CRUD (Durable in Prolly Tree!)
        if (pathname === "/api/topics") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          const mount = pool.assertWritable(mountId, agent);
          const action = String(body.action ?? "upsert");
          const topicId = String(body.id ?? "").trim() || slugify(String(body.title ?? "topic"));
          const { bridge } = await pool.getBridge(mountId, agent);
          await bridge.run(async (c) => {
            if (action === "delete") {
              await pool.deleteTopic(mountId, c, topicId);
            } else {
              const title = String(body.title ?? "").trim();
              if (!title) throw new MountAccessError("Topic title is required.", 400);
              const sections = Array.isArray(body.sections)
                ? body.sections.map((s: Record<string, unknown>) => ({
                    id: String(s.id ?? crypto.randomUUID()),
                    title: String(s.title ?? ""),
                  }))
                : [{ id: `${topicId}-0`, title: "" }];
              const topic: StoredTopic = {
                id: topicId,
                title,
                mountId,
                scope: mount.scope,
                sections,
              };
              await pool.saveTopic(mountId, c, topic);
            }
          });
          sendJson(
            res,
            200,
            { mountId, id: topicId, state: await pool.resolveEffectiveState(agent) },
            allowedOrigin
          );
          return;
        }

        // 6. Accept / Reject Lane 2 Proposals
        if (
          pathname === "/api/memory/accept" ||
          pathname === "/api/proposals/accept"
        ) {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const id = String(body.id ?? "").trim();
          const hedged = Boolean(body.hedged);
          const note = String(body.reason ?? "");
          const { bridge } = await pool.getBridge(mountId, agent);
          const r = await bridge.run(async (c) => {
            const existing = (await c.showAssertions()).find((a) => a.id === id);
            const oldMeta = (await pool.readClaimMetaMap(c)).get(id) ?? {};
            const accepted = await c.acceptProposal(id, hedged);
            const ev: EvidenceAxis = oldMeta.proofType === "declared" ? "Declared" : "Verified";
            await pool.saveClaimMeta(mountId, c, id, {
              ...oldMeta,
              evidence: ev,
              lifecycle: oldMeta.declaredAt ? "Edited" : "Active",
              freshness: "Current",
            });
            await pool.appendClaimEvent(mountId, c, {
              id: crypto.randomUUID(),
              assertionId: id,
              rootClaimId: oldMeta.rootClaimId ?? id,
              at: Date.now(),
              action: "Accepted",
              note,
              who: "You",
              text: existing?.claim ?? "",
              evidence: ev,
              proofType: oldMeta.proofType ?? "direct",
              sourceId: existing?.source_ids?.split(",")[0]?.trim() || null,
              quote: existing?.quote ?? null,
              branch: bridge.getTrackedBranch(),
            });
            return resultDicts(accepted)[0] ?? null;
          });
          sendJson(
            res,
            200,
            {
              mountId,
              result: r,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        if (
          pathname === "/api/memory/reject" ||
          pathname === "/api/proposals/reject"
        ) {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const id = String(body.id ?? "").trim();
          const reason = String(body.reason ?? "rejected via memory app");
          const { bridge } = await pool.getBridge(mountId, agent);
          const r = await bridge.run(async (c) => {
            const existing = (await c.showAssertions()).find((a) => a.id === id);
            const oldMeta = (await pool.readClaimMetaMap(c)).get(id) ?? {};
            const rej = await c.rejectProposal(id, reason);
            await pool.saveClaimMeta(mountId, c, id, {
              ...oldMeta,
              lifecycle: "Archived",
              trashed: true,
            });
            await pool.appendClaimEvent(mountId, c, {
              id: crypto.randomUUID(),
              assertionId: id,
              rootClaimId: oldMeta.rootClaimId ?? id,
              at: Date.now(),
              action: "Rejected",
              note: reason,
              who: "You",
              text: existing?.claim ?? "",
              evidence: oldMeta.evidence ?? "Inferred",
              proofType: oldMeta.proofType ?? "direct",
              sourceId: existing?.source_ids?.split(",")[0]?.trim() || null,
              quote: existing?.quote ?? null,
              branch: bridge.getTrackedBranch(),
            });
            return resultDicts(rej)[0] ?? null;
          });
          sendJson(
            res,
            200,
            {
              mountId,
              result: r,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        // 7. RESOLVE RECHECK (still_backed | refuted | disputed)
        //    Handles native `needs_recheck`, downstream `premise_tainted`, and manual rechecks!
        if (
          pathname === "/api/memory/resolve-recheck" ||
          pathname === "/api/recheck/resolve"
        ) {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const id = String(body.id ?? "").trim();
          const verdict = String(body.verdict ?? "refuted") as
            | "still_backed"
            | "refuted"
            | "disputed";
          const reason = String(body.reason ?? "").trim();
          const quote = body.quote ? String(body.quote).trim() : undefined;
          const { bridge } = await pool.getBridge(mountId, agent);

          const result = await bridge.run(async (c) => {
            const existing = (await c.showAssertions()).find((a) => a.id === id);
            if (!existing) {
              throw new MountAccessError(`Assertion ${id} not found in mount ${mountId}`, 404);
            }
            const oldMeta = (await pool.readClaimMetaMap(c)).get(id) ?? {};
            const hasNativeRecheck = Boolean(existing.needs_recheck_json);
            const verdictLabel =
              verdict === "still_backed"
                ? "Still backed"
                : verdict === "refuted"
                  ? "Refuted"
                  : "Disputed";

            let engineRes: Record<string, string | null> = {
              assertion_id: id,
              verdict,
              reason,
            };
            let newId = id;

            if (hasNativeRecheck) {
              engineRes = await c.resolveRecheck(id, verdict, reason || verdictLabel);
              const nextMeta: StoredClaimMeta = {
                ...oldMeta,
                freshness: verdict === "still_backed" ? "Current" : oldMeta.freshness,
                agreement:
                  verdict === "disputed"
                    ? "Disputed"
                    : verdict === "still_backed" || verdict === "refuted"
                      ? "Resolved"
                      : oldMeta.agreement,
                lifecycle:
                  verdict === "refuted"
                    ? "Refuted"
                    : oldMeta.declaredAt
                      ? "Edited"
                      : "Active",
                trashed: false,
                disputeNote: verdict === "disputed" ? reason : undefined,
              };
              await pool.saveClaimMeta(mountId, c, id, nextMeta);
            } else if (verdict === "refuted") {
              await c.rejectProposal(id, `refuted: ${reason || "marked refuted"}`);
              engineRes.status = "rejected";
              await pool.saveClaimMeta(mountId, c, id, {
                ...oldMeta,
                lifecycle: "Refuted",
                agreement: "Resolved",
                trashed: false,
              });
            } else if (verdict === "disputed") {
              engineRes.status = "disputed";
              await pool.saveClaimMeta(mountId, c, id, {
                ...oldMeta,
                agreement: "Disputed",
                disputeNote: reason,
                difference: oldMeta.difference ?? {
                  type: "contradiction",
                  left: existing.claim ?? "",
                  right: reason || "Disputed claim",
                },
              });
            } else {
              // `still_backed` on a premise_tainted or regular claim -> create clean verified revision if tainted
              if (existing.premise_tainted) {
                const rawVal = existing.value ?? "";
                const val = parseTypedValue(rawVal, existing.claim ?? rawVal);
                const srcIds = (existing.source_ids ?? "")
                  .split(",")
                  .map((s) => s.trim())
                  .filter(Boolean);
                const isDeclared = oldMeta.proofType === "declared" || Boolean(oldMeta.declaredAt);
                const proposed = await c.propose(
                  existing.entity ?? "",
                  existing.attribute ?? "",
                  val,
                  {
                    claim: existing.claim || undefined,
                    sourceRef: isDeclared ? undefined : srcIds[0] || undefined,
                    quote: isDeclared ? undefined : quote || existing.quote || undefined,
                    lane: isDeclared || !srcIds[0] ? 0 : 1,
                  }
                );
                newId = proposed.rows[0]?.[0] ?? id;
                if (newId !== id && existing.status === "in_effect") {
                  await c.replaceAssertion(id, newId);
                }
                engineRes.assertion_id = newId;
                engineRes.status = "in_effect";
                await pool.saveClaimMeta(mountId, c, newId, {
                  ...oldMeta,
                  evidence: isDeclared
                    ? "Declared"
                    : oldMeta.proofType === "derived"
                      ? "Inferred"
                      : "Verified",
                  freshness: "Current",
                  agreement: "Resolved",
                  lifecycle: isDeclared ? "Edited" : "Active",
                  predecessorId: newId !== id ? id : oldMeta.predecessorId,
                  rootClaimId: oldMeta.rootClaimId ?? id,
                });
              } else {
                engineRes.status = existing.status ?? "in_effect";
                await pool.saveClaimMeta(mountId, c, id, {
                  ...oldMeta,
                  freshness: "Current",
                  agreement: "Resolved",
                  lifecycle: oldMeta.declaredAt ? "Edited" : "Active",
                });
              }
            }

            await pool.appendClaimEvent(mountId, c, {
              id: crypto.randomUUID(),
              assertionId: newId,
              rootClaimId: oldMeta.rootClaimId ?? id,
              at: Date.now(),
              action: verdictLabel,
              note: reason,
              who: "You",
              text: existing.claim ?? "",
              evidence: oldMeta.declaredAt ? "Declared" : oldMeta.evidence ?? "Verified",
              proofType: oldMeta.proofType ?? "direct",
              sourceId: existing.source_ids?.split(",")[0]?.trim() || oldMeta.provenance?.sourceId || null,
              quote: quote ?? existing.quote ?? oldMeta.provenance?.quote ?? null,
              branch: bridge.getTrackedBranch(),
            });

            return { ...engineRes, newId, uid: `${mountId}:${newId}` };
          });

          sendJson(
            res,
            200,
            {
              mountId,
              result,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        // 8. Register & Supersede Source (triggers clause-level needs_recheck ripple!)
        if (pathname === "/api/sources/register") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const rawRef = String(body.sourceRef ?? body.path ?? "").trim();
          const name = body.name ? String(body.name) : rawRef;
          const srcBody = String(body.body ?? "");
          if (!rawRef || !srcBody.trim()) {
            sendJson(res, 400, { error: "Source path and body are required." }, allowedOrigin);
            return;
          }
          const sourceRef = /^(repo|adr|run|eval):/i.test(rawRef)
            ? rawRef
            : mintCanonicalSourceRef(rawRef, srcBody);
          const { bridge } = await pool.getBridge(mountId, agent);
          const r = await bridge.run((c) => c.registerSource(sourceRef, srcBody, name));
          sendJson(
            res,
            201,
            {
              mountId,
              sourceId: sourceRef,
              uid: `${mountId}:${sourceRef}`,
              result: resultDicts(r)[0] ?? null,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        if (pathname === "/api/sources/supersede") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const oldId = String(body.oldId ?? "").trim();
          const newBody = String(body.body ?? "");
          if (!oldId || !newBody.trim()) {
            sendJson(
              res,
              400,
              { error: "Both oldId and updated source body are required." },
              allowedOrigin
            );
            return;
          }
          const newRef = body.newRef
            ? String(body.newRef).trim()
            : mintCanonicalSourceRef(oldId, newBody);
          const { bridge } = await pool.getBridge(mountId, agent);
          const ripple = await bridge.run((c) => c.supersedeSource(oldId, newRef, newBody));
          sendJson(
            res,
            200,
            {
              mountId,
              oldId,
              newRef,
              ripple,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        // 9. Per-Mount Branch Controls
        if (pathname === "/api/branches/use") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertReadable(mountId, agent);
          const name = String(body.name ?? "main");
          const { bridge } = await pool.getBridge(mountId, agent);
          await bridge.run(async (c) => {
            await c.branchUse(name);
            bridge.setTrackedBranch(name);
          });
          sendJson(
            res,
            200,
            {
              mountId,
              branch: name,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        if (pathname === "/api/branches/fork") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const name = String(body.name ?? "");
          const from = body.from ? String(body.from) : undefined;
          const { bridge } = await pool.getBridge(mountId, agent);
          const r = await bridge.run((c) => c.branchFork(name, from));
          sendJson(
            res,
            201,
            {
              mountId,
              result: resultDicts(r)[0] ?? null,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }

        if (pathname === "/api/branches/merge") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined, agent);
          pool.assertWritable(mountId, agent);
          const source = String(body.source ?? "");
          const into = body.into ? String(body.into) : undefined;
          const { bridge } = await pool.getBridge(mountId, agent);
          const r = await bridge.run((c) => c.branchMerge(source, into));
          sendJson(
            res,
            200,
            {
              mountId,
              result: resultDicts(r)[0] ?? null,
              state: await pool.resolveEffectiveState(agent),
            },
            allowedOrigin
          );
          return;
        }
      }

      sendJson(res, 404, { error: `Unknown endpoint: ${req.method} ${pathname}` }, allowedOrigin);
    } catch (err) {
      if (err instanceof MountAccessError) {
        sendJson(res, err.statusCode, { error: err.message }, allowedOrigin);
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { error: message }, allowedOrigin);
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.listen(cfg.httpPort, "127.0.0.1", () => resolve());
    server.once("error", reject);
  });

  const bound = server.address();
  actualPort = bound && typeof bound !== "string" ? bound.port : cfg.httpPort;
  const url = `http://127.0.0.1:${actualPort}`;

  const close = async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await pool.closeAll();
  };

  return { server, pool, url, token: sessionToken, close };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const cfg = parseArgs(process.argv.slice(2));
  startAppServer(cfg)
    .then(({ url, pool, close }) => {
      console.log(`WitnessDB Memory App listening at ${url}`);
      console.log(`  Config:  ${cfg.configPath || "(in-memory)"}`);
      console.log(`  Static:  ${cfg.staticDir}`);
      if (pool.getLockedAgent()) {
        console.log(`  Locked:  ${pool.getLockedAgent()}`);
      }
      for (const m of pool.listMounts()) {
        console.log(`  Mount:   [${m.mode}] ${m.scope} (${m.label}) -> ${m.dbPath}`);
      }
      const shutdown = () => {
        close().finally(() => process.exit(0));
      };
      process.on("SIGINT", shutdown);
      process.on("SIGTERM", shutdown);
    })
    .catch((err) => {
      console.error("Failed to start WitnessDB Memory App:", err);
      process.exit(1);
    });
}
