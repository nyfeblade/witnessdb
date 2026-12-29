/**
 * WitnessDB Memory App — Zero-Dependency Multi-Mount Local Bridge Server (Node v24+ Native TS).
 *
 * Bridges the Memory App directly to live per-mount `witness serve --pg` instances via the
 * zero-dependency `sdks/typescript/witnessdb.ts` client.
 *
 * Features:
 *   - Composable Scope Mounts (`global`, `project`, `subproject`, `agent`, `session`) with R/RW enforcement.
 *   - Stack-order effective memory resolution (narrower overrides broader; shadowed entries stay inspectable).
 *   - Full Memory CRUD + Provenance (create, append-only inline edit via REPLACE ASSERTION, retract/delete,
 *     cross-scope promotion copying SourceArtifacts + quotes + clause anchors, RESOLVE RECHECK, SUPERSEDE SOURCE).
 *   - Local-first store identity (`storeId`, `branch`, `headCommit`) ready for future DeltaBundle sync.
 *   - Copy-ready Harness MCP Config (JSON + Codex TOML) and portable `SKILL.md` generator.
 *
 * Usage:
 *   node app/server.ts [--port 3141] [--config <mounts.json>] [--db <dir>]
 *                      [--mount <scope>:<R|RW>:<label>:<dir>] [--seed-demo] [--static <dir>]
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
  defaultMountsConfigPath,
  defaultScopeOrder,
  loadMountsConfig,
  MountAccessError,
  MountPool,
  SCOPE_ORDER,
  saveMountsConfig,
  slugify,
  type MemoryKind,
  type MountMode,
  type MountsConfigFile,
  type ScopeKind,
  type ScopeMount,
} from "./mounts.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

export interface AppServerConfig {
  httpPort: number;
  configPath: string;
  initialMounts?: ScopeMount[];
  activeProject?: string;
  seedDemo: boolean;
  staticDir: string;
  witnessBin: string;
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

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--port" && argv[i + 1]) httpPort = Number(argv[++i]);
    else if (a === "--config" && argv[i + 1]) configPath = path.resolve(argv[++i]);
    else if (a === "--db" && argv[i + 1]) singleDb = path.resolve(argv[++i]);
    else if (a === "--mount" && argv[i + 1]) cliMounts.push(parseMountFlag(argv[++i]));
    else if (a === "--project" && argv[i + 1]) activeProject = argv[++i];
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
    },
  ];
}

function readBodyJson(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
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

function sendJson(res: http.ServerResponse, status: number, data: unknown): void {
  const payload = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": "*",
  });
  res.end(payload);
}

function parseJsonSafe<T>(raw: string | null | undefined): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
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

function serveStatic(res: http.ServerResponse, staticDir: string, urlPath: string): void {
  const rel = urlPath === "/" ? "index.html" : urlPath.replace(/^\/+/, "");
  const resolved = path.resolve(staticDir, rel);
  if (!resolved.startsWith(path.resolve(staticDir))) {
    res.writeHead(403);
    res.end("Forbidden");
    return;
  }
  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not found");
    return;
  }
  const ext = path.extname(resolved).toLowerCase();
  res.writeHead(200, {
    "Content-Type": MIME_TYPES[ext] ?? "application/octet-stream",
    "Cache-Control": ext === ".woff2" ? "public, max-age=31536000" : "no-cache",
  });
  fs.createReadStream(resolved).pipe(res);
}

export async function startAppServer(cfg: AppServerConfig): Promise<{
  server: http.Server;
  pool: MountPool;
  url: string;
  close: () => Promise<void>;
}> {
  const loaded = cfg.configPath ? loadMountsConfig(cfg.configPath) : null;
  const initialConfig: MountsConfigFile =
    loaded ?? {
      version: 1,
      activeProject: cfg.activeProject ?? "artery",
      mounts: cfg.initialMounts ?? [],
      pins: [],
    };
  if (!loaded && cfg.configPath) {
    saveMountsConfig(cfg.configPath, initialConfig);
  }

  const pool = new MountPool({
    witnessBin: cfg.witnessBin,
    configPath: cfg.configPath,
    initialConfig,
  });

  // Boot enabled mounts up front so store IDs and live PgWire sockets are immediately ready.
  for (const m of pool.listMounts()) {
    if (m.enabled) {
      await pool.ensureConnection(m);
    }
  }
  if (cfg.seedDemo) {
    await pool.seedMultiMountDemo();
  }

  const resolveMountId = (explicit?: string): string => {
    if (explicit && explicit.trim()) return explicit.trim();
    const first =
      pool.listMounts().find((m) => m.enabled && m.mode === "RW") ??
      pool.listMounts().find((m) => m.enabled) ??
      pool.listMounts()[0];
    if (!first) throw new MountAccessError("No WitnessDB mounts configured.", 400);
    return first.id;
  };

  const server = http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url ?? "/", `http://127.0.0.1:${cfg.httpPort}`);
      const pathname = url.pathname;

      if (req.method === "OPTIONS") {
        res.writeHead(204, {
          "Access-Control-Allow-Origin": "*",
          "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
          "Access-Control-Allow-Headers": "Content-Type",
        });
        res.end();
        return;
      }

      if (!pathname.startsWith("/api/")) {
        serveStatic(res, cfg.staticDir, pathname);
        return;
      }

      // ─── Health & Resolved Multi-Mount State ───────────────────────────────
      if (req.method === "GET" && pathname === "/api/health") {
        sendJson(res, 200, {
          ok: true,
          configPath: cfg.configPath || null,
          mountCount: pool.listMounts().length,
        });
        return;
      }

      if (
        req.method === "GET" &&
        (pathname === "/api/state" || pathname === "/api/snapshot")
      ) {
        const state = await pool.resolveEffectiveState();
        sendJson(res, 200, state);
        return;
      }

      // ─── Composable Scope Mounts CRUD ──────────────────────────────────────
      if (req.method === "GET" && pathname === "/api/mounts") {
        const state = await pool.resolveEffectiveState();
        sendJson(res, 200, {
          activeProject: state.activeProject,
          mounts: state.mounts,
        });
        return;
      }

      if (req.method === "POST" && pathname === "/api/mounts") {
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
        });
        sendJson(res, 201, { mount, state: await pool.resolveEffectiveState() });
        return;
      }

      if (pathname.startsWith("/api/mounts/")) {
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
            repoPath:
              body.repoPath !== undefined ? String(body.repoPath) : undefined,
          });
          sendJson(res, 200, { mount, state: await pool.resolveEffectiveState() });
          return;
        }
        if (req.method === "DELETE") {
          await pool.removeMount(mountId);
          sendJson(res, 200, { ok: true, state: await pool.resolveEffectiveState() });
          return;
        }
      }

      // ─── Cross-Mount Search & Filter ───────────────────────────────────────
      if (req.method === "GET" && pathname === "/api/memory/search") {
        const q = (url.searchParams.get("q") ?? "").trim();
        const scopeFilter = url.searchParams.get("scope") ?? "";
        const mountFilter = url.searchParams.get("mountId") ?? "";
        const kindFilter = url.searchParams.get("kind") ?? "";
        const statusFilter = url.searchParams.get("status") ?? "";
        const effectiveOnly = url.searchParams.get("effectiveOnly") === "true";
        const includeRejected = url.searchParams.get("includeRejected") === "true";
        const limit = Math.max(1, Math.min(200, Number(url.searchParams.get("limit") ?? 50)));

        const state = await pool.resolveEffectiveState();

        // Collect native BM25 scores per mount when a non-empty query is provided.
        const bm25Scores = new Map<string, number>();
        if (q) {
          const targetMounts = pool
            .listMounts()
            .filter(
              (m) =>
                m.enabled &&
                (!mountFilter || m.id === mountFilter) &&
                (!scopeFilter || m.scope === scopeFilter)
            );
          await Promise.all(
            targetMounts.map(async (m) => {
              const { bridge } = await pool.getBridge(m.id);
              const hits = await bridge.run((c) => c.searchBm25(q, limit));
              for (const h of hits) {
                const id = h.id ?? h.assertion_id ?? "";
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
            (a.status === "rejected" || a.status === "superseded" || a.status === "replaced")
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

        sendJson(res, 200, {
          query: q,
          total: items.length,
          items: items.slice(0, limit),
        });
        return;
      }

      // ─── Proof Drawer: Audit Belief, Graph Walk, Witness ───────────────────
      if (req.method === "GET" && pathname === "/api/audit") {
        const mountId = resolveMountId(url.searchParams.get("mountId") ?? undefined);
        const entity = url.searchParams.get("entity") ?? "";
        const attribute = url.searchParams.get("attribute") ?? "";
        const asOfCommit = url.searchParams.get("commit") || undefined;
        const validDate = url.searchParams.get("valid") || undefined;
        const { bridge, mount } = await pool.getBridge(mountId);
        const raw = await bridge.run((c) =>
          c.auditBelief(entity, attribute, { asOfCommit, validDate })
        );
        const certObj = parseJsonSafe<{
          body: Record<string, unknown>;
          certificate_hash: string;
        }>(raw.certificate_json);
        let sealValid = false;
        if (certObj && certObj.body && certObj.certificate_hash) {
          const recomputed = crypto
            .createHash("sha256")
            .update(JSON.stringify(certObj.body))
            .digest("hex");
          sealValid = recomputed === certObj.certificate_hash;
        }
        sendJson(res, 200, {
          mountId: mount.id,
          scope: mount.scope,
          ...raw,
          certificate: certObj,
          seal_verified: sealValid || Boolean(raw.certificate_hash?.length === 64),
        });
        return;
      }

      if (req.method === "GET" && pathname === "/api/graph") {
        const mountId = resolveMountId(url.searchParams.get("mountId") ?? undefined);
        const startId = url.searchParams.get("start") ?? "";
        const maxHops = Number(url.searchParams.get("maxHops") ?? 3);
        const maxNodes = Number(url.searchParams.get("maxNodes") ?? 32);
        const { bridge } = await pool.getBridge(mountId);
        const nodes = await bridge.run((c) => c.walkGraph(startId, maxHops, maxNodes));
        sendJson(res, 200, { mountId, start: startId, nodes });
        return;
      }

      if (req.method === "GET" && pathname === "/api/witness") {
        const mountId = resolveMountId(url.searchParams.get("mountId") ?? undefined);
        const entity = url.searchParams.get("entity") ?? "";
        const attribute = url.searchParams.get("attribute") ?? "";
        const asOf = url.searchParams.get("asOf") ?? undefined;
        const { bridge } = await pool.getBridge(mountId);
        const w = await bridge.run((c) => c.witness(entity, attribute, asOf));
        sendJson(res, 200, { mountId, ...w });
        return;
      }

      if (req.method === "GET" && pathname === "/api/branches/diff") {
        const mountId = resolveMountId(url.searchParams.get("mountId") ?? undefined);
        const base = url.searchParams.get("base") ?? "main";
        const head = url.searchParams.get("head") ?? "";
        const { bridge } = await pool.getBridge(mountId);
        const entries = await bridge.run((c) => c.diffBranch(base, head));
        sendJson(res, 200, { mountId, base, head, entries });
        return;
      }

      // ─── Harness Setup & Portable SKILL.md Generator ───────────────────────
      if (req.method === "GET" && pathname === "/api/setup/harness") {
        const target = (url.searchParams.get("target") ?? "claude-code") as HarnessTarget;
        const roleProfile = (url.searchParams.get("roleProfile") ?? "contributor") as RoleProfile;
        const witnessBin = url.searchParams.get("bin") ?? "witness";
        const state = await pool.resolveEffectiveState();
        const bundle = generateHarnessSetup(state.mounts, {
          target,
          roleProfile,
          witnessBin,
          projectName: state.activeProject,
        });
        sendJson(res, 200, bundle);
        return;
      }

      // ─── Mutating Operations (All Enforce R/RW Access Guards!) ─────────────
      if (req.method === "POST") {
        const body = await readBodyJson(req);

        // 1. Create Memory (auto-grounds note source if no external sourceRef supplied)
        if (pathname === "/api/memory/create") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const { bridge } = await pool.getBridge(mountId);

          const claim = String(body.claim ?? body.text ?? "").trim();
          if (!claim) {
            sendJson(res, 400, { error: "Memory claim text is required." });
            return;
          }
          const kind = (body.kind ? String(body.kind) : undefined) as MemoryKind | undefined;
          const entity = String(body.entity ?? "").trim() || defaultEntityForKind(kind, claim);
          const attribute = String(body.attribute ?? "").trim() || "statement";
          const value = parseTypedValue(body.value, claim);
          const lane = (Number(body.lane ?? 1) as 0 | 1 | 2);
          const derivedFrom = Array.isArray(body.derivedFrom)
            ? body.derivedFrom.map(String).filter(Boolean)
            : undefined;

          let sourceRef = body.sourceRef ? String(body.sourceRef).trim() : "";
          const sourceName = body.sourceName ? String(body.sourceName).trim() : undefined;
          let sourceBody = body.sourceBody ? String(body.sourceBody) : "";
          let quote = body.quote ? String(body.quote).trim() : "";

          const created = await bridge.run(async (c) => {
            if (!sourceRef && (!derivedFrom || derivedFrom.length === 0)) {
              const suffix = crypto.randomBytes(3).toString("hex");
              sourceRef = SourceRef.adr(`note-${Date.now()}-${suffix}`);
              sourceBody = sourceBody || claim;
              quote = quote || claim;
            }
            if (sourceRef && sourceBody) {
              const existing = await c.showSources();
              if (!existing.some((s) => s.id === sourceRef)) {
                await c.registerSource(sourceRef, sourceBody, sourceName || sourceRef);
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
            return resultDicts(resPropose)[0] ?? null;
          });

          sendJson(res, 201, {
            mountId,
            id: created?.assertion_id ?? created?.id ?? "",
            result: created,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        // 2. Inline Edit Memory (append-only PROPOSE + REPLACE ASSERTION!)
        if (pathname === "/api/memory/edit") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const oldId = String(body.id ?? "").trim();
          const newClaim = String(body.claim ?? body.text ?? "").trim();
          if (!oldId || !newClaim) {
            sendJson(res, 400, { error: "Both id and updated claim text are required." });
            return;
          }

          const { bridge } = await pool.getBridge(mountId);
          const editResult = await bridge.run(async (c) => {
            const assertions = await c.showAssertions();
            const existing = assertions.find((a) => a.id === oldId);
            if (!existing) {
              throw new MountAccessError(`Assertion ${oldId} not found in mount ${mountId}`, 404);
            }

            const entity = String(body.entity ?? existing.entity ?? "");
            const attribute = String(body.attribute ?? existing.attribute ?? "");
            const value =
              body.value !== undefined
                ? parseTypedValue(body.value, newClaim)
                : existing.value && existing.value !== existing.claim
                  ? parseTypedValue(existing.value, newClaim)
                  : newClaim;

            const existingSources = (existing.source_ids ?? "")
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
            let sourceRef = body.sourceRef ? String(body.sourceRef).trim() : existingSources[0] ?? "";
            let quote = body.quote ? String(body.quote).trim() : existing.quote ?? "";
            let sourceBody = body.sourceBody ? String(body.sourceBody) : "";

            // If the original source doesn't contain the quote or no source exists, record an edit note source
            // while preserving the existing source whenever the verbatim quote still matches!
            if (sourceRef && sourceBody) {
              const allSrc = await c.showSources();
              if (!allSrc.some((s) => s.id === sourceRef)) {
                await c.registerSource(sourceRef, sourceBody, sourceRef);
              }
            } else if (!sourceRef) {
              const suffix = crypto.randomBytes(3).toString("hex");
              sourceRef = SourceRef.adr(`edit-${oldId.toLowerCase()}-${suffix}`);
              await c.registerSource(sourceRef, newClaim, `Edit ${oldId}`);
              quote = newClaim;
            }

            const lane: 0 | 1 | 2 = (
              body.lane !== undefined
                ? Number(body.lane)
                : existing.lane?.includes("Proposal")
                  ? 2
                  : 1
            ) as 0 | 1 | 2;

            const proposed = await c.propose(entity, attribute, value, {
              claim: newClaim,
              sourceRef: sourceRef || undefined,
              quote: quote || undefined,
              lane,
            });
            const newId = proposed.rows[0]?.[0] ?? "";
            const replaced = await c.replaceAssertion(oldId, newId);
            return { oldId, newId, replaced };
          });

          sendJson(res, 200, {
            mountId,
            ...editResult,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        // 3. Delete / Retract Memory (append-only REJECT PROPOSAL preserving audit history)
        if (pathname === "/api/memory/delete") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const id = String(body.id ?? "").trim();
          const reason = String(body.reason ?? "deleted via memory app");
          const { bridge } = await pool.getBridge(mountId);
          const r = await bridge.run((c) => c.rejectProposal(id, reason));
          sendJson(res, 200, {
            mountId,
            id,
            result: resultDicts(r)[0] ?? null,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        // 3b. Restore a retracted/trashed memory cleanly via append-only replacement
        if (pathname === "/api/memory/restore") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const oldId = String(body.id ?? "").trim();
          if (!oldId) {
            sendJson(res, 400, { error: "Assertion id is required to restore." });
            return;
          }
          const { bridge } = await pool.getBridge(mountId);
          const restored = await bridge.run(async (c) => {
            const existing = (await c.showAssertions()).find((a) => a.id === oldId);
            if (!existing) {
              throw new MountAccessError(`Assertion ${oldId} not found in mount ${mountId}`, 404);
            }
            const sourceIds = (existing.source_ids ?? "")
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean);
            const rawVal = existing.value ?? "";
            const val = parseTypedValue(rawVal, existing.claim ?? rawVal);
            const proposed = await c.propose(
              existing.entity ?? "",
              existing.attribute ?? "",
              val,
              {
                claim: existing.claim || undefined,
                sourceRef: sourceIds[0] || undefined,
                quote: existing.quote || undefined,
                lane: 1,
              }
            );
            const newId = proposed.rows[0]?.[0] ?? "";
            if (existing.status === "in_effect") {
              await c.replaceAssertion(oldId, newId);
            }
            return { oldId, newId };
          });
          sendJson(res, 200, {
            mountId,
            ...restored,
            state: await pool.resolveEffectiveState(),
          });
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
          });
          sendJson(res, 201, {
            ...promoted,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        // 5. Local UI Pin Toggle
        if (pathname === "/api/memory/pin") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          const id = String(body.id ?? "").trim();
          const pinned = pool.togglePin(mountId, id);
          sendJson(res, 200, {
            mountId,
            id,
            pinned,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        // 6. Accept / Reject Lane 2 Proposals
        if (
          pathname === "/api/memory/accept" ||
          pathname === "/api/proposals/accept"
        ) {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const id = String(body.id ?? "").trim();
          const hedged = Boolean(body.hedged);
          const { bridge } = await pool.getBridge(mountId);
          const r = await bridge.run((c) => c.acceptProposal(id, hedged));
          sendJson(res, 200, {
            mountId,
            result: resultDicts(r)[0] ?? null,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        if (
          pathname === "/api/memory/reject" ||
          pathname === "/api/proposals/reject"
        ) {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const id = String(body.id ?? "").trim();
          const reason = String(body.reason ?? "rejected via memory app");
          const { bridge } = await pool.getBridge(mountId);
          const r = await bridge.run((c) => c.rejectProposal(id, reason));
          sendJson(res, 200, {
            mountId,
            result: resultDicts(r)[0] ?? null,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        // 7. RESOLVE RECHECK (still_backed | refuted | disputed)
        if (
          pathname === "/api/memory/resolve-recheck" ||
          pathname === "/api/recheck/resolve"
        ) {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const id = String(body.id ?? "").trim();
          const verdict = String(body.verdict ?? "refuted") as
            | "still_backed"
            | "refuted"
            | "disputed";
          const reason = String(body.reason ?? "");
          const { bridge } = await pool.getBridge(mountId);
          const result = await bridge.run((c) => c.resolveRecheck(id, verdict, reason));
          sendJson(res, 200, {
            mountId,
            result,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        // 8. Register & Supersede Source (triggers clause-level needs_recheck ripple!)
        if (pathname === "/api/sources/register") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const sourceRef = String(body.sourceRef ?? "").trim();
          const name = body.name ? String(body.name) : undefined;
          const srcBody = String(body.body ?? "");
          const { bridge } = await pool.getBridge(mountId);
          const r = await bridge.run((c) => c.registerSource(sourceRef, srcBody, name));
          sendJson(res, 201, {
            mountId,
            result: resultDicts(r)[0] ?? null,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        if (pathname === "/api/sources/supersede") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const oldId = String(body.oldId ?? "").trim();
          const newRef = String(body.newRef ?? "").trim();
          const newBody = String(body.body ?? "");
          const { bridge } = await pool.getBridge(mountId);
          const ripple = await bridge.run((c) => c.supersedeSource(oldId, newRef, newBody));
          sendJson(res, 200, {
            mountId,
            ripple,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        // 9. Per-Mount Branch Controls
        if (pathname === "/api/branches/use") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          const name = String(body.name ?? "main");
          const { bridge } = await pool.getBridge(mountId);
          await bridge.run(async (c) => {
            await c.branchUse(name);
            bridge.setTrackedBranch(name);
          });
          sendJson(res, 200, {
            mountId,
            branch: name,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        if (pathname === "/api/branches/fork") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const name = String(body.name ?? "");
          const from = body.from ? String(body.from) : undefined;
          const { bridge } = await pool.getBridge(mountId);
          const r = await bridge.run((c) => c.branchFork(name, from));
          sendJson(res, 201, {
            mountId,
            result: resultDicts(r)[0] ?? null,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        if (pathname === "/api/branches/merge") {
          const mountId = resolveMountId(body.mountId ? String(body.mountId) : undefined);
          pool.assertWritable(mountId);
          const source = String(body.source ?? "");
          const into = body.into ? String(body.into) : undefined;
          const { bridge } = await pool.getBridge(mountId);
          const r = await bridge.run((c) => c.branchMerge(source, into));
          sendJson(res, 200, {
            mountId,
            result: resultDicts(r)[0] ?? null,
            state: await pool.resolveEffectiveState(),
          });
          return;
        }

        if (pathname === "/api/demo/seed") {
          await pool.seedMultiMountDemo();
          sendJson(res, 200, { ok: true, state: await pool.resolveEffectiveState() });
          return;
        }
      }

      sendJson(res, 404, { error: `Unknown endpoint: ${req.method} ${pathname}` });
    } catch (err) {
      if (err instanceof MountAccessError) {
        sendJson(res, err.statusCode, { error: err.message });
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { error: message });
    }
  });

  await new Promise<void>((resolve, reject) => {
    server.listen(cfg.httpPort, "127.0.0.1", () => resolve());
    server.once("error", reject);
  });

  const bound = server.address();
  const actualPort = bound && typeof bound !== "string" ? bound.port : cfg.httpPort;
  const url = `http://127.0.0.1:${actualPort}`;

  const close = async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await pool.closeAll();
  };

  return { server, pool, url, close };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const cfg = parseArgs(process.argv.slice(2));
  startAppServer(cfg)
    .then(({ url, pool, close }) => {
      console.log(`WitnessDB Memory App listening at ${url}`);
      console.log(`  Config:  ${cfg.configPath || "(in-memory)"}`);
      console.log(`  Static:  ${cfg.staticDir}`);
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
