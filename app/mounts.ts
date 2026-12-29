/**
 * Composable Scope Mounts & Local-First Multi-DB Pool for WitnessDB Memory App.
 *
 * Mounts layered local WitnessDB instances across five scope tiers:
 *   global < project < subproject < agent < session
 *
 * Features:
 *   - Explicit per-mount R / RW access enforcement (HTTP 403 on write to R mount).
 *   - One live `witness serve --pg` + serialized `WitnessClient` per distinct DB directory.
 *   - Stack-order effective memory resolution: narrower (higher-order) scopes shadow
 *     broader scopes on `(entity, attribute)` while keeping shadowed facts inspectable.
 *   - Local-first store identity (`storeId` derived from `<dbDir>/meta.json` `hash_seed`)
 *     + branch / head commit surfacing so future DeltaBundle peer sync drops in cleanly.
 */

import { spawn, type ChildProcess } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";

import {
  SourceRef,
  WitnessClient,
  type RowDict,
} from "../sdks/typescript/witnessdb.ts";

export const SCOPE_ORDER = [
  "global",
  "project",
  "subproject",
  "agent",
  "session",
] as const;

export type ScopeKind = (typeof SCOPE_ORDER)[number];
export type MountMode = "R" | "RW";
export type MemoryKind = "Fact" | "Decision" | "Preference";

export interface ScopeMount {
  id: string;
  label: string;
  scope: ScopeKind;
  mode: MountMode;
  dbPath: string;
  repoPath?: string;
  enabled: boolean;
  /** Precedence rank (higher = narrower / overrides lower ranks on same entity+attribute). */
  order: number;
}

export interface MountsConfigFile {
  version: 1;
  activeProject: string;
  mounts: ScopeMount[];
  /** Local UI pins keyed by `<mountId>:<assertionId>`. */
  pins: string[];
}

export interface NeedsRecheckInfo {
  old_source_id: string;
  new_source_id: string;
  old_clause: string;
  new_clause: string;
  minimal_diff: string;
  reason: string;
}

export interface LocalStoreStatus {
  mountId: string;
  label: string;
  scope: ScopeKind;
  mode: MountMode;
  order: number;
  enabled: boolean;
  dbPath: string;
  repoPath: string | null;
  storeId: string;
  pgPort: number;
  branch: string;
  headCommit: string;
  branches: Array<{ branch: string; commit: string; active: boolean }>;
  health: {
    active: number;
    pending_proposals: number;
    disputed: string[];
    needs_recheck: string[];
    premise_tainted: string[];
    stale_recheck: string[];
    open_gaps: number;
  };
  assertionCount: number;
  sourceCount: number;
  commitCount: number;
  syncStatus: {
    mode: "local-only";
    storeId: string;
    headCommit: string;
    deltaReady: true;
  };
}

export interface MountedAssertion {
  uid: string;
  id: string;
  mountId: string;
  mountLabel: string;
  scope: ScopeKind;
  mode: MountMode;
  dbPath: string;
  storeId: string;
  branch: string;
  kind: MemoryKind;
  entity: string;
  attribute: string;
  value: string;
  claim: string;
  text: string;
  status: string;
  uiStatus:
    | "verified"
    | "needs_recheck"
    | "disputed"
    | "edited"
    | "refuted"
    | "premise_tainted"
    | "proposal"
    | "rejected";
  lane: string;
  author: string;
  quote: string | null;
  source_ids: string[];
  derived_from: string[];
  clause_text: string | null;
  clause_hash: string | null;
  needs_recheck: NeedsRecheckInfo | null;
  premise_tainted: string | null;
  recheck_resolution: string | null;
  conflicts_with: string[];
  hedged: string;
  tx_time_ms: number;
  pinned: boolean;
  effective: boolean;
  shadowed: boolean;
  shadowedBy: {
    mountId: string;
    mountLabel: string;
    scope: ScopeKind;
    assertionId: string;
  } | null;
}

export interface MountedSource {
  uid: string;
  id: string;
  mountId: string;
  mountLabel: string;
  scope: ScopeKind;
  mode: MountMode;
  storeId: string;
  name: string;
  url: string;
  source_type: string;
  content_hash: string;
  body: string;
  superseded_by: string[];
  citing_count: number;
}

export interface MountedLogEntry {
  mountId: string;
  mountLabel: string;
  scope: ScopeKind;
  storeId: string;
  commit_hash: string;
  short_hash: string;
  tree_root: string;
  parents: string[];
  author: string;
  role: string;
  message: string;
  timestamp_ms: number;
  branch: string;
}

export interface EffectiveMemoryState {
  activeProject: string;
  mounts: LocalStoreStatus[];
  assertions: MountedAssertion[];
  effectiveAssertions: MountedAssertion[];
  sources: MountedSource[];
  log: MountedLogEntry[];
  summary: {
    totalMounts: number;
    enabledMounts: number;
    writableMounts: number;
    totalAssertions: number;
    effectiveCount: number;
    shadowedCount: number;
    needsReviewCount: number;
    needsRecheckCount: number;
    taintedCount: number;
    proposalCount: number;
    sourceCount: number;
  };
}

export class MountAccessError extends Error {
  statusCode: number;
  constructor(message: string, statusCode = 403) {
    super(message);
    this.name = "MountAccessError";
    this.statusCode = statusCode;
  }
}

export function defaultScopeOrder(scope: ScopeKind): number {
  const idx = SCOPE_ORDER.indexOf(scope);
  return idx >= 0 ? idx * 10 : 10;
}

export function slugify(input: string): string {
  return (
    input
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "-")
      .replace(/^-+|-+$/g, "") || "default"
  );
}

export function defaultMountsConfigPath(): string {
  return path.join(os.homedir(), ".local", "share", "witnessdb", "mounts.json");
}

export function defaultScopeDbPath(scope: ScopeKind, label: string, project = "default"): string {
  const base = path.join(os.homedir(), ".local", "share", "witnessdb");
  const cleanLabel = slugify(label);
  const cleanProj = slugify(project);
  if (scope === "global") return path.join(base, "global");
  if (scope === "project") return path.join(base, "projects", cleanLabel);
  if (scope === "subproject") return path.join(base, "projects", cleanProj, "subprojects", cleanLabel);
  if (scope === "agent") return path.join(base, "agents", cleanLabel);
  return path.join(base, "sessions", cleanProj, cleanLabel);
}

export function loadMountsConfig(configPath: string): MountsConfigFile | null {
  if (!configPath || !fs.existsSync(configPath)) return null;
  try {
    const raw = JSON.parse(fs.readFileSync(configPath, "utf8")) as Partial<MountsConfigFile>;
    if (!Array.isArray(raw.mounts)) return null;
    return {
      version: 1,
      activeProject: typeof raw.activeProject === "string" ? raw.activeProject : "default",
      mounts: raw.mounts.map((m) => ({
        id: String(m.id),
        label: String(m.label),
        scope: SCOPE_ORDER.includes(m.scope as ScopeKind) ? (m.scope as ScopeKind) : "project",
        mode: m.mode === "R" ? "R" : "RW",
        dbPath: path.resolve(String(m.dbPath)),
        repoPath: m.repoPath ? path.resolve(String(m.repoPath)) : undefined,
        enabled: m.enabled !== false,
        order: typeof m.order === "number" ? m.order : defaultScopeOrder((m.scope as ScopeKind) ?? "project"),
      })),
      pins: Array.isArray(raw.pins) ? raw.pins.map(String) : [],
    };
  } catch {
    return null;
  }
}

export function saveMountsConfig(configPath: string, cfg: MountsConfigFile): void {
  if (!configPath) return;
  fs.mkdirSync(path.dirname(configPath), { recursive: true });
  const tmp = `${configPath}.tmp.${process.pid}`;
  fs.writeFileSync(tmp, JSON.stringify(cfg, null, 2) + "\n", "utf8");
  fs.renameSync(tmp, configPath);
}

/** Derive a deterministic, local-first cryptographic store ID from `<dbDir>/meta.json` `hash_seed`. */
export function readLocalStoreId(dbPath: string): string {
  const metaPath = path.join(dbPath, "meta.json");
  try {
    if (fs.existsSync(metaPath)) {
      const meta = JSON.parse(fs.readFileSync(metaPath, "utf8")) as {
        prolly_config?: { hash_seed?: number[] };
      };
      const seed = meta?.prolly_config?.hash_seed;
      if (Array.isArray(seed) && seed.length > 0) {
        const digest = crypto
          .createHash("sha256")
          .update(Buffer.from(seed))
          .digest("hex")
          .slice(0, 16);
        return `wdb_${digest}`;
      }
    }
  } catch {
    // Fall back to path digest until meta.json is written by the engine.
  }
  const fallback = crypto.createHash("sha256").update(path.resolve(dbPath)).digest("hex").slice(0, 16);
  return `wdb_${fallback}`;
}

function pickFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") return reject(new Error("no free port"));
      const port = addr.port;
      srv.close(() => resolve(port));
    });
    srv.on("error", reject);
  });
}

async function waitForPort(
  host: string,
  port: number,
  timeoutMs = 10000,
  proc?: ChildProcess | null
): Promise<void> {
  const start = Date.now();
  let exitedMsg: string | null = null;
  if (proc) {
    proc.once("exit", (code, sig) => {
      exitedMsg = `witness serve --pg exited early (code=${code}, signal=${sig})`;
    });
  }
  while (Date.now() - start < timeoutMs) {
    if (exitedMsg) throw new Error(exitedMsg);
    try {
      await new Promise<void>((resolve, reject) => {
        const s = net.createConnection({ host, port }, () => {
          s.end();
          resolve();
        });
        s.on("error", reject);
      });
      return;
    } catch {
      await new Promise((r) => setTimeout(r, 40));
    }
  }
  throw new Error(`Timed out waiting for WitnessDB PgWire server at ${host}:${port}`);
}

/** Serialized, auto-reconnecting WitnessClient wrapper for safe concurrent HTTP requests. */
export class BridgeClient {
  private host: string;
  private port: number;
  private client: WitnessClient | null = null;
  private currentBranch = "main";
  private queue: Promise<unknown> = Promise.resolve();

  constructor(host: string, port: number) {
    this.host = host;
    this.port = port;
  }

  private async ensureConnected(): Promise<WitnessClient> {
    if (this.client) return this.client;
    const c = await WitnessClient.connect({
      host: this.host,
      port: this.port,
      user: "witness",
      role: "owner",
      secretAccess: true,
    });
    if (this.currentBranch && this.currentBranch !== "main") {
      try {
        await c.branchUse(this.currentBranch);
      } catch {
        this.currentBranch = "main";
      }
    }
    this.client = c;
    return c;
  }

  run<T>(fn: (c: WitnessClient) => Promise<T>): Promise<T> {
    const next = this.queue.then(async () => {
      try {
        const c = await this.ensureConnected();
        return await fn(c);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes("EPIPE") || msg.includes("ECONNRESET") || msg.includes("closed")) {
          this.client = null;
          const c = await this.ensureConnected();
          return await fn(c);
        }
        throw err;
      }
    });
    this.queue = next.catch(() => {});
    return next;
  }

  setTrackedBranch(name: string): void {
    this.currentBranch = name;
  }

  getTrackedBranch(): string {
    return this.currentBranch;
  }

  close(): void {
    if (this.client) {
      this.client.close();
      this.client = null;
    }
  }
}

interface LiveConnection {
  dbPath: string;
  pgHost: string;
  pgPort: number;
  proc: ChildProcess | null;
  bridge: BridgeClient;
}

function parseJsonSafe<T>(raw: string | null | undefined): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function parseList(raw: string | null | undefined): string[] {
  if (!raw || !raw.trim()) return [];
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function inferMemoryKind(entity: string, attribute: string, claim: string): MemoryKind {
  const e = entity.toLowerCase();
  const a = attribute.toLowerCase();
  const c = claim.toLowerCase();
  if (
    e.startsWith("pref:") ||
    e.startsWith("preference") ||
    a.startsWith("pref_") ||
    a.includes("preference") ||
    a.includes("style")
  ) {
    return "Preference";
  }
  if (
    e.startsWith("decision:") ||
    e.startsWith("adr:") ||
    e.startsWith("policy") ||
    a.includes("decision") ||
    a.includes("policy") ||
    a.includes("strategy") ||
    c.startsWith("use ") ||
    c.startsWith("keep ") ||
    c.startsWith("route ")
  ) {
    return "Decision";
  }
  return "Fact";
}

function deriveUiStatus(a: {
  status: string;
  needs_recheck: NeedsRecheckInfo | null;
  premise_tainted: string | null;
}): MountedAssertion["uiStatus"] {
  const st = a.status.toLowerCase();
  if (st === "proposed") return "proposal";
  if (st === "rejected") return "rejected";
  if (st === "disputed") return "disputed";
  if (st === "refuted" || st === "superseded" || st === "replaced") return "refuted";
  if (a.needs_recheck) return "needs_recheck";
  if (a.premise_tainted) return "premise_tainted";
  return "verified";
}

function formatReadableClaim(entity: string, attribute: string, value: string, claim: string): string {
  const trimmed = claim.trim();
  if (trimmed && !trimmed.includes(" = ")) return trimmed;
  if (trimmed) return trimmed;
  return `${entity}.${attribute} = ${value}`;
}

/** Manages live local WitnessDB processes, R/RW guards, and stack-order effective resolution. */
export class MountPool {
  private witnessBin: string;
  private configPath: string;
  private config: MountsConfigFile;
  private connections = new Map<string, LiveConnection>();
  private externalPgByPath = new Map<string, { host: string; port: number }>();

  constructor(opts: {
    witnessBin: string;
    configPath?: string;
    initialConfig: MountsConfigFile;
    externalPgByPath?: Map<string, { host: string; port: number }>;
  }) {
    this.witnessBin = opts.witnessBin;
    this.configPath = opts.configPath ?? "";
    this.config = opts.initialConfig;
    if (opts.externalPgByPath) {
      this.externalPgByPath = opts.externalPgByPath;
    }
  }

  getConfig(): MountsConfigFile {
    return this.config;
  }

  listMounts(): ScopeMount[] {
    return [...this.config.mounts].sort((a, b) => a.order - b.order);
  }

  getMount(mountId: string): ScopeMount {
    const m = this.config.mounts.find((x) => x.id === mountId);
    if (!m) throw new MountAccessError(`Unknown mount: ${mountId}`, 404);
    return m;
  }

  assertWritable(mountId: string): ScopeMount {
    const m = this.getMount(mountId);
    if (!m.enabled) {
      throw new MountAccessError(`Mount "${m.label}" (${m.id}) is disabled.`, 403);
    }
    if (m.mode !== "RW") {
      throw new MountAccessError(
        `Mount "${m.label}" (${m.scope}) is mounted Read-Only (R). Switch it to RW or target a writable scope.`,
        403
      );
    }
    return m;
  }

  private persist(): void {
    if (this.configPath) {
      saveMountsConfig(this.configPath, this.config);
    }
  }

  async ensureConnection(mount: ScopeMount): Promise<LiveConnection> {
    const normPath = path.resolve(mount.dbPath);
    const existing = this.connections.get(normPath);
    if (existing) return existing;

    fs.mkdirSync(normPath, { recursive: true });
    const ext = this.externalPgByPath.get(normPath);
    let pgHost = "127.0.0.1";
    let pgPort: number;
    let proc: ChildProcess | null = null;

    if (ext) {
      pgHost = ext.host;
      pgPort = ext.port;
    } else {
      pgPort = await pickFreePort();
      proc = spawn(
        this.witnessBin,
        ["--db", normPath, "serve", "--pg", `${pgHost}:${pgPort}`],
        { stdio: ["ignore", "pipe", "pipe"] }
      );
      proc.stderr?.on("data", (d: Buffer) => {
        process.stderr.write(`[witness-pg:${mount.id}] ${d.toString("utf8")}`);
      });
      await waitForPort(pgHost, pgPort, 10000, proc);
    }

    const conn: LiveConnection = {
      dbPath: normPath,
      pgHost,
      pgPort,
      proc,
      bridge: new BridgeClient(pgHost, pgPort),
    };
    this.connections.set(normPath, conn);
    return conn;
  }

  async getBridge(mountId: string): Promise<{ mount: ScopeMount; bridge: BridgeClient; pgPort: number }> {
    const mount = this.getMount(mountId);
    const conn = await this.ensureConnection(mount);
    return { mount, bridge: conn.bridge, pgPort: conn.pgPort };
  }

  async addMount(input: {
    id?: string;
    label: string;
    scope: ScopeKind;
    mode: MountMode;
    dbPath?: string;
    repoPath?: string;
    enabled?: boolean;
    order?: number;
  }): Promise<ScopeMount> {
    if (!SCOPE_ORDER.includes(input.scope)) {
      throw new MountAccessError(`Invalid scope kind: ${input.scope}`, 400);
    }
    const mode: MountMode = input.mode === "R" ? "R" : "RW";
    const id =
      input.id?.trim() ||
      (input.scope === "global"
        ? "global"
        : `${input.scope}:${slugify(input.label)}`);
    if (this.config.mounts.some((m) => m.id === id)) {
      throw new MountAccessError(`Mount with id "${id}" already exists.`, 409);
    }
    const dbPath = path.resolve(
      input.dbPath?.trim() ||
        defaultScopeDbPath(input.scope, input.label, this.config.activeProject)
    );
    const mount: ScopeMount = {
      id,
      label: input.label.trim() || id,
      scope: input.scope,
      mode,
      dbPath,
      repoPath: input.repoPath?.trim() ? path.resolve(input.repoPath.trim()) : undefined,
      enabled: input.enabled !== false,
      order: typeof input.order === "number" ? input.order : defaultScopeOrder(input.scope),
    };
    this.config.mounts.push(mount);
    this.persist();
    if (mount.enabled) {
      await this.ensureConnection(mount);
    }
    return mount;
  }

  async updateMount(
    mountId: string,
    patch: Partial<Pick<ScopeMount, "label" | "scope" | "mode" | "enabled" | "order" | "repoPath">>
  ): Promise<ScopeMount> {
    const m = this.getMount(mountId);
    if (patch.label !== undefined) m.label = patch.label.trim() || m.label;
    if (patch.scope !== undefined && SCOPE_ORDER.includes(patch.scope)) m.scope = patch.scope;
    if (patch.mode !== undefined) m.mode = patch.mode === "R" ? "R" : "RW";
    if (patch.enabled !== undefined) m.enabled = Boolean(patch.enabled);
    if (patch.order !== undefined && Number.isFinite(patch.order)) m.order = Number(patch.order);
    if (patch.repoPath !== undefined) {
      m.repoPath = patch.repoPath ? path.resolve(patch.repoPath) : undefined;
    }
    this.persist();
    if (m.enabled) {
      await this.ensureConnection(m);
    }
    return m;
  }

  async removeMount(mountId: string): Promise<void> {
    const idx = this.config.mounts.findIndex((m) => m.id === mountId);
    if (idx < 0) throw new MountAccessError(`Unknown mount: ${mountId}`, 404);
    const [removed] = this.config.mounts.splice(idx, 1);
    this.persist();
    const stillUsed = this.config.mounts.some(
      (m) => path.resolve(m.dbPath) === path.resolve(removed.dbPath)
    );
    if (!stillUsed) {
      const conn = this.connections.get(path.resolve(removed.dbPath));
      if (conn) {
        conn.bridge.close();
        if (conn.proc) conn.proc.kill("SIGTERM");
        this.connections.delete(path.resolve(removed.dbPath));
      }
    }
  }

  togglePin(mountId: string, assertionId: string): boolean {
    const key = `${mountId}:${assertionId}`;
    const idx = this.config.pins.indexOf(key);
    let pinned: boolean;
    if (idx >= 0) {
      this.config.pins.splice(idx, 1);
      pinned = false;
    } else {
      this.config.pins.push(key);
      pinned = true;
    }
    this.persist();
    return pinned;
  }

  private async fetchSingleMount(mount: ScopeMount): Promise<{
    status: LocalStoreStatus;
    assertions: MountedAssertion[];
    sources: MountedSource[];
    log: MountedLogEntry[];
  }> {
    if (!mount.enabled) {
      const storeId = readLocalStoreId(mount.dbPath);
      return {
        status: {
          mountId: mount.id,
          label: mount.label,
          scope: mount.scope,
          mode: mount.mode,
          order: mount.order,
          enabled: false,
          dbPath: mount.dbPath,
          repoPath: mount.repoPath ?? null,
          storeId,
          pgPort: 0,
          branch: "main",
          headCommit: "",
          branches: [],
          health: {
            active: 0,
            pending_proposals: 0,
            disputed: [],
            needs_recheck: [],
            premise_tainted: [],
            stale_recheck: [],
            open_gaps: 0,
          },
          assertionCount: 0,
          sourceCount: 0,
          commitCount: 0,
          syncStatus: { mode: "local-only", storeId, headCommit: "", deltaReady: true },
        },
        assertions: [],
        sources: [],
        log: [],
      };
    }

    const conn = await this.ensureConnection(mount);
    const pinSet = new Set(this.config.pins);

    return conn.bridge.run(async (c) => {
      // Strictly sequential on a single PgWire socket (zero frame interleaving).
      const branches = await c.showBranches();
      const health = await c.worldHealth();
      const rawAssertions = await c.showAssertions();
      const rawSources = await c.showSources();
      const rawLog = await c.showLog(40);

      const storeId = readLocalStoreId(mount.dbPath);
      const activeBranchRow = branches.find((b) => b.active === "true");
      const activeBranch = activeBranchRow?.branch ?? conn.bridge.getTrackedBranch();
      const headCommit = activeBranchRow?.commit ?? rawLog[0]?.commit_hash ?? "";

      const assertions: MountedAssertion[] = rawAssertions.map((a) => {
        const id = a.id ?? "";
        const entity = a.entity ?? "";
        const attribute = a.attribute ?? "";
        const value = a.value ?? "";
        const claim = a.claim ?? "";
        const needsRecheck = parseJsonSafe<NeedsRecheckInfo>(a.needs_recheck_json);
        const premiseTainted = a.premise_tainted ?? null;
        const status = a.status ?? "";
        return {
          uid: `${mount.id}:${id}`,
          id,
          mountId: mount.id,
          mountLabel: mount.label,
          scope: mount.scope,
          mode: mount.mode,
          dbPath: mount.dbPath,
          storeId,
          branch: activeBranch,
          kind: inferMemoryKind(entity, attribute, claim),
          entity,
          attribute,
          value,
          claim,
          text: formatReadableClaim(entity, attribute, value, claim),
          status,
          uiStatus: deriveUiStatus({
            status,
            needs_recheck: needsRecheck,
            premise_tainted: premiseTainted,
          }),
          lane: a.lane ?? "",
          author: a.author ?? "",
          quote: a.quote ?? null,
          source_ids: parseList(a.source_ids),
          derived_from: parseList(a.derived_from),
          clause_text: a.clause_text ?? null,
          clause_hash: a.clause_hash ?? null,
          needs_recheck: needsRecheck,
          premise_tainted: premiseTainted,
          recheck_resolution: a.recheck_resolution ?? null,
          conflicts_with: parseList(a.conflicts_with),
          hedged: a.hedged ?? "unattested",
          tx_time_ms: Number(a.tx_time_ms ?? 0),
          pinned: pinSet.has(`${mount.id}:${id}`),
          effective: false,
          shadowed: false,
          shadowedBy: null,
        };
      });

      const sources: MountedSource[] = rawSources.map((s) => ({
        uid: `${mount.id}:${s.id ?? ""}`,
        id: s.id ?? "",
        mountId: mount.id,
        mountLabel: mount.label,
        scope: mount.scope,
        mode: mount.mode,
        storeId,
        name: s.name ?? "",
        url: s.url ?? "",
        source_type: s.source_type ?? "",
        content_hash: s.content_hash ?? "",
        body: s.body ?? "",
        superseded_by: parseList(s.superseded_by),
        citing_count: Number(s.citing_count ?? 0),
      }));

      const log: MountedLogEntry[] = rawLog.map((l) => ({
        mountId: mount.id,
        mountLabel: mount.label,
        scope: mount.scope,
        storeId,
        commit_hash: l.commit_hash ?? "",
        short_hash: l.short_hash ?? "",
        tree_root: l.tree_root ?? "",
        parents: parseList(l.parents),
        author: l.author ?? "",
        role: l.role ?? "",
        message: l.message ?? "",
        timestamp_ms: Number(l.timestamp_ms ?? 0),
        branch: l.branch ?? activeBranch,
      }));

      const status: LocalStoreStatus = {
        mountId: mount.id,
        label: mount.label,
        scope: mount.scope,
        mode: mount.mode,
        order: mount.order,
        enabled: true,
        dbPath: mount.dbPath,
        repoPath: mount.repoPath ?? null,
        storeId,
        pgPort: conn.pgPort,
        branch: activeBranch,
        headCommit,
        branches: branches.map((b) => ({
          branch: b.branch ?? "",
          commit: b.commit ?? "",
          active: b.active === "true",
        })),
        health: {
          active: Number(health.active ?? 0),
          pending_proposals: Number(health.pending_proposals ?? 0),
          disputed: parseList(health.disputed),
          needs_recheck: parseList(health.needs_recheck),
          premise_tainted: parseList(health.premise_tainted),
          stale_recheck: parseList(health.stale_recheck),
          open_gaps: Number(health.open_gaps ?? 0),
        },
        assertionCount: assertions.filter(
          (x) => x.status !== "rejected" && x.status !== "superseded" && x.status !== "replaced"
        ).length,
        sourceCount: sources.length,
        commitCount: log.length,
        syncStatus: {
          mode: "local-only",
          storeId,
          headCommit,
          deltaReady: true,
        },
      };

      return { status, assertions, sources, log };
    });
  }

  /**
   * Resolve effective memory across all mounted scopes in stack order.
   * Distinct mounts are fetched concurrently (each has its own dedicated PgWire socket).
   * Narrower scopes (higher `order`) override broader scopes on `(entity, attribute)`.
   */
  async resolveEffectiveState(): Promise<EffectiveMemoryState> {
    const ordered = this.listMounts();
    const fetched = await Promise.all(ordered.map((m) => this.fetchSingleMount(m)));

    const mounts = fetched.map((f) => f.status);
    const allAssertions: MountedAssertion[] = [];
    const allSources: MountedSource[] = [];
    const allLog: MountedLogEntry[] = [];

    for (const f of fetched) {
      allAssertions.push(...f.assertions);
      allSources.push(...f.sources);
      allLog.push(...f.log);
    }

    // Stack precedence resolution: iterate from narrowest (highest order) to broadest (lowest order).
    // Only live (in_effect / disputed) assertions participate in shadowing; proposals & rejected stay visible.
    const orderByMount = new Map(ordered.map((m) => [m.id, m.order]));
    const liveSorted = allAssertions
      .filter((a) => a.status === "in_effect" || a.status === "disputed")
      .sort((a, b) => {
        const ordDiff = (orderByMount.get(b.mountId) ?? 0) - (orderByMount.get(a.mountId) ?? 0);
        if (ordDiff !== 0) return ordDiff;
        return b.tx_time_ms - a.tx_time_ms;
      });

    const winnerByKey = new Map<
      string,
      { mountId: string; mountLabel: string; scope: ScopeKind; assertionId: string }
    >();

    for (const a of liveSorted) {
      const k = `${a.entity.toLowerCase()}::${a.attribute.toLowerCase()}`;
      const existingWinner = winnerByKey.get(k);
      if (!existingWinner) {
        a.effective = true;
        a.shadowed = false;
        a.shadowedBy = null;
        winnerByKey.set(k, {
          mountId: a.mountId,
          mountLabel: a.mountLabel,
          scope: a.scope,
          assertionId: a.id,
        });
      } else if (existingWinner.mountId !== a.mountId || existingWinner.assertionId !== a.id) {
        a.effective = false;
        a.shadowed = true;
        a.shadowedBy = existingWinner;
      }
    }

    // Sort assertions newest-first, log newest-first.
    allAssertions.sort((a, b) => b.tx_time_ms - a.tx_time_ms);
    allLog.sort((a, b) => b.timestamp_ms - a.timestamp_ms);

    const effectiveAssertions = allAssertions.filter((a) => a.effective);
    const shadowedCount = allAssertions.filter((a) => a.shadowed).length;
    const needsRecheckCount = allAssertions.filter((a) => a.uiStatus === "needs_recheck").length;
    const taintedCount = allAssertions.filter((a) => a.uiStatus === "premise_tainted").length;
    const proposalCount = allAssertions.filter((a) => a.uiStatus === "proposal").length;
    const needsReviewCount = allAssertions.filter((a) =>
      ["needs_recheck", "premise_tainted", "disputed", "proposal"].includes(a.uiStatus)
    ).length;

    return {
      activeProject: this.config.activeProject,
      mounts,
      assertions: allAssertions,
      effectiveAssertions,
      sources: allSources,
      log: allLog.slice(0, 120),
      summary: {
        totalMounts: mounts.length,
        enabledMounts: mounts.filter((m) => m.enabled).length,
        writableMounts: mounts.filter((m) => m.enabled && m.mode === "RW").length,
        totalAssertions: allAssertions.filter(
          (a) => a.status !== "rejected" && a.status !== "superseded" && a.status !== "replaced"
        ).length,
        effectiveCount: effectiveAssertions.length,
        shadowedCount,
        needsReviewCount,
        needsRecheckCount,
        taintedCount,
        proposalCount,
        sourceCount: allSources.length,
      },
    };
  }

  /**
   * Promote a fact from a source mount into a writable destination mount,
   * copying all linked SourceArtifacts (if not already present) and preserving
   * verbatim quotes and clause-level anchors!
   */
  async promoteAssertion(opts: {
    fromMountId: string;
    assertionId: string;
    toMountId: string;
    lane?: 0 | 1 | 2;
  }): Promise<{
    promotedId: string;
    copiedSources: string[];
    fromMountId: string;
    toMountId: string;
  }> {
    if (opts.fromMountId === opts.toMountId) {
      throw new MountAccessError("Source and destination mounts must be different.", 400);
    }
    this.assertWritable(opts.toMountId);
    const srcConn = await this.getBridge(opts.fromMountId);
    const dstConn = await this.getBridge(opts.toMountId);

    // 1. Read the assertion + its linked sources from the origin mount
    const originData = await srcConn.bridge.run(async (c) => {
      const assertions = await c.showAssertions();
      const target = assertions.find((a) => a.id === opts.assertionId);
      if (!target) {
        throw new MountAccessError(
          `Assertion ${opts.assertionId} not found in mount ${opts.fromMountId}`,
          404
        );
      }
      const sourceIds = parseList(target.source_ids);
      const allSources = await c.showSources();
      const linkedSources = allSources.filter((s) => sourceIds.includes(s.id ?? ""));
      return { target, linkedSources };
    });

    // 2. Copy missing SourceArtifacts + commit/propose the promoted assertion in destination mount
    const copiedSources: string[] = [];
    const promotedId = await dstConn.bridge.run(async (c) => {
      const existingSources = await c.showSources();
      const existingIds = new Set(existingSources.map((s) => s.id ?? ""));

      for (const s of originData.linkedSources) {
        const sid = s.id ?? "";
        if (!sid || existingIds.has(sid)) continue;
        await c.registerSource(sid, s.body ?? "", s.name || undefined);
        copiedSources.push(sid);
      }

      const t = originData.target;
      const sourceRef = parseList(t.source_ids)[0];
      const quote = t.quote || undefined;
      const claim = t.claim || undefined;
      const lane: 0 | 1 | 2 = opts.lane ?? (sourceRef ? 1 : 0);

      // Parse typed literal if numeric/boolean, otherwise string
      const rawVal = t.value ?? "";
      let parsedVal: string | number | boolean = rawVal;
      if (rawVal === "true") parsedVal = true;
      else if (rawVal === "false") parsedVal = false;
      else if (/^-?\d+(\.\d+)?$/.test(rawVal)) parsedVal = Number(rawVal);

      const res = await c.propose(t.entity ?? "", t.attribute ?? "", parsedVal, {
        claim,
        sourceRef,
        quote,
        lane,
      });
      return res.rows[0]?.[0] ?? "";
    });

    return {
      promotedId,
      copiedSources,
      fromMountId: opts.fromMountId,
      toMountId: opts.toMountId,
    };
  }

  /** Seed a realistic 3-mount local memory stack (global [R], project [RW], agent [RW]) for demo/testing. */
  async seedMultiMountDemo(): Promise<void> {
    const ordered = this.listMounts().filter((m) => m.enabled);
    const globalMount = ordered.find((m) => m.scope === "global");
    const projectMount = ordered.find((m) => m.scope === "project");
    const agentMount = ordered.find((m) => m.scope === "agent" || m.scope === "session");

    if (globalMount) {
      const { bridge } = await this.getBridge(globalMount.id);
      await bridge.run(async (c) => {
        if ((await c.showSources()).length > 0) return;
        const prefRef = SourceRef.adr("personal-preferences");
        await c.registerSource(
          prefRef,
          "Prefer small, focused commits. Default package manager is npm unless overridden by the project. Keep release notes under 200 words.",
          "preferences.md"
        );
        await c.propose("preference:git", "commit_style", "small_focused", {
          claim: "Prefer small, focused commits.",
          sourceRef: prefRef,
          quote: "Prefer small, focused commits.",
          lane: 1,
        });
        // This global fact will be shadowed by `project` mount's `pnpm` preference!
        await c.propose("preference:workspace", "package_manager", "npm", {
          claim: "Default package manager is npm unless overridden by the project.",
          sourceRef: prefRef,
          quote: "Default package manager is npm",
          lane: 1,
        });
        await c.propose("preference:docs", "release_notes_limit", 200, {
          claim: "Keep release notes under 200 words.",
          sourceRef: prefRef,
          quote: "Keep release notes under 200 words.",
          lane: 1,
        });
      });
    }

    if (projectMount) {
      const { bridge } = await this.getBridge(projectMount.id);
      await bridge.run(async (c) => {
        if ((await c.showSources()).length > 0) return;
        const agentsRef = SourceRef.repo("AGENTS.md", "9d4c21a");
        await c.registerSource(
          agentsRef,
          "Use pnpm for all workspace packages. Never commit a second lockfile. Use UTC for all stored timestamps.",
          "AGENTS.md"
        );
        // Shadows `global` mount's `(preference:workspace, package_manager)`!
        await c.propose("preference:workspace", "package_manager", "pnpm", {
          claim: "Use pnpm for all workspace packages.",
          sourceRef: agentsRef,
          quote: "Use pnpm for all workspace packages.",
          lane: 1,
        });
        await c.propose("decision:timestamps", "timezone", "UTC", {
          claim: "Use UTC for all stored timestamps.",
          sourceRef: agentsRef,
          quote: "Use UTC for all stored timestamps.",
          lane: 1,
        });

        // "All -> Enterprise" clause-level ripple + hop 1 cascade!
        const refundV1 = SourceRef.repo("docs/refund-policy.md", "a1b2c3d");
        await c.registerSource(
          refundV1,
          "All customers are eligible for a refund within 30 days. Refunds are processed to the original payment method within 5 business days.",
          "docs/refund-policy.md"
        );
        const p1 = await c.propose("policy:refund", "eligibility", "all_customers", {
          claim: "All customers are eligible for a refund within 30 days.",
          sourceRef: refundV1,
          quote: "eligible for a refund within 30 days",
          lane: 1,
        });
        const a1 = p1.rows[0][0]!;
        await c.propose("customer_x", "qualifies_30d_refund", true, {
          claim: "Customer X qualifies for a 30-day refund.",
          derivedFrom: [a1],
          lane: 0,
        });

        const refundV2 = SourceRef.repo("docs/refund-policy.md", "e4f5a6b");
        await c.supersedeSource(
          refundV1,
          refundV2,
          "Enterprise customers are eligible for a refund within 30 days. Refunds are processed to the original payment method within 5 business days."
        );
      });
    }

    if (agentMount) {
      const { bridge } = await this.getBridge(agentMount.id);
      await bridge.run(async (c) => {
        if ((await c.showSources()).length > 0) return;
        const cfgRef = SourceRef.repo("vitest.config.ts", "7c88ef1");
        await c.registerSource(
          cfgRef,
          "export default { test: { maxWorkers: 4, retry: 1 } };\n",
          "vitest.config.ts"
        );
        await c.propose("fact:ci", "test_workers", 4, {
          claim: "The test runner uses four parallel workers.",
          sourceRef: cfgRef,
          quote: "maxWorkers: 4",
          lane: 1,
        });
        // Lane 2 pending proposal ready to accept & promote up to project scope
        await c.propose("decision:ci", "retry_count", 1, {
          claim: "Retry flaky integration tests once before failing CI.",
          sourceRef: cfgRef,
          quote: "retry: 1",
          lane: 2,
        });
      });
    }
  }

  async closeAll(): Promise<void> {
    for (const conn of this.connections.values()) {
      conn.bridge.close();
      if (conn.proc) {
        conn.proc.kill("SIGTERM");
      }
    }
    this.connections.clear();
  }
}
