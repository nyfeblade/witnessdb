/**
 * Composable Scope Mounts & Local-First Multi-DB Pool for WitnessDB Memory App.
 *
 * Mounts layered local WitnessDB instances across five scope tiers:
 *   global < project < subproject < agent < session
 *
 * Features:
 *   - Explicit per-mount R / RW access enforcement AND server-side agent perspective
 *     narrowing (a perspective or URL parameter can ONLY narrow access, never widen it).
 *   - One live `witness serve --pg` + serialized `WitnessClient` per distinct DB directory.
 *   - Stack-order effective memory resolution: narrower (higher-order) scopes shadow
 *     broader scopes on `(entity, attribute)` while keeping shadowed facts inspectable.
 *   - Independent 4-axis epistemic signals (`evidence`, `freshness`, `agreement`, `lifecycle`),
 *     `proofType`, `difference` classification, source revision chains (`superseded_by`),
 *     and durable Prolly-stored human-correction provenance & topics (zero Rust edits).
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
  resultDicts,
  SourceRef,
  WitnessClient,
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

export type ProofType = "direct" | "derived" | "structural" | "empirical" | "declared";
export type EvidenceAxis = "Verified" | "Inferred" | "Declared";
export type FreshnessAxis = "Current" | "Stale" | "Expired";
export type AgreementAxis = "Resolved" | "Disputed";
export type LifecycleAxis = "Active" | "Edited" | "Proposal" | "Refuted" | "Archived";
export type DifferenceType = "contradiction" | "branch_diff" | "historical_diff" | "env_diff";

export interface DifferenceInfo {
  type: DifferenceType;
  left: string;
  right: string;
}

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
  /** Optional owner agent name for private `agent` / `session` mounts. */
  ownerAgent?: string;
}

export type AgentMountPermission = "R" | "RW" | "NONE";

export interface MountsConfigFile {
  version: 1;
  activeProject: string;
  mounts: ScopeMount[];
  /** Local UI pins keyed by `<mountId>:<assertionId>`. */
  pins: string[];
  /** Optional server-enforced per-agent access policies (`agentName -> mountId|scope -> R|RW|NONE`). */
  agentPolicies?: Record<string, Record<string, AgentMountPermission>>;
  /** Optional hard-locked agent perspective (URL `?as=` cannot escape or elevate past this). */
  lockedAgent?: string;
}

export interface NeedsRecheckInfo {
  old_source_id: string;
  new_source_id: string;
  old_clause: string;
  new_clause: string;
  minimal_diff: string;
  reason: string;
}

export interface ClaimProvenance {
  sourceId: string | null;
  quote: string | null;
  agent: string | null;
  claim: string | null;
  derivedFrom: string[];
  revIndex?: number;
}

/** Durable Prolly-stored metadata attached to an assertion ID inside its owning WitnessDB store. */
export interface StoredClaimMeta {
  evidence?: EvidenceAxis;
  proofType?: ProofType;
  freshness?: FreshnessAxis;
  agreement?: AgreementAxis;
  lifecycle?: LifecycleAxis;
  declaredAt?: number;
  authorLabel?: string;
  kind?: MemoryKind;
  topic?: string;
  section?: string;
  watch?: string;
  branch?: string;
  difference?: DifferenceInfo;
  predecessorId?: string;
  rootClaimId?: string;
  provenance?: ClaimProvenance;
  promotion?: string | null;
  pin?: boolean;
  summary?: string;
  trashed?: boolean;
  disputeNote?: string;
}

export interface StoredClaimEvent {
  id: string;
  assertionId: string;
  rootClaimId: string;
  at: number;
  action: string;
  note: string;
  who: string;
  text: string;
  evidence: EvidenceAxis;
  proofType: ProofType;
  sourceId: string | null;
  quote: string | null;
  branch: string;
  commitHash?: string;
}

export interface StoredTopicSection {
  id: string;
  title: string;
}

export interface StoredTopic {
  id: string;
  title: string;
  mountId: string;
  scope: ScopeKind;
  sections: StoredTopicSection[];
}

export interface EngineCapabilities {
  binaryPath: string;
  showAssertions: boolean;
  showSources: boolean;
  showLog: boolean;
  auditCertificateJson: boolean;
  replaceAssertion: boolean;
  declaredRuleImmunity: boolean;
  nativeRecallReceipt: boolean;
  nativeTopics: boolean;
  native4AxisEngineColumns: boolean;
  swarmRunsRecorded: boolean;
}

export interface PerspectiveLayerStatus {
  mountId: string;
  label: string;
  scope: ScopeKind;
  baseMode: MountMode;
  effectiveMode: MountMode | null;
  excluded: boolean;
  assertionCount: number;
}

export interface LocalStoreStatus {
  mountId: string;
  label: string;
  scope: ScopeKind;
  mode: MountMode;
  baseMode: MountMode;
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
  /** Independent 4-axis epistemic state + proofType + difference class */
  evidence: EvidenceAxis;
  freshness: FreshnessAxis;
  agreement: AgreementAxis;
  lifecycle: LifecycleAxis;
  proofType: ProofType;
  difference: DifferenceInfo | null;
  topic: string | null;
  section: string | null;
  watch: string | null;
  summary: string | null;
  declaredAt: number | null;
  predecessorId: string | null;
  rootClaimId: string;
  provenance: ClaimProvenance | null;
  promotion: string | null;
  trashed: boolean;
  lane: string;
  author: string;
  quote: string | null;
  source_ids: string[];
  derived_from: string[];
  sourceGroupUid: string | null;
  sourceRevIndex: number;
  latestSourceId: string | null;
  latestSourceRevIndex: number;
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
    uid: string;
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

export interface SourceRevisionEntry {
  id: string;
  content_hash: string;
  body: string;
  at: number;
  citing_count: number;
}

export interface MountedSourceGroup {
  uid: string;
  rootId: string;
  latestId: string;
  mountId: string;
  mountLabel: string;
  scope: ScopeKind;
  mode: MountMode;
  storeId: string;
  path: string;
  revisions: SourceRevisionEntry[];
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

export interface MountedClaimEvent extends StoredClaimEvent {
  uid: string;
  mountId: string;
  mountLabel: string;
  scope: ScopeKind;
}

export interface EffectiveMemoryState {
  activeProject: string;
  perspective: {
    activeAgent: string;
    lockedAgent: string | null;
    availableAgents: string[];
    layers: PerspectiveLayerStatus[];
  };
  capabilities: EngineCapabilities;
  mounts: LocalStoreStatus[];
  assertions: MountedAssertion[];
  effectiveAssertions: MountedAssertion[];
  sources: MountedSource[];
  sourceGroups: MountedSourceGroup[];
  log: MountedLogEntry[];
  claimEvents: MountedClaimEvent[];
  topics: StoredTopic[];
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

export function canonicalAgentName(raw: string | null | undefined): string {
  const s = (raw ?? "").trim();
  if (!s) return "";
  const id = s.toLowerCase().replace(/[^a-z0-9]/g, "");
  if (id === "all" || id === "allagents") return "";
  if (id === "codex") return "Codex";
  if (id === "claude" || id === "claudecode") return "Claude Code";
  if (id === "cursor") return "Cursor";
  return s;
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
        order:
          typeof m.order === "number"
            ? m.order
            : defaultScopeOrder((m.scope as ScopeKind) ?? "project"),
        ownerAgent: m.ownerAgent ? canonicalAgentName(String(m.ownerAgent)) : undefined,
      })),
      pins: Array.isArray(raw.pins) ? raw.pins.map(String) : [],
      agentPolicies: raw.agentPolicies,
      lockedAgent: raw.lockedAgent ? canonicalAgentName(String(raw.lockedAgent)) : undefined,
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

function sqlQuote(s: string): string {
  return "'" + s.replace(/'/g, "''") + "'";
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
  tablesInitialized: boolean;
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

function extractSourcePath(src: MountedSource): string {
  if (src.id.startsWith("repo:")) {
    const rest = src.id.slice("repo:".length);
    const at = rest.lastIndexOf("@");
    if (at > 0) return rest.slice(0, at);
    return rest;
  }
  if (src.name && src.name !== src.id) return src.name;
  if (src.url && /^https?:\/\//i.test(src.url)) return src.url;
  return src.id;
}

function deriveAxesAndStatus(opts: {
  rawStatus: string;
  lane: string;
  author: string;
  quote: string | null;
  source_ids: string[];
  derived_from: string[];
  needs_recheck: NeedsRecheckInfo | null;
  premise_tainted: string | null;
  recheck_resolution: string | null;
  conflicts_with: string[];
  meta: StoredClaimMeta | null;
}): {
  evidence: EvidenceAxis;
  freshness: FreshnessAxis;
  agreement: AgreementAxis;
  lifecycle: LifecycleAxis;
  proofType: ProofType;
  uiStatus: MountedAssertion["uiStatus"];
  trashed: boolean;
  difference: DifferenceInfo | null;
} {
  const st = opts.rawStatus.toLowerCase();
  const m = opts.meta;
  const isLane0 = opts.lane.toLowerCase().includes("lane0") || opts.lane.toLowerCase().includes("axiomatic");
  const isRefutedRes = Boolean(opts.recheck_resolution?.toLowerCase().startsWith("refuted"));
  const isDisputedRes = Boolean(opts.recheck_resolution?.toLowerCase().startsWith("disputed"));

  const proofType: ProofType =
    m?.proofType ??
    (opts.derived_from.length > 0
      ? "derived"
      : isLane0 && opts.source_ids.length === 0
        ? "declared"
        : "direct");

  const evidence: EvidenceAxis =
    m?.evidence ??
    (proofType === "declared"
      ? "Declared"
      : proofType === "derived" || st === "proposed"
        ? "Inferred"
        : "Verified");

  // Declared rules follow the engine's immunity to automatic source drift unless explicitly overridden.
  const isDeclaredImmune = proofType === "declared" && opts.source_ids.length === 0;
  const freshness: FreshnessAxis =
    m?.freshness ??
    (!isDeclaredImmune && (opts.needs_recheck || opts.premise_tainted)
      ? "Stale"
      : "Current");

  const agreement: AgreementAxis =
    m?.agreement ??
    (st === "disputed" || opts.conflicts_with.length > 0 || isDisputedRes
      ? "Disputed"
      : "Resolved");

  let lifecycle: LifecycleAxis;
  let trashed = false;
  if (m?.trashed === true) {
    lifecycle = "Archived";
    trashed = true;
  } else if (m?.lifecycle === "Refuted" || isRefutedRes) {
    lifecycle = "Refuted";
    trashed = false;
  } else if (st === "proposed") {
    lifecycle = "Proposal";
  } else if (st === "rejected") {
    lifecycle = "Archived";
    trashed = true;
  } else if (st === "refuted") {
    lifecycle = "Refuted";
  } else if (m?.lifecycle === "Edited" || Boolean(m?.declaredAt)) {
    lifecycle = "Edited";
  } else {
    lifecycle = "Active";
  }

  let difference: DifferenceInfo | null = m?.difference ?? null;
  if (!difference) {
    if (opts.needs_recheck) {
      difference = {
        type: "historical_diff",
        left: opts.needs_recheck.old_clause || opts.needs_recheck.old_source_id,
        right: opts.needs_recheck.new_clause || opts.needs_recheck.new_source_id,
      };
    } else if (agreement === "Disputed") {
      difference = {
        type: "contradiction",
        left: opts.meta?.disputeNote ? "Recorded claim" : opts.conflicts_with[0] || "Current claim",
        right: opts.meta?.disputeNote || opts.recheck_resolution || "Conflicting claim",
      };
    }
  }

  let uiStatus: MountedAssertion["uiStatus"];
  if (lifecycle === "Proposal") uiStatus = "proposal";
  else if (trashed) uiStatus = "rejected";
  else if (lifecycle === "Refuted" || st === "superseded" || st === "replaced") uiStatus = "refuted";
  else if (agreement === "Disputed") uiStatus = "disputed";
  else if (opts.needs_recheck && !isDeclaredImmune) uiStatus = "needs_recheck";
  else if (opts.premise_tainted && !isDeclaredImmune) uiStatus = "premise_tainted";
  else if (lifecycle === "Edited") uiStatus = "edited";
  else uiStatus = "verified";

  return { evidence, freshness, agreement, lifecycle, proofType, uiStatus, trashed, difference };
}

function formatReadableClaim(entity: string, attribute: string, value: string, claim: string): string {
  const trimmed = claim.trim();
  if (trimmed) return trimmed;
  return `${entity}.${attribute} = ${value}`;
}

/** Intersect base mount mode with an agent policy mode (can ONLY narrow, NEVER widen!). */
function intersectAccess(base: MountMode, policy: AgentMountPermission): MountMode | null {
  if (policy === "NONE") return null;
  if (base === "R" || policy === "R") return "R";
  return "RW";
}

/** Manages live local WitnessDB processes, R/RW guards, agent isolation, and stack-order effective resolution. */
export class MountPool {
  private witnessBin: string;
  private configPath: string;
  private config: MountsConfigFile;
  private connections = new Map<string, LiveConnection>();
  private externalPgByPath = new Map<string, { host: string; port: number }>();
  private capabilities: EngineCapabilities | null = null;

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

  getLockedAgent(): string | null {
    return this.config.lockedAgent ? canonicalAgentName(this.config.lockedAgent) : null;
  }

  /**
   * Resolve the effective agent perspective.
   * Hard security invariant: if `lockedAgent` is configured on the bridge, a URL `?as=`
   * parameter can NEVER unlock "All agents" or switch to another agent!
   */
  resolveAgentPerspective(requestedAgent?: string | null): string {
    const locked = this.getLockedAgent();
    if (locked) return locked;
    return canonicalAgentName(requestedAgent);
  }

  /** Determine which agent owns private `agent` / `session` mounts in this stack. */
  private stackPrivateOwner(): string {
    const agentMount = this.config.mounts.find((m) => m.enabled && m.scope === "agent");
    if (agentMount) {
      return canonicalAgentName(agentMount.ownerAgent || agentMount.label);
    }
    const sessionMount = this.config.mounts.find((m) => m.enabled && m.scope === "session");
    if (sessionMount?.ownerAgent) {
      return canonicalAgentName(sessionMount.ownerAgent);
    }
    return "Codex";
  }

  /**
   * Resolve an agent's permitted access on a single mount.
   * Can ONLY narrow access (`RW -> R -> null`), NEVER enable disabled mounts or widen `R -> RW`!
   */
  resolveMountAccessForAgent(mount: ScopeMount, requestedAgent?: string | null): MountMode | null {
    if (!mount.enabled) return null;
    const agent = this.resolveAgentPerspective(requestedAgent);
    if (!agent) return mount.mode;

    // 1. Check explicit server policy in mounts.json (`agentPolicies`)
    const policies = this.config.agentPolicies;
    if (policies) {
      const policyMap =
        policies[agent] ??
        policies[agent.toLowerCase()] ??
        Object.entries(policies).find(
          ([k]) => canonicalAgentName(k).toLowerCase() === agent.toLowerCase()
        )?.[1];
      if (policyMap) {
        const explicit = policyMap[mount.id] ?? policyMap[mount.scope];
        if (explicit) {
          return intersectAccess(mount.mode, explicit);
        }
      }
    }

    // 2. Default least-privilege perspective rules:
    //    - Private `agent` / `session` mounts are strictly isolated to their owning agent.
    if (mount.scope === "agent" || mount.scope === "session") {
      const owner = canonicalAgentName(
        mount.ownerAgent || (mount.scope === "agent" ? mount.label : this.stackPrivateOwner())
      );
      if (owner.toLowerCase() !== agent.toLowerCase()) {
        return null;
      }
      return mount.mode;
    }

    //    - Shared layers (`global`, `project`, `subproject`): apply standard perspective narrowing
    //      while never widening `mount.mode`.
    if (agent === "Claude Code" && mount.scope === "subproject") {
      return intersectAccess(mount.mode, "R");
    }
    if (agent === "Cursor" && mount.scope === "project") {
      return intersectAccess(mount.mode, "R");
    }
    if (agent !== "Codex" && agent !== "Claude Code" && agent !== "Cursor") {
      // Unknown / untrusted agent defaults to Read-Only on shared layers!
      return intersectAccess(mount.mode, "R");
    }
    return mount.mode;
  }

  listAvailableAgents(): string[] {
    const locked = this.getLockedAgent();
    if (locked) return [locked];
    const candidates = new Set<string>([this.stackPrivateOwner(), "Codex", "Claude Code", "Cursor"]);
    if (this.config.agentPolicies) {
      for (const k of Object.keys(this.config.agentPolicies)) {
        const norm = canonicalAgentName(k);
        if (norm) candidates.add(norm);
      }
    }
    return [...candidates].filter((agent) =>
      this.listMounts().some((m) => this.resolveMountAccessForAgent(m, agent) !== null)
    );
  }

  listMounts(): ScopeMount[] {
    return [...this.config.mounts].sort((a, b) => a.order - b.order);
  }

  listMountsForAgent(requestedAgent?: string | null): Array<ScopeMount & { effectiveMode: MountMode }> {
    const out: Array<ScopeMount & { effectiveMode: MountMode }> = [];
    for (const m of this.listMounts()) {
      const eff = this.resolveMountAccessForAgent(m, requestedAgent);
      if (eff) out.push({ ...m, effectiveMode: eff });
    }
    return out;
  }

  getMount(mountId: string): ScopeMount {
    const m = this.config.mounts.find((x) => x.id === mountId);
    if (!m) throw new MountAccessError(`Unknown mount: ${mountId}`, 404);
    return m;
  }

  assertReadable(mountId: string, requestedAgent?: string | null): { mount: ScopeMount; effectiveMode: MountMode } {
    const m = this.getMount(mountId);
    if (!m.enabled) {
      throw new MountAccessError(`Mount "${m.label}" (${m.id}) is disabled.`, 403);
    }
    const eff = this.resolveMountAccessForAgent(m, requestedAgent);
    if (!eff) {
      const agent = this.resolveAgentPerspective(requestedAgent) || "caller";
      throw new MountAccessError(
        `Mount "${m.label}" (${m.id}) is outside ${agent}'s authorized scope.`,
        403
      );
    }
    return { mount: m, effectiveMode: eff };
  }

  assertWritable(mountId: string, requestedAgent?: string | null): ScopeMount {
    const { mount, effectiveMode } = this.assertReadable(mountId, requestedAgent);
    if (effectiveMode !== "RW") {
      const agent = this.resolveAgentPerspective(requestedAgent);
      throw new MountAccessError(
        agent
          ? `Mount "${mount.label}" (${mount.scope}) is Read-Only (R) for ${agent}.`
          : `Mount "${mount.label}" (${mount.scope}) is mounted Read-Only (R). Switch it to RW or target a writable scope.`,
        403
      );
    }
    return mount;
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
      tablesInitialized: false,
    };
    this.connections.set(normPath, conn);
    if (!this.capabilities) {
      await this.probeCapabilities(conn);
    }
    return conn;
  }

  private async probeCapabilities(conn: LiveConnection): Promise<EngineCapabilities> {
    if (this.capabilities) return this.capabilities;
    const caps: EngineCapabilities = {
      binaryPath: this.witnessBin,
      showAssertions: true,
      showSources: true,
      showLog: true,
      auditCertificateJson: true,
      replaceAssertion: true,
      declaredRuleImmunity: true,
      nativeRecallReceipt: false,
      nativeTopics: false,
      native4AxisEngineColumns: false,
      swarmRunsRecorded: false,
    };
    try {
      await conn.bridge.run(async (c) => {
        try {
          const r = await c.query("SHOW TOPICS");
          caps.nativeTopics = Boolean(r[0]?.columns?.includes("active_count"));
        } catch {
          caps.nativeTopics = false;
        }
        try {
          const r = await c.query("RECALL '' FIT 100 TOKENS");
          caps.nativeRecallReceipt = Boolean(r[0]?.columns?.includes("receipt_json"));
        } catch {
          caps.nativeRecallReceipt = false;
        }
        try {
          const r = await c.query("SHOW ASSERTIONS");
          const cols = r[0]?.columns ?? [];
          caps.native4AxisEngineColumns =
            cols.includes("evidence") && cols.includes("freshness") && cols.includes("evidence_type");
        } catch {
          caps.showAssertions = false;
        }
      });
    } catch {
      // keep safe conservative defaults
    }
    this.capabilities = caps;
    return caps;
  }

  getCapabilities(): EngineCapabilities {
    return (
      this.capabilities ?? {
        binaryPath: this.witnessBin,
        showAssertions: true,
        showSources: true,
        showLog: true,
        auditCertificateJson: true,
        replaceAssertion: true,
        declaredRuleImmunity: true,
        nativeRecallReceipt: false,
        nativeTopics: false,
        native4AxisEngineColumns: false,
        swarmRunsRecorded: false,
      }
    );
  }

  /** Lazily ensure WitnessDB Prolly relational metadata tables exist on a writable mount. */
  async ensureAppTables(mountId: string, c: WitnessClient): Promise<void> {
    const m = this.getMount(mountId);
    const conn = this.connections.get(path.resolve(m.dbPath));
    if (conn?.tablesInitialized) return;
    const existing = new Set(
      (await c.showTables()).map((t) => String(t.table ?? t.table_name ?? t.name ?? ""))
    );
    let created = false;
    if (!existing.has("wdb_claim_meta")) {
      await c.query("CREATE TABLE wdb_claim_meta (id TEXT PRIMARY KEY, payload TEXT)");
      created = true;
    }
    if (!existing.has("wdb_claim_events")) {
      await c.query("CREATE TABLE wdb_claim_events (id TEXT PRIMARY KEY, payload TEXT)");
      created = true;
    }
    if (!existing.has("wdb_topics")) {
      await c.query("CREATE TABLE wdb_topics (id TEXT PRIMARY KEY, payload TEXT)");
      created = true;
    }
    if (created) {
      await c.query("CHECKPOINT");
    }
    if (conn) conn.tablesInitialized = true;
  }

  async saveClaimMeta(mountId: string, c: WitnessClient, id: string, meta: StoredClaimMeta): Promise<void> {
    await this.ensureAppTables(mountId, c);
    await c.query(
      `INSERT INTO wdb_claim_meta VALUES (${sqlQuote(id)}, ${sqlQuote(JSON.stringify(meta))})`
    );
    await c.query("CHECKPOINT");
  }

  async readClaimMetaMap(c: WitnessClient): Promise<Map<string, StoredClaimMeta>> {
    const map = new Map<string, StoredClaimMeta>();
    const tables = new Set(
      (await c.showTables()).map((t) => String(t.table ?? t.table_name ?? t.name ?? ""))
    );
    if (!tables.has("wdb_claim_meta")) return map;
    const res = await c.query("SELECT id, payload FROM wdb_claim_meta");
    for (const row of resultDicts(res[0])) {
      const id = row.id ?? "";
      const parsed = parseJsonSafe<StoredClaimMeta>(row.payload);
      if (id && parsed) map.set(id, parsed);
    }
    return map;
  }

  async appendClaimEvent(mountId: string, c: WitnessClient, evt: StoredClaimEvent): Promise<void> {
    await this.ensureAppTables(mountId, c);
    await c.query(
      `INSERT INTO wdb_claim_events VALUES (${sqlQuote(evt.id)}, ${sqlQuote(JSON.stringify(evt))})`
    );
    await c.query("CHECKPOINT");
  }

  async readClaimEvents(c: WitnessClient): Promise<StoredClaimEvent[]> {
    const tables = new Set(
      (await c.showTables()).map((t) => String(t.table ?? t.table_name ?? t.name ?? ""))
    );
    if (!tables.has("wdb_claim_events")) return [];
    const res = await c.query("SELECT id, payload FROM wdb_claim_events");
    const out: StoredClaimEvent[] = [];
    for (const row of resultDicts(res[0])) {
      const parsed = parseJsonSafe<StoredClaimEvent>(row.payload);
      if (parsed) out.push(parsed);
    }
    return out;
  }

  async saveTopic(mountId: string, c: WitnessClient, topic: StoredTopic): Promise<void> {
    await this.ensureAppTables(mountId, c);
    await c.query(
      `INSERT INTO wdb_topics VALUES (${sqlQuote(topic.id)}, ${sqlQuote(JSON.stringify(topic))})`
    );
    await c.query("CHECKPOINT");
  }

  async deleteTopic(mountId: string, c: WitnessClient, topicId: string): Promise<void> {
    await this.ensureAppTables(mountId, c);
    await c.query(`DELETE FROM wdb_topics WHERE id = ${sqlQuote(topicId)}`);
    await c.query("CHECKPOINT");
  }

  async readTopics(c: WitnessClient): Promise<StoredTopic[]> {
    const tables = new Set(
      (await c.showTables()).map((t) => String(t.table ?? t.table_name ?? t.name ?? ""))
    );
    if (!tables.has("wdb_topics")) return [];
    const res = await c.query("SELECT id, payload FROM wdb_topics");
    const out: StoredTopic[] = [];
    for (const row of resultDicts(res[0])) {
      const parsed = parseJsonSafe<StoredTopic>(row.payload);
      if (parsed) out.push(parsed);
    }
    return out;
  }

  async getBridge(
    mountId: string,
    requestedAgent?: string | null
  ): Promise<{ mount: ScopeMount; effectiveMode: MountMode; bridge: BridgeClient; pgPort: number }> {
    const { mount, effectiveMode } = this.assertReadable(mountId, requestedAgent);
    const conn = await this.ensureConnection(mount);
    return { mount, effectiveMode, bridge: conn.bridge, pgPort: conn.pgPort };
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
    ownerAgent?: string;
  }): Promise<ScopeMount> {
    if (this.getLockedAgent()) {
      throw new MountAccessError("Cannot modify mounts while bridge is locked to an agent.", 403);
    }
    if (!SCOPE_ORDER.includes(input.scope)) {
      throw new MountAccessError(`Invalid scope kind: ${input.scope}`, 400);
    }
    const mode: MountMode = input.mode === "R" ? "R" : "RW";
    const id =
      input.id?.trim() ||
      (input.scope === "global" ? "global" : `${input.scope}:${slugify(input.label)}`);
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
      ownerAgent: input.ownerAgent ? canonicalAgentName(input.ownerAgent) : undefined,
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
    patch: Partial<Pick<ScopeMount, "label" | "scope" | "mode" | "enabled" | "order" | "repoPath" | "ownerAgent">>
  ): Promise<ScopeMount> {
    if (this.getLockedAgent()) {
      throw new MountAccessError("Cannot modify mounts while bridge is locked to an agent.", 403);
    }
    const m = this.getMount(mountId);
    if (patch.label !== undefined) m.label = patch.label.trim() || m.label;
    if (patch.scope !== undefined && SCOPE_ORDER.includes(patch.scope)) m.scope = patch.scope;
    if (patch.mode !== undefined) m.mode = patch.mode === "R" ? "R" : "RW";
    if (patch.enabled !== undefined) m.enabled = Boolean(patch.enabled);
    if (patch.order !== undefined && Number.isFinite(patch.order)) m.order = Number(patch.order);
    if (patch.repoPath !== undefined) {
      m.repoPath = patch.repoPath ? path.resolve(patch.repoPath) : undefined;
    }
    if (patch.ownerAgent !== undefined) {
      m.ownerAgent = patch.ownerAgent ? canonicalAgentName(patch.ownerAgent) : undefined;
    }
    this.persist();
    if (m.enabled) {
      await this.ensureConnection(m);
    }
    return m;
  }

  async removeMount(mountId: string): Promise<void> {
    if (this.getLockedAgent()) {
      throw new MountAccessError("Cannot remove mounts while bridge is locked to an agent.", 403);
    }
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

  togglePin(mountId: string, assertionId: string, requestedAgent?: string | null): boolean {
    this.assertWritable(mountId, requestedAgent);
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

  private buildSourceGroups(
    mount: ScopeMount,
    effectiveMode: MountMode,
    storeId: string,
    sources: MountedSource[],
    log: MountedLogEntry[]
  ): {
    groups: MountedSourceGroup[];
    sourceIdToGroup: Map<string, { groupUid: string; revIndex: number; latestId: string; latestRevIndex: number }>;
  } {
    const byId = new Map(sources.map((s) => [s.id, s]));
    const hasPredecessor = new Set<string>();
    for (const s of sources) {
      for (const nextId of s.superseded_by) {
        if (byId.has(nextId)) hasPredecessor.add(nextId);
      }
    }

    // Approximate revision timestamp from commit log message mentioning the source ID (newest-first log)
    const timestampForSource = (sid: string, fallbackIndex: number): number => {
      for (const l of log) {
        if (l.message.includes(sid)) return l.timestamp_ms;
      }
      const oldest = log[log.length - 1]?.timestamp_ms ?? Date.now();
      return oldest + fallbackIndex * 1000;
    };

    const groups: MountedSourceGroup[] = [];
    const sourceIdToGroup = new Map<
      string,
      { groupUid: string; revIndex: number; latestId: string; latestRevIndex: number }
    >();
    const visited = new Set<string>();

    const buildChain = (root: MountedSource) => {
      if (visited.has(root.id)) return;
      const chain: MountedSource[] = [];
      let cur: MountedSource | undefined = root;
      while (cur && !visited.has(cur.id)) {
        visited.add(cur.id);
        chain.push(cur);
        const nextId = cur.superseded_by.find((nid) => byId.has(nid) && !visited.has(nid));
        cur = nextId ? byId.get(nextId) : undefined;
      }
      const groupUid = `${mount.id}:${root.id}`;
      const latest = chain[chain.length - 1];
      const revisions: SourceRevisionEntry[] = chain.map((s, idx) => ({
        id: s.id,
        content_hash: s.content_hash,
        body: s.body,
        at: timestampForSource(s.id, idx),
        citing_count: s.citing_count,
      }));
      groups.push({
        uid: groupUid,
        rootId: root.id,
        latestId: latest.id,
        mountId: mount.id,
        mountLabel: mount.label,
        scope: mount.scope,
        mode: effectiveMode,
        storeId,
        path: extractSourcePath(latest),
        revisions,
      });
      chain.forEach((s, idx) => {
        sourceIdToGroup.set(s.id, {
          groupUid,
          revIndex: idx,
          latestId: latest.id,
          latestRevIndex: chain.length - 1,
        });
      });
    };

    // Start from roots first, then any cycle/orphan leftovers
    for (const s of sources) {
      if (!hasPredecessor.has(s.id)) buildChain(s);
    }
    for (const s of sources) {
      if (!visited.has(s.id)) buildChain(s);
    }

    return { groups, sourceIdToGroup };
  }

  private async fetchSingleMount(
    mount: ScopeMount,
    effectiveMode: MountMode
  ): Promise<{
    status: LocalStoreStatus;
    assertions: MountedAssertion[];
    sources: MountedSource[];
    sourceGroups: MountedSourceGroup[];
    log: MountedLogEntry[];
    claimEvents: MountedClaimEvent[];
    topics: StoredTopic[];
  }> {
    const conn = await this.ensureConnection(mount);
    const pinSet = new Set(this.config.pins);

    return conn.bridge.run(async (c) => {
      // Strictly sequential on a single PgWire socket (zero frame interleaving).
      const branches = await c.showBranches();
      const health = await c.worldHealth();
      const rawAssertions = await c.showAssertions();
      const rawSources = await c.showSources();
      const rawLog = await c.showLog(80);
      const metaMap = await this.readClaimMetaMap(c);
      const rawClaimEvents = await this.readClaimEvents(c);
      const topics = await this.readTopics(c);

      const storeId = readLocalStoreId(mount.dbPath);
      const activeBranchRow = branches.find((b) => b.active === "true");
      const activeBranch = activeBranchRow?.branch ?? conn.bridge.getTrackedBranch();
      const headCommit = activeBranchRow?.commit ?? rawLog[0]?.commit_hash ?? "";

      const sources: MountedSource[] = rawSources.map((s) => ({
        uid: `${mount.id}:${s.id ?? ""}`,
        id: s.id ?? "",
        mountId: mount.id,
        mountLabel: mount.label,
        scope: mount.scope,
        mode: effectiveMode,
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

      const { groups: sourceGroups, sourceIdToGroup } = this.buildSourceGroups(
        mount,
        effectiveMode,
        storeId,
        sources,
        log
      );

      // Build predecessor lookup from metadata so replaced revisions stay traceable
      const rawById = new Map(rawAssertions.map((r) => [r.id ?? "", r]));

      const assertions: MountedAssertion[] = rawAssertions.map((a) => {
        const id = a.id ?? "";
        const entity = a.entity ?? "";
        const attribute = a.attribute ?? "";
        const value = a.value ?? "";
        const claim = a.claim ?? "";
        const needsRecheck = parseJsonSafe<NeedsRecheckInfo>(a.needs_recheck_json);
        const premiseTainted = a.premise_tainted ?? null;
        const status = a.status ?? "";
        const sourceIds = parseList(a.source_ids);
        const derivedFrom = parseList(a.derived_from);
        const conflictsWith = parseList(a.conflicts_with);
        const meta = metaMap.get(id) ?? null;

        const derived = deriveAxesAndStatus({
          rawStatus: status,
          lane: a.lane ?? "",
          author: a.author ?? "",
          quote: a.quote ?? null,
          source_ids: sourceIds,
          derived_from: derivedFrom,
          needs_recheck: needsRecheck,
          premise_tainted: premiseTainted,
          recheck_resolution: a.recheck_resolution ?? null,
          conflicts_with: conflictsWith,
          meta,
        });

        // Resolve source group (prefer direct source_id; for declared human edits keep provenance source inspectable!)
        const primarySourceId = sourceIds[0] ?? meta?.provenance?.sourceId ?? null;
        const srcLookup = primarySourceId ? sourceIdToGroup.get(primarySourceId) : undefined;

        const displayAuthor =
          meta?.authorLabel ||
          (derived.proofType === "declared" && meta?.declaredAt ? "You" : null) ||
          (a.author && a.author !== "witness" && a.author !== "sql_user" ? a.author : null) ||
          (mount.scope === "agent" ? canonicalAgentName(mount.label) : "Claude Code");

        // Resolve predecessor chain
        let predecessorId = meta?.predecessorId ?? null;
        if (!predecessorId) {
          for (const other of rawAssertions) {
            // If another assertion has same entity+attr and status=replaced immediately before
            if (other.id !== id && other.status === "replaced" && metaMap.get(id)?.predecessorId === other.id) {
              predecessorId = other.id ?? null;
              break;
            }
          }
        }
        const rootClaimId = meta?.rootClaimId ?? predecessorId ?? id;

        // If provenance wasn't explicitly stored yet but predecessor exists, derive it cleanly!
        let provenance = meta?.provenance ?? null;
        if (!provenance && predecessorId && rawById.has(predecessorId)) {
          const prev = rawById.get(predecessorId)!;
          const prevSrcs = parseList(prev.source_ids);
          provenance = {
            sourceId: prevSrcs[0] ?? null,
            quote: prev.quote ?? null,
            agent: metaMap.get(predecessorId)?.authorLabel ?? prev.author ?? null,
            claim: prev.claim ?? null,
            derivedFrom: parseList(prev.derived_from),
          };
        }

        return {
          uid: `${mount.id}:${id}`,
          id,
          mountId: mount.id,
          mountLabel: mount.label,
          scope: mount.scope,
          mode: effectiveMode,
          dbPath: mount.dbPath,
          storeId,
          branch: meta?.branch || activeBranch,
          kind: meta?.kind ?? inferMemoryKind(entity, attribute, claim),
          entity,
          attribute,
          value,
          claim,
          text: formatReadableClaim(entity, attribute, value, claim),
          status,
          uiStatus: derived.uiStatus,
          evidence: derived.evidence,
          freshness: derived.freshness,
          agreement: derived.agreement,
          lifecycle: derived.lifecycle,
          proofType: derived.proofType,
          difference: derived.difference,
          topic: meta?.topic ?? null,
          section: meta?.section ?? null,
          watch: meta?.watch ?? null,
          summary: meta?.summary ?? null,
          declaredAt: meta?.declaredAt ?? null,
          predecessorId,
          rootClaimId,
          provenance,
          promotion: meta?.promotion ?? null,
          trashed: derived.trashed,
          lane: a.lane ?? "",
          author: displayAuthor,
          quote: a.quote ?? null,
          source_ids: sourceIds,
          derived_from: derivedFrom,
          sourceGroupUid: srcLookup?.groupUid ?? null,
          sourceRevIndex: srcLookup?.revIndex ?? 0,
          latestSourceId: srcLookup?.latestId ?? primarySourceId,
          latestSourceRevIndex: srcLookup?.latestRevIndex ?? 0,
          clause_text: a.clause_text ?? null,
          clause_hash: a.clause_hash ?? null,
          needs_recheck: needsRecheck,
          premise_tainted: premiseTainted,
          recheck_resolution: a.recheck_resolution ?? null,
          conflicts_with: conflictsWith,
          hedged: a.hedged ?? "unattested",
          tx_time_ms: Number(a.tx_time_ms ?? 0),
          pinned: meta?.pin ?? pinSet.has(`${mount.id}:${id}`),
          effective: false,
          shadowed: false,
          shadowedBy: null,
        };
      });

      const claimEvents: MountedClaimEvent[] = rawClaimEvents.map((e) => ({
        ...e,
        uid: `${mount.id}:${e.id}`,
        mountId: mount.id,
        mountLabel: mount.label,
        scope: mount.scope,
      }));

      const liveAssertionCount = assertions.filter(
        (x) => !x.trashed && x.status !== "replaced" && x.status !== "superseded"
      ).length;

      const status: LocalStoreStatus = {
        mountId: mount.id,
        label: mount.label,
        scope: mount.scope,
        mode: effectiveMode,
        baseMode: mount.mode,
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
        assertionCount: liveAssertionCount,
        sourceCount: sources.length,
        commitCount: log.length,
        syncStatus: {
          mode: "local-only",
          storeId,
          headCommit,
          deltaReady: true,
        },
      };

      return { status, assertions, sources, sourceGroups, log, claimEvents, topics };
    });
  }

  /**
   * Resolve effective memory across all mounts permitted for `requestedAgent` in stack order.
   * Excluded mounts return ZERO claim text, ZERO sources, ZERO log entries.
   * Narrower scopes (higher `order`) override broader scopes on `(entity, attribute)`.
   */
  async resolveEffectiveState(requestedAgent?: string | null): Promise<EffectiveMemoryState> {
    const activeAgent = this.resolveAgentPerspective(requestedAgent);
    const ordered = this.listMounts();
    const allowed: Array<{ mount: ScopeMount; effectiveMode: MountMode }> = [];
    for (const m of ordered) {
      const eff = this.resolveMountAccessForAgent(m, activeAgent);
      if (eff) allowed.push({ mount: m, effectiveMode: eff });
    }

    const fetched = await Promise.all(
      allowed.map(({ mount, effectiveMode }) => this.fetchSingleMount(mount, effectiveMode))
    );

    const mounts = fetched.map((f) => f.status);
    const byMountStatus = new Map(mounts.map((m) => [m.mountId, m]));
    const allAssertions: MountedAssertion[] = [];
    const allSources: MountedSource[] = [];
    const allSourceGroups: MountedSourceGroup[] = [];
    const allLog: MountedLogEntry[] = [];
    const allClaimEvents: MountedClaimEvent[] = [];
    const allTopics: StoredTopic[] = [];

    for (const f of fetched) {
      allAssertions.push(...f.assertions);
      allSources.push(...f.sources);
      allSourceGroups.push(...f.sourceGroups);
      allLog.push(...f.log);
      allClaimEvents.push(...f.claimEvents);
      allTopics.push(...f.topics);
    }

    // Stack precedence resolution strictly across allowed mounts:
    // Archived, Refuted, Expired, Replaced, and Proposal assertions never override active siblings!
    const orderByMount = new Map(ordered.map((m) => [m.id, m.order]));
    const liveSorted = allAssertions
      .filter(
        (a) =>
          !a.trashed &&
          a.status !== "replaced" &&
          a.status !== "superseded" &&
          a.lifecycle !== "Proposal" &&
          a.lifecycle !== "Refuted" &&
          a.freshness !== "Expired"
      )
      .sort((a, b) => {
        const ordDiff = (orderByMount.get(b.mountId) ?? 0) - (orderByMount.get(a.mountId) ?? 0);
        if (ordDiff !== 0) return ordDiff;
        return b.tx_time_ms - a.tx_time_ms;
      });

    const winnerByKey = new Map<
      string,
      { mountId: string; mountLabel: string; scope: ScopeKind; assertionId: string; uid: string }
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
          uid: a.uid,
        });
      } else if (existingWinner.mountId !== a.mountId || existingWinner.assertionId !== a.id) {
        a.effective = false;
        a.shadowed = true;
        a.shadowedBy = existingWinner;
      }
    }

    allAssertions.sort((a, b) => b.tx_time_ms - a.tx_time_ms);
    allLog.sort((a, b) => b.timestamp_ms - a.timestamp_ms);
    allClaimEvents.sort((a, b) => b.at - a.at);

    const layers: PerspectiveLayerStatus[] = ordered
      .filter((m) => m.enabled)
      .map((m) => {
        const eff = this.resolveMountAccessForAgent(m, activeAgent);
        const st = byMountStatus.get(m.id);
        return {
          mountId: m.id,
          label: m.label,
          scope: m.scope,
          baseMode: m.mode,
          effectiveMode: eff,
          excluded: eff === null,
          assertionCount: st?.assertionCount ?? 0,
        };
      });

    const effectiveAssertions = allAssertions.filter((a) => a.effective);
    const shadowedCount = allAssertions.filter((a) => a.shadowed).length;
    const needsRecheckCount = allAssertions.filter((a) => a.uiStatus === "needs_recheck").length;
    const taintedCount = allAssertions.filter((a) => a.uiStatus === "premise_tainted").length;
    const proposalCount = allAssertions.filter((a) => a.uiStatus === "proposal").length;
    const needsReviewCount = allAssertions.filter(
      (a) =>
        !a.trashed &&
        a.status !== "replaced" &&
        (Boolean(a.promotion) ||
          a.agreement === "Disputed" ||
          a.lifecycle === "Proposal" ||
          (a.freshness !== "Current" && a.lifecycle !== "Refuted"))
    ).length;

    return {
      activeProject: this.config.activeProject,
      perspective: {
        activeAgent,
        lockedAgent: this.getLockedAgent(),
        availableAgents: this.listAvailableAgents(),
        layers,
      },
      capabilities: this.getCapabilities(),
      mounts,
      assertions: allAssertions,
      effectiveAssertions,
      sources: allSources,
      sourceGroups: allSourceGroups,
      log: allLog.slice(0, 120),
      claimEvents: allClaimEvents,
      topics: allTopics,
      summary: {
        totalMounts: mounts.length,
        enabledMounts: mounts.filter((m) => m.enabled).length,
        writableMounts: mounts.filter((m) => m.enabled && m.mode === "RW").length,
        totalAssertions: allAssertions.filter(
          (a) => !a.trashed && a.status !== "replaced" && a.status !== "superseded"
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
   * Promote a fact from a readable source mount into a writable destination mount,
   * copying all linked SourceArtifacts (if not already present) and preserving
   * verbatim quotes, clause-level anchors, and declared copy attribution.
   */
  async promoteAssertion(opts: {
    fromMountId: string;
    assertionId: string;
    toMountId: string;
    lane?: 0 | 1 | 2;
    agent?: string | null;
  }): Promise<{
    promotedId: string;
    copiedSources: string[];
    fromMountId: string;
    toMountId: string;
  }> {
    if (opts.fromMountId === opts.toMountId) {
      throw new MountAccessError("Source and destination mounts must be different.", 400);
    }
    this.assertReadable(opts.fromMountId, opts.agent);
    this.assertWritable(opts.toMountId, opts.agent);
    const srcConn = await this.getBridge(opts.fromMountId, opts.agent);
    const dstConn = await this.getBridge(opts.toMountId, opts.agent);

    const originData = await srcConn.bridge.run(async (c) => {
      const assertions = await c.showAssertions();
      const target = assertions.find((a) => a.id === opts.assertionId);
      if (!target) {
        throw new MountAccessError(
          `Assertion ${opts.assertionId} not found in mount ${opts.fromMountId}`,
          404
        );
      }
      if (target.status === "proposed") {
        throw new MountAccessError(
          "Accept a proposal before promoting it to another scope.",
          400
        );
      }
      const sourceIds = parseList(target.source_ids);
      const allSources = await c.showSources();
      const linkedSources = allSources.filter((s) => sourceIds.includes(s.id ?? ""));
      const metaMap = await this.readClaimMetaMap(c);
      const meta = metaMap.get(opts.assertionId) ?? null;
      return { target, linkedSources, meta };
    });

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
      const newId = res.rows[0]?.[0] ?? "";
      const now = Date.now();
      await this.saveClaimMeta(opts.toMountId, c, newId, {
        evidence: "Declared",
        proofType: sourceRef ? "direct" : "declared",
        lifecycle: "Edited",
        declaredAt: now,
        authorLabel: "You",
        kind: originData.meta?.kind ?? inferMemoryKind(t.entity ?? "", t.attribute ?? "", claim ?? ""),
        topic: originData.meta?.topic,
        section: originData.meta?.section,
        provenance: {
          sourceId: sourceRef ?? originData.meta?.provenance?.sourceId ?? null,
          quote: quote ?? originData.meta?.provenance?.quote ?? null,
          agent: originData.meta?.authorLabel ?? t.author ?? null,
          claim: claim ?? null,
          derivedFrom: [],
        },
      });
      await this.appendClaimEvent(opts.toMountId, c, {
        id: crypto.randomUUID(),
        assertionId: newId,
        rootClaimId: newId,
        at: now,
        action: "Promoted",
        note: `From ${opts.fromMountId} · ${opts.assertionId}`,
        who: "You",
        text: claim ?? rawVal,
        evidence: "Declared",
        proofType: sourceRef ? "direct" : "declared",
        sourceId: sourceRef ?? null,
        quote: quote ?? null,
        branch: dstConn.bridge.getTrackedBranch(),
      });
      return newId;
    });

    // Clear pending promotion marker on origin if origin mount is writable
    const srcWritable = this.resolveMountAccessForAgent(srcConn.mount, opts.agent) === "RW";
    if (srcWritable && originData.meta?.promotion) {
      await srcConn.bridge.run(async (c) => {
        const prev = (await this.readClaimMetaMap(c)).get(opts.assertionId) ?? {};
        await this.saveClaimMeta(opts.fromMountId, c, opts.assertionId, {
          ...prev,
          promotion: null,
        });
        await this.appendClaimEvent(opts.fromMountId, c, {
          id: crypto.randomUUID(),
          assertionId: opts.assertionId,
          rootClaimId: prev.rootClaimId ?? opts.assertionId,
          at: Date.now(),
          action: "Promotion approved",
          note: `Copied to ${opts.toMountId} · ${promotedId}`,
          who: "You",
          text: originData.target.claim ?? "",
          evidence: prev.evidence ?? "Verified",
          proofType: prev.proofType ?? "direct",
          sourceId: parseList(originData.target.source_ids)[0] ?? null,
          quote: originData.target.quote ?? null,
          branch: srcConn.bridge.getTrackedBranch(),
        });
      });
    }

    return {
      promotedId,
      copiedSources,
      fromMountId: opts.fromMountId,
      toMountId: opts.toMountId,
    };
  }

  /** Seed a realistic 3-mount local memory stack (global [R], project [RW], agent [RW]) for disposable testing. */
  async seedMultiMountDemo(): Promise<void> {
    const ordered = this.listMounts().filter((m) => m.enabled);
    const globalMount = ordered.find((m) => m.scope === "global");
    const projectMount = ordered.find((m) => m.scope === "project");
    const agentMount = ordered.find((m) => m.scope === "agent" || m.scope === "session");

    if (globalMount) {
      const conn = await this.ensureConnection(globalMount);
      await conn.bridge.run(async (c) => {
        if ((await c.showSources()).length > 0) return;
        const prefRef = SourceRef.adr("personal-preferences");
        await c.registerSource(
          prefRef,
          "Prefer small, focused commits. Default package manager is npm unless overridden by the project. Keep release notes under 200 words.",
          "preferences.md"
        );
        const a1 = await c.propose("preference:git", "commit_style", "small_focused", {
          claim: "Prefer small, focused commits.",
          sourceRef: prefRef,
          quote: "Prefer small, focused commits.",
          lane: 1,
        });
        const a2 = await c.propose("preference:workspace", "package_manager", "npm", {
          claim: "Default package manager is npm unless overridden by the project.",
          sourceRef: prefRef,
          quote: "Default package manager is npm",
          lane: 1,
        });
        const a3 = await c.propose("preference:docs", "release_notes_limit", 200, {
          claim: "Keep release notes under 200 words.",
          sourceRef: prefRef,
          quote: "Keep release notes under 200 words.",
          lane: 1,
        });
        await this.saveClaimMeta(globalMount.id, c, a1.rows[0][0]!, {
          authorLabel: "Codex",
          kind: "Preference",
          proofType: "declared",
          evidence: "Declared",
          topic: "writing",
          pin: true,
        });
        await this.saveClaimMeta(globalMount.id, c, a2.rows[0][0]!, {
          authorLabel: "Codex",
          kind: "Preference",
          proofType: "direct",
          evidence: "Verified",
          topic: "development",
        });
        await this.saveClaimMeta(globalMount.id, c, a3.rows[0][0]!, {
          authorLabel: "Claude Code",
          kind: "Preference",
          proofType: "declared",
          evidence: "Declared",
          topic: "writing",
          pin: true,
        });
      });
    }

    if (projectMount) {
      const conn = await this.ensureConnection(projectMount);
      await conn.bridge.run(async (c) => {
        if ((await c.showSources()).length > 0) return;
        const agentsRef = SourceRef.repo("AGENTS.md", "9d4c21a");
        await c.registerSource(
          agentsRef,
          "Use pnpm for all workspace packages. Never commit a second lockfile. Use UTC for all stored timestamps.",
          "AGENTS.md"
        );
        const pPkg = await c.propose("preference:workspace", "package_manager", "pnpm", {
          claim: "Use pnpm for all workspace packages.",
          sourceRef: agentsRef,
          quote: "Use pnpm for all workspace packages.",
          lane: 1,
        });
        const pUtc = await c.propose("decision:timestamps", "timezone", "UTC", {
          claim: "Use UTC for all stored timestamps.",
          sourceRef: agentsRef,
          quote: "Use UTC for all stored timestamps.",
          lane: 1,
        });
        await this.saveClaimMeta(projectMount.id, c, pPkg.rows[0][0]!, {
          authorLabel: "Codex",
          kind: "Preference",
          topic: "development",
          pin: true,
        });
        await this.saveClaimMeta(projectMount.id, c, pUtc.rows[0][0]!, {
          authorLabel: "Cursor",
          kind: "Decision",
          topic: "infrastructure",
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
        const p2 = await c.propose("customer_x", "qualifies_30d_refund", true, {
          claim: "Customer X qualifies for a 30-day refund.",
          derivedFrom: [a1],
          lane: 0,
        });
        const a2 = p2.rows[0][0]!;

        await this.saveClaimMeta(projectMount.id, c, a1, {
          authorLabel: "Claude Code",
          kind: "Fact",
          proofType: "direct",
          evidence: "Verified",
          topic: "billing",
          summary: "Refund eligibility",
        });
        await this.saveClaimMeta(projectMount.id, c, a2, {
          authorLabel: "Claude Code",
          kind: "Fact",
          proofType: "derived",
          evidence: "Inferred",
          topic: "billing",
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
      const conn = await this.ensureConnection(agentMount);
      await conn.bridge.run(async (c) => {
        if ((await c.showSources()).length > 0) return;
        const cfgRef = SourceRef.repo("vitest.config.ts", "7c88ef1");
        await c.registerSource(
          cfgRef,
          "export default { test: { maxWorkers: 4, retry: 1 } };\n",
          "vitest.config.ts"
        );
        const f1 = await c.propose("fact:ci", "test_workers", 4, {
          claim: "The test runner uses four parallel workers.",
          sourceRef: cfgRef,
          quote: "maxWorkers: 4",
          lane: 1,
        });
        const f2 = await c.propose("decision:ci", "retry_count", 1, {
          claim: "Retry flaky integration tests once before failing CI.",
          sourceRef: cfgRef,
          quote: "retry: 1",
          lane: 2,
        });
        await this.saveClaimMeta(agentMount.id, c, f1.rows[0][0]!, {
          authorLabel: "Codex",
          kind: "Fact",
          proofType: "structural",
          watch: "vitest.config.ts",
          topic: "development",
        });
        await this.saveClaimMeta(agentMount.id, c, f2.rows[0][0]!, {
          authorLabel: "Cursor",
          kind: "Decision",
          proofType: "direct",
          evidence: "Inferred",
          lifecycle: "Proposal",
          topic: "development",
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
