/**
 * Zero-Dependency TypeScript / Node.js SDK for WitnessDB (PostgreSQL v3.0 Wire Protocol).
 *
 * Speaks PostgreSQL Frontend/Backend Protocol v3.0 directly over Node `net.Socket` against
 * `witness serve --pg` with typed helpers for all three WitnessDB pillars:
 *   1. "Git for Truth": slash branches, unified merges, Lane 2 proposals
 *   2. "Live Self-Consistent World Model": supersedeSource ripple, worldHealth, BM25, walkGraph
 *   3. "Auditable AI System of Record": auditBelief certificates, GDPR shredSubject, IAM claims
 */

import * as net from "net";

const PG_PROTOCOL_V3 = 196608;

export interface QueryResult {
  columns: string[];
  rows: Array<Array<string | null>>;
  commandTag: string;
}

export type RowDict = Record<string, string | null>;

export type EvidenceLevel = "inferred" | "verified" | "declared";
export type FreshnessState = "current" | "stale" | "expired";
export type AgreementState = "uncontested" | "disputed" | "resolved";
export type LifecycleState = "active" | "superseded" | "archived";
export type EvidenceType = "direct" | "derived" | "structural" | "empirical" | "declared";
export type ConflictClass = "contradiction" | "branch_diff" | "historical_diff" | "env_diff";
export type MemoryTier = "pinned" | "durable" | "session_scratch";
export type ScopeKind = "global" | "project" | "subproject" | "agent" | "session";

export interface EpistemicState {
  evidence: EvidenceLevel;
  freshness: FreshnessState;
  agreement: AgreementState;
  lifecycle: LifecycleState;
}

export interface MountInfo {
  id: string;
  label: string;
  scope: ScopeKind;
  access: "R" | "RW";
  branch: string;
  db_path: string;
  store_id: string;
  priority: number;
}

export interface OverriddenClaimRef {
  mount_id: string;
  scope: ScopeKind;
  owning_db: string;
  claim_id: string;
  epistemic_state: EpistemicState;
  claim: string;
}

export interface RecalledClaim {
  id: string;
  entity: string;
  attribute: string;
  value: unknown;
  claim: string;
  evidence: EvidenceLevel;
  freshness: FreshnessState;
  agreement: AgreementState;
  lifecycle: LifecycleState;
  evidence_type: EvidenceType;
  grounding_status: string;
  watch_globs: string[];
  git_branch: string | null;
  env: string | null;
  topic: string;
  bucket: "pinned" | "verified" | "disputes" | "session";
  selection_reason: string;
  tier: MemoryTier;
  owning_mount: string;
  owning_scope: ScopeKind;
  owning_db: string;
  owning_store_id: string;
  owning_branch: string;
  owning_access: "R" | "RW";
  overrides_parent: boolean;
  overridden_claims: OverriddenClaimRef[];
  created_at_ms: number;
  last_verified_ms: number | null;
  ttl_ms: number | null;
  half_life_ms: number | null;
  decay_factor: number;
  score: number;
  tokens: number;
  quote: string | null;
  source_ids: string[];
  clause_anchor: { source_id: string; clause_text: string; clause_hash: string } | null;
  needs_recheck: {
    old_source_id: string;
    new_source_id: string;
    old_clause: string;
    new_clause: string;
    minimal_diff: string;
    reason: string;
  } | null;
  premise_tainted: string | null;
}

export interface RecalledEdge {
  from_id: string;
  to_id: string;
  relation: "depends_on" | "supersedes" | "contradicts" | "sourced_from";
  owning_mount: string;
  owning_scope: ScopeKind;
  summary: string;
  tokens: number;
}

export interface RecalledWarning {
  claim_id: string;
  owning_mount: string;
  owning_scope: ScopeKind;
  kind:
    | "needs_recheck"
    | "premise_tainted"
    | "disputed"
    | "ttl_expired"
    | "pinned_rules_truncated"
    | "external_untrusted"
    | "source_file_missing";
  minimal_diff: string | null;
  message: string;
  tokens: number;
}

export interface BucketStats {
  count: number;
  tokens: number;
}

export interface RecallReceipt {
  token_budget: number;
  tokens_used: number;
  tokens_remaining: number;
  buckets: {
    pinned: BucketStats;
    verified: BucketStats;
    historical: BucketStats;
    disputes: BucketStats;
    session: BucketStats;
  };
  claims_considered: number;
  claims_included: number;
  claims_omitted: number;
  omitted_reasons: {
    over_budget: number;
    shadowed_by_scope: number;
    branch_or_env_diff: number;
  };
  stale_excluded_count: number;
  stale_excluded: Array<{
    claim_id: string;
    owning_mount: string;
    owning_scope: ScopeKind;
    evidence_type: EvidenceType;
    freshness: FreshnessState;
    reason: string;
  }>;
  pinned_total: number;
  pinned_omitted: number;
  pinned_omitted_ids: string[];
  selection_reasons: Array<{
    claim_id: string;
    bucket: string;
    why: string;
  }>;
  summary_line: string;
}

export interface RecallOptions {
  tokenBudget?: number;
  hopDepth?: number;
  scopes?: ScopeKind[];
  /** Optional free-form topic slug filter (single slug or array, e.g. `"auth"` or `["auth", "locking"]`). */
  topic?: string;
  topics?: string[];
  /** Optional multi-DB layered mount specs (`<scope>:<R|RW>:<label>:<dbPath>[:<branch>]`). */
  mounts?: string[];
  gitBranch?: string;
  env?: string;
  asOfMs?: number;
  includeShadowed?: boolean;
}

export interface TopicSummary {
  topic: string;
  active_count: number;
  stale_count: number;
  expired_count: number;
  disputed_count: number;
  verified_count: number;
  declared_count: number;
  inferred_count: number;
  is_unsorted: boolean;
  latest_tx_ms: number;
}

export interface RecategorizeResult {
  claim_id: string;
  old_topic: string;
  new_topic: string;
  matched_existing_topic: boolean;
  ttl_cleared: boolean;
  ttl_ms: number | null;
  freshness: FreshnessState;
}

export interface SessionActivityDigest {
  session_id: string;
  agent: string;
  git_branch: string | null;
  files_changed: string[];
  test_status: "pass" | "fail" | "none";
  tests_passed: number;
  tests_failed: number;
  last_error_tail: string | null;
  summary: string | null;
  last_ts_ms: number;
}

export interface RecallResult {
  query: string;
  token_budget: number;
  tokens_used: number;
  truncated: boolean;
  dropped_count: number;
  elapsed_us: number;
  mounts: MountInfo[];
  pinned_rules: RecalledClaim[];
  claims: RecalledClaim[];
  disputed_claims: RecalledClaim[];
  session_claims: RecalledClaim[];
  edges: RecalledEdge[];
  warnings: RecalledWarning[];
  receipt: RecallReceipt;
  packed_context: string;
}

export function resultDicts(res: QueryResult): RowDict[] {
  return res.rows.map((row) => {
    const obj: RowDict = {};
    for (let i = 0; i < res.columns.length; i++) {
      obj[res.columns[i]] = row[i] ?? null;
    }
    return obj;
  });
}

export const SourceRef = {
  repo(path: string, commit: string): string {
    const clean = path.trim().replace(/^\.\//, "").replace(/^\/+/, "");
    if (!clean || clean.includes("..") || clean.includes("@") || !commit.trim()) {
      throw new Error(`invalid repo SourceRef: ${path}@${commit}`);
    }
    return `repo:${clean}@${commit.trim()}`;
  },
  adr(id: string): string {
    return `adr:${id.trim()}`;
  },
  run(id: string): string {
    return `run:${id.trim()}`;
  },
  eval(id: string): string {
    return `eval:${id.trim()}`;
  },
};

export interface ConnectOptions {
  host?: string;
  port?: number;
  user?: string;
  database?: string;
  role?: string;
  teams?: string[];
  privateScopes?: string[];
  secretAccess?: boolean;
}

function sqlQuote(s: string): string {
  return "'" + s.replace(/'/g, "''") + "'";
}

function sqlLit(v: string | number | boolean | null): string {
  if (v === null) return "NULL";
  if (typeof v === "boolean") return v ? "TRUE" : "FALSE";
  if (typeof v === "number") return String(v);
  return sqlQuote(v);
}

interface PendingFrame {
  tag: number;
  body: Buffer;
}

export class WitnessClient {
  private socket: net.Socket;
  private buffer: Buffer = Buffer.alloc(0);
  private waiters: Array<() => void> = [];

  private constructor(socket: net.Socket) {
    this.socket = socket;
    socket.on("data", (chunk: Buffer) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      const ws = this.waiters.splice(0, this.waiters.length);
      for (const w of ws) w();
    });
  }

  static async connect(opts: ConnectOptions = {}): Promise<WitnessClient> {
    const host = opts.host ?? "127.0.0.1";
    const port = opts.port ?? 5432;
    const sock = await new Promise<net.Socket>((resolve, reject) => {
      const s = net.createConnection({ host, port }, () => resolve(s));
      s.once("error", reject);
    });
    sock.setNoDelay(true);
    const client = new WitnessClient(sock);

    const params: Record<string, string> = {
      user: opts.user ?? "witness",
      database: opts.database ?? "witnessdb",
    };
    const kv: string[] = [];
    if (opts.role) kv.push(`role=${opts.role}`);
    if (opts.teams?.length) kv.push(`teams=${opts.teams.join(",")}`);
    if (opts.privateScopes?.length) kv.push(`private=${opts.privateScopes.join(",")}`);
    if (opts.secretAccess) kv.push("secret=true");
    if (kv.length) params.options = kv.join(";");

    const parts: Buffer[] = [Buffer.alloc(4)];
    parts[0].writeUInt32BE(PG_PROTOCOL_V3, 0);
    for (const [k, v] of Object.entries(params)) {
      parts.push(Buffer.from(k + "\0" + v + "\0", "utf8"));
    }
    parts.push(Buffer.from([0]));
    const body = Buffer.concat(parts);
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(body.length + 4, 0);
    sock.write(Buffer.concat([lenBuf, body]));

    while (true) {
      const frame = await client.readFrame();
      if (frame.tag === 0x5a) break; // 'Z' ReadyForQuery
      if (frame.tag === 0x45) {
        throw new Error(frame.body.toString("utf8"));
      }
    }
    return client;
  }

  close(): void {
    const hdr = Buffer.alloc(5);
    hdr[0] = 0x58; // 'X'
    hdr.writeUInt32BE(4, 1);
    this.socket.end(hdr);
  }

  private async readExact(n: number): Promise<Buffer> {
    while (this.buffer.length < n) {
      await new Promise<void>((resolve) => this.waiters.push(resolve));
    }
    const out = this.buffer.subarray(0, n);
    this.buffer = this.buffer.subarray(n);
    return out;
  }

  private async readFrame(): Promise<PendingFrame> {
    const hdr = await this.readExact(5);
    const tag = hdr[0];
    const len = hdr.readUInt32BE(1);
    const body = len > 4 ? await this.readExact(len - 4) : Buffer.alloc(0);
    return { tag, body };
  }

  private sendMsg(tag: number, payload: Buffer): void {
    const hdr = Buffer.alloc(5);
    hdr[0] = tag;
    hdr.writeUInt32BE(payload.length + 4, 1);
    this.socket.write(Buffer.concat([hdr, payload]));
  }

  async query(sql: string): Promise<QueryResult[]> {
    this.sendMsg(0x51, Buffer.from(sql + "\0", "utf8")); // 'Q'
    const results: QueryResult[] = [];
    let cols: string[] = [];
    let rows: Array<Array<string | null>> = [];
    let errMsg: string | null = null;

    while (true) {
      const { tag, body } = await this.readFrame();
      if (tag === 0x54) {
        // 'T' RowDescription
        cols = [];
        rows = [];
        const n = body.readInt16BE(0);
        let pos = 2;
        for (let i = 0; i < n; i++) {
          const end = body.indexOf(0, pos);
          cols.push(body.subarray(pos, end).toString("utf8"));
          pos = end + 1 + 18;
        }
      } else if (tag === 0x44) {
        // 'D' DataRow
        const n = body.readInt16BE(0);
        let pos = 2;
        const row: Array<string | null> = [];
        for (let i = 0; i < n; i++) {
          const clen = body.readInt32BE(pos);
          pos += 4;
          if (clen < 0) {
            row.push(null);
          } else {
            row.push(body.subarray(pos, pos + clen).toString("utf8"));
            pos += clen;
          }
        }
        rows.push(row);
      } else if (tag === 0x43) {
        // 'C' CommandComplete
        const end = body.indexOf(0);
        const commandTag = (end >= 0 ? body.subarray(0, end) : body).toString("utf8");
        results.push({ columns: cols, rows, commandTag });
        cols = [];
        rows = [];
      } else if (tag === 0x45) {
        errMsg = body.toString("utf8");
      } else if (tag === 0x5a) {
        break;
      }
    }
    if (errMsg !== null) throw new Error(errMsg);
    return results;
  }

  async branchFork(name: string, from?: string): Promise<QueryResult> {
    const q = `CREATE BRANCH ${sqlQuote(name)}` + (from ? ` FROM ${sqlQuote(from)}` : "");
    return (await this.query(q))[0];
  }

  async branchUse(name: string): Promise<QueryResult> {
    return (await this.query(`USE BRANCH ${sqlQuote(name)}`))[0];
  }

  async branchMerge(source: string, into?: string): Promise<QueryResult> {
    const q = `MERGE BRANCH ${sqlQuote(source)}` + (into ? ` INTO ${sqlQuote(into)}` : "");
    return (await this.query(q))[0];
  }

  async registerSource(
    sourceRef: string,
    body: string,
    name?: string,
    encryptSubject?: string
  ): Promise<QueryResult> {
    let q = `REGISTER SOURCE ${sqlQuote(sourceRef)}`;
    if (name) q += ` NAME ${sqlQuote(name)}`;
    q += ` BODY ${sqlQuote(body)}`;
    if (encryptSubject) q += ` ENCRYPT SUBJECT ${sqlQuote(encryptSubject)}`;
    return (await this.query(q))[0];
  }

  async propose(
    entity: string,
    attribute: string,
    value: string | number | boolean | null,
    opts?: {
      claim?: string;
      sourceRef?: string;
      quote?: string;
      derivedFrom?: string[];
      lane?: 0 | 1 | 2;
      scope?: string;
      tier?: MemoryTier;
      ttlMs?: number;
      halfLifeMs?: number;
      evidence?: EvidenceLevel;
      evidenceType?: EvidenceType;
      watchGlobs?: string[];
      gitBranch?: string;
      env?: string;
      topic?: string;
      priority?: number;
      replaces?: string[];
    }
  ): Promise<QueryResult> {
    let q = `PROPOSE ${sqlQuote(entity)} ${sqlQuote(attribute)} = ${sqlLit(value)}`;
    if (opts?.claim) q += ` CLAIM ${sqlQuote(opts.claim)}`;
    if (opts?.sourceRef) q += ` SOURCE ${sqlQuote(opts.sourceRef)}`;
    if (opts?.quote) q += ` QUOTE ${sqlQuote(opts.quote)}`;
    for (const dep of opts?.derivedFrom ?? []) q += ` DERIVED_FROM ${sqlQuote(dep)}`;
    for (const oldId of opts?.replaces ?? []) q += ` REPLACES ${sqlQuote(oldId)}`;
    q += ` LANE ${opts?.lane ?? 2}`;
    if (opts?.scope) q += ` SCOPE ${sqlQuote(opts.scope)}`;
    if (opts?.topic) q += ` TOPIC ${sqlQuote(opts.topic)}`;
    if (opts?.priority !== undefined) q += ` PRIORITY ${Math.floor(opts.priority)}`;
    if (opts?.tier) q += ` TIER ${sqlQuote(opts.tier)}`;
    if (opts?.ttlMs !== undefined) q += ` TTL ${Math.max(0, Math.floor(opts.ttlMs))}`;
    if (opts?.halfLifeMs !== undefined) {
      q += ` HALF_LIFE ${Math.max(0, Math.floor(opts.halfLifeMs))}`;
    }
    if (opts?.evidence) q += ` EVIDENCE ${sqlQuote(opts.evidence)}`;
    if (opts?.evidenceType) q += ` EVIDENCE_TYPE ${sqlQuote(opts.evidenceType)}`;
    if (opts?.watchGlobs?.length) q += ` WATCH_GLOB ${sqlQuote(opts.watchGlobs.join(","))}`;
    if (opts?.gitBranch) q += ` GIT_BRANCH ${sqlQuote(opts.gitBranch)}`;
    if (opts?.env) q += ` ENV ${sqlQuote(opts.env)}`;
    return (await this.query(q))[0];
  }

  /**
   * Native Memory-State Engine 5-bucket token-budgeted recall (`RECALL ... FIT <N> TOKENS`)
   * with full explainable `RecallReceipt`.
   */
  async recall(query: string, opts?: RecallOptions): Promise<RecallResult> {
    let q = `RECALL ${sqlQuote(query)}`;
    const topicList = [
      ...(opts?.topic ? [opts.topic] : []),
      ...(opts?.topics ?? []),
    ];
    if (topicList.length) q += ` TOPICS ${sqlQuote(topicList.join(","))}`;
    if (opts?.scopes?.length) q += ` SCOPES ${sqlQuote(opts.scopes.join(","))}`;
    if (opts?.mounts?.length) q += ` MOUNTS ${sqlQuote(opts.mounts.join(","))}`;
    if (opts?.gitBranch) q += ` BRANCH ${sqlQuote(opts.gitBranch)}`;
    if (opts?.env) q += ` ENV ${sqlQuote(opts.env)}`;
    if (opts?.hopDepth !== undefined) q += ` HOPS ${Math.max(0, Math.floor(opts.hopDepth))}`;
    q += ` FIT ${Math.max(1, Math.floor(opts?.tokenBudget ?? 1200))} TOKENS`;
    if (opts?.asOfMs !== undefined) q += ` AS_OF_MS ${Math.max(0, Math.floor(opts.asOfMs))}`;
    if (opts?.includeShadowed) q += ` INCLUDE SHADOWED`;
    const row = resultDicts((await this.query(q))[0])[0];
    return JSON.parse(row.recall_json ?? "{}") as RecallResult;
  }

  /**
   * Promote a verified claim upward to a broader writable scope (e.g. `session -> project`).
   */
  async promoteClaim(
    claimId: string,
    targetScope: string,
    opts?: { fromMount?: string; mounts?: string[] }
  ): Promise<RowDict> {
    let q = `PROMOTE CLAIM ${sqlQuote(claimId)} TO ${sqlQuote(targetScope)}`;
    if (opts?.fromMount) q += ` FROM ${sqlQuote(opts.fromMount)}`;
    if (opts?.mounts?.length) q += ` MOUNTS ${sqlQuote(opts.mounts.join(","))}`;
    return resultDicts((await this.query(q))[0])[0];
  }

  async showProposals(): Promise<RowDict[]> {
    return resultDicts((await this.query("SHOW PROPOSALS"))[0]);
  }

  async acceptProposal(id: string, hedged = false): Promise<QueryResult> {
    return (await this.query(`ACCEPT PROPOSAL ${sqlQuote(id)}${hedged ? " HEDGED" : ""}`))[0];
  }

  async rejectProposal(id: string, reason = "rejected"): Promise<QueryResult> {
    return (await this.query(`REJECT PROPOSAL ${sqlQuote(id)} REASON ${sqlQuote(reason)}`))[0];
  }

  async searchBm25(query: string, limit = 10): Promise<RowDict[]> {
    return resultDicts((await this.query(`SEARCH BM25 ${sqlQuote(query)} LIMIT ${limit}`))[0]);
  }

  async witness(entity: string, attribute: string, asOf?: string): Promise<RowDict> {
    const q = `WITNESS ${sqlQuote(entity)} ${sqlQuote(attribute)}` + (asOf ? ` AS OF ${sqlQuote(asOf)}` : "");
    return resultDicts((await this.query(q))[0])[0];
  }

  async walkGraph(startId: string, maxHops = 2, maxNodes = 32): Promise<RowDict[]> {
    return resultDicts(
      (await this.query(`GRAPH WALK ${sqlQuote(startId)} MAX_HOPS ${maxHops} MAX_NODES ${maxNodes}`))[0]
    );
  }

  async supersedeSource(oldId: string, newRef: string, body: string): Promise<RowDict> {
    return resultDicts(
      (await this.query(`SUPERSEDE SOURCE ${sqlQuote(oldId)} WITH ${sqlQuote(newRef)} BODY ${sqlQuote(body)}`))[0]
    )[0];
  }

  async worldHealth(asOf?: string): Promise<RowDict> {
    const q = "WORLD HEALTH" + (asOf ? ` AS OF ${sqlQuote(asOf)}` : "");
    return resultDicts((await this.query(q))[0])[0];
  }

  async auditBelief(
    entity: string,
    attribute: string,
    opts?: { asOfCommit?: string; validDate?: string }
  ): Promise<RowDict> {
    let q = `AUDIT BELIEF ${sqlQuote(entity)} ${sqlQuote(attribute)}`;
    if (opts?.asOfCommit) q += ` AS OF COMMIT ${sqlQuote(opts.asOfCommit)}`;
    if (opts?.validDate) q += ` AT VALID ${sqlQuote(opts.validDate)}`;
    return resultDicts((await this.query(q))[0])[0];
  }

  async shredSubject(subject: string): Promise<RowDict> {
    return resultDicts((await this.query(`SHRED SUBJECT ${sqlQuote(subject)}`))[0])[0];
  }

  async showMetrics(): Promise<RowDict> {
    return resultDicts((await this.query("SHOW METRICS"))[0])[0];
  }

  /**
   * Fetch active free-form topic summaries (including the temporary `unsorted` bucket)
   * with active, verified, declared, stale, expired, and disputed counts for UI sidebars.
   */
  async showTopics(asOfMs?: number): Promise<TopicSummary[]> {
    const q =
      asOfMs !== undefined
        ? `SHOW TOPICS AS_OF_MS ${Math.max(0, Math.floor(asOfMs))}`
        : "SHOW TOPICS";
    return resultDicts((await this.query(q))[0]).map((r) => ({
      topic: r.topic ?? "unsorted",
      active_count: Number(r.active_count ?? 0),
      stale_count: Number(r.stale_count ?? 0),
      expired_count: Number(r.expired_count ?? 0),
      disputed_count: Number(r.disputed_count ?? 0),
      verified_count: Number(r.verified_count ?? 0),
      declared_count: Number(r.declared_count ?? 0),
      inferred_count: Number(r.inferred_count ?? 0),
      is_unsorted: r.is_unsorted === "true",
      latest_tx_ms: Number(r.latest_tx_ms ?? 0),
    }));
  }

  /**
   * File an `unsorted` or existing claim into a normalized free-form topic slug in one step.
   */
  async recategorize(claimId: string, topic: string): Promise<RecategorizeResult> {
    const row = resultDicts(
      (await this.query(`RECATEGORIZE CLAIM ${sqlQuote(claimId)} TO ${sqlQuote(topic)}`))[0]
    )[0];
    return {
      claim_id: row.claim_id ?? claimId,
      old_topic: row.old_topic ?? "unsorted",
      new_topic: row.new_topic ?? topic,
      matched_existing_topic: row.matched_existing_topic === "true",
      ttl_cleared: row.ttl_cleared === "true",
      ttl_ms: row.ttl_ms !== null && row.ttl_ms !== undefined ? Number(row.ttl_ms) : null,
      freshness: (row.freshness as FreshnessState) ?? "current",
    };
  }

  /**
   * Atomically correct/edit a single claim by ID, superseding the old revision cleanly while
   * preserving full Merkle history (safe across concurrent sessions).
   */
  async updateClaim(
    claimId: string,
    opts: {
      claim: string;
      value?: string | number | boolean | null;
      topic?: string;
      quote?: string;
      sourceRef?: string;
      priority?: number;
    }
  ): Promise<RowDict> {
    let q = `UPDATE CLAIM ${sqlQuote(claimId)} SET CLAIM ${sqlQuote(opts.claim)}`;
    if (opts.value !== undefined) q += ` VALUE ${sqlLit(opts.value)}`;
    if (opts.topic) q += ` TOPIC ${sqlQuote(opts.topic)}`;
    if (opts.quote) q += ` QUOTE ${sqlQuote(opts.quote)}`;
    if (opts.sourceRef) q += ` SOURCE ${sqlQuote(opts.sourceRef)}`;
    if (opts.priority !== undefined) q += ` PRIORITY ${Math.floor(opts.priority)}`;
    return resultDicts((await this.query(q))[0])[0];
  }

  /**
   * Fetch Layer 3 compact cross-harness recent activity digest across all agents
   * (Claude, Codex, Cursor, Antigravity: edited files, test pass/fail, short error tails).
   */
  async showActivity(limit = 5): Promise<SessionActivityDigest[]> {
    return resultDicts((await this.query(`SHOW ACTIVITY LIMIT ${Math.max(1, Math.floor(limit))}`))[0]).map(
      (r) => ({
        session_id: r.session_id ?? "",
        agent: r.agent ?? "agent",
        git_branch: r.git_branch ?? null,
        files_changed: r.files_changed
          ? r.files_changed
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : [],
        test_status: (r.test_status as "pass" | "fail" | "none") ?? "none",
        tests_passed: Number(r.tests_passed ?? 0),
        tests_failed: Number(r.tests_failed ?? 0),
        last_error_tail: r.last_error_tail ?? null,
        summary: r.summary ?? null,
        last_ts_ms: Number(r.last_ts_ms ?? 0),
      })
    );
  }

  /**
   * Fetch per-session WitnessDB compliance counters for Git client History / Runs views:
   * `recalled_count`, `claims_written`, `stale_flags_seen`, `handoff_written`, `compliant`, `status`.
   */
  async showSessions(): Promise<RowDict[]> {
    return resultDicts((await this.query("SHOW SESSIONS"))[0]);
  }
}
