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

  async diffBranch(base: string, head: string): Promise<RowDict[]> {
    return resultDicts((await this.query(`DIFF BRANCH ${sqlQuote(base)} WITH ${sqlQuote(head)}`))[0]);
  }

  async showBranches(): Promise<RowDict[]> {
    return resultDicts((await this.query("SHOW BRANCHES"))[0]);
  }

  async showTables(): Promise<RowDict[]> {
    return resultDicts((await this.query("SHOW TABLES"))[0]);
  }

  async showViews(): Promise<RowDict[]> {
    return resultDicts((await this.query("SHOW VIEWS"))[0]);
  }

  async showAssertions(): Promise<RowDict[]> {
    return resultDicts((await this.query("SHOW ASSERTIONS"))[0]);
  }

  async showSources(): Promise<RowDict[]> {
    return resultDicts((await this.query("SHOW SOURCES"))[0]);
  }

  async showLog(limit = 50): Promise<RowDict[]> {
    return resultDicts((await this.query(`SHOW LOG LIMIT ${limit}`))[0]);
  }

  async resolveRecheck(
    id: string,
    verdict: "still_backed" | "refuted" | "disputed",
    reason: string
  ): Promise<RowDict> {
    return resultDicts(
      (await this.query(`RESOLVE RECHECK ${sqlQuote(id)} AS ${verdict} REASON ${sqlQuote(reason)}`))[0]
    )[0];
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
    }
  ): Promise<QueryResult> {
    let q = `PROPOSE ${sqlQuote(entity)} ${sqlQuote(attribute)} = ${sqlLit(value)}`;
    if (opts?.claim) q += ` CLAIM ${sqlQuote(opts.claim)}`;
    if (opts?.sourceRef) q += ` SOURCE ${sqlQuote(opts.sourceRef)}`;
    if (opts?.quote) q += ` QUOTE ${sqlQuote(opts.quote)}`;
    for (const dep of opts?.derivedFrom ?? []) q += ` DERIVED_FROM ${sqlQuote(dep)}`;
    q += ` LANE ${opts?.lane ?? 2}`;
    return (await this.query(q))[0];
  }

  async replaceAssertion(oldId: string, newId: string): Promise<RowDict> {
    return resultDicts(
      (await this.query(`REPLACE ASSERTION ${sqlQuote(oldId)} WITH ${sqlQuote(newId)}`))[0]
    )[0];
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
}
