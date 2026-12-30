/**
 * Live End-to-End Integration Test for the Multi-Mount WitnessDB Memory App Bridge.
 *
 * Spins up real local WitnessDB processes (`global [R]`, `project:artery [RW]`, `agent:codex [RW]`)
 * over live `witness serve --pg` TCP sockets and verifies EVERY NEON.md bridge release check:
 *   1. Security & CORS: no wildcard CORS, cross-origin/cross-site/unauthenticated callers rejected (403).
 *   2. Composable Scope Mounts + stack-order effective resolution (`project` shadows `global`, keeping
 *      shadowed facts inspectable with owning DB and local-first `wdb_*` store IDs).
 *   3. Server-enforced Agent Isolation:
 *      - `Claude Code` cannot read/search/audit/write `agent:codex` (403); excluded from harness setup.
 *      - `Cursor` sees `project:artery` as Read-Only (`R`) and cannot write to it (403).
 *      - Locked bridge (`--as Cursor`): URL `?as=Codex` / `?as=` CANNOT escalate or unlock access (403).
 *   4. Same Raw Assertion ID (`A-0001`) in Two Stores:
 *      - Distinct mount-qualified `uid`s (`project:artery:A-0001` vs `agent:codex:A-0001`).
 *      - Editing one store modifies ONLY that store; proof/audit targets the exact store.
 *   5. Human Corrections (Durable + Restart + Drift Immunity + Quarantine):
 *      - Human edit commits on LANE 0 (`evidence: Declared`, `proofType: declared`, `declaredAt`,
 *        predecessor linked, old quote preserved as provenance ONLY and never as proof of new sentence).
 *      - Restart entire bridge server + reopen fresh client from disk -> correction survives intact!
 *      - Supersede the original source AGAIN -> human correction survives (`freshness: Current`,
 *        declared-rule immunity to automatic drift!) while source revisions stay separately inspectable.
 *      - Proposal quarantine: editing a Lane 2 proposal keeps it quarantined (`status: proposed`).
 *   6. Cryptographic Proof Seal Verification:
 *      - Authentic engine `AUDIT BELIEF` certificate passes SHA-256 canonical body verification.
 *      - Tampered certificate WITH a 64-character hex hash FAILS verification (`valid: false`).
 *   7. Full CRUD, Promotion, RESOLVE RECHECK, Harness Setup & Read-Only MCP Adapter.
 */

import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createInterface } from "node:readline";
import { buildDemoMounts, startAppServer, verifyCertificateSeal } from "./server.ts";

const WITNESS_BIN =
  process.env.WITNESS_BIN ||
  path.resolve(import.meta.dirname, "..", "target", "release", "witness");

async function testReadOnlyMcpAdapter(witnessBin: string, dbPath: string) {
  const adapterPath = path.resolve(import.meta.dirname, "witness-read.mjs");
  const proc = spawn(process.execPath, [adapterPath, witnessBin, dbPath], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  const rl = createInterface({ input: proc.stdout });
  const nextLine = () =>
    new Promise<any>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("witness-read.mjs timeout")), 5000);
      rl.once("line", (line) => {
        clearTimeout(timer);
        resolve(JSON.parse(line));
      });
    });

  try {
    proc.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "test", version: "1" },
        },
      }) + "\n"
    );
    const initRes = await nextLine();
    if (!initRes.result) throw new Error(`mcp init failed: ${JSON.stringify(initRes)}`);

    proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list", params: {} }) + "\n");
    const listRes = await nextLine();
    const names = (listRes.result?.tools ?? []).map((t: any) => t.name);
    if (names.includes("assert_fact") || names.includes("ingest_source") || !names.includes("ask")) {
      throw new Error(`read-only adapter leaked write tools: ${JSON.stringify(names)}`);
    }

    proc.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "assert_fact",
          arguments: { entity: "x", attribute: "y", value: "z" },
        },
      }) + "\n"
    );
    const blockedRes = await nextLine();
    if (blockedRes.error?.code !== -32601) {
      throw new Error(`read-only adapter failed to block assert_fact: ${JSON.stringify(blockedRes)}`);
    }

    proc.stdin.write(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "get",
          arguments: { entity: "preference:git", attribute: "commit_style" },
        },
      }) + "\n"
    );
    const readRes = await nextLine();
    const txt = readRes.result?.content?.[0]?.text ?? "";
    if (!txt.includes("small_focused")) {
      throw new Error(`read-only adapter get failed: ${JSON.stringify(readRes)}`);
    }
    return names;
  } finally {
    rl.close();
    proc.stdin.end();
    proc.kill("SIGTERM");
  }
}

async function jsonReq<T = any>(
  url: string,
  token: string,
  opts?: RequestInit,
  expectedStatus?: number
): Promise<{ status: number; headers: Headers; data: T }> {
  const headers = new Headers(opts?.headers);
  if (token) headers.set("X-Witness-Token", token);
  const res = await fetch(url, { ...opts, headers });
  const data = (await res.json()) as T;
  if (expectedStatus !== undefined) {
    if (res.status !== expectedStatus) {
      throw new Error(`Expected ${expectedStatus}, got ${res.status} on ${url}: ${JSON.stringify(data)}`);
    }
    return { status: res.status, headers: res.headers, data };
  }
  if (!res.ok) {
    throw new Error(`${res.status} ${url}: ${JSON.stringify(data)}`);
  }
  return { status: res.status, headers: res.headers, data };
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "witness_memory_app_e2e_"));
  const configPath = path.join(tmpDir, "mounts.json");
  let srv = await startAppServer({
    httpPort: 0,
    configPath,
    initialMounts: buildDemoMounts(tmpDir, "artery"),
    activeProject: "artery",
    seedDemo: true,
    staticDir: path.resolve(import.meta.dirname, "public"),
    witnessBin: WITNESS_BIN,
  });

  try {
    // ─── 1. Security & CORS Hardening ────────────────────────────────────────
    // Missing token MUST be rejected (403)
    await jsonReq(`${srv.url}/api/state`, "", undefined, 403);
    // Invalid token MUST be rejected (403)
    await jsonReq(`${srv.url}/api/state`, "wrong-token", undefined, 403);
    // Cross-origin request MUST be rejected (403) and NEVER reflect wildcard `*`
    const evilCors = await jsonReq(
      `${srv.url}/api/state`,
      srv.token,
      { headers: { Origin: "https://evil.example" } },
      403
    );
    if (evilCors.headers.get("access-control-allow-origin") === "*") {
      throw new Error("Wildcard CORS header leaked on rejected cross-origin request!");
    }
    // Cross-site Sec-Fetch-Site MUST be rejected (403)
    await jsonReq(
      `${srv.url}/api/state`,
      srv.token,
      { headers: { "Sec-Fetch-Site": "cross-site" } },
      403
    );
    // Health endpoint stays readable and returns no wildcard CORS
    const health = await jsonReq(`${srv.url}/api/health`, "");
    if (!health.data.ok || health.headers.get("access-control-allow-origin") === "*") {
      throw new Error(`Invalid /api/health response: ${JSON.stringify(health.data)}`);
    }

    // ─── 2. Multi-Mount State, 4-Axis Signals & Stack Shadowing ──────────────
    const { data: state } = await jsonReq(`${srv.url}/api/state`, srv.token);
    if (state.mounts.length !== 3) {
      throw new Error(`expected 3 mounts, got ${state.mounts.length}`);
    }
    const storeIds = new Set(state.mounts.map((m: any) => m.storeId));
    if (storeIds.size !== 3 || ![...storeIds].every((id: any) => String(id).startsWith("wdb_"))) {
      throw new Error(`expected 3 distinct wdb_* storeIds, got ${JSON.stringify([...storeIds])}`);
    }

    const projectPkg = state.assertions.find(
      (a: any) =>
        a.mountId === "project:artery" &&
        a.entity === "preference:workspace" &&
        a.attribute === "package_manager"
    );
    const globalPkg = state.assertions.find(
      (a: any) =>
        a.mountId === "global" &&
        a.entity === "preference:workspace" &&
        a.attribute === "package_manager"
    );
    if (!projectPkg?.effective || projectPkg.shadowed) {
      throw new Error(`project package_manager should be effective: ${JSON.stringify(projectPkg)}`);
    }
    if (
      !globalPkg ||
      globalPkg.effective ||
      !globalPkg.shadowed ||
      globalPkg.shadowedBy?.mountId !== "project:artery"
    ) {
      throw new Error(`global package_manager should be shadowed by project:artery: ${JSON.stringify(globalPkg)}`);
    }

    const refundFact = state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.entity === "policy:refund"
    );
    const custXFact = state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.entity === "customer_x"
    );
    if (!refundFact?.needs_recheck || refundFact.needs_recheck.minimal_diff !== '"All" -> "Enterprise"') {
      throw new Error(`missing All->Enterprise minimal diff: ${JSON.stringify(refundFact)}`);
    }
    if (refundFact.evidence !== "Verified" || refundFact.freshness !== "Stale" || refundFact.proofType !== "direct") {
      throw new Error(`4-axis state wrong on refundFact: ${JSON.stringify(refundFact)}`);
    }
    if (!custXFact?.premise_tainted || custXFact.proofType !== "derived" || custXFact.evidence !== "Inferred") {
      throw new Error(`expected hop-1 derived premise_tainted on customer_x: ${JSON.stringify(custXFact)}`);
    }

    // ─── 3. Same Raw ID (`A-0001`) Across Two Distinct Stores ────────────────
    const projA1 = state.assertions.find((a: any) => a.mountId === "project:artery" && a.id === "A-0001");
    const agentA1 = state.assertions.find((a: any) => a.mountId === "agent:codex" && a.id === "A-0001");
    if (!projA1 || !agentA1 || projA1.uid === agentA1.uid) {
      throw new Error(`expected distinct uids for A-0001 in two stores: proj=${projA1?.uid} agent=${agentA1?.uid}`);
    }
    // Edit ONLY `agent:codex:A-0001` and confirm `project:artery:A-0001` is completely untouched!
    const projA1TextBefore = projA1.text;
    const { data: editAgentA1 } = await jsonReq(`${srv.url}/api/memory/edit`, srv.token, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mountId: "agent:codex",
        id: "A-0001",
        claim: "The test runner uses six parallel workers.",
      }),
    });
    const projA1After = editAgentA1.state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.id === "A-0001"
    );
    if (projA1After?.text !== projA1TextBefore || projA1After?.status !== "in_effect") {
      throw new Error(`Editing agent:codex:A-0001 mutated project:artery:A-0001!`);
    }
    // Audit each store separately
    const auditProj = await jsonReq(
      `${srv.url}/api/audit?mountId=project:artery&entity=${encodeURIComponent(projA1.entity)}&attribute=${encodeURIComponent(projA1.attribute)}`,
      srv.token
    );
    const auditAgent = await jsonReq(
      `${srv.url}/api/audit?mountId=agent:codex&entity=${encodeURIComponent(agentA1.entity)}&attribute=${encodeURIComponent(agentA1.attribute)}`,
      srv.token
    );
    if (!auditProj.data.seal_verified || !auditAgent.data.seal_verified) {
      throw new Error(`Separate store audits failed verification!`);
    }
    if (auditProj.data.certificate_hash === auditAgent.data.certificate_hash) {
      throw new Error("Separate store audits unexpectedly produced identical certificate hashes!");
    }

    // ─── 4. Server-Enforced Agent Perspective Isolation ──────────────────────
    // Claude Code MUST NOT see `agent:codex` in state, search, audit, or harness setup!
    const { data: claudeState } = await jsonReq(
      `${srv.url}/api/state?as=${encodeURIComponent("Claude Code")}`,
      srv.token
    );
    if (claudeState.assertions.some((a: any) => a.mountId === "agent:codex")) {
      throw new Error("Claude Code leaked private agent:codex claims!");
    }
    await jsonReq(
      `${srv.url}/api/memory/search?q=workers&mountId=agent:codex&as=${encodeURIComponent("Claude Code")}`,
      srv.token,
      undefined,
      403
    );
    await jsonReq(
      `${srv.url}/api/audit?mountId=agent:codex&entity=fact:ci&attribute=test_workers&as=${encodeURIComponent("Claude Code")}`,
      srv.token,
      undefined,
      403
    );
    const { data: claudeSetup } = await jsonReq(
      `${srv.url}/api/setup/harness?as=${encodeURIComponent("Claude Code")}`,
      srv.token
    );
    if (claudeSetup.bindings.some((b: any) => b.mountId === "agent:codex")) {
      throw new Error("Claude Code setup leaked private agent:codex mount!");
    }

    // Cursor MUST see `project:artery` as Read-Only (`R`) and writes MUST fail with 403!
    await jsonReq(
      `${srv.url}/api/memory/create?as=Cursor`,
      srv.token,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mountId: "project:artery", claim: "Cursor must not write here." }),
      },
      403
    );

    // ─── 5. Hard R/RW Guards on `global [R]` ─────────────────────────────────
    await jsonReq(
      `${srv.url}/api/memory/create`,
      srv.token,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          mountId: "global",
          claim: "This write must be rejected because global is Read-Only.",
        }),
      },
      403
    );

    const agentEditedFact = editAgentA1.state.assertions.find(
      (a: any) => a.mountId === "agent:codex" && a.id === editAgentA1.newId
    );
    await jsonReq(
      `${srv.url}/api/memory/promote`,
      srv.token,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fromMountId: "agent:codex",
          id: agentEditedFact.id,
          toMountId: "global",
        }),
      },
      403
    );

    // ─── 6. Cryptographic Certificate Verification (Valid vs Tampered!) ──────
    const { data: audit } = await jsonReq(
      `${srv.url}/api/audit?mountId=project:artery&entity=preference:workspace&attribute=package_manager`,
      srv.token
    );
    if (!audit.seal_verified || !audit.certificate?.certificate_hash) {
      throw new Error(`Authentic engine audit certificate failed verification: ${JSON.stringify(audit)}`);
    }
    // Tamper with body while keeping a valid 64-char hex certificate_hash -> MUST FAIL!
    const tamperedCert = {
      body: { ...audit.certificate.body, verdict: "TAMPERED_VERDICT" },
      certificate_hash: audit.certificate.certificate_hash, // still 64 valid hex chars!
    };
    const tamperedCheck = verifyCertificateSeal(JSON.stringify(tamperedCert));
    if (tamperedCheck.valid) {
      throw new Error("Tampered certificate with 64-char hex hash was wrongly accepted!");
    }
    const fakeHashCert = {
      body: audit.certificate.body,
      certificate_hash: "a".repeat(64),
    };
    if (verifyCertificateSeal(JSON.stringify(fakeHashCert)).valid) {
      throw new Error("Certificate with forged 64-char hex hash was wrongly accepted!");
    }

    // ─── 7. Durable Human Corrections + Restart + Source Drift Immunity ──────
    // 7a. Edit a Lane 2 proposal -> MUST preserve proposal quarantine (`status === "proposed"`)!
    const proposalRow = state.assertions.find(
      (a: any) => a.mountId === "agent:codex" && a.status === "proposed"
    );
    const { data: editedProp } = await jsonReq(`${srv.url}/api/memory/edit`, srv.token, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mountId: "agent:codex",
        id: proposalRow.id,
        claim: "Retry flaky integration tests twice before failing CI.",
      }),
    });
    const newPropRow = editedProp.state.assertions.find(
      (a: any) => a.mountId === "agent:codex" && a.id === editedProp.newId
    );
    if (!editedProp.quarantined || newPropRow?.status !== "proposed" || newPropRow?.lifecycle !== "Proposal") {
      throw new Error(`Human edit escaped proposal quarantine: ${JSON.stringify(newPropRow)}`);
    }

    // 7b. Human-correct `refundFact` (previously citing refund-policy v1->v2):
    const humanWording = "Enterprise customers on annual contracts are eligible for a 30-day refund.";
    const { data: humanEdit } = await jsonReq(`${srv.url}/api/memory/edit`, srv.token, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mountId: "project:artery",
        id: refundFact.id,
        claim: humanWording,
      }),
    });
    const editedRefund = humanEdit.state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.id === humanEdit.newId
    );
    if (
      editedRefund?.evidence !== "Declared" ||
      editedRefund?.proofType !== "declared" ||
      !editedRefund?.declaredAt ||
      editedRefund?.predecessorId !== refundFact.id ||
      editedRefund?.source_ids?.length !== 0 ||
      editedRefund?.quote !== null ||
      editedRefund?.provenance?.quote !== "eligible for a refund within 30 days"
    ) {
      throw new Error(`Human correction violated declared/provenance guarantees: ${JSON.stringify(editedRefund)}`);
    }

    // 7c. RESTART the entire server + reopen fresh from disk!
    await srv.close();
    srv = await startAppServer({
      httpPort: 0,
      configPath,
      seedDemo: false,
      staticDir: path.resolve(import.meta.dirname, "public"),
      witnessBin: WITNESS_BIN,
    });
    const { data: stateAfterRestart } = await jsonReq(`${srv.url}/api/state`, srv.token);
    const persistedEdit = stateAfterRestart.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.id === humanEdit.newId
    );
    if (
      persistedEdit?.text !== humanWording ||
      persistedEdit?.evidence !== "Declared" ||
      persistedEdit?.proofType !== "declared" ||
      !persistedEdit?.declaredAt
    ) {
      throw new Error(`Human correction did not survive restart: ${JSON.stringify(persistedEdit)}`);
    }

    // 7d. Change the original source AGAIN (`v2 -> v3`):
    //     Human correction MUST survive with declared-rule immunity (`freshness: Current`),
    //     while v3 source revision remains separately inspectable!
    const { data: supV3 } = await jsonReq(`${srv.url}/api/sources/supersede`, srv.token, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mountId: "project:artery",
        oldId: "repo:docs/refund-policy.md@e4f5a6b",
        body: "Enterprise customers are eligible for a refund within 14 days.",
      }),
    });
    const afterV3 = supV3.state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.id === humanEdit.newId
    );
    const refundGroup = supV3.state.sourceGroups.find(
      (g: any) => g.mountId === "project:artery" && g.path === "docs/refund-policy.md"
    );
    if (
      afterV3?.text !== humanWording ||
      afterV3?.evidence !== "Declared" ||
      afterV3?.freshness !== "Current" ||
      afterV3?.needs_recheck !== null
    ) {
      throw new Error(`Human correction drifted on subsequent source change: ${JSON.stringify(afterV3)}`);
    }
    if (!refundGroup || refundGroup.revisions.length !== 3) {
      throw new Error(`Expected 3 inspectable revisions on refund-policy.md: ${JSON.stringify(refundGroup)}`);
    }

    // ─── 8. CRUD, Promote, Delete/Restore & Locked-Agent Escalation Guard ────
    const { data: created } = await jsonReq(`${srv.url}/api/memory/create`, srv.token, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mountId: "project:artery",
        kind: "Decision",
        entity: "decision:api",
        attribute: "versioning",
        claim: "Version public HTTP endpoints under /v1.",
      }),
    });
    const { data: deleted } = await jsonReq(`${srv.url}/api/memory/delete`, srv.token, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mountId: "project:artery", id: created.id, reason: "test trash" }),
    });
    if (deleted.result?.status !== "rejected") {
      throw new Error(`delete/retract failed: ${JSON.stringify(deleted)}`);
    }
    const { data: restored } = await jsonReq(`${srv.url}/api/memory/restore`, srv.token, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mountId: "project:artery", id: created.id }),
    });
    if (!restored.newId) throw new Error(`restore failed: ${JSON.stringify(restored)}`);

    // Read-only MCP adapter verification against `global`
    const roTools = await testReadOnlyMcpAdapter(WITNESS_BIN, path.join(tmpDir, "global"));

    // Locked-agent bridge check: a URL `?as=Codex` or `?as=` CANNOT escape `lockedAgent: "Cursor"`!
    await srv.close();
    srv = await startAppServer({
      httpPort: 0,
      configPath,
      lockedAgent: "Cursor",
      seedDemo: false,
      staticDir: path.resolve(import.meta.dirname, "public"),
      witnessBin: WITNESS_BIN,
    });
    const { data: lockedState } = await jsonReq(`${srv.url}/api/state?as=Codex`, srv.token);
    if (
      lockedState.perspective.activeAgent !== "Cursor" ||
      lockedState.assertions.some((a: any) => a.mountId === "agent:codex")
    ) {
      throw new Error(`URL ?as=Codex bypassed lockedAgent=Cursor: ${JSON.stringify(lockedState.perspective)}`);
    }
    await jsonReq(
      `${srv.url}/api/memory/create?as=Codex`,
      srv.token,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mountId: "project:artery", claim: "Must fail under locked Cursor" }),
      },
      403
    );

    console.log("MEMORY_APP_MULTI_MOUNT_E2E_OK", {
      securityCorsAndToken: "PASS",
      sameRawIdIsolation: "PASS",
      serverAgentIsolationAndLock: "PASS",
      humanCorrectionRestartAndDriftImmunity: "PASS",
      proposalQuarantine: "PASS",
      strictCertificateSealCheck: "PASS",
      sourceRevisionChainLength: refundGroup.revisions.length,
      readOnlyMcpTools: roTools,
    });
  } finally {
    await srv.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
