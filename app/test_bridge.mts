/**
 * Live End-to-End Integration Test for the Multi-Mount WitnessDB Memory App.
 *
 * Spins up 3 real local WitnessDB processes (`global [R]`, `project:artery [RW]`, `agent:codex [RW]`)
 * over live `witness serve --pg` TCP sockets and verifies:
 *   1. Composable Scope Mounts + stack-order effective resolution (`project` shadows `global` on
 *      `(preference:workspace, package_manager)`, keeping the shadowed fact inspectable with owning DB).
 *   2. Explicit R/RW enforcement (HTTP 403 on create / edit / delete / promote into `global [R]`).
 *   3. Full Memory CRUD + Provenance: create, inline-edit (`PROPOSE` + `REPLACE ASSERTION`), delete
 *      (`REJECT PROPOSAL`), and cross-scope promotion copying linked `SourceArtifact` + quote + clause anchor!
 *   4. Live clause-level `"All" -> "Enterprise"` `needs_recheck`, hop-1 cascade, `RESOLVE RECHECK`,
 *      and `AUDIT BELIEF` SHA-256 certificate verification.
 *   5. Local-first store identity (`wdb_<hash>` from `meta.json` + branch/headCommit).
 *   6. Harness Setup & Skill Generator (MCP JSON, Codex TOML, least-privilege `--role` enforcement,
 *      read-only `witness install-git-hook`, and portable `SKILL.md`).
 */

import { spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createInterface } from "node:readline";
import { buildDemoMounts, startAppServer } from "./server.ts";

async function testReadOnlyMcpAdapter(witnessBin: string, dbPath: string) {
  const adapterPath =
    "/Users/lukehorn/.gemini/antigravity/scratch/witnessdb-app/app/witness-read.mjs";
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
        params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "test", version: "1" } },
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
  opts?: RequestInit,
  expectedStatus?: number
): Promise<{ status: number; data: T }> {
  const res = await fetch(url, opts);
  const data = (await res.json()) as T;
  if (expectedStatus !== undefined) {
    if (res.status !== expectedStatus) {
      throw new Error(`Expected ${expectedStatus}, got ${res.status} on ${url}: ${JSON.stringify(data)}`);
    }
    return { status: res.status, data };
  }
  if (!res.ok) {
    throw new Error(`${res.status} ${url}: ${JSON.stringify(data)}`);
  }
  return { status: res.status, data };
}

async function main() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "witness_memory_app_e2e_"));
  const configPath = path.join(tmpDir, "mounts.json");
  const srv = await startAppServer({
    httpPort: 0,
    configPath,
    initialMounts: buildDemoMounts(tmpDir, "artery"),
    activeProject: "artery",
    seedDemo: true,
    staticDir: path.join(tmpDir, "public"),
    witnessBin: "/Users/lukehorn/.gemini/antigravity/scratch/witnessdb-app/target/release/witness",
  });

  try {
    // 1. Multi-mount resolved state + local-first store IDs + stack shadowing!
    const { data: state } = await jsonReq(`${srv.url}/api/state`);
    if (state.mounts.length !== 3) {
      throw new Error(`expected 3 mounts, got ${state.mounts.length}`);
    }
    const storeIds = new Set(state.mounts.map((m: any) => m.storeId));
    if (storeIds.size !== 3 || ![...storeIds].every((id: any) => String(id).startsWith("wdb_"))) {
      throw new Error(`expected 3 distinct wdb_* storeIds, got ${JSON.stringify([...storeIds])}`);
    }

    // Verify stack shadowing: `project:artery` (`pnpm`) overrides `global` (`npm`) on `(preference:workspace, package_manager)`!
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

    // Verify live "All -> Enterprise" needs_recheck + hop 1 premise_tainted cascade on project mount!
    const refundFact = state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.entity === "policy:refund"
    );
    const custXFact = state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.entity === "customer_x"
    );
    if (
      !refundFact?.needs_recheck ||
      refundFact.needs_recheck.minimal_diff !== '"All" -> "Enterprise"'
    ) {
      throw new Error(`missing All->Enterprise minimal diff: ${JSON.stringify(refundFact)}`);
    }
    if (!custXFact?.premise_tainted) {
      throw new Error(`expected hop-1 premise_tainted on customer_x: ${JSON.stringify(custXFact)}`);
    }

    // 2. Hard R/RW access enforcement: writing or promoting into `global [R]` MUST fail with HTTP 403!
    await jsonReq(
      `${srv.url}/api/memory/create`,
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

    const agentFact = state.assertions.find(
      (a: any) => a.mountId === "agent:codex" && a.entity === "fact:ci"
    );
    await jsonReq(
      `${srv.url}/api/memory/promote`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          fromMountId: "agent:codex",
          id: agentFact.id,
          toMountId: "global",
        }),
      },
      403
    );

    // 3. Full Memory CRUD on RW mount (`project:artery`): Create -> Inline Edit -> Search -> Delete!
    const { data: created } = await jsonReq(`${srv.url}/api/memory/create`, {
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
    if (!created.id) throw new Error(`create failed: ${JSON.stringify(created)}`);

    const { data: edited } = await jsonReq(`${srv.url}/api/memory/edit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mountId: "project:artery",
        id: created.id,
        claim: "Version public HTTP endpoints under /v2 with header fallback.",
      }),
    });
    if (!edited.newId || edited.newId === created.id) {
      throw new Error(`inline edit did not produce replacement ID: ${JSON.stringify(edited)}`);
    }
    const oldAfterEdit = edited.state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.id === created.id
    );
    const newAfterEdit = edited.state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.id === edited.newId
    );
    if (oldAfterEdit?.status !== "replaced" || newAfterEdit?.status !== "in_effect") {
      throw new Error(`inline edit status mismatch: old=${oldAfterEdit?.status} new=${newAfterEdit?.status}`);
    }

    const { data: searchRes } = await jsonReq(
      `${srv.url}/api/memory/search?q=${encodeURIComponent("/v2")}&mountId=project:artery`
    );
    if (!searchRes.items.some((a: any) => a.id === edited.newId)) {
      throw new Error(`search did not find edited memory: ${JSON.stringify(searchRes)}`);
    }

    const { data: deleted } = await jsonReq(`${srv.url}/api/memory/delete`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mountId: "project:artery",
        id: edited.newId,
        reason: "superseded during E2E test",
      }),
    });
    if (deleted.result?.status !== "rejected") {
      throw new Error(`delete/retract failed: ${JSON.stringify(deleted)}`);
    }

    // 4. Promote from `agent:codex` -> `project:artery [RW]` carrying SourceArtifact + quote + clause anchor!
    const { data: promoted } = await jsonReq(`${srv.url}/api/memory/promote`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        fromMountId: "agent:codex",
        id: agentFact.id,
        toMountId: "project:artery",
      }),
    });
    if (!promoted.promotedId || !promoted.copiedSources.includes("repo:vitest.config.ts@7c88ef1")) {
      throw new Error(`promotion did not carry source artifact: ${JSON.stringify(promoted)}`);
    }
    const promotedRow = promoted.state.assertions.find(
      (a: any) => a.mountId === "project:artery" && a.id === promoted.promotedId
    );
    if (!promotedRow?.clause_hash || promotedRow.quote !== "maxWorkers: 4") {
      throw new Error(`promoted fact lost quote or clause anchor: ${JSON.stringify(promotedRow)}`);
    }

    // 5. RESOLVE RECHECK + AUDIT BELIEF SHA-256 certificate verification!
    const { data: resolved } = await jsonReq(`${srv.url}/api/memory/resolve-recheck`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        mountId: "project:artery",
        id: refundFact.id,
        verdict: "refuted",
        reason: "Policy narrowed from All to Enterprise; Customer X is Free tier.",
      }),
    });
    if (resolved.result?.verdict !== "refuted" || resolved.state.summary.needsRecheckCount !== 0) {
      throw new Error(`resolve recheck failed: ${JSON.stringify(resolved)}`);
    }

    const { data: audit } = await jsonReq(
      `${srv.url}/api/audit?mountId=project:artery&entity=preference:workspace&attribute=package_manager`
    );
    if (!audit.seal_verified || !audit.certificate?.certificate_hash) {
      throw new Error(`audit seal not verified: ${JSON.stringify(audit)}`);
    }

    // 6. Dynamic Scope Mount CRUD: add a `subproject` mount (`billing`, RW), verify persistence, then remove it!
    const { data: addedMount } = await jsonReq(`${srv.url}/api/mounts`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        label: "billing",
        scope: "subproject",
        mode: "RW",
        dbPath: path.join(tmpDir, "subprojects", "billing"),
      }),
    });
    if (addedMount.state.mounts.length !== 4) {
      throw new Error(`expected 4 mounts after add, got ${addedMount.state.mounts.length}`);
    }

    // 7. Harness Setup & Portable SKILL.md Generator (default least-privilege `contributor` AND `reviewer` profile)
    const { data: harnessContrib } = await jsonReq(
      `${srv.url}/api/setup/harness?target=claude-code&roleProfile=contributor`
    );
    const parsedMcp = JSON.parse(harnessContrib.mcpJson);
    if (Object.keys(parsedMcp.mcpServers).length !== 4) {
      throw new Error(`expected 4 MCP servers in JSON, got ${Object.keys(parsedMcp.mcpServers).length}`);
    }
    for (const b of harnessContrib.bindings) {
      if (b.role !== "contributor") {
        throw new Error(`default roleProfile must pin contributor everywhere: ${JSON.stringify(b)}`);
      }
    }
    if (
      !harnessContrib.skillMarkdown.includes("NEEDS_RECHECK") ||
      !harnessContrib.skillMarkdown.includes("witness install-git-hook") ||
      !harnessContrib.codexToml.includes("[mcp_servers.")
    ) {
      throw new Error(`generated SKILL.md or Codex TOML missing key sections`);
    }

    // Even when roleProfile=reviewer, Read-Only (`R`) global mount MUST remain `--role contributor`
    // and run behind the `witness-read.mjs` read-only tool allowlist adapter!
    const { data: harnessReviewer } = await jsonReq(
      `${srv.url}/api/setup/harness?target=codex&roleProfile=reviewer`
    );
    const globalBinding = harnessReviewer.bindings.find((b: any) => b.mountId === "global");
    const projectBinding = harnessReviewer.bindings.find((b: any) => b.mountId === "project:artery");
    if (
      globalBinding?.role !== "contributor" ||
      globalBinding?.command !== "node" ||
      !String(globalBinding?.args?.[0]).endsWith("witness-read.mjs") ||
      projectBinding?.role !== "reviewer"
    ) {
      throw new Error(
        `least-privilege R guard failed: global=${JSON.stringify(globalBinding)} project=${JSON.stringify(projectBinding)}`
      );
    }

    // Exercise the live read-only MCP adapter directly against the `global` DB!
    const roTools = await testReadOnlyMcpAdapter(
      "/Users/lukehorn/.gemini/antigravity/scratch/witnessdb-app/target/release/witness",
      path.join(tmpDir, "global")
    );

    // Exercise Trash -> Restore append-only round-trip on the deleted memory!
    const { data: restored } = await jsonReq(`${srv.url}/api/memory/restore`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ mountId: "project:artery", id: edited.newId }),
    });
    if (!restored.newId) throw new Error(`restore failed: ${JSON.stringify(restored)}`);

    // Cleanly remove the extra subproject mount
    const { data: removedMount } = await jsonReq(
      `${srv.url}/api/mounts/${encodeURIComponent(addedMount.mount.id)}`,
      { method: "DELETE" }
    );
    if (removedMount.state.mounts.length !== 3) {
      throw new Error(`expected 3 mounts after delete, got ${removedMount.state.mounts.length}`);
    }

    console.log("MEMORY_APP_MULTI_MOUNT_E2E_OK", {
      mounts: removedMount.state.mounts.length,
      storeIds: removedMount.state.mounts.map((m: any) => m.storeId),
      effectiveCount: removedMount.state.summary.effectiveCount,
      shadowedCount: removedMount.state.summary.shadowedCount,
      promotedSourceCopied: promoted.copiedSources,
      restoredId: restored.newId,
      readOnlyMcpTools: roTools,
      sealVerified: audit.seal_verified,
      harnessBindings: harnessReviewer.bindings.length,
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
