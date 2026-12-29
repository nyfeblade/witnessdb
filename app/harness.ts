/**
 * Harness Setup & Portable SKILL.md Generator for WitnessDB Memory App.
 *
 * Reflects the user's active composable scope stack (`global`, `project`, `subproject`,
 * `agent`, `session`) with explicit `R` / `RW` least-privilege `--role` defaults:
 *   - `R` mounts wrap `witness mcp` through `witness-read.mjs` (strictly allowlisting
 *     read-only tools: `get`, `ask`, `aggregate`, `trace_lineage`, `list_gaps`) and pin
 *     `--role contributor`.
 *   - `RW` mounts default to `--role contributor` (least-privilege) unless the user
 *     explicitly opts into `roleProfile: "reviewer"` so trusted threads can ingest
 *     canonical `repo:<path>@<commit>` sources over MCP.
 *   - Emits copy-ready MCP JSON (Claude Code / Antigravity / Cursor), Codex TOML,
 *     raw Stdio commands, read-only `witness install-git-hook` commands, the read-only
 *     adapter script, and a clean, portable `SKILL.md`.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { type LocalStoreStatus, type MountMode, type ScopeKind, slugify } from "./mounts.ts";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export type HarnessTarget = "claude-code" | "antigravity" | "cursor" | "codex" | "generic";
export type RoleProfile = "contributor" | "reviewer";

export interface HarnessMountBinding {
  mountId: string;
  serverName: string;
  label: string;
  scope: ScopeKind;
  mode: MountMode;
  role: "contributor" | "reviewer";
  command: string;
  args: string[];
  dbPath: string;
  repoPath: string | null;
  storeId: string;
  order: number;
}

export interface HarnessSetupBundle {
  target: HarnessTarget;
  roleProfile: RoleProfile;
  witnessBin: string;
  readAdapterPath: string;
  hasReadOnlyMounts: boolean;
  projectName: string;
  bindings: HarnessMountBinding[];
  mcpJson: string;
  codexToml: string;
  stdioCommands: string;
  gitHookCommands: string[];
  readAdapterSource: string;
  skillMarkdown: string;
}

function mcpServerName(m: LocalStoreStatus): string {
  if (m.scope === "global") return "witness-global";
  return `witness-${m.scope}-${slugify(m.label)}`;
}

function tomlEscape(value: string): string {
  return JSON.stringify(value);
}

function shellQuote(value: string): string {
  return "'" + value.replaceAll("'", "'\\''") + "'";
}

function loadReadAdapterSource(): string {
  const p = path.join(__dirname, "witness-read.mjs");
  try {
    return fs.readFileSync(p, "utf8");
  } catch {
    return "// witness-read.mjs not found alongside app/harness.ts\n";
  }
}

export function generateHarnessSetup(
  mounts: LocalStoreStatus[],
  opts?: {
    target?: HarnessTarget;
    roleProfile?: RoleProfile;
    witnessBin?: string;
    readAdapterPath?: string;
    projectName?: string;
  }
): HarnessSetupBundle {
  const target: HarnessTarget = opts?.target ?? "claude-code";
  const roleProfile: RoleProfile = opts?.roleProfile === "reviewer" ? "reviewer" : "contributor";
  const witnessBin = opts?.witnessBin?.trim() || "witness";
  const readAdapterPath =
    opts?.readAdapterPath?.trim() || path.join(__dirname, "witness-read.mjs");
  const projectName =
    opts?.projectName?.trim() ||
    mounts.find((m) => m.scope === "project")?.label ||
    "workspace";

  // Sort broadest -> narrowest (lowest order -> highest order) for clear stack tables.
  const enabled = mounts
    .filter((m) => m.enabled)
    .sort((a, b) => a.order - b.order);

  const usedNames = new Set<string>();
  const bindings: HarnessMountBinding[] = enabled.map((m) => {
    const base = mcpServerName(m);
    let name = base;
    let n = 2;
    while (usedNames.has(name)) {
      name = `${base}-${n++}`;
    }
    usedNames.add(name);

    // Hard least-privilege guard: Read-Only (`R`) mounts NEVER receive reviewer privileges
    // and are wrapped behind `witness-read.mjs` to strip all write tools at the MCP boundary.
    const isReadOnly = m.mode === "R";
    const role: "contributor" | "reviewer" = isReadOnly ? "contributor" : roleProfile;
    const command = isReadOnly ? "node" : witnessBin;
    const args = isReadOnly
      ? [readAdapterPath, witnessBin, m.dbPath]
      : ["--db", m.dbPath, "--role", role, "mcp"];

    return {
      mountId: m.mountId,
      serverName: name,
      label: m.label,
      scope: m.scope,
      mode: m.mode,
      role,
      command,
      args,
      dbPath: m.dbPath,
      repoPath: m.repoPath,
      storeId: m.storeId,
      order: m.order,
    };
  });

  const hasReadOnlyMounts = bindings.some((b) => b.mode === "R");

  // 1. Copy-ready MCP JSON (Claude Code / Antigravity / Cursor / generic MCP)
  const mcpServers: Record<string, { command: string; args: string[] }> = {};
  for (const b of bindings) {
    mcpServers[b.serverName] = {
      command: b.command,
      args: b.args,
    };
  }
  const mcpJson = JSON.stringify({ mcpServers }, null, 2);

  // 2. Copy-ready Codex TOML (~/.codex/config.toml)
  const tomlBlocks = bindings.map((b) => {
    const argsList = b.args.map(tomlEscape).join(", ");
    return [
      `[mcp_servers.${tomlEscape(b.serverName)}]`,
      `command = ${tomlEscape(b.command)}`,
      `args = [${argsList}]`,
    ].join("\n");
  });
  const codexToml =
    tomlBlocks.length > 0
      ? tomlBlocks.join("\n\n") + "\n"
      : "# No enabled WitnessDB mounts configured yet.\n";

  // 3. Raw Stdio Commands
  const stdioCommands =
    bindings.length > 0
      ? bindings
          .map(
            (b) =>
              `# ${b.serverName} (${b.scope}, ${b.mode})\n${[b.command, ...b.args].map(shellQuote).join(" ")}`
          )
          .join("\n\n") + "\n"
      : "# No enabled WitnessDB mounts configured yet.\n";

  // 4. Read-only Git staleness hook commands (never wraps `git commit` or duplicates Git history)
  const gitHookCommands: string[] = [];
  for (const b of bindings) {
    if (b.scope === "project" || b.scope === "subproject") {
      const repoArg = b.repoPath || "/path/to/repo";
      gitHookCommands.push(
        `${witnessBin} install-git-hook --repo ${JSON.stringify(repoArg)} --db ${JSON.stringify(b.dbPath)}`
      );
    }
  }

  // 5. Clean, portable SKILL.md reflecting the exact active scope stack
  const precedenceList = [...bindings]
    .reverse()
    .map((b) => `\`${b.serverName}\` (${b.scope}, ${b.mode})`)
    .join(" > ");

  const stackRows = bindings
    .map(
      (b) =>
        `| ${b.scope} | ${b.label} | \`${b.mode}\` | \`${b.role}\` | \`${b.serverName}\` | \`${b.storeId}\` |`
    )
    .join("\n");

  const writableList = bindings
    .filter((b) => b.mode === "RW")
    .map((b) => `\`${b.serverName}\` (${b.scope})`)
    .join(", ");
  const readOnlyList = bindings
    .filter((b) => b.mode === "R")
    .map((b) => `\`${b.serverName}\` (${b.scope})`)
    .join(", ");

  const skillLines: string[] = [
    "---",
    `name: witness-memory-${slugify(projectName)}`,
    `description: Query, verify, and maintain grounded local memory for ${projectName} across mounted WitnessDB scopes (${bindings.map((b) => b.scope).join(", ") || "none"}).`,
    "---",
    "",
    `# WitnessDB Memory Stack — ${projectName}`,
    "",
    "Use these mounted local WitnessDB MCP servers as your inspectable, source-backed memory layer.",
    "",
    "## Mounted Scopes",
    "",
    "| Scope | Label | Access | MCP `--role` | MCP Server | Store ID |",
    "| --- | --- | --- | --- | --- | --- |",
    stackRows || "| (none) | — | — | — | — | — |",
    "",
    `- **Precedence (narrowest wins):** ${precedenceList || "none"}`,
    `- **Writable (\`RW\`):** ${writableList || "none (read-only stack)"}`,
    `- **Read-Only (\`R\`):** ${readOnlyList || "none"}`,
    "",
    "## Operating Rules",
    "",
    "1. **Read before acting:** Check mounted scopes from narrowest to broadest before assuming project conventions, policies, or prior decisions. When the same `(entity, attribute)` exists in multiple scopes, prefer the narrowest scope.",
    "2. **Respect verdicts strictly:**",
    "   - `YES`: grounded and active — safe to rely on.",
    "   - `NEEDS_RECHECK`: the governing clause around the supporting quote changed (e.g., `\"All\" -> \"Enterprise\"`) or a premise is tainted. Inspect the minimal diff and re-verify before relying on it.",
    "   - `NOT_STATED`: do not guess; verify from primary files or ask the user.",
    "3. **Respect scope permissions:** `R` mounts run behind `witness-read.mjs` (read-only tool allowlist). Never substitute a writable server for an `R` mount. Write working facts to the narrowest `RW` mount and let a human or reviewer promote durable facts to broader scopes.",
    "4. **Always ground new facts:** Pass a canonical `source_ref` (`repo:<path>@<commit>`, `adr:<id>`, `run:<id>`, or `eval:<id>`) and a verbatim `quote` from the source so read-only Git staleness sync tracks changes automatically.",
    "5. **Honor server-pinned roles:** Roles are enforced server-side via `--role`. Default is least-privilege `contributor`; use `reviewer` only on trusted threads that register new sources or approve Lane 2 proposals.",
    "",
    "## Harness MCP Configuration",
    "",
    "### JSON (Claude Code / Antigravity / Cursor)",
    "",
    "```json",
    mcpJson,
    "```",
    "",
    "### TOML (Codex `~/.codex/config.toml`)",
    "",
    "```toml",
    codexToml.trimEnd(),
    "```",
  ];

  if (gitHookCommands.length > 0) {
    skillLines.push(
      "",
      "## Optional Read-Only Git Staleness Sync",
      "",
      "Install the opt-in non-blocking `post-commit` / `post-merge` hook so changed files trigger `SUPERSEDE SOURCE` automatically (strictly read-only; never alters `git commit` or stores Git history in WitnessDB):",
      "",
      "```bash",
      ...gitHookCommands,
      "```"
    );
  }

  skillLines.push(
    "",
    "## Local-First Hygiene",
    "",
    "- Keep `.witnessdb/` ignored in `.gitignore` if storing a DB inside a repository, or keep project DBs centralized under `~/.local/share/witnessdb/projects/`.",
    "- Each mount surfaces a stable `store_id` from its local `meta.json` seed so future multi-machine delta sync requires no config rewrite.",
    ""
  );

  return {
    target,
    roleProfile,
    witnessBin,
    readAdapterPath,
    hasReadOnlyMounts,
    projectName,
    bindings,
    mcpJson,
    codexToml,
    stdioCommands,
    gitHookCommands,
    readAdapterSource: loadReadAdapterSource(),
    skillMarkdown: skillLines.join("\n"),
  };
}
