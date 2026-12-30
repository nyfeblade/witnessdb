//! Portable Harness Setup & `SKILL.md` Generator (+ Optional T3 Code `runOnWorktreeCreate` Preset).
//!
//! Pure-Rust zero-dependency config & documentation emitter with ZERO core coupling to any
//! specific agent harness or IDE. Generates:
//! 1. Copy-ready least-privilege MCP JSON configuration (`--role contributor` default).
//! 2. Portable `SKILL.md` teaching any agent harness to boot via `recall` (`FIT 1200 TOKENS`),
//!    save evidence-backed claims, honor `NEEDS_RECHECK` / `receipt.stale_excluded`, and use
//!    TTL-leased `session` scopes + batch `commit_session` on exit.
//! 3. Optional T3 Code `runOnWorktreeCreate` snippet (zero core coupling — strictly a config
//!    preset showing how a worktree runs read-only `witness sync-git` + a leased `session` scope).

use crate::json::Json;
use crate::model::Role;

/// Configuration inputs for generating portable harness setup artifacts.
#[derive(Clone, Debug)]
pub struct SetupOptions {
    pub witness_bin: String,
    pub db_path: String,
    pub role: Role,
    pub mounts: Vec<String>,
    pub default_token_budget: usize,
    pub session_lease_ttl_ms: u64,
}

impl Default for SetupOptions {
    fn default() -> Self {
        Self {
            witness_bin: "witness".to_string(),
            db_path: ".witnessdb".to_string(),
            role: Role::Contributor,
            mounts: Vec::new(),
            default_token_budget: 1200,
            session_lease_ttl_ms: 3_600_000,
        }
    }
}

/// Complete generated harness setup bundle:
/// - least-privilege MCP config JSON
/// - thin (~10-line) `CLAUDE.md` / `AGENTS.md` authority bootstrap stub
/// - automatic harness lifecycle hooks JSON (`SessionStart` -> `recall-packet`, `PreCompact`/`Stop` -> `ingest-session`, read-only `post-commit` -> `sync-git`)
/// - portable `SKILL.md`
/// - optional T3 Code `runOnWorktreeCreate` preset (zero core coupling)
#[derive(Clone, Debug)]
pub struct SetupBundle {
    pub mcp_config_json: String,
    pub bootstrap_stub_md: String,
    pub lifecycle_hooks_json: String,
    pub skill_md: String,
    pub t3_worktree_preset: String,
}

impl SetupBundle {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("bootstrap_stub_md", Json::str(&self.bootstrap_stub_md)),
            ("lifecycle_hooks_json", Json::str(&self.lifecycle_hooks_json)),
            ("mcp_config_json", Json::str(&self.mcp_config_json)),
            ("skill_md", Json::str(&self.skill_md)),
            ("t3_worktree_preset", Json::str(&self.t3_worktree_preset)),
        ])
    }
}

/// Generate copy-ready MCP config JSON, thin `CLAUDE.md`/`AGENTS.md` bootstrap stub,
/// lifecycle hooks config, portable `SKILL.md`, and optional T3 Code worktree snippet.
pub fn generate_harness_setup(opts: &SetupOptions) -> SetupBundle {
    SetupBundle {
        mcp_config_json: render_mcp_config_json(opts),
        bootstrap_stub_md: render_bootstrap_stub_md(opts),
        lifecycle_hooks_json: render_lifecycle_hooks_json(opts),
        skill_md: render_portable_skill_md(opts),
        t3_worktree_preset: render_t3_worktree_preset(opts),
    }
}

/// Render a thin (~10-line) `CLAUDE.md` / `AGENTS.md` pointer stub declaring WitnessDB
/// authoritative over local harness auto-memory (zero duplication, verified/declared wins).
pub fn render_bootstrap_stub_md(opts: &SetupOptions) -> String {
    format!(
        r#"# Memory Authority: WitnessDB

WitnessDB (`{db}`) is authoritative over local harness auto-memory (Claude auto-memory, Codex notes, etc.):
- Any conflict between local auto-memory and a `verified` or `declared` WitnessDB claim resolves in favor of WitnessDB.
- Do not duplicate repository facts in both local auto-memory and WitnessDB.
- Call `witness_recall` FIRST before grepping >2 files or making architectural assumptions (or read the injected `witness recall-packet`).
- Call `witness_remember` whenever a test, verbatim quote, or human decision proves a repo fact (`source_quote` + `source_path`, or `watch_globs`).
- Treat `STALE` / `NEEDS_RECHECK` warnings as untrusted until re-verified.
- Stage session-end / pre-compact notes via `witness ingest-session` (strictly `inferred`; never overwrites `verified`/`declared` facts).
"#,
        db = opts.db_path
    )
}

/// Render official Claude Code `.claude/settings.json` lifecycle hooks config
/// (`SessionStart`, `PostToolUse`, `PreCompact`, `Stop` using `{ "matcher": "", "hooks": [{ "type": "command", "command": "..." }] }`).
/// Drop directly into `.claude/settings.json` or `~/.claude/settings.json` with zero schema edits!
pub fn render_lifecycle_hooks_json(opts: &SetupOptions) -> String {
    let recall_cmd = format!(
        "{bin} --db {db} recall-packet --for-session --fit {budget}",
        bin = opts.witness_bin,
        db = opts.db_path,
        budget = opts.default_token_budget
    );
    let post_tool_cmd = format!(
        "{bin} --db {db} capture --event PostToolUse",
        bin = opts.witness_bin,
        db = opts.db_path
    );
    let pre_compact_cmd = format!(
        "{bin} --db {db} capture --event PreCompact",
        bin = opts.witness_bin,
        db = opts.db_path
    );
    let stop_cmd = format!(
        "{bin} --db {db} capture --event Stop",
        bin = opts.witness_bin,
        db = opts.db_path
    );
    let hook_entry = |cmd: &str| {
        Json::Array(vec![Json::obj(vec![
            (
                "hooks",
                Json::Array(vec![Json::obj(vec![
                    ("command", Json::str(cmd)),
                    ("type", Json::str("command")),
                ])]),
            ),
            ("matcher", Json::str("")),
        ])])
    };
    Json::obj(vec![(
        "hooks",
        Json::obj(vec![
            ("PostToolUse", hook_entry(&post_tool_cmd)),
            ("PreCompact", hook_entry(&pre_compact_cmd)),
            ("SessionStart", hook_entry(&recall_cmd)),
            ("Stop", hook_entry(&stop_cmd)),
        ]),
    )])
    .to_pretty_string()
}

/// Render least-privilege MCP JSON configuration usable by Claude Code, Codex, Antigravity, etc.
pub fn render_mcp_config_json(opts: &SetupOptions) -> String {
    let role_cli = opts.role.as_str().to_ascii_lowercase();
    let args = vec![
        Json::str("--db"),
        Json::str(&opts.db_path),
        Json::str("--role"),
        Json::str(&role_cli),
        Json::str("mcp"),
    ];
    let server_obj = Json::obj(vec![
        ("args", Json::Array(args)),
        ("command", Json::str(&opts.witness_bin)),
    ]);
    let root = Json::obj(vec![(
        "mcpServers",
        Json::obj(vec![("witnessdb", server_obj)]),
    )]);
    root.to_pretty_string()
}

/// Render a clean, portable `SKILL.md` for any AI agent harness.
pub fn render_portable_skill_md(opts: &SetupOptions) -> String {
    let mounts_block = if opts.mounts.is_empty() {
        format!("- Primary local store: `{}` (RW)", opts.db_path)
    } else {
        opts.mounts
            .iter()
            .map(|m| format!("- `{}`", m))
            .collect::<Vec<_>>()
            .join("\n")
    };

    format!(
        r#"---
name: witnessdb-memory
description: Persistent, evidence-backed memory for AI agents via WitnessDB MCP. Recall within a strict token budget with explainable receipts, save claims with explicit evidence types and watch globs, honor staleness flags instead of repeating outdated facts, and batch-promote verified session discoveries on exit.
---

# WitnessDB Agent Memory

**WitnessDB — Persistent memory for AI agents that knows when it's wrong.**

## Active Memory Stack

{mounts_block}
- Default MCP role: `{role}` (least privilege; use `--role reviewer` only for trusted threads that ingest sources or promote claims).
- Default recall budget: `{budget}` tokens (`FIT {budget} TOKENS`).

## 1. Session Boot — Always Recall First

Before editing code or making architectural assumptions, call the `recall` MCP tool with your task query, active Git branch (`git_branch`), and strict token budget:

```json
{{
  "query": "<task keywords or module names>",
  "token_budget": {budget},
  "hop_depth": 1,
  "git_branch": "<current git branch>"
}}
```

Inspect the returned `receipt`:
- Trust `pinned_rules` (`declared` invariants) and `claims` (`verified` + `current`).
- **Never ignore `receipt.stale_excluded` or `warnings`.** If a claim was excluded as `stale` (`needs_recheck` or `premise_tainted`), inspect the minimal diff / changed file path before relying on it.
- Claims on another branch (`branch_diff`) or environment (`env_diff`) are cleanly separated and never raise false disputes.

## 2. Saving New Evidence-Backed Claims

Call `assert_fact` with explicit `evidence_type` and context metadata:
- `direct` — cite a `source_ref` (`repo:<path>@<commit>`, `adr:<id>`) and verbatim `quote` so WitnessDB anchors its governing clause SHA-256 hash.
- `derived` — pass `derived_from: ["A-..."]` so upstream staleness cascades automatically.
- `structural` — pass `watch_globs: ["src/store/**"]` so read-only `witness sync-git` flags the claim whenever matching files change.
- `empirical` — cite `run:<id>` or `eval:<id>` plus optional `watch_globs` and `ttl_ms`.
- `declared` — human-established invariants only (`tier: "pinned"`); immune to automated drift.

Always tag `git_branch` (read-only) and optional `env` (`dev`, `staging`, `prod`).

## 3. Ephemeral Workers & Session Leases

Ephemeral workers (including parallel swarm subagents) use a `session` scope with a TTL lease (`ttl_ms: {ttl}`):
- Write working hypotheses and intermediate findings with `scope: "session"`, `tier: "session_scratch"`, and `ttl_ms: {ttl}`.
- On clean exit, call `commit_session` (or `witness session-commit --to project`) once to batch-promote only verified, current discoveries upward to `project`. Unpromoted scratch notes expire automatically when the lease lapses.

## 4. Passive Capture & Automatic Distillation (No Willpower Required)

Wire hooks (`witness --db {db} setup --format hooks`) into `.claude/settings.json` so:
- `PostToolUse` calls `{bin} --db {db} capture --event PostToolUse` (records compact, `.witnessignore`-checked, secret-scrubbed pointers to Git paths/clauses and test pass/fail counts — never verbatim file reads or raw log bloat).
- `PreCompact` and `Stop` call `{bin} --db {db} capture --event PreCompact` / `Stop`, which automatically distill durable `direct` (edited clauses), `empirical` (test pass/fail), and `inferred` (summary) claims into the shared `project` store.
- `SessionStart` calls `{bin} --db {db} recall-packet --for-session --fit {budget}`, giving any fresh session (Claude, Codex, Cursor, Antigravity) shared project claims plus a compact cross-harness recent activity digest inside the token cap.

**Harnesses without native hooks (optional fallback tailer):** pipe any session transcript or summary log at session end into:
```sh
{bin} --db {db} capture --event Stop --agent codex --session "<session_id>" --file /path/to/transcript.jsonl
```
Run `{bin} --db {db} gc` periodically to enforce the Layer 1 rolling retention cap (default: 14 days OR 100 MB per repo, oldest pruned automatically).

## 5. Read-Only Git Staleness Sync

Keep WitnessDB synchronized with repo changes without letting WitnessDB manage Git:

```sh
{bin} --db {db} install-git-hook --repo .
```

The hook runs `{bin} --db {db} sync-git --repo . --from HEAD~1 --to HEAD --quiet || true` strictly read-only on `post-commit` and `post-merge`, never wraps `git commit`, and never stores code history inside WitnessDB. Keep `.witnessdb/` in `.gitignore`.
"#,
        mounts_block = mounts_block,
        role = opts.role.as_str().to_ascii_lowercase(),
        budget = opts.default_token_budget,
        ttl = opts.session_lease_ttl_ms,
        bin = opts.witness_bin,
        db = opts.db_path,
    )
}

/// Render an optional T3 Code `runOnWorktreeCreate` preset snippet (zero core coupling!).
pub fn render_t3_worktree_preset(opts: &SetupOptions) -> String {
    let script = format!(
        r#"#!/bin/sh
# Optional T3 Code `runOnWorktreeCreate` hook preset (zero core coupling to WitnessDB).
# 1. Read-only Git sync checks if recent commits invalidated tracked claims.
# 2. Ephemeral worktree gets an isolated TTL-leased `session` DB (expires automatically if unpromoted).
set -eu

WORKTREE_DIR="${{T3_WORKTREE_PATH:-$PWD}}"
WORKTREE_NAME="$(basename "$WORKTREE_DIR")"
BRANCH_NAME="$(git -C "$WORKTREE_DIR" rev-parse --abbrev-ref HEAD 2>/dev/null || echo main)"
PROJECT_DB="{db}"
SESSION_DB="${{HOME}}/.local/share/witnessdb/sessions/${{WORKTREE_NAME}}"

# Step 1: Read-only Git staleness check (never blocks worktree creation)
{bin} --db "$PROJECT_DB" sync-git --repo "$WORKTREE_DIR" --quiet || true

# Step 2: Initialize ephemeral session scope for this worktree
{bin} init "$SESSION_DB" >/dev/null

# Step 3: Print bounded session-start recall packet (pinned invariants, stale warnings, recent handoff)
{bin} \
  --mount "project:R:project:${{PROJECT_DB}}" \
  --mount "session:RW:${{WORKTREE_NAME}}:${{SESSION_DB}}" \
  --git-branch "$BRANCH_NAME" \
  --fit {budget} \
  recall-packet --for-session "${{WORKTREE_NAME}}"

# On worktree exit, batch-promote verified discoveries upward to project:
# {bin} --mount "project:RW:project:${{PROJECT_DB}}" --mount "session:RW:${{WORKTREE_NAME}}:${{SESSION_DB}}" --role reviewer session-commit --from "session:${{WORKTREE_NAME}}" --to project
"#,
        db = opts.db_path,
        bin = opts.witness_bin,
        budget = opts.default_token_budget,
    );

    let snippet_json = Json::obj(vec![
        (
            "notes",
            Json::str("Optional T3 Code preset (zero WitnessDB core coupling). Drop into your worktree config or save the script as .t3/witness-worktree-init.sh."),
        ),
        (
            "runOnWorktreeCreate",
            Json::str("sh .t3/witness-worktree-init.sh"),
        ),
        (
            "mcp",
            Json::obj(vec![(
                "witnessdb",
                Json::obj(vec![
                    (
                        "args",
                        Json::Array(vec![
                            Json::str("--db"),
                            Json::str(&opts.db_path),
                            Json::str("--role"),
                            Json::str(opts.role.as_str().to_ascii_lowercase()),
                            Json::str("mcp"),
                        ]),
                    ),
                    ("command", Json::str(&opts.witness_bin)),
                ]),
            )]),
        ),
    ])
    .to_pretty_string();

    format!(
        "### T3 Code `runOnWorktreeCreate` Preset JSON\n```json\n{}\n```\n\n### `.t3/witness-worktree-init.sh`\n```sh\n{}```\n",
        snippet_json, script
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_generator_emits_valid_mcp_json_portable_skill_and_t3_preset_with_zero_ssh() {
        let opts = SetupOptions {
            witness_bin: "/usr/local/bin/witness".to_string(),
            db_path: "/repo/.witnessdb".to_string(),
            role: Role::Contributor,
            mounts: vec![
                "global:R:global:/home/dev/.local/share/witnessdb/global".to_string(),
                "project:RW:app:/repo/.witnessdb".to_string(),
            ],
            default_token_budget: 1200,
            session_lease_ttl_ms: 3_600_000,
        };
        let bundle = generate_harness_setup(&opts);

        let parsed = Json::parse(&bundle.mcp_config_json).expect("valid MCP JSON");
        let args = parsed
            .get("mcpServers")
            .unwrap()
            .get("witnessdb")
            .unwrap()
            .get("args")
            .unwrap()
            .as_array()
            .unwrap();
        assert!(args.iter().any(|v| v.as_str() == Some("contributor")));
        let stub_lines = bundle.bootstrap_stub_md.lines().count();
        assert!(
            stub_lines <= 12,
            "bootstrap stub should stay ~10 lines, got {}",
            stub_lines
        );
        assert!(bundle.bootstrap_stub_md.contains("authoritative over local harness auto-memory"));
        assert!(bundle.bootstrap_stub_md.contains("witness_recall"));
        assert!(bundle.bootstrap_stub_md.contains("witness_remember"));
        let hooks = Json::parse(&bundle.lifecycle_hooks_json).expect("valid hooks JSON");
        assert!(
            hooks.get("git_post_commit_readonly").is_none(),
            "Claude Code settings.json hooks must not contain unknown top-level keys"
        );
        for event in ["SessionStart", "PostToolUse", "PreCompact", "Stop"] {
            let arr = hooks
                .get("hooks")
                .unwrap()
                .get(event)
                .unwrap()
                .as_array()
                .unwrap();
            assert_eq!(arr.len(), 1);
            assert_eq!(arr[0].get("matcher").and_then(|v| v.as_str()), Some(""));
            let inner = arr[0].get("hooks").unwrap().as_array().unwrap();
            assert_eq!(inner[0].get("type").and_then(|v| v.as_str()), Some("command"));
            assert!(inner[0].get("command").and_then(|v| v.as_str()).is_some());
        }
        assert!(hooks
            .get("hooks")
            .unwrap()
            .get("SessionStart")
            .unwrap()
            .to_compact_string()
            .contains("recall-packet --for-session"));
        assert!(hooks
            .get("hooks")
            .unwrap()
            .get("PostToolUse")
            .unwrap()
            .to_compact_string()
            .contains("capture --event PostToolUse"));
        assert!(hooks
            .get("hooks")
            .unwrap()
            .get("PreCompact")
            .unwrap()
            .to_compact_string()
            .contains("capture --event PreCompact"));
        assert!(bundle.skill_md.contains("FIT 1200 TOKENS"));
        assert!(bundle.skill_md.contains("commit_session"));
        assert!(bundle.skill_md.contains("install-git-hook"));
        assert!(bundle.t3_worktree_preset.contains("runOnWorktreeCreate"));
        assert!(bundle.t3_worktree_preset.contains("recall-packet"));
        assert!(bundle.t3_worktree_preset.contains("sync-git"));
        assert!(!bundle.skill_md.to_ascii_lowercase().contains("ssh://"));
        assert!(!bundle.t3_worktree_preset.to_ascii_lowercase().contains("ssh://"));
        assert!(!bundle.bootstrap_stub_md.to_ascii_lowercase().contains("ssh://"));
    }
}
