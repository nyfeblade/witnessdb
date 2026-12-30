//! Native Memory-State Engine layer for WitnessDB:
//! **"WitnessDB — Persistent memory for AI agents that knows when it's wrong."**
//!
//! First-class primitives built directly on WitnessDB's zero-dependency Prolly Tree,
//! transactional BM25 postings, clause-level source anchors, and branch DAG:
//! 1. **4-Axis Orthogonal Epistemic State:** `evidence` (`inferred | verified | declared`),
//!    `freshness` (`current | stale | expired`), `agreement` (`uncontested | disputed | resolved`),
//!    and `lifecycle` (`active | superseded | archived`).
//! 2. **5 Explicit `EvidenceType` Invalidation Rules:** `direct` (clause hash), `derived` (parent
//!    cascade), `structural` (watched file/dir globs), `empirical` (test/run + code paths / TTL),
//!    and `declared` (human invariant immune to automated drift).
//! 3. **Read-Only Git-Branch & Context Tagging:** 4-way `ConflictClass` (`contradiction`,
//!    `branch_diff`, `historical_diff`, `env_diff`) so `feature/auth` vs `main` never raises
//!    fake disputes.
//! 4. **Explainable 5-Bucket `RECALL ... FIT <N> TOKENS`:** deterministic sub-millisecond recall
//!    with `RecallReceipt` accounting tokens per bucket (`pinned`, `verified`, `historical`,
//!    `disputes`, `session`), omitted counts, stale exclusions, and selection reasons.
//! 5. **Layered, Forkable Scope Mounts (`ScopeMountStack`) & Upward `promote`:** priority stack
//!    `global -> project -> subproject -> agent -> session` with explicit `R` / `RW` flags.

pub mod capture;
pub mod compliance;
pub mod doctor;
pub mod gc;
pub mod glob;
pub mod guard;
pub mod harness_setup;
pub mod lifecycle;
pub mod mounts;
pub mod promote;
pub mod recall;
pub mod seams;
pub mod tokens;
pub mod topics;
pub mod types;

pub use capture::{
    append_captured_event, build_recent_activity_digest, capture_event_from_input,
    captured_events_bytes, distill_session_events, events_log_path, parse_test_counts,
    prune_captured_events, read_captured_events, CaptureOptions, CaptureOutcome, CapturedEvent,
    DistillOptions, DistillReport, DistilledClaimEntry, EventPruneReport, SessionActivityDigest,
    DEFAULT_EVENT_MAX_BYTES, DEFAULT_EVENT_RETENTION_DAYS, DEFAULT_EVENT_RETENTION_MS,
};
pub use compliance::{
    detect_git_branch_readonly, detect_git_repo_and_head_readonly, get_session_compliance,
    list_session_compliance, record_session_compliance, resolve_default_agent,
    resolve_default_session_id, ComplianceDelta, SessionComplianceStats,
};
pub use doctor::{run_doctor, DoctorCheck, DoctorReport};
pub use gc::{gc_archive_stale_claims, gc_archive_stale_claims_with_limits, MemoryGcReport};
pub use glob::{glob_match, matches_any_glob, normalize_rel_path};
pub use guard::{redact_secrets, IgnoreMatcher, RedactionResult, DEFAULT_IGNORE_PATTERNS};
pub use harness_setup::{
    generate_harness_setup, render_bootstrap_stub_md, render_lifecycle_hooks_json,
    render_mcp_config_json, render_portable_skill_md, render_t3_worktree_preset, SetupBundle,
    SetupOptions,
};
pub use lifecycle::{
    build_recall_packet_from_result, extract_session_candidates, ingest_session_into_db,
    IngestSessionOptions, IngestSessionReport, RecallPacketOptions, RecallPacketResult,
    StagedSessionCandidate,
};
pub use mounts::{ScopeMount, ScopeMountSpec, ScopeMountStack};
pub use promote::{promote_between_harnesses, promote_in_single_harness};
pub use recall::{
    recall_single_tree, recall_snapshots, recall_snapshots_with_embedder, MountSnapshot,
};
pub use seams::{
    cosine_similarity, Embedder, InMemoryHttpsSyncRelay, SyncEndpoint, SyncEndpointKind,
    SyncReceipt, SyncTransport,
};
pub use tokens::{estimate_tokens, truncate_to_token_budget};
pub use topics::{
    existing_topics_in_tree, normalize_topic_slug, plan_recategorize_edits,
    resolve_claim_id_in_tree, resolve_topic_against_existing, resolve_topic_in_tree,
    summarize_topics_across_trees, summarize_topics_in_tree, RecategorizeReport, TopicSummary,
    DEFAULT_UNSORTED_HALF_LIFE_MS, DEFAULT_UNSORTED_TTL_MS, UNSORTED_DEFAULT_TTL_PROP,
    UNSORTED_TOPIC,
};
pub use types::{
    store_id_from_seed, BucketStats, EdgeRelation, MemoryClaimInput, MemoryError, MemoryMeta,
    MountInfo, OmittedReasons, OverriddenClaimRef, PromoteReport, RecallBuckets, RecallReceipt,
    RecallRequest, RecallResult, RecalledClaim, RecalledEdge, RecalledWarning, SelectionReason,
    SessionExitReport, SessionExitSkipped, StaleExcludedEntry,
};
