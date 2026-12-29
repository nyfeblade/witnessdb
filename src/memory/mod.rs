//! Native Memory-State Engine layer for WitnessDB.
//!
//! First-class primitives built directly on WitnessDB's zero-dependency Prolly Tree,
//! transactional BM25 postings, clause-level source anchors, and branch DAG:
//! 1. **Claims with Epistemic State:** `verified`, `inferred`, `disputed`, `stale`, `superseded`
//!    wired directly into `SUPERSEDE SOURCE`, `needs_recheck`, `RESOLVE RECHECK`, and TTLs.
//! 2. **Token-Budgeted Recall (`recall` / `FIT <N> TOKENS`):** sub-millisecond deterministic
//!    ranking and strict token-budgeted context packing of pinned rules, active matching claims,
//!    1-hop relationship edges (`depends_on`, `supersedes`, `contradicts`, `sourced_from`),
//!    and stale/disputed warnings.
//! 3. **Layered, Forkable Scope Mounts (`ScopeMountStack`):** priority resolution across
//!    `global -> project -> subproject -> agent -> session` with explicit `R` / `RW` flags,
//!    O(1) branch forks, and non-mutating parent overrides.
//! 4. **Decay & Promotion:** optional `ttl_ms` / `half_life_ms` + `MemoryTier` (`pinned`,
//!    `durable`, `session_scratch`) and explicit upward `promote(claim_id, target_scope)`.

pub mod mounts;
pub mod promote;
pub mod recall;
pub mod tokens;
pub mod types;

pub use mounts::{ScopeMount, ScopeMountSpec, ScopeMountStack};
pub use promote::{promote_between_harnesses, promote_in_single_harness};
pub use recall::{recall_single_tree, recall_snapshots, MountSnapshot};
pub use tokens::{estimate_tokens, truncate_to_token_budget};
pub use types::{
    store_id_from_seed, EdgeRelation, MemoryClaimInput, MemoryError, MemoryMeta, MountInfo,
    OverriddenClaimRef, PromoteReport, RecallRequest, RecallResult, RecalledClaim, RecalledEdge,
    RecalledWarning,
};
