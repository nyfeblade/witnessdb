//! The ONLY two optional plug-in seams in WitnessDB:
//!
//! 1. **Embeddings / Vector Slot (`Embedder`)** — optional pluggable embedder so the core
//!    pure-Rust binary never forces an ML model or native vector runtime. Default is `None`
//!    (fast deterministic BM25 + lexical + graph + scope recall).
//! 2. **Sync Transport (`SyncTransport`, P2)** — optional **HTTPS-only** delta sync
//!    (`tailscale serve`, S3-compatible HTTPS, or stateless HTTPS relay; **strictly zero SSH
//!    anywhere**) over content-addressed [`DeltaBundle`] chunks so local-only users pay zero
//!    complexity cost.
//!
//! Everything else (4-axis epistemic claims, 5 evidence types, read-only `witness sync-git`,
//! branch/env conflict classification, composable scope mounts with session TTL leases &
//! batch exit commits, 5-bucket `RECALL ... FIT <N> TOKENS` receipts, local MCP, and portable
//! `SKILL.md` setup) ships built in as one cohesive engine.

use std::collections::HashMap;
use std::sync::RwLock;

use crate::hash::ContentHash;
use crate::json::Json;
use crate::memory::types::MemoryError;
use crate::storage::DeltaBundle;

// ============================================================================
// Seam 1: Optional Embeddings / Vector Slot
// ============================================================================

/// Optional pluggable text embedder for semantic recall boosting.
///
/// WitnessDB deliberately keeps this as a thin optional seam (`Option<Arc<dyn Embedder>>`):
/// - When `None` (default), WitnessDB runs zero-dependency sub-millisecond BM25 + lexical +
///   epistemic + scope recall with zero ML models bundled in the binary.
/// - When supplied by a caller or external harness, `recall` blends cosine similarity into
///   candidate ranking while still strictly enforcing 4-axis freshness exclusion, `FIT <N> TOKENS`,
///   and 5-bucket `RecallReceipt` accounting.
pub trait Embedder: Send + Sync {
    /// Human-readable model identifier (e.g. `"text-embedding-3-small"`, `"nomic-embed-text"`).
    fn model_id(&self) -> &str;

    /// Vector dimensionality emitted by [`Self::embed`].
    fn dims(&self) -> usize;

    /// Embed a text string into a dense `f32` vector.
    fn embed(&self, text: &str) -> Result<Vec<f32>, MemoryError>;
}

/// Pure-Rust cosine similarity in `[-1.0, 1.0]` (`0.0` on empty/zero/mismatched vectors).
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f64 {
    if a.is_empty() || a.len() != b.len() {
        return 0.0;
    }
    let mut dot = 0.0_f64;
    let mut na = 0.0_f64;
    let mut nb = 0.0_f64;
    for (&x, &y) in a.iter().zip(b.iter()) {
        let xf = x as f64;
        let yf = y as f64;
        dot += xf * yf;
        na += xf * xf;
        nb += yf * yf;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom <= 1e-12 {
        0.0
    } else {
        (dot / denom).clamp(-1.0, 1.0)
    }
}

// ============================================================================
// Seam 2: Optional P2 Sync Transport (HTTPS / Tailscale ONLY — Zero SSH)
// ============================================================================

/// Supported HTTPS-only sync transport topologies for P2 delta replication.
///
/// Hard invariant: **zero SSH anywhere** (no `ssh://`, `git@`, `scp://`, or `sftp://`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyncEndpointKind {
    /// Peer-to-peer private tailnet HTTPS endpoint exposed via `tailscale serve`.
    TailscaleServe,
    /// Object-store HTTPS endpoint (S3 / R2 / MinIO / GCS-compatible HTTPS).
    S3CompatibleHttps,
    /// Stateless HTTPS delta relay forwarding content-addressed `DeltaBundle` payloads.
    StatelessHttpsRelay,
}

impl SyncEndpointKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SyncEndpointKind::TailscaleServe => "tailscale_serve",
            SyncEndpointKind::S3CompatibleHttps => "s3_https",
            SyncEndpointKind::StatelessHttpsRelay => "https_relay",
        }
    }

    pub fn parse(s: &str) -> Result<Self, MemoryError> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tailscale" | "tailscale_serve" | "ts" => Ok(SyncEndpointKind::TailscaleServe),
            "s3" | "s3_https" | "s3_compatible_https" | "r2" => {
                Ok(SyncEndpointKind::S3CompatibleHttps)
            }
            "relay" | "https_relay" | "stateless_https_relay" | "https" => {
                Ok(SyncEndpointKind::StatelessHttpsRelay)
            }
            other => Err(MemoryError::InvalidInput(format!(
                "unknown sync endpoint kind '{}': expected tailscale_serve | s3_https | https_relay (HTTPS-only, zero SSH)",
                other
            ))),
        }
    }
}

/// Validated HTTPS-only endpoint descriptor for P2 delta sync.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncEndpoint {
    pub kind: SyncEndpointKind,
    pub url: String,
}

impl SyncEndpoint {
    /// Parse and strictly validate an HTTPS-only sync endpoint URL.
    ///
    /// Rejects `ssh://`, `git@`, `git+ssh://`, `scp://`, `sftp://`, plain `http://`, and any
    /// non-HTTPS scheme so SSH can never enter WitnessDB's sync surface.
    pub fn parse(kind: SyncEndpointKind, raw_url: &str) -> Result<Self, MemoryError> {
        let trimmed = raw_url.trim().trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(MemoryError::InvalidInput(
                "sync endpoint URL cannot be empty".to_string(),
            ));
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("ssh://")
            || lower.starts_with("git+ssh://")
            || lower.starts_with("scp://")
            || lower.starts_with("sftp://")
            || lower.starts_with("git@")
            || (!lower.contains("://") && lower.contains('@') && lower.contains(':'))
        {
            return Err(MemoryError::InvalidInput(format!(
                "rejected '{}': SSH transports are strictly forbidden in WitnessDB; use HTTPS-only sync (tailscale serve, S3-compatible HTTPS, or stateless HTTPS relay)",
                raw_url
            )));
        }
        if !lower.starts_with("https://") {
            return Err(MemoryError::InvalidInput(format!(
                "rejected '{}': sync endpoint must start with 'https://' (HTTPS-only, zero SSH)",
                raw_url
            )));
        }
        let rest = &trimmed["https://".len()..];
        let host = rest.split('/').next().unwrap_or("");
        if host.is_empty() || host.contains('@') || host.contains(char::is_whitespace) {
            return Err(MemoryError::InvalidInput(format!(
                "invalid HTTPS host in sync endpoint '{}'",
                raw_url
            )));
        }
        Ok(Self {
            kind,
            url: trimmed.to_string(),
        })
    }

    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("kind", Json::str(self.kind.as_str())),
            ("url", Json::str(&self.url)),
        ])
    }
}

/// Receipt emitted after pushing or pulling a `DeltaBundle` over an HTTPS `SyncTransport`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncReceipt {
    pub store_id: String,
    pub branch: String,
    pub endpoint: SyncEndpoint,
    pub head_commit: String,
    pub objects_transferred: usize,
    pub bytes_transferred: usize,
}

impl SyncReceipt {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("branch", Json::str(&self.branch)),
            ("bytes_transferred", Json::Int(self.bytes_transferred as i64)),
            ("endpoint", self.endpoint.to_json()),
            ("head_commit", Json::str(&self.head_commit)),
            (
                "objects_transferred",
                Json::Int(self.objects_transferred as i64),
            ),
            ("store_id", Json::str(&self.store_id)),
        ])
    }
}

/// Optional P2 delta-sync transport seam (strictly HTTPS / Tailscale, zero SSH).
///
/// Local-only users leave this unattached (`None`) and pay zero networking/daemon overhead.
/// P2 remote sync adapters (`tailscale serve`, S3-compatible HTTPS, stateless HTTPS relay)
/// implement this single trait on top of content-addressed [`DeltaBundle`] chunks.
pub trait SyncTransport: Send + Sync {
    /// Validated HTTPS endpoint served by this transport.
    fn endpoint(&self) -> &SyncEndpoint;

    /// Query the latest remote commit hash known for `(store_id, branch)`.
    fn remote_head(
        &self,
        store_id: &str,
        branch: &str,
    ) -> Result<Option<ContentHash>, MemoryError>;

    /// Push a content-addressed [`DeltaBundle`] to the HTTPS remote.
    fn push_delta(&self, store_id: &str, bundle: &DeltaBundle) -> Result<SyncReceipt, MemoryError>;

    /// Pull missing content-addressed chunks since `local_head` for `(store_id, branch)`.
    fn pull_delta(
        &self,
        store_id: &str,
        branch: &str,
        local_head: Option<ContentHash>,
    ) -> Result<Option<DeltaBundle>, MemoryError>;
}

/// Pure-std in-process reference `SyncTransport` backed by a validated HTTPS `SyncEndpoint`.
///
/// Exercises the exact P2 `DeltaBundle` push/pull seam in local tests and multi-machine
/// simulations with zero external HTTP crates.
pub struct InMemoryHttpsSyncRelay {
    endpoint: SyncEndpoint,
    bundles: RwLock<HashMap<(String, String), DeltaBundle>>,
}

impl InMemoryHttpsSyncRelay {
    pub fn new(endpoint: SyncEndpoint) -> Self {
        Self {
            endpoint,
            bundles: RwLock::new(HashMap::new()),
        }
    }
}

impl SyncTransport for InMemoryHttpsSyncRelay {
    fn endpoint(&self) -> &SyncEndpoint {
        &self.endpoint
    }

    fn remote_head(
        &self,
        store_id: &str,
        branch: &str,
    ) -> Result<Option<ContentHash>, MemoryError> {
        let map = self
            .bundles
            .read()
            .map_err(|_| MemoryError::Storage("sync relay lock poisoned".to_string()))?;
        Ok(map
            .get(&(store_id.to_string(), branch.to_string()))
            .map(|b| b.head_commit))
    }

    fn push_delta(&self, store_id: &str, bundle: &DeltaBundle) -> Result<SyncReceipt, MemoryError> {
        let mut map = self
            .bundles
            .write()
            .map_err(|_| MemoryError::Storage("sync relay lock poisoned".to_string()))?;
        let key = (store_id.to_string(), bundle.branch.clone());
        let bytes_transferred: usize = bundle.objects.iter().map(|(_, v)| v.len()).sum();
        let objects_transferred = bundle.objects.len();

        // Merge incoming CAS objects so incremental pushes accumulate a full pullable set.
        if let Some(existing) = map.get_mut(&key) {
            let mut by_hash: HashMap<ContentHash, Vec<u8>> =
                existing.objects.drain(..).collect();
            for (h, bytes) in &bundle.objects {
                by_hash.insert(*h, bytes.clone());
            }
            existing.head_commit = bundle.head_commit;
            existing.prolly_config = bundle.prolly_config;
            existing.objects = by_hash.into_iter().collect();
        } else {
            map.insert(key, bundle.clone());
        }

        Ok(SyncReceipt {
            store_id: store_id.to_string(),
            branch: bundle.branch.clone(),
            endpoint: self.endpoint.clone(),
            head_commit: bundle.head_commit.to_hex(),
            objects_transferred,
            bytes_transferred,
        })
    }

    fn pull_delta(
        &self,
        store_id: &str,
        branch: &str,
        local_head: Option<ContentHash>,
    ) -> Result<Option<DeltaBundle>, MemoryError> {
        let map = self
            .bundles
            .read()
            .map_err(|_| MemoryError::Storage("sync relay lock poisoned".to_string()))?;
        let Some(bundle) = map.get(&(store_id.to_string(), branch.to_string())) else {
            return Ok(None);
        };
        if local_head == Some(bundle.head_commit) {
            return Ok(None);
        }
        Ok(Some(bundle.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_endpoint_allows_https_topologies_and_rejects_ssh_and_http() {
        assert!(SyncEndpoint::parse(
            SyncEndpointKind::TailscaleServe,
            "https://macbook-pro.tail9a2f.ts.net/witness"
        )
        .is_ok());
        assert!(SyncEndpoint::parse(
            SyncEndpointKind::S3CompatibleHttps,
            "https://s3.us-west-2.amazonaws.com/witness-deltas"
        )
        .is_ok());
        assert!(SyncEndpoint::parse(
            SyncEndpointKind::StatelessHttpsRelay,
            "https://sync.example.com/v1/deltas"
        )
        .is_ok());

        for bad in [
            "ssh://git@github.com/nyfeblade/witnessdb",
            "git@mybox.ts.net:witness.db",
            "scp://user@host/path",
            "sftp://host/witness",
            "git+ssh://host/witness",
            "http://insecure.example.com/deltas",
            "https://user@host.example.com/deltas",
        ] {
            assert!(
                SyncEndpoint::parse(SyncEndpointKind::StatelessHttpsRelay, bad).is_err(),
                "expected '{}' to be rejected",
                bad
            );
        }
    }

    #[test]
    fn cosine_similarity_handles_aligned_orthogonal_and_degenerate_vectors() {
        assert!((cosine_similarity(&[1.0, 0.0], &[1.0, 0.0]) - 1.0).abs() < 1e-6);
        assert!(cosine_similarity(&[1.0, 0.0], &[0.0, 1.0]).abs() < 1e-6);
        assert_eq!(cosine_similarity(&[], &[]), 0.0);
        assert_eq!(cosine_similarity(&[1.0], &[1.0, 2.0]), 0.0);
    }
}
