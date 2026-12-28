//! Multi-Thread Concurrent MVCC Wrapper + Per-Session State for `RelationalDB`.
//!
//! Enables concurrent TCP connections (`pgwire` server) and multi-thread embedded workloads:
//! - Concurrent readers share read-locks on the immutable copy-on-write Prolly snapshots.
//! - Each session maintains its own branch selection, `schema_version` pin map (`v1`/`v2`/etc.),
//!   confidentiality `Clearance`, and active multi-statement OCC `Transaction`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};

use crate::model::Clearance;
use crate::relational::engine::{RelationalDB, Transaction};

#[derive(Clone)]
pub struct ConcurrentRelationalDB {
    inner: Arc<RwLock<RelationalDB>>,
}

pub struct SessionState {
    pub branch: String,
    pub schema_pins: HashMap<String, u32>,
    pub clearance: Clearance,
    pub active_tx: Option<Transaction>,
    pub tx_failed: bool,
}

impl Default for SessionState {
    fn default() -> Self {
        Self {
            branch: "main".to_string(),
            schema_pins: HashMap::new(),
            clearance: Clearance::admin(),
            active_tx: None,
            tx_failed: false,
        }
    }
}

impl ConcurrentRelationalDB {
    pub fn in_memory() -> Result<Self, String> {
        Ok(Self {
            inner: Arc::new(RwLock::new(RelationalDB::in_memory()?)),
        })
    }

    pub fn open_disk(dir: impl AsRef<Path>) -> Result<Self, String> {
        Ok(Self {
            inner: Arc::new(RwLock::new(RelationalDB::open_disk(dir)?)),
        })
    }

    pub fn from_db(db: RelationalDB) -> Self {
        Self {
            inner: Arc::new(RwLock::new(db)),
        }
    }

    pub fn read(&self) -> Result<RwLockReadGuard<'_, RelationalDB>, String> {
        self.inner.read().map_err(|_| "DB read lock poisoned".to_string())
    }

    pub fn write(&self) -> Result<RwLockWriteGuard<'_, RelationalDB>, String> {
        self.inner.write().map_err(|_| "DB write lock poisoned".to_string())
    }
}
