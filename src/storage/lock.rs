//! Pure-Rust Cross-Process + Intra-Process Advisory File Locking (`<db_dir>/LOCK`).
//!
//! Prevents silent lost updates and packfile offset collisions when multiple independent OS
//! processes (e.g., concurrent `witness mcp` agent sessions, `witness sync` Git hooks, and
//! `witness sql` CLI invocations) open the same on-disk `.witnessdb` directory simultaneously.
//!
//! Combines:
//! 1. An intra-process `(Mutex, Condvar)` RW lock keyed by canonical lock path (so multiple
//!    threads in one process opening the same DB path coordinate cleanly).
//! 2. OS-level POSIX `flock(2)` (`LOCK_SH` for readers, `LOCK_EX` for writers) across separate
//!    OS processes (zero external crates).

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Condvar, Mutex, OnceLock};

#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

#[cfg(unix)]
const LOCK_SH: i32 = 1;
#[cfg(unix)]
const LOCK_EX: i32 = 2;
#[cfg(unix)]
const LOCK_UN: i32 = 8;

#[derive(Default)]
struct InProcState {
    readers: usize,
    writer: bool,
}

struct InProcLockTable {
    map: Mutex<HashMap<PathBuf, InProcState>>,
    cv: Condvar,
}

static LOCK_TABLE: OnceLock<InProcLockTable> = OnceLock::new();

fn table() -> &'static InProcLockTable {
    LOCK_TABLE.get_or_init(|| InProcLockTable {
        map: Mutex::new(HashMap::new()),
        cv: Condvar::new(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LockMode {
    Shared,
    Exclusive,
}

/// RAII guard holding BOTH the process-local RW lock and the OS-level `flock(2)` lock.
/// Releasing (dropping) unlocks the OS file descriptor first, then notifies waiting threads.
pub struct DbFileLock {
    key: PathBuf,
    mode: LockMode,
    file: Option<File>,
}

impl DbFileLock {
    /// Acquire a shared (reader) lock across threads and OS processes on `<db_dir>/LOCK`.
    pub fn shared(db_dir: &Path) -> Result<Self, String> {
        Self::acquire(db_dir, LockMode::Shared)
    }

    /// Acquire an exclusive (writer) lock across threads and OS processes on `<db_dir>/LOCK`.
    pub fn exclusive(db_dir: &Path) -> Result<Self, String> {
        Self::acquire(db_dir, LockMode::Exclusive)
    }

    fn acquire(db_dir: &Path, mode: LockMode) -> Result<Self, String> {
        fs::create_dir_all(db_dir)
            .map_err(|e| format!("failed to ensure db dir {:?} for lock: {}", db_dir, e))?;
        let lock_path = db_dir.join("LOCK");
        let canonical_dir = fs::canonicalize(db_dir).unwrap_or_else(|_| db_dir.to_path_buf());
        let key = canonical_dir.join("LOCK");

        // 1. Acquire process-local RW coordination first (blocks sibling threads cleanly).
        {
            let t = table();
            let mut map = t.map.lock().map_err(|_| "lock table poisoned")?;
            loop {
                let st = map.entry(key.clone()).or_default();
                let ok = match mode {
                    LockMode::Shared => !st.writer,
                    LockMode::Exclusive => !st.writer && st.readers == 0,
                };
                if ok {
                    match mode {
                        LockMode::Shared => st.readers += 1,
                        LockMode::Exclusive => st.writer = true,
                    }
                    break;
                }
                map = t.cv.wait(map).map_err(|_| "lock table poisoned")?;
            }
        }

        // 2. Open the lock file and acquire OS-level POSIX `flock(2)`.
        let file = match OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&lock_path)
        {
            Ok(f) => f,
            Err(e) => {
                release_in_proc(&key, mode);
                return Err(format!("failed to open lock file {:?}: {}", lock_path, e));
            }
        };

        if let Err(e) = os_flock(&file, mode) {
            release_in_proc(&key, mode);
            return Err(format!("failed to acquire OS flock on {:?}: {}", lock_path, e));
        }

        Ok(Self {
            key,
            mode,
            file: Some(file),
        })
    }
}

impl Drop for DbFileLock {
    fn drop(&mut self) {
        if let Some(f) = self.file.take() {
            os_funlock(&f);
            drop(f);
        }
        release_in_proc(&self.key, self.mode);
    }
}

fn release_in_proc(key: &Path, mode: LockMode) {
    let t = table();
    if let Ok(mut map) = t.map.lock() {
        if let Some(st) = map.get_mut(key) {
            match mode {
                LockMode::Shared => st.readers = st.readers.saturating_sub(1),
                LockMode::Exclusive => st.writer = false,
            }
            if st.readers == 0 && !st.writer {
                map.remove(key);
            }
        }
        t.cv.notify_all();
    }
}

#[cfg(unix)]
fn os_flock(file: &File, mode: LockMode) -> Result<(), String> {
    let op = match mode {
        LockMode::Shared => LOCK_SH,
        LockMode::Exclusive => LOCK_EX,
    };
    let fd = file.as_raw_fd();
    loop {
        let rc = unsafe { flock(fd, op) };
        if rc == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err.to_string());
    }
}

#[cfg(unix)]
fn os_funlock(file: &File) {
    let fd = file.as_raw_fd();
    let _ = unsafe { flock(fd, LOCK_UN) };
}

#[cfg(not(unix))]
fn os_flock(_file: &File, _mode: LockMode) -> Result<(), String> {
    Ok(())
}

#[cfg(not(unix))]
fn os_funlock(_file: &File) {}
