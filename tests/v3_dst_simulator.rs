//! WitnessDB v3 Deterministic Simulation Testing (DST) & Multi-Thread Concurrency Tests:
//! 1. 40-seed Deterministic Simulation Harness interleaving:
//!    - Random atomic ledger transfers (strict conservation `SUM(balance) == INITIAL_TOTAL`)
//!    - Persistent DBSP standing view + commit-time invariant validation
//!    - Bidirectional schema evolution (`v1 <-> v2`)
//!    - Branch forks + concurrent mutations + branch merges
//!    - Online mark-and-sweep Segment GC (`gc_compact`)
//!    - Fault injection: torn-tail garbage appended to active `.wal` AND active `.pack` segment
//!      AND corrupted `.idx` sidecars, followed by full cold reopen + Prolly `verify_integrity()`
//!      + exact DBSP view equivalence vs full scan!
//! 2. 8-thread concurrent OCC transfer stress test + 2 concurrent readers sharing one
//!    `ConcurrentRelationalDB`, asserting ZERO lost updates and exact balance conservation!

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use witnessdb::model::Clearance;
use witnessdb::relational::{
    Cell, ColType, ColumnDef, ColumnMergeLaw, ConcurrentRelationalDB, IvmAggKind, IvmInvariant,
    LensOp, OccError, RelationalDB, RowMeta, Scalar, WorldMode,
};

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "witnessdb_dst_{}_{}_{}",
        name,
        std::process::id(),
        nanos
    ));
    let _ = fs::remove_dir_all(&dir);
    dir
}

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn range(&mut self, max: u64) -> u64 {
        self.next_u64() % max.max(1)
    }
}

/// Inject torn-tail bytes into active WAL, active `.pack` segment, and/or corrupt `.idx` sidecars
/// to simulate power loss mid-write!
fn inject_disk_faults(dir: &Path, rng: &mut Rng) {
    // 1. Corrupt active WAL tail with torn partial frame
    let wal_path = dir.join("wal").join("active.wal");
    if wal_path.exists() && rng.range(2) == 0 {
        if let Ok(mut f) = OpenOptions::new().append(true).open(&wal_path) {
            let garbage = [0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x99, 0x42, 0x11];
            let _ = f.write_all(&garbage[..(3 + (rng.range(6) as usize))]);
            let _ = f.sync_all();
        }
    }

    // 2. Append torn frame to latest segment `.pack` AND optionally corrupt its `.idx`!
    let obj_dir = dir.join("objects");
    if let Ok(entries) = fs::read_dir(&obj_dir) {
        let mut packs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("pack"))
            .collect();
        packs.sort();
        if let Some(last_pack) = packs.last() {
            if rng.range(2) == 0 {
                if let Ok(mut f) = OpenOptions::new().append(true).open(last_pack) {
                    let torn = b"WDB1\x00\x00\x40\x00partial_torn_payload";
                    let _ = f.write_all(torn);
                    let _ = f.sync_all();
                }
            }
            // Occasionally corrupt the `.idx` file directly (SHA-256 footer must reject it & fall back!)
            let idx_path = last_pack.with_extension("idx");
            if idx_path.exists() && rng.range(3) == 0 {
                if let Ok(mut bytes) = fs::read(&idx_path) {
                    if let Some(b) = bytes.first_mut() {
                        *b ^= 0xFF;
                    }
                    let _ = fs::write(&idx_path, bytes);
                }
            }
        }
    }
}

fn verify_ledger_invariants(db: &RelationalDB, expected_total: i64, n_accounts: i64, seed: u64, step: usize) {
    // 1. Prolly Tree cryptographic integrity check on active branch
    let tree = db.store().repo().tree_for_branch("main").expect("tree");
    let integrity = tree.verify_integrity().expect("prolly integrity");
    assert!(
        integrity.total_keys > 0,
        "seed={} step={} empty prolly tree",
        seed,
        step
    );

    // 2. Exact conservation of money across all accounts
    let rows = db.scan_all_rows("ledger", None, Some("main")).expect("scan ledger");
    assert_eq!(
        rows.len() as i64,
        n_accounts,
        "seed={} step={} account count mismatch",
        seed,
        step
    );
    let mut scan_total = 0i64;
    let mut scan_by_bucket: std::collections::BTreeMap<i64, i64> = std::collections::BTreeMap::new();
    for (_, row) in &rows {
        let bal = match &row.cells[2] {
            Cell::Known(Scalar::Int64(v)) => *v,
            other => panic!("seed={} step={} unexpected balance cell {:?}", seed, step, other),
        };
        assert!(bal >= 0, "seed={} step={} negative balance {}", seed, step, bal);
        scan_total += bal;
        let bucket = match &row.cells[1] {
            Cell::Known(Scalar::Int64(b)) => *b,
            _ => 0,
        };
        *scan_by_bucket.entry(bucket).or_insert(0) += bal;
    }
    assert_eq!(
        scan_total, expected_total,
        "seed={} step={} conservation violated! got={} expected={}",
        seed, step, scan_total, expected_total
    );

    // 3. Standing DBSP GroupBy view MUST match full table scan to the exact cent!
    let ivm_groups = db
        .ivm
        .query_group_by("bucket_totals")
        .expect("bucket_totals DBSP view must exist after crash/reopen");
    for (b, expected_sum) in &scan_by_bucket {
        let g = ivm_groups
            .iter()
            .find(|g| g.group_key == Some(Scalar::Int64(*b)))
            .expect("bucket missing from DBSP view");
        assert!(
            (g.confirmed_sum - (*expected_sum as f64)).abs() < 1e-6,
            "seed={} step={} DBSP drift on bucket {}: ivm={} scan={}",
            seed,
            step,
            b,
            g.confirmed_sum,
            expected_sum
        );
    }
}

#[test]
fn deterministic_simulation_fault_injection_40_seeds() {
    const N_SEEDS: u64 = 40;
    const N_ACCOUNTS: i64 = 12;
    const INITIAL_PER_ACCT: i64 = 1_000;
    const TOTAL_MONEY: i64 = N_ACCOUNTS * INITIAL_PER_ACCT;

    for seed in 1..=N_SEEDS {
        let dir = temp_dir(&format!("seed_{}", seed));
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xA5A5_5A5A);

        let mut db = RelationalDB::open_disk(&dir).expect("open initial");
        db.create_table(
            "ledger",
            WorldMode::Closed,
            vec![
                ColumnDef::new("id", ColType::Int64),
                ColumnDef::new("bucket", ColType::Int64),
                ColumnDef::new("balance", ColType::Int64).with_merge_law(ColumnMergeLaw::CrdtCounter),
            ],
            0,
        )
        .expect("create ledger");

        let mut tx = db.begin_tx();
        for id in 0..N_ACCOUNTS {
            db.tx_put(
                &mut tx,
                "ledger",
                None,
                vec![
                    Cell::Known(Scalar::Int64(id)),
                    Cell::Known(Scalar::Int64(id % 3)),
                    Cell::Known(Scalar::Int64(INITIAL_PER_ACCT)),
                ],
                RowMeta::default(),
            )
            .expect("seed acct");
        }
        db.commit_tx(tx).expect("commit seed");
        db.create_group_by_view("bucket_totals", "ledger", "bucket", "balance", IvmAggKind::Sum)
            .expect("create dbsp view");
        db.add_invariant(IvmInvariant {
            name: "bucket_non_neg".into(),
            view_name: "bucket_totals".into(),
            min_sum: Some(0.0),
            max_sum: None,
            max_count: None,
        })
        .expect("add invariant");
        db.checkpoint().expect("initial checkpoint");

        let mut evolved = false;
        for step in 0..25usize {
            let op = rng.range(10);
            match op {
                0..=5 => {
                    // Random atomic transfer between two accounts
                    let from = rng.range(N_ACCOUNTS as u64) as i64;
                    let mut to = rng.range(N_ACCOUNTS as u64) as i64;
                    if to == from {
                        to = (to + 1) % N_ACCOUNTS;
                    }
                    let from_row = db
                        .get_row("ledger", &Scalar::Int64(from), Some(1), None, &Clearance::admin(), None)
                        .expect("get from")
                        .unwrap();
                    let to_row = db
                        .get_row("ledger", &Scalar::Int64(to), Some(1), None, &Clearance::admin(), None)
                        .expect("get to")
                        .unwrap();
                    let from_bal = match from_row.cells[2] {
                        Cell::Known(Scalar::Int64(v)) => v,
                        _ => 0,
                    };
                    let to_bal = match to_row.cells[2] {
                        Cell::Known(Scalar::Int64(v)) => v,
                        _ => 0,
                    };
                    if from_bal > 0 {
                        let amt = 1 + (rng.range(from_bal.min(200) as u64) as i64);
                        let mut tx = db.begin_tx();
                        let mut fcells = from_row.cells;
                        let mut tcells = to_row.cells;
                        fcells[2] = Cell::Known(Scalar::Int64(from_bal - amt));
                        tcells[2] = Cell::Known(Scalar::Int64(to_bal + amt));
                        db.tx_put(&mut tx, "ledger", Some(1), fcells, RowMeta::default())
                            .expect("put from");
                        db.tx_put(&mut tx, "ledger", Some(1), tcells, RowMeta::default())
                            .expect("put to");
                        db.commit_tx(tx).expect("commit transfer");
                    }
                }
                6 => {
                    // Checkpoint + Online Segment GC
                    db.checkpoint().expect("checkpoint");
                    let _ = db.gc_compact(false).expect("gc_compact");
                }
                7 => {
                    // Fork a scratch branch, run a conservation-preserving transfer on it, and merge back!
                    let bname = format!("sim_b_{}", step);
                    db.fork_branch(Some("main"), &bname).expect("fork");
                    db.checkout(&bname).expect("checkout branch");
                    let a = 0i64;
                    let b = 1i64;
                    let ra = db
                        .get_row("ledger", &Scalar::Int64(a), Some(1), None, &Clearance::admin(), None)
                        .expect("ga")
                        .unwrap();
                    let rb = db
                        .get_row("ledger", &Scalar::Int64(b), Some(1), None, &Clearance::admin(), None)
                        .expect("gb")
                        .unwrap();
                    let ba = match ra.cells[2] {
                        Cell::Known(Scalar::Int64(v)) => v,
                        _ => 0,
                    };
                    let bb = match rb.cells[2] {
                        Cell::Known(Scalar::Int64(v)) => v,
                        _ => 0,
                    };
                    if ba >= 10 {
                        let mut tx = db.begin_tx();
                        let mut ca = ra.cells;
                        let mut cb = rb.cells;
                        ca[2] = Cell::Known(Scalar::Int64(ba - 10));
                        cb[2] = Cell::Known(Scalar::Int64(bb + 10));
                        db.tx_put(&mut tx, "ledger", Some(1), ca, RowMeta::default()).unwrap();
                        db.tx_put(&mut tx, "ledger", Some(1), cb, RowMeta::default()).unwrap();
                        db.commit_tx(tx).unwrap();
                    }
                    db.checkout("main").expect("checkout main");
                    db.merge_branch(&bname, Some("main")).expect("merge branch");
                }
                8 => {
                    // One-time bidirectional O(1) schema evolution (AddColumn) while transfers keep using v1!
                    if !evolved {
                        db.evolve_schema(
                            "ledger",
                            LensOp::AddColumn {
                                col: ColumnDef::new("tag", ColType::Text),
                                default: Cell::Known(Scalar::Text("active".into())),
                            },
                        )
                        .expect("evolve schema");
                        evolved = true;
                    }
                }
                _ => {
                    // Simulated CRASH + FAULT INJECTION + COLD REOPEN!
                    // Ensure durability boundary then inject torn tails & `.idx` bit-flips!
                    db.store_mut().wal_sync_on_commit = true;
                    db.checkpoint().expect("pre-crash checkpoint");
                    drop(db);
                    inject_disk_faults(&dir, &mut rng);
                    db = RelationalDB::open_disk(&dir)
                        .unwrap_or_else(|e| panic!("seed={} step={} reopen failed: {}", seed, step, e));
                    verify_ledger_invariants(&db, TOTAL_MONEY, N_ACCOUNTS, seed, step);
                }
            }
        }

        // Final crash-recovery & full invariant verification per seed
        db.checkpoint().expect("final checkpoint");
        drop(db);
        inject_disk_faults(&dir, &mut rng);
        let reopened = RelationalDB::open_disk(&dir).expect("final reopen");
        verify_ledger_invariants(&reopened, TOTAL_MONEY, N_ACCOUNTS, seed, 999);
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn multi_thread_8_workers_concurrent_occ_ledger_conservation() {
    const N_ACCOUNTS: i64 = 10;
    const INITIAL_BAL: i64 = 1_000;
    const EXPECTED_TOTAL: i64 = N_ACCOUNTS * INITIAL_BAL;
    const WORKERS: usize = 8;
    const TRANSFERS_PER_WORKER: usize = 40;

    let db = ConcurrentRelationalDB::in_memory().expect("open concurrent db");
    {
        let mut g = db.write().unwrap();
        g.create_table(
            "accts",
            WorldMode::Closed,
            vec![
                ColumnDef::new("id", ColType::Int64),
                ColumnDef::new("bal", ColType::Int64),
            ],
            0,
        )
        .unwrap();
        let mut tx = g.begin_tx();
        for i in 0..N_ACCOUNTS {
            g.tx_put(
                &mut tx,
                "accts",
                None,
                vec![
                    Cell::Known(Scalar::Int64(i)),
                    Cell::Known(Scalar::Int64(INITIAL_BAL)),
                ],
                RowMeta::default(),
            )
            .unwrap();
        }
        g.commit_tx(tx).unwrap();
    }

    let done = Arc::new(AtomicBool::new(false));
    let conflicts = Arc::new(AtomicUsize::new(0));
    let committed = Arc::new(AtomicUsize::new(0));

    // Spawn 2 concurrent reader threads verifying conservation on every snapshot!
    let mut reader_handles = Vec::new();
    for _ in 0..2 {
        let rdb = db.clone();
        let rdone = done.clone();
        reader_handles.push(thread::spawn(move || {
            let mut checks = 0usize;
            while !rdone.load(Ordering::Relaxed) {
                let g = rdb.read().unwrap();
                let rows = g.scan_all_rows("accts", None, None).unwrap();
                let sum: i64 = rows
                    .iter()
                    .map(|(_, r)| match r.cells[1] {
                        Cell::Known(Scalar::Int64(v)) => v,
                        _ => 0,
                    })
                    .sum();
                assert_eq!(
                    sum, EXPECTED_TOTAL,
                    "concurrent reader observed torn/non-serializable total: {}",
                    sum
                );
                checks += 1;
                drop(g);
                thread::yield_now();
            }
            checks
        }));
    }

    // Spawn 8 concurrent OCC writer threads executing read -> compute -> commit loops!
    let mut writer_handles = Vec::new();
    for wid in 0..WORKERS {
        let wdb = db.clone();
        let wconf = conflicts.clone();
        let wcomm = committed.clone();
        writer_handles.push(thread::spawn(move || {
            let mut rng = Rng((wid as u64 + 1).wrapping_mul(0x517cc1b727220a95));
            for _ in 0..TRANSFERS_PER_WORKER {
                loop {
                    let from = rng.range(N_ACCOUNTS as u64) as i64;
                    let mut to = rng.range(N_ACCOUNTS as u64) as i64;
                    if to == from {
                        to = (to + 1) % N_ACCOUNTS;
                    }

                    // Phase 1: Snapshot read under shared RwLock::read() (releases lock before write!)
                    let (mut tx, from_bal, to_bal) = {
                        let g = wdb.read().unwrap();
                        let mut tx = g.begin_tx();
                        let fr = g
                            .tx_get(&mut tx, "accts", &Scalar::Int64(from), None)
                            .unwrap()
                            .unwrap();
                        let tr = g
                            .tx_get(&mut tx, "accts", &Scalar::Int64(to), None)
                            .unwrap()
                            .unwrap();
                        let fb = match fr.cells[1] {
                            Cell::Known(Scalar::Int64(v)) => v,
                            _ => 0,
                        };
                        let tb = match tr.cells[1] {
                            Cell::Known(Scalar::Int64(v)) => v,
                            _ => 0,
                        };
                        (tx, fb, tb)
                    };

                    if from_bal < 10 {
                        continue;
                    }
                    let amt = 1 + (rng.range(from_bal.min(50) as u64) as i64);

                    // Stage writes on the local OCC transaction
                    {
                        let g = wdb.read().unwrap();
                        g.tx_put(
                            &mut tx,
                            "accts",
                            None,
                            vec![
                                Cell::Known(Scalar::Int64(from)),
                                Cell::Known(Scalar::Int64(from_bal - amt)),
                            ],
                            RowMeta::default(),
                        )
                        .unwrap();
                        g.tx_put(
                            &mut tx,
                            "accts",
                            None,
                            vec![
                                Cell::Known(Scalar::Int64(to)),
                                Cell::Known(Scalar::Int64(to_bal + amt)),
                            ],
                            RowMeta::default(),
                        )
                        .unwrap();
                    }

                    // Phase 2: Validate read_set & commit under write lock; retry on OCC conflict!
                    let res = {
                        let mut g = wdb.write().unwrap();
                        g.commit_tx(tx)
                    };
                    match res {
                        Ok(_) => {
                            wcomm.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(OccError::SerializationConflict { .. }) => {
                            wconf.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Err(other) => panic!("unexpected OCC error: {:?}", other),
                    }
                }
            }
        }));
    }

    for h in writer_handles {
        h.join().expect("writer panicked");
    }
    done.store(true, Ordering::Relaxed);
    let mut total_reader_checks = 0usize;
    for h in reader_handles {
        total_reader_checks += h.join().expect("reader panicked");
    }

    assert_eq!(committed.load(Ordering::Relaxed), WORKERS * TRANSFERS_PER_WORKER);
    assert!(total_reader_checks > 0);

    // Final exact conservation check!
    let g = db.read().unwrap();
    let rows = g.scan_all_rows("accts", None, None).unwrap();
    let final_sum: i64 = rows
        .iter()
        .map(|(_, r)| match r.cells[1] {
            Cell::Known(Scalar::Int64(v)) => v,
            _ => 0,
        })
        .sum();
    assert_eq!(
        final_sum, EXPECTED_TOTAL,
        "lost updates detected! final_sum={} expected={} (conflicts retried={})",
        final_sum,
        EXPECTED_TOTAL,
        conflicts.load(Ordering::Relaxed)
    );
}
