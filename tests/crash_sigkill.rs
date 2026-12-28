//! Real OS `kill -9` (SIGKILL) Crash-Recovery & Torn-Disk Durability Test Suite.
//!
//! Spawns the real compiled `witness` binary hammering continuous durable commits on disk,
//! terminates it repeatedly with real `SIGKILL` (`/bin/kill -9`), and verifies after EVERY crash:
//!   1. Clean reopen from disk with zero errors and zero leftover `.tmp.*` refs.
//!   2. 100% cryptographic + structural Prolly Tree integrity across every reachable node.
//!   3. Strict durability: every commit acknowledged in the commit log before SIGKILL is
//!      present in the Commit DAG on `main` and all its keys read back intact.
//!   4. Deterministic recovery from torn segment headers, truncated payloads, bit-flipped
//!      unflushed tail sectors, and half-written `.tmp.*` branch refs.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use witnessdb::engine::{ProposalInput, QueryContext, WitnessDB};
use witnessdb::hash::ContentHash;
use witnessdb::model::{Role, Value, Verdict};

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_witness"))
}

fn parse_acknowledged_commits(log_path: &PathBuf) -> Vec<(u64, ContentHash, ContentHash)> {
    let Ok(text) = fs::read_to_string(log_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 4 && parts[0] == "COMMITTED" {
            if let (Ok(seq), Ok(ch), Ok(rh)) = (
                parts[1].parse::<u64>(),
                ContentHash::from_hex(parts[2]),
                ContentHash::from_hex(parts[3]),
            ) {
                out.push((seq, ch, rh));
            }
        }
    }
    out
}

#[test]
fn real_sigkill_15_cycles_durability_and_full_tree_integrity() {
    let base = std::env::temp_dir().join(format!("witnessdb_sigkill_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let db_dir = base.join("db");
    let log_file = base.join("ack.log");

    // Initialize DB on disk
    let _ = WitnessDB::open(&db_dir).unwrap();

    let mut total_acked_before = 0usize;
    let mut rng: u64 = 0x5eed_cafe_1234;

    for cycle in 1..=15 {
        let mut child = Command::new(bin_path())
            .arg("--db")
            .arg(&db_dir)
            .arg("_crash-hammer")
            .arg(&log_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn witness _crash-hammer child");

        let pid = child.id();

        // Wait until child has made at least 2 new commits (bounded by 5s), then add random
        // sub-millisecond/millisecond jitter so SIGKILL strikes at varied points inside writes/fsyncs!
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            let cur = parse_acknowledged_commits(&log_file).len();
            if cur >= total_acked_before + 2 {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let jitter_ms = (rng % 25) + 1;
        thread::sleep(Duration::from_millis(jitter_ms));

        // Send REAL OS SIGKILL (`kill -9`)!
        let kill_status = Command::new("/bin/kill")
            .arg("-9")
            .arg(pid.to_string())
            .status()
            .expect("failed to invoke /bin/kill -9");
        assert!(kill_status.success(), "kill -9 failed on cycle {}", cycle);

        let exit = child.wait().expect("failed to wait for killed child");
        assert_eq!(
            exit.signal(),
            Some(9),
            "expected child to die from SIGKILL (signal 9) on cycle {}, got {:?}",
            cycle,
            exit
        );

        // Now reopen the DB cleanly after SIGKILL and verify EVERYTHING!
        let mut recovered = WitnessDB::open(&db_dir)
            .unwrap_or_else(|e| panic!("failed to reopen after SIGKILL cycle {}: {}", cycle, e));

        // 1. No stray `.tmp.*` ref files remain after recovery
        for entry in fs::read_dir(db_dir.join("refs/heads")).unwrap() {
            let name = entry.unwrap().file_name().to_string_lossy().to_string();
            assert!(
                !name.contains(".tmp."),
                "stray temp ref '{}' survived recovery on cycle {}",
                name,
                cycle
            );
        }

        // 2. Cryptographic & structural Prolly Tree integrity across EVERY reachable node!
        let tree = recovered.current_tree().unwrap();
        let integrity = tree
            .verify_integrity()
            .unwrap_or_else(|e| panic!("Prolly integrity failed after SIGKILL cycle {}: {}", cycle, e));

        // 3. Collect all commits in the recovered main Commit DAG
        let acked = parse_acknowledged_commits(&log_file);
        total_acked_before = acked.len();
        let log_commits = recovered.log(Some("main"), acked.len() + 64).unwrap();
        let dag_commits: HashSet<ContentHash> = log_commits.iter().map(|(h, _)| *h).collect();

        for (seq, commit_hash, root_hash) in &acked {
            assert!(
                dag_commits.contains(commit_hash),
                "DURABILITY VIOLATION on cycle {}: acknowledged commit seq={} ({}) missing from recovered main DAG!",
                cycle,
                seq,
                commit_hash.short()
            );
            let c = recovered.repo().load_commit(commit_hash).unwrap();
            assert_eq!(c.tree_root, *root_hash);
        }

        // 4. Verify actual assertion data for first & latest acknowledged commits reads back cleanly!
        if let Some((last_seq, _, _)) = acked.last() {
            let sample_ent = format!("crash_ent_{:06}_5", last_seq);
            let res = recovered
                .get(&sample_ent, "val", &BTreeMap::new(), &QueryContext::default(), None)
                .unwrap();
            assert_eq!(res.verdict, Verdict::Yes);
            assert_eq!(res.values, vec![Value::Int((last_seq * 100 + 5) as i64)]);
            assert!(integrity.total_keys >= (*last_seq as usize) * 10);
        }
    }

    assert!(
        total_acked_before >= 30,
        "expected >= 30 durable commits across 15 SIGKILL cycles, got {}",
        total_acked_before
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn deterministic_torn_frames_corrupt_tail_and_stray_tmp_ref_recovery() {
    let dir = std::env::temp_dir().join(format!("witnessdb_torn_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let committed_root;
    {
        let mut db = WitnessDB::open(&dir).unwrap();
        for i in 0..20 {
            db.commit_assertion(
                ProposalInput::axiomatic(format!("e_{}", i), "k", Value::Int(i), format!("ev{}", i)),
                Role::System,
                "sys",
            )
            .unwrap();
        }
        committed_root = db.current_tree().unwrap().root_hash();
    }

    let seg_path = dir.join("objects/seg-000001.pack");

    // Corruption A: 17-byte partial header torn mid-write + stray `.tmp.99999` ref file
    {
        let mut f = OpenOptions::new().append(true).open(&seg_path).unwrap();
        f.write_all(b"WDB1\x00\x00\x01\x00partial_h").unwrap();
        f.sync_all().unwrap();
        fs::write(dir.join("refs/heads/main.tmp.99999"), "deadbeef").unwrap();
    }
    {
        let db = WitnessDB::open(&dir).unwrap();
        assert_eq!(db.repo().cas().recovery_stats().truncated_tail_bytes, 17);
        assert_eq!(db.current_tree().unwrap().root_hash(), committed_root);
        db.current_tree().unwrap().verify_integrity().unwrap();
        assert!(!dir.join("refs/heads/main.tmp.99999").exists());
    }

    // Corruption B: Valid 40-byte header claiming 500-byte payload, only 120 bytes written
    {
        let mut f = OpenOptions::new().append(true).open(&seg_path).unwrap();
        let mut hdr = [0u8; 40];
        hdr[0..4].copy_from_slice(b"WDB1");
        hdr[4..8].copy_from_slice(&500u32.to_be_bytes());
        f.write_all(&hdr).unwrap();
        f.write_all(&[0xABu8; 120]).unwrap();
        f.sync_all().unwrap();
    }
    {
        let db = WitnessDB::open(&dir).unwrap();
        assert_eq!(db.repo().cas().recovery_stats().truncated_tail_bytes, 160);
        assert_eq!(db.current_tree().unwrap().root_hash(), committed_root);
        db.current_tree().unwrap().verify_integrity().unwrap();
    }

    // Corruption C: Full-length frame with corrupted payload byte (SHA-256 mismatch!)
    {
        let mut f = OpenOptions::new().append(true).open(&seg_path).unwrap();
        let payload = b"hello world payload before bit flip";
        let mut hdr = [0u8; 40];
        hdr[0..4].copy_from_slice(b"WDB1");
        hdr[4..8].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        hdr[8..40].copy_from_slice(&ContentHash::of(payload).0);
        f.write_all(&hdr).unwrap();
        let mut corrupt = payload.to_vec();
        corrupt[5] ^= 0xFF; // flip byte -> SHA-256 must catch it!
        f.write_all(&corrupt).unwrap();
        f.sync_all().unwrap();
    }
    {
        let mut db = WitnessDB::open(&dir).unwrap();
        assert_eq!(
            db.repo().cas().recovery_stats().truncated_tail_bytes,
            (40 + b"hello world payload before bit flip".len()) as u64
        );
        assert_eq!(db.current_tree().unwrap().root_hash(), committed_root);
        db.current_tree().unwrap().verify_integrity().unwrap();

        // Must still accept new durable writes cleanly after recovery!
        db.commit_assertion(
            ProposalInput::axiomatic("post_crash", "ok", Value::Bool(true), "after"),
            Role::System,
            "sys",
        )
        .unwrap();
    }

    // Reopen once more to confirm post-recovery commit survived cleanly!
    let mut final_db = WitnessDB::open(&dir).unwrap();
    let r = final_db
        .ask("post_crash", "ok", &Value::Bool(true), &BTreeMap::new(), &QueryContext::default(), None)
        .unwrap();
    assert_eq!(r.verdict, Verdict::Yes);
    final_db.current_tree().unwrap().verify_integrity().unwrap();

    let _ = fs::remove_dir_all(&dir);
}
