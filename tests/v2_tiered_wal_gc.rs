//! Real OS `kill -9` (SIGKILL) WAL Replay Durability + Torn WAL Tail Recovery +
//! Online Mark-and-Sweep Segment GC Compaction Tests.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use witnessdb::hash::ContentHash;
use witnessdb::storage::TieredStore;

fn bin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_witness"))
}

fn parse_wal_acked(log_path: &PathBuf) -> Vec<u64> {
    let Ok(text) = fs::read_to_string(log_path) else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|l| l.strip_prefix("WAL_COMMITTED "))
        .filter_map(|s| s.trim().parse::<u64>().ok())
        .collect()
}

#[test]
fn real_sigkill_wal_replay_durability_12_cycles() {
    let base = std::env::temp_dir().join(format!("witnessdb_wal_sigkill_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();
    let db_dir = base.join("db");
    let log_file = base.join("wal_ack.log");

    let _ = TieredStore::open_disk(&db_dir).unwrap();
    let mut prev_acked = 0usize;
    let mut rng: u64 = 0xfeed_1234_abcd;

    for cycle in 1..=12 {
        let mut child = Command::new(bin_path())
            .arg("--db")
            .arg(&db_dir)
            .arg("_wal-crash-hammer")
            .arg(&log_file)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("failed to spawn _wal-crash-hammer");
        let pid = child.id();

        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) {
            let cur = parse_wal_acked(&log_file).len();
            if cur >= prev_acked + 3 {
                break;
            }
            thread::sleep(Duration::from_millis(2));
        }
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        thread::sleep(Duration::from_millis((rng % 15) + 1));

        let ks = Command::new("/bin/kill")
            .arg("-9")
            .arg(pid.to_string())
            .status()
            .unwrap();
        assert!(ks.success());
        let exit = child.wait().unwrap();
        assert_eq!(exit.signal(), Some(9), "expected SIGKILL on cycle {}", cycle);

        // Reopen TieredStore -> must cleanly replay WAL + recover Prolly base with zero data loss!
        let recovered = TieredStore::open_disk(&db_dir)
            .unwrap_or_else(|e| panic!("TieredStore reopen failed after SIGKILL cycle {}: {}", cycle, e));
        let acked = parse_wal_acked(&log_file);
        prev_acked = acked.len();

        // Verify EVERY acknowledged WAL commit's keys are present (whether still in replayed WAL or checkpointed!)
        for &seq in &acked {
            for j in 0..5u64 {
                let k = format!("wal_k/{:06}_{}", seq, j).into_bytes();
                let expected = format!("wal_v_{}_{}", seq, j).into_bytes();
                let got = recovered.get(&k, None).unwrap();
                assert_eq!(
                    got.as_deref(),
                    Some(expected.as_slice()),
                    "WAL DURABILITY LOSS on cycle={} seq={} j={}",
                    cycle,
                    seq,
                    j
                );
            }
        }
        // Base Prolly checkpoint must also be 100% cryptographically intact!
        recovered
            .repo()
            .tree_for_branch("main")
            .unwrap()
            .verify_integrity()
            .unwrap();
    }

    assert!(
        prev_acked >= 36,
        "expected >= 36 durable WAL batches across 12 SIGKILL cycles, got {}",
        prev_acked
    );
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn deterministic_torn_wal_tail_and_bitflip_recovery() {
    let dir = std::env::temp_dir().join(format!("witnessdb_torn_wal_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    {
        let mut s = TieredStore::open_disk(&dir).unwrap();
        s.flush_threshold = 10_000; // keep writes in WAL without checkpointing yet
        let mut b = BTreeMap::new();
        b.insert(b"k1".to_vec(), Some(b"v1".to_vec()));
        b.insert(b"k2".to_vec(), Some(b"v2".to_vec()));
        s.apply_batch(&b, "t", "wal_only").unwrap();
    }

    let wal_path = dir.join("wal/main.wal");
    // Append a valid-length frame whose payload has a flipped byte (SHA-256 mismatch!)
    {
        let mut f = OpenOptions::new().append(true).open(&wal_path).unwrap();
        let payload = b"corrupted_wal_payload_bytes";
        let mut hdr = [0u8; 48];
        hdr[0..4].copy_from_slice(b"WWAL");
        hdr[4..12].copy_from_slice(&99u64.to_be_bytes());
        hdr[12..16].copy_from_slice(&(payload.len() as u32).to_be_bytes());
        hdr[16..48].copy_from_slice(&ContentHash::of(payload).0);
        f.write_all(&hdr).unwrap();
        let mut bad = payload.to_vec();
        bad[3] ^= 0xAA;
        f.write_all(&bad).unwrap();
        f.sync_all().unwrap();
    }

    let mut reopened = TieredStore::open_disk(&dir).unwrap();
    assert_eq!(reopened.last_wal_replay.frames_replayed, 1);
    assert_eq!(
        reopened.last_wal_replay.truncated_tail_bytes,
        (48 + b"corrupted_wal_payload_bytes".len()) as u64
    );
    assert_eq!(reopened.get(b"k1", None).unwrap(), Some(b"v1".to_vec()));
    assert_eq!(reopened.get(b"k2", None).unwrap(), Some(b"v2".to_vec()));

    // Checkpoint recovered WAL into Prolly and confirm WAL resets to 0 bytes!
    reopened.checkpoint(None, "t", "flush_recovered").unwrap();
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
    assert_eq!(reopened.get(b"k1", None).unwrap(), Some(b"v1".to_vec()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn online_mark_and_sweep_segment_gc_reclaims_disk_and_preserves_integrity() {
    let dir = std::env::temp_dir().join(format!("witnessdb_gc_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let final_root;
    {
        let mut s = TieredStore::open_disk(&dir).unwrap();
        s.wal_sync_on_commit = false;
        // 20 rounds overwriting the same 1,000 keys -> 19x dead historical garbage!
        for round in 0..20u32 {
            let mut b = BTreeMap::new();
            for i in 0..1_000u32 {
                b.insert(
                    format!("k/{:05}", i).into_bytes(),
                    Some(format!("round-{:02}-value-{:05}-extra-bytes-to-grow-pack", round, i).into_bytes()),
                );
            }
            s.apply_batch(&b, "gc", "churn").unwrap();
            s.checkpoint(None, "gc", "cp").unwrap();
        }
        let stats = s.gc_compact(false).unwrap();
        assert!(
            stats.bytes_reclaimed * 100 / stats.bytes_before >= 75,
            "expected >= 75% space reclaimed after 20x overwrite churn, got {} -> {} bytes",
            stats.bytes_before,
            stats.bytes_after
        );
        assert!(stats.reclaimed_objects > 0);
        final_root = s.repo().tree_for_branch("main").unwrap().root_hash();
    }

    // Cold reopen after GC and verify 100% integrity & exact latest values!
    let reopened = TieredStore::open_disk(&dir).unwrap();
    let tree = reopened.repo().tree_for_branch("main").unwrap();
    assert_eq!(tree.root_hash(), final_root);
    let integrity = tree.verify_integrity().unwrap();
    assert_eq!(integrity.total_keys, 1_000);
    assert_eq!(
        reopened.get(b"k/00500", None).unwrap(),
        Some(b"round-19-value-00500-extra-bytes-to-grow-pack".to_vec())
    );

    let _ = fs::remove_dir_all(&dir);
}
