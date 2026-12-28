//! Storage tests: Prolly Tree history independence, O(1) branching, O(changed) Merkle diff,
//! crash-safe on-disk persistence, and content-addressed peer delta sync.

use std::collections::BTreeMap;
use std::fs;

use witnessdb::engine::{ProposalInput, QueryContext, WitnessDB};
use witnessdb::model::{Role, Value, Verdict};
use witnessdb::storage::{CasStore, ProllyTree};

#[test]
fn prolly_tree_strictly_history_independent_with_puts_and_deletes() {
    let n = 1500usize;
    let cas1 = CasStore::in_memory();
    let mut all = BTreeMap::new();
    for i in 0..n {
        if i % 5 != 0 {
            all.insert(
                format!("key/{:06}", i).into_bytes(),
                Some(format!("val-{:06}", i).into_bytes()),
            );
        }
    }
    let tree_direct = ProllyTree::empty(cas1).apply_batch(&all).unwrap();

    // Build tree 2 by inserting ALL n keys in shuffled order, then deleting every i % 5 == 0 in reverse!
    let cas2 = CasStore::in_memory();
    let mut tree_mut = ProllyTree::empty(cas2);
    let mut order: Vec<usize> = (0..n).collect();
    let mut rng: u64 = 0x1234_5678_9abc_def0;
    for i in (1..order.len()).rev() {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let j = (rng as usize) % (i + 1);
        order.swap(i, j);
    }
    for chunk in order.chunks(73) {
        let mut batch = BTreeMap::new();
        for &i in chunk {
            batch.insert(
                format!("key/{:06}", i).into_bytes(),
                Some(format!("val-{:06}", i).into_bytes()),
            );
        }
        tree_mut = tree_mut.apply_batch(&batch).unwrap();
    }
    for chunk in (0..n).filter(|i| i % 5 == 0).rev().collect::<Vec<_>>().chunks(37) {
        let mut batch = BTreeMap::new();
        for &i in chunk {
            batch.insert(format!("key/{:06}", i).into_bytes(), None);
        }
        tree_mut = tree_mut.apply_batch(&batch).unwrap();
    }

    assert_eq!(
        tree_direct.root_hash(),
        tree_mut.root_hash(),
        "Prolly tree root SHA-256 must be identical regardless of insert/delete history"
    );
    assert_eq!(tree_mut.iter_all().unwrap().len(), n - (n / 5));
    assert_eq!(
        tree_mut.get(b"key/000001").unwrap(),
        Some(b"val-000001".to_vec())
    );
    assert_eq!(tree_mut.get(b"key/000005").unwrap(), None);
}

#[test]
fn prolly_merkle_diff_skips_unchanged_subtrees() {
    let cas = CasStore::in_memory();
    let mut batch = BTreeMap::new();
    for i in 0..4000usize {
        batch.insert(
            format!("row/{:06}", i).into_bytes(),
            Some(format!("payload-{:06}", i).into_bytes()),
        );
    }
    let t1 = ProllyTree::empty(cas.clone()).apply_batch(&batch).unwrap();
    let mut edits = BTreeMap::new();
    edits.insert(b"row/000042".to_vec(), Some(b"changed-42".to_vec()));
    edits.insert(b"row/002500".to_vec(), None);
    edits.insert(b"row/009999".to_vec(), Some(b"added-9999".to_vec()));
    let t2 = t1.apply_batch(&edits).unwrap();

    cas.reset_io_counters();
    let diff = t1.diff(&t2).unwrap();
    let reads = cas.stats().reads;

    assert_eq!(diff.len(), 3);
    // Out of ~250+ leaf chunks, skipping identical subtrees should read far fewer nodes than a full scan!
    assert!(
        reads < 80,
        "expected O(changed) Merkle diff to skip untouched subtrees, read {} nodes",
        reads
    );
}

#[test]
fn on_disk_persistence_and_peer_delta_sync() {
    let dir = std::env::temp_dir().join(format!("witnessdb_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);

    let root_before_reopen;
    {
        let mut db = WitnessDB::open(&dir).unwrap();
        db.commit_assertion(
            ProposalInput::axiomatic("server_a", "region", Value::Str("us-west-2".into()), "e1"),
            Role::System,
            "ops",
        )
        .unwrap();
        db.fork_branch(Some("main"), "canary").unwrap();
        db.checkout("canary").unwrap();
        db.commit_assertion(
            ProposalInput::axiomatic("server_a", "canary_flag", Value::Bool(true), "e2"),
            Role::System,
            "ops",
        )
        .unwrap();
        db.checkout("main").unwrap();
        root_before_reopen = db.current_tree().unwrap().root_hash();
    }

    // Reopen from disk and verify state + branch isolation!
    let mut reopened = WitnessDB::open(&dir).unwrap();
    assert_eq!(reopened.current_tree().unwrap().root_hash(), root_before_reopen);
    let r_main = reopened
        .get("server_a", "region", &BTreeMap::new(), &QueryContext::default(), Some("main"))
        .unwrap();
    assert_eq!(r_main.verdict, Verdict::Yes);
    assert_eq!(r_main.values, vec![Value::Str("us-west-2".into())]);

    let r_canary_flag_on_main = reopened
        .ask(
            "server_a",
            "canary_flag",
            &Value::Bool(true),
            &BTreeMap::new(),
            &QueryContext::default(),
            Some("main"),
        )
        .unwrap();
    assert_eq!(r_canary_flag_on_main.verdict, Verdict::NotStated);

    let r_canary = reopened
        .ask(
            "server_a",
            "canary_flag",
            &Value::Bool(true),
            &BTreeMap::new(),
            &QueryContext::default(),
            Some("canary"),
        )
        .unwrap();
    assert_eq!(r_canary.verdict, Verdict::Yes);

    // Local-first peer delta sync from reopened -> brand-new in-memory peer!
    let mut peer = WitnessDB::in_memory().unwrap();
    let bundle1 = reopened.export_delta(Some("main"), None).unwrap();
    assert!(!bundle1.objects.is_empty());
    peer.import_delta(&bundle1).unwrap();
    let sync_head_1 = peer.head_commit().unwrap();
    assert_eq!(
        peer.current_tree().unwrap().root_hash(),
        reopened.current_tree().unwrap().root_hash()
    );

    // Add 1 more fact on reopened, export incremental delta ONLY since sync_head_1!
    reopened
        .commit_assertion(
            ProposalInput::axiomatic("server_b", "region", Value::Str("eu-central-1".into()), "e3"),
            Role::System,
            "ops",
        )
        .unwrap();
    let bundle2 = reopened.export_delta(Some("main"), Some(sync_head_1)).unwrap();
    peer.import_delta(&bundle2).unwrap();
    assert_eq!(
        peer.current_tree().unwrap().root_hash(),
        reopened.current_tree().unwrap().root_hash()
    );
    let r_peer = peer
        .get("server_b", "region", &BTreeMap::new(), &QueryContext::default(), None)
        .unwrap();
    assert_eq!(r_peer.verdict, Verdict::Yes);

    let _ = fs::remove_dir_all(&dir);
}
