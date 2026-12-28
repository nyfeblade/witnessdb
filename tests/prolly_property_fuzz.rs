//! Randomized Insert-and-Delete Property Fuzz Tests for Prolly Tree Root Equality.
//!
//! Proves across hundreds of random seeds, tens of thousands of interleaved single-key and
//! multi-key puts/overwrites/deletes, mass-deletes, empty collapses, and boundary-only deletions
//! that:
//!   1. `incremental_tree.root_hash() == canonical_rebuild_from_scratch.root_hash()` ALWAYS.
//!   2. `incremental_tree.verify_integrity()` passes every structural & cryptographic invariant.
//!   3. `prev_tree.diff(&next_tree)` matches the exact oracle `BTreeMap` diff (`Added`/`Removed`/`Modified`).

use std::collections::BTreeMap;

use witnessdb::storage::{CasStore, DiffEntry, ProllyConfig, ProllyTree, StreamingProllyBuilder};

struct Lcg(u64);

impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn canonical_from_oracle(
    cas: CasStore,
    cfg: ProllyConfig,
    oracle: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> ProllyTree {
    let mut builder = StreamingProllyBuilder::with_config(cas, cfg);
    for (k, v) in oracle {
        builder.push(k.clone(), v.clone()).unwrap();
    }
    builder.finish().unwrap()
}

fn oracle_diff(
    before: &BTreeMap<Vec<u8>, Vec<u8>>,
    after: &BTreeMap<Vec<u8>, Vec<u8>>,
) -> Vec<DiffEntry> {
    let mut out = Vec::new();
    for (k, v1) in before {
        match after.get(k) {
            None => out.push(DiffEntry::Removed {
                key: k.clone(),
                value: v1.clone(),
            }),
            Some(v2) if v1 != v2 => out.push(DiffEntry::Modified {
                key: k.clone(),
                before: v1.clone(),
                after: v2.clone(),
            }),
            _ => {}
        }
    }
    for (k, v2) in after {
        if !before.contains_key(k) {
            out.push(DiffEntry::Added {
                key: k.clone(),
                value: v2.clone(),
            });
        }
    }
    out.sort_by(|a, b| diff_key(a).cmp(diff_key(b)));
    out
}

fn diff_key(d: &DiffEntry) -> &[u8] {
    match d {
        DiffEntry::Added { key, .. }
        | DiffEntry::Removed { key, .. }
        | DiffEntry::Modified { key, .. } => key.as_slice(),
    }
}

#[test]
fn fuzz_250_seeds_tiny_fanout_interleaved_puts_deletes_batches_and_collapses() {
    let cfg = ProllyConfig::small_for_fuzz(); // avg fanout 4 -> forces height 4-6 trees!
    let mut total_ops = 0usize;
    let mut max_height_seen = 0u8;

    for seed in 1u64..=250 {
        let mut rng = Lcg(seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0xfeedface);
        let cas_inc = CasStore::in_memory();
        let cas_ref = CasStore::in_memory();
        let mut tree = ProllyTree::empty_with_config(cas_inc, cfg);
        let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        let key_space = 80 + rng.gen_range(220); // 80..300 keys => height 3..5 with fanout 4

        for step in 0..150 {
            let prev_tree = tree.clone();
            let prev_oracle = oracle.clone();
            let op_roll = rng.gen_range(100);

            if op_roll < 40 {
                // Single put / overwrite
                let k = format!("k/{:04}", rng.gen_range(key_space)).into_bytes();
                let v = format!("v-{}-{}", seed, step).into_bytes();
                tree = tree.put(k.clone(), v.clone()).unwrap();
                oracle.insert(k, v);
                total_ops += 1;
            } else if op_roll < 70 {
                // Single delete (bias 75% toward existing keys to stress boundary coalescing!)
                let k = if !oracle.is_empty() && rng.gen_range(4) < 3 {
                    let idx = rng.gen_range(oracle.len());
                    oracle.keys().nth(idx).unwrap().clone()
                } else {
                    format!("k/{:04}", rng.gen_range(key_space)).into_bytes()
                };
                tree = tree.delete(&k).unwrap();
                oracle.remove(&k);
                total_ops += 1;
            } else if op_roll < 95 {
                // Random mixed batch of 2..15 puts and deletes
                let batch_n = 2 + rng.gen_range(14);
                let mut batch = BTreeMap::new();
                for j in 0..batch_n {
                    let k = format!("k/{:04}", rng.gen_range(key_space)).into_bytes();
                    if rng.gen_range(2) == 0 {
                        let v = format!("b-{}-{}-{}", seed, step, j).into_bytes();
                        batch.insert(k.clone(), Some(v.clone()));
                        oracle.insert(k, v);
                    } else {
                        batch.insert(k.clone(), None);
                        oracle.remove(&k);
                    }
                    total_ops += 1;
                }
                tree = tree.apply_batch(&batch).unwrap();
            } else if op_roll < 98 {
                // Mass delete ~50% of keys to trigger multi-level collapses
                let mut batch = BTreeMap::new();
                let doomed: Vec<Vec<u8>> = oracle
                    .keys()
                    .filter(|_| rng.gen_range(2) == 0)
                    .cloned()
                    .collect();
                for k in doomed {
                    oracle.remove(&k);
                    batch.insert(k, None);
                    total_ops += 1;
                }
                tree = tree.apply_batch(&batch).unwrap();
            } else {
                // Full collapse to empty tree, then subsequent steps regrow it!
                let mut batch = BTreeMap::new();
                for k in oracle.keys().cloned().collect::<Vec<_>>() {
                    oracle.remove(&k);
                    batch.insert(k, None);
                    total_ops += 1;
                }
                tree = tree.apply_batch(&batch).unwrap();
            }

            // Check root hash equality, tree integrity, AND structural diff every 10 steps (and on empty/final)
            if step % 10 == 0 || step == 149 || oracle.is_empty() {
                let canonical = canonical_from_oracle(cas_ref.clone(), cfg, &oracle);
                assert_eq!(
                    tree.root_hash(),
                    canonical.root_hash(),
                    "ROOT MISMATCH on seed={} step={} oracle_len={}",
                    seed,
                    step,
                    oracle.len()
                );
                let integrity = tree.verify_integrity().unwrap_or_else(|e| {
                    panic!(
                        "INTEGRITY FAILURE on seed={} step={}: {}",
                        seed, step, e
                    )
                });
                assert_eq!(integrity.total_keys, oracle.len());
                max_height_seen = max_height_seen.max(integrity.height);

                // Verify Merkle diff exactness against oracle diff
                let actual_diff = prev_tree.diff(&tree).unwrap();
                let expected_diff = oracle_diff(&prev_oracle, &oracle);
                assert_eq!(
                    actual_diff, expected_diff,
                    "DIFF MISMATCH on seed={} step={}",
                    seed, step
                );
            }
        }
    }

    assert!(total_ops > 50_000, "expected >50k fuzz ops, ran {}", total_ops);
    assert!(
        max_height_seen >= 3,
        "expected multi-level trees (height >= 3), max_height={}",
        max_height_seen
    );
}

#[test]
fn fuzz_production_fanout_root_equality_and_diff() {
    let cfg = ProllyConfig::default(); // 128 leaf / 64 internal
    for seed in 1u64..=25 {
        let mut rng = Lcg(seed.wrapping_mul(0x517cc1b727220a95) ^ 0x12345678);
        let cas1 = CasStore::in_memory();
        let cas2 = CasStore::in_memory();
        let mut tree = ProllyTree::empty_with_config(cas1, cfg);
        let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

        // Populate ~1200 keys in random batches with interleaved overwrites and deletes
        for round in 0..40 {
            let prev_tree = tree.clone();
            let prev_oracle = oracle.clone();
            let mut batch = BTreeMap::new();
            for j in 0..50 {
                let k = format!("prod/{:05}", rng.gen_range(1600)).into_bytes();
                if rng.gen_range(3) != 0 {
                    let v = format!("val-{}-{}-{}", seed, round, j).into_bytes();
                    batch.insert(k.clone(), Some(v.clone()));
                    oracle.insert(k, v);
                } else {
                    batch.insert(k.clone(), None);
                    oracle.remove(&k);
                }
            }
            tree = tree.apply_batch(&batch).unwrap();

            if round % 8 == 0 || round == 39 {
                let canonical = canonical_from_oracle(cas2.clone(), cfg, &oracle);
                assert_eq!(
                    tree.root_hash(),
                    canonical.root_hash(),
                    "production fanout root mismatch seed={} round={}",
                    seed,
                    round
                );
                let integrity = tree.verify_integrity().unwrap();
                assert_eq!(integrity.total_keys, oracle.len());
                assert_eq!(
                    prev_tree.diff(&tree).unwrap(),
                    oracle_diff(&prev_oracle, &oracle)
                );
            }
        }
    }
}

#[test]
fn targeted_edge_cases_delete_all_from_right_left_and_boundaries() {
    let cfg = ProllyConfig::small_for_fuzz();
    let cas1 = CasStore::in_memory();
    let cas2 = CasStore::in_memory();
    let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for i in 0..400usize {
        oracle.insert(
            format!("edge/{:04}", i).into_bytes(),
            format!("payload-{}", i).into_bytes(),
        );
    }
    let mut tree = canonical_from_oracle(cas1.clone(), cfg, &oracle);

    // 1. Delete from rightmost key backward (stressing rightmost collapse!)
    for i in (300..400).rev() {
        let k = format!("edge/{:04}", i).into_bytes();
        tree = tree.delete(&k).unwrap();
        oracle.remove(&k);
        let canon = canonical_from_oracle(cas2.clone(), cfg, &oracle);
        assert_eq!(tree.root_hash(), canon.root_hash(), "right-delete at {}", i);
        tree.verify_integrity().unwrap();
    }

    // 2. Delete from leftmost key forward (stressing leftmost boundary coalescing!)
    for i in 0..100 {
        let k = format!("edge/{:04}", i).into_bytes();
        tree = tree.delete(&k).unwrap();
        oracle.remove(&k);
        let canon = canonical_from_oracle(cas2.clone(), cfg, &oracle);
        assert_eq!(tree.root_hash(), canon.root_hash(), "left-delete at {}", i);
        tree.verify_integrity().unwrap();
    }

    // 3. Delete every remaining key from middle outward down to 0 keys!
    let remaining: Vec<Vec<u8>> = oracle.keys().cloned().collect();
    for k in remaining {
        tree = tree.delete(&k).unwrap();
        oracle.remove(&k);
        let canon = canonical_from_oracle(cas2.clone(), cfg, &oracle);
        assert_eq!(tree.root_hash(), canon.root_hash());
    }
    assert!(tree.is_empty());
}

#[test]
fn fuzz_dual_divergent_trajectories_converge_to_identical_root() {
    let cfg = ProllyConfig::small_for_fuzz();
    for seed in 1u64..=100 {
        let mut rng_a = Lcg(seed.wrapping_mul(0x2545f4914f6cdd1d));
        let mut rng_b = Lcg(seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0xabcdef01);
        // Generate final target map of 150..350 keys
        let n = 150 + rng_a.gen_range(200);
        let mut target: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for i in 0..n {
            target.insert(
                format!("conv/{:05}", i * 3 + rng_a.gen_range(3)).into_bytes(),
                format!("v-{}-{}", seed, i).into_bytes(),
            );
        }

        // Trajectory A: insert target + 120 decoys in random order A, overwrite half, delete all decoys
        let cas_a = CasStore::in_memory();
        let mut tree_a = ProllyTree::empty_with_config(cas_a, cfg);
        let mut decoys_a = Vec::new();
        for i in 0..120 {
            let dk = format!("decoyA/{:04}", i).into_bytes();
            tree_a = tree_a.put(dk.clone(), b"junk".to_vec()).unwrap();
            decoys_a.push(dk);
        }
        let mut keys_a: Vec<(Vec<u8>, Vec<u8>)> = target.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        for i in (1..keys_a.len()).rev() {
            let j = rng_a.gen_range(i + 1);
            keys_a.swap(i, j);
        }
        for (k, v) in keys_a {
            tree_a = tree_a.put(k, v).unwrap();
        }
        for dk in decoys_a {
            tree_a = tree_a.delete(&dk).unwrap();
        }

        // Trajectory B: batch-insert target with wrong values, insert different decoys, overwrite with real values, batch-delete decoys
        let cas_b = CasStore::in_memory();
        let mut tree_b = ProllyTree::empty_with_config(cas_b, cfg);
        let mut init_b = BTreeMap::new();
        for k in target.keys() {
            init_b.insert(k.clone(), Some(b"stale-value".to_vec()));
        }
        for i in 0..150 {
            init_b.insert(format!("decoyB/{:04}", i).into_bytes(), Some(b"noise".to_vec()));
        }
        tree_b = tree_b.apply_batch(&init_b).unwrap();
        let mut fix_b = BTreeMap::new();
        for (k, v) in &target {
            fix_b.insert(k.clone(), Some(v.clone()));
        }
        for i in 0..150 {
            if rng_b.gen_range(2) == 0 {
                fix_b.insert(format!("decoyB/{:04}", i).into_bytes(), None);
            }
        }
        tree_b = tree_b.apply_batch(&fix_b).unwrap();
        for i in 0..150 {
            tree_b = tree_b.delete(format!("decoyB/{:04}", i).as_bytes()).unwrap();
        }

        assert_eq!(
            tree_a.root_hash(),
            tree_b.root_hash(),
            "divergent insert/delete trajectories must converge to exact same root SHA-256 (seed={})",
            seed
        );
        tree_a.verify_integrity().unwrap();
        tree_b.verify_integrity().unwrap();
    }
}

#[test]
fn adversarial_zero_boundary_keys_strictly_bounded_and_history_independent() {
    // Even if an attacker KNOWS the exact SipHash seed and mines 2,000 keys where ZERO keys
    // trigger a natural hash boundary, hard `max_leaf_entries` / `max_internal_entries` caps
    // prevent giant leaves AND preserve 100% strict history independence!
    let cfg = ProllyConfig {
        hash_seed: [0x1122_3344_5566_7788, 0x99aa_bbcc_ddee_ff00],
        leaf_mask: 0x07,
        internal_mask: 0x07,
        max_leaf_entries: 16,
        max_leaf_bytes: 2048,
        max_internal_entries: 8,
    };

    let mut adversarial_keys: Vec<Vec<u8>> = Vec::with_capacity(2_000);
    let mut candidate = 0u64;
    while adversarial_keys.len() < 2_000 {
        let k = format!("adv/{:08}", candidate).into_bytes();
        candidate += 1;
        if !cfg.is_natural_boundary(0, &k) {
            adversarial_keys.push(k);
        }
    }

    let cas_inc = CasStore::in_memory();
    let cas_canon = CasStore::in_memory();
    let mut tree = ProllyTree::empty_with_config(cas_inc, cfg);
    let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();

    // Insert all 2,000 boundary-free keys in deterministic shuffled chunks!
    let mut order: Vec<usize> = (0..adversarial_keys.len()).collect();
    let mut rng = Lcg(0xdead_beef_1234_5678);
    for i in (1..order.len()).rev() {
        let j = rng.gen_range(i + 1);
        order.swap(i, j);
    }
    for chunk in order.chunks(75) {
        let mut batch = BTreeMap::new();
        for &idx in chunk {
            let k = adversarial_keys[idx].clone();
            let v = format!("v-{:05}", idx).into_bytes();
            batch.insert(k.clone(), Some(v.clone()));
            oracle.insert(k, v);
        }
        tree = tree.apply_batch(&batch).unwrap();
    }

    let integrity = tree.verify_integrity().unwrap();
    assert_eq!(integrity.total_keys, 2_000);
    assert!(
        integrity.max_leaf_entries_seen <= cfg.max_leaf_entries,
        "adversarial keys built oversized leaf: {} > {}",
        integrity.max_leaf_entries_seen,
        cfg.max_leaf_entries
    );
    assert!(
        integrity.max_internal_entries_seen <= cfg.max_internal_entries,
        "adversarial keys built oversized internal node: {} > {}",
        integrity.max_internal_entries_seen,
        cfg.max_internal_entries
    );
    let canon = canonical_from_oracle(cas_canon.clone(), cfg, &oracle);
    assert_eq!(
        tree.root_hash(),
        canon.root_hash(),
        "incremental adversarial tree MUST match StreamingProllyBuilder root exactly"
    );

    // Now run 20 rounds of random deletes + updates + re-inserts across forced-cap leaves!
    for round in 0..20 {
        let mut batch = BTreeMap::new();
        for _ in 0..60 {
            let idx = rng.gen_range(adversarial_keys.len());
            let k = adversarial_keys[idx].clone();
            if rng.gen_range(2) == 0 {
                batch.insert(k.clone(), None);
                oracle.remove(&k);
            } else {
                let v = format!("mut-{}-{}", round, idx).into_bytes();
                batch.insert(k.clone(), Some(v.clone()));
                oracle.insert(k, v);
            }
        }
        tree = tree.apply_batch(&batch).unwrap();
        let st = tree.verify_integrity().unwrap();
        assert!(st.max_leaf_entries_seen <= cfg.max_leaf_entries);
        assert!(st.max_internal_entries_seen <= cfg.max_internal_entries);
        let canon = canonical_from_oracle(cas_canon.clone(), cfg, &oracle);
        assert_eq!(
            tree.root_hash(),
            canon.root_hash(),
            "adversarial forced-cap root mismatch at round {}",
            round
        );
    }
}

#[test]
fn adversarial_giant_values_byte_cap_and_history_independence() {
    let cfg = ProllyConfig {
        hash_seed: [0xaaaa_bbbb_cccc_dddd, 0x1234_5678_9abc_def0],
        leaf_mask: 0x3F,
        internal_mask: 0x07,
        max_leaf_entries: 64,
        max_leaf_bytes: 256,
        max_internal_entries: 8,
    };

    let cas_inc = CasStore::in_memory();
    let cas_canon = CasStore::in_memory();
    let mut tree = ProllyTree::empty_with_config(cas_inc, cfg);
    let mut oracle: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut rng = Lcg(0xfeed_face_9999_1111);

    // Fluctuate values wildly between tiny (4B) and >max_leaf_bytes (320B) across puts/updates/deletes!
    for step in 0..40 {
        let mut batch = BTreeMap::new();
        for _ in 0..20 {
            let key = format!("gv/{:04}", rng.gen_range(180)).into_bytes();
            match rng.gen_range(4) {
                0 => {
                    batch.insert(key.clone(), None);
                    oracle.remove(&key);
                }
                1 => {
                    let v = vec![b'X'; 320]; // larger than max_leaf_bytes -> must flush immediately!
                    batch.insert(key.clone(), Some(v.clone()));
                    oracle.insert(key, v);
                }
                2 => {
                    let v = vec![b'M'; 90];
                    batch.insert(key.clone(), Some(v.clone()));
                    oracle.insert(key, v);
                }
                _ => {
                    let v = b"tiny".to_vec();
                    batch.insert(key.clone(), Some(v.clone()));
                    oracle.insert(key, v);
                }
            }
        }
        tree = tree.apply_batch(&batch).unwrap();
        let st = tree.verify_integrity().unwrap();
        // Post-push flush guarantees leaf byte size <= max_leaf_bytes + largest_single_entry (<= 256 + 335)
        assert!(
            st.max_leaf_bytes_seen <= cfg.max_leaf_bytes + 340,
            "leaf bytes exceeded hard bound: {}",
            st.max_leaf_bytes_seen
        );
        let canon = canonical_from_oracle(cas_canon.clone(), cfg, &oracle);
        assert_eq!(
            tree.root_hash(),
            canon.root_hash(),
            "byte-cap root mismatch at step {}",
            step
        );
    }
}

#[test]
fn per_db_random_siphash_seed_persists_and_defeats_crafted_keys() {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};
    use witnessdb::storage::Repo;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir_a = std::env::temp_dir().join(format!("witnessdb_seed_a_{}_{}", std::process::id(), nanos));
    let dir_b = std::env::temp_dir().join(format!("witnessdb_seed_b_{}_{}", std::process::id(), nanos));
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);

    let mut repo_a = Repo::open_disk(&dir_a).unwrap();
    let repo_b = Repo::open_disk(&dir_b).unwrap();
    let cfg_a = repo_a.prolly_config();
    let cfg_b = repo_b.prolly_config();

    assert_ne!(
        cfg_a.hash_seed, cfg_b.hash_seed,
        "two fresh on-disk DBs MUST generate distinct 128-bit SipHash boundary seeds"
    );

    // Mine 1,000 keys with ZERO natural boundaries under repo_a's seed -> under repo_b's unknown
    // seed they should hit natural boundaries at roughly the expected ~1/128 rate!
    let mut crafted = Vec::with_capacity(1_000);
    let mut n = 0u64;
    while crafted.len() < 1_000 {
        let k = format!("craft/{:08}", n).into_bytes();
        n += 1;
        if !cfg_a.is_natural_boundary(0, &k) {
            crafted.push(k);
        }
    }
    let natural_hits_in_b = crafted
        .iter()
        .filter(|k| cfg_b.is_natural_boundary(0, k))
        .count();
    assert!(
        natural_hits_in_b > 0,
        "keys crafted for DB A's seed should still produce natural boundaries on DB B"
    );

    // Write all crafted keys into repo_a, commit, drop, reopen, and verify persisted seed + integrity!
    let mut batch = BTreeMap::new();
    for k in &crafted {
        batch.insert(k.clone(), Some(b"ok".to_vec()));
    }
    let tree = repo_a.tree_for_branch("main").unwrap().apply_batch(&batch).unwrap();
    let root = tree.root_hash();
    repo_a
        .commit_on("main", &tree, Vec::new(), "test", "System", "seeded commit")
        .unwrap();
    drop(repo_a);

    let repo_a2 = Repo::open_disk(&dir_a).unwrap();
    assert_eq!(
        repo_a2.prolly_config().hash_seed,
        cfg_a.hash_seed,
        "persisted SipHash seed MUST survive reopen from meta.json"
    );
    let reopened = repo_a2.tree_for_branch("main").unwrap();
    assert_eq!(reopened.root_hash(), root);
    let st = reopened.verify_integrity().unwrap();
    assert_eq!(st.total_keys, 1_000);
    assert!(st.max_leaf_entries_seen <= cfg_a.max_leaf_entries);

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}
