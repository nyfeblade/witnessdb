//! Randomized DBSP Z-Set Differential Equivalence Fuzz Test & Commit-Time Invariant Tests.
//!
//! Proves across 100 rounds of interleaved random inserts, overwrites, and deletes across
//! `customers` and `orders` (mixing Known, Disputed, Provisional, Unknown cells and
//! Public/Team/Private confidentiality labels) that:
//!   1. `IncrementalEquiJoin` matches a from-scratch nested-loop oracle join on EVERY round
//!      including joined confidentiality lattice labels (`L_left ⊔ L_right`).
//!   2. `IncrementalGroupByAgg` matches a from-scratch oracle Semiring aggregate on EVERY round
//!      (count, sum, min, max, disputed interval, provisional delta, and ref-counted confidentiality).
//!   3. `IvmInvariant` enforces cross-row ledger invariants (`SUM(amount) >= 0`) at commit time
//!      in O(|delta|), aborting overdrafts and worst-case disputed overdrafts cleanly.

use std::collections::BTreeMap;

use witnessdb::model::{Confidentiality, Label};
use witnessdb::relational::{
    BinaryRow, Cell, ColType, ColumnDef, GroupSemiringState, IvmAggKind, IvmInvariant, OccError,
    RelationalDB, RowMeta, Scalar, WorldMode,
};

struct Lcg(u64);
impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }
    fn range(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
}

#[test]
fn fuzz_dbsp_equi_join_and_semiring_group_by_exact_equivalence_against_full_recompute() {
    let mut db = RelationalDB::in_memory().unwrap();
    db.create_table(
        "customers",
        WorldMode::Open,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("name", ColType::Text),
        ],
        0,
    )
    .unwrap();
    db.create_table(
        "orders",
        WorldMode::Open,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("customer_id", ColType::Int64),
            ColumnDef::new("amount", ColType::Int64),
        ],
        0,
    )
    .unwrap();

    db.create_equi_join_view("cust_orders", "customers", "id", "orders", "customer_id")
        .unwrap();
    db.create_group_by_view("by_cust", "orders", "customer_id", "amount", IvmAggKind::Sum)
        .unwrap();

    let mut oracle_cust: BTreeMap<i64, BinaryRow> = BTreeMap::new();
    let mut oracle_ord: BTreeMap<i64, BinaryRow> = BTreeMap::new();
    let mut rng = Lcg(0xdead_beef_cafe_1337);

    let conf_pool = [
        Confidentiality::public(),
        Confidentiality::single(Label::Team("sales".into())),
        Confidentiality::single(Label::Private("vip".into())),
    ];

    for round in 0..100 {
        let mut tx = db.begin_tx();
        let ops_in_tx = 1 + rng.range(6);
        for _ in 0..ops_in_tx {
            let pick_table = rng.range(10);
            if pick_table < 3 {
                // Mutate customers (1..=12)
                let cid = 1 + rng.range(12) as i64;
                if rng.range(4) == 0 {
                    db.tx_delete(&mut tx, "customers", &Scalar::Int64(cid)).unwrap();
                    oracle_cust.remove(&cid);
                } else {
                    let meta = RowMeta {
                        valid_from: None,
                        valid_to: None,
                        confidentiality: conf_pool[rng.range(conf_pool.len())].clone(),
                    };
                    let cells = vec![
                        Cell::Known(Scalar::Int64(cid)),
                        Cell::Known(Scalar::Text(format!("Cust_{}_r{}", cid, round))),
                    ];
                    db.tx_put(&mut tx, "customers", None, cells.clone(), meta.clone())
                        .unwrap();
                    oracle_cust.insert(
                        cid,
                        BinaryRow {
                            schema_version: 1,
                            meta,
                            cells,
                        },
                    );
                }
            } else {
                // Mutate orders (1..=40) with mixed Known / Disputed / Provisional / Unknown cells!
                let oid = 1 + rng.range(40) as i64;
                if rng.range(4) == 0 {
                    db.tx_delete(&mut tx, "orders", &Scalar::Int64(oid)).unwrap();
                    oracle_ord.remove(&oid);
                } else {
                    let cid = 1 + rng.range(12) as i64;
                    let cell_kind = rng.range(10);
                    let amt_cell = if cell_kind < 6 {
                        Cell::Known(Scalar::Int64((10 + rng.range(200)) as i64))
                    } else if cell_kind < 8 {
                        let lo = (10 + rng.range(100)) as i64;
                        let hi = lo + (1 + rng.range(50)) as i64;
                        Cell::Disputed(vec![Scalar::Int64(lo), Scalar::Int64(hi)])
                    } else if cell_kind == 8 {
                        Cell::Provisional(Scalar::Int64((5 + rng.range(50)) as i64))
                    } else {
                        Cell::Unknown
                    };
                    let meta = RowMeta {
                        valid_from: None,
                        valid_to: None,
                        confidentiality: conf_pool[rng.range(conf_pool.len())].clone(),
                    };
                    let cells = vec![
                        Cell::Known(Scalar::Int64(oid)),
                        Cell::Known(Scalar::Int64(cid)),
                        amt_cell,
                    ];
                    db.tx_put(&mut tx, "orders", None, cells.clone(), meta.clone())
                        .unwrap();
                    oracle_ord.insert(
                        oid,
                        BinaryRow {
                            schema_version: 1,
                            meta,
                            cells,
                        },
                    );
                }
            }
        }
        db.commit_tx(tx).unwrap();

        // 1. Oracle Equi-Join verification
        let mut expected_join: BTreeMap<(i64, i64), Confidentiality> = BTreeMap::new();
        for (&cid, crow) in &oracle_cust {
            for (&oid, orow) in &oracle_ord {
                if orow.cells[1] == Cell::Known(Scalar::Int64(cid)) {
                    expected_join.insert(
                        (cid, oid),
                        crow.meta.confidentiality.join(&orow.meta.confidentiality),
                    );
                }
            }
        }
        let actual_join = db.query_join_view("cust_orders").unwrap();
        assert_eq!(
            actual_join.len(),
            expected_join.len(),
            "DBSP EquiJoin row count mismatch on round {}",
            round
        );
        for jt in actual_join {
            let cid = jt.left_row.cells[0].known_scalar().unwrap().as_i64().unwrap();
            let oid = jt.right_row.cells[0].known_scalar().unwrap().as_i64().unwrap();
            let exp_conf = expected_join
                .get(&(cid, oid))
                .expect("unexpected tuple in DBSP EquiJoin");
            assert_eq!(
                &jt.confidentiality, exp_conf,
                "DBSP EquiJoin confidentiality mismatch on round {} ({}, {})",
                round, cid, oid
            );
        }

        // 2. Oracle GroupBy Semiring verification
        let mut expected_groups: BTreeMap<i64, GroupSemiringState> = BTreeMap::new();
        for orow in oracle_ord.values() {
            let cid = orow.cells[1].known_scalar().unwrap().as_i64().unwrap();
            let st = expected_groups.entry(cid).or_insert_with(|| GroupSemiringState {
                group_key: Some(Scalar::Int64(cid)),
                ..Default::default()
            });
            st.apply_row(&orow.cells[2], &orow.meta.confidentiality, 1);
        }
        let actual_groups = db.query_group_by_view("by_cust").unwrap();
        assert_eq!(
            actual_groups.len(),
            expected_groups.len(),
            "DBSP GroupBy group count mismatch on round {}",
            round
        );
        for g in actual_groups {
            let cid = g.group_key.as_ref().unwrap().as_i64().unwrap();
            let exp = &expected_groups[&cid];
            assert_eq!(g.confirmed_count, exp.confirmed_count);
            assert!((g.confirmed_sum - exp.confirmed_sum).abs() < 1e-6);
            assert_eq!(g.min_confirmed(), exp.min_confirmed());
            assert_eq!(g.max_confirmed(), exp.max_confirmed());
            assert_eq!(g.disputed_count, exp.disputed_count);
            assert!((g.interval_sum_min() - exp.interval_sum_min()).abs() < 1e-6);
            assert!((g.interval_sum_max() - exp.interval_sum_max()).abs() < 1e-6);
            assert!((g.provisional_sum - exp.provisional_sum).abs() < 1e-6);
            assert_eq!(
                g.confidentiality(),
                exp.confidentiality(),
                "DBSP GroupBy ref-counted confidentiality mismatch on round {} cust {}",
                round,
                cid
            );
        }
    }
}

#[test]
fn incremental_commit_time_invariant_blocks_overdraft_in_o_delta() {
    let mut db = RelationalDB::in_memory().unwrap();
    db.create_table(
        "ledger",
        WorldMode::Closed,
        vec![
            ColumnDef::new("entry_id", ColType::Int64),
            ColumnDef::new("account", ColType::Text),
            ColumnDef::new("delta", ColType::Int64),
        ],
        0,
    )
    .unwrap();
    db.create_group_by_view("balances", "ledger", "account", "delta", IvmAggKind::Sum)
        .unwrap();
    db.add_invariant(IvmInvariant {
        name: "no_negative_balance".into(),
        view_name: "balances".into(),
        min_sum: Some(0.0),
        max_sum: None,
        max_count: None,
    })
    .unwrap();

    // Deposit +100 to Alice
    db.put_row(
        "ledger",
        None,
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Text("alice".into())),
            Cell::Known(Scalar::Int64(100)),
        ],
        RowMeta::default(),
    )
    .unwrap();

    // Atomic transfer: -60 from Alice, +60 to Bob -> succeeds (Alice=40, Bob=60)
    let mut tx_ok = db.begin_tx();
    db.tx_put(
        &mut tx_ok,
        "ledger",
        None,
        vec![
            Cell::Known(Scalar::Int64(2)),
            Cell::Known(Scalar::Text("alice".into())),
            Cell::Known(Scalar::Int64(-60)),
        ],
        RowMeta::default(),
    )
    .unwrap();
    db.tx_put(
        &mut tx_ok,
        "ledger",
        None,
        vec![
            Cell::Known(Scalar::Int64(3)),
            Cell::Known(Scalar::Text("bob".into())),
            Cell::Known(Scalar::Int64(60)),
        ],
        RowMeta::default(),
    )
    .unwrap();
    db.commit_tx(tx_ok).unwrap();

    // Overdraft attempt: -50 from Alice (would drop Alice to -10) -> BLOCKED at commit time!
    let overdraft = db.put_row(
        "ledger",
        None,
        vec![
            Cell::Known(Scalar::Int64(4)),
            Cell::Known(Scalar::Text("alice".into())),
            Cell::Known(Scalar::Int64(-50)),
        ],
        RowMeta::default(),
    );
    assert!(matches!(overdraft, Err(OccError::InvariantViolation(_))));

    // Disputed withdrawal: [-50, -20] on Alice -> worst-case interval_min is -10 < 0 -> ALSO BLOCKED!
    let disputed_overdraft = db.put_row(
        "ledger",
        None,
        vec![
            Cell::Known(Scalar::Int64(5)),
            Cell::Known(Scalar::Text("alice".into())),
            Cell::Disputed(vec![Scalar::Int64(-50), Scalar::Int64(-20)]),
        ],
        RowMeta::default(),
    );
    assert!(matches!(
        disputed_overdraft,
        Err(OccError::InvariantViolation(_))
    ));

    // Verify Alice's balance stayed cleanly at 40!
    let alice = db
        .ivm
        .query_group_key("balances", &Scalar::Text("alice".into()))
        .unwrap()
        .unwrap();
    assert_eq!(alice.confirmed_sum, 40.0);
}
