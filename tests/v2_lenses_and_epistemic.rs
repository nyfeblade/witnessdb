//! Tests for WitnessDB v2 Relational Capabilities:
//! - O(1) Bidirectional Versioned Schema Lenses (v1 <-> v2 <-> v3 concurrent live read/write)
//! - Order-Preserving Secondary Range Indexes & Adaptive Workload Auto-Indexing
//! - Transactional Vector Similarity Search with O(1) Branch Isolation & Confidentiality
//! - ACID OCC Transactions (rollback + serialization conflict) & Per-Column 3-Way Branch Merge

use witnessdb::model::{Clearance, Confidentiality, Label};
use witnessdb::relational::{
    Cell, ColType, ColumnDef, ColumnMergeLaw, LensOp, MergeOutcome, OccError, RangeOp,
    RelationalDB, RowMeta, Scalar, WorldMode,
};

#[test]
fn bidirectional_schema_lenses_v1_v2_v3_live_concurrent_read_write() {
    let mut db = RelationalDB::in_memory().unwrap();
    db.create_table(
        "users",
        WorldMode::Closed,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("full_name", ColType::Text),
            ColumnDef::new("score", ColType::Int64),
        ],
        0,
    )
    .unwrap();

    // Row 1 written by v1 client
    db.put_row(
        "users",
        Some(1),
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Text("Ada Lovelace".into())),
            Cell::Known(Scalar::Int64(98)),
        ],
        RowMeta::default(),
    )
    .unwrap();

    // O(1) Schema evolution v1 -> v2: SplitColumn(full_name -> first, last)
    let v2 = db
        .evolve_schema(
            "users",
            LensOp::SplitColumn {
                source_col: "full_name".into(),
                delimiter: " ".into(),
                left_col: "first".into(),
                right_col: "last".into(),
            },
        )
        .unwrap();
    assert_eq!(v2, 2);

    // O(1) Schema evolution v2 -> v3: WidenIntToFloat(score) + AddColumn(tier = "free")
    let v3 = db
        .evolve_schema(
            "users",
            LensOp::WidenIntToFloat {
                col_name: "score".into(),
            },
        )
        .unwrap();
    assert_eq!(v3, 3);
    let v4 = db
        .evolve_schema(
            "users",
            LensOp::AddColumn {
                col: ColumnDef::new("tier", ColType::Text),
                default: Cell::Known(Scalar::Text("free".into())),
            },
        )
        .unwrap();
    assert_eq!(v4, 4);

    // v4 client reads row 1 (physically stored as v1!) seamlessly transformed forward!
    let r1_v4 = db
        .get_row("users", &Scalar::Int64(1), Some(4), None, &Clearance::admin(), None)
        .unwrap()
        .unwrap();
    assert_eq!(
        r1_v4.cells,
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Text("Ada".into())),
            Cell::Known(Scalar::Text("Lovelace".into())),
            Cell::Known(Scalar::Float64(98.0)),
            Cell::Known(Scalar::Text("free".into())),
        ]
    );

    // v4 client writes row 2 natively under v4
    db.put_row(
        "users",
        Some(4),
        vec![
            Cell::Known(Scalar::Int64(2)),
            Cell::Known(Scalar::Text("Alan".into())),
            Cell::Known(Scalar::Text("Turing".into())),
            Cell::Known(Scalar::Float64(99.7)),
            Cell::Known(Scalar::Text("enterprise".into())),
        ],
        RowMeta::default(),
    )
    .unwrap();

    // Legacy v1 client reads row 2 (physically stored as v4!) seamlessly transformed BACKWARD!
    let r2_v1 = db
        .get_row("users", &Scalar::Int64(2), Some(1), None, &Clearance::admin(), None)
        .unwrap()
        .unwrap();
    assert_eq!(
        r2_v1.cells,
        vec![
            Cell::Known(Scalar::Int64(2)),
            Cell::Known(Scalar::Text("Alan Turing".into())),
            Cell::Known(Scalar::Int64(100)), // rounded backward from 99.7
        ]
    );
}

#[test]
fn order_preserving_range_index_and_adaptive_auto_indexing() {
    let mut db = RelationalDB::in_memory().unwrap();
    db.auto_index.threshold = 2;
    db.create_table(
        "sensors",
        WorldMode::Closed,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("temp_c", ColType::Float64),
            ColumnDef::new("delta", ColType::Int64),
        ],
        0,
    )
    .unwrap();

    let mut tx = db.begin_tx();
    for i in -50i64..=50i64 {
        db.tx_put(
            &mut tx,
            "sensors",
            None,
            vec![
                Cell::Known(Scalar::Int64(i + 100)),
                Cell::Known(Scalar::Float64((i as f64) * 0.5)),
                Cell::Known(Scalar::Int64(i * 10)),
            ],
            RowMeta::default(),
        )
        .unwrap();
    }
    db.commit_tx(tx).unwrap();

    // Scan 1: unindexed full scan (`used_index == false`)
    let r1 = db
        .scan_where(
            "sensors",
            "temp_c",
            RangeOp::Between(Scalar::Float64(-5.0), Scalar::Float64(5.0)),
            None,
            None,
            &Clearance::admin(),
            None,
        )
        .unwrap();
    assert!(!r1.used_index);
    assert!(r1.auto_indexed_now.is_none());
    assert_eq!(r1.rows.len(), 21); // -5.0, -4.5, ..., +5.0

    // Scan 2: crosses threshold -> Adaptive Auto-Indexer automatically builds secondary index!
    let r2 = db
        .scan_where(
            "sensors",
            "temp_c",
            RangeOp::Between(Scalar::Float64(-5.0), Scalar::Float64(5.0)),
            None,
            None,
            &Clearance::admin(),
            None,
        )
        .unwrap();
    assert!(r2.auto_indexed_now.is_some());
    assert_eq!(r2.rows.len(), 21);

    // Scan 3: now uses O(log N + K) secondary range index directly across negative & positive floats!
    let r3 = db
        .scan_where(
            "sensors",
            "temp_c",
            RangeOp::Between(Scalar::Float64(-5.0), Scalar::Float64(5.0)),
            None,
            None,
            &Clearance::admin(),
            None,
        )
        .unwrap();
    assert!(r3.used_index);
    assert_eq!(r3.rows.len(), 21);

    // Also test explicit signed i64 range index across negative -> positive values
    db.create_index("sensors", "delta").unwrap();
    let r_neg = db
        .scan_where(
            "sensors",
            "delta",
            RangeOp::Lt(Scalar::Int64(-400)),
            None,
            None,
            &Clearance::admin(),
            None,
        )
        .unwrap();
    assert!(r_neg.used_index);
    assert_eq!(r_neg.rows.len(), 10); // -500, -490, ..., -410
}

#[test]
fn transactional_vector_search_branch_isolation_and_confidentiality() {
    let mut db = RelationalDB::in_memory().unwrap();
    db.create_table(
        "notes",
        WorldMode::Open,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("emb", ColType::Vector(4)),
        ],
        0,
    )
    .unwrap();

    // Public vector on main
    db.put_row(
        "notes",
        None,
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Vector(vec![1.0, 0.0, 0.0, 0.0])),
        ],
        RowMeta::default(),
    )
    .unwrap();
    // Private vector on main
    db.put_row(
        "notes",
        None,
        vec![
            Cell::Known(Scalar::Int64(2)),
            Cell::Known(Scalar::Vector(vec![0.99, 0.1, 0.0, 0.0])),
        ],
        RowMeta {
            valid_from: None,
            valid_to: None,
            confidentiality: Confidentiality::single(Label::Private("secret_deal".into())),
        },
    )
    .unwrap();

    // Fork branch `exp` and insert a branch-only vector `[0.0, 1.0, 0.0, 0.0]`
    db.fork_branch(Some("main"), "exp").unwrap();
    db.checkout("exp").unwrap();
    db.put_row(
        "notes",
        None,
        vec![
            Cell::Known(Scalar::Int64(3)),
            Cell::Known(Scalar::Vector(vec![0.0, 1.0, 0.0, 0.0])),
        ],
        RowMeta::default(),
    )
    .unwrap();

    // Public clearance querying main cannot see private id=2, nor branch-only id=3!
    let hits_pub = db
        .vector_search(
            "notes",
            "emb",
            &[1.0, 0.0, 0.0, 0.0],
            5,
            None,
            &Clearance::public_only(),
            Some("main"),
        )
        .unwrap();
    assert_eq!(hits_pub.len(), 1);
    assert_eq!(hits_pub[0].pk_scalar, Scalar::Int64(1));

    // Querying branch `exp` for `[0, 1, 0, 0]` immediately finds id=3 transactionally!
    let hits_exp = db
        .vector_search(
            "notes",
            "emb",
            &[0.0, 1.0, 0.0, 0.0],
            1,
            None,
            &Clearance::public_only(),
            Some("exp"),
        )
        .unwrap();
    assert_eq!(hits_exp[0].pk_scalar, Scalar::Int64(3));
    assert!((hits_exp[0].similarity - 1.0).abs() < 1e-5);
}

#[test]
fn occ_transactions_and_per_column_algebraic_3way_branch_merge() {
    let mut db = RelationalDB::in_memory().unwrap();
    db.create_table(
        "accounts",
        WorldMode::Open,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("visits", ColType::Int64).with_merge_law(ColumnMergeLaw::CrdtCounter),
            ColumnDef::new("owner_note", ColType::Text)
                .with_merge_law(ColumnMergeLaw::MaterializeDispute),
            ColumnDef::new("tag", ColType::Text).with_merge_law(ColumnMergeLaw::LatestWins),
        ],
        0,
    )
    .unwrap();

    db.put_row(
        "accounts",
        None,
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Int64(10)),
            Cell::Known(Scalar::Text("initial".into())),
            Cell::Known(Scalar::Text("v0".into())),
        ],
        RowMeta::default(),
    )
    .unwrap();

    // Test OCC conflict: tx1 and tx2 both read id=1; tx1 commits -> tx2 MUST abort with SerializationConflict!
    let mut tx1 = db.begin_tx();
    let mut tx2 = db.begin_tx();
    let _ = db.tx_get(&mut tx1, "accounts", &Scalar::Int64(1), None).unwrap();
    let _ = db.tx_get(&mut tx2, "accounts", &Scalar::Int64(1), None).unwrap();
    db.tx_put(
        &mut tx1,
        "accounts",
        None,
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Int64(10)),
            Cell::Known(Scalar::Text("tx1".into())),
            Cell::Known(Scalar::Text("v0".into())),
        ],
        RowMeta::default(),
    )
    .unwrap();
    db.commit_tx(tx1).unwrap();

    db.tx_put(
        &mut tx2,
        "accounts",
        None,
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Int64(99)),
            Cell::Known(Scalar::Text("tx2".into())),
            Cell::Known(Scalar::Text("v0".into())),
        ],
        RowMeta::default(),
    )
    .unwrap();
    assert!(matches!(
        db.commit_tx(tx2),
        Err(OccError::SerializationConflict { .. })
    ));

    // Now test per-column algebraic 3-way branch merge!
    db.fork_branch(Some("main"), "agent_a").unwrap();
    db.fork_branch(Some("main"), "agent_b").unwrap();

    // agent_a: visits 10 -> 15 (+5), owner_note -> "note_A", tag -> "tag_A"
    db.checkout("agent_a").unwrap();
    db.put_row(
        "accounts",
        None,
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Int64(15)),
            Cell::Known(Scalar::Text("note_A".into())),
            Cell::Known(Scalar::Text("tag_A".into())),
        ],
        RowMeta::default(),
    )
    .unwrap();

    // agent_b: visits 10 -> 18 (+8), owner_note -> "note_B", tag -> "tag_B"
    db.checkout("agent_b").unwrap();
    db.put_row(
        "accounts",
        None,
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Int64(18)),
            Cell::Known(Scalar::Text("note_B".into())),
            Cell::Known(Scalar::Text("tag_B".into())),
        ],
        RowMeta::default(),
    )
    .unwrap();

    db.checkout("main").unwrap();
    db.merge_branch("agent_a", Some("main")).unwrap();
    let rep = db.merge_branch("agent_b", Some("main")).unwrap();
    assert_eq!(rep.outcomes.len(), 3);
    assert!(rep
        .outcomes
        .iter()
        .any(|o| matches!(o, MergeOutcome::CrdtCounterMerged { value: 23, .. }))); // 10 + 5 + 8 = 23!
    assert!(rep
        .outcomes
        .iter()
        .any(|o| matches!(o, MergeOutcome::CellDisputed { col, .. } if col == "owner_note")));

    let merged = db
        .get_row("accounts", &Scalar::Int64(1), None, None, &Clearance::admin(), None)
        .unwrap()
        .unwrap();
    assert_eq!(merged.cells[1], Cell::Known(Scalar::Int64(23)));
    assert_eq!(
        merged.cells[2],
        Cell::Disputed(vec![
            Scalar::Text("note_A".into()),
            Scalar::Text("note_B".into())
        ])
    );
    assert_eq!(merged.cells[3], Cell::Known(Scalar::Text("tag_B".into())));
}

#[test]
fn lens_round_trip_laws_split_and_join_edge_cases_and_fuzz() {
    use witnessdb::relational::{BinaryRow, TableCatalogEntry};

    // 1. Empty delimiter MUST be rejected at schema evolution time
    let mut bad_cat = TableCatalogEntry::new(
        "bad",
        WorldMode::Closed,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("name", ColType::Text),
        ],
        0,
    )
    .unwrap();
    assert!(bad_cat
        .evolve(LensOp::SplitColumn {
            source_col: "name".into(),
            delimiter: "".into(),
            left_col: "a".into(),
            right_col: "b".into(),
        })
        .is_err());

    // 2. Test SplitColumn stateless v1 -> v2 -> v1 (`backward(forward(row)) == row`) across
    // EVERY tricky edge case: multi-space names, no-space names, trailing/leading spaces, empty,
    // Unicode, and ALL epistemic cell states!
    let mut cat = TableCatalogEntry::new(
        "people",
        WorldMode::Open,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("full_name", ColType::Text),
        ],
        0,
    )
    .unwrap();
    cat.evolve(LensOp::SplitColumn {
        source_col: "full_name".into(),
        delimiter: " ".into(),
        left_col: "first".into(),
        right_col: "last".into(),
    })
    .unwrap();

    let tricky_cells = vec![
        Cell::Known(Scalar::Text("Mary Ann Smith".into())),
        Cell::Known(Scalar::Text("Jean-Luc Picard de la Cruz".into())),
        Cell::Known(Scalar::Text("Madonna".into())),
        Cell::Known(Scalar::Text("Prince".into())),
        Cell::Known(Scalar::Text("Prince ".into())),
        Cell::Known(Scalar::Text(" Smith".into())),
        Cell::Known(Scalar::Text("".into())),
        Cell::Known(Scalar::Text(" ".into())),
        Cell::Known(Scalar::Text("   ".into())),
        Cell::Known(Scalar::Text("Ada Lovelace".into())),
        Cell::Known(Scalar::Text("José María García".into())),
        Cell::Known(Scalar::Text("Björk".into())),
        Cell::Known(Scalar::Null),
        Cell::Unknown,
        Cell::Refuted,
        Cell::Provisional(Scalar::Text("Mary Ann Smith".into())),
        Cell::Provisional(Scalar::Text("Madonna".into())),
        Cell::Provisional(Scalar::Text("Prince ".into())),
        Cell::Disputed(vec![
            Scalar::Text("Ada Lovelace".into()),
            Scalar::Text("Madonna".into()),
            Scalar::Text("Prince ".into()),
            Scalar::Text("Mary Ann Smith".into()),
        ]),
    ];

    for (i, cell) in tricky_cells.iter().enumerate() {
        let v1_row = BinaryRow {
            schema_version: 1,
            meta: RowMeta::default(),
            cells: vec![Cell::Known(Scalar::Int64(i as i64)), cell.clone()],
        };
        let v2_row = cat.project_row(&v1_row, 2).unwrap();
        let back_v1 = cat.project_row(&v2_row, 1).unwrap();
        assert_eq!(
            back_v1, v1_row,
            "v1 -> v2 -> v1 round-trip FAILED for cell {:?}",
            cell
        );
    }

    // Verify no-space vs trailing-space distinction explicitly!
    let madonna_v2 = cat
        .project_row(
            &BinaryRow {
                schema_version: 1,
                meta: RowMeta::default(),
                cells: vec![
                    Cell::Known(Scalar::Int64(1)),
                    Cell::Known(Scalar::Text("Madonna".into())),
                ],
            },
            2,
        )
        .unwrap();
    assert_eq!(madonna_v2.cells[1], Cell::Known(Scalar::Text("Madonna".into())));
    assert_eq!(madonna_v2.cells[2], Cell::Known(Scalar::Null));

    let prince_trail_v2 = cat
        .project_row(
            &BinaryRow {
                schema_version: 1,
                meta: RowMeta::default(),
                cells: vec![
                    Cell::Known(Scalar::Int64(2)),
                    Cell::Known(Scalar::Text("Prince ".into())),
                ],
            },
            2,
        )
        .unwrap();
    assert_eq!(prince_trail_v2.cells[1], Cell::Known(Scalar::Text("Prince".into())));
    assert_eq!(prince_trail_v2.cells[2], Cell::Known(Scalar::Text("".into())));

    // 3. Fuzz 500 randomized strings (0..6 spaces, empty, leading/trailing spaces) for exact v1->v2->v1!
    let alphabet = [b'a', b'b', b' ', b' ', b'z', b'-'];
    let mut rng: u64 = 0x517cc1b7_27220a95;
    for i in 0..500usize {
        rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
        let len = (rng % 20) as usize;
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
            s.push(alphabet[(rng as usize) % alphabet.len()] as char);
        }
        let v1_row = BinaryRow {
            schema_version: 1,
            meta: RowMeta::default(),
            cells: vec![
                Cell::Known(Scalar::Int64(i as i64)),
                Cell::Known(Scalar::Text(s.clone())),
            ],
        };
        let v2_row = cat.project_row(&v1_row, 2).unwrap();
        let back_v1 = cat.project_row(&v2_row, 1).unwrap();
        assert_eq!(back_v1, v1_row, "fuzz round-trip failed on {:?}", s);
    }

    // 4. Stateless v2 -> v1 -> v2 holds on the canonical bijective domain (`!left.contains(" ")`),
    // AND explicitly document/verify the non-injective pair `("Mary Ann", "Smith")`!
    let canonical_pairs = vec![
        (Cell::Known(Scalar::Text("Madonna".into())), Cell::Known(Scalar::Null)),
        (Cell::Known(Scalar::Text("Prince".into())), Cell::Known(Scalar::Text("".into()))),
        (Cell::Known(Scalar::Text("".into())), Cell::Known(Scalar::Null)),
        (Cell::Known(Scalar::Text("".into())), Cell::Known(Scalar::Text("".into()))),
        (Cell::Known(Scalar::Text("".into())), Cell::Known(Scalar::Text("Smith".into()))),
        (Cell::Known(Scalar::Text("Mary".into())), Cell::Known(Scalar::Text("Ann Smith".into()))),
        (Cell::Known(Scalar::Null), Cell::Known(Scalar::Null)),
        (Cell::Unknown, Cell::Unknown),
        (Cell::Refuted, Cell::Refuted),
    ];
    for (i, (l, r)) in canonical_pairs.into_iter().enumerate() {
        let v2_row = BinaryRow {
            schema_version: 2,
            meta: RowMeta::default(),
            cells: vec![Cell::Known(Scalar::Int64(i as i64)), l.clone(), r.clone()],
        };
        let v1_row = cat.project_row(&v2_row, 1).unwrap();
        let back_v2 = cat.project_row(&v1_row, 2).unwrap();
        assert_eq!(back_v2, v2_row, "canonical v2->v1->v2 failed for ({:?}, {:?})", l, r);
    }

    // Non-injective witness: stateless backward("Mary Ann", "Smith") -> "Mary Ann Smith", which
    // stateless forward splits at the first space into ("Mary", "Ann Smith"). That is why
    // Foster-Pierce stateful putback (`put_row_with_existing`) is required and tested next!
    let mary_ann_v2 = BinaryRow {
        schema_version: 2,
        meta: RowMeta::default(),
        cells: vec![
            Cell::Known(Scalar::Int64(99)),
            Cell::Known(Scalar::Text("Mary Ann".into())),
            Cell::Known(Scalar::Text("Smith".into())),
        ],
    };
    let mary_ann_v1 = cat.project_row(&mary_ann_v2, 1).unwrap();
    assert_eq!(mary_ann_v1.cells[1], Cell::Known(Scalar::Text("Mary Ann Smith".into())));
    // Putback GetPut law: `put(get(s), s) == s` STILL holds 100% for ("Mary Ann", "Smith")!
    let putback_v2 = cat.put_row_with_existing(&mary_ann_v1, &mary_ann_v2).unwrap();
    assert_eq!(putback_v2, mary_ann_v2);

    // 5. Also verify JoinColumns with NON-ADJACENT columns + backward putback!
    let mut jcat = TableCatalogEntry::new(
        "contacts",
        WorldMode::Closed,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("first", ColType::Text),
            ColumnDef::new("age", ColType::Int64),
            ColumnDef::new("last", ColType::Text),
        ],
        0,
    )
    .unwrap();
    jcat.evolve(LensOp::JoinColumns {
        left_col: "first".into(),
        right_col: "last".into(),
        delimiter: " ".into(),
        target_col: "full_name".into(),
    })
    .unwrap();

    let orig_v1 = BinaryRow {
        schema_version: 1,
        meta: RowMeta::default(),
        cells: vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Text("Mary Ann".into())),
            Cell::Known(Scalar::Int64(34)),
            Cell::Known(Scalar::Text("Smith".into())),
        ],
    };
    let joined_v2 = jcat.project_row(&orig_v1, 2).unwrap();
    assert_eq!(joined_v2.cells[1], Cell::Known(Scalar::Text("Mary Ann Smith".into())));
    assert_eq!(joined_v2.cells[2], Cell::Known(Scalar::Int64(34)));
    // Backward putback preserves ("Mary Ann", "Smith") AND non-adjacent column `age = 35`!
    let mut edited_v2 = joined_v2.clone();
    edited_v2.cells[2] = Cell::Known(Scalar::Int64(35));
    let put_v1 = jcat
        .put_row_backward_with_existing(&edited_v2, &orig_v1)
        .unwrap();
    assert_eq!(put_v1.cells[1], Cell::Known(Scalar::Text("Mary Ann".into())));
    assert_eq!(put_v1.cells[2], Cell::Known(Scalar::Int64(35)));
    assert_eq!(put_v1.cells[3], Cell::Known(Scalar::Text("Smith".into())));
}

#[test]
fn foster_pierce_putback_laws_all_lenses_and_live_db_mary_ann_smith() {
    // End-to-end Foster-Pierce GetPut + PutGet laws across a 4-version composed lens chain
    // (`v1 -> SplitColumn -> v2 -> WidenIntToFloat -> v3 -> AddColumn -> v4 -> RenameColumn -> v5`)
    // running live inside RelationalDB!
    let mut db = RelationalDB::in_memory().unwrap();
    db.create_table(
        "users",
        WorldMode::Open,
        vec![
            ColumnDef::new("id", ColType::Int64),
            ColumnDef::new("full_name", ColType::Text),
            ColumnDef::new("score", ColType::Int64),
        ],
        0,
    )
    .unwrap();

    db.evolve_schema(
        "users",
        LensOp::SplitColumn {
            source_col: "full_name".into(),
            delimiter: " ".into(),
            left_col: "first".into(),
            right_col: "last".into(),
        },
    )
    .unwrap(); // v2
    db.evolve_schema(
        "users",
        LensOp::WidenIntToFloat {
            col_name: "score".into(),
        },
    )
    .unwrap(); // v3
    db.evolve_schema(
        "users",
        LensOp::AddColumn {
            col: ColumnDef::new("tier", ColType::Text),
            default: Cell::Known(Scalar::Text("free".into())),
        },
    )
    .unwrap(); // v4
    db.evolve_schema(
        "users",
        LensOp::RenameColumn {
            old_name: "tier".into(),
            new_name: "plan".into(),
        },
    )
    .unwrap(); // v5

    // v5 client inserts tricky rows: multi-word first name, single-word name (Null), trailing space,
    // fractional float score, Disputed score, and non-default plan!
    let rows_v5 = vec![
        vec![
            Cell::Known(Scalar::Int64(1)),
            Cell::Known(Scalar::Text("Mary Ann".into())),
            Cell::Known(Scalar::Text("Smith".into())),
            Cell::Known(Scalar::Float64(99.7)),
            Cell::Known(Scalar::Text("enterprise".into())),
        ],
        vec![
            Cell::Known(Scalar::Int64(2)),
            Cell::Known(Scalar::Text("Madonna".into())),
            Cell::Known(Scalar::Null),
            Cell::Known(Scalar::Float64(88.4)),
            Cell::Known(Scalar::Text("pro".into())),
        ],
        vec![
            Cell::Known(Scalar::Int64(3)),
            Cell::Known(Scalar::Text("Prince".into())),
            Cell::Known(Scalar::Text("".into())),
            Cell::Disputed(vec![Scalar::Float64(70.0), Scalar::Float64(80.0)]),
            Cell::Known(Scalar::Text("vip".into())),
        ],
    ];
    for r in &rows_v5 {
        db.put_row("users", Some(5), r.clone(), RowMeta::default())
            .unwrap();
    }

    // 1. GetPut Law live in RelationalDB: legacy v1 reads each row and writes it back unchanged ->
    // v5 MUST observe the EXACT original row with zero data loss!
    for (idx, orig_cells) in rows_v5.iter().enumerate() {
        let pk = Scalar::Int64((idx + 1) as i64);
        let as_v1 = db
            .get_row("users", &pk, Some(1), None, &Clearance::admin(), None)
            .unwrap()
            .unwrap();
        db.put_row("users", Some(1), as_v1.cells.clone(), as_v1.meta.clone())
            .unwrap();
        let after_v5 = db
            .get_row("users", &pk, Some(5), None, &Clearance::admin(), None)
            .unwrap()
            .unwrap();
        assert_eq!(
            after_v5.cells, *orig_cells,
            "Foster-Pierce GetPut violated on row {} after v1 round-trip write!",
            idx + 1
        );
    }

    // 2. Legacy v1 client updates ONLY `score = 85` on Mary Ann Smith (leaving full_name unchanged):
    // ("Mary Ann", "Smith") AND plan="enterprise" MUST both survive intact!
    let r1_v1 = db
        .get_row("users", &Scalar::Int64(1), Some(1), None, &Clearance::admin(), None)
        .unwrap()
        .unwrap();
    assert_eq!(r1_v1.cells[1], Cell::Known(Scalar::Text("Mary Ann Smith".into())));
    let mut updated_v1 = r1_v1.cells.clone();
    updated_v1[2] = Cell::Known(Scalar::Int64(85));
    db.put_row("users", Some(1), updated_v1, RowMeta::default())
        .unwrap();

    let r1_v5 = db
        .get_row("users", &Scalar::Int64(1), Some(5), None, &Clearance::admin(), None)
        .unwrap()
        .unwrap();
    assert_eq!(r1_v5.cells[1], Cell::Known(Scalar::Text("Mary Ann".into())));
    assert_eq!(r1_v5.cells[2], Cell::Known(Scalar::Text("Smith".into())));
    assert_eq!(r1_v5.cells[3], Cell::Known(Scalar::Float64(85.0)));
    assert_eq!(r1_v5.cells[4], Cell::Known(Scalar::Text("enterprise".into())));

    // 3. PutGet Law: when legacy v1 genuinely changes full_name to "Cher" (no space!),
    // v1 reads back "Cher" AND v5 sees ("Cher", Null) while STILL preserving plan="enterprise"!
    let mut cher_v1 = r1_v1.cells.clone();
    cher_v1[1] = Cell::Known(Scalar::Text("Cher".into()));
    cher_v1[2] = Cell::Known(Scalar::Int64(85));
    db.put_row("users", Some(1), cher_v1, RowMeta::default())
        .unwrap();

    let cher_back_v1 = db
        .get_row("users", &Scalar::Int64(1), Some(1), None, &Clearance::admin(), None)
        .unwrap()
        .unwrap();
    assert_eq!(cher_back_v1.cells[1], Cell::Known(Scalar::Text("Cher".into())));
    let cher_v5 = db
        .get_row("users", &Scalar::Int64(1), Some(5), None, &Clearance::admin(), None)
        .unwrap()
        .unwrap();
    assert_eq!(cher_v5.cells[1], Cell::Known(Scalar::Text("Cher".into())));
    assert_eq!(cher_v5.cells[2], Cell::Known(Scalar::Null));
    assert_eq!(cher_v5.cells[4], Cell::Known(Scalar::Text("enterprise".into())));
}
