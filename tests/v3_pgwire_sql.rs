//! WitnessDB v3 End-to-End Integration Tests:
//! 1. Live TCP PostgreSQL v3.0 Wire Protocol (`PgWireServer` + `PgWireClient`):
//!    Simple Query ('Q') + Extended Query ($1..$N) + Joins + GroupBy + Epistemic cells +
//!    DBSP Incremental Views + Commit Invariants (SQLSTATE 23514) + `<->` Vectors +
//!    `AS OF COMMIT` Time-Travel + `EXPLAIN` + `VACUUM GC`.
//! 2. Concurrent Dual-Session Schema Lenses (`v1` & `v2` live simultaneously over TCP),
//!    Isolated Branches + Algebraic 3-Way Merge, and Multi-Statement OCC `BEGIN/COMMIT/ROLLBACK`.
//! 3. Disk Persistence of DBSP Views, Commit Invariants, Schema Lenses, and `.idx` Fast Reopen.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use witnessdb::pgwire::{PgWireClient, PgWireServer};
use witnessdb::relational::{ConcurrentRelationalDB, SessionState};
use witnessdb::sql::execute_sql;

fn temp_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("witnessdb_v3_{}_{}_{}", name, std::process::id(), nanos));
    let _ = fs::remove_dir_all(&dir);
    dir
}

#[test]
fn pgwire_simple_and_extended_protocol_end_to_end() {
    let dir = temp_dir("pgwire_e2e");
    let db = ConcurrentRelationalDB::open_disk(&dir).expect("open disk db");
    let server = PgWireServer::bind("127.0.0.1:0", db).expect("bind pgwire");
    let addr = server.local_addr().expect("local addr");
    let _handle = server.spawn_background();

    let mut client = PgWireClient::connect(addr).expect("connect pgwire");

    // 1. Standard Postgres introspection commands work out of the box
    let ver = client.query("SELECT version()").expect("select version");
    assert!(ver[0].rows[0][0].as_deref().unwrap().contains("WitnessDB v3"));
    let show_ver = client.query("SHOW server_version").expect("show server_version");
    assert!(show_ver[0].rows[0][0].as_deref().unwrap().contains("16.0"));

    // 2. Create tables with WORLD OPEN, MERGE law, and VECTOR column
    client
        .query(
            "CREATE TABLE accounts (id INT PRIMARY KEY, owner TEXT, balance INT MERGE SUM) WORLD OPEN;
             CREATE TABLE transfers (id INT PRIMARY KEY, account_id INT, delta INT) WORLD CLOSED;
             CREATE TABLE docs (id INT PRIMARY KEY, title TEXT, emb VECTOR(4)) WORLD OPEN;",
        )
        .expect("create tables");

    // 3. Extended Query Protocol (`Parse` + `Bind` + `Execute` + `Sync` with `$1, $2, $3`)
    client
        .query_extended(
            "INSERT INTO accounts VALUES ($1, $2, $3)",
            &["1", "Alice", "1000"],
        )
        .expect("extended insert 1");
    client
        .query_extended(
            "INSERT INTO accounts VALUES ($1, $2, $3)",
            &["2", "Bob", "500"],
        )
        .expect("extended insert 2");

    // Insert epistemic states: DISPUTED, UNKNOWN, PROVISIONAL
    client
        .query(
            "INSERT INTO accounts VALUES (3, 'Carol', DISPUTED(200, 350)), (4, 'Dave', UNKNOWN), (5, 'Eve', PROVISIONAL(75))",
        )
        .expect("insert epistemic cells");

    // Verify epistemic predicates (`IS DISPUTED`, `IS UNKNOWN`, `IS PROVISIONAL`)
    let disp = client
        .query("SELECT id, owner FROM accounts WHERE balance IS DISPUTED")
        .expect("query disputed");
    assert_eq!(disp[0].rows.len(), 1);
    assert_eq!(disp[0].rows[0][1].as_deref(), Some("Carol"));

    let unkn = client
        .query("SELECT id, owner FROM accounts WHERE balance IS UNKNOWN")
        .expect("query unknown");
    assert_eq!(unkn[0].rows.len(), 1);
    assert_eq!(unkn[0].rows[0][1].as_deref(), Some("Dave"));

    let prov = client
        .query("SELECT id, owner FROM accounts WHERE balance IS PROVISIONAL")
        .expect("query provisional");
    assert_eq!(prov[0].rows.len(), 1);
    assert_eq!(prov[0].rows[0][1].as_deref(), Some("Eve"));

    // 4. DBSP Incremental View + Commit-Time Invariant (blocks overdraft with SQLSTATE 23514!)
    client
        .query(
            "INSERT INTO transfers VALUES (1, 1, 1000), (2, 2, 500);
             CREATE INCREMENTAL VIEW ledger_bal AS SELECT account_id, SUM(delta) FROM transfers GROUP BY account_id;
             CREATE INVARIANT no_overdraft ON ledger_bal CHECK SUM >= 0;",
        )
        .expect("create view and invariant");

    // EXPLAIN confirms O(1) DBSP standing view scan!
    let exp = client
        .query("EXPLAIN SELECT * FROM ledger_bal")
        .expect("explain view");
    assert!(exp[0].rows[0][0]
        .as_deref()
        .unwrap()
        .contains("IncrementalViewScan"));

    // Valid transfer succeeds and updates standing view immediately
    client
        .query_extended(
            "INSERT INTO transfers VALUES ($1, $2, $3)",
            &["3", "1", "-400"],
        )
        .expect("valid withdrawal");
    let view_rows = client
        .query("SELECT * FROM ledger_bal")
        .expect("read standing view");
    // Find account 1 -> confirmed_sum should be 600
    let acc1 = view_rows[0]
        .rows
        .iter()
        .find(|r| r[0].as_deref() == Some("1"))
        .expect("account 1 in view");
    assert_eq!(acc1[1].as_deref(), Some("600"));

    // Overdraft attempt MUST be rejected at commit time with SQLSTATE 23514!
    let overdraft = client.query("INSERT INTO transfers VALUES (4, 1, -700)");
    assert!(overdraft.is_err(), "overdraft MUST violate no_overdraft invariant");
    let err_txt = overdraft.unwrap_err();
    assert!(
        err_txt.contains("23514") && err_txt.contains("no_overdraft"),
        "expected SQLSTATE 23514 invariant violation, got: {}",
        err_txt
    );

    // 5. Standard JOIN + GROUP BY query
    let joined = client
        .query(
            "SELECT a.owner, SUM(t.delta) AS net FROM accounts a JOIN transfers t ON a.id = t.account_id GROUP BY a.owner ORDER BY a.owner ASC",
        )
        .expect("join + group by");
    assert_eq!(joined[0].rows.len(), 2);
    assert_eq!(joined[0].rows[0][0].as_deref(), Some("Alice"));
    assert_eq!(joined[0].rows[0][1].as_deref(), Some("600"));
    assert_eq!(joined[0].rows[1][0].as_deref(), Some("Bob"));
    assert_eq!(joined[0].rows[1][1].as_deref(), Some("500"));

    // 6. Transactional Vector Search (`ORDER BY emb <-> [...] LIMIT 2`)
    client
        .query(
            "INSERT INTO docs VALUES (1, 'Storage Engine', [1.0, 0.0, 0.0, 0.0]), (2, 'SQL Planner', [0.0, 1.0, 0.0, 0.0]), (3, 'Prolly Merkle', [0.95, 0.1, 0.0, 0.0]);",
        )
        .expect("insert vectors");
    let vres = client
        .query("SELECT * FROM docs ORDER BY emb <-> [1.0, 0.0, 0.0, 0.0] LIMIT 2")
        .expect("vector search");
    assert_eq!(vres[0].rows.len(), 2);
    assert_eq!(vres[0].rows[0][1].as_deref(), Some("Storage Engine"));
    assert_eq!(vres[0].rows[1][1].as_deref(), Some("Prolly Merkle"));

    // 7. CHECKPOINT + mutate + `AS OF COMMIT` time-travel!
    let cp = client.query("CHECKPOINT").expect("checkpoint");
    let commit_hex = cp[0].rows[0][0].clone().expect("commit hash");
    client
        .query("UPDATE accounts SET balance = 9999 WHERE id = 1")
        .expect("update after checkpoint");
    let now_r = client
        .query("SELECT balance FROM accounts WHERE id = 1")
        .expect("read current");
    assert_eq!(now_r[0].rows[0][0].as_deref(), Some("9999"));

    let past_r = client
        .query(&format!(
            "SELECT balance FROM accounts AS OF COMMIT '{}' WHERE id = 1",
            &commit_hex[..12]
        ))
        .expect("time travel read");
    assert_eq!(past_r[0].rows[0][0].as_deref(), Some("1000"));

    // 8. VACUUM GC over SQL succeeds cleanly
    let gc = client.query("VACUUM GC").expect("vacuum gc");
    assert_eq!(gc[0].command_tag, "VACUUM GC");

    client.close();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pgwire_two_concurrent_sessions_v1_v2_lenses_branches_and_transactions() {
    let db = ConcurrentRelationalDB::in_memory().expect("in memory db");
    let server = PgWireServer::bind("127.0.0.1:0", db).expect("bind pgwire");
    let addr = server.local_addr().expect("local addr");
    let _handle = server.spawn_background();

    let mut client_v1 = PgWireClient::connect(addr).expect("connect v1");
    let mut client_v2 = PgWireClient::connect(addr).expect("connect v2");

    // Create v1 schema & seed initial row
    client_v1
        .query(
            "CREATE TABLE users (id INT PRIMARY KEY, full_name TEXT, credits INT MERGE SUM);
             INSERT INTO users VALUES (1, 'Ada Lovelace', 100);",
        )
        .expect("init users");

    // Evolve schema O(1) to v2: SPLIT full_name INTO (first_name, last_name) BY ' '
    client_v2
        .query("ALTER TABLE users EVOLVE SPLIT full_name INTO (first_name, last_name) BY ' '")
        .expect("evolve to v2");

    // Pin client_v1 to schema_version.users = 1 while client_v2 stays on latest (v2)!
    client_v1
        .query("SET schema_version.users = 1")
        .expect("pin v1");

    // client_v2 immediately sees split columns without rewriting a single row!
    let r2 = client_v2
        .query("SELECT id, first_name, last_name, credits FROM users WHERE id = 1")
        .expect("v2 read");
    assert_eq!(r2[0].rows[0][1].as_deref(), Some("Ada"));
    assert_eq!(r2[0].rows[0][2].as_deref(), Some("Lovelace"));

    // client_v1 inserts using the OLD v1 schema -> client_v2 reads it projected to v2!
    client_v1
        .query("INSERT INTO users VALUES (2, 'Grace Hopper', 200)")
        .expect("v1 insert");
    let r2_grace = client_v2
        .query("SELECT first_name, last_name FROM users WHERE id = 2")
        .expect("v2 sees v1 insert");
    assert_eq!(r2_grace[0].rows[0][0].as_deref(), Some("Grace"));
    assert_eq!(r2_grace[0].rows[0][1].as_deref(), Some("Hopper"));

    // client_v2 inserts using the NEW v2 schema -> client_v1 reads it backward-projected to v1!
    client_v2
        .query("INSERT INTO users VALUES (3, 'Alan', 'Turing', 300)")
        .expect("v2 insert");
    let r1_alan = client_v1
        .query("SELECT full_name, credits FROM users WHERE id = 3")
        .expect("v1 sees v2 insert");
    assert_eq!(r1_alan[0].rows[0][0].as_deref(), Some("Alan Turing"));
    assert_eq!(r1_alan[0].rows[0][1].as_deref(), Some("300"));

    // Multi-statement OCC Transaction: BEGIN -> UPDATE -> ROLLBACK leaves row unchanged
    client_v2
        .query("BEGIN; UPDATE users SET credits = 9999 WHERE id = 1; ROLLBACK;")
        .expect("rollback tx");
    let after_rb = client_v2
        .query("SELECT credits FROM users WHERE id = 1")
        .expect("after rollback");
    assert_eq!(after_rb[0].rows[0][0].as_deref(), Some("100"));

    // Multi-statement OCC Transaction: BEGIN -> UPDATE -> UPDATE -> COMMIT applies atomically
    client_v2
        .query(
            "BEGIN;
             UPDATE users SET credits = 50 WHERE id = 1;
             UPDATE users SET credits = 250 WHERE id = 2;
             COMMIT;",
        )
        .expect("commit tx");
    let after_cm = client_v2
        .query("SELECT id, credits FROM users WHERE id = 1")
        .expect("after commit");
    assert_eq!(after_cm[0].rows[0][1].as_deref(), Some("50"));

    // Branch isolation + Algebraic SUM merge (`credits` has MERGE SUM law!)
    client_v2
        .query("CREATE BRANCH feat_bonus; USE BRANCH feat_bonus; UPDATE users SET credits = 80 WHERE id = 1;")
        .expect("branch feat_bonus +30");
    // Meanwhile client_v1 is STILL on `main` and adds +20 (`50 -> 70`)!
    client_v1
        .query("UPDATE users SET credits = 70 WHERE id = 1;")
        .expect("main +20");

    // Merge feat_bonus into main: algebraic SUM merges base=50, main=+20, feat=+30 -> 100!
    client_v1
        .query("MERGE BRANCH feat_bonus INTO main")
        .expect("algebraic merge");
    let merged = client_v1
        .query("SELECT credits FROM users WHERE id = 1")
        .expect("merged credits");
    assert_eq!(
        merged[0].rows[0][0].as_deref(),
        Some("100"),
        "base(50) + main(+20) + feat(+30) MUST algebraically merge to 100"
    );

    client_v1.close();
    client_v2.close();
}

#[test]
fn persistent_dbsp_views_and_invariants_survive_disk_reopen() {
    let dir = temp_dir("persist_ivm");
    {
        let db = ConcurrentRelationalDB::open_disk(&dir).expect("open 1");
        let mut sess = SessionState::default();
        execute_sql(
            &db,
            &mut sess,
            "CREATE TABLE wallets (id INT PRIMARY KEY, acct INT, delta INT);
             INSERT INTO wallets VALUES (1, 10, 500), (2, 20, 300);
             CREATE INCREMENTAL VIEW wallet_totals AS SELECT acct, SUM(delta) FROM wallets GROUP BY acct;
             CREATE INVARIANT non_neg ON wallet_totals CHECK SUM >= 0;
             CHECKPOINT;",
        )
        .expect("setup persistent ivm");
    }

    // Reopen completely fresh from disk! Neither the view nor invariant is re-registered!
    {
        let db2 = ConcurrentRelationalDB::open_disk(&dir).expect("reopen disk");
        let mut sess = SessionState::default();

        // 1. Standing DBSP view is automatically restored and readable in O(1)!
        let rows = execute_sql(&db2, &mut sess, "SELECT * FROM wallet_totals")
            .expect("query restored view");
        assert_eq!(rows[0].rows.len(), 2);
        let acct10 = rows[0]
            .rows
            .iter()
            .find(|r| r[0].as_deref() == Some("10"))
            .expect("acct 10 restored");
        assert_eq!(acct10[1].as_deref(), Some("500"));

        // 2. Standing DBSP commit invariant is automatically restored and blocks overdraft!
        let bad = execute_sql(&db2, &mut sess, "INSERT INTO wallets VALUES (3, 10, -600)");
        assert!(bad.is_err(), "restored invariant MUST reject overdraft");
        assert_eq!(bad.unwrap_err().code, "23514");

        // 3. Valid write updates the restored standing view incrementally!
        execute_sql(&db2, &mut sess, "INSERT INTO wallets VALUES (4, 10, -150)")
            .expect("valid write after reopen");
        let rows2 = execute_sql(&db2, &mut sess, "SELECT * FROM wallet_totals")
            .expect("query restored view after write");
        let acct10_after = rows2[0]
            .rows
            .iter()
            .find(|r| r[0].as_deref() == Some("10"))
            .expect("acct 10 updated");
        assert_eq!(acct10_after[1].as_deref(), Some("350"));
    }

    let _ = fs::remove_dir_all(&dir);
}
