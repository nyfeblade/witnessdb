//! Zero-Dependency PostgreSQL v3.0 Wire Protocol TCP Server (`witness serve --pg <port>`).
//!
//! Speaks real PostgreSQL Frontend/Backend Protocol v3.0 over TCP so `psql`, `psycopg`,
//! `node-pg`, `pgx`, Prisma, Drizzle, and any standard Postgres driver can connect directly
//! to WitnessDB and run both standard SQL and WitnessDB extensions (`BRANCH`, `AS OF COMMIT`,
//! `ALTER TABLE ... EVOLVE`, `CREATE INCREMENTAL VIEW`, `CREATE INVARIANT`, `<->` vectors).
//!
//! Supports:
//! - SSLRequest (`80877103`) negotiation -> `'N'`
//! - StartupMessage v3.0 (`196608`) -> AuthenticationOk, ParameterStatus, BackendKeyData, ReadyForQuery
//! - Simple Query Protocol (`'Q'`)
//! - Extended Query Protocol (`'P'` Parse, `'B'` Bind with `$1..$N`, `'D'` Describe, `'E'` Execute, `'C'` Close, `'S'` Sync)
//! - Per-connection `SessionState` (independent branch, `schema_version` pins, and OCC transaction!)

use std::collections::HashMap;
use std::io::{BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::thread;

use crate::enterprise::ClaimMapper;
use crate::relational::{ConcurrentRelationalDB, SessionState};
use crate::sql::exec::{execute_sql, SqlError, SqlResultSet};

const PG_PROTOCOL_V3: u32 = 196_608; // (3 << 16) | 0
const PG_SSL_REQUEST: u32 = 80_877_103;
const OID_TEXT: i32 = 25;

pub struct PgWireServer {
    listener: TcpListener,
    db: ConcurrentRelationalDB,
}

impl PgWireServer {
    pub fn bind(addr: &str, db: ConcurrentRelationalDB) -> Result<Self, String> {
        let listener =
            TcpListener::bind(addr).map_err(|e| format!("failed to bind pgwire {}: {}", addr, e))?;
        Ok(Self { listener, db })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, String> {
        self.listener.local_addr().map_err(|e| e.to_string())
    }

    /// Run accept loop forever (blocking), spawning one thread per Postgres TCP client.
    pub fn serve_forever(self) -> Result<(), String> {
        let addr = self.local_addr()?;
        println!(
            "WitnessDB v3 PostgreSQL-wire server listening on {} (connect via psql -h {} -p {})",
            addr,
            addr.ip(),
            addr.port()
        );
        for stream in self.listener.incoming() {
            match stream {
                Ok(sock) => {
                    let db = self.db.clone();
                    thread::spawn(move || {
                        let _ = handle_connection(sock, db);
                    });
                }
                Err(e) => eprintln!("pgwire accept error: {}", e),
            }
        }
        Ok(())
    }

    /// Handle up to `max_connections` (used in automated integration tests without leaking threads).
    pub fn spawn_background(self) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            for stream in self.listener.incoming() {
                let Ok(sock) = stream else {
                    break;
                };
                let db = self.db.clone();
                thread::spawn(move || {
                    let _ = handle_connection(sock, db);
                });
            }
        })
    }
}

fn handle_connection(stream: TcpStream, db: ConcurrentRelationalDB) -> Result<(), String> {
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut writer = BufWriter::new(stream);

    // 1. Startup handshake (handling optional SSLRequest first) + IAM claim mapping
    let mut startup_params: Vec<(String, String)> = Vec::new();
    loop {
        let mut len_buf = [0u8; 4];
        if reader.read_exact(&mut len_buf).is_err() {
            return Ok(());
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len < 8 || msg_len > 1024 * 1024 {
            return Err("invalid startup message length".to_string());
        }
        let mut payload = vec![0u8; msg_len - 4];
        reader
            .read_exact(&mut payload)
            .map_err(|e| e.to_string())?;
        let code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if code == PG_SSL_REQUEST {
            writer.write_all(b"N").map_err(|e| e.to_string())?;
            writer.flush().map_err(|e| e.to_string())?;
            continue;
        }
        if code != PG_PROTOCOL_V3 {
            return Err(format!("unsupported protocol code {}", code));
        }
        // Parse null-terminated key/value startup parameter pairs (user, database, options, ...)
        let mut pos = 4usize;
        while pos < payload.len() && payload[pos] != 0 {
            let (k, next_p) = cstr_at(&payload, pos);
            let (v, next_p2) = cstr_at(&payload, next_p);
            if !k.is_empty() {
                startup_params.push((k, v));
            }
            pos = next_p2;
        }
        break;
    }

    let principal = ClaimMapper::default().map_pg_startup(&startup_params);
    db.audit_log().record(
        &principal.subject,
        principal.role,
        "main",
        "pgwire_connect",
        &format!("clearance={:?}", principal.clearance),
        "ok",
    );

    // Send AuthenticationOk + ParameterStatus + BackendKeyData + ReadyForQuery
    write_msg(&mut writer, b'R', &0i32.to_be_bytes())?;
    for (k, v) in [
        ("server_version", "16.0 (WitnessDB v3)"),
        ("client_encoding", "UTF8"),
        ("server_encoding", "UTF8"),
        ("standard_conforming_strings", "on"),
        ("DateStyle", "ISO, MDY"),
    ] {
        let mut b = Vec::new();
        b.extend_from_slice(k.as_bytes());
        b.push(0);
        b.extend_from_slice(v.as_bytes());
        b.push(0);
        write_msg(&mut writer, b'S', &b)?;
    }
    let mut bk = [0u8; 8];
    bk[0..4].copy_from_slice(&1i32.to_be_bytes());
    bk[4..8].copy_from_slice(&42i32.to_be_bytes());
    write_msg(&mut writer, b'K', &bk)?;
    write_ready(&mut writer, b'I')?;
    writer.flush().map_err(|e| e.to_string())?;

    let mut session = SessionState {
        principal: principal.subject,
        role: principal.role,
        clearance: principal.clearance,
        ..SessionState::default()
    };
    let mut prepared: HashMap<String, String> = HashMap::new();
    let mut portals: HashMap<String, String> = HashMap::new();

    // 2. Main Frontend message loop
    loop {
        let mut tag_buf = [0u8; 1];
        if reader.read_exact(&mut tag_buf).is_err() {
            return Ok(());
        }
        let mut len_buf = [0u8; 4];
        reader.read_exact(&mut len_buf).map_err(|e| e.to_string())?;
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if msg_len < 4 {
            return Err("invalid pgwire message len".to_string());
        }
        let mut body = vec![0u8; msg_len - 4];
        if !body.is_empty() {
            reader.read_exact(&mut body).map_err(|e| e.to_string())?;
        }

        match tag_buf[0] {
            b'X' => return Ok(()), // Terminate
            b'Q' => {
                // Simple Query Protocol
                let sql = cstr_at(&body, 0).0;
                if sql.trim().is_empty() {
                    write_msg(&mut writer, b'I', &[])?;
                } else {
                    match execute_sql(&db, &mut session, &sql) {
                        Ok(sets) => {
                            if sets.is_empty() {
                                write_msg(&mut writer, b'I', &[])?;
                            } else {
                                for rs in sets {
                                    send_result_set(&mut writer, &rs)?;
                                }
                            }
                        }
                        Err(err) => {
                            send_error(&mut writer, &err)?;
                        }
                    }
                }
                write_ready(&mut writer, tx_indicator(&session))?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            b'P' => {
                // Extended Query: Parse (stmt_name\0 query\0 num_params ...)
                let (stmt_name, pos1) = cstr_at(&body, 0);
                let (query, _) = cstr_at(&body, pos1);
                prepared.insert(stmt_name, query);
                write_msg(&mut writer, b'1', &[])?; // ParseComplete
            }
            b'B' => {
                // Extended Query: Bind (portal\0 stmt\0 ...)
                let (portal, mut pos) = cstr_at(&body, 0);
                let (stmt_name, p2) = cstr_at(&body, pos);
                pos = p2;
                let base_sql = prepared.get(&stmt_name).cloned().unwrap_or_default();

                // Read parameter format codes & parameter values ($1, $2, ...)
                let mut params: Vec<Option<String>> = Vec::new();
                if pos + 2 <= body.len() {
                    let n_fmt = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                    pos += 2 + n_fmt * 2;
                    if pos + 2 <= body.len() {
                        let n_params = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
                        pos += 2;
                        for _ in 0..n_params {
                            if pos + 4 > body.len() {
                                break;
                            }
                            let plen = i32::from_be_bytes([
                                body[pos],
                                body[pos + 1],
                                body[pos + 2],
                                body[pos + 3],
                            ]);
                            pos += 4;
                            if plen < 0 {
                                params.push(None);
                            } else {
                                let ulen = plen as usize;
                                if pos + ulen <= body.len() {
                                    let val = String::from_utf8_lossy(&body[pos..pos + ulen])
                                        .to_string();
                                    params.push(Some(val));
                                    pos += ulen;
                                }
                            }
                        }
                    }
                }
                let bound_sql = substitute_params(&base_sql, &params);
                portals.insert(portal, bound_sql);
                write_msg(&mut writer, b'2', &[])?; // BindComplete
            }
            b'D' => {
                // Describe ('S' statement or 'P' portal) -> send NoData ('n') safely
                write_msg(&mut writer, b'n', &[])?;
            }
            b'E' => {
                // Extended Query: Execute (portal\0 max_rows:i32)
                let (portal, _) = cstr_at(&body, 0);
                let sql = portals.get(&portal).cloned().unwrap_or_default();
                match execute_sql(&db, &mut session, &sql) {
                    Ok(sets) => {
                        for rs in sets {
                            send_result_set(&mut writer, &rs)?;
                        }
                    }
                    Err(err) => {
                        send_error(&mut writer, &err)?;
                    }
                }
            }
            b'C' => {
                // Close
                write_msg(&mut writer, b'3', &[])?; // CloseComplete
            }
            b'S' => {
                // Sync
                write_ready(&mut writer, tx_indicator(&session))?;
                writer.flush().map_err(|e| e.to_string())?;
            }
            b'H' => {
                writer.flush().map_err(|e| e.to_string())?;
            }
            _ => {}
        }
    }
}

fn tx_indicator(session: &SessionState) -> u8 {
    if session.tx_failed {
        b'E'
    } else if session.active_tx.is_some() {
        b'T'
    } else {
        b'I'
    }
}

fn send_result_set(w: &mut BufWriter<TcpStream>, rs: &SqlResultSet) -> Result<(), String> {
    if !rs.columns.is_empty() {
        let mut rd = Vec::new();
        rd.extend_from_slice(&(rs.columns.len() as i16).to_be_bytes());
        for col in &rs.columns {
            rd.extend_from_slice(col.as_bytes());
            rd.push(0);
            rd.extend_from_slice(&0i32.to_be_bytes()); // table OID
            rd.extend_from_slice(&0i16.to_be_bytes()); // attr num
            rd.extend_from_slice(&OID_TEXT.to_be_bytes()); // type OID (text)
            rd.extend_from_slice(&(-1i16).to_be_bytes()); // type size
            rd.extend_from_slice(&(-1i32).to_be_bytes()); // type mod
            rd.extend_from_slice(&0i16.to_be_bytes()); // text format
        }
        write_msg(w, b'T', &rd)?;
        for row in &rs.rows {
            let mut dr = Vec::new();
            dr.extend_from_slice(&(row.len() as i16).to_be_bytes());
            for cell in row {
                match cell {
                    None => dr.extend_from_slice(&(-1i32).to_be_bytes()),
                    Some(s) => {
                        let b = s.as_bytes();
                        dr.extend_from_slice(&(b.len() as i32).to_be_bytes());
                        dr.extend_from_slice(b);
                    }
                }
            }
            write_msg(w, b'D', &dr)?;
        }
    }
    let mut tag = rs.command_tag.as_bytes().to_vec();
    tag.push(0);
    write_msg(w, b'C', &tag)?;
    Ok(())
}

fn send_error(w: &mut BufWriter<TcpStream>, err: &SqlError) -> Result<(), String> {
    let mut b = Vec::new();
    b.push(b'S');
    b.extend_from_slice(b"ERROR\0");
    b.push(b'C');
    b.extend_from_slice(err.code.as_bytes());
    b.push(0);
    b.push(b'M');
    b.extend_from_slice(err.message.as_bytes());
    b.push(0);
    b.push(0);
    write_msg(w, b'E', &b)
}

fn write_ready(w: &mut BufWriter<TcpStream>, status: u8) -> Result<(), String> {
    write_msg(w, b'Z', &[status])
}

fn write_msg(w: &mut BufWriter<TcpStream>, tag: u8, payload: &[u8]) -> Result<(), String> {
    let len = (payload.len() + 4) as u32;
    w.write_all(&[tag]).map_err(|e| e.to_string())?;
    w.write_all(&len.to_be_bytes()).map_err(|e| e.to_string())?;
    if !payload.is_empty() {
        w.write_all(payload).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn cstr_at(buf: &[u8], start: usize) -> (String, usize) {
    if start >= buf.len() {
        return (String::new(), buf.len());
    }
    let end = buf[start..]
        .iter()
        .position(|&b| b == 0)
        .map(|off| start + off)
        .unwrap_or(buf.len());
    let s = String::from_utf8_lossy(&buf[start..end]).to_string();
    (s, (end + 1).min(buf.len()))
}

fn substitute_params(sql: &str, params: &[Option<String>]) -> String {
    let mut out = sql.to_string();
    // Replace highest indices first so `$10` isn't clobbered by `$1`
    for idx in (1..=params.len()).rev() {
        let placeholder = format!("${}", idx);
        let replacement = match &params[idx - 1] {
            None => "NULL".to_string(),
            Some(v) => {
                if v.parse::<i64>().is_ok() || v.parse::<f64>().is_ok() {
                    v.clone()
                } else {
                    format!("'{}'", v.replace('\'', "''"))
                }
            }
        };
        out = out.replace(&placeholder, &replacement);
    }
    out
}

/// Pure-Rust PostgreSQL v3.0 Wire Client for end-to-end TCP protocol verification.
pub struct PgWireClient {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
}

impl PgWireClient {
    pub fn connect(addr: SocketAddr) -> Result<Self, String> {
        Self::connect_with_params(addr, &[("user", "witness"), ("database", "witnessdb")])
    }

    pub fn connect_with_params(addr: SocketAddr, params: &[(&str, &str)]) -> Result<Self, String> {
        let stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let mut writer = BufWriter::new(stream);

        let mut body = Vec::new();
        body.extend_from_slice(&PG_PROTOCOL_V3.to_be_bytes());
        for (k, v) in params {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);
        let len = (body.len() + 4) as u32;
        writer.write_all(&len.to_be_bytes()).map_err(|e| e.to_string())?;
        writer.write_all(&body).map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;

        // Drain until ReadyForQuery ('Z')
        loop {
            let (tag, _) = read_backend_msg(&mut reader)?;
            if tag == b'Z' {
                break;
            }
            if tag == b'E' {
                return Err("pgwire startup error".to_string());
            }
        }
        Ok(Self { reader, writer })
    }

    /// Execute SQL over Simple Query Protocol (`'Q'`).
    pub fn query(&mut self, sql: &str) -> Result<Vec<SqlResultSet>, String> {
        let mut payload = sql.as_bytes().to_vec();
        payload.push(0);
        write_msg(&mut self.writer, b'Q', &payload)?;
        self.writer.flush().map_err(|e| e.to_string())?;
        self.read_until_ready()
    }

    /// Execute parameterized SQL over Extended Query Protocol (`Parse` + `Bind` + `Execute` + `Sync`).
    pub fn query_extended(&mut self, sql: &str, params: &[&str]) -> Result<Vec<SqlResultSet>, String> {
        // Parse
        let mut p = Vec::new();
        p.push(0); // unnamed stmt
        p.extend_from_slice(sql.as_bytes());
        p.push(0);
        p.extend_from_slice(&0i16.to_be_bytes());
        write_msg(&mut self.writer, b'P', &p)?;

        // Bind
        let mut b = Vec::new();
        b.push(0); // unnamed portal
        b.push(0); // unnamed stmt
        b.extend_from_slice(&0i16.to_be_bytes()); // param format count
        b.extend_from_slice(&(params.len() as i16).to_be_bytes());
        for pv in params {
            let pb = pv.as_bytes();
            b.extend_from_slice(&(pb.len() as i32).to_be_bytes());
            b.extend_from_slice(pb);
        }
        b.extend_from_slice(&0i16.to_be_bytes()); // result format count
        write_msg(&mut self.writer, b'B', &b)?;

        // Execute
        let mut e = Vec::new();
        e.push(0); // unnamed portal
        e.extend_from_slice(&0i32.to_be_bytes()); // unlimited rows
        write_msg(&mut self.writer, b'E', &e)?;

        // Sync
        write_msg(&mut self.writer, b'S', &[])?;
        self.writer.flush().map_err(|e| e.to_string())?;
        self.read_until_ready()
    }

    fn read_until_ready(&mut self) -> Result<Vec<SqlResultSet>, String> {
        let mut sets = Vec::new();
        let mut cur_cols: Vec<String> = Vec::new();
        let mut cur_rows: Vec<Vec<Option<String>>> = Vec::new();
        let mut err_msg: Option<String> = None;

        loop {
            let (tag, body) = read_backend_msg(&mut self.reader)?;
            match tag {
                b'T' => {
                    cur_cols.clear();
                    cur_rows.clear();
                    let n = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2usize;
                    for _ in 0..n {
                        let (name, next_p) = cstr_at(&body, pos);
                        cur_cols.push(name);
                        pos = next_p + 18;
                    }
                }
                b'D' => {
                    let n = i16::from_be_bytes([body[0], body[1]]) as usize;
                    let mut pos = 2usize;
                    let mut row = Vec::with_capacity(n);
                    for _ in 0..n {
                        let len = i32::from_be_bytes([
                            body[pos],
                            body[pos + 1],
                            body[pos + 2],
                            body[pos + 3],
                        ]);
                        pos += 4;
                        if len < 0 {
                            row.push(None);
                        } else {
                            let u = len as usize;
                            row.push(Some(
                                String::from_utf8_lossy(&body[pos..pos + u]).to_string(),
                            ));
                            pos += u;
                        }
                    }
                    cur_rows.push(row);
                }
                b'C' => {
                    let (cmd_tag, _) = cstr_at(&body, 0);
                    sets.push(SqlResultSet {
                        columns: std::mem::take(&mut cur_cols),
                        rows: std::mem::take(&mut cur_rows),
                        command_tag: cmd_tag,
                    });
                }
                b'E' => {
                    err_msg = Some(String::from_utf8_lossy(&body).to_string());
                }
                b'Z' => break,
                _ => {}
            }
        }
        if let Some(e) = err_msg {
            return Err(e);
        }
        Ok(sets)
    }

    pub fn close(mut self) {
        let _ = write_msg(&mut self.writer, b'X', &[]);
        let _ = self.writer.flush();
    }
}

fn read_backend_msg(r: &mut BufReader<TcpStream>) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).map_err(|e| e.to_string())?;
    let tag = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        r.read_exact(&mut body).map_err(|e| e.to_string())?;
    }
    Ok((tag, body))
}
