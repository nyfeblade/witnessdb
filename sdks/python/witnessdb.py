"""
Zero-Dependency Python SDK for WitnessDB (PostgreSQL v3.0 Wire Protocol).

Covers all three WitnessDB pillars directly over TCP (`witness serve --pg`):
  1. "Git for Truth": slash branches (`agent/task-42`), atomic unified merges, Lane 2 proposals
  2. "Live Self-Consistent World Model": `supersede_source` causal ripple, `world_health`, BM25, bounded graph walk
  3. "Auditable AI System of Record": `audit_belief` cryptographic certificates, GDPR `shred_subject`, IAM startup claims
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence


PG_PROTOCOL_V3 = 196608


class WitnessError(RuntimeError):
    """Error returned by WitnessDB over PostgreSQL wire protocol."""


@dataclass
class QueryResult:
    columns: List[str]
    rows: List[List[Optional[str]]]
    command_tag: str

    def dicts(self) -> List[Dict[str, Optional[str]]]:
        return [dict(zip(self.columns, row)) for row in self.rows]


class SourceRef:
    """Canonical SourceArtifact ID builders (`repo:path@commit`, `adr:id`, `run:id`, `eval:id`)."""

    @staticmethod
    def repo(path: str, commit: str) -> str:
        clean = path.strip().lstrip("./").lstrip("/")
        if not clean or ".." in clean or "@" in clean or not commit.strip():
            raise ValueError(f"invalid repo SourceRef: {path!r}@{commit!r}")
        return f"repo:{clean}@{commit.strip()}"

    @staticmethod
    def adr(adr_id: str) -> str:
        return f"adr:{adr_id.strip()}"

    @staticmethod
    def run(run_id: str) -> str:
        return f"run:{run_id.strip()}"

    @staticmethod
    def eval(eval_id: str) -> str:
        return f"eval:{eval_id.strip()}"


def _sql_quote(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def _sql_literal(v: Any) -> str:
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, (int, float)):
        return str(v)
    return _sql_quote(str(v))


class WitnessClient:
    """Pure-Python stdlib PostgreSQL v3.0 wire client for WitnessDB."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5432,
        user: str = "witness",
        database: str = "witnessdb",
        role: Optional[str] = None,
        teams: Optional[Sequence[str]] = None,
        private_scopes: Optional[Sequence[str]] = None,
        secret_access: bool = False,
        timeout: float = 15.0,
    ) -> None:
        self._sock = socket.create_connection((host, port), timeout=timeout)
        self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._buf = bytearray()

        params: Dict[str, str] = {"user": user, "database": database}
        opts: List[str] = []
        if role is not None:
            opts.append(f"role={role}")
        if teams:
            opts.append("teams=" + ",".join(teams))
        if private_scopes:
            opts.append("private=" + ",".join(private_scopes))
        if secret_access:
            opts.append("secret=true")
        if opts:
            params["options"] = ";".join(opts)

        body = bytearray(struct.pack(">I", PG_PROTOCOL_V3))
        for k, v in params.items():
            body.extend(k.encode("utf-8") + b"\x00" + v.encode("utf-8") + b"\x00")
        body.append(0)
        self._sock.sendall(struct.pack(">I", len(body) + 4) + bytes(body))

        while True:
            tag, payload = self._read_msg()
            if tag == b"Z":
                break
            if tag == b"E":
                raise WitnessError(payload.decode("utf-8", errors="replace"))

    def __enter__(self) -> "WitnessClient":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        try:
            self._send_msg(b"X", b"")
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass

    def _send_msg(self, tag: bytes, payload: bytes) -> None:
        hdr = tag + struct.pack(">I", len(payload) + 4)
        self._sock.sendall(hdr + payload)

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise WitnessError("connection closed by WitnessDB server")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _read_msg(self) -> tuple[bytes, bytes]:
        hdr = self._read_exact(5)
        tag = hdr[:1]
        length = struct.unpack(">I", hdr[1:5])[0]
        body = self._read_exact(max(0, length - 4))
        return tag, body

    def query(self, sql: str) -> List[QueryResult]:
        """Execute one or more SQL statements over Simple Query Protocol."""
        self._send_msg(b"Q", sql.encode("utf-8") + b"\x00")
        return self._read_until_ready()

    def query_params(self, sql: str, params: Sequence[Any]) -> List[QueryResult]:
        """Execute parameterized SQL ($1..$N) over Extended Query Protocol."""
        p = b"\x00" + sql.encode("utf-8") + b"\x00" + struct.pack(">h", 0)
        self._send_msg(b"P", p)

        b = bytearray(b"\x00\x00" + struct.pack(">hh", 0, len(params)))
        for val in params:
            if val is None:
                b.extend(struct.pack(">i", -1))
            else:
                raw = str(val).encode("utf-8")
                b.extend(struct.pack(">i", len(raw)) + raw)
        b.extend(struct.pack(">h", 0))
        self._send_msg(b"B", bytes(b))
        self._send_msg(b"E", b"\x00" + struct.pack(">i", 0))
        self._send_msg(b"S", b"")
        return self._read_until_ready()

    def _read_until_ready(self) -> List[QueryResult]:
        results: List[QueryResult] = []
        cols: List[str] = []
        rows: List[List[Optional[str]]] = []
        err: Optional[str] = None

        while True:
            tag, body = self._read_msg()
            if tag == b"T":
                cols = []
                rows = []
                n = struct.unpack(">h", body[:2])[0]
                pos = 2
                for _ in range(n):
                    end = body.index(0, pos)
                    cols.append(body[pos:end].decode("utf-8", errors="replace"))
                    pos = end + 1 + 18
            elif tag == b"D":
                n = struct.unpack(">h", body[:2])[0]
                pos = 2
                row: List[Optional[str]] = []
                for _ in range(n):
                    clen = struct.unpack(">i", body[pos : pos + 4])[0]
                    pos += 4
                    if clen < 0:
                        row.append(None)
                    else:
                        row.append(body[pos : pos + clen].decode("utf-8", errors="replace"))
                        pos += clen
                rows.append(row)
            elif tag == b"C":
                end = body.index(0) if 0 in body else len(body)
                cmd_tag = body[:end].decode("utf-8", errors="replace")
                results.append(QueryResult(columns=cols, rows=rows, command_tag=cmd_tag))
                cols = []
                rows = []
            elif tag == b"E":
                err = body.decode("utf-8", errors="replace")
            elif tag == b"Z":
                break
        if err is not None:
            raise WitnessError(err)
        return results

    # --- Pillar 1: Git for Truth ---
    def branch_fork(self, name: str, from_branch: Optional[str] = None) -> QueryResult:
        stmt = f"CREATE BRANCH {_sql_quote(name)}"
        if from_branch:
            stmt += f" FROM {_sql_quote(from_branch)}"
        return self.query(stmt)[0]

    def branch_use(self, name: str) -> QueryResult:
        return self.query(f"USE BRANCH {_sql_quote(name)}")[0]

    def branch_merge(self, source: str, into: Optional[str] = None) -> QueryResult:
        stmt = f"MERGE BRANCH {_sql_quote(source)}"
        if into:
            stmt += f" INTO {_sql_quote(into)}"
        return self.query(stmt)[0]

    def register_source(
        self,
        source_ref: str,
        body: str,
        name: Optional[str] = None,
        encrypt_subject: Optional[str] = None,
    ) -> QueryResult:
        stmt = f"REGISTER SOURCE {_sql_quote(source_ref)}"
        if name:
            stmt += f" NAME {_sql_quote(name)}"
        stmt += f" BODY {_sql_quote(body)}"
        if encrypt_subject:
            stmt += f" ENCRYPT SUBJECT {_sql_quote(encrypt_subject)}"
        return self.query(stmt)[0]

    def propose(
        self,
        entity: str,
        attribute: str,
        value: Any,
        source_ref: Optional[str] = None,
        quote: Optional[str] = None,
        derived_from: Optional[Sequence[str]] = None,
        lane: int = 2,
    ) -> QueryResult:
        stmt = f"PROPOSE {_sql_quote(entity)} {_sql_quote(attribute)} = {_sql_literal(value)}"
        if source_ref:
            stmt += f" SOURCE {_sql_quote(source_ref)}"
        if quote:
            stmt += f" QUOTE {_sql_quote(quote)}"
        if derived_from:
            for dep in derived_from:
                stmt += f" DERIVED_FROM {_sql_quote(dep)}"
        stmt += f" LANE {lane}"
        return self.query(stmt)[0]

    def show_proposals(self) -> List[Dict[str, Optional[str]]]:
        return self.query("SHOW PROPOSALS")[0].dicts()

    def accept_proposal(self, assertion_id: str, hedged: bool = False) -> QueryResult:
        suffix = " HEDGED" if hedged else ""
        return self.query(f"ACCEPT PROPOSAL {_sql_quote(assertion_id)}{suffix}")[0]

    def reject_proposal(self, assertion_id: str, reason: str = "rejected") -> QueryResult:
        return self.query(
            f"REJECT PROPOSAL {_sql_quote(assertion_id)} REASON {_sql_quote(reason)}"
        )[0]

    # --- Pillar 2: Live Self-Consistent World Model ---
    def search_bm25(self, query: str, limit: int = 10) -> List[Dict[str, Optional[str]]]:
        return self.query(f"SEARCH BM25 {_sql_quote(query)} LIMIT {limit}")[0].dicts()

    def witness(self, entity: str, attribute: str, as_of: Optional[str] = None) -> Dict[str, Optional[str]]:
        stmt = f"WITNESS {_sql_quote(entity)} {_sql_quote(attribute)}"
        if as_of:
            stmt += f" AS OF {_sql_quote(as_of)}"
        return self.query(stmt)[0].dicts()[0]

    def walk_graph(self, start_id: str, max_hops: int = 2, max_nodes: int = 32) -> List[Dict[str, Optional[str]]]:
        return self.query(
            f"GRAPH WALK {_sql_quote(start_id)} MAX_HOPS {max_hops} MAX_NODES {max_nodes}"
        )[0].dicts()

    def supersede_source(self, old_id: str, new_ref: str, body: str) -> Dict[str, Optional[str]]:
        return self.query(
            f"SUPERSEDE SOURCE {_sql_quote(old_id)} WITH {_sql_quote(new_ref)} BODY {_sql_quote(body)}"
        )[0].dicts()[0]

    def world_health(self, as_of: Optional[str] = None) -> Dict[str, Optional[str]]:
        stmt = "WORLD HEALTH" + (f" AS OF {_sql_quote(as_of)}" if as_of else "")
        return self.query(stmt)[0].dicts()[0]

    # --- Pillar 3: Auditable AI System of Record ---
    def audit_belief(
        self,
        entity: str,
        attribute: str,
        as_of_commit: Optional[str] = None,
        valid_date: Optional[str] = None,
    ) -> Dict[str, Optional[str]]:
        stmt = f"AUDIT BELIEF {_sql_quote(entity)} {_sql_quote(attribute)}"
        if as_of_commit:
            stmt += f" AS OF COMMIT {_sql_quote(as_of_commit)}"
        if valid_date:
            stmt += f" AT VALID {_sql_quote(valid_date)}"
        return self.query(stmt)[0].dicts()[0]

    def shred_subject(self, subject: str) -> Dict[str, Optional[str]]:
        return self.query(f"SHRED SUBJECT {_sql_quote(subject)}")[0].dicts()[0]

    def show_metrics(self) -> Dict[str, Optional[str]]:
        return self.query("SHOW METRICS")[0].dicts()[0]
