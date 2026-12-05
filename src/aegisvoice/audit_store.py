"""Tamper-evident append-only SQLite WAL audit ledger with Postgres-ready interface."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Protocol

from aegisvoice.schemas import AuditVerdict, CallTurn, Severity

GENESIS_HASH = "0" * 64


def compute_idempotency_key(
    *,
    call_id: str,
    policy_sha256: str,
    redacted_turns: Sequence[CallTurn],
) -> str:
    """Compute deterministic SHA-256 idempotency key from call ID, policy hash, and turns."""
    turns_payload = [
        {
            "turn_id": t.turn_id,
            "speaker": t.speaker,
            "text": t.text,
            "timestamp_ms": t.timestamp_ms,
        }
        for t in redacted_turns
    ]
    canonical = json.dumps(
        {
            "call_id": call_id,
            "policy_sha256": policy_sha256,
            "turns": turns_payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def build_canonical_verdict_json(verdict: AuditVerdict) -> str:
    """Serialize PII-redacted verdict fields deterministically for cryptographic chaining."""
    payload = {
        "call_id": verdict.call_id,
        "agent_id": verdict.agent_id,
        "status": verdict.status,
        "severity": verdict.severity,
        "resolved_by_tier": verdict.resolved_by_tier,
        "risk_score": round(float(verdict.risk_score), 6),
        "policy_id": verdict.policy_id,
        "policy_version": verdict.policy_version,
        "policy_sha256": verdict.policy_sha256,
        "idempotency_key": verdict.idempotency_key,
        "fsm_trace": verdict.fsm_trace.model_dump(mode="json"),
        "violations": [v.model_dump(mode="json") for v in verdict.violations],
        "redacted_turns": [t.model_dump(mode="json") for t in verdict.redacted_turns],
        "tier3_rationale": verdict.tier3_rationale,
        "tier3_backend": verdict.tier3_backend,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_record_hash(prev_hash: str, canonical_verdict_json: str) -> str:
    """Compute SHA-256 link hash binding previous record hash and canonical verdict JSON."""
    return hashlib.sha256((prev_hash + canonical_verdict_json).encode("utf-8")).hexdigest()


def _parse_sqlite_target(database_url: str) -> str:
    if database_url == ":memory:" or database_url == "sqlite:///:memory:":
        return ":memory:"
    if database_url.startswith("sqlite:///"):
        raw_path = database_url[len("sqlite:///") :]
        path = Path(raw_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        return str(path)
    path = Path(database_url)
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


class AuditStoreProtocol(Protocol):
    """Postgres-ready repository interface for tamper-evident audit persistence."""

    def save_verdict(self, verdict: AuditVerdict) -> AuditVerdict: ...

    def save_verdicts_bulk(self, verdicts: Sequence[AuditVerdict]) -> list[AuditVerdict]: ...

    def verify_chain_integrity(self) -> tuple[bool, int, str]: ...

    def get_recent_verdicts(
        self,
        *,
        status: str | None = None,
        severity: Severity | None = None,
        limit: int = 50,
    ) -> list[AuditVerdict]: ...

    def get_stats(self) -> dict[str, Any]: ...

    def close(self) -> None: ...


class SQLiteAuditStore:
    """Thread-safe SQLite WAL audit ledger with idempotency and SHA-256 hash chaining."""

    def __init__(self, database_url: str = "sqlite:///./aegisvoice.db") -> None:
        self._target = _parse_sqlite_target(database_url)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            self._target,
            check_same_thread=False,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    @property
    def db_target(self) -> str:
        return self._target

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA busy_timeout=5000;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_verdicts (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    call_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    resolved_by_tier TEXT NOT NULL,
                    risk_score REAL NOT NULL,
                    policy_id TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    policy_sha256 TEXT NOT NULL,
                    canonical_verdict_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    latency_ms REAL NOT NULL DEFAULT 0.0,
                    created_at_utc TEXT NOT NULL
                );
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_call_id ON audit_verdicts(call_id);"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_status_severity ON audit_verdicts(status, severity);"
            )

    @staticmethod
    def _row_to_verdict(row: sqlite3.Row, *, deduplicated: bool = False) -> AuditVerdict:
        payload = json.loads(row["canonical_verdict_json"])
        return AuditVerdict(
            call_id=payload["call_id"],
            agent_id=payload["agent_id"],
            status=payload["status"],
            severity=payload["severity"],
            resolved_by_tier=payload["resolved_by_tier"],
            risk_score=payload["risk_score"],
            policy_id=payload["policy_id"],
            policy_version=payload["policy_version"],
            policy_sha256=payload["policy_sha256"],
            idempotency_key=payload["idempotency_key"],
            prev_hash=row["prev_hash"],
            record_hash=row["record_hash"],
            fsm_trace=payload["fsm_trace"],
            violations=payload["violations"],
            redacted_turns=payload["redacted_turns"],
            tier3_rationale=payload.get("tier3_rationale"),
            tier3_backend=payload.get("tier3_backend"),
            latency_ms=float(row["latency_ms"]),
            created_at_utc=row["created_at_utc"],
            deduplicated=deduplicated,
        )

    def _insert_one_locked(
        self,
        cur: sqlite3.Cursor,
        verdict: AuditVerdict,
        prev_hash: str,
    ) -> tuple[AuditVerdict, str]:
        existing = cur.execute(
            """
            SELECT call_id, status, severity, resolved_by_tier, risk_score,
                   policy_id, policy_version, policy_sha256, idempotency_key,
                   canonical_verdict_json, prev_hash, record_hash, latency_ms, created_at_utc
            FROM audit_verdicts
            WHERE idempotency_key = ?
            """,
            (verdict.idempotency_key,),
        ).fetchone()
        if existing is not None:
            return self._row_to_verdict(existing, deduplicated=True), prev_hash

        canonical_json = build_canonical_verdict_json(verdict)
        record_hash = compute_record_hash(prev_hash, canonical_json)
        created_iso = verdict.created_at_utc.isoformat()

        cur.execute(
            """
            INSERT INTO audit_verdicts (
                idempotency_key, call_id, agent_id, status, severity,
                resolved_by_tier, risk_score, policy_id, policy_version,
                policy_sha256, canonical_verdict_json, prev_hash, record_hash,
                latency_ms, created_at_utc
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                verdict.idempotency_key,
                verdict.call_id,
                verdict.agent_id,
                verdict.status,
                verdict.severity,
                verdict.resolved_by_tier,
                round(float(verdict.risk_score), 6),
                verdict.policy_id,
                verdict.policy_version,
                verdict.policy_sha256,
                canonical_json,
                prev_hash,
                record_hash,
                float(verdict.latency_ms),
                created_iso,
            ),
        )
        stored = verdict.model_copy(
            update={
                "prev_hash": prev_hash,
                "record_hash": record_hash,
                "deduplicated": False,
            }
        )
        return stored, record_hash

    def save_verdict(self, verdict: AuditVerdict) -> AuditVerdict:
        """Persist one verdict idempotently and append it to the SHA-256 hash chain."""
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                last_row = cur.execute(
                    "SELECT record_hash FROM audit_verdicts ORDER BY seq_id DESC LIMIT 1;"
                ).fetchone()
                prev_hash = str(last_row["record_hash"]) if last_row is not None else GENESIS_HASH
                stored, _ = self._insert_one_locked(cur, verdict, prev_hash)
                cur.execute("COMMIT;")
                return stored
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def save_verdicts_bulk(self, verdicts: Sequence[AuditVerdict]) -> list[AuditVerdict]:
        """Persist a batch of verdicts inside a single atomic WAL transaction."""
        if not verdicts:
            return []
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN IMMEDIATE;")
            try:
                last_row = cur.execute(
                    "SELECT record_hash FROM audit_verdicts ORDER BY seq_id DESC LIMIT 1;"
                ).fetchone()
                prev_hash = str(last_row["record_hash"]) if last_row is not None else GENESIS_HASH
                results: list[AuditVerdict] = []
                for verdict in verdicts:
                    stored, prev_hash = self._insert_one_locked(cur, verdict, prev_hash)
                    results.append(stored)
                cur.execute("COMMIT;")
                return results
            except Exception:
                cur.execute("ROLLBACK;")
                raise

    def verify_chain_integrity(self) -> tuple[bool, int, str]:
        """Recompute every SHA-256 link in order and detect tampered bytes or deleted rows."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT seq_id, idempotency_key, call_id, agent_id, status, severity,
                       resolved_by_tier, risk_score, policy_id, policy_version,
                       policy_sha256, canonical_verdict_json, prev_hash, record_hash
                FROM audit_verdicts
                ORDER BY seq_id ASC;
                """
            ).fetchall()

        expected_prev = GENESIS_HASH
        expected_seq = 1
        checked = 0

        for idx, row in enumerate(rows):
            seq_id = int(row["seq_id"])
            if idx == 0:
                expected_seq = seq_id
            elif seq_id != expected_seq:
                return (
                    False,
                    checked,
                    f"Chain gap detected: expected seq_id={expected_seq}, found seq_id={seq_id}",
                )

            if row["prev_hash"] != expected_prev:
                return (
                    False,
                    checked,
                    f"Broken prev_hash link at seq_id={seq_id} (call_id={row['call_id']})",
                )

            canonical_json = str(row["canonical_verdict_json"])
            recomputed = compute_record_hash(expected_prev, canonical_json)
            if recomputed != row["record_hash"]:
                return (
                    False,
                    checked,
                    f"Record hash mismatch at seq_id={seq_id} (call_id={row['call_id']})",
                )

            try:
                parsed = json.loads(canonical_json)
            except json.JSONDecodeError:
                return (
                    False,
                    checked,
                    f"Corrupted canonical JSON at seq_id={seq_id}",
                )

            # Verify indexed columns match signed canonical JSON payload.
            if (
                parsed.get("call_id") != row["call_id"]
                or parsed.get("agent_id") != row["agent_id"]
                or parsed.get("status") != row["status"]
                or parsed.get("severity") != row["severity"]
                or parsed.get("resolved_by_tier") != row["resolved_by_tier"]
                or parsed.get("policy_sha256") != row["policy_sha256"]
                or parsed.get("idempotency_key") != row["idempotency_key"]
                or abs(float(parsed.get("risk_score", -1.0)) - float(row["risk_score"])) > 1e-6
            ):
                return (
                    False,
                    checked,
                    f"Column/payload tamper mismatch at seq_id={seq_id} (call_id={row['call_id']})",
                )

            expected_prev = recomputed
            expected_seq += 1
            checked += 1

        return True, checked, f"Chain intact across {checked} record(s)."

    def get_recent_verdicts(
        self,
        *,
        status: str | None = None,
        severity: Severity | None = None,
        limit: int = 50,
    ) -> list[AuditVerdict]:
        """Query recent persisted verdicts with optional status and severity filters."""
        clauses: list[str] = []
        params: list[Any] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.upper())
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity.upper())

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            f"SELECT canonical_verdict_json, prev_hash, record_hash, latency_ms, created_at_utc "
            f"FROM audit_verdicts {where_sql} ORDER BY seq_id DESC LIMIT ?;"
        )
        params.append(max(1, min(500, int(limit))))

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_verdict(row, deduplicated=False) for row in rows]

    def get_stats(self) -> dict[str, Any]:
        """Return aggregate counts from SQLite ledger."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT
                    COUNT(*) AS total_calls,
                    COALESCE(SUM(CASE WHEN status = 'PASS' THEN 1 ELSE 0 END), 0) AS passed_calls,
                    COALESCE(SUM(CASE WHEN status = 'FLAGGED' THEN 1 ELSE 0 END), 0) AS flagged_calls,
                    COALESCE(SUM(CASE WHEN resolved_by_tier = 'TIER_1_DETERMINISTIC' THEN 1 ELSE 0 END), 0) AS tier1_resolutions,
                    COALESCE(SUM(CASE WHEN resolved_by_tier = 'TIER_2_SEMANTIC' THEN 1 ELSE 0 END), 0) AS tier2_resolutions,
                    COALESCE(SUM(CASE WHEN resolved_by_tier = 'TIER_3_JUDGE' THEN 1 ELSE 0 END), 0) AS tier3_resolutions
                FROM audit_verdicts;
                """
            ).fetchone()
        return dict(row) if row is not None else {
            "total_calls": 0,
            "passed_calls": 0,
            "flagged_calls": 0,
            "tier1_resolutions": 0,
            "tier2_resolutions": 0,
            "tier3_resolutions": 0,
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
