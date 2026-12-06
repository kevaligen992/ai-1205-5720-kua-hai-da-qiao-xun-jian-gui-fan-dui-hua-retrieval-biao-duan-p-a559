"""SQLite WAL persistence, atomic JSON snapshots, writable fallback, and policy hashing."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Iterator

DEFAULT_POLICY: dict[str, Any] = {
    "policy_version": "2026.12.v1",
    "tokenizer": {
        "nfkc_normalize": True,
        "unit_canonicalization": True,
        "max_history_turns": 6,
        "coreference_decay": 0.72,
    },
    "retrieval": {
        "bm25_k1": 1.45,
        "bm25_b": 0.75,
        "dense_dim": 64,
        "rrf_k": 60,
        "bm25_z_weight": 0.42,
        "dense_z_weight": 0.38,
        "rrf_weight": 0.20,
        "ips_gamma": 0.35,
        "top_k": 5,
    },
    "calibration": {
        "temperature": 1.65,
        "ood_energy_threshold": -1.15,
        "ood_min_hybrid_sim": 0.14,
        "ood_min_lexical_overlap": 0.08,
        "ece_bins": 5,
    },
    "verification": {
        "min_span_coverage": 0.60,
        "allow_abolished_fallback": False,
        "require_exact_offset_match": True,
    },
    "acl": {
        "default_effect": "DENY",
        "deny_overrides_allow": True,
    },
}


class ReasonCode(str, Enum):
    OK = "OK"
    ACL_DENIED = "ACL_DENIED"
    ACL_NO_MATCH_DEFAULT_DENY = "ACL_NO_MATCH_DEFAULT_DENY"
    CLAUSE_ABOLISHED = "CLAUSE_ABOLISHED"
    CLAUSE_NOT_YET_EFFECTIVE = "CLAUSE_NOT_YET_EFFECTIVE"
    EPOCH_OVERLAP_CONFLICT = "EPOCH_OVERLAP_CONFLICT"
    OOD_REJECTED = "OOD_REJECTED"
    EMPTY_CANDIDATE_POOL = "EMPTY_CANDIDATE_POOL"
    STALE_VERSION_CONFLICT = "STALE_VERSION_CONFLICT"
    CITATION_UNGROUNDED = "CITATION_UNGROUNDED"
    CACHE_INVALIDATED = "CACHE_INVALIDATED"
    RECEIPT_DIGEST_TAMPERED = "RECEIPT_DIGEST_TAMPERED"
    DISPOSITION_TAMPERED = "DISPOSITION_TAMPERED"
    CITATION_TAMPERED = "CITATION_TAMPERED"
    CITATION_SPAN_DRIFT = "CITATION_SPAN_DRIFT"
    CITATION_TARGET_DRIFT = "CITATION_TARGET_DRIFT"
    CITATION_CLAUSE_MISSING = "CITATION_CLAUSE_MISSING"
    ABOLISHED_CITATION_LEAK = "ABOLISHED_CITATION_LEAK"
    BATCH_CITATION_SUSPICION = "BATCH_CITATION_SUSPICION"
    CITATION_EXCERPT_REDACTED = "CITATION_EXCERPT_REDACTED"
    RECEIPT_NOT_FOUND = "RECEIPT_NOT_FOUND"


class BridgeRagError(Exception):
    """Base domain exception carrying structured reason code."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details or {}


class StaleVersionError(BridgeRagError):
    """Raised when optimistic lock version mismatches active ledger state."""

    def __init__(self, message: str, expected: int, actual: int) -> None:
        super().__init__(
            ReasonCode.STALE_VERSION_CONFLICT.value,
            message,
            {"expected_version": expected, "actual_version": actual},
        )
        self.expected = expected
        self.actual = actual


class EpochConflictError(BridgeRagError):
    """Raised when manual interval bounds are malformed or illegally overlap."""

    def __init__(self, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(ReasonCode.EPOCH_OVERLAP_CONFLICT.value, message, details)


def compute_config_hash(payload: Any) -> str:
    """Return deterministic 16-char SHA-256 digest of canonical JSON."""
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


def parse_utc_timestamp(ts: str) -> float:
    """Parse ISO-8601 string (supporting Z and explicit offsets) into UTC POSIX seconds."""
    text = ts.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).timestamp()


def utc_now_iso() -> str:
    """Return current UTC ISO-8601 timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_dir_writable(directory: Path) -> bool:
    try:
        directory.mkdir(parents=True, exist_ok=True)
        probe = directory / f".write_probe_{os.getpid()}"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def resolve_writable_path(preferred: str | Path, fallback_name: str) -> Path:
    """Return preferred path when writable, else fall back to system temp dir (/work:ro safe)."""
    candidate = Path(preferred)
    if _is_dir_writable(candidate.parent):
        return candidate
    fallback_dir = Path(tempfile.gettempdir()) / "bridge_inspect_rag"
    fallback_dir.mkdir(parents=True, exist_ok=True)
    return fallback_dir / fallback_name


def atomic_write_json(target: str | Path, data: Any) -> Path:
    """Write JSON atomically using same-directory temp file + os.replace."""
    dest = resolve_writable_path(target, Path(target).name)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_", suffix=".json", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, dest)
    except Exception:
        Path(tmp_name).unlink(missing_ok=True)
        raise
    return dest


def load_policy_config(config_path: str | Path | None = None) -> dict[str, Any]:
    """Load policy JSON merged onto DEFAULT_POLICY."""
    merged = json.loads(json.dumps(DEFAULT_POLICY))
    chosen = config_path or os.environ.get("BRIDGE_RAG_CONFIG")
    if chosen:
        path = Path(chosen)
        if path.is_file():
            raw = json.loads(path.read_text(encoding="utf-8"))
            for section, value in raw.items():
                if isinstance(value, dict) and isinstance(merged.get(section), dict):
                    merged[section].update(value)
                else:
                    merged[section] = value
    return merged


class BridgeSQLiteStore:
    """SQLite WAL state store for manual epochs, bridge-section ACL, and audit receipts."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        raw_path = db_path or os.environ.get("BRIDGE_RAG_DB_PATH") or "/tmp/bridge_inspect_rag.sqlite3"
        self.db_path = resolve_writable_path(raw_path, "bridge_inspect_rag.sqlite3")
        self._init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            try:
                conn.execute("PRAGMA journal_mode=WAL;")
            except sqlite3.OperationalError:
                conn.execute("PRAGMA journal_mode=DELETE;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            yield conn
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS epoch_state (
                    domain_key TEXT PRIMARY KEY,
                    version INTEGER NOT NULL,
                    epoch_hash TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS manual_clauses (
                    clause_id TEXT PRIMARY KEY,
                    family_id TEXT NOT NULL,
                    manual_version INTEGER NOT NULL,
                    section_code TEXT NOT NULL,
                    contract_lot TEXT NOT NULL,
                    effective_from TEXT NOT NULL,
                    effective_to TEXT,
                    status TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS acl_policies (
                    rule_id TEXT PRIMARY KEY,
                    policy_version INTEGER NOT NULL,
                    effect TEXT NOT NULL,
                    priority_tier INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS ledger_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL,
                    domain_key TEXT NOT NULL,
                    expected_version INTEGER NOT NULL,
                    new_version INTEGER NOT NULL,
                    epoch_hash TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    detail_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_receipts (
                    receipt_id TEXT PRIMARY KEY,
                    trace_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    epoch_hash TEXT NOT NULL,
                    receipt_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_receipt_attempts (
                    receipt_id TEXT NOT NULL,
                    attempt_no INTEGER NOT NULL,
                    trace_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    epoch_hash TEXT NOT NULL,
                    receipt_json TEXT NOT NULL,
                    PRIMARY KEY (receipt_id, attempt_no)
                );
                CREATE INDEX IF NOT EXISTS idx_receipt_attempts_trace
                    ON audit_receipt_attempts(trace_id);
                """
            )
            self._migrate_legacy_receipts(conn)

    def _migrate_legacy_receipts(self, conn: sqlite3.Connection) -> None:
        """One-time migration of legacy single-row receipts into append-only attempt 1."""
        migrated = conn.execute(
            "INSERT OR IGNORE INTO audit_receipt_attempts "
            "(receipt_id, attempt_no, trace_id, created_at, verdict, epoch_hash, receipt_json) "
            "SELECT receipt_id, 1, trace_id, created_at, verdict, epoch_hash, receipt_json "
            "FROM audit_receipts ar "
            "WHERE NOT EXISTS (SELECT 1 FROM audit_receipt_attempts a WHERE a.receipt_id = ar.receipt_id)"
        ).rowcount
        if migrated:
            conn.execute(
                "DELETE FROM audit_receipts WHERE receipt_id IN "
                "(SELECT receipt_id FROM audit_receipt_attempts WHERE attempt_no = 1)"
            )

    def get_epoch_state(self, domain_key: str) -> dict[str, Any]:
        with self.connect() as conn:
            row = conn.execute(
                "SELECT domain_key, version, epoch_hash, updated_at, payload_json "
                "FROM epoch_state WHERE domain_key = ?",
                (domain_key,),
            ).fetchone()
        if row is None:
            return {
                "domain_key": domain_key,
                "version": 0,
                "epoch_hash": compute_config_hash({"domain": domain_key, "version": 0}),
                "updated_at": utc_now_iso(),
                "payload": {},
            }
        return {
            "domain_key": row["domain_key"],
            "version": int(row["version"]),
            "epoch_hash": row["epoch_hash"],
            "updated_at": row["updated_at"],
            "payload": json.loads(row["payload_json"]),
        }

    def list_manual_clauses(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT payload_json FROM manual_clauses ORDER BY clause_id").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def list_acl_rules(self) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT payload_json FROM acl_policies ORDER BY rule_id").fetchall()
        return [json.loads(r["payload_json"]) for r in rows]

    def list_ledger_events(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT seq, event_type, domain_key, expected_version, new_version, "
                "epoch_hash, actor, created_at, detail_json "
                "FROM ledger_events ORDER BY seq DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "seq": int(r["seq"]),
                "event_type": r["event_type"],
                "domain_key": r["domain_key"],
                "expected_version": int(r["expected_version"]),
                "new_version": int(r["new_version"]),
                "epoch_hash": r["epoch_hash"],
                "actor": r["actor"],
                "created_at": r["created_at"],
                "detail": json.loads(r["detail_json"]),
            }
            for r in rows
        ]

    def save_receipt_attempt(
        self,
        receipt_id: str,
        attempt_no: int,
        trace_id: str,
        verdict: str,
        epoch_hash: str,
        payload: dict[str, Any],
    ) -> None:
        """Append an immutable receipt attempt. Never overwrites a prior attempt of the same inspection."""
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    "INSERT INTO audit_receipt_attempts "
                    "(receipt_id, attempt_no, trace_id, created_at, verdict, epoch_hash, receipt_json) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        receipt_id,
                        attempt_no,
                        trace_id,
                        utc_now_iso(),
                        verdict,
                        epoch_hash,
                        json.dumps(payload, ensure_ascii=False, sort_keys=True),
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    def next_receipt_attempt(self, trace_id: str) -> int:
        """Return the next 1-based attempt number for a given inspection batch (trace_id)."""
        with self.connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(attempt_no), 0) AS max_attempt "
                "FROM audit_receipt_attempts WHERE trace_id = ?",
                (trace_id,),
            ).fetchone()
        return int(row["max_attempt"]) + 1

    def list_receipts(self, limit: int = 20) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT receipt_json FROM audit_receipt_attempts "
                "ORDER BY created_at DESC, receipt_id DESC, attempt_no DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [json.loads(r["receipt_json"]) for r in rows]

    def list_receipt_rows(self, limit: int = 100) -> list[dict[str, Any]]:
        """Return all persisted receipt attempts (newest first) for reconciliation."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT receipt_id, attempt_no, trace_id, created_at, verdict, epoch_hash, receipt_json "
                "FROM audit_receipt_attempts "
                "ORDER BY created_at DESC, receipt_id DESC, attempt_no DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "receipt_id": r["receipt_id"],
                "attempt_no": int(r["attempt_no"]),
                "trace_id": r["trace_id"],
                "created_at": r["created_at"],
                "verdict": r["verdict"],
                "epoch_hash": r["epoch_hash"],
                "payload": json.loads(r["receipt_json"]),
            }
            for r in rows
        ]

    def get_receipt_attempt(self, receipt_id: str, attempt_no: int | None = None) -> dict[str, Any] | None:
        """Fetch one receipt attempt; default to the latest attempt of the given receipt_id."""
        with self.connect() as conn:
            if attempt_no is None:
                row = conn.execute(
                    "SELECT receipt_id, attempt_no, trace_id, created_at, verdict, epoch_hash, receipt_json "
                    "FROM audit_receipt_attempts WHERE receipt_id = ? "
                    "ORDER BY attempt_no DESC LIMIT 1",
                    (receipt_id,),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT receipt_id, attempt_no, trace_id, created_at, verdict, epoch_hash, receipt_json "
                    "FROM audit_receipt_attempts WHERE receipt_id = ? AND attempt_no = ?",
                    (receipt_id, attempt_no),
                ).fetchone()
        if row is None:
            return None
        return {
            "receipt_id": row["receipt_id"],
            "attempt_no": int(row["attempt_no"]),
            "trace_id": row["trace_id"],
            "created_at": row["created_at"],
            "verdict": row["verdict"],
            "epoch_hash": row["epoch_hash"],
            "payload": json.loads(row["receipt_json"]),
        }

    def overwrite_receipt_payload_for_tamper_test(
        self, receipt_id: str, attempt_no: int, payload: dict[str, Any]
    ) -> None:
        """Test-only hook simulating out-of-band tampering of persisted receipt JSON.

        The normal write path (save_receipt_attempt) is append-only and never updates an existing
        attempt row, so integrity tests use this to model an attacker editing storage directly.
        """
        with self.connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    "UPDATE audit_receipt_attempts SET receipt_json = ? "
                    "WHERE receipt_id = ? AND attempt_no = ?",
                    (
                        json.dumps(payload, ensure_ascii=False, sort_keys=True),
                        receipt_id,
                        attempt_no,
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                conn.execute("ROLLBACK;")
                raise

    def list_receipts_by_trace(self, trace_id: str) -> list[dict[str, Any]]:
        """Return every retained attempt of one inspection batch, ordered by attempt."""
        with self.connect() as conn:
            rows = conn.execute(
                "SELECT receipt_id, attempt_no, trace_id, created_at, verdict, epoch_hash, receipt_json "
                "FROM audit_receipt_attempts WHERE trace_id = ? ORDER BY attempt_no ASC",
                (trace_id,),
            ).fetchall()
        return [
            {
                "receipt_id": r["receipt_id"],
                "attempt_no": int(r["attempt_no"]),
                "trace_id": r["trace_id"],
                "created_at": r["created_at"],
                "verdict": r["verdict"],
                "epoch_hash": r["epoch_hash"],
                "payload": json.loads(r["receipt_json"]),
            }
            for r in rows
        ]
