"""SQLite-backed append-only audit event and incident store with hash chaining."""

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sqlite3
import threading

from audit.models import (
    AuditClassification,
    AuditIntegrityResult,
    AuditRecord,
    AuditSummary,
    IncidentRecord,
    IncidentStatus,
)
from security.permission_engine.models import RiskLevel


_GENESIS_HASH = "GENESIS"


class SQLiteAuditStore:
    """Thread-safe persistent audit store located outside agent sandboxes."""

    def __init__(self, db_path: str | Path = ".audit_data/audit.db") -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    classification TEXT NOT NULL,
                    source TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    container_name TEXT,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS security_incidents (
                    incident_id TEXT PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT NOT NULL,
                    target TEXT NOT NULL,
                    status TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            self._conn.commit()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    @staticmethod
    def _compute_record_hash(record: AuditRecord, prev_hash: str) -> str:
        payload = {
            "event_id": record.event_id,
            "timestamp": record.timestamp.isoformat(),
            "agent_id": record.agent_id,
            "action": record.action,
            "target": record.target,
            "decision": record.decision,
            "risk_level": record.risk_level.value,
            "classification": record.classification.value,
            "source": record.source,
            "reason": record.reason,
            "container_name": record.container_name,
            "details": record.details,
            "prev_hash": prev_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def append_event(self, record: AuditRecord) -> AuditRecord:
        """Append an AuditRecord to the persistent hash chain."""
        with self._lock:
            row = self._conn.execute(
                "SELECT record_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = row["record_hash"] if row else _GENESIS_HASH
            record_hash = self._compute_record_hash(record, prev_hash)

            cursor = self._conn.execute(
                """
                INSERT INTO audit_events (
                    event_id, timestamp, agent_id, action, target, decision,
                    risk_level, classification, source, reason, container_name,
                    details_json, prev_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.event_id,
                    record.timestamp.isoformat(),
                    record.agent_id,
                    record.action,
                    record.target,
                    record.decision,
                    record.risk_level.value,
                    record.classification.value,
                    record.source,
                    record.reason,
                    record.container_name,
                    json.dumps(record.details, sort_keys=True),
                    prev_hash,
                    record_hash,
                ),
            )
            self._conn.commit()
            return record.model_copy(
                update={
                    "seq": cursor.lastrowid,
                    "prev_hash": prev_hash,
                    "record_hash": record_hash,
                }
            )

    def query_events(
        self,
        *,
        agent_id: str | None = None,
        classification: AuditClassification | None = None,
        risk_level: RiskLevel | None = None,
        limit: int = 100,
    ) -> list[AuditRecord]:
        """Query persisted audit records newest-first."""
        clauses: list[str] = []
        params: list[object] = []

        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if classification is not None:
            clauses.append("classification = ?")
            params.append(classification.value)
        if risk_level is not None:
            clauses.append("risk_level = ?")
            params.append(risk_level.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM audit_events {where_sql} ORDER BY seq DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_audit_record(row) for row in rows]

    def verify_integrity(self) -> AuditIntegrityResult:
        """Verify every record's SHA-256 hash chain from GENESIS forward."""
        with self._lock:
            rows = self._conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()

        expected_prev = _GENESIS_HASH
        for idx, row in enumerate(rows, start=1):
            record = self._row_to_audit_record(row)
            if record.prev_hash != expected_prev:
                return AuditIntegrityResult(
                    valid=False,
                    checked_records=idx,
                    broken_event_id=record.event_id,
                    message=f"Hash chain break at seq {record.seq} (event {record.event_id}).",
                )
            recomputed = self._compute_record_hash(record, expected_prev)
            if record.record_hash != recomputed:
                return AuditIntegrityResult(
                    valid=False,
                    checked_records=idx,
                    broken_event_id=record.event_id,
                    message=f"Record tamper detected at seq {record.seq} (event {record.event_id}).",
                )
            expected_prev = record.record_hash

        return AuditIntegrityResult(
            valid=True,
            checked_records=len(rows),
            message="All audit records passed SHA-256 integrity verification.",
        )

    def get_summary(self) -> AuditSummary:
        """Compute persisted event and incident counts directly from SQLite."""
        with self._lock:
            class_rows = self._conn.execute(
                "SELECT classification, COUNT(*) AS cnt FROM audit_events GROUP BY classification"
            ).fetchall()
            open_row = self._conn.execute(
                "SELECT COUNT(*) AS cnt FROM security_incidents WHERE status != ?",
                (IncidentStatus.RESOLVED.value,),
            ).fetchone()

        counts = {row["classification"]: int(row["cnt"]) for row in class_rows}
        ordinary = counts.get(AuditClassification.ORDINARY.value, 0)
        violations = counts.get(AuditClassification.POLICY_VIOLATION.value, 0)
        incidents = counts.get(AuditClassification.SECURITY_INCIDENT.value, 0)
        return AuditSummary(
            total_events=ordinary + violations + incidents,
            ordinary_events=ordinary,
            policy_violations=violations,
            security_incidents=incidents,
            open_incidents=int(open_row["cnt"]) if open_row else 0,
        )

    def create_incident(self, incident: IncidentRecord) -> IncidentRecord:
        """Persist a new security incident."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO security_incidents (
                    incident_id, event_id, agent_id, severity, title,
                    description, target, status, notes, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    incident.incident_id,
                    incident.event_id,
                    incident.agent_id,
                    incident.severity.value,
                    incident.title,
                    incident.description,
                    incident.target,
                    incident.status.value,
                    incident.notes,
                    incident.created_at.isoformat(),
                    incident.updated_at.isoformat(),
                ),
            )
            self._conn.commit()
        return incident

    def list_incidents(
        self,
        *,
        agent_id: str | None = None,
        status: IncidentStatus | None = None,
        limit: int = 100,
    ) -> list[IncidentRecord]:
        """List stored security incidents newest-first."""
        clauses: list[str] = []
        params: list[object] = []
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM security_incidents {where_sql} ORDER BY created_at DESC LIMIT ?"
        params.append(limit)

        with self._lock:
            rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_incident(row) for row in rows]

    def update_incident_status(
        self,
        incident_id: str,
        status: IncidentStatus,
        notes: str = "",
        updated_at: datetime | None = None,
    ) -> IncidentRecord | None:
        """Update status and investigation notes on an existing incident."""
        ts = (updated_at or datetime.now(timezone.utc)).isoformat()
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM security_incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
            if row is None:
                return None

            merged_notes = notes if notes else row["notes"]
            self._conn.execute(
                """
                UPDATE security_incidents
                SET status = ?, notes = ?, updated_at = ?
                WHERE incident_id = ?
                """,
                (status.value, merged_notes, ts, incident_id),
            )
            self._conn.commit()
            updated = self._conn.execute(
                "SELECT * FROM security_incidents WHERE incident_id = ?",
                (incident_id,),
            ).fetchone()
        return self._row_to_incident(updated) if updated else None

    @staticmethod
    def _row_to_audit_record(row: sqlite3.Row) -> AuditRecord:
        return AuditRecord(
            seq=row["seq"],
            event_id=row["event_id"],
            timestamp=datetime.fromisoformat(row["timestamp"]),
            agent_id=row["agent_id"],
            action=row["action"],
            target=row["target"],
            decision=row["decision"],
            risk_level=RiskLevel(row["risk_level"]),
            classification=AuditClassification(row["classification"]),
            source=row["source"],
            reason=row["reason"],
            container_name=row["container_name"],
            details=json.loads(row["details_json"]),
            prev_hash=row["prev_hash"],
            record_hash=row["record_hash"],
        )

    @staticmethod
    def _row_to_incident(row: sqlite3.Row) -> IncidentRecord:
        return IncidentRecord(
            incident_id=row["incident_id"],
            event_id=row["event_id"],
            agent_id=row["agent_id"],
            severity=RiskLevel(row["severity"]),
            title=row["title"],
            description=row["description"],
            target=row["target"],
            status=IncidentStatus(row["status"]),
            notes=row["notes"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )
