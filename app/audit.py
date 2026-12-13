import hashlib
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Optional

GENESIS_HASH = "GENESIS"


def compute_entry_hash(
    prev_hash: str,
    entry_id: str,
    actor_id: Optional[str],
    actor_email: Optional[str],
    action: str,
    document_id: Optional[str],
    details: str,
    created_at: str,
) -> str:
    payload = "|".join(
        [
            prev_hash,
            entry_id,
            actor_id or "",
            actor_email or "",
            action,
            document_id or "",
            details,
            created_at,
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def record_audit(
    conn: sqlite3.Connection,
    *,
    actor_id: Optional[str],
    actor_email: Optional[str],
    action: str,
    document_id: Optional[str] = None,
    details: str = "",
) -> str:
    entry_id = str(uuid.uuid4())
    created_at = datetime.now(timezone.utc).isoformat()

    last = conn.execute(
        "SELECT entry_hash FROM audit_logs ORDER BY seq DESC LIMIT 1"
    ).fetchone()
    prev_hash = last["entry_hash"] if last else GENESIS_HASH

    entry_hash = compute_entry_hash(
        prev_hash=prev_hash,
        entry_id=entry_id,
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        document_id=document_id,
        details=details,
        created_at=created_at,
    )

    conn.execute(
        """
        INSERT INTO audit_logs
            (id, actor_id, actor_email, action, document_id, details, created_at, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            entry_id,
            actor_id,
            actor_email,
            action,
            document_id,
            details,
            created_at,
            prev_hash,
            entry_hash,
        ),
    )
    return entry_id


def verify_audit_chain(conn: sqlite3.Connection) -> dict:
    rows = conn.execute(
        """
        SELECT seq, id, actor_id, actor_email, action, document_id, details, created_at, prev_hash, entry_hash
        FROM audit_logs
        ORDER BY seq ASC
        """
    ).fetchall()

    expected_prev = GENESIS_HASH
    for row in rows:
        if row["prev_hash"] != expected_prev:
            return {"valid": False, "count": len(rows), "broken_seq": row["seq"]}
        recomputed = compute_entry_hash(
            prev_hash=row["prev_hash"],
            entry_id=row["id"],
            actor_id=row["actor_id"],
            actor_email=row["actor_email"],
            action=row["action"],
            document_id=row["document_id"],
            details=row["details"],
            created_at=row["created_at"],
        )
        if row["entry_hash"] != recomputed:
            return {"valid": False, "count": len(rows), "broken_seq": row["seq"]}
        expected_prev = row["entry_hash"]

    return {"valid": True, "count": len(rows), "broken_seq": None}
