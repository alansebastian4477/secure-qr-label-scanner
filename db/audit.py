"""
audit.py — SecureLabel hash-chained audit logger (Phase 2).

Every event is chained to the previous one:
    entry_hash = SHA-256(prev_hash || canonical_payload_json)

Verification walks the chain from genesis; any edited, deleted, or inserted
row breaks every hash after it. This makes the audit history tamper-EVIDENT
(not tamper-proof — an attacker with DB access can rewrite the whole chain,
which is why chain-head anchoring is exposed via get_chain_head()).
"""

import hashlib
import json
from datetime import datetime, timezone

from db.models import AuditLog, SessionLocal

GENESIS = "GENESIS"


def _canonical(payload: dict) -> str:
    """Deterministic JSON — sorted keys, no whitespace variance."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def _hash(prev_hash: str, payload_json: str) -> str:
    return hashlib.sha256((prev_hash + payload_json).encode()).hexdigest()


def log_event(event_type: str, payload: dict) -> str:
    """
    Append a hash-chained audit entry. Returns the new entry_hash.
    """
    session = SessionLocal()
    try:
        last = (
            session.query(AuditLog)
            .order_by(AuditLog.id.desc())
            .first()
        )
        prev_hash = last.entry_hash if last else GENESIS

        payload_json = _canonical(payload)
        entry_hash = _hash(prev_hash, payload_json)

        entry = AuditLog(
            event_type=event_type,
            payload_json=payload_json,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            created_at=datetime.now(timezone.utc),
        )
        session.add(entry)
        session.commit()
        return entry_hash
    finally:
        session.close()


def verify_chain() -> tuple[bool, int | None]:
    """
    Walk the full chain from genesis and re-compute every hash.
    Returns (is_intact, first_broken_row_id_or_None).
    """
    session = SessionLocal()
    try:
        rows = session.query(AuditLog).order_by(AuditLog.id.asc()).all()
        prev_hash = GENESIS
        for row in rows:
            if row.prev_hash != prev_hash:
                return False, row.id
            expected = _hash(prev_hash, row.payload_json)
            if row.entry_hash != expected:
                return False, row.id
            prev_hash = row.entry_hash
        return True, None
    finally:
        session.close()


def get_chain_head() -> str:
    """
    Return the latest entry_hash. Publishing/anchoring this value externally
    (e.g. printed in a daily report, emailed, or posted) makes even
    whole-chain rewrites detectable.
    """
    session = SessionLocal()
    try:
        last = session.query(AuditLog).order_by(AuditLog.id.desc()).first()
        return last.entry_hash if last else GENESIS
    finally:
        session.close()


if __name__ == "__main__":
    # Smoke test: write two events, verify chain
    h1 = log_event("test_event", {"msg": "first"})
    h2 = log_event("test_event", {"msg": "second"})
    ok, broken = verify_chain()
    print(f"[SecureLabel] Chain intact: {ok}  head: {get_chain_head()[:16]}...")
