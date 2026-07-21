"""
models.py — SecureLabel database models (Phase 2).

Schema implements the agreed role architecture:
  - organizations : issuers (warehouses / dispatch systems), authenticate via API key
  - users         : humans (admin | courier), authenticate via JWT
  - labels        : issued QR labels, revocation state lives here
  - scans         : every scan attempt, attributed to a user, with geo + phase
  - alerts        : anomaly notifications for admins (replay, out-of-order, tamper)
  - audit_log     : hash-chained, tamper-evident event history

Scan phases support the customer-verification model:
  courier scan  = delivery confirmation (replay of this = attack)
  customer scan = authenticity check (allowed after courier scan;
                  BEFORE courier scan = out-of-order anomaly → alert)
"""

import enum
import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Enum,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

from utils.config import DATABASE_URL

Base = declarative_base()


def _now():
    return datetime.now(timezone.utc)


def _uuid():
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class UserRole(str, enum.Enum):
    admin = "admin"
    courier = "courier"


class ScanPhase(str, enum.Enum):
    courier = "courier"    # delivery confirmation scan
    customer = "customer"  # post-delivery authenticity scan


class ScanStatus(str, enum.Enum):
    valid = "valid"
    replay = "replay"
    expired = "expired"
    tampered = "tampered"
    revoked = "revoked"
    out_of_order = "out_of_order"  # customer scanned before courier


class AlertSeverity(str, enum.Enum):
    info = "info"
    warning = "warning"
    critical = "critical"


# ---------------------------------------------------------------------------
# Tables
# ---------------------------------------------------------------------------

class Organization(Base):
    __tablename__ = "organizations"

    id = Column(String, primary_key=True, default=_uuid)
    name = Column(String, nullable=False, unique=True)
    api_key_hash = Column(String, nullable=False)  # bcrypt hash — never store raw keys
    created_at = Column(DateTime(timezone=True), default=_now)

    users = relationship("User", back_populates="organization")
    labels = relationship("Label", back_populates="organization")


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=_uuid)
    org_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    role = Column(Enum(UserRole), nullable=False)
    username = Column(String, nullable=False, unique=True)
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_now)

    organization = relationship("Organization", back_populates="users")
    scans = relationship("Scan", back_populates="user")


class Label(Base):
    __tablename__ = "labels"

    id = Column(String, primary_key=True)  # label uuid from generate_label
    org_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    payload_hash = Column(String, nullable=False)  # SHA-256 of plaintext payload
    issued_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    revoked = Column(Boolean, default=False, nullable=False)
    revoked_reason = Column(Text, nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    assigned_courier_id = Column(String, ForeignKey("users.id"), nullable=True)

    organization = relationship("Organization", back_populates="labels")
    scans = relationship("Scan", back_populates="label")


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String, primary_key=True, default=_uuid)
    label_id = Column(String, ForeignKey("labels.id"), nullable=False)
    user_id = Column(String, ForeignKey("users.id"), nullable=True)  # null = anonymous customer scan
    phase = Column(Enum(ScanPhase), nullable=False, default=ScanPhase.courier)
    status = Column(Enum(ScanStatus), nullable=False)
    ip = Column(String, nullable=True)
    geo_city = Column(String, nullable=True)
    geo_country = Column(String, nullable=True)
    scanned_at = Column(DateTime(timezone=True), default=_now)

    label = relationship("Label", back_populates="scans")
    user = relationship("User", back_populates="scans")
    alert = relationship("Alert", back_populates="scan", uselist=False)


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True, default=_uuid)
    scan_id = Column(String, ForeignKey("scans.id"), nullable=False)
    org_id = Column(String, ForeignKey("organizations.id"), nullable=False)
    severity = Column(Enum(AlertSeverity), nullable=False)
    message = Column(Text, nullable=False)
    acknowledged = Column(Boolean, default=False, nullable=False)
    created_at = Column(DateTime(timezone=True), default=_now)

    scan = relationship("Scan", back_populates="alert")


class AuditLog(Base):
    """
    Hash-chained audit log — each row stores the SHA-256 of the previous row's
    entry_hash + this row's canonical payload. Any modification or deletion of
    a historical row breaks every subsequent hash — tamper-evident by design.
    """
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_type = Column(String, nullable=False)
    payload_json = Column(Text, nullable=False)   # canonical JSON of the event
    prev_hash = Column(String, nullable=False)     # entry_hash of previous row ("GENESIS" for first)
    entry_hash = Column(String, nullable=False)    # SHA-256(prev_hash + payload_json)
    created_at = Column(DateTime(timezone=True), default=_now)


# ---------------------------------------------------------------------------
# Engine / session factory
# ---------------------------------------------------------------------------

engine = create_engine(DATABASE_URL, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def init_db() -> None:
    """Create all tables. Idempotent — safe to run repeatedly."""
    Base.metadata.create_all(engine)


if __name__ == "__main__":
    init_db()
    print("[SecureLabel] Database tables created successfully.")