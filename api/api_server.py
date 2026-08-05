"""
api_server.py — SecureLabel FastAPI backend (Phase 2).

Endpoints:
  POST /auth/login              → JWT for couriers/admins
  POST /labels/generate         → org-only (API key). Issues signed QR, records in DB,
                                  optionally assigns a courier.
  POST /labels/verify           → courier JWT required. Full verification pipeline
                                  with assignment-gated payload disclosure.
  POST /labels/verify/customer  → anonymous customer authenticity check
                                  (no payload disclosure, phase=customer).
  POST /labels/{id}/revoke      → admin-only.
  GET  /alerts                  → admin-only, unacknowledged alerts.
  GET  /health                  → liveness probe.

Security model (from the assignment-gating design decision):
  - Courier scan returns the decrypted delivery payload ONLY if the JWT's
    user id matches the label's assigned courier.
  - Unassigned/unauthenticated scans get a neutral verdict, are fully
    logged, and raise alerts on anomalies.
"""

import base64
import hashlib
import json
import time
import uuid
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from pydantic import BaseModel, Field

from api.auth import (
    authenticate_user,
    create_access_token,
    get_current_org,
    get_current_user,
    require_role,
)
from db.audit import log_event
from db.models import (
    Alert,
    AlertSeverity,
    Label,
    Organization,
    Scan,
    ScanPhase,
    ScanStatus,
    SessionLocal,
    User,
    UserRole,
)
from utils.config import (
    AES_KEY,
    HMAC_KEY,
    ECDSA_PRIVATE_KEY_PATH,
    ECDSA_PUBLIC_KEY_PATH,
)
from utils.crypto_utils import build_package, load_ecdsa_keys, load_public_key_only, unpack_package

app = FastAPI(title="SecureLabel API", version="2.0")

# Rate limiting
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

LABEL_TTL_SECONDS = 600


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------

class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=128)


class GenerateLabelRequest(BaseModel):
    address: str = Field(max_length=256)
    location_hint: str = Field(max_length=64)
    assigned_courier_username: str | None = Field(default=None, max_length=64)


class VerifyRequest(BaseModel):
    qr_data: str = Field(max_length=8192)  # base64 payload decoded from the QR image client-side


class RevokeRequest(BaseModel):
    reason: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fire_alert(session, scan: Scan, org_id: str, severity: AlertSeverity, message: str):
    alert = Alert(scan_id=scan.id, org_id=org_id, severity=severity, message=message)
    session.add(alert)


def _record_scan(session, label: Label | None, user_id: str | None,
                 phase: ScanPhase, status: ScanStatus,
                 ip: str | None = None, city: str | None = None,
                 country: str | None = None) -> Scan:
    scan = Scan(
        label_id=label.id if label else None,
        user_id=user_id,
        phase=phase,
        status=status,
        ip=ip,
        geo_city=city,
        geo_country=country,
    )
    session.add(scan)
    session.flush()  # get scan.id for alert FK
    return scan


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

@app.post("/auth/login")
@limiter.limit("5/15minute")
def login(request: Request, req: LoginRequest):
    user = authenticate_user(req.username, req.password)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid credentials.")
    token = create_access_token(user)
    log_event("user_login", {"user": user.username, "role": user.role.value})
    return {"access_token": token, "token_type": "bearer", "role": user.role.value}


# ---------------------------------------------------------------------------
# Label generation (org API key)
# ---------------------------------------------------------------------------

@app.post("/labels/generate")
def generate_label(req: GenerateLabelRequest, org: Organization = Depends(get_current_org)):
    session = SessionLocal()
    try:
        assigned_id = None
        if req.assigned_courier_username:
            courier = (
                session.query(User)
                .filter(User.username == req.assigned_courier_username,
                        User.role == UserRole.courier,
                        User.org_id == org.id)
                .first()
            )
            if not courier:
                raise HTTPException(status_code=404, detail="Assigned courier not found in your organization.")
            assigned_id = courier.id

        now = int(time.time())
        label_id = str(uuid.uuid4())
        payload = {
            "label_id": label_id,
            "address": req.address,
            "location_hint": req.location_hint,
            "issued_at": now,
            "exp": now + LABEL_TTL_SECONDS,
            "issued_by": org.name,
        }
        payload_bytes = json.dumps(payload, separators=(",", ":")).encode()

        private_key, _ = load_ecdsa_keys(ECDSA_PRIVATE_KEY_PATH, ECDSA_PUBLIC_KEY_PATH)
        package = build_package(payload_bytes, private_key, AES_KEY, HMAC_KEY)
        qr_b64 = base64.b64encode(package).decode()

        label = Label(
            id=label_id,
            org_id=org.id,
            payload_hash=hashlib.sha256(payload_bytes).hexdigest(),
            issued_at=datetime.fromtimestamp(now, tz=timezone.utc),
            expires_at=datetime.fromtimestamp(now + LABEL_TTL_SECONDS, tz=timezone.utc),
            assigned_courier_id=assigned_id,
        )
        session.add(label)
        session.commit()

        log_event("label_issued", {"label_id": label_id, "org": org.name,
                                   "assigned_courier": req.assigned_courier_username})
        return {"label_id": label_id, "qr_data": qr_b64,
                "expires_at": label.expires_at.isoformat()}
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Verification — courier phase (JWT, assignment-gated disclosure)
# ---------------------------------------------------------------------------

@app.post("/labels/verify")
@limiter.limit("100/hour")
def verify_label(request: Request, req: VerifyRequest, claims: dict = Depends(require_role(UserRole.courier, UserRole.admin))):
    session = SessionLocal()
    try:
        public_key = load_public_key_only(ECDSA_PUBLIC_KEY_PATH)

        # 1. Crypto pipeline: HMAC → sig → decrypt
        try:
            package = base64.b64decode(req.qr_data + "=" * (-len(req.qr_data) % 4))
            payload = json.loads(unpack_package(package, public_key, AES_KEY, HMAC_KEY))
        except ValueError as e:
            scan = _record_scan(session, None, claims["sub"], ScanPhase.courier, ScanStatus.tampered)
            _fire_alert(session, scan, claims["org"], AlertSeverity.critical, f"Tampered label scanned: {e}")
            session.commit()
            log_event("scan_tampered", {"user": claims["sub"], "error": str(e)})
            return {"status": "tampered", "message": str(e)}

        label = session.query(Label).filter(Label.id == payload["label_id"]).first()
        if not label:
            scan = _record_scan(session, None, claims["sub"], ScanPhase.courier, ScanStatus.tampered)
            _fire_alert(session, scan, claims["org"], AlertSeverity.critical,
                        "Cryptographically valid label NOT in issuance DB — possible key compromise.")
            session.commit()
            return {"status": "unknown_label",
                    "message": "Valid signature but label not found in database. Reported."}

        # 2. Expiry
        if datetime.now(timezone.utc) > label.expires_at:
            _record_scan(session, label, claims["sub"], ScanPhase.courier, ScanStatus.expired)
            session.commit()
            return {"status": "expired", "message": "Label has expired."}

        # 3. Revocation (DB-backed now, not JSON file)
        if label.revoked:
            scan = _record_scan(session, label, claims["sub"], ScanPhase.courier, ScanStatus.revoked)
            _fire_alert(session, scan, label.org_id, AlertSeverity.warning,
                        f"Revoked label scanned: {label.revoked_reason}")
            session.commit()
            return {"status": "revoked", "message": f"Label revoked: {label.revoked_reason}"}

        # 4. Replay — any prior courier-phase scan of this label
        prior = (
            session.query(Scan)
            .filter(Scan.label_id == label.id,
                    Scan.phase == ScanPhase.courier,
                    Scan.status == ScanStatus.valid)
            .first()
        )
        if prior:
            scan = _record_scan(session, label, claims["sub"], ScanPhase.courier, ScanStatus.replay)
            _fire_alert(session, scan, label.org_id, AlertSeverity.critical,
                        f"REPLAY: label {label.id} first scanned at {prior.scanned_at.isoformat()} "
                        f"from IP {prior.ip} by user {prior.user_id}.")
            session.commit()
            log_event("scan_replay", {"label_id": label.id, "second_scanner": claims["sub"]})
            return {"status": "replay",
                    "message": f"Replay detected. Original scan: {prior.scanned_at.isoformat()}"}

        # 5. Assignment gate — THE core disclosure rule
        is_assigned = (label.assigned_courier_id is None) or (label.assigned_courier_id == claims["sub"])
        scan = _record_scan(session, label, claims["sub"], ScanPhase.courier, ScanStatus.valid)

        if not is_assigned:
            _fire_alert(session, scan, label.org_id, AlertSeverity.warning,
                        f"Valid label scanned by NON-ASSIGNED courier {claims['sub']}.")
            session.commit()
            log_event("scan_unassigned", {"label_id": label.id, "scanner": claims["sub"]})
            return {"status": "valid_unassigned",
                    "message": "Label authentic, but you are not the assigned courier. "
                               "Delivery details withheld. This scan has been reported."}

        session.commit()
        log_event("scan_valid", {"label_id": label.id, "courier": claims["sub"]})
        return {"status": "valid", "payload": payload,
                "message": f"✅ Authentic. Deliver to: {payload['address']}"}
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Verification — customer phase (anonymous, no disclosure)
# ---------------------------------------------------------------------------

@app.post("/labels/verify/customer")
@limiter.limit("30/hour")
def verify_label_customer(request: Request, req: VerifyRequest):
    session = SessionLocal()
    try:
        public_key = load_public_key_only(ECDSA_PUBLIC_KEY_PATH)
        try:
            package = base64.b64decode(req.qr_data + "=" * (-len(req.qr_data) % 4))
            payload = json.loads(unpack_package(package, public_key, AES_KEY, HMAC_KEY))
        except ValueError:
            _record_scan(session, None, None, ScanPhase.customer, ScanStatus.tampered)
            session.commit()
            return {"status": "invalid", "message": "This label is not authentic."}

        label = session.query(Label).filter(Label.id == payload["label_id"]).first()
        if not label or label.revoked:
            _record_scan(session, label, None, ScanPhase.customer,
                         ScanStatus.revoked if label else ScanStatus.tampered)
            session.commit()
            return {"status": "invalid", "message": "This label is not authentic."}

        # Out-of-order: customer scanning before any courier delivery scan
        courier_scan = (
            session.query(Scan)
            .filter(Scan.label_id == label.id,
                    Scan.phase == ScanPhase.courier,
                    Scan.status == ScanStatus.valid)
            .first()
        )
        if not courier_scan:
            scan = _record_scan(session, label, None, ScanPhase.customer, ScanStatus.out_of_order)
            _fire_alert(session, scan, label.org_id, AlertSeverity.warning,
                        f"Customer-phase scan BEFORE courier delivery scan on label {label.id}.")
            session.commit()
            log_event("scan_out_of_order", {"label_id": label.id})
            return {"status": "suspicious",
                    "message": "Label is genuine but has not yet been delivered by a courier. Reported."}

        # Anomaly check — were there any replay or tamper events on this label?
        anomalous_scans = (
            session.query(Scan)
            .filter(
                Scan.label_id == label.id,
                Scan.status.in_([ScanStatus.replay, ScanStatus.tampered]),
            )
            .all()
        )

        _record_scan(session, label, None, ScanPhase.customer, ScanStatus.valid)
        session.commit()

        if anomalous_scans:
            anomaly_types = list(set(s.status.value for s in anomalous_scans))
            anomaly_descriptions = {
                "replay": "This label was scanned more than once during delivery — "
                          "possible package interception or tampering attempt.",
                "tampered": "A tampered label was detected during delivery.",
            }
            customer_messages = [
                anomaly_descriptions.get(a, f"Security anomaly detected: {a}")
                for a in anomaly_types
            ]
            log_event("scan_customer_anomaly_warning", {
                "label_id": label.id,
                "anomalies": anomaly_types,
            })
            return {
                "status": "authentic_with_anomalies",
                "message": (
                    f"⚠️ This is a genuine package from {payload['issued_by']}, "
                    f"but a security alert was raised during delivery: "
                    f"{' '.join(customer_messages)} "
                    f"Please contact the sender before accepting."
                ),
                "anomalies": anomaly_types,
            }

        log_event("scan_customer_valid", {"label_id": label.id})
        return {
            "status": "authentic",
            "message": f"✅ Genuine package, sealed by {payload['issued_by']}. "
                       f"Delivered and verified.",
        }
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Revocation (admin JWT)
# ---------------------------------------------------------------------------

@app.post("/labels/{label_id}/revoke")
def revoke_label(label_id: str, req: RevokeRequest,
                 claims: dict = Depends(require_role(UserRole.admin))):
    session = SessionLocal()
    try:
        label = session.query(Label).filter(Label.id == label_id).first()
        if not label:
            raise HTTPException(status_code=404, detail="Label not found.")
        label.revoked = True
        label.revoked_reason = req.reason
        label.revoked_at = datetime.now(timezone.utc)
        session.commit()
        log_event("label_revoked", {"label_id": label_id, "by": claims["sub"], "reason": req.reason})
        return {"status": "revoked", "label_id": label_id}
    finally:
        session.close()


# ---------------------------------------------------------------------------
# Alerts (admin JWT)
# ---------------------------------------------------------------------------

@app.get("/alerts")
def get_alerts(claims: dict = Depends(require_role(UserRole.admin))):
    session = SessionLocal()
    try:
        alerts = (
            session.query(Alert)
            .filter(Alert.org_id == claims["org"], Alert.acknowledged == False)  # noqa: E712
            .order_by(Alert.created_at.desc())
            .all()
        )
        return [{"id": a.id, "severity": a.severity.value, "message": a.message,
                 "created_at": a.created_at.isoformat()} for a in alerts]
    finally:
        session.close()


@app.get("/health")
def health():
    return {"status": "ok", "version": "2.0"}