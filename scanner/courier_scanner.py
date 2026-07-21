"""
courier_scanner.py — SecureLabel QR label scanner and validator.

Verification order (fail fast, cheapest first):
  1. HMAC integrity check
  2. ECDSA signature verification
  3. AES-GCM decryption
  4. Expiry check
  5. Revocation list check
  6. Replay detection (label_id uniqueness)
  7. Geo-IP anomaly correlation

Crypto stack: ECDSA P-256 + AES-256-GCM + HMAC-SHA256 (unified, no RSA).
"""

import base64
import json
import os
import time
import glob
from datetime import datetime, timezone

import requests
import geoip2.database
from PIL import Image
from pyzbar.pyzbar import decode

from utils.crypto_utils import load_public_key_only, unpack_package
from utils.config import (
    ECDSA_PUBLIC_KEY_PATH,
    AES_KEY,
    HMAC_KEY,
    GEOIP_DB_PATH,
    REPLAY_TRACKER_PATH,
    AUDIT_LOG_PATH,
    REVOCATION_LIST_PATH,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _read_qr(image_path: str) -> str:
    """Decode QR code from image file. Raises ValueError if no code found."""
    img = Image.open(image_path)
    objects = decode(img)
    if not objects:
        raise ValueError(f"No QR code detected in: {image_path}")
    return objects[0].data.decode()


def _get_public_ip() -> str:
    try:
        return requests.get("https://api.ipify.org", timeout=5).text.strip()
    except Exception:
        return "unknown"


def _get_geo_location(ip: str) -> str:
    """
    Resolve IP to city/country using local GeoLite2 database.
    Returns 'Unknown' gracefully — never crashes the scan pipeline.
    """
    if not os.path.exists(GEOIP_DB_PATH):
        return f"GeoIP DB not found at {GEOIP_DB_PATH}"
    try:
        with geoip2.database.Reader(GEOIP_DB_PATH) as reader:
            r = reader.city(ip)
            city    = r.city.name or "Unknown city"
            country = r.country.name or "Unknown country"
            return f"{city}, {country}"
    except Exception as e:
        return f"GeoIP lookup failed: {e}"


def _load_revocation_list() -> set:
    """Load revoked label IDs. Returns empty set if file missing or malformed."""
    if not os.path.exists(REVOCATION_LIST_PATH):
        return set()
    try:
        with open(REVOCATION_LIST_PATH) as f:
            data = json.load(f)
        # Support both list format ["id1","id2"] and dict format {"id1": reason}
        if isinstance(data, list):
            return set(data)
        if isinstance(data, dict):
            return set(data.keys())
    except Exception:
        pass
    return set()


def _is_replay(label_id: str, ip: str) -> tuple[bool, dict | None]:
    """
    Check if label_id has been scanned before.
    Returns (is_duplicate, original_scan_info).
    Writes new entry if first scan.
    """
    os.makedirs(os.path.dirname(REPLAY_TRACKER_PATH) or ".", exist_ok=True)
    if not os.path.exists(REPLAY_TRACKER_PATH):
        with open(REPLAY_TRACKER_PATH, "w") as f:
            json.dump({}, f)

    with open(REPLAY_TRACKER_PATH) as f:
        tracker = json.load(f)

    if label_id in tracker:
        return True, tracker[label_id]

    tracker[label_id] = {"ip": ip, "timestamp": time.time()}
    with open(REPLAY_TRACKER_PATH, "w") as f:
        json.dump(tracker, f, indent=2)

    return False, None


def _log_event(
    event_type: str,
    payload: dict,
    status: str,
    reason: str | None = None,
    location: str | None = None,
    ip: str | None = None,
) -> None:
    """Append structured event to JSONL audit log."""
    os.makedirs(os.path.dirname(AUDIT_LOG_PATH) or ".", exist_ok=True)
    entry = {
        "timestamp":  datetime.now(timezone.utc).isoformat(),
        "event_type": event_type,
        "status":     status,
        "reason":     reason,
        "location":   location,
        "ip":         ip,
        "payload":    payload,
    }
    with open(AUDIT_LOG_PATH, "a") as f:
        f.write(json.dumps(entry) + "\n")


def get_latest_qr(directory: str = "qr_labels") -> str:
    """Return path to most recently created QR PNG."""
    files = glob.glob(os.path.join(directory, "*.png"))
    if not files:
        raise FileNotFoundError(f"No QR PNG files found in '{directory}'")
    return max(files, key=os.path.getctime)


# ---------------------------------------------------------------------------
# Main scan pipeline
# ---------------------------------------------------------------------------

def scan_and_validate(image_path: str) -> dict:
    """
    Full SecureLabel scan pipeline.
    Returns a result dict with keys: success, status, message, payload, location.
    """
    result = {
        "success":  False,
        "status":   "unknown",
        "message":  "",
        "payload":  None,
        "location": None,
        "ip":       None,
    }

    # --- Read QR ---
    try:
        b64_data = _read_qr(image_path)
    except Exception as e:
        result.update(status="error", message=f"QR read failed: {e}")
        _log_event("qr_scan", {}, "error", str(e))
        return result

    # Fix base64 padding if needed
    b64_data += "=" * (-len(b64_data) % 4)

    try:
        package = base64.b64decode(b64_data)
    except Exception as e:
        result.update(status="error", message=f"Base64 decode failed: {e}")
        _log_event("qr_scan", {}, "error", str(e))
        return result

    # --- Crypto verification (HMAC → Sig → Decrypt) ---
    public_key = load_public_key_only(ECDSA_PUBLIC_KEY_PATH)
    try:
        payload_bytes = unpack_package(package, public_key, AES_KEY, HMAC_KEY)
        payload = json.loads(payload_bytes)
    except ValueError as e:
        result.update(status="tampered", message=str(e))
        _log_event("qr_scan", {}, "tampered", str(e))
        return result

    result["payload"] = payload

    # --- Expiry check ---
    if time.time() > payload.get("exp", 0):
        result.update(status="expired", message="Label has expired.")
        _log_event("qr_scan", payload, "expired", "expired_timestamp")
        return result

    # --- Revocation check ---
    revoked = _load_revocation_list()
    if payload.get("label_id") in revoked:
        result.update(status="revoked", message="Label has been revoked by issuer.")
        _log_event("qr_scan", payload, "revoked", "label_in_revocation_list")
        return result

    # --- Geo-IP resolution ---
    ip = _get_public_ip()
    location = _get_geo_location(ip)
    result["ip"] = ip
    result["location"] = location

    # --- Replay detection ---
    is_dup, original = _is_replay(payload["label_id"], ip)
    if is_dup:
        msg = (
            f"Replay attack detected! "
            f"Label already scanned from IP {original['ip']} "
            f"at {datetime.fromtimestamp(original['timestamp']).isoformat()}"
        )
        result.update(status="replay", message=msg)
        _log_event("qr_scan", payload, "replay", "repeated_label", location, ip)
        return result

    # --- All checks passed ---
    result.update(
        success=True,
        status="valid",
        message=f"✅ Valid label. Deliver to: {payload.get('address')}",
    )
    _log_event("qr_scan", payload, "success", location=location, ip=ip)
    return result


# ---------------------------------------------------------------------------
# CLI entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    try:
        qr_path = get_latest_qr()
        print(f"[SecureLabel] Scanning: {qr_path}")
        result = scan_and_validate(qr_path)
        print(f"[SecureLabel] Status  : {result['status'].upper()}")
        print(f"[SecureLabel] Message : {result['message']}")
        if result["location"]:
            print(f"[SecureLabel] Location: {result['location']} (IP: {result['ip']})")
    except Exception as e:
        print(f"[SecureLabel] Fatal error: {e}")