"""
generate_label.py — SecureLabel QR label generator.

Crypto stack: ECDSA P-256 + AES-256-GCM + HMAC-SHA256 (unified, no RSA).
Produces a base64-encoded, cryptographically secured QR code PNG.
"""

import json
import uuid
import time
import base64
import os
from datetime import datetime

import qrcode

from utils.crypto_utils import load_ecdsa_keys, build_package
from utils.config import (
    ECDSA_PRIVATE_KEY_PATH,
    ECDSA_PUBLIC_KEY_PATH,
    AES_KEY,
    HMAC_KEY,
)

OUTPUT_DIR = "qr_labels"
os.makedirs(OUTPUT_DIR, exist_ok=True)

# Label expiry window — 10 minutes is intentionally short for replay security
LABEL_TTL_SECONDS = 600


def create_label_payload(address: str, location_hint: str) -> dict:
    """Build the plaintext label payload dict."""
    now = int(time.time())
    return {
        "label_id":      str(uuid.uuid4()),
        "address":       address,
        "location_hint": location_hint,
        "issued_at":     now,
        "exp":           now + LABEL_TTL_SECONDS,
        "issued_by":     "SecureLabel-v2",
    }


def generate_secure_qr(address: str, location_hint: str) -> tuple[str, str]:
    """
    Full label generation pipeline:
      1. Build payload
      2. Encrypt + Sign + HMAC → package bytes
      3. Base64-encode package
      4. Encode into QR PNG
      5. Save PNG to qr_labels/

    Returns (label_id, qr_file_path).
    """
    private_key, _ = load_ecdsa_keys(ECDSA_PRIVATE_KEY_PATH, ECDSA_PUBLIC_KEY_PATH)

    payload = create_label_payload(address, location_hint)
    payload_bytes = json.dumps(payload, separators=(",", ":")).encode()

    package = build_package(payload_bytes, private_key, AES_KEY, HMAC_KEY)
    encoded = base64.b64encode(package).decode()

    qr = qrcode.QRCode(
        version=None,       # auto-size
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=4,
    )
    qr.add_data(encoded)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")

    label_id = payload["label_id"]
    out_path = os.path.join(OUTPUT_DIR, f"{label_id}.png")
    img.save(out_path)

    print(f"[SecureLabel] QR generated → {out_path}")
    print(f"[SecureLabel] Label ID     : {label_id}")
    print(f"[SecureLabel] Expires at   : {datetime.fromtimestamp(payload['exp']).isoformat()}")

    return label_id, out_path


if __name__ == "__main__":
    label_id, path = generate_secure_qr(
        address="R-08-A, Ezdan 3, Al Wakra, Qatar",
        location_hint="DOHA, QATAR",
    )
    print(f"[SecureLabel] Done. Scan: {path}")