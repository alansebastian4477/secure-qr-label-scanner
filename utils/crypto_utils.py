"""
crypto_utils.py — SecureLabel unified cryptographic module.

Single source of truth for ALL crypto operations.
Stack: ECDSA P-256 (signing) + AES-256-GCM (encryption) + HMAC-SHA256 (integrity)
Library: cryptography (hazmat) — no PyCryptodome anywhere.
"""

import os
import hmac as _hmac
import hashlib
from typing import Tuple

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)
from cryptography.exceptions import InvalidSignature


# ---------------------------------------------------------------------------
# Key generation
# ---------------------------------------------------------------------------

def generate_ecdsa_keys(
    private_path: str = "keys/ecdsa_private.pem",
    public_path: str = "keys/ecdsa_public.pem",
) -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """Generate a fresh ECDSA P-256 key pair and persist to disk."""
    os.makedirs(os.path.dirname(private_path) or ".", exist_ok=True)
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()

    with open(private_path, "wb") as f:
        f.write(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
    with open(public_path, "wb") as f:
        f.write(
            public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
    return private_key, public_key


def load_ecdsa_keys(
    private_path: str = "keys/ecdsa_private.pem",
    public_path: str = "keys/ecdsa_public.pem",
) -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    """Load ECDSA key pair from disk. Generate if not found."""
    if not (os.path.exists(private_path) and os.path.exists(public_path)):
        return generate_ecdsa_keys(private_path, public_path)

    with open(private_path, "rb") as f:
        private_key = load_pem_private_key(f.read(), password=None)
    with open(public_path, "rb") as f:
        public_key = load_pem_public_key(f.read())

    return private_key, public_key


def load_public_key_only(public_path: str) -> ec.EllipticCurvePublicKey:
    """Load only the public key — for scanner nodes that don't hold private key."""
    with open(public_path, "rb") as f:
        return load_pem_public_key(f.read())


# ---------------------------------------------------------------------------
# ECDSA sign / verify
# ---------------------------------------------------------------------------

def sign_data(data: bytes, private_key: ec.EllipticCurvePrivateKey) -> bytes:
    """Sign data with ECDSA P-256 / SHA-256. Returns DER-encoded signature."""
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))


def verify_signature(
    data: bytes,
    signature: bytes,
    public_key: ec.EllipticCurvePublicKey,
) -> bool:
    """Verify ECDSA signature. Returns True if valid, False otherwise."""
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ---------------------------------------------------------------------------
# AES-256-GCM encrypt / decrypt
# ---------------------------------------------------------------------------

def _normalise_aes_key(key: bytes) -> bytes:
    """Ensure key is exactly 32 bytes — hash it with SHA-256 if needed."""
    if len(key) in (16, 24, 32):
        return key
    return hashlib.sha256(key).digest()


def encrypt_payload(plaintext: bytes, key: bytes) -> bytes:
    """
    Encrypt plaintext with AES-256-GCM.
    Output format: [12-byte nonce][ciphertext+tag]
    """
    k = _normalise_aes_key(key)
    nonce = os.urandom(12)
    aesgcm = AESGCM(k)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce + ciphertext


def decrypt_payload(blob: bytes, key: bytes) -> bytes:
    """
    Decrypt AES-256-GCM blob produced by encrypt_payload.
    Raises ValueError on authentication failure (tampered ciphertext).
    """
    k = _normalise_aes_key(key)
    nonce = blob[:12]
    ciphertext = blob[12:]
    aesgcm = AESGCM(k)
    try:
        return aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    except Exception:
        raise ValueError("AES-GCM decryption failed — ciphertext may be tampered.")


# ---------------------------------------------------------------------------
# HMAC-SHA256
# ---------------------------------------------------------------------------

def generate_hmac(data: bytes, key: bytes) -> str:
    """Compute HMAC-SHA256 over data. Returns lowercase hex digest."""
    return _hmac.new(key, data, hashlib.sha256).hexdigest()


def verify_hmac(data: bytes, key: bytes, expected_hex: str) -> bool:
    """Constant-time HMAC verification. Returns True if valid."""
    computed = _hmac.new(key, data, hashlib.sha256).digest()
    try:
        expected = bytes.fromhex(expected_hex)
    except ValueError:
        return False
    return _hmac.compare_digest(computed, expected)


# ---------------------------------------------------------------------------
# Package builder — the canonical SecureLabel wire format
# ---------------------------------------------------------------------------
#
# Wire format (all base64-encoded in QR):
#   [2 bytes: sig_len][sig_len bytes: ECDSA sig][encrypted payload][32 bytes: HMAC]
#
# Verification order (fail fast):
#   1. Strip and verify HMAC  (cheapest — detects any tampering immediately)
#   2. Strip and verify ECDSA signature  (proves issuer authenticity)
#   3. Decrypt AES-GCM payload  (recover plaintext only if both checks pass)
#

HMAC_LEN = 32  # SHA-256 digest size in bytes


def build_package(payload_json: bytes, private_key: ec.EllipticCurvePrivateKey, aes_key: bytes, hmac_key: bytes) -> bytes:
    """
    Full SecureLabel package construction:
      encrypt → sign → hmac
    Returns raw bytes ready for base64 encoding into QR.
    """
    encrypted = encrypt_payload(payload_json, aes_key)
    signature = sign_data(encrypted, private_key)
    sig_len = len(signature).to_bytes(2, "big")
    body = sig_len + signature + encrypted
    mac = bytes.fromhex(generate_hmac(body, hmac_key))
    return body + mac


def unpack_package(
    package: bytes,
    public_key: ec.EllipticCurvePublicKey,
    aes_key: bytes,
    hmac_key: bytes,
) -> bytes:
    """
    Full SecureLabel package verification and decryption.
    Raises ValueError at the first failed check with a clear reason.
    Returns decrypted payload bytes on success.
    """
    # 1. HMAC check
    body = package[:-HMAC_LEN]
    mac_received = package[-HMAC_LEN:].hex()
    if not verify_hmac(body, hmac_key, mac_received):
        raise ValueError("HMAC verification failed — package is tampered or corrupted.")

    # 2. Signature check
    sig_len = int.from_bytes(body[:2], "big")
    signature = body[2: 2 + sig_len]
    encrypted = body[2 + sig_len:]
    if not verify_signature(encrypted, signature, public_key):
        raise ValueError("ECDSA signature invalid — package is not from a trusted issuer.")

    # 3. Decrypt
    return decrypt_payload(encrypted, aes_key)