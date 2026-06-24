import os
import base64
from typing import Tuple
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key

# --- Key helpers ---
def generate_ecdsa_keys(private_path: str = "keys/ecdsa_private.pem",
                        public_path: str = "keys/ecdsa_public.pem") -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    os.makedirs(os.path.dirname(private_path) or ".", exist_ok=True)
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    with open(private_path, "wb") as f:
        f.write(priv.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ))
    with open(public_path, "wb") as f:
        f.write(pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    return priv, pub

def load_ecdsa_keys(private_path: str = "keys/ecdsa_private.pem",
                    public_path: str = "keys/ecdsa_public.pem") -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
    if not (os.path.exists(private_path) and os.path.exists(public_path)):
        return generate_ecdsa_keys(private_path, public_path)
    with open(private_path, "rb") as f:
        priv = load_pem_private_key(f.read(), password=None)
    with open(public_path, "rb") as f:
        pub = load_pem_public_key(f.read())
    return priv, pub

# --- ECDSA sign/verify ---
def sign_data_ecdsa(data: bytes, private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.sign(data, ec.ECDSA(hashes.SHA256()))

def verify_signature_ecdsa(data: bytes, signature: bytes, public_key: ec.EllipticCurvePublicKey) -> bool:
    try:
        public_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False

# --- AES-GCM encrypt/decrypt ---
def _derive_aes_key(key: bytes) -> bytes:
    if len(key) in (16, 24, 32):
        return key
    digest = hashes.Hash(hashes.SHA256())
    digest.update(key)
    return digest.finalize()  # 32 bytes

def encrypt_payload_aes(plaintext: bytes, key: bytes) -> bytes:
    k = _derive_aes_key(key)
    aesgcm = AESGCM(k)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext, associated_data=None)
    return nonce + ct

def decrypt_payload_aes(blob: bytes, key: bytes) -> bytes:
    k = _derive_aes_key(key)
    nonce = blob[:12]
    ct = blob[12:]
    aesgcm = AESGCM(k)
    return aesgcm.decrypt(nonce, ct, associated_data=None)

# --- HMAC helpers ---
def generate_hmac(data: bytes, key: bytes) -> str:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize().hex()

def verify_hmac(data: bytes, key: bytes, hmac_hex: str) -> bool:
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    try:
        h.verify(bytes.fromhex(hmac_hex))
        return True
    except Exception:
        return False