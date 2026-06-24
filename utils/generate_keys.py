from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.exceptions import InvalidSignature

# -------------------------------
# Key generation
# -------------------------------
def generate_ecdsa_keys():
    private_key = ec.generate_private_key(ec.SECP256R1())
    public_key = private_key.public_key()
    return private_key, public_key


# -------------------------------
# Signing
# -------------------------------
def sign_payload(private_key, payload: bytes) -> bytes:
    signature = private_key.sign(
        payload,
        ec.ECDSA(hashes.SHA256())
    )
    return signature


# -------------------------------
# Verification
# -------------------------------
def verify_signature(public_key, payload: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# -------------------------------
# Export keys (PEM format)
# -------------------------------
def save_private_key(private_key, filename: str):
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )
    with open(filename, "wb") as f:
        f.write(pem)


def save_public_key(public_key, filename: str):
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(filename, "wb") as f:
        f.write(pem)


# -------------------------------
# Load keys (PEM format)
# -------------------------------
def load_private_key(filename: str):
    with open(filename, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key(filename: str):
    with open(filename, "rb") as f:
        return serialization.load_pem_public_key(f.read())
