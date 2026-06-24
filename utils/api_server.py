# utils/api_server.py
import os
import base64
from io import BytesIO
from typing import Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import qrcode

# absolute imports (allow running the script directly)
from utils.logger import log_event
from utils.crypto_utils import (
    encrypt_payload_aes,
    decrypt_payload_aes,
    generate_hmac,
    verify_hmac,
    sign_data_ecdsa,
    verify_signature_ecdsa,
    generate_ecdsa_keys,
    load_ecdsa_keys,
)

# ---------- Configuration ----------
KEYS_DIR = "keys"
os.makedirs(KEYS_DIR, exist_ok=True)

# NOTE: For production, put these in env vars / secret manager
AES_KEY = os.getenv("SECURELABEL_AES_KEY", "0123456789abcdef0123456789abcdef").encode()
HMAC_KEY = os.getenv("SECURELABEL_HMAC_KEY", "abcdef0123456789abcdef0123456789").encode()

# separator used when packaging encrypted || signature || hmac
SEPARATOR = b"::"

# ---------- FastAPI setup ----------
app = FastAPI(title="SecureLabel API", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # restrict in production
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- Pydantic models ----------
class GenerateQRRequest(BaseModel):
    payload: str
    metadata: Optional[str] = ""

class GenerateQRResponse(BaseModel):
    success: bool
    message: str
    qr_code_base64: str
    package_b64: str

class VerifyQRRequest(BaseModel):
    package_b64: str

class VerifyQRResponse(BaseModel):
    success: bool
    message: str
    valid: bool
    payload: Optional[str] = None
    metadata: Optional[str] = None

# ---------- helpers ----------
def _package(encrypted: bytes, signature: bytes, hmac_hex: str) -> bytes:
    """Return concatenated bytes: encrypted::signature::hmac_hex"""
    return encrypted + SEPARATOR + signature + SEPARATOR + hmac_hex.encode()

def _qr_as_base64(data_str: str) -> str:
    """Render a PNG QR to base64 string (PNG)"""
    img = qrcode.make(data_str)
    buf = BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()

# ---------- startup: ensure/load keys ----------
ECDSA_PRIV = None
ECDSA_PUB = None

@app.on_event("startup")
def startup_keys():
    global ECDSA_PRIV, ECDSA_PUB
    try:
        priv_file = os.path.join(KEYS_DIR, "ecdsa_private.pem")
        pub_file = os.path.join(KEYS_DIR, "ecdsa_public.pem")
        if not (os.path.exists(priv_file) and os.path.exists(pub_file)):
            log_event("ECDSA key pair not found — generating new pair")
            generate_ecdsa_keys()
        ECDSA_PRIV, ECDSA_PUB = load_ecdsa_keys()
        log_event("ECDSA keys loaded successfully")
    except Exception as exc:
        log_event(f"Failed to load/generate ECDSA keys: {exc}", level="error")
        raise

# ---------- API endpoints ----------
@app.get("/health")
def health():
    return {"status": "running", "version": app.version}

@app.post("/generate_keys")
def api_generate_keys():
    """Manual regeneration of ECDSA keys (admin)."""
    try:
        generate_ecdsa_keys()
        global ECDSA_PRIV, ECDSA_PUB
        ECDSA_PRIV, ECDSA_PUB = load_ecdsa_keys()
        log_event("ECDSA keys regenerated via /generate_keys")
        return {"success": True, "message": "ECDSA keys generated and loaded."}
    except Exception as exc:
        log_event(f"Error generating keys: {exc}", level="error")
        raise HTTPException(status_code=500, detail=str(exc))

@app.post("/generate_qr", response_model=GenerateQRResponse)
def generate_qr(req: GenerateQRRequest):
    """
    Encrypt payload+metadata with AES, sign encrypted blob with ECDSA,
    create HMAC, package and return QR (base64 PNG) and raw package (base64).
    """
    try:
        raw = f"{req.payload}|{req.metadata}".encode()
        encrypted = encrypt_payload_aes(raw, AES_KEY)            # bytes
        signature = sign_data_ecdsa(encrypted, ECDSA_PRIV)       # bytes
        hmac_hex = generate_hmac(encrypted, HMAC_KEY)           # hex string

        package_bytes = _package(encrypted, signature, hmac_hex)
        package_b64 = base64.b64encode(package_bytes).decode()
        qr_png_b64 = _qr_as_base64(package_b64)

        log_event(f"Generated QR for payload={req.payload}")
        return GenerateQRResponse(
            success=True,
            message="QR generated successfully.",
            qr_code_base64=qr_png_b64,
            package_b64=package_b64,
        )
    except Exception as exc:
        log_event(f"generate_qr error: {exc}", level="error")
        raise HTTPException(status_code=400, detail=str(exc))

@app.post("/verify_qr", response_model=VerifyQRResponse)
def verify_qr(req: VerifyQRRequest):
    """
    Verify package: check HMAC, verify ECDSA signature, then decrypt and return payload.
    """
    try:
        package_bytes = base64.b64decode(req.package_b64.encode())
        encrypted, signature, hmac_hex = package_bytes.split(SEPARATOR)

        # verify HMAC first
        hmac_ok = verify_hmac(encrypted, HMAC_KEY, hmac_hex.decode())
        if not hmac_ok:
            log_event("HMAC verification failed", level="warning")
            return VerifyQRResponse(success=True, message="HMAC invalid (tampered payload).", valid=False)

        # verify signature
        sig_ok = verify_signature_ecdsa(encrypted, signature, ECDSA_PUB)
        if not sig_ok:
            log_event("Signature verification failed", level="warning")
            return VerifyQRResponse(success=True, message="Signature invalid (untrusted issuer).", valid=False)

        # decrypt payload
        decrypted = decrypt_payload_aes(encrypted, AES_KEY).decode()
        payload, metadata = decrypted.split("|", 1)
        log_event(f"QR verified for payload={payload}")
        return VerifyQRResponse(success=True, message="QR valid.", valid=True, payload=payload, metadata=metadata)

    except Exception as exc:
        log_event(f"verify_qr error: {exc}", level="error")
        raise HTTPException(status_code=400, detail=str(exc))

if __name__ == "__main__":
    import uvicorn
    # run the app so python utils\api_server.py works (still run from project root)
    uvicorn.run("utils.api_server:app", host="127.0.0.1", port=8000, reload=True)
