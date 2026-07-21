"""
config.py — SecureLabel centralised configuration.

All secrets come from environment variables / .env file.
NEVER hardcode keys in source code.
"""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env from project root (two levels up from utils/)
_root = Path(__file__).resolve().parent.parent
load_dotenv(_root / ".env")


def _require(var: str) -> str:
    val = os.getenv(var)
    if not val:
        raise EnvironmentError(
            f"Required environment variable '{var}' is not set. "
            f"Add it to your .env file."
        )
    return val


# ---------------------------------------------------------------------------
# Key paths
# ---------------------------------------------------------------------------
KEYS_DIR = _root / "keys"
ECDSA_PRIVATE_KEY_PATH = str(KEYS_DIR / "ecdsa_private.pem")
ECDSA_PUBLIC_KEY_PATH  = str(KEYS_DIR / "ecdsa_public.pem")

# ---------------------------------------------------------------------------
# Crypto secrets — loaded from .env
# ---------------------------------------------------------------------------
AES_KEY  = _require("SECURELABEL_AES_KEY").encode()   # 32-byte hex string in .env
HMAC_KEY = _require("SECURELABEL_HMAC_KEY").encode()  # 32-byte hex string in .env

# ---------------------------------------------------------------------------
# GeoIP
# ---------------------------------------------------------------------------
GEOIP_DB_PATH = str(_root / "geoip" / "GeoLite2-City.mmdb")

# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
DATABASE_URL = _require("DATABASE_URL")  # e.g. postgresql://user:pass@localhost/securelabel

# ---------------------------------------------------------------------------
# Replay tracking
# ---------------------------------------------------------------------------
REPLAY_TRACKER_PATH = str(_root / "data" / "scanned_labels.json")

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
AUDIT_LOG_PATH    = str(_root / "logs" / "audit_log.jsonl")
SCAN_HISTORY_PATH = str(_root / "logs" / "scan_history.json")

# ---------------------------------------------------------------------------
# Revocation
# ---------------------------------------------------------------------------
REVOCATION_LIST_PATH = str(_root / "revocation_list.json")

# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
JWT_SECRET = _require("JWT_SECRET")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

API_HOST = os.getenv("API_HOST", "127.0.0.1")
API_PORT = int(os.getenv("API_PORT", "8000"))