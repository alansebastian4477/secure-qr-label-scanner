"""
auth.py — SecureLabel authentication (Phase 2).

Two auth mechanisms, per the agreed architecture:
  - Humans (admin / courier): username+password login → short-lived JWT
  - Organizations (issuers): per-request API key, stored bcrypt-hashed

JWT is deliberately short-lived (default 60 min) — mitigates the
"JWT can't be revoked" weakness for courier sessions. Org API keys
are revocable instantly by deleting/rotating the DB row.
"""

from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer, APIKeyHeader
import jwt
from jwt.exceptions import InvalidTokenError
from passlib.context import CryptContext

from db.models import Organization, User, UserRole, SessionLocal
from utils.config import JWT_SECRET, JWT_ALGORITHM, JWT_EXPIRE_MINUTES

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

bearer_scheme = HTTPBearer(auto_error=False)
api_key_header = APIKeyHeader(name="X-API-Key", auto_error=False)


# ---------------------------------------------------------------------------
# Password / API-key hashing
# ---------------------------------------------------------------------------

def hash_secret(raw: str) -> str:
    return pwd_context.hash(raw)


def verify_secret(raw: str, hashed: str) -> bool:
    return pwd_context.verify(raw, hashed)


# ---------------------------------------------------------------------------
# JWT
# ---------------------------------------------------------------------------

def create_access_token(user: User) -> str:
    expire = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {
        "sub": user.id,
        "role": user.role.value,
        "org": user.org_id,
        "exp": expire,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def authenticate_user(username: str, password: str) -> User | None:
    session = SessionLocal()
    try:
        user = session.query(User).filter(User.username == username).first()
        if user and verify_secret(password, user.password_hash):
            return user
        return None
    finally:
        session.close()


# ---------------------------------------------------------------------------
# FastAPI dependencies
# ---------------------------------------------------------------------------

def get_current_user(
    credentials: HTTPAuthorizationCredentials = Security(bearer_scheme),
) -> dict:
    """Decode and validate JWT. Returns claims dict {sub, role, org}."""
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer token.",
        )
    try:
        claims = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return claims
    except InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token.",
        )


def require_role(*roles: UserRole):
    """Dependency factory — endpoint requires one of the given roles."""
    def checker(claims: dict = Depends(get_current_user)) -> dict:
        if claims.get("role") not in [r.value for r in roles]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires role: {[r.value for r in roles]}",
            )
        return claims
    return checker


def get_current_org(api_key: str = Security(api_key_header)) -> Organization:
    """Validate org API key. Returns the Organization row."""
    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header.",
        )
    session = SessionLocal()
    try:
        for org in session.query(Organization).all():
            if verify_secret(api_key, org.api_key_hash):
                return org
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
        )
    finally:
        session.close()
