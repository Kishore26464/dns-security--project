import hashlib
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Any, Dict, Optional, Set
import bcrypt
import jwt
from app.config import get_settings

settings = get_settings()
ALGORITHM = "HS256"

# In-memory revoked token JTI/token store for active session logout
_revoked_tokens: Set[str] = set()
_revoked_lock = Lock()


def _prehash(password: str) -> bytes:
    """SHA-256 pre-hash so arbitrary-length passwords never hit bcrypt's 72-byte limit."""
    return hashlib.sha256(password.encode("utf-8")).hexdigest().encode("utf-8")


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(_prehash(password), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(_prehash(plain_password), hashed_password.encode("utf-8"))
    except Exception:
        return False


def create_access_token(subject: str | int, expires_delta: Optional[timedelta] = None) -> str:
    now = datetime.now(timezone.utc)
    expire = now + (expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES))
    payload: Dict[str, Any] = {
        "sub": str(subject),
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=ALGORITHM)


def decode_access_token(token: str) -> Optional[Dict[str, Any]]:
    if is_token_revoked(token):
        return None
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None


def revoke_token(token: str) -> None:
    with _revoked_lock:
        _revoked_tokens.add(token)


def is_token_revoked(token: str) -> bool:
    with _revoked_lock:
        return token in _revoked_tokens
