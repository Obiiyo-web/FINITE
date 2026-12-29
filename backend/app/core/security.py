import hashlib, secrets
from datetime import datetime, timedelta, timezone
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from app.core.config import settings
from cryptography.fernet import Fernet, InvalidToken


_hasher = PasswordHasher()
def hash_password(password: str) -> str: return _hasher.hash(password)
def verify_password(password: str, hashed: str) -> bool:
    try: return _hasher.verify(hashed, password)
    except VerifyMismatchError: return False
    except Exception: return False

def create_access_token(*, user_id: str, organization_id: str) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": user_id, "org": organization_id, "type": "access", "iat": now,
                       "exp": now + timedelta(minutes=settings.access_token_minutes), "jti": secrets.token_urlsafe(16)},
                      settings.jwt_secret, algorithm=settings.jwt_algorithm)
def decode_token(token: str, expected_type: str, *, allow_expired: bool = False):
    payload = jwt.decode(token, settings.jwt_secret, algorithms=[settings.jwt_algorithm], options={"verify_exp": not allow_expired})
    if payload.get("type") != expected_type: raise jwt.InvalidTokenError("Wrong token type")
    return payload

def new_secret() -> str: return secrets.token_urlsafe(40)
def hash_secret(value: str) -> str: return hashlib.sha256(value.encode()).hexdigest()
def create_badge_token(*, badge_id: str, agent_id: str, organization_id: str, task_id: str, scopes: list[dict], expires_at):
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": agent_id, "org": organization_id, "bid": badge_id, "task": task_id,
                       "scopes": scopes, "type": "visitor_badge", "iat": now, "exp": expires_at},
                      settings.jwt_secret, algorithm=settings.jwt_algorithm)

def encrypt_secret(value: str) -> str:
    if not value:
        return ""
    if not settings.integration_encryption_key:
        raise RuntimeError("INTEGRATION_ENCRYPTION_KEY is not configured")
    return Fernet(settings.integration_encryption_key.encode()).encrypt(value.encode()).decode()


def decrypt_secret(value: str) -> str:
    if not value:
        return ""
    if not settings.integration_encryption_key:
        raise RuntimeError("INTEGRATION_ENCRYPTION_KEY is not configured")
    try:
        return Fernet(settings.integration_encryption_key.encode()).decrypt(value.encode()).decode()
    except InvalidToken:
        raise RuntimeError("Stored integration credential could not be decrypted") from None
