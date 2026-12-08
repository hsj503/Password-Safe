"""JWT、bcrypt、Cookie 与会话绝对上限计算。"""

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import Response
from jose import JWTError, jwt
from passlib.context import CryptContext

from .config import settings

pwd_context = CryptContext(
    schemes=["bcrypt"],
    deprecated="auto",
    bcrypt__rounds=settings.bcrypt_rounds,
)

# 未知用户也执行一次同成本 bcrypt，消除用户名枚举时序差（P1-1）。
def _hash_for_dummy() -> str:
    return pwd_context.hash(secrets.token_urlsafe(32))


DUMMY_PASSWORD_HASH = _hash_for_dummy()


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return pwd_context.verify(password, password_hash)
    except (ValueError, TypeError):
        return False


def _ensure_aware(value: datetime) -> datetime:
    return value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)


def absolute_expiry(remember: bool, created_at: datetime | None = None) -> datetime:
    """按会话类型计算绝对到期时间；创建会话时固化。"""
    base = _ensure_aware(created_at or datetime.now(timezone.utc))
    hours = (
        settings.absolute_remember_session_hours
        if remember
        else settings.absolute_session_hours
    )
    return base + timedelta(hours=hours)


def create_access_token(
    user_id: int,
    session_token: str,
    remember: bool,
    cap_expires_at: datetime | None = None,
) -> tuple[str, datetime]:
    """签发 JWT；exp 不超过 cap_expires_at（P1-2）。"""
    now = datetime.now(timezone.utc)
    lifetime_seconds = (
        settings.remember_ttl_seconds if remember else settings.access_token_expire_minutes * 60
    )
    expires_at = now + timedelta(seconds=lifetime_seconds)
    if cap_expires_at is not None:
        expires_at = min(expires_at, _ensure_aware(cap_expires_at))

    payload = {
        "sub": str(user_id),
        "jti": session_token,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return jwt.encode(payload, settings.secret_key, algorithm="HS256"), expires_at


def decode_access_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except JWTError:
        return None


def set_auth_cookie(response: Response, token: str, max_age: int) -> None:
    response.set_cookie(
        key=settings.cookie_name,
        value=token,
        max_age=max(0, int(max_age)),
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )


def clear_auth_cookie(response: Response) -> None:
    response.delete_cookie(
        key=settings.cookie_name,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path="/",
    )
