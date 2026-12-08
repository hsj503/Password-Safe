"""公共依赖：可信客户端 IP、认证、绝对会话、step-up 与审计。"""

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request, Response, status
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from .auth import (
    absolute_expiry,
    create_access_token,
    decode_access_token,
    set_auth_cookie,
)
from .config import settings
from .crypto import b64decode
from .database import get_db
from .models import AuditLog, Session as SessionModel, User
from .redis_client import get_redis


def key_storage_key(session_token: str) -> str:
    return f"vault:key:{session_token}"


def client_ip(request: Request) -> str | None:
    """唯一可信 IP 入口：X-Real-IP → XFF 最后一跳 → socket 对端。

    Nginx 会覆盖客户端自带的代理头；此处再用 ipaddress 校验，拒绝畸形值。
    """
    real_ip = request.headers.get("x-real-ip")
    if real_ip:
        try:
            return str(ipaddress.ip_address(real_ip.strip()))
        except ValueError:
            pass

    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        candidate = forwarded.split(",")[-1].strip()
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            pass

    return request.client.host if request.client else None


def ensure_aware(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _absolute_for(session: SessionModel) -> datetime:
    absolute = ensure_aware(session.absolute_expires_at)
    if absolute is not None:
        return absolute
    base = ensure_aware(session.created_at) or datetime.now(timezone.utc)
    return absolute_expiry(bool(session.remember), base)


@dataclass
class AuthContext:
    """已认证用户与当前会话。"""

    user: User
    session: SessionModel


def session_key_ttl(auth: AuthContext) -> int:
    """会话密钥 TTL 不超过绝对会话剩余时长。"""
    base = (
        settings.remember_ttl_seconds if auth.session.remember else settings.unlock_ttl_seconds
    )
    remaining = int((_absolute_for(auth.session) - datetime.now(timezone.utc)).total_seconds())
    return max(1, min(base, remaining))


async def _invalidate_session(
    session: SessionModel,
    db: AsyncSession,
    redis: Redis,
) -> None:
    await redis.delete(key_storage_key(session.token))
    await db.delete(session)
    await db.commit()


async def enforce_absolute_session(
    auth: AuthContext,
    db: AsyncSession,
    redis: Redis,
) -> None:
    """达到绝对上限立即失效，心跳无法续期。"""
    if _absolute_for(auth.session) <= datetime.now(timezone.utc):
        await _invalidate_session(auth.session, db, redis)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="会话已达到绝对时长上限，请重新登录",
            headers={"WWW-Authenticate": "Cookie"},
        )


async def get_auth(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> AuthContext:
    token = request.cookies.get(settings.cookie_name)
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="未登录",
            headers={"WWW-Authenticate": "Cookie"},
        )

    payload = decode_access_token(token)
    if not payload:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="登录状态无效或已过期")

    session_token = payload.get("jti")
    user_id = payload.get("sub")
    if not session_token or not user_id:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="登录状态无效")

    session = await db.get(SessionModel, session_token)
    if session is None or str(session.user_id) != str(user_id):
        await redis.delete(key_storage_key(session_token))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="登录状态无效")

    auth = AuthContext(user=None, session=session)  # type: ignore[arg-type]
    await enforce_absolute_session(auth, db, redis)

    now = datetime.now(timezone.utc)
    expires_at = ensure_aware(session.expires_at)
    if expires_at is not None and expires_at <= now:
        await _invalidate_session(session, db, redis)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="登录已过期")

    user = await db.get(User, session.user_id)
    if user is None:
        await redis.delete(key_storage_key(session.token))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户不存在")
    auth.user = user

    # 滑动续期仍受绝对上限封顶。
    issued_at = payload.get("iat")
    if isinstance(issued_at, (int, float)):
        lifetime = (
            settings.remember_ttl_seconds
            if session.remember
            else settings.access_token_expire_minutes * 60
        )
        if now.timestamp() - float(issued_at) >= lifetime / 2:
            absolute = _absolute_for(session)
            new_token, new_expires_at = create_access_token(
                user.id,
                session.token,
                session.remember,
                cap_expires_at=absolute,
            )
            if new_expires_at > expires_at:
                set_auth_cookie(
                    response,
                    new_token,
                    max(1, int((new_expires_at - now).total_seconds())),
                )
                session.expires_at = new_expires_at
                await db.commit()

    return auth


async def get_key(
    auth: AuthContext = Depends(get_auth),
    redis: Redis = Depends(get_redis),
) -> bytes:
    """从 Redis 取当前会话主密钥；未解锁则返回 423。"""
    storage_key = key_storage_key(auth.session.token)
    raw = await redis.get(storage_key)
    if not raw:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="保险箱已锁定，请重新输入主密码",
        )

    await redis.expire(storage_key, session_key_ttl(auth))

    try:
        return b64decode(raw)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="保险箱密钥已失效，请重新解锁",
        ) from exc


def add_audit(
    db: AsyncSession,
    user_id: int | None,
    action: str,
    ip: str | None,
) -> None:
    """仅加入当前事务，由业务代码统一 commit（P0-3）。"""
    db.add(AuditLog(user_id=user_id, action=action[:32], ip=ip))


async def commit_audit(
    db: AsyncSession,
    user_id: int | None,
    action: str,
    ip: str | None,
) -> None:
    """仅用于没有业务写入的纯审计事件。"""
    add_audit(db, user_id, action, ip)
    await db.commit()


def require_admin(auth: AuthContext = Depends(get_auth)) -> User:
    """非管理员访问管理接口返回 403。"""
    if not auth.user.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="需要管理员权限")
    return auth.user


def require_stepup(auth: AuthContext = Depends(get_auth)) -> AuthContext:
    """敏感操作需在短时窗口内重新验证主密码，否则 428。"""
    step_up_until = ensure_aware(auth.session.step_up_until)
    now = datetime.now(timezone.utc)
    if step_up_until is None or step_up_until <= now:
        raise HTTPException(
            status_code=status.HTTP_428_PRECONDITION_REQUIRED,
            detail="请先重新验证主密码",
        )
    return auth
