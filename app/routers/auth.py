"""认证路由：注册 / 登录 / 解锁 / 锁定 / me / step-up。"""

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.concurrency import run_in_threadpool

from ..auth import (
    DUMMY_PASSWORD_HASH,
    absolute_expiry,
    clear_auth_cookie,
    create_access_token,
    hash_password,
    set_auth_cookie,
    verify_password,
)
from ..config import settings
from ..crypto import (
    b64encode,
    derive_key,
    generate_salt,
    make_master_verify,
    verify_master_key,
)
from ..database import apply_registration_lock, get_db
from ..deps import (
    AuthContext,
    add_audit,
    client_ip,
    commit_audit,
    ensure_aware,
    get_auth,
    key_storage_key,
    session_key_ttl,
)
from ..models import Session as SessionModel, User
from ..ratelimit import (
    check_login_allowed,
    check_unlock_allowed,
    clear_login_failures,
    clear_unlock_failures,
    record_login_failure,
    record_unlock_failure,
)
from ..redis_client import get_redis
from ..schemas import (
    IMPORT_MODES,
    LoginRequest,
    RegisterRequest,
    StepUpRequest,
    StepUpResponse,
    UnlockRequest,
)

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _new_session(
    user_id: int,
    remember: bool,
) -> tuple[str, str, datetime, datetime]:
    """创建会话令牌，并把 JWT / Session 到期时间固化在绝对上限内。"""
    jti = secrets.token_urlsafe(32)
    absolute = absolute_expiry(remember)
    token, expires_at = create_access_token(
        user_id, jti, remember, cap_expires_at=absolute
    )
    return jti, token, expires_at, absolute


def _cookie_max_age(session: SessionModel) -> int:
    absolute = ensure_aware(session.absolute_expires_at)
    remaining = int((absolute - datetime.now(timezone.utc)).total_seconds()) if absolute else 0
    base = (
        settings.remember_ttl_seconds if session.remember else settings.access_token_expire_minutes * 60
    )
    return max(1, min(base, remaining))


async def _store_session_key(redis: Redis, session: SessionModel, key: bytes) -> int:
    """派生密钥只写 Redis，TTL 封顶为绝对会话剩余时长。"""
    absolute = ensure_aware(session.absolute_expires_at)
    remaining = (
        int((absolute - datetime.now(timezone.utc)).total_seconds()) if absolute else 0
    )
    base = (
        settings.remember_ttl_seconds if session.remember else settings.unlock_ttl_seconds
    )
    ttl = max(1, min(base, remaining))
    await redis.set(key_storage_key(session.token), b64encode(key), ex=ttl)
    return ttl


@router.get("/config")
async def auth_config(db: AsyncSession = Depends(get_db)) -> dict:
    total = await db.scalar(select(func.count()).select_from(User)) or 0
    return {
        "allow_registration": settings.allow_registration or total == 0,
        "first_user": total == 0,
    }


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> dict:
    await apply_registration_lock(db)
    total = await db.scalar(select(func.count()).select_from(User)) or 0
    if total > 0 and not settings.allow_registration:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="注册已关闭")

    existing = await db.scalar(select(User).where(User.username == payload.username))
    if existing is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="用户名已被占用")

    salt = generate_salt()
    key = await run_in_threadpool(
        derive_key, payload.master_password, salt, settings.pbkdf2_iterations
    )
    user = User(
        username=payload.username,
        password_hash=await run_in_threadpool(hash_password, payload.password),
        master_verify=make_master_verify(key),
        master_salt=salt,
        is_admin=total == 0,
    )
    db.add(user)
    await db.flush()

    session_token, token, expires_at, absolute = _new_session(user.id, remember=False)
    session = SessionModel(
        token=session_token,
        user_id=user.id,
        remember=False,
        expires_at=expires_at,
        absolute_expires_at=absolute,
        last_seen_at=datetime.now(timezone.utc),
    )
    db.add(session)
    add_audit(db, user.id, "register", client_ip(request))
    await db.commit()
    await db.refresh(user)
    await db.refresh(session)

    await _store_session_key(redis, session, key)
    set_auth_cookie(response, token, _cookie_max_age(session))
    return {"username": user.username, "unlocked": True, "remember": False}


@router.post("/login")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> dict:
    ip = client_ip(request)
    rate_ip = ip or "unknown"
    await check_login_allowed(redis, rate_ip, payload.username)

    user = await db.scalar(select(User).where(User.username == payload.username))
    password_hash = user.password_hash if user is not None else DUMMY_PASSWORD_HASH
    # 已知 / 未知用户都执行一次相同成本的 bcrypt（P1-1）。
    password_ok = await run_in_threadpool(verify_password, payload.password, password_hash)

    if user is None or not password_ok:
        await record_login_failure(redis, rate_ip, payload.username)
        await commit_audit(db, user.id if user is not None else None, "login_failed", ip)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户名或密码错误")

    await clear_login_failures(redis, rate_ip, payload.username)
    await clear_unlock_failures(redis, user.id)

    session_token, token, expires_at, absolute = _new_session(
        user.id, remember=payload.remember
    )
    session = SessionModel(
        token=session_token,
        user_id=user.id,
        remember=payload.remember,
        expires_at=expires_at,
        absolute_expires_at=absolute,
        last_seen_at=datetime.now(timezone.utc),
    )
    db.add(session)
    add_audit(db, user.id, "login", ip)
    await db.commit()

    set_auth_cookie(response, token, _cookie_max_age(session))
    return {"username": user.username, "unlocked": False, "remember": payload.remember}


@router.post("/logout")
async def logout(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_auth),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> dict:
    await redis.delete(key_storage_key(auth.session.token))
    add_audit(db, auth.user.id, "logout", client_ip(request))
    await db.delete(auth.session)
    await db.commit()
    clear_auth_cookie(response)
    return {"ok": True}


@router.post("/unlock")
async def unlock(
    payload: UnlockRequest,
    request: Request,
    auth: AuthContext = Depends(get_auth),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> dict:
    await check_unlock_allowed(redis, auth.user.id)

    key = await run_in_threadpool(
        derive_key,
        payload.master_password,
        auth.user.master_salt,
        settings.pbkdf2_iterations,
    )
    if not verify_master_key(key, auth.user.master_verify):
        await record_unlock_failure(redis, auth.user.id)
        await commit_audit(db, auth.user.id, "unlock_failed", client_ip(request))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="主密码错误")

    await clear_unlock_failures(redis, auth.user.id)
    auth.session.last_seen_at = datetime.now(timezone.utc)
    ttl = await _store_session_key(redis, auth.session, key)
    add_audit(db, auth.user.id, "unlock", client_ip(request))
    await db.commit()
    return {"unlocked": True, "remember": auth.session.remember, "expires_in": ttl}


@router.post("/lock")
async def lock(
    request: Request,
    auth: AuthContext = Depends(get_auth),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> dict:
    await redis.delete(key_storage_key(auth.session.token))
    # 锁定后 clearSensitiveState() 同步清空前端；服务端 step-up 也应失效。
    auth.session.step_up_until = None
    await commit_audit(db, auth.user.id, "lock", client_ip(request))
    return {"unlocked": False}


@router.get("/me")
async def me(
    auth: AuthContext = Depends(get_auth),
    redis: Redis = Depends(get_redis),
) -> dict:
    storage_key = key_storage_key(auth.session.token)
    unlocked = bool(await redis.exists(storage_key))
    if unlocked:
        # 前端活跃心跳延长 Redis 密钥 TTL，但不得超过绝对会话剩余时长。
        await redis.expire(storage_key, session_key_ttl(auth))
    return {
        "username": auth.user.username,
        "unlocked": unlocked,
        "remember": auth.session.remember,
        # 失败锁定已统一到 Redis，DB 列仅作历史兼容，恒为 null。
        "locked_until": None,
        "session_expires_at": ensure_aware(auth.session.expires_at),
        "unlock_timeout_minutes": settings.unlock_token_expire_minutes,
        "remember_days": settings.remember_me_days,
        "absolute_expires_at": ensure_aware(auth.session.absolute_expires_at),
        "step_up_until": ensure_aware(auth.session.step_up_until),
        "max_import_bytes": settings.max_import_bytes,
        "import_modes": list(IMPORT_MODES),
    }


@router.post("/verify-stepup", response_model=StepUpResponse)
async def verify_stepup(
    payload: StepUpRequest,
    request: Request,
    auth: AuthContext = Depends(get_auth),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> StepUpResponse:
    """敏感操作前重新验证主密码；成功开放 5 分钟窗口（P1-2）。"""
    await check_unlock_allowed(redis, auth.user.id)
    key = await run_in_threadpool(
        derive_key,
        payload.master_password,
        auth.user.master_salt,
        settings.pbkdf2_iterations,
    )
    if not verify_master_key(key, auth.user.master_verify):
        await record_unlock_failure(redis, auth.user.id)
        await commit_audit(db, auth.user.id, "stepup_failed", client_ip(request))
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="主密码错误")

    await clear_unlock_failures(redis, auth.user.id)
    now = datetime.now(timezone.utc)
    step_up_until = now + timedelta(minutes=settings.stepup_window_minutes)
    absolute = ensure_aware(auth.session.absolute_expires_at)
    if absolute is not None:
        step_up_until = min(step_up_until, absolute)
    auth.session.step_up_until = step_up_until
    auth.session.last_seen_at = now
    add_audit(db, auth.user.id, "stepup", client_ip(request))
    await db.commit()
    return StepUpResponse(step_up_until=ensure_aware(step_up_until))
