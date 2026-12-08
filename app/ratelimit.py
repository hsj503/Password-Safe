"""登录 / 解锁 / step-up 失败计数：Redis 单一真源，429 统一 Retry-After。"""

from fastapi import HTTPException, status
from redis.asyncio import Redis

from .config import settings


def _login_key(ip: str, username: str) -> str:
    return f"vault:login:fail:{ip}:{username.lower()}"


def _unlock_key(user_id: int) -> str:
    return f"vault:unlock:fail:{user_id}"


def _retry_headers(retry_after: int) -> dict[str, str]:
    return {"Retry-After": str(max(retry_after, 1))}


def _lock_seconds() -> int:
    return max(settings.lockout_minutes * 60, 1)


async def _lock_ttl_seconds(redis: Redis, key: str) -> int:
    """读取剩余锁定时长；TTL 丢失时回落到配置值。"""
    ttl = int(await redis.ttl(key))
    return max(ttl, 1) if ttl >= 0 else _lock_seconds()


async def _check_allowed(redis: Redis, key: str, detail: str) -> None:
    count = int(await redis.get(key) or 0)
    if count < settings.max_failed_logins:
        return
    retry_after = await _lock_ttl_seconds(redis, key)
    raise HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=f"{detail}，请约 {max(retry_after // 60, 1)} 分钟后再试",
        headers=_retry_headers(retry_after),
    )


async def _record_failure(redis: Redis, key: str) -> int:
    count = int(await redis.incr(key))
    ttl = int(await redis.ttl(key))
    if count == 1 or ttl < 0:
        await redis.expire(key, _lock_seconds())
    return count


async def check_login_allowed(redis: Redis, ip: str, username: str) -> None:
    await _check_allowed(redis, _login_key(ip, username), "登录失败次数过多")


async def record_login_failure(redis: Redis, ip: str, username: str) -> int:
    return await _record_failure(redis, _login_key(ip, username))


async def clear_login_failures(redis: Redis, ip: str, username: str) -> None:
    await redis.delete(_login_key(ip, username))


async def check_unlock_allowed(redis: Redis, user_id: int) -> None:
    await _check_allowed(redis, _unlock_key(user_id), "主密码错误次数过多")


async def record_unlock_failure(redis: Redis, user_id: int) -> int:
    return await _record_failure(redis, _unlock_key(user_id))


async def clear_unlock_failures(redis: Redis, user_id: int) -> None:
    await redis.delete(_unlock_key(user_id))
