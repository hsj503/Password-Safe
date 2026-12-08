"""限流与失败锁定测试：P0-1 / P1-1。"""

from __future__ import annotations

from typing import Any

import pytest
from fastapi import HTTPException
from httpx import AsyncClient

from app.config import settings
from app.ratelimit import (
    check_login_allowed,
    check_unlock_allowed,
    clear_login_failures,
    record_login_failure,
    record_unlock_failure,
)

from helpers import new_client, register_and_unlock

REAL_IP = "5.6.7.8"
LOGIN_HEADERS = {"X-Real-IP": REAL_IP}


async def _fail_login(client: AsyncClient, username: str, headers: dict[str, str] | None = None) -> Any:
    return await client.post(
        "/api/auth/login",
        json={"username": username, "password": "WrongPassw0rd!"},
        headers=headers or LOGIN_HEADERS,
    )


async def test_sixth_failed_login_returns_429_with_retry_after(app: Any, test_credentials: dict[str, str]) -> None:
    """P1-1 验收 3：第 N 次失败 429，且统一带 Retry-After。"""
    async with new_client(app) as client:
        await register_and_unlock(
            client,
            test_credentials["username"],
            test_credentials["password"],
            test_credentials["master_password"],
        )
        for _ in range(settings.max_failed_logins):
            response = await _fail_login(client, test_credentials["username"])
            assert response.status_code == 401, response.text

        # Act：第 6 次请求在计数检查阶段即被拒绝。
        response = await _fail_login(client, test_credentials["username"])
        # Assert
        assert response.status_code == 429, response.text
        retry_after = response.headers.get("Retry-After")
        assert retry_after is not None and retry_after.isdigit()
        assert 1 <= int(retry_after) <= settings.lockout_minutes * 60
        assert int(retry_after) >= settings.lockout_minutes * 60 - 30


async def test_forged_xff_cannot_bypass_login_lockout(app: Any, test_credentials: dict[str, str]) -> None:
    """P0-1 验收 2：换伪造 XFF 头仍被锁定（真实来源不变）。"""
    async with new_client(app) as client:
        await register_and_unlock(
            client,
            test_credentials["username"],
            test_credentials["password"],
            test_credentials["master_password"],
        )
        for _ in range(settings.max_failed_logins):
            assert (await _fail_login(client, test_credentials["username"])).status_code == 401

        for index, forged in enumerate(("1.2.3.4", "9.9.9.9", "203.0.113.7")):
            response = await _fail_login(
                client,
                test_credentials["username"],
                headers={
                    "X-Real-IP": REAL_IP,
                    "X-Forwarded-For": forged,
                    "X-Originating-IP": forged,
                },
            )
            assert response.status_code == 429, f"伪造头 {forged} 绕过了锁定：{response.text}"
            assert response.headers.get("Retry-After")


async def test_successful_login_clears_failure_counter(app: Any, test_credentials: dict[str, str]) -> None:
    """成功后失败计数清零，避免历史失败影响后续登录。"""
    async with new_client(app) as client:
        await register_and_unlock(
            client,
            test_credentials["username"],
            test_credentials["password"],
            test_credentials["master_password"],
        )
        for _ in range(settings.max_failed_logins - 1):
            assert (await _fail_login(client, test_credentials["username"])).status_code == 401

        success = await client.post(
            "/api/auth/login",
            json={"username": test_credentials["username"], "password": test_credentials["password"]},
            headers=LOGIN_HEADERS,
        )
        assert success.status_code == 200, success.text

        # 再次失败未达到阈值，不应 429。
        response = await _fail_login(client, test_credentials["username"])
        assert response.status_code == 401, response.text


async def test_unlock_failure_lockout_has_retry_after(admin_client: AsyncClient, test_credentials: dict[str, str]) -> None:
    """P1-1：解锁失败也走 Redis 单一计数并统一 Retry-After。"""
    for _ in range(settings.max_failed_logins):
        response = await admin_client.post(
            "/api/auth/unlock", json={"master_password": "WrongMaster!"}
        )
        assert response.status_code == 401, response.text

    response = await admin_client.post(
        "/api/auth/unlock", json={"master_password": test_credentials["master_password"]}
    )
    assert response.status_code == 429, response.text
    assert response.headers.get("Retry-After")


async def test_login_counter_is_keyed_by_real_ip_and_username(fake_redis: Any) -> None:
    """单元验证：Redis key 由可信 IP + 用户名组成，换 IP 不共享计数。"""
    await record_login_failure(fake_redis, "5.6.7.8", "alice")
    await record_login_failure(fake_redis, "5.6.7.8", "alice")

    assert await fake_redis.get("vault:login:fail:5.6.7.8:alice") == "2"
    # 换 IP / 换用户均不受影响。
    await check_login_allowed(fake_redis, "5.6.7.8", "bob")
    await check_login_allowed(fake_redis, "1.2.3.4", "alice")

    await record_login_failure(fake_redis, "5.6.7.8", "alice")
    await record_login_failure(fake_redis, "5.6.7.8", "alice")
    await record_login_failure(fake_redis, "5.6.7.8", "alice")
    with pytest.raises(HTTPException) as exc_info:
        await check_login_allowed(fake_redis, "5.6.7.8", "alice")
    assert exc_info.value.status_code == 429
    assert exc_info.value.headers and "Retry-After" in exc_info.value.headers


async def test_retry_after_matches_remaining_ttl(fake_redis: Any) -> None:
    """Retry-After 数值与剩余锁定时长一致。"""
    key = "vault:login:fail:1.2.3.4:carol"
    for _ in range(settings.max_failed_logins):
        await record_login_failure(fake_redis, "1.2.3.4", "carol")
    await fake_redis.expire(key, 120)

    with pytest.raises(HTTPException) as exc_info:
        await check_login_allowed(fake_redis, "1.2.3.4", "carol")
    assert exc_info.value.status_code == 429
    assert exc_info.value.headers is not None
    assert 119 <= int(exc_info.value.headers["Retry-After"]) <= 120


async def test_clear_login_failures_removes_counter(fake_redis: Any) -> None:
    """清理函数删除 Redis 计数键。"""
    await record_login_failure(fake_redis, "5.6.7.8", "dave")
    assert await fake_redis.exists("vault:login:fail:5.6.7.8:dave")
    await clear_login_failures(fake_redis, "5.6.7.8", "dave")
    assert not await fake_redis.exists("vault:login:fail:5.6.7.8:dave")


async def test_unlock_counter_is_keyed_by_user_id(fake_redis: Any) -> None:
    """解锁失败计数按 user_id 隔离。"""
    for _ in range(settings.max_failed_logins):
        await record_unlock_failure(fake_redis, 1)
    await check_unlock_allowed(fake_redis, 2)
    with pytest.raises(HTTPException) as exc_info:
        await check_unlock_allowed(fake_redis, 1)
    assert exc_info.value.status_code == 429
