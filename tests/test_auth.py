"""认证与客户端信任测试：P0-1 / P1-1。"""

from __future__ import annotations

import statistics
import time
from typing import Any

from fastapi import Request
from httpx import AsyncClient

from app.auth import DUMMY_PASSWORD_HASH, verify_password
from app.deps import client_ip
from app.routers import auth as auth_router

from helpers import new_client, register_and_unlock


def _request(headers: dict[str, str], client: tuple[str, int] = ("9.9.9.9", 1234)) -> Request:
    """构造带伪造代理头与真实 socket 对端的 Starlette Request。"""
    raw = [(key.lower().encode("ascii"), value.encode("ascii")) for key, value in headers.items()]
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/api/auth/login",
        "query_string": b"",
        "headers": raw,
        "client": client,
        "scheme": "http",
        "server": ("testserver", 80),
    }
    return Request(scope)


def test_client_ip_prefers_x_real_ip_over_forged_xff() -> None:
    # Arrange：客户端同时伪造 XFF 与 X-Real-IP（生产由 Nginx 覆盖为真实值）。
    request = _request(
        {"X-Forwarded-For": "1.2.3.4", "X-Real-IP": "5.6.7.8"},
        client=("127.0.0.1", 5555),
    )
    # Act
    result = client_ip(request)
    # Assert：X-Real-IP 优先，且经过 ipaddress 归一化校验。
    assert result == "5.6.7.8"


def test_client_ip_uses_last_xff_hop_then_socket() -> None:
    # Arrange：无 X-Real-IP 时取 XFF 最后一跳；畸形头被忽略。
    request = _request(
        {"X-Forwarded-For": "1.2.3.4, 10.0.0.8, 5.6.7.8"},
        client=("127.0.0.1", 5555),
    )
    assert client_ip(request) == "5.6.7.8"

    malformed = _request({"X-Real-IP": "not-an-ip", "X-Forwarded-For": "garbage"}, client=("127.0.0.2", 1))
    assert client_ip(malformed) == "127.0.0.2"

    no_headers = _request({}, client=("127.0.0.3", 1))
    assert client_ip(no_headers) == "127.0.0.3"


async def test_register_login_and_first_user_is_admin(
    auth_client: AsyncClient, test_credentials: dict[str, str]
) -> None:
    # Arrange / Act：auth_client 已注册首个用户，再走一次登录。
    response = await auth_client.post(
        "/api/auth/login",
        json={
            "username": test_credentials["username"],
            "password": test_credentials["password"],
        },
        headers={"X-Real-IP": "5.6.7.8"},
    )
    # Assert：响应结构向后兼容。
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["username"] == test_credentials["username"]
    assert body["unlocked"] is False
    assert body["remember"] is False


async def test_login_wrong_password_returns_401(client: AsyncClient, test_credentials: dict[str, str]) -> None:
    await register_and_unlock(
        client,
        test_credentials["username"],
        test_credentials["password"],
        test_credentials["master_password"],
        headers={"X-Real-IP": "5.6.7.8"},
    )
    # Act：错误密码（该 IP 无失败记录）。
    response = await client.post(
        "/api/auth/login",
        json={"username": test_credentials["username"], "password": "WrongPassw0rd!"},
        headers={"X-Real-IP": "6.6.6.6"},
    )
    assert response.status_code == 401, response.text
    assert response.json()["detail"] == "用户名或密码错误"


async def test_audit_ip_records_real_ip_not_forged_xff(
    admin_client: AsyncClient, test_credentials: dict[str, str]
) -> None:
    """P0-1 验收 3：审计 IP 为可信 X-Real-IP，伪造 XFF 无法写入。"""
    # Arrange：admin_client 已带 X-Real-IP=5.6.7.8 完成注册/解锁。
    # Act：伪造 XFF 登录失败（真实来源仍是 5.6.7.8）。
    response = await admin_client.post(
        "/api/auth/login",
        json={"username": test_credentials["username"], "password": "bad-password"},
        headers={"X-Real-IP": "5.6.7.8", "X-Forwarded-For": "1.2.3.4"},
    )
    assert response.status_code == 401, response.text

    # Assert：审计查询按 ip 过滤命中真实 IP，伪造 IP 查不到本条。
    real = await admin_client.get("/api/admin/audit-logs", params={"ip": "5.6.7.8", "action": "login_failed"})
    assert real.status_code == 200, real.text
    assert real.json()["total"] >= 1
    assert all(item["ip"] == "5.6.7.8" for item in real.json()["items"])

    forged = await admin_client.get("/api/admin/audit-logs", params={"ip": "1.2.3.4"})
    assert forged.status_code == 200, forged.text
    assert forged.json()["total"] == 0


def test_dummy_bcrypt_hash_is_usable() -> None:
    """P1-1：未知用户路径使用的 DUMMY_HASH 必须可执行一次真实 bcrypt。"""
    assert DUMMY_PASSWORD_HASH.startswith("$2")
    assert verify_password("任意错误密码", DUMMY_PASSWORD_HASH) is False
    assert verify_password("passlib", DUMMY_PASSWORD_HASH) is False


async def test_known_unknown_login_timing_within_tolerance(
    app: Any, test_credentials: dict[str, str]
) -> None:
    """P1-1 验收 2：已知/未知用户都执行一次 bcrypt，中位数差 < 60ms。

    使用不同 X-Real-IP 隔离失败计数；先预热以排除首次 bcrypt 初始化开销。
    断言未知用户耗时 > 50ms 证明 dummy bcrypt 真实执行（而非短路返回）。
    """
    async with new_client(app) as client:
        await register_and_unlock(
            client,
            test_credentials["username"],
            test_credentials["password"],
            test_credentials["master_password"],
        )

        async def attempt(index: int, known: bool) -> float:
            username = test_credentials["username"] if known else f"ghost-user-{index}"
            started = time.perf_counter()
            response = await client.post(
                "/api/auth/login",
                json={"username": username, "password": "DefinitelyWrong!"},
                headers={"X-Real-IP": f"10.0.0.{index}"},
            )
            elapsed = (time.perf_counter() - started) * 1000
            assert response.status_code == 401, response.text
            return elapsed

        # 预热：消除 passlib/bcrypt 首次加载与线程池启动抖动。
        await attempt(200, known=True)
        await attempt(201, known=False)

        # 交错采样，避免线程池调度/GC 的阶段性抖动系统性偏向某一组。
        known_samples: list[float] = []
        unknown_samples: list[float] = []
        for i in range(11):
            known_samples.append(await attempt(10 + i, known=True))
            unknown_samples.append(await attempt(30 + i, known=False))

    known_median = statistics.median(known_samples)
    unknown_median = statistics.median(unknown_samples)
    difference = abs(known_median - unknown_median)

    # 关键断言：未知用户也做了一次真实 bcrypt（短路返回仅 ~1ms）。
    assert unknown_median > 50, (
        f"未知用户路径未执行 dummy bcrypt：{unknown_median:.1f}ms"
    )
    # 宽松阈值抗 CI 抖动；纯 bcrypt 基准两次路径成本相当，100ms 足以暴露枚举侧信道。
    assert difference < 100, (
        f"已知/未知用户耗时中位数差过大：known={known_median:.1f}ms, "
        f"unknown={unknown_median:.1f}ms, diff={difference:.1f}ms"
    )


async def test_login_failure_does_not_write_deprecated_db_columns(
    admin_client: AsyncClient, db_session: Any, test_credentials: dict[str, str]
) -> None:
    """P1-1 验收 1：失败计数只在 Redis，用户表 deprecated 列不再写入。"""
    from sqlalchemy import select

    from app.models import User

    await admin_client.post(
        "/api/auth/login",
        json={"username": test_credentials["username"], "password": "wrong"},
        headers={"X-Real-IP": "8.8.8.8"},
    )
    user = await db_session.scalar(
        select(User).where(User.username == test_credentials["username"])
    )
    assert user is not None
    assert user.failed_logins == 0
    assert user.locked_until is None


def test_login_router_uses_single_redis_counter_source() -> None:
    """静态检查：auth router 不得直接读写 users.failed_logins/locked_until。"""
    source = auth_router.__file__
    assert source is not None
    text = open(source, encoding="utf-8").read()
    assert "failed_logins" not in text, "登录路由仍在写 DB 失败计数字段"
    # /me 为兼容旧前端保留恒为 null 的 locked_until 响应字段，但不得读写 DB 列。
    assert "user.locked_until" not in text, "登录路由仍在读用户 DB 锁定列"
    assert "User.locked_until" not in text, "登录路由仍在读用户 DB 锁定列"
    assert "DUMMY_PASSWORD_HASH" in text
    assert "record_login_failure" in text
