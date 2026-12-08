"""会话绝对上限、step-up 与改主密码异步任务：P1-2 / P1-3。"""

from __future__ import annotations

import asyncio
import time
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select

import app.routers.tools as tools_module
from app.auth import absolute_expiry
from app.config import settings
from app.crypto import derive_key, verify_master_key
from app.deps import AuthContext, key_storage_key, session_key_ttl
from app.models import Entry, Session as SessionModel, User

from helpers import create_entry, stepup

TEST_MASTER = "TestMasterPassw0rd!"
NEW_MASTER = "N3wMasterPassw0rd!"


async def _wait_progress(client: AsyncClient, job_id: str, timeout: float = 5.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        response = await client.get(
            "/api/change-master-password/progress", params={"job_id": job_id}
        )
        if response.status_code == 200:
            last = response.json()
            if last["status"] in ("done", "failed"):
                return last
        await asyncio.sleep(0.02)
    pytest.fail(f"进度任务超时未完成：{last}")


async def test_me_reports_absolute_and_stepup_fields(admin_client: AsyncClient) -> None:
    """P1-2：/me 新增字段，DB 锁语义移除。"""
    response = await admin_client.get("/api/auth/me")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["locked_until"] is None
    assert body["absolute_expires_at"] is not None
    assert body["step_up_until"] is None
    assert body["max_import_bytes"] == settings.max_import_bytes
    assert body["import_modes"] == ["dedupe", "overwrite", "append"]


async def test_absolute_expiry_blocks_heartbeat_renewal(
    admin_client: AsyncClient, db_session: Any, session_maker: Any, fake_redis: Any
) -> None:
    """P1-2 验收 1：绝对上限后 /me 心跳无法续期，会话被删除。"""
    token = admin_client.cookies.get(settings.cookie_name)
    assert token is not None
    session_token = _session_token(token)

    async with session_maker() as session:
        row = await session.get(SessionModel, session_token)
        assert row is not None
        row.absolute_expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        await session.commit()

    # 第一次命中绝对上限校验并删除会话；后续心跳因会话已删而 401。
    first = await admin_client.get("/api/auth/me")
    assert first.status_code == 401, first.text
    assert "绝对时长上限" in first.json()["detail"]

    for _ in range(2):
        response = await admin_client.get("/api/auth/me")
        assert response.status_code == 401, response.text

    async with session_maker() as session:
        assert await session.get(SessionModel, session_token) is None
    assert not await fake_redis.exists(key_storage_key(session_token))


def _session_token(jwt: str) -> str:
    """从 JWT 读取 jti，避免直接依赖 cookie 明文。"""
    from jose import jwt as jose_jwt

    payload = jose_jwt.decode(jwt, settings.secret_key, algorithms=["HS256"])
    return str(payload["jti"])


def test_session_key_ttl_capped_by_absolute_expiry() -> None:
    """单元：密钥 TTL 取 min(基础 TTL, 绝对上限剩余)。"""
    now = datetime.now(timezone.utc)
    session = SessionModel(
        token="s",
        user_id=1,
        remember=False,
        expires_at=now + timedelta(hours=1),
        absolute_expires_at=now + timedelta(seconds=10),
    )
    ttl = session_key_ttl(AuthContext(user=None, session=session))  # type: ignore[arg-type]
    assert 1 <= ttl <= 10

    remembered = SessionModel(
        token="r",
        user_id=1,
        remember=True,
        expires_at=now + timedelta(days=7),
        absolute_expires_at=now + timedelta(seconds=30),
    )
    assert session_key_ttl(AuthContext(user=None, session=remembered)) <= 30  # type: ignore[arg-type]


def test_absolute_expiry_uses_configured_hours() -> None:
    assert absolute_expiry(False) - datetime.now(timezone.utc) <= timedelta(hours=settings.absolute_session_hours)
    assert absolute_expiry(True) - datetime.now(timezone.utc) <= timedelta(hours=settings.absolute_remember_session_hours)


async def test_sensitive_operations_require_stepup(admin_client: AsyncClient) -> None:
    """P1-2 验收 2：未 step-up 导出与改主密码均 428。"""
    export = await admin_client.post("/api/export")
    assert export.status_code == 428, export.text

    change = await admin_client.post(
        "/api/change-master-password",
        json={"current_master_password": TEST_MASTER, "new_master_password": NEW_MASTER},
    )
    assert change.status_code == 428, change.text


async def test_verify_stepup_opens_five_minute_window(admin_client: AsyncClient, db_session: Any) -> None:
    """P1-2 验收 3：重新验证后 5 分钟窗口内可导出。"""
    before = datetime.now(timezone.utc)
    result = await stepup(admin_client, TEST_MASTER)
    until = datetime.fromisoformat(result["step_up_until"].replace("Z", "+00:00"))
    assert until.tzinfo is not None
    delta = until - before
    assert timedelta(minutes=4) < delta < timedelta(minutes=6)

    me = (await admin_client.get("/api/auth/me")).json()
    assert me["step_up_until"] == result["step_up_until"]

    export = await admin_client.post("/api/export")
    assert export.status_code == 200, export.text


async def test_verify_stepup_wrong_master_fails(admin_client: AsyncClient) -> None:
    response = await admin_client.post(
        "/api/auth/verify-stepup", json={"master_password": "definitely-wrong"}
    )
    assert response.status_code == 401, response.text
    assert (await admin_client.post("/api/export")).status_code == 428


async def test_lock_clears_stepup_state(admin_client: AsyncClient, session_maker: Any) -> None:
    """锁定后服务端 step-up 窗口一并失效。"""
    await stepup(admin_client, TEST_MASTER)
    assert (await admin_client.post("/api/export")).status_code == 200

    locked = await admin_client.post("/api/auth/lock")
    assert locked.status_code == 200, locked.text

    token = _session_token(admin_client.cookies.get(settings.cookie_name))
    async with session_maker() as fresh:
        row = await fresh.get(SessionModel, token)
        assert row is not None
        assert row.step_up_until is None
    assert (await admin_client.post("/api/export")).status_code == 423


async def test_change_master_rejects_same_and_wrong_password(admin_client: AsyncClient) -> None:
    await stepup(admin_client, TEST_MASTER)
    same = await admin_client.post(
        "/api/change-master-password",
        json={"current_master_password": TEST_MASTER, "new_master_password": TEST_MASTER},
    )
    assert same.status_code == 400, same.text
    assert "不能与当前主密码相同" in same.json()["detail"]

    wrong = await admin_client.post(
        "/api/change-master-password",
        json={"current_master_password": "wrong-master", "new_master_password": NEW_MASTER},
    )
    assert wrong.status_code == 400, wrong.text


async def test_change_master_password_async_progress_and_session_revocation(
    admin_client: AsyncClient, app: Any, db_session: Any, test_credentials: dict[str, str]
) -> None:
    """P1-3：202 建 job → 进度 done → 其他会话 JWT 失效 → 数据以新密钥可读。"""
    await create_entry(admin_client, "keep-me", password="secret", notes="data")

    # 第二台设备登录，取得独立会话。
    from helpers import new_client

    async with new_client(app) as other:
        login = await other.post(
            "/api/auth/login",
            json={"username": test_credentials["username"], "password": test_credentials["password"]},
        )
        assert login.status_code == 200, login.text
        assert (await other.get("/api/auth/me")).status_code == 200

        await stepup(admin_client, TEST_MASTER)
        response = await admin_client.post(
            "/api/change-master-password",
            json={"current_master_password": TEST_MASTER, "new_master_password": NEW_MASTER},
        )
        assert response.status_code == 202, response.text
        job_id = response.json()["job_id"]
        assert job_id

        progress = await _wait_progress(admin_client, job_id)
        assert progress["status"] == "done", progress
        assert progress["done"] == progress["total"] == 1

        # 其他设备旧 JWT 失效。
        revoked = await other.get("/api/auth/me")
        assert revoked.status_code == 401, revoked.text

    # 当前会话仍可用，且新密钥可解密条目。
    assert (await admin_client.get("/api/auth/me")).status_code == 200
    db_session.expire_all()
    user = await db_session.scalar(select(User).where(User.username == test_credentials["username"]))
    assert user is not None
    new_key = derive_key(NEW_MASTER, user.master_salt, settings.pbkdf2_iterations)
    assert verify_master_key(new_key, user.master_verify)

    entry = await db_session.scalar(select(Entry).where(Entry.user_id == user.id))
    assert entry is not None
    from app.crypto import decrypt_text

    assert decrypt_text(new_key, entry.title_enc) == "keep-me"


async def test_change_master_failure_compensates_rollback(
    admin_client: AsyncClient, db_session: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-3：批次失败时以 old_key 反向补偿，数据仍可由原主密码解密。"""
    for i in range(3):
        await create_entry(admin_client, f"rollback-{i}", password="p")

    monkeypatch.setattr(settings, "reencrypt_batch_size", 1)
    original = tools_module._reencrypt_batch
    calls = {"n": 0}

    async def flaky_batch(*args: Any, **kwargs: Any) -> None:
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("injected batch failure")
        await original(*args, **kwargs)

    monkeypatch.setattr(tools_module, "_reencrypt_batch", flaky_batch)

    await stepup(admin_client, TEST_MASTER)
    response = await admin_client.post(
        "/api/change-master-password",
        json={"current_master_password": TEST_MASTER, "new_master_password": NEW_MASTER},
    )
    assert response.status_code == 202, response.text

    progress = await _wait_progress(admin_client, response.json()["job_id"])
    assert progress["status"] == "failed", progress
    assert "已回滚到原主密码" in progress["message"]

    # 用户盐/验证串未变更，所有条目仍可由原主密码解密。
    db_session.expire_all()
    user = await db_session.scalar(select(User).where(User.username == "qa-user"))
    assert user is not None
    old_key = derive_key(TEST_MASTER, user.master_salt, settings.pbkdf2_iterations)
    assert verify_master_key(old_key, user.master_verify)

    from app.crypto import decrypt_text

    rows = await db_session.scalars(select(Entry).where(Entry.user_id == user.id))
    assert len(rows.all()) == 3
    for entry in rows.all():
        assert decrypt_text(old_key, entry.title_enc).startswith("rollback-")
