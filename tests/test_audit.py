"""审计可运营性测试：P0-3。"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import func, select

import app.main as main_module
from app.config import settings
from app.database import get_db
from app.models import AuditLog, Entry
from app.schemas import AuditPage

from helpers import new_client, register_and_unlock


async def test_admin_can_page_audit_logs(admin_client: AsyncClient) -> None:
    """P0-3 验收 1：管理员分页查询审计，返回字段齐全。"""
    await admin_client.post("/api/entries", json={"title": "A", "password": "p"})
    await admin_client.post("/api/entries", json={"title": "B", "password": "p"})

    first = await admin_client.get("/api/admin/audit-logs", params={"limit": 1, "offset": 0})
    assert first.status_code == 200, first.text
    page = AuditPage.model_validate(first.json())
    assert page.limit == 1 and page.offset == 0
    assert page.total >= 4, page.model_dump()
    assert len(page.items) == 1
    item = page.items[0]
    assert set(("id", "user_id", "action", "ip", "created_at")).issubset(item.model_dump().keys())

    second = await admin_client.get("/api/admin/audit-logs", params={"limit": 1, "offset": 1})
    assert second.status_code == 200, second.text
    assert AuditPage.model_validate(second.json()).items[0].id != item.id


async def test_admin_can_filter_by_action_user_and_ip(admin_client: AsyncClient) -> None:
    """按事件类型 / 用户 / IP 过滤。"""
    await admin_client.post(
        "/api/entries",
        json={"title": "filtered", "password": "p"},
        headers={"X-Real-IP": "7.7.7.7"},
    )
    response = await admin_client.get(
        "/api/admin/audit-logs",
        params={"action": "entry_create", "ip": "7.7.7.7"},
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["total"] >= 1
    assert all(item["action"] == "entry_create" and item["ip"] == "7.7.7.7" for item in body["items"])

    by_action = await admin_client.get("/api/admin/audit-logs", params={"action": "register"})
    assert by_action.status_code == 200
    assert by_action.json()["total"] >= 1


async def test_non_admin_cannot_query_audit_logs(
    admin_client: AsyncClient, app: Any, test_credentials: dict[str, str]
) -> None:
    """P0-3 验收 5：非管理员返回 403。

    admin_client 先注册为首个用户（自动成为管理员），第二个用户才应是非管理员。
    """
    async with new_client(app) as second:
        await register_and_unlock(
            second,
            "plain-user",
            test_credentials["password"],
            test_credentials["master_password"],
        )
        response = await second.get("/api/admin/audit-logs")
        assert response.status_code == 403, response.text
        assert response.json()["detail"] == "需要管理员权限"


async def test_audit_write_rolls_back_with_business_transaction(
    admin_client: AsyncClient,
    app: Any,
    session_maker: Any,
    db_session: AsyncClient,
) -> None:
    """P0-3 验收 3：业务 commit 失败时审计不落库，无「已提交但 500」窗口。

    注入 commit 失败；add_audit 仅 db.add，业务统一 commit，因此整体回滚。
    """
    async def override_get_db_fail():
        async with session_maker() as session:
            async def failing_commit() -> None:
                raise RuntimeError("injected commit failure")

            session.commit = failing_commit  # type: ignore[method-assign]
            yield session

    app.dependency_overrides[get_db] = override_get_db_fail
    try:
        with pytest.raises(RuntimeError, match="injected commit failure"):
            await admin_client.post(
                "/api/entries", json={"title": "must-rollback", "password": "p"}
            )
    finally:
        app.dependency_overrides.clear()

    # 用独立 session 确认业务与审计都未写入。
    audit_count = await db_session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "entry_create")
    )
    assert audit_count == 0, f"业务失败却写入了 {audit_count} 条审计"
    entry_count = await db_session.scalar(select(func.count()).select_from(Entry))
    assert entry_count == 0


def test_audit_indexes_declared_on_model() -> None:
    """P0-3 验收 2：created_at 及相关组合索引存在。"""
    names = {index.name for index in AuditLog.__table__.indexes}
    assert "ix_audit_logs_created_at" in names
    assert "ix_audit_logs_created_at_action" in names


async def test_audit_retention_config_and_cleanup(
    admin_client: AsyncClient, db_session: AsyncClient
) -> None:
    """P0-3 验收 4：保留期可配置，超期记录被清理。"""
    assert settings.audit_retention_days == 180
    assert settings.audit_retention_seconds == 180 * 24 * 3600

    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.audit_retention_days + 1)
    db_session.add(
        AuditLog(
            user_id=None,
            action="old_event",
            ip="1.1.1.1",
            created_at=cutoff,
        )
    )
    await db_session.commit()

    before = await db_session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "old_event")
    )
    assert before == 1

    removed = await main_module._cleanup_expired_audits()
    assert removed >= 1

    after = await db_session.scalar(
        select(func.count()).select_from(AuditLog).where(AuditLog.action == "old_event")
    )
    assert after == 0


def test_audit_uses_add_audit_not_legacy_write_audit() -> None:
    """跨文件约定 2：禁止再调用旧的 write_audit（自带 commit 的不一致写法）。"""
    from app import deps

    assert hasattr(deps, "add_audit")
    assert hasattr(deps, "commit_audit")
    assert not hasattr(deps, "write_audit"), "仍存在自带 commit 的 write_audit"
