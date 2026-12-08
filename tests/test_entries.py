"""条目 CRUD、分页与盲索引测试：P0-2 / P2-2。"""

from __future__ import annotations

from typing import Any

from httpx import AsyncClient
from sqlalchemy import select

from app.crypto import entry_fingerprint, hmac_index
from app.models import Entry

from helpers import create_entry


async def test_create_get_entry_roundtrip(admin_client: AsyncClient) -> None:
    created = await create_entry(
        admin_client,
        "示例站点",
        password="s3cr3t",
        username="alice",
        url="https://example.com/login",
        notes="一些备注",
        tags=["工作", "重要"],
    )
    assert created["title"] == "示例站点"
    assert created["username"] == "alice"
    assert created["tags"] == ["工作", "重要"]

    response = await admin_client.get(f"/api/entries/{created['id']}")
    assert response.status_code == 200, response.text
    assert response.json() == created


async def test_large_notes_roundtrip(admin_client: AsyncClient) -> None:
    """P0-2：单条备注 5000 字（schema 上限）可完整往返。"""
    notes = "备" * 5000
    created = await create_entry(admin_client, "长备注", password="p", notes=notes)
    assert len(created["notes"]) == 5000

    fetched = await admin_client.get(f"/api/entries/{created['id']}")
    assert fetched.status_code == 200, fetched.text
    assert fetched.json()["notes"] == notes

    password = await admin_client.get(f"/api/entries/{created['id']}/password")
    assert password.status_code == 200
    assert password.json()["password"] == "p"


async def test_list_pagination_limit_offset(admin_client: AsyncClient) -> None:
    """P2-2 验收 1：limit/offset 生效，条数可控。"""
    for i in range(5):
        await create_entry(admin_client, f"page-{i}", password="p")

    first = await admin_client.get("/api/entries", params={"limit": 2, "offset": 0})
    assert first.status_code == 200, first.text
    assert isinstance(first.json(), list)
    assert len(first.json()) == 2

    second = await admin_client.get("/api/entries", params={"limit": 2, "offset": 2})
    assert len(second.json()) == 2
    assert {item["id"] for item in first.json()}.isdisjoint(item["id"] for item in second.json())

    last = await admin_client.get("/api/entries", params={"limit": 2, "offset": 4})
    assert len(last.json()) == 1

    all_rows = await admin_client.get("/api/entries")
    assert len(all_rows.json()) == 5


async def test_hmac_exact_match_search(admin_client: AsyncClient) -> None:
    """P2-2 行为说明：q 为 HMAC 精确匹配，非旧前端的子串匹配。"""
    exact = await create_entry(admin_client, "GitHub", password="p", username="octocat")
    fuzzy = await create_entry(admin_client, "GitHub Copilot", password="p")
    other = await create_entry(admin_client, "GitLab", password="p")

    response = await admin_client.get("/api/entries", params={"q": "GitHub"})
    assert response.status_code == 200, response.text
    ids = {item["id"] for item in response.json()}
    assert exact["id"] in ids
    assert fuzzy["id"] not in ids, "q 应为 HMAC 精确匹配，不应命中子串"
    assert other["id"] not in ids

    by_user = await admin_client.get("/api/entries", params={"q": "octocat"})
    assert [item["id"] for item in by_user.json()] == [exact["id"]]


async def test_legacy_null_blind_index_falls_back_to_decrypt_scan(
    admin_client: AsyncClient, db_session: Any
) -> None:
    """P2-2 行为：存量 NULL 索引行通过解密扫描仍可被搜索。"""
    entry = await create_entry(admin_client, "Legacy Entry", password="p", username="legacy-user")

    # 模拟 0001 存量行：盲索引列全为 NULL。
    row = await db_session.get(Entry, entry["id"])
    assert row is not None
    row.idx_title = row.idx_user = row.idx_url = row.idx_tags = None
    await db_session.commit()

    response = await admin_client.get("/api/entries", params={"q": "Legacy Entry"})
    assert response.status_code == 200, response.text
    assert [item["id"] for item in response.json()] == [entry["id"]]

    by_user = await admin_client.get("/api/entries", params={"q": "legacy-user"})
    assert [item["id"] for item in by_user.json()] == [entry["id"]]

    # 不匹配时不误报。
    no_match = await admin_client.get("/api/entries", params={"q": "no-such-value"})
    assert no_match.status_code == 200, no_match.text
    assert no_match.json() == []


async def test_multi_tag_hmac_filter(admin_client: AsyncClient, db_session: Any) -> None:
    """P2-2：多标签 HMAC 存逗号分隔串，任一标签均可命中且去重。"""
    entry = await create_entry(
        admin_client,
        "多标签",
        password="p",
        tags=["work", "finance", "urgent", "work"],
    )
    assert entry["tags"] == ["work", "finance", "urgent"]

    row = await db_session.get(Entry, entry["id"])
    assert row is not None and row.idx_tags
    tokens = row.idx_tags.split(",")
    assert len(tokens) == 3
    assert set(tokens) == {hmac_index("work"), hmac_index("finance"), hmac_index("urgent")}

    for tag in ("work", "finance", "urgent"):
        response = await admin_client.get("/api/entries", params={"tag": tag})
        assert [item["id"] for item in response.json()] == [entry["id"]], tag

    missing = await admin_client.get("/api/entries", params={"tag": "nonexistent"})
    assert missing.json() == []


async def test_blind_index_and_fingerprint_written_on_create(admin_client: AsyncClient, db_session: Any) -> None:
    """写入 / 导入 / 重加密共用口径：指纹与四列盲索引随业务落库。"""
    created = await create_entry(
        admin_client, "Indexed", password="p", username="bob", url="https://example.org/a", tags=["x"]
    )
    row = await db_session.get(Entry, created["id"])
    assert row is not None
    assert row.fingerprint == entry_fingerprint(
        {
            "title": "Indexed",
            "username": "bob",
            "password": "p",
            "url": "https://example.org/a",
            "notes": "",
            "tags": ["x"],
        }
    )
    assert row.idx_title == hmac_index("indexed")
    assert row.idx_user == hmac_index("bob")
    assert row.idx_url == hmac_index("example.org")
    assert row.idx_tags == hmac_index("x")


async def test_update_and_delete_entry(admin_client: AsyncClient) -> None:
    created = await create_entry(admin_client, "before", password="old")
    updated = await admin_client.put(
        f"/api/entries/{created['id']}", json={"title": "after", "password": "new"}
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["title"] == "after"

    deleted = await admin_client.delete(f"/api/entries/{created['id']}")
    assert deleted.status_code == 204, deleted.text
    assert (await admin_client.get(f"/api/entries/{created['id']}")).status_code == 404


async def test_entry_password_view_writes_audit(admin_client: AsyncClient) -> None:
    entry = await create_entry(admin_client, "audited", password="view-me")
    response = await admin_client.get(f"/api/entries/{entry['id']}/password")
    assert response.json()["password"] == "view-me"

    page = await admin_client.get(
        "/api/admin/audit-logs", params={"action": "entry_view_password", "limit": 1}
    )
    assert page.json()["total"] >= 1
