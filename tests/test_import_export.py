"""导出 / 导入闭环测试：P0-2 / P1-4。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from httpx import AsyncClient
from sqlalchemy import select

from app.config import settings
from app.crypto import b64decode, derive_key, decrypt_bytes, entry_fingerprint
from app.models import User

from helpers import create_entry, export_backup, import_backup, make_backup, stepup

ROOT = Path(__file__).resolve().parent.parent
TEST_MASTER = "TestMasterPassw0rd!"


async def _current_key(db_session: Any, username: str = "qa-user") -> bytes:
    user = await db_session.scalar(select(User).where(User.username == username))
    assert user is not None
    return derive_key(TEST_MASTER, user.master_salt, settings.pbkdf2_iterations)


async def test_export_requires_stepup(admin_client: AsyncClient) -> None:
    """P1-2：未 step-up 导出返回 428。"""
    response = await admin_client.post("/api/export")
    assert response.status_code == 428, response.text
    assert response.json()["detail"] == "请先重新验证主密码"


async def test_export_contains_id_and_fingerprint(admin_client: AsyncClient, db_session: Any) -> None:
    entry = await create_entry(admin_client, "export-me", password="p", tags=["t"])
    backup = await export_backup(admin_client, TEST_MASTER)

    assert backup["format"] == "password-vault-backup"
    assert backup["version"] == 1
    assert backup["entry_count"] == 1

    # 备份中的条目必须带 id / fingerprint。
    key = await _current_key(db_session)
    payload = json.loads(decrypt_bytes(key, b64decode(backup["data"])))
    item = payload["entries"][0]
    assert item["id"] == entry["id"]
    assert item["fingerprint"] == entry_fingerprint(
        {
            "title": "export-me",
            "username": "",
            "password": "p",
            "url": "",
            "notes": "",
            "tags": ["t"],
        }
    )


async def test_export_roundtrip_entries_decryptable(admin_client: AsyncClient, db_session: Any) -> None:
    """导出的加密数据在相同密钥下可解密，字段完整。"""
    await create_entry(admin_client, "roundtrip", password="pw", notes="n" * 100, tags=["a", "b"])
    backup = await export_backup(admin_client, TEST_MASTER)
    key = await _current_key(db_session)
    document = json.loads(decrypt_bytes(key, b64decode(backup["data"])))
    assert len(document["entries"]) == 1
    assert document["entries"][0]["notes"] == "n" * 100
    assert document["entries"][0]["tags"] == ["a", "b"]


async def test_dedupe_import_creates_no_duplicates(admin_client: AsyncClient, db_session: Any) -> None:
    """P1-4 验收 1：同一备份重复导入，条目总数不增加。"""
    for i in range(3):
        await create_entry(admin_client, f"dedupe-{i}", password="p")
    original = await export_backup(admin_client, TEST_MASTER)

    result = await import_backup(admin_client, original, mode="dedupe")
    assert result["imported"] == 0
    assert result["skipped"] == 3
    assert result["updated"] == 0

    listed = await admin_client.get("/api/entries")
    assert len(listed.json()) == 3


async def test_append_import_adds_new_rows(admin_client: AsyncClient, db_session: Any) -> None:
    """P1-4 验收 2：append 即使内容相同也新增。"""
    await create_entry(admin_client, "append-me", password="p")
    backup = await export_backup(admin_client, TEST_MASTER)

    result = await import_backup(admin_client, backup, mode="append")
    assert result["imported"] == 1
    assert result["skipped"] == 0
    assert len((await admin_client.get("/api/entries")).json()) == 2


async def test_overwrite_import_updates_existing(admin_client: AsyncClient, db_session: Any) -> None:
    """P1-4 验收 2：overwrite 按 id 更新既有条目。"""
    entry = await create_entry(admin_client, "before-overwrite", password="p")
    backup = await export_backup(admin_client, TEST_MASTER)
    key = await _current_key(db_session)
    document = json.loads(decrypt_bytes(key, b64decode(backup["data"])))
    document["entries"][0]["title"] = "after-overwrite"
    changed = make_backup(key, document["entries"])

    result = await import_backup(admin_client, changed, mode="overwrite")
    assert result["updated"] == 1
    assert result["imported"] == 0

    fetched = await admin_client.get(f"/api/entries/{entry['id']}")
    assert fetched.json()["title"] == "after-overwrite"
    assert len((await admin_client.get("/api/entries")).json()) == 1


async def test_import_offset_limit_window(admin_client: AsyncClient, db_session: Any) -> None:
    """P0-2：offset/limit 窗口分批导入结果与一次性一致。"""
    for i in range(5):
        await create_entry(admin_client, f"window-{i}", password="p")
    backup = await export_backup(admin_client, TEST_MASTER)

    first = await import_backup(admin_client, backup, offset=2, limit=2, mode="append")
    assert first["imported"] == 2
    assert first["next_offset"] == 4

    second = await import_backup(admin_client, backup, offset=4, limit=2, mode="append")
    assert second["imported"] == 1
    assert second["next_offset"] is None
    assert len((await admin_client.get("/api/entries")).json()) == 8


def test_fingerprint_excludes_timestamps() -> None:
    """P1-4 验收 3：指纹不含时间戳，同内容跨导出稳定。"""
    fields = {
        "title": "same",
        "username": "u",
        "password": "p",
        "url": "https://x.test",
        "notes": "n",
        "tags": ["a", "b"],
    }
    a = entry_fingerprint(fields)
    b = entry_fingerprint({**fields, "created_at": "2020-01-01", "updated_at": "2030-01-01"})
    assert a == b
    assert len(a) == 64
    assert entry_fingerprint({**fields, "title": "different"}) != a


async def test_cross_export_dedupe_with_different_timestamps(admin_client: AsyncClient, db_session: Any) -> None:
    """不同导出时间戳的同一条目在 dedupe 下仍视为重复。"""
    await create_entry(admin_client, "stable", password="p")
    backup = await export_backup(admin_client, TEST_MASTER)
    key = await _current_key(db_session)
    document = json.loads(decrypt_bytes(key, b64decode(backup["data"])))
    document["entries"][0]["created_at"] = "1999-01-01T00:00:00+00:00"
    document["entries"][0]["updated_at"] = "2099-01-01T00:00:00+00:00"

    result = await import_backup(admin_client, make_backup(key, document["entries"]), mode="dedupe")
    assert result["imported"] == 0
    assert result["skipped"] == 1


async def test_legacy_backup_without_id_fingerprint_imports(admin_client: AsyncClient, db_session: Any) -> None:
    """向后兼容：旧备份无 id/fingerprint 也能以 dedupe 导入。"""
    key = await _current_key(db_session)
    legacy = make_backup(
        key,
        [
            {
                "title": "old-format",
                "username": "u",
                "password": "p",
                "url": "",
                "notes": "",
                "tags": [],
            }
        ],
    )
    result = await import_backup(admin_client, legacy, mode="dedupe")
    assert result["imported"] == 1
    assert len((await admin_client.get("/api/entries")).json()) == 1

    again = await import_backup(admin_client, legacy, mode="dedupe")
    assert again["skipped"] == 1
    assert again["imported"] == 0


async def test_large_notes_export_import_roundtrip(admin_client: AsyncClient, db_session: Any) -> None:
    """P0-2：5000 字备注条目完整经历导出→导入。"""
    notes = "长" * 5000
    await create_entry(admin_client, "big-notes", password="p", notes=notes)
    backup = await export_backup(admin_client, TEST_MASTER)
    result = await import_backup(admin_client, backup, mode="append")
    assert result["imported"] == 1

    entries = (await admin_client.get("/api/entries", params={"limit": 100})).json()
    assert len(entries) == 2
    assert sum(item["notes"] == notes for item in entries) == 2


async def test_import_rejects_invalid_format_and_oversize_limit(admin_client: AsyncClient) -> None:
    """导入参数边界：格式校验与 limit≤5000。"""
    bad = await admin_client.post(
        "/api/import", json={"format": "wrong", "version": 1, "data": "abc"}
    )
    assert bad.status_code == 400, bad.text

    oversize = await admin_client.post(
        "/api/import",
        json={"format": "password-vault-backup", "version": 1, "data": "abc", "limit": 5001},
    )
    assert oversize.status_code == 422, oversize.text


async def test_me_exposes_import_limits(admin_client: AsyncClient) -> None:
    """前端预检所需的导入上限与模式由 /me 提供。"""
    response = await admin_client.get("/api/auth/me")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["max_import_bytes"] == settings.max_import_bytes == 64 * 1024 * 1024
    assert set(body["import_modes"]) == {"dedupe", "overwrite", "append"}


def test_nginx_body_limit_and_json_413_declared() -> None:
    """P0-2：静态检查 Nginx 64m 上限与明确 413 JSON 文案。"""
    text = (ROOT / "nginx" / "vault.conf").read_text(encoding="utf-8")
    assert "client_max_body_size 64m;" in text
    assert "error_page 413 = @too_large;" in text
    assert "location @too_large" in text
    assert "备份文件超过 64MB 上限，请分批导入" in text
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in text
    assert "proxy_set_header X-Real-IP $remote_addr;" in text
    assert "$proxy_add_x_forwarded_for" not in text
