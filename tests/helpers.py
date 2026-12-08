"""测试辅助函数：构造备份、注册解锁、创建条目等。

仅用于 tests/ 下的测试，不修改任何生产代码。
"""

from __future__ import annotations

import json
from typing import Any

from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.crypto import b64encode, encrypt_bytes

BACKUP_FORMAT = "password-vault-backup"
BACKUP_VERSION = 1


def new_client(app: Any) -> AsyncClient:
    """在同一 ASGI app 上创建一个拥有独立 CookieJar 的客户端。"""
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://testserver")


async def register_and_unlock(
    client: AsyncClient,
    username: str,
    password: str,
    master: str,
    headers: dict[str, str] | None = None,
) -> AsyncClient:
    """注册并解锁指定用户；首个用户自动成为管理员。"""
    response = await client.post(
        "/api/auth/register",
        json={
            "username": username,
            "password": password,
            "master_password": master,
        },
        headers=headers,
    )
    assert response.status_code == 201, response.text
    response = await client.post(
        "/api/auth/unlock", json={"master_password": master}, headers=headers
    )
    assert response.status_code == 200, response.text
    return client


async def create_entry(client: AsyncClient, title: str, password: str = "secret", **kwargs: Any) -> dict[str, Any]:
    """创建一个条目并断言成功，返回响应体。"""
    response = await client.post(
        "/api/entries", json={"title": title, "password": password, **kwargs}
    )
    assert response.status_code == 201, response.text
    return response.json()


async def stepup(client: AsyncClient, master: str) -> dict[str, Any]:
    """重新验证主密码，开放 step-up 窗口。"""
    response = await client.post(
        "/api/auth/verify-stepup", json={"master_password": master}
    )
    assert response.status_code == 200, response.text
    return response.json()


async def export_backup(client: AsyncClient, master: str) -> dict[str, Any]:
    """先 step-up 再导出，返回备份 JSON。"""
    await stepup(client, master)
    response = await client.post("/api/export")
    assert response.status_code == 200, response.text
    return response.json()


def make_backup(
    key: bytes,
    entries: list[dict[str, Any]],
    *,
    username: str = "qa-user",
    version: int = BACKUP_VERSION,
    fmt: str = BACKUP_FORMAT,
) -> dict[str, Any]:
    """用给定密钥加密 entries，构造一份导入请求体。"""
    document = json.dumps({"entries": entries}, ensure_ascii=False).encode("utf-8")
    return {
        "format": fmt,
        "version": version,
        "data": b64encode(encrypt_bytes(key, document)),
        "username": username,
    }


async def import_backup(client: AsyncClient, backup: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    """导入备份并断言成功，返回响应体。"""
    response = await client.post("/api/import", json={**backup, **kwargs})
    assert response.status_code == 200, response.text
    return response.json()
