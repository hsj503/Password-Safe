"""条目 CRUD：盲索引写入、分页查询与同事务审计。"""

import json
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..crypto import (
    DecryptionError,
    decrypt_text,
    encrypt_text,
    entry_fingerprint,
    entry_index_fields,
    hmac_index,
    normalize_entry_fields,
    url_host,
)
from ..database import get_db
from ..deps import (
    AuthContext,
    add_audit,
    client_ip,
    commit_audit,
    get_auth,
    get_key,
)
from ..models import Entry
from ..schemas import EntryCreate, EntryPasswordResponse, EntryResponse, EntryUpdate

router = APIRouter(prefix="/api/entries", tags=["entries"])


def _decrypt_optional(key: bytes, blob: bytes | None) -> str:
    if not blob:
        return ""
    try:
        return decrypt_text(key, blob)
    except DecryptionError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="数据解密失败，可能密钥不匹配或数据已损坏",
        ) from exc


def _decode_tags(key: bytes, blob: bytes | None) -> list[str]:
    if not blob:
        return []
    try:
        value = json.loads(decrypt_text(key, blob))
    except (DecryptionError, json.JSONDecodeError):
        return []
    if not isinstance(value, list):
        return []
    return [str(tag) for tag in value]


def _plain_fields(key: bytes, entry: Entry) -> dict[str, object]:
    """解密条目明文，供响应 / 更新 / 存量 NULL 回退过滤使用。"""
    return normalize_entry_fields(
        {
            "title": _decrypt_optional(key, entry.title_enc),
            "username": _decrypt_optional(key, entry.user_enc),
            "password": _decrypt_optional(key, entry.pass_enc),
            "url": _decrypt_optional(key, entry.url_enc),
            "notes": _decrypt_optional(key, entry.notes_enc),
            "tags": _decode_tags(key, entry.tag_enc),
        }
    )


def _apply_plaintext(entry: Entry, key: bytes, fields: dict[str, object]) -> None:
    """写入密文 + 指纹 + 盲索引（同一事务）。"""
    entry.title_enc = encrypt_text(key, str(fields["title"]))
    entry.user_enc = encrypt_text(key, str(fields["username"]))
    entry.pass_enc = encrypt_text(key, str(fields["password"]))
    entry.url_enc = encrypt_text(key, str(fields["url"]))
    entry.notes_enc = encrypt_text(key, str(fields["notes"]))
    entry.tag_enc = encrypt_text(key, json.dumps(fields["tags"], ensure_ascii=False))
    entry.fingerprint = entry_fingerprint(fields)
    indexes = entry_index_fields(fields)
    entry.idx_title = indexes["idx_title"]
    entry.idx_user = indexes["idx_user"]
    entry.idx_url = indexes["idx_url"]
    entry.idx_tags = indexes["idx_tags"]


def _to_response(key: bytes, entry: Entry) -> EntryResponse:
    plain = _plain_fields(key, entry)
    return EntryResponse(
        id=entry.id,
        title=str(plain["title"]),
        username=str(plain["username"]),
        url=str(plain["url"]),
        notes=str(plain["notes"]),
        tags=list(plain["tags"]),
        created_at=entry.created_at,
        updated_at=entry.updated_at,
    )


def _matches_plain(
    fields: dict[str, object],
    needle: str,
    wanted_tag: str,
) -> bool:
    """存量盲索引为 NULL 时回退的明文精确匹配（P2-2）。"""
    tags = [str(tag).lower() for tag in list(fields["tags"])]
    if needle:
        candidates = {
            str(fields["title"]).lower(),
            str(fields["username"]).lower(),
            str(fields["url"]).lower(),
            url_host(str(fields["url"])).lower(),
            *tags,
        }
        if needle not in candidates:
            return False
    if wanted_tag and wanted_tag not in tags:
        return False
    return True


def _sort_key(entry: Entry) -> tuple[str, int]:
    return (str(entry.updated_at), int(entry.id or 0))


async def _get_owned_entry(db: AsyncSession, user_id: int, entry_id: int) -> Entry:
    entry = await db.scalar(select(Entry).where(Entry.id == entry_id, Entry.user_id == user_id))
    if entry is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="条目不存在")
    return entry


@router.get("", response_model=list[EntryResponse])
async def list_entries(
    q: str | None = Query(default=None, max_length=200),
    tag: str | None = Query(default=None, max_length=32),
    limit: int = Query(default=10_000, ge=1, le=10_000),
    offset: int = Query(default=0, ge=0),
    auth: AuthContext = Depends(get_auth),
    key: bytes = Depends(get_key),
    db: AsyncSession = Depends(get_db),
) -> list[EntryResponse]:
    """服务端 HMAC 过滤 + 分页；只解密当前页（存量 NULL 行按需回退扫描）。"""
    needle = (q or "").strip().lower()
    wanted_tag = (tag or "").strip().lstrip("#").lower()

    if not needle and not wanted_tag:
        rows = await db.scalars(
            select(Entry)
            .where(Entry.user_id == auth.user.id)
            .order_by(Entry.updated_at.desc(), Entry.id.desc())
            .limit(limit)
            .offset(offset)
        )
        return [_to_response(key, row) for row in rows.all()]

    conditions = [Entry.user_id == auth.user.id]
    if needle:
        token = hmac_index(needle)
        conditions.append(
            or_(
                Entry.idx_title == token,
                Entry.idx_user == token,
                Entry.idx_url == token,
                Entry.idx_tags.contains(token),
            )
        )
    if wanted_tag:
        conditions.append(Entry.idx_tags.contains(hmac_index(wanted_tag)))

    indexed_rows = await db.scalars(
        select(Entry).where(*conditions).order_by(Entry.updated_at.desc(), Entry.id.desc())
    )
    legacy_rows = await db.scalars(
        select(Entry).where(
            Entry.user_id == auth.user.id,
            or_(
                Entry.idx_title.is_(None),
                Entry.idx_user.is_(None),
                Entry.idx_url.is_(None),
                Entry.idx_tags.is_(None),
            ),
        )
    )

    candidates: dict[int, Entry] = {}
    for row in indexed_rows.all():
        candidates[row.id] = row
    for row in legacy_rows.all():
        if _matches_plain(_plain_fields(key, row), needle, wanted_tag):
            candidates[row.id] = row

    ordered = sorted(candidates.values(), key=_sort_key, reverse=True)
    page = ordered[offset : offset + limit]
    return [_to_response(key, row) for row in page]


@router.post("", response_model=EntryResponse, status_code=status.HTTP_201_CREATED)
async def create_entry(
    payload: EntryCreate,
    request: Request,
    auth: AuthContext = Depends(get_auth),
    key: bytes = Depends(get_key),
    db: AsyncSession = Depends(get_db),
) -> EntryResponse:
    fields = normalize_entry_fields(payload.model_dump())
    entry = Entry(user_id=auth.user.id, title_enc=b"", pass_enc=b"")
    _apply_plaintext(entry, key, fields)
    db.add(entry)
    add_audit(db, auth.user.id, "entry_create", client_ip(request))
    await db.commit()
    await db.refresh(entry)
    return _to_response(key, entry)


@router.get("/{entry_id}", response_model=EntryResponse)
async def get_entry(
    entry_id: int,
    auth: AuthContext = Depends(get_auth),
    key: bytes = Depends(get_key),
    db: AsyncSession = Depends(get_db),
) -> EntryResponse:
    entry = await _get_owned_entry(db, auth.user.id, entry_id)
    return _to_response(key, entry)


@router.get("/{entry_id}/password", response_model=EntryPasswordResponse)
async def get_entry_password(
    entry_id: int,
    request: Request,
    auth: AuthContext = Depends(get_auth),
    key: bytes = Depends(get_key),
    db: AsyncSession = Depends(get_db),
) -> EntryPasswordResponse:
    entry = await _get_owned_entry(db, auth.user.id, entry_id)
    password = _decrypt_optional(key, entry.pass_enc)
    await commit_audit(db, auth.user.id, "entry_view_password", client_ip(request))
    return EntryPasswordResponse(password=password)


@router.put("/{entry_id}", response_model=EntryResponse)
async def update_entry(
    entry_id: int,
    payload: EntryUpdate,
    request: Request,
    auth: AuthContext = Depends(get_auth),
    key: bytes = Depends(get_key),
    db: AsyncSession = Depends(get_db),
) -> EntryResponse:
    entry = await _get_owned_entry(db, auth.user.id, entry_id)
    fields = _plain_fields(key, entry)
    data = payload.model_dump(exclude_unset=True)
    for name in ("title", "username", "password", "url", "notes", "tags"):
        if name in data and data[name] is not None:
            fields[name] = data[name]

    fields = normalize_entry_fields(fields)
    _apply_plaintext(entry, key, fields)
    entry.updated_at = datetime.now(timezone.utc)
    add_audit(db, auth.user.id, "entry_update", client_ip(request))
    await db.commit()
    await db.refresh(entry)
    return _to_response(key, entry)


@router.delete("/{entry_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_entry(
    entry_id: int,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_auth),
    key: bytes = Depends(get_key),
    db: AsyncSession = Depends(get_db),
) -> None:
    entry = await _get_owned_entry(db, auth.user.id, entry_id)
    add_audit(db, auth.user.id, "entry_delete", client_ip(request))
    await db.delete(entry)
    await db.commit()
    response.status_code = status.HTTP_204_NO_CONTENT
    return None
