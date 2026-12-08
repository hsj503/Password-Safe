"""工具接口：导出 / 幂等导入 / 异步改主密码 / 进度查询。"""

import asyncio
import hmac
import json
import logging
import secrets
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from redis.asyncio import Redis
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..crypto import (
    DecryptionError,
    b64decode,
    b64encode,
    decrypt_bytes,
    decrypt_text,
    derive_key,
    encrypt_bytes,
    encrypt_text,
    entry_fingerprint,
    entry_index_fields,
    generate_password,
    generate_salt,
    make_master_verify,
    normalize_entry_fields,
    verify_master_key,
)
from .. import redis_client
from ..database import async_session_maker, get_db
from ..deps import (
    AuthContext,
    add_audit,
    client_ip,
    commit_audit,
    get_auth,
    get_key,
    key_storage_key,
    require_stepup,
    session_key_ttl,
)
from ..models import Entry, Session as SessionModel, User
from ..ratelimit import check_unlock_allowed, clear_unlock_failures, record_unlock_failure
from ..redis_client import get_redis
from ..schemas import (
    BackupPayload,
    ChangeMasterPasswordProgress,
    ChangeMasterPasswordRequest,
    ChangeMasterPasswordResponse,
    ImportResponse,
)

router = APIRouter(prefix="/api", tags=["tools"])

BACKUP_FORMAT = "password-vault-backup"
BACKUP_VERSION = 1
MAX_IMPORT_ENTRIES = settings.max_import_entries
_LOGGER = logging.getLogger(__name__)
_REENCRYPT_TASKS: set[asyncio.Task[None]] = set()


def _task_done(task: asyncio.Task[None]) -> None:
    _REENCRYPT_TASKS.discard(task)
    if task.cancelled():
        return
    exc = task.exception()
    if exc is not None:
        _LOGGER.exception("改主密码后台任务异常", exc_info=exc)


def _item_id(item: dict[str, Any]) -> int | None:
    try:
        value = int(item.get("id"))
    except (TypeError, ValueError):
        return None
    return value if value > 0 else None


def _normalize_import_item(item: Any) -> tuple[dict[str, Any], int | None] | None:
    if not isinstance(item, dict):
        return None
    title = str(item.get("title") or "").strip()
    password = str(item.get("password") or "")
    if not title or not password:
        return None
    fields = normalize_entry_fields(
        {
            "title": title,
            "username": str(item.get("username") or ""),
            "password": password,
            "url": str(item.get("url") or ""),
            "notes": str(item.get("notes") or ""),
            "tags": item.get("tags"),
        }
    )
    return fields, _item_id(item)


def _apply_fields(entry: Entry, key: bytes, fields: dict[str, Any], fingerprint: str) -> None:
    """写入密文、指纹和盲索引（写入 / 导入 / 重加密共用口径）。"""
    entry.title_enc = encrypt_text(key, str(fields["title"]))
    entry.user_enc = encrypt_text(key, str(fields["username"]))
    entry.pass_enc = encrypt_text(key, str(fields["password"]))
    entry.url_enc = encrypt_text(key, str(fields["url"]))
    entry.notes_enc = encrypt_text(key, str(fields["notes"]))
    entry.tag_enc = encrypt_text(key, json.dumps(fields["tags"], ensure_ascii=False))
    entry.fingerprint = fingerprint
    indexes = entry_index_fields(fields)
    entry.idx_title = indexes["idx_title"]
    entry.idx_user = indexes["idx_user"]
    entry.idx_url = indexes["idx_url"]
    entry.idx_tags = indexes["idx_tags"]


def _entry_fields(key: bytes, entry: Entry) -> dict[str, Any] | None:
    """导出时解密单条；密文损坏则跳过该条而不是中断整个备份。"""
    try:
        return normalize_entry_fields(
            {
                "title": decrypt_text(key, entry.title_enc),
                "username": decrypt_text(key, entry.user_enc) if entry.user_enc else "",
                "password": decrypt_text(key, entry.pass_enc),
                "url": decrypt_text(key, entry.url_enc) if entry.url_enc else "",
                "notes": decrypt_text(key, entry.notes_enc) if entry.notes_enc else "",
                "tags": json.loads(decrypt_text(key, entry.tag_enc)) if entry.tag_enc else [],
            }
        )
    except (DecryptionError, json.JSONDecodeError, UnicodeDecodeError):
        return None


@router.get("/generate")
async def generate(
    length: int = Query(default=16, ge=4, le=128),
    upper: bool = True,
    lower: bool = True,
    digit: bool = True,
    symbol: bool = True,
    auth: AuthContext = Depends(get_auth),
) -> dict:
    del auth
    if not any((upper, lower, digit, symbol)):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="至少选择一种字符类型",
        )
    return {
        "password": generate_password(
            length=length,
            upper=upper,
            lower=lower,
            digit=digit,
            symbol=symbol,
        )
    }


@router.post("/export")
async def export_backup(
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_auth),
    key: bytes = Depends(get_key),
    _stepup: AuthContext = Depends(require_stepup),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """导出要求 step-up；备份条目新增 id 与 fingerprint。"""
    result = await db.scalars(select(Entry).where(Entry.user_id == auth.user.id))
    entries = []
    for entry in result.all():
        fields = _entry_fields(key, entry)
        if fields is None:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="导出失败：存在无法解密的数据",
            )
        entries.append(
            {
                "id": entry.id,
                "fingerprint": entry_fingerprint(fields),
                **fields,
                "created_at": entry.created_at.isoformat() if entry.created_at else None,
                "updated_at": entry.updated_at.isoformat() if entry.updated_at else None,
            }
        )

    payload = json.dumps({"entries": entries}, ensure_ascii=False).encode("utf-8")
    encrypted = encrypt_bytes(key, payload)
    now = datetime.now(timezone.utc)
    backup = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "algorithm": "AES-256-GCM",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": settings.pbkdf2_iterations,
        "salt": b64encode(auth.user.master_salt),
        "created_at": now.isoformat(),
        "username": auth.user.username,
        "entry_count": len(entries),
        "data": b64encode(encrypted),
    }
    await commit_audit(db, auth.user.id, "export", client_ip(request))

    filename = f"vault-backup-{now.strftime('%Y%m%d-%H%M%S')}.json"
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Cache-Control"] = "no-store"
    return backup


@router.post("/import", response_model=ImportResponse)
async def import_backup(
    payload: BackupPayload,
    request: Request,
    auth: AuthContext = Depends(get_auth),
    key: bytes = Depends(get_key),
    db: AsyncSession = Depends(get_db),
) -> ImportResponse:
    """按 offset/limit 窗口导入；dedupe / overwrite / append 三种模式。"""
    if payload.format != BACKUP_FORMAT or payload.version != BACKUP_VERSION:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="不支持的备份格式或版本",
        )

    try:
        raw = decrypt_bytes(key, b64decode(payload.data))
        document = json.loads(raw)
    except (DecryptionError, ValueError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="备份无法解密：请确认当前主密码与导出时一致",
        ) from exc

    entries = document.get("entries") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="备份内容格式无效")

    total = len(entries)
    window = entries[payload.offset : payload.offset + payload.limit]
    normalized: list[tuple[dict[str, Any], int | None]] = []
    for item in window:
        parsed = _normalize_import_item(item)
        if parsed is not None:
            normalized.append(parsed)

    fingerprints = [entry_fingerprint(fields) for fields, _ in normalized]
    item_ids = [item_id for _, item_id in normalized if item_id is not None]
    existing: dict[Any, Entry] = {}
    if fingerprints or item_ids:
        clauses = []
        if item_ids:
            clauses.append(Entry.id.in_(item_ids))
        if fingerprints:
            clauses.append(Entry.fingerprint.in_(fingerprints))
        rows = await db.scalars(
            select(Entry).where(Entry.user_id == auth.user.id, or_(*clauses))
        )
        for row in rows.all():
            existing[row.id] = row
            if row.fingerprint:
                existing.setdefault(f"fp:{row.fingerprint}", row)

    imported = 0
    skipped = 0
    updated = 0
    seen: set[str] = set()
    for (fields, source_id), fingerprint in zip(normalized, fingerprints):
        target: Entry | None = existing.get(source_id) if source_id is not None else None
        if target is None:
            target = existing.get(f"fp:{fingerprint}")

        if payload.mode == "dedupe":
            if target is not None or fingerprint in seen:
                skipped += 1
                continue
        elif payload.mode == "overwrite" and target is not None:
            _apply_fields(target, key, fields, fingerprint)
            updated += 1
            seen.add(fingerprint)
            continue
        else:  # append：即使内容相同也新增
            target = None

        entry = Entry(user_id=auth.user.id, title_enc=b"", pass_enc=b"")
        _apply_fields(entry, key, fields, fingerprint)
        db.add(entry)
        existing[f"fp:{fingerprint}"] = entry
        imported += 1
        seen.add(fingerprint)

    next_offset = (
        payload.offset + payload.limit
        if payload.offset + payload.limit < total
        else None
    )
    add_audit(db, auth.user.id, "import", client_ip(request))
    await db.commit()
    return ImportResponse(
        imported=imported,
        skipped=skipped,
        updated=updated,
        next_offset=next_offset,
    )


def _reencrypt_blob(old_key: bytes, new_key: bytes, blob: bytes | None) -> bytes | None:
    if blob is None:
        return None
    try:
        return encrypt_text(new_key, decrypt_text(old_key, blob))
    except DecryptionError as exc:
        raise RuntimeError("重加密失败：存在无法解密的数据") from exc


async def _reencrypt_batch(
    session_factory: Any,
    user_id: int,
    entry_ids: list[int],
    old_key: bytes,
    new_key: bytes,
) -> None:
    """单批事务：200 条以内重加密后一次提交。"""
    async with session_factory() as db:
        rows = await db.scalars(
            select(Entry).where(Entry.user_id == user_id, Entry.id.in_(entry_ids))
        )
        for entry in rows.all():
            entry.title_enc = _reencrypt_blob(old_key, new_key, entry.title_enc)
            entry.user_enc = _reencrypt_blob(old_key, new_key, entry.user_enc)
            entry.pass_enc = _reencrypt_blob(old_key, new_key, entry.pass_enc)
            entry.url_enc = _reencrypt_blob(old_key, new_key, entry.url_enc)
            entry.notes_enc = _reencrypt_blob(old_key, new_key, entry.notes_enc)
            entry.tag_enc = _reencrypt_blob(old_key, new_key, entry.tag_enc)
        await db.commit()


async def _run_reencrypt_job(
    job_id: str,
    user_id: int,
    session_token: str,
    entry_ids: list[int],
    old_key: bytes,
    new_key: bytes,
    new_salt: bytes,
    new_verify: bytes,
    ip: str | None,
) -> None:
    """后台分批重加密；失败时用 old_key 反向补偿提交。"""
    job_key = f"vault:mcp:{job_id}"
    total = len(entry_ids)
    processed: list[int] = []
    finalized = False
    batch_size = max(settings.reencrypt_batch_size, 1)
    redis = None
    try:
        redis = redis_client.redis
        for start in range(0, total, batch_size):
            batch = entry_ids[start : start + batch_size]
            await _reencrypt_batch(
                async_session_maker, user_id, batch, old_key, new_key
            )
            processed.extend(batch)
            await redis.hset(
                job_key,
                mapping={
                    "status": "running",
                    "done": len(processed),
                    "total": total,
                    "message": "正在重新加密条目",
                },
            )

        # 全部分批成功后，用户盐/验证串、其他会话清理与审计在同一个事务内完成。
        async with async_session_maker() as db:
            user = await db.get(User, user_id)
            if user is None:
                raise RuntimeError("用户不存在，无法完成主密码修改")
            user.master_salt = new_salt
            user.master_verify = new_verify
            others = await db.scalars(
                select(SessionModel).where(
                    SessionModel.user_id == user_id,
                    SessionModel.token != session_token,
                )
            )
            other_sessions = others.all()
            other_tokens = [row.token for row in other_sessions]
            for row in other_sessions:
                await db.delete(row)
            add_audit(db, user_id, "change_master_password", ip)
            await db.commit()
        finalized = True

        for token in other_tokens:
            await redis.delete(key_storage_key(token))
        async with async_session_maker() as db:
            session = await db.get(SessionModel, session_token)
            ttl = session_key_ttl(AuthContext(user=None, session=session)) if session else settings.unlock_ttl_seconds
        await redis.set(key_storage_key(session_token), b64encode(new_key), ex=max(ttl, 1))
        await clear_unlock_failures(redis, user_id)
        await redis.hset(
            job_key,
            mapping={
                "status": "done",
                "done": total,
                "total": total,
                "message": "主密码已修改，其他设备会话已失效",
            },
        )
    except Exception as exc:
        _LOGGER.exception("改主密码失败")
        if not finalized:
            _LOGGER.warning("尚未提交最终状态，开始用 old_key 补偿回滚")
            try:
                for end in range(len(processed), 0, -batch_size):
                    batch = processed[max(0, end - batch_size) : end]
                    await _reencrypt_batch(
                        async_session_maker, user_id, batch, new_key, old_key
                    )
            except Exception:
                _LOGGER.exception("改主密码补偿回滚失败，需要人工介入")
        if redis is not None:
            suffix = "（数据库已更新，请检查会话密钥）" if finalized else "，已回滚到原主密码"
            await redis.hset(
                job_key,
                mapping={
                    "status": "failed",
                    "done": len(processed),
                    "total": total,
                    "message": f"修改失败：{exc}{suffix}",
                },
            )


@router.post(
    "/change-master-password",
    response_model=ChangeMasterPasswordResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def change_master_password(
    payload: ChangeMasterPasswordRequest,
    request: Request,
    auth: AuthContext = Depends(get_auth),
    key: bytes = Depends(get_key),
    _stepup: AuthContext = Depends(require_stepup),
    db: AsyncSession = Depends(get_db),
    redis: Redis = Depends(get_redis),
) -> ChangeMasterPasswordResponse:
    """校验后建 job 立即返回 202，后台分批重加密并推进度。"""
    await check_unlock_allowed(redis, auth.user.id)
    if hmac.compare_digest(
        payload.current_master_password.encode("utf-8"),
        payload.new_master_password.encode("utf-8"),
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="新主密码不能与当前主密码相同",
        )

    old_key = derive_key(
        payload.current_master_password,
        auth.user.master_salt,
        settings.pbkdf2_iterations,
    )
    if not hmac.compare_digest(old_key, key) or not verify_master_key(
        old_key, auth.user.master_verify
    ):
        await record_unlock_failure(redis, auth.user.id)
        await commit_audit(db, auth.user.id, "master_change_failed", client_ip(request))
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="当前主密码错误")

    new_salt = generate_salt()
    new_key = derive_key(
        payload.new_master_password, new_salt, settings.pbkdf2_iterations
    )
    new_verify = make_master_verify(new_key)

    entry_ids = list(
        await db.scalars(
            select(Entry.id).where(Entry.user_id == auth.user.id).order_by(Entry.id)
        )
    )
    job_id = secrets.token_urlsafe(16)
    job_key = f"vault:mcp:{job_id}"
    await redis.hset(
        job_key,
        mapping={
            "status": "running",
            "done": 0,
            "total": len(entry_ids),
            "message": "任务已创建",
        },
    )
    await redis.expire(job_key, settings.mcp_job_ttl_seconds)

    task = asyncio.create_task(
        _run_reencrypt_job(
            job_id,
            auth.user.id,
            auth.session.token,
            entry_ids,
            old_key,
            new_key,
            new_salt,
            new_verify,
            client_ip(request),
        )
    )
    _REENCRYPT_TASKS.add(task)
    task.add_done_callback(_task_done)
    return ChangeMasterPasswordResponse(job_id=job_id)


@router.get("/change-master-password/progress", response_model=ChangeMasterPasswordProgress)
async def change_master_password_progress(
    job_id: str = Query(min_length=1, max_length=128),
    redis: Redis = Depends(get_redis),
) -> ChangeMasterPasswordProgress:
    """前端每 1 秒轮询 Redis Hash 中的任务进度。"""
    data = await redis.hgetall(f"vault:mcp:{job_id}")
    if not data:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="任务不存在或已过期")
    return ChangeMasterPasswordProgress(
        status=str(data.get("status", "running")),  # type: ignore[arg-type]
        done=int(data.get("done", 0)),
        total=int(data.get("total", 0)),
        message=str(data.get("message", "")),
    )
