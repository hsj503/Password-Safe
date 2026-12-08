"""管理员接口：审计日志分页查询（P0-3）。"""

from datetime import datetime

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db
from ..deps import ensure_aware, require_admin
from ..models import AuditLog, User
from ..schemas import AuditLogResponse, AuditPage

router = APIRouter(prefix="/api/admin", tags=["admin"])


@router.get("/audit-logs", response_model=AuditPage)
async def query_audit_logs(
    from_: datetime | None = Query(default=None, alias="from"),
    to: datetime | None = Query(default=None),
    user_id: int | None = Query(default=None),
    action: str | None = Query(default=None, max_length=32),
    ip: str | None = Query(default=None, max_length=45),
    limit: int = Query(default=100, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    admin: User = Depends(require_admin),
    db: AsyncSession = Depends(get_db),
) -> AuditPage:
    """按时间 / 用户 / 事件 / IP 分页查询审计日志；仅管理员可用。"""
    del admin  # require_admin 已完成权限校验
    conditions = []
    start = ensure_aware(from_)
    end = ensure_aware(to)
    if start is not None:
        conditions.append(AuditLog.created_at >= start)
    if end is not None:
        conditions.append(AuditLog.created_at <= end)
    if user_id is not None:
        conditions.append(AuditLog.user_id == user_id)
    if action:
        conditions.append(AuditLog.action == action[:32])
    if ip:
        conditions.append(AuditLog.ip == ip)

    total = await db.scalar(
        select(func.count()).select_from(AuditLog).where(*conditions)
    ) or 0
    rows = await db.scalars(
        select(AuditLog)
        .where(*conditions)
        .order_by(AuditLog.created_at.desc(), AuditLog.id.desc())
        .limit(limit)
        .offset(offset)
    )
    items = [
        AuditLogResponse(
            id=row.id,
            user_id=row.user_id,
            action=row.action,
            ip=str(row.ip) if row.ip is not None else None,
            created_at=ensure_aware(row.created_at),
        )
        for row in rows.all()
    ]
    return AuditPage(items=items, total=int(total), limit=limit, offset=offset)
