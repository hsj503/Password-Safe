"""FastAPI 入口：安全响应头、审计清理、健康检查与页面路由。"""

import asyncio
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from redis.asyncio import Redis
from sqlalchemy import delete, text
from sqlalchemy.ext.asyncio import AsyncSession

from .config import settings
from .database import async_session_maker, engine, get_db
from .models import AuditLog
from .redis_client import get_redis, redis
from .routers import admin, auth, entries, tools

FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"
_LOGGER = logging.getLogger(__name__)

# P2-1：Pico.css 已本地化，CSP 不再允许 CDN 样式 / 字体。
CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


async def _cleanup_expired_audits() -> int:
    """清理超过保留期的审计记录；归档沿用 pg_dump 冷备。"""
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.audit_retention_days)
    async with async_session_maker() as db:
        result = await db.execute(delete(AuditLog).where(AuditLog.created_at < cutoff))
        await db.commit()
    return int(result.rowcount or 0)


async def _audit_cleanup_loop() -> None:
    interval = max(settings.audit_cleanup_interval_hours, 1) * 3600
    while True:
        try:
            removed = await _cleanup_expired_audits()
            if removed:
                _LOGGER.info("已清理 %s 条过期审计日志", removed)
        except asyncio.CancelledError:
            raise
        except Exception:
            _LOGGER.exception("审计日志清理失败")
        await asyncio.sleep(interval)


@asynccontextmanager
async def lifespan(app: FastAPI):
    del app
    # 生产环境启动前做最低限度的安全配置校验，避免带默认密钥上线
    if not settings.is_development:
        if (
            settings.secret_key == "dev-only-change-me"
            or settings.secret_key.startswith("change-me")
            or len(settings.secret_key) < 32
        ):
            raise RuntimeError("SECRET_KEY 未配置或强度不足，请使用 openssl rand -hex 32 生成")
        if not settings.cookie_secure:
            raise RuntimeError("生产环境必须设置 COOKIE_SECURE=true")
        if settings.pbkdf2_iterations < 200_000:
            raise RuntimeError("生产环境 PBKDF2_ITERATIONS 不能低于 200000")
        if settings.bcrypt_rounds < 12:
            raise RuntimeError("生产环境 BCRYPT_ROUNDS 不能低于 12")

    cleanup_task = asyncio.create_task(_audit_cleanup_loop())
    try:
        yield
    finally:
        cleanup_task.cancel()
        try:
            await cleanup_task
        except asyncio.CancelledError:
            pass
        await redis.aclose()
        await engine.dispose()


app = FastAPI(
    title=settings.app_name,
    docs_url="/docs" if settings.is_development else None,
    redoc_url=None,
    openapi_url="/openapi.json" if settings.is_development else None,
    lifespan=lifespan,
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
    )
    response.headers.setdefault("Content-Security-Policy", CSP)
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


app.include_router(auth.router)
app.include_router(entries.router)
app.include_router(tools.router)
app.include_router(admin.router)


@app.get("/api/health", tags=["health"])
async def health(
    db: AsyncSession = Depends(get_db),
    redis_client: Redis = Depends(get_redis),
) -> JSONResponse:
    try:
        await db.execute(text("SELECT 1"))
        await redis_client.ping()
    except Exception:
        return JSONResponse(status_code=503, content={"status": "unavailable"})
    return JSONResponse(content={"status": "ok"})


def _page(filename: str) -> FileResponse:
    return FileResponse(
        FRONTEND_DIR / filename,
        media_type="text/html",
        headers={"Cache-Control": "no-store"},
    )


@app.get("/", include_in_schema=False)
async def root() -> FileResponse:
    return _page("login.html")


@app.get("/login", include_in_schema=False)
async def login_page() -> FileResponse:
    return _page("login.html")


@app.get("/register", include_in_schema=False)
async def register_page() -> FileResponse:
    return _page("login.html")


@app.get("/unlock", include_in_schema=False)
async def unlock_page() -> FileResponse:
    return _page("unlock.html")


@app.get("/vault", include_in_schema=False)
async def vault_page() -> FileResponse:
    return _page("index.html")


app.mount("/static", StaticFiles(directory=FRONTEND_DIR / "static"), name="static")
