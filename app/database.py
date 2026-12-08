"""数据库工厂与会话依赖。

生产使用 PostgreSQL 连接池；SQLite 本地体验模式只传兼容参数，不 patch 全局对象。
"""

from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from .config import settings

_REGISTER_LOCK_ID = 918273645


class Base(DeclarativeBase):
    """SQLAlchemy 声明式基类。"""


def build_engine_and_sessionmaker(
    url: str,
) -> tuple[AsyncEngine, async_sessionmaker[AsyncSession]]:
    """按数据库方言构建 engine 与 sessionmaker（P1-5 去 monkey patch）。"""
    options: dict[str, object] = {"pool_pre_ping": True}
    if url.startswith("sqlite"):
        # SQLite 不支持 PostgreSQL 的池参数；内存库需要共享连接。
        options["connect_args"] = {"check_same_thread": False}
    else:
        options.update({"pool_size": 10, "max_overflow": 20, "pool_recycle": 1800})

    engine = create_async_engine(url, **options)
    session_maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    return engine, session_maker


engine, async_session_maker = build_engine_and_sessionmaker(settings.db_url)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """FastAPI 请求级数据库会话。"""
    async with async_session_maker() as session:
        yield session


async def apply_registration_lock(db: AsyncSession) -> None:
    """串行化首个管理员注册；SQLite 下为空操作。"""
    dialect = getattr(getattr(db.bind, "dialect", None), "name", "")
    if dialect != "postgresql":
        return
    await db.execute(
        text("SELECT pg_advisory_xact_lock(:lock_id)"),
        {"lock_id": _REGISTER_LOCK_ID},
    )
