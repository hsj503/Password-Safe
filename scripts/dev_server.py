"""本地体验模式：SQLite + fakeredis。

仅用于本机开发 / 演示，不要用于生产环境。
生产环境请使用 docker compose（PostgreSQL + Redis + Nginx）。

用法:
    python scripts/dev_server.py
    python scripts/dev_server.py --reset   # 清空本地体验数据

P1-5：不再 monkey patch 生产代码，仅设置环境变量、调用工厂并覆盖依赖。
"""

from __future__ import annotations

import asyncio
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DB_FILE = ROOT / "local-dev.db"

if "--reset" in sys.argv and DB_FILE.exists():
    DB_FILE.unlink()

# 必须在导入 app 之前设置环境变量
os.environ["DB_URL"] = f"sqlite+aiosqlite:///{DB_FILE.as_posix()}"
os.environ["REDIS_URL"] = "redis://localhost:6379/0"
os.environ["SECRET_KEY"] = "local-dev-only-secret-key-do-not-use-in-production"
os.environ["ENVIRONMENT"] = "development"
os.environ["COOKIE_SECURE"] = "false"
os.environ["ALLOW_REGISTRATION"] = "true"
os.environ["PBKDF2_ITERATIONS"] = "200000"
os.environ["BCRYPT_ROUNDS"] = "12"
os.environ["MAX_FAILED_LOGINS"] = "5"
os.environ["LOCKOUT_MINUTES"] = "15"
os.environ["FORWARDED_ALLOW_IPS"] = "127.0.0.1"

import app.database as database  # noqa: E402
import app.main as main_module  # noqa: E402
import app.redis_client as redis_module  # noqa: E402
import app.routers.tools as tools_module  # noqa: E402
import fakeredis.aioredis  # noqa: E402

engine, session_maker = database.build_engine_and_sessionmaker(os.environ["DB_URL"])
fake_redis = fakeredis.aioredis.FakeRedis(decode_responses=True)

# 工厂产物替换模块级对象：生产代码本身没有被 patch。
database.engine = engine
database.async_session_maker = session_maker
redis_module.redis = fake_redis
main_module.engine = engine
main_module.async_session_maker = session_maker
main_module.redis = fake_redis
tools_module.async_session_maker = session_maker


async def get_dev_db():
    async with session_maker() as session:
        yield session


async def get_dev_redis():
    yield fake_redis


main_module.app.dependency_overrides[database.get_db] = get_dev_db
main_module.app.dependency_overrides[redis_module.get_redis] = get_dev_redis


async def setup_database() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(database.Base.metadata.create_all)


if __name__ == "__main__":
    asyncio.run(setup_database())

    import uvicorn

    port = int(os.environ.get("DEV_PORT", "8000"))
    print()
    print("=" * 58)
    print("  密码保险箱 · 本地体验模式")
    print(f"  地址:   http://127.0.0.1:{port}")
    print(f"  数据库: {DB_FILE}")
    print("  Redis:  fakeredis（进程内，重启后会话失效）")
    print("  数据:   条目会保存在 local-dev.db")
    print("  重置:   python scripts/dev_server.py --reset")
    print("=" * 58)
    print()
    uvicorn.run(
        main_module.app,
        host="127.0.0.1",
        port=port,
        log_level="info",
    )
