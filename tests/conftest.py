"""QA 共用夹具：内存 SQLite + fakeredis + ASGI 客户端。

测试不连接生产 PostgreSQL / Redis；所有模块级对象在 fixture 中替换为工厂产物。
"""

import os
from collections.abc import AsyncGenerator
from typing import Any

# 必须在导入 app 之前设置，保证 Settings 使用测试值。
os.environ.setdefault("ENVIRONMENT", "development")
os.environ.setdefault("SECRET_KEY", "test-only-secret-key-at-least-32-characters-long")
os.environ.setdefault("DB_URL", "sqlite+aiosqlite:///:memory:")
os.environ.setdefault("REDIS_URL", "redis://localhost:6379/0")
os.environ.setdefault("COOKIE_SECURE", "false")
os.environ.setdefault("ALLOW_REGISTRATION", "true")
os.environ.setdefault("PBKDF2_ITERATIONS", "200000")
os.environ.setdefault("BCRYPT_ROUNDS", "12")

import pytest  # noqa: E402
import pytest_asyncio  # noqa: E402
from httpx import ASGITransport, AsyncClient  # noqa: E402
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

import app.database as database_module  # noqa: E402
import app.main as main_module  # noqa: E402
import app.redis_client as redis_module  # noqa: E402
import app.routers.tools as tools_module  # noqa: E402
from app.config import settings  # noqa: E402
from app.database import Base, get_db  # noqa: E402
from app.redis_client import build_redis, get_redis  # noqa: E402

TEST_USERNAME = "qa-user"
TEST_PASSWORD = "TestPassw0rd!"
TEST_MASTER = "TestMasterPassw0rd!"


@pytest_asyncio.fixture
async def engine() -> AsyncGenerator[Any, None]:
    """每测试独立内存 SQLite 引擎。"""
    test_engine = create_async_engine(
        "sqlite+aiosqlite:///:memory:",
        poolclass=StaticPool,
        connect_args={"check_same_thread": False},
    )
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    yield test_engine
    await test_engine.dispose()


@pytest_asyncio.fixture
async def session_maker(engine: Any) -> async_sessionmaker[AsyncSession]:
    return async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)


@pytest_asyncio.fixture
async def db_session(session_maker: async_sessionmaker[AsyncSession]) -> AsyncGenerator[AsyncSession, None]:
    async with session_maker() as session:
        yield session


@pytest.fixture
def fake_redis() -> Any:
    """每测试独立 fakeredis。"""
    return build_redis(settings.redis_url, fake=True)


@pytest.fixture
def app(engine: Any, session_maker: Any, fake_redis: Any, monkeypatch: pytest.MonkeyPatch):
    """装配依赖覆盖的 FastAPI app；同时替换后台任务使用的模块级对象。"""
    monkeypatch.setattr(database_module, "engine", engine)
    monkeypatch.setattr(database_module, "async_session_maker", session_maker)
    monkeypatch.setattr(main_module, "engine", engine)
    monkeypatch.setattr(main_module, "async_session_maker", session_maker)
    monkeypatch.setattr(main_module, "redis", fake_redis)
    monkeypatch.setattr(redis_module, "redis", fake_redis)
    monkeypatch.setattr(tools_module, "async_session_maker", session_maker)

    async def override_get_db() -> AsyncGenerator[AsyncSession, None]:
        async with session_maker() as session:
            yield session

    async def override_get_redis() -> AsyncGenerator[Any, None]:
        yield fake_redis

    main_module.app.dependency_overrides[get_db] = override_get_db
    main_module.app.dependency_overrides[get_redis] = override_get_redis
    yield main_module.app
    main_module.app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def client(app: Any) -> AsyncGenerator[AsyncClient, None]:
    async with AsyncClient(
        transport=ASGITransport(app=app), base_url="http://testserver"
    ) as test_client:
        yield test_client


@pytest_asyncio.fixture
async def auth_client(client: AsyncClient) -> AsyncClient:
    """已注册并解锁的客户端（首个用户即管理员）。"""
    response = await client.post(
        "/api/auth/register",
        json={
            "username": TEST_USERNAME,
            "password": TEST_PASSWORD,
            "master_password": TEST_MASTER,
        },
    )
    assert response.status_code == 201, response.text
    response = await client.post(
        "/api/auth/unlock", json={"master_password": TEST_MASTER}
    )
    assert response.status_code == 200, response.text
    return client


@pytest_asyncio.fixture
async def admin_client(auth_client: AsyncClient) -> AsyncClient:
    """首个注册用户默认管理员，别名便于审计测试。"""
    return auth_client


@pytest.fixture
def test_credentials() -> dict[str, str]:
    return {
        "username": TEST_USERNAME,
        "password": TEST_PASSWORD,
        "master_password": TEST_MASTER,
    }
