"""Redis 工厂与会话依赖：生产 Redis / 测试 fakeredis 由工厂选择。"""

from collections.abc import AsyncGenerator

from redis.asyncio import Redis

from .config import settings


def build_redis(url: str, fake: bool = False, **kwargs: object) -> Redis:
    """构建 Redis 客户端；fake=True 时惰性导入 fakeredis（仅测试/开发依赖）。"""
    options: dict[str, object] = {
        "decode_responses": True,
        "health_check_interval": 30,
    }
    options.update(kwargs)
    if fake:
        from fakeredis.aioredis import FakeRedis

        # fakeredis 的连接不实现真实 Redis 的 CLIENT SETINFO / PING 健康检查。
        fake_options = {k: v for k, v in options.items() if k != "health_check_interval"}
        return FakeRedis(**fake_options)
    return Redis.from_url(url, **options)


redis: Redis = build_redis(settings.redis_url)


async def get_redis() -> AsyncGenerator[Redis, None]:
    """FastAPI 请求级 Redis 依赖。"""
    yield redis
