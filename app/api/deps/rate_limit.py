from fastapi import Request
import redis.asyncio as redis

from app.core.config import get_settings
from app.services.rate_limit_service import RateLimitService

settings = get_settings()


def _client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


async def limit_login(request: Request, redis_client: redis.Redis) -> None:
    key = f"rl:login:{_client_ip(request)}"
    await RateLimitService(redis_client).check(
        key=key,
        limit=settings.RATE_LIMIT_LOGIN,
        window_seconds=settings.RATE_LIMIT_WINDOW_SECONDS,
    )


async def limit_register(request: Request, redis_client: redis.Redis) -> None:
    key = f"rl:register:{_client_ip(request)}"
    await RateLimitService(redis_client).check(
        key=key,
        limit=settings.RATE_LIMIT_REGISTER,
        window_seconds=settings.RATE_LIMIT_WINDOW_SECONDS,
    )


async def limit_refresh(request: Request, redis_client: redis.Redis) -> None:
    key = f"rl:refresh:{_client_ip(request)}"
    await RateLimitService(redis_client).check(
        key=key,
        limit=settings.RATE_LIMIT_REFRESH,
        window_seconds=settings.RATE_LIMIT_WINDOW_SECONDS,
    )
