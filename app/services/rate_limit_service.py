from fastapi import HTTPException, status
import redis.asyncio as redis


class RateLimitService:
    def __init__(self, redis_client: redis.Redis):
        self.redis = redis_client

    async def check(self, *, key: str, limit: int, window_seconds: int) -> None:
        current = await self.redis.incr(key)
        if current == 1:
            await self.redis.expire(key, window_seconds)
        if current > limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests",
            )
