from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy import select

from app.api.v1.admin import router as admin_router
from app.api.v1.auth import router as auth_router
from app.api.v1.health import router as health_router
from app.api.v1.users import router as users_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.base import Base
from app.db.models import Role  # noqa: F401
from app.db.models import User, RefreshToken, AuditLog  # noqa: F401
from app.db.session import AsyncSessionLocal, engine
from app.integrations.redis import redis_client
from app.middleware.logging import LoggingMiddleware
from app.middleware.request_id import RequestIdMiddleware

settings = get_settings()
configure_logging()


async def seed_roles() -> None:
    async with AsyncSessionLocal() as session:
        for role_name, description in [("user", "Default user role"), ("admin", "Administrator role")]:
            existing = await session.scalar(select(Role).where(Role.name == role_name))
            if not existing:
                session.add(Role(name=role_name, description=description))
        await session.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await seed_roles()
    yield
    await redis_client.aclose()
    await engine.dispose()


app = FastAPI(title=settings.APP_NAME, lifespan=lifespan)
app.add_middleware(RequestIdMiddleware)
app.add_middleware(LoggingMiddleware)

app.include_router(health_router)
app.include_router(auth_router, prefix=settings.API_V1_PREFIX)
app.include_router(users_router, prefix=settings.API_V1_PREFIX)
app.include_router(admin_router, prefix=settings.API_V1_PREFIX)
