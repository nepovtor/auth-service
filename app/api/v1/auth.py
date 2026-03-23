from fastapi import APIRouter, Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession
import redis.asyncio as redis

from app.api.deps.auth import get_current_user
from app.api.deps.db import get_db
from app.api.deps.rate_limit import limit_login, limit_refresh, limit_register
from app.db.models.user import User
from app.integrations.redis import get_redis
from app.schemas.auth import (
    LoginRequest,
    LogoutRequest,
    RefreshRequest,
    RegisterRequest,
    TokenPairResponse,
)
from app.schemas.common import MessageResponse
from app.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["Auth"])
bearer_scheme = HTTPBearer(auto_error=True)


def _ip_and_agent(request: Request) -> tuple[str | None, str | None]:
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")
    return ip_address, user_agent


@router.post("/register", status_code=201)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis_client: redis.Redis = Depends(get_redis),
):
    await limit_register(request, redis_client)
    ip_address, user_agent = _ip_and_agent(request)

    service = AuthService(db, redis_client)
    user = await service.register(
        email=payload.email,
        username=payload.username,
        password=payload.password,
        ip_address=ip_address,
        user_agent=user_agent,
    )

    return {
        "id": str(user.id),
        "email": user.email,
        "username": user.username,
        "role": "user",
    }


@router.post("/login", response_model=TokenPairResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis_client: redis.Redis = Depends(get_redis),
):
    await limit_login(request, redis_client)
    ip_address, user_agent = _ip_and_agent(request)

    return await AuthService(db, redis_client).login(
        email=payload.email,
        password=payload.password,
        ip_address=ip_address,
        user_agent=user_agent,
    )


@router.post("/refresh", response_model=TokenPairResponse)
async def refresh(
    payload: RefreshRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    redis_client: redis.Redis = Depends(get_redis),
):
    await limit_refresh(request, redis_client)
    ip_address, user_agent = _ip_and_agent(request)

    return await AuthService(db, redis_client).refresh(
        raw_refresh_token=payload.refresh_token,
        ip_address=ip_address,
        user_agent=user_agent,
    )


@router.post("/logout", response_model=MessageResponse)
async def logout(
    payload: LogoutRequest,
    request: Request,
    credentials: HTTPAuthorizationCredentials = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
    redis_client: redis.Redis = Depends(get_redis),
):
    ip_address, user_agent = _ip_and_agent(request)

    await AuthService(db, redis_client).logout(
        access_token=credentials.credentials,
        refresh_token=payload.refresh_token,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return {"message": "Logged out successfully"}


@router.post("/logout-all", response_model=MessageResponse)
async def logout_all(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
    redis_client: redis.Redis = Depends(get_redis),
):
    ip_address, user_agent = _ip_and_agent(request)

    await AuthService(db, redis_client).logout_all(
        user_id=current_user.id,
        access_token_payload=current_user.token_payload,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return {"message": "Logged out from all devices successfully"}