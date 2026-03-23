from datetime import datetime
from uuid import UUID

import redis.asyncio as redis
from fastapi import HTTPException, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.core.security import (
    TokenError,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.db.models import User
from app.db.models.refresh_token import RefreshToken
from app.db.models.role import Role
from app.db.models.user import User
from app.services.audit_service import AuditService


class AuthService:
    def __init__(self, db: AsyncSession, redis_client: redis.Redis):
        self.db = db
        self.redis = redis_client
        self.audit = AuditService(db)

    async def register(self, *, email: str, username: str, password: str, ip_address: str | None,
                       user_agent: str | None) -> User:
        stmt = select(User).where((User.email == email) | (User.username == username))
        existing = await self.db.scalar(stmt)
        if existing:
            await self.audit.log(
                action="register",
                status="conflict",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"email": email, "username": username},
            )
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="User already exists")

        role = await self.db.scalar(select(Role).where(Role.name == "user"))
        user = User(email=email, username=username, password_hash=hash_password(password), role=role)
        self.db.add(user)
        await self.db.commit()
        await self.db.refresh(user)

        await self.audit.log(
            action="register",
            status="success",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
            details={"email": email},
        )
        return user

    async def login(self, *, email: str, password: str, ip_address: str | None, user_agent: str | None) -> dict:
        stmt = select(User).options(selectinload(User.role)).where(User.email == email)
        user = await self.db.scalar(stmt)
        if not user or not verify_password(password, user.password_hash):
            await self.audit.log(
                action="login",
                status="failed",
                ip_address=ip_address,
                user_agent=user_agent,
                details={"email": email},
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

        if not user.is_active:
            await self.audit.log(
                action="login",
                status="blocked",
                user_id=user.id,
                ip_address=ip_address,
                user_agent=user_agent,
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User is inactive")

        role_name = user.role.name if user.role else "user"
        access_token, _, _ = create_access_token(str(user.id), user.email, role_name)
        refresh_token, refresh_jti, refresh_exp = create_refresh_token(str(user.id))

        record = RefreshToken(
            user_id=user.id,
            jti=refresh_jti,
            token_hash=hash_token(refresh_token),
            expires_at=refresh_exp.replace(tzinfo=None),
            user_agent=user_agent,
            ip_address=ip_address,
        )
        self.db.add(record)
        user.last_login_at = datetime.utcnow()
        await self.db.commit()

        await self.audit.log(
            action="login",
            status="success",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

    async def refresh(self, *, raw_refresh_token: str, ip_address: str | None, user_agent: str | None) -> dict:
        try:
            payload = decode_token(raw_refresh_token)
        except TokenError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

        if payload.get("type") != "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

        stmt = select(RefreshToken).where(RefreshToken.jti == payload["jti"])
        token_record = await self.db.scalar(stmt)
        if not token_record or token_record.revoked_at is not None:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token revoked")

        if token_record.token_hash != hash_token(raw_refresh_token):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

        token_record.revoked_at = datetime.utcnow()

        stmt = select(User).options(selectinload(User.role)).where(User.id == UUID(payload["sub"]))
        user = await self.db.scalar(stmt)
        if not user or not user.is_active:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="User is inactive")

        role_name = user.role.name if user.role else "user"
        access_token, _, _ = create_access_token(str(user.id), user.email, role_name)
        refresh_token, refresh_jti, refresh_exp = create_refresh_token(str(user.id))

        new_record = RefreshToken(
            user_id=user.id,
            jti=refresh_jti,
            token_hash=hash_token(refresh_token),
            expires_at=refresh_exp.replace(tzinfo=None),
            user_agent=user_agent,
            ip_address=ip_address,
        )
        self.db.add(new_record)
        await self.db.commit()

        await self.audit.log(
            action="refresh",
            status="success",
            user_id=user.id,
            ip_address=ip_address,
            user_agent=user_agent,
        )

        return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

    async def logout(self, *, access_token: str, refresh_token: str, ip_address: str | None, user_agent: str | None) -> None:
        try:
            access_payload = decode_token(access_token)
            refresh_payload = decode_token(refresh_token)
        except TokenError as exc:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

        if access_payload.get("type") != "access" or refresh_payload.get("type") != "refresh":
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token type")

        ttl_seconds = max(int(datetime.fromtimestamp(access_payload["exp"]).timestamp() - datetime.utcnow().timestamp()), 1)
        await self.redis.setex(f"revoked:{access_payload['jti']}", ttl_seconds, "1")

        stmt = select(RefreshToken).where(RefreshToken.jti == refresh_payload["jti"])
        record = await self.db.scalar(stmt)
        if record and record.revoked_at is None:
            record.revoked_at = datetime.utcnow()
            await self.db.commit()

        await self.audit.log(
            action="logout",
            status="success",
            user_id=UUID(access_payload["sub"]),
            ip_address=ip_address,
            user_agent=user_agent,
        )

    async def logout_all(self, *, user_id: UUID, access_token_payload: dict, ip_address: str | None, user_agent: str | None) -> None:
        ttl_seconds = max(int(datetime.fromtimestamp(access_token_payload["exp"]).timestamp() - datetime.utcnow().timestamp()), 1)
        await self.redis.setex(f"revoked:{access_token_payload['jti']}", ttl_seconds, "1")

        stmt = select(RefreshToken).where(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
        result = await self.db.scalars(stmt)
        for record in result:
            record.revoked_at = datetime.utcnow()
        await self.db.commit()

        await self.audit.log(
            action="logout_all",
            status="success",
            user_id=user_id,
            ip_address=ip_address,
            user_agent=user_agent,
        )

    async def revoke_all_refresh_tokens_for_user(self, user_id: UUID) -> None:
        stmt = delete(RefreshToken).where(RefreshToken.user_id == user_id)
        await self.db.execute(stmt)
        await self.db.commit()
