# AuthService / User Management Service

Production-oriented authentication and user management microservice built with FastAPI, PostgreSQL, Redis, and JWT.

## Features

- User registration and login
- JWT access and refresh tokens
- Refresh token rotation
- Logout and logout from all devices
- Access token revocation via Redis
- Role-based access control (user/admin)
- Rate limiting for auth endpoints
- Structured request logging
- Audit logging to the database
- Dockerized local environment

## Stack

- FastAPI
- SQLAlchemy Async + asyncpg
- PostgreSQL
- Redis
- PyJWT
- Passlib + bcrypt
- Pydantic Settings

## Project structure

```text
app/
  api/
  core/
  db/
  integrations/
  middleware/
  schemas/
  services/
```

## Quick start

```bash
cp .env.example .env
docker compose up --build
```

Open:
- API docs: http://localhost:8000/docs
- Health: http://localhost:8000/health

## Default roles

The service seeds two roles on startup:
- `user`
- `admin`

## Main endpoints

- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/refresh`
- `POST /api/v1/auth/logout`
- `POST /api/v1/auth/logout-all`
- `GET /api/v1/users/me`
- `GET /api/v1/admin/users`
- `PATCH /api/v1/admin/users/{user_id}/role`
- `GET /api/v1/admin/audit-logs`

## Example login response

```json
{
  "access_token": "...",
  "refresh_token": "...",
  "token_type": "bearer"
}
```

## Notes

- Access tokens are short-lived and can be revoked by `jti` in Redis.
- Refresh tokens are stored in hashed form in the database and rotated on refresh.
- Rate limiting is implemented in Redis on `register`, `login`, and `refresh`.
