from __future__ import annotations

import ipaddress

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from . import settings_store
from .db import get_db
from .models import User
from .security import read_jwt

bearer = HTTPBearer(auto_error=False)
ROLE_LEVEL = {"viewer": 1, "admin": 2, "master": 3}


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def ip_allowed(ip: str) -> bool:
    cidrs = settings_store.get("allowed_client_cidrs") or []
    if not cidrs or not ip:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for c in cidrs:
        try:
            if addr in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False


async def user_from_token(db: AsyncSession, token: str) -> User:
    try:
        data = read_jwt(token)
    except Exception:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "인증이 만료되었거나 올바르지 않습니다")
    if data.get("typ") != "access":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "잘못된 토큰")
    user = await db.get(User, int(data["sub"]))
    if not user or not user.is_active or user.token_version != data.get("tv"):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "세션이 무효화되었습니다")
    return user


async def current_user(request: Request, cred: HTTPAuthorizationCredentials | None = Depends(bearer),
                       db: AsyncSession = Depends(get_db)) -> User:
    if not ip_allowed(client_ip(request)):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "허용되지 않은 접속 IP")
    if not cred:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "로그인이 필요합니다")
    u = await user_from_token(db, cred.credentials)
    # OTP 필수 대상인데 미등록: OTP 등록에 필요한 API 만 허용
    if not u.totp_secret and settings_store.totp_required_for(u.role) and request.url.path not in TOTP_PENDING_ALLOWED:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "OTP(2단계 인증) 등록이 필요합니다")
    return u


TOTP_PENDING_ALLOWED = {"/api/auth/me", "/api/auth/totp/setup", "/api/auth/totp/enable", "/api/auth/logout",
                        "/api/auth/refresh", "/api/auth/password"}


def require(role: str):
    async def dep(user: User = Depends(current_user)) -> User:
        if ROLE_LEVEL.get(user.role, 0) < ROLE_LEVEL[role]:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "권한이 없습니다")
        return user
    return dep


def scoped(user: User) -> bool:
    """담당 그룹이 지정된 사용자 (master 가 아니고 group_scope 가 있음)."""
    return user.role != "master" and bool(user.group_scope)


def require_unscoped(user: User) -> None:
    if scoped(user):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "그룹 관리는 master 또는 담당 그룹이 '전체'인 관리자만 할 수 있습니다")


def in_scope(user: User, group_id: int | None) -> bool:
    """서버 그룹 접근 범위. master 또는 범위 미지정이면 전체."""
    if user.role == "master" or not user.group_scope:
        return True
    return group_id in user.group_scope
