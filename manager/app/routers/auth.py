from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pyotp
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import branding, settings_store
from ..audit import audit
from ..db import get_db
from ..deps import client_ip, current_user, ip_allowed
from ..models import User
from ..security import hash_password, make_jwt, verify_password
from .common import check_password_policy, user_out

router = APIRouter(prefix="/api", tags=["auth"])


# ------------------------------------------------------------ 초기 설정 마법사
class SetupIn(BaseModel):
    username: str
    password: str
    display_name: str = ""
    manager_public_url: str = ""
    org_name: str = ""


@router.get("/setup/status")
async def setup_status(db: AsyncSession = Depends(get_db)):
    n = (await db.execute(select(func.count()).select_from(User))).scalar()
    return {"needs_setup": n == 0}


@router.post("/setup")
async def setup(body: SetupIn, request: Request, db: AsyncSession = Depends(get_db)):
    n = (await db.execute(select(func.count()).select_from(User))).scalar()
    if n:
        raise HTTPException(409, "이미 초기 설정이 완료되었습니다")
    check_password_policy(body.password)
    u = User(username=body.username.strip(), display_name=body.display_name or body.username,
             password_hash=hash_password(body.password), role="master", can_shell=True)
    db.add(u)
    await db.commit()
    vals = {k: v for k, v in {"manager_public_url": body.manager_public_url, "org_name": body.org_name}.items() if v}
    if vals:
        await settings_store.set_many(db, vals, u.username)
    await audit(db, u.username, "setup.complete", "", {}, client_ip(request))
    return {"ok": True}


# ------------------------------------------------------------ 로그인
class LoginIn(BaseModel):
    username: str
    password: str
    otp: str = ""


def issue_token(u: User) -> str:
    return make_jwt({"sub": str(u.id), "tv": u.token_version, "role": u.role, "typ": "access"},
                    settings_store.get("session_timeout_min"))


@router.post("/auth/login")
async def login(body: LoginIn, request: Request, db: AsyncSession = Depends(get_db)):
    ip = client_ip(request)
    if not ip_allowed(ip):
        raise HTTPException(403, "허용되지 않은 접속 IP")
    u = (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if u and u.locked_until:
        lu = u.locked_until if u.locked_until.tzinfo else u.locked_until.replace(tzinfo=timezone.utc)
        if lu > now:
            await audit(db, body.username, "auth.login", "", {"reason": "locked"}, ip, False)
            raise HTTPException(423, f"계정이 잠겼습니다. {lu.astimezone():%H:%M} 이후 다시 시도하세요")
    if not u or not verify_password(body.password, u.password_hash):
        if u:
            u.failed_logins += 1
            if u.failed_logins >= settings_store.get("login_max_failures"):
                u.locked_until = now + timedelta(minutes=settings_store.get("login_lock_minutes"))
                u.failed_logins = 0
            await db.commit()
        await audit(db, body.username, "auth.login", "", {"reason": "bad_credentials"}, ip, False)
        raise HTTPException(401, "아이디 또는 비밀번호가 올바르지 않습니다")
    if u.status in ("pending", "rejected"):  # 예전 회원가입 신청으로 남은 미승인 계정 (비밀번호가 맞을 때만 알려 준다)
        await audit(db, u.username, "auth.login", "", {"reason": "not_approved"}, ip, False)
        raise HTTPException(403, "사용 승인이 되지 않은 계정입니다. master 에게 문의하세요")
    from .. import inactivity
    await inactivity.disable_if_dormant(db, u)  # 점검 주기 사이에 만료된 계정도 바로 처리
    if not u.is_active and u.disabled_reason == "dormant":
        await audit(db, u.username, "auth.login", "", {"reason": "dormant"}, ip, False)
        raise HTTPException(403, f"장기간 접속하지 않아 비활성화된 계정입니다 ({settings_store.get('inactive_disable_days')}일 이상 미접속). master 에게 다시 활성화를 요청하세요")
    if not u.is_active:
        await audit(db, u.username, "auth.login", "", {"reason": "inactive"}, ip, False)
        raise HTTPException(401, "아이디 또는 비밀번호가 올바르지 않습니다")
    if u.totp_secret:
        if not body.otp:
            raise HTTPException(401, detail={"otp_required": True, "message": "OTP 코드를 입력하세요"})
        if not pyotp.TOTP(u.totp_secret).verify(body.otp, valid_window=1):
            await audit(db, u.username, "auth.login", "", {"reason": "bad_otp"}, ip, False)
            raise HTTPException(401, "OTP 코드가 올바르지 않습니다")
    u.failed_logins = 0
    u.locked_until = None
    u.last_login = now
    await db.commit()
    await audit(db, u.username, "auth.login", "", {}, ip)
    need_totp_setup = settings_store.totp_required_for(u.role) and not u.totp_secret
    return {"token": issue_token(u), "user": user_out(u), "need_totp_setup": need_totp_setup,
            "expires_min": settings_store.get("session_timeout_min")}


@router.post("/auth/refresh")
async def refresh(u: User = Depends(current_user)):
    return {"token": issue_token(u), "user": user_out(u)}


@router.post("/auth/logout")
async def logout(request: Request, u: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    u.token_version += 1
    await db.commit()
    await audit(db, u.username, "auth.logout", "", {}, client_ip(request))
    return {"ok": True}


@router.get("/auth/me")
async def me(u: User = Depends(current_user)):
    return user_out(u)


class PwIn(BaseModel):
    current: str
    new: str


@router.post("/auth/password")
async def change_password(body: PwIn, request: Request, u: User = Depends(current_user),
                          db: AsyncSession = Depends(get_db)):
    if not verify_password(body.current, u.password_hash):
        raise HTTPException(400, "현재 비밀번호가 올바르지 않습니다")
    check_password_policy(body.new)
    u.password_hash = hash_password(body.new)
    u.must_change_password = False
    u.token_version += 1
    await db.commit()
    await audit(db, u.username, "auth.password_change", "", {}, client_ip(request))
    return {"token": issue_token(u)}


class ThemeIn(BaseModel):
    theme: str


@router.put("/auth/theme")
async def set_theme(body: ThemeIn, u: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    if body.theme not in ("classic", "white", "dark"):
        raise HTTPException(400, "알 수 없는 테마")
    u.theme = body.theme
    await db.commit()
    return user_out(u)


@router.post("/auth/totp/setup")
async def totp_setup(u: User = Depends(current_user)):
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(name=u.username, issuer_name=branding.SHORT)
    return {"secret": secret, "uri": uri}


class TotpIn(BaseModel):
    secret: str = ""
    code: str
    password: str = ""


@router.post("/auth/totp/enable")
async def totp_enable(body: TotpIn, request: Request, u: User = Depends(current_user),
                      db: AsyncSession = Depends(get_db)):
    if not pyotp.TOTP(body.secret).verify(body.code, valid_window=1):
        raise HTTPException(400, "OTP 코드가 올바르지 않습니다")
    u.totp_secret = body.secret
    await db.commit()
    await audit(db, u.username, "auth.totp_enable", "", {}, client_ip(request))
    return {"ok": True}


@router.post("/auth/totp/disable")
async def totp_disable(body: TotpIn, request: Request, u: User = Depends(current_user),
                       db: AsyncSession = Depends(get_db)):
    if not verify_password(body.password, u.password_hash) or not u.totp_secret or \
            not pyotp.TOTP(u.totp_secret).verify(body.code, valid_window=1):
        raise HTTPException(400, "비밀번호 또는 OTP 코드가 올바르지 않습니다")
    u.totp_secret = None
    await db.commit()
    await audit(db, u.username, "auth.totp_disable", "", {}, client_ip(request))
    return {"ok": True}
