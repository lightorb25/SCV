from __future__ import annotations

import re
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
    # 가입 신청 상태는 비밀번호가 맞을 때만 알려 준다
    if u.status == "pending":
        await audit(db, u.username, "auth.login", "", {"reason": "signup_pending"}, ip, False)
        raise HTTPException(403, "가입 승인 대기 중입니다. master 가 승인하면 로그인할 수 있습니다")
    if u.status == "rejected":
        await audit(db, u.username, "auth.login", "", {"reason": "signup_rejected"}, ip, False)
        raise HTTPException(403, "가입 신청이 거절되었습니다. 관리자에게 문의하세요")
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


# ------------------------------------------------------------ 회원가입 신청 (master 승인 후 사용)
_signup_hits: dict[str, list[float]] = {}


@router.get("/auth/signup")
async def signup_enabled():
    return {"enabled": bool(settings_store.get("signup_enabled"))}


class SignupIn(BaseModel):
    username: str
    display_name: str
    password: str
    dept: str = ""
    contact: str = ""
    reason: str = ""


@router.post("/auth/signup")
async def signup(body: SignupIn, request: Request, db: AsyncSession = Depends(get_db)):
    ip = client_ip(request)
    if not ip_allowed(ip):
        raise HTTPException(403, "허용되지 않은 접속 IP")
    if not settings_store.get("signup_enabled"):
        raise HTTPException(403, "회원가입 신청을 받지 않습니다. 관리자에게 계정을 요청하세요")
    now_ts = datetime.now(timezone.utc).timestamp()
    hits = [t for t in _signup_hits.get(ip, []) if now_ts - t < 3600]
    if len(hits) >= 5:
        raise HTTPException(429, "가입 신청이 너무 많습니다. 잠시 후 다시 시도하세요")
    username = body.username.strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{3,32}", username):
        raise HTTPException(400, "아이디는 영문·숫자·. _ - 로 3~32자입니다")
    if not body.display_name.strip():
        raise HTTPException(400, "이름을 입력하세요")
    if body.password.lower() == username.lower():
        raise HTTPException(400, "비밀번호를 아이디와 다르게 정하세요")
    check_password_policy(body.password)
    if (await db.execute(select(User).where(User.username == username))).scalar_one_or_none():
        raise HTTPException(409, "이미 사용 중인 아이디입니다")
    info = {"dept": body.dept.strip()[:128], "contact": body.contact.strip()[:128], "reason": body.reason.strip()[:500]}
    u = User(username=username, display_name=body.display_name.strip()[:128], password_hash=hash_password(body.password),
             role="viewer", group_scope=[], is_active=False, status="pending", signup_info=info,
             must_change_password=False)
    db.add(u)
    await db.commit()
    _signup_hits[ip] = hits + [now_ts]
    await audit(db, username, "auth.signup", username, {"dept": info["dept"]}, ip)
    return {"ok": True}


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
