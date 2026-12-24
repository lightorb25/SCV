"""master 전용: 사용자, 시스템 설정, 감사 로그."""
from __future__ import annotations

from datetime import datetime, timezone

import os
import ssl
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import search
from .. import settings_store
from ..audit import audit
from ..db import get_db
from ..deps import client_ip, require
from ..models import AuditLog, User
from ..security import hash_password
from .common import check_password_policy, user_out

router = APIRouter(prefix="/api", tags=["admin"])
master = require("master")


class UserIn(BaseModel):
    username: str | None = None
    display_name: str | None = None
    password: str | None = None
    role: str | None = None
    can_shell: bool | None = None
    group_scope: list[int] | None = None
    is_active: bool | None = None


@router.get("/users")
async def list_users(_: User = Depends(master), db: AsyncSession = Depends(get_db)):
    return [user_out(u) for u in (await db.execute(select(User).order_by(User.id))).scalars()]


@router.post("/users")
async def create_user(body: UserIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    if not body.username or not body.password:
        raise HTTPException(400, "아이디와 비밀번호를 입력하세요")
    if body.role not in ("master", "admin", "viewer"):
        raise HTTPException(400, "역할이 올바르지 않습니다")
    if (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none():
        raise HTTPException(409, "이미 존재하는 아이디입니다")
    check_password_policy(body.password)
    u = User(username=body.username, display_name=body.display_name or body.username,
             password_hash=hash_password(body.password), role=body.role, can_shell=bool(body.can_shell),
             group_scope=body.group_scope or [], must_change_password=True)
    db.add(u)
    await db.commit()
    await audit(db, me.username, "user.create", u.username, {"role": u.role, "can_shell": u.can_shell}, client_ip(request))
    return user_out(u)


@router.patch("/users/{uid}")
async def update_user(uid: int, body: UserIn, request: Request, me: User = Depends(master),
                      db: AsyncSession = Depends(get_db)):
    u = await db.get(User, uid)
    if not u:
        raise HTTPException(404)
    changes = {}
    if body.role is not None and body.role != u.role:
        if body.role not in ("master", "admin", "viewer"):
            raise HTTPException(400, "역할이 올바르지 않습니다")
        if u.role == "master" and await _master_count(db) <= 1:
            raise HTTPException(400, "마지막 master 계정의 역할은 바꿀 수 없습니다")
        changes["role"] = [u.role, body.role]
        u.role = body.role
        u.token_version += 1
    if body.is_active is not None and body.is_active != u.is_active:
        if u.id == me.id:
            raise HTTPException(400, "자기 계정은 비활성화할 수 없습니다")
        changes["is_active"] = body.is_active
        u.is_active = body.is_active
        if body.is_active:
            u.status, u.disabled_reason = "approved", None
            u.active_since = datetime.now(timezone.utc)  # 다시 켠 날부터 미접속 기간 계산
        u.token_version += 1
    for f in ("display_name", "can_shell", "group_scope"):
        v = getattr(body, f)
        if v is not None and v != getattr(u, f):
            changes[f] = v
            setattr(u, f, v)
    if body.password:
        check_password_policy(body.password)
        u.password_hash = hash_password(body.password)
        u.must_change_password = True
        u.token_version += 1
        changes["password"] = "reset"
    await db.commit()
    await audit(db, me.username, "user.update", u.username, changes, client_ip(request))
    return user_out(u)


@router.post("/users/{uid}/unlock")
async def unlock_user(uid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    u = await db.get(User, uid)
    if not u:
        raise HTTPException(404)
    u.locked_until, u.failed_logins = None, 0
    await db.commit()
    await audit(db, me.username, "user.unlock", u.username, {}, client_ip(request))
    return {"ok": True}


@router.post("/users/{uid}/reset-totp")
async def reset_totp(uid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    u = await db.get(User, uid)
    if not u:
        raise HTTPException(404)
    u.totp_secret = None
    await db.commit()
    await audit(db, me.username, "user.reset_totp", u.username, {}, client_ip(request))
    return {"ok": True}


# ------------------------------------------------------------ 회원가입 승인
@router.get("/users/pending-count")
async def pending_count(_: User = Depends(master), db: AsyncSession = Depends(get_db)):
    return {"count": (await db.execute(select(func.count()).select_from(User).where(User.status == "pending"))).scalar()}


class ApproveIn(BaseModel):
    role: str = "viewer"
    group_scope: list[int] = []


@router.post("/users/{uid}/approve")
async def approve_user(uid: int, body: ApproveIn, request: Request, me: User = Depends(master),
                       db: AsyncSession = Depends(get_db)):
    u = await db.get(User, uid)
    if not u or u.status not in ("pending", "rejected"):
        raise HTTPException(404, "승인할 가입 신청이 없습니다")
    if body.role not in ("master", "admin", "viewer"):
        raise HTTPException(400, "역할이 올바르지 않습니다")
    u.role, u.group_scope = body.role, ([] if body.role == "master" else body.group_scope)
    u.status, u.is_active = "approved", True
    u.active_since = datetime.now(timezone.utc)
    u.token_version += 1
    await db.commit()
    await audit(db, me.username, "user.approve", u.username, {"role": u.role, "group_scope": u.group_scope}, client_ip(request))
    return user_out(u)


class RejectIn(BaseModel):
    reason: str = ""


@router.post("/users/{uid}/reject")
async def reject_user(uid: int, body: RejectIn, request: Request, me: User = Depends(master),
                      db: AsyncSession = Depends(get_db)):
    u = await db.get(User, uid)
    if not u or u.status != "pending":
        raise HTTPException(404, "거절할 가입 신청이 없습니다")
    u.status, u.is_active = "rejected", False
    u.signup_info = {**(u.signup_info or {}), "reject_reason": body.reason[:500]}
    await db.commit()
    await audit(db, me.username, "user.reject", u.username, {"reason": body.reason[:500]}, client_ip(request))
    return user_out(u)


@router.delete("/users/{uid}")
async def delete_user(uid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    u = await db.get(User, uid)
    if not u:
        raise HTTPException(404)
    if u.id == me.id:
        raise HTTPException(400, "자기 계정은 삭제할 수 없습니다")
    if u.role == "master" and await _master_count(db) <= 1:
        raise HTTPException(400, "마지막 master 계정은 삭제할 수 없습니다")
    # 감사 추적을 위해 실제 삭제 대신 비활성화
    u.is_active = False
    u.token_version += 1
    u.username = f"{u.username}#deleted#{u.id}"
    await db.commit()
    await audit(db, me.username, "user.delete", u.username, {}, client_ip(request))
    return {"ok": True}


async def _master_count(db) -> int:
    return (await db.execute(select(func.count()).select_from(User).where(User.role == "master",
                                                                         User.is_active.is_(True)))).scalar()


# ------------------------------------------------------------ 설정
@router.get("/settings")
async def get_settings(_: User = Depends(master)):
    return settings_store.describe()


@router.put("/settings")
async def put_settings(body: dict, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    try:
        changed = await settings_store.set_many(db, body, me.username)
    except (ValueError, TypeError) as e:
        raise HTTPException(400, str(e))
    if changed:
        await audit(db, me.username, "settings.update", "", changed, client_ip(request))
    return settings_store.describe()


# ------------------------------------------------------------ 감사 로그
@router.get("/audit")
async def list_audit(action: str = "", username: str = "", q: str = "", since: datetime | None = None,
                     until: datetime | None = None, page: int = 1, size: int = 50,
                     _: User = Depends(master), db: AsyncSession = Depends(get_db)):
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.like(f"{action}%"))
    if username:
        stmt = stmt.where(AuditLog.username == username)
    cond = search.sql_filter(q, AuditLog.target)
    if cond is not None:
        stmt = stmt.where(cond)
    if since:
        stmt = stmt.where(AuditLog.ts >= since)
    if until:
        stmt = stmt.where(AuditLog.ts <= until)
    total = (await db.execute(select(func.count()).select_from(stmt.subquery()))).scalar()
    rows = (await db.execute(stmt.order_by(AuditLog.id.desc()).offset((page - 1) * size).limit(size))).scalars()
    return {"total": total, "items": [{"id": r.id, "ts": r.ts, "username": r.username, "action": r.action,
                                       "target": r.target, "detail": r.detail, "ip": r.ip, "success": r.success}
                                      for r in rows]}


# ------------------------------------------------------------ TLS 인증서 (웹 UI 업로드, 재시작 후 적용)
@router.get("/tls")
async def tls_info(_: User = Depends(master)):
    from cryptography import x509
    p = Path(os.environ.get("HS_TLS_CERT", ""))
    if not p.is_file():
        return {"enabled": False}
    c = x509.load_pem_x509_certificate(p.read_bytes())
    from .targets import cert_pin
    return {"enabled": True, "subject": c.subject.rfc4514_string(), "issuer": c.issuer.rfc4514_string(),
            "not_after": c.not_valid_after_utc, "sha256": cert_pin()}


@router.post("/tls")
async def tls_upload(request: Request, cert: UploadFile = File(...), key: UploadFile = File(...),
                     me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    p = Path(os.environ.get("HS_TLS_CERT", ""))
    if not p.parent.is_dir():
        raise HTTPException(400, "TLS 가 활성화된 배포(컨테이너)에서만 변경할 수 있습니다")
    cb, kb = await cert.read(), await key.read()
    tmp_c, tmp_k = p.parent / "upload.crt", p.parent / "upload.key"
    tmp_c.write_bytes(cb)
    tmp_k.write_bytes(kb)
    tmp_k.chmod(0o600)
    try:
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(str(tmp_c), str(tmp_k))
    except Exception as e:
        tmp_c.unlink(missing_ok=True)
        tmp_k.unlink(missing_ok=True)
        raise HTTPException(400, f"인증서/개인키가 올바르지 않거나 서로 맞지 않습니다: {e}")
    tmp_c.replace(p)
    tmp_k.replace(p.parent / "server.key")
    await audit(db, me.username, "tls.upload", "", {}, client_ip(request))
    return {"ok": True, "message": "저장했습니다. 매니저를 재시작하면 적용됩니다. 기존 에이전트는 인증서 지문이 바뀌므로 재등록이 필요합니다 (HS_REENROLL=1 로 설치 명령 재실행)."}
