"""외부 연동 API (읽기 전용).

다른 시스템(자산관리, 관제 등)이 자산 IP 로 최근 점검 결과 건수를 조회한다.
- 인증: master 가 웹 UI(설정 > API 토큰)에서 발급한 토큰. `Authorization: Bearer <토큰>` 또는 `X-API-Token: <토큰>`.
  토큰 원문은 발급 때 한 번만 보여 주고 DB 에는 SHA-256 만 저장한다. 토큰별 허용 IP 대역을 둘 수 있다.
- 결과 status: OK / NOT_FOUND(등록되지 않은 IP) / NOT_SCANNED(등록됐지만 완료된 점검 없음).
  NOT_FOUND·NOT_SCANNED 일 때 건수는 -1.
- 모든 호출(실패 포함)은 감사 로그에 남는다.
"""
from __future__ import annotations

import ipaddress
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import audit
from ..db import get_db
from ..deps import client_ip, require
from ..models import ApiToken, ScanResult, ScanRun, Target, User
from ..security import random_token, sha256

router = APIRouter(prefix="/api", tags=["external"])
master = require("master")

# 토큰이 틀린 요청이 많은 IP 는 잠시 막음 (토큰 추측 방지)
_fails: dict[str, list[float]] = defaultdict(list)
FAIL_LIMIT, FAIL_WINDOW = 20, 600


def _in_cidrs(ip: str, cidrs: list[str]) -> bool:
    if not cidrs:
        return True
    try:
        a = ipaddress.ip_address(ip)
        return any(a in ipaddress.ip_network(c, strict=False) for c in cidrs)
    except ValueError:
        return False


async def _auth(request: Request, db: AsyncSession, authorization: str | None, x_api_token: str | None) -> ApiToken:
    ip = client_ip(request)
    now = time.time()
    _fails[ip] = [t for t in _fails[ip] if now - t < FAIL_WINDOW]
    if len(_fails[ip]) >= FAIL_LIMIT:
        raise HTTPException(429, "인증 실패가 많아 잠시 차단되었습니다")
    raw = (x_api_token or "").strip()
    if not raw and authorization and authorization.lower().startswith("bearer "):
        raw = authorization[7:].strip()
    tok = None
    if raw:
        tok = (await db.execute(select(ApiToken).where(ApiToken.token_hash == sha256(raw)))).scalar_one_or_none()
    if not tok or not tok.active or not _in_cidrs(ip, tok.allowed_cidrs or []):
        _fails[ip].append(now)
        await audit(db, f"api:{tok.name}" if tok else "api:?", "api.auth_failed", request.url.path,
                    {"reason": "no_token" if not raw else "invalid" if not tok else "revoked" if not tok.active else "ip_denied"},
                    ip, success=False)
        raise HTTPException(401, "API 토큰이 없거나 올바르지 않습니다")
    tok.last_used_at, tok.last_used_ip, tok.use_count = datetime.now(timezone.utc), ip, (tok.use_count or 0) + 1
    return tok


@router.get("/v1/assets/summary")
async def asset_summary(ip: str, request: Request, db: AsyncSession = Depends(get_db),
                        authorization: str | None = Header(None), x_api_token: str | None = Header(None)):
    """자산 IP 의 가장 최근 점검 결과 건수 (양호 → 수동점검 → 취약 순)."""
    tok = await _auth(request, db, authorization, x_api_token)
    try:
        ip = str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        await audit(db, f"api:{tok.name}", "api.asset_summary", ip[:64], {"status": "BAD_REQUEST"}, client_ip(request))
        raise HTTPException(400, "ip 값이 올바른 IP 주소가 아닙니다")
    empty = {"pass": -1, "manual": -1, "fail": -1, "na": -1, "error": -1, "total": -1}
    targets = (await db.execute(select(Target).where(or_(Target.ip == ip, Target.hostname == ip)))).unique().scalars().all()
    if not targets:
        out = {"status": "NOT_FOUND", "message": "등록되지 않은 자산입니다", "ip": ip, "counts": empty, "checked_at": None}
    else:
        # 같은 IP 로 여러 대가 등록된 경우 가장 최근에 점검된 서버 기준
        tids = [t.id for t in targets]
        sub = (select(func.max(ScanRun.id)).where(ScanRun.status.in_(("done", "partial")), ScanRun.target_id.in_(tids))
               .group_by(ScanRun.target_id, ScanRun.pack_id))
        run_ids = list((await db.execute(sub)).scalars())
        runs = (await db.execute(select(ScanRun).where(ScanRun.id.in_(run_ids or [0])))).scalars().all()
        if not runs:
            t = targets[0]
            out = {"status": "NOT_SCANNED", "message": "등록된 자산이지만 완료된 점검이 없습니다", "ip": ip, "name": t.name,
                   "counts": empty, "checked_at": None}
        else:
            latest_tid = max(runs, key=lambda r: r.finished_at or datetime.min.replace(tzinfo=timezone.utc)).target_id
            mine = [r for r in runs if r.target_id == latest_tid]
            rows = (await db.execute(select(func.coalesce(ScanResult.override_status, ScanResult.status), func.count())
                                     .where(ScanResult.run_id.in_([r.id for r in mine]))
                                     .group_by(func.coalesce(ScanResult.override_status, ScanResult.status)))).all()
            c = Counter({s: n for s, n in rows})
            t = next(x for x in targets if x.id == latest_tid)
            fin = max((r.finished_at for r in mine if r.finished_at), default=None)
            out = {"status": "OK", "ip": ip, "name": t.name,
                   "counts": {"pass": c["PASS"], "manual": c["MANUAL"], "fail": c["FAIL"], "na": c["NA"], "error": c["ERROR"],
                              "total": sum(c.values())},
                   "checked_at": fin.isoformat() if fin else None}
    await audit(db, f"api:{tok.name}", "api.asset_summary", ip, {"status": out["status"]}, client_ip(request))
    return out


# ------------------------------------------------------------ 토큰 관리 (master)
class TokenIn(BaseModel):
    name: str
    allowed_cidrs: list[str] = []


def _out(t: ApiToken) -> dict:
    return {"id": t.id, "name": t.name, "prefix": t.prefix, "allowed_cidrs": t.allowed_cidrs or [], "active": t.active,
            "created_by": t.created_by, "created_at": t.created_at, "last_used_at": t.last_used_at,
            "last_used_ip": t.last_used_ip, "use_count": t.use_count or 0}


def _check_cidrs(cidrs: list[str]) -> list[str]:
    out = []
    for c in cidrs:
        c = c.strip()
        if not c:
            continue
        try:
            out.append(str(ipaddress.ip_network(c, strict=False)))
        except ValueError:
            raise HTTPException(400, f"허용 IP 대역이 올바르지 않습니다: {c}")
    return out


@router.get("/api-tokens")
async def list_tokens(_: User = Depends(master), db: AsyncSession = Depends(get_db)):
    return [_out(t) for t in (await db.execute(select(ApiToken).order_by(ApiToken.id.desc()))).scalars()]


@router.post("/api-tokens")
async def create_token(body: TokenIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    name = body.name.strip()[:100]
    if not name:
        raise HTTPException(400, "토큰 이름(용도)을 입력하세요")
    raw = "scv_" + random_token(32)
    t = ApiToken(name=name, token_hash=sha256(raw), prefix=raw[:10], allowed_cidrs=_check_cidrs(body.allowed_cidrs),
                 created_by=me.username)
    db.add(t)
    await db.commit()
    await audit(db, me.username, "api_token.create", name, {"id": t.id, "allowed_cidrs": t.allowed_cidrs}, client_ip(request))
    return {**_out(t), "token": raw}  # 원문은 지금 한 번만


@router.patch("/api-tokens/{tid}")
async def update_token(tid: int, body: TokenIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    t = await db.get(ApiToken, tid)
    if not t:
        raise HTTPException(404)
    t.name, t.allowed_cidrs = body.name.strip()[:100] or t.name, _check_cidrs(body.allowed_cidrs)
    await db.commit()
    await audit(db, me.username, "api_token.update", t.name, {"id": t.id, "allowed_cidrs": t.allowed_cidrs}, client_ip(request))
    return _out(t)


@router.delete("/api-tokens/{tid}")
async def revoke_token(tid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    t = await db.get(ApiToken, tid)
    if not t:
        raise HTTPException(404)
    t.active = False
    await db.commit()
    await audit(db, me.username, "api_token.revoke", t.name, {"id": t.id}, client_ip(request))
    return {"ok": True}
