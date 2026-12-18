"""엑셀 리포트.

서버가 수백 대면 생성에 10초 이상 걸리므로 백그라운드 작업으로 만든다:
POST /reports/excel/jobs → GET /reports/excel/jobs/{id} 로 진행 확인 → GET .../file 로 받기.
엑셀 생성은 별도 스레드에서 돌려 그동안 매니저(에이전트 통신 등)가 멈추지 않게 한다.
"""
from __future__ import annotations

import asyncio
import logging
import secrets
import time
from datetime import datetime
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import settings_store
from ..audit import audit
from ..db import SessionLocal, get_db
from ..deps import client_ip, current_user
from ..models import CheckItem, ScanJob, TargetGroup, User
from ..report import excel
from .scans import latest_results

router = APIRouter(prefix="/api", tags=["reports"])
log = logging.getLogger("reports")
XLSX = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
KEEP_SEC = 1800          # 만든 파일은 30분 보관
MAX_JOBS_PER_USER = 3    # 사용자별 동시 생성 수
_jobs: dict[str, dict] = {}


async def _make(db: AsyncSession, user: User, job_id: int | None, group_id: int | None, target_ids: str,
                severity: str) -> tuple[bytes, str, str, int]:
    """(엑셀 바이트, 파일명, 조건 설명, 결과 행 수)"""
    tids = [int(x) for x in target_ids.split(",") if x.strip().isdigit()] or None
    targets, rows = await latest_results(db, user, [group_id] if group_id else None, tids, job_id)
    if severity:
        rows = [r for r in rows if r.severity == severity]
    ids = {r.item_id for r in rows if r.item_id}
    items = {i.id: i for i in (await db.execute(select(CheckItem).where(CheckItem.id.in_(ids or {0})))).scalars()}
    filt = []
    if job_id:
        j = await db.get(ScanJob, job_id)
        filt.append(f"작업: {j.name if j else job_id}")
    else:
        filt.append("서버별 최신 점검 결과")
    if group_id:
        g = await db.get(TargetGroup, group_id)
        filt.append(f"그룹: {g.name if g else group_id}")
    if severity:
        filt.append(f"중요도: {severity}")
    used = {r.target_id for r in rows}
    sel = {k: v for k, v in targets.items() if k in used}
    for t in sel.values():  # 스레드에서 지연 로딩이 일어나지 않게 미리 읽어 둠
        _ = t.group
    data = await asyncio.to_thread(excel.build, settings_store.get("org_name") or "", "서버 보안 취약점 점검 결과 보고서",
                                   " / ".join(filt), sel, rows, items)
    fn = f"취약점점검_{datetime.now():%Y%m%d_%H%M}.xlsx"
    return data, fn, " / ".join(filt), len(rows)


def _file_response(data: bytes, fn: str) -> Response:
    return Response(data, media_type=XLSX, headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(fn)}"})


@router.get("/reports/excel")
async def excel_report(request: Request, job_id: int | None = None, group_id: int | None = None,
                       target_ids: str = "", severity: str = "", user: User = Depends(current_user),
                       db: AsyncSession = Depends(get_db)):
    data, fn, filt, n = await _make(db, user, job_id, group_id, target_ids, severity)
    await audit(db, user.username, "report.excel", filt, {"rows": n}, client_ip(request))
    return _file_response(data, fn)


def _cleanup() -> None:
    now = time.time()
    for k in [k for k, j in _jobs.items() if now - j["created"] > KEEP_SEC]:
        _jobs.pop(k, None)


async def _run(jid: str, user_id: int, params: dict, ip: str | None) -> None:
    j = _jobs[jid]
    try:
        async with SessionLocal() as db:
            user = await db.get(User, user_id)
            data, fn, filt, n = await _make(db, user, **params)
            await audit(db, user.username, "report.excel", filt, {"rows": n, "background": True}, ip)
        j.update(status="done", data=data, filename=fn, rows=n, size=len(data), finished=time.time())
    except HTTPException as e:
        j.update(status="failed", error=str(e.detail))
    except Exception as e:  # noqa: BLE001
        log.exception("엑셀 리포트 생성 실패")
        j.update(status="failed", error=f"생성 실패: {e}")


@router.post("/reports/excel/jobs")
async def start_job(request: Request, job_id: int | None = None, group_id: int | None = None, target_ids: str = "",
                    severity: str = "", user: User = Depends(current_user)):
    _cleanup()
    if sum(1 for j in _jobs.values() if j["owner"] == user.id and j["status"] == "running") >= MAX_JOBS_PER_USER:
        raise HTTPException(429, "이미 만들고 있는 리포트가 있습니다. 끝난 뒤에 다시 요청하세요")
    jid = secrets.token_urlsafe(12)
    _jobs[jid] = {"owner": user.id, "status": "running", "created": time.time()}
    params = {"job_id": job_id, "group_id": group_id, "target_ids": target_ids, "severity": severity}
    asyncio.create_task(_run(jid, user.id, params, client_ip(request)))
    return {"id": jid}


def _own(jid: str, user: User) -> dict:
    j = _jobs.get(jid)
    if not j or j["owner"] != user.id:
        raise HTTPException(404, "리포트 작업을 찾을 수 없습니다 (30분이 지나면 지워집니다)")
    return j


@router.get("/reports/excel/jobs/{jid}")
async def job_status(jid: str, user: User = Depends(current_user)):
    j = _own(jid, user)
    return {"status": j["status"], "error": j.get("error"), "rows": j.get("rows"), "size": j.get("size"),
            "elapsed": round((j.get("finished") or time.time()) - j["created"], 1)}


@router.get("/reports/excel/jobs/{jid}/file")
async def job_file(jid: str, user: User = Depends(current_user)):
    j = _own(jid, user)
    if j["status"] != "done":
        raise HTTPException(409, "아직 만들고 있습니다")
    return _file_response(j["data"], j["filename"])
