"""보안 설정 파일 일괄 배포·실행 (master 전용).

master 가 스크립트(.sh / .bat·.cmd / .ps1)를 올리고 서버를 골라 실행한다.
- 에이전트 서버: 점검과 같은 exec 모듈로 실행. 요청 전체(스크립트 포함)가 서버별 키로 HMAC 서명되고
  시각이 검증되므로 중간에서 바꾸거나 다시 보내면 에이전트가 거부한다.
- 에이전트리스 서버: SSH / WinRM 으로 실행 (자격증명 필요).
- 실행한 스크립트 원문·SHA-256·서버별 결과(종료 코드, 출력)를 저장하고 감사 로그에 남긴다.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import PurePath

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import settings_store
from ..agent_hub import hub
from ..audit import audit
from ..collectors import dispatch
from ..db import SessionLocal, get_db
from ..deps import client_ip, require
from ..models import Deployment, DeploymentRun, Target, User

router = APIRouter(prefix="/api", tags=["deploy"])
master = require("master")
log = logging.getLogger("deploy")

SHELL_BY_EXT = {".sh": "sh", ".bat": "cmd", ".cmd": "cmd", ".ps1": "powershell"}
SHELL_LABEL = {"sh": "Shell (Unix/Linux)", "cmd": "배치 파일 (Windows)", "powershell": "PowerShell (Windows)"}
MAX_SIZE = 2 << 20
MAX_OUT = 1 << 20


def _decode(data: bytes, shell: str) -> tuple[str, str]:
    """파일 내용 → (텍스트, 인코딩). Windows 배치는 한글(CP949) 파일이 많아 자동 판별."""
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        text = data.decode("utf-8")
        enc = "utf8"
    except UnicodeDecodeError:
        try:
            text, enc = data.decode("cp949"), "ansi"
        except UnicodeDecodeError:
            raise HTTPException(400, "파일 인코딩을 읽을 수 없습니다 (UTF-8 또는 CP949 로 저장하세요)")
    if shell == "cmd":
        enc = "ansi"  # cmd.exe 는 시스템 코드페이지로 읽으므로 항상 ANSI(CP949)로 변환해 전달
    elif shell == "sh":
        enc = "utf8"
    return text.replace("\r\n", "\n") if shell == "sh" else text, enc


def _compatible(t: Target, shell: str) -> str | None:
    """실행할 수 없으면 이유를 돌려준다."""
    if t.connection == "network" or t.platform == "network":
        return "네트워크 장비에는 스크립트를 배포할 수 없습니다"
    win = (t.os_family or "").lower() == "windows" or t.platform == "windows" or t.connection == "winrm"
    if shell == "sh" and win:
        return "Windows 서버에는 .sh 파일을 실행할 수 없습니다"
    if shell in ("cmd", "powershell") and not win:
        return "Unix/Linux 서버에는 Windows 스크립트를 실행할 수 없습니다"
    if t.connection == "agent":
        if not t.approved:
            return "승인되지 않은 에이전트입니다"
        if not hub.is_online(t.id):
            return "오프라인"
    elif not t.credential_id:
        return "접속 자격증명이 지정되지 않았습니다"
    if t.connection == "winrm" and shell == "sh":
        return "WinRM 서버에는 .sh 파일을 실행할 수 없습니다"
    return None


def _cut(s: str) -> str:
    return s if len(s) <= MAX_OUT else s[:MAX_OUT] + "\n…(출력이 길어 1MB 까지만 저장)"


async def _run_one(dep_id: int, run_id: int, sem: asyncio.Semaphore) -> None:
    async with sem:
        async with SessionLocal() as db:
            run = await db.get(DeploymentRun, run_id)
            dep = await db.get(Deployment, dep_id)
            t = await db.get(Target, run.target_id)
            if not t:
                run.status, run.message = "skipped", "서버가 삭제되었습니다"
                await db.commit()
                return
            why = _compatible(t, dep.shell)
            if why:
                run.status, run.message = "skipped", why
                run.finished_at = datetime.now(timezone.utc)
                await db.commit()
                return
            run.status, run.started_at = "running", datetime.now(timezone.utc)
            await db.commit()
            shell, script, enc, timeout = dep.shell, dep.script, dep.encoding, dep.timeout
            await db.refresh(t)  # commit 으로 만료된 속성을 다시 읽은 뒤 세션에서 분리
            db.expunge(t)
        try:
            r = await dispatch.run(t, shell, script, enc, timeout)
            status = "failed" if r.timed_out or (r.exit_code or 0) != 0 else "ok"
            msg = "시간 초과" if r.timed_out else ("" if status == "ok" else f"종료 코드 {r.exit_code}")
            vals = dict(status=status, exit_code=r.exit_code, stdout=_cut(r.stdout or ""), stderr=_cut(r.stderr or ""),
                        message=msg, duration_ms=r.duration_ms)
        except Exception as e:  # noqa: BLE001
            vals = dict(status="failed", message=str(e)[:500])
        async with SessionLocal() as db:
            run = await db.get(DeploymentRun, run_id)
            for k, v in vals.items():
                setattr(run, k, v)
            run.finished_at = datetime.now(timezone.utc)
            await db.commit()


async def _execute(dep_id: int, actor: str) -> None:
    sem = asyncio.Semaphore(max(1, int(settings_store.get("scan_concurrency") or 10)))
    async with SessionLocal() as db:
        ids = list((await db.execute(select(DeploymentRun.id).where(DeploymentRun.deployment_id == dep_id))).scalars())
    try:
        await asyncio.gather(*[_run_one(dep_id, rid, sem) for rid in ids])
    except Exception:  # noqa: BLE001
        log.exception("배포 실행 오류")
    async with SessionLocal() as db:
        dep = await db.get(Deployment, dep_id)
        dep.status, dep.finished_at = "done", datetime.now(timezone.utc)
        await db.commit()
        cnt = await _counts(db, dep_id)
        await audit(db, actor, "deploy.finish", dep.name, {"id": dep_id, **cnt})


async def _counts(db, dep_id: int) -> dict:
    rows = (await db.execute(select(DeploymentRun.status, func.count()).where(DeploymentRun.deployment_id == dep_id)
                             .group_by(DeploymentRun.status))).all()
    c = {"ok": 0, "failed": 0, "skipped": 0, "running": 0, "pending": 0}
    c.update({s: n for s, n in rows})
    return c


async def _create(db, me: User, request: Request, name: str, filename: str, shell: str, enc: str, script: str,
                  reason: str, timeout: int, target_ids: list[int]) -> Deployment:
    targets = (await db.execute(select(Target).where(Target.id.in_(target_ids)))).unique().scalars().all()
    if not targets:
        raise HTTPException(400, "실행할 서버를 고르세요")
    raw = script.encode("utf-8")
    dep = Deployment(name=name.strip()[:200] or filename, filename=filename[:255], shell=shell, encoding=enc,
                     sha256=hashlib.sha256(raw).hexdigest(), size=len(raw), script=script, reason=reason.strip(),
                     timeout=timeout, created_by=me.username)
    db.add(dep)
    await db.flush()
    for t in targets:
        db.add(DeploymentRun(deployment_id=dep.id, target_id=t.id, target_name=t.name, target_ip=t.ip or t.hostname or ""))
    await db.commit()
    await audit(db, me.username, "deploy.start", dep.name,
                {"id": dep.id, "file": dep.filename, "sha256": dep.sha256, "targets": [t.name for t in targets],
                 "reason": dep.reason}, client_ip(request))
    asyncio.create_task(_execute(dep.id, me.username))
    return dep


@router.post("/deploy")
async def create_deploy(request: Request, file: UploadFile = File(...), name: str = Form(""), reason: str = Form(...),
                        target_ids: str = Form(...), timeout: int = Form(600),
                        me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    filename = PurePath(file.filename or "script").name
    shell = SHELL_BY_EXT.get(PurePath(filename).suffix.lower())
    if not shell:
        raise HTTPException(400, "지원하는 파일: .sh (Unix/Linux), .bat·.cmd·.ps1 (Windows)")
    if not reason.strip():
        raise HTTPException(400, "실행 사유를 입력하세요")
    data = await file.read(MAX_SIZE + 1)
    if len(data) > MAX_SIZE:
        raise HTTPException(400, "파일은 2MB 까지 올릴 수 있습니다")
    if not data.strip():
        raise HTTPException(400, "빈 파일입니다")
    try:
        ids = [int(x) for x in json.loads(target_ids)]
    except (ValueError, TypeError):
        raise HTTPException(400, "서버 목록이 올바르지 않습니다")
    script, enc = _decode(data, shell)
    dep = await _create(db, me, request, name, filename, shell, enc, script, reason, max(30, min(timeout, 7200)), ids)
    return {"id": dep.id}


class RerunIn(BaseModel):
    only: str = "failed"  # failed(실패·건너뜀만) | all
    reason: str


@router.post("/deploy/{did}/rerun")
async def rerun(did: int, body: RerunIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    dep = await db.get(Deployment, did)
    if not dep:
        raise HTTPException(404)
    if not body.reason.strip():
        raise HTTPException(400, "실행 사유를 입력하세요")
    q = select(DeploymentRun.target_id).where(DeploymentRun.deployment_id == did)
    if body.only == "failed":
        q = q.where(DeploymentRun.status.in_(("failed", "skipped")))
    ids = list((await db.execute(q)).scalars())
    if not ids:
        raise HTTPException(400, "다시 실행할 서버가 없습니다")
    new = await _create(db, me, request, f"{dep.name} (재실행)", dep.filename, dep.shell, dep.encoding, dep.script,
                        body.reason, dep.timeout, ids)
    return {"id": new.id}


def _dep_out(d: Deployment, cnt: dict | None = None) -> dict:
    return {"id": d.id, "name": d.name, "filename": d.filename, "shell": d.shell, "shell_label": SHELL_LABEL.get(d.shell, d.shell),
            "sha256": d.sha256, "size": d.size, "reason": d.reason, "timeout": d.timeout, "status": d.status,
            "created_by": d.created_by, "created_at": d.created_at, "finished_at": d.finished_at, "counts": cnt or {}}


@router.get("/deploy")
async def list_deploy(page: int = 1, size: int = 30, _: User = Depends(master), db: AsyncSession = Depends(get_db)):
    total = (await db.execute(select(func.count()).select_from(Deployment))).scalar()
    deps = (await db.execute(select(Deployment).order_by(Deployment.id.desc()).offset((page - 1) * size).limit(size))).scalars().all()
    return {"total": total, "items": [_dep_out(d, await _counts(db, d.id)) for d in deps]}


@router.get("/deploy/{did}")
async def get_deploy(did: int, _: User = Depends(master), db: AsyncSession = Depends(get_db)):
    d = await db.get(Deployment, did)
    if not d:
        raise HTTPException(404)
    runs = (await db.execute(select(DeploymentRun).where(DeploymentRun.deployment_id == did).order_by(DeploymentRun.id))).scalars()
    order = {"failed": 0, "running": 1, "pending": 2, "skipped": 3, "ok": 4}
    out = [{"id": r.id, "target_id": r.target_id, "target_name": r.target_name, "target_ip": r.target_ip, "status": r.status,
            "exit_code": r.exit_code, "message": r.message, "duration_ms": r.duration_ms, "stdout": r.stdout, "stderr": r.stderr,
            "started_at": r.started_at, "finished_at": r.finished_at} for r in runs]
    out.sort(key=lambda r: (order.get(r["status"], 9), r["target_name"]))
    return {**_dep_out(d, await _counts(db, did)), "script": d.script, "runs": out}
