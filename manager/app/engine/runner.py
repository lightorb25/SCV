"""점검 작업 실행기: 작업 → (대상 × 적용 팩) 실행 → 결과 파싱·판정 → DB 저장."""
from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import selectinload

from .. import settings_store
from ..collectors import dispatch
from ..collectors.base import ExecError
from ..db import SessionLocal
from ..models import CheckItem, CheckPack, Profile, ScanJob, ScanResult, ScanRun, Target
from .assemble import PackItem, PackScript, assemble, parse_output
from .judge import judge
from .netrules import redact

log = logging.getLogger("runner")
_tasks: dict[int, asyncio.Task] = {}


def now() -> datetime:
    return datetime.now(timezone.utc)


def pack_applies(pack: CheckPack, target: Target) -> bool:
    if pack.platform != target.platform:
        return False
    if pack.os_match:
        hay = f"{target.os_family} {target.os_name} {target.os_version}"
        try:
            return re.search(pack.os_match, hay, re.I) is not None
        except re.error:
            return False
    return True


def build_script(pack: CheckPack, excluded: set[int] | None = None, only_item: int | None = None) -> tuple[str, list[CheckItem]]:
    """팩 → 실행 스크립트. 공통 블록(shared)은 항상 포함."""
    excluded = excluded or set()
    items: list[CheckItem] = []
    for it in pack.items:
        if it.kind == "shared":
            items.append(it)
        elif it.enabled and it.id not in excluded and (only_item is None or it.id == only_item):
            items.append(it)
    ps = PackScript(shell=pack.shell, prelude=pack.prelude, adapter=pack.adapter, subroutines=pack.subroutines,
                    items=[PackItem(kind=i.kind, code=i.code, body=i.body, judge_type=i.judge_type,
                                    judge_expr=i.judge_expr) for i in items])
    return assemble(ps, pack.variables or None), [i for i in items if i.kind == "check"]


def interpret(items: list[CheckItem], stdout: str) -> list[dict]:
    parsed = parse_output(stdout)
    out = []
    for it in items:
        p = parsed.get(it.code)
        if p is None:
            out.append(dict(item=it, status="ERROR", detail="결과 마커 없음 (스크립트 오류 또는 중단)", evidence=""))
            continue
        if it.judge_type != "script" and p.status != "ERROR":
            st, det = judge(it.judge_type, it.judge_expr, p.evidence, p.exit_code)
            out.append(dict(item=it, status=st, detail=det, evidence=p.evidence))
        else:
            out.append(dict(item=it, status=p.status or "MANUAL", detail=p.detail, evidence=p.evidence))
    return out


async def create_job(name: str, target_ids: list[int], pack_ids: list[int], profile_id: int | None,
                     requested_by: str, schedule_id: int | None = None) -> int:
    async with SessionLocal() as db:
        job = ScanJob(name=name, target_ids=target_ids, pack_ids=pack_ids, profile_id=profile_id,
                      requested_by=requested_by, schedule_id=schedule_id, status="queued",
                      progress={"total": 0, "done": 0, "failed": 0})
        db.add(job)
        await db.commit()
        jid = job.id
    _tasks[jid] = asyncio.create_task(_run_job(jid))
    return jid


def cancel_job(job_id: int) -> bool:
    t = _tasks.get(job_id)
    if t and not t.done():
        t.cancel()
        return True
    return False


async def _run_job(job_id: int) -> None:
    async with SessionLocal() as db:
        job = await db.get(ScanJob, job_id)
        excluded: set[int] = set()
        pack_ids = list(job.pack_ids or [])
        if job.profile_id:
            prof = await db.get(Profile, job.profile_id)
            if prof:
                pack_ids = pack_ids or list(prof.pack_ids or [])
                excluded = set(prof.excluded_item_ids or [])
        packs = (await db.execute(select(CheckPack).options(selectinload(CheckPack.items))
                                  .where(CheckPack.id.in_(pack_ids), CheckPack.enabled.is_(True)))).scalars().all()
        targets = (await db.execute(select(Target).where(Target.id.in_(job.target_ids or [])))).unique().scalars().all()
        plan = [(t, p) for t in targets for p in packs if pack_applies(p, t)]
        job.status = "running"
        job.started_at = now()
        job.progress = {"total": len(plan), "done": 0, "failed": 0, "skipped_targets":
                        [t.name for t in targets if not any(pack_applies(p, t) for p in packs)]}
        runs = []
        for t, p in plan:
            r = ScanRun(job_id=job_id, target_id=t.id, pack_id=p.id, status="queued")
            db.add(r)
            runs.append((r, t, p))
        await db.commit()
        plan_ids = [(r.id, t.id, p.id) for r, t, p in runs]

    sem = asyncio.Semaphore(max(1, int(settings_store.get("scan_concurrency"))))
    lock = asyncio.Lock()
    counters = {"done": 0, "failed": 0}

    async def one(run_id: int, target_id: int, pack_id: int):
        async with sem:
            ok = await _run_one(job_id, run_id, target_id, pack_id, excluded)
        async with lock:
            counters["done"] += 1
            if not ok:
                counters["failed"] += 1
            async with SessionLocal() as db2:
                j = await db2.get(ScanJob, job_id)
                j.progress = {**(j.progress or {}), **counters}
                await db2.commit()

    status = "done"
    try:
        await asyncio.gather(*(one(*x) for x in plan_ids))
    except asyncio.CancelledError:
        status = "canceled"
    except Exception as e:  # noqa
        log.exception("job %s", job_id)
        status = "failed"
    async with SessionLocal() as db:
        j = await db.get(ScanJob, job_id)
        j.status = status
        j.finished_at = now()
        await db.commit()
    _tasks.pop(job_id, None)


async def _run_one(job_id: int, run_id: int, target_id: int, pack_id: int, excluded: set[int]) -> bool:
    async with SessionLocal() as db:
        run = await db.get(ScanRun, run_id)
        target = await db.get(Target, target_id)
        pack = (await db.execute(select(CheckPack).options(selectinload(CheckPack.items))
                                 .where(CheckPack.id == pack_id))).scalar_one()
        run.status = "running"
        run.started_at = now()
        await db.commit()
        script, items = build_script(pack, excluded)
        timeout = pack.timeout or settings_store.get("scan_default_timeout")
        try:
            res = await dispatch.run(target, pack.shell, script, pack.encoding, timeout)
        except ExecError as e:
            run.status, run.error, run.finished_at = "failed", str(e), now()
            await db.commit()
            return False
        except Exception as e:  # noqa
            log.exception("run %s", run_id)
            run.status, run.error, run.finished_at = "failed", f"내부 오류: {e}", now()
            await db.commit()
            return False
        run.stdout, run.stderr, run.exit_code = res.stdout, res.stderr[-20000:], res.exit_code
        if res.timed_out:
            run.error = f"시간 초과 ({timeout}초) - 완료된 항목만 저장"
        results = interpret(items, res.stdout)
        if pack.shell == "cli":  # 네트워크 장비: 판정 후 비밀번호·커뮤니티 문자열을 가려서 저장
            run.stdout = redact(res.stdout)
            for r in results:
                r["evidence"] = redact(r["evidence"])
        for r in results:
            it: CheckItem = r["item"]
            db.add(ScanResult(job_id=job_id, run_id=run_id, target_id=target_id, item_id=it.id, pack_key=pack.key,
                              code=it.code, title=it.title, severity=it.severity, status=r["status"],
                              detail=(r["detail"] or "")[:4000], evidence=(r["evidence"] or "")[:60000]))
        run.status = "done" if not res.timed_out else "partial"
        run.finished_at = now()
        await db.commit()
        return not res.timed_out


async def test_item(target: Target, pack: CheckPack, item_id: int) -> dict:
    """항목 단일 테스트 실행 (DB 저장 없음)."""
    script, items = build_script(pack, only_item=item_id)
    res = await dispatch.run(target, pack.shell, script, pack.encoding, pack.timeout)
    out = interpret(items, res.stdout)
    r = out[0] if out else {"status": "ERROR", "detail": "항목 없음", "evidence": ""}
    if pack.shell == "cli":
        r["evidence"] = redact(r["evidence"])
    return {"status": r["status"], "detail": r["detail"], "evidence": r["evidence"],
            "stderr": res.stderr[-5000:], "exit_code": res.exit_code, "duration_ms": res.duration_ms}
