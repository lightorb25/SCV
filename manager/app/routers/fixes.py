"""자동 조치 (master 전용): 점검 결과의 취약·수동점검 항목을 미리보기 → 적용 → 재점검 → 되돌리기.

- 적용은 24시간 안에 끝난 미리보기에서만 시작할 수 있고, 미리보기 때 저장한 스크립트를 그대로 쓴다.
- 쓰는 흔적이 있는 항목(INUSE)은 점검자가 "사용 안 함"으로 확인해야만 조치하고, 정하지 않으면 그대로 둔다.
- 담당자가 양호로 판정한 항목은 조치하지 않는다 (예외 승인).
- 변경 전 내용은 대상 서버에 보관되어 되돌리기에 쓰인다.
"""
from __future__ import annotations

import asyncio
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import audit
from ..db import get_db
from ..deps import client_ip, require
from ..engine import fix_runner, remediate
from ..engine.assemble import _apply_variables
from ..models import CheckPack, Credential, FixJob, FixResult, FixRun, FixScript, ScanResult, Target, User
from .deploy import _compatible
from .scans import latest_results

router = APIRouter(prefix="/api", tags=["fixes"])
master = require("master")
PREVIEW_TTL = timedelta(hours=24)
MAX_RESULTS = 10000
_create_lock = asyncio.Lock()  # 같은 미리보기를 동시에 두 번 적용하지 않도록


def _aware(v: datetime) -> datetime:
    return v if v.tzinfo else v.replace(tzinfo=timezone.utc)


# ------------------------------------------------------------ 조치할 항목 고르기
class PlanIn(BaseModel):
    result_ids: list[int]


async def _select(db: AsyncSession, me: User, result_ids: list[int]):
    """고른 점검 결과 → (서버, 조치할 최신 결과 목록, 제외한 것). 오래된 작업의 결과를 골라도 최신 판정을 따른다."""
    if not result_ids or len(result_ids) > MAX_RESULTS:
        raise HTTPException(400, f"조치할 점검 결과를 고르세요 (한 번에 {MAX_RESULTS:,}건까지)")
    picked = (await db.execute(select(ScanResult.target_id, ScanResult.pack_key, ScanResult.code)
                               .where(ScanResult.id.in_(result_ids)))).all()
    want = {tuple(r) for r in picked}
    targets, latest = await latest_results(db, me, None, list({w[0] for w in want}) or [0])
    use, passed, no_fix = [], [], []
    for r in latest:
        if (r.target_id, r.pack_key, r.code) not in want:
            continue
        if (r.override_status or r.status) not in ("FAIL", "MANUAL"):
            passed.append(r)
        elif not remediate.get_fix(r.pack_key, r.code):
            no_fix.append(r)
        else:
            use.append(r)
    return targets, use, passed, no_fix


def _shell(pack_key: str) -> str:
    return remediate.fix_pack(pack_key).shell


@router.post("/fixes/plan")
async def plan(body: PlanIn, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    targets, use, passed, no_fix = await _select(db, me, body.result_ids)
    items: dict[tuple, dict] = {}
    for r in use:
        f = remediate.get_fix(r.pack_key, r.code)
        it = items.setdefault((r.pack_key, r.code), {
            "key": f"{r.pack_key}/{r.code}", "pack_key": r.pack_key, "code": r.code, "title": r.title, "severity": r.severity,
            "risk": f.risk, "impact": f.impact, "servers": 0,
            "params": [{"name": p.name, "label": p.label, "default": p.default, "pattern": p.pattern} for p in f.params]})
        it["servers"] += 1
    manual: dict[tuple, dict] = {}
    for r in no_fix:
        m = manual.setdefault((r.pack_key, r.code), {"key": f"{r.pack_key}/{r.code}", "code": r.code, "title": r.title, "servers": 0})
        m["servers"] += 1
    blocked = []
    for tid in sorted({r.target_id for r in use}, key=lambda i: targets[i].name):
        why = {_compatible(targets[tid], _shell(r.pack_key)) for r in use if r.target_id == tid} - {None}
        if why:
            blocked.append({"name": targets[tid].name, "why": sorted(why)[0]})
    order = lambda x: (x["key"].split("/")[0], x["code"])  # noqa: E731
    return {"items": sorted(items.values(), key=order), "manual": sorted(manual.values(), key=order),
            "passed": len(passed), "servers": len({r.target_id for r in use}), "blocked": blocked}


class PreviewIn(PlanIn):
    items: list[str]  # "팩/코드"
    params: dict[str, dict[str, str]] = {}
    name: str = ""


@router.post("/fixes")
async def create_preview(body: PreviewIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    targets, use, _, _ = await _select(db, me, body.result_ids)
    chosen = set(body.items)
    use = [r for r in use if f"{r.pack_key}/{r.code}" in chosen]
    if not use:
        raise HTTPException(400, "자동 조치할 항목이 없습니다")
    packs = {p.key: p for p in (await db.execute(select(CheckPack).where(CheckPack.key.in_({r.pack_key for r in use})))).scalars()}
    creds = {c.id: c for c in (await db.execute(select(Credential))).scalars()}
    params: dict[str, dict[str, str]] = {}
    for key in packs:
        codes = {r.code for r in use if r.pack_key == key}
        try:
            params[key] = remediate.check_params([remediate.get_fix(key, c) for c in sorted(codes)], body.params.get(key, {}))
        except ValueError as e:
            raise HTTPException(400, str(e))
    job = FixJob(name=body.name.strip()[:200] or "자동 조치", mode="preview",
                 params=params, created_by=me.username)
    db.add(job)
    await db.flush()
    groups: dict[tuple, list[ScanResult]] = defaultdict(list)
    for r in use:
        groups[(targets[r.target_id].name, r.target_id, r.pack_key)].append(r)
    for (_, tid, key), rs in sorted(groups.items()):
        t, pack, fp = targets[tid], packs[key], remediate.fix_pack(key)
        c = creds.get(t.credential_id) if t.connection != "agent" else None
        ctx = {"conn": t.connection, "user": c.username if c else "", "become": c.become if c else ""}
        got = {r.code for r in rs}
        codes = [k for k in fp.fixes if k in got]  # 조치 파일에 적힌 순서대로
        prelude = ""
        if fp.shell == "sh":  # 조치할 때는 웹 서비스에 시험 요청을 보내지 않는다
            prelude = _apply_variables("sh", pack.prelude, {**(pack.variables or {}), "LIVE_CHECK": "0"})
        own = {p.name: params[key][p.name] for k in codes for p in fp.fixes[k].params}
        shell, script = remediate.build(key, codes, "preview", fix_runner.TOKEN, own, ctx, prelude)
        run = FixRun(job_id=job.id, target_id=tid, target_name=t.name, target_ip=t.ip or t.hostname or "", pack_key=key,
                     token=uuid.uuid4().hex, script_sha=await fix_runner.save_script(db, shell, script), timeout=pack.timeout or 1800)
        db.add(run)
        await db.flush()
        by_code = {r.code: r for r in rs}
        db.add_all(FixResult(run_id=run.id, code=k, title=by_code[k].title, severity=by_code[k].severity,
                             before_status=by_code[k].override_status or by_code[k].status) for k in codes)
    await db.commit()
    await audit(db, me.username, "fix.preview", job.name, {"id": job.id, "servers": len({r.target_id for r in use}),
                "items": sorted({f"{r.pack_key}/{r.code}" for r in use}), "params": params}, client_ip(request))
    fix_runner.start(job.id, "preview", me.username, _compatible)
    return {"id": job.id}


# ------------------------------------------------------------ 적용 · 되돌리기 · 중단
class NextIn(BaseModel):
    reason: str
    run_ids: list[int] | None = None  # 없으면 할 수 있는 서버 전체


async def _job(db: AsyncSession, jid: int) -> FixJob:
    j = await db.get(FixJob, jid)
    if not j:
        raise HTTPException(404, "조치 작업을 찾을 수 없습니다")
    return j


async def _eligible(db: AsyncSession, j: FixJob) -> list[FixRun]:
    """다음 단계(적용·되돌리기)를 할 수 있는 실행. 화면의 선택 가능 여부와 같은 기준."""
    runs = (await db.execute(select(FixRun).where(FixRun.job_id == j.id).order_by(FixRun.id))).scalars().all()
    # 다음 단계를 이미 실행했거나 실행 중인 것은 제외. 실패한 되돌리기는 다시 할 수 있다
    used = {sid for sid, st, started in (await db.execute(select(FixRun.source_run_id, FixRun.status, FixRun.started_at).join(
        FixJob, FixJob.id == FixRun.job_id).where(FixJob.source_id == j.id))).all()
        if st in ("pending", "running", "ok") or (j.mode == "preview" and started)}
    if j.mode == "preview":
        planned = set((await db.execute(select(FixResult.run_id).join(FixRun, FixRun.id == FixResult.run_id).where(
            FixRun.job_id == j.id, or_(FixResult.status == "PLANNED", FixResult.decision == "fix")))).scalars())
        return [r for r in runs if r.status == "ok" and r.id in planned and r.id not in used]
    if j.mode == "apply":
        touched = set((await db.execute(select(FixResult.run_id).join(FixRun, FixRun.id == FixResult.run_id).where(
            FixRun.job_id == j.id, FixResult.status.in_(("CHANGED", "FAILED"))))).scalars())
        later = await _later(db, j)
        return [r for r in runs if r.started_at and r.status in ("ok", "failed") and r.id in touched and r.id not in used
                and r.id not in later]
    return []


async def _later(db: AsyncSession, j: FixJob) -> dict[int, int]:
    """이 적용 뒤에 같은 서버·팩에 적용했고 아직 되돌리지 않은 작업 {실행: 나중 작업}.
    나중 것부터 되돌리지 않으면 같은 파일이 충돌하므로 순서를 지키게 한다."""
    mine = {(t, p): i for i, t, p in (await db.execute(select(FixRun.id, FixRun.target_id, FixRun.pack_key).where(FixRun.job_id == j.id))).all()}
    rows = (await db.execute(select(FixRun.id, FixRun.target_id, FixRun.pack_key, FixRun.job_id).join(FixJob, FixJob.id == FixRun.job_id)
                             .join(FixResult, FixResult.run_id == FixRun.id).where(
        FixJob.mode == "apply", FixJob.id > j.id, FixRun.target_id.in_({k[0] for k in mine} or {0}), FixRun.started_at.is_not(None),
        FixResult.status.in_(("CHANGED", "FAILED"))).distinct().order_by(FixRun.job_id))).all()
    undone = set((await db.execute(select(FixRun.source_run_id).join(FixJob, FixJob.id == FixRun.job_id).where(
        FixJob.mode == "rollback", FixRun.status == "ok", FixRun.source_run_id.in_([r[0] for r in rows] or [0])))).scalars())
    return {mine[(t, p)]: jid for rid, t, p, jid in rows if (t, p) in mine and rid not in undone}


async def _next(jid: int, mode: str, body: NextIn, request: Request, me: User, db: AsyncSession) -> dict:
    src_mode = {"apply": "preview", "rollback": "apply"}[mode]
    if not body.reason.strip():
        raise HTTPException(400, "사유를 입력하세요")
    async with _create_lock:
        src = await _job(db, jid)
        if src.mode != src_mode:
            raise HTTPException(400, "이 작업에서는 할 수 없습니다")
        if src.status == "running":
            raise HTTPException(400, "실행이 끝난 뒤에 할 수 있습니다")
        if mode == "apply" and datetime.now(timezone.utc) - _aware(src.finished_at) > PREVIEW_TTL:
            raise HTTPException(400, "미리보기를 한 지 24시간이 지났습니다. 서버 상태가 바뀌었을 수 있으니 미리보기를 다시 하세요")
        runs = await _eligible(db, src)
        if body.run_ids is not None:
            ids = set(body.run_ids)
            if ids - {r.id for r in runs}:
                raise HTTPException(400, "고른 서버 중 지금 할 수 없는 서버가 있습니다. 화면을 새로 고쳐 다시 고르세요")
            runs = [r for r in runs if r.id in ids]
        if not runs:
            raise HTTPException(400, "대상 서버가 없습니다")
        job = FixJob(name=src.name, mode=mode, source_id=src.id, reason=body.reason.strip()[:2000], params=src.params,
                     created_by=me.username)
        db.add(job)
        await db.flush()
        for r in runs:
            old = (await db.execute(select(FixResult).where(FixResult.run_id == r.id).order_by(FixResult.id))).scalars().all()
            new = FixRun(job_id=job.id, source_run_id=r.id, target_id=r.target_id, target_name=r.target_name,
                         target_ip=r.target_ip, pack_key=r.pack_key, token=r.token, script_sha=r.script_sha, timeout=r.timeout,
                         confirmed=[x.code for x in old if x.decision == "fix"])
            db.add(new)
            await db.flush()
            db.add_all(FixResult(run_id=new.id, code=x.code, title=x.title, severity=x.severity, before_status=x.before_status,
                                 decision=x.decision, decided_by=x.decided_by) for x in old)
        await db.commit()
    await audit(db, me.username, f"fix.{mode}", job.name, {"id": job.id, "from": src.id, "reason": job.reason,
                "targets": sorted({r.target_name for r in runs})}, client_ip(request))
    fix_runner.start(job.id, mode, me.username, _compatible)
    return {"id": job.id}


@router.post("/fixes/{jid}/apply")
async def apply(jid: int, body: NextIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    return await _next(jid, "apply", body, request, me, db)


@router.post("/fixes/{jid}/rollback")
async def rollback(jid: int, body: NextIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    return await _next(jid, "rollback", body, request, me, db)


@router.post("/fixes/{jid}/cancel")
async def cancel(jid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    """아직 시작하지 않은 서버만 멈춘다."""
    j = await _job(db, jid)
    if j.status != "running":
        raise HTTPException(400, "이미 끝난 작업입니다")
    fix_runner.stop(jid)
    await audit(db, me.username, "fix.cancel", j.name, {"id": jid, "mode": j.mode}, client_ip(request))
    return {"ok": True}


# ------------------------------------------------------------ 사용 여부 확인 (점검자 결정)
class DecideIn(BaseModel):
    ids: list[int]  # FixResult id
    decision: str  # keep | fix | "" (결정 취소)


async def _applied(db: AsyncSession, jid: int) -> set[int]:
    """이미 적용을 시작한 실행 (결정을 바꿔도 반영되지 않음)."""
    return set((await db.execute(select(FixRun.source_run_id).join(FixJob, FixJob.id == FixRun.job_id).where(
        FixJob.source_id == jid, or_(FixRun.status.in_(("pending", "running", "ok")), FixRun.started_at.is_not(None))))).scalars())


@router.post("/fixes/{jid}/decide")
async def decide(jid: int, body: DecideIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    if body.decision not in ("keep", "fix", ""):
        raise HTTPException(400, "결정 값이 올바르지 않습니다")
    if not body.ids or len(body.ids) > MAX_RESULTS:
        raise HTTPException(400, f"확인할 항목을 고르세요 (한 번에 {MAX_RESULTS:,}건까지)")
    async with _create_lock:
        j = await _job(db, jid)
        if j.mode != "preview" or j.status == "running":
            raise HTTPException(400, "미리보기가 끝난 뒤에 정할 수 있습니다")
        rows = (await db.execute(select(FixResult, FixRun.target_name).join(FixRun, FixRun.id == FixResult.run_id).where(
            FixRun.job_id == jid, FixResult.status == "INUSE", FixResult.id.in_(body.ids)))).all()
        done = await _applied(db, jid)
        if len(rows) != len(set(body.ids)) or any(x.run_id in done for x, _ in rows):
            raise HTTPException(400, "이미 적용했거나 확인할 수 없는 항목이 있습니다. 화면을 새로 고치세요")
        for x, _ in rows:
            x.decision, x.decided_by = body.decision, me.username if body.decision else ""
        await db.commit()
    await audit(db, me.username, "fix.decide", j.name, {"id": jid, "decision": body.decision or "취소", "count": len(rows),
                "items": sorted(f"{n}: {x.code}" for x, n in rows)[:200]}, client_ip(request))
    return {"ok": True, "updated": len(rows)}


@router.get("/fixes/{jid}/usage")
async def usage(jid: int, _: User = Depends(master), db: AsyncSession = Depends(get_db)):
    """쓰는 흔적이 있어 점검자가 정해야 하는 항목."""
    j = await _job(db, jid)
    done = await _applied(db, jid) if j.mode == "preview" else set()
    rows = (await db.execute(select(FixResult, FixRun.target_name, FixRun.pack_key).join(FixRun, FixRun.id == FixResult.run_id).where(
        FixRun.job_id == jid, FixResult.status == "INUSE").order_by(FixResult.code, FixRun.target_name))).all()
    out = []
    for x, name, key in rows:
        f = remediate.get_fix(key, x.code)
        out.append({"id": x.id, "run_id": x.run_id, "target_name": name, "pack_key": key, "code": x.code, "title": x.title,
                    "risk": f.risk if f else "", "impact": f.impact if f else "", "evidence": x.message, "decision": x.decision,
                    "decided_by": x.decided_by, "locked": x.run_id in done})
    return out


# ------------------------------------------------------------ 조회
async def _counts(db: AsyncSession, ids: list[int]) -> tuple[dict, dict]:
    runs: dict[int, dict] = defaultdict(dict)
    for jid, st, n in (await db.execute(select(FixRun.job_id, FixRun.status, func.count()).where(FixRun.job_id.in_(ids or [0]))
                                        .group_by(FixRun.job_id, FixRun.status))).all():
        runs[jid][st] = n
    items: dict[int, dict] = defaultdict(dict)
    for jid, st, n in (await db.execute(select(FixRun.job_id, FixResult.status, func.count()).join(
            FixResult, FixResult.run_id == FixRun.id).where(FixRun.job_id.in_(ids or [0]))
            .group_by(FixRun.job_id, FixResult.status))).all():
        items[jid][st or "WAIT"] = n
    return runs, items


def _out(j: FixJob, runs: dict, items: dict) -> dict:
    return {"id": j.id, "name": j.name, "mode": j.mode, "status": j.status, "source_id": j.source_id, "reason": j.reason,
            "params": j.params, "verify_job_id": j.verify_job_id, "created_by": j.created_by, "created_at": j.created_at,
            "finished_at": j.finished_at, "runs_count": runs.get(j.id, {}), "items_count": items.get(j.id, {})}


@router.get("/fixes")
async def list_fixes(page: int = 1, size: int = 30, mode: str = "", _: User = Depends(master), db: AsyncSession = Depends(get_db)):
    q, cq = select(FixJob), select(func.count()).select_from(FixJob)
    if mode:
        q, cq = q.where(FixJob.mode == mode), cq.where(FixJob.mode == mode)
    size = max(1, min(size, 200))
    jobs = (await db.execute(q.order_by(FixJob.id.desc()).offset((max(page, 1) - 1) * size).limit(size))).scalars().all()
    r, i = await _counts(db, [j.id for j in jobs])
    return {"total": (await db.execute(cq)).scalar(), "items": [_out(j, r, i) for j in jobs]}


async def _after(db: AsyncSession, j: FixJob) -> dict[tuple, str]:
    """재점검 판정 {(서버, 팩, 코드): 판정}."""
    if not j.verify_job_id:
        return {}
    return {(t, p, c): o or s for t, p, c, s, o in (await db.execute(select(
        ScanResult.target_id, ScanResult.pack_key, ScanResult.code, ScanResult.status, ScanResult.override_status)
        .where(ScanResult.job_id == j.verify_job_id))).all()}


@router.get("/fixes/{jid}")
async def get_fix_job(jid: int, _: User = Depends(master), db: AsyncSession = Depends(get_db)):
    j = await _job(db, jid)
    rc, ic = await _counts(db, [jid])
    after = await _after(db, j)
    later = await _later(db, j) if j.mode == "apply" else {}
    can = {r.id for r in await _eligible(db, j)} if j.status != "running" else set()
    # 출력 원문은 크므로 여기서는 읽지 않는다
    runs = (await db.execute(select(FixRun.id, FixRun.target_id, FixRun.target_name, FixRun.target_ip, FixRun.pack_key, FixRun.status,
                                    FixRun.message, FixRun.started_at, FixRun.finished_at)
                             .where(FixRun.job_id == jid).order_by(FixRun.id))).all()
    where = {r.id: (r.target_id, r.pack_key) for r in runs}
    per_run: dict[int, Counter] = defaultdict(Counter)
    better: Counter = Counter()
    items: dict[tuple, dict] = {}
    undecided = Counter()
    for x in (await db.execute(select(FixResult).join(FixRun, FixRun.id == FixResult.run_id).where(FixRun.job_id == jid)
                               .order_by(FixResult.id))).scalars():
        tid, key = where[x.run_id]
        st, aft = x.status or "WAIT", after.get((tid, key, x.code), "")
        per_run[x.run_id][st] += 1
        undecided[x.run_id] += st == "INUSE" and not x.decision
        better[x.run_id] += aft == "PASS"
        it = items.get((key, x.code))
        if not it:
            f = remediate.get_fix(key, x.code)
            it = items[(key, x.code)] = {"key": f"{key}/{x.code}", "pack_key": key, "code": x.code, "title": x.title,
                                         "severity": x.severity, "risk": f.risk if f else "", "impact": f.impact if f else "",
                                         "status": Counter(), "before": Counter(), "after": Counter()}
        it["status"][st] += 1
        it["before"][x.before_status] += 1
        if aft:
            it["after"][aft] += 1
    nxt = (await db.execute(select(FixJob).where(FixJob.source_id == jid).order_by(FixJob.id))).scalars().all()
    expired = j.mode == "preview" and j.finished_at and datetime.now(timezone.utc) - _aware(j.finished_at) > PREVIEW_TTL
    return {**_out(j, rc, ic), "expired": bool(expired),
            "next": [{"id": n.id, "mode": n.mode, "status": n.status, "created_at": n.created_at} for n in nxt],
            "runs": [{**r._mapping, "counts": per_run[r.id], "passed": better[r.id], "undecided": undecided[r.id],
                      "later": later.get(r.id), "eligible": r.id in can and not expired}
                     for r in runs],
            "items": sorted(items.values(), key=lambda x: (x["pack_key"], x["code"]))}


@router.get("/fixes/{jid}/item")
async def item_servers(jid: int, pack_key: str, code: str, _: User = Depends(master), db: AsyncSession = Depends(get_db)):
    """항목 하나의 서버별 결과."""
    j = await _job(db, jid)
    after = await _after(db, j)
    rows = (await db.execute(select(FixResult, FixRun.id, FixRun.target_id, FixRun.target_name).join(FixRun, FixRun.id == FixResult.run_id)
                             .where(FixRun.job_id == jid, FixRun.pack_key == pack_key, FixResult.code == code)
                             .order_by(FixRun.target_name))).all()
    return [{"run_id": rid, "target_name": name, "status": x.status or "WAIT", "message": x.message, "before": x.before_status,
             "after": after.get((tid, pack_key, code), "")} for x, rid, tid, name in rows]


@router.get("/fixes/runs/{rid}")
async def get_run(rid: int, _: User = Depends(master), db: AsyncSession = Depends(get_db)):
    r = await db.get(FixRun, rid)
    if not r:
        raise HTTPException(404)
    j = await db.get(FixJob, r.job_id)
    after = await _after(db, j)
    outs = remediate.parse(r.stdout or "")
    sc = await db.get(FixScript, r.script_sha)
    script = sc.body if sc else ""
    if j.mode == "rollback":
        script = remediate.build(r.pack_key, [], "rollback", r.token)[1]
    elif sc:
        script = fix_runner.render(sc.shell, sc.body, j.mode, r.token, r.confirmed)
    rows = (await db.execute(select(FixResult).where(FixResult.run_id == rid).order_by(FixResult.id))).scalars()
    backup = f"%ProgramData%\\scv-fix\\{r.token}" if _shell(r.pack_key) == "powershell" else f"/var/lib/scv-fix/{r.token}"
    return {"id": r.id, "job_id": r.job_id, "mode": j.mode, "target_name": r.target_name, "target_ip": r.target_ip,
            "pack_key": r.pack_key, "status": r.status, "message": r.message, "stdout": r.stdout, "stderr": r.stderr,
            "backup": backup, "script": script,
            "items": [{"code": x.code, "title": x.title, "status": x.status or "WAIT", "message": x.message, "decision": x.decision,
                       "decided_by": x.decided_by, "before": x.before_status, "after": after.get((r.target_id, r.pack_key, x.code), ""),
                       "output": outs[x.code].output if x.code in outs else ""} for x in rows]}
