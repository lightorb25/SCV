"""점검 작업, 결과, 예약, 대시보드 통계."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from croniter import croniter
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import search
from ..agent_hub import hub
from ..audit import audit
from ..db import get_db
from ..deps import client_ip, current_user, in_scope, require
from ..engine import runner
from ..models import CheckPack, Profile, Schedule, ScanJob, ScanResult, ScanRun, Target, TargetGroup, User

router = APIRouter(prefix="/api", tags=["scans"])
admin = require("admin")


def _is_master(u: User) -> bool:
    return u.role == "master"


async def _owned_sched_ids(db: AsyncSession, user: User) -> list[int]:
    return list((await db.execute(select(Schedule.id).where(Schedule.created_by == user.username))).scalars())


async def job_filter(db: AsyncSession, user: User):
    """master 외에는 본인이 실행한 작업 + 본인이 만든 예약 점검이 만든 작업만 (None = 제한 없음)."""
    if _is_master(user):
        return None
    sids = await _owned_sched_ids(db, user)
    cond = ScanJob.requested_by == user.username
    return cond | ScanJob.schedule_id.in_(sids) if sids else cond


async def get_own_job(db: AsyncSession, user: User, jid: int) -> ScanJob:
    j = await db.get(ScanJob, jid)
    if j and not _is_master(user) and j.requested_by != user.username:
        if not j.schedule_id or j.schedule_id not in await _owned_sched_ids(db, user):
            j = None
    if not j:
        raise HTTPException(404, "점검 작업을 찾을 수 없습니다")
    return j


async def get_own_schedule(db: AsyncSession, user: User, sid: int) -> Schedule:
    s = await db.get(Schedule, sid)
    if not s or (not _is_master(user) and s.created_by != user.username):
        raise HTTPException(404, "예약 점검을 찾을 수 없습니다")
    return s
STATUS_KO = {"PASS": "양호", "MANUAL": "수동점검", "FAIL": "취약", "NA": "N/A", "ERROR": "오류"}
STATUS_RANK = {k: i for i, k in enumerate(STATUS_KO)}  # 표시·정렬 순서: 양호 → 수동점검 → 취약 → N/A → 오류


def job_out(j: ScanJob) -> dict:
    return {"id": j.id, "name": j.name, "profile_id": j.profile_id, "pack_ids": j.pack_ids,
            "target_count": len(j.target_ids or []), "status": j.status, "progress": j.progress,
            "requested_by": j.requested_by, "created_at": j.created_at, "started_at": j.started_at,
            "finished_at": j.finished_at}


class JobIn(BaseModel):
    name: str = ""
    target_ids: list[int] = []
    group_ids: list[int] = []
    profile_id: int | None = None
    pack_ids: list[int] = []


@router.post("/scans")
async def create_scan(body: JobIn, request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    tids = set(body.target_ids)
    if body.group_ids:
        tids |= set((await db.execute(select(Target.id).where(Target.group_id.in_(body.group_ids)))).scalars())
    targets = [t for t in (await db.execute(select(Target).where(Target.id.in_(tids)))).unique().scalars()
               if in_scope(me, t.group_id) and t.approved]
    if not targets:
        raise HTTPException(400, "점검할 대상을 선택하세요")
    if not body.profile_id and not body.pack_ids:
        raise HTTPException(400, "프로필 또는 팩을 선택하세요")
    name = body.name or f"점검 {datetime.now().astimezone():%Y-%m-%d %H:%M}"
    jid = await runner.create_job(name, [t.id for t in targets], body.pack_ids, body.profile_id, me.username)
    await audit(db, me.username, "scan.create", name, {"job_id": jid, "targets": len(targets)}, client_ip(request))
    return {"id": jid}


@router.get("/scans")
async def list_scans(page: int = 1, size: int = 30, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    cond = await job_filter(db, user)
    cq, q = select(func.count()).select_from(ScanJob), select(ScanJob)
    if cond is not None:
        cq, q = cq.where(cond), q.where(cond)
    total = (await db.execute(cq)).scalar()
    rows = (await db.execute(q.order_by(ScanJob.id.desc()).offset((page - 1) * size).limit(size))).scalars()
    return {"total": total, "items": [job_out(j) for j in rows]}


@router.get("/scans/{jid}")
async def get_scan(jid: int, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    j = await get_own_job(db, user, jid)
    runs = (await db.execute(select(ScanRun, Target.name, CheckPack.name).join(Target, Target.id == ScanRun.target_id)
                             .join(CheckPack, CheckPack.id == ScanRun.pack_id).where(ScanRun.job_id == jid))).all()
    counts = defaultdict(Counter)
    for tid, st in (await db.execute(select(ScanResult.run_id, func.coalesce(ScanResult.override_status, ScanResult.status))
                                     .where(ScanResult.job_id == jid))).all():
        counts[tid][st] += 1
    return {**job_out(j), "runs": [{"id": r.id, "target_id": r.target_id, "target_name": tn, "pack_name": pn,
                                    "status": r.status, "error": r.error, "exit_code": r.exit_code,
                                    "started_at": r.started_at, "finished_at": r.finished_at,
                                    "counts": dict(counts.get(r.id, {}))} for r, tn, pn in runs]}


@router.post("/scans/{jid}/cancel")
async def cancel_scan(jid: int, request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    await get_own_job(db, me, jid)
    ok = runner.cancel_job(jid)
    await audit(db, me.username, "scan.cancel", str(jid), {"ok": ok}, client_ip(request))
    return {"ok": ok}


@router.post("/scans/{jid}/rerun-failed")
async def rerun_failed(jid: int, request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    """실패·시간 초과·취소된 서버만 같은 프로필/팩으로 다시 점검."""
    j = await get_own_job(db, me, jid)
    if j.status in ("queued", "running"):
        raise HTTPException(400, "점검이 끝난 뒤에 다시 실행할 수 있습니다")
    tids = set((await db.execute(select(ScanRun.target_id).where(ScanRun.job_id == jid, ScanRun.status != "done"))).scalars())
    targets = [t for t in (await db.execute(select(Target).where(Target.id.in_(tids or {0})))).unique().scalars()
               if in_scope(me, t.group_id) and t.approved]
    if not targets:
        raise HTTPException(400, "다시 점검할 서버가 없습니다 (모두 성공)")
    name = f"{j.name} (실패 재점검)"
    new = await runner.create_job(name, [t.id for t in targets], j.pack_ids or [], j.profile_id, me.username)
    await audit(db, me.username, "scan.rerun_failed", name, {"from_job": jid, "job_id": new, "targets": len(targets)},
                client_ip(request))
    return {"id": new, "targets": len(targets)}


@router.get("/runs/{rid}/output")
async def run_output(rid: int, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    r = await db.get(ScanRun, rid)
    if not r:
        raise HTTPException(404)
    await get_own_job(db, me, r.job_id)
    return {"stdout": r.stdout, "stderr": r.stderr, "error": r.error, "exit_code": r.exit_code}


# ------------------------------------------------------------ 결과
def result_out(r: ScanResult, tname: str = "", full: bool = False) -> dict:
    d = {"id": r.id, "job_id": r.job_id, "target_id": r.target_id, "target_name": tname, "pack_key": r.pack_key,
         "item_id": r.item_id, "code": r.code, "title": r.title, "severity": r.severity, "status": r.status,
         "effective_status": r.override_status or r.status, "override_status": r.override_status,
         "override_note": r.override_note, "override_by": r.override_by, "detail": r.detail,
         "executed_at": r.executed_at}
    if full:
        d["evidence"] = r.evidence
    return d


async def latest_results(db: AsyncSession, user: User, group_ids: list[int] | None = None,
                         target_ids: list[int] | None = None, job_id: int | None = None):
    """대상×팩별 최신 완료 실행의 결과 (job_id 지정 시 해당 작업 결과)."""
    tq = select(Target)
    if group_ids:
        tq = tq.where(Target.group_id.in_(group_ids))
    if target_ids:
        tq = tq.where(Target.id.in_(target_ids))
    targets = {t.id: t for t in (await db.execute(tq)).unique().scalars() if in_scope(user, t.group_id)}
    if not targets:
        return targets, []
    if job_id:
        await get_own_job(db, user, job_id)  # 남이 실행한 작업의 결과는 작업 번호로도 못 봄
        run_ids = list((await db.execute(select(ScanRun.id).where(ScanRun.job_id == job_id,
                                                                  ScanRun.target_id.in_(targets)))).scalars())
    else:
        sub = (select(func.max(ScanRun.id)).where(ScanRun.status.in_(("done", "partial")),
                                                  ScanRun.target_id.in_(targets))
               .group_by(ScanRun.target_id, ScanRun.pack_id))
        run_ids = list((await db.execute(sub)).scalars())
    if not run_ids:
        return targets, []
    rows = (await db.execute(select(ScanResult).where(ScanResult.run_id.in_(run_ids)))).scalars().all()
    return targets, rows


@router.get("/results")
async def list_results(job_id: int | None = None, target_id: int | None = None, group_id: int | None = None,
                       status: str = "", severity: str = "", q: str = "", page: int = 1, size: int = 100,
                       user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    targets, rows = await latest_results(db, user, [group_id] if group_id else None,
                                         [target_id] if target_id else None, job_id)
    out = []
    qq = search.parse(q)
    for r in rows:
        eff = r.override_status or r.status
        if status and eff != status:
            continue
        if severity and r.severity != severity:
            continue
        if qq and not search.match(qq, f"{targets[r.target_id].name} {r.code} {r.title} {r.detail}"):
            continue
        out.append(result_out(r, targets[r.target_id].name))
    out.sort(key=lambda x: (x["target_name"], STATUS_RANK.get(x["effective_status"], 9), x["pack_key"], x["code"]))
    return {"total": len(out), "items": out[(page - 1) * size: page * size]}


@router.get("/results/{rid}")
async def get_result(rid: int, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    r = await db.get(ScanResult, rid)
    t = await db.get(Target, r.target_id) if r else None
    if not r or not t or not in_scope(user, t.group_id):
        raise HTTPException(404)
    return result_out(r, t.name, True)


class OverrideIn(BaseModel):
    status: str | None  # None = 해제
    note: str = ""


@router.post("/results/{rid}/override")
async def override(rid: int, body: OverrideIn, request: Request, me: User = Depends(admin),
                   db: AsyncSession = Depends(get_db)):
    """수동점검 항목 등 담당자 판정 입력 (사유 필수, 감사 기록)."""
    r = await db.get(ScanResult, rid)
    t = await db.get(Target, r.target_id) if r else None
    if not r or not t or not in_scope(me, t.group_id):
        raise HTTPException(404)
    if body.status and body.status not in STATUS_KO:
        raise HTTPException(400, "판정 값이 올바르지 않습니다")
    if body.status and not body.note.strip():
        raise HTTPException(400, "판정 사유를 입력하세요")
    old = r.override_status
    r.override_status, r.override_note, r.override_by = body.status, body.note, me.username if body.status else None
    await db.commit()
    await audit(db, me.username, "result.override", f"{r.code} (result {r.id})",
                {"from": old or r.status, "to": body.status, "note": body.note}, client_ip(request))
    return {"ok": True}


class BulkOverrideIn(OverrideIn):
    ids: list[int]


@router.post("/results/override-bulk")
async def override_bulk(body: BulkOverrideIn, request: Request, me: User = Depends(admin),
                        db: AsyncSession = Depends(get_db)):
    """여러 결과에 같은 담당자 판정을 한 번에 (예: 같은 수동점검 항목을 여러 서버에 양호 처리)."""
    if not body.ids or len(body.ids) > 10000:
        raise HTTPException(400, "판정할 결과를 고르세요 (한 번에 10,000건까지)")
    if body.status and body.status not in STATUS_KO:
        raise HTTPException(400, "판정 값이 올바르지 않습니다")
    if not body.note.strip():
        raise HTTPException(400, "판정 사유를 입력하세요")
    rows = (await db.execute(select(ScanResult, Target.group_id).join(Target, Target.id == ScanResult.target_id)
                             .where(ScanResult.id.in_(body.ids)))).all()
    done, codes = 0, Counter()
    for r, gid in rows:
        if not in_scope(me, gid):
            continue
        r.override_status, r.override_note, r.override_by = body.status, body.note, me.username if body.status else None
        done += 1
        codes[r.code] += 1
    await db.commit()
    await audit(db, me.username, "result.override_bulk", f"{done}건",
                {"to": body.status, "note": body.note, "count": done, "codes": dict(codes.most_common(50))}, client_ip(request))
    return {"ok": True, "updated": done}


# ------------------------------------------------------------ 대시보드
@router.get("/dashboard")
async def dashboard(group_id: int | None = None, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    targets, rows = await latest_results(db, user, [group_id] if group_id else None)
    groups = {g.id: g.name for g in (await db.execute(select(TargetGroup))).scalars()}
    status_cnt = Counter()
    sev_fail = Counter()
    per_target: dict[int, Counter] = defaultdict(Counter)
    per_item: dict[tuple, Counter] = defaultdict(Counter)
    for r in rows:
        st = r.override_status or r.status
        status_cnt[st] += 1
        per_target[r.target_id][st] += 1
        per_item[(r.pack_key, r.code, r.title, r.severity)][st] += 1
        if st == "FAIL":
            sev_fail[r.severity] += 1

    def rate(c: Counter) -> float | None:
        d = c["PASS"] + c["FAIL"]
        return round(c["PASS"] * 100 / d, 1) if d else None

    target_rows = []
    group_cnt: dict[str, Counter] = defaultdict(Counter)
    group_srv: dict[str, Counter] = defaultdict(Counter)  # 그룹별 서버 수·점검된 서버 수
    os_cnt = Counter()
    for tid, t in targets.items():
        c = per_target.get(tid, Counter())
        gname = groups.get(t.group_id, "미분류")
        group_cnt[gname].update(c)
        group_srv[gname]["servers"] += 1
        group_srv[gname]["scanned"] += 1 if c else 0
        os_cnt[f"{t.os_name or t.os_family or '미확인'}"] += 1
        target_rows.append({"id": tid, "name": t.name, "ip": t.ip, "group": gname, "os": f"{t.os_name} {t.os_version}".strip(),
                            "rate": rate(c), "fail": c["FAIL"], "manual": c["MANUAL"], "scanned": bool(c)})
    target_rows.sort(key=lambda x: (x["rate"] is None, x["rate"] if x["rate"] is not None else 0))
    top_items = sorted(({"pack": k[0], "code": k[1], "title": k[2], "severity": k[3], "fail": v["FAIL"],
                         "total": sum(v.values())} for k, v in per_item.items() if v["FAIL"]),
                       key=lambda x: -x["fail"])[:15]

    # 추이: 최근 90일 작업별 양호율
    since = datetime.now(timezone.utc) - timedelta(days=90)
    trend_rows = (await db.execute(
        select(ScanJob.id, ScanJob.finished_at, func.coalesce(ScanResult.override_status, ScanResult.status), func.count())
        .join(ScanResult, ScanResult.job_id == ScanJob.id)
        .where(ScanJob.finished_at >= since, ScanResult.target_id.in_(list(targets) or [0]))
        .group_by(ScanJob.id, ScanJob.finished_at, func.coalesce(ScanResult.override_status, ScanResult.status))
        .order_by(ScanJob.id))).all()
    trend: dict[int, dict] = {}
    for jid, fin, st, n in trend_rows:
        e = trend.setdefault(jid, {"job_id": jid, "date": fin, "c": Counter()})
        e["c"][st] += n
    trend_out = [{"job_id": v["job_id"], "date": v["date"], "rate": rate(v["c"]), "fail": v["c"]["FAIL"]}
                 for v in trend.values()]

    # 오래 점검되지 않은 서버 (승인된 서버 중 미점검 또는 30일 경과)
    stale_days = 30
    last = dict((await db.execute(select(ScanRun.target_id, func.max(ScanRun.finished_at))
                                  .where(ScanRun.status.in_(("done", "partial")), ScanRun.target_id.in_(list(targets) or [0]))
                                  .group_by(ScanRun.target_id))).all())
    cutoff = datetime.now(timezone.utc) - timedelta(days=stale_days)

    def _aware(v):
        return v if v is None or v.tzinfo else v.replace(tzinfo=timezone.utc)
    stale = [{"id": t.id, "name": t.name, "ip": t.ip, "group": groups.get(t.group_id, "미분류"), "last_scan_at": last.get(t.id)}
             for t in targets.values() if t.approved and (not last.get(t.id) or _aware(last[t.id]) < cutoff)]
    stale.sort(key=lambda x: (x["last_scan_at"] is not None, _aware(x["last_scan_at"]) if x["last_scan_at"] else 0, x["name"]))

    agents = [t for t in targets.values() if t.connection == "agent"]
    scanned_rows = [r for r in target_rows if r["scanned"]]
    return {
        "summary": {"targets": len(targets), "scanned": sum(1 for r in target_rows if r["scanned"]),
                    "agents_online": sum(1 for t in agents if hub.is_online(t.id)), "agents": len(agents),
                    "agentless": len(targets) - len(agents),
                    "pending": sum(1 for t in targets.values() if not t.approved and t.status != "waiting"),
                    "stale": len(stale), "never": sum(1 for x in stale if not x["last_scan_at"]), "stale_days": stale_days,
                    "rate": rate(status_cnt), "status": dict(status_cnt)},
        "severity_fail": {k: sev_fail.get(k, 0) for k in ("상", "중", "하")},
        "by_group": [{"group": g, "rate": rate(c), "fail": c["FAIL"], "pass": c["PASS"], "servers": group_srv[g]["servers"],
                      "scanned": group_srv[g]["scanned"]} for g, c in sorted(group_cnt.items())],
        "by_os": [{"os": k, "count": v} for k, v in os_cnt.most_common()],
        "targets": scanned_rows[:20],  # 양호율 낮은 순 Top 20 (서버 수백 대여도 화면·응답이 가볍게)
        "stale": stale[:20],
        "top_fail_items": top_items,
        "trend": trend_out,
    }


# ------------------------------------------------------------ 예약
class ScheduleIn(BaseModel):
    name: str
    cron: str
    profile_id: int
    target_group_ids: list[int] = []
    enabled: bool = True


def sched_out(s: Schedule) -> dict:
    try:
        nxt = croniter(s.cron, datetime.now().astimezone()).get_next(datetime) if s.enabled else None
    except Exception:
        nxt = None
    return {"id": s.id, "name": s.name, "cron": s.cron, "profile_id": s.profile_id,
            "target_group_ids": s.target_group_ids or [], "enabled": s.enabled, "last_run": s.last_run,
            "next_run": nxt, "created_by": s.created_by}


@router.get("/schedules")
async def list_schedules(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    q = select(Schedule).order_by(Schedule.id)
    if not _is_master(user):
        q = q.where(Schedule.created_by == user.username)
    return [sched_out(s) for s in (await db.execute(q)).scalars()]


@router.post("/schedules")
async def create_schedule(body: ScheduleIn, request: Request, me: User = Depends(admin),
                          db: AsyncSession = Depends(get_db)):
    if not croniter.is_valid(body.cron):
        raise HTTPException(400, "cron 형식이 올바르지 않습니다 (분 시 일 월 요일)")
    s = Schedule(**body.model_dump(), created_by=me.username)
    db.add(s)
    await db.commit()
    await audit(db, me.username, "schedule.create", s.name, {"cron": s.cron}, client_ip(request))
    return sched_out(s)


@router.put("/schedules/{sid}")
async def update_schedule(sid: int, body: ScheduleIn, request: Request, me: User = Depends(admin),
                          db: AsyncSession = Depends(get_db)):
    s = await get_own_schedule(db, me, sid)
    if not croniter.is_valid(body.cron):
        raise HTTPException(400, "cron 형식이 올바르지 않습니다")
    for k, v in body.model_dump().items():
        setattr(s, k, v)
    await db.commit()
    await audit(db, me.username, "schedule.update", s.name, {"cron": s.cron, "enabled": s.enabled}, client_ip(request))
    return sched_out(s)


@router.delete("/schedules/{sid}")
async def delete_schedule(sid: int, request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    s = await get_own_schedule(db, me, sid)
    if s:
        await db.delete(s)
        await db.commit()
        await audit(db, me.username, "schedule.delete", s.name, {}, client_ip(request))
    return {"ok": True}
