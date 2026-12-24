"""자동 조치 실행기: 작업 → 서버별 순차 실행 → 항목별 결과 저장 → 재점검.

- 같은 서버에는 한 번에 하나만 실행한다 (팩이 여러 개여도, 다른 조치 작업과 겹쳐도).
- '중단'은 아직 시작하지 않은 서버만 멈춘다. 실행 중인 서버를 끊으면 설정이 반만 바뀔 수 있다.
- 적용·되돌리기 뒤에는 팩 전체를 다시 점검한다 (일부 항목만 점검하면 공유 변수 때문에 판정이 달라질 수 있음).
"""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import select, update

from .. import settings_store
from ..audit import audit
from ..collectors import dispatch
from ..db import SessionLocal
from ..models import CheckPack, FixJob, FixResult, FixRun, FixScript, Target
from . import remediate, runner

log = logging.getLogger("fix_runner")
MAX_OUT = 1 << 20
TOKEN = "SCV-TOKEN"  # 저장본의 토큰 자리
_locks: defaultdict[int, asyncio.Lock] = defaultdict(asyncio.Lock)
_stop: set[int] = set()
_tasks: set[asyncio.Task] = set()


def now() -> datetime:
    return datetime.now(timezone.utc)


def _cut(s: str) -> str:
    return s if len(s) <= MAX_OUT else s[:MAX_OUT] + "\n…(출력이 길어 1MB 까지만 저장)"


def render(shell: str, body: str, mode: str, token: str, confirmed: list[str] | None = None) -> str:
    """저장본(미리보기·토큰 자리) → 실행할 스크립트. 검토한 내용에서 모드, 토큰, 사용 안 함으로 확인한 항목 세 줄만 바뀐다."""
    ok = [c for c in confirmed or [] if re.fullmatch(r"[A-Z]+-\d+", c)]
    if shell == "sh":
        old = f"FX_MODE='preview'\nFX_JOB='{TOKEN}'\nFX_OKUSE=''\n"
        new = f"FX_MODE='{mode}'\nFX_JOB='{token}'\nFX_OKUSE='{' '.join(ok)}'\n"
    else:
        old = f"$FX_MODE = 'preview'\n$FX_JOB = '{TOKEN}'\n$FX_OKUSE = @()\n"
        new = f"$FX_MODE = '{mode}'\n$FX_JOB = '{token}'\n$FX_OKUSE = @({', '.join(repr(c) for c in ok)})\n"
    if body.count(old) != 1:
        raise ValueError("조치 스크립트 형식이 올바르지 않습니다")
    return body.replace(old, new)


async def save_script(db, shell: str, body: str) -> str:
    sha = hashlib.sha256(body.encode()).hexdigest()
    if not await db.get(FixScript, sha):
        db.add(FixScript(sha256=sha, shell=shell, body=body))
        await db.flush()
    return sha


def outcome(mode: str, codes: list[str], stdout: str, exit_code: int | None, timed_out: bool
            ) -> tuple[str, str, dict[str, remediate.FixOut]]:
    """실행 출력 → (실행 상태, 메시지, 항목별 결과)."""
    got = remediate.parse(stdout)
    if timed_out:
        why = "시간 초과로 끝까지 확인하지 못했습니다"
    else:
        why = next((ln.strip().removeprefix("[오류]").strip() for ln in stdout.split("\n") if ln.startswith("[오류]")), "")
    if mode == "rollback":
        r = got.get("ROLLBACK")
        if r and r.status in ("CHANGED", "NOCHANGE"):
            return "ok", r.message, {}
        return "failed", why or (r.message if r else f"되돌리기 결과를 받지 못했습니다 (종료 코드 {exit_code})"), {}
    res = {c: got.get(c) or remediate.FixOut(c, "FAILED", why or "실행 결과가 없습니다", "") for c in codes}
    bad = [c for c in codes if res[c].status == "FAILED"]
    if not got:
        return "failed", why or f"조치 결과를 받지 못했습니다 (종료 코드 {exit_code})", res
    if bad:
        return "failed", why or f"실패한 항목: {', '.join(bad)}"[:480], res
    return "ok", "", res


async def _finish(rid: int, **vals) -> None:
    async with SessionLocal() as db:
        await db.execute(update(FixRun).where(FixRun.id == rid).values(finished_at=now(), **vals))
        await db.commit()


async def _run_one(jid: int, mode: str, rid: int, compatible) -> None:
    async with SessionLocal() as db:
        run = await db.get(FixRun, rid)
        t = await db.get(Target, run.target_id)
        if jid in _stop:
            return await _finish(rid, status="canceled", message="실행 전에 중단했습니다")
        sc = await db.get(FixScript, run.script_sha)
        why = "서버가 삭제되었습니다" if not t else compatible(t, sc.shell)
        if why:
            return await _finish(rid, status="skipped", message=why)
        run.status, run.started_at = "running", now()
        await db.commit()
        codes = list((await db.execute(select(FixResult.code).where(FixResult.run_id == rid))).scalars())
        token, timeout = run.token, run.timeout
        shell, script = sc.shell, render(sc.shell, sc.body, mode, run.token, run.confirmed)
        if mode == "rollback":  # 서버에 남은 기록만 쓰므로 현재 버전의 공통 함수로 충분하다
            shell, script = remediate.build(run.pack_key, [], mode, token)
    try:
        r = await dispatch.run(t, shell, script, "utf8", timeout)
        status, msg, res = outcome(mode, codes, r.stdout or "", r.exit_code, r.timed_out)
        out, err = r.stdout or "", r.stderr or ""
    except Exception as e:  # noqa: BLE001
        # 연결이 끊긴 경우라도 서버에서는 일부가 적용됐을 수 있으므로 되돌리기 대상으로 남긴다
        status, msg, out, err = "failed", str(e)[:480], "", ""
        res = {} if mode == "rollback" else {c: remediate.FixOut(c, "FAILED", "실행 결과를 받지 못했습니다", "") for c in codes}
    async with SessionLocal() as db:
        run = await db.get(FixRun, rid)
        run.status, run.message, run.stdout, run.stderr, run.finished_at = status, msg[:500], _cut(out), _cut(err), now()
        for row in (await db.execute(select(FixResult).where(FixResult.run_id == rid))).scalars():
            if row.code in res:
                row.status, row.message = res[row.code].status, res[row.code].message[:4000]
        await db.commit()


async def _verify(jid: int, mode: str, actor: str) -> int | None:
    """실제로 바뀌었거나 바뀌었을 수 있는 서버만 다시 점검."""
    async with SessionLocal() as db:
        job = await db.get(FixJob, jid)
        runs = (await db.execute(select(FixRun).where(FixRun.job_id == jid, FixRun.started_at.is_not(None)))).scalars().all()
        if mode == "apply":
            touched = set((await db.execute(select(FixResult.run_id).join(FixRun, FixRun.id == FixResult.run_id).where(
                FixRun.job_id == jid, FixResult.status.in_(("CHANGED", "FAILED"))))).scalars())
            runs = [r for r in runs if r.id in touched]
        if not runs:
            return None
        packs = list((await db.execute(select(CheckPack.id).where(CheckPack.key.in_({r.pack_key for r in runs}),
                                                                  CheckPack.enabled.is_(True)))).scalars())
        if not packs:
            return None
        label = "적용" if mode == "apply" else "되돌리기"
        vid = await runner.create_job(f"자동 조치 #{jid} {label} 후 재점검", sorted({r.target_id for r in runs}), packs, None, actor)
        job.verify_job_id = vid
        await db.commit()
        return vid


async def _execute(jid: int, mode: str, actor: str, compatible) -> None:
    sem = asyncio.Semaphore(max(1, int(settings_store.get("scan_concurrency") or 10)))
    async with SessionLocal() as db:
        rows = (await db.execute(select(FixRun.id, FixRun.target_id).where(FixRun.job_id == jid).order_by(FixRun.id))).all()
        name = (await db.get(FixJob, jid)).name
    by_target: dict[int, list[int]] = defaultdict(list)
    for rid, tid in rows:
        by_target[tid].append(rid)

    async def server(tid: int, rids: list[int]) -> None:
        async with _locks[tid], sem:
            # 되돌릴 때는 적용한 순서의 반대로
            for rid in (reversed(rids) if mode == "rollback" else rids):
                try:
                    await _run_one(jid, mode, rid, compatible)
                except Exception as e:  # noqa: BLE001
                    log.exception("조치 실행 %s", rid)
                    await _finish(rid, status="failed", message=f"내부 오류: {e}"[:500])

    await asyncio.gather(*(server(t, r) for t, r in by_target.items()))
    vid = None
    if mode != "preview":
        try:
            vid = await _verify(jid, mode, actor)
        except Exception:  # noqa: BLE001
            log.exception("재점검 시작 실패 %s", jid)
    async with SessionLocal() as db:
        job = await db.get(FixJob, jid)
        job.status, job.finished_at = "canceled" if jid in _stop else "done", now()
        await db.commit()
        cnt: dict[str, int] = defaultdict(int)
        for st in (await db.execute(select(FixRun.status).where(FixRun.job_id == jid))).scalars():
            cnt[st] += 1
        await audit(db, actor, "fix.finish", name, {"id": jid, "mode": mode, "verify_job": vid, **cnt})
    _stop.discard(jid)


def start(jid: int, mode: str, actor: str, compatible) -> asyncio.Task:
    t = asyncio.create_task(_execute(jid, mode, actor, compatible))
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
    return t


def stop(jid: int) -> None:
    _stop.add(jid)


async def recover() -> None:
    """매니저가 실행 중에 재시작된 작업 정리. 결과를 못 받은 서버는 실패로 두어 되돌리기를 할 수 있게 한다."""
    async with SessionLocal() as db:
        ids = list((await db.execute(select(FixJob.id).where(FixJob.status == "running"))).scalars())
        if not ids:
            return
        run_ids = select(FixRun.id).where(FixRun.job_id.in_(ids), FixRun.status == "running")
        await db.execute(update(FixResult).where(FixResult.run_id.in_(run_ids)).values(
            status="FAILED", message="매니저가 재시작되어 결과를 받지 못했습니다").execution_options(synchronize_session=False))
        await db.execute(update(FixRun).where(FixRun.job_id.in_(ids), FixRun.status == "running").values(
            status="failed", message="매니저가 재시작되어 결과를 받지 못했습니다", finished_at=now()))
        await db.execute(update(FixRun).where(FixRun.job_id.in_(ids), FixRun.status == "pending").values(
            status="canceled", message="매니저가 재시작되어 실행하지 않았습니다", finished_at=now()))
        await db.execute(update(FixJob).where(FixJob.id.in_(ids)).values(status="canceled", finished_at=now()))
        await db.commit()
