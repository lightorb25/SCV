"""자동 조치: 스크립트 조립·결과 파싱, 미리보기 → 적용 → 되돌리기 API, Windows 항목 번호 이전."""
import json
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from app.engine import fix_runner, remediate as R

PACKS = Path(__file__).resolve().parents[1] / "app" / "seed_packs"


def _run_in_new_db(tmp_path, code: str) -> None:
    """DB 주소는 import 할 때 정해지므로 새 DB 가 필요한 시험은 따로 띄운다."""
    env = {**os.environ, "HS_DATABASE_URL": f"sqlite+aiosqlite:///{tmp_path}/t.db", "PYTHONPATH": str(PACKS.parents[1])}
    r = subprocess.run([sys.executable, "-c", textwrap.dedent(code)], env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-6000:]


@pytest.mark.parametrize("key", list(R.PACK_FILES))
def test_fixes_match_check_items(key):
    items = {i["code"] for i in json.loads((PACKS / f"{key}.json").read_text(encoding="utf-8"))["items"]}
    fixes = R.fix_pack(key).fixes
    assert fixes and set(fixes) <= items
    for f in fixes.values():
        assert f.risk in R.RISKS and f.os in ("linux", "all") and f.impact and f.body.strip()
        assert R.check_params([f], {}) == {p.name: p.default for p in f.params}


@pytest.mark.parametrize("key", ["unix-server", "unix-web"])
def test_shell_syntax_and_render(key, tmp_path):
    pack = json.loads((PACKS / f"{key}.json").read_text(encoding="utf-8"))
    fixes = R.fix_pack(key).fixes
    shell, body = R.build(key, list(fixes), "preview", fix_runner.TOKEN, R.check_params(list(fixes.values()), {}), {}, pack["prelude"])
    script = fix_runner.render(shell, body, "apply", "abc123", ["UNIX-38", "x;id"])
    a, b = body.split("\n"), script.split("\n")
    assert [(x, y) for x, y in zip(a, b, strict=True) if x != y] == [
        ("FX_MODE='preview'", "FX_MODE='apply'"), (f"FX_JOB='{fix_runner.TOKEN}'", "FX_JOB='abc123'"), ("FX_OKUSE=''", "FX_OKUSE='UNIX-38'")]
    f = tmp_path / "s.sh"
    f.write_text(script, encoding="utf-8")
    assert subprocess.run(["sh", "-n", str(f)], capture_output=True).returncode == 0


def test_params_are_validated():
    f = R.get_fix("unix-server", "UNIX-02")
    for bad in ("1; rm -rf /", "8\n9", "$(id)", "7"):
        with pytest.raises(ValueError):
            R.check_params([f], {"PW_MINLEN": bad})


def test_outcome():
    ok = "@@FX@@ BEGIN A-1\n  x\n@@FX@@ RESULT A-1 CHANGED 1건 변경\n@@FX@@ END A-1\n"
    st, _, res = fix_runner.outcome("apply", ["A-1"], ok, 0, False)
    assert st == "ok" and res["A-1"].status == "CHANGED" and res["A-1"].output == "  x"
    st, msg, res = fix_runner.outcome("apply", ["A-1", "A-2"], ok + "@@FX@@ BEGIN A-2\n", None, True)
    assert st == "failed" and "시간 초과" in msg and res["A-1"].status == "CHANGED" and res["A-2"].status == "FAILED"
    st, msg, _ = fix_runner.outcome("apply", ["A-1"], "[오류] root 권한이 필요합니다\n", 1, False)
    assert (st, msg) == ("failed", "root 권한이 필요합니다")
    assert fix_runner.outcome("rollback", ["A-1"], "", 1, False)[0] == "failed"


def test_windows_codes_follow_guide():
    d = json.loads((PACKS / "windows-server.json").read_text(encoding="utf-8"))
    checks = [i for i in d["items"] if i["kind"] == "check"]
    assert [i["code"] for i in checks] == [f"WIN-{n:02d}" for n in range(1, 55)]
    for i in checks:
        assert set(re.findall(r"WIN-\d+", i["body"])) == {i["code"]}


def test_windows_renumber_keeps_results(tmp_path):
    _run_in_new_db(tmp_path, """
        import asyncio, json
        from sqlalchemy import select
        from app import seed
        from app.db import SessionLocal, init_db
        from app.models import *
        d = json.loads((seed.SEED_DIR / "windows-server.json").read_text(encoding="utf-8"))
        back = {v: k for k, v in d["code_map"].items()}
        async def main():
            await init_db()
            async with SessionLocal() as db:
                await seed.seed_packs(db)   # 새 설치: 번호가 다시 바뀌면 안 된다
                await seed.seed_packs(db)
            async with SessionLocal() as db:
                p = (await db.execute(select(CheckPack).where(CheckPack.key == "windows-server"))).scalar_one()
                items = (await db.execute(select(CheckItem).where(CheckItem.pack_id == p.id).order_by(CheckItem.seq))).scalars().all()
                assert [i.code for i in items if i.code] == [f"WIN-{n:02d}" for n in range(1, 55)]
                # 예전 버전으로 되돌려 놓기
                t = Target(name="w", platform="windows"); j = ScanJob(name="j", requested_by="m"); db.add_all([t, j]); await db.flush()
                r = ScanRun(job_id=j.id, target_id=t.id, pack_id=p.id, status="done"); db.add(r); await db.flush()
                want = {}
                for i in items:
                    i.body, i.title = seed.recode(i.body, back), seed.recode(i.title, back)
                    if i.code:
                        i.code = back.get(i.code, i.code)
                        x = ScanResult(job_id=j.id, run_id=r.id, target_id=t.id, item_id=i.id, pack_key=p.key, code=i.code,
                                       title=i.title, severity="상", status="FAIL", override_status="PASS", override_note=i.title)
                        db.add(x)
                edited = next(i for i in items if i.code == "WIN-20"); edited.revision = 2; edited.updated_by = "me"; edited.body += "rem 내가 고침\\n"
                db.add(Revision(entity="item", entity_id=edited.id, revision=1, snapshot={"code": "WIN-20", "body": "call :HDR WIN-20 x"}, changed_by="me"))
                gone = next(i for i in items if i.code == "WIN-13"); gid = gone.id
                await db.delete(gone)
                s = await db.get(Setting, seed.VERSIONS_KEY); s.value = {**s.value, "windows-server": 2}
                await db.commit(); eid = edited.id
            for _ in range(2):  # 두 번 기동해도 같아야 한다
                async with SessionLocal() as db:
                    await seed.seed_packs(db)
            async with SessionLocal() as db:
                titles = {i["code"]: i["title"] for i in d["items"]}
                got = (await db.execute(select(CheckItem).where(CheckItem.pack_id == p.id).order_by(CheckItem.seq))).scalars().all()
                assert [i.code for i in got if i.code] == [f"WIN-{n:02d}" for n in range(1, 55) if n != 10]
                assert all(i.title == titles[i.code] for i in got if i.code)
                e = await db.get(CheckItem, eid)
                assert e.code == "WIN-16" and "내가 고침" in e.body and ":HDR WIN-16" in e.body and "WIN-20" not in e.body
                rev = (await db.execute(select(Revision))).scalar_one()
                assert rev.snapshot == {"code": "WIN-16", "body": "call :HDR WIN-16 x"}
                rows = (await db.execute(select(ScanResult))).scalars().all()
                assert len(rows) == 54 and all(titles[x.code] == x.title and x.override_status == "PASS" for x in rows)
        asyncio.run(main())
    """)


def test_preview_apply_rollback_flow(tmp_path):
    _run_in_new_db(tmp_path, """
        import asyncio
        from datetime import datetime, timedelta, timezone
        import pytest
        from fastapi import HTTPException
        from sqlalchemy import select
        from starlette.requests import Request
        from app import seed, settings_store
        from app.collectors import dispatch
        from app.collectors.base import ExecError, ExecResult
        from app.db import SessionLocal, init_db
        from app.engine import fix_runner, runner
        from app.models import *
        from app.routers import fixes as F
        F._compatible = lambda t, shell: "오프라인" if t.name == "off" else None
        req = Request({"type": "http", "client": ("127.0.0.1", 1), "headers": []})
        me = User(username="m", role="master")
        ran, active, used = [], {}, set()
        async def fake(t, shell, script, enc, timeout):
            assert not active.get(t.id), "같은 서버에서 동시에 실행됨"
            active[t.id] = True
            await asyncio.sleep(0.01)
            active[t.id] = False
            mode = next(m for m in ("preview", "apply", "rollback", "") if f"FX_MODE='{m}'" in script or not m)
            if not mode:
                return ExecResult("", "", 0, 1)     # 재점검
            token = script.split("FX_JOB='")[1].split("'")[0]
            ran.append((t.name, mode, token, script))
            if mode == "rollback":
                return ExecResult("@@FX@@ BEGIN ROLLBACK\\n@@FX@@ RESULT ROLLBACK CHANGED 되돌림\\n@@FX@@ END ROLLBACK\\n", "", 0, 1)
            if mode == "apply" and t.name == "b":
                raise ExecError("연결 끊김")
            out = ""
            for c in ("UNIX-01", "UNIX-12"):
                if f"fx_run {c} " in script:
                    out += f"@@FX@@ BEGIN {c}\\n@@FX@@ RESULT {c} {'INUSE' if (t.name, c) in used and f"FX_OKUSE='{c}'" not in script else 'PLANNED' if mode == 'preview' else 'CHANGED'} 1건\\n@@FX@@ END {c}\\n"
            return ExecResult(out, "", 0, 1)
        dispatch.run = fake
        async def wait():
            while fix_runner._tasks or runner._tasks:
                await asyncio.sleep(0.02)
        async def fail_again(db):   # 재점검(빈 출력) 뒤에 다시 취약으로 나온 상황
            pk = (await db.execute(select(CheckPack.id).where(CheckPack.key == "unix-server"))).scalar_one()
            r = ScanRun(job_id=1, target_id=1, pack_id=pk, status="done"); db.add(r); await db.flush()
            db.add(ScanResult(job_id=1, run_id=r.id, target_id=1, pack_key="unix-server", code="UNIX-01", title="x", severity="상", status="FAIL"))
            await db.commit()
        async def fails(coro, code):
            with pytest.raises(HTTPException) as e:
                await coro
            assert e.value.status_code == code, e.value.detail
        async def main():
            await init_db()
            async with SessionLocal() as db:
                await settings_store.load(db); await seed.seed_packs(db)
                p = (await db.execute(select(CheckPack).where(CheckPack.key == "unix-server"))).scalar_one()
                j = ScanJob(name="j", requested_by="m"); db.add(j); ids = []
                for n in ("a", "b", "off"):
                    t = Target(name=n, os_family="linux", approved=True); db.add(t); await db.flush()
                    r = ScanRun(job_id=j.id, target_id=t.id, pack_id=p.id, status="done"); db.add(r); await db.flush()
                    for c, st, ov in (("UNIX-01", "FAIL", None), ("UNIX-12", "FAIL", "PASS" if n == "a" else None), ("UNIX-14", "FAIL", None)):
                        x = ScanResult(job_id=j.id, run_id=r.id, target_id=t.id, pack_key=p.key, code=c, title=c, severity="상", status=st, override_status=ov)
                        db.add(x); await db.flush(); ids.append(x.id)
                await db.commit()
                pl = await F.plan(F.PlanIn(result_ids=ids), me, db)
                assert {i["code"]: i["servers"] for i in pl["items"]} == {"UNIX-01": 3, "UNIX-12": 2}
                assert pl["passed"] == 1 and pl["manual"][0]["code"] == "UNIX-14" and [b["name"] for b in pl["blocked"]] == ["off"]
                keys = [i["key"] for i in pl["items"]]
                await fails(F.create_preview(F.PreviewIn(result_ids=ids, items=keys, params={"unix-server": {"TMOUT_SEC": "x;id"}}), req, me, db), 400)
                pid = (await F.create_preview(F.PreviewIn(result_ids=ids, items=keys), req, me, db))["id"]
                await fails(F.apply(pid, F.NextIn(reason="r"), req, me, db), 400)   # 실행 중
            await wait()
            async with SessionLocal() as db:
                d = await F.get_fix_job(pid, me, db)
                assert d["status"] == "done" and d["runs_count"] == {"ok": 2, "skipped": 1} and d["verify_job_id"] is None
                assert [r["eligible"] for r in d["runs"]] == [True, True, False]
                assert "fx_run UNIX-12 " not in next(s for n, _, _, s in ran if n == "a")   # 담당자가 양호로 본 항목은 뺀다
                await fails(F.apply(pid, F.NextIn(reason=" "), req, me, db), 400)
                await fails(F.rollback(pid, F.NextIn(reason="r"), req, me, db), 400)
                await fails(F.apply(pid, F.NextIn(reason="r", run_ids=[d["runs"][2]["id"]]), req, me, db), 400)
                a1 = (await F.apply(pid, F.NextIn(reason="시험 서버 먼저", run_ids=[d["runs"][0]["id"]]), req, me, db))["id"]
            await wait()
            async with SessionLocal() as db:
                await fails(F.apply(pid, F.NextIn(reason="r", run_ids=[d["runs"][0]["id"]]), req, me, db), 400)   # 두 번 적용 불가
                a2 = (await F.apply(pid, F.NextIn(reason="나머지"), req, me, db))["id"]
            await wait()
            async with SessionLocal() as db:
                x1, x2 = await F.get_fix_job(a1, me, db), await F.get_fix_job(a2, me, db)
                assert x1["runs_count"] == {"ok": 1} and x1["verify_job_id"]
                assert x2["runs_count"] == {"failed": 1} and x2["runs"][0]["eligible"]    # 연결이 끊겨도 되돌리기 가능
                pv, ap = [next(s for n, m, _, s in ran if n == "a" and m == q) for q in ("preview", "apply")]
                assert sum(x != y for x, y in zip(pv.split("\\n"), ap.split("\\n"), strict=True)) == 1   # 모드만 다름
                rb = (await F.rollback(a2, F.NextIn(reason="복구"), req, me, db))["id"]
            await wait()
            async with SessionLocal() as db:
                y = await F.get_fix_job(rb, me, db)
                assert y["runs_count"] == {"ok": 1} and y["verify_job_id"]
                assert len({t for n, _, t, _ in ran if n == "b"}) == 1
                await fails(F.rollback(a2, F.NextIn(reason="복구"), req, me, db), 400)
                det = await F.get_run(y["runs"][0]["id"], me, db); assert "FX_MODE='rollback'" in det["script"]
                job = await db.get(FixJob, pid); job.finished_at = datetime.now(timezone.utc) - timedelta(hours=25)
                for r in (await db.execute(select(FixRun).where(FixRun.source_run_id.is_not(None)))).scalars():
                    for x in (await db.execute(select(FixResult).where(FixResult.run_id == r.id))).scalars(): await db.delete(x)
                    await db.delete(r)
                await db.commit()
                await fails(F.apply(pid, F.NextIn(reason="r"), req, me, db), 400)   # 24시간 지남
                # 사용 여부 확인: 정하기 전에는 그대로 두고, 사용 안 함으로 확인한 항목만 조치
                used.add(("a", "UNIX-01"))
                await fail_again(db)
                p2 = (await F.create_preview(F.PreviewIn(result_ids=ids, items=["unix-server/UNIX-01"]), req, me, db))["id"]
            await wait()
            async with SessionLocal() as db:
                d2 = await F.get_fix_job(p2, me, db); ra = next(r for r in d2["runs"] if r["target_name"] == "a")
                assert ra["undecided"] == 1 and not ra["eligible"]
                [u] = await F.usage(p2, me, db)
                await fails(F.decide(p2, F.DecideIn(ids=[u["id"]], decision="x"), req, me, db), 400)
                await fails(F.decide(p2, F.DecideIn(ids=[u["id"], 1], decision="fix"), req, me, db), 400)
                await F.decide(p2, F.DecideIn(ids=[u["id"]], decision="keep"), req, me, db)
                await fails(F.apply(p2, F.NextIn(reason="r", run_ids=[ra["id"]]), req, me, db), 400)
                await F.decide(p2, F.DecideIn(ids=[u["id"]], decision="fix"), req, me, db)
                a3 = (await F.apply(p2, F.NextIn(reason="r", run_ids=[ra["id"]]), req, me, db))["id"]
            await wait()
            async with SessionLocal() as db:
                x3 = await F.get_fix_job(a3, me, db)
                assert x3["items_count"] == {"CHANGED": 1} and "FX_OKUSE='UNIX-01'" in ran[-1][3]
                assert (await F.usage(p2, me, db))[0]["locked"]
                await fails(F.decide(p2, F.DecideIn(ids=[u["id"]], decision="keep"), req, me, db), 400)
                # 나중에 적용한 것부터 되돌린다
                await fail_again(db)
                p3 = (await F.create_preview(F.PreviewIn(result_ids=ids, items=["unix-server/UNIX-01"]), req, me, db))["id"]
            await wait(); used.clear()
            async with SessionLocal() as db:
                [u] = await F.usage(p3, me, db); await F.decide(p3, F.DecideIn(ids=[u["id"]], decision="fix"), req, me, db)
                r3 = next(r for r in (await F.get_fix_job(p3, me, db))["runs"] if r["target_name"] == "a")
                a4 = (await F.apply(p3, F.NextIn(reason="r", run_ids=[r3["id"]]), req, me, db))["id"]
            await wait()
            async with SessionLocal() as db:
                assert (await F.get_fix_job(a3, me, db))["runs"][0]["later"] == a4
                await fails(F.rollback(a3, F.NextIn(reason="r"), req, me, db), 400)
                await F.rollback(a4, F.NextIn(reason="r"), req, me, db)
            await wait()
            async with SessionLocal() as db:
                await F.rollback(a3, F.NextIn(reason="r"), req, me, db)
            await wait()
            async with SessionLocal() as db:
                job = await db.get(FixJob, pid)
                # 재시작 정리
                job.status = "running"; run = (await db.execute(select(FixRun).where(FixRun.job_id == pid))).scalars().first(); run.status = "running"
                await db.commit()
            await fix_runner.recover()
            async with SessionLocal() as db:
                assert (await db.get(FixJob, pid)).status == "canceled" and (await db.get(FixRun, run.id)).status == "failed"
        asyncio.run(main())
    """)


def test_api_is_master_only():
    from app.routers import fixes
    for r in fixes.router.routes:
        assert any(d.call is fixes.master for d in r.dependant.dependencies), r.path
