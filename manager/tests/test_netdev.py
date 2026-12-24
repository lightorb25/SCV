"""네트워크 장비 점검: 가상 Cisco IOS 장비에 SSH/Telnet 으로 접속해 팩 전체를 실행하고 판정을 확인."""
import asyncio
import json
import os
import tempfile
from pathlib import Path

os.environ.setdefault("HS_DATABASE_URL", f"sqlite+aiosqlite:///{tempfile.mkdtemp()}/t.db")

import pytest  # noqa: E402

from app.collectors import netcli  # noqa: E402
from app.db import SessionLocal, init_db  # noqa: E402
from app.engine.assemble import PackItem, PackScript, assemble  # noqa: E402
from app.engine.netrules import cisco_ios, run_rule  # noqa: E402
from app.engine.runner import interpret  # noqa: E402
from app.models import CheckItem, Credential, Target  # noqa: E402
from app.security import encrypt, load_secrets  # noqa: E402

from .fake_ios import STRONG_CONFIG, WEAK_CONFIG, Device, start_ssh, start_telnet  # noqa: E402

PACK = json.loads((Path(__file__).resolve().parents[1] / "app/seed_packs/network-cisco-ios.json").read_text("utf-8"))


def _items():
    return [CheckItem(id=i, code=d["code"], title=d["title"], kind="check", body=d["body"], judge_type=d["judge_type"],
                      judge_expr=d["judge_expr"], enabled=True) for i, d in enumerate(PACK["items"], 1)]


def _script():
    ps = PackScript("cli", PACK["prelude"], "", "", [PackItem("check", d["code"], d["body"], d["judge_type"],
                                                              d["judge_expr"]) for d in PACK["items"]])
    return assemble(ps)


def test_pack_shape():
    codes = [i["code"] for i in PACK["items"]]
    assert codes == [f"NW-{n:02d}" for n in range(1, 39)]
    assert PACK["platform"] == "network" and PACK["shell"] == "cli"
    s = _script()
    setup, items = netcli.parse_plan(s)
    assert setup == [] and len(items) == 38 and items[0][1][0].startswith("show running-config")


def test_type7_and_rule_errors():
    assert cisco_ios.decode7("0822455D0A16") == "cisco"
    st, det = run_rule("ios.n01", "### show running-config\n% Invalid input detected at '^' marker.", 1)
    assert st == "MANUAL"
    assert run_rule("ios.nope", "", 0)[0] == "ERROR"


async def _setup_db(port, proto, become="enable"):
    await init_db()
    async with SessionLocal() as db:
        await load_secrets(db)
        c = Credential(name=f"c-{proto}-{port}", kind="ssh_password", username="netadmin", secret_enc=encrypt("Login#Pw1"),
                       become=become, become_secret_enc=encrypt("En@ble99"))
        db.add(c)
        await db.flush()
        t = Target(name=f"r-{port}", ip="127.0.0.1", port=port, connection="network", platform="network",
                   os_family="cisco_ios", net_proto=proto, credential_id=c.id, approved=True)
        db.add(t)
        await db.commit()
        return t


async def _scan(config, proto):
    dev = Device(config, "R1")
    start = start_ssh if proto == "ssh" else start_telnet
    server, port = await start(dev, "netadmin", "Login#Pw1", "En@ble99")
    try:
        t = await _setup_db(port, proto)
        res = await netcli.run(t, "cli", _script(), "utf8", 120)
        dev.scan_commands = list(dev.commands)
        info = await netcli.probe(t)
    finally:
        server.close()
    assert not res.timed_out, res.stderr
    out = {r["item"].code: (r["status"], r["detail"]) for r in interpret(_items(), res.stdout)}
    return out, dev, res, info


WEAK_EXPECT = {"NW-01": "FAIL", "NW-02": "FAIL", "NW-03": "FAIL", "NW-04": "FAIL", "NW-05": "FAIL", "NW-06": "FAIL",
               "NW-07": "FAIL", "NW-22": "FAIL",
               "NW-08": "FAIL", "NW-09": "FAIL", "NW-10": "FAIL", "NW-11": "FAIL", "NW-12": "MANUAL", "NW-13": "FAIL",
               "NW-15": "FAIL", "NW-16": "PASS", "NW-17": "MANUAL", "NW-18": "FAIL", "NW-19": "FAIL", "NW-20": "FAIL",
               "NW-21": "PASS", "NW-24": "FAIL", "NW-25": "FAIL", "NW-26": "FAIL", "NW-27": "FAIL", "NW-28": "FAIL",
               "NW-29": "FAIL", "NW-30": "FAIL", "NW-31": "FAIL", "NW-32": "FAIL", "NW-33": "FAIL", "NW-34": "FAIL",
               "NW-36": "FAIL", "NW-37": "FAIL", "NW-38": "PASS"}


@pytest.mark.parametrize("proto", ["ssh", "telnet"])
def test_weak_device(proto):
    out, dev, res, info = asyncio.run(_scan(WEAK_CONFIG, proto))
    assert "terminal length 0" in dev.commands and dev.priv, res.stderr
    # 같은 명령은 한 번만 실행
    assert len(dev.scan_commands) == len(set(dev.scan_commands))
    bad = {k: (out[k], v) for k, v in WEAK_EXPECT.items() if out[k][0] != v}
    assert not bad, bad
    assert info["os_family"] == "cisco_ios" and info["os_version"].startswith("15.2") and info["hostname"] == "R1"


def test_strong_device():
    out, dev, res, _ = asyncio.run(_scan(STRONG_CONFIG, "ssh"))
    fails = {k: v for k, v in out.items() if v[0] in ("FAIL", "ERROR")}
    assert not fails, fails
    assert out["NW-12"][0] == "MANUAL" and out["NW-14"][0] == "MANUAL"


def test_paging_without_terminal_length():
    """terminal length 0 이 먹지 않는 장비(--More--)도 끝까지 읽는다."""
    async def go():
        dev = Device(WEAK_CONFIG, "R1")
        orig = dev.run

        def run(cmd):
            if cmd.startswith("terminal length"):
                dev.commands.append(cmd)
                return ""  # 페이징 유지
            return orig(cmd)
        dev.run = run
        server, port = await start_ssh(dev, "netadmin", "Login#Pw1", "En@ble99")
        try:
            t = await _setup_db(port, "ssh")
            s = await netcli.open_session(t, (await _cred(t)), 30)
            out = await s.cmd("show logging")
            s.close()
        finally:
            server.close()
        return out
    out = asyncio.run(go())
    assert "*log line 59" in out and "More" not in out


async def _cred(t):
    async with SessionLocal() as db:
        return await db.get(Credential, t.credential_id)


def test_seed_and_full_job():
    """기존 설치(네트워크 팩 없음)에 새 팩이 한 번만 추가되고, 점검 작업 전체 경로(저장·가림)가 동작."""
    from sqlalchemy import delete, select
    from sqlalchemy.orm import selectinload

    from app.engine import runner
    from app.models import CheckPack, Profile, ScanResult, ScanRun, Setting
    from app.seed import SEEDED_KEY, seed_packs

    async def go():
        await init_db()
        async with SessionLocal() as db:
            await load_secrets(db)
            await seed_packs(db)
            # 옛 버전 설치 흉내: 네트워크 팩·기록 지우기
            await db.execute(delete(CheckPack).where(CheckPack.platform == "network"))
            await db.execute(delete(Profile).where(Profile.name == "네트워크 장비 점검"))
            await db.execute(delete(Setting).where(Setting.key == SEEDED_KEY))
            await db.commit()
        for _ in range(2):
            async with SessionLocal() as db:
                await seed_packs(db)
        async with SessionLocal() as db:
            packs = (await db.execute(select(CheckPack).where(CheckPack.platform == "network"))).scalars().all()
            assert len(packs) == 1
            prof = (await db.execute(select(Profile).where(Profile.name == "네트워크 장비 점검"))).scalar_one()
            full = (await db.execute(select(Profile).where(Profile.name.like("전체 점검%")))).scalars().first()
            assert packs[0].id in prof.pack_ids and full.pack_ids.count(packs[0].id) == 1
            pid = packs[0].id
        dev = Device(WEAK_CONFIG, "R1")
        server, port = await start_ssh(dev, "netadmin", "Login#Pw1", "En@ble99")
        try:
            t = await _setup_db(port, "ssh")
            jid = await runner.create_job("net", [t.id], [pid], None, "tester")
            await runner._tasks[jid]
        finally:
            server.close()
        async with SessionLocal() as db:
            run = (await db.execute(select(ScanRun).where(ScanRun.job_id == jid))).scalar_one()
            assert run.status == "done", run.error
            assert "cisco" not in run.stdout and "public" not in run.stdout  # 가림
            rs = {r.code: r for r in (await db.execute(select(ScanResult).where(ScanResult.job_id == jid))).scalars()}
            assert len(rs) == 38 and rs["NW-18"].status == "FAIL" and "public" not in rs["NW-18"].evidence
    asyncio.run(go())


def test_guide_rules():
    """KISA 기반 NETWORK 가이드 v1.0 기준 판정 (NW-01/02/05/07/08/22/30)."""
    r = run_rule
    # NW-01: 라인 no login / login 미설정
    assert r("ios.n01", "### c\nenable secret 9 $9$x\nline vty 0 4\n no login", 0)[0] == "FAIL"
    assert r("ios.n01", "### c\nenable secret 9 $9$x\nline con 0\n exec-timeout 5 0\nline vty 0 4\n login local", 0)[0] == "FAIL"
    assert r("ios.n01", "### c\nenable secret 9 $9$x\naaa new-model\nline con 0\nline vty 0 4", 0)[0] == "PASS"
    # NW-02: 3종 8자 또는 2종 10자
    assert r("ios.n02", "### c\nusername a secret 0 abcdefghi1", 0)[0] == "PASS"   # 2종 10자
    assert r("ios.n02", "### c\nusername a secret 0 abcdefgh1", 0)[0] == "FAIL"    # 2종 9자
    assert r("ios.n02", "### c\nusername a secret 0 Abcdef1!", 0)[0] == "PASS"     # 4종 8자
    assert r("ios.n02", "### c\nenable secret 9 $9$x", 0)[0] == "MANUAL"
    cc = ("### c\nenable secret 9 $9$x\naaa common-criteria policy P\n min-length 8\n upper-case 1\n lower-case 1\n"
          " numeric-count 1")
    assert r("ios.n02", cc, 0)[0] == "PASS"
    # NW-03: service password-encryption 없이도 secret 이면 양호
    assert r("ios.n03", "### c\nenable secret 9 $9$x\nusername a secret 9 $9$y", 0)[0] == "PASS"
    # NW-05: 관리자 1명은 해당 없음, 레벨 15 명령 확인
    assert r("ios.n05", "### c\nusername a privilege 15 secret 9 x", 0)[0] == "NA"
    st, det = r("ios.n05", "### c\nusername a privilege 15 secret 9 x\nusername b privilege 1 secret 9 y", 0)
    assert st == "FAIL" and "show logging" in det
    # NW-07: 미설정은 취약, default10 인자로 기본값 인정
    assert r("ios.n07:10", "### c\nline vty 0 4\n login", 0)[0] == "FAIL"
    assert r("ios.n07:10:default10", "### c\nline vty 0 4\n login", 0)[0] == "PASS"
    # NW-08: SSH v1 허용은 취약
    vty = "### a\nline vty 0 4\n transport input ssh\n### b\nSSH Enabled - version 1.99"
    assert r("ios.n08", vty, 0)[0] == "FAIL"
    assert r("ios.n08", vty.replace("1.99", "2.0"), 0)[0] == "PASS"
    # NW-22: 차단 ACL 이 인터페이스에 적용돼야 양호
    acl = "\n".join(f"access-list 101 deny ip {n} 0.0.0.255 any" for n in cisco_ios.BOGONS)
    assert r("ios.n22", f"### c\n{acl}\ninterface Gi0/0\n ip access-group 101 in", 0)[0] == "PASS"
    assert r("ios.n22", f"### c\n{acl}\ninterface Gi0/0", 0)[0] == "FAIL"
    named = "ip access-list extended ANTI\n deny ip 10.0.0.0 0.255.255.255 any\n deny ip 127.0.0.0 0.255.255.255 any\n" \
            " deny ip 172.16.0.0 0.15.255.255 any\n deny ip 192.168.0.0 0.0.255.255 any\n permit ip any any"
    assert r("ios.n22", f"### c\n{named}\ninterface Gi0/0\n ip access-group ANTI in", 0)[0] == "PASS"
    assert r("ios.n22", "### c\ninterface Gi0/0", 0)[0] == "FAIL"
    # NW-30: LLDP 사용 중이면 수동점검
    assert r("ios.n30", "### c\nno cdp run\nlldp run", 0)[0] == "MANUAL"
    assert r("ios.n30", "### c\nno cdp run", 0)[0] == "PASS"


def test_upgrade_old_pack():
    """이전 버전(N-xx, KISA 기준) 팩이 깔린 설치: 손대지 않은 항목은 새 내용, 사용자가 고친 항목은 코드만 변경."""
    from sqlalchemy import delete, select
    from sqlalchemy.orm import selectinload

    from app.models import CheckPack, Setting
    from app.seed import VERSIONS_KEY, import_pack, upgrade_seeded_packs

    old = json.loads(json.dumps(PACK))
    old.pop("seed_version", None)
    for it in old["items"]:
        it["code"] = it["code"].replace("NW-", "N-")
        it["description"] = "옛 기준"
        it["judge_expr"] = it["judge_expr"].replace("ios.n07:10", "ios.n07:10:default10")

    async def go():
        await init_db()
        async with SessionLocal() as db:
            old_ids = select(CheckPack.id).where(CheckPack.key == PACK["key"])
            await db.execute(delete(CheckItem).where(CheckItem.pack_id.in_(old_ids)))  # sqlite 는 FK cascade 없음
            await db.execute(delete(CheckPack).where(CheckPack.key == PACK["key"]))
            await db.execute(delete(Setting).where(Setting.key == VERSIONS_KEY))
            await db.commit()
            p = await import_pack(db, old, "system")
            await db.flush()
            await db.refresh(p, ["items"])
            p.items[1].description, p.items[1].revision, p.items[1].updated_by = "내가 고침", 2, "admin"
            await db.commit()
            ids = [i.id for i in p.items]
        for _ in range(2):
            async with SessionLocal() as db:
                await upgrade_seeded_packs(db)
        async with SessionLocal() as db:
            p = (await db.execute(select(CheckPack).where(CheckPack.key == PACK["key"])
                                  .options(selectinload(CheckPack.items)))).scalar_one()
            its = list(p.items)
            assert [i.id for i in its] == ids
            assert [i.code for i in its] == [f"NW-{n:02d}" for n in range(1, 39)]
            assert its[0].description != "옛 기준" and its[1].description == "내가 고침"
            assert its[6].judge_expr == "ios.n07:10"
            assert (await db.get(Setting, VERSIONS_KEY)).value[PACK["key"]] == PACK["seed_version"]
    asyncio.run(go())
