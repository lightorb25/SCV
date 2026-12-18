"""점검 팩/항목 편집, 변경 이력, 가져오기/내보내기, 프로필."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from ..audit import audit
from ..collectors.base import ExecError
from ..db import get_db
from ..deps import client_ip, current_user, require
from ..engine.assemble import extract_variables
from ..engine.judge import JUDGE_TYPES
from ..engine.runner import build_script, test_item
from ..models import CheckItem, CheckPack, Profile, Revision, Target, User
from ..seed import export_pack, import_pack
from .targets import get_target

router = APIRouter(prefix="/api", tags=["packs"])
admin = require("master")  # 점검 항목·프로필 관리는 master 전용 (사용자 결정)

PACK_FIELDS = ("name", "description", "os_match", "timeout", "prelude", "adapter", "subroutines", "variables",
               "enabled", "encoding")
ITEM_FIELDS = ("code", "title", "category", "severity", "note", "description", "remediation", "body",
               "judge_type", "judge_expr", "enabled", "kind")


def pack_out(p: CheckPack, full: bool = False) -> dict:
    d = {"id": p.id, "key": p.key, "name": p.name, "description": p.description, "platform": p.platform,
         "shell": p.shell, "encoding": p.encoding, "os_match": p.os_match, "timeout": p.timeout,
         "enabled": p.enabled, "revision": p.revision, "updated_by": p.updated_by, "updated_at": p.updated_at,
         "variables": p.variables or {},
         "item_count": sum(1 for i in p.items if i.kind == "check"),
         "enabled_count": sum(1 for i in p.items if i.kind == "check" and i.enabled)}
    if full:
        d.update(prelude=p.prelude, adapter=p.adapter, subroutines=p.subroutines,
                 detected_variables=extract_variables(p.shell, p.prelude),
                 items=[item_out(i, False) for i in p.items])
    return d


def item_out(i: CheckItem, body: bool = True) -> dict:
    d = {"id": i.id, "pack_id": i.pack_id, "seq": i.seq, "kind": i.kind, "code": i.code, "title": i.title,
         "category": i.category, "severity": i.severity, "note": i.note, "judge_type": i.judge_type,
         "enabled": i.enabled, "revision": i.revision, "updated_by": i.updated_by, "updated_at": i.updated_at}
    if body:
        d.update(body=i.body, description=i.description, remediation=i.remediation, judge_expr=i.judge_expr)
    return d


async def load_pack(db: AsyncSession, pid: int) -> CheckPack:
    p = (await db.execute(select(CheckPack).options(selectinload(CheckPack.items))
                          .where(CheckPack.id == pid))).scalar_one_or_none()
    if not p:
        raise HTTPException(404, "팩을 찾을 수 없습니다")
    return p


async def snapshot(db: AsyncSession, entity: str, obj, fields, by: str) -> None:
    db.add(Revision(entity=entity, entity_id=obj.id, revision=obj.revision,
                    snapshot={f: getattr(obj, f) for f in fields}, changed_by=by))


@router.get("/judge-types")
async def judge_types(_: User = Depends(current_user)):
    return JUDGE_TYPES


@router.get("/judge-rules")
async def judge_rules(_: User = Depends(current_user)):
    """네트워크 장비 내장 판정 규칙 이름 목록 (judge_type=builtin 의 judge_expr)."""
    from ..engine.netrules import rule_names
    return rule_names()


@router.get("/packs")
async def list_packs(_: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(CheckPack).options(selectinload(CheckPack.items)).order_by(CheckPack.id))).scalars()
    return [pack_out(p) for p in rows]


@router.get("/packs/{pid}")
async def get_pack(pid: int, _: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return pack_out(await load_pack(db, pid), True)


@router.patch("/packs/{pid}")
async def update_pack(pid: int, body: dict, request: Request, me: User = Depends(admin),
                      db: AsyncSession = Depends(get_db)):
    p = await load_pack(db, pid)
    await snapshot(db, "pack", p, PACK_FIELDS, me.username)
    changed = []
    for f in PACK_FIELDS:
        if f in body and body[f] != getattr(p, f):
            setattr(p, f, body[f])
            changed.append(f)
    if changed:
        p.revision += 1
        p.updated_by = me.username
    await db.commit()
    await audit(db, me.username, "pack.update", p.key, {"fields": changed, "revision": p.revision}, client_ip(request))
    return pack_out(await load_pack(db, pid), True)


@router.get("/packs/{pid}/script")
async def preview_script(pid: int, _: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    """조립된 실행 스크립트 미리보기/다운로드 (수동 실행용으로도 사용 가능)."""
    p = await load_pack(db, pid)
    script, _items = build_script(p)
    ext = {"sh": "sh", "cmd": "bat", "powershell": "ps1", "cli": "txt"}[p.shell]
    return Response(script, media_type="text/plain; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{p.key}.{ext}"'})


@router.get("/packs/{pid}/export")
async def export(pid: int, _: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    p = await load_pack(db, pid)
    return Response(json.dumps(export_pack(p), ensure_ascii=False, indent=1), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{p.key}.json"'})


@router.post("/packs/import")
async def import_(request: Request, file: UploadFile = File(...), me: User = Depends(require("master")),
                  db: AsyncSession = Depends(get_db)):
    try:
        d = json.loads((await file.read()).decode("utf-8"))
        assert d["key"] and d["platform"] in ("unix", "windows", "network") and d["shell"] in ("sh", "cmd", "powershell", "cli")
    except Exception:
        raise HTTPException(400, "팩 파일 형식이 올바르지 않습니다")
    exists = (await db.execute(select(CheckPack).where(CheckPack.key == d["key"]))).scalar_one_or_none()
    if exists:
        d["key"] = f"{d['key']}-{(await db.execute(select(func.count()).select_from(CheckPack))).scalar() + 1}"
    p = await import_pack(db, d, me.username)
    await db.commit()
    await audit(db, me.username, "pack.import", p.key, {"items": len(d.get("items", []))}, client_ip(request))
    return pack_out(await load_pack(db, p.id))


@router.delete("/packs/{pid}")
async def delete_pack(pid: int, request: Request, me: User = Depends(require("master")),
                      db: AsyncSession = Depends(get_db)):
    p = await load_pack(db, pid)
    await db.delete(p)
    await db.commit()
    await audit(db, me.username, "pack.delete", p.key, {}, client_ip(request))
    return {"ok": True}


# ------------------------------------------------------------ 항목
@router.get("/items/{iid}")
async def get_item(iid: int, _: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    i = await db.get(CheckItem, iid)
    if not i:
        raise HTTPException(404)
    return item_out(i)


@router.post("/packs/{pid}/items")
async def create_item(pid: int, body: dict, request: Request, me: User = Depends(admin),
                      db: AsyncSession = Depends(get_db)):
    p = await load_pack(db, pid)
    after = body.pop("after_seq", None)  # 이 seq 뒤에 삽입 (없으면 맨 끝)
    ordered = sorted(p.items, key=lambda x: x.seq)
    new_after = None
    for n, it in enumerate(ordered):  # 순서 재부여 후 사이에 삽입
        if it.seq == after:
            new_after = (n + 1) * 100
        it.seq = (n + 1) * 100
    await db.flush()
    seq = (new_after + 50) if new_after is not None else (len(ordered) + 1) * 100
    i = CheckItem(pack_id=p.id, seq=seq, updated_by=me.username,
                  **{f: body[f] for f in ITEM_FIELDS if f in body})
    if not i.code and i.kind == "check":
        raise HTTPException(400, "항목 코드를 입력하세요")
    db.add(i)
    await db.commit()
    await audit(db, me.username, "item.create", f"{p.key}/{i.code}", {}, client_ip(request))
    return item_out(i)


@router.patch("/items/{iid}")
async def update_item(iid: int, body: dict, request: Request, me: User = Depends(admin),
                      db: AsyncSession = Depends(get_db)):
    i = await db.get(CheckItem, iid)
    if not i:
        raise HTTPException(404)
    await snapshot(db, "item", i, ITEM_FIELDS, me.username)
    changed = []
    for f in ITEM_FIELDS:
        if f in body and body[f] != getattr(i, f):
            setattr(i, f, body[f])
            changed.append(f)
    if changed:
        i.revision += 1
        i.updated_by = me.username
    await db.commit()
    await audit(db, me.username, "item.update", i.code or i.title, {"fields": changed, "revision": i.revision},
                client_ip(request))
    return item_out(i)


@router.delete("/items/{iid}")
async def delete_item(iid: int, request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    i = await db.get(CheckItem, iid)
    if not i:
        raise HTTPException(404)
    await snapshot(db, "item", i, ITEM_FIELDS, me.username)
    await db.delete(i)
    await db.commit()
    await audit(db, me.username, "item.delete", i.code or i.title, {}, client_ip(request))
    return {"ok": True}


@router.get("/revisions/{entity}/{eid}")
async def revisions(entity: str, eid: int, _: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Revision).where(Revision.entity == entity, Revision.entity_id == eid)
                             .order_by(Revision.id.desc()).limit(50))).scalars()
    return [{"id": r.id, "revision": r.revision, "snapshot": r.snapshot, "changed_by": r.changed_by,
             "changed_at": r.changed_at} for r in rows]


class TestIn(BaseModel):
    target_id: int


@router.post("/items/{iid}/test")
async def run_test(iid: int, body: TestIn, request: Request, me: User = Depends(admin),
                   db: AsyncSession = Depends(get_db)):
    i = await db.get(CheckItem, iid)
    if not i:
        raise HTTPException(404)
    p = await load_pack(db, i.pack_id)
    t = await get_target(db, body.target_id, me)
    await audit(db, me.username, "item.test", f"{i.code} @ {t.name}", {}, client_ip(request))
    try:
        return await test_item(t, p, i.id)
    except ExecError as e:
        raise HTTPException(400, str(e))


# ------------------------------------------------------------ 프로필
class ProfileIn(BaseModel):
    name: str
    description: str = ""
    pack_ids: list[int] = []
    excluded_item_ids: list[int] = []


def prof_out(p: Profile) -> dict:
    return {"id": p.id, "name": p.name, "description": p.description, "pack_ids": p.pack_ids or [],
            "excluded_item_ids": p.excluded_item_ids or []}


@router.get("/profiles")
async def list_profiles(_: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return [prof_out(p) for p in (await db.execute(select(Profile).order_by(Profile.id))).scalars()]


@router.post("/profiles")
async def create_profile(body: ProfileIn, request: Request, me: User = Depends(admin),
                         db: AsyncSession = Depends(get_db)):
    p = Profile(**body.model_dump())
    db.add(p)
    await db.commit()
    await audit(db, me.username, "profile.create", p.name, {}, client_ip(request))
    return prof_out(p)


@router.put("/profiles/{pid}")
async def update_profile(pid: int, body: ProfileIn, request: Request, me: User = Depends(admin),
                         db: AsyncSession = Depends(get_db)):
    p = await db.get(Profile, pid)
    if not p:
        raise HTTPException(404)
    for k, v in body.model_dump().items():
        setattr(p, k, v)
    await db.commit()
    await audit(db, me.username, "profile.update", p.name, {}, client_ip(request))
    return prof_out(p)


@router.delete("/profiles/{pid}")
async def delete_profile(pid: int, request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    p = await db.get(Profile, pid)
    if not p:
        raise HTTPException(404)
    await db.delete(p)
    await db.commit()
    await audit(db, me.username, "profile.delete", p.name, {}, client_ip(request))
    return {"ok": True}
