"""첫 기동 시 기존 점검 스크립트에서 변환한 팩을 등록."""
from __future__ import annotations

import json
import logging
from pathlib import Path

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import CheckItem, CheckPack, Profile, Setting

SEED_DIR = Path(__file__).parent / "seed_packs"
ORIGINAL_KEYS = ["unix-server", "windows-server", "unix-web", "windows-web"]  # 첫 버전에 들어 있던 팩
SEEDED_KEY = "seeded_pack_keys"  # 한 번 등록한 기본 팩 (사용자가 지운 팩을 다시 만들지 않기 위해)
NET_PROFILE = "네트워크 장비 점검"
NET_PROFILE_DESC = "네트워크 장비(라우터·스위치) 점검 - KISA 기반시설 가이드 기반 NETWORK 점검 가이드 v1.0 NW-01~NW-38"
VERSIONS_KEY = "seeded_pack_versions"  # 기본 팩별 마지막으로 반영한 seed_version


async def _mark_seeded(db: AsyncSession, keys: list[str]) -> None:
    row = await db.get(Setting, SEEDED_KEY)
    if row is None:
        db.add(Setting(key=SEEDED_KEY, value=sorted(set(keys))))
    else:
        row.value = sorted(set(row.value or []) | set(keys))
    await db.commit()


async def seed_new_packs(db: AsyncSession) -> None:
    """업데이트로 새로 추가된 기본 팩(예: 네트워크 장비)을 기존 설치에도 한 번만 등록."""
    row = await db.get(Setting, SEEDED_KEY)
    seeded = set(row.value or []) if row else set(ORIGINAL_KEYS)
    have = {p.key for p in (await db.execute(select(CheckPack))).scalars()}
    added = []
    for f in sorted(SEED_DIR.glob("*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        if d["key"] in seeded or d["key"] in have:
            continue
        p = await import_pack(db, d, "system")
        await db.flush()
        added.append(p)
    if added:
        net = [p.id for p in added if p.platform == "network"]
        if net and not (await db.execute(select(Profile).where(Profile.name == NET_PROFILE))).scalar_one_or_none():
            db.add(Profile(name=NET_PROFILE, description=NET_PROFILE_DESC,
                           pack_ids=net))
        full = (await db.execute(select(Profile).where(Profile.name.like("전체 점검%")))).scalars().first()
        if full:
            full.pack_ids = list(full.pack_ids or []) + [p.id for p in added]
        await db.commit()
    await _mark_seeded(db, list(seeded | have | {p.key for p in added}))


async def seed_packs(db: AsyncSession) -> None:
    if (await db.execute(select(func.count()).select_from(CheckPack))).scalar():
        await seed_new_packs(db)
        await upgrade_seeded_packs(db)
        return
    ids = {}
    for f in sorted(SEED_DIR.glob("*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        await import_pack(db, d, "system")
        ids[d["key"]] = True
    await db.commit()
    packs = {p.key: p.id for p in (await db.execute(select(CheckPack))).scalars()}
    db.add(Profile(name="전체 점검 (서버+웹)", description="모든 팩 실행 (OS에 맞는 팩 자동 선택)",
                   pack_ids=list(packs.values())))
    db.add(Profile(name="서버 점검", description="UNIX/LINUX, Windows 서버 점검",
                   pack_ids=[packs[k] for k in ("unix-server", "windows-server") if k in packs]))
    net = [p.id for p in (await db.execute(select(CheckPack).where(CheckPack.platform == "network"))).scalars()]
    if net:
        db.add(Profile(name=NET_PROFILE, description=NET_PROFILE_DESC,
                       pack_ids=net))
    await db.commit()
    await _mark_seeded(db, list(packs))
    await upgrade_seeded_packs(db)


_ITEM_FIELDS = ("kind", "code", "title", "severity", "note", "category", "description", "remediation", "body",
                "judge_type", "judge_expr", "enabled")
_PACK_FIELDS = ("name", "description", "os_match", "timeout", "prelude", "adapter", "subroutines")


async def upgrade_seeded_packs(db: AsyncSession) -> None:
    """기본 팩 JSON 의 seed_version 이 올라가면 기존 설치에도 새 내용을 반영.

    사용자가 고치지 않은 팩·항목(revision 1, updated_by system)만 덮어쓴다. 사용자가 고친 항목은
    내용을 그대로 두고 항목 코드만 새 코드로 맞춘다 (가이드 개정으로 코드 체계가 바뀐 경우).
    항목 id 를 유지해서 이전 점검 결과와 프로필 연결이 끊기지 않는다.
    """
    from sqlalchemy.orm import selectinload
    log = logging.getLogger("seed")
    row = await db.get(Setting, VERSIONS_KEY)
    done = dict(row.value or {}) if row else {}
    changed = False
    for f in sorted(SEED_DIR.glob("*.json")):
        d = json.loads(f.read_text(encoding="utf-8"))
        ver = int(d.get("seed_version", 1))
        if ver <= int(done.get(d["key"], 1)):
            continue
        pack = (await db.execute(select(CheckPack).where(CheckPack.key == d["key"])
                                 .options(selectinload(CheckPack.items)))).scalar_one_or_none()
        if pack is None:
            continue
        if pack.revision == 1 and pack.updated_by == "system":
            for k in _PACK_FIELDS:
                if k in d:
                    setattr(pack, k, d[k])
        items = list(pack.items)
        kept = 0
        for i, it in enumerate(d.get("items", [])):
            if i < len(items):
                cur = items[i]
                if cur.revision == 1 and cur.updated_by == "system":
                    for k in _ITEM_FIELDS:
                        if k in it:
                            setattr(cur, k, it[k])
                else:
                    cur.code = it.get("code", cur.code)
                    kept += 1
            else:
                pack.items.append(CheckItem(seq=(i + 1) * 10, updated_by="system",
                                            **{k: it[k] for k in _ITEM_FIELDS if k in it}))
        if pack.platform == "network":
            prof = (await db.execute(select(Profile).where(Profile.name == NET_PROFILE))).scalar_one_or_none()
            if prof and prof.description != NET_PROFILE_DESC and any(t in (prof.description or "") for t in ("N-01~N-38", "NW-01~NW-38")):
                prof.description = NET_PROFILE_DESC
        done[d["key"]] = ver
        changed = True
        log.info("기본 팩 %s 을 버전 %s 로 갱신 (사용자가 고친 항목 %s개는 코드만 변경)", d["key"], ver, kept)
    if changed:
        if row is None:
            db.add(Setting(key=VERSIONS_KEY, value=done))
        else:
            row.value = done
        await db.commit()


async def import_pack(db: AsyncSession, d: dict, by: str) -> CheckPack:
    from .engine.assemble import extract_variables
    pack = CheckPack(key=d["key"], name=d["name"], description=d.get("description", ""), platform=d["platform"],
                     shell=d["shell"], encoding=d.get("encoding", "utf8"), os_match=d.get("os_match", ""),
                     timeout=d.get("timeout", 1800), prelude=d.get("prelude", ""), adapter=d.get("adapter", ""),
                     subroutines=d.get("subroutines", ""),
                     variables=d.get("variables") or extract_variables(d["shell"], d.get("prelude", "")),
                     updated_by=by)
    for i, it in enumerate(d.get("items", [])):
        pack.items.append(CheckItem(seq=(i + 1) * 10, kind=it.get("kind", "check"), code=it.get("code", ""),
                                    title=it.get("title", ""), severity=it.get("severity", "중"),
                                    note=it.get("note", ""), category=it.get("category", ""),
                                    description=it.get("description", ""), remediation=it.get("remediation", ""),
                                    body=it.get("body", ""), judge_type=it.get("judge_type", "script"),
                                    judge_expr=it.get("judge_expr", ""), enabled=it.get("enabled", True),
                                    updated_by=by))
    db.add(pack)
    return pack


def export_pack(p: CheckPack) -> dict:
    return {"key": p.key, "name": p.name, "description": p.description, "platform": p.platform, "shell": p.shell,
            "encoding": p.encoding, "os_match": p.os_match, "timeout": p.timeout, "prelude": p.prelude,
            "adapter": p.adapter, "subroutines": p.subroutines, "variables": p.variables,
            "items": [{"kind": i.kind, "code": i.code, "title": i.title, "severity": i.severity, "note": i.note,
                       "category": i.category, "description": i.description, "remediation": i.remediation,
                       "body": i.body, "judge_type": i.judge_type, "judge_expr": i.judge_expr,
                       "enabled": i.enabled} for i in p.items]}
