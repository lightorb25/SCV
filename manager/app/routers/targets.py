"""대상 서버, 그룹, 자격증명, 에이전트 등록/배포."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import branding, settings_store
from ..agent_hub import hub
from ..audit import audit
from ..collectors import netcli, osinfo
from ..collectors import ssh as ssh_col
from ..collectors import winrm as winrm_col
from ..collectors.base import ExecError
from ..db import get_db
from ..deps import client_ip, current_user, in_scope, require, require_unscoped
from ..models import Credential, EnrollmentToken, ScanRun, Target, TargetGroup, User
from ..security import encrypt, get_install_token, random_token, rotate_install_token, sha256, sign_blob

router = APIRouter(prefix="/api", tags=["targets"])
admin = require("admin")
master = require("master")  # 대상 서버 등록·승인·수정·삭제, 그룹·자격증명 관리

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent_dist"  # 이미지 빌드 시 포함되는 에이전트 바이너리
RELEASE_DIR = Path(__import__("os").environ.get("HS_DATA_DIR", str(Path(__file__).resolve().parents[2] / "data"))) / "releases"  # 웹 UI 에서 업로드한 업데이트


def target_out(t: Target) -> dict:
    return {"id": t.id, "name": t.name, "hostname": t.hostname, "ip": t.ip, "port": t.port,
            "connection": t.connection, "platform": t.platform, "os_family": t.os_family, "os_name": t.os_name,
            "os_version": t.os_version, "arch": t.arch, "group_id": t.group_id,
            "group_name": t.group.name if t.group else None, "credential_id": t.credential_id,
            "agent_version": t.agent_version, "approved": t.approved, "shell_allowed": t.shell_allowed,
            "agent_modules": t.agent_modules or {}, "agent_reported_modules": t.agent_reported_modules or [],
            "status": ("online" if hub.is_online(t.id) else t.status) if t.connection == "agent" else "agentless",
            "last_seen": t.last_seen, "tags": t.tags or [], "description": t.description,
            "manager_name": t.manager_name or "", "owner_name": t.owner_name or "", "os_manual": bool(t.os_manual),
            "net_proto": t.net_proto or "ssh",
            "ssh_host_key_set": bool(t.ssh_host_key), "created_at": t.created_at}


async def get_target(db: AsyncSession, tid: int, user: User) -> Target:
    t = await db.get(Target, tid)
    if not t or not in_scope(user, t.group_id):
        raise HTTPException(404, "대상을 찾을 수 없습니다")
    return t


# ------------------------------------------------------------ 대상
@router.get("/targets")
async def list_targets(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Target).order_by(Target.name))).unique().scalars()
    # 서버별 마지막 점검 완료 시각 (미점검·오래 점검 안 된 서버 찾기용)
    last = dict((await db.execute(select(ScanRun.target_id, func.max(ScanRun.finished_at))
                                  .where(ScanRun.status.in_(("done", "partial"))).group_by(ScanRun.target_id))).all())
    return [{**target_out(t), "last_scan_at": last.get(t.id)} for t in rows if in_scope(user, t.group_id)]


class TargetIn(BaseModel):
    name: str | None = None
    hostname: str | None = None
    ip: str | None = None
    port: int | None = None
    connection: str | None = None  # ssh | winrm | network (agent 는 등록으로만 생성)
    net_proto: str | None = None  # 네트워크 장비: ssh | telnet
    telnet_ack: bool | None = None  # Telnet(평문) 사용 위험을 확인했는지
    platform: str | None = None
    os_family: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    group_id: int | None = None
    credential_id: int | None = None
    shell_allowed: bool | None = None
    agent_modules: dict | None = None
    tags: list[str] | None = None
    description: str | None = None
    manager_name: str | None = None
    owner_name: str | None = None
    os_manual: bool | None = None


def _check_proto(body: "TargetIn") -> str:
    """네트워크 장비 접속 프로토콜. Telnet 은 평문이라 위험 확인(telnet_ack)을 받은 경우에만 허용."""
    proto = (body.net_proto or "ssh").lower()
    if proto not in ("ssh", "telnet"):
        raise HTTPException(400, "접속 프로토콜은 ssh 또는 telnet 입니다")
    if proto == "telnet" and not body.telnet_ack:
        raise HTTPException(400, "Telnet 은 계정·비밀번호가 평문으로 전송됩니다. 위험을 확인(체크)해야 사용할 수 있습니다")
    return proto


@router.post("/targets")
async def create_agentless(body: TargetIn, request: Request, me: User = Depends(master),
                           db: AsyncSession = Depends(get_db)):
    if body.connection not in ("ssh", "winrm", "network"):
        raise HTTPException(400, "직접 추가는 SSH/WinRM(에이전트리스)·네트워크 장비만 가능합니다. 에이전트는 등록 토큰으로 추가하세요")
    net = body.connection == "network"
    proto = _check_proto(body) if net else "ssh"
    if net and body.os_family and body.os_family not in netcli.VENDORS:
        raise HTTPException(400, f"지원하지 않는 장비 종류입니다: {body.os_family}")
    if not body.ip and not body.hostname:
        raise HTTPException(400, "IP 또는 호스트명을 입력하세요")
    if not in_scope(me, body.group_id):
        raise HTTPException(403, "담당 그룹 중 하나를 골라야 합니다 (담당 그룹에만 서버를 추가할 수 있습니다)")
    t = Target(name=body.name or body.ip or body.hostname, hostname=body.hostname or "", ip=body.ip or "",
               port=body.port, connection=body.connection, net_proto=proto,
               platform="network" if net else ("windows" if body.connection == "winrm" else "unix"),
               os_family=body.os_family or ("windows" if body.connection == "winrm" else ("cisco_ios" if net else "")),
               os_name=body.os_name or "", os_version=body.os_version or "", group_id=body.group_id,
               credential_id=body.credential_id, approved=True, status="agentless",
               tags=body.tags or [], description=body.description or "",
               manager_name=(body.manager_name or "").strip(), owner_name=(body.owner_name or "").strip(),
               shell_allowed=False if net else (body.shell_allowed if body.shell_allowed is not None else True))
    db.add(t)
    await db.commit()
    await audit(db, me.username, "target.create", t.name,
                {"connection": t.connection, "ip": t.ip, **({"protocol": proto} if net else {})}, client_ip(request))
    osinfo.refresh_later([t.id])  # 접속해서 호스트명·OS 정보 자동 수집
    await db.refresh(t, ["group"])  # 그룹을 지정·변경한 경우 관계를 다시 읽어야 응답에 그룹 이름이 맞게 들어감
    return target_out(t)


class BulkUpdateIn(BaseModel):
    ids: list[int]
    fields: dict


BULK_FIELDS = {"group_id", "manager_name", "owner_name", "description", "os_family", "os_name", "os_version",
               "shell_allowed", "credential_id", "tags_add"}


@router.post("/targets/bulk-update")
async def bulk_update(body: BulkUpdateIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    """선택한 여러 서버의 공통 항목을 한 번에 변경. fields 에 들어 있는 항목만 바꾼다."""
    f = {k: v for k, v in body.fields.items() if k in BULK_FIELDS}
    if not body.ids or not f:
        raise HTTPException(400, "서버와 바꿀 항목을 선택하세요")
    if f.get("group_id") is not None and not await db.get(TargetGroup, int(f["group_id"])):
        raise HTTPException(400, "그룹이 없습니다")
    if f.get("credential_id") is not None and not await db.get(Credential, int(f["credential_id"])):
        raise HTTPException(400, "자격증명이 없습니다")
    if "group_id" in f and not in_scope(me, f["group_id"]):
        raise HTTPException(403, "담당 그룹이 아닙니다")
    done, skipped = [], []
    for t in (await db.execute(select(Target).where(Target.id.in_(body.ids)))).unique().scalars():
        if not in_scope(me, t.group_id):
            skipped.append(t.name)
            continue
        for k, v in f.items():
            if k == "tags_add":
                t.tags = sorted(set(t.tags or []) | {str(x).strip() for x in (v or []) if str(x).strip()})
            elif k == "credential_id" and t.connection == "agent":
                continue  # 에이전트 서버는 자격증명을 쓰지 않음
            elif k in ("manager_name", "owner_name", "os_name", "os_version", "os_family", "description"):
                setattr(t, k, (v or "").strip() if isinstance(v, str) or v is None else str(v))
            else:
                setattr(t, k, v)
        if any(k in f for k in ("os_family", "os_name", "os_version")):
            t.os_manual = True
        done.append(t.name)
    await db.commit()
    await audit(db, me.username, "target.bulk_update", f"{len(done)}대",
                {"targets": done, "fields": sorted(f)}, client_ip(request))
    return {"updated": len(done), "skipped": skipped}


@router.patch("/targets/{tid}")
async def update_target(tid: int, body: TargetIn, request: Request, me: User = Depends(master),
                        db: AsyncSession = Depends(get_db)):
    t = await get_target(db, tid, me)
    if body.group_id is not None and body.group_id != t.group_id and not in_scope(me, body.group_id):
        raise HTTPException(403, "담당 그룹이 아닌 곳으로는 옮길 수 없습니다")
    changes = {}
    for f in ("name", "hostname", "ip", "port", "group_id", "credential_id", "shell_allowed", "agent_modules",
              "tags", "description", "os_family", "os_name", "os_version", "manager_name", "owner_name"):
        v = getattr(body, f)
        if v is not None and v != getattr(t, f):
            changes[f] = v
            setattr(t, f, v)
    # OS 정보를 바꾸면 수동 지정으로 고정 (명시적으로 os_manual=false 를 주면 자동 감지로 되돌림)
    manual = body.os_manual if body.os_manual is not None else (
        True if any(k in changes for k in ("os_family", "os_name", "os_version")) else None)
    if manual is not None and manual != t.os_manual:
        changes["os_manual"] = manual
        t.os_manual = manual
    if t.connection == "network" and body.net_proto is not None and body.net_proto != (t.net_proto or "ssh"):
        t.net_proto = _check_proto(body)
        changes["net_proto"] = t.net_proto
    if t.connection != "agent" and (any(k in changes for k in ("ip", "port", "credential_id", "net_proto")) or changes.get("os_manual") is False):
        osinfo.refresh_later([t.id])
    await db.commit()
    await audit(db, me.username, "target.update", t.name, changes, client_ip(request))
    if t.connection == "agent" and ({"shell_allowed", "agent_modules"} & changes.keys()):
        await hub.notify_config(t.id)
    await db.refresh(t, ["group"])  # 그룹을 지정·변경한 경우 관계를 다시 읽어야 응답에 그룹 이름이 맞게 들어감
    return target_out(t)


@router.post("/targets/{tid}/approve")
async def approve(tid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    t = await get_target(db, tid, me)
    t.approved = True
    await db.commit()
    await audit(db, me.username, "target.approve", t.name, {}, client_ip(request))
    await hub.notify_approved(t.id)
    return target_out(t)


class BulkIn(BaseModel):
    ids: list[int]


@router.post("/targets/approve")
async def approve_bulk(body: BulkIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    done = []
    for tid in body.ids:
        t = await db.get(Target, tid)
        if t and in_scope(me, t.group_id) and not t.approved:
            t.approved = True
            done.append(t.name)
    await db.commit()
    await audit(db, me.username, "target.approve_bulk", f"{len(done)}대", {"targets": done}, client_ip(request))
    for tid in body.ids:
        await hub.notify_approved(tid)
    return {"approved": len(done)}


@router.delete("/targets/{tid}")
async def delete_target(tid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    t = await get_target(db, tid, me)
    name = t.name
    if t.connection == "agent":
        await hub.disconnect(t.id, "매니저에서 삭제됨")
    await db.delete(t)
    await db.commit()
    await audit(db, me.username, "target.delete", name, {}, client_ip(request))
    return {"ok": True}


@router.post("/targets/{tid}/reset-host-key")
async def reset_host_key(tid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    t = await get_target(db, tid, me)
    t.ssh_host_key = None
    await db.commit()
    await audit(db, me.username, "target.reset_host_key", t.name, {}, client_ip(request))
    return {"ok": True}


class UninstallIn(BaseModel):
    ids: list[int]


@router.post("/targets/uninstall")
async def uninstall_agents(body: UninstallIn, request: Request, me: User = Depends(require("master")),
                           db: AsyncSession = Depends(get_db)):
    """원격 에이전트 삭제 (master): 대상 서버에서 에이전트 서비스·파일을 지우고 매니저 목록에서도 삭제.
    오프라인 에이전트는 명령을 보낼 수 없어 건너뛴다 (서버에서 직접 삭제 후 목록에서 삭제)."""
    results = []
    for t in (await db.execute(select(Target).where(Target.id.in_(body.ids)))).unique().scalars():
        r = {"id": t.id, "name": t.name, "ip": t.ip}
        if t.connection != "agent":
            r.update(ok=False, message="에이전트리스 서버라 삭제할 에이전트가 없습니다")
        elif not hub.is_online(t.id):
            r.update(ok=False, message="오프라인이라 삭제 명령을 보낼 수 없습니다 (서버에서 직접 삭제 후 목록에서 삭제하세요)")
        else:
            try:
                await hub.get(t.id).request("update", "uninstall", {}, 30)
                name = t.name
                await hub.disconnect(t.id, "원격 삭제")
                await db.delete(t)
                await db.commit()
                r.update(ok=True, message="에이전트 삭제 명령 전송, 목록에서 삭제")
                await audit(db, me.username, "agent.uninstall", name, {"ip": r["ip"]}, client_ip(request))
            except Exception as e:  # noqa: BLE001
                if "알 수 없는 동작" in str(e):  # 원격 삭제 기능이 없는 이전 버전 에이전트
                    r.update(ok=False, old_agent=True, message=f"이전 버전 에이전트(v{t.agent_version or '?'})라 원격 삭제를 지원하지 않습니다. "
                             "[선택 서버 에이전트 업데이트]로 최신 버전으로 올린 뒤 다시 삭제하세요")
                else:
                    r.update(ok=False, message=f"삭제 실패: {e}")
        results.append(r)
    return {"results": results, "ok": sum(1 for r in results if r["ok"])}


# ------------------------------------------------------------ 매니저에 내장된 최신 에이전트로 업데이트
BUNDLED_VERSION = __import__("os").environ.get("HS_AGENT_VERSION", "dev")
_bundled_meta: dict[str, tuple[float, dict]] = {}


def _variant_for(t: Target) -> str:
    """대상 서버에 맞는 내장 바이너리 종류 (OS·아키텍처·레거시 여부)."""
    win = (t.os_family or "").lower() == "windows"
    arch = (t.arch or "").lower()
    bits = "386" if arch in ("386", "i386", "i686", "x86") else "amd64"
    legacy = (t.agent_version or "").endswith("-legacy") or bits == "386"
    return f"{'windows' if win else 'linux'}-{bits}{'-legacy' if legacy else ''}{'.exe' if win else ''}"


def _bundled(variant: str) -> dict | None:
    if variant not in AGENT_VARIANTS:
        return None
    p = AGENT_DIR / f"hs-agent-{variant}"
    if not p.exists():
        return None
    mt = p.stat().st_mtime
    hit = _bundled_meta.get(variant)
    if hit and hit[0] == mt:
        return hit[1]
    data = p.read_bytes()
    meta = {"variant": variant, "sha256": hashlib.sha256(data).hexdigest(), "signature": sign_blob(data),
            "version": BUNDLED_VERSION + ("-legacy" if "legacy" in variant else "")}
    _bundled_meta[variant] = (mt, meta)
    return meta


@router.get("/agent/bundled")
async def bundled_info(_: User = Depends(admin)):
    return {"version": BUNDLED_VERSION}


@router.post("/agent/update-bundled")
async def update_bundled(body: UninstallIn, request: Request, me: User = Depends(require("master")),
                         db: AsyncSession = Depends(get_db)):
    """선택한 에이전트를 매니저 이미지에 들어 있는 최신 버전으로 업데이트 (서명 검증 후 교체·재시작)."""
    results = []
    for t in (await db.execute(select(Target).where(Target.id.in_(body.ids)))).unique().scalars():
        r = {"id": t.id, "name": t.name, "ip": t.ip}
        variant = _variant_for(t)
        meta = _bundled(variant) if t.connection == "agent" else None
        if t.connection != "agent":
            r.update(ok=False, message="에이전트리스 서버라 업데이트할 에이전트가 없습니다")
        elif not hub.is_online(t.id):
            r.update(ok=False, message="오프라인이라 업데이트할 수 없습니다")
        elif not meta:
            r.update(ok=False, message=f"매니저에 {variant} 용 에이전트가 없습니다")
        else:
            try:
                conn = hub.get(t.id)
                await conn.request("update", "apply", {
                    "url": f"{conn.manager_base}/api/agent/bundled/{variant}/blob", "sha256": meta["sha256"],
                    "signature": meta["signature"], "version": meta["version"]}, 300)
                r.update(ok=True, message=f"v{t.agent_version or '?'} → v{meta['version']} 업데이트 요청 (잠시 후 재접속)")
            except Exception as e:  # noqa: BLE001
                r.update(ok=False, message=f"업데이트 실패: {e}")
        results.append(r)
    await audit(db, me.username, "agent.update_bundled", ",".join(x["name"] for x in results),
                {"results": [{k: x[k] for k in ("name", "ok", "message")} for x in results]}, client_ip(request))
    return {"results": results, "ok": sum(1 for r in results if r["ok"])}


@router.get("/agent/bundled/{variant}/blob")
async def bundled_blob(variant: str):
    """내장 에이전트 바이너리. 무결성은 에이전트가 Ed25519 서명으로 검증."""
    if variant not in AGENT_VARIANTS or not (AGENT_DIR / f"hs-agent-{variant}").exists():
        raise HTTPException(404)
    return FileResponse(AGENT_DIR / f"hs-agent-{variant}", media_type="application/octet-stream")


@router.post("/targets/{tid}/test")
async def test_target(tid: int, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    t = await get_target(db, tid, me)
    try:
        if t.connection in ("ssh", "winrm", "network"):
            r = await {"ssh": ssh_col.test_connection, "winrm": winrm_col.test_connection,
                       "network": netcli.test_connection}[t.connection](t)
            # 접속 확인 때 호스트명·OS 정보도 다시 수집 (직접 지정한 OS 는 유지)
            try:
                info = await osinfo.collect(t)
                osinfo.apply(t, info)
                await db.commit()
                r["output"] = (f"[수집된 정보] 호스트명 {info.get('hostname')} / {info.get('os_name')} {info.get('os_version')}"
                               f"{' (OS 직접 지정 상태라 OS 는 바꾸지 않음)' if t.os_manual else ''}\n\n") + r["output"]
            except ExecError:
                pass
            return {"ok": True, **r}
        conn = hub.get(t.id)
        if not conn:
            return {"ok": False, "output": "에이전트 오프라인"}
        data = await conn.request("sysinfo", "get", {}, 30)
        return {"ok": True, "output": json.dumps(data, ensure_ascii=False, indent=1)}
    except ExecError as e:
        return {"ok": False, "output": str(e)}


# ------------------------------------------------------------ 그룹
class GroupIn(BaseModel):
    name: str
    description: str = ""


@router.get("/groups")
async def list_groups(me: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    # 담당 그룹이 지정된 사용자에게는 자기 그룹만 보여 준다
    return [{"id": g.id, "name": g.name, "description": g.description}
            for g in (await db.execute(select(TargetGroup).order_by(TargetGroup.name))).scalars() if in_scope(me, g.id)]


@router.post("/groups")
async def create_group(body: GroupIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    require_unscoped(me)
    g = TargetGroup(name=body.name, description=body.description)
    db.add(g)
    await db.commit()
    await audit(db, me.username, "group.create", g.name, {}, client_ip(request))
    return {"id": g.id, "name": g.name, "description": g.description}


@router.patch("/groups/{gid}")
async def update_group(gid: int, body: GroupIn, request: Request, me: User = Depends(master),
                       db: AsyncSession = Depends(get_db)):
    require_unscoped(me)
    g = await db.get(TargetGroup, gid)
    if not g:
        raise HTTPException(404)
    g.name, g.description = body.name, body.description
    await db.commit()
    await audit(db, me.username, "group.update", g.name, {}, client_ip(request))
    return {"id": g.id, "name": g.name, "description": g.description}


@router.delete("/groups/{gid}")
async def delete_group(gid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    require_unscoped(me)
    g = await db.get(TargetGroup, gid)
    if not g:
        raise HTTPException(404)
    await db.delete(g)
    await db.commit()
    await audit(db, me.username, "group.delete", g.name, {}, client_ip(request))
    return {"ok": True}


# ------------------------------------------------------------ 자격증명 (비밀값은 절대 반환하지 않음)
class CredIn(BaseModel):
    name: str | None = None
    kind: str | None = None
    username: str | None = None
    secret: str | None = None
    become: str | None = None
    become_secret: str | None = None


def cred_out(c: Credential) -> dict:
    return {"id": c.id, "name": c.name, "kind": c.kind, "username": c.username, "become": c.become,
            "has_become_secret": bool(c.become_secret_enc), "created_at": c.created_at}


@router.get("/credentials")
async def list_creds(_: User = Depends(master), db: AsyncSession = Depends(get_db)):
    return [cred_out(c) for c in (await db.execute(select(Credential).order_by(Credential.name))).scalars()]


@router.post("/credentials")
async def create_cred(body: CredIn, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    if body.become and body.become not in ("none", "sudo", "su", "enable"):
        raise HTTPException(400, "권한 상승 방식은 none / sudo / su / enable 중 하나입니다")
    if body.kind not in ("ssh_password", "ssh_key", "winrm") or not body.name or not body.username or not body.secret:
        raise HTTPException(400, "이름, 종류, 계정, 비밀번호(또는 키)를 입력하세요")
    c = Credential(name=body.name, kind=body.kind, username=body.username, secret_enc=encrypt(body.secret),
                   become=body.become or "none",
                   become_secret_enc=encrypt(body.become_secret) if body.become_secret else None)
    db.add(c)
    await db.commit()
    await audit(db, me.username, "credential.create", c.name, {"kind": c.kind, "username": c.username}, client_ip(request))
    return cred_out(c)


@router.patch("/credentials/{cid}")
async def update_cred(cid: int, body: CredIn, request: Request, me: User = Depends(master),
                      db: AsyncSession = Depends(get_db)):
    c = await db.get(Credential, cid)
    if not c:
        raise HTTPException(404)
    for f in ("name", "kind", "username", "become"):
        v = getattr(body, f)
        if v is not None:
            setattr(c, f, v)
    if body.secret:
        c.secret_enc = encrypt(body.secret)
    if body.become_secret is not None:
        c.become_secret_enc = encrypt(body.become_secret) if body.become_secret else None
    await db.commit()
    await audit(db, me.username, "credential.update", c.name, {"secret_changed": bool(body.secret)}, client_ip(request))
    return cred_out(c)


@router.delete("/credentials/{cid}")
async def delete_cred(cid: int, request: Request, me: User = Depends(master), db: AsyncSession = Depends(get_db)):
    c = await db.get(Credential, cid)
    if not c:
        raise HTTPException(404)
    await db.delete(c)
    await db.commit()
    await audit(db, me.username, "credential.delete", c.name, {}, client_ip(request))
    return {"ok": True}


# ------------------------------------------------------------ 에이전트 등록 토큰 / 설치
class TokenIn(BaseModel):
    note: str = ""
    group_id: int | None = None
    auto_approve: bool = False
    max_uses: int = 1
    hours: int | None = None


# ------------------------------------------------------------ 고정 설치 토큰 (웹 UI 에서 조회/재발급)
def _base_url(request: Request) -> str:
    return (settings_store.get("manager_public_url") or str(request.base_url)).rstrip("/")


@router.get("/install-token")
async def install_token(request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    await audit(db, me.username, "install_token.view", "", {}, client_ip(request))
    url = _base_url(request)
    tok = get_install_token()
    return {"token": tok, "manager_url": url, "install": install_commands(url, tok),
            "auto_approve_cidrs": settings_store.get("enroll_auto_approve_cidrs")}


@router.post("/install-token/rotate")
async def install_token_rotate(request: Request, me: User = Depends(require("master")),
                               db: AsyncSession = Depends(get_db)):
    tok = await rotate_install_token(db)
    await audit(db, me.username, "install_token.rotate", "", {}, client_ip(request))
    url = _base_url(request)
    return {"token": tok, "manager_url": url, "install": install_commands(url, tok)}


@router.get("/enroll-tokens")
async def list_tokens(_: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(EnrollmentToken).order_by(EnrollmentToken.id.desc()).limit(100))).scalars()
    return [{"id": r.id, "note": r.note, "group_id": r.group_id, "auto_approve": r.auto_approve,
             "max_uses": r.max_uses, "used": r.used, "expires_at": r.expires_at, "created_by": r.created_by,
             "created_at": r.created_at} for r in rows]


@router.post("/enroll-tokens")
async def create_token(body: TokenIn, request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    raw = random_token(24)
    hours = body.hours or settings_store.get("enroll_token_hours")
    t = EnrollmentToken(token_hash=sha256(raw), note=body.note, group_id=body.group_id,
                        auto_approve=body.auto_approve, max_uses=max(1, body.max_uses),
                        expires_at=datetime.now(timezone.utc) + timedelta(hours=hours), created_by=me.username)
    db.add(t)
    await db.commit()
    await audit(db, me.username, "enroll_token.create", t.note,
                {"max_uses": t.max_uses, "auto_approve": t.auto_approve, "hours": hours}, client_ip(request))
    url = _base_url(request)
    return {"id": t.id, "token": raw, "expires_at": t.expires_at, "install": install_commands(url, raw)}


@router.delete("/enroll-tokens/{tid}")
async def revoke_token(tid: int, request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    t = await db.get(EnrollmentToken, tid)
    if t:
        t.expires_at = datetime.now(timezone.utc)
        await db.commit()
        await audit(db, me.username, "enroll_token.revoke", t.note, {}, client_ip(request))
    return {"ok": True}


AGENT_VARIANTS = {
    "linux-amd64": "표준 Linux (RHEL/Rocky/CentOS 7+, Ubuntu)",
    "linux-amd64-legacy": "레거시 Linux (CentOS/Oracle Linux 6, 커널 2.6.32)",
    "linux-386-legacy": "레거시 Linux 32bit",
    "windows-amd64.exe": "표준 Windows (Server 2016+/Windows 10+)",
    "windows-amd64-legacy.exe": "레거시 Windows (Server 2008 R2/2012/2012 R2)",
    "windows-386-legacy.exe": "레거시 Windows 32bit",
}


def cert_pin() -> str:
    """매니저 TLS 인증서 SHA-256 지문 (설치 명령에 포함해 에이전트가 인증서를 고정)."""
    import os
    import ssl
    path = os.environ.get("HS_TLS_CERT", "")
    if not path or not Path(path).exists():
        return ""
    der = ssl.PEM_cert_to_DER_cert(Path(path).read_text())
    return hashlib.sha256(der).hexdigest()


def install_commands(url: str, token: str) -> dict:
    pin = cert_pin()
    return {
        "linux": f"curl -fsSLk {url}/api/agent/install.sh | sh -s -- '{url}' '{token}' {pin}".rstrip(),
        "linux_wget": f"wget -qO- --no-check-certificate {url}/api/agent/install.sh | sh -s -- '{url}' '{token}' {pin}".rstrip(),
        "windows": ("powershell -NoProfile -ExecutionPolicy Bypass -Command \"try{[Net.ServicePointManager]::SecurityProtocol="
                    "[Net.SecurityProtocolType]3072}catch{}; [Net.ServicePointManager]::ServerCertificateValidationCallback={$true}; "
                    f"iex ((New-Object Net.WebClient).DownloadString('{url}/api/agent/install.ps1')); "
                    f"Install-HsAgent -Url '{url}' -Token '{token}' -Pin '{pin}'\""),
        "pin": pin,
    }


@router.get("/agent/packages")
async def packages(_: User = Depends(admin)):
    from ..packaging.build import KINDS
    return [{"kind": k, "label": v["label"],
             "available": (AGENT_DIR / f"hs-agent-{v['binary']}").exists()} for k, v in KINDS.items()]


@router.get("/agent/package/{kind}")
async def package(kind: str, request: Request, me: User = Depends(admin), db: AsyncSession = Depends(get_db)):
    """설치 토큰이 포함된 패키지 (관리자만 다운로드, 감사 기록)."""
    import asyncio
    from ..packaging.build import KINDS, build
    if kind not in KINDS:
        raise HTTPException(404)
    try:
        path, name = await asyncio.to_thread(build, kind, _base_url(request), get_install_token(), cert_pin())
    except FileNotFoundError as e:
        raise HTTPException(404, str(e))
    except Exception as e:
        raise HTTPException(500, str(e))
    await audit(db, me.username, "agent.package_download", name, {"kind": kind}, client_ip(request))
    return FileResponse(path, filename=name, media_type="application/octet-stream")


@router.get("/agent/variants")
async def variants(_: User = Depends(current_user)):
    return [{"name": k, "description": v, "available": (AGENT_DIR / f"hs-agent-{k}").exists()}
            for k, v in AGENT_VARIANTS.items()]


@router.get("/agent/download/{variant}")
async def download(variant: str):
    """에이전트 바이너리는 비밀이 아니므로 인증 없이 제공 (설치 스크립트용). 등록은 토큰으로 통제."""
    if variant not in AGENT_VARIANTS:
        raise HTTPException(404)
    p = AGENT_DIR / f"hs-agent-{variant}"
    if not p.exists():
        raise HTTPException(404, "에이전트 바이너리가 빌드되지 않았습니다")
    return FileResponse(p, filename=p.name, media_type="application/octet-stream")


@router.get("/agent/install.sh")
async def install_sh():
    body = (Path(__file__).resolve().parents[1] / "static_files" / "install.sh").read_text(encoding="utf-8")
    return PlainTextResponse(body.replace("SCV Agent", branding.AGENT_LABEL))


@router.get("/agent/install.ps1")
async def install_ps1():
    body = (Path(__file__).resolve().parents[1] / "static_files" / "install.ps1").read_text(encoding="utf-8")
    return PlainTextResponse(body.replace("__AGENT_LABEL__", branding.AGENT_LABEL))


# ------------------------------------------------------------ 에이전트 업데이트 (서명 배포)
@router.get("/agent/releases")
async def list_releases(_: User = Depends(admin)):
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    out = []
    for m in sorted(RELEASE_DIR.glob("*.json"), reverse=True):
        out.append(json.loads(m.read_text()))
    return out


@router.post("/agent/releases")
async def upload_release(request: Request, version: str = Form(...), variant: str = Form(...),
                         file: UploadFile = File(...), me: User = Depends(require("master"))):
    if variant not in AGENT_VARIANTS or not re.fullmatch(r"[0-9A-Za-z._-]{1,32}", version):
        raise HTTPException(400, "버전 또는 종류가 올바르지 않습니다")
    RELEASE_DIR.mkdir(parents=True, exist_ok=True)
    data = await file.read()
    name = f"{version}_{variant}"
    (RELEASE_DIR / f"{name}.bin").write_bytes(data)
    meta = {"name": name, "version": version, "variant": variant, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(), "signature": sign_blob(data),
            "uploaded_by": me.username, "uploaded_at": datetime.now(timezone.utc).isoformat()}
    (RELEASE_DIR / f"{name}.json").write_text(json.dumps(meta))
    from ..db import SessionLocal
    async with SessionLocal() as db:
        await audit(db, me.username, "agent.release_upload", name, {"sha256": meta["sha256"]}, client_ip(request))
    return meta


class PushIn(BaseModel):
    release: str
    target_ids: list[int]


@router.post("/agent/releases/push")
async def push_release(body: PushIn, request: Request, me: User = Depends(require("master")),
                       db: AsyncSession = Depends(get_db)):
    mp = RELEASE_DIR / f"{body.release}.json"
    if not re.fullmatch(r"[0-9A-Za-z._-]+", body.release) or not mp.exists():
        raise HTTPException(404, "릴리스를 찾을 수 없습니다")
    meta = json.loads(mp.read_text())
    results = {}
    for tid in body.target_ids:
        conn = hub.get(tid)
        if not conn:
            results[tid] = "오프라인"
            continue
        try:
            await conn.request("update", "apply", {"url": f"{conn.manager_base}/api/agent/releases/{meta['name']}/blob",
                                                    "sha256": meta["sha256"], "signature": meta["signature"],
                                                    "version": meta["version"]}, 300)
            results[tid] = "적용 요청됨"
        except Exception as e:
            results[tid] = f"실패: {e}"
    await audit(db, me.username, "agent.release_push", meta["name"], {"results": results}, client_ip(request))
    return results


@router.get("/agent/releases/{name}/blob")
async def release_blob(name: str):
    """업데이트 바이너리. 무결성은 에이전트가 Ed25519 서명으로 검증."""
    if not re.fullmatch(r"[0-9A-Za-z._-]+", name):
        raise HTTPException(404)
    p = RELEASE_DIR / f"{name}.bin"
    if not p.exists():
        raise HTTPException(404)
    return FileResponse(p, media_type="application/octet-stream")
