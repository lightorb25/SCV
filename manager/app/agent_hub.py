"""에이전트 WebSocket 허브.

프로토콜 (JSON 텍스트 프레임)
  에이전트 → 매니저
    {"t":"enroll","token":..., "sysinfo":{...}, "version":..., "modules":[...]}
    {"t":"hello","uid":..., "key":..., "sysinfo":{...}, "version":..., "modules":[...]}
    {"t":"ping"}
    {"t":"resp","id":..., "ok":true, "data":{...}} / {"t":"resp","id":..., "ok":false, "error":"..."}
    {"t":"evt","mod":"shell","op":"output|closed","args":{...}}
  매니저 → 에이전트
    {"t":"enrolled","uid":..., "key":..., "pubkey":...}
    {"t":"welcome","config":{...}} / {"t":"pending"} / {"t":"reject","reason":...}
    {"t":"req","id":..., "mod":..., "op":..., "args":{...}, "ts":..., "sig":...}
    {"t":"evt","mod":"shell","op":"input|resize|close","args":{...}, "ts":..., "sig":...}
  sig = base64(HMAC-SHA256(agent_key, f"{id}|{mod}|{op}|{ts}|{json(args, sort_keys)}"))
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

from fastapi import WebSocket, WebSocketDisconnect
from sqlalchemy import select

from . import settings_store
from .audit import audit
from .db import SessionLocal
from .models import EnrollmentToken, Target
import hmac as _hmac
import ipaddress

from .security import decrypt, encrypt, get_install_token, get_public_key_b64, hmac_sign, random_token, sha256

log = logging.getLogger("hub")


def sign_payload(key: str, rid: str, mod: str, op: str, ts: int, args: dict) -> str:
    msg = f"{rid}|{mod}|{op}|{ts}|{json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(',', ':'))}"
    return hmac_sign(key, msg.encode())


class AgentConn:
    def __init__(self, ws: WebSocket, target_id: int, key: str):
        self.ws = ws
        self.target_id = target_id
        self.key = key
        self.pending: dict[str, asyncio.Future] = {}
        self.listeners: dict[str, Callable[[str, dict], Any]] = {}  # shell sid -> callback(op, args)
        self.send_lock = asyncio.Lock()
        self.approved = False

    @property
    def manager_base(self) -> str:
        """에이전트가 실제로 접속해 온 매니저 주소 (에이전트 설정의 manager_url 과 같음).
        에이전트는 이 주소로 시작하는 업데이트 URL 만 받아들이므로, 업데이트 URL 은 이 값으로 만든다."""
        scheme = "https" if self.ws.url.scheme in ("wss", "https") else "http"
        host = self.ws.headers.get("host") or self.ws.url.netloc
        return f"{scheme}://{host}"

    async def send(self, obj: dict) -> None:
        async with self.send_lock:
            await self.ws.send_text(json.dumps(obj, ensure_ascii=False))

    def _signed(self, t: str, mod: str, op: str, args: dict, rid: str = "") -> dict:
        ts = int(time.time())
        return {"t": t, "id": rid, "mod": mod, "op": op, "args": args, "ts": ts,
                "sig": sign_payload(self.key, rid, mod, op, ts, args)}

    async def request(self, mod: str, op: str, args: dict, timeout: float) -> dict:
        rid = uuid.uuid4().hex
        fut = asyncio.get_running_loop().create_future()
        self.pending[rid] = fut
        try:
            await self.send(self._signed("req", mod, op, args, rid))
            return await asyncio.wait_for(fut, timeout)
        finally:
            self.pending.pop(rid, None)

    async def event(self, mod: str, op: str, args: dict) -> None:
        await self.send(self._signed("evt", mod, op, args))


class AgentHub:
    def __init__(self):
        self.conns: dict[int, AgentConn] = {}

    def get(self, target_id: int) -> AgentConn | None:
        c = self.conns.get(target_id)
        return c if c and c.approved else None

    def is_online(self, target_id: int) -> bool:
        return self.get(target_id) is not None

    async def notify_approved(self, target_id: int) -> None:
        c = self.conns.get(target_id)
        if c and not c.approved:
            c.approved = True
            await c.send({"t": "welcome", "config": await self._agent_config(target_id)})

    async def notify_config(self, target_id: int) -> None:
        c = self.get(target_id)
        if c:
            await c.send({"t": "config", "config": await self._agent_config(target_id)})

    async def disconnect(self, target_id: int, reason: str) -> None:
        c = self.conns.get(target_id)
        if c:
            try:
                await c.send({"t": "reject", "reason": reason})
                await c.ws.close()
            except Exception:
                pass

    async def _agent_config(self, target_id: int) -> dict:
        async with SessionLocal() as db:
            t = await db.get(Target, target_id)
            mods = {"exec": True, "shell": bool(t and t.shell_allowed), "sysinfo": True, "update": True}
            if t and t.agent_modules:
                mods.update({k: bool(v) for k, v in t.agent_modules.items()})
        return {"heartbeat": settings_store.get("agent_heartbeat_sec"), "modules": mods}

    # ------------------------------------------------------------ 연결 처리
    async def handle(self, ws: WebSocket) -> None:
        await ws.accept()
        ip = ws.client.host if ws.client else ""
        try:
            first = json.loads(await asyncio.wait_for(ws.receive_text(), 20))
        except Exception:
            await ws.close()
            return
        target_id, key, approved = await self._authenticate(ws, first, ip)
        if target_id is None:
            await ws.close()
            return
        old = self.conns.get(target_id)
        if old:
            try:
                await old.ws.close()
            except Exception:
                pass
        conn = AgentConn(ws, target_id, key)
        conn.approved = approved
        self.conns[target_id] = conn
        await self._set_status(target_id, "online" if approved else "pending")
        try:
            if approved:
                await conn.send({"t": "welcome", "config": await self._agent_config(target_id)})
            else:
                await conn.send({"t": "pending"})
            while True:
                msg = json.loads(await ws.receive_text())
                await self._on_message(conn, msg)
        except (WebSocketDisconnect, RuntimeError, OSError):
            pass
        except Exception as e:  # noqa
            log.warning("agent %s error: %s", target_id, e)
        finally:
            if self.conns.get(target_id) is conn:
                del self.conns[target_id]
                await self._set_status(target_id, "offline")
            for f in conn.pending.values():
                if not f.done():
                    f.set_exception(ConnectionError("에이전트 연결 끊김"))
            for cb in list(conn.listeners.values()):
                try:
                    await cb("closed", {"reason": "에이전트 연결 끊김"})
                except Exception:
                    pass

    async def _on_message(self, conn: AgentConn, msg: dict) -> None:
        t = msg.get("t")
        if t == "ping":
            await self._touch(conn.target_id)
            await conn.send({"t": "pong"})
        elif t == "resp":
            fut = conn.pending.get(msg.get("id", ""))
            if fut and not fut.done():
                if msg.get("ok"):
                    fut.set_result(msg.get("data") or {})
                else:
                    fut.set_exception(RuntimeError(msg.get("error") or "에이전트 오류"))
        elif t == "evt":
            args = msg.get("args") or {}
            cb = conn.listeners.get(args.get("sid", ""))
            if cb:
                await cb(msg.get("op", ""), args)
        elif t == "sysinfo":
            await self._update_sysinfo(conn.target_id, msg.get("sysinfo") or {}, msg.get("version"), msg.get("modules"))

    async def _authenticate(self, ws: WebSocket, first: dict, ip: str):
        sysinfo = first.get("sysinfo") or {}
        async with SessionLocal() as db:
            if first.get("t") == "enroll":
                given = str(first.get("token", ""))
                group_id, auto = None, False
                if given and _hmac.compare_digest(given, get_install_token()):
                    auto = _ip_in(ip, settings_store.get("enroll_auto_approve_cidrs") or [])
                else:  # 추가 발급 토큰 (선택 사항)
                    tok = (await db.execute(select(EnrollmentToken).where(
                        EnrollmentToken.token_hash == sha256(given)))).scalar_one_or_none()
                    now = datetime.now(timezone.utc)
                    exp = tok.expires_at if tok else None
                    if exp is not None and exp.tzinfo is None:
                        exp = exp.replace(tzinfo=timezone.utc)
                    if not tok or tok.used >= tok.max_uses or exp < now:
                        await audit(db, "agent", "agent.enroll", sysinfo.get("hostname", ""), {"ip": ip}, ip, False)
                        await ws.send_text(json.dumps({"t": "reject", "reason": "설치 토큰이 올바르지 않습니다"}))
                        return None, None, False
                    tok.used += 1
                    group_id, auto = tok.group_id, tok.auto_approve
                uid, key = uuid.uuid4().hex, random_token(32)
                # 같은 서버 재설치(호스트명 + 접속 IP 동일)는 기존 대상을 재사용해 점검 이력 유지
                t = (await db.execute(select(Target).where(Target.connection == "agent",
                                                           Target.hostname == (sysinfo.get("hostname") or ""),
                                                           Target.ip == (sysinfo.get("ip") or ip)))).scalars().first()
                reinstall = t is not None
                if t is None:
                    # 일괄 입력으로 미리 등록해 둔 '설치 대기' 대상(같은 IP)에 연결
                    t = (await db.execute(select(Target).where(Target.connection == "agent",
                                                               Target.agent_uid.is_(None),
                                                               # 에이전트가 보고한 자기 IP 우선 (NAT 뒤 여러 서버가
                                                               # 같은 접속 IP 로 보일 수 있어 접속 IP 는 보고값이 없을 때만)
                                                               Target.ip == (sysinfo.get("ip") or ip))
                                          .order_by(Target.id))).scalars().first()
                    if t is not None:
                        # 미리 승인해 둔 경우에도 실제 접속 IP 가 같을 때만 승인 유지
                        t.approved = auto or (t.approved and t.ip == ip)
                        t.status = "pending"
                        if t.name == t.ip and sysinfo.get("hostname"):
                            t.name = sysinfo["hostname"]
                if t is None:
                    t = Target(name=sysinfo.get("hostname") or ip, connection="agent", group_id=group_id,
                               approved=auto, status="pending", ip=sysinfo.get("ip") or ip)
                    db.add(t)
                elif auto:
                    t.approved = True
                t.agent_uid, t.agent_key_enc = uid, encrypt(key)
                self._apply_sysinfo(t, sysinfo, first.get("version"), first.get("modules"))
                await db.commit()
                await audit(db, "agent", "agent.enroll", t.name, {"ip": ip, "target_id": t.id, "approved": t.approved,
                                                                 "reinstall": reinstall}, ip)
                await ws.send_text(json.dumps({"t": "enrolled", "uid": uid, "key": key, "pubkey": get_public_key_b64()}))
                return t.id, key, t.approved
            if first.get("t") == "hello":
                t = (await db.execute(select(Target).where(Target.agent_uid == str(first.get("uid", ""))))).scalar_one_or_none()
                if not t or not t.agent_key_enc or decrypt(t.agent_key_enc) != first.get("key"):
                    await audit(db, "agent", "agent.auth_fail", str(first.get("uid", "")), {"ip": ip}, ip, False)
                    await ws.send_text(json.dumps({"t": "reject", "reason": "인증 실패"}))
                    return None, None, False
                self._apply_sysinfo(t, sysinfo, first.get("version"), first.get("modules"))
                if sysinfo.get("ip"):
                    t.ip = sysinfo["ip"]
                await db.commit()
                return t.id, decrypt(t.agent_key_enc), t.approved
        return None, None, False

    @staticmethod
    def _apply_sysinfo(t: Target, s: dict, version: str | None, modules: list | None) -> None:
        for f in ("hostname", "os_family", "os_name", "os_version", "arch", "platform"):
            if t.os_manual and f in ("os_family", "os_name", "os_version"):
                continue  # 관리자가 직접 지정한 OS 정보 유지
            if s.get(f):
                setattr(t, f, str(s[f])[:128])
        if version:
            t.agent_version = str(version)[:32]
        if modules is not None:
            t.agent_reported_modules = list(modules)
        t.last_seen = datetime.now(timezone.utc)

    async def _update_sysinfo(self, target_id: int, s: dict, version, modules) -> None:
        async with SessionLocal() as db:
            t = await db.get(Target, target_id)
            if t:
                self._apply_sysinfo(t, s, version, modules)
                await db.commit()

    async def _set_status(self, target_id: int, st: str) -> None:
        async with SessionLocal() as db:
            t = await db.get(Target, target_id)
            if t:
                t.status = st
                t.last_seen = datetime.now(timezone.utc)
                await db.commit()

    async def _touch(self, target_id: int) -> None:
        await self._set_status(target_id, "online")

    async def reaper(self) -> None:
        """연결이 없는데 online 으로 남은 대상 정리."""
        while True:
            await asyncio.sleep(30)
            try:
                limit = datetime.now(timezone.utc) - timedelta(seconds=settings_store.get("agent_offline_after_sec"))
                async with SessionLocal() as db:
                    rows = (await db.execute(select(Target).where(Target.connection == "agent",
                                                                  Target.status == "online"))).scalars()
                    for t in rows:
                        ls = t.last_seen
                        if ls is not None and ls.tzinfo is None:
                            ls = ls.replace(tzinfo=timezone.utc)
                        if t.id not in self.conns or (ls and ls < limit):
                            t.status = "offline"
                    await db.commit()
            except Exception as e:  # noqa
                log.warning("reaper: %s", e)


hub = AgentHub()


def _ip_in(ip: str, cidrs: list[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for c in cidrs:
        try:
            if a in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            continue
    return False
