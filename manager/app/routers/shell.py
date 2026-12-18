"""웹 원격 쉘.

보안 설계
- 사용 권한: master 만, 대상의 shell_allowed, 시스템 설정 shell_enabled
- 접속 사유 입력(필수) → 60초 1회용 티켓 발급 → WebSocket 접속 (비밀번호 재확인 없음)
- 모든 입력/출력/명령 기록(ShellEvent) → 세션 재생, 차단 명령 패턴 검사, 유휴/최대 시간 제한
"""
from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from .. import settings_store
from ..agent_hub import hub
from ..audit import audit
from ..collectors import ssh as ssh_col
from ..collectors.base import ExecError
from ..db import SessionLocal, get_db
from ..deps import client_ip, current_user, in_scope, ip_allowed, require
from ..models import Credential, ShellEvent, ShellSession, Target, User
from ..security import make_jwt, read_jwt

router = APIRouter(tags=["shell"])
_used_tickets: dict[str, float] = {}


def can_shell(u: User) -> bool:
    return u.role == "master"


class TicketIn(BaseModel):
    target_id: int
    reason: str = ""
    cols: int = 120
    rows: int = 32


@router.post("/api/shell/ticket")
async def ticket(body: TicketIn, request: Request, u: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    ip = client_ip(request)
    t = await db.get(Target, body.target_id)
    deny = None
    if not settings_store.get("shell_enabled"):
        deny = "원격 쉘 기능이 꺼져 있습니다"
    elif not can_shell(u):
        deny = "원격 쉘은 master 계정만 사용할 수 있습니다"
    elif not t or not in_scope(u, t.group_id):
        deny = "대상을 찾을 수 없습니다"
    elif not t.shell_allowed:
        deny = "이 서버는 원격 쉘이 허용되지 않습니다"
    elif t.connection == "winrm":
        deny = "WinRM 대상은 대화형 쉘을 지원하지 않습니다"
    elif t.connection == "network":
        deny = "네트워크 장비는 웹 쉘을 지원하지 않습니다 (점검은 읽기 전용 show 명령만 사용)"
    elif not body.reason.strip():
        deny = "접속 사유를 입력하세요"
    if deny:
        await audit(db, u.username, "shell.ticket", t.name if t else str(body.target_id), {"reason": deny}, ip, False)
        raise HTTPException(403, deny)
    jti = uuid.uuid4().hex
    tk = make_jwt({"sub": str(u.id), "tv": u.token_version, "typ": "shell", "tid": t.id, "jti": jti,
                   "reason": body.reason[:500], "cols": body.cols, "rows": body.rows}, 1)
    return {"ticket": tk}


class Recorder:
    """입출력 기록 (출력은 1초 단위로 묶어 저장)."""

    def __init__(self, sid: int):
        self.sid = sid
        self.buf: list[tuple[str, str, datetime]] = []
        self.lock = asyncio.Lock()

    def add(self, kind: str, data: str):
        self.buf.append((kind, data, datetime.now(timezone.utc)))

    async def flush(self):
        async with self.lock:
            if not self.buf:
                return
            items, self.buf = self.buf, []
            merged: list[list] = []
            for k, d, ts in items:
                if merged and merged[-1][0] == k and k in ("out", "in") and (ts - merged[-1][2]).total_seconds() < 1:
                    merged[-1][1] += d
                else:
                    merged.append([k, d, ts])
            async with SessionLocal() as db:
                for k, d, ts in merged:
                    db.add(ShellEvent(session_id=self.sid, kind=k, data=d, ts=ts))
                await db.commit()


class LineTracker:
    """PTY 입력에서 현재 명령 줄 추적 (차단 패턴 검사 및 명령 감사용, 최선 노력 방식)."""

    def __init__(self):
        self.line = ""
        self.esc = False

    def feed(self, data: str) -> list[str]:
        done = []
        for ch in data:
            if self.esc:
                if ch.isalpha() or ch == "~":
                    self.esc = False
                continue
            if ch == "\x1b":
                self.esc = True
            elif ch in ("\r", "\n"):
                done.append(self.line)
                self.line = ""
            elif ch in ("\x7f", "\b"):
                self.line = self.line[:-1]
            elif ch in ("\x15", "\x03"):
                self.line = ""
            elif ch >= " ":
                self.line += ch
        return done


def blocked(line: str) -> str | None:
    for p in settings_store.get("shell_blocked_patterns") or []:
        try:
            if re.search(p, line, re.I):
                return p
        except re.error:
            continue
    return None


@router.websocket("/ws/shell")
async def shell_ws(ws: WebSocket):
    await ws.accept()
    ip = ws.client.host if ws.client else ""
    try:
        data = read_jwt(ws.query_params.get("ticket", ""))
        assert data.get("typ") == "shell" and data["jti"] not in _used_tickets and ip_allowed(ip)
    except Exception:
        await ws.send_text(json.dumps({"type": "error", "message": "유효하지 않거나 만료된 접속 티켓"}))
        await ws.close()
        return
    now_ts = time.time()
    for k, v in list(_used_tickets.items()):
        if v < now_ts - 300:
            _used_tickets.pop(k, None)
    _used_tickets[data["jti"]] = now_ts

    async with SessionLocal() as db:
        u = await db.get(User, int(data["sub"]))
        t = await db.get(Target, int(data["tid"]))
        if not u or not u.is_active or u.token_version != data.get("tv") or not t:
            await ws.close()
            return
        sess = ShellSession(user_id=u.id, username=u.username, target_id=t.id, target_name=t.name, client_ip=ip,
                            reason=data.get("reason", ""))
        db.add(sess)
        await db.commit()
        sid_db = sess.id
        await audit(db, u.username, "shell.open", t.name, {"session_id": sid_db, "reason": sess.reason}, ip)
        target, username = t, u.username

    rec = Recorder(sid_db)
    tracker = LineTracker()
    line_mode = target.platform == "windows"  # Windows 에이전트는 파이프 기반 → 브라우저에서 줄 단위 입력
    last_activity = time.monotonic()
    started = time.monotonic()
    closed = asyncio.Event()
    blocked_n = 0

    async def to_browser(obj):
        try:
            await ws.send_text(json.dumps(obj, ensure_ascii=False))
        except Exception:
            closed.set()

    # ---- 백엔드 연결 (에이전트 or SSH)
    backend_send = None
    backend_close = None
    ssh_conn = None
    if target.connection == "agent":
        conn = hub.get(target.id)
        if not conn:
            await to_browser({"type": "error", "message": "에이전트가 오프라인입니다"})
            await ws.close()
            return
        sid = uuid.uuid4().hex

        async def on_evt(op, args):
            if op == "output":
                s = args.get("data", "")
                rec.add("out", s)
                await to_browser({"type": "output", "data": s})
            elif op == "closed":
                await to_browser({"type": "closed", "message": args.get("reason", "세션 종료")})
                closed.set()
        conn.listeners[sid] = on_evt
        try:
            info = await conn.request("shell", "open", {"sid": sid, "cols": data.get("cols", 120),
                                                        "rows": data.get("rows", 32)}, 20)
            line_mode = bool(info.get("line_mode", line_mode))
        except Exception as e:
            conn.listeners.pop(sid, None)
            await to_browser({"type": "error", "message": f"쉘 열기 실패: {e}"})
            await ws.close()
            return

        async def backend_send(s: str):
            await conn.event("shell", "input", {"sid": sid, "data": s})

        async def backend_resize(c, r):
            await conn.event("shell", "resize", {"sid": sid, "cols": c, "rows": r})

        async def backend_close():
            conn.listeners.pop(sid, None)
            try:
                await conn.event("shell", "close", {"sid": sid})
            except Exception:
                pass
    else:  # ssh
        async with SessionLocal() as db:
            cred = await db.get(Credential, target.credential_id) if target.credential_id else None
        if not cred:
            await to_browser({"type": "error", "message": "SSH 자격증명이 없습니다"})
            await ws.close()
            return
        try:
            ssh_conn = await ssh_col.connect(target, cred)
            proc = await ssh_conn.create_process(term_type="xterm-256color",
                                                 term_size=(data.get("cols", 120), data.get("rows", 32)),
                                                 encoding="utf-8", errors="replace")
        except (ExecError, Exception) as e:
            await to_browser({"type": "error", "message": f"SSH 접속 실패: {e}"})
            await ws.close()
            return
        line_mode = False

        async def pump():
            try:
                while True:
                    s = await proc.stdout.read(4096)
                    if not s:
                        break
                    rec.add("out", s)
                    await to_browser({"type": "output", "data": s})
            finally:
                await to_browser({"type": "closed", "message": "SSH 세션 종료"})
                closed.set()
        pump_task = asyncio.create_task(pump())

        async def backend_send(s: str):
            proc.stdin.write(s)

        async def backend_resize(c, r):
            proc.change_terminal_size(c, r)

        async def backend_close():
            pump_task.cancel()
            proc.close()
            ssh_conn.close()

    await to_browser({"type": "ready", "line_mode": line_mode, "target": target.name, "session_id": sid_db,
                      "notice": "이 세션의 모든 입력과 출력은 기록됩니다."})
    rec.add("sys", f"session start (line_mode={line_mode})")

    async def flusher():
        nonlocal last_activity
        idle = settings_store.get("shell_idle_timeout_min") * 60
        maxs = settings_store.get("shell_max_session_min") * 60
        while not closed.is_set():
            await asyncio.sleep(1)
            await rec.flush()
            if time.monotonic() - last_activity > idle:
                await to_browser({"type": "closed", "message": "유휴 시간 초과로 종료되었습니다"})
                rec.add("sys", "idle timeout")
                closed.set()
            elif time.monotonic() - started > maxs:
                await to_browser({"type": "closed", "message": "최대 세션 시간 초과로 종료되었습니다"})
                rec.add("sys", "max session time")
                closed.set()
    flush_task = asyncio.create_task(flusher())

    async def receiver():
        nonlocal last_activity, blocked_n
        try:
            while not closed.is_set():
                msg = json.loads(await ws.receive_text())
                last_activity = time.monotonic()
                typ = msg.get("type")
                if typ == "resize":
                    await backend_resize(int(msg.get("cols", 120)), int(msg.get("rows", 32)))
                    continue
                if typ != "input":
                    continue
                s = str(msg.get("data", ""))
                if line_mode:  # 줄 단위: 정확히 검사 가능
                    line = s.rstrip("\r\n")
                    hit = blocked(line)
                    if hit:
                        blocked_n += 1
                        rec.add("block", line)
                        await to_browser({"type": "blocked", "message": f"차단된 명령입니다 (정책: {hit})"})
                        continue
                    rec.add("cmd", line)
                    await backend_send(line + "\r\n")
                    continue
                # PTY: 엔터 입력 시 추적 중인 줄 검사
                rec.add("in", s)
                if "\r" in s or "\n" in s:
                    pre_line = tracker.line
                    cut = min(i for i in (s.find("\r"), s.find("\n")) if i >= 0)
                    candidate = (pre_line + s[:cut])
                    # 제어문자 처리 반영
                    tmp = LineTracker()
                    tmp.line = pre_line
                    tmp.feed(s[:cut])
                    candidate = tmp.line
                    hit = blocked(candidate)
                    if hit:
                        blocked_n += 1
                        rec.add("block", candidate)
                        tracker.line = ""
                        await backend_send("\x15")  # 줄 지우기 (실행하지 않음)
                        await to_browser({"type": "blocked", "message": f"차단된 명령입니다 (정책: {hit})"})
                        continue
                for done in tracker.feed(s):
                    if done.strip():
                        rec.add("cmd", done)
                await backend_send(s)
        except Exception:
            pass
        finally:
            closed.set()

    recv_task = asyncio.create_task(receiver())
    await closed.wait()
    recv_task.cancel()
    try:
        await backend_close()
    except Exception:
        pass
    rec.add("sys", "session end")
    flush_task.cancel()
    await rec.flush()
    async with SessionLocal() as db:
        s = await db.get(ShellSession, sid_db)
        s.ended_at = datetime.now(timezone.utc)
        s.blocked_count = blocked_n
        await db.commit()
        await audit(db, username, "shell.close", target.name, {"session_id": sid_db, "blocked": blocked_n}, ip)
    try:
        await ws.close()
    except Exception:
        pass


# ------------------------------------------------------------ 세션 기록 / 재생
@router.get("/api/shell/sessions")
async def sessions(target_id: int | None = None, username: str = "", page: int = 1, size: int = 50,
                   me: User = Depends(require("master")), db: AsyncSession = Depends(get_db)):
    q = select(ShellSession)
    if me.role != "master":  # admin 은 자기 세션만
        q = q.where(ShellSession.user_id == me.id)
    if target_id:
        q = q.where(ShellSession.target_id == target_id)
    if username:
        q = q.where(ShellSession.username == username)
    total = (await db.execute(select(func.count()).select_from(q.subquery()))).scalar()
    rows = (await db.execute(q.order_by(ShellSession.id.desc()).offset((page - 1) * size).limit(size))).scalars()
    return {"total": total, "items": [{"id": s.id, "username": s.username, "target_name": s.target_name,
                                       "client_ip": s.client_ip, "reason": s.reason, "started_at": s.started_at,
                                       "ended_at": s.ended_at, "blocked_count": s.blocked_count} for s in rows]}


@router.get("/api/shell/sessions/{sid}/events")
async def events(sid: int, request: Request, me: User = Depends(require("master")), db: AsyncSession = Depends(get_db)):
    s = await db.get(ShellSession, sid)
    if not s or (me.role != "master" and s.user_id != me.id):
        raise HTTPException(404)
    rows = (await db.execute(select(ShellEvent).where(ShellEvent.session_id == sid).order_by(ShellEvent.id))).scalars()
    await audit(db, me.username, "shell.replay", s.target_name, {"session_id": sid}, client_ip(request))
    return [{"ts": e.ts, "kind": e.kind, "data": e.data} for e in rows]
