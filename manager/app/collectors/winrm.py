"""에이전트리스 WinRM 수집기 (Go 에이전트를 지원하지 않는 Windows Server 2008 등)."""
from __future__ import annotations

import asyncio
import base64
import time
import uuid

import winrm

from .. import settings_store
from ..db import SessionLocal
from ..models import Credential, Target
from ..security import decrypt
from .base import ExecError, ExecResult

CHUNK = 6000


def _session(target: Target, cred: Credential) -> winrm.Session:
    host = target.ip or target.hostname
    port = target.port or 5985
    scheme = "https" if port == 5986 else "http"
    return winrm.Session(f"{scheme}://{host}:{port}/wsman", auth=(cred.username, decrypt(cred.secret_enc)),
                         transport="ntlm", server_cert_validation="ignore",
                         read_timeout_sec=settings_store.get("scan_default_timeout") + 60,
                         operation_timeout_sec=settings_store.get("scan_default_timeout"))


def _run_sync(target, cred, shell, script, encoding, timeout) -> ExecResult:
    s = _session(target, cred)
    ext = {"cmd": ".bat", "powershell": ".ps1"}.get(shell, ".txt")
    name = f"hs_{uuid.uuid4().hex}{ext}"
    # 파일 인코딩: cmd 는 시스템 ANSI(기본 CP949), powershell 은 UTF-8 BOM
    if shell == "cmd" and encoding == "ansi":
        raw = script.replace("\n", "\r\n").encode("cp949", errors="replace")
    else:
        raw = b"\xef\xbb\xbf" + script.encode("utf-8")
    b64 = base64.b64encode(raw).decode()
    t0 = time.monotonic()
    p = f"$env:TEMP\\{name}"
    s.run_ps(f"[IO.File]::WriteAllBytes(\"{p}\", [byte[]]@())")
    for i in range(0, len(b64), CHUNK):
        part = b64[i:i + CHUNK]
        r = s.run_ps(f"$b=[Convert]::FromBase64String('{part}'); $f=[IO.File]::Open(\"{p}\",'Append'); $f.Write($b,0,$b.Length); $f.Close()")
        if r.status_code != 0:
            raise ExecError("스크립트 전송 실패: " + r.std_err.decode(errors="replace")[:300])
    if shell == "cmd":
        r = s.run_cmd("cmd", ["/c", f"cd /d %TEMP% && {name} /q & del {name}"])
        dec = "cp949"
    else:
        r = s.run_cmd("powershell", ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", f"%TEMP%\\{name}"])
        s.run_ps(f"Remove-Item \"{p}\" -Force")
        dec = "utf-8"
    return ExecResult(r.std_out.decode(dec, errors="replace"), r.std_err.decode(dec, errors="replace"),
                      r.status_code, int((time.monotonic() - t0) * 1000))


async def run(target: Target, shell: str, script: str, encoding: str, timeout: int) -> ExecResult:
    async with SessionLocal() as db:
        cred = await db.get(Credential, target.credential_id) if target.credential_id else None
    if not cred:
        raise ExecError("WinRM 자격증명이 지정되지 않았습니다")
    try:
        return await asyncio.wait_for(asyncio.to_thread(_run_sync, target, cred, shell, script, encoding, timeout),
                                      timeout + 120)
    except asyncio.TimeoutError:
        return ExecResult("", "", None, timeout * 1000, timed_out=True)
    except ExecError:
        raise
    except Exception as e:
        raise ExecError(f"WinRM 실행 실패: {e}")


async def test_connection(target: Target) -> dict:
    async with SessionLocal() as db:
        cred = await db.get(Credential, target.credential_id) if target.credential_id else None
    if not cred:
        raise ExecError("WinRM 자격증명이 지정되지 않았습니다")

    def _t():
        r = _session(target, cred).run_cmd("cmd", ["/c", "ver && hostname && whoami"])
        return {"output": r.std_out.decode("cp949", errors="replace")}
    try:
        return await asyncio.to_thread(_t)
    except Exception as e:
        raise ExecError(f"WinRM 접속 실패: {e}")
