"""에이전트리스 SSH 수집기 (AIX, Solaris 등). 스크립트를 임시 파일로 올린 뒤 실행하고 삭제한다."""
from __future__ import annotations

import asyncio
import shlex
import time
import uuid

import asyncssh

from .. import settings_store
from ..db import SessionLocal
from ..models import Credential, Target
from ..security import decrypt
from .base import ExecError, ExecResult


class _HostKeyCheck(asyncssh.SSHClient):
    def __init__(self, expected: str | None):
        self.expected = expected
        self.seen: str | None = None

    def validate_host_public_key(self, host, addr, port, key) -> bool:
        self.seen = key.export_public_key().decode().strip()
        if self.expected and settings_store.get("ssh_strict_host_key"):
            return self.seen == self.expected.strip()
        return True


async def connect(target: Target, cred: Credential):
    expected = target.ssh_host_key
    holder: dict = {}

    def factory():
        holder["c"] = _HostKeyCheck(expected)
        return holder["c"]

    kw = dict(host=target.ip or target.hostname, port=target.port or 22, username=cred.username,
              known_hosts=None, client_factory=factory,
              connect_timeout=settings_store.get("ssh_connect_timeout"),
              # 구형 AIX/Solaris sshd 호환
              kex_algs=None, encryption_algs=None)
    kw = {k: v for k, v in kw.items() if v is not None}
    secret = decrypt(cred.secret_enc)
    if cred.kind == "ssh_key":
        kw["client_keys"] = [asyncssh.import_private_key(secret)]
        kw["password"] = None
    else:
        kw["password"] = secret
        kw["client_keys"] = None
    try:
        conn = await asyncssh.connect(**kw)
    except asyncssh.HostKeyNotVerifiable:
        raise ExecError("SSH 호스트키가 등록된 값과 다릅니다 (서버 교체 또는 중간자 공격 가능성). 대상 설정에서 호스트키를 초기화하세요.")
    except (OSError, asyncssh.Error) as e:
        raise ExecError(f"SSH 접속 실패: {e}")
    c = holder.get("c")
    if c and c.seen and not expected:
        async with SessionLocal() as db:
            t = await db.get(Target, target.id)
            if t and not t.ssh_host_key:
                t.ssh_host_key = c.seen
                await db.commit()
    return conn


def _become_cmd(cred: Credential, inner: str) -> tuple[str, bool]:
    """(명령, pty 필요 여부)"""
    if cred.become == "sudo":
        return f"sudo -S -p '' {inner}", False
    if cred.become == "su":
        return f"su - root -c {shlex.quote(inner)}", True
    return inner, False


async def run(target: Target, shell: str, script: str, encoding: str, timeout: int) -> ExecResult:
    async with SessionLocal() as db:
        cred = await db.get(Credential, target.credential_id) if target.credential_id else None
    if not cred:
        raise ExecError("SSH 자격증명이 지정되지 않았습니다")
    path = f"/tmp/.hs_{uuid.uuid4().hex}.sh"
    t0 = time.monotonic()
    conn = await connect(target, cred)
    try:
        up = await conn.run(f"umask 077; cat > {path}", input=script, check=False, timeout=60)
        if up.exit_status != 0:
            raise ExecError(f"스크립트 전송 실패: {up.stderr}")
        inner = f"sh {path}"
        cmd, need_pty = _become_cmd(cred, inner)
        become_pw = decrypt(cred.become_secret_enc) if cred.become_secret_enc else (
            decrypt(cred.secret_enc) if cred.kind == "ssh_password" else "")
        try:
            if need_pty:
                proc = await conn.create_process(f"cd /tmp && {cmd}", term_type="dumb")
                out = []

                async def reader():
                    sent = False
                    while True:
                        chunk = await proc.stdout.read(4096)
                        if not chunk:
                            break
                        if not sent and "assword" in chunk:
                            proc.stdin.write(become_pw + "\n")
                            sent = True
                            continue
                        out.append(chunk)
                await asyncio.wait_for(reader(), timeout)
                await proc.wait()
                return ExecResult("".join(out), "", proc.exit_status, int((time.monotonic() - t0) * 1000))
            stdin = (become_pw + "\n") if cred.become == "sudo" else None
            r = await conn.run(f"cd /tmp && {cmd}", input=stdin, check=False, timeout=timeout)
            return ExecResult(str(r.stdout or ""), str(r.stderr or ""), r.exit_status,
                              int((time.monotonic() - t0) * 1000))
        except (asyncio.TimeoutError, asyncssh.TimeoutError):
            return ExecResult("", "", None, int((time.monotonic() - t0) * 1000), timed_out=True)
    finally:
        try:
            await conn.run(f"rm -f {path}", check=False, timeout=15)
        except Exception:
            pass
        conn.close()


async def test_connection(target: Target) -> dict:
    async with SessionLocal() as db:
        cred = await db.get(Credential, target.credential_id) if target.credential_id else None
    if not cred:
        raise ExecError("SSH 자격증명이 지정되지 않았습니다")
    conn = await connect(target, cred)
    try:
        r = await conn.run("uname -a; (cat /etc/os-release 2>/dev/null | head -3); oslevel -s 2>/dev/null; id",
                           check=False, timeout=30)
        return {"output": str(r.stdout)}
    finally:
        conn.close()


def detect_os(uname_out: str) -> dict:
    u = uname_out.lower()
    if u.startswith("aix"):
        return {"os_family": "aix", "os_name": "AIX"}
    if u.startswith("sunos"):
        return {"os_family": "solaris", "os_name": "Solaris"}
    if u.startswith("hp-ux"):
        return {"os_family": "hpux", "os_name": "HP-UX"}
    return {"os_family": "linux", "os_name": "Linux"}
