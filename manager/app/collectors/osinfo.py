"""에이전트리스(SSH/WinRM) 대상의 OS 정보·호스트명 수집.

등록 직후·접속 정보 변경 시 자동으로, [접속 확인] 시 다시 수집한다.
OS 정보를 관리자가 직접 지정한 대상(os_manual)은 호스트명·아키텍처만 갱신한다.
"""
from __future__ import annotations

import asyncio
import logging
import re

from ..db import SessionLocal
from ..models import Credential, Target
from . import ssh as ssh_col
from .base import ExecError

log = logging.getLogger("hs.osinfo")

# Solaris 10 /bin/sh(Bourne) 도 동작하도록 $( ) 대신 백틱 사용
SSH_PROBE = r"""
echo "@@K hostname=`hostname 2>/dev/null`"
echo "@@K uname_s=`uname -s 2>/dev/null`"
echo "@@K uname_r=`uname -r 2>/dev/null`"
echo "@@K uname_v=`uname -v 2>/dev/null`"
echo "@@K arch=`uname -m 2>/dev/null`"
if [ -f /etc/os-release ]; then
  ( . /etc/os-release; echo "@@K os_name=$NAME"; echo "@@K os_version=$VERSION_ID" )
fi
[ -f /etc/redhat-release ] && echo "@@K redhat=`head -1 /etc/redhat-release`"
[ -f /etc/release ] && echo "@@K release=`head -1 /etc/release`"
command -v oslevel >/dev/null 2>&1 && echo "@@K oslevel=`oslevel -s 2>/dev/null`"
true
"""

WIN_PROBE = ["/c", "wmic os get Caption,Version,OSArchitecture /value & echo @@HOST=%COMPUTERNAME%"]


def parse_ssh(out: str) -> dict:
    kv = {}
    for line in out.splitlines():
        m = re.match(r"^@@K (\w+)=(.*)$", line.strip())
        if m:
            kv[m.group(1)] = m.group(2).strip().strip('"')
    s = kv.get("uname_s", "").lower()
    info = {"hostname": kv.get("hostname", ""), "arch": kv.get("arch", "")}
    if s.startswith("aix"):
        ver = f"{kv.get('uname_v', '')}.{kv.get('uname_r', '')}".strip(".")
        if kv.get("oslevel"):
            ver += f" ({kv['oslevel']})"
        info.update(os_family="aix", os_name="AIX", os_version=ver, platform="unix")
    elif s.startswith("sunos"):
        m = re.search(r"Solaris\s+(\d+(?:\.\d+)?)", kv.get("release", ""))
        ver = m.group(1) if m else re.sub(r"^5\.", "", kv.get("uname_r", ""))
        info.update(os_family="solaris", os_name="Solaris", os_version=ver, platform="unix")
    elif s.startswith("hp-ux"):
        info.update(os_family="hpux", os_name="HP-UX", os_version=kv.get("uname_r", ""), platform="unix")
    else:
        name, ver = kv.get("os_name", ""), kv.get("os_version", "")
        if not name and kv.get("redhat"):  # CentOS/RHEL 6 등 os-release 없는 경우
            m = re.match(r"^(.*?)\s+release\s+([\d.]+)", kv["redhat"])
            name, ver = (m.group(1), m.group(2)) if m else (kv["redhat"], "")
        info.update(os_family="linux", os_name=name or "Linux", os_version=ver or kv.get("uname_r", ""), platform="unix")
    return info


def parse_win(out: str) -> dict:
    kv = {}
    for line in out.replace("\r", "").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    arch = kv.get("OSArchitecture", "")
    return {"hostname": kv.get("@@HOST", ""), "os_family": "windows", "platform": "windows",
            "os_name": re.sub(r"^Microsoft\s+", "", kv.get("Caption", "")) or "Windows",
            "os_version": kv.get("Version", ""), "arch": "amd64" if "64" in arch else ("386" if arch else "")}


async def collect(t: Target) -> dict:
    async with SessionLocal() as db:
        cred = await db.get(Credential, t.credential_id) if t.credential_id else None
    if not cred:
        raise ExecError("자격증명이 지정되지 않았습니다")
    if t.connection == "ssh":
        conn = await ssh_col.connect(t, cred)
        try:
            r = await conn.run(SSH_PROBE, check=False, timeout=30)
            return parse_ssh(str(r.stdout))
        finally:
            conn.close()
    if t.connection == "network":
        from . import netcli
        info = await netcli.probe(t)
        return {k: v for k, v in info.items() if k not in ("log", "raw")}
    if t.connection == "winrm":
        from . import winrm as winrm_col

        def _w():
            r = winrm_col._session(t, cred).run_cmd("cmd", WIN_PROBE)
            return r.std_out.decode("cp949", errors="replace")
        return parse_win(await asyncio.to_thread(_w))
    raise ExecError("에이전트리스 대상이 아닙니다")


def apply(t: Target, info: dict) -> None:
    if info.get("hostname"):
        t.hostname = info["hostname"][:255]
    if info.get("arch"):
        t.arch = info["arch"][:32]
    if t.os_manual:
        return
    for f in ("os_family", "os_name", "os_version", "platform"):
        if info.get(f):
            setattr(t, f, str(info[f])[:128])
    # 이름을 따로 정하지 않아 IP 로 표시되던 서버는 호스트명으로
    if info.get("hostname") and t.name in ("", t.ip):
        t.name = info["hostname"][:128]


async def refresh(target_id: int) -> dict | None:
    async with SessionLocal() as db:
        t = await db.get(Target, target_id)
        if not t or t.connection not in ("ssh", "winrm", "network") or not t.credential_id:
            return None
        try:
            info = await collect(t)
        except Exception as e:  # noqa: BLE001 - 백그라운드 수집 실패는 기록만
            log.info("OS 정보 수집 실패 %s(%s): %s", t.name, t.ip, e)
            return None
        apply(t, info)
        await db.commit()
        return info


_bg: set[asyncio.Task] = set()


def refresh_later(target_ids: list[int]) -> None:
    """요청 응답을 늦추지 않도록 백그라운드에서 수집."""
    async def _run():
        sem = asyncio.Semaphore(10)

        async def one(i):
            async with sem:
                await refresh(i)
        await asyncio.gather(*(one(i) for i in target_ids))
    if target_ids:
        task = asyncio.create_task(_run())
        _bg.add(task)
        task.add_done_callback(_bg.discard)
