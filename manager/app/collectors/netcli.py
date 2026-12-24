"""네트워크 장비(라우터·스위치) 에이전트리스 수집기.

SSH(기본) 또는 Telnet(대상별로 명시적으로 허용한 경우만, 평문) 으로 장비 CLI 에 접속해
페이징을 끄고, 필요하면 enable(특권 모드)로 올라간 뒤 점검 팩이 지정한 show 명령을 실행한다.
장비에는 아무것도 설치·저장하지 않는다 (설정 변경 명령은 보내지 않음).

점검 팩(shell=cli)의 조립 결과 형식
  - 첫 BEGIN 전의 줄 : 접속 직후 실행할 공통 명령 (# 로 시작하는 줄은 주석)
  - @@HS@@ BEGIN <code> ~ @@HS@@ END <code> 사이 : 항목이 실행할 명령 (한 줄에 하나)
출력은 기존 마커 프로토콜로 돌려주므로 파싱·판정은 서버 점검과 같은 경로를 탄다.
같은 명령은 한 번만 실행하고 결과를 재사용한다.
"""
from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass

import asyncssh

from .. import settings_store
from ..db import SessionLocal
from ..models import Credential, Target
from ..security import decrypt
from .base import ExecError, ExecResult
from .telnet import TelnetConn

MARK = "@@HS@@"


@dataclass
class Vendor:
    key: str
    name: str
    paging: list[str]
    enable: str | None = None  # 특권 모드 진입 명령
    prompt_end: str = r"[>#]"
    error_rx: str = r"^\s*% ?(Invalid|Incomplete|Ambiguous|Unknown|Unrecognized)|^\s*\^$|syntax error|unknown command"


# 벤더 드라이버. 새 벤더는 여기에 추가하고, 같은 os_family 를 os_match 로 지정한 점검 팩을 만든다.
VENDORS: dict[str, Vendor] = {
    "cisco_ios": Vendor("cisco_ios", "Cisco IOS / IOS-XE", ["terminal length 0", "terminal width 0"], "enable"),
    "cisco_nxos": Vendor("cisco_nxos", "Cisco NX-OS", ["terminal length 0", "terminal width 511"], None),
    "juniper_junos": Vendor("juniper_junos", "Juniper Junos", ["set cli screen-length 0", "set cli screen-width 0"],
                            None, r"[>#%]"),
    "generic": Vendor("generic", "기타 (페이징 해제 없음)", [], None, r"[>#$%]"),
}

MORE_RX = re.compile(r"\s*-+ ?\(?more[^\n\r]*?\)? ?-+\s*|<--- More --->", re.I)
LOGIN_RX = re.compile(r"(user ?name|login)\s*:\s*$", re.I)
PASS_RX = re.compile(r"pass(word|code)?\s*:\s*$", re.I)


def vendor_of(target: Target) -> Vendor:
    return VENDORS.get((target.os_family or "").lower(), VENDORS["cisco_ios"])


# ------------------------------------------------------------------ 전송 계층
class _SSHChan:
    def __init__(self, conn, proc):
        self.conn, self.proc = conn, proc

    async def read(self) -> str:
        return await self.proc.stdout.read(65536)

    def write(self, s: str) -> None:
        self.proc.stdin.write(s)

    def close(self) -> None:
        try:
            self.proc.close()
        finally:
            self.conn.close()


class _TelnetChan:
    def __init__(self, t: TelnetConn):
        self.t = t

    async def read(self) -> str:
        return await self.t.read(65536)

    def write(self, s: str) -> None:
        self.t.write(s)

    def close(self) -> None:
        self.t.close()


def _legacy(get_all, get_default) -> list[str]:
    """기본 알고리즘 + 구형 장비용 알고리즘 (기본값 우선)."""
    try:
        d = [a.decode() for a in get_default()]
        return d + [a.decode() for a in get_all() if a.decode() not in d and not a.startswith(b"gss")]
    except Exception:  # noqa: BLE001
        return []


def _ssh_algs() -> dict:
    from asyncssh import encryption, kex, mac, public_key
    kw = {"kex_algs": _legacy(kex.get_kex_algs, kex.get_default_kex_algs),
          "encryption_algs": _legacy(encryption.get_encryption_algs, encryption.get_default_encryption_algs),
          "mac_algs": _legacy(mac.get_mac_algs, mac.get_default_mac_algs),
          "server_host_key_algs": _legacy(public_key.get_public_key_algs, public_key.get_default_public_key_algs)}
    return {k: v for k, v in kw.items() if v}


class _HostKeyCheck(asyncssh.SSHClient):
    def __init__(self, expected: str | None):
        self.expected = expected
        self.seen: str | None = None

    def validate_host_public_key(self, host, addr, port, key) -> bool:
        self.seen = key.export_public_key().decode().strip()
        if self.expected and settings_store.get("ssh_strict_host_key"):
            return self.seen == self.expected.strip()
        return True


async def _open_ssh(target: Target, cred: Credential, timeout: float):
    holder: dict = {}

    def factory():
        holder["c"] = _HostKeyCheck(target.ssh_host_key)
        return holder["c"]

    secret = decrypt(cred.secret_enc)
    kw = dict(host=target.ip or target.hostname, port=target.port or 22, username=cred.username,
              known_hosts=None, client_factory=factory, connect_timeout=timeout, **_ssh_algs())
    if cred.kind == "ssh_key":
        kw.update(client_keys=[asyncssh.import_private_key(secret)], password=None)
    else:
        kw.update(password=secret, client_keys=None)
    try:
        conn = await asyncssh.connect(**kw)
    except asyncssh.HostKeyNotVerifiable:
        raise ExecError("SSH 호스트키가 등록된 값과 다릅니다 (장비 교체 또는 중간자 공격 가능성). 대상 설정에서 호스트키를 초기화하세요.")
    except (OSError, asyncssh.Error) as e:
        raise ExecError(f"SSH 접속 실패: {e}")
    c = holder.get("c")
    if c and c.seen and not target.ssh_host_key:
        async with SessionLocal() as db:
            t = await db.get(Target, target.id)
            if t and not t.ssh_host_key:
                t.ssh_host_key = c.seen
                await db.commit()
    try:
        proc = await conn.create_process(term_type="vt100", term_size=(511, 200), encoding="utf-8",
                                         errors="replace")
    except (OSError, asyncssh.Error) as e:
        conn.close()
        raise ExecError(f"SSH 셸 채널을 열 수 없습니다: {e}")
    return _SSHChan(conn, proc)


# ------------------------------------------------------------------ CLI 세션
class CliSession:
    def __init__(self, chan, vendor: Vendor, cmd_timeout: float):
        self.chan, self.vendor, self.cmd_timeout = chan, vendor, cmd_timeout
        self.buf = ""
        self.prompt_rx: re.Pattern | None = None
        self.prompt = ""
        self.log: list[str] = []  # 세션 진행 기록 (stderr 로 보관, 비밀번호는 넣지 않음)

    async def _read_until(self, pred, timeout: float) -> str:
        """pred(버퍼) 가 참이 될 때까지 읽는다. 페이징(--More--) 이 나오면 스페이스로 넘긴다."""
        loop = asyncio.get_running_loop()
        end = loop.time() + timeout
        while True:
            if pred(self.buf):
                out, self.buf = self.buf, ""
                return out
            left = end - loop.time()
            if left <= 0:
                raise asyncio.TimeoutError
            try:
                chunk = await asyncio.wait_for(self.chan.read(), left)
            except asyncio.TimeoutError:
                raise
            if not chunk:
                raise ExecError("장비가 연결을 끊었습니다")
            chunk = chunk.replace("\r\n", "\n").replace("\r", "")
            chunk = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]|\x08+ *\x08*", "", chunk)
            if MORE_RX.search(chunk[-80:]):
                chunk = MORE_RX.sub("\n", chunk)
                self.chan.write(" ")
            self.buf += chunk

    async def _quiet(self, wait: float = 1.0) -> str:
        """잠시 더 들어오는 출력이 없을 때까지 읽는다."""
        try:
            while True:
                chunk = await asyncio.wait_for(self.chan.read(), wait)
                if not chunk:
                    break
                self.buf += chunk.replace("\r\n", "\n").replace("\r", "")
        except asyncio.TimeoutError:
            pass
        out, self.buf = self.buf, ""
        return out

    def _set_prompt(self, text: str) -> None:
        last = [ln for ln in text.split("\n") if ln.strip()]
        line = last[-1].strip() if last else ""
        m = re.match(r"^(.*?)(\([^)]*\))?" + self.vendor.prompt_end + r"\s*$", line)
        base = (m.group(1) if m else line.rstrip(">#$% ")) or line
        self.prompt = line
        self.prompt_rx = re.compile(r"(^|\n)" + re.escape(base) + r"(\([^)\n]*\))?" + self.vendor.prompt_end + r"\s*$")

    def _at_prompt(self, s: str) -> bool:
        return bool(self.prompt_rx and self.prompt_rx.search(s))

    async def login_telnet(self, username: str, password: str, timeout: float) -> None:
        any_prompt = re.compile(r"(^|\n)[^\n]{1,80}" + self.vendor.prompt_end + r"\s*$")
        text = await self._read_until(lambda s: LOGIN_RX.search(s) or PASS_RX.search(s) or any_prompt.search(s),
                                      timeout)
        if LOGIN_RX.search(text):
            self.chan.write(username + "\n")
            text = await self._read_until(lambda s: PASS_RX.search(s) or any_prompt.search(s), timeout)
        if PASS_RX.search(text):
            self.chan.write(password + "\n")
            text = await self._read_until(
                lambda s: any_prompt.search(s) or LOGIN_RX.search(s) or "fail" in s.lower() or "denied" in s.lower(),
                timeout)
            if LOGIN_RX.search(text) or re.search(r"fail|denied|invalid", text, re.I):
                raise ExecError("Telnet 로그인 실패 (계정 또는 비밀번호 확인)")
        self._set_prompt(text)

    async def detect_prompt(self, timeout: float) -> None:
        any_prompt = re.compile(r"(^|\n)[^\n]{1,80}" + self.vendor.prompt_end + r"\s*$")
        text = await self._quiet(1.5)  # 배너·첫 프롬프트
        if not any_prompt.search(text):
            self.chan.write("\n")
            text = await self._read_until(lambda s: any_prompt.search(s), timeout)
            text += await self._quiet(0.5)  # 늦게 오는 프롬프트 비우기
        self._set_prompt(text)

    async def enable(self, secret: str) -> bool:
        """사용자 모드(>) 이면 enable 로 특권 모드(#) 진입."""
        if not self.vendor.enable or not self.prompt.endswith(">"):
            return self.prompt.endswith("#")
        self.chan.write(self.vendor.enable + "\n")
        text = await self._read_until(lambda s: PASS_RX.search(s) or self._at_prompt(s), self.cmd_timeout)
        if PASS_RX.search(text):
            self.chan.write(secret + "\n")
            text = await self._read_until(lambda s: self._at_prompt(s) or PASS_RX.search(s), self.cmd_timeout)
            if PASS_RX.search(text):  # 비밀번호 틀림 → 재요청 프롬프트. 빈 줄로 빠져나온다
                for _ in range(3):
                    self.chan.write("\n")
                    try:
                        text = await self._read_until(self._at_prompt, 5)
                        break
                    except asyncio.TimeoutError:
                        continue
        self._set_prompt(text)
        return self.prompt.endswith("#")

    async def cmd(self, command: str, timeout: float | None = None) -> str:
        self.chan.write(command + "\n")
        echo = command.strip()[:40]

        def done(buf: str) -> bool:
            # 남아 있던 이전 프롬프트에 속지 않도록, 명령 에코 뒤에 오는 프롬프트를 기다린다
            i = buf.find(echo) if echo else 0
            return i >= 0 and self._at_prompt(buf[i + len(echo):])
        out = await self._read_until(done, timeout or self.cmd_timeout)
        lines = out.split("\n")
        # 앞쪽 명령 에코 제거
        for i, ln in enumerate(lines[:3]):
            if command.strip() and command.strip()[:40] in ln:
                lines = lines[i + 1:]
                break
        # 끝 프롬프트 제거
        if lines and self._at_prompt("\n" + lines[-1]):
            lines = lines[:-1]
        return "\n".join(lines).strip("\n")

    def close(self) -> None:
        try:
            self.chan.write("exit\n")
        except Exception:  # noqa: BLE001
            pass
        self.chan.close()


async def open_session(target: Target, cred: Credential, cmd_timeout: float = 90) -> CliSession:
    vendor = vendor_of(target)
    ctimeout = float(settings_store.get("ssh_connect_timeout") or 15)
    proto = (target.net_proto or "ssh").lower()
    secret = decrypt(cred.secret_enc)
    if proto == "telnet":
        try:
            tc = await TelnetConn.open(target.ip or target.hostname, target.port or 23, ctimeout)
        except (OSError, asyncio.TimeoutError) as e:
            raise ExecError(f"Telnet 접속 실패: {e}")
        s = CliSession(_TelnetChan(tc), vendor, cmd_timeout)
        try:
            await s.login_telnet(cred.username, secret, ctimeout + 15)
        except asyncio.TimeoutError:
            s.close()
            raise ExecError("Telnet 로그인 프롬프트를 받지 못했습니다")
        except ExecError:
            s.close()
            raise
    else:
        s = CliSession(await _open_ssh(target, cred, ctimeout), vendor, cmd_timeout)
        try:
            await s.detect_prompt(ctimeout + 15)
        except asyncio.TimeoutError:
            s.close()
            raise ExecError("장비 프롬프트를 인식하지 못했습니다 (벤더 설정 확인)")
    s.log.append(f"접속: {proto.upper()} {target.ip or target.hostname}:{target.port or (23 if proto == 'telnet' else 22)}"
                 f" / 벤더 {vendor.name} / 프롬프트 '{s.prompt}'")
    for c in vendor.paging:
        try:
            await s.cmd(c, 15)
        except asyncio.TimeoutError:
            s.log.append(f"페이징 해제 명령 응답 없음: {c}")
    if cred.become == "enable" or (vendor.enable and s.prompt.endswith(">")):
        en_secret = decrypt(cred.become_secret_enc) if cred.become_secret_enc else secret
        try:
            ok = await s.enable(en_secret)
        except asyncio.TimeoutError:
            ok = False
        s.log.append("특권 모드(enable) 진입 " + ("성공" if ok else "실패 - 일부 명령(show running-config 등)이 거부될 수 있음"))
    return s


# ------------------------------------------------------------------ 팩 실행
def parse_plan(script: str) -> tuple[list[str], list[tuple[str, list[str]]]]:
    setup: list[str] = []
    items: list[tuple[str, list[str]]] = []
    cur: tuple[str, list[str]] | None = None
    for raw in script.replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if line.startswith(MARK + " BEGIN "):
            cur = (line.split(" ", 2)[2].strip(), [])
            continue
        if line.startswith(MARK + " END"):
            if cur:
                items.append(cur)
            cur = None
            continue
        if not line or line.startswith("#") or line.startswith("!"):
            continue
        (cur[1] if cur else setup).append(line)
    return setup, items


async def _cred(target: Target) -> Credential:
    async with SessionLocal() as db:
        cred = await db.get(Credential, target.credential_id) if target.credential_id else None
    if not cred:
        raise ExecError("접속 자격증명이 지정되지 않았습니다")
    if cred.kind == "winrm":
        raise ExecError("네트워크 장비에는 SSH 비밀번호/개인키 자격증명을 지정하세요")
    return cred


async def run(target: Target, shell: str, script: str, encoding: str, timeout: int) -> ExecResult:
    cred = await _cred(target)
    t0 = time.monotonic()
    setup, items = parse_plan(script)
    out: list[str] = []
    s: CliSession | None = None
    timed_out = False
    try:
        s = await open_session(target, cred)
        err_rx = re.compile(s.vendor.error_rx, re.I | re.M)
        cache: dict[str, str] = {}

        async def run_cmd(c: str) -> str:
            if c not in cache:
                try:
                    cache[c] = await s.cmd(c)
                except asyncio.TimeoutError:
                    cache[c] = "% [SCV] 명령 응답 시간 초과"
            return cache[c]

        async def body():
            for c in setup:
                await run_cmd(c)
            for code, cmds in items:
                out.append(f"{MARK} BEGIN {code}")
                bad = 0
                for c in cmds:
                    r = await run_cmd(c)
                    out.append(f"### {c}")
                    out.append(r)
                    if err_rx.search(r) or r.startswith("% [SCV]"):
                        bad = 1
                out.append(f"{MARK} EXIT {code} {bad}")
                out.append(f"{MARK} END {code}")
        try:
            await asyncio.wait_for(body(), timeout)
        except asyncio.TimeoutError:
            timed_out = True
    finally:
        if s:
            s.close()
    log = "\n".join(s.log) if s else ""
    return ExecResult("\n".join(out) + "\n", log, 0, int((time.monotonic() - t0) * 1000), timed_out=timed_out)


VERSION_CMDS = {"juniper_junos": "show version | no-more"}


async def probe(target: Target) -> dict:
    """show version 으로 호스트명·벤더·OS 버전을 수집."""
    cred = await _cred(target)
    s = await open_session(target, cred, 30)
    try:
        ver = await s.cmd(VERSION_CMDS.get(s.vendor.key, "show version"), 60)
        prompt = s.prompt
    except asyncio.TimeoutError:
        raise ExecError("show version 응답 시간 초과")
    finally:
        s.close()
    info = parse_version(ver)
    if not info.get("hostname"):
        info["hostname"] = re.sub(r"(\([^)]*\))?[>#%$]\s*$", "", prompt).split("@")[-1]
    info["log"] = "\n".join(s.log)
    info["raw"] = ver
    return info


def parse_version(ver: str) -> dict:
    v = ver or ""
    info: dict = {"platform": "network"}
    if re.search(r"NX-OS|Nexus", v):
        m = re.search(r"(?:NXOS|system):\s+version\s+(\S+)", v, re.I)
        info.update(os_family="cisco_nxos", os_name="Cisco NX-OS", os_version=m.group(1) if m else "")
    elif re.search(r"Cisco IOS|IOS-XE|IOS XE|Cisco Internetwork", v):
        m = re.search(r"Version\s+([^\s,]+)", v)
        name = "Cisco IOS-XE" if re.search(r"IOS-XE|IOS XE", v) else "Cisco IOS"
        info.update(os_family="cisco_ios", os_name=name, os_version=m.group(1) if m else "")
        h = re.search(r"^(\S+)\s+uptime is", v, re.M)
        if h:
            info["hostname"] = h.group(1)
        mdl = re.search(r"^[Cc]isco\s+(\S+).*?(?:processor|bytes of memory)", v, re.M)
        if mdl:
            info["arch"] = mdl.group(1)[:32]
    elif re.search(r"JUNOS|Junos", v):
        m = re.search(r"Junos:\s+(\S+)|JUNOS .*?\[(\S+)\]", v)
        h = re.search(r"Hostname:\s+(\S+)", v)
        mdl = re.search(r"Model:\s+(\S+)", v)
        info.update(os_family="juniper_junos", os_name="Juniper Junos",
                    os_version=(m.group(1) or m.group(2)) if m else "")
        if h:
            info["hostname"] = h.group(1)
        if mdl:
            info["arch"] = mdl.group(1)[:32]
    return info


async def test_connection(target: Target) -> dict:
    info = await probe(target)
    head = "\n".join((info.get("raw") or "").split("\n")[:15])
    return {"output": f"{info.get('log', '')}\n\n[show version]\n{head}"}
