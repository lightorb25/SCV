"""자동 조치 스크립트: 항목별 조치 본문 로드, 실행 스크립트 조립, 출력 파싱.

조치 본문은 seed_fixes/*.sh, *.ps1 에 항목별(#@@ 코드 | 위험도 | OS | 영향)로 들어 있고, 공통 함수(lib)가
미리보기(preview)·적용(apply)·되돌리기(rollback) 세 가지 모드를 처리한다.
UNIX 조치는 점검 팩의 공통부(prelude)를 함께 실행해 점검과 같은 기준·같은 탐지 결과를 쓴다.

출력 마커
  @@FX@@ BEGIN <code>
  ...변경 내용...
  @@FX@@ RESULT <code> <상태> <메시지>
  @@FX@@ END <code>
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

FIX_DIR = Path(__file__).resolve().parents[1] / "seed_fixes"
MARK = "@@FX@@"
PACK_FILES = {"unix-server": ("unix-server.sh", "sh"), "unix-web": ("unix-web.sh", "sh"),
              "windows-server": ("windows-server.ps1", "powershell"), "windows-web": ("windows-web.ps1", "powershell")}
RISKS = ("낮음", "중간", "높음")
STATUSES = ("CHANGED", "PLANNED", "NOCHANGE", "SKIP", "INUSE", "FAILED")


@dataclass
class FixParam:
    name: str
    label: str
    default: str
    pattern: str


@dataclass
class Fix:
    pack_key: str
    code: str
    risk: str
    os: str  # linux | all
    impact: str
    body: str
    params: list[FixParam] = field(default_factory=list)


@dataclass
class FixPack:
    key: str
    shell: str
    common: str
    fixes: dict[str, Fix]


def _parse(key: str, shell: str, text: str) -> FixPack:
    common, fixes = "", {}
    for block in re.split(r"^(?=#@@ )", text, flags=re.M)[1:]:
        head, _, rest = block.partition("\n")
        cols = [c.strip() for c in head[4:].split("|", 3)]
        if cols[0] == "COMMON":
            common = rest
            continue
        code, risk, osname, impact = cols
        params, body = [], []
        for line in rest.split("\n"):
            if line.startswith("#@@param "):
                # 정규식에 | 가 들어갈 수 있으므로 앞의 네 칸만 나눈다
                _, name, label, default, pattern = [c.strip() for c in line[9:].split("|", 4)]
                params.append(FixParam(name, label, default, pattern))
            else:
                body.append(line)
        fixes[code] = Fix(key, code, risk, osname, impact, "\n".join(body).strip("\n"), params)
    return FixPack(key, shell, common, fixes)


@lru_cache(maxsize=None)
def fix_pack(key: str) -> FixPack | None:
    if key not in PACK_FILES:
        return None
    fname, shell = PACK_FILES[key]
    return _parse(key, shell, (FIX_DIR / fname).read_text(encoding="utf-8"))


def get_fix(pack_key: str, code: str) -> Fix | None:
    p = fix_pack(pack_key)
    return p.fixes.get(code) if p else None


def all_fixes() -> list[Fix]:
    return [f for k in PACK_FILES for f in fix_pack(k).fixes.values()]


def check_params(fixes: list[Fix], given: dict[str, str]) -> dict[str, str]:
    """입력값 검증. 스크립트에 그대로 들어가므로 항목이 정한 정규식을 통과한 값만 쓴다."""
    out: dict[str, str] = {}
    for f in fixes:
        for p in f.params:
            v = str(given.get(p.name, p.default)).strip()
            if not re.fullmatch(p.pattern.removeprefix("^").removesuffix("$"), v):
                raise ValueError(f"{f.code} '{p.label}' 값이 올바르지 않습니다: {v[:50]}")
            out[p.name] = v
    return out


def _sh_quote(v: str) -> str:
    return "'" + v.replace("'", "'\\''") + "'"


def _ps_quote(v: str) -> str:
    return "'" + v.replace("'", "''") + "'"


def _header(shell: str, mode: str, token: str, params: dict[str, str], ctx: dict[str, str]) -> str:
    if shell == "sh":
        kv = {"FX_MODE": mode, "FX_JOB": token, "FX_OKUSE": "", "FX_CONN": ctx.get("conn", ""), "FX_USER": ctx.get("user", ""),
              "FX_BECOME": ctx.get("become", ""), **{f"FX_P_{k}": v for k, v in params.items()}}
        return "\n".join(f"{k}={_sh_quote(v)}" for k, v in kv.items()) + "\n"
    lines = [f"$FX_MODE = {_ps_quote(mode)}", f"$FX_JOB = {_ps_quote(token)}", "$FX_OKUSE = @()", "$FX_P = @{}"]
    lines += [f"$FX_P[{_ps_quote(k)}] = {_ps_quote(v)}" for k, v in params.items()]
    return "\n".join(lines) + "\n"


SH_PATH = """OS=`uname -s`
case "$OS" in
  SunOS) PATH=/usr/xpg4/bin:/usr/bin:/usr/sbin:/sbin:$PATH ;;
  *) PATH=/usr/bin:/bin:/usr/sbin:/sbin:$PATH ;;
esac
export PATH; LC_ALL=C; export LC_ALL
"""


def build(pack_key: str, codes: list[str], mode: str, token: str, params: dict[str, str] | None = None,
          ctx: dict[str, str] | None = None, prelude: str = "") -> tuple[str, str]:
    """(셸, 스크립트). rollback 은 서버에 남은 기록만 쓰므로 항목·공통부가 필요 없다."""
    fp = fix_pack(pack_key)
    if fp is None or mode not in ("preview", "apply", "rollback") or not re.fullmatch(r"[0-9A-Za-z_-]+", token):
        raise ValueError("조치 요청이 올바르지 않습니다")
    lib = (FIX_DIR / ("lib.sh" if fp.shell == "sh" else "lib.ps1")).read_text(encoding="utf-8")
    head = _header(fp.shell, mode, token, params or {}, ctx or {})
    if fp.shell == "sh":
        # Solaris 의 구형 /bin/sh 는 POSIX 문법을 모르므로 가장 먼저 xpg4 셸로 다시 실행한다
        parts = ["#!/bin/sh", 'if [ "`uname -s`" = "SunOS" ] && [ -z "$SCV_REEXEC" ] && [ -x /usr/xpg4/bin/sh ]; then\n'
                 '  SCV_REEXEC=1; export SCV_REEXEC\n  exec /usr/xpg4/bin/sh "$0" "$@"\nfi', head]
        if mode == "rollback":
            return "sh", "\n".join([*parts, SH_PATH, lib]) + "\n"
        parts += [prelude, lib, fp.common]
        for c in codes:
            f = fp.fixes[c]
            fn = "fx_do_" + re.sub(r"\W", "_", c)
            parts.append(f"{fn}() {{\n{f.body}\n}}\nfx_run {c} {fn} {f.os}")
        return "sh", "\n".join(parts) + "\nexit 0\n"
    parts = [head, lib]
    if mode != "rollback":
        parts.append(fp.common)
        parts += [f"FX-Run '{c}' {{\n{fp.fixes[c].body}\n}}" for c in codes]
        parts.append("Remove-Item $FX_TMP -Recurse -Force -ErrorAction SilentlyContinue")
    return "powershell", "\n".join(parts) + "\nexit 0\n"


@dataclass
class FixOut:
    code: str
    status: str
    message: str
    output: str


def parse(stdout: str) -> dict[str, FixOut]:
    res: dict[str, FixOut] = {}
    cur, buf, st, msg = None, [], "", ""
    for line in stdout.replace("\r\n", "\n").split("\n"):
        if line.startswith(MARK + " "):
            parts = line[len(MARK) + 1:].split(" ", 3)
            if parts[0] == "BEGIN" and len(parts) > 1:
                cur, buf, st, msg = parts[1], [], "", ""
            elif parts[0] == "RESULT" and cur and len(parts) > 2:
                st, msg = parts[2], parts[3].strip().rstrip(";") if len(parts) > 3 else ""
            elif parts[0] == "END" and cur:
                res[cur] = FixOut(cur, st if st in STATUSES else "FAILED", msg, "\n".join(buf))
                cur = None
        elif cur:
            buf.append(line)
    if cur:
        res[cur] = FixOut(cur, "FAILED", "실행이 중간에 끊겼습니다. 되돌리기로 바뀐 부분을 복원할 수 있습니다", "\n".join(buf))
    return res
