"""점검 팩 → 실행 스크립트 조립, 실행 출력 → 항목별 결과 파싱.

마커 프로토콜 (어댑터가 출력)
  @@HS@@ BEGIN <code>
  ...증적...
  @@HS@@ RESULT <code> <판정>
  @@HS@@ DETAIL <현황>
  @@HS@@ END <code>

사용자 정의 항목(judge_type != script)은 본문을 래퍼로 감싸 원문 출력과 종료코드를 마커로 받고,
판정은 매니저(judge.py)가 한다.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

MARK = "@@HS@@"

VERDICT_MAP = {
    "양호": "PASS", "PASS": "PASS",
    "취약": "FAIL", "FAIL": "FAIL",
    "수동점검": "MANUAL", "MANUAL": "MANUAL",
    "N/A": "NA", "NA": "NA",
}


@dataclass
class PackItem:
    kind: str  # check | shared
    code: str
    body: str
    judge_type: str = "script"  # script | regex_match | regex_not_match | exit_code | numeric | manual
    judge_expr: str = ""


@dataclass
class PackScript:
    shell: str  # sh | cmd | powershell
    prelude: str
    adapter: str
    subroutines: str
    items: list[PackItem] = field(default_factory=list)


def _wrap_custom(shell: str, it: PackItem) -> str:
    """판정을 매니저가 하는 항목: 원문 출력 + 종료코드만 마커로 감싼다."""
    c = it.code
    if shell == "sh":
        return (f'echo "{MARK} BEGIN {c}"\n( \n{it.body}\n) 2>&1\n'
                f'echo "{MARK} EXIT {c} $?"\necho "{MARK} END {c}"\n')
    if shell == "cmd":
        return (f'echo {MARK} BEGIN {c}\n{it.body}\n'
                f'echo {MARK} EXIT {c} !ERRORLEVEL!\necho {MARK} END {c}\n')
    # powershell
    return (f'[Console]::Out.WriteLine("{MARK} BEGIN {c}")\n'
            f'$global:LASTEXITCODE = 0\n'
            f'try {{ & {{\n{it.body}\n}} 2>&1 | Out-String -Width 4096 | ForEach-Object {{ [Console]::Out.Write($_) }} }} '
            f'catch {{ [Console]::Out.WriteLine($_.ToString()); $global:LASTEXITCODE = 1 }}\n'
            f'[Console]::Out.WriteLine("{MARK} EXIT {c} $LASTEXITCODE")\n'
            f'[Console]::Out.WriteLine("{MARK} END {c}")\n')


def _assemble_cli(pack: PackScript) -> str:
    """네트워크 장비(cli) 팩: 실행할 명령 목록. 접속·실행·마커 출력은 collectors/netcli.py 가 한다."""
    parts = [pack.prelude.rstrip("\n")] if pack.prelude.strip() else []
    for it in pack.items:
        if it.kind != "check":
            continue
        parts.append(f"{MARK} BEGIN {it.code}\n{it.body.strip()}\n{MARK} END {it.code}")
    return "\n".join(parts) + "\n"


def assemble(pack: PackScript, variables: dict[str, str] | None = None) -> str:
    if pack.shell == "cli":
        return _assemble_cli(pack)
    nl = "\r\n" if pack.shell == "cmd" else "\n"
    parts: list[str] = []
    prelude = pack.prelude
    if variables:
        prelude = _apply_variables(pack.shell, prelude, variables)
    parts.append(prelude)
    if pack.adapter:
        parts.append(pack.adapter)
    for it in pack.items:
        if it.kind == "check" and it.judge_type != "script":
            parts.append(_wrap_custom(pack.shell, it))
        else:
            parts.append(it.body)
    if pack.shell == "sh":
        parts.append("exit 0\n")
    elif pack.shell == "cmd":
        parts.append("endlocal\nexit /b 0\n")
        if pack.subroutines:
            parts.append(pack.subroutines)
    else:
        parts.append("exit 0\n")
    text = "\n".join(p.rstrip("\n") for p in parts) + "\n"
    if nl != "\n":
        text = text.replace("\r\n", "\n").replace("\n", nl)
    return text


_VAR_RES = {
    "sh": lambda k: re.compile(rf"^({re.escape(k)}=)(\"[^\"]*\"|\S*)", re.M),
    "cmd": lambda k: re.compile(rf'^(set "{re.escape(k)}=)([^"]*)(")', re.M),
    "powershell": lambda k: re.compile(rf"^(\${re.escape(k)}\s*=\s*)(\"[^\"]*\"|\S+)", re.M),
}


def _apply_variables(shell: str, prelude: str, variables: dict[str, str]) -> str:
    """prelude 의 [환경 설정] 변수 값을 웹 UI 설정값으로 치환."""
    for k, v in variables.items():
        rx = _VAR_RES[shell](k)
        if shell == "sh":
            prelude = rx.sub(lambda m: m.group(1) + '"' + v.replace('"', '') + '"', prelude, count=1)
        elif shell == "cmd":
            prelude = rx.sub(lambda m: m.group(1) + v.replace('"', '') + m.group(3), prelude, count=1)
        else:
            val = v if v in ("$true", "$false") or re.fullmatch(r"-?\d+", v) else '"' + v.replace('"', '`"') + '"'
            prelude = rx.sub(lambda m: m.group(1) + val, prelude, count=1)
    return prelude


def extract_variables(shell: str, prelude: str) -> dict[str, str]:
    """[환경 설정] 블록의 변수 목록을 추출 (웹 UI 에 편집 폼으로 노출)."""
    start = prelude.find("[환경 설정]")
    if start < 0:
        return {}
    block = prelude[start:start + 4000]
    # 블록 끝: 헤더 줄 다음에 오는 구분선(# ---- / rem ----)
    lines = block.split("\n")
    kept = []
    for i, ln in enumerate(lines):
        if i > 1 and re.match(r"^(#|rem) -{10,}", ln):
            break
        kept.append(ln)
    block = "\n".join(kept)
    out: dict[str, str] = {}
    if shell == "sh":
        for m in re.finditer(r"^([A-Z_][A-Z0-9_]*)=(\"[^\"]*\"|\S*)", block, re.M):
            out[m.group(1)] = m.group(2).strip('"')
    elif shell == "cmd":
        for m in re.finditer(r'^set "([A-Z_][A-Z0-9_]*)=([^"]*)"', block, re.M):
            out[m.group(1)] = m.group(2)
    else:
        for m in re.finditer(r"^\$([A-Z_][A-Z0-9_]*)\s*=\s*(\"[^\"]*\"|\S+)", block, re.M):
            out[m.group(1)] = m.group(2).strip('"')
    return out


@dataclass
class ParsedItem:
    code: str
    status: str  # PASS FAIL MANUAL NA ERROR
    detail: str
    evidence: str
    exit_code: int | None = None
    raw_status: str = ""


def parse_output(output: str) -> dict[str, ParsedItem]:
    """마커 출력 파싱. 같은 코드가 여러 번 나오면 마지막 결과 사용."""
    res: dict[str, ParsedItem] = {}
    cur: str | None = None
    buf: list[str] = []
    status = raw = detail = ""
    exit_code: int | None = None
    for line in output.replace("\r\n", "\n").split("\n"):
        if line.startswith(MARK + " "):
            parts = line[len(MARK) + 1:].split(" ", 2)
            tag = parts[0]
            if tag == "BEGIN":
                cur = parts[1] if len(parts) > 1 else "?"
                buf, status, raw, detail, exit_code = [], "", "", "", None
            elif tag == "RESULT" and cur:
                raw = parts[2].strip() if len(parts) > 2 else ""
                status = VERDICT_MAP.get(raw, "MANUAL")
                if len(parts) > 1 and parts[1] != cur:
                    cur = parts[1]
            elif tag == "DETAIL" and cur:
                detail = line[len(MARK) + 8:].strip()
            elif tag == "EXIT" and cur:
                try:
                    exit_code = int(parts[2].strip())
                except (IndexError, ValueError):
                    exit_code = None
            elif tag == "END" and cur:
                res[cur] = ParsedItem(code=cur, status=status or "", detail=detail,
                                      evidence="\n".join(buf).strip("\n"), exit_code=exit_code,
                                      raw_status=raw)
                cur = None
            continue
        if cur is not None:
            buf.append(line)
    if cur is not None:  # END 없이 끝남 (스크립트 중단/타임아웃)
        res[cur] = ParsedItem(code=cur, status="ERROR", detail="항목 실행이 완료되지 않음",
                              evidence="\n".join(buf).strip("\n"))
    return res
