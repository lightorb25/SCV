"""네트워크 장비 내장 판정 규칙.

항목의 judge_type 이 builtin 이면 judge_expr 에 "<벤더>.<규칙>[:인자...]" 를 적는다 (예: ios.n07:10).
규칙은 수집된 증적(### <명령> 아래 출력)만 보고 (상태, 현황) 을 돌려준다.
새 벤더는 같은 형식의 모듈(예: junos.py)을 만들고 VENDOR_RULES 에 등록한다.
"""
from __future__ import annotations

import re

from . import cisco_ios

VENDOR_RULES = {"ios": cisco_ios.RULES}

ERR_RX = re.compile(r"^\s*% ?(Invalid|Incomplete|Ambiguous|Unknown|Unrecognized|Authorization failed|\[SCV\])"
                    r"|^\s*\^$|syntax error|unknown command", re.I | re.M)


def sections(evidence: str) -> dict[str, str]:
    """'### 명령' 헤더로 나뉜 증적 → {명령: 출력}."""
    out: dict[str, str] = {}
    cur = None
    buf: list[str] = []
    for ln in (evidence or "").split("\n"):
        if ln.startswith("### "):
            if cur is not None:
                out[cur] = "\n".join(buf)
            cur, buf = ln[4:].strip(), []
        else:
            buf.append(ln)
    if cur is not None:
        out[cur] = "\n".join(buf)
    return out


_REDACT = [
    re.compile(r"(\b(?:secret|password|key|key-string|md5)(?: \d{1,2})? )(\S+)", re.I),
    re.compile(r"(^\s*snmp-server community (?:7 )?)(\S+)", re.M),
    re.compile(r"(^\s*snmp-server (?:user|host) \S+ .*?\b(?:auth|priv) \S+ )(\S+)", re.M),
]


def redact(text: str) -> str:
    """저장·화면 표시용으로 비밀번호·해시·커뮤니티 문자열을 가린다 (판정은 가리기 전 값으로 끝난 뒤)."""
    if not text:
        return text
    for rx in _REDACT:
        text = rx.sub(lambda m: m.group(1) + "*****", text)
    return text


def rule_names() -> list[str]:
    return sorted(f"{v}.{k}" for v, rules in VENDOR_RULES.items() for k in rules)


def run_rule(expr: str, evidence: str, exit_code: int | None) -> tuple[str, str]:
    name, *args = [x.strip() for x in (expr or "").split(":")]
    vendor, _, rule = name.partition(".")
    fn = VENDOR_RULES.get(vendor, {}).get(rule)
    if not fn:
        return "ERROR", f"알 수 없는 내장 규칙: {expr} (사용 가능: {', '.join(rule_names()[:8])} ...)"
    secs = sections(evidence)
    bad = [c for c, o in secs.items() if ERR_RX.search(o)]
    if bad or exit_code == 1:
        return "MANUAL", ("장비가 명령을 거부했거나 응답하지 않음 (enable 권한·장비 종류/버전 확인): "
                          + ", ".join(bad or ["?"]))
    text = "\n".join(secs.values()) if secs else (evidence or "")
    try:
        return fn(text, secs, args)
    except Exception as e:  # noqa: BLE001 - 규칙 오류가 점검 전체를 멈추지 않게
        return "ERROR", f"판정 규칙 오류({name}): {e}"
