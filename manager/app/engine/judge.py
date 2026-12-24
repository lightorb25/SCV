"""사용자 정의 항목 판정 (judge_type != script)."""
from __future__ import annotations

import re

JUDGE_TYPES = {
    "script": "스크립트가 직접 판정 (hdr/res 등)",
    "regex_match": "출력이 정규식과 일치하면 양호",
    "regex_not_match": "출력이 정규식과 일치하지 않으면 양호",
    "exit_code": "종료코드가 지정값이면 양호 (예: 0)",
    "numeric": "출력의 첫 숫자를 비교 (예: <= 5)",
    "manual": "항상 수동점검 (증적만 수집)",
    "builtin": "내장 판정 규칙 (네트워크 장비, 예: ios.n07:10)",
}

_NUM = re.compile(r"-?\d+(?:\.\d+)?")
_CMP = re.compile(r"^\s*(<=|>=|==|!=|<|>)\s*(-?\d+(?:\.\d+)?)\s*$")


def judge(judge_type: str, expr: str, output: str, exit_code: int | None) -> tuple[str, str]:
    """반환: (status, detail)"""
    out = output or ""
    try:
        if judge_type == "regex_match":
            ok = re.search(expr, out, re.M) is not None
            return ("PASS" if ok else "FAIL", f"패턴 {'일치' if ok else '불일치'}: {expr}")
        if judge_type == "regex_not_match":
            hit = re.search(expr, out, re.M)
            return ("FAIL" if hit else "PASS", f"금지 패턴 {'발견: ' + hit.group(0)[:100] if hit else '없음'}")
        if judge_type == "exit_code":
            want = int(expr or "0")
            return ("PASS" if exit_code == want else "FAIL", f"종료코드 {exit_code} (기준 {want})")
        if judge_type == "numeric":
            m = _CMP.match(expr or "")
            n = _NUM.search(out)
            if not m or not n:
                return ("MANUAL", "숫자 비교 불가 (출력 또는 기준식 확인)")
            a, op, b = float(n.group(0)), m.group(1), float(m.group(2))
            ok = {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b, "==": a == b, "!=": a != b}[op]
            return ("PASS" if ok else "FAIL", f"값 {n.group(0)} {op} {m.group(2)} → {'충족' if ok else '미충족'}")
        if judge_type == "builtin":
            from .netrules import run_rule
            return run_rule(expr, out, exit_code)
        if judge_type == "manual":
            return ("MANUAL", "수동 확인 항목")
    except re.error as e:
        return ("ERROR", f"정규식 오류: {e}")
    return ("MANUAL", "판정 규칙 없음")
