"""시스템 설정: 전부 DB 에 저장, 웹 UI(master)에서 편집. 여기는 기본값과 설명(폼 렌더링용)만 정의."""
from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Setting

# key: (기본값, 분류, 라벨, 설명, 타입[, 선택지])
DEFAULTS: dict[str, tuple] = {
    "manager_public_url": ("", "일반", "매니저 외부 접속 주소", "에이전트가 접속할 주소 (예: https://audit.example.local:8443)", "str"),
    "org_name": ("", "일반", "기관/조직명", "엑셀 리포트 표지에 표시", "str"),
    "session_timeout_min": (60, "보안", "로그인 세션 유효시간(분)", "", "int"),
    "password_min_length": (10, "보안", "비밀번호 최소 길이", "", "int"),
    "password_require_classes": (3, "보안", "비밀번호 문자 종류 최소 개수", "대/소문자, 숫자, 특수문자 중", "int"),
    "login_max_failures": (5, "보안", "로그인 실패 잠금 횟수", "", "int"),
    "login_lock_minutes": (30, "보안", "계정 잠금 시간(분)", "", "int"),
    "signup_enabled": (True, "보안", "회원가입 신청 허용", "로그인 화면에 [회원가입 신청]을 보여 줍니다. 신청한 계정은 master 가 승인하기 전까지 로그인할 수 없습니다", "bool"),
    "inactive_disable_days": (90, "보안", "장기 미접속 계정 자동 비활성화(일)", "마지막 로그인 후 이 기간 동안 접속하지 않은 계정을 비활성화합니다. 0 이면 사용 안 함. 마지막 남은 master 는 제외", "int"),
    "totp_policy": ("all", "보안", "OTP(2단계 인증) 적용 대상", "OTP 를 아직 등록하지 않은 사용자는 로그인 직후 등록 화면으로 이동하며, 등록 전에는 다른 기능을 쓸 수 없습니다", "select", ["all", "master", "off"]),
    "allowed_client_cidrs": ([], "보안", "웹 접속 허용 IP 대역", "비우면 제한 없음 (예: 10.0.0.0/8)", "list"),
    "shell_enabled": (True, "원격 쉘", "웹 원격 쉘 사용", "끄면 모든 사용자의 쉘 접속 차단", "bool"),
    "shell_idle_timeout_min": (15, "원격 쉘", "쉘 유휴 종료(분)", "", "int"),
    "shell_max_session_min": (120, "원격 쉘", "쉘 최대 세션 시간(분)", "", "int"),
    "shell_blocked_patterns": ([r"rm\s+-rf\s+/(\s|$)", r"mkfs", r"dd\s+if=.*of=/dev/", r":\(\)\s*\{", r"shutdown", r"reboot", r"init\s+[06]", r"halt", r"poweroff", r"format\s+[a-z]:", r"del\s+/[sq].*\\windows", r"Remove-Item.*-Recurse.*C:\\"], "원격 쉘", "차단 명령어 패턴(정규식)", "입력 명령 한 줄 기준, 일치 시 실행 차단 및 감사 기록", "list"),
    "scan_concurrency": (20, "점검", "동시 점검 서버 수", "", "int"),
    "scan_default_timeout": (1800, "점검", "기본 점검 타임아웃(초)", "팩별 설정이 우선", "int"),
    "keep_raw_output_days": (180, "점검", "원문 출력 보관 기간(일)", "", "int"),
    "agent_heartbeat_sec": (30, "에이전트", "에이전트 하트비트 주기(초)", "", "int"),
    "agent_offline_after_sec": (90, "에이전트", "오프라인 판정 시간(초)", "", "int"),
    "enroll_auto_approve_cidrs": ([], "에이전트", "자동 승인 IP 대역", "이 대역에서 설치 토큰으로 등록한 에이전트는 바로 승인 (비우면 모두 수동 승인)", "list"),
    "enroll_token_hours": (24, "에이전트", "등록 토큰 유효시간(시간)", "", "int"),
    "ssh_connect_timeout": (15, "에이전트리스", "SSH/WinRM 접속 타임아웃(초)", "", "int"),
    "ssh_strict_host_key": (True, "에이전트리스", "SSH 호스트키 고정(최초 접속 시 저장 후 변경 감지)", "", "bool"),
    "audit_retention_days": (730, "감사", "감사 로그 보관 기간(일)", "", "int"),
}

_cache: dict[str, Any] = {}


async def load(db: AsyncSession) -> None:
    rows = {r.key: r.value for r in (await db.execute(select(Setting))).scalars()}
    _cache.clear()
    for k, (default, *_rest) in DEFAULTS.items():
        _cache[k] = rows.get(k, default)
    for k, v in rows.items():
        if k not in _cache:
            _cache[k] = v


def get(key: str) -> Any:
    if key in _cache:
        return _cache[key]
    return DEFAULTS[key][0] if key in DEFAULTS else None


async def set_many(db: AsyncSession, values: dict[str, Any], by: str) -> dict[str, Any]:
    changed = {}
    for k, v in values.items():
        if k not in DEFAULTS:
            raise ValueError(f"알 수 없는 설정: {k}")
        typ = DEFAULTS[k][4]
        if typ == "int":
            v = int(v)
        elif typ == "bool":
            v = bool(v)
        elif typ == "list":
            v = [str(x) for x in (v or []) if str(x).strip()]
        elif typ == "select":
            v = str(v)
            if v not in DEFAULTS[k][5]:
                raise ValueError(f"{DEFAULTS[k][2]}: 허용 값 {DEFAULTS[k][5]}")
        else:
            v = str(v)
        row = await db.get(Setting, k)
        if row is None:
            db.add(Setting(key=k, value=v, updated_by=by))
        else:
            row.value = v
            row.updated_by = by
        if _cache.get(k) != v:
            changed[k] = {"from": _cache.get(k), "to": v}
        _cache[k] = v
    await db.commit()
    return changed


def describe() -> list[dict]:
    return [{"key": k, "value": get(k), "default": d[0], "category": d[1], "label": d[2], "help": d[3], "type": d[4],
             **({"options": d[5]} if len(d) > 5 else {})}
            for k, d in DEFAULTS.items()]


def totp_required_for(role: str) -> bool:
    p = get("totp_policy")
    return p == "all" or (p == "master" and role == "master")
