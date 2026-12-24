"""master 계정 비상 복구 (break-glass).

매니저 서버(호스트)에 접근할 수 있는 사람만 실행할 수 있습니다:
    docker compose -f deploy/docker-compose.yml exec manager svc-recover            # master 계정이 하나면 이름 생략 가능
    docker compose -f deploy/docker-compose.yml exec manager svc-recover 다른master

하는 일: 임시 비밀번호 발급(다음 로그인 시 변경 필수), OTP 등록 해제(다음 로그인 시 재등록),
계정 잠금 해제·활성화, 기존 로그인 세션 무효화, 감사 로그 기록.
고정 비밀번호·마스터키는 없습니다. 매번 새 임시 비밀번호를 무작위로 만듭니다.
"""
from __future__ import annotations

import asyncio
import secrets
import socket
import string
import sys
from datetime import datetime, timezone

from sqlalchemy import select

from . import settings_store
from .audit import audit
from .db import SessionLocal, init_db
from .models import User
from .security import hash_password


def _temp_password() -> str:
    # 비밀번호 정책(길이·문자 종류)을 항상 만족하도록 4종류 섞어서 16자
    pools = [string.ascii_uppercase, string.ascii_lowercase, string.digits, "!@#$%^*-_=+"]
    chars = [secrets.choice(p) for p in pools] + [secrets.choice("".join(pools)) for _ in range(12)]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


async def main(username: str | None) -> int:
    await init_db()
    async with SessionLocal() as db:
        await settings_store.load(db)
        if not username:
            masters = (await db.execute(select(User.username).where(User.role == "master"))).scalars().all()
            if len(masters) != 1:
                print("[실패] 복구할 master 계정 이름을 지정하세요: svc-recover <계정명>")
                if masters:
                    print("  master 계정: " + ", ".join(masters))
                return 1
            username = masters[0]
        u = (await db.execute(select(User).where(User.username == username))).scalar_one_or_none()
        if not u:
            print(f"[실패] '{username}' 계정이 없습니다.")
            return 1
        if u.role != "master":
            print(f"[실패] '{username}' 은(는) master 계정이 아닙니다. 일반 계정은 웹의 [사용자] 화면에서 master 가 초기화하세요.")
            return 1
        pw = _temp_password()
        u.password_hash = hash_password(pw)
        u.must_change_password = True
        u.totp_secret = None
        u.is_active = True
        u.status, u.disabled_reason = "approved", None
        u.active_since = datetime.now(timezone.utc)
        u.locked_until, u.failed_logins = None, 0
        u.token_version += 1
        await db.commit()
        await audit(db, "system(cli)", "auth.master_recovery_cli", u.username,
                    {"note": "master 계정 비상 복구 (서버 CLI): 비밀번호 재설정, OTP 해제", "host": socket.gethostname()})
    print(f"""
[완료] '{username}' 계정을 복구했습니다.
  임시 비밀번호 : {pw}
  - 로그인하면 OTP 재등록 화면이 나오고, 등록 후 비밀번호 변경 화면으로 이동합니다.
  - 기존 로그인 세션은 모두 끊겼습니다.
  - 이 작업은 감사 로그에 'auth.master_recovery_cli' 로 기록되었습니다.
""")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main(sys.argv[1] if len(sys.argv) > 1 else None)))
