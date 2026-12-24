"""장기 미접속 계정 자동 비활성화.

설정 `inactive_disable_days`(master 가 웹에서 지정, 0 = 사용 안 함) 동안 로그인하지 않은 계정을 비활성화한다.
기준 시각: 마지막 로그인, (재)활성화 시각, 생성 시각 중 가장 늦은 것.
마지막으로 남은 활성 master 는 잠그지 않는다 (전원 잠김 방지).
"""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from . import settings_store
from .audit import audit
from .db import SessionLocal
from .models import User

log = logging.getLogger("inactivity")


def _aware(d: datetime | None) -> datetime | None:
    return d.replace(tzinfo=timezone.utc) if d and d.tzinfo is None else d


def last_activity(u: User) -> datetime:
    return max(x for x in (_aware(u.last_login), _aware(u.active_since), _aware(u.created_at),
                           datetime(2000, 1, 1, tzinfo=timezone.utc)) if x)


def is_dormant(u: User, now: datetime | None = None) -> bool:
    days = int(settings_store.get("inactive_disable_days") or 0)
    if days <= 0 or not u.is_active or (u.status or "approved") != "approved":
        return False
    return last_activity(u) < (now or datetime.now(timezone.utc)) - timedelta(days=days)


async def disable_if_dormant(db, u: User) -> bool:
    if not is_dormant(u):
        return False
    if u.role == "master":
        active_masters = (await db.execute(select(func.count()).select_from(User).where(
            User.role == "master", User.is_active.is_(True)))).scalar()
        if active_masters <= 1:
            return False
    days = int(settings_store.get("inactive_disable_days"))
    u.is_active, u.disabled_reason = False, "dormant"
    u.token_version += 1
    await db.commit()
    await audit(db, "system", "user.auto_disable", u.username,
                {"reason": f"{days}일 이상 미접속", "last_activity": last_activity(u).isoformat()})
    log.info("장기 미접속 비활성화: %s", u.username)
    return True


async def sweep() -> list[str]:
    async with SessionLocal() as db:
        users = (await db.execute(select(User).where(User.is_active.is_(True)))).scalars().all()
        return [u.username for u in users if await disable_if_dormant(db, u)]


async def loop(interval: int = 3600) -> None:
    while True:
        try:
            await sweep()
        except Exception:  # noqa: BLE001
            log.exception("장기 미접속 점검 실패")
        await asyncio.sleep(interval)
