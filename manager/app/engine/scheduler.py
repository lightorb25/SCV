from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from croniter import croniter
from sqlalchemy import select

from ..db import SessionLocal
from ..models import Profile, Schedule, Target
from .runner import create_job

log = logging.getLogger("scheduler")


async def scheduler_loop() -> None:
    while True:
        await asyncio.sleep(30)
        try:
            await tick()
        except Exception as e:  # noqa
            log.warning("scheduler: %s", e)


async def tick() -> None:
    now = datetime.now(timezone.utc).astimezone()  # 서버 로컬 시간 기준 cron
    async with SessionLocal() as db:
        for s in (await db.execute(select(Schedule).where(Schedule.enabled.is_(True)))).scalars():
            base = s.last_run.astimezone() if s.last_run else now.replace(second=0, microsecond=0)
            nxt = croniter(s.cron, base).get_next(datetime)
            if s.last_run is None:
                s.last_run = now
                continue
            if nxt <= now:
                s.last_run = now
                q = select(Target.id).where(Target.approved.is_(True))
                if s.target_group_ids:
                    q = q.where(Target.group_id.in_(s.target_group_ids))
                tids = list((await db.execute(q)).scalars())
                prof = await db.get(Profile, s.profile_id) if s.profile_id else None
                await db.commit()
                if tids and prof:
                    await create_job(f"[예약] {s.name} {now:%Y-%m-%d %H:%M}", tids, [], prof.id, "scheduler", s.id)
        await db.commit()
