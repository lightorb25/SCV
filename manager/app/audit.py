from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from .models import AuditLog


async def audit(db: AsyncSession, username: str, action: str, target: str = "", detail: dict | None = None,
                ip: str = "", success: bool = True, commit: bool = True) -> None:
    db.add(AuditLog(username=username, action=action, target=target, detail=detail or {}, ip=ip, success=success))
    if commit:
        await db.commit()
