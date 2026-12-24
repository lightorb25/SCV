"""DB 연결. 접속 주소는 배포 구성(docker-compose)이 내부적으로 고정 제공하며 사용자가 편집하는 설정 파일은 없다."""
from __future__ import annotations

import os

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from .models import Base

DATABASE_URL = os.environ.get("HS_DATABASE_URL", "sqlite+aiosqlite:///./hardening.db")

engine = create_async_engine(DATABASE_URL, pool_pre_ping=True,
                             **({} if DATABASE_URL.startswith("sqlite") else {"pool_size": 20, "max_overflow": 20}))
SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


def _add_missing_columns(sync_conn) -> None:
    """기존 DB 업그레이드: 새 버전에서 추가된 컬럼(기본값 있는 문자열/숫자/불리언)을 자동으로 추가."""
    from sqlalchemy import inspect
    insp = inspect(sync_conn)
    for table in Base.metadata.sorted_tables:
        if not insp.has_table(table.name):
            continue
        have = {c["name"] for c in insp.get_columns(table.name)}
        for col in table.columns:
            if col.name in have:
                continue
            ddl = f'ALTER TABLE {table.name} ADD COLUMN {col.name} {col.type.compile(sync_conn.dialect)}'
            if col.server_default is not None:
                arg = col.server_default.arg
                ddl += f" DEFAULT {arg.text}" if hasattr(arg, "text") else f" DEFAULT '{arg}'"
                ddl += " NOT NULL" if not col.nullable else ""
            sync_conn.exec_driver_sql(ddl)


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await conn.run_sync(_add_missing_columns)


async def get_db():
    async with SessionLocal() as s:
        yield s
