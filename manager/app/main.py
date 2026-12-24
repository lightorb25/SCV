from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, WebSocket
from sqlalchemy.exc import IntegrityError
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import settings_store
from .agent_hub import hub
from .db import SessionLocal, init_db
from .engine import fix_runner
from .engine.scheduler import scheduler_loop
from . import inactivity
from .routers import admin, agentless_prep, auth, deploy, ext_api, fixes, packs, reports, scans, shell, target_import, targets
from .security import load_secrets
from .seed import seed_packs

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
WEB_DIR = Path(__file__).resolve().parents[1] / "web_dist"


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    async with SessionLocal() as db:
        await load_secrets(db)
        await settings_store.load(db)
        await seed_packs(db)
    await fix_runner.recover()
    tasks = [asyncio.create_task(hub.reaper()), asyncio.create_task(scheduler_loop()), asyncio.create_task(inactivity.loop())]
    yield
    for t in tasks:
        t.cancel()


app = FastAPI(title="서버 보안 취약점 점검 시스템", lifespan=lifespan, docs_url="/api/docs", openapi_url="/api/openapi.json")
for r in (auth.router, admin.router, targets.router, target_import.router, agentless_prep.router, packs.router, scans.router, reports.router, shell.router, deploy.router, fixes.router, ext_api.router):
    app.include_router(r)


@app.websocket("/ws/agent")
async def agent_ws(ws: WebSocket):
    await hub.handle(ws)


@app.exception_handler(IntegrityError)
async def integrity_error(request, exc):
    # 이름 중복 등 DB 제약 위반 → 500 대신 이해할 수 있는 메시지
    return JSONResponse({"detail": "이미 같은 이름(또는 값)이 있습니다"}, 409)


@app.get("/api/health")
async def health():
    return {"ok": True}


@app.middleware("http")
async def security_headers(request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    return resp


if WEB_DIR.exists():
    from fastapi.responses import HTMLResponse

    from . import branding

    _index_cache: dict = {}

    def _index() -> HTMLResponse:
        # 화면 파일이 바뀌면(재빌드) 다시 읽음
        f = WEB_DIR / "index.html"
        m = f.stat().st_mtime
        if _index_cache.get("m") != m:
            _index_cache.update(m=m, html=branding.inject(f.read_text(encoding="utf-8")))
        return HTMLResponse(_index_cache["html"], headers={"Cache-Control": "no-cache"})

    app.mount("/assets", StaticFiles(directory=WEB_DIR / "assets"), name="assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str):
        if path.startswith(("api/", "ws/")):
            return JSONResponse({"detail": "Not Found"}, 404)
        f = WEB_DIR / path
        if path and f.is_file() and WEB_DIR in f.resolve().parents:
            return FileResponse(f)
        return _index()
