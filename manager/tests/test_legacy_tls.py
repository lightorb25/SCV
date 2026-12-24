"""구형 TLS 연결은 설치 파일만 받을 수 있는지 실제 TLS 접속으로 확인."""
import asyncio
import ssl
import threading
import time
import warnings

import pytest
import uvicorn

from app import serve
from app.legacy_tls import LegacyAwareProtocol, ssl_context


async def _app(scope, receive, send):
    if scope["type"] == "websocket":
        await receive()
        await send({"type": "websocket.accept"})
        await send({"type": "websocket.close"})
        return
    if scope["type"] == "http":
        await send({"type": "http.response.start", "status": 200, "headers": [(b"connection", b"close")]})
        await send({"type": "http.response.body", "body": b"ok"})


@pytest.fixture(scope="module")
def port(tmp_path_factory):
    serve.TLS = tmp_path_factory.mktemp("tls")
    crt, key = serve.ensure_cert()
    srv = uvicorn.Server(uvicorn.Config(_app, host="127.0.0.1", port=0, ssl_certfile=str(crt), ssl_keyfile=str(key),
                                        http=LegacyAwareProtocol, ssl_context_factory=ssl_context, lifespan="off"))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    yield srv.servers[0].sockets[0].getsockname()[1]
    srv.should_exit = True
    t.join(5)


def _status(port, path, version=None, ciphers=None, extra=""):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    if version:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ctx.maximum_version = version
    if ciphers:
        ctx.set_ciphers(ciphers)

    async def go():
        r, w = await asyncio.open_connection("127.0.0.1", port, ssl=ctx)
        w.write(f"GET {path} HTTP/1.1\r\nHost: x\r\n{extra}\r\n".encode())
        line = await asyncio.wait_for(r.readline(), 5)
        w.close()
        return int(line.split()[1]) if line else None
    return asyncio.run(go())


WS = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
V = ssl.TLSVersion
OLD = [(V.TLSv1, "ALL:@SECLEVEL=0"), (V.TLSv1_1, "ALL:@SECLEVEL=0"), (V.TLSv1_2, "AES128-SHA256:@SECLEVEL=0")]


@pytest.mark.parametrize("version,ciphers", OLD)
def test_legacy_only_install_files(port, version, ciphers):
    for p in ("/api/agent/install.sh", "/api/agent/install.ps1", "/api/agent/download/linux-amd64-legacy"):
        assert _status(port, p, version, ciphers) == 200
    for p in ("/", "/api/login", "/api/agent/packages", "/api/agent/download/../packages", "/api/agent/install.sh/x"):
        assert _status(port, p, version, ciphers) == 426
    assert _status(port, "/ws/agent", version, ciphers, WS) is None


@pytest.mark.parametrize("version", [V.TLSv1_2, V.TLSv1_3])
def test_modern_unrestricted(port, version):
    assert _status(port, "/api/login", version) == 200
    assert _status(port, "/ws/agent", version, None, WS) == 101
