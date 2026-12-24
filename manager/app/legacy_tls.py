"""구형 서버(CentOS 6.6~7.1 등)의 curl/wget 이 에이전트를 내려받을 수 있도록 TLS 1.0/1.1 을 제한적으로 허용.
구형 TLS 로 맺은 연결은 에이전트 설치용 공개 파일만 받을 수 있고, 로그인·웹 화면·API·웹소켓은 거부한다.
(설치된 에이전트는 자체 TLS 1.2 이상으로 접속하므로 이 제한과 무관)"""
from __future__ import annotations

import re
import ssl
import warnings

from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol

LEGACY_PATH = re.compile(r"/api/agent/(install\.sh|install\.ps1|download/[A-Za-z0-9._-]+)")
MODERN_TLS = {"TLSv1.2", "TLSv1.3"}
# 구형 curl(NSS)·Windows 용. 3DES/RC4 는 넣지 않는다
LEGACY_CIPHERS = ["ECDHE-RSA-AES128-SHA", "ECDHE-RSA-AES256-SHA", "ECDHE-ECDSA-AES128-SHA", "ECDHE-ECDSA-AES256-SHA",
                  "AES128-SHA256", "AES256-SHA256", "AES128-SHA", "AES256-SHA"]
DENIED = "이 연결은 구형 TLS 라서 에이전트 설치 파일만 받을 수 있습니다. TLS 1.2 이상으로 접속하세요.\n".encode()


def ssl_context(config, default_factory) -> ssl.SSLContext:
    """uvicorn ssl_context_factory: 기존 암호 스위트를 우선하고 그 뒤에 구형용을 덧붙인다."""
    ctx = default_factory()
    modern = [c["name"] for c in ctx.get_ciphers() if c["protocol"] == "TLSv1.2"]
    # OpenSSL 3 은 보안 레벨 0 에서만 TLS 1.0/1.1 을 허용한다
    ctx.set_ciphers(":".join(modern + LEGACY_CIPHERS) + ":@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.options |= ssl.OP_CIPHER_SERVER_PREFERENCE
    return ctx


def is_legacy(transport) -> bool:
    obj = transport.get_extra_info("ssl_object")
    cipher = obj.cipher() if obj is not None else None
    return cipher is None or obj.version() not in MODERN_TLS or cipher[0] in LEGACY_CIPHERS


def guard(app):
    async def guarded(scope, receive, send):
        if scope["method"] in ("GET", "HEAD") and LEGACY_PATH.fullmatch(scope["path"]):
            return await app(scope, receive, send)
        await send({"type": "http.response.start", "status": 426, "headers": [
            (b"content-type", b"text/plain; charset=utf-8"), (b"content-length", str(len(DENIED)).encode()),
            (b"upgrade", b"TLS/1.2"), (b"connection", b"upgrade, close")]})
        await send({"type": "http.response.body", "body": DENIED})
    return guarded


class LegacyAwareProtocol(HttpToolsProtocol):
    legacy = False

    def connection_made(self, transport) -> None:
        super().connection_made(transport)
        if is_legacy(transport):
            self.legacy = True
            self.app = guard(self.app)

    def handle_websocket_upgrade(self) -> None:
        if self.legacy:
            self.transport.close()
        else:
            super().handle_websocket_upgrade()
