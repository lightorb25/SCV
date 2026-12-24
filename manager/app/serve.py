"""컨테이너 진입점: TLS 인증서 준비(없으면 자체 서명 생성) 후 HTTPS 로 매니저 실행.
인증서 교체는 웹 UI [시스템 설정 > TLS 인증서]에서 업로드하고 컨테이너를 재시작한다."""
from __future__ import annotations

import datetime
import ipaddress
import os
import socket
from pathlib import Path

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

DATA = Path(os.environ.get("HS_DATA_DIR", "./data"))
TLS = DATA / "tls"


def ensure_cert() -> tuple[Path, Path]:
    TLS.mkdir(parents=True, exist_ok=True)
    crt, key = TLS / "server.crt", TLS / "server.key"
    if crt.exists() and key.exists():
        return crt, key
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    host = socket.gethostname()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hardening-manager")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host), x509.DNSName("localhost"),
                                                        x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(k, hashes.SHA256()))
    key.write_bytes(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                    serialization.NoEncryption()))
    key.chmod(0o600)
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return crt, key


def main() -> None:
    crt, key = ensure_cert()
    os.environ["HS_TLS_CERT"] = str(crt)
    extra = {}
    if os.environ.get("HS_TLS_LEGACY", "1") != "0":
        from .legacy_tls import LegacyAwareProtocol, ssl_context
        extra = {"http": LegacyAwareProtocol, "ssl_context_factory": ssl_context}
    uvicorn.run("app.main:app", host="0.0.0.0", port=int(os.environ.get("HS_PORT", "8443")),
                ssl_certfile=str(crt), ssl_keyfile=str(key), proxy_headers=False, ws_max_size=256 * 1024 * 1024,
                log_level="info", **extra)


if __name__ == "__main__":
    main()
