from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import SystemSecret

_ph = PasswordHasher()
_cache: dict[str, str] = {}


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw: str, h: str) -> bool:
    try:
        return _ph.verify(h, pw)
    except (VerifyMismatchError, InvalidHashError):
        return False


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def random_token(n: int = 32) -> str:
    return secrets.token_urlsafe(n)


async def load_secrets(db: AsyncSession) -> None:
    """첫 기동 시 비밀값 생성 후 DB 보관. 이후 메모리 캐시."""
    want = {"jwt_key": lambda: secrets.token_urlsafe(48), "fernet_key": lambda: Fernet.generate_key().decode(),
            "install_token": lambda: secrets.token_urlsafe(24),
            "update_sign_key": lambda: base64.b64encode(Ed25519PrivateKey.generate().private_bytes(
                serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())).decode()}
    rows = {r.name: r.value for r in (await db.execute(select(SystemSecret))).scalars()}
    for name, gen in want.items():
        if name not in rows:
            rows[name] = gen()
            db.add(SystemSecret(name=name, value=rows[name]))
    await db.commit()
    _cache.update(rows)


def encrypt(plain: str) -> str:
    return Fernet(_cache["fernet_key"].encode()).encrypt(plain.encode()).decode()


def decrypt(token: str) -> str:
    return Fernet(_cache["fernet_key"].encode()).decrypt(token.encode()).decode()


def make_jwt(payload: dict, minutes: int) -> str:
    now = datetime.now(timezone.utc)
    body = {**payload, "iat": now, "exp": now + timedelta(minutes=minutes)}
    return jwt.encode(body, _cache["jwt_key"], algorithm="HS256")


def read_jwt(token: str) -> dict:
    return jwt.decode(token, _cache["jwt_key"], algorithms=["HS256"])


def hmac_sign(key: str, msg: bytes) -> str:
    return base64.b64encode(hmac.new(key.encode(), msg, hashlib.sha256).digest()).decode()


def _sign_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(base64.b64decode(_cache["update_sign_key"]))


def get_public_key_b64() -> str:
    """에이전트 업데이트 서명 검증용 공개키 (등록 시 에이전트에 전달)."""
    return base64.b64encode(_sign_key().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def sign_blob(data: bytes) -> str:
    return base64.b64encode(_sign_key().sign(data)).decode()


def get_install_token() -> str:
    return _cache["install_token"]


async def rotate_install_token(db: AsyncSession) -> str:
    new = secrets.token_urlsafe(24)
    row = await db.get(SystemSecret, "install_token")
    row.value = new
    await db.commit()
    _cache["install_token"] = new
    return new
