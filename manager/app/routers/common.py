from __future__ import annotations

import re

from fastapi import HTTPException

from .. import settings_store


def check_password_policy(pw: str) -> None:
    n = settings_store.get("password_min_length")
    if len(pw) < n:
        raise HTTPException(400, {"message": f"비밀번호는 {n}자 이상이어야 합니다", "field": "password"})
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    need = settings_store.get("password_require_classes")
    if classes < need:
        raise HTTPException(400, {"message": f"비밀번호에 대문자/소문자/숫자/특수문자 중 {need}종류 이상을 포함해야 합니다",
                                  "field": "password"})


def user_out(u) -> dict:
    return {"id": u.id, "username": u.username, "display_name": u.display_name, "role": u.role,
            "can_shell": u.role == "master", "group_scope": u.group_scope or [],
            "is_active": u.is_active, "totp_enabled": bool(u.totp_secret), "theme": u.theme or "classic",
            "must_change_password": u.must_change_password,
            "status": u.status or "approved", "signup_info": u.signup_info or {},
            "disabled_reason": u.disabled_reason or "",
            "totp_required": settings_store.totp_required_for(u.role),
            "need_totp_setup": settings_store.totp_required_for(u.role) and not u.totp_secret,
            "locked": bool(u.locked_until), "last_login": u.last_login, "created_at": u.created_at}
