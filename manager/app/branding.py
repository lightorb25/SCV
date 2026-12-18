"""제품 이름 (외부 기관 배포용으로 바꿀 수 있음).

deploy/.env 의 SCV_BRAND_SHORT / SCV_BRAND_FULL 로 정한다 (없으면 SCV / Security Check for Vulnerabilities).
웹 화면·브라우저 제목·OTP 앱 표시 이름·에이전트 서비스/패키지 설명에 쓰인다.
이름은 셸 스크립트·서비스 설정에도 들어가므로 글자·숫자·공백과 일부 기호만 남긴다.
"""
from __future__ import annotations

import html
import json
import os
import re

_ALLOWED = re.compile(r"[^0-9A-Za-z가-힣ㄱ-ㅎㅏ-ㅣ .,()&+_-]")


def _clean(v: str | None, default: str, limit: int) -> str:
    v = _ALLOWED.sub("", (v or "").strip())
    v = re.sub(r"\s+", " ", v).strip()[:limit]
    return v or default


SHORT = _clean(os.environ.get("SCV_BRAND_SHORT"), "SCV", 24)
FULL = _clean(os.environ.get("SCV_BRAND_FULL"), "Security Check for Vulnerabilities", 80)
AGENT_LABEL = f"{SHORT} Agent"


def page_title() -> str:
    return f"{SHORT} · {FULL}"


def inject(index_html: str) -> str:
    """index.html 의 제목을 바꾸고 웹 화면이 읽을 이름을 넣는다."""
    data = json.dumps({"short": SHORT, "full": FULL}, ensure_ascii=False).replace("<", "\\u003c")
    out = re.sub(r"<title>.*?</title>", f"<title>{html.escape(page_title())}</title>", index_html, count=1, flags=re.S)
    return out.replace("</head>", f"<script>window.__SCV_BRAND__={data}</script></head>", 1)
