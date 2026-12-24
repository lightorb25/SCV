from __future__ import annotations

import base64

from ..agent_hub import hub
from ..models import Target
from .base import ExecError, ExecResult


async def run(target: Target, shell: str, script: str, encoding: str, timeout: int) -> ExecResult:
    conn = hub.get(target.id)
    if not conn:
        raise ExecError("에이전트가 연결되어 있지 않습니다")
    args = {"shell": shell, "encoding": encoding, "timeout": timeout,
            "script": base64.b64encode(script.encode("utf-8")).decode()}
    try:
        data = await conn.request("exec", "run", args, timeout + 60)
    except TimeoutError:
        raise ExecError("에이전트 응답 시간 초과")
    except Exception as e:
        raise ExecError(str(e))
    return ExecResult(stdout=data.get("stdout", ""), stderr=data.get("stderr", ""),
                      exit_code=data.get("exit_code"), duration_ms=int(data.get("duration_ms", 0)),
                      timed_out=bool(data.get("timed_out")))
