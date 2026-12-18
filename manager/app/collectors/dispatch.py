from __future__ import annotations

from ..models import Target
from . import agent, netcli, ssh, winrm
from .base import ExecResult


async def run(target: Target, shell: str, script: str, encoding: str, timeout: int) -> ExecResult:
    mod = {"agent": agent, "ssh": ssh, "winrm": winrm, "network": netcli}[target.connection]
    return await mod.run(target, shell, script, encoding, timeout)
