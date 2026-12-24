"""최소 기능 비동기 Telnet 클라이언트 (네트워크 장비 전용).

Python 3.13 에서 telnetlib 가 제거되어 직접 구현한다. 옵션 협상은 모두 거절(DONT/WONT)하고
에코·SGA 만 수락한다. Telnet 은 평문이므로 대상별로 명시적으로 허용한 경우에만 사용한다.
"""
from __future__ import annotations

import asyncio

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, SGA, NAWS, TTYPE = 1, 3, 31, 24


class TelnetConn:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        self.reader, self.writer = reader, writer
        self._sb = False
        self._iac = None  # 직전 IAC 명령

    @classmethod
    async def open(cls, host: str, port: int, timeout: float) -> "TelnetConn":
        r, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        return cls(r, w)

    def _filter(self, data: bytes) -> bytes:
        """IAC 시퀀스를 제거하고 협상에 응답한 뒤 평문 데이터만 돌려준다."""
        out = bytearray()
        i = 0
        while i < len(data):
            b = data[i]
            if self._iac == "cmd":
                if b in (DO, DONT, WILL, WONT):
                    self._iac = b
                elif b == SB:
                    self._sb, self._iac = True, None
                elif b == SE:
                    self._sb, self._iac = False, None
                elif b == IAC:
                    if not self._sb:
                        out.append(IAC)
                    self._iac = None
                else:
                    self._iac = None
            elif self._iac in (DO, DONT, WILL, WONT):
                opt, cmd = b, self._iac
                self._iac = None
                if cmd == DO:
                    self.writer.write(bytes([IAC, WONT, opt]))
                elif cmd == WILL:
                    self.writer.write(bytes([IAC, DO if opt in (ECHO, SGA) else DONT, opt]))
            elif b == IAC:
                self._iac = "cmd"
            elif not self._sb:
                out.append(b)
            i += 1
        return bytes(out)

    async def read(self, n: int = 4096) -> str:
        data = await self.reader.read(n)
        if not data:
            return ""
        return self._filter(data).decode("utf-8", errors="replace")

    def write(self, text: str) -> None:
        self.writer.write(text.replace("\n", "\r\n").encode("utf-8").replace(b"\xff", b"\xff\xff"))

    def close(self) -> None:
        try:
            self.writer.close()
        except Exception:  # noqa: BLE001
            pass
