"""테스트용 가상 Cisco IOS 장비 (SSH / Telnet). 실제 장비 없이 수집·판정 흐름을 검증한다."""
from __future__ import annotations

import asyncio
import re

import asyncssh

WEAK_CONFIG = """\
version 15.2
service timestamps debug datetime msec
service timestamps log datetime msec
hostname R1
!
enable password cisco
!
username admin privilege 15 password 0 admin
username oper privilege 15 secret 5 $1$abcd$EFGHIJKLMNOPQRSTUV
!
ip http server
ip finger
service tcp-small-servers
!
interface GigabitEthernet0/0
 ip address 10.0.0.1 255.255.255.0
 ip directed-broadcast
!
interface GigabitEthernet0/1
 no ip address
!
snmp-server community public RO
snmp-server community private RW
!
line con 0
 exec-timeout 0 0
line aux 0
line vty 0 4
 password 7 0822455D0A16
 login
 transport input telnet ssh
!
end"""

STRONG_CONFIG = """\
version 15.2
service tcp-keepalives-in
service tcp-keepalives-out
service timestamps debug datetime msec localtime show-timezone
service timestamps log datetime msec localtime show-timezone
service password-encryption
no service pad
hostname R2
!
security passwords min-length 10
logging buffered 32000
logging host 10.10.10.10
no logging console
enable secret 9 $9$abcdefghijklmnopqrstuvwxyz
!
aaa new-model
aaa authorization exec default group tacacs+ local
login block-for 300 attempts 5 within 60
privilege exec level 15 connect
privilege exec level 15 telnet
privilege exec level 15 rlogin
privilege exec level 15 show ip access-lists
privilege exec level 15 show logging
ip ssh version 2
username netadmin privilege 15 secret 9 $9$zzzzzzzzzzzzzzzzzzzz
username viewer privilege 1 secret 9 $9$yyyyyyyyyyyyyyyyyyyy
no ip source-route
no ip bootp server
no ip domain-lookup
no cdp run
ip tcp intercept list 120
no ip http server
no ip http secure-server
ntp server 10.10.10.1
!
interface GigabitEthernet0/0
 ip address 10.0.0.2 255.255.255.0
 ip verify unicast source reachable-via rx
 no ip redirects
 no ip unreachables
 no ip proxy-arp
!
interface GigabitEthernet0/1
 no ip address
 shutdown
!
access-list 30 permit 10.10.10.0 0.0.0.255
access-list 120 permit tcp any 10.0.0.0 0.0.0.255
snmp-server community Xy7!kq2#Lm RO 30
!
banner motd ^C
 Authorized access only. All activity is logged.
^C
!
line con 0
 exec-timeout 5 0
line aux 0
 exec-timeout 0 1
 no exec
 transport input none
line vty 0 4
 access-class 30 in
 exec-timeout 10 0
 transport input ssh
!
end"""


def _section(cfg: str, rx: str) -> str:
    out, keep = [], False
    for ln in cfg.split("\n"):
        if not ln.startswith(" "):
            keep = re.search(rx, ln) is not None
        if keep:
            out.append(ln)
    return "\n".join(out)


class Device:
    def __init__(self, config: str, hostname: str):
        self.config, self.hostname = config, hostname
        self.priv = False
        self.paging = True
        self.commands: list[str] = []

    def _ip_interface(self) -> str:
        out = []
        for name in ("GigabitEthernet0/0", "GigabitEthernet0/1"):
            body = _section(self.config, rf"^interface {re.escape(name)}$")
            if "shutdown" in body:
                out.append(f"{name} is administratively down, line protocol is down")
            else:
                out.append(f"{name} is up, line protocol is up" if "ip address 10" in body
                           else f"{name} is down, line protocol is down")
            if "ip address 10" not in body:
                out.append("  Internet protocol processing disabled")
                continue
            out.append("  Proxy ARP is " + ("disabled" if "no ip proxy-arp" in body else "enabled"))
            out.append("  ICMP redirects are " + ("never sent" if "no ip redirects" in body else "always sent"))
            out.append("  ICMP unreachables are " + ("never sent" if "no ip unreachables" in body else "always sent"))
            out.append("  ICMP mask replies are never sent")
        return "\n".join(out)

    def run(self, cmd: str) -> str:
        self.commands.append(cmd)
        base, _, filt = cmd.partition(" | ")
        base = base.strip()
        if base in ("terminal length 0",):
            self.paging = False
            return ""
        if base.startswith("terminal width"):
            return ""
        if base == "show running-config":
            if not self.priv:
                return "                 ^\n% Invalid input detected at '^' marker."
            text = self.config
        elif base == "show version":
            text = (f"Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.2(4)M7, RELEASE SOFTWARE (fc2)\n"
                    f"{self.hostname} uptime is 1 year, 2 weeks\nSystem image file is \"flash:c2900.bin\"\n"
                    "Cisco CISCO2911/K9 (revision 1.0) with 479232K/45056K bytes of memory.")
        elif base == "show logging":
            buf = re.search(r"^logging buffered (\d+)", self.config, re.M)
            text = ("Syslog logging: enabled (0 messages dropped)\n    Console logging: level debugging, 10 messages logged\n"
                    f"    Buffer logging:  level debugging, 10 messages logged\n    Trap logging: level informational\n"
                    f"Log Buffer ({buf.group(1) if buf else 4096} bytes):\n" + "\n".join(f"*log line {i}" for i in range(60)))
        elif base == "show ip interface":
            text = self._ip_interface()
        elif base == "show ip interface brief":
            text = "Interface              IP-Address      OK? Method Status                Protocol\n"
            for name in ("GigabitEthernet0/0", "GigabitEthernet0/1"):
                body = _section(self.config, rf"^interface {re.escape(name)}$")
                st = "administratively down down" if "shutdown" in body else (
                    "up                    up" if "ip address 10" in body else "down                  down")
                ip = "10.0.0.1" if "ip address 10" in body else "unassigned"
                text += f"{name:<23}{ip:<16}YES manual {st}\n"
        elif base == "show ip ssh":
            text = ("SSH Enabled - version 2.0" if re.search(r"^ip ssh version 2", self.config, re.M)
                    else "SSH Enabled - version 1.99") + "\nAuthentication timeout: 120 secs; Authentication retries: 3"
        elif base == "show ntp status":
            text = "Clock is synchronized, stratum 3" if "ntp server" in self.config else "%NTP is not enabled."
        else:
            return "% Invalid input detected at '^' marker."
        if filt.startswith("include "):
            rx = filt[len("include "):]
            text = "\n".join(ln for ln in text.split("\n") if re.search(rx, ln))
        elif filt.startswith("section "):
            text = _section(text, filt[len("section "):])
        return text

    def prompt(self) -> str:
        return self.hostname + ("#" if self.priv else ">")


async def _interact(dev: Device, read_line, write, enable_secret: str):
    """한 줄씩 받아 장비처럼 응답 (명령 에코 포함, 페이징 흉내)."""
    write("\r\n" + dev.prompt())
    while True:
        line = await read_line()
        if line is None:
            return
        cmd = line.strip()
        write(cmd + "\r\n")  # 에코
        if cmd in ("exit", "logout"):
            return
        if cmd == "enable":
            write("Password: ")
            pw = await read_line()
            write("\r\n")
            if pw is not None and pw.strip() == enable_secret:
                dev.priv = True
            else:
                write("% Bad secrets\r\n")
            write(dev.prompt())
            continue
        if not cmd:
            write(dev.prompt())
            continue
        out = dev.run(cmd)
        lines_ = out.split("\n") if out else []
        for i, ln in enumerate(lines_):
            write(ln + "\r\n")
            if dev.paging and i and i % 20 == 0:
                write(" --More-- ")
                await read_line(single=True)
                write("\b\b\b\b\b\b\b\b\b\b          \b\b\b\b\b\b\b\b\b\b")
        write(dev.prompt())


# ------------------------------------------------------------------ SSH 서버
async def start_ssh(dev: Device, username: str, password: str, enable_secret: str):
    class Server(asyncssh.SSHServer):
        def begin_auth(self, u):
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, u, p):
            return u == username and p == password

    async def handle(proc: asyncssh.SSHServerProcess):
        buf = ""

        async def read_line(single=False):
            nonlocal buf
            while True:
                if single and buf:
                    buf = buf[1:]
                    return " "
                if "\r" in buf or "\n" in buf:
                    m = re.search(r"\r\n|\r|\n", buf)
                    line, buf = buf[:m.start()], buf[m.end():]
                    return line
                try:
                    chunk = await proc.stdin.read(1024)
                except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
                    continue
                if not chunk:
                    return None
                buf += chunk

        await _interact(dev, read_line, proc.stdout.write, enable_secret)
        proc.exit(0)

    key = asyncssh.generate_private_key("ssh-ed25519")
    server = await asyncssh.listen("127.0.0.1", 0, server_host_keys=[key], server_factory=Server,
                                   process_factory=handle, line_editor=False)
    return server, server.sockets[0].getsockname()[1]


# ------------------------------------------------------------------ Telnet 서버
async def start_telnet(dev: Device, username: str, password: str, enable_secret: str):
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        buf = b""

        def write(s: str):
            writer.write(s.encode())

        async def read_line(single=False):
            nonlocal buf
            while True:
                buf = re.sub(rb"\xff[\xfb-\xfe].", b"", buf)
                if single and buf:
                    buf = buf[1:]
                    return " "
                m = re.search(rb"\r\n|\r\x00|\n", buf)
                if m:
                    line, buf = buf[:m.start()], buf[m.end():]
                    return line.decode(errors="replace")
                chunk = await reader.read(1024)
                if not chunk:
                    return None
                buf += chunk

        writer.write(bytes([255, 251, 1, 255, 251, 3, 255, 253, 24]))  # WILL ECHO, WILL SGA, DO TTYPE
        write("\r\nUser Access Verification\r\n\r\nUsername: ")
        u = await read_line()
        write("\r\nPassword: ")
        p = await read_line()
        if u is None or p is None or u.strip() != username or p.strip() != password:
            write("\r\n% Login invalid\r\n\r\nUsername: ")
            await asyncio.sleep(0.5)
            writer.close()
            return
        await _interact(dev, read_line, write, enable_secret)
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    return server, server.sockets[0].getsockname()[1]
