"""UNIX-28: 방화벽 규칙을 읽어 원격 접속 포트가 모든 IP 에 열려 있는지 판정하는 함수."""
import json
import re
import stat
import subprocess
from pathlib import Path

import pytest

PACK = json.loads((Path(__file__).parents[1] / "app/seed_packs/unix-server.json").read_text(encoding="utf-8"))
BODY = next(i["body"] for i in PACK["items"] if i["code"] == "UNIX-28")
FUNCS = "\n".join(re.search(rf"^{n}\(\) \{{.*?^\}}$", BODY, re.S | re.M).group(0) for n in ("ipt_any", "fwd_any"))


def ipt(tmp_path, rules: str, port: int = 22) -> str:
    f = tmp_path / "r"
    f.write_text(rules)
    return subprocess.run(["sh", "-c", f'{FUNCS}\nipt_any "$1" "$2"', "sh", str(f), str(port)],
                          capture_output=True, text=True, check=True).stdout.strip()


RHEL = """-P INPUT ACCEPT
-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -i lo -j ACCEPT
%s
-A INPUT -j REJECT --reject-with icmp-host-prohibited
"""


@pytest.mark.parametrize("rules,port,want", [
    ("-P INPUT ACCEPT\n", 22, "open"),
    ("-P INPUT DROP\n", 22, "closed"),
    (RHEL % "-A INPUT -p tcp -m state --state NEW -m tcp --dport 22 -j ACCEPT", 22, "open"),
    (RHEL % "-A INPUT -s 10.0.0.0/8 -p tcp -m tcp --dport 22 -j ACCEPT", 22, "closed"),
    (RHEL % "-A INPUT -p tcp -m multiport --dports 80,2200:2300 -j ACCEPT", 2222, "open"),
    (RHEL % "-A INPUT -p tcp -m multiport --dports 80,2200:2300 -j ACCEPT", 22, "closed"),
    ("-P INPUT ACCEPT\n-A INPUT ! -s 10.1.1.0/24 -p tcp -m tcp --dport 22 -j DROP\n", 22, "closed"),
    ("-P INPUT ACCEPT\n-A INPUT -s 9.9.9.9/32 -j DROP\n", 22, "open"),
    ("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp ! --dport 22 -j DROP\n", 22, "open"),
    ("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --tcp-flags FIN,SYN,RST,PSH,ACK,URG NONE -j DROP\n", 22, "open"),
    ("-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -m recent --update --seconds 60 --hitcount 4 -j DROP\n", 22, "open"),
    ('-P INPUT ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -m comment --comment "deny -s all ! x" -j DROP\n', 22, "closed"),
    ("-P INPUT ACCEPT\n-A INPUT -p tcp -m set ! --match-set admin src -m tcp --dport 22 -j DROP\n", 22, "closed"),
    ("-P INPUT DROP\n-N ssh\n-A INPUT -p tcp -m tcp --dport 22 -j ssh\n-A ssh -s 10.0.0.1/32 -j ACCEPT\n-A ssh -j RETURN\n", 22, "closed"),
    ("-P INPUT DROP\n-N u\n-A INPUT -j u\n-A u -m addrtype --dst-type LOCAL -j RETURN\n-A u -j DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n", 22, "open"),
])
def test_iptables(tmp_path, rules, port, want):
    assert ipt(tmp_path, rules, port) == want


ZONE = """public (active)
  target: {target}
  interfaces: eth0
  services: {services}
  ports: {ports}
  rich rules:
{rich}
"""


@pytest.mark.parametrize("target,services,ports,rich,port,want", [
    ("default", "dhcpv6-client ssh", "", "", 22, "open"),
    ("default", "dhcpv6-client", "", "", 22, "closed"),
    ("default", "cockpit", "7922/tcp", "", 7922, "open"),
    ("default", "cockpit", "7922/udp 80/tcp", "", 7922, "closed"),
    ("default", "", "7000-8000/tcp", "", 7922, "open"),
    ("ACCEPT", "", "", "", 22, "open"),
    ("default", "myssh", "", "", 7922, "open"),
    ("default", "", "", '\trule family="ipv4" source address="10.0.0.0/8" service name="ssh" accept', 22, "closed"),
    ("default", "", "", '\trule family="ipv4" source address="0.0.0.0/0" service name="ssh" accept', 22, "open"),
    ("default", "", "", '\trule family="ipv4" port port="22" protocol="tcp" accept', 22, "open"),
    ("default", "ssh", "", '\trule family="ipv4" source NOT address="10.0.0.0/8" service name="ssh" drop', 22, "closed"),
    ("default", "ssh", "", '\trule family="ipv4" source address="9.9.9.9" service name="ssh" drop', 22, "open"),
])
def test_firewalld(tmp_path, target, services, ports, rich, port, want):
    (tmp_path / "zone").write_text(ZONE.format(target=target, services=services, ports=ports, rich=rich))
    cmd = tmp_path / "firewall-cmd"
    cmd.write_text(f"""#!/bin/sh
case "$*" in
  *--list-all*) cat {tmp_path}/zone ;;
  --info-service=myssh) echo "  ports: 7922/tcp" ;;
  --info-service=ssh) echo "  ports: 22/tcp" ;;
esac
""")
    cmd.chmod(cmd.stat().st_mode | stat.S_IXUSR)
    out = subprocess.run(["sh", "-c", f'PATH="{tmp_path}:$PATH"; RAW="{tmp_path}"\n{FUNCS}\nfwd_any public {port}'],
                         capture_output=True, text=True, check=True).stdout.strip()
    assert out == want
