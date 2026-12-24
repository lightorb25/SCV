"""에이전트리스(SSH/WinRM) 대상 접속 준비 스크립트 - 매니저 IP 를 넣어서 내려준다.

- unix   : AIX / Solaris / Linux - /etc/hosts.allow 에 sshd: <매니저IP> 추가, 방화벽 안내(firewalld 는 자동)
- windows: Windows Server 2008 등 - WinRM 활성화 + 매니저 IP 만 5985 허용하는 방화벽 규칙
스크립트 출력 메시지는 서버 로케일에 상관없이 깨지지 않도록 영어로 쓴다.
"""
from __future__ import annotations

import ipaddress
import socket
from urllib.parse import quote, urlparse

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response

from .. import branding, settings_store
from ..audit import audit
from ..db import get_db
from ..deps import client_ip, require
from ..models import User

router = APIRouter(prefix="/api", tags=["targets"])
admin = require("admin")


def default_manager_ips(request: Request) -> list[str]:
    url = settings_store.get("manager_public_url") or str(request.base_url)
    host = urlparse(url).hostname or ""
    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(host, None, socket.AF_INET)})
    except OSError:
        return []


def parse_ips(raw: str) -> list[str]:
    ips = []
    for x in raw.replace(" ", ",").split(","):
        x = x.strip()
        if not x:
            continue
        try:
            ips.append(str(ipaddress.ip_network(x, strict=False)) if "/" in x else str(ipaddress.ip_address(x)))
        except ValueError:
            raise HTTPException(400, f"IP 형식이 아닙니다: {x}")
    if not ips:
        raise HTTPException(400, "매니저 IP 를 입력하세요")
    return ips


UNIX = r"""#!/bin/sh
# =====================================================================
#  {BRAND} - agentless (SSH) access preparation
#  대상: AIX / Solaris / Linux (에이전트 없이 SSH 로 점검하는 서버)
#  하는 일: /etc/hosts.allow 에 매니저 IP 허용 추가 (기존 파일은 백업)
#           firewalld 사용 시 매니저 IP 의 22/tcp 허용, 그 외 방화벽은 안내만
#  실행: root 로  sh hs-agentless-prep.sh
# =====================================================================
MANAGER_IPS="__IPS__"
SSH_PORT="${SSH_PORT:-22}"

[ "`id | sed 's/^uid=\([0-9]*\).*/\1/'`" = "0" ] || { echo "[x] run as root"; exit 1; }
OS=`uname -s`
TS=`date +%Y%m%d%H%M%S`
echo "[*] OS: $OS `uname -r`  manager: $MANAGER_IPS  ssh port: $SSH_PORT"

# ---- 1) TCP Wrappers: /etc/hosts.allow
HA=/etc/hosts.allow
[ -f $HA ] && cp -p $HA $HA.hs-bak.$TS
touch $HA
for ip in $MANAGER_IPS; do
  # 1.2.3.0/24 -> 1.2.3.0/255.255.255.0 (TCP Wrappers 형식)
  case "$ip" in
    */*) net=${ip%/*}; bits=${ip#*/}
         m=""; i=0; b=$bits
         while [ $i -lt 4 ]; do
           if [ $b -ge 8 ]; then o=255; b=`expr $b - 8`
           else
             case $b in 1) o=128;; 2) o=192;; 3) o=224;; 4) o=240;; 5) o=248;; 6) o=252;; 7) o=254;; *) o=0;; esac; b=0
           fi
           m="$m${m:+.}$o"; i=`expr $i + 1`
         done
         entry="$net/$m" ;;
    *) entry="$ip" ;;
  esac
  if grep -v '^[ 	]*#' $HA | grep -i "sshd" | sed 's/#.*//' | tr ',:	' '   ' | tr -s ' ' '\n' | grep -x -F "$entry" >/dev/null 2>&1; then
    echo "[=] hosts.allow already allows $entry"
  else
    echo "sshd: $entry    # {BRAND} manager ($TS)" >> $HA
    echo "[+] hosts.allow: sshd: $entry"
  fi
done
if [ -f /etc/hosts.deny ] && grep -v '^[ 	]*#' /etc/hosts.deny | grep -i "all" >/dev/null 2>&1; then
  echo "[i] /etc/hosts.deny has a deny rule; hosts.allow entries above take precedence."
fi

# Solaris 11: sshd 가 TCP Wrappers 를 쓰려면 tcp_wrappers 속성이 필요
if [ "$OS" = "SunOS" ] && command -v svcprop >/dev/null 2>&1; then
  tw=`svcprop -p config/tcp_wrappers svc:/network/ssh:default 2>/dev/null`
  echo "[i] Solaris ssh tcp_wrappers=$tw (hosts.allow is used only when true)"
fi

# ---- 2) 방화벽
FW_DONE=0
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  for ip in $MANAGER_IPS; do
    firewall-cmd --permanent --add-rich-rule="rule family=ipv4 source address=$ip port port=$SSH_PORT protocol=tcp accept" >/dev/null && echo "[+] firewalld: allow $ip -> $SSH_PORT/tcp"
  done
  firewall-cmd --reload >/dev/null; FW_DONE=1
fi
if [ "$OS" = "SunOS" ] && svcs -H svc:/network/ipfilter:default 2>/dev/null | grep online >/dev/null; then
  echo "[!] Solaris IP Filter is enabled. Add to /etc/ipf/ipf.conf (before block rules) and run 'svcadm refresh ipfilter':"
  for ip in $MANAGER_IPS; do echo "      pass in quick proto tcp from $ip to any port = $SSH_PORT keep state"; done
  FW_DONE=1
fi
if [ "$OS" = "AIX" ] && lsfilt -v4 -O 2>/dev/null | grep -i deny >/dev/null; then
  echo "[!] AIX IP security filter rules exist. Allow the manager, e.g.:"
  for ip in $MANAGER_IPS; do echo "      genfilt -v 4 -a P -s $ip -m 255.255.255.255 -d 0.0.0.0 -M 0.0.0.0 -g Y -c tcp -o any -p 0 -O eq -P $SSH_PORT -r B -w I -l N -f Y -i all"; done
  echo "      mkfilt -v 4 -u"
  FW_DONE=1
fi
[ $FW_DONE = 0 ] && echo "[=] no active host firewall detected"

# ---- 3) sshd 확인
if ps -ef | grep -v grep | grep sshd >/dev/null; then echo "[+] sshd is running"; else echo "[!] sshd is not running"; fi
for f in /etc/ssh/sshd_config /etc/sshd_config /usr/local/etc/sshd_config; do
  [ -f $f ] && grep -i '^[ 	]*\(AllowUsers\|AllowGroups\|DenyUsers\)' $f >/dev/null && \
    echo "[!] $f restricts users (AllowUsers/AllowGroups/DenyUsers): make sure the audit account is allowed"
done
echo "[+] done. Backup: $HA.hs-bak.$TS"
"""

WINDOWS = r"""@echo off
rem =====================================================================
rem  점검 매니저 접속 준비 (에이전트리스 WinRM) - Windows Server 2008 / 2008 R2 등
rem  하는 일: WinRM 서비스 활성화(자동 시작) + 매니저 IP 만 5985/tcp 허용 방화벽 규칙
rem  실행: 관리자 권한 명령 프롬프트에서 hs-agentless-prep.bat
rem =====================================================================
setlocal
set "MANAGER_IPS=__IPS__"
set "RULE=HS Audit Manager WinRM"
rem 내장 Administrator 가 아닌 로컬 관리자 계정으로 점검하려면 1 (원격 UAC 토큰 필터 해제)
set "ENABLE_LOCAL_ADMIN=0"

net session >nul 2>&1
if errorlevel 1 (
  echo [x] Run this script as Administrator.
  pause
  exit /b 1
)

echo [*] Enabling WinRM ...
call winrm quickconfig -q
sc config winrm start= auto >nul
net start winrm >nul 2>&1

echo [*] Firewall: allow %MANAGER_IPS% to TCP 5985 only
netsh advfirewall firewall delete rule name="%RULE%" >nul 2>&1
netsh advfirewall firewall add rule name="%RULE%" dir=in action=allow protocol=TCP localport=5985 remoteip=%MANAGER_IPS% profile=any
if errorlevel 1 echo [!] Failed to add firewall rule.

if "%ENABLE_LOCAL_ADMIN%"=="1" (
  reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f >nul
  echo [+] LocalAccountTokenFilterPolicy=1
)

echo.
echo [i] 'winrm quickconfig' may also create the default rule "Windows Remote Management (HTTP-In)"
echo     that allows any address. To allow only the manager, disable or restrict that rule in
echo     Windows Firewall with Advanced Security.
echo.
call winrm enumerate winrm/config/listener
echo [+] Done.
endlocal
pause
"""


@router.get("/agentless/prep-info")
async def prep_info(request: Request, _: User = Depends(admin)):
    return {"manager_ips": default_manager_ips(request)}


@router.get("/agentless/prep/{kind}")
async def prep_script(kind: str, request: Request, ips: str = "", me: User = Depends(admin), db=Depends(get_db)):
    lst = parse_ips(ips) if ips else default_manager_ips(request)
    if not lst:
        raise HTTPException(400, "매니저 IP 를 알 수 없습니다. IP 를 직접 입력하세요")
    if kind == "unix":
        body = UNIX.replace("__IPS__", " ".join(lst)).replace("{BRAND}", branding.SHORT).encode()
        fn, mt = "hs-agentless-prep.sh", "text/x-shellscript"
    elif kind == "windows":
        # cmd.exe 는 ANSI(CP949) + CRLF 를 기대
        body = WINDOWS.replace("__IPS__", ",".join(lst)).replace("\r\n", "\n").replace("\n", "\r\n").encode("cp949")
        fn, mt = "hs-agentless-prep.bat", "application/octet-stream"
    else:
        raise HTTPException(404)
    await audit(db, me.username, "agentless.prep_download", kind, {"manager_ips": lst}, client_ip(request))
    return Response(body, media_type=mt, headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(fn)}"})
