"""설치 패키지 생성 (매니저 주소·설치 토큰·인증서 지문 포함).

- rpm      : RHEL/Rocky/CentOS 7~9 (systemd, 표준 빌드)
- rpm-el6  : CentOS/RHEL/Oracle Linux 6 (SysV init, 레거시 빌드)
- deb      : Ubuntu/Debian (systemd, 표준 빌드)
- win      : Windows Server 2016+ / Windows 10+ 설치파일 (exe)
- win-legacy : Windows Server 2008 R2 / 2012 / 2012 R2 설치파일 (exe)
패키지를 설치하면 서비스가 자동 시작·부팅 시 자동 실행되고, 최초 실행 때 매니저에 자동 등록된다.
rpm/deb 는 nfpm 으로 생성한다.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from .. import branding

AGENT_DIR = Path(__file__).resolve().parents[2] / "agent_dist"
CACHE = Path(os.environ.get("HS_DATA_DIR", str(Path(__file__).resolve().parents[2] / "data"))) / "packages"
PKG_VERSION = os.environ.get("HS_AGENT_VERSION", "1.0.0")

KINDS = {
    "rpm": {"label": "RPM - RHEL/Rocky/CentOS 7·8·9", "binary": "linux-amd64", "fmt": "rpm", "init": "systemd"},
    "rpm-el6": {"label": "RPM - CentOS/RHEL/Oracle Linux 6", "binary": "linux-amd64-legacy", "fmt": "rpm", "init": "sysv"},
    "deb": {"label": "DEB - Ubuntu/Debian", "binary": "linux-amd64", "fmt": "deb", "init": "systemd"},
    "win": {"label": "Windows 설치파일 - Server 2016+/Windows 10+", "binary": "windows-amd64.exe", "fmt": "exe"},
    "win-legacy": {"label": "Windows 설치파일 - Server 2008 R2/2012/2012 R2", "binary": "windows-amd64-legacy.exe", "fmt": "exe"},
}

SYSTEMD_UNIT = """[Unit]
Description=SCV Agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/opt/hs-agent/hs-agent run -config /etc/hs-agent/agent.json
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
"""

SYSV_INIT = r"""#!/bin/sh
# chkconfig: 2345 90 10
# description: SCV Agent
### BEGIN INIT INFO
# Provides: hs-agent
# Required-Start: $network
# Required-Stop: $network
# Default-Start: 2 3 4 5
# Default-Stop: 0 1 6
### END INIT INFO
BIN=/opt/hs-agent/hs-agent
CFG=/etc/hs-agent/agent.json
PIDF=/var/run/hs-agent.pid
case "$1" in
  start)
    [ -f $PIDF ] && kill -0 `cat $PIDF` 2>/dev/null && { echo "running"; exit 0; }
    nohup sh -c "while true; do $BIN run -config $CFG >>/var/log/hs-agent.log 2>&1; sleep 5; done" >/dev/null 2>&1 &
    echo $! > $PIDF ;;
  stop)
    [ -f $PIDF ] && { pkill -P `cat $PIDF` 2>/dev/null; kill `cat $PIDF` 2>/dev/null; rm -f $PIDF; }
    pkill -f "$BIN run" 2>/dev/null; true ;;
  restart) $0 stop; sleep 1; $0 start ;;
  status) [ -f $PIDF ] && kill -0 `cat $PIDF` 2>/dev/null && echo "running" || { echo "stopped"; exit 3; } ;;
  *) echo "usage: $0 start|stop|restart|status"; exit 1 ;;
esac
"""

# rpm: $1 = 1(설치) 2(업그레이드) / 0(삭제) · deb: $1 = configure / remove / upgrade / purge
POSTINST = {
    "systemd": """#!/bin/sh
systemctl daemon-reload >/dev/null 2>&1 || true
systemctl enable hs-agent >/dev/null 2>&1 || true
systemctl restart hs-agent >/dev/null 2>&1 || true
echo "hs-agent 서비스 시작 (부팅 시 자동 실행). 매니저 웹 UI 에서 승인하세요."
""",
    "sysv": """#!/bin/sh
chkconfig --add hs-agent >/dev/null 2>&1 || true
/etc/init.d/hs-agent restart >/dev/null 2>&1 || true
echo "hs-agent 서비스 시작 (부팅 시 자동 실행). 매니저 웹 UI 에서 승인하세요."
""",
}
PRERM = {
    "systemd": """#!/bin/sh
if [ "$1" = "0" ] || [ "$1" = "remove" ] || [ "$1" = "purge" ]; then
  systemctl disable --now hs-agent >/dev/null 2>&1 || true
fi
""",
    "sysv": """#!/bin/sh
if [ "$1" = "0" ]; then
  /etc/init.d/hs-agent stop >/dev/null 2>&1 || true
  chkconfig --del hs-agent >/dev/null 2>&1 || true
fi
""",
}
POSTRM = """#!/bin/sh
if [ "$1" = "0" ] || [ "$1" = "purge" ]; then
  rm -rf /etc/hs-agent /opt/hs-agent
fi
"""


def bootstrap_json(url: str, token: str, pin: str) -> str:
    return json.dumps({"manager_url": url, "token": token, "cert_pin": pin}, indent=2)


def build(kind: str, url: str, token: str, pin: str) -> tuple[Path, str]:
    """(파일 경로, 다운로드 이름). 같은 입력이면 캐시 사용."""
    k = KINDS[kind]
    binp = AGENT_DIR / f"hs-agent-{k['binary']}"
    if not binp.exists():
        raise FileNotFoundError(f"에이전트 바이너리 없음: {binp.name}")
    key = hashlib.sha256(f"{kind}|{url}|{token}|{pin}|{binp.stat().st_mtime}|{PKG_VERSION}|{branding.SHORT}|{branding.FULL}".encode()).hexdigest()[:16]
    CACHE.mkdir(parents=True, exist_ok=True)
    if k["fmt"] == "exe":
        name = "hs-agent-setup.exe" if kind == "win" else "hs-agent-setup-legacy.exe"
        out = CACHE / f"{key}-{name}"
        if not out.exists():
            payload = base64.b64encode(json.dumps({"manager_url": url, "token": token, "cert_pin": pin,
                                                  "brand": branding.SHORT}).encode()).decode()
            tmp = out.with_suffix(".tmp")
            shutil.copyfile(binp, tmp)
            with open(tmp, "ab") as f:
                f.write(f"\n#HSCFG#{payload}#HSEND#".encode())
            tmp.replace(out)
        return out, name
    suffix = ".el6" if kind == "rpm-el6" else ""
    name = (f"hs-agent-{PKG_VERSION}-1{suffix}.x86_64.rpm" if k["fmt"] == "rpm"
            else f"hs-agent_{PKG_VERSION}_amd64.deb")
    out = CACHE / f"{key}-{name}"
    if out.exists():
        return out, name
    with tempfile.TemporaryDirectory() as d:
        dp = Path(d)
        (dp / "enroll.conf").write_text(bootstrap_json(url, token, pin))
        (dp / "postinst.sh").write_text(POSTINST[k["init"]])
        (dp / "prerm.sh").write_text(PRERM[k["init"]])
        (dp / "postrm.sh").write_text(POSTRM)
        contents = [
            {"src": str(binp), "dst": "/opt/hs-agent/hs-agent", "file_info": {"mode": 0o755}},
            {"src": str(dp / "enroll.conf"), "dst": "/etc/hs-agent/enroll.conf", "type": "config|noreplace",
             "file_info": {"mode": 0o600}},
            {"dst": "/etc/hs-agent", "type": "dir", "file_info": {"mode": 0o700}},
        ]
        if k["init"] == "systemd":
            (dp / "hs-agent.service").write_text(SYSTEMD_UNIT.replace("SCV Agent", branding.AGENT_LABEL))
            unit_dir = "/usr/lib/systemd/system" if k["fmt"] == "rpm" else "/lib/systemd/system"
            contents.append({"src": str(dp / "hs-agent.service"), "dst": f"{unit_dir}/hs-agent.service"})
        else:
            (dp / "hs-agent.init").write_text(SYSV_INIT.replace("SCV Agent", branding.AGENT_LABEL))
            contents.append({"src": str(dp / "hs-agent.init"), "dst": "/etc/init.d/hs-agent", "file_info": {"mode": 0o755}})
        conf = {
            "name": "hs-agent", "arch": "amd64", "platform": "linux", "version": PKG_VERSION, "release": "1",
            "maintainer": branding.SHORT, "description": f"{branding.AGENT_LABEL} ({branding.FULL})",
            "license": "Proprietary", "contents": contents,
            "scripts": {"postinstall": str(dp / "postinst.sh"), "preremove": str(dp / "prerm.sh"),
                        "postremove": str(dp / "postrm.sh")},
        }
        if kind == "rpm-el6":
            conf["rpm"] = {"compression": "gzip"}  # EL6 rpm 은 zstd/xz 미지원 대비
        if k["fmt"] == "rpm":
            conf.setdefault("rpm", {})["summary"] = branding.AGENT_LABEL
        (dp / "nfpm.yaml").write_text(json.dumps(conf))  # JSON 은 YAML 의 부분집합
        target = dp / name
        r = subprocess.run([shutil.which("nfpm") or "nfpm", "package", "-f", str(dp / "nfpm.yaml"), "-p", k["fmt"],
                            "-t", str(target)], capture_output=True, text=True, timeout=120)
        if r.returncode != 0:
            raise RuntimeError(f"패키지 생성 실패: {r.stderr or r.stdout}")
        shutil.move(str(target), out)
    return out, name
