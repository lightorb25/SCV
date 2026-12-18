#!/bin/sh
# 서버 보안 취약점 점검 에이전트 설치 (Linux)
#   설치:   curl -fsSLk <매니저>/api/agent/install.sh | sh -s -- <매니저URL> <설치토큰> [인증서지문]
#   삭제:   sh install.sh uninstall
# AIX / Solaris 는 에이전트리스(SSH) 방식으로 점검하므로 설치하지 않습니다.
set -e
DIR=/opt/hs-agent
BIN=$DIR/hs-agent
CFG=/etc/hs-agent/agent.json

if [ "`id -u`" != "0" ]; then echo "[오류] root 권한으로 실행하세요"; exit 1; fi

stop_service() {
  if [ -d /run/systemd/system ]; then systemctl stop hs-agent >/dev/null 2>&1 || true
  elif [ -x /etc/init.d/hs-agent ]; then /etc/init.d/hs-agent stop >/dev/null 2>&1 || true; fi
}

if [ "$1" = "uninstall" ]; then
  stop_service
  if [ -d /run/systemd/system ]; then systemctl disable hs-agent >/dev/null 2>&1 || true; rm -f /etc/systemd/system/hs-agent.service; systemctl daemon-reload; fi
  if [ -f /etc/init.d/hs-agent ]; then (chkconfig --del hs-agent || update-rc.d -f hs-agent remove) >/dev/null 2>&1 || true; rm -f /etc/init.d/hs-agent; fi
  rm -rf "$DIR" /etc/hs-agent
  echo "삭제 완료 (매니저 웹 UI 에서 서버도 삭제하세요)"
  exit 0
fi

URL="$1"; TOKEN="$2"; PIN="$3"
if [ -z "$URL" ] || [ -z "$TOKEN" ]; then echo "사용법: sh install.sh <매니저URL> <설치토큰> [인증서지문]"; exit 1; fi

OS=`uname -s`
if [ "$OS" != "Linux" ]; then echo "[안내] $OS 는 에이전트리스(SSH) 방식으로 점검합니다. 매니저에서 SSH 대상으로 추가하세요."; exit 1; fi
case "`uname -m`" in
  x86_64|amd64) A=amd64 ;;
  i386|i486|i586|i686) A=386 ;;
  *) echo "[오류] 지원하지 않는 아키텍처: `uname -m`"; exit 1 ;;
esac
# 커널 3.2 미만(CentOS/RHEL/Oracle 6 등)은 레거시 빌드
KV=`uname -r`; KMAJ=`echo $KV | cut -d. -f1`; KMIN=`echo $KV | cut -d. -f2 | sed 's/[^0-9].*//'`
LEGACY=0
if [ "$KMAJ" -lt 3 ] || { [ "$KMAJ" -eq 3 ] && [ "$KMIN" -lt 2 ]; }; then LEGACY=1; fi
if [ "$A" = "386" ]; then V=linux-386-legacy; elif [ $LEGACY -eq 1 ]; then V=linux-amd64-legacy; else V=linux-amd64; fi
echo "에이전트 종류: $V (커널 $KV)"

fetch() {
  if command -v curl >/dev/null 2>&1; then curl -fsSLk -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q --no-check-certificate -O "$2" "$1"
  else echo "[오류] curl 또는 wget 이 필요합니다"; exit 1; fi
}

mkdir -p "$DIR"; chmod 700 "$DIR"
fetch "$URL/api/agent/download/$V" "$BIN.new"
chmod 755 "$BIN.new"
stop_service
mv -f "$BIN.new" "$BIN"

if [ -f "$CFG" ] && [ "$HS_REENROLL" != "1" ]; then
  echo "기존 등록 정보 유지 (재등록: HS_REENROLL=1)"
else
  if [ -n "$PIN" ]; then "$BIN" enroll -url "$URL" -token "$TOKEN" -pin "$PIN" -config "$CFG"
  else "$BIN" enroll -url "$URL" -token "$TOKEN" -config "$CFG"; fi
fi

if [ -d /run/systemd/system ]; then
  cat > /etc/systemd/system/hs-agent.service <<UNIT
[Unit]
Description=SCV Agent
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$BIN run -config $CFG
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
  systemctl daemon-reload
  systemctl enable hs-agent >/dev/null 2>&1
  systemctl restart hs-agent
else
  # SysV (CentOS/RHEL 6 등): 종료 시 자동 재시작하는 래퍼 루프
  mkdir -p /etc/init.d
  cat > /etc/init.d/hs-agent <<'INIT'
#!/bin/sh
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
INIT
  chmod 755 /etc/init.d/hs-agent
  (chkconfig --add hs-agent || update-rc.d hs-agent defaults) >/dev/null 2>&1 || true
  /etc/init.d/hs-agent restart
fi
echo "설치 완료. 매니저 웹 UI [대상 서버]에서 승인하세요 (자동 승인 대역이면 바로 사용 가능)."
