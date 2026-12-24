#!/bin/sh
# 테스트 랩 컨테이너용: 처음 기동 시 매니저에서 에이전트를 설치하고, 이후에는 에이전트만 다시 시작한다.
# 필요 환경변수: HS_URL (매니저 주소), HS_TOKEN (설치 토큰), HS_PIN (선택, 인증서 지문)
set -e
if [ -z "$HS_URL" ] || [ -z "$HS_TOKEN" ]; then
  echo "[testlab] HS_URL / HS_TOKEN 이 없습니다. README 의 테스트 환경 절차를 참고하세요."; exec sleep infinity
fi
if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then apt-get update -qq && apt-get install -y -qq curl ca-certificates >/dev/null
  else (dnf -y -q install curl || yum -y -q install curl) >/dev/null 2>&1; fi
fi
if [ ! -f /etc/hs-agent/agent.json ]; then
  echo "[testlab] 에이전트 설치: $HS_URL"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSLk "$HS_URL/api/agent/install.sh" | sh -s -- "$HS_URL" "$HS_TOKEN" $HS_PIN
  else
    wget -qO- --no-check-certificate "$HS_URL/api/agent/install.sh" | sh -s -- "$HS_URL" "$HS_TOKEN" $HS_PIN
  fi
else
  /etc/init.d/hs-agent start || true
fi
touch /var/log/hs-agent.log
exec tail -F /var/log/hs-agent.log
