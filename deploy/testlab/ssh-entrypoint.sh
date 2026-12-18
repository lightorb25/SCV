#!/bin/sh
# 테스트 랩: 에이전트 없이 SSH 로 점검하는 대상 (AIX/Solaris 대신 연습용)
set -e
if ! command -v sshd >/dev/null 2>&1 && [ ! -x /usr/sbin/sshd ]; then
  apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssh-server >/dev/null
fi
mkdir -p /run/sshd
# 비밀번호: HS_LAB_SSH_PASSWORD 가 있으면 그 값, 없으면 처음 기동할 때 무작위로 만들어 컨테이너 안에 보관
PW_FILE=/root/.lab-ssh-password
if [ -n "$HS_LAB_SSH_PASSWORD" ]; then
  PW="$HS_LAB_SSH_PASSWORD"
elif [ -s "$PW_FILE" ]; then
  PW=`cat "$PW_FILE"`
else
  PW=`head -c 18 /dev/urandom | base64 | tr -d '/+=\n'`
  umask 077; printf '%s' "$PW" > "$PW_FILE"
fi
echo "root:$PW" | chpasswd
sed -i 's/^#\?PermitRootLogin.*/PermitRootLogin yes/; s/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
echo "[testlab] sshd 시작 (root / $PW)"
exec /usr/sbin/sshd -D -e
