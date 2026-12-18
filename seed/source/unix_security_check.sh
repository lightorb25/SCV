#!/bin/sh
# =====================================================================
#  UNIX/LINUX 서버 보안 취약점 점검 스크립트
#  기준 : KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드
#         (UNIX/LINUX 서버 점검) v1.0 (2026-02-11)
#  대상 : LINUX(RHEL/CentOS/Rocky/Ubuntu 등), SOLARIS, AIX
#
#  * 점검만 수행하며 시스템 설정은 변경하지 않음
#  * root 권한으로 실행 :  sh unix_security_check.sh [-q]
#      -q : 전체 파일시스템 검색(UNIX-15/23/25) 생략 (빠른 점검)
#  * 결과 : ./<IP>_<호스트명>_<YYYYMMDD>/  (같은 날 재실행 시 덮어씀)
#      <IP>_<호스트명>_<YYYYMMDD>_report.txt  : 항목별 증적 + 판정
#      <IP>_<호스트명>_<YYYYMMDD>_summary.csv : 항목별 판정 요약 (UTF-8, 취합용)
#      raw/                   : 원본 수집 데이터
#
#  * 항목 중요도는 가이드 평가 항목표 기준 (UNIX-42 이후는 항목표가
#    한 칸씩 밀려 있어 본문 기준)
# =====================================================================

# ---- SOLARIS 구형 Bourne shell 이면 POSIX shell 로 재실행 ----
if [ "`uname -s`" = "SunOS" ] && [ -z "$SCV_REEXEC" ] && [ -x /usr/xpg4/bin/sh ]; then
  SCV_REEXEC=1; export SCV_REEXEC
  exec /usr/xpg4/bin/sh "$0" "$@"
fi

# ---------------------------------------------------------------------
#  [환경 설정] 조직 환경에 맞게 수정
# ---------------------------------------------------------------------
PATCH_DAYS=90          # UNIX-53 : 마지막 패키지 업데이트 후 허용 경과일
FIND_EXTRA=""          # 전체 검색에 추가할 경로 (공백 구분, 예: "/data /app")
FIND_LIMIT=500         # 검색 결과 보고서 기록 최대 줄 수 (전체는 raw/ 에 저장)
IP_OVERRIDE=""         # 결과 파일명에 쓸 IP (비워두면 기본 경로의 IP 자동 사용)
# ---------------------------------------------------------------------

QUICK=0
[ "$1" = "-q" ] && QUICK=1

OS=`uname -s`
case "$OS" in
  SunOS) PATH=/usr/xpg4/bin:/usr/bin:/usr/sbin:/sbin:/usr/local/bin:$PATH ;;
  *)     PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:$PATH ;;
esac
export PATH
LANG=C; LC_ALL=C; export LANG LC_ALL

if [ "`id -u`" != "0" ]; then
  echo ""
  echo " [오류] root 권한으로 실행하십시오."
  echo ""
  exit 1
fi

HOST=`hostname 2>/dev/null | cut -d. -f1`
TS=`date +%Y%m%d_%H%M%S`
YMD=`date +%Y%m%d`

# 대표 IP : 기본 경로 출발 IP -> hostname -I -> ifconfig 첫 IPv4(127 제외)
IP="$IP_OVERRIDE"
if [ -z "$IP" ] && command -v ip >/dev/null 2>&1; then
  IP=`ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<NF;i++) if($i=="src"){print $(i+1); exit}}'`
fi
[ -z "$IP" ] && [ "$OS" = "Linux" ] && IP=`hostname -I 2>/dev/null | awk '{print $1}'`
if [ -z "$IP" ]; then
  IP=`ifconfig -a 2>/dev/null | awk '/inet /{for(i=1;i<=NF;i++) if($i=="inet"){a=$(i+1); sub(/^addr:/,"",a); sub(/\/.*/,"",a); if(a !~ /^127\./ && a!="0.0.0.0"){print a; exit}}}'`
fi
[ -z "$IP" ] && IP="0.0.0.0"

BASE=`pwd`
RNAME="${IP}_${HOST}_${YMD}"
OUT="$BASE/$RNAME"
[ -d "$OUT" ] && rm -rf "$OUT"
RAW="$OUT/raw"
mkdir -p "$RAW" || exit 1
RPT="$OUT/${RNAME}_report.txt"
CSV="$OUT/${RNAME}_summary.csv"
SELF=`basename "$0"`

C_OK=0; C_VUL=0; C_MAN=0

# =====================================================================
#  공통 함수
# =====================================================================
have() { command -v "$1" >/dev/null 2>&1; }

hdr() {
  CUR_CODE="$1"; CUR_GRADE="$2"; CUR_TITLE="$3"
  {
    echo "================================================================"
    echo "[$1] $3  (중요도 : $2)"
    echo "----------------------------------------------------------------"
  } >> "$RPT"
}

ev() { echo "  $*" >> "$RPT"; }

# 파일 내용(주석/빈 줄 제외) 기록 : $1=파일 $2=최대 줄 수
evfile() {
  if [ -f "$1" ]; then
    echo "  --- $1 ---" >> "$RPT"
    grep -v '^[[:space:]]*#' "$1" 2>/dev/null | grep -v '^[[:space:]]*$' | head -n "${2:-40}" | sed 's/^/    /' >> "$RPT"
  fi
}

# 파일 목록 기록 : $1=파일 $2=최대 줄 수
evlist() {
  if [ -s "$1" ]; then
    head -n "${2:-$FIND_LIMIT}" "$1" | sed 's/^/    /' >> "$RPT"
    n=`wc -l < "$1" | tr -d ' '`
    if [ "$n" -gt "${2:-$FIND_LIMIT}" ]; then
      echo "    ... (총 ${n}건, 전체 목록은 raw/`basename $1`)" >> "$RPT"
    fi
  fi
}

# 판정 기록 : $1=판정(양호/취약/수동점검) $2...=현황
res() {
  st="$1"; shift
  det=`echo "$*" | tr '\n' ' ' | sed 's/  */ /g'`
  case "$st" in
    양호) C_OK=`expr $C_OK + 1` ;;
    취약) C_VUL=`expr $C_VUL + 1` ;;
    *)    C_MAN=`expr $C_MAN + 1` ;;
  esac
  {
    echo ""
    echo "  * 현황 : $det"
    echo "  * 판정 : $st"
    echo ""
  } >> "$RPT"
  dq=`echo "$det" | sed 's/"/""/g'`
  printf '%s,%s,"%s",%s,"%s"\n' "$CUR_CODE" "$CUR_GRADE" "$CUR_TITLE" "$st" "$dq" >> "$CSV"
  printf '  [%s] %-8s %s\n' "$CUR_CODE" "$st" "$CUR_TITLE"
}

# ls 권한 문자열 -> 8진수 4자리 (심볼릭 링크는 대상 기준)
f_perm() {
  ls -lLd "$1" 2>/dev/null | awk '{
    m=$1; s=0; u=0; g=0; o=0
    if (substr(m,2,1)=="r") u+=4; if (substr(m,3,1)=="w") u+=2
    c=substr(m,4,1); if (c=="x"||c=="s") u+=1; if (c=="s"||c=="S") s+=4
    if (substr(m,5,1)=="r") g+=4; if (substr(m,6,1)=="w") g+=2
    c=substr(m,7,1); if (c=="x"||c=="s") g+=1; if (c=="s"||c=="S"||c=="l") s+=2
    if (substr(m,8,1)=="r") o+=4; if (substr(m,9,1)=="w") o+=2
    c=substr(m,10,1); if (c=="x"||c=="t") o+=1; if (c=="t"||c=="T") s+=1
    printf "%d%d%d%d\n", s,u,g,o }'
}
f_owner() { ls -lLd "$1" 2>/dev/null | awk '{print $3}'; }
f_group() { ls -lLd "$1" 2>/dev/null | awk '{print $4}'; }

# 권한 $1 이 기준 $2 이하인지 (기준에 없는 비트가 없으면 0 반환)
perm_le() {
  awk -v p="$1" -v m="$2" 'BEGIN{
    while (length(p)<4) p="0" p; while (length(m)<4) m="0" m
    ok=1
    for (i=1;i<=4;i++) {
      a=substr(p,i,1)+0; b=substr(m,i,1)+0
      for (k=4;k>=1;k=k/2) {
        ab=(a>=k); bb=(b>=k)
        if (ab) a-=k; if (bb) b-=k
        if (ab && !bb) ok=0
      }
    }
    exit (ok?0:1) }'
}

# 파일 소유자/권한 점검 : $1=파일 $2=최대권한 $3=허용 소유자(공백 구분)
#  -> CF_RES (OK/BAD/NONE), CF_DESC
chk_file() {
  CF_RES=NONE; CF_DESC="$1 없음"
  [ -e "$1" ] || return
  cp_=`f_perm "$1"`; co_=`f_owner "$1"`
  own_ok=0
  for a_ in $3; do [ "$co_" = "$a_" ] && own_ok=1; done
  CF_DESC="$1 (소유자 $co_, 권한 ${cp_#0})"
  if [ $own_ok -eq 1 ] && perm_le "$cp_" "$2"; then CF_RES=OK; else CF_RES=BAD; fi
}

# 설정 파일 키 값 (key=value / key value, 마지막 값) : $1=파일 $2=키
conf_val() {
  [ -f "$1" ] || return
  awk -v k="$2" '{
    sub(/#.*/,""); line=$0; gsub(/=/," = ",line)
    n=split(line,a," ")
    if (n>=1 && tolower(a[1])==tolower(k)) {
      s=2; if (a[2]=="=") s=3; v=""
      for (i=s;i<=n;i++) v=(v=="" ? a[i] : v " " a[i])
      last=v
    } } END { print last }' "$1"
}

# PAM 라인에서 옵션 값 : $1=라인 $2=옵션명
pam_arg() {
  echo "$1" | tr ' \t' '\n\n' | grep "^$2=" | head -1 | cut -d= -f2
}

# 프로세스 실행 여부 : $1=확장 정규식 -> 0/1, PROC_HIT
proc_on() {
  PROC_HIT=`grep -E "$1" "$RAW/ps.txt" 2>/dev/null | grep -v -E "grep|$SELF" | head -3 | tr '\n' ';'`
  [ -n "$PROC_HIT" ]
}

# systemd 유닛 활성 여부
sd_active() {
  have systemctl || return 1
  for u_ in "$@"; do
    systemctl is-active "$u_" >/dev/null 2>&1 && return 0
  done
  return 1
}

# inetd/xinetd/systemd/SMF 네트워크 서비스 활성 여부 : $1=서비스명 -> HIT
net_svc_on() {
  n_="$1"; HIT=""
  if [ -f /etc/inetd.conf ]; then
    grep -E "^[[:space:]]*${n_}[[:space:]/]" /etc/inetd.conf >/dev/null 2>&1 && HIT="$HIT inetd.conf:$n_"
  fi
  if [ -d /etc/xinetd.d ]; then
    for f_ in /etc/xinetd.d/*; do
      [ -f "$f_" ] || continue
      if grep -E "^[[:space:]]*service[[:space:]]+${n_}([[:space:]]|$)" "$f_" >/dev/null 2>&1; then
        grep -i -E "^[[:space:]]*disable[[:space:]]*=[[:space:]]*yes" "$f_" >/dev/null 2>&1 || HIT="$HIT xinetd:`basename $f_`"
      fi
    done
  fi
  if have systemctl; then
    for u_ in "${n_}.socket" "${n_}.service" "${n_}d.service"; do
      systemctl is-active "$u_" >/dev/null 2>&1 && HIT="$HIT systemd:$u_"
    done
  fi
  if [ "$OS" = "SunOS" ] && have inetadm; then
    s_=`inetadm 2>/dev/null | awk '$1=="enabled"{print $NF}' | grep -i "/${n_}[:/]" | head -2 | tr '\n' ' '`
    [ -n "$s_" ] && HIT="$HIT smf:$s_"
  fi
}

# LISTEN 중인 TCP 포트 목록
listen_ports() {
  cat "$RAW/listen.txt" 2>/dev/null | awk '/LISTEN/{for(i=1;i<=NF;i++){ if($i ~ /[.:][0-9]+$/){p=$i; sub(/.*[.:]/,"",p); print p; break}}}' | sort -u
}

# sshd 설정 값 (sshd -T 우선, 없으면 설정 파일의 첫 값) : $1=옵션명(소문자)
sshd_opt() {
  so_v=""
  if [ -n "$SSHD_BIN" ]; then
    so_v=`"$SSHD_BIN" -T 2>/dev/null | awk -v k="$1" 'tolower($1)==k { $1=""; sub(/^ /,""); print; exit }'`
  fi
  if [ -z "$so_v" ]; then
    for c_ in /etc/ssh/sshd_config /etc/sshd_config /usr/local/etc/sshd_config /opt/ssh/etc/sshd_config; do
      [ -f "$c_" ] || continue
      so_v=`awk -v k="$1" '{sub(/#.*/,"")} tolower($1)==k { $1=""; sub(/^ /,""); print; exit }' "$c_"`
      [ -n "$so_v" ] && break
    done
  fi
  echo "$so_v"
}

# passwd 에서 로그인 가능 쉘을 가진 계정 (계정:UID:홈:쉘)
login_users() {
  awk -F: '$7 !~ /(nologin|false|sync|shutdown|halt)$/ && $7 != "" {print $1":"$3":"$6":"$7}' /etc/passwd
}

# =====================================================================
#  시스템 정보 수집
# =====================================================================
OSVER=""
case "$OS" in
  Linux)
    if [ -f /etc/os-release ]; then
      OSVER=`. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME"`
    elif [ -f /etc/redhat-release ]; then
      OSVER=`cat /etc/redhat-release`
    fi ;;
  SunOS) OSVER=`uname -rv` ;;
  AIX)   OSVER=`oslevel -s 2>/dev/null` ;;
esac
KERNEL=`uname -r`

ps -e -o args > "$RAW/ps.txt" 2>/dev/null || ps -ef > "$RAW/ps.txt" 2>/dev/null
if have ss; then ss -ltn > "$RAW/listen.txt" 2>/dev/null; else netstat -an > "$RAW/listen.txt" 2>/dev/null; fi
cp /etc/passwd "$RAW/passwd.txt" 2>/dev/null
cp /etc/group "$RAW/group.txt" 2>/dev/null
have systemctl && systemctl list-units --type=service --type=socket --state=active --no-pager > "$RAW/systemd_active.txt" 2>/dev/null
[ "$OS" = "SunOS" ] && have svcs && svcs -a > "$RAW/svcs.txt" 2>/dev/null
[ "$OS" = "SunOS" ] && have inetadm && inetadm > "$RAW/inetadm.txt" 2>/dev/null
[ "$OS" = "AIX" ] && have lssrc && lssrc -a > "$RAW/lssrc.txt" 2>/dev/null

SSHD_BIN=`command -v sshd 2>/dev/null`
if [ -z "$SSHD_BIN" ]; then
  for p_ in /usr/sbin/sshd /usr/local/sbin/sshd /usr/lib/ssh/sshd /opt/ssh/sbin/sshd; do
    [ -x "$p_" ] && SSHD_BIN="$p_" && break
  done
fi

PAM_FILES=""
for p_ in /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/common-auth /etc/pam.d/common-password /etc/pam.d/common-account; do
  [ -f "$p_" ] && PAM_FILES="$PAM_FILES $p_"
done
[ -z "$PAM_FILES" ] && PAM_FILES=/dev/null

UID_MIN=1000
if [ -f /etc/login.defs ]; then
  u_=`conf_val /etc/login.defs UID_MIN`; [ -n "$u_" ] && UID_MIN=$u_
fi
[ "$OS" != "Linux" ] && UID_MIN=100

# 전체 검색 대상 (로컬 파일시스템)
FIND_ROOTS="/"
if [ "$OS" = "Linux" ] && [ -r /proc/mounts ]; then
  FIND_ROOTS=`awk '$3 ~ /^(ext2|ext3|ext4|xfs|btrfs|jfs|reiserfs|zfs)$/ {print $2}' /proc/mounts | sort -u | tr '\n' ' '`
  [ -z "$FIND_ROOTS" ] && FIND_ROOTS="/"
fi
FIND_ROOTS="$FIND_ROOTS $FIND_EXTRA"

# 보고서 헤더
{
  echo "################################################################"
  echo " UNIX/LINUX 서버 보안 취약점 점검 결과"
  echo " 기준 : KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드 UNIX/LINUX v1.0"
  echo "################################################################"
  echo " 호스트명 : $HOST"
  echo " IP       : $IP"
  echo " OS       : $OS $OSVER (kernel $KERNEL)"
  echo " 점검일시 : $TS"
  echo " 점검모드 : `[ $QUICK -eq 1 ] && echo '빠른 점검(-q, 전체 검색 생략)' || echo '전체 점검'`"
  echo "################################################################"
  echo ""
} > "$RPT"
echo "항목코드,중요도,점검항목,판정,현황" > "$CSV"

echo ""
echo " =========================================================="
echo "  UNIX/LINUX 서버 보안 취약점 점검을 시작합니다."
echo "  대상 : $HOST / $OS $OSVER"
echo " =========================================================="
echo ""

# 공통 서비스 상태
SSH_ON=0
{ proc_on '(^|/)sshd( |$|:)' || sd_active sshd ssh; } && SSH_ON=1
net_svc_on telnet; TEL_HIT="$HIT"
proc_on '(in\.)?telnetd' && TEL_HIT="$TEL_HIT proc:telnetd"

# #####################################################################
#  1. 계정 관리
# #####################################################################

# ---------------- UNIX-01 ----------------
hdr UNIX-01 상 "root 계정 원격 접속 제한"
BAD=""
PRL=`sshd_opt permitrootlogin`
ev "SSH 서비스 사용 : $SSH_ON  /  PermitRootLogin : ${PRL:-미설정(OpenSSH 기본값 prohibit-password)}"
if [ $SSH_ON -eq 1 ]; then
  [ "`echo "$PRL" | tr 'A-Z' 'a-z'`" = "no" ] || BAD="$BAD SSH(PermitRootLogin=${PRL:-기본값})"
fi
ev "Telnet 서비스 :${TEL_HIT:- 미사용}"
if [ -n "$TEL_HIT" ]; then
  case "$OS" in
    Linux)
      if [ -f /etc/securetty ]; then
        pts_=`grep -E '^[[:space:]]*pts/' /etc/securetty | tr '\n' ' '`
        ev "/etc/securetty 의 pts 항목 : ${pts_:-없음}"
        [ -n "$pts_" ] && BAD="$BAD Telnet(securetty에 pts 존재)"
      fi
      if grep -E '^[[:space:]]*auth.*pam_securetty' /etc/pam.d/login >/dev/null 2>&1; then
        ev "/etc/pam.d/login pam_securetty : 적용"
      else
        ev "/etc/pam.d/login pam_securetty : 미적용"
        BAD="$BAD Telnet(pam_securetty 미적용)"
      fi ;;
    SunOS)
      c_=`grep -E '^[[:space:]]*CONSOLE=' /etc/default/login 2>/dev/null`
      ev "/etc/default/login : ${c_:-CONSOLE 미설정}"
      [ -z "$c_" ] && BAD="$BAD Telnet(CONSOLE 미설정)" ;;
    AIX)
      r_=`lsuser -a rlogin root 2>/dev/null`
      ev "lsuser -a rlogin root : $r_"
      echo "$r_" | grep -i "rlogin=false" >/dev/null || BAD="$BAD Telnet(root rlogin 허용)" ;;
  esac
fi
if [ $SSH_ON -eq 0 ] && [ -z "$TEL_HIT" ]; then
  res 양호 "원격접속 서비스 미사용"
elif [ -n "$BAD" ]; then
  res 취약 "root 직접 원격 접속 허용 :$BAD"
else
  res 양호 "원격 접속 시 root 직접 접속 차단"
fi

# ---------------- UNIX-02 ----------------
hdr UNIX-02 상 "비밀번호 관리정책 설정"
MINLEN=""; CLS=0; PWINFO=""
case "$OS" in
  Linux)
    PWQ=/etc/security/pwquality.conf
    evfile "$PWQ"
    for f_ in /etc/security/pwquality.conf.d/*.conf; do [ -f "$f_" ] && evfile "$f_"; done
    ML=`conf_val $PWQ minlen`; DC=`conf_val $PWQ dcredit`; UC=`conf_val $PWQ ucredit`
    LC=`conf_val $PWQ lcredit`; OC=`conf_val $PWQ ocredit`; MC=`conf_val $PWQ minclass`
    for f_ in /etc/security/pwquality.conf.d/*.conf; do
      [ -f "$f_" ] || continue
      v_=`conf_val $f_ minlen`;   [ -n "$v_" ] && ML=$v_
      v_=`conf_val $f_ dcredit`;  [ -n "$v_" ] && DC=$v_
      v_=`conf_val $f_ ucredit`;  [ -n "$v_" ] && UC=$v_
      v_=`conf_val $f_ lcredit`;  [ -n "$v_" ] && LC=$v_
      v_=`conf_val $f_ ocredit`;  [ -n "$v_" ] && OC=$v_
      v_=`conf_val $f_ minclass`; [ -n "$v_" ] && MC=$v_
    done
    PAML=`grep -h -E '^[[:space:]]*password.*(pam_pwquality|pam_cracklib)' $PAM_FILES 2>/dev/null | head -1`
    ev "PAM 비밀번호 복잡도 모듈 : ${PAML:-미적용}"
    if [ -n "$PAML" ]; then
      v_=`pam_arg "$PAML" minlen`;   [ -n "$v_" ] && ML=$v_
      v_=`pam_arg "$PAML" dcredit`;  [ -n "$v_" ] && DC=$v_
      v_=`pam_arg "$PAML" ucredit`;  [ -n "$v_" ] && UC=$v_
      v_=`pam_arg "$PAML" lcredit`;  [ -n "$v_" ] && LC=$v_
      v_=`pam_arg "$PAML" ocredit`;  [ -n "$v_" ] && OC=$v_
      v_=`pam_arg "$PAML" minclass`; [ -n "$v_" ] && MC=$v_
      MINLEN=${ML:-8}
      for c_ in "$DC" "$UC" "$LC" "$OC"; do
        [ -n "$c_" ] && [ "$c_" -lt 0 ] 2>/dev/null && CLS=`expr $CLS + 1`
      done
      [ -n "$MC" ] && [ "$MC" -gt "$CLS" ] 2>/dev/null && CLS=$MC
    fi
    PMAX=`conf_val /etc/login.defs PASS_MAX_DAYS`; PMIN=`conf_val /etc/login.defs PASS_MIN_DAYS`
    ev "적용값 : minlen=${ML:-기본} dcredit=${DC:-0} ucredit=${UC:-0} lcredit=${LC:-0} ocredit=${OC:-0} minclass=${MC:-0}"
    ev "/etc/login.defs : PASS_MAX_DAYS=${PMAX:-미설정} PASS_MIN_DAYS=${PMIN:-미설정}"
    PWINFO="PASS_MAX_DAYS=${PMAX:-미설정}" ;;
  SunOS)
    evfile /etc/default/passwd
    D_=/etc/default/passwd
    MINLEN=`conf_val $D_ PASSLENGTH`
    MU=`conf_val $D_ MINUPPER`; ML_=`conf_val $D_ MINLOWER`; MD=`conf_val $D_ MINDIGIT`; MS=`conf_val $D_ MINSPECIAL`
    MA=`conf_val $D_ MINALPHA`; MN=`conf_val $D_ MINNONALPHA`
    for c_ in "$MU" "$ML_" "$MD" "$MS"; do [ -n "$c_" ] && [ "$c_" -gt 0 ] 2>/dev/null && CLS=`expr $CLS + 1`; done
    if [ -z "$MU$ML_" ] && [ -n "$MA" ] && [ "$MA" -gt 0 ] 2>/dev/null; then CLS=`expr $CLS + 1`; fi
    if [ -z "$MD$MS" ] && [ -n "$MN" ] && [ "$MN" -gt 0 ] 2>/dev/null; then CLS=`expr $CLS + 1`; fi
    PWINFO="MAXWEEKS=`conf_val $D_ MAXWEEKS`" ;;
  AIX)
    for a_ in minlen minalpha minother mindigit minspecialchar minupperalpha minloweralpha maxage histsize; do
      ev "default $a_ = `lssec -f /etc/security/user -s default -a $a_ 2>/dev/null | sed 's/.*=//'`"
    done
    MINLEN=`lssec -f /etc/security/user -s default -a minlen 2>/dev/null | sed 's/.*=//'`
    MU=`lssec -f /etc/security/user -s default -a minupperalpha 2>/dev/null | sed 's/.*=//'`
    ML_=`lssec -f /etc/security/user -s default -a minloweralpha 2>/dev/null | sed 's/.*=//'`
    MD=`lssec -f /etc/security/user -s default -a mindigit 2>/dev/null | sed 's/.*=//'`
    MS=`lssec -f /etc/security/user -s default -a minspecialchar 2>/dev/null | sed 's/.*=//'`
    MA=`lssec -f /etc/security/user -s default -a minalpha 2>/dev/null | sed 's/.*=//'`
    MO=`lssec -f /etc/security/user -s default -a minother 2>/dev/null | sed 's/.*=//'`
    for c_ in "$MU" "$ML_" "$MD" "$MS"; do [ -n "$c_" ] && [ "$c_" -gt 0 ] 2>/dev/null && CLS=`expr $CLS + 1`; done
    if [ "${MU:-0}${ML_:-0}" = "00" ] && [ "${MA:-0}" -gt 0 ] 2>/dev/null; then CLS=`expr $CLS + 1`; fi
    if [ "${MD:-0}${MS:-0}" = "00" ] && [ "${MO:-0}" -gt 0 ] 2>/dev/null; then CLS=`expr $CLS + 1`; fi ;;
esac
MINLEN=${MINLEN:-0}
ev "판정 기준 : 3종류 이상 조합 8자 이상 또는 2종류 이상 조합 10자 이상"
if { [ "$CLS" -ge 3 ] && [ "$MINLEN" -ge 8 ]; } 2>/dev/null || { [ "$CLS" -ge 2 ] && [ "$MINLEN" -ge 10 ]; } 2>/dev/null; then
  res 양호 "필수 문자 종류 ${CLS}종, 최소 길이 ${MINLEN}자 $PWINFO"
else
  res 취약 "필수 문자 종류 ${CLS}종, 최소 길이 ${MINLEN}자 - 기준 미달 $PWINFO"
fi

# ---------------- UNIX-03 ----------------
hdr UNIX-03 상 "계정 잠금 임계값 설정"
DENY=""; DSRC=""
case "$OS" in
  Linux)
    L_=`grep -h -E '^[[:space:]]*auth.*pam_faillock' $PAM_FILES 2>/dev/null | head -1`
    if [ -n "$L_" ]; then
      DSRC="pam_faillock"
      DENY=`grep -h -E '^[[:space:]]*auth.*pam_faillock.*deny=' $PAM_FILES 2>/dev/null | head -1`
      DENY=`pam_arg "$DENY" deny`
      [ -z "$DENY" ] && DENY=`conf_val /etc/security/faillock.conf deny`
      [ -z "$DENY" ] && DENY=3
      evfile /etc/security/faillock.conf 20
    else
      L_=`grep -h -E '^[[:space:]]*auth.*pam_tally2?\.so' $PAM_FILES 2>/dev/null | head -1`
      if [ -n "$L_" ]; then DSRC="pam_tally"; DENY=`pam_arg "$L_" deny`; fi
    fi
    grep -h -E '^[[:space:]]*(auth|account).*(pam_faillock|pam_tally)' $PAM_FILES 2>/dev/null | sed 's/^/    /' >> "$RPT"
    for p_ in $PAM_FILES; do
      grep -E 'pam_faillock|pam_tally' "$p_" >/dev/null 2>&1 && ev "적용 파일 : $p_"
    done ;;
  SunOS)
    R_=`conf_val /etc/default/login RETRIES`; LK=`conf_val /etc/security/policy.conf LOCK_AFTER_RETRIES`
    ev "/etc/default/login RETRIES=$R_  /  policy.conf LOCK_AFTER_RETRIES=$LK"
    if [ "`echo $LK | tr 'a-z' 'A-Z'`" = "YES" ]; then DENY=${R_:-5}; DSRC="LOCK_AFTER_RETRIES"; fi ;;
  AIX)
    DENY=`lssec -f /etc/security/user -s default -a loginretries 2>/dev/null | sed 's/.*=//'`
    DSRC="loginretries"
    ev "default loginretries = $DENY" ;;
esac
ev "계정 잠금 임계값 : ${DENY:-미설정} ($DSRC)"
if [ -n "$DENY" ] && [ "$DENY" -ge 1 ] 2>/dev/null && [ "$DENY" -le 10 ] 2>/dev/null; then
  res 양호 "계정 잠금 임계값 ${DENY}회 ($DSRC)"
else
  res 취약 "계정 잠금 임계값 미설정 또는 10회 초과 (${DENY:-미설정})"
fi

# ---------------- UNIX-04 ----------------
hdr UNIX-04 상 "패스워드 파일 보호"
if [ "$OS" = "AIX" ]; then
  ev "AIX 는 /etc/security/passwd 에 별도 저장 (가이드 해당 없음)"
  res 양호 "AIX - 해당 없음"
else
  NS=`awk -F: '$2 != "x" && $2 != "*" && $2 != "!" {print $1}' /etc/passwd | tr '\n' ' '`
  SH_=NO; [ -f /etc/shadow ] && SH_=YES
  ev "/etc/shadow 존재 : $SH_  /  passwd 두번째 필드가 x 가 아닌 계정 : ${NS:-없음}"
  if [ "$SH_" = "YES" ] && [ -z "$NS" ]; then
    res 양호 "쉐도우 패스워드 사용"
  else
    res 취약 "쉐도우 패스워드 미사용 계정 : ${NS:-shadow 파일 없음}"
  fi
fi

# ---------------- UNIX-05 ----------------
hdr UNIX-05 중 "root 이외의 UID가 '0' 금지"
U0=`awk -F: '$3==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ' '`
awk -F: '$3==0' /etc/passwd | sed 's/^/    /' >> "$RPT"
if [ -z "$U0" ]; then res 양호 "root 외 UID 0 계정 없음"; else res 취약 "root 외 UID 0 계정 : $U0"; fi

# ---------------- UNIX-06 ----------------
hdr UNIX-06 하 "root 계정 su 제한"
SU=""
for p_ in /bin/su /usr/bin/su; do [ -f "$p_" ] && SU="$p_" && break; done
SU_OK=0; SUINFO=""
if [ -n "$SU" ]; then
  sp_=`f_perm $SU`; sg_=`f_group $SU`
  ev "$SU : 권한 ${sp_#0}, 그룹 $sg_"
  SUINFO="$SU 권한 ${sp_#0} 그룹 $sg_"
  perm_le "$sp_" 4750 && [ "$sg_" != "root" ] && [ "$sg_" != "system" ] && SUINFO="$SUINFO (특정그룹 실행 제한)" && SU_OK=1
fi
if [ -f /etc/pam.d/su ]; then
  W_=`grep -E '^[[:space:]]*auth.*pam_wheel\.so' /etc/pam.d/su | head -1`
  ev "/etc/pam.d/su pam_wheel : ${W_:-미적용}"
  [ -n "$W_" ] && SU_OK=1 && SUINFO="$SUINFO, pam_wheel 적용"
fi
if [ "$OS" = "AIX" ]; then
  SG=`lsuser -a sugroups root 2>/dev/null | sed 's/.*=//'`
  ev "root sugroups = $SG"
  [ -n "$SG" ] && [ "$SG" != "ALL" ] && SU_OK=1 && SUINFO="$SUINFO, sugroups=$SG"
fi
WG=`grep -E '^wheel:' /etc/group 2>/dev/null`
ev "wheel 그룹 : ${WG:-없음}"
if [ $SU_OK -eq 1 ]; then res 양호 "$SUINFO"; else res 취약 "모든 사용자 su 사용 가능 - $SUINFO"; fi

# ---------------- UNIX-07 ----------------
hdr UNIX-07 하 "불필요한 계정 제거"
ev "[로그인 가능 쉘 보유 계정 (계정:UID:홈:쉘)]"
login_users | sed 's/^/    /' >> "$RPT"
DEF=`awk -F: '$1 ~ /^(lp|uucp|nuucp)$/ && $7 !~ /(nologin|false)$/ {print $1}' /etc/passwd | tr '\n' ' '`
ev "로그인 가능한 기본 계정(lp, uucp, nuucp) : ${DEF:-없음}"
if have lastlog; then
  ev "[최근 로그인 기록 (lastlog)]"
  lastlog 2>/dev/null | head -n 60 | sed 's/^/    /' >> "$RPT"
fi
if have last; then last -n 30 > "$RAW/last.txt" 2>/dev/null || last > "$RAW/last.txt" 2>/dev/null; fi
if [ -n "$DEF" ]; then
  res 수동점검 "로그인 가능한 기본 계정 존재 : $DEF - 계정 목록과 퇴직/휴직/장기 미사용 여부 검토"
else
  res 수동점검 "계정 목록 및 최근 로그인 기록 검토 - 퇴직/휴직/장기 미사용/의심 계정 여부 확인"
fi

# ---------------- UNIX-08 ----------------
hdr UNIX-08 하 "관리자 그룹에 최소한의 계정 포함"
AG=root; [ "$OS" = "AIX" ] && AG=system
GL=`awk -F: -v g=$AG '$1==g {print $4}' /etc/group`
G0=`awk -F: '$4==0 && $1!="root" {print $1}' /etc/passwd | tr '\n' ' '`
ev "$AG 그룹 구성원 : ${GL:-없음}"
ev "기본 그룹이 GID 0 인 root 외 계정 : ${G0:-없음}"
EXTRA=`echo "$GL" | tr ',' '\n' | grep -v -E '^(root)?$' | tr '\n' ' '`
if [ -z "$EXTRA" ] && [ -z "$G0" ]; then
  res 양호 "관리자 그룹에 root 외 계정 없음"
else
  res 수동점검 "관리자 그룹 구성원 : ${EXTRA}${G0} - 관리 허용 계정인지 확인"
fi

# ---------------- UNIX-09 ----------------
hdr UNIX-09 하 "계정이 존재하지 않는 GID 금지"
GID_MIN=$UID_MIN
if [ -f /etc/login.defs ]; then g_=`conf_val /etc/login.defs GID_MIN`; [ -n "$g_" ] && GID_MIN=$g_; fi
EG=`awk -F: -v min=$GID_MIN 'NR==FNR { pg[$4]=1; next } ($3+0)>=min && $4=="" && !($3 in pg) {print $1"("$3")"}' /etc/passwd /etc/group | tr '\n' ' '`
ev "GID ${GID_MIN} 이상 그룹 중 구성원/기본그룹 사용자가 없는 그룹 : ${EG:-없음}"
if [ -z "$EG" ]; then res 양호 "계정이 존재하지 않는 그룹 없음"; else res 취약 "계정이 존재하지 않는 그룹 : $EG - 필요 여부 검토 후 삭제"; fi

# ---------------- UNIX-10 ----------------
hdr UNIX-10 중 "동일한 UID 금지"
DU=`awk -F: '{c[$3]++; n[$3]=n[$3]" "$1} END {for (u in c) if (c[u]>1) print "UID "u":"n[u]}' /etc/passwd | tr '\n' ';'`
ev "중복 UID : ${DU:-없음}"
if [ -z "$DU" ]; then res 양호 "동일 UID 계정 없음"; else res 취약 "동일 UID 계정 존재 : $DU"; fi

# ---------------- UNIX-11 ----------------
hdr UNIX-11 하 "사용자 shell 점검"
SB=`awk -F: '$1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher)$/ && $7 !~ /(nologin|false)$/ {print $1"("($7==""?"쉘없음":$7)")"}' /etc/passwd | tr '\n' ' '`
awk -F: '$1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher)$/ {print $1":"$7}' /etc/passwd | sed 's/^/    /' >> "$RPT"
if [ -z "$SB" ]; then res 양호 "로그인 불필요 계정에 nologin/false 쉘 부여"; else res 취약 "로그인 가능 쉘 부여 : $SB"; fi

# ---------------- UNIX-12 ----------------
hdr UNIX-12 하 "Session Timeout 설정"
TMO=""; TSRC=""
for f_ in /etc/profile /etc/profile.d/*.sh /etc/bashrc /etc/bash.bashrc /etc/environment /root/.profile /root/.bash_profile /root/.bashrc /.profile; do
  [ -f "$f_" ] || continue
  v_=`grep -v '^[[:space:]]*#' "$f_" | grep -E '(^|[[:space:];])(export[[:space:]]+|readonly[[:space:]]+|declare[[:space:]]+-[a-z]*[[:space:]]+)?TMOUT=[0-9]+' | tail -1 | sed 's/.*TMOUT=\([0-9]*\).*/\1/'`
  if [ -n "$v_" ]; then ev "$f_ : TMOUT=$v_"; TMO=$v_; TSRC=$f_; fi
done
AL=""
for f_ in /etc/csh.login /etc/csh.cshrc; do
  [ -f "$f_" ] || continue
  v_=`grep -v '^[[:space:]]*#' "$f_" | grep -E 'set[[:space:]]+autologout[[:space:]]*=' | tail -1 | sed 's/.*=[[:space:]]*\([0-9]*\).*/\1/'`
  [ -n "$v_" ] && ev "$f_ : autologout=$v_" && AL=$v_
done
if [ -n "$TMO" ] && [ "$TMO" -gt 0 ] && [ "$TMO" -le 600 ]; then
  res 양호 "TMOUT=${TMO}초 ($TSRC)${AL:+, csh autologout=${AL}분}"
else
  res 취약 "TMOUT 미설정 또는 600초 초과 (${TMO:-미설정})"
fi

# ---------------- UNIX-13 ----------------
hdr UNIX-13 중 "안전한 비밀번호 암호화 알고리즘 사용"
ALG_OK=0; ALG=""
case "$OS" in
  Linux)
    ALG=`conf_val /etc/login.defs ENCRYPT_METHOD`
    PU=`grep -h -E '^[[:space:]]*password.*pam_unix\.so' $PAM_FILES 2>/dev/null | grep -o -E 'sha512|sha256|yescrypt|blowfish|md5' | head -1`
    ev "/etc/login.defs ENCRYPT_METHOD=${ALG:-미설정}  /  pam_unix 해시 옵션=${PU:-미설정}"
    case "`echo $ALG $PU | tr 'A-Z' 'a-z'`" in *sha512*|*sha256*|*yescrypt*) ALG_OK=1 ;; esac
    OLD=`awk -F: '$2 ~ /^\$1\$/ || ($2 ~ /^[A-Za-z0-9.\/]{13}$/) {print $1}' /etc/shadow 2>/dev/null | tr '\n' ' '`
    ev "MD5/DES 해시 사용 계정 : ${OLD:-없음}" ;;
  SunOS)
    ALG=`conf_val /etc/security/policy.conf CRYPT_DEFAULT`
    ev "policy.conf CRYPT_DEFAULT=${ALG:-미설정} (5=SHA256, 6=SHA512)"
    case "$ALG" in 5|6) ALG_OK=1 ;; esac
    OLD=`awk -F: '$2 ~ /^\$1\$/ || ($2 ~ /^[A-Za-z0-9.\/]{13}$/) {print $1}' /etc/shadow 2>/dev/null | tr '\n' ' '` ;;
  AIX)
    ALG=`lssec -f /etc/security/login.cfg -s usw -a pwd_algorithm 2>/dev/null | sed 's/.*=//'`
    ev "login.cfg pwd_algorithm=${ALG:-미설정(crypt)}"
    case "$ALG" in *ssha256*|*ssha512*) ALG_OK=1 ;; esac ;;
esac
if [ $ALG_OK -eq 1 ] && [ -z "$OLD" ]; then
  res 양호 "SHA-2 이상 알고리즘 사용 (${ALG}${PU:+/$PU})"
elif [ $ALG_OK -eq 1 ]; then
  res 취약 "기본 알고리즘은 SHA-2 이상이나 구형 해시(MD5/DES) 계정 존재 : $OLD - 비밀번호 재설정 필요"
else
  res 취약 "SHA-2 이상 알고리즘 미설정 (${ALG:-미설정})"
fi

# #####################################################################
#  2. 파일 및 디렉터리 관리
# #####################################################################

# ---------------- UNIX-14 ----------------
hdr UNIX-14 상 "root 홈, 패스 디렉터리 권한 및 패스 설정"
RP=`su - root -c 'echo $PATH' 2>/dev/null | tail -1`
[ -z "$RP" ] && RP="$PATH"
ev "root PATH : $RP"
PB=`echo "$RP" | awk -F: '{ for (i=1;i<NF;i++) if ($i=="." || $i=="") { print "위치"i; exit } }'`
if [ -z "$PB" ]; then
  res 양호 "PATH 맨 앞이나 중간에 '.' 또는 빈 경로(::) 없음"
else
  res 취약 "PATH 맨 앞이나 중간에 '.' 또는 빈 경로 포함 ($PB) : $RP"
fi

# ---------------- 전체 파일시스템 검색 (UNIX-15/23/25 공통) ----------------
if [ $QUICK -eq 0 ]; then
  echo "  ... 전체 파일시스템 검색 중 (시간이 걸릴 수 있습니다)"
  : > "$RAW/nouser.txt"; : > "$RAW/suid_sgid.txt"; : > "$RAW/world_writable.txt"
  for r_ in $FIND_ROOTS; do
    [ -d "$r_" ] || continue
    find "$r_" -xdev \( -nouser -o -nogroup \) -print 2>/dev/null >> "$RAW/nouser.txt"
    find "$r_" -xdev -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null >> "$RAW/suid_sgid.txt"
    find "$r_" -xdev -type f -perm -0002 -print 2>/dev/null >> "$RAW/world_writable.txt"
  done
  for f_ in nouser suid_sgid world_writable; do
    sort -u -o "$RAW/$f_.txt" "$RAW/$f_.txt" 2>/dev/null
  done
fi

# ---------------- UNIX-15 ----------------
hdr UNIX-15 상 "파일 및 디렉터리 소유자 설정"
if [ $QUICK -eq 1 ]; then
  res 수동점검 "빠른 점검 모드 - find / ( -nouser -o -nogroup ) -xdev 수동 확인"
else
  N_=`wc -l < "$RAW/nouser.txt" | tr -d ' '`
  ev "검색 경로 : $FIND_ROOTS"
  evlist "$RAW/nouser.txt"
  if [ "$N_" -eq 0 ]; then res 양호 "소유자/그룹 없는 파일 없음"; else res 취약 "소유자 또는 그룹이 존재하지 않는 파일 ${N_}건 (raw/nouser.txt)"; fi
fi

# ---------------- UNIX-16 ----------------
hdr UNIX-16 상 "/etc/passwd 파일 소유자 및 권한 설정"
chk_file /etc/passwd 644 "root"
ev "$CF_DESC"
if [ "$CF_RES" = "OK" ]; then res 양호 "$CF_DESC"; else res 취약 "$CF_DESC - 기준: 소유자 root, 권한 644 이하"; fi

# ---------------- UNIX-17 ----------------
hdr UNIX-17 상 "시스템 시작 스크립트 권한 설정"
: > "$RAW/startup_bad.txt"
for d_ in /etc/rc.d/init.d /etc/init.d /etc/rc.d /etc/rc0.d /etc/rc1.d /etc/rc2.d /etc/rc3.d /etc/rc4.d /etc/rc5.d /etc/rc6.d /etc/rcS.d /etc/systemd/system; do
  [ -d "$d_" ] || continue
  for f_ in "$d_"/* "$d_"/*/*; do
    [ -f "$f_" ] || continue
    o_=`f_owner "$f_"`; p_=`f_perm "$f_"`
    w_=`echo "$p_" | cut -c4`
    case "$w_" in 2|3|6|7) echo "$f_ (소유자 $o_, 권한 ${p_#0}) 타사용자 쓰기" >> "$RAW/startup_bad.txt"; continue ;; esac
    [ "$o_" != "root" ] && echo "$f_ (소유자 $o_, 권한 ${p_#0}) 소유자 root 아님" >> "$RAW/startup_bad.txt"
  done
done
sort -u -o "$RAW/startup_bad.txt" "$RAW/startup_bad.txt"
N_=`wc -l < "$RAW/startup_bad.txt" | tr -d ' '`
evlist "$RAW/startup_bad.txt"
if [ "$N_" -eq 0 ]; then res 양호 "시작 스크립트 소유자 root, 타사용자 쓰기 권한 없음"; else res 취약 "부적절한 시작 스크립트 ${N_}건"; fi

# ---------------- UNIX-18 ----------------
hdr UNIX-18 상 "/etc/shadow 파일 소유자 및 권한 설정"
SHF=/etc/shadow; [ "$OS" = "AIX" ] && SHF=/etc/security/passwd
chk_file $SHF 400 "root"
ev "$CF_DESC"
if [ "$CF_RES" = "OK" ]; then res 양호 "$CF_DESC"; else res 취약 "$CF_DESC - 기준: 소유자 root, 권한 400 이하"; fi

# ---------------- UNIX-19 ----------------
hdr UNIX-19 상 "/etc/hosts 파일 소유자 및 권한 설정"
chk_file /etc/hosts 644 "root"
ev "$CF_DESC"
if [ "$CF_RES" = "OK" ]; then res 양호 "$CF_DESC"; else res 취약 "$CF_DESC - 기준: 소유자 root, 권한 644 이하"; fi

# ---------------- UNIX-20 ----------------
hdr UNIX-20 상 "/etc/(x)inetd.conf 파일 소유자 및 권한 설정"
BAD=""; CNT=0
for f_ in /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/*; do
  [ -f "$f_" ] || continue
  CNT=`expr $CNT + 1`
  chk_file "$f_" 600 "root"
  ev "$CF_DESC"
  [ "$CF_RES" = "BAD" ] && BAD="$BAD $f_"
done
if [ -f /etc/systemd/system.conf ]; then
  chk_file /etc/systemd/system.conf 600 "root"
  ev "[참고] $CF_DESC (가이드 조치방법에 포함, 판정 제외)"
fi
if [ $CNT -eq 0 ]; then res 양호 "inetd/xinetd 설정 파일 없음"
elif [ -z "$BAD" ]; then res 양호 "inetd/xinetd 설정 파일 소유자 root, 권한 600 이하"
else res 취약 "소유자/권한 부적절 :$BAD - 기준: 소유자 root, 권한 600"; fi

# ---------------- UNIX-21 ----------------
hdr UNIX-21 상 "/etc/syslog.conf 파일 소유자 및 권한 설정"
BAD=""; CNT=0
for f_ in /etc/syslog.conf /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog-ng/syslog-ng.conf; do
  [ -f "$f_" ] || continue
  CNT=`expr $CNT + 1`
  chk_file "$f_" 640 "root bin sys"
  ev "$CF_DESC"
  [ "$CF_RES" = "BAD" ] && BAD="$BAD $f_"
done
if [ $CNT -eq 0 ]; then res 수동점검 "syslog 설정 파일을 찾지 못함 - 로깅 데몬 설정 파일 위치 확인"
elif [ -z "$BAD" ]; then res 양호 "syslog 설정 파일 소유자 root(bin, sys), 권한 640 이하"
else res 취약 "소유자/권한 부적절 :$BAD - 기준: 소유자 root(bin, sys), 권한 640 이하"; fi

# ---------------- UNIX-22 ----------------
hdr UNIX-22 상 "/etc/services 파일 소유자 및 권한 설정"
chk_file /etc/services 644 "root bin sys"
ev "$CF_DESC"
if [ "$CF_RES" = "OK" ]; then res 양호 "$CF_DESC"; else res 취약 "$CF_DESC - 기준: 소유자 root(bin, sys), 권한 644 이하"; fi

# ---------------- UNIX-23 ----------------
hdr UNIX-23 상 "SUID, SGID, Sticky bit 설정 파일 점검"
# KISA 주요정보통신기반시설 가이드의 OS별 점검 대상 주요 실행파일
case "$OS" in
  Linux) KEYF="/sbin/dump /sbin/restore /sbin/unix_chkpwd /usr/bin/at /usr/bin/lpq /usr/bin/lpq-lpd /usr/bin/lpr /usr/bin/lpr-lpd /usr/bin/lprm /usr/bin/lprm-lpd /usr/bin/newgrp /usr/sbin/lpc /usr/sbin/lpc-lpd /usr/sbin/traceroute /usr/bin/traceroute" ;;
  SunOS) KEYF="/usr/bin/admintool /usr/bin/at /usr/bin/atq /usr/bin/atrm /usr/bin/lpset /usr/bin/newgrp /usr/bin/nispasswd /usr/bin/rdist /usr/bin/yppasswd /usr/dt/bin/dtappgather /usr/dt/bin/dtprintinfo /usr/dt/bin/sdtcm_convert /usr/lib/fs/ufs/ufsdump /usr/lib/fs/ufs/ufsrestore /usr/lib/lp/bin/netpr /usr/openwin/bin/ff.core /usr/openwin/bin/kcms_calibrate /usr/openwin/bin/kcms_configure /usr/openwin/bin/xlock /usr/platform/sun4u/sbin/prtdiag /usr/sbin/arp /usr/sbin/lpmove /usr/sbin/prtconf /usr/sbin/sysdef /usr/sbin/sparcv7/prtconf /usr/sbin/sparcv7/sysdef /usr/sbin/sparcv9/prtconf /usr/sbin/sparcv9/sysdef" ;;
  AIX)   KEYF="/usr/dt/bin/dtaction /usr/dt/bin/dtterm /usr/bin/X11/xlock /usr/sbin/mount /usr/sbin/lchangelv" ;;
  *)     KEYF="" ;;
esac
KB=""
for f_ in $KEYF; do
  [ -f "$f_" ] || continue
  p_=`f_perm "$f_"`; s_=`echo "$p_" | cut -c1`
  case "$s_" in 2|3|4|5|6|7) KB="$KB $f_(${p_})"; ;; esac
done
ev "주요 실행파일 중 SUID/SGID 설정 : ${KB:-없음}"
if [ $QUICK -eq 0 ]; then
  N_=`wc -l < "$RAW/suid_sgid.txt" | tr -d ' '`
  ev "[전체 SUID/SGID 파일 ${N_}건 - 불필요/의심 파일 검토]"
  evlist "$RAW/suid_sgid.txt" 200
fi
if [ -n "$KB" ]; then
  res 취약 "주요 실행파일에 SUID/SGID 설정 :$KB"
else
  res 양호 "주요 실행파일에 SUID/SGID 없음 (그 외 SUID/SGID 목록은 의심 파일 여부 검토)"
fi

# ---------------- UNIX-24 ----------------
hdr UNIX-24 상 "사용자, 시스템 시작파일 및 환경파일 소유자 및 권한 설정"
: > "$RAW/envfile_bad.txt"
awk -F: '{print $1":"$6}' /etc/passwd | sort -t: -k2,2 -u | while IFS=: read u_ h_; do
  [ -n "$h_" ] && [ -d "$h_" ] || continue
  for e_ in .profile .kshrc .cshrc .bashrc .bash_profile .bash_login .login .exrc .netrc; do
    f_="$h_/$e_"; [ "$h_" = "/" ] && f_="/$e_"
    [ -f "$f_" ] || continue
    o_=`f_owner "$f_"`; p_=`f_perm "$f_"`
    gw=`echo "$p_" | cut -c3`; ow=`echo "$p_" | cut -c4`
    r_=""
    [ "$o_" != "root" ] && [ "$o_" != "$u_" ] && r_="소유자 부적절"
    case "$gw$ow" in *[2367]*) r_="$r_ 타사용자 쓰기" ;; esac
    [ -n "$r_" ] && echo "$f_ (소유자 $o_, 권한 ${p_#0}) $r_" >> "$RAW/envfile_bad.txt"
  done
done
N_=`wc -l < "$RAW/envfile_bad.txt" | tr -d ' '`
evlist "$RAW/envfile_bad.txt"
if [ "$N_" -eq 0 ]; then res 양호 "홈 디렉터리 환경파일 소유자 및 쓰기 권한 적절"; else res 취약 "부적절한 환경파일 ${N_}건"; fi

# ---------------- UNIX-25 ----------------
hdr UNIX-25 상 "world writable 파일 점검"
if [ $QUICK -eq 1 ]; then
  res 수동점검 "빠른 점검 모드 - find / -type f -perm -2 수동 확인"
else
  N_=`wc -l < "$RAW/world_writable.txt" | tr -d ' '`
  evlist "$RAW/world_writable.txt"
  if [ "$N_" -eq 0 ]; then res 양호 "world writable 파일 없음"; else res 수동점검 "world writable 파일 ${N_}건 - 설정 사유 확인, 불필요 시 o-w (raw/world_writable.txt)"; fi
fi

# ---------------- UNIX-26 ----------------
hdr UNIX-26 상 "/dev에 존재하지 않는 device 파일 점검"
find /dev -type f -print 2>/dev/null | grep -v -E '^/dev/(shm|mqueue|hugepages|\.udev|\.lxc)(/|$)' > "$RAW/dev_files.txt"
N_=`wc -l < "$RAW/dev_files.txt" | tr -d ' '`
evlist "$RAW/dev_files.txt"
if [ "$N_" -eq 0 ]; then res 양호 "/dev 내 일반 파일 없음"; else res 취약 "/dev 내 major/minor 번호 없는 일반 파일 ${N_}건"; fi

# ---------------- UNIX-27 ----------------
hdr UNIX-27 상 "\$HOME/.rhosts, hosts.equiv 사용 금지"
R_HIT=""
for s_ in shell login exec rsh rlogin rexec; do net_svc_on $s_; R_HIT="$R_HIT$HIT"; done
proc_on 'in\.(rshd|rlogind|rexecd)|(^|/)(rshd|rlogind|rexecd)( |$)' && R_HIT="$R_HIT proc"
BAD=""
FL="/etc/hosts.equiv `awk -F: '{print $6"/.rhosts"}' /etc/passwd | sort -u`"
for f_ in $FL; do
  [ -f "$f_" ] || continue
  o_=`f_owner "$f_"`; p_=`f_perm "$f_"`
  plus=""; grep -v '^[[:space:]]*#' "$f_" | grep '+' >/dev/null && plus=" '+' 설정"
  ev "$f_ (소유자 $o_, 권한 ${p_#0})$plus"
  perm_le "$p_" 600 || BAD="$BAD $f_(권한)"
  [ -n "$plus" ] && BAD="$BAD $f_(+)"
done
ev "r 계열 서비스 :${R_HIT:- 미사용}"
if [ -z "$R_HIT" ]; then res 양호 "login, shell, exec 서비스 미사용"
elif [ -z "$BAD" ]; then res 양호 "r 계열 서비스 사용 중이나 hosts.equiv/.rhosts 설정 적절"
else res 취약 "r 계열 서비스 사용 및 부적절 설정 :$BAD"; fi

# ---------------- UNIX-28 ----------------
hdr UNIX-28 상 "접속 IP 및 포트 제한"
TW=0; FW=""
evfile /etc/hosts.deny 20
evfile /etc/hosts.allow 20
grep -v '^[[:space:]]*#' /etc/hosts.deny 2>/dev/null | grep -i -E '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL' >/dev/null && TW=1
if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
  FW="$FW firewalld"
  firewall-cmd --list-all-zones > "$RAW/firewalld.txt" 2>/dev/null
  firewall-cmd --list-all 2>/dev/null | sed 's/^/    /' >> "$RAW/firewalld_default.txt"
  evfile "$RAW/firewalld_default.txt" 40
fi
if have iptables; then
  iptables -S > "$RAW/iptables.txt" 2>/dev/null
  NR_=`grep -c -E '^-A ' "$RAW/iptables.txt" 2>/dev/null`
  PL_=`grep -E '^-P INPUT' "$RAW/iptables.txt" 2>/dev/null`
  ev "iptables INPUT 정책 : ${PL_:-없음}, 규칙 수 : ${NR_:-0}"
  [ "${NR_:-0}" -gt 0 ] 2>/dev/null && FW="$FW iptables"
fi
if have nft; then
  nft list ruleset > "$RAW/nftables.txt" 2>/dev/null
  grep -E 'saddr|drop|reject' "$RAW/nftables.txt" >/dev/null 2>&1 && FW="$FW nftables"
fi
if have ufw && ufw status 2>/dev/null | grep -i "Status: active" >/dev/null; then
  FW="$FW ufw"; ufw status numbered 2>/dev/null | sed 's/^/    /' >> "$RPT"
fi
if [ "$OS" = "SunOS" ]; then
  evfile /etc/ipf/ipf.conf 30
  grep -v '^[[:space:]]*#' /etc/ipf/ipf.conf 2>/dev/null | grep -E 'block|pass' >/dev/null && FW="$FW ipfilter"
  have inetadm && ev "TCP Wrapper(inetd) : `inetadm -p 2>/dev/null | grep tcp_wrappers`"
fi
ev "TCP Wrapper ALL:ALL 차단 : $TW  /  방화벽 :${FW:- 미사용}"
if [ $TW -eq 1 ]; then
  res 양호 "TCP Wrapper 로 ALL:ALL 차단 후 허용 IP 지정${FW:+ (방화벽:$FW)} - hosts.allow 허용 IP 적절성 확인"
elif [ -n "$FW" ]; then
  res 수동점검 "방화벽 사용 중 :$FW - 접속 허용 IP 및 포트 제한 규칙 적절성 확인 (raw/ 참조)"
else
  res 취약 "TCP Wrapper/방화벽에 의한 접속 IP 및 포트 제한 미설정"
fi

# ---------------- UNIX-29 ----------------
hdr UNIX-29 하 "hosts.lpd 파일 소유자 및 권한 설정"
chk_file /etc/hosts.lpd 600 "root"
ev "$CF_DESC"
case "$CF_RES" in
  NONE) res 양호 "/etc/hosts.lpd 파일 없음" ;;
  OK)   res 양호 "$CF_DESC" ;;
  *)    res 취약 "$CF_DESC - 삭제 또는 소유자 root, 권한 600" ;;
esac

# ---------------- UNIX-30 ----------------
hdr UNIX-30 중 "UMASK 설정 관리"
UMV=""; USRC=""
case "$OS" in
  Linux) UMV=`conf_val /etc/login.defs UMASK`; USRC=/etc/login.defs ;;
  SunOS) UMV=`conf_val /etc/default/login UMASK`; USRC=/etc/default/login ;;
  AIX)   UMV=`lssec -f /etc/security/user -s default -a umask 2>/dev/null | sed 's/.*=//'`; USRC="/etc/security/user default" ;;
esac
ev "$USRC UMASK = ${UMV:-미설정}"
PUM=""
for f_ in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh; do
  [ -f "$f_" ] || continue
  grep -v '^[[:space:]]*#' "$f_" | grep -E '(^|[[:space:];])umask[[:space:]]+[0-7]+' | sed "s|^|    $f_ : |" >> "$RPT"
  for v_ in `grep -v '^[[:space:]]*#' "$f_" | sed 's/[;&|]/ /g' | awk '{for(i=1;i<NF;i++) if($i=="umask" && $(i+1) ~ /^[0-7]+$/) print $(i+1)}'`; do PUM="$PUM $v_"; done
done
RUM=`su - root -c umask 2>/dev/null | tail -1`
ev "root 로그인 쉘 실제 umask : ${RUM:-확인불가}"
# umask 가 022 비트를 모두 포함하는지
um_ok() { [ -n "$1" ] || return 1; v_=`echo "$1" | sed 's/^0*//'`; v_=`printf '%03d' "${v_:-0}"`
  g_=`echo "$v_" | cut -c2`; o_=`echo "$v_" | cut -c3`
  case "$g_" in 2|3|6|7) ;; *) return 1 ;; esac
  case "$o_" in 2|3|6|7) ;; *) return 1 ;; esac
  return 0; }
WEAK=""
for v_ in $PUM; do um_ok "$v_" || WEAK="$WEAK $v_"; done
if um_ok "$UMV" && [ -z "$WEAK" ]; then
  res 양호 "UMASK=$UMV ($USRC), profile umask:${PUM:- 없음}"
elif um_ok "$UMV"; then
  res 수동점검 "UMASK=$UMV 이나 profile 에 022 미만 umask 존재(${WEAK}) - RHEL 기본 조건부(UID>199) 설정인지 확인"
else
  res 취약 "UMASK 미설정 또는 022 미만 (${UMV:-미설정})"
fi

# ---------------- UNIX-31 ----------------
hdr UNIX-31 중 "홈디렉토리 소유자 및 권한 설정"
: > "$RAW/home_bad.txt"
login_users | while IFS=: read u_ id_ h_ s_; do
  [ -d "$h_" ] || continue
  [ "$h_" = "/" ] && continue
  o_=`f_owner "$h_"`; p_=`f_perm "$h_"`; ow=`echo "$p_" | cut -c4`
  r_=""
  [ "$o_" != "$u_" ] && r_="소유자 $o_"
  case "$ow" in 2|3|6|7) r_="$r_ 타사용자 쓰기" ;; esac
  [ -n "$r_" ] && echo "$u_ : $h_ (권한 ${p_#0}) $r_" >> "$RAW/home_bad.txt"
done
N_=`wc -l < "$RAW/home_bad.txt" | tr -d ' '`
evlist "$RAW/home_bad.txt"
if [ "$N_" -eq 0 ]; then res 양호 "홈 디렉터리 소유자 일치, 타사용자 쓰기 권한 없음"; else res 취약 "부적절한 홈 디렉터리 ${N_}건"; fi

# ---------------- UNIX-32 ----------------
hdr UNIX-32 중 "홈디렉토리로 지정한 디렉토리의 존재 관리"
: > "$RAW/home_missing.txt"
login_users | while IFS=: read u_ id_ h_ s_; do
  if [ -z "$h_" ] || [ ! -d "$h_" ]; then echo "$u_ : ${h_:-홈 미지정} (존재하지 않음)" >> "$RAW/home_missing.txt"
  elif [ "$h_" = "/" ] && [ "$u_" != "root" ]; then echo "$u_ : / (루트 디렉터리로 지정)" >> "$RAW/home_missing.txt"; fi
done
N_=`wc -l < "$RAW/home_missing.txt" | tr -d ' '`
evlist "$RAW/home_missing.txt"
if [ "$N_" -eq 0 ]; then res 양호 "홈 디렉터리가 존재하지 않는 로그인 가능 계정 없음"; else res 취약 "홈 디렉터리 미존재 계정 ${N_}건"; fi

# #####################################################################
#  3. 서비스 관리
# #####################################################################

# ---------------- UNIX-33 ----------------
hdr UNIX-33 상 "finger 서비스 비활성화"
net_svc_on finger; F_HIT="$HIT"
proc_on '(in\.)?fingerd' && F_HIT="$F_HIT proc"
ev "finger 서비스 :${F_HIT:- 미사용}"
if [ -z "$F_HIT" ]; then res 양호 "finger 서비스 비활성화"; else res 취약 "finger 서비스 활성화 :$F_HIT"; fi

# ---------------- UNIX-34 ----------------
hdr UNIX-34 상 "공유 서비스에 대한 익명 접근 제한 설정"
BAD=""; USED=""
FTPD_ON=0
if proc_on '(^|/)vsftpd( |$)' || sd_active vsftpd; then
  FTPD_ON=1; USED="$USED vsftpd"
  for c_ in /etc/vsftpd/vsftpd.conf /etc/vsftpd.conf; do
    [ -f "$c_" ] || continue
    a_=`conf_val $c_ anonymous_enable`
    ev "$c_ anonymous_enable=${a_:-미설정(기본 YES)}"
    [ "`echo ${a_:-YES} | tr 'a-z' 'A-Z'`" = "NO" ] || BAD="$BAD vsftpd(anonymous_enable=${a_:-기본YES})"
  done
fi
if proc_on '(^|/)proftpd' || sd_active proftpd; then
  FTPD_ON=1; USED="$USED proftpd"
  for c_ in /etc/proftpd.conf /etc/proftpd/proftpd.conf /usr/local/etc/proftpd.conf; do
    [ -f "$c_" ] || continue
    if awk '/^[ \t]*<Anonymous/{a=1} a && /^[ \t]*(User|UserAlias)[ \t]/{f=1} /^[ \t]*<\/Anonymous>/{a=0} END{exit !f}' "$c_"; then
      BAD="$BAD proftpd(<Anonymous> 사용)"; ev "$c_ : <Anonymous> 블록에 User/UserAlias 설정"
    fi
  done
fi
net_svc_on ftp
if [ -n "$HIT" ] || proc_on 'in\.ftpd|wu\.ftpd|(^|/)ftpd( |$)'; then
  FTPD_ON=1; USED="$USED ftpd"
  FA=`awk -F: '$1=="ftp"||$1=="anonymous"{print $1}' /etc/passwd | tr '\n' ' '`
  ev "ftp/anonymous 계정 : ${FA:-없음}"
  [ -n "$FA" ] && BAD="$BAD ftpd(ftp/anonymous 계정 존재)"
fi
if proc_on '(^|/)smbd( |$)' || sd_active smb smbd; then
  USED="$USED samba"
  G_=`grep -v -E '^[[:space:]]*[#;]' /etc/samba/smb.conf 2>/dev/null | grep -i -E '(guest[[:space:]]+ok|public)[[:space:]]*=[[:space:]]*yes' | head -3 | tr '\n' ' '`
  ev "smb.conf guest 허용 설정 : ${G_:-없음}"
  [ -n "$G_" ] && BAD="$BAD samba(guest ok=yes)"
fi
if [ "$OS" = "SunOS" ] && [ -f /etc/dfs/dfstab ]; then
  A_=`grep -v '^[[:space:]]*#' /etc/dfs/dfstab | grep 'anon=' | grep -v 'anon=-1' | tr '\n' ' '`
  ev "dfstab anon 설정 : ${A_:-없음}"
  [ -n "$A_" ] && BAD="$BAD NFS(anon)" && USED="$USED nfs"
fi
ev "사용 중인 공유 서비스 :${USED:- 없음}"
if [ -z "$USED" ]; then res 양호 "FTP/Samba 등 공유 서비스 미사용"
elif [ -z "$BAD" ]; then res 양호 "공유 서비스 익명 접근 제한 :$USED"
else res 취약 "익명 접근 허용 :$BAD"; fi

# ---------------- UNIX-35 ----------------
hdr UNIX-35 상 "r 계열 서비스 비활성화"
ev "r 계열(shell/login/exec) 서비스 :${R_HIT:- 미사용}"
if [ -z "$R_HIT" ]; then res 양호 "r 계열 서비스 비활성화"; else res 취약 "r 계열 서비스 활성화 :$R_HIT - NET Backup 등 특별한 용도가 아니면 중지"; fi

# ---------------- UNIX-36 ----------------
hdr UNIX-36 상 "crontab 설정파일 권한 설정"
BAD=""
for c_ in /usr/bin/crontab /usr/bin/at; do
  [ -f "$c_" ] || continue
  p_=`f_perm "$c_"`; ev "$c_ (소유자 `f_owner $c_`, 권한 ${p_#0}) [기준 750 이하]"
  perm_le "$p_" 4750 || BAD="$BAD $c_(${p_#0})"
done
: > "$RAW/cron_bad.txt"
for f_ in /etc/crontab /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny /etc/cron.d/* \
          /var/spool/cron/* /var/spool/cron/crontabs/* /var/spool/cron/atjobs/* /var/spool/at/* \
          /var/adm/cron/cron.allow /var/adm/cron/cron.deny /var/adm/cron/at.allow /var/adm/cron/at.deny; do
  [ -f "$f_" ] || continue
  p_=`f_perm "$f_"`
  perm_le "$p_" 640 || echo "$f_ (소유자 `f_owner $f_`, 권한 ${p_#0}) 기준 640 초과" >> "$RAW/cron_bad.txt"
done
# cron.hourly/daily/weekly/monthly 의 스크립트는 실행 권한이 필요하여 750 기준 적용
for f_ in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
  [ -f "$f_" ] || continue
  p_=`f_perm "$f_"`
  perm_le "$p_" 750 || echo "$f_ (소유자 `f_owner $f_`, 권한 ${p_#0}) 기준 750 초과" >> "$RAW/cron_bad.txt"
done
N_=`wc -l < "$RAW/cron_bad.txt" | tr -d ' '`
evlist "$RAW/cron_bad.txt"
if [ -z "$BAD" ] && [ "$N_" -eq 0 ]; then
  res 양호 "crontab/at 명령어 750 이하, cron/at 관련 파일 640 이하"
else
  res 취약 "명령어 권한 부적절:${BAD:- 없음} / 관련 파일 ${N_}건 기준 초과"
fi

# ---------------- UNIX-37 ----------------
hdr UNIX-37 상 "DoS 공격에 취약한 서비스 비활성화"
D_HIT=""
for s_ in echo discard daytime chargen; do net_svc_on $s_; D_HIT="$D_HIT$HIT"; done
COND=""
{ proc_on '(^|/)(ntpd|xntpd)( |$)' || sd_active ntpd; } && COND="$COND ntp"
proc_on '(^|/)named( |$)' && COND="$COND dns"
proc_on '(^|/)snmpd' && COND="$COND snmp"
proc_on 'sendmail|postfix/master|(^|/)exim' && COND="$COND smtp"
ev "echo/discard/daytime/chargen :${D_HIT:- 미사용}"
ev "[참고] 구동 중인 ntp/dns/snmp/smtp :${COND:- 없음}"
if [ -n "$D_HIT" ]; then res 취약 "DoS 취약 서비스 활성화 :$D_HIT"
elif [ -n "$COND" ]; then res 수동점검 "echo/discard/daytime/chargen 미사용, 구동 중:$COND - 미사용 서비스이면 중지"
else res 양호 "DoS 공격에 취약한 서비스 비활성화"; fi

# ---------------- UNIX-38 ----------------
hdr UNIX-38 상 "NFS 서비스 비활성화"
NFS_ON=0
{ proc_on '\[nfsd\]|(^|/)nfsd( |$)|rpc\.mountd|(^|/)mountd( |$)' || sd_active nfs-server nfs; } && NFS_ON=1
[ "$OS" = "SunOS" ] && grep -E '^online.*nfs/server' "$RAW/svcs.txt" >/dev/null 2>&1 && NFS_ON=1
grep -E 'nfs|statd|lockd' "$RAW/ps.txt" | grep -v grep | head -10 | sed 's/^/    /' >> "$RPT"
if [ $NFS_ON -eq 1 ]; then res 수동점검 "NFS 서버 서비스 구동 중 - 업무상 필요 여부 확인, 불필요 시 중지"; else res 양호 "NFS 서버 서비스 미사용"; fi

# ---------------- UNIX-39 ----------------
hdr UNIX-39 상 "NFS 접근 통제"
if [ $NFS_ON -eq 0 ]; then
  res 양호 "NFS 서비스 미사용"
else
  BAD=""
  if [ -f /etc/exports ]; then
    evfile /etc/exports
    BAD=`grep -v '^[[:space:]]*#' /etc/exports | awk 'NF==0{next} { e=0; if (NF==1 || $2 ~ /^\(/) e=1; for (i=2;i<=NF;i++) if ($i ~ /^\*(\(|$)/) e=1; if (e) print $1 }' | tr '\n' ' '`
  fi
  if [ -f /etc/dfs/dfstab ]; then
    evfile /etc/dfs/dfstab
    BAD="$BAD`grep -v '^[[:space:]]*#' /etc/dfs/dfstab | grep share | grep -v -E 'rw=|ro=|root=' | awk '{print $NF}' | tr '\n' ' '`"
  fi
  if [ -z "`echo $BAD`" ]; then res 양호 "NFS 공유에 접근 허용 호스트 지정"; else res 취약 "everyone(모든 호스트) 공유 : $BAD"; fi
fi

# ---------------- UNIX-40 ----------------
hdr UNIX-40 상 "automountd 제거"
A_ON=""
proc_on 'automount|autofs' && A_ON="proc"
sd_active autofs && A_ON="$A_ON systemd:autofs"
[ "$OS" = "SunOS" ] && grep -E '^online.*autofs' "$RAW/svcs.txt" >/dev/null 2>&1 && A_ON="$A_ON smf:autofs"
ev "automount 서비스 : ${A_ON:-미사용}"
if [ -z "$A_ON" ]; then res 양호 "automountd 비활성화"; else res 취약 "automountd 활성화 ($A_ON)"; fi

# ---------------- UNIX-41 ----------------
hdr UNIX-41 상 "RPC 서비스 확인"
RPCLIST="rpc.cmsd rpc.ttdbserverd ttdbserver sadmind rusersd rpc.rusersd walld rpc.walld sprayd rpc.sprayd rstatd rpc.rstatd rpc.nisd rexd rpc.rexd rpc.pcnfsd rpc.ypupdated rpc.rquotad rquotad kcms_server cachefsd rstart"
RP_HIT=""
for r_ in $RPCLIST; do
  grep -v '^[[:space:]]*#' /etc/inetd.conf 2>/dev/null | grep -w "$r_" >/dev/null && RP_HIT="$RP_HIT inetd:$r_"
  b_=`echo $r_ | sed 's/^rpc\.//'`
  [ -f /etc/xinetd.d/$b_ ] && ! grep -i -E 'disable[[:space:]]*=[[:space:]]*yes' /etc/xinetd.d/$b_ >/dev/null 2>&1 && RP_HIT="$RP_HIT xinetd:$b_"
  proc_on "(^|/)${r_}( |$)" && RP_HIT="$RP_HIT proc:$r_"
done
if [ "$OS" = "SunOS" ] && [ -f "$RAW/inetadm.txt" ]; then
  s_=`grep enabled "$RAW/inetadm.txt" | grep rpc | grep -E 'ttdbserver|rex|rstart|rusers|spray|wall|rquota' | awk '{print $NF}' | tr '\n' ' '`
  [ -n "$s_" ] && RP_HIT="$RP_HIT smf:$s_"
fi
have rpcinfo && rpcinfo -p > "$RAW/rpcinfo.txt" 2>/dev/null
ev "불필요 RPC 서비스 :${RP_HIT:- 없음}"
if [ -z "$RP_HIT" ]; then res 양호 "불필요한 RPC 서비스 비활성화"; else res 취약 "불필요 RPC 서비스 활성화 :$RP_HIT"; fi

# ---------------- UNIX-42 ----------------
hdr UNIX-42 상 "NIS, NIS+ 점검"
N_HIT=""
proc_on '(^|/)(ypserv|ypbind|ypxfrd|rpc\.yppasswdd|rpc\.ypupdated|yppasswdd)( |$)' && N_HIT="$PROC_HIT"
sd_active ypserv ypbind yppasswdd ypxfrd && N_HIT="$N_HIT systemd"
[ "$OS" = "SunOS" ] && grep -E '^online.*network/nis/' "$RAW/svcs.txt" >/dev/null 2>&1 && N_HIT="$N_HIT smf:nis"
ev "NIS 서비스 : ${N_HIT:-미사용}"
if [ -z "$N_HIT" ]; then res 양호 "NIS 서비스 비활성화"; else res 취약 "NIS 서비스 활성화 : $N_HIT"; fi

# ---------------- UNIX-43 ----------------
hdr UNIX-43 상 "tftp, talk 서비스 비활성화"
T_HIT=""
for s_ in tftp talk ntalk; do net_svc_on $s_; T_HIT="$T_HIT$HIT"; done
proc_on '(in\.)?tftpd|(in\.)?n?talkd' && T_HIT="$T_HIT proc"
sd_active tftp-server tftpd-hpa && T_HIT="$T_HIT systemd:tftp"
ev "tftp/talk/ntalk :${T_HIT:- 미사용}"
if [ -z "$T_HIT" ]; then res 양호 "tftp, talk, ntalk 비활성화"; else res 취약 "활성화 :$T_HIT"; fi

# ---------------- SMTP 공통 ----------------
SM_ON=0; PF_ON=0
proc_on 'sendmail' && SM_ON=1
{ proc_on 'postfix/master|(^|/)master( |$)' || sd_active postfix; } && PF_ON=1
SMCF=""
for c_ in /etc/mail/sendmail.cf /etc/sendmail.cf /usr/lib/sendmail.cf; do [ -f "$c_" ] && SMCF=$c_ && break; done

# ---------------- UNIX-44 ----------------
hdr UNIX-44 상 "Sendmail 버전 점검"
if [ $SM_ON -eq 0 ]; then
  if [ $PF_ON -eq 1 ]; then res 양호 "Sendmail 미사용 (Postfix 사용 중 - 패키지 최신 여부 별도 확인)"; else res 양호 "Sendmail 서비스 미사용"; fi
else
  SMB=`command -v sendmail 2>/dev/null`; [ -z "$SMB" ] && SMB=/usr/sbin/sendmail
  SV=`$SMB -d0.1 -bv root 2>/dev/null | grep -i version | head -1`
  [ -z "$SV" ] && SV=`grep -E '^DZ' "$SMCF" 2>/dev/null | sed 's/^DZ//'`
  ev "Sendmail 버전 : ${SV:-확인불가}"
  res 수동점검 "Sendmail 구동 중 (${SV:-버전 확인불가}) - 최신 버전 및 벤더 보안패치 적용 여부 확인"
fi

# ---------------- UNIX-45 ----------------
hdr UNIX-45 상 "스팸 메일 릴레이 제한"
if [ $SM_ON -eq 1 ]; then
  RL=`grep -v '^[[:space:]]*#' "$SMCF" 2>/dev/null | grep 'Relaying denied' | head -1`
  ev "$SMCF Relaying denied 규칙 : ${RL:-없음}"
  evfile /etc/mail/access 20
  if [ -n "$RL" ]; then res 양호 "Sendmail 릴레이 제한 설정"; else res 취약 "Sendmail 릴레이 제한 미설정"; fi
elif [ $PF_ON -eq 1 ]; then
  ev "postfix mynetworks : `postconf -h mynetworks 2>/dev/null`"
  ev "postfix smtpd_relay_restrictions : `postconf -h smtpd_relay_restrictions 2>/dev/null`"
  res 수동점검 "Postfix 사용 중 - mynetworks 및 smtpd_relay_restrictions 적절성 확인"
else
  res 양호 "SMTP 서비스 미사용"
fi

# ---------------- UNIX-46 ----------------
hdr UNIX-46 상 "일반사용자의 Sendmail 실행 방지"
if [ $SM_ON -eq 1 ]; then
  PO=`grep -v '^[[:space:]]*#' "$SMCF" 2>/dev/null | grep -i 'PrivacyOptions' | head -1`
  ev "$SMCF : ${PO:-PrivacyOptions 미설정}"
  if echo "$PO" | grep -i restrictqrun >/dev/null; then res 양호 "PrivacyOptions 에 restrictqrun 설정"; else res 취약 "restrictqrun 미설정"; fi
else
  res 양호 "Sendmail 서비스 미사용"
fi

# ---------------- DNS 공통 ----------------
DNS_ON=0
{ proc_on '(^|/)named( |$)' || sd_active named bind9 named-chroot; } && DNS_ON=1

# ---------------- UNIX-47 ----------------
hdr UNIX-47 상 "DNS 보안 버전 패치"
if [ $DNS_ON -eq 0 ]; then
  res 양호 "DNS 서비스 미사용"
else
  BV=`named -v 2>/dev/null | head -1`
  ev "BIND 버전 : ${BV:-확인불가}"
  res 수동점검 "DNS(BIND) 구동 중 (${BV:-버전 확인불가}) - 최신 보안패치 및 주기적 패치 관리 여부 확인"
fi

# ---------------- UNIX-48 ----------------
hdr UNIX-48 상 "DNS Zone Transfer 설정"
if [ $DNS_ON -eq 0 ]; then
  res 양호 "DNS 서비스 미사용"
else
  NCF=/dev/null
  for c_ in /etc/named.conf /etc/bind/named.conf /etc/bind/named.conf.options /etc/bind/named.conf.local /var/named/chroot/etc/named.conf /etc/named.boot; do
    [ -f "$c_" ] && NCF="$NCF $c_"
  done
  AT=`grep -h -v -E '^[[:space:]]*(//|#)' $NCF 2>/dev/null | grep -E 'allow-transfer|xfrnets'`
  echo "$AT" | sed 's/^/    /' >> "$RPT"
  if [ -z "$AT" ]; then res 취약 "allow-transfer 미설정 (BIND 기본값: 모든 호스트 허용)"
  elif echo "$AT" | grep -i -E 'allow-transfer[[:space:]]*\{[[:space:]]*any[[:space:]]*;' >/dev/null; then res 취약 "allow-transfer { any; } 설정"
  else res 양호 "Zone Transfer 를 허가된 서버로 제한"; fi
fi

# ---------------- UNIX-49 ----------------
hdr UNIX-49 중 "Telnet 서비스 비활성화"
FTP_PLAIN=""
[ $FTPD_ON -eq 1 ] && FTP_PLAIN="FTP"
ev "SSH 사용 : $SSH_ON  /  Telnet :${TEL_HIT:- 미사용}  /  FTP : ${FTP_PLAIN:-미사용}"
if [ -n "$TEL_HIT" ]; then res 취약 "Telnet 서비스 활성화 :$TEL_HIT"
elif [ -n "$FTP_PLAIN" ]; then res 취약 "평문 FTP 서비스 사용 중 - SFTP/FTPS 사용 시 양호 처리"
elif [ $SSH_ON -eq 1 ]; then res 양호 "원격 접속 시 SSH 사용, Telnet 미사용"
else res 양호 "Telnet 미사용"; fi

# ---------------- SNMP 공통 ----------------
SNMP_ON=0
{ proc_on '(^|/)snmpd' || sd_active snmpd; } && SNMP_ON=1
[ "$OS" = "SunOS" ] && grep -E '^online.*(snmp|sma)' "$RAW/svcs.txt" >/dev/null 2>&1 && SNMP_ON=1

# ---------------- UNIX-50 ----------------
hdr UNIX-50 중 "SNMP 서비스 구동 점검"
ev "SNMP 서비스 구동 : $SNMP_ON"
if [ $SNMP_ON -eq 1 ]; then res 취약 "SNMP 서비스 구동 중"; else res 양호 "SNMP 서비스 미사용"; fi

# ---------------- UNIX-51 ----------------
hdr UNIX-51 중 "SNMP 서비스 커뮤니티스트링의 복잡성 설정"
if [ $SNMP_ON -eq 0 ]; then
  res 양호 "SNMP 서비스 미사용"
else
  CM=""
  for c_ in /etc/snmp/snmpd.conf /etc/sma/snmp/snmpd.conf /etc/snmp/conf/snmpd.conf /etc/snmpdv3.conf /etc/snmpd.conf; do
    [ -f "$c_" ] || continue
    h_=`grep -v '^[[:space:]]*#' "$c_" | grep -i -E '(rocommunity|rwcommunity|com2sec|read-community|write-community|community)' | grep -i -w -E 'public|private'`
    if [ -n "$h_" ]; then ev "$c_ :"; echo "$h_" | sed 's/^/    /' >> "$RPT"; CM="$CM $c_"; fi
  done
  if [ -z "$CM" ]; then res 양호 "Community String 이 public/private 아님"; else res 취약 "기본 Community String(public/private) 사용 :$CM"; fi
fi

# ---------------- UNIX-52 ----------------
hdr UNIX-52 하 "원격접속(SSH, RFB 등) 포트 변경"
LP=`listen_ports | tr '\n' ' '`
SPORT=`sshd_opt port`
ev "LISTEN 포트 : $LP"
ev "SSH Port : ${SPORT:-22(기본)}"
BAD=""
[ $SSH_ON -eq 1 ] && [ "${SPORT:-22}" = "22" ] && BAD="SSH(22)"
for p_ in $LP; do
  case "$p_" in 21|23|513|514|3389|5900|5901) BAD="$BAD $p_" ;; esac
done
if [ -z "$BAD" ]; then res 양호 "원격접속 기본 포트 미사용 (SSH ${SPORT:-22})"; else res 취약 "원격접속 기본 포트 사용 : $BAD"; fi

# #####################################################################
#  4. 패치 관리
# #####################################################################

# ---------------- UNIX-53 ----------------
hdr UNIX-53 상 "최신 보안패치 및 벤더 권고사항 적용"
DAYS=""
case "$OS" in
  Linux)
    NOW=`date +%s`
    if have rpm; then
      LAST=`rpm -qa --qf '%{INSTALLTIME}\n' 2>/dev/null | sort -n | tail -1`
      rpm -qa --last 2>/dev/null | head -n 15 | sed 's/^/    /' >> "$RPT"
      [ -n "$LAST" ] && DAYS=`expr \( $NOW - $LAST \) / 86400`
    elif [ -f /var/lib/dpkg/status ]; then
      LAST=`ls -t /var/lib/dpkg/info/*.list 2>/dev/null | head -1`
      [ -n "$LAST" ] && LAST=`date -r "$LAST" +%s 2>/dev/null` && DAYS=`expr \( $NOW - $LAST \) / 86400`
      grep -h -E ' (install|upgrade) ' /var/log/dpkg.log 2>/dev/null | tail -n 15 | sed 's/^/    /' >> "$RPT"
    fi ;;
  SunOS) have pkg && pkg history -l 2>/dev/null | tail -n 20 | sed 's/^/    /' >> "$RPT"; have showrev && showrev -p 2>/dev/null | tail -n 20 | sed 's/^/    /' >> "$RPT" ;;
  AIX)   ev "oslevel -s : `oslevel -s 2>/dev/null`"; instfix -i 2>/dev/null | tail -n 20 | sed 's/^/    /' >> "$RPT" ;;
esac
ev "커널 : $KERNEL"
ev "마지막 패키지 설치/업데이트 후 경과일 : ${DAYS:-확인불가} (기준 ${PATCH_DAYS}일)"
if [ -z "$DAYS" ]; then
  res 수동점검 "패치 적용 이력 자동 확인 불가 - 패치 정책 수립 및 주기적 적용 여부 확인"
elif [ "$DAYS" -le "$PATCH_DAYS" ]; then
  res 양호 "최근 ${DAYS}일 전 패키지 업데이트 - 패치 정책 수립 여부 및 OpenSSL/Apache 등 응용 패치 포함 확인"
else
  res 취약 "마지막 패키지 업데이트 후 ${DAYS}일 경과 (기준 ${PATCH_DAYS}일)"
fi

# #####################################################################
#  5. 로그 관리
# #####################################################################

# ---------------- UNIX-54 ----------------
hdr UNIX-54 상 "NTP 및 시간 동기화 설정"
NT=""; NS_=""
if proc_on '(^|/)chronyd' || sd_active chronyd chrony; then
  NT="chrony"
  NS_=`grep -h -v '^[[:space:]]*#' /etc/chrony.conf /etc/chrony/chrony.conf /etc/chrony.d/*.conf /etc/chrony/sources.d/*.sources 2>/dev/null | grep -E '^[[:space:]]*(server|pool|peer)[[:space:]]' | awk '{print $2}' | tr '\n' ' '`
  have chronyc && chronyc sources 2>/dev/null | sed 's/^/    /' >> "$RPT"
elif proc_on '(^|/)(ntpd|xntpd)( |$)' || sd_active ntpd ntp; then
  NT="ntpd"
  NS_=`grep -v '^[[:space:]]*#' /etc/ntp.conf /etc/inet/ntp.conf 2>/dev/null | grep -E '^[[:space:]]*(server|pool|peer)[[:space:]]' | awk '{print $2}' | tr '\n' ' '`
  have ntpq && ntpq -pn 2>/dev/null | sed 's/^/    /' >> "$RPT"
elif sd_active systemd-timesyncd; then
  NT="systemd-timesyncd"
  NS_=`grep -h -v '^[[:space:]]*#' /etc/systemd/timesyncd.conf /etc/systemd/timesyncd.conf.d/*.conf 2>/dev/null | grep -E '^[[:space:]]*(NTP|FallbackNTP)=' | sed 's/.*=//' | tr '\n' ' '`
  have timedatectl && timedatectl 2>/dev/null | sed 's/^/    /' >> "$RPT"
fi
ev "시간 동기화 데몬 : ${NT:-없음}  /  NTP 서버 : ${NS_:-없음}"
if [ -n "$NT" ] && [ -n "`echo $NS_`" ]; then
  res 양호 "$NT 사용, NTP 서버 : $NS_ - 신뢰할 수 있는 서버인지 확인"
else
  res 취약 "NTP 시간 동기화 미설정 (데몬:${NT:-없음}, 서버:${NS_:-없음})"
fi

# ---------------- UNIX-55 ----------------
hdr UNIX-55 하 "정책에 따른 시스템 로깅 설정"
LD=""
proc_on '(^|/)rsyslogd' && LD="rsyslogd"
proc_on '(^|/)syslogd( |$)' && LD="$LD syslogd"
proc_on 'syslog-ng' && LD="$LD syslog-ng"
LCF=`ls /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog.conf 2>/dev/null | tr '\n' ' '`
ev "로깅 데몬 : ${LD:-없음}  /  설정 파일 : ${LCF:-없음}"
for f_ in $LCF; do evfile "$f_" 30; done
MISS=""
if [ -n "$LCF" ]; then
  ALL=`cat $LCF 2>/dev/null | grep -v '^[[:space:]]*#'`
  echo "$ALL" | grep -E '\*\.info'          >/dev/null || MISS="$MISS *.info"
  echo "$ALL" | grep -E 'authpriv\.\*'      >/dev/null || MISS="$MISS authpriv.*"
  echo "$ALL" | grep -E '(^|[;,])mail\.\*'  >/dev/null || MISS="$MISS mail.*"
  echo "$ALL" | grep -E '(^|[;,])cron\.\*'  >/dev/null || MISS="$MISS cron.*"
  echo "$ALL" | grep -E '\*\.alert'         >/dev/null || MISS="$MISS *.alert"
  echo "$ALL" | grep -E '\*\.emerg'         >/dev/null || MISS="$MISS *.emerg"
fi
if [ -z "$LD" ]; then
  res 취약 "syslog 데몬 미구동"
elif [ -z "$LCF" ]; then
  res 수동점검 "syslog-ng 등 별도 설정 사용 - 로깅 정책 반영 여부 확인"
elif [ -z "$MISS" ]; then
  res 양호 "필수 로깅 항목 설정 ($LD)"
else
  res 취약 "필수 로깅 항목 누락 :$MISS"
fi

# #####################################################################
#  결과 요약
# #####################################################################
TOT=`expr $C_OK + $C_VUL + $C_MAN`
{
  echo "################################################################"
  echo " 점검 결과 요약"
  echo "################################################################"
  echo "  전체 항목 : $TOT"
  echo "  양호      : $C_OK"
  echo "  취약      : $C_VUL"
  echo "  수동점검  : $C_MAN"
  echo ""
  echo "  [취약 항목]"
  grep ',취약,' "$CSV" | sed 's/^/    /'
  echo ""
  echo "  [수동점검 항목]"
  grep ',수동점검,' "$CSV" | sed 's/^/    /'
} >> "$RPT"

echo ""
echo " =========================================================="
echo "  점검 완료  -  전체 $TOT / 양호 $C_OK / 취약 $C_VUL / 수동점검 $C_MAN"
echo "  결과 폴더 : $OUT"
echo " =========================================================="
echo ""
exit 0
