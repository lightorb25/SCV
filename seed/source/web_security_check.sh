#!/bin/sh
# =====================================================================
#  웹 서비스 보안 취약점 점검 스크립트 (UNIX/LINUX)
#  기준 : KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드
#         (웹 서비스 점검) v1.0 (2026-02-11)
#  대상 : Apache, Nginx, Tomcat, JEUS, WebtoB
#         - "현재 실행 중인 프로세스"에서 제품/설치경로/설정파일을 자동 탐지
#
#  * 점검만 수행하며 설정은 변경하지 않음
#  * root 권한으로 실행 :  sh web_security_check.sh
#  * 결과 : ./<IP>_<호스트명>_<YYYYMMDD>_WEB/
#      <IP>_<호스트명>_<YYYYMMDD>_WEB_report.txt  : 탐지 결과 + 항목별 증적/판정
#      <IP>_<호스트명>_<YYYYMMDD>_WEB_summary.csv : 항목별 판정 요약 (취합용)
#      raw/                                       : 인스턴스별 설정 덤프 등
#  * 판정 : 양호 / 취약 / 수동점검 / N/A(점검 대상 웹서비스 미구동)
#           여러 인스턴스가 있으면 하나라도 취약이면 취약
# =====================================================================

if [ "`uname -s`" = "SunOS" ] && [ -z "$SCV_REEXEC" ] && [ -x /usr/xpg4/bin/sh ]; then
  SCV_REEXEC=1; export SCV_REEXEC
  exec /usr/xpg4/bin/sh "$0" "$@"
fi

# ---------------------------------------------------------------------
#  [환경 설정]
# ---------------------------------------------------------------------
IP_OVERRIDE=""        # 결과 파일명에 쓸 IP (비워두면 자동)
LIVE_CHECK=1          # 1 = 로컬 포트에 HTTP 요청을 보내 응답 헤더 확인 (curl 필요)
UPLOAD_MAX=5242880    # WEB-08 권고 업로드 최대 크기 (5MB)
# ---------------------------------------------------------------------

OS=`uname -s`
case "$OS" in
  SunOS) PATH=/usr/xpg4/bin:/usr/bin:/usr/sbin:/sbin:/usr/local/bin:$PATH ;;
  *)     PATH=/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/usr/local/sbin:$PATH ;;
esac
export PATH
LC_ALL=C; export LC_ALL

if [ "`id -u`" != "0" ]; then
  echo ""; echo " [오류] root 권한으로 실행하십시오."; echo ""; exit 1
fi

HOST=`hostname 2>/dev/null | cut -d. -f1`
YMD=`date +%Y%m%d`
TS=`date +%Y%m%d_%H%M%S`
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
RNAME="${IP}_${HOST}_${YMD}_WEB"
OUT="$BASE/$RNAME"
[ -d "$OUT" ] && rm -rf "$OUT"
RAW="$OUT/raw"
mkdir -p "$RAW" || exit 1
RPT="$OUT/${RNAME}_report.txt"
CSV="$OUT/${RNAME}_summary.csv"
SELF=`basename "$0"`
C_OK=0; C_VUL=0; C_MAN=0; C_NA=0

# =====================================================================
#  공통 함수
# =====================================================================
have() { command -v "$1" >/dev/null 2>&1; }
ev() { echo "  $*" >> "$RPT"; }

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
perm_le() {
  awk -v p="$1" -v m="$2" 'BEGIN{
    while (length(p)<4) p="0" p; while (length(m)<4) m="0" m
    ok=1
    for (i=1;i<=4;i++) { a=substr(p,i,1)+0; b=substr(m,i,1)+0
      for (k=4;k>=1;k=k/2) { ab=(a>=k); bb=(b>=k); if (ab) a-=k; if (bb) b-=k; if (ab && !bb) ok=0 } }
    exit (ok?0:1) }'
}
# 파일 권한 설명
pdesc() { echo "$1 (소유자 `f_owner "$1"`, 권한 `f_perm "$1" | sed 's/^0//'`)"; }

# XML 주석 제거
strip_xml() {
  awk 'BEGIN{c=0} { l=$0; out="";
    while (length(l)>0) {
      if (c) { i=index(l,"-->"); if (i==0) { l="" } else { l=substr(l,i+3); c=0 } }
      else   { i=index(l,"<!--"); if (i==0) { out=out l; l="" } else { out=out substr(l,1,i-1); l=substr(l,i+4); c=1 } }
    }
    if (out ~ /[^ \t]/) print out }' "$@" 2>/dev/null
}
# # 주석 제거 (줄 시작 주석 + 줄 끝 주석)
strip_hash() { sed -e 's/^[[:space:]]*#.*//' -e 's/[[:space:]]#.*//' "$@" 2>/dev/null | grep -v '^[[:space:]]*$'; }

# XML 태그 블록을 한 줄로 : $1=태그명 (stdin)
xml_blocks() {
  awk -v t="$1" 'BEGIN{IGNORECASE=1; b=""; on=0}
    { line=$0
      while (1) {
        if (!on) { i=index(tolower(line),"<" tolower(t)); if (i==0) break; line=substr(line,i); on=1; b="" }
        j=index(line,">")
        if (t ~ /^(user|connector|context|realm|valve|resource|host|credentialhandler)$/) {
          if (j==0) { b=b line " "; line=""; break }
          b=b substr(line,1,j); print b; on=0; line=substr(line,j+1)
        } else {
          k=index(tolower(line),"</" tolower(t) ">")
          if (k==0) { b=b line " "; line=""; break }
          b=b substr(line,1,k+length(t)+2); print b; on=0; line=substr(line,k+length(t)+3)
        }
      } }'
}
# XML 속성 값 : $1=속성명 (stdin=태그 한 줄)
xml_attr() { sed -n "s/.*[[:space:]]$1[[:space:]]*=[[:space:]]*[\"']\([^\"']*\)[\"'].*/\1/p" | head -1; }

# ---- 항목 결과 누적 ----
it_begin() {
  CUR_CODE="$1"; CUR_GRADE="$2"; CUR_TITLE="$3"; IT_ST=""; IT_D=""
  {
    echo "================================================================"
    echo "[$1] $3  (중요도 : $2)"
    echo "----------------------------------------------------------------"
  } >> "$RPT"
  printf '  [%s] %s ... ' "$1" "$3"
}
# $1=대상 이름 $2=판정 $3=현황
it_add() {
  case "$2" in
    취약) IT_ST=취약 ;;
    수동점검) [ "$IT_ST" != "취약" ] && IT_ST=수동점검 ;;
    양호) [ -z "$IT_ST" ] && IT_ST=양호 ;;
  esac
  IT_D="${IT_D}[$1] $3 ($2); "
  ev ">> $1 : $2 - $3"
}
it_end() {
  if [ -z "$IT_ST" ]; then IT_ST="N/A"; IT_D="점검 대상 웹서비스 미구동 (대상: $1)"; fi
  det=`echo "$IT_D" | tr '\n' ' ' | sed -e 's/  */ /g' -e 's/; $//'`
  case "$IT_ST" in
    양호) C_OK=`expr $C_OK + 1` ;; 취약) C_VUL=`expr $C_VUL + 1` ;;
    수동점검) C_MAN=`expr $C_MAN + 1` ;; *) C_NA=`expr $C_NA + 1` ;;
  esac
  { echo ""; echo "  * 현황 : $det"; echo "  * 판정 : $IT_ST"; echo ""; } >> "$RPT"
  dq=`echo "$det" | sed 's/"/""/g'`
  printf '%s,%s,"%s",%s,"%s"\n' "$CUR_CODE" "$CUR_GRADE" "$CUR_TITLE" "$IT_ST" "$dq" >> "$CSV"
  echo "$IT_ST"
}

# 인스턴스 순회 : for_inst TYPE... -> 각 인스턴스 meta 를 읽고 콜백 없이 반복은 호출측에서
inst_list() {
  for d_ in "$RAW"/inst_*; do
    [ -f "$d_/meta" ] || continue
    t_=`sed -n "s/^T='\(.*\)'$/\1/p" "$d_/meta"`
    for w_ in "$@"; do [ "$t_" = "$w_" ] && echo "$d_"; done
  done
}
load_inst() {
  T=""; NAME=""; PID=""; PUSER=""; BIN=""; ROOT=""; HOME_=""; CONF=""; VER=""; WUSERS=""; PORTS=""; ENVF=""; JBIN=""
  . "$1/meta"; D="$1"
}

# 상대경로 -> 절대경로 : $1=경로 $2=기준
abspath() {
  p_=`echo "$1" | sed -e 's/^"//' -e 's/"$//' -e "s/^'//" -e "s/'$//"`
  case "$p_" in /*) echo "$p_" ;; *) echo "$2/$p_" ;; esac
}

# =====================================================================
#  1. 실행 중인 웹 서비스 탐지
# =====================================================================
ps -eo pid=,ppid=,user=,args= > "$RAW/ps.txt" 2>/dev/null || ps -ef | awk 'NR>1{u=$1;p=$2;pp=$3;$1=$2=$3=$4=$5=$6=$7="";print p,pp,u,$0}' > "$RAW/ps.txt"
if have ss; then ss -ltnp > "$RAW/listen.txt" 2>/dev/null; else netstat -anp 2>/dev/null | grep LISTEN > "$RAW/listen.txt"; fi

N_INST=0
new_inst() {
  N_INST=`expr $N_INST + 1`
  D="$RAW/inst_$N_INST"; mkdir -p "$D"
}
save_meta() {
  {
    echo "T='$T'"; echo "NAME='$NAME'"; echo "PID='$PID'"; echo "PUSER='$PUSER'"
    echo "BIN='$BIN'"; echo "ROOT='$ROOT'"; echo "HOME_='$HOME_'"; echo "CONF='$CONF'"
    echo "VER='`echo "$VER" | tr -d "'" | head -1`'"; echo "WUSERS='$WUSERS'"; echo "ENVF='$ENVF'"; echo "JBIN='$JBIN'"
  } > "$D/meta"
}
exe_of() { readlink "/proc/$1/exe" 2>/dev/null || ls -l "/proc/$1/path/a.out" 2>/dev/null | awk '{print $NF}'; }
child_users() { awk -v p="$1" '$1==p || $2==p {print $3}' "$RAW/ps.txt" | sort -u | tr '\n' ' '; }
ports_of() {
  pl_=`awk -v p="$1" '$1==p || $2==p {print $1}' "$RAW/ps.txt" | tr '\n' ' '`
  for x_ in $pl_; do grep "pid=$x_," "$RAW/listen.txt" 2>/dev/null; done | awk '{for(i=1;i<=NF;i++) if($i ~ /[.:][0-9]+$/){p=$i; sub(/.*[.:]/,"",p); print p; break}}' | sort -un | tr '\n' ' '
}
argval() { echo "$1" | tr ' ' '\n' | sed -n "s/^$2//p" | head -1; }
SEEN=""

# ---- Apache ----
apache_run() { ( [ -n "$ENVF" ] && [ -f "$ENVF" ] && . "$ENVF" >/dev/null 2>&1; "$BIN" ${ROOT:+-d "$ROOT"} ${CONF:+-f "$CONF"} "$@" ) 2>&1; }
awk '{a=$4; sub(/^.*\//,"",a); if (a ~ /^(httpd|apache2|httpd2|httpd-prefork|httpd-worker)$/) print}' "$RAW/ps.txt" | while read pid ppid user args; do
  pa=`awk -v p="$ppid" '$1==p{a=$4; sub(/^.*\//,"",a); print a}' "$RAW/ps.txt"`
  case "$pa" in httpd|apache2|httpd2|httpd-prefork|httpd-worker) continue ;; esac
  echo "$pid|$user|$args"
done > "$RAW/apache_masters.txt"
while IFS='|' read pid user args; do
  [ -n "$pid" ] || continue
  T=APACHE; PID=$pid; PUSER=$user
  BIN=`exe_of $pid`; [ -z "$BIN" ] && BIN=`echo "$args" | awk '{print $1}'`
  case "$BIN" in /*) ;; *) BIN=`command -v "$BIN" 2>/dev/null` ;; esac
  ROOT=`echo "$args" | awk '{for(i=1;i<NF;i++) if($i=="-d"){print $(i+1); exit}}'`
  CONF=`echo "$args" | awk '{for(i=1;i<NF;i++) if($i=="-f"){print $(i+1); exit}}'`
  ENVF=""
  for e_ in "$ROOT/envvars" /etc/apache2/envvars "`dirname "$BIN"`/envvars"; do [ -f "$e_" ] && ENVF="$e_" && break; done
  V_=`apache_run -V`
  [ -z "$ROOT" ] && ROOT=`echo "$V_" | sed -n 's/.*HTTPD_ROOT="\(.*\)".*/\1/p'`
  if [ -z "$CONF" ]; then CONF=`echo "$V_" | sed -n 's/.*SERVER_CONFIG_FILE="\(.*\)".*/\1/p'`; fi
  CONF=`abspath "$CONF" "$ROOT"`
  key="APACHE:$CONF"; case "$SEEN" in *"$key"*) continue ;; esac; SEEN="$SEEN $key"
  new_inst
  VER=`apache_run -v | sed -n 's/^Server version: *//p'`
  NAME="Apache(pid $pid)"
  apache_run -t -D DUMP_INCLUDES 2>/dev/null | awk '/\(/{print $NF}' | while read f_; do [ -f "$f_" ] && echo "$f_"; done > "$D/files.txt"
  [ -s "$D/files.txt" ] || echo "$CONF" > "$D/files.txt"
  while read f_; do echo "##FILE $f_"; strip_hash "$f_"; done < "$D/files.txt" > "$D/conf.txt"
  apache_run -M > "$D/modules.txt"
  apache_run -S > "$D/vhosts.txt"
  apache_run -t -D DUMP_RUN_CFG > "$D/runcfg.txt"
  WUSERS=`child_users $pid`
  save_meta; ports_of $pid > "$D/ports.txt"
done < "$RAW/apache_masters.txt"

# ---- Nginx ----
grep -E 'nginx: master process' "$RAW/ps.txt" | while read pid ppid user args; do echo "$pid|$user|$args"; done > "$RAW/nginx_masters.txt"
while IFS='|' read pid user args; do
  [ -n "$pid" ] || continue
  T=NGINX; PID=$pid; PUSER=$user; ENVF=""
  BIN=`exe_of $pid`
  [ -z "$BIN" ] && BIN=`echo "$args" | sed 's/.*master process *//' | awk '{print $1}'`
  case "$BIN" in /*) ;; *) BIN=`command -v nginx 2>/dev/null` ;; esac
  CONF=`echo "$args" | awk '{for(i=1;i<NF;i++) if($i=="-c"){print $(i+1); exit}}'`
  ROOT=`echo "$args" | awk '{for(i=1;i<NF;i++) if($i=="-p"){print $(i+1); exit}}'`
  V_=`"$BIN" -V 2>&1`
  [ -z "$ROOT" ] && ROOT=`echo "$V_" | tr ' ' '\n' | sed -n 's/^--prefix=//p'`
  [ -z "$CONF" ] && CONF=`echo "$V_" | tr ' ' '\n' | sed -n 's/^--conf-path=//p'`
  [ -z "$CONF" ] && CONF="$ROOT/conf/nginx.conf"
  CONF=`abspath "$CONF" "$ROOT"`
  key="NGINX:$CONF"; case "$SEEN" in *"$key"*) continue ;; esac; SEEN="$SEEN $key"
  new_inst
  VER=`echo "$V_" | sed -n 's/^nginx version: *//p'`
  NAME="Nginx(pid $pid)"
  "$BIN" -T -c "$CONF" ${ROOT:+-p "$ROOT"} > "$D/dump.txt" 2>&1
  if ! grep '^# configuration file ' "$D/dump.txt" >/dev/null 2>&1; then
    { echo "# configuration file $CONF:"; cat "$CONF"; } > "$D/dump.txt"
  fi
  sed -n 's/^# configuration file \(.*\):$/\1/p' "$D/dump.txt" > "$D/files.txt"
  awk '/^# configuration file /{f=$0; sub(/^# configuration file /,"",f); sub(/:$/,"",f); print "##FILE " f; next}
       { sub(/(^|[ \t])#.*/,""); if ($0 ~ /[^ \t]/) print }' "$D/dump.txt" > "$D/conf.txt"
  WUSERS=`child_users $pid`
  save_meta; ports_of $pid > "$D/ports.txt"
done < "$RAW/nginx_masters.txt"

# ---- Tomcat ----
grep 'org.apache.catalina.startup.Bootstrap' "$RAW/ps.txt" | grep -v grep | while read pid ppid user args; do echo "$pid|$user|$args"; done > "$RAW/tomcat_procs.txt"
while IFS='|' read pid user args; do
  [ -n "$pid" ] || continue
  T=TOMCAT; PID=$pid; PUSER=$user; ENVF=""
  ROOT=`argval "$args" "-Dcatalina.base="`; HOME_=`argval "$args" "-Dcatalina.home="`
  [ -z "$ROOT" ] && ROOT="$HOME_"; [ -z "$HOME_" ] && HOME_="$ROOT"
  key="TOMCAT:$ROOT"; case "$SEEN" in *"$key"*) continue ;; esac; SEEN="$SEEN $key"
  new_inst
  JBIN=`exe_of $pid`; [ -z "$JBIN" ] && JBIN=`echo "$args" | awk '{print $1}'`
  BIN="$JBIN"; CONF="$ROOT/conf/server.xml"
  VER=""
  if have unzip && [ -f "$HOME_/lib/catalina.jar" ]; then
    VER=`unzip -p "$HOME_/lib/catalina.jar" org/apache/catalina/util/ServerInfo.properties 2>/dev/null | sed -n 's/^server.info=//p'`
  fi
  [ -z "$VER" ] && [ -x "$JBIN" ] && VER=`"$JBIN" -cp "$HOME_/lib/catalina.jar" org.apache.catalina.util.ServerInfo 2>/dev/null | sed -n 's/^Server version: *//p'`
  NAME="Tomcat(pid $pid, $ROOT)"
  strip_xml "$ROOT/conf/server.xml" > "$D/server.txt"
  strip_xml "$ROOT/conf/web.xml" > "$D/web.txt"
  strip_xml "$ROOT/conf/tomcat-users.xml" > "$D/users.txt"
  for f_ in "$ROOT/conf/context.xml" "$ROOT"/conf/Catalina/*/*.xml; do [ -f "$f_" ] && { echo "##FILE $f_"; strip_xml "$f_"; }; done > "$D/context.txt"
  for f_ in "$ROOT"/webapps/*/WEB-INF/web.xml; do [ -f "$f_" ] && { echo "##FILE $f_"; strip_xml "$f_"; }; done > "$D/appweb.txt"
  WUSERS="$user"
  save_meta; ports_of $pid > "$D/ports.txt"
done < "$RAW/tomcat_procs.txt"

# ---- JEUS ----
grep -E -- '-Djeus\.home=' "$RAW/ps.txt" | grep -v grep | while read pid ppid user args; do echo "$pid|$user|$args"; done > "$RAW/jeus_procs.txt"
while IFS='|' read pid user args; do
  [ -n "$pid" ] || continue
  T=JEUS; PID=$pid; PUSER=$user; ENVF=""
  ROOT=`argval "$args" "-Djeus.home="`
  SV=`argval "$args" "-Djeus.server="`
  key="JEUS:$ROOT:$SV"; case "$SEEN" in *"$key"*) continue ;; esac; SEEN="$SEEN $key"
  new_inst
  JBIN=`exe_of $pid`; BIN="$JBIN"
  NAME="JEUS(pid $pid, ${SV:-server})"
  find "$ROOT/domains" "$ROOT/config" -type f \( -name domain.xml -o -name JEUSMain.xml -o -name accounts.xml -o -name policies.xml -o -name webcommon.xml -o -name jeus-web-dd.xml -o -name web.xml -o -name ws_engine.m \) 2>/dev/null > "$D/files.txt"
  for n_ in domain.xml JEUSMain.xml accounts.xml policies.xml webcommon.xml jeus-web-dd.xml web.xml; do
    grep "/$n_\$" "$D/files.txt" | while read f_; do echo "##FILE $f_"; strip_xml "$f_"; done > "$D/$n_.txt"
  done
  CONF=`grep '/domain.xml$' "$D/files.txt" | head -1`
  VER=""
  for j_ in "$ROOT/lib/system/jeus.jar" "$ROOT/lib/system/bootstrap.jar"; do
    [ -f "$j_" ] && have unzip && VER=`unzip -p "$j_" META-INF/MANIFEST.MF 2>/dev/null | sed -n 's/^Implementation-Version: *//p' | tr -d '\r'` && [ -n "$VER" ] && break
  done
  [ -n "$VER" ] && VER="JEUS $VER"
  WUSERS="$user"
  save_meta; ports_of $pid > "$D/ports.txt"
done < "$RAW/jeus_procs.txt"

# ---- WebtoB ----
awk '{a=$4; sub(/^.*\//,"",a); if (a=="wsm") print}' "$RAW/ps.txt" | while read pid ppid user args; do echo "$pid|$user|$args"; done > "$RAW/webtob_procs.txt"
while IFS='|' read pid user args; do
  [ -n "$pid" ] || continue
  T=WEBTOB; PID=$pid; PUSER=$user; ENVF=""
  ROOT=`tr '\0' '\n' < /proc/$pid/environ 2>/dev/null | sed -n 's/^WEBTOBDIR=//p'`
  if [ -z "$ROOT" ]; then e_=`exe_of $pid`; [ -n "$e_" ] && ROOT=`dirname "\`dirname "$e_"\`"`; fi
  key="WEBTOB:$ROOT"; case "$SEEN" in *"$key"*) continue ;; esac; SEEN="$SEEN $key"
  new_inst
  BIN="$ROOT/bin/wsm"; CONF="$ROOT/config/http.m"
  NAME="WebtoB(pid $pid, $ROOT)"
  strip_hash "$CONF" > "$D/conf.txt"
  VER=`( WEBTOBDIR="$ROOT"; export WEBTOBDIR; "$ROOT/bin/wscfl" -version ) 2>&1 | grep -i -E 'webtob|version' | head -1`
  WUSERS=`awk -v d="$ROOT" '{a=$4; sub(/^.*\//,"",a); if (a ~ /^(wsm|htl|hth|htmls)$/) print $3}' "$RAW/ps.txt" | sort -u | tr '\n' ' '`
  save_meta; ports_of $pid > "$D/ports.txt"
done < "$RAW/webtob_procs.txt"

# ---- 응답 헤더 수집 (LIVE_CHECK) ----
if [ "$LIVE_CHECK" = "1" ] && have curl; then
  for d_ in "$RAW"/inst_*; do
    [ -f "$d_/ports.txt" ] || continue
    : > "$d_/headers.txt"
    for p_ in `cat "$d_/ports.txt"`; do
      h_=`curl -skI --max-time 4 "https://127.0.0.1:$p_/" 2>/dev/null | tr -d '\r'`
      sc_=https
      if [ -z "$h_" ]; then h_=`curl -sI --max-time 4 "http://127.0.0.1:$p_/" 2>/dev/null | tr -d '\r'`; sc_=http; fi
      [ -n "$h_" ] || continue
      echo "### $sc_://127.0.0.1:$p_/" >> "$d_/headers.txt"
      echo "$h_" >> "$d_/headers.txt"
      # 존재하지 않는 페이지 응답 (에러 페이지 정보 노출 확인용)
      curl -sk --max-time 4 "$sc_://127.0.0.1:$p_/scv_notfound_$$.html" 2>/dev/null | head -c 2000 > "$d_/err_$p_.html"
    done
  done
fi

# =====================================================================
#  보고서 헤더
# =====================================================================
{
  echo "################################################################"
  echo " 웹 서비스 보안 취약점 점검 결과"
  echo " 기준 : KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드 웹 서비스 v1.0"
  echo "################################################################"
  echo " 호스트명 : $HOST"
  echo " IP       : $IP"
  echo " OS       : `uname -sr`"
  echo " 점검일시 : $TS"
  echo "################################################################"
  echo ""
  echo "[탐지된 웹 서비스 (실행 중인 프로세스 기준)]"
} > "$RPT"
WEB_LIST=""
for d_ in "$RAW"/inst_*; do
  [ -f "$d_/meta" ] || continue
  load_inst "$d_"
  WEB_LIST="$WEB_LIST $NAME;"
  {
    echo "  - $NAME"
    echo "      버전       : ${VER:-확인불가}"
    echo "      실행 계정  : $PUSER (하위 프로세스: $WUSERS)"
    echo "      설치/기준  : $ROOT"
    echo "      설정 파일  : $CONF"
    echo "      LISTEN 포트: `cat $d_/ports.txt 2>/dev/null`"
    echo "      덤프 위치  : raw/`basename $d_`/"
  } >> "$RPT"
done
[ -z "$WEB_LIST" ] && echo "  (탐지된 웹 서비스 없음)" >> "$RPT"
echo "" >> "$RPT"
echo "항목코드,중요도,점검항목,판정,현황" > "$CSV"

echo ""
echo " =========================================================="
echo "  웹 서비스 보안 취약점 점검을 시작합니다. ($HOST / $IP)"
echo "  탐지 :${WEB_LIST:- 없음}"
echo " =========================================================="
echo ""

# 설정 덤프에서 패턴 검색 (주석 제거본) : $1=파일 $2=정규식 -> 일치 줄 (파일명 포함)
cgrep() {
  awk -v re="$2" '/^##FILE /{f=substr($0,8); next} { l=$0; gsub(/^[ \t]+/,"",l); if (tolower(l) ~ tolower(re)) print (f!="" ? f": " : "") l }' "$1" 2>/dev/null
}
# 일치 결과를 보고서에 기록 (최대 n줄)
evg() { [ -n "$1" ] && echo "$1" | head -n "${2:-15}" | sed 's/^/      /' >> "$RPT"; }

# Apache Options 에 특정 옵션이 켜져 있는지 : $1=conf $2=옵션명 -> 일치 줄
apache_opt_on() {
  awk -v o="$2" 'BEGIN{IGNORECASE=1} /^##FILE /{f=substr($0,8); next}
    tolower($1)=="options" { for (i=2;i<=NF;i++) { x=tolower($i); if (x==tolower(o) || x=="+" tolower(o) || (x=="all" && tolower(o)!="indexes" && tolower(o)!="multiviews" && tolower(o)!="includes")) { l=$0; gsub(/^[ \t]+/,"",l); print f": "l; break } } }' "$1"
}

# #####################################################################
#  2. 항목별 점검
# #####################################################################

# ---------------- WEB-01 ----------------
it_begin WEB-01 상 "Default 관리자 계정명 변경"
for d in `inst_list TOMCAT JEUS`; do
  load_inst $d
  case $T in
    TOMCAT)
      xml_blocks user < "$D/users.txt" > "$D/users_blocks.txt"
      MG=`grep -i -E 'roles="[^"]*(manager|admin)' "$D/users_blocks.txt"`
      MW=""
      for w_ in `ls -d "$ROOT"/webapps/manager "$ROOT"/webapps/host-manager 2>/dev/null`; do MW="$MW `basename $w_`"; done
      ev "$NAME 관리자 웹앱 :${MW:- 없음}"
      if [ -z "$MG" ]; then
        it_add "$NAME" 양호 "manager/admin 역할 계정 없음 (관리자 페이지 미사용)"
      else
        BADU=""
        echo "$MG" | while read l_; do echo "$l_" | xml_attr username; done > "$D/mgr_users.txt"
        for u_ in `cat "$D/mgr_users.txt"`; do
          ev "관리자 계정 : $u_"
          case "`echo $u_ | tr 'A-Z' 'a-z'`" in admin|administrator|manager|tomcat|root|role1|both|test|user|guest|tomcatadmin) BADU="$BADU $u_" ;; esac
        done
        if [ -n "$BADU" ]; then it_add "$NAME" 취약 "기본/추측 쉬운 관리자 계정명 :$BADU"
        else it_add "$NAME" 양호 "관리자 계정명 : `cat $D/mgr_users.txt | tr '\n' ' '`"; fi
      fi ;;
    JEUS)
      NM=`cat "$D/accounts.xml.txt" 2>/dev/null | grep -v '^##FILE' | sed -n 's/.*<name>\([^<]*\)<\/name>.*/\1/p' | sort -u | tr '\n' ' '`
      ev "$NAME 계정 : ${NM:-확인불가}"
      if [ -z "$NM" ]; then it_add "$NAME" 수동점검 "accounts.xml 계정 확인 불가 - WebAdmin 에서 관리자 계정명 확인"
      else
        BADU=""; for u_ in $NM; do case "`echo $u_ | tr 'A-Z' 'a-z'`" in administrator|admin|jeus|root|test) BADU="$BADU $u_" ;; esac; done
        if [ -n "$BADU" ]; then it_add "$NAME" 취약 "기본/추측 쉬운 관리자 계정명 :$BADU"; else it_add "$NAME" 양호 "계정명 : $NM"; fi
      fi ;;
  esac
done
it_end "Tomcat, JEUS"

# ---------------- WEB-02 ----------------
it_begin WEB-02 상 "취약한 비밀번호 사용 제한"
for d in `inst_list TOMCAT JEUS`; do
  load_inst $d
  case $T in
    TOMCAT)
      HASH=`xml_blocks credentialhandler < "$D/server.txt" | xml_attr algorithm`
      [ -z "$HASH" ] && HASH=`xml_blocks realm < "$D/server.txt" | grep -i UserDatabaseRealm | xml_attr digest`
      ev "$NAME UserDatabaseRealm 비밀번호 해시 알고리즘 : ${HASH:-미설정(평문 저장)}"
      [ -s "$D/users_blocks.txt" ] || xml_blocks user < "$D/users.txt" > "$D/users_blocks.txt"
      if [ ! -s "$D/users_blocks.txt" ]; then it_add "$NAME" 양호 "tomcat-users.xml 에 등록 계정 없음"; continue; fi
      WEAK=""
      while read l_; do
        u_=`echo "$l_" | xml_attr username`; [ -z "$u_" ] && u_=`echo "$l_" | xml_attr name`
        p_=`echo "$l_" | xml_attr password`
        lp_=`echo "$p_" | tr 'A-Z' 'a-z'`; lu_=`echo "$u_" | tr 'A-Z' 'a-z'`
        len_=`printf '%s' "$p_" | wc -c | tr -d ' '`
        r_=""
        case "$lp_" in ""|tomcat|admin|password|s3cret|secret|changeit|manager|root|"<must-be-changed>"|1234|12345|123456|qwer1234|admin123|password1) r_="기본/추측 쉬운 비밀번호" ;; esac
        [ -n "$lu_" ] && [ "$lp_" = "$lu_" ] && r_="계정명과 동일"
        [ -z "$r_" ] && [ -z "$HASH" ] && [ "$len_" -lt 9 ] && r_="9자 미만"
        ev "계정 $u_ : 비밀번호 길이 ${len_}자 ${r_:+- $r_} (값은 기록하지 않음)"
        [ -n "$r_" ] && WEAK="$WEAK $u_($r_)"
      done < "$D/users_blocks.txt"
      if [ -n "$WEAK" ]; then it_add "$NAME" 취약 "취약한 비밀번호 :$WEAK"
      elif [ -n "$HASH" ]; then it_add "$NAME" 양호 "비밀번호 암호화 저장 ($HASH)"
      else it_add "$NAME" 수동점검 "비밀번호 평문 저장 - 복잡도 확인 및 CredentialHandler 암호화 권고"; fi ;;
    JEUS)
      PW=`grep -v '^##FILE' "$D/accounts.xml.txt" 2>/dev/null | sed -n 's/.*<password>\([^<]*\)<\/password>.*/\1/p'`
      if [ -z "$PW" ]; then it_add "$NAME" 수동점검 "accounts.xml 비밀번호 확인 불가"; continue; fi
      ALG=`echo "$PW" | sed -n 's/^{\([^}]*\)}.*/\1/p' | sort -u | tr '\n' ' '`
      ev "$NAME 비밀번호 저장 방식 : ${ALG:-평문}"
      BADA=""
      echo "$PW" | grep -v '^{' >/dev/null && BADA="$BADA 평문"
      for a_ in $ALG; do case "`echo $a_ | tr 'a-z' 'A-Z'`" in SHA-256|SHA256|SHA-384|SHA-512|SHA512|AES|SEED|SHA-2*) ;; *) BADA="$BADA $a_" ;; esac; done
      if [ -n "$BADA" ]; then it_add "$NAME" 취약 "SHA-256 미만 또는 평문 저장 :$BADA"; else it_add "$NAME" 양호 "암호화 저장 ($ALG)"; fi ;;
  esac
done
it_end "Tomcat, JEUS (IIS 는 Windows 스크립트)"

# ---------------- WEB-03 ----------------
it_begin WEB-03 상 "비밀번호 파일 권한 관리"
for d in `inst_list TOMCAT JEUS`; do
  load_inst $d
  case $T in
    TOMCAT) PF="$ROOT/conf/tomcat-users.xml" ;;
    JEUS)   PF=`grep -E '/(accounts|policies)\.xml$' "$D/files.txt" | tr '\n' ' '` ;;
  esac
  BAD=""; CNT=0
  for f_ in $PF; do
    [ -f "$f_" ] || continue; CNT=`expr $CNT + 1`
    ev "`pdesc "$f_"`"
    perm_le "`f_perm "$f_"`" 600 || BAD="$BAD `basename $f_`(`f_perm $f_ | sed 's/^0//'`)"
  done
  if [ $CNT -eq 0 ]; then it_add "$NAME" 양호 "비밀번호 파일 없음"
  elif [ -n "$BAD" ]; then it_add "$NAME" 취약 "600 초과 :$BAD"
  else it_add "$NAME" 양호 "비밀번호 파일 600 이하"; fi
done
it_end "Tomcat, JEUS"

# ---------------- WEB-04 ----------------
it_begin WEB-04 상 "웹 서비스 디렉터리 리스팅 방지 설정"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  case $T in
    APACHE)
      H=`apache_opt_on "$D/conf.txt" Indexes`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "Options Indexes 설정 `echo "$H" | wc -l | tr -d ' '`곳"; else it_add "$NAME" 양호 "Indexes 옵션 없음"; fi ;;
    NGINX)
      H=`cgrep "$D/conf.txt" '(^|[ \t;{])autoindex[ \t]+on'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "autoindex on 설정"; else it_add "$NAME" 양호 "autoindex 미사용(기본 off)"; fi ;;
    TOMCAT)
      L=`xml_blocks init-param < "$D/web.txt" | grep -i '<param-name>[[:space:]]*listings' | grep -i '<param-value>[[:space:]]*true'`
      L2=`grep -v '^##FILE' "$D/appweb.txt" | xml_blocks init-param | grep -i '<param-name>[[:space:]]*listings' | grep -i '<param-value>[[:space:]]*true'`
      if [ -n "$L$L2" ]; then it_add "$NAME" 취약 "DefaultServlet listings=true"; else it_add "$NAME" 양호 "listings=false(기본값)"; fi ;;
    JEUS)
      H=`grep -i '<allow-indexing>[[:space:]]*true' "$D/jeus-web-dd.xml.txt" "$D/webcommon.xml.txt" 2>/dev/null`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "allow-indexing=true"; else it_add "$NAME" 양호 "allow-indexing 미사용"; fi ;;
    WEBTOB)
      H=`grep -i 'Options' "$D/conf.txt" | grep -i 'Indexes' | grep -v -i -- '-Indexes'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "Options Indexes 설정"; else it_add "$NAME" 양호 "Indexes 미설정"; fi ;;
  esac
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-05 ----------------
it_begin WEB-05 상 "지정하지 않은 CGI/ISAPI 실행 제한"
for d in `inst_list APACHE NGINX TOMCAT WEBTOB`; do
  load_inst $d
  case $T in
    APACHE)
      MOD=`grep -E 'cgi_module|cgid_module' "$D/modules.txt" | awk '{print $1}' | tr '\n' ' '`
      EX=`apache_opt_on "$D/conf.txt" ExecCGI`
      AH=`cgrep "$D/conf.txt" '^(addhandler|sethandler)[ \t].*cgi-script'`
      SA=`cgrep "$D/conf.txt" '^scriptalias(match)?[ \t]'`
      ev "CGI 모듈 : ${MOD:-미적재}"; evg "$EX"; evg "$AH"; evg "$SA"
      if [ -z "$MOD" ]; then it_add "$NAME" 양호 "CGI 모듈 미사용"
      elif [ -n "$EX$AH" ]; then it_add "$NAME" 취약 "CGI 모듈 사용 및 ExecCGI/AddHandler cgi-script 로 실행 디렉터리 미제한"
      else it_add "$NAME" 양호 "CGI 실행을 ScriptAlias 디렉터리로 제한 (ScriptAlias 경로 업로드 불가 여부 확인)"; fi ;;
    NGINX)
      H=`cgrep "$D/conf.txt" '(fastcgi_pass|uwsgi_pass|scgi_pass)'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 수동점검 "FastCGI 연동 `echo "$H" | wc -l | tr -d ' '`곳 - location 으로 실행 경로 제한 여부 확인"
      else it_add "$NAME" 양호 "CGI(FastCGI) 미사용"; fi ;;
    TOMCAT)
      H=`xml_blocks servlet-mapping < "$D/web.txt" | grep -i '<servlet-name>[[:space:]]*cgi[[:space:]]*<'`
      H2=`grep -v '^##FILE' "$D/context.txt" | grep -i 'privileged="true"'`
      if [ -n "$H" ]; then it_add "$NAME" 취약 "CGI 서블릿 매핑 활성화"; else it_add "$NAME" 양호 "CGI 서블릿 매핑 비활성화(기본)"; fi ;;
    WEBTOB)
      H=`grep -i -E 'SVRTYPE[[:space:]]*=[[:space:]]*CGI' "$D/conf.txt"`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 수동점검 "CGI 서버 설정 존재 - *URI 로 실행 경로 제한 여부 확인"; else it_add "$NAME" 양호 "CGI 미사용"; fi ;;
  esac
done
it_end "Apache, Tomcat, Nginx, WebtoB (IIS 는 Windows 스크립트)"

# ---------------- WEB-06 ----------------
it_begin WEB-06 상 "웹 서비스 상위 디렉터리 접근 제한 설정"
for d in `inst_list APACHE NGINX TOMCAT WEBTOB`; do
  load_inst $d
  case $T in
    APACHE)
      AO=`cgrep "$D/conf.txt" '^allowoverride[ \t]'`
      HT=`cgrep "$D/conf.txt" '^(authuserfile|authtype|require[ \t]+valid-user)'`
      evg "$AO"; evg "$HT"
      if echo "$AO" | grep -i -E 'AllowOverride[[:space:]]+(.*[[:space:]])?(AuthConfig|All)([[:space:]]|$)' >/dev/null || [ -n "$HT" ]; then
        it_add "$NAME" 양호 "AllowOverride AuthConfig 또는 사용자 인증 설정 존재 - 제한 대상 디렉터리 적절성 확인"
      else
        it_add "$NAME" 취약 "AllowOverride None (사용자 인증 기반 접근 제한 미설정)"
      fi ;;
    NGINX)
      H=`cgrep "$D/conf.txt" 'auth_basic[ \t]'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 양호 "auth_basic 접근 제한 설정"; else it_add "$NAME" 수동점검 "auth_basic 미설정 - 접근 제한이 필요한 디렉터리 존재 여부 확인"; fi ;;
    TOMCAT)
      H=`grep -h -i 'allowLinking[[:space:]]*=[[:space:]]*"true"' "$D/server.txt" "$D/context.txt" 2>/dev/null`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "Context allowLinking=true"; else it_add "$NAME" 양호 "allowLinking 미설정"; fi ;;
    WEBTOB)
      H=`grep -i 'UpperDirRestrict' "$D/conf.txt"`
      evg "$H"
      if echo "$H" | grep -i -E '=[[:space:]]*"?N' >/dev/null; then it_add "$NAME" 취약 "UpperDirRestrict = N"; else it_add "$NAME" 양호 "UpperDirRestrict 기본값(Y)"; fi ;;
  esac
done
it_end "Apache, Tomcat, Nginx, WebtoB"

# ---------------- WEB-07 ----------------
it_begin WEB-07 중 "웹 서비스 경로 내 불필요한 파일 제거"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  F=""
  case $T in
    APACHE)
      for p_ in "$ROOT/manual" "$ROOT/htdocs/manual" /usr/share/doc/apache2-doc/manual /usr/share/httpd/manual /var/www/manual; do [ -e "$p_" ] && F="$F $p_"; done
      M=`cgrep "$D/conf.txt" '^alias[ \t]+/manual'`; [ -n "$M" ] && F="$F (Alias /manual 설정)"
      for r_ in `awk 'tolower($1)=="documentroot"{gsub(/"/,"",$2); print $2}' "$D/conf.txt" | sort -u`; do
        r_=`abspath "$r_" "$ROOT"`
        for i_ in "$r_/index.html" "$r_/index.html.en"; do
          [ -f "$i_" ] && grep -i -E 'It works|Apache2 (Ubuntu|Debian) Default Page|Test Page for the Apache' "$i_" >/dev/null 2>&1 && F="$F $i_(기본 페이지)"
        done
      done ;;
    NGINX)
      for r_ in `awk '$1=="root"{gsub(/[";]/,"",$2); print $2}' "$D/conf.txt" | sort -u` "$ROOT/html"; do
        r_=`abspath "$r_" "$ROOT"`
        for i_ in "$r_/index.html" "$r_/index.nginx-debian.html" "$r_/50x.html"; do
          [ -f "$i_" ] && grep -i 'Welcome to nginx' "$i_" >/dev/null 2>&1 && F="$F $i_(기본 페이지)"
        done
      done ;;
    TOMCAT)
      for p_ in docs examples host-manager; do [ -d "$ROOT/webapps/$p_" ] && F="$F webapps/$p_"; done
      [ -f "$ROOT/webapps/ROOT/RELEASE-NOTES.txt" ] && F="$F webapps/ROOT/RELEASE-NOTES.txt"
      grep -l -i "If you're seeing this" "$ROOT"/webapps/ROOT/index.jsp "$ROOT"/webapps/ROOT/index.html 2>/dev/null >/dev/null && F="$F webapps/ROOT(기본 페이지)"
      for p_ in BUILDING.txt RELEASE-NOTES RUNNING.txt; do [ -f "$HOME_/$p_" ] && F="$F $p_"; done ;;
    JEUS)
      for p_ in "$ROOT/docs" "$ROOT/samples" "$ROOT/docs/manuals"; do [ -d "$p_" ] && F="$F $p_"; done ;;
    WEBTOB)
      for p_ in "$ROOT/docs/manuals" "$ROOT/samples" "$ROOT/manual"; do [ -d "$p_" ] && F="$F $p_"; done ;;
  esac
  ev "$NAME 불필요 파일 :${F:- 없음}"
  if [ -n "$F" ]; then it_add "$NAME" 취약 "기본 생성 파일/디렉터리 존재 :$F"; else it_add "$NAME" 양호 "기본 매뉴얼/샘플 파일 없음"; fi
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-08 ----------------
it_begin WEB-08 하 "웹 서비스 파일 업로드 및 다운로드 용량 제한"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  case $T in
    APACHE)
      H=`cgrep "$D/conf.txt" '^limitrequestbody[ \t]'`
      evg "$H"
      Z=`echo "$H" | awk '{print $NF}' | grep -x '0'`
      if [ -z "$H" ]; then it_add "$NAME" 취약 "LimitRequestBody 미설정"
      elif [ -n "$Z" ]; then it_add "$NAME" 취약 "LimitRequestBody 0(무제한) 설정 존재"
      else it_add "$NAME" 양호 "LimitRequestBody `echo "$H" | awk '{print $NF}' | sort -u | tr '\n' ' '`"; fi ;;
    NGINX)
      H=`cgrep "$D/conf.txt" 'client_max_body_size'`
      evg "$H"
      if echo "$H" | grep -E 'client_max_body_size[[:space:]]+0[[:space:]]*;' >/dev/null; then it_add "$NAME" 취약 "client_max_body_size 0(무제한)"
      elif [ -z "$H" ]; then it_add "$NAME" 양호 "client_max_body_size 미설정 (기본값 1m 제한)"
      else it_add "$NAME" 양호 "client_max_body_size 설정"; fi ;;
    TOMCAT)
      xml_blocks connector < "$D/server.txt" > "$D/connectors.txt"
      MP=`while read l_; do v_=\`echo "$l_" | xml_attr maxPostSize\`; echo "${v_:-기본(2MB)}"; done < "$D/connectors.txt" | tr '\n' ' '`
      MF=`grep -h -i '<max-file-size>' "$D/web.txt" "$D/appweb.txt" 2>/dev/null | head -3 | tr -d ' \t' | tr '\n' ' '`
      ev "Connector maxPostSize : $MP"; ev "multipart max-file-size : ${MF:-미설정}"
      if echo "$MP" | grep -E '(^| )-[0-9]+' >/dev/null; then it_add "$NAME" 취약 "maxPostSize 음수(무제한) 설정"
      else it_add "$NAME" 양호 "maxPostSize : $MP"; fi ;;
    JEUS)
      H=`grep -h -i '<max-file-size>' "$D/web.xml.txt" "$D/webcommon.xml.txt" 2>/dev/null | head -3`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 양호 "max-file-size 설정"; else it_add "$NAME" 취약 "max-file-size 미설정"; fi ;;
    WEBTOB)
      H=`grep -i 'LimitRequestBody' "$D/conf.txt"`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 양호 "LimitRequestBody 설정"; else it_add "$NAME" 취약 "LimitRequestBody 미설정"; fi ;;
  esac
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-09 ----------------
it_begin WEB-09 상 "웹 서비스 프로세스 권한 제한"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  ev "$NAME 실행 계정 : 주 프로세스 $PUSER / 하위 프로세스 $WUSERS"
  case $T in
    APACHE|NGINX)
      W_=`echo "$WUSERS" | tr ' ' '\n' | grep -v -x -E 'root|' | tr '\n' ' '`
      CH_=`awk -v p="$PID" '$2==p {print $3}' "$RAW/ps.txt" | sort -u | tr '\n' ' '`
      if echo " $CH_ " | grep ' root ' >/dev/null; then it_add "$NAME" 취약 "요청 처리(하위) 프로세스가 root 로 구동"
      elif [ -z "$CH_" ] && [ "$PUSER" = "root" ]; then it_add "$NAME" 취약 "root 로 단독 구동"
      else it_add "$NAME" 양호 "하위 프로세스 실행 계정 : $CH_(주 프로세스 root 는 포트 바인딩용)"; fi ;;
    *)
      if [ "$PUSER" = "root" ]; then it_add "$NAME" 취약 "root 계정으로 구동"; else it_add "$NAME" 양호 "$PUSER 계정으로 구동"; fi ;;
  esac
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-10 ----------------
it_begin WEB-10 상 "불필요한 프록시 설정 제한"
for d in `inst_list APACHE NGINX TOMCAT WEBTOB`; do
  load_inst $d
  case $T in
    APACHE)
      PR=`cgrep "$D/conf.txt" '^proxyrequests[ \t]+on'`
      PP=`cgrep "$D/conf.txt" '^(proxypass|proxypassmatch|proxypassreverse|balancermember)[ \t]'`
      evg "$PR"; evg "$PP"
      if [ -n "$PR" ]; then it_add "$NAME" 취약 "ProxyRequests On (포워드 프록시 개방)"
      elif [ -n "$PP" ]; then it_add "$NAME" 수동점검 "리버스 프록시 설정 `echo "$PP" | wc -l | tr -d ' '`건 - 업무상 필요 여부 확인"
      else it_add "$NAME" 양호 "프록시 설정 없음"; fi ;;
    NGINX)
      PP=`cgrep "$D/conf.txt" 'proxy_pass[ \t]'`
      evg "$PP"
      if [ -n "$PP" ]; then it_add "$NAME" 수동점검 "proxy_pass 설정 `echo "$PP" | wc -l | tr -d ' '`건 - 업무상 필요 여부 확인"; else it_add "$NAME" 양호 "프록시 설정 없음"; fi ;;
    TOMCAT)
      PP=`grep -i -E 'proxyName|proxyPort' "$D/connectors.txt" 2>/dev/null`
      [ -z "$PP" ] && PP=`xml_blocks connector < "$D/server.txt" | grep -i -E 'proxyName|proxyPort'`
      evg "$PP"
      if [ -n "$PP" ]; then it_add "$NAME" 수동점검 "Connector proxyName/proxyPort 설정 - 필요 여부 확인"; else it_add "$NAME" 양호 "프록시 설정 없음"; fi ;;
    WEBTOB)
      PP=`grep -i 'REVERSE_PROXY' "$D/conf.txt"`
      evg "$PP"
      if [ -n "$PP" ]; then it_add "$NAME" 수동점검 "REVERSE_PROXY 설정 - 필요 여부 확인"; else it_add "$NAME" 양호 "프록시 설정 없음"; fi ;;
  esac
done
for d in `inst_list JEUS`; do load_inst $d; [ -d "$ROOT/ReverseProxy" ] && it_add "$NAME" 수동점검 "ReverseProxy 애플리케이션 존재" || it_add "$NAME" 양호 "ReverseProxy 미사용"; done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-11 ----------------
it_begin WEB-11 중 "웹 서비스 경로 설정"
DEF_ROOTS="/var/www /var/www/html /usr/share/nginx/html /usr/local/apache2/htdocs /usr/local/apache/htdocs /etc/httpd/htdocs /srv/www/htdocs /usr/local/nginx/html /var/lib/tomcat*/webapps"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  case $T in
    APACHE) RTS=`awk 'tolower($1)=="documentroot"{gsub(/"/,"",$2); print $2}' "$D/conf.txt" | sort -u`; DR="$DEF_ROOTS $ROOT/htdocs" ;;
    NGINX)  RTS=`awk '$1=="root"{gsub(/[";]/,"",$2); print $2}' "$D/conf.txt" | sort -u`; [ -z "$RTS" ] && RTS="html"; DR="$DEF_ROOTS $ROOT/html" ;;
    TOMCAT) RTS=`xml_blocks host < "$D/server.txt" | xml_attr appBase`; [ -z "$RTS" ] && RTS=webapps
            RTS="$RTS `xml_blocks context < "$D/server.txt" | xml_attr docBase`"; DR="$DEF_ROOTS $ROOT/webapps" ;;
    JEUS)   RTS=`grep -h -i -E 'Docroot|<doc-root>' "$D/files.txt" 2>/dev/null`; DR="$ROOT/webhome" ;;
    WEBTOB) RTS=`grep -i 'DOCROOT' "$D/conf.txt" | sed 's/.*DOCROOT[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/'`; DR="$ROOT/docs" ;;
  esac
  BADR=""; ALLR=""
  RTS=`echo $RTS | tr ' ' '\n' | sort -u | tr '\n' ' '`
  for r_ in $RTS; do
    r_=`abspath "$r_" "$ROOT" | sed 's:/*$::'`; ALLR="$ALLR $r_"
    for x_ in $DR; do [ "$r_" = "`echo $x_ | sed 's:/*$::'`" ] && BADR="$BADR $r_"; done
    case "$r_" in /|/etc|/etc/*|/usr|/usr/bin*|/root|/root/*|/home|/tmp|/tmp/*|/var) BADR="$BADR $r_(시스템 경로)" ;; esac
  done
  ev "$NAME 서비스 경로 :${ALLR:- 확인불가}"
  if [ "$T" = "JEUS" ]; then it_add "$NAME" 수동점검 "애플리케이션 배포 경로가 기본 경로와 분리되어 있는지 확인"
  elif [ -n "$BADR" ]; then it_add "$NAME" 취약 "기본(또는 시스템) 경로 사용 :$BADR"
  else it_add "$NAME" 양호 "별도 경로 사용 :$ALLR"; fi
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-12 ----------------
it_begin WEB-12 중 "웹 서비스 링크 사용 금지"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  case $T in
    APACHE)
      H=`apache_opt_on "$D/conf.txt" FollowSymLinks`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "Options FollowSymLinks 설정 `echo "$H" | wc -l | tr -d ' '`곳"; else it_add "$NAME" 양호 "FollowSymLinks 미사용"; fi ;;
    NGINX)
      H=`cgrep "$D/conf.txt" 'disable_symlinks[ \t]+(on|if_not_owner)'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 양호 "disable_symlinks 설정"; else it_add "$NAME" 취약 "disable_symlinks 미설정(기본값 off - 심볼릭 링크 허용)"; fi ;;
    TOMCAT)
      H=`grep -h -i -E 'allowLinking[[:space:]]*=[[:space:]]*"true"' "$D/server.txt" "$D/context.txt" 2>/dev/null`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "allowLinking=true"; else it_add "$NAME" 양호 "allowLinking 미설정(기본 false)"; fi ;;
    JEUS)
      H=`grep -h -i '<aliasing>\|<alias-name>' "$D/jeus-web-dd.xml.txt" 2>/dev/null`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 수동점검 "aliasing 설정 존재 - 불필요 여부 확인"; else it_add "$NAME" 양호 "aliasing 미사용"; fi ;;
    WEBTOB)
      H=`awk 'toupper($0) ~ /^\*ALIAS/{a=1; next} /^\*/{a=0} a' "$D/conf.txt"`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 수동점검 "*ALIAS 설정 존재 - 불필요 여부 확인"; else it_add "$NAME" 양호 "*ALIAS 미사용"; fi ;;
  esac
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-13 ----------------
it_begin WEB-13 상 "웹 서비스 설정 파일 노출 제한"
for d in `inst_list TOMCAT JEUS`; do
  load_inst $d
  case $T in
    TOMCAT) FL="$ROOT/conf/server.xml $ROOT/conf/context.xml `ls $ROOT/conf/Catalina/*/*.xml 2>/dev/null`" ;;
    JEUS)   FL=`grep -E '/(domain|jeus-web-dd)\.xml$' "$D/files.txt" | tr '\n' ' '` ;;
  esac
  BAD=""; HASDB=""
  for f_ in $FL; do
    [ -f "$f_" ] || continue
    if strip_xml "$f_" | grep -i -E '<Resource[^>]*password=|<data-source|<datasource|<password>' >/dev/null; then
      HASDB="$HASDB `basename $f_`"; ev "DB 연결 정보 포함 : `pdesc "$f_"`"
      perm_le "`f_perm "$f_"`" 600 || BAD="$BAD `basename $f_`(`f_perm $f_ | sed 's/^0//'`)"
    fi
  done
  if [ -z "$HASDB" ]; then it_add "$NAME" 양호 "설정 파일에 DB 연결 정보 없음"
  elif [ -n "$BAD" ]; then it_add "$NAME" 취약 "DB 연결 정보 포함 파일 권한 600 초과 :$BAD - 불필요 리소스 제거"
  else it_add "$NAME" 양호 "DB 연결 정보 포함 파일 600 이하 :$HASDB - 불필요 리소스 여부 확인"; fi
done
it_end "Tomcat, JEUS (IIS 는 Windows 스크립트)"

# ---------------- WEB-14 ----------------
it_begin WEB-14 상 "웹 서비스 경로 내 파일의 접근 통제"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  case $T in
    APACHE|NGINX) FL=`cat "$D/files.txt" 2>/dev/null | head -40` ;;
    TOMCAT) FL="$ROOT/conf/server.xml $ROOT/conf/web.xml $ROOT/conf/tomcat-users.xml $ROOT/conf/context.xml" ;;
    JEUS)   FL=`grep -E '/(domain|accounts|policies)\.xml$' "$D/files.txt" | tr '\n' ' '` ;;
    WEBTOB) FL="$CONF" ;;
  esac
  BAD=""
  for f_ in $FL; do
    [ -f "$f_" ] || continue
    perm_le "`f_perm "$f_"`" 750 || BAD="$BAD $f_(`f_perm $f_ | sed 's/^0//'`)"
  done
  ev "$NAME 점검 파일 수 : `echo $FL | wc -w | tr -d ' '`"
  echo "$BAD" | tr ' ' '\n' | grep -v '^$' | head -20 | sed 's/^/      /' >> "$RPT"
  if [ -n "$BAD" ]; then it_add "$NAME" 취약 "주요 설정 파일 750 초과(일반 사용자 접근 가능) `echo $BAD | wc -w | tr -d ' '`개"
  else it_add "$NAME" 양호 "주요 설정 파일 750 이하"; fi
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-15 ----------------
it_begin WEB-15 상 "웹 서비스의 불필요한 스크립트 매핑 제거"
for d in `inst_list TOMCAT JEUS`; do
  load_inst $d
  case $T in
    TOMCAT)
      MAP=`xml_blocks servlet-mapping < "$D/web.txt" | sed -n 's/.*<servlet-name>[[:space:]]*\([^<[:space:]]*\).*/\1/p' | sort -u | tr '\n' ' '`
      EXTRA=`echo "$MAP" | tr ' ' '\n' | grep -v -x -E 'default|jsp|jspx|' | tr '\n' ' '`
      ev "$NAME conf/web.xml 서블릿 매핑 : $MAP" ;;
    JEUS)
      MAP=`grep -v '^##FILE' "$D/web.xml.txt" "$D/webcommon.xml.txt" 2>/dev/null | xml_blocks servlet-mapping | sed -n 's/.*<servlet-name>[[:space:]]*\([^<[:space:]]*\).*/\1/p' | sort -u | tr '\n' ' '`
      EXTRA=`echo "$MAP" | tr ' ' '\n' | grep -v -x -E 'default|jsp|jspx|' | tr '\n' ' '`
      ev "$NAME 서블릿 매핑 : ${MAP:-없음}" ;;
  esac
  if echo " $EXTRA " | grep -i -E ' (cgi|ssi) ' >/dev/null; then it_add "$NAME" 취약 "불필요 스크립트 매핑(cgi/ssi) :$EXTRA"
  elif [ -n "`echo $EXTRA`" ]; then it_add "$NAME" 수동점검 "기본 외 매핑 :$EXTRA - 필요 여부 확인"
  else it_add "$NAME" 양호 "기본 매핑(default, jsp)만 존재"; fi
done
it_end "Tomcat, JEUS (IIS 는 Windows 스크립트)"

# ---------------- WEB-16 ----------------
it_begin WEB-16 중 "웹 서비스 헤더 정보 노출 제한"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  SH=""
  [ -s "$D/headers.txt" ] && SH=`grep -i '^server:' "$D/headers.txt" | sort -u | tr '\n' ' '` && ev "$NAME 실제 응답 Server 헤더 : ${SH:-없음}"
  LEAK=""; echo "$SH" | grep -E '/[0-9]|\(' >/dev/null && LEAK="응답 헤더 버전 노출($SH)"
  case $T in
    APACHE)
      ST=`awk 'tolower($1)=="servertokens"{v=$2} END{print v}' "$D/conf.txt"`
      SS=`awk 'tolower($1)=="serversignature"{v=$2} END{print v}' "$D/conf.txt"`
      ev "ServerTokens=${ST:-미설정(Full)} ServerSignature=${SS:-미설정(On)}"
      case "`echo $ST | tr 'A-Z' 'a-z'`" in prod|productonly) OK_=1 ;; *) OK_=0 ;; esac
      [ "`echo $SS | tr 'A-Z' 'a-z'`" = "off" ] || OK_=0
      if [ $OK_ -eq 1 ] && [ -z "$LEAK" ]; then it_add "$NAME" 양호 "ServerTokens Prod, ServerSignature Off"
      else it_add "$NAME" 취약 "ServerTokens=${ST:-미설정} ServerSignature=${SS:-미설정} $LEAK"; fi ;;
    NGINX)
      H=`cgrep "$D/conf.txt" 'server_tokens[ \t]+off'`
      if [ -n "$H" ] && [ -z "$LEAK" ]; then it_add "$NAME" 양호 "server_tokens off"; else it_add "$NAME" 취약 "server_tokens off 미설정 $LEAK"; fi ;;
    TOMCAT)
      SV=`xml_blocks valve < "$D/server.txt" | grep -i ErrorReportValve | grep -i 'showServerInfo[[:space:]]*=[[:space:]]*"false"'`
      SA=`xml_attr server < "$D/connectors.txt" 2>/dev/null`
      ev "ErrorReportValve showServerInfo=false : `[ -n "$SV" ] && echo 설정 || echo 미설정`, Connector server 속성 : ${SA:-미설정}"
      if [ -n "$SV" ] && [ -z "$LEAK" ]; then it_add "$NAME" 양호 "ErrorReportValve showServerInfo=false"
      else it_add "$NAME" 취약 "에러 페이지 서버 정보 노출(showServerInfo 미설정) $LEAK"; fi ;;
    JEUS)
      H=`grep -h -i 'serverInfo=false' "$D/JEUSMain.xml.txt" "$D/domain.xml.txt" 2>/dev/null`
      if [ -n "$H" ]; then it_add "$NAME" 양호 "jeus.servlet.response.header.serverInfo=false"; else it_add "$NAME" 취약 "serverInfo=false 미설정 $LEAK"; fi ;;
    WEBTOB)
      H=`grep -i 'ServerTokens' "$D/conf.txt"`
      evg "$H"
      if echo "$H" | grep -i -E 'Full|OS|Min|Major' >/dev/null || [ -n "$LEAK" ]; then it_add "$NAME" 취약 "ServerTokens 상세 정보 노출 $LEAK"
      else it_add "$NAME" 양호 "ServerTokens Prod 또는 기본값(off)"; fi ;;
  esac
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-17 ----------------
it_begin WEB-17 중 "웹 서비스 가상 디렉토리 삭제"
for d in `inst_list APACHE NGINX TOMCAT WEBTOB`; do
  load_inst $d
  case $T in
    APACHE) H=`cgrep "$D/conf.txt" '^(alias|aliasmatch|scriptalias)[ \t]'` ;;
    NGINX)  H=`cgrep "$D/conf.txt" '(^|[ \t])alias[ \t]'` ;;
    TOMCAT) H=`{ xml_blocks context < "$D/server.txt"; grep -v '^##FILE' "$D/context.txt" | xml_blocks context; } | grep -i 'path=\|docBase='`
            H="$H`ls -d $ROOT/conf/Catalina/*/*.xml 2>/dev/null | grep -v -E '/(manager|host-manager)\.xml$' | sed 's/^/ /'`" ;;
    WEBTOB) H=`awk 'toupper($0) ~ /^\*ALIAS/{a=1; next} /^\*/{a=0} a' "$D/conf.txt"` ;;
  esac
  evg "$H" 20
  N_=`echo "$H" | grep -c .`
  if [ "$N_" -gt 0 ]; then it_add "$NAME" 수동점검 "가상 디렉터리(Alias/Context) ${N_}건 - 불필요 여부 확인"; else it_add "$NAME" 양호 "가상 디렉터리 없음"; fi
done
it_end "Apache, Tomcat, Nginx, WebtoB"

# ---------------- WEB-18 ----------------
it_begin WEB-18 상 "웹 서비스 WebDAV 비활성화"
for d in `inst_list APACHE NGINX WEBTOB`; do
  load_inst $d
  case $T in
    APACHE)
      H=`cgrep "$D/conf.txt" '^dav[ \t]+on'`; M=`grep -E 'dav_module|dav_fs_module' "$D/modules.txt" | awk '{print $1}' | tr '\n' ' '`
      evg "$H"; ev "WebDAV 모듈 : ${M:-미적재}"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "Dav On 설정"; else it_add "$NAME" 양호 "WebDAV 미사용${M:+ (모듈 적재됨: $M- 미사용 시 제거 권고)}"; fi ;;
    NGINX)
      H=`cgrep "$D/conf.txt" '(dav_methods[ \t]+[a-z]|dav_ext_methods)' | grep -v -i 'dav_methods[[:space:]]*off'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "dav_methods 설정"; else it_add "$NAME" 양호 "WebDAV 미사용"; fi ;;
    WEBTOB)
      H=`grep -i 'Method' "$D/conf.txt" | grep -i -E 'PUT|DELETE|PROPFIND|MKCOL|COPY|MOVE'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "WebDAV 메소드 허용"; else it_add "$NAME" 양호 "WebDAV 메소드 미허용"; fi ;;
  esac
done
it_end "Apache, Nginx, WebtoB (IIS 는 Windows 스크립트)"

# ---------------- WEB-19 ----------------
it_begin WEB-19 중 "웹 서비스 SSI(Server Side Includes) 사용 제한"
for d in `inst_list APACHE NGINX TOMCAT WEBTOB`; do
  load_inst $d
  case $T in
    APACHE)
      H=`apache_opt_on "$D/conf.txt" Includes; apache_opt_on "$D/conf.txt" IncludesNOEXEC`
      F_=`cgrep "$D/conf.txt" '^(addoutputfilter|addtype|addhandler).*(includes|server-parsed)'`
      evg "$H"; [ -n "$F_" ] && ev "[참고] SSI 필터/핸들러 설정 (Options Includes 없으면 미동작) :" && evg "$F_"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "Options Includes 설정"; else it_add "$NAME" 양호 "Options Includes 미사용"; fi ;;
    NGINX)
      H=`cgrep "$D/conf.txt" '(^|[ \t])ssi[ \t]+on'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "ssi on 설정"; else it_add "$NAME" 양호 "SSI 미사용"; fi ;;
    TOMCAT)
      H=`{ xml_blocks servlet-mapping < "$D/web.txt"; xml_blocks filter-mapping < "$D/web.txt"; grep -v '^##FILE' "$D/appweb.txt" | xml_blocks servlet-mapping; } | grep -i -E 'ssi(servlet|filter)?<|>ssi<'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "SSI 서블릿/필터 매핑 활성화"; else it_add "$NAME" 양호 "SSI 미사용(기본)"; fi ;;
    WEBTOB)
      H=`grep -i -E 'SVRTYPE[[:space:]]*=[[:space:]]*SSI' "$D/conf.txt"`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 취약 "SSI 서버 설정 존재"; else it_add "$NAME" 양호 "SSI 미사용"; fi ;;
  esac
done
it_end "Apache, Nginx, WebtoB (IIS 는 Windows 스크립트)"

# ---------------- WEB-20 ----------------
it_begin WEB-20 상 "SSL/TLS 활성화"
for d in `inst_list APACHE NGINX WEBTOB TOMCAT`; do
  load_inst $d
  case $T in
    APACHE)
      M=`grep ssl_module "$D/modules.txt"`; H=`cgrep "$D/conf.txt" '^sslengine[ \t]+on'`
      P=`cgrep "$D/conf.txt" '^sslprotocol[ \t]'`
      evg "$H"; evg "$P"
      if [ -n "$M" ] && [ -n "$H" ]; then
        if echo "$P" | grep -i -E '(^|[ :])\+?(SSLv3|TLSv1|TLSv1\.1)( |$)|[[:space:]]all' | grep -v -i -E -- '-SSLv3.*-TLSv1([^.]|$)' >/dev/null; then
          it_add "$NAME" 양호 "SSL/TLS 활성화 (SSLProtocol 에 구버전 허용 여부 확인 : `echo $P | head -1`)"
        else it_add "$NAME" 양호 "SSLEngine on"; fi
      else it_add "$NAME" 취약 "SSL/TLS 미설정 (ssl_module `[ -n "$M" ] && echo 적재 || echo 미적재`)"; fi ;;
    NGINX)
      H=`cgrep "$D/conf.txt" '(listen[ \t].*[ \t]ssl([ \t;]|$)|^ssl[ \t]+on)'`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 양호 "listen ... ssl 설정"; else it_add "$NAME" 취약 "SSL/TLS 미설정"; fi ;;
    WEBTOB)
      H=`grep -i -E 'SSLFLAG[[:space:]]*=[[:space:]]*Y' "$D/conf.txt"`
      evg "$H"
      if [ -n "$H" ]; then it_add "$NAME" 양호 "SSLFLAG = Y"; else it_add "$NAME" 취약 "SSL 미설정"; fi ;;
    TOMCAT)
      H=`grep -i 'SSLEnabled="true"' "$D/connectors.txt" 2>/dev/null`
      ev "[참고] $NAME HTTPS Connector : `[ -n "$H" ] && echo 사용 || echo 미사용` (가이드 대상 아님 - 앞단 웹서버에서 SSL 처리 시 무관)" ;;
  esac
done
it_end "Apache, Nginx, WebtoB (IIS 는 Windows 스크립트)"

# ---------------- WEB-21 ----------------
it_begin WEB-21 중 "HTTP 리디렉션"
for d in `inst_list APACHE NGINX WEBTOB`; do
  load_inst $d
  LV=""
  if [ -s "$D/headers.txt" ]; then
    LV=`awk '/^### http:/{h=1; next} /^### /{h=0} h && tolower($0) ~ /^location: *https:/' "$D/headers.txt" | head -1`
    PL=`grep '^### http:' "$D/headers.txt" | sed 's/^### //' | tr '\n' ' '`
    [ -n "$PL" ] && ev "$NAME 평문 HTTP 포트 : $PL / HTTPS 리디렉션 응답 : ${LV:-없음}"
  fi
  case $T in
    APACHE) H=`cgrep "$D/conf.txt" '^(redirect(match|permanent)?|rewriterule)[ \t].*https://'` ;;
    NGINX)  H=`cgrep "$D/conf.txt" '(return[ \t]+30[1278][ \t]+https://|rewrite[ \t].*https://)'` ;;
    WEBTOB) H=`grep -i 'URLRewrite[[:space:]]*=[[:space:]]*Y' "$D/conf.txt"` ;;
  esac
  evg "$H"
  if [ -n "$H" ] || [ -n "$LV" ]; then it_add "$NAME" 양호 "HTTP -> HTTPS 리디렉션 설정"
  elif [ -s "$D/headers.txt" ] && ! grep '^### http:' "$D/headers.txt" >/dev/null; then it_add "$NAME" 양호 "평문 HTTP 서비스 포트 없음(HTTPS 전용)"
  else it_add "$NAME" 취약 "HTTPS 리디렉션 미설정"; fi
done
it_end "Apache, Nginx, WebtoB (IIS 는 Windows 스크립트)"

# ---------------- WEB-22 ----------------
it_begin WEB-22 하 "에러 페이지 관리"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  case $T in
    APACHE) H=`cgrep "$D/conf.txt" '^errordocument[ \t]'` ;;
    NGINX)  H=`cgrep "$D/conf.txt" 'error_page[ \t]'` ;;
    TOMCAT) H=`grep -h -i '<error-code>\|<exception-type>' "$D/web.txt" "$D/appweb.txt" 2>/dev/null | tr -d ' \t' | sort -u | tr '\n' ' '` ;;
    JEUS)   H=`grep -h -i '<error-code>' "$D/web.xml.txt" "$D/webcommon.xml.txt" 2>/dev/null | tr -d ' \t' | sort -u | tr '\n' ' '` ;;
    WEBTOB) H=`grep -i 'ERRORDOCUMENT' "$D/conf.txt"` ;;
  esac
  evg "$H"
  LEAK=""
  for e_ in "$D"/err_*.html; do
    [ -f "$e_" ] || continue
    grep -i -E 'Apache/[0-9]|nginx/[0-9]|Apache Tomcat/[0-9]|JEUS [0-9]|WebtoB [0-9]|Server at .* Port' "$e_" >/dev/null 2>&1 && LEAK="$LEAK `basename $e_ .html | sed 's/err_/port /'`"
  done
  [ -n "$LEAK" ] && ev "에러 응답에 서버 정보 노출 :$LEAK"
  if [ -n "$LEAK" ]; then it_add "$NAME" 취약 "에러 페이지에 서버 버전 정보 노출 :$LEAK"
  elif [ -n "`echo $H`" ]; then it_add "$NAME" 양호 "에러 페이지 별도 지정"
  else it_add "$NAME" 취약 "에러 페이지 별도 지정 없음"; fi
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-23 ----------------
it_begin WEB-23 중 "LDAP 알고리즘 적절하게 구성"
for d in `inst_list TOMCAT`; do
  load_inst $d
  L=`xml_blocks realm < "$D/server.txt" | grep -i JNDIRealm`
  if [ -z "$L" ]; then it_add "$NAME" 양호 "LDAP(JNDIRealm) 미사용"; continue; fi
  DG=`echo "$L" | xml_attr digest`
  [ -z "$DG" ] && DG=`xml_blocks credentialhandler < "$D/server.txt" | xml_attr algorithm`
  ev "$NAME JNDIRealm digest : ${DG:-미설정}"
  case "`echo $DG | tr 'a-z' 'A-Z'`" in SHA-256|SHA-384|SHA-512|SHA256|SHA512|SHA3-*) it_add "$NAME" 양호 "digest=$DG" ;; *) it_add "$NAME" 취약 "digest=${DG:-미설정} (SHA-256 이상 권고)" ;; esac
done
it_end "Tomcat"

# ---------------- WEB-24 ----------------
it_begin WEB-24 중 "별도의 업로드 경로 사용 및 권한 설정"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  case $T in
    APACHE) RTS=`awk 'tolower($1)=="documentroot"{gsub(/"/,"",$2); print $2}' "$D/conf.txt" | sort -u` ;;
    NGINX)  RTS=`awk '$1=="root"{gsub(/[";]/,"",$2); print $2}' "$D/conf.txt" | sort -u` ;;
    TOMCAT) RTS="$ROOT/webapps" ;;
    JEUS)   RTS="$ROOT/domains" ;;
    WEBTOB) RTS=`grep -i 'DOCROOT' "$D/conf.txt" | sed 's/.*DOCROOT[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/'` ;;
  esac
  UP=""
  for r_ in $RTS; do
    r_=`abspath "$r_" "$ROOT"`; [ -d "$r_" ] || continue
    find "$r_" -type d \( -iname 'upload' -o -iname 'uploads' -o -iname 'upfile' -o -iname 'attach*' -o -iname 'files' \) 2>/dev/null | head -20
  done > "$D/uploads.txt"
  BAD=""
  while read u_; do
    ev "업로드 경로 후보 : `pdesc "$u_"`"
    o_=`f_perm "$u_" | cut -c4`; case "$o_" in 0) ;; *) BAD="$BAD $u_" ;; esac
  done < "$D/uploads.txt"
  if [ -n "$BAD" ]; then it_add "$NAME" 취약 "웹 경로 내 업로드 디렉터리에 일반 사용자 권한 :$BAD"
  elif [ -s "$D/uploads.txt" ]; then it_add "$NAME" 수동점검 "웹 경로 내 업로드 디렉터리 존재 - 별도 경로 분리 및 실행 제한 확인"
  else it_add "$NAME" 수동점검 "웹 경로 내 업로드 디렉터리 미발견 - 애플리케이션 업로드 경로 설정 확인"; fi
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-25 ----------------
it_begin WEB-25 상 "주기적 보안 패치 및 벤더 권고사항 적용"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  it_add "$NAME" 수동점검 "버전 ${VER:-확인불가} - 벤더 최신 보안 패치 버전과 비교 및 패치 정책 수립 여부 확인"
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# ---------------- WEB-26 ----------------
it_begin WEB-26 중 "로그 디렉터리 및 파일 권한 설정"
for d in `inst_list APACHE NGINX TOMCAT JEUS WEBTOB`; do
  load_inst $d
  LD=""
  case $T in
    APACHE)
      for l_ in `awk 'tolower($1)=="errorlog"||tolower($1)=="customlog"||tolower($1)=="transferlog"{gsub(/"/,"",$2); print $2}' "$D/conf.txt" | grep -v '^|' | sort -u`; do
        case "$l_" in *'${'*) l_=`( [ -n "$ENVF" ] && . "$ENVF" >/dev/null 2>&1; eval echo "$l_" )` ;; esac
        l_=`abspath "$l_" "$ROOT"`; LD="$LD `dirname "$l_"`"
      done ;;
    NGINX)
      for l_ in `awk '$1=="error_log"||$1=="access_log"{gsub(/;/,"",$2); print $2}' "$D/conf.txt" | grep -v -E '^(off|syslog:|stderr)' | sort -u`; do
        l_=`abspath "$l_" "$ROOT"`; LD="$LD `dirname "$l_"`"
      done
      [ -z "$LD" ] && LD="$ROOT/logs" ;;
    TOMCAT) LD="$ROOT/logs" ;;
    JEUS)   LD=`find "$ROOT/domains" -type d -name logs 2>/dev/null | head -10 | tr '\n' ' '` ;;
    WEBTOB) LD="$ROOT/log" ;;
  esac
  LD=`echo $LD | tr ' ' '\n' | sort -u | tr '\n' ' '`
  BAD=""
  for l_ in $LD; do
    [ -d "$l_" ] || continue
    ev "`pdesc "$l_"`"
    o_=`f_perm "$l_" | cut -c4`; [ "$o_" != "0" ] && BAD="$BAD $l_(디렉터리 o=$o_)"
    nf_=`find "$l_" -type f \( -perm -0004 -o -perm -0002 \) 2>/dev/null | wc -l | tr -d ' '`
    [ "$nf_" -gt 0 ] && BAD="$BAD $l_(일반 사용자 접근 가능 파일 ${nf_}개)"
  done
  if [ -z "$LD" ]; then it_add "$NAME" 수동점검 "로그 경로 확인 불가"
  elif [ -n "$BAD" ]; then it_add "$NAME" 취약 "로그에 일반 사용자 접근 권한 :$BAD"
  else it_add "$NAME" 양호 "로그 디렉터리/파일에 일반 사용자 권한 없음 ($LD)"; fi
done
it_end "Apache, Tomcat, Nginx, JEUS, WebtoB"

# #####################################################################
#  결과 요약
# #####################################################################
TOT=`expr $C_OK + $C_VUL + $C_MAN + $C_NA`
{
  echo "################################################################"
  echo " 점검 결과 요약"
  echo "################################################################"
  echo "  전체 항목 : $TOT"
  echo "  양호      : $C_OK"
  echo "  취약      : $C_VUL"
  echo "  수동점검  : $C_MAN"
  echo "  N/A       : $C_NA"
  echo ""
  echo "  [취약 항목]";    grep ',취약,' "$CSV" | sed 's/^/    /'
  echo ""
  echo "  [수동점검 항목]"; grep ',수동점검,' "$CSV" | sed 's/^/    /'
} >> "$RPT"
echo ""
echo " =========================================================="
echo "  점검 완료 - 전체 $TOT / 양호 $C_OK / 취약 $C_VUL / 수동점검 $C_MAN / N/A $C_NA"
echo "  결과 폴더 : $OUT"
echo " =========================================================="
echo ""
exit 0
