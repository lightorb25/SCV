# =====================================================================
#  SCV 자동 조치 공통 함수 (UNIX/LINUX)
#  FX_MODE : preview(변경 예정만 표시) | apply(백업 후 적용) | rollback(되돌리기)
#  변경 전 내용은 $FX_DIR 에 보관하고 manifest 에 순서대로 기록한다. 되돌리기는 이 기록을 거꾸로 따라간다.
#    F|번호|uid|gid|권한|경로              파일 내용을 바꾸기 전 백업 (files/번호)
#    N|-|경로                              새로 만든 파일
#    C|번호|체크섬|경로                    바꾼 뒤 체크섬 (그 뒤에 다른 변경이 있었는지 확인용)
#    P|전권한|전uid|전gid|후권한|후uid|후gid|경로
#    S|유닛|enabled 상태|active 상태       systemd 유닛
#    U|유닛|enabled 상태|active 상태       켠 systemd 유닛
#    K|서비스|on/off|running/stopped       SysV 서비스
#    A|기능                                authselect 기능 추가
#    H|이름|인자...                        적용·되돌리기 뒤 다시 읽어야 할 데몬
# =====================================================================
FX_ROOT=/var/lib/scv-fix
FX_DIR="$FX_ROOT/$FX_JOB"
FX_M="$FX_DIR/manifest"
FX_T="${TMPDIR:-/tmp}/.scvfx.$$"
FX_OS=`uname -s`

( umask 077; mkdir "$FX_T" ) || { echo "[오류] 임시 폴더를 만들 수 없습니다"; exit 1; }
trap 'rm -rf "$FX_T"; [ -n "$RAW" ] && [ -n "$OUT" ] && rm -rf "$OUT"' 0
trap 'exit 130' 1 2 15
: > "$FX_T/marks"

fx_have() { command -v "$1" >/dev/null 2>&1; }
fx_mark() { echo "$1" >> "$FX_T/marks"; }
fx_say()  { echo "  $*"; }
fx_note() { echo "  [참고] $*"; }
fx_skip() { echo "  [수동 조치 필요] $*"; echo "$*" >> "$FX_T/skip"; fx_mark S; }
fx_err()  { echo "  [실패] $*"; echo "$*" >> "$FX_T/err"; fx_mark E; }
fx_on()   { [ "$FX_MODE" = "apply" ]; }
fx_rec()  { echo "$1" >> "$FX_M"; }
fx_sum()  { cksum < "$1" | awk '{print $1"-"$2}'; }

# 8진수 권한 4자리 / uid / gid (링크는 대상 기준)
fx_perm() {
  ls -lnLd "$1" 2>/dev/null | awk '{
    m=$1; s=0; u=0; g=0; o=0
    if (substr(m,2,1)=="r") u+=4; if (substr(m,3,1)=="w") u+=2
    c=substr(m,4,1); if (c=="x"||c=="s") u+=1; if (c=="s"||c=="S") s+=4
    if (substr(m,5,1)=="r") g+=4; if (substr(m,6,1)=="w") g+=2
    c=substr(m,7,1); if (c=="x"||c=="s") g+=1; if (c=="s"||c=="S"||c=="l") s+=2
    if (substr(m,8,1)=="r") o+=4; if (substr(m,9,1)=="w") o+=2
    c=substr(m,10,1); if (c=="x"||c=="t") o+=1; if (c=="t"||c=="T") s+=1
    printf "%d%d%d%d\n", s,u,g,o }'
}
fx_uid() { ls -lnLd "$1" 2>/dev/null | awk '{print $3}'; }
fx_gid() { ls -lnLd "$1" 2>/dev/null | awk '{print $4}'; }
# 권한 $1 에서 기준 $2 에 없는 비트를 뺀 값 (권한을 넓히지 않음)
fx_and() {
  awk -v p="$1" -v m="$2" 'BEGIN{
    while (length(p)<4) p="0" p; while (length(m)<4) m="0" m
    r=""
    for (i=1;i<=4;i++) { a=substr(p,i,1)+0; b=substr(m,i,1)+0; v=0
      for (k=4;k>=1;k=k/2) { x=(a>=k); y=(b>=k); if (x) a-=k; if (y) b-=k; if (x && y) v+=k }
      r=r v }
    print r }'
}
fx_path_ok() {
  case "$1" in *'|'*|*'
'*) fx_skip "이름에 특수문자가 있어 건너뜀: $1"; return 1 ;; esac
  return 0
}

# 컨테이너(docker·containerd·podman) 데이터면 0. 소유자를 바꾸면 컨테이너가 자기 파일을 쓰지 못한다.
# 저장 위치는 바꿀 수 있어 폴더 이름으로 찾는다. /etc 는 설정 파일이라 제외하지 않는다.
fx_container() {
  case "$1" in /etc/*) return 1 ;; esac
  ct_="$1"; [ -d "$1" ] || ct_=`dirname "$1"`
  ct_="$ct_
`cd "$ct_" 2>/dev/null && pwd -P`"
  echo "$ct_" | grep -i -E 'docker|containerd|podman|/containers/storage(/|$)' >/dev/null
}

# 권한·소유자 변경 : $1=파일 $2=새 권한 $3=새 uid $4=새 gid
fx_setattr() {
  fx_path_ok "$1" || return 1
  a_p=`fx_perm "$1"`; a_u=`fx_uid "$1"`; a_g=`fx_gid "$1"`
  [ -n "$a_p" ] || return 1
  n_p="${2:-$a_p}"; n_u="${3:-$a_u}"; n_g="${4:-$a_g}"
  [ "$a_p:$a_u:$a_g" = "$n_p:$n_u:$n_g" ] && return 0
  if fx_container "$1"; then fx_skip "컨테이너 데이터 경로라 그대로 둠: $1"; return 1; fi
  fx_say "$1 : 권한 ${a_p#0} → ${n_p#0}`[ "$a_u:$a_g" = "$n_u:$n_g" ] || echo ", 소유자(uid:gid) $a_u:$a_g → $n_u:$n_g"`"
  if fx_on; then
    fx_rec "P|$a_p|$a_u|$a_g|$n_p|$n_u|$n_g|$1"
    if [ "$a_u:$a_g" != "$n_u:$n_g" ]; then chown "$n_u:$n_g" "$1" || { fx_err "소유자 변경 실패: $1"; return 1; }; fi
    chmod "$n_p" "$1" || { fx_err "권한 변경 실패: $1"; return 1; }
  fi
  fx_mark C
}
# 권한을 기준 이하로 : $1=파일 $2=최대 권한
fx_limit() { [ -e "$1" ] && fx_setattr "$1" "`fx_and "\`fx_perm "$1"\`" "$2"`"; }
# 권한 기준 + 소유자 : $1=파일 $2=최대 권한 $3=허용 소유자(공백 구분, 첫 번째로 변경)
fx_limit_own() {
  [ -e "$1" ] || return 0
  o_=`ls -lLd "$1" | awk '{print $3}'`; nu_=""
  case " $3 " in *" $o_ "*) ;; *) nu_=`id -u "\`echo $3 | awk '{print $1}'\`"` ;; esac
  fx_setattr "$1" "`fx_and "\`fx_perm "$1"\`" "$2"`" "$nu_"
}

# 최소 설치 서버에는 cmp·diff 가 없을 수 있다
fx_same() { [ "`fx_sum "$1"`" = "`fx_sum "$2"`" ]; }
fx_diff() {
  if fx_have diff; then diff "$1" "$2" 2>/dev/null | grep '^[<>]' | sed -e 's/^</    -/' -e 's/^>/    +/'
  else
    awk 'NR==FNR { n[$0]++; next } n[$0]>0 { n[$0]--; next } { print "    - " $0 }' "$2" "$1"
    awk 'NR==FNR { n[$0]++; next } n[$0]>0 { n[$0]--; next } { print "    + " $0 }' "$1" "$2"
  fi
}
# 파일 내용 바꾸기 : $1=파일 $2=새 내용이 든 임시 파일
fx_put() {
  fx_path_ok "$1" || return 1
  if [ -f "$1" ]; then
    fx_same "$1" "$2" && return 0
    fx_say "$1 변경:"
    fx_diff "$1" "$2" | head -40
  else
    fx_say "$1 새로 만듦:"
    sed 's/^/    + /' "$2" | head -40
  fi
  if fx_on; then
    n_=`grep -c '^[FN]|' "$FX_M" 2>/dev/null`; n_=`expr ${n_:-0} + 1`
    if [ -f "$1" ]; then
      cp "$1" "$FX_DIR/files/$n_" && fx_same "$1" "$FX_DIR/files/$n_" || { fx_err "백업 실패로 변경하지 않음: $1"; return 1; }
      fx_rec "F|$n_|`fx_uid "$1"`|`fx_gid "$1"`|`fx_perm "$1"`|$1"
    else
      fx_rec "N|$n_|$1"
      ( umask 022; : > "$1" ) || { fx_err "파일을 만들 수 없음: $1"; return 1; }
    fi
    # cat 으로 덮어써서 inode·소유자·권한·SELinux 컨텍스트·심볼릭 링크를 유지한다
    cat "$2" > "$1" || { fx_err "쓰기 실패: $1"; return 1; }
    fx_rec "C|$n_|`fx_sum "$1"`|$1"
  fi
  fx_mark C
}
# awk 로 고치기 : $1=파일, 나머지=awk 인자
fx_awk() {
  f_="$1"; shift
  [ -f "$f_" ] || return 1
  awk "$@" "$f_" > "$FX_T/new" || { fx_err "편집 실패: $f_"; return 1; }
  fx_put "$f_" "$FX_T/new"
}
# 설정 값 지정 : $1=파일 $2=키 $3=값 $4=구분자. 이미 있는 줄은 모두 바꾸고 없으면 끝에 추가
fx_kv() {
  fx_awk "$1" -v k="$2" -v v="$3" -v s="$4" '
    { l=$0; sub(/^[ \t]+/,"",l); split(l,a,/[ \t=]+/)
      if (l !~ /^#/ && tolower(a[1])==tolower(k)) { print k s v; f=1; next } print }
    END { if (!f) print k s v }'
}

# ---- 서비스 ----
fx_unit_known() { fx_have systemctl && systemctl cat "$1" >/dev/null 2>&1; }
fx_svc_off() {
  for u_ in "$@"; do
    if fx_unit_known "$u_"; then
      en_=`systemctl is-enabled "$u_" 2>/dev/null`; ac_=`systemctl is-active "$u_" 2>/dev/null`
      case "$en_:$ac_" in enabled:*|enabled-runtime:*|*:active) ;; *) continue ;; esac
      fx_say "서비스 $u_ 중지·자동 시작 해제 (현재 $ac_/$en_)"
      if fx_on; then
        fx_rec "S|$u_|$en_|$ac_"
        systemctl stop "$u_" >/dev/null 2>&1 || fx_err "$u_ 중지 실패"
        [ "$en_" = "enabled" ] && systemctl disable "$u_" >/dev/null 2>&1
      fi
      fx_mark C
    elif ! fx_have systemctl && fx_have chkconfig; then
      s_=`echo "$u_" | sed 's/\.[a-z]*$//'`
      [ -x "/etc/init.d/$s_" ] || continue
      on_=off; chkconfig "$s_" >/dev/null 2>&1 && on_=on
      run_=stopped; service "$s_" status >/dev/null 2>&1 && run_=running
      [ "$on_:$run_" = "off:stopped" ] && continue
      fx_say "서비스 $s_ 중지·자동 시작 해제 (현재 $run_/$on_)"
      if fx_on; then
        fx_rec "K|$s_|$on_|$run_"
        service "$s_" stop >/dev/null 2>&1 || fx_err "$s_ 중지 실패"
        chkconfig "$s_" off
      fi
      fx_mark C
    fi
  done
}
# 서비스 켜기·자동 시작 등록 : $1=유닛
fx_svc_on() {
  en_=`systemctl is-enabled "$1" 2>/dev/null`; ac_=`systemctl is-active "$1" 2>/dev/null`
  [ "$en_:$ac_" = "enabled:active" ] && return 0
  fx_say "서비스 $1 시작·자동 시작 등록 (현재 $ac_/$en_)"
  if fx_on; then
    fx_rec "U|$1|$en_|$ac_"
    [ "$en_" = "enabled" ] || systemctl enable "$1" >/dev/null 2>&1
    systemctl start "$1" || fx_err "$1 시작 실패"
  fi
  fx_mark C
}
# 서비스 다시 읽기 : $1=reload|restart $2...=유닛 후보
fx_svc_do() {
  act_="$1"; shift
  for u_ in "$@"; do
    if fx_have systemctl && [ -d /run/systemd/system ]; then
      systemctl is-active "$u_" >/dev/null 2>&1 && { systemctl "$act_" "$u_"; return $?; }
    elif [ -x "/etc/init.d/$u_" ]; then
      service "$u_" status >/dev/null 2>&1 && { service "$u_" "$act_" >/dev/null; return $?; }
    fi
  done
  return 0
}
# inetd/xinetd/systemd 네트워크 서비스 끄기 : $@=서비스 이름
# ---- 사용 여부 : 쓰는 흔적이 있으면 근거를 보여 주고, 점검자가 화면에서 "사용 안 함"으로 확인한 항목만 조치한다
# 미리보기에서는 확인할 수 있게 바뀔 내용까지 보여 주므로 계속 진행(1), 적용에서 확인이 없으면 멈춤(0)
fx_used() {
  fx_mark U; echo "$*" >> "$FX_T/used"
  case " $FX_OKUSE " in *" $FX_CODE "*) fx_say "[사용 안 함 확인됨] $*"; return 1 ;; esac
  fx_say "[사용 흔적] $*"; fx_on
}
fx_used_port() {  # $1=이름 나머지=이 서버의 TCP 포트. 지금 붙어 있는 접속
  un_="$1"; shift
  for up_ in "$@"; do
    uh_=`printf '%04X' "$up_"`
    cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk -v h=":$uh_" '$4=="01" && substr($2,length($2)-4)==h {f=1} END{exit !f}' \
      && { fx_used "$un_ 에 지금 접속이 있습니다 (TCP $up_)"; return $?; }
  done
  return 1
}
fx_used_log() {  # $1=이름 $2=정규식. 압축하지 않은 최근 시스템 로그(파일마다 뒤 20MB)의 접속 기록
  for ul_ in /var/log/messages /var/log/messages[-.]* /var/log/secure /var/log/secure[-.]* /var/log/syslog /var/log/syslog.1 /var/log/auth.log /var/log/auth.log.1 /var/log/daemon.log /var/log/daemon.log.1 /var/log/xinetd.log; do
    [ -f "$ul_" ] || continue
    case "$ul_" in *.gz|*.xz|*.bz2) continue ;; esac
    um_=`tail -c 20000000 "$ul_" 2>/dev/null | grep -a -E "$2" | tail -1 | cut -c1-160`
    [ -n "$um_" ] && { fx_used "$1 접속 기록이 있습니다 ($ul_: $um_)"; return $?; }
  done
  return 1
}
fx_used_files() {  # $1=이름 나머지=폴더. 안에 파일이 있으면 쓰는 것으로 본다
  un_="$1"; shift
  for ud_ in "$@"; do
    [ -d "$ud_" ] || continue
    um_=`find "$ud_/" -type f 2>/dev/null | head -1`
    [ -n "$um_" ] && { fx_used "$un_ 폴더에 파일이 있습니다 ($um_)"; return $?; }
  done
  return 1
}
fx_conf_own() {  # 설정 파일을 패키지 기본값에서 고쳤는지 (패키지 파일이 아니면 직접 만든 것으로 본다)
  [ -f "$1" ] && grep -v -E '^[[:space:]]*(#|$)' "$1" >/dev/null || return 1
  if fx_have rpm && rpm -qf "$1" >/dev/null 2>&1; then rpm -Vf "$1" 2>/dev/null | grep -E "^..5.*[[:space:]]$1\$" >/dev/null; return $?; fi
  if fx_have dpkg-query; then
    cs_=`dpkg-query -W -f='${Conffiles}\n' 2>/dev/null | awk -v f="$1" '$1==f {print $2; exit}'`
    [ -n "$cs_" ] && { [ "`md5sum < "$1" | awk '{print $1}'`" != "$cs_" ]; return $?; }
  fi
  return 0
}
fx_inet_off() {
  for n_ in "$@"; do
    if [ -f /etc/inetd.conf ] && grep -E "^[[:space:]]*${n_}[[:space:]/]" /etc/inetd.conf >/dev/null 2>&1; then
      fx_awk /etc/inetd.conf -v n="$n_" '{ l=$0; sub(/^[ \t]+/,"",l); split(l,a,/[ \t\/]/); if (a[1]==n) print "#SCV " $0; else print }'
    fi
    for x_ in /etc/xinetd.d/*; do
      [ -f "$x_" ] && grep -E "^[[:space:]]*service[[:space:]]+${n_}([[:space:]]|$)" "$x_" >/dev/null 2>&1 || continue
      grep -i -E '^[[:space:]]*disable[[:space:]]*=[[:space:]]*yes' "$x_" >/dev/null 2>&1 && continue
      fx_awk "$x_" '/^[ \t]*disable[ \t]*=/ { next } { print } /^[ \t]*\{/ { print "\tdisable\t\t= yes" }'
    done
    fx_svc_off "$n_.socket" "$n_.service" "${n_}d.service"
  done
  fx_reload inetd
}
fx_sshd_bin() {
  for p_ in "`command -v sshd 2>/dev/null`" /usr/sbin/sshd /usr/local/sbin/sshd; do
    [ -n "$p_" ] && [ -x "$p_" ] && echo "$p_" && return
  done
}
fx_apache() {  # $1=BIN $2=ROOT $3=CONF $4=ENVF 나머지=httpd 인자
  b_="$1"; r_="$2"; c_="$3"; e_="$4"; shift 4
  ( [ -n "$e_" ] && [ -f "$e_" ] && . "$e_" >/dev/null 2>&1; "$b_" ${r_:+-d "$r_"} ${c_:+-f "$c_"} "$@" ) 2>&1
}
fx_nginx() {  # $1=BIN $2=ROOT $3=CONF 나머지=nginx 인자
  b_="$1"; r_="$2"; c_="$3"; shift 3
  "$b_" -c "$c_" ${r_:+-p "$r_"} "$@" 2>&1
}
# 데몬 다시 읽기 : H 기록 한 줄 (이름|인자...)
fx_hook_run() {
  h_n=`echo "$1" | cut -d'|' -f1`; h_1=`echo "$1" | cut -d'|' -f2`; h_2=`echo "$1" | cut -d'|' -f3`
  h_3=`echo "$1" | cut -d'|' -f4`; h_4=`echo "$1" | cut -d'|' -f5`
  case "$h_n" in
    sshd) b_=`fx_sshd_bin`; [ -n "$b_" ] && "$b_" -t && fx_svc_do reload sshd ssh ;;
    rsyslog) fx_svc_do restart rsyslog ;;
    vsftpd) fx_svc_do restart vsftpd ;;
    proftpd) proftpd -t >/dev/null 2>&1 && fx_svc_do reload proftpd ;;
    samba) { ! fx_have testparm || testparm -s >/dev/null 2>&1; } && { ! ps -e | grep -w smbd >/dev/null || smbcontrol all reload-config >/dev/null 2>&1; } ;;
    sendmail) fx_svc_do restart sendmail ;;
    ntp) fx_svc_do restart chronyd chrony ntpd ntp systemd-timesyncd ;;
    inetd) fx_svc_do reload xinetd inetd openbsd-inetd inetutils-inetd ;;
    apache) fx_apache "$h_1" "$h_2" "$h_3" "$h_4" -t >/dev/null && fx_apache "$h_1" "$h_2" "$h_3" "$h_4" -k graceful >/dev/null ;;
    nginx) fx_nginx "$h_1" "$h_2" "$h_3" -t >/dev/null && fx_nginx "$h_1" "$h_2" "$h_3" -s reload >/dev/null ;;
    *) return 1 ;;
  esac
}
# 적용 뒤 데몬 다시 읽기 (실패하면 이 항목의 변경을 되돌림)
fx_reload() {
  fx_on || return 0
  [ "`sed -n '$=' "$FX_M" 2>/dev/null`" != "$FX_L0" ] || return 0
  fx_rec "H|$1"
  if fx_hook_run "$1"; then fx_say "설정 다시 읽기 완료 (`echo "$1" | cut -d'|' -f1`)"
  else fx_err "설정 검사 또는 다시 읽기 실패 - 이 항목의 변경을 원래대로 되돌립니다"; fx_undo "${FX_L0:-0}"; fi
}

# ---- 되돌리기 : manifest 의 $1 줄 이후를 거꾸로 ----
fx_left() { bad_=1; echo "$ln_" >> "$FX_T/left"; }
fx_undo() {
  l0_="$1"; bad_=0
  [ -f "$FX_M" ] || return 1
  sed "1,${l0_}d" "$FX_M" > "$FX_T/undo.src"
  [ "$l0_" = "0" ] && cp "$FX_M" "$FX_T/undo.src"
  awk '{l[NR]=$0} END{for(i=NR;i>0;i--) print l[i]}' "$FX_T/undo.src" > "$FX_T/undo.lst"
  : > "$FX_T/hooks"; : > "$FX_T/conflict"; : > "$FX_T/left"
  while IFS= read -r ln_; do
    ty_=`echo "$ln_" | cut -d'|' -f1`
    case "$ty_" in
      C) n_=`echo "$ln_" | cut -d'|' -f2`; s_=`echo "$ln_" | cut -d'|' -f3`; p_=`echo "$ln_" | cut -d'|' -f4-`
         if [ -f "$p_" ] && [ "`fx_sum "$p_"`" != "$s_" ]; then
           echo "$n_" >> "$FX_T/conflict"; fx_left
           fx_say "[충돌] $p_ : 조치 뒤에 다른 변경이 있어 되돌리지 않음 (원본 백업: $FX_DIR/files/$n_)"
         fi ;;
      F) n_=`echo "$ln_" | cut -d'|' -f2`; p_=`echo "$ln_" | cut -d'|' -f6-`
         grep -x "$n_" "$FX_T/conflict" >/dev/null && { fx_left; continue; }
         if cat "$FX_DIR/files/$n_" > "$p_"; then
           chown "`echo "$ln_" | cut -d'|' -f3`:`echo "$ln_" | cut -d'|' -f4`" "$p_"; chmod "`echo "$ln_" | cut -d'|' -f5`" "$p_"
           fx_say "복원: $p_"
         else fx_left; fx_say "[실패] $p_ 복원 실패"; fi ;;
      N) n_=`echo "$ln_" | cut -d'|' -f2`; p_=`echo "$ln_" | cut -d'|' -f3-`
         grep -x "$n_" "$FX_T/conflict" >/dev/null && { fx_left; continue; }
         rm -f "$p_"; fx_say "새로 만들었던 파일 삭제: $p_" ;;
      P) p_=`echo "$ln_" | cut -d'|' -f8-`
         [ -e "$p_" ] || { fx_say "없어진 파일이라 건너뜀: $p_"; continue; }
         now_="`fx_perm "$p_"`|`fx_uid "$p_"`|`fx_gid "$p_"`"
         old_=`echo "$ln_" | cut -d'|' -f2-4`; new_=`echo "$ln_" | cut -d'|' -f5-7`
         [ "$now_" = "$old_" ] && continue
         if [ "$now_" != "$new_" ]; then fx_left; fx_say "[충돌] $p_ : 조치 뒤에 권한·소유자가 다시 바뀌어 되돌리지 않음"; continue; fi
         chown "`echo "$old_" | cut -d'|' -f2`:`echo "$old_" | cut -d'|' -f3`" "$p_" && chmod "`echo "$old_" | cut -d'|' -f1`" "$p_" \
           && fx_say "권한 복원: $p_" || { fx_left; fx_say "[실패] $p_ 권한 복원 실패"; } ;;
      S) u_=`echo "$ln_" | cut -d'|' -f2`
         [ "`echo "$ln_" | cut -d'|' -f3`" = "enabled" ] && systemctl enable "$u_" >/dev/null 2>&1
         if [ "`echo "$ln_" | cut -d'|' -f4`" = "active" ]; then systemctl start "$u_" || { fx_left; fx_say "[실패] $u_ 시작 실패"; }; fi
         fx_say "서비스 복원: $u_" ;;
      U) u_=`echo "$ln_" | cut -d'|' -f2`
         [ "`echo "$ln_" | cut -d'|' -f4`" = "active" ] || systemctl stop "$u_" >/dev/null 2>&1
         [ "`echo "$ln_" | cut -d'|' -f3`" = "enabled" ] || systemctl disable "$u_" >/dev/null 2>&1
         fx_say "서비스 복원: $u_" ;;
      K) u_=`echo "$ln_" | cut -d'|' -f2`
         [ "`echo "$ln_" | cut -d'|' -f3`" = "on" ] && chkconfig "$u_" on
         if [ "`echo "$ln_" | cut -d'|' -f4`" = "running" ]; then service "$u_" start >/dev/null || { fx_left; fx_say "[실패] $u_ 시작 실패"; }; fi
         fx_say "서비스 복원: $u_" ;;
      A) u_=`echo "$ln_" | cut -d'|' -f2`
         authselect disable-feature "$u_" >/dev/null && fx_say "authselect 기능 해제: $u_" || { fx_left; fx_say "[실패] authselect $u_"; } ;;
      H) h_=`echo "$ln_" | cut -d'|' -f2-`; grep -F -x -e "$h_" "$FX_T/hooks" >/dev/null || echo "$h_" >> "$FX_T/hooks" ;;
    esac
  done < "$FX_T/undo.lst"
  while IFS= read -r h_; do
    fx_hook_run "$h_" || { bad_=1; fx_say "[실패] 데몬 다시 읽기: `echo "$h_" | cut -d'|' -f1`"; }
  done < "$FX_T/hooks"
  if [ "$l0_" = "0" ]; then : > "$FX_T/keep"; else sed -n "1,${l0_}p" "$FX_M" > "$FX_T/keep"; fi
  [ "$FX_MODE" = "apply" ] && cat "$FX_T/keep" > "$FX_M"
  # 되돌리지 못한 기록만 남긴다. 원인을 없앤 뒤 다시 되돌릴 때 이미 복원한 파일을 충돌로 보지 않게 한다
  if [ "$FX_MODE" = "rollback" ] && [ "$bad_" = "1" ]; then
    awk '{l[NR]=$0} END{for(i=NR;i>0;i--) print l[i]}' "$FX_T/left" > "$FX_T/left2"
    grep '^H|' "$FX_T/undo.src" >> "$FX_T/left2"
    cat "$FX_T/left2" > "$FX_M"
  fi
  return $bad_
}

# ---- 항목 실행 : $1=코드 $2=함수 $3=지원 OS(linux|all) ----
fx_run() {
  : > "$FX_T/marks"; : > "$FX_T/skip"; : > "$FX_T/err"; : > "$FX_T/used"; FX_CODE="$1"
  FX_L0=0; [ -f "$FX_M" ] && FX_L0=`sed -n '$=' "$FX_M"`; FX_L0=${FX_L0:-0}
  echo "@@FX@@ BEGIN $1"
  if [ "$3" = "linux" ] && [ "$FX_OS" != "Linux" ]; then
    fx_skip "$FX_OS 에서는 이 항목의 자동 조치를 지원하지 않습니다"
  else
    hold_=0
    if fx_on; then
      # 바꾸기 전에 미리보기로 한 번 돌려 사용 흔적을 찾는다. 확인받지 않았으면 항목 전체를 건드리지 않는다
      case " $FX_OKUSE " in *" $1 "*) ;; *)
        FX_MODE=preview; $2 >/dev/null 2>&1; FX_MODE=apply
        grep U "$FX_T/marks" >/dev/null && grep C "$FX_T/marks" >/dev/null && hold_=1
        : > "$FX_T/marks"; : > "$FX_T/skip"; : > "$FX_T/err" ;;
      esac
    fi
    if [ $hold_ = 1 ]; then fx_mark U; while IFS= read -r l_; do fx_say "[사용 흔적] $l_"; done < "$FX_T/used"
    else : > "$FX_T/used"; $2 2>&1; fi
  fi
  st_=NOCHANGE; msg_="이미 조치된 상태이거나 바꿀 내용이 없음"
  if grep S "$FX_T/marks" >/dev/null; then st_=SKIP; msg_=`tr '\n' ';' < "$FX_T/skip"`; fi
  if grep C "$FX_T/marks" >/dev/null; then
    n_=`grep -c C "$FX_T/marks"`
    if fx_on; then st_=CHANGED; m2_="${n_}건 변경"; else st_=PLANNED; m2_="${n_}건 변경 예정"; fi
    if [ -s "$FX_T/skip" ]; then msg_="$m2_ / 남은 수동 조치: $msg_"; else msg_="$m2_"; fi
  fi
  if grep U "$FX_T/marks" >/dev/null; then
    use_=`sort -u "$FX_T/used" | tr '\n' ';'`
    if ! fx_on; then [ "$st_" = "PLANNED" ] && { st_=INUSE; msg_="$use_"; }
    else case " $FX_OKUSE " in *" $1 "*) ;; *) st_=INUSE; msg_="사용 중이라 그대로 둠: $use_" ;; esac; fi
  fi
  if grep E "$FX_T/marks" >/dev/null; then st_=FAILED; msg_=`tr '\n' ';' < "$FX_T/err"`; fi
  echo "@@FX@@ RESULT $1 $st_ $msg_"
  echo "@@FX@@ END $1"
}

case "$FX_JOB" in ""|*[!0-9a-zA-Z_-]*) echo "[오류] 작업 번호가 올바르지 않습니다"; exit 1 ;; esac
if [ "`id -u`" != "0" ]; then echo "[오류] root 권한이 필요합니다"; exit 1; fi
if [ "$FX_MODE" = "apply" ]; then
  if [ -e "$FX_M" ]; then echo "[오류] 이미 적용한 작업입니다: $FX_DIR"; exit 1; fi
  if [ -L "$FX_ROOT" ]; then echo "[오류] $FX_ROOT 가 심볼릭 링크입니다"; exit 1; fi
  ( umask 077; mkdir -p "$FX_DIR/files" && : > "$FX_M" ) || { echo "[오류] 백업 폴더를 만들 수 없습니다: $FX_DIR"; exit 1; }
  chmod 700 "$FX_ROOT" "$FX_DIR"
  echo "백업 위치: $FX_DIR"
elif [ "$FX_MODE" = "rollback" ]; then
  echo "@@FX@@ BEGIN ROLLBACK"
  if [ ! -f "$FX_M" ]; then echo "@@FX@@ RESULT ROLLBACK FAILED 백업 기록이 없습니다 ($FX_DIR)"
  elif [ -f "$FX_DIR/rolled_back" ]; then echo "@@FX@@ RESULT ROLLBACK NOCHANGE 이미 되돌린 작업입니다"
  elif fx_undo 0; then
    date > "$FX_DIR/rolled_back"; echo "@@FX@@ RESULT ROLLBACK CHANGED 조치 전 상태로 되돌렸습니다"
  else echo "@@FX@@ RESULT ROLLBACK FAILED 일부를 되돌리지 못했습니다 - 출력에서 [충돌]·[실패] 확인"; fi
  echo "@@FX@@ END ROLLBACK"
  exit 0
fi
