# UNIX/LINUX 서버 점검 항목별 자동 조치
#   #@@ 코드 | 위험도(낮음/중간/높음) | 지원 OS(linux/all) | 영향 설명
#   #@@param 코드 | 이름 | 화면 표시 | 기본값 | 허용 정규식
# 본문은 함수 안에서 실행된다. 점검 팩의 공통 함수(conf_val, sshd_opt, net_svc_on 등)와 lib.sh 의 fx_* 함수를 쓴다.
# 기준값은 "정보시스템 보안 취약점 점검 가이드(UNIX/LINUX 서버) v1.0"의 조치방법을 따른다.
# 가이드대로 하면 장애가 나는 곳은 판단기준(양호)을 만족하는 범위에서 다르게 하고 그 자리에 이유를 적었다.

#@@ COMMON
fx_pam_mod() {  # PAM 모듈 파일이 있는지 (없는 모듈을 지정하면 모든 로그인이 막힌다)
  for x_ in /lib*/security/$1 /usr/lib*/security/$1 /lib/*/security/$1 /usr/lib/*/security/$1; do [ -f "$x_" ] && return 0; done
  return 1
}
fx_authselect() { fx_have authselect && authselect check >/dev/null 2>&1; }
fx_authselect_on() {  # authselect 기능 켜기
  fx_say "authselect enable-feature $1"
  if fx_on; then
    fx_rec "A|$1"
    authselect enable-feature "$1" >/dev/null || { fx_err "authselect 적용 실패"; fx_undo "$FX_L0"; return 1; }
  fi
  fx_mark C
}
# RHEL 계열 주 버전 (그 밖의 OS 는 99)
fx_el() { v_=`sed -n 's/.*release \([0-9]*\).*/\1/p' /etc/redhat-release 2>/dev/null | head -1`; echo "${v_:-99}"; }
fx_nlink() { ls -ld "$1" | awk '{print $2}'; }

#@@ UNIX-01 | 높음 | linux | root 로 직접 SSH 접속할 수 없게 됩니다. root 로 접속하는 백업·클러스터·배치 작업이 있으면 먼저 확인하세요.
if [ -n "$TEL_HIT" ]; then
  [ -f /etc/securetty ] && fx_awk /etc/securetty '/^[ \t]*pts\// { print "#SCV " $0; next } { print }'
  if [ -f /etc/pam.d/login ] && ! grep -E '^[[:space:]]*auth.*pam_securetty' /etc/pam.d/login >/dev/null; then
    if fx_pam_mod pam_securetty.so && [ -f /etc/securetty ]; then
      fx_awk /etc/pam.d/login '!d && /^[ \t]*(auth|@include)/ { print "auth       required     pam_securetty.so"; d=1 } { print }'
    else fx_skip "pam_securetty 를 쓸 수 없는 OS 입니다. Telnet 은 UNIX-49 로 끄세요"; fi
  fi
fi
[ "$SSH_ON" = "1" ] || { [ -n "$TEL_HIT" ] || fx_skip "SSH 서비스가 구동 중이 아님"; return; }
if [ "$FX_CONN" = "ssh" ] && [ "$FX_USER" = "root" ]; then
  fx_skip "이 시스템이 root 계정으로 SSH 접속해 점검하는 서버입니다. 일반 계정 + sudo 자격증명으로 바꾼 뒤 조치하세요"; return
fi
adm_=""
for l_ in `awk -F: -v m="$UID_MIN" '$3>=m && $3<65000 && $1!="nobody" && $7 !~ /(nologin|false|sync)$/ {print $1":"$6}' /etc/passwd | tr ' ' '_'`; do
  u_=`echo "$l_" | cut -d: -f1`; h_=`echo "$l_" | cut -d: -f2`
  if awk -F: -v u="$u_" '$1==u && $2 ~ /^\$/ {f=1} END{exit !f}' /etc/shadow || [ -s "$h_/.ssh/authorized_keys" ]; then adm_="$adm_ $u_"; fi
done
[ -n "$adm_" ] || { fx_skip "root 외에 로그인할 수 있는 일반 계정이 없어 접속이 막힐 수 있습니다. 관리용 계정을 먼저 만드세요"; return; }
fx_note "root 대신 로그인할 수 있는 계정:$adm_"
c_=/etc/ssh/sshd_config
[ -f "$c_" ] || { fx_skip "$c_ 파일이 없음"; return; }
sb_=`fx_sshd_bin`
"$sb_" -t >/dev/null 2>&1 || { fx_skip "현재 sshd 설정 검사(sshd -t)가 실패합니다. 설정을 먼저 바로잡으세요"; return; }
grep -i -E '^[[:space:]]*Match[[:space:]]' "$c_" >/dev/null && fx_note "Match 블록 안에서 PermitRootLogin 을 따로 허용하는지 확인하세요"
# sshd 는 먼저 나온 값을 쓰므로 맨 앞(Include 보다 앞)에 둔다
fx_awk "$c_" '
  BEGIN { print "PermitRootLogin no" }
  { l=$0; sub(/^[ \t]+/,"",l); split(l,a,/[ \t=]+/) }
  tolower(a[1])=="match" { m=1 }
  !m && tolower(a[1])=="permitrootlogin" { if (tolower(a[2])!="no" || NR>1) print "#SCV " $0; next }
  { print }'
fx_reload sshd
if fx_on && [ "`"$sb_" -T 2>/dev/null | awk 'tolower($1)=="permitrootlogin"{print tolower($2)}'`" != "no" ]; then
  fx_note "sshd -T 로 적용 값을 확인하지 못했습니다. 재점검 결과를 확인하세요"
fi

#@@ UNIX-02 | 중간 | linux | 다음 비밀번호 변경부터 새 규칙이 적용되고, root 가 바꿔 줄 때도 규칙을 지켜야 합니다. 사용 기간은 새로 만드는 계정에만 적용됩니다.
#@@param UNIX-02 | PW_MINLEN | 비밀번호 최소 길이 (3종류 이상 조합 기준 8) | 8 | ^([89]|[1-5][0-9])$
#@@param UNIX-02 | PW_MAXDAYS | 비밀번호 최대 사용 기간(일) | 90 | ^([1-9]|[1-8][0-9]|90)$
#@@param UNIX-02 | PW_REMEMBER | 다시 쓸 수 없는 최근 비밀번호 개수 | 4 | ^([4-9]|1[0-9]|2[0-4])$
l_=`grep -h -E '^[[:space:]]*password.*(pam_pwquality|pam_cracklib)' $PAM_FILES 2>/dev/null | head -1`
[ -n "$l_" ] || { fx_skip "비밀번호 복잡도 모듈이 없습니다 (Ubuntu: libpam-pwquality 패키지 설치 필요)"; return; }
# 사전 파일이 없으면 모든 비밀번호가 거부되어 root 도 비밀번호를 바꿀 수 없다
ls /usr/share/cracklib/ /usr/lib*/cracklib_dict* /var/cache/cracklib/ 2>/dev/null | grep '\.pwd' >/dev/null || { fx_skip "비밀번호 사전 파일이 없습니다 (Ubuntu: cracklib-runtime 패키지 설치 필요)"; return; }
as_=0; fx_authselect && as_=1
case "$l_" in
  *pam_cracklib*)
    # RHEL 6 이하: 가이드대로 PAM 줄에 직접 지정한다
    for f_ in $PAM_FILES; do
      fx_awk "$f_" -v ml="$FX_P_PW_MINLEN" '
        /^[ \t]*password.*pam_cracklib/ {
          gsub(/[ \t]+(minlen|[dulo]credit)=[^ \t]+/,""); sub(/[ \t]+$/,"")
          $0=$0 " minlen=" ml " lcredit=-1 ucredit=-1 dcredit=-1 ocredit=-1" } { print }'
    done ;;
  *)
    echo "$l_" | grep -E '(minlen|[dulo]credit|minclass)=' >/dev/null && fx_skip "PAM 줄에 직접 지정한 값이 우선합니다. 함께 확인하세요: $l_"
    for f_ in `grep -l -E '^[[:space:]]*(minlen|[dulo]credit|minclass)[[:space:]]*=' /etc/security/pwquality.conf.d/*.conf 2>/dev/null`; do
      fx_skip "추가 설정 파일이 우선합니다. 함께 확인하세요: $f_"
    done
    q_=/etc/security/pwquality.conf
    [ -f "$q_" ] || { fx_skip "$q_ 파일이 없음"; return; }
    # enforce_for_root 를 설정 파일에서 읽지 못하는 구버전 라이브러리는 PAM 인자로 준다
    er_=0
    for x_ in /lib*/libpwquality.so.1 /usr/lib*/libpwquality.so.1 /usr/lib/*/libpwquality.so.1; do [ -f "$x_" ] && grep enforce_for_root "$x_" >/dev/null 2>&1 && er_=1; done
    awk -v ml="$FX_P_PW_MINLEN" -v er=$er_ '
      function put(k) { if (!(k in done)) { print k " = " v[k]; done[k]=1 } }
      BEGIN { n=split("difok minlen lcredit ucredit dcredit ocredit",o," "); v["difok"]=4; v["minlen"]=ml; for (i=3;i<=n;i++) v[o[i]]=-1 }
      { l=$0; sub(/^[ \t]+/,"",l); split(l,a,/[ \t=]+/)
        if (l ~ /^enforce_for_root/) e=1
        if (l !~ /^#/ && (a[1] in v)) { put(a[1]); next } print }
      END { for (i=1;i<=n;i++) put(o[i]); if (er && !e) print "enforce_for_root" }' "$q_" > "$FX_T/pwq"
    fx_put "$q_" "$FX_T/pwq"
    if [ $er_ -eq 0 ] && [ $as_ -eq 0 ]; then
      for f_ in $PAM_FILES; do fx_awk "$f_" '/^[ \t]*password.*pam_pwquality/ && !/enforce_for_root/ { sub(/[ \t]*$/," enforce_for_root") } { print }'; done
    fi ;;
esac
# 이전 비밀번호 기억
h_=/etc/security/pwhistory.conf; pl_=`grep -h -E '^[[:space:]]*password.*(pam_pwhistory|pam_unix\.so.*remember=)' $PAM_FILES 2>/dev/null | head -1`
if [ -f "$h_" ]; then
  fx_kv "$h_" remember "$FX_P_PW_REMEMBER" " = "; fx_kv "$h_" file /etc/security/opasswd " = "
  grep -E '^[[:space:]]*enforce_for_root' "$h_" >/dev/null || fx_awk "$h_" '{ print } END { print "enforce_for_root" }'
fi
if [ -z "$pl_" ]; then
  ho_="remember=$FX_P_PW_REMEMBER use_authtok enforce_for_root"; [ -f "$h_" ] && ho_="use_authtok"
  if [ $as_ -eq 1 ]; then
    if authselect list-features "`authselect current -r 2>/dev/null | awk '{print $1}'`" 2>/dev/null | grep -x with-pwhistory >/dev/null; then fx_authselect_on with-pwhistory || return
    else fx_skip "이 OS 의 authselect 프로필에는 with-pwhistory 가 없어 이전 비밀번호 기억은 직접 설정하세요"; fi
  elif ! fx_pam_mod pam_pwhistory.so; then fx_skip "pam_pwhistory 모듈이 없습니다"
  else
    for f_ in /etc/pam.d/system-auth /etc/pam.d/password-auth /etc/pam.d/common-password; do
      [ -f "$f_" ] || continue
      # 복잡도 검사 바로 뒤, pam_unix 바로 앞에 넣어야 새 비밀번호를 이어받는다
      if [ "`grep -c -E '^password.*pam_unix\.so' "$f_"`" = "1" ] && grep -E '^password.*pam_unix\.so.*use_authtok' "$f_" >/dev/null; then
        fx_awk "$f_" -v o="$ho_" '/^password.*pam_unix\.so/ { print "password    required      pam_pwhistory.so " o } { print }'
      else fx_skip "$f_ 가 표준 구성이 아니어서 이전 비밀번호 기억은 직접 설정하세요"; fi
    done
  fi
elif [ ! -f "$h_" ]; then
  r_=`echo "$pl_" | sed -n 's/.*remember=\([0-9]*\).*/\1/p'`
  [ "${r_:-0}" -ge "$FX_P_PW_REMEMBER" ] || fx_skip "이전 비밀번호 기억 개수(${r_:-미지정})를 직접 고치세요: $pl_"
fi
cur_=`conf_val /etc/login.defs PASS_MAX_DAYS`
{ [ -n "$cur_" ] && [ "$cur_" -le "$FX_P_PW_MAXDAYS" ]; } 2>/dev/null || fx_kv /etc/login.defs PASS_MAX_DAYS "$FX_P_PW_MAXDAYS" "	"

#@@ UNIX-03 | 높음 | linux | 비밀번호를 여러 번 틀린 계정이 일정 시간 잠깁니다. 비밀번호가 잘못 저장된 배치·연동 계정이 있으면 잠길 수 있습니다.
#@@param UNIX-03 | LOCK_DENY | 잠금까지 허용할 실패 횟수 | 5 | ^([1-9]|10)$
#@@param UNIX-03 | LOCK_SEC | 잠금 시간(초, 비우면 가이드 값: RHEL 7 이하 1800, 그 밖 300) |  | ^([1-9][0-9]{1,5})?$
d_="$FX_P_LOCK_DENY"; s_="$FX_P_LOCK_SEC"
if [ -z "$s_" ]; then if [ "`fx_el`" -le 7 ]; then s_=1800; else s_=300; fi; fi
fl_=/etc/security/faillock.conf
if grep -E '^[[:space:]]*auth.*pam_tally' $PAM_FILES >/dev/null 2>&1; then
  # 이미 pam_tally(2) 를 쓰는 서버: 값만 맞춘다
  for f_ in $PAM_FILES; do
    fx_awk "$f_" -v d="$d_" -v s="$s_" '/^[ \t]*auth.*pam_tally2?\.so/ {
      if (!sub(/deny=[0-9]+/,"deny=" d)) $0=$0 " deny=" d
      if (!sub(/unlock_time=[0-9]+/,"unlock_time=" s)) $0=$0 " unlock_time=" s } { print }'
  done
  return
fi
if grep -E '^[[:space:]]*auth.*pam_faillock' $PAM_FILES >/dev/null 2>&1; then
  # 이미 적용된 모듈: 값만 조정
  if grep -E '^[[:space:]]*auth.*pam_faillock.*deny=' $PAM_FILES >/dev/null 2>&1; then
    if [ -d /etc/authselect ] && [ -L /etc/pam.d/system-auth ]; then fx_skip "authselect 가 관리하는 PAM 파일에 deny 값이 있습니다. 프로필에서 고치세요"; return; fi
    for f_ in $PAM_FILES; do fx_awk "$f_" -v d="$d_" -v s="$s_" '/^[ \t]*auth.*pam_faillock/ { gsub(/deny=[0-9]+/,"deny=" d); gsub(/unlock_time=[0-9]+/,"unlock_time=" s) } { print }'; done
  elif [ -f "$fl_" ]; then
    fx_kv "$fl_" deny "$d_" " = "; fx_kv "$fl_" unlock_time "$s_" " = "
  else fx_skip "faillock 설정 위치를 찾지 못함"; fi
  return
fi
if fx_authselect; then
  [ -f "$fl_" ] || { fx_skip "$fl_ 파일이 없음"; return; }
  fx_kv "$fl_" deny "$d_" " = "; fx_kv "$fl_" unlock_time "$s_" " = "
  grep -E '^[[:space:]]*audit' "$fl_" >/dev/null || fx_awk "$fl_" '{ print } END { print "audit" }'
  fx_authselect_on with-faillock; return
fi
# 가이드의 RHEL 7 예시(pam_tally2) 대신, 같은 기준을 만족하고 RHEL 7·8 에서 모두 지원되는 pam_faillock 을 쓴다
fx_pam_mod pam_faillock.so || { fx_skip "pam_faillock 모듈이 없는 OS 입니다"; return; }
opt_="audit deny=$d_ unlock_time=$s_"
if [ -f /etc/pam.d/system-auth ] && [ -f /etc/pam.d/password-auth ]; then
  # RHEL/CentOS 7 계열: 표준 구성(auth sufficient pam_unix.so)일 때만 고친다
  for f_ in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
    [ "`grep -c -E '^auth[[:space:]]+sufficient[[:space:]]+pam_unix\.so' "$f_"`" = "1" ] && [ "`grep -c -E '^auth.*pam_unix\.so' "$f_"`" = "1" ] \
      && grep -E '^account[[:space:]]+required[[:space:]]+pam_unix\.so' "$f_" >/dev/null || { fx_skip "$f_ 가 표준 구성이 아니어서(AD·LDAP 연동 등) 자동으로 고치지 않습니다"; return; }
  done
  for f_ in /etc/pam.d/system-auth /etc/pam.d/password-auth; do
    fx_awk "$f_" -v o="$opt_" '
      /^auth[ \t]+sufficient[ \t]+pam_unix\.so/ { print "auth        required      pam_faillock.so preauth silent " o; print; print "auth        [default=die] pam_faillock.so authfail " o; next }
      /^account[ \t]+required[ \t]+pam_unix\.so/ && !a { print "account     required      pam_faillock.so"; a=1 }
      { print }'
  done
elif [ -f /etc/pam.d/common-auth ] && [ -f /etc/pam.d/common-account ]; then
  # Debian/Ubuntu: pam_unix 성공 시 건너뛸 줄 수를 1 → 2 로 늘리고 그 뒤에 authfail 을 넣는다
  f_=/etc/pam.d/common-auth
  [ "`grep -v '^[[:space:]]*#' $f_ | grep -c -E '^auth[[:space:]]+\[success=[0-9]'`" = "1" ] && grep -E '^auth[[:space:]]+\[success=1 default=ignore\][[:space:]]+pam_unix\.so' "$f_" >/dev/null \
    || { fx_skip "$f_ 가 표준 구성이 아니어서(AD·LDAP 연동 등) 자동으로 고치지 않습니다"; return; }
  fx_awk "$f_" -v o="$opt_" '
    /^auth[ \t]+\[success=1 default=ignore\][ \t]+pam_unix\.so/ { print "auth	required			pam_faillock.so preauth silent " o; sub(/success=1/,"success=2"); print; print "auth	[default=die]			pam_faillock.so authfail " o; next }
    { print }'
  fx_awk /etc/pam.d/common-account '{ print } END { print "account	required			pam_faillock.so" }'
else fx_skip "PAM 구성 파일을 찾지 못함"; fi

#@@ UNIX-04 | 중간 | linux | 비밀번호 해시를 /etc/shadow 로 옮깁니다. 비밀번호는 그대로입니다.
[ -z "`awk -F: '$2 != "x" && $2 != "*" && $2 != "!" {print $1}' /etc/passwd`" ] && [ -f /etc/shadow ] && return
[ -n "`awk -F: '$2=="" {print $1}' /etc/passwd`" ] && { fx_skip "비밀번호가 비어 있는 계정이 있습니다. 비밀번호를 먼저 지정하세요"; return; }
fx_have pwconv || { fx_skip "pwconv 명령이 없음"; return; }
fx_say "pwconv 실행 (/etc/passwd, /etc/shadow)"
if fx_on; then
  # 원본을 백업 기록에 남기기 위해 같은 내용으로 먼저 등록한 뒤 pwconv 결과로 바꾼다
  cp /etc/passwd "$FX_T/pw0"; [ -f /etc/shadow ] && cp /etc/shadow "$FX_T/sh0"
  pwconv && cp /etc/passwd "$FX_T/pw1" && cp /etc/shadow "$FX_T/sh1"; rc_=$?
  cat "$FX_T/pw0" > /etc/passwd; if [ -f "$FX_T/sh0" ]; then cat "$FX_T/sh0" > /etc/shadow; else rm -f /etc/shadow; fi
  [ $rc_ -eq 0 ] || { fx_err "pwconv 실패"; return; }
  fx_put /etc/shadow "$FX_T/sh1" >/dev/null
  chmod 600 /etc/shadow
  fx_put /etc/passwd "$FX_T/pw1" >/dev/null
else fx_mark C; fi

#@@ UNIX-06 | 높음 | linux | 관리 그룹(wheel)에 속한 사용자만 su 를 쓸 수 있습니다. 일반 계정에서 su 를 쓰는 배치·솔루션이 있으면 먼저 확인하세요.
f_=/etc/pam.d/su
[ -f "$f_" ] || { fx_skip "$f_ 파일이 없음"; return; }
g_=""
for x_ in wheel sudo; do
  if [ -n "`awk -F: -v g="$x_" '$1==g {print $4}' /etc/group`" ]; then g_="$x_"; break; fi
done
[ -n "$g_" ] || { fx_skip "wheel(또는 sudo) 그룹에 등록된 사용자가 없습니다. 관리자 계정을 먼저 등록하세요: usermod -aG wheel <계정>"; return; }
mem_=`awk -F: -v g="$g_" '$1==g {print $4}' /etc/group`
if [ "$FX_BECOME" = "su" ]; then
  case ",$mem_," in *",$FX_USER,"*) ;; *) fx_skip "이 시스템이 점검에 쓰는 계정($FX_USER)이 su 를 쓰는데 $g_ 그룹에 없습니다"; return ;; esac
fi
fx_note "su 를 쓸 수 있는 사용자 ($g_ 그룹): $mem_"
for su_ in /usr/bin/su /bin/su; do
  [ -f "$su_" ] || continue
  # 가이드: 그룹 wheel, 권한 4750
  fx_setattr "$su_" "`fx_and "\`fx_perm "$su_"\`" 4750`" "" "`awk -F: -v g="$g_" '$1==g {print $3; exit}' /etc/group`"; break
done
grep -E '^[[:space:]]*auth.*pam_wheel\.so' "$f_" >/dev/null && return
grep -E '^[[:space:]]*auth[[:space:]]+sufficient[[:space:]]+pam_rootok\.so' "$f_" >/dev/null || { fx_skip "$f_ 에 pam_rootok 설정이 없어 자동으로 고치지 않습니다"; return; }
fx_awk "$f_" -v g="$g_" '{ print } /^[ \t]*auth[ \t]+sufficient[ \t]+pam_rootok\.so/ && !d { print "auth            required        pam_wheel.so use_uid group=" g; d=1 }'

#@@ UNIX-07 | 낮음 | linux | 기본 계정 lp, uucp, nuucp 의 로그인 쉘을 nologin 으로 바꿉니다. 계정과 파일은 지우지 않습니다. 로그인 기록, 실행 중인 프로세스, 예약 작업, SSH 키가 있으면 사용 여부를 확인받습니다.
# 가이드는 계정 삭제(userdel)지만, 패키지가 다시 만들거나 파일 소유자가 없어질 수 있어 로그인만 막는다
nl_=/sbin/nologin; [ -x "$nl_" ] || nl_=/usr/sbin/nologin; [ -x "$nl_" ] || nl_=/bin/false
for u_ in `awk -F: '$1 ~ /^(lp|uucp|nuucp)$/ && $7 !~ /(nologin|false)$/ {print $1}' /etc/passwd`; do
  h_=`awk -F: -v u="$u_" '$1==u {print $6; exit}' /etc/passwd`; w_=""
  if ps -e -o user= 2>/dev/null | awk -v u="$u_" '$1==u {f=1} END{exit !f}'; then w_="실행 중인 프로세스"
  elif [ -s "/var/spool/cron/$u_" ] || [ -s "/var/spool/cron/crontabs/$u_" ]; then w_="예약 작업(cron)"
  elif [ -s "$h_/.ssh/authorized_keys" ]; then w_="SSH 키($h_/.ssh/authorized_keys)"
  elif LC_ALL=C last "$u_" 2>/dev/null | grep "^$u_ " >/dev/null; then w_="로그인 기록"
  elif grep -a -h -E "su(do)?(\[[0-9]+\])?:.*(session opened for user|to) $u_([ (]|\$)" /var/log/secure /var/log/auth.log >/dev/null 2>&1; then w_="su 로 전환한 기록"
  fi
  [ -n "$w_" ] && fx_used "$u_ 계정: $w_ 있음" && continue
  fx_awk /etc/passwd -F: -v OFS=: -v n="$nl_" -v u="$u_" '$1==u { $7=n } { print }'
done

#@@ UNIX-11 | 낮음 | linux | daemon, bin, operator 같은 시스템 계정의 로그인 쉘을 nologin 으로 바꿉니다.
nl_=/sbin/nologin; [ -x "$nl_" ] || nl_=/usr/sbin/nologin; [ -x "$nl_" ] || nl_=/bin/false
fx_awk /etc/passwd -F: -v OFS=: -v n="$nl_" '$1 ~ /^(daemon|bin|sys|adm|listen|nobody|nobody4|noaccess|diag|operator|games|gopher)$/ && $7 !~ /(nologin|false)$/ { $7=n } { print }'

#@@ UNIX-12 | 낮음 | linux | 입력 없이 지정한 시간이 지난 쉘이 자동 종료됩니다. 이후 새로 로그인한 세션부터 적용됩니다.
#@@param UNIX-12 | TMOUT_SEC | 세션 종료 시간(초) | 600 | ^([1-9][0-9]|[1-5][0-9][0-9]|600)$
hit_=0
for f_ in /etc/profile /etc/profile.d/*.sh /etc/bashrc /etc/bash.bashrc /etc/environment /root/.profile /root/.bash_profile /root/.bashrc; do
  [ -f "$f_" ] || continue
  v_=`grep -v '^[[:space:]]*#' "$f_" | grep -E '(^|[[:space:];])TMOUT=[0-9]+' | tail -1 | sed 's/.*TMOUT=\([0-9]*\).*/\1/'`
  [ -n "$v_" ] || continue
  hit_=1
  [ "$v_" -gt 0 ] && [ "$v_" -le "$FX_P_TMOUT_SEC" ] && continue
  fx_awk "$f_" -v t="$FX_P_TMOUT_SEC" '!/^[ \t]*#/ { gsub(/TMOUT=[0-9]+/,"TMOUT=" t) } { print }'
done
[ $hit_ -eq 0 ] && fx_awk /etc/profile -v t="$FX_P_TMOUT_SEC" '{ print } END { print "TMOUT=" t; print "export TMOUT" }'
# csh 는 분 단위
m_=`expr $FX_P_TMOUT_SEC / 60`; [ "$m_" -ge 1 ] || m_=1
hit_=0
for f_ in /etc/csh.login /etc/csh.cshrc; do
  [ -f "$f_" ] && grep -E '^[[:space:]]*set[[:space:]]+autologout[[:space:]]*=' "$f_" >/dev/null || continue
  hit_=1
  fx_awk "$f_" -v m="$m_" '/^[ \t]*set[ \t]+autologout[ \t]*=/ { v=$0; sub(/.*=[ \t]*/,"",v); if (v+0<1 || v+0>10) { print "set autologout=" m; next } } { print }'
done
if [ $hit_ -eq 0 ]; then
  for f_ in /etc/csh.login /etc/csh.cshrc; do [ -f "$f_" ] && { fx_awk "$f_" -v m="$m_" '{ print } END { print "set autologout=" m }'; break; }; done
fi

#@@ UNIX-13 | 낮음 | linux | 다음 비밀번호 변경부터 SHA-512 로 저장됩니다. 기존 해시는 비밀번호를 다시 설정해야 바뀝니다.
pu_=`grep -h -E '^[[:space:]]*password.*pam_unix\.so' $PAM_FILES 2>/dev/null | grep -o -E 'sha512|sha256|yescrypt|blowfish|md5' | head -1`
case "$pu_" in md5) fx_skip "PAM 의 pam_unix 가 md5 로 지정되어 있습니다. PAM 설정을 sha512 로 바꾸세요" ;; esac
case "`conf_val /etc/login.defs ENCRYPT_METHOD | tr 'a-z' 'A-Z'`" in
  SHA512|SHA256|YESCRYPT) ;;
  *) fx_kv /etc/login.defs ENCRYPT_METHOD SHA512 " " ;;
esac
old_=`awk -F: '$2 ~ /^\$1\$/ || ($2 ~ /^[A-Za-z0-9.\/]{13}$/) {print $1}' /etc/shadow 2>/dev/null | tr '\n' ' '`
[ -n "$old_" ] && fx_skip "MD5/DES 해시 계정은 비밀번호를 다시 설정해야 합니다: $old_"

#@@ UNIX-16 | 낮음 | all | /etc/passwd 를 소유자 root, 권한 644 이하로 바꿉니다.
fx_limit_own /etc/passwd 644 "root"

#@@ UNIX-17 | 중간 | linux | 시작 스크립트의 타사용자 쓰기 권한을 없애고 소유자를 root 로 바꿉니다. 업무 계정이 직접 고치는 스크립트가 있으면 먼저 확인하세요.
for d_ in /etc/rc.d/init.d /etc/init.d /etc/rc.d /etc/rc0.d /etc/rc1.d /etc/rc2.d /etc/rc3.d /etc/rc4.d /etc/rc5.d /etc/rc6.d /etc/rcS.d /etc/systemd/system; do
  for f_ in "$d_"/* "$d_"/*/*; do [ -f "$f_" ] && readlink -f "$f_"; done
done | sort -u > "$FX_T/start"
while IFS= read -r f_; do fx_limit_own "$f_" 7775 "root"; done < "$FX_T/start"

#@@ UNIX-18 | 중간 | all | /etc/shadow 를 소유자 root, 권한 400 이하로 바꿉니다. Debian/Ubuntu 에서는 화면 잠금처럼 root 가 아닌 프로그램의 비밀번호 확인이 안 될 수 있습니다.
s_=/etc/shadow; [ "$FX_OS" = "AIX" ] && s_=/etc/security/passwd
fx_limit_own "$s_" 400 "root"

#@@ UNIX-19 | 낮음 | all | /etc/hosts 를 소유자 root, 권한 644 이하로 바꿉니다.
fx_limit_own /etc/hosts 644 "root"

#@@ UNIX-20 | 낮음 | linux | (x)inetd 와 systemd 설정 파일을 소유자 root, 권한 600 이하로 바꿉니다. 일반 사용자는 /etc/systemd 의 설정 내용을 볼 수 없게 됩니다.
for f_ in /etc/inetd.conf /etc/xinetd.conf /etc/xinetd.d/*; do [ -f "$f_" ] && fx_limit_own "$f_" 600 "root"; done
# 가이드의 chmod -R 600 /etc/systemd 를 그대로 쓰면 root 가 아닌 계정으로 도는 systemd-networkd·resolved·timesyncd 가
# 설정을 읽지 못해 네트워크가 끊길 수 있다. 디렉터리와 이 데몬들의 설정은 빼고 적용한다.
if [ -d /etc/systemd ]; then
  find /etc/systemd -type f 2>/dev/null | grep -v -E '^/etc/systemd/(network|user)/|^/etc/systemd/(networkd|resolved|timesyncd|user)\.conf' > "$FX_T/sd"
  while IFS= read -r f_; do fx_limit_own "$f_" 600 "root"; done < "$FX_T/sd"
fi

#@@ UNIX-21 | 낮음 | all | syslog 설정 파일을 소유자 root, 권한 640 이하로 바꿉니다.
for f_ in /etc/syslog.conf /etc/rsyslog.conf /etc/rsyslog.d/*.conf /etc/syslog-ng/syslog-ng.conf; do [ -f "$f_" ] && fx_limit_own "$f_" 640 "root bin sys"; done

#@@ UNIX-22 | 낮음 | all | /etc/services 를 소유자 root, 권한 644 이하로 바꿉니다.
fx_limit_own /etc/services 644 "root bin sys"

#@@ UNIX-23 | 높음 | linux | newgrp, at, traceroute 등에서 SUID/SGID 를 뺍니다. 일반 사용자는 이 명령을 쓰지 못할 수 있습니다.
#@@param UNIX-23 | SUID_CHKPWD | unix_chkpwd 도 조치 (yes 면 root 가 아닌 프로그램의 비밀번호 인증이 실패할 수 있음) | no | ^(yes|no)$
for f_ in /sbin/dump /sbin/restore /sbin/unix_chkpwd /usr/bin/at /usr/bin/lpq /usr/bin/lpq-lpd /usr/bin/lpr /usr/bin/lpr-lpd /usr/bin/lprm /usr/bin/lprm-lpd /usr/bin/newgrp /usr/sbin/lpc /usr/sbin/lpc-lpd /usr/sbin/traceroute /usr/bin/traceroute; do
  [ -f "$f_" ] || continue
  if [ "$f_" = "/sbin/unix_chkpwd" ] && [ "$FX_P_SUID_CHKPWD" != "yes" ]; then
    case "`fx_perm "$f_"`" in 0*|1*) ;; *) fx_skip "unix_chkpwd 는 PAM 인증에 필요해 그대로 둠 (예외 처리 검토)" ;; esac
    continue
  fi
  fx_limit "$f_" 1777
done

#@@ UNIX-24 | 중간 | linux | 홈 디렉터리 환경파일의 그룹·타사용자 쓰기 권한을 없애고, 소유자를 해당 계정으로 바꿉니다.
login_users > "$FX_T/lu"
awk -F: '{print $1":"$6}' /etc/passwd | sort -t: -k2,2 -u > "$FX_T/homes"
while IFS=: read -r u_ h_; do
  [ -n "$h_" ] && [ -d "$h_" ] || continue
  for e_ in .profile .kshrc .cshrc .bashrc .bash_profile .bash_login .login .exrc .netrc; do
    f_="${h_%/}/$e_"
    # 사용자가 만든 링크를 따라가 다른 파일을 바꾸지 않도록 일반 파일만 다룬다
    [ -f "$f_" ] || continue
    [ -L "$f_" ] && { fx_note "심볼릭 링크라 건너뜀: $f_"; continue; }
    o_=`f_owner "$f_"`; nu_=""
    if [ "$o_" != "root" ] && [ "$o_" != "$u_" ]; then
      # 하드 링크로 다른 파일의 소유권을 넘겨받지 못하게, 로그인 계정이 혼자 쓰는 파일만 바꾼다
      if grep "^$u_:" "$FX_T/lu" >/dev/null && [ "`fx_nlink "$f_"`" = "1" ]; then nu_=`id -u "$u_"`
      else fx_skip "소유자 확인 필요: $f_ (소유자 $o_, 계정 $u_)"; fi
    fi
    fx_setattr "$f_" "`fx_and "\`fx_perm "$f_"\`" 7755`" "$nu_"
  done
done < "$FX_T/homes"

#@@ UNIX-27 | 중간 | linux | hosts.equiv 와 .rhosts 를 해당 계정 소유, 권한 600 이하로 바꾸고 '+' 가 든 줄을 막습니다. r 계열 명령으로 무인증 접속하던 연동이 끊깁니다.
awk -F: '{print $1":"$6}' /etc/passwd | sort -t: -k2,2 -u > "$FX_T/homes"; echo "root:/etc/hosts.equiv" >> "$FX_T/homes"
while IFS=: read -r u_ h_; do
  case "$h_" in "") continue ;; /etc/hosts.equiv) f_=$h_ ;; *) f_="${h_%/}/.rhosts" ;; esac
  [ -f "$f_" ] || continue
  [ -L "$f_" ] && { fx_skip "심볼릭 링크라 건너뜀: $f_"; continue; }
  [ "`fx_nlink "$f_"`" = "1" ] || { fx_skip "하드 링크가 있어 건너뜀: $f_"; continue; }
  fx_awk "$f_" '!/^[ \t]*#/ && /\+/ { print "#SCV " $0; next } { print }'
  fx_limit_own "$f_" 600 "$u_ root"
done < "$FX_T/homes"

#@@ UNIX-29 | 낮음 | all | hosts.lpd 를 소유자 root, 권한 600 이하로 바꿉니다.
fx_limit_own /etc/hosts.lpd 600 "root"

#@@ UNIX-30 | 중간 | linux | 새로 만드는 계정·파일의 기본 권한이 022 기준으로 바뀝니다. 그룹 쓰기로 파일을 공유하는 업무가 있으면 먼저 확인하세요.
#@@param UNIX-30 | UMASK_VAL | UMASK 값 | 022 | ^0?[0-7][2367][2367]$
# 077 처럼 이미 더 엄격한 값은 풀지 않는다
case "`conf_val /etc/login.defs UMASK`" in *[2367][2367]) ;; *) fx_kv /etc/login.defs UMASK "$FX_P_UMASK_VAL" "		" ;; esac
hit_=0
for f_ in /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d/*.sh; do
  [ -f "$f_" ] && grep -E '^[^#]*umask[[:space:]]+[0-7]+' "$f_" >/dev/null || continue
  [ "$f_" = "/etc/profile" ] && hit_=1
  # RHEL 의 계정별 002 처럼 022 보다 느슨한 값만 바꾼다
  fx_awk "$f_" -v u="$FX_P_UMASK_VAL" '
    function weak(v,  g,o) { v="000" v; g=substr(v,length(v)-1,1); o=substr(v,length(v),1); return !(g ~ /[2367]/ && o ~ /[2367]/) }
    /^[ \t]*#/ { print; next }
    { out=""; r=$0
      while (match(r,/umask[ \t]+[0-7]+/)) { t=substr(r,RSTART,RLENGTH); v=t; sub(/umask[ \t]+/,"",v)
        out=out substr(r,1,RSTART-1) (weak(v) ? "umask " u : t); r=substr(r,RSTART+RLENGTH) }
      print out r }'
done
[ $hit_ -eq 0 ] && fx_awk /etc/profile -v u="$FX_P_UMASK_VAL" '{ print } END { print "case \"`umask`\" in *[2367][2367]) ;; *) umask " u " ;; esac" }'

#@@ UNIX-31 | 중간 | linux | 홈 디렉터리의 타사용자 쓰기 권한을 없애고 소유자를 해당 계정으로 바꿉니다. 안에 든 파일은 바꾸지 않습니다.
login_users > "$FX_T/lusers"
while IFS=: read -r u_ id_ h_ s_; do
  [ -d "$h_" ] && [ "$h_" != "/" ] || continue
  [ -L "$h_" ] && { fx_note "심볼릭 링크라 건너뜀: $h_"; continue; }
  o_=`f_owner "$h_"`; nu_=""
  if [ "$o_" != "$u_" ]; then
    case "$h_" in
      /bin*|/sbin*|/usr|/usr/*|/lib*|/etc*|/dev*|/proc*|/sys*|/run*|/boot*|/var|/var/log*|/var/spool*|/var/run*|/tmp|/var/tmp|/home|/opt|/srv|/root*|/mnt|/media) fx_skip "시스템 경로를 홈으로 쓰는 계정: $u_ ($h_, 소유자 $o_)" ;;
      *) if [ "`awk -F: -v h="$h_" '$6==h {n++} END{print n+0}' /etc/passwd`" != "1" ]; then fx_skip "여러 계정이 함께 쓰는 홈 디렉터리: $h_ (소유자 $o_, 계정 $u_)"
         elif [ "$o_" = "root" ] && grep -i -E '^[[:space:]]*ChrootDirectory' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf >/dev/null 2>&1; then
           # SFTP chroot 디렉터리는 소유자가 root 여야 접속된다
           fx_skip "SFTP chroot 를 쓰는 서버라 root 소유 홈 디렉터리는 그대로 둠: $h_ (계정 $u_)"
         else nu_="$id_"; fi ;;
    esac
  fi
  fx_setattr "$h_" "`fx_and "\`fx_perm "$h_"\`" 7775`" "$nu_"
done < "$FX_T/lusers"

#@@ UNIX-33 | 낮음 | linux | finger 서비스를 끕니다. 접속 기록이 있으면 사용 여부를 확인받습니다.
fx_used_port finger 79 || fx_used_log finger "START: finger|fingerd\\[" && return
fx_inet_off finger

#@@ UNIX-34 | 중간 | linux | vsftpd·ProFTPD 익명 접속과 Samba 손님(guest) 접속을 막습니다. 익명 FTP 폴더에 파일이 있으면 사용 여부를 확인받습니다.
for c_ in /etc/vsftpd/vsftpd.conf /etc/vsftpd.conf; do
  [ -f "$c_" ] || continue
  [ "`conf_val "$c_" anonymous_enable | tr 'a-z' 'A-Z'`" = "NO" ] && continue
  fx_used_files "익명 FTP" "`conf_val "$c_" anon_root`" "`awk -F: '$1=="ftp"{print $6}' /etc/passwd`" && continue
  [ "`conf_val "$c_" anonymous_enable | tr 'a-z' 'A-Z'`" = "NO" ] || fx_kv "$c_" anonymous_enable NO "="
done
fx_reload vsftpd
if [ -f /etc/samba/smb.conf ]; then
  fx_have smbstatus && smbstatus -S 2>/dev/null | grep -i -E '[[:space:]](nobody|guest)[[:space:]]' >/dev/null && fx_used "Samba 손님 접속이 있습니다 (smbstatus)" && return
  fx_awk /etc/samba/smb.conf '!/^[ \t]*[#;]/ && tolower($0) ~ /^[ \t]*(guest[ \t]+ok|public)[ \t]*=[ \t]*(yes|true|1)[ \t]*$/ { sub(/=.*/,"= no") } { print }'
  fx_reload samba
fi
for c_ in /etc/proftpd.conf /etc/proftpd/proftpd.conf /usr/local/etc/proftpd.conf; do
  grep -i -E '^[[:space:]]*<Anonymous' "$c_" >/dev/null 2>&1 || continue
  proftpd -t >/dev/null 2>&1 || { fx_skip "현재 ProFTPD 설정 검사(proftpd -t)가 실패합니다. 직접 확인하세요 ($c_)"; continue; }
  fx_awk "$c_" 'tolower($0) ~ /^[ \t]*<anonymous/ { a=1 } a && tolower($1) ~ /^(user|useralias)$/ { print "#SCV " $0; next } tolower($0) ~ /^[ \t]*<\/anonymous>/ { a=0 } { print }'
  fx_reload proftpd
done
net_svc_on ftp
[ -n "$HIT" ] && [ -n "`awk -F: '$1=="ftp"||$1=="anonymous"{print $1}' /etc/passwd`" ] && fx_skip "일반 FTP 의 ftp/anonymous 계정은 쓰는 곳이 없는지 확인한 뒤 삭제하세요: userdel ftp"

#@@ UNIX-35 | 중간 | linux | rsh, rlogin, rexec 서비스를 끕니다. 접속 기록이나 hosts.equiv·.rhosts 신뢰 설정이 있으면 사용 여부를 확인받습니다.
fx_used_port "r 계열 서비스" 512 513 514 || fx_used_log "r 계열 서비스" "START: (shell|login|exec|rsh|rlogin|rexec) |(rshd|rlogind|rexecd)\\[" && return
for r_ in /etc/hosts.equiv `awk -F: '$6 ~ /^\// {print $6"/.rhosts"}' /etc/passwd | sort -u`; do
  [ -f "$r_" ] && grep -v -E '^[[:space:]]*(#|$)' "$r_" >/dev/null 2>&1 && fx_used "신뢰 접속이 등록되어 있습니다 ($r_)" && return
done
fx_inet_off shell login exec rsh rlogin rexec

#@@ UNIX-36 | 중간 | linux | cron 관련 파일 권한을 기준 이하로 줄입니다. root 가 아닌 사용자는 crontab·at 명령을 쓸 수 없게 됩니다.
for c_ in /usr/bin/crontab /usr/bin/at; do [ -f "$c_" ] && fx_limit "$c_" 750; done
for f_ in /etc/crontab /etc/cron.allow /etc/cron.deny /etc/at.allow /etc/at.deny /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /var/spool/cron/atjobs/* /var/spool/at/*; do
  [ -f "$f_" ] && [ ! -L "$f_" ] && fx_limit "$f_" 640
done
# 가이드는 cron.daily 등의 파일도 640 이하지만, 실행 권한이 없으면 run-parts 가 logrotate 같은 작업을 건너뛰므로
# 점검 기준과 같이 실행 권한을 남긴 750 으로 한다
for f_ in /etc/cron.hourly/* /etc/cron.daily/* /etc/cron.weekly/* /etc/cron.monthly/*; do
  [ -f "$f_" ] && fx_limit "`readlink -f "$f_"`" 750
done

#@@ UNIX-37 | 낮음 | linux | echo, discard, daytime, chargen 서비스를 끕니다. 접속 기록이 있으면 사용 여부를 확인받습니다.
fx_used_port "echo·discard·daytime·chargen" 7 9 13 19 || fx_used_log "echo·discard·daytime·chargen" "START: (echo|discard|daytime|chargen)" && return
fx_inet_off echo discard daytime chargen

#@@ UNIX-38 | 중간 | linux | NFS 서버를 끕니다. 공유(exports)가 등록되어 있으면 사용 여부를 확인받습니다.
if cat /etc/exports /etc/exports.d/*.exports 2>/dev/null | grep -v -E '^[[:space:]]*(#|$)' > "$FX_T/exp"; then
  fx_used "NFS 공유가 등록되어 있습니다: `awk '{print $1}' "$FX_T/exp" | tr '\n' ' '`" && return
fi
fx_used_port NFS 2049 && return
if fx_unit_known nfs-server.service; then fx_svc_off nfs-server.service; else fx_svc_off nfs.service; fi

#@@ UNIX-40 | 높음 | linux | autofs 를 끕니다. 자동 마운트 설정이 있거나 지금 마운트된 경로가 있으면 사용 여부를 확인받습니다.
# 배포판 기본 줄(/misc, /net, +auto.master, +dir)만 있으면 쓰지 않는 것으로 본다
am_=`cat /etc/auto.master /etc/auto_master /etc/auto.master.d/*.autofs 2>/dev/null | awk '/^[ \t]*(#|$)/ || /^\+/ {next} $1=="/net" && $2=="-hosts" {next} $1=="/misc" && $2=="/etc/auto.misc" {next} {print $1}' | tr '\n' ' '`
[ -n "$am_" ] && fx_used "자동 마운트가 설정되어 있습니다: $am_" && return
if awk '$3=="autofs" && $2 != "/proc/sys/fs/binfmt_misc" && $1 !~ /^systemd/ {print $2}' /proc/mounts > "$FX_T/af"; [ -s "$FX_T/af" ]; then
  while read -r p_; do
    awk -v p="$p_/" 'index($2,p)==1 && $3!="autofs" {f=1} END{exit !f}' /proc/mounts && { fx_used "지금 마운트된 경로가 있습니다: $p_" && touch "$FX_T/af.used"; }
  done < "$FX_T/af"
fi
[ -f "$FX_T/af.used" ] || fx_svc_off autofs.service

#@@ UNIX-41 | 중간 | linux | (x)inetd 에 등록된 불필요한 RPC 서비스(cmsd, ttdbserver, rusersd, walld, sprayd, rstatd 등)를 끕니다. 접속 기록이 있으면 사용 여부를 확인받고, NFS 공유가 있으면 rquotad 는 남깁니다.
fx_used_log "RPC 서비스" "START: (rpc\\.|ttdbserver|rusersd|walld|sprayd|rstatd|cmsd|kcms|cachefsd|rstart)" && return
if ! cat /etc/exports /etc/exports.d/*.exports 2>/dev/null | grep -v -E '^[[:space:]]*(#|$)' >/dev/null; then fx_inet_off rpc.rquotad rquotad
else fx_note "NFS 공유가 있어 rquotad 는 확인하지 않았습니다"; fi
fx_inet_off rpc.cmsd rpc.ttdbserverd ttdbserver sadmind rpc.rusersd rusersd rpc.walld walld rpc.sprayd sprayd rpc.rstatd rstatd rpc.nisd rpc.rexd rexd rpc.pcnfsd rpc.ypupdated kcms_server cachefsd rstart

#@@ UNIX-42 | 높음 | linux | NIS 서비스를 끕니다. NIS 로 계정을 받아 오는 서버는 끄지 않고, 제공하는 서버는 사용 여부를 확인받습니다.
if grep -E '^[[:space:]]*(passwd|shadow|group):.*nis' /etc/nsswitch.conf >/dev/null 2>&1; then
  fx_skip "/etc/nsswitch.conf 가 계정을 NIS 에서 받아 옵니다. 끄면 로그인이 막히므로 로컬·LDAP 계정으로 바꾼 뒤 끄세요"; return
fi
y_=`ls /var/yp/*/passwd.byname* 2>/dev/null | head -1`
[ -n "$y_" ] && fx_used "이 서버가 NIS 계정 정보를 제공합니다 ($y_)" && return
fx_svc_off ypbind.service ypserv.service yppasswdd.service ypxfrd.service

#@@ UNIX-43 | 중간 | linux | tftp, talk 서비스를 끕니다. tftp 폴더에 파일이 있거나 접속 기록이 있으면 사용 여부를 확인받습니다.
fx_used_log talk "START: n?talk" || fx_inet_off talk ntalk
fx_used_files tftp /var/lib/tftpboot /tftpboot /srv/tftp || fx_used_log tftp "START: tftp|tftpd?\\[[0-9]+\\]: .*(RRQ|WRQ|from)" && return
fx_inet_off tftp
fx_svc_off tftp.socket tftp-server.socket tftp.service tftp-server.service tftpd-hpa.service

#@@ UNIX-46 | 낮음 | linux | 일반 사용자가 메일 큐를 처리하지 못하게 sendmail.cf 에 restrictqrun 을 넣고 Sendmail 을 다시 시작합니다.
[ "$SM_ON" = "1" ] || { fx_note "Sendmail 을 쓰지 않는 서버입니다"; return; }
[ -f "$SMCF" ] || { fx_skip "sendmail.cf 를 찾지 못함"; return; }
fx_awk "$SMCF" '/^O[ \t]+PrivacyOptions[ \t]*=/ { f=1; if (tolower($0) !~ /restrictqrun/) { sub(/[ \t,]*$/,""); $0=$0 ($0 ~ /=$/ ? "" : ",") "restrictqrun" } } { print } END { if (!f) print "O PrivacyOptions=authwarnings,novrfy,noexpn,restrictqrun" }'
[ -f /etc/mail/sendmail.mc ] && fx_note "sendmail.mc 로 설정을 다시 만들면 사라집니다. confPRIVACY_FLAGS 에도 restrictqrun 을 넣으세요"
fx_reload sendmail

#@@ UNIX-49 | 중간 | linux | Telnet 서비스를 끕니다. SSH 가 구동 중이고 Telnet 접속 기록이 없을 때만 조치합니다. FTP 가 떠 있으면 사용 여부를 확인받습니다.
[ "$SSH_ON" = "1" ] || { fx_skip "SSH 가 구동 중이 아니어서 Telnet 을 끄면 원격 접속이 막힙니다"; return; }
fx_used_port Telnet 23 || fx_used_log Telnet "START: telnet|telnetd\\[|Started Telnet Server \\(" || { fx_inet_off telnet; fx_svc_off telnet.socket; }
net_svc_on ftp
if [ -n "$HIT" ] || proc_on '(^|/)(vsftpd|proftpd|in\.ftpd)( |$)'; then
  fx_used "FTP 서비스가 떠 있습니다. 파일을 주고받는 업무가 있는지 확인하세요 (쓰면 SFTP·FTPS 로 전환 검토)" || { fx_inet_off ftp; fx_svc_off vsftpd.service proftpd.service; }
fi

#@@ UNIX-50 | 높음 | linux | 쓰지 않는 SNMP 서비스를 끕니다. 설정을 기본값에서 고쳤으면 모니터링(NMS)에 쓰는지 확인받습니다.
us_=1
if fx_conf_own /etc/snmp/snmpd.conf || ls /etc/snmp/snmpd.conf.d/*.conf >/dev/null 2>&1; then fx_used "SNMP 설정이 기본값과 다릅니다 (/etc/snmp/snmpd.conf)"; us_=$?
elif grep -E '^[[:space:]]*(usmUser|createUser)' /var/lib/net-snmp/snmpd.conf /var/lib/snmp/snmpd.conf >/dev/null 2>&1; then fx_used "SNMPv3 사용자가 등록되어 있습니다"; us_=$?
else fx_used_log SNMP "snmpd\\[[0-9]+\\]: .*Connection from UDP"; us_=$?; fi
[ $us_ -eq 0 ] || fx_svc_off snmpd.service
{ fx_conf_own /etc/snmp/snmptrapd.conf && fx_used "SNMP 트랩 수신 설정이 있습니다 (/etc/snmp/snmptrapd.conf)"; } || fx_svc_off snmptrapd.service

#@@ UNIX-54 | 중간 | linux | 지정한 NTP 서버로 시간을 맞춥니다. 시간이 크게 어긋난 서버는 시각이 바뀝니다.
#@@param UNIX-54 | NTP_SERVERS | NTP 서버 (공백으로 구분, 비우면 이 항목은 건너뜀) |  | ^([A-Za-z0-9][A-Za-z0-9.:-]*( [A-Za-z0-9][A-Za-z0-9.:-]*)*)?$
[ -n "$FX_P_NTP_SERVERS" ] || { fx_skip "NTP 서버 주소를 입력하지 않았습니다"; return; }
kind_=""; unit_=""; conf_=""
for c_ in "chrony chronyd.service /etc/chrony.conf" "chrony chrony.service /etc/chrony/chrony.conf" "ntpd ntpd.service /etc/ntp.conf" "ntpd ntp.service /etc/ntp.conf"; do
  set -- $c_
  [ -f "$3" ] && fx_unit_known "$2" && { kind_=$1; unit_=$2; conf_=$3; break; }
done
if [ -n "$kind_" ]; then
  fx_awk "$conf_" -v s="$FX_P_NTP_SERVERS" '
    /^[ \t]*(server|pool|peer)[ \t]/ { print "#SCV " $0; next } { print }
    END { n=split(s,a," "); for (i=1;i<=n;i++) print "server " a[i] " iburst" }'
elif [ -f /etc/systemd/timesyncd.conf ] && fx_unit_known systemd-timesyncd.service; then
  unit_=systemd-timesyncd.service
  fx_awk /etc/systemd/timesyncd.conf -v s="$FX_P_NTP_SERVERS" '
    /^[ \t]*NTP=/ { next } { print } /^\[Time\]/ { print "NTP=" s; f=1 } END { if (!f) { print "[Time]"; print "NTP=" s } }'
else fx_skip "chrony, ntpd, systemd-timesyncd 중 설치된 것이 없습니다. 패키지를 먼저 설치하세요"; return; fi
fx_svc_on "$unit_"
fx_reload ntp

#@@ UNIX-55 | 낮음 | linux | 빠진 기본 로그 규칙을 rsyslog 에 추가합니다. 로그 양이 늘 수 있어 로그 순환 설정도 함께 넣습니다.
fx_have rsyslogd && [ -d /etc/rsyslog.d ] && [ -f /etc/rsyslog.conf ] || { fx_skip "rsyslog 를 쓰지 않는 서버입니다"; return; }
proc_on '(^|/)rsyslogd' || { fx_skip "rsyslog 가 구동 중이 아닙니다. 서비스를 먼저 시작하세요"; return; }
all_=`cat /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | grep -v '^[[:space:]]*#'`
: > "$FX_T/rs"; : > "$FX_T/lr"
rs_() {  # $1=이미 있는지 확인할 정규식 $2=선택자 $3=대상
  echo "$all_" | grep -E "$1" >/dev/null && return
  echo "$2    $3" >> "$FX_T/rs"
  case "$3" in /var/log/*) grep -r -s -F "$3" /etc/logrotate.conf /etc/logrotate.d >/dev/null || echo "$3" >> "$FX_T/lr" ;; esac
}
rs_ '\*\.info' '*.info;mail.none;authpriv.none;cron.none' /var/log/messages
rs_ 'authpriv\.\*' 'authpriv.*' /var/log/secure
rs_ '(^|[;,])mail\.\*' 'mail.*' /var/log/maillog
rs_ '(^|[;,])cron\.\*' 'cron.*' /var/log/cron
rs_ '\*\.alert' '*.alert' /dev/console
rs_ '\*\.emerg' '*.emerg' ':omusrmsg:*'
[ -s "$FX_T/rs" ] || return
{ echo "# SCV: 필수 로깅 항목 (UNIX-55)"; cat "$FX_T/rs"; } > "$FX_T/rs2"
fx_put /etc/rsyslog.d/90-scv.conf "$FX_T/rs2"
fx_limit /etc/rsyslog.d/90-scv.conf 640
if [ -s "$FX_T/lr" ] && [ -d /etc/logrotate.d ]; then
  { cat "$FX_T/lr"; printf '%s\n' '{' '    weekly' '    rotate 12' '    compress' '    missingok' '    notifempty' '    sharedscripts' '    postrotate' '        pkill -HUP rsyslogd >/dev/null 2>&1 || true' '    endscript' '}'; } > "$FX_T/lr2"
  fx_put /etc/logrotate.d/scv-syslog "$FX_T/lr2"
fi
if fx_on && ! rsyslogd -N1 >/dev/null 2>&1; then fx_err "rsyslog 설정 검사 실패 - 되돌립니다"; fx_undo "$FX_L0"; return; fi
fx_reload rsyslog
