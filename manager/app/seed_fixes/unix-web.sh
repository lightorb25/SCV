# 웹 서비스 점검(UNIX/LINUX) 항목별 자동 조치. 형식은 unix-server.sh 와 같다.
# 기준값은 "정보시스템 보안 취약점 점검 가이드(웹 서비스) v1.0"의 조치방법을 따른다.
# 점검 팩 공통부가 실행 중인 웹 서비스를 찾아 둔 결과(inst_list, load_inst, $D/files.txt, $D/conf.txt)를 그대로 쓴다.
# Apache·Nginx 는 고친 뒤 설정 검사를 통과해야만 무중단으로 다시 읽고, 실패하면 이 항목의 변경을 되돌린다.
# Tomcat 은 재기동하지 않는다. JEUS·WebtoB 는 자동 조치 대상이 아니다.

#@@ COMMON
W_ANY=0
# 지원하지 않는 제품이 떠 있으면 수동 조치로 안내 : $@=제품
w_manual() {
  for d in `inst_list "$@"`; do load_inst "$d"; W_ANY=1; fx_skip "$NAME 은(는) 자동 조치를 지원하지 않습니다"; done
}
# 고치기 전 설정이 이미 깨져 있으면 손대지 않는다
w_ready() {
  W_ANY=1
  case "$T" in
    APACHE) W_HOOK="apache|$BIN|$ROOT|$CONF|$ENVF"; fx_apache "$BIN" "$ROOT" "$CONF" "$ENVF" -t >/dev/null ;;
    NGINX)  W_HOOK="nginx|$BIN|$ROOT|$CONF"; fx_nginx "$BIN" "$ROOT" "$CONF" -t >/dev/null ;;
  esac || { fx_skip "$NAME 의 현재 설정 검사가 실패합니다. 설정을 먼저 바로잡으세요"; return 1; }
  fx_note "$NAME ($CONF)"
}
# 설정 파일 전체에 awk 적용 : $@=awk 인자
w_awk() {
  while IFS= read -r wf_; do [ -f "$wf_" ] && fx_awk "$wf_" "$@"; done < "$D/files.txt"
}
# Apache Options 에서 옵션 빼기/바꾸기 : $1=옵션(소문자, 공백 구분) $2=대신 넣을 옵션(없으면 뺌)
w_options() {
  w_awk -v opts=" $1 " -v rep="$2" '
    { l=$0; sub(/^[ \t]+/,"",l); n=split(l,a,/[ \t]+/) }
    tolower(a[1])!="options" { print; next }
    { match($0,/^[ \t]*/); ind=substr($0,1,RLENGTH); out=""; hit=0; seen=0; last=""
      for (i=2;i<=n;i++) { if (a[i]=="") continue
        o=a[i]; sg=""; if (o ~ /^[+-]/) { sg=substr(o,1,1); o=substr(o,2) }
        if (sg!="-" && index(opts," " tolower(o) " ")) { hit=1; last=sg o; lsg=sg; if (rep!="" && !seen) { out=out " " sg rep; seen=1 } }
        else out=out " " a[i] }
      if (!hit) { print; next }
      if (out=="") out=(lsg=="+" ? " -" substr(last,2) : " None")
      print ind "Options" out }'
}
# 지금 인스턴스의 웹 폴더
w_roots() {
  case "$T" in
    APACHE) awk 'tolower($1)=="documentroot"{print $2} tolower($1)=="alias"{print $3}' "$D/conf.txt" ;;
    NGINX) awk '$1=="root"||$1=="alias"{print $2}' "$D/conf.txt" ;;
    TOMCAT) echo "$ROOT/webapps" ;;
  esac | tr -d '";' | grep '^/' | grep -v '\$' | sort -u
}
# 웹 폴더에 조건에 맞는 파일이 있으면 쓰는 중으로 보고 0 : $1=이름 나머지=find 조건
w_used() {
  wn_="$1"; shift
  w_roots > "$FX_T/roots"
  while IFS= read -r wr_; do
    [ -d "$wr_" ] || continue
    wm_=`find "$wr_/" -maxdepth 8 "$@" 2>/dev/null | head -1`
    [ -n "$wm_" ] && { fx_used "$NAME 웹 폴더에서 찾음 - $wn_: $wm_"; return $?; }
  done < "$FX_T/roots"
  return 1
}
# 접속 로그(파일마다 뒤 20MB)에 성공한 요청이 있으면 쓰는 중으로 보고 0 : $1=이름 $2=정규식
w_used_log() {
  for wl_ in /var/log/httpd/*access* /var/log/apache2/*access* "$ROOT"/logs/*access*; do
    [ -f "$wl_" ] || continue
    case "$wl_" in *.gz|*.xz|*.bz2) continue ;; esac
    wm_=`tail -c 20000000 "$wl_" | grep -a -E "$2" | tail -1 | cut -c1-160`
    [ -n "$wm_" ] && { fx_used "$1 기록이 있습니다 ($wl_: $wm_)"; return $?; }
  done
  return 1
}
# Nginx http 블록 맨 앞에 지시어 추가 : $1=지시어 줄
w_nginx_http() {
  grep -E '^[[:space:]]*http[[:space:]]*(\{|$)' "$CONF" >/dev/null || { fx_skip "$CONF 에서 http 블록을 찾지 못함"; return; }
  fx_awk "$CONF" -v x="$1" '{ print } !d && /^[ \t]*http[ \t]*$/ { w=1; next } !d && (/^[ \t]*http[ \t]*\{[ \t]*(#.*)?$/ || (w && /^[ \t]*\{/)) { print "    " x; d=1 }'
}
# 파일을 읽는 계정이 계속 읽을 수 있게 소유자를 맞추면서 권한 축소 : $1=파일 $2=권한 $3=서비스 계정
w_secret() {
  [ -f "$1" ] || return 0
  [ -L "$1" ] && { fx_skip "심볼릭 링크라 건너뜀: $1"; return; }
  # su·jsvc 처럼 여러 계정의 프로세스가 걸쳐 있으면 어느 계정이 파일을 읽는지 단정하지 않는다
  ru_=`ps -eo user,args 2>/dev/null | awk -v r="$ROOT" 'index($0,"catalina.base=" r) || index($0,"catalina.home=" r) { if ($0 !~ /awk/) print $1 }' | sort -u | wc -l`
  [ "$ru_" -gt 1 ] && { fx_skip "Tomcat 이 여러 계정으로 떠 있어 실행 계정을 직접 확인하세요: $1"; return; }
  su_=`id -u "$3" 2>/dev/null`
  [ -n "$su_" ] || { fx_skip "서비스 계정($3)을 확인할 수 없어 건너뜀: $1"; return; }
  if [ "$su_" != "0" ] && [ "`fx_uid "$1"`" != "$su_" ]; then fx_setattr "$1" "`fx_and "\`fx_perm "$1"\`" "$2"`" "$su_"
  else fx_limit "$1" "$2"; fi
}
# Tomcat XML 편집 : $1=파일 $2=동작 $3...=값. 주석 안은 건드리지 않는다
#   conn 이름 값 조건   Connector 태그의 속성 지정 (조건 max: 없거나 음수이거나 값보다 클 때만, set: 항상)
#   valve               ErrorReportValve(showServerInfo=false)를 각 Host 끝에 추가
#   link                allowLinking="true" 를 false 로
w_xml() {
  wx_="$1"; [ -f "$wx_" ] && [ ! -L "$wx_" ] || return 0
  awk -v act="$2" -v name="$3" -v val="$4" -v cond="$5" '
    function attr(t,  m) { if (!match(t,"[ \t\n\r]" name "[ \t\n\r]*=[ \t\n\r]*\"[^\"]*\"")) return ""; as=RSTART; al=RLENGTH; m=substr(t,as,al); sub(/^[^"]*"/,"",m); sub(/"$/,"",m); return m }
    function edit(t,  v) {
      if (act=="conn" && t ~ /^<Connector[ \t\n\r]/) {
        if (name=="server" && t ~ /AJP/) return t
        as=0; v=attr(t)
        if (!as) return "<Connector " name "=\"" val "\"" substr(t,11)
        if (cond=="set" ? v!=val : (v+0<0 || v+0>val+0)) return substr(t,1,as) name "=\"" val "\"" substr(t,as+al)
      }
      if (act=="link") gsub(/allowLinking[ \t\n\r]*=[ \t\n\r]*"[Tt][Rr][Uu][Ee]"/,"allowLinking=\"false\"",t)
      if (act=="valve") {
        if (t ~ /^<Host[ \t\n\r>]/) has=0
        if (t ~ /ErrorReportValve/) { has=1; if (t !~ /showServerInfo/) sub(/[ \t\n\r]*\/?>$/," showServerInfo=\"false\"&",t); else gsub(/showServerInfo[ \t\n\r]*=[ \t\n\r]*"[^"]*"/,"showServerInfo=\"false\"",t) }
        if (t ~ /^<\/Host/ && !has) t="  <Valve className=\"org.apache.catalina.valves.ErrorReportValve\" showReport=\"true\" showServerInfo=\"false\"/>\n      " t
      }
      return t }
    { s=s $0 "\n" }
    END {
      while ((i=index(s,"<"))>0) {
        printf "%s", substr(s,1,i-1); s=substr(s,i)
        if (substr(s,1,4)=="<!--") { e=index(s,"-->"); if (!e) break; printf "%s", substr(s,1,e+2); s=substr(s,e+3); continue }
        if (!match(s,/^<([^">]|"[^"]*")*>/)) break
        t=substr(s,1,RLENGTH); s=substr(s,RLENGTH+1); printf "%s", edit(t) }
      printf "%s", s }' "$wx_" > "$FX_T/xml" || { fx_err "편집 실패: $wx_"; return 1; }
  # 형식이 깨진 XML 은 Tomcat 이 다시 시작하지 못하므로 쓰지 않는다
  r_=0
  if fx_have xmllint; then xmllint --noout "$FX_T/xml" 2>/dev/null; r_=$?
  elif fx_have python3; then python3 -I -c 'import sys,xml.dom.minidom as m; m.parse(sys.argv[1])' "$FX_T/xml" 2>/dev/null; r_=$?; fi
  [ $r_ -eq 0 ] || { fx_skip "XML 형식이 맞지 않아 바꾸지 않음: $wx_"; return; }
  fx_put "$wx_" "$FX_T/xml"
}
# Tomcat 인스턴스마다 실행 : $1=함수. 바뀐 것이 있으면 재기동 안내
w_tomcat() {
  for d in `inst_list TOMCAT`; do
    load_inst "$d"; W_ANY=1; t0_=`grep -c C "$FX_T/marks"`
    fx_note "$NAME"; $1
    [ "`grep -c C "$FX_T/marks"`" != "$t0_" ] && fx_note "$W_RESTART"
  done
}
w_tc_link() { w_used "심볼릭 링크" -type l && return; for f_ in "$ROOT/conf/server.xml" "$ROOT/conf/context.xml" "$ROOT"/conf/Catalina/*/*.xml "$ROOT"/webapps/*/META-INF/context.xml; do w_xml "$f_" link; done; }
w_tc_post() { w_xml "$ROOT/conf/server.xml" conn maxPostSize "$FX_P_UPLOAD_BYTES" max; }
w_tc_head() { w_xml "$ROOT/conf/server.xml" conn server WebServer set; w_xml "$ROOT/conf/server.xml" valve; }
W_RESTART="Tomcat 은 다시 시작해야 적용됩니다 (자동으로 재기동하지 않음)"

#@@ WEB-03 | 낮음 | all | Tomcat 비밀번호 파일(tomcat-users.xml)을 Tomcat 실행 계정 소유, 권한 600 이하로 바꿉니다.
for d in `inst_list TOMCAT`; do load_inst "$d"; W_ANY=1; w_secret "$ROOT/conf/tomcat-users.xml" 600 "$PUSER"; done
w_manual JEUS

#@@ WEB-04 | 중간 | linux | 디렉터리 목록 보기를 끕니다. 파일 목록을 열어 두고 쓰는 다운로드 페이지가 있으면 403 이 됩니다.
for d in `inst_list APACHE NGINX`; do
  load_inst "$d"; w_ready || continue
  case $T in
    APACHE) w_options "indexes" ;;
    NGINX) w_awk '/^[ \t]*#/ { print; next } { h=index($0,"#"); a=(h?substr($0,1,h-1):$0); b=(h?substr($0,h):""); gsub(/autoindex[ \t]+on/,"autoindex off",a); print a b }' ;;
  esac
  fx_reload "$W_HOOK"
done
for d in `inst_list TOMCAT`; do
  load_inst "$d"; W_ANY=1; t0_=`grep -c C "$FX_T/marks"`
  for f_ in "$ROOT/conf/web.xml" "$ROOT"/webapps/*/WEB-INF/web.xml; do
    [ -f "$f_" ] && [ ! -L "$f_" ] || continue
    fx_awk "$f_" '
      { l=tolower($0) }
      l ~ /<param-name>[ \t]*listings[ \t]*<\/param-name>/ { p=1 }
      p && l ~ /<param-value>/ { gsub(/<param-value>[ \t]*[Tt][Rr][Uu][Ee][ \t]*<\/param-value>/,"<param-value>false</param-value>"); p=0 }
      { print }'
  done
  [ "`grep -c C "$FX_T/marks"`" != "$t0_" ] && fx_note "$W_RESTART"
done
w_manual JEUS WEBTOB

#@@ WEB-05 | 높음 | linux | Apache 에서 ScriptAlias 로 지정한 폴더 밖의 CGI 실행을 막습니다. 웹 폴더에 CGI 프로그램(.cgi, .pl)이 있으면 사용 여부를 확인받습니다.
for d in `inst_list APACHE`; do
  load_inst "$d"; w_ready || continue
  grep -E 'cgi_module|cgid_module' "$D/modules.txt" >/dev/null 2>&1 || { fx_note "CGI 모듈을 쓰지 않음"; continue; }
  w_used "CGI 프로그램" -type f \( -name '*.cgi' -o -name '*.pl' \) && continue
  w_options "execcgi"
  w_awk '{ l=tolower($0); sub(/^[ \t]+/,"",l) } l ~ /^(addhandler|sethandler)[ \t].*cgi-script/ { print "#SCV " $0; next } { print }'
  fx_reload "$W_HOOK"
  [ -z "`cgrep "$D/conf.txt" '^scriptalias(match)?[ \t]'`" ] && fx_note "CGI 를 쓰는 곳이 없으면 cgi_module(cgid_module) 적재도 해제하세요"
done
for d in `inst_list TOMCAT`; do load_inst "$d"; W_ANY=1; xml_blocks servlet-mapping < "$D/web.txt" | grep -i '<servlet-name>[[:space:]]*cgi[[:space:]]*<' >/dev/null && fx_skip "$NAME 의 web.xml 에서 CGI servlet-mapping 을 직접 주석 처리하세요"; done
w_manual WEBTOB

#@@ WEB-06 | 중간 | linux | Tomcat 의 allowLinking 을 끕니다. 웹 폴더에 심볼릭 링크가 있으면 사용 여부를 확인받습니다.
w_tomcat w_tc_link
for d in `inst_list APACHE NGINX`; do load_inst "$d"; W_ANY=1; fx_skip "$NAME 은 접근을 제한할 디렉터리와 인증 계정을 정해 직접 설정하세요 (AllowOverride AuthConfig, auth_basic)"; done
w_manual WEBTOB

#@@ WEB-08 | 높음 | linux | 지정한 크기보다 큰 업로드가 거부됩니다. 큰 파일을 올리는 업무가 있으면 값을 먼저 정하세요.
#@@param WEB-08 | UPLOAD_BYTES | 업로드 최대 크기(바이트) | 5242880 | ^[1-9][0-9]{3,10}$
for d in `inst_list APACHE NGINX`; do
  load_inst "$d"; w_ready || continue
  case $T in
    APACHE)
      if [ -n "`cgrep "$D/conf.txt" '^limitrequestbody[ \t]'`" ]; then
        w_awk -v v="$FX_P_UPLOAD_BYTES" '{ l=$0; sub(/^[ \t]+/,"",l); split(l,a,/[ \t]+/) } tolower(a[1])=="limitrequestbody" && a[2]=="0" { sub(/0[ \t]*$/,v) } { print }'
      else fx_awk "$CONF" -v v="$FX_P_UPLOAD_BYTES" '{ print } END { print "LimitRequestBody " v }'; fi ;;
    NGINX) w_awk -v v="$FX_P_UPLOAD_BYTES" '!/^[ \t]*#/ { sub(/client_max_body_size[ \t]+0[ \t]*;/,"client_max_body_size " v ";") } { print }' ;;
  esac
  fx_reload "$W_HOOK"
done
w_tomcat w_tc_post
w_manual JEUS WEBTOB

#@@ WEB-10 | 중간 | linux | Apache 의 포워드 프록시(ProxyRequests)를 끕니다. 리버스 프록시(ProxyPass)는 그대로 둡니다.
for d in `inst_list APACHE`; do
  load_inst "$d"; w_ready || continue
  w_awk '{ l=$0; sub(/^[ \t]+/,"",l); split(l,a,/[ \t]+/) } tolower(a[1])=="proxyrequests" && tolower(a[2])=="on" { sub(/[Oo][Nn][ \t]*$/,"Off") } { print }'
  fx_reload "$W_HOOK"
done
fx_note "리버스 프록시(ProxyPass, proxy_pass)는 업무 필요 여부를 직접 확인하세요"

#@@ WEB-12 | 높음 | linux | 심볼릭 링크를 따라가지 않게 합니다. 웹 폴더에 링크가 있으면 사용 여부를 확인받습니다.
#@@param WEB-12 | LINK_RULE | 링크 차단 방식 (on: 모두 차단, owner: 링크와 원본의 소유자가 같으면 허용) | on | ^(on|owner)$
for d in `inst_list APACHE NGINX`; do
  load_inst "$d"; w_ready || continue
  w_used "심볼릭 링크" -type l && continue
  case $T in
    APACHE)
      lr_="$FX_P_LINK_RULE"
      # Directory·.htaccess 의 RewriteRule 은 FollowSymLinks 나 SymLinksIfOwnerMatch 가 없으면 전부 403 이 된다
      if [ "$lr_" = "on" ]; then
        { awk 'tolower($1) ~ /^<(directory|location|files)/ {a=1} tolower($1) ~ /^<\/(directory|location|files)/ {a=0} a && tolower($1)=="rewriteengine" && tolower($2)=="on" {f=1} END{exit !f}' "$D/conf.txt" \
          || awk 'tolower($1)=="documentroot"{gsub(/"/,"",$2); print $2}' "$D/conf.txt" | sort -u | while IFS= read -r r_; do [ -d "$r_" ] && find "$r_" -maxdepth 4 -name .htaccess -exec grep -l -i 'RewriteEngine[[:space:]]*on' {} \; 2>/dev/null; done | grep . >/dev/null; } \
          && { lr_=owner; fx_note "폴더 단위 RewriteRule 을 쓰는 사이트라 모두 차단하면 접속이 안 됩니다. 소유자가 같은 링크만 허용합니다"; }
      fi
      if [ "$lr_" = "on" ]; then w_options "followsymlinks"; else w_options "followsymlinks" "SymLinksIfOwnerMatch"; fi
      grep -i -E '^[[:space:]]*Options[[:space:]](.*[[:space:]])?\+?All([[:space:]]|$)' "$D/conf.txt" >/dev/null && fx_skip "Options All 을 쓰는 곳은 필요한 옵션만 직접 지정하세요" ;;
    NGINX)
      # from=$document_root: 웹 루트까지의 경로가 링크인 배포 방식(current → release)은 막지 않는다
      v_='disable_symlinks on from=$document_root'; [ "$FX_P_LINK_RULE" = "owner" ] && v_="disable_symlinks if_not_owner"
      if [ -n "`cgrep "$D/conf.txt" 'disable_symlinks[ \t]+off'`" ]; then w_awk -v v="$v_" '!/^[ \t]*#/ { sub(/disable_symlinks[ \t]+off/,v) } { print }'
      elif [ -z "`cgrep "$D/conf.txt" 'disable_symlinks[ \t]+(on|if_not_owner)'`" ]; then w_nginx_http "$v_;"; fi ;;
  esac
  fx_reload "$W_HOOK"
done
w_tomcat w_tc_link
w_manual JEUS WEBTOB

#@@ WEB-13 | 중간 | all | DB 접속 정보가 든 Tomcat 설정 파일을 Tomcat 실행 계정 소유, 권한 600 이하로 바꿉니다.
for d in `inst_list TOMCAT`; do
  load_inst "$d"; W_ANY=1
  for f_ in "$ROOT/conf/server.xml" "$ROOT/conf/context.xml" "$ROOT"/conf/Catalina/*/*.xml; do
    [ -f "$f_" ] && strip_xml "$f_" | grep -i -E '<Resource[^>]*password=|<data-source|<datasource|<password>' >/dev/null && w_secret "$f_" 600 "$PUSER"
  done
done
w_manual JEUS

#@@ WEB-14 | 중간 | all | 웹 서비스 설정 파일에서 일반 사용자 권한을 뺍니다. 다른 계정이 설정 파일을 읽는 도구가 있으면 확인하세요.
for d in `inst_list APACHE NGINX`; do
  load_inst "$d"; W_ANY=1
  if [ "$PUSER" != "root" ]; then fx_skip "$NAME 이 root 가 아닌 $PUSER 계정으로 시작되어 직접 확인이 필요합니다"; continue; fi
  head -40 "$D/files.txt" > "$FX_T/cf"
  while IFS= read -r f_; do [ -f "$f_" ] && fx_limit "$f_" 750; done < "$FX_T/cf"
done
for d in `inst_list TOMCAT`; do
  load_inst "$d"; W_ANY=1
  for f_ in server.xml web.xml tomcat-users.xml context.xml; do w_secret "$ROOT/conf/$f_" 750 "$PUSER"; done
done
w_manual JEUS WEBTOB

#@@ WEB-16 | 낮음 | linux | 응답 헤더와 오류 페이지에서 웹 서버 버전 정보를 숨깁니다.
for d in `inst_list APACHE NGINX`; do
  load_inst "$d"; w_ready || continue
  case $T in
    APACHE)
      for kv_ in "ServerTokens Prod" "ServerSignature Off"; do
        k_=`echo "$kv_" | cut -d' ' -f1`; v_=`echo "$kv_" | cut -d' ' -f2`
        if [ -n "`cgrep "$D/conf.txt" "^$k_[ \t]"`" ]; then
          w_awk -v k="$k_" -v v="$v_" '{ l=$0; sub(/^[ \t]+/,"",l); split(l,a,/[ \t]+/) } tolower(a[1])==tolower(k) { match($0,/^[ \t]*/); print substr($0,1,RLENGTH) k " " v; next } { print }'
        else fx_awk "$CONF" -v x="$kv_" '{ print } END { print x }'; fi
      done ;;
    NGINX)
      if [ -n "`cgrep "$D/conf.txt" 'server_tokens[ \t]'`" ]; then w_awk '!/^[ \t]*#/ { sub(/server_tokens[ \t]+[a-z]+/,"server_tokens off") } { print }'
      else w_nginx_http "server_tokens off;"; fi ;;
  esac
  fx_reload "$W_HOOK"
done
w_tomcat w_tc_head
w_manual JEUS WEBTOB

#@@ WEB-18 | 중간 | linux | Apache 의 WebDAV(Dav On)를 끕니다. 접속 로그에 WebDAV 요청이 있으면 사용 여부를 확인받습니다.
for d in `inst_list APACHE`; do
  load_inst "$d"; w_ready || continue
  w_used_log WebDAV '"(PUT|PROPFIND|MKCOL|MOVE|COPY|LOCK|DELETE) [^"]*" 2[0-9][0-9] ' && continue
  w_awk '{ l=$0; sub(/^[ \t]+/,"",l); split(l,a,/[ \t]+/) } tolower(a[1])=="dav" && tolower(a[2])=="on" { sub(/[Oo][Nn][ \t]*$/,"Off") } { print }'
  fx_reload "$W_HOOK"
done
for d in `inst_list NGINX`; do load_inst "$d"; W_ANY=1; [ -n "`cgrep "$D/conf.txt" 'dav_(ext_)?methods[ \t]' | grep -v -i 'dav_methods[[:space:]]*off'`" ] && fx_skip "$NAME 의 dav_methods 는 location 별로 직접 확인하세요"; done
w_manual WEBTOB

#@@ WEB-19 | 중간 | linux | SSI(서버 측 include)를 끕니다. 웹 폴더에 .shtml 파일이 있으면 사용 여부를 확인받습니다.
for d in `inst_list APACHE NGINX`; do
  load_inst "$d"; w_ready || continue
  w_used "SSI 페이지" -type f \( -name '*.shtml' -o -name '*.shtm' -o -name '*.stm' \) && continue
  case $T in
    APACHE) w_options "includes includesnoexec" ;;
    NGINX) w_awk '!/^[ \t]*#/ { if ($0 ~ /(^|[ \t;{])ssi[ \t]+on/) sub(/ssi[ \t]+on/,"ssi off") } { print }' ;;
  esac
  fx_reload "$W_HOOK"
done
w_manual TOMCAT WEBTOB

#@@ WEB-22 | 낮음 | linux | Apache 에 짧은 문구로 된 기본 오류 페이지를 지정합니다. 이미 지정된 오류 페이지는 그대로 둡니다.
for d in `inst_list APACHE`; do
  load_inst "$d"; w_ready || continue
  [ -n "`cgrep "$D/conf.txt" '^errordocument[ \t]'`" ] && { fx_note "$NAME : 이미 지정된 오류 페이지가 있음 (버전 노출은 WEB-16 에서 조치)"; continue; }
  fx_awk "$CONF" '{ print } END { print "ErrorDocument 400 \"Bad Request\""; print "ErrorDocument 401 \"Unauthorized\""; print "ErrorDocument 403 \"Forbidden\""; print "ErrorDocument 404 \"Not Found\""; print "ErrorDocument 405 \"Method Not Allowed\""; print "ErrorDocument 500 \"Internal Server Error\""; print "ErrorDocument 503 \"Service Unavailable\"" }'
  fx_reload "$W_HOOK"
done
w_manual NGINX TOMCAT JEUS WEBTOB

#@@ WEB-26 | 중간 | linux | 로그 디렉터리와 파일에서 일반 사용자 권한을 뺍니다. 일반 계정으로 로그를 읽는 수집기가 있으면 그룹 권한을 확인하세요.
for d in `inst_list APACHE NGINX TOMCAT`; do
  load_inst "$d"; W_ANY=1; LD=""
  case $T in
    APACHE)
      for l_ in `awk 'tolower($1)=="errorlog"||tolower($1)=="customlog"||tolower($1)=="transferlog"{gsub(/"/,"",$2); print $2}' "$D/conf.txt" | grep -v '^|' | sort -u`; do
        case "$l_" in *'${'*) v_=`[ -n "$ENVF" ] && . "$ENVF" >/dev/null 2>&1; echo "$APACHE_LOG_DIR"`; l_=`echo "$l_" | sed "s|\\\${APACHE_LOG_DIR}|$v_|"` ;; esac
        LD="$LD `dirname "\`abspath "$l_" "$ROOT"\`"`"
      done ;;
    NGINX)
      for l_ in `awk '$1=="error_log"||$1=="access_log"{gsub(/;/,"",$2); print $2}' "$D/conf.txt" | grep -v -E '^(off|syslog:|stderr)' | sort -u`; do LD="$LD `dirname "\`abspath "$l_" "$ROOT"\`"`"; done
      [ -z "$LD" ] && LD="$ROOT/logs" ;;
    TOMCAT) LD="$ROOT/logs" ;;
  esac
  for l_ in `echo $LD | tr ' ' '\n' | sort -u`; do
    [ -d "$l_" ] || continue
    l_=`readlink -f "$l_"`
    case "$l_" in /|/var|/var/log|/tmp|/var/tmp|/dev|/dev/*|/proc|/proc/*|/etc|/etc/*|/usr|/home|/root) fx_skip "$NAME 로그가 공용 경로($l_)에 있어 별도 디렉터리로 옮긴 뒤 조치하세요"; continue ;; esac
    ng_=""
    if [ "$T" = "NGINX" ]; then
      # 로그 순환 때 worker 가 디렉터리를 지나 파일을 다시 열 수 있어야 하므로 worker 그룹을 준다
      w_=`echo "$WUSERS" | tr ' ' '\n' | grep -v -x -E 'root|' | head -1`
      if [ -n "$w_" ] && [ "`fx_uid "$l_"`" != "`id -u "$w_"`" ]; then
        case " `id -G "$w_"` " in *" `fx_gid "$l_"` "*) ;; *) ng_=`id -g "$w_"` ;; esac
      fi
    fi
    np_=`fx_and "\`fx_perm "$l_"\`" 7770`
    # worker 그룹에는 통과(x) 권한이 필요하다
    [ "$T" = "NGINX" ] && np_=`echo "$np_" | awk '{ g=substr($0,3,1); if (g%2==0) g=g+1; print substr($0,1,2) g substr($0,4) }'`
    fx_setattr "$l_" "$np_" "" "$ng_"
    find "$l_" -type f \( -perm -0004 -o -perm -0002 -o -perm -0001 \) 2>/dev/null > "$FX_T/logs"
    c_=`sed -n '$=' "$FX_T/logs"`
    if [ "${c_:-0}" -gt 3000 ]; then fx_skip "$l_ 의 로그 파일이 ${c_}개라 파일 권한은 직접 조치하세요"; continue; fi
    while IFS= read -r f_; do fx_limit "$f_" 7770; done < "$FX_T/logs"
  done
done
fx_note "새로 만들어지는 로그 파일의 권한은 logrotate 의 create 설정을 따릅니다"
w_manual JEUS WEBTOB
