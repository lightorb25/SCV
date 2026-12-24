# 웹 서비스 점검(Windows) 항목별 자동 조치: IIS 만 지원한다. 형식은 unix-server.sh 와 같다.

#@@ COMMON
$W_IIS = FXP-IisReady
$W_SITES = @(); if ($W_IIS) { $W_SITES = @(FXP-IisSites) }
function W-Ready {
  if (@(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^(httpd|nginx|tomcat\d*|wsm)$' })) { FX-Skip "Apache·Nginx·Tomcat·WebtoB(Windows)는 자동 조치를 지원하지 않습니다" }
  if (-not $W_IIS) { FX-Skip "IIS 관리 모듈(WebAdministration)을 쓸 수 없습니다"; return $false }
  return $true
}

#@@ WEB-04 | 중간 | all | IIS 디렉터리 검색을 끕니다. 파일 목록을 열어 두고 쓰는 사이트가 있으면 403 이 됩니다.
if (W-Ready) { foreach ($s in $W_SITES) { [void](FX-Iis "system.webServer/directoryBrowse" "enabled" $s "False") } }

#@@ WEB-05 | 중간 | all | 목록에 등록되지 않은 CGI·ISAPI 실행을 막습니다. 등록하지 않고 쓰던 CGI 가 있으면 404.2 오류가 납니다.
if (W-Ready) {
  [void](FX-Iis "system.webServer/security/isapiCgiRestriction" "notListedIsapisAllowed" "" "False")
  [void](FX-Iis "system.webServer/security/isapiCgiRestriction" "notListedCgisAllowed" "" "False")
}

#@@ WEB-08 | 높음 | all | 지정한 크기보다 큰 업로드가 거부됩니다(404.13). 큰 파일을 올리는 업무가 있으면 값을 먼저 정하세요.
#@@param WEB-08 | UPLOAD_BYTES | 업로드 최대 크기(바이트) | 5242880 | ^[1-9][0-9]{3,8}$
if (W-Ready) {
  foreach ($s in $W_SITES) {
    $c = FXP-IisGet "system.webServer/security/requestFiltering/requestLimits" "maxAllowedContentLength" $s
    if ($c -eq $null) { FX-Skip "[$s] 요청 필터링 기능이 설치되어 있지 않음" }
    elseif ([long]$c -le [long]$FX_P["UPLOAD_BYTES"]) { FX-Note "[$s] 이미 $c 바이트로 제한됨" }
    else { [void](FX-Iis "system.webServer/security/requestFiltering/requestLimits" "maxAllowedContentLength" $s $FX_P["UPLOAD_BYTES"]) }
  }
}

#@@ WEB-16 | 낮음 | all | 응답 헤더에서 IIS 버전과 X-Powered-By 를 숨깁니다. 서버 헤더 숨김은 IIS 10(2016) 이상에서만 됩니다.
if (W-Ready) {
  $h = FXP-IisHeaderGet "X-Powered-By"
  if ($h -ne $null) {
    FX-Say "IIS X-Powered-By 헤더 삭제 (현재 $h)"
    if ($FX_ON) { FX-Rec "X|X-Powered-By|$(B64 $h)"; FXP-IisHeaderDel "X-Powered-By" }
    FX-Chg
  }
  if (-not (FX-Iis "system.webServer/security/requestFiltering" "removeServerHeader" "" "True")) { FX-Skip "이 IIS 버전은 Server 헤더 숨김을 지원하지 않습니다 (URL Rewrite 로 직접 조치)" }
}

#@@ WEB-18 | 중간 | all | IIS WebDAV 작성 기능을 끕니다. WebDAV 로 파일을 올리는 업무가 있으면 끊깁니다.
if (W-Ready) { foreach ($s in $W_SITES) { [void](FX-Iis "system.webServer/webdav/authoring" "enabled" $s "False") } }

#@@ WEB-22 | 낮음 | all | 상세 오류 대신 사용자 지정 오류 페이지를 보여 줍니다. 서버에서 직접 접속해도 상세 오류가 나오지 않습니다.
if (W-Ready) { [void](FX-Iis "system.webServer/httpErrors" "errorMode" "" "Custom") }
