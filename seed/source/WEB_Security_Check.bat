<# : ---- batch 영역 (PowerShell 에서는 주석으로 처리됨) ----
@echo off
setlocal
rem =====================================================================
rem  웹 서비스 보안 취약점 점검 스크립트 (WINDOWS)
rem  기준 : KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드
rem         (웹 서비스 점검) v1.0 (2026-02-11)
rem  대상 : IIS, Apache(httpd.exe), Nginx(nginx.exe), Tomcat, JEUS, WebtoB
rem         - "현재 실행 중인 프로세스/서비스"에서 제품/설치경로/설정파일 자동 탐지
rem  * 이 파일은 BAT + PowerShell 하이브리드입니다. (PowerShell 3.0 이상 필요)
rem  * 관리자 권한으로 실행, 점검만 수행하며 설정은 변경하지 않음
rem  * 결과 : .\<IP>_<호스트명>_<YYYYMMDD>_WEB\ 폴더
rem  * 판정 : 양호 / 취약 / 수동점검 / N/A(점검 대상 웹서비스 미구동)
rem  * 파일 인코딩은 UTF-8 로 유지해야 합니다.
rem =====================================================================
for /f "tokens=2 delims=:." %%a in ('chcp') do set "SCV_CP=%%a"
chcp 65001 >nul
net session >nul 2>&1
if errorlevel 1 (
  echo.
  echo  [오류] 관리자 권한으로 실행하십시오.
  echo.
  chcp %SCV_CP% >nul
  pause
  exit /b 1
)
set "SCV_SELF=%~f0"
set "SCV_BASE=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=[IO.File]::ReadAllText($env:SCV_SELF,[Text.Encoding]::UTF8); & ([ScriptBlock]::Create($s))"
set "RC=%ERRORLEVEL%"
chcp %SCV_CP% >nul
if /i not "%~1"=="/q" pause
exit /b %RC%
#>

# =====================================================================
#  PowerShell 영역
# =====================================================================
# ---------------------------------------------------------------------
#  [환경 설정]
# ---------------------------------------------------------------------
$IP_OVERRIDE = ""        # 결과 파일명에 쓸 IP (비워두면 자동)
$LIVE_CHECK  = $true     # 로컬 포트에 HTTP 요청을 보내 응답 헤더 확인
# ---------------------------------------------------------------------

$ErrorActionPreference = "SilentlyContinue"
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$UTF8BOM = New-Object Text.UTF8Encoding $true

# ---- 기본 정보 / 결과 경로 ----
$HOSTN = $env:COMPUTERNAME
$YMD   = Get-Date -Format "yyyyMMdd"
$TS    = Get-Date -Format "yyyyMMdd_HHmmss"
$IP = $IP_OVERRIDE
if (-not $IP) {
  $r = Get-WmiObject Win32_IP4RouteTable -Filter "Destination='0.0.0.0'" | Sort-Object Metric1 | Select-Object -First 1
  if ($r) {
    $cfg = Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($r.InterfaceIndex)"
    if ($cfg) { $IP = @($cfg.IPAddress | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })[0] }
  }
}
if (-not $IP) {
  $IP = @(Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | ForEach-Object { $_.IPAddress } | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' -and $_ -notmatch '^(127|169\.254)\.' })[0]
}
if (-not $IP) { $IP = "0.0.0.0" }

$BASE = $env:SCV_BASE; if (-not $BASE) { $BASE = (Get-Location).Path }
$RNAME = "{0}_{1}_{2}_WEB" -f $IP, $HOSTN, $YMD
$OUT = Join-Path $BASE $RNAME
if (Test-Path $OUT) { Remove-Item $OUT -Recurse -Force }
$RAW = Join-Path $OUT "raw"
New-Item -ItemType Directory -Path $RAW -Force | Out-Null
$RPT = Join-Path $OUT "$($RNAME)_report.txt"
$CSV = Join-Path $OUT "$($RNAME)_summary.csv"
$CNT = @{ "양호" = 0; "취약" = 0; "수동점검" = 0; "N/A" = 0 }

function W([string]$t) { [IO.File]::AppendAllText($RPT, $t + "`r`n", $UTF8BOM) }
function EV([string]$t) { W ("  " + $t) }
function EVL($lines, [int]$max = 15) { @($lines) | Where-Object { $_ } | Select-Object -First $max | ForEach-Object { W ("      " + $_) } }

# ---- 항목 결과 누적 ----
$script:IT = $null
function It-Begin($code, $grade, $title) {
  $script:IT = @{ Code = $code; Grade = $grade; Title = $title; St = ""; D = @() }
  W "================================================================"
  W "[$code] $title  (중요도 : $grade)"
  W "----------------------------------------------------------------"
  Write-Host -NoNewline ("  [{0}] {1} ... " -f $code, $title)
}
function It-Add($name, $st, $msg) {
  switch ($st) {
    "취약"     { $script:IT.St = "취약" }
    "수동점검" { if ($script:IT.St -ne "취약") { $script:IT.St = "수동점검" } }
    "양호"     { if (-not $script:IT.St) { $script:IT.St = "양호" } }
  }
  $script:IT.D += "[$name] $msg ($st)"
  EV ">> $name : $st - $msg"
}
function It-End($targets) {
  $st = $script:IT.St; $det = ($script:IT.D -join "; ")
  if (-not $st) { $st = "N/A"; $det = "점검 대상 웹서비스 미구동 (대상: $targets)" }
  $CNT[$st]++
  W ""; W "  * 현황 : $det"; W "  * 판정 : $st"; W ""
  $line = '{0},{1},"{2}",{3},"{4}"' -f $script:IT.Code, $script:IT.Grade, $script:IT.Title, $st, ($det -replace '"', '""')
  [IO.File]::AppendAllText($CSV, $line + "`r`n", $UTF8BOM)
  $color = @{ "양호" = "Green"; "취약" = "Red"; "수동점검" = "Yellow"; "N/A" = "Gray" }[$st]
  Write-Host $st -ForegroundColor $color
}

# ---- 텍스트/설정 유틸 ----
function Strip-Hash([string[]]$lines) {
  foreach ($l in $lines) { $x = $l -replace '^\s*#.*$', '' -replace '\s#.*$', ''; if ($x -match '\S') { $x } }
}
function Strip-Xml([string]$path) {
  if (-not (Test-Path -LiteralPath $path)) { return "" }
  $t = [IO.File]::ReadAllText($path)
  return [regex]::Replace($t, '<!--.*?-->', '', 'Singleline')
}
function Xml-Tags([string]$text, [string]$tag) {
  # 단일 태그(<user .../>) 또는 블록(<tag>...</tag>) 추출
  $res = @()
  foreach ($m in [regex]::Matches($text, "<$tag(?=[\s/>])[^>]*?/>|<$tag(?=[\s/>])[^>]*>.*?</$tag>|<$tag(?=[\s/>])[^>]*>", 'Singleline,IgnoreCase')) { $res += ($m.Value -replace '\s+', ' ') }
  return $res
}
function Xml-Attr([string]$tagText, [string]$attr) {
  $m = [regex]::Match($tagText, "\s$attr\s*=\s*[`"']([^`"']*)[`"']", 'IgnoreCase')
  if ($m.Success) { return $m.Groups[1].Value } else { return $null }
}
# 설정 덤프 검색 : ##FILE 표시를 이용해 파일명 포함 결과 반환
function CGrep($conf, [string]$re) {
  $f = ""; $out = @()
  foreach ($l in $conf) {
    if ($l -like "##FILE *") { $f = $l.Substring(7); continue }
    if ($l -match $re) { $out += ("{0}: {1}" -f $f, $l.Trim()) }
  }
  return $out
}
function Apache-OptOn($conf, [string]$opt) {
  $f = ""; $out = @()
  foreach ($l in $conf) {
    if ($l -like "##FILE *") { $f = $l.Substring(7); continue }
    $t = $l.Trim() -split '\s+'
    if ($t.Count -gt 1 -and $t[0] -ieq "Options") {
      foreach ($x in $t[1..($t.Count - 1)]) {
        if ($x -ieq $opt -or $x -ieq "+$opt" -or ($x -ieq "All" -and @("Indexes", "MultiViews", "Includes") -notcontains $opt)) { $out += "${f}: $($l.Trim())"; break }
      }
    }
  }
  return $out
}
function Dir-Values($conf, [string]$name) {
  $out = @()
  foreach ($l in $conf) {
    $t = $l.Trim() -split '\s+', 2
    if ($t.Count -eq 2 -and $t[0] -ieq $name) { $out += ($t[1].Trim() -replace '[";]', '') }
  }
  return ($out | Select-Object -Unique)
}
function Get-DArg([string]$cmd, [string]$name) {
  $m = [regex]::Match($cmd, '"-D' + [regex]::Escape($name) + '=([^"]+)"')
  if ($m.Success) { return $m.Groups[1].Value.Trim() }
  $m = [regex]::Match($cmd, '-D' + [regex]::Escape($name) + '=("?)([^"]+?)\1(?=\s+-|\s+[a-z]+\.[a-z]|\s*$)')
  if ($m.Success) { return $m.Groups[2].Value.Trim() }
  $m = [regex]::Match($cmd, '-D' + [regex]::Escape($name) + '=(\S+)')
  if ($m.Success) { return $m.Groups[1].Value.Trim('"') }
  return ""
}
function Abs-Path([string]$p, [string]$base) {
  $p = $p.Trim('"', "'")
  if ([IO.Path]::IsPathRooted($p)) { return ($p -replace '/', '\') }
  return (Join-Path $base ($p -replace '/', '\'))
}

# ---- 권한(ACL) 유틸 ----
$SID_EVERYONE = "S-1-1-0"; $SID_USERS = "S-1-5-32-545"; $SID_AUTH = "S-1-5-11"; $SID_GUESTS = "S-1-5-32-546"
function Acl-Weak([string]$path, [switch]$WriteOnly) {
  # 일반 사용자(Everyone/Users/Authenticated Users/Guests) 허용 ACE 반환
  $acl = Get-Acl -LiteralPath $path
  if (-not $acl) { return @() }
  $out = @()
  foreach ($a in $acl.Access) {
    if ($a.AccessControlType -ne "Allow") { continue }
    try { $sid = $a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = "" }
    if (@($SID_EVERYONE, $SID_USERS, $SID_AUTH, $SID_GUESTS) -notcontains $sid) { continue }
    $r = $a.FileSystemRights.ToString()
    if ($WriteOnly -and $r -notmatch 'Write|Modify|FullControl|CreateFiles|AppendData|Delete') { continue }
    $out += "$($a.IdentityReference):$r"
  }
  return ($out | Select-Object -Unique)
}
function Acl-Desc([string]$path) {
  $acl = Get-Acl -LiteralPath $path
  if (-not $acl) { return "$path (권한 확인불가)" }
  $e = ($acl.Access | ForEach-Object { "$($_.IdentityReference)=$($_.FileSystemRights)" } | Select-Object -Unique) -join ", "
  return "$path [소유자 $($acl.Owner)] $e"
}
function Is-AdminAccount([string]$acct) {
  if (-not $acct) { return $false }
  if ($acct -match '(^|\\)(SYSTEM|LocalSystem)$|NT AUTHORITY\\SYSTEM') { return $true }
  $u = ($acct -split '\\')[-1]
  $adm = @(net localgroup Administrators 2>$null | Select-Object -Skip 6 | Where-Object { $_ -and $_ -notmatch '명령|command' } | ForEach-Object { ($_.Trim() -split '\\')[-1] })
  return ($adm -contains $u)
}

# ---- 프로세스/포트 ----
$PROCS = @(Get-WmiObject Win32_Process)
function Proc-Owner($p) { try { $o = $p.GetOwner(); if ($o.User) { return "$($o.Domain)\$($o.User)" } } catch {}; return "" }
$LISTEN = @{}
$ns = netstat -ano -p tcp 2>$null
foreach ($l in $ns) {
  if ($l -match '^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)') {
    $pid_ = [int]$Matches[3]; if (-not $LISTEN[$pid_]) { $LISTEN[$pid_] = @() }; $LISTEN[$pid_] += [int]$Matches[2]
  }
}
function Ports-Of([int]$procId) {
  $ids = @($procId) + @($PROCS | Where-Object { $_.ParentProcessId -eq $procId } | ForEach-Object { [int]$_.ProcessId })
  return (@($ids | ForEach-Object { $LISTEN[$_] }) | Where-Object { $_ } | Sort-Object -Unique)
}
try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]'Tls,Tls11,Tls12' } catch {}
try { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } } catch {}
function Http-Probe([int]$port) {
  # 반환 : @{Scheme; Headers(hashtable); Status; Location; ErrBody}
  foreach ($sc in @("https", "http")) {
    try {
      $req = [Net.HttpWebRequest]::Create("${sc}://127.0.0.1:$port/")
      $req.Method = "GET"; $req.Timeout = 4000; $req.AllowAutoRedirect = $false
      try { $resp = $req.GetResponse() } catch [Net.WebException] { $resp = $_.Exception.Response; if (-not $resp) { throw } }
      $h = @{}; foreach ($k in $resp.Headers.AllKeys) { $h[$k] = $resp.Headers[$k] }
      $r = @{ Scheme = $sc; Headers = $h; Status = [int]$resp.StatusCode; Location = $resp.Headers["Location"]; ErrBody = "" }
      $resp.Close()
      try {
        $req2 = [Net.HttpWebRequest]::Create("${sc}://127.0.0.1:$port/scv_notfound_$PID.html"); $req2.Timeout = 4000
        try { $resp2 = $req2.GetResponse() } catch [Net.WebException] { $resp2 = $_.Exception.Response }
        if ($resp2) { $sr = New-Object IO.StreamReader($resp2.GetResponseStream()); $r.ErrBody = $sr.ReadToEnd(); $resp2.Close() }
      } catch {}
      return $r
    } catch {}
  }
  return $null
}

# =====================================================================
#  1. 실행 중인 웹 서비스 탐지
# =====================================================================
$INST = @()

# ---- IIS ----
$w3 = Get-Service W3SVC -ErrorAction SilentlyContinue
if ($w3 -and $w3.Status -eq "Running") {
  Import-Module WebAdministration -ErrorAction SilentlyContinue
  $ver = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\InetStp" -ErrorAction SilentlyContinue).VersionString
  $sites = @(Get-Website -ErrorAction SilentlyContinue)
  $o = @{ T = "IIS"; Name = "IIS"; Ver = $ver; Root = "$env:windir\System32\inetsrv"; Conf = "$env:windir\System32\inetsrv\config\applicationHost.config"; User = "W3SVC"; Ports = @(); Sites = $sites; Pid = 0 }
  foreach ($s in $sites) { foreach ($b in $s.bindings.Collection) { if ($b.bindingInformation -match ':(\d+):') { $o.Ports += [int]$Matches[1] } } }
  $o.Ports = $o.Ports | Sort-Object -Unique
  $INST += $o
}

# ---- Apache (httpd.exe) ----
foreach ($p in ($PROCS | Where-Object { $_.Name -match '^(httpd|apache)\.exe$' })) {
  $parent = $PROCS | Where-Object { $_.ProcessId -eq $p.ParentProcessId } | Select-Object -First 1
  if ($parent -and $parent.Name -match '^(httpd|apache)\.exe$') { continue }
  $bin = $p.ExecutablePath; if (-not $bin) { continue }
  $cmd = "$($p.CommandLine)"
  $root = ""; $conf = ""
  if ($cmd -match '\s-d\s+"?([^"]+?)"?(\s|$)') { $root = $Matches[1] }
  if ($cmd -match '\s-f\s+"?([^"]+?)"?(\s|$)') { $conf = $Matches[1] }
  $V = & $bin -V 2>&1 | Out-String
  if (-not $root -and $V -match 'HTTPD_ROOT="([^"]+)"') { $root = $Matches[1] }
  if (-not $root) { $root = Split-Path (Split-Path $bin) }
  if (-not $conf -and $V -match 'SERVER_CONFIG_FILE="([^"]+)"') { $conf = $Matches[1] }
  $conf = Abs-Path $conf $root
  if ($INST | Where-Object { $_.T -eq "APACHE" -and $_.Conf -eq $conf }) { continue }
  $args_ = @("-d", $root, "-f", $conf)
  $files = @(& $bin @args_ -t -D DUMP_INCLUDES 2>&1 | ForEach-Object { if ("$_" -match '\(\S+\)\s+(.+)$') { $Matches[1].Trim() } } | Where-Object { Test-Path -LiteralPath $_ })
  if (-not $files) { $files = @($conf) }
  $ct = @(); foreach ($f in $files) { $ct += "##FILE $f"; $ct += Strip-Hash (Get-Content -LiteralPath $f) }
  $o = @{ T = "APACHE"; Pid = [int]$p.ProcessId; Name = "Apache(pid $($p.ProcessId))"; Bin = $bin; Root = $root; Conf = $conf; Files = $files; ConfText = $ct
          Modules = (& $bin @args_ -M 2>&1 | Out-String); Ver = ((& $bin -v 2>&1 | Out-String) -replace '(?s).*Server version:\s*([^\r\n]+).*', '$1')
          User = (Proc-Owner $p); WUsers = @($PROCS | Where-Object { $_.ParentProcessId -eq $p.ProcessId } | ForEach-Object { Proc-Owner $_ } | Sort-Object -Unique)
          Ports = (Ports-Of $p.ProcessId) }
  $INST += $o
}

# ---- Nginx (nginx.exe) ----
foreach ($p in ($PROCS | Where-Object { $_.Name -ieq 'nginx.exe' })) {
  $parent = $PROCS | Where-Object { $_.ProcessId -eq $p.ParentProcessId } | Select-Object -First 1
  if ($parent -and $parent.Name -ieq 'nginx.exe') { continue }
  $bin = $p.ExecutablePath; if (-not $bin) { continue }
  $cmd = "$($p.CommandLine)"; $prefix = Split-Path $bin; $conf = ""
  if ($cmd -match '\s-p\s+"?([^"]+?)"?(\s|$)') { $prefix = $Matches[1] }
  if ($cmd -match '\s-c\s+"?([^"]+?)"?(\s|$)') { $conf = $Matches[1] }
  if (-not $conf) { $conf = "conf\nginx.conf" }
  $conf = Abs-Path $conf $prefix
  if ($INST | Where-Object { $_.T -eq "NGINX" -and $_.Conf -eq $conf }) { continue }
  Push-Location $prefix
  $dump = @(& $bin -p "$prefix\" -c $conf -T 2>&1 | ForEach-Object { "$_" })
  $ver = (& $bin -v 2>&1 | Out-String) -replace '(?s).*nginx version:\s*([^\r\n]+).*', '$1'
  Pop-Location
  if (-not ($dump -match '^# configuration file ')) { $dump = @("# configuration file ${conf}:") + @(Get-Content -LiteralPath $conf) }
  $files = @(); $ct = @()
  foreach ($l in $dump) {
    if ($l -match '^# configuration file (.+):$') { $files += $Matches[1]; $ct += "##FILE $($Matches[1])"; continue }
    $x = $l -replace '(^|\s)#.*$', ''; if ($x -match '\S') { $ct += $x }
  }
  $INST += @{ T = "NGINX"; Pid = [int]$p.ProcessId; Name = "Nginx(pid $($p.ProcessId))"; Bin = $bin; Root = $prefix; Conf = $conf; Files = $files; ConfText = $ct; Ver = $ver.Trim()
              User = (Proc-Owner $p); WUsers = @($PROCS | Where-Object { $_.ParentProcessId -eq $p.ProcessId } | ForEach-Object { Proc-Owner $_ } | Sort-Object -Unique); Ports = (Ports-Of $p.ProcessId) }
}

# ---- Tomcat (java.exe Bootstrap 또는 tomcatN.exe 서비스) ----
foreach ($p in $PROCS) {
  $cmd = "$($p.CommandLine)"; $base = ""; $home_ = ""
  if ($p.Name -match '^java(w)?\.exe$' -and $cmd -match 'org\.apache\.catalina\.startup\.Bootstrap') {
    $base = Get-DArg $cmd "catalina.base"; $home_ = Get-DArg $cmd "catalina.home"
  } elseif ($p.Name -match '^tomcat\d*\.exe$') {
    $svc = ""; if ($cmd -match '//RS//(\S+)') { $svc = $Matches[1] }
    foreach ($rk in @("HKLM:\SOFTWARE\WOW6432Node\Apache Software Foundation\Procrun 2.0\$svc\Parameters\Java", "HKLM:\SOFTWARE\Apache Software Foundation\Procrun 2.0\$svc\Parameters\Java")) {
      $opt = (Get-ItemProperty $rk -ErrorAction SilentlyContinue).Options
      foreach ($x in @($opt)) { if ($x -match '^-Dcatalina\.base=(.+)$') { $base = $Matches[1] }; if ($x -match '^-Dcatalina\.home=(.+)$') { $home_ = $Matches[1] } }
    }
    if (-not $base) { $base = Split-Path (Split-Path $p.ExecutablePath) }
  } else { continue }
  if (-not $base) { $base = $home_ }; if (-not $home_) { $home_ = $base }
  if (-not $base -or ($INST | Where-Object { $_.T -eq "TOMCAT" -and $_.Root -eq $base })) { continue }
  $ver = ""
  $jar = Join-Path $home_ "lib\catalina.jar"
  if (Test-Path $jar) {
    try {
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      $z = [IO.Compression.ZipFile]::OpenRead($jar)
      $e = $z.Entries | Where-Object { $_.FullName -eq "org/apache/catalina/util/ServerInfo.properties" }
      if ($e) { $sr = New-Object IO.StreamReader($e.Open()); $txt = $sr.ReadToEnd(); $sr.Close(); if ($txt -match 'server\.info=([^\r\n]+)') { $ver = $Matches[1] } }
      $z.Dispose()
    } catch {}
  }
  $appweb = @(); foreach ($f in (Get-ChildItem "$base\webapps\*\WEB-INF\web.xml" -ErrorAction SilentlyContinue)) { $appweb += @{ F = $f.FullName; X = (Strip-Xml $f.FullName) } }
  $ctx = @(); foreach ($f in @("$base\conf\context.xml") + @(Get-ChildItem "$base\conf\Catalina\*\*.xml" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })) { if (Test-Path $f) { $ctx += @{ F = $f; X = (Strip-Xml $f) } } }
  $INST += @{ T = "TOMCAT"; Pid = [int]$p.ProcessId; Name = "Tomcat(pid $($p.ProcessId), $base)"; Root = $base; Home = $home_; Conf = "$base\conf\server.xml"; Ver = $ver
              Server = (Strip-Xml "$base\conf\server.xml"); Web = (Strip-Xml "$base\conf\web.xml"); Users = (Strip-Xml "$base\conf\tomcat-users.xml"); Ctx = $ctx; AppWeb = $appweb
              User = (Proc-Owner $p); Ports = (Ports-Of $p.ProcessId) }
}

# ---- JEUS (java.exe -Djeus.home) ----
foreach ($p in ($PROCS | Where-Object { "$($_.CommandLine)" -match '-Djeus\.home=' })) {
  $cmd = "$($p.CommandLine)"; $jh = ""; $sv = ""
  $jh = Get-DArg $cmd "jeus.home"; $sv = Get-DArg $cmd "jeus.server"
  if ($INST | Where-Object { $_.T -eq "JEUS" -and $_.Root -eq $jh -and $_.Server -eq $sv }) { continue }
  $fl = @(Get-ChildItem "$jh\domains", "$jh\config" -Recurse -Include domain.xml, JEUSMain.xml, accounts.xml, policies.xml, webcommon.xml, jeus-web-dd.xml, web.xml -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
  $x = @{}; foreach ($n in @("domain.xml", "JEUSMain.xml", "accounts.xml", "policies.xml", "webcommon.xml", "jeus-web-dd.xml", "web.xml")) { $x[$n] = (($fl | Where-Object { (Split-Path $_ -Leaf) -ieq $n }) | ForEach-Object { Strip-Xml $_ }) -join "`n" }
  $INST += @{ T = "JEUS"; Pid = [int]$p.ProcessId; Name = "JEUS(pid $($p.ProcessId), $sv)"; Root = $jh; Server = $sv; Files = $fl; X = $x; Conf = (@($fl | Where-Object { $_ -match 'domain\.xml$' })[0]); Ver = ""; User = (Proc-Owner $p); Ports = (Ports-Of $p.ProcessId) }
}

# ---- WebtoB (wsm.exe) ----
foreach ($p in ($PROCS | Where-Object { $_.Name -ieq 'wsm.exe' })) {
  $wd = Split-Path (Split-Path $p.ExecutablePath)
  if ($INST | Where-Object { $_.T -eq "WEBTOB" -and $_.Root -eq $wd }) { continue }
  $conf = "$wd\config\http.m"
  $INST += @{ T = "WEBTOB"; Pid = [int]$p.ProcessId; Name = "WebtoB(pid $($p.ProcessId), $wd)"; Root = $wd; Conf = $conf; ConfText = (Strip-Hash (Get-Content -LiteralPath $conf)); Ver = ""
              User = (Proc-Owner $p); Ports = (Ports-Of $p.ProcessId) }
}

# ---- 응답 헤더 수집 ----
if ($LIVE_CHECK) {
  foreach ($o in $INST) {
    $o.Probe = @()
    foreach ($pt in @($o.Ports)) { $pr = Http-Probe $pt; if ($pr) { $pr.Port = $pt; $o.Probe += $pr } }
  }
}

# =====================================================================
#  보고서 헤더
# =====================================================================
W "################################################################"
W " 웹 서비스 보안 취약점 점검 결과"
W " 기준 : KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드 웹 서비스 v1.0"
W "################################################################"
W " 호스트명 : $HOSTN"
W " IP       : $IP"
W (" OS       : " + (Get-WmiObject Win32_OperatingSystem).Caption)
W " 점검일시 : $TS"
W "################################################################"
W ""
W "[탐지된 웹 서비스 (실행 중인 프로세스/서비스 기준)]"
if (-not $INST) { W "  (탐지된 웹 서비스 없음)" }
$i = 0
foreach ($o in $INST) {
  $i++
  W "  - $($o.Name)"
  W "      버전       : $(if ($o.Ver) { $o.Ver } else { '확인불가' })"
  W "      실행 계정  : $($o.User) $(if ($o.WUsers) { '(하위 프로세스: ' + ($o.WUsers -join ' ') + ')' })"
  W "      설치/기준  : $($o.Root)"
  W "      설정 파일  : $($o.Conf)"
  W "      LISTEN 포트: $(@($o.Ports) -join ' ')"
  if ($o.T -eq "IIS") { foreach ($s in $o.Sites) { W "      사이트     : $($s.Name) [$($s.State)] $($s.PhysicalPath) ($((@($s.bindings.Collection) | ForEach-Object { $_.protocol + '/' + $_.bindingInformation }) -join ', '))" } }
  $d = Join-Path $RAW "inst_$i"; New-Item -ItemType Directory $d -Force | Out-Null
  if ($o.ConfText) { [IO.File]::WriteAllLines("$d\conf.txt", [string[]]$o.ConfText, $UTF8BOM) }
  foreach ($pr in @($o.Probe)) { if ($pr) { [IO.File]::AppendAllText("$d\headers.txt", "### $($pr.Scheme)://127.0.0.1:$($pr.Port)/ [$($pr.Status)]`r`n" + (($pr.Headers.Keys | ForEach-Object { "${_}: $($pr.Headers[$_])" }) -join "`r`n") + "`r`n", $UTF8BOM) } }
}
W ""
[IO.File]::WriteAllText($CSV, "항목코드,중요도,점검항목,판정,현황`r`n", $UTF8BOM)

Write-Host ""
Write-Host " =========================================================="
Write-Host "  웹 서비스 보안 취약점 점검을 시작합니다. ($HOSTN / $IP)"
Write-Host ("  탐지 : " + $(if ($INST) { ($INST | ForEach-Object { $_.Name }) -join "; " } else { "없음" }))
Write-Host " =========================================================="
Write-Host ""

function Insts([string[]]$types) { return @($INST | Where-Object { $types -contains $_.T }) }
function Server-Hdr($o) { return @($o.Probe | Where-Object { $_ -and $_.Headers["Server"] } | ForEach-Object { "$($_.Port)=" + $_.Headers["Server"] }) -join " " }

# ---- IIS 공통 ----
$IIS = @(Insts IIS)[0]
function IISCfg([string]$filter, [string]$name, [string]$site) {
  $ps = if ($site) { "IIS:\Sites\$site" } else { "MACHINE/WEBROOT/APPHOST" }
  $v = Get-WebConfigurationProperty -PSPath $ps -Filter $filter -Name $name -ErrorAction SilentlyContinue
  if ($v -ne $null -and $v.GetType().Name -eq "ConfigurationAttribute") { $v = $v.Value }
  return $v
}
function IISSitePath($s) { return [Environment]::ExpandEnvironmentVariables($s.PhysicalPath) }
function IISHandlers([string]$site) {
  $ps = if ($site) { "IIS:\Sites\$site" } else { "MACHINE/WEBROOT/APPHOST" }
  return @(Get-WebConfiguration -PSPath $ps -Filter "system.webServer/handlers/add" -ErrorAction SilentlyContinue)
}

# #####################################################################
#  2. 항목별 점검
# #####################################################################
$ADMIN_NAMES = @("admin", "administrator", "manager", "tomcat", "root", "role1", "both", "test", "user", "guest", "tomcatadmin", "jeus")
$WEAK_PW = @("", "tomcat", "admin", "password", "s3cret", "secret", "changeit", "manager", "root", "<must-be-changed>", "1234", "12345", "123456", "qwer1234", "admin123", "password1")

# ---------------- WEB-01 ----------------
It-Begin "WEB-01" "상" "Default 관리자 계정명 변경"
foreach ($o in (Insts TOMCAT, JEUS)) {
  if ($o.T -eq "TOMCAT") {
    $users = Xml-Tags $o.Users "user"
    $mg = @($users | Where-Object { (Xml-Attr $_ "roles") -match 'manager|admin' })
    if (-not $mg) { It-Add $o.Name "양호" "manager/admin 역할 계정 없음 (관리자 페이지 미사용)"; continue }
    $names = @($mg | ForEach-Object { Xml-Attr $_ "username" })
    EV "관리자 계정 : $($names -join ', ')"
    $bad = @($names | Where-Object { $ADMIN_NAMES -contains $_.ToLower() })
    if ($bad) { It-Add $o.Name "취약" "기본/추측 쉬운 관리자 계정명 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "관리자 계정명 : $($names -join ', ')" }
  } else {
    $names = @([regex]::Matches($o.X["accounts.xml"], '<name>\s*([^<\s]+)\s*</name>') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    if (-not $names) { It-Add $o.Name "수동점검" "accounts.xml 계정 확인 불가 - WebAdmin 에서 확인"; continue }
    $bad = @($names | Where-Object { @("administrator", "admin", "jeus", "root", "test") -contains $_.ToLower() })
    if ($bad) { It-Add $o.Name "취약" "기본/추측 쉬운 관리자 계정명 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "계정명 : $($names -join ', ')" }
  }
}
It-End "Tomcat, JEUS"

# ---------------- WEB-02 ----------------
It-Begin "WEB-02" "상" "취약한 비밀번호 사용 제한"
foreach ($o in (Insts TOMCAT, JEUS, IIS)) {
  switch ($o.T) {
    "TOMCAT" {
      $hash = Xml-Attr (@(Xml-Tags $o.Server "CredentialHandler")[0]) "algorithm"
      if (-not $hash) { $hash = Xml-Attr (@(Xml-Tags $o.Server "Realm" | Where-Object { $_ -match 'UserDatabaseRealm' })[0]) "digest" }
      EV "$($o.Name) 비밀번호 해시 알고리즘 : $(if ($hash) { $hash } else { '미설정(평문 저장)' })"
      $users = @(Xml-Tags $o.Users "user")
      if (-not $users) { It-Add $o.Name "양호" "tomcat-users.xml 에 등록 계정 없음"; break }
      $weak = @()
      foreach ($u in $users) {
        $un = Xml-Attr $u "username"; if (-not $un) { $un = Xml-Attr $u "name" }
        $pw = "$(Xml-Attr $u 'password')"; $r = ""
        if ($WEAK_PW -contains $pw.ToLower()) { $r = "기본/추측 쉬운 비밀번호" } elseif ($un -and $pw -ieq $un) { $r = "계정명과 동일" } elseif (-not $hash -and $pw.Length -lt 9) { $r = "9자 미만" }
        EV "계정 $un : 비밀번호 길이 $($pw.Length)자 $(if ($r) { '- ' + $r }) (값은 기록하지 않음)"
        if ($r) { $weak += "$un($r)" }
      }
      if ($weak) { It-Add $o.Name "취약" "취약한 비밀번호 : $($weak -join ', ')" }
      elseif ($hash) { It-Add $o.Name "양호" "비밀번호 암호화 저장 ($hash)" }
      else { It-Add $o.Name "수동점검" "비밀번호 평문 저장 - 복잡도 확인 및 CredentialHandler 암호화 권고" }
    }
    "JEUS" {
      $pws = @([regex]::Matches($o.X["accounts.xml"], '<password>\s*([^<]*)\s*</password>') | ForEach-Object { $_.Groups[1].Value })
      if (-not $pws) { It-Add $o.Name "수동점검" "accounts.xml 비밀번호 확인 불가"; break }
      $bad = @(); foreach ($pw in $pws) { if ($pw -match '^\{([^}]+)\}') { if ($Matches[1] -notmatch '^(SHA-?256|SHA-?384|SHA-?512|AES|SEED)$') { $bad += $Matches[1] } } else { $bad += "평문" } }
      if ($bad) { It-Add $o.Name "취약" "SHA-256 미만 또는 평문 저장 : $(($bad | Sort-Object -Unique) -join ', ')" } else { It-Add $o.Name "양호" "암호화 저장" }
    }
    "IIS" {
      $anon = @(); foreach ($s in $o.Sites) { $u = IISCfg "system.webServer/security/authentication/anonymousAuthentication" "userName" $s.Name; $pw = IISCfg "system.webServer/security/authentication/anonymousAuthentication" "password" $s.Name; if ($u -and $pw) { $anon += "$($s.Name):$u" } }
      $pools = @(Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue | Where-Object { $_.processModel.identityType -eq "SpecificUser" } | ForEach-Object { "$($_.Name):$($_.processModel.userName)" })
      EV "익명 인증 지정 계정 : $(if ($anon) { $anon -join ', ' } else { '없음' }) / 응용 프로그램 풀 지정 계정 : $(if ($pools) { $pools -join ', ' } else { '없음' })"
      It-Add $o.Name "수동점검" "IIS 는 Windows 계정 사용 - 관리자/지정 계정 비밀번호 복잡도는 OS 점검(WIN-08) 결과로 확인$(if ($anon -or $pools) { ' (지정 계정 존재)' })"
    }
  }
}
It-End "Tomcat, IIS, JEUS"

# ---------------- WEB-03 ----------------
It-Begin "WEB-03" "상" "비밀번호 파일 권한 관리"
foreach ($o in (Insts TOMCAT, JEUS, IIS)) {
  $pf = switch ($o.T) { "TOMCAT" { @("$($o.Root)\conf\tomcat-users.xml") } "JEUS" { @($o.Files | Where-Object { $_ -match '(accounts|policies)\.xml$' }) } "IIS" { @("$env:windir\System32\config\SAM") } }
  $bad = @(); $n = 0
  foreach ($f in $pf) {
    if (-not (Test-Path -LiteralPath $f)) { continue }; $n++
    EV (Acl-Desc $f)
    if ($o.T -eq "IIS") {
      $acl = Get-Acl -LiteralPath $f
      $other = @($acl.Access | Where-Object { $_.AccessControlType -eq "Allow" } | ForEach-Object { try { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { "" } } | Where-Object { @("S-1-5-18", "S-1-5-32-544") -notcontains $_ })
      if ($other) { $bad += "SAM(Administrators, SYSTEM 외 권한)" }
    } else { $w = Acl-Weak $f; if ($w) { $bad += "$(Split-Path $f -Leaf)($($w -join ','))" } }
  }
  if ($n -eq 0) { It-Add $o.Name "양호" "비밀번호 파일 없음" }
  elseif ($bad) { It-Add $o.Name "취약" "일반 사용자 접근 가능 : $($bad -join ', ')" }
  else { It-Add $o.Name "양호" "관리자/서비스 계정만 접근 가능" }
}
It-End "Tomcat, IIS, JEUS"

# ---------------- WEB-04 ----------------
It-Begin "WEB-04" "상" "웹 서비스 디렉터리 리스팅 방지 설정"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  switch ($o.T) {
    "APACHE" { $h = Apache-OptOn $o.ConfText "Indexes"; EVL $h; if ($h) { It-Add $o.Name "취약" "Options Indexes 설정 $(@($h).Count)곳" } else { It-Add $o.Name "양호" "Indexes 옵션 없음" } }
    "NGINX"  { $h = CGrep $o.ConfText '(^|[\s;{])autoindex\s+on'; EVL $h; if ($h) { It-Add $o.Name "취약" "autoindex on 설정" } else { It-Add $o.Name "양호" "autoindex 미사용(기본 off)" } }
    "TOMCAT" { $t = (@(Xml-Tags $o.Web "init-param") + @($o.AppWeb | ForEach-Object { Xml-Tags $_.X "init-param" })) | Where-Object { $_ -match '<param-name>\s*listings' -and $_ -match '<param-value>\s*true' }
               if ($t) { It-Add $o.Name "취약" "DefaultServlet listings=true" } else { It-Add $o.Name "양호" "listings=false(기본값)" } }
    "JEUS"   { if (($o.X["jeus-web-dd.xml"] + $o.X["webcommon.xml"]) -match '<allow-indexing>\s*true') { It-Add $o.Name "취약" "allow-indexing=true" } else { It-Add $o.Name "양호" "allow-indexing 미사용" } }
    "WEBTOB" { $h = @($o.ConfText | Where-Object { $_ -match 'Options' -and $_ -match 'Indexes' -and $_ -notmatch '-Indexes' }); EVL $h; if ($h) { It-Add $o.Name "취약" "Options Indexes 설정" } else { It-Add $o.Name "양호" "Indexes 미설정" } }
    "IIS"    { $bad = @(); foreach ($s in $o.Sites) { $v = IISCfg "system.webServer/directoryBrowse" "enabled" $s.Name; EV "$($s.Name) 디렉터리 검색 : $v"; if ($v -eq $true) { $bad += $s.Name } }
               if ($bad) { It-Add $o.Name "취약" "디렉터리 검색 사용 사이트 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "모든 사이트 디렉터리 검색 사용 안 함" } }
  }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-05 ----------------
It-Begin "WEB-05" "상" "지정하지 않은 CGI/ISAPI 실행 제한"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, WEBTOB, IIS)) {
  switch ($o.T) {
    "APACHE" { $mod = ($o.Modules -match 'cgid?_module'); $ex = Apache-OptOn $o.ConfText "ExecCGI"; $ah = CGrep $o.ConfText '^\s*(AddHandler|SetHandler)\s.*cgi-script'
               EVL $ex; EVL $ah
               if (-not $mod) { It-Add $o.Name "양호" "CGI 모듈 미사용" } elseif ($ex -or $ah) { It-Add $o.Name "취약" "ExecCGI/AddHandler cgi-script 로 실행 디렉터리 미제한" } else { It-Add $o.Name "양호" "CGI 실행을 ScriptAlias 디렉터리로 제한" } }
    "NGINX"  { $h = CGrep $o.ConfText '(fastcgi_pass|uwsgi_pass|scgi_pass)'; EVL $h; if ($h) { It-Add $o.Name "수동점검" "FastCGI 연동 $(@($h).Count)곳 - 실행 경로 제한 여부 확인" } else { It-Add $o.Name "양호" "CGI(FastCGI) 미사용" } }
    "TOMCAT" { if (Xml-Tags $o.Web "servlet-mapping" | Where-Object { $_ -match '<servlet-name>\s*cgi\s*<' }) { It-Add $o.Name "취약" "CGI 서블릿 매핑 활성화" } else { It-Add $o.Name "양호" "CGI 서블릿 매핑 비활성화(기본)" } }
    "WEBTOB" { $h = @($o.ConfText | Where-Object { $_ -match 'SVRTYPE\s*=\s*CGI' }); EVL $h; if ($h) { It-Add $o.Name "수동점검" "CGI 서버 설정 존재 - URI 제한 확인" } else { It-Add $o.Name "양호" "CGI 미사용" } }
    "IIS"    {
      $nlI = IISCfg "system.webServer/security/isapiCgiRestriction" "notListedIsapisAllowed"; $nlC = IISCfg "system.webServer/security/isapiCgiRestriction" "notListedCgisAllowed"
      $allowed = @(Get-WebConfiguration -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/isapiCgiRestriction/add" | Where-Object { $_.allowed -eq $true } | ForEach-Object { if ($_.description) { $_.description } else { $_.path } })
      EV "지정되지 않은 ISAPI 허용=$nlI, 지정되지 않은 CGI 허용=$nlC"; EV "허용된 ISAPI/CGI : $($allowed -join ', ')"
      if ($nlI -eq $true -or $nlC -eq $true) { It-Add $o.Name "취약" "지정되지 않은 ISAPI/CGI 모듈 실행 허용" }
      elseif ($allowed) { It-Add $o.Name "수동점검" "허용된 ISAPI/CGI $($allowed.Count)건 - 사용하지 않는 항목 해제 여부 확인" }
      else { It-Add $o.Name "양호" "ISAPI/CGI 실행 제한" }
    }
  }
}
It-End "Apache, Tomcat, Nginx, IIS, WebtoB"

# ---------------- WEB-06 ----------------
It-Begin "WEB-06" "상" "웹 서비스 상위 디렉터리 접근 제한 설정"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, WEBTOB, IIS)) {
  switch ($o.T) {
    "APACHE" { $ao = CGrep $o.ConfText '^\s*AllowOverride\s'; $ht = CGrep $o.ConfText '^\s*(AuthUserFile|AuthType|Require\s+valid-user)'; EVL $ao; EVL $ht
               if (($ao -match 'AllowOverride\s+(.*\s)?(AuthConfig|All)(\s|$)') -or $ht) { It-Add $o.Name "양호" "AllowOverride AuthConfig 또는 사용자 인증 설정 존재" } else { It-Add $o.Name "취약" "AllowOverride None (사용자 인증 기반 접근 제한 미설정)" } }
    "NGINX"  { $h = CGrep $o.ConfText 'auth_basic\s'; EVL $h; if ($h) { It-Add $o.Name "양호" "auth_basic 접근 제한 설정" } else { It-Add $o.Name "수동점검" "auth_basic 미설정 - 접근 제한 필요 디렉터리 확인" } }
    "TOMCAT" { if (($o.Server + ($o.Ctx | ForEach-Object { $_.X })) -match 'allowLinking\s*=\s*"true"') { It-Add $o.Name "취약" "Context allowLinking=true" } else { It-Add $o.Name "양호" "allowLinking 미설정" } }
    "WEBTOB" { if ($o.ConfText -match 'UpperDirRestrict\s*=\s*"?N') { It-Add $o.Name "취약" "UpperDirRestrict = N" } else { It-Add $o.Name "양호" "UpperDirRestrict 기본값(Y)" } }
    "IIS"    { $bad = @(); foreach ($s in $o.Sites) { $v = IISCfg "system.webServer/asp" "enableParentPaths" $s.Name; EV "$($s.Name) ASP 부모 경로 사용 : $v"; if ($v -eq $true) { $bad += $s.Name } }
               if ($bad) { It-Add $o.Name "취약" "부모 경로 사용 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "부모 경로 사용 안 함(False)" } }
  }
}
It-End "Apache, Tomcat, Nginx, IIS, WebtoB"

# ---------------- WEB-07 ----------------
It-Begin "WEB-07" "중" "웹 서비스 경로 내 불필요한 파일 제거"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  $f = @()
  switch ($o.T) {
    "APACHE" { foreach ($p in @("$($o.Root)\manual", "$($o.Root)\htdocs\manual")) { if (Test-Path $p) { $f += $p } }
               foreach ($r in (Dir-Values $o.ConfText "DocumentRoot")) { $r = Abs-Path $r $o.Root; foreach ($x in @("$r\index.html")) { if ((Test-Path $x) -and ((Get-Content $x -Raw) -match 'It works')) { $f += "$x(기본 페이지)" } } } }
    "NGINX"  { foreach ($r in @(Dir-Values $o.ConfText "root") + @("html")) { $r = Abs-Path $r $o.Root; foreach ($x in @("$r\index.html", "$r\50x.html")) { if ((Test-Path $x) -and ((Get-Content $x -Raw) -match 'Welcome to nginx')) { $f += "$x(기본 페이지)" } } }
               if (Test-Path "$($o.Root)\docs") { $f += "$($o.Root)\docs" } }
    "TOMCAT" { foreach ($p in @("docs", "examples", "host-manager")) { if (Test-Path "$($o.Root)\webapps\$p") { $f += "webapps\$p" } }
               if (Test-Path "$($o.Root)\webapps\ROOT\RELEASE-NOTES.txt") { $f += "webapps\ROOT\RELEASE-NOTES.txt" } }
    "JEUS"   { foreach ($p in @("$($o.Root)\docs", "$($o.Root)\samples")) { if (Test-Path $p) { $f += $p } } }
    "WEBTOB" { foreach ($p in @("$($o.Root)\docs\manuals", "$($o.Root)\samples")) { if (Test-Path $p) { $f += $p } } }
    "IIS"    { foreach ($p in @("$env:SystemDrive\inetpub\iissamples", "$env:windir\help\iishelp", "$env:ProgramFiles\Common Files\System\msadc\Samples", "$env:windir\System32\Inetsrv\IISADMPWD", "$env:SystemDrive\inetpub\scripts")) { if (Test-Path $p) { $f += $p } }
               foreach ($s in $o.Sites) { $r = IISSitePath $s; foreach ($x in @("iisstart.htm", "iisstart.png", "welcome.png")) { if (Test-Path "$r\$x") { $f += "$($s.Name):$x(기본 페이지)" } } } }
  }
  EV "$($o.Name) 불필요 파일 : $(if ($f) { $f -join ', ' } else { '없음' })"
  if ($f) { It-Add $o.Name "취약" "기본 생성 파일/디렉터리 존재 : $($f -join ', ')" } else { It-Add $o.Name "양호" "기본 샘플/매뉴얼 파일 없음" }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-08 ----------------
It-Begin "WEB-08" "하" "웹 서비스 파일 업로드 및 다운로드 용량 제한"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  switch ($o.T) {
    "APACHE" { $h = CGrep $o.ConfText '^\s*LimitRequestBody\s'; EVL $h
               if (-not $h) { It-Add $o.Name "취약" "LimitRequestBody 미설정" } elseif ($h -match 'LimitRequestBody\s+0\s*$') { It-Add $o.Name "취약" "LimitRequestBody 0(무제한)" } else { It-Add $o.Name "양호" "LimitRequestBody 설정" } }
    "NGINX"  { $h = CGrep $o.ConfText 'client_max_body_size'; EVL $h
               if ($h -match 'client_max_body_size\s+0\s*;') { It-Add $o.Name "취약" "client_max_body_size 0(무제한)" } elseif (-not $h) { It-Add $o.Name "양호" "미설정 (기본값 1m 제한)" } else { It-Add $o.Name "양호" "client_max_body_size 설정" } }
    "TOMCAT" { $mp = @(Xml-Tags $o.Server "Connector" | ForEach-Object { $v = Xml-Attr $_ "maxPostSize"; if ($v) { $v } else { "기본(2MB)" } }); EV "Connector maxPostSize : $($mp -join ' ')"
               if ($mp -match '^-\d') { It-Add $o.Name "취약" "maxPostSize 음수(무제한)" } else { It-Add $o.Name "양호" "maxPostSize : $($mp -join ' ')" } }
    "JEUS"   { if (($o.X["web.xml"] + $o.X["webcommon.xml"]) -match '<max-file-size>') { It-Add $o.Name "양호" "max-file-size 설정" } else { It-Add $o.Name "취약" "max-file-size 미설정" } }
    "WEBTOB" { if ($o.ConfText -match 'LimitRequestBody') { It-Add $o.Name "양호" "LimitRequestBody 설정" } else { It-Add $o.Name "취약" "LimitRequestBody 미설정" } }
    "IIS"    {
      $bad = @()
      foreach ($s in $o.Sites) {
        $site = "IIS:\Sites\$($s.Name)"
        $raw = Get-WebConfiguration -PSPath $site -Filter "system.webServer/security/requestFiltering/requestLimits" -ErrorAction SilentlyContinue
        $mac = IISCfg "system.webServer/security/requestFiltering/requestLimits" "maxAllowedContentLength" $s.Name
        $mre = IISCfg "system.webServer/asp/limits" "maxRequestEntityAllowed" $s.Name; $bl = IISCfg "system.webServer/asp/limits" "bufferingLimit" $s.Name
        $explicit = $false
        foreach ($cf in @("$(IISSitePath $s)\web.config", $IIS.Conf)) { if ((Test-Path $cf) -and ((Get-Content $cf -Raw) -match 'maxAllowedContentLength')) { $explicit = $true } }
        EV "$($s.Name) : maxAllowedContentLength=$mac (명시 설정 $explicit), ASP maxRequestEntityAllowed=$mre, bufferingLimit=$bl"
        if (-not $explicit) { $bad += "$($s.Name)(기본값 30MB)" }
      }
      if ($bad) { It-Add $o.Name "취약" "업로드 용량 명시적 제한 미설정 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "maxAllowedContentLength 설정" }
    }
  }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-09 ----------------
It-Begin "WEB-09" "상" "웹 서비스 프로세스 권한 제한"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  if ($o.T -eq "IIS") {
    $bad = @(); $all = @()
    foreach ($ap in (Get-ChildItem IIS:\AppPools -ErrorAction SilentlyContinue)) {
      $t = $ap.processModel.identityType; $u = $ap.processModel.userName; $all += "$($ap.Name)=$t$(if ($u) { '(' + $u + ')' })"
      if ("$t" -eq "LocalSystem" -or ("$t" -eq "SpecificUser" -and (Is-AdminAccount $u))) { $bad += $ap.Name }
    }
    EV "응용 프로그램 풀 ID : $($all -join ', ')"
    if ($bad) { It-Add $o.Name "취약" "관리자 권한 응용 프로그램 풀 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "응용 프로그램 풀이 ApplicationPoolIdentity 등 최소 권한 계정으로 구동" }
    continue
  }
  $acc = if ($o.WUsers) { @($o.WUsers) } else { @($o.User) }
  EV "$($o.Name) 실행 계정 : $($o.User) / 하위 : $(@($o.WUsers) -join ' ')"
  $bad = @($acc | Where-Object { Is-AdminAccount $_ })
  if ($bad) { It-Add $o.Name "취약" "관리자 권한 계정으로 구동 : $(($bad | Sort-Object -Unique) -join ', ')" } else { It-Add $o.Name "양호" "$($acc -join ', ') 계정으로 구동" }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-10 ----------------
It-Begin "WEB-10" "상" "불필요한 프록시 설정 제한"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, WEBTOB, JEUS, IIS)) {
  switch ($o.T) {
    "APACHE" { $pr = CGrep $o.ConfText '^\s*ProxyRequests\s+On'; $pp = CGrep $o.ConfText '^\s*(ProxyPass|ProxyPassMatch|ProxyPassReverse|BalancerMember)\s'; EVL $pr; EVL $pp
               if ($pr) { It-Add $o.Name "취약" "ProxyRequests On (포워드 프록시 개방)" } elseif ($pp) { It-Add $o.Name "수동점검" "리버스 프록시 설정 $(@($pp).Count)건 - 필요 여부 확인" } else { It-Add $o.Name "양호" "프록시 설정 없음" } }
    "NGINX"  { $pp = CGrep $o.ConfText 'proxy_pass\s'; EVL $pp; if ($pp) { It-Add $o.Name "수동점검" "proxy_pass $(@($pp).Count)건 - 필요 여부 확인" } else { It-Add $o.Name "양호" "프록시 설정 없음" } }
    "TOMCAT" { if (Xml-Tags $o.Server "Connector" | Where-Object { $_ -match 'proxyName|proxyPort' }) { It-Add $o.Name "수동점검" "Connector proxyName/proxyPort 설정 - 필요 여부 확인" } else { It-Add $o.Name "양호" "프록시 설정 없음" } }
    "WEBTOB" { if ($o.ConfText -match 'REVERSE_PROXY') { It-Add $o.Name "수동점검" "REVERSE_PROXY 설정 - 필요 여부 확인" } else { It-Add $o.Name "양호" "프록시 설정 없음" } }
    "JEUS"   { if (Test-Path "$($o.Root)\ReverseProxy") { It-Add $o.Name "수동점검" "ReverseProxy 애플리케이션 존재" } else { It-Add $o.Name "양호" "ReverseProxy 미사용" } }
    "IIS"    { $en = IISCfg "system.webServer/proxy" "enabled"; EV "ARR 프록시 사용 : $(if ($en -eq $null) { '미설치' } else { $en })"
               $rw = @(); foreach ($s in $o.Sites) { $rw += @(Get-WebConfiguration -PSPath "IIS:\Sites\$($s.Name)" -Filter "system.webServer/rewrite/rules/rule" -ErrorAction SilentlyContinue | Where-Object { $_.action.type -eq "Rewrite" -and $_.action.url -match '^https?://' } | ForEach-Object { "$($s.Name):$($_.name)" }) }
               if ($en -eq $true -or $rw) { It-Add $o.Name "수동점검" "프록시(ARR/Rewrite) 설정 : $($rw -join ', ') - 필요 여부 확인" } else { It-Add $o.Name "양호" "프록시 설정 없음" } }
  }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-11 ----------------
It-Begin "WEB-11" "중" "웹 서비스 경로 설정"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  $roots = @(); $def = @()
  if ($o.T -eq "JEUS") { It-Add $o.Name "수동점검" "애플리케이션 배포 경로가 기본 경로와 분리되어 있는지 확인"; continue }
  switch ($o.T) {
    "APACHE" { $roots = @(Dir-Values $o.ConfText "DocumentRoot" | ForEach-Object { Abs-Path $_ $o.Root }); $def = @("$($o.Root)\htdocs") }
    "NGINX"  { $roots = @(Dir-Values $o.ConfText "root" | ForEach-Object { Abs-Path $_ $o.Root }); if (-not $roots) { $roots = @("$($o.Root)\html") }; $def = @("$($o.Root)\html") }
    "TOMCAT" { $ab = @(Xml-Tags $o.Server "Host" | ForEach-Object { Xml-Attr $_ "appBase" }); if (-not $ab) { $ab = @("webapps") }; $roots = @($ab | ForEach-Object { Abs-Path $_ $o.Root }); $def = @("$($o.Root)\webapps") }
    "WEBTOB" { $roots = @($o.ConfText | Where-Object { $_ -match 'DOCROOT\s*=\s*"([^"]+)"' } | ForEach-Object { $Matches[1] }); $def = @("$($o.Root)\docs") }
    "IIS"    { $roots = @($o.Sites | ForEach-Object { IISSitePath $_ }); $def = @("$env:SystemDrive\inetpub\wwwroot") }
  }
  $roots = @($roots | ForEach-Object { $_.TrimEnd('\', '/') } | Sort-Object -Unique)
  $bad = @($roots | Where-Object { $r = $_; ($def | Where-Object { $_.TrimEnd('\') -ieq $r }) -or $r -match '^[A-Za-z]:\\?$|^[A-Za-z]:\\Windows' })
  EV "$($o.Name) 서비스 경로 : $($roots -join ', ')"
  if ($bad) { It-Add $o.Name "취약" "기본(또는 시스템) 경로 사용 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "별도 경로 사용 : $($roots -join ', ')" }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-12 ----------------
It-Begin "WEB-12" "중" "웹 서비스 링크 사용 금지"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  switch ($o.T) {
    "APACHE" { $h = Apache-OptOn $o.ConfText "FollowSymLinks"; EVL $h; if ($h) { It-Add $o.Name "취약" "Options FollowSymLinks 설정 $(@($h).Count)곳" } else { It-Add $o.Name "양호" "FollowSymLinks 미사용" } }
    "NGINX"  { if (CGrep $o.ConfText 'disable_symlinks\s+(on|if_not_owner)') { It-Add $o.Name "양호" "disable_symlinks 설정" } else { It-Add $o.Name "취약" "disable_symlinks 미설정(기본 off)" } }
    "TOMCAT" { if (($o.Server + ($o.Ctx | ForEach-Object { $_.X })) -match 'allowLinking\s*=\s*"true"') { It-Add $o.Name "취약" "allowLinking=true" } else { It-Add $o.Name "양호" "allowLinking 미설정(기본 false)" } }
    "JEUS"   { if ($o.X["jeus-web-dd.xml"] -match '<aliasing>|<alias-name>') { It-Add $o.Name "수동점검" "aliasing 설정 존재 - 불필요 여부 확인" } else { It-Add $o.Name "양호" "aliasing 미사용" } }
    "WEBTOB" { if ($o.ConfText -match '^\*ALIAS') { It-Add $o.Name "수동점검" "*ALIAS 설정 존재 - 불필요 여부 확인" } else { It-Add $o.Name "양호" "*ALIAS 미사용" } }
    "IIS"    { $lk = @(); foreach ($s in $o.Sites) { $r = IISSitePath $s; if (Test-Path $r) { $lk += @(Get-ChildItem $r -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -ieq ".lnk" -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Select-Object -First 20 | ForEach-Object { $_.FullName }) } }
               EVL $lk 20; if ($lk) { It-Add $o.Name "취약" "홈 디렉터리 내 바로가기/링크 $($lk.Count)개" } else { It-Add $o.Name "양호" "바로가기/링크 파일 없음" } }
  }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-13 ----------------
It-Begin "WEB-13" "상" "웹 서비스 설정 파일 노출 제한"
foreach ($o in (Insts TOMCAT, JEUS, IIS)) {
  if ($o.T -eq "IIS") {
    $bad = @()
    foreach ($s in $o.Sites) {
      $hm = @(IISHandlers $s.Name | Where-Object { $_.path -match '\*\.asax?$' -and $_.type -notmatch 'HttpForbiddenHandler' } | ForEach-Object { "$($s.Name):$($_.name)($($_.path))" })
      $rf = @(Get-WebConfiguration -PSPath "IIS:\Sites\$($s.Name)" -Filter "system.webServer/security/requestFiltering/fileExtensions/add" -ErrorAction SilentlyContinue | Where-Object { $_.fileExtension -match '^\.asax?$' -and $_.allowed -eq $true } | ForEach-Object { "$($s.Name):$($_.fileExtension) 허용" })
      $bad += $hm + $rf
    }
    EVL $bad
    if ($bad) { It-Add $o.Name "취약" "asa/asax 매핑 또는 요청 필터링 허용 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "asa/asax 매핑 없음, 요청 필터링 거부" }
    continue
  }
  $fl = if ($o.T -eq "TOMCAT") { @("$($o.Root)\conf\server.xml") + @($o.Ctx | ForEach-Object { $_.F }) } else { @($o.Files | Where-Object { $_ -match '(domain|jeus-web-dd)\.xml$' }) }
  $has = @(); $bad = @()
  foreach ($f in $fl) {
    if (-not (Test-Path $f)) { continue }
    if ((Strip-Xml $f) -match '<Resource[^>]*password=|<data-source|<datasource|<password>') { $has += (Split-Path $f -Leaf); EV ("DB 연결 정보 포함 : " + (Acl-Desc $f)); if (Acl-Weak $f) { $bad += (Split-Path $f -Leaf) } }
  }
  if (-not $has) { It-Add $o.Name "양호" "설정 파일에 DB 연결 정보 없음" } elseif ($bad) { It-Add $o.Name "취약" "DB 연결 정보 포함 파일에 일반 사용자 접근 가능 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "DB 연결 정보 포함 파일 접근 제한 : $($has -join ', ')" }
}
It-End "Tomcat, IIS, JEUS"

# ---------------- WEB-14 ----------------
It-Begin "WEB-14" "상" "웹 서비스 경로 내 파일의 접근 통제"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  $fl = switch ($o.T) {
    "APACHE" { @($o.Files) } "NGINX" { @($o.Files) }
    "TOMCAT" { @("server.xml", "web.xml", "tomcat-users.xml", "context.xml") | ForEach-Object { "$($o.Root)\conf\$_" } }
    "JEUS"   { @($o.Files | Where-Object { $_ -match '(domain|accounts|policies)\.xml$' }) }
    "WEBTOB" { @($o.Conf) }
    "IIS"    { @($IIS.Conf) + @($o.Sites | ForEach-Object { "$(IISSitePath $_)\web.config" }) }
  }
  $bad = @()
  foreach ($f in ($fl | Select-Object -First 50)) { if ($f -and (Test-Path -LiteralPath $f)) { $w = if ($o.T -eq "IIS") { Acl-Weak $f -WriteOnly } else { Acl-Weak $f }; if ($w) { $bad += "$f($($w -join ','))" } } }
  EVL $bad 20
  if ($bad) { It-Add $o.Name "취약" "주요 설정 파일에 불필요한 일반 사용자 권한 $($bad.Count)개" } else { It-Add $o.Name "양호" "주요 설정 파일 접근 권한 적절" }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-15 ----------------
It-Begin "WEB-15" "상" "웹 서비스의 불필요한 스크립트 매핑 제거"
foreach ($o in (Insts TOMCAT, JEUS, IIS)) {
  if ($o.T -eq "IIS") {
    $bad = @(); foreach ($s in $o.Sites) { $bad += @(IISHandlers $s.Name | Where-Object { $_.path -match '\.(htr|idc|stm|shtm|shtml|printer|htw|ida|idq)$' } | ForEach-Object { "$($s.Name):$($_.path)" }) }
    $bad = @($bad | Sort-Object -Unique); EVL $bad
    if ($bad) { It-Add $o.Name "취약" "취약한 확장자 매핑 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "취약한 확장자 매핑 없음" }
    continue
  }
  $txt = if ($o.T -eq "TOMCAT") { $o.Web } else { $o.X["web.xml"] + $o.X["webcommon.xml"] }
  $map = @(Xml-Tags $txt "servlet-mapping" | ForEach-Object { if ($_ -match '<servlet-name>\s*([^<\s]+)') { $Matches[1] } } | Sort-Object -Unique)
  $extra = @($map | Where-Object { @("default", "jsp", "jspx") -notcontains $_ })
  EV "$($o.Name) 서블릿 매핑 : $($map -join ', ')"
  if ($extra -match '^(cgi|ssi)$') { It-Add $o.Name "취약" "불필요 스크립트 매핑(cgi/ssi) : $($extra -join ', ')" } elseif ($extra) { It-Add $o.Name "수동점검" "기본 외 매핑 : $($extra -join ', ')" } else { It-Add $o.Name "양호" "기본 매핑(default, jsp)만 존재" }
}
It-End "Tomcat, IIS, JEUS"

# ---------------- WEB-16 ----------------
It-Begin "WEB-16" "중" "웹 서비스 헤더 정보 노출 제한"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  $sh = Server-Hdr $o; $xp = @($o.Probe | Where-Object { $_ -and $_.Headers["X-Powered-By"] } | ForEach-Object { $_.Headers["X-Powered-By"] }) -join " "
  if ($sh) { EV "$($o.Name) 실제 응답 Server 헤더 : $sh $(if ($xp) { '/ X-Powered-By : ' + $xp })" }
  $leak = if ($sh -match '/\d|\(') { "응답 헤더 버전 노출($sh)" } else { "" }
  switch ($o.T) {
    "APACHE" { $st = @(Dir-Values $o.ConfText "ServerTokens")[-1]; $ss = @(Dir-Values $o.ConfText "ServerSignature")[-1]; EV "ServerTokens=$st ServerSignature=$ss"
               if ($st -match '^(Prod|ProductOnly)$' -and $ss -ieq "Off" -and -not $leak) { It-Add $o.Name "양호" "ServerTokens Prod, ServerSignature Off" } else { It-Add $o.Name "취약" "ServerTokens=$st ServerSignature=$ss $leak" } }
    "NGINX"  { if ((CGrep $o.ConfText 'server_tokens\s+off') -and -not $leak) { It-Add $o.Name "양호" "server_tokens off" } else { It-Add $o.Name "취약" "server_tokens off 미설정 $leak" } }
    "TOMCAT" { if ((Xml-Tags $o.Server "Valve" | Where-Object { $_ -match 'ErrorReportValve' -and $_ -match 'showServerInfo\s*=\s*"false"' }) -and -not $leak) { It-Add $o.Name "양호" "ErrorReportValve showServerInfo=false" } else { It-Add $o.Name "취약" "showServerInfo 미설정 $leak" } }
    "JEUS"   { if (($o.X["JEUSMain.xml"] + $o.X["domain.xml"]) -match 'serverInfo=false') { It-Add $o.Name "양호" "serverInfo=false" } else { It-Add $o.Name "취약" "serverInfo=false 미설정 $leak" } }
    "WEBTOB" { if (($o.ConfText -match 'ServerTokens.*(Full|OS|Min|Major)') -or $leak) { It-Add $o.Name "취약" "ServerTokens 상세 정보 노출 $leak" } else { It-Add $o.Name "양호" "ServerTokens Prod 또는 기본값" } }
    "IIS"    {
      $rsh = IISCfg "system.webServer/security/requestFiltering" "removeServerHeader"
      $em = IISCfg "system.webServer/httpErrors" "errorMode"
      $xph = @(Get-WebConfiguration -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpProtocol/customHeaders/add" -ErrorAction SilentlyContinue | Where-Object { $_.name -eq "X-Powered-By" })
      EV "removeServerHeader=$rsh, httpErrors errorMode=$em, X-Powered-By 사용자 지정 헤더 : $(if ($xph) { '존재' } else { '없음' })"
      $r = @(); if ($leak -or ($rsh -ne $true -and -not $o.Probe)) { $r += "Server 헤더 버전 노출" }; if ($xph -or $xp) { $r += "X-Powered-By 노출" }; if ("$em" -eq "Detailed") { $r += "상세 오류 표시" }
      if ($r) { It-Add $o.Name "취약" ($r -join ', ') } else { It-Add $o.Name "양호" "서버 정보 헤더 노출 제한" }
    }
  }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-17 ----------------
It-Begin "WEB-17" "중" "웹 서비스 가상 디렉토리 삭제"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, WEBTOB)) {
  $h = switch ($o.T) {
    "APACHE" { CGrep $o.ConfText '^\s*(Alias|AliasMatch|ScriptAlias)\s' }
    "NGINX"  { CGrep $o.ConfText '(^|\s)alias\s' }
    "TOMCAT" { @(Xml-Tags $o.Server "Context") + @($o.Ctx | Where-Object { $_.F -match '\\Catalina\\' -and $_.F -notmatch '(manager|host-manager)\.xml$' } | ForEach-Object { $_.F }) }
    "WEBTOB" { @($o.ConfText | Where-Object { $_ -match 'URI\s*=.*RealPath' }) }
  }
  $h = @($h | Where-Object { $_ }); EVL $h 20
  if ($h) { It-Add $o.Name "수동점검" "가상 디렉터리 $($h.Count)건 - 불필요 여부 확인" } else { It-Add $o.Name "양호" "가상 디렉터리 없음" }
}
It-End "Apache, Tomcat, Nginx, WebtoB"

# ---------------- WEB-18 ----------------
It-Begin "WEB-18" "상" "웹 서비스 WebDAV 비활성화"
foreach ($o in (Insts APACHE, NGINX, WEBTOB, IIS)) {
  switch ($o.T) {
    "APACHE" { if (CGrep $o.ConfText '^\s*Dav\s+On') { It-Add $o.Name "취약" "Dav On 설정" } else { It-Add $o.Name "양호" "WebDAV 미사용" } }
    "NGINX"  { if (CGrep $o.ConfText 'dav_methods\s+(?!off)\w') { It-Add $o.Name "취약" "dav_methods 설정" } else { It-Add $o.Name "양호" "WebDAV 미사용" } }
    "WEBTOB" { if ($o.ConfText -match 'Method.*(PUT|DELETE|PROPFIND|MKCOL|COPY|MOVE)') { It-Add $o.Name "취약" "WebDAV 메소드 허용" } else { It-Add $o.Name "양호" "WebDAV 메소드 미허용" } }
    "IIS"    {
      $mod = Get-WebConfiguration -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/globalModules/add[@name='WebDAVModule']" -ErrorAction SilentlyContinue
      $en = @(); foreach ($s in $o.Sites) { if ((IISCfg "system.webServer/webdav/authoring" "enabled" $s.Name) -eq $true) { $en += $s.Name } }
      $isapi = @(Get-WebConfiguration -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/security/isapiCgiRestriction/add" | Where-Object { $_.path -match 'httpext\.dll' -and $_.allowed -eq $true })
      EV "WebDAV 모듈 : $(if ($mod) { '설치' } else { '미설치' }), 작성(authoring) 사용 사이트 : $($en -join ', '), httpext.dll 허용 : $(if ($isapi) { 'Y' } else { 'N' })"
      if ($en -or $isapi) { It-Add $o.Name "취약" "WebDAV 사용 : $($en -join ', ')" } elseif ($mod) { It-Add $o.Name "양호" "WebDAV 작성 기능 미사용 (모듈 설치됨 - 미사용 시 제거 권고)" } else { It-Add $o.Name "양호" "WebDAV 미설치" }
    }
  }
}
It-End "Apache, Nginx, IIS, WebtoB"

# ---------------- WEB-19 ----------------
It-Begin "WEB-19" "중" "웹 서비스 SSI(Server Side Includes) 사용 제한"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, WEBTOB, IIS)) {
  switch ($o.T) {
    "APACHE" { $h = @(@(Apache-OptOn $o.ConfText "Includes") + @(Apache-OptOn $o.ConfText "IncludesNOEXEC") | Where-Object { $_ }); EVL $h
               $fl = @(CGrep $o.ConfText '^\s*(AddOutputFilter|AddType|AddHandler).*(INCLUDES|server-parsed)'); if ($fl) { EV "[참고] SSI 필터/핸들러 설정 (Options Includes 없으면 미동작) :"; EVL $fl }
               if ($h) { It-Add $o.Name "취약" "Options Includes 설정" } else { It-Add $o.Name "양호" "Options Includes 미사용" } }
    "NGINX"  { if (CGrep $o.ConfText '(^|\s)ssi\s+on') { It-Add $o.Name "취약" "ssi on 설정" } else { It-Add $o.Name "양호" "SSI 미사용" } }
    "TOMCAT" { $all = $o.Web + (($o.AppWeb | ForEach-Object { $_.X }) -join "`n"); if (@(Xml-Tags $all "servlet-mapping") + @(Xml-Tags $all "filter-mapping") | Where-Object { $_ -match '>\s*ssi(servlet|filter)?\s*<' }) { It-Add $o.Name "취약" "SSI 서블릿/필터 매핑" } else { It-Add $o.Name "양호" "SSI 미사용(기본)" } }
    "WEBTOB" { if ($o.ConfText -match 'SVRTYPE\s*=\s*SSI') { It-Add $o.Name "취약" "SSI 서버 설정" } else { It-Add $o.Name "양호" "SSI 미사용" } }
    "IIS"    { $bad = @(); foreach ($s in $o.Sites) { $bad += @(IISHandlers $s.Name | Where-Object { $_.path -match '\.(shtml|shtm|stm)$' } | ForEach-Object { "$($s.Name):$($_.path)" }) }
               $bad = @($bad | Sort-Object -Unique); EVL $bad; if ($bad) { It-Add $o.Name "취약" "SSI 확장자 매핑 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "SSI 매핑 없음" } }
  }
}
It-End "Apache, Nginx, IIS, WebtoB"

# ---------------- WEB-20 ----------------
It-Begin "WEB-20" "상" "SSL/TLS 활성화"
foreach ($o in (Insts APACHE, NGINX, WEBTOB, IIS)) {
  switch ($o.T) {
    "APACHE" { if (($o.Modules -match 'ssl_module') -and (CGrep $o.ConfText '^\s*SSLEngine\s+on')) { It-Add $o.Name "양호" "SSLEngine on" } else { It-Add $o.Name "취약" "SSL/TLS 미설정" } }
    "NGINX"  { if (CGrep $o.ConfText '(listen\s.*\sssl([\s;]|$)|^\s*ssl\s+on)') { It-Add $o.Name "양호" "listen ... ssl 설정" } else { It-Add $o.Name "취약" "SSL/TLS 미설정" } }
    "WEBTOB" { if ($o.ConfText -match 'SSLFLAG\s*=\s*Y') { It-Add $o.Name "양호" "SSLFLAG = Y" } else { It-Add $o.Name "취약" "SSL 미설정" } }
    "IIS"    { $bad = @(); foreach ($s in $o.Sites) { $pr = @($s.bindings.Collection | ForEach-Object { $_.protocol }); EV "$($s.Name) 바인딩 : $($pr -join ', ')"; if ($pr -notcontains "https") { $bad += $s.Name } }
               if ($bad) { It-Add $o.Name "취약" "HTTPS 바인딩 없는 사이트 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "모든 사이트 HTTPS 바인딩" } }
  }
}
It-End "Apache, Nginx, IIS, WebtoB"

# ---------------- WEB-21 ----------------
It-Begin "WEB-21" "중" "HTTP 리디렉션"
foreach ($o in (Insts APACHE, NGINX, WEBTOB, IIS)) {
  $lv = @($o.Probe | Where-Object { $_ -and $_.Scheme -eq "http" -and "$($_.Location)" -match '^https:' })
  $plain = @($o.Probe | Where-Object { $_ -and $_.Scheme -eq "http" })
  if ($o.T -eq "IIS") {
      $nores = @()
      $h = @()
      foreach ($s in $o.Sites) {
        $hasHttp = @($s.bindings.Collection | Where-Object { $_.protocol -eq "http" }).Count -gt 0
        if (-not $hasHttp) { continue }
        $rd = (IISCfg "system.webServer/httpRedirect" "enabled" $s.Name) -eq $true -and "$(IISCfg 'system.webServer/httpRedirect' 'destination' $s.Name)" -match '^https:'
        $rw = @(Get-WebConfiguration -PSPath "IIS:\Sites\$($s.Name)" -Filter "system.webServer/rewrite/rules/rule" -ErrorAction SilentlyContinue | Where-Object { $_.action.type -eq "Redirect" -and $_.action.url -match '^https:' })
        $ssl = "$(Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $s.Name -Filter 'system.webServer/security/access' -Name sslFlags -ErrorAction SilentlyContinue)" -match 'Ssl'
        EV "$($s.Name) : HTTP 리디렉션=$rd, URL Rewrite HTTPS 규칙=$($rw.Count), SSL 필요=$ssl"
        if (-not ($rd -or $rw -or $ssl)) { $nores += $s.Name } else { $h += $s.Name }
      }
      if ($nores) { It-Add $o.Name "취약" "HTTPS 리디렉션 미설정 사이트 : $($nores -join ', ')" } else { It-Add $o.Name "양호" "HTTP 접근 시 HTTPS 리디렉션 또는 SSL 필요 설정" }
      continue
  }
  switch ($o.T) {
    "APACHE" { $h = CGrep $o.ConfText '^\s*(Redirect(Match|Permanent)?|RewriteRule)\s.*https://' }
    "NGINX"  { $h = CGrep $o.ConfText '(return\s+30[1278]\s+https://|rewrite\s.*https://)' }
    "WEBTOB" { $h = @($o.ConfText | Where-Object { $_ -match 'URLRewrite\s*=\s*Y' }) }
  }
  EVL $h
  if ($h -or $lv) { It-Add $o.Name "양호" "HTTP -> HTTPS 리디렉션 설정" } elseif ($o.Probe -and -not $plain) { It-Add $o.Name "양호" "평문 HTTP 서비스 포트 없음" } else { It-Add $o.Name "취약" "HTTPS 리디렉션 미설정" }
}
It-End "Apache, Nginx, IIS, WebtoB"

# ---------------- WEB-22 ----------------
It-Begin "WEB-22" "하" "에러 페이지 관리"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  $leak = @($o.Probe | Where-Object { $_ -and $_.ErrBody -match 'Apache/\d|nginx/\d|Apache Tomcat/\d|JEUS \d|WebtoB \d|Server at .* Port|Microsoft-IIS/\d|Detailed Error|상세 오류|Stack Trace' } | ForEach-Object { "port $($_.Port)" })
  if ($o.T -eq "IIS") {
    $em = IISCfg "system.webServer/httpErrors" "errorMode"; $ce = @(); foreach ($s in $o.Sites) { $m = Get-WebConfigurationProperty -PSPath "IIS:\Sites\$($s.Name)" -Filter "system.web/customErrors" -Name mode -ErrorAction SilentlyContinue; if ("$m" -eq "Off") { $ce += $s.Name } }
    EV "httpErrors errorMode=$em, ASP.NET customErrors Off 사이트 : $($ce -join ', ')"
    if ($leak -or "$em" -eq "Detailed" -or $ce) { It-Add $o.Name "취약" "상세 오류 노출 (errorMode=$em$(if ($ce) { ', customErrors Off: ' + ($ce -join ',') }))" }
    elseif ("$em" -eq "Custom") { It-Add $o.Name "양호" "사용자 지정 오류 페이지" }
    else { It-Add $o.Name "취약" "errorMode=$em - '사용자 지정 오류 페이지'(Custom) 미설정" }
    continue
  }
  $h = switch ($o.T) {
    "APACHE" { CGrep $o.ConfText '^\s*ErrorDocument\s' } "NGINX" { CGrep $o.ConfText 'error_page\s' }
    "TOMCAT" { @([regex]::Matches($o.Web + (($o.AppWeb | ForEach-Object { $_.X }) -join ''), '<error-code>\s*\d+') | ForEach-Object { $_.Value -replace '\s', '' } | Sort-Object -Unique) }
    "JEUS"   { @([regex]::Matches($o.X["web.xml"] + $o.X["webcommon.xml"], '<error-code>\s*\d+') | ForEach-Object { $_.Value }) }
    "WEBTOB" { @($o.ConfText | Where-Object { $_ -match 'ERRORDOCUMENT' }) }
  }
  EVL $h
  if ($leak) { It-Add $o.Name "취약" "에러 페이지에 서버 정보 노출 : $($leak -join ', ')" } elseif ($h) { It-Add $o.Name "양호" "에러 페이지 별도 지정" } else { It-Add $o.Name "취약" "에러 페이지 별도 지정 없음" }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-23 ----------------
It-Begin "WEB-23" "중" "LDAP 알고리즘 적절하게 구성"
foreach ($o in (Insts TOMCAT)) {
  $l = @(Xml-Tags $o.Server "Realm" | Where-Object { $_ -match 'JNDIRealm' })
  if (-not $l) { It-Add $o.Name "양호" "LDAP(JNDIRealm) 미사용"; continue }
  $dg = Xml-Attr $l[0] "digest"; if (-not $dg) { $dg = Xml-Attr (@(Xml-Tags $o.Server "CredentialHandler")[0]) "algorithm" }
  if ($dg -match '^SHA-?(256|384|512)$|^SHA3-') { It-Add $o.Name "양호" "digest=$dg" } else { It-Add $o.Name "취약" "digest=$dg (SHA-256 이상 권고)" }
}
It-End "Tomcat"

# ---------------- WEB-24 ----------------
It-Begin "WEB-24" "중" "별도의 업로드 경로 사용 및 권한 설정"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  $roots = switch ($o.T) {
    "APACHE" { @(Dir-Values $o.ConfText "DocumentRoot" | ForEach-Object { Abs-Path $_ $o.Root }) }
    "NGINX"  { @(Dir-Values $o.ConfText "root" | ForEach-Object { Abs-Path $_ $o.Root }) }
    "TOMCAT" { @("$($o.Root)\webapps") } "JEUS" { @("$($o.Root)\domains") }
    "WEBTOB" { @($o.ConfText | Where-Object { $_ -match 'DOCROOT\s*=\s*"([^"]+)"' } | ForEach-Object { $Matches[1] }) }
    "IIS"    { @($o.Sites | ForEach-Object { IISSitePath $_ }) }
  }
  $up = @(); foreach ($r in $roots) { if (Test-Path $r) { $up += @(Get-ChildItem $r -Recurse -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(upload|uploads|upfile|attach.*|files)$' } | Select-Object -First 20 | ForEach-Object { $_.FullName }) } }
  $bad = @(); foreach ($u in $up) { EV (Acl-Desc $u); $w = Acl-Weak $u -WriteOnly; if ($w) { $bad += "$u($($w -join ','))" } }
  if ($bad) { It-Add $o.Name "취약" "웹 경로 내 업로드 디렉터리에 일반 사용자 쓰기 권한 : $($bad -join ', ')" }
  elseif ($up) { It-Add $o.Name "수동점검" "웹 경로 내 업로드 디렉터리 존재 - 별도 경로 분리 및 실행 제한 확인" }
  else { It-Add $o.Name "수동점검" "웹 경로 내 업로드 디렉터리 미발견 - 애플리케이션 업로드 경로 설정 확인" }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-25 ----------------
It-Begin "WEB-25" "상" "주기적 보안 패치 및 벤더 권고사항 적용"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  $v = if ($o.Ver) { $o.Ver } else { "확인불가" }
  if ($o.T -eq "IIS") { $hf = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1; $v = "$v (최근 OS 패치 $($hf.HotFixID) $(if ($hf) { $hf.InstalledOn.ToString('yyyy-MM-dd') }))" }
  It-Add $o.Name "수동점검" "버전 $v - 벤더 최신 보안 패치와 비교 및 패치 정책 수립 여부 확인"
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# ---------------- WEB-26 ----------------
It-Begin "WEB-26" "중" "로그 디렉터리 및 파일 권한 설정"
foreach ($o in (Insts APACHE, NGINX, TOMCAT, JEUS, WEBTOB, IIS)) {
  $ld = switch ($o.T) {
    "APACHE" { @(@(Dir-Values $o.ConfText "ErrorLog") + @(Dir-Values $o.ConfText "CustomLog") | Where-Object { $_ -notmatch '^\|' } | ForEach-Object { Split-Path (Abs-Path (($_ -split '\s+')[0]) $o.Root) }) }
    "NGINX"  { @(@(Dir-Values $o.ConfText "error_log") + @(Dir-Values $o.ConfText "access_log") | Where-Object { $_ -notmatch '^(off|syslog:|stderr)' } | ForEach-Object { Split-Path (Abs-Path (($_ -split '\s+')[0]) $o.Root) }) + @("$($o.Root)\logs") }
    "TOMCAT" { @("$($o.Root)\logs") }
    "JEUS"   { @(Get-ChildItem "$($o.Root)\domains" -Recurse -Directory -Filter logs -ErrorAction SilentlyContinue | Select-Object -First 10 | ForEach-Object { $_.FullName }) }
    "WEBTOB" { @("$($o.Root)\log") }
    "IIS"    { @($o.Sites | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.logFile.directory) }) + @("$env:SystemDrive\inetpub\logs\LogFiles", "$env:windir\System32\LogFiles") }
  }
  $ld = @($ld | Where-Object { $_ -and (Test-Path $_) } | Sort-Object -Unique)
  $bad = @()
  foreach ($l in $ld) {
    EV (Acl-Desc $l)
    $w = Acl-Weak $l; if ($w) { $bad += "$l($($w -join ','))" }
    $wf = @(Get-ChildItem $l -File -ErrorAction SilentlyContinue | Select-Object -First 30 | Where-Object { Acl-Weak $_.FullName }); if ($wf) { $bad += "$l(일반 사용자 접근 가능 파일 $($wf.Count)개 이상)" }
  }
  if (-not $ld) { It-Add $o.Name "수동점검" "로그 경로 확인 불가" } elseif ($bad) { It-Add $o.Name "취약" "로그에 일반 사용자 접근 권한 : $($bad -join ', ')" } else { It-Add $o.Name "양호" "로그 디렉터리/파일에 일반 사용자 권한 없음" }
}
It-End "Apache, Tomcat, Nginx, IIS, JEUS, WebtoB"

# =====================================================================
#  결과 요약
# =====================================================================
$tot = $CNT["양호"] + $CNT["취약"] + $CNT["수동점검"] + $CNT["N/A"]
W "################################################################"
W " 점검 결과 요약"
W "################################################################"
W "  전체 항목 : $tot"
W "  양호      : $($CNT['양호'])"
W "  취약      : $($CNT['취약'])"
W "  수동점검  : $($CNT['수동점검'])"
W "  N/A       : $($CNT['N/A'])"
Write-Host ""
Write-Host " =========================================================="
Write-Host ("  점검 완료 - 전체 {0} / 양호 {1} / 취약 {2} / 수동점검 {3} / N/A {4}" -f $tot, $CNT['양호'], $CNT['취약'], $CNT['수동점검'], $CNT['N/A'])
Write-Host "  결과 폴더 : $OUT"
Write-Host " =========================================================="
Write-Host ""
