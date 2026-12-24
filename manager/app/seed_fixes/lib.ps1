# =====================================================================
#  SCV 자동 조치 공통 함수 (Windows, PowerShell 2.0 이상)
#  $FX_MODE : preview | apply | rollback.  변경 전 값은 $FX_DIR\manifest.txt 에 순서대로 기록하고 거꾸로 되돌린다.
#    R|경로|이름|있었는지|종류|이전값(b64)|새값(b64)     레지스트리(HKLM)
#    P|키|있었는지|이전값(b64)|새값(b64)                로컬 보안 정책(secedit)
#    S|서비스|이전 시작 유형|이전 실행 여부|새 시작 유형|새 실행 여부
#    L|로그 이름|이전 크기|새 크기                       이벤트 로그
#    B|어댑터 번호|이전값|새값                            NetBIOS
#    I|필터|속성|사이트|이전값(b64)|새값(b64)            IIS 속성
#    X|헤더 이름|값(b64)                                  IIS 사용자 지정 헤더 삭제
#    N|공유 이름|경로(b64)                                기본 공유(C$, ADMIN$) 해제
#    D|경로|이름                                          되돌릴 수 없는 레지스트리 값 삭제(값은 보관하지 않음)
#  대상 시스템을 직접 읽고 쓰는 함수는 FXP- 로 시작한다 (시험할 때 이 함수만 바꿔 끼운다).
# =====================================================================
$ErrorActionPreference = "Stop"
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}

function FXP-IsAdmin { (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function FXP-Protect($dir) { & icacls.exe $dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null; if ($LASTEXITCODE -ne 0) { throw "백업 폴더 권한 설정 실패" } }
function FXP-DomainRole { [int](Get-WmiObject Win32_ComputerSystem).DomainRole }
function FXP-RegGet($path, $name) {
  $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path)
  if ($k -eq $null) { return $null }
  try {
    if (@($k.GetValueNames()) -notcontains $name) { return $null }
    return @{ Value = $k.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames); Kind = "$($k.GetValueKind($name))" }
  } finally { $k.Close() }
}
function FXP-RegSet($path, $name, $value, $kind) {
  $k = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey($path)
  try {
    if ($kind -eq "DWord") { $k.SetValue($name, [int]$value, [Microsoft.Win32.RegistryValueKind]::DWord) }
    else { $k.SetValue($name, "$value", [Microsoft.Win32.RegistryValueKind]$kind) }
  } finally { $k.Close() }
}
function FXP-RegDel($path, $name) {
  $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path, $true)
  if ($k -ne $null) { try { $k.DeleteValue($name, $false) } finally { $k.Close() } }
}
function FXP-SecExport { # 로컬 보안 정책을 키=값 표로
  $f = "$FX_TMP\export.inf"; if (Test-Path $f) { Remove-Item $f -Force }
  & secedit.exe /export /cfg $f /quiet | Out-Null
  if (-not (Test-Path $f)) { throw "로컬 보안 정책을 읽을 수 없습니다 (secedit)" }
  $h = @{}
  foreach ($l in (Get-Content $f)) { if ($l -match '^\s*([A-Za-z]+)\s*=\s*(.*)$') { $h[$matches[1]] = $matches[2].Trim() } }
  return $h
}
function FXP-SecApply($inf) {
  $f = "$FX_TMP\apply.inf"; $db = "$FX_TMP\apply.sdb"; if (Test-Path $db) { Remove-Item $db -Force }
  [IO.File]::WriteAllText($f, $inf, [Text.Encoding]::Unicode)
  & secedit.exe /configure /db $db /cfg $f /areas SECURITYPOLICY USER_RIGHTS /quiet | Out-Null
  if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3) { throw "로컬 보안 정책 적용 실패 (secedit 종료 코드 $LASTEXITCODE)" }
}
function FXP-SvcGet($name) {
  $s = Get-WmiObject Win32_Service -Filter "Name='$name'"
  if (-not $s) { return $null }
  $m = switch ("$($s.StartMode)") { "Auto" { "auto" } "Manual" { "demand" } "Disabled" { "disabled" } default { "$($s.StartMode)".ToLower() } }
  if ($m -eq "auto") { $d = FXP-RegGet "SYSTEM\CurrentControlSet\Services\$name" "DelayedAutostart"; if ($d -and $d.Value -eq 1) { $m = "delayed-auto" } }
  return @{ Start = $m; Running = ("$($s.State)" -eq "Running") }
}
function FXP-SvcSet($name, $start, $running) {
  & sc.exe config $name start= $start | Out-Null
  if ($LASTEXITCODE -ne 0) { throw "$name 시작 유형 변경 실패 (sc 종료 코드 $LASTEXITCODE)" }
  if ($running) { Start-Service $name } else { Stop-Service $name -Force }
}
function FXP-SvcRestart($name) { Restart-Service $name -Force }
function FXP-LogGet($name) { foreach ($l in (& wevtutil.exe gl $name)) { if ($l -match 'maxSize:\s*(\d+)') { return [long]$matches[1] } }; return $null }
function FXP-LogSet($name, $size) { & wevtutil.exe sl $name "/ms:$size"; if ($LASTEXITCODE -ne 0) { throw "$name 로그 크기 변경 실패" } }
function FXP-NbList { @(Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "IPEnabled=True" | ForEach-Object { @{ Index = [int]$_.Index; Name = "$($_.Description)"; Value = [int]$_.TcpipNetbiosOptions } }) }
function FXP-NbSet($index, $value) {
  $r = (Get-WmiObject Win32_NetworkAdapterConfiguration -Filter "Index=$index").SetTcpipNetbios($value)
  if ($r.ReturnValue -ne 0 -and $r.ReturnValue -ne 1) { throw "NetBIOS 설정 실패 (코드 $($r.ReturnValue))" }
}
function FXP-ShareList { # 기본 공유만 (IPC$ 와 일반 공유 제외)
  @(Get-WmiObject Win32_Share | Where-Object { [long]$_.Type -eq 2147483648 -and $_.Name -match '^([A-Z]|ADMIN)\$$' } | ForEach-Object { @{ Name = "$($_.Name)"; Path = "$($_.Path)" } })
}
function FXP-ShareDel($name) { & net.exe share $name /delete /y | Out-Null; if ($LASTEXITCODE -ne 0) { throw "$name 공유 해제 실패 (net 종료 코드 $LASTEXITCODE)" } }
function FXP-ShareAdd($name, $path) {
  if ($name -eq 'ADMIN$') { & net.exe share $name | Out-Null } else { & net.exe share "$name=$path" | Out-Null }
  if ($LASTEXITCODE -ne 0) { throw "$name 공유 복원 실패 (net 종료 코드 $LASTEXITCODE)" }
}
# 최대 사용 기간을 넘긴 비밀번호를 쓰는, 만료가 적용되는 로컬 계정
function FXP-OldPw($days) {
  $r = @()
  foreach ($u in @(Get-WmiObject Win32_UserAccount -Filter "LocalAccount=True AND Disabled=False AND PasswordExpires=True")) {
    $a = [ADSI]"WinNT://$env:COMPUTERNAME/$($u.Name),user"
    if ([double]"$($a.PasswordAge)" -gt $days * 86400) { $r += "$($u.Name)" }
  }
  return $r
}
# 이 서버의 TCP 포트에 지금 붙어 있는 접속 수
function FXP-Conn($port) { @(& netstat.exe -an | Where-Object { $_ -match "^\s*TCP\s+\S+:$port\s+\S+\s+ESTABLISHED" }).Count }
function FXP-ShareUsers($name) { @(Get-WmiObject Win32_ServerConnection -ErrorAction SilentlyContinue | Where-Object { $_.ShareName -eq $name } | ForEach-Object { "$($_.ComputerName)" }) }
function FXP-RegNames($path) { $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($path); if (-not $k) { return @() }; $r = @($k.GetValueNames()) + @($k.GetSubKeyNames()); $k.Close(); @($r) }
function FXP-SiteFile($site) {
  $p = [Environment]::ExpandEnvironmentVariables("$((Get-Item "IIS:\Sites\$site").physicalPath)")
  if ($p -and (Test-Path -LiteralPath $p)) { Get-ChildItem -LiteralPath $p -Recurse -ErrorAction SilentlyContinue | Where-Object { -not $_.PSIsContainer } | Select-Object -First 1 | ForEach-Object { $_.FullName } }
}
function FXP-FtpSites { @(Get-ChildItem IIS:\Sites | Where-Object { @($_.bindings.Collection | ForEach-Object { $_.protocol }) -contains 'ftp' } | ForEach-Object { $_.Name }) }
function FXP-IisReady {
  if (-not (Get-Service W3SVC, FTPSVC -ErrorAction SilentlyContinue)) { return $false }
  try { Import-Module WebAdministration -ErrorAction Stop; return $true } catch { return $false }
}
function FXP-IisSites { @(Get-ChildItem IIS:\Sites | Where-Object { @($_.bindings.Collection | ForEach-Object { $_.protocol }) -match '^https?$' } | ForEach-Object { $_.Name }) }
function FXP-IisGet($filter, $name, $site) {
  $p = if ($site) { "IIS:\Sites\$site" } else { "MACHINE/WEBROOT/APPHOST" }
  $v = Get-WebConfigurationProperty -PSPath $p -Filter $filter -Name $name -ErrorAction SilentlyContinue
  if ($v -ne $null -and $v.PSObject.Properties["Value"]) { $v = $v.Value }
  if ($v -eq $null) { return $null }
  return "$v"
}
function FXP-IisSet($filter, $name, $site, $value) {
  $a = @{ PSPath = "MACHINE/WEBROOT/APPHOST"; Filter = $filter; Name = $name; Value = $value }
  if ($site) { $a["Location"] = $site }
  Set-WebConfigurationProperty @a
}
function FXP-IisHeaderGet($name) {
  $h = @(Get-WebConfiguration -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpProtocol/customHeaders/add" | Where-Object { $_.name -eq $name })
  if ($h) { return "$($h[0].value)" }; return $null
}
function FXP-IisHeaderDel($name) { Remove-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpProtocol/customHeaders" -Name "." -AtElement @{ name = $name } }
function FXP-IisHeaderAdd($name, $value) { Add-WebConfigurationProperty -PSPath "MACHINE/WEBROOT/APPHOST" -Filter "system.webServer/httpProtocol/customHeaders" -Name "." -Value @{ name = $name; value = $value } }
#@@MOCK@@

$FX_ROOT = "$env:ProgramData\scv-fix"
$FX_DIR = "$FX_ROOT\$FX_JOB"
$FX_M = "$FX_DIR\manifest.txt"
$FX_TMP = Join-Path ([IO.Path]::GetTempPath()) ("scvfx_" + [Guid]::NewGuid().ToString("N"))
$script:Marks = @(); $script:SkipMsg = @(); $script:ErrMsg = @(); $script:Pol = $null

$Quiet = $false
function Out-L($s) { if (-not $script:Quiet) { [Console]::Out.WriteLine($s) } }
function B64($s) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$s")) }
function UnB64($s) { [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s)) }
function FX-Say($s) { Out-L "  $s" }
function FX-Note($s) { Out-L "  [참고] $s" }
function FX-Skip($s) { Out-L "  [수동 조치 필요] $s"; $script:SkipMsg += $s }
function FX-Err($s) { Out-L "  [실패] $s"; $script:ErrMsg += $s }
function FX-Chg { $script:Marks += "C" }
function FX-Rec($s) { [IO.File]::AppendAllText($FX_M, "$s`r`n", [Text.Encoding]::UTF8) }
$FX_ON = ($FX_MODE -eq "apply")

# 레지스트리 값 지정
function FX-Reg($path, $name, $value, $kind = "DWord") {
  $c = FXP-RegGet $path $name
  if ($c -and "$($c.Value)" -eq "$value") { return }
  FX-Say ("HKLM\$path\$name : " + $(if ($c) { "$($c.Value)" } else { "미설정" }) + " → $value")
  if ($FX_ON) {
    $ok = if ($c) { $c.Kind } else { "-" }
    if ($c -and @("DWord", "String", "ExpandString") -notcontains $c.Kind) { FX-Err "예상하지 못한 값 종류($($c.Kind))라 바꾸지 않음: $name"; return }
    FX-Rec "R|$path|$name|$([int][bool]$c)|$ok|$(if ($c) { B64 $c.Value })|$(B64 $value)"
    FXP-RegSet $path $name $value $kind
  }
  FX-Chg
}
# 로컬 보안 정책 지정 : @{키=값}
$FX_SECT = @{ "AuditSystemEvents" = "Event Audit"; "AuditLogonEvents" = "Event Audit"; "AuditObjectAccess" = "Event Audit"; "AuditPrivilegeUse" = "Event Audit"
  "AuditPolicyChange" = "Event Audit"; "AuditAccountManage" = "Event Audit"; "AuditProcessTracking" = "Event Audit"; "AuditDSAccess" = "Event Audit"; "AuditAccountLogon" = "Event Audit" }
function FX-Inf($kv) {
  $sec = @{}
  foreach ($k in $kv.Keys) { $s = if ($k -like "Se*") { "Privilege Rights" } elseif ($FX_SECT.ContainsKey($k)) { "Event Audit" } else { "System Access" }; if (-not $sec[$s]) { $sec[$s] = @() }; $sec[$s] += "$k = $($kv[$k])" }
  $t = "[Unicode]`r`nUnicode=yes`r`n"
  foreach ($s in $sec.Keys) { $t += "[$s]`r`n" + ($sec[$s] -join "`r`n") + "`r`n" }
  return $t + "[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n"
}
function FX-PolGet($k) { if ($script:Pol -eq $null) { $script:Pol = FXP-SecExport }; return $script:Pol[$k] }
function FX-Pol($want) {
  if ((FXP-DomainRole) -ge 4) { FX-Skip "도메인 컨트롤러입니다. 도메인 전체에 영향을 주므로 그룹 정책에서 조치하세요"; return }
  $new = @{}
  foreach ($k in @($want.Keys | Sort-Object)) {
    $c = FX-PolGet $k
    if ("$c" -eq "$($want[$k])") { continue }
    FX-Say ("보안 정책 $k : " + $(if ($c -ne $null) { $c } else { "미설정" }) + " → $($want[$k])"); $new[$k] = $want[$k]
  }
  if ($new.Count -eq 0) { return }
  if ($FX_ON) {
    foreach ($k in $new.Keys) { $c = FX-PolGet $k; FX-Rec "P|$k|$([int]($c -ne $null))|$(B64 $c)|$(B64 $new[$k])" }
    FXP-SecApply (FX-Inf $new)
    $script:Pol = FXP-SecExport
    foreach ($k in $new.Keys) { if ("$($script:Pol[$k])" -ne "$($new[$k])") { FX-Err "$k 가 적용되지 않았습니다 (현재 $($script:Pol[$k])). 도메인 그룹 정책이 우선하는지 확인하세요" } }
  }
  FX-Chg
}
# 서비스 끄기 / 켜기
function FX-Svc($name, $start, $running) {
  $s = FXP-SvcGet $name
  if (-not $s) { return }
  if ($s.Running -eq $running -and ($s.Start -eq $start -or ($running -and $s.Start -like "*auto"))) { return }
  FX-Say "서비스 $name : $($s.Start)/$(if ($s.Running) { '실행 중' } else { '중지' }) → $start/$(if ($running) { '실행' } else { '중지' })"
  if ($FX_ON) { FX-Rec "S|$name|$($s.Start)|$([int]$s.Running)|$start|$([int]$running)"; FXP-SvcSet $name $start $running }
  FX-Chg
}
# 쓰는 흔적이 있을 때 : 미리보기에서는 바뀔 내용까지 보여 주고($false), 적용에서는 점검자가 "사용 안 함"으로 확인한 항목만 진행
function FX-Used($why) {
  $script:UseMsg += $why
  if ($FX_OKUSE -contains $script:Code) { FX-Say "[사용 안 함 확인됨] $why"; return $false }
  FX-Say "[사용 흔적] $why"; return $FX_ON
}
function FX-SvcOff { foreach ($n in $args) { FX-Svc $n "disabled" $false } }
function FX-Log($name, $min) {
  $c = FXP-LogGet $name
  if ($c -eq $null) { FX-Skip "$name 로그 크기를 읽지 못함"; return }
  if ($c -ge $min) { return }
  FX-Say "이벤트 로그 $name 최대 크기 : $([int]($c / 1024))KB → $([int]($min / 1024))KB"
  if ($FX_ON) { FX-Rec "L|$name|$c|$min"; FXP-LogSet $name $min }
  FX-Chg
}
function FX-Iis($filter, $name, $site, $value) {
  $c = FXP-IisGet $filter $name $site
  if ($c -eq $null) { return $false }
  if ("$c" -eq "$value") { return $true }
  FX-Say "IIS $(if ($site) { "[$site] " })$($filter -replace '^system\.webServer/', '')/$name : $c → $value"
  if ($FX_ON) {
    FX-Rec "I|$filter|$name|$(B64 $site)|$(B64 $c)|$(B64 $value)"
    FXP-IisSet $filter $name $site $value
    $n = FXP-IisGet $filter $name $site
    if ("$n" -ne "$value") { FX-Err "사이트의 web.config 설정이 우선해 적용되지 않았습니다 ($site, 현재 $n)" }
  }
  FX-Chg
  return $true
}

function FX-Undo($from) {
  $bad = $false
  $lines = @(Get-Content $FX_M -Encoding UTF8 | Where-Object { $_ })
  $pol = @{}; $cur = $null
  for ($i = $lines.Count - 1; $i -ge $from; $i--) {
    $a = $lines[$i].Split("|")
    try {
      switch ($a[0]) {
        "R" { $c = FXP-RegGet $a[1] $a[2]
              if (-not $c -or "$($c.Value)" -ne (UnB64 $a[6])) {
                if (($a[3] -eq "0" -and -not $c) -or ($a[3] -eq "1" -and $c -and "$($c.Value)" -eq (UnB64 $a[5]))) { continue }
                $bad = $true; FX-Say "[충돌] $($a[1])\$($a[2]) : 조치 뒤에 다른 변경이 있어 되돌리지 않음"; continue }
              if ($a[3] -eq "1") { FXP-RegSet $a[1] $a[2] (UnB64 $a[5]) $a[4] } else { FXP-RegDel $a[1] $a[2] }
              FX-Say "레지스트리 복원: $($a[1])\$($a[2])" }
        "P" { if ($cur -eq $null) { $cur = FXP-SecExport }
              if ($pol.ContainsKey($a[1])) { if ($a[2] -eq "1") { $pol[$a[1]] = UnB64 $a[3] } else { $pol.Remove($a[1]) }; continue }
              if ("$($cur[$a[1]])" -ne (UnB64 $a[4])) { if ("$($cur[$a[1]])" -ne (UnB64 $a[3])) { $bad = $true; FX-Say "[충돌] 보안 정책 $($a[1]) : 조치 뒤에 다른 변경이 있어 되돌리지 않음" }; continue }
              if ($a[2] -eq "1") { $pol[$a[1]] = UnB64 $a[3] } elseif ($a[1] -like "Se*") { $pol[$a[1]] = "" } elseif ($a[1] -like "Audit*") { $pol[$a[1]] = "0" } else { FX-Say "이전 값이 없던 정책이라 함께 바뀐 값으로 결정됨: $($a[1])" } }
        "S" { $s = FXP-SvcGet $a[1]; if (-not $s) { continue }
              if ($s.Start -ne $a[4] -and $s.Start -ne $a[2]) { $bad = $true; FX-Say "[충돌] 서비스 $($a[1]) : 조치 뒤에 시작 유형이 다시 바뀌어 되돌리지 않음"; continue }
              if ($a[2] -eq "disabled" -and $a[3] -eq "1") { FXP-SvcSet $a[1] "demand" $true; & sc.exe config $a[1] start= disabled | Out-Null } else { FXP-SvcSet $a[1] $a[2] ($a[3] -eq "1") }
              FX-Say "서비스 복원: $($a[1])" }
        "L" { if ("$(FXP-LogGet $a[1])" -eq $a[3]) { FXP-LogSet $a[1] $a[2]; FX-Say "이벤트 로그 크기 복원: $($a[1])" } }
        "B" { FXP-NbSet ([int]$a[1]) ([int]$a[2]); FX-Say "NetBIOS 설정 복원: 어댑터 $($a[1])" }
        "I" { if (-not (FXP-IisReady)) { throw "IIS 관리 모듈을 쓸 수 없음" }
              $c = FXP-IisGet $a[1] $a[2] (UnB64 $a[3])
              if ("$c" -ne (UnB64 $a[5])) { if ("$c" -ne (UnB64 $a[4])) { $bad = $true; FX-Say "[충돌] IIS $($a[1])/$($a[2]) : 조치 뒤에 다른 변경이 있어 되돌리지 않음" }; continue }
              FXP-IisSet $a[1] $a[2] (UnB64 $a[3]) (UnB64 $a[4]); FX-Say "IIS 설정 복원: $(UnB64 $a[3]) $($a[1])/$($a[2])" }
        "X" { if (-not (FXP-IisReady)) { throw "IIS 관리 모듈을 쓸 수 없음" }
              if ((FXP-IisHeaderGet $a[1]) -eq $null) { FXP-IisHeaderAdd $a[1] (UnB64 $a[2]); FX-Say "IIS 헤더 복원: $($a[1])" } }
        "N" { if (@(FXP-ShareList | Where-Object { $_.Name -eq $a[1] })) { continue }
              FXP-ShareAdd $a[1] (UnB64 $a[2]); FX-Say "기본 공유 복원: $($a[1])" }
        "D" { FX-Say "삭제한 값은 보관하지 않아 복원하지 않음: $($a[1])\$($a[2])" }
        "H" { if ((FXP-SvcGet $a[1]).Running) { FXP-SvcRestart $a[1] } }
      }
    } catch { $bad = $true; FX-Say "[실패] $($a[0]) $($a[1]) : $($_.Exception.Message)" }
  }
  if ($pol.Count -gt 0) {
    try { FXP-SecApply (FX-Inf $pol); FX-Say "보안 정책 복원: $(@($pol.Keys | Sort-Object) -join ', ')" } catch { $bad = $true; FX-Say "[실패] 보안 정책: $($_.Exception.Message)" }
  }
  return (-not $bad)
}

function FX-Run($code, $body) {
  $script:Code = $code; $script:UseMsg = @()
  $script:Marks = @(); $script:SkipMsg = @(); $script:ErrMsg = @()
  Out-L "@@FX@@ BEGIN $code"
  # 바꾸기 전에 미리보기로 한 번 돌려 사용 흔적을 찾는다. 확인받지 않았으면 항목 전체를 건드리지 않는다
  $hold = $false
  if ($FX_ON -and $FX_OKUSE -notcontains $code) {
    $script:FX_ON = $false; $script:Quiet = $true
    try { & $body | Out-Null } catch { } finally { $script:FX_ON = $true; $script:Quiet = $false }
    $hold = [bool]($script:UseMsg -and $script:Marks)
    $script:Marks = @(); $script:SkipMsg = @(); $script:ErrMsg = @(); if (-not $hold) { $script:UseMsg = @() }
  }
  if ($hold) { foreach ($u in $script:UseMsg) { FX-Say "[사용 흔적] $u" } }
  else { try { & $body | Out-Null } catch { FX-Err $_.Exception.Message } }
  $n = $script:Marks.Count; $st = "NOCHANGE"; $msg = "이미 조치된 상태이거나 바꿀 내용이 없음"
  if ($script:SkipMsg) { $st = "SKIP"; $msg = $script:SkipMsg -join ";" }
  if ($n) {
    $m2 = if ($FX_ON) { "${n}건 변경" } else { "${n}건 변경 예정" }
    if ($FX_ON) { $st = "CHANGED" } else { $st = "PLANNED" }
    if ($script:SkipMsg) { $msg = "$m2 / 남은 수동 조치: $msg" } else { $msg = $m2 }
  }
  if ($script:UseMsg) {
    $u = @($script:UseMsg | Select-Object -Unique) -join ";"
    if (-not $FX_ON) { if ($n) { $st = "INUSE"; $msg = $u } }
    elseif ($FX_OKUSE -notcontains $code) { $st = "INUSE"; $msg = "사용 중이라 그대로 둠: $u" }
  }
  if ($script:ErrMsg) { $st = "FAILED"; $msg = $script:ErrMsg -join ";" }
  Out-L ("@@FX@@ RESULT $code $st " + ($msg -replace "[\r\n]+", " "))
  Out-L "@@FX@@ END $code"
}

if ($FX_JOB -notmatch '^[0-9A-Za-z_-]+$') { Out-L "[오류] 작업 번호가 올바르지 않습니다"; exit 1 }
if (-not (FXP-IsAdmin)) { Out-L "[오류] 관리자 권한이 필요합니다"; exit 1 }
New-Item -ItemType Directory -Path $FX_TMP -Force | Out-Null
if ($FX_MODE -eq "apply") {
  if (Test-Path $FX_M) { Out-L "[오류] 이미 적용한 작업입니다: $FX_DIR"; exit 1 }
  New-Item -ItemType Directory -Path $FX_DIR -Force | Out-Null
  FXP-Protect $FX_ROOT
  [IO.File]::WriteAllText($FX_M, "", [Text.Encoding]::UTF8)
  Out-L "백업 위치: $FX_DIR"
} elseif ($FX_MODE -eq "rollback") {
  Out-L "@@FX@@ BEGIN ROLLBACK"
  if (-not (Test-Path $FX_M)) { Out-L "@@FX@@ RESULT ROLLBACK FAILED 백업 기록이 없습니다 ($FX_DIR)" }
  elseif (Test-Path "$FX_DIR\rolled_back") { Out-L "@@FX@@ RESULT ROLLBACK NOCHANGE 이미 되돌린 작업입니다" }
  elseif (FX-Undo 0) { Set-Content "$FX_DIR\rolled_back" "$(Get-Date)"; Out-L "@@FX@@ RESULT ROLLBACK CHANGED 조치 전 상태로 되돌렸습니다" }
  else { Out-L "@@FX@@ RESULT ROLLBACK FAILED 일부를 되돌리지 못했습니다 - 출력에서 [충돌]·[실패] 확인" }
  Out-L "@@FX@@ END ROLLBACK"
  Remove-Item $FX_TMP -Recurse -Force -ErrorAction SilentlyContinue
  exit 0
}
