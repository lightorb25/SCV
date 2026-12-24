# Windows 서버 점검 항목별 자동 조치. 형식은 unix-server.sh 와 같다.
# 기준값은 "정보시스템 보안 취약점 점검 가이드(WINDOWS 서버) v1.0"의 조치방법을 따른다.

#@@ WIN-02 | 낮음 | all | Guest 계정을 사용 안 함으로 바꿉니다.
FX-Pol @{ EnableGuestAccount = "0" }

#@@ WIN-04 | 높음 | all | 비밀번호를 여러 번 틀린 계정이 일정 시간 잠깁니다. 비밀번호가 잘못 저장된 서비스·작업이 있으면 잠길 수 있습니다.
#@@param WIN-04 | LOCK_DENY | 잠금까지 허용할 실패 횟수 | 5 | ^[1-5]$
#@@param WIN-04 | LOCK_MIN | 잠금 시간(분) | 30 | ^([3-9][0-9]|[1-9][0-9]{2,3})$
FX-Pol @{ LockoutBadCount = $FX_P["LOCK_DENY"]; ResetLockoutCount = $FX_P["LOCK_MIN"]; LockoutDuration = $FX_P["LOCK_MIN"] }

#@@ WIN-05 | 낮음 | all | 비밀번호를 해독 가능한 형태로 저장하지 않게 합니다.
FX-Pol @{ ClearTextPassword = "0" }

#@@ WIN-07 | 낮음 | all | 익명 사용자에게 Everyone 권한을 주지 않게 합니다.
FX-Reg "SYSTEM\CurrentControlSet\Control\Lsa" "EveryoneIncludesAnonymous" 0

#@@ WIN-08 | 중간 | all | 다음 비밀번호 변경부터 새 규칙이 적용됩니다. 이미 최대 사용 기간을 넘긴 로컬 계정이 있으면 바로 만료되지 않도록 그 값만 남겨 둡니다.
#@@param WIN-08 | PW_MINLEN | 최소 암호 길이 | 8 | ^([89]|1[0-4])$
#@@param WIN-08 | PW_MAXDAYS | 최대 암호 사용 기간(일) | 90 | ^([2-9]|[1-8][0-9]|90)$
$w = @{ PasswordComplexity = "1" }
if ([int](FX-PolGet "MinimumPasswordLength") -lt [int]$FX_P["PW_MINLEN"]) { $w["MinimumPasswordLength"] = $FX_P["PW_MINLEN"] }
if ([int](FX-PolGet "PasswordHistorySize") -lt 4) { $w["PasswordHistorySize"] = "4" }
if ([int](FX-PolGet "MinimumPasswordAge") -lt 1) { $w["MinimumPasswordAge"] = "1" }
$m = [int](FX-PolGet "MaximumPasswordAge")
if ($m -le 0 -or $m -gt [int]$FX_P["PW_MAXDAYS"]) {
  # 이미 기간을 넘긴 계정은 값을 바꾸는 순간 만료되어, 그 계정으로 도는 서비스와 원격 접속이 멈춘다
  $old = @(FXP-OldPw ([int]$FX_P["PW_MAXDAYS"]))
  if ($old.Count) { FX-Skip "최대 암호 사용 기간은 그대로 둠: 비밀번호를 $($FX_P["PW_MAXDAYS"])일 넘게 바꾸지 않은 계정($($old -join ', '))의 비밀번호를 먼저 바꾸거나 '암호 사용 기간 제한 없음'으로 지정하세요" }
  else { $w["MaximumPasswordAge"] = $FX_P["PW_MAXDAYS"] }
}
FX-Pol $w

#@@ WIN-09 | 낮음 | all | 로그온 화면에 마지막 사용자 이름을 표시하지 않습니다.
FX-Reg "SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "DontDisplayLastUserName" 1

#@@ WIN-11 | 낮음 | all | 익명 사용자가 SID 와 계정 이름을 서로 변환하지 못하게 합니다.
FX-Pol @{ LSAAnonymousNameLookup = "0" }

#@@ WIN-12 | 낮음 | all | 빈 암호를 쓰는 로컬 계정은 콘솔에서만 로그온할 수 있게 합니다.
FX-Reg "SYSTEM\CurrentControlSet\Control\Lsa" "LimitBlankPasswordUse" 1

#@@ WIN-14 | 높음 | all | 저장된 개인 키를 쓸 때마다 암호를 입력해야 합니다. 개인 키(인증서)를 무인으로 쓰는 서비스·예약 작업이 있으면 멈출 수 있습니다.
FX-Reg "SOFTWARE\Policies\Microsoft\Cryptography" "ForceKeyProtection" 2

#@@ WIN-16 | 높음 | all | C$, ADMIN$ 같은 기본 공유를 바로 해제하고 다시 만들어지지 않게 합니다. 지금 접속한 컴퓨터가 있으면 확인받지만, 가끔 접속하는 백업·배포 솔루션은 알 수 없으니 먼저 확인하세요.
$use = @(foreach ($s in (FXP-ShareList)) { foreach ($c in (FXP-ShareUsers $s.Name)) { "$($s.Name)($c)" } })
if ($use.Count) { if (FX-Used "기본 공유에 접속한 컴퓨터가 있습니다: $($use -join ', ')") { return } }
$k = "SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
FX-Reg $k "AutoShareServer" 0
if (@(0, 1) -contains (FXP-DomainRole)) { FX-Reg $k "AutoShareWks" 0 }
foreach ($s in (FXP-ShareList)) {
  FX-Say "기본 공유 해제: $($s.Name) ($($s.Path))"
  if ($FX_ON) { FX-Rec "N|$($s.Name)|$(B64 $s.Path)"; FXP-ShareDel $s.Name }
  FX-Chg
}

#@@ WIN-17 | 중간 | all | 가이드에서 불필요하다고 정한 서비스(RemoteRegistry, Browser 등)를 끕니다. 자동 업데이트·DHCP·Spooler 같은 조건부 서비스는 그대로 둡니다.
FX-SvcOff Alerter ClipSrv Browser Messenger mnmsrvc RemoteRegistry SimpTcp WZCSVC Irmon WmdmPmSN ImapiService hidserv
# 가이드: Distributed Link Tracking 은 Active Directory 가 없는 서버에서 불필요
if (@(0, 2) -contains (FXP-DomainRole)) { FX-SvcOff TrkWks TrkSvr }
$c = @(@("wuauserv", "CryptSvc", "Dhcp", "Dnscache", "ERSvc", "WerSvc", "Spooler") | Where-Object { $s = FXP-SvcGet $_; $s -and $s.Running })
if ($c.Count) { FX-Note "용도에 따라 필요한 서비스라 끄지 않았습니다: $($c -join ', ')" }

#@@ WIN-19 | 중간 | all | 네트워크 어댑터의 NetBIOS over TCP/IP 를 끕니다. 지금 NetBIOS 접속이 있으면 사용 여부를 확인받습니다. NetBIOS 이름으로만 접속하는 구형 프로그램이 있으면 먼저 확인하세요.
if (FXP-Conn 139) { if (FX-Used "NetBIOS 세션(TCP 139)에 접속이 있습니다") { return } }
foreach ($a in (FXP-NbList)) {
  if ($a.Value -eq 2) { continue }
  FX-Say "NetBIOS over TCP/IP : $($a.Name) $($a.Value) → 2(사용 안 함)"
  if ($FX_ON) { FX-Rec "B|$($a.Index)|$($a.Value)|2"; FXP-NbSet $a.Index 2 }
  FX-Chg
}

#@@ WIN-22 | 중간 | all | IIS FTP 사이트의 익명 로그인을 끕니다. FTP 폴더에 파일이 있으면 사용 여부를 확인받습니다.
if (-not (FXP-IisReady)) { FX-Skip "IIS 관리 모듈(WebAdministration)을 쓸 수 없습니다" }
else {
  foreach ($s in (FXP-FtpSites)) {
    if ($s -match "['|]") { FX-Skip "사이트 이름에 특수문자가 있어 직접 조치하세요: $s"; continue }
    if ("$(FXP-IisGet "system.applicationHost/sites/site[@name='$s']/ftpServer/security/authentication/anonymousAuthentication" "enabled" '')" -eq "True") {
      $f = FXP-SiteFile $s
      if ($f) { if (FX-Used "[$s] 익명 FTP 폴더에 파일이 있습니다 ($f)") { continue } }
    }
    if (-not (FX-Iis "system.applicationHost/sites/site[@name='$s']/ftpServer/security/authentication/anonymousAuthentication" "enabled" "" "False")) { FX-Skip "[$s] FTP 인증 설정을 읽지 못함" }
  }
}

#@@ WIN-28 | 낮음 | all | 원격 데스크톱 암호화 수준을 '클라이언트 호환 가능' 이상으로 올립니다. 새 접속부터 적용됩니다.
$pol = "SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; $p = FXP-RegGet $pol "MinEncryptionLevel"
$path = if ($p) { $pol } else { "SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" }
$c = FXP-RegGet $path "MinEncryptionLevel"
if (-not $c -or [int]$c.Value -lt 2) { FX-Reg $path "MinEncryptionLevel" 2 }

#@@ WIN-29 | 중간 | all | 지정한 시간 동안 입력이 없는 원격 데스크톱 세션이 끊깁니다. 세션을 띄워 둔 채 돌리는 프로그램이 있으면 먼저 확인하세요.
#@@param WIN-29 | RDP_IDLE_MIN | 유휴 세션 제한(분) | 10 | ^([1-9]|10)$
$pol = "SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"; $c = FXP-RegGet $pol "MaxIdleTime"; $ms = [int]$FX_P["RDP_IDLE_MIN"] * 60000
if (-not $c -or [int]$c.Value -le 0 -or [int]$c.Value -gt $ms) { FX-Reg $pol "MaxIdleTime" $ms }

#@@ WIN-30 | 높음 | all | 쓰지 않는 SNMP 서비스를 끕니다. 커뮤니티나 트랩이 등록되어 있으면 모니터링(NMS)에 쓰는지 확인받습니다.
$k = "SYSTEM\CurrentControlSet\Services\SNMP\Parameters"; $pk = "SOFTWARE\Policies\SNMP\Parameters"
if (@(foreach ($x in "$k\ValidCommunities", "$k\TrapConfiguration", "$pk\ValidCommunities", "$pk\TrapConfiguration") { FXP-RegNames $x }).Count) { if (FX-Used "SNMP 커뮤니티 또는 트랩이 등록되어 있습니다") { return } }
FX-SvcOff SNMP

#@@ WIN-33 | 중간 | all | Telnet 서비스를 끕니다. 지금 접속이 있으면 사용 여부를 확인받습니다.
if (FXP-Conn 23) { if (FX-Used "Telnet 에 지금 접속이 있습니다") { return } }
FX-SvcOff TlntSvr

#@@ WIN-38 | 낮음 | all | 로그온, 정책 변경, 계정 관리 등의 감사 정책을 켭니다. 보안 로그 양이 늘어납니다.
$adv = FXP-RegGet "SYSTEM\CurrentControlSet\Control\Lsa" "SCENoApplyLegacyAuditPolicy"
if ($adv -and "$($adv.Value)" -eq "1") { FX-Skip "고급 감사 정책을 쓰는 서버입니다. auditpol 또는 그룹 정책에서 조치하세요" }
else {
  $w = @{}
  foreach ($x in @(@("AuditLogonEvents", 3), @("AuditAccountLogon", 3), @("AuditPolicyChange", 3), @("AuditAccountManage", 2), @("AuditDSAccess", 2), @("AuditPrivilegeUse", 2))) {
    $w[$x[0]] = "$(([int](FX-PolGet $x[0])) -bor $x[1])"
  }
  FX-Pol $w
}

#@@ WIN-39 | 중간 | all | 지정한 NTP 서버로 시간을 맞춥니다. 도메인에 가입된 서버는 도메인 시간을 쓰므로 건너뜁니다.
#@@param WIN-39 | NTP_SERVERS | NTP 서버 (공백으로 구분, 비우면 이 항목은 건너뜀) |  | ^([A-Za-z0-9][A-Za-z0-9.:-]*( [A-Za-z0-9][A-Za-z0-9.:-]*)*)?$
if (-not $FX_P["NTP_SERVERS"]) { FX-Skip "NTP 서버 주소를 입력하지 않았습니다" }
elseif (@(0, 2) -notcontains (FXP-DomainRole)) { FX-Skip "도메인에 가입된 서버입니다. 도메인 시간 동기화(NT5DS)를 확인하세요" }
else {
  $k = "SYSTEM\CurrentControlSet\Services\W32Time\Parameters"
  # 되돌릴 때는 기록을 거꾸로 읽으므로 서비스 다시 시작 기록을 먼저 남긴다
  if ($FX_ON) { FX-Rec "H|W32Time" }
  FX-Reg $k "NtpServer" (@($FX_P["NTP_SERVERS"].Split(" ") | ForEach-Object { "$_,0x8" }) -join " ") "String"
  FX-Reg $k "Type" "NTP" "String"
  FX-Svc W32Time "auto" $true
  if ($FX_ON -and $script:Marks.Count) { FXP-SvcRestart W32Time }
}

#@@ WIN-40 | 낮음 | all | 응용 프로그램·보안·시스템 이벤트 로그의 최대 크기를 20MB 이상으로 늘립니다.
foreach ($n in @("Application", "Security", "System")) { FX-Log $n 20971520 }

#@@ WIN-42 | 중간 | all | Remote Registry 서비스를 끕니다. 원격으로 레지스트리를 읽는 자산 관리·모니터링이 있으면 먼저 확인하세요.
FX-SvcOff RemoteRegistry

#@@ WIN-45 | 낮음 | all | 로그온하지 않은 상태에서 시스템을 종료하지 못하게 합니다.
FX-Reg "SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" "ShutdownWithoutLogon" 0

#@@ WIN-46 | 중간 | all | 원격 강제 종료 권한을 Administrators 에만 줍니다. 다른 계정으로 원격 종료하는 UPS·관리 솔루션이 있으면 먼저 확인하세요.
FX-Pol @{ SeRemoteShutdownPrivilege = "*S-1-5-32-544" }

#@@ WIN-47 | 낮음 | all | 보안 감사 로그를 남길 수 없어도 시스템이 바로 종료되지 않게 합니다.
FX-Reg "SYSTEM\CurrentControlSet\Control\Lsa" "CrashOnAuditFail" 0

#@@ WIN-48 | 중간 | all | 익명 사용자가 계정과 공유 목록을 볼 수 없게 합니다. 구형 NT 신뢰 관계나 익명 접속 프로그램이 있으면 먼저 확인하세요.
FX-Reg "SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymousSAM" 1
$c = FXP-RegGet "SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymous"
if (-not $c -or [int]$c.Value -lt 1) { FX-Reg "SYSTEM\CurrentControlSet\Control\Lsa" "RestrictAnonymous" 1 }

#@@ WIN-49 | 높음 | all | 부팅 후 자동 로그온을 끕니다. 자동 로그온 뒤에 실행되는 프로그램(키오스크 등)은 시작되지 않습니다. 레지스트리에 남은 평문 비밀번호는 삭제하며, 되돌리기로 복원되지 않습니다.
$k = "SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
$c = FXP-RegGet $k "AutoAdminLogon"
if ($c -and "$($c.Value)" -eq "1") { FX-Reg $k "AutoAdminLogon" "0" "String" }
if (FXP-RegGet $k "DefaultPassword") {
  FX-Say "평문 비밀번호(DefaultPassword) 삭제 - 값은 기록·보관하지 않으므로 되돌리기로 복원되지 않습니다"
  if ($FX_ON) { FX-Rec "D|$k|DefaultPassword"; FXP-RegDel $k "DefaultPassword" }
  FX-Chg
}

#@@ WIN-50 | 낮음 | all | DoS 방어용 TCP/IP 레지스트리 값을 지정합니다. 재부팅 후 적용됩니다.
$k = "SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
$c = FXP-RegGet $k "SynAttackProtect"; if (-not $c -or [int]$c.Value -lt 1) { FX-Reg $k "SynAttackProtect" 1 }
FX-Reg $k "EnableDeadGWDetect" 0
FX-Reg $k "KeepAliveTime" 300000
FX-Reg "SYSTEM\CurrentControlSet\Services\NetBT\Parameters" "NoNameReleaseOnDemand" 1

#@@ WIN-51 | 낮음 | all | SMB 세션을 유휴 15분 뒤에 끊고, 로그온 시간이 끝나면 연결을 끊습니다. 필요할 때 자동으로 다시 연결됩니다.
$k = "SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
$c = FXP-RegGet $k "EnableForcedLogOff"; if ($c -and "$($c.Value)" -ne "1") { FX-Reg $k "EnableForcedLogOff" 1 }
$c = FXP-RegGet $k "AutoDisconnect"; if ($c -and ([int]$c.Value -lt 0 -or [int]$c.Value -gt 15)) { FX-Reg $k "AutoDisconnect" 15 }

#@@ WIN-52 | 높음 | all | 이 서버가 다른 서버에 접속할 때 NTLMv2 만 씁니다. NTLMv2 를 모르는 구형 NAS·Samba·Windows 에 접속하면 실패합니다.
$c = FXP-RegGet "SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel"
if (-not $c -or [int]$c.Value -lt 3) { FX-Reg "SYSTEM\CurrentControlSet\Control\Lsa" "LmCompatibilityLevel" 3 }
