@echo off
rem =====================================================================
rem  Windows 서버 보안 취약점 점검 스크립트
rem  기준 : KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드
rem         (WINDOWS 서버 점검) v1.0 (2026-02-11)
rem  대상 : Windows Server 2008 R2 / 2012 / 2016 / 2019 / 2022
rem
rem  * 항목 코드는 가이드 표지의 "평가 항목표" 코드(WIN-01~WIN-58) 기준
rem    (가이드 본문 코드와 다른 항목은 각 항목 주석에 본문 번호 병기)
rem  * 점검만 수행하며 시스템 설정은 변경하지 않음
rem  * 반드시 "관리자 권한으로 실행"
rem
rem  [선택 도구] 아래 도구가 .\tools 폴더에 있다고 가정하며, 없으면 기본
rem             명령으로 대체 점검함
rem    - tools\autorunsc64.exe (Sysinternals Autoruns CLI) : WIN-58
rem    - tools\accesschk64.exe (Sysinternals AccessChk)    : WIN-47 보조 증적
rem  [필수 기본 명령] secedit, reg, sc, net, icacls, netstat, wevtutil,
rem             w32tm, auditpol, powershell(5.1)
rem
rem  결과 : .\<IP>_<호스트명>_<YYYYMMDD>\ 폴더 (같은 날 재실행 시 덮어씀)
rem    - <IP>_<호스트명>_<YYYYMMDD>_report.txt  : 항목별 증적 + 판정
rem    - <IP>_<호스트명>_<YYYYMMDD>_summary.csv : 항목별 판정 요약 (취합용)
rem    - raw\                   : 원본 수집 데이터
rem =====================================================================
setlocal EnableExtensions EnableDelayedExpansion
title Windows 서버 보안 취약점 점검

rem ---------------------------------------------------------------------
rem  [환경 설정] 조직 환경에 맞게 수정
rem ---------------------------------------------------------------------
rem  WIN-40 : 마지막 보안패치 설치 후 허용 경과일
set "PATCH_DAYS=90"
rem  WIN-41 : 백신 엔진/패턴 업데이트 허용 경과일
set "AV_DAYS=7"
rem  WIN-40 : PMS(패치관리시스템) 에이전트 서비스명 (공백 구분, 서비스 "이름" 기준)
set "PMS_SERVICES=PMSAgent PatchAgent"
rem  WIN-41 : 사용 중인 백신 서비스명 (공백 구분, 서비스 "이름" 기준)
set "AV_SERVICES=V3Svc V3LiteSvc ALYacSvc ViRobotService"
rem  결과 파일명에 쓸 IP (비워두면 기본 게이트웨이 경로의 IP 자동 사용)
set "IP_OVERRIDE="
rem ---------------------------------------------------------------------

rem ===== 관리자 권한 확인 =====
net session >nul 2>&1
if errorlevel 1 (
  echo.
  echo  [오류] 관리자 권한으로 실행하십시오.
  echo         파일 우클릭 - 관리자 권한으로 실행
  echo.
  pause
  exit /b 1
)

rem ===== 경로/변수 =====
set "BASE=%~dp0"
set "TOOLS=%BASE%tools"
set "PS=powershell -NoProfile -ExecutionPolicy Bypass -Command"
set "HASPS=0"
where powershell >nul 2>&1 && set "HASPS=1"

set "TS="
set "WTS="
if "%HASPS%"=="1" for /f %%d in ('%PS% "Get-Date -Format yyyyMMdd_HHmmss"') do set "TS=%%d"
if not defined TS for /f "tokens=2 delims==" %%d in ('wmic os get localdatetime /value 2^>nul ^| find "="') do set "WTS=%%d"
if not defined TS if defined WTS set "TS=!WTS:~0,8!_!WTS:~8,6!"
if not defined TS set "TS=00000000_000000"
set "YMD=!TS:~0,8!"

rem ===== 대표 IP (기본 게이트웨이 경로 인터페이스 -> ipconfig 첫 IPv4) =====
set "IP=%IP_OVERRIDE%"
if not defined IP for /f "tokens=1-4" %%a in ('route print 0.0.0.0 2^>nul ^| findstr /r /c:"^ *0\.0\.0\.0  *0\.0\.0\.0 "') do if not defined IP set "IP=%%d"
if defined IP echo %IP%| findstr /r "^[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*$" >nul || set "IP="
if not defined IP for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4"') do if not defined IP set "IP=%%a"
if defined IP set "IP=!IP: =!"
if defined IP for /f "delims=(" %%a in ("!IP!") do set "IP=%%a"
if not defined IP set "IP=0.0.0.0"

rem ===== 결과 경로 : IP_HOSTNAME_YYYYMMDD =====
set "RNAME=!IP!_%COMPUTERNAME%_!YMD!"
set "OUT=%BASE%!RNAME!"
if exist "!OUT!\" rmdir /s /q "!OUT!"
set "TMPD=!OUT!\raw"
mkdir "!TMPD!" >nul 2>&1
set "RPT=!OUT!\!RNAME!_report.txt"
set "CSV=!OUT!\!RNAME!_summary.csv"
set "SECINF=%TMPD%\secpol.inf"
set "SECTXT=%TMPD%\secpol.txt"

set /a C_OK=0, C_VUL=0, C_MAN=0

rem ===== OS 정보 =====
set "NTCV=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
call :GETREG "%NTCV%" ProductName
set "OS_NAME=!REGVAL!"
call :GETREG "%NTCV%" CurrentBuild
set "OS_BUILD=!REGVAL!"
call :GETREG "%NTCV%" UBR
set "OS_UBR=0"
if defined REGVAL set /a OS_UBR=REGVAL
call :GETREG "%NTCV%" DisplayVersion
set "OS_DISP=!REGVAL!"
call :GETREG "%NTCV%" CurrentVersion
set "OS_CV=!REGVAL!"
set "OSMAJ=5"
if defined OS_CV set "OSMAJ=!OS_CV:~0,1!"
call :GETREG "%NTCV%" CurrentMajorVersionNumber
if defined REGVAL set /a OSMAJ=REGVAL

rem ===== 보안 정책 내보내기 =====
secedit /export /cfg "%SECINF%" /quiet >nul 2>&1
if not exist "%SECINF%" (
  echo  [오류] secedit 보안정책 내보내기에 실패했습니다.
  pause
  exit /b 1
)
type "%SECINF%" > "%SECTXT%"

rem ===== 보고서 헤더 =====
> "%RPT%" echo ################################################################
>>"%RPT%" echo  Windows 서버 보안 취약점 점검 결과
>>"%RPT%" echo  기준 : KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드 WINDOWS v1.0
>>"%RPT%" echo ################################################################
>>"%RPT%" echo  호스트명   : %COMPUTERNAME%
>>"%RPT%" echo  IP         : !IP!
>>"%RPT%" echo  OS         : !OS_NAME! !OS_DISP! (Build !OS_BUILD!.!OS_UBR!)
>>"%RPT%" echo  점검일시   : %TS%
>>"%RPT%" echo  점검자계정 : %USERDOMAIN%\%USERNAME%
>>"%RPT%" echo ################################################################
>>"%RPT%" echo(
> "%CSV%" echo 항목코드,중요도,점검항목,판정,현황

ipconfig /all > "%TMPD%\ipconfig.txt" 2>&1
net share > "%TMPD%\netshare.txt" 2>&1
netstat -an > "%TMPD%\netstat.txt" 2>&1
auditpol /get /category:* > "%TMPD%\auditpol.txt" 2>&1

echo.
echo  ==========================================================
echo   Windows 서버 보안 취약점 점검을 시작합니다.
echo   대상 : %COMPUTERNAME% / !OS_NAME!
echo  ==========================================================
echo.

rem #####################################################################
rem  1. 계정관리
rem #####################################################################

rem ---------------- WIN-01 ----------------
call :HDR WIN-01 상 "Administrator 계정 이름 변경 또는 보안성 강화"
call :GETINF NewAdministratorName
set "ADMNAME=!INFVAL!"
call :GETINF PasswordComplexity
set "PCX=!INFVAL!"
>>"%RPT%" echo   기본 관리자(SID-500) 계정명 : !ADMNAME!
>>"%RPT%" echo   암호 복잡성 정책 : !PCX! (1=사용)
if /i "!ADMNAME!"=="Administrator" (
  set "D=기본 관리자 계정명이 Administrator 그대로임. 비밀번호 강도는 자동 확인 불가 - 강화된 비밀번호 적용 여부 확인 필요"
  call :RES WIN-01 상 수동점검
) else (
  set "D=기본 관리자 계정명이 !ADMNAME! 으로 변경됨"
  call :RES WIN-01 상 양호
)

rem ---------------- WIN-02 ----------------
call :HDR WIN-02 상 "Guest 계정 비활성화"
call :GETINF EnableGuestAccount
set "GV=!INFVAL!"
call :GETINF NewGuestName
>>"%RPT%" echo   Guest 계정명 : !INFVAL!  /  EnableGuestAccount = !GV! (0=사용 안 함)
if "!GV!"=="0" (set "D=Guest 계정 비활성화" & call :RES WIN-02 상 양호) else (set "D=Guest 계정 활성화 상태" & call :RES WIN-02 상 취약)

rem ---------------- WIN-03 ----------------
call :HDR WIN-03 상 "불필요한 계정 제거"
if "%HASPS%"=="1" %PS% "Get-LocalUser | Format-Table Name,Enabled,LastLogon,PasswordLastSet,Description -AutoSize | Out-String -Width 220" > "%TMPD%\win03_users.txt" 2>nul
call :LINES "%TMPD%\win03_users.txt"
if "!LN!"=="0" net user > "%TMPD%\win03_users.txt" 2>&1
type "%TMPD%\win03_users.txt" >> "%RPT%"
if "%HASPS%"=="1" %PS% "Get-LocalUser | Where-Object { $_.Enabled -and (($_.LastLogon -eq $null) -or ($_.LastLogon -lt (Get-Date).AddDays(-90))) } | ForEach-Object { $_.Name }" > "%TMPD%\win03_stale.txt" 2>nul
call :JOIN "%TMPD%\win03_stale.txt"
if defined JL (
  >>"%RPT%" echo   [참고] 활성 상태이나 90일 이상 미로그온 계정 : !JL!
  set "D=90일 이상 미사용 활성 계정 존재 :!JL! - 퇴직/전직/휴직자 및 의심 계정 여부 확인"
) else (
  set "D=계정 목록 검토 필요 - 퇴직/전직/휴직자 및 의심 계정 여부 확인"
)
call :RES WIN-03 상 수동점검

rem ---------------- WIN-04 ----------------
call :HDR WIN-04 상 "계정 잠금 임계값 설정"
call :GETINF LockoutBadCount
set "LBC=!INFVAL!"
if not defined LBC set "LBC=0"
call :GETINF LockoutDuration
set "LDU=!INFVAL!"
if not defined LDU set "LDU=0"
>>"%RPT%" echo   계정 잠금 임계값 : !LBC! 회  /  계정 잠금 기간 : !LDU! 분 (-1=관리자 해제 시까지)
set "S=취약"
if !LBC! GEQ 1 if !LBC! LEQ 5 if !LDU! GEQ 30 set "S=양호"
if "!LDU!"=="-1" if !LBC! GEQ 1 if !LBC! LEQ 5 set "S=양호"
set "D=임계값 !LBC!회, 잠금기간 !LDU!분 [기준: 임계값 5회 이하, 잠금기간 30분 이상]"
call :RES WIN-04 상 !S!

rem ---------------- WIN-05 ----------------
call :HDR WIN-05 상 "해독 가능한 암호화를 사용하여 암호 저장 해제"
call :GETINF ClearTextPassword
set "CTP=!INFVAL!"
if not defined CTP set "CTP=0"
>>"%RPT%" echo   ClearTextPassword = !CTP! (0=사용 안 함)
if "!CTP!"=="0" (set "D=사용 안 함" & call :RES WIN-05 상 양호) else (set "D=사용 - 해독 가능한 형태로 암호 저장" & call :RES WIN-05 상 취약)

rem ---------------- WIN-06 ----------------
call :HDR WIN-06 상 "관리자 그룹에 최소한의 사용자 포함"
call :GRPMEM "Administrators"
>>"%RPT%" echo   Administrators 그룹 구성원 수 : !GCNT!
>>"%RPT%" echo   구성원 : !GLIST!
if !GCNT! LEQ 1 (
  set "D=구성원 !GCNT!명 :!GLIST!"
  call :RES WIN-06 상 양호
) else (
  set "D=구성원 !GCNT!명 :!GLIST! - 불필요한 관리자 계정 포함 여부 확인"
  call :RES WIN-06 상 수동점검
)

rem ---------------- WIN-07 ----------------
call :HDR WIN-07 중 "Everyone 사용권한을 익명 사용자에 적용 해제"
call :REGNUM "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" EveryoneIncludesAnonymous 0
>>"%RPT%" echo   HKLM\...\Lsa\EveryoneIncludesAnonymous = !RD! (0=사용 안 함, 미설정 시 기본 0)
if "!RN!"=="0" (set "D=사용 안 함" & call :RES WIN-07 중 양호) else (set "D=사용" & call :RES WIN-07 중 취약)

rem ---------------- WIN-08 ----------------
call :HDR WIN-08 상 "비밀번호 관리 정책 설정"
call :GETINF PasswordComplexity
set "PCX=!INFVAL!"
call :GETINF PasswordHistorySize
set "PHS=!INFVAL!"
call :GETINF MaximumPasswordAge
set "PMX=!INFVAL!"
call :GETINF MinimumPasswordLength
set "PML=!INFVAL!"
call :GETINF MinimumPasswordAge
set "PMN=!INFVAL!"
>>"%RPT%" echo   암호는 복잡성을 만족해야 함 : !PCX!  (권고 1=사용)
>>"%RPT%" echo   최근 암호 기억              : !PHS!  (권고 4개 이상)
>>"%RPT%" echo   최대 암호 사용 기간         : !PMX!  (권고 90일 이하)
>>"%RPT%" echo   최소 암호 길이              : !PML!  (권고 8자 이상)
>>"%RPT%" echo   최소 암호 사용 기간         : !PMN!  (권고 1일 이상)
set "NOTE="
if defined PHS if !PHS! LSS 4 set "NOTE=!NOTE! 최근암호기억"
if defined PMX if !PMX! GTR 90 set "NOTE=!NOTE! 최대사용기간"
if defined PMX if !PMX! LEQ 0 set "NOTE=!NOTE! 최대사용기간"
if defined PML if !PML! LSS 8 set "NOTE=!NOTE! 최소길이"
if defined PMN if !PMN! LSS 1 set "NOTE=!NOTE! 최소사용기간"
set "D=복잡성=!PCX!, 기억=!PHS!, 최대=!PMX!일, 최소길이=!PML!, 최소=!PMN!일"
if defined NOTE set "D=!D! / 권고값 미달 :!NOTE!"
if "!PCX!"=="1" (call :RES WIN-08 상 양호) else (call :RES WIN-08 상 취약)

rem ---------------- WIN-12 (본문 WIN-09) ----------------
call :HDR WIN-12 중 "마지막 사용자 이름 표시 안함"
call :REGNUM "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" DontDisplayLastUserName 0
>>"%RPT%" echo   DontDisplayLastUserName = !RD! (1=사용)
if "!RN!"=="1" (set "D=사용" & call :RES WIN-12 중 양호) else (set "D=사용 안 함 또는 미설정" & call :RES WIN-12 중 취약)

rem ---------------- WIN-13 (본문 WIN-10) ----------------
call :HDR WIN-13 중 "로컬 로그온 허용"
call :CHKSID SeInteractiveLogonRight "S-1-5-32-544 S-1-5-17" IUSR
>>"%RPT%" echo   로컬 로그온 허용 : !SIDALL!
if defined SIDBAD (
  set "D=Administrators, IUSR 외 계정/그룹 존재 :!SIDBAD!"
  call :RES WIN-13 중 취약
) else (
  set "D=Administrators, IUSR 만 존재"
  call :RES WIN-13 중 양호
)

rem ---------------- WIN-14 ----------------
call :HDR WIN-14 중 "익명 SID/이름 변환 허용 해제"
call :GETINF LSAAnonymousNameLookup
set "ANL=!INFVAL!"
if not defined ANL set "ANL=0"
>>"%RPT%" echo   LSAAnonymousNameLookup = !ANL! (0=사용 안 함)
if "!ANL!"=="0" (set "D=사용 안 함" & call :RES WIN-14 중 양호) else (set "D=사용" & call :RES WIN-14 중 취약)

rem ---------------- WIN-16 (본문 WIN-12) ----------------
call :HDR WIN-16 중 "콘솔 로그온 시 로컬 계정에서 빈 암호 사용 제한"
call :REGNUM "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" LimitBlankPasswordUse 1
>>"%RPT%" echo   LimitBlankPasswordUse = !RD! (1=사용, 미설정 시 기본 1)
if "!RN!"=="1" (set "D=사용" & call :RES WIN-16 중 양호) else (set "D=사용 안 함" & call :RES WIN-16 중 취약)

rem ---------------- WIN-17 (본문 WIN-13) ----------------
call :HDR WIN-17 중 "원격터미널 접속 가능한 사용자 그룹 제한"
call :GRPMEM "Remote Desktop Users"
call :CHKSID SeRemoteInteractiveLogonRight "S-1-5-32-544"
>>"%RPT%" echo   Remote Desktop Users 구성원(!GCNT!명) : !GLIST!
>>"%RPT%" echo   [참고] 원격 데스크톱 서비스를 통한 로그온 허용 : !SIDALL!
if "!GCNT!"=="0" (
  set "D=Remote Desktop Users 그룹에 등록된 계정 없음"
  call :RES WIN-17 중 양호
) else (
  set "D=Remote Desktop Users 구성원 !GCNT!명 :!GLIST! - 인가된 원격 사용자인지 확인"
  call :RES WIN-17 중 수동점검
)

rem #####################################################################
rem  2. 서비스관리
rem #####################################################################

rem ---------------- WIN-18 (본문 WIN-14) ----------------
call :HDR WIN-18 상 "사용자 개인키 사용 시 암호 입력"
call :REGNUM "HKLM\SOFTWARE\Policies\Microsoft\Cryptography" ForceKeyProtection -1
>>"%RPT%" echo   ForceKeyProtection = !RD! (0=입력 불필요, 1=처음 사용 시, 2=사용할 때마다 암호 입력)
if "!RN!"=="2" (set "D=키를 사용할 때마다 암호 입력" & call :RES WIN-18 상 양호) else (set "D=ForceKeyProtection=!RD! - 매번 암호 입력으로 설정되지 않음" & call :RES WIN-18 상 취약)

rem ---------------- WIN-19 (본문 WIN-15) ----------------
call :HDR WIN-19 상 "공유 권한 및 사용자 그룹 설정"
type "%TMPD%\netshare.txt" >> "%RPT%"
if "%HASPS%"=="0" goto W19_MAN
%PS% "if (-not (Get-Command Get-SmbShare -ErrorAction SilentlyContinue)) { 'NOCMD'; exit }; Get-SmbShare -Special $false | Where-Object { $_.Name -ne 'IPC$' } | ForEach-Object { $s = $_; Get-SmbShareAccess -Name $s.Name | Where-Object { $_.AccountName -like '*Everyone*' } | ForEach-Object { $s.Name + ' [' + $s.Path + '] ' + $_.AccountName + ' ' + $_.AccessControlType + ' ' + $_.AccessRight } }" > "%TMPD%\win19.txt" 2>nul
findstr /c:"NOCMD" "%TMPD%\win19.txt" >nul && goto W19_MAN
call :JOIN "%TMPD%\win19.txt"
if defined JL (
  >>"%RPT%" echo   Everyone 권한이 있는 일반 공유 : !JL!
  set "D=일반 공유에 Everyone 권한 존재 :!JL!"
  call :RES WIN-19 상 취약
) else (
  set "D=일반 공유가 없거나 Everyone 권한 없음"
  call :RES WIN-19 상 양호
)
goto W19_END
:W19_MAN
set "D=공유 권한 자동 확인 불가 - FSMGMT.MSC 에서 공유별 Everyone 권한 확인"
call :RES WIN-19 상 수동점검
:W19_END

rem ---------------- WIN-20 (본문 WIN-16) ----------------
call :HDR WIN-20 상 "하드디스크 기본 공유 제거"
call :REGNUM "HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" AutoShareServer 1
findstr /r /i /c:"^[A-Z]\$ " /c:"^ADMIN\$ " "%TMPD%\netshare.txt" > "%TMPD%\win20.txt"
call :JOIN "%TMPD%\win20.txt"
>>"%RPT%" echo   AutoShareServer = !RD! (0=자동 생성 안 함, 미설정 시 기본 1)
>>"%RPT%" echo   기본 공유 현황 : !JL!
set "D=AutoShareServer=!RD!"
if defined JL (set "D=!D!, 기본 공유 존재 :!JL!") else (set "D=!D!, 기본 공유 없음")
if "!RN!"=="0" if not defined JL (call :RES WIN-20 상 양호 & goto W20_END)
call :RES WIN-20 상 취약
:W20_END

rem ---------------- WIN-21 (본문 WIN-17) ----------------
call :HDR WIN-21 상 "불필요한 서비스 제거"
rem  가이드 "일반적으로 불필요한 서비스" 목록
rem   SVC_BAD  : 서버에서 구동 시 취약 판정
rem   SVC_COND : 가이드상 조건부 불필요(업무 필요성 확인) - 수동점검
set "SVC_BAD=Alerter ClipSrv Browser Messenger mnmsrvc RemoteRegistry SimpTcp WZCSVC Irmon WmdmPmSN ImapiService hidserv"
set "SVC_COND=wuauserv CryptSvc Dhcp Dnscache TrkWks TrkSvr ERSvc WerSvc Spooler"
set "R1=" & set "R2="
for %%s in (%SVC_BAD%) do (
  call :SVC %%s
  if "!SVCRUN!"=="1" set "R1=!R1! %%s"
)
for %%s in (%SVC_COND%) do (
  call :SVC %%s
  if "!SVCRUN!"=="1" set "R2=!R2! %%s"
)
>>"%RPT%" echo   구동 중인 불필요 서비스        :!R1!
>>"%RPT%" echo   구동 중인 조건부 불필요 서비스 :!R2!
>>"%RPT%" echo   [참고] 조건부: Automatic Updates(PMS 사용 시), DHCP Client(고정IP), DNS Client, Print Spooler(프린터 미사용) 등
if defined R1 (
  set "D=불필요 서비스 구동 중 :!R1!"
  if defined R2 set "D=!D! / 조건부 :!R2!"
  call :RES WIN-21 상 취약
) else if defined R2 (
  set "D=조건부 불필요 서비스 구동 중 :!R2! - 업무 필요성 확인"
  call :RES WIN-21 상 수동점검
) else (
  set "D=불필요 서비스 미구동"
  call :RES WIN-21 상 양호
)

rem ---------------- WIN-22 (본문 WIN-18) ----------------
call :HDR WIN-22 상 "불필요한 IIS 서비스 구동 점검"
set "IISRUN="
for %%s in (W3SVC IISADMIN) do (
  call :SVC %%s
  if "!SVCRUN!"=="1" set "IISRUN=!IISRUN! %%s"
)
>>"%RPT%" echo   구동 중인 IIS 서비스 :!IISRUN!
if defined IISRUN (
  set "D=IIS 서비스 구동 중 :!IISRUN! - 업무상 필요 여부 확인"
  call :RES WIN-22 상 수동점검
) else (
  set "D=IIS 서비스 미사용"
  call :RES WIN-22 상 양호
)

rem ---------------- WIN-23 (본문 WIN-19) ----------------
call :HDR WIN-23 상 "NetBIOS 바인딩 서비스 구동 점검"
if "%HASPS%"=="0" goto W23_MAN
%PS% "Get-WmiObject -Class Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object { $_.Description + ' | ' + $_.TcpipNetbiosOptions }" > "%TMPD%\win23.txt" 2>nul
call :LINES "%TMPD%\win23.txt"
if "!LN!"=="0" goto W23_MAN
>>"%RPT%" echo   [어댑터 ^| TcpipNetbiosOptions (0=DHCP기본, 1=사용, 2=사용 안 함)]
type "%TMPD%\win23.txt" >> "%RPT%"
findstr /v /r /c:"| 2$" "%TMPD%\win23.txt" > "%TMPD%\win23_bad.txt"
call :JOIN "%TMPD%\win23_bad.txt"
if defined JL (
  set "D=NetBIOS over TCP/IP 바인딩 제거되지 않은 어댑터 :!JL!"
  call :RES WIN-23 상 취약
) else (
  set "D=모든 IP 사용 어댑터에서 NetBIOS over TCP/IP 사용 안 함"
  call :RES WIN-23 상 양호
)
goto W23_END
:W23_MAN
set "D=자동 확인 불가 - ncpa.cpl 에서 어댑터별 WINS 탭 확인"
call :RES WIN-23 상 수동점검
:W23_END

rem ---------------- WIN-24 (본문 WIN-20) ----------------
call :HDR WIN-24 상 "FTP 서비스 구동 점검"
set "FTPINST=0" & set "FTPRUN="
for %%s in (FTPSVC MSFTPSVC) do (
  call :SVC %%s
  if "!SVCEXIST!"=="1" set "FTPINST=1"
  if "!SVCRUN!"=="1" set "FTPRUN=!FTPRUN! %%s"
)
>>"%RPT%" echo   FTP 서비스 설치 여부 : !FTPINST!  /  구동 중 :!FTPRUN!
if defined FTPRUN (
  set "D=OS 기본 FTP 서비스 구동 중 :!FTPRUN! - Secure FTP(FTPS/SFTP) 사용 시 양호 처리"
  call :RES WIN-24 상 취약
) else (
  set "D=OS 기본 FTP 서비스 미사용"
  call :RES WIN-24 상 양호
)

rem ---------------- FTP 사이트 정보 수집 (WIN-25/26/27 공통) ----------------
set "FTPDATA=0"
if "!FTPINST!"=="0" goto FTP_COLLECT_END
if "%HASPS%"=="0" goto FTP_COLLECT_END
%PS% "Import-Module WebAdministration -ErrorAction SilentlyContinue; Get-ChildItem IIS:\Sites | Where-Object { $_.bindings.Collection.protocol -contains 'ftp' } | ForEach-Object { $n = $_.name; $p = [Environment]::ExpandEnvironmentVariables($_.physicalPath); $ev = @((Get-Acl $p).Access | Where-Object { $_.IdentityReference -like '*Everyone*' }).Count; $a = Get-ItemProperty ('IIS:\Sites\' + $n) -Name ftpServer.security.authentication.anonymousAuthentication.enabled; if ($a -isnot [bool]) { $a = $a.Value }; $u = Get-WebConfigurationProperty -PSPath 'IIS:\' -Location $n -Filter 'system.ftpServer/security/ipSecurity' -Name allowUnlisted; if ($u -isnot [bool]) { $u = $u.Value }; $n + '|' + $p + '|' + $ev + '|' + $a + '|' + $u }" > "%TMPD%\ftp_sites.txt" 2>nul
call :LINES "%TMPD%\ftp_sites.txt"
if not "!LN!"=="0" set "FTPDATA=1"
:FTP_COLLECT_END

rem ---------------- WIN-25 (본문 WIN-21) ----------------
call :HDR WIN-25 상 "FTP 디렉토리 접근권한 설정"
if "!FTPINST!"=="0" (set "D=FTP 서비스 미설치" & call :RES WIN-25 상 양호 & goto W25_END)
if "!FTPDATA!"=="0" (set "D=FTP 사이트 정보 자동 확인 불가 - IIS 관리자에서 FTP 홈 디렉터리 권한 확인" & call :RES WIN-25 상 수동점검 & goto W25_END)
set "BAD="
for /f "usebackq tokens=1-5 delims=|" %%a in ("%TMPD%\ftp_sites.txt") do (
  >>"%RPT%" echo   사이트=%%a  홈디렉터리=%%b  Everyone ACE 수=%%c
  if not "%%c"=="0" set "BAD=!BAD! %%a[%%b]"
)
if defined BAD (set "D=FTP 홈 디렉터리에 Everyone 권한 존재 :!BAD!" & call :RES WIN-25 상 취약) else (set "D=FTP 홈 디렉터리에 Everyone 권한 없음" & call :RES WIN-25 상 양호)
:W25_END

rem ---------------- WIN-26 (본문 WIN-22) ----------------
call :HDR WIN-26 상 "공유 서비스에 대한 익명 접근 제한 설정"
if not defined FTPRUN (set "D=FTP 서비스 미사용" & call :RES WIN-26 상 양호 & goto W26_END)
if "!FTPDATA!"=="0" (set "D=FTP 인증 설정 자동 확인 불가 - IIS 관리자 FTP 인증에서 익명 인증 확인" & call :RES WIN-26 상 수동점검 & goto W26_END)
set "BAD="
for /f "usebackq tokens=1-5 delims=|" %%a in ("%TMPD%\ftp_sites.txt") do (
  >>"%RPT%" echo   사이트=%%a  익명 인증=%%d
  if /i "%%d"=="True" set "BAD=!BAD! %%a"
)
if defined BAD (set "D=FTP 익명 인증 허용 사이트 :!BAD!" & call :RES WIN-26 상 취약) else (set "D=FTP 익명 인증 사용 안 함" & call :RES WIN-26 상 양호)
:W26_END

rem ---------------- WIN-27 (본문 WIN-23) ----------------
call :HDR WIN-27 하 "FTP 접근 제어 설정"
if "!FTPINST!"=="0" (set "D=FTP 서비스 미설치" & call :RES WIN-27 하 양호 & goto W27_END)
if "!FTPDATA!"=="0" (set "D=FTP IP 제한 자동 확인 불가 - IIS 관리자 FTP IPv4 주소 및 도메인 제한 확인" & call :RES WIN-27 하 수동점검 & goto W27_END)
set "BAD="
for /f "usebackq tokens=1-5 delims=|" %%a in ("%TMPD%\ftp_sites.txt") do (
  >>"%RPT%" echo   사이트=%%a  지정되지 않은 클라이언트 허용(allowUnlisted)=%%e
  if /i not "%%e"=="False" set "BAD=!BAD! %%a"
)
if defined BAD (set "D=IP 접근 제어 미적용 사이트 :!BAD!" & call :RES WIN-27 하 취약) else (set "D=지정 IP만 FTP 접속 허용" & call :RES WIN-27 하 양호)
:W27_END

rem ---------------- DNS 정보 수집 (WIN-28/29 공통) ----------------
call :SVC DNS
set "DNSRUN=!SVCRUN!"
set "DNSDATA=0"
if not "!DNSRUN!"=="1" goto DNS_COLLECT_END
if "%HASPS%"=="0" goto DNS_COLLECT_END
%PS% "Get-DnsServerZone | Where-Object { $_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' } | ForEach-Object { $_.ZoneName + '|' + $_.DynamicUpdate + '|' + $_.SecureSecondaries + '|' + ($_.SecondaryServers -join ' ') }" > "%TMPD%\dns_zones.txt" 2>nul
call :LINES "%TMPD%\dns_zones.txt"
if not "!LN!"=="0" set "DNSDATA=1"
:DNS_COLLECT_END

rem ---------------- WIN-28 (본문 WIN-24) ----------------
call :HDR WIN-28 중 "DNS 서비스 구동 점검"
if not "!DNSRUN!"=="1" (set "D=DNS 서비스 미사용" & call :RES WIN-28 중 양호 & goto W28_END)
if "!DNSDATA!"=="0" (set "D=DNS 영역 정보 자동 확인 불가 - DNSMGMT.MSC 에서 영역별 동적 업데이트 확인" & call :RES WIN-28 중 수동점검 & goto W28_END)
set "BAD="
for /f "usebackq tokens=1-4 delims=|" %%a in ("%TMPD%\dns_zones.txt") do (
  >>"%RPT%" echo   영역=%%a  동적 업데이트=%%b
  if /i not "%%b"=="None" set "BAD=!BAD! %%a(%%b)"
)
if defined BAD (set "D=동적 업데이트 설정 영역 :!BAD!" & call :RES WIN-28 중 취약) else (set "D=모든 주 영역 동적 업데이트 없음" & call :RES WIN-28 중 양호)
:W28_END

rem ---------------- WIN-29 (본문 WIN-25) ----------------
call :HDR WIN-29 상 "DNS Zone Transfer 설정"
if not "!DNSRUN!"=="1" (set "D=DNS 서비스 미사용" & call :RES WIN-29 상 양호 & goto W29_END)
if "!DNSDATA!"=="0" (set "D=영역 전송 설정 자동 확인 불가 - DNSMGMT.MSC 영역 속성의 영역 전송 탭 확인" & call :RES WIN-29 상 수동점검 & goto W29_END)
set "BAD="
for /f "usebackq tokens=1-4 delims=|" %%a in ("%TMPD%\dns_zones.txt") do (
  >>"%RPT%" echo   영역=%%a  영역 전송=%%c  지정 서버=%%d
  if /i "%%c"=="TransferAnyServer" set "BAD=!BAD! %%a"
)
if defined BAD (set "D=모든 서버로 영역 전송 허용 :!BAD!" & call :RES WIN-29 상 취약) else (set "D=영역 전송 미허용 또는 특정 서버로 제한" & call :RES WIN-29 상 양호)
:W29_END

rem ---------------- WIN-30 (본문 WIN-26) ----------------
call :HDR WIN-30 상 "RDS(Remote Data Services) 제거"
>>"%RPT%" echo   OS 주 버전 : !OSMAJ! (6 이상 = Windows 2008 이상)
if !OSMAJ! GEQ 6 (set "D=Windows 2008 이상 버전 사용 - 점검 대상 아님" & call :RES WIN-30 상 양호 & goto W30_END)
set "BAD="
for %%k in (RDSServer.DataFactory AdvancedDataFactory VbBusObj.VbBusObjCls) do (
  reg query "HKLM\SYSTEM\CurrentControlSet\Services\W3SVC\Parameters\ADCLaunch\%%k" >nul 2>&1 && set "BAD=!BAD! %%k"
)
if defined BAD (set "D=ADCLaunch 레지스트리 키 존재 :!BAD! - 서비스팩 적용 및 MSADC 가상디렉터리 확인" & call :RES WIN-30 상 취약) else (set "D=RDS 관련 레지스트리 키 없음" & call :RES WIN-30 상 양호)
:W30_END

rem ---------------- WIN-31 (본문 WIN-27) ----------------
call :HDR WIN-31 상 "최신 Windows OS Build 버전 적용"
>>"%RPT%" echo   OS 제품명 : !OS_NAME!
>>"%RPT%" echo   OS 버전   : !OS_DISP! / Build !OS_BUILD!.!OS_UBR!
set "D=현재 Build !OS_BUILD!.!OS_UBR! - Microsoft 릴리스 정보와 비교하여 최신 여부 및 적용 절차 수립 여부 확인"
call :RES WIN-31 상 수동점검

rem ---------------- RDP 공통 정보 ----------------
set "TSKEY=HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server"
set "RDPKEY=%TSKEY%\WinStations\RDP-Tcp"
set "TSPOL=HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
call :REGNUM "%TSKEY%" fDenyTSConnections 1
set "RDPDENY=!RN!"
call :SVC TermService
set "RDPON=0"
if "!RDPDENY!"=="0" if "!SVCRUN!"=="1" set "RDPON=1"

rem ---------------- WIN-32 (본문 WIN-28) ----------------
call :HDR WIN-32 중 "터미널 서비스 암호화 수준 설정"
>>"%RPT%" echo   원격 데스크톱 사용 여부 : !RDPON! (fDenyTSConnections=!RDPDENY!)
call :GETREG "%TSPOL%" MinEncryptionLevel
set "ESRC=정책"
if not defined REGVAL (call :GETREG "%RDPKEY%" MinEncryptionLevel & set "ESRC=RDP-Tcp")
set "ENC=0"
if defined REGVAL set /a ENC=REGVAL
call :REGNUM "%RDPKEY%" SecurityLayer -1
>>"%RPT%" echo   MinEncryptionLevel = !ENC! (!ESRC!) [1=낮음, 2=클라이언트 호환, 3=높음, 4=FIPS]
>>"%RPT%" echo   [참고] SecurityLayer = !RD! (2=SSL/TLS)
if "!RDPON!"=="0" (set "D=터미널 서비스 미사용" & call :RES WIN-32 중 양호 & goto W32_END)
if !ENC! GEQ 2 (set "D=암호화 수준 !ENC! - 클라이언트 호환 이상" & call :RES WIN-32 중 양호) else (set "D=암호화 수준 !ENC! - 낮음 또는 미설정" & call :RES WIN-32 중 취약)
:W32_END

rem ---------------- WIN-33 (본문 WIN-29) ----------------
call :HDR WIN-33 중 "원격터미널 접속 타임아웃 설정"
call :GETREG "%TSPOL%" MaxIdleTime
set "ISRC=정책"
if not defined REGVAL (call :GETREG "%RDPKEY%" MaxIdleTime & set "ISRC=RDP-Tcp")
set "IDLE=0"
if defined REGVAL set /a IDLE=REGVAL
set /a IDLEMIN=IDLE/60000
>>"%RPT%" echo   유휴 세션 제한 MaxIdleTime = !IDLE! ms (!IDLEMIN!분, !ISRC!) [권고 10분]
if "!RDPON!"=="0" (set "D=터미널 서비스 미사용" & call :RES WIN-33 중 양호 & goto W33_END)
if !IDLE! GTR 0 (
  set "D=유휴 세션 제한 !IDLEMIN!분 설정"
  if !IDLEMIN! GTR 10 set "D=!D! (권고 10분 초과)"
  call :RES WIN-33 중 양호
) else (
  set "D=유휴 세션 제한 미설정"
  call :RES WIN-33 중 취약
)
:W33_END

rem ---------------- SNMP 공통 ----------------
set "SNMPKEY=HKLM\SYSTEM\CurrentControlSet\Services\SNMP\Parameters"
call :SVC SNMP
set "SNMPRUN=!SVCRUN!"

rem ---------------- WIN-34 (본문 WIN-30) ----------------
call :HDR WIN-34 중 "SNMP 서비스 구동 점검"
>>"%RPT%" echo   SNMP 서비스 설치=!SVCEXIST! 구동=!SNMPRUN!
if "!SNMPRUN!"=="1" (set "D=SNMP 서비스 구동 중" & call :RES WIN-34 중 취약) else (set "D=SNMP 서비스 미사용" & call :RES WIN-34 중 양호)

rem ---------------- WIN-35 (본문 WIN-31) ----------------
call :HDR WIN-35 중 "SNMP 서비스 커뮤니티 스트링의 복잡성 설정"
if not "!SNMPRUN!"=="1" (set "D=SNMP 서비스 미사용" & call :RES WIN-35 중 양호 & goto W35_END)
set "COMM=" & set "BAD="
for /f "tokens=1,2" %%a in ('reg query "%SNMPKEY%\ValidCommunities" 2^>nul ^| findstr /i "REG_DWORD"') do (
  set "COMM=!COMM! %%a"
  if /i "%%a"=="public" set "BAD=!BAD! %%a"
  if /i "%%a"=="private" set "BAD=!BAD! %%a"
)
>>"%RPT%" echo   커뮤니티 스트링 :!COMM!
if defined BAD (set "D=기본 커뮤니티 스트링 사용 :!BAD!" & call :RES WIN-35 중 취약) else (set "D=public/private 미사용" & call :RES WIN-35 중 양호)
:W35_END

rem ---------------- WIN-36 (본문 WIN-32) ----------------
call :HDR WIN-36 중 "SNMP Access control 설정"
if not "!SNMPRUN!"=="1" (set "D=SNMP 서비스 미사용" & call :RES WIN-36 중 양호 & goto W36_END)
set "MGR="
for /f "tokens=3" %%a in ('reg query "%SNMPKEY%\PermittedManagers" 2^>nul ^| findstr /i "REG_SZ"') do set "MGR=!MGR! %%a"
>>"%RPT%" echo   SNMP 패킷 허용 호스트 :!MGR!
if defined MGR (set "D=특정 호스트로부터만 SNMP 패킷 수신 :!MGR!" & call :RES WIN-36 중 양호) else (set "D=모든 호스트로부터 SNMP 패킷 수신" & call :RES WIN-36 중 취약)
:W36_END

rem ---------------- WIN-37 (본문 WIN-33) ----------------
call :HDR WIN-37 중 "Telnet 서비스 비활성화"
call :SVC TlntSvr
>>"%RPT%" echo   Telnet 서비스 설치=!SVCEXIST! 구동=!SVCRUN!
if not "!SVCRUN!"=="1" (set "D=Telnet 서비스 미사용" & call :RES WIN-37 중 양호 & goto W37_END)
call :REGNUM "HKLM\SOFTWARE\Microsoft\TelnetServer\1.0" SecurityMechanism 6
>>"%RPT%" echo   SecurityMechanism = !RD! (2=NTLM만, 4=Password, 6=둘 다)
if "!RN!"=="2" (set "D=Telnet 구동 중이나 NTLM 인증만 사용" & call :RES WIN-37 중 양호) else (set "D=Telnet 구동 중이며 NTLM 외 인증 허용" & call :RES WIN-37 중 취약)
:W37_END

rem ---------------- WIN-38 (본문 WIN-34) ----------------
call :HDR WIN-38 중 "예약된 작업에 의심스러운 명령이 등록되어 있는지 점검"
set "TASKF=%TMPD%\win38_tasks.txt"
if "%HASPS%"=="1" %PS% "Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object { $a = ($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' ; '; $_.TaskPath + $_.TaskName + ' [' + $_.State + '] => ' + $a }" > "%TASKF%" 2>nul
call :LINES "%TASKF%"
if "!LN!"=="0" schtasks /query /fo LIST /v > "%TASKF%" 2>&1
call :LINES "%TASKF%"
set "TCNT=!LN!"
>>"%RPT%" echo   [Microsoft 기본 작업 제외 예약 작업 목록]
type "%TASKF%" >> "%RPT%"
findstr /i /l "powershell mshta rundll32 regsvr32 certutil bitsadmin wscript cscript appdata http -enc" "%TASKF%" > "%TMPD%\win38_susp.txt"
call :LINES "%TMPD%\win38_susp.txt"
if not "!LN!"=="0" (
  >>"%RPT%" echo   [의심 키워드 포함 작업]
  type "%TMPD%\win38_susp.txt" >> "%RPT%"
  set "D=의심 키워드 포함 예약 작업 !LN!건 - 정상 작업 여부 확인 후 불필요 시 삭제"
  call :RES WIN-38 중 취약
) else (
  set "D=비 Microsoft 예약 작업 !TCNT!건 - 목록 검토 및 주기적 점검 여부 확인"
  call :RES WIN-38 중 수동점검
)

rem ---------------- WIN-39 (본문 WIN-35) ----------------
call :HDR WIN-39 하 "원격접속(RDP 등) 포트 변경"
call :REGNUM "%RDPKEY%" PortNumber 3389
set "RDPPORT=!RN!"
set "LP="
for %%p in (21 22 23 513 514 3389 5900) do (
  findstr /r /c:":%%p  *0\.0\.0\.0:0 " /c:":%%p  *\[::\]:0 " "%TMPD%\netstat.txt" >nul && set "LP=!LP! %%p"
)
>>"%RPT%" echo   RDP 사용=!RDPON!  RDP 포트=!RDPPORT!
>>"%RPT%" echo   기본 원격접속 포트 LISTEN 현황 :!LP!
set "BAD="
if "!RDPON!"=="1" if "!RDPPORT!"=="3389" set "BAD=RDP(3389)"
for %%p in (21 22 23 513 514 5900) do (
  for %%q in (!LP!) do if "%%p"=="%%q" set "BAD=!BAD! %%p"
)
if defined BAD (set "D=기본 포트 사용 :!BAD!" & call :RES WIN-39 하 취약) else (set "D=원격접속 기본 포트 미사용 (RDP 포트 !RDPPORT!)" & call :RES WIN-39 하 양호)

rem #####################################################################
rem  3. 패치관리
rem #####################################################################

rem ---------------- WIN-40 (본문 WIN-36) ----------------
call :HDR WIN-40 상 "주기적 보안 패치 및 벤더 권고사항 적용"
set "PMSRUN="
for %%s in (%PMS_SERVICES%) do (
  call :SVC %%s
  if "!SVCRUN!"=="1" set "PMSRUN=!PMSRUN! %%s"
)
set "PDAYS=-1"
if "%HASPS%"=="0" goto W40_EVAL
%PS% "Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 10 | ForEach-Object { $_.HotFixID + '  ' + $_.InstalledOn.ToString('yyyy-MM-dd') + '  ' + $_.Description }" > "%TMPD%\win40.txt" 2>nul
%PS% "$h = Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1; if ($h) { [int]((Get-Date) - $h.InstalledOn).TotalDays } else { -1 }" > "%TMPD%\win40d.txt" 2>nul
for /f "usebackq" %%d in ("%TMPD%\win40d.txt") do set "PDAYS=%%d"
:W40_EVAL
>>"%RPT%" echo   PMS 에이전트 구동 :!PMSRUN!
>>"%RPT%" echo   [최근 설치 Hotfix 10건]
type "%TMPD%\win40.txt" >> "%RPT%" 2>nul
>>"%RPT%" echo   마지막 패치 후 경과일 : !PDAYS! 일 (기준 %PATCH_DAYS%일)
if defined PMSRUN (set "D=PMS 에이전트 구동 중 :!PMSRUN! (마지막 패치 !PDAYS!일 경과)" & call :RES WIN-40 상 양호 & goto W40_END)
if !PDAYS! GEQ 0 if !PDAYS! LEQ %PATCH_DAYS% (set "D=마지막 보안패치 !PDAYS!일 전 설치 - 패치 절차 수립 여부 확인" & call :RES WIN-40 상 양호 & goto W40_END)
set "D=마지막 보안패치 후 !PDAYS!일 경과(기준 %PATCH_DAYS%일) 또는 확인 불가, PMS 미설치"
call :RES WIN-40 상 취약
:W40_END

rem ---------------- WIN-41 (본문 WIN-37) ----------------
call :HDR WIN-41 상 "백신 프로그램 설치 및 업데이트"
set "AVRUN="
for %%s in (%AV_SERVICES%) do (
  call :SVC %%s
  if "!SVCRUN!"=="1" set "AVRUN=!AVRUN! %%s"
)
set "DEF=NODEF" & set "DEFAV=" & set "DEFRT=" & set "DEFDT=" & set "DEFDAYS=-1"
if "%HASPS%"=="1" %PS% "try { $m = Get-MpComputerStatus -ErrorAction Stop; 'DEF|' + $m.AntivirusEnabled + '|' + $m.RealTimeProtectionEnabled + '|' + $m.AntivirusSignatureLastUpdated.ToString('yyyy-MM-dd') + '|' + [int]((Get-Date) - $m.AntivirusSignatureLastUpdated).TotalDays } catch { 'NODEF' }" > "%TMPD%\win41.txt" 2>nul
for /f "usebackq tokens=1-5 delims=|" %%a in ("%TMPD%\win41.txt") do (
  set "DEF=%%a" & set "DEFAV=%%b" & set "DEFRT=%%c" & set "DEFDT=%%d" & set "DEFDAYS=%%e"
)
if not defined DEFDAYS set "DEFDAYS=-1"
>>"%RPT%" echo   타사 백신 서비스 구동 :!AVRUN!
>>"%RPT%" echo   Defender : !DEF!  백신사용=!DEFAV!  실시간보호=!DEFRT!  패턴업데이트=!DEFDT! (!DEFDAYS!일 경과)
if defined AVRUN (set "D=백신 구동 중 :!AVRUN! - 백신 콘솔에서 엔진/패턴 최신 여부 확인" & call :RES WIN-41 상 수동점검 & goto W41_END)
if /i "!DEFAV!"=="True" if !DEFDAYS! GEQ 0 if !DEFDAYS! LEQ %AV_DAYS% (set "D=Microsoft Defender 사용, 패턴 !DEFDT! 업데이트" & call :RES WIN-41 상 양호 & goto W41_END)
if /i "!DEFAV!"=="True" (set "D=Microsoft Defender 사용 중이나 패턴 업데이트 !DEFDAYS!일 경과(기준 %AV_DAYS%일)" & call :RES WIN-41 상 취약 & goto W41_END)
set "D=백신 미확인 - 설치 백신 및 망분리 환경 업데이트 절차 확인 (AV_SERVICES 설정 확인)"
call :RES WIN-41 상 취약
:W41_END

rem #####################################################################
rem  4. 로그관리
rem #####################################################################

rem ---------------- WIN-42 (본문 WIN-38) ----------------
call :HDR WIN-42 상 "정책에 따른 시스템 로깅설정"
set "AUDALL=" & set "AUDBAD="
call :AUD AuditLogonEvents 3
call :AUD AuditAccountLogon 3
call :AUD AuditPolicyChange 3
call :AUD AuditAccountManage F
call :AUD AuditDSAccess F
call :AUD AuditPrivilegeUse F
call :REGNUM "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" SCENoApplyLegacyAuditPolicy 0
>>"%RPT%" echo   [감사 정책 0=없음, 1=성공, 2=실패, 3=성공/실패]
>>"%RPT%" echo  !AUDALL!
>>"%RPT%" echo   [기준] 로그온/계정 로그온/정책 변경=성공+실패, 계정 관리/디렉터리 서비스 액세스/권한 사용=실패
>>"%RPT%" echo   고급 감사 정책 우선 적용(SCENoApplyLegacyAuditPolicy) = !RD!
>>"%RPT%" echo   [auditpol 결과]
type "%TMPD%\auditpol.txt" >> "%RPT%"
if not defined AUDBAD (set "D=감사 정책 권고 기준 충족" & call :RES WIN-42 상 양호 & goto W42_END)
if "!RN!"=="1" (set "D=고급 감사 정책 사용 중 - auditpol 결과로 기준 충족 여부 확인 (기본 감사 정책 미달 :!AUDBAD!)" & call :RES WIN-42 상 수동점검 & goto W42_END)
set "D=권고 기준 미달 :!AUDBAD!"
call :RES WIN-42 상 취약
:W42_END

rem ---------------- WIN-43 (본문 WIN-39) ----------------
call :HDR WIN-43 중 "NTP 및 시간 동기화 설정"
call :SVC W32Time
set "W32RUN=!SVCRUN!"
call :GETREG "HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters" Type
set "NTPTYPE=!REGVAL!"
call :GETREG "HKLM\SYSTEM\CurrentControlSet\Services\W32Time\Parameters" NtpServer
set "NTPSRV=!REGVAL!"
>>"%RPT%" echo   W32Time 구동=!W32RUN!  Type=!NTPTYPE!  NtpServer=!NTPSRV!
w32tm /query /status >> "%RPT%" 2>&1
set "S=취약"
if "!W32RUN!"=="1" (
  if /i "!NTPTYPE!"=="NTP" set "S=양호"
  if /i "!NTPTYPE!"=="NT5DS" set "S=양호"
  if /i "!NTPTYPE!"=="AllSync" set "S=양호"
)
if "!S!"=="양호" (set "D=시간 동기화 설정 (Type=!NTPTYPE!, 서버=!NTPSRV!) - 신뢰할 수 있는 NTP 서버인지 확인") else (set "D=시간 동기화 미설정 (W32Time 구동=!W32RUN!, Type=!NTPTYPE!)")
call :RES WIN-43 중 !S!

rem ---------------- WIN-44 (본문 WIN-40) ----------------
call :HDR WIN-44 하 "이벤트 로그 관리 설정"
set "EL_BAD=" & set "EL_ALL="
for %%L in (Application Security System) do (
  set "sz="
  for /f "tokens=2" %%s in ('wevtutil gl %%L 2^>nul ^| findstr /i /c:"maxSize:"') do set "sz=%%s"
  call :ELCHK %%L
)
>>"%RPT%" echo   최대 로그 크기 :!EL_ALL!  (기준 20,480KB 이상)
if defined EL_BAD (set "D=기준 미달 로그 :!EL_BAD! /!EL_ALL!" & call :RES WIN-44 하 취약) else (set "D=모든 로그 20,480KB 이상 :!EL_ALL!" & call :RES WIN-44 하 양호)

rem ---------------- WIN-45 (본문 WIN-41) ----------------
call :HDR WIN-45 중 "이벤트 로그 파일 접근 통제 설정"
set "BAD="
for %%P in ("%SystemRoot%\System32\config" "%SystemRoot%\System32\LogFiles" "%SystemRoot%\System32\winevt\Logs") do (
  if exist "%%~P" (
    icacls "%%~P" > "%TMPD%\acl_tmp.txt" 2>&1
    type "%TMPD%\acl_tmp.txt" >> "%RPT%"
    findstr /i /c:"Everyone" "%TMPD%\acl_tmp.txt" >nul && set "BAD=!BAD! %%~P"
  )
)
if defined BAD (set "D=로그 디렉터리에 Everyone 권한 존재 :!BAD!" & call :RES WIN-45 중 취약) else (set "D=로그 디렉터리에 Everyone 권한 없음" & call :RES WIN-45 중 양호)

rem ---------------- WIN-46 (본문 WIN-42) ----------------
call :HDR WIN-46 상 "원격으로 액세스할 수 있는 레지스트리 경로"
call :SVC RemoteRegistry
sc qc RemoteRegistry 2>nul | findstr /i "START_TYPE" >> "%RPT%"
>>"%RPT%" echo   Remote Registry 설치=!SVCEXIST! 구동=!SVCRUN!
if "!SVCRUN!"=="1" (set "D=Remote Registry 서비스 구동 중" & call :RES WIN-46 상 취약) else (set "D=Remote Registry 서비스 중지" & call :RES WIN-46 상 양호)

rem #####################################################################
rem  5. 보안관리
rem #####################################################################

rem ---------------- WIN-47 (본문 WIN-43) ----------------
call :HDR WIN-47 상 "SAM 파일 접근 통제 설정"
icacls "%SystemRoot%\System32\config\SAM" > "%TMPD%\win47.txt" 2>&1
type "%TMPD%\win47.txt" >> "%RPT%"
if exist "%TOOLS%\accesschk64.exe" "%TOOLS%\accesschk64.exe" -accepteula -nobanner "%SystemRoot%\System32\config\SAM" >> "%RPT%" 2>&1
if not exist "%TOOLS%\accesschk64.exe" if exist "%TOOLS%\accesschk.exe" "%TOOLS%\accesschk.exe" -accepteula -nobanner "%SystemRoot%\System32\config\SAM" >> "%RPT%" 2>&1
findstr /c:":(" "%TMPD%\win47.txt" | findstr /v /i /c:"SYSTEM:(" /c:"Administrators:(" > "%TMPD%\win47_bad.txt"
call :JOIN "%TMPD%\win47_bad.txt"
if defined JL (set "D=Administrators, SYSTEM 외 권한 존재 :!JL!" & call :RES WIN-47 상 취약) else (set "D=Administrators, SYSTEM 그룹만 권한 보유" & call :RES WIN-47 상 양호)

rem ---------------- WIN-48 (본문 WIN-44) ----------------
call :HDR WIN-48 상 "화면보호기 설정"
call :SSVAL ScreenSaveActive
call :SSVAL ScreenSaverIsSecure
call :SSVAL ScreenSaveTimeOut
set "SSTO=0"
if defined SS_ScreenSaveTimeOut set /a SSTO=SS_ScreenSaveTimeOut
>>"%RPT%" echo   [점검 계정 %USERNAME% 기준 - 정책값 우선]
>>"%RPT%" echo   ScreenSaveActive=!SS_ScreenSaveActive!  ScreenSaverIsSecure=!SS_ScreenSaverIsSecure!  ScreenSaveTimeOut=!SSTO!초
call :REGNUM "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" InactivityTimeoutSecs 0
>>"%RPT%" echo   [참고] 대화형 로그온 컴퓨터 비활성 한도(InactivityTimeoutSecs) = !RD!
set "S=취약"
if "!SS_ScreenSaveActive!"=="1" if "!SS_ScreenSaverIsSecure!"=="1" if !SSTO! GTR 0 if !SSTO! LEQ 600 set "S=양호"
set "D=사용=!SS_ScreenSaveActive!, 암호=!SS_ScreenSaverIsSecure!, 대기=!SSTO!초 [기준: 사용, 암호 사용, 600초 이하] - 계정별로 상이할 수 있음"
call :RES WIN-48 상 !S!

rem ---------------- WIN-49 (본문 WIN-45) ----------------
call :HDR WIN-49 상 "로그온 하지 않고 시스템 종료 허용 해제"
call :REGNUM "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" ShutdownWithoutLogon 0
>>"%RPT%" echo   ShutdownWithoutLogon = !RD! (0=사용 안 함)
if "!RN!"=="0" (set "D=사용 안 함" & call :RES WIN-49 상 양호) else (set "D=사용" & call :RES WIN-49 상 취약)

rem ---------------- WIN-50 (본문 WIN-46) ----------------
call :HDR WIN-50 상 "원격 시스템에서 강제로 시스템 종료"
call :CHKSID SeRemoteShutdownPrivilege "S-1-5-32-544"
>>"%RPT%" echo   원격 시스템에서 강제로 시스템 종료 : !SIDALL!
if defined SIDBAD (set "D=Administrators 외 계정/그룹 존재 :!SIDBAD!" & call :RES WIN-50 상 취약) else (set "D=Administrators 만 존재" & call :RES WIN-50 상 양호)

rem ---------------- WIN-51 (본문 WIN-47) ----------------
call :HDR WIN-51 상 "보안 감사를 할 수 없는 즉시 시스템 종료 해제"
call :REGNUM "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" CrashOnAuditFail 0
>>"%RPT%" echo   CrashOnAuditFail = !RD! (0=사용 안 함)
if "!RN!"=="0" (set "D=사용 안 함" & call :RES WIN-51 상 양호) else (set "D=사용" & call :RES WIN-51 상 취약)

rem ---------------- WIN-52 (본문 WIN-48) ----------------
call :HDR WIN-52 상 "SAM 계정과 공유의 익명 열거 허용 안 함"
call :REGNUM "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" RestrictAnonymousSAM 0
set "RAS=!RN!" & set "RASD=!RD!"
call :REGNUM "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" RestrictAnonymous 0
set "RA=!RN!" & set "RAD=!RD!"
>>"%RPT%" echo   RestrictAnonymousSAM = !RASD!  (SAM 계정의 익명 열거 허용 안 함, 1=사용)
>>"%RPT%" echo   RestrictAnonymous    = !RAD!  (SAM 계정과 공유의 익명 열거 허용 안 함, 1=사용)
set "D=RestrictAnonymousSAM=!RASD!, RestrictAnonymous=!RAD!"
if "!RAS!"=="1" if !RA! GEQ 1 (call :RES WIN-52 상 양호 & goto W52_END)
call :RES WIN-52 상 취약
:W52_END

rem ---------------- WIN-53 (본문 WIN-49) ----------------
call :HDR WIN-53 상 "Autologon 기능 제어"
set "WLKEY=HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
call :GETREG "%WLKEY%" AutoAdminLogon
set "AAL=!REGVAL!"
if not defined AAL set "AAL=미설정"
set "DPW=없음"
reg query "%WLKEY%" /v DefaultPassword >nul 2>&1 && set "DPW=존재"
>>"%RPT%" echo   AutoAdminLogon = !AAL!  /  DefaultPassword 엔트리 : !DPW! (값은 기록하지 않음)
set "D=AutoAdminLogon=!AAL!, DefaultPassword 엔트리 !DPW!"
if "!DPW!"=="존재" set "D=!D! - DefaultPassword 삭제 필요"
if "!AAL!"=="1" (call :RES WIN-53 상 취약) else (call :RES WIN-53 상 양호)

rem ---------------- WIN-54 (본문 WIN-50) ----------------
call :HDR WIN-54 중 "DoS 공격 방어 레지스트리 설정"
set "TCPKEY=HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
set "BAD="
call :REGNUM "%TCPKEY%" SynAttackProtect -1
set "V1=!RD!"
if !RN! LSS 1 set "BAD=!BAD! SynAttackProtect"
call :REGNUM "%TCPKEY%" EnableDeadGWDetect -1
set "V2=!RD!"
if not "!RN!"=="0" set "BAD=!BAD! EnableDeadGWDetect"
call :REGNUM "%TCPKEY%" KeepAliveTime -1
set "V3=!RD!"
if not "!RN!"=="300000" set "BAD=!BAD! KeepAliveTime"
rem  NoNameReleaseOnDemand 는 가이드상 Tcpip 경로이나 실제 적용 경로는 NetBT 이므로 둘 다 확인
call :REGNUM "%TCPKEY%" NoNameReleaseOnDemand -1
set "V4=!RD!" & set "N4=!RN!"
call :REGNUM "HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters" NoNameReleaseOnDemand -1
set "V5=!RD!"
if not "!N4!"=="1" if not "!RN!"=="1" set "BAD=!BAD! NoNameReleaseOnDemand"
>>"%RPT%" echo   SynAttackProtect      = !V1!  (기준 1 이상)
>>"%RPT%" echo   EnableDeadGWDetect    = !V2!  (기준 0)
>>"%RPT%" echo   KeepAliveTime         = !V3!  (기준 300000)
>>"%RPT%" echo   NoNameReleaseOnDemand = Tcpip:!V4! / NetBT:!V5!  (기준 1)
set "D=SynAttackProtect=!V1!, EnableDeadGWDetect=!V2!, KeepAliveTime=!V3!, NoNameReleaseOnDemand=!V4!/!V5!"
if defined BAD (set "D=!D! / 미설정·기준 미달 :!BAD!" & call :RES WIN-54 중 취약) else (call :RES WIN-54 중 양호)

rem ---------------- WIN-55 (본문 WIN-51) ----------------
call :HDR WIN-55 중 "SMB 세션 중단 관리 설정"
set "LMKEY=HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
call :REGNUM "%LMKEY%" EnableForcedLogOff 1
set "EFL=!RN!" & set "EFLD=!RD!"
call :REGNUM "%LMKEY%" AutoDisconnect 15
set "ADC=!RN!" & set "ADCD=!RD!"
>>"%RPT%" echo   로그온 시간이 만료되면 클라이언트 연결 끊기(EnableForcedLogOff) = !EFLD! (1=사용, 미설정 시 기본 1)
>>"%RPT%" echo   세션 연결 중단 전 유휴 시간(AutoDisconnect) = !ADCD! 분 (기준 15분 이하, 미설정 시 기본 15)
set "D=EnableForcedLogOff=!EFLD!, AutoDisconnect=!ADCD!분"
if "!EFL!"=="1" if !ADC! GEQ 0 if !ADC! LEQ 15 (call :RES WIN-55 중 양호 & goto W55_END)
call :RES WIN-55 중 취약
:W55_END

rem ---------------- WIN-56 (본문 WIN-52) ----------------
call :HDR WIN-56 중 "LAN Manager 인증 수준"
call :REGNUM "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" LmCompatibilityLevel -1
>>"%RPT%" echo   LmCompatibilityLevel = !RD! (3=NTLMv2 응답만 보내기, 4=LM 거부, 5=LM/NTLM 거부)
if !RN! GEQ 3 (set "D=LmCompatibilityLevel=!RD! - NTLMv2 응답만 보냄 이상" & call :RES WIN-56 중 양호) else (set "D=LmCompatibilityLevel=!RD! - LM/NTLM 응답 허용 또는 미설정" & call :RES WIN-56 중 취약)

rem ---------------- WIN-57 (본문 WIN-53) ----------------
call :HDR WIN-57 중 "윈도우 방화벽 설정"
set "FW_ALL=" & set "FW_BAD="
for %%P in (DomainProfile StandardProfile PublicProfile) do call :FWCHK %%P
call :SVC MpsSvc
>>"%RPT%" echo   방화벽 서비스(MpsSvc) 구동=!SVCRUN!
>>"%RPT%" echo   프로필별 EnableFirewall :!FW_ALL!  (StandardProfile=개인)
if not "!SVCRUN!"=="1" set "FW_BAD=!FW_BAD! MpsSvc중지"
if defined FW_BAD (set "D=방화벽 사용 안 함 :!FW_BAD!" & call :RES WIN-57 중 취약) else (set "D=모든 프로필 방화벽 사용 :!FW_ALL!" & call :RES WIN-57 중 양호)

rem ---------------- WIN-58 (본문 WIN-54) ----------------
call :HDR WIN-58 중 "시작 프로그램 목록 분석"
for %%K in ("HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce" "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce") do (
  reg query %%K >> "%RPT%" 2>nul
)
>>"%RPT%" echo   [공용 시작프로그램 폴더]
dir /b "%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp" >> "%RPT%" 2>nul
>>"%RPT%" echo   [사용자 시작프로그램 폴더]
dir /b "%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup" >> "%RPT%" 2>nul
set "AR="
if exist "%TOOLS%\autorunsc64.exe" set "AR=%TOOLS%\autorunsc64.exe"
if not defined AR if exist "%TOOLS%\autorunsc.exe" set "AR=%TOOLS%\autorunsc.exe"
if defined AR (
  "!AR!" -accepteula -nobanner -a l -m -c -h -s > "%TMPD%\win58_autoruns.csv" 2>nul
  >>"%RPT%" echo   [Autoruns 로그온 항목 - Microsoft 서명 제외] raw\win58_autoruns.csv 참조
  set "D=시작 프로그램 목록 및 Autoruns 결과(raw\win58_autoruns.csv) 검토 - 불필요/의심 항목 확인"
) else (
  set "D=레지스트리 Run 키 및 시작프로그램 폴더 목록 검토 - 불필요/의심 항목 확인"
)
call :RES WIN-58 중 수동점검

rem #####################################################################
rem  결과 요약
rem #####################################################################
set /a C_TOT=C_OK+C_VUL+C_MAN
>>"%RPT%" echo ################################################################
>>"%RPT%" echo  점검 결과 요약
>>"%RPT%" echo ################################################################
>>"%RPT%" echo   전체 항목 : !C_TOT!
>>"%RPT%" echo   양호      : !C_OK!
>>"%RPT%" echo   취약      : !C_VUL!
>>"%RPT%" echo   수동점검  : !C_MAN!
>>"%RPT%" echo(
>>"%RPT%" echo   [취약 항목]
findstr /c:",취약," "%CSV%" >> "%RPT%"
>>"%RPT%" echo(
>>"%RPT%" echo   [수동점검 항목]
findstr /c:",수동점검," "%CSV%" >> "%RPT%"

echo.
echo  ==========================================================
echo   점검 완료  -  전체 !C_TOT! / 양호 !C_OK! / 취약 !C_VUL! / 수동점검 !C_MAN!
echo   결과 폴더 : %OUT%
echo  ==========================================================
echo.
if /i not "%~1"=="/q" pause
endlocal
exit /b 0


rem #####################################################################
rem  서브루틴
rem #####################################################################

rem ---- 항목 헤더 : %1=코드 %2=중요도 %3=항목명 ----
:HDR
set "T=%~3"
set "D="
>>"%RPT%" echo ================================================================
>>"%RPT%" echo [%~1] !T!  (중요도 : %~2)
>>"%RPT%" echo ----------------------------------------------------------------
goto :eof

rem ---- 판정 기록 : %1=코드 %2=중요도 %3=판정, 현황은 변수 D ----
:RES
set "ST=%~3"
if "!ST!"=="양호" set /a C_OK+=1
if "!ST!"=="취약" set /a C_VUL+=1
if "!ST!"=="수동점검" set /a C_MAN+=1
>>"%RPT%" echo(
>>"%RPT%" echo   * 현황 : !D!
>>"%RPT%" echo   * 판정 : !ST!
>>"%RPT%" echo(
>>"%CSV%" echo %~1,%~2,"!T!",!ST!,"!D!"
echo   [%~1] !ST!	!T!
goto :eof

rem ---- secedit 내보내기 값 조회 : %1=키 -> INFVAL ----
:GETINF
set "INFVAL="
for /f "usebackq tokens=1,* delims==" %%a in (`findstr /b /i /c:"%~1 =" "%SECTXT%"`) do set "INFVAL=%%b"
if not defined INFVAL goto :eof
set INFVAL=!INFVAL:"=!
:GETINF_TRIM
if not defined INFVAL goto :eof
if "!INFVAL:~0,1!"==" " (set "INFVAL=!INFVAL:~1!" & goto GETINF_TRIM)
goto :eof

rem ---- 레지스트리 값 조회 : %1=키 %2=값이름 -> REGVAL (없으면 미정의) ----
:GETREG
set "REGVAL="
for /f "tokens=2,*" %%a in ('reg query "%~1" /v "%~2" 2^>nul ^| findstr /i /r /c:"^ *%~2  *REG_"') do set "REGVAL=%%b"
goto :eof

rem ---- 레지스트리 숫자 값 : %1=키 %2=값이름 %3=미설정 시 기본값 -> RN(숫자), RD(표시) ----
:REGNUM
call :GETREG "%~1" "%~2"
if defined REGVAL (
  set /a RN=REGVAL
  set "RD=!RN!"
) else (
  set "RN=%~3"
  set "RD=미설정"
)
goto :eof

rem ---- 서비스 상태 : %1=서비스명 -> SVCEXIST, SVCRUN (0/1) ----
:SVC
set "SVCEXIST=0"
set "SVCRUN=0"
sc query "%~1" >nul 2>&1
if errorlevel 1 goto :eof
set "SVCEXIST=1"
sc query "%~1" 2>nul | findstr /i "RUNNING" >nul
if not errorlevel 1 set "SVCRUN=1"
goto :eof

rem ---- 로컬 그룹 구성원 : %1=그룹명 -> GCNT, GLIST ----
:GRPMEM
set "GCNT=0"
set "GLIST="
set "started=0"
for /f "delims=" %%l in ('net localgroup "%~1" 2^>nul') do (
  set "ln=%%l"
  if "!started!"=="1" (
    set "skip=0"
    if not "!ln:명령=!"=="!ln!" set "skip=1"
    if not "!ln:command=!"=="!ln!" set "skip=1"
    if "!skip!"=="0" (
      set /a GCNT+=1
      set "GLIST=!GLIST! [!ln!]"
    )
  )
  if "!ln:~0,4!"=="----" set "started=1"
)
goto :eof

rem ---- 사용자 권한 할당 SID 검사 : %1=권한키 %2=허용 SID 목록 %3=IUSR 허용(값 있으면) -> SIDALL, SIDBAD ----
:CHKSID
set "SIDALL="
set "SIDBAD="
set "ALLOW= %~2 "
set "IUSROK=%~3"
call :GETINF %~1
set "rest=!INFVAL!"
:CHKSID_L
if not defined rest goto :eof
set "it="
for /f "tokens=1,* delims=," %%x in ("!rest!") do (
  set "it=%%x"
  set "rest=%%y"
)
if not defined it goto :eof
if "!it:~0,1!"=="*" set "it=!it:~1!"
call :SIDNAME "!it!"
set "SIDALL=!SIDALL! !it!!SN!"
set "ok=0"
for %%z in ("!it!") do if not "!ALLOW: %%~z =!"=="!ALLOW!" set "ok=1"
if defined IUSROK (
  if /i "!it:~0,5!"=="IUSR_" set "ok=1"
  if /i "!it!"=="IUSR" set "ok=1"
)
if "!ok!"=="0" set "SIDBAD=!SIDBAD! !it!!SN!"
goto CHKSID_L

rem ---- 잘 알려진 SID 이름 : %1=SID -> SN ----
:SIDNAME
set "SN="
if "%~1"=="S-1-5-32-544" set "SN=(Administrators)"
if "%~1"=="S-1-5-32-545" set "SN=(Users)"
if "%~1"=="S-1-5-32-546" set "SN=(Guests)"
if "%~1"=="S-1-5-32-551" set "SN=(Backup Operators)"
if "%~1"=="S-1-5-32-555" set "SN=(Remote Desktop Users)"
if "%~1"=="S-1-5-32-549" set "SN=(Server Operators)"
if "%~1"=="S-1-5-32-550" set "SN=(Print Operators)"
if "%~1"=="S-1-5-32-548" set "SN=(Account Operators)"
if "%~1"=="S-1-5-32-568" set "SN=(IIS_IUSRS)"
if "%~1"=="S-1-5-17" set "SN=(IUSR)"
if "%~1"=="S-1-1-0" set "SN=(Everyone)"
if "%~1"=="S-1-5-7" set "SN=(ANONYMOUS LOGON)"
if "%~1"=="S-1-5-11" set "SN=(Authenticated Users)"
if "%~1"=="S-1-5-9" set "SN=(Enterprise Domain Controllers)"
goto :eof

rem ---- 감사 정책 검사 : %1=키 %2=3(성공+실패 필요) 또는 F(실패 포함 필요) ----
:AUD
call :GETINF %~1
set "av=!INFVAL!"
if not defined av set "av=0"
set "AUDALL=!AUDALL! %~1=!av!"
if "%~2"=="3" if not "!av!"=="3" set "AUDBAD=!AUDBAD! %~1"
if "%~2"=="F" (
  set /a "fb=av & 2"
  if "!fb!"=="0" set "AUDBAD=!AUDBAD! %~1"
)
goto :eof

rem ---- 이벤트 로그 크기 검사 : %1=로그명, 변수 sz=바이트 ----
:ELCHK
if not defined sz (
  set "EL_BAD=!EL_BAD! %~1(확인불가)"
  goto :eof
)
if not "!sz:~9,1!"=="" (
  set "kb=976562+"
  goto ELCHK_ADD
)
set /a kb=sz/1024
if !kb! LSS 20480 set "EL_BAD=!EL_BAD! %~1"
:ELCHK_ADD
set "EL_ALL=!EL_ALL! %~1=!kb!KB"
goto :eof

rem ---- 방화벽 프로필 검사 : %1=프로필 ----
:FWCHK
set "src=정책"
call :GETREG "HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\%~1" EnableFirewall
if not defined REGVAL (
  set "src=로컬"
  call :GETREG "HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\%~1" EnableFirewall
)
set "fv=0"
if defined REGVAL set /a fv=REGVAL
set "FW_ALL=!FW_ALL! %~1=!fv!(!src!)"
if not "!fv!"=="1" set "FW_BAD=!FW_BAD! %~1"
goto :eof

rem ---- 화면보호기 값 (정책 우선) : %1=값이름 -> SS_<값이름> ----
:SSVAL
call :GETREG "HKCU\Software\Policies\Microsoft\Windows\Control Panel\Desktop" %~1
if not defined REGVAL call :GETREG "HKCU\Control Panel\Desktop" %~1
set "SS_%~1=!REGVAL!"
goto :eof

rem ---- 파일 줄 수 : %1=파일 -> LN ----
:LINES
set "LN=0"
if not exist "%~1" goto :eof
for /f %%c in ('type "%~1" ^| find /c /v ""') do set "LN=%%c"
goto :eof

rem ---- 파일 내용을 한 줄로 : %1=파일 -> JL ----
:JOIN
set "JL="
if not exist "%~1" goto :eof
for /f "usebackq delims=" %%a in ("%~1") do set "JL=!JL! %%a;"
goto :eof
