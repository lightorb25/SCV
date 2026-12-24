# 서버 보안 취약점 점검 에이전트 설치 (Windows, PowerShell 2.0 이상)
#   Install-HsAgent -Url <매니저URL> -Token <설치토큰> [-Pin <인증서지문>]
#   Uninstall-HsAgent
function Get-HsVariant {
  $v = [Environment]::OSVersion.Version
  $arch = $env:PROCESSOR_ARCHITEW6432; if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
  $legacy = ($v.Major -lt 10) -or ($v.Major -eq 10 -and $v.Build -lt 14393)   # Server 2016(1607) 미만
  if ($arch -ne 'AMD64') { return 'windows-386-legacy.exe' }
  if ($legacy) { return 'windows-amd64-legacy.exe' }
  return 'windows-amd64.exe'
}

function Install-HsAgent([string]$Url, [string]$Token, [string]$Pin = '') {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  if (-not (New-Object Security.Principal.WindowsPrincipal $id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host '[오류] 관리자 권한으로 실행하세요'; return
  }
  try { [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]3072 } catch {}
  [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
  $variant = Get-HsVariant
  Write-Host "에이전트 종류: $variant"
  $dir = Join-Path $env:ProgramFiles 'HsAgent'
  $exe = Join-Path $dir 'hs-agent.exe'
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  $svc = Get-Service HsAgent -ErrorAction SilentlyContinue
  if ($svc) { Stop-Service HsAgent -Force -ErrorAction SilentlyContinue; Start-Sleep 2 }
  (New-Object Net.WebClient).DownloadFile("$Url/api/agent/download/$variant", "$exe.new")
  Move-Item -Force "$exe.new" $exe
  $cfg = Join-Path $env:ProgramData 'HsAgent\agent.json'
  if ((Test-Path $cfg) -and ($env:HS_REENROLL -ne '1')) {
    Write-Host '기존 등록 정보 유지 (재등록: $env:HS_REENROLL=1)'
  } else {
    if ($Pin) { & $exe enroll -url $Url -token $Token -pin $Pin } else { & $exe enroll -url $Url -token $Token }
    if ($LASTEXITCODE -ne 0) { Write-Host '[오류] 등록 실패'; return }
  }
  if ($svc) { Start-Service HsAgent } else { & $exe install -name '__AGENT_LABEL__' }
  Write-Host '설치 완료. 매니저 웹 UI [대상 서버]에서 승인하세요.'
}

function Uninstall-HsAgent {
  $exe = Join-Path $env:ProgramFiles 'HsAgent\hs-agent.exe'
  if (Test-Path $exe) { & $exe uninstall }
  Start-Sleep 2
  Remove-Item -Recurse -Force (Join-Path $env:ProgramFiles 'HsAgent'), (Join-Path $env:ProgramData 'HsAgent') -ErrorAction SilentlyContinue
  Write-Host '삭제 완료'
}
