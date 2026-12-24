<div align="center">

<img src="web/public/favicon.svg" width="72" height="72" alt="SCV">

# SCV (Security Check for Vulnerabilities)

**서버와 네트워크 장비의 보안 취약점(하드닝) 점검을 자동화하고, 결과를 대시보드·엑셀 리포트로 보여 주는 점검 시스템**

[![release](https://img.shields.io/badge/release-v0.1-7c3aed)](#변경-이력)
[![python](https://img.shields.io/badge/Python-3.12-3776ab?logo=python&logoColor=white)](manager/requirements.txt)
[![fastapi](https://img.shields.io/badge/FastAPI-0.166-009688?logo=fastapi&logoColor=white)](manager/requirements.txt)
[![postgres](https://img.shields.io/badge/PostgreSQL-16-4169e1?logo=postgresql&logoColor=white)](deploy/docker-compose.yml)
[![go](https://img.shields.io/badge/Agent-Go-00add8?logo=go&logoColor=white)](agent/)
[![react](https://img.shields.io/badge/UI-React-61dafb?logo=react&logoColor=black)](web/)
[![docker](https://img.shields.io/badge/Docker-Compose-2496ed?logo=docker&logoColor=white)](deploy/docker-compose.yml)
[![air-gapped](https://img.shields.io/badge/air--gapped-ready-2ea44f)](#인터넷이-없는-환경)

[빠른 시작](#빠른-시작) · [동작 원리](#동작-원리) · [스크린샷](#스크린샷) · [설치](#설치) · [설정](#설정) · [사용 가이드](#사용-가이드) · [점검 팩](#점검-팩) · [보안](#보안-설계)

</div>

---

SCV는 **Unix/Linux·Windows 서버**와 **네트워크 장비(라우터·스위치)** 의 보안 설정을 점검 기준(KISA 주요정보통신기반시설 가이드 기반 일부 수정)에 따라 한 번에 확인하는 내부용 웹 시스템입니다. 서버에는 가벼운 에이전트를 설치하거나(에이전트 방식), SSH·WinRM으로 접속해서(에이전트리스 방식) 점검 스크립트를 실행하고, 항목별 **양호 / 수동점검 / 취약** 판정과 증적을 DB에 쌓습니다. 담당자는 화면에서 결과를 확인·판정하고, 엑셀 리포트로 내려받습니다.

- 서버 수백 대를 그룹·담당자 단위로 관리하고, 예약 점검으로 정기 점검을 자동화
- 기본 점검 팩: UNIX 서버 55항목, Windows 서버 54항목, 웹 서비스(UNIX/Windows) 각 26항목, 네트워크 장비(Cisco IOS/IOS-XE) NW-01~NW-38
- 웹 화면에서 점검 항목을 켜고 끄거나, 스크립트를 고치고, 새 항목을 추가해 단일 서버로 바로 테스트
- 담당자 판정(예외 승인·수동점검 확인), 엑셀 리포트 4개 시트, 대시보드
- 취약 항목 **자동 조치**(서버·웹): 미리보기 → 적용 → 재점검 → 되돌리기, 사용 중인 서비스는 점검자가 확인
- 웹 원격 쉘, 보안 설정 파일 일괄 배포, 감사 로그, OTP 2단계 인증, 역할별 권한
- 운영 설정은 모두 웹 화면에서 관리 (예외: DB 비밀번호와 제품 이름은 `deploy/.env`)

> [!IMPORTANT]
> SCV는 **점검 권한이 있는 서버와 장비**에만 사용하세요. 매니저는 `master` 계정이 승인한 서버만 점검하며, 모든 점검·판정·쉘 접속은 감사 로그에 남습니다.

## 빠른 시작

Linux Docker 호스트(예: CentOS 7, Rocky 8/9)에서 매니저를 올립니다.

```sh
git clone https://github.com/lightorb25/SCV.git
cd SCV
cp deploy/.env.example deploy/.env
sed -i "s/^HS_DB_PASSWORD=.*/HS_DB_PASSWORD=$(openssl rand -hex 24)/" deploy/.env   # DB 비밀번호 무작위 생성
docker compose -f deploy/docker-compose.yml up -d --build
# CentOS 7 이면 반드시 el7 설정 파일을 함께 지정합니다
# docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.el7.yml up -d --build
```

1. 브라우저에서 `https://your-server:8443`에 접속합니다(처음에는 자체 서명 인증서라 경고가 뜹니다).
2. **초기 설정** 화면에서 `master` 계정을 만들고 **매니저 접속 주소**(에이전트가 접속할 주소, 예 `https://your-server:8443`)를 입력합니다. 로그인하면 OTP 등록 화면이 나옵니다.
3. **설정 > 에이전트 > 에이전트 설치**에서 설치 명령을 복사하거나 설치 패키지를 받아 점검할 서버에서 실행합니다.
4. **점검 > 대상 서버**에서 새로 나타난 서버를 **승인**하고, **점검 실행 > 새 점검**으로 점검을 시작합니다.
5. **대시보드**, **점검 결과**, **엑셀 리포트**에서 결과를 확인합니다.

## 동작 원리

```mermaid
flowchart LR
    U([담당자 브라우저]) -->|HTTPS :8443| M[매니저<br/>FastAPI + 웹 UI]
    M --- DB[(PostgreSQL)]
    A1[에이전트<br/>Linux · Windows] -->|WSS 상시 연결<br/>에이전트 → 매니저| M
    M -->|SSH| S1[AIX · Solaris<br/>에이전트리스]
    M -->|WinRM| S2[Windows 2008<br/>에이전트리스]
    M -->|SSH / Telnet<br/>show 명령만| N[네트워크 장비<br/>Cisco IOS]
    M -->|대시보드 · 결과 · 엑셀| U
```

1. **매니저**는 웹 화면, API, 점검 실행기, 판정 엔진, 엑셀 생성기를 한 컨테이너에 담고 있고 PostgreSQL 컨테이너와 함께 Docker Compose로 실행됩니다. 접속 포트는 8443(HTTPS) 하나입니다.
2. **에이전트**(Go 단일 바이너리)는 대상 서버에서 서비스로 돌면서 매니저에 **먼저 연결**(아웃바운드 WSS)합니다. 대상 서버에 수신 포트를 열 필요가 없습니다. 매니저 인증서 지문을 고정하고, 매니저가 내려보내는 명령은 서버별 키로 HMAC 서명·시각 검증합니다.
3. 에이전트를 설치할 수 없는 서버는 매니저가 **SSH**(AIX·Solaris·Linux) 또는 **WinRM**(구형 Windows)으로 접속하고, 네트워크 장비는 SSH(또는 대상별로 허용한 Telnet)로 접속해 `show` 명령만 실행합니다.
4. 점검할 때 매니저는 서버 OS에 맞는 **점검 팩**을 골라 항목들을 하나의 스크립트로 조립해 서버당 **한 번** 실행합니다. 출력에서 항목별 판정·현황·증적을 파싱해 DB에 저장합니다.
5. 담당자는 화면에서 결과를 보고 필요하면 **담당자 판정**(예: 대체 통제로 양호 처리)을 남깁니다. 대시보드와 엑셀 리포트는 최종 판정(담당자 판정이 있으면 그 값)을 기준으로 집계합니다.

## 스크린샷

> 아래 화면은 테스트용 루프백 주소(127.0.0.x)에 띄운 데모 서버와 가상 Cisco 장비로 찍은 것입니다.

| 대시보드 | 대상 서버 |
| --- | --- |
| <img src="docs/images/dashboard.png" alt="대시보드"> | <img src="docs/images/targets.png" alt="대상 서버"> |
| **새 점검** | **점검 작업 상세** |
| <img src="docs/images/new-scan.png" alt="새 점검"> | <img src="docs/images/scan-detail.png" alt="점검 작업 상세"> |
| **점검 결과와 담당자 판정** | **점검 항목 편집** |
| <img src="docs/images/results.png" alt="점검 결과 상세"> | <img src="docs/images/pack-item.png" alt="점검 항목 편집"> |

## 설치

### 요구 사항

- 매니저: Linux Docker 호스트, Docker Engine과 Compose v2, 8443/tcp 개방
- 에이전트 방식 대상 서버: 매니저 8443/tcp로 나가는 연결만 허용되면 됩니다
- 에이전트리스 대상: 매니저에서 대상 서버의 SSH(22) 또는 WinRM(5985/5986), 네트워크 장비의 SSH(또는 Telnet)로 접속 가능해야 합니다

### 처음 설치

```sh
git clone https://github.com/lightorb25/SCV.git
cd SCV
cp deploy/.env.example deploy/.env
sed -i "s/^HS_DB_PASSWORD=.*/HS_DB_PASSWORD=$(openssl rand -hex 24)/" deploy/.env   # DB 비밀번호 무작위 생성
docker compose -f deploy/docker-compose.yml up -d --build
sudo firewall-cmd --permanent --add-port=8443/tcp && sudo firewall-cmd --reload
```

**CentOS 7 매니저**는 오래된 libseccomp 때문에 PostgreSQL 초기화가 실패하므로 `deploy/docker-compose.el7.yml`을 **반드시 함께** 지정합니다. 이 문서의 `docker compose` 명령은 CentOS 7에서 모두 아래처럼 실행하세요.

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.el7.yml up -d --build
```

`deploy/.env`의 `HS_DB_PASSWORD`(매니저 내부 DB 비밀번호)는 필수이며, 비어 있으면 매니저가 올라가지 않습니다. 영문·숫자만 쓰고, 이 파일은 Git에 올라가지 않습니다.

데이터는 Docker 볼륨 `dbdata`(DB)와 `mgrdata`(TLS 인증서, 설치 패키지, 업로드한 에이전트 릴리스)에 보존됩니다. 처음 기동할 때 자체 서명 인증서를 만들고, 기본 점검 팩과 프로필을 등록합니다.

### 새 버전으로 업데이트

DB와 설정은 그대로 유지되고, 새 DB 컬럼과 새 기본 팩은 기동할 때 자동으로 추가됩니다.

```sh
cd ~/SCV
git pull
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.el7.yml up -d --build   # CentOS 7 이 아니면 el7 파일 생략
```

- 화면이 예전 그대로면 브라우저에서 `Ctrl+F5`를 누릅니다.
- 매니저에 포함된 에이전트 버전이 올라갔다면 **대상 서버**에서 `구버전 에이전트` 칩을 눌러 서버를 고르고 **에이전트 업데이트**를 실행합니다.

### 상태 확인·로그

```sh
docker compose -f deploy/docker-compose.yml ps
docker compose -f deploy/docker-compose.yml logs -f manager
```

### 인터넷이 없는 환경

에이전트의 Go 의존성은 `agent/vendor`에 들어 있어 빌드 때 추가 다운로드가 없습니다. 웹·파이썬 의존성은 인터넷이 되는 빌드 머신에서 이미지를 만들어 옮기세요.

```sh
# 빌드 머신
docker compose -f deploy/docker-compose.yml build
docker save hardening-manager:latest postgres:16-alpine | gzip > scv-images.tar.gz

# 매니저 서버 (저장소 파일과 이미지 압축 파일을 복사한 뒤)
docker load < scv-images.tar.gz
docker compose -f deploy/docker-compose.yml up -d --no-build
```

## 설정

운영 설정은 모두 웹 화면에서 합니다. 설정 파일을 고치거나 컨테이너를 다시 만들 필요가 없습니다.

### 초기 설정

처음 접속하면 `master` 계정, 매니저 접속 주소, 기관명(엑셀 리포트 표지)을 입력하는 화면이 나옵니다. 매니저 접속 주소는 에이전트 설치 명령과 패키지에 들어가므로 대상 서버에서 접속할 수 있는 주소로 넣으세요.

### 시스템 설정 (설정 > 시스템 설정, master)

| 분류 | 주요 항목 |
| --- | --- |
| 일반 | 매니저 외부 접속 주소, 기관/조직명 |
| 보안 | 세션 유효시간, 비밀번호 정책, 로그인 실패 잠금, 회원가입 신청 허용, 장기 미접속 비활성화(기본 90일), OTP 적용 대상(전체 / master만 / 끔), 웹 접속 허용 IP 대역 |
| 원격 쉘 | 사용 여부, 유휴·최대 세션 시간, 차단 명령 패턴(정규식) |
| 점검 | 동시 점검 서버 수(기본 20), 기본 타임아웃(1800초), 원문 출력 보관 기간 |
| 에이전트 | 하트비트 주기, 오프라인 판정 시간, 자동 승인 IP 대역 |
| 에이전트리스 | SSH/WinRM 접속 타임아웃, SSH 호스트키 고정 |
| 감사 | 감사 로그 보관 기간(기본 730일) |

### TLS 인증서 (설정 > TLS 인증서, master)

현재 인증서의 발급자·만료일·SHA-256 지문을 보고, 기관 인증서로 교체(업로드)할 수 있습니다. 교체한 뒤 컨테이너를 다시 시작하세요. 에이전트는 인증서 지문을 고정하고 있으므로, 교체 후에는 기존 에이전트에서 설치 명령을 `HS_REENROLL=1`로 다시 실행하거나 새 패키지로 재설치해야 합니다.

웹 화면과 API는 TLS 1.2 이상으로만 쓸 수 있습니다. CentOS 6.6~7.1처럼 curl이 오래된 서버에도 에이전트를 설치할 수 있도록, 설치 스크립트와 에이전트 파일 다운로드만 TLS 1.0/1.1을 허용합니다. 구형 서버가 없거나 취약점 스캐너에서 TLS 1.0이 지적되면 `deploy/.env`에 `HS_TLS_LEGACY=0`을 넣고 매니저를 다시 올리세요.

### 제품 이름 바꾸기 (외부 기관 배포용)

제품 이름은 설치할 때 만든 `deploy/.env`에서 바꿉니다(비워 두면 SCV).

```sh
vi deploy/.env          # SCV_BRAND_SHORT=..., SCV_BRAND_FULL=...
docker compose -f deploy/docker-compose.yml up -d
```

로그인·메뉴 로고 글자, 브라우저 탭 제목, OTP 앱 표시 이름(새로 등록하는 OTP부터), 에이전트 설치 패키지·서비스 설명(Windows 서비스 표시 이름 `<짧은 이름> Agent`)에 적용됩니다. `deploy/.env`는 Git에 올라가지 않으므로 `git pull`과 충돌하지 않습니다.

## 사용 가이드

### 메뉴와 권한

| 메뉴 | 화면 | 사용 가능 |
| --- | --- | --- |
| 대시보드 | 전체 현황·차트 | 전체 |
| 점검 | 대상 서버 / 점검 실행 / 점검 결과 / 엑셀 리포트 | 전체 (변경은 역할별 제한) |
| 점검 | 자동 조치 / 보안 설정 배포 / 점검 항목 관리 | master |
| 로그 | 감사 로그 / 쉘 접속 로그 | master |
| 설정 | 에이전트 | master·관리자 (업데이트·배포는 master) |
| 설정 | 사용자 관리 / 시스템 설정 / TLS 인증서 / API 토큰 | master |
| 오른쪽 위 계정 메뉴 | 내 계정(비밀번호·OTP·테마) / 화면 테마 / 로그아웃 | 전체 |

역할은 **master**(전체), **관리자**(담당 그룹 서버 조회·접속 확인·점검 실행·결과 판정·엑셀 리포트·에이전트 설치 정보), **조회자**(담당 그룹의 대시보드·결과·리포트 조회만) 세 가지입니다. 메뉴에서 숨긴 기능은 서버 API에서도 똑같이 `403`으로 거부합니다.

### 1. 대상 서버 등록 (점검 > 대상 서버)

**에이전트 서버** (Linux·Windows)

1. **설정 > 에이전트 > 에이전트 설치**에서 둘 중 하나를 고릅니다.
   - **설치 패키지**: rpm·el6 rpm·deb·Windows setup.exe. 매니저 주소·설치 토큰·인증서 지문이 들어 있어 설치만 하면 서비스가 시작되고 부팅 때 자동 실행됩니다. 사내 저장소(yum/apt)나 SCCM·GPO로 배포할 수도 있습니다.
   - **원라인 설치 명령**: Linux `curl ... install.sh | sh`, Windows PowerShell 한 줄. OS 버전을 보고 표준/레거시 빌드를 자동으로 고릅니다.
2. 설치된 서버는 **승인 대기**로 나타납니다. 여러 대를 골라 한 번에 승인할 수 있고, 시스템 설정의 자동 승인 IP 대역에 드는 서버는 바로 승인됩니다.

**에이전트리스 서버** (AIX·Solaris는 SSH, Windows Server 2008은 WinRM)

1. **접속 자격증명** 탭에서 계정을 만듭니다(비밀값은 암호화 저장, 화면·API로 다시 보이지 않음). 필요하면 권한 상승 방식(sudo / su)을 지정합니다.
2. **서버 추가 ▾ > 에이전트리스 서버 추가**에서 IP와 자격증명을 넣고 **접속 확인**을 누르면 호스트명·OS를 자동으로 수집합니다.
3. 방화벽·hosts.allow 설정이 필요하면 **에이전트리스 접속 준비 스크립트**(`hs-agentless-prep.sh` / `.bat`)를 받아 대상 서버에서 실행합니다.

**네트워크 장비** (Cisco IOS / IOS-XE)

1. **서버 추가 ▾ > 네트워크 장비 추가**에서 IP, 장비 종류, 접속 프로토콜(SSH 기본, Telnet은 평문 경고 확인을 체크해야 저장됨)을 고릅니다.
2. 사용자 모드 계정이면 자격증명의 권한 상승을 **enable**로 지정하고 enable secret을 넣습니다.
3. **접속 확인** 때 `show version`으로 호스트명·기종·버전을 수집합니다. 네트워크 장비에는 웹 쉘·보안 설정 배포를 쓰지 않습니다.

**엑셀/CSV 일괄 입력**: IP 기준으로 기존 서버는 갱신하고 없으면 만듭니다(미리보기 후 반영). 계정·비밀번호 열을 넣으면 자격증명을 자동으로 만들고, 에이전트가 아직 없는 서버는 "설치 대기"로 두었다가 같은 IP의 에이전트가 등록되면 자동으로 연결합니다. 현재 목록은 엑셀로 내보낼 수 있습니다.

**목록에서 할 수 있는 일**

- 상태 칩(오프라인 / 승인 대기 / 미점검 / 30일 경과 / 구버전 에이전트)을 누르면 바로 필터됩니다.
- 그룹·OS·접속 방식 필터와 [검색 규칙](#검색-규칙)을 쓰고, 검색 결과를 전체 선택할 수 있습니다(페이지 크기 50~500).
- 서버를 고르면 나오는 선택 막대에서 **점검 실행**, **일괄 수정**(그룹·관리자·관리책임자·자격증명 등), **에이전트 업데이트**, **에이전트 삭제**를 실행합니다.
- 서버 이름을 누르면 설정 창이 열립니다. OS를 수동 지정하면 에이전트 보고값으로 덮어쓰지 않습니다.
- 서버 등록·수정·승인·삭제와 그룹·자격증명 관리는 master만 할 수 있습니다.

### 2. 점검 실행 (점검 > 점검 실행)

1. **새 점검**에서 점검 프로필과 대상(그룹 또는 서버 선택)을 고르고 **점검 시작**을 누릅니다. 서버 OS에 맞는 팩만 자동으로 실행됩니다.
   - 기본 프로필: `전체 점검 (서버+웹)`, `서버 점검`, `네트워크 장비 점검`
2. 작업 상세에서 서버별 진행 상태와 양호·수동점검·취약 건수를 보고, **원문 출력**으로 실제 스크립트 출력을 확인합니다.
3. 실패하거나 시간이 초과된 서버만 골라 **실패한 서버만 다시 점검**할 수 있습니다. 진행 중인 작업은 취소할 수 있습니다.

**예약 점검** 탭에서는 cron 형식(분 시 일 월 요일, 매니저 서버 시간 기준)으로 프로필과 대상 그룹을 정해 정기 점검을 만듭니다. 켜기/끄기와 다음 실행 시각을 볼 수 있습니다. 관리자·조회자는 본인이 만든 작업과 예약만 보입니다(master는 전체).

### 3. 점검 결과와 담당자 판정 (점검 > 점검 결과)

- 기본은 **서버별 최신 결과**이고, 점검 작업 상세의 **항목별 결과**로 들어오면 그 작업 기준으로 봅니다. 그룹·서버·판정·중요도 필터와 검색을 쓸 수 있습니다.
- 판정 순서는 모든 화면과 엑셀에서 **양호 → 수동점검 → 취약 → N/A → 오류**입니다.
- 행을 누르면 자동 판정, 최종 판정, 현황, 증적이 나옵니다. 비밀번호·해시·SNMP 커뮤니티 문자열은 판정 후 가려서 저장됩니다.
- **담당자 판정**: 수동점검 항목의 확인 결과나 예외 승인을 사유와 함께 남깁니다. 여러 결과를 체크박스로 고르거나 검색 결과 전체를 골라 **일괄 판정**할 수 있습니다. 모든 판정은 감사 로그에 남습니다.

### 4. 엑셀 리포트 (점검 > 엑셀 리포트)

범위(서버별 최신 결과 / 특정 점검 작업), 그룹, 중요도, 서버를 고르고 **엑셀 다운로드**를 누릅니다. 큰 리포트는 백그라운드에서 만들고 진행률을 보여 준 뒤 자동으로 내려받습니다.

| 시트 | 내용 |
| --- | --- |
| 요약 | 표지(기관명), 판정 분포, 서버별 양호율 차트 |
| 상세 결과 | 서버·항목별 판정, 현황, 증적, 조치 방법 |
| 서버×항목 | 한눈에 보는 서버별 항목 판정표 |
| 취약 항목 | 조치가 필요한 취약 항목만 모음 |

서버 선택기는 수백 대를 다루도록 만들어져 있습니다. 검색·필터, 전체 선택/해제, IP·이름 목록 붙여넣기(못 찾은 항목 안내), 선택한 것만 보기를 지원하며, 점검 실행·보안 설정 배포·에이전트 업데이트에서도 같은 선택기를 씁니다.

### 5. 대시보드

전체 양호율, 대상 서버와 점검된 서버 수, 에이전트 온라인 수, 승인 대기, 취약 항목 수, 30일 넘게 점검하지 않은 서버 수를 위에 보여 주고, 판정 분포, 중요도별 취약 건수, 양호율 추이(최근 90일), 양호율 낮은 서버 Top 20, 취약 서버가 많은 항목 Top 15, 그룹별 현황을 차트와 표로 보여 줍니다. 오른쪽 위에서 그룹을 골라 범위를 좁힐 수 있습니다.

### 6. 점검 항목 관리 (master)

- OS별 팩(UNIX 서버 / Windows 서버 / 웹 UNIX / 웹 Windows / 네트워크 장비)의 항목을 켜고 끄고, 본문을 고치고, 새 항목을 추가합니다.
- 항목 편집 창에서 **단일 서버 테스트 실행**으로 바로 결과를 확인하고, **변경 이력**에서 이전 내용을 봅니다.
- `[환경 설정]` 변수(예: `PATCH_DAYS`)는 **환경 변수** 탭의 폼으로 바꿉니다.
- 팩 가져오기·내보내기, 조립된 스크립트 받기를 지원합니다. 점검 프로필(어떤 팩·항목을 돌릴지)도 여기서 관리합니다.

### 7. 보안 설정 배포 (master, 점검 > 보안 설정 배포)

`.sh` / `.bat`·`.cmd` / `.ps1` 파일을 올리고 서버를 골라 한 번에 실행합니다. 에이전트 서버는 HMAC 서명된 요청으로, 에이전트리스 서버는 SSH·WinRM으로 실행합니다. OS가 맞지 않거나 오프라인·자격증명이 없는 서버는 건너뜁니다. 스크립트 원문과 SHA-256, 사유, 서버별 종료 코드와 출력이 저장되며, **실패한 서버 다시 실행 / 전체 다시 실행**이 가능합니다.

### 자동 조치 (master, 점검 > 자동 조치)

취약으로 나온 서버·웹 항목을 보안가이드라인 v1.0 조치기준에 맞춰 바꿉니다. DBMS와 네트워크 장비는 지원하지 않습니다.

1. **미리보기**: 점검 결과에서 서버를 골라 **자동 조치…** 를 누릅니다. 서버는 바뀌지 않고, 바뀔 내용만 보여 줍니다.
2. **사용 여부 확인**: NFS 공유, SNMP 설정, FTP 폴더의 파일처럼 쓰고 있는 흔적이 있으면 근거와 함께 목록에 나옵니다. **사용 중**은 그대로 두고 **사용 안 함**만 조치합니다. 정하지 않은 항목도 그대로 둡니다. 흔적이 남지 않는 사용은 찾지 못하므로 바뀔 내용을 함께 확인하세요.
3. **적용**: 사유를 적고 실행합니다. 미리보기한 지 24시간이 지나면 다시 미리보기해야 합니다. 시험 서버 몇 대에 먼저 적용하세요. 끝나면 자동으로 다시 점검합니다.
4. **되돌리기**: 바꾸기 전 내용은 서버의 `/var/lib/scv-fix`(Windows는 `%ProgramData%\scv-fix`)에 있습니다. 같은 서버에 여러 번 적용했으면 나중 것부터 되돌립니다.

자동으로 바꾸면 위험한 항목은 **수동 조치 필요**로 남기고 이유를 적습니다. 조치 스크립트는 `manager/app/seed_fixes/`에 있습니다.

### 8. 웹 원격 쉘 (master)

대상 서버 목록에서 바로 접속합니다(xterm.js). 접속 전에 **사유**만 입력하면 되고, 모든 입출력이 기록되어 **로그 > 쉘 접속 로그**에서 세션을 재생할 수 있습니다. 차단 명령 패턴, 유휴·최대 시간 제한, 전체/서버별 쉘 끄기를 지원합니다.

### 9. 사용자와 계정

- **사용자 관리**(master): 계정 생성, 역할과 **담당 그룹 범위** 지정(비우면 전체), 잠금 해제, OTP 초기화, 삭제. 범위가 있는 사용자는 그 그룹의 서버만 보입니다.
- **회원가입 신청**: 로그인 화면에서 신청하면 master가 역할·담당 그룹을 정해 승인하거나 사유와 함께 거절합니다(메뉴에 대기 건수 배지).
- **장기 미접속 자동 비활성화**: 기본 90일. 마지막 남은 master는 제외됩니다.
- **내 계정**: 비밀번호 변경, OTP 등록, 화면 테마(기본 남색 / 화이트 / 다크, 사용자별 저장).

### 10. 로그 (master)

- **감사 로그**: 로그인, 설정·항목 변경, 서버 변경, 점검 실행, 담당자 판정, 쉘 접속·재생, 토큰 조회·재발급, 배포, 자동 조치와 사용 여부 결정, 외부 API 호출 등. 검색 규칙을 지원합니다.
- **쉘 접속 로그**: 세션별 사유, 기록, 재생.

### 11. 에이전트 관리 (설정 > 에이전트)

- **에이전트 설치** 탭(master·관리자): 설치 명령, 설치 패키지 다운로드, 설치 토큰 조회·재발급(master). 토큰을 재발급하면 패키지도 다시 받아야 합니다.
- **에이전트 업데이트** 탭(master): 매니저에 포함된 에이전트 버전 확인, 새 릴리스 업로드, 선택 서버에 배포. 에이전트는 Ed25519 서명을 검증한 뒤 스스로 교체·재시작하고 이전 바이너리를 `.old`로 보관합니다.
- **원격 에이전트 삭제**(master): 에이전트가 스스로 패키지·서비스·파일을 지우고 서버 목록에서도 삭제됩니다.

### 12. 외부 연동 API (설정 > API 토큰, master)

다른 시스템이 자산 IP별 최근 점검 결과 건수를 읽어 갈 수 있는 읽기 전용 API입니다. 토큰은 발급할 때 한 번만 보이고(DB에는 SHA-256만 저장), 토큰별로 호출 허용 IP 대역을 지정할 수 있습니다.

```sh
curl -k -H "Authorization: Bearer <토큰>" "https://your-server:8443/api/v1/assets/summary?ip=<자산IP>"
```

응답의 `status`는 `OK` / `NOT_FOUND` / `NOT_SCANNED`이고, `counts`는 `pass`(양호)·`manual`(수동점검)·`fail`(취약) 건수입니다(결과가 없으면 -1). 모든 호출은 감사 로그에 남습니다.

### 검색 규칙

대상 서버, 점검 결과, 감사 로그, 서버 선택기의 검색창에서 쓸 수 있습니다. 검색창 옆 `?`에도 도움말이 있습니다.

| 입력 | 뜻 |
| --- | --- |
| `web db` | 공백 = 그리고(AND) |
| `web\|db` | `\|` = 또는(OR) |
| `"web 01"` | 따옴표 = 구절 그대로 |
| `-test` | 빼기 = 제외 |

## 지원 대상

| 대상 | 방식 | 에이전트 빌드 |
| --- | --- | --- |
| RHEL/Rocky/CentOS 7+, Ubuntu | 에이전트 | 표준 (Go 1.24) |
| CentOS/RHEL/Oracle Linux 6 (커널 2.6.32) | 에이전트 | 레거시 (Go 1.23) |
| Windows Server 2016+ / Windows 10+ | 에이전트 | 표준 |
| Windows Server 2008 R2 / 2012 / 2012 R2 | 에이전트 | 레거시 (Go 1.20) |
| Windows Server 2008 (R2 아님) | WinRM 에이전트리스 | - |
| AIX, Solaris | SSH 에이전트리스 | - |
| Cisco IOS / IOS-XE | SSH(기본) / Telnet(대상별 허용) | - |
| Cisco NX-OS, Juniper Junos | 접속·버전 수집만 (팩을 추가하면 점검 가능) | - |

### 에이전트 설치 패키지

| 대상 OS | 패키지 | 설치 방법 | 서비스 등록 방식 |
| --- | --- | --- | --- |
| RHEL·Rocky·CentOS 7/8/9 | rpm | `rpm -ivh` | systemd 서비스 |
| CentOS·RHEL·Oracle Linux 6 | rpm (el6) | `rpm -ivh` | init 스크립트 서비스 |
| Ubuntu·Debian | deb | `dpkg -i` | systemd 서비스 |
| Windows (표준·레거시) | exe | 관리자 권한으로 실행 | Windows 서비스 |

- 파일 이름: `hs-agent-<버전>.x86_64.rpm`, `hs-agent-<버전>.el6.x86_64.rpm`, `hs-agent_<버전>_amd64.deb`, `hs-agent-setup.exe`
- 서비스 이름: Linux는 `hs-agent`, Windows는 `HsAgent`입니다. 모두 부팅할 때 자동으로 시작됩니다.
  - systemd 서비스: 7 버전 이후 Linux의 표준 방식입니다. `systemctl status hs-agent`로 상태를 봅니다.
  - init 스크립트 서비스: systemd가 없는 6 버전 계열의 예전 방식(`/etc/init.d/hs-agent`)입니다. `service hs-agent status`로 상태를 봅니다.
- Windows 무인 설치: `hs-agent-setup.exe setup`
- 삭제: `rpm -e hs-agent`, `apt purge hs-agent`, Windows는 `"C:\Program Files\HsAgent\hs-agent.exe" uninstall`

## 점검 팩

점검 기준은 **KISA 주요정보통신기반시설 기술적 취약점 분석·평가 가이드를 바탕으로 일부 항목을 수정한 점검 가이드**입니다.

기존 점검 스크립트(UNIX 서버 55항목, Windows 서버 54항목, 웹 서비스 UNIX/Windows 각 26항목)를 항목 단위로 분해해 **팩**으로 등록했습니다.

- 팩 = 공통부(prelude) + 어댑터 + 항목 본문들. 점검 때 서버당 하나의 스크립트로 조립해 한 번 실행합니다.
- 판정 방식: 스크립트가 직접 판정(`hdr`/`res` 등) 또는 매니저 규칙(정규식, 종료 코드, 숫자 비교, 수동).
- 팩의 OS 조건(정규식)으로 새 OS용 팩을 추가할 수 있습니다.
- 원본 스크립트(`seed/source/`)를 고친 뒤 팩을 다시 만들려면 `python seed/convert.py`를 실행합니다. 이미 운영 중이면 생성된 JSON을 **점검 항목 관리 > 팩 가져오기**로 올리세요.

컨테이너가 만든 파일은 호스트에 없는 UID/GID를 쓰는 것이 정상이라, 소유자 없는 파일 점검(UNIX-15)에서는 이름에 `docker`·`containerd`·`podman`이 들어간 폴더를 제외하고 제외한 폴더와 건수를 증적에 남깁니다. SUID(UNIX-23)와 world writable(UNIX-25)은 실제 컨테이너 데이터 폴더로 확인된 곳만 제외합니다.

Windows 서버 항목 번호는 보안가이드라인 v1.0의 WIN-01~WIN-54와 같습니다. 이전 번호로 저장된 결과는 매니저를 업데이트할 때 새 번호로 바뀝니다. 이미 내려받은 엑셀은 이전 번호 그대로입니다.

### 네트워크 장비 팩 (Cisco IOS / IOS-XE)

- 기준: KISA 주요정보통신기반시설 가이드(네트워크 장비 N-01~N-38)를 바탕으로 일부 수정한 NETWORK 점검 가이드, 항목 NW-01~NW-38(계정관리 5, 접근관리 6, 패치관리 1, 로그관리 4, 기능관리 22).
- 매니저가 장비에 접속해 페이징 해제(`terminal length 0`), 필요하면 `enable`, 항목별 `show` 명령을 실행합니다. **설정 변경 명령은 보내지 않습니다.**
- 판정은 내장 규칙(`ios.n01`~`ios.n38`)을 쓰며 `:` 뒤에 기준값을 줄 수 있습니다. 예: `ios.n07:10`(세션 종료 10분), `ios.n04:5`(로그인 실패 5회).
- 장비 환경에 따라 판단이 필요한 항목(NW-02, 12, 14, 17, 23, 30)은 **수동점검**으로 나옵니다. 장비가 명령을 거부하면 그 항목도 수동점검으로 표시됩니다.
- 다른 벤더를 추가하려면 `manager/app/collectors/netcli.py`의 `VENDORS`, `manager/app/engine/netrules/<벤더>.py` 규칙, 그 벤더용 팩을 만듭니다. 팩 JSON은 `python3 seed/build_network_pack.py`로 다시 생성합니다.

## 보안 설계

- **권한**: 메뉴에서 숨기는 것과 같은 기준으로 서버 API도 403으로 거부합니다. 담당 그룹 범위 밖의 서버는 보이지도 않습니다.
- **인증**: argon2 해시, 로그인 실패 잠금, 세션 만료, TOTP 2단계 인증(기본 전체 필수), 웹 접속 IP 대역 제한, 장기 미접속 자동 비활성화.
- **에이전트 통신**: 에이전트 → 매니저 아웃바운드 WSS, 매니저 인증서 SHA-256 고정, 명령마다 HMAC 서명 + 시각 검증 + 재전송 차단. 등록된 서버는 기본 승인 대기.
- **에이전트 업데이트**: 매니저가 Ed25519로 서명한 바이너리만 적용합니다.
- **자격증명**: SSH/WinRM 비밀값은 암호화 저장하고 API로 다시 돌려주지 않습니다. SSH 호스트키는 최초 접속 때 고정합니다.
- **웹 원격 쉘**: master만, 접속 전 사유 입력 후 60초 1회용 티켓 발급. 모든 입출력 기록, 차단 명령 패턴, 시간 제한.
- **감사 로그**: 로그인, 설정·항목 변경, 점검 실행, 담당자 판정, 쉘 접속, 토큰, 배포, 자동 조치, 외부 API 호출을 기록합니다.

### master 계정 비상 복구 (비밀번호·OTP 분실 시)

매니저 서버에 접속할 수 있는 사람만 실행할 수 있습니다. 실행할 때마다 새 임시 비밀번호를 만들고, OTP 등록을 해제하고, 잠금을 풀고, 기존 세션을 끊습니다. 실행 기록은 감사 로그에 `auth.master_recovery_cli`로 남습니다.

```sh
cd ~/SCV
docker compose -f deploy/docker-compose.yml exec manager svc-recover            # master 계정이 하나뿐이면 이름 생략
docker compose -f deploy/docker-compose.yml exec manager svc-recover <계정명>   # master 계정이 여럿이면 이름 지정
```

출력된 임시 비밀번호로 로그인하면 OTP 재등록 화면이 나오고, 이어서 비밀번호를 바꾸면 됩니다. 관리자·조회자 계정은 master가 **설정 > 사용자 관리**에서 OTP 초기화·잠금 해제를 합니다.

## 테스트 환경 (선택 사항)

실제 서버에 설치하기 전에 Windows PC(Docker Desktop, WSL2)에서 연습해 볼 수 있습니다.

| 대상 | 방법 |
| --- | --- |
| CentOS 7 / Rocky 8 / Rocky 9 / Ubuntu 22.04 | 컨테이너에 에이전트 자동 설치 (`deploy/testlab`) |
| 에이전트리스(SSH) 연습 | Ubuntu 컨테이너의 SSH 서버 (`<PC IP>:2222`, root / 비밀번호는 아래 참고) |
| Windows | 내 PC에 직접 에이전트 설치 |

```powershell
$env:HS_URL   = "https://your-server:8443"   # 웹 화면 [에이전트 설치]의 주소
$env:HS_TOKEN = "<설치 토큰>"                 # 같은 화면의 설치 토큰
docker compose -p lab -f deploy/testlab/docker-compose.yml up -d
```

SSH 연습 대상의 root 비밀번호는 처음 기동할 때 무작위로 만들어지며 `docker logs lab-ssh-target-1`(로그의 `[testlab] sshd 시작` 줄)로 확인합니다. 직접 정하려면 실행 전에 `$env:HS_LAB_SSH_PASSWORD = "<비밀번호>"`를 지정합니다.

1~2분 뒤 **대상 서버**에 `lab-centos7`, `lab-rocky8`, `lab-rocky9`, `lab-ubuntu22`가 승인 대기로 나타납니다. 일부만 띄우려면 끝에 서비스 이름을 붙입니다(예: `... up -d centos7 ubuntu22`).

매니저도 같은 PC에 올리는 경우에는 `deploy/docker-compose.yml`만으로 매니저를 띄우고(el7 파일은 쓰지 않음), 초기 설정의 매니저 접속 주소를 `https://<PC IP>:8443`로 넣은 뒤 테스트 랩을 같은 Docker 네트워크에 붙입니다.

```powershell
$env:HS_URL = "https://manager:8443"; $env:HS_TOKEN = "<설치 토큰>"
docker compose -p lab -f deploy/testlab/docker-compose.yml -f deploy/testlab/docker-compose.local.yml up -d
```

이때 SSH 대상은 IP 칸에 `ssh-target`, 포트 `22`를 넣습니다. 정리는 `docker compose -p lab -f deploy/testlab/docker-compose.yml down`입니다.

> 컨테이너는 실제 서버와 다릅니다. systemd·부팅 설정이 없고 커널을 공유하며 계정·PAM 설정도 최소 상태라, 서비스·커널 파라미터·계정 정책 관련 항목은 결과가 다르게 나옵니다. 설치·등록·점검 흐름 확인용으로만 쓰세요.

## 개발

```
agent/          Go 에이전트 (core + modules: sysinfo / exec / shell / update)
manager/app/    FastAPI 매니저 (API, 에이전트 허브, 점검 실행기, 판정 엔진, 엑셀, 웹 쉘)
manager/app/seed_packs/  기본 점검 팩
seed/           점검 스크립트 원본과 변환기
web/            웹 UI (React + Ant Design, ECharts, xterm.js)
deploy/         docker-compose, 테스트 랩
docs/           설계 문서, README 이미지
```

```sh
# 매니저 (SQLite로 실행)
cd manager && pip install -r requirements.txt && uvicorn app.main:app --port 8800
# 웹 (/api, /ws 는 8800으로 프록시)
cd web && npm install && npm run dev
# 매니저 테스트 (가상 Cisco 장비에 SSH/Telnet 점검 포함)
cd manager && pip install pytest && python -m pytest -q tests
# 에이전트
cd agent && go build ./cmd/hs-agent
./hs-agent enroll -url http://127.0.0.1:8800 -token <설치토큰> -config ./agent.json
./hs-agent run -config ./agent.json
```

## 변경 이력

- **다음 버전** — 서버·웹 취약 항목 자동 조치(미리보기·사용 여부 확인·적용·되돌리기), Windows 서버 항목 번호를 보안가이드라인 v1.0에 맞춤.
- **v0.1** — 첫 릴리스. 에이전트/에이전트리스/네트워크 장비 점검, 점검 팩 편집기, 담당자 판정, 엑셀 리포트, 대시보드, 예약 점검, 보안 설정 배포, 웹 원격 쉘, 감사 로그, OTP, 외부 연동 API.
