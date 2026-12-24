"""네트워크 장비(Cisco IOS/IOS-XE) 점검 팩 생성기.

기준: KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드 (NETWORK 점검) v1.0 (2026-02-11)
      NW-01 ~ NW-38 (항목 구성은 KISA 2026 주요정보통신기반시설 가이드 N-01~N-38 과 같음)
실행: python3 seed/build_network_pack.py  → manager/app/seed_packs/network-cisco-ios.json
판정은 매니저 내장 규칙(manager/app/engine/netrules/cisco_ios.py)이 한다.
"""
import json
from pathlib import Path

# 기본 팩 버전. 올리면 기존 설치에서도 사용자가 고치지 않은 항목은 새 내용으로 바뀐다 (seed.upgrade_seeded_packs)
SEED_VERSION = 3

RC = "show running-config"
IPINT = "show ip interface | include line protocol|Proxy ARP|ICMP redirects|ICMP unreachables|ICMP mask replies"

# (코드, 분류, 중요도, 제목, 명령들, 규칙, 판단 기준(양호/취약), 조치)
ITEMS = [
    ("NW-01", "계정관리", "상", "비밀번호 설정",
     [f"{RC} | include ^enable |^username |^ password |^aaa new-model", f"{RC} | section ^line (con|aux|vty)"], "ios.n01",
     "양호: 기본 비밀번호를 변경한 경우\n취약: 기본 비밀번호를 변경하지 않거나 비밀번호를 설정하지 않은 경우\n"
     "(콘솔·AUX·VTY 라인의 로그인 인증(login / login local / login authentication)도 확인. no login 또는 인증 없는 라인은 취약)",
     "enable secret <비밀번호>\nusername <계정> privilege 15 secret <비밀번호>\nline vty 0 4 / line con 0 / line aux 0\n login local\n"
     "기본 계정(cisco 등) 삭제: no username cisco"),
    ("NW-02", "계정관리", "상", "비밀번호 복잡성 설정",
     [f"{RC} | include ^security passwords|^aaa common-criteria|^ (min-length|upper-case|lower-case|numeric-count|special-case)|^enable |^username |^ password "],
     "ios.n02:8:10",
     "양호: 영대소문·숫자·특수문자 중 3가지 이상의 조합으로 8자리 이상 혹은 2개의 조합하여 10자리 이상으로 설정된 경우\n"
     "취약: 양호의 기준에 충족하지 않는 경우\n"
     "(평문·type 7 비밀번호는 직접 판정. 일방향 해시(type 5/8/9)는 장비에서 확인할 수 없어 aaa common-criteria 정책이 기준을 만족하면 양호, 아니면 수동점검. "
     "판정 식 인자: ios.n02:<3종 최소 길이>:<2종 최소 길이>)",
     "영대소문·숫자·특수문자 중 3가지 이상 조합 8자리 이상 또는 2가지 조합 10자리 이상으로 비밀번호 변경\n"
     "(IOS-XE) aaa common-criteria policy <이름> / min-length 8 / upper-case 1 / lower-case 1 / numeric-count 1 / special-case 1"),
    ("NW-03", "계정관리", "상", "암호화된 비밀번호 사용",
     [f"{RC} | include ^enable |^username |^ password "], "ios.n03",
     "양호: 비밀번호 암호화 설정을 적용한 경우\n취약: 비밀번호 암호화 설정을 적용하지 않은 경우\n"
     "(비밀번호가 설정된 계정(enable 포함)이 secret 으로 설정됐는지 확인. 평문(type 0) 라인 비밀번호도 취약)",
     "enable secret <비밀번호>\nusername <사용자 이름> secret <비밀번호>\n(라인 비밀번호) service password-encryption"),
    ("NW-04", "계정관리", "상", "계정 잠금 임계값 설정",
     [f"{RC} | include ^login block-for|^aaa local authentication attempts"], "ios.n04:5",
     "양호: 로그인 실패 임계값이 5회 이하의 값으로 설정된 경우\n취약: 로그인 실패 임계값이 설정되어 있지 않거나, 5회 초과의 값으로 설정된 경우",
     "login block-for <계정 잠금 시간> attempts <로그인 실패 횟수(5 이하)> within <로그인 실패 허용 시간 범위>"),
    ("NW-05", "계정관리", "중", "사용자·명령어별 권한 설정",
     [f"{RC} | include ^privilege |^username |^aaa authorization"], "ios.n05",
     "양호: 업무에 맞게 계정의 권한이 차등 부여된 경우\n취약: 업무에 맞게 계정의 권한이 차등 부여되지 않은 경우\n"
     "(connect, telnet, rlogin, show ip access-list, show logging 명령은 반드시 레벨 15. 한 명의 관리자가 관리하는 장비는 해당 없음)",
     "username <계정> privilege <1-15> secret <비밀번호>\nprivilege exec level 15 connect\nprivilege exec level 15 telnet\n"
     "privilege exec level 15 rlogin\nprivilege exec level 15 show ip access-list\nprivilege exec level 15 show logging"),
    ("NW-06", "접근관리", "상", "VTY 접근(ACL) 설정",
     [f"{RC} | section ^line vty"], "ios.n06",
     "양호: 가상 터미널(VTY) 접근을 제한하는 ACL을 설정한 경우\n취약: 가상 터미널(VTY) 접근을 제한하는 ACL을 설정하지 않은 경우",
     "access-list <ACL 번호> permit <IP주소>\naccess-list <ACL 번호> deny any log\nline vty 0 4\n access-class <ACL 번호> in"),
    ("NW-07", "접근관리", "상", "세션 종료 시간 설정",
     [f"{RC} | section ^line (con|aux|vty)"], "ios.n07:10",
     "양호: Session Timeout 시간을 10분 이하로 설정한 경우\n취약: Session Timeout 시간을 설정하지 않거나 10분 초과로 설정한 경우\n"
     "(콘솔·AUX·VTY 각 라인에 exec-timeout 이 명시돼 있어야 양호)",
     "line con 0 / line vty 0 4 / line aux 0\n exec-timeout 5 0"),
    ("NW-08", "접근관리", "중", "VTY 접속 시 안전한 프로토콜 사용",
     [f"{RC} | section ^line vty", f"{RC} | include ^ip ssh version", "show ip ssh | include SSH"], "ios.n08",
     "양호: 장비 정책에 VTY 접근 시 암호화 프로토콜(ssh) 이용한 접근만 허용하고 있는 경우\n"
     "취약: 장비 정책에 VTY 접근 시 평문 프로토콜(telnet) 이용한 접근을 허용하고 있는 경우\n"
     "(SSH 비활성화 또는 SSH 버전 1 허용(1.5 / 1.99)도 취약)",
     "ip domain-name <도메인명>\ncrypto key generate rsa (modulus 2048)\nip ssh version 2\nline vty 0 4\n transport input ssh"),
    ("NW-09", "접근관리", "중", "불필요한 보조 입출력 포트 사용 금지",
     [f"{RC} | section ^line aux"], "ios.n09",
     "양호: 사용하지 않는 보조(AUX) 포트의 접속을 차단한 경우\n취약: 사용하지 않는 보조(AUX) 포트의 접속을 차단하지 않은 경우\n"
     "(가이드 v1.0 판단기준 문구는 NW-08 내용으로 들어가 있어, 점검내용·설정방법(AUX 포트 차단) 기준으로 판정)",
     "line aux 0\n no password\n transport input none\n no exec\n exec-timeout 0 1"),
    ("NW-10", "접근관리", "중", "로그인 시 경고 메시지 설정",
     [f"{RC} | section ^banner"], "ios.n10",
     "양호: 로그온 시 접근에 대한 경고 메시지를 설정한 경우\n취약: 로그온 시 접근에 대한 경고 메시지를 설정하지 않거나 시스템 관련 정보가 노출되는 경우",
     "banner motd #\n<배너 문구> #\nbanner login # <배너 문구> #\nbanner exec # <배너 문구> #"),
    ("NW-11", "접근관리", "중", "원격로그 서버 사용",
     [f"{RC} | include ^logging "], "ios.n11",
     "양호: 별도의 로그 서버를 통해 로그를 관리하는 경우\n취약: 별도의 로그 서버가 없는 경우",
     "logging on\nlogging trap informational\nlogging <syslog 서버 IP>\nlogging facility local6\nlogging source-interface <인터페이스>"),
    ("NW-12", "패치관리", "상", "주기적 보안 패치 및 벤더 권고사항 적용",
     ["show version | include IOS|uptime|System image"], "ios.n12",
     "양호: 주기적으로 보안 패치 및 벤더 권고사항을 적용하는 경우\n취약: 주기적으로 보안 패치 및 벤더 권고사항을 적용하지 않는 경우\n"
     "(버전 수집 후 수동점검: 벤더 보안 권고와 비교)",
     "장비별 제공하는 최신 취약점 정보를 파악 후 최신 패치 및 업그레이드를 수행\n"
     "(Cisco Software Checker: https://sec.cloudapps.cisco.com/security/center/softwarechecker.x)"),
    ("NW-13", "로그관리", "중", "로깅 버퍼 크기 설정",
     ["show logging | include Buffer logging|Log Buffer", f"{RC} | include ^logging buffered|^no logging buffered"],
     "ios.n13:16000",
     "양호: 저장되는 로그 데이터보다 버퍼 용량이 큰 경우\n취약: 저장되는 로그 데이터보다 버퍼 용량이 작은 경우\n"
     "(기준값 16000 bytes - 가이드 설정 예시. 판정 식 인자로 변경 가능)",
     "logging on\nlogging buffered 16000\nlogging buffered informational"),
    ("NW-14", "로그관리", "중", "정책에 따른 로깅 설정",
     ["show logging | include logging:", f"{RC} | include ^logging |^no logging"], "ios.n14",
     "양호: 로그 기록 정책에 따라 로깅 설정이 되어 있는 경우\n취약: 로그 기록 정책 미수립 또는 로깅 설정이 미흡한 경우\n"
     "(로깅이 꺼져 있으면 취약, 그 외에는 기관 로그 기록 정책과 비교하는 수동점검)",
     "로그 기록 정책을 수립하고 정책에 따른 로깅 설정"),
    ("NW-15", "로그관리", "중", "NTP 및 시각 동기화 설정",
     [f"{RC} | include ^ntp |^sntp |^clock timezone", "show ntp status | include Clock is"], "ios.n15",
     "양호: NTP 서버를 통한 시스템 간 실시간 시간 동기화가 설정된 경우\n취약: NTP 서버와 연동되어 있지 않아 시스템 간 실시간 시간 동기화 설정이 되어있지 않은 경우",
     "ntp server <NTP 서버 IP>"),
    ("NW-16", "로그관리", "하", "Timestamp 로그 설정",
     [f"{RC} | include ^service timestamps|^no service timestamps"], "ios.n16",
     "양호: timestamp 로그 설정이 되어 있는 경우\n취약: timestamp 로그 설정이 되어 있지 않은 경우",
     "clock timezone KST 9\nservice timestamps log datetime msec localtime show-timezone"),
    ("NW-17", "기능관리", "상", "SNMP 서비스 확인",
     [f"{RC} | include ^snmp-server "], "ios.n17",
     "양호: 사용하지 않는 SNMP 서비스를 비활성화한 경우\n취약: 사용하지 않는 SNMP 서비스를 비활성화하지 않은 경우\n"
     "(SNMP 사용 중이면 실제 사용 여부를 확인하는 수동점검)",
     "no snmp-server"),
    ("NW-18", "기능관리", "상", "SNMP Community String 복잡성 확인",
     [f"{RC} | include ^snmp-server community "], "ios.n18",
     "양호: SNMP 서비스를 비활성화하거나 SNMP Community String을 복잡성 기준(영어 대·소문자, 숫자, 특수문자 중 3종류 이상을 조합하여 8자리 이상)에 맞게 설정한 경우\n"
     "취약: SNMP Community String을 기본 설정(public, private)으로 사용하고 있거나, 복잡성 기준에 맞지 않게 설정한 경우",
     "no snmp-server community public\nno snmp-server community private\nsnmp-server community <복잡한 Community String> RO <ACL 번호>"),
    ("NW-19", "기능관리", "상", "SNMP ACL 설정",
     [f"{RC} | include ^snmp-server (community|group|user|enable|host)"], "ios.n19",
     "양호: SNMP 서비스를 비활성화하거나 SNMP 접근을 제한하는 ACL을 설정한 경우\n취약: SNMP 접근을 제한하는 ACL을 설정하지 않은 경우",
     "access-list <ACL 번호> permit <IP주소>\naccess-list <ACL 번호> deny any log\nsnmp-server community <Community String> RO <ACL 번호>"),
    ("NW-20", "기능관리", "상", "SNMP Community 권한 설정",
     [f"{RC} | include ^snmp-server community "], "ios.n20",
     "양호: SNMP 커뮤니티 권한이 읽기 전용(RO)인 경우\n취약: SNMP 커뮤니티 권한이 불필요하게 읽기 쓰기(RW)인 경우",
     "no snmp-server community <String> RW\nsnmp-server community <String> RO"),
    ("NW-21", "기능관리", "상", "TFTP 서비스 차단",
     [f"{RC} | include tftp-server"], "ios.n21",
     "양호: TFTP 서비스를 차단한 경우\n취약: 네트워크 장비의 TFTP 서비스를 차단하지 않은 경우",
     "no tftp-server <파일>\n(가이드 표기: no service tftp. IOS 에서는 tftp-server 설정을 지워서 차단)"),
    ("NW-22", "기능관리", "상", "Spoofing 방지 필터링 적용",
     [f"{RC} | include ^access-list|^ip access-list|^ +(deny|permit)|^interface|ip access-group|ip verify unicast"], "ios.n22",
     "양호: 경계 라우터 또는 보안 장비에 스푸핑 방지 필터링을 적용한 경우\n취약: 경계 라우터 또는 보안 장비에 스푸핑 방지 필터링을 적용하지 않은 경우\n"
     "(사설·예약 대역(0/8, 10/8, 127/8, 169.254/16, 172.16/12, 192.0.2/24, 192.168/16, 224/4)을 차단하는 ACL 이 인터페이스에 in 으로 적용되거나 "
     "uRPF(ip verify unicast)가 있으면 양호. 앞단 보안 장비에서 차단하는 경우는 예외 처리)",
     "access-list <ACL 번호> deny ip 0.0.0.0 0.255.255.255 any\naccess-list <ACL 번호> deny ip 10.0.0.0 0.255.255.255 any\n"
     "access-list <ACL 번호> deny ip 127.0.0.0 0.255.255.255 any\naccess-list <ACL 번호> deny ip 169.254.0.0 0.0.255.255 any\n"
     "access-list <ACL 번호> deny ip 172.16.0.0 0.15.255.255 any\naccess-list <ACL 번호> deny ip 192.0.2.0 0.0.0.255 any\n"
     "access-list <ACL 번호> deny ip 192.168.0.0 0.0.255.255 any\naccess-list <ACL 번호> deny ip 224.0.0.0 15.255.255.255 any\n"
     "access-list <ACL 번호> permit ip any any\ninterface <SP 연결 인터페이스>\n ip access-group <ACL 번호> in"),
    ("NW-23", "기능관리", "상", "DDoS 공격 방어 설정 또는 DDoS 장비 사용",
     [f"{RC} | include ^ip tcp intercept|rate-limit|^ +police|ip verify unicast|^control-plane"], "ios.n23",
     "양호: 경계 라우터에서 DDoS 공격 방어 설정을 하거나 DDoS 대응 장비를 사용하는 경우\n취약: 경계 라우터에서 DDoS 공격 방어 설정을 하지 않거나 DDoS 대응 장비를 사용하지 않는 경우\n"
     "(라우터 설정이 없으면 DDoS 대응 장비 사용 여부를 확인하는 수동점검)",
     "ACL(스푸핑 방지 필터링 사전 적용), Rate limiting, TCP Intercept 등\nip tcp intercept list <ACL>\nip tcp intercept mode intercept"),
    ("NW-24", "기능관리", "상", "사용하지 않는 인터페이스 비활성화",
     ["show ip interface brief"], "ios.n24",
     "양호: 사용하지 않는 인터페이스가 비활성화된 경우\n취약: 사용하지 않는 인터페이스가 비활성화되지 않은 경우\n"
     "(상태가 down/down 인 인터페이스 = 연결 없이 켜져 있음 → 취약. 비활성화한 인터페이스는 administratively down)",
     "interface <인터페이스>\n shutdown"),
    ("NW-25", "기능관리", "중", "TCP Keepalive 서비스 설정",
     [f"{RC} | include ^service tcp-keepalives"], "ios.n25",
     "양호: TCP Keepalive 서비스를 설정한 경우\n취약: TCP Keepalive 서비스를 설정하지 않은 경우",
     "service tcp-keepalives-in\nservice tcp-keepalives-out"),
    ("NW-26", "기능관리", "중", "Finger 서비스 차단",
     [f"{RC} | include finger"], "ios.n26",
     "양호: Finger 서비스를 차단하는 경우\n취약: Finger 서비스를 차단하지 않는 경우",
     "no service finger (이전)\nno ip finger"),
    ("NW-27", "기능관리", "중", "웹 서비스 차단",
     [f"{RC} | include ^ip http|^no ip http"], "ios.n27",
     "양호: 불필요한 웹 서비스를 차단하거나 허용된 IP에서만 웹서비스 관리 페이지에 접속이 가능한 경우\n취약: 불필요한 웹 서비스를 차단하지 않은 경우\n"
     "(웹 서비스 사용 시 ip http access-class 로 접속 IP 제한 필요. exclude_webexec 미설정은 현황에 권고로 표시)",
     "no ip http server\nno ip http secure-server\n(사용 시) ip http access-class <ACL>\n"
     "ip http active-session-modules exclude_webexec\nip http secure-active-session-modules exclude_webexec"),
    ("NW-28", "기능관리", "중", "TCP/UDP small 서비스 차단",
     [f"{RC} | include small-servers"], "ios.n28",
     "양호: TCP/UDP Small 서비스가 제한된 경우\n취약: TCP/UDP Small 서비스가 제한되지 않은 경우",
     "no service tcp-small-servers\nno service udp-small-servers"),
    ("NW-29", "기능관리", "중", "Bootp 서비스 차단",
     [f"{RC} | include bootp"], "ios.n29",
     "양호: Bootp 서비스가 제한된 경우\n취약: Bootp 서비스가 제한되지 않은 경우",
     "no ip bootp server\n(DHCP 서비스는 유지하고 BOOTP만 차단) ip dhcp bootp ignore"),
    ("NW-30", "기능관리", "중", "CDP 서비스 차단",
     [f"{RC} | include cdp run|^lldp run"], "ios.n30",
     "양호: CDP 서비스를 차단하는 경우\n취약: CDP 서비스를 차단하지 않는 경우\n"
     "(CDP 를 차단했어도 LLDP 가 켜져 있으면 필요 여부를 확인하는 수동점검)",
     "no cdp run\n(인터페이스별) interface <이름> / no cdp enable\n(LLDP 불필요 시) no lldp run"),
    ("NW-31", "기능관리", "중", "Directed-broadcast 차단",
     [f"{RC} | include directed-broadcast"], "ios.n31",
     "양호: Directed Broadcasts를 차단하는 경우\n취약: Directed Broadcasts를 차단하지 않는 경우",
     "interface <인터페이스>\n no ip directed-broadcast"),
    ("NW-32", "기능관리", "중", "Source Routing 차단",
     [f"{RC} | include source-route"], "ios.n32",
     "양호: ip-source-route를 차단하는 경우\n취약: ip-source-route를 차단하지 않는 경우",
     "no ip source-route"),
    ("NW-33", "기능관리", "중", "Proxy ARP 차단",
     [IPINT, f"{RC} | include ^ip arp proxy"], "ios.n33",
     "양호: Proxy ARP를 차단하는 경우\n취약: Proxy ARP를 차단하지 않는 경우",
     "interface <인터페이스>\n no ip proxy-arp"),
    ("NW-34", "기능관리", "중", "ICMP unreachable, redirect 차단",
     [IPINT], "ios.n34",
     "양호: ICMP unreachable, ICMP redirect를 차단하는 경우\n취약: ICMP unreachable, ICMP redirect를 차단하지 않는 경우",
     "interface <인터페이스>\n no ip unreachables\n no ip redirects"),
    ("NW-35", "기능관리", "중", "identd 서비스 차단",
     [f"{RC} | include identd"], "ios.n35",
     "양호: identd 서비스를 차단하는 경우\n취약: identd 서비스를 차단하지 않는 경우",
     "no ip identd"),
    ("NW-36", "기능관리", "중", "Domain Lookup 차단",
     [f"{RC} | include domain.lookup"], "ios.n36",
     "양호: Domain Lookup을 차단하는 경우\n취약: Domain Lookup을 차단하지 않은 경우",
     "no ip domain lookup (또는 no ip domain-lookup)"),
    ("NW-37", "기능관리", "중", "Pad 차단",
     [f"{RC} | include service pad"], "ios.n37",
     "양호: PAD 서비스를 차단하는 경우\n취약: PAD 서비스를 차단하지 않은 경우",
     "no service pad"),
    ("NW-38", "기능관리", "중", "mask-reply 차단",
     [f"{RC} | include mask-reply", IPINT], "ios.n38",
     "양호: mask-reply를 차단하는 경우\n취약: mask-reply를 차단하지 않은 경우",
     "interface <인터페이스>\n no ip mask-reply"),
]

PRELUDE = """# 네트워크 장비 점검 팩 (Cisco IOS / IOS-XE)
# 기준: KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드 (NETWORK 점검) v1.0, NW-01 ~ NW-38
#
# 이 팩은 셸 스크립트가 아니라 장비에서 실행할 CLI 명령 목록입니다.
#  - 매니저가 SSH(또는 대상별로 허용한 Telnet)로 접속해 페이징 해제(terminal length 0)와
#    enable(특권 모드)을 자동으로 처리한 뒤, 각 항목의 명령을 한 줄씩 실행합니다.
#  - 같은 명령은 한 번만 실행합니다. 설정 변경 명령(configure 등)은 넣지 마세요.
#  - 여기(공통부)에 적은 명령은 항목보다 먼저 한 번 실행됩니다. '#' 으로 시작하는 줄은 주석.
#  - 판정: 항목의 판정 방식 builtin + 규칙 이름(ios.n01 ...). ':' 뒤는 기준값 (예: ios.n07:10)
#    직접 만든 항목은 regex_match / regex_not_match / manual 판정을 그대로 쓸 수 있습니다.
"""


def build() -> dict:
    items = []
    for code, cat, sev, title, cmds, rule, crit, fix in ITEMS:
        items.append({"kind": "check", "code": code, "category": cat, "severity": sev, "title": title,
                      "body": "\n".join(cmds), "judge_type": "builtin", "judge_expr": rule,
                      "description": crit, "remediation": "[Cisco IOS 조치 예]\n" + fix})
    return {"key": "network-cisco-ios", "name": "네트워크 장비 점검 (Cisco IOS/IOS-XE)",
            "description": "KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드(NETWORK 점검) v1.0 "
                           "NW-01~NW-38 기반. SSH/Telnet 으로 show 명령 수집 후 매니저가 판정",
            "seed_version": SEED_VERSION,
            "platform": "network", "shell": "cli", "encoding": "utf8", "os_match": "cisco_ios",
            "timeout": 600, "prelude": PRELUDE, "adapter": "", "subroutines": "", "variables": {}, "items": items}


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[1] / "manager/app/seed_packs/network-cisco-ios.json"
    out.write_text(json.dumps(build(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(out, len(ITEMS), "items")
