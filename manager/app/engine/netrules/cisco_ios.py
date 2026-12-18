"""Cisco IOS / IOS-XE 판정 규칙 (KISA 주요정보통신기반시설 가이드 기반 수정 점검 가이드 NETWORK 점검 v1.0, NW-01 ~ NW-38).

각 규칙: (text, secs, args) -> (상태, 현황)
  text : 항목이 실행한 모든 명령 출력의 합
  secs : {명령: 출력}
  args : judge_expr 의 ':' 뒤 인자 (예: ios.n07:10 → ["10"])
상태: PASS(양호) / MANUAL(수동점검) / FAIL(취약) / NA
"""
from __future__ import annotations

import re

PASS, FAIL, MANUAL, NA = "PASS", "FAIL", "MANUAL", "NA"

# ------------------------------------------------------------------ 공통 도우미
_XLAT = "dsfd;kfoA,.iyewrkldJKDHSUBsgvca69834ncxv9873254k;fg87"
DEFAULT_PASSWORDS = {"cisco", "cisco123", "admin", "admin123", "password", "pass", "1234", "12345", "123456",
                     "12345678", "default", "router", "switch", "enable", "secret", "sanfran", "class", "manager",
                     "public", "private", "test", "guest", "root", "juniper123", "changeme"}


def decode7(h: str) -> str | None:
    """Cisco type 7 (가역 암호) 복호화. 형식이 아니면 None."""
    try:
        seed = int(h[:2])
        raw = bytes.fromhex(h[2:])
        return "".join(chr(b ^ ord(_XLAT[(seed + i) % len(_XLAT)])) for i, b in enumerate(raw))
    except (ValueError, IndexError):
        return None


def mask(s: str) -> str:
    return (s[0] + "*" * (len(s) - 1)) if len(s) > 3 else "*" * len(s)


def char_classes(pw: str) -> int:
    return sum(bool(re.search(rx, pw)) for rx in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^A-Za-z0-9]"))


def complexity_ok(pw: str, min_len: int = 8) -> bool:
    return len(pw) >= min_len and char_classes(pw) >= 3


def guide_pw_ok(pw: str, min3: int = 8, min2: int = 10) -> bool:
    """가이드 NW-02: 3종 이상 조합 8자리 이상, 또는 2종 조합 10자리 이상."""
    c = char_classes(pw)
    return (c >= 3 and len(pw) >= min3) or (c >= 2 and len(pw) >= min2)


def lines(text: str, rx: str) -> list[str]:
    r = re.compile(rx)
    return [ln.rstrip() for ln in text.split("\n") if r.search(ln)]


def has(text: str, rx: str) -> bool:
    return re.search(rx, text, re.M) is not None


def blocks(text: str, head_rx: str) -> list[tuple[str, list[str]]]:
    """'line vty 0 4' 같은 상위 줄과 들여쓴 하위 줄 묶음."""
    out: list[tuple[str, list[str]]] = []
    cur = None
    for ln in text.split("\n"):
        if not ln.strip() or ln.strip() == "!":
            continue
        if not ln.startswith(" "):
            cur = (ln.strip(), []) if re.match(head_rx, ln.strip()) else None
            if cur:
                out.append(cur)
        elif cur is not None:
            cur[1].append(ln.strip())
    return out


def secrets(text: str) -> list[tuple[str, str, str | None]]:
    """(위치, 저장 형식, 평문 또는 None) 목록. 평문은 type 0 이나 type 7 을 복호화한 값."""
    out = []
    for ln in text.split("\n"):
        s = ln.strip()
        m = (re.match(r"^enable (secret|password)(?: level \d+)?(?: (\d+))? (\S+)", s)
             or re.match(r"^username (\S+).*?\b(secret|password)(?: (\d+))? (\S+)", s)
             or re.match(r"^(password)(?: (\d+))? (\S+)", s))
        if not m:
            continue
        if s.startswith("enable"):
            where, kind, typ, val = "enable " + m.group(1), m.group(1), m.group(2), m.group(3)
        elif s.startswith("username"):
            where, kind, typ, val = f"username {m.group(1)}", m.group(2), m.group(3), m.group(4)
        else:
            where, kind, typ, val = "line password", "password", m.group(2), m.group(3)
        typ = typ or ("0" if kind == "password" else "5")
        plain = val if typ == "0" else (decode7(val) if typ == "7" else None)
        out.append((where, typ, plain))
    return list(dict.fromkeys(out))  # 같은 줄이 여러 명령 출력에 나와도 한 번만


def _num(args: list[str], i: int, default: int) -> int:
    try:
        return int(args[i])
    except (IndexError, ValueError):
        return default


# ------------------------------------------------------------------ 1. 계정 관리
def _lines_without_login(text: str) -> list[str]:
    """콘솔·AUX·VTY 중 인증 없이 들어올 수 있는 라인 (no login, 또는 login 설정이 없는 라인)."""
    bad = []
    aaa = has(text, r"^aaa new-model")
    for h, body in blocks(text, r"^line (con|aux|vty)"):
        if "no login" in body:
            bad.append(f"{h}(no login)")
            continue
        if aaa or any(b == "login" or b.startswith("login ") for b in body):
            continue
        if "no exec" in body or "transport input none" in body:
            continue  # 접속 자체를 막은 라인
        bad.append(f"{h}(login 미설정)")
    return bad


def n01(text, secs, args):
    s = secrets(text)
    if not s:
        return FAIL, "enable·사용자·라인 비밀번호가 설정되어 있지 않음"
    weak = [f"{w}({mask(p)})" for w, t, p in s if p is not None and p.lower() in DEFAULT_PASSWORDS]
    if any(w.startswith("username cisco") for w, _, _ in s):
        weak.append("기본 계정 cisco 존재")
    if weak:
        return FAIL, "기본(추측 가능) 비밀번호 사용: " + ", ".join(weak)
    noauth = _lines_without_login(text)
    if noauth:
        return FAIL, "로그인 인증 없이 접속 가능한 라인: " + ", ".join(noauth)
    hashed = sum(1 for _, _, p in s if p is None)
    return PASS, (f"비밀번호 {len(s)}건 설정, 기본 비밀번호 미사용, 라인 로그인 인증 설정"
                  + (f" (일방향 해시 {hashed}건은 기본값 여부를 장비에서 확인 불가)" if hashed else ""))


def _cc_policy(text: str, min3: int) -> str | None:
    """aaa common-criteria 정책이 3종 이상·최소 길이 기준을 강제하면 그 설명."""
    if not has(text, r"^aaa common-criteria policy"):
        return None
    m = re.search(r"^\s*min-length (\d+)", text, re.M)
    kinds = sum(has(text, rf"^\s*{k} [1-9]") for k in ("upper-case", "lower-case", "numeric-count", "special-case"))
    if m and int(m.group(1)) >= min3 and kinds >= 3:
        return f"aaa common-criteria 정책(min-length {m.group(1)}, 문자 종류 {kinds}종 필수)"
    return None


def n02(text, secs, args):
    min3, min2 = _num(args, 0, 8), _num(args, 1, 10)
    rule = f"3종 이상 {min3}자 이상 또는 2종 {min2}자 이상"
    s = secrets(text)
    if not s:
        return FAIL, "비밀번호가 설정되어 있지 않음"
    weak = [f"{w}(길이 {len(p)}, {char_classes(p)}종)" for w, t, p in s if p is not None and not guide_pw_ok(p, min3, min2)]
    if weak:
        return FAIL, f"복잡성 기준({rule}) 미달 비밀번호: " + ", ".join(weak)
    hashed = [w for w, _, p in s if p is None]
    if not hashed:
        return PASS, f"비밀번호 {len(s)}건 모두 복잡성 기준({rule}) 충족"
    pol = _cc_policy(text, min3)
    if pol:
        return PASS, f"{pol} 적용 - 일방향 해시 {len(hashed)}건도 정책으로 기준 충족"
    return MANUAL, (f"일방향 해시로 저장된 비밀번호 {len(hashed)}건({', '.join(hashed)})은 장비에서 복잡성 확인 불가 - "
                    f"관리자에게 기준({rule}) 충족 여부 확인")


def n03(text, secs, args):
    prob = []
    if has(text, r"^enable password") and not has(text, r"^enable secret"):
        prob.append("enable secret 대신 enable password 사용")
    users = [ln.split()[1] for ln in lines(text, r"^username \S+ .*\bpassword\b")]
    if users:
        prob.append("secret 대신 password 사용 계정: " + ", ".join(users))
    plain = [w for w, t, p in secrets(text) if t == "0"]
    if plain:
        prob.append("평문 저장: " + ", ".join(plain))
    return (FAIL, "; ".join(prob)) if prob else (PASS, "enable·사용자 계정 비밀번호를 secret(암호화)으로 설정")


def n04(text, secs, args):
    limit = _num(args, 0, 5)
    found = []
    m = re.search(r"^login block-for (\d+) attempts (\d+) within (\d+)", text, re.M)
    if m:
        found.append(("login block-for", int(m.group(2)), f"{m.group(2)}회 실패 시 {m.group(1)}초 차단"))
    m = re.search(r"^aaa local authentication attempts max-fail (\d+)", text, re.M)
    if m:
        found.append(("aaa local authentication attempts max-fail", int(m.group(1)), f"{m.group(1)}회 실패 시 계정 잠금"))
    if not found:
        return FAIL, "로그인 실패 임계값(login block-for / aaa local authentication attempts) 미설정"
    ok = [d for _, n, d in found if n <= limit]
    return (PASS, "; ".join(ok)) if ok else (FAIL, f"임계값이 {limit}회 초과: " + "; ".join(d for _, _, d in found))


LEVEL15_CMDS = (("connect", r"connect"), ("telnet", r"telnet"), ("rlogin", r"rlogin"),
                ("show ip access-list", r"show ip access-lists?"), ("show logging", r"show logging"))


def n05(text, secs, args):
    if has(text, r"^aaa authorization commands"):
        return PASS, "AAA 명령어 권한 부여(aaa authorization commands) 사용 - 명령어별 권한은 인증 서버에서 관리"
    users = {}
    for ln in lines(text, r"^username \S+"):
        m = re.search(r"privilege (\d+)", ln)
        users[ln.split()[1]] = int(m.group(1)) if m else 1
    privs = lines(text, r"^privilege ")
    if len(users) <= 1 and not privs:
        return NA, f"로컬 계정 {len(users)}개 - 한 명의 관리자가 관리하는 장비는 해당 없음"
    prob = []
    if len(set(users.values())) <= 1:
        prob.append("모든 계정이 같은 권한 수준: " + ", ".join(f"{u}={p}" for u, p in users.items()))
    miss = [c for c, rx in LEVEL15_CMDS if not has(text, rf"^privilege exec (all )?level 15 {rx}\s*$")]
    if miss:
        prob.append("레벨 15 미지정 명령: " + ", ".join(miss))
    if prob:
        return FAIL, "; ".join(prob)
    return PASS, ("계정별 권한: " + ", ".join(f"{u}={p}" for u, p in users.items())
                  + " / connect·telnet·rlogin·show ip access-list·show logging 레벨 15")


# ------------------------------------------------------------------ 2. 접근 관리
def _vty(text):
    return blocks(text, r"^line vty")


def n06(text, secs, args):
    v = _vty(text)
    if not v:
        return MANUAL, "line vty 설정을 찾지 못함"
    miss = [h for h, body in v if not any(re.match(r"^(ipv6 )?access-class \S+ in", b) for b in body)
            and "transport input none" not in body]
    if miss:
        return FAIL, "접근 제한 ACL(access-class) 미적용: " + ", ".join(miss)
    acls = sorted({b.split()[1] if not b.startswith("ipv6") else b.split()[2] for _, body in v for b in body
                   if "access-class" in b})
    return PASS, "모든 VTY 에 access-class 적용: " + ", ".join(acls)


def n07(text, secs, args):
    limit = _num(args, 0, 10)
    strict = "default10" not in args  # 가이드: 미설정이면 취약. default10 인자를 주면 IOS 기본값(10분)을 인정
    bad, info = [], []
    for h, body in blocks(text, r"^line (con|vty|aux)"):
        t = next((b for b in body if b.startswith("exec-timeout") or b == "no exec-timeout"), None)
        if t is None:
            if strict:
                bad.append(f"{h}: 미설정")
            else:
                info.append(f"{h}: 기본값 10분")
            continue
        if t == "no exec-timeout":
            bad.append(f"{h}: 무제한")
            continue
        p = t.split()
        mins = int(p[1]) + (int(p[2]) / 60 if len(p) > 2 else 0)
        if mins == 0 or mins > limit:
            bad.append(f"{h}: {'무제한(0 0)' if mins == 0 else t}")
        else:
            info.append(f"{h}: {t}")
    if bad:
        return FAIL, f"세션 종료 시간 {limit}분 초과·미설정: " + ", ".join(bad)
    if not info:
        return MANUAL, "line 설정을 찾지 못함"
    return PASS, ", ".join(info)


def n08(text, secs, args):
    v = _vty(text)
    if not v:
        return MANUAL, "line vty 설정을 찾지 못함"
    bad = []
    for h, body in v:
        t = next((b for b in body if b.startswith("transport input")), None)
        if t is None:
            bad.append(f"{h}: transport input 미지정(버전에 따라 telnet 허용)")
        elif t not in ("transport input ssh", "transport input none"):
            bad.append(f"{h}: {t}")
    if re.search(r"SSH has not been enabled|SSH Disabled", text):
        bad.append("SSH 비활성화")
    m = re.search(r"SSH (?:Enabled|Disabled) - version ([\d.]+)", text)
    if m and m.group(1) in ("1.5", "1.99") and not has(text, r"^ip ssh version 2"):
        bad.append(f"SSH 버전 1 허용(version {m.group(1)}) - ip ssh version 2 필요")
    if bad:
        return FAIL, "VTY 안전한 프로토콜 미적용: " + ", ".join(bad)
    return PASS, "모든 VTY 가 SSH 만 허용 (transport input ssh)" + (f", SSH version {m.group(1)}" if m else "")


def n09(text, secs, args):
    aux = blocks(text, r"^line aux")
    if not aux:
        return PASS, "AUX 포트 없음"
    bad = [h for h, body in aux if not ("no exec" in body or "transport input none" in body)]
    if bad:
        return FAIL, "AUX 포트 사용 제한(no exec / transport input none) 미설정: " + ", ".join(bad)
    return PASS, "AUX 포트 사용 제한 설정"


def n10(text, secs, args):
    kinds = sorted(set(re.findall(r"^banner (motd|login|exec|incoming)", text, re.M)))
    if not kinds:
        return FAIL, "로그온 경고 메시지(banner motd/login) 미설정"
    leak = re.findall(r"\$\((hostname|domain)\)|\bIOS\b|[Vv]ersion \d", text)
    if leak:
        return FAIL, f"배너에 시스템 정보 노출 가능: {', '.join(sorted(set(leak)))}"
    return PASS, "배너 설정: " + ", ".join(kinds)


def n11(text, secs, args):
    hosts = [ln.split()[-1] for ln in lines(text, r"^logging (host )?(\S+ )*\d+\.\d+\.\d+\.\d+$|^logging host ")]
    if not hosts:
        return FAIL, "원격 로그 서버(logging host) 미설정"
    return PASS, "원격 로그 서버: " + ", ".join(hosts)


# ------------------------------------------------------------------ 3. 패치 관리
def n12(text, secs, args):
    m = re.search(r"(Cisco IOS[^\n]*?Version [^\s,]+[^\n]*)", text)
    ver = m.group(1).strip() if m else "버전 정보 확인 불가"
    up = re.search(r"uptime is ([^\n]+)", text)
    return MANUAL, (f"{ver}" + (f" / 가동 시간 {up.group(1).strip()}" if up else "")
                    + " - Cisco PSIRT 보안 권고와 비교해 패치 적용 여부 확인")


# ------------------------------------------------------------------ 4. 로그 관리
def n13(text, secs, args):
    need = _num(args, 0, 16000)
    if re.search(r"Buffer logging:\s+disabled", text) or has(text, r"^no logging buffered"):
        return FAIL, "버퍼 로깅 비활성화"
    m = re.search(r"Log Buffer \((\d+) bytes\)", text) or re.search(r"^logging buffered (\d+)", text, re.M)
    if not m:
        return MANUAL, "버퍼 크기를 확인하지 못함"
    size = int(m.group(1))
    return (PASS if size >= need else FAIL), f"로깅 버퍼 {size} bytes (기준 {need} 이상)"


def n14(text, secs, args):
    if re.search(r"Syslog logging:\s+disabled", text) or has(text, r"^no logging on"):
        return FAIL, "로깅 비활성화(no logging on)"
    lv = {k: v.strip() for k, v in re.findall(r"^\s*(Console|Monitor|Buffer|Trap) logging:\s*([^,\n]+)", text, re.M)}
    if lv and all("disabled" in v for v in lv.values()):
        return FAIL, "모든 로깅 대상이 비활성화"
    return MANUAL, ("로깅 설정: " + ", ".join(f"{k} {v}" for k, v in lv.items())
                    + " - 기관 로그 기록 정책과 일치하는지 확인")


def n15(text, secs, args):
    srv = [ln.strip() for ln in lines(text, r"^(ntp (server|peer)|sntp server)")]
    if not srv:
        return FAIL, "NTP 서버 미설정"
    if re.search(r"Clock is unsynchronized", text):
        return MANUAL, f"NTP 설정({', '.join(srv)})은 있으나 현재 동기화 안 됨 - 서버 연결 확인"
    return PASS, "NTP: " + ", ".join(srv)


def n16(text, secs, args):
    if has(text, r"^service timestamps log (datetime|uptime)"):
        return PASS, lines(text, r"^service timestamps log")[0]
    return FAIL, "service timestamps log 미설정"


# ------------------------------------------------------------------ 5. 기능 관리 - SNMP
def _communities(text):
    out = []
    for ln in lines(text, r"^snmp-server community "):
        p = ln.split()[2:]
        if not p:
            continue
        name = p[0]
        rest = p[1:]
        if name == "7" and rest:  # 일부 버전은 type 7 로 표시
            name = decode7(rest[0]) or rest[0]
            rest = rest[1:]
        if rest and rest[0] == "view":
            rest = rest[2:]
        perm = next((r.upper() for r in rest if r.upper() in ("RO", "RW")), "RO")
        acl = next((r for r in rest if r.upper() not in ("RO", "RW", "IPV6")), None)
        out.append({"name": name, "perm": perm, "acl": acl})
    return out


def _snmp_on(text):
    return has(text, r"^snmp-server (community|user|group|host|enable)")


def n17(text, secs, args):
    if not _snmp_on(text):
        return PASS, "SNMP 비활성화"
    v3 = has(text, r"^snmp-server group \S+ v3")
    return MANUAL, (f"SNMP 사용 중 (커뮤니티 {len(_communities(text))}개{', v3 사용' if v3 else ''})"
                    " - 실제 사용(NMS 연동) 여부 확인, 미사용 시 no snmp-server")


def n18(text, secs, args):
    cs = _communities(text)
    if not cs:
        return PASS, "SNMP 커뮤니티 미사용 (비활성화 또는 v3 만 사용)"
    bad = [mask(c["name"]) + ("(기본값)" if c["name"].lower() in ("public", "private") else "(복잡성 미달)")
           for c in cs if c["name"].lower() in ("public", "private") or not complexity_ok(c["name"])]
    if bad:
        return FAIL, "Community String 취약: " + ", ".join(bad)
    return PASS, f"Community String {len(cs)}개 복잡성 충족"


def n19(text, secs, args):
    if not _snmp_on(text):
        return PASS, "SNMP 비활성화"
    cs = _communities(text)
    miss = [mask(c["name"]) for c in cs if not c["acl"]]
    gmiss = [ln.split()[2] for ln in lines(text, r"^snmp-server group \S+ v3") if " access " not in ln]
    if miss or gmiss:
        return FAIL, "SNMP ACL 미적용: " + ", ".join(miss + [f"group {g}" for g in gmiss])
    return PASS, "SNMP 접근 ACL 적용: " + ", ".join(sorted({c["acl"] for c in cs if c["acl"]})) if cs else "v3 그룹 ACL 적용"


def n20(text, secs, args):
    cs = _communities(text)
    if not cs:
        return PASS, "SNMP 커뮤니티 미사용"
    rw = [mask(c["name"]) for c in cs if c["perm"] == "RW"]
    if rw:
        return FAIL, "RW 권한 커뮤니티: " + ", ".join(rw)
    return PASS, "모든 커뮤니티가 읽기 전용(RO)"


# ------------------------------------------------------------------ 5. 기능 관리 - 서비스
def _enabled_line(text, rx):
    """'no' 로 시작하지 않는, 기능을 켜는 설정 줄."""
    return [ln.strip() for ln in text.split("\n") if re.search(rx, ln.strip()) and not ln.strip().startswith("no ")]


def n21(text, secs, args):
    on = _enabled_line(text, r"^tftp-server ")
    return (FAIL, "TFTP 서버 사용: " + ", ".join(on)) if on else (PASS, "TFTP 서버 미사용")


BOGONS = ("0.0.0.0", "10.0.0.0", "127.0.0.0", "169.254.0.0", "172.16.0.0", "192.0.2.0", "192.168.0.0", "224.0.0.0")
BOGON_CORE = ("10.0.0.0", "127.0.0.0", "172.16.0.0", "192.168.0.0")
_IP = r"\d+\.\d+\.\d+\.\d+"


def _bogon_acls(text: str) -> dict[str, set[str]]:
    """ACL 이름/번호 → 그 ACL 이 차단(deny)하는 가이드 사설·예약 대역."""
    acls: dict[str, set[str]] = {}
    cur = None
    for ln in text.split("\n"):
        s = ln.strip()
        m = re.match(r"^access-list (\S+) deny\s+(.*)", s) if not ln.startswith(" ") else None
        if not ln.startswith(" "):
            h = re.match(r"^ip access-list (?:standard|extended) (\S+)", s)
            cur = h.group(1) if h else None
            if m:
                ip = re.search(_IP, m.group(2))
                if ip and ip.group(0) in BOGONS:
                    acls.setdefault(m.group(1), set()).add(ip.group(0))
            continue
        if cur and re.match(r"^(\d+ )?deny\b", s):
            ip = re.search(_IP, s)
            if ip and ip.group(0) in BOGONS:
                acls.setdefault(cur, set()).add(ip.group(0))
    return acls


def n22(text, secs, args):
    urpf = sorted({h for h, body in blocks(text, r"^interface ") if any("ip verify unicast" in b for b in body)})
    if urpf:
        return PASS, "uRPF(ip verify unicast) 적용 인터페이스: " + ", ".join(urpf[:20])
    acls = _bogon_acls(text)
    applied = {}
    for h, body in blocks(text, r"^interface "):
        for b in body:
            m = re.match(r"^ip access-group (\S+) in", b)
            if m and m.group(1) in acls:
                applied.setdefault(m.group(1), []).append(h.split(None, 1)[1] if " " in h else h)
    good = {a: ifs for a, ifs in applied.items() if set(BOGON_CORE) <= acls[a]}
    if good:
        a, ifs = next(iter(good.items()))
        miss = [b for b in BOGONS if b not in acls[a]]
        return PASS, (f"스푸핑 방지 ACL {a} 를 {', '.join(ifs)} 에 in 으로 적용"
                      + (f" (가이드 대역 중 미차단: {', '.join(miss)})" if miss else ""))
    if acls:
        return FAIL, ("사설·예약 대역 차단 ACL(" + ", ".join(f"{a}:{len(v)}개 대역" for a, v in acls.items())
                      + ")이 인터페이스에 in 으로 적용되지 않았거나 10/8·127/8·172.16/12·192.168/16 중 빠진 대역이 있음")
    return FAIL, ("스푸핑 방지 필터링(사설·예약 대역 차단 ACL, uRPF) 미적용 - "
                  "경계 라우터가 아니거나 앞단 보안 장비에서 차단하면 예외 처리")


def n23(text, secs, args):
    found = sorted({k for k, rx in (("TCP Intercept", r"^ip tcp intercept"), ("rate-limit", r"\brate-limit\b"),
                                    ("QoS police", r"^\s*police\b"), ("uRPF", r"ip verify unicast"),
                                    ("CoPP", r"^control-plane"))
                    if re.search(rx, text, re.M)})
    if found:
        return PASS, "DDoS 방어 설정: " + ", ".join(found)
    return MANUAL, "라우터 DDoS 방어 설정 없음 - 경계 라우터가 아니거나 별도 DDoS 대응 장비를 쓰면 양호"


def n24(text, secs, args):
    bad = []
    for ln in text.split("\n"):
        p = ln.split()
        if len(p) >= 6 and p[0] != "Interface" and re.match(r"^(up|down)$", p[-1]):
            status = " ".join(p[4:-1])
            if status == "down":
                bad.append(p[0])
    if bad:
        return FAIL, f"연결 없이 활성화된(shutdown 안 된) 인터페이스 {len(bad)}개: " + ", ".join(bad[:30]) + (
            " ..." if len(bad) > 30 else "")
    return PASS, "사용하지 않는 인터페이스는 모두 비활성화(administratively down)"


def n25(text, secs, args):
    have = {d for d in ("in", "out") if has(text, rf"^service tcp-keepalives-{d}")}
    if have == {"in", "out"}:
        return PASS, "service tcp-keepalives-in / -out 설정"
    return FAIL, "미설정: " + ", ".join(f"service tcp-keepalives-{d}" for d in ("in", "out") if d not in have)


def _off_by_default(rx, label):
    def f(text, secs, args):
        on = _enabled_line(text, rx)
        return (FAIL, f"{label} 사용: " + ", ".join(on)) if on else (PASS, f"{label} 차단")
    return f


def _on_by_default(rx_off, label, need):
    def f(text, secs, args):
        if has(text, rx_off):
            return PASS, f"{label} 차단 ({lines(text, rx_off)[0].strip()})"
        return FAIL, f"{label} 차단 설정 없음 (기본값 사용 중) - {need}"
    return f


def n27(text, secs, args):
    on = _enabled_line(text, r"^ip http (secure-)?server$")
    if not on:
        return PASS, "웹 관리 서비스(ip http server / secure-server) 차단"
    if has(text, r"^ip http access-class"):
        note = "" if has(text, r"active-session-modules exclude_webexec") else \
            " - 권고: ip http (secure-)active-session-modules exclude_webexec"
        return PASS, f"웹 서비스 사용({', '.join(on)}) + 접근 제한({lines(text, r'^ip http access-class')[0]}){note}"
    return FAIL, "웹 서비스 사용 중, 접근 제한(ip http access-class) 없음: " + ", ".join(on)


def n30(text, secs, args):
    if not has(text, r"^no cdp run|CDP is not enabled"):
        return FAIL, "CDP 서비스 차단 설정 없음 (기본값 사용 중) - no cdp run 필요"
    if _enabled_line(text, r"^lldp run"):
        return MANUAL, "CDP 차단(no cdp run). LLDP 사용 중(lldp run) - 불필요하면 no lldp run"
    return PASS, "CDP 서비스 차단 (no cdp run)"


def _per_interface(text, rx_bad, label):
    bad, cur = [], None
    for ln in text.split("\n"):
        m = re.match(r"^(\S+) is .*line protocol is", ln)
        if m:
            cur = m.group(1)
        elif cur and re.search(rx_bad, ln):
            bad.append(cur)
    return sorted(set(bad))


def n33(text, secs, args):
    if has(text, r"^ip arp proxy disable"):
        return PASS, "전역 Proxy ARP 차단 (ip arp proxy disable)"
    bad = _per_interface(text, r"Proxy ARP is enabled", "Proxy ARP")
    if bad:
        return FAIL, f"Proxy ARP 사용 인터페이스 {len(bad)}개: " + ", ".join(bad[:30])
    return PASS, "모든 IP 인터페이스 Proxy ARP 차단"


def n34(text, secs, args):
    red = _per_interface(text, r"ICMP redirects are always sent", "")
    unr = _per_interface(text, r"ICMP unreachables are always sent", "")
    if red or unr:
        return FAIL, "; ".join(x for x in (
            f"ICMP redirect 허용 {len(red)}개: {', '.join(red[:20])}" if red else "",
            f"ICMP unreachable 허용 {len(unr)}개: {', '.join(unr[:20])}" if unr else "") if x)
    return PASS, "모든 IP 인터페이스 ICMP unreachable / redirect 차단"


def n38(text, secs, args):
    on = _enabled_line(text, r"^ip mask-reply")
    bad = _per_interface(text, r"ICMP mask replies are always sent", "")
    if on or bad:
        return FAIL, "ICMP mask-reply 허용: " + ", ".join(bad or on)
    return PASS, "mask-reply 차단"


RULES = {
    "n01": n01, "n02": n02, "n03": n03, "n04": n04, "n05": n05,
    "n06": n06, "n07": n07, "n08": n08, "n09": n09, "n10": n10, "n11": n11,
    "n12": n12,
    "n13": n13, "n14": n14, "n15": n15, "n16": n16,
    "n17": n17, "n18": n18, "n19": n19, "n20": n20,
    "n21": n21, "n22": n22, "n23": n23, "n24": n24, "n25": n25,
    "n26": _off_by_default(r"^(ip finger|service finger)", "Finger 서비스"),
    "n27": n27,
    "n28": _off_by_default(r"^service (tcp|udp)-small-servers", "TCP/UDP small 서비스"),
    "n29": _on_by_default(r"^(no ip bootp server|ip dhcp bootp ignore)", "BOOTP 서비스", "no ip bootp server 필요"),
    "n30": n30,
    "n31": _off_by_default(r"^ip directed-broadcast", "Directed-broadcast"),
    "n32": _on_by_default(r"^no ip source-route", "Source routing", "no ip source-route 필요"),
    "n33": n33, "n34": n34,
    "n35": _off_by_default(r"^ip identd", "identd 서비스"),
    "n36": _on_by_default(r"^no ip domain[ -]lookup", "Domain Lookup", "no ip domain-lookup 필요"),
    "n37": _on_by_default(r"^no service pad", "PAD 서비스", "no service pad 필요"),
    "n38": n38,
}
