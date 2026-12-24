"""기존 단일 점검 스크립트를 '점검 팩'(prelude + 항목별 본문 + 서브루틴 + 어댑터)으로 분해한다.

사용: python seed/convert.py  ->  manager/app/seed_packs/*.json 생성

분해 규칙 (4개 스크립트 공통)
- 항목 경계:  `# ---------------- CODE ----------------` 또는 `rem ---------------- CODE ----------------`
- prelude:    첫 항목 경계 이전 전체
- 항목 끝:    다음 항목 경계, 또는 '결과 요약' 섹션 헤더
- 서브루틴:   (배치 전용) '서브루틴' 섹션 헤더부터 파일 끝
- 어댑터:     항목 시작/판정 함수를 매니저용 마커 출력 버전으로 재정의하는 코드.
              팩마다 웹 UI 에서 수정 가능하게 별도 필드로 보관한다.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "source"
OUT = ROOT.parent / "manager" / "app" / "seed_packs"

ITEM_RE = re.compile(r"^(?:#|rem) -{5,} (.+?) -{5,}\s*$")
CODE_RE = re.compile(r"^([A-Z]+-\d+)\b\s*(.*)$")
SECTION_RE = re.compile(r"^(?:#|rem) [#=]{10,}\s*$")
TITLE_RES = [
    re.compile(r'^\s*(?:hdr|it_begin)\s+(\S+)\s+(\S+)\s+"(.*)"'),
    re.compile(r'^\s*call :HDR\s+(\S+)\s+(\S+)\s+"(.*)"'),
    re.compile(r'^\s*It-Begin\s+"([^"]+)"\s+"([^"]+)"\s+"(.*)"'),
]

# ---------------------------------------------------------------------------
# 어댑터: 마커 프로토콜
#   @@HS@@ BEGIN <code>
#   (증적 텍스트)
#   @@HS@@ RESULT <code> <양호|취약|수동점검|N/A>
#   @@HS@@ DETAIL <현황 한 줄>
#   @@HS@@ END <code>
# ---------------------------------------------------------------------------
ADAPTER_UNIX_HDR_RES = r'''
# ==== [매니저 어댑터] 항목 결과를 마커로 표준출력에 기록 ====
HS_EVF="${OUT:-/tmp}/.hs_item.$$"
: > "$HS_EVF"
hdr() {
  CUR_CODE="$1"; CUR_GRADE="$2"; CUR_TITLE="$3"; RPT="$HS_EVF"; : > "$HS_EVF"
  echo "@@HS@@ BEGIN $1"
}
res() {
  st="$1"; shift
  det=`echo "$*" | tr '\n' ' ' | sed 's/  */ /g'`
  cat "$HS_EVF" 2>/dev/null
  echo "@@HS@@ RESULT $CUR_CODE $st"
  echo "@@HS@@ DETAIL $det"
  echo "@@HS@@ END $CUR_CODE"
  : > "$HS_EVF"
}
'''

ADAPTER_UNIX_IT = r'''
# ==== [매니저 어댑터] 항목 결과를 마커로 표준출력에 기록 ====
HS_EVF="${OUT:-/tmp}/.hs_item.$$"
: > "$HS_EVF"
it_begin() {
  CUR_CODE="$1"; CUR_GRADE="$2"; CUR_TITLE="$3"; IT_ST=""; IT_D=""; RPT="$HS_EVF"; : > "$HS_EVF"
  echo "@@HS@@ BEGIN $1"
}
it_end() {
  if [ -z "$IT_ST" ]; then IT_ST="N/A"; IT_D="점검 대상 웹서비스 미구동 (대상: $1)"; fi
  det=`echo "$IT_D" | tr '\n' ' ' | sed -e 's/  */ /g' -e 's/; $//'`
  cat "$HS_EVF" 2>/dev/null
  echo "@@HS@@ RESULT $CUR_CODE $IT_ST"
  echo "@@HS@@ DETAIL $det"
  echo "@@HS@@ END $CUR_CODE"
  : > "$HS_EVF"
}
'''

ADAPTER_BAT_HDR_RES = r'''rem ---- [매니저 어댑터] 항목 헤더 : 마커 출력 ----
:HDR
set "T=%~3"
set "D="
type nul > "%RPT%"
echo @@HS@@ BEGIN %~1
goto :eof

rem ---- [매니저 어댑터] 판정 : 증적 + 마커 출력 ----
:RES
set "ST=%~3"
if exist "%RPT%" type "%RPT%"
echo @@HS@@ RESULT %~1 !ST!
echo @@HS@@ DETAIL !D!
echo @@HS@@ END %~1
type nul > "%RPT%"
goto :eof
'''

ADAPTER_PS_IT = r'''
# ==== [매니저 어댑터] 항목 결과를 마커로 표준출력에 기록 ====
function HS-Out([string]$t) { [Console]::Out.WriteLine($t) }
function It-Begin($code, $grade, $title) {
  $script:IT = @{ Code = $code; Grade = $grade; Title = $title; St = ""; D = @() }
  [IO.File]::WriteAllText($RPT, "", $UTF8BOM)
  HS-Out "@@HS@@ BEGIN $code"
}
function It-End($targets) {
  $st = $script:IT.St; $det = ($script:IT.D -join "; ")
  if (-not $st) { $st = "N/A"; $det = "점검 대상 웹서비스 미구동 (대상: $targets)" }
  if (Test-Path $RPT) { HS-Out ([IO.File]::ReadAllText($RPT)) }
  HS-Out ("@@HS@@ RESULT {0} {1}" -f $script:IT.Code, $st)
  HS-Out ("@@HS@@ DETAIL " + ($det -replace "`r?`n", " "))
  HS-Out ("@@HS@@ END " + $script:IT.Code)
  [IO.File]::WriteAllText($RPT, "", $UTF8BOM)
}
'''


def split_script(text: str):
    lines = text.split("\n")
    prelude: list[str] = []
    items: list[dict] = []
    subroutines: list[str] = []
    cur = None
    mode = "prelude"
    i = 0
    while i < len(lines):
        ln = lines[i]
        m = ITEM_RE.match(ln)
        if m and mode in ("prelude", "items"):
            mode = "items"
            label = m.group(1).strip()
            cm = CODE_RE.match(label)
            if cm:
                cur = {"kind": "check", "code": cm.group(1), "note": cm.group(2).strip("() "), "lines": []}
            else:
                cur = {"kind": "shared", "code": "", "note": label, "lines": []}
            items.append(cur)
            i += 1
            continue
        if SECTION_RE.match(ln) and i + 1 < len(lines):
            nxt = lines[i + 1]
            if "결과 요약" in nxt and mode == "items":
                mode = "summary"
            elif "서브루틴" in nxt:
                mode = "subroutines"
        if mode == "prelude":
            prelude.append(ln)
        elif mode == "items":
            cur["lines"].append(ln)
        elif mode == "subroutines":
            subroutines.append(ln)
        i += 1

    out_items = []
    for it in items:
        body = it["lines"]
        # 항목 뒤에 붙은 다음 섹션 헤더 주석 제거
        while body and (not body[-1].strip() or SECTION_RE.match(body[-1])
                        or re.match(r"^(?:#|rem)\s+\d+\.\s", body[-1])):
            body.pop()
        if it["kind"] == "shared":
            out_items.append({"kind": "shared", "code": "", "severity": "", "title": it["note"],
                              "note": "", "body": "\n".join(body).rstrip() + "\n"})
            continue
        title, grade = it["code"], "중"
        for ln in body[:3]:
            for rx in TITLE_RES:
                mm = rx.match(ln)
                if mm:
                    grade, title = mm.group(2), mm.group(3).replace("\\$", "$")
                    break
        out_items.append({"kind": "check", "code": it["code"], "severity": grade, "title": title, "note": it["note"],
                          "body": "\n".join(body).rstrip() + "\n"})
    return "\n".join(prelude).rstrip() + "\n", out_items, "\n".join(subroutines)


def replace_bat_subroutine(subs: str, adapter: str) -> str:
    """서브루틴 영역의 :HDR / :RES 를 어댑터 버전으로 교체 (원본은 제거)."""
    start = subs.find("rem ---- 항목 헤더")
    end = subs.find("rem ---- secedit")
    if start < 0 or end < 0:
        raise SystemExit("WIN 스크립트 서브루틴 구조를 찾지 못함")
    return subs[:start] + adapter + "\n" + subs[end:]


def strip_ps_wrapper(text: str) -> str:
    """BAT+PowerShell 하이브리드에서 배치 래퍼(<# ... #>)를 제거하고 PowerShell 본문만 남긴다."""
    idx = text.find("#>")
    return text[idx + 2:].lstrip("\n") if text.startswith("<#") and idx > 0 else text


# 기본 팩 내용이 바뀌면 올림 → 운영 중인 매니저가 기동할 때 사용자가 고치지 않은 항목을 자동 갱신
SEED_VERSION = 2

# Windows 항목 코드를 보안가이드라인 v1.0 번호(WIN-01~WIN-54)로 바꿈: 예전 코드 → 새 코드
WIN_CODE_MAP = {"WIN-12": "WIN-09", "WIN-13": "WIN-10", "WIN-14": "WIN-11", "WIN-16": "WIN-12", "WIN-17": "WIN-13",
    "WIN-18": "WIN-14", "WIN-19": "WIN-15", "WIN-20": "WIN-16", "WIN-21": "WIN-17", "WIN-22": "WIN-18",
    "WIN-23": "WIN-19", "WIN-24": "WIN-20", "WIN-25": "WIN-21", "WIN-26": "WIN-22", "WIN-27": "WIN-23",
    "WIN-28": "WIN-24", "WIN-29": "WIN-25", "WIN-30": "WIN-26", "WIN-31": "WIN-27", "WIN-32": "WIN-28",
    "WIN-33": "WIN-29", "WIN-34": "WIN-30", "WIN-35": "WIN-31", "WIN-36": "WIN-32", "WIN-37": "WIN-33",
    "WIN-38": "WIN-34", "WIN-39": "WIN-35", "WIN-40": "WIN-36", "WIN-41": "WIN-37", "WIN-42": "WIN-38",
    "WIN-43": "WIN-39", "WIN-44": "WIN-40", "WIN-45": "WIN-41", "WIN-46": "WIN-42", "WIN-47": "WIN-43",
    "WIN-48": "WIN-44", "WIN-49": "WIN-45", "WIN-50": "WIN-46", "WIN-51": "WIN-47", "WIN-52": "WIN-48",
    "WIN-53": "WIN-49", "WIN-54": "WIN-50", "WIN-55": "WIN-51", "WIN-56": "WIN-52", "WIN-57": "WIN-53",
    "WIN-58": "WIN-54"}

PACKS = [
    dict(key="unix-server", name="UNIX/LINUX 서버 점검", file="unix_security_check.sh",
         platform="unix", shell="sh", encoding="utf8", adapter_place="after_prelude",
         seed_version=5, adapter=ADAPTER_UNIX_HDR_RES, timeout=1800,
         description="KISA 주요정보통신기반시설 가이드 기반(일부 수정) UNIX/LINUX 서버 점검 (LINUX, SOLARIS, AIX)"),
    dict(key="unix-web", name="웹 서비스 점검 (UNIX/LINUX)", file="web_security_check.sh",
         platform="unix", shell="sh", encoding="utf8", adapter_place="after_prelude",
         adapter=ADAPTER_UNIX_IT, timeout=900,
         description="KISA 주요정보통신기반시설 가이드 기반(일부 수정) 웹 서비스 점검 (Apache, Nginx, Tomcat, JEUS, WebtoB 자동 탐지)"),
    dict(key="windows-server", name="Windows 서버 점검", file="WIN_Security_Check.bat",
         platform="windows", shell="cmd", encoding="ansi", adapter_place="subroutines",
         seed_version=3, code_map=WIN_CODE_MAP,
         adapter=ADAPTER_BAT_HDR_RES, timeout=1800,
         description="KISA 주요정보통신기반시설 가이드 기반(일부 수정) Windows 서버 점검 (Windows Server 2008 R2 ~ 2022)"),
    dict(key="windows-web", name="웹 서비스 점검 (Windows)", file="WEB_Security_Check.bat",
         platform="windows", shell="powershell", encoding="utf8", adapter_place="after_prelude",
         adapter=ADAPTER_PS_IT, timeout=900,
         description="KISA 주요정보통신기반시설 가이드 기반(일부 수정) 웹 서비스 점검 (IIS, Apache, Nginx, Tomcat, JEUS, WebtoB). PowerShell 3.0 이상"),
]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for p in PACKS:
        text = (SRC / p["file"]).read_text(encoding="utf-8")
        if p["shell"] == "powershell":
            text = strip_ps_wrapper(text)
        prelude, items, subs = split_script(text)
        adapter = p["adapter"].lstrip("\n")
        if p["adapter_place"] == "subroutines":
            subs = replace_bat_subroutine(subs, adapter)
            adapter = ""
        pack = {k: p[k] for k in ("key", "name", "description", "platform", "shell", "encoding", "timeout")}
        pack["seed_version"] = p.get("seed_version", SEED_VERSION)
        if p.get("code_map"):
            pack["code_map"] = p["code_map"]
        pack.update(prelude=prelude, adapter=adapter, subroutines=subs, items=items,
                    source_file=p["file"])
        (OUT / f"{p['key']}.json").write_text(json.dumps(pack, ensure_ascii=False, indent=1), encoding="utf-8")
        print(f"{p['key']:16s} checks={sum(1 for i in items if i['kind']=='check'):3d} shared={sum(1 for i in items if i['kind']=='shared')} prelude={len(prelude.splitlines())}줄 subs={len(subs.splitlines())}줄")


if __name__ == "__main__":
    main()
