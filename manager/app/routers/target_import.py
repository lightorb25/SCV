"""대상 서버 일괄 입력 (엑셀/CSV) - IP 기준으로 있으면 갱신, 없으면 생성.

- 빈 칸은 기존 값 유지, "-" 는 값 지우기
- 새 IP 는 기본적으로 '에이전트 설치 대기' 대상으로 만들고, 나중에 같은 IP 의 에이전트가 등록되면 그 대상에 연결된다
- 미리보기(dry_run) 후 반영
"""
from __future__ import annotations

import csv
import io
import ipaddress
from datetime import datetime
from urllib.parse import quote

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import Response
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Font, PatternFill
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..audit import audit
from ..collectors import osinfo
from ..db import get_db
from ..deps import client_ip, in_scope, require, scoped
from ..models import Credential, Target, TargetGroup, User
from ..security import encrypt

router = APIRouter(prefix="/api", tags=["targets"])
admin = require("admin")

# 열 정의: 키 → (엑셀 머리글, 인식할 다른 이름들)
COLUMNS = {
    "ip": ("IP", ["ip", "ip주소", "아이피", "address"]),
    "name": ("이름", ["name", "서버명", "호스트명", "표시이름"]),
    "manager_name": ("관리자", ["manager", "담당자", "운영담당자"]),
    "owner_name": ("관리책임자", ["owner", "책임자"]),
    "group": ("그룹", ["group", "서버그룹"]),
    "description": ("설명", ["description", "비고", "메모"]),
    "tags": ("태그", ["tags", "tag"]),
    "connection": ("접속방식", ["connection", "방식"]),
    "port": ("포트", ["port"]),
    "credential": ("자격증명", ["credential", "자격증명이름"]),
    "username": ("계정", ["username", "user", "id", "아이디", "접속계정"]),
    "password": ("비밀번호", ["password", "pw", "passwd", "패스워드", "암호"]),
    "become": ("권한상승", ["become", "sudo"]),
    "become_password": ("권한상승비밀번호", ["become_password", "root비밀번호", "sudo비밀번호"]),
    "os_family": ("OS계열", ["os_family", "os"]),
}
BECOME_ALIAS = {"": "none", "none": "none", "없음": "none", "sudo": "sudo", "su": "su", "enable": "enable"}
# network = 네트워크 장비(SSH), telnet = 네트워크 장비(Telnet, 평문 - 접속방식 열에 직접 적은 경우만 허용)
CONN_ALIAS = {"agent": "agent", "에이전트": "agent", "ssh": "ssh", "winrm": "winrm",
              "network": "network", "네트워크": "network", "network-ssh": "network",
              "telnet": "telnet", "network-telnet": "telnet"}
MAX_ROWS = 5000


def _norm(h: str) -> str:
    return "".join(str(h or "").split()).lower().replace("*", "")


HEADER_MAP = {}
for key, (label, alts) in COLUMNS.items():
    for h in [label, *alts]:
        HEADER_MAP[_norm(h)] = key


def _cell(v) -> str:
    if v is None:
        return ""
    if isinstance(v, float) and v.is_integer():
        v = int(v)
    return str(v).strip()


def parse_file(filename: str, data: bytes) -> list[dict]:
    """첫 시트(또는 CSV)에서 'IP' 열이 있는 행을 머리글로 보고 데이터 행을 읽는다."""
    if filename.lower().endswith((".xlsx", ".xlsm")):
        try:
            ws = load_workbook(io.BytesIO(data), read_only=True, data_only=True).worksheets[0]
        except Exception:
            raise HTTPException(400, "엑셀 파일을 읽을 수 없습니다 (.xlsx 형식인지 확인하세요)")
        table = [[_cell(c) for c in row] for row in ws.iter_rows(values_only=True)]
    elif filename.lower().endswith((".csv", ".txt")):
        for enc in ("utf-8-sig", "cp949"):
            try:
                text = data.decode(enc)
                break
            except UnicodeDecodeError:
                continue
        else:
            raise HTTPException(400, "CSV 인코딩을 알 수 없습니다 (UTF-8 또는 CP949)")
        delim = "\t" if text.split("\n", 1)[0].count("\t") > text.split("\n", 1)[0].count(",") else ","
        table = [[_cell(c) for c in row] for row in csv.reader(io.StringIO(text), delimiter=delim)]
    else:
        raise HTTPException(400, "엑셀(.xlsx) 또는 CSV 파일만 지원합니다")

    hdr_idx, keys = None, []
    for i, row in enumerate(table[:20]):
        mapped = [HEADER_MAP.get(_norm(c)) for c in row]
        if "ip" in mapped:
            hdr_idx, keys = i, mapped
            break
    if hdr_idx is None:
        raise HTTPException(400, "머리글에서 'IP' 열을 찾을 수 없습니다. 양식을 내려받아 사용하세요")
    out = []
    for n, row in enumerate(table[hdr_idx + 1:], hdr_idx + 2):
        rec = {k: (row[j] if j < len(row) else "") for j, k in enumerate(keys) if k}
        if not any(rec.values()):
            continue
        rec["_row"] = n
        out.append(rec)
    if len(out) > MAX_ROWS:
        raise HTTPException(400, f"한 번에 {MAX_ROWS}행까지 입력할 수 있습니다")
    return out


def _val(rec: dict, key: str):
    """빈 칸 → None(유지), '-' → ''(지우기), 그 외 값."""
    v = rec.get(key, "")
    if v == "":
        return None
    return "" if v == "-" else v


async def apply_rows(db: AsyncSession, me: User, rows: list[dict], dry_run: bool) -> dict:
    targets = list((await db.execute(select(Target))).unique().scalars())
    by_ip: dict[str, list[Target]] = {}
    for t in targets:
        if t.ip:
            by_ip.setdefault(t.ip.strip(), []).append(t)
    groups = {g.name: g for g in (await db.execute(select(TargetGroup))).scalars()}
    creds = {c.name: c for c in (await db.execute(select(Credential))).scalars()}
    new_groups: set[str] = set()
    refresh_targets: list[Target] = []
    planned_creds: set[str] = set()
    made_creds: set[str] = set()
    seen: set[str] = set()
    results, counts = [], {"created": 0, "updated": 0, "unchanged": 0, "error": 0, "credentials": 0}

    for rec in rows:
        gdisp: dict = {}
        cdisp: dict = {}
        r = {"row": rec["_row"], "ip": rec.get("ip", ""), "name": rec.get("name", ""), "changes": {}, "message": ""}
        ip = rec.get("ip", "").strip()
        try:
            if not ip:
                raise ValueError("IP 가 비어 있습니다")
            try:
                ipaddress.ip_address(ip)
            except ValueError:
                raise ValueError(f"IP 형식이 아닙니다: {ip}")
            if ip in seen:
                raise ValueError("파일 안에 같은 IP 가 이미 있습니다 (앞 행만 반영)")
            seen.add(ip)

            fields: dict = {}
            for k in ("name", "manager_name", "owner_name", "description"):
                v = _val(rec, k)
                if v is not None:
                    if k == "name" and v == "":
                        raise ValueError("이름은 지울 수 없습니다")
                    fields[k] = v[:128] if k != "description" else v
            v = _val(rec, "tags")
            if v is not None:
                fields["tags"] = [x.strip() for x in v.replace(";", ",").split(",") if x.strip()]
            v = _val(rec, "port")
            if v is not None:
                if v and not v.isdigit():
                    raise ValueError(f"포트가 숫자가 아닙니다: {v}")
                fields["port"] = int(v) if v else None
            v = _val(rec, "os_family")
            if v is not None:
                fields["os_family"] = v.lower()
            conn = CONN_ALIAS.get((rec.get("connection") or "").strip().lower())
            if rec.get("connection") and not conn:
                raise ValueError(f"접속방식은 agent / ssh / winrm / network / telnet 중 하나입니다: {rec.get('connection')}")

            matched = [t for t in by_ip.get(ip, []) if in_scope(me, t.group_id)]
            if by_ip.get(ip) and not matched:
                raise ValueError("담당 그룹이 아닌 서버라 수정할 수 없습니다")

            # 자격증명: 이름이 있으면 사용, 없으면 계정·비밀번호로 새로 생성
            cname = _val(rec, "credential")
            uname, pw = rec.get("username", ""), rec.get("password", "")
            if cname is None and uname and pw:
                cname = f"{uname}@{ip}"
            if cname == "":
                fields["credential_id"] = None
            elif cname:
                if cname in creds:
                    fields["credential_id"] = creds[cname].id
                    if pw and cname not in made_creds:
                        r["message"] += f"기존 자격증명 '{cname}' 사용 (비밀번호 변경은 [접속 자격증명] 탭에서). "
                elif cname in planned_creds:  # 미리보기: 앞 행에서 만들 예정
                    fields["credential_id"] = -2
                else:
                    if not uname or not pw:
                        raise ValueError(f"자격증명 '{cname}' 이(가) 없습니다. 새로 만들려면 계정과 비밀번호를 함께 입력하세요")
                    bec = BECOME_ALIAS.get((rec.get("become") or "").strip().lower())
                    if bec is None:
                        raise ValueError("권한상승은 sudo / su / enable / 없음 중 하나입니다")
                    row_conn = conn or (matched[0].connection if matched else "agent")
                    kind = "winrm" if row_conn == "winrm" else "ssh_password"
                    r["message"] += f"자격증명 '{cname}' 새로 생성 ({'WinRM' if kind == 'winrm' else 'SSH'}, 계정 {uname}). "
                    if dry_run:
                        planned_creds.add(cname)
                        fields["credential_id"] = -2
                    else:
                        bpw = rec.get("become_password", "")
                        c = Credential(name=cname[:128], kind=kind, username=uname, secret_enc=encrypt(pw),
                                       become=bec if kind != "winrm" else "none",
                                       become_secret_enc=encrypt(bpw) if bpw and kind != "winrm" else None)
                        db.add(c)
                        await db.flush()
                        creds[cname] = c
                        made_creds.add(cname)
                        fields["credential_id"] = c.id
                    counts["credentials"] += 1
                cdisp[-2] = cname

            # 그룹 (모든 검증 후 처리: 없는 그룹은 새로 생성, 미리보기에서는 -1)
            v = _val(rec, "group")
            if v is not None:
                if v == "":
                    fields["group_id"] = None
                else:
                    if v not in groups and scoped(me):
                        raise ValueError(f"없는 그룹입니다: {v} (새 그룹은 master 만 만들 수 있습니다)")
                    if v in groups and not in_scope(me, groups[v].id):
                        raise ValueError(f"담당 그룹이 아닙니다: {v}")
                    if v not in groups:
                        if v not in new_groups:
                            new_groups.add(v)
                            r["message"] += f"그룹 '{v}' 새로 생성. "
                        if not dry_run:
                            g = TargetGroup(name=v[:128], description="일괄 입력으로 생성")
                            db.add(g)
                            await db.flush()
                            groups[v] = g
                    fields["group_id"] = groups[v].id if v in groups else -1
                    gdisp[-1] = v
            if matched:
                if conn and any(t.connection != ("network" if conn == "telnet" else conn) for t in matched):
                    r["message"] += "기존 서버의 접속방식은 바꾸지 않습니다. "
                changed = {}
                for t in matched:
                    for k, v in fields.items():
                        if getattr(t, k) != v:
                            changed[k] = v
                            if not dry_run:
                                setattr(t, k, v)
                if not dry_run and any(k in changed for k in ("credential_id", "port")):
                    refresh_targets.extend(t for t in matched if t.connection != "agent")
                r["action"] = "updated" if changed else "unchanged"
                r["changes"] = {k: _show(k, v, groups, creds, gdisp, cdisp) for k, v in changed.items()}
                if len(matched) > 1:
                    r["message"] += f"같은 IP 의 서버 {len(matched)}대에 모두 반영. "
                r["name"] = r["name"] or matched[0].name
            else:
                conn = conn or "agent"
                r["action"] = "created"
                r["changes"] = {k: _show(k, v, groups, creds, gdisp, cdisp) for k, v in fields.items()}
                r["changes"]["connection"] = conn
                r["message"] += ("에이전트 설치 대기로 등록 (같은 IP 의 에이전트가 설치되면 자동 연결). "
                                 if conn == "agent" else "에이전트리스 서버로 등록. ")
                net = conn in ("network", "telnet")
                if conn == "telnet":
                    r["message"] += "경고: Telnet 은 계정·비밀번호가 평문으로 전송됩니다. "
                if not dry_run:
                    t = Target(name=fields.get("name") or ip, ip=ip, connection="network" if net else conn,
                               net_proto="telnet" if conn == "telnet" else "ssh",
                               platform="network" if net else (
                                   "windows" if conn == "winrm" or fields.get("os_family") == "windows" else "unix"),
                               os_family=fields.get("os_family") or ("windows" if conn == "winrm" else (
                                   "cisco_ios" if net else "")),
                               shell_allowed=not net,
                               approved=conn != "agent", status="waiting" if conn == "agent" else "agentless",
                               tags=fields.get("tags") or [], description=fields.get("description") or "",
                               manager_name=fields.get("manager_name") or "", owner_name=fields.get("owner_name") or "",
                               port=fields.get("port"), credential_id=fields.get("credential_id"),
                               agent_modules={}, agent_reported_modules=[], group_id=fields.get("group_id"))
                    db.add(t)
                    by_ip.setdefault(ip, []).append(t)
                    if conn != "agent":
                        refresh_targets.append(t)
        except ValueError as e:
            r["action"], r["message"] = "error", str(e)
        counts[r["action"]] += 1
        results.append(r)
    if not dry_run:
        await db.commit()
        # 새로 만들었거나 접속 정보가 바뀐 에이전트리스 서버는 접속해서 OS 정보 수집
        osinfo.refresh_later([t.id for t in refresh_targets])
    return {"dry_run": dry_run, "counts": counts, "new_groups": sorted(new_groups), "rows": results}


def _show(k, v, groups, creds, gdisp, cdisp):
    if k == "credential_id":
        if v == -2:
            return cdisp.get(-2, "")
        return next((n for n, c in creds.items() if c.id == v), "") if v else ""
    if k == "group_id":
        if v == -1:
            return gdisp.get(-1, "")
        return next((n for n, g in groups.items() if g.id == v), "") if v else ""
    if k == "tags":
        return ", ".join(v)
    return v


@router.post("/targets/import")
async def import_targets(request: Request, file: UploadFile = File(...), dry_run: bool = Form(True),
                         me: User = Depends(require("master")), db: AsyncSession = Depends(get_db)):
    data = await file.read()
    if len(data) > 10 * 1024 * 1024:
        raise HTTPException(400, "파일이 너무 큽니다 (최대 10MB)")
    rows = parse_file(file.filename or "", data)
    res = await apply_rows(db, me, rows, dry_run)
    if not dry_run:
        await audit(db, me.username, "target.import", file.filename or "", res["counts"], client_ip(request))
    return res


@router.get("/targets/export")
async def export_targets(request: Request, template: bool = False, me: User = Depends(admin),
                         db: AsyncSession = Depends(get_db)):
    """현재 서버 목록을 일괄 입력 양식으로 내보내기 (그대로 고쳐서 다시 올리면 됨). template=true 면 빈 양식."""
    wb = Workbook()
    ws = wb.active
    ws.title = "서버 목록"
    heads = [COLUMNS[k][0] for k in COLUMNS]
    ws.append(heads)
    for c in ws[1]:
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="1F3864")
    for col, w in zip("ABCDEFGHIJKLMNO", [16, 22, 12, 12, 14, 30, 16, 10, 7, 16, 14, 14, 10, 16, 10]):
        ws.column_dimensions[col].width = w
    if template:
        ws.append(["10.0.0.11", "WEB-01", "홍길동", "김부장", "웹서버", "대민 홈페이지", "운영, DMZ", "agent", "", "", "", "", "", "", ""])
        ws.append(["10.0.0.50", "AIX-DB", "이몽룡", "김부장", "DB", "", "", "ssh", "22", "aix-root", "root", "비밀번호입력", "", "", "aix"])
        ws.append(["10.0.0.60", "WIN2008", "성춘향", "김부장", "Windows", "", "", "winrm", "5985", "", "Administrator", "비밀번호입력", "", "", ""])
        ws.append(["10.0.1.1", "CORE-SW1", "변학도", "김부장", "네트워크", "", "", "network", "22", "", "netadmin", "비밀번호입력", "enable", "enable비밀번호", "cisco_ios"])
    else:
        gname = {g.id: g.name for g in (await db.execute(select(TargetGroup))).scalars()}
        cname = {c.id: c.name for c in (await db.execute(select(Credential))).scalars()}
        for t in (await db.execute(select(Target).order_by(Target.ip))).unique().scalars():
            if not in_scope(me, t.group_id):
                continue
            ws.append([t.ip, t.name, t.manager_name, t.owner_name, gname.get(t.group_id, ""), t.description,
                       ", ".join(t.tags or []), ("telnet" if t.connection == "network" and t.net_proto == "telnet" else t.connection), t.port or "", cname.get(t.credential_id, ""),
                       "", "", "", "", t.os_family])  # 계정·비밀번호는 내보내지 않음
    ws.freeze_panes = "A2"
    g = wb.create_sheet("작성 방법")
    for line in [
        "■ IP 기준으로 반영합니다. 같은 IP 의 서버가 있으면 내용을 고치고, 없으면 새로 만듭니다.",
        "■ 빈 칸은 기존 값을 그대로 둡니다. 값을 지우려면 '-' 를 입력하세요.",
        "■ 접속방식: agent(기본) / ssh / winrm / network / telnet. 새로 만드는 서버에만 적용됩니다.",
        "   - agent: '설치 대기' 서버로 만들어 두고, 같은 IP 에 에이전트를 설치하면 자동으로 연결됩니다.",
        "   - ssh/winrm: 에이전트리스 서버(AIX·Solaris·Windows 2008 등). 자격증명 이름을 함께 적으세요.",
        "   - network: 네트워크 장비(라우터·스위치) SSH 접속. OS계열에 장비 종류(cisco_ios 기본, cisco_nxos, juniper_junos)",
        "   - telnet: 네트워크 장비 Telnet 접속. 계정·비밀번호가 평문으로 전송되므로 SSH 를 쓸 수 없는 장비에만 쓰세요.",
        "   - 네트워크 장비의 권한상승은 enable, 권한상승비밀번호는 enable secret (비우면 접속 비밀번호 사용).",
        "■ 그룹: 없는 그룹 이름이면 새로 만듭니다.  ■ 태그: 쉼표로 구분.",
        "■ 자격증명(SSH/WinRM 서버용): 자격증명 이름이 이미 있으면 그것을 쓰고, 없으면 계정·비밀번호로 새로 만듭니다.",
        "   - 자격증명 이름을 비우고 계정·비밀번호만 적으면 '계정@IP' 이름으로 만듭니다.",
        "   - 여러 서버가 같은 계정·비밀번호면 같은 자격증명 이름을 적으세요 (첫 행에만 비밀번호를 적어도 됩니다).",
        "   - 권한상승: root 가 아닌 계정이면 sudo 또는 su, 권한상승비밀번호는 su 의 root 비밀번호 또는 sudo 비밀번호.",
        "   - 비밀번호는 암호화되어 저장되고 다시 내보내지 않습니다. 비밀번호를 적은 파일은 업로드 후 삭제하세요.",
        "■ 첫 행(머리글) 이름은 바꾸지 마세요. CSV 는 UTF-8 또는 엑셀 기본(CP949) 모두 됩니다.",
    ]:
        g.append([line])
    g.column_dimensions["A"].width = 100
    buf = io.BytesIO()
    wb.save(buf)
    fn = "서버목록_양식.xlsx" if template else f"서버목록_{datetime.now():%Y%m%d_%H%M}.xlsx"
    return Response(buf.getvalue(), media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    headers={"Content-Disposition": f"attachment; filename*=UTF-8''{quote(fn)}"})
