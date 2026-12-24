"""엑셀 리포트: 요약(차트) / 서버별 상세 / 서버×항목 매트릭스 / 취약 항목."""
from __future__ import annotations

import io
from collections import Counter, defaultdict
from datetime import datetime

from openpyxl import Workbook
from openpyxl.chart import BarChart, PieChart, Reference
from openpyxl.styles import Alignment, Border, Font, NamedStyle, PatternFill, Side
from openpyxl.utils import get_column_letter

KO = {"PASS": "양호", "FAIL": "취약", "MANUAL": "수동점검", "NA": "N/A", "ERROR": "오류"}
FILL = {"PASS": "C6EFCE", "FAIL": "FFC7CE", "MANUAL": "FFEB9C", "NA": "EDEDED", "ERROR": "D9D2E9"}
HEAD = PatternFill("solid", fgColor="1F3864")
HFONT = Font(bold=True, color="FFFFFF")
THIN = Side(style="thin", color="BFBFBF")
BOX = Border(left=THIN, right=THIN, top=THIN, bottom=THIN)
WRAP = Alignment(wrap_text=True, vertical="top")
CENTER = Alignment(horizontal="center", vertical="center")
MAX_CELL = 32000


def _register_styles(wb) -> None:
    """셀마다 Font/Fill/Border 를 따로 넣으면 수백 대(수만 셀)에서 매우 느려서, 이름 있는 스타일을 한 번 등록해 재사용."""
    def add(name, **kw):
        wb.add_named_style(NamedStyle(name=name, border=BOX, **kw))
    add("box")
    add("wrap", alignment=WRAP)
    add("center", alignment=CENTER)
    for k, color in FILL.items():
        add(f"st_{k}", alignment=CENTER, fill=PatternFill("solid", fgColor=color))
    for k, color in (("hi", "C6EFCE"), ("mid", "FFEB9C"), ("lo", "FFC7CE")):
        add(f"rate_{k}", fill=PatternFill("solid", fgColor=color))


def _header(ws, row: int, cols: list[str], widths: list[int] | None = None):
    for i, c in enumerate(cols, 1):
        cell = ws.cell(row=row, column=i, value=c)
        cell.fill, cell.font, cell.alignment, cell.border = HEAD, HFONT, CENTER, BOX
        if widths:
            ws.column_dimensions[get_column_letter(i)].width = widths[i - 1]
    ws.freeze_panes = ws.cell(row=row + 1, column=1)


def _rate(c: Counter):
    d = c["PASS"] + c["FAIL"]
    return round(c["PASS"] * 100 / d, 1) if d else None


def build(org: str, title: str, filters: str, targets: dict, rows: list, items_meta: dict) -> bytes:
    """targets: {id: Target}, rows: [ScanResult], items_meta: {item_id: CheckItem}"""
    wb = Workbook()
    _register_styles(wb)
    eff = lambda r: r.override_status or r.status  # noqa: E731
    per_t: dict[int, Counter] = defaultdict(Counter)
    total = Counter()
    sev = Counter()
    for r in rows:
        per_t[r.target_id][eff(r)] += 1
        total[eff(r)] += 1
        if eff(r) == "FAIL":
            sev[r.severity] += 1
    tlist = sorted(targets.values(), key=lambda t: t.name)

    # ---------------- 요약
    ws = wb.active
    ws.title = "요약"
    ws["A1"] = title
    ws["A1"].font = Font(bold=True, size=16)
    ws["A2"] = f"{org}  |  생성 {datetime.now().astimezone():%Y-%m-%d %H:%M}  |  {filters}"
    ws["A2"].font = Font(color="595959")
    stats = [("점검 서버 수", sum(1 for t in tlist if per_t.get(t.id))), ("전체 항목", sum(total.values())),
             ("양호", total["PASS"]), ("수동점검", total["MANUAL"]), ("취약", total["FAIL"]), ("N/A", total["NA"]),
             ("오류", total["ERROR"]), ("양호율(%)", _rate(total)),
             ("취약-상", sev["상"]), ("취약-중", sev["중"]), ("취약-하", sev["하"])]
    for i, (k, v) in enumerate(stats):
        ws.cell(row=4 + i, column=1, value=k).font = Font(bold=True)
        ws.cell(row=4 + i, column=2, value=v)
        ws.cell(row=4 + i, column=1).border = ws.cell(row=4 + i, column=2).border = BOX
    ws.column_dimensions["A"].width = 18
    ws.column_dimensions["B"].width = 14
    pie = PieChart()
    pie.title = "판정 분포"
    pie.add_data(Reference(ws, min_col=2, min_row=6, max_row=10), titles_from_data=False)
    pie.set_categories(Reference(ws, min_col=1, min_row=6, max_row=10))
    pie.height, pie.width = 7, 10
    ws.add_chart(pie, "D3")

    start = 18
    cols = ["서버명", "IP", "OS", "그룹", "관리자", "관리책임자", "접속방식", "양호율(%)", "양호", "수동점검", "취약", "N/A", "오류"]
    _header(ws, start, cols, [18, 14, 26, 12, 12, 12, 10, 10, 8, 8, 9, 8, 8])
    ws.column_dimensions["A"].width = 22
    for i, t in enumerate(tlist, 1):
        c = per_t.get(t.id, Counter())
        vals = [t.name, t.ip, f"{t.os_name} {t.os_version}".strip(), t.group.name if t.group else "", t.manager_name or "", t.owner_name or "",
                t.connection, _rate(c), c["PASS"], c["MANUAL"], c["FAIL"], c["NA"], c["ERROR"]]
        for j, v in enumerate(vals, 1):
            ws.cell(row=start + i, column=j, value=v).style = "box"
        rc = ws.cell(row=start + i, column=8)
        if rc.value is not None:
            rc.style = "rate_hi" if rc.value >= 90 else "rate_mid" if rc.value >= 70 else "rate_lo"
    if tlist:
        bar = BarChart()
        bar.type, bar.title, bar.y_axis.title = "bar", "서버별 양호율", "%"
        bar.add_data(Reference(ws, min_col=8, min_row=start, max_row=start + len(tlist)), titles_from_data=True)
        bar.set_categories(Reference(ws, min_col=1, min_row=start + 1, max_row=start + len(tlist)))
        bar.height, bar.width = max(7, min(40, len(tlist) * 0.5)), 16
        bar.legend = None
        ws.add_chart(bar, "O3")

    # ---------------- 상세
    ws = wb.create_sheet("상세 결과")
    cols = ["서버명", "IP", "OS", "관리자", "관리책임자", "점검 팩", "항목코드", "점검항목", "중요도", "판정", "현황", "조치방법", "담당자 판정 사유", "증적"]
    _header(ws, 1, cols, [18, 14, 22, 12, 12, 14, 10, 36, 7, 9, 50, 40, 30, 80])
    rank = {"PASS": 0, "MANUAL": 1, "FAIL": 2, "NA": 3, "ERROR": 4}  # 양호 → 수동점검 → 취약
    rws = sorted(rows, key=lambda r: (targets[r.target_id].name, rank.get(eff(r), 9), r.pack_key, r.code))
    for i, r in enumerate(rws, 2):
        t = targets[r.target_id]
        it = items_meta.get(r.item_id)
        st = eff(r)
        vals = [t.name, t.ip, f"{t.os_name} {t.os_version}".strip(), t.manager_name or "", t.owner_name or "", r.pack_key, r.code, r.title, r.severity,
                KO.get(st, st), r.detail, it.remediation if it else "",
                f"{r.override_by}: {r.override_note}" if r.override_status else "", (r.evidence or "")[:MAX_CELL]]
        for j, v in enumerate(vals, 1):
            ws.cell(row=i, column=j, value=v).style = "wrap" if j in (8, 11, 12, 13, 14) else "box"
        ws.cell(row=i, column=10).style = f"st_{st}" if st in FILL else "center"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{max(1, len(rws) + 1)}"

    # ---------------- 매트릭스
    ws = wb.create_sheet("서버×항목")
    items = sorted({(r.pack_key, r.code, r.title, r.severity) for r in rows})
    _header(ws, 1, ["팩", "항목코드", "점검항목", "중요도"] + [t.name for t in tlist] + ["취약 서버 수"],
            [12, 10, 36, 7] + [12] * len(tlist) + [10])
    idx = {(r.pack_key, r.code, r.target_id): eff(r) for r in rows}
    for i, k in enumerate(items, 2):
        for j, v in enumerate(k, 1):
            ws.cell(row=i, column=j, value=v).style = "box"
        nfail = 0
        for j, t in enumerate(tlist, 5):
            st = idx.get((k[0], k[1], t.id))
            ws.cell(row=i, column=j, value=KO.get(st, "") if st else "").style = f"st_{st}" if st in FILL else "center"
            nfail += st == "FAIL"
        ws.cell(row=i, column=5 + len(tlist), value=nfail).style = "box"
    ws.freeze_panes = "E2"

    # ---------------- 취약 항목
    ws = wb.create_sheet("취약 항목")
    cols = ["중요도", "서버명", "IP", "관리자", "관리책임자", "항목코드", "점검항목", "현황", "조치방법"]
    _header(ws, 1, cols, [7, 18, 14, 12, 12, 10, 36, 60, 50])
    order = {"상": 0, "중": 1, "하": 2}
    fails = sorted((r for r in rows if eff(r) == "FAIL"),
                   key=lambda r: (order.get(r.severity, 9), targets[r.target_id].name, r.code))
    for i, r in enumerate(fails, 2):
        t = targets[r.target_id]
        it = items_meta.get(r.item_id)
        for j, v in enumerate([r.severity, t.name, t.ip, t.manager_name or "", t.owner_name or "", r.code, r.title, r.detail, it.remediation if it else ""], 1):
            ws.cell(row=i, column=j, value=v).style = "wrap"
    ws.auto_filter.ref = f"A1:I{max(1, len(fails) + 1)}"

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
