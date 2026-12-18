from app.engine.assemble import PackItem, PackScript, assemble, extract_variables, parse_output
from app.engine.judge import judge


def test_parse_markers():
    out = "noise\n@@HS@@ BEGIN A-01\nev1\nev2\n@@HS@@ RESULT A-01 취약\n@@HS@@ DETAIL bad\n@@HS@@ END A-01\n@@HS@@ BEGIN A-02\npartial"
    r = parse_output(out)
    assert r["A-01"].status == "FAIL" and r["A-01"].evidence == "ev1\nev2" and r["A-01"].detail == "bad"
    assert r["A-02"].status == "ERROR"


def test_assemble_sh_and_variables():
    prelude = '# [환경 설정]\nPATCH_DAYS=90\n# ------------------------\nhdr(){ :; }\n'
    assert extract_variables("sh", prelude) == {"PATCH_DAYS": "90"}
    s = assemble(PackScript("sh", prelude, "", "", [PackItem("check", "C-01", "echo hi", "regex_match", "hi")]),
                 {"PATCH_DAYS": "30"})
    assert 'PATCH_DAYS="30"' in s and "@@HS@@ BEGIN C-01" in s and s.rstrip().endswith("exit 0")


def test_judge():
    assert judge("regex_match", "^ok", "ok\n", 0)[0] == "PASS"
    assert judge("regex_not_match", "telnet", "telnet on", 0)[0] == "FAIL"
    assert judge("exit_code", "0", "", 1)[0] == "FAIL"
    assert judge("numeric", "<= 90", "PASS_MAX_DAYS 99999", 0)[0] == "FAIL"
