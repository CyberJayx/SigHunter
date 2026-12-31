import sys, pathlib, pytest
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent))
from sighunter import Rule, rule_matches, hunt, BUILTIN_RULES, DEMO_LOGS

def rules(): return [Rule.from_dict(d) for d in BUILTIN_RULES]
def test_demo_hits():
    res=hunt(rules(),DEMO_LOGS); assert res["total_hits"]==7 and res["events_scanned"]==8
def test_benign_notepad_no_hit():
    res=hunt(rules(),[DEMO_LOGS[1]]); assert res["total_hits"]==0
def test_contains_case_insensitive():
    r=Rule.from_dict({"title":"t","selection":{"CommandLine":{"contains":"MIMIKATZ"}}})
    assert rule_matches(r,{"CommandLine":"run Mimikatz now"})
def test_all_vs_any():
    sel={"A":{"contains":"x"},"B":{"contains":"y"}}
    assert not rule_matches(Rule.from_dict({"title":"t","selection":sel,"condition":"all"}),{"A":"x","B":"z"})
    assert rule_matches(Rule.from_dict({"title":"t","selection":sel,"condition":"any"}),{"A":"x","B":"z"})
def test_equals_numeric_eventid():
    r=[x for x in rules() if "Failed logon" in x.title][0]
    assert rule_matches(r,{"EventID":4625}) and not rule_matches(r,{"EventID":4624})
def test_regex_modifier():
    r=[x for x in rules() if "rundll32" in x.title][0]
    assert rule_matches(r,DEMO_LOGS[5])
def test_missing_field_no_match():
    r=rules()[0]; assert not rule_matches(r,{"EventID":1})
def test_invalid_rule_rejected():
    with pytest.raises(ValueError): Rule.from_dict({"title":"t"})
    with pytest.raises(ValueError): Rule.from_dict({"title":"t","selection":{},"condition":"some"})
def test_unknown_modifier_rejected():
    r=Rule.from_dict({"title":"t","selection":{"A":{"bogus":"x"}}})
    with pytest.raises(ValueError): rule_matches(r,{"A":"x"})
def test_hit_rate_reported():
    res=hunt(rules(),DEMO_LOGS)
    row=[x for x in res["per_rule"] if "PowerShell" in x["rule"]][0]
    assert row["hits"]==1 and row["hit_rate_pct"]==12.5
def test_list_values_are_or():
    r=rules()[0]
    ev={"Image":r"C:\powershell.exe","CommandLine":"powershell -enc AAAA"}
    assert rule_matches(r,ev)

def test_contains_all_requires_every_term():
    r=[x for x in rules() if "Shadow copy" in x.title][0]
    assert rule_matches(r,{"CommandLine":"vssadmin delete shadows /all"})
    assert not rule_matches(r,{"CommandLine":"vssadmin list shadows"})
    assert not rule_matches(r,{"CommandLine":"echo delete shadows"})
def test_certutil_download_rule():
    r=[x for x in rules() if "Certutil" in x.title][0]
    assert rule_matches(r,DEMO_LOGS[6])
    assert not rule_matches(r,{"Image":r"C:\Windows\System32\certutil.exe","CommandLine":"certutil.exe -hashfile file.exe SHA256"})
def test_run_key_persistence_rule():
    r=[x for x in rules() if "Run key" in x.title][0]
    assert rule_matches(r,DEMO_LOGS[7])
    assert not rule_matches(r,{"CommandLine":r"reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run"})

def test_windash_expansion():
    from sighunter import expand_windash
    assert expand_windash("-enc ") == ["-enc ", "/enc ", "\u2013enc ", "\u2014enc ", "\u2015enc "]
    assert expand_windash("mimikatz") == ["mimikatz"]

def test_powershell_slash_and_unicode_dash_flags_match():
    r = rules()[0]
    img = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    for cmd in ["powershell.exe /enc AAAA", "powershell.exe \u2013enc AAAA",
                "pwsh.exe \u2014ec AAAA", "powershell.exe -enc AAAA"]:
        assert rule_matches(r, {"Image": img, "CommandLine": cmd}), cmd

def test_powershell_encoding_parameter_does_not_match():
    r = rules()[0]
    img = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    assert not rule_matches(r, {"Image": img, "CommandLine": "powershell.exe -Encoding UTF8 -Command Get-Date"})
    assert not rule_matches(r, {"Image": img, "CommandLine": "powershell.exe -Command Get-Process"})

def test_windash_modifier_in_custom_rule():
    r = Rule.from_dict({"title": "t", "selection": {"CommandLine": {"windash": "-nop"}}})
    assert rule_matches(r, {"CommandLine": "powershell /nop"})
    assert not rule_matches(r, {"CommandLine": "powershell -Command x"})
