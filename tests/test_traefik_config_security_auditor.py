import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

import db as dbmod
from checker import RULES, audit_text, canon, parse, redact
from demo_data import DEMO_CONFIGS, run_demo
from report import to_markdown


def ids(result):
    return {f["id"] for f in result["findings"]}


@pytest.mark.parametrize("rule", RULES, ids=[r["id"] for r in RULES])
def test_rule_metadata(rule):
    assert rule["title"] and rule["fix"] and rule["category"] and rule["key"]
    assert rule["severity"] in ("critical", "high", "medium", "low", "info")
    assert rule["kind"] in ("eq", "contains", "missing", "lt", "gt",
                            "notin_contains", "present", "duplicate",
                            "missing_or_empty")


def test_rule_ids_and_keys_unique():
    assert len({r["id"] for r in RULES}) == len(RULES)
    assert len({r["key"] for r in RULES}) == len(RULES)


@pytest.mark.parametrize("rule", RULES, ids=[r["id"] for r in RULES])
def test_good_demo_does_not_trigger(rule):
    assert rule["id"] not in ids(run_demo("good"))


@pytest.mark.parametrize("rule", RULES, ids=[r["id"] for r in RULES])
def test_rule_triggers_on_bad_example(rule):
    k, kind = rule["key"], rule["kind"]
    if kind in ("missing", "missing_or_empty"):
        text = ""
    elif kind == "present":
        text = f"{k} = yes\n"
    elif kind == "duplicate":
        text = f"{k} = one\n{k} = two\n"
    elif kind == "lt":
        text = f"{k} = {float(rule['values'][0]) - 1:.0f}\n"
    elif kind == "gt":
        text = f"{k} = {float(rule['values'][0]) + 1:.0f}\n"
    elif kind == "notin_contains":
        text = f"{k} = plainvalue\n"
    else:
        text = f"{k} = {rule['values'][0]}\n"
    assert rule["id"] in ids(audit_text(text))


@pytest.mark.parametrize("rule", RULES, ids=[r["id"] for r in RULES])
def test_bad_demo_triggers_rule(rule):
    assert rule["id"] in ids(run_demo("bad"))


def test_good_demo_scores_100_no_findings():
    r = run_demo("good")
    assert r["score"] == 100 and r["grade"] == "A" and r["findings"] == []


def test_bad_demo_many_findings_low_score():
    r = run_demo("bad")
    assert len(r["findings"]) >= len(RULES) // 2
    assert r["score"] < run_demo("good")["score"]


def test_mixed_between_bad_and_good():
    assert run_demo("bad")["score"] <= run_demo("mixed")["score"] <= 100
    assert 0 < len(run_demo("mixed")["findings"]) < len(run_demo("bad")["findings"])


def test_empty_input():
    r = audit_text("")
    assert "empty-input" in ids(r) and 0 <= r["score"] <= 100


def test_none_input():
    assert audit_text(None)["summary"]["rules_checked"] == len(RULES)


def test_parse_equals_colon_space():
    d = parse("a=1\nb: 2\nc 3\n# comment\n[section]\nd = 4 # note\n")
    assert d["a"] == ["1"] and d["b"] == ["2"] and d["c"] == ["3"] and d["d"] == ["4"]


def test_parse_duplicate_keys_and_quotes():
    assert parse('x="1"\nx=2\n')["x"] == ["1", "2"]


def test_canon_dash_underscore_case():
    assert canon("Bind-Address") == "bind_address"


def test_redact_password_and_token():
    assert "hunter2secret" not in redact("password=hunter2secret")
    assert "REDACTED" in redact("api_token = abc123")
    assert "hunter2secret" not in redact("root_password=hunter2secret")


def test_no_secret_in_findings():
    r = audit_text("password = hunter2secret\nprivate_key = hunter2secret\n")
    assert "hunter2secret" not in str(r["findings"])


def test_categories_present_and_bounded():
    r = run_demo("bad")
    assert r["categories"]
    assert all(0 <= v["score"] <= 100 for v in r["categories"].values())
    assert sum(v["total"] for v in r["categories"].values()) == len(RULES)
    assert sum(v["failed"] for v in r["categories"].values()) == len(r["findings"])


def test_score_bounds_and_grade_all_demos():
    for name in DEMO_CONFIGS:
        r = run_demo(name)
        assert 0 <= r["score"] <= 100 and r["grade"] in "ABCDF"


def test_findings_sorted_by_severity():
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    sev = [order[f["severity"]] for f in run_demo("bad")["findings"]]
    assert sev == sorted(sev)


def test_report_markdown_bad_and_good():
    md = to_markdown(run_demo("bad"))
    assert "KADIM Mohamed" in md and "Findings" in md and "/100" in md
    assert "No findings" in to_markdown(run_demo("good"))


def test_db_roundtrip_and_missing(tmp_path):
    c = dbmod.init_db(str(tmp_path / "t.db"))
    aid = dbmod.save_audit(c, run_demo("good"))
    got = dbmod.get_audit(c, aid)
    assert got["score"] == 100 and dbmod.list_audits(c)
    assert dbmod.get_audit(c, 99999) is None


def test_db_never_stores_raw_input(tmp_path):
    c = dbmod.init_db(str(tmp_path / "t2.db"))
    aid = dbmod.save_audit(c, audit_text("password = hunter2secret\n"))
    assert "hunter2secret" not in str(dbmod.get_audit(c, aid))


def test_cli_demo_list_and_no_args(capsys, tmp_path, monkeypatch):
    import cli
    monkeypatch.setattr(cli, "DB", str(tmp_path / "c.db"))
    assert cli.main(["--demo", "good"]) == 0
    assert "100/100" in capsys.readouterr().out
    assert cli.main(["--demo", "bad", "--no-save"]) == 0
    assert cli.main(["--list-demos"]) == 0
    assert "good" in capsys.readouterr().out
    assert cli.main(["--list"]) == 0
    assert cli.main([]) == 2


def test_cli_text_file_and_out(capsys, tmp_path, monkeypatch):
    import cli
    monkeypatch.setattr(cli, "DB", str(tmp_path / "c2.db"))
    assert cli.main(["--text", DEMO_CONFIGS["good"], "--no-save"]) == 0
    assert "/100" in capsys.readouterr().out
    src = tmp_path / "cfg.txt"
    src.write_text(DEMO_CONFIGS["bad"], encoding="utf-8")
    out = tmp_path / "report.md"
    assert cli.main(["--file", str(src), "--out", str(out), "--no-save"]) == 0
    assert "KADIM Mohamed" in out.read_text(encoding="utf-8")


def test_flask_routes(tmp_path):
    from app import create_app
    client = create_app(str(tmp_path / "a.db")).test_client()
    home = client.get("/")
    assert home.status_code == 200 and b"KADIM Mohamed" in home.data
    r = client.post("/audit", data={"demo": "bad"})
    assert r.status_code == 302
    page = client.get(r.headers["Location"])
    assert page.status_code == 200 and b"KADIM Mohamed" in page.data
    assert client.get(r.headers["Location"] + ".md").status_code == 200
    assert client.get("/audit/99999").status_code == 404
    assert client.post("/audit", data={"demo": "nope"}).status_code == 404
    r2 = client.post("/audit", data={"input": DEMO_CONFIGS["good"], "name": "mine"})
    assert r2.status_code == 302
    assert b"100/100" in client.get(r2.headers["Location"]).data


def test_summary_counts():
    r = run_demo("bad")
    assert r["summary"]["rules_checked"] == len(RULES)
    assert r["summary"]["findings"] == len(r["findings"])
    assert r["summary"]["keys_found"] > 0


def test_demo_names():
    assert set(DEMO_CONFIGS) == {"good", "bad", "mixed"}
    assert run_demo("nope") is None
