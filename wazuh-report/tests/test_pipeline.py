import json

import pytest

from wazuh_report import analyze, cli, db, sample, verify
from wazuh_report.narrate import NullNarrator


@pytest.fixture
def conn(tmp_path):
    c = db.connect(str(tmp_path / "t.db"))
    r1, r2 = sample.sample_snapshots()
    db.save_snapshot(c, r1, label="sample baseline")
    db.save_snapshot(c, r2, label="sample after")
    return c


def test_roundtrip(conn):
    assert db.run_ids(conn) == [2, 1]
    assert len(db.sca_failed_rows(conn, 1)) == 302
    assert len(db.sca_failed_rows(conn, 2)) == 296
    assert sum(r["count"] for r in db.severity_rows(conn, 1) if r["agent_id"] == "001") == 3488


def test_analysis_deltas_and_topics(conn):
    a = analyze.analyze(conn)
    assert a["run"]["id"] == 2 and a["prev_run"]["id"] == 1
    win = next(x for x in a["agents"] if x["name"] == "win10-laptop")
    assert win["vuln_total"] == 3312 and win["prev"]["vuln_total"] == 3488
    assert win["sca"]["score"] == 29 and win["prev"]["sca"]["score"] == 27
    by_topic = {i["topic"]: i for i in a["improvements"]}
    assert set(by_topic) == set(analyze.TOPICS)
    assert by_topic["patching"]["subject"] == "Microsoft Windows Desktop Runtime"
    assert by_topic["patching"]["baseline"] == 86
    assert by_topic["configuration"]["subject"] == "Windows Defender Firewall"
    assert by_topic["detection"]["agent_name"] == "ubuntu-lab"
    assert by_topic["os_lifecycle"]["agent_name"] == "win10-laptop" and by_topic["os_lifecycle"]["baseline"] == 2871
    assert by_topic["data_quality"]["baseline"] == 180


def test_vulnerability_alerts_are_not_detection_improvements(conn):
    # The sample has a level-12, 40-count 'CVE-... affects ...' alert that would outrank everything.
    a = analyze.analyze(conn)
    det = next(i for i in a["improvements"] if i["topic"] == "detection")
    assert det["subject"] == "rule 5712" and "CVE-" not in det["title"]
    # Also excluded when only the description gives it away (older databases have no group data).
    assert analyze._is_vulnerability_alert({"description": "CVE-2026-85942 affects Microsoft Windows 10 Home"})
    assert not analyze._is_vulnerability_alert({"description": "sshd: brute force", "rule_groups": "sshd"})


def test_top_alerts_exclude_vulnerability_alerts_and_reach_the_deck(conn, tmp_path):
    a = analyze.analyze(conn)
    ubuntu = next(x for x in a["agents"] if x["name"] == "ubuntu-lab")
    assert [t["rule_id"] for t in ubuntu["top_alerts"]][:1] == ["5712"]
    assert ubuntu["top_alerts"][0]["mitre"] == "T1110"
    win = next(x for x in a["agents"] if x["name"] == "win10-laptop")
    assert all("CVE-" not in t["description"] for t in win["top_alerts"])
    # the deck gets a detections slide containing the SSH brute-force rule
    from pptx import Presentation
    path = cli.run_report(conn, tmp_path / "out", narrator=NullNarrator()) and tmp_path / "out" / "posture-brief.pptx"
    deck_text = " ".join(
        shape.text_frame.text if shape.has_text_frame else
        " ".join(c.text for r in shape.table.rows for c in r.cells) if getattr(shape, "has_table", False) else ""
        for slide in Presentation(str(path)).slides for shape in slide.shapes)
    assert "What Wazuh detected" in deck_text and "5712" in deck_text and "T1110" in deck_text


def test_old_database_without_rule_groups_is_migrated(tmp_path):
    import sqlite3
    path = str(tmp_path / "old.db")
    raw = sqlite3.connect(path)
    raw.execute("CREATE TABLE alerts (run_id INTEGER, agent_id TEXT, rule_id TEXT, description TEXT,"
                " level INTEGER, mitre TEXT, count INTEGER, PRIMARY KEY (run_id, agent_id, rule_id))")
    raw.execute("INSERT INTO alerts VALUES (1,'001','5712','x',10,'T1110',1)")
    raw.commit()
    raw.close()
    conn = db.connect(path)
    row = db.alert_rows(conn, 1)[0]
    assert row["rule_groups"] == "" and row["rule_id"] == "5712"


def test_fixes_are_attached_between_runs(conn):
    for f in sample.SAMPLE_FIXES:
        db.add_fix(conn, **f)
    a = analyze.analyze(conn)
    assert len(a["fixes"]) == 3


def test_max_improvements_and_first_run_notes(conn):
    a = analyze.analyze(conn, run_id=1, max_improvements=2)
    assert len(a["improvements"]) == 2
    assert any("first run" in n for n in a["notes"])
    assert a["prev_run"] is None


def test_no_runs_is_a_clear_error(tmp_path):
    c = db.connect(str(tmp_path / "empty.db"))
    with pytest.raises(ValueError, match="No runs stored"):
        analyze.analyze(c)


def test_save_improvements_is_idempotent(conn):
    a = analyze.analyze(conn)
    db.save_improvements(conn, 2, a["improvements"])
    db.save_improvements(conn, 2, a["improvements"])
    assert len(db.improvements(conn)) == len(a["improvements"])
    assert all("id" in i for i in a["improvements"])


def test_verify_statuses(conn):
    def imp(kind, key, baseline, agent="001", tag=""):
        return {"topic": "patching", "agent_id": agent, "agent_name": "x", "subject": f"{kind}:{key}{tag}",
                "title": "t", "metric_kind": kind, "metric_key": key, "baseline": baseline, "priority": 1.0}

    items = [
        imp("sca_section_failed", "cis_win10_enterprise|Account lockout policy", 3),   # 3 -> 0: resolved
        imp("pkg_family_findings", "Microsoft Visual Studio Code (User)", 46),         # 46 -> gone: resolved
        imp("pkg_family_findings", "Pillow", 53),                                      # 53 -> 53: unchanged
        imp("sca_section_failed", "cis_win10_enterprise|Password policy", 4),          # 4 -> 1: improved
        imp("os_bound_findings", "", 630, agent="002"),                                # kernel renamed, count same
        imp("pkg_family_findings", "Pillow", 10, tag="#2"),                            # 10 -> 53: worse
    ]
    db.save_improvements(conn, 1, items)
    got = {r["subject"]: r["status"] for r in verify.verify_all(conn)}
    assert got["sca_section_failed:cis_win10_enterprise|Account lockout policy"] == "resolved"
    assert got["pkg_family_findings:Microsoft Visual Studio Code (User)"] == "resolved"
    assert got["sca_section_failed:cis_win10_enterprise|Password policy"] == "improved"
    assert got["os_bound_findings:"] == "unchanged"
    statuses = sorted(r["status"] for r in verify.verify_all(conn) if r["metric_key"] == "Pillow")
    assert statuses == ["unchanged", "worse"]


def test_verify_skips_tickets_from_the_latest_run(conn):
    a = analyze.analyze(conn)
    db.save_improvements(conn, 2, a["improvements"])
    assert verify.verify_all(conn) == []


def test_report_writes_all_outputs(conn, tmp_path):
    out = tmp_path / "out"
    a = cli.run_report(conn, out, narrator=NullNarrator())
    assert (out / "posture-brief.pptx").stat().st_size > 10_000
    assert (out / "tickets" / "INDEX.md").exists()
    assert len(list((out / "tickets").glob("WZ-*.md"))) == len(a["improvements"])
    data = json.loads((out / "analysis.json").read_text())
    assert data["narrator"] == "none" and data["summary_text"] is None
    ticket = next((out / "tickets").glob("WZ-*-patching-*.md")).read_text()
    assert "Acceptance criteria" in ticket and "86" in ticket


class _FakeChooser(NullNarrator):
    """Picks option 2 for patching, garbage for configuration, option 9 (invalid) for detection."""
    name = "fake"

    def choose(self, prompt):
        if "application/package update" in prompt:
            return json.dumps({"pick": 2, "why": "Because the second option clears more."})
        if "configuration weakness" in prompt:
            return "not json"
        return json.dumps({"pick": 9, "why": "x"})


def test_ai_choice_overrides_only_when_valid(conn, tmp_path):
    a = cli.run_report(conn, tmp_path / "out", narrator=_FakeChooser())
    by = {i["topic"]: i for i in a["improvements"]}
    assert by["patching"]["chosen_by"] == "ai" and by["patching"]["why"].startswith("Because")
    assert by["patching"]["subject"] != "Microsoft Windows Desktop Runtime"      # rule pick was replaced
    assert "chosen_by" not in by["configuration"] and "chosen_by" not in by["detection"]   # kept rule pick
    assert any("configuration" in n and "kept" in n for n in a["notes"])
    assert "Why this was chosen" in next((tmp_path / "out" / "tickets").glob("WZ-*-patching-*.md")).read_text()
