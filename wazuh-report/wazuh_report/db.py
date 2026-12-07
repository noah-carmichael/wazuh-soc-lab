"""SQLite storage: one row set per run, plus a remediation log and ticket baselines."""
from __future__ import annotations

import sqlite3

from .models import Snapshot, utc_now

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, taken_at TEXT NOT NULL, label TEXT);
CREATE TABLE IF NOT EXISTS agents (
    run_id INTEGER, agent_id TEXT, name TEXT, os TEXT, status TEXT,
    PRIMARY KEY (run_id, agent_id));
CREATE TABLE IF NOT EXISTS sca (
    run_id INTEGER, agent_id TEXT, policy_id TEXT, policy_name TEXT,
    passed INTEGER, failed INTEGER, not_applicable INTEGER, score REAL,
    PRIMARY KEY (run_id, agent_id, policy_id));
CREATE TABLE IF NOT EXISTS sca_failed (
    run_id INTEGER, agent_id TEXT, policy_id TEXT, check_id TEXT, title TEXT, cis_ref TEXT);
CREATE TABLE IF NOT EXISTS vuln_severity (
    run_id INTEGER, agent_id TEXT, severity TEXT, count INTEGER,
    PRIMARY KEY (run_id, agent_id, severity));
CREATE TABLE IF NOT EXISTS vuln_packages (
    run_id INTEGER, agent_id TEXT, package TEXT, total INTEGER,
    critical INTEGER, high INTEGER, unscored INTEGER,
    PRIMARY KEY (run_id, agent_id, package));
CREATE TABLE IF NOT EXISTS alerts (
    run_id INTEGER, agent_id TEXT, rule_id TEXT, description TEXT,
    level INTEGER, mitre TEXT, count INTEGER, rule_groups TEXT DEFAULT '',
    PRIMARY KEY (run_id, agent_id, rule_id));
CREATE TABLE IF NOT EXISTS remediation_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, logged_at TEXT NOT NULL,
    agent_name TEXT, area TEXT, description TEXT NOT NULL, ref TEXT);
CREATE TABLE IF NOT EXISTS improvements (
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, topic TEXT,
    agent_id TEXT, agent_name TEXT, subject TEXT, title TEXT,
    metric_kind TEXT, metric_key TEXT, baseline REAL, priority REAL,
    status TEXT DEFAULT 'open', last_value REAL, last_run_id INTEGER, created_at TEXT,
    UNIQUE (run_id, topic, agent_id, subject));
"""


def connect(path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    # Databases created by version 0.1.0 have no rule_groups column; add it in place.
    if "rule_groups" not in [r[1] for r in conn.execute("PRAGMA table_info(alerts)")]:
        conn.execute("ALTER TABLE alerts ADD COLUMN rule_groups TEXT DEFAULT ''")
        conn.commit()
    return conn


def rows(conn, sql: str, args: tuple = ()) -> list[dict]:
    return [dict(r) for r in conn.execute(sql, args)]


def save_snapshot(conn, snap: Snapshot, label: str | None = None) -> int:
    cur = conn.execute("INSERT INTO runs (taken_at, label) VALUES (?, ?)", (snap.taken_at, label))
    run_id = cur.lastrowid
    conn.executemany(
        "INSERT OR REPLACE INTO agents VALUES (?,?,?,?,?)",
        [(run_id, a["id"], a["name"], a.get("os", ""), a.get("status", "")) for a in snap.agents],
    )
    conn.executemany(
        "INSERT OR REPLACE INTO sca VALUES (?,?,?,?,?,?,?,?)",
        [
            (run_id, s["agent_id"], s["policy_id"], s["policy_name"], s["passed"], s["failed"],
             s["not_applicable"], s["score"])
            for s in snap.sca
        ],
    )
    conn.executemany(
        "INSERT INTO sca_failed VALUES (?,?,?,?,?,?)",
        [
            (run_id, c["agent_id"], c["policy_id"], c["check_id"], c["title"], c.get("cis_ref"))
            for c in snap.sca_failed
        ],
    )
    conn.executemany(
        "INSERT OR REPLACE INTO vuln_severity VALUES (?,?,?,?)",
        [(run_id, v["agent_id"], v["severity"], v["count"]) for v in snap.vuln_severity],
    )
    conn.executemany(
        "INSERT OR REPLACE INTO vuln_packages VALUES (?,?,?,?,?,?,?)",
        [
            (run_id, p["agent_id"], p["package"], p["total"], p["critical"], p["high"], p["unscored"])
            for p in snap.vuln_packages
        ],
    )
    conn.executemany(
        "INSERT OR REPLACE INTO alerts (run_id, agent_id, rule_id, description, level, mitre, count, rule_groups)"
        " VALUES (?,?,?,?,?,?,?,?)",
        [
            (run_id, a["agent_id"], a["rule_id"], a["description"], a["level"], a.get("mitre", ""), a["count"],
             a.get("rule_groups", ""))
            for a in snap.alerts
        ],
    )
    conn.commit()
    return run_id


def run_ids(conn) -> list[int]:
    """Run ids, newest first."""
    return [r["id"] for r in conn.execute("SELECT id FROM runs ORDER BY id DESC")]


def get_run(conn, run_id: int) -> dict | None:
    r = rows(conn, "SELECT * FROM runs WHERE id = ?", (run_id,))
    return r[0] if r else None


def agents(conn, run_id):
    return rows(conn, "SELECT * FROM agents WHERE run_id = ? ORDER BY name", (run_id,))


def sca_rows(conn, run_id):
    return rows(conn, "SELECT * FROM sca WHERE run_id = ?", (run_id,))


def sca_failed_rows(conn, run_id):
    return rows(conn, "SELECT * FROM sca_failed WHERE run_id = ? ORDER BY check_id", (run_id,))


def severity_rows(conn, run_id):
    return rows(conn, "SELECT * FROM vuln_severity WHERE run_id = ?", (run_id,))


def package_rows(conn, run_id):
    return rows(conn, "SELECT * FROM vuln_packages WHERE run_id = ?", (run_id,))


def alert_rows(conn, run_id):
    return rows(conn, "SELECT * FROM alerts WHERE run_id = ?", (run_id,))


# --- remediation log: what the human actually changed -------------------------------

def add_fix(conn, agent_name: str, area: str, description: str, ref: str | None = None,
            logged_at: str | None = None) -> int:
    cur = conn.execute(
        "INSERT INTO remediation_log (logged_at, agent_name, area, description, ref) VALUES (?,?,?,?,?)",
        (logged_at or utc_now(), agent_name, area, description, ref),
    )
    conn.commit()
    return cur.lastrowid


def fixes_between(conn, start: str | None, end: str) -> list[dict]:
    if start is None:
        return []
    return rows(
        conn,
        "SELECT * FROM remediation_log WHERE logged_at > ? AND logged_at <= ? ORDER BY logged_at",
        (start, end),
    )


# --- improvements (ticket baselines) ------------------------------------------------

def save_improvements(conn, run_id: int, improvements: list[dict]) -> None:
    """Store each improvement once per run; fills in imp['id'] with the database id."""
    now = utc_now()
    for imp in improvements:
        conn.execute(
            "INSERT OR IGNORE INTO improvements (run_id, topic, agent_id, agent_name, subject, title,"
            " metric_kind, metric_key, baseline, priority, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (run_id, imp["topic"], imp["agent_id"], imp["agent_name"], imp["subject"], imp["title"],
             imp["metric_kind"], imp["metric_key"], imp["baseline"], imp["priority"], now),
        )
        found = rows(
            conn,
            "SELECT id FROM improvements WHERE run_id=? AND topic=? AND agent_id=? AND subject=?",
            (run_id, imp["topic"], imp["agent_id"], imp["subject"]),
        )
        imp["id"] = found[0]["id"]
    conn.commit()


def improvements(conn) -> list[dict]:
    return rows(conn, "SELECT * FROM improvements ORDER BY id")


def update_improvement(conn, imp_id: int, status: str, last_value, last_run_id: int) -> None:
    conn.execute(
        "UPDATE improvements SET status=?, last_value=?, last_run_id=? WHERE id=?",
        (status, last_value, last_run_id, imp_id),
    )
    conn.commit()
