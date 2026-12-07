"""Verification step: did a fix actually change the number it was supposed to change?

Each ticket stores the metric it was written against (its baseline). When a later
run exists, the same metric is measured again and compared. Nothing here trusts
what the remediation log says; it only trusts the new scan.
"""
from __future__ import annotations

from . import db
from .analyze import family, is_os_bound, section_of


def current_value(conn, run_id: int, imp: dict):
    """Measure an improvement's metric in a given run. None means 'cannot be measured'."""
    kind, agent_id, key = imp["metric_kind"], imp["agent_id"], imp["metric_key"]
    if kind == "manual":
        return None
    if kind == "unscored":
        return sum(r["count"] for r in db.severity_rows(conn, run_id)
                   if r["agent_id"] == agent_id and r["severity"] == "Unscored")
    packages = [p for p in db.package_rows(conn, run_id) if p["agent_id"] == agent_id]
    if kind == "os_bound_findings":
        return sum(p["total"] for p in packages if is_os_bound(p["package"]))
    if kind == "pkg_family_findings":
        return sum(p["total"] for p in packages if not is_os_bound(p["package"]) and family(p["package"]) == key)
    if kind == "sca_section_failed":
        policy_id, section = key.split("|", 1)
        if not any(s["agent_id"] == agent_id and s["policy_id"] == policy_id for s in db.sca_rows(conn, run_id)):
            return None
        return sum(1 for c in db.sca_failed_rows(conn, run_id)
                   if c["agent_id"] == agent_id and c["policy_id"] == policy_id
                   and section_of(c["cis_ref"], c["policy_id"]) == section)
    return None


def verdict(kind: str, baseline, current) -> str:
    if kind == "manual":
        return "manual"
    if baseline is None or current is None:
        return "no data"
    if current == 0:
        return "resolved"
    if current < baseline:
        return "improved"
    if current == baseline:
        return "unchanged"
    return "worse"


def verify_all(conn, run_id: int | None = None) -> list[dict]:
    """Compare every earlier ticket against a run (default: the latest)."""
    ids = db.run_ids(conn)
    if not ids:
        return []
    run_id = run_id or ids[0]
    results = []
    for imp in db.improvements(conn):
        if imp["run_id"] >= run_id:  # written from this run or later; nothing to compare yet
            continue
        now = current_value(conn, run_id, imp)
        status = verdict(imp["metric_kind"], imp["baseline"], now)
        db.update_improvement(conn, imp["id"], status, now, run_id)
        results.append({**imp, "status": status, "current": now, "checked_run": run_id})
    return results
