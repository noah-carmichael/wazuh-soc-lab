"""Turn stored snapshots into per-topic insights and improvement candidates.

Everything here is deterministic: the same data gives the same ranking. The
weights are plain constants so they can be read, argued with and changed.
"""
from __future__ import annotations

import math
import re
from collections import defaultdict

from . import db
from .models import SEVERITIES

# How much a finding of each severity adds to a package's risk score.
SEV_WEIGHT = {"Critical": 10, "High": 4, "Medium": 1, "Low": 1}
# Operating-system findings cannot be cleared by updating an application, so they
# are tracked as their own topic and ranked separately.
OS_BOUND_PATTERNS = [
    re.compile(p, re.I)
    for p in (r"^microsoft windows \d", r"^linux-image", r"^linux-(modules|headers|tools)")
]
# Configuration groups are weighted by how much an attacker cares, and the number of
# failed checks is capped so a huge low-value group cannot outrank a small critical one.
SECTION_WEIGHT = {
    "Account lockout policy": 5,
    "Password policy": 4,
    "Windows Defender Firewall": 4,
    "Security options": 3,
    "User rights assignment": 3,
    "Advanced audit policy": 2,
    "System services": 2,
}
SECTION_CAP = 10
UNSCORED_MIN_SHARE = 0.10
ALERT_MIN_LEVEL = 10

SHORTLIST = 4
TOPICS = ["patching", "configuration", "detection", "os_lifecycle", "data_quality"]
TOPIC_LABEL = {
    "patching": "Patching",
    "configuration": "Configuration",
    "detection": "Detection",
    "os_lifecycle": "OS lifecycle",
    "data_quality": "Data quality",
}

_CIS_WIN_2 = {"1.1": "Password policy", "1.2": "Account lockout policy",
              "2.2": "User rights assignment", "2.3": "Security options"}
_CIS_WIN_1 = {"5": "System services", "9": "Windows Defender Firewall", "17": "Advanced audit policy",
              "18": "Administrative templates (computer)", "19": "Administrative templates (user)"}


# --- small helpers --------------------------------------------------------------------

def is_os_bound(package: str) -> bool:
    return any(p.search(package) for p in OS_BOUND_PATTERNS)


def family(package: str) -> str:
    """'Microsoft Windows Desktop Runtime - 8.0.22 (x64)' -> 'Microsoft Windows Desktop Runtime'."""
    base = re.sub(r"[\s\-–]*\d+(\.\d+)*.*$", "", package).strip()
    return base or package


def section_of(cis_ref, policy_id: str = "") -> str:
    if not cis_ref:
        return "Uncategorised"
    parts = str(cis_ref).split(".")
    if "win" in policy_id.lower():
        two = ".".join(parts[:2])
        if two in _CIS_WIN_2:
            return _CIS_WIN_2[two]
        if parts[0] in _CIS_WIN_1:
            return _CIS_WIN_1[parts[0]]
    return f"Section {parts[0]}"


def _pct(part: float, whole: float) -> int:
    return round(100 * part / whole) if whole else 0


# --- per-agent posture ----------------------------------------------------------------

def _agent_blocks(conn, run_id: int) -> dict:
    agents = {
        a["agent_id"]: {
            "agent_id": a["agent_id"], "name": a["name"], "os": a["os"], "status": a["status"],
            "sca": None, "vuln": {s: 0 for s in SEVERITIES}, "vuln_total": 0,
            "os_bound_total": 0, "top_packages": [], "top_alerts": [],
        }
        for a in db.agents(conn, run_id)
    }
    for s in db.sca_rows(conn, run_id):
        block = agents.get(s["agent_id"])
        if block is None:
            continue
        current = block["sca"]
        if current is None or (s["passed"] + s["failed"]) > (current["passed"] + current["failed"]):
            block["sca"] = {k: s[k] for k in ("policy_id", "policy_name", "passed", "failed", "not_applicable", "score")}
    for v in db.severity_rows(conn, run_id):
        if v["agent_id"] in agents:
            agents[v["agent_id"]]["vuln"][v["severity"]] = v["count"]
    pk_by_agent = defaultdict(list)
    for p in db.package_rows(conn, run_id):
        pk_by_agent[p["agent_id"]].append(p)
    for aid, block in agents.items():
        block["vuln_total"] = sum(block["vuln"].values())
        pkgs = pk_by_agent.get(aid, [])
        block["os_bound_total"] = sum(p["total"] for p in pkgs if is_os_bound(p["package"]))
        block["top_packages"] = [
            {"package": p["package"], "total": p["total"]}
            for p in sorted(pkgs, key=lambda p: -p["total"])[:3]
        ]
    al_by_agent = defaultdict(list)
    for a in db.alert_rows(conn, run_id):
        al_by_agent[a["agent_id"]].append(a)
    for aid, block in agents.items():
        # Wazuh's own "CVE-... affects ..." alerts are left out: the patching slides already cover them.
        real = [a for a in al_by_agent.get(aid, []) if not _is_vulnerability_alert(a)]
        top = sorted(real, key=lambda a: (-a["level"], -a["count"]))[:4]
        block["top_alerts"] = [
            {"rule_id": a["rule_id"], "description": a["description"], "level": a["level"],
             "count": a["count"], "mitre": a["mitre"] or ""}
            for a in top
        ]
    return agents


# --- improvement candidates, one list per topic ---------------------------------------

def _patching_and_os(conn, run_id, agents):
    groups: dict = {}
    for p in db.package_rows(conn, run_id):
        agent = agents.get(p["agent_id"])
        if agent is None:
            continue
        if is_os_bound(p["package"]):
            key, subject, kind = ("os", p["agent_id"]), "Operating system build", "os_bound_findings"
        else:
            fam = family(p["package"])
            key, subject, kind = ("pkg", p["agent_id"], fam), fam, "pkg_family_findings"
        g = groups.setdefault(key, {"agent": agent, "subject": subject, "kind": kind,
                                    "total": 0, "critical": 0, "high": 0, "unscored": 0, "names": []})
        g["total"] += p["total"]
        g["critical"] += p["critical"]
        g["high"] += p["high"]
        g["unscored"] += p["unscored"]
        g["names"].append(p["package"])

    patching, os_life = [], []
    for g in groups.values():
        scored_other = max(g["total"] - g["critical"] - g["high"] - g["unscored"], 0)
        risk = (SEV_WEIGHT["Critical"] * g["critical"] + SEV_WEIGHT["High"] * g["high"]
                + SEV_WEIGHT["Medium"] * scored_other)
        if risk <= 0:
            continue
        agent = g["agent"]
        share = _pct(g["total"], agent["vuln_total"])
        evidence = [
            f"{g['total']:,} findings ({share}% of {agent['vuln_total']:,} on {agent['name']})",
            f"{g['critical']:,} critical and {g['high']:,} high",
            "Seen as: " + "; ".join(sorted(set(g["names"]))[:3]),
        ]
        if g["kind"] == "os_bound_findings":
            os_life.append({
                "topic": "os_lifecycle", "agent_id": agent["agent_id"], "agent_name": agent["name"],
                "subject": "Operating system build",
                "title": f"Check support and updates for the operating system on {agent['name']}",
                "insight": (f"The operating system itself accounts for {g['total']:,} of {agent['vuln_total']:,} "
                            f"findings on {agent['name']} ({share}%). Updating applications will not clear these."),
                "evidence": evidence,
                "action": ("Confirm the OS is still in vendor support and has its latest cumulative or kernel "
                           "update. If support has ended, plan a move to a supported release, or record a "
                           "risk acceptance with a date to revisit."),
                "acceptance": (f"Findings in the OS build fall below {g['total']:,} after patching, or a migration "
                               "plan / risk acceptance is recorded in the remediation log."),
                "metric_kind": "os_bound_findings", "metric_key": "", "baseline": g["total"],
                "priority": float(risk),
                "facts": {"findings": g["total"], "total_findings": agent["vuln_total"], "share_percent": share},
            })
        else:
            patching.append({
                "topic": "patching", "agent_id": agent["agent_id"], "agent_name": agent["name"],
                "subject": g["subject"],
                "title": f"Update {g['subject']} on {agent['name']}",
                "insight": (f"{g['subject']} accounts for {g['total']:,} of {agent['vuln_total']:,} findings on "
                            f"{agent['name']} ({share}%): {g['critical']:,} critical and {g['high']:,} high."),
                "evidence": evidence,
                "action": (f"Update {g['subject']} to the latest supported release, remove superseded "
                           "versions that are still installed, then trigger a rescan."),
                "acceptance": f"After a rescan, findings for {g['subject']} on {agent['name']} are below {g['total']:,} (target 0).",
                "metric_kind": "pkg_family_findings", "metric_key": g["subject"], "baseline": g["total"],
                "priority": float(risk),
                "facts": {"findings": g["total"], "critical": g["critical"], "high": g["high"],
                          "total_findings": agent["vuln_total"], "share_percent": share},
            })
    return patching, os_life


def _configuration(conn, run_id, agents):
    sca_by = {(s["agent_id"], s["policy_id"]): s for s in db.sca_rows(conn, run_id)}
    groups: dict = defaultdict(list)
    for c in db.sca_failed_rows(conn, run_id):
        section = section_of(c["cis_ref"], c["policy_id"])
        groups[(c["agent_id"], c["policy_id"], section)].append(c)
    out = []
    for (agent_id, policy_id, section), checks in groups.items():
        agent = agents.get(agent_id)
        pol = sca_by.get((agent_id, policy_id))
        if agent is None or pol is None:
            continue
        n = len(checks)
        priority = SECTION_WEIGHT.get(section, 1) * min(n, SECTION_CAP)
        examples = [f"{c['check_id']}: {c['title'][:80]}" for c in checks[:3]]
        out.append({
            "topic": "configuration", "agent_id": agent_id, "agent_name": agent["name"],
            "subject": section,
            "title": f"Fix failed '{section}' checks on {agent['name']}",
            "insight": (f"{pol['failed']:,} of {pol['passed'] + pol['failed']:,} checks fail on {agent['name']} "
                        f"(score {pol['score']:.0f}%). The highest-weighted group is '{section}' with {n:,} failed checks."),
            "evidence": [f"{n:,} failed checks in '{section}'",
                         f"Policy: {pol['policy_name']} ({pol['passed']:,} passed, {pol['failed']:,} failed)"] + examples,
            "action": (f"Review the {n:,} failed checks in this group, apply the ones that this OS edition supports, "
                       "log each change in the remediation log, then rescan. Some checks may not apply to the "
                       "edition, so confirm before changing a setting."),
            "acceptance": f"Failed checks in '{section}' on {agent['name']} fall below {n:,} after a rescan.",
            "metric_kind": "sca_section_failed", "metric_key": f"{policy_id}|{section}", "baseline": n,
            "priority": float(priority),
            "facts": {"failed_checks_in_group": n, "failed_checks": pol["failed"], "passed_checks": pol["passed"],
                      "score_percent": round(pol["score"])},
        })
    return out


def _prevention_hint(description: str, mitre: str) -> str:
    d = description.lower()
    if "T1110" in mitre or "brute" in d or "logon failure" in d or "authentication fail" in d:
        return ("Limit repeated authentication attempts: set an account lockout threshold (Windows) or require "
                "key-based SSH and cap attempts (Linux), then repeat the same test and confirm the attempts are refused.")
    return ("Write down what an analyst should do when this alert fires, and decide whether an automatic response "
            "(for example a Wazuh active response) is appropriate. Test it on a lab machine first.")


_VULN_ALERT = re.compile(r"^CVE-\d{4}-\d+ affects", re.I)


def _is_vulnerability_alert(alert: dict) -> bool:
    """Wazuh's own 'CVE-... affects <package>' alerts: already covered by the patching topics."""
    return ("vulnerability-detector" in (alert.get("rule_groups") or "")
            or bool(_VULN_ALERT.match(alert.get("description") or "")))


def _detection(conn, run_id, agents):
    out = []
    for a in db.alert_rows(conn, run_id):
        agent = agents.get(a["agent_id"])
        if agent is None or a["level"] < ALERT_MIN_LEVEL or _is_vulnerability_alert(a):
            continue
        out.append({
            "topic": "detection", "agent_id": a["agent_id"], "agent_name": agent["name"],
            "subject": f"rule {a['rule_id']}",
            "title": f"Add a preventive control for: {a['description']}",
            "insight": (f"Rule {a['rule_id']} ('{a['description']}', level {a['level']}) fired {a['count']:,} time(s) "
                        f"on {agent['name']}. Detection alone does not stop the activity."),
            "evidence": [f"Rule {a['rule_id']}, level {a['level']}, {a['count']:,} alert(s)"]
                        + ([f"MITRE ATT&CK: {a['mitre']}"] if a["mitre"] else []),
            "action": _prevention_hint(a["description"], a["mitre"] or ""),
            "acceptance": "Repeat the original test: the activity is blocked, or a documented analyst response exists.",
            "metric_kind": "manual", "metric_key": "", "baseline": None,
            "priority": a["level"] * math.log2(1 + a["count"]),
            "facts": {"rule_id": a["rule_id"], "level": a["level"], "alerts": a["count"]},
        })
    return out


def _data_quality(agents):
    out = []
    for agent in agents.values():
        unscored = agent["vuln"].get("Unscored", 0)
        total = agent["vuln_total"]
        if not total or unscored / total < UNSCORED_MIN_SHARE:
            continue
        share = _pct(unscored, total)
        out.append({
            "topic": "data_quality", "agent_id": agent["agent_id"], "agent_name": agent["name"],
            "subject": "Unscored findings",
            "title": f"Triage {unscored:,} unscored findings on {agent['name']}",
            "insight": (f"{unscored:,} of {total:,} findings on {agent['name']} ({share}%) have no severity score, "
                        "so they are not ranked. Treat them as unverified until checked."),
            "evidence": [f"{unscored:,} unscored of {total:,} findings ({share}%)"],
            "action": ("Check a sample of the unscored findings against the vendor's security tracker, record any "
                       "confirmed false positives, and keep unscored findings out of risk rankings until scored."),
            "acceptance": "A written triage note covers a sample of the unscored findings, and the count is recorded for the next run.",
            "metric_kind": "unscored", "metric_key": "", "baseline": unscored, "priority": float(unscored),
            "facts": {"unscored_findings": unscored, "total_findings": total, "share_percent": share},
        })
    return out


def _best(candidates):
    if not candidates:
        return None
    return sorted(candidates, key=lambda c: (-c["priority"], c["agent_name"], c["subject"]))[0]


# --- the public entry point -----------------------------------------------------------

def analyze(conn, run_id: int | None = None, max_improvements: int = 5) -> dict:
    ids = db.run_ids(conn)
    if not ids:
        raise ValueError("No runs stored yet. Run `collect` (or `demo`) first.")
    run_id = run_id or ids[0]
    run = db.get_run(conn, run_id)
    if run is None:
        raise ValueError(f"Run {run_id} does not exist.")
    older = [i for i in ids if i < run_id]
    prev_id = older[0] if older else None
    prev_run = db.get_run(conn, prev_id) if prev_id else None

    agents = _agent_blocks(conn, run_id)
    prev_agents = _agent_blocks(conn, prev_id) if prev_id else {}
    for aid, block in agents.items():
        block["prev"] = prev_agents.get(aid)

    patching, os_life = _patching_and_os(conn, run_id, agents)
    cand_lists = {
        "patching": patching,
        "configuration": _configuration(conn, run_id, agents),
        "detection": _detection(conn, run_id, agents),
        "os_lifecycle": os_life,
        "data_quality": _data_quality(agents),
    }
    by_topic = {t: _best(c) for t, c in cand_lists.items()}
    # Shortlist per topic (rule-ranked) that a model may choose between.
    candidates = {t: sorted(c, key=lambda x: (-x["priority"], x["agent_name"], x["subject"]))[:SHORTLIST]
                  for t, c in cand_lists.items()}
    improvements = [by_topic[t] for t in TOPICS if by_topic[t]][:max_improvements]

    notes = []
    if prev_id is None:
        notes.append("This is the first run, so there are no before/after comparisons yet.")
    for block in agents.values():
        total = block["vuln_total"]
        if total and block["os_bound_total"] / total >= 0.5:
            notes.append(f"{_pct(block['os_bound_total'], total)}% of findings on {block['name']} are in the "
                         "operating system build, which application updates cannot clear.")
        if total and block["vuln"]["Unscored"] / total >= UNSCORED_MIN_SHARE:
            notes.append(f"{_pct(block['vuln']['Unscored'], total)}% of findings on {block['name']} have no "
                         "severity score; treat them as unverified.")
        if block["sca"] is None:
            notes.append(f"No configuration-assessment result for {block['name']} (no applicable policy ran).")
    for topic in TOPICS:
        if by_topic[topic] is None:
            notes.append(f"No {TOPIC_LABEL[topic].lower()} improvement: nothing in this run met the threshold.")

    return {
        "run": run,
        "prev_run": prev_run,
        "agents": list(agents.values()),
        "improvements": improvements,
        "candidates": candidates,
        "notes": notes,
        "fixes": db.fixes_between(conn, prev_run["taken_at"] if prev_run else None, run["taken_at"]),
    }
