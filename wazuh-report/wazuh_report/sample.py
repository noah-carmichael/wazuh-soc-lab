"""Sample data modelled on the home lab, so the whole pipeline can run without a Wazuh server.

SAMPLE DATA: the headline figures (SCA 27% -> 29%, Windows findings 3,488 -> 3,312, Ubuntu
630 -> 630) follow the real lab, but package-level severity splits and the alert counts are
illustrative. Runs made from this file are labelled "sample" everywhere they appear.
"""
from __future__ import annotations

from .models import Snapshot

RUN1_TIME = "2026-12-06T02:00:00+00:00"
RUN2_TIME = "2026-12-07T11:30:00+00:00"

AGENTS = [
    {"id": "001", "name": "win10-laptop", "os": "Microsoft Windows 10 Home 10.0.19045.6466", "status": "active"},
    {"id": "002", "name": "ubuntu-lab", "os": "Ubuntu 26.04.1 LTS", "status": "active"},
]

WIN_POLICY = "cis_win10_enterprise"
WIN_POLICY_NAME = "CIS Microsoft Windows 10 Enterprise Benchmark v4.0.0"

# (check_id, cis_ref, title) for the six checks that were fixed in the lab
_REAL = {
    "pw": [("15500", "1.1.1", "Ensure 'Enforce password history' is set to '24 or more password(s)'."),
           ("15502", "1.1.3", "Ensure 'Minimum password age' is set to '1 or more day(s)'."),
           ("15503", "1.1.4", "Ensure 'Minimum password length' is set to '14 or more character(s)'."),
           ("15505", "1.1.6", "Ensure 'Relax minimum password length limits' is set to 'Enabled'.")],
    "lock": [("15506", "1.2.1", "Ensure 'Account lockout duration' is set to '15 or more minute(s)'."),
             ("15507", "1.2.2", "Ensure 'Account lockout threshold' is set to '5 or fewer invalid logon attempt(s)'."),
             ("15508", "1.2.4", "Ensure 'Reset account lockout counter after' is set to '15 or more minute(s)'.")],
}
# (section prefix, count in run 1) for everything else that failed; totals 302 with the 7 above
_OTHER = [("2.3", 38), ("2.2", 12), ("9.1", 15), ("17.1", 28), ("18.1", 175), ("19.1", 8), ("5.1", 19)]


def _failed_checks(after_fix: bool) -> list[dict]:
    checks = []
    pw = _REAL["pw"][3:] if after_fix else _REAL["pw"]          # 15505 stays failed (not changed in the lab)
    lock = [] if after_fix else _REAL["lock"]
    for cid, ref, title in pw + lock:
        checks.append({"agent_id": "001", "policy_id": WIN_POLICY, "check_id": cid, "title": title, "cis_ref": ref})
    n = 20000
    for prefix, count in _OTHER:
        for i in range(count):
            n += 1
            checks.append({"agent_id": "001", "policy_id": WIN_POLICY, "check_id": str(n),
                           "title": f"Sample check {n} (section {prefix})", "cis_ref": f"{prefix}.{i + 1}"})
    return checks


def _pkg(agent_id, name, total, critical, high, unscored=0):
    return {"agent_id": agent_id, "package": name, "total": total, "critical": critical,
            "high": high, "unscored": unscored}


def _sev(agent_id, values):
    return [{"agent_id": agent_id, "severity": s, "count": c}
            for s, c in zip(["Critical", "High", "Medium", "Low", "Unscored"], values)]


def sample_snapshots() -> tuple[Snapshot, Snapshot]:
    run1 = Snapshot(taken_at=RUN1_TIME, agents=[dict(a) for a in AGENTS])
    run1.sca = [{"agent_id": "001", "policy_id": WIN_POLICY, "policy_name": WIN_POLICY_NAME,
                 "passed": 117, "failed": 302, "not_applicable": 5, "score": 27}]
    run1.sca_failed = _failed_checks(after_fix=False)
    run1.vuln_severity = _sev("001", [105, 2464, 884, 33, 2]) + _sev("002", [10, 170, 238, 32, 180])
    run1.vuln_packages = [
        _pkg("001", "Microsoft Windows 10 Home 10.0.19045.6466", 2871, 80, 1950),
        _pkg("001", "Microsoft Windows Desktop Runtime - 8.0.22 (x64)", 86, 8, 60),
        _pkg("001", "Pillow", 53, 4, 30),
        _pkg("001", "Microsoft Visual Studio Code (User)", 46, 3, 25),
        _pkg("001", "Microsoft .NET Host - 8.0.22 (x64)", 43, 3, 20),
        _pkg("001", "PostgreSQL 17", 43, 2, 22),
        _pkg("001", "MySQL Server 8.0", 28, 1, 14),
        _pkg("002", "linux-image-7.0.0-44-generic", 630, 10, 170, unscored=180),
    ]

    run2 = Snapshot(taken_at=RUN2_TIME, agents=[dict(a) for a in AGENTS])
    run2.sca = [{"agent_id": "001", "policy_id": WIN_POLICY, "policy_name": WIN_POLICY_NAME,
                 "passed": 123, "failed": 296, "not_applicable": 5, "score": 29}]
    run2.sca_failed = _failed_checks(after_fix=True)
    run2.vuln_severity = _sev("001", [99, 2323, 855, 33, 2]) + _sev("002", [21, 164, 233, 32, 180])
    run2.vuln_packages = [
        _pkg("001", "Microsoft Windows 10 Home 10.0.19045.6466", 2871, 80, 1950),
        _pkg("001", "Microsoft Windows Desktop Runtime - 8.0.22 (x64)", 86, 8, 60),
        _pkg("001", "Pillow", 53, 4, 30),
        _pkg("001", "PostgreSQL 17", 43, 2, 22),
        _pkg("001", "MySQL Server 8.0", 28, 1, 14),
        _pkg("002", "linux-image-7.0.0-48-generic", 630, 21, 164, unscored=180),
    ]
    run2.alerts = [
        {"agent_id": "001", "rule_id": "60204", "description": "Multiple Windows logon failures.",
         "level": 10, "mitre": "", "count": 1},
        {"agent_id": "002", "rule_id": "5712",
         "description": "sshd: brute force trying to get access to the system. Non existent user.",
         "level": 10, "mitre": "T1110", "count": 1},
        {"agent_id": "002", "rule_id": "5710", "description": "sshd: Attempt to login using a non-existent user",
         "level": 5, "mitre": "", "count": 24},
        # Wazuh's own vulnerability alert: high level and frequent, but not an attack to prevent
        {"agent_id": "001", "rule_id": "23505", "description": "CVE-2026-00000 affects Microsoft Windows 10 Home",
         "level": 12, "mitre": "", "count": 40, "rule_groups": "vulnerability-detector"},
    ]
    return run1, run2


SAMPLE_FIXES = [
    {"agent_name": "win10-laptop", "area": "configuration", "logged_at": "2026-12-06T07:00:00+00:00",
     "description": "Set password history 24, min age 1 day, min length 14, lockout threshold 5, duration 15 min, reset 15 min",
     "ref": "15500,15502,15503,15506,15507,15508"},
    {"agent_name": "win10-laptop", "area": "patching", "logged_at": "2026-12-07T10:30:00+00:00",
     "description": "Updated .NET 8 (8.0.22 to 8.0.34), VS Code and Pillow (to 13.0.0)", "ref": None},
    {"agent_name": "ubuntu-lab", "area": "patching", "logged_at": "2026-12-07T10:40:00+00:00",
     "description": "Upgraded kernel 7.0.0-44 to 7.0.0-48 and purged old kernel packages", "ref": None},
]
