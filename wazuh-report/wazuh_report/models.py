"""Plain data structures shared by the collector, storage and analysis."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

# Findings whose severity is not one of the first four (for example "-" while
# Wazuh is still evaluating them) are counted as "Unscored".
SEVERITIES = ["Critical", "High", "Medium", "Low", "Unscored"]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Snapshot:
    """Everything collected from Wazuh in one run, as plain dicts.

    agents:        id, name, os, status
    sca:           agent_id, policy_id, policy_name, passed, failed, not_applicable, score
    sca_failed:    agent_id, policy_id, check_id, title, cis_ref
    vuln_severity: agent_id, severity, count
    vuln_packages: agent_id, package, total, critical, high, unscored
    alerts:        agent_id, rule_id, description, level, mitre, count
    """

    taken_at: str = field(default_factory=utc_now)
    agents: list = field(default_factory=list)
    sca: list = field(default_factory=list)
    sca_failed: list = field(default_factory=list)
    vuln_severity: list = field(default_factory=list)
    vuln_packages: list = field(default_factory=list)
    alerts: list = field(default_factory=list)
