"""Read-only access to the Wazuh server API and the Wazuh indexer.

Everything that depends on Wazuh's field names lives in F and in the three
query/parse pairs below, so a mismatch is a one-place fix. Run `explore` against
your own server to see the real field names before the first `collect`.
"""
from __future__ import annotations

from collections import defaultdict

import requests

from .models import Snapshot, utc_now

VULN_INDEX = "wazuh-states-vulnerabilities-*"
ALERT_INDEX = "wazuh-alerts-4.x-*"

F = {
    "vuln_agent": "agent.id",
    "vuln_severity": "vulnerability.severity",
    "vuln_package": "package.name",
    "alert_agent": "agent.id",
    "alert_rule": "rule.id",
    "alert_time": "timestamp",
}

_SEV = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low"}


class WazuhError(RuntimeError):
    pass


def _quiet_if_insecure(verify) -> None:
    """Localhost labs use a self-signed certificate; the CLI already prints one note about it."""
    if verify is False:
        import urllib3

        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def norm_severity(value) -> str:
    """Anything that is not Critical/High/Medium/Low (for example '-') is Unscored."""
    return _SEV.get(str(value).strip().lower(), "Unscored")


def extract_cis_ref(compliance) -> str | None:
    """Pull the CIS control number (for example '1.2.1') out of a check's compliance list."""
    for item in compliance or []:
        if isinstance(item, dict):
            if item.get("key") == "cis":
                return str(item.get("value"))
            if "cis" in item:
                return str(item["cis"])
    return None


# --- HTTP clients ---------------------------------------------------------------------

class WazuhAPI:
    def __init__(self, url: str, user: str, password: str, verify=False, timeout: int = 30):
        self.url, self.user, self.password, self.timeout = url.rstrip("/"), user, password, timeout
        self.session = requests.Session()
        self.session.verify = verify
        _quiet_if_insecure(verify)
        self._token: str | None = None

    def _authenticate(self) -> None:
        try:
            r = self.session.post(
                f"{self.url}/security/user/authenticate",
                params={"raw": "true"},
                auth=(self.user, self.password),
                timeout=self.timeout,
            )
        except requests.RequestException as e:
            raise WazuhError(f"Could not reach the Wazuh API at {self.url}: {e}") from e
        if r.status_code == 401:
            raise WazuhError(
                "The Wazuh API rejected the credentials (HTTP 401). Check WAZUH_API_USER and WAZUH_API_PASSWORD."
            )
        if r.status_code >= 400:
            raise WazuhError(f"API authentication failed: HTTP {r.status_code} {r.text[:200]}")
        self._token = r.text.strip().strip('"')

    def get(self, path: str, params: dict | None = None) -> dict:
        if not self._token:
            self._authenticate()
        for attempt in (1, 2):
            try:
                r = self.session.get(
                    f"{self.url}{path}",
                    params=params,
                    headers={"Authorization": f"Bearer {self._token}"},
                    timeout=self.timeout,
                )
            except requests.RequestException as e:
                raise WazuhError(f"GET {path} failed: {e}") from e
            if r.status_code == 401 and attempt == 1:  # token expired: log in once more
                self._authenticate()
                continue
            break
        if r.status_code >= 400:
            raise WazuhError(f"GET {path} failed: HTTP {r.status_code} {r.text[:200]}")
        return r.json()

    def get_all(self, path: str, params: dict | None = None, page: int = 500) -> list[dict]:
        items: list[dict] = []
        offset = 0
        while True:
            p = dict(params or {})
            p.update(limit=page, offset=offset)
            data = self.get(path, p)["data"]
            batch = data.get("affected_items", [])
            items.extend(batch)
            offset += len(batch)
            if not batch or offset >= data.get("total_affected_items", 0):
                return items


class Indexer:
    def __init__(self, url: str, user: str, password: str, verify=False, timeout: int = 60):
        self.url, self.timeout = url.rstrip("/"), timeout
        self.session = requests.Session()
        self.session.verify = verify
        _quiet_if_insecure(verify)
        self.session.auth = (user, password)

    def search(self, index: str, body: dict) -> dict:
        try:
            r = self.session.post(f"{self.url}/{index}/_search", json=body, timeout=self.timeout)
        except requests.RequestException as e:
            raise WazuhError(f"Could not reach the indexer at {self.url}: {e}") from e
        if r.status_code == 401:
            raise WazuhError("The indexer rejected the credentials (HTTP 401). Check WAZUH_INDEXER_USER/PASSWORD.")
        if r.status_code >= 400:
            raise WazuhError(f"Indexer search on {index} failed: HTTP {r.status_code} {r.text[:300]}")
        return r.json()


# --- queries and pure parsers (unit-tested without a Wazuh server) --------------------

def vuln_query() -> dict:
    return {
        "size": 0,
        "aggs": {
            "by_agent": {
                "terms": {"field": F["vuln_agent"], "size": 100},
                "aggs": {
                    "by_sev": {"terms": {"field": F["vuln_severity"], "size": 20, "missing": "-"}},
                    "by_pkg": {
                        "terms": {"field": F["vuln_package"], "size": 25},
                        "aggs": {"sev": {"terms": {"field": F["vuln_severity"], "size": 20, "missing": "-"}}},
                    },
                },
            }
        },
    }


def _sev_counts(buckets) -> dict:
    out: dict = defaultdict(int)
    for b in buckets:
        out[norm_severity(b["key"])] += b["doc_count"]
    return out


def parse_vuln_aggs(resp: dict):
    """Return (severity_rows, package_rows) from the vulnerability aggregation response."""
    severity_rows, package_rows = [], []
    for ab in resp.get("aggregations", {}).get("by_agent", {}).get("buckets", []):
        agent_id = str(ab["key"])
        for sev, count in _sev_counts(ab["by_sev"]["buckets"]).items():
            severity_rows.append({"agent_id": agent_id, "severity": sev, "count": count})
        for pb in ab["by_pkg"]["buckets"]:
            sev = _sev_counts(pb["sev"]["buckets"])
            package_rows.append({
                "agent_id": agent_id,
                "package": str(pb["key"]),
                "total": pb["doc_count"],
                "critical": sev.get("Critical", 0),
                "high": sev.get("High", 0),
                "unscored": sev.get("Unscored", 0),
            })
    return severity_rows, package_rows


def alert_query(days: int) -> dict:
    return {
        "size": 0,
        "query": {"range": {F["alert_time"]: {"gte": f"now-{days}d"}}},
        "aggs": {
            "by_agent": {
                "terms": {"field": F["alert_agent"], "size": 100},
                "aggs": {
                    "by_rule": {
                        "terms": {"field": F["alert_rule"], "size": 100},
                        "aggs": {
                            "sample": {
                                "top_hits": {
                                    "size": 1,
                                    "_source": ["rule.description", "rule.level", "rule.mitre.id", "rule.groups"],
                                }
                            }
                        },
                    }
                },
            }
        },
    }


def parse_alert_aggs(resp: dict) -> list[dict]:
    rows = []
    for ab in resp.get("aggregations", {}).get("by_agent", {}).get("buckets", []):
        for rb in ab["by_rule"]["buckets"]:
            hits = rb["sample"]["hits"]["hits"]
            rule = (hits[0]["_source"].get("rule", {}) if hits else {})
            mitre = (rule.get("mitre") or {}).get("id", [])
            if isinstance(mitre, str):
                mitre = [mitre]
            groups = rule.get("groups", [])
            if isinstance(groups, str):
                groups = [groups]
            rows.append({
                "rule_groups": ",".join(groups),
                "agent_id": str(ab["key"]),
                "rule_id": str(rb["key"]),
                "description": rule.get("description", ""),
                "level": int(rule.get("level", 0) or 0),
                "mitre": ",".join(mitre),
                "count": rb["doc_count"],
            })
    return rows


# --- collection -----------------------------------------------------------------------

def collect(api: WazuhAPI, indexer: Indexer, alert_days: int = 30) -> Snapshot:
    snap = Snapshot(taken_at=utc_now())

    for a in api.get_all("/agents", {"select": "id,name,status,os.name,os.version"}):
        if a["id"] == "000":  # the manager itself
            continue
        os_info = a.get("os") or {}
        snap.agents.append({
            "id": a["id"],
            "name": a.get("name", a["id"]),
            "os": " ".join(x for x in (os_info.get("name"), os_info.get("version")) if x),
            "status": a.get("status", ""),
        })
    known = {a["id"] for a in snap.agents}

    for agent in snap.agents:
        for pol in api.get_all(f"/sca/{agent['id']}"):
            snap.sca.append({
                "agent_id": agent["id"],
                "policy_id": pol["policy_id"],
                "policy_name": pol.get("name", pol["policy_id"]),
                "passed": pol.get("pass", 0),
                "failed": pol.get("fail", 0),
                "not_applicable": pol.get("invalid", 0),
                "score": pol.get("score", 0),
            })
            if pol.get("fail", 0):
                checks = api.get_all(f"/sca/{agent['id']}/checks/{pol['policy_id']}", {"result": "failed"})
                for c in checks:
                    snap.sca_failed.append({
                        "agent_id": agent["id"],
                        "policy_id": pol["policy_id"],
                        "check_id": str(c.get("id")),
                        "title": c.get("title", ""),
                        "cis_ref": extract_cis_ref(c.get("compliance")),
                    })

    sev_rows, pkg_rows = parse_vuln_aggs(indexer.search(VULN_INDEX, vuln_query()))
    snap.vuln_severity = [r for r in sev_rows if r["agent_id"] in known]
    snap.vuln_packages = [r for r in pkg_rows if r["agent_id"] in known]
    snap.alerts = [
        r for r in parse_alert_aggs(indexer.search(ALERT_INDEX, alert_query(alert_days)))
        if r["agent_id"] in known
    ]
    return snap


# --- exploring the real field names ---------------------------------------------------

def flatten(doc, prefix: str = "") -> dict:
    out = {}
    if isinstance(doc, dict):
        for k, v in doc.items():
            out.update(flatten(v, f"{prefix}{k}."))
    elif isinstance(doc, list):
        out[prefix.rstrip(".")] = doc
    else:
        out[prefix.rstrip(".")] = doc
    return out


def explore(indexer: Indexer) -> list[str]:
    """One sample document per index, as dotted field paths, so F can be checked by eye."""
    lines = []
    samples = [
        (VULN_INDEX, {"size": 1}, ""),
        (ALERT_INDEX, {"size": 1}, ""),
        (ALERT_INDEX, {"size": 1, "query": {"exists": {"field": "rule.mitre.id"}}}, "  [an alert that has MITRE data]"),
    ]
    for index, body, note in samples:
        resp = indexer.search(index, body)
        total = resp.get("hits", {}).get("total", {})
        total = total.get("value") if isinstance(total, dict) else total
        lines.append(f"== {index}{note}  (documents: {total})")
        hits = resp.get("hits", {}).get("hits", [])
        if not hits:
            lines.append("   no documents found")
            continue
        for path, value in sorted(flatten(hits[0].get("_source", {})).items()):
            text = str(value)
            lines.append(f"   {path} = {text[:70]}")
    return lines
