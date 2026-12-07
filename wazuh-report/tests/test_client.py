import pytest

from wazuh_report import wazuh_client as wc


def _terms(*pairs):
    return {"buckets": [{"key": k, "doc_count": n} for k, n in pairs]}


def test_parse_vuln_aggs():
    resp = {"aggregations": {"by_agent": {"buckets": [{
        "key": "001", "doc_count": 7,
        "by_sev": _terms(("Critical", 2), ("High", 3), ("-", 2)),
        "by_pkg": {"buckets": [
            {"key": "Pillow", "doc_count": 5, "sev": _terms(("Critical", 2), ("High", 2), ("-", 1))},
            {"key": "Other", "doc_count": 2, "sev": _terms(("High", 1), ("-", 1))},
        ]},
    }]}}}
    sev, pkgs = wc.parse_vuln_aggs(resp)
    assert {r["severity"]: r["count"] for r in sev} == {"Critical": 2, "High": 3, "Unscored": 2}
    pillow = next(p for p in pkgs if p["package"] == "Pillow")
    assert (pillow["total"], pillow["critical"], pillow["high"], pillow["unscored"]) == (5, 2, 2, 1)


def test_parse_alert_aggs_handles_missing_mitre():
    def rule_bucket(rid, n, rule):
        return {"key": rid, "doc_count": n, "sample": {"hits": {"hits": [{"_source": {"rule": rule}}]}}}

    resp = {"aggregations": {"by_agent": {"buckets": [{"key": "002", "by_rule": {"buckets": [
        rule_bucket("5712", 1, {"description": "brute force", "level": 10, "mitre": {"id": ["T1110"]},
                                "groups": ["syslog", "sshd"]}),
        rule_bucket("5710", 24, {"description": "invalid user", "level": 5}),
    ]}}]}}}
    rows = wc.parse_alert_aggs(resp)
    by_id = {r["rule_id"]: r for r in rows}
    assert by_id["5712"]["mitre"] == "T1110" and by_id["5712"]["level"] == 10
    assert by_id["5710"]["mitre"] == "" and by_id["5710"]["count"] == 24
    assert by_id["5712"]["rule_groups"] == "syslog,sshd" and by_id["5710"]["rule_groups"] == ""


def test_queries_use_the_configured_field_names():
    q = wc.vuln_query()
    assert q["aggs"]["by_agent"]["terms"]["field"] == wc.F["vuln_agent"]
    assert wc.alert_query(14)["query"]["range"][wc.F["alert_time"]]["gte"] == "now-14d"


class _Resp:
    def __init__(self, status, payload=None, text=""):
        self.status_code, self._payload, self.text = status, payload, text

    def json(self):
        return self._payload


class _Session:
    """Stands in for requests.Session: scripted responses, records calls."""
    def __init__(self, get_responses, post_responses):
        self.get_responses, self.post_responses = list(get_responses), list(post_responses)
        self.verify = False
        self.get_calls, self.post_calls = [], 0

    def post(self, *a, **k):
        self.post_calls += 1
        return self.post_responses.pop(0)

    def get(self, url, params=None, **k):
        self.get_calls.append(dict(params or {}))
        return self.get_responses.pop(0)


def _page(items, total):
    return _Resp(200, {"data": {"affected_items": items, "total_affected_items": total}})


def test_get_all_paginates():
    api = wc.WazuhAPI("https://x", "u", "p")
    api.session = _Session([_page([1, 2], 3), _page([3], 3)], [_Resp(200, text="tok")])
    assert api.get_all("/agents", page=2) == [1, 2, 3]
    assert [c["offset"] for c in api.session.get_calls] == [0, 2]


def test_token_is_refreshed_once_on_401():
    api = wc.WazuhAPI("https://x", "u", "p")
    api.session = _Session([_Resp(401), _page([1], 1)], [_Resp(200, text="t1"), _Resp(200, text="t2")])
    assert api.get_all("/agents") == [1]
    assert api.session.post_calls == 2


def test_bad_credentials_give_a_clear_error():
    api = wc.WazuhAPI("https://x", "u", "bad")
    api.session = _Session([], [_Resp(401)])
    with pytest.raises(wc.WazuhError, match="rejected the credentials"):
        api.get("/agents")
