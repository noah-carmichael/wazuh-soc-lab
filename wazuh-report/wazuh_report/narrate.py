"""Optional plain-language text from a LOCAL model, with a guard on its numbers.

The code computes every figure and decides what is important. A model only
rewrites facts it is given, and its output is thrown away (and the template text
used instead) if it contains a number or CVE id that is not in those facts.
Nothing is sent anywhere except the Ollama server you point it at, which is
expected to run on your own machine.
"""
from __future__ import annotations

import json
import re
import urllib.request

NUM_RE = re.compile(r"\d[\d,]*(?:\.\d+)?")
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
MAX_CHARS = 700


def _norm(token: str) -> str:
    x = float(token.replace(",", "").rstrip(",") or 0)
    return str(int(x)) if x == int(x) else f"{x:.2f}".rstrip("0").rstrip(".")


def _numbers(text: str) -> set[str]:
    return {_norm(t) for t in NUM_RE.findall(text)}


def check_text(text: str, facts: dict) -> list[str]:
    """Return a list of problems; an empty list means the text is acceptable."""
    problems = []
    known = json.dumps(facts, default=str)
    bad = _numbers(text) - _numbers(known)
    if bad:
        problems.append("numbers not in the data: " + ", ".join(sorted(bad)))
    bad_cves = set(CVE_RE.findall(text.upper())) - set(CVE_RE.findall(known.upper()))
    if bad_cves:
        problems.append("CVE ids not in the data: " + ", ".join(sorted(bad_cves)))
    if len(text) > MAX_CHARS:
        problems.append("text too long")
    if not text.strip():
        problems.append("empty text")
    return problems


def build_prompt(facts: dict, kind: str) -> str:
    sentences = 3 if kind == "summary" else 2
    return (
        "You write short notes for a security status meeting.\n"
        "Use ONLY the facts in the JSON below. Do not add any number, CVE id, product name or version "
        "that is not in the JSON, and do not recommend anything that is not in the JSON.\n"
        f"Write {sentences} plain sentences for a non-technical manager. No lists, no markdown, no headings.\n"
        f"Facts:\n{json.dumps(facts, default=str, indent=2)}\n"
    )


class NullNarrator:
    """Default: no model, template text only."""
    name = "none"

    def narrate(self, facts: dict, kind: str):
        return None, None


class OllamaNarrator:
    name = "ollama"

    def __init__(self, url: str, model: str, timeout: int = 180):
        self.url, self.model, self.timeout = url.rstrip("/"), model, timeout
        # Bypass any system proxy: this should only ever talk to a local server.
        self._opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def generate(self, prompt: str, as_json: bool = False) -> str:
        payload = {"model": self.model, "prompt": prompt, "stream": False, "options": {"temperature": 0.2}}
        if as_json:
            payload["format"] = "json"
        body = json.dumps(payload).encode()
        req = urllib.request.Request(f"{self.url}/api/generate", data=body,
                                     headers={"Content-Type": "application/json"})
        with self._opener.open(req, timeout=self.timeout) as r:
            return json.load(r)["response"].strip()

    def choose(self, prompt: str):
        """Raw JSON answer for decide.choose_all, or None if the model is unavailable."""
        try:
            return self.generate(prompt, as_json=True)
        except Exception:
            return None

    def narrate(self, facts: dict, kind: str):
        """Return (text, note). text is None when the model is unavailable or its text is rejected."""
        try:
            text = self.generate(build_prompt(facts, kind))
        except Exception as e:  # network, JSON, model missing...
            return None, f"local model unavailable: {e}"
        problems = check_text(text, facts)
        if problems:
            return None, "model text rejected: " + "; ".join(problems)
        return text, None


def attach(analysis: dict, narrator) -> None:
    """Add optional 'narrative' text to the summary and each improvement."""
    analysis["narrator"] = narrator.name
    summary_facts = {
        "agents": [
            {
                "name": a["name"],
                "score_percent": round(a["sca"]["score"]) if a["sca"] else None,
                "previous_score_percent": round(a["prev"]["sca"]["score"]) if a.get("prev") and a["prev"]["sca"] else None,
                "findings": a["vuln_total"],
                "previous_findings": a["prev"]["vuln_total"] if a.get("prev") else None,
            }
            for a in analysis["agents"]
        ],
        "proposed_work": [i["title"] for i in analysis["improvements"]],
    }
    analysis["summary_text"], analysis["summary_note"] = narrator.narrate(summary_facts, "summary")
    for imp in analysis["improvements"]:
        facts = {"topic": imp["topic"], "machine": imp["agent_name"], "finding": imp["insight"],
                 "evidence": imp["evidence"], "proposed_change": imp["action"], **imp.get("facts", {})}
        imp["narrative"], imp["narrative_note"] = narrator.narrate(facts, "improvement")
