"""Ticket writer: one markdown file per improvement, plus an index."""
from __future__ import annotations

import re
from pathlib import Path

from .analyze import TOPIC_LABEL


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:50] or "ticket"


def _baseline_line(imp: dict) -> str:
    if imp["metric_kind"] == "manual":
        return "Manual check: no number to compare. Repeat the test and record the outcome."
    return f"`{imp['metric_kind']}` ({imp['metric_key'] or imp['agent_name']}) = {imp['baseline']:,.0f} on {imp['agent_name']}"


def render(imp: dict, analysis: dict) -> str:
    run = analysis["run"]
    lines = [
        f"# WZ-{imp['id']}: {imp['title']}",
        "",
        f"**Topic:** {TOPIC_LABEL[imp['topic']]}  ·  **Machine:** {imp['agent_name']}  ·  "
        f"**Priority score:** {imp['priority']:,.1f}  ·  **Status:** open",
        f"**Written from run #{run['id']}** ({run['taken_at']})" + (f"  ·  *{run['label']}*" if run.get("label") else ""),
        "",
        "## What the data shows",
        imp["insight"],
        "",
    ]
    lines += [f"- {e}" for e in imp["evidence"]]
    lines += ["", "## Proposed change", imp["action"], "", "## Acceptance criteria", imp["acceptance"], "",
              "## Baseline metric", _baseline_line(imp), "",
              "## How this gets verified",
              "After the change, run `python -m wazuh_report collect` and then `python -m wazuh_report verify`. "
              "The status is set from the new scan, not from the remediation log.", ""]
    if imp.get("why"):
        lines += ["## Why this was chosen", imp["why"],
                  f"*Chosen by a local model ({analysis.get('narrator')}) from the rule-ranked shortlist; "
                  f"the rule-based pick was `{imp.get('rule_pick')}`. The wording is the model's and is not number-checked.*", ""]
    elif imp.get("narrative"):
        lines += ["## In plain terms", imp["narrative"],
                  f"*Written by a local model ({analysis.get('narrator')}); every number was checked against the data.*", ""]
    return "\n".join(lines)


def write_tickets(analysis: dict, outdir) -> list[Path]:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    paths = []
    for n, imp in enumerate(analysis["improvements"], start=1):
        path = outdir / f"WZ-{imp['id']:03d}-{imp['topic']}-{_slug(imp['subject'])}.md"
        path.write_text(render(imp, analysis))
        paths.append(path)
    index = ["# Tickets", "", f"Written from run #{analysis['run']['id']}.", ""]
    index += [f"- [WZ-{i['id']}] {i['title']} ({TOPIC_LABEL[i['topic']]}, {i['agent_name']})" for i in analysis["improvements"]]
    (outdir / "INDEX.md").write_text("\n".join(index) + "\n")
    return paths
