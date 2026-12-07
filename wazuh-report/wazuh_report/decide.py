"""Let a LOCAL model choose, per topic, which shortlisted improvement to act on, and say why.

Python still finds the candidates and computes every figure. For each topic the model sees the
shortlist (with the data behind each option) plus the machines' overall state, picks one option and
writes a short rationale. The only check is structural: the pick must be one of the options. If the
model is missing, answers badly or picks something else, that topic keeps the rule-based choice.
The rationale text is the model's own and is NOT number-checked; the deck and tickets label it.
"""
from __future__ import annotations

import json

TOPIC_QUESTION = {
    "patching": "Which application/package update removes the most real risk?",
    "configuration": "Which configuration weakness should be hardened first?",
    "detection": "Which detected activity most needs a prevention or response change?",
    "os_lifecycle": "How should the operating-system level findings be handled?",
    "data_quality": "Which gap in the data makes the other conclusions least trustworthy?",
}


def _option(i: int, c: dict) -> dict:
    return {"option": i, "machine": c["agent_name"], "title": c["title"], "finding": c["insight"],
            "evidence": c["evidence"], "proposed_change": c["action"], "rule_score": round(c["priority"], 1),
            **c.get("facts", {})}


def _context(analysis: dict) -> list[dict]:
    out = []
    for a in analysis["agents"]:
        prev = a.get("prev")
        out.append({
            "machine": a["name"], "os": a.get("os"),
            "findings": a["vuln_total"], "previous_findings": prev["vuln_total"] if prev else None,
            "config_score_percent": round(a["sca"]["score"]) if a["sca"] else None,
            "previous_config_score_percent": round(prev["sca"]["score"]) if prev and prev["sca"] else None,
            "findings_in_os_build": a["os_bound_total"], "unscored_findings": a["vuln"]["Unscored"],
            "top_detections": a["top_alerts"],
        })
    return out


def build_prompt(topic: str, options: list[dict], context: list[dict], fixes: list[dict]) -> str:
    return (
        "You are a security engineer preparing a status meeting.\n"
        f"Question: {TOPIC_QUESTION[topic]}\n"
        "Choose ONE option below and explain the choice in 2 or 3 plain sentences for a manager: "
        "what the data shows, why this beats the other options, and what happens if it is skipped. "
        "Use only the data given; do not invent numbers, products or CVE ids.\n"
        'Reply with JSON only: {"pick": <option number>, "why": "<your explanation>"}\n\n'
        f"Current state of the machines:\n{json.dumps(context, default=str, indent=1)}\n\n"
        f"Changes already made since the last run:\n{json.dumps(fixes, default=str)}\n\n"
        f"Options:\n{json.dumps(options, default=str, indent=1)}\n"
    )


def parse_choice(text: str, n_options: int):
    """Return (index, why) or (None, reason). index is 0-based."""
    try:
        data = json.loads(text)
        pick = int(data["pick"])
        why = str(data["why"]).strip()
    except Exception:
        return None, "answer was not the expected JSON"
    if not 1 <= pick <= n_options:
        return None, f"picked option {pick}, which does not exist"
    if not why:
        return None, "no explanation given"
    return pick - 1, why


def choose_all(analysis: dict, narrator) -> None:
    """Replace each topic's rule-based improvement with the model's pick where it gives a valid one."""
    analysis["decider"] = getattr(narrator, "name", "none")
    if not hasattr(narrator, "choose"):
        return
    context = _context(analysis)
    fixes = [{"machine": f["agent_name"], "area": f["area"], "what": f["description"]}
             for f in analysis.get("fixes", [])]
    notes = analysis.setdefault("notes", [])
    new = []
    for imp in analysis["improvements"]:
        topic = imp["topic"]
        cands = analysis["candidates"].get(topic) or [imp]
        options = [_option(i + 1, c) for i, c in enumerate(cands)]
        idx, why = parse_choice(narrator.choose(build_prompt(topic, options, context, fixes)) or "", len(cands))
        if idx is None:
            notes.append(f"AI choice for {topic} not used ({why}); the rule-based pick was kept.")
            new.append(imp)
            continue
        chosen = dict(cands[idx])
        chosen["why"] = why
        chosen["chosen_by"] = "ai"
        chosen["rule_pick"] = imp["subject"]
        new.append(chosen)
    analysis["improvements"] = new
