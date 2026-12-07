"""Command line entry point: python -m wazuh_report <command>."""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import analyze, config, db, decide, deck, narrate, sample, tickets, verify, wazuh_client


def _make_narrator(args):
    if args.narrator == "ollama":
        model = args.model or os.environ.get("OLLAMA_MODEL", "")
        if not model:
            raise SystemExit("Give a local model with --model (or OLLAMA_MODEL), for example one you pulled with `ollama pull`.")
        url = args.ollama_url or os.environ.get("OLLAMA_URL", "http://localhost:11434")
        return narrate.OllamaNarrator(url, model)
    return narrate.NullNarrator()


def run_report(conn, out, run_id=None, max_improvements=5, narrator=None) -> dict:
    """Analyze a run, store ticket baselines, then hand the result to the ticket and deck writers."""
    analysis = analyze.analyze(conn, run_id=run_id, max_improvements=max_improvements)
    decide.choose_all(analysis, narrator or narrate.NullNarrator())
    db.save_improvements(conn, analysis["run"]["id"], analysis["improvements"])
    narrate.attach(analysis, narrator or narrate.NullNarrator())
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    tickets.write_tickets(analysis, out / "tickets")
    deck.build_deck(analysis, out / "posture-brief.pptx")
    (out / "analysis.json").write_text(json.dumps(analysis, indent=2, default=str))
    return analysis


def _print_verification(results) -> None:
    if not results:
        print("Nothing to verify yet: tickets are checked against a LATER run than the one they were written from.")
        return
    print(f"{'ticket':8} {'status':10} {'baseline':>9} {'now':>9}  title")
    for r in results:
        base = "-" if r["baseline"] is None else f"{r['baseline']:,.0f}"
        now = "-" if r["current"] is None else f"{r['current']:,.0f}"
        print(f"WZ-{r['id']:<5} {r['status']:10} {base:>9} {now:>9}  {r['title']}")


def cmd_collect(args) -> int:
    s = config.from_env()
    api = wazuh_client.WazuhAPI(s.api_url, s.api_user, s.api_password, verify=s.verify_tls)
    idx = wazuh_client.Indexer(s.indexer_url, s.indexer_user, s.indexer_password, verify=s.verify_tls)
    if s.verify_tls is False:
        print("Note: TLS verification is off (fine for a lab on localhost; set WAZUH_VERIFY_TLS to a CA file otherwise).")
    snap = wazuh_client.collect(api, idx, s.alert_days)
    conn = db.connect(args.db or s.db_path)
    run_id = db.save_snapshot(conn, snap, label=args.label)
    print(f"Saved run #{run_id}: {len(snap.agents)} agents, {len(snap.sca_failed)} failed checks, "
          f"{sum(r['count'] for r in snap.vuln_severity):,} findings, {len(snap.alerts)} alert rules.")
    return 0


def cmd_explore(args) -> int:
    s = config.from_env()
    idx = wazuh_client.Indexer(s.indexer_url, s.indexer_user, s.indexer_password, verify=s.verify_tls)
    print("\n".join(wazuh_client.explore(idx)))
    print("\nCompare these field names with F in wazuh_report/wazuh_client.py; edit F if any differ.")
    return 0


def cmd_report(args) -> int:
    conn = db.connect(args.db or config.default_db_path())
    analysis = run_report(conn, args.out, args.run, args.max, _make_narrator(args))
    print(f"Run #{analysis['run']['id']}: wrote {len(analysis['improvements'])} tickets and a deck to {args.out}/")
    for imp in analysis["improvements"]:
        print(f"  WZ-{imp['id']}  [{imp['topic']}]  {imp['title']}")
    for n in analysis["notes"]:
        print(f"  note: {n}")
    return 0


def cmd_log_fix(args) -> int:
    conn = db.connect(args.db or config.default_db_path())
    fix_id = db.add_fix(conn, args.agent, args.area, args.text, args.ref)
    print(f"Logged change #{fix_id} for {args.agent}.")
    return 0


def cmd_verify(args) -> int:
    conn = db.connect(args.db or config.default_db_path())
    _print_verification(verify.verify_all(conn))
    return 0


def cmd_demo(args) -> int:
    path = Path(args.db or "demo.db")
    if path.exists():
        path.unlink()
    conn = db.connect(str(path))
    run1, run2 = sample.sample_snapshots()
    print("SAMPLE DATA: modelled on the home lab; not read from a live Wazuh server.")
    id1 = db.save_snapshot(conn, run1, label="sample baseline")
    first = analyze.analyze(conn, run_id=id1)
    db.save_improvements(conn, id1, first["improvements"])
    for fix in sample.SAMPLE_FIXES:
        db.add_fix(conn, **fix)
    id2 = db.save_snapshot(conn, run2, label="sample after changes")
    analysis = run_report(conn, args.out, id2, args.max, _make_narrator(args))
    print(f"Wrote {len(analysis['improvements'])} tickets and a deck to {args.out}/")
    print("\nVerification of the tickets written from the baseline run:")
    _print_verification(verify.verify_all(conn))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wazuh_report", description=__doc__)
    p.add_argument("--db", help="SQLite file (default: WAZUH_REPORT_DB or wazuh_report.db)")
    sub = p.add_subparsers(dest="cmd", required=True)

    c = sub.add_parser("collect", help="read Wazuh and store a new run")
    c.add_argument("--label", help="optional note stored with the run")
    c.set_defaults(func=cmd_collect)

    c = sub.add_parser("explore", help="print real field names from the indexer")
    c.set_defaults(func=cmd_explore)

    def add_report_options(c):
        c.add_argument("--out", default="out", help="output folder")
        c.add_argument("--max", type=int, default=5, help="maximum number of improvements")
        c.add_argument("--narrator", choices=["none", "ollama"], default="none",
                       help="optional local model for plain-language text")
        c.add_argument("--model", help="local model name for --narrator ollama")
        c.add_argument("--ollama-url", help="default http://localhost:11434")

    c = sub.add_parser("report", help="analyze the latest run, write tickets and a deck")
    c.add_argument("--run", type=int, help="run id (default: latest)")
    add_report_options(c)
    c.set_defaults(func=cmd_report)

    c = sub.add_parser("log-fix", help="record a change you made, so reports can show it")
    c.add_argument("--agent", required=True)
    c.add_argument("--area", required=True, help="for example configuration, patching, detection")
    c.add_argument("--text", required=True)
    c.add_argument("--ref", help="optional reference such as check ids")
    c.set_defaults(func=cmd_log_fix)

    c = sub.add_parser("verify", help="check old tickets against the latest run")
    c.set_defaults(func=cmd_verify)

    c = sub.add_parser("demo", help="run everything on built-in SAMPLE data (no Wazuh needed)")
    add_report_options(c)
    c.set_defaults(func=cmd_demo)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (wazuh_client.WazuhError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
