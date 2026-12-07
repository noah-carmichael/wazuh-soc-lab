"""Presentation builder: a short deck of the data behind each decision."""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.chart.data import CategoryChartData
from pptx.dml.color import RGBColor
from pptx.enum.chart import XL_CHART_TYPE, XL_LEGEND_POSITION
from pptx.util import Inches, Pt

from .analyze import TOPIC_LABEL
from .models import SEVERITIES

NAVY = RGBColor(0x1F, 0x2A, 0x44)
ACCENT = RGBColor(0x1F, 0x4E, 0x79)
TEXT = RGBColor(0x22, 0x2B, 0x36)
MUTED = RGBColor(0x5F, 0x6B, 0x7A)
PREV = RGBColor(0x9A, 0xA5, 0xB1)
ZEBRA = RGBColor(0xF3, 0xF5, 0xF8)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
FONT = "Calibri"


def _clip(text: str, n: int) -> str:
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"


def _text(slide, x, y, w, h, text, size=16, bold=False, italic=False, color=TEXT):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    run = tf.paragraphs[0].add_run()
    run.text = text
    f = run.font
    f.size, f.bold, f.italic, f.name = Pt(size), bold, italic, FONT
    f.color.rgb = color
    return box


def _bullets(slide, x, y, w, h, items, size=15, color=TEXT):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        run = p.add_run()
        run.text = "•  " + item
        run.font.size, run.font.name = Pt(size), FONT
        run.font.color.rgb = color
        p.space_after = Pt(6)
    return box


def _slide(prs, title: str, footer: str):
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    _text(slide, 0.6, 0.35, 12.1, 0.9, title, size=30, bold=True, color=NAVY)
    bar = slide.shapes.add_shape(1, Inches(0.6), Inches(1.2), Inches(12.1), Inches(0.05))
    bar.fill.solid()
    bar.fill.fore_color.rgb = ACCENT
    bar.line.fill.background()
    _text(slide, 0.6, 7.0, 12.1, 0.3, footer, size=10, color=MUTED)
    return slide


def _cell(cell, text, size=13, bold=False, color=TEXT, fill=None):
    cell.text = ""
    run = cell.text_frame.paragraphs[0].add_run()
    run.text = text
    run.font.size, run.font.bold, run.font.name = Pt(size), bold, FONT
    run.font.color.rgb = color
    if fill is not None:
        cell.fill.solid()
        cell.fill.fore_color.rgb = fill


def _table(slide, x, y, w, header, rows, col_widths, size=13):
    shape = slide.shapes.add_table(len(rows) + 1, len(header), Inches(x), Inches(y), Inches(w), Inches(0.5 * (len(rows) + 1)))
    table = shape.table
    for j, cw in enumerate(col_widths):
        table.columns[j].width = Inches(cw)
    for j, h in enumerate(header):
        _cell(table.cell(0, j), h, size=size, bold=True, color=WHITE, fill=NAVY)
    for i, row in enumerate(rows, start=1):
        for j, value in enumerate(row):
            _cell(table.cell(i, j), value, size=size, fill=ZEBRA if i % 2 == 0 else WHITE)
    return table


def _arrow(prev, cur, fmt="{:,}") -> str:
    if prev is None:
        return fmt.format(cur)
    return f"{fmt.format(prev)} → {fmt.format(cur)}"


def _chart(slide, agent, prev_run, run):
    data = CategoryChartData()
    data.categories = SEVERITIES
    has_prev = bool(agent.get("prev"))
    if has_prev:
        data.add_series(f"Run #{prev_run['id']} ({prev_run['taken_at'][:10]})", [agent["prev"]["vuln"][s] for s in SEVERITIES])
    data.add_series(f"Run #{run['id']} ({run['taken_at'][:10]})", [agent["vuln"][s] for s in SEVERITIES])
    frame = slide.shapes.add_chart(XL_CHART_TYPE.COLUMN_CLUSTERED, Inches(0.6), Inches(1.5), Inches(7.9), Inches(5.2), data)
    chart = frame.chart
    chart.has_legend = True
    chart.legend.position = XL_LEGEND_POSITION.BOTTOM
    chart.legend.include_in_layout = False
    chart.legend.font.size = Pt(12)
    plot = chart.plots[0]
    plot.has_data_labels = True
    plot.data_labels.font.size = Pt(11)
    plot.data_labels.number_format = "#,##0"
    plot.data_labels.number_format_is_linked = False
    chart.category_axis.tick_labels.font.size = Pt(12)
    chart.value_axis.tick_labels.font.size = Pt(11)
    chart.value_axis.has_major_gridlines = False
    colors = [PREV, ACCENT] if has_prev else [ACCENT]
    for series, color in zip(plot.series, colors):
        series.format.fill.solid()
        series.format.fill.fore_color.rgb = color


def build_deck(analysis: dict, path) -> Path:
    run, prev_run = analysis["run"], analysis.get("prev_run")
    footer = f"Generated from Wazuh data by wazuh_report · run #{run['id']}" + (f" · {run['label'].upper()}" if run.get("label") else "")
    prs = Presentation()
    prs.slide_width, prs.slide_height = Inches(13.333), Inches(7.5)

    # 1. title
    s = _slide(prs, "Security posture brief", footer)
    sub = f"{len(analysis['agents'])} machines · run #{run['id']} ({run['taken_at'][:10]})"
    if prev_run:
        sub += f" compared with run #{prev_run['id']} ({prev_run['taken_at'][:10]})"
    _text(s, 0.6, 2.2, 12.1, 0.8, sub, size=22, color=MUTED)
    _text(s, 0.6, 3.2, 12.1, 1.4,
          "What the scans show, what to change first, and how we will know it worked.", size=20)
    if run.get("label"):
        _text(s, 0.6, 5.2, 12.1, 0.6, f"Data set: {run['label']}", size=16, bold=True, color=ACCENT)

    # 2. where we stand
    s = _slide(prs, "Where we stand", footer)
    rows = []
    for a in analysis["agents"]:
        prev = a.get("prev")
        sca, psca = a["sca"], (prev or {}).get("sca")
        rows.append([
            a["name"], _clip(a["os"], 34),
            _arrow(round(psca["score"]) if psca else None, round(sca["score"]), "{}%") if sca else "n/a",
            _arrow(psca["failed"] if psca else None, sca["failed"]) if sca else "n/a",
            _arrow(prev["vuln_total"] if prev else None, a["vuln_total"]),
            f"{a['vuln']['Unscored']:,}",
        ])
    _table(s, 0.6, 1.6, 12.1, ["Machine", "Operating system", "Config score", "Failed checks", "Findings", "Unscored"],
           rows, [1.9, 3.5, 1.7, 1.7, 1.9, 1.4])
    if analysis.get("summary_text"):
        _text(s, 0.6, 4.6, 12.1, 1.6, analysis["summary_text"], size=16, italic=True)
        _text(s, 0.6, 6.3, 12.1, 0.5,
              f"Plain-language summary written by a local model ({analysis.get('narrator')}); every number was checked against the data.",
              size=11, color=MUTED)

    # 2b. what Wazuh detected (attacks and suspicious activity, not vulnerability alerts)
    s = _slide(prs, "What Wazuh detected", footer)
    det = [(a["name"], al) for a in analysis["agents"] for al in a["top_alerts"]]
    det.sort(key=lambda r: (-r[1]["level"], -r[1]["count"], r[0]))
    if det:
        _table(s, 0.6, 1.6, 12.1, ["Machine", "Rule", "What it means", "Level", "Alerts", "MITRE ATT&CK"],
               [[name, al["rule_id"], _clip(al["description"], 58), str(al["level"]), f"{al['count']:,}", al["mitre"] or "-"]
                for name, al in det[:8]],
               [1.7, 0.9, 5.3, 0.8, 1.0, 2.4], size=12)
    else:
        _text(s, 0.6, 1.7, 12.1, 1.0, "No alerts other than vulnerability alerts in the collection window.", size=18)
    _text(s, 0.6, 6.35, 12.1, 0.6,
          "Highest-level alerts first. Counts cover the collection window. Vulnerability alerts are left out here "
          "because the patching slides already cover them.", size=11, color=MUTED)

    # 3. severity chart per machine
    for a in analysis["agents"]:
        if not a["vuln_total"]:
            continue
        s = _slide(prs, f"Vulnerabilities by severity: {a['name']}", footer)
        _chart(s, a, prev_run, run)
        bullets = [f"{_arrow((a.get('prev') or {}).get('vuln_total'), a['vuln_total'])} findings in total"]
        if a["os_bound_total"]:
            bullets.append(f"{round(100 * a['os_bound_total'] / a['vuln_total'])}% are in the operating system build, "
                           "which application updates cannot clear")
        if a["vuln"]["Unscored"]:
            bullets.append(f"{a['vuln']['Unscored']:,} have no severity score and are treated as unverified")
        if a["top_packages"]:
            t = a["top_packages"][0]
            bullets.append(f"Largest package: {_clip(t['package'], 44)} ({t['total']:,})")
        _bullets(s, 8.8, 1.7, 3.9, 4.8, bullets, size=15)

    # 4. one slide per improvement
    for n, imp in enumerate(analysis["improvements"], start=1):
        s = _slide(prs, f"{n}. {_clip(imp['title'], 62)}", footer)
        _text(s, 0.6, 1.45, 6.0, 0.4, f"What the data shows  ·  {TOPIC_LABEL[imp['topic']]}", size=17, bold=True, color=ACCENT)
        _text(s, 0.6, 1.9, 6.0, 1.5, imp["insight"], size=15)
        _bullets(s, 0.6, 3.5, 6.0, 2.6, [_clip(e, 105) for e in imp["evidence"][:5]], size=13, color=MUTED)
        _text(s, 6.9, 1.45, 5.8, 0.4, "Proposed change", size=17, bold=True, color=ACCENT)
        _text(s, 6.9, 1.9, 5.8, 2.2, imp["action"], size=15)
        _text(s, 6.9, 4.2, 5.8, 0.4, "How we will know it worked", size=17, bold=True, color=ACCENT)
        _text(s, 6.9, 4.65, 5.8, 1.4, imp["acceptance"], size=15)
        if imp.get("why"):
            _text(s, 0.6, 6.05, 12.1, 0.9, "Why this one (local AI): " + imp["why"], size=13, italic=True)
        elif imp.get("narrative"):
            _text(s, 0.6, 6.25, 12.1, 0.7, imp["narrative"], size=13, italic=True)

    # 5. what changed
    s = _slide(prs, "What changed since the last run", footer)
    if not prev_run:
        _text(s, 0.6, 1.7, 12.1, 1.0, "This is the first run, so there is nothing to compare yet.", size=18)
    else:
        items = [f"{_clip(f['description'], 120)}  ({f['agent_name']}, {f['logged_at'][:10]})" for f in analysis["fixes"][:6]]
        _text(s, 0.6, 1.45, 12.1, 0.4, "Changes logged by hand", size=17, bold=True, color=ACCENT)
        _bullets(s, 0.6, 1.9, 12.1, 2.6, items or ["No changes were logged between these runs."], size=14)
        _text(s, 0.6, 4.4, 12.1, 0.4, "What the scans measured", size=17, bold=True, color=ACCENT)
        deltas = []
        for a in analysis["agents"]:
            p = a.get("prev") or {}
            part = f"{a['name']}: findings {_arrow(p.get('vuln_total'), a['vuln_total'])}"
            if a["sca"] and p.get("sca"):
                part += f"; config score {_arrow(round(p['sca']['score']), round(a['sca']['score']), '{}%')}"
            deltas.append(part)
        _bullets(s, 0.6, 4.85, 12.1, 2.0, deltas, size=14)

    # 6. notes
    s = _slide(prs, "Data notes and limits", footer)
    notes = list(analysis["notes"])
    if analysis.get("summary_note"):
        notes.append(f"Local-model summary was not used: {analysis['summary_note']}")
    notes.append("Numbers come straight from Wazuh and are computed by code; ranking weights are fixed constants in the tool.")
    if analysis.get("narrator", "none") == "none":
        notes.append("All wording on these slides is templated; no AI-written text is included.")
    _bullets(s, 0.6, 1.6, 12.1, 5.2, [_clip(n, 190) for n in notes[:9]], size=15)

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    prs.save(path)
    return path
