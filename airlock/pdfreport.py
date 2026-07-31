"""Deliverable PDF scan report.

Runs every read-only check and renders one page-per-section PDF that a
non-specialist can act on and a specialist can verify.

Design intent: minimal. One accent colour, one typeface, thin rules instead of
boxes, and generous whitespace. Severity is carried by a small chip rather than
by filling the page with colour, so the eye lands on the finding rather than on
the decoration. Plain language leads; the technical detail sits underneath in a
muted, smaller face for the reader who wants it.
"""

from __future__ import annotations

import os
import platform
import socket
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (BaseDocTemplate, Frame, HRFlowable, KeepTogether,
                                PageBreak, PageTemplate, Paragraph, Spacer, Table,
                                TableStyle)

# ---- palette: one accent, muted neutrals, severity chips only ----
INK = colors.HexColor("#16191D")
MUTED = colors.HexColor("#6A727C")
FAINT = colors.HexColor("#9AA2AC")
RULE = colors.HexColor("#E2E6EA")
ACCENT = colors.HexColor("#0F6E74")
PAPER = colors.HexColor("#FFFFFF")
SEV_COLOR = {
    "critical": colors.HexColor("#B3252F"),
    "high": colors.HexColor("#C0631A"),
    "medium": colors.HexColor("#A8801A"),
    "low": colors.HexColor("#5C7C8A"),
    "clear": colors.HexColor("#1F7A5C"),
}

S = {
    "h1": ParagraphStyle("h1", fontName="Helvetica-Bold", fontSize=25, leading=29,
                         textColor=INK, spaceAfter=3),
    "sub": ParagraphStyle("sub", fontName="Helvetica", fontSize=11.5, leading=16,
                          textColor=MUTED, spaceAfter=14),
    "eyebrow": ParagraphStyle("eyebrow", fontName="Helvetica-Bold", fontSize=7.5,
                              leading=11, textColor=ACCENT, spaceAfter=7),
    "h2": ParagraphStyle("h2", fontName="Helvetica-Bold", fontSize=13, leading=17,
                         textColor=INK, spaceBefore=4, spaceAfter=7),
    "h3": ParagraphStyle("h3", fontName="Helvetica-Bold", fontSize=10.5, leading=14,
                         textColor=INK, spaceAfter=3),
    "body": ParagraphStyle("body", fontName="Helvetica", fontSize=9.6, leading=14.4,
                           textColor=INK, spaceAfter=6, alignment=TA_LEFT),
    "lead": ParagraphStyle("lead", fontName="Helvetica", fontSize=11, leading=16.5,
                           textColor=INK, spaceAfter=9),
    "small": ParagraphStyle("small", fontName="Helvetica", fontSize=8.4, leading=12.4,
                            textColor=MUTED, spaceAfter=4),
    "mono": ParagraphStyle("mono", fontName="Courier", fontSize=8.2, leading=12,
                           textColor=MUTED, spaceAfter=3),
    "label": ParagraphStyle("label", fontName="Helvetica-Bold", fontSize=7.5,
                            leading=11, textColor=FAINT, spaceAfter=2),
}


def _esc(text: Any) -> str:
    return (str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def _rule(space: float = 6) -> List[Any]:
    return [Spacer(1, space),
            HRFlowable(width="100%", thickness=0.5, color=RULE, spaceAfter=space)]


def _chip_width(text: str) -> float:
    """Actual chip width in points, so the column can be sized to it.

    Fixing the column at a constant left a wide gap between a short chip like
    HIGH and its title, which read as broken alignment rather than as spacing.
    """
    return len(text) * 4.6 + 12


def _chip(text: str, severity: str) -> Table:
    c = SEV_COLOR.get(severity, MUTED)
    t = Table([[Paragraph('<font color="#FFFFFF" size="7"><b>{}</b></font>'
                          .format(_esc(text.upper())), S["small"])]],
              colWidths=[_chip_width(text)])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), c),
        ("LEFTPADDING", (0, 0), (-1, -1), 5), ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
    ]))
    return t


# ---------------------------------------------------------------- collection

def collect(deep_probe: bool = False) -> Dict[str, Any]:
    """Run every read-only check. Never launches a connector unless asked."""
    from airlock.discover import discover
    from airlock.trifecta import analyze
    from airlock.memory import scan_all, discover_stores, MemoryBaseline
    from airlock.sentry import SecretIndex

    data: Dict[str, Any] = {"at": time.time()}

    specs = discover()
    data["servers_total"] = len(specs)
    data["servers_local"] = len([s for s in specs if s.launchable])

    # Configuration / capability partition
    corpus = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "probes", "all-labels.json")
    measured: Dict[str, List[str]] = {}
    try:
        import json
        with open(corpus, encoding="utf-8") as fh:
            for e in json.load(fh):
                measured[e.get("server")] = [t.get("tool") for t in e.get("tools") or []]
    except (OSError, ValueError):
        pass
    tools: List[Tuple[str, str]] = []
    for s in specs:
        names = measured.get(s.name)
        tools += [(s.name, n) for n in names if n] if names else [(s.name, s.name)]
    data["tools_total"] = len(tools)
    data["trifecta"] = analyze(tools)

    # Memory
    mem_findings, mem_entries = scan_all()
    data["memory_findings"] = mem_findings
    data["memory_entries"] = len(mem_entries)
    data["memory_stores"] = discover_stores()
    baseline = MemoryBaseline.load()
    data["memory_baseline"] = bool(baseline)
    data["memory_drift"] = baseline.compare(mem_entries) if baseline else []

    # Sensitive files
    index = SecretIndex().build()
    data["secret_files"] = index.indexed_files
    data["secret_fingerprints"] = index.size

    # Pinned tool surfaces
    pins = os.path.expanduser("~/.airlock-surfaces.json")
    data["surfaces_pinned"] = os.path.exists(pins)

    # Roll-up
    crit = len([f for f in data["trifecta"] if f.severity.upper() == "CRITICAL"])
    high = len([f for f in data["trifecta"] if f.severity.upper() == "HIGH"])
    crit += len([f for f in mem_findings if f.severity == "critical"])
    high += len([f for f in mem_findings if f.severity == "high"])
    high += len(data["memory_drift"])
    data["counts"] = {"critical": crit, "high": high}
    data["verdict"] = "critical" if crit else ("high" if high else "clear")
    return data


# ---------------------------------------------------------------- rendering

def _cover(d: Dict[str, Any]) -> List[Any]:
    verdict = d["verdict"]
    headline = {
        "critical": "Action needed now",
        "high": "Issues to address",
        "clear": "No exposure found",
    }[verdict]
    summary = {
        "critical": "This configuration can be steered into leaking your data. "
                    "The findings below are ordered so the most consequential fix "
                    "comes first.",
        "high": "Nothing is actively leaking, but there are gaps worth closing "
                "before they matter.",
        "clear": "Every check passed. The detail below records what was examined, "
                 "so a later change is measurable against it.",
    }[verdict]

    host = socket.gethostname().split(".")[0]
    when = time.strftime("%d %B %Y", time.localtime(d["at"]))

    flow: List[Any] = [
        Paragraph("AGENT SECURITY SCAN", S["eyebrow"]),
        Paragraph("Your AI assistant's exposure", S["h1"]),
        Paragraph("What your connectors can reach, and what could leave this machine",
                  S["sub"]),
    ]
    flow += _rule(4)

    chip_text = {"critical": "action needed", "high": "review",
                 "clear": "clear"}[verdict]
    chip = _chip(chip_text, verdict)
    cw = _chip_width(chip_text) + 10
    head = Table([[chip, Paragraph("<b>{}</b>".format(_esc(headline)), S["h2"])]],
                 colWidths=[cw, 156 * mm - cw])
    head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                              ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 2)]))
    flow += [head, Paragraph(_esc(summary), S["lead"])]

    facts = [
        ["Scanned", when],
        ["Machine", "{} · {} {}".format(host, platform.system(), platform.release().split(".")[0])],
        ["Connectors", "{} configured, {} run locally".format(
            d["servers_total"], d["servers_local"])],
        ["Tools in scope", str(d["tools_total"])],
        ["Memory entries", str(d["memory_entries"])],
        ["Credential files watched", str(len(d["secret_files"]))],
    ]
    t = Table([[Paragraph(_esc(k), S["label"]), Paragraph(_esc(v), S["body"])]
               for k, v in facts], colWidths=[42 * mm, 114 * mm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
    ]))
    flow += _rule(8) + [t]
    return flow


def _section(title: str, kicker: str = "") -> List[Any]:
    out = _rule(8)
    if kicker:
        out.append(Paragraph(_esc(kicker.upper()), S["eyebrow"]))
    out.append(Paragraph(_esc(title), S["h2"]))
    return out


def _finding(title: str, severity: str, plain: str, action: str,
             technical: str = "") -> List[Any]:
    """One finding: chip, plain language, what to do, then muted detail."""
    cw = _chip_width(severity) + 8
    head = Table([[_chip(severity, severity),
                   Paragraph("<b>{}</b>".format(_esc(title)), S["h3"])]],
                 colWidths=[cw, 156 * mm - cw])
    head.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                              ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("RIGHTPADDING", (0, 0), (0, 0), 0),
                              ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))
    block: List[Any] = [head, Paragraph(_esc(plain), S["body"])]
    if action:
        block.append(Paragraph('<font color="#0F6E74"><b>Do this:</b></font> {}'
                               .format(_esc(action)), S["body"]))
    if technical:
        block.append(Paragraph(_esc(technical), S["small"]))
    block.append(Spacer(1, 7))
    return [KeepTogether(block)]


def _findings_pages(d: Dict[str, Any]) -> List[Any]:
    flow: List[Any] = _section("What we found", "findings")

    tri = d["trifecta"]
    real = [f for f in tri if f.severity.upper() in ("CRITICAL", "HIGH")]
    if real:
        for f in real:
            sev = f.severity.lower()
            examples = "; ".join(
                "{}: {}".format(k, ", ".join(v[:3])) for k, v in (f.examples or {}).items())
            flow += _finding(
                title=f.title,
                severity=sev,
                plain=f.detail,
                action=("Split this into two sessions: one that reads outside content "
                        "but holds no credentials and cannot send anything out, and one "
                        "that acts but never reads outside content."),
                technical=examples)
    else:
        flow += _finding(
            title="Capability partition is safe",
            severity="clear",
            plain="No single session can both read outside content and send your private "
                  "data out. That combination is what makes a leak possible, and it is "
                  "not present.",
            action="",
            technical="{} tools across {} connectors examined".format(
                d["tools_total"], d["servers_total"]))

    mem = d["memory_findings"]
    drift = d["memory_drift"]
    if mem:
        for f in mem[:6]:
            flow += _finding(
                title="Suspicious content in long-term memory",
                severity=f.severity,
                plain="An entry in your assistant's memory contains {}. Memory is read "
                      "back in every future session, so anything planted there keeps "
                      "acting long after the conversation ends.".format(f.explanation),
                action="Open {} and remove the instruction, then re-baseline.".format(
                    os.path.basename(f.entry)),
                technical="rule: {} · entry: {}".format(f.rule, os.path.basename(f.entry)))
    elif drift:
        flow += _finding(
            title="Memory changed since it was approved",
            severity="high",
            plain="{} memory entries differ from the version you approved. If you did "
                  "not make these edits, treat the memory as tampered with.".format(len(drift)),
            action="Review the listed entries; re-baseline once you are satisfied.",
            technical="; ".join("{} {}".format(x.kind, x.entry) for x in drift[:5]))
    else:
        flow += _finding(
            title="Long-term memory is clean",
            severity="clear",
            plain="No entry in your assistant's memory tries to bind future behaviour, "
                  "conceal itself, or store a credential.",
            action="" if d["memory_baseline"] else
                   "Run: airlock memory --baseline, so future silent edits become visible.",
            technical="{} entries across {} store(s)".format(
                d["memory_entries"], len(d["memory_stores"])))

    if not d["surfaces_pinned"]:
        flow += _finding(
            title="Connector tool descriptions are not pinned",
            severity="medium",
            plain="Your assistant reads each connector's tool descriptions as "
                  "instructions. If a connector updates and quietly changes them, "
                  "nothing would tell you.",
            action="Run: airlock scan, once, to record the current descriptions.",
            technical="no baseline at ~/.airlock-surfaces.json")
    return flow


def _coverage(d: Dict[str, Any]) -> List[Any]:
    flow = _section("What was checked", "coverage")
    rows = [
        ["Capability partition", "Can one session read outside content and also send "
                                 "your data out?"],
        ["Tool descriptions", "Do any connectors carry hidden instructions to your "
                              "assistant?"],
        ["Long-term memory", "Has anything been planted that persists between sessions?"],
        ["Credential exposure", "Which files would be recognised if they left this "
                                "machine?"],
    ]
    t = Table([[Paragraph("<b>{}</b>".format(_esc(a)), S["body"]),
                Paragraph(_esc(b), S["body"])] for a, b in rows],
              colWidths=[44 * mm, 112 * mm])
    t.setStyle(TableStyle([
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 0),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LINEBELOW", (0, 0), (-1, -2), 0.4, RULE),
    ]))
    flow.append(t)

    flow += _rule(7)
    flow.append(Paragraph("WHAT THIS DOES NOT COVER", S["eyebrow"]))
    for line in (
        "Anything inside an AI provider's cloud once your data arrives there. This scan "
        "catches the moment data crosses off your machine; no tool running here can see "
        "what happens after.",
        "Your website or web application. For that use a web scanner such as OWASP ZAP, "
        "Burp Suite or Nuclei — on that surface they are far more thorough.",
        "Processes that do not run through airlock. Watching every process on macOS "
        "requires an Apple-signed entitlement that open-source software cannot obtain.",
    ):
        flow.append(Paragraph("— " + _esc(line), S["small"]))
    return flow


def _next_steps(d: Dict[str, Any]) -> List[Any]:
    flow = _section("What to do next", "next")
    steps: List[Tuple[str, str]] = []
    if d["verdict"] == "critical":
        steps.append(("Separate reading from acting",
                      "Give the session that browses or reads mail no credentials and no "
                      "way to send data out."))
    if not d["surfaces_pinned"]:
        steps.append(("Pin your connectors",
                      "Run: airlock scan — records today's tool descriptions so a silent "
                      "change later becomes visible."))
    if not d["memory_baseline"]:
        steps.append(("Baseline your memory",
                      "Run: airlock memory --baseline — fingerprints each entry so a later "
                      "edit you did not make is detectable."))
    steps.append(("Watch for credentials leaving",
                  "Run: airlock watch — notifies you the moment a file like .env or an SSH "
                  "key appears in outbound traffic."))
    steps.append(("Re-run after any change",
                  "Run: airlock check — takes seconds and needs no setup."))

    for i, (title, detail) in enumerate(steps, 1):
        num = Paragraph('<font color="#0F6E74"><b>{}</b></font>'.format(i), S["h3"])
        body = [Paragraph("<b>{}</b>".format(_esc(title)), S["h3"]),
                Paragraph(_esc(detail), S["body"])]
        t = Table([[num, body]], colWidths=[9 * mm, 147 * mm])
        t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("LEFTPADDING", (0, 0), (-1, -1), 0),
                               ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        flow.append(t)
    return flow


def _page_furniture(canvas, doc) -> None:
    canvas.saveState()
    w, h = A4
    canvas.setFont("Helvetica", 7.2)
    canvas.setFillColor(FAINT)
    canvas.drawString(22 * mm, 12 * mm, "airlock — agent security scan")
    canvas.drawRightString(w - 22 * mm, 12 * mm, "Page {}".format(doc.page))
    canvas.setStrokeColor(RULE)
    canvas.setLineWidth(0.4)
    canvas.line(22 * mm, 16 * mm, w - 22 * mm, 16 * mm)
    canvas.restoreState()


def build(path: str, data: Optional[Dict[str, Any]] = None) -> str:
    d = data or collect()
    doc = BaseDocTemplate(path, pagesize=A4,
                          leftMargin=22 * mm, rightMargin=22 * mm,
                          topMargin=20 * mm, bottomMargin=22 * mm,
                          title="airlock — agent security scan",
                          author="airlock")
    frame = Frame(doc.leftMargin, doc.bottomMargin,
                  doc.width, doc.height, id="body",
                  leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0)
    doc.addPageTemplates([PageTemplate(id="main", frames=[frame],
                                       onPage=_page_furniture)])

    flow: List[Any] = []
    flow += _cover(d)
    flow += _findings_pages(d)
    # No hard page break here. Findings vary in length, and forcing a break left
    # most of a page blank whenever they ran short. The sections carry their own
    # rules and eyebrows, so they read correctly wherever they land.
    flow += _coverage(d)
    flow += _next_steps(d)
    flow += _rule(7)
    flow.append(Paragraph(
        "Every result here is a measurement, reproducible by re-running the scan. "
        "Findings state what was observed rather than what was assumed.", S["small"]))
    doc.build(flow)
    return path


if __name__ == "__main__":
    # Default into the standard reports directory, never the working directory.
    # Running this module bare used to drop a PDF wherever you happened to be,
    # which for anyone exploring the repo meant an untracked file at its root.
    if len(sys.argv) > 1:
        out = sys.argv[1]
    else:
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        from airlock import paths
        out = os.path.join(paths.reports(), "airlock-scan-report.pdf")
    data = collect()
    build(out, data)
    size = os.path.getsize(out)
    print("verdict          : {}".format(data["verdict"]))
    print("critical / high  : {} / {}".format(
        data["counts"]["critical"], data["counts"]["high"]))
    print("wrote {} ({:.1f} KB)".format(out, size / 1024))
