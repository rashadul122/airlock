"""Report DATA and a dependency-free renderer.

Split out of pdfreport.py because that module imports reportlab at module scope
for its drawing types. Everything here needs only the standard library, so
`airlock report` can gather findings and produce a report on a machine that
never installed the optional PDF extra - which is most machines, since the
README promises no dependencies.

Guarding the reportlab import alone was not enough and the attempt is instructive:
the palette, then the paragraph styles, then the next thing all used the library
at module level, so each fix revealed another. Separating the layers removes the
class of bug instead of the instances.
"""

from __future__ import annotations

import os
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

if __package__ in (None, ""):
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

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


def build_text(path: str, data: Optional[Dict[str, Any]] = None) -> str:
    """Render the same report as Markdown. No dependencies, always available.

    The PDF is nicer; this is what makes the command dependable. A report you
    cannot produce because an optional library is missing is not a deliverable,
    and telling someone to `pip install` before they can see their own findings
    puts a step between them and the thing they came for.
    """
    d = data if data is not None else collect()
    counts = d.get("counts", {})
    verdict = str(d.get("verdict", "unknown")).upper()
    when = time.strftime("%d %B %Y", time.localtime(d.get("at", time.time())))

    out: List[str] = [
        "# Agent security scan", "",
        "**Verdict: {}**  ·  {} critical, {} high  ·  {}".format(
            verdict, counts.get("critical", 0), counts.get("high", 0), when), "",
        "| | |", "|---|---|",
        "| Connectors | {} configured, {} run locally |".format(
            d.get("servers_total", 0), d.get("servers_local", 0)),
        "| Tools in scope | {} |".format(d.get("tools_total", 0)),
        "| Memory entries | {} |".format(d.get("memory_entries", 0)),
        "| Credential files watched | {} |".format(len(d.get("secret_files") or [])),
        "",
    ]

    findings = list(d.get("trifecta") or [])
    out.append("## Findings")
    out.append("")
    if not findings:
        out.append("No capability-partition violation was detected.")
        out.append("")
    for f in findings:
        out.append("### {} — {}".format(
            str(getattr(f, "severity", "")).upper(), getattr(f, "title", "")))
        out.append("")
        out.append(str(getattr(f, "detail", "")))
        out.append("")
        for leg, items in (getattr(f, "examples", {}) or {}).items():
            out.append("- **{}**: {}".format(leg, ", ".join(items[:6])))
        out.append("")

    mem = list(d.get("memory_findings") or [])
    if mem:
        out.append("## Long-term memory")
        out.append("")
        for m in mem:
            out.append("- **{}** {} ({})".format(
                str(getattr(m, "severity", "")).upper(),
                getattr(m, "explanation", ""), getattr(m, "entry", "")))
        out.append("")

    out += ["## Coverage", "",
            "This report covers agent configuration, connector tool surfaces,",
            "skills, hooks, instructions and long-term memory. It does not cover",
            "what happens inside a model provider's cloud after data leaves this",
            "machine, and it is not a web-application scan.", ""]

    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(out))
    return path
