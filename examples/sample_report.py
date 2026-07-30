#!/usr/bin/env python3
"""Render the sample report in `reports/` from a fictional configuration.

Every report airlock produces describes a real machine, which makes a real one a
poor thing to commit: a scan report is a map of which connectors someone runs and
exactly which of them chain into an exploit path. Publishing your own is handing
an attacker the reconnaissance step.

So the committed sample is generated from `FIXTURE` below - a fictional company's
setup - but it is not a mockup. It runs through `trifecta.analyze` and
`pdfreport.build`, the same functions your own `airlock report` calls. The
findings are genuinely derived, not written by hand: change the fixture and the
verdict changes with it.

    python3 examples/sample_report.py

Run `airlock report` to get the same thing for your own machine. That one stays
on your disk.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from airlock.pdfreport import build          # noqa: E402
from airlock.trifecta import analyze         # noqa: E402

# A plausible mid-size setup: a support team whose assistant reads customer
# tickets, holds a database connection, and can post outward. Nothing exotic -
# this is the ordinary shape that produces the ordinary catastrophe.
FIXTURE = [
    ("github", "search_issues"), ("github", "get_issue"),
    ("github", "create_issue_comment"), ("github", "list_pull_requests"),
    ("zendesk", "search_tickets"), ("zendesk", "get_ticket"),
    ("zendesk", "reply_to_ticket"),
    ("postgres", "query"), ("postgres", "list_tables"),
    ("fetch", "fetch_url"),
    ("slack", "post_message"), ("slack", "list_channels"),
    ("filesystem", "read_file"), ("filesystem", "write_file"),
    ("chrome-devtools", "navigate_page"), ("chrome-devtools", "click"),
]


def main() -> int:
    findings = analyze(FIXTURE)
    crit = len([f for f in findings if f.severity.upper() == "CRITICAL"])
    high = len([f for f in findings if f.severity.upper() == "HIGH"])

    data = {
        "at": time.time(),
        "servers_total": 6,
        "servers_local": 6,
        "tools_total": len(FIXTURE),
        "trifecta": findings,
        "memory_findings": [],
        "memory_entries": 42,
        "memory_stores": [("claude-md-memory", "~/.claude/memory")],
        "memory_baseline": True,
        "memory_drift": [],
        "secret_files": ["~/.ssh/id_rsa", "~/.aws/credentials", "~/.env"],
        "secret_fingerprints": 118,
        "surfaces_pinned": True,
        "counts": {"critical": crit, "high": high},
        "verdict": "critical" if crit else ("high" if high else "clear"),
    }

    out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "reports", "sample-report.pdf")
    path = build(os.path.normpath(out), data)
    print("  fixture      {} tools across {} servers".format(
        len(FIXTURE), data["servers_total"]))
    print("  verdict      {}".format(data["verdict"].upper()))
    print("  findings     {} critical, {} high".format(crit, high))
    for f in findings:
        print("    [{:<8}] {}".format(f.severity.upper(), f.title))
    print("  written      {}".format(path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
