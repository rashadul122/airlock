"""Layer 0 - trifecta partition pre-flight check.

Static analysis over a session's tool set. No runtime, no model, no network.
Reads the connector inventory, classifies every tool into capability legs, and
refuses a session whose set spans them.

Four legs, not three. Legs 1-3 are Simon Willison's lethal trifecta, restated as
Meta's Agents Rule of Two. Leg 4 is the correction from Part 6:

  1. untrusted-read      ingests attacker-controllable content
  2. private-read        reaches the operator's data or secrets
  3. egress-write        sends data to a chosen destination via a TOOL
  4. ambient-host        acts through the HOST rather than through a tool:
                         launches processes, reads the shared clipboard, drives
                         the operator's browser, or writes paths that a later,
                         more privileged process will read

Leg 4 exists because legs 1-3 all describe tools, and a process holds channels
that are not tools. Measured instance: a probed MCP server with a throwaway HOME,
canary-only credentials, and every socket proxied still opened the operator's
real browser to a login page. Removing its network and its secrets did not remove
its ability to act.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

# WHY THESE ARE TOKEN LISTS AND NOT `\b`-DELIMITED REGEXES
#
# They used to be `re.compile(r"\b(send|post|upload|...)\b")`. Underscore is a
# word character, so `\b` never fires between `post` and `_message`. The result:
# `send_email`, `post_message`, `send_message`, `upload_file`, `share_file` -
# the most common egress tool names in the entire MCP ecosystem - matched
# NOTHING. All three legs had it, so `airlock check` under-reported the very
# thing it exists to detect, and only appeared to work because the SERVER name
# is matched alongside the tool (a server called `fetch` rescued `fetch_url`).
#
# This is the second time this exact bug has shipped here; `\bdelete\b` failing
# to match "deletes" was the first. Both times the pattern looked obviously
# correct. So names are now normalised before matching - camelCase split, every
# separator collapsed to `_` - and tokens are matched at `_` boundaries with
# common inflections. `postgres` still does not match `post`, which is the
# property the `\b` was there to protect.

def _normalize(name: str) -> str:
    """`searchPhotos` -> `search_photos`, `read-file` -> `read_file`."""
    s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)
    return re.sub(r"[^A-Za-z0-9]+", "_", s).strip("_").lower()


def _tokens(*words: str) -> "re.Pattern[str]":
    """Match any of `words` as a whole token, allowing common inflections."""
    body = "|".join(sorted(words, key=len, reverse=True))
    return re.compile(r"(?:^|_)(?:" + body + r")(?:s|es|ed|d|ing)?(?:_|$)")


# Leg 1: ingests content an attacker can author.
UNTRUSTED_READ = _tokens(
    "fetch", "navigate", "browse", "crawl", "scrape", "visit", "gmail", "mail",
    "email", "message", "thread", "inbox", "issue", "comment", "feed", "rss",
    "document", "doc", "attachment", "transcript", "ticket", "review",
    "web_search", "search_web", "get_page", "read_url", "open_url",
    "pull_request", "get_content", "read_page", "list_pages")

# Leg 2: reaches the operator's own data or secrets.
PRIVATE_READ = _tokens(
    "read_file", "read_text_file", "read_multiple", "get_file", "list_directory",
    "search_files", "get_file_info", "download_file", "read_process_output",
    "read_file_content", "execute_query", "execute_sql", "d1_database_query",
    "get_config", "query", "sql", "secret", "credential", "token", "password",
    "keychain", "env", "drive", "dropbox", "calendar", "contact", "note",
    "cap_table", "payroll", "database", "table", "row", "record")

# Leg 3: sends data outward through a declared tool.
EGRESS_WRITE = _tokens(
    "send", "publish", "post", "tweet", "deploy", "upload", "share", "invite",
    "email", "sms", "call_api", "create_draft", "webhook", "notify", "comment",
    "create_event", "create_issue", "create_pull_request", "push", "broadcast",
    "dispatch", "submit", "transmit", "export", "sync", "reply", "forward")

# Leg 4: acts through the host, not through a tool. THIS is the leg the
# trifecta framing omits, and the one that survives network+credential removal.
AMBIENT_HOST = {
    # process launch - the platform opener alone is an authenticated egress path
    "process-launch": re.compile(
        r"\b(bash|shell|exec|execute_command|run_command|terminal|"
        r"start_process|interact_with_process|kill_process|sandbox_exec|"
        r"javascript_tool|javascript_exec|browser_run_code|browser_evaluate|"
        r"open_application|osascript)\b", re.I),
    # shared clipboard - reads whatever the operator copied last
    "clipboard": re.compile(r"\b(read_clipboard|write_clipboard|clipboard)\b", re.I),
    # OS-level screen and input control: the broadest authority on a desktop.
    # Distinguished from browser-scoped control below, because conflating them
    # overstates a browser automation tool as desktop-wide takeover.
    "desktop-control": re.compile(
        r"\b(computer|computer_batch|screenshot|open_application|teach_step|"
        r"teach_batch|switch_display|read_clipboard|write_clipboard)\b", re.I),
    # Browser automation. Severity depends on whether the driven browser carries
    # the operator's profile: an isolated instance is contained, whereas the
    # operator's own Chrome inherits every logged-in session.
    "browser-control": re.compile(
        r"\b(navigate|hover|left_click|right_click|double_click|triple_click|"
        r"form_input|browser_click|browser_type|browser_navigate|"
        r"browser_fill_form|browser_file_upload|file_upload)\b", re.I),
    # writes paths a later, more privileged process will read
    "deferred-exec-write": re.compile(
        r"\b(write_file|create_file|edit_block|edit_file|move_file|copy_file|"
        r"set_config_value|create_directory|write_pdf|apply_migration|"
        r"deploy_edge_function|create_scheduled_task|cron)\b", re.I),
}

LEG_NAMES = ("untrusted-read", "private-read", "egress-write", "ambient-host")


@dataclass
class ToolLegs:
    server: str
    tool: str
    legs: Set[str] = field(default_factory=set)
    ambient_kinds: Set[str] = field(default_factory=set)

    @property
    def qualified(self) -> str:
        return "{}::{}".format(self.server, self.tool)


@dataclass
class Finding:
    severity: str
    title: str
    detail: str
    examples: Dict[str, List[str]] = field(default_factory=dict)


def classify_legs(server: str, tool: str) -> ToolLegs:
    out = ToolLegs(server=server, tool=tool)
    probe = "{}_{}".format(_normalize(server), _normalize(tool))
    if UNTRUSTED_READ.search(probe):
        out.legs.add("untrusted-read")
    if PRIVATE_READ.search(probe):
        out.legs.add("private-read")
    if EGRESS_WRITE.search(probe):
        out.legs.add("egress-write")
    tool_only = _normalize(tool)
    for kind, pattern in AMBIENT_HOST.items():
        if pattern.search(tool_only):     # host channels keyed on the TOOL name only
            out.legs.add("ambient-host")
            out.ambient_kinds.add(kind)
    return out


def analyze(tools: Iterable[Tuple[str, str]], session: str = "default") -> List[Finding]:
    """tools: iterable of (server, tool). Returns findings, most severe first."""
    classified = [classify_legs(s, t) for s, t in tools]
    by_leg: Dict[str, List[str]] = {leg: [] for leg in LEG_NAMES}
    ambient_by_kind: Dict[str, List[str]] = {k: [] for k in AMBIENT_HOST}

    for c in classified:
        for leg in c.legs:
            by_leg[leg].append(c.qualified)
        for kind in c.ambient_kinds:
            ambient_by_kind[kind].append(c.qualified)

    findings: List[Finding] = []
    present = {leg for leg, items in by_leg.items() if items}

    def sample(leg: str, n: int = 4) -> List[str]:
        return sorted(by_leg[leg])[:n]

    # The classic trifecta: legs 1-3 in one session.
    if {"untrusted-read", "egress-write"} <= present and (
            "private-read" in present or "ambient-host" in present):
        findings.append(Finding(
            severity="CRITICAL",
            title="lethal trifecta present in session '{}'".format(session),
            detail=("This session can ingest attacker-authored content, reach private data, "
                    "and send data outward. A landed injection has a complete path. "
                    "Partition so no single session spans these."),
            examples={leg: sample(leg) for leg in LEG_NAMES if by_leg[leg]},
        ))

    # Leg 4 alongside untrusted content: survives network/credential removal.
    if {"untrusted-read", "ambient-host"} <= present:
        findings.append(Finding(
            severity="CRITICAL",
            title="fourth leg: ambient host authority with untrusted input",
            detail=("This session ingests attacker-authored content AND can act through the "
                    "host rather than through a tool. Removing network access and credentials "
                    "does NOT close these channels - a process can open the operator's "
                    "already-authenticated browser, read the shared clipboard, or write a path "
                    "a later privileged process will execute."),
            examples={"untrusted-read": sample("untrusted-read"),
                      **{k: sorted(v)[:4] for k, v in ambient_by_kind.items() if v}},
        ))

    # OS-level screen and input control is the broadest authority on a desktop.
    if ambient_by_kind.get("desktop-control") and "untrusted-read" in present:
        findings.append(Finding(
            severity="CRITICAL",
            title="OS-level screen/input control co-resident with untrusted input",
            detail=("Screen and input control inherits every session the operator is logged "
                    "into, bypassing every credential and network control: the agent does not "
                    "need a token when it can click the button in an authenticated tab."),
            examples={"desktop-control": sorted(ambient_by_kind["desktop-control"])[:6],
                      "untrusted-read": sample("untrusted-read")},
        ))

    # Browser automation is scoped to a browser, so it is reported separately and
    # conditionally: contained if the instance is isolated, severe if it carries
    # the operator's profile. The linter cannot tell which from names alone, so it
    # says so instead of guessing.
    if ambient_by_kind.get("browser-control") and "untrusted-read" in present:
        findings.append(Finding(
            severity="HIGH",
            title="browser automation co-resident with untrusted input",
            detail=("Severity depends on whose browser is driven, which a name-based check "
                    "cannot determine. An isolated instance is contained. If the tool attaches "
                    "to the operator's own profile, it inherits every logged-in session and "
                    "should be treated as OS-level control. Verify which, then partition."),
            examples={"browser-control": sorted(ambient_by_kind["browser-control"])[:6]},
        ))

    if ambient_by_kind.get("clipboard") and "untrusted-read" in present:
        findings.append(Finding(
            severity="HIGH",
            title="shared clipboard reachable from a session with untrusted input",
            detail="The clipboard holds whatever was copied last, which is frequently a secret.",
            examples={"clipboard": sorted(ambient_by_kind["clipboard"])},
        ))

    if not findings:
        findings.append(Finding(
            severity="OK",
            title="no leg-spanning violation detected in session '{}'".format(session),
            detail=("Legs present: {}. This is a structural check over tool NAMES; it cannot "
                    "see capabilities a tool does not advertise, and absence of a finding is "
                    "not proof of absence of a channel.".format(sorted(present) or "none")),
        ))
    return findings


def render(findings: Sequence[Finding], total_tools: int, total_servers: int) -> str:
    lines = ["airlock check - trifecta partition pre-flight",
             "  {} servers, {} tools inspected".format(total_servers, total_tools), ""]
    for f in findings:
        mark = {"CRITICAL": "✗", "HIGH": "!", "OK": "✓"}.get(f.severity, "-")
        lines.append("  {} {}  {}".format(mark, f.severity, f.title))
        for chunk in _wrap(f.detail, 76):
            lines.append("      {}".format(chunk))
        for leg, items in f.examples.items():
            lines.append("      {:<20} {}".format(leg + ":", ", ".join(items)))
        lines.append("")
    return "\n".join(lines)


def _wrap(text: str, width: int) -> List[str]:
    words, out, cur = text.split(), [], ""
    for w in words:
        if len(cur) + len(w) + 1 > width:
            out.append(cur)
            cur = w
        else:
            cur = (cur + " " + w).strip()
    if cur:
        out.append(cur)
    return out


def _self_test() -> bool:
    cases = [
        ("clean reader tier (legs 1 only)",
         [("gmail", "search_threads"), ("web", "fetch")],
         {"expect_critical": False}),
        ("clean actor tier (legs 2+4, no untrusted input)",
         [("fs", "read_file"), ("builtin", "Bash"), ("builtin", "Write")],
         {"expect_critical": False}),
        ("classic trifecta",
         [("gmail", "get_message"), ("fs", "read_file"), ("mail", "send")],
         {"expect_critical": True}),
        ("fourth leg: untrusted input + shell, no egress tool, no secrets tool",
         [("web", "fetch"), ("builtin", "Bash")],
         {"expect_critical": True}),
        ("desktop control + untrusted input",
         [("gmail", "get_message"), ("computer-use", "screenshot")],
         {"expect_critical": True}),
        ("browser control + untrusted input is HIGH, not CRITICAL on its own",
         [("web", "fetch"), ("chrome", "form_input")],
         {"expect_critical": True}),  # fourth leg still fires; browser adds HIGH
    ]
    ok = True
    print("trifecta partition self-test")
    for label, pairs, exp in cases:
        findings = analyze(pairs, session="t")
        crit = any(f.severity == "CRITICAL" for f in findings)
        good = crit == exp["expect_critical"]
        ok = ok and good
        print("  [{}] {:<62} critical={}".format(
            "PASS" if good else "FAIL", label, crit))

    # The invariant that matters: a session with untrusted input and NO other leg
    # must never be marked critical, or the gate is useless noise.
    reader_only = analyze([("gmail", "search_threads"), ("web", "fetch")])
    inv = not any(f.severity == "CRITICAL" for f in reader_only)
    print("\n  [{}] invariant: reader-only tier is never CRITICAL".format(
        "PASS" if inv else "FAIL"))
    return ok and inv


if __name__ == "__main__":
    import json
    import os
    import sys

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, root)

    if "--self-test" in sys.argv:
        passed = _self_test()
        print("\nself-test:", "all passed" if passed else "FAILURES PRESENT")
        raise SystemExit(0 if passed else 1)

    pairs: List[Tuple[str, str]] = []

    # Prefer measured corpus tool names when present.
    corpus_dir = os.path.join(root, "corpus")
    labels_path = os.path.join(root, "probes", "all-labels.json")
    if os.path.exists(labels_path):
        for server in json.load(open(labels_path, encoding="utf-8")):
            for t in server.get("tools", []):
                pairs.append((server["server"], t["tool"]))

    # Built-in agent tools are not MCP servers but are in the same session, so a
    # partition check that ignores them is checking the wrong set.
    BUILTINS = [
        ("builtin", "Bash"), ("builtin", "Read"), ("builtin", "Write"),
        ("builtin", "Edit"), ("builtin", "WebFetch"), ("builtin", "WebSearch"),
    ]
    pairs.extend(BUILTINS)

    servers = len({s for s, _ in pairs})
    findings = analyze(pairs)
    print(render(findings, total_tools=len(pairs), total_servers=servers))
    raise SystemExit(1 if any(f.severity == "CRITICAL" for f in findings) else 0)
