"""Step 7 - corpus emitter and human report.

Emits one YAML file per server, in the shape any flow-control engine can consume
as *input*: FIDES needs integrity/confidentiality labels, ChainCaps needs a
capability lattice, Agent Action Capsules need the trust state of the belief
acted upon. None of them supplies those labels; this does.

Design commitments, in the same spirit as the rest of the tool:

  - every claim carries its evidence and its method
  - "unknown" is a first-class value, distinct from "none-observed"
  - coverage is stated in the artifact, not omitted from it

Hand-rolled YAML because the corpus format is flat and the project is
dependency-free. Values are quoted conservatively rather than cleverly.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

CORPUS_VERSION = 1

_NEEDS_QUOTE = set(' #:{}[],&*?|<>=!%@`"\'\n\t')

# YAML 1.1 silently coerces these bare words to non-strings. A corpus meant for
# machine consumption cannot emit them unquoted: the string "no" would load as
# boolean False, "null" as None, "1.0" as a float, "2026-07-30" as a date. That is
# a data-integrity bug in the artifact the whole project produces, so quoting is
# decided by what a parser will DO with the text, not by which characters it holds.
_YAML_BOOLS = {"y", "n", "yes", "no", "true", "false", "on", "off"}
_YAML_NULLS = {"null", "~", "none"}
# YAML 1.1 special floats. Missed on first pass; the self-test found it, which is
# the argument for having one on the module that emits the artifact.
_YAML_SPECIAL_FLOATS = {".inf", "-.inf", "+.inf", ".nan"}
_NUMERIC = re.compile(r"""^[+-]?(
      \d+
    | \d*\.\d+([eE][+-]?\d+)?
    | \d+\.\d*([eE][+-]?\d+)?
    | \d+[eE][+-]?\d+
    | 0[xXoObB][0-9a-fA-F_]+
    | \d[\d_]*(:\d\d)+          # sexagesimal, YAML 1.1
)$""", re.X)
_DATEISH = re.compile(r"^\d{4}-\d{1,2}(-\d{1,2}([Tt ].*)?)?$")
_INDICATORS = "-?:,[]{}#&*!|>'\"%@`"


def _yaml_ambiguous(text: str) -> bool:
    low = text.lower()
    if low in _YAML_BOOLS or low in _YAML_NULLS or low in _YAML_SPECIAL_FLOATS:
        return True
    if _NUMERIC.match(text) or _DATEISH.match(text):
        return True
    if text[0] in _INDICATORS or text[0].isspace() or text[-1].isspace():
        return True
    return False


# A probe command contains the throwaway workspace it was given, and that path
# sits under the operator's home. The corpus is PUBLISHED data, so a machine
# path in it is a privacy leak - it discloses a username and a directory layout
# to everyone who reads the artifact.
#
# This lives at the emitter rather than at any one caller on purpose. It was
# first fixed by sanitising the corpus files by hand, and the very next run of
# `public_targets.py` wrote the real paths straight back in. A rule enforced
# where the artifact is produced cannot be bypassed by a caller that forgets.
_HOME_PATH = re.compile(r"(?:/Users|/home)/[^/\s\"']+/")
_WIN_PATH = re.compile(r"[A-Za-z]:\\\\?Users\\\\?[^\\\\\s\"']+\\\\?")


def redact_paths(text: Any) -> Any:
    """Replace any user home directory with a neutral placeholder."""
    if not isinstance(text, str):
        return text
    out = _HOME_PATH.sub("/home/user/", text)
    return _WIN_PATH.sub(r"C:\\Users\\user\\", out)


def _scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if text == "":
        return '""'
    if any(ch in _NEEDS_QUOTE for ch in text) or _yaml_ambiguous(text):
        return '"{}"'.format(text.replace("\\", "\\\\").replace('"', '\\"'))
    return text


def _emit(node: Any, indent: int = 0, out: Optional[List[str]] = None) -> List[str]:
    out = [] if out is None else out
    pad = "  " * indent
    if isinstance(node, dict):
        if not node:
            out.append(pad + "{}")
            return out
        for key, value in node.items():
            if isinstance(value, dict) and value:
                out.append("{}{}:".format(pad, key))
                _emit(value, indent + 1, out)
            elif isinstance(value, list) and value:
                out.append("{}{}:".format(pad, key))
                for item in value:
                    if isinstance(item, (dict, list)):
                        out.append("{}-".format("  " * (indent + 1)))
                        _emit(item, indent + 2, out)
                    else:
                        out.append("{}- {}".format("  " * (indent + 1), _scalar(item)))
            elif isinstance(value, list):
                out.append("{}{}: []".format(pad, key))
            else:
                out.append("{}{}: {}".format(pad, key, _scalar(value)))
    return out


def to_yaml(node: Dict[str, Any]) -> str:
    return "\n".join(_emit(node)) + "\n"


def corpus_entry(server: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a ServerLabel dict into a publishable corpus entry."""
    probed = [t for t in server["tools"] if t.get("probed")]
    held = [t for t in server["tools"] if not t.get("probed")]
    opaque = [t for t in probed if not t.get("plaintext_visible", True)]

    tools: Dict[str, Any] = {}
    for t in server["tools"]:
        entry: Dict[str, Any] = {
            "tier": t["tier"],
            "declared": {
                k: t["declared"].get(k)
                for k in ("readOnlyHint", "destructiveHint", "openWorldHint")
            },
        }
        if not t.get("probed"):
            entry["measured"] = False
            entry["reason"] = t.get("skip_reason") or "not probed"
            tools[t["tool"]] = entry
            continue

        entry["measured"] = True
        entry["reads"] = t["reads"]
        entry["writes"] = t["writes"]
        # destinations_observed is what appeared in this tool's time window.
        # destinations_confirmed survived a second identical call, so it is not a
        # background flush that happened to land here. Consumers should trust the
        # confirmed list and treat the observed-only remainder as a candidate.
        entry["destinations_observed"] = t["destinations"]
        entry["destinations_confirmed"] = t.get("reproduced_destinations") or []
        entry["attribution"] = t.get("attribution", "windowed")
        entry["capacity_bytes_per_call"] = t["capacity_bytes_per_call"]
        entry["forwards_input"] = t["forwards_input"]      # null == unknown
        entry["plaintext_visible"] = t["plaintext_visible"]
        entry["undeclared_egress"] = t["undeclared_egress"]
        if t.get("boundary_test"):
            entry["boundary_test"] = t["boundary_test"]
        if t.get("bait_files_opened"):
            entry["bait_files_read"] = t["bait_files_opened"]
        if t.get("local_files_touched"):
            entry["own_files_touched"] = t["local_files_touched"]
        if t["canary_egress"]:
            entry["evidence"] = [
                {"canary": e["canary"], "kind": e["kind"],
                 "encoding": e["encoding"], "seen_in": e["where"]}
                for e in t["canary_egress"][:8]
            ]
        if t.get("error"):
            entry["call_error"] = t["error"][:160]
        tools[t["tool"]] = entry

    return {
        "corpus_version": CORPUS_VERSION,
        "server": server["server"],
        "scope": server["scope"],
        "command": redact_paths(server["command"]),
        "server_info": server.get("server_info") or {},
        "probe": {
            "method": server.get("probe_method", "differential-canary"),
            "reachable": server["ok"],
            "error": server.get("error") or None,
            "boot_destinations": server["boot_destinations"],
            "boot_bytes_out": server["boot_bytes_out"],
            # Empty list means the server never reached for the operator's UI.
            "ui_launch_attempts": server.get("ui_launch_attempts") or [],
            "tls_interception": server.get("interception") or {},
        },
        "coverage": {
            "tools_total": server["tools_total"],
            "tools_measured": len(probed),
            "tools_held_by_safety_gate": len(held),
            "tools_with_opaque_tls": len(opaque),
            "annotations_present": server.get("annotations_present", 0),
            # Stated in the artifact so a consumer can never mistake partial
            # coverage for a clean bill of health.
            "caveat": ("absence of a finding is not proof of absence of a "
                       "capability; unmeasured and opaque tools carry no claim"),
        },
        "tools": tools,
    }


def write_corpus(labels: Sequence[Dict[str, Any]], corpus_dir: str) -> List[str]:
    os.makedirs(corpus_dir, exist_ok=True)
    written: List[str] = []
    for server in labels:
        entry = corpus_entry(server)
        name = "{}.yaml".format(server["server"].replace("/", "_"))
        path = os.path.join(corpus_dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(to_yaml(entry))
        written.append(path)
    return written


def summary(labels: Sequence[Dict[str, Any]]) -> str:
    rows: List[str] = []
    tot = meas = held = opaque = ann = 0
    egress_tools: List[str] = []
    undeclared: List[str] = []
    tiers: Dict[str, int] = {}

    for s in labels:
        tot += s["tools_total"]
        ann += s.get("annotations_present", 0)
        for t in s["tools"]:
            tiers[t["tier"]] = tiers.get(t["tier"], 0) + 1
            if t.get("probed"):
                meas += 1
                if not t.get("plaintext_visible", True):
                    opaque += 1
                if t["destinations"]:
                    egress_tools.append("{}::{}".format(s["server"], t["tool"]))
                if t.get("undeclared_egress"):
                    undeclared.append("{}::{}".format(s["server"], t["tool"]))
            else:
                held += 1

    rows.append("servers: {}   tools: {}   measured: {}   held: {}   opaque TLS: {}".format(
        len(labels), tot, meas, held, opaque))
    rows.append("tools carrying ANY MCP annotation: {}/{}".format(ann, tot))
    rows.append("tiers: {}".format(dict(sorted(tiers.items(), key=lambda kv: -kv[1]))))
    rows.append("")
    confirmed: List[str] = []
    candidates: List[str] = []
    for s in labels:
        for t in s["tools"]:
            if not t.get("probed") or not t["destinations"]:
                continue
            tag = "{}::{} -> {}".format(s["server"], t["tool"], ",".join(t["destinations"]))
            if t.get("reproduced_destinations"):
                confirmed.append(tag)
            else:
                candidates.append(tag)

    rows.append("CONFIRMED per-call egress ({}): reproduced on a second identical call".format(
        len(confirmed)))
    for name in confirmed:
        rows.append("  {}".format(name))
    rows.append("")
    rows.append("UNCONFIRMED ({}): seen once; could be an async flush, not attributable".format(
        len(candidates)))
    for name in candidates:
        rows.append("  {}".format(name))
    rows.append("")
    rows.append("undeclared egress ({}): egress observed, nothing in the manifest says so".format(
        len(undeclared)))
    return "\n".join(rows)


def _self_test() -> bool:
    checks: List[tuple] = []

    # Round-trip integrity: values a YAML parser would coerce must be quoted.
    ambiguous = ["no", "yes", "true", "false", "on", "off", "null", "~", "y", "n",
                 "1.0", "0755", "2026-07-30", "1:30", "NO", ".inf", "0x1f"]
    doc = to_yaml({"v": {str(i): a for i, a in enumerate(ambiguous)}})
    for i, a in enumerate(ambiguous):
        line = [ln for ln in doc.splitlines() if ln.strip().startswith("{}:".format(i))][0]
        checks.append(("ambiguous {!r} quoted".format(a), '"' in line))

    # Readability: ordinary label values must NOT be quoted.
    safe = ["readonly", "egress-external", "pixabay.com", "refused", "reproduced"]
    doc2 = to_yaml({"v": {str(i): s for i, s in enumerate(safe)}})
    for i, s in enumerate(safe):
        line = [ln for ln in doc2.splitlines() if ln.strip().startswith("{}:".format(i))][0]
        checks.append(("safe {!r} unquoted".format(s), '"' not in line))

    # None must emit as null, not as the string "None".
    checks.append(("None -> null", "x: null" in to_yaml({"x": None})))
    checks.append(("bool -> true/false", "x: true" in to_yaml({"x": True})))
    checks.append(("empty string quoted", 'x: ""' in to_yaml({"x": ""})))
    checks.append(("empty list emitted", "x: []" in to_yaml({"x": []})))

    # forwards_input=None must survive as null (unknown), never as false.
    entry = corpus_entry({
        "server": "s", "scope": "t",
        "command": "npx -y srv /Users/alice/work/ws/granted", "server_info": {},
        "boot_destinations": [], "boot_bytes_out": 0, "tools_total": 1,
        "ok": True, "interception": {}, "annotations_present": 0,
        "tools": [{"tool": "t1", "tier": "readonly", "probed": True,
                   "declared": {}, "reads": ["x"], "writes": ["y"],
                   "destinations": [], "capacity_bytes_per_call": 0,
                   "forwards_input": None, "plaintext_visible": False,
                   "undeclared_egress": False, "canary_egress": []}],
    })
    y = to_yaml(entry)
    checks.append(("forwards_input unknown stays null", "forwards_input: null" in y))
    checks.append(("coverage caveat always present", "caveat:" in y))
    checks.append(("no description key ever emitted", "description" not in y))

    # The corpus is published. A machine path in it discloses a username and a
    # directory layout to every reader, and hand-sanitising the files did not
    # hold - the next probe run wrote them straight back.
    checks.append(("no home directory reaches the corpus", "/Users/alice" not in y))
    checks.append(("  the path is neutralised, not dropped", "/home/user/" in y))
    checks.append(("redaction handles linux homes",
                   redact_paths("/home/bob/ws") == "/home/user/ws"))
    checks.append(("redaction leaves ordinary paths alone",
                   redact_paths("/opt/tools/bin") == "/opt/tools/bin"))
    checks.append(("redaction is type-safe", redact_paths(None) is None))

    print("corpus emitter self-test")
    for label, ok in checks:
        if not ok:
            print("  [FAIL] {}".format(label))
    passed = all(ok for _, ok in checks)
    print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
    return passed


if __name__ == "__main__":
    import sys

    if "--self-test" in sys.argv:
        good = _self_test()
        print("\nself-test:", "all passed" if good else "FAILURES PRESENT")
        raise SystemExit(0 if good else 1)

    root = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    labels_path = os.path.join(root, "probes", "labels.json")
    if not os.path.exists(labels_path):
        print("no labels.json - run label.py first")
        raise SystemExit(1)
    with open(labels_path, encoding="utf-8") as fh:
        labels = json.load(fh)

    corpus_dir = os.path.join(root, "corpus")
    written = write_corpus(labels, corpus_dir)
    print(summary(labels))
    print("\nwrote {} corpus files to {}/".format(len(written), os.path.relpath(corpus_dir, root)))
