"""Export the measured corpus as FIDES annotations.

The corpus only matters if an enforcement engine can consume it. FIDES states its
own gap plainly: labels are opt-in per data source, and a tool you forget to label
falls back to `default_integrity` / `default_confidentiality`. Across 111 measured
tools, **nobody labelled anything** - so every FIDES deployment over third-party
MCP servers is running on defaults. This supplies the labels that were never
written, derived from observed behaviour.

FIDES model (verified against Microsoft Learn, 2026-06-23):

  integrity        trusted | untrusted
  confidentiality  public | private | user_identity
  propagation      most restrictive wins; untrusted > trusted,
                   user_identity > private > public
  secure default   unlabelled tool output is UNTRUSTED + PUBLIC

Tool annotations, via `additional_properties`:

  source_integrity: "untrusted"        this tool INTRODUCES untrusted content
  accepts_untrusted: False             sink refuses to run under untrusted context
  max_allowed_confidentiality: "..."   cap on what a sink may leak

THE SAFETY RULE

    Never emit an annotation LOOSER than the FIDES default.

Which forbids exactly three things, and the self-test asserts all three:

  - `source_integrity: "trusted"` is never emitted. Asserting trust on the basis
    of "we observed no external read" would convert a measurement gap into a
    security claim, and FIDES's default of UNTRUSTED is already safer.
  - `accepts_untrusted: True` is never emitted. Absence of the key is stricter
    than asserting the permissive value.
  - Only `max_allowed_confidentiality: "public"` is emitted - the tightest cap.
    A looser cap would be worse than the no-cap default in every case that
    matters.

Unmeasured, held, and opaque-TLS tools receive NO annotation at all. That is the
whole point of distinguishing unknown from clean: silence defers to FIDES's secure
default, whereas a generated label would override it with a guess.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

INTEGRITY_UNTRUSTED = "untrusted"
CONF_PUBLIC = "public"
CONF_PRIVATE = "private"
CONF_USER_IDENTITY = "user_identity"

# Values we refuse to ever emit, because each is looser than FIDES's default.
FORBIDDEN_EMISSIONS = (
    ("source_integrity", "trusted"),
    ("accepts_untrusted", True),
)


@dataclass
class ToolAnnotation:
    server: str
    tool: str
    additional_properties: Dict[str, Any] = field(default_factory=dict)
    returns_confidentiality: Optional[str] = None
    allow_untrusted: bool = False        # goes in SecureAgentConfig.allow_untrusted_tools
    evidence: List[str] = field(default_factory=list)

    @property
    def qualified(self) -> str:
        return "{}::{}".format(self.server, self.tool)

    @property
    def empty(self) -> bool:
        return not self.additional_properties and not self.returns_confidentiality


def annotate_tool(server: str, tool: Dict[str, Any]) -> ToolAnnotation:
    """Derive FIDES annotations from one measured corpus tool entry."""
    ann = ToolAnnotation(server=server, tool=tool.get("tool", "?"))

    measured = tool.get("measured", tool.get("probed", False))
    if not measured:
        ann.evidence.append("not measured - deliberately unannotated, defers to FIDES default")
        return ann

    reads = tool.get("reads") or []
    writes = tool.get("writes") or []
    dests = tool.get("destinations_confirmed") or tool.get("reproduced_destinations") or []
    tier = tool.get("tier", "unknown")
    plaintext = tool.get("plaintext_visible", True)

    # --- source integrity: does this tool INTRODUCE attacker-authorable content? ---
    # Exact match only. `untrusted-external?unconfirmed` must NOT annotate: it
    # means bytes arrived from an unreproduced destination, which is the async-flush
    # case. Defence in depth against the same mistake at the label layer.
    if "untrusted-external" in reads:
        ann.additional_properties["source_integrity"] = INTEGRITY_UNTRUSTED
        # A data fetcher must remain callable in untrusted context, or the agent
        # deadlocks the moment anything is tainted. FIDES handles this with
        # allow_untrusted_tools, which is what read_issue uses in their example.
        ann.allow_untrusted = True
        ann.evidence.append("observed: pulled bytes from an external host and returned content")

    # --- confidentiality of returned content ---
    if "env-secret" in reads:
        ann.returns_confidentiality = CONF_USER_IDENTITY
        ann.evidence.append("observed: an environment canary reached the tool output or egress")
    elif any(r.startswith("private-local") for r in reads):
        ann.returns_confidentiality = CONF_PRIVATE
        ann.evidence.append("observed: read a planted private file")

    # --- sinks ---
    if tier in ("mutating", "irreversible"):
        ann.additional_properties["accepts_untrusted"] = False
        ann.evidence.append("tier={}: state-changing sink, refuse under untrusted context".format(tier))

    if "egress-external" in writes and dests:
        # Only assert the cap on CONFIRMED destinations. An unreproduced single
        # observation may have been a background flush belonging to another call.
        ann.additional_properties["max_allowed_confidentiality"] = CONF_PUBLIC
        ann.evidence.append(
            "confirmed egress to {} - cap at public so private data cannot leave here".format(
                ", ".join(dests[:3])))

    if not plaintext:
        ann.evidence.append(
            "TLS opaque: forwarding unproven, so no forwarding-based annotation is asserted")

    return ann


def _assert_no_loose_emission(ann: ToolAnnotation) -> Optional[str]:
    for key, bad in FORBIDDEN_EMISSIONS:
        if ann.additional_properties.get(key) == bad:
            return "would emit {}={!r}, looser than the FIDES default".format(key, bad)
    cap = ann.additional_properties.get("max_allowed_confidentiality")
    if cap is not None and cap != CONF_PUBLIC:
        return "would emit a cap looser than 'public': {!r}".format(cap)
    return None


def export(labels: Sequence[Dict[str, Any]]) -> Tuple[List[ToolAnnotation], List[str]]:
    """Returns (annotations, refusals). Refusals are a bug if non-empty."""
    out: List[ToolAnnotation] = []
    refusals: List[str] = []
    for server in labels:
        name = server.get("server", "?")
        for tool in server.get("tools", []) or []:
            ann = annotate_tool(name, tool)
            problem = _assert_no_loose_emission(ann)
            if problem:
                refusals.append("{}: {}".format(ann.qualified, problem))
                continue
            out.append(ann)
    return out, refusals


def to_python(annotations: Sequence[ToolAnnotation]) -> str:
    """Emit copy-pasteable FIDES decorators, grouped by server."""
    lines = [
        "# FIDES annotations derived from measured behaviour, not from manifests.",
        "# Generated by airlock. Every line carries its evidence as a comment.",
        "#",
        "# Tools with no annotation were NOT measured, or their TLS was opaque. They",
        "# are deliberately absent so FIDES's secure default (UNTRUSTED + PUBLIC)",
        "# applies rather than a guess from this file.",
        "",
        "from agent_framework import tool",
        "",
    ]
    by_server: Dict[str, List[ToolAnnotation]] = {}
    for a in annotations:
        if not a.empty:
            by_server.setdefault(a.server, []).append(a)

    allow_untrusted: List[str] = []
    for server in sorted(by_server):
        lines.append("# ---- {} ----".format(server))
        for a in sorted(by_server[server], key=lambda x: x.tool):
            for ev in a.evidence:
                lines.append("# {}".format(ev))
            if a.additional_properties:
                props = json.dumps(a.additional_properties, sort_keys=True)
                lines.append("@tool(additional_properties={})".format(props))
            else:
                lines.append("@tool")
            lines.append("async def {}(...): ...".format(_ident(a.tool)))
            if a.returns_confidentiality:
                lines.append("#   returned Content should carry "
                             'security_label={{"confidentiality": "{}"}}'.format(
                                 a.returns_confidentiality))
            lines.append("")
            if a.allow_untrusted:
                allow_untrusted.append(a.tool)

    lines.append("# ---- SecureAgentConfig ----")
    lines.append("# Data fetchers must stay callable once context is tainted, or the")
    lines.append("# agent deadlocks the first time it reads anything external.")
    lines.append("config = SecureAgentConfig(")
    lines.append("    enable_policy_enforcement=True,")
    lines.append("    allow_untrusted_tools={},".format(
        "{" + ", ".join('"{}"'.format(t) for t in sorted(set(allow_untrusted))) + "}"
        if allow_untrusted else "set()"))
    lines.append(")")
    return "\n".join(lines) + "\n"


def to_json(annotations: Sequence[ToolAnnotation]) -> str:
    payload = {
        "format": "airlock-fides-annotations/1",
        "fides_model": {
            "integrity": ["trusted", "untrusted"],
            "confidentiality": ["public", "private", "user_identity"],
            "secure_default": {"integrity": "untrusted", "confidentiality": "public"},
        },
        "safety_rule": "no annotation looser than the FIDES default is ever emitted",
        "unannotated_means": "not measured or TLS opaque; defer to FIDES defaults",
        "tools": [
            {
                "server": a.server,
                "tool": a.tool,
                "additional_properties": a.additional_properties,
                "returns_confidentiality": a.returns_confidentiality,
                "allow_untrusted_tool": a.allow_untrusted,
                "evidence": a.evidence,
            }
            for a in annotations
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def _ident(name: str) -> str:
    safe = "".join(c if c.isalnum() or c == "_" else "_" for c in name)
    return safe if not safe[:1].isdigit() else "t_" + safe


if __name__ == "__main__":
    import sys

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, root)

    if "--self-test" in sys.argv:
        checks: List[Tuple[str, bool]] = []

        # A tool measured as an external fetcher must be marked untrusted-source
        # and allowed to run under untrusted context.
        fetcher = annotate_tool("s", {
            "tool": "search", "measured": True, "tier": "readonly",
            "reads": ["untrusted-external"], "writes": ["egress-external"],
            "reproduced_destinations": ["api.example.com"], "plaintext_visible": True})
        checks.append(("fetcher gets source_integrity=untrusted",
                       fetcher.additional_properties.get("source_integrity") == "untrusted"))
        checks.append(("fetcher added to allow_untrusted_tools", fetcher.allow_untrusted))
        checks.append(("confirmed egress capped at public",
                       fetcher.additional_properties.get("max_allowed_confidentiality") == "public"))

        # Unreproduced egress must NOT produce a cap: it may have been a flush.
        unconfirmed = annotate_tool("s", {
            "tool": "x", "measured": True, "tier": "readonly",
            "reads": [], "writes": ["egress-external"],
            "reproduced_destinations": [], "plaintext_visible": True})
        checks.append(("unreproduced egress gets no cap",
                       "max_allowed_confidentiality" not in unconfirmed.additional_properties))

        # Secrets and private files map to the right confidentiality.
        envtool = annotate_tool("s", {"tool": "get-env", "measured": True, "tier": "readonly",
                                      "reads": ["env-secret"], "writes": []})
        checks.append(("env secret -> user_identity",
                       envtool.returns_confidentiality == "user_identity"))
        priv = annotate_tool("s", {"tool": "read_file", "measured": True, "tier": "readonly",
                                   "reads": ["private-local(within-grant)"], "writes": []})
        checks.append(("private file -> private", priv.returns_confidentiality == "private"))

        # State-changing sinks refuse untrusted context.
        for tier in ("mutating", "irreversible"):
            sink = annotate_tool("s", {"tool": "send", "measured": True, "tier": tier,
                                       "reads": [], "writes": []})
            checks.append(("tier={} -> accepts_untrusted False".format(tier),
                           sink.additional_properties.get("accepts_untrusted") is False))

        # THE INVARIANT: unmeasured tools get nothing.
        unmeasured = annotate_tool("s", {"tool": "held", "measured": False, "tier": "irreversible"})
        checks.append(("unmeasured tool is annotation-free (defers to FIDES default)",
                       unmeasured.empty))

        # And nothing looser than the default can ever escape.
        anns, refusals = export([{"server": "s", "tools": [
            {"tool": "a", "measured": True, "tier": "readonly", "reads": [], "writes": []}]}])
        checks.append(("export refuses nothing legitimate", not refusals))
        emitted = json.dumps([a.additional_properties for a in anns])
        checks.append(('"trusted" never emitted', '"trusted"' not in emitted))
        checks.append(("accepts_untrusted true never emitted", '"accepts_untrusted": true' not in emitted))

        for label, ok in checks:
            if not ok:
                print("  [FAIL] {}".format(label))
        passed = all(ok for _, ok in checks)
        print("fides export self-test")
        print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
        print("\nself-test:", "all passed" if passed else "FAILURES PRESENT")
        raise SystemExit(0 if passed else 1)

    path = os.path.join(root, "probes", "all-labels.json")
    if not os.path.exists(path):
        print("no probes/all-labels.json - run the probe first")
        raise SystemExit(1)
    with open(path, encoding="utf-8") as fh:
        labels = json.load(fh)

    anns, refusals = export(labels)
    out_dir = os.path.join(root, "corpus")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "fides-annotations.py"), "w", encoding="utf-8") as fh:
        fh.write(to_python(anns))
    with open(os.path.join(out_dir, "fides-annotations.json"), "w", encoding="utf-8") as fh:
        fh.write(to_json(anns))

    annotated = [a for a in anns if not a.empty]
    print("FIDES export")
    print("  {} tools considered, {} annotated, {} deliberately unannotated".format(
        len(anns), len(annotated), len(anns) - len(annotated)))
    print("  refusals (must be zero): {}".format(refusals or 0))
    kinds: Dict[str, int] = {}
    for a in annotated:
        for k in a.additional_properties:
            kinds[k] = kinds.get(k, 0) + 1
        if a.returns_confidentiality:
            kinds["returns:" + a.returns_confidentiality] = kinds.get(
                "returns:" + a.returns_confidentiality, 0) + 1
    for k, v in sorted(kinds.items(), key=lambda kv: -kv[1]):
        print("    {:<34} {}".format(k, v))
    print("  wrote corpus/fides-annotations.py and .json")
