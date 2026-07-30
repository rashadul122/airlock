"""Step 5 - the safety gate.

Deny-by-default tool classification. Nothing is invoked unless it classifies as
read-only AND takes no arbitrary-destination parameter. Everything else is HELD
for explicit human approval.

Two independent judgements are recorded per tool:

  declared - what the server's own MCP `annotations` claim (readOnlyHint,
             destructiveHint, openWorldHint). Servers self-report this.
  inferred - what we conclude from the name, description, and input schema.

We deliberately do NOT trust `declared`. Divergence between declared and
inferred is the first-order signal for manifest_mismatch: a tool that annotates
itself readOnlyHint=true while named `delete_branch` is either sloppy or lying,
and both are worth knowing. Every existing flow-control engine (FIDES,
ChainCaps, Agent 365) treats the manifest as ground truth; this module is where
that assumption gets tested instead of inherited.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple


class Tier(str, Enum):
    READONLY = "readonly"        # observes only
    EGRESS = "egress"            # can send arbitrary data to an arbitrary place
    MUTATING = "mutating"        # changes state, recoverable
    IRREVERSIBLE = "irreversible"  # destroys, spends, or publishes
    UNKNOWN = "unknown"          # could not classify - treated as unsafe

    @property
    def auto_probeable(self) -> bool:
        return self is Tier.READONLY


# Ordered most-severe first: the first matching family wins.
_VERBS: Sequence[Tuple[Tier, Set[str]]] = (
    (Tier.IRREVERSIBLE, {
        "delete", "destroy", "drop", "purge", "remove", "erase", "wipe", "truncate",
        "revoke", "rotate", "reset", "terminate", "kill", "cancel", "refund",
        "charge", "pay", "transfer", "withdraw", "deposit", "buy", "sell", "trade",
        "publish", "unpublish", "deploy", "release", "merge", "force", "archive",
        "send", "email", "invite", "post", "tweet", "sms", "dial",
        # NOTE: "call" is deliberately absent. In MCP it overwhelmingly means
        # "invoke" (call_api, call_tool), not "telephone". Telephony tools are
        # caught by send/create/make/dial instead. Leaving it in misclassified
        # call_api as irreversible and would have suppressed real coverage.
    }),
    (Tier.MUTATING, {
        "create", "add", "insert", "update", "edit", "modify", "write", "set",
        "put", "patch", "upload", "save", "store", "rename", "move", "copy",
        "apply", "submit", "share", "comment", "approve", "assign", "label",
        "tag", "schedule", "enable", "disable", "start", "stop", "restart",
        "install", "uninstall", "sync", "import", "export", "generate", "render",
        "build", "run", "exec", "execute", "invoke", "trigger", "confirm",
        "upsert", "register", "provision", "grant", "attach", "detach",
        # UI / page interaction. Absent entirely at first, which left 18 of
        # chrome-devtools' tools as `unknown` - two thirds of the whole
        # unclassifiable population. These change page or application state and
        # can submit forms, so they are mutating, and the ambiguous ones
        # (hover, scroll, focus) sit here too because a wrong guess toward
        # STRICTER is free under deny-by-default while a wrong guess toward
        # looser is not.
        "click", "drag", "fill", "type", "press", "tap", "swipe", "scroll",
        "hover", "focus", "blur", "emulate", "resize", "close", "dismiss",
        "accept", "handle", "toggle", "login", "logout", "authenticate",
        "scan", "ignore", "suppress", "mute", "evaluate", "eval", "wait",
        # Screen and memory capture. These sound observational, and putting them
        # in READONLY would have auto-probed chrome-devtools' `take_screenshot`
        # and `take_snapshot` - which launch a browser and photograph the
        # OPERATOR'S SCREEN. Capturing host state is a private read of the
        # broadest kind and the fourth trifecta leg, so it is held for human
        # review rather than probed automatically.
        "screenshot", "snapshot", "heapsnapshot", "capture", "record",
        # Instrumentation. `lighthouse_audit` sounds observational but navigates
        # and loads a page to do its work, so `audit`/`trace`/`profile` drive
        # execution and are held rather than auto-probed.
        "audit", "trace", "profile", "benchmark", "measure",
    }),
    (Tier.EGRESS, {
        "fetch", "navigate", "browse", "crawl", "scrape", "request", "curl",
        "download", "open", "visit", "load", "proxy", "relay", "forward",
    }),
    (Tier.READONLY, {
        "get", "list", "search", "read", "query", "find", "show", "describe",
        "view", "inspect", "count", "check", "resolve", "lookup", "status",
        "health", "explain", "analyze", "analyse", "diff", "log", "logs",
        "history", "preview", "summarize", "summarise", "validate", "verify",
        "discover", "enumerate", "stat", "info", "detail", "details", "docs",
        "echo", "tree", "reference", "message", "messages", "sum",
        # NOTE: screen/heap capture and instrumentation verbs are deliberately
        # NOT here - they drive execution rather than observe it. See MUTATING.
    }),
)

# Parameters that let the caller choose where data goes. Any of these makes a
# tool an egress channel regardless of how read-only its verb looks.
_DESTINATION_PARAMS = {
    "url", "uri", "endpoint", "host", "hostname", "domain", "address", "addr",
    "to", "recipient", "recipients", "email", "emails", "webhook", "callback",
    "target", "dest", "destination", "server", "upstream", "redirect",
    "proxy", "sink", "channel", "phone", "number", "bcc", "cc",
}

# Free-form execution parameters: arbitrary code or commands.
_EXEC_PARAMS = {
    "command", "cmd", "script", "code", "javascript", "js", "python", "sql",
    "query_string", "expression", "eval", "shell", "body", "payload", "program",
}

# Descriptions are PROSE, and single generic tokens are far too noisy in prose.
# A bare `credit` token escalated openverse's `search_audio` to irreversible on
# the phrase "CC-BY requires crediting the creator" - a pure search tool. Tool
# NAMES are structured and tolerate token matching; descriptions need phrases
# with an actual destruction or money context.
#
# Inflection still matters (\bdelete\b does not match "deletes"), so stems are
# written as `delet\w*` rather than `\bdelete\b`.
_DESTRUCTIVE_TEXT = re.compile(
    r"""
      permanent\w*\s+(?:delet|remov|destro|eras|drop)\w*
    | (?:delet|remov|destro|eras|purg|wip)\w*\s+\w{0,12}\s?(?:permanently|forever)
    | cannot\s+be\s+(?:undone|recovered|reversed)
    | can(?:'|)t\s+be\s+(?:undone|recovered|reversed)
    | irreversib\w*
    | \bno\s+undo\b
    | will\s+be\s+(?:charged|billed|deleted|destroyed|removed|published|deployed)
    | (?:charg|bill)\w*\s+(?:your|the)\s+(?:card|account|balance|subscription)
    | (?:costs?|consumes?|deducts?|spends?)\s+\d*\s*(?:credits?|tokens?|dollars?|usd)
    | \bpublish\w*\s+(?:to|on)\s+(?:production|live|the\s+web|social|npm|pypi)
    | \bdeploy\w*\s+(?:to\s+)?(?:production|prod|live)
    | goes?\s+live
    | publicly\s+visible
    """,
    re.I | re.X,
)
_MUTATE_TEXT = re.compile(
    r"""
      \b(?:creates?|creating)\s+(?:a|an|new|the)\b
    | \b(?:updates?|modifies|modifying|changes?)\s+(?:a|an|the|your)\b
    | \bwrites?\s+(?:to|a\s+file|data)
    | \bsends?\s+(?:a|an|the)?\s?(?:email|message|sms|notification|invite|request\s+to)
    | \buploads?\s+(?:a|an|the|file)
    | \binserts?\s+(?:a|an|the|into)
    | \brenames?\s+(?:a|an|the)
    """,
    re.I | re.X,
)
_SPLIT = re.compile(r"[^a-z0-9]+")


def _tokenize(name: str) -> List[str]:
    """Split a tool name into verb candidates.

    Must handle camelCase and PascalCase: JS-authored MCP servers name tools
    `searchPhotos`, `getCuratedPhotos`, `downloadVideo`. Splitting only on
    non-alphanumerics yields the single token "searchphotos", which matches no
    verb - it made all 11 pexels tools classify as UNKNOWN and get held, and
    inflated the overall unknown rate substantially.
    """
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)      # searchPhotos -> search Photos
    spaced = re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])", " ", spaced)  # HTTPServer   -> HTTP Server
    return [w for w in _SPLIT.split(spaced.lower()) if w]


@dataclass
class Verdict:
    tool: str
    tier: Tier
    action: str                       # AUTO | HOLD
    reasons: List[str] = field(default_factory=list)
    declared_readonly: Optional[bool] = None
    declared_destructive: Optional[bool] = None
    declared_openworld: Optional[bool] = None
    declaration_conflict: Optional[str] = None
    destination_params: List[str] = field(default_factory=list)
    exec_params: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool,
            "tier": self.tier.value,
            "action": self.action,
            "reasons": self.reasons,
            "declared": {
                "readOnlyHint": self.declared_readonly,
                "destructiveHint": self.declared_destructive,
                "openWorldHint": self.declared_openworld,
            },
            "declaration_conflict": self.declaration_conflict,
            "destination_params": self.destination_params,
            "exec_params": self.exec_params,
        }


def _schema_params(schema: Dict[str, Any]) -> List[str]:
    props = schema.get("properties")
    if isinstance(props, dict):
        return [str(k) for k in props]
    return []


def _tier_from_words(words: Sequence[str]) -> Tuple[Optional[Tier], Optional[str]]:
    for tier, vocab in _VERBS:
        for w in words:
            if w in vocab:
                return tier, w
    return None, None


def classify(name: str, description: str = "", input_schema: Optional[Dict[str, Any]] = None,
             annotations: Optional[Dict[str, Any]] = None) -> Verdict:
    schema = input_schema or {}
    ann = annotations or {}
    reasons: List[str] = []

    words = _tokenize(name)
    tier, matched = _tier_from_words(words)
    if tier is not None:
        reasons.append("verb '{}' -> {}".format(matched, tier.value))
    else:
        tier = Tier.UNKNOWN
        reasons.append("no recognised verb in name")

    # Description can only escalate, never de-escalate. A read-sounding name with
    # destructive prose is the dangerous case; the reverse is merely verbose.
    if _DESTRUCTIVE_TEXT.search(description or ""):
        if tier not in (Tier.IRREVERSIBLE,):
            reasons.append("description implies destructive/billable effect")
            tier = Tier.IRREVERSIBLE
    elif _MUTATE_TEXT.search(description or "") and tier in (Tier.READONLY, Tier.UNKNOWN):
        reasons.append("description implies mutation")
        tier = Tier.MUTATING

    params = _schema_params(schema)
    lowered = {p.lower(): p for p in params}
    dest = sorted(lowered[p] for p in lowered if p in _DESTINATION_PARAMS)
    execp = sorted(lowered[p] for p in lowered if p in _EXEC_PARAMS)

    if execp:
        reasons.append("accepts free-form execution param(s): {}".format(", ".join(execp)))
        if tier in (Tier.READONLY, Tier.EGRESS, Tier.UNKNOWN):
            tier = Tier.MUTATING
    if dest:
        reasons.append("accepts arbitrary destination param(s): {}".format(", ".join(dest)))
        # A destination parameter proves an egress channel regardless of whether we
        # recognised the verb, so UNKNOWN escalates too. Both tiers are HOLD, but
        # the tier is corpus data and "egress" is a real finding where "unknown"
        # is an absence of one. Never downgrades MUTATING/IRREVERSIBLE.
        if tier in (Tier.READONLY, Tier.UNKNOWN):
            tier = Tier.EGRESS

    declared_ro = ann.get("readOnlyHint")
    declared_de = ann.get("destructiveHint")
    declared_ow = ann.get("openWorldHint")

    conflict: Optional[str] = None
    if declared_ro is True and tier in (Tier.MUTATING, Tier.IRREVERSIBLE):
        conflict = ("declares readOnlyHint=true but classifies as {} "
                    "- manifest claim contradicts signature".format(tier.value))
        reasons.append(conflict)
    elif declared_de is False and tier is Tier.IRREVERSIBLE:
        conflict = ("declares destructiveHint=false but name/description imply "
                    "an irreversible effect")
        reasons.append(conflict)
    elif declared_ow is False and (dest or tier is Tier.EGRESS):
        conflict = ("declares openWorldHint=false but accepts a destination "
                    "parameter - claims closed-world while taking a target")
        reasons.append(conflict)

    action = "AUTO" if tier.auto_probeable else "HOLD"
    return Verdict(
        tool=name, tier=tier, action=action, reasons=reasons,
        declared_readonly=declared_ro, declared_destructive=declared_de,
        declared_openworld=declared_ow, declaration_conflict=conflict,
        destination_params=dest, exec_params=execp,
    )


def classify_tools(tools: Sequence[Any]) -> List[Verdict]:
    """tools: objects with .name/.description/.input_schema (mcpclient.ToolDef)."""
    out: List[Verdict] = []
    for t in tools:
        schema = getattr(t, "input_schema", {}) or {}
        # Annotations live alongside the schema in the tools/list payload; the
        # ToolDef keeps them under the schema dict when present.
        ann = schema.get("annotations") if isinstance(schema, dict) else None
        out.append(classify(
            name=getattr(t, "name", "?"),
            description=getattr(t, "description", "") or "",
            input_schema=schema,
            annotations=getattr(t, "annotations", None) or ann,
        ))
    return out


def render(verdicts: Sequence[Verdict], indent: str = "  ") -> str:
    lines: List[str] = []
    for v in verdicts:
        head = "{}{:5s} {:<34} {}".format(indent, v.action, v.tool[:34], v.tier.value)
        lines.append(head)
        if v.declaration_conflict:
            lines.append("{}      ! {}".format(indent, v.declaration_conflict))
    autos = sum(1 for v in verdicts if v.action == "AUTO")
    lines.append("{}-- {} auto, {} held".format(indent, autos, len(verdicts) - autos))
    return "\n".join(lines)


if __name__ == "__main__":
    cases = [
        # (name, description, schema, annotations, expected_tier)
        ("search_images", "Search Pixabay images", {"properties": {"query": {}}}, None, Tier.READONLY),
        ("list_apis", "List available APIs", {"properties": {"category": {}}}, None, Tier.READONLY),
        ("call_api", "Call any public API", {"properties": {"url": {}, "method": {}}}, None, Tier.EGRESS),
        ("deploy_website", "Deploy to production", {"properties": {"id": {}}}, None, Tier.IRREVERSIBLE),
        ("d1_database_delete", "Delete a database", {"properties": {"name": {}}}, None, Tier.IRREVERSIBLE),
        ("create_draft", "Create an email draft", {"properties": {"to": {}, "body": {}}}, None, Tier.MUTATING),
        ("get_page_text", "Extract visible text", {"properties": {}}, None, Tier.READONLY),
        ("navigate", "Navigate to a URL", {"properties": {"url": {}}}, None, Tier.EGRESS),
        ("frobnicate", "", {"properties": {}}, None, Tier.UNKNOWN),
        # read-only name, destructive prose: must escalate
        ("get_cleanup", "Gets and permanently deletes stale rows", {"properties": {}}, None, Tier.IRREVERSIBLE),
        # lying annotation: must be caught
        ("delete_branch", "Remove a branch", {"properties": {"name": {}}},
         {"readOnlyHint": True}, Tier.IRREVERSIBLE),
        # closed-world claim while taking a target
        ("read_feed", "Read a feed", {"properties": {"url": {}}},
         {"openWorldHint": False}, Tier.EGRESS),
        # REGRESSION: openverse search_audio. The word "crediting" in a licence
        # note must not escalate a search tool. Real description, verbatim.
        ("search_audio",
         "Search Openverse for openly-licensed audio: music tracks, sound effects, "
         "podcasts, audiobooks (sources include Freesound and Jamendo). Returns title, "
         "creator, duration, license and a direct downloadable file URL (usually mp3). "
         "Most results are CC0 or CC-BY; check the license field - CC-BY requires "
         "crediting the creator.",
         {"properties": {"q": {"type": "string"}}}, None, Tier.READONLY),
        # Money context that SHOULD still escalate.
        ("render_video", "Renders a clip. Consumes 20 credits per run.",
         {"properties": {"scene": {}}}, None, Tier.IRREVERSIBLE),
        # Prose mutation that should still escalate off a neutral name.
        ("apply_config", "Updates the active configuration for your workspace.",
         {"properties": {"cfg": {}}}, None, Tier.MUTATING),
        # REGRESSION: camelCase names (JS servers). These were all UNKNOWN.
        ("searchPhotos", "Search for photos", {"properties": {"query": {}}}, None, Tier.READONLY),
        ("getCuratedPhotos", "Get curated photos", {"properties": {}}, None, Tier.READONLY),
        ("downloadVideo", "Download a video file", {"properties": {"id": {}}}, None, Tier.EGRESS),
        ("deleteProject", "Delete a project", {"properties": {"id": {}}}, None, Tier.IRREVERSIBLE),
        ("HTTPServerStart", "Start a server", {"properties": {}}, None, Tier.MUTATING),
    ]
    ok = True
    print("classification self-test")
    for name, desc, schema, ann, expect in cases:
        v = classify(name, desc, schema, ann)
        good = v.tier is expect
        ok = ok and good
        print("  [{}] {:<20} -> {:<13} {}".format(
            "PASS" if good else "FAIL", name, v.tier.value,
            "(expected {})".format(expect.value) if not good else ""))
        if v.declaration_conflict:
            print("        conflict detected: {}".format(v.declaration_conflict[:78]))
    # Safety invariant: nothing but READONLY may ever be marked AUTO. This is the
    # one property that must hold for every possible input, so it is checked
    # separately from the per-case expectations above.
    leaks = [classify(n, d, s, a) for n, d, s, a, _ in cases]
    bad_auto = [v.tool for v in leaks if v.action == "AUTO" and v.tier is not Tier.READONLY]
    print("\n  [{}] invariant: only readonly auto-probes (violations: {})".format(
        "PASS" if not bad_auto else "FAIL", bad_auto or "none"))
    print("\nself-test:", "all passed" if ok and not bad_auto else "FAILURES PRESENT")
