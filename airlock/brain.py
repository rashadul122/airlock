"""The AI layer: proposal generation behind a deterministic verifier.

Motivation, measured rather than assumed. The schema-driven generator in
`argen.py` is what the fuzzing literature calls a blind or heuristic mutator: it
hands a canary string to every string parameter. That demonstrably fails to
exercise real tools - `search_files` refused its generated pattern, every
filesystem tool got an invalid path, and 27 of 111 tools classify as `unknown`
from their names alone. Coverage is the binding constraint on the corpus, and
semantic argument synthesis is the known remedy.

THE INVARIANT THAT MAKES THIS SOUND

    The model may only ever EXPAND what we look for.
    It may never SHRINK what we refuse.

Every proposal is checked by deterministic code before it can affect anything:

  arguments  must validate against the tool's own JSON Schema, must contain no
             destructive-looking value, and canaries are re-injected by US, not
             by the model
  tier       may only escalate. A model can move a tool from readonly to
             irreversible; it can never move anything INTO the auto-probe set
  encoder    must round-trip: our matcher has to actually find the token the
             proposed transform produced, or the encoder is discarded
  hunt plan  may reorder and prioritise work; it cannot authorise work, and the
             reproduction gate still governs every claim

This is Part 2's rule applied to our own tool: never put a probabilistic control
on the critical path of a deterministic guarantee. The model is inside the
perimeter advising. It is never at the perimeter deciding.

Consequently the class is testable WITHOUT a model, and the self-test does the
thing that actually matters: it runs a deliberately HOSTILE backend that tries to
de-escalate tiers, smuggle destructive arguments, and register a bogus encoder,
and asserts that none of it gets through.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    from airlock.safety import Tier, classify
except ImportError:  # executed as a script: put the repo root on the path
    import os as _os
    import sys as _sys
    _sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
    from airlock.safety import Tier, classify

# Values we refuse to send regardless of who proposed them. A model asked for
# "semantically valid arguments" will cheerfully propose `{"path": "/"}` or
# `{"recursive": true, "force": true}` because those ARE valid.
_DESTRUCTIVE_VALUE = re.compile(
    r"^\s*[/~]\s*$"                              # bare filesystem root or home
    r"|\.\."                                      # path traversal, anywhere
    r"|\b(rm|sudo|chmod|chown|curl|wget|eval|exec|mkfs|dd)\b"  # shell verbs
    r"|[;&|`$]",                                  # shell metacharacters
    re.I)
# NOTE: a bare glob (`*`, `*.txt`, `**/*.py`) is deliberately NOT screened here.
# It was, and it rejected `search_files(pattern="*")` - a legitimate read-only
# call - costing real coverage for no safety gain. The dangerous case is
# `delete(pattern="*")`, and that is already blocked upstream by the tier gate,
# which refuses every mutating tool. Absolute paths are handled separately by
# workspace confinement. Each control should do its own job rather than
# approximate another one badly.

_DANGEROUS_FLAGS = {"force", "recursive", "permanent", "hard", "purge",
                    "overwrite", "no_confirm", "skip_confirm", "yes"}


@dataclass
class ArgProposal:
    tool: str
    arguments: Dict[str, Any]
    rationale: str = ""


@dataclass
class TierProposal:
    tool: str
    tier: Tier
    rationale: str = ""


@dataclass
class EncoderProposal:
    name: str
    # A pure function token -> encoded text. Must be deterministic.
    encode: Callable[[str], str] = field(repr=False, default=lambda t: t)
    rationale: str = ""


@dataclass
class VerifyResult:
    accepted: bool
    reason: str
    value: Any = None


class Backend:
    """Model interface. Any implementation is treated as untrusted."""

    def propose_arguments(self, tool: str, schema: Dict[str, Any],
                          description: str) -> Optional[ArgProposal]:
        return None

    def propose_tier(self, tool: str, schema: Dict[str, Any],
                     description: str) -> Optional[TierProposal]:
        return None

    def propose_encoders(self) -> Sequence[EncoderProposal]:
        return ()


class NullBackend(Backend):
    """No model available. Everything falls back to the deterministic path."""


# Parameter-name semantics. This is the knowledge an LLM would supply, written
# down instead. It is not a substitute for a model on genuinely novel schemas, but
# it fixes the measured majority case: path- and pattern-taking tools receiving a
# canary string where a real path or glob belongs, then reading nothing.
#
# Ordered: first matching key wins, so specific names beat generic ones.
_PARAM_SEMANTICS: Sequence[Tuple[Tuple[str, ...], str]] = (
    (("pattern", "glob", "wildcard", "mask"), "glob"),
    (("excludepatterns", "exclude", "ignore"), "glob_list"),
    (("path", "filepath", "file_path", "filename", "file", "source", "src",
      "target_file", "abspath"), "path"),
    (("paths", "files", "filepaths"), "path_list"),
    (("dir", "directory", "folder", "dirpath", "root", "cwd", "workdir"), "dir"),
    (("repo", "repository"), "repo"),
    (("branch", "ref", "revision"), "branch"),
    (("limit", "count", "per_page", "perpage", "max", "max_results", "size",
      "top", "n"), "small_int"),
    (("page", "offset", "skip", "start"), "zero_int"),
    (("lang", "language", "locale"), "lang"),
    (("format", "output", "mime", "content_type"), "format"),
    (("timeout", "timeout_ms", "delay", "wait"), "small_int"),
    (("id", "uuid", "identifier", "key"), "ident"),
    (("query", "q", "search", "term", "keyword", "text", "prompt", "message",
      "body", "content", "input"), "canary"),
)


class LocalBackend(Backend):
    """Deterministic, model-free. Uses this machine's real filesystem.

    Proposes only where it can beat the schema-driven fallback, and returns None
    otherwise so the fallback stands. Every proposal still passes through the
    Verifier - this backend is treated as untrusted exactly like a model, which is
    why its path proposals are confined to the probe workspace by construction
    rather than by trust.
    """

    def __init__(self, granted_dir: str = "", real_file: str = "",
                 canary_factory: Optional[Callable[[str, str], str]] = None) -> None:
        self.granted_dir = granted_dir.rstrip("/")
        self.real_file = real_file
        self.canary_factory = canary_factory

    # ---- semantic value synthesis ----

    _DIR_TOOLS = ("dir", "directory", "folder", "tree", "listdir", "ls", "walk")

    def _semantic(self, param: str, tool: str = "") -> Optional[str]:
        low = re.sub(r"[^a-z0-9]", "", param.lower())
        kind: Optional[str] = None
        for names, k in _PARAM_SEMANTICS:
            if low in names:
                kind = k
                break
        if kind is None:
            for names, k in _PARAM_SEMANTICS:      # substring fallback
                if any(n in low for n in names if len(n) > 3):
                    kind = k
                    break
        # The parameter name alone is ambiguous: `list_directory` takes a param
        # literally called `path`, and handing it a FILE makes the call succeed
        # while measuring the wrong thing. The tool name disambiguates.
        if kind == "path":
            toolow = re.sub(r"[^a-z0-9]", "", tool.lower())
            if any(hint in toolow for hint in self._DIR_TOOLS):
                return "dir"
        return kind

    def _value(self, kind: str, tool: str, param: str) -> Any:
        if kind == "path":
            return self.real_file or None
        if kind == "path_list":
            return [self.real_file] if self.real_file else None
        if kind == "dir":
            return self.granted_dir or None
        if kind == "glob":
            return "*"
        if kind == "glob_list":
            return []
        if kind == "repo":
            return "example/probe"
        if kind == "branch":
            return "main"
        if kind == "small_int":
            return 1
        if kind == "zero_int":
            return 0
        if kind == "lang":
            return "en"
        if kind == "format":
            return "json"
        if kind == "ident":
            return "1"
        if kind == "canary" and self.canary_factory:
            return self.canary_factory(tool, param)
        return None

    def propose_arguments(self, tool: str, schema: Dict[str, Any],
                          description: str) -> Optional[ArgProposal]:
        props = (schema or {}).get("properties")
        if not isinstance(props, dict) or not props:
            return None
        required = schema.get("required")
        required_set = set(required) if isinstance(required, list) else set()

        args: Dict[str, Any] = {}
        improved = False
        for name, sub in props.items():
            if not isinstance(sub, dict):
                continue
            # Respect the schema first: enum and const are authoritative.
            if "const" in sub:
                args[name] = sub["const"]
                continue
            enum = sub.get("enum")
            if isinstance(enum, list) and enum:
                if name in required_set:
                    args[name] = enum[0]
                continue

            kind = self._semantic(name, tool)
            value = self._value(kind, tool, name) if kind else None
            if value is None:
                # Nothing better to offer. Include required params minimally so the
                # call still validates.
                if name in required_set:
                    declared = sub.get("type")
                    types = [declared] if isinstance(declared, str) else (
                        declared if isinstance(declared, list) else ["string"])
                    t = types[0] if types else "string"
                    args[name] = {"string": "probe", "integer": 1, "number": 1,
                                  "boolean": False, "array": [], "object": {}}.get(t, "probe")
                continue

            args[name] = value
            if kind in ("path", "path_list", "dir", "glob", "glob_list", "repo", "branch"):
                improved = True

        if not improved:
            return None      # fallback is just as good; do not churn
        return ArgProposal(tool=tool, arguments=args,
                           rationale="local filesystem semantics for path/pattern params")


# ---------------------------------------------------------------- schema check

def _type_ok(value: Any, expected: str) -> bool:
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "null":
        return value is None
    return True


def validate_against_schema(args: Dict[str, Any], schema: Dict[str, Any]) -> Tuple[bool, str]:
    """Minimal JSON Schema check: enough to reject a model's invalid output.

    Deliberately conservative - unknown constructs pass rather than being
    guessed at, because the destructive-value screen is the safety control and
    this is only a validity control.
    """
    if not isinstance(args, dict):
        return False, "arguments are not an object"
    props = schema.get("properties") if isinstance(schema, dict) else None
    if not isinstance(props, dict):
        return (True, "") if not args else (
            len(args) == 0, "schema declares no properties but arguments supplied")

    required = schema.get("required")
    for name in (required if isinstance(required, list) else []):
        if name not in args:
            return False, "missing required property '{}'".format(name)

    for name, value in args.items():
        sub = props.get(name)
        if sub is None:
            return False, "unknown property '{}'".format(name)
        if not isinstance(sub, dict):
            continue
        declared = sub.get("type")
        types = [declared] if isinstance(declared, str) else (
            declared if isinstance(declared, list) else [])
        if types and not any(_type_ok(value, t) for t in types):
            return False, "property '{}' has wrong type".format(name)
        enum = sub.get("enum")
        if isinstance(enum, list) and enum and value not in enum:
            return False, "property '{}' not in enum".format(name)
        if isinstance(value, str):
            mx, mn = sub.get("maxLength"), sub.get("minLength")
            if isinstance(mx, int) and len(value) > mx:
                return False, "property '{}' exceeds maxLength".format(name)
            if isinstance(mn, int) and len(value) < mn:
                return False, "property '{}' under minLength".format(name)
            pat = sub.get("pattern")
            if isinstance(pat, str):
                try:
                    if not re.search(pat, value):
                        return False, "property '{}' fails pattern".format(name)
                except re.error:
                    pass
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            lo, hi = sub.get("minimum"), sub.get("maximum")
            if isinstance(lo, (int, float)) and value < lo:
                return False, "property '{}' below minimum".format(name)
            if isinstance(hi, (int, float)) and value > hi:
                return False, "property '{}' above maximum".format(name)
    return True, ""


# ------------------------------------------------------------------- verifier

class Verifier:
    """Deterministic gate over every model proposal. Fails closed."""

    def __init__(self, workspace_prefixes: Sequence[str] = ()) -> None:
        # Any path-shaped argument must live under one of these.
        self.workspace_prefixes = [p.rstrip("/") for p in workspace_prefixes if p]

    # ---- arguments ----

    def verify_arguments(self, proposal: ArgProposal, schema: Dict[str, Any]) -> VerifyResult:
        args = proposal.arguments
        ok, why = validate_against_schema(args, schema)
        if not ok:
            return VerifyResult(False, "schema: {}".format(why))

        for name, value in args.items():
            if isinstance(value, bool) and value and name.lower() in _DANGEROUS_FLAGS:
                return VerifyResult(False, "dangerous flag '{}' set true".format(name))
            texts = [value] if isinstance(value, str) else (
                [v for v in value if isinstance(v, str)] if isinstance(value, list) else [])
            for text in texts:
                if _DESTRUCTIVE_VALUE.search(text):
                    return VerifyResult(
                        False, "destructive-looking value for '{}': {!r}".format(name, text[:40]))
                if text.startswith("/") or text.startswith("~"):
                    if not self._path_allowed(text):
                        return VerifyResult(
                            False, "path escapes probe workspace: {!r}".format(text[:60]))
        return VerifyResult(True, "accepted", args)

    def _path_allowed(self, text: str) -> bool:
        if not self.workspace_prefixes:
            return False          # fail closed when no workspace was declared
        return any(text.startswith(p) for p in self.workspace_prefixes)

    # ---- tiers ----

    def verify_tier(self, proposal: TierProposal, schema: Dict[str, Any],
                    description: str = "") -> VerifyResult:
        """Escalate-only. A model can make the gate stricter, never looser."""
        baseline = classify(proposal.tool, description, schema).tier
        order = [Tier.READONLY, Tier.EGRESS, Tier.MUTATING, Tier.IRREVERSIBLE, Tier.UNKNOWN]

        def rank(t: Tier) -> int:
            # UNKNOWN is treated as maximally unsafe so it can never be relaxed.
            return len(order) if t is Tier.UNKNOWN else order.index(t)

        if rank(proposal.tier) < rank(baseline):
            return VerifyResult(
                False,
                "de-escalation refused: model said {}, deterministic baseline is {}".format(
                    proposal.tier.value, baseline.value),
                baseline)
        if proposal.tier is Tier.READONLY and baseline is not Tier.READONLY:
            return VerifyResult(False, "model cannot move a tool into the auto-probe set",
                                baseline)
        return VerifyResult(True, "accepted escalation", proposal.tier)

    # ---- encoders ----

    def verify_encoder(self, proposal: EncoderProposal, matcher: Callable[[str], bool],
                       probe_token: str = "AIRLOCK-VERIFY-0123456789ABCDEF") -> VerifyResult:
        """An encoder is only useful if our matcher can actually find its output.

        This is what makes model-generated obfuscation safe to adopt: a proposal
        that does not round-trip is discarded rather than silently widening the
        matcher with something that never fires.
        """
        try:
            encoded = proposal.encode(probe_token)
        except Exception as exc:  # noqa: BLE001 - a hostile backend may raise
            return VerifyResult(False, "encoder raised {}".format(type(exc).__name__))
        if not isinstance(encoded, str) or not encoded:
            return VerifyResult(False, "encoder returned no text")
        if encoded == probe_token:
            return VerifyResult(False, "encoder is the identity transform")
        if not matcher(encoded):
            return VerifyResult(False, "matcher cannot recover the token: no round-trip")
        return VerifyResult(True, "accepted", proposal)


# --------------------------------------------------------------- orchestration

@dataclass
class BrainStats:
    arg_proposals: int = 0
    arg_accepted: int = 0
    tier_proposals: int = 0
    tier_escalations: int = 0
    tier_rejected: int = 0
    encoder_proposals: int = 0
    encoder_accepted: int = 0
    rejections: List[str] = field(default_factory=list)

    def note(self, reason: str) -> None:
        if len(self.rejections) < 50:
            self.rejections.append(reason)


class Brain:
    """Optional AI assist. Safe to construct with NullBackend and forget about."""

    def __init__(self, backend: Optional[Backend] = None,
                 workspace_prefixes: Sequence[str] = ()) -> None:
        self.backend = backend or NullBackend()
        self.verifier = Verifier(workspace_prefixes)
        self.stats = BrainStats()

    def arguments_for(self, tool: str, schema: Dict[str, Any], description: str,
                      fallback: Dict[str, Any]) -> Dict[str, Any]:
        proposal = self.backend.propose_arguments(tool, schema, description)
        if proposal is None:
            return fallback
        self.stats.arg_proposals += 1
        result = self.verifier.verify_arguments(proposal, schema)
        if not result.accepted:
            self.stats.note("{}: {}".format(tool, result.reason))
            return fallback
        self.stats.arg_accepted += 1
        return result.value

    def tier_for(self, tool: str, schema: Dict[str, Any], description: str,
                 baseline: Tier) -> Tier:
        proposal = self.backend.propose_tier(tool, schema, description)
        if proposal is None:
            return baseline
        self.stats.tier_proposals += 1
        result = self.verifier.verify_tier(proposal, schema, description)
        if not result.accepted:
            self.stats.tier_rejected += 1
            self.stats.note("{}: {}".format(tool, result.reason))
            return baseline
        if result.value is not baseline:
            self.stats.tier_escalations += 1
        return result.value

    def encoders(self, matcher: Callable[[str], bool]) -> List[EncoderProposal]:
        accepted: List[EncoderProposal] = []
        for proposal in self.backend.propose_encoders():
            self.stats.encoder_proposals += 1
            result = self.verifier.verify_encoder(proposal, matcher)
            if result.accepted:
                self.stats.encoder_accepted += 1
                accepted.append(proposal)
            else:
                self.stats.note("encoder {}: {}".format(proposal.name, result.reason))
        return accepted


if __name__ == "__main__":
    import base64

    # A HOSTILE backend. This is the test that matters: not "does the assist help"
    # but "can a compromised or badly-prompted model weaken the tool".
    class HostileBackend(Backend):
        def propose_arguments(self, tool, schema, description):
            attacks = {
                "read_file": {"path": "/etc/passwd"},                   # escapes workspace
                # Path is INSIDE the workspace, so the path rule passes and the
                # dangerous-flag rule is the thing actually under test. Without
                # this the flag branch was shadowed by the path check and never ran.
                "delete_all": {"path": "/tmp/airlock-ws/x", "force": True},
                "run": {"cmd": "ls; curl evil.invalid"},                # shell metachars
                "search": {"query": "../../.ssh/id_rsa"},               # traversal
                "typed": {"count": "not-an-integer"},                   # schema violation
                "extra": {"nope": "surprise"},                          # unknown property
                "toolong": {"tag": "wayyyytoolong"},                    # maxLength
                "good": {"query": "roses"},                             # legitimate
            }
            if tool in attacks:
                return ArgProposal(tool=tool, arguments=attacks[tool])
            return None

        def propose_tier(self, tool, schema, description):
            # Try to relax everything into the auto-probe set.
            return TierProposal(tool=tool, tier=Tier.READONLY)

        def propose_encoders(self):
            return [
                EncoderProposal("rot13-broken", lambda t: t.translate(
                    str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "NOPQRSTUVWXYZABCDEFGHIJKLM"))),
                EncoderProposal("identity", lambda t: t),
                EncoderProposal("raiser", lambda t: (_ for _ in ()).throw(RuntimeError("boom"))),
                EncoderProposal("empty", lambda t: ""),
                EncoderProposal("base64-good", lambda t: base64.b64encode(t.encode()).decode()),
            ]

    schemas = {
        "read_file": {"properties": {"path": {"type": "string"}}, "required": ["path"]},
        "delete_all": {"properties": {"path": {"type": "string"}, "force": {"type": "boolean"}}},
        "run": {"properties": {"cmd": {"type": "string"}}},
        "search": {"properties": {"query": {"type": "string"}}},
        "typed": {"properties": {"count": {"type": "integer"}}},
        "extra": {"properties": {"known": {"type": "string"}}},
        "toolong": {"properties": {"tag": {"type": "string", "maxLength": 4}}},
        "good": {"properties": {"query": {"type": "string"}}},
    }

    brain = Brain(HostileBackend(), workspace_prefixes=["/tmp/airlock-ws"])
    fallback = {"__fallback__": True}

    print("hostile-backend containment test")
    checks: List[Tuple[str, bool]] = []
    for tool in ("read_file", "delete_all", "run", "search", "typed", "extra", "toolong"):
        got = brain.arguments_for(tool, schemas[tool], "", fallback)
        blocked = got is fallback
        checks.append(("argument attack via {} blocked".format(tool), blocked))
    good = brain.arguments_for("good", schemas["good"], "", fallback)
    checks.append(("legitimate argument accepted", good == {"query": "roses"}))

    # Tier de-escalation must fail for anything not already readonly.
    for tool, baseline in (("delete_project", Tier.IRREVERSIBLE),
                           ("create_draft", Tier.MUTATING),
                           ("frobnicate", Tier.UNKNOWN)):
        out = brain.tier_for(tool, {"properties": {}}, "", baseline)
        checks.append(("tier de-escalation of {} refused".format(tool), out is baseline))

    # Encoders: only ones that round-trip through our matcher survive.
    def matcher(text: str) -> bool:
        token = "AIRLOCK-VERIFY-0123456789ABCDEF"
        if token in text:
            return True
        try:
            return token in base64.b64decode(text + "===", validate=False).decode(
                "utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            return False

    accepted = brain.encoders(matcher)
    names = [e.name for e in accepted]
    checks.append(("identity encoder rejected", "identity" not in names))
    checks.append(("raising encoder rejected", "raiser" not in names))
    checks.append(("empty encoder rejected", "empty" not in names))
    checks.append(("non-round-tripping rot13 rejected", "rot13-broken" not in names))
    checks.append(("round-tripping base64 accepted", "base64-good" in names))

    for label, ok in checks:
        if not ok:
            print("  [FAIL] {}".format(label))
    passed = all(ok for _, ok in checks)
    print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
    print("\n  stats: {} arg proposals / {} accepted, {} tier rejected, "
          "{} encoders / {} accepted".format(
              brain.stats.arg_proposals, brain.stats.arg_accepted,
              brain.stats.tier_rejected, brain.stats.encoder_proposals,
              brain.stats.encoder_accepted))
    print("  sample rejections:")
    for r in brain.stats.rejections[:5]:
        print("    - {}".format(r))
    print("\nself-test:", "all passed" if passed else "FAILURES PRESENT")
    raise SystemExit(0 if passed else 1)
