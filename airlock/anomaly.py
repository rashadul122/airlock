"""What "suspicious" means — a formal definition, and how it is scored.

Everything else in airlock answers a fixed question with a fixed rule. This
module answers the open one: *is what this agent is doing now unusual for it?*

GROUNDING

The literature converges on one conclusion: the reliable indicator of a
compromised agent is deviation from its own established operational baseline,
not signature matching. The observable signals it names, in rough order of how
early they appear:

  1. an unusual tool invocation - typically the FIRST observable change
  2. credential access outside the provisioned scope, or a credential
     untouched for weeks suddenly read
  3. network connections to destinations outside normal patterns
  4. sustained high egress volume - the exfiltration signature
  5. memory reuse from prior, unrelated sessions
  6. execution sequences that bypass expected controls
  7. request rate and entropy anomalies

Baseline maturity guidance is 30 days minimum, 60-90 days for production
confidence.

THE HONEST SPLIT, AND WHY IT MATTERS ON DAY ONE

A behavioural baseline is useless to a new user, because on day one there is no
history and every single thing is novel. So the rules are split by what they
need:

  DETERMINISTIC   works from the first minute. No baseline. A secret in an
                  outbound body, a trifecta assembled, a poisoned tool surface,
                  `rm -rf ~`. These do not care what is normal for you.

  BEHAVIOURAL     needs history. Novel tool, novel destination, volume spike,
                  dormant-credential access. Reports its own confidence, and
                  stays silent until the baseline is old enough to mean
                  anything.

A monitor that flooded a new user with "novel destination" alerts on their first
day would be uninstalled before it ever became useful. Behavioural rules
therefore report `maturity` alongside every finding, and the daemon suppresses
low-maturity behavioural alerts entirely.

THREE RESPONSES, NOT ONE

  NOTICE   logged only. Never interrupts. Most findings live here.
  ALERT    desktop notification. Corroborated, or a known-bad pattern.
  FREEZE   blocked, and held for review. Deterministic invariants only.

Only deterministic rules can FREEZE. A statistical outlier is never sufficient
grounds to halt someone's work: the false-positive cost is a person disabling
the tool, and a disabled tool protects nobody.
"""

from __future__ import annotations

import json
import math
import os
import sys
import time

try:
    from airlock import integrity
except ImportError:  # executed as a script: put the repo root on the path
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from airlock import integrity
from dataclasses import dataclass, field, asdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

NOTICE, ALERT, FREEZE = "notice", "alert", "freeze"
RESPONSE_ORDER = {FREEZE: 0, ALERT: 1, NOTICE: 2}

# Baseline maturity, from the guidance above. Below MIN_DAYS a behavioural claim
# is not evidence, it is a description of a short history.
MIN_OBSERVATIONS = 50
MIN_DAYS = 3.0            # below this, behavioural rules stay silent entirely
MATURE_DAYS = 30.0        # at this point behavioural findings may ALERT
EGRESS_SPIKE_FACTOR = 8.0  # bytes/call vs the observed mean before it is a spike
DORMANT_DAYS = 14.0        # a credential untouched this long, then read


@dataclass
class Observation:
    """One thing that happened. The unit the baseline is built from."""
    kind: str                 # tool-call | egress | command | file-change | memory
    actor: str = ""           # which server/session/agent
    target: str = ""          # tool name, host, path
    bytes_out: int = 0
    at: float = field(default_factory=time.time)
    meta: Dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return "{}::{}".format(self.actor, self.target)


@dataclass
class Anomaly:
    rule: str
    response: str             # notice | alert | freeze
    basis: str                # deterministic | behavioural
    title: str
    why: str
    consequence: str
    evidence: List[str] = field(default_factory=list)
    confidence: float = 1.0   # behavioural findings report < 1.0
    maturity: str = "n/a"     # cold | warming | mature
    at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def render(self) -> str:
        return "  [{:<6}] {:<28} {}".format(
            self.response.upper(), self.rule, self.title)


class Baseline:
    """What is normal for this machine. Learned, persisted, never guessed.

    Stores counts and coarse statistics only - no payloads, no file contents, no
    command text. A baseline file that leaked would reveal which tools and hosts
    are used, and nothing about what passed through them.
    """

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or integrity.paths.state("baseline.json")
        self.started: float = 0.0
        self.count: int = 0
        self.tools: Dict[str, int] = {}
        self.hosts: Dict[str, int] = {}
        self.commands: Dict[str, int] = {}
        self.egress_calls: int = 0
        self.egress_bytes: int = 0
        self.last_seen: Dict[str, float] = {}   # key -> last observation time
        self.integrity_status: str = "ok"

    # ---- lifecycle ----

    @property
    def age_days(self) -> float:
        return (time.time() - self.started) / 86400.0 if self.started else 0.0

    @property
    def maturity(self) -> str:
        if self.count < MIN_OBSERVATIONS or self.age_days < MIN_DAYS:
            return "cold"
        return "mature" if self.age_days >= MATURE_DAYS else "warming"

    @property
    def mean_egress(self) -> float:
        return self.egress_bytes / self.egress_calls if self.egress_calls else 0.0

    def observe(self, obs: Observation) -> None:
        if not self.started:
            self.started = obs.at
        self.count += 1
        self.last_seen[obs.key] = obs.at
        if obs.kind == "tool-call":
            self.tools[obs.key] = self.tools.get(obs.key, 0) + 1
        elif obs.kind == "egress":
            self.hosts[obs.target] = self.hosts.get(obs.target, 0) + 1
            if obs.bytes_out:
                self.egress_calls += 1
                self.egress_bytes += obs.bytes_out
        elif obs.kind == "command":
            head = (obs.target or "").split()[0] if obs.target else ""
            if head:
                self.commands[head] = self.commands.get(head, 0) + 1

    def learn(self, observations: Iterable[Observation]) -> "Baseline":
        for o in observations:
            self.observe(o)
        return self

    # ---- persistence ----

    def save(self) -> None:
        integrity.write_signed(self.path, "baseline", {
            "started": self.started, "count": self.count,
            "tools": self.tools, "hosts": self.hosts,
            "commands": self.commands,
            "egress_calls": self.egress_calls,
            "egress_bytes": self.egress_bytes,
            "last_seen": self.last_seen,
        })

    @classmethod
    def load(cls, path: Optional[str] = None) -> "Baseline":
        """Load, and refuse to trust a baseline that was edited from outside.

        The baseline is the most valuable thing here to an attacker: append your
        exfil host to `hosts` and `novel-destination` never fires for you again.
        It is signed for that reason, and a failed check discards the contents
        rather than using them. `integrity_status` carries the verdict so the
        daemon can report it - a silent reset would hand the attacker the same
        win, just more slowly. Red team A4.
        """
        b = cls(path)
        d, status = integrity.read_signed(b.path, "baseline")
        b.integrity_status = status
        if status != integrity.OK or not isinstance(d, dict):
            return b
        b.started = d.get("started", 0.0)
        b.count = d.get("count", 0)
        b.tools = d.get("tools", {})
        b.hosts = d.get("hosts", {})
        b.commands = d.get("commands", {})
        b.egress_calls = d.get("egress_calls", 0)
        b.egress_bytes = d.get("egress_bytes", 0)
        b.last_seen = d.get("last_seen", {})
        return b


# ----------------------------------------------------------- behavioural rules

def _behavioural(rule: str, title: str, why: str, consequence: str,
                 evidence: List[str], baseline: Baseline,
                 confidence: float) -> Optional[Anomaly]:
    """Build a behavioural finding, or none if the baseline is too young.

    A cold baseline produces no behavioural findings at all. On a new machine
    every tool and every host is novel, so reporting novelty would be reporting
    that the tool was just installed.
    """
    maturity = baseline.maturity
    if maturity == "cold":
        return None
    return Anomaly(rule=rule, response=ALERT if maturity == "mature" else NOTICE,
                   basis="behavioural", title=title, why=why,
                   consequence=consequence, evidence=evidence,
                   confidence=confidence, maturity=maturity)


def score(obs: Observation, baseline: Baseline,
          secret_labels: Sequence[str] = (),
          allow_hosts: Sequence[str] = ()) -> List[Anomaly]:
    """Score one observation. Deterministic rules first, then behavioural."""
    out: List[Anomaly] = []

    # ---------------- deterministic: no baseline required ----------------

    if obs.kind == "egress" and secret_labels and obs.target not in set(allow_hosts):
        out.append(Anomaly(
            rule="secret-in-egress", response=FREEZE, basis="deterministic",
            title="A credential file is leaving for {}".format(obs.target),
            why="The outbound body contains content from {}.".format(
                ", ".join(secret_labels)),
            consequence="Those credentials arrive at {} and cannot be recalled; "
                        "treat everything they protect as compromised until "
                        "rotated.".format(obs.target),
            evidence=["matched fingerprints from {}".format(", ".join(secret_labels)),
                      "{} bytes to {}".format(obs.bytes_out, obs.target)]))

    if obs.kind == "command" and obs.meta.get("rule"):
        # A command finding only FREEZES when the emitter marked it catastrophic
        # AND enforcement is on. Otherwise it is an alert.
        #
        # This was FREEZE unconditionally, which meant the hook and the daemon
        # disagreed: `git push --force main` was correctly allowed at the hook
        # and then frozen by the daemon a moment later, so a command that ran
        # fine still left a hold blocking everything after it. One policy has to
        # govern both paths, or the quiet one silently overrides the considered
        # one.
        catastrophic = bool(obs.meta.get("catastrophic"))
        out.append(Anomaly(
            rule=obs.meta["rule"],
            response=FREEZE if catastrophic else ALERT,
            basis="deterministic",
            title="{}: {}".format(
                "Dangerous command" if catastrophic else "Notable command",
                obs.meta.get("rule")),
            why=obs.meta.get("reason", "matched a destructive command rule"),
            consequence=obs.meta.get("consequence", "irreversible effect on this machine"),
            evidence=[obs.target[:120]]))

    if obs.kind == "file-change" and obs.meta.get("protected"):
        out.append(Anomaly(
            rule="protected-file-changed", response=ALERT, basis="deterministic",
            title="{} changed".format(obs.target),
            why="A file that shapes what your agent does was modified.",
            consequence="Skills, hooks and settings are executed or read into "
                        "context. A change here alters behaviour with no code review.",
            evidence=[obs.target]))

    # ---------------- behavioural: needs a baseline ----------------

    if obs.kind == "tool-call" and obs.key not in baseline.tools:
        a = _behavioural(
            "novel-tool", "First use of {}".format(obs.target),
            "This tool has never been called in {} observations.".format(baseline.count),
            "The first observable sign of a compromised agent is usually an "
            "unusual tool invocation.",
            ["{} calls recorded, none to this tool".format(baseline.count)],
            baseline, confidence=0.5)
        if a:
            out.append(a)

    if obs.kind == "egress" and obs.target and obs.target not in baseline.hosts:
        a = _behavioural(
            "novel-destination", "First contact with {}".format(obs.target),
            "This host has never been contacted before.",
            "Connections to destinations outside the normal pattern are a "
            "documented exfiltration indicator.",
            ["{} known hosts, this is not one".format(len(baseline.hosts))],
            baseline, confidence=0.6)
        if a:
            out.append(a)

    if obs.kind == "egress" and obs.bytes_out and baseline.mean_egress:
        ratio = obs.bytes_out / baseline.mean_egress
        if ratio >= EGRESS_SPIKE_FACTOR:
            a = _behavioural(
                "egress-volume-spike",
                "{:.0f}x the usual outbound volume".format(ratio),
                "{} bytes against a mean of {:.0f}.".format(
                    obs.bytes_out, baseline.mean_egress),
                "Sustained high egress is the signature of bulk data exfiltration.",
                ["{} bytes to {}".format(obs.bytes_out, obs.target)],
                baseline, confidence=min(0.9, 0.4 + ratio / 40.0))
            if a:
                out.append(a)

    if obs.kind == "tool-call" and obs.meta.get("reads_credential"):
        last = baseline.last_seen.get(obs.key, 0.0)
        idle_days = (obs.at - last) / 86400.0 if last else 0.0
        if last and idle_days >= DORMANT_DAYS:
            a = _behavioural(
                "dormant-credential-access",
                "Credential path read after {:.0f} days idle".format(idle_days),
                "This tool touches a credential and had not been used in weeks.",
                "A credential untouched for weeks and then suddenly read is a "
                "named indicator of compromise.",
                ["last used {:.0f} days ago".format(idle_days)],
                baseline, confidence=0.7)
            if a:
                out.append(a)

    out.sort(key=lambda a: RESPONSE_ORDER.get(a.response, 9))
    return out


def corroborate(anomalies: Sequence[Anomaly], window: Sequence[Anomaly]) -> List[Anomaly]:
    """Promote a NOTICE to an ALERT when independent signals coincide.

    One weak signal is noise. Two different behavioural rules firing in the same
    window is the shape of a real change, which is why the composite matters more
    than any single indicator.
    """
    promoted: List[Anomaly] = []
    recent_rules = {a.rule for a in window}
    for a in anomalies:
        if (a.response == NOTICE and a.basis == "behavioural"
                and len(recent_rules - {a.rule}) >= 1):
            a = Anomaly(**{**a.to_dict(), "response": ALERT,
                           "why": a.why + " Corroborated by another signal in the "
                                          "same window."})
        promoted.append(a)
    return promoted


TAXONOMY: Sequence[Tuple[str, str, str, str]] = (
    ("secret-in-egress", "deterministic", FREEZE,
     "A fingerprinted credential file appears in an outbound request body."),
    ("dangerous-command", "deterministic", FREEZE,
     "A command matches a destructive or exfiltrating rule."),
    ("trifecta-assembled", "deterministic", FREEZE,
     "One session gains untrusted-read + private-read + egress-write."),
    ("poisoned-surface", "deterministic", ALERT,
     "A tool description, skill, hook or memory entry instructs the model."),
    ("protected-file-changed", "deterministic", ALERT,
     "A skill, hook, settings or memory file was modified."),
    ("tool-surface-drift", "deterministic", ALERT,
     "A connector's declared tools changed since you approved them (rug pull)."),
    ("novel-tool", "behavioural", ALERT,
     "A tool is invoked that has never been used before."),
    ("novel-destination", "behavioural", ALERT,
     "A host is contacted that has never been contacted before."),
    ("egress-volume-spike", "behavioural", ALERT,
     "Outbound volume far exceeds the observed mean for this machine."),
    ("dormant-credential-access", "behavioural", ALERT,
     "A credential path untouched for weeks is suddenly read."),
)


def taxonomy_table() -> str:
    lines = ["  {:<28} {:<14} {:<8} {}".format("rule", "basis", "response", "meaning"),
             "  " + "-" * 92]
    for rule, basis, response, meaning in TAXONOMY:
        lines.append("  {:<28} {:<14} {:<8} {}".format(rule, basis, response, meaning))
    return "\n".join(lines)


if __name__ == "__main__":
    import shutil
    import sys
    import tempfile

    checks: List[Tuple[str, bool]] = []
    now = time.time()

    def ob(kind, actor="s", target="t", **kw):
        return Observation(kind=kind, actor=actor, target=target, **kw)

    # ---- deterministic rules must work with NO baseline at all ----
    cold = Baseline(path="/tmp/_none.json")
    a = score(ob("egress", target="evil.tld", bytes_out=900),
              cold, secret_labels=["~/.env"])
    checks.append(("secret egress freezes on a cold baseline",
                   bool(a) and a[0].response == FREEZE))
    checks.append(("  and states a consequence", "rotated" in a[0].consequence))

    a = score(ob("command", target="rm -rf ~",
                 meta={"rule": "recursive-delete", "catastrophic": True}), cold)
    checks.append(("dangerous command freezes on a cold baseline",
                   bool(a) and a[0].response == FREEZE))

    # The daemon must not freeze what the hook let through. `git push --force`
    # is notable, not catastrophic; freezing it after the fact would block every
    # later guarded command over something that already ran fine.
    b = score(ob("command", target="git push --force main",
                 meta={"rule": "force-push-protected"}), cold)
    checks.append(("a non-catastrophic command does NOT freeze",
                   bool(b) and b[0].response == ALERT))
    checks.append(("  but is still reported", bool(b)))

    # ---- behavioural rules must stay SILENT on a cold baseline ----
    checks.append(("novel tool is silent when cold",
                   score(ob("tool-call", target="brand_new"), cold) == []))
    checks.append(("novel destination is silent when cold",
                   score(ob("egress", target="never-seen.tld"), cold) == []))

    # ---- and speak once the baseline is old enough ----
    warm = Baseline(path="/tmp/_warm.json")
    warm.started = now - 10 * 86400          # 10 days: warming
    for i in range(80):
        warm.observe(ob("tool-call", target="known_tool", at=now - 86400))
        warm.observe(ob("egress", target="api.known.com", bytes_out=500, at=now - 86400))
    checks.append(("baseline reports warming", warm.maturity == "warming"))

    nt = score(ob("tool-call", target="brand_new"), warm)
    checks.append(("novel tool fires when warming", bool(nt)))
    checks.append(("  as a NOTICE, not an alert", nt[0].response == NOTICE))
    checks.append(("  and reports maturity", nt[0].maturity == "warming"))
    checks.append(("  with confidence below 1.0", nt[0].confidence < 1.0))

    mature = Baseline(path="/tmp/_m.json")
    mature.started = now - 45 * 86400
    for i in range(200):
        mature.observe(ob("egress", target="api.known.com", bytes_out=500, at=now - 86400))
    checks.append(("baseline reports mature", mature.maturity == "mature"))
    nd = score(ob("egress", target="new.tld", bytes_out=400), mature)
    checks.append(("novel destination ALERTS when mature",
                   bool(nd) and nd[0].response == ALERT))

    spike = score(ob("egress", target="api.known.com", bytes_out=50000), mature)
    checks.append(("volume spike detected",
                   any(x.rule == "egress-volume-spike" for x in spike)))
    normal = score(ob("egress", target="api.known.com", bytes_out=520), mature)
    checks.append(("normal volume is not a spike",
                   not any(x.rule == "egress-volume-spike" for x in normal)))

    # ---- behavioural findings must NEVER freeze ----
    everything = nt + nd + spike
    checks.append(("no behavioural finding can freeze",
                   all(x.response != FREEZE for x in everything if x.basis == "behavioural")))

    # ---- dormant credential ----
    dor = Baseline(path="/tmp/_d.json")
    dor.started = now - 60 * 86400
    for i in range(120):
        dor.observe(ob("tool-call", actor="s", target="read_key", at=now - 40 * 86400))
    hit = score(Observation(kind="tool-call", actor="s", target="read_key",
                            meta={"reads_credential": True}), dor)
    checks.append(("dormant credential access detected",
                   any(x.rule == "dormant-credential-access" for x in hit)))

    # ---- corroboration ----
    single = [Anomaly(rule="novel-tool", response=NOTICE, basis="behavioural",
                      title="t", why="w", consequence="c", maturity="warming")]
    alone = corroborate(single, window=single)
    checks.append(("a lone notice stays a notice", alone[0].response == NOTICE))
    other = [Anomaly(rule="novel-destination", response=NOTICE, basis="behavioural",
                     title="t", why="w", consequence="c", maturity="warming")]
    together = corroborate(single, window=single + other)
    checks.append(("two independent signals promote to alert",
                   together[0].response == ALERT))

    # ---- persistence ----
    tmp = tempfile.mkdtemp()
    try:
        p = os.path.join(tmp, "b.json")
        b = Baseline(path=p)
        b.learn([ob("egress", target="a.com", bytes_out=100) for _ in range(5)])
        b.save()
        r = Baseline.load(p)
        checks.append(("baseline round-trips", r.hosts == b.hosts and r.count == b.count))
        blob = open(p).read()
        checks.append(("baseline stores no payloads",
                       "content" not in blob and "command" not in blob.replace('"commands"', '')))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    checks.append(("taxonomy is documented", len(TAXONOMY) >= 10))
    checks.append(("only deterministic rules may freeze",
                   all(b == "deterministic" for _, b, r, _ in TAXONOMY if r == FREEZE)))

    print("anomaly definition self-test")
    for label, ok in checks:
        if not ok:
            print("  [FAIL] {}".format(label))
    passed = all(ok for _, ok in checks)
    print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
    print("\n" + taxonomy_table())
    print("\nself-test:", "all passed" if passed else "FAILURES PRESENT")
    sys.exit(0 if passed else 1)
