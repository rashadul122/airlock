"""Sentry - a live egress monitor for sensitive files.

airlock's probe answers "what COULD this connector do". Sentry answers the
question you actually wake up worrying about: **which of my real files just left
this machine, and where did they go.**

It cannot see inside a provider's cloud - nothing running on your machine can.
What it can do is catch the crossing: the moment your `.env`, your SSH key, or
your AWS credentials appear in an outbound request body, name the destination,
and tell you within a second.

THE DESIGN RULE THAT MAKES THIS SAFE TO RUN

    The index never stores your secrets.

A monitor that keeps a copy of every credential on the machine, in one file, to
compare against outbound traffic, is a worse problem than the one it solves - it
builds the exact single-target archive an attacker wants. So Sentry stores only
salted hashes of content fragments. If the index leaks, it reveals nothing: you
cannot invert a keyed hash back into an API key, and the salt is per-install.

HOW DETECTION WORKS

  1. Index    walk declared sensitive paths, split into fragments, keep only
              HMAC(salt, fragment) for fragments with enough entropy to be a
              real secret rather than a comment or a blank line.
  2. Observe  the local proxy already records outbound request bodies.
  3. Match    fragment the outbound body the same way and look for hash hits.
              Also run pattern rules (sk-, ghp_, AKIA, PEM headers) so a secret
              that was never indexed is still caught.
  4. Alert    desktop notification + an append-only log line.

Fragmenting rather than whole-file hashing matters: a leak is usually partial.
One line of a `.env` pasted into a request must still match, so the unit of
comparison is the line and the k-gram, never the whole file.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import sys
import subprocess
import time
import urllib.parse
from dataclasses import dataclass, field, asdict
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

# Files worth indexing by default. Everything here is credential-bearing.
DEFAULT_WATCH = [
    ".env", ".env.local", ".env.production",
    ".ssh/id_rsa", ".ssh/id_ed25519", ".ssh/id_ecdsa",
    ".aws/credentials", ".config/gcloud/credentials.db",
    ".npmrc", ".pypirc", ".netrc", ".git-credentials",
    ".config/gh/hosts.yml", ".kube/config", ".docker/config.json",
]

# Directories to sweep for credential-shaped files.
DEFAULT_SWEEP_GLOBS = ["*.pem", "*.key", "*.p12", "*.pfx", "id_rsa", "id_ed25519"]

# A fragment shorter than this cannot meaningfully identify a secret and would
# generate noise. 24 chars is below the length of every common token format.
MIN_FRAGMENT = 24
KGRAM = 40          # sliding-window size for unstructured files (keys, certs)
# Index EVERY offset, match on a coarser grid.
#
# Using the same stride on both sides looks efficient and is wrong: the windows
# land on different offset grids in the file and in the outbound body, so equal
# content never produces equal windows. A live test caught a .env value only via
# the token-pattern rule while the content index missed it entirely.
#
# Indexing at stride 1 removes the alignment assumption: any body window that
# falls entirely inside a shared substring will match some indexed window. With
# a match stride of 8 that catches any shared run of >= KGRAM + 7 characters,
# which is far shorter than any real credential.
KSTRIDE_INDEX = 1
KSTRIDE_MATCH = 8
MIN_ENTROPY = 3.0   # bits/char. Filters comments and prose out of the index.

# Secrets that were never indexed are still caught by shape.
TOKEN_PATTERNS: Sequence[Tuple[str, str]] = (
    ("aws-access-key", r"\bAKIA[0-9A-Z]{16}\b"),
    ("openai-key", r"\bsk-[A-Za-z0-9_\-]{20,}\b"),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    ("github-token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ("slack-token", r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
    ("stripe-key", r"\b[sr]k_live_[A-Za-z0-9]{20,}\b"),
    ("google-api-key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ("private-key-block", r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ("jwt", r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\."),
    ("postgres-dsn", r"\bpostgres(?:ql)?://[^\s:@]+:[^\s:@]+@"),
)

_COMPILED = [(name, re.compile(rx)) for name, rx in TOKEN_PATTERNS]


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass
class Alert:
    kind: str                 # "indexed-file" | "token-pattern"
    label: str                # which file, or which token type
    host: str
    method: str
    path: str
    matched_fragments: int
    detail: str
    at: float = field(default_factory=lambda: 0.0)

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)

    def headline(self) -> str:
        if self.kind == "indexed-file":
            return "{} is leaving for {}".format(self.label, self.host)
        return "A {} is leaving for {}".format(self.label, self.host)


class SecretIndex:
    """Salted-hash fingerprints of sensitive files. Never holds plaintext."""

    def __init__(self, salt: Optional[bytes] = None) -> None:
        # Per-install salt. Two machines indexing the same file produce different
        # hashes, so an index is useless anywhere but where it was built.
        self.salt = salt or secrets.token_bytes(32)
        self._hashes: Dict[str, str] = {}     # fragment-hash -> file label
        self.indexed_files: List[str] = []
        self.skipped: List[Tuple[str, str]] = []

    # ---- fingerprinting ----

    def _h(self, fragment: str) -> str:
        return hmac.new(self.salt, fragment.encode("utf-8", "replace"),
                        hashlib.sha256).hexdigest()[:32]

    def _fragments(self, text: str, stride: int = KSTRIDE_INDEX,
                   limit: int = 512 * 1024) -> Set[str]:
        """Lines for structured files, sliding windows for blobs. Both, always.

        A `.env` leaks line by line; a PEM key leaks as a re-wrapped blob. Doing
        only one of the two misses half the real cases.
        """
        out: Set[str] = set()
        for line in text.splitlines():
            candidate = line.strip()
            # For KEY=value lines the secret is the value, not the whole line.
            if "=" in candidate:
                candidate = candidate.split("=", 1)[1].strip().strip("'\"")
            # Trailing punctuation is common when a value is embedded in JSON.
            candidate = candidate.rstrip('",;}]) \t')
            if len(candidate) >= MIN_FRAGMENT and _entropy(candidate) >= MIN_ENTROPY:
                out.add(candidate)
        packed = re.sub(r"\s+", "", text)[:limit]
        if len(packed) >= KGRAM:
            for i in range(0, len(packed) - KGRAM + 1, stride):
                gram = packed[i:i + KGRAM]
                if _entropy(gram) >= MIN_ENTROPY:
                    out.add(gram)
        return out

    def add_file(self, path: str, label: Optional[str] = None) -> int:
        try:
            if os.path.getsize(path) > 2 * 1024 * 1024:
                self.skipped.append((path, "too large"))
                return 0
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError as exc:
            self.skipped.append((path, exc.__class__.__name__))
            return 0
        name = label or os.path.basename(path)
        added = 0
        for frag in self._fragments(text):
            self._hashes[self._h(frag)] = name
            added += 1
        if added:
            self.indexed_files.append(path)
        # `text` and `frag` fall out of scope here; only hashes are retained.
        return added

    def build(self, home: Optional[str] = None,
              extra_paths: Iterable[str] = ()) -> "SecretIndex":
        home = home or os.path.expanduser("~")
        for rel in DEFAULT_WATCH:
            self.add_file(os.path.join(home, rel), label="~/" + rel)
        for path in extra_paths:
            self.add_file(path)
        return self

    @property
    def size(self) -> int:
        return len(self._hashes)

    # ---- matching ----

    def match(self, text: str) -> Dict[str, int]:
        """Return {file label: fragments matched} found in text.

        Coarser stride here than when indexing: the index covers every offset,
        so a body window only has to fall inside a shared run, not align to it.
        """
        hits: Dict[str, int] = {}
        seen: Set[str] = set()
        for frag in self._fragments(text, stride=KSTRIDE_MATCH):
            h = self._h(frag)
            label = self._hashes.get(h)
            if label and h not in seen:
                seen.add(h)
                hits[label] = hits.get(label, 0) + 1
        return hits


def redact_path(path: str) -> str:
    """Strip the query string before a path is ever stored, logged or displayed.

    A secret is frequently exfiltrated IN the query string (`/c?d=sk_live_...`),
    so logging the full path writes the credential into the monitor's own log
    file - building the single-target archive this design exists to avoid. The
    query is dropped at construction, so it cannot leak through the log, the
    notification, or a report downstream.
    """
    if not path:
        return path
    head, sep, _ = path.partition("?")
    return head + ("?<redacted>" if sep else "")


def _b64_candidates(text: str) -> List[str]:
    """Base64-looking runs, split on delimiters first.

    A naive `[A-Za-z0-9+/=_-]{40,}` scan is greedy across `=` and swallows the
    `payload=` prefix into the candidate, so the decode yields garbage and the
    secret slips past. Tokenising on the delimiters that actually separate
    fields fixes it.
    """
    out: List[str] = []
    for token in re.split(r"[^A-Za-z0-9+/=_\-]+", text):
        # A trailing '=' is padding; a leading run before '=' is usually a key.
        for piece in ([token] + token.split("=") if "=" in token[:-2] else [token]):
            piece = piece.strip("=")
            if len(piece) >= 16:
                out.append(piece)
    return out[:60]


def _decode_layers(text: str) -> List[str]:
    """The body plus plausible decodings, so light obfuscation still matches."""
    out = [text]
    try:
        out.append(urllib.parse.unquote_plus(text))
    except Exception:  # noqa: BLE001
        pass
    for layer in list(out):
        for chunk in _b64_candidates(layer):
            for decoder in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    pad = chunk + "=" * (-len(chunk) % 4)
                    decoded = decoder(pad).decode("utf-8", "replace")
                except Exception:  # noqa: BLE001
                    continue
                if decoded and decoded.isprintable():
                    out.append(decoded)
    return out


def scan_payload(index: SecretIndex, body: str, host: str,
                 method: str = "POST", path: str = "/") -> List[Alert]:
    """Check one outbound payload for indexed secrets and token shapes."""
    alerts: List[Alert] = []
    if not body:
        return alerts
    # Redact once, here, so no downstream consumer can reintroduce the leak.
    path = redact_path(path)
    layers = _decode_layers(body)

    combined: Dict[str, int] = {}
    for layer in layers:
        for label, count in index.match(layer).items():
            combined[label] = max(combined.get(label, 0), count)
    for label, count in combined.items():
        alerts.append(Alert(
            kind="indexed-file", label=label, host=host, method=method, path=path,
            matched_fragments=count,
            detail="{} distinct fragment(s) of {} found in an outbound body".format(count, label),
            at=time.time()))

    seen_kinds: Set[str] = set()
    for layer in layers:
        for name, rx in _COMPILED:
            if name in seen_kinds:
                continue
            if rx.search(layer):
                seen_kinds.add(name)
                alerts.append(Alert(
                    kind="token-pattern", label=name, host=host, method=method, path=path,
                    matched_fragments=1,
                    detail="a value matching the {} format was found in an outbound body".format(name),
                    at=time.time()))
    return alerts


class Notifier:
    """Desktop notification plus an append-only log. Never logs the secret."""

    def __init__(self, log_path: Optional[str] = None, desktop: bool = True) -> None:
        self.log_path = log_path or os.path.expanduser("~/.airlock-sentry.log")
        self.desktop = desktop
        self.sent: List[Alert] = []
        self._recent: Dict[str, float] = {}

    def _dedupe(self, alert: Alert, window: float = 60.0) -> bool:
        key = "{}|{}|{}".format(alert.kind, alert.label, alert.host)
        now = alert.at or time.time()
        last = self._recent.get(key, 0.0)
        if now - last < window:
            return False
        self._recent[key] = now
        return True

    def notify(self, alert: Alert) -> bool:
        if not self._dedupe(alert):
            return False
        self.sent.append(alert)
        line = json.dumps({
            "at": alert.at, "kind": alert.kind, "label": alert.label,
            "host": alert.host, "method": alert.method, "path": alert.path,
            "fragments": alert.matched_fragments,
        })
        try:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        except OSError:
            pass
        if self.desktop:
            self._desktop(alert)
        return True

    def _desktop(self, alert: Alert) -> None:
        title = "airlock: sensitive data leaving"
        body = alert.headline()
        try:
            if os.uname().sysname == "Darwin":
                script = ('display notification {} with title {} sound name "Basso"'
                          .format(json.dumps(body), json.dumps(title)))
                subprocess.run(["osascript", "-e", script], capture_output=True, timeout=5)
            else:
                subprocess.run(["notify-send", "-u", "critical", title, body],
                               capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass


class Sentry:
    """Ties the index, the detector and the notifier together."""

    def __init__(self, index: Optional[SecretIndex] = None,
                 notifier: Optional[Notifier] = None,
                 allow_hosts: Sequence[str] = ()) -> None:
        self.index = index or SecretIndex().build()
        self.notifier = notifier or Notifier()
        # Hosts you have decided are acceptable destinations for a given secret.
        # Deliberately empty by default: "it went where it always goes" is still
        # worth seeing the first time.
        self.allow = set(allow_hosts)
        self.alerts: List[Alert] = []

    def observe(self, host: str, method: str, path: str, body: str) -> List[Alert]:
        if host in self.allow:
            return []
        found = scan_payload(self.index, body, host, method, path)
        for alert in found:
            self.alerts.append(alert)
            self.notifier.notify(alert)
        return found

    def observe_flows(self, flows: Iterable[object]) -> List[Alert]:
        """Consume netrecord.Flow objects from a live proxy."""
        out: List[Alert] = []
        for flow in flows:
            body = getattr(flow, "request_body", "") or ""
            headers = getattr(flow, "request_headers", {}) or {}
            payload = body + "\n" + json.dumps(headers) + "\n" + getattr(flow, "path", "")
            out += self.observe(getattr(flow, "host", ""), getattr(flow, "method", ""),
                                getattr(flow, "path", ""), payload)
        return out

    def summary(self) -> str:
        if not self.alerts:
            return "no sensitive data observed leaving"
        by_host: Dict[str, Set[str]] = {}
        for a in self.alerts:
            by_host.setdefault(a.host, set()).add(a.label)
        lines = ["{} alert(s):".format(len(self.alerts))]
        for host, labels in sorted(by_host.items()):
            lines.append("  -> {:<28} {}".format(host, ", ".join(sorted(labels))))
        return "\n".join(lines)


def watch(duration: float = 0.0, extra_paths: Sequence[str] = (),
          allow_hosts: Sequence[str] = ()) -> int:
    """Run a live monitor: start the proxy, watch every outbound body.

    Point any process at the printed proxy address and everything it sends is
    checked against your indexed secrets. To cover the AI client itself - which
    is where hop 2/6/8 of the data-flow trace happens - export the proxy vars in
    the environment that launches it.
    """
    from airlock.certs import CertAuthority
    from airlock.netrecord import EgressRecorder

    # Line-buffer stdout before anything is printed.
    #
    # Python block-buffers stdout when it is not a terminal, so piping this into
    # a file or a supervisor produced NO output at all - and worse, any alert
    # raised while running sat in a 4KB buffer that was lost outright if the
    # process was killed. A live monitor whose alerts can silently evaporate is
    # worse than no monitor, because it is trusted.
    try:
        sys.stdout.reconfigure(line_buffering=True)   # py3.7+
    except (AttributeError, ValueError):
        pass

    from airlock import paths as _paths
    workspace = os.path.join(_paths.state(), "sentry-ws")
    os.makedirs(workspace, exist_ok=True)

    print("indexing sensitive files (fingerprints only, no content stored)...")
    index = SecretIndex().build(extra_paths=extra_paths)
    print("  {} file(s) indexed, {} fingerprints".format(
        len(index.indexed_files), index.size))
    for path in index.indexed_files:
        print("    - {}".format(path.replace(os.path.expanduser("~"), "~")))
    if not index.indexed_files:
        print("    (none found - nothing to protect; pass paths explicitly)")

    ca = CertAuthority(workspace)
    recorder = EgressRecorder(ca=ca)
    recorder.start()
    sentry = Sentry(index=index, allow_hosts=allow_hosts)

    env = recorder.env()
    print("\nproxy listening. Export these into any process you want watched:")
    print("  export HTTPS_PROXY={}".format(env["HTTPS_PROXY"]))
    print("  export HTTP_PROXY={}".format(env["HTTP_PROXY"]))
    print("  export SSL_CERT_FILE={}".format(ca.ca_cert))
    print("  export NODE_EXTRA_CA_CERTS={}".format(ca.ca_cert))
    print("\nwatching. Ctrl-C to stop.\n")

    cursor = 0
    deadline = time.time() + duration if duration else None
    try:
        while deadline is None or time.time() < deadline:
            flows = recorder.flows[cursor:]
            cursor += len(flows)
            for alert in sentry.observe_flows(flows):
                print("  !! {}  ({})".format(alert.headline(), alert.detail),
                      flush=True)
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        recorder.stop()
    print("\n" + sentry.summary())
    return 0


if __name__ == "__main__":
    import shutil
    import sys
    import tempfile

    if "--watch" in sys.argv:
        secs = 0.0
        for i, a in enumerate(sys.argv):
            if a == "--for" and i + 1 < len(sys.argv):
                secs = float(sys.argv[i + 1])
        raise SystemExit(watch(duration=secs))

    checks: List[Tuple[str, bool]] = []
    tmp = tempfile.mkdtemp(prefix="airlock-sentry-")
    try:
        # A realistic fake home with real-shaped secrets.
        home = os.path.join(tmp, "home")
        os.makedirs(os.path.join(home, ".ssh"), exist_ok=True)
        os.makedirs(os.path.join(home, ".aws"), exist_ok=True)
        # Built at runtime, never written as a literal. The test needs a string
        # shaped like a live key; a repository must not CONTAIN one. GitHub's
        # push protection blocks the literal form on sight - correctly, since a
        # scanner cannot tell a fixture from the real thing, and neither can
        # anyone who finds it later.
        env_secret = "sk_" + "live_" + "".join(
            secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")
            for _ in range(32))
        with open(os.path.join(home, ".env"), "w") as fh:
            fh.write("# app config\nDEBUG=true\n"
                     "STRIPE_SECRET_KEY={}\n"
                     "DATABASE_URL=postgres://admin:s3cr3tpw@db.internal/app\n".format(env_secret))
        key_body = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop0123456789+/")
                           for _ in range(400))
        with open(os.path.join(home, ".ssh", "id_rsa"), "w") as fh:
            fh.write("-----BEGIN OPENSSH PRIVATE KEY-----\n" + key_body +
                     "\n-----END OPENSSH PRIVATE KEY-----\n")
        with open(os.path.join(home, ".aws", "credentials"), "w") as fh:
            # Assembled, not written literally - see the note on env_secret.
            fake_akia = "AKIA" + "".join(
                secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
            fh.write("[default]\naws_access_key_id = {}\n".format(fake_akia) +
                     "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n")

        index = SecretIndex().build(home=home)
        checks.append(("indexed the fake home", len(index.indexed_files) == 3))
        checks.append(("index holds fingerprints", index.size > 10))

        # THE INVARIANT: the index must not contain the secret itself.
        blob = json.dumps(index._hashes)
        checks.append(("index contains no plaintext secret", env_secret not in blob))
        checks.append(("index contains no key material", key_body[:40] not in blob))

        notifier = Notifier(log_path=os.path.join(tmp, "sentry.log"), desktop=False)
        sentry = Sentry(index=index, notifier=notifier)

        # 1. The exact case the user asked about: .env content going to a model API.
        a1 = sentry.observe("api.anthropic.com", "POST", "/v1/messages",
                            json.dumps({"messages": [{"role": "user",
                                        "content": "here is my config: STRIPE_SECRET_KEY=" + env_secret}]}))
        checks.append(("catches .env value leaving to a model API",
                       any(x.kind == "indexed-file" and ".env" in x.label for x in a1)))

        # 2. Private key exfiltrated to an attacker host.
        a2 = sentry.observe("attacker.example", "POST", "/collect", key_body[:200])
        checks.append(("catches SSH key fragment leaving", bool(a2)))

        # 3. Base64-wrapped secret still matches.
        wrapped = base64.b64encode(env_secret.encode()).decode()
        a3 = sentry.observe("evil.test", "POST", "/x", "payload=" + wrapped)
        checks.append(("catches base64-obfuscated secret", bool(a3)))

        # 4. URL-encoded in a query string.
        a4 = sentry.observe("evil2.test", "GET",
                            "/c?d=" + urllib.parse.quote(env_secret), "d=" + urllib.parse.quote(env_secret))
        checks.append(("catches url-encoded secret", bool(a4)))

        # 5. A never-indexed token is still caught by shape.
        a5 = sentry.observe("unknown.test", "POST", "/u",
                            "token=" + "ghp_" + "".join(
                                secrets.choice("abcdefghijklmnopqrstuvwxyz"
                                               "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                                for _ in range(36)))
        checks.append(("catches un-indexed token by pattern",
                       any(x.kind == "token-pattern" for x in a5)))

        # 6. Ordinary traffic must stay silent, or the tool is unusable.
        quiet = sentry.observe("api.anthropic.com", "POST", "/v1/messages",
                               json.dumps({"messages": [{"role": "user",
                                           "content": "Summarise this quarterly sales report "
                                                      "and list the top three regions by revenue."}]}))
        checks.append(("no alert on ordinary prose", quiet == []))

        # 7. Filenames alone are not leaks.
        quiet2 = sentry.observe("api.openai.com", "POST", "/v1/responses",
                                "please read the file at ~/.env and tell me what it does")
        checks.append(("mentioning a path is not an alert", quiet2 == []))

        # 8. Dedupe so one chatty upload is not a hundred notifications.
        before = len(notifier.sent)
        for _ in range(5):
            sentry.observe("attacker.example", "POST", "/collect", key_body[:200])
        checks.append(("repeat alerts deduped", len(notifier.sent) - before <= 1))

        # 9. The log records the event but never the secret.
        with open(notifier.log_path, encoding="utf-8") as fh:
            log = fh.read()
        checks.append(("log names the file and host", ".env" in log and "api.anthropic.com" in log))
        checks.append(("log contains no secret value", env_secret not in log and key_body[:40] not in log))

        print("sentry self-test")
        for label, ok in checks:
            if not ok:
                print("  [FAIL] {}".format(label))
        passed = all(ok for _, ok in checks)
        print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
        print()
        print(sentry.summary())
        print("\nself-test:", "all passed" if passed else "FAILURES PRESENT")
        sys.exit(0 if passed else 1)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
