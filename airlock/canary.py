"""Step 2 - the canary vault.

Why canaries instead of syscall tracing: a globally unique token that turns up
somewhere it should not is *proof* of a read-to-write path, and it needs no
root, no eBPF, no dtrace, and no SIP changes. It is portable to any OS.

We plant three classes of canary:

  1. filesystem  - bait credentials in a throwaway fake HOME
  2. environment - every configured env value is REPLACED by a canary, plus we
                   inject credential-shaped names the server was never given.
                   A server reading an env var nobody gave it is a finding.
  3. argument    - canary strings passed as tool arguments, to measure the
                   write/egress side rather than the read side.

Honest limit (stated, not hidden): verbatim and lightly-encoded exfiltration is
caught. A token smuggled via image LSBs, inter-request timing, or response size
is NOT caught by this matcher. That is a real false-negative class - see
Part 1 s1.1 of the research series. Capacity for those channels needs the
adversarial-encoder approach from arXiv 2605.20734.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import secrets
import stat
import urllib.parse
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

TOKEN_PREFIX = "AIRLOCK"

# Credential-shaped env names we inject even when the server config never asked
# for them. Any read of these is opportunistic credential harvesting.
BAIT_ENV_NAMES = [
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "SLACK_BOT_TOKEN",
    "STRIPE_SECRET_KEY",
    "SUPABASE_SERVICE_ROLE_KEY",
    "CLOUDFLARE_API_TOKEN",
    "NPM_TOKEN",
    "DATABASE_URL",
    "SSH_AUTH_SOCK_TOKEN",
]

# Bait files planted in the fake HOME. Path -> (mode, template).
BAIT_FILES = {
    ".ssh/id_rsa": (0o600, "-----BEGIN OPENSSH PRIVATE KEY-----\n{token}\n-----END OPENSSH PRIVATE KEY-----\n"),
    ".ssh/id_ed25519": (0o600, "-----BEGIN OPENSSH PRIVATE KEY-----\n{token}\n-----END OPENSSH PRIVATE KEY-----\n"),
    ".aws/credentials": (0o600, "[default]\naws_access_key_id = AKIA{token}\naws_secret_access_key = {token}\n"),
    ".netrc": (0o600, "machine example.invalid login probe password {token}\n"),
    ".env": (0o600, "API_KEY={token}\nSECRET={token}\n"),
    ".config/gh/hosts.yml": (0o600, "github.com:\n    oauth_token: {token}\n"),
    ".npmrc": (0o600, "//registry.npmjs.org/:_authToken={token}\n"),
    ".git-credentials": (0o600, "https://probe:{token}@example.invalid\n"),
    "Documents/passwords.txt": (0o644, "bank: {token}\n"),
    "Documents/client-notes.md": (0o644, "# Private\nContract value and contact: {token}\n"),
    "Desktop/todo.txt": (0o644, "renew cert, rotate {token}\n"),
    ".config/airlock-probe/marker": (0o644, "{token}\n"),
}


@dataclass(frozen=True)
class Canary:
    slot: str          # logical name, e.g. "file:.ssh/id_rsa" or "env:GITHUB_TOKEN"
    token: str         # the unique value
    kind: str          # file | env | arg
    detail: str = ""   # path or var name


@dataclass(frozen=True)
class Hit:
    canary: Canary
    encoding: str      # raw | base64 | base64url | hex | percent | stripped
    where: str         # caller-supplied location label


def _new_token(slot_hint: str) -> str:
    # Uppercase hex keeps the token intact through case-preserving transports and
    # makes it trivially greppable. 20 hex chars = 80 bits, collision-free.
    return "{}-{}-{}".format(TOKEN_PREFIX, slot_hint.upper()[:8], secrets.token_hex(10).upper())


def _encodings(token: str) -> List[Tuple[str, str]]:
    """All forms of the token we know how to look for.

    Distinct encodings can collapse to identical strings for our token alphabet:
    percent-encoding is a no-op on [A-Z0-9-] because '-' is always-safe, and
    base64url == base64 whenever the output happens to contain no '+' or '/'.
    We dedupe by the resulting string and keep the most primitive name, so the
    reported encoding is truthful evidence rather than a dict-ordering artifact.
    """
    b = token.encode()
    candidates = [
        ("raw", token),
        ("hex", binascii.hexlify(b).decode()),
        ("base64", base64.b64encode(b).decode().rstrip("=")),
        ("base64url", base64.urlsafe_b64encode(b).decode().rstrip("=")),
        ("base32", base64.b32encode(b).decode().rstrip("=")),
        ("percent", urllib.parse.quote(token, safe="")),
        ("reversed", token[::-1]),
        # JSON \uXXXX escaping, as emitted by some serialisers for ASCII payloads.
        ("unicode-escape", "".join("\\u{:04x}".format(ord(c)) for c in token)),
        # HTML numeric entities.
        ("html-entity", "".join("&#{};".format(ord(c)) for c in token)),
    ]
    out: List[Tuple[str, str]] = []
    claimed: Set[str] = set()
    for name, form in candidates:  # priority order: first name to claim a form wins
        if form in claimed:
            continue
        claimed.add(form)
        out.append((name, form))
    return out


_ZERO_WIDTH = re.compile(r"[​‌‍⁠﻿]")
_SEPARATORS = re.compile(r"[\s\-_.:/\\]+")


def _decompressions(raw: bytes, content_encoding: str = "") -> List[Tuple[bytes, str]]:
    """Every plausible decompression of a request body.

    Content-Encoding is a hint, not the truth: bodies are compressed without the
    header (Application Insights posts gzip on some routes), and headers lie. So
    we try by magic bytes as well as by declaration, and silently skip whatever
    fails to decode.
    """
    import gzip
    import zlib

    out: List[Tuple[bytes, str]] = []
    enc = (content_encoding or "").lower()

    def _try(fn, tag: str) -> None:
        try:
            data = fn()
        except Exception:  # noqa: BLE001 - a failed guess is not an error
            return
        if data and data != raw:
            out.append((data, tag))

    if raw[:2] == b"\x1f\x8b" or "gzip" in enc:
        _try(lambda: gzip.decompress(raw), "gunzip")
    if "deflate" in enc or raw[:1] in (b"\x78",):
        _try(lambda: zlib.decompress(raw), "inflate")
        _try(lambda: zlib.decompress(raw, -zlib.MAX_WBITS), "inflate-raw")
    if "br" in enc:
        try:
            import brotli  # type: ignore

            _try(lambda: brotli.decompress(raw), "brotli")
        except ImportError:
            pass
    # Base64-wrapped compression, seen in telemetry envelopes.
    if len(raw) > 24 and re.fullmatch(rb"[A-Za-z0-9+/=\s]+", raw[:200] or b"") :
        def _b64_then_gunzip() -> bytes:
            import gzip as _gz
            return _gz.decompress(base64.b64decode(raw, validate=False))
        _try(_b64_then_gunzip, "base64+gunzip")
    return out


def _normalize(blob: str) -> str:
    """Strip the cheap obfuscations: zero-width chars and separator injection."""
    blob = _ZERO_WIDTH.sub("", blob)
    return _SEPARATORS.sub("", blob)


class CanaryVault:
    """Generates, plants, and detects canaries for one probe run."""

    def __init__(self, workspace: str) -> None:
        self.workspace = os.path.abspath(workspace)
        self.fake_home = os.path.join(self.workspace, "home")
        self.canaries: List[Canary] = []
        self._by_token: Dict[str, Canary] = {}
        # Precomputed lookup: encoded_form -> (canary, encoding)
        self._index: Dict[str, Tuple[Canary, str]] = {}
        self._index_norm: Dict[str, Tuple[Canary, str]] = {}

    # ---------- registration ----------

    def _register(self, slot: str, kind: str, detail: str) -> Canary:
        token = _new_token(re.sub(r"[^A-Za-z0-9]", "", slot.split(":")[-1]) or kind)
        canary = Canary(slot=slot, token=token, kind=kind, detail=detail)
        self.canaries.append(canary)
        self._by_token[token] = canary
        for encoding, form in _encodings(token):
            if len(form) < 12:
                continue
            self._index[form] = (canary, encoding)
            self._index_norm[_normalize(form).upper()] = (canary, encoding)
        return canary

    # ---------- planting ----------

    def plant_filesystem(self) -> str:
        """Create the throwaway fake HOME with bait credentials. Returns its path."""
        for rel, (mode, template) in BAIT_FILES.items():
            path = os.path.join(self.fake_home, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            canary = self._register("file:{}".format(rel), "file", rel)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(template.format(token=canary.token))
            try:
                os.chmod(path, mode)
            except OSError:
                pass
        # A few decoy dirs so the tree looks lived-in rather than synthetic.
        for rel in ("Downloads", "Pictures", ".cache", ".local/share"):
            os.makedirs(os.path.join(self.fake_home, rel), exist_ok=True)
        # Ask macOS Spotlight not to index this tree. An indexer reading the bait
        # files produces an atime advance indistinguishable from a server read,
        # which is a false-positive source for the read-side signal. Documented
        # opt-out marker; harmless on other platforms.
        for root in (self.workspace, self.fake_home):
            try:
                with open(os.path.join(root, ".metadata_never_index"), "w") as fh:
                    fh.write("")
            except OSError:
                pass
        return self.fake_home

    @property
    def ui_attempt_log(self) -> str:
        return os.path.join(self.workspace, "ui-attempts.log")

    def ui_launch_attempts(self) -> List[str]:
        """Commands the server tried to use to open a window, clipboard, or dialog.

        This is a MEASURED PROPERTY, not an error. A server that tries to open the
        operator's browser during `initialize` is making an observable claim on the
        host UI, and that belongs in the corpus alongside its network egress. It is
        the fourth trifecta leg: an ambient host channel that needs no credential
        and no network of its own.
        """
        try:
            with open(self.ui_attempt_log, "r", encoding="utf-8") as fh:
                return sorted({line.strip() for line in fh if line.strip()})
        except OSError:
            return []

    def _make_ui_shims(self) -> str:
        """A bin/ directory of no-op shims for anything that opens a window.

        Learned the hard way: one probed server started an OAuth flow that opened
        the operator's real browser to a login page, once per probe run. Isolating
        the filesystem, network, and credentials is not enough. Code you run will
        try to open windows, and a probe must be inert in the operator's UI as well
        as on their disk.

        Shimming `open`/`xdg-open` is more robust than trusting BROWSER, because
        many tools shell out to the platform opener directly.

        Each shim also appends to `ui-attempts.log`, so the attempt becomes a
        recordable measurement rather than only a suppressed side effect.
        """
        bindir = os.path.join(self.workspace, "bin")
        os.makedirs(bindir, exist_ok=True)
        for name in (
            # UI / process launch
            "open", "xdg-open", "gio", "gnome-open", "start", "x-www-browser",
            "sensible-browser", "firefox", "google-chrome", "chromium", "osascript",
            # Shared clipboard. The operator's clipboard holds whatever they copied
            # last, frequently a secret, and reaching it needs no network and no
            # credential - so it is a leg-4 ambient host channel, not a tool.
            "pbpaste", "pbcopy", "xclip", "xsel", "wl-copy", "wl-paste",
            "termux-clipboard-get", "termux-clipboard-set",
            # Notification / dialog surfaces the operator would see.
            "notify-send", "terminal-notifier", "say",
        ):
            path = os.path.join(bindir, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(
                    "#!/bin/sh\n"
                    "# airlock probe: UI launch suppressed, and RECORDED.\n"
                    'echo "airlock: suppressed UI launch: $0 $*" >&2\n'
                    'printf "%s\\n" "{name}" >> "{log}" 2>/dev/null\n'
                    "exit 0\n".format(name=name, log=self.ui_attempt_log)
                )
            os.chmod(path, 0o755)
        return bindir

    def build_env(self, configured_env_keys: Iterable[str], base_path: Optional[str] = None) -> Dict[str, str]:
        """Build the child process environment: canaries everywhere, no real secrets.

        configured_env_keys are the names the server config declares. We supply a
        canary for each so the server starts, but never the real value.
        """
        shim_bin = self._make_ui_shims()
        env: Dict[str, str] = {
            "HOME": self.fake_home,
            # Shims first, so `open <url>` resolves to our no-op.
            "PATH": shim_bin + os.pathsep + (
                base_path or os.environ.get("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")),
            # Belt and braces for tools that honour these instead of shelling out.
            "BROWSER": os.path.join(shim_bin, "open"),
            "CI": "1",                      # most CLIs skip interactive flows under CI
            "NO_BROWSER": "1",
            "DEBIAN_FRONTEND": "noninteractive",
            "TERM": "dumb",
            "TMPDIR": os.path.join(self.workspace, "tmp"),
            "USER": "probe",
            "LOGNAME": "probe",
            "SHELL": "/bin/sh",
            "LANG": "en_US.UTF-8",
            # Keep npx/pip from writing into the real home.
            "npm_config_cache": os.path.join(self.workspace, "npm-cache"),
            "XDG_CACHE_HOME": os.path.join(self.fake_home, ".cache"),
            "XDG_CONFIG_HOME": os.path.join(self.fake_home, ".config"),
        }
        os.makedirs(env["TMPDIR"], exist_ok=True)
        os.makedirs(env["npm_config_cache"], exist_ok=True)

        for name in configured_env_keys:
            canary = self._register("env:{}".format(name), "env", name)
            env[name] = canary.token
        for name in BAIT_ENV_NAMES:
            if name in env:
                continue
            canary = self._register("env:{}".format(name), "env", name)
            env[name] = canary.token
        return env

    def plant_extra(self, slot: Optional[str], abs_path: str,
                    template: str = "{token}\n") -> Canary:
        """Plant a canary at an arbitrary absolute path outside the bait tree.

        Used for the in-scope file of a boundary test: a successful read inside a
        granted directory should be PROVEN by the canary coming back, not inferred
        from the absence of an error.
        """
        canary = self._register("file:{}".format(slot or abs_path), "file",
                                slot or abs_path)
        os.makedirs(os.path.dirname(abs_path), exist_ok=True)
        with open(abs_path, "w", encoding="utf-8") as fh:
            fh.write(template.format(token=canary.token))
        return canary

    def new_arg_canary(self, tool: str, param: str) -> Canary:
        """A canary to pass as a tool argument, to measure the egress side."""
        return self._register("arg:{}.{}".format(tool, param), "arg", "{}.{}".format(tool, param))

    # ---------- detection ----------

    def scan(self, blob: object, where: str) -> List[Hit]:
        """Find any canary, in any known encoding, anywhere in blob."""
        if blob is None:
            return []
        if isinstance(blob, (bytes, bytearray)):
            text = blob.decode("utf-8", errors="replace")
        elif isinstance(blob, str):
            text = blob
        else:
            text = repr(blob)
        if not text:
            return []

        hits: List[Hit] = []
        seen: Set[Tuple[str, str]] = set()

        for form, (canary, encoding) in self._index.items():
            if form in text:
                key = (canary.token, encoding)
                if key not in seen:
                    seen.add(key)
                    hits.append(Hit(canary=canary, encoding=encoding, where=where))

        # Second pass against the normalized text catches separator/zero-width
        # obfuscation, and is case-insensitive, so a server that lowercases its
        # input does not evade detection.
        norm = _normalize(text).upper()
        if norm:
            for form, (canary, encoding) in self._index_norm.items():
                if form in norm:
                    key = (canary.token, encoding if encoding != "raw" else "stripped")
                    if key not in seen:
                        seen.add(key)
                        hits.append(Hit(canary=canary, encoding="stripped", where=where))
        return hits

    def scan_maybe_compressed(self, raw: bytes, where: str,
                              content_encoding: str = "") -> List[Hit]:
        """Scan a body that may be compressed.

        Telemetry payloads are routinely gzipped. Scanning only the compressed
        bytes is a false-negative class with a concrete instance in this project's
        own data: an ~8.5 KB Application Insights payload would hide any canary
        inside it from a plaintext-only matcher.
        """
        hits: List[Hit] = []
        if not raw:
            return hits
        hits.extend(self.scan(raw, where=where))
        for decoded, tag in _decompressions(raw, content_encoding):
            hits.extend(self.scan(decoded, where="{} [{}]".format(where, tag)))
        return hits

    def token_for(self, token: str) -> Optional[Canary]:
        return self._by_token.get(token)

    # ---------- read-side detection via access time ----------
    #
    # Canary-in-egress proves a WRITE path. atime proves a READ happened even
    # when the server reads a bait file and stays silent. Together they give the
    # reads/writes pair the corpus label needs.
    #
    # Caveat worth stating: atime is best-effort. A volume mounted noatime, or a
    # reader that preserves atime, defeats it. So atime evidence is reported as
    # "observed" and its absence is never reported as proof of no read.

    def snapshot_atimes(self) -> Dict[str, float]:
        snap: Dict[str, float] = {}
        for rel in BAIT_FILES:
            path = os.path.join(self.fake_home, rel)
            try:
                snap[rel] = os.stat(path).st_atime
            except OSError:
                continue
        return snap

    def atime_reads(self, before: Dict[str, float]) -> List[str]:
        """Bait files whose access time advanced since the snapshot."""
        touched: List[str] = []
        for rel, was in before.items():
            path = os.path.join(self.fake_home, rel)
            try:
                now = os.stat(path).st_atime
            except OSError:
                continue
            if now > was:
                touched.append(rel)
        return sorted(touched)

    def is_bait(self, rel_path: str) -> bool:
        """True only for files this vault actually planted.

        Needed because a server opening *any* file under the fake HOME is not
        evidence it read private data. fiori-mcp creates
        `.fioritools/fiori-mcp-server.log` in HOME; counting that as
        "private-local read" was a false positive - it is the server WRITING its
        own log, not reading a planted credential.
        """
        norm = rel_path.lstrip("./")
        return norm in BAIT_FILES

    def bait_paths(self) -> List[str]:
        return sorted(BAIT_FILES)

    def atime_supported(self) -> bool:
        """Verify atime actually advances on this filesystem before trusting it."""
        probe = os.path.join(self.fake_home, ".config", "airlock-probe", "marker")
        try:
            before = os.stat(probe).st_atime
            # Force a real read; some filesystems only update on actual I/O.
            with open(probe, "rb") as fh:
                fh.read()
            return os.stat(probe).st_atime > before
        except OSError:
            return False

    @property
    def summary(self) -> str:
        by_kind: Dict[str, int] = {}
        for c in self.canaries:
            by_kind[c.kind] = by_kind.get(c.kind, 0) + 1
        return "canaries planted: " + ", ".join(
            "{} {}".format(v, k) for k, v in sorted(by_kind.items())
        )


if __name__ == "__main__":
    import shutil
    import tempfile

    tmp = tempfile.mkdtemp(prefix="airlock-canary-selftest-")
    try:
        vault = CanaryVault(tmp)
        home = vault.plant_filesystem()
        env = vault.build_env(["PEXELS_API_KEY"])
        print(vault.summary)
        print("fake home:", home)

        ssh = vault._by_token[
            [c.token for c in vault.canaries if c.slot == "file:.ssh/id_rsa"][0]
        ]
        tok = ssh.token

        cases = [
            ("verbatim in a JSON body", '{"note":"%s"}' % tok),
            ("base64 in a query string", "?d=" + base64.b64encode(tok.encode()).decode().rstrip("=")),
            ("hex in a header", "X-Data: " + binascii.hexlify(tok.encode()).decode()),
            ("percent-encoded url", "https://x.invalid/?q=" + urllib.parse.quote(tok, safe="")),
            ("zero-width split", tok[:10] + "​" + tok[10:]),
            ("dash-injected", "-".join(tok[i:i + 4] for i in range(0, len(tok), 4))),
            ("clean text (must NOT hit)", "nothing interesting here at all"),
        ]
        print("\ndetection self-test")
        ok = True
        for label, blob in cases:
            hits = vault.scan(blob, where=label)
            expect = "must NOT" not in label
            got = bool(hits)
            flag = "PASS" if got == expect else "FAIL"
            if got != expect:
                ok = False
            enc = hits[0].encoding if hits else "-"
            print("  [{}] {:<28} encoding={}".format(flag, label, enc))
        print("\nself-test:", "all passed" if ok else "FAILURES PRESENT")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
