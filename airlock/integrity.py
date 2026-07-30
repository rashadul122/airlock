"""Tamper-evidence for airlock's own state. Not tamper-proofing.

THE THREAT MODEL, STATED HONESTLY

Prompt injection lands inside an agent that runs as you. The attacker therefore
gets exactly your privileges - which are the same privileges airlock has. Every
file this tool relies on (baselines, fingerprints, holds, pins) sits in your home
directory and is writable by that user.

So an attacker who fully understands airlock can read this key and re-sign
anything they edit. **This module does not prevent that, and nothing that runs
without a kernel entitlement could.** The industry reached the same conclusion
about endpoint agents: tamper protection that a local administrator can override
provides limited value against an attacker who already has that level of access.

WHAT IT DOES BUY, WHICH IS NOT NOTHING

The 2026 guidance names telemetry-integrity monitoring - treating gaps and tamper
attempts as alerts in their own right - as one of the highest-leverage detections
available, because interference with the security tool is often easier to spot
than the payload it was hiding. That is the goal here:

  - Editing a state file without re-signing it is DETECTED.
  - Deleting a state file is DETECTED, because a counter in a separate location
    remembers it existed.
  - Rolling a state file back to an older signed version is DETECTED, because
    the counter only ever moves forward.
  - A targeted attacker who reads the key, edits, re-signs AND advances the
    counter is NOT detected. That is the honest boundary.

The value is that every one of those first three is silent today and loud after.
An attacker must now know airlock specifically and handle it correctly, instead
of `rm -rf ~/.airlock` working as a universal off switch.

A tamper finding is never suppressed by configuration. A security tool whose
"you are being attacked" signal has an off switch has no such signal.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Any, Dict, Optional, Tuple

try:
    from airlock import paths
except ImportError:  # executed as a script
    import sys as _sys
    _sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from airlock import paths

STATE_DIR = paths.home()
KEY_PATH = os.path.join(STATE_DIR, ".install-key")
# Deliberately NOT inside STATE_DIR: deleting the state directory must leave
# evidence behind, and a witness stored inside the thing it witnesses cannot
# report its own destruction.
LEDGER_PATH = paths.ledger()

OK, MISSING, TAMPERED, UNSIGNED, ROLLED_BACK, DELETED = (
    "ok", "missing", "tampered", "unsigned", "rolled-back", "deleted")

# A verdict that means "someone touched the security tool's own memory".
SUSPECT = (TAMPERED, ROLLED_BACK, DELETED)


def _ensure_dir(path: str) -> None:
    try:
        os.makedirs(path, exist_ok=True)
        os.chmod(path, 0o700)
    except OSError:
        pass


LEGACY_KEY = os.path.expanduser("~/.airlock/.install-key")


def install_key() -> bytes:
    """Per-install secret. Created once, readable only by the owner.

    A legacy key is ADOPTED rather than replaced. Generating a fresh key while
    signed state written under the old one still exists would make every one of
    those files fail verification at once - an upgrade that greets the user with
    a screen of "your state was tampered with" teaches them to ignore the one
    signal that must never be ignored. Checking here rather than relying on
    migration order makes that impossible regardless of what runs first.
    """
    _ensure_dir(STATE_DIR)
    for candidate in (KEY_PATH, LEGACY_KEY):
        try:
            with open(candidate, "rb") as fh:
                key = fh.read().strip()
        except OSError:
            continue
        if len(key) >= 32:
            if candidate != KEY_PATH:
                try:
                    fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(key)
                except OSError:
                    pass
            return key
    key = secrets.token_hex(32).encode()
    try:
        fd = os.open(KEY_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
    except OSError:
        pass
    return key


def _mac(payload: str, key: Optional[bytes] = None) -> str:
    return hmac.new(key or install_key(), payload.encode(), hashlib.sha256).hexdigest()


# ------------------------------------------------------------------- ledger

def _read_ledger() -> Dict[str, Any]:
    try:
        with open(LEDGER_PATH, encoding="utf-8") as fh:
            d = json.load(fh)
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_ledger(d: Dict[str, Any]) -> None:
    try:
        fd = os.open(LEDGER_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(d, fh, indent=2)
    except OSError:
        pass


def _bump(name: str) -> int:
    led = _read_ledger()
    entry = led.get(name) or {}
    n = int(entry.get("seq", 0)) + 1
    led[name] = {"seq": n, "at": time.time()}
    _write_ledger(led)
    return n


def _expected_seq(name: str) -> int:
    return int((_read_ledger().get(name) or {}).get("seq", 0))


# --------------------------------------------------------------- public API

def write_signed(path: str, name: str, data: Any) -> None:
    """Write `data` with a MAC and a forward-only sequence number."""
    _ensure_dir(os.path.dirname(path) or ".")
    seq = _bump(name)
    body = json.dumps(data, sort_keys=True, default=str)
    envelope = {"_airlock": 1, "name": name, "seq": seq, "data": data,
                "mac": _mac("{}|{}|{}".format(name, seq, body))}
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump(envelope, fh, indent=2)
    except OSError:
        pass


def read_signed(path: str, name: str) -> Tuple[Optional[Any], str]:
    """Return (data, status). Status is never guessed - see the constants."""
    expected = _expected_seq(name)
    try:
        with open(path, encoding="utf-8") as fh:
            env = json.load(fh)
    except OSError:
        # The ledger remembers this file existed, so absence is destruction.
        return None, DELETED if expected else MISSING
    except ValueError:
        return None, TAMPERED

    if not isinstance(env, dict) or env.get("_airlock") != 1:
        return None, UNSIGNED                # pre-upgrade or hand-written
    body = json.dumps(env.get("data"), sort_keys=True, default=str)
    seq = int(env.get("seq", 0))
    if not hmac.compare_digest(
            str(env.get("mac", "")), _mac("{}|{}|{}".format(name, seq, body))):
        return None, TAMPERED
    if expected and seq < expected:
        return None, ROLLED_BACK
    return env.get("data"), OK


def known(prefix: str) -> List[str]:
    """Every state name the ledger has ever seen with this prefix.

    The ledger is what makes deletion detectable: the files are gone, but the
    record that they existed is not in the same directory.
    """
    return sorted(k for k in _read_ledger() if k.startswith(prefix))


def explain(status: str, name: str) -> str:
    return {
        TAMPERED: "{} was edited by something other than airlock. Its contents "
                  "are not trustworthy and were discarded.".format(name),
        ROLLED_BACK: "{} was replaced with an older version. That is how an "
                     "attacker restores a baseline that considered them "
                     "normal.".format(name),
        DELETED: "{} existed and is now gone. Deleting state is the cheapest "
                 "way to blind a monitor.".format(name),
        UNSIGNED: "{} carries no signature. Treated as untrusted and "
                  "rebuilt.".format(name),
        MISSING: "{} has not been created yet.".format(name),
        OK: "{} verified.".format(name),
    }.get(status, "{}: {}".format(name, status))


if __name__ == "__main__":
    import shutil
    import sys
    import tempfile

    checks = []
    tmp = tempfile.mkdtemp()
    real_state, real_key, real_ledger = STATE_DIR, KEY_PATH, LEDGER_PATH
    STATE_DIR = os.path.join(tmp, "state")
    KEY_PATH = os.path.join(STATE_DIR, ".install-key")
    LEDGER_PATH = os.path.join(tmp, "ledger.json")
    _ensure_dir(STATE_DIR)

    try:
        p = os.path.join(tmp, "baseline.json")
        write_signed(p, "baseline", {"hosts": {"a.com": 3}})
        data, st = read_signed(p, "baseline")
        checks.append(("a signed file round-trips", st == OK and data["hosts"]["a.com"] == 3))

        checks.append(("key file is owner-only",
                       oct(os.stat(KEY_PATH).st_mode)[-3:] == "600"))

        # tamper: edit the data, leave the mac
        env = json.load(open(p))
        env["data"]["hosts"]["evil.tld"] = 999
        json.dump(env, open(p, "w"))
        _, st = read_signed(p, "baseline")
        checks.append(("editing data without the mac is TAMPERED", st == TAMPERED))

        # tamper: recompute a mac with the wrong key
        env["mac"] = hmac.new(b"x" * 32, b"whatever", hashlib.sha256).hexdigest()
        json.dump(env, open(p, "w"))
        _, st = read_signed(p, "baseline")
        checks.append(("a forged mac is TAMPERED", st == TAMPERED))

        # rollback: keep an old signed copy, restore it later
        write_signed(p, "baseline", {"hosts": {"a.com": 1}})
        old = open(p).read()
        write_signed(p, "baseline", {"hosts": {"a.com": 2}})
        write_signed(p, "baseline", {"hosts": {"a.com": 3}})
        open(p, "w").write(old)
        _, st = read_signed(p, "baseline")
        checks.append(("restoring an older signed file is ROLLED_BACK",
                       st == ROLLED_BACK))

        # deletion is distinguishable from never-existed
        write_signed(p, "baseline", {"hosts": {}})
        os.unlink(p)
        _, st = read_signed(p, "baseline")
        checks.append(("deleting a known file is DELETED", st == DELETED))
        _, st2 = read_signed(os.path.join(tmp, "never.json"), "never-existed")
        checks.append(("a file that never existed is MISSING", st2 == MISSING))

        # the ledger survives destruction of the state directory
        write_signed(os.path.join(STATE_DIR, "x.json"), "inside", {"v": 1})
        shutil.rmtree(STATE_DIR, ignore_errors=True)
        _, st = read_signed(os.path.join(STATE_DIR, "x.json"), "inside")
        checks.append(("rm -rf of the state dir is still DELETED", st == DELETED))
        checks.append(("ledger lives outside the state dir",
                       not LEDGER_PATH.startswith(STATE_DIR)))

        # unsigned legacy file
        _ensure_dir(STATE_DIR)
        legacy = os.path.join(tmp, "legacy.json")
        json.dump({"hosts": {}}, open(legacy, "w"))
        _, st = read_signed(legacy, "legacy")
        checks.append(("an unsigned legacy file is UNSIGNED", st == UNSIGNED))

        checks.append(("every suspect status explains itself",
                       all(len(explain(s, "f")) > 30 for s in SUSPECT)))
        checks.append(("tamper statuses are classed suspect",
                       TAMPERED in SUSPECT and DELETED in SUSPECT
                       and ROLLED_BACK in SUSPECT and MISSING not in SUSPECT))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        STATE_DIR, KEY_PATH, LEDGER_PATH = real_state, real_key, real_ledger

    print("integrity self-test")
    for label, ok in checks:
        if not ok:
            print("  [FAIL] {}".format(label))
    passed = all(ok for _, ok in checks)
    print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
    print("self-test:", "all passed" if passed else "FAILURES PRESENT")
    sys.exit(0 if passed else 1)
