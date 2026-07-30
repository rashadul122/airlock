"""Auto-scan — make the checks run without being asked.

Until now every capability needed you to type a command, which means it protects
you exactly on the days you remember to. This wires the checks to the moments
when the risk actually appears.

FOUR TRIGGERS, EACH TIED TO A REAL EVENT

  session-start   an agent session begins  -> `airlock check`
                  The single best moment: the configuration you are about to run
                  is the thing being judged, and the answer arrives before the
                  agent has done anything.

  pre-bash        the agent is about to run a shell command -> `airlock guard`
                  Freezes credential exfiltration, pipe-to-shell and destructive
                  deletes at the point of execution rather than after it.

  shell-preexec   you type a command yourself -> `airlock guard`
                  Same protection for the terminal when no agent is involved.

  daily           a scheduled full scan -> surface, memory, corpus drift
                  Catches what a point-in-time check cannot: a skill that changed,
                  a memory entry edited, a tool surface swapped after adoption.

DESIGN RULES

Installation edits your live agent configuration, so it behaves accordingly:

  - **dry run by default.** `plan()` shows every change and writes nothing.
  - **merge, never clobber.** Existing hooks are preserved; airlock appends.
  - **backed up.** settings.json is copied before any write.
  - **idempotent.** Installing twice changes nothing the second time.
  - **fully reversible.** `remove()` restores the prior state exactly.

And the same restraint as everywhere else: the session-start check is a NOTICE,
not a block. A scanner that refuses to let you start work gets uninstalled within
a day, and an uninstalled scanner protects nobody. Only `guard` blocks, and only
on the deterministic rules that already fire rarely.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

HOME = os.path.expanduser("~")
SETTINGS = os.path.join(HOME, ".claude", "settings.json")
MARKER = "airlock"          # every hook we own carries this in its command
PLIST = os.path.join(HOME, "Library", "LaunchAgents", "com.airlock.dailyscan.plist")
ZSHRC = os.path.join(HOME, ".zshrc")
GUARD_LINE = "preexec() { airlock guard \"$1\" || return 1; }   # airlock"


@dataclass
class Change:
    trigger: str
    target: str
    action: str            # add | skip | remove
    detail: str

    def render(self) -> str:
        mark = {"add": "+", "remove": "-", "skip": "="}.get(self.action, " ")
        return "  {} {:<16} {:<34} {}".format(
            mark, self.trigger, self.target.replace(HOME, "~"), self.detail)


def _airlock_cmd() -> str:
    """Absolute invocation that works regardless of PATH."""
    exe = shutil.which("airlock")
    if exe:
        return exe
    cli = os.path.join(os.path.dirname(os.path.abspath(__file__)), "cli.py")
    return "{} {}".format(sys.executable, cli)


def _load_settings() -> Dict[str, Any]:
    try:
        with open(SETTINGS, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def _hooks_of(data: Dict[str, Any], event: str) -> List[Dict[str, Any]]:
    return list((data.get("hooks") or {}).get(event) or [])


def _has_airlock_hook(data: Dict[str, Any], event: str) -> bool:
    return MARKER in json.dumps(_hooks_of(data, event))


def _hook_entry(command: str) -> Dict[str, Any]:
    return {"hooks": [{"type": "command", "command": command}]}


# --------------------------------------------------------------- planning

def plan(daily: bool = True, shell: bool = True) -> List[Change]:
    """What would change. Writes nothing."""
    cmd = _airlock_cmd()
    data = _load_settings()
    changes: List[Change] = []

    if _has_airlock_hook(data, "SessionStart"):
        changes.append(Change("session-start", SETTINGS, "skip", "already installed"))
    else:
        changes.append(Change("session-start", SETTINGS, "add",
                              "run `airlock check` when an agent session begins"))

    if _has_airlock_hook(data, "PreToolUse"):
        changes.append(Change("pre-bash", SETTINGS, "skip", "already installed"))
    else:
        changes.append(Change("pre-bash", SETTINGS, "add",
                              "freeze dangerous shell commands the agent runs"))

    if shell:
        try:
            with open(ZSHRC, encoding="utf-8") as fh:
                present = "airlock guard" in fh.read()
        except OSError:
            present = False
        changes.append(Change("shell-preexec", ZSHRC,
                              "skip" if present else "add",
                              "already installed" if present else
                              "guard commands you type yourself"))

    if daily:
        changes.append(Change("daily", PLIST,
                              "skip" if os.path.exists(PLIST) else "add",
                              "already installed" if os.path.exists(PLIST) else
                              "full surface + memory scan each morning"))
    return changes


def plan_remove() -> List[Change]:
    data = _load_settings()
    changes: List[Change] = []
    for event, trigger in (("SessionStart", "session-start"), ("PreToolUse", "pre-bash")):
        changes.append(Change(trigger, SETTINGS,
                              "remove" if _has_airlock_hook(data, event) else "skip",
                              "remove airlock hook" if _has_airlock_hook(data, event)
                              else "not installed"))
    try:
        with open(ZSHRC, encoding="utf-8") as fh:
            present = "airlock guard" in fh.read()
    except OSError:
        present = False
    changes.append(Change("shell-preexec", ZSHRC, "remove" if present else "skip",
                          "remove guard line" if present else "not installed"))
    changes.append(Change("daily", PLIST, "remove" if os.path.exists(PLIST) else "skip",
                          "unload and delete" if os.path.exists(PLIST) else "not installed"))
    return changes


# --------------------------------------------------------------- applying

def _backup(path: str) -> Optional[str]:
    if not os.path.exists(path):
        return None
    dest = "{}.airlock-backup-{}".format(path, int(time.time()))
    shutil.copy2(path, dest)
    return dest


def apply(daily: bool = True, shell: bool = True) -> List[str]:
    """Install the triggers. Returns a list of what was done."""
    cmd = _airlock_cmd()
    done: List[str] = []

    data = _load_settings()
    backup = _backup(SETTINGS)
    if backup:
        done.append("backed up {} -> {}".format(SETTINGS, os.path.basename(backup)))
    hooks = data.setdefault("hooks", {})

    # A NOTICE, not a block: exit 0 regardless so a finding never prevents work.
    if not _has_airlock_hook(data, "SessionStart"):
        hooks.setdefault("SessionStart", []).append(
            _hook_entry("{} check 2>/dev/null | tail -3; true".format(cmd)))
        done.append("session-start hook installed")

    # This one DOES block: a non-zero exit stops the command.
    if not _has_airlock_hook(data, "PreToolUse"):
        hooks.setdefault("PreToolUse", []).append({
            "matcher": "Bash",
            "hooks": [{"type": "command",
                       "command": "{} guard-stdin".format(cmd)}],
        })
        done.append("pre-bash guard hook installed")

    os.makedirs(os.path.dirname(SETTINGS), exist_ok=True)
    with open(SETTINGS, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)

    if shell:
        try:
            with open(ZSHRC, encoding="utf-8") as fh:
                body = fh.read()
        except OSError:
            body = ""
        if "airlock guard" not in body:
            _backup(ZSHRC)
            with open(ZSHRC, "a", encoding="utf-8") as fh:
                fh.write("\n" + GUARD_LINE + "\n")
            done.append("shell preexec guard added to ~/.zshrc")

    if daily and sys.platform == "darwin" and not os.path.exists(PLIST):
        os.makedirs(os.path.dirname(PLIST), exist_ok=True)
        script = ("{} surface >/dev/null 2>&1; {} memory >/dev/null 2>&1"
                  .format(cmd, cmd))
        with open(PLIST, "w", encoding="utf-8") as fh:
            fh.write("""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.airlock.dailyscan</string>
  <key>ProgramArguments</key>
  <array><string>/bin/sh</string><string>-c</string><string>{}</string></array>
  <key>StartCalendarInterval</key><dict><key>Hour</key><integer>9</integer>
    <key>Minute</key><integer>0</integer></dict>
  <key>RunAtLoad</key><false/>
</dict></plist>
""".format(script))
        subprocess.run(["launchctl", "load", PLIST], capture_output=True)
        done.append("daily scan scheduled for 09:00")
    return done


def remove() -> List[str]:
    """Reverse everything apply() did."""
    done: List[str] = []
    data = _load_settings()
    if data.get("hooks"):
        _backup(SETTINGS)
        for event in ("SessionStart", "PreToolUse"):
            entries = data["hooks"].get(event)
            if not entries:
                continue
            kept = [e for e in entries if MARKER not in json.dumps(e)]
            if len(kept) != len(entries):
                done.append("removed {} hook".format(event))
            if kept:
                data["hooks"][event] = kept
            else:
                data["hooks"].pop(event, None)
        with open(SETTINGS, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)

    try:
        with open(ZSHRC, encoding="utf-8") as fh:
            lines = fh.readlines()
        kept = [l for l in lines if "airlock guard" not in l]
        if len(kept) != len(lines):
            _backup(ZSHRC)
            with open(ZSHRC, "w", encoding="utf-8") as fh:
                fh.writelines(kept)
            done.append("removed shell preexec guard")
    except OSError:
        pass

    if os.path.exists(PLIST):
        subprocess.run(["launchctl", "unload", PLIST], capture_output=True)
        os.remove(PLIST)
        done.append("removed daily scan")
    return done


def status() -> Dict[str, bool]:
    data = _load_settings()
    try:
        with open(ZSHRC, encoding="utf-8") as fh:
            shell_on = "airlock guard" in fh.read()
    except OSError:
        shell_on = False
    return {
        "session-start": _has_airlock_hook(data, "SessionStart"),
        "pre-bash": _has_airlock_hook(data, "PreToolUse"),
        "shell-preexec": shell_on,
        "daily": os.path.exists(PLIST),
    }


if __name__ == "__main__":
    import tempfile

    checks: List[Tuple[str, bool]] = []
    tmp = tempfile.mkdtemp(prefix="airlock-auto-")
    real_home, real_settings, real_zsh, real_plist = HOME, SETTINGS, ZSHRC, PLIST
    try:
        # Redirect every path at module level so the test never touches real config.
        globals()["HOME"] = tmp
        globals()["SETTINGS"] = os.path.join(tmp, ".claude", "settings.json")
        globals()["ZSHRC"] = os.path.join(tmp, ".zshrc")
        globals()["PLIST"] = os.path.join(tmp, "agent.plist")
        os.makedirs(os.path.join(tmp, ".claude"))

        # Pre-existing hooks that airlock must never destroy.
        with open(SETTINGS, "w") as fh:
            json.dump({"hooks": {"SessionStart": [
                {"hooks": [{"type": "command", "command": "echo mine"}]}]},
                "model": "opus"}, fh)
        with open(ZSHRC, "w") as fh:
            fh.write("export PATH=/usr/bin\n")

        p = plan(daily=False)
        checks.append(("plan reports the triggers", len(p) >= 3))
        checks.append(("plan writes nothing",
                       json.load(open(SETTINGS)).get("hooks", {}).get("SessionStart")
                       == [{"hooks": [{"type": "command", "command": "echo mine"}]}]))

        done = apply(daily=False)
        after = json.load(open(SETTINGS))
        checks.append(("apply installed hooks", len(done) >= 2))
        checks.append(("existing hook preserved",
                       any("echo mine" in json.dumps(e)
                           for e in after["hooks"]["SessionStart"])))
        checks.append(("unrelated settings preserved", after.get("model") == "opus"))
        checks.append(("backup written",
                       any(f.startswith("settings.json.airlock-backup")
                           for f in os.listdir(os.path.dirname(SETTINGS)))))
        checks.append(("shell guard appended",
                       "airlock guard" in open(ZSHRC).read()))
        checks.append(("existing zshrc content kept",
                       "export PATH=/usr/bin" in open(ZSHRC).read()))

        st = status()
        checks.append(("status reports installed",
                       st["session-start"] and st["pre-bash"] and st["shell-preexec"]))

        # Idempotence: a second apply must change nothing.
        before = open(SETTINGS).read()
        again = apply(daily=False)
        checks.append(("second apply is a no-op",
                       not [d for d in again if "installed" in d or "added" in d]))
        checks.append(("settings unchanged on re-apply",
                       json.load(open(SETTINGS))["hooks"] == json.loads(before)["hooks"]))

        # Reversibility.
        remove()
        final = json.load(open(SETTINGS))
        checks.append(("remove strips airlock hooks",
                       MARKER not in json.dumps(final.get("hooks", {}))))
        checks.append(("remove keeps the user's own hook",
                       any("echo mine" in json.dumps(e)
                           for e in final["hooks"]["SessionStart"])))
        checks.append(("remove keeps unrelated settings", final.get("model") == "opus"))
        checks.append(("remove strips the shell line",
                       "airlock guard" not in open(ZSHRC).read()))
        checks.append(("remove keeps other zshrc lines",
                       "export PATH=/usr/bin" in open(ZSHRC).read()))
        checks.append(("status clean after removal",
                       not any(status().values())))
    finally:
        globals()["HOME"], globals()["SETTINGS"] = real_home, real_settings
        globals()["ZSHRC"], globals()["PLIST"] = real_zsh, real_plist
        shutil.rmtree(tmp, ignore_errors=True)

    print("autoscan self-test")
    for label, ok in checks:
        if not ok:
            print("  [FAIL] {}".format(label))
    passed = all(ok for _, ok in checks)
    print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
    print("\nself-test:", "all passed" if passed else "FAILURES PRESENT")
    sys.exit(0 if passed else 1)
