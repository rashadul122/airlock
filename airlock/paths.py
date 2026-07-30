"""One standard place for everything airlock writes.

BEFORE THIS, STATE WAS SCATTERED

    ~/.airlock/                     holds, spool, fingerprints
    ~/.airlock-ledger.json
    ~/.airlock-baseline.json
    ~/.airlock-surfaces.json
    ~/.airlock-memory-baseline.json
    ~/.airlock-policy.json
    ~/.airlock-decisions.log
    ~/.airlock-skip
    <install dir>/probes/           measured connector behaviour
    <install dir>/reports/          your PDF

Eight dotfiles in `$HOME`, plus two directories inside wherever the code happened
to live. For anyone who installed with `install.sh` that last part means reports
were written to `~/.airlock-src/reports/` - inside a hidden directory the user
never chose and would not think to look in.

WHERE IT GOES NOW

    macOS    ~/Library/Application Support/airlock/
    Linux    $XDG_STATE_HOME/airlock/   (default ~/.local/state/airlock/)
    override $AIRLOCK_HOME

These are the locations each platform documents for application state, so
backup tools, migration assistants and "where did this program put things"
expectations all work without airlock being a special case.

THE ONE DELIBERATE EXCEPTION

The integrity ledger stays OUTSIDE that directory, as a sibling file. Deleting
the state directory has to remain detectable, and a ledger stored inside the
thing it witnesses cannot witness its own deletion. Red team A2 is exactly this
attack, so the placement is load-bearing rather than untidy.

Legacy paths are migrated on first use and the old locations are left empty
rather than deleted, so nothing is destroyed by an upgrade.
"""

from __future__ import annotations

import os
import shutil
import sys
from typing import Dict, List, Optional, Tuple

APP = "airlock"


def _default_home() -> str:
    override = os.environ.get("AIRLOCK_HOME")
    if override:
        return os.path.expanduser(override)
    if sys.platform == "darwin":
        return os.path.expanduser("~/Library/Application Support/{}".format(APP))
    xdg = os.environ.get("XDG_STATE_HOME")
    if xdg:
        return os.path.join(os.path.expanduser(xdg), APP)
    return os.path.expanduser("~/.local/state/{}".format(APP))


def home() -> str:
    """The one directory. Created on demand, owner-only."""
    d = _default_home()
    try:
        os.makedirs(d, exist_ok=True)
        os.chmod(d, 0o700)
    except OSError:
        pass
    return d


def state(*parts: str) -> str:
    return os.path.join(home(), *parts)


def ledger() -> str:
    """Sibling of the state directory, never inside it. See the note above."""
    d = _default_home()
    parent = os.path.dirname(d)
    try:
        os.makedirs(parent, exist_ok=True)
    except OSError:
        pass
    return os.path.join(parent, "{}-ledger.json".format(APP))


def reports() -> str:
    d = state("reports")
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        pass
    return d


def probes() -> str:
    d = state("probes")
    try:
        os.makedirs(d, exist_ok=True)
    except OSError:
        pass
    return d


def display(path: str) -> str:
    """Shorten a path for printing, without hiding where it actually is."""
    h = os.path.expanduser("~")
    return path.replace(h, "~", 1) if path.startswith(h) else path


# ------------------------------------------------------------------ migration

# legacy path -> new name inside the state directory
LEGACY: Tuple[Tuple[str, str], ...] = (
    ("~/.airlock-baseline.json", "baseline.json"),
    ("~/.airlock-surfaces.json", "surfaces.json"),
    ("~/.airlock-memory-baseline.json", "memory-baseline.json"),
    ("~/.airlock-policy.json", "policy.json"),
    ("~/.airlock-decisions.log", "decisions.log"),
    ("~/.airlock-skip", "skip"),
)
LEGACY_DIRS: Tuple[Tuple[str, str], ...] = (
    ("~/.airlock/held", "held"),
    ("~/.airlock/spool", "spool"),
)
LEGACY_FILES_IN_DIR: Tuple[Tuple[str, str], ...] = (
    ("~/.airlock/fingerprints.json", "fingerprints.json"),
    ("~/.airlock/allow-hosts", "allow-hosts"),
    ("~/.airlock/daemon.log", "daemon.log"),
    ("~/.airlock/.install-key", ".install-key"),
)


def migrate(dry_run: bool = False) -> List[str]:
    """Move anything still at a legacy path. Idempotent, and never destructive.

    A file already present at the destination wins - an upgrade must not clobber
    state written by the newer version.
    """
    moved: List[str] = []
    dest_root = home()

    for old, name in LEGACY + LEGACY_FILES_IN_DIR:
        src = os.path.expanduser(old)
        dst = os.path.join(dest_root, name)
        if not os.path.exists(src) or os.path.exists(dst):
            continue
        moved.append("{} -> {}".format(display(src), display(dst)))
        if not dry_run:
            try:
                shutil.move(src, dst)
            except (OSError, shutil.Error):
                moved.pop()

    for old, name in LEGACY_DIRS:
        src = os.path.expanduser(old)
        dst = os.path.join(dest_root, name)
        if not os.path.isdir(src):
            continue
        entries = [e for e in os.listdir(src)] if os.path.isdir(src) else []
        if not entries:
            continue
        try:
            os.makedirs(dst, exist_ok=True)
        except OSError:
            continue
        for e in entries:
            s, d = os.path.join(src, e), os.path.join(dst, e)
            if os.path.exists(d):
                continue
            moved.append("{} -> {}".format(display(s), display(d)))
            if not dry_run:
                try:
                    shutil.move(s, d)
                except (OSError, shutil.Error):
                    moved.pop()

    # The ledger is MERGED, not skipped, when both exist. Its sequence numbers
    # are what make rollback and deletion detectable, so dropping the old file
    # because a new one already exists would quietly discard exactly the history
    # the mechanism depends on. Highest sequence per name wins, which preserves
    # the forward-only property the check relies on.
    old_ledger = os.path.expanduser("~/.airlock-ledger.json")
    if os.path.exists(old_ledger):
        if not os.path.exists(ledger()):
            moved.append("{} -> {}".format(display(old_ledger), display(ledger())))
            if not dry_run:
                try:
                    shutil.move(old_ledger, ledger())
                except (OSError, shutil.Error):
                    moved.pop()
        else:
            try:
                import json
                with open(old_ledger, encoding="utf-8") as fh:
                    old = json.load(fh)
                with open(ledger(), encoding="utf-8") as fh:
                    new = json.load(fh)
            except (OSError, ValueError):
                old, new = {}, {}
            merged, changed = dict(new), False
            for k, v in (old or {}).items():
                cur = merged.get(k) or {}
                if int(v.get("seq", 0)) > int(cur.get("seq", 0)):
                    merged[k], changed = v, True
                elif k not in merged:
                    merged[k], changed = v, True
            if changed:
                moved.append("merged {} into {}".format(
                    display(old_ledger), display(ledger())))
                if not dry_run:
                    try:
                        import json
                        with open(ledger(), "w", encoding="utf-8") as fh:
                            json.dump(merged, fh, indent=2)
                        os.replace(old_ledger, old_ledger + ".migrated")
                    except OSError:
                        moved.pop()
            elif not dry_run:
                try:
                    os.replace(old_ledger, old_ledger + ".migrated")
                except OSError:
                    pass
    return moved


def describe() -> Dict[str, str]:
    return {
        "state": home(),
        "reports": os.path.join(home(), "reports"),
        "probes": os.path.join(home(), "probes"),
        "ledger": ledger(),
    }


if __name__ == "__main__":
    import tempfile

    checks: List[Tuple[str, bool]] = []
    tmp = tempfile.mkdtemp()
    real_env = os.environ.get("AIRLOCK_HOME")
    os.environ["AIRLOCK_HOME"] = os.path.join(tmp, "app", "airlock")

    try:
        h = home()
        checks.append(("AIRLOCK_HOME is honoured", h.endswith(os.path.join("app", "airlock"))))
        checks.append(("the directory is created", os.path.isdir(h)))
        checks.append(("owner-only", oct(os.stat(h).st_mode)[-3:] == "700"))

        checks.append(("the ledger is NOT inside the state dir",
                       not ledger().startswith(h + os.sep)))
        checks.append(("  but is adjacent to it",
                       os.path.dirname(ledger()) == os.path.dirname(h)))

        checks.append(("reports live under the state dir",
                       reports().startswith(h) and os.path.isdir(reports())))
        checks.append(("probes live under the state dir",
                       probes().startswith(h) and os.path.isdir(probes())))

        checks.append(("display shortens $HOME",
                       display(os.path.expanduser("~/x")) == "~/x"))
        checks.append(("display leaves other paths alone",
                       display("/opt/x") == "/opt/x"))

        # ---- migration ----
        fake_home = os.path.join(tmp, "fakehome")
        os.makedirs(os.path.join(fake_home, ".airlock", "held"))
        real_home = os.environ.get("HOME")
        os.environ["HOME"] = fake_home
        os.environ["AIRLOCK_HOME"] = os.path.join(tmp, "app2", "airlock")
        try:
            open(os.path.join(fake_home, ".airlock-baseline.json"), "w").write('{"a":1}')
            open(os.path.join(fake_home, ".airlock-ledger.json"), "w").write("{}")
            open(os.path.join(fake_home, ".airlock", "held", "abc.json"), "w").write("{}")

            plan = migrate(dry_run=True)
            checks.append(("dry run reports the moves", len(plan) >= 3))
            checks.append(("dry run moves nothing",
                           os.path.exists(os.path.join(fake_home, ".airlock-baseline.json"))))

            done = migrate()
            checks.append(("migration moves the baseline",
                           os.path.exists(os.path.join(home(), "baseline.json"))))
            checks.append(("migration moves held items",
                           os.path.exists(os.path.join(home(), "held", "abc.json"))))
            checks.append(("migration moves the ledger", os.path.exists(ledger())))
            checks.append(("migration is idempotent", migrate() == []))

            # ---- the ledger must MERGE, never be dropped ----
            import json as _json
            with open(ledger(), "w") as fh:
                _json.dump({"baseline": {"seq": 2}, "onlynew": {"seq": 1}}, fh)
            with open(os.path.join(fake_home, ".airlock-ledger.json"), "w") as fh:
                _json.dump({"baseline": {"seq": 9}, "onlyold": {"seq": 4}}, fh)
            migrate()
            merged = _json.load(open(ledger()))
            checks.append(("ledger merge keeps the higher sequence",
                           merged.get("baseline", {}).get("seq") == 9))
            checks.append(("ledger merge keeps names only the old file had",
                           "onlyold" in merged))
            checks.append(("ledger merge keeps names only the new file had",
                           "onlynew" in merged))
            checks.append(("the old ledger is renamed, never deleted",
                           os.path.exists(os.path.join(
                               fake_home, ".airlock-ledger.json.migrated"))))

            # a newer file must never be clobbered by an older legacy one
            open(os.path.join(fake_home, ".airlock-policy.json"), "w").write("OLD")
            with open(os.path.join(home(), "policy.json"), "w") as fh:
                fh.write("NEW")
            migrate()
            checks.append(("an existing file is never overwritten",
                           open(os.path.join(home(), "policy.json")).read() == "NEW"))
            checks.append(("  and the legacy file is left in place, not deleted",
                           os.path.exists(os.path.join(fake_home, ".airlock-policy.json"))))
        finally:
            if real_home is not None:
                os.environ["HOME"] = real_home

        d = describe()
        checks.append(("describe lists every location", set(d) ==
                       {"state", "reports", "probes", "ledger"}))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if real_env is None:
            os.environ.pop("AIRLOCK_HOME", None)
        else:
            os.environ["AIRLOCK_HOME"] = real_env

    print("paths self-test")
    for label, ok in checks:
        if not ok:
            print("  [FAIL] {}".format(label))
    passed = all(ok for _, ok in checks)
    print("  {} checks, {}".format(len(checks), "all passed" if passed else "FAILURES ABOVE"))
    print("self-test:", "all passed" if passed else "FAILURES PRESENT")
    sys.exit(0 if passed else 1)
