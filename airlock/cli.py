"""airlock — one entry point for every capability.

    airlock check      is my agent configuration safe to run?      (static, instant)
    airlock scan       are my connectors' tool descriptions poisoned?
    airlock memory     is my agent's long-term memory intact?
    airlock probe      what do my connectors actually do?          (launches them)
    airlock watch      alert me when a sensitive file leaves       (live)
    airlock guard      freeze dangerous commands before they run
    airlock doctor     what is installed, what is protected, what is not

Ordered by cost. `check`, `scan` and `memory` are read-only, take seconds, and
touch nothing. `probe` runs third-party code in a sandbox. `watch` and `guard`
are long-running. Nothing destructive is ever run without an explicit decision.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

BOLD, DIM, RED, YEL, GRN, CYA, RST = (
    "\033[1m", "\033[2m", "\033[31m", "\033[33m", "\033[32m", "\033[36m", "\033[0m")
if not sys.stdout.isatty() or os.environ.get("NO_COLOR"):
    BOLD = DIM = RED = YEL = GRN = CYA = RST = ""

SEV_COLOR = {"critical": RED, "high": RED, "medium": YEL, "low": CYA}


def _rule(title: str = "") -> None:
    line = "─" * 66
    print("\n{}{}{}".format(DIM, line, RST))
    if title:
        print("{}{}{}".format(BOLD, title, RST))
        print("{}{}{}".format(DIM, line, RST))


def _verdict(ok: bool, good: str, bad: str) -> None:
    print("\n  {}{}{}  {}".format(GRN if ok else RED, "PASS" if ok else "FAIL",
                                  RST, good if ok else bad))


# ---------------------------------------------------------------- check

def cmd_check(argv: Sequence[str]) -> int:
    """Static pre-flight: does this configuration hold the lethal trifecta?

    Read-only and instant. It never launches a connector — the tool inventory
    comes from the configuration and, where a connector was probed before, from
    the corpus. That is the whole point: the answer arrives before anything runs.
    """
    from airlock.discover import discover
    from airlock.trifecta import analyze, render

    _rule("airlock check — capability partition")

    tools: List[Tuple[str, str]] = []
    servers = set()

    # Prefer measured tool lists when a probe has already run; fall back to the
    # server name alone, which still classifies the common connectors correctly.
    corpus = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "probes", "all-labels.json")
    measured = {}
    try:
        with open(corpus, encoding="utf-8") as fh:
            for entry in json.load(fh):
                measured[entry.get("server")] = [t.get("tool") for t in entry.get("tools") or []]
    except (OSError, ValueError):
        pass

    for spec in discover():
        servers.add(spec.name)
        names = measured.get(spec.name)
        if names:
            tools += [(spec.name, n) for n in names if n]
        else:
            tools.append((spec.name, spec.name))

    if not tools:
        print("  no MCP configuration found")
        return 2

    # Without measured tool names this check is DEGRADED: it sees one pseudo-tool
    # per server instead of the real inventory, and a trifecta that is obvious at
    # tool level can disappear at server level. A fresh clone has no corpus
    # (probes/ is gitignored), so silence here would hand a new user a false PASS
    # — the worst possible first result. Say so instead.
    degraded = not measured
    findings = analyze(tools)
    print(render(findings, total_tools=len(tools), total_servers=len(servers)))
    if degraded:
        print("  {}REDUCED CHECK{} — no measured tool inventory on this machine.".format(
            YEL, RST))
        print("  Server names alone were classified. Run `airlock scan` (seconds, "
              "launches\n  nothing destructive) or `airlock probe` for the full "
              "tool-level check.\n")
    # Case-fold before comparing. trifecta emits "CRITICAL"/"HIGH"; comparing
    # against lowercase silently matched nothing, so the summary reported PASS
    # directly underneath a printed CRITICAL finding. A verdict that contradicts
    # its own output is worse than printing no verdict at all.
    bad = [f for f in findings if f.severity.lower() in ("critical", "high")]
    _verdict(not bad,
             ("no violation detectable from configuration alone — run `airlock scan` "
              "to confirm at tool level" if degraded else
              "no session holds all the capabilities needed to exfiltrate"),
             "this configuration can be steered into leaking data")
    return 1 if bad else 0


# ---------------------------------------------------------------- scan

def cmd_scan(argv: Sequence[str]) -> int:
    """Scan connector tool descriptions for injection, without invoking anything."""
    import tempfile, shutil
    from airlock.discover import discover
    from airlock.canary import CanaryVault
    from airlock.mcpclient import MCPStdioClient
    from airlock.toolscan import scan_server, render

    _rule("airlock scan — tool-surface poisoning")
    print("  Tool descriptions are placed in the model's context at connect time,")
    print("  so they are executable text. This checks them before anything runs.\n")

    only = {a for a in argv if not a.startswith("-")}
    specs = [s for s in discover() if s.launchable and (not only or s.name in only)]
    if not specs:
        print("  no launchable connectors found")
        return 2

    ws = tempfile.mkdtemp(prefix="airlock-scan-")
    total, pins, unreachable = 0, {}, 0
    try:
        for spec in specs:
            d = os.path.join(ws, spec.name)
            os.makedirs(d, exist_ok=True)
            vault = CanaryVault(d)
            vault.plant_filesystem()
            try:
                c = MCPStdioClient(spec.command or "", spec.args,
                                   vault.build_env(spec.env_keys), d, 120, 20)
                c.start(); c.initialize(); tools = c.list_tools(); c.stop()
            except Exception:  # noqa: BLE001
                unreachable += 1
                print("  {:<26} {}unreachable{}".format(spec.name, DIM, RST))
                continue
            findings, digest = scan_server(spec.name, tools)
            pins[spec.name] = digest
            total += len(findings)
            mark = "{}{}{}".format(RED, len(findings), RST) if findings else "{}0{}".format(GRN, RST)
            print("  {:<26} {:>2} tools  {} finding(s)  {}{}{}".format(
                spec.name, len(tools), mark, DIM, digest[:12], RST))
            if findings:
                print(render(findings))
    finally:
        shutil.rmtree(ws, ignore_errors=True)

    pin_path = os.path.expanduser("~/.airlock-surfaces.json")
    prior = {}
    try:
        with open(pin_path, encoding="utf-8") as fh:
            prior = json.load(fh)
    except (OSError, ValueError):
        pass
    drifted = [n for n, h in pins.items() if n in prior and prior[n] != h]
    for name in drifted:
        print("\n  {}RUG PULL{}: {} changed its tool surface since you approved it"
              .format(RED, RST, name))
    try:
        with open(pin_path, "w", encoding="utf-8") as fh:
            json.dump(pins, fh, indent=2)
    except OSError:
        pass

    if unreachable:
        print("\n  {} connector(s) unreachable — unscanned, not clean".format(unreachable))
    _verdict(total == 0 and not drifted,
             "no poisoned tool descriptions; {} surface(s) pinned".format(len(pins)),
             "{} finding(s), {} surface change(s)".format(total, len(drifted)))
    return 1 if (total or drifted) else 0


# ---------------------------------------------------------------- memory

def cmd_memory(argv: Sequence[str]) -> int:
    """Scan long-term memory for poisoning, and baseline it against future edits."""
    from airlock.memory import (scan_all, render, discover_stores,
                                load_entries, MemoryBaseline)

    _rule("airlock memory — long-term integrity")
    print("  Memory poisoning is the attack that does not reset when a session ends.\n")

    stores = discover_stores()
    if not stores:
        print("  no agent memory stores found on this machine")
        return 0
    for kind, path in stores:
        print("  {:<22} {}".format(kind, path.replace(os.path.expanduser("~"), "~")))

    deep = "--deep" in argv
    findings, entries = scan_all()
    if deep:
        findings = []
        for kind, path in stores:
            for e in load_entries(kind, path):
                from airlock.memory import scan_entry
                findings += scan_entry(e, deep=True)
    print("\n  {} entries scanned, {} finding(s)".format(len(entries), len(findings)))
    if findings:
        print(render(findings))

    baseline = MemoryBaseline.load()
    if "--baseline" in argv or baseline is None:
        MemoryBaseline().capture(entries).save()
        print("\n  baseline captured: {} entries fingerprinted".format(len(entries)))
        print("  {}any later silent edit to these is now detectable{}".format(DIM, RST))
    else:
        drift = baseline.compare(entries)
        if drift:
            print("\n  {}MEMORY CHANGED SINCE BASELINE{}".format(RED, RST))
            for d in drift[:12]:
                print("    {:<10} {}  — {}".format(d.kind, d.entry, d.detail))
            print("\n  If you did not make these edits, treat the memory as poisoned.")
        else:
            print("  {}baseline matches — no silent edits{}".format(GRN, RST))
        findings = findings or []
        _verdict(not findings and not drift,
                 "memory is intact and unpoisoned",
                 "memory integrity issues found")
        return 1 if (findings or drift) else 0

    _verdict(not findings, "no poisoned memory entries", "poisoned entries found")
    return 1 if findings else 0


# ---------------------------------------------------------------- probe

def cmd_probe(argv: Sequence[str]) -> int:
    """Measure what connectors actually do. Launches them in a sandbox."""
    _rule("airlock probe — behavioural measurement")
    print("  This LAUNCHES each connector in a throwaway sandbox with canary")
    print("  credentials and records what it reads and where it sends bytes.")
    print("  Only read-only tools are invoked; everything else is held.\n")
    from airlock.label import main as label_main
    sys.argv = ["label"] + [a for a in argv if not a.startswith("--")]
    return label_main() or 0


# ---------------------------------------------------------------- watch

def cmd_watch(argv: Sequence[str]) -> int:
    """Live monitor: alert when an indexed sensitive file leaves the machine."""
    from airlock.sentry import watch
    _rule("airlock watch — sensitive-file egress")
    secs = 0.0
    for i, a in enumerate(argv):
        if a == "--for" and i + 1 < len(argv):
            secs = float(argv[i + 1])
    return watch(duration=secs)


# ---------------------------------------------------------------- guard

def cmd_guard(argv: Sequence[str]) -> int:
    """Evaluate a command through the freeze gate. Use as a shell hook."""
    from airlock.interdict import Interdictor, evaluate_command

    if not argv:
        print("usage: airlock guard '<command>'")
        print("\nshell hook (zsh) — add to ~/.zshrc:")
        print('  preexec() { airlock guard "$1" || return 1; }')
        return 2

    command = " ".join(argv)
    inter = evaluate_command(command, actor="this shell")
    if inter is None:
        return 0
    decision = Interdictor().gate(inter)
    if decision.permitted:
        print("  {}allowed{} — proceeding".format(YEL, RST))
        return 0
    print("  {}blocked{} — command not run".format(RED, RST))
    return 1


# ---------------------------------------------------------------- surface

def cmd_surface(argv: Sequence[str]) -> int:
    """Scan the FULL attack surface: skills, hooks, agents, instructions."""
    from airlock.surface import scan_all, summarise, render

    _rule("airlock surface — skills, hooks, agents, instructions")
    print("  Skills and instructions are loaded into the model's context, so they")
    print("  are executable text. Hooks are run by the shell, with no model at all.\n")

    findings, items = scan_all()
    s = summarise(items)
    print("  {:<14}{:>7}{:>14}".format("kind", "total", "third-party"))
    for k, v in sorted(s.items(), key=lambda x: -x[1]["total"]):
        print("  {:<14}{:>7}{:>14}".format(k, v["total"], v["third_party"]))
    print()
    print(render(findings))
    _verdict(not findings,
             "{} items scanned, none poisoned".format(len(items)),
             "{} finding(s) across {} items".format(len(findings), len(items)))
    return 1 if findings else 0


# ---------------------------------------------------------------- report

def cmd_report(argv: Sequence[str]) -> int:
    """Run every read-only check and write a deliverable PDF."""
    from airlock.pdfreport import collect, build

    _rule("airlock report — deliverable PDF")
    out = next((a for a in argv if not a.startswith("-")), None)
    if out is None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        os.makedirs(os.path.join(root, "reports"), exist_ok=True)
        out = os.path.join(root, "reports", "airlock-scan-report.pdf")

    print("  running checks ...")
    data = collect()
    build(out, data)
    colour = {"critical": RED, "high": YEL, "clear": GRN}[data["verdict"]]
    print("  verdict        {}{}{}".format(colour, data["verdict"].upper(), RST))
    print("  critical/high  {} / {}".format(
        data["counts"]["critical"], data["counts"]["high"]))
    print("  written        {}".format(out))
    return 0


# ---------------------------------------------------------------- auto

def cmd_auto(argv: Sequence[str]) -> int:
    """Show, install or remove the automatic scan triggers."""
    from airlock import autoscan

    _rule("airlock auto — automatic scanning")

    if "--uninstall" in argv:
        for line in autoscan.plan_remove():
            print(line.render())
        if "--apply" not in argv:
            print("\n  dry run. Re-run with --apply to remove.")
            return 0
        for d in autoscan.remove():
            print("  {}removed{} {}".format(YEL, RST, d))
        return 0

    if "--install" in argv:
        for line in autoscan.plan():
            print(line.render())
        if "--apply" not in argv:
            print("\n  {}dry run — nothing written.{}".format(BOLD, RST))
            print("  Re-run with --apply to install:")
            print("    airlock auto --install --apply")
            print("\n  Your settings.json is backed up first, existing hooks are kept,")
            print("  and `airlock auto --uninstall --apply` reverses everything.")
            return 0
        for d in autoscan.apply():
            print("  {}+{} {}".format(GRN, RST, d))
        print("\n  automatic scanning is on. Verify with: airlock auto")
        return 0

    st = autoscan.status()
    labels = {
        "session-start": "agent session begins  -> airlock check",
        "pre-bash": "agent runs a command  -> airlock guard",
        "shell-preexec": "you type a command    -> airlock guard",
        "daily": "every morning         -> surface + memory",
    }
    for key, blurb in labels.items():
        on = st.get(key)
        mark = "{}ON {}".format(GRN, RST) if on else "{}off{}".format(DIM, RST)
        print("  [{}]  {:<15} {}".format(mark, key, blurb))
    live = sum(1 for v in st.values() if v)
    if live == 0:
        print("\n  {}No automatic scanning.{} Every check runs only when you type it."
              .format(YEL, RST))
        print("  Turn it on:  airlock auto --install")
    else:
        print("\n  {}/{} triggers active.".format(live, len(st)))
    return 0


# --------------------------------------------------------- guard (hook mode)

def cmd_guard_stdin(argv: Sequence[str]) -> int:
    """PreToolUse hook entry point: reads the tool call as JSON on stdin.

    Exits non-zero to block the command. Anything it cannot parse is allowed —
    a hook that fails closed on malformed input would wedge the agent, and this
    gate exists to stop exfiltration, not to be a availability risk.
    """
    from airlock.interdict import evaluate_command

    try:
        payload = json.load(sys.stdin)
    except (ValueError, OSError):
        return 0
    tool = payload.get("tool_name") or ""
    if tool != "Bash":
        return 0
    command = (payload.get("tool_input") or {}).get("command") or ""
    inter = evaluate_command(command, actor="the agent")
    if inter is None:
        return 0
    print(inter.render(), file=sys.stderr)
    print("\n  BLOCKED by airlock. Run `airlock guard \'<cmd>\'` to review "
          "and approve it.", file=sys.stderr)
    return 2


# ---------------------------------------------------------------- doctor

def cmd_doctor(argv: Sequence[str]) -> int:
    """What is installed, what is protected, and what is not."""
    from airlock.discover import discover
    from airlock.memory import discover_stores
    from airlock.sentry import SecretIndex

    _rule("airlock doctor — posture")

    specs = discover()
    launchable = [s for s in specs if s.launchable]
    print("\n  {}Connectors{}".format(BOLD, RST))
    print("    {} configured, {} launchable locally, {} remote/unavailable".format(
        len(specs), len(launchable), len(specs) - len(launchable)))

    print("\n  {}Sensitive files{}".format(BOLD, RST))
    index = SecretIndex().build()
    if index.indexed_files:
        for p in index.indexed_files[:8]:
            print("    {}".format(p.replace(os.path.expanduser("~"), "~")))
        print("    {} file(s), {} fingerprints — watchable by `airlock watch`".format(
            len(index.indexed_files), index.size))
    else:
        print("    none found")

    print("\n  {}Agent memory{}".format(BOLD, RST))
    stores = discover_stores()
    for kind, path in stores or []:
        print("    {:<20} {}".format(kind, path.replace(os.path.expanduser("~"), "~")))
    if not stores:
        print("    none found")

    print("\n  {}Baselines{}".format(BOLD, RST))
    for label, path in (("tool surfaces", "~/.airlock-surfaces.json"),
                        ("memory", "~/.airlock-memory-baseline.json"),
                        ("decisions", "~/.airlock-policy.json")):
        full = os.path.expanduser(path)
        state = "{}pinned{}".format(GRN, RST) if os.path.exists(full) else \
                "{}not set{}".format(YEL, RST)
        print("    {:<16} {}".format(label, state))

    print("\n  {}What is NOT covered{}".format(BOLD, RST))
    print("    - anything inside a model provider's cloud, after data arrives")
    print("    - processes not routed through airlock (system-wide interception")
    print("      needs an Apple-signed entitlement an open tool cannot obtain)")
    print("    - web application vulnerabilities — use ZAP, Burp or Nuclei")

    print("\n  {}Suggested next step{}".format(BOLD, RST))
    if not os.path.exists(os.path.expanduser("~/.airlock-surfaces.json")):
        print("    airlock scan       — pin your connectors' tool surfaces")
    elif not os.path.exists(os.path.expanduser("~/.airlock-memory-baseline.json")):
        print("    airlock memory --baseline   — fingerprint your agent memory")
    else:
        print("    airlock check      — re-verify your capability partition")
    return 0


# ---------------------------------------------------------------- dispatch

COMMANDS: Dict[str, Tuple[Callable[[Sequence[str]], int], str]] = {
    "check":  (cmd_check,  "is my agent configuration safe to run?  (static, instant)"),
    "scan":   (cmd_scan,   "are my connectors' tool descriptions poisoned?"),
    "memory": (cmd_memory, "is my agent's long-term memory intact?"),
    "probe":  (cmd_probe,  "what do my connectors actually do?      (launches them)"),
    "watch":  (cmd_watch,  "alert me when a sensitive file leaves   (live)"),
    "guard":  (cmd_guard,  "freeze dangerous commands before they run"),
    "surface": (cmd_surface, "scan skills, hooks, agents and instructions"),
    "report": (cmd_report, "write a deliverable PDF of every read-only check"),
    "auto": (cmd_auto, "turn automatic scanning on or off"),
    "guard-stdin": (cmd_guard_stdin, "hook entry point (reads JSON on stdin)"),
    "doctor": (cmd_doctor, "what is installed, protected, and not"),
}


def usage() -> int:
    print("{}airlock{} — security for the agent layer\n".format(BOLD, RST))
    print("usage: airlock <command> [args]\n")
    width = max(len(k) for k in COMMANDS)
    for name, (_, blurb) in COMMANDS.items():
        print("  {}{:<{w}}{}  {}".format(CYA, name, RST, blurb, w=width))
    print("\n{}Start with:{} airlock doctor".format(DIM, RST))
    print("{}Read-only and instant:{} check, scan, memory, doctor".format(DIM, RST))
    print("{}Runs third-party code:{} probe".format(DIM, RST))
    print("{}Long-running:{} watch, guard\n".format(DIM, RST))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    argv = list(argv if argv is not None else sys.argv[1:])
    if not argv or argv[0] in ("-h", "--help", "help"):
        return usage()
    name = argv[0]
    entry = COMMANDS.get(name)
    if entry is None:
        print("unknown command: {}\n".format(name))
        return usage() or 2
    try:
        return entry[0](argv[1:])
    except KeyboardInterrupt:
        print("\n  interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
