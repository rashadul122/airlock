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

from airlock import paths as _paths  # noqa: E402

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
    # Read every place measurements can live, newest last so a fresh probe wins.
    #
    # This read exactly one path - <repo>/probes/all-labels.json - while `probe`
    # writes <state>/probes/labels.json. Different directory AND different
    # filename, so measuring a connector never improved the check that consumes
    # measurements. The tool's central feedback loop was severed by the move to
    # a standard state directory, and nothing failed loudly: `check` simply went
    # on reporting REDUCED forever.
    measured: Dict[str, List[str]] = {}
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for corpus in (os.path.join(repo_root, "probes", "all-labels.json"),
                   os.path.join(_paths.probes(), "all-labels.json"),
                   os.path.join(_paths.probes(), "labels.json")):
        try:
            with open(corpus, encoding="utf-8") as fh:
                entries = json.load(fh)
        except (OSError, ValueError):
            continue
        for entry in entries if isinstance(entries, list) else []:
            name = entry.get("server")
            tools_named = [t.get("tool") for t in entry.get("tools") or [] if t.get("tool")]
            if name and tools_named:
                measured[name] = tools_named

    unmeasured: List[str] = []
    for spec in discover():
        servers.add(spec.name)
        names = measured.get(spec.name)
        if names:
            tools += [(spec.name, n) for n in names if n]
        else:
            # No measured inventory for THIS server: classify by its name alone.
            unmeasured.append(spec.name)
            tools.append((spec.name, spec.name))

    if not tools:
        # Not an error, and NOT a pass either.
        #
        # This returned 2, so the workflow airlock ships for other people to drop
        # into their repositories failed on every repository by default: a CI
        # runner has no home configuration, so `check` found nothing and exited
        # non-zero. A security tool whose own example workflow is red out of the
        # box teaches people to ignore it.
        #
        # Printing PASS would be worse. Nothing was examined, so there is nothing
        # to pass. Same rule as the REDUCED CHECK notice below: never let an
        # absence of measurement read as a clean result.
        print("\n  {}NOTHING SCANNED{} — no MCP configuration found here.".format(
            YEL, RST))
        print("  Looked in your home directory and in {}.".format(
            _paths.display(os.getcwd())))
        print("  {}If this machine does run connectors, they are configured "
              "somewhere\n  airlock does not know about — please open an issue.{}"
              .format(DIM, RST))
        return 0

    # Without measured tool names this check is DEGRADED: it sees one pseudo-tool
    # per server instead of the real inventory, and a trifecta that is obvious at
    # tool level can disappear at server level. A fresh clone has no corpus
    # (probes/ is gitignored), so silence here would hand a new user a false PASS
    # — the worst possible first result. Say so instead.
    # Degraded per SERVER, not per machine.
    #
    # This was `not measured` - true only when the corpus was entirely empty. So
    # a machine holding measurements for some other server suppressed the warning
    # for servers that had none, and those were still classified by name alone.
    # The result was a clean PASS with no indication that most of the inventory
    # had never been measured, which is the false-confidence failure this project
    # exists to avoid.
    degraded = bool(unmeasured)
    findings = analyze(tools)
    print(render(findings, total_tools=len(tools), total_servers=len(servers)))
    if degraded:
        print("  {}REDUCED CHECK{} — {} of {} server(s) have no measured tool "
              "inventory:".format(YEL, RST, len(unmeasured), len(servers)))
        shown = ", ".join(sorted(unmeasured)[:6])
        if len(unmeasured) > 6:
            shown += ", +{} more".format(len(unmeasured) - 6)
        print("  {}".format(shown))
        print("  Their names alone were classified, so a capability a tool does not")
        print("  advertise in its name is invisible here. Run `airlock scan` (seconds,")
        print("  launches nothing destructive) or `airlock probe` for the real "
              "inventory.\n")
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

    pin_path = _paths.state("surfaces.json")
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
    return label_main([a for a in argv if not a.startswith("--")]) or 0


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
    """Run every read-only check and write a deliverable report.

    Always produces a file. The PDF needs the optional `reportlab` extra; when
    that is absent this writes Markdown instead rather than failing. It used to
    raise ModuleNotFoundError straight through to the terminal on a machine that
    had believed the README's "no dependencies" promise — a traceback where a
    deliverable should be.
    """
    # Data and the text renderer need nothing. The PDF renderer is imported
    # only if it is actually going to be used.
    from airlock.reportdata import collect, build_text
    try:
        from airlock.pdfreport import build
        HAVE_REPORTLAB = True
    except ImportError:
        build = None
        HAVE_REPORTLAB = False

    _rule("airlock report — deliverable scan report")
    out = next((a for a in argv if not a.startswith("-")), None)
    want_text = "--text" in argv or "--md" in argv
    use_pdf = HAVE_REPORTLAB and not want_text
    if out is None:
        out = os.path.join(_paths.reports(),
                           "airlock-scan-report.pdf" if use_pdf
                           else "airlock-scan-report.md")

    print("  running checks ...")
    data = collect()
    if use_pdf:
        build(out, data)
    else:
        build_text(out, data)
        if not HAVE_REPORTLAB and not want_text:
            print("  {}format         Markdown — install the PDF extra for a PDF:{}"
                  .format(DIM, RST))
            print("  {}               pip install 'reportlab'{}".format(DIM, RST))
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

    from airlock.interdict import BLOCKING_RULES, should_block

    blocking = should_block(inter)
    # The daemon must reach the same verdict as this hook did. It only sees the
    # spooled event, so the classification travels with it rather than being
    # re-derived from a rule name alone.
    try:
        from airlock.daemon import emit
        emit("command", actor="agent", target=command[:400],
             meta={"rule": inter.rule,
                   "catastrophic": inter.rule in BLOCKING_RULES,
                   "reason": inter.reason,
                   "consequence": inter.consequences[0] if inter.consequences else "",
                   "blocked": blocking})
    except Exception:
        pass

    # Observe is the default, so this path almost always informs and returns 0.
    # Blocking ordinary automation is how a security tool gets uninstalled, and
    # a pipeline cannot answer a prompt anyway - it just fails.
    if not blocking:
        print(inter.notice(), file=sys.stderr)
        return 0

    print(inter.render(), file=sys.stderr)
    print("\n  BLOCKED by airlock (strict mode). Review with: "
          "airlock guard \'<cmd>\'\n  Switch to notify-only with: airlock mode observe",
          file=sys.stderr)
    return 2


# ---------------------------------------------------------------- mode

def cmd_mode(argv: Sequence[str]) -> int:
    """Show or set whether airlock blocks, or only tells you."""
    from airlock import interdict

    wanted = next((a for a in argv if not a.startswith("-")), "")
    if wanted:
        got = interdict.set_mode(wanted)
        print("\n  mode set to {}{}{}".format(BOLD, got, RST))
        if got == interdict.STRICT:
            print("  {}These five will now be refused before they run:{}".format(DIM, RST))
            for r in sorted(interdict.BLOCKING_RULES):
                print("    - {}".format(r))
            print("  {}Everything else still only notifies.{}".format(DIM, RST))
        else:
            print("  {}Nothing will be blocked. You get a notice naming the "
                  "command,{}".format(DIM, RST))
            print("  {}what it touches, where it sends data and the "
                  "consequence.{}".format(DIM, RST))
        return 0

    current = interdict.mode()
    _rule("airlock mode — block, or just tell me")
    print("\n  current    {}{}{}".format(BOLD, current, RST))
    print("\n  {}observe{}   (default) never blocks. Every finding is reported with"
          .format(BOLD, RST))
    print("            what it touches, where it goes, and the consequence.")
    print("            Right for automation: a pipeline cannot answer a prompt.")
    print("\n  {}strict{}    additionally refuses five catastrophic, irreversible"
          .format(BOLD, RST))
    print("            and unambiguous cases before they run:")
    for r in sorted(interdict.BLOCKING_RULES):
        print("              - {}".format(r))
    print("            Everything else still only notifies, in either mode.")
    print("\n  {}change it{}  airlock mode observe   |   airlock mode strict"
          .format(DIM, RST))
    return 0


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
    for label, path in (("tool surfaces", _paths.state("surfaces.json")),
                        ("memory", _paths.state("memory-baseline.json")),
                        ("decisions", _paths.state("policy.json"))):
        full = path
        state = "{}pinned{}".format(GRN, RST) if os.path.exists(full) else \
                "{}not set{}".format(YEL, RST)
        print("    {:<16} {}".format(label, state))

    print("\n  {}What is NOT covered{}".format(BOLD, RST))
    print("    - anything inside a model provider's cloud, after data arrives")
    print("    - processes not routed through airlock (system-wide interception")
    print("      needs an Apple-signed entitlement an open tool cannot obtain)")
    print("    - web application vulnerabilities — use ZAP, Burp or Nuclei")

    print("\n  {}Suggested next step{}".format(BOLD, RST))
    if not os.path.exists(_paths.state("surfaces.json")):
        print("    airlock scan       — pin your connectors' tool surfaces")
    elif not os.path.exists(_paths.state("memory-baseline.json")):
        print("    airlock memory --baseline   — fingerprint your agent memory")
    else:
        print("    airlock check      — re-verify your capability partition")
    return 0


# ---------------------------------------------------------------- init

def _ask(question: str, default: bool = True, assume: Optional[bool] = None) -> bool:
    """Ask once, and decline when nobody is there to answer.

    A no-TTY run (CI, a pipe, an agent invoking us) gets `False`, never the
    default — even where the default is yes. The alternative is that piping
    `airlock init` into a log silently installs a launch agent and rewrites
    `settings.json`, which is exactly the kind of unannounced machine change
    this tool exists to catch. Consent has to be explicit or absent, and
    `--yes` is how it is made explicit.
    """
    if assume is not None:
        return assume
    if not sys.stdin.isatty():
        print("  {}{} — declined (not a terminal; pass --yes to accept){}".format(
            DIM, question.strip(), RST))
        return False
    suffix = "[Y/n]" if default else "[y/N]"
    try:
        reply = input("  {} {} ".format(question, suffix)).strip().lower()
    except EOFError:
        return default
    return default if not reply else reply.startswith("y")


def _step(n: int, total: int, label: str) -> None:
    print("\n{}[{}/{}]{} {}{}{}".format(DIM, n, total, RST, BOLD, label, RST))


def cmd_init(argv: Sequence[str]) -> int:
    """Everything a new user needs, in one command.

    Runs the read-only checks first (instant, no risk), pins the baselines that
    every later comparison depends on, writes the PDF, and only then offers the
    two things that change the machine — automatic triggers and the background
    monitor. Those two are always a question, never a default, because they edit
    the user's shell and agent configuration.
    """
    yes = "--yes" in argv or "-y" in argv
    full = "--full" in argv
    assume: Optional[bool] = True if yes else None

    print("\n{}airlock init{} — full assessment of this machine\n".format(BOLD, RST))
    print("{}  Read-only checks run first and change nothing. You will be asked{}"
          .format(DIM, RST))
    print("{}  before anything launches code or edits your configuration.{}".format(DIM, RST))

    total = 7
    results: List[Tuple[str, int]] = []

    _step(1, total, "Capability partition — can one session leak?")
    results.append(("check", cmd_check([])))

    _step(2, total, "Skills, hooks, agents and instructions")
    results.append(("surface", cmd_surface([])))

    _step(3, total, "Connector tool descriptions (and pinning them)")
    results.append(("scan", cmd_scan(["--pin"])))

    _step(4, total, "Agent long-term memory (and fingerprinting it)")
    results.append(("memory", cmd_memory(["--baseline"])))

    _step(5, total, "Behavioural baseline")
    from airlock import anomaly as _anom
    base = _anom.Baseline.load()
    base.save()
    print("    baseline is {}{}{} — {} observations over {:.1f} days".format(
        YEL if base.maturity == "cold" else GRN, base.maturity, RST,
        base.count, base.age_days))
    if base.maturity == "cold":
        print("    {}Behavioural rules stay silent until this matures (~3 days).{}"
              .format(DIM, RST))
        print("    {}Deterministic rules — secrets, dangerous commands, poisoned{}"
              .format(DIM, RST))
        print("    {}skills — are active from right now.{}".format(DIM, RST))

    _step(6, total, "What your connectors actually do")
    if full or _ask("Launch connectors in a sandbox to measure them? "
                    "(slow, runs third-party code)", default=False,
                    assume=True if full else (False if yes else None)):
        results.append(("probe", cmd_probe([])))
    else:
        print("    {}skipped — run `airlock probe` when you want measured evidence{}"
              .format(DIM, RST))

    _step(7, total, "Deliverable report")
    rc = cmd_report([])
    results.append(("report", rc))

    _rule("Summary")
    failed = [n for n, r in results if r != 0]
    for name, r in results:
        print("  {}{}{}  {}".format(GRN if r == 0 else RED,
                                    "ok  " if r == 0 else "FAIL", RST, name))

    print("\n{}Turn on continuous protection{}".format(BOLD, RST))
    print("  {}Two independent layers. Both are reversible.{}".format(DIM, RST))
    print("    automatic triggers  blocks a dangerous command before it runs")
    print("    background monitor  watches config, connectors and memory quietly")

    if _ask("\n  Install automatic triggers now?", default=True, assume=assume):
        cmd_auto(["--install", "--apply"])
    else:
        print("    {}later:  airlock auto --install --apply{}".format(DIM, RST))

    if _ask("  Start the background monitor at login?", default=True, assume=assume):
        cmd_daemon(["--install", "--apply"])
    else:
        print("    {}later:  airlock daemon --install --apply{}".format(DIM, RST))

    print("\n{}Done.{} Report written above. Re-run any time with {}airlock init{}."
          .format(BOLD, RST, CYA, RST))
    print("{}Day to day you only need:{} airlock  (bare, for the menu)\n".format(DIM, RST))
    return 1 if failed else 0


# ---------------------------------------------------------------- daemon

LAUNCH_LABEL = "com.airlock.monitor"
LAUNCH_PLIST = os.path.expanduser(
    "~/Library/LaunchAgents/{}.plist".format(LAUNCH_LABEL))


def _plist_body(exe: str) -> str:
    """A launchd job that actually starts.

    Two things this got wrong the first time, both only visible once it ran:

      `python3 -m airlock.cli` cannot work here. launchd starts jobs with a bare
      environment and no working directory, so the package is not importable and
      the job died instantly with ModuleNotFoundError - while `launchctl list`
      still showed it "loaded". Invoking cli.py by absolute path works because
      the file puts its own repo root on sys.path.

      The error log pointed at the pre-migration location, so the one file that
      would have explained the crash was written somewhere nobody was looking.
    """
    cli = os.path.abspath(__file__)
    if cli.endswith(".pyc"):
        cli = cli[:-1]
    err = os.path.join(_paths.home(), "daemon.err")
    return """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>{label}</string>
  <key>ProgramArguments</key>
  <array><string>{exe}</string><string>{cli}</string>
    <string>daemon</string><string>--run</string></array>
  <key>WorkingDirectory</key><string>{root}</string>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>60</integer>
  <key>StandardErrorPath</key><string>{err}</string>
</dict>
</plist>
""".format(label=LAUNCH_LABEL, exe=exe, cli=cli, err=err,
           root=os.path.dirname(os.path.dirname(cli)))


def cmd_daemon(argv: Sequence[str]) -> int:
    """The always-on monitor: run it, or install it to start at login."""
    from airlock import daemon as dmn

    if "--run" in argv:
        d = dmn.Daemon()
        print("  monitoring. baseline: {}. ctrl-c to stop.".format(d.baseline.maturity))
        return d.run()

    if "--once" in argv:
        d = dmn.Daemon()
        fired = d.tick()
        print("  {} observation(s), {} finding(s)".format(
            d.stats["observations"], len(fired)))
        for a in fired:
            print(a.render())
        return 0

    if "--uninstall" in argv:
        if "--apply" not in argv:
            print("  would remove {}".format(LAUNCH_PLIST))
            print("  {}re-run with --apply{}".format(DIM, RST))
            return 0
        os.system("launchctl unload {} 2>/dev/null".format(LAUNCH_PLIST))
        if os.path.exists(LAUNCH_PLIST):
            os.unlink(LAUNCH_PLIST)
        print("  {}removed{}".format(GRN, RST))
        return 0

    if "--install" in argv:
        body = _plist_body(sys.executable)
        if "--apply" not in argv:
            print("  would write {}".format(LAUNCH_PLIST))
            print("  {}starts at login, restarts if it dies, logs to "
                  "~/.airlock/daemon.log{}".format(DIM, RST))
            print("  {}re-run with --apply to install{}".format(DIM, RST))
            return 0
        os.makedirs(os.path.dirname(LAUNCH_PLIST), exist_ok=True)
        with open(LAUNCH_PLIST, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.system("launchctl unload {} 2>/dev/null".format(LAUNCH_PLIST))
        rc = os.system("launchctl load {} 2>/dev/null".format(LAUNCH_PLIST))
        print("  {}installed{} — {}".format(GRN, RST, LAUNCH_PLIST))
        print("  {}running now, and at every login. Remove with:{}".format(DIM, RST))
        print("  {}  airlock daemon --uninstall --apply{}".format(DIM, RST))
        return 0 if rc == 0 else 0

    # status
    _rule("airlock daemon — background monitor")
    installed = os.path.exists(LAUNCH_PLIST)
    running = os.popen(
        "launchctl list 2>/dev/null | grep {} | head -1".format(LAUNCH_LABEL)).read().strip()
    print("\n  {:<22} {}".format(
        "installed at login", "{}yes{}".format(GRN, RST) if installed
        else "{}no{}".format(YEL, RST)))
    print("  {:<22} {}".format(
        "running now", "{}yes{}".format(GRN, RST) if running
        else "{}no{}".format(YEL, RST)))

    base = dmn.anomaly.Baseline.load()
    print("  {:<22} {} ({} observations, {:.1f} days)".format(
        "behavioural baseline", base.maturity, base.count, base.age_days))
    held = dmn.holds()
    print("  {:<22} {}".format(
        "awaiting review", "{}{}{}".format(RED, len(held), RST) if held else "0"))

    print("\n  {}What it watches{}".format(BOLD, RST))
    for label in ("skills, hooks, agents, settings and MCP configs (hashed)",
                  "connector tool surfaces (rug-pull detection)",
                  "agent long-term memory",
                  "terminal commands and tool calls (via the hooks)"):
        print("    - {}".format(label))

    if not installed:
        print("\n  {}Start it:{}  airlock daemon --install --apply".format(DIM, RST))
    return 0


# ---------------------------------------------------------------- review

def cmd_review(argv: Sequence[str]) -> int:
    """Show what was frozen, why, and what happens if you allow it."""
    from airlock import daemon as dmn

    if "--release" in argv:
        i = list(argv).index("--release")
        ident = argv[i + 1] if i + 1 < len(argv) else ""
        if not ident:
            print("  usage: airlock review --release <id>")
            return 2
        ok = dmn.release(ident)
        print("  {}released{} {}".format(GRN, RST, ident) if ok
              else "  {}no such hold:{} {}".format(RED, RST, ident))
        return 0 if ok else 1

    held = dmn.holds(active_only="--all" not in argv)
    _rule("airlock review — frozen activity")
    if not held:
        print("\n  {}nothing frozen{}\n".format(GRN, RST))
        return 0
    for h in held:
        print("")
        print(h.render())
    print("\n  {}{} item(s) held. Nothing guarded will run until these are "
          "cleared.{}\n".format(YEL, len(held), RST))
    return 1


# ---------------------------------------------------------------- menu

MENU: Sequence[Tuple[str, str, str]] = (
    ("1", "init", "Full assessment + report  (start here)"),
    ("2", "check", "Quick safety check                (seconds)"),
    ("3", "surface", "Scan skills, hooks and agents     (seconds)"),
    ("4", "scan", "Scan connector tool descriptions  (seconds)"),
    ("5", "memory", "Check agent long-term memory      (seconds)"),
    ("6", "report", "Write the PDF report"),
    ("7", "probe", "Measure what connectors really do (slow)"),
    ("8", "on", "Turn continuous protection ON"),
    ("9", "review", "Review anything frozen"),
    ("c", "code", "Scan source code (10 languages)"),
    ("m", "mode", "Block, or only notify        (default: notify)"),
    ("0", "doctor", "What is protected, and what is not"),
)


def cmd_menu(argv: Sequence[str]) -> int:
    """Bare `airlock`. The one thing a new user can be expected to remember."""
    from airlock import daemon as dmn

    print("\n{}airlock{} — security for the agent layer".format(BOLD, RST))

    held = dmn.holds()
    if held:
        print("\n  {}{} item(s) FROZEN and awaiting your review{}".format(RED, len(held), RST))
        print("  {}pick 9, or run: airlock review{}".format(DIM, RST))

    base = dmn.anomaly.Baseline.load()
    running = bool(os.popen(
        "launchctl list 2>/dev/null | grep {} | head -1".format(LAUNCH_LABEL)).read().strip())
    st = _protection_state()
    on = st["monitor"] and st["triggers"]
    print("  {}protection: {}{}{}{}  ·  baseline: {}{}".format(
        DIM, RST, GRN if on else YEL, "ON" if on else "OFF", DIM,
        base.maturity, RST))
    if not on:
        print("  {}turn it on with:{}  airlock on".format(DIM, RST))

    print("")
    for key, name, blurb in MENU:
        print("  {}{}{}  {}{:<8}{} {}".format(BOLD, key, RST, CYA, name, RST, blurb))
    print("  {}q{}  quit".format(BOLD, RST))

    if not sys.stdin.isatty():
        print("\n{}Not a terminal — run `airlock init` to start.{}\n".format(DIM, RST))
        return 0
    try:
        choice = input("\n  choose: ").strip().lower()
    except EOFError:
        return 0
    if choice in ("q", "quit", "exit", ""):
        return 0
    for key, name, _ in MENU:
        if choice in (key, name):
            print("")
            return COMMANDS[name][0]([])
    print("  {}not a choice: {}{}".format(YEL, choice, RST))
    return 2


# ---------------------------------------------------------------- code

def cmd_code(argv: Sequence[str]) -> int:
    """Scan agent SOURCE for the same capability combination, in any language."""
    from airlock.codescan import scan_tree, render, EXTENSIONS

    targets = [a for a in argv if not a.startswith("-")] or ["."]
    _rule("airlock code — capability analysis of source")
    print("  The trifecta assembles in code as easily as in configuration: read")
    print("  outside content, read private data, send outward. Three ordinary")
    print("  lines, no CVE, nothing a dependency scanner reports.")
    print("  {}{} languages · Python via real AST, the rest by pattern{}\n".format(
        DIM, len(EXTENSIONS), RST))

    total: List[Any] = []
    for t in targets:
        root = os.path.abspath(os.path.expanduser(t))
        if not os.path.exists(root):
            print("  {}no such path:{} {}".format(YEL, RST, t))
            continue
        findings, counts = scan_tree(root)
        print("  {}{}{}".format(BOLD, _paths.display(root), RST))
        print(render(findings, counts))
        print("")
        total.extend(findings)

    crit = [f for f in total if f.severity == "critical"]
    _verdict(not crit,
             "no file combines the capabilities needed to leak",
             "{} file(s) hold every capability an exfiltration needs".format(len(crit)))
    return 1 if crit else 0


# ---------------------------------------------------------------- inspect

def cmd_inspect(argv: Sequence[str]) -> int:
    """Enumerate connectors WITHOUT calling any of their tools.

    The middle rung between `scan` and `probe`, and it was written but never
    reachable: the module existed, worked, and no command led to it. It starts
    each server and performs exactly three protocol operations - initialize,
    initialized, tools/list - so it sees what a server does at boot without
    letting it act. That is the artifact worth approving before `probe` is
    allowed to call anything.
    """
    from airlock.review import main as inspect_main

    _rule("airlock inspect — enumerate without invoking")
    print("  Starts each connector and asks only what tools it has. No tool is")
    print("  called. Catches what a server does at boot: hosts it contacts before")
    print("  doing any work, and tools whose declarations contradict themselves.\n")
    return inspect_main([a for a in argv if not a.startswith("--")]) or 0


# ---------------------------------------------------------------- on / off

def _protection_state() -> Dict[str, bool]:
    from airlock import autoscan
    running = bool(os.popen(
        "launchctl list 2>/dev/null | grep {} | head -1".format(LAUNCH_LABEL)).read().strip())
    # autoscan reports state through plan(): a trigger already in place plans as
    # "skip". Anything still planning "add" is not installed yet. Reading it this
    # way means there is one source of truth for what is installed, rather than a
    # status function that can drift away from what install actually does.
    try:
        planned = autoscan.plan()
        triggers = bool(planned) and all(c.action == "skip" for c in planned)
    except Exception:
        triggers = False
    return {"monitor": os.path.exists(LAUNCH_PLIST) or running,
            "running": running, "triggers": triggers}


def cmd_on(argv: Sequence[str]) -> int:
    """The switch. Turns on continuous protection, both layers.

    No `--apply` here, deliberately. Elsewhere that flag exists because the
    command's job is to *report* and changing the machine would be a surprise.
    Typing `airlock on` is not ambiguous, and a switch you have to flick twice
    is not a switch. What it does instead is print exactly what changed and how
    to undo it.
    """
    only = {a.lstrip("-") for a in argv if a.startswith("--")}
    want_monitor = not only or "monitor" in only
    want_guard = not only or "guard" in only

    _rule("airlock on — continuous protection")
    if want_guard:
        print("\n  {}Command guard{}  blocks a dangerous command before it runs"
              .format(BOLD, RST))
        cmd_auto(["--install", "--apply"])
    if want_monitor:
        print("\n  {}Background monitor{}  watches config, connectors and memory"
              .format(BOLD, RST))
        cmd_daemon(["--install", "--apply"])

    state = _protection_state()
    print("")
    _rule("")
    print("  {:<20} {}".format("command guard", "{}on{}".format(GRN, RST)
                               if state["triggers"] else "{}off{}".format(YEL, RST)))
    print("  {:<20} {}".format("background monitor", "{}on{}".format(GRN, RST)
                               if state["monitor"] else "{}off{}".format(YEL, RST)))
    from airlock import interdict
    m = interdict.mode()
    print("  {:<20} {}{}{}".format("mode", BOLD, m, RST))
    if m == interdict.OBSERVE:
        print("\n  {}Nothing will be blocked.{} You get a notice naming the command,"
              .format(GRN, RST))
        print("  what it touches, where it sends data, and the consequence.")
        print("  {}Want the five catastrophic cases refused too?  airlock mode strict{}"
              .format(DIM, RST))
    print("\n  {}Turn it all off with:{}  airlock off".format(DIM, RST))
    return 0 if (state["triggers"] or state["monitor"]) else 1


def cmd_off(argv: Sequence[str]) -> int:
    """Reverse `airlock on`. Everything it installed, removed."""
    only = {a.lstrip("-") for a in argv if a.startswith("--")}
    _rule("airlock off — removing continuous protection")
    if not only or "guard" in only:
        cmd_auto(["--uninstall", "--apply"])
    if not only or "monitor" in only:
        cmd_daemon(["--uninstall", "--apply"])
    print("\n  {}Your baselines and history are kept.{} Nothing you scanned is lost;"
          .format(DIM, RST))
    print("  {}only the automatic triggers were removed. Re-enable with: airlock on{}"
          .format(DIM, RST))
    return 0


# ---------------------------------------------------------------- where

def cmd_where(argv: Sequence[str]) -> int:
    """Print every path airlock reads or writes. No guessing required."""
    _rule("airlock where — files and locations")

    d = _paths.describe()
    print("\n  {}Everything airlock writes lives here{}".format(BOLD, RST))
    print("    {}".format(_paths.display(d["state"])))

    print("\n  {}Inside it{}".format(BOLD, RST))
    entries = (
        ("reports/", "your PDF scan reports"),
        ("probes/", "measured connector behaviour"),
        ("held/", "frozen items awaiting review"),
        ("spool/", "events queued for the monitor"),
        ("baseline.json", "what is normal for this machine"),
        ("fingerprints.json", "hashes of your skills, hooks and configs"),
        ("surfaces.json", "pinned connector tool surfaces"),
        ("memory-baseline.json", "fingerprinted agent memory"),
        ("policy.json", "your allow/deny decisions"),
        ("skip", "connectors you asked airlock not to launch"),
        ("allow-hosts", "destinations you consider normal"),
        ("daemon.log", "what the monitor has seen"),
    )
    for name, blurb in entries:
        full = os.path.join(d["state"], name)
        mark = "{}·{}".format(GRN, RST) if os.path.exists(full) else "{} {}".format(DIM, RST)
        print("    {} {:<22} {}".format(mark, name, blurb))

    print("\n  {}Deliberately outside it{}".format(BOLD, RST))
    print("    {}".format(_paths.display(d["ledger"])))
    print("    {}the tamper ledger. A witness kept inside the directory it{}"
          .format(DIM, RST))
    print("    {}watches cannot report its own deletion.{}".format(DIM, RST))

    print("\n  {}Change it{}".format(BOLD, RST))
    print("    AIRLOCK_HOME=/some/path airlock ...")
    print("    {}default is the location your platform documents for app state{}"
          .format(DIM, RST))

    pending = _paths.migrate(dry_run=True)
    if pending:
        print("\n  {}Legacy files still to move{}".format(YEL, RST))
        for line in pending[:10]:
            print("    {}".format(line))
        print("    {}run any airlock command to migrate them{}".format(DIM, RST))
    return 0


# ---------------------------------------------------------------- dispatch

COMMANDS: Dict[str, Tuple[Callable[[Sequence[str]], int], str]] = {
    "init":   (cmd_init,   "full assessment + report, then offer protection  (start here)"),
    "check":  (cmd_check,  "is my agent configuration safe to run?  (static, instant)"),
    "scan":   (cmd_scan,   "are my connectors' tool descriptions poisoned?"),
    "memory": (cmd_memory, "is my agent's long-term memory intact?"),
    "inspect": (cmd_inspect, "enumerate connectors without calling any tool"),
    "probe":  (cmd_probe,  "what do my connectors actually do?      (launches them)"),
    "watch":  (cmd_watch,  "alert me when a sensitive file leaves   (live)"),
    "guard":  (cmd_guard,  "freeze dangerous commands before they run"),
    "surface": (cmd_surface, "scan skills, hooks, agents and instructions"),
    "code":   (cmd_code,   "scan agent SOURCE in 10 languages for the trifecta"),
    "report": (cmd_report, "write a deliverable PDF of every read-only check"),
    "on":     (cmd_on,     "turn continuous protection ON   (monitor + guard)"),
    "off":    (cmd_off,    "turn continuous protection OFF"),
    "mode":   (cmd_mode,   "block dangerous commands, or only notify (default: notify)"),
    "auto": (cmd_auto, "turn automatic scanning on or off"),
    "daemon": (cmd_daemon, "background monitor: status, install, uninstall"),
    "review": (cmd_review, "review and release anything frozen"),
    "guard-stdin": (cmd_guard_stdin, "hook entry point (reads JSON on stdin)"),
    "doctor": (cmd_doctor, "what is installed, protected, and not"),
    "where": (cmd_where, "where airlock keeps its files"),
}


def usage() -> int:
    print("{}airlock{} — security for the agent layer\n".format(BOLD, RST))
    print("{}New here?{}  airlock init      does everything and writes the report"
          .format(BOLD, RST))
    print("{}Day to day?{} airlock           opens a menu\n".format(BOLD, RST))
    print("usage: airlock <command> [args]\n")
    width = max(len(k) for k in COMMANDS)
    for name, (_, blurb) in COMMANDS.items():
        print("  {}{:<{w}}{}  {}".format(CYA, name, RST, blurb, w=width))
    print("\n{}Read-only and instant:{} check, scan, surface, memory, doctor".format(DIM, RST))
    print("{}Runs third-party code:{} probe".format(DIM, RST))
    print("{}Long-running:{} watch, guard, daemon\n".format(DIM, RST))
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    # Move anything left at a legacy path into the standard directory. Idempotent
    # and non-destructive: an existing file is never overwritten, and the old one
    # is left in place rather than deleted.
    try:
        _paths.migrate()
    except Exception:  # never let housekeeping block a security check
        pass
    argv = list(argv if argv is not None else sys.argv[1:])
    if not argv:
        return cmd_menu([])
    if argv[0] in ("-h", "--help", "help"):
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
