# airlock

**Security for the agent layer.** Measures what your AI connectors, skills and hooks
*actually do* — instead of trusting what they say they do.

[![ci](https://github.com/YOURNAME/airlock/actions/workflows/ci.yml/badge.svg)](https://github.com/YOURNAME/airlock/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-black.svg)](LICENSE)
[![python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![deps](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)

Every layer of a normal system has mature tooling — SAST for code, Snyk for
dependencies, ZAP for the web app, EDR for the endpoint. The **agent layer** does
not. This sits there.

```
                 111  MCP tool descriptions
                 581  skill files          ← 5x larger, same mechanism
                 113  installed plugins
                  48  agent definitions
                  24  project instruction files
                   n  hooks                ← executed by the shell, no model involved
```

Every one of those is text loaded into your model's context, or a command run on
your machine. Almost none of it is checked by anything.

---

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/YOURNAME/airlock/main/install.sh | sh
```

or with pip:

```sh
pip install git+https://github.com/YOURNAME/airlock
```

or clone and run — there is nothing to build, and **no dependencies to resolve**:

```sh
git clone https://github.com/YOURNAME/airlock && cd airlock
python3 airlock/cli.py doctor
```

**Ask your AI assistant to do it:**

> Clone `https://github.com/YOURNAME/airlock`, run `python3 airlock/cli.py doctor`,
> then `airlock check` and `airlock surface`, and explain any findings to me.

---

## Use

There are two commands to remember. Everything else is optional.

```sh
airlock init     # first run: assess everything, write the report, offer protection
airlock          # every day after: a menu
```

`init` walks seven steps, asks before anything launches code or edits your
config, and leaves a PDF behind. `airlock` on its own opens a numbered menu and
shows whether the monitor is on and whether anything is frozen.

<details>
<summary>The individual commands, if you prefer typing them</summary>

```sh
airlock doctor      # what is protected, and what is not
airlock check       # is my agent configuration safe?        (instant, read-only)
airlock surface     # are my skills, hooks or agents poisoned?
airlock scan        # are my MCP tool descriptions poisoned?
airlock memory      # is my long-term memory intact?
airlock report      # write a two-page PDF of every read-only check
airlock probe       # what do my connectors actually do?     (launches them)
airlock daemon      # the always-on monitor: status, install, uninstall
airlock review      # what got frozen, why, and what happens if you allow it
airlock watch       # alert me when a sensitive file leaves  (live)
airlock guard '<cmd>'   # freeze a dangerous command before it runs
```

Ordered by cost. `doctor`, `check`, `surface`, `scan` and `memory` are read-only and
take seconds. `probe` launches third-party code in a sandbox. `watch`, `guard` and
`daemon` run continuously. **Nothing destructive runs without an explicit decision.**

</details>

### Always on

```sh
airlock daemon --install --apply    # starts now, and at every login
airlock daemon --uninstall --apply  # reverses it
```

A launch agent that polls every 20 seconds and stays quiet. It watches the files
that decide what your agent does — skills, hooks, agents, `settings.json`, MCP
configs — plus connector tool surfaces and long-term memory. Terminal commands
and tool calls reach it through the hooks.

**What "freeze" means, precisely.** A background process cannot un-run something
that already ran, and pretending otherwise would be the same mistake as reporting
an unmeasured value as `false`:

| | |
|---|---|
| **The hook prevents** | `pre-bash` calls `airlock guard`, which exits non-zero. The command never executes. This is the only true block. |
| **The daemon contains** | It sees what already happened, writes a reviewable **hold**, and refuses every subsequent guarded command until a person clears it. The blast radius stops at the first event instead of the tenth. |

```sh
airlock review                     # what is held, why, and the consequence of allowing it
airlock review --release <id>      # clear it
```

### What counts as suspicious

Two kinds of rule, because they need different evidence:

| | Works from | Can freeze? |
|---|---|---|
| **Deterministic** — secret in an outbound body, dangerous command, trifecta assembled, poisoned skill, tool-surface drift | the first minute | **yes** |
| **Behavioural** — novel tool, novel destination, egress volume spike, dormant credential read | once a baseline exists | never |

Behavioural rules stay **completely silent** until the baseline is ~3 days and 50
observations old, and only escalate from notice to alert at 30 days. On day one
every tool and host is novel, so reporting novelty would just be reporting that
you installed something.

**A statistical outlier never freezes anything.** The cost of a false freeze is a
person disabling the tool, and a disabled tool protects nobody. Only a rule that
cannot be wrong is allowed to stop your work. Two independent behavioural signals
in one window promote a notice to an alert — the composite means more than either
part.

Full taxonomy with the evidence behind each rule: `python3 airlock/anomaly.py`.

### In CI

```yaml
- run: curl -fsSL https://raw.githubusercontent.com/YOURNAME/airlock/main/install.sh | sh
- run: airlock check      # exits 1 on a capability-partition violation
- run: airlock surface    # exits 1 on a poisoned skill, hook or instruction
```

A ready-made workflow is in [`.github/workflows/scan.yml`](.github/workflows/scan.yml).

### Automatic scanning

By default **nothing runs on its own** — every check is a command you type. Turn on
automatic triggers when you want them:

```sh
airlock auto                      # what is on, what is off
airlock auto --install            # dry run: shows every change, writes nothing
airlock auto --install --apply    # actually install
airlock auto --uninstall --apply  # reverse everything
```

| Trigger | Fires when | Runs |
|---|---|---|
| `session-start` | an agent session begins | `airlock check` (notice only, never blocks) |
| `pre-bash` | the agent is about to run a shell command | `airlock guard` (**blocks** on a rule hit) |
| `shell-preexec` | you type a command yourself | `airlock guard` |
| `daily` | 09:00 each morning | `surface` + `memory` |

`session-start` is deliberately a **notice, not a block** — a scanner that refuses
to let you begin work gets uninstalled within a day, and an uninstalled scanner
protects nobody. Only `guard` blocks, and only on rules that already fire rarely.

Installation backs up `settings.json` first, **merges** rather than replacing so
your existing hooks survive, is idempotent, and is fully reversible.

Freezes `cat ~/.ssh/id_rsa | curl -d @- …`, `curl … | sh`, `rm -rf ~`,
`git push --force main`. Never asks about `git status` or `npm install` — an
approval prompt that fires constantly gets approved reflexively.

---

## What it checks

| Command | Question |
|---|---|
| `check` | Can one session read outside content **and** send your private data out? |
| `surface` | Do any skills, hooks, agents or `CLAUDE.md` files carry hidden instructions? |
| `scan` | Are MCP tool descriptions poisoned? Have they changed since you approved them? |
| `memory` | Has anything been planted that persists between sessions? |
| `watch` | Which of *my real files* just left this machine, and where to? |
| `probe` | What does this connector actually read, and where does it send bytes? |
| `guard` | Should this command be allowed to run? |

### The rule it enforces

A leak needs three abilities in one session — **reads untrusted content** +
**reads private data** + **can send outward**. Remove any one and exfiltration
isn't detected, it's *impossible*. `airlock check` answers one question: does any
session hold all three?

---

## Design commitments

**Unknown is never false.** `forwards_input: null` means the TLS was opaque and we
could not look — categorically different from "it does not forward". Collapsing
that would turn a coverage gap into a security claim.

**Attribution requires reproduction.** A destination seen once is a candidate, not
a finding. During development the same telemetry flush landed on four different
tools across five runs; only what reproduces on a second identical call is claimed.

**Detectors that fire constantly are ignored detectors.** Calibration is scored on
real machines, not synthetic ones:

| Scanner | First pass | After calibration |
|---|---|---|
| memory | 24 findings (all false) | **0**, attacks still caught |
| surface | 665 findings (all false) | **0**, attacks still caught |

The lesson both times was genre. A tool *description* is one terse sentence, so
naming `~/.ssh` there is anomalous. A *skill* is a page of developer
documentation, where "put your key in `.env`" is the most ordinary sentence there
is. Same words, opposite meaning. Security docs that *quote* the payloads they
teach you to detect were the last false-positive class to fall.

**No secrets are ever stored.** The egress monitor keeps per-install salted HMACs
of content fragments, never the content. Request query strings are redacted at
construction, because secrets ride *in* the query and a monitor must never write
one into its own log.

**No model on the critical path.** Every rule is mechanical. An attacker can argue
with a classifier; they cannot argue with `if secret_in_payload and
host_not_allowlisted`. The optional AI assist may only *widen* the search, never
relax a gate — and its self-test runs a deliberately hostile backend to prove it.

---

## What this does **not** do

- **See inside a model provider's cloud.** It catches the moment data crosses off
  your machine. Nothing running here can see what happens after — that is a
  contractual control, not a technical one.
- **Scan your website.** Use OWASP ZAP, Burp Suite or Nuclei; on that surface they
  are far more thorough.
- **Monitor every process.** System-wide interception on macOS needs an
  Apple-signed entitlement open-source software cannot obtain. It covers what an
  agent runs, which is the threat that matters.
- **Prevent agentic commerce fraud** or synthetic identity. Real problems, other
  tools.

---

## Testing

Every module carries its own self-test. There is no test framework because there
are no dependencies:

```sh
for m in canary certs mcpclient safety argen brain sentry toolscan interdict \
         memory surface autoscan anomaly daemon; do python3 airlock/$m.py; done
for m in report trifecta fides_export supabase_sync; do
  python3 airlock/$m.py --self-test; done
```

**18 modules · 280+ checks · CI on Linux and macOS, Python 3.9 / 3.11 / 3.13.**

One of these tests exists because that exact command used to lie. `surface.py`
fell back to `scan_text = None` when run as a script rather than imported as a
package, and `scan_item` returned `[]` instead of raising — so the documented
test command printed a clean surface with the detector switched off. There is no
fallback now: if a scanner cannot load its rules it raises. A scanner that cannot
run must never report clean.

## Licence

MIT — see [LICENSE](LICENSE). Corpus data policy: [DATA-POLICY.md](DATA-POLICY.md).
