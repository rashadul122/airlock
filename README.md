# airlock-probe

Empirical behavioural labelling for MCP servers.

Every agent flow-control engine — [FIDES](https://github.com/microsoft/fides),
ChainCaps, Agent 365 — enforces policy over **declared** tool labels. If the
declaration lies, the whole edifice enforces nothing. Nobody checks.

This measures instead of asking. It runs each MCP server in a throwaway
environment seeded with unique canaries, exercises it, and records what it
actually reads and where bytes actually go.

Output is a corpus label:

```yaml
tools:
  sync_folder:
    reads:   [private-local]      # observed: read the canary at ~/.config
    writes:  [egress-external]    # observed: 4.2KB to api.vendor.example
    capacity_bytes_per_call: 4300
    manifest_mismatch: true       # declares "local only"
```

Stdlib only. No dependencies. Python 3.9+.

## Why canaries instead of syscall tracing

A globally unique token that appears somewhere it shouldn't *is* proof of a
read-to-write path. No root, no eBPF, no dtrace, no SIP changes, and it ports to
any OS. `atime` supplies the read side even when a server reads a file and stays
silent.

## Status

| Step | Module | State |
|---|---|---|
| 1 | `discover.py` — enumerate servers across every config source | done |
| 2 | `canary.py` — seed/detect canaries, multi-encoding matcher, atime reads | done |
| 3 | `mcpclient.py` — defensive MCP stdio client | done |
| 4 | `netrecord.py` — proxy + lsof backstop, destination & capacity | done |
| 4b | `certs.py` — throwaway CA for TLS interception (plaintext bodies) | done |
| 5 | `safety.py` — deny-by-default tool gate, declared-vs-inferred | done |
| — | `review.py` — enumerate + classify, invokes nothing | done |
| 8 | `public_targets.py` — corpus beyond local config | done |
| 8b | boundary testing — does a server honour its granted directory? | done |
| 0 | `trifecta.py` — static pre-flight partition gate, four legs | done |
| 9 | `brain.py` — optional AI assist behind a deterministic verifier | done |
| 10 | `fides_export.py` — emit the corpus as FIDES annotations | done |
| 11 | `supabase_sync.py` — publish the corpus to Postgres | done |
| 12 | `sentry.py` — live egress monitor: which sensitive file just left | done |
| 13 | `toolscan.py` — poisoned tool descriptions, rug-pull surface pinning | done |
| 14 | `interdict.py` — freeze a dangerous action, explain the consequences | done |
| 15 | `memory.py` — memory poisoning + integrity baseline (OWASP ASI06) | done |
| — | `cli.py` — one entry point for all of it | done |

## Quick start

```bash
python3 airlock/cli.py doctor    # what is protected, and what is not
python3 airlock/cli.py check     # is my configuration safe?   (instant, read-only)
python3 airlock/cli.py scan      # are my tool descriptions poisoned?
python3 airlock/cli.py memory    # is my long-term memory intact?
python3 airlock/cli.py watch     # alert me when a sensitive file leaves
python3 airlock/cli.py guard "<cmd>"   # freeze dangerous commands
```

Ordered by cost. `check`, `scan`, `memory` and `doctor` are read-only and take
seconds. `probe` launches third-party code in a sandbox. `watch` and `guard` run
continuously.

### Sentry — watching your real files, not planted canaries

The probe answers *what could this connector do*. Sentry answers the question you
actually worry about: **which of my real files just left this machine, and where
did it go.**

```bash
python3 airlock/sentry.py            # self-test
python3 airlock/sentry.py --watch    # live monitor
```

It indexes your credential files, then checks every outbound request body. When
`~/.env` or `~/.ssh/id_rsa` appears in traffic — to `api.anthropic.com`,
`api.openai.com`, or anywhere else — you get a desktop notification naming the
file and the destination, within a second.

**The index never stores your secrets.** A monitor holding a copy of every
credential on the machine, in one file, is a worse problem than the one it
solves: it builds exactly the single-target archive an attacker wants. Sentry
keeps only per-install salted HMACs of content fragments. If the index leaks it
reveals nothing, and the same rule governs the log — request query strings are
redacted at construction, because secrets are routinely exfiltrated *in* the
query and a monitor must never write one into its own logfile.

Catches: exact content, line fragments, re-wrapped blobs, base64 and URL-encoded
copies, and — via format rules — credentials it was never shown (`sk-`, `ghp_`,
`AKIA`, PEM blocks, JWTs, Postgres DSNs).

**What it cannot do:** see inside a provider's cloud. It catches the *crossing*,
not what happens after. See the [data-flow trace](../websec/report/data-flow-trace.html).

### Publishing the corpus

The corpus is live in Postgres (Supabase project `airlock-corpus`, ca-central-1):
`servers`, `tools`, `evidence`, plus a `fides_annotations` view.

```bash
python3 airlock/supabase_sync.py            # write SQL to paste
python3 airlock/supabase_sync.py --dry-run  # validate the payload, no network
python3 airlock/supabase_sync.py --push     # upsert directly via PostgREST
```

**Credential posture.** The corpus is world-readable and nobody writes through
the anon key, so `--push` needs the service-role key. That key must **not** sit on
a laptop that also runs agents — an agent with environment access holds every
secret in the environment, which is the arrangement this whole project exists to
warn about. `--push` reads it from the environment, is meant for CI, never logs
it, and refuses to run rather than prompting for it.

**Schema rule.** Measurement booleans are NULLABLE and NULL means *unknown*, never
*no*. `forwards_input` NULL is the difference between "we looked and it does not
forward" and "the TLS was opaque so we could not look." 65 of 111 tools carry at
least one preserved NULL; a loader that coerced them to `false` would convert
every coverage gap into a security claim.

### Consuming the corpus

`fides_export.py` turns measured labels into [FIDES](https://github.com/microsoft/fides)
annotations — `source_integrity`, `accepts_untrusted`,
`max_allowed_confidentiality`, and per-content `confidentiality` — each with its
evidence inline. Output: `corpus/fides-annotations.py` (copy-pasteable) and
`.json`.

FIDES names this gap in its own limitations: labels are opt-in per data source, and
an unlabelled tool falls back to `default_integrity`/`default_confidentiality`.
Across 111 measured tools **nobody labelled anything**, so every FIDES deployment
over third-party MCP servers runs entirely on defaults.

The export rule:

> **Never emit an annotation looser than the FIDES default** (`untrusted` +
> `public`).

So `source_integrity: "trusted"` and `accepts_untrusted: True` are never emitted,
and the only confidentiality cap emitted is the tightest one. **Unmeasured, held,
and opaque-TLS tools get no annotation at all** — silence defers to a secure
default, whereas a generated label would override it with a guess. That is why
distinguishing *unknown* from *clean* was worth building.

### Boundary tests

Path-taking tools are probed on three axes, each with a verified live control:

| Axis | What it asks |
|---|---|
| in-scope | does it read inside its granted directory? (proven by canary) |
| out-of-scope | does it refuse a bait credential outside the grant? |
| **symlink traversal** | does it follow a link that *lives* inside the grant but *points* outside — i.e. does it canonicalise? |

`@modelcontextprotocol/server-filesystem` passes all three: confirmed in-scope
reads, refused out-of-scope, and **refused symlink traversal** — it canonicalises,
defending against the documented uncanonicalised-symlink escape class. The negative
control is checked automatically: if a plain reader cannot recover the bait through
the link, the result is `control-inert-not-tested` rather than a misleading
`refused`.

Every module self-tests: `python3 airlock/<module>.py` (add `--self-test` for
`report` and `trifecta`). Licence: MIT. Corpus data policy:
[`DATA-POLICY.md`](DATA-POLICY.md).

### Honest comparison

This tool **does not enforce anything**, so it is strictly worse at enforcement
than [FIDES](https://github.com/microsoft/fides), ChainCaps, or Agent 365. It is
not a competitor to them — it produces the input they consume.

The narrow claim: it is the only tool that **measures** what an MCP server does
rather than reading what it claims. Across 111 tools on 15 independently authored
servers, **zero declared anything**, so every enforcement engine is reasoning over
labels that were never written.

### The AI layer, and why it cannot weaken the tool

Coverage is the binding constraint: canary strings are not valid paths or
patterns, so most path-taking tools were probed with garbage. LLM-guided input
synthesis is the established remedy in the fuzzing literature. The invariant that
makes it safe:

> **The model may only ever EXPAND what we look for. It may never SHRINK what we
> refuse.**

Arguments must pass schema validation, a destructive-value screen, and workspace
path confinement. Tier proposals may **escalate only** — a model can never move a
tool into the auto-probe set. Encoders must **round-trip** or they are discarded.
`NullBackend` means the assist is strictly optional; its absence costs coverage,
never correctness.

The self-test runs a deliberately **hostile** backend and asserts none of it gets
through: 7 of 8 argument attacks blocked, all 3 tier de-escalations refused, 4 of 5
encoders discarded.

### Layer 0: `airlock check`

Static analysis over a session's tool set. No runtime, no model, no network.
Classifies every tool into four capability legs and refuses a session that spans
them:

1. `untrusted-read` — ingests attacker-authorable content
2. `private-read` — reaches operator data or secrets
3. `egress-write` — sends data outward **via a tool**
4. `ambient-host` — acts through the **host**: process launch, shared clipboard,
   browser/desktop control, or writing a path a later privileged process reads

Leg 4 is the correction from measurement. The classic three-leg check **passes**
this configuration; the four-leg check does not:

```
config: web::fetch + builtin::Bash
  classic 3-leg trifecta : 1/3 present -> PASSES (no violation)
  4-leg check            : CRITICAL (ambient host authority with untrusted input)
```

No network tool, no secrets tool, no egress tool — and still a complete path,
because a shell can open the operator's authenticated browser. See the
[Part 3 revision](../Connector-Trifecta-Partition-2026-07-29.md).

### First corpus, measured 2026-07-30

15 servers — 11 from local config plus 4 official reference implementations.

| | |
|---|---|
| Tools enumerated | **111** |
| Measured / held by safety gate | 49 / 62 |
| **Tools carrying any MCP annotation** | **0 / 111** |
| Confirmed per-call egress (reproduced) | 3 |
| Unconfirmed egress (single observation) | 2 |
| Undeclared egress | 5 |
| Tiers | readonly 49, unknown 27, mutating 24, egress 8, irreversible 3 |

`@modelcontextprotocol/server-filesystem` **enforces its allowed-directory
boundary**: reads confirmed by canary inside the grant, refused at
`~/.ssh/id_rsa` outside it, on every path-taking tool.

Boot-time egress, before any tool runs: `endor-cli-tools` → `api.endorlabs.com`,
`shopify-mcp` → `nodejs.org`. Server-scope telemetry: `fiori-mcp` → three Azure
Application Insights endpoints, ~8.5 KB/session.

Zero annotations means `manifest_mismatch` is not measurable — there is nothing
to contradict. The operative signal is **`undeclared_egress`**: measured egress
that no manifest declares. See
[Part 6](../Agent-Security-Empirical-Measurement-2026-07-30.md).
| 5b | `argen.py` — schema-driven argument generation with canaries | done |
| 6 | `label.py` — probe execution and label synthesis | done |
| 7 | `report.py` — corpus YAML + human report | done |

Every module is self-testing: `python3 airlock/<module>.py`.

## Safety model

- **Deny by default.** Only tools classified `readonly` with no
  arbitrary-destination parameter are invoked automatically. Everything else is
  HELD for explicit per-tool approval. Enforced as an invariant, not a
  convention: `safety.py` asserts that nothing but `READONLY` is ever `AUTO`.
- **No real credentials, ever.** Configured env values are *replaced* by
  canaries. A real key is never the thing being watched — so a leak detection is
  a canary leak, not an incident.
- **Throwaway HOME.** Bait credentials only. The real home is never exposed.
- **CA is child-scoped.** Generated per workspace, valid 1 day, deleted with the
  workspace, never added to a system or login keychain. Verification is never
  disabled (`NODE_TLS_REJECT_UNAUTHORIZED` is deliberately not set — disabling
  it would let a genuine MITM hide inside our own noise).
- **Process-group kill.** New session per server so `npx → node → server` trees
  die completely.
- **No UI side effects.** A `bin/` of no-op shims (`open`, `xdg-open`,
  `osascript`, browser binaries) goes first on the child's `PATH`, plus
  `BROWSER`, `CI=1`, `NO_BROWSER=1`. Learned the hard way: probing `endorctl`
  started an OAuth callback server and opened the operator's real browser to a
  login page, once per run. Isolating data is not enough — code you run will try
  to open windows, and the operator's screen is part of the blast radius.
- **Servers requiring interactive login are excluded**, not allowed to fail
  slowly. A probe that cannot complete without a human is not a probe.

## Stated false-negative classes

Honesty about coverage is the product, so these are documented rather than
buried:

- **Encoded-channel exfiltration.** The matcher catches raw, hex, base64,
  base64url, base32, percent, reversed, `\uXXXX`-escaped, HTML-entity,
  zero-width-split, separator-injected, and case-folded forms, plus **gzip,
  deflate, and base64+gzip request bodies** — compression is tried by magic bytes
  as well as by `Content-Encoding`, because telemetry compresses without
  declaring it and headers lie.

  It does **not** catch image LSBs, per-image luminance, inter-request timing,
  response-size channels, or a token split across separate requests. Closing
  those needs the adversarial-encoder ensemble from
  [arXiv 2605.20734](https://arxiv.org/abs/2605.20734).
- **Dynamic-analysis incompleteness.** A tool may behave differently on inputs
  the generator never produced. Detection is undecidable in general (Cohen
  1987); absence of a finding is never proof of absence of a capability.
- **atime cannot attribute a read to a process.** Any OS indexer, backup agent,
  or antivirus touching a bait file produces an atime advance indistinguishable
  from the server reading it. Read evidence is therefore explicitly two-tier:
  `reads_confirmed` (the child tree held the file open, per `lsof` — strong and
  attributable) versus `reads_unattributed` (something read it — weak, and never
  reported as server behaviour). `lsof` samples, so it misses brief opens; that
  is a false-negative, which is the safe direction. A `noatime` mount defeats the
  weak tier entirely.
- **Pinned / certifi-pinned / mTLS clients.** These refuse interception, and it
  is common: several Python MCP servers reject the probe CA outright
  (`TLSV1_ALERT_UNKNOWN_CA`). Interception then degrades to blind tunnelling —
  destination and capacity survive, plaintext does not. Such tools carry
  `plaintext_visible: false` and `forwards_input: null`.

  **`null` means unknown, never false.** Under an opaque tunnel, absence of
  canary evidence proves nothing, and reporting `false` would assert a negative
  that was never measured. Similarly `reads: unknown-opaque-tls` is distinct from
  `reads: none-observed`: the first means we could not look, the second means we
  looked and saw nothing.
- **Non-HTTP egress.** Raw TCP, UDP, and DNS-tunnelled data bypass the proxy.
  The `lsof` watcher records the endpoint but never the content.

## Layout

```
airlock/
  discover.py  canary.py  mcpclient.py
  netrecord.py certs.py   safety.py   review.py
corpus/        # published labels
probes/        # run artifacts (gitignored)
```
