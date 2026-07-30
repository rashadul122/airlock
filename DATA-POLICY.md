# Corpus data policy

The corpus is intended to be **published and pooled**, which makes what it stores
a legal question and not only a design one. This is the policy, and the reasoning.

## What the corpus stores

| Stored | Why it is safe to publish |
|---|---|
| Tool **names** (`read_file`, `searchPhotos`) | Functional identifiers, like API or function names. Names are not creative expression. |
| **Measured behaviour** (reads, writes, destinations, byte counts, boundary results) | Facts we observed. Our own measurements, our own expression. |
| `server_info` **name and version** (`"Endor Labs Tools", "v1.7.1069"`) | Factual identification of the thing measured. Nominative use of a product name; a trademark question, not a copyright one, and naming the subject of a measurement is the ordinary case. |
| The **launch command** (`npx -y @scope/pkg`) | A public package coordinate. |

## What the corpus deliberately does NOT store

**Tool descriptions.** These are prose written by the server author and are
copyrightable expression. A corpus of thousands of servers' descriptions would be
a compilation of other people's writing, republished.

They are also unnecessary: the entire premise of this project is that declared
text is not evidence. We measure behaviour precisely so we do not have to trust,
store, or republish what a server *says* about itself.

`review.py` retains truncated descriptions in `probes/review.json` because the
classifier needs them at analysis time. `probes/` is gitignored and is a local
working artifact. **Descriptions never enter `corpus/`.** Verify with:

```bash
grep -l description corpus/*.yaml    # must return nothing
```

## Third-party code

None is vendored. Probed servers are fetched at runtime by `npx` from public
registries, executed in a throwaway environment, and discarded. Nothing is
redistributed.

## Measuring software you did not write

The probe runs third-party servers to observe their behaviour. Two things keep
that ordinary rather than adversarial:

- **Only servers the operator already configured, or public packages anyone can
  `npx`.** No credentials are supplied, no authentication is attempted, and any
  server requiring an interactive login is excluded rather than pressured.
- **Findings are reported as measurements, not accusations.** Every claim carries
  its method, its evidence, and its coverage caveat. `attribution:
  single-observation-unconfirmed` exists so that a coincidence is never published
  as a vendor's behaviour — see the Azure telemetry case in the research series,
  where three runs each produced a confident attribution and disagreed with each
  other.

If a maintainer disputes a label, the label is reproducible by construction: the
probe method, arguments, and evidence are all recorded, so the disagreement is
resolvable by re-running it rather than by argument.

## Quotation in the research series

The accompanying documents quote published research and vendor advisories. Quotes
are kept short, attributed, and linked to the source; findings are paraphrased
rather than reproduced. Summaries are substantially shorter than and different
from their sources.

## Measuring competitors, and why neutrality is load-bearing

The corpus measures MCP servers, and some of them are built by security companies.
Several would be commercial competitors if this tool were sold. That is a
governance problem, not a detail, because the entire argument for why a pooled
corpus is worth building rests on neutrality: a corpus that labels competitors'
connectors has to be trusted to be useful, and a corpus produced by an interested
party is a competitive weapon wearing a lab coat.

This surfaced concretely. An earlier version carried a hardcoded exclusion:

```python
INTERACTIVE_AUTH = {"endor-cli-tools"}     # removed
```

It was added for a defensible reason — that server opened the operator's browser
to an OAuth page during probing — but it was wrong twice. As engineering it put a
**name** where a **behaviour** belongs, so any other server doing the same thing
passed straight through. And as policy it excluded one named security vendor by
hand while publishing measurements of another. Whatever the intent, that is
indefensible from the outside.

**The fix was to measure the behaviour instead.** UI shims now record every attempt
to open a window, clipboard, or dialog, and `ui_launch_attempts` is a published
corpus field. A server that grabs at the operator's UI on connect is a *finding*,
reported like any other — not a company that gets quietly skipped. The skip list
still exists so an operator can exclude something on their own machine, and it
**ships empty**.

### The standing rules

1. **No exclusions by name.** Nothing about a vendor's identity affects whether it
   is measured. The only shipped filters are behavioural or capability-based.
2. **Measurements, never verdicts.** The corpus publishes "sent 628 bytes to
   `pixabay.com`, reproduced." It does not publish grades, scores, rankings, or
   "secure / insecure." Grades are editorial and invite exactly the accusation
   this section exists to prevent.
3. **The method is public and the result is reproducible.** Any vendor can re-run
   the probe and get the same label, so a dispute is settled by reproduction
   rather than by argument or by press release.
4. **Disclose the conflict.** If the corpus is ever operated commercially, entries
   for servers built by companies in the operator's own market must carry that
   disclosure in the data, not in a footnote.
5. **Measure yourself on the same terms.** Any MCP server this project ships is
   probed and published like everything else.
6. **If it ever conflicts, the corpus wins.** Should the commercial side make
   neutral measurement impossible, the corpus goes to a neutral steward. CVE is
   not run by a scanner vendor, and that is not an accident.

### On dependency

For the avoidance of doubt: airlock has **no dependency on any security vendor's
product or service**. Probed servers are subjects, not components. Nothing is
linked, called, or required at runtime. The tool is stdlib-only Python; its only
external contact is the loopback proxy it runs itself and the packages a probed
server fetches for its own execution.

## Publishing the corpus, and credentials

The corpus is published to Postgres so enforcement engines can consume it. Two
commitments come with that:

**The published tables are read-only to the world.** RLS is on; `anon` and
`authenticated` may `select` and nothing else. There is no write path through the
public API, so a pooled corpus cannot be poisoned by its readers.

**The write credential does not belong on a developer machine.** Upserts need the
service-role key. This project's entire thesis is that an agent with filesystem
and environment access holds every secret in the environment — so shipping a tool
that asks you to put a service-role key next to your agents would contradict the
thing it measures. `supabase_sync.py --push` therefore:

- reads the key from the environment only, intended for a CI runner
- never writes it to disk, never logs it, never echoes it
- refuses to run and explains, rather than prompting for it
- offers a no-credential fallback that emits SQL for a human to paste

**NULL is load-bearing in the schema.** Measurement booleans are nullable and NULL
means *unknown*. A loader that coerced unknown to `false` would publish a coverage
gap as a security claim, so the sync self-test asserts the invariant survives both
SQL rendering and JSON serialisation.

## Licence

The tool is MIT (see `LICENSE`). The corpus data is factual measurement and is
offered under the same terms; facts are not copyrightable, and the intent is that
enforcement engines — FIDES, ChainCaps, and others — can consume it freely.
