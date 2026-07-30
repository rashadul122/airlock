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
