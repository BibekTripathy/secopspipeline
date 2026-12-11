# Scan cost

The honest question about anything that sits in the push path is how much
it slows a push down. This is the answer, measured rather than estimated.

Reproduce with `make bench`. Numbers below: AMD Ryzen 7 7435HS (16
threads), Go 1.27, linux/amd64, `scan.workers: 4`, secrets + signature
scanners, verification disabled.

Re-checked for v0.2.0 rather than re-measured. On a 4-core cloud VM, v0.2.0
and the commit these numbers come from were benchmarked alternately, nine
runs each. Whole-push scan times were within noise: 200 files 10% faster,
500 files 1% slower. Secrets `ScanContent` was about 5% slower, 58 against
61 MB/s, from the bookkeeping that credential verification needs. Its
ranges overlapped too.

## What a push costs

`BenchmarkScan` measures the stage the gateway adds: describing the push
(new commits and changed files) and running every scanner plugin over it.
Network transfer and git's own packfile handling are excluded, because
they happen with or without the gateway.

| Push shape | Scan time | Throughput |
|---|---:|---:|
| 1 file, 4 KB | 6.8 ms | 0.6 MB/s |
| 10 files, 4 KB | 8.2 ms | 5.0 MB/s |
| 50 files, 8 KB | 16.9 ms | 24.4 MB/s |
| 200 files, 8 KB | 45.7 ms | 36.1 MB/s |
| 500 files, 16 KB | 176 ms | 46.6 MB/s |
| 50 files, 256 KB | 231 ms | 56.9 MB/s |

A typical push — a handful of files — costs single-digit milliseconds. A
500-file refactor costs under a fifth of a second. Both are far below the
round trip the push already pays.

Throughput looks poor on small pushes because a fixed cost dominates them,
not because scanning is slow. That fixed cost is the next table.

## Where the time goes

| Stage | Cost |
|---|---|
| `describe` (git `rev-list` x2 + `diff-tree`) | ~5.5 ms, flat |
| secrets `ScanContent` | 64 MB/s |

`describe` is three `git` process spawns (commits, net diff, and the full
list of pushed blobs) and does not vary with push size, so it sets the
floor: no push is scanned in under about 5.5 ms. Everything
above that floor scales with content, at roughly 64 MB/s per core.

## The optimisation this benchmark paid for

The first run of these benchmarks was much worse, and both problems were
invisible to the unit tests:

| | Before | After | |
|---|---:|---:|---|
| 200 files, 8 KB | 966 ms | 46 ms | **21×** |
| 500 files, 16 KB | 3,087 ms | 176 ms | **18×** |
| secrets `ScanContent` | 6.4 MB/s | 64 MB/s | **10×** |

**Two `git` process spawns per changed file.** The secrets scanner called
`cat-file -s` then `cat-file blob` for every file. On a 200-file push that
is 400 process spawns, and it dominated everything the scanners actually
did. Replaced by one long-lived `git cat-file --batch` per push
(`gitutil.BlobReader`), shared by every plugin through `Target.ReadFile`.

**Ten regexes against every line.** Almost no line of almost any file can
contain a credential, but each one paid for ten pattern passes, several of
them case-insensitive. Each rule now carries a set of required lowercase
literals (`akia`, `ghp_`, `private key`, …) checked with `bytes.Contains`
against a reused lowercase buffer, so the common case costs one scan of
the line and no allocation. (That is the prefilter as it was when these
numbers were taken. It has since been replaced by a single Aho-Corasick
automaton; see [the prefilter section](#prefilter-one-automaton-instead-of-a-literal-search-per-rule).)

The prefilter is the riskier of the two changes: a wrong literal makes a
rule silently stop firing, which is the worst failure a secret scanner
has. `TestPrefiltersDoNotHideMatches` checks every rule's pattern against
its own prefilter over a sample set, `TestEveryRuleHasAPrefilter` stops a
new rule from quietly skipping one, and the
[detection corpus](detection-report.md) confirms the end-to-end rate is
unchanged at 100% with 0 false positives.

## Prefilter: one automaton instead of a literal search per rule

The per-rule `bytes.Contains` check above was replaced by one Aho-Corasick
automaton ([`github.com/coregx/ahocorasick`](https://github.com/coregx/ahocorasick)
v0.3.1) built over every rule's literals. One pass over the lowercased line
reports which literals are present, and so which rules may match. The old
check survives as `Rule.mayMatch`, the oracle the tests compare the
automaton against.

**Setup.** Intel Xeon @ 2.10 GHz, 4 cores (`nproc` = 4, `GOMAXPROCS`
unset so 4), Go 1.27.4, linux/amd64, nothing else running. "Before" is
`72419fc`, "after" is `c314361` (the prefilter change is `01f9e98`; the
commit on top of it is an unrelated demo log-order fix). The push suite
(`make bench`) was run 10 times at each commit, alternating which went
first each round so drift hits both equally, then compared with
`benchstat`. The micro-benchmark compares the two implementations inside
one binary, `-count=10`. Every `±` below is benchstat's variation across
those 10 runs; a delta is reported only when benchstat's p-value is
below 0.05, otherwise it is "~", meaning no measurable change.

### Prefilter alone

`BenchmarkPrefilter` (`internal/scanner/secrets/prefilter_bench_test.go`)
times only the question "which rules can match this line", over fixed
line sets, with the lowercasing outside the timed loop. `naive` is the old
loop over `DefaultRules` calling `mayMatch`; `automaton` is
`defaultPrefilter.candidates`. Times are per pass over the whole line set.
Compare the two with `benchstat -col /impl`.

| Line set | Naive | Automaton | Delta | p |
|---|---:|---:|---:|---|
| `source` (~50 Go/YAML/JS lines, no credentials) | 20.2 µs ± 9% | 4.74 µs ± 4% | **-76.5%** | 0.000 |
| `nomatch` (12 lines with no literal) | 5.13 µs ± 6% | 0.88 µs ± 14% | **-82.9%** | 0.000 |
| `hits` (8 lines with 2-4 literals each) | 5.28 µs ± 11% | 2.48 µs ± 7% | **-53.0%** | 0.000 |
| `long` (one 4 KB minified line) | 17.8 µs ± 7% | 10.2 µs ± 4% | **-42.6%** | 0.000 |
| `nonascii` (UTF-8 heavy lines) | 3.22 µs ± 13% | 1.28 µs ± 4% | **-60.3%** | 0.000 |
| geomean | 7.93 µs | 2.67 µs | **-66.4%** | |

Throughput on the same sets goes from roughly 90-220 MiB/s to 220-540
MiB/s. The automaton is not allocation-free: it allocates on lines where
it finds literals (13 allocations per pass over `source`, 21 over `hits`,
none over `nomatch`), where the naive loop never allocated.

### Whole pushes

| Benchmark | Before | After | Delta | p |
|---|---:|---:|---:|---|
| `Scan` 1 file, 4 KB | 8.17 ms ± 6% | 8.05 ms ± 7% | ~ | 0.28 |
| `Scan` 10 files, 4 KB | 10.5 ms ± 7% | 9.32 ms ± 8% | **-11.3%** | 0.005 |
| `Scan` 50 files, 8 KB | 25.5 ms ± 16% | 18.7 ms ± 12% | **-26.5%** | 0.000 |
| `Scan` 200 files, 8 KB | 77.8 ms ± 14% | 47.0 ms ± 9% | **-39.6%** | 0.000 |
| `Scan` 500 files, 16 KB | 279 ms ± 5% | 142 ms ± 9% | **-49.2%** | 0.000 |
| `Scan` 50 files, 256 KB | 317 ms ± 11% | 139 ms ± 8% | **-56.3%** | 0.000 |
| `Describe` (all six shapes) | 6.1-7.4 ms | 6.0-7.5 ms | ~ | 0.25-0.85 |
| `ScanWorkers` 1 / 2 / 4 / 8 workers | 61.5-64.6 ms | 35.8-36.4 ms | **-41.8 / -40.5 / -41.4 / -44.6%** | 0.000 |
| secrets `ScanContent` (64 KB) | 1.30 ms ± 7% (48.0 MiB/s) | 0.46 ms ± 13% (135 MiB/s) | **-64.4%** | 0.000 |

Memory per operation is unchanged (B/op and allocs/op within 0.1% on every
benchmark).

### Reading the numbers

The prefilter itself is clearly faster, 43-83% less time per line set, and
that carries through: on this corpus `ScanContent` is about 2.8x faster
and a 500-file push takes half the time. The gain is **not** small here,
because on source-like text almost no line contains a literal, so almost no
regex runs. A CPU profile of `BenchmarkSecretsScanContent` after the change
shows no meaningful `regexp` time; it is spent in the automaton itself
(about a third), the per-line loop (15%), the base64-run scan
(`matcher.encoded`, 12%), lowercasing (8%) and line splitting and string
conversion (about 12%).

What that means for the limits of this result:

- The benchmark corpus is synthetic source-like text. Real code that
  mentions `token`, `auth` or `secret` on many lines (the generic-assignment
  rule has eleven literals, all common words) sends more lines to the
  regexes, and the gain shrinks toward the `hits` row of the
  micro-benchmark, about half the prefilter time. Regex time on candidate
  lines is exactly what this change does not touch.
- Small pushes do not benefit. A 1-file push is ~8 ms, of which `describe`
  (three `git` spawns) is ~6 ms, flat and unchanged: no measurable change
  at one file, about 11% at ten.
- The per-line cost is now dominated by things other than the "does this
  rule apply" check, so the next gain, if one is needed, is not in the
  prefilter.
- It does not change what is detected. The tests compare the automaton to
  the old `mayMatch` for every rule, and the detection corpus is unchanged.
- It does not reduce memory or allocations per push.

## Cost of reporting skips and decoding base64

Skip findings, commit-message scanning and base64 decoding were measured
against the previous commit on one machine (Intel Xeon 2.3 GHz, 4 threads,
`-count=3`, run alternately to cancel drift). The absolute figures differ from
the tables above because the hardware does; the comparison is what matters.

| Benchmark | Before | After |
|---|---:|---:|
| secrets `ScanContent` (64 KB source-like file) | 58-68 MB/s | 59-63 MB/s |
| `Scan`, 200 files x 8 KB | 56-62 ms | 58-75 ms |
| `Scan`, 50 files x 256 KB | 234-291 ms | 239-294 ms |

Run to run noise on this machine is about 10%, and the two ranges overlap, so
no regression is claimed and the baseline tables are unchanged. The extra
work is one pass over each line to find base64-alphabet runs, plus
decode-and-check only for runs of 24+ characters.

## Nine more secrets rules

Nine rules were added to the secrets scanner: Azure Storage keys, npm, PyPI,
Vault, Twilio API keys and auth tokens, SendGrid, and Slack and Discord
webhooks. This is what they cost. Machine: Intel Xeon @ 2.10 GHz, 4 cores,
Go 1.27.4, linux/amd64, nothing else running. "Before" is 07190b0 (no new
rules), "after" is 11a1986 (the nine rules). Test binaries for both were
built once and run alternately, 6 rounds of the whole `make bench` suite.
Each cell is the median of 6. Delta is the change in medians, and is given
only when a Mann-Whitney U test gives p < 0.05; otherwise it is "~".

| Benchmark | Before | After | Delta | p |
|---|---:|---:|---:|---|
| `Scan` 1 file, 4 KB | 7.46 ms | 7.58 ms | ~ | 0.575 |
| `Scan` 10 files, 4 KB | 8.59 ms | 8.47 ms | ~ | 0.810 |
| `Scan` 50 files, 8 KB | 17.1 ms | 17.1 ms | ~ | 0.689 |
| `Scan` 200 files, 8 KB | 45.0 ms | 46.6 ms | ~ | 0.128 |
| `Scan` 500 files, 16 KB | 148 ms | 160 ms | ~ | 0.173 |
| `Scan` 50 files, 256 KB | 170 ms | 176 ms | ~ | 0.128 |
| `ScanWorkers` 1 worker | 35.9 ms | 37.8 ms | ~ | 0.066 |
| `ScanWorkers` 2 workers | 36.1 ms | 38.1 ms | ~ | 0.230 |
| `ScanWorkers` 4 workers | 36.2 ms | 39.7 ms | **+9.6%** | 0.020 |
| `ScanWorkers` 8 workers | 35.0 ms | 38.4 ms | ~ | 0.066 |
| secrets `ScanContent` (64 KB source-like) | 0.636 ms | 0.711 ms | **+11.7%** | 0.005 |
| secrets `ScanContent`, this repo's Markdown (prose, not committed) | 7.91 ms | 8.56 ms | **+8.2%** | 0.005 |

The prose row is a benchmark added only for this measurement and not
committed. It scans this repository's Markdown, about 300 KB, where words
like "task" and "disk" contain the "sk" literal of the twilio-api-key rule.
The committed fixture's source-like text never contains "sk".

Six rounds cannot separate a 5% change on the larger pushes from this
machine's spread, so the 200- and 500-file pushes and the two `ScanContent`
rows were also measured in 10 more alternating rounds. Pooled (n = 16 each):

| Benchmark | Before | After | Delta | p |
|---|---:|---:|---:|---|
| `Scan` 200 files, 8 KB | 45.3 ms | 45.7 ms | ~ | 0.158 |
| `Scan` 500 files, 16 KB | 145 ms | 158 ms | **+9.1%** | 0.018 |
| secrets `ScanContent` (64 KB source-like) | 0.636 ms | 0.670 ms | **+5.4%** | 0.003 |
| secrets `ScanContent`, prose (not committed) | 7.91 ms | 8.48 ms | **+7.3%** | 0.001 |

### The twilio-api-key rule

The `twilio-api-key` rule matches an `SK` prefix with no other anchor. The
bar set before measuring: if it costs the 200- or 500-file push more than
about 5%, also require "twilio" on the line. To check, 8 rules were compared with 9
rules over 20 alternating rounds (n = 20). `Scan` 200 files: +0.8% (p =
0.310, not significant). `Scan` 500 files: +2.5% (p = 0.140, not
significant). Secrets `ScanContent`: +6.1% (p = 0.001) on source-like text
and +6.4% (p = 0.001) on prose.

It does not cost the pushes more than 5%, so the rule stays prefix-only. That
way it still catches an SK key that has no "twilio" on its line. Its
prefilter literal is "sk", because the prefilter matches literals against the
ASCII-lowercased line and cannot hold a case-sensitive "SK". That is why
prose, which is full of "sk", pays more than a push of code does.

### Reading the numbers

On whole pushes the nine rules cost nothing measurable up to 200 files, and
about 9% at 500 files x 16 KB, where scanning, not git, dominates. The
scanner alone is about 5% slower per byte on source-like text and about 7% on
prose.

Limits. This machine's run-to-run spread on the 500-file push is large
(133-176 ms before), so single runs mean little; the pooled table is the
better guide. Two binaries built separately can also differ by a few percent
from code layout alone, which may be part of the `ScanContent` difference on
source-like text, since that text contains no "sk". The README's cost table
uses the "after" column of the first table above.

## Parallelism

`BenchmarkScanWorkers` shows almost no difference between 1 and 8 workers.
That is expected and not a defect: the pool parallelises across *plugins*,
and only two are registered. It will matter once SAST and IaC scanning
land, since those are far more expensive than regex matching. Per-file
parallelism within a single scanner is a separate change, and the numbers
above do not yet justify it.

## What is not measured

- Credential verification, which is off by default and is dominated by
  network round trips to the provider rather than by local work.
- The dependency scanner, which is dominated by the OSV network call. It is
  off by default and its answers are cached.
- Forwarding to upstream, which is a `git push` and costs what the
  developer's own push would have cost.
