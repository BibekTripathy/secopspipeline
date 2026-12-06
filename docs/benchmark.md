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
- The dependency scanner, which is not implemented yet. It will add a
  network call per push unless the OSV response cache lands with it.
- Forwarding to upstream, which is a `git push` and costs what the
  developer's own push would have cost.
