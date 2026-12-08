# Performance and Engine Primitives

`pcre-go` is written in safe, pure Go (no CGo, no `unsafe`, no assembly) and achieves zero steady-state heap allocations across its core matching, iteration, DFA, and dictionary-stepping paths. This guide explains how to pick the right execution primitive for your workload.

## Choosing an Execution Primitive

| Workload | Recommended API | Why |
| :--- | :--- | :--- |
| Ad-hoc or concurrent single calls | `Pattern.Matches`, `Pattern.Find`, `Pattern.All` | Immutable `*Pattern` with pooled scratch; zero allocations in steady state. |
| High-frequency worker-local loops (columnar scans, log pipelines) | `Pattern.NewMatcher(epol, cfg)` | Validates policy and config once, owns dedicated scratch buffers, avoids `sync.Pool` traffic. |
| Untrusted patterns or subjects (ReDoS protection) | `MatchConfig{LinearFallback: true}` (with bounded `ExecPolicy`) | Runs the fast prefiltered VM first, then transparently falls back to Thompson DFA on backtracking blowup while preserving exact Perl spans and captures. |
| Search index / storage engine granule pruning | `Pattern.StudyInfo()` | Exposes conservative literal prefixes, substrings, ASCII-folded runs, and `RequiredAnyOf` alternations (zero false negatives). |
| Sorted term dictionaries (FST, SSTable, B-tree) | `Pattern.CompileAnchoredByteDFA(maxStates)` + `SeekGE` | Compiles pure regular full-term patterns to a byte/UTF-8 DFA that skips entire non-matching lexicographic subtrees. |
| Streaming multi-chunk matching or all match lengths at earliest offset | `Pattern.DFAMatch` / `DFAPartialMatch` + `DFAWorkspace` | Breadth-first active-state DFA with `Restart: true` across arbitrary buffer boundaries. |

## 1. Per-Worker Zero-Allocation `Matcher`

When matching thousands or millions of rows per worker goroutine, construct one `*Matcher` per worker via `Pattern.NewMatcher`:

```go
m, err := pat.NewMatcher(epol, pcre.MatchConfig{
	NoUTFCheck:     true, // when rows are already validated UTF-8
	LinearFallback: true, // guard against backtracking blowups
})
if err != nil {
	return err
}

for _, row := range batch {
	ok, err := m.MatchesBytes(ctx, row)
	if err != nil {
		return err
	}
	if ok {
		// handle hit
	}
}
```

- `Matcher` validates the `*Pattern`, `ExecPolicy`, `StartOffset`, and `OffsetLimit` once at creation and retains its own VM and fallback-DFA scratch storage.
- Each call resets per-call resource accounting cleanly against `epol`.
- A `*Matcher` is **not** safe for concurrent or reentrant use (create one per goroutine).

## 2. Hybrid Linear-Time Fallback (`LinearFallback`)

Backtracking engines can hit exponential time on pathological patterns such as `(a+)+b` or `([a-zA-Z]+)*!` over adversarial non-matching inputs. Setting `MatchConfig{LinearFallback: true}` gives you the speed of the prefiltered VM on normal inputs and linear-time safety on pathological ones:

- Execution starts in the prefiltered backtracking VM.
- If the VM hits its internal step threshold on an eligible pattern (standard atomic lookarounds are supported; patterns using backreferences, subroutines, non-atomic lookarounds, scan-substring assertions, callouts, script runs, `\C`, `\K`, `MatchInvalidUTF`, capture/recursion conditionals, multi-branch/lazy atomic groups, or unsupported control verbs stay in the VM), it transparently switches to a breadth-first Thompson DFA under the caller's remaining `ExecPolicy` budget.
- Exact PCRE2 leftmost-first match spans, capture groups, `\G`, and `NotEmptyAtStart` semantics are preserved.
- Pair `LinearFallback: true` with a bounded `ExecPolicy` so patterns outside the linear-fallback subset (for example, those using backreferences or recursion) remain safely bounded.

## 3. Index Pushdown with `Pattern.StudyInfo()`

Storage engines and full-text indexes can ask a compiled `*Pattern` for conservative byte predicates before scanning raw documents:

```go
info := pat.StudyInfo()
if info.Studied {
	// Every match starts with at least info.MinMatchLen bytes.
	// If info.IsAnchored is true, LiteralPrefix / ASCIIFoldedPrefix constrain subject[0:].
	// LiteralSubstr / ASCIIFoldedSubstr give the longest required substring and its offset bounds.
	// RequiredAnyOf lists 2..16 branches where every match contains at least one branch.
}
```

Every populated field in `StudyInfo` is **sound (zero false negatives)**:
- In `UTF` mode without `CaselessRestrict`, ASCII-folded runs automatically exclude characters with non-ASCII Unicode case-fold partners (such as `'k'`/`'K'` folding to `U+212A` Kelvin sign, or `'s'`/`'S'` folding to `U+017F` long s) so index filtering never drops valid Unicode matches.
- `StudyInfo()` returns a defensive copy and is safe to call from any goroutine.

## 4. Dictionary `SeekGE` with `AnchoredByteDFA`

For sorted byte or UTF-8 term dictionaries (SSTable blocks, inverted-index lexicons, B-trees), `Pattern.CompileAnchoredByteDFA(maxStates)` compiles pure regular full-term patterns into an immutable, concurrency-safe byte-level DFA:

```go
dfa, ok := pat.CompileAnchoredByteDFA(4096)
if !ok {
	// Pattern uses constructs outside the pure regular full-term subset
	// (e.g., backreferences, lookarounds, word boundaries, callouts)
	// or exceeds maxStates. Fall back to StudyInfo + Matcher.
}

var scratch [128]byte
for idx := 0; idx < len(sortedTerms); {
	term := sortedTerms[idx]
	if dfa.Matches(term) {
		hits = append(hits, term)
		idx++
		continue
	}
	nextPrefix, canSeek := dfa.SeekGE(term, scratch[:0])
	if !canSeek {
		break // no lexicographically larger term can ever match
	}
	// Binary search forward to the first term >= nextPrefix.
	idx = seekLowerBound(sortedTerms, idx+1, nextPrefix)
}
```

- When `CompileConfig.UTF` is active, the DFA rejects ill-formed UTF-8 byte sequences automatically.
- `SeekGE` writes into the caller's scratch slice (`dst[:0]`) with zero heap allocations.
- For even tighter loops, drive transitions directly with `dfa.Root()`, `dfa.Step(state, b)`, `dfa.IsDead(state)`, and `dfa.IsAccept(state)`.

## 5. Streaming Multi-Chunk DFA Matching

`Pattern.DFAMatch` / `Pattern.DFAPartialMatch` run PCRE2's alternative breadth-first DFA algorithm:
- Returns all match spans starting at the earliest matching offset in descending length order (or the shortest match when `Shortest: true`).
- Supports multi-chunk streaming via a reusable `*DFAWorkspace` (`NewDFAWorkspace(DefaultDFAWorkspaceStates)`) and `Restart: true`, without retaining prior chunks in memory.
- DFA results report matched spans (`Span`, `Count`, `At`, `Spans`, `Overflow`) rather than numbered capture groups or `(*MARK)` names.

## 6. Subject Borrowing, Slice Safety, and UTF-8 Validation

- **Zero-copy borrowing:** Matching borrows the caller's `string` or `[]byte` subject only during the call (or until `Iterator.Close()`). Returned `Match` and `DFAMatchResult` values hold integer spans and never pin the subject buffer unless `CopyMatchedSubject: true` is set.
- **Capacity-restricted byte views:** Helpers returning sub-slices of a caller `[]byte` (`Span.SliceBytes`, `Match.Bytes`, `Match.GroupBytes`, `Match.GroupByNameBytes`, `DFAMatchResult.Bytes`, `DFAMatchResult.SpanBytes`, `Pattern.SplitBytes`) return `subject[start:end:end]`, so `append` allocates rather than clobbering adjacent caller bytes.
- **UTF-8 validation cost:** In `UTF: true` mode, `pcre-go` validates subjects upfront using a pure-Go 16-byte/8-byte SWAR UTF-8 validator. If your pipeline has already validated UTF-8 once at ingest, passing `NoUTFCheck: true` on `MatchConfig` removes that pass cleanly.

## 7. Running Benchmarks and Profiles Locally

The root module includes pure-Go `testing.B` benchmarks covering compilation, literal/caseless/multi-literal prefilters, character-class quantifiers, multi-group capture, UTF-8/UCP scanning, PCRE2 constructs, DFA matching, substitution/splitting, 2,048-row batch `Matcher` scanning, `LinearFallback` ReDoS inputs, and 32,768-term `AnchoredByteDFA` `SeekGE` skipping:

```bash
# Run root pure-Go benchmarks
go test -run='^$' -bench=. -benchmem -count=6 ./...

# Capture CPU and allocation profiles into gitignored .bench/
mkdir -p .bench
go test -run='^$' -bench=BenchmarkUTF8UCPScan -benchmem \
  -cpuprofile=.bench/cpu.prof -memprofile=.bench/mem.prof .
go tool pprof -top .bench/cpu.prof
go tool pprof -top -alloc_objects .bench/mem.prof
```

To benchmark `pcre-go` head-to-head against the pinned C PCRE2 10.49 interpreter, PCRE2 JIT, and Go's standard `regexp` package, run the isolated `verify/` module via [Task](https://taskfile.dev):

```bash
task bench:verify
```
