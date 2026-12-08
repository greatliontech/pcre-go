# pcre-go

[![Go Reference](https://pkg.go.dev/badge/github.com/greatliontech/pcre-go.svg)](https://pkg.go.dev/github.com/greatliontech/pcre-go)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

`pcre-go` is a pure-Go regular expression engine targeting behavioral compatibility with 8-bit **PCRE2 10.49** and **Unicode 17.0.0**, implemented entirely in safe Go without `cgo`, `unsafe`, handwritten assembly, or third-party runtime dependencies.

## Why `pcre-go`?

Use Go's standard `regexp` package when RE2 syntax is enough. Reach for `pcre-go` when you need:

- **Full PCRE2 10.49 syntax & Unicode 17.0.0:** lookahead, fixed and variable-length lookbehind, backreferences, atomic groups, conditionals, subroutines/recursion, backtracking control verbs (`(*MARK)`, `(*PRUNE)`, `(*SKIP)`, `(*COMMIT)`, `(*THEN)`), extended grapheme clusters (`\X`), script runs, and PCRE2 extended substitution templates.
- **Explicit resource safety:** every compile and match call takes a `context.Context` and an explicitly initialized `CompilePolicy` or `ExecPolicy` (zero-value policies fail fast with `*ConfigError`), plus opt-in `LinearFallback: true` to switch pathological backtracking automatically to a breadth-first Thompson DFA.
- **Zero-allocation matching & storage-engine primitives:** immutable, concurrency-safe `*Pattern` values, zero-alloc per-worker `Matcher` handles, conservative index-pushdown metadata (`StudyInfo`), full-term byte/UTF-8 DFAs with lexicographic `SeekGE` skipping (`CompileAnchoredByteDFA`), and multi-chunk streaming DFA matching (`DFAWorkspace` + `Restart: true`).
- **Pure safe Go deployment:** zero CGo toolchain requirements, cross-compiles cleanly to any Go target, and ships zero third-party runtime dependencies.

## Installation

```bash
go get github.com/greatliontech/pcre-go
```

Requires Go 1.24 or later.

## Quick Start

```go
package main

import (
	"context"
	"fmt"
	"log"

	"github.com/greatliontech/pcre-go"
)

func main() {
	ctx := context.Background()

	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<key>\w+)=(?<val>\d+)`, pcre.CompileConfig{
		UTF: true,
		UCP: true,
	})
	if err != nil {
		log.Fatal(err)
	}

	subject := "host=db01 port=5432 retries=3"
	for m, err := range pat.All(ctx, pcre.DefaultExecPolicy(), subject, pcre.MatchConfig{}) {
		if err != nil {
			log.Fatal(err)
		}
		key, _ := m.GroupByNameString(subject, "key")
		val, _ := m.GroupByNameString(subject, "val")
		fmt.Printf("%s -> %s\n", key, val)
	}
	// Output:
	// port -> 5432
	// retries -> 3
}
```

## Capabilities at a Glance

| Area | Entry Points | Highlights |
| :--- | :--- | :--- |
| **Compile & Inspect** | `Compile`, `CompileBytes`, `StudyInfo`, `EffectiveOptions`, `PatternLimits` | Immutable, concurrency-safe `*Pattern`; raw 8-bit bytes, `UTF`, `UCP`, and `MatchInvalidUTF` modes; no global cache. |
| **Match & Iterate** | `Matches`, `Find`, `All`, `FindIter`, `FindAll` (`*Bytes` variants) | Zero-copy subject borrowing, capacity-restricted byte views (`subject[s:e:e]`), embedded NUL byte support. |
| **Split & Substitute** | `Split`, `Substitute`, `SubstituteFunc`, `Expand` (`*Bytes` variants) | PCRE2 extended replacement templates (`\U`, `\L`, `${n:+a:b}`), literal callback replacement, substitution callouts. |
| **High-Throughput & Indexing** | `NewMatcher`, `MatchConfig{LinearFallback: true}`, `StudyInfo`, `CompileAnchoredByteDFA` / `SeekGE` | Zero-alloc per-worker handles, ReDoS linear fallback, Bloom/trigram pruning hints, sorted-dictionary skipping. |
| **Partial & Streaming DFA** | `FindPartial`, `DFAMatch`, `DFAPartialMatch`, `NewDFAWorkspace` | NFA partial matching with `LookbehindOffset`; breadth-first DFA multi-chunk streaming with `Restart: true`. |
| **PCRE2 Extras** | `ConvertPattern`, `QuoteMeta`, `NewTables`, `CalloutHandler` | Glob and POSIX BRE/ERE conversion, custom 256-entry 8-bit character tables, numbered/string/auto callouts. |
| **Structured Errors** | `ErrCompile`, `ErrLimitExceeded`, `ErrInvalidConfig`, `ErrCalloutAbort`, `ErrPatternRuntime`, `ErrReplacement`, `ErrMatchSpan` | All failures classify with `errors.Is` and unpack rich metadata with `errors.As`. |

## Documentation

- **[Getting Started](docs/getting-started.md)** — compilation, character modes (`Bytes` / `UTF` / `UCP`), policies, matching, substitution, and structured error handling.
- **[Performance & Engine Primitives](docs/performance-and-engines.md)** — `NewMatcher`, `LinearFallback`, `StudyInfo`, `CompileAnchoredByteDFA` / `SeekGE`, streaming DFA, and running benchmarks.
- **[Advanced Features](docs/advanced-features.md)** — partial matching, callouts, custom 8-bit tables, glob/POSIX conversion, `QuoteMeta`, and in-pattern directives.
- **[PCRE2 Compatibility & Verification](docs/compatibility.md)** — PCRE2 10.49 & Unicode 17.0.0 parity, documented soundness preservations, and the isolated C oracle module.
- **[API Reference (`pkg.go.dev`)](https://pkg.go.dev/github.com/greatliontech/pcre-go)** — full Go documentation and runnable examples.
- **[Normative Specifications](docs/specs/README.md)** — machine-checked behavioral and structural contracts verified by `stipulator`.

## Verification

- **Pure-Go root tests:** `go test -race ./...` (requires no C compiler or external dependencies).
- **Differential PCRE2 10.49 oracle suite:** isolated in [`verify/`](verify/) so module consumers never pull C sources or CGo. Run `task test:verify` to fetch, SHA-256 verify, and build the pinned PCRE2 10.49 C oracle and execute upstream `testinput*`, forced-strategy, and differential parity suites.

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for third-party attribution notices covering the generated Unicode 17.0.0 property tables derived from PCRE2 10.49 and the Unicode Character Database.
