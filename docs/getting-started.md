# Getting Started with `pcre-go`

`pcre-go` (`github.com/greatliontech/pcre-go`) is a pure-Go 8-bit PCRE2 10.49 regular expression engine with Unicode 17.0.0 character tables, zero CGo, and zero third-party runtime dependencies.

## Install

```bash
go get github.com/greatliontech/pcre-go
```

Requires Go 1.24 or later.

## 1. Compile a Pattern

Every call takes a `context.Context` and an explicitly initialized resource policy (`CompilePolicy` for compilation, `ExecPolicy` for execution). Zero-value policies are rejected with `*ConfigError` so patterns never run with accidental unbounded budgets.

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
}
```

- Use `Compile` for `string` patterns and `CompileBytes` for `[]byte` patterns.
- Compiled `*Pattern` values are **immutable** and safe to share concurrently across goroutines with no locking.
- `pcre-go` maintains no global pattern cache; hold onto compiled `*Pattern` values directly.

## 2. Character Modes: Bytes, `UTF`, and `UCP`

- **Raw 8-bit byte mode (default):** With a zero-value `CompileConfig{}`, patterns and subjects are matched byte-by-byte (`0x00`–`0xFF`) using the fixed C-locale ASCII character table (`DefaultTables()`). Embedded NUL bytes (`0x00`) are ordinary bytes.
- **UTF-8 mode (`UTF: true` or `(*UTF)`):** Decodes UTF-8 code points and validates UTF-8 inputs on each call. If your inputs are already guaranteed valid UTF-8, pass `NoUTFCheck: true` on the operation config (`CompileConfig`, `MatchConfig`, `SubstituteConfig`, etc.) to skip redundant validation.
- **Unicode properties (`UCP: true` or `(*UCP)`):** `UTF` and `UCP` are independent. Enabling `UTF` alone keeps `\w`, `\d`, `\s`, `\b`, and POSIX classes (`[[:alpha:]]`) ASCII-based. Add `UCP: true` to switch those shorthands to Unicode 17.0.0 properties, or selectively revert individual classes back to ASCII with `ASCIIBSW`, `ASCIIBSD`, `ASCIIBSS`, `ASCIIPOSIX`, and `ASCIIDigit`.
- **Malformed UTF-8 subjects (`MatchInvalidUTF: true`):** Implies `UTF` and allows NFA matching, splitting, and substitution to search subjects containing invalid UTF-8 by treating invalid byte runs as unmatchable barriers.
- **Platform-independent newlines:** `.`, `^`, and `$` default to `NewlineLF` (`\n`), and `\R` defaults to `BSRUnicode` on every OS. Override via `CompileConfig.Newline` / `CompileConfig.BSR` or pattern headers such as `(*CRLF)` or `(*ANY)`.

## 3. Resource Policies and Cancellation

| Phase | Preset Constructors | Custom Constructor | Dimensions |
| :--- | :--- | :--- | :--- |
| Compilation | `DefaultCompilePolicy()`, `UnlimitedCompilePolicy()` | `NewCompilePolicy(CompilePolicyLimits)` | `MaxWork`, `MaxMemoryBytes`, `MaxParensNest` |
| Execution | `DefaultExecPolicy()`, `UnlimitedExecPolicy()` | `NewExecPolicy(ExecPolicyLimits)` | `MaxWork`, `MaxDepth`, `MaxMemoryBytes` |

Build custom policies with `BoundedLimit[T](n)` or `UnlimitedLimit[T]()`:

```go
epol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
	MaxWork:        pcre.BoundedLimit[uint64](100_000),
	MaxDepth:       pcre.BoundedLimit[uint64](1_000),
	MaxMemoryBytes: pcre.BoundedLimit[uint64](4 << 20),
})
if err != nil {
	log.Fatal(err)
}
```

- Policies are immutable value types with no shared mutable counters and can be reused freely across goroutines.
- `UnlimitedCompilePolicy()` removes compile work and memory caps while retaining `DefaultMaxParensNest` (`250`); construct a custom `CompilePolicy` via `NewCompilePolicy` to raise `MaxParensNest` up to the hard ceiling of `32768`.
- When a pattern embeds `(*LIMIT_MATCH=...)`, `(*LIMIT_DEPTH=...)`, or `(*LIMIT_HEAP=...)`, the tighter of the caller policy and the pattern directive applies (`LimitError.FromPatternDirective` tells you which one triggered).

## 4. Matching and Iteration

Every operation has `string` and `[]byte` variants with identical semantics (`Find` / `FindBytes`, `All` / `AllBytes`, `Split` / `SplitBytes`, etc.):

- **Boolean check (`Matches` / `MatchesBytes`):** Skips building a `Match` value while still honoring backreferences, conditionals, and callouts.
  ```go
  ok, err := pat.Matches(ctx, epol, subject, pcre.MatchConfig{})
  ```
- **First match (`Find` / `FindBytes`):**
  ```go
  m, ok, err := pat.Find(ctx, epol, subject, pcre.MatchConfig{})
  if err != nil {
  	return err
  }
  if ok {
  	full, _ := m.Text(subject)
  	g1, has1 := m.GroupString(subject, 1)
  	byName, hasName := m.GroupByNameString(subject, "key")
  	mark, hasMark := m.Mark()
  	_, _, _, _, _, _, _ = full, g1, has1, byName, hasName, mark, hasMark
  }
  ```
- **Range-over-func iteration (`All` / `AllBytes`):**
  ```go
  for m, err := range pat.All(ctx, epol, subject, pcre.MatchConfig{}) {
  	if err != nil {
  		return err
  	}
  	s, _ := m.Text(subject)
  	fmt.Println(s)
  }
  ```
- **Pull iterator (`FindIter` / `FindIterBytes`):** Useful when you want explicit control over stepping and early teardown:
  ```go
  it := pat.FindIter(ctx, epol, subject, pcre.MatchConfig{})
  defer it.Close()

  for it.Next() {
  	m := it.Match()
  	_ = m
  }
  if err := it.Err(); err != nil {
  	return err
  }
  ```
- **Eager slice (`FindAll` / `FindAllBytes`):** Pass `-1` for all matches or a positive `n` to cap match count.

## 5. Splitting, Substitution, and Expansion

- **Split (`Split` / `SplitBytes`):**
  ```go
  fields, err := pat.Split(ctx, epol, "alpha, beta , ,gamma", -1, pcre.MatchConfig{})
  ```
- **PCRE2 template substitution (`Substitute` / `SubstituteBytes`):** Supports `Global`, `Extended` (`\U`, `\L`, `\u`, `\l`, `\E`, `\Q...\E`, `${name:+set:unset}`), `Literal`, `UnsetEmpty`, `UnknownUnset`, `ReplacementOnly`, and `SubstituteCallout`:
  ```go
  out, count, err := pat.Substitute(ctx, epol, "hello world", `\U$0\E`, pcre.SubstituteConfig{
  	Global:   true,
  	Extended: true,
  })
  ```
- **Callback substitution (`SubstituteFunc` / `SubstituteFuncBytes`):** Inserts the string or bytes returned by your callback literally without `$` template expansion:
  ```go
  out, count, err := pat.SubstituteFunc(ctx, epol, subject, pcre.SubstituteFuncConfig{
  	Global: true,
  }, func(m pcre.Match) (string, error) {
  	s, _ := m.Text(subject)
  	return "[" + s + "]", nil
  })
  ```
- **Standalone expansion (`Expand` / `ExpandBytes`):** Expands a PCRE2 replacement template against an existing `Match` from the same `*Pattern` without re-matching.

## 6. Inspecting Pattern Metadata

```go
eff := pat.EffectiveOptions()
_ = pat.CaptureCount()     // number of capturing groups
_ = pat.GroupNames()       // unique group names in order
_ = pat.GroupNumbers("id") // capture numbers for a named group (supports (?J) duplicates)
_ = pat.MinMatchLength()   // minimum byte length of any match
_ = pat.MaxLookbehind()    // maximum lookbehind width in characters
_ = eff.Newline            // effective newline mode
_ = pat.PatternLimits()    // any (*LIMIT_*) directives embedded in the pattern
```

## 7. Structured Error Handling

Every failure classifies cleanly with `errors.Is` and unpacks with `errors.As` — no error-string parsing required:

| Sentinel (`errors.Is`) | Concrete Type (`errors.As`) | Typical Cause |
| :--- | :--- | :--- |
| `ErrCompile` | `*CompileError` | Invalid pattern or conversion syntax/semantics (`Code`, byte `Offset`) |
| `ErrLimitExceeded` | `*LimitError` | Work, depth, memory, or parens-nest limit exceeded (`Phase`, `Kind`, `Limit`, `FromPatternDirective`) |
| `ErrInvalidConfig` | `*ConfigError` | Uninitialized policy or `Tables`, invalid offset/option, foreign `Match` in `Expand`, or invalid UTF-8 input |
| `ErrCalloutAbort` | `*CalloutError` | `CalloutHandler` returned `CalloutAbort` or `CalloutAbortError` (`AbortCode`, `Cause`, positions) |
| `ErrPatternRuntime` | `*PatternRuntimeError` | Endless zero-width recursion loop, lookaround `\K` via subroutine, or unsupported DFA construct |
| `ErrReplacement` | `*ReplacementError` | Malformed `$` replacement template or unset/unknown group reference (`Kind`, template `Offset`) |
| `ErrMatchSpan` | `*MatchSpanError` | Retrograde, overlapping, or out-of-bounds match span in `Split`, `Substitute*`, or `Expand*` |

Context cancellation returns `ctx.Err()` (`context.Canceled` or `context.DeadlineExceeded`), and `SubstituteFunc` / `SubstituteFuncBytes` propagate non-nil callback errors directly.

## Next Steps

- [Performance and Engine Primitives](performance-and-engines.md) — `NewMatcher`, `LinearFallback`, `StudyInfo`, `CompileAnchoredByteDFA` / `SeekGE`, and streaming DFA matching.
- [Advanced Features](advanced-features.md) — partial matching, callouts, custom 8-bit tables, glob/POSIX conversion, and `QuoteMeta`.
- [PCRE2 Compatibility](compatibility.md) — PCRE2 10.49 & Unicode 17.0.0 parity, soundness preservations, and the isolated verification oracle.
