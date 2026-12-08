# Advanced Features

This guide covers PCRE2 capabilities beyond ordinary matching and substitution: partial matching across buffers, match and substitution callouts, custom 8-bit character tables, glob and POSIX pattern conversion, literal quoting, and in-pattern header directives.

## 1. Partial Matching (NFA and DFA)

Use `FindPartial` / `FindPartialBytes` when you want PCRE2's backtracking NFA semantics (including lookbehind and captures) over chunked inputs:

```go
pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<=id=)[0-9]{4}`, pcre.CompileConfig{})
if err != nil {
	return err
}

chunk := "user id=12"
res, err := pat.FindPartial(ctx, pcre.DefaultExecPolicy(), chunk, pcre.PartialMatchConfig{
	Mode: pcre.PartialSoft, // or pcre.PartialHard
})
if err != nil {
	return err
}

switch res.Outcome() {
case pcre.PartialOutcomeComplete:
	m, _ := res.Match()
	_ = m
case pcre.PartialOutcomePartial:
	sp, _ := res.PartialSpan()
	lb, _ := res.LookbehindOffset()
	// Retain chunk[lb:] and prepend it to the next buffer before retrying.
	_, _ = sp, lb
}
```

- `PartialSoft`: prefers a complete match if one exists at or before a partial match.
- `PartialHard`: prefers a partial match over a later shorter alternative when end-of-subject is reached.
- `res.LookbehindOffset()` tells you the earliest byte in `chunk` inspected by the partial match (including lookbehinds) so you know exactly how much tail to retain before appending the next chunk.
- If you do not need capture groups or lookbehind across chunk boundaries, `DFAPartialMatch` + `DFAMatchConfig{Restart: true, Workspace: ws}` streams across chunks without keeping prior bytes.

## 2. Match and Substitution Callouts

### Match Callouts (`CalloutHandler`)

Patterns may contain numbered callouts (`(?C)`, `(?C42)`), string callouts (`(?C'check')`), or automatic callouts (`CompileConfig{AutoCallout: true}`). Supply a `CalloutHandler` on `MatchConfig`:

```go
var saved pcre.CalloutSnapshot

_, err := pat.Matches(ctx, epol, subject, pcre.MatchConfig{
	Callout: func(v pcre.CalloutView) pcre.CalloutAction {
		saved = v.Snapshot() // copy if you need to inspect state after return
		if sp, ok := v.Capture(1); ok && subject[sp.Start:sp.End] == "blocked" {
			return pcre.CalloutAbort(7)
		}
		return pcre.CalloutPass()
	},
})
```

Available actions:
- `pcre.CalloutPass()` — continue matching.
- `pcre.CalloutFail()` — force backtracking at the current callout point.
- `pcre.CalloutAbort(code)` — abort matching immediately with `*CalloutError` (`CalloutAbort(0)` uses `DefaultCalloutAbortCode = -37`).
- `pcre.CalloutAbortError(err)` — abort matching and wrap `err` as `(*CalloutError).Cause` (inspectable via `errors.Is` / `errors.As`).

**View lifetime:** `CalloutView` borrows active VM frame state only until the handler returns. Calling methods on a retained `CalloutView` afterward panics deterministically; call `v.Snapshot()` inside the handler whenever you need an owned `CalloutSnapshot`.

### Substitution Callouts (`SubstituteCalloutHandler`)

`SubstituteConfig.SubstituteCallout` and `SubstituteFuncConfig.SubstituteCallout` receive a callback-scoped `SubstituteCalloutView` for each replacement and return `SubstituteCalloutAccept`, `SubstituteCalloutSkip`, or `SubstituteCalloutStop`. Call `v.Output()` inside the handler to obtain a copy of the accumulated output bytes on demand.

## 3. Custom 8-Bit Character Tables

In raw byte mode (or `UTF` without `UCP`), character classes (`\w`, `\d`, `\s`, POSIX classes) and ASCII/8-bit case folding are driven by a 256-entry `*Tables` value (`DefaultTables()` by default).

To customize byte classes or reciprocal case pairs — for example, treating `'-'` as a word character:

```go
spec := pcre.DefaultTableSpec()
spec.Props['-'].Word = true

tables, err := pcre.NewTables(spec)
if err != nil {
	return err
}

pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `^\w+$`, pcre.CompileConfig{
	Tables: tables,
})
```

- Start from `DefaultTableSpec()` (or, when building a `TableSpec{}` from scratch, initialize identity `Lower`/`Upper` mappings for uncased bytes and set `Props['_'].Word = true`) and build an immutable `*Tables` via `NewTables(spec)`.
- `NewTables` validates reciprocal `Lower`/`Upper` pairs and rejects inconsistent tables with `*ConfigError`.

## 4. Pattern Conversion (`ConvertPattern`) and Quoting (`QuoteMeta`)

### Converting Globs and POSIX Regular Expressions

`ConvertPattern` / `ConvertPatternBytes` translates glob expressions (`ConvertModeGlob`), POSIX BRE (`ConvertModePosixBasic`), and POSIX ERE (`ConvertModePosixExtended`) into PCRE2 patterns:

```go
regex, err := pcre.ConvertPattern("logs/**/*.jsonl", pcre.ConvertConfig{
	Mode: pcre.ConvertModeGlob,
	UTF:  true,
})
if err != nil {
	return err
}
pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), regex, pcre.CompileConfig{UTF: true})
```

`ConvertConfig` supports glob separator configuration (`GlobSeparator`), `GlobNoWildSeparator`, `GlobNoStarStar`, and `MaxOutputLength` (measured directly in output bytes).

### Literal Quoting (`QuoteMeta`)

`QuoteMeta` / `QuoteMetaBytes` escapes all PCRE2 metacharacters, `#`, extended-mode whitespace, and embedded NUL bytes (`\x00`), so the result matches literally even when compiled with `Extended: true` or `ExtendedMore: true`.

## 5. In-Pattern Directives and Options

`pcre-go` supports PCRE2 start-of-pattern option and control directives:
- **Character & Unicode modes:** `(*UTF)`, `(*UCP)`, `(*NO_AUTO_POSSESS)`, `(*NO_START_OPT)`, `(*NO_DOTSTAR_ANCHOR)`, `(*NO_JIT)` (accepted as a no-op).
- **Newline & `\R` conventions:** `(*CR)`, `(*LF)`, `(*CRLF)`, `(*ANYCRLF)`, `(*ANY)`, `(*NUL)`, `(*BSR_ANYCRLF)`, `(*BSR_UNICODE)`.
- **Resource bounds:** `(*LIMIT_MATCH=d)`, `(*LIMIT_DEPTH=d)`, and `(*LIMIT_HEAP=d)` (in KiB). These tighten — never relax — the caller's `ExecPolicy`. Inspect compiled directives via `pat.PatternLimits()`.
- **Backtracking control & assertions:** `(*MARK:name)`, `(*PRUNE)`, `(*SKIP)`, `(*COMMIT)`, `(*THEN)`, `(*ACCEPT)`, `(*FAIL)`, atomic groups `(?>...)`, non-atomic positive lookarounds `(?*...)` / `(?<*...)`, scan-substring assertions `(*scs:...)`, and script runs `(*sr:...)` / `(*asr:...)`.
