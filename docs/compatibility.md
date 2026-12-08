# PCRE2 10.49 Compatibility and Verification

`pcre-go` targets behavioral compatibility with 8-bit **PCRE2 10.49** and **Unicode 17.0.0** across all operating systems and architectures.

## Supported PCRE2 Surface

- **Engines:** Backtracking NFA (`Matches`, `Find`, `All`, `FindIter`, `FindAll`, `FindPartial`, `Split`, `Substitute`, `SubstituteFunc`, `Expand`) and breadth-first active-state DFA (`DFAMatch`, `DFAPartialMatch`, streaming `DFAWorkspace` + `Restart: true`).
- **Constructs:** Lookahead, fixed and variable-length lookbehind, non-atomic positive lookarounds (`(?*...)`, `(?<*...)`), scan-substring assertions (`(*scs:...)` / `(*scan_substring:...)`), atomic groups, script runs (`(*sr:...)`, `(*asr:...)`), subroutines and recursion (including subroutine capture-group argument lists), conditionals, branch reset `(?|...)`, and backtracking control verbs (`(*MARK)`, `(*PRUNE)`, `(*SKIP)`, `(*COMMIT)`, `(*THEN)`, `(*ACCEPT)`, `(*FAIL)`).
- **Unicode 17.0.0:** Full property tables (`\p{...}`, `\P{...}`), extended grapheme clusters (`\X`), case folding (`Caseless`, `CaselessRestrict`, `TurkishCasing`), Perl (`(?[...])`) and UTS #18 (`AltExtendedClass`) extended character classes, and custom 256-entry 8-bit character tables (`NewTables`).
- **Auxiliary tools:** Glob and POSIX BRE/ERE pattern conversion (`ConvertPattern`), literal metacharacter quoting (`QuoteMeta`), and numbered/string/automatic callouts.

## Documented Soundness Preservations vs. Upstream C PCRE2 10.49

`pcre-go` matches 8-bit PCRE2 10.49 behavior except for seven narrow, explicitly specified soundness preservations where upstream C PCRE2 10.49 has demonstrated off-by-one, uninitialized-read, or interpreter-vs-JIT defects (defined normatively in [`docs/specs/compatibility.md`](specs/compatibility.md)):

1. **Auto-possessification on byte `0xFF` and overlapping Unicode properties:** Evaluates all 256 byte values (`0x00`–`0xFF`) when checking quantifier overlap before `\w` (avoiding false auto-possessification on custom word byte `0xFF`), and checks exact Unicode property/class code-point set disjointness so overlapping `Script`/`Script_Extensions`, distinct negated categories/scripts, Unicode `\w` vs. `M`/`Mn`/`Pc`, space vs. `Cf` (`U+180E`), and `\P{L&}` vs. `\p{Xan}` are never falsely auto-possessified.
2. **Start-of-match study and custom-table caseless partners:** Evaluates ASCII `< 0x80` caseless partners against the active character table consistently under `UTF`/`UCP`, evaluates byte `0xFF` uniformly in 8-bit study, preserves caselessness when merging mixed caseful/caseless positive-lookahead starter bytes, and checks 8-bit case-equivalence overlap before retaining both a promoted first code unit and a required code unit or double-counting minimum match length.
3. **Negated glob bracket classes and exact `MaxOutputLength`:** Emits `[^...]` cleanly for `[!...]` and `[^...]` globs under `GlobNoWildSeparator` without reading an uninitialized scratch byte, and measures `ConvertConfig.MaxOutputLength` directly in output bytes without counting a C NUL terminator.
4. **`NotEOL` restoration after scan-substring assertions (`(*scs:...)`):** Restores caller `NotEOL` state and `MatchInvalidUTF` non-terminal fragment barriers upon normal exit from a scan-substring assertion (matching PCRE2 10.49 JIT).
5. **NFA partial matching on unset backreferences and variable-length lookbehinds:** Backtracks instead of reporting a false partial match when an unset backreference fails at end-of-subject, and reports earliest-inspected byte offsets across variable-length lookbehinds (`LookbehindOffset`), matching PCRE2 10.49 JIT.
6. **DFA lookbehind offsets, UTF-8 Unicode newlines, and workspace reset:** Reports exact UTF-8 lead-byte offsets on UTF-8 word boundaries, preserves start offsets on zero-length lookbehind branches, honors the active newline convention on `U+2028` and `U+2029` in UTF-8 quantified `.` (without `DotAll`) and `\N` repeats (matching `pcre2_match`), and invalidates prior saved restart state on any non-`Restart` invocation even when start optimization or pre-execution validation exits early.
7. **Per-match `\Q...\E` reset in global extended substitution:** Resets extended-mode `\Q` literal state at the start of each replacement when `Global` and `Extended` are both set, matching upstream's per-match case-forcing reset.

## How Verification Works

Conformance verification lives in the separate [`verify/`](../verify/) Go module so production consumers of `github.com/greatliontech/pcre-go` never download C sources or compile CGo:

- `task oracle` fetches the pinned upstream PCRE2 10.49 sources and `testdata/testinput*` files into gitignored `verify/internal/pcre2c/.pcre2/`, checks every file against [`verify/internal/pcre2c/SHA256SUMS`](../verify/internal/pcre2c/SHA256SUMS), and builds a static `libpcre2_oracle.a` archive.
- `task test:verify` runs upstream `testinput*` differential conformance suites, forced-strategy equivalence checks (automatic, unaccelerated VM, prefilter VM, and pure-literal search), grammar-based differential fuzzers, and cross-engine parity tests against C PCRE2 10.49 and PCRE2 JIT.
- Normative specifications live in [`docs/specs/`](specs/README.md) and are checked by `stipulator`.
