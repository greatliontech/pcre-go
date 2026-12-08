// Package pcre provides a pure-Go implementation of the 8-bit PCRE2 10.49
// regular expression engine bundled with Unicode 17.0.0 character tables.
//
// The package is implemented entirely in safe Go without cgo, unsafe,
// handwritten assembly, or third-party runtime dependencies. Every compiled
// [Pattern] is immutable and safe for concurrent use across goroutines without
// external synchronization.
//
// # Start Here
//
// Compile a pattern with an explicit [CompilePolicy], then match against string
// or []byte subjects with an explicit [ExecPolicy]:
//
//	ctx := context.Background()
//	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<key>\w+)=(?<val>\d+)`, pcre.CompileConfig{
//		UTF: true,
//		UCP: true,
//	})
//	if err != nil {
//		return err
//	}
//	subject := "port=5432 retries=3"
//	for m, err := range pat.All(ctx, pcre.DefaultExecPolicy(), subject, pcre.MatchConfig{}) {
//		if err != nil {
//			return err
//		}
//		key, _ := m.GroupByNameString(subject, "key")
//		val, _ := m.GroupByNameString(subject, "val")
//		_, _ = key, val
//	}
//
// Common entry points:
//   - Single & iterative matching: [Pattern.Matches], [Pattern.Find], [Pattern.All],
//     [Pattern.FindIter], [Pattern.FindAll] (each with a *Bytes counterpart).
//   - High-throughput & ReDoS safety: [Pattern.NewMatcher] (zero-alloc per-worker handle)
//     and [MatchConfig.LinearFallback] (hybrid backtracking-to-DFA fallback).
//   - Storage-engine & streaming primitives: [Pattern.StudyInfo],
//     [Pattern.CompileAnchoredByteDFA] ([AnchoredByteDFA.SeekGE]), and
//     [Pattern.DFAMatch] / [Pattern.DFAPartialMatch] with [DFAWorkspace].
//   - Splitting & replacement: [Pattern.Split], [Pattern.Substitute],
//     [Pattern.SubstituteFunc], and [Pattern.Expand].
//
// # Target Profile and Defaults
//
// Behavioral semantics are pinned to upstream 8-bit PCRE2 [TargetPCRE2Version]
// ("10.49") and Unicode [TargetUnicodeVersion] ("17.0.0") across all host
// operating systems and Go toolchains:
//   - Code unit width is 8 bits. Embedded NUL bytes (0x00) in patterns,
//     subjects, and replacement templates are treated as ordinary bytes rather
//     than string terminators.
//   - Newline handling for '.', '^', and '$' defaults to [NewlineLF] (0x0A) and
//     may be overridden via [CompileConfig.Newline] or pattern header
//     directives such as (*CR), (*LF), (*CRLF), (*ANYCRLF), (*ANY), and (*NUL).
//   - Backslash-R ('\R') defaults to [BSRUnicode] (all Unicode newline
//     sequences) and may be overridden via [CompileConfig.BSR] or
//     (*BSR_ANYCRLF) / (*BSR_UNICODE).
//   - Character classification in non-UCP mode defaults to the fixed C-locale
//     ASCII [DefaultTables] unless a custom [Tables] built with [NewTables] is
//     supplied on [CompileConfig.Tables].
//   - Parentheses nesting defaults to [DefaultMaxParensNest] (250).
//
// # Character Modes: Bytes, UTF-8, and UCP
//
// By default, patterns and subjects are interpreted as raw 8-bit byte
// sequences.
//
// Setting [CompileConfig.UTF] (or an in-pattern (*UTF) directive) switches
// pattern and subject decoding to UTF-8 code points and validates UTF-8 inputs
// on each operation unless explicitly bypassed for that phase via
// [CompileConfig.NoUTFCheck], [MatchConfig.NoUTFCheck],
// [PartialMatchConfig.NoUTFCheck], [DFAMatchConfig.NoUTFCheck],
// [DFAPartialMatchConfig.NoUTFCheck], [SubstituteConfig.NoUTFCheck],
// [SubstituteFuncConfig.NoUTFCheck], [ExpandConfig.NoUTFCheck], or
// [ConvertConfig.NoUTFCheck]. Invalid UTF-8 in a pattern produces a
// [CompileError] ([CompileErrBadUTF8Pattern]); invalid UTF-8 in a subject or
// replacement produces a [ConfigError] ([ConfigErrorInvalidUTF8]) reporting the
// offending byte offset.
//
// Setting [CompileConfig.MatchInvalidUTF] implies [CompileConfig.UTF] while
// allowing NFA matching, splitting, and substitution to search invalid-UTF-8
// subjects by partitioning them into valid UTF-8 fragments separated by
// unmatchable byte barriers (DFA matching rejects
// [CompileConfig.MatchInvalidUTF] with [RuntimeErrorDFAUInvalidUTF]). Pattern
// and replacement UTF-8 validation still applies unless the corresponding
// NoUTFCheck field is set.
//
// [CompileConfig.UTF] and [CompileConfig.UCP] are orthogonal: enabling
// [CompileConfig.UTF] alone keeps '\b', '\B', '\d', '\D', '\s', '\S', '\w',
// '\W', and POSIX character classes driven by the 8-bit character table.
// Combine [CompileConfig.UCP] (or (*UCP)) with [CompileConfig.UTF] to evaluate
// those constructs using Unicode 17.0.0 properties; selective ASCII overrides
// remain available via [CompileConfig.ASCIIBSD], [CompileConfig.ASCIIBSS],
// [CompileConfig.ASCIIBSW], [CompileConfig.ASCIIPOSIX], and
// [CompileConfig.ASCIIDigit].
//
// # Resource Policies and Cancellation
//
// Every pattern-compilation and subject-execution entry point requires a
// [context.Context] and an explicitly constructed [CompilePolicy] or
// [ExecPolicy] (or a [Matcher] bound to an [ExecPolicy]). Uninitialized
// zero-value policies are rejected with a [ConfigError]
// ([ConfigErrorInvalidPolicy]) rather than silently running with unbounded
// resources.
//
// For compilation, use [DefaultCompilePolicy], [UnlimitedCompilePolicy], or
// [NewCompilePolicy] with [CompilePolicyLimits] ([BoundedLimit] and
// [UnlimitedLimit]). [UnlimitedCompilePolicy] sets work and memory budgets to
// unlimited while retaining [DefaultMaxParensNest] (250); to permit deeper
// nesting (up to the hard structural ceiling of 32768), construct a policy via
// [NewCompilePolicy], noting that [CompileConfig.ParensNestLimit] tightens
// (never relaxes) the active policy's nesting ceiling.
//
// For execution, use [DefaultExecPolicy], [UnlimitedExecPolicy], or
// [NewExecPolicy] with [ExecPolicyLimits]. When a pattern declares
// (*LIMIT_MATCH=d), (*LIMIT_DEPTH=d), or (*LIMIT_HEAP=d), the effective bound
// for each dimension is the tighter of the caller's [ExecPolicy] and the
// pattern directive (converting (*LIMIT_HEAP=d) from KiB). In alternative DFA
// matching, (*LIMIT_HEAP=d) bounds heap-allocated recursion workspace expansion
// beyond the initial stack-equivalent recursion workspace, while the caller's
// [ExecPolicy] memory limit bounds all live engine-owned DFA memory.
//
// Policies are immutable specifications with no shared mutable counters and may
// be reused freely across concurrent calls. The package maintains no implicit
// global pattern cache and exposes no binary serialization of [Pattern].
//
// # Operations Overview
//
// Every operation family provides both string and []byte entry points:
//   - Compilation, conversion, and introspection: [Compile], [CompileBytes],
//     [ConvertPattern], [ConvertPatternBytes], [QuoteMeta], [QuoteMetaBytes],
//     [NewTables], [Pattern.StudyInfo] ([StudyInfo] index-pushdown metadata),
//     and [Pattern.CompileAnchoredByteDFA] ([AnchoredByteDFA] full-input byte/UTF-8
//     automata with [AnchoredByteDFA.SeekGE] lower-bound skipping for sorted term
//     dictionaries).
//   - Single-match, Boolean, and reusable per-worker queries: [Pattern.Matches],
//     [Pattern.MatchesBytes], [Pattern.Find], [Pattern.FindBytes], and
//     caller-owned [Matcher] ([Pattern.NewMatcher], [Matcher.Matches],
//     [Matcher.MatchesBytes], [Matcher.Find], and [Matcher.FindBytes]), with
//     opt-in [MatchConfig.LinearFallback] hybrid backtracking-to-DFA tiering.
//   - Iteration and collection: [Pattern.All] and [Pattern.AllBytes]
//     (range-over-function iter.Seq2[Match, error]), [Pattern.FindIter] and
//     [Pattern.FindIterBytes] (pull [Iterator]), and [Pattern.FindAll] and
//     [Pattern.FindAllBytes].
//   - Explicit partial matching: [Pattern.FindPartial] and
//     [Pattern.FindPartialBytes] ([PartialSoft] and [PartialHard]).
//   - Alternative breadth-first DFA matching: [Pattern.DFAMatch],
//     [Pattern.DFAMatchBytes], [Pattern.DFAPartialMatch], and
//     [Pattern.DFAPartialMatchBytes], with multi-chunk streaming continuation
//     via [DFAWorkspace] ([NewDFAWorkspace]) and [DFAMatchConfig.Restart] /
//     [DFAPartialMatchConfig.Restart].
//   - Splitting, substitution, and expansion: [Pattern.Split],
//     [Pattern.SplitBytes], [Pattern.Substitute], [Pattern.SubstituteBytes],
//     [Pattern.SubstituteFunc], [Pattern.SubstituteFuncBytes],
//     [Pattern.Expand], and [Pattern.ExpandBytes].
//
// # Subject Borrowing, Slice Views, and Callback Lifetimes
//
// Operations borrow the caller's subject only while executing (and across
// [Iterator.Next] advancements until completion or [Iterator.Close]). Returned
// [Match] and [DFAMatchResult] values own their span metadata independently and
// never retain the subject buffer unless [MatchConfig.CopyMatchedSubject] or
// [DFAMatchConfig.CopyMatchedSubject] is requested.
//
// Byte-slice extraction helpers ([Span.SliceBytes], [Match.Bytes],
// [Match.GroupBytes], [Match.GroupByNameBytes], [DFAMatchResult.Bytes],
// [DFAMatchResult.SpanBytes], and [Pattern.SplitBytes]) return
// capacity-restricted slices (subject[start:end:end]) so appending to a
// returned slice cannot overwrite adjacent bytes in the caller's buffer.
//
// A [CalloutView] passed to a [CalloutHandler] (or a [SubstituteCalloutView]
// passed to a [SubstituteCalloutHandler]) borrows active frame state only for
// the duration of that callback invocation; calling any method on a retained
// view after the handler returns panics deterministically. Call
// [CalloutView.Snapshot] inside a [CalloutHandler] to copy the state into a
// heap-owned [CalloutSnapshot] that remains valid after return.
//
// # Structured Errors
//
// Failures classify into seven programmatic error types, inspectable via
// [errors.Is] against sentinel errors or [errors.As] against concrete pointer
// types:
//   - [ErrCompile] / [CompileError]: pattern or conversion syntax/semantic
//     faults with [CompileErrorCode] and pattern byte offset.
//   - [ErrLimitExceeded] / [LimitError]: compilation, conversion, matching, or
//     substitution budget exhaustion ([OperationPhase], [LimitKind], numeric
//     limit, and pattern-directive origin).
//   - [ErrInvalidConfig] / [ConfigError]: uninitialized policy or [Tables],
//     invalid option combination, out-of-range offset, foreign [Match] in
//     [Pattern.Expand], or invalid UTF-8 in subject or replacement inputs.
//   - [ErrCalloutAbort] / [CalloutError]: match aborted by a [CalloutHandler]
//     returning [CalloutAbort] or [CalloutAbortError].
//   - [ErrPatternRuntime] / [PatternRuntimeError]: deterministic runtime
//     pattern faults such as endless recursion loops, lookaround '\K' via
//     subroutines, or unsupported DFA constructs ([PatternRuntimeErrorKind]).
//   - [ErrReplacement] / [ReplacementError]: malformed replacement template
//     syntax or disallowed unknown/unset group references.
//   - [ErrMatchSpan] / [MatchSpanError]: retrograde (Start > End), overlapping
//     (Start < PriorEnd), or out-of-bounds match spans during splitting,
//     substitution, or expansion.
package pcre
