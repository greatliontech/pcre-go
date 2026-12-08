package pcre_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/quick"

	"github.com/greatliontech/pcre-go"
	"github.com/greatliontech/pcre-go/internal/strategy"
)

func TestSubroutineCaptureGroupArguments(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	matchCases := []struct {
		name      string
		pat       string
		cfg       pcre.CompileConfig
		subj      string
		wantMatch bool
		wantG1    string
		wantG1Set bool
		wantG2    string
		wantG2Set bool
	}{
		{
			name:      "whole_pattern_recurse_with_arg",
			pat:       `(?(R)(Sat)urday|(?R(1)),\1)`,
			subj:      "Saturday,Sat",
			wantMatch: true,
			wantG1:    "Sat",
			wantG1Set: true,
		},
		{
			name:      "numbered_subroutine_with_arg",
			pat:       `(?(DEFINE)((Sat)urday))(?1(2)),\2`,
			subj:      "Saturday,Sat",
			wantMatch: true,
			wantG1Set: false,
			wantG2:    "Sat",
			wantG2Set: true,
		},
		{
			name:      "relative_minus_subroutine_with_arg",
			pat:       `(?(DEFINE)((Sat)urday))(?-2(-1)),\2`,
			subj:      "Saturday,Sat",
			wantMatch: true,
			wantG1Set: false,
			wantG2:    "Sat",
			wantG2Set: true,
		},
		{
			name:      "relative_plus_subroutine_with_arg",
			pat:       `(?+1(+2)),\2(?(DEFINE)((Sat)urday))`,
			subj:      "Saturday,Sat",
			wantMatch: true,
			wantG1Set: false,
			wantG2:    "Sat",
			wantG2Set: true,
		},
		{
			name:      "named_subroutine_single_quote_arg",
			pat:       `(?(DEFINE)(?<fn>(?<ret>Sat)urday))(?&fn('ret')),\k<ret>`,
			subj:      "Saturday,Sat",
			wantMatch: true,
			wantG1Set: false,
			wantG2:    "Sat",
			wantG2Set: true,
		},
		{
			name:      "python_named_subroutine_angle_arg",
			pat:       `(?(DEFINE)(?<fn>(?<ret>Sat)urday))(?P>fn(<ret>)),\k<ret>`,
			subj:      "Saturday,Sat",
			wantMatch: true,
			wantG1Set: false,
			wantG2:    "Sat",
			wantG2Set: true,
		},
		{
			name:      "self_group_in_arg_list_remains_unset",
			pat:       `^(?1(1,2)){2,4}(?(DEFINE)((..)#))xx#`,
			subj:      "aa#bb#xx#",
			wantMatch: true,
			wantG1Set: false,
			wantG2:    "bb",
			wantG2Set: true,
		},
		{
			name:      "dupnames_in_subroutine_arg",
			pat:       `^(?>(?1(<n>)))!(?(DEFINE)((?<n>..)(?<n>..)))`,
			cfg:       pcre.CompileConfig{DupNames: true},
			subj:      "abcd!",
			wantMatch: true,
			wantG1Set: false,
			wantG2:    "ab",
			wantG2Set: true,
		},
		{
			name:      "backtrack_across_subroutine_with_arg",
			pat:       `^(a)(?:(?3(2))x|b)(?(DEFINE)((b)))`,
			subj:      "ab",
			wantMatch: true,
			wantG1:    "a",
			wantG1Set: true,
			wantG2Set: false,
		},
	}

	for _, tc := range matchCases {
		t.Run(tc.name, func(t *testing.T) {
			pat, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
			}
			m, ok, err := pat.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
			if err != nil {
				t.Fatalf("Find(%q, %q) failed: %v", tc.pat, tc.subj, err)
			}
			if ok != tc.wantMatch {
				t.Fatalf("Find(%q, %q) ok=%v, want %v", tc.pat, tc.subj, ok, tc.wantMatch)
			}
			if !ok {
				return
			}
			g1, ok1 := m.GroupString(tc.subj, 1)
			if ok1 != tc.wantG1Set || g1 != tc.wantG1 {
				t.Fatalf("Group 1 = (%q, %v), want (%q, %v)", g1, ok1, tc.wantG1, tc.wantG1Set)
			}
			if pat.CaptureCount() >= 2 {
				g2, ok2 := m.GroupString(tc.subj, 2)
				if ok2 != tc.wantG2Set || g2 != tc.wantG2 {
					t.Fatalf("Group 2 = (%q, %v), want (%q, %v)", g2, ok2, tc.wantG2, tc.wantG2Set)
				}
			}
		})
	}

	// DFA rejects subroutine capture-group argument lists with RuntimeErrorDFAUItem.
	dfaPat, err := pcre.Compile(ctx, cpol, `^(?1(2))(?(DEFINE)(a(.)b))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile DFA pattern failed: %v", err)
	}
	_, _, err = dfaPat.DFAMatch(ctx, epol, "axb", pcre.DFAMatchConfig{})
	var pre *pcre.PatternRuntimeError
	if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFAUItem {
		t.Fatalf("DFAMatch on (?1(2)) = %v, want RuntimeErrorDFAUItem", err)
	}

	// Callout after subroutine with capture-group arguments observes restored
	// caller CaptureLast and updated CaptureTop covering kept groups.
	calloutPat, err := pcre.Compile(ctx, cpol, `^(a)(?2(3))(?C1)(?(DEFINE)(b(c)(d)))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile callout pattern failed: %v", err)
	}
	var gotCapLast, gotCapTop int
	var gotG3 pcre.Span
	_, ok, err := calloutPat.Find(ctx, epol, "abcd", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			gotCapLast = v.CaptureLast()
			gotCapTop = v.CaptureTop()
			gotG3, _ = v.Capture(3)
			return pcre.CalloutPass()
		},
	})
	if err != nil || !ok {
		t.Fatalf("Find callout pattern ok=%v, err=%v", ok, err)
	}
	if gotCapLast != 1 || gotCapTop != 4 || !gotG3.IsSet() || gotG3.Start != 2 || gotG3.End != 3 {
		t.Fatalf("callout after (?2(3)): capLast=%d capTop=%d g3=%+v, want capLast=1 capTop=4 g3={2 3}", gotCapLast, gotCapTop, gotG3)
	}

	// Compile-error diagnostics on malformed subroutine capture-group argument lists.
	errCases := []struct {
		pat      string
		wantCode pcre.CompileErrorCode
		wantOff  int
	}{
		{pat: `(?R0(1,2!`, wantCode: pcre.CompileErrParensQueryRMissingClosing, wantOff: 3},
		{pat: `(?1(1,0))()`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 7},
		{pat: `(?1(1,+2))()`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 6},
		{pat: `(?1(<name>))`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 3},
		{pat: `(?1(<name>))()`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 5},
		{pat: `(?(DEFINE)((Sat)urday))(?1()),\2`, wantCode: pcre.CompileErrExpectedCaptureGroup, wantOff: 27},
		{pat: `(?(DEFINE)(?<fn>(?<ret>Sat)urday))\g<fn('ret')>,\k<ret>`, wantCode: pcre.CompileErrMissingNameTerminator, wantOff: 39},
		{pat: `(a)(?<=(?1(1)))`, wantCode: pcre.CompileErrLookbehindNotFixedLength, wantOff: 3},
		{pat: `(?<=(?1(2)))(a)`, wantCode: pcre.CompileErrLookbehindNotFixedLength, wantOff: 0},
		{pat: `(a{60000})(?<=(a{10000})(?1(1)))`, wantCode: pcre.CompileErrLookbehindTooLong, wantOff: 10},
	}
	for _, ec := range errCases {
		_, err := pcre.Compile(ctx, cpol, ec.pat, pcre.CompileConfig{})
		var ce *pcre.CompileError
		if !errors.As(err, &ce) || ce.Code != ec.wantCode || ce.Offset != ec.wantOff {
			t.Fatalf("Compile(%q) = %v (ce=%+v), want code=%d at offset=%d", ec.pat, err, ce, ec.wantCode, ec.wantOff)
		}
	}
}

func TestByteDefaultAndUTFActivation(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// By default, inputs are raw 8-bit bytes: '.' matches 1 byte even on invalid UTF-8 (0xFF)
	// or multi-byte UTF-8 ('é' = 0xC3 0xA9, length 2).
	patByte, err := pcre.Compile(ctx, cpol, `^.$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(^.$) failed: %v", err)
	}
	if ok, err := patByte.MatchesBytes(ctx, epol, []byte{0xFF}, pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("byte-mode ^.$ on 0xFF = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := patByte.Matches(ctx, epol, "é", pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("byte-mode ^.$ on 2-byte UTF-8 'é' = (%v, %v), want (false, nil)", ok, err)
	}

	// With OptUTF or (*UTF), '.' matches a full multi-byte UTF-8 code point.
	for _, patStr := range []string{`^.$`, `(*UTF)^.$`} {
		cfg := pcre.CompileConfig{}
		if !strings.HasPrefix(patStr, "(*UTF)") {
			cfg.UTF = true
		}
		patUTF, err := pcre.Compile(ctx, cpol, patStr, cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", patStr, err)
		}
		m, ok, err := patUTF.Find(ctx, epol, "é", pcre.MatchConfig{})
		if err != nil || !ok || m.Span() != (pcre.Span{Start: 0, End: 2}) {
			t.Fatalf("UTF-mode %q on 'é' = (%+v, %v, %v), want span [0, 2]", patStr, m.Span(), ok, err)
		}
	}
}

func TestUTFUCPOrthogonality(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// Enabling UTF alone must NOT enable UCP for \w, \d, \s, \b, or [[:alpha:]].
	patUTF, err := pcre.Compile(ctx, cpol, `(*UTF)^(?:\w|\d|\s|[[:alpha:]])$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// Non-ASCII letters/digits/spaces must NOT match \w, \d, \s, or [[:alpha:]] when UCP is not enabled.
	for _, nonASCII := range []string{"é", "Ω", "٠", "\u2000"} {
		ok, err := patUTF.Matches(ctx, epol, nonASCII, pcre.MatchConfig{})
		if err != nil || ok {
			t.Fatalf("UTF-without-UCP matched %q: ok=%v, err=%v", nonASCII, ok, err)
		}
	}

	if err := quick.Check(func(raw uint16) bool {
		// Code points in 0x0100..0x07FF are multi-byte UTF-8 non-ASCII characters.
		cp := rune(0x0100 + (raw % 0x0700))
		s := string(cp)
		ok, err := patUTF.Matches(ctx, epol, s, pcre.MatchConfig{})
		return err == nil && !ok
	}, nil); err != nil {
		t.Fatalf("UTF/UCP orthogonality property failed: %v", err)
	}
}

func TestEmbeddedNULBytes(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// Pattern and subject containing literal NUL (0x00) bytes.
	pat, err := pcre.Compile(ctx, cpol, "a\x00b\\x00c", pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile with NUL bytes failed: %v", err)
	}
	subj := "xxa\x00b\x00cyy"
	m, ok, err := pat.Find(ctx, epol, subj, pcre.MatchConfig{})
	if err != nil || !ok || m.Span() != (pcre.Span{Start: 2, End: 7}) {
		t.Fatalf("Find on NUL subject = (%+v, %v, %v), want [2, 7]", m.Span(), ok, err)
	}

	if err := quick.Check(func(prefix, suffix []byte) bool {
		p := append(append([]byte(nil), prefix...), 0x00, 'Z', 0x00)
		s := append(append([]byte(nil), p...), suffix...)
		quoted := pcre.QuoteMetaBytes(p)
		compiled, err := pcre.CompileBytes(ctx, cpol, quoted, pcre.CompileConfig{})
		if err != nil {
			return false
		}
		m, ok, err := compiled.FindBytes(ctx, epol, s, pcre.MatchConfig{})
		return err == nil && ok && m.Span().Start == 0 && m.Span().End == len(p)
	}, nil); err != nil {
		t.Fatalf("Embedded NUL property failed: %v", err)
	}
}

func TestNewlineAndBSRConventions(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// Default is LF for '.' and '^'/'$' and BSR_UNICODE for \R.
	patDot, err := pcre.Compile(ctx, cpol, `.`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(.) failed: %v", err)
	}
	if ok, _ := patDot.Matches(ctx, epol, "\n", pcre.MatchConfig{}); ok {
		t.Fatal("default '.' must not match LF")
	}
	if ok, _ := patDot.Matches(ctx, epol, "\r", pcre.MatchConfig{}); !ok {
		t.Fatal("default '.' must match CR when newline is LF")
	}

	// (*CRLF) makes \r\n the newline sequence, so '.' matches bare \n and bare \r,
	// and multiline '^' matches after \r\n.
	patCRLF, err := pcre.Compile(ctx, cpol, `(*CRLF)(?m)^b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*CRLF)(?m)^b) failed: %v", err)
	}
	if patCRLF.EffectiveNewline() != pcre.NewlineCRLF {
		t.Fatalf("EffectiveNewline() = %v, want NewlineCRLF", patCRLF.EffectiveNewline())
	}
	if ok, _ := patCRLF.Matches(ctx, epol, "a\nb", pcre.MatchConfig{}); ok {
		t.Fatal("(*CRLF)(?m)^b must not match after bare LF")
	}
	if ok, _ := patCRLF.Matches(ctx, epol, "a\r\nb", pcre.MatchConfig{}); !ok {
		t.Fatal("(*CRLF)(?m)^b must match after CRLF")
	}

	// \R under BSR_UNICODE vs (*BSR_ANYCRLF): 0x85 matches under BSR_UNICODE but not BSR_ANYCRLF.
	patBSRUni, _ := pcre.Compile(ctx, cpol, `^\R$`, pcre.CompileConfig{})
	patBSRCRLF, _ := pcre.Compile(ctx, cpol, `(*BSR_ANYCRLF)^\R$`, pcre.CompileConfig{})
	if ok, _ := patBSRUni.MatchesBytes(ctx, epol, []byte{0x85}, pcre.MatchConfig{}); !ok {
		t.Fatal("default \\R (BSR_UNICODE) should match 0x85 in byte mode")
	}
	if ok, _ := patBSRCRLF.MatchesBytes(ctx, epol, []byte{0x85}, pcre.MatchConfig{}); ok {
		t.Fatal("(*BSR_ANYCRLF) \\R should not match 0x85")
	}
	if m, ok, _ := patBSRCRLF.Find(ctx, epol, "\r\n", pcre.MatchConfig{}); !ok || m.Span().End != 2 {
		t.Fatalf("\\R on CRLF = (%+v, %v), want [0, 2]", m.Span(), ok)
	}
}

func TestStructuredErrorTaxonomy(t *testing.T) {
	errs := []struct {
		err      error
		sentinel error
	}{
		{&pcre.CompileError{Code: pcre.CompileErrMissingClosingParenthesis, Offset: 1, Message: "missing )"}, pcre.ErrCompile},
		{&pcre.LimitError{Phase: pcre.PhaseMatch, Kind: pcre.LimitWork, Limit: 10, Message: "work limit"}, pcre.ErrLimitExceeded},
		{&pcre.ConfigError{Kind: pcre.ConfigErrorInvalidPolicy, Message: "bad policy"}, pcre.ErrInvalidConfig},
		{&pcre.CalloutError{AbortCode: 1, CalloutNumber: 2, PatternPosition: 3, SubjectOffset: 4, Message: "aborted"}, pcre.ErrCalloutAbort},
		{&pcre.PatternRuntimeError{Kind: pcre.RuntimeErrorRecurseLoop, SubjectOffset: 5, Message: "recurse loop"}, pcre.ErrPatternRuntime},
		{&pcre.ReplacementError{Kind: pcre.ReplacementErrorSyntax, Offset: 6, Message: "bad $"}, pcre.ErrReplacement},
		{&pcre.MatchSpanError{Start: 5, End: 3, PriorEnd: 0, Message: "retrograde"}, pcre.ErrMatchSpan},
	}

	for _, tc := range errs {
		if !errors.Is(tc.err, tc.sentinel) {
			t.Fatalf("errors.Is(%T, %v) = false, want true", tc.err, tc.sentinel)
		}
		if tc.err.Error() == "" {
			t.Fatalf("%T.Error() is empty", tc.err)
		}
	}
}

func TestCompileErrorPrecedenceAndMultiFault(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	// 1. UTF-8 pattern validation runs BEFORE syntax scan: invalid UTF-8 at offset 6
	// in a pattern that also has an unclosed '(' at the end must report CompileErrBadUTF8Pattern at offset 6.
	_, err := pcre.CompileBytes(ctx, cpol, []byte{'(', '*', 'U', 'T', 'F', ')', 0xff, '('}, pcre.CompileConfig{})
	var ce *pcre.CompileError
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrBadUTF8Pattern || ce.Offset != 6 {
		t.Fatalf("UTF-8 precedence: got %v (ce=%+v), want CompileErrBadUTF8Pattern at offset 6", err, ce)
	}

	// 2. Pass 1 structural scan runs BEFORE Pass 2 semantic backref resolution:
	// In `\9(a`, `\9` is a reference to non-existent group 9 (Pass 2), while `(` is unclosed (Pass 1).
	// Pass 1 catches the unclosed `(` at offset 4 first!
	_, err = pcre.Compile(ctx, cpol, `\9(a`, pcre.CompileConfig{})
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrMissingClosingParenthesis || ce.Offset != 4 {
		t.Fatalf("Pass 1 vs Pass 2 precedence on \\9(a: got %v (ce=%+v), want CompileErrMissingClosingParenthesis at offset 4", err, ce)
	}

	// 3. Forward reference `\10` with 10 later groups is resolved as a backreference,
	// whereas `\10` with fewer than 10 groups is parsed as octal `\10` (0x08)!
	patOct, err := pcre.Compile(ctx, cpol, `^\10$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(^\\10$) with 0 groups should parse \\10 as octal 0x08, got: %v", err)
	}
	if ok, _ := patOct.MatchesBytes(ctx, pcre.DefaultExecPolicy(), []byte{0x08}, pcre.MatchConfig{}); !ok {
		t.Fatal("^\\10$ with 0 groups should match byte 0x08")
	}

	patRef10, err := pcre.Compile(ctx, cpol, `(?:(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)|\10)+`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("\\10 with 10 groups should be resolved as backreference, got: %v", err)
	}
	if ok, _ := patRef10.Matches(ctx, pcre.DefaultExecPolicy(), "abcdefghijj", pcre.MatchConfig{}); !ok {
		t.Fatal("\\10 with 10 groups should match group 10 ('j')")
	}
}

func TestExplicitCompilePolicyAndFreshAccounting(t *testing.T) {
	ctx := context.Background()

	// Zero-value CompilePolicy must be rejected with *ConfigError.
	var zeroPol pcre.CompilePolicy
	if zeroPol.IsInitialized() {
		t.Fatal("zero-value CompilePolicy must not report IsInitialized()")
	}
	if _, err := pcre.Compile(ctx, zeroPol, "abc", pcre.CompileConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("Compile with zero CompilePolicy = %v, want ErrInvalidConfig", err)
	}

	// Reusing a tightly budgeted CompilePolicy across repeated/concurrent compilations
	// starts with fresh accounting every time.
	tightPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](50),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](4096),
		MaxParensNest:  pcre.BoundedLimit[uint32](10),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy failed: %v", err)
	}
	for i := 0; i < 20; i++ {
		if _, err := pcre.Compile(ctx, tightPol, "abc", pcre.CompileConfig{}); err != nil {
			t.Fatalf("iteration %d reusing tightPol failed: %v", i, err)
		}
	}
}

func TestCompileBudgetEnforcement(t *testing.T) {
	ctx := context.Background()

	// Work limit exceeded.
	workPol, _ := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](5),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		MaxParensNest:  pcre.BoundedLimit[uint32](250),
	})
	if _, err := pcre.Compile(ctx, workPol, "abcdefghij", pcre.CompileConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("expected work LimitError, got %v", err)
	}

	// Memory limit exceeded.
	memPol, _ := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](64),
		MaxParensNest:  pcre.BoundedLimit[uint32](250),
	})
	if _, err := pcre.Compile(ctx, memPol, "[a-z][0-9]", pcre.CompileConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("expected memory LimitError, got %v", err)
	}

	// Parentheses nesting depth exceeded.
	nestPol, _ := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		MaxParensNest:  pcre.BoundedLimit[uint32](3),
	})
	_, err := pcre.Compile(ctx, nestPol, "((((a))))", pcre.CompileConfig{})
	var limErr *pcre.LimitError
	if !errors.As(err, &limErr) || limErr.Phase != pcre.PhaseCompile || limErr.Kind != pcre.LimitParensNest {
		t.Fatalf("expected PhaseCompile LimitParensNest, got %v", err)
	}
}

func TestCompileCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	for _, pol := range []pcre.CompilePolicy{pcre.DefaultCompilePolicy(), pcre.UnlimitedCompilePolicy()} {
		pat, err := pcre.Compile(ctx, pol, "abc", pcre.CompileConfig{})
		if !errors.Is(err, context.Canceled) || pat != nil {
			t.Fatalf("Compile with canceled context = (%v, %v), want (nil, context.Canceled)", pat, err)
		}
	}
}

func TestCompileOptionValidation(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	badConfigs := []pcre.CompileConfig{
		{UTF: true, NeverUTF: true},
		{UCP: true, NeverUCP: true},
		{Literal: true, Extended: true},
		{Newline: pcre.NewlineMode(99)},
		{BSR: pcre.BSRMode(99)},
	}
	for i, cfg := range badConfigs {
		if _, err := pcre.Compile(ctx, cpol, "a", cfg); !errors.Is(err, pcre.ErrInvalidConfig) {
			t.Fatalf("case %d: expected ErrInvalidConfig, got %v", i, err)
		}
	}

	// (*UTF) in pattern with OptNeverUTF in config -> CompileError CompileErrUTFOptionNotAllowed.
	_, err := pcre.Compile(ctx, cpol, "(*UTF)a", pcre.CompileConfig{NeverUTF: true})
	var ce *pcre.CompileError
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrUTFOptionNotAllowed {
		t.Fatalf("(*UTF) with OptNeverUTF = %v, want CompileErrUTFOptionNotAllowed", err)
	}
}

func TestImmutablePatternConcurrentExecution(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	patBytes := []byte(`(?<first>[a-z]+)-(?<second>[0-9]+)`)
	pat, err := pcre.CompileBytes(ctx, cpol, patBytes, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("CompileBytes failed: %v", err)
	}
	// Mutating caller's pattern byte slice after compilation must not affect pat.
	patBytes[0] = ')'

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				m, ok, err := pat.Find(ctx, epol, "abc-123", pcre.MatchConfig{})
				if err != nil || !ok || m.Span() != (pcre.Span{Start: 0, End: 7}) {
					t.Errorf("concurrent Find failed: %+v, %v, %v", m, ok, err)
				}
				_ = pat.GroupNames()
				_ = pat.GroupNumbers("first")
			}
		}()
	}
	wg.Wait()

	if err := quick.Check(func(s string) bool {
		names := pat.GroupNames()
		if len(names) > 0 {
			names[0] = "mutated"
		}
		nums := pat.GroupNumbers("first")
		if len(nums) > 0 {
			nums[0] = 999
		}
		_, _, err := pat.Find(ctx, epol, s, pcre.MatchConfig{})
		return err == nil && pat.GroupNames()[0] == "first" && pat.GroupNumbers("first")[0] == 1
	}, nil); err != nil {
		t.Fatalf("ImmutablePattern property failed: %v", err)
	}
}

func TestNoGlobalPatternCache(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	if err := quick.Check(func(lit byte) bool {
		q := pcre.QuoteMeta(string([]byte{lit}))
		p1, err1 := pcre.Compile(ctx, cpol, q, pcre.CompileConfig{})
		p2, err2 := pcre.Compile(ctx, cpol, q, pcre.CompileConfig{})
		return err1 == nil && err2 == nil && p1 != nil && p2 != nil && p1 != p2
	}, nil); err != nil {
		t.Fatalf("NoGlobalPatternCache property failed: %v", err)
	}
}

func TestCompileEagerPreparation(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	pat, err := pcre.Compile(ctx, cpol, `abc([0-9]{2,4})`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if pat.MinMatchLength() != 5 {
		t.Fatalf("MinMatchLength() = %d, want 5", pat.MinMatchLength())
	}
	if pat.CaptureCount() != 1 {
		t.Fatalf("CaptureCount() = %d, want 1", pat.CaptureCount())
	}
}

func TestCompileMetadataAndPatternLimits(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	patStr := `(*CR)(*BSR_ANYCRLF)(*LIMIT_MATCH=500)(*LIMIT_MATCH=200)(*LIMIT_DEPTH=80)(*LIMIT_HEAP=50)(?|(?<a>x)(?<b>y)|(?<a>z))(?J)(?<a>q)(?<c>w)`
	pat, err := pcre.Compile(ctx, cpol, patStr, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if pat.CaptureCount() != 4 {
		t.Fatalf("CaptureCount() = %d, want 4", pat.CaptureCount())
	}
	wantNames := []string{"a", "b", "c"}
	if got := pat.GroupNames(); !slicesEqual(got, wantNames) {
		t.Fatalf("GroupNames() = %v, want %v", got, wantNames)
	}
	if got := pat.GroupNumbers("a"); !slicesEqual(got, []int{1, 3}) {
		t.Fatalf("GroupNumbers(\"a\") = %v, want [1 3]", got)
	}
	if pat.EffectiveNewline() != pcre.NewlineCR {
		t.Fatalf("EffectiveNewline() = %v, want NewlineCR", pat.EffectiveNewline())
	}
	if pat.EffectiveBSR() != pcre.BSRAnyCRLF {
		t.Fatalf("EffectiveBSR() = %v, want BSRAnyCRLF", pat.EffectiveBSR())
	}
	lim := pat.PatternLimits()
	ml, hasML := lim.MatchLimit()
	dl, hasDL := lim.DepthLimit()
	hl, hasHL := lim.HeapLimitKiB()
	if !hasML || ml != 200 || !hasDL || dl != 80 || !hasHL || hl != 50 {
		t.Fatalf("PatternLimits() = (%d/%v, %d/%v, %d/%v), want Match=200, Depth=80, Heap=50", ml, hasML, dl, hasDL, hl, hasHL)
	}
	var zeroLim pcre.PatternLimits
	if v, ok := zeroLim.MatchLimit(); ok || v != 0 {
		t.Fatalf("zero PatternLimits.MatchLimit() = (%d, %v), want (0, false)", v, ok)
	}
	if v, ok := zeroLim.DepthLimit(); ok || v != 0 {
		t.Fatalf("zero PatternLimits.DepthLimit() = (%d, %v), want (0, false)", v, ok)
	}
	if v, ok := zeroLim.HeapLimitKiB(); ok || v != 0 {
		t.Fatalf("zero PatternLimits.HeapLimitKiB() = (%d, %v), want (0, false)", v, ok)
	}
}

func slicesEqual[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestSubjectTypesStringAndBytesEquivalence(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `([a-z]+)=([0-9]+)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	s := "foo=12, bar=345"
	b := []byte(s)

	ms, oks, errs := pat.Find(ctx, epol, s, pcre.MatchConfig{})
	mb, okb, errb := pat.FindBytes(ctx, epol, b, pcre.MatchConfig{})
	if errs != nil || errb != nil || oks != okb || ms.Span() != mb.Span() {
		t.Fatalf("Find vs FindBytes mismatch: (%+v, %v, %v) vs (%+v, %v, %v)", ms, oks, errs, mb, okb, errb)
	}

	alls, errs := pat.FindAll(ctx, epol, s, -1, pcre.MatchConfig{})
	allb, errb := pat.FindAllBytes(ctx, epol, b, -1, pcre.MatchConfig{})
	if errs != nil || errb != nil || len(alls) != len(allb) || len(alls) != 2 {
		t.Fatalf("FindAll vs FindAllBytes mismatch: %v vs %v", alls, allb)
	}
}

func TestSubjectBorrowingAndResultIndependence(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `([a-z]+)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	if err := quick.Check(func(raw []byte) bool {
		subj := append([]byte("prefix_abc_suffix"), raw...)
		m, ok, err := pat.FindBytes(ctx, epol, subj, pcre.MatchConfig{})
		if err != nil || !ok {
			return false
		}
		wantSpan := m.Span()
		// Mutate caller's subject buffer after FindBytes completes; offset-only Match must not change.
		for i := range subj {
			subj[i] = '0'
		}
		return m.Span() == wantSpan && m.StartChar() == wantSpan.Start
	}, nil); err != nil {
		t.Fatalf("SubjectBorrowing property failed: %v", err)
	}
}

func TestSubjectViewsCapacityRestriction(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `([a-z]+),`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	subj := []byte("abc,def,ghi")
	m, ok, err := pat.FindBytes(ctx, epol, subj, pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("FindBytes failed: %v, %v", ok, err)
	}

	view, ok := m.GroupBytes(subj, 1)
	if !ok || string(view) != "abc" {
		t.Fatalf("GroupBytes(1) = (%q, %v), want (\"abc\", true)", view, ok)
	}
	if cap(view) != len(view) {
		t.Fatalf("cap(view) = %d, want len(view) = %d", cap(view), len(view))
	}
	// Appending to view must allocate a new backing array and NOT overwrite subj[3] (',').
	_ = append(view, 'Z')
	if string(subj) != "abc,def,ghi" {
		t.Fatalf("append to GroupBytes view corrupted subject: %q", subj)
	}

	// SplitBytes views must also have cap == len.
	sepPat, _ := pcre.Compile(ctx, cpol, `,`, pcre.CompileConfig{})
	fields, err := sepPat.SplitBytes(ctx, epol, subj, -1, pcre.MatchConfig{})
	if err != nil || len(fields) != 3 {
		t.Fatalf("SplitBytes = (%v, %v), want 3 fields", fields, err)
	}
	for i, f := range fields {
		if cap(f) != len(f) {
			t.Fatalf("field %d cap = %d, want len = %d", i, cap(f), len(f))
		}
	}
	_ = append(fields[0], 'X')
	if string(subj) != "abc,def,ghi" {
		t.Fatalf("append to SplitBytes field corrupted subject: %q", subj)
	}
}

func TestExplicitExecPolicyAndFreshAccounting(t *testing.T) {
	ctx := context.Background()
	pat, _ := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `a+`, pcre.CompileConfig{})

	var zeroExec pcre.ExecPolicy
	if zeroExec.IsInitialized() {
		t.Fatal("zero-value ExecPolicy must not report IsInitialized()")
	}
	if _, err := pat.Matches(ctx, zeroExec, "aaa", pcre.MatchConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("Matches with zero ExecPolicy = %v, want ErrInvalidConfig", err)
	}
	m, ok, err := pat.Find(ctx, pcre.DefaultExecPolicy(), "aaa", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(aaa) = (%v, %v), want (true, nil)", ok, err)
	}
	if _, err := pat.Expand(ctx, zeroExec, "aaa", m, "$0", pcre.ExpandConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("Expand with zero ExecPolicy = %v, want ErrInvalidConfig", err)
	}
	if _, err := pat.ExpandBytes(ctx, zeroExec, []byte("aaa"), m, []byte("$0"), pcre.ExpandConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ExpandBytes with zero ExecPolicy = %v, want ErrInvalidConfig", err)
	}

	pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](20),
		MaxDepth:       pcre.BoundedLimit[uint64](10),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](4096),
	})
	for i := 0; i < 25; i++ {
		ok, err := pat.Matches(ctx, pol, "aaa", pcre.MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("iter %d with reused ExecPolicy failed: ok=%v, err=%v", i, ok, err)
		}
	}
}

func TestEffectiveExecLimitsMinimumRule(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	// Pattern with (*LIMIT_MATCH=3) must fail on a backtracking subject even under UnlimitedExecPolicy.
	patDir, err := pcre.Compile(ctx, cpol, `(*LIMIT_MATCH=3)(?:a|aa)+$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	_, err = patDir.Matches(ctx, pcre.UnlimitedExecPolicy(), "aaaaaaaaaaz", pcre.MatchConfig{})
	var limErr *pcre.LimitError
	if !errors.As(err, &limErr) || limErr.Kind != pcre.LimitWork || !limErr.FromPatternDirective || limErr.Limit != 3 {
		t.Fatalf("expected LimitWork=3 from pattern directive, got %v", err)
	}

	// Tighter caller policy (MaxWork=2) overrides looser (*LIMIT_MATCH=100).
	patLoose, _ := pcre.Compile(ctx, cpol, `(*LIMIT_MATCH=100)(?:a|aa)+$`, pcre.CompileConfig{})
	tightPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](2),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	_, err = patLoose.Matches(ctx, tightPol, "aaaaaaaaaaz", pcre.MatchConfig{})
	if !errors.As(err, &limErr) || limErr.Kind != pcre.LimitWork || limErr.FromPatternDirective || limErr.Limit != 2 {
		t.Fatalf("expected LimitWork=2 from caller policy, got %v", err)
	}
}

func TestZeroExecLimitsFailAtEntry(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	patLit, _ := pcre.Compile(ctx, cpol, `abcdef`, pcre.CompileConfig{Literal: true})

	zeroMemPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](0),
	})
	if _, err := patLit.Matches(ctx, zeroMemPol, "", pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("zero memory policy must fail at entry even on short subject, got %v", err)
	}

	zeroWorkPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](0),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if _, err := patLit.Matches(ctx, zeroWorkPol, "", pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("zero work policy must fail at entry, got %v", err)
	}
	if _, err := patLit.Split(ctx, zeroWorkPol, "abcdef", 0, pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("zero work policy must fail at Split(n=0) entry, got %v", err)
	}

	zeroDepthPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.BoundedLimit[uint64](0),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if _, err := patLit.Matches(ctx, zeroDepthPol, "abcdef", pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("zero depth policy must fail at entry, got %v", err)
	}

	// (*LIMIT_HEAP=0) in pattern must also fail immediately under UnlimitedExecPolicy.
	patZeroHeap, err := pcre.Compile(ctx, cpol, `(*LIMIT_HEAP=0)abcdef`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*LIMIT_HEAP=0)abcdef) failed: %v", err)
	}
	if _, err := patZeroHeap.Matches(ctx, pcre.UnlimitedExecPolicy(), "", pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("(*LIMIT_HEAP=0) must fail at match entry, got %v", err)
	}
}

func TestScratchIsolationAndBudgetBound(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	pat, _ := pcre.Compile(ctx, cpol, `(a|b)*(a|c)*$`, pcre.CompileConfig{})

	// First run with large budget to populate sync.Pool with a deep scratch buffer.
	_, _, _ = pat.Find(ctx, pcre.DefaultExecPolicy(), "abababababababab", pcre.MatchConfig{})

	// Subsequent run with DepthLimit = 1 must still enforce DepthLimit = 1 despite pooled capacity.
	smallDepthPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.BoundedLimit[uint64](1),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if _, _, err := pat.Find(ctx, smallDepthPol, "abababababababab", pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("expected pooled scratch to still enforce MaxDepth=1, got %v", err)
	}

	if err := quick.Check(func(s string) bool {
		_, _, err := pat.Find(ctx, pcre.DefaultExecPolicy(), s, pcre.MatchConfig{})
		return err == nil
	}, nil); err != nil {
		t.Fatalf("ScratchIsolation property failed: %v", err)
	}
}

func TestExecLimitAccounting(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	pat, _ := pcre.Compile(ctx, cpol, `(a+)+b`, pcre.CompileConfig{})

	// Tight work limit on catastrophic backtracking input must return LimitError, never (false, nil).
	workPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](200),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	matched, err := pat.Matches(ctx, workPol, "aaaaaaaaaaaaaaaaaaaaaacb", pcre.MatchConfig{})
	if matched || !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("expected (false, ErrLimitExceeded), got (%v, %v)", matched, err)
	}

	// Non-zero memory limit smaller than base VM scratch allocation must fail in acquireVMExec
	// even when subjLen < minMatchLen causes runPrefilterVMSearch to exit before any VM work step.
	tinyMemPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](16),
	})
	if matched, err := pat.Matches(ctx, tinyMemPol, "", pcre.MatchConfig{}); matched || !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("expected (false, ErrLimitExceeded) for MaxMemoryBytes=16, got (%v, %v)", matched, err)
	}
}

func TestMatchCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	pat, _ := pcre.Compile(context.Background(), pcre.DefaultCompilePolicy(), `a+`, pcre.CompileConfig{})
	if _, err := pat.Matches(ctx, pcre.DefaultExecPolicy(), "aaa", pcre.MatchConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Matches with canceled context = %v, want context.Canceled", err)
	}

	// Cancellation inside a VM callout must be observed immediately after the callout
	// returns, before subsequent matching steps complete the match.
	calloutCtx, calloutCancel := context.WithCancel(context.Background())
	patCallout, err := pcre.Compile(context.Background(), pcre.DefaultCompilePolicy(), `(?C1)a`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?C1)a) failed: %v", err)
	}
	var seen []uint32
	_, matched, err := patCallout.Find(calloutCtx, pcre.DefaultExecPolicy(), "a", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			seen = append(seen, v.CalloutNumber())
			calloutCancel()
			return pcre.CalloutPass()
		},
	})
	if matched || !errors.Is(err, context.Canceled) {
		t.Fatalf("Find canceled inside callout = (matched=%v, err=%v), want (false, context.Canceled)", matched, err)
	}
	if len(seen) != 1 || seen[0] != 1 {
		t.Fatalf("seen callouts = %v, want [1]", seen)
	}

	// Bulk step accounting in (?s).{100} under MaxWork=5 must fail with LimitWork
	// without polling ctx.Err() past the work limit boundary.
	patDotAll100, err := pcre.Compile(context.Background(), pcre.DefaultCompilePolicy(), `(?s).{100}`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?s).{100}) failed: %v", err)
	}
	work5Pol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](5),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(MaxWork=5) failed: %v", err)
	}
	cdCtx := &countdownCancelCtx{Context: context.Background(), remaining: 2}
	_, matched, err = patDotAll100.Find(cdCtx, work5Pol, strings.Repeat("a", 100), pcre.MatchConfig{})
	var limErr *pcre.LimitError
	if matched || !errors.As(err, &limErr) || limErr.Kind != pcre.LimitWork || limErr.Limit != 5 {
		t.Fatalf("Find((?s).{100}, MaxWork=5) = (matched=%v, err=%v), want LimitWork=5", matched, err)
	}
}

func TestBooleanQueryMatches(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, _ := pcre.Compile(ctx, cpol, `(?i)^hello\s+([0-9]+)$`, pcre.CompileConfig{})
	ok, err := pat.Matches(ctx, epol, "HELLO 42", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Matches(\"HELLO 42\") = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = pat.Matches(ctx, epol, "HELLO world", pcre.MatchConfig{})
	if err != nil || ok {
		t.Fatalf("Matches(\"HELLO world\") = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestSingleResultFind(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, _ := pcre.Compile(ctx, cpol, `([a-z]+)=([0-9]+)?`, pcre.CompileConfig{})
	m, ok, err := pat.Find(ctx, epol, "key=", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(\"key=\") = (%+v, %v, %v), want match", m, ok, err)
	}
	if got, ok := m.GroupString("key=", 1); !ok || got != "key" {
		t.Fatalf("group 1 = (%q, %v), want (\"key\", true)", got, ok)
	}
	if sp, ok := m.Group(2); ok || sp.IsSet() || sp.Start != -1 || sp.End != -1 {
		t.Fatalf("unset group 2 = (%+v, %v), want ({-1, -1}, false)", sp, ok)
	}

	// No match returns (Match{}, false, nil).
	_, ok, err = pat.Find(ctx, epol, "12345", pcre.MatchConfig{})
	if err != nil || ok {
		t.Fatalf("Find(\"12345\") = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestCaptureSemanticsAndNamedGroups(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// Distinguish unset group 1 from empty-matching group 2, and test duplicate named groups.
	pat, err := pcre.Compile(ctx, cpol, `(?J)(?:(?<val>a)|(?<val>))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	m, ok, err := pat.Find(ctx, epol, "b", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find failed: %v, %v", ok, err)
	}
	// Group 1 is unset; Group 2 matched 0 bytes at [0, 0].
	if g1, ok1 := m.Group(1); ok1 || g1.IsSet() {
		t.Fatalf("Group(1) = (%+v, %v), want unset", g1, ok1)
	}
	if g2, ok2 := m.Group(2); !ok2 || !g2.IsSet() || g2.Start != 0 || g2.End != 0 {
		t.Fatalf("Group(2) = (%+v, %v), want {0, 0}", g2, ok2)
	}
	// GroupByName("val") returns the first set group with name "val" (group 2).
	if gn, okn := m.GroupByName("val"); !okn || gn != pcre.NewSpan(0, 0) {
		t.Fatalf("GroupByName(\"val\") = (%+v, %v), want {0, 0}", gn, okn)
	}
	allVal := m.GroupsByName("val")
	if len(allVal) != 2 || allVal[0].IsSet() || !allVal[1].IsSet() {
		t.Fatalf("GroupsByName(\"val\") = %+v, want [unset, set]", allVal)
	}

	if err := quick.Check(func(s string) bool {
		m, ok, err := pat.Find(ctx, epol, s, pcre.MatchConfig{})
		if err != nil || !ok {
			return false
		}
		for i := 0; i < m.GroupCount(); i++ {
			sp, set := m.Group(i)
			if set {
				if sp.Start < 0 || sp.End < sp.Start || sp.End > len(s) {
					return false
				}
			} else if sp.Start != -1 || sp.End != -1 {
				return false
			}
		}
		return true
	}, nil); err != nil {
		t.Fatalf("CaptureSemantics property failed: %v", err)
	}
}

func TestEmptyMatchContinuationParity(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// /a*/ on "aba":
	// Match 0: [0, 1] ("a") -> normal advance to 1
	// Match 1: [1, 1] ("")  -> empty retry at 1 with NOTEMPTY_ATSTART -> finds [2, 3] ("a")
	// Match 2: [2, 3] ("a") -> normal advance to 3
	// Match 3: [3, 3] ("")  -> end == len(subject), terminates!
	pat, _ := pcre.Compile(ctx, cpol, `a*`, pcre.CompileConfig{})
	matches, err := pat.FindAll(ctx, epol, "aba", -1, pcre.MatchConfig{})
	if err != nil {
		t.Fatalf("FindAll(a*, \"aba\") failed: %v", err)
	}
	want := []pcre.Span{
		{Start: 0, End: 1},
		{Start: 1, End: 1},
		{Start: 2, End: 3},
		{Start: 3, End: 3},
	}
	if len(matches) != len(want) {
		t.Fatalf("len(matches) = %d, want %d: %+v", len(matches), len(want), matches)
	}
	for i, w := range want {
		if matches[i].Span() != w {
			t.Fatalf("matches[%d].Span() = %+v, want %+v", i, matches[i].Span(), w)
		}
	}
}

func TestLazyIteratorAndScratchRelease(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, _ := pcre.Compile(ctx, cpol, `[0-9]+`, pcre.CompileConfig{})
	it := pat.FindIter(ctx, epol, "12 34 56", pcre.MatchConfig{})
	if !it.Next() || it.Match().Span() != (pcre.Span{Start: 0, End: 2}) {
		t.Fatalf("first Next() = %+v, err=%v", it.Match(), it.Err())
	}
	// Early Close() releases scratch and stops subsequent Next() calls.
	it.Close()
	if it.Next() {
		t.Fatal("Next() after Close() must return false")
	}
}

func TestRangeOverFunctionAll(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, _ := pcre.Compile(ctx, cpol, `[a-z]+`, pcre.CompileConfig{})
	seq := pat.All(ctx, epol, "one two three", pcre.MatchConfig{})

	// First traversal with early break.
	count := 0
	for m, err := range seq {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if m.Span().Start != 0 {
			t.Fatalf("unexpected first span: %+v", m.Span())
		}
		count++
		break
	}
	if count != 1 {
		t.Fatalf("count = %d, want 1", count)
	}

	// Second traversal of the same seq starts a fresh search.
	var words []string
	for m, err := range seq {
		if err != nil {
			t.Fatalf("unexpected error on second traversal: %v", err)
		}
		w, _ := m.GroupString("one two three", 0)
		words = append(words, w)
	}
	if !slicesEqual(words, []string{"one", "two", "three"}) {
		t.Fatalf("second traversal words = %v, want [one two three]", words)
	}
}

func TestEagerCollectionFindAllAndBudget(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, _ := pcre.Compile(ctx, cpol, `[0-9]+`, pcre.CompileConfig{})
	m2, err := pat.FindAll(ctx, epol, "1 2 3 4", 2, pcre.MatchConfig{})
	if err != nil || len(m2) != 2 {
		t.Fatalf("FindAll(n=2) = (%d, %v), want 2 matches", len(m2), err)
	}

	// Tight memory budget that fails mid-collection must return (nil, LimitError) with no partial slice.
	tightMemPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](160),
	})
	partial, err := pat.FindAll(ctx, tightMemPol, "1 2 3 4 5 6 7 8 9 10", -1, pcre.MatchConfig{})
	if partial != nil || !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("FindAll under tight memory = (%v, %v), want (nil, ErrLimitExceeded)", partial, err)
	}
}

func TestSplitAndSplitBytes(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// Consuming separator preserves leading, trailing, and adjacent empty fields.
	commaPat, _ := pcre.Compile(ctx, cpol, `,`, pcre.CompileConfig{})
	got, err := commaPat.Split(ctx, epol, ",a,,b,", -1, pcre.MatchConfig{})
	want := []string{"", "a", "", "b", ""}
	if err != nil || !slicesEqual(got, want) {
		t.Fatalf("Split(\",a,,b,\") = (%q, %v), want %q", got, err, want)
	}

	// Empty subject with non-matching consuming separator yields [""].
	gotEmpty, err := commaPat.Split(ctx, epol, "", -1, pcre.MatchConfig{})
	if err != nil || !slicesEqual(gotEmpty, []string{""}) {
		t.Fatalf("Split(\"\", comma) = (%q, %v), want [\"\"]", gotEmpty, err)
	}

	// Zero-width separator splits between characters without leading/trailing empty fields,
	// and yields [] on empty subject.
	emptyPat, _ := pcre.Compile(ctx, cpol, ``, pcre.CompileConfig{})
	gotChars, err := emptyPat.Split(ctx, epol, "abc", -1, pcre.MatchConfig{})
	if err != nil || !slicesEqual(gotChars, []string{"a", "b", "c"}) {
		t.Fatalf("Split(\"abc\", empty) = (%q, %v), want [\"a\" \"b\" \"c\"]", gotChars, err)
	}
	gotEmptyZero, err := emptyPat.Split(ctx, epol, "", -1, pcre.MatchConfig{})
	if err != nil || len(gotEmptyZero) != 0 {
		t.Fatalf("Split(\"\", empty) = (%q, %v), want []", gotEmptyZero, err)
	}

	// Limit convention: n == 0 -> nil, n == 2 -> at most 2 fields.
	if got0, err := commaPat.Split(ctx, epol, "a,b,c", 0, pcre.MatchConfig{}); err != nil || got0 != nil {
		t.Fatalf("Split(n=0) = (%v, %v), want (nil, nil)", got0, err)
	}
	if got2, err := commaPat.Split(ctx, epol, "a,b,c", 2, pcre.MatchConfig{}); err != nil || !slicesEqual(got2, []string{"a", "b,c"}) {
		t.Fatalf("Split(n=2) = (%q, %v), want [\"a\" \"b,c\"]", got2, err)
	}
}

func TestQuoteMetaAndQuoteMetaBytes(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	raw := "a+b*c?d[e]^f$g(h)|i{1,2}\\j# comment\n\t\r\v\f \x00end"
	quoted := pcre.QuoteMeta(raw)
	quotedBytes := pcre.QuoteMetaBytes([]byte(raw))
	if quoted != string(quotedBytes) {
		t.Fatalf("QuoteMeta != QuoteMetaBytes: %q vs %q", quoted, quotedBytes)
	}
	if bytes.IndexByte(quotedBytes, 0x00) >= 0 || !bytes.Contains(quotedBytes, []byte(`\x00`)) {
		t.Fatalf("QuoteMeta must encode NUL byte 0x00 as \\x00 without raw NUL bytes, got %q", quoted)
	}

	for _, cfg := range []pcre.CompileConfig{
		{},
		{Extended: true},
		{ExtendedMore: true},
		{Caseless: true},
	} {
		pat, err := pcre.Compile(ctx, cpol, quoted, cfg)
		if err != nil {
			t.Fatalf("Compile(QuoteMeta, cfg=%+v) failed: %v", cfg, err)
		}
		m, ok, err := pat.Find(ctx, epol, "prefix"+raw+"suffix", pcre.MatchConfig{})
		if err != nil || !ok || m.Span() != (pcre.Span{Start: 6, End: 6 + len(raw)}) {
			t.Fatalf("Find(QuoteMeta, cfg=%+v) = (%+v, %v, %v), want [6, %d]", cfg, m.Span(), ok, err, 6+len(raw))
		}
		if !bytes.Equal([]byte(raw), []byte("prefix" + raw + "suffix")[m.Span().Start:m.Span().End]) {
			t.Fatal("matched bytes do not equal raw input")
		}
	}
}

func TestPossessiveSubAttemptTopLevelGuardsAndBoundedEmptyLoops(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// Possessive sub-attempt must not apply top-level OptEndAnchored / MatchEndAnchored
	// or (*NOTEMPTY) / MatchNotEmpty / MatchNotEmptyAtStart before the outer pattern finishes.
	patEnd, err := pcre.Compile(ctx, cpol, `(a|b)++c`, pcre.CompileConfig{EndAnchored: true})
	if err != nil {
		t.Fatalf("Compile((a|b)++c, OptEndAnchored) failed: %v", err)
	}
	if ok, err := patEnd.Matches(ctx, epol, "ac", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches((a|b)++c, OptEndAnchored, \"ac\") = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := patEnd.Matches(ctx, epol, "acd", pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("Matches((a|b)++c, OptEndAnchored, \"acd\") = (%v, %v), want (false, nil)", ok, err)
	}

	patNotEmpty, err := pcre.Compile(ctx, cpol, `(*NOTEMPTY)(a|b)*+c`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*NOTEMPTY)(a|b)*+c) failed: %v", err)
	}
	if ok, err := patNotEmpty.Matches(ctx, epol, "c", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches((*NOTEMPTY)(a|b)*+c, \"c\") = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := patNotEmpty.Matches(ctx, epol, "c", pcre.MatchConfig{NotEmpty: true, NotEmptyAtStart: true}); err != nil || !ok {
		t.Fatalf("Matches((a|b)*+c, MatchNotEmpty|MatchNotEmptyAtStart, \"c\") = (%v, %v), want (true, nil)", ok, err)
	}

	// Bounded repeats {min,max} must allow empty iterations after min before trying the second branch.
	patBounded1, err := pcre.Compile(ctx, cpol, `(?:(^)|a){1,2}b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?:(^)|a){1,2}b) failed: %v", err)
	}
	m1, ok1, err := patBounded1.Find(ctx, epol, "ab", pcre.MatchConfig{})
	if err != nil || !ok1 || m1.Span() != (pcre.Span{Start: 0, End: 2}) {
		t.Fatalf("Find((?:(^)|a){1,2}b, \"ab\") = (%+v, %v, %v), want [0, 2]", m1, ok1, err)
	}

	patBounded2, err := pcre.Compile(ctx, cpol, `(?:(b?)|(a)){1,2}b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?:(b?)|(a)){1,2}b) failed: %v", err)
	}
	m2, ok2, err := patBounded2.Find(ctx, epol, "ab", pcre.MatchConfig{})
	if err != nil || !ok2 {
		t.Fatalf("Find((?:(b?)|(a)){1,2}b, \"ab\") = (%+v, %v, %v), want match", m2, ok2, err)
	}
	if g1, set1 := m2.Group(1); !set1 || g1 != (pcre.Span{Start: 0, End: 0}) {
		t.Fatalf("Group(1) = (%+v, %v), want {0, 0, true}", g1, set1)
	}
	if g2, set2 := m2.Group(2); !set2 || g2 != (pcre.Span{Start: 0, End: 1}) {
		t.Fatalf("Group(2) = (%+v, %v), want {0, 1, true}", g2, set2)
	}
}

func TestCompilerClassIgnorablesQuantifierInterveningAndVerbs(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// HIGH-3: (?xx) leading spaces and empty \Q\E / \E before initial ] or ^ or after - in character classes.
	for _, tc := range []struct {
		pat  string
		subj string
		want bool
	}{
		{`(?xx)[ ])]`, "])", true},
		{`(?xx)[ ](a)]`, "]a", true},
		{`[\Q\E)]`, "])", true},
		{`[\E)]`, "])", true},
		{`[a-\Q\E]`, "-", true},
		{`(?x)a* +`, "aa", true},
		{`a*(?#comment)+`, "aa", true},
		{`a(?#comment)+`, "aa", true},
		{`a*\Q\E+`, "aa", true},
	} {
		pat, err := pcre.Compile(ctx, cpol, tc.pat, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		ok, err := pat.Matches(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || ok != tc.want {
			t.Fatalf("Matches(%q, %q) = (%v, %v), want (%v, nil)", tc.pat, tc.subj, ok, err, tc.want)
		}
	}

	// MEDIUM-1 & LOW-1 compile error codes and offsets.
	for _, tc := range []struct {
		pat    string
		code   pcre.CompileErrorCode
		offset int
	}{
		{`a(?i)+`, pcre.CompileErrQuantifierInvalid, 6},
		{`(?#comment)+`, pcre.CompileErrQuantifierInvalid, 12},
		{`(*FOO:a(b)`, pcre.CompileErrVerbUnknownOrMalformed, 5},
		{`(*foo:a)`, pcre.CompileErrAlphaAssertionUnknown, 5},
		{`(*MARK)`, pcre.CompileErrMarkMissingArgument, 6},
	} {
		_, err := pcre.Compile(ctx, cpol, tc.pat, pcre.CompileConfig{})
		var ce *pcre.CompileError
		if !errors.As(err, &ce) || ce.Code != tc.code || ce.Offset != tc.offset {
			t.Fatalf("Compile(%q) = %v, want CompileError{Code: %d, Offset: %d}", tc.pat, err, tc.code, tc.offset)
		}
	}
}

func TestUTF8ValidationAndNoUTFCheck(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. Pattern UTF-8 validation under OptUTF and (*UTF), and bypass via OptNoUTFCheck / (*NO_UTF_CHECK).
	badPat := []byte{'a', 'b', 0xFF, 'c'}
	_, err := pcre.CompileBytes(ctx, cpol, badPat, pcre.CompileConfig{UTF: true})
	var ce *pcre.CompileError
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrBadUTF8Pattern || ce.Offset != 2 {
		t.Fatalf("CompileBytes(badPat, OptUTF) = %v, want CompileErrBadUTF8Pattern at offset 2", err)
	}
	if _, err := pcre.CompileBytes(ctx, cpol, badPat, pcre.CompileConfig{UTF: true, NoUTFCheck: true}); err != nil {
		t.Fatalf("CompileBytes(badPat, OptUTF|OptNoUTFCheck) failed: %v", err)
	}
	headerNoCheck := append([]byte("(*UTF)"), badPat...)
	if _, err := pcre.CompileBytes(ctx, cpol, headerNoCheck, pcre.CompileConfig{NoUTFCheck: true}); err != nil {
		t.Fatalf("CompileBytes((*UTF)badPat, OptNoUTFCheck) failed: %v", err)
	}

	// 2. Subject UTF-8 validation and StartOffset mid-codepoint validation across execution entry points.
	patUTF, err := pcre.Compile(ctx, cpol, `(*UTF)([a-z]+)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*UTF)([a-z]+)) failed: %v", err)
	}
	badSubj := []byte{'a', 'b', 'c', 0x80, 'd'}
	if _, err := patUTF.MatchesBytes(ctx, epol, badSubj, pcre.MatchConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("MatchesBytes(badSubj) = %v, want ErrInvalidConfig", err)
	} else {
		var cfgErr *pcre.ConfigError
		if !errors.As(err, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidUTF8 || cfgErr.Offset != 3 {
			t.Fatalf("ConfigError = %+v, want Kind=ConfigErrorInvalidUTF8, Offset=3", cfgErr)
		}
	}
	// Bypass with MatchNoUTFCheck succeeds, whereas compile-time OptNoUTFCheck alone does not bypass runtime subject/replacement checks.
	if ok, err := patUTF.MatchesBytes(ctx, epol, badSubj, pcre.MatchConfig{NoUTFCheck: true}); err != nil || !ok {
		t.Fatalf("MatchesBytes(badSubj, MatchNoUTFCheck) = (%v, %v), want (true, nil)", ok, err)
	}
	patCompNoUTFCheck, err := pcre.Compile(ctx, cpol, `([a-z]+)`, pcre.CompileConfig{UTF: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile(OptUTF|OptNoUTFCheck) failed: %v", err)
	}
	if _, err := patCompNoUTFCheck.MatchesBytes(ctx, epol, badSubj, pcre.MatchConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("MatchesBytes(badSubj) under OptNoUTFCheck = %v, want ErrInvalidConfig", err)
	}
	if _, err := patCompNoUTFCheck.FindPartialBytes(ctx, epol, badSubj, pcre.PartialMatchConfig{Mode: pcre.PartialSoft}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("FindPartialBytes(badSubj) under OptNoUTFCheck = %v, want ErrInvalidConfig", err)
	}
	if _, _, err := patCompNoUTFCheck.DFAMatchBytes(ctx, epol, badSubj, pcre.DFAMatchConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("DFAMatchBytes(badSubj) under OptNoUTFCheck = %v, want ErrInvalidConfig", err)
	}
	if _, _, err := patCompNoUTFCheck.SubstituteBytes(ctx, epol, []byte("abc"), []byte{'o', 'k', 0xFF}, pcre.SubstituteConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("SubstituteBytes(badRepl) under OptNoUTFCheck = %v, want ErrInvalidConfig", err)
	}
	if _, _, err := patCompNoUTFCheck.SubstituteBytes(ctx, epol, badSubj, []byte("ok"), pcre.SubstituteConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("SubstituteBytes(badSubj) under OptNoUTFCheck = %v, want ErrInvalidConfig", err)
	}
	mValid, okValid, err := patCompNoUTFCheck.Find(ctx, epol, "abc", pcre.MatchConfig{})
	if err != nil || !okValid {
		t.Fatalf("patCompNoUTFCheck.Find(\"abc\") = (%v, %v), want (true, nil)", okValid, err)
	}
	if _, err := patCompNoUTFCheck.ExpandBytes(ctx, epol, []byte("abc"), mValid, []byte{'o', 'k', 0xFF}, pcre.ExpandConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ExpandBytes(badRepl) under OptNoUTFCheck = %v, want ErrInvalidConfig", err)
	}
	if _, err := patCompNoUTFCheck.ExpandBytes(ctx, epol, badSubj, mValid, []byte("ok"), pcre.ExpandConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ExpandBytes(badSubj) under OptNoUTFCheck = %v, want ErrInvalidConfig", err)
	}
	if got, err := patCompNoUTFCheck.ExpandBytes(ctx, epol, badSubj, mValid, []byte{'o', 'k', 0xFF}, pcre.ExpandConfig{NoUTFCheck: true}); err != nil || !bytes.Equal(got, []byte{'o', 'k', 0xFF}) {
		t.Fatalf("ExpandBytes(ExpandNoUTFCheck) = (%q, %v), want (\"ok\\xff\", nil)", got, err)
	}
	if got, err := patCompNoUTFCheck.ExpandBytes(ctx, epol, badSubj, mValid, []byte{'\\', 'U', 'o', 'k', 0xFF}, pcre.ExpandConfig{Extended: true, NoUTFCheck: true}); err != nil || !bytes.Equal(got, []byte{'O', 'K', 0xFF}) {
		t.Fatalf("ExpandBytes(ExpandExtended|ExpandNoUTFCheck, \\Uok\\xff) = (%q, %v), want (\"OK\\xff\", nil)", got, err)
	}

	// StartOffset in the middle of a multi-byte UTF-8 rune ("é" = 0xC3 0xA9, offset 1 is trailing byte 0xA9).
	if _, _, err := patUTF.Find(ctx, epol, "éabc", pcre.MatchConfig{StartOffset: 1}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("Find with mid-rune StartOffset=1 = %v, want ErrInvalidConfig", err)
	} else {
		var cfgErr *pcre.ConfigError
		if !errors.As(err, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidUTF8 || cfgErr.Offset != 1 {
			t.Fatalf("mid-rune StartOffset ConfigError = %+v, want Offset=1", cfgErr)
		}
	}
	patSingleCU, err := pcre.Compile(ctx, cpol, `(\C)`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile((\\C), OptUTF) failed: %v", err)
	}
	if _, err := patSingleCU.FindAll(ctx, epol, "é", -1, pcre.MatchConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("FindAll((\\C), \"é\") = %v, want ErrInvalidConfig on mid-rune continuation offset", err)
	}

	// Invalid UTF-8 before StartOffset is ignored when maxLookbehind == 0, but checked within maxLookbehind characters before StartOffset.
	prefixBad := []byte{0xFF, 'a', 'b', 'c'}
	if m, ok, err := patUTF.FindBytes(ctx, epol, prefixBad, pcre.MatchConfig{StartOffset: 1}); err != nil || !ok || m.Span() != (pcre.Span{Start: 1, End: 4}) {
		t.Fatalf("FindBytes with invalid byte before StartOffset (no lookbehind) = (%+v, %v, %v), want [1,4]", m, ok, err)
	}
	patUTFLB, err := pcre.Compile(ctx, cpol, `(*UTF)(?<=.)([a-z]+)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*UTF)(?<=.)([a-z]+)) failed: %v", err)
	}
	if _, _, err := patUTFLB.FindBytes(ctx, epol, prefixBad, pcre.MatchConfig{StartOffset: 1}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("FindBytes with invalid byte inside lookbehind window before StartOffset = %v, want ErrInvalidConfig", err)
	}

	// ExtraAllowSurrogateEscapes encodes and decodes UTF-8 surrogate code points when UTF check is bypassed,
	// while validateUTF8Subject still rejects surrogate bytes when UTF checking is active.
	patSurr, err := pcre.Compile(ctx, cpol, `^\x{d800}.$`, pcre.CompileConfig{
		UTF:                   true,
		AllowSurrogateEscapes: true,
	})
	if err != nil {
		t.Fatalf("Compile surrogate with ExtraAllowSurrogateEscapes failed: %v", err)
	}
	surrSubj := []byte{0xED, 0xA0, 0x80, 0xED, 0xBF, 0xBF}
	if _, err := patSurr.MatchesBytes(ctx, epol, surrSubj, pcre.MatchConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("MatchesBytes(surrSubj) without MatchNoUTFCheck = %v, want ErrInvalidConfig", err)
	}
	if ok, err := patSurr.MatchesBytes(ctx, epol, surrSubj, pcre.MatchConfig{NoUTFCheck: true}); err != nil || !ok {
		t.Fatalf("MatchesBytes(surrSubj, MatchNoUTFCheck) = (%v, %v), want (true, nil)", ok, err)
	}

	// SplitBytes validates UTF-8 even when n == 0.
	if _, err := patUTF.SplitBytes(ctx, epol, badSubj, 0, pcre.MatchConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("SplitBytes(badSubj, n=0) = %v, want ErrInvalidConfig", err)
	}

	// SubstituteBytes and ExpandBytes validate subject and template in UTF mode unless MatchNoUTFCheck is set.
	validSubj := []byte("abc")
	mValid, ok, err := patUTF.FindBytes(ctx, epol, validSubj, pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("FindBytes(validSubj) failed: %v, %v", ok, err)
	}
	badTmpl := []byte{'$', '1', 0xFE}
	if _, _, err := patUTF.SubstituteBytes(ctx, epol, validSubj, badTmpl, pcre.SubstituteConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("SubstituteBytes(badTmpl) = %v, want ErrInvalidConfig", err)
	}
	if _, err := patUTF.ExpandBytes(ctx, epol, validSubj, mValid, badTmpl, pcre.ExpandConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ExpandBytes(badTmpl) = %v, want ErrInvalidConfig", err)
	}
	if _, err := patUTF.ExpandBytes(ctx, epol, badSubj, mValid, []byte("$1"), pcre.ExpandConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ExpandBytes(badSubj) = %v, want ErrInvalidConfig", err)
	}
	// With MatchNoUTFCheck in SubstituteConfig and ExpandNoUTFCheck in ExpandConfig, UTF-8 validation is bypassed.
	if _, _, err := patUTF.SubstituteBytes(ctx, epol, validSubj, badTmpl, pcre.SubstituteConfig{NoUTFCheck: true}); err != nil {
		t.Fatalf("SubstituteBytes(badTmpl, MatchNoUTFCheck) = %v, want nil", err)
	}
	if _, err := patUTF.ExpandBytes(ctx, epol, validSubj, mValid, badTmpl, pcre.ExpandConfig{NoUTFCheck: true}); err != nil {
		t.Fatalf("ExpandBytes(badTmpl, ExpandNoUTFCheck) = %v, want nil", err)
	}

	if err := quick.Check(func(prefixLen uint8) bool {
		n := int(prefixLen % 16)
		buf := make([]byte, n+1)
		for i := 0; i < n; i++ {
			buf[i] = 'a'
		}
		buf[n] = 0xFF
		_, err := patUTF.MatchesBytes(ctx, epol, buf, pcre.MatchConfig{})
		var cfgErr *pcre.ConfigError
		return errors.As(err, &cfgErr) && cfgErr.Kind == pcre.ConfigErrorInvalidUTF8 && cfgErr.Offset == n
	}, nil); err != nil {
		t.Fatalf("UTF-8 validation offset property failed: %v", err)
	}
}

func TestUnicodeUCPExtUniAndScriptRuns(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	cases := []struct {
		pat  string
		cfg  pcre.CompileConfig
		subj string
		want bool
	}{
		// \p{...} and \P{...} properties
		{pat: `(*UTF)^\p{Lu}\p{Ll}+$`, subj: "Привет", want: true},
		{pat: `(*UTF)^\p{Lu}\p{Ll}+$`, subj: "привет", want: false},
		{pat: `(*UTF)(?i)^\p{Lu}+$`, subj: "Привет", want: true},
		{pat: `(*UTF)^\p{sc=Greek}+$`, subj: "Αθήνα", want: true},
		{pat: `(*UTF)^\p{scx=Arabic}+$`, subj: "\u0640", want: true},
		{pat: `(*UTF)^\p{sc=Arabic}+$`, subj: "\u0640", want: false},
		{pat: `(*UTF)^\P{Nd}+$`, subj: "abc", want: true},
		// UCP mode \w, \d, \s, \b, and POSIX classes
		{pat: `(*UTF)(*UCP)^\w+$`, subj: "café_١٢٣", want: true},
		{pat: `(*UTF)(*UCP)^\b\w+\b$`, subj: "λ", want: true},
		{pat: `(*UTF)(*UCP)^[[:alpha:]]+$`, subj: "αβγ", want: true},
		// (?a), (?aD), (?aS), (?aW), (?aP), (?aT)
		{pat: `(*UTF)(*UCP)(?aW)^\w+$`, subj: "café", want: false},
		{pat: `(*UTF)(*UCP)(?aD)^\d+$`, subj: "١٢٣", want: false},
		{pat: `(*UTF)(*UCP)(?aS)^\s+$`, subj: "\u2000", want: false},
		// \X extended grapheme cluster
		{pat: `(*UTF)^\X$`, subj: "e\u0301", want: true},
		{pat: `(*UTF)^\X$`, subj: "\r\n", want: true},
		{pat: `(*UTF)^\X$`, subj: "ab", want: false},
		// (*sr:...) and (*asr:...) script runs
		{pat: `(*UTF)^(*sr:.+)$`, subj: "Hello123!", want: true},
		{pat: `(*UTF)^(*sr:.+)$`, subj: "HelloΩ", want: false},
		{pat: `(*UTF)^(*sr:.+)$`, subj: "1\u0661", want: false},
		{pat: `(*UTF)^(*asr:a+)a$`, subj: "aaa", want: false},
		{pat: `(*UTF)^(*sr:a+)a$`, subj: "aaa", want: true},
		// Caseless multi-character equivalence sets (k / K / U+212A KELVIN SIGN) and (?r) caseless restrict
		{pat: `(*UTF)(?i)^k$`, subj: "\u212A", want: true},
		{pat: `(*UTF)(?i)(?r)^k$`, subj: "\u212A", want: false},
		{pat: `(*UTF)(?i)(?r)^k$`, subj: "K", want: true},
		// Turkish casing
		{pat: `(?i)^i$`, cfg: pcre.CompileConfig{UTF: true, TurkishCasing: true}, subj: "\u0130", want: true},
		{pat: `(?i)^i$`, cfg: pcre.CompileConfig{UTF: true, TurkishCasing: true}, subj: "I", want: false},
		{pat: `(?i)^I$`, cfg: pcre.CompileConfig{UTF: true, TurkishCasing: true}, subj: "\u0131", want: true},
		// Caseless character class range boundary at end of cased interval ('z' = 0x7A before nocase gap)
		{pat: `(*UTF)(?i)^[z-\x{100}]$`, subj: "Z", want: true},
	}

	for _, tc := range cases {
		pat, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		ok, err := pat.Matches(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || ok != tc.want {
			t.Fatalf("Matches(%q, %q) = (%v, %v), want (%v, nil)", tc.pat, tc.subj, ok, err, tc.want)
		}
	}

	// Post-header UTF/UCP lockouts, UTF-8 validation precedence, and ExtraTurkishCasing error offsets.
	for _, tc := range []struct {
		pat    []byte
		cfg    pcre.CompileConfig
		code   pcre.CompileErrorCode
		offset int
	}{
		{[]byte("(*UTF)a"), pcre.CompileConfig{NeverUTF: true}, pcre.CompileErrUTFOptionNotAllowed, 6},
		{[]byte("(*UCP)a"), pcre.CompileConfig{NeverUCP: true}, pcre.CompileErrUCPOptionNotAllowed, 6},
		{[]byte("(*UCP)(*UTF)a"), pcre.CompileConfig{NeverUCP: true, NeverUTF: true}, pcre.CompileErrUTFOptionNotAllowed, 12},
		{[]byte("(*UCP)\xff"), pcre.CompileConfig{UTF: true, NeverUCP: true}, pcre.CompileErrBadUTF8Pattern, 6},
		{[]byte("(*TURKISH_CASING)a"), pcre.CompileConfig{}, pcre.CompileErrTurkishCasingRequiresUTFOrUCP, 17},
		{[]byte("(*UCP)(*TURKISH_CASING)a"), pcre.CompileConfig{}, pcre.CompileErrTurkishCasingNotSupportedIn8BitNonUTF, 23},
		{[]byte("(*UTF)(*TURKISH_CASING)(*CASELESS_RESTRICT)a"), pcre.CompileConfig{}, pcre.CompileErrTurkishCasingAndCaselessRestrictConflict, 43},
	} {
		_, err := pcre.CompileBytes(ctx, cpol, tc.pat, tc.cfg)
		var ce *pcre.CompileError
		if !errors.As(err, &ce) || ce.Code != tc.code || ce.Offset != tc.offset {
			t.Fatalf("CompileBytes(%q) = %v, want CompileError{Code: %d, Offset: %d}", tc.pat, err, tc.code, tc.offset)
		}
	}

	// ExtraBadEscapeIsLiteral rewinds failed \p / \P outside character classes to literal 'p' / 'P',
	// while still rejecting malformed \p / \P and non-character escapes (\A, \B, \R, \X, bare \N) inside character classes.
	patBadP, err := pcre.Compile(ctx, cpol, `^\p{bad}$`, pcre.CompileConfig{BadEscapeIsLiteral: true})
	if err != nil {
		t.Fatalf("Compile(\\p{bad}, ExtraBadEscapeIsLiteral) failed: %v", err)
	}
	if ok, err := patBadP.Matches(ctx, epol, "p{bad}", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches(\\p{bad}, \"p{bad}\") = (%v, %v), want (true, nil)", ok, err)
	}
	if _, err := pcre.Compile(ctx, cpol, `[\p{bad}]`, pcre.CompileConfig{BadEscapeIsLiteral: true}); !errors.Is(err, pcre.ErrCompile) {
		t.Fatalf("Compile([\\p{bad}], ExtraBadEscapeIsLiteral) = %v, want ErrCompile", err)
	}
	for _, badClassPat := range []string{`[\A]`, `[\B]`, `[\R]`, `[\X]`, `(*UTF)[\N]`} {
		if _, err := pcre.Compile(ctx, cpol, badClassPat, pcre.CompileConfig{BadEscapeIsLiteral: true}); !errors.Is(err, pcre.ErrCompile) {
			t.Fatalf("Compile(%q, ExtraBadEscapeIsLiteral) = %v, want ErrCompile", badClassPat, err)
		}
	}

	// ExtraASCIIBSD vs ExtraASCIIDigit and ExtraASCIIBSW with [[:<:]]/[[:>:]] in UTF+UCP mode.
	patBSD, err := pcre.Compile(ctx, cpol, `^\d[[:digit:]]$`, pcre.CompileConfig{
		UTF:      true,
		UCP:      true,
		ASCIIBSD: true,
	})
	if err != nil {
		t.Fatalf("Compile(ExtraASCIIBSD) failed: %v", err)
	}
	if ok, err := patBSD.Matches(ctx, epol, "1١", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches(ExtraASCIIBSD, \"1١\") = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := patBSD.Matches(ctx, epol, "١1", pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("Matches(ExtraASCIIBSD, \"١1\") = (%v, %v), want (false, nil)", ok, err)
	}
	patDigit, err := pcre.Compile(ctx, cpol, `^\d[[:digit:]]$`, pcre.CompileConfig{
		UTF:        true,
		UCP:        true,
		ASCIIDigit: true,
	})
	if err != nil {
		t.Fatalf("Compile(ExtraASCIIDigit) failed: %v", err)
	}
	if ok, err := patDigit.Matches(ctx, epol, "١1", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches(ExtraASCIIDigit, \"١1\") = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := patDigit.Matches(ctx, epol, "1١", pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("Matches(ExtraASCIIDigit, \"1١\") = (%v, %v), want (false, nil)", ok, err)
	}

	// ExtraAltBsUX \u{ non-hex outside class emits literal "u{".
	patAltU, err := pcre.Compile(ctx, cpol, `^\u{ 12}$`, pcre.CompileConfig{ExtraAltBsUX: true})
	if err != nil {
		t.Fatalf("Compile(\\u{ 12}, ExtraAltBsUX) failed: %v", err)
	}
	if ok, err := patAltU.Matches(ctx, epol, "u{ 12}", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches(\\u{ 12}, \"u{ 12}\") = (%v, %v), want (true, nil)", ok, err)
	}

	// (*NO_START_OPT) synonym and (*LIMIT_MATCH=...) overflow boundary (UINT32_MAX/10 - 1).
	if _, err := pcre.Compile(ctx, cpol, `(*NO_START_OPT)abc`, pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile((*NO_START_OPT)abc) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, cpol, `(*LIMIT_DEPTH=4294967280)abc`, pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile((*LIMIT_DEPTH=4294967280)abc) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, cpol, `(*LIMIT_MATCH=4294967290)abc`, pcre.CompileConfig{}); !errors.Is(err, pcre.ErrCompile) {
		t.Fatalf("Compile((*LIMIT_MATCH=4294967290)abc) = %v, want ErrCompile", err)
	}
}

func TestAutoPossessification(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	possCases := []struct {
		pat      string
		cfg      pcre.CompileConfig
		minCount int
	}{
		{pat: `a+b`, minCount: 1},
		{pat: `a*?b`, minCount: 1},
		{pat: `\d+\s`, minCount: 1},
		{pat: `(a+)b`, minCount: 1},
		{pat: `a+c?b`, minCount: 1},
		{pat: `(*UTF)\p{Lu}+\p{Nd}`, minCount: 1},
		{pat: `(*UTF)\x{100}+\x{101}`, minCount: 1},
	}
	for _, tc := range possCases {
		pat, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		if got := pat.AutoPossessedCountForTest(); got < tc.minCount {
			t.Fatalf("Compile(%q) autoPossessedCount = %d, want >= %d", tc.pat, got, tc.minCount)
		}
	}

	noPossCases := []struct {
		pat string
		cfg pcre.CompileConfig
	}{
		{pat: `a+[ab]`},
		{pat: `a+(?:b|)a`},
		{pat: `(*UTF)(*sr:a+)a`},
		{pat: `(?:ba+)+a`},
		{pat: `(?:ba+){2}a`},
		{pat: `(?:a|ab)+c`},
		{pat: `(?:ba??)+c`},
		{pat: `a+b`, cfg: pcre.CompileConfig{NoAutoPossess: true}},
		{pat: `(*NO_AUTO_POSSESS)a+b`},
	}
	for _, tc := range noPossCases {
		pat, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		if got := pat.AutoPossessedCountForTest(); got != 0 {
			t.Fatalf("Compile(%q) autoPossessedCount = %d, want 0", tc.pat, got)
		}
	}

	repeatGroupMatches := []struct {
		pat  string
		subj string
		want pcre.Span
	}{
		{pat: `(?:ba+)+a`, subj: "baa", want: pcre.Span{Start: 0, End: 3}},
		{pat: `(?:ba+){2}a`, subj: "babaa", want: pcre.Span{Start: 0, End: 5}},
		{pat: `(?:a|ab)+c`, subj: "abc", want: pcre.Span{Start: 0, End: 3}},
		{pat: `(?:ba??)+c`, subj: "bac", want: pcre.Span{Start: 0, End: 3}},
	}
	for _, tc := range repeatGroupMatches {
		pat, err := pcre.Compile(ctx, cpol, tc.pat, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		m, ok, err := pat.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || !ok || m.Span() != tc.want {
			t.Fatalf("Find(%q, %q) = (%v, %v, %v), want (%v, true, nil)", tc.pat, tc.subj, m.Span(), ok, err, tc.want)
		}
	}

	// Property: auto-possessified patterns produce identical match spans to OptNoAutoPossess.
	patterns := []string{`a+b`, `a*?b`, `[0-9]+[a-z]+`, `(?:a|b)+c?d`, `\w+\s+\d+`}
	if err := quick.Check(func(patIdx uint8, subj string) bool {
		expr := patterns[int(patIdx)%len(patterns)]
		p1, err := pcre.Compile(ctx, cpol, expr, pcre.CompileConfig{})
		if err != nil {
			return false
		}
		p2, err := pcre.Compile(ctx, cpol, expr, pcre.CompileConfig{NoAutoPossess: true})
		if err != nil {
			return false
		}
		m1, ok1, err1 := p1.Find(ctx, epol, subj, pcre.MatchConfig{})
		m2, ok2, err2 := p2.Find(ctx, epol, subj, pcre.MatchConfig{})
		if err1 != nil || err2 != nil || ok1 != ok2 {
			return false
		}
		return !ok1 || m1.Span() == m2.Span()
	}, nil); err != nil {
		t.Fatalf("auto-possessification equivalence property failed: %v", err)
	}
}

func TestStudyAnalysis(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	// 1. UTF-8 multi-byte minimum match length and pure-literal detection.
	patUTF, err := pcre.Compile(ctx, cpol, `(*UTF)Привет`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if patUTF.MinMatchLength() != 12 {
		t.Fatalf("MinMatchLength() = %d, want 12", patUTF.MinMatchLength())
	}
	if lit, caseless, ok := patUTF.IsPureLiteralForTest(); !ok || caseless || string(lit) != "Привет" {
		t.Fatalf("IsPureLiteralForTest() = (%q, %v, %v), want (\"Привет\", false, true)", lit, caseless, ok)
	}

	// 2. Implicit .* anchoring under OptDotAll vs OptNoDotStarAnchor.
	patDotStar, _ := pcre.Compile(ctx, cpol, `(?s).*abc`, pcre.CompileConfig{})
	if !patDotStar.IsAnchoredStudyForTest() || !patDotStar.HasDotStarAnchorForTest() {
		t.Fatalf("expected (?s).*abc to be implicitly anchored with dotstar anchor")
	}
	patNoDotStar, _ := pcre.Compile(ctx, cpol, `(?s).*abc`, pcre.CompileConfig{NoDotStarAnchor: true})
	if patNoDotStar.IsAnchoredStudyForTest() || patNoDotStar.HasDotStarAnchorForTest() {
		t.Fatalf("expected OptNoDotStarAnchor to disable implicit .* anchoring")
	}
	patNoDotStarVerb, _ := pcre.Compile(ctx, cpol, `(*NO_DOTSTAR_ANCHOR)(?s).*abc`, pcre.CompileConfig{})
	if patNoDotStarVerb.IsAnchoredStudyForTest() || patNoDotStarVerb.HasDotStarAnchorForTest() {
		t.Fatalf("expected (*NO_DOTSTAR_ANCHOR) to disable implicit .* anchoring")
	}

	// 3. Multiline ^ and non-DotAll .* set isStartLine.
	patStartLine, _ := pcre.Compile(ctx, cpol, `(?m)^abc`, pcre.CompileConfig{})
	if patStartLine.IsAnchoredStudyForTest() || !patStartLine.IsStartLineForTest() {
		t.Fatalf("expected (?m)^abc to set isStartLine without isAnchored")
	}

	// 4. Literal prefix, starter-byte bitmap, and mandatory literal substring.
	patPref, _ := pcre.Compile(ctx, cpol, `hello[0-9]+`, pcre.CompileConfig{})
	if string(patPref.LiteralPrefixForTest()) != "hello" {
		t.Fatalf("LiteralPrefix = %q, want \"hello\"", patPref.LiteralPrefixForTest())
	}
	patBits, _ := pcre.Compile(ctx, cpol, `[gh]ello[0-9]+`, pcre.CompileConfig{})
	if !patBits.HasStartBitsForTest() {
		t.Fatalf("HasStartBits = false, want true for [gh]ello[0-9]+")
	}
	bits := patBits.StartBitsForTest()
	if (bits['g'>>3]&(1<<('g'&7))) == 0 || (bits['h'>>3]&(1<<('h'&7))) == 0 || (bits['a'>>3]&(1<<('a'&7))) != 0 {
		t.Fatalf("unexpected startBits for [gh]ello[0-9]+")
	}

	patSub, _ := pcre.Compile(ctx, cpol, `[a-z]{2,5}needle[0-9]+`, pcre.CompileConfig{})
	sub, minOff, maxOff := patSub.LiteralSubstrForTest()
	if string(sub) != "needle" || minOff != 2 || maxOff != 5 {
		t.Fatalf("LiteralSubstrForTest = (%q, %d, %d), want (\"needle\", 2, 5)", sub, minOff, maxOff)
	}

	// 5. OptNoStartOptimize and (*NO_START_OPT) disable study analysis, while (*NO_START_OPTIMIZE) is rejected.
	patNoOpt1, err := pcre.Compile(ctx, cpol, `hello[0-9]+`, pcre.CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(OptNoStartOptimize) failed: %v", err)
	}
	if patNoOpt1.IsStudiedForTest() {
		t.Fatalf("expected OptNoStartOptimize to disable study analysis")
	}
	patNoOpt2, err := pcre.Compile(ctx, cpol, `(*NO_START_OPT)hello[0-9]+`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*NO_START_OPT)) failed: %v", err)
	}
	if patNoOpt2.IsStudiedForTest() {
		t.Fatalf("expected (*NO_START_OPT) to disable study analysis")
	}
	var badVerbErr *pcre.CompileError
	if _, err := pcre.Compile(ctx, cpol, `(*NO_START_OPTIMIZE)hello[0-9]+`, pcre.CompileConfig{}); !errors.As(err, &badVerbErr) || badVerbErr.Code != pcre.CompileErrVerbUnknownOrMalformed {
		t.Fatalf("Compile((*NO_START_OPTIMIZE)) = %v, want CompileErrVerbUnknownOrMalformed", err)
	}

	// 6. Script-run groups do not bypass VM or trigger implicit .* anchoring/startline.
	patSRPure, _ := pcre.Compile(ctx, cpol, `(*UTF)(*sr:aΩ)`, pcre.CompileConfig{})
	if _, _, ok := patSRPure.IsPureLiteralForTest(); ok {
		t.Fatalf("expected (*UTF)(*sr:aΩ) not to be classified as pure literal")
	}
	patSRDotAll, _ := pcre.Compile(ctx, cpol, `(*UTF)(?s)(*sr:.*a)`, pcre.CompileConfig{})
	if patSRDotAll.IsAnchoredStudyForTest() || patSRDotAll.HasDotStarAnchorForTest() {
		t.Fatalf("expected (*UTF)(?s)(*sr:.*a) not to set implicit .* anchoring")
	}
	patSRStartLine, _ := pcre.Compile(ctx, cpol, `(*UTF)(*sr:.*[ab])`, pcre.CompileConfig{})
	if patSRStartLine.IsStartLineForTest() {
		t.Fatalf("expected (*UTF)(*sr:.*[ab]) not to set isStartLine")
	}
}

func TestStrategyEquivalenceProperty(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	allModes := []strategy.Mode{
		strategy.Auto,
		strategy.VM,
		strategy.PrefilterVM,
		strategy.Literal,
	}

	// 1. Ineligible strategy explicitly declines with strategy.ErrInapplicable.
	patRegex, _ := pcre.Compile(ctx, cpol, `[a-z]+[0-9]+`, pcre.CompileConfig{})
	if _, _, err := patRegex.Find(strategy.WithForced(ctx, strategy.Literal), epol, "abc123", pcre.MatchConfig{}); !errors.Is(err, strategy.ErrInapplicable) {
		t.Fatalf("StrategyLiteral on non-literal pattern = %v, want ErrInapplicable", err)
	}
	patNoStudy, _ := pcre.Compile(ctx, cpol, `hello`, pcre.CompileConfig{NoStartOptimize: true})
	if _, _, err := patNoStudy.Find(strategy.WithForced(ctx, strategy.PrefilterVM), epol, "hello", pcre.MatchConfig{}); !errors.Is(err, strategy.ErrInapplicable) {
		t.Fatalf("StrategyPrefilterVM under OptNoStartOptimize = %v, want ErrInapplicable", err)
	}
	if _, _, err := patNoStudy.Find(strategy.WithForced(ctx, strategy.Literal), epol, "hello", pcre.MatchConfig{}); !errors.Is(err, strategy.ErrInapplicable) {
		t.Fatalf("StrategyLiteral under OptNoStartOptimize = %v, want ErrInapplicable", err)
	}

	// 2. Zero-budget entry check fails across all eligible strategies.
	patLit, _ := pcre.Compile(ctx, cpol, `needle`, pcre.CompileConfig{UseOffsetLimit: true})
	zeroMemPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](0),
	})
	for _, m := range allModes {
		if _, err := patLit.Matches(strategy.WithForced(ctx, m), zeroMemPol, "needle", pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
			t.Fatalf("mode %s with zero memory limit = %v, want ErrLimitExceeded", m, err)
		}
	}

	// 3. Universal property across pattern families, subjects, and match options.
	suitePatterns := []struct {
		expr string
		cfg  pcre.CompileConfig
	}{
		{expr: `needle`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `(?i)NeEdLe`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `prefix[0-9]{1,3}tail`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `[a-z]{1,4}mid[0-9]+`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `\w+inner\d+`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `(?m)^line[0-9]+`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `(?s).*end`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `(*UTF)\p{Greek}+[0-9]+`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `(?<=foo_)inner(?=\d+)\d+`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `foo_\Kinner\d+`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `(?>prefix[0-9]{1,3})tail`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
		{expr: `([a-z]{2})\1`, cfg: pcre.CompileConfig{UseOffsetLimit: true}},
	}
	compiled := make([]*pcre.Pattern, len(suitePatterns))
	for i, sp := range suitePatterns {
		p, err := pcre.Compile(ctx, cpol, sp.expr, sp.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", sp.expr, err)
		}
		compiled[i] = p
	}

	if err := quick.Check(func(patSeed uint8, rawSubj string, startSeed uint8, optSeed uint8) bool {
		p := compiled[int(patSeed)%len(compiled)]
		// Inject interesting tokens periodically so matches occur frequently.
		subj := rawSubj
		switch patSeed % 4 {
		case 0:
			subj = "xx needle yy NEEDLE zz prefix42tail " + rawSubj
		case 1:
			subj = "abmid99\nline123\nαβγ7end"
		case 2:
			subj = "foo_inner456_bar"
		}
		if !utf8ValidString(subj) {
			subj = "valid_needle_line1_end"
		}
		startOff := 0
		if len(subj) > 0 {
			startOff = int(startSeed) % (len(subj) + 1)
			for startOff < len(subj) && (subj[startOff]&0xC0) == 0x80 {
				startOff++
			}
		}
		var mcfg pcre.MatchConfig
		mcfg.StartOffset = startOff
		if (optSeed & 1) != 0 {
			mcfg.Anchored = true
		}
		if (optSeed & 2) != 0 {
			mcfg.EndAnchored = true
		}
		if (optSeed & 4) != 0 {
			mcfg.OffsetLimit = pcre.SomeInt(len(subj) / 2)
		}

		refMatch, refOK, refErr := p.Find(strategy.WithForced(ctx, strategy.VM), epol, subj, mcfg)
		if refErr != nil {
			return false
		}
		refAll, refAllErr := p.FindAll(strategy.WithForced(ctx, strategy.VM), epol, subj, -1, mcfg)
		if refAllErr != nil {
			return false
		}

		for _, mode := range []strategy.Mode{strategy.Auto, strategy.PrefilterVM, strategy.Literal} {
			fctx := strategy.WithForced(ctx, mode)
			m, ok, err := p.Find(fctx, epol, subj, mcfg)
			if errors.Is(err, strategy.ErrInapplicable) {
				continue
			}
			if err != nil || ok != refOK {
				return false
			}
			if ok && (m.Span() != refMatch.Span() || m.StartChar() != refMatch.StartChar()) {
				return false
			}
			bOK, bErr := p.Matches(fctx, epol, subj, mcfg)
			if bErr != nil || bOK != refOK {
				return false
			}
			all, allErr := p.FindAll(fctx, epol, subj, -1, mcfg)
			if allErr != nil || len(all) != len(refAll) {
				return false
			}
			for i := range all {
				if all[i].Span() != refAll[i].Span() || all[i].StartChar() != refAll[i].StartChar() {
					return false
				}
			}
		}
		return true
	}, nil); err != nil {
		t.Fatalf("StrategyEquivalenceProperty failed: %v", err)
	}

	// 4. Regression checks for script-run, CRLF newline bumpalong, and custom Tables case-folding.
	checkAllStrategies := func(expr string, cfg pcre.CompileConfig, subj string, wantOK bool, wantSpan pcre.Span) {
		t.Helper()
		p, err := pcre.Compile(ctx, cpol, expr, cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, err)
		}
		for _, mode := range allModes {
			m, ok, err := p.Find(strategy.WithForced(ctx, mode), epol, subj, pcre.MatchConfig{})
			if errors.Is(err, strategy.ErrInapplicable) {
				continue
			}
			if err != nil || ok != wantOK || (wantOK && m.Span() != wantSpan) {
				t.Fatalf("Find(%q, %q) mode=%s = (%v, %v, %v), want (%v, %v, nil)", expr, subj, mode, m.Span(), ok, err, wantSpan, wantOK)
			}
		}
	}

	checkAllStrategies(`(*UTF)(*sr:aΩ)`, pcre.CompileConfig{}, "aΩ", false, pcre.Span{})
	checkAllStrategies(`(*UTF)(?s)(*sr:.*a)`, pcre.CompileConfig{}, "Ωa", true, pcre.Span{Start: 2, End: 3})
	checkAllStrategies(`(*UTF)(*sr:.*[ab])`, pcre.CompileConfig{}, "Ωa", true, pcre.Span{Start: 2, End: 3})
	checkAllStrategies(`(*CRLF).*.`, pcre.CompileConfig{}, "\r\n", false, pcre.Span{})
	checkAllStrategies(`(*CRLF).a`, pcre.CompileConfig{}, "\r\na", false, pcre.Span{})
	checkAllStrategies(`(*CRLF)[^\r]a`, pcre.CompileConfig{}, "\r\na", false, pcre.Span{})
	checkAllStrategies(`(*CRLF).{1,2}a`, pcre.CompileConfig{}, "\r\na", false, pcre.Span{})
	checkAllStrategies(`(*CRLF)[^\r-]`, pcre.CompileConfig{}, "\r\n", true, pcre.Span{Start: 1, End: 2})
	checkAllStrategies(`(*CRLF)[^\r-\Q\E]`, pcre.CompileConfig{}, "\r\n", true, pcre.Span{Start: 1, End: 2})
	checkAllStrategies(`(*ANYCRLF)(?m)^.`, pcre.CompileConfig{}, "\r\n", false, pcre.Span{})
	checkAllStrategies(`(*ANYCRLF)(?m)^\n`, pcre.CompileConfig{}, "\r\n", false, pcre.Span{})
	checkAllStrategies(`(*ANYCRLF)(?m)\r^\n`, pcre.CompileConfig{}, "\r\n", true, pcre.Span{Start: 0, End: 2})
	checkAllStrategies(`(*ANY)(?m)\r^\n`, pcre.CompileConfig{}, "\r\n", true, pcre.Span{Start: 0, End: 2})
	checkAllStrategies(`(*ANYCRLF).*\n`, pcre.CompileConfig{}, "\r\n", false, pcre.Span{})
	checkAllStrategies(`(*CRLF)\n`, pcre.CompileConfig{}, "\r\n", true, pcre.Span{Start: 1, End: 2})

	spec1 := pcre.DefaultTables().Spec()
	spec1.Lower['1'] = '2'
	spec1.Upper['2'] = '1'
	p1 := spec1.Props['1']
	p1.Digit = false
	p1.Upper = true
	p1.Word = true
	spec1.Props['1'] = p1
	p2 := spec1.Props['2']
	p2.Digit = false
	p2.Lower = true
	p2.Word = true
	spec1.Props['2'] = p2
	tbl1, err := pcre.NewTables(spec1)
	if err != nil {
		t.Fatalf("NewTables(spec1) failed: %v", err)
	}
	checkAllStrategies(`(*UTF)(?i)1a`, pcre.CompileConfig{Tables: tbl1}, "xx2a", true, pcre.Span{Start: 2, End: 4})
	checkAllStrategies(`(?i)1a`, pcre.CompileConfig{Tables: tbl1}, "xx2a", true, pcre.Span{Start: 2, End: 4})
	checkAllStrategies(`(?i)a(?-i)b`, pcre.CompileConfig{}, "aB", false, pcre.Span{})

	spec2 := pcre.DefaultTables().Spec()
	spec2.Lower[0xAC] = 0x80
	spec2.Upper[0x80] = 0xAC
	spec2.Props[0xAC] = pcre.CharProps{Upper: true, Word: true}
	spec2.Props[0x80] = pcre.CharProps{Lower: true, Word: true}
	tbl2, err := pcre.NewTables(spec2)
	if err != nil {
		t.Fatalf("NewTables(spec2) failed: %v", err)
	}
	checkAllStrategies(`(*UTF)(?i)a(?-i)€`, pcre.CompileConfig{Tables: tbl2}, "a\u2080", false, pcre.Span{})

	spec3 := pcre.DefaultTables().Spec()
	spec3.Props[0xE9].Word = true
	spec3.Props[0xE9].Lower = true
	tbl3, err := pcre.NewTables(spec3)
	if err != nil {
		t.Fatalf("NewTables(spec3) failed: %v", err)
	}
	checkAllStrategies(`(*UTF)\w+`, pcre.CompileConfig{Tables: tbl3}, "é", true, pcre.Span{Start: 0, End: 2})
}

func utf8ValidString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func TestLookaroundsAndPOSIXWordBoundaries(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	cases := []struct {
		expr      string
		subj      string
		wantOK    bool
		wantSpan  pcre.Span
		wantGroup map[int]string
	}{
		// Positive and negative lookaheads + alpha synonyms.
		{expr: `[a-z]+(?=\d)`, subj: "abc123", wantOK: true, wantSpan: pcre.Span{Start: 0, End: 3}},
		{expr: `[a-z]+(*pla:\d)`, subj: "abc123", wantOK: true, wantSpan: pcre.Span{Start: 0, End: 3}},
		{expr: `a(?!b)\w`, subj: "ab ac", wantOK: true, wantSpan: pcre.Span{Start: 3, End: 5}},
		{expr: `a(*nla:b)\w`, subj: "ab ac", wantOK: true, wantSpan: pcre.Span{Start: 3, End: 5}},
		// Capture inside negative lookahead must be rolled back on outer match.
		{expr: `(?!(\d+))([a-z]+)`, subj: "abc", wantOK: true, wantSpan: pcre.Span{Start: 0, End: 3}, wantGroup: map[int]string{1: "", 2: "abc"}},
		// Non-atomic positive lookahead (?*...) / (*napla:...) backtracks into internal captures,
		// whereas atomic positive lookahead (?=...) does NOT backtrack into internal captures.
		{expr: `(?*(a+))a+\1b`, subj: "aaab", wantOK: true, wantSpan: pcre.Span{Start: 0, End: 4}, wantGroup: map[int]string{1: "aa"}},
		{expr: `(*napla:(a+))a+\1b`, subj: "aaab", wantOK: true, wantSpan: pcre.Span{Start: 0, End: 4}, wantGroup: map[int]string{1: "aa"}},
		{expr: `(?=(a+))a+\1b`, subj: "aaab", wantOK: false},
		// Positive and negative lookbehinds (fixed and bounded variable-length) + alpha synonyms.
		{expr: `(?<=foo)bar`, subj: "xxfoobar", wantOK: true, wantSpan: pcre.Span{Start: 5, End: 8}},
		{expr: `(*plb:foo)bar`, subj: "xxfoobar", wantOK: true, wantSpan: pcre.Span{Start: 5, End: 8}},
		{expr: `(?<!foo)bar`, subj: "foobar bazbar", wantOK: true, wantSpan: pcre.Span{Start: 10, End: 13}},
		{expr: `(*nlb:foo)bar`, subj: "foobar bazbar", wantOK: true, wantSpan: pcre.Span{Start: 10, End: 13}},
		{expr: `(?<=a|bc)d`, subj: "bcd", wantOK: true, wantSpan: pcre.Span{Start: 2, End: 3}},
		{expr: `(?<=(a{1,3}))b`, subj: "aaab", wantOK: true, wantSpan: pcre.Span{Start: 3, End: 4}, wantGroup: map[int]string{1: "aaa"}},
		{expr: `(?<=a{1,3})b`, subj: "aa_b", wantOK: false},
		{expr: `(?<*(a{1,3}))b\1`, subj: "aaaba", wantOK: true, wantSpan: pcre.Span{Start: 3, End: 5}, wantGroup: map[int]string{1: "a"}},
		{expr: `(*naplb:(a{1,3}))b\1`, subj: "aaaba", wantOK: true, wantSpan: pcre.Span{Start: 3, End: 5}, wantGroup: map[int]string{1: "a"}},
		// Multi-byte UTF-8 lookbehinds.
		{expr: `(*UTF)(?<=αβ)γ`, subj: "αβγ", wantOK: true, wantSpan: pcre.Span{Start: 4, End: 6}},
		{expr: `(*UTF)(?<=α{1,3})γ`, subj: "ααγ", wantOK: true, wantSpan: pcre.Span{Start: 4, End: 6}},
		// POSIX [[:<:]] and [[:>:]] start-of-word and end-of-word boundaries.
		{expr: `[[:<:]]cat[[:>:]]`, subj: "scatter cat! cathedral", wantOK: true, wantSpan: pcre.Span{Start: 8, End: 11}},
		{expr: `(*UTF)(*UCP)[[:<:]]αβ[[:>:]]`, subj: "αβγ αβ!", wantOK: true, wantSpan: pcre.Span{Start: 7, End: 11}},
	}

	for _, tc := range cases {
		pat, err := pcre.Compile(ctx, cpol, tc.expr, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		m, ok, err := pat.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || ok != tc.wantOK {
			t.Fatalf("Find(%q, %q) = (%v, %v), want ok=%v", tc.expr, tc.subj, ok, err, tc.wantOK)
		}
		if !ok {
			continue
		}
		if m.Span() != tc.wantSpan {
			t.Fatalf("Find(%q, %q) span = %+v, want %+v", tc.expr, tc.subj, m.Span(), tc.wantSpan)
		}
		for idx, want := range tc.wantGroup {
			got, set := m.GroupString(tc.subj, idx)
			if want == "" && !set {
				continue
			}
			if got != want {
				t.Fatalf("Find(%q, %q) group %d = (%q, %v), want %q", tc.expr, tc.subj, idx, got, set, want)
			}
		}
	}
}

func TestLookbehindLengthValidationAndBudget(t *testing.T) {
	ctx := context.Background()

	// 1. Unbounded quantifier in lookbehind -> CompileErrLookbehindNotFixedLength (125);
	// >2000 branch length checks -> CompileErrLookbehindTooComplicated (135).
	_, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<=a+)b`, pcre.CompileConfig{})
	var ce *pcre.CompileError
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrLookbehindNotFixedLength {
		t.Fatalf("Compile((?<=a+)b) = %v, want CompileErrLookbehindNotFixedLength", err)
	}
	complicatedLB := `(?<=` + strings.Repeat(`(?:a|b)`, 1005) + `)x`
	_, err = pcre.Compile(ctx, pcre.UnlimitedCompilePolicy(), complicatedLB, pcre.CompileConfig{})
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrLookbehindTooComplicated {
		t.Fatalf("Compile(complicatedLB) = %v, want CompileErrLookbehindTooComplicated", err)
	}

	// 2. \C in UTF-8 lookbehind -> CompileErrBackslashCInLookbehind (136).
	_, err = pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(*UTF)(?<=\C)a`, pcre.CompileConfig{})
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrBackslashCInLookbehind {
		t.Fatalf("Compile((*UTF)(?<=\\C)a) = %v, want CompileErrBackslashCInLookbehind", err)
	}

	// 3. Variable-length lookbehind exceeding DefaultMaxVarLookbehind (255) -> CompileErrVariableLookbehindTooLong (200).
	_, err = pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<=a{1,256})b`, pcre.CompileConfig{})
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrVariableLookbehindTooLong {
		t.Fatalf("Compile((?<=a{1,256})b) = %v, want CompileErrVariableLookbehindTooLong", err)
	}

	// 4. Custom CompileConfig MaxVarLookbehind and fixed-lookbehind maxBranchLength (65535) enforcement.
	cpol := pcre.DefaultCompilePolicy()
	vcfg := pcre.CompileConfig{
		MaxVarLookbehind: pcre.SomeUint32(4),
	}
	if _, err := pcre.Compile(ctx, cpol, `(?<=a{1,5})b`, vcfg); !errors.As(err, &ce) || ce.Code != pcre.CompileErrVariableLookbehindTooLong {
		t.Fatalf("Compile((?<=a{1,5})b) with MaxVarLookbehind=4 = %v, want CompileErrVariableLookbehindTooLong", err)
	}
	if _, err := pcre.Compile(ctx, cpol, `(?<=a{65535}a)b`, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrLookbehindTooLong {
		t.Fatalf("Compile((?<=a{65535}a)b) = %v, want CompileErrLookbehindTooLong", err)
	}
	patOK, err := pcre.Compile(ctx, cpol, `(?<=a{1,4})b`, vcfg)
	if err != nil || patOK.MaxLookbehind() != 4 {
		t.Fatalf("Compile((?<=a{1,4})b) = (%v, %v), want MaxLookbehind=4", patOK, err)
	}

	// 5. Outer lookbehind error precedence/offset before nested lookbehind, and non-exponential nested lookbehind scan.
	if _, err := pcre.Compile(ctx, cpol, `(?<=a+(?<=b{1,256}))`, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrLookbehindNotFixedLength || ce.Offset != 0 {
		t.Fatalf("Compile((?<=a+(?<=b{1,256}))) = %v, want CompileErrLookbehindNotFixedLength at offset 0", err)
	}
	nested11 := `(?<=(?<=(?<=(?<=(?<=(?<=(?<=(?<=(?<=(?<=(?<=a)a)a)a)a)a)a)a)a)a)a)`
	if _, err := pcre.Compile(ctx, cpol, nested11, pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile(11-deep nested lookbehind) failed: %v", err)
	}

	// 6. Position-slot overflow (>65536 lookarounds) fails closed with CompileErrPatternTooLarge (120).
	if _, err := pcre.Compile(ctx, pcre.UnlimitedCompilePolicy(), strings.Repeat("(?=a)", 65537), pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrPatternTooLarge {
		t.Fatalf("Compile(65537 lookarounds) = %v, want CompileErrPatternTooLarge", err)
	}
}

func TestAtomicGroups(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// (?>a+)a and (*atomic:a+)a must never match "aaa" because the atomic group
	// consumes all 'a's and discards internal backtracking points.
	for _, expr := range []string{`(?>a+)a`, `(*atomic:a+)a`} {
		pat, err := pcre.Compile(ctx, cpol, expr, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, err)
		}
		if ok, err := pat.Matches(ctx, epol, "aaa", pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("Matches(%q, \"aaa\") = (%v, %v), want (false, nil)", expr, ok, err)
		}
	}

	// (?>ab|a)b on "ab": atomic group matches "ab" on branch 1, then outer 'b' fails
	// and cannot backtrack to branch 2 ("a").
	patAlt, _ := pcre.Compile(ctx, cpol, `^(?>ab|a)b$`, pcre.CompileConfig{})
	if ok, _ := patAlt.Matches(ctx, epol, "ab", pcre.MatchConfig{}); ok {
		t.Fatal("^(?>ab|a)b$ must not match \"ab\"")
	}
	if ok, _ := patAlt.Matches(ctx, epol, "abb", pcre.MatchConfig{}); !ok {
		t.Fatal("^(?>ab|a)b$ must match \"abb\"")
	}
}

func TestBackreferences(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. Numbered, relative, and named backreference forms.
	forms := []struct {
		expr string
		cfg  pcre.CompileConfig
		subj string
		want bool
	}{
		{expr: `^([a-z]+)-\1$`, subj: "hello-hello", want: true},
		{expr: `^([a-z]+)-\1$`, subj: "hello-world", want: false},
		{expr: `^([a-z]+)-\g1$`, subj: "hello-hello", want: true},
		{expr: `^([a-z]+)-\g{1}$`, subj: "hello-hello", want: true},
		{expr: `^([a-z]+)-\g{-1}$`, subj: "hello-hello", want: true},
		{expr: `^(?:\g{+1}|(b))+$`, subj: "bb", want: true},
		{expr: `^(?<w>[a-z]+)-\k<w>$`, subj: "hello-hello", want: true},
		{expr: `^(?'w'[a-z]+)-\k'w'$`, subj: "hello-hello", want: true},
		{expr: `^(?<w>[a-z]+)-\k{w}$`, subj: "hello-hello", want: true},
		{expr: `^(?P<w>[a-z]+)-(?P=w)$`, subj: "hello-hello", want: true},
		{expr: `^(?<w>[a-z]+)-\g{w}$`, subj: "hello-hello", want: true},
		// Duplicate group names (?J) and branch-reset (?|...): first set group wins.
		{expr: `(?J)^(?:(?<n>a)|(?<n>b))-\k<n>$`, subj: "b-b", want: true},
		{expr: `^(?|(a)|(b))-\1$`, subj: "b-b", want: true},
		// Unset backreference fails by default, succeeds empty under OptMatchUnsetBackref.
		{expr: `^(a)?b\1$`, subj: "b", want: false},
		{expr: `^(a)?b\1$`, cfg: pcre.CompileConfig{MatchUnsetBackref: true}, subj: "b", want: true},
		// Self-referential group (a\1): \1 is initially unset and fails on first iteration.
		{expr: `^(a\1)$`, subj: "aa", want: false},
		// Caseless backreference: ASCII, UTF-8 multi-case (Kelvin sign U+212A), and Turkish casing.
		{expr: `(?i)^([a-z]+)-\1$`, subj: "HeLLo-hEllO", want: true},
		{expr: `(*UTF)(?i)^(\x{212a})\1$`, subj: "\u212ak", want: true},
		{expr: `(*UTF)(?i)^(\x{212a})\1$`, subj: "\u212aK", want: true},
		{expr: `(*UTF)(?i)^([iI])-\1$`, cfg: pcre.CompileConfig{TurkishCasing: true}, subj: "i-I", want: false},
		{expr: `(*UTF)(?i)^([i\x{0130}])-\1$`, cfg: pcre.CompileConfig{TurkishCasing: true}, subj: "i-\u0130", want: true},
		// ExtraPythonOctal forces 3-digit \100 to octal 0x40 ('@').
		{expr: `^\100$`, cfg: pcre.CompileConfig{PythonOctal: true}, subj: "@", want: true},
	}

	for _, tc := range forms {
		pat, err := pcre.Compile(ctx, cpol, tc.expr, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		got, err := pat.Matches(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || got != tc.want {
			t.Fatalf("Matches(%q, %q) = (%v, %v), want (%v, nil)", tc.expr, tc.subj, got, err, tc.want)
		}
	}

	// 2. Custom character tables in caseless backreferences: used in 8-bit byte mode,
	// ignored in favor of UCD in OptUTF and OptUCP modes (matching PCRE2 10.49 match_ref).
	spec := pcre.DefaultTableSpec()
	spec.Lower['A'] = 'b'
	spec.Upper['b'] = 'A'
	spec.Lower['B'] = 'a'
	spec.Upper['a'] = 'B'
	customTbl, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}
	patByteTbl, err := pcre.Compile(ctx, cpol, `(?i)^(A)\1$`, pcre.CompileConfig{Tables: customTbl})
	if err != nil {
		t.Fatalf("Compile byte custom tables failed: %v", err)
	}
	if ok, err := patByteTbl.Matches(ctx, epol, "Ab", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches byte custom tables on \"Ab\" = (%v, %v), want (true, nil)", ok, err)
	}
	for _, cfg := range []pcre.CompileConfig{{UTF: true, Tables: customTbl}, {UCP: true, Tables: customTbl}} {
		patUCD, err := pcre.Compile(ctx, cpol, `(?i)^(A)\1$`, cfg)
		if err != nil {
			t.Fatalf("Compile(%+v) custom tables failed: %v", cfg, err)
		}
		if ok, err := patUCD.Matches(ctx, epol, "Ab", pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("Matches(%+v) custom tables on \"Ab\" = (%v, %v), want (false, nil)", cfg, ok, err)
		}
	}
}

func TestBackslashKAndRetrogradeSpans(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. \K resets match start while preserving StartChar().
	patK, err := pcre.Compile(ctx, cpol, `foo\Kbar`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(foo\\Kbar) failed: %v", err)
	}
	m, ok, err := patK.Find(ctx, epol, "xxfoobar", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(foo\\Kbar) = (%v, %v), want true", ok, err)
	}
	if m.StartChar() != 2 || m.Span() != (pcre.Span{Start: 5, End: 8}) {
		t.Fatalf("StartChar=%d, Span=%+v, want StartChar=2, Span=[5, 8]", m.StartChar(), m.Span())
	}

	// 2. \K inside lookaround is rejected by default with CompileErrBackslashKInLookaround (199).
	_, err = pcre.Compile(ctx, cpol, `(?=a\K)a`, pcre.CompileConfig{})
	var ce *pcre.CompileError
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrBackslashKInLookaround {
		t.Fatalf("Compile((?=a\\K)a) = %v, want CompileErrBackslashKInLookaround", err)
	}

	// 3. With ExtraAllowLookaroundBsK, \K inside lookahead can produce a retrograde span (Start > End).
	patRetro, err := pcre.Compile(ctx, cpol, `(?=ab\K)a`, pcre.CompileConfig{
		AllowLookaroundBsK: true,
	})
	if err != nil {
		t.Fatalf("Compile((?=ab\\K)a) with ExtraAllowLookaroundBsK failed: %v", err)
	}
	mRetro, ok, err := patRetro.Find(ctx, epol, "ab", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find((?=ab\\K)a, \"ab\") = (%v, %v), want true", ok, err)
	}
	if mRetro.StartChar() != 0 || mRetro.Span() != (pcre.Span{Start: 2, End: 1}) {
		t.Fatalf("retrograde match: StartChar=%d, Span=%+v, want 0, [2, 1]", mRetro.StartChar(), mRetro.Span())
	}
	// GroupString and GroupBytes must return ("", false) and (nil, false) on retrograde spans without panicking.
	if s, ok := mRetro.GroupString("ab", 0); ok || s != "" {
		t.Fatalf("GroupString on retrograde span = (%q, %v), want (\"\", false)", s, ok)
	}
	if b, ok := mRetro.GroupBytes([]byte("ab"), 0); ok || b != nil {
		t.Fatalf("GroupBytes on retrograde span = (%v, %v), want (nil, false)", b, ok)
	}
	// Split on a retrograde match must fail closed with *MatchSpanError.
	if _, err := patRetro.Split(ctx, epol, "ab", -1, pcre.MatchConfig{}); !errors.Is(err, pcre.ErrMatchSpan) {
		t.Fatalf("Split on retrograde match = %v, want ErrMatchSpan", err)
	}

	// 4. FindAll with a\K (bsk-empty-advance: Start != StartChar && End == StartChar)
	// and (?=a\K)a must terminate cleanly and match PCRE2 continuation.
	patEmptyK, _ := pcre.Compile(ctx, cpol, `a\K`, pcre.CompileConfig{})
	allEmptyK, err := patEmptyK.FindAll(ctx, epol, "aa", -1, pcre.MatchConfig{})
	if err != nil || len(allEmptyK) != 2 ||
		allEmptyK[0].Span() != (pcre.Span{Start: 1, End: 1}) ||
		allEmptyK[1].Span() != (pcre.Span{Start: 2, End: 2}) {
		t.Fatalf("FindAll(a\\K, \"aa\") = (%+v, %v), want [1,1], [2,2]", allEmptyK, err)
	}

	patLookK, _ := pcre.Compile(ctx, cpol, `(?=a\K)`, pcre.CompileConfig{
		AllowLookaroundBsK: true,
	})
	allLookK, err := patLookK.FindAll(ctx, epol, "aa", -1, pcre.MatchConfig{})
	if err != nil || len(allLookK) != 2 ||
		allLookK[0].Span() != (pcre.Span{Start: 1, End: 0}) ||
		allLookK[1].Span() != (pcre.Span{Start: 2, End: 1}) {
		t.Fatalf("FindAll((?=a\\K), \"aa\") = (%+v, %v), want [1,0], [2,1]", allLookK, err)
	}
}

func TestRecursionSubroutinesAndDefine(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	cases := []struct {
		expr    string
		cfg     pcre.CompileConfig
		subj    string
		wantOK  bool
		wantG0  string
		wantG1  string
		wantG1S bool
	}{
		// Whole-pattern recursion forms: (?R), (?0), \g<0>, \g'0'.
		{expr: `a(?R)?z`, cfg: pcre.CompileConfig{Anchored: true, EndAnchored: true}, subj: "aaazzz", wantOK: true, wantG0: "aaazzz"},
		{expr: `a(?R)?z`, cfg: pcre.CompileConfig{Anchored: true, EndAnchored: true}, subj: "aaazz", wantOK: false},
		{expr: `a(?0)?z`, cfg: pcre.CompileConfig{Anchored: true, EndAnchored: true}, subj: "aazz", wantOK: true, wantG0: "aazz"},
		{expr: `a\g<0>?z`, cfg: pcre.CompileConfig{Anchored: true, EndAnchored: true}, subj: "aazz", wantOK: true, wantG0: "aazz"},
		{expr: `a\g'0'?z`, cfg: pcre.CompileConfig{Anchored: true, EndAnchored: true}, subj: "aazz", wantOK: true, wantG0: "aazz"},

		// Numbered, relative, and named subroutine calls: (?1), (?+1), (?-1), (?&name), (?P>name), \g<...>, \g'...'.
		{expr: `^(a(?1)?b)$`, subj: "aaabbb", wantOK: true, wantG0: "aaabbb", wantG1: "aaabbb", wantG1S: true},
		{expr: `^(?+1)([a-z]+)$`, subj: "abc123", wantOK: false},
		{expr: `^(?+1)-([a-z]+)$`, subj: "abc-def", wantOK: true, wantG0: "abc-def", wantG1: "def", wantG1S: true},
		{expr: `^([a-z]+)-(?-1)$`, subj: "abc-def", wantOK: true, wantG0: "abc-def", wantG1: "abc", wantG1S: true},
		{expr: `^(?<p>\((?:[^()]|(?&p))*\))$`, subj: "(a(b)c)", wantOK: true, wantG0: "(a(b)c)", wantG1: "(a(b)c)", wantG1S: true},
		{expr: `^(?P<p>\((?:[^()]|(?P>p))*\))$`, subj: "(a(b)c)", wantOK: true, wantG0: "(a(b)c)", wantG1: "(a(b)c)", wantG1S: true},
		{expr: `^(?<p>[a-z]+)-\g<p>-\g'p'-\g<1>-\g'1'-\g<-1>$`, subj: "ab-cd-ef-gh-ij-kl", wantOK: true, wantG0: "ab-cd-ef-gh-ij-kl", wantG1: "ab", wantG1S: true},
		{expr: `^\g<+1>-([0-9]+)$`, subj: "12-34", wantOK: true, wantG0: "12-34", wantG1: "34", wantG1S: true},

		// (?(DEFINE)...) library groups: zero-width at definition site, callable by number or name.
		{expr: `(?(DEFINE)(?<dig>[0-9]+)(?<word>[a-z]+))^(?&word)-(?&dig)-(?1)$`, subj: "foo-123-456", wantOK: true, wantG0: "foo-123-456", wantG1S: false},

		// Subroutine capture restoration and backtracking into a returned subroutine.
		{expr: `^((a)|b)(?1)$`, subj: "ba", wantOK: true, wantG0: "ba", wantG1: "b", wantG1S: true},
		{expr: `^((a)|b)(?1)$`, subj: "ab", wantOK: true, wantG0: "ab", wantG1: "a", wantG1S: true},
		{expr: `^(a)(?2)b\1(?(DEFINE)((a|ab)))$`, subj: "aaba", wantOK: true, wantG0: "aaba", wantG1: "a", wantG1S: true},
		{expr: `^(?1)b(?(DEFINE)(ab|a))$`, subj: "ab", wantOK: true, wantG0: "ab"},

		// Subroutine inside a lookbehind assertion.
		{expr: `(?(DEFINE)(abc|de))(?<=(?1))x`, subj: "abcx", wantOK: true, wantG0: "x"},
		{expr: `(?(DEFINE)(abc|de))(?<=(?1))x`, subj: "dex", wantOK: true, wantG0: "x"},
		{expr: `(?(DEFINE)(abc|de))(?<=(?1))x`, subj: "abx", wantOK: false},
	}

	for _, tc := range cases {
		pat, err := pcre.Compile(ctx, cpol, tc.expr, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		m, ok, err := pat.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || ok != tc.wantOK {
			t.Fatalf("Find(%q, %q) = (%v, %v), want (%v, nil)", tc.expr, tc.subj, ok, err, tc.wantOK)
		}
		if !ok {
			continue
		}
		if gotG0, _ := m.GroupString(tc.subj, 0); gotG0 != tc.wantG0 {
			t.Fatalf("Find(%q, %q) G0 = %q, want %q", tc.expr, tc.subj, gotG0, tc.wantG0)
		}
		gotG1, gotG1S := m.GroupString(tc.subj, 1)
		if gotG1S != tc.wantG1S || (tc.wantG1S && gotG1 != tc.wantG1) {
			t.Fatalf("Find(%q, %q) G1 = (%q, %v), want (%q, %v)", tc.expr, tc.subj, gotG1, gotG1S, tc.wantG1, tc.wantG1S)
		}
	}

	// Compile-time error for multi-branch (?(DEFINE)a|b).
	_, err := pcre.Compile(ctx, cpol, `(?(DEFINE)a|b)`, pcre.CompileConfig{})
	var ce *pcre.CompileError
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrSubroutineMustBeSingle {
		t.Fatalf("Compile((?(DEFINE)a|b)) = %v, want CompileErrSubroutineMustBeSingle (154)", err)
	}
}

func TestConditionalGroups(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	cases := []struct {
		expr   string
		cfg    pcre.CompileConfig
		subj   string
		wantOK bool
		wantG0 string
	}{
		// Capture conditions: numbered, relative, named (<name>, 'name', bare name).
		{expr: `^(a)?(?(1)b|c)$`, subj: "ab", wantOK: true, wantG0: "ab"},
		{expr: `^(a)?(?(1)b|c)$`, subj: "c", wantOK: true, wantG0: "c"},
		{expr: `^(a)?(?(1)b|c)$`, subj: "ac", wantOK: false},
		{expr: `^(a)?(?(-1)b|c)$`, subj: "ab", wantOK: true, wantG0: "ab"},
		{expr: `^(?(+1)b|c)(a)?$`, subj: "ca", wantOK: true, wantG0: "ca"},
		{expr: `^(?<x>a)?(?(<x>)b|c)$`, subj: "ab", wantOK: true, wantG0: "ab"},
		{expr: `^(?'x'a)?(?('x')b|c)$`, subj: "c", wantOK: true, wantG0: "c"},
		{expr: `^(?<x>a)?(?(x)b|c)$`, subj: "ab", wantOK: true, wantG0: "ab"},
		{expr: `(?J)^(?:(?<x>a)|(?<x>b))?(?(x)y|z)$`, subj: "by", wantOK: true, wantG0: "by"},

		// Recursion conditions: (?(R)...), (?(R0)...), (?(R1)...), (?(R&name)...).
		{expr: `^(?(R)a|(?R))$`, subj: "a", wantOK: true, wantG0: "a"},
		{expr: `^((?(R1)a|(?1)))$`, subj: "a", wantOK: true, wantG0: "a"},
		{expr: `^(?<g>(?(R&g)a|(?&g)))$`, subj: "a", wantOK: true, wantG0: "a"},
		{expr: `^(?1)(?(DEFINE)((?2))((?(R1)a|b)))$`, subj: "b", wantOK: true, wantG0: "b"},
		{expr: `^(?1)(?(DEFINE)((?2))((?(R2)a|b)))$`, subj: "a", wantOK: true, wantG0: "a"},
		{expr: `^(?1)(?(DEFINE)((?(R0)a|b)))$`, subj: "a", wantOK: true, wantG0: "a"},
		// When a group is literally named R1, (?(R1)...) tests capture R1 rather than recursion.
		{expr: `^(?<R1>a)?(?(R1)b|c)$`, subj: "ab", wantOK: true, wantG0: "ab"},

		// Version conditions against PCRE2 10.49.
		{expr: `^(?(VERSION=10.49)yes|no)$`, subj: "yes", wantOK: true, wantG0: "yes"},
		{expr: `^(?(VERSION=10.48)yes|no)$`, subj: "no", wantOK: true, wantG0: "no"},
		{expr: `^(?(VERSION>=10.49)yes|no)$`, subj: "yes", wantOK: true, wantG0: "yes"},
		{expr: `^(?(VERSION>=10.0)yes|no)$`, subj: "yes", wantOK: true, wantG0: "yes"},
		{expr: `^(?(VERSION>=11.0)yes|no)$`, subj: "no", wantOK: true, wantG0: "no"},

		// Assertion conditions (positive/negative lookahead and lookbehind, including capture retention into else branch).
		{expr: `^(?(?=[0-9])[0-9]+|[a-z]+)$`, subj: "123", wantOK: true, wantG0: "123"},
		{expr: `^(?(?=[0-9])[0-9]+|[a-z]+)$`, subj: "abc", wantOK: true, wantG0: "abc"},
		{expr: `^(?(?=(a))a\1|b)$`, subj: "aa", wantOK: true, wantG0: "aa"},
		{expr: `^(?(?!(a))b|a\1)$`, subj: "aa", wantOK: true, wantG0: "aa"},
		{expr: `^.(?(?<=a)b|c)$`, subj: "ab", wantOK: true, wantG0: "ab"},
		{expr: `^.(?(?<!a)b|c)$`, subj: "xb", wantOK: true, wantG0: "xb"},
		{expr: `^(?(*pla:[0-9])[0-9]+|[a-z]+)$`, subj: "42", wantOK: true, wantG0: "42"},
	}

	for _, tc := range cases {
		pat, err := pcre.Compile(ctx, cpol, tc.expr, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		m, ok, err := pat.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || ok != tc.wantOK {
			t.Fatalf("Find(%q, %q) = (%v, %v), want (%v, nil)", tc.expr, tc.subj, ok, err, tc.wantOK)
		}
		if ok {
			if got, _ := m.GroupString(tc.subj, 0); got != tc.wantG0 {
				t.Fatalf("Find(%q, %q) G0 = %q, want %q", tc.expr, tc.subj, got, tc.wantG0)
			}
		}
	}

	// Compile errors for invalid conditional syntax.
	errCases := []struct {
		pat      string
		wantCode pcre.CompileErrorCode
	}{
		{pat: `(a)(?(1)b|c|d)`, wantCode: pcre.CompileErrTooManyConditionBranches},
		{pat: `(?(*napla:a)b|c)`, wantCode: pcre.CompileErrConditionAssertionExpected},
		{pat: `(?(VERSION>10.0)a|b)`, wantCode: pcre.CompileErrConditionSyntaxError},
	}
	for _, tc := range errCases {
		_, err := pcre.Compile(ctx, cpol, tc.pat, pcre.CompileConfig{})
		var ce *pcre.CompileError
		if !errors.As(err, &ce) || ce.Code != tc.wantCode {
			t.Fatalf("Compile(%q) = %v, want code %d", tc.pat, err, tc.wantCode)
		}
	}
}

func TestRuntimePatternErrors(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. RuntimeErrorRecurseLoop (-52).
	patLoop, err := pcre.Compile(ctx, cpol, `a?(?R)|b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a?(?R)|b) failed: %v", err)
	}
	_, _, err = patLoop.Find(ctx, epol, "ab", pcre.MatchConfig{})
	if !errors.Is(err, pcre.ErrPatternRuntime) {
		t.Fatalf("Find(a?(?R)|b, \"ab\") err = %v, want ErrPatternRuntime", err)
	}
	var pre *pcre.PatternRuntimeError
	if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorRecurseLoop || pre.SubjectOffset != 1 || pre.Error() == "" {
		t.Fatalf("PatternRuntimeError = %+v, want Kind=RuntimeErrorRecurseLoop, SubjectOffset=1", pre)
	}

	// With MatchDisableRecurseLoopCheck, recursion continues until DepthLimit is exceeded.
	boundedPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxDepth:       pcre.BoundedLimit[uint64](32),
		MaxWork:        pcre.BoundedLimit[uint64](100000),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](1 << 20),
	})
	_, _, err = patLoop.Find(ctx, boundedPol, "ab", pcre.MatchConfig{
		DisableRecurseLoopCheck: true,
	})
	if !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("Find with MatchDisableRecurseLoopCheck = %v, want ErrLimitExceeded", err)
	}

	// Recursion at the same subject offset that advances last_used_ptr via a lookahead is allowed once,
	// whereas setting an empty capture group () without advancing last_used_ptr triggers RuntimeErrorRecurseLoop.
	patCapRec, err := pcre.Compile(ctx, cpol, `(?1)(?(DEFINE)((?(2)ab|(?=(a))(?1))))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile lookahead-progress recursion failed: %v", err)
	}
	if ok, err := patCapRec.Matches(ctx, epol, "ab", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches lookahead-progress recursion = (%v, %v), want (true, nil)", ok, err)
	}
	patEmptyCapLoop, err := pcre.Compile(ctx, cpol, `(?1)(?(DEFINE)((?(2)a|())(?1)|b))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile empty-capture recursion failed: %v", err)
	}
	_, _, err = patEmptyCapLoop.Find(ctx, epol, "ab", pcre.MatchConfig{})
	if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorRecurseLoop || pre.SubjectOffset != 0 {
		t.Fatalf("Find empty-capture recursion err = %v, want RuntimeErrorRecurseLoop at 0", err)
	}

	// 2. RuntimeErrorBadBackslashK (-75) via subroutine called from lookaround.
	patBsK, err := pcre.Compile(ctx, cpol, `(?=(?1))a(?(DEFINE)(ab\K))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?=(?1))a(?(DEFINE)(ab\\K))) failed: %v", err)
	}
	_, _, err = patBsK.Find(ctx, epol, "ab", pcre.MatchConfig{})
	if !errors.Is(err, pcre.ErrPatternRuntime) {
		t.Fatalf("Find lookaround subroutine \\K err = %v, want ErrPatternRuntime", err)
	}
	if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorBadBackslashK || pre.SubjectOffset != 1 {
		t.Fatalf("PatternRuntimeError = %+v, want Kind=RuntimeErrorBadBackslashK, SubjectOffset=1", pre)
	}

	// With ExtraAllowLookaroundBsK, the same pattern succeeds at runtime (retrograde span [2, 1]).
	patBsKOK, err := pcre.Compile(ctx, cpol, `(?=(?1))a(?(DEFINE)(ab\K))`, pcre.CompileConfig{
		AllowLookaroundBsK: true,
	})
	if err != nil {
		t.Fatalf("Compile with ExtraAllowLookaroundBsK failed: %v", err)
	}
	m, ok, err := patBsKOK.Find(ctx, epol, "ab", pcre.MatchConfig{})
	if err != nil || !ok || m.Span() != (pcre.Span{Start: 2, End: 1}) {
		t.Fatalf("Find with ExtraAllowLookaroundBsK = (%+v, %v, %v), want [2, 1]", m.Span(), ok, err)
	}
}

func TestBacktrackingControlVerbs(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	cases := []struct {
		expr     string
		subj     string
		wantOK   bool
		wantG0   string
		wantMark string
		hasMark  bool
	}{
		// (*MARK:NAME) and (*:NAME).
		{expr: `a(*MARK:first)b|a(*:second)c`, subj: "ac", wantOK: true, wantG0: "ac", wantMark: "second", hasMark: true},
		{expr: `a(*MARK:x)b`, subj: "ab", wantOK: true, wantG0: "ab", wantMark: "x", hasMark: true},
		{expr: `(?1)b(?(DEFINE)(a(*MARK:inner)))`, subj: "ab", wantOK: true, wantG0: "ab", wantMark: "inner", hasMark: true},
		{expr: `(?1)b(?(DEFINE)(a(*MARK:inner)x|a))`, subj: "ab", wantOK: true, wantG0: "ab", hasMark: false},

		// (*FAIL) / (*F).
		{expr: `a(*FAIL)|ab`, subj: "ab", wantOK: true, wantG0: "ab"},
		{expr: `a(*F)|ac`, subj: "ac", wantOK: true, wantG0: "ac"},

		// (*ACCEPT) at top-level, inside capturing groups, inside subroutines, and inside assertions.
		{expr: `a(b(*ACCEPT)c)d`, subj: "abx", wantOK: true, wantG0: "ab"},
		{expr: `(a)(?2)b(?(DEFINE)(c(*ACCEPT)d))`, subj: "acbd", wantOK: true, wantG0: "acb"},
		{expr: `(?=(a(*ACCEPT)b))a`, subj: "a", wantOK: true, wantG0: "a"},
		{expr: `(*napla:(a(*ACCEPT)b))ac`, subj: "ac", wantOK: true, wantG0: "ac"},
		{expr: `(?*a(*ACCEPT)|a(c))a\1`, subj: "ac", wantOK: false},
		{expr: `(?<=a(*ACCEPT)b)c`, subj: "ac", wantOK: true, wantG0: "c"},
		{expr: `a(*ACCEPT:acc)b`, subj: "ab", wantOK: true, wantG0: "a", wantMark: "acc", hasMark: true},
		{expr: `a(*MARK:FOO)x|b(*ACCEPT)y`, subj: "b", wantOK: true, wantG0: "b", hasMark: false},
		{expr: `(*MARK:FOO)(*MARK:BAR)a(*ACCEPT)`, subj: "a", wantOK: true, wantG0: "a", wantMark: "BAR", hasMark: true},

		// (*PRUNE) and (*PRUNE:NAME).
		{expr: `a+(*PRUNE)c|aab`, subj: "aab", wantOK: false},
		{expr: `aa(*PRUNE:p)c|ab`, subj: "aab", wantOK: true, wantG0: "ab"},
		{expr: `a(*PRUNE:p)b|ab`, subj: "ab", wantOK: true, wantG0: "ab", wantMark: "p", hasMark: true},
		{expr: `a(?!c(*PRUNE)y|c)cb|acxb`, subj: "acb", wantOK: true, wantG0: "acb"},
		{expr: `(?s).*?a(*PRUNE)b`, subj: "aab", wantOK: true, wantG0: "ab"},

		// (*SKIP) and (*SKIP:NAME).
		{expr: `aa(*SKIP)c|ab`, subj: "aaab", wantOK: true, wantG0: "ab"},
		{expr: `a(*MARK:here)b(*SKIP:here)c|bxb`, subj: "abxbc", wantOK: true, wantG0: "bxb"},
		{expr: `a(*SKIP:missing)c|ab`, subj: "ab", wantOK: true, wantG0: "ab"},
		{expr: `(*MARK:m)a(?1)b|ac(?(DEFINE)(c(*SKIP:m)d))`, subj: "acxb", wantOK: true, wantG0: "ac"},

		// (*THEN) and (*THEN:NAME).
		{expr: `a+([ac](*THEN)c)|x`, subj: "aac", wantOK: false},
		{expr: `a+(*napla:[ac](*THEN)c)ac|x`, subj: "aac", wantOK: true, wantG0: "aac"},
		{expr: `a+(?=[ac](*THEN)c)ac|x`, subj: "aac", wantOK: true, wantG0: "aac"},
		{expr: `a+(?1)|x(?(DEFINE)([ac](*THEN)c))`, subj: "aac", wantOK: true, wantG0: "aac"},
		{expr: `a(*THEN:t)b|ac`, subj: "ac", wantOK: true, wantG0: "ac"},
		{expr: `a(*THEN:t)b`, subj: "ab", wantOK: true, wantG0: "ab", wantMark: "t", hasMark: true},

		// (*COMMIT).
		{expr: `a(*COMMIT)b|ac`, subj: "acab", wantOK: false},
		{expr: `a(?!c(*COMMIT)y|c)cxb`, subj: "acxb", wantOK: true, wantG0: "acxb"},
	}

	for _, tc := range cases {
		pat, err := pcre.Compile(ctx, cpol, tc.expr, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		m, ok, err := pat.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || ok != tc.wantOK {
			t.Fatalf("Find(%q, %q) = (%v, %v), want (%v, nil)", tc.expr, tc.subj, ok, err, tc.wantOK)
		}
		if !ok {
			continue
		}
		if got, _ := m.GroupString(tc.subj, 0); got != tc.wantG0 {
			t.Fatalf("Find(%q, %q) G0 = %q, want %q", tc.expr, tc.subj, got, tc.wantG0)
		}
		gotMark, gotHasMark := m.Mark()
		if gotHasMark != tc.hasMark || gotMark != tc.wantMark {
			t.Fatalf("Find(%q, %q) Mark() = (%q, %v), want (%q, %v)", tc.expr, tc.subj, gotMark, gotHasMark, tc.wantMark, tc.hasMark)
		}
		gotMarkBytes, gotHasMarkB := m.MarkBytes()
		if gotHasMarkB != tc.hasMark || string(gotMarkBytes) != tc.wantMark {
			t.Fatalf("Find(%q, %q) MarkBytes() = (%q, %v), want (%q, %v)", tc.expr, tc.subj, gotMarkBytes, gotHasMarkB, tc.wantMark, tc.hasMark)
		}
		if gotHasMarkB && len(gotMarkBytes) > 0 {
			gotMarkBytes[0] ^= 0xFF
			again, _ := m.Mark()
			if again != tc.wantMark {
				t.Fatalf("mutating MarkBytes() mutated Match.Mark(): got %q, want %q", again, tc.wantMark)
			}
		}
	}

	// Empty (*MARK:) requires a non-empty name (CompileErrMarkMissingArgument = 166).
	_, err := pcre.Compile(ctx, cpol, `a(*MARK:)b`, pcre.CompileConfig{})
	var ce *pcre.CompileError
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrMarkMissingArgument {
		t.Fatalf("Compile(a(*MARK:)b) = %v, want CompileErrMarkMissingArgument (166)", err)
	}
}

func TestCalloutsAndCalloutViewLifetime(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. ExtraNeverCallout rejects (?C...) at compile time with CompileErrCalloutNotAllowed (203).
	_, err := pcre.Compile(ctx, cpol, `a(?C1)b`, pcre.CompileConfig{NeverCallout: true})
	var ce *pcre.CompileError
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrCalloutNotAllowed {
		t.Fatalf("Compile(a(?C1)b, ExtraNeverCallout) = %v, want CompileErrCalloutNotAllowed (203)", err)
	}

	// 2. Numbered and string callouts, capture inspection, mark inspection, and Snapshot().
	pat, err := pcre.Compile(ctx, cpol, `^(*MARK:m1)(a)(?C42)b\K(?C'hello''world')(c)$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile callout pattern failed: %v", err)
	}

	var snapshots []pcre.CalloutSnapshot
	var retainedView pcre.CalloutView
	m, ok, err := pat.Find(ctx, epol, "abc", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			retainedView = v
			if strB, hasStr := v.CalloutStringBytes(); hasStr {
				if cap(strB) != len(strB) {
					t.Errorf("CalloutStringBytes() cap=%d != len=%d", cap(strB), len(strB))
				}
			}
			if markB, okM := v.MarkBytes(); okM {
				if cap(markB) != len(markB) {
					t.Errorf("MarkBytes() cap=%d != len=%d", cap(markB), len(markB))
				}
			}
			if _, ok0 := v.Capture(0); ok0 {
				t.Errorf("Capture(0) during callout = true, want false")
			}
			snapshots = append(snapshots, v.Snapshot())
			return pcre.CalloutPass()
		},
	})
	if err != nil || !ok || m.Span() != pcre.NewSpan(2, 3) {
		t.Fatalf("Find with callouts = (%+v, %v, %v), want [2, 3]", m.Span(), ok, err)
	}
	if len(snapshots) != 2 {
		t.Fatalf("got %d callout snapshots, want 2", len(snapshots))
	}
	s0 := snapshots[0]
	mark0, hasMark0 := s0.Mark()
	markB0, hasMarkB0 := s0.MarkBytes()
	cap1, hasCap1 := s0.Capture(1)
	cStr0, hasCStr0 := s0.CalloutString()
	cStrB0, hasCStrB0 := s0.CalloutStringBytes()
	if s0.CalloutNumber() != 42 || hasCStr0 || cStr0 != "" || hasCStrB0 || cStrB0 != nil ||
		s0.CalloutStringOffset() != 0 || s0.CaptureTop() != 2 || s0.CaptureLast() != 1 ||
		s0.CurrentPosition() != 1 || s0.StartMatch() != 0 || !hasMark0 || mark0 != "m1" || !hasMarkB0 || string(markB0) != "m1" ||
		!hasCap1 || cap1 != pcre.NewSpan(0, 1) || s0.Captures()[1] != pcre.NewSpan(0, 1) ||
		s0.PatternPosition() <= 0 || s0.NextItemLength() <= 0 || s0.NeverBacktrack() || s0.BacktrackOccurred() {
		t.Fatalf("snapshot[0] = %+v", s0)
	}
	if _, ok := s0.Capture(0); ok {
		t.Fatalf("expected s0.Capture(0) to be unset")
	}
	if _, ok := s0.Capture(99); ok {
		t.Fatalf("expected s0.Capture(99) to be unset")
	}
	// Mutating returned slices from CalloutSnapshot must not mutate the snapshot.
	caps0 := s0.Captures()
	caps0[1] = pcre.NewSpan(9, 10)
	markB0[0] = 'X'
	if c1, _ := s0.Capture(1); c1 != pcre.NewSpan(0, 1) {
		t.Fatalf("mutating Captures() mutated CalloutSnapshot: %+v", c1)
	}
	if m0, _ := s0.Mark(); m0 != "m1" {
		t.Fatalf("mutating MarkBytes() mutated CalloutSnapshot: %q", m0)
	}

	s1 := snapshots[1]
	cStr1, hasCStr1 := s1.CalloutString()
	strB1, hasStrB1 := s1.CalloutStringBytes()
	if s1.CalloutNumber() != 0 || !hasCStr1 || cStr1 != "hello'world" || !hasStrB1 ||
		string(strB1) != "hello'world" || s1.CalloutStringOffset() <= 0 ||
		s1.StartMatch() != 0 || s1.CurrentPosition() != 2 || s1.CaptureTop() != 2 || s1.CaptureLast() != 1 {
		t.Fatalf("snapshot[1] = %+v", s1)
	}
	strB1[0] = 'Z'
	if gotCStr1, ok := s1.CalloutString(); !ok || gotCStr1 != "hello'world" {
		t.Fatalf("mutating CalloutStringBytes() mutated CalloutSnapshot: %q", gotCStr1)
	}
	var zeroSnap pcre.CalloutSnapshot
	if mZero, hasMZero := zeroSnap.Mark(); hasMZero || mZero != "" {
		t.Fatalf("zeroSnap.Mark() = (%q, %v), want (\"\", false)", mZero, hasMZero)
	}
	if mbZero, hasMBZero := zeroSnap.MarkBytes(); hasMBZero || mbZero != nil {
		t.Fatalf("zeroSnap.MarkBytes() = (%q, %v), want (nil, false)", mbZero, hasMBZero)
	}
	if zeroSnap.Captures() != nil {
		t.Fatalf("zeroSnap.Captures() = %v, want nil", zeroSnap.Captures())
	}

	// Empty string callout (?C'') and empty mark (*MARK:\Q\E) return non-nil []byte{} on both CalloutView and CalloutSnapshot.
	patEmptyStr, err := pcre.Compile(ctx, cpol, `(*MARK:\Q\E)a(?C'')b`, pcre.CompileConfig{AltVerbNames: true})
	if err != nil {
		t.Fatalf("Compile(patEmptyStr) failed: %v", err)
	}
	if ok, err := patEmptyStr.Matches(ctx, epol, "ab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			csb, hasCS := v.CalloutStringBytes()
			if !hasCS || csb == nil || len(csb) != 0 {
				t.Errorf("empty string callout CalloutStringBytes() = (%v, %v), nil=%v", csb, hasCS, csb == nil)
			}
			mb, hasM := v.MarkBytes()
			if !hasM || mb == nil || len(mb) != 0 {
				t.Errorf("empty mark MarkBytes() = (%v, %v), nil=%v", mb, hasM, mb == nil)
			}
			sn := v.Snapshot()
			scsb, shasCS := sn.CalloutStringBytes()
			if !shasCS || scsb == nil || len(scsb) != 0 {
				t.Errorf("snapshot empty string callout CalloutStringBytes() = (%v, %v), nil=%v", scsb, shasCS, scsb == nil)
			}
			smb, shasM := sn.MarkBytes()
			if !shasM || smb == nil || len(smb) != 0 {
				t.Errorf("snapshot empty mark MarkBytes() = (%v, %v), nil=%v", smb, shasM, smb == nil)
			}
			return pcre.CalloutPass()
		},
	}); err != nil || !ok {
		t.Fatalf("patEmptyStr.Matches = (%v, %v)", ok, err)
	}

	// 3. Accessing any method on a retained CalloutView after CalloutHandler returned must panic deterministically.
	expectViewPanic := func(fn func()) {
		t.Helper()
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected retained CalloutView access to panic, but it did not")
			}
		}()
		fn()
	}
	expectViewPanic(func() { _ = retainedView.CalloutNumber() })
	expectViewPanic(func() { _, _ = retainedView.CalloutString() })
	expectViewPanic(func() { _, _ = retainedView.CalloutStringBytes() })
	expectViewPanic(func() { _ = retainedView.CalloutStringOffset() })
	expectViewPanic(func() { _ = retainedView.CaptureTop() })
	expectViewPanic(func() { _ = retainedView.CaptureLast() })
	expectViewPanic(func() { _, _ = retainedView.Capture(1) })
	expectViewPanic(func() { _ = retainedView.StartMatch() })
	expectViewPanic(func() { _ = retainedView.CurrentPosition() })
	expectViewPanic(func() { _ = retainedView.PatternPosition() })
	expectViewPanic(func() { _ = retainedView.NextItemLength() })
	expectViewPanic(func() { _, _ = retainedView.Mark() })
	expectViewPanic(func() { _, _ = retainedView.MarkBytes() })
	expectViewPanic(func() { _ = retainedView.NeverBacktrack() })
	expectViewPanic(func() { _ = retainedView.BacktrackOccurred() })
	expectViewPanic(func() { _ = retainedView.Snapshot() })

	// 4. CalloutFail triggers backtracking; BacktrackOccurred reflects prior backtrack.
	patBT, err := pcre.Compile(ctx, cpol, `(a|ab)(?C1)c`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((a|ab)(?C1)c) failed: %v", err)
	}
	var btFlags []bool
	mBT, okBT, errBT := patBT.Find(ctx, epol, "abc", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			btFlags = append(btFlags, v.BacktrackOccurred())
			if v.CurrentPosition() == 1 {
				return pcre.CalloutFail()
			}
			return pcre.CalloutPass()
		},
	})
	if errBT != nil || !okBT || mBT.Span() != pcre.NewSpan(0, 3) {
		t.Fatalf("Find with CalloutFail() = (%+v, %v, %v)", mBT.Span(), okBT, errBT)
	}
	if len(btFlags) != 2 || btFlags[0] != false || btFlags[1] != true {
		t.Fatalf("BacktrackOccurred sequence = %v, want [false, true]", btFlags)
	}

	// 5. CalloutAbort aborts matching immediately with *CalloutError.
	_, _, errAbort := patBT.Find(ctx, epol, "abc", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			return pcre.CalloutAbort(-77)
		},
	})
	if !errors.Is(errAbort, pcre.ErrCalloutAbort) {
		t.Fatalf("Find with CalloutAbort = %v, want ErrCalloutAbort", errAbort)
	}
	var ceAbort *pcre.CalloutError
	if !errors.As(errAbort, &ceAbort) || ceAbort.AbortCode != -77 || ceAbort.CalloutNumber != 1 {
		t.Fatalf("CalloutError = %+v, want AbortCode=-77, CalloutNumber=1", ceAbort)
	}

	// 6. OptAutoCallout (including with OptLiteral) inserts callout 255 before each item and at end of pattern.
	patAuto, err := pcre.Compile(ctx, cpol, `ab`, pcre.CompileConfig{AutoCallout: true, Literal: true})
	if err != nil {
		t.Fatalf("Compile(ab, OptAutoCallout|OptLiteral) failed: %v", err)
	}
	var autoPositions [][2]int
	if ok, err := patAuto.Matches(ctx, epol, "ab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			if v.CalloutNumber() != 255 {
				t.Errorf("auto-callout number = %d, want 255", v.CalloutNumber())
			}
			autoPositions = append(autoPositions, [2]int{v.PatternPosition(), v.NextItemLength()})
			return pcre.CalloutPass()
		},
	}); err != nil || !ok {
		t.Fatalf("Matches(ab, OptAutoCallout|OptLiteral) = (%v, %v)", ok, err)
	}
	if len(autoPositions) != 3 || autoPositions[0] != [2]int{0, 1} || autoPositions[1] != [2]int{1, 1} || autoPositions[2] != [2]int{2, 0} {
		t.Fatalf("autoPositions = %v, want [[0 1] [1 1] [2 0]]", autoPositions)
	}

	// End-of-pattern auto-callout runs unconditionally after manual callouts other than #255,
	// while adjacent manual callouts without OptAutoCallout preserve a preceding (?C255).
	patManualEndAuto, err := pcre.Compile(ctx, cpol, `(?C)`, pcre.CompileConfig{AutoCallout: true})
	if err != nil {
		t.Fatalf("Compile((?C), OptAutoCallout) failed: %v", err)
	}
	var endAutoTrace [][3]int
	if ok, err := patManualEndAuto.Matches(ctx, epol, "0", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			endAutoTrace = append(endAutoTrace, [3]int{int(v.CalloutNumber()), v.PatternPosition(), v.NextItemLength()})
			return pcre.CalloutPass()
		},
	}); err != nil || !ok {
		t.Fatalf("Matches((?C), OptAutoCallout) = (%v, %v)", ok, err)
	}
	if len(endAutoTrace) != 2 || endAutoTrace[0] != [3]int{0, 4, 0} || endAutoTrace[1] != [3]int{255, 4, 0} {
		t.Fatalf("endAutoTrace = %v, want [[0 4 0] [255 4 0]]", endAutoTrace)
	}

	patManual255Pair, err := pcre.Compile(ctx, cpol, `(?C255)(?C1)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?C255)(?C1)) failed: %v", err)
	}
	var manual255Trace [][3]int
	if ok, err := patManual255Pair.Matches(ctx, epol, "x", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			manual255Trace = append(manual255Trace, [3]int{int(v.CalloutNumber()), v.PatternPosition(), v.NextItemLength()})
			return pcre.CalloutPass()
		},
	}); err != nil || !ok {
		t.Fatalf("Matches((?C255)(?C1)) = (%v, %v)", ok, err)
	}
	if len(manual255Trace) != 2 || manual255Trace[0] != [3]int{255, 7, 0} || manual255Trace[1] != [3]int{1, 12, 0} {
		t.Fatalf("manual255Trace = %v, want [[255 7 0] [1 12 0]]", manual255Trace)
	}

	// 7. Panic unwinding cleanup: when CalloutHandler panics, the panic propagates unchanged,
	// any retained CalloutView is invalidated, and subsequent matches on the same Pattern succeed cleanly.
	var panickedView pcre.CalloutView
	func() {
		defer func() {
			r := recover()
			if r != "boom-callout" {
				t.Fatalf("recovered %v, want \"boom-callout\"", r)
			}
		}()
		_, _, _ = pat.Find(ctx, epol, "abc", pcre.MatchConfig{
			Callout: func(v pcre.CalloutView) pcre.CalloutAction {
				panickedView = v
				panic("boom-callout")
			},
		})
	}()
	expectViewPanic(func() { _ = panickedView.CurrentPosition() })
	for i := 0; i < 10; i++ {
		mAfter, okAfter, errAfter := pat.Find(ctx, epol, "abc", pcre.MatchConfig{})
		if errAfter != nil || !okAfter || mAfter.Span() != pcre.NewSpan(2, 3) {
			t.Fatalf("post-panic Find iteration %d = (%+v, %v, %v)", i, mAfter.Span(), okAfter, errAfter)
		}
	}

	// 8. Property check: for arbitrary subjects, a retained CalloutView panics on post-callback access
	// while its Snapshot() retains an independent copy of the callout state.
	if err := quick.Check(func(raw []byte) bool {
		raw = append([]byte("ab"), raw...)
		var escaped pcre.CalloutView
		var snap pcre.CalloutSnapshot
		var called bool
		_, _, err := patAuto.FindBytes(ctx, epol, raw, pcre.MatchConfig{
			Callout: func(v pcre.CalloutView) pcre.CalloutAction {
				if !called {
					called = true
					escaped = v
					snap = v.Snapshot()
				}
				return pcre.CalloutPass()
			},
		})
		if err != nil || !called {
			return false
		}
		panicked := false
		func() {
			defer func() {
				if recover() != nil {
					panicked = true
				}
			}()
			_ = escaped.CurrentPosition()
		}()
		return panicked && snap.CalloutNumber() == 255
	}, nil); err != nil {
		t.Fatalf("CalloutView lifetime property failed: %v", err)
	}

	// 9. Iterator callout panic unwinds cleanly, closes iterator, and invalidates retained CalloutView.
	var iterEscaped pcre.CalloutView
	it := patAuto.FindIter(ctx, epol, "ab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			iterEscaped = v
			panic("iterator callout panic")
		},
	})
	iterPanicked := false
	func() {
		defer func() {
			if recover() != nil {
				iterPanicked = true
			}
		}()
		_ = it.Next()
	}()
	if !iterPanicked {
		t.Fatal("expected iterator callout panic to propagate")
	}
	if it.Next() {
		t.Fatal("expected iterator to be closed after panic unwinding")
	}
	viewPanicked := false
	func() {
		defer func() {
			if recover() != nil {
				viewPanicked = true
			}
		}()
		_, _ = iterEscaped.Capture(1)
	}()
	if !viewPanicked {
		t.Fatal("expected retained CalloutView from panicked iterator to panic on Capture access")
	}

	// 10. A stale CalloutView from an earlier match must still panic even inside a subsequent
	// match's active CalloutHandler reusing the same pooled vmScratch (both normal reuse and
	// after an oversized >256 KiB scratch reset).
	var staleFromFirst pcre.CalloutView
	_, _, err = patAuto.Find(ctx, epol, "ab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			if staleFromFirst == (pcre.CalloutView{}) {
				staleFromFirst = v
			}
			return pcre.CalloutPass()
		},
	})
	if err != nil {
		t.Fatalf("Find for staleFromFirst failed: %v", err)
	}
	reusedPanicked := false
	_, _, err = patAuto.Find(ctx, epol, "ab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			func() {
				defer func() {
					if recover() != nil {
						reusedPanicked = true
					}
				}()
				_ = staleFromFirst.CurrentPosition()
			}()
			return pcre.CalloutAbort(1)
		},
	})
	if err == nil || !reusedPanicked {
		t.Fatalf("expected staleFromFirst to panic inside reused vmScratch callout: err=%v reusedPanicked=%v", err, reusedPanicked)
	}

	// Hold an active iterator so the next Find allocates a fresh vmScratch (gen == 0),
	// capture a CalloutView at gen == 1, then trigger an oversized (>256 KiB) scratch
	// reset on that same vmScratch and verify that the gen == 1 CalloutView still panics
	// inside the first callout after the oversized reset.
	holdIt := patAuto.FindIter(ctx, epol, "ab", pcre.MatchConfig{})
	defer holdIt.Close()

	var staleGenOne pcre.CalloutView
	_, _, err = patAuto.Find(ctx, epol, "ab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			if staleGenOne == (pcre.CalloutView{}) {
				staleGenOne = v
			}
			return pcre.CalloutAbort(1)
		},
	})
	if err == nil {
		t.Fatal("expected Find for staleGenOne to abort in callout")
	}

	patDeepCallout, err := pcre.Compile(ctx, cpol, `^(?:a|a){2200}a(?C1)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patDeepCallout) failed: %v", err)
	}
	deepSubj := strings.Repeat("a", 2201)
	_, matchedDeep, err := patDeepCallout.Find(ctx, pcre.UnlimitedExecPolicy(), deepSubj, pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			return pcre.CalloutPass()
		},
	})
	if err != nil || !matchedDeep {
		t.Fatalf("patDeepCallout.Find failed: matched=%v err=%v", matchedDeep, err)
	}
	oversizedPanicked := false
	_, _, _ = patAuto.Find(ctx, epol, "ab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			func() {
				defer func() {
					if recover() != nil {
						oversizedPanicked = true
					}
				}()
				_ = staleGenOne.CurrentPosition()
			}()
			return pcre.CalloutAbort(1)
		},
	})
	if !oversizedPanicked {
		t.Fatal("expected staleGenOne CalloutView to panic inside subsequent callout after oversized scratch reset")
	}
}

func TestPartialMatching(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. PartialSoft vs PartialHard on pattern that can match both completely and partially ("ab|abc" on "ab" and "abc", and "\bfoo\b" on "foo").
	patAlt, err := pcre.Compile(ctx, cpol, `abc|ab`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(abc|ab) failed: %v", err)
	}
	// On "ab": branch 1 ("abc") hits end-of-subject after matching "ab"; branch 2 ("ab") is a complete match.
	// PartialSoft prefers the complete match ("ab"); PartialHard stops immediately on branch 1 with PartialOutcomePartial!
	resSoft, err := patAlt.FindPartial(ctx, epol, "ab", pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	mSoft, hasMSoft := resSoft.Match()
	if err != nil || resSoft.Outcome() != pcre.PartialOutcomeComplete || !hasMSoft || mSoft.Span() != pcre.NewSpan(0, 2) {
		t.Fatalf("PartialSoft(abc|ab, \"ab\") = (%+v, %v), want Complete [0, 2]", resSoft, err)
	}
	if ps, hasPS := resSoft.PartialSpan(); hasPS || ps != pcre.UnsetSpan() {
		t.Fatalf("resSoft.PartialSpan() = (%+v, %v), want (UnsetSpan, false)", ps, hasPS)
	}
	if lb, hasLB := resSoft.LookbehindOffset(); hasLB || lb != 0 {
		t.Fatalf("resSoft.LookbehindOffset() = (%d, %v), want (0, false)", lb, hasLB)
	}

	resHard, err := patAlt.FindPartial(ctx, epol, "ab", pcre.PartialMatchConfig{Mode: pcre.PartialHard})
	psHard, hasPSHard := resHard.PartialSpan()
	lbHard, hasLBHard := resHard.LookbehindOffset()
	if err != nil || resHard.Outcome() != pcre.PartialOutcomePartial || !hasPSHard || psHard != pcre.NewSpan(0, 2) || !hasLBHard || lbHard != 0 {
		t.Fatalf("PartialHard(abc|ab, \"ab\") = (%+v, %v), want Partial [0, 2] LB=0", resHard, err)
	}
	if _, hasM := resHard.Match(); hasM {
		t.Fatalf("resHard.Match() = true, want false")
	}

	// On "xy": neither branch matches any character -> PartialOutcomeNoMatch.
	resNone, err := patAlt.FindPartial(ctx, epol, "xy", pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	if err != nil || resNone.Outcome() != pcre.PartialOutcomeNoMatch {
		t.Fatalf("PartialSoft(abc|ab, \"xy\") = (%+v, %v), want NoMatch", resNone, err)
	}
	if _, hasM := resNone.Match(); hasM {
		t.Fatalf("resNone.Match() = true, want false")
	}
	if ps, hasPS := resNone.PartialSpan(); hasPS || ps != pcre.UnsetSpan() {
		t.Fatalf("resNone.PartialSpan() = (%+v, %v), want (UnsetSpan, false)", ps, hasPS)
	}

	// 2. LookbehindOffset tracking with fixed/variable lookbehind and \K.
	patLB, err := pcre.Compile(ctx, cpol, `(?<=foo)bar`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?<=foo)bar) failed: %v", err)
	}
	// Subject "xxfooba": partial match starts at 5 ("ba"), lookbehind inspected from 2 ("foo").
	resLB, err := patLB.FindPartial(ctx, epol, "xxfooba", pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	psLB, hasPSLB := resLB.PartialSpan()
	lbLB, hasLBLB := resLB.LookbehindOffset()
	if err != nil || resLB.Outcome() != pcre.PartialOutcomePartial || !hasPSLB || !hasLBLB ||
		psLB != pcre.NewSpan(5, 7) || lbLB != 2 {
		t.Fatalf("PartialSoft((?<=foo)bar, \"xxfooba\") = (%+v, %v), want Partial [5, 7] LB=2", resLB, err)
	}
	// Subject "xxfoo": empty partial match at 5..5 because lookbehind (?<=foo) matched at 2..5!
	resLBEmpty, err := patLB.FindPartial(ctx, epol, "xxfoo", pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	psLBE, hasPSLBE := resLBEmpty.PartialSpan()
	lbLBE, hasLBLBE := resLBEmpty.LookbehindOffset()
	if err != nil || resLBEmpty.Outcome() != pcre.PartialOutcomePartial || !hasPSLBE || !hasLBLBE ||
		psLBE != pcre.NewSpan(5, 5) || lbLBE != 2 {
		t.Fatalf("PartialSoft((?<=foo)bar, \"xxfoo\") = (%+v, %v), want Partial [5, 5] LB=2", resLBEmpty, err)
	}

	// \K with partial matching: "foo\Kbar" on "xxfoob" has PartialSpan [2, 6] (start_match = 2) and LookbehindOffset 2.
	patK, err := pcre.Compile(ctx, cpol, `foo\Kbar`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(foo\\Kbar) failed: %v", err)
	}
	resK, err := patK.FindPartialBytes(ctx, epol, []byte("xxfoob"), pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	psK, hasPSK := resK.PartialSpan()
	lbK, hasLBK := resK.LookbehindOffset()
	if err != nil || resK.Outcome() != pcre.PartialOutcomePartial || !hasPSK || !hasLBK ||
		psK != pcre.NewSpan(2, 6) || lbK != 2 {
		t.Fatalf("PartialSoft(foo\\Kbar, \"xxfoob\") = (%+v, %v), want Partial [2, 6] LB=2", resK, err)
	}

	// 3. Compile-time EndAnchored is incompatible with partial matching; forced Literal/PrefilterVM decline with strategy.ErrInapplicable.
	patEndAnch, err := pcre.Compile(ctx, cpol, "abc", pcre.CompileConfig{EndAnchored: true})
	if err != nil {
		t.Fatalf("Compile(abc, EndAnchored) failed: %v", err)
	}
	if _, err := patEndAnch.FindPartial(ctx, epol, "ab", pcre.PartialMatchConfig{Mode: pcre.PartialSoft}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("FindPartial with compile-time EndAnchored = %v, want ErrInvalidConfig", err)
	}
	if _, err := patEndAnch.DFAPartialMatch(ctx, epol, "ab", pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("DFAPartialMatch with compile-time EndAnchored = %v, want ErrInvalidConfig", err)
	}
	if _, err := patAlt.FindPartial(strategy.WithForced(ctx, strategy.Literal), epol, "ab", pcre.PartialMatchConfig{Mode: pcre.PartialSoft}); !errors.Is(err, strategy.ErrInapplicable) {
		t.Fatalf("FindPartial with forced Literal = %v, want ErrInapplicable", err)
	}
	if _, err := patAlt.FindPartial(strategy.WithForced(ctx, strategy.PrefilterVM), epol, "ab", pcre.PartialMatchConfig{Mode: pcre.PartialSoft}); !errors.Is(err, strategy.ErrInapplicable) {
		t.Fatalf("FindPartial with forced PrefilterVM = %v, want ErrInapplicable", err)
	}

	// 4. Standalone \R (and \R{1}) vs quantified \R (\R?, \R+?, \R{2}) on trailing "\r" under PartialHard:
	// standalone \R signals partial match at EOF so "\n" can complete "\r\n",
	// whereas OP_TYPE* quantified \R (\R?, \R+?, \R{2}) matches "\r" as one complete item without partial-checking "\r".
	for _, spat := range []string{`\R`, `\R{1}`} {
		patBSR, err := pcre.Compile(ctx, cpol, spat, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%s) failed: %v", spat, err)
		}
		resBSR, err := patBSR.FindPartial(ctx, epol, "\r", pcre.PartialMatchConfig{Mode: pcre.PartialHard})
		psBSR, hasPSBSR := resBSR.PartialSpan()
		if err != nil || resBSR.Outcome() != pcre.PartialOutcomePartial || !hasPSBSR || psBSR != pcre.NewSpan(0, 1) {
			t.Fatalf("PartialHard(%s, \"\\r\") = (%+v, %v), want Partial [0, 1]", spat, resBSR, err)
		}
	}
	for _, qpat := range []string{`\R?`, `\R+?`} {
		p, err := pcre.Compile(ctx, cpol, qpat, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%s) failed: %v", qpat, err)
		}
		res, err := p.FindPartial(ctx, epol, "\r", pcre.PartialMatchConfig{Mode: pcre.PartialHard})
		mRes, hasMRes := res.Match()
		if err != nil || res.Outcome() != pcre.PartialOutcomeComplete || !hasMRes || mRes.Span() != pcre.NewSpan(0, 1) {
			t.Fatalf("PartialHard(%s, \"\\r\") = (%+v, %v), want Complete [0, 1]", qpat, res, err)
		}
	}

	// 5. Backreference to an empty-matching capture group leaves the pattern empty-matchable,
	// permitting zero-length partial matches at end of subject when MatchNotEmpty rejects empty complete matches.
	patEmptyRef, err := pcre.Compile(ctx, cpol, `((0)*(?<a>))\k<a>`, pcre.CompileConfig{
		Anchored: true,
		DupNames: true,
	})
	if err != nil {
		t.Fatalf("Compile(((0)*(?<a>))\\k<a>) failed: %v", err)
	}
	resEmptyRef, err := patEmptyRef.FindPartial(ctx, epol, "0", pcre.PartialMatchConfig{
		Mode:        pcre.PartialSoft,
		NotEmpty:    true,
		StartOffset: 1,
	})
	psEmptyRef, hasPSEmptyRef := resEmptyRef.PartialSpan()
	if err != nil || resEmptyRef.Outcome() != pcre.PartialOutcomePartial || !hasPSEmptyRef || psEmptyRef != pcre.NewSpan(1, 1) {
		t.Fatalf("PartialSoft(((0)*(?<a>))\\k<a>, \"0\"@1, MatchNotEmpty) = (%+v, %v), want Partial [1, 1]", resEmptyRef, err)
	}
	resNonMatchEmptyRef, err := patEmptyRef.FindPartial(ctx, epol, "1", pcre.PartialMatchConfig{
		Mode:     pcre.PartialSoft,
		NotEmpty: true,
	})
	if err != nil || resNonMatchEmptyRef.Outcome() != pcre.PartialOutcomeNoMatch {
		t.Fatalf("PartialSoft(((0)*(?<a>))\\k<a>, \"1\", MatchNotEmpty) = (%+v, %v), want NoMatch", resNonMatchEmptyRef, err)
	}

	// 6. Variable-length lookbehind updates LookbehindOffset to the earliest inspected byte.
	patVarLB, err := pcre.Compile(ctx, cpol, `(?<=[a-z]{1,3})xyz`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?<=[a-z]{1,3})xyz) failed: %v", err)
	}
	resVarLB, err := patVarLB.FindPartial(ctx, epol, "9abcxy", pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	psVarLB, hasPSVarLB := resVarLB.PartialSpan()
	lbVarLB, hasLBVarLB := resVarLB.LookbehindOffset()
	if err != nil || resVarLB.Outcome() != pcre.PartialOutcomePartial || !hasPSVarLB || !hasLBVarLB ||
		psVarLB != pcre.NewSpan(4, 6) || lbVarLB != 1 {
		t.Fatalf("PartialSoft((?<=[a-z]{1,3})xyz, \"9abcxy\") = (%+v, %v), want Partial [4, 6] LB=1", resVarLB, err)
	}

	// 7. Unset backreferences at end of subject backtrack cleanly without reporting a false partial match.
	patUnsetSoft, err := pcre.Compile(ctx, cpol, `((x)|(?<a>0))\k<a>`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(((x)|(?<a>0))\\k<a>) failed: %v", err)
	}
	resUnsetSoft, err := patUnsetSoft.FindPartial(ctx, epol, "x", pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	if err != nil || resUnsetSoft.Outcome() != pcre.PartialOutcomeNoMatch {
		t.Fatalf("PartialSoft(((x)|(?<a>0))\\k<a>, \"x\") = (%+v, %v), want NoMatch", resUnsetSoft, err)
	}

	patUnsetHard, err := pcre.Compile(ctx, cpol, `((x)|(?<a>))\k<a>`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(((x)|(?<a>))\\k<a>) failed: %v", err)
	}
	resUnsetHard, err := patUnsetHard.FindPartial(ctx, epol, "x", pcre.PartialMatchConfig{Mode: pcre.PartialHard})
	mUnsetHard, hasMUnsetHard := resUnsetHard.Match()
	if err != nil || resUnsetHard.Outcome() != pcre.PartialOutcomeComplete || !hasMUnsetHard || mUnsetHard.Span() != pcre.NewSpan(0, 0) {
		t.Fatalf("PartialHard(((x)|(?<a>))\\k<a>, \"x\") = (%+v, %v), want Complete [0, 0]", resUnsetHard, err)
	}
	resUnsetHardNE, err := patUnsetHard.FindPartial(ctx, epol, "x", pcre.PartialMatchConfig{
		Mode:     pcre.PartialHard,
		NotEmpty: true,
	})
	psUnsetHardNE, hasPSUnsetHardNE := resUnsetHardNE.PartialSpan()
	lbUnsetHardNE, hasLBUnsetHardNE := resUnsetHardNE.LookbehindOffset()
	if err != nil || resUnsetHardNE.Outcome() != pcre.PartialOutcomePartial || !hasPSUnsetHardNE || !hasLBUnsetHardNE ||
		psUnsetHardNE != pcre.NewSpan(1, 1) || lbUnsetHardNE != 1 {
		t.Fatalf("PartialHard(((x)|(?<a>))\\k<a>, \"x\", MatchNotEmpty) = (%+v, %v), want Partial [1, 1] LB=1", resUnsetHardNE, err)
	}

	// 8. Start-of-match optimization skips unmatchable positions before invoking callouts in partial mode,
	// while still checking end-of-subject when no starter byte exists in the subject.
	patStartOpt, err := pcre.Compile(ctx, cpol, `(?C1)abc`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?C1)abc) failed: %v", err)
	}
	var partialCalloutStarts []int
	resStartOpt, err := patStartOpt.FindPartial(ctx, epol, "xyzab", pcre.PartialMatchConfig{
		Mode: pcre.PartialSoft,
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			partialCalloutStarts = append(partialCalloutStarts, v.StartMatch())
			return pcre.CalloutPass()
		},
	})
	psStartOpt, _ := resStartOpt.PartialSpan()
	if err != nil || resStartOpt.Outcome() != pcre.PartialOutcomePartial || psStartOpt != pcre.NewSpan(3, 5) ||
		len(partialCalloutStarts) != 2 || partialCalloutStarts[0] != 3 || partialCalloutStarts[1] != 5 {
		t.Fatalf("PartialSoft((?C1)abc, \"xyzab\") = (%+v, starts=%v, err=%v), want Partial [3, 5] starts=[3 5]",
			resStartOpt, partialCalloutStarts, err)
	}
	var eofCalloutStarts []int
	resStartEOF, err := patStartOpt.FindPartial(ctx, epol, "xyz", pcre.PartialMatchConfig{
		Mode: pcre.PartialSoft,
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			eofCalloutStarts = append(eofCalloutStarts, v.StartMatch())
			return pcre.CalloutPass()
		},
	})
	if err != nil || resStartEOF.Outcome() != pcre.PartialOutcomeNoMatch ||
		len(eofCalloutStarts) != 1 || eofCalloutStarts[0] != 3 {
		t.Fatalf("PartialSoft((?C1)abc, \"xyz\") = (%+v, starts=%v, err=%v), want NoMatch starts=[3]",
			resStartEOF, eofCalloutStarts, err)
	}

	// 9. ExtraMatchLine takes precedence over ExtraMatchWord and groups top-level alternations.
	patLineWord, err := pcre.Compile(ctx, cpol, `foo|bar!`, pcre.CompileConfig{
		MatchLine: true,
		MatchWord: true,
	})
	if err != nil {
		t.Fatalf("Compile(foo|bar!, ExtraMatchLine|ExtraMatchWord) failed: %v", err)
	}
	if ok, err := patLineWord.Matches(ctx, epol, "bar!", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches(bar!, ExtraMatchLine|ExtraMatchWord) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := patLineWord.Matches(ctx, epol, "foo extra", pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("Matches(foo extra, ExtraMatchLine|ExtraMatchWord) = (%v, %v), want (false, nil)", ok, err)
	}

	// 10. OptNoStartOptimize leaves study.minMatchLen == 0, while matchEmpty remains false
	// when a character is required, preventing a false zero-length partial match at end of subject.
	patNoStartOpt, err := pcre.Compile(ctx, cpol, `(*NO_START_OPT)a`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*NO_START_OPT)a) failed: %v", err)
	}
	resNoStartOpt, err := patNoStartOpt.FindPartial(ctx, epol, "x", pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	if err != nil || resNoStartOpt.Outcome() != pcre.PartialOutcomeNoMatch {
		t.Fatalf("PartialSoft((*NO_START_OPT)a, \"x\") = (%+v, %v), want NoMatch", resNoStartOpt, err)
	}

	// 11. Fused single-byte repeat opcodes (opRepeatByte, opRepeatClass, opRepeatProp, opRepeatDot)
	// record partial matches on EOF in both min and max repeat phases and on trailing \r under NewlineCRLF.
	for _, tc := range []struct {
		pat  string
		subj string
		mode pcre.PartialMode
	}{
		{pat: `a{3}`, subj: "aa", mode: pcre.PartialSoft},
		{pat: `(?i)a{3}`, subj: "aA", mode: pcre.PartialSoft},
		{pat: `[a-z]{3}`, subj: "ab", mode: pcre.PartialSoft},
		{pat: `\d{3}`, subj: "12", mode: pcre.PartialSoft},
		{pat: `\h{3}`, subj: "  ", mode: pcre.PartialSoft},
		{pat: `\v{3}`, subj: "\n\n", mode: pcre.PartialSoft},
		{pat: `.{3}`, subj: "ab", mode: pcre.PartialSoft},
		{pat: `(?s).{3}`, subj: "a\n", mode: pcre.PartialSoft},
		{pat: `a{2,4}?`, subj: "a", mode: pcre.PartialSoft},
		{pat: `a+|a`, subj: "aa", mode: pcre.PartialHard},
		{pat: `(*CRLF).{2}`, subj: "a\r", mode: pcre.PartialHard},
		{pat: `(*CRLF).+|a`, subj: "a\r", mode: pcre.PartialHard},
	} {
		pRep, err := pcre.Compile(ctx, cpol, tc.pat, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		resS, err := pRep.FindPartial(ctx, epol, tc.subj, pcre.PartialMatchConfig{Mode: tc.mode})
		psS, hasPSS := resS.PartialSpan()
		if err != nil || resS.Outcome() != pcre.PartialOutcomePartial || !hasPSS || psS.Start != 0 || psS.End <= 0 {
			t.Fatalf("FindPartial(%q, %q, mode=%v) = (%+v, %v), want Partial from 0", tc.pat, tc.subj, tc.mode, resS, err)
		}
		resB, err := pRep.FindPartialBytes(ctx, epol, []byte(tc.subj), pcre.PartialMatchConfig{Mode: tc.mode})
		psB, hasPSB := resB.PartialSpan()
		if err != nil || resB.Outcome() != pcre.PartialOutcomePartial || !hasPSB || psB != psS {
			t.Fatalf("FindPartialBytes(%q, %q, mode=%v) = (%+v, %v), want %+v", tc.pat, tc.subj, tc.mode, resB, err, psS)
		}
	}
}

func TestSubstituteSubstituteFuncAndExpand(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. Standard and extended template tokens, options, case-folding, and conditionals.
	pat, err := pcre.Compile(ctx, cpol, `(?<first>[a-z]+)-(?<second>[0-9]+)(*MARK:mk)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	cases := []struct {
		subj      string
		repl      string
		cfg       pcre.SubstituteConfig
		wantOut   string
		wantCount int
	}{
		{
			subj:      "foo-12 bar-34",
			repl:      "$<second>:${first}:$$:$&:$0:$+:$`:$':$_:$*MARK:${*MARK}",
			wantOut:   "12:foo:$:foo-12:foo-12:12:: bar-34:foo-12 bar-34:mk:mk bar-34",
			wantCount: 1,
		},
		{
			subj:      "foo-12 bar-34",
			repl:      "${2}/${1}",
			cfg:       pcre.SubstituteConfig{Global: true},
			wantOut:   "12/foo 34/bar",
			wantCount: 2,
		},
		{
			subj:      "foo-12 bar-34",
			repl:      "${2}/${1}",
			cfg:       pcre.SubstituteConfig{Global: true, ReplacementOnly: true},
			wantOut:   "12/foo34/bar",
			wantCount: 2,
		},
		{
			subj:      "foo-12",
			repl:      `\U$1\E-\u$1-\u\L$1\E-\x41\x{ 42 }\o{ 101 }\102\1\b\g<1>\g<0>\g<first>\Q$1\E`,
			cfg:       pcre.SubstituteConfig{Extended: true},
			wantOut:   "FOO-Foo-Foo-ABABfoo\x08foofoo-12foo$1",
			wantCount: 1,
		},
		{
			subj:      "foo-12",
			repl:      `$1\n$2`,
			cfg:       pcre.SubstituteConfig{Literal: true},
			wantOut:   `$1\n$2`,
			wantCount: 1,
		},
		{
			subj:      "foo-12",
			repl:      `$1\n$2`,
			cfg:       pcre.SubstituteConfig{Literal: true, Extended: true},
			wantOut:   `$1\n$2`,
			wantCount: 1,
		},
		{
			subj:      "foo-12",
			repl:      `$99-${unknown}`,
			cfg:       pcre.SubstituteConfig{UnknownUnset: true, UnsetEmpty: true},
			wantOut:   "-",
			wantCount: 1,
		},
	}

	for _, tc := range cases {
		got, count, err := pat.Substitute(ctx, epol, tc.subj, tc.repl, tc.cfg)
		if err != nil || count != tc.wantCount || got != tc.wantOut {
			t.Fatalf("Substitute(%q, %q, cfg=%+v) = (%q, %d, %v), want (%q, %d, nil)",
				tc.subj, tc.repl, tc.cfg, got, count, err, tc.wantOut, tc.wantCount)
		}
		gotB, countB, errB := pat.SubstituteBytes(ctx, epol, []byte(tc.subj), []byte(tc.repl), tc.cfg)
		if errB != nil || countB != tc.wantCount || string(gotB) != tc.wantOut {
			t.Fatalf("SubstituteBytes(%q, %q) = (%q, %d, %v), want (%q, %d, nil)",
				tc.subj, tc.repl, gotB, countB, errB, tc.wantOut, tc.wantCount)
		}
	}

	// 2. Extended conditional replacements ${name:+set:unset} and ${name:-default},
	// including skipped-branch lazy evaluation, escaped brace/colon tokens, and \Q...\E persistence.
	patOpt, err := pcre.Compile(ctx, cpol, `(a)?(b)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((a)?(b)) failed: %v", err)
	}
	out1, c1, err := patOpt.Substitute(ctx, epol, "ab", `${1:+hasA:noA}:${1:-defA}`, pcre.SubstituteConfig{Extended: true})
	if err != nil || c1 != 1 || out1 != "hasA:a" {
		t.Fatalf("Substitute conditional set = (%q, %d, %v), want (\"hasA:a\", 1, nil)", out1, c1, err)
	}
	out2, c2, err := patOpt.Substitute(ctx, epol, "b", `${1:+hasA:noA}:${1:-defA}`, pcre.SubstituteConfig{Extended: true})
	if err != nil || c2 != 1 || out2 != "noA:defA" {
		t.Fatalf("Substitute conditional unset = (%q, %d, %v), want (\"noA:defA\", 1, nil)", out2, c2, err)
	}
	// Skipped branches do not evaluate unset ($1) or unknown ($9) group references.
	outSkip1, _, err := patOpt.Substitute(ctx, epol, "b", `${1:+$1:fallback}`, pcre.SubstituteConfig{Extended: true})
	if err != nil || outSkip1 != "fallback" {
		t.Fatalf("Substitute skipped unset branch = (%q, %v), want (\"fallback\", nil)", outSkip1, err)
	}
	outSkip2, _, err := patOpt.Substitute(ctx, epol, "ab", `${1:+yes:$9}`, pcre.SubstituteConfig{Extended: true})
	if err != nil || outSkip2 != "yes" {
		t.Fatalf("Substitute skipped unknown branch = (%q, %v), want (\"yes\", nil)", outSkip2, err)
	}
	// Escaped brace/colon sequences inside conditional branches (\x{...}, \o{...}, \c}, \c:) and \Q...\E quoting : and }.
	outEscCond, _, err := patOpt.Substitute(ctx, epol, "ab", `${1:+\x{41}\o{102}\c}\c:}:${1:+\Q:}$1\E:no}`, pcre.SubstituteConfig{Extended: true})
	if err != nil || outEscCond != "AB=z::}$1" {
		t.Fatalf("Substitute conditional escapes/literal = (%q, %v), want (\"AB=z::}$1\", nil)", outEscCond, err)
	}
	// Extended \Q literal state resets at the start of each replacement in SubstituteGlobal.
	patDot, err := pcre.Compile(ctx, cpol, `(.)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((.)) failed: %v", err)
	}
	outResetQ, countResetQ, err := patDot.Substitute(ctx, epol, "xy", `$1\Q$1`, pcre.SubstituteConfig{
		Global:   true,
		Extended: true,
	})
	if err != nil || countResetQ != 2 || outResetQ != "x$1y$1" {
		t.Fatalf("Substitute global unclosed \\Q = (%q, %d, %v), want (\"x$1y$1\", 2, nil)", outResetQ, countResetQ, err)
	}
	patEmpty, err := pcre.Compile(ctx, cpol, ``, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(\"\") failed: %v", err)
	}
	outEmptyQ, countEmptyQ, err := patEmpty.Substitute(ctx, epol, "0", `\Q`, pcre.SubstituteConfig{
		Global:          true,
		Extended:        true,
		ReplacementOnly: true,
	})
	if err != nil || countEmptyQ != 2 || outEmptyQ != "" {
		t.Fatalf("Substitute global empty \\Q = (%q, %d, %v), want (\"\", 2, nil)", outEmptyQ, countEmptyQ, err)
	}

	// Case-forcing state machine (\u\L vs \L\u vs \l\U vs \U\l) and UTF \N{U+...} / titlecase UcpLt.
	patUTF, err := pcre.Compile(ctx, cpol, `(\w+)-(\w+)`, pcre.CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatalf("Compile UTF failed: %v", err)
	}
	outCase, _, err := patUTF.Substitute(ctx, epol, "HELLO-world", `\u\L$1\E:\L\u$1\E:\l\U$2\E:\U\l$2\E:\N{U+0041}:\uǅ\Lǅ\E:\Uǅ\E`, pcre.SubstituteConfig{Extended: true})
	if err != nil || outCase != "Hello:HELLO:wORLD:world:A:ǆǆ:ǆ" {
		t.Fatalf("Substitute UTF case/N = (%q, %v), want (\"Hello:HELLO:wORLD:world:A:ǆǆ:ǆ\", nil)", outCase, err)
	}

	// 3. Expand and ExpandBytes against an existing Match, plus ForeignMatch rejection.
	m, ok, err := pat.Find(ctx, epol, "foo-12", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(foo-12) failed: %v, %v", ok, err)
	}
	expStr, err := pat.Expand(ctx, epol, "foo-12", m, `[$<second>/$<first>]`, pcre.ExpandConfig{})
	if err != nil || expStr != "[12/foo]" {
		t.Fatalf("Expand = (%q, %v), want (\"[12/foo]\", nil)", expStr, err)
	}
	expB, err := pat.ExpandBytes(ctx, epol, []byte("foo-12"), m, []byte(`[$2/$1]`), pcre.ExpandConfig{})
	if err != nil || string(expB) != "[12/foo]" {
		t.Fatalf("ExpandBytes = (%q, %v), want (\"[12/foo]\", nil)", expB, err)
	}
	if _, err := patOpt.Expand(ctx, epol, "foo-12", m, `$0`, pcre.ExpandConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("Expand with foreign Match = %v, want ErrInvalidConfig", err)
	}
	canceledCtx, cancelExpand := context.WithCancel(ctx)
	cancelExpand()
	if _, err := pat.Expand(canceledCtx, epol, "foo-12", m, "", pcre.ExpandConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Expand with canceled context = %v, want context.Canceled", err)
	}
	var cfgErr *pcre.ConfigError
	if _, err := (*pcre.Pattern)(nil).Expand(ctx, epol, "foo-12", pcre.Match{}, "", pcre.ExpandConfig{}); !errors.As(err, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidOption {
		t.Fatalf("nil Pattern.Expand = %v, want ConfigErrorInvalidOption", err)
	}
	cfgErr = nil
	if _, err := pat.Expand(ctx, pcre.ExecPolicy{}, "foo-12", m, "", pcre.ExpandConfig{}); !errors.As(err, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidPolicy {
		t.Fatalf("Expand with uninitialized ExecPolicy = %v, want ConfigErrorInvalidPolicy", err)
	}

	// 4. SubstituteFunc and SubstituteFuncBytes: normal operation, callback error abort, and callback panic safety.
	fnOut, fnCount, err := pat.SubstituteFunc(ctx, epol, "foo-12 bar-34", pcre.SubstituteFuncConfig{Global: true}, func(m pcre.Match) (string, error) {
		g1, _ := m.GroupString("foo-12 bar-34", 1)
		g2, _ := m.GroupString("foo-12 bar-34", 2)
		return g2 + "=" + g1, nil
	})
	if err != nil || fnCount != 2 || fnOut != "12=foo 34=bar" {
		t.Fatalf("SubstituteFunc = (%q, %d, %v), want (\"12=foo 34=bar\", 2, nil)", fnOut, fnCount, err)
	}
	sentinelErr := errors.New("callback failed")
	errOut, errCount, err := pat.SubstituteFunc(ctx, epol, "foo-12 bar-34", pcre.SubstituteFuncConfig{Global: true}, func(m pcre.Match) (string, error) {
		return "partial", sentinelErr
	})
	if !errors.Is(err, sentinelErr) || errOut != "" || errCount != 0 {
		t.Fatalf("SubstituteFunc callback error = (%q, %d, %v), want (\"\", 0, sentinelErr)", errOut, errCount, err)
	}

	// 5. Retrograde \K match span fails closed with *MatchSpanError and zero partial output.
	patRetro, err := pcre.Compile(ctx, cpol, `(?=ab\K)a`, pcre.CompileConfig{AllowLookaroundBsK: true})
	if err != nil {
		t.Fatalf("Compile retrograde failed: %v", err)
	}
	retroOut, retroCount, err := patRetro.Substitute(ctx, epol, "ab", "X", pcre.SubstituteConfig{})
	if !errors.Is(err, pcre.ErrMatchSpan) || retroOut != "" || retroCount != 0 {
		t.Fatalf("Substitute on retrograde match = (%q, %d, %v), want ErrMatchSpan", retroOut, retroCount, err)
	}

	// 6. ReplacementError classification for unset group, unknown group, missing brace, bad escape, and bad syntax.
	for _, tc := range []struct {
		repl string
		cfg  pcre.SubstituteConfig
		kind pcre.ReplacementErrorKind
	}{
		{repl: `$1`, kind: pcre.ReplacementErrorUnsetGroup},
		{repl: `$9`, kind: pcre.ReplacementErrorUnknownGroup},
		{repl: `${1`, kind: pcre.ReplacementErrorMissingBrace},
		{repl: `${1a}`, kind: pcre.ReplacementErrorMissingBrace},
		{repl: `${*MARK`, kind: pcre.ReplacementErrorMissingBrace},
		{repl: `$<1a>`, kind: pcre.ReplacementErrorUnknownGroup},
		{repl: `$+{`, kind: pcre.ReplacementErrorSyntax},
		{repl: `\q`, cfg: pcre.SubstituteConfig{Extended: true}, kind: pcre.ReplacementErrorBadEscape},
		{repl: `$`, kind: pcre.ReplacementErrorSyntax},
	} {
		_, _, err := patOpt.Substitute(ctx, epol, "b", tc.repl, tc.cfg)
		var re *pcre.ReplacementError
		if !errors.Is(err, pcre.ErrReplacement) || !errors.As(err, &re) || re.Kind != tc.kind {
			t.Fatalf("Substitute(%q) = %v, want ReplacementError{Kind: %d}", tc.repl, err, tc.kind)
		}
	}

	// $+ on a pattern with 0 capturing groups: UnknownGroup without SubstituteUnknownUnset, UnsetGroup with SubstituteUnknownUnset.
	patNoCap, err := pcre.Compile(ctx, cpol, `abc`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(abc) failed: %v", err)
	}
	_, _, err = patNoCap.Substitute(ctx, epol, "abc", `$+`, pcre.SubstituteConfig{UnsetEmpty: true})
	var reNoCap *pcre.ReplacementError
	if !errors.As(err, &reNoCap) || reNoCap.Kind != pcre.ReplacementErrorUnknownGroup {
		t.Fatalf("Substitute($+ on 0 captures, UnsetEmpty) = %v, want UnknownGroup", err)
	}
	outNoCap, _, err := patNoCap.Substitute(ctx, epol, "abc", `$+`, pcre.SubstituteConfig{UnknownUnset: true, UnsetEmpty: true})
	if err != nil || outNoCap != "" {
		t.Fatalf("Substitute($+ on 0 captures, UnknownUnset|UnsetEmpty) = (%q, %v), want (\"\", nil)", outNoCap, err)
	}

	// Global substitution with (?<=\K.) fails closed with ErrMatchSpan (PCRE2_ERROR_BADSUBSPATTERN) on the second match
	// because continuing at sp.End=1 matches [0, 1] which precedes priorEnd=1.
	patLBK, err := pcre.Compile(ctx, cpol, `(?<=\K.)`, pcre.CompileConfig{AllowLookaroundBsK: true})
	if err != nil {
		t.Fatalf("Compile((?<=\\K.)) failed: %v", err)
	}
	outLBK, countLBK, err := patLBK.Substitute(ctx, epol, "ab", `-`, pcre.SubstituteConfig{Global: true})
	if !errors.Is(err, pcre.ErrMatchSpan) || outLBK != "" || countLBK != 0 {
		t.Fatalf("Substitute((?<=\\K.), \"ab\", Global) = (%q, %d, %v), want (\"\", 0, ErrMatchSpan)", outLBK, countLBK, err)
	}
	// FindAll on (?<=\K.) with ExtraAllowLookaroundBsK uses searchStart (start_offset) for empty-match continuation:
	// 1st match at searchStart=0 -> [0,1] (normal-advance to searchStart=1);
	// 2nd match at searchStart=1 -> [0,1] (bsk-empty-advance to searchStart=2);
	// 3rd match at searchStart=2 -> [1,2] (bsk-empty-advance at EOF terminates).
	allLBK, err := patLBK.FindAll(ctx, epol, "ab", -1, pcre.MatchConfig{})
	if err != nil || len(allLBK) != 3 ||
		allLBK[0].Span() != (pcre.Span{Start: 0, End: 1}) ||
		allLBK[1].Span() != (pcre.Span{Start: 0, End: 1}) ||
		allLBK[2].Span() != (pcre.Span{Start: 1, End: 2}) {
		t.Fatalf("FindAll((?<=\\K.), \"ab\") = (%+v, %v), want [0,1], [0,1], [1,2]", allLBK, err)
	}
	patNestedLBK, err := pcre.Compile(ctx, cpol, `(?!\G)(?<=\Ka)|(?<=a)`, pcre.CompileConfig{AllowLookaroundBsK: true})
	if err != nil {
		t.Fatalf("Compile((?!\\G)(?<=\\Ka)|(?<=a)) failed: %v", err)
	}
	allNestedLBK, err := patNestedLBK.FindAll(ctx, epol, "a", -1, pcre.MatchConfig{})
	if err != nil || len(allNestedLBK) != 2 ||
		allNestedLBK[0].Span() != (pcre.Span{Start: 0, End: 1}) ||
		allNestedLBK[1].Span() != (pcre.Span{Start: 1, End: 1}) {
		t.Fatalf("FindAll((?!\\G)(?<=\\Ka)|(?<=a), \"a\") = (%+v, %v), want [0,1], [1,1]", allNestedLBK, err)
	}

	// SubstituteLiteral | SubstituteExtended is valid and SubstituteLiteral takes precedence.
	outLitExt, countLitExt, err := pat.Substitute(ctx, epol, "foo-12", `$1\n`, pcre.SubstituteConfig{
		Literal:  true,
		Extended: true,
	})
	if err != nil || countLitExt != 1 || outLitExt != `$1\n` {
		t.Fatalf("Substitute(Literal|Extended) = (%q, %d, %v), want (\"$1\\\\n\", 1, nil)", outLitExt, countLitExt, err)
	}
}

func TestUTFSubjectCheckFloorAndLiteralOptionBounds(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. UTF-8 and non-UTF backward inspection must not read before checkSubjOff (StartOffset - maxLookbehind).
	// For (*UTF)\X (maxLookbehind=0), StartOffset=1 has checkSubjOff=1 and ignores invalid UTF-8 at byte 0.
	patX, err := pcre.Compile(ctx, cpol, `(*UTF)\X`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*UTF)\\X) failed: %v", err)
	}
	mX, okX, err := patX.FindBytes(ctx, epol, []byte("\xff\n"), pcre.MatchConfig{StartOffset: 1})
	if err != nil || !okX || mX.Span() != (pcre.Span{Start: 1, End: 2}) {
		t.Fatalf("FindBytes((*UTF)\\X, \"\\xff\\n\", StartOffset=1) = (%+v, %v, %v), want [1,2]", mX.Span(), okX, err)
	}
	// Regional Indicators at StartOffset=4: checkSubjOff=4, so preceding RI at 0..4 is not counted.
	mRI, okRI, err := patX.Find(ctx, epol, "\U0001F1FA\U0001F1F8\U0001F1FA", pcre.MatchConfig{StartOffset: 4})
	if err != nil || !okRI || mRI.Span() != (pcre.Span{Start: 4, End: 12}) {
		t.Fatalf("Find((*UTF)\\X, 3 RIs, StartOffset=4) = (%+v, %v, %v), want [4,12]", mRI.Span(), okRI, err)
	}

	// Nested lookbehind (?<=(?<=a)b)c has maxLookbehind=1, so StartOffset=2 sets checkSubjOff=1 and inner (?<=a) cannot step to 0.
	patNestedLB, err := pcre.Compile(ctx, cpol, `(*UTF)(?<=(?<=a)b)c`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*UTF)(?<=(?<=a)b)c) failed: %v", err)
	}
	if okNLB, err := patNestedLB.Matches(ctx, epol, "abc", pcre.MatchConfig{StartOffset: 2}); err != nil || okNLB {
		t.Fatalf("Matches((*UTF)(?<=(?<=a)b)c, \"abc\", StartOffset=2) = (%v, %v), want (false, nil)", okNLB, err)
	}

	// Word boundary inside lookbehind (?<=\ba)b has maxLookbehind=1, so at StartOffset=2 checkSubjOff=1 and \b at pos=1 sees prev_is_word=false.
	patLBWordB, err := pcre.Compile(ctx, cpol, `(*UTF)(?<=\ba)b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*UTF)(?<=\\ba)b) failed: %v", err)
	}
	mLBWB, okLBWB, err := patLBWordB.Find(ctx, epol, "aab", pcre.MatchConfig{StartOffset: 2})
	if err != nil || !okLBWB || mLBWB.Span() != (pcre.Span{Start: 2, End: 3}) {
		t.Fatalf("Find((*UTF)(?<=\\ba)b, \"aab\", StartOffset=2) = (%+v, %v, %v), want [2,3]", mLBWB.Span(), okLBWB, err)
	}

	// 2. Trailing '\' under ExtraBadEscapeIsLiteral compiles as a literal '\', and '[\' fails with CompileErrMissingSquareBracket (106).
	var ce *pcre.CompileError
	patTrailBS, err := pcre.Compile(ctx, cpol, `\`, pcre.CompileConfig{BadEscapeIsLiteral: true})
	if err != nil {
		t.Fatalf("Compile(\"\\\\\", ExtraBadEscapeIsLiteral) failed: %v", err)
	}
	if okBS, err := patTrailBS.Matches(ctx, epol, `\`, pcre.MatchConfig{}); err != nil || !okBS {
		t.Fatalf("Matches(\"\\\\\", \"\\\\\") = (%v, %v), want (true, nil)", okBS, err)
	}
	if _, err := pcre.Compile(ctx, cpol, `[\`, pcre.CompileConfig{BadEscapeIsLiteral: true}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrMissingSquareBracket {
		t.Fatalf("Compile(\"[\\\\\", ExtraBadEscapeIsLiteral) = %v, want CompileErrMissingSquareBracket (106)", err)
	}

	// 3. OptLiteral rejects non-whitelisted compile options (e.g. OptMultiline) with ErrInvalidConfig.
	if _, err := pcre.Compile(ctx, cpol, `abc`, pcre.CompileConfig{Literal: true, Multiline: true}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("Compile(OptLiteral|OptMultiline) = %v, want ErrInvalidConfig", err)
	}

	// 4. FindAll / Iterator.Next recomputes checkSubjOff per iteration when UTF checking is active,
	// whereas SubstituteGlobal sets PCRE2_NO_UTF_CHECK (checkSubjOff=0) after the first match.
	patIterRI, err := pcre.Compile(ctx, cpol, `(*UTF)\x{1F1FA}|\X`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*UTF)\\x{1F1FA}|\\X) failed: %v", err)
	}
	allIterRI, err := patIterRI.FindAll(ctx, epol, "\U0001F1FA\U0001F1F8\U0001F1FA", -1, pcre.MatchConfig{})
	if err != nil || len(allIterRI) != 2 ||
		allIterRI[0].Span() != (pcre.Span{Start: 0, End: 4}) ||
		allIterRI[1].Span() != (pcre.Span{Start: 4, End: 12}) {
		t.Fatalf("FindAll((*UTF)\\x{1F1FA}|\\X, 3 RIs) = (%+v, %v), want [0,4], [4,12]", allIterRI, err)
	}
	patSubRI, err := pcre.Compile(ctx, cpol, `(*UTF)\G|\X`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*UTF)\\G|\\X) failed: %v", err)
	}
	subOutRI, subCountRI, err := patSubRI.Substitute(ctx, epol, "\U0001F1FA\U0001F1F8\U0001F1FA", "-", pcre.SubstituteConfig{
		Global:      true,
		StartOffset: 4,
	})
	if err != nil || subCountRI != 5 || subOutRI != "\U0001F1FA-----" {
		t.Fatalf("Substitute(Global, StartOffset=4, 3 RIs) = (%q, %d, %v), want (\"\\U0001F1FA-----\", 5, nil)", subOutRI, subCountRI, err)
	}

	patIterNLB, err := pcre.Compile(ctx, cpol, `(*UTF)(?<=(?<=a)b)c|[ab]`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*UTF)(?<=(?<=a)b)c|[ab]) failed: %v", err)
	}
	allIterNLB, err := patIterNLB.FindAll(ctx, epol, "abc", -1, pcre.MatchConfig{})
	if err != nil || len(allIterNLB) != 2 ||
		allIterNLB[0].Span() != (pcre.Span{Start: 0, End: 1}) ||
		allIterNLB[1].Span() != (pcre.Span{Start: 1, End: 2}) {
		t.Fatalf("FindAll((*UTF)(?<=(?<=a)b)c|[ab], \"abc\") = (%+v, %v), want [0,1], [1,2]", allIterNLB, err)
	}

	patIterWB, err := pcre.Compile(ctx, cpol, `(*UTF)(?<=\ba)b|a`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*UTF)(?<=\\ba)b|a) failed: %v", err)
	}
	allIterWB, err := patIterWB.FindAll(ctx, epol, "aab", -1, pcre.MatchConfig{})
	if err != nil || len(allIterWB) != 3 ||
		allIterWB[0].Span() != (pcre.Span{Start: 0, End: 1}) ||
		allIterWB[1].Span() != (pcre.Span{Start: 1, End: 2}) ||
		allIterWB[2].Span() != (pcre.Span{Start: 2, End: 3}) {
		t.Fatalf("FindAll((*UTF)(?<=\\ba)b|a, \"aab\") = (%+v, %v), want [0,1], [1,2], [2,3]", allIterWB, err)
	}

	// 5. ExtraBadEscapeIsLiteral does not apply inside (*MARK:...) verb names under OptAltVerbNames.
	if _, err := pcre.Compile(ctx, cpol, `(*MARK:\A)a`, pcre.CompileConfig{
		AltVerbNames:       true,
		BadEscapeIsLiteral: true,
	}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrEscapeInvalidInVerb {
		t.Fatalf("Compile((*MARK:\\A)a, OptAltVerbNames|ExtraBadEscapeIsLiteral) = %v, want CompileErrEscapeInvalidInVerb (140)", err)
	}
	if _, err := pcre.Compile(ctx, cpol, `(*MARK:\j)a`, pcre.CompileConfig{
		AltVerbNames:       true,
		BadEscapeIsLiteral: true,
	}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrUnknownEscape {
		t.Fatalf("Compile((*MARK:\\j)a, OptAltVerbNames|ExtraBadEscapeIsLiteral) = %v, want CompileErrUnknownEscape (103)", err)
	}
}

func TestExtendedCharacterClassesAndScanSubstring(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. Perl extended character classes (?[...]).
	patPerlExt, err := pcre.Compile(ctx, cpol, `(*UTF)^(?[ ( [\p{L}] - [A-Z] ) & ! [a-c] + \d ^ [0-2] ])+$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile Perl extended class failed: %v", err)
	}
	for _, subj := range []string{"def", "πρσ", "345"} {
		if ok, err := patPerlExt.Matches(ctx, epol, subj, pcre.MatchConfig{}); err != nil || !ok {
			t.Fatalf("Matches(%q) = (%v, %v), want (true, nil)", subj, ok, err)
		}
	}
	for _, subj := range []string{"abc", "ABC", "012", "!"} {
		if ok, err := patPerlExt.Matches(ctx, epol, subj, pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("Matches(%q) = (%v, %v), want (false, nil)", subj, ok, err)
		}
	}

	// Multi-leaf Unicode RPN evaluation (ch >= 256 with eclassOpAnd, eclassOpOr, eclassOpXor, eclassOpNot).
	patRPN, err := pcre.Compile(ctx, cpol, `(*UTF)^(?[ (\p{Greek} & !\p{Lu}) | !(\p{Cyrillic} ^ [\x{0410}-\x{042f}]) ])+$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile multi-leaf RPN class failed: %v", err)
	}
	for _, subj := range []string{"αβγ", "АБВ", "abc"} {
		if ok, err := patRPN.Matches(ctx, epol, subj, pcre.MatchConfig{}); err != nil || !ok {
			t.Fatalf("patRPN.Matches(%q) = (%v, %v), want (true, nil)", subj, ok, err)
		}
	}
	for _, subj := range []string{"абв"} {
		if ok, err := patRPN.Matches(ctx, epol, subj, pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("patRPN.Matches(%q) = (%v, %v), want (false, nil)", subj, ok, err)
		}
	}

	// 2. UTS#18 OptAltExtendedClass: &&, --, ~~, ||, and juxtaposition union.
	patAltExt, err := pcre.Compile(ctx, cpol, `^[[a-z--[aeiou]]&&[^x-z]]+$`, pcre.CompileConfig{
		AltExtendedClass: true,
	})
	if err != nil {
		t.Fatalf("Compile OptAltExtendedClass failed: %v", err)
	}
	if ok, err := patAltExt.Matches(ctx, epol, "bcdfgh", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("OptAltExtendedClass Matches(bcdfgh) = (%v, %v), want (true, nil)", ok, err)
	}
	for _, subj := range []string{"a", "e", "x", "z", "1"} {
		if ok, err := patAltExt.Matches(ctx, epol, subj, pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("OptAltExtendedClass Matches(%q) = (%v, %v), want (false, nil)", subj, ok, err)
		}
	}

	// 3. Extended character class compile errors.
	var ce *pcre.CompileError
	errCases := []struct {
		pat  string
		cfg  pcre.CompileConfig
		code pcre.CompileErrorCode
	}{
		{pat: `(?[a])`, code: pcre.CompileErrEClassUnexpectedChar},
		{pat: `(?[&[a]])`, code: pcre.CompileErrEClassUnexpectedOperator},
		{pat: `(?[[a]&])`, code: pcre.CompileErrEClassExpectedOperand},
		{pat: `(?[()])`, code: pcre.CompileErrEClassEmptyExpression},
		{pat: `(?[[a]]`, code: pcre.CompileErrEClassMissingClosingParen},
		{pat: `(?[[a][b]])`, code: pcre.CompileErrEClassUnexpectedExpression},
		{pat: `[a&&b--c]`, cfg: pcre.CompileConfig{AltExtendedClass: true}, code: pcre.CompileErrEClassPrecedenceAmbiguous},
		{pat: `[a&&&b]`, cfg: pcre.CompileConfig{AltExtendedClass: true}, code: pcre.CompileErrEClassInvalidOperator},
		{pat: `(?[((((((((((((((([a])))))))))))))))])`, code: pcre.CompileErrEClassNestTooDeep},
	}
	for _, tc := range errCases {
		if _, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg); !errors.As(err, &ce) || ce.Code != tc.code {
			t.Fatalf("Compile(%q, cfg=%+v) = %v, want CompileError code %d", tc.pat, tc.cfg, err, tc.code)
		}
	}

	// 4. Scan-substring assertion (*scs:...) / (*scan_substring:...).
	patSCS, err := pcre.Compile(ctx, cpol, `^(?:(?<first>[a-z]+)|(?<second>[0-9]+))(*scs:(1,2)^a.*c$|^\d+$)(*scan_substring:(<first>,-1).*bc|12)!$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile (*scs:...) failed: %v", err)
	}
	for _, subj := range []string{"abc!", "12!"} {
		if ok, err := patSCS.Matches(ctx, epol, subj, pcre.MatchConfig{}); err != nil || !ok {
			t.Fatalf("patSCS.Matches(%q) = (%v, %v), want (true, nil)", subj, ok, err)
		}
	}
	for _, subj := range []string{"abd!", "13!"} {
		if ok, err := patSCS.Matches(ctx, epol, subj, pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("patSCS.Matches(%q) = (%v, %v), want (false, nil)", subj, ok, err)
		}
	}

	// Unset capture in (*scs:...) causes the assertion to fail cleanly without error.
	patSCSUnset, err := pcre.Compile(ctx, cpol, `(a)?b(*scs:(1)a)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patSCSUnset) failed: %v", err)
	}
	if ok, err := patSCSUnset.Matches(ctx, epol, "b", pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("patSCSUnset.Matches(\"b\") = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := patSCSUnset.Matches(ctx, epol, "ab", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("patSCSUnset.Matches(\"ab\") = (%v, %v), want (true, nil)", ok, err)
	}

	// Caseless UTF backreference inside (*scs:...) referencing a capture located past the scanned substring's end.
	patSCSBackref, err := pcre.Compile(ctx, cpol, `(?i)(a)#?(a)(*scs:(1)\2)`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(patSCSBackref) failed: %v", err)
	}
	for _, subj := range []string{"a#A", "aA"} {
		if ok, err := patSCSBackref.Matches(ctx, epol, subj, pcre.MatchConfig{}); err != nil || !ok {
			t.Fatalf("patSCSBackref.Matches(%q) = (%v, %v), want (true, nil)", subj, ok, err)
		}
	}

	// Recursive subroutine re-entry into the same (*scs:...) and (?*...) preserves outer slot state.
	patSCSRecurse, err := pcre.Compile(ctx, cpol, `(bc)#((*scs:(1)(?(R)bc|b(?2))))z`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patSCSRecurse) failed: %v", err)
	}
	mSCSRec, okSCSRec, err := patSCSRecurse.Find(ctx, epol, "bc#z", pcre.MatchConfig{})
	if err != nil || !okSCSRec || mSCSRec.Span() != (pcre.Span{Start: 0, End: 4}) {
		t.Fatalf("patSCSRecurse.Find(\"bc#z\") = (%+v, %v, %v), want [0,4], true, nil", mSCSRec.Span(), okSCSRec, err)
	}
	if g2, ok := mSCSRec.Group(2); !ok || g2 != (pcre.Span{Start: 3, End: 3}) {
		t.Fatalf("patSCSRecurse Group(2) = (%+v, %v), want [3,3], true", g2, ok)
	}

	patNARecurse, err := pcre.Compile(ctx, cpol, `^((?*(?(R)c|b(?1))))bc$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patNARecurse) failed: %v", err)
	}
	if ok, err := patNARecurse.Matches(ctx, epol, "bc", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("patNARecurse.Matches(\"bc\") = (%v, %v), want (true, nil)", ok, err)
	}

	// Compile budget accounting on extended character classes and (*scs:...).
	tightWorkPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](3),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		MaxParensNest:  pcre.BoundedLimit[uint32](pcre.DefaultMaxParensNest),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(tightWorkPol) failed: %v", err)
	}
	var le *pcre.LimitError
	if _, err := pcre.Compile(ctx, tightWorkPol, `(?[[a-z]+[0-9]])`, pcre.CompileConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitWork {
		t.Fatalf("Compile under tight work budget = %v, want LimitWork", err)
	}
	tightMemPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](230),
		MaxParensNest:  pcre.BoundedLimit[uint32](pcre.DefaultMaxParensNest),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(tightMemPol) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, tightMemPol, `(*UTF)(?[\p{L}])`, pcre.CompileConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("Compile extended class under tight memory budget = %v, want LimitMemory", err)
	}
	tightSCSMemPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](270),
		MaxParensNest:  pcre.BoundedLimit[uint32](pcre.DefaultMaxParensNest),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(tightSCSMemPol) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, tightSCSMemPol, `(a)(*scs:(1)a)`, pcre.CompileConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("Compile (*scs:...) under tight memory budget = %v, want LimitMemory", err)
	}

	// Scan-substring compile error codes.
	scsErrCases := []struct {
		pat  string
		code pcre.CompileErrorCode
	}{
		{pat: `(a)(*scs:a)`, code: pcre.CompileErrMissingOpeningParenthesis},
		{pat: `(a)(*scs:()a)`, code: pcre.CompileErrExpectedCaptureGroup},
		{pat: `(a)(*scs:(1a)`, code: pcre.CompileErrMissingConditionClosing},
		{pat: `(a)(*scs:(0)a)`, code: pcre.CompileErrBadSubpatternReference},
	}
	for _, tc := range scsErrCases {
		if _, err := pcre.Compile(ctx, cpol, tc.pat, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != tc.code {
			t.Fatalf("Compile(%q) = %v, want CompileError code %d", tc.pat, err, tc.code)
		}
	}

	// 5. OffsetLimit > len(subject) is valid and clamped to len(subject), and start-of-match optimization runs with callouts when studied.
	patOff, err := pcre.Compile(ctx, cpol, `(?C1)xyz`, pcre.CompileConfig{
		UseOffsetLimit: true,
	})
	if err != nil {
		t.Fatalf("Compile((?C1)xyz) failed: %v", err)
	}
	callouts := 0
	mOff, okOff, err := patOff.Find(ctx, epol, "abcxyz", pcre.MatchConfig{
		OffsetLimit: pcre.SomeInt(100),
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			callouts++
			return pcre.CalloutPass()
		},
	})
	if err != nil || !okOff || mOff.Span() != (pcre.Span{Start: 3, End: 6}) || callouts != 1 {
		t.Fatalf("Find(OffsetLimit=100) = (%+v, %v, %v), callouts=%d, want [3,6], true, nil, callouts=1", mOff.Span(), okOff, err, callouts)
	}
}

func TestMatchInvalidUTFAndSubstituteCallout(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. OptMatchInvalidUTF implies OptUTF, still validates pattern UTF-8 unless OptNoUTFCheck,
	// and searches valid UTF-8 fragments separated by invalid UTF-8 barrier bytes.
	if _, err := pcre.CompileBytes(ctx, cpol, []byte{'a', 0xff, 'b'}, pcre.CompileConfig{
		MatchInvalidUTF: true,
	}); !errors.Is(err, pcre.ErrCompile) {
		t.Fatalf("CompileBytes(invalid UTF-8 pattern with OptMatchInvalidUTF) = %v, want ErrCompile", err)
	}

	patInv, err := pcre.Compile(ctx, cpol, `\p{L}+`, pcre.CompileConfig{
		MatchInvalidUTF: true,
	})
	if err != nil {
		t.Fatalf("Compile(OptMatchInvalidUTF) failed: %v", err)
	}
	subjInv := []byte("123\xff\xfeПривет\x80мир")
	allMatches, err := patInv.FindAllBytes(ctx, epol, subjInv, -1, pcre.MatchConfig{})
	if err != nil || len(allMatches) != 2 {
		t.Fatalf("FindAllBytes(OptMatchInvalidUTF) = (len=%d, err=%v), want len=2, nil", len(allMatches), err)
	}
	if got := string(subjInv[allMatches[0].Span().Start:allMatches[0].Span().End]); got != "Привет" {
		t.Fatalf("allMatches[0] = %q, want %q", got, "Привет")
	}
	if got := string(subjInv[allMatches[1].Span().Start:allMatches[1].Span().End]); got != "мир" {
		t.Fatalf("allMatches[1] = %q, want %q", got, "мир")
	}

	// 2. End-of-subject anchors (\z, \Z, non-multiline $) check true subject end, not fragment end;
	// entering (*scs:...) sets both fragment end and true subject end to the scanned capture's end.
	patAnchorInv, err := pcre.Compile(ctx, cpol, `abc$`, pcre.CompileConfig{
		MatchInvalidUTF: true,
	})
	if err != nil {
		t.Fatalf("Compile(abc$) failed: %v", err)
	}
	if ok, err := patAnchorInv.MatchesBytes(ctx, epol, []byte("abc\xffdef"), pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("MatchesBytes(abc\\xffdef) = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := patAnchorInv.MatchesBytes(ctx, epol, []byte("def\xffabc"), pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("MatchesBytes(def\\xffabc) = (%v, %v), want (true, nil)", ok, err)
	}

	patSCSInv, err := pcre.Compile(ctx, cpol, `^(abc)(*scs:(1)abc\z)`, pcre.CompileConfig{
		MatchInvalidUTF: true,
	})
	if err != nil {
		t.Fatalf("Compile(patSCSInv) failed: %v", err)
	}
	if ok, err := patSCSInv.MatchesBytes(ctx, epol, []byte("abc\xff"), pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("patSCSInv.MatchesBytes(abc\\xff) = (%v, %v), want (true, nil)", ok, err)
	}

	// Startline optimization (.*a and (?m)(?C1)^a) under OptMatchInvalidUTF compares candidate
	// against the caller's startOffset across fragment boundaries, and declines unaccelerated VM.
	patDotStarInv, err := pcre.Compile(ctx, cpol, `.*a`, pcre.CompileConfig{
		MatchInvalidUTF: true,
	})
	if err != nil {
		t.Fatalf("Compile(.*a, OptMatchInvalidUTF) failed: %v", err)
	}
	for _, subj := range [][]byte{[]byte("xyz\xffa"), []byte("\x80a")} {
		if ok, err := patDotStarInv.MatchesBytes(ctx, epol, subj, pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("patDotStarInv.MatchesBytes(%q) = (%v, %v), want (false, nil)", subj, ok, err)
		}
	}
	if ok, err := patDotStarInv.MatchesBytes(ctx, epol, []byte("xyz\xff\na"), pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("patDotStarInv.MatchesBytes(\"xyz\\xff\\na\") = (%v, %v), want (true, nil)", ok, err)
	}
	if _, _, err := patDotStarInv.FindBytes(strategy.WithForced(ctx, strategy.VM), epol, []byte("xyz\xffa"), pcre.MatchConfig{}); !errors.Is(err, strategy.ErrInapplicable) {
		t.Fatalf("patDotStarInv.FindBytes(strategy.VM) = %v, want ErrInapplicable", err)
	}

	patDotStarOnlyInv, err := pcre.Compile(ctx, cpol, `.*`, pcre.CompileConfig{
		MatchInvalidUTF: true,
	})
	if err != nil {
		t.Fatalf("Compile(.*, OptMatchInvalidUTF) failed: %v", err)
	}
	mDS, okDS, err := patDotStarOnlyInv.FindBytes(ctx, epol, []byte("\x80abc"), pcre.MatchConfig{})
	if err != nil || !okDS || mDS.Span() != (pcre.Span{Start: 4, End: 4}) {
		t.Fatalf("patDotStarOnlyInv.FindBytes(\"\\x80abc\") = (%+v, %v, %v), want [4,4], true, nil", mDS.Span(), okDS, err)
	}
	allDS, err := patDotStarOnlyInv.FindAllBytes(ctx, epol, []byte("a\xffb"), -1, pcre.MatchConfig{})
	if err != nil || len(allDS) != 3 ||
		allDS[0].Span() != (pcre.Span{Start: 0, End: 1}) ||
		allDS[1].Span() != (pcre.Span{Start: 1, End: 1}) ||
		allDS[2].Span() != (pcre.Span{Start: 3, End: 3}) {
		t.Fatalf("patDotStarOnlyInv.FindAllBytes(\"a\\xffb\") = (len=%d, err=%v), want [0,1], [1,1], [3,3]", len(allDS), err)
	}

	patStartLineCallout, err := pcre.Compile(ctx, cpol, `(?m)(?C1)^[ab]c`, pcre.CompileConfig{
		MatchInvalidUTF: true,
	})
	if err != nil {
		t.Fatalf("Compile((?m)(?C1)^[ab]c, OptMatchInvalidUTF) failed: %v", err)
	}
	slCallouts := 0
	if ok, err := patStartLineCallout.MatchesBytes(ctx, epol, []byte("ad\xffac"), pcre.MatchConfig{
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			slCallouts++
			return pcre.CalloutPass()
		},
	}); err != nil || ok || slCallouts != 0 {
		t.Fatalf("patStartLineCallout.MatchesBytes(\"ad\\xffac\") = (%v, %v), callouts=%d, want (false, nil), callouts=0", ok, err, slCallouts)
	}
	slCallouts = 0
	if ok, err := patStartLineCallout.MatchesBytes(ctx, epol, []byte("cd\xffac"), pcre.MatchConfig{
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			slCallouts++
			return pcre.CalloutPass()
		},
	}); err != nil || ok || slCallouts != 1 {
		t.Fatalf("patStartLineCallout.MatchesBytes(\"cd\\xffac\") = (%v, %v), callouts=%d, want (false, nil), callouts=1", ok, err, slCallouts)
	}

	// 3. Partial matching under OptMatchInvalidUTF discards partial matches in non-terminal fragments
	// and reports partial matches only at the true end of the subject.
	patPartInv, err := pcre.Compile(ctx, cpol, `abcd`, pcre.CompileConfig{
		MatchInvalidUTF: true,
	})
	if err != nil {
		t.Fatalf("Compile(abcd) failed: %v", err)
	}
	resPartNonTerm, err := patPartInv.FindPartialBytes(ctx, epol, []byte("ab\xffxy"), pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	if err != nil || resPartNonTerm.Outcome() != pcre.PartialOutcomeNoMatch {
		t.Fatalf("FindPartialBytes(ab\\xffxy) = (%+v, %v), want PartialOutcomeNoMatch, nil", resPartNonTerm, err)
	}
	resPartTerm, err := patPartInv.FindPartialBytes(ctx, epol, []byte("xy\xffab"), pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	psPartTerm, hasPSPartTerm := resPartTerm.PartialSpan()
	if err != nil || resPartTerm.Outcome() != pcre.PartialOutcomePartial || !hasPSPartTerm || psPartTerm != pcre.NewSpan(3, 5) {
		t.Fatalf("FindPartialBytes(xy\\xffab) = (%+v, %v), want Partial [3,5], nil", resPartTerm, err)
	}

	// 4. ExpandBytes under OptMatchInvalidUTF permits invalid UTF-8 in the subject while still validating the template.
	mInv0 := allMatches[0]
	expBytes, err := patInv.ExpandBytes(ctx, epol, subjInv, mInv0, []byte("[$0]"), pcre.ExpandConfig{})
	if err != nil || string(expBytes) != "[Привет]" {
		t.Fatalf("ExpandBytes(OptMatchInvalidUTF) = (%q, %v), want \"[Привет]\", nil", expBytes, err)
	}

	// 5. SubstituteCallout: Accept, Skip, Stop, and SubstituteReplacementOnly.
	patSub, err := pcre.Compile(ctx, cpol, `[a-z]+`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile([a-z]+) failed: %v", err)
	}
	var seenSubs []int
	var seenOut []string
	outSkip2, cntSkip2, err := patSub.Substitute(ctx, epol, "aa bb cc dd", "<$0>", pcre.SubstituteConfig{
		Global: true,
		SubstituteCallout: func(scb pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			seenSubs = append(seenSubs, scb.SubsCount())
			outB := scb.Output()
			outSp := scb.OutputSpan()
			if scb.Match().Span() == pcre.UnsetSpan() {
				t.Errorf("scb.Match().Span() is unset")
			}
			seenOut = append(seenOut, string(outB[outSp.Start:outSp.End]))
			// Mutating returned Output() slice must not corrupt live substitution output buffer.
			for i := range outB {
				outB[i] = 'Z'
			}
			switch scb.SubsCount() {
			case 2:
				return pcre.SubstituteCalloutSkip
			case 3:
				return pcre.SubstituteCalloutStop
			default:
				return pcre.SubstituteCalloutAccept
			}
		},
	})
	if err != nil || cntSkip2 != 3 || outSkip2 != "<aa> bb cc dd" {
		t.Fatalf("Substitute(skip=2, stop=3) = (%q, %d, %v), want (\"<aa> bb cc dd\", 3, nil)", outSkip2, cntSkip2, err)
	}
	if len(seenSubs) != 3 || seenSubs[0] != 1 || seenSubs[1] != 2 || seenSubs[2] != 3 {
		t.Fatalf("seenSubs = %v, want [1 2 3]", seenSubs)
	}
	if len(seenOut) != 3 || seenOut[0] != "<aa>" || seenOut[1] != "<bb>" || seenOut[2] != "<cc>" {
		t.Fatalf("seenOut = %v, want [\"<aa>\" \"<bb>\" \"<cc>\"]", seenOut)
	}

	// SubstituteReplacementOnly with Skip and Stop omits skipped/stopped replacements without inserting original match bytes.
	outReplOnly, cntReplOnly, err := patSub.Substitute(ctx, epol, "aa bb cc", "<$0>", pcre.SubstituteConfig{
		Global:          true,
		ReplacementOnly: true,
		SubstituteCallout: func(scb pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			if scb.SubsCount() == 2 {
				return pcre.SubstituteCalloutSkip
			}
			return pcre.SubstituteCalloutAccept
		},
	})
	if err != nil || cntReplOnly != 3 || outReplOnly != "<aa><cc>" {
		t.Fatalf("Substitute(ReplacementOnly, skip=2) = (%q, %d, %v), want (\"<aa><cc>\", 3, nil)", outReplOnly, cntReplOnly, err)
	}

	// Output() copy captured inside SubstituteCalloutView survives SubstituteCalloutSkip and caller mutation,
	// empty replacement Output() returns non-nil []byte{}, and retained view panics post-return.
	var retainedView pcre.SubstituteCalloutView
	var capturedOut1, capturedOut2, emptyOut []byte
	subResBytes, _, err := patSub.SubstituteBytes(ctx, epol, []byte("aa bb"), []byte("XX"), pcre.SubstituteConfig{
		Global: true,
		SubstituteCallout: func(scb pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			if scb.SubsCount() == 1 {
				retainedView = scb
				capturedOut1 = scb.Output()
				capturedOut1[0] = 'Z'
				capturedOut2 = scb.Output()
				return pcre.SubstituteCalloutSkip
			}
			return pcre.SubstituteCalloutAccept
		},
	})
	if err != nil {
		t.Fatalf("SubstituteBytes failed: %v", err)
	}
	for i := range subResBytes {
		subResBytes[i] = '!'
	}
	if string(capturedOut2) != "XX" {
		t.Fatalf("captured Output() after Skip and caller mutation = %q, want \"XX\"", capturedOut2)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected retained SubstituteCalloutView.Output() to panic")
			}
		}()
		_ = retainedView.Output()
	}()
	if _, _, err := patSub.Substitute(ctx, epol, "aa", "", pcre.SubstituteConfig{
		SubstituteCallout: func(scb pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			emptyOut = scb.Output()
			return pcre.SubstituteCalloutAccept
		},
	}); err != nil {
		t.Fatalf("Substitute(empty replacement) failed: %v", err)
	}
	if emptyOut == nil || len(emptyOut) != 0 {
		t.Fatalf("empty Output() = %v (nil=%v), want non-nil []byte{}", emptyOut, emptyOut == nil)
	}
}

func TestConvertPattern(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. Glob conversion (standard, NoWildSeparator, NoStarStar, separators, escapes).
	globCases := []struct {
		pat  string
		cfg  pcre.ConvertConfig
		want string
	}{
		{
			pat:  "abc",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob},
			want: `(?s)\Aabc\z`,
		},
		{
			pat:  "*.j?g",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob},
			want: `(?s)\A[^/]*?\.j[^/]g\z`,
		},
		{
			pat:  "**/abc/**/def/**",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob},
			want: `(?s)(?:\A|/)abc/(*COMMIT)(?:.*?/)??def/`,
		},
		{
			pat:  "**a**",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoStarStar: true},
			want: `(?s)\A[^/]*?a(*COMMIT)[^/]*+\z`,
		},
		{
			pat:  "*a*b?",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want: `(?s)a(*COMMIT).*?b.\z`,
		},
		{
			pat:  `a*b`,
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobSeparator: '\\'},
			want: `(?s)\Aa(*COMMIT)[^\\]*?b\z`,
		},
		{
			pat:  `a*b`,
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobSeparator: '.'},
			want: `(?s)\Aa(*COMMIT)[^\.]*?b\z`,
		},
		{
			pat:  `a\b*`,
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobEscape: pcre.NoGlobEscape()},
			want: `(?s)\Aa\\b(*COMMIT)[^/]*+\z`,
		},
		{
			pat:  "a`*b",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobEscape: pcre.GlobEscapeByte('`')},
			want: `(?s)\Aa\*b\z`,
		},
		{
			pat:  "[ab/cd][!ef][,-0][[:punct:]]",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob},
			want: `(?s)\A[ab/cd](?<!/)[^/ef][,-0](?<!/)[[:punct:]](?<!/)\z`,
		},
		// 2. POSIX Basic and Extended conversion.
		{
			pat:  `\(a\)\1b*c+`,
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModePosixBasic},
			want: `(*NUL)(a)\1b*c\+`,
		},
		{
			pat:  `(a)\1b***[[:digit:]c]`,
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModePosixExtended},
			want: `(*NUL)(a)1b*[[:digit:]c]`,
		},
		// Embedded NUL bytes (matching C strchr(..., 0) != NULL behavior):
		{
			pat:  "\\\x00*",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModePosixBasic},
			want: "(*NUL)\x00\\*",
		},
		{
			pat:  "a\x00b",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob},
			want: "(?s)\\Aa\\\x00b\\z",
		},
	}

	for _, tc := range globCases {
		got, err := pcre.ConvertPattern(tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("ConvertPattern(%q, %+v) unexpected error: %v", tc.pat, tc.cfg, err)
		}
		if got != tc.want {
			t.Fatalf("ConvertPattern(%q, %+v) = %q, want %q", tc.pat, tc.cfg, got, tc.want)
		}
		if _, err := pcre.Compile(ctx, cpol, got, pcre.CompileConfig{}); err != nil {
			t.Fatalf("Compile(converted %q) failed: %v", got, err)
		}
	}

	// Verify end-to-end glob matching via ConvertPattern + Compile.
	convGlob, err := pcre.ConvertPattern("src/**/*.go", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob})
	if err != nil {
		t.Fatalf("ConvertPattern(src/**/*.go) failed: %v", err)
	}
	patGlob, err := pcre.Compile(ctx, cpol, convGlob, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(%q) failed: %v", convGlob, err)
	}
	for _, matchSubj := range []string{"src/main.go", "src/a/b/c.go"} {
		if ok, err := patGlob.Matches(ctx, epol, matchSubj, pcre.MatchConfig{}); err != nil || !ok {
			t.Fatalf("patGlob.Matches(%q) = (%v, %v), want (true, nil)", matchSubj, ok, err)
		}
	}
	for _, noMatchSubj := range []string{"src/a/b/c.txt", "other/main.go"} {
		if ok, err := patGlob.Matches(ctx, epol, noMatchSubj, pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("patGlob.Matches(%q) = (%v, %v), want (false, nil)", noMatchSubj, ok, err)
		}
	}

	// 3. Error classification: ConfigError, LimitError, CompileError.
	if _, err := pcre.ConvertPattern("abc", pcre.ConvertConfig{}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ConvertPattern(zero options) = %v, want ErrInvalidConfig", err)
	}
	if _, err := pcre.ConvertPattern("abc", pcre.ConvertConfig{Mode: pcre.ConvertModePosixBasic, GlobNoWildSeparator: true}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ConvertPattern(PosixBasic|GlobNoWildSeparator) = %v, want ErrInvalidConfig", err)
	}
	if _, err := pcre.ConvertPattern("abc", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobSeparator: '%'}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ConvertPattern(GlobSeparator=%%) = %v, want ErrInvalidConfig", err)
	}
	if _, err := pcre.ConvertPattern("abc", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobEscape: pcre.GlobEscapeByte('x')}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ConvertPattern(GlobEscape=x) = %v, want ErrInvalidConfig", err)
	}
	if _, err := pcre.ConvertPattern("abc", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, MaxOutputLength: pcre.SomeInt(0)}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("ConvertPattern(MaxOutputLength=SomeInt(0)) = %v, want ErrLimitExceeded", err)
	}
	if _, err := pcre.ConvertPattern("abc", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, MaxOutputLength: pcre.SomeInt(10)}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("ConvertPattern(MaxOutputLength=10) = %v, want ErrLimitExceeded", err)
	}
	if got, err := pcre.ConvertPattern("abc", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, MaxOutputLength: pcre.SomeInt(11)}); err != nil || got != `(?s)\Aabc\z` {
		t.Fatalf("ConvertPattern(MaxOutputLength=11) = (%q, %v), want ((?s)\\Aabc\\z, nil)", got, err)
	}
	if _, err := pcre.ConvertPattern("[ab", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob}); !errors.Is(err, pcre.ErrCompile) {
		t.Fatalf("ConvertPattern([ab) = %v, want ErrCompile", err)
	}
	if _, err := pcre.ConvertPattern("[z-a]", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob}); !errors.Is(err, pcre.ErrCompile) {
		t.Fatalf("ConvertPattern([z-a]) = %v, want ErrCompile", err)
	}
	if _, err := pcre.ConvertPattern(`abc\`, pcre.ConvertConfig{Mode: pcre.ConvertModePosixBasic}); !errors.Is(err, pcre.ErrCompile) {
		t.Fatalf("ConvertPattern(abc\\) = %v, want ErrCompile", err)
	}
	if _, err := pcre.ConvertPatternBytes([]byte("a\xffb"), pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, UTF: true}); !errors.Is(err, pcre.ErrCompile) {
		t.Fatalf("ConvertPatternBytes(invalid UTF-8) = %v, want ErrCompile", err)
	}
	if _, err := pcre.ConvertPattern("abc", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, MaxOutputLength: pcre.SomeInt(-1)}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("ConvertPattern(MaxOutputLength=-1) = %v, want ErrInvalidConfig", err)
	}
}

func TestConvertGlobNoWildSeparatorNegatedClass(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	type globNegCase struct {
		name    string
		pat     string
		cfg     pcre.ConvertConfig
		want    string
		compCfg pcre.CompileConfig
		matches []string
		rejects []string
	}
	cases := []globNegCase{
		{
			name:    "bang_single",
			pat:     "[!a]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)\A[^a]\z`,
			matches: []string{"s", "b", "/", "\n"},
			rejects: []string{"", "a", "sa"},
		},
		{
			name:    "caret_single",
			pat:     "[^a]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)\A[^a]\z`,
			matches: []string{"s", "b", "/"},
			rejects: []string{"", "a"},
		},
		{
			name:    "range_and_leading_rbracket",
			pat:     "[!]a-c]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)\A[^\]a-c]\z`,
			matches: []string{"s", "d", "/"},
			rejects: []string{"]", "a", "b", "c"},
		},
		{
			name:    "posix_negated_class",
			pat:     "[![:digit:]]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)\A[^[:digit:]]\z`,
			matches: []string{"s", "a", "/"},
			rejects: []string{"0", "9"},
		},
		{
			name:    "after_slash_starstar",
			pat:     "/**[!a]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)\A/(*COMMIT).*?[^a]\z`,
			matches: []string{"/?", "/s", "/dir/?", "/x/y/b"},
			rejects: []string{"/a", "/dir/a", "x/b"},
		},
		{
			name:    "after_leading_starstar_slash",
			pat:     "**/[!a]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)(?:\A|/)[^a]\z`,
			matches: []string{":", "s", "/:", "dir/:"},
			rejects: []string{"a", "/a", "x/a"},
		},
		{
			name:    "after_commit_single_star",
			pat:     "p*[!a]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)\Ap(*COMMIT).*?[^a]\z`,
			matches: []string{"pC", "ps", "p/x/C"},
			rejects: []string{"pa", "p/x/a", "qp"},
		},
		{
			name:    "after_starstar_atomic_single_star",
			pat:     "**/x*[!a]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)(?:\A|/)x(?>.*?[^a]\z)`,
			matches: []string{"x>", "/x>", "y/x/z>"},
			rejects: []string{"xa", "/xa", "y/z>", "yx>"},
		},
		{
			name:    "multiple_negated_classes",
			pat:     "[!a]?[!b]*[!c]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)\A[^a].[^b](*COMMIT).*?[^c]\z`,
			matches: []string{"s/sd", "x/s/C"},
			rejects: []string{"a/sd", "x/bd", "x/sc"},
		},
		{
			name:    "utf_range_custom_sep_and_escape",
			pat:     "dir.`*[!α-ω]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true, UTF: true, GlobSeparator: '.', GlobEscape: pcre.GlobEscapeByte('`')},
			want:    `(?s)\Adir\.\*[^α-ω]\z`,
			compCfg: pcre.CompileConfig{UTF: true},
			matches: []string{"dir.*s", "dir.*.", "dir.*Ω"},
			rejects: []string{"dir.*α", "dir.*β", "dir.xs"},
		},
		{
			name:    "backslash_sep_and_no_escape_and_no_starstar",
			pat:     `**\[!a]`,
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true, GlobNoStarStar: true, GlobSeparator: '\\', GlobEscape: pcre.NoGlobEscape()},
			want:    `(?s)\\[^a]\z`,
			matches: []string{`\s`, `foo\bar\?`, `\C`},
			rejects: []string{`\a`, `foo\a`, "s"},
		},
		{
			name:    "escaped_open_bracket_literal_control",
			pat:     `\[!a]`,
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			want:    `(?s)\A\[!a\]\z`,
			matches: []string{"[!a]"},
			rejects: []string{"b", "s"},
		},
		{
			name:    "positive_class_and_default_wild_separator_controls",
			pat:     "[a][!b]",
			cfg:     pcre.ConvertConfig{Mode: pcre.ConvertModeGlob},
			want:    `(?s)\A[a][^/b]\z`,
			matches: []string{"as", "ac"},
			rejects: []string{"ab", "a/"},
		},
	}

	for _, tc := range cases {
		gotStr, errStr := pcre.ConvertPattern(tc.pat, tc.cfg)
		gotBytes, errBytes := pcre.ConvertPatternBytes([]byte(tc.pat), tc.cfg)
		if errStr != nil || errBytes != nil {
			t.Fatalf("%s: ConvertPattern(%q) err=(%v, %v)", tc.name, tc.pat, errStr, errBytes)
		}
		if gotStr != tc.want || string(gotBytes) != tc.want {
			t.Fatalf("%s: ConvertPattern(%q) = (%q, %q), want %q", tc.name, tc.pat, gotStr, gotBytes, tc.want)
		}
		compiled, err := pcre.Compile(ctx, cpol, gotStr, tc.compCfg)
		if err != nil {
			t.Fatalf("%s: Compile(%q) failed: %v", tc.name, gotStr, err)
		}
		for _, m := range tc.matches {
			okStr, err1 := compiled.Matches(ctx, epol, m, pcre.MatchConfig{})
			okBytes, err2 := compiled.MatchesBytes(ctx, epol, []byte(m), pcre.MatchConfig{})
			if err1 != nil || err2 != nil || !okStr || !okBytes {
				t.Fatalf("%s: Matches(%q) on %q = (%v/%v, %v/%v), want true", tc.name, m, gotStr, okStr, err1, okBytes, err2)
			}
		}
		for _, r := range tc.rejects {
			okStr, err1 := compiled.Matches(ctx, epol, r, pcre.MatchConfig{})
			okBytes, err2 := compiled.MatchesBytes(ctx, epol, []byte(r), pcre.MatchConfig{})
			if err1 != nil || err2 != nil || okStr || okBytes {
				t.Fatalf("%s: Matches(%q) on %q = (%v/%v, %v/%v), want false", tc.name, r, gotStr, okStr, err1, okBytes, err2)
			}
		}
	}

	// Exact Go output-length boundary (12 bytes without trailing C NUL) and syntax error offset checks.
	noWildCfg := pcre.ConvertConfig{
		Mode:                pcre.ConvertModeGlob,
		GlobNoWildSeparator: true,
		MaxOutputLength:     pcre.SomeInt(11),
	}
	if _, err := pcre.ConvertPattern("[!a]", noWildCfg); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("ConvertPattern([!a], MaxOutputLength=11) = %v, want ErrLimitExceeded", err)
	}
	noWildCfg.MaxOutputLength = pcre.SomeInt(12)
	if got, err := pcre.ConvertPattern("[!a]", noWildCfg); err != nil || got != `(?s)\A[^a]\z` {
		t.Fatalf("ConvertPattern([!a], MaxOutputLength=12) = (%q, %v), want ((?s)\\A[^a]\\z, nil)", got, err)
	}
	for _, errCase := range []struct {
		pat      string
		wantCode pcre.CompileErrorCode
		wantOff  int
	}{
		{pat: "[!", wantCode: pcre.CompileErrMissingSquareBracket, wantOff: 2},
		{pat: "[!a", wantCode: pcre.CompileErrMissingSquareBracket, wantOff: 3},
		{pat: "[!z-a]", wantCode: pcre.CompileErrConvertSyntax, wantOff: 5},
	} {
		_, err := pcre.ConvertPattern(errCase.pat, pcre.ConvertConfig{
			Mode:                pcre.ConvertModeGlob,
			GlobNoWildSeparator: true,
		})
		var ce *pcre.CompileError
		if !errors.As(err, &ce) || ce.Code != errCase.wantCode || ce.Offset != errCase.wantOff {
			t.Fatalf("ConvertPattern(%q) err = %v, want CompileError(code=%d, offset=%d)",
				errCase.pat, err, errCase.wantCode, errCase.wantOff)
		}
	}
}

func TestAlgebraicOptionAndLimitTypes(t *testing.T) {
	ctx := context.Background()

	// 1. OptInt
	if (pcre.OptInt{}).IsSet() || pcre.NoInt().IsSet() {
		t.Fatalf("expected zero/NoInt to be unset")
	}
	if v, ok := pcre.NoInt().Get(); ok || v != 0 {
		t.Fatalf("NoInt().Get() = (%d, %v), want (0, false)", v, ok)
	}
	if got := pcre.NoInt().ValueOr(42); got != 42 {
		t.Fatalf("NoInt().ValueOr(42) = %d, want 42", got)
	}
	if !pcre.SomeInt(0).IsSet() {
		t.Fatalf("SomeInt(0).IsSet() = false, want true")
	}
	if v, ok := pcre.SomeInt(0).Get(); !ok || v != 0 {
		t.Fatalf("SomeInt(0).Get() = (%d, %v), want (0, true)", v, ok)
	}
	if got := pcre.SomeInt(0).ValueOr(42); got != 0 {
		t.Fatalf("SomeInt(0).ValueOr(42) = %d, want 0", got)
	}

	// 2. OptUint32
	if (pcre.OptUint32{}).IsSet() || pcre.NoUint32().IsSet() {
		t.Fatalf("expected zero/NoUint32 to be unset")
	}
	if v, ok := pcre.NoUint32().Get(); ok || v != 0 {
		t.Fatalf("NoUint32().Get() = (%d, %v), want (0, false)", v, ok)
	}
	if got := pcre.NoUint32().ValueOr(99); got != 99 {
		t.Fatalf("NoUint32().ValueOr(99) = %d, want 99", got)
	}
	if !pcre.SomeUint32(0).IsSet() {
		t.Fatalf("SomeUint32(0).IsSet() = false, want true")
	}
	if v, ok := pcre.SomeUint32(0).Get(); !ok || v != 0 {
		t.Fatalf("SomeUint32(0).Get() = (%d, %v), want (0, true)", v, ok)
	}
	if got := pcre.SomeUint32(0).ValueOr(99); got != 0 {
		t.Fatalf("SomeUint32(0).ValueOr(99) = %d, want 0", got)
	}

	// 3. GlobEscape
	if pcre.DefaultGlobEscape().IsCustom() {
		t.Fatalf("DefaultGlobEscape().IsCustom() = true, want false")
	}
	if b, ok := pcre.DefaultGlobEscape().Byte(); !ok || b != '\\' {
		t.Fatalf("DefaultGlobEscape().Byte() = (%q, %v), want ('\\\\', true)", b, ok)
	}
	if !pcre.NoGlobEscape().IsCustom() {
		t.Fatalf("NoGlobEscape().IsCustom() = false, want true")
	}
	if b, ok := pcre.NoGlobEscape().Byte(); ok || b != 0 {
		t.Fatalf("NoGlobEscape().Byte() = (%q, %v), want (0, false)", b, ok)
	}
	if !pcre.GlobEscapeByte('`').IsCustom() {
		t.Fatalf("GlobEscapeByte('`').IsCustom() = false, want true")
	}
	if b, ok := pcre.GlobEscapeByte('`').Byte(); !ok || b != '`' {
		t.Fatalf("GlobEscapeByte('`').Byte() = (%q, %v), want ('`', true)", b, ok)
	}
	if b, ok := pcre.GlobEscapeByte(0).Byte(); ok || b != 0 {
		t.Fatalf("GlobEscapeByte(0).Byte() = (%q, %v), want (0, false)", b, ok)
	}

	// 4. Limit[T] and policy constructors
	var unsetLimit pcre.Limit[uint64]
	if unsetLimit.IsSet() || unsetLimit.IsUnlimited() {
		t.Fatalf("unset Limit[uint64] reported set or unlimited")
	}
	if max, ok := unsetLimit.Max(); ok || max != 0 {
		t.Fatalf("unsetLimit.Max() = (%d, %v), want (0, false)", max, ok)
	}
	unlim := pcre.UnlimitedLimit[uint64]()
	if !unlim.IsSet() || !unlim.IsUnlimited() {
		t.Fatalf("UnlimitedLimit reported unset or bounded")
	}
	if max, ok := unlim.Max(); ok || max != 0 {
		t.Fatalf("UnlimitedLimit.Max() = (%d, %v), want (0, false)", max, ok)
	}
	bounded0 := pcre.BoundedLimit[uint32](0)
	if !bounded0.IsSet() || bounded0.IsUnlimited() {
		t.Fatalf("BoundedLimit(0) reported unset or unlimited")
	}
	if max, ok := bounded0.Max(); !ok || max != 0 {
		t.Fatalf("BoundedLimit(0).Max() = (%d, %v), want (0, true)", max, ok)
	}

	// Uninitialized Limit[T]{} rejected by NewCompilePolicy and NewExecPolicy, and Limits() round-trip.
	uninitCLim := (pcre.CompilePolicy{}).Limits()
	if uninitCLim.MaxWork.IsSet() || uninitCLim.MaxMemoryBytes.IsSet() || uninitCLim.MaxParensNest.IsSet() {
		t.Fatalf("uninitialized CompilePolicy.Limits() = %+v, want all unset", uninitCLim)
	}
	uninitELim := (pcre.ExecPolicy{}).Limits()
	if uninitELim.MaxWork.IsSet() || uninitELim.MaxDepth.IsSet() || uninitELim.MaxMemoryBytes.IsSet() {
		t.Fatalf("uninitialized ExecPolicy.Limits() = %+v, want all unset", uninitELim)
	}
	defCLim := pcre.DefaultCompilePolicy().Limits()
	if w, ok := defCLim.MaxWork.Max(); !ok || w != pcre.DefaultMaxCompileWork {
		t.Fatalf("DefaultCompilePolicy().Limits().MaxWork = (%d, %v)", w, ok)
	}
	if m, ok := defCLim.MaxMemoryBytes.Max(); !ok || m != pcre.DefaultMaxCompileMemoryBytes {
		t.Fatalf("DefaultCompilePolicy().Limits().MaxMemoryBytes = (%d, %v)", m, ok)
	}
	if p, ok := defCLim.MaxParensNest.Max(); !ok || p != pcre.DefaultMaxParensNest {
		t.Fatalf("DefaultCompilePolicy().Limits().MaxParensNest = (%d, %v)", p, ok)
	}
	unlimCLim := pcre.UnlimitedCompilePolicy().Limits()
	if !unlimCLim.MaxWork.IsUnlimited() || !unlimCLim.MaxMemoryBytes.IsUnlimited() || unlimCLim.MaxParensNest.IsUnlimited() {
		t.Fatalf("UnlimitedCompilePolicy().Limits() = %+v", unlimCLim)
	}
	defELim := pcre.DefaultExecPolicy().Limits()
	if w, ok := defELim.MaxWork.Max(); !ok || w != pcre.DefaultMaxExecWork {
		t.Fatalf("DefaultExecPolicy().Limits().MaxWork = (%d, %v)", w, ok)
	}
	if d, ok := defELim.MaxDepth.Max(); !ok || d != pcre.DefaultMaxExecDepth {
		t.Fatalf("DefaultExecPolicy().Limits().MaxDepth = (%d, %v)", d, ok)
	}
	if m, ok := defELim.MaxMemoryBytes.Max(); !ok || m != pcre.DefaultMaxExecMemoryBytes {
		t.Fatalf("DefaultExecPolicy().Limits().MaxMemoryBytes = (%d, %v)", m, ok)
	}
	unlimELim := pcre.UnlimitedExecPolicy().Limits()
	if !unlimELim.MaxWork.IsUnlimited() || !unlimELim.MaxDepth.IsUnlimited() || !unlimELim.MaxMemoryBytes.IsUnlimited() {
		t.Fatalf("UnlimitedExecPolicy().Limits() = %+v", unlimELim)
	}
	if _, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](100),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](100),
	}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("NewCompilePolicy(unset MaxParensNest) = %v, want ErrInvalidConfig", err)
	}
	if _, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:  pcre.BoundedLimit[uint64](100),
		MaxDepth: pcre.BoundedLimit[uint64](100),
	}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("NewExecPolicy(unset MaxMemoryBytes) = %v, want ErrInvalidConfig", err)
	}

	// MaxPatternLength: SomeInt(0) and SomeInt(-1)
	cpol := pcre.DefaultCompilePolicy()
	if _, err := pcre.Compile(ctx, cpol, "", pcre.CompileConfig{MaxPatternLength: pcre.SomeInt(0)}); err != nil {
		t.Fatalf("Compile(\"\", MaxPatternLength=0) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, cpol, "a", pcre.CompileConfig{MaxPatternLength: pcre.SomeInt(0)}); !errors.Is(err, pcre.ErrCompile) {
		t.Fatalf("Compile(\"a\", MaxPatternLength=0) = %v, want ErrCompile", err)
	}
	if _, err := pcre.Compile(ctx, cpol, "a", pcre.CompileConfig{MaxPatternLength: pcre.SomeInt(-1)}); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("Compile(\"a\", MaxPatternLength=-1) = %v, want ErrInvalidConfig", err)
	}

	// ParensNestLimit: SomeUint32(0), BoundedLimit(0), and UnlimitedLimit[uint32]() + ParensNestLimit.
	if _, err := pcre.Compile(ctx, cpol, "abc", pcre.CompileConfig{ParensNestLimit: pcre.SomeUint32(0)}); err != nil {
		t.Fatalf("Compile(\"abc\", ParensNestLimit=0) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, cpol, "(a)", pcre.CompileConfig{ParensNestLimit: pcre.SomeUint32(0)}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("Compile(\"(a)\", ParensNestLimit=0) = %v, want ErrLimitExceeded", err)
	}
	unlimNestPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		MaxParensNest:  pcre.UnlimitedLimit[uint32](),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(UnlimitedLimit MaxParensNest) failed: %v", err)
	}
	if !unlimNestPol.Limits().MaxParensNest.IsUnlimited() {
		t.Fatalf("unlimNestPol.Limits().MaxParensNest.IsUnlimited() = false, want true")
	}
	if _, err := pcre.Compile(ctx, unlimNestPol, "((((a))))", pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile(\"((((a))))\", unlimNestPol) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, unlimNestPol, "(a)", pcre.CompileConfig{ParensNestLimit: pcre.SomeUint32(1)}); err != nil {
		t.Fatalf("Compile(\"(a)\", unlimNestPol + ParensNestLimit=1) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, unlimNestPol, "((a))", pcre.CompileConfig{ParensNestLimit: pcre.SomeUint32(1)}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("Compile(\"((a))\", unlimNestPol + ParensNestLimit=1) = %v, want ErrLimitExceeded", err)
	}
	zeroNestPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		MaxParensNest:  pcre.BoundedLimit[uint32](0),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(MaxParensNest=0) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, zeroNestPol, "(a)", pcre.CompileConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("Compile(\"(a)\", zeroNestPol) = %v, want ErrLimitExceeded", err)
	}
}

func TestNFAMatchCopyMatchedSubject(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `(foo)(bar)?`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// Without MatchCopyMatchedSubject, CopiedSubject returns (nil, false).
	mNoCopy, ok, err := pat.Find(ctx, epol, "xxfoobarzz", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find without MatchCopyMatchedSubject = (%v, %v)", ok, err)
	}
	if cp, has := mNoCopy.CopiedSubject(); has || cp != nil {
		t.Fatalf("mNoCopy.CopiedSubject() = (%q, %v), want (nil, false)", cp, has)
	}

	// With MatchCopyMatchedSubject on FindBytes, mutating input slice does not mutate CopiedSubject or Text.
	subj := []byte("xxfoobarzz")
	mCopy, ok, err := pat.FindBytes(ctx, epol, subj, pcre.MatchConfig{CopyMatchedSubject: true})
	if err != nil || !ok {
		t.Fatalf("FindBytes with MatchCopyMatchedSubject = (%v, %v)", ok, err)
	}
	for i := range subj {
		subj[i] = 'X'
	}
	cp, has := mCopy.CopiedSubject()
	if !has || string(cp) != "xxfoobarzz" {
		t.Fatalf("mCopy.CopiedSubject() after input mutation = (%q, %v), want (\"xxfoobarzz\", true)", cp, has)
	}
	// Mutating returned slice must not mutate internal copy.
	cp[0] = 'Z'
	cp2, _ := mCopy.CopiedSubject()
	if string(cp2) != "xxfoobarzz" {
		t.Fatalf("mCopy.CopiedSubject() mutated via caller slice: got %q", cp2)
	}
	if got, ok := mCopy.GroupString(string(cp2), 0); !ok || got != "foobar" {
		t.Fatalf("mCopy.GroupString(0) after input mutation = (%q, %v), want (\"foobar\", true)", got, ok)
	}
	if got, ok := mCopy.GroupBytes(cp2, 1); !ok || string(got) != "foo" {
		t.Fatalf("mCopy.GroupBytes(1) after input mutation = (%q, %v), want (\"foo\", true)", got, ok)
	}

	// FindPartialBytes with MatchCopyMatchedSubject (partial and complete).
	partSubj := []byte("xxfoo")
	pr, err := pat.FindPartialBytes(ctx, epol, partSubj, pcre.PartialMatchConfig{
		Mode:               pcre.PartialHard,
		CopyMatchedSubject: true,
	})
	if err != nil || pr.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("FindPartialBytes = (%+v, %v), want PartialOutcomePartial", pr, err)
	}
	if pcp, phas := pr.CopiedSubject(); phas || pcp != nil {
		t.Fatalf("pr.CopiedSubject() on partial outcome = (%q, %v), want (nil, false)", pcp, phas)
	}
	compSubj := []byte("xxfoobarzz")
	prComp, err := pat.FindPartialBytes(ctx, epol, compSubj, pcre.PartialMatchConfig{
		Mode:               pcre.PartialSoft,
		CopyMatchedSubject: true,
	})
	if err != nil || prComp.Outcome() != pcre.PartialOutcomeComplete {
		t.Fatalf("FindPartialBytes(complete) = (%+v, %v), want PartialOutcomeComplete", prComp, err)
	}
	for i := range compSubj {
		compSubj[i] = 'Y'
	}
	if pcp, phas := prComp.CopiedSubject(); !phas || string(pcp) != "xxfoobarzz" {
		t.Fatalf("prComp.CopiedSubject() = (%q, %v), want (\"xxfoobarzz\", true)", pcp, phas)
	}

	// FindAll with MatchCopyMatchedSubject charges copied subject bytes against MaxMemoryBytes.
	allMatches, err := pat.FindAll(ctx, epol, "foobar foobar", -1, pcre.MatchConfig{CopyMatchedSubject: true})
	if err != nil || len(allMatches) != 2 {
		t.Fatalf("FindAll with MatchCopyMatchedSubject = (len=%d, err=%v), want 2 matches", len(allMatches), err)
	}
	for i, m := range allMatches {
		if b, ok := m.CopiedSubject(); !ok || string(b) != "foobar foobar" {
			t.Fatalf("allMatches[%d].CopiedSubject() = (%q, %v)", i, b, ok)
		}
	}
	tightMemPol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](1024),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(tightMemPol) failed: %v", err)
	}
	longSubj := "foobar " + strings.Repeat("x", 1024) + " foobar"
	if got, err := pat.FindAll(ctx, tightMemPol, longSubj, 2, pcre.MatchConfig{}); err != nil || len(got) != 2 {
		t.Fatalf("FindAll without MatchCopyMatchedSubject under tightMemPol = (len=%d, err=%v), want 2 matches", len(got), err)
	}
	if _, err := pat.FindAll(ctx, tightMemPol, longSubj, 2, pcre.MatchConfig{CopyMatchedSubject: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("FindAll with MatchCopyMatchedSubject under tightMemPol = %v, want ErrLimitExceeded", err)
	}
}

func TestCalloutViewByteSliceImmutabilityAndStartMatchFlag(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `(*MARK:orig)(?C'payload')a(?C1)b`, pcre.CompileConfig{
		NoStartOptimize: true,
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// With default start optimization enabled, PCRE2's first_codeunit ('a') skips offset 0 on "xab".
	patOpt, err := pcre.Compile(ctx, cpol, `(*MARK:orig)(?C'payload')a(?C1)b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patOpt) failed: %v", err)
	}
	optCount := 0
	if _, okOpt, err := patOpt.Find(ctx, epol, "xab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			optCount++
			if v.StartMatch() != 1 {
				t.Errorf("patOpt StartMatch = %d, want 1", v.StartMatch())
			}
			return pcre.CalloutPass()
		},
	}); err != nil || !okOpt || optCount != 2 {
		t.Fatalf("patOpt.Find(\"xab\") = (ok=%v, err=%v, callouts=%d), want (true, nil, 2)", okOpt, err, optCount)
	}

	// Mutating CalloutStringBytes()[0] and MarkBytes()[0] inside CalloutHandler must not mutate Pattern.
	_, ok, err := pat.Find(ctx, epol, "ab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			if sb, has := v.CalloutStringBytes(); has {
				sb[0] = 'X'
			}
			if mb, has := v.MarkBytes(); has {
				mb[0] = 'Z'
			}
			return pcre.CalloutPass()
		},
	})
	if err != nil || !ok {
		t.Fatalf("first Find = (%v, %v), want (true, nil)", ok, err)
	}

	type callEvent struct {
		num          uint32
		str          string
		mark         string
		startMatch   int
		startChanged bool
		backtracked  bool
	}
	var events []callEvent
	var snaps []pcre.CalloutSnapshot
	var retained pcre.CalloutView

	// Subject "xab": attempt at 0 pushes btFrameMark for (*MARK:orig), runs (?C'payload')
	// with StartMatchChanged=true, then fails on 'a' and unwinds through (*MARK:orig)
	// (setting BacktrackOccurred=true, matching PCRE2 OP_MARK RMATCH); bump-along to 1
	// runs (?C'payload') with StartMatchChanged=true, BacktrackOccurred=true, and (?C1)
	// with both cleared to false.
	m, ok, err := pat.Find(ctx, epol, "xab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			retained = v
			mark, _ := v.Mark()
			cStr, _ := v.CalloutString()
			events = append(events, callEvent{
				num:          v.CalloutNumber(),
				str:          cStr,
				mark:         mark,
				startMatch:   v.StartMatch(),
				startChanged: v.StartMatchChanged(),
				backtracked:  v.BacktrackOccurred(),
			})
			snaps = append(snaps, v.Snapshot())
			return pcre.CalloutPass()
		},
	})
	if err != nil || !ok {
		t.Fatalf("second Find = (%v, %v), want (true, nil)", ok, err)
	}
	if mark, has := m.Mark(); !has || mark != "orig" {
		t.Fatalf("Match.Mark() = (%q, %v), want (\"orig\", true)", mark, has)
	}
	if mb, has := m.MarkBytes(); !has || string(mb) != "orig" {
		t.Fatalf("Match.MarkBytes() = (%q, %v), want (\"orig\", true)", mb, has)
	}

	wantEvents := []callEvent{
		{num: 0, str: "payload", mark: "orig", startMatch: 0, startChanged: true, backtracked: false},
		{num: 0, str: "payload", mark: "orig", startMatch: 1, startChanged: true, backtracked: true},
		{num: 1, str: "", mark: "orig", startMatch: 1, startChanged: false, backtracked: false},
	}
	if len(events) != len(wantEvents) {
		t.Fatalf("callout events = %+v, want %+v", events, wantEvents)
	}
	for i := range wantEvents {
		if events[i] != wantEvents[i] {
			t.Fatalf("event[%d] = %+v, want %+v", i, events[i], wantEvents[i])
		}
		if snaps[i].StartMatchChanged() != wantEvents[i].startChanged {
			t.Fatalf("snaps[%d].StartMatchChanged() = %v, want %v", i, snaps[i].StartMatchChanged(), wantEvents[i].startChanged)
		}
	}

	// Top-level mismatch before bump-along executes RRETURN(MATCH_NOMATCH) from the outermost
	// group frame in PCRE2, setting PCRE2_CALLOUT_BACKTRACK on the next callout.
	patFlat, err := pcre.Compile(ctx, cpol, `(?C1)a(?C2)b`, pcre.CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(patFlat) failed: %v", err)
	}
	var flatEvents []callEvent
	if _, ok, err := patFlat.Find(ctx, epol, "xab", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			flatEvents = append(flatEvents, callEvent{
				num:          v.CalloutNumber(),
				startMatch:   v.StartMatch(),
				startChanged: v.StartMatchChanged(),
				backtracked:  v.BacktrackOccurred(),
			})
			return pcre.CalloutPass()
		},
	}); err != nil || !ok {
		t.Fatalf("patFlat.Find = (%v, %v), want (true, nil)", ok, err)
	}
	wantFlat := []callEvent{
		{num: 1, startMatch: 0, startChanged: true, backtracked: false},
		{num: 1, startMatch: 1, startChanged: true, backtracked: true},
		{num: 2, startMatch: 1, startChanged: false, backtracked: false},
	}
	if !slices.Equal(flatEvents, wantFlat) {
		t.Fatalf("flatEvents = %+v, want %+v", flatEvents, wantFlat)
	}

	// Additional PCRE2 RRETURN / non-RRETURN callout backtrack cases and activeMark persistence.
	btCases := []struct {
		name     string
		pat      string
		cfg      pcre.CompileConfig
		subj     string
		wantBT   []bool
		wantMark []string
	}{
		{name: "neg-lookahead", pat: `(?!a)(?C1)b`, subj: "b", wantBT: []bool{true}},
		{name: "cond-assert-true", pat: `(?(?=a)(?C1)a|b)`, subj: "a", wantBT: []bool{true}},
		{name: "cond-assert-false", pat: `(?(?=x)a|(?C1)b)`, subj: "b", wantBT: []bool{true}},
		{name: "pos-lookahead-normal", pat: `(?=a)(?C1)a`, subj: "a", wantBT: []bool{false}},
		{name: "pos-lookahead-accept", pat: `(?=a(*ACCEPT))(?C1)a`, subj: "a", wantBT: []bool{true}},
		{name: "napla-accept", pat: `(*napla:a(*ACCEPT))(?C1)a`, subj: "a", wantBT: []bool{true}},
		{name: "subroutine-accept", pat: `(?1)(?C1)(?(DEFINE)(a(*ACCEPT)))`, subj: "a", wantBT: []bool{false}},
		{name: "ketrpos-group-min0", pat: `(?:a(?C1))*+(?C2)b`, subj: "aab", wantBT: []bool{false, true, true}},
		{name: "ketrpos-body", pat: `(?:a(?C1))++(?C2)b`, subj: "aab", wantBT: []bool{false, true, true}},
		{name: "ketrpos-group-min2", pat: `(?:a(?C1)){2,}+(?C2)b`, subj: "aaab", wantBT: []bool{false, false, true, true}},
		{name: "ketrpos-subroutine-min1", pat: `(?(DEFINE)(a(?C1)))(?1)++(?C2)b`, subj: "aab", wantBT: []bool{false, true, true}},
		{name: "ketrpos-subroutine-min2-exact", pat: `(?(DEFINE)(a(?C1)))(?1){2,}+(?C2)b`, subj: "aab", wantBT: []bool{false, false, true}},
		{name: "ketrpos-subroutine-min2-extra", pat: `(?(DEFINE)(a(?C1)))(?1){2,}+(?C2)b`, subj: "aaaab", wantBT: []bool{false, false, false, true, true}},
		{name: "ketrpos-subroutine-min2-empty", pat: `(?(DEFINE)(|a))(?1){2,}+(?C1)b`, subj: "b", wantBT: []bool{true}},
		{name: "greedy-subroutine-min2-empty-callouts", pat: `(?(DEFINE)((?C1)(|a)))(?1){2,}b`, subj: "b", wantBT: []bool{false, false, false}},
		{name: "utf-atom-greedy", pat: `\w+(?C1)!`, cfg: pcre.CompileConfig{UTF: true}, subj: "ab!", wantBT: []bool{false}},
		{name: "utf-atom-greedy-bt", pat: `\w+(?C1)b`, cfg: pcre.CompileConfig{UTF: true}, subj: "ab", wantBT: []bool{false, true}},
		{name: "utf-atom-possessive", pat: `\w++(?C1)!`, cfg: pcre.CompileConfig{UTF: true}, subj: "ab!", wantBT: []bool{false}},
		{
			name:     "nomatch-mark-across-bumpalong",
			pat:      `(?:a(*MARK:M)x|(?C1)b)`,
			cfg:      pcre.CompileConfig{NoStartOptimize: true},
			subj:     "ab",
			wantBT:   []bool{true, true},
			wantMark: []string{"M", "M"},
		},
	}
	for _, tc := range btCases {
		cp, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("%s: Compile(%q) failed: %v", tc.name, tc.pat, err)
		}
		var gotBT []bool
		var gotMarks []string
		resMatch, ok, err := cp.Find(ctx, epol, tc.subj, pcre.MatchConfig{
			Callout: func(v pcre.CalloutView) pcre.CalloutAction {
				gotBT = append(gotBT, v.BacktrackOccurred())
				mk, _ := v.Mark()
				gotMarks = append(gotMarks, mk)
				return pcre.CalloutPass()
			},
		})
		if err != nil || !ok {
			t.Fatalf("%s: Find(%q) = (%v, %v), want (true, nil)", tc.name, tc.subj, ok, err)
		}
		if !slices.Equal(gotBT, tc.wantBT) {
			t.Fatalf("%s: BacktrackOccurred = %v, want %v", tc.name, gotBT, tc.wantBT)
		}
		if tc.wantMark != nil {
			if !slices.Equal(gotMarks, tc.wantMark) {
				t.Fatalf("%s: callout Mark = %v, want %v", tc.name, gotMarks, tc.wantMark)
			}
			if _, hasFinal := resMatch.Mark(); hasFinal {
				t.Fatalf("%s: winning unmarked branch should leave Match.Mark() unset", tc.name)
			}
		}
	}

	// Accessing StartMatchChanged on retained CalloutView must panic.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected retained CalloutView.StartMatchChanged() to panic")
			}
		}()
		_ = retained.StartMatchChanged()
	}()

	// Backtrack before bump-along preserves BacktrackOccurred across bump-along until next callout,
	// matching PCRE2 cb.callout_flags.
	patBT, err := pcre.Compile(ctx, cpol, `(?:(?C1)a|b)c`, pcre.CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(patBT) failed: %v", err)
	}
	var btChanged, btOccurred []bool
	_, ok, err = patBT.Find(ctx, epol, "bxac", pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			btChanged = append(btChanged, v.StartMatchChanged())
			btOccurred = append(btOccurred, v.BacktrackOccurred())
			return pcre.CalloutPass()
		},
	})
	if err != nil || !ok {
		t.Fatalf("patBT.Find = (%v, %v), want (true, nil)", ok, err)
	}
	// Attempt 0 ('b'): (?C1) sees startChanged=true, backtracked=false; 'a' fails -> backtracks to 'b', then 'c' fails.
	// Attempt 1 ('x'): (?C1) sees startChanged=true, backtracked=true (from attempt 0's backtrack); fails, backtracks to 'b', fails.
	// Attempt 2 ('a'): (?C1) sees startChanged=true, backtracked=true; matches "ac".
	if !slices.Equal(btChanged, []bool{true, true, true}) {
		t.Fatalf("btChanged = %v, want [true true true]", btChanged)
	}
	if !slices.Equal(btOccurred, []bool{false, true, true}) {
		t.Fatalf("btOccurred = %v, want [false true true]", btOccurred)
	}
}

func TestIteratorCloseDetachesVMAndBytesIterators(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `\d+`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// Explicit Close after first match detaches vm while preserving Match() and Err().
	it := pat.FindIter(ctx, epol, "12 34 56", pcre.MatchConfig{})
	if !it.HasLiveVMForTest() {
		t.Fatal("expected live VM before Close")
	}
	if !it.Next() {
		t.Fatal("expected first match")
	}
	firstSpan := it.Match().Span()
	it.Close()
	if it.HasLiveVMForTest() {
		t.Fatal("expected Iterator.Close() to clear it.vm")
	}
	if it.Match().Span() != firstSpan {
		t.Fatalf("Match() after Close = %+v, want %+v", it.Match().Span(), firstSpan)
	}
	if it.Next() {
		t.Fatal("Next() after Close returned true")
	}

	// BytesIterator full traversal and explicit Close.
	bi := pat.FindIterBytes(ctx, epol, []byte("10 20 30"), pcre.MatchConfig{})
	if !bi.HasLiveVMForTest() {
		t.Fatal("expected live VM in BytesIterator")
	}
	var spans []pcre.Span
	for bi.Next() {
		spans = append(spans, bi.Match().Span())
	}
	if err := bi.Err(); err != nil {
		t.Fatalf("BytesIterator.Err() = %v", err)
	}
	if bi.HasLiveVMForTest() {
		t.Fatal("expected exhausted BytesIterator to clear it.vm")
	}
	bi.Close()
	if len(spans) != 3 {
		t.Fatalf("BytesIterator spans = %+v, want 3 matches", spans)
	}

	// Nil and zero-value Iterator safety.
	var nilIt *pcre.Iterator
	if nilIt.Next() || nilIt.Err() != nil || nilIt.Match().Span().IsSet() {
		t.Fatal("nil Iterator methods should be safe no-ops")
	}
	nilIt.Close()
	var zeroIt pcre.Iterator
	if zeroIt.Next() || zeroIt.Err() != nil || zeroIt.Match().Span().IsSet() {
		t.Fatal("zero-value Iterator methods should be safe no-ops")
	}
	zeroIt.Close()

	// AllBytes normal traversal, early break, and error reporting.
	var allSpans []pcre.Span
	for m, iterErr := range pat.AllBytes(ctx, epol, []byte("7 8 9"), pcre.MatchConfig{}) {
		if iterErr != nil {
			t.Fatalf("AllBytes unexpected error: %v", iterErr)
		}
		allSpans = append(allSpans, m.Span())
	}
	if len(allSpans) != 3 {
		t.Fatalf("AllBytes spans = %+v, want 3", allSpans)
	}

	count := 0
	for range pat.AllBytes(ctx, epol, []byte("7 8 9"), pcre.MatchConfig{}) {
		count++
		break
	}
	if count != 1 {
		t.Fatalf("AllBytes early break count = %d, want 1", count)
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	var gotCancelErr error
	for _, iterErr := range pat.AllBytes(cctx, epol, []byte("7 8"), pcre.MatchConfig{}) {
		gotCancelErr = iterErr
	}
	if !errors.Is(gotCancelErr, context.Canceled) {
		t.Fatalf("AllBytes canceled error = %v, want context.Canceled", gotCancelErr)
	}

	// Reentrant Close() and Next() inside CalloutHandler during Iterator.Next() must not panic or race.
	patCallout, err := pcre.Compile(ctx, cpol, `\d+(?C1)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patCallout) failed: %v", err)
	}
	var reentrantIt *pcre.Iterator
	callCount := 0
	reentrantIt = patCallout.FindIter(ctx, epol, "12 34", pcre.MatchConfig{
		Callout: func(pcre.CalloutView) pcre.CalloutAction {
			callCount++
			if callCount == 2 {
				if reentrantIt.Next() {
					t.Error("reentrant Iterator.Next() inside CalloutHandler must return false")
				}
				reentrantIt.Close()
			}
			return pcre.CalloutPass()
		},
	})
	if !reentrantIt.Next() {
		t.Fatal("expected first match before reentrant Close")
	}
	firstReentrantSpan := reentrantIt.Match().Span()
	if reentrantIt.Next() {
		t.Fatal("Next() must return false when CalloutHandler closed iterator")
	}
	if reentrantIt.HasLiveVMForTest() {
		t.Fatal("expected VM to be released when Next() returns after reentrant Close()")
	}
	if reentrantIt.Match().Span() != firstReentrantSpan {
		t.Fatalf("Match() after reentrant Close = %+v, want %+v", reentrantIt.Match().Span(), firstReentrantSpan)
	}
}

func TestQuoteMetaCarriageReturnUnderEscapedCrIsLf(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	raw := "a\rb\nc\x00d"
	qStr := pcre.QuoteMeta(raw)
	qBytes := pcre.QuoteMetaBytes([]byte(raw))
	if qStr != string(qBytes) {
		t.Fatalf("QuoteMeta(%q) = %q != QuoteMetaBytes = %q", raw, qStr, qBytes)
	}
	if strings.Contains(qStr, `\r`) {
		t.Fatalf("QuoteMeta(%q) = %q, must not emit \\r (reinterpreted by ExtraEscapedCrIsLf)", raw, qStr)
	}

	for _, xcfg := range []pcre.CompileConfig{
		{},
		{EscapedCrIsLf: true},
		{ExtraAltBsUX: true},
	} {
		for _, ocfg := range []pcre.CompileConfig{
			{},
			{Extended: true},
			{ExtendedMore: true},
			{AltBsUX: true},
		} {
			if ocfg.AltBsUX && xcfg.ExtraAltBsUX {
				continue
			}
			cfg := ocfg
			cfg.EscapedCrIsLf = xcfg.EscapedCrIsLf
			cfg.ExtraAltBsUX = xcfg.ExtraAltBsUX
			pat, err := pcre.Compile(ctx, cpol, "^"+qStr+"$", cfg)
			if err != nil {
				t.Fatalf("Compile(QuoteMeta, cfg=%+v) failed: %v", cfg, err)
			}
			if ok, err := pat.Matches(ctx, epol, raw, pcre.MatchConfig{}); err != nil || !ok {
				t.Fatalf("Matches(raw, cfg=%+v) = (%v, %v), want (true, nil)", cfg, ok, err)
			}
			// Must NOT match LF in place of CR under EscapedCrIsLf.
			wrong := "a\nb\nc\x00d"
			if ok, err := pat.Matches(ctx, epol, wrong, pcre.MatchConfig{}); err != nil || ok {
				t.Fatalf("Matches(wrong LF, cfg=%+v) = (%v, %v), want (false, nil)", cfg, ok, err)
			}
		}
	}

	// Non-ASCII Pattern_White_Space under UTF+Extended and UTF+ExtendedMore,
	// and 8-bit 0x85 / custom-table Space under Extended / ExtendedMore.
	utfRaw := "a\u0085b\u200ec\u200fd\u2028e\u2029f\x01\x7fg"
	qUTF := pcre.QuoteMeta(utfRaw)
	for _, cfg := range []pcre.CompileConfig{
		{UTF: true},
		{UTF: true, Extended: true},
		{UTF: true, ExtendedMore: true},
	} {
		patUTF, err := pcre.Compile(ctx, cpol, "^"+qUTF+"$", cfg)
		if err != nil {
			t.Fatalf("Compile(QuoteMeta UTF, cfg=%+v) failed: %v", cfg, err)
		}
		if ok, err := patUTF.Matches(ctx, epol, utfRaw, pcre.MatchConfig{}); err != nil || !ok {
			t.Fatalf("Matches(QuoteMeta UTF, cfg=%+v) = (%v, %v), want (true, nil)", cfg, ok, err)
		}
		if ok, err := patUTF.Matches(ctx, epol, "abcdef\x01\x7fg", pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("Matches(stripped Pattern_White_Space, cfg=%+v) = (%v, %v), want (false, nil)", cfg, ok, err)
		}
	}

	spec := pcre.DefaultTableSpec()
	spec.Props[0x01].Space = true
	spec.Props[0xA0].Space = true
	customSpaceTabs, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}
	raw8 := []byte{'a', 0x01, 'b', 0x85, 'c', 0xA0, ';', 'd'}
	q8 := pcre.QuoteMetaBytes(raw8)
	for _, cfg := range []pcre.CompileConfig{
		{Tables: customSpaceTabs},
		{Extended: true, Tables: customSpaceTabs},
		{ExtendedMore: true, Tables: customSpaceTabs},
	} {
		pat8, err := pcre.CompileBytes(ctx, cpol, append(append([]byte("^"), q8...), '$'), cfg)
		if err != nil {
			t.Fatalf("CompileBytes(QuoteMetaBytes 8-bit, cfg=%+v) failed: %v", cfg, err)
		}
		if ok, err := pat8.MatchesBytes(ctx, epol, raw8, pcre.MatchConfig{}); err != nil || !ok {
			t.Fatalf("MatchesBytes(QuoteMetaBytes 8-bit, cfg=%+v) = (%v, %v), want (true, nil)", cfg, ok, err)
		}
	}
}

func TestSplitLimitOneEmptySubjectAndDefaultExecDepth(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	patEmpty, err := pcre.Compile(ctx, cpol, ``, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(\"\") failed: %v", err)
	}
	for _, n := range []int{-1, 1, 2} {
		parts, err := patEmpty.Split(ctx, epol, "", n, pcre.MatchConfig{})
		if err != nil || parts == nil || len(parts) != 0 {
			t.Fatalf("Split(\"\", \"\", %d) = (%#v, %v), want ([], nil)", n, parts, err)
		}
		bparts, err := patEmpty.SplitBytes(ctx, epol, []byte(""), n, pcre.MatchConfig{})
		if err != nil || bparts == nil || len(bparts) != 0 {
			t.Fatalf("SplitBytes(\"\", \"\", %d) = (%#v, %v), want ([], nil)", n, bparts, err)
		}
	}

	// Non-empty subject with n == 1 returns the unsplit subject in 1 element.
	partsNonEmpty, err := patEmpty.Split(ctx, epol, "abc", 1, pcre.MatchConfig{})
	if err != nil || !slices.Equal(partsNonEmpty, []string{"abc"}) {
		t.Fatalf("Split(\"abc\", \"\", 1) = (%#v, %v), want [\"abc\"]", partsNonEmpty, err)
	}

	// Empty subject with non-matching separator and n == 1 returns [""].
	patNonMatch, err := pcre.Compile(ctx, cpol, `a`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(\"a\") failed: %v", err)
	}
	partsNoSep, err := patNonMatch.Split(ctx, epol, "", 1, pcre.MatchConfig{})
	if err != nil || !slices.Equal(partsNoSep, []string{""}) {
		t.Fatalf("Split(\"\", \"a\", 1) = (%#v, %v), want [\"\"]", partsNoSep, err)
	}

	// DefaultExecPolicy allows moderate backtracking depth (300 frames < DefaultMaxExecDepth=10,000).
	if pcre.DefaultMaxExecDepth != 10_000 {
		t.Fatalf("DefaultMaxExecDepth = %d, want 10000", pcre.DefaultMaxExecDepth)
	}
	patDepth, err := pcre.Compile(ctx, cpol, `^(a|b)*c$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(^(a|b)*c$) failed: %v", err)
	}
	subj300 := strings.Repeat("a", 300) + "c"
	if ok, err := patDepth.Matches(ctx, epol, subj300, pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches(300-char subject under DefaultExecPolicy) = (%v, %v), want (true, nil)", ok, err)
	}
}

func TestSubstituteFuncBytesMetadataConfigErrorAndAltVerbNames(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// SubstituteFuncBytes coverage (global, literal callback output, SubstituteCallout, error abort).
	patSub, err := pcre.Compile(ctx, cpol, `(\w+)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(\\w+) failed: %v", err)
	}
	var subCallouts int
	outBytes, count, err := patSub.SubstituteFuncBytes(ctx, epol, []byte("hi there"), pcre.SubstituteFuncConfig{
		Global: true,
		SubstituteCallout: func(b pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			subCallouts = b.SubsCount()
			return pcre.SubstituteCalloutAccept
		},
	}, func(m pcre.Match) ([]byte, error) {
		g, _ := m.GroupBytes([]byte("hi there"), 1)
		return append([]byte("$["), append(g, ']')...), nil
	})
	if err != nil || count != 2 || string(outBytes) != "$[hi] $[there]" || subCallouts != 2 {
		t.Fatalf("SubstituteFuncBytes = (%q, %d, %v, callouts=%d)", outBytes, count, err, subCallouts)
	}
	sentinelErr := errors.New("callback boom")
	if outErr, cntErr, err := patSub.SubstituteFuncBytes(ctx, epol, []byte("hi"), pcre.SubstituteFuncConfig{}, func(pcre.Match) ([]byte, error) {
		return nil, sentinelErr
	}); !errors.Is(err, sentinelErr) || outErr != nil || cntErr != 0 {
		t.Fatalf("SubstituteFuncBytes error = (%q, %d, %v), want (nil, 0, sentinelErr)", outErr, cntErr, err)
	}
	if _, _, err := patSub.SubstituteFuncBytes(ctx, epol, []byte("hi"), pcre.SubstituteFuncConfig{}, nil); !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("SubstituteFuncBytes(nil fn) = %v, want ErrInvalidConfig", err)
	}

	// Pattern metadata accessors: EffectiveOptions, Tables.
	customTabs := pcre.DefaultTables()
	patMeta, err := pcre.Compile(ctx, cpol, `(*UTF)(*UCP)abc`, pcre.CompileConfig{
		Caseless: true,
		ASCIIBSD: true,
		Tables:   customTabs,
	})
	if err != nil {
		t.Fatalf("Compile(patMeta) failed: %v", err)
	}
	wantEff := pcre.EffectiveOptions{
		UTF:      true,
		UCP:      true,
		Caseless: true,
		ASCIIBSD: true,
		Newline:  pcre.NewlineLF,
		BSR:      pcre.BSRUnicode,
	}
	if got := patMeta.EffectiveOptions(); got != wantEff {
		t.Fatalf("EffectiveOptions() = %+v, want %+v", got, wantEff)
	}
	if patMeta.Tables() != customTabs {
		t.Fatal("Pattern.Tables() did not return configured *Tables")
	}
	var nilPat *pcre.Pattern
	if nilPat.EffectiveOptions() != (pcre.EffectiveOptions{Newline: pcre.NewlineLF, BSR: pcre.BSRUnicode}) || nilPat.Tables() != pcre.DefaultTables() {
		t.Fatal("nil *Pattern metadata accessors must return documented defaults")
	}

	// ConfigError.Error() formats non-zero Byte on non-table ConfigErrors (e.g., invalid GlobSeparator).
	_, convErr := pcre.ConvertPattern("*.go", pcre.ConvertConfig{
		Mode:          pcre.ConvertModeGlob,
		GlobSeparator: ':',
	})
	var cfgErr *pcre.ConfigError
	if !errors.As(convErr, &cfgErr) || !strings.Contains(cfgErr.Error(), "0x3a") {
		t.Fatalf("ConvertPattern invalid GlobSeparator error = %v, want ConfigError mentioning byte 0x3a", convErr)
	}

	// AltVerbNames escape sequences in (*MARK:...).
	verbCases := []struct {
		pat      string
		cfg      pcre.CompileConfig
		wantMark string
	}{
		{`(*MARK:\a\e\f\n\r\t\cA\x42\o{103}\077)a`, pcre.CompileConfig{AltVerbNames: true}, "\a\x1b\f\n\r\t\x01BC?"},
		{`(*MARK:\r)a`, pcre.CompileConfig{AltVerbNames: true, EscapedCrIsLf: true}, "\n"},
		{`(*MARK:\N{U+0044}\é)a`, pcre.CompileConfig{AltVerbNames: true, UTF: true}, "Dé"},
		{`(*MARK:\u0045\U)a`, pcre.CompileConfig{AltVerbNames: true, AltBsUX: true}, "EU"},
		{`(*MARK:\u{46})a`, pcre.CompileConfig{AltVerbNames: true, ExtraAltBsUX: true}, "F"},
	}
	for _, vc := range verbCases {
		vp, err := pcre.Compile(ctx, cpol, vc.pat, vc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", vc.pat, err)
		}
		m, ok, err := vp.Find(ctx, epol, "a", pcre.MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find(%q) = (%v, %v)", vc.pat, ok, err)
		}
		if gotMark, has := m.Mark(); !has || gotMark != vc.wantMark {
			t.Fatalf("Mark(%q) = (%q, %v), want (%q, true)", vc.pat, gotMark, has, vc.wantMark)
		}
	}
	for _, badVerb := range []struct {
		pat  string
		code pcre.CompileErrorCode
	}{
		{`(*MARK:\d)a`, pcre.CompileErrEscapeInvalidInVerb},
		{`(*MARK:\g{1})(a)`, pcre.CompileErrEscapeInvalidInVerb},
		{`(*MARK:\N)a`, pcre.CompileErrEscapeInvalidInVerb},
		{`(*MARK:\L)a`, pcre.CompileErrUnsupportedEscapeSequence},
	} {
		_, err := pcre.Compile(ctx, cpol, badVerb.pat, pcre.CompileConfig{AltVerbNames: true})
		var ce *pcre.CompileError
		if !errors.As(err, &ce) || ce.Code != badVerb.code {
			t.Fatalf("Compile(%q, OptAltVerbNames) = %v, want code %d", badVerb.pat, err, badVerb.code)
		}
	}

	// ConvertUTF glob conversion with multi-byte UTF-8 characters (2-, 3-, and 4-byte runes).
	globConv, err := pcre.ConvertPattern("?/[α-ω]/€/\U0001F600", pcre.ConvertConfig{
		Mode: pcre.ConvertModeGlob,
		UTF:  true,
	})
	if err != nil {
		t.Fatalf("ConvertPattern(ConvertUTF) failed: %v", err)
	}
	globPat, err := pcre.Compile(ctx, cpol, globConv, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(globConv=%q) failed: %v", globConv, err)
	}
	if ok, err := globPat.Matches(ctx, epol, "λ/β/€/\U0001F600", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("globPat.Matches multi-byte UTF-8 = (%v, %v), want (true, nil)", ok, err)
	}
	// Truncated UTF-8 lead byte with ConvertUTF | ConvertNoUTFCheck must not panic in convertUTF8CharLen.
	if _, err := pcre.ConvertPatternBytes([]byte{0xF0, 0x9F}, pcre.ConvertConfig{
		Mode:       pcre.ConvertModeGlob,
		UTF:        true,
		NoUTFCheck: true,
	}); err != nil {
		t.Fatalf("ConvertPatternBytes(ConvertUTF|ConvertNoUTFCheck, truncated) failed: %v", err)
	}

	// README quick-start GroupByName + GroupString usage.
	patReadme, err := pcre.Compile(ctx, cpol, `(?<word>\w+)=(\d+)`, pcre.CompileConfig{
		UTF: true,
		UCP: true,
	})
	if err != nil {
		t.Fatalf("Compile(patReadme) failed: %v", err)
	}
	if mr, ok, err := patReadme.Find(ctx, epol, "key=42", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("patReadme.Find = (%v, %v), want (true, nil)", ok, err)
	} else {
		sp, has := mr.GroupByName("word")
		val, hasVal := mr.GroupString("key=42", 2)
		if !has || "key=42"[sp.Start:sp.End] != "key" || !hasVal || val != "42" {
			t.Fatalf("README snippet mismatch: word=(%+v,%v), val=(%q,%v)", sp, has, val, hasVal)
		}
	}
}

func TestScratchAndResultStructSizeConstants(t *testing.T) {
	for _, entry := range pcre.ScratchAndResultStructSizesForTest() {
		if entry.Const != entry.Actual {
			t.Errorf("%s size constant = %d, reflect.TypeFor[%s]().Size() = %d", entry.Name, entry.Const, entry.Name, entry.Actual)
		}
	}
}

func TestSubstituteUnifiedBudgetAndPhaseReporting(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	patSimple, err := pcre.Compile(ctx, cpol, `a`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(a) failed: %v", err)
	}

	assertSubLimitErr := func(t *testing.T, label string, err error, wantKind pcre.LimitKind) {
		t.Helper()
		var le *pcre.LimitError
		if !errors.As(err, &le) {
			t.Fatalf("%s: got err=%v, want *pcre.LimitError", label, err)
		}
		if le.Phase != pcre.PhaseSubstitute {
			t.Fatalf("%s: LimitError.Phase = %v, want PhaseSubstitute", label, le.Phase)
		}
		if le.Kind != wantKind {
			t.Fatalf("%s: LimitError.Kind = %v, want %v", label, le.Kind, wantKind)
		}
	}

	// Zero-budget policies report PhaseSubstitute across Substitute, SubstituteBytes, SubstituteFunc, and Expand.
	zeroWork, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](0),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	_, _, err = patSimple.Substitute(ctx, zeroWork, "a", "b", pcre.SubstituteConfig{})
	assertSubLimitErr(t, "Substitute(zeroWork)", err, pcre.LimitWork)
	_, _, err = patSimple.SubstituteBytes(ctx, zeroWork, []byte("a"), []byte("b"), pcre.SubstituteConfig{})
	assertSubLimitErr(t, "SubstituteBytes(zeroWork)", err, pcre.LimitWork)
	_, _, err = patSimple.SubstituteFunc(ctx, zeroWork, "a", pcre.SubstituteFuncConfig{}, func(m pcre.Match) (string, error) {
		return "b", nil
	})
	assertSubLimitErr(t, "SubstituteFunc(zeroWork)", err, pcre.LimitWork)

	m0, ok, err := patSimple.Find(ctx, pcre.DefaultExecPolicy(), "a", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(a) failed: ok=%v err=%v", ok, err)
	}
	_, err = patSimple.Expand(ctx, zeroWork, "a", m0, "b", pcre.ExpandConfig{})
	assertSubLimitErr(t, "Expand(zeroWork)", err, pcre.LimitWork)
	patByte, err := pcre.Compile(ctx, cpol, `a`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a byte-mode) failed: %v", err)
	}
	mByte, ok, err := patByte.Find(ctx, pcre.DefaultExecPolicy(), "a", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(a byte-mode) failed: ok=%v err=%v", ok, err)
	}
	zeroDepth, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.BoundedLimit[uint64](0),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	zeroMem, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](0),
	})
	_, err = patByte.Expand(ctx, zeroWork, "a", mByte, "", pcre.ExpandConfig{Literal: true})
	assertSubLimitErr(t, "Expand(byte-mode empty zeroWork)", err, pcre.LimitWork)
	_, err = patByte.Expand(ctx, zeroDepth, "a", mByte, "", pcre.ExpandConfig{Literal: true})
	assertSubLimitErr(t, "Expand(byte-mode empty zeroDepth)", err, pcre.LimitDepth)
	_, err = patByte.Expand(ctx, zeroMem, "a", mByte, "", pcre.ExpandConfig{Literal: true})
	assertSubLimitErr(t, "Expand(byte-mode empty zeroMem)", err, pcre.LimitMemory)

	// Subject and replacement UTF-8 validation exhaustion report PhaseSubstitute.
	tinyWork, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](3),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	longASCII := strings.Repeat("x", 1024)
	_, _, err = patSimple.Substitute(ctx, tinyWork, longASCII, "b", pcre.SubstituteConfig{})
	assertSubLimitErr(t, "Substitute(subject UTF-8 validation)", err, pcre.LimitWork)
	_, _, err = patSimple.Substitute(ctx, tinyWork, "a", longASCII, pcre.SubstituteConfig{})
	assertSubLimitErr(t, "Substitute(replacement UTF-8 validation)", err, pcre.LimitWork)
	_, err = patSimple.Expand(ctx, tinyWork, "a", m0, longASCII, pcre.ExpandConfig{})
	assertSubLimitErr(t, "Expand(replacement UTF-8 validation)", err, pcre.LimitWork)

	// VM backtracking exhaustion inside Substitute reports PhaseSubstitute.
	patBT, err := pcre.Compile(ctx, cpol, `(a+)+b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patBT) failed: %v", err)
	}
	btWork, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](40),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	_, _, err = patBT.Substitute(ctx, btWork, strings.Repeat("a", 16)+"cb", "x", pcre.SubstituteConfig{})
	assertSubLimitErr(t, "Substitute(VM backtracking)", err, pcre.LimitWork)

	// Unified work counter: template expansion work + trailing global VM search share one MaxWork budget.
	patNoStudy, err := pcre.Compile(ctx, cpol, `a`, pcre.CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(a, OptNoStartOptimize) failed: %v", err)
	}
	tailBs := strings.Repeat("b", 220)
	sharedSubj := "a" + tailBs
	longRepl := strings.Repeat("$0", 120)
	sharedWorkPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](500),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	// Both the trailing search alone and the single-match template expansion alone fit within 500 steps.
	if matched, err := patNoStudy.Matches(ctx, sharedWorkPol, tailBs, pcre.MatchConfig{}); err != nil || matched {
		t.Fatalf("standalone tail search under sharedWorkPol = (%v, %v), want (false, nil)", matched, err)
	}
	if out, cnt, err := patNoStudy.Substitute(ctx, sharedWorkPol, sharedSubj, longRepl, pcre.SubstituteConfig{}); err != nil || cnt != 1 || len(out) == 0 {
		t.Fatalf("non-global Substitute under sharedWorkPol = (cnt=%d, err=%v), want 1 replacement", cnt, err)
	}
	// Global replacement must fail during the subsequent search because writer + VM share one MaxWork budget.
	_, _, err = patNoStudy.Substitute(ctx, sharedWorkPol, sharedSubj, longRepl, pcre.SubstituteConfig{
		Global: true,
	})
	assertSubLimitErr(t, "SubstituteGlobal(shared writer + VM work)", err, pcre.LimitWork)

	// Unified live memory budget: output buffer + borrowed SubstituteCalloutView (no eager output clone!) + SubstituteFunc output.
	tightMemPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](600),
	})
	// Both with and without SubstituteCallout, a 320-byte literal byte result fits within 600 bytes
	// because SubstituteCalloutView borrows the live output buffer without eager cloning.
	repl320 := strings.Repeat("r", 320)
	if got, cnt, err := patNoStudy.SubstituteBytes(ctx, tightMemPol, []byte("a"), []byte(repl320), pcre.SubstituteConfig{Literal: true}); err != nil || cnt != 1 || string(got) != repl320 {
		t.Fatalf("SubstituteBytes(320B without callout) = (len=%d, cnt=%d, err=%v), want success", len(got), cnt, err)
	}
	if got, cnt, err := patNoStudy.SubstituteBytes(ctx, tightMemPol, []byte("a"), []byte(repl320), pcre.SubstituteConfig{
		Literal: true,
		SubstituteCallout: func(b pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			if b.OutputSpan() != pcre.NewSpan(0, 320) {
				t.Errorf("b.OutputSpan() = %+v, want [0, 320)", b.OutputSpan())
			}
			return pcre.SubstituteCalloutAccept
		},
	}); err != nil || cnt != 1 || string(got) != repl320 {
		t.Fatalf("SubstituteBytes(320B with zero-alloc SubstituteCalloutView) = (len=%d, cnt=%d, err=%v), want success", len(got), cnt, err)
	}

	// SubstituteFunc charges accumulated callback output against MaxMemoryBytes.
	outStr, cnt, err := patNoStudy.SubstituteFunc(ctx, tightMemPol, "aa", pcre.SubstituteFuncConfig{
		Global: true,
	}, func(m pcre.Match) (string, error) {
		return strings.Repeat("z", 400), nil
	})
	assertSubLimitErr(t, "SubstituteFunc(callback output memory)", err, pcre.LimitMemory)
	if outStr != "" || cnt != 0 {
		t.Fatalf("SubstituteFunc on LimitMemory returned (%q, %d), want (\"\", 0)", outStr, cnt)
	}

	// After the VM search loop completes, scratch is released before copying trailing subject bytes.
	pat20Groups, err := pcre.Compile(ctx, cpol, strings.Repeat(`(a)`, 20), pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat20Groups) failed: %v", err)
	}
	mem800Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](800),
	})
	noMatchSubj400 := strings.Repeat("z", 400)
	if got, cnt, err := pat20Groups.Substitute(ctx, mem800Pol, noMatchSubj400, "x", pcre.SubstituteConfig{}); err != nil || cnt != 0 || got != noMatchSubj400 {
		t.Fatalf("Substitute(noMatchSubj400 after 20-group search release) = (len=%d, cnt=%d, err=%v), want (400, 0, nil)", len(got), cnt, err)
	}

	// Non-escaping template Substitute (literal or non-literal without SubstituteCallout)
	// and Split read live VM captures without allocating Match.groups, whereas
	// Substitute with SubstituteCallout and SubstituteFunc materialize Match.groups.
	pat40AltGroups, err := pcre.Compile(ctx, cpol, `a|`+strings.Repeat(`(b)`, 40), pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat40AltGroups) failed: %v", err)
	}
	loMem, hiMem := uint64(1), uint64(8192)
	for loMem < hiMem {
		mid := loMem + (hiMem-loMem)/2
		pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
			MaxWork:        pcre.UnlimitedLimit[uint64](),
			MaxDepth:       pcre.BoundedLimit[uint64](1),
			MaxMemoryBytes: pcre.BoundedLimit[uint64](mid),
		})
		if _, cnt, err := pat40AltGroups.Substitute(ctx, pol, "a", "$1", pcre.SubstituteConfig{
			Literal: true,
		}); err == nil && cnt == 1 {
			hiMem = mid
		} else {
			loMem = mid + 1
		}
	}
	spanOnlyPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.BoundedLimit[uint64](1),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](loMem + 64),
	})
	if got, cnt, err := pat40AltGroups.Substitute(ctx, spanOnlyPol, "a", "$1", pcre.SubstituteConfig{
		Literal: true,
	}); err != nil || cnt != 1 || got != "$1" {
		t.Fatalf("Substitute(SubstituteLiteral, 40 groups under spanOnlyPol) = (%q, %d, %v), want (\"$1\", 1, nil)", got, cnt, err)
	}
	if got, cnt, err := pat40AltGroups.Substitute(ctx, spanOnlyPol, "a", "[$0]", pcre.SubstituteConfig{}); err != nil || cnt != 1 || got != "[a]" {
		t.Fatalf("Substitute(non-literal template 40 groups under spanOnlyPol) = (%q, %d, %v), want (\"[a]\", 1, nil)", got, cnt, err)
	}
	_, _, err = pat40AltGroups.Substitute(ctx, spanOnlyPol, "a", "$1", pcre.SubstituteConfig{
		Literal: true,
		SubstituteCallout: func(scb pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			return pcre.SubstituteCalloutAccept
		},
	})
	assertSubLimitErr(t, "Substitute(SubstituteLiteral with SubstituteCallout 40 groups under spanOnlyPol)", err, pcre.LimitMemory)
	_, _, err = pat40AltGroups.SubstituteFunc(ctx, spanOnlyPol, "a", pcre.SubstituteFuncConfig{}, func(m pcre.Match) (string, error) {
		return "x", nil
	})
	assertSubLimitErr(t, "SubstituteFunc(40 groups under spanOnlyPol)", err, pcre.LimitMemory)
	var calloutG0 pcre.Span
	if got, cnt, err := pat40AltGroups.Substitute(ctx, pcre.DefaultExecPolicy(), "a", "$1", pcre.SubstituteConfig{
		Literal: true,
		SubstituteCallout: func(scb pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			calloutG0, _ = scb.Match().Group(0)
			return pcre.SubstituteCalloutAccept
		},
	}); err != nil || cnt != 1 || got != "$1" || calloutG0 != pcre.NewSpan(0, 1) {
		t.Fatalf("Substitute(SubstituteLiteral with SubstituteCallout) = (%q, %d, g0=%+v, err=%v), want (\"$1\", 1, [0,1], nil)",
			got, cnt, calloutG0, err)
	}
	if fields, err := pat40AltGroups.Split(ctx, spanOnlyPol, "xay", -1, pcre.MatchConfig{}); err != nil || !slices.Equal(fields, []string{"x", "y"}) {
		t.Fatalf("Split(40-group separator under spanOnlyPol) = (%v, %v), want [\"x\", \"y\"]", fields, err)
	}
}

func TestSubstituteSurrogateCodePointEncoding(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `(.+)`, pcre.CompileConfig{
		UTF:                   true,
		AllowSurrogateEscapes: true,
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// \x{D800} in SubstituteExtended with ExtraAllowSurrogateEscapes must emit ED A0 80, not U+FFFD (EF BF BD).
	wantSurr := []byte{0xED, 0xA0, 0x80}
	got, cnt, err := pat.SubstituteBytes(ctx, epol, []byte("abc"), []byte(`\x{d800}`), pcre.SubstituteConfig{
		Extended: true,
	})
	if err != nil || cnt != 1 || !bytes.Equal(got, wantSurr) {
		t.Fatalf("SubstituteBytes(\\x{d800}) = (%x, %d, %v), want (%x, 1, nil)", got, cnt, err, wantSurr)
	}

	// Case-folding transformation (\U$1\E) over subject containing ASCII + surrogate bytes (with MatchNoUTFCheck)
	// must upper-case ASCII and preserve the surrogate 3-byte sequence intact rather than replacing with U+FFFD.
	subjWithSurr := []byte{'a', 'b', 0xED, 0xA0, 0x80, 'c'}
	wantUpper := []byte{'A', 'B', 0xED, 0xA0, 0x80, 'C'}
	gotUpper, cnt, err := pat.SubstituteBytes(ctx, epol, subjWithSurr, []byte(`\U$1\E`), pcre.SubstituteConfig{
		Extended:   true,
		NoUTFCheck: true,
	})
	if err != nil || cnt != 1 || !bytes.Equal(gotUpper, wantUpper) {
		t.Fatalf("SubstituteBytes(\\U$1\\E on surrogate) = (%x, %d, %v), want (%x, 1, nil)", gotUpper, cnt, err, wantUpper)
	}

	// ExpandBytes with \u\x{dfff} also preserves surrogate encoding.
	m, ok, err := pat.FindBytes(ctx, epol, []byte("x"), pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("FindBytes failed: ok=%v err=%v", ok, err)
	}
	gotExp, err := pat.ExpandBytes(ctx, epol, []byte("x"), m, []byte(`\U\x{dfff}\E`), pcre.ExpandConfig{
		Extended: true,
	})
	wantDFFF := []byte{0xED, 0xBF, 0xBF}
	if err != nil || !bytes.Equal(gotExp, wantDFFF) {
		t.Fatalf("ExpandBytes(\\U\\x{dfff}\\E) = (%x, %v), want (%x, nil)", gotExp, err, wantDFFF)
	}
}

type countdownCancelContext struct {
	context.Context
	remaining int
}

func (c *countdownCancelContext) Err() error {
	if c.remaining > 0 {
		c.remaining--
		return nil
	}
	return context.Canceled
}

func TestBoundedScannersWorkAndCancellation(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	tightWork, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](10),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy failed: %v", err)
	}

	patOptCap, err := pcre.Compile(ctx, cpol, `a(b)?`, pcre.CompileConfig{
		UTF:        true,
		NoUTFCheck: true,
	})
	if err != nil {
		t.Fatalf("Compile(a(b)?) failed: %v", err)
	}
	mUnset, ok, err := patOptCap.Find(ctx, epol, "a", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(a) failed: ok=%v err=%v", ok, err)
	}
	mSet, ok, err := patOptCap.Find(ctx, epol, "ab", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(ab) failed: ok=%v err=%v", ok, err)
	}

	// 1. Replacement template scanners under tight MaxWork:
	// - findTextEnd skipping unset ${1:+...}
	// - parseBracedHexSubst / checkEscapeSubst on \x{000...41}
	// - readNameSubst on ${aaaa...}
	// - $0000... digit scan
	replCases := []struct {
		name string
		m    pcre.Match
		subj string
		tmpl string
		cfg  pcre.ExpandConfig
	}{
		{
			name: "findTextEnd_skip_branch",
			m:    mUnset,
			subj: "a",
			tmpl: "${1:+" + strings.Repeat("x", 4096) + "}",
			cfg:  pcre.ExpandConfig{Extended: true},
		},
		{
			name: "parseBracedHexSubst_active",
			m:    mSet,
			subj: "ab",
			tmpl: `\x{` + strings.Repeat("0", 4096) + `41}`,
			cfg:  pcre.ExpandConfig{Extended: true},
		},
		{
			name: "checkEscapeSubst_skipped_branch",
			m:    mUnset,
			subj: "a",
			tmpl: `${1:+\x{` + strings.Repeat("0", 4096) + `41}}`,
			cfg:  pcre.ExpandConfig{Extended: true},
		},
		{
			name: "readNameSubst_long_identifier",
			m:    mSet,
			subj: "ab",
			tmpl: "${" + strings.Repeat("a", 4096) + "}",
			cfg:  pcre.ExpandConfig{UnknownUnset: true, UnsetEmpty: true},
		},
		{
			name: "dollar_digits_scan",
			m:    mSet,
			subj: "ab",
			tmpl: "$" + strings.Repeat("0", 4096),
		},
	}
	for _, tc := range replCases {
		ecfg := tc.cfg
		ecfg.NoUTFCheck = true
		if _, err := patOptCap.Expand(ctx, tightWork, tc.subj, tc.m, tc.tmpl, ecfg); !errors.Is(err, pcre.ErrLimitExceeded) {
			t.Fatalf("%s: Expand under tightWork = %v, want ErrLimitExceeded", tc.name, err)
		}
		// remaining=2 lets runExpand's entry ctx.Err() check (#1) and b.step(1) at tick 64 (#2) pass,
		// so context.Canceled is observed specifically by scanTick's (t&255)==0 mid-scan check (#3)
		// before b.step reaches its next check at 64*64 = 4096 ticks.
		midCancel := &countdownCancelContext{Context: ctx, remaining: 2}
		shortTmpl := strings.Replace(tc.tmpl, strings.Repeat("x", 4096), strings.Repeat("x", 300), 1)
		shortTmpl = strings.Replace(shortTmpl, strings.Repeat("0", 4096), strings.Repeat("0", 300), 1)
		shortTmpl = strings.Replace(shortTmpl, strings.Repeat("a", 4096), strings.Repeat("a", 300), 1)
		if _, err := patOptCap.Expand(midCancel, epol, tc.subj, tc.m, shortTmpl, ecfg); !errors.Is(err, context.Canceled) || midCancel.remaining != 0 {
			t.Fatalf("%s: Expand mid-scan cancel = %v (remaining=%d), want context.Canceled with remaining=0", tc.name, err, midCancel.remaining)
		}
	}

	// Mid-scan cancellation and work-limit enforcement in validateUTF8SpanBudget and computeCheckSubjectOffsetBudget.
	patUTFValidate, err := pcre.Compile(ctx, cpol, `a`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(a, OptUTF) failed: %v", err)
	}
	if _, _, err := patUTFValidate.Find(ctx, tightWork, strings.Repeat("b", 1024), pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("validateUTF8SpanBudget string work limit = %v, want ErrLimitExceeded", err)
	}
	if _, _, err := patUTFValidate.FindBytes(ctx, tightWork, bytes.Repeat([]byte("b"), 1024), pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("validateUTF8SpanBudget bytes work limit = %v, want ErrLimitExceeded", err)
	}
	midUTFCancel := &countdownCancelContext{Context: ctx, remaining: 2}
	if _, _, err := patUTFValidate.Find(midUTFCancel, epol, strings.Repeat("b", 300), pcre.MatchConfig{}); !errors.Is(err, context.Canceled) || midUTFCancel.remaining != 0 {
		t.Fatalf("validateUTF8SpanBudget mid-scan cancel = %v (remaining=%d), want context.Canceled", err, midUTFCancel.remaining)
	}
	midUTFCancelBytes := &countdownCancelContext{Context: ctx, remaining: 2}
	if _, _, err := patUTFValidate.FindBytes(midUTFCancelBytes, epol, bytes.Repeat([]byte("b"), 300), pcre.MatchConfig{}); !errors.Is(err, context.Canceled) || midUTFCancelBytes.remaining != 0 {
		t.Fatalf("validateUTF8SpanBudget bytes mid-scan cancel = %v (remaining=%d), want context.Canceled", err, midUTFCancelBytes.remaining)
	}
	midUTFCancelForced := &countdownCancelContext{Context: ctx, remaining: 2}
	if _, _, err := patUTFValidate.Find(strategy.WithForced(midUTFCancelForced, strategy.VM), epol, strings.Repeat("b", 300), pcre.MatchConfig{}); !errors.Is(err, context.Canceled) || midUTFCancelForced.remaining != 0 {
		t.Fatalf("validateUTF8SpanBudget mid-scan cancel under WithForced = %v (remaining=%d), want context.Canceled", err, midUTFCancelForced.remaining)
	}
	for _, badSubj := range []struct {
		subj    string
		wantOff int
	}{
		{subj: "bbb\xffbbbbbbbbbbbb", wantOff: 3},
		{subj: "bbbbbbbbbb\xffb", wantOff: 10},
	} {
		var ce *pcre.ConfigError
		if _, _, err := patUTFValidate.Find(ctx, epol, badSubj.subj, pcre.MatchConfig{}); !errors.As(err, &ce) || ce.Kind != pcre.ConfigErrorInvalidUTF8 || ce.Offset != badSubj.wantOff {
			t.Fatalf("Find(invalid UTF-8 at %d) = %v (ce=%+v), want ConfigErrorInvalidUTF8 at %d", badSubj.wantOff, err, ce, badSubj.wantOff)
		}
		if _, _, err := patUTFValidate.FindBytes(ctx, epol, []byte(badSubj.subj), pcre.MatchConfig{}); !errors.As(err, &ce) || ce.Kind != pcre.ConfigErrorInvalidUTF8 || ce.Offset != badSubj.wantOff {
			t.Fatalf("FindBytes(invalid UTF-8 at %d) = %v (ce=%+v), want ConfigErrorInvalidUTF8 at %d", badSubj.wantOff, err, ce, badSubj.wantOff)
		}
	}
	patUTFLB, err := pcre.Compile(ctx, cpol, `(?<=.{300})a`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile((?<=.{300})a, OptUTF) failed: %v", err)
	}
	midCheckOffCancel := &countdownCancelContext{Context: ctx, remaining: 2}
	if _, _, err := patUTFLB.Find(midCheckOffCancel, epol, strings.Repeat("b", 300)+"a", pcre.MatchConfig{StartOffset: 300}); !errors.Is(err, context.Canceled) || midCheckOffCancel.remaining != 0 {
		t.Fatalf("computeCheckSubjectOffsetBudget mid-scan cancel = %v (remaining=%d), want context.Canceled", err, midCheckOffCancel.remaining)
	}

	// 2. \X over long combining-mark sequences and regional-indicator runs charges work via scanTick,
	// and preserves CRLF, control-char, printable-ASCII, and combining-mark boundaries across VM and DFA.
	for _, utf := range []bool{false, true} {
		patFullExtUni, err := pcre.Compile(ctx, cpol, `^\X\z`, pcre.CompileConfig{UTF: utf})
		if err != nil {
			t.Fatalf("Compile(^\\X\\z, utf=%v) failed: %v", utf, err)
		}
		for _, tc := range []struct {
			subj    string
			utfOnly bool
			wantOK  bool
		}{
			{subj: "a", wantOK: true},
			{subj: "\r\n", wantOK: true},
			{subj: "\x7f", wantOK: true},
			{subj: "ab", wantOK: false},
			{subj: "a\x7f", wantOK: false},
			{subj: "\x7fa", wantOK: false},
			{subj: "\n\r", wantOK: false},
			{subj: "a\u0301", utfOnly: true, wantOK: true},
		} {
			if tc.utfOnly && !utf {
				continue
			}
			mS, okS, errS := patFullExtUni.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
			if errS != nil || okS != tc.wantOK || (tc.wantOK && mS.Span() != pcre.NewSpan(0, len(tc.subj))) {
				t.Fatalf("Find(^\\X\\z, %q, utf=%v) = (ok=%v, span=%+v, err=%v), want ok=%v", tc.subj, utf, okS, mS.Span(), errS, tc.wantOK)
			}
			mB, okB, errB := patFullExtUni.FindBytes(ctx, epol, []byte(tc.subj), pcre.MatchConfig{})
			if errB != nil || okB != tc.wantOK || (tc.wantOK && mB.Span() != pcre.NewSpan(0, len(tc.subj))) {
				t.Fatalf("FindBytes(^\\X\\z, %q, utf=%v) = (ok=%v, span=%+v, err=%v), want ok=%v", tc.subj, utf, okB, mB.Span(), errB, tc.wantOK)
			}
			dS, okDS, errDS := patFullExtUni.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{})
			if errDS != nil || okDS != tc.wantOK || (tc.wantOK && dS.Span() != pcre.NewSpan(0, len(tc.subj))) {
				t.Fatalf("DFAMatch(^\\X\\z, %q, utf=%v) = (ok=%v, span=%+v, err=%v), want ok=%v", tc.subj, utf, okDS, dS.Span(), errDS, tc.wantOK)
			}
			dB, okDB, errDB := patFullExtUni.DFAMatchBytes(ctx, epol, []byte(tc.subj), pcre.DFAMatchConfig{})
			if errDB != nil || okDB != tc.wantOK || (tc.wantOK && dB.Span() != pcre.NewSpan(0, len(tc.subj))) {
				t.Fatalf("DFAMatchBytes(^\\X\\z, %q, utf=%v) = (ok=%v, span=%+v, err=%v), want ok=%v", tc.subj, utf, okDB, dB.Span(), errDB, tc.wantOK)
			}
		}
	}
	patExtUni, err := pcre.Compile(ctx, cpol, `^\X`, pcre.CompileConfig{UTF: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile(^\\X) failed: %v", err)
	}
	longCombining := "a" + strings.Repeat("\u0300", 4096)
	if _, _, err := patExtUni.Find(ctx, tightWork, longCombining, pcre.MatchConfig{NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("\\X combining marks under tightWork = %v, want ErrLimitExceeded", err)
	}
	longRI := strings.Repeat("\U0001F1FA\U0001F1F8", 2048)
	patExtUniUnanchored, err := pcre.Compile(ctx, cpol, `\X`, pcre.CompileConfig{UTF: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile(\\X) failed: %v", err)
	}
	if _, _, err := patExtUniUnanchored.Find(ctx, tightWork, longRI, pcre.MatchConfig{StartOffset: len(longRI) - 8, NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("\\X regional indicators backward scan under tightWork = %v, want ErrLimitExceeded", err)
	}

	// 3. (*sr:...) script-run verification charges work via scanTick:
	// find a budget where ^.* succeeds over 8192 runes, then verify ^(*sr:.*) exceeds that budget via checkScriptRun.
	patWithoutSR, err := pcre.Compile(ctx, cpol, `^.*`, pcre.CompileConfig{UTF: true, DotAll: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile(^.*) failed: %v", err)
	}
	patSR, err := pcre.Compile(ctx, cpol, `^(*sr:.*)`, pcre.CompileConfig{UTF: true, DotAll: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile((*sr:.*)) failed: %v", err)
	}
	srSubj := strings.Repeat("a", 8192)
	lo, hi := uint64(1), uint64(100_000)
	for lo < hi {
		mid := lo + (hi-lo)/2
		pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
			MaxWork:        pcre.BoundedLimit[uint64](mid),
			MaxDepth:       pcre.UnlimitedLimit[uint64](),
			MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		})
		if _, ok, err := patWithoutSR.Find(ctx, pol, srSubj, pcre.MatchConfig{NoUTFCheck: true}); err == nil && ok {
			hi = mid
		} else {
			lo = mid + 1
		}
	}
	srWork, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](lo + 10),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if _, ok, err := patWithoutSR.Find(ctx, srWork, srSubj, pcre.MatchConfig{NoUTFCheck: true}); err != nil || !ok {
		t.Fatalf("^.* without (*sr:...) over 8192 chars under srWork = (%v, %v), want (true, nil)", ok, err)
	}
	if _, _, err := patSR.Find(ctx, srWork, srSubj, pcre.MatchConfig{NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("(*sr:.*) over 8192 chars under srWork = %v, want ErrLimitExceeded", err)
	}

	// 4. Repeated matching bsk-empty-advance (start != searchStart && end == searchStart via (?=.\K))
	// over malformed 0x80 continuation bytes under OptUTF with runtime MatchNoUTFCheck.
	patBsKEmpty, err := pcre.Compile(ctx, cpol, `(?=.\K)`, pcre.CompileConfig{
		UTF:                true,
		NoUTFCheck:         true,
		AllowLookaroundBsK: true,
	})
	if err != nil {
		t.Fatalf("Compile((?=.\\K)) failed: %v", err)
	}
	badContSubj := append([]byte{0xC3}, bytes.Repeat([]byte{0x80}, 4096)...)
	itBsK := patBsKEmpty.FindIterBytes(ctx, tightWork, badContSubj, pcre.MatchConfig{NoUTFCheck: true})
	if !itBsK.Next() {
		t.Fatalf("first FindIterBytes((?=.\\K)) match failed: err=%v", itBsK.Err())
	}
	if itBsK.Next() || !errors.Is(itBsK.Err(), pcre.ErrLimitExceeded) {
		t.Fatalf("second FindIterBytes((?=.\\K)) bsk-empty-advance over 0x80 bytes = %v, want ErrLimitExceeded", itBsK.Err())
	}
	itBsK.Close()

	// 5. Caseless pure-literal matchesLiteralAt (both anchored long needle and unanchored repeated short needle)
	// and VM opReverse / opVReverse inner loops charge work and observe mid-scan cancellation via scanTick.
	patCaselessAnchored, err := pcre.Compile(ctx, cpol, `^`+strings.Repeat("a", 4096), pcre.CompileConfig{Caseless: true})
	if err != nil {
		t.Fatalf("Compile(patCaselessAnchored) failed: %v", err)
	}
	if _, _, err := patCaselessAnchored.Find(ctx, tightWork, strings.Repeat("A", 4096), pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("caseless anchored literal under tightWork = %v, want ErrLimitExceeded", err)
	}
	patCaselessShort300, err := pcre.Compile(ctx, cpol, `^`+strings.Repeat("a", 300), pcre.CompileConfig{Caseless: true})
	if err != nil {
		t.Fatalf("Compile(patCaselessShort300) failed: %v", err)
	}
	midCaselessCancel := &countdownCancelContext{Context: ctx, remaining: 2}
	if _, _, err := patCaselessShort300.Find(midCaselessCancel, epol, strings.Repeat("A", 300), pcre.MatchConfig{}); !errors.Is(err, context.Canceled) || midCaselessCancel.remaining != 0 {
		t.Fatalf("caseless anchored literal mid-scan cancel = %v (remaining=%d), want context.Canceled", err, midCaselessCancel.remaining)
	}
	patCaselessUnanchored, err := pcre.Compile(ctx, cpol, strings.Repeat("a", 32)+"b", pcre.CompileConfig{Caseless: true})
	if err != nil {
		t.Fatalf("Compile(patCaselessUnanchored) failed: %v", err)
	}
	if _, _, err := patCaselessUnanchored.Find(ctx, tightWork, strings.Repeat("A", 512), pcre.MatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("caseless unanchored literal across candidates under tightWork = %v, want ErrLimitExceeded", err)
	}

	// Anchor at StartOffset=1000 on a 1000-rune prefix so opReverse steps back 1000 UTF-8 runes
	// (15 scanTick steps > MaxWork=10), hits cur==0 (<2000), and backtracks without ever executing .{2000}.
	patOpReverse, err := pcre.Compile(ctx, cpol, `(?<=.{2000})b`, pcre.CompileConfig{UTF: true, NoUTFCheck: true, NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(patOpReverse) failed: %v", err)
	}
	if _, _, err := patOpReverse.Find(ctx, tightWork, strings.Repeat("a", 1000)+"b", pcre.MatchConfig{StartOffset: 1000, Anchored: true, NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("opReverse UTF lookbehind under tightWork = %v, want ErrLimitExceeded", err)
	}
	midRevCancel := &countdownCancelContext{Context: ctx, remaining: 2}
	if _, _, err := patOpReverse.Find(midRevCancel, epol, strings.Repeat("a", 300)+"b", pcre.MatchConfig{StartOffset: 300, Anchored: true, NoUTFCheck: true}); !errors.Is(err, context.Canceled) || midRevCancel.remaining != 0 {
		t.Fatalf("opReverse mid-scan cancel = %v (remaining=%d), want context.Canceled", err, midRevCancel.remaining)
	}

	// Anchor two failing (?<=.{250,255}) branches at StartOffset=240 on 240 chars (~6 VM ops total,
	// 480 backward steps = 7 scanTick work steps) so only opVReverse's scanTick exceeds tightWork (MaxWork=10).
	vrevSubj := strings.Repeat("a", 240)
	patOpVReverseUTF, err := pcre.Compile(ctx, cpol, `(?:(?<=.{250,255})z|(?<=.{250,255})w)`, pcre.CompileConfig{UTF: true, NoUTFCheck: true, NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(patOpVReverseUTF) failed: %v", err)
	}
	if _, _, err := patOpVReverseUTF.Find(ctx, tightWork, vrevSubj, pcre.MatchConfig{StartOffset: 240, Anchored: true, NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("opVReverse UTF lookbehind under tightWork = %v, want ErrLimitExceeded", err)
	}
	midVRevCancel := &countdownCancelContext{Context: ctx, remaining: 2}
	if _, _, err := patOpVReverseUTF.Find(midVRevCancel, epol, vrevSubj, pcre.MatchConfig{StartOffset: 240, Anchored: true, NoUTFCheck: true}); !errors.Is(err, context.Canceled) || midVRevCancel.remaining != 0 {
		t.Fatalf("opVReverse mid-scan cancel = %v (remaining=%d), want context.Canceled", err, midVRevCancel.remaining)
	}
	patOpVReverseByte, err := pcre.Compile(ctx, cpol, `(?:(?<=.{250,255})z|(?<=.{250,255})w)`, pcre.CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(patOpVReverseByte) failed: %v", err)
	}
	if _, _, err := patOpVReverseByte.Find(ctx, tightWork, vrevSubj, pcre.MatchConfig{StartOffset: 240, Anchored: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("opVReverse byte lookbehind under tightWork = %v, want ErrLimitExceeded", err)
	}
}

func TestScratchPoolIsolationAndPreAllocationMemoryBounds(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	unlim := pcre.UnlimitedExecPolicy()

	// 1. Prime scratchPool with a deep backtracking match and a 40-group pattern.
	patDeep, err := pcre.Compile(ctx, cpol, `^(?:a|b){200}z`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patDeep) failed: %v", err)
	}
	if _, err := patDeep.Matches(ctx, unlim, strings.Repeat("a", 200)+"z", pcre.MatchConfig{}); err != nil {
		t.Fatalf("prime patDeep failed: %v", err)
	}
	patManyGroups, err := pcre.Compile(ctx, cpol, strings.Repeat(`(a)`, 40), pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patManyGroups) failed: %v", err)
	}
	if _, _, err := patManyGroups.Find(ctx, unlim, strings.Repeat("a", 40), pcre.MatchConfig{}); err != nil {
		t.Fatalf("prime patManyGroups failed: %v", err)
	}

	// Subsequent match with MaxDepth=5 must NOT coast on pooled cap(frames) >= 200.
	depth5Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.BoundedLimit[uint64](5),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	_, err = patDeep.Matches(ctx, depth5Pol, strings.Repeat("a", 200)+"z", pcre.MatchConfig{})
	var le *pcre.LimitError
	if !errors.As(err, &le) || le.Kind != pcre.LimitDepth {
		t.Fatalf("patDeep under MaxDepth=5 after pool prime = %v, want LimitDepth", err)
	}

	// Subsequent match with tight MaxMemoryBytes=512 must NOT coast on pooled cap(frames).
	mem512Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](512),
	})
	_, err = patDeep.Matches(ctx, mem512Pol, strings.Repeat("a", 200)+"z", pcre.MatchConfig{})
	if !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("patDeep under MaxMemoryBytes=512 after pool prime = %v, want LimitMemory", err)
	}

	// Prime scratchPool and verify FindIter under MaxDepth=5 bounds pooled cap(frames) <= 5.
	for range 8 {
		if _, err := patDeep.Matches(ctx, unlim, strings.Repeat("a", 200)+"z", pcre.MatchConfig{}); err != nil {
			t.Fatalf("prime patDeep for depth check failed: %v", err)
		}
	}
	itBounded := patDeep.FindIter(ctx, depth5Pol, strings.Repeat("a", 200)+"z", pcre.MatchConfig{})
	if gotCap := itBounded.ScratchFrameCapForTest(); gotCap > 5 {
		itBounded.Close()
		t.Fatalf("FindIter ScratchFrameCapForTest() under MaxDepth=5 after 200-frame prime = %d, want <= 5", gotCap)
	}
	itBounded.Close()

	mem1024Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](1024),
	})
	patOneFrame, err := pcre.Compile(ctx, cpol, `^(?:a|b)z`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patOneFrame) failed: %v", err)
	}
	// Re-prime scratchPool with 200 frames immediately before Matches so no Compile runs in between,
	// then verify a 1-frame pattern under MaxMemoryBytes=1024 drops oversized pooled frames.
	for range 8 {
		if _, err := patDeep.Matches(ctx, unlim, strings.Repeat("a", 200)+"z", pcre.MatchConfig{}); err != nil {
			t.Fatalf("prime patDeep for mem1024 check failed: %v", err)
		}
	}
	if ok, err := patOneFrame.Matches(ctx, mem1024Pol, "bz", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("patOneFrame under MaxMemoryBytes=1024 after 200-frame prime = (%v, %v), want (true, nil)", ok, err)
	}
	patLit, err := pcre.Compile(ctx, cpol, `foo`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(foo) failed: %v", err)
	}
	for range 8 {
		if _, _, err := patManyGroups.Find(ctx, unlim, strings.Repeat("a", 40), pcre.MatchConfig{}); err != nil {
			t.Fatalf("re-prime patManyGroups failed: %v", err)
		}
	}
	if matches, err := patLit.FindAll(ctx, mem1024Pol, "foo bar foo", 2, pcre.MatchConfig{}); err != nil || len(matches) != 2 {
		t.Fatalf("FindAll under MaxMemoryBytes=1024 after 40-group prime = (len=%d, err=%v), want 2 matches", len(matches), err)
	}

	// 2. Pre-allocation memory checks in Split(n=1), Split(n=-1), and MatchCopyMatchedSubject.
	mem4Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](4),
	})
	if _, err := patLit.Split(ctx, mem4Pol, "foo", 1, pcre.MatchConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("Split(n=1) under MaxMemoryBytes=4 = %v, want LimitMemory", err)
	}
	if fields, err := patLit.Split(ctx, mem512Pol, strings.Repeat("a,", 100), -1, pcre.MatchConfig{}); err != nil || len(fields) != 1 {
		t.Fatalf("Split(no-match 1 field) under MaxMemoryBytes=512 = (len=%d, err=%v), want (1, nil)", len(fields), err)
	}
	patComma, err := pcre.Compile(ctx, cpol, `,`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(,) failed: %v", err)
	}
	if _, err := patComma.Split(ctx, mem512Pol, strings.Repeat("a,", 100), -1, pcre.MatchConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("Split(101 fields) under MaxMemoryBytes=512 = %v, want LimitMemory", err)
	}
	if _, _, err := patLit.Find(ctx, mem512Pol, "foo"+strings.Repeat("x", 1024), pcre.MatchConfig{CopyMatchedSubject: true}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("Find(MatchCopyMatchedSubject, 1027B) under MaxMemoryBytes=512 = %v, want LimitMemory", err)
	}

	// Subroutine exit frame retention: after returnFromSubroutine leaves btFrameRecurseExit
	// on vm.sc.frames with len(recurseStack)==0, reclaimIdleDynamic must NOT drop recurseStack's
	// reservation so subsequent frames/unwind cannot allocate past MaxMemoryBytes.
	patSubExitMem, err := pcre.Compile(ctx, cpol, `^(aa|bb)(?1)(?:cc|dd)(?:cc|dd)z`, pcre.CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(patSubExitMem) failed: %v", err)
	}
	if ^uintptr(0)>>63 == 1 {
		mem511Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
			MaxWork:        pcre.UnlimitedLimit[uint64](),
			MaxDepth:       pcre.UnlimitedLimit[uint64](),
			MaxMemoryBytes: pcre.BoundedLimit[uint64](511),
		})
		if _, err := patSubExitMem.Matches(ctx, mem511Pol, "bbbbccccxz", pcre.MatchConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
			t.Fatalf("patSubExitMem(\"bbbbccccxz\") under MaxMemoryBytes=511 = %v, want LimitMemory", err)
		}
		if _, err := patSubExitMem.Matches(ctx, mem511Pol, "bbbbccccz", pcre.MatchConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
			t.Fatalf("patSubExitMem(\"bbbbccccz\") under MaxMemoryBytes=511 = %v, want LimitMemory", err)
		}
		for range 8 {
			if _, err := patDeep.Matches(ctx, unlim, strings.Repeat("a", 200)+"z", pcre.MatchConfig{}); err != nil {
				t.Fatalf("prime patDeep before mem636Pol failed: %v", err)
			}
		}
		// Settled storage is 512 bytes (128B base + 48B capLog + 56B recurseStack +
		// 56B savedRecurse + 224B for four 56B btFrames), and frame growth from 2
		// to 4 btFrames temporarily owns an extra 112 bytes plus 12 bytes of fixed
		// loop slack retained from patDeep: peak 636 bytes.
		mem636Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
			MaxWork:        pcre.UnlimitedLimit[uint64](),
			MaxDepth:       pcre.UnlimitedLimit[uint64](),
			MaxMemoryBytes: pcre.BoundedLimit[uint64](636),
		})
		if ok, err := patSubExitMem.Matches(ctx, mem636Pol, "bbbbccccz", pcre.MatchConfig{}); err != nil || !ok {
			t.Fatalf("patSubExitMem(\"bbbbccccz\") under MaxMemoryBytes=636 after pool prime = (%v, %v), want (true, nil)", ok, err)
		}
	}

	// Standalone Iterator live curMatch accounting: holding m1 in it.curMatch while advancing
	// to m2 must account for both simultaneously live Match values under MaxMemoryBytes.
	patSingleA, err := pcre.Compile(ctx, cpol, `a`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a) failed: %v", err)
	}
	mem5000Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](5000),
	})
	iterCopySubj := "aa" + strings.Repeat("x", 4094)
	itCopy := patSingleA.FindIter(ctx, mem5000Pol, iterCopySubj, pcre.MatchConfig{CopyMatchedSubject: true})
	if !itCopy.Next() {
		t.Fatalf("first FindIter(MatchCopyMatchedSubject) match failed: err=%v", itCopy.Err())
	}
	if itCopy.Next() || !errors.As(itCopy.Err(), &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("second FindIter(MatchCopyMatchedSubject) under MaxMemoryBytes=5000 = %v, want LimitMemory", itCopy.Err())
	}
	itCopy.Close()
	if matches, err := patSingleA.FindAll(ctx, mem5000Pol, iterCopySubj, 1, pcre.MatchConfig{CopyMatchedSubject: true}); err != nil || len(matches) != 1 {
		t.Fatalf("FindAll(n=1, MatchCopyMatchedSubject) under MaxMemoryBytes=5000 = (len=%d, err=%v), want (1, nil)", len(matches), err)
	}
	if _, err := patSingleA.FindAll(ctx, mem5000Pol, iterCopySubj, 2, pcre.MatchConfig{CopyMatchedSubject: true}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("FindAll(n=2, MatchCopyMatchedSubject) under MaxMemoryBytes=5000 = %v, want LimitMemory", err)
	}
	streamCount := 0
	for _, iterErr := range patSingleA.All(ctx, mem5000Pol, iterCopySubj, pcre.MatchConfig{CopyMatchedSubject: true}) {
		if iterErr != nil {
			t.Fatalf("All(MatchCopyMatchedSubject) streaming under MaxMemoryBytes=5000 failed on item %d: %v", streamCount, iterErr)
		}
		streamCount++
	}
	if streamCount != 2 {
		t.Fatalf("All(MatchCopyMatchedSubject) streamed %d matches, want 2", streamCount)
	}
	streamBytesCount := 0
	for _, iterErr := range patSingleA.AllBytes(ctx, mem5000Pol, []byte(iterCopySubj), pcre.MatchConfig{CopyMatchedSubject: true}) {
		if iterErr != nil {
			t.Fatalf("AllBytes(MatchCopyMatchedSubject) streaming under MaxMemoryBytes=5000 failed on item %d: %v", streamBytesCount, iterErr)
		}
		streamBytesCount++
	}
	if streamBytesCount != 2 {
		t.Fatalf("AllBytes(MatchCopyMatchedSubject) streamed %d matches, want 2", streamBytesCount)
	}

	// 3. Entry cancellation priority across FindPartial, Substitute, SubstituteFunc, DFAMatch, and DFAPartialMatch.
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := patLit.FindPartial(cancelCtx, unlim, "foo", pcre.PartialMatchConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("FindPartial(cancelled + invalid Mode) = %v, want context.Canceled", err)
	}
	if _, _, err := patLit.Substitute(cancelCtx, unlim, "foo", "bar", pcre.SubstituteConfig{StartOffset: -1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Substitute(cancelled + invalid StartOffset) = %v, want context.Canceled", err)
	}
	if _, _, err := patLit.SubstituteFunc(cancelCtx, unlim, "foo", pcre.SubstituteFuncConfig{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("SubstituteFunc(cancelled + nil fn) = %v, want context.Canceled", err)
	}
	if _, _, err := patLit.SubstituteFuncBytes(cancelCtx, unlim, []byte("foo"), pcre.SubstituteFuncConfig{}, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("SubstituteFuncBytes(cancelled + nil fn) = %v, want context.Canceled", err)
	}
	if _, _, err := patLit.DFAMatch(cancelCtx, unlim, "foo", pcre.DFAMatchConfig{StartOffset: -1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("DFAMatch(cancelled + invalid StartOffset) = %v, want context.Canceled", err)
	}
	if _, err := patLit.DFAPartialMatch(cancelCtx, unlim, "foo", pcre.DFAPartialMatchConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("DFAPartialMatch(cancelled + invalid Mode) = %v, want context.Canceled", err)
	}

	// 4. DFAWorkspace reuses dfaMatchBlock and offsets scratch while preserving CalloutView
	// generation monotonicity across workspace reuses, scrubbing transient references on return,
	// and dropping oversized offsets capacity under tight MaxMemoryBytes.
	patDFACallout, err := pcre.Compile(ctx, cpol, `a(?C1)b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a(?C1)b) failed: %v", err)
	}
	wsReuse := pcre.NewDFAWorkspace(100)
	var retainedView pcre.CalloutView
	if _, ok, err := patDFACallout.DFAMatchBytes(ctx, unlim, []byte("ab"), pcre.DFAMatchConfig{
		Workspace:  wsReuse,
		MaxResults: pcre.SomeInt(500),
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			retainedView = cv
			return pcre.CalloutPass()
		},
	}); err != nil || !ok {
		t.Fatalf("first DFAMatchBytes(a(?C1)b) = (%v, %v), want (true, nil)", ok, err)
	}
	if wsReuse.MBRetainsPointersForTest() {
		t.Fatalf("DFAWorkspace retained transient mb pointers after normal DFAMatchBytes return")
	}
	if gotCap := wsReuse.OffsetsCapForTest(); gotCap < 1000 {
		t.Fatalf("DFAWorkspace OffsetsCapForTest after MaxResults=500 = %d, want >= 1000", gotCap)
	}
	staleViewPanicked := false
	if _, ok, err := patDFACallout.DFAMatch(ctx, unlim, "ab", pcre.DFAMatchConfig{
		Workspace: wsReuse,
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			defer func() {
				if recover() != nil {
					staleViewPanicked = true
				}
			}()
			_ = retainedView.CurrentPosition()
			return pcre.CalloutPass()
		},
	}); err != nil || !ok || !staleViewPanicked {
		t.Fatalf("second DFAMatch reusing DFAWorkspace: ok=%v err=%v staleViewPanicked=%v, want true/nil/true", ok, err, staleViewPanicked)
	}
	if wsReuse.MBRetainsPointersForTest() {
		t.Fatalf("DFAWorkspace retained transient mb pointers after second DFAMatch return")
	}
	var ceAbort *pcre.CalloutError
	if _, _, err := patDFACallout.DFAMatchBytes(ctx, unlim, []byte("ab"), pcre.DFAMatchConfig{
		Workspace: wsReuse,
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			return pcre.CalloutAbort(7)
		},
	}); !errors.As(err, &ceAbort) || ceAbort.AbortCode != 7 {
		t.Fatalf("DFAMatchBytes callout abort = %v, want CalloutError(AbortCode=7)", err)
	}
	if wsReuse.MBRetainsPointersForTest() {
		t.Fatalf("DFAWorkspace retained transient mb pointers after callout abort")
	}
	dfaMem8000Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](8000),
	})
	if _, ok, err := patLit.DFAMatch(ctx, dfaMem8000Pol, "foo", pcre.DFAMatchConfig{
		Workspace:  wsReuse,
		MaxResults: pcre.SomeInt(2),
	}); err != nil || !ok {
		t.Fatalf("DFAMatch reusing wsReuse under MaxMemoryBytes=8000 = (%v, %v), want (true, nil)", ok, err)
	}
	if gotCap := wsReuse.OffsetsCapForTest(); gotCap != 4 {
		t.Fatalf("DFAWorkspace OffsetsCapForTest after MaxMemoryBytes=8000 shrink = %d, want 4", gotCap)
	}
}

func TestCompilePassConsistencyAndErrorPrecedence(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. Standalone inline option changes persist across '|' until the enclosing ')'.
	patNoAutoCapOff, err := pcre.Compile(ctx, cpol, `(?n)(?-n:a|(b))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?n)(?-n:a|(b))) failed: %v", err)
	}
	if patNoAutoCapOff.CaptureCount() != 1 {
		t.Fatalf("CaptureCount((?n)(?-n:a|(b))) = %d, want 1", patNoAutoCapOff.CaptureCount())
	}
	m, ok, err := patNoAutoCapOff.Find(ctx, epol, "b", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find((?n)(?-n:a|(b)), \"b\") = (%v, %v), want match", ok, err)
	}
	if g1, ok := m.Group(1); !ok || !g1.IsSet() || g1.Start != 0 || g1.End != 1 {
		t.Fatalf("Group(1) = (%+v, %v), want {0 1}", g1, ok)
	}

	patNoAutoCapOn, err := pcre.Compile(ctx, cpol, `(?n:a|(b))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?n:a|(b))) failed: %v", err)
	}
	if patNoAutoCapOn.CaptureCount() != 0 {
		t.Fatalf("CaptureCount((?n:a|(b))) = %d, want 0", patNoAutoCapOn.CaptureCount())
	}
	if ok, err := patNoAutoCapOn.Matches(ctx, epol, "b", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches((?n:a|(b)), \"b\") = (%v, %v), want (true, nil)", ok, err)
	}

	patDupNamesAlt, err := pcre.Compile(ctx, cpol, `(?J)(?<a>x)|(?<a>y)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?J)(?<a>x)|(?<a>y)) failed: %v", err)
	}
	if got := patDupNamesAlt.GroupNames(); !slices.Equal(got, []string{"a"}) {
		t.Fatalf("GroupNames() = %v, want [a]", got)
	}
	if got := patDupNamesAlt.GroupNumbers("a"); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("GroupNumbers(\"a\") = %v, want [1 2]", got)
	}
	mDupY, ok, err := patDupNamesAlt.Find(ctx, epol, "y", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find((?J)(?<a>x)|(?<a>y), \"y\") = (%v, %v)", ok, err)
	}
	if sp, ok := mDupY.GroupByName("a"); !ok || !sp.IsSet() || sp.Start != 0 || sp.End != 1 {
		t.Fatalf("GroupByName(\"a\") on \"y\" = (%+v, %v), want {0 1}", sp, ok)
	}

	patExtendedAlt, err := pcre.Compile(ctx, cpol, "(?x)a # (comment in branch 1\n| b # (comment in branch 2\n", pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(extended across alt) failed: %v", err)
	}
	if ok, err := patExtendedAlt.Matches(ctx, epol, "b", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches(extended across alt, \"b\") = (%v, %v), want (true, nil)", ok, err)
	}

	// 2. Empty \Q\E preserves preceding atom repeatability.
	patQE, err := pcre.Compile(ctx, cpol, `a\Q\E+`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a\\Q\\E+) failed: %v", err)
	}
	if m, ok, err := patQE.Find(ctx, epol, "aaab", pcre.MatchConfig{}); err != nil || !ok || m.Span() != pcre.NewSpan(0, 3) {
		t.Fatalf("Find(a\\Q\\E+, \"aaab\") = (ok=%v, span=%+v, err=%v), want [0,3]", ok, m.Span(), err)
	}

	// 3. Pass-1 lexical/escape/class/quantifier errors win over later structural errors.
	errCases := []struct {
		name     string
		pat      string
		cfg      pcre.CompileConfig
		wantCode pcre.CompileErrorCode
		wantOff  int
	}{
		{name: "trailing_backslash", pat: `\`, wantCode: pcre.CompileErrEndBackslash, wantOff: 1},
		{name: "unknown_escape_before_unclosed_paren", pat: `\q(`, wantCode: pcre.CompileErrUnknownEscape, wantOff: 2},
		{name: "bad_hex_brace_before_unclosed_paren", pat: `\x{zz}(`, wantCode: pcre.CompileErrNonHexCharacterInXBrace, wantOff: 4},
		{name: "unterminated_hex_brace_with_paren", pat: `\x{4)`, wantCode: pcre.CompileErrNonHexCharacterInXBrace, wantOff: 5},
		{name: "unterminated_octal_brace_with_paren", pat: `\o{4)`, wantCode: pcre.CompileErrInvalidOctalEscape, wantOff: 5},
		{name: "unterminated_unicode_brace_with_paren", pat: `\N{U+4)`, cfg: pcre.CompileConfig{UTF: true}, wantCode: pcre.CompileErrNonHexCharacterInXBrace, wantOff: 7},
		{name: "unsupported_unicode_name_before_unclosed_paren", pat: `\N{foo}(`, cfg: pcre.CompileConfig{UTF: true}, wantCode: pcre.CompileErrUnsupportedEscapeSequence, wantOff: 3},
		{name: "backslash_N_quantifier_too_big_before_unclosed_paren", pat: `\N{99999}(`, cfg: pcre.CompileConfig{UTF: true}, wantCode: pcre.CompileErrQuantifierTooBig, wantOff: 2},
		{name: "unknown_escape_in_class_before_unclosed_paren", pat: `[\q](`, wantCode: pcre.CompileErrUnknownEscape, wantOff: 3},
		{name: "out_of_order_leading_rbracket_range", pat: `[]-A](`, wantCode: pcre.CompileErrClassRangeOrder, wantOff: 4},
		{name: "unknown_prop_in_class", pat: `[\p{bogus}](`, cfg: pcre.CompileConfig{UTF: true}, wantCode: pcre.CompileErrUnknownUnicodeProperty, wantOff: 10},
		{name: "unknown_prop_in_class_with_bad_escape_is_literal", pat: `[\p{bogus}](`, cfg: pcre.CompileConfig{UTF: true, BadEscapeIsLiteral: true}, wantCode: pcre.CompileErrUnknownUnicodeProperty, wantOff: 10},
		{name: "quantifier_without_target_before_unclosed_paren", pat: `*(`, wantCode: pcre.CompileErrQuantifierInvalid, wantOff: 1},
		{name: "quantifier_out_of_order_before_unclosed_paren", pat: `a{5,3}(`, wantCode: pcre.CompileErrQuantifierOutOfOrder, wantOff: 5},
		{name: "unclosed_star_after_open_paren", pat: `(*`, wantCode: pcre.CompileErrQuantifierInvalid, wantOff: 2},
		{name: "star_in_empty_parens", pat: `(*)`, wantCode: pcre.CompileErrQuantifierInvalid, wantOff: 2},
		{name: "unclosed_verb", pat: `(*BOGUS`, wantCode: pcre.CompileErrVerbUnknownOrMalformed, wantOff: 7},
		{name: "quantified_condition_assertion", pat: `(?(?=a)+b)`, wantCode: pcre.CompileErrQuantifierInvalid, wantOff: 8},
		{name: "anchor_before_empty_QE_quantifier", pat: `^\Q\E+`, wantCode: pcre.CompileErrQuantifierInvalid, wantOff: 6},
	}
	for _, tc := range errCases {
		_, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
		var ce *pcre.CompileError
		if !errors.As(err, &ce) || ce.Code != tc.wantCode || ce.Offset != tc.wantOff {
			t.Fatalf("%s: Compile(%q) = %v (ce=%+v), want code=%d at offset=%d", tc.name, tc.pat, err, ce, tc.wantCode, tc.wantOff)
		}
	}

	// 4. Inline option switches (?i) and comments (?#...) do not increment ParensNestLimit.
	nestOneCfg := pcre.CompileConfig{ParensNestLimit: pcre.SomeUint32(1)}
	for _, patStr := range []string{`(a(?i)b)`, `(a(?#comment)b)`} {
		if _, err := pcre.Compile(ctx, cpol, patStr, nestOneCfg); err != nil {
			t.Fatalf("Compile(%q, ParensNestLimit=1) failed: %v", patStr, err)
		}
	}
	_, err = pcre.Compile(ctx, cpol, `((a))`, nestOneCfg)
	var le *pcre.LimitError
	if !errors.As(err, &le) || le.Phase != pcre.PhaseCompile || le.Kind != pcre.LimitParensNest || le.Limit != 1 {
		t.Fatalf("Compile(((a)), ParensNestLimit=1) = %v, want LimitParensNest(1)", err)
	}
}

func TestLookbehindComplexityHeaderLimitsAndMaxNamedGroups(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()

	// 1. Lookbehind complexity threshold: 2001 assertions succeed; 2002 fail at the 2002nd assertion.
	if _, err := pcre.Compile(ctx, cpol, strings.Repeat("(?<=a)", 2001), pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile(2001 lookbehinds) failed: %v", err)
	}
	_, err := pcre.Compile(ctx, cpol, strings.Repeat("(?<=a)", 2002), pcre.CompileConfig{})
	var ce *pcre.CompileError
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrLookbehindTooComplicated || ce.Offset != 2001*6 {
		t.Fatalf("Compile(2002 (?<=a)) = %v (ce=%+v), want code=%d at offset=%d", err, ce, pcre.CompileErrLookbehindTooComplicated, 2001*6)
	}
	_, err = pcre.Compile(ctx, cpol, strings.Repeat("(*plb:a)", 2002), pcre.CompileConfig{})
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrLookbehindTooComplicated || ce.Offset != 2001*8+2 {
		t.Fatalf("Compile(2002 (*plb:a)) = %v (ce=%+v), want code=%d at offset=%d", err, ce, pcre.CompileErrLookbehindTooComplicated, 2001*8+2)
	}
	// Quantified non-group items inside a lookbehind do not consume the branch complexity counter.
	patLBQuantItems, err := pcre.Compile(ctx, cpol, "(?<="+strings.Repeat("a{2}", 2001)+")b", pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(lookbehind with 2001 quantified atoms) failed: %v", err)
	}
	if patLBQuantItems.MaxLookbehind() != 4002 {
		t.Fatalf("MaxLookbehind() = %d, want 4002", patLBQuantItems.MaxLookbehind())
	}

	// 2. Duplicate (*LIMIT_*) header directives use last-directive-wins.
	patLimAsc, err := pcre.Compile(ctx, cpol, `(*LIMIT_MATCH=10)(*LIMIT_MATCH=20)(*LIMIT_DEPTH=30)(*LIMIT_DEPTH=40)(*LIMIT_HEAP=50)(*LIMIT_HEAP=60)a`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(ascending duplicate header limits) failed: %v", err)
	}
	limAsc := patLimAsc.PatternLimits()
	if m, ok := limAsc.MatchLimit(); !ok || m != 20 {
		t.Fatalf("PatternLimits().MatchLimit() = (%d, %v), want (20, true)", m, ok)
	}
	if d, ok := limAsc.DepthLimit(); !ok || d != 40 {
		t.Fatalf("PatternLimits().DepthLimit() = (%d, %v), want (40, true)", d, ok)
	}
	if h, ok := limAsc.HeapLimitKiB(); !ok || h != 60 {
		t.Fatalf("PatternLimits().HeapLimitKiB() = (%d, %v), want (60, true)", h, ok)
	}

	patLimDesc, err := pcre.Compile(ctx, cpol, `(*LIMIT_MATCH=20)(*LIMIT_MATCH=10)a`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(descending duplicate header limits) failed: %v", err)
	}
	if m, ok := patLimDesc.PatternLimits().MatchLimit(); !ok || m != 10 {
		t.Fatalf("PatternLimits().MatchLimit() = (%d, %v), want (10, true)", m, ok)
	}

	// 3. MAX_NAME_COUNT = 10000 named-group table bound and branch-reset (name, groupNum) deduplication.
	var sb10k strings.Builder
	sb10k.Grow(10000 * 10)
	for i := range 10000 {
		fmt.Fprintf(&sb10k, "(?<g%d>)", i)
	}
	pat10kStr := sb10k.String()
	pat10k, err := pcre.Compile(ctx, cpol, pat10kStr, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(10000 named groups) failed: %v", err)
	}
	if pat10k.CaptureCount() != 10000 || len(pat10k.GroupNames()) != 10000 {
		t.Fatalf("10000 named groups: CaptureCount=%d len(GroupNames)=%d", pat10k.CaptureCount(), len(pat10k.GroupNames()))
	}

	pat10001Str := pat10kStr + "(?<g10000>)"
	wantOff10001 := len(pat10kStr) + len("(?<g10000>")
	_, err = pcre.Compile(ctx, cpol, pat10001Str, pcre.CompileConfig{})
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrTooManyNamedSubpatterns || ce.Offset != wantOff10001 {
		t.Fatalf("Compile(10001 named groups) = %v (ce=%+v), want code=%d at offset=%d", err, ce, pcre.CompileErrTooManyNamedSubpatterns, wantOff10001)
	}

	// Branch-reset duplicate (name, groupNum) entries reuse the same directory slot.
	var sbBR strings.Builder
	sbBR.WriteString("(?|")
	for i := range 5000 {
		fmt.Fprintf(&sbBR, "(?<b%d>)", i)
	}
	sbBR.WriteByte('|')
	for i := range 5000 {
		fmt.Fprintf(&sbBR, "(?<b%d>)", i)
	}
	sbBR.WriteByte(')')
	for i := range 5000 {
		fmt.Fprintf(&sbBR, "(?<extra%d>)", i)
	}
	patBR10kStr := sbBR.String()
	if _, err := pcre.Compile(ctx, cpol, patBR10kStr, pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile(branch-reset 5000x2 + 5000 = 10000 directory entries) failed: %v", err)
	}
	_, err = pcre.Compile(ctx, cpol, patBR10kStr+"(?<overflow>)", pcre.CompileConfig{})
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrTooManyNamedSubpatterns {
		t.Fatalf("Compile(branch-reset 10001 directory entries) = %v, want CompileErrTooManyNamedSubpatterns", err)
	}
}

type countdownCancelCtx struct {
	context.Context
	remaining int
}

func (c *countdownCancelCtx) Err() error {
	if c.remaining <= 0 {
		return context.Canceled
	}
	c.remaining--
	return nil
}

func TestCompileBudgetAccountingAndAutoPossessConcat(t *testing.T) {
	ctx := context.Background()
	var le *pcre.LimitError

	// 1. CompileBytes enforces MaxMemoryBytes before copying oversized pattern slices.
	mem4kPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](4096),
		MaxParensNest:  pcre.UnlimitedLimit[uint32](),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(mem4kPol) failed: %v", err)
	}
	bigSlice := bytes.Repeat([]byte("a"), 64*1024)
	if _, err := pcre.CompileBytes(ctx, mem4kPol, bigSlice, pcre.CompileConfig{}); !errors.As(err, &le) || le.Phase != pcre.PhaseCompile || le.Kind != pcre.LimitMemory {
		t.Fatalf("CompileBytes(64KiB under 4KiB MaxMemoryBytes) = %v, want LimitMemory", err)
	}

	// 2. Header directive scanning charges work steps.
	work50Pol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](50),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		MaxParensNest:  pcre.UnlimitedLimit[uint32](),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(work50Pol) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, work50Pol, strings.Repeat("(*UTF)", 200)+"a", pcre.CompileConfig{}); !errors.As(err, &le) || le.Phase != pcre.PhaseCompile || le.Kind != pcre.LimitWork {
		t.Fatalf("Compile(200 (*UTF) headers under MaxWork=50) = %v, want LimitWork", err)
	}

	// 3. Pattern UTF-8 validation charges bounded work steps.
	work5Pol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](5),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		MaxParensNest:  pcre.UnlimitedLimit[uint32](),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(work5Pol) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, work5Pol, strings.Repeat("a", 40960), pcre.CompileConfig{UTF: true}); !errors.As(err, &le) || le.Phase != pcre.PhaseCompile || le.Kind != pcre.LimitWork {
		t.Fatalf("Compile(40KiB OptUTF under MaxWork=5) = %v, want LimitWork", err)
	}

	// 4. String callout and verb argument allocations charge memory and work.
	if _, err := pcre.Compile(ctx, mem4kPol, `(?C"`+strings.Repeat("x", 8192)+`")a`, pcre.CompileConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("Compile(8KiB string callout under 4KiB MaxMemoryBytes) = %v, want LimitMemory", err)
	}
	if _, err := pcre.Compile(ctx, mem4kPol, `(*MARK:`+strings.Repeat("m", 8192)+`)a`, pcre.CompileConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("Compile(8KiB (*MARK:...) under 4KiB MaxMemoryBytes) = %v, want LimitMemory", err)
	}
	if _, err := pcre.Compile(ctx, work50Pol, `(?C"`+strings.Repeat("x", 500)+`")a`, pcre.CompileConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitWork {
		t.Fatalf("Compile(500-byte string callout under MaxWork=50) = %v, want LimitWork", err)
	}

	// 5. Long literal concatenation auto-possessification uses slice views without quadratic allocations.
	// 5000 literal nodes under DefaultCompilePolicy (16 MiB) would exceed 100 MiB if following slices were copied per child.
	longConcatPat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), "a*"+strings.Repeat("b", 5000), pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a* + 5000 'b' literals under DefaultCompilePolicy) failed: %v", err)
	}
	if longConcatPat.AutoPossessedCountForTest() != 1 {
		t.Fatalf("AutoPossessedCountForTest() = %d, want 1", longConcatPat.AutoPossessedCountForTest())
	}

	// 6. Header directive cancellation and final pre-return cancellation under UnlimitedCompilePolicy.
	hdrCancel := &countdownCancelCtx{Context: ctx, remaining: 2}
	if p, err := pcre.Compile(hdrCancel, pcre.UnlimitedCompilePolicy(), strings.Repeat("(*UTF)", 200)+"a", pcre.CompileConfig{}); !errors.Is(err, context.Canceled) || p != nil {
		t.Fatalf("Compile(header cancellation) = (%v, %v), want (nil, context.Canceled)", p, err)
	}
	probeCtx := &countdownCancelCtx{Context: ctx, remaining: 1000}
	if _, err := pcre.Compile(probeCtx, pcre.UnlimitedCompilePolicy(), "a", pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile(probeCtx) failed: %v", err)
	}
	totalErrChecks := 1000 - probeCtx.remaining
	if totalErrChecks < 2 {
		t.Fatalf("expected >= 2 ctx.Err() checks during Compile(\"a\"), got %d", totalErrChecks)
	}
	finalCancel := &countdownCancelCtx{Context: ctx, remaining: totalErrChecks - 1}
	if p, err := pcre.Compile(finalCancel, pcre.UnlimitedCompilePolicy(), "a", pcre.CompileConfig{}); !errors.Is(err, context.Canceled) || p != nil {
		t.Fatalf("Compile(final pre-return cancellation) = (%v, %v), want (nil, context.Canceled)", p, err)
	}

	// 7. Deep parentheses nesting enforces MaxMemoryBytes pre-order and bounds goroutine stack depth under UnlimitedCompilePolicy.
	deep1800 := strings.Repeat("(", 1800) + strings.Repeat(")", 1800)
	if _, err := pcre.Compile(ctx, mem4kPol, deep1800, pcre.CompileConfig{}); !errors.As(err, &le) || le.Phase != pcre.PhaseCompile || le.Kind != pcre.LimitMemory {
		t.Fatalf("Compile(1800 nested parens under 4KiB MaxMemoryBytes) = %v, want LimitMemory", err)
	}
	unlimAllPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		MaxParensNest:  pcre.UnlimitedLimit[uint32](),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(unlimAllPol) failed: %v", err)
	}
	deep32770 := strings.Repeat("(?:", 32770) + strings.Repeat(")", 32770)
	var ce *pcre.CompileError
	if _, err := pcre.Compile(ctx, unlimAllPol, deep32770, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrParenthesesNestedTooDeeply {
		t.Fatalf("Compile(32770 nested parens under unlimAllPol) = %v, want CompileErrParenthesesNestedTooDeeply", err)
	}

	// 8. Slab arena allocation across inline and overflow chunks preserves distinct AST nodes,
	// deeply nested autoPossessFrame continuations (> 32 levels), and exact per-node memory accounting.
	deepAP := strings.Repeat("(?:", 40) + "a+b?" + strings.Repeat(")", 40) + "c"
	deepAPPat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), deepAP, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(deepAP 40 levels) failed: %v", err)
	}
	if got := deepAPPat.AutoPossessedCountForTest(); got != 2 {
		t.Fatalf("deepAP AutoPossessedCountForTest() = %d, want 2", got)
	}
	if ok, err := deepAPPat.Matches(ctx, pcre.DefaultExecPolicy(), "aaabc", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("deepAP.Matches = (%v, %v), want (true, nil)", ok, err)
	}

	pat40Chars := strings.Repeat("a", 40)
	loMem, hiMem := uint64(1), uint64(100_000)
	for loMem < hiMem {
		mid := loMem + (hiMem-loMem)/2
		pol, _ := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
			MaxWork:        pcre.UnlimitedLimit[uint64](),
			MaxMemoryBytes: pcre.BoundedLimit[uint64](mid),
			MaxParensNest:  pcre.UnlimitedLimit[uint32](),
		})
		if _, err := pcre.Compile(ctx, pol, pat40Chars, pcre.CompileConfig{}); err == nil {
			hiMem = mid
		} else {
			loMem = mid + 1
		}
	}
	exact40Pol, _ := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](loMem),
		MaxParensNest:  pcre.UnlimitedLimit[uint32](),
	})
	if _, err := pcre.Compile(ctx, exact40Pol, pat40Chars, pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile(40 chars) at exact loMem=%d failed: %v", loMem, err)
	}
	if _, err := pcre.Compile(ctx, exact40Pol, pat40Chars+"a", pcre.CompileConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("Compile(41 chars) at loMem=%d = %v, want LimitMemory (per-node accounting within slab)", loMem, err)
	}
}

func TestCompilerNameLimitsDupNamesCondIgnorableAndAcceptRepeat(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()
	var ce *pcre.CompileError

	// 1. Verb and alpha-assertion names > 128 bytes report CompileErrSubpatternNameTooLong (148) at offset 131.
	for _, patStr := range []string{
		"(*" + strings.Repeat("A", 129) + ")",
		"(*" + strings.Repeat("a", 129) + ":x)",
	} {
		if _, err := pcre.Compile(ctx, cpol, patStr, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrSubpatternNameTooLong || ce.Offset != 131 {
			t.Fatalf("Compile(%q) = %v (ce=%+v), want CompileErrSubpatternNameTooLong at offset 131", patStr[:12]+"...", err, ce)
		}
	}

	// 2. Duplicate named group registration checks follow PCRE2 registration order.
	if _, err := pcre.Compile(ctx, cpol, `(?<b>x)(?|(?<a>y)|(?<b>z))`, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrDuplicateSubpatternName || ce.Offset != 23 {
		t.Fatalf("Compile(dup name before branch-reset) = %v (ce=%+v), want CompileErrDuplicateSubpatternName at 23", err, ce)
	}
	patDupJ, err := pcre.Compile(ctx, cpol, `(?J)(?<b>x)(?|(?<a>y)|(?<b>z))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?J)(?<b>x)(?|(?<a>y)|(?<b>z))) failed: %v", err)
	}
	if got := patDupJ.GroupNumbers("b"); !slices.Equal(got, []int{1, 2}) {
		t.Fatalf("GroupNumbers(\"b\") = %v, want [1 2]", got)
	}
	if _, err := pcre.Compile(ctx, cpol, `(?J)(?|(?<a>y)|(?<b>z))`, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrDifferentNamesSameNumber || ce.Offset != 20 {
		t.Fatalf("Compile((?J)(?|(?<a>y)|(?<b>z))) = %v (ce=%+v), want CompileErrDifferentNamesSameNumber at 20", err, ce)
	}

	// 3. Assertion conditionals skip ignorable comments and extended whitespace before optional callout and assertion.
	for _, patStr := range []string{
		`(?(?#c)(?=a)ab)`,
		`(?(?#c)(?C1)(?#d)(?=a)ab)`,
		`(?x)(?(?#c) (?=a) ab)`,
	} {
		p, err := pcre.Compile(ctx, cpol, patStr, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", patStr, err)
		}
		m, ok, err := p.Find(ctx, epol, "ab", pcre.MatchConfig{})
		if err != nil || !ok || m.Span() != pcre.NewSpan(0, 2) {
			t.Fatalf("Find(%q, \"ab\") = (ok=%v, span=%+v, err=%v), want [0, 2]", patStr, ok, m.Span(), err)
		}
	}

	// 4. Custom character tables govern non-UTF Extended whitespace and (*alpha_assertion) lowercase detection.
	spec := pcre.DefaultTableSpec()
	spec.Props[0xA0].Space = true
	spec.Props[0xE0] = pcre.CharProps{Word: true, Lower: true, Graph: true, Print: true}
	spec.Props[0xC0] = pcre.CharProps{Word: true, Upper: true, Graph: true, Print: true}
	spec.Lower[0xC0] = 0xE0
	spec.Upper[0xE0] = 0xC0
	tbl, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables(custom space/lower) failed: %v", err)
	}
	patExtSpace, err := pcre.CompileBytes(ctx, cpol, []byte{'a', 0xA0, 'b'}, pcre.CompileConfig{Extended: true, Tables: tbl})
	if err != nil {
		t.Fatalf("CompileBytes(a\\xa0b, OptExtended) failed: %v", err)
	}
	mSpace, ok, err := patExtSpace.Find(ctx, epol, "ab", pcre.MatchConfig{})
	if err != nil || !ok || mSpace.Span() != pcre.NewSpan(0, 2) {
		t.Fatalf("Find(a\\xa0b, \"ab\") = (ok=%v, span=%+v, err=%v), want [0, 2]", ok, mSpace.Span(), err)
	}
	if _, err := pcre.CompileBytes(ctx, cpol, []byte{'(', '*', 0xE0, ':', 'a', ')'}, pcre.CompileConfig{Tables: tbl}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrAlphaAssertionUnknown || ce.Offset != 3 {
		t.Fatalf("CompileBytes((*\\xe0:a)) = %v (ce=%+v), want CompileErrAlphaAssertionUnknown at 3", err, ce)
	}

	// 5. Cumulative unquantified lookbehind length overflow before {0} quantifier reports CompileErrLookbehindTooLong (187).
	if _, err := pcre.Compile(ctx, cpol, `(?<=a{40000}(a{40000}){0})`, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrLookbehindTooLong || ce.Offset != 0 {
		t.Fatalf("Compile(lookbehind overflow before {0}) = %v (ce=%+v), want CompileErrLookbehindTooLong at 0", err, ce)
	}

	// 6. Quantified (*ACCEPT) wraps in a non-capturing group for {0} and lazy ?? backtracking.
	for _, tc := range []struct {
		pat      string
		subj     string
		wantSpan pcre.Span
		wantMark string
	}{
		{pat: `(*ACCEPT){0}b`, subj: "b", wantSpan: pcre.NewSpan(0, 1)},
		{pat: `(*ACCEPT:m){0}b`, subj: "b", wantSpan: pcre.NewSpan(0, 1)},
		{pat: `(?:a(*ACCEPT)??x|ab)`, subj: "ab", wantSpan: pcre.NewSpan(0, 1)},
		{pat: `(?:a(*ACCEPT:mk)??x|ab)`, subj: "ab", wantSpan: pcre.NewSpan(0, 1), wantMark: "mk"},
	} {
		p, err := pcre.Compile(ctx, cpol, tc.pat, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		m, ok, err := p.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || !ok || m.Span() != tc.wantSpan {
			t.Fatalf("Find(%q, %q) = (ok=%v, span=%+v, err=%v), want %+v", tc.pat, tc.subj, ok, m.Span(), err, tc.wantSpan)
		}
		gotMark, _ := m.Mark()
		if gotMark != tc.wantMark {
			t.Fatalf("Find(%q, %q).Mark() = %q, want %q", tc.pat, tc.subj, gotMark, tc.wantMark)
		}
	}

	// 7. Long (#...\n) and (?#...) comments charge compilation work at bounded byte windows.
	tightWorkPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](25),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
		MaxParensNest:  pcre.BoundedLimit[uint32](250),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(tightWorkPol) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, tightWorkPol, "(?x)#short\nx", pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile(short # comment, MaxWork=25) failed: %v", err)
	}
	if _, err := pcre.Compile(ctx, tightWorkPol, "(?#short)x", pcre.CompileConfig{}); err != nil {
		t.Fatalf("Compile(short (?#...) comment, MaxWork=25) failed: %v", err)
	}
	var le *pcre.LimitError
	if _, err := pcre.Compile(ctx, tightWorkPol, "(?x)#"+strings.Repeat("a", 200_000)+"\nx", pcre.CompileConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitWork {
		t.Fatalf("Compile(long # comment, MaxWork=25) = %v, want LimitWork", err)
	}
	if _, err := pcre.Compile(ctx, tightWorkPol, "(?#"+strings.Repeat("a", 200_000)+")x", pcre.CompileConfig{}); !errors.As(err, &le) || le.Kind != pcre.LimitWork {
		t.Fatalf("Compile(long (?#...) comment, MaxWork=25) = %v, want LimitWork", err)
	}
}

func TestAutoPossessificationAndStartOfMatchCalloutParity(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. Callout-transparent auto-possessification, greedy end-of-scope possessification,
	// non-greedy group-ket non-possessification, and backtracking-verb blocking.
	type possessCase struct {
		pat           string
		cfg           pcre.CompileConfig
		wantPossCount int
	}
	for _, tc := range []possessCase{
		{pat: `a+(?C1)b`, wantPossCount: 1},
		{pat: `(*UTF)a*(?C'x')b`, wantPossCount: 1},
		{pat: `a(b+)(c*)(?C1)`, wantPossCount: 2},
		{pat: `a(b+?)(c*?)(?C1)`, wantPossCount: 0},
		{pat: `(?=a+)b`, wantPossCount: 1},
		{pat: `(?=(a*?))b`, wantPossCount: 0},
		{pat: `(?>a+)b`, wantPossCount: 1},
		{pat: `(?<=a?)b`, wantPossCount: 0},
		{pat: `(?<=a?b)c`, wantPossCount: 1},
		{pat: `\C+`, wantPossCount: 1},
		{pat: `\C+`, cfg: pcre.CompileConfig{UTF: true}, wantPossCount: 0},
		{pat: `a+b?(*PRUNE)c+(*FAIL)`, wantPossCount: 0},
	} {
		p, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		if got := p.AutoPossessedCountForTest(); got != tc.wantPossCount {
			t.Fatalf("AutoPossessedCount(%q) = %d, want %d", tc.pat, got, tc.wantPossCount)
		}
	}

	// Verify (*PRUNE) / (*FAIL) block auto-possessification across backtracking verbs so all callout steps fire.
	patPrune, err := pcre.Compile(ctx, cpol, `a+b?(*PRUNE)c+(*FAIL)`, pcre.CompileConfig{
		AutoCallout: true,
	})
	if err != nil {
		t.Fatalf("Compile(a+b?(*PRUNE)c+(*FAIL), OptAutoCallout) failed: %v", err)
	}
	if got := patPrune.AutoPossessedCountForTest(); got != 0 {
		t.Fatalf("AutoPossessedCount(a+b?(*PRUNE)c+(*FAIL)) = %d, want 0", got)
	}
	pruneCallouts := 0
	if ok, err := patPrune.Matches(ctx, epol, "aaac", pcre.MatchConfig{
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			pruneCallouts++
			return pcre.CalloutPass()
		},
	}); err != nil || ok || pruneCallouts < 10 {
		t.Fatalf("patPrune.Matches(\"aaac\") = (ok=%v, err=%v, callouts=%d), want (false, nil, >=10)", ok, err, pruneCallouts)
	}

	// Verify lazy group-ket quantifiers do not auto-possessify: /a(b+?)(c*?)(?C1)/ on "abbc" fires callouts as lazy groups expand.
	patLazyKet, err := pcre.Compile(ctx, cpol, `a(b+?)(c*?)(?C1)(*FAIL)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patLazyKet) failed: %v", err)
	}
	var lazySpans [][2]pcre.Span
	if ok, err := patLazyKet.Matches(ctx, epol, "abbc", pcre.MatchConfig{
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			g1, _ := cv.Capture(1)
			g2, _ := cv.Capture(2)
			lazySpans = append(lazySpans, [2]pcre.Span{g1, g2})
			return pcre.CalloutPass()
		},
	}); err != nil || ok {
		t.Fatalf("patLazyKet.Matches(\"abbc\") = (%v, %v), want (false, nil)", ok, err)
	}
	wantLazySpans := [][2]pcre.Span{
		{pcre.NewSpan(1, 2), pcre.NewSpan(2, 2)},
		{pcre.NewSpan(1, 3), pcre.NewSpan(3, 3)},
		{pcre.NewSpan(1, 3), pcre.NewSpan(3, 4)},
	}
	if !slices.Equal(lazySpans, wantLazySpans) {
		t.Fatalf("lazySpans = %+v, want %+v", lazySpans, wantLazySpans)
	}

	// 2. Start-of-match firstCU and reqCU prefiltering under callouts.
	patReqCU, err := pcre.Compile(ctx, cpol, `abc(?C1)def`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(abc(?C1)def) failed: %v", err)
	}
	reqCallouts := 0
	if ok, err := patReqCU.Matches(ctx, epol, "abcxyz", pcre.MatchConfig{
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			reqCallouts++
			return pcre.CalloutPass()
		},
	}); err != nil || ok || reqCallouts != 0 {
		t.Fatalf("patReqCU.Matches(\"abcxyz\") = (ok=%v, err=%v, callouts=%d), want (false, nil, 0)", ok, err, reqCallouts)
	}

	// Positive lookahead firstAssertedCU ((?=(?C1)\n).) must filter out non-'\n' positions even though startBits ignores lookarounds.
	patAssertFirstCU, err := pcre.Compile(ctx, cpol, `(?=(?C1)\n).`, pcre.CompileConfig{DotAll: true})
	if err != nil {
		t.Fatalf("Compile((?=(?C1)\\n).) failed: %v", err)
	}
	assertCallouts := 0
	mAssert, okAssert, err := patAssertFirstCU.Find(ctx, epol, "xyz\n", pcre.MatchConfig{
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			assertCallouts++
			return pcre.CalloutPass()
		},
	})
	if err != nil || !okAssert || mAssert.Span() != pcre.NewSpan(3, 4) || assertCallouts != 1 {
		t.Fatalf("patAssertFirstCU.Find(\"xyz\\n\") = (span=%+v, ok=%v, err=%v, callouts=%d), want ([3,4], true, nil, 1)",
			mAssert.Span(), okAssert, err, assertCallouts)
	}

	// OptFirstLine + firstCU == '\n' still matches at the first newline itself ("before or at the first newline").
	patFirstLineNL, err := pcre.Compile(ctx, cpol, `(?C1)\nx`, pcre.CompileConfig{FirstLine: true})
	if err != nil {
		t.Fatalf("Compile((?C1)\\nx, OptFirstLine) failed: %v", err)
	}
	flCallouts := 0
	mFL, okFL, err := patFirstLineNL.Find(ctx, epol, "abc\nx", pcre.MatchConfig{
		Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
			flCallouts++
			return pcre.CalloutPass()
		},
	})
	if err != nil || !okFL || mFL.Span() != pcre.NewSpan(3, 5) || flCallouts != 1 {
		t.Fatalf("patFirstLineNL.Find(\"abc\\nx\") = (span=%+v, ok=%v, err=%v, callouts=%d), want ([3,5], true, nil, 1)",
			mFL.Span(), okFL, err, flCallouts)
	}

	// OptFirstLine with starter bitmap and multiline startline executes the final
	// match attempt at the first newline across Find and FindPartial, while
	// stopping before (*SKIP) jumps past the newline.
	for _, tc := range []struct {
		pat        string
		subj       string
		wantStarts []int
	}{
		{pat: `(?C1)[ab]c`, subj: "x\nac", wantStarts: []int{1}},
		{pat: `(?m)(?C1)^ac`, subj: "x\nac", wantStarts: []int{0, 1}},
	} {
		patFL, err := pcre.Compile(ctx, cpol, tc.pat, pcre.CompileConfig{FirstLine: true})
		if err != nil {
			t.Fatalf("Compile(%q, OptFirstLine) failed: %v", tc.pat, err)
		}
		var starts []int
		if _, ok, err := patFL.Find(ctx, epol, tc.subj, pcre.MatchConfig{
			Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
				starts = append(starts, cv.StartMatch())
				return pcre.CalloutPass()
			},
		}); err != nil || ok || !slices.Equal(starts, tc.wantStarts) {
			t.Fatalf("Find(%q, %q) = (ok=%v, err=%v, starts=%v), want (false, nil, %v)",
				tc.pat, tc.subj, ok, err, starts, tc.wantStarts)
		}
		var pStarts []int
		if pres, err := patFL.FindPartial(ctx, epol, tc.subj, pcre.PartialMatchConfig{
			Mode: pcre.PartialSoft,
			Callout: func(cv pcre.CalloutView) pcre.CalloutAction {
				pStarts = append(pStarts, cv.StartMatch())
				return pcre.CalloutPass()
			},
		}); err != nil || pres.Outcome() != pcre.PartialOutcomeNoMatch || !slices.Equal(pStarts, tc.wantStarts) {
			t.Fatalf("FindPartial(%q, %q) = (outcome=%v, err=%v, starts=%v), want (NoMatch, nil, %v)",
				tc.pat, tc.subj, pres.Outcome(), err, pStarts, tc.wantStarts)
		}
	}
	patFLSkip, err := pcre.Compile(ctx, cpol, `\n(*SKIP)b|a`, pcre.CompileConfig{FirstLine: true})
	if err != nil {
		t.Fatalf("Compile(\\n(*SKIP)b|a, OptFirstLine) failed: %v", err)
	}
	if ok, err := patFLSkip.Matches(ctx, epol, "\na", pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("Matches(\\n(*SKIP)b|a, \"\\na\", OptFirstLine) = (%v, %v), want (false, nil)", ok, err)
	}

	// Subroutine-bearing patterns must not skip runtime recursion-loop or
	// lookaround-\K faults via literal prefix/substring prefiltering, while still
	// honoring PCRE2's bytecode study minLen across eligible forced strategies.
	patRecLoop, err := pcre.Compile(ctx, cpol, `((?1))abc`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(((?1))abc) failed: %v", err)
	}
	for _, mode := range []strategy.Mode{strategy.Auto, strategy.VM, strategy.PrefilterVM, strategy.Literal} {
		modeCtx := strategy.WithForced(ctx, mode)
		if _, ok, err := patRecLoop.Find(modeCtx, epol, "c", pcre.MatchConfig{}); !errors.Is(err, strategy.ErrInapplicable) && (err != nil || ok) {
			t.Fatalf("((?1))abc on \"c\" (mode=%v) = (ok=%v, err=%v), want NoMatch", mode, ok, err)
		}
		_, _, err = patRecLoop.Find(modeCtx, epol, "xbc", pcre.MatchConfig{})
		if errors.Is(err, strategy.ErrInapplicable) {
			continue
		}
		var pre *pcre.PatternRuntimeError
		if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorRecurseLoop {
			t.Fatalf("((?1))abc on \"xbc\" (mode=%v) err = %v, want RuntimeErrorRecurseLoop", mode, err)
		}
	}

	patLookBsK, err := pcre.Compile(ctx, cpol, `(?:(ba\K)){0}a(?=(?1))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?:(ba\\K)){0}a(?=(?1))) failed: %v", err)
	}
	for _, mode := range []strategy.Mode{strategy.Auto, strategy.VM, strategy.PrefilterVM, strategy.Literal} {
		modeCtx := strategy.WithForced(ctx, mode)
		_, _, err := patLookBsK.Find(modeCtx, epol, "aba", pcre.MatchConfig{})
		if errors.Is(err, strategy.ErrInapplicable) {
			continue
		}
		var pre *pcre.PatternRuntimeError
		if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorBadBackslashK {
			t.Fatalf("(?:(ba\\K)){0}a(?=(?1)) on \"aba\" (mode=%v) err = %v, want RuntimeErrorBadBackslashK", mode, err)
		}
	}
}

func TestSubstituteUTFReplacementNameGrammar(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	type replExpect struct {
		name      string
		repl      string
		subCfg    pcre.SubstituteConfig
		expCfg    pcre.ExpandConfig
		wantOut   string
		wantCount int
		wantErr   bool
		wantKind  pcre.ReplacementErrorKind
		wantOff   int
	}

	assertSubstAndExpand := func(t *testing.T, pat *pcre.Pattern, subj string, m pcre.Match, tc replExpect) {
		t.Helper()
		checkErr := func(api string, err error) {
			t.Helper()
			var re *pcre.ReplacementError
			if !errors.As(err, &re) || re.Kind != tc.wantKind || re.Offset != tc.wantOff {
				t.Fatalf("%s(%q) err = %#v (%v), want ReplacementError{Kind:%v, Offset:%d}",
					api, tc.repl, re, err, tc.wantKind, tc.wantOff)
			}
		}

		gotS, cntS, errS := pat.Substitute(ctx, epol, subj, tc.repl, tc.subCfg)
		gotB, cntB, errB := pat.SubstituteBytes(ctx, epol, []byte(subj), []byte(tc.repl), tc.subCfg)
		expS, expErrS := pat.Expand(ctx, epol, subj, m, tc.repl, tc.expCfg)
		expB, expErrB := pat.ExpandBytes(ctx, epol, []byte(subj), m, []byte(tc.repl), tc.expCfg)

		if tc.wantErr {
			if gotS != "" || cntS != 0 {
				t.Fatalf("Substitute(%q) = (%q, %d), want empty/0 on error", tc.repl, gotS, cntS)
			}
			if gotB != nil || cntB != 0 {
				t.Fatalf("SubstituteBytes(%q) = (%q, %d), want nil/0 on error", tc.repl, gotB, cntB)
			}
			if expS != "" || expB != nil {
				t.Fatalf("Expand/ExpandBytes(%q) = (%q, %q), want empty/nil on error", tc.repl, expS, expB)
			}
			checkErr("Substitute", errS)
			checkErr("SubstituteBytes", errB)
			checkErr("Expand", expErrS)
			checkErr("ExpandBytes", expErrB)
			return
		}

		if errS != nil || cntS != tc.wantCount || gotS != tc.wantOut {
			t.Fatalf("Substitute(%q) = (%q, %d, %v), want (%q, %d, nil)",
				tc.repl, gotS, cntS, errS, tc.wantOut, tc.wantCount)
		}
		if errB != nil || cntB != tc.wantCount || string(gotB) != tc.wantOut {
			t.Fatalf("SubstituteBytes(%q) = (%q, %d, %v), want (%q, %d, nil)",
				tc.repl, gotB, cntB, errB, tc.wantOut, tc.wantCount)
		}
		if expErrS != nil || expS != tc.wantOut {
			t.Fatalf("Expand(%q) = (%q, %v), want (%q, nil)", tc.repl, expS, expErrS, tc.wantOut)
		}
		if expErrB != nil || string(expB) != tc.wantOut {
			t.Fatalf("ExpandBytes(%q) = (%q, %v), want (%q, nil)", tc.repl, expB, expErrB, tc.wantOut)
		}
	}

	// 1. All 10 targeted cases across UTF alone and UTF+UCP (proving UTF/UCP orthogonality).
	extSub := pcre.SubstituteConfig{Extended: true}
	extExp := pcre.ExpandConfig{Extended: true}
	laxSub := pcre.SubstituteConfig{Extended: true, UnknownUnset: true, UnsetEmpty: true}
	laxExp := pcre.ExpandConfig{Extended: true, UnknownUnset: true, UnsetEmpty: true}

	targeted := []replExpect{
		{name: "ext_mn_suffix", repl: "$a\u0301", subCfg: extSub, expCfg: extExp, wantOut: "a\u0301", wantCount: 1},
		{name: "ext_pc_suffix", repl: "$a\u203f", subCfg: extSub, expCfg: extExp, wantOut: "a\u203f", wantCount: 1},
		{name: "ext_mn_start", repl: "$\u07ad", subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorSyntax, wantOff: 1},
		{name: "ext_braced_mn", repl: "${a\u0301}", subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorMissingBrace, wantOff: 3},
		{name: "ext_g_angle_mn", repl: "\\g<a\u0301>", subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorBadEscape, wantOff: 4},
		{name: "lax_mn_suffix", repl: "$a\u0301", subCfg: laxSub, expCfg: laxExp, wantOut: "a\u0301", wantCount: 1},
		{name: "lax_pc_suffix", repl: "$a\u203f", subCfg: laxSub, expCfg: laxExp, wantOut: "a\u203f", wantCount: 1},
		{name: "lax_mn_start", repl: "$\u07ad", subCfg: laxSub, expCfg: laxExp, wantErr: true, wantKind: pcre.ReplacementErrorSyntax, wantOff: 1},
		{name: "lax_braced_mn", repl: "${a\u0301}", subCfg: laxSub, expCfg: laxExp, wantErr: true, wantKind: pcre.ReplacementErrorMissingBrace, wantOff: 3},
		{name: "lax_g_angle_mn", repl: "\\g<a\u0301>", subCfg: laxSub, expCfg: laxExp, wantErr: true, wantKind: pcre.ReplacementErrorBadEscape, wantOff: 4},
	}

	for _, compMode := range []struct {
		label string
		cfg   pcre.CompileConfig
	}{
		{"utf", pcre.CompileConfig{UTF: true}},
		{"utf_ucp", pcre.CompileConfig{UTF: true, UCP: true}},
	} {
		pat, err := pcre.Compile(ctx, cpol, `(?<a>a)`, compMode.cfg)
		if err != nil {
			t.Fatalf("Compile((?<a>a), %s) failed: %v", compMode.label, err)
		}
		m, ok, err := pat.Find(ctx, epol, "a", pcre.MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find failed: ok=%v err=%v", ok, err)
		}
		for _, tc := range targeted {
			t.Run(fmt.Sprintf("%s/%s", compMode.label, tc.name), func(t *testing.T) {
				assertSubstAndExpand(t, pat, "a", m, tc)
			})
		}

		// 2. Category matrix: Nl (\u2160), No (\u00b2), Mn (\u0301), Mc (\u0903), Me (\u20dd),
		// non-underscore Pc (\u203f, \u2040, \ufe33), leading Nd (\u0661, $<1a>), and length bounds.
		name128 := strings.Repeat("α", 64) // 128 UTF-8 bytes (valid length, unknown name)
		name129 := name128 + "a"           // 129 UTF-8 bytes (exceeds MAX_NAME_SIZE)
		name130 := strings.Repeat("α", 65) // 130 UTF-8 bytes (exceeds MAX_NAME_SIZE)
		extraCases := []replExpect{
			{name: "nl_suffix", repl: "$a\u2160", subCfg: laxSub, expCfg: laxExp, wantOut: "a\u2160", wantCount: 1},
			{name: "no_suffix", repl: "$a\u00b2", subCfg: laxSub, expCfg: laxExp, wantOut: "a\u00b2", wantCount: 1},
			{name: "mc_suffix", repl: "$a\u0903", subCfg: laxSub, expCfg: laxExp, wantOut: "a\u0903", wantCount: 1},
			{name: "me_suffix", repl: "$a\u20dd", subCfg: laxSub, expCfg: laxExp, wantOut: "a\u20dd", wantCount: 1},
			{name: "pc_2040_suffix", repl: "$a\u2040", subCfg: laxSub, expCfg: laxExp, wantOut: "a\u2040", wantCount: 1},
			{name: "pc_fe33_suffix", repl: "$a\ufe33", subCfg: laxSub, expCfg: laxExp, wantOut: "a\ufe33", wantCount: 1},
			{name: "nl_start", repl: "$\u2160", subCfg: laxSub, expCfg: laxExp, wantErr: true, wantKind: pcre.ReplacementErrorSyntax, wantOff: 1},
			{name: "no_start", repl: "$\u00b2", subCfg: laxSub, expCfg: laxExp, wantErr: true, wantKind: pcre.ReplacementErrorSyntax, wantOff: 1},
			{name: "angle_pc_delim", repl: "$<a\u203f>", subCfg: laxSub, expCfg: laxExp, wantErr: true, wantKind: pcre.ReplacementErrorSyntax, wantOff: 3},
			// Leading Nd runes are valid in reference names (no leading-non-digit restriction):
			// without UnknownUnset they report UnknownGroup at end of scanned name; with UnknownUnset|UnsetEmpty they expand to "".
			{name: "leading_nd_strict", repl: "$\u0661", subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorUnknownGroup, wantOff: 3},
			{name: "leading_nd_lax", repl: "$\u0661!", subCfg: laxSub, expCfg: laxExp, wantOut: "!", wantCount: 1},
			{name: "angle_leading_ascii_digit_strict", repl: "$<1a>", subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorUnknownGroup, wantOff: 5},
			{name: "angle_leading_ascii_digit_lax", repl: "$<1a>!", subCfg: laxSub, expCfg: laxExp, wantOut: "!", wantCount: 1},
			{name: "g_leading_nd_strict", repl: "\\g<\u0661>", subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorUnknownGroup, wantOff: 6},
			{name: "len_128_valid_unknown", repl: "${" + name128 + "}", subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorUnknownGroup, wantOff: 131},
			{name: "len_129_too_long_braced", repl: "${" + name129 + "}", subCfg: laxSub, expCfg: laxExp, wantErr: true, wantKind: pcre.ReplacementErrorSyntax, wantOff: 131},
			{name: "len_130_too_long_g_angle", repl: "\\g<" + name130 + ">", subCfg: laxSub, expCfg: laxExp, wantErr: true, wantKind: pcre.ReplacementErrorBadEscape, wantOff: 133},
		}
		for _, tc := range extraCases {
			t.Run(fmt.Sprintf("%s/%s", compMode.label, tc.name), func(t *testing.T) {
				assertSubstAndExpand(t, pat, "a", m, tc)
			})
		}
	}

	// 3. Valid UTF group names containing Unicode letters (Lu, Ll, Lt, Lm, Lo), Nd digits, and '_'.
	utfNamedPat, err := pcre.Compile(ctx, cpol, `(?<Ωαǅʰא_9١>x)(?<_u>y)?`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(utfNamedPat) failed: %v", err)
	}
	utfNamedMatch, ok, err := utfNamedPat.Find(ctx, epol, "x", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(utfNamedPat) = (%v, %v)", ok, err)
	}
	assertSubstAndExpand(t, utfNamedPat, "x", utfNamedMatch, replExpect{
		name:      "all_letter_nd_underscore_forms",
		repl:      "$Ωαǅʰא_9١\u0301:${Ωαǅʰא_9١}:$<Ωαǅʰא_9١>:\\g<Ωαǅʰא_9١>:${_u:-unset\u203f}",
		subCfg:    extSub,
		expCfg:    extExp,
		wantOut:   "x\u0301:x:x:x:unset\u203f",
		wantCount: 1,
	})

	// 4. Byte-mode (including UCP without UTF) and custom character table controls.
	// Without UTF, replacement-name scanning uses the 8-bit character table Word property.
	spec := pcre.DefaultTableSpec()
	spec.Lower[0xC9] = 0xE9
	spec.Upper[0xC9] = 0xC9
	spec.Props[0xC9] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Lower[0xE9] = 0xE9
	spec.Upper[0xE9] = 0xC9
	spec.Props[0xE9] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}
	customTables, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}
	for _, ucp := range []bool{false, true} {
		bytePat, err := pcre.CompileBytes(ctx, cpol, []byte("(?<\xe9>z)"), pcre.CompileConfig{
			UCP:    ucp,
			Tables: customTables,
		})
		if err != nil {
			t.Fatalf("CompileBytes(custom table, ucp=%v) failed: %v", ucp, err)
		}
		byteMatch, ok, err := bytePat.FindBytes(ctx, epol, []byte("z"), pcre.MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("FindBytes(custom table) = (%v, %v)", ok, err)
		}
		gotCustom, cntCustom, err := bytePat.SubstituteBytes(ctx, epol, []byte("z"), []byte("$\xe9\xfe"), extSub)
		if err != nil || cntCustom != 1 || !bytes.Equal(gotCustom, []byte("z\xfe")) {
			t.Fatalf("custom-table byte SubstituteBytes(ucp=%v) = (%x, %d, %v), want (7afe, 1, nil)",
				ucp, gotCustom, cntCustom, err)
		}
		expCustom, err := bytePat.ExpandBytes(ctx, epol, []byte("z"), byteMatch, []byte("${\xe9}!"), extExp)
		if err != nil || !bytes.Equal(expCustom, []byte("z!")) {
			t.Fatalf("custom-table byte ExpandBytes(ucp=%v) = (%x, %v), want (7a21, nil)",
				ucp, expCustom, err)
		}
	}

	// 5. Perl-style octal fallback when a multi-digit \1..\7 escape exceeds 65535.
	zeroPat, err := pcre.Compile(ctx, cpol, `0`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(0) failed: %v", err)
	}
	zeroMatch, ok, err := zeroPat.Find(ctx, epol, "0", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(0) = (%v, %v)", ok, err)
	}
	for _, tc := range []replExpect{
		{name: "octal_100000_fallback", repl: `\100000`, subCfg: extSub, expCfg: extExp, wantOut: "@000", wantCount: 1},
		{name: "octal_180000_single_digit_fallback", repl: `\180000`, subCfg: extSub, expCfg: extExp, wantOut: "\x0180000", wantCount: 1},
		{name: "octal_700000_byte_mode_gt_ff", repl: `\700000`, subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorBadEscape, wantOff: 4},
		{name: "backref_800000_overflow", repl: `\800000`, subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorBadEscape, wantOff: 7},
	} {
		t.Run("perl_octal_overflow/"+tc.name, func(t *testing.T) {
			assertSubstAndExpand(t, zeroPat, "0", zeroMatch, tc)
		})
	}
	utfZeroPat, err := pcre.Compile(ctx, cpol, `0`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(0, UTF) failed: %v", err)
	}
	utfZeroMatch, ok, err := utfZeroPat.Find(ctx, epol, "0", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(0, UTF) = (%v, %v)", ok, err)
	}
	assertSubstAndExpand(t, utfZeroPat, "0", utfZeroMatch, replExpect{
		name: "octal_700000_utf_mode", repl: `\700000`, subCfg: extSub, expCfg: extExp, wantOut: "\u01c0000", wantCount: 1,
	})
	pyOctPat, err := pcre.Compile(ctx, cpol, `0`, pcre.CompileConfig{PythonOctal: true})
	if err != nil {
		t.Fatalf("Compile(0, PythonOctal) failed: %v", err)
	}
	pyOctMatch, ok, err := pyOctPat.Find(ctx, epol, "0", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(0, PythonOctal) = (%v, %v)", ok, err)
	}
	assertSubstAndExpand(t, pyOctPat, "0", pyOctMatch, replExpect{
		name: "python_octal_180000_overflow", repl: `\180000`, subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorBadEscape, wantOff: 7,
	})

	// 6. \g<number> overflow byte offset (at '<') and conditional-branch-end \u\L / \l\U boundaries.
	casePat, err := pcre.Compile(ctx, cpol, `(a)(BC|bc)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(casePat) failed: %v", err)
	}
	mUpper, ok, err := casePat.Find(ctx, epol, "aBC", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(casePat, aBC) = (%v, %v)", ok, err)
	}
	mLower, ok, err := casePat.Find(ctx, epol, "abc", pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(casePat, abc) = (%v, %v)", ok, err)
	}
	assertSubstAndExpand(t, casePat, "aBC", mUpper, replExpect{
		name: "cond_branch_end_u_L_not_merged", repl: `${1:+\u\L}$2`, subCfg: extSub, expCfg: extExp, wantOut: "bc", wantCount: 1,
	})
	assertSubstAndExpand(t, casePat, "aBC", mUpper, replExpect{
		name: "cond_branch_non_end_u_L_merged", repl: `${1:+\u\Lx}$2`, subCfg: extSub, expCfg: extExp, wantOut: "Xbc", wantCount: 1,
	})
	assertSubstAndExpand(t, casePat, "abc", mLower, replExpect{
		name: "cond_branch_end_l_U_not_merged", repl: `${1:+\l\U}$2`, subCfg: extSub, expCfg: extExp, wantOut: "BC", wantCount: 1,
	})
	assertSubstAndExpand(t, casePat, "abc", mLower, replExpect{
		name: "cond_branch_non_end_l_U_merged", repl: `${1:+\l\UX}$2`, subCfg: extSub, expCfg: extExp, wantOut: "xBC", wantCount: 1,
	})
	assertSubstAndExpand(t, casePat, "aBC", mUpper, replExpect{
		name: "g_angle_num_overflow_top_level", repl: `\g<70000>`, subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorBadEscape, wantOff: 2,
	})
	assertSubstAndExpand(t, casePat, "aBC", mUpper, replExpect{
		name: "g_angle_num_overflow_in_cond", repl: `${1:+\g<70000>}`, subCfg: extSub, expCfg: extExp, wantErr: true, wantKind: pcre.ReplacementErrorBadEscape, wantOff: 7,
	})
}

func TestCompilerDiagnosticLocationsAndPrecedence(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	type diagCase struct {
		name     string
		pat      string
		cfg      pcre.CompileConfig
		wantCode pcre.CompileErrorCode
		wantOff  int
	}

	cases := []diagCase{
		// Delimited relative/invalid \g references vs unbraced and named controls.
		{name: "braced_rel_neg1", pat: `\g{-1}`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 2},
		{name: "braced_rel_neg2", pat: `\g{-2}`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 2},
		{name: "braced_rel_after_cap", pat: `(a)\g{-2}`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 5},
		{name: "braced_rel_spaces", pat: `\g{ -1 }`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 2},
		{name: "braced_rel_zero", pat: `\g{-0}`, wantCode: pcre.CompileErrZeroRelativeReference, wantOff: 2},
		{name: "braced_num_overflow", pat: `\g{70000}`, wantCode: pcre.CompileErrSubpatternNumberTooBig, wantOff: 2},
		{name: "angle_rel_neg1", pat: `\g<-1>`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 2},
		{name: "quote_rel_neg1", pat: `\g'-1'`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 2},
		{name: "unbraced_rel_neg1_control", pat: `\g-1`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 4},
		{name: "braced_zero_control", pat: `\g{0}`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 5},
		{name: "braced_pos_forward_control", pat: `\g{2}`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 5},
		{name: "braced_named_control", pat: `\g{name}`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 3},
		{name: "multibyte_extended_braced_rel", pat: "αβ  \\g{-1}", cfg: pcre.CompileConfig{UTF: true, Extended: true}, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 8},

		// Numeric, signed-positive, relative-negative, named, and recursion conditions.
		{name: "cond_num_1", pat: `(?(1)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 2},
		{name: "cond_num_2", pat: `(?(2)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 2},
		{name: "cond_pos_rel_1", pat: `(?(+1)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 3},
		{name: "cond_after_cap_2", pat: `(a)(?(2)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 5},
		{name: "cond_two_digit_12", pat: `(?(12)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 3},
		{name: "cond_pos_rel_12", pat: `(?(+12)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 4},
		{name: "cond_neg_rel_1_control", pat: `(?(-1)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 5},
		{name: "cond_angle_name_control", pat: `(?(<name>)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 4},
		{name: "cond_bare_name_control", pat: `(?(name)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 3},
		{name: "cond_rec_num_control", pat: `(?(R2)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 3},
		{name: "cond_rec_name_control", pat: `(?(R&name)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 5},
		{name: "multibyte_extended_cond_num", pat: "αβ  (?(+1)a|b)", cfg: pcre.CompileConfig{UTF: true, Extended: true}, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 9},

		// Pattern-order semantic precedence between lookaround \K and unresolved references,
		// plus Pass-1 structural and lookbehind-length precedence controls.
		{name: "lookahead_bsk_before_num_ref", pat: `(?=\K\1)`, wantCode: pcre.CompileErrBackslashKInLookaround, wantOff: 8},
		{name: "lookahead_num_ref_before_bsk", pat: `(?=\1\K)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 5},
		{name: "lookahead_bsk_before_named_ref", pat: `(?=\K\g{name})`, wantCode: pcre.CompileErrBackslashKInLookaround, wantOff: 14},
		{name: "lookahead_named_ref_before_bsk", pat: `(?=\g{name}\K)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 6},
		{name: "lookahead_bsk_before_subroutine", pat: `(?=\K(?&name))`, wantCode: pcre.CompileErrBackslashKInLookaround, wantOff: 14},
		{name: "lookahead_subroutine_before_bsk", pat: `(?=(?&name)\K)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 6},
		{name: "lookahead_bsk_before_cond", pat: `(?=\K(?(1)a|b))`, wantCode: pcre.CompileErrBackslashKInLookaround, wantOff: 15},
		{name: "lookahead_cond_before_bsk", pat: `(?=(?(1)a|b)\K)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 5},
		{name: "lookbehind_bsk_before_ref_fixed", pat: `(?<=a\K)\1`, wantCode: pcre.CompileErrBackslashKInLookaround, wantOff: 10},
		{name: "lookbehind_varlen_precedes_bsk_and_ref", pat: `(?<=a*\K\1)`, wantCode: pcre.CompileErrLookbehindNotFixedLength, wantOff: 0},
		{name: "pass1_unclosed_precedes_bsk_and_ref", pat: `(?=\K\1)(`, wantCode: pcre.CompileErrMissingClosingParenthesis, wantOff: 9},
		{name: "allow_lookaround_bsk_exposes_ref", pat: `(?=\K\1)`, cfg: pcre.CompileConfig{AllowLookaroundBsK: true}, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 7},
		{name: "multibyte_suffix_bsk_end_offset", pat: "(?=\\K\\1)αβ", cfg: pcre.CompileConfig{UTF: true}, wantCode: pcre.CompileErrBackslashKInLookaround, wantOff: 12},

		// Pass-2a vs Pass-2b conditional/DEFINE branch-count precedence and offsets.
		{name: "cond_unresolved_precedes_3_branches", pat: `(?(1)a|b|c)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 2},
		{name: "ref_before_define_2_branches", pat: `\1(?(DEFINE)a|b)`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 2},
		{name: "ref_after_define_2_branches", pat: `(?(DEFINE)a|b)\1`, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 16},
		{name: "bsk_after_define_2_branches", pat: `(?(DEFINE)a|b)(?=\K)`, wantCode: pcre.CompileErrBackslashKInLookaround, wantOff: 20},
		{name: "var_lookbehind_inside_define_2_branches", pat: `(?(DEFINE)(?<=a*)|b)`, wantCode: pcre.CompileErrLookbehindNotFixedLength, wantOff: 10},
		{name: "var_lookbehind_inside_cond_3_branches", pat: `(?<=(?(1)a*|b|c))`, wantCode: pcre.CompileErrLookbehindNotFixedLength, wantOff: 0},
		{name: "inner_cond_3_branches_before_outer_define", pat: `(a)(?(DEFINE)(?(1)a|b|c)|d)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 13},
		{name: "cond_pos_rel_3_branches_offset", pat: `(?(+1)a|b|c)(d)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 1},
		{name: "cond_assert_3_branches_after_cap", pat: `(a)(?(?=b)c|d|e)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 0},
		{name: "cond_name_3_branches_after_named_cap", pat: `(?<n>a)(?(n)b|c|d)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 0},
		{name: "cond_rnum_3_branches_after_cap", pat: `(a)(?(R1)b|c|d)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 0},
		{name: "cond_version_3_branches_after_cap", pat: `(a)(?(VERSION>=10.0)b|c|d)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 0},
		{name: "cond_assert_3_branches_after_backref", pat: `(a)\1x(?(?=b)c|d|e)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 5},
		{name: "cond_assert_3_branches_after_str_callout", pat: `(?C'tag')(?(?=b)c|d|e)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 3},
		{name: "inner_assert_cond_3_branches_in_define", pat: `(a)(?(DEFINE)(?(?=b)c|d|e)|f)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 0},
		{name: "inner_assert_cond_3_branches_after_cond_callout", pat: `(?(?C'tag')(?=b)(?(?=x)y|z|w)|d)`, wantCode: pcre.CompileErrTooManyConditionBranches, wantOff: 5},
		{name: "define_2_branches_inside_lookbehind", pat: `(?<=(?(DEFINE)(?<=a*)|b))`, wantCode: pcre.CompileErrSubroutineMustBeSingle, wantOff: 7},

		// AltVerbNames \g diagnostics inside verb names.
		{name: "alt_verb_g_braced_neg1", pat: `(*MARK:\g{-1})`, cfg: pcre.CompileConfig{AltVerbNames: true}, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 9},
		{name: "alt_verb_g_braced_neg0", pat: `(*MARK:\g{-0})`, cfg: pcre.CompileConfig{AltVerbNames: true}, wantCode: pcre.CompileErrZeroRelativeReference, wantOff: 9},
		{name: "alt_verb_g_braced_overflow", pat: `(*MARK:\g{70000})`, cfg: pcre.CompileConfig{AltVerbNames: true}, wantCode: pcre.CompileErrSubpatternNumberTooBig, wantOff: 9},
		{name: "alt_verb_g_braced_missing_term", pat: `(*MARK:\g{1x})`, cfg: pcre.CompileConfig{AltVerbNames: true}, wantCode: pcre.CompileErrMissingNumberTerminator, wantOff: 11},
		{name: "alt_verb_g_braced_zero", pat: `(*MARK:\g{0})`, cfg: pcre.CompileConfig{AltVerbNames: true}, wantCode: pcre.CompileErrBadSubpatternReference, wantOff: 12},
		{name: "alt_verb_g_braced_pos1", pat: `(*MARK:\g{1})`, cfg: pcre.CompileConfig{AltVerbNames: true}, wantCode: pcre.CompileErrEscapeInvalidInVerb, wantOff: 12},
		{name: "alt_verb_g_braced_name", pat: `(*MARK:\g{name})`, cfg: pcre.CompileConfig{AltVerbNames: true}, wantCode: pcre.CompileErrEscapeInvalidInVerb, wantOff: 9},
		{name: "alt_verb_g_braced_bang", pat: `(*MARK:\g{!})`, cfg: pcre.CompileConfig{AltVerbNames: true}, wantCode: pcre.CompileErrEscapeInvalidInVerb, wantOff: 9},
		{name: "alt_verb_g_angle_1", pat: `(*MARK:\g<1>)`, cfg: pcre.CompileConfig{AltVerbNames: true}, wantCode: pcre.CompileErrEscapeInvalidInVerb, wantOff: 9},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg
			_, errS := pcre.Compile(ctx, cpol, tc.pat, cfg)
			var ceS *pcre.CompileError
			if !errors.As(errS, &ceS) || ceS.Code != tc.wantCode || ceS.Offset != tc.wantOff {
				t.Fatalf("Compile(%q) = %#v (%v), want CompileError{Code:%d, Offset:%d}",
					tc.pat, ceS, errS, tc.wantCode, tc.wantOff)
			}
			_, errB := pcre.CompileBytes(ctx, cpol, []byte(tc.pat), cfg)
			var ceB *pcre.CompileError
			if !errors.As(errB, &ceB) || ceB.Code != tc.wantCode || ceB.Offset != tc.wantOff {
				t.Fatalf("CompileBytes(%q) = %#v (%v), want CompileError{Code:%d, Offset:%d}",
					tc.pat, ceB, errB, tc.wantCode, tc.wantOff)
			}
		})
	}

	// Valid relative-reference, relative-condition, and lookbehind-nested DEFINE controls.
	validControls := []struct {
		pat           string
		subj          string
		want          string
		wantMaxLBZero bool
	}{
		{pat: `(ab)\g{-1}`, subj: "abab", want: "abab"},
		{pat: `(a)?(?(-1)b|c)`, subj: "ab", want: "ab"},
		{pat: `(?(+1)b|c)(a)`, subj: "ca", want: "ca"},
		{pat: `(?<=(?(DEFINE)(?<=a*)))x`, subj: "x", want: "x", wantMaxLBZero: true},
		{pat: `(?<=(?(DEFINE)(?<x>(?<=a)a)))(?&x)`, subj: "a", want: "a", wantMaxLBZero: true},
	}
	for _, vc := range validControls {
		pS, err := pcre.Compile(ctx, cpol, vc.pat, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", vc.pat, err)
		}
		if vc.wantMaxLBZero && pS.MaxLookbehind() != 0 {
			t.Fatalf("Compile(%q).MaxLookbehind() = %d, want 0", vc.pat, pS.MaxLookbehind())
		}
		mS, ok, err := pS.Find(ctx, epol, vc.subj, pcre.MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find(%q, %q) = (%v, %v)", vc.pat, vc.subj, ok, err)
		}
		if got, _ := mS.GroupString(vc.subj, 0); got != vc.want {
			t.Fatalf("Find(%q, %q) group 0 = %q, want %q", vc.pat, vc.subj, got, vc.want)
		}

		pB, err := pcre.CompileBytes(ctx, cpol, []byte(vc.pat), pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("CompileBytes(%q) failed: %v", vc.pat, err)
		}
		mB, ok, err := pB.FindBytes(ctx, epol, []byte(vc.subj), pcre.MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("FindBytes(%q, %q) = (%v, %v)", vc.pat, vc.subj, ok, err)
		}
		if got, _ := mB.GroupBytes([]byte(vc.subj), 0); string(got) != vc.want {
			t.Fatalf("FindBytes(%q, %q) group 0 = %q, want %q", vc.pat, vc.subj, got, vc.want)
		}
	}
}
