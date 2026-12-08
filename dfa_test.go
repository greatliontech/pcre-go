package pcre_test

import (
	"bytes"
	"context"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/greatliontech/pcre-go"
)

func TestDFAMatchAndLongestFirstOrdering(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `<.*>|<a>.*</a>`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	subject := "<a><b></a>"
	res, ok, err := pat.DFAMatch(ctx, epol, subject, pcre.DFAMatchConfig{})
	if err != nil {
		t.Fatalf("DFAMatch failed: %v", err)
	}
	if !ok {
		t.Fatal("expected DFAMatch to succeed")
	}
	if res.Count() != 3 || len(res.Spans()) != 3 {
		t.Fatalf("expected 3 spans, got Count=%d Spans=%v", res.Count(), res.Spans())
	}
	// Longest-first ordering: "<a><b></a>" (0..10), "<a><b>" (0..6), "<a>" (0..3).
	wantSpans := []pcre.Span{
		pcre.NewSpan(0, 10),
		pcre.NewSpan(0, 6),
		pcre.NewSpan(0, 3),
	}
	spans := res.Spans()
	for i, want := range wantSpans {
		if spans[i] != want {
			t.Errorf("span[%d] = %+v, want %+v", i, spans[i], want)
		}
		atSpan, ok := res.At(i)
		if !ok || atSpan != want {
			t.Errorf("At(%d) = (%+v, %v), want (%+v, true)", i, atSpan, ok, want)
		}
	}
	if res.Span() != wantSpans[0] {
		t.Errorf("Span() = %+v, want %+v", res.Span(), wantSpans[0])
	}
	if s, ok := res.At(-1); ok || s != pcre.UnsetSpan() {
		t.Errorf("At(-1) = (%+v, %v), want (UnsetSpan, false)", s, ok)
	}
	if s, ok := res.At(3); ok || s != pcre.UnsetSpan() {
		t.Errorf("At(3) = (%+v, %v), want (UnsetSpan, false)", s, ok)
	}
	// Mutating returned Spans() slice must not mutate res.
	spans[0] = pcre.NewSpan(99, 100)
	if res.Span() != wantSpans[0] || res.Spans()[0] != wantSpans[0] {
		t.Errorf("mutating Spans() mutated DFAMatchResult: %+v", res.Spans())
	}

	s0, ok := res.SpanString(subject, 0)
	if !ok || s0 != "<a><b></a>" {
		t.Errorf("SpanString(0) = (%q, %v), want (\"<a><b></a>\", true)", s0, ok)
	}
	if t0, ok := res.Text(subject); !ok || t0 != "<a><b></a>" {
		t.Errorf("Text() = (%q, %v), want (\"<a><b></a>\", true)", t0, ok)
	}
	if b0, ok := res.Bytes([]byte(subject)); !ok || string(b0) != "<a><b></a>" {
		t.Errorf("Bytes() = (%q, %v), want (\"<a><b></a>\", true)", b0, ok)
	}
	b1, ok := res.SpanBytes([]byte(subject), 1)
	if !ok || string(b1) != "<a><b>" {
		t.Errorf("SpanBytes(1) = (%q, %v), want (\"<a><b>\", true)", b1, ok)
	}
	if _, ok := res.SpanString(subject, -1); ok {
		t.Error("expected SpanString(-1) to return false")
	}
	if _, ok := res.SpanBytes([]byte(subject), 3); ok {
		t.Error("expected SpanBytes(3) to return false")
	}
	if _, ok := res.CopiedSubject(); ok {
		t.Error("expected CopiedSubject() to be false without MatchCopyMatchedSubject")
	}

	// DFAMatchShortest returns only the single shortest match.
	shortRes, ok, err := pat.DFAMatch(ctx, epol, subject, pcre.DFAMatchConfig{
		Shortest: true,
	})
	if err != nil {
		t.Fatalf("DFAMatch(DFAMatchShortest) failed: %v", err)
	}
	if !ok || shortRes.Count() != 1 || shortRes.Span() != pcre.NewSpan(0, 3) {
		t.Fatalf("unexpected DFAMatchShortest result: ok=%v res=%+v", ok, shortRes)
	}
}

func TestDFAMatchMaxResultsAndCopyMatchedSubject(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `a+`, pcre.CompileConfig{
		NoAutoPossess: true,
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	subj := []byte("aaaa")
	// MaxResults=SomeInt(2) -> overflow: Count == 2 (stored spans), Overflow == true, len(Spans) == 2 (longest two).
	res, ok, err := pat.DFAMatchBytes(ctx, epol, subj, pcre.DFAMatchConfig{
		CopyMatchedSubject: true,
		MaxResults:         pcre.SomeInt(2),
	})
	if err != nil {
		t.Fatalf("DFAMatchBytes failed: %v", err)
	}
	if !ok {
		t.Fatal("expected match")
	}
	if res.Count() != 2 || !res.Overflow() || len(res.Spans()) != 2 {
		t.Fatalf("expected Count=2, Overflow=true, and 2 spans on overflow, got Count=%d Overflow=%v Spans=%v", res.Count(), res.Overflow(), res.Spans())
	}
	spans := res.Spans()
	if spans[0] != pcre.NewSpan(0, 4) || spans[1] != pcre.NewSpan(0, 3) {
		t.Errorf("unexpected overflow spans: %+v", spans)
	}
	copied, hasCopied := res.CopiedSubject()
	if !hasCopied || !bytes.Equal(copied, subj) {
		t.Errorf("CopiedSubject = (%q, %v), want (%q, true)", copied, hasCopied, subj)
	}
	// Mutating original subject or returned slice must not mutate CopiedSubject.
	subj[0] = 'x'
	copied[0] = 'z'
	copiedAfter, _ := res.CopiedSubject()
	if string(copiedAfter) != "aaaa" {
		t.Errorf("CopiedSubject mutated with caller slice: got %q", copiedAfter)
	}

	// MaxResults=SomeInt(0) -> Count == 0, empty Spans.
	resZero, ok, err := pat.DFAMatch(ctx, epol, "aaaa", pcre.DFAMatchConfig{
		MaxResults: pcre.SomeInt(0),
	})
	if err != nil {
		t.Fatalf("DFAMatch(MaxResults=0) failed: %v", err)
	}
	if !ok || resZero.Count() != 0 || !resZero.Overflow() || resZero.Span() != pcre.UnsetSpan() || resZero.Spans() != nil {
		t.Fatalf("expected ok=true, Count=0, Overflow=true, Spans=nil, got ok=%v res=%+v", ok, resZero)
	}
}

func TestDFAPartialMatchAndRestart(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `dog|cat|elephant`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	ws := pcre.NewDFAWorkspace(100)
	// First chunk "elep" yields a partial match.
	p1, err := pat.DFAPartialMatch(ctx, epol, "elep", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: ws,
	})
	if err != nil {
		t.Fatalf("DFAPartialMatch chunk 1 failed: %v", err)
	}
	ps1, hasPS1 := p1.PartialSpan()
	if p1.Outcome() != pcre.PartialOutcomePartial || !hasPS1 || ps1 != pcre.NewSpan(0, 4) {
		t.Fatalf("unexpected chunk 1 outcome: %+v", p1)
	}
	if _, hasMatch := p1.Match(); hasMatch {
		t.Errorf("expected Match() to be false on PartialOutcomePartial")
	}
	if lb, hasLB := p1.LookbehindOffset(); !hasLB || lb != 0 {
		t.Errorf("LookbehindOffset() = (%d, %v), want (0, true)", lb, hasLB)
	}
	if sc, ok := p1.StartCharOffset(); !ok || sc != 0 {
		t.Errorf("p1.StartCharOffset() = (%d, %v), want (0, true)", sc, ok)
	}
	if lc, ok := p1.LeftCharOffset(); !ok || lc != 0 {
		t.Errorf("p1.LeftCharOffset() = (%d, %v), want (0, true)", lc, ok)
	}
	if rc, ok := p1.RightCharOffset(); !ok || rc != 4 {
		t.Errorf("p1.RightCharOffset() = (%d, %v), want (4, true)", rc, ok)
	}
	if cp, ok := p1.CopiedSubject(); ok || cp != nil {
		t.Errorf("p1.CopiedSubject() = (%q, %v), want (nil, false)", cp, ok)
	}

	// Second chunk "ha" with DFAMatchRestart also yields a partial match.
	p2, err := pat.DFAPartialMatchBytes(ctx, epol, []byte("ha"), pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Restart:   true,
		Workspace: ws,
	})
	if err != nil {
		t.Fatalf("DFAPartialMatch chunk 2 failed: %v", err)
	}
	ps2, hasPS2 := p2.PartialSpan()
	if p2.Outcome() != pcre.PartialOutcomePartial || !hasPS2 || ps2 != pcre.NewSpan(0, 2) {
		t.Fatalf("unexpected chunk 2 outcome: %+v", p2)
	}

	// Final chunk "nt!" with DFAMatchRestart completes the match at end of "nt".
	m3, ok, err := pat.DFAMatch(ctx, epol, "nt!", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	})
	if err != nil {
		t.Fatalf("DFAMatch chunk 3 failed: %v", err)
	}
	if !ok || m3.Count() != 1 || m3.Span() != pcre.NewSpan(0, 2) {
		t.Fatalf("unexpected chunk 3 complete match: ok=%v res=%+v", ok, m3)
	}

	// DFAMatch and DFAPartialMatch with lookbehind, complete match, and no-match outcomes.
	patLB, err := pcre.Compile(ctx, cpol, `(?<=foo)bar`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?<=foo)bar) failed: %v", err)
	}
	mLB, ok, err := patLB.DFAMatch(ctx, epol, "xxfoobar!", pcre.DFAMatchConfig{})
	if err != nil || !ok {
		t.Fatalf("DFAMatch((?<=foo)bar, \"xxfoobar!\") = (%v, %v)", ok, err)
	}
	if mLB.StartCharOffset() != 5 || mLB.LeftCharOffset() != 2 || mLB.RightCharOffset() != 8 {
		t.Fatalf("mLB offsets = (start=%d, left=%d, right=%d), want (5, 2, 8)",
			mLB.StartCharOffset(), mLB.LeftCharOffset(), mLB.RightCharOffset())
	}

	pLBPart, err := patLB.DFAPartialMatch(ctx, epol, "xxfoob", pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft})
	if err != nil || pLBPart.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("DFAPartialMatch(xxfoob) = (%+v, %v), want Partial", pLBPart, err)
	}
	if lb, ok := pLBPart.LookbehindOffset(); !ok || lb != 2 {
		t.Fatalf("pLBPart.LookbehindOffset() = (%d, %v), want (2, true)", lb, ok)
	}
	if sc, ok := pLBPart.StartCharOffset(); !ok || sc != 5 {
		t.Fatalf("pLBPart.StartCharOffset() = (%d, %v), want (5, true)", sc, ok)
	}
	if lc, ok := pLBPart.LeftCharOffset(); !ok || lc != 2 {
		t.Fatalf("pLBPart.LeftCharOffset() = (%d, %v), want (2, true)", lc, ok)
	}
	if rc, ok := pLBPart.RightCharOffset(); !ok || rc != 6 {
		t.Fatalf("pLBPart.RightCharOffset() = (%d, %v), want (6, true)", rc, ok)
	}

	pLBComp, err := patLB.DFAPartialMatchBytes(ctx, epol, []byte("xxfoobar!"), pcre.DFAPartialMatchConfig{
		Mode:               pcre.PartialSoft,
		CopyMatchedSubject: true,
	})
	if err != nil || pLBComp.Outcome() != pcre.PartialOutcomeComplete {
		t.Fatalf("DFAPartialMatchBytes(xxfoobar!) = (%+v, %v), want Complete", pLBComp, err)
	}
	compM, hasCompM := pLBComp.Match()
	if !hasCompM || compM.Span() != pcre.NewSpan(5, 8) {
		t.Fatalf("pLBComp.Match() = (%+v, %v), want [5,8]", compM, hasCompM)
	}
	if ps, ok := pLBComp.PartialSpan(); ok || ps != pcre.UnsetSpan() {
		t.Fatalf("pLBComp.PartialSpan() = (%+v, %v), want (UnsetSpan, false)", ps, ok)
	}
	if lb, ok := pLBComp.LookbehindOffset(); ok || lb != 0 {
		t.Fatalf("pLBComp.LookbehindOffset() = (%d, %v), want (0, false)", lb, ok)
	}
	if sc, ok := pLBComp.StartCharOffset(); !ok || sc != 5 {
		t.Fatalf("pLBComp.StartCharOffset() = (%d, %v), want (5, true)", sc, ok)
	}
	if lc, ok := pLBComp.LeftCharOffset(); !ok || lc != 2 {
		t.Fatalf("pLBComp.LeftCharOffset() = (%d, %v), want (2, true)", lc, ok)
	}
	if rc, ok := pLBComp.RightCharOffset(); !ok || rc != 8 {
		t.Fatalf("pLBComp.RightCharOffset() = (%d, %v), want (8, true)", rc, ok)
	}
	if cp, ok := pLBComp.CopiedSubject(); !ok || string(cp) != "xxfoobar!" {
		t.Fatalf("pLBComp.CopiedSubject() = (%q, %v), want (\"xxfoobar!\", true)", cp, ok)
	}

	pNoMatch, err := patLB.DFAPartialMatch(ctx, epol, "zzzz", pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft})
	if err != nil || pNoMatch.Outcome() != pcre.PartialOutcomeNoMatch {
		t.Fatalf("DFAPartialMatch(zzzz) = (%+v, %v), want NoMatch", pNoMatch, err)
	}
	if _, ok := pNoMatch.Match(); ok {
		t.Fatalf("pNoMatch.Match() = true, want false")
	}
	if ps, ok := pNoMatch.PartialSpan(); ok || ps != pcre.UnsetSpan() {
		t.Fatalf("pNoMatch.PartialSpan() = (%+v, %v), want (UnsetSpan, false)", ps, ok)
	}
	if lb, ok := pNoMatch.LookbehindOffset(); ok || lb != 0 {
		t.Fatalf("pNoMatch.LookbehindOffset() = (%d, %v), want (0, false)", lb, ok)
	}
	if sc, ok := pNoMatch.StartCharOffset(); ok || sc != 0 {
		t.Fatalf("pNoMatch.StartCharOffset() = (%d, %v), want (0, false)", sc, ok)
	}
	if lc, ok := pNoMatch.LeftCharOffset(); ok || lc != 0 {
		t.Fatalf("pNoMatch.LeftCharOffset() = (%d, %v), want (0, false)", lc, ok)
	}
	if rc, ok := pNoMatch.RightCharOffset(); ok || rc != 0 {
		t.Fatalf("pNoMatch.RightCharOffset() = (%d, %v), want (0, false)", rc, ok)
	}
	if cp, ok := pNoMatch.CopiedSubject(); ok || cp != nil {
		t.Fatalf("pNoMatch.CopiedSubject() = (%q, %v), want (nil, false)", cp, ok)
	}
}

func TestDFACallouts(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `a(?C1)b|a(?C"tag")c`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	var seenNums []uint32
	var seenStrings []string
	res, ok, err := pat.DFAMatch(ctx, epol, "ac", pcre.DFAMatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			if v.StartMatchChanged() || v.BacktrackOccurred() || v.NeverBacktrack() {
				t.Errorf("DFA callout flags = (startMatchChanged=%v, backtrack=%v, neverBacktrack=%v), want all false",
					v.StartMatchChanged(), v.BacktrackOccurred(), v.NeverBacktrack())
			}
			if s, hasStr := v.CalloutString(); hasStr {
				seenStrings = append(seenStrings, s)
			} else {
				seenNums = append(seenNums, v.CalloutNumber())
			}
			// Fail the first branch (number 1), allow the string callout branch.
			if _, hasStr := v.CalloutString(); v.CalloutNumber() == 1 && !hasStr {
				return pcre.CalloutFail()
			}
			return pcre.CalloutPass()
		},
	})
	if err != nil {
		t.Fatalf("DFAMatch with callout failed: %v", err)
	}
	if !ok || res.Count() != 1 || res.Span() != pcre.NewSpan(0, 2) {
		t.Fatalf("unexpected DFAMatch callout result: ok=%v res=%+v", ok, res)
	}
	if len(seenNums) != 1 || seenNums[0] != 1 || len(seenStrings) != 1 || seenStrings[0] != "tag" {
		t.Errorf("unexpected callouts recorded: nums=%v strings=%v", seenNums, seenStrings)
	}

	// CalloutAbort aborts immediately with ErrCalloutAbort.
	_, _, err = pat.DFAMatch(ctx, epol, "ab", pcre.DFAMatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			return pcre.CalloutAbort(-99)
		},
	})
	if !errors.Is(err, pcre.ErrCalloutAbort) {
		t.Fatalf("expected ErrCalloutAbort, got %v", err)
	}
}

func TestDFARuntimeErrorsAndInvalidConfig(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	checkRuntimeKind := func(t *testing.T, err error, want pcre.PatternRuntimeErrorKind) {
		t.Helper()
		if !errors.Is(err, pcre.ErrPatternRuntime) {
			t.Fatalf("expected ErrPatternRuntime (%v), got %v", want, err)
		}
		var pre *pcre.PatternRuntimeError
		if !errors.As(err, &pre) || pre.Kind != want {
			t.Fatalf("expected PatternRuntimeErrorKind %v, got %+v", want, err)
		}
	}

	// 1. RuntimeErrorDFAUItem: (*ACCEPT) in DFA mode.
	patAccept, err := pcre.Compile(ctx, cpol, `a(*ACCEPT)b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	_, _, err = patAccept.DFAMatch(ctx, epol, "ab", pcre.DFAMatchConfig{})
	checkRuntimeKind(t, err, pcre.RuntimeErrorDFAUItem)

	// 2. RuntimeErrorDFAUItem: backreference in UTF-8 mode.
	patUTFRef, err := pcre.Compile(ctx, cpol, `(a)\1`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	_, _, err = patUTFRef.DFAMatch(ctx, epol, "aa", pcre.DFAMatchConfig{})
	checkRuntimeKind(t, err, pcre.RuntimeErrorDFAUItem)

	// 3. RuntimeErrorDFAUCond: capture-group conditional in DFA mode.
	patCond, err := pcre.Compile(ctx, cpol, `(a)?(?(1)b|c)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	_, _, err = patCond.DFAMatch(ctx, epol, "ab", pcre.DFAMatchConfig{})
	checkRuntimeKind(t, err, pcre.RuntimeErrorDFAUCond)

	// 4. RuntimeErrorDFAUInvalidUTF: OptMatchInvalidUTF in DFA mode.
	patInvalidUTF, err := pcre.Compile(ctx, cpol, `a`, pcre.CompileConfig{UTF: true, MatchInvalidUTF: true})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	_, _, err = patInvalidUTF.DFAMatch(ctx, epol, "a", pcre.DFAMatchConfig{})
	checkRuntimeKind(t, err, pcre.RuntimeErrorDFAUInvalidUTF)

	// 5. RuntimeErrorDFABadRestart: DFAMatchRestart on fresh uninitialized workspace.
	patSimple, err := pcre.Compile(ctx, cpol, `abc`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	_, _, err = patSimple.DFAMatch(ctx, epol, "abc", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: pcre.NewDFAWorkspace(100),
	})
	checkRuntimeKind(t, err, pcre.RuntimeErrorDFABadRestart)

	// 6. RuntimeErrorDFARecurse: subroutine/recursion overflowing internal 500-span localOffsets.
	patRec, err := pcre.Compile(ctx, cpol, `(?1)(a+)`, pcre.CompileConfig{
		NoAutoPossess: true,
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	_, _, err = patRec.DFAMatch(ctx, epol, strings.Repeat("a", 505), pcre.DFAMatchConfig{})
	checkRuntimeKind(t, err, pcre.RuntimeErrorDFARecurse)

	// 7. RuntimeErrorDFAWSSize: workspace smaller than minimum 3 active states.
	_, _, err = patSimple.DFAMatch(ctx, epol, "abc", pcre.DFAMatchConfig{
		Workspace: pcre.NewDFAWorkspace(2),
	})
	checkRuntimeKind(t, err, pcre.RuntimeErrorDFAWSSize)

	// 8. ErrPatternRuntime (RuntimeErrorDFABadRestart): DFAMatchRestart without Workspace.
	_, _, err = patSimple.DFAMatch(ctx, epol, "abc", pcre.DFAMatchConfig{
		Restart: true,
	})
	checkRuntimeKind(t, err, pcre.RuntimeErrorDFABadRestart)

	// 9. ErrInvalidConfig: negative StartOffset or negative MaxResults.
	_, _, err = patSimple.DFAMatch(ctx, epol, "abc", pcre.DFAMatchConfig{
		StartOffset: -1,
	})
	if !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for negative StartOffset, got %v", err)
	}
	_, _, err = patSimple.DFAMatch(ctx, epol, "abc", pcre.DFAMatchConfig{
		MaxResults: pcre.SomeInt(-1),
	})
	if !errors.Is(err, pcre.ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for negative MaxResults, got %v", err)
	}
}

type cancelAfterNContext struct {
	context.Context
	remaining int
}

func (c *cancelAfterNContext) Err() error {
	if c.remaining > 0 {
		c.remaining--
		return nil
	}
	return context.Canceled
}

func TestDFAResourceLimitsAndContextCancellation(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	patRec, err := pcre.Compile(ctx, cpol, `a(?R)?z`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	polWork, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](2),
		MaxDepth:       pcre.BoundedLimit[uint64](100),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](1 << 20),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy failed: %v", err)
	}
	_, _, err = patRec.DFAMatch(ctx, polWork, "aaaaazzzzz", pcre.DFAMatchConfig{})
	if !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for MaxWork, got %v", err)
	}

	polDepth, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](10000),
		MaxDepth:       pcre.BoundedLimit[uint64](2),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](1 << 20),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy failed: %v", err)
	}
	_, _, err = patRec.DFAMatch(ctx, polDepth, "aaaaazzzzz", pcre.DFAMatchConfig{})
	if !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for MaxDepth, got %v", err)
	}

	polMem, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](10000),
		MaxDepth:       pcre.BoundedLimit[uint64](100),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](1024),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy failed: %v", err)
	}
	_, _, err = patRec.DFAMatch(ctx, polMem, "aaaaazzzzz", pcre.DFAMatchConfig{
		MaxResults: pcre.SomeInt(500),
	})
	if !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("expected ErrLimitExceeded for MaxMemoryBytes, got %v", err)
	}

	cctx, cancel := context.WithCancel(ctx)
	cancel()
	_, _, err = patRec.DFAMatch(cctx, pcre.DefaultExecPolicy(), "az", pcre.DFAMatchConfig{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Cancellation during startBits and firstCU prefilter scans after passing the entry check.
	patBits, err := pcre.Compile(ctx, cpol, `[ac]`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile([ac]) failed: %v", err)
	}
	_, _, err = patBits.DFAMatch(&cancelAfterNContext{Context: ctx, remaining: 1}, pcre.DefaultExecPolicy(), strings.Repeat("b", 200_000), pcre.DFAMatchConfig{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during startBits prefilter scan, got %v", err)
	}

	patFirstCU, err := pcre.Compile(ctx, cpol, `ab`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(ab) failed: %v", err)
	}
	_, _, err = patFirstCU.DFAMatch(&cancelAfterNContext{Context: ctx, remaining: 1}, pcre.DefaultExecPolicy(), strings.Repeat("x", 200_000), pcre.DFAMatchConfig{})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during firstCU prefilter scan, got %v", err)
	}
}

func TestQuantifiedSubroutineLoweringVMAndDFA(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// Unbounded {2,}+ leaves the first 2 OP_RECURSE iterations unwrapped,
	// whereas bounded {2,3}+ wraps the entire repeat atomically.
	// On "aabcd" with (?1) = (abc|a|b), {2,3}+ commits "a"+"abc" (length 4) in
	// both VM and DFA and fails trailing "cd\z", while {2,}+ allows Copy 2 to
	// take "a" (0..2), Copy 3+ to possessively consume "b" (2..3), and "cd\z" to match (3..5).
	patSubUnbounded, err := pcre.Compile(ctx, cpol, `(?(DEFINE)(abc|a|b))^(?1){2,}+cd\z`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patSubUnbounded) failed: %v", err)
	}
	if ok, err := patSubUnbounded.Matches(ctx, epol, "aabcd", pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("VM Matches(patSubUnbounded, \"aabcd\") = (%v, %v), want (true, nil)", ok, err)
	}
	if res, ok, err := patSubUnbounded.DFAMatch(ctx, epol, "aabcd", pcre.DFAMatchConfig{}); err != nil || !ok {
		t.Fatalf("DFAMatch(patSubUnbounded, \"aabcd\") = (%v, %v), want (true, nil)", ok, err)
	} else if sp, has := res.At(0); !has || sp != pcre.NewSpan(0, 5) {
		t.Fatalf("DFAMatch(patSubUnbounded, \"aabcd\") At(0) = (%+v, %v), want 0..5", sp, has)
	}

	patSubBounded, err := pcre.Compile(ctx, cpol, `(?(DEFINE)(abc|a|b))^(?1){2,3}+cd\z`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patSubBounded) failed: %v", err)
	}
	if ok, err := patSubBounded.Matches(ctx, epol, "aabcd", pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("VM Matches(patSubBounded, \"aabcd\") = (%v, %v), want (false, nil)", ok, err)
	}
	if _, ok, err := patSubBounded.DFAMatch(ctx, epol, "aabcd", pcre.DFAMatchConfig{}); err != nil || ok {
		t.Fatalf("DFAMatch(patSubBounded, \"aabcd\") = (%v, %v), want (false, nil)", ok, err)
	}

	// Empty-matching quantified subroutine uses SBRA empty-match termination in both VM and DFA.
	patSubEmpty, err := pcre.Compile(ctx, cpol, `(?(DEFINE)(|a))^(?1)*b\z`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patSubEmpty) failed: %v", err)
	}
	for _, subj := range []string{"b", "aab"} {
		if ok, err := patSubEmpty.Matches(ctx, epol, subj, pcre.MatchConfig{}); err != nil || !ok {
			t.Fatalf("VM Matches(patSubEmpty, %q) = (%v, %v), want (true, nil)", subj, ok, err)
		}
		if res, ok, err := patSubEmpty.DFAMatch(ctx, epol, subj, pcre.DFAMatchConfig{}); err != nil || !ok {
			t.Fatalf("DFAMatch(patSubEmpty, %q) = (%v, %v), want (true, nil)", subj, ok, err)
		} else if sp, has := res.At(0); !has || sp != pcre.NewSpan(0, len(subj)) {
			t.Fatalf("DFAMatch(patSubEmpty, %q) At(0) = (%+v, %v), want 0..%d", subj, sp, has, len(subj))
		}
	}
}

func TestDFAResourceAccountingAndBoundedScans(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	unlim := pcre.UnlimitedExecPolicy()

	tightWork, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](5),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(tightWork) failed: %v", err)
	}

	// 1. DFA \X over long combining-mark sequences and regional indicators charges work.
	patExtUni, err := pcre.Compile(ctx, cpol, `^\X`, pcre.CompileConfig{UTF: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile(^\\X) failed: %v", err)
	}
	longCombining := "a" + strings.Repeat("\u0300", 4096)
	if _, _, err := patExtUni.DFAMatch(ctx, tightWork, longCombining, pcre.DFAMatchConfig{NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("DFAMatch(\\X combining marks) under tightWork = %v, want ErrLimitExceeded", err)
	}
	patExtUniUnanchored, err := pcre.Compile(ctx, cpol, `\X`, pcre.CompileConfig{UTF: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile(\\X) failed: %v", err)
	}
	longRI := strings.Repeat("\U0001F1FA\U0001F1F8", 2048)
	if _, _, err := patExtUniUnanchored.DFAMatch(ctx, tightWork, longRI, pcre.DFAMatchConfig{StartOffset: len(longRI) - 8, NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("DFAMatch(\\X regional indicators) under tightWork = %v, want ErrLimitExceeded", err)
	}

	// 2. DFA literal, start-bits prefilter, and backward \b 0x80 continuation scans under OptUTF with DFAMatchNoUTFCheck are bounded by MaxWork.
	patPrefilter, err := pcre.Compile(ctx, cpol, `needle`, pcre.CompileConfig{UTF: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile(needle) failed: %v", err)
	}
	if _, _, err := patPrefilter.DFAMatch(ctx, tightWork, strings.Repeat("x", 65536)+"needle", pcre.DFAMatchConfig{NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("DFAMatch(literal prefilter scan) under tightWork = %v, want ErrLimitExceeded", err)
	}
	patStartBits, err := pcre.Compile(ctx, cpol, `[nq]eedle`, pcre.CompileConfig{UTF: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile([nq]eedle) failed: %v", err)
	}
	if _, _, err := patStartBits.DFAMatch(ctx, tightWork, strings.Repeat("x", 65536)+"needle", pcre.DFAMatchConfig{NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("DFAMatch(startBits prefilterStep scan) under tightWork = %v, want ErrLimitExceeded", err)
	}
	patWordB, err := pcre.Compile(ctx, cpol, `\ba`, pcre.CompileConfig{UTF: true, NoUTFCheck: true})
	if err != nil {
		t.Fatalf("Compile(\\ba) failed: %v", err)
	}
	badContBeforeA := append([]byte{'x'}, bytes.Repeat([]byte{0x80}, 8192)...)
	badContBeforeA = append(badContBeforeA, 'a')
	if _, _, err := patWordB.DFAMatchBytes(ctx, tightWork, badContBeforeA, pcre.DFAMatchConfig{
		StartOffset: len(badContBeforeA) - 1,
		Anchored:    true,
		NoUTFCheck:  true,
	}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("DFAMatch(\\ba backward 0x80 scan) under tightWork = %v, want ErrLimitExceeded", err)
	}

	// 3. (*LIMIT_HEAP=0) in DFA allows base stack-equivalent RWS (30720B = 7680 int32s, fitting 2 recursion frames)
	// and fails when heap expansion is needed (3rd recursion frame on "abc"), whereas caller MaxMemoryBytes isolates pooled baseRWS.
	patLimHeap0, err := pcre.Compile(ctx, cpol, `(*LIMIT_HEAP=0)^((.)(?1)|.)$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patLimHeap0) failed: %v", err)
	}
	if _, ok, err := patLimHeap0.DFAMatch(ctx, unlim, "ab", pcre.DFAMatchConfig{}); err != nil || !ok {
		t.Fatalf("DFAMatch(patLimHeap0, \"ab\") = (%v, %v), want (true, nil)", ok, err)
	}
	_, _, err = patLimHeap0.DFAMatch(ctx, unlim, "abc", pcre.DFAMatchConfig{})
	var le *pcre.LimitError
	if !errors.As(err, &le) || le.Kind != pcre.LimitMemory || !le.FromPatternDirective || le.Limit != 0 {
		t.Fatalf("DFAMatch(patLimHeap0, \"abc\") = %v, want LimitMemory(FromPatternDirective=true, Limit=0)", err)
	}

	// Prime dfaBaseRWSPool via UnlimitedExecPolicy, then verify tight caller policy (MaxMemoryBytes=8000:
	// fits 6144B ws + <=1600B offsets, leaving 256B < 3984B needed by dfaOpOnce) shrinks baseSize rather
	// than coasting on pooled baseRWS during a non-matching atomic group (where spans never allocate).
	patOnce, err := pcre.Compile(ctx, cpol, `^(?>a)z`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patOnce) failed: %v", err)
	}
	for range 8 {
		if _, ok, err := patOnce.DFAMatch(ctx, unlim, "az", pcre.DFAMatchConfig{}); err != nil || !ok {
			t.Fatalf("prime DFAMatch(patOnce) failed: ok=%v err=%v", ok, err)
		}
	}
	mem8000Pol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](8000),
	})
	_, _, err = patOnce.DFAMatch(ctx, mem8000Pol, "ax", pcre.DFAMatchConfig{})
	if !errors.As(err, &le) || le.Kind != pcre.LimitMemory || le.FromPatternDirective || le.Limit != 8000 {
		t.Fatalf("DFAMatch(patOnce, \"ax\") under MaxMemoryBytes=8000 after pool prime = %v, want LimitMemory(FromPatternDirective=false, Limit=8000)", err)
	}

	// Post-match pre-allocation memory check for DFAMatchCopyMatchedSubject and spans:
	// MaxMemoryBytes=8000 fits 6144B temporary ws + offsets (1600B on 64-bit, 800B on 32-bit) at entry;
	// after matching, temporary ws is released and without DFAMatchCopyMatchedSubject
	// offsets + 1 span <= 8000B succeeds, while DFAMatchCopyMatchedSubject
	// on a 7506B subject (> 8000B on both 32-bit and 64-bit) fails at the post-match guard.
	mem8000CopyPol, _ := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](8000),
	})
	copySubj7506 := "needle" + strings.Repeat("x", 7500)
	if _, ok, err := patPrefilter.DFAMatch(ctx, mem8000CopyPol, copySubj7506, pcre.DFAMatchConfig{}); err != nil || !ok {
		t.Fatalf("DFAMatch(without copy, 7506B) under MaxMemoryBytes=8000 = (%v, %v), want (true, nil)", ok, err)
	}
	if _, _, err := patPrefilter.DFAMatch(ctx, mem8000CopyPol, copySubj7506, pcre.DFAMatchConfig{
		CopyMatchedSubject: true,
	}); !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
		t.Fatalf("DFAMatch(DFAMatchCopyMatchedSubject, 7506B) under MaxMemoryBytes=8000 = %v, want LimitMemory", err)
	}

	// 4. DFA active-state and duplicate-state inner loops charge work and check mid-scan cancellation
	// via prefilterStep even on short subjects with wide active-state sets.
	var wideBranches []string
	for i := range 40 {
		wideBranches = append(wideBranches, "a*b"+string(rune('A'+i)))
	}
	patWideDFA, err := pcre.Compile(ctx, cpol, `^(?:`+strings.Join(wideBranches, "|")+`)`, pcre.CompileConfig{
		NoStartOptimize: true,
		NoAutoPossess:   true,
	})
	if err != nil {
		t.Fatalf("Compile(patWideDFA) failed: %v", err)
	}
	// On 400 'a's + 'c', outer subject steps = 402 (< 5*4096), while inner active-state + dedup
	// steps across 40 distinct a* states = 400 * (40 + 40*39/2) = 328,000 (> 5*4096), so tightWork
	// (MaxWork=5) is exceeded ONLY via the inner active-state/dedup prefilterStep ticks.
	if _, _, err := patWideDFA.DFAMatch(ctx, tightWork, strings.Repeat("a", 400)+"c", pcre.DFAMatchConfig{}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("DFAMatch(wide active states) under tightWork = %v, want ErrLimitExceeded", err)
	}
	// On 2 'a's + 'c', outer subject steps = 3 (<< 64), while inner active-state + dedup steps > 800 (>= 64),
	// so mid-scan cancellation triggers specifically inside the active-state/dedup loop.
	midDFACancel := &countdownCancelContext{Context: ctx, remaining: 1}
	if _, _, err := patWideDFA.DFAMatch(midDFACancel, unlim, "aac", pcre.DFAMatchConfig{}); !errors.Is(err, context.Canceled) || midDFACancel.remaining != 0 {
		t.Fatalf("DFAMatch(wide active states) mid-scan cancel = %v (remaining=%d), want context.Canceled", err, midDFACancel.remaining)
	}
}

func TestDFAMaxResultsBoundsWorkspaceOwnershipAndRecursionReuse(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()
	unlim := pcre.UnlimitedExecPolicy()

	patSimple, err := pcre.Compile(ctx, cpol, `^abcd`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(^abcd) failed: %v", err)
	}

	// 1. MaxResults overflow and boundary validation across all 4 DFA entry points.
	testWordBytes := 4 << (^uintptr(0) >> 63)
	maxDFAResults := math.MaxInt / (2 * testWordBytes)
	for _, badMax := range []int{math.MaxInt, maxDFAResults + 1, -1, math.MinInt} {
		if _, _, err := patSimple.DFAMatch(ctx, epol, "abcd", pcre.DFAMatchConfig{MaxResults: pcre.SomeInt(badMax)}); !errors.Is(err, pcre.ErrInvalidConfig) {
			t.Fatalf("DFAMatch(MaxResults=%d) = %v, want ErrInvalidConfig", badMax, err)
		}
		if _, _, err := patSimple.DFAMatchBytes(ctx, epol, []byte("abcd"), pcre.DFAMatchConfig{MaxResults: pcre.SomeInt(badMax)}); !errors.Is(err, pcre.ErrInvalidConfig) {
			t.Fatalf("DFAMatchBytes(MaxResults=%d) = %v, want ErrInvalidConfig", badMax, err)
		}
		if _, err := patSimple.DFAPartialMatch(ctx, epol, "ab", pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft, MaxResults: pcre.SomeInt(badMax)}); !errors.Is(err, pcre.ErrInvalidConfig) {
			t.Fatalf("DFAPartialMatch(MaxResults=%d) = %v, want ErrInvalidConfig", badMax, err)
		}
		if _, err := patSimple.DFAPartialMatchBytes(ctx, epol, []byte("ab"), pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft, MaxResults: pcre.SomeInt(badMax)}); !errors.Is(err, pcre.ErrInvalidConfig) {
			t.Fatalf("DFAPartialMatchBytes(MaxResults=%d) = %v, want ErrInvalidConfig", badMax, err)
		}
	}

	// Exact boundary MaxResults == maxDFAResults passes ConfigError validation and fails pre-allocation LimitMemory.
	mem8192Pol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](8192),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(8192) failed: %v", err)
	}
	var le *pcre.LimitError
	_, _, err = patSimple.DFAMatch(ctx, mem8192Pol, "abcd", pcre.DFAMatchConfig{
		MaxResults: pcre.SomeInt(maxDFAResults),
	})
	if !errors.As(err, &le) || le.Kind != pcre.LimitMemory || le.Phase != pcre.PhaseMatch || le.FromPatternDirective || le.Limit != 8192 {
		t.Fatalf("DFAMatch(MaxResults=maxDFAResults) under 8192B = %v, want LimitMemory(8192)", err)
	}

	// Zero-value &DFAWorkspace{} must NOT be mutated or allocated when offsetsBytes exceeds remaining memory budget.
	mem6500Pol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](6500),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(6500) failed: %v", err)
	}
	zeroWS := &pcre.DFAWorkspace{}
	for attempt := range 2 {
		_, _, err = patSimple.DFAMatch(ctx, mem6500Pol, "abcd", pcre.DFAMatchConfig{
			Workspace:  zeroWS,
			MaxResults: pcre.SomeInt(100),
		})
		if !errors.As(err, &le) || le.Kind != pcre.LimitMemory {
			t.Fatalf("attempt %d: DFAMatch(zeroWS, 6500B) = %v, want LimitMemory", attempt, err)
		}
		if zeroWS.HasAllocatedBufForTest() {
			t.Fatalf("attempt %d: zeroWS buffer was allocated despite failing pre-allocation LimitMemory", attempt)
		}
	}

	// 2. Foreign DFAWorkspace passed with DFAMatchRestart is rejected without panicking or clobbering ws.
	largePat, err := pcre.Compile(ctx, cpol, `^`+strings.Repeat("a", 60), pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(largePat) failed: %v", err)
	}
	if largePat.DFACodeLenForTest() <= patSimple.DFACodeLenForTest()+40 {
		t.Fatalf("expected largePat code (%d) >> patSimple code (%d)", largePat.DFACodeLenForTest(), patSimple.DFACodeLenForTest())
	}

	wsForeign := pcre.NewDFAWorkspace(200)
	partLarge, err := largePat.DFAPartialMatch(ctx, epol, strings.Repeat("a", 50), pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: wsForeign,
	})
	if err != nil || partLarge.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("largePat.DFAPartialMatch = (%+v, %v), want Partial", partLarge, err)
	}

	checkBadRestart := func(err error, wantOff int) {
		t.Helper()
		var pre *pcre.PatternRuntimeError
		if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFABadRestart || pre.SubjectOffset != wantOff {
			t.Fatalf("got err=%v, want PatternRuntimeError{Kind: RuntimeErrorDFABadRestart, SubjectOffset: %d}", err, wantOff)
		}
	}

	_, _, err = patSimple.DFAMatch(ctx, epol, "bcd", pcre.DFAMatchConfig{
		Restart:     true,
		StartOffset: 1,
		Workspace:   wsForeign,
	})
	checkBadRestart(err, 1)
	_, _, err = patSimple.DFAMatchBytes(ctx, epol, []byte("bcd"), pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: wsForeign,
	})
	checkBadRestart(err, 0)
	_, err = patSimple.DFAPartialMatch(ctx, epol, "bc", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Restart:   true,
		Workspace: wsForeign,
	})
	checkBadRestart(err, 0)
	_, err = patSimple.DFAPartialMatchBytes(ctx, epol, []byte("bc"), pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Restart:   true,
		Workspace: wsForeign,
	})
	checkBadRestart(err, 0)

	// Rejected foreign restarts must leave wsForeign intact so largePat can still complete its streaming match.
	remRes, ok, err := largePat.DFAMatch(ctx, epol, strings.Repeat("a", 10), pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: wsForeign,
	})
	if err != nil || !ok || remRes.Span() != pcre.NewSpan(0, 10) {
		t.Fatalf("largePat restart after rejected foreign calls = (ok=%v, res=%+v, err=%v), want [0,10]", ok, remRes, err)
	}

	// Same-length foreign pattern (saved PC 2 is in-bounds for patSameLen, so only ws.pat != p catches it).
	patSameLen, err := pcre.Compile(ctx, cpol, `^axcd`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(^axcd) failed: %v", err)
	}
	wsSameLen := pcre.NewDFAWorkspace(100)
	if pRes, err := patSimple.DFAPartialMatch(ctx, epol, "a", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: wsSameLen,
	}); err != nil || pRes.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("patSimple partial(\"a\") failed: %+v, %v", pRes, err)
	}
	_, _, err = patSameLen.DFAMatch(ctx, epol, "xcd", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: wsSameLen,
	})
	checkBadRestart(err, 0)

	// Reusing a workspace on another pattern WITHOUT DFAMatchRestart on a prefilter-skipped subject
	// resets ws.savedCount = 0 and rebinds ws.pat, preventing stale in-bounds PC (2 < len(prefilterPat.dfa.code))
	// from falsely matching "yz" on prefilterPat ("xyz") without ever matching 'x'.
	prefilterPat, err := pcre.Compile(ctx, cpol, `xyz`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(xyz) failed: %v", err)
	}
	wsSwitch := pcre.NewDFAWorkspace(200)
	if pRes, err := patSimple.DFAPartialMatch(ctx, epol, "a", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: wsSwitch,
	}); err != nil || pRes.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("patSimple partial setup failed: %+v, %v", pRes, err)
	}
	if _, ok, err := prefilterPat.DFAMatch(ctx, epol, "bbb", pcre.DFAMatchConfig{Workspace: wsSwitch}); err != nil || ok {
		t.Fatalf("prefilterPat non-restart DFAMatch = (%v, %v), want (false, nil)", ok, err)
	}
	_, _, err = prefilterPat.DFAMatch(ctx, epol, "yz", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: wsSwitch,
	})
	checkBadRestart(err, 0)
	_, _, err = patSimple.DFAMatch(ctx, epol, "bcd", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: wsSwitch,
	})
	checkBadRestart(err, 0)

	// 3. Corrupted active-state PC offsets (across both workspace banks and non-zero state slots) are rejected.
	patTwoState, err := pcre.Compile(ctx, cpol, `^abcd|^abef`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(^abcd|^abef) failed: %v", err)
	}
	codeLen := int32(patTwoState.DFACodeLenForTest())
	for _, partialPrefix := range []string{"a", "ab"} {
		for _, badOff := range []int32{0, codeLen, -codeLen, codeLen + 5, math.MinInt32} {
			wsCorrupt := pcre.NewDFAWorkspace(100)
			if pRes, err := patTwoState.DFAPartialMatch(ctx, epol, partialPrefix, pcre.DFAPartialMatchConfig{
				Mode:      pcre.PartialSoft,
				Workspace: wsCorrupt,
			}); err != nil || pRes.Outcome() != pcre.PartialOutcomePartial {
				t.Fatalf("setup partial(%q) failed: %+v, %v", partialPrefix, pRes, err)
			}
			pcre.CorruptDFAWorkspaceActiveOffsetForTest(wsCorrupt, 1, badOff)
			_, _, err = patTwoState.DFAMatch(ctx, epol, "cd", pcre.DFAMatchConfig{
				Restart:   true,
				Workspace: wsCorrupt,
			})
			checkBadRestart(err, 0)
		}
	}

	// 4. DFA recursion offset buffer reuse across sequential recursions, nested isolation, and idle reclamation.
	patSeqRec, err := pcre.Compile(ctx, cpol, `^(?:(a)(?1)?b)+$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patSeqRec) failed: %v", err)
	}
	seqSubj := strings.Repeat("ab", 50)
	wsRec := pcre.NewDFAWorkspace(1000)
	if res, ok, err := patSeqRec.DFAMatch(ctx, epol, seqSubj, pcre.DFAMatchConfig{Workspace: wsRec}); err != nil || !ok || res.Span() != pcre.NewSpan(0, len(seqSubj)) {
		t.Fatalf("DFAMatch(patSeqRec) = (ok=%v, res=%+v, err=%v), want [0,%d]", ok, res, err, len(seqSubj))
	}
	allocs := testing.AllocsPerRun(20, func() {
		_, ok, err := patSeqRec.DFAMatch(ctx, epol, seqSubj, pcre.DFAMatchConfig{
			Workspace:  wsRec,
			MaxResults: pcre.SomeInt(2),
		})
		if err != nil || !ok {
			t.Fatalf("DFAMatch(patSeqRec) in AllocsPerRun failed: ok=%v err=%v", ok, err)
		}
	})
	if allocs > 10 {
		t.Fatalf("DFAMatch(patSeqRec, 50 sequential recursions) allocated %.1f objects/run, want <= 10 with buffer reuse", allocs)
	}

	// Nested + multi-match recursion frame isolation: outer recursion retains multiple candidate offsets while inner recursion runs.
	patNestedRec, err := pcre.Compile(ctx, cpol, `^((a(?1)?b|a)+)c$`, pcre.CompileConfig{
		NoAutoPossess: true,
	})
	if err != nil {
		t.Fatalf("Compile(patNestedRec) failed: %v", err)
	}
	for _, subj := range []string{"ac", "abac", "aabbac", "aaabbbac"} {
		vmOk, err := patNestedRec.Matches(ctx, epol, subj, pcre.MatchConfig{})
		if err != nil || !vmOk {
			t.Fatalf("VM Matches(%q) = (%v, %v), want (true, nil)", subj, vmOk, err)
		}
		dfaRes, dfaOk, err := patNestedRec.DFAMatch(ctx, epol, subj, pcre.DFAMatchConfig{})
		if err != nil || !dfaOk || dfaRes.Span() != pcre.NewSpan(0, len(subj)) {
			t.Fatalf("DFAMatch(%q) = (ok=%v, res=%+v, err=%v), want [0,%d]", subj, dfaOk, dfaRes, err, len(subj))
		}
	}

	// Idle recursion offset buffers are reclaimed when subsequent RWS expansion needs budget headroom:
	// ((a)(?1)|b) on "aabc" allocates baseRWS (30720B) + 2 dfaRecOffsetBufs, then returns both buffers to freeRecOffsets;
	// 8 nested atomic groups then overflow baseRWS into moreWorkspace, which succeeds under reclaimBudget only when idle rec buffers are reclaimed.
	patRecThenOnce, err := pcre.Compile(ctx, cpol, `^((a)(?1)|b)(?>(?>(?>(?>(?>(?>(?>(?>c))))))))$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patRecThenOnce) failed: %v", err)
	}
	// Prime dfaBaseRWSPool so baseRWS uses the full 30720B block.
	if _, ok, err := patRecThenOnce.DFAMatch(ctx, unlim, "aabc", pcre.DFAMatchConfig{}); err != nil || !ok {
		t.Fatalf("prime patRecThenOnce failed: ok=%v err=%v", ok, err)
	}
	reclaimBudget := uint64(30720 + 4*testWordBytes + 2*1005*testWordBytes + 100)
	reclaimPol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](reclaimBudget),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(%d) failed: %v", reclaimBudget, err)
	}
	wsOnce := pcre.NewDFAWorkspace(200)
	if res, ok, err := patRecThenOnce.DFAMatch(ctx, reclaimPol, "aabc", pcre.DFAMatchConfig{
		Workspace:  wsOnce,
		MaxResults: pcre.SomeInt(2),
	}); err != nil || !ok || res.Span() != pcre.NewSpan(0, 4) {
		t.Fatalf("DFAMatch(patRecThenOnce) under %dB = (ok=%v, res=%+v, err=%v), want [0,4]", reclaimBudget, ok, res, err)
	}

	// 5. Consolidated class/backreference repeat emission and optional-CR start-bits study parity.
	for _, tc := range []struct {
		expr string
		cfg  pcre.CompileConfig
		subj string
		want pcre.Span
	}{
		{expr: `[ab]*c`, subj: "xxabbc", want: pcre.NewSpan(2, 6)},
		{expr: `[ab]?c`, subj: "xxc", want: pcre.NewSpan(2, 3)},
		{expr: `[ab]{0,2}c`, subj: "xxbc", want: pcre.NewSpan(2, 4)},
		{expr: `[ab]{2,3}c`, subj: "xxabbc", want: pcre.NewSpan(2, 6)},
		{expr: `[ab]{0}c`, subj: "xxabc", want: pcre.NewSpan(4, 5)},
		{expr: `[\p{L}]{0,2}!`, cfg: pcre.CompileConfig{UTF: true}, subj: "123!", want: pcre.NewSpan(3, 4)},
		{expr: `[\p{L}]*!`, cfg: pcre.CompileConfig{UTF: true}, subj: "123αβ!", want: pcre.NewSpan(3, 8)},
		{expr: `α+!`, cfg: pcre.CompileConfig{UTF: true, Caseless: true}, subj: "xxΑα!", want: pcre.NewSpan(2, 7)},
		{expr: `\R+!`, cfg: pcre.CompileConfig{UTF: true}, subj: "x\r\n\n!", want: pcre.NewSpan(1, 5)},
		{expr: `\X{2}!`, cfg: pcre.CompileConfig{UTF: true}, subj: "e\u0301a!", want: pcre.NewSpan(0, 5)},
		{expr: `(a)\1{0}b`, subj: "xxab", want: pcre.NewSpan(2, 4)},
	} {
		pat, err := pcre.Compile(ctx, cpol, tc.expr, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		res, ok, err := pat.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{})
		if err != nil || !ok || res.Span() != tc.want {
			t.Fatalf("DFAMatch(%q, %q) = (ok=%v, span=%+v, err=%v), want %+v", tc.expr, tc.subj, ok, res.Span(), err, tc.want)
		}
	}
	for _, posExpr := range []string{`^\d++\d$`, `^\p{L}++\p{L}$`} {
		patPos, err := pcre.Compile(ctx, cpol, posExpr, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", posExpr, err)
		}
		subj := "123"
		if strings.Contains(posExpr, `\p`) {
			subj = "αβγ"
		}
		if _, ok, err := patPos.DFAMatch(ctx, epol, subj, pcre.DFAMatchConfig{}); err != nil || ok {
			t.Fatalf("DFAMatch(%q, %q) = (%v, %v), want (false, nil)", posExpr, subj, ok, err)
		}
	}
	for _, expr := range []string{`(a)\1*cde`, `(a)\1+cde`, `(a)\1?cde`, `(a)\1{2,3}cde`} {
		pat, err := pcre.Compile(ctx, cpol, expr, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", expr, err)
		}
		// Short subject "ac" (< minLen 4 computed across dfaOpRef + dfaOpCR*) fast-fails cleanly without DFAUItem.
		if _, ok, err := pat.DFAMatch(ctx, epol, "ac", pcre.DFAMatchConfig{}); err != nil || ok {
			t.Fatalf("DFAMatch(%q, \"ac\") = (%v, %v), want (false, nil)", expr, ok, err)
		}
		// Long enough subject reaches dfaOpRef at offset 3 and reports RuntimeErrorDFAUItem.
		_, _, err = pat.DFAMatch(ctx, epol, "xxaaacde", pcre.DFAMatchConfig{})
		var pre *pcre.PatternRuntimeError
		if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFAUItem || pre.SubjectOffset != 3 {
			t.Fatalf("DFAMatch(%q, \"xxaaacde\") = %v, want RuntimeErrorDFAUItem at offset 3", expr, err)
		}
	}
}

func TestDFARepeatLoweringBoundsAndWordcharAutoPossess(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. Unbounded assertion repeats, possessive single-repeat (?(DEFINE)...)/(?(FALSE)...),
	// and DFA start-bitmap study edge cases (empty alternatives, nullable + groups, UTF-8 classes).
	for _, tc := range []struct {
		expr    string
		cfg     pcre.CompileConfig
		subj    string
		wantOK  bool
		wantSpn pcre.Span
	}{
		{expr: `(?=a)+ab`, subj: "xxab", wantOK: true, wantSpn: pcre.NewSpan(2, 4)},
		{expr: `(?=a)+ab`, subj: "xxac", wantOK: false},
		{expr: `(?!b)*ab`, subj: "xxab", wantOK: true, wantSpn: pcre.NewSpan(2, 4)},
		{expr: `(?<=x)+ab`, subj: "xab", wantOK: true, wantSpn: pcre.NewSpan(1, 3)},
		{expr: `(?<=x)+ab`, subj: "yab", wantOK: false},
		{expr: `(?(DEFINE)(?<d>[0-9])){1}+(?&d){2}`, subj: "ab12cd", wantOK: true, wantSpn: pcre.NewSpan(2, 4)},
		{expr: `(?(VERSION>=999)x){1}+a`, subj: "a", wantOK: true, wantSpn: pcre.NewSpan(0, 1)},
		{expr: `(?:|ac)b`, subj: "acb", wantOK: true, wantSpn: pcre.NewSpan(0, 3)},
		{expr: `(?:)b`, subj: "xxb", wantOK: true, wantSpn: pcre.NewSpan(2, 3)},
		{expr: `(?=.*X)X$`, subj: "X", wantOK: true, wantSpn: pcre.NewSpan(0, 1)},
		{expr: `(?(?=abc)d|e)`, subj: "e", wantOK: true, wantSpn: pcre.NewSpan(0, 1)},
		{expr: `(a*)+b`, subj: "b", wantOK: true, wantSpn: pcre.NewSpan(0, 1)},
		{expr: `[a\xe9]`, cfg: pcre.CompileConfig{UTF: true}, subj: "é", wantOK: true, wantSpn: pcre.NewSpan(0, 2)},
		{expr: `[^\x{100}a]`, cfg: pcre.CompileConfig{UTF: true}, subj: "b", wantOK: true, wantSpn: pcre.NewSpan(0, 1)},
		{expr: `[\xe9\x{100}]`, cfg: pcre.CompileConfig{UTF: true}, subj: "\u0100", wantOK: true, wantSpn: pcre.NewSpan(0, 2)},
	} {
		pat, err := pcre.Compile(ctx, cpol, tc.expr, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		res, ok, err := pat.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{})
		if err != nil || ok != tc.wantOK || (ok && res.Span() != tc.wantSpn) {
			t.Fatalf("DFAMatch(%q, %q) = (ok=%v, span=%+v, err=%v), want (ok=%v, span=%+v)",
				tc.expr, tc.subj, ok, res.Span(), err, tc.wantOK, tc.wantSpn)
		}
	}

	// \K before a character class must still report RuntimeErrorDFAUItem even when subject lacks class bytes.
	patBsKClass, err := pcre.Compile(ctx, cpol, `\K[ab]`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(\\K[ab]) failed: %v", err)
	}
	var pre *pcre.PatternRuntimeError
	if _, _, err := patBsKClass.DFAMatch(ctx, epol, "xyz", pcre.DFAMatchConfig{}); !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFAUItem {
		t.Fatalf("DFAMatch(\\K[ab], \"xyz\") = %v, want RuntimeErrorDFAUItem", err)
	}

	// 2. Custom character table marking 0xFF as a word byte must not falsely auto-possessify \xff+ before \w.
	spec := pcre.DefaultTableSpec()
	spec.Props[0xFF] = pcre.CharProps{Word: true, Lower: true, Graph: true, Print: true}
	tbl, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables(0xFF word) failed: %v", err)
	}
	patFFWord, err := pcre.Compile(ctx, cpol, `\xff+\w`, pcre.CompileConfig{Tables: tbl})
	if err != nil {
		t.Fatalf("Compile(\\xff+\\w) failed: %v", err)
	}
	resFF, ok, err := patFFWord.DFAMatchBytes(ctx, epol, []byte{0xFF, 0xFF}, pcre.DFAMatchConfig{})
	if err != nil || !ok || resFF.Span() != pcre.NewSpan(0, 2) {
		t.Fatalf("DFAMatchBytes(\\xff+\\w, {0xff, 0xff}) = (ok=%v, span=%+v, err=%v), want [0, 2]", ok, resFF.Span(), err)
	}

	// 3. Nested bounded group/subroutine repeats fail fast before allocation under both budgeted and unlimited policies.
	nestedGroupPat := `((?:a){65535}){65535}`
	var le *pcre.LimitError
	if _, err := pcre.Compile(ctx, cpol, nestedGroupPat, pcre.CompileConfig{}); !errors.As(err, &le) || le.Phase != pcre.PhaseCompile || le.Kind != pcre.LimitMemory {
		t.Fatalf("Compile(%q, DefaultCompilePolicy) = %v, want LimitMemory", nestedGroupPat, err)
	}
	var ce *pcre.CompileError
	if _, err := pcre.Compile(ctx, pcre.UnlimitedCompilePolicy(), nestedGroupPat, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrPatternTooLarge || ce.Offset != len(nestedGroupPat) {
		t.Fatalf("Compile(%q, UnlimitedCompilePolicy) = %v (ce=%+v), want CompileErrPatternTooLarge at offset %d", nestedGroupPat, err, ce, len(nestedGroupPat))
	}
	nestedSubPat := `((a)(?2){65535}){65535}`
	if _, err := pcre.Compile(ctx, cpol, nestedSubPat, pcre.CompileConfig{}); !errors.As(err, &le) || le.Phase != pcre.PhaseCompile || le.Kind != pcre.LimitMemory {
		t.Fatalf("Compile(%q, DefaultCompilePolicy) = %v, want LimitMemory", nestedSubPat, err)
	}
	if _, err := pcre.Compile(ctx, pcre.UnlimitedCompilePolicy(), nestedSubPat, pcre.CompileConfig{}); !errors.As(err, &ce) || ce.Code != pcre.CompileErrPatternTooLarge || ce.Offset != len(nestedSubPat) {
		t.Fatalf("Compile(%q, UnlimitedCompilePolicy) = %v (ce=%+v), want CompileErrPatternTooLarge at offset %d", nestedSubPat, err, ce, len(nestedSubPat))
	}

	// 4. Conditional minimum-length study, quantified (*ACCEPT), and backreference minimum-length bounds in DFA.
	for _, tc := range []struct {
		expr    string
		subj    string
		wantOK  bool
		wantSpn pcre.Span
	}{
		{expr: `(?(VERSION>=1)x|abcdef)`, subj: "x", wantOK: true, wantSpn: pcre.NewSpan(0, 1)},
		{expr: `(?(DEFINE)((?(R)x|ab)))(?:(?1)|abcdef)`, subj: "x", wantOK: true, wantSpn: pcre.NewSpan(0, 1)},
		{expr: `(?(R)abcdef)`, subj: "", wantOK: true, wantSpn: pcre.NewSpan(0, 0)},
		{expr: `(*ACCEPT){0}b`, subj: "b", wantOK: true, wantSpn: pcre.NewSpan(0, 1)},
		{expr: `(*ACCEPT:m){0}b`, subj: "b", wantOK: true, wantSpn: pcre.NewSpan(0, 1)},
	} {
		p, err := pcre.Compile(ctx, cpol, tc.expr, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		res, ok, err := p.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{})
		if err != nil || ok != tc.wantOK || (ok && res.Span() != tc.wantSpn) {
			t.Fatalf("DFAMatch(%q, %q) = (ok=%v, span=%+v, err=%v), want (ok=%v, span=%+v)",
				tc.expr, tc.subj, ok, res.Span(), err, tc.wantOK, tc.wantSpn)
		}
	}

	// Numbered, named, and duplicate-named backreferences enforce exact minimum length before DFA_UITEM.
	patBackref6, err := pcre.Compile(ctx, cpol, `(abc)\1`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((abc)\\1) failed: %v", err)
	}
	if _, ok, err := patBackref6.DFAMatch(ctx, epol, "abc", pcre.DFAMatchConfig{}); err != nil || ok {
		t.Fatalf("DFAMatch((abc)\\1, \"abc\") = (ok=%v, err=%v), want (false, nil)", ok, err)
	}
	if _, _, err := patBackref6.DFAMatch(ctx, epol, "abcabc", pcre.DFAMatchConfig{}); !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFAUItem {
		t.Fatalf("DFAMatch((abc)\\1, \"abcabc\") = %v, want RuntimeErrorDFAUItem", err)
	}
	wsLarge := pcre.NewDFAWorkspace(4000)
	for _, tc := range []struct {
		expr     string
		cfg      pcre.CompileConfig
		subj     string
		wantKind pcre.PatternRuntimeErrorKind
	}{
		{expr: `(?<foo>abc)\k<foo>`, subj: "abcabc", wantKind: pcre.RuntimeErrorDFAUItem},
		{expr: `(?J)(?:(?<n>a)|(?<n>b))\k<n>`, subj: "aa", wantKind: pcre.RuntimeErrorDFAUItem},
		{expr: `(?1)(?(DEFINE)(a\Kbc))`, subj: "ab", wantKind: pcre.RuntimeErrorDFAUItem},
		{expr: strings.Repeat("()", 128) + `(a\Kbc)\129`, subj: "abc", wantKind: pcre.RuntimeErrorDFAUItem},
		{expr: strings.Repeat("()", 129) + `(?(129)a\Kbc|a\Kbd)`, subj: "ab", wantKind: pcre.RuntimeErrorDFAUCond},
		{expr: `^a\K\Cb`, cfg: pcre.CompileConfig{UTF: true}, subj: "ab", wantKind: pcre.RuntimeErrorDFAUItem},
		{expr: `^[abc]\K\C`, cfg: pcre.CompileConfig{UTF: true}, subj: "a", wantKind: pcre.RuntimeErrorDFAUItem},
		{expr: `(?J)(?<n>a\Kbc)` + strings.Repeat("()", 128) + `(?<n>def)\k<n>`, subj: "abf", wantKind: pcre.RuntimeErrorDFAUItem},
	} {
		p, err := pcre.Compile(ctx, cpol, tc.expr, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		if _, _, err := p.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{Workspace: wsLarge}); !errors.As(err, &pre) || pre.Kind != tc.wantKind {
			t.Fatalf("DFAMatch(%q, %q) = %v, want %v", tc.expr, tc.subj, err, tc.wantKind)
		}
	}

	// 5. Start-bitmap caseless-pair firstCU promotion, minMinLen clamping when findDFAMinLength aborts,
	// once-fudge subroutine recursion propagation, and group/backref/subroutine min-length memoization.
	patCaselessPair, err := pcre.Compile(ctx, cpol, `(?:a|A)*a`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?:a|A)*a) failed: %v", err)
	}
	if res, ok, err := patCaselessPair.DFAMatch(ctx, epol, "a", pcre.DFAMatchConfig{}); err != nil || !ok || res.Span() != pcre.NewSpan(0, 1) {
		t.Fatalf("DFAMatch((?:a|A)*a, \"a\") = (ok=%v, span=%+v, err=%v), want [0, 1]", ok, res.Span(), err)
	}
	abortCallout := func(pcre.CalloutView) pcre.CalloutAction { return pcre.CalloutAbort(1) }
	for _, tc := range []struct {
		expr string
		cfg  pcre.CompileConfig
		subj string
	}{
		{expr: `^(?C1)[abc]\C`, cfg: pcre.CompileConfig{UTF: true}, subj: ""},
		{expr: `^(?C1)[aA]b`, subj: "bx"},
	} {
		p, err := pcre.Compile(ctx, cpol, tc.expr, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		if _, ok, err := p.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{Callout: abortCallout}); err != nil || ok {
			t.Fatalf("DFAMatch(%q, %q) with abort callout = (ok=%v, err=%v), want prefilter skip (false, nil)", tc.expr, tc.subj, ok, err)
		}
	}

	for _, tc := range []struct {
		expr string
		cfg  pcre.CompileConfig
		subj string
	}{
		{expr: `^a\K\Cb`, cfg: pcre.CompileConfig{UTF: true}, subj: "a"},
		{expr: `^[abc]\K\C`, cfg: pcre.CompileConfig{UTF: true}, subj: ""},
		{expr: `(bbb|a\K(?:(?1)))`, subj: "ab"},
		{expr: `(a\Kbc){1005}`, subj: "abc"},
		{expr: `(a\Kbc)` + strings.Repeat(`\1`, 1005), subj: "abc"},
		{expr: `(a\Kbc)(?:(?1)){1005}`, subj: "abc"},
		{expr: `a\K` + strings.Repeat("b", 1005), subj: "ab"},
	} {
		p, err := pcre.Compile(ctx, cpol, tc.expr, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.expr, err)
		}
		if _, ok, err := p.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{}); err != nil || ok {
			t.Fatalf("DFAMatch(%q, %q) = (ok=%v, err=%v), want (false, nil)", tc.expr, tc.subj, ok, err)
		}
	}
}

func TestDFAPossessiveZeroLengthAndLookbehindOffsets(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// 1. Possessive subpattern (a|)++ requires >=1 non-empty subpattern match when allowZero is false,
	// whereas (a|)*+ allows zero non-empty matches.
	patPlusPos, err := pcre.Compile(ctx, cpol, `^(a|)++\w`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(^(a|)++\\w) failed: %v", err)
	}
	if _, ok, err := patPlusPos.DFAMatch(ctx, epol, "bbb", pcre.DFAMatchConfig{}); err != nil || ok {
		t.Fatalf("DFAMatch(^(a|)++\\w, \"bbb\") = (ok=%v, err=%v), want (false, nil)", ok, err)
	}
	if res, ok, err := patPlusPos.DFAMatch(ctx, epol, "aaaab", pcre.DFAMatchConfig{}); err != nil || !ok || res.Span() != pcre.NewSpan(0, 5) {
		t.Fatalf("DFAMatch(^(a|)++\\w, \"aaaab\") = (ok=%v, span=%+v, err=%v), want [0, 5)", ok, res.Span(), err)
	}

	patStarPos, err := pcre.Compile(ctx, cpol, `^(a|)*+\w`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(^(a|)*+\\w) failed: %v", err)
	}
	if res, ok, err := patStarPos.DFAMatch(ctx, epol, "bbb", pcre.DFAMatchConfig{}); err != nil || !ok || res.Span() != pcre.NewSpan(0, 1) {
		t.Fatalf("DFAMatch(^(a|)*+\\w, \"bbb\") = (ok=%v, span=%+v, err=%v), want [0, 1)", ok, res.Span(), err)
	}

	// 2. UTF-8 word boundary LeftCharOffset steps back to the UTF-8 lead byte (not a continuation byte).
	patUTFWB, err := pcre.Compile(ctx, cpol, `\bX`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(\\bX, UTF) failed: %v", err)
	}
	resUTFWB, ok, err := patUTFWB.DFAMatch(ctx, epol, "\u0300Xoanon", pcre.DFAMatchConfig{})
	if err != nil || !ok || resUTFWB.StartCharOffset() != 2 || resUTFWB.LeftCharOffset() != 0 {
		t.Fatalf("DFAMatch(\\bX, \"\\u0300Xoanon\") = (ok=%v, start=%d, left=%d, err=%v), want (true, start=2, left=0)",
			ok, resUTFWB.StartCharOffset(), resUTFWB.LeftCharOffset(), err)
	}

	patUCPWB, err := pcre.Compile(ctx, cpol, `\b...\B`, pcre.CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatalf("Compile(\\b...\\B, UTF|UCP) failed: %v", err)
	}
	resUCPWB, ok, err := patUCPWB.DFAMatch(ctx, epol, "!À++ÁÂ", pcre.DFAMatchConfig{})
	if err != nil || !ok || resUCPWB.StartCharOffset() != 3 || resUCPWB.LeftCharOffset() != 1 {
		t.Fatalf("DFAMatch(\\b...\\B, \"!À++ÁÂ\") = (ok=%v, start=%d, left=%d, err=%v), want (true, start=3, left=1)",
			ok, resUCPWB.StartCharOffset(), resUCPWB.LeftCharOffset(), err)
	}

	// 3. Zero-length lookbehind branches treat missing OP_REVERSE as 0 lookbehind length.
	for _, patStr := range []string{`(?<=abc|)`, `(?<=|abc)`} {
		pLB, err := pcre.Compile(ctx, cpol, patStr, pcre.CompileConfig{EndAnchored: true})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", patStr, err)
		}
		resLB, ok, err := pLB.DFAMatch(ctx, epol, "abcde", pcre.DFAMatchConfig{})
		if err != nil || !ok || resLB.StartCharOffset() != 5 || resLB.LeftCharOffset() != 2 {
			t.Fatalf("DFAMatch(%q, \"abcde\") = (ok=%v, start=%d, left=%d, err=%v), want (true, start=5, left=2)",
				patStr, ok, resLB.StartCharOffset(), resLB.LeftCharOffset(), err)
		}
	}

	patNestedLB, err := pcre.Compile(ctx, cpol, `(?<=(?=.(?<=x)))`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(nested lookbehind) failed: %v", err)
	}
	resABX, ok, err := patNestedLB.DFAMatch(ctx, epol, "abx", pcre.DFAMatchConfig{})
	if err != nil || !ok || resABX.StartCharOffset() != 2 || resABX.LeftCharOffset() != 2 {
		t.Fatalf("DFAMatch(nestedLB, \"abx\") = (ok=%v, start=%d, left=%d, err=%v), want (true, start=2, left=2)",
			ok, resABX.StartCharOffset(), resABX.LeftCharOffset(), err)
	}
	partAB, err := patNestedLB.DFAPartialMatch(ctx, epol, "ab", pcre.DFAPartialMatchConfig{Mode: pcre.PartialHard})
	lbAB, hasLBAB := partAB.LookbehindOffset()
	if err != nil || partAB.Outcome() != pcre.PartialOutcomePartial || !hasLBAB || lbAB != 2 {
		t.Fatalf("DFAPartialMatch(nestedLB, \"ab\") = (outcome=%v, lb=%d/%v, err=%v), want (Partial, lb=2)",
			partAB.Outcome(), lbAB, hasLBAB, err)
	}
	resBXYZ, ok, err := patNestedLB.DFAMatch(ctx, epol, "bxyz", pcre.DFAMatchConfig{})
	if err != nil || !ok || resBXYZ.StartCharOffset() != 1 || resBXYZ.LeftCharOffset() != 1 {
		t.Fatalf("DFAMatch(nestedLB, \"bxyz\") = (ok=%v, start=%d, left=%d, err=%v), want (true, start=1, left=1)",
			ok, resBXYZ.StartCharOffset(), resBXYZ.LeftCharOffset(), err)
	}

	// 4. Leading word boundary before ^ (including via ExtraMatchWord) does not mark the DFA program anchored,
	// so partial matching still inspects end_subject for a potential word boundary.
	patWordBOL, err := pcre.Compile(ctx, cpol, `^`, pcre.CompileConfig{
		MatchWord: true,
	})
	if err != nil {
		t.Fatalf("Compile(^, ExtraMatchWord) failed: %v", err)
	}
	partWordBOL, err := patWordBOL.DFAPartialMatch(ctx, epol, " ", pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft})
	psWordBOL, hasPSWordBOL := partWordBOL.PartialSpan()
	if err != nil || partWordBOL.Outcome() != pcre.PartialOutcomePartial || !hasPSWordBOL || psWordBOL != pcre.NewSpan(1, 1) {
		t.Fatalf("DFAPartialMatch(^+ExtraMatchWord, \" \") = (%+v, %v), want Partial [1, 1]", partWordBOL, err)
	}

	// 5. Non-UTF \C matches any single byte including '\n' in both VM (with starter bitmap) and DFA modes.
	patByteUnit, err := pcre.Compile(ctx, cpol, `\Cx`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(\\Cx) failed: %v", err)
	}
	mVM, ok, err := patByteUnit.Find(ctx, epol, "\nx", pcre.MatchConfig{})
	if err != nil || !ok || mVM.Span() != pcre.NewSpan(0, 2) {
		t.Fatalf("Find(\\Cx, \"\\nx\") = (%+v, %v, %v), want [0, 2]", mVM, ok, err)
	}
	mDFA, ok, err := patByteUnit.DFAMatch(ctx, epol, "\nx", pcre.DFAMatchConfig{})
	if err != nil || !ok || mDFA.Span() != pcre.NewSpan(0, 2) {
		t.Fatalf("DFAMatch(\\Cx, \"\\nx\") = (%+v, %v, %v), want [0, 2]", mDFA, ok, err)
	}

	// 6. Zero-length negative lookbehind (?<!) under DFAMatchNotEmpty at StartOffset > 0
	// preserves StartMatch == 1 across all callouts and evaluates the zero-length lookbehind
	// branch at offset 1 without stepping backward past offset 1.
	patZeroLBWord, err := pcre.Compile(ctx, cpol, `(?<!)`, pcre.CompileConfig{
		Anchored:    true,
		AutoCallout: true,
		MatchWord:   true,
	})
	if err != nil {
		t.Fatalf("Compile((?<!), ExtraMatchWord|OptAutoCallout) failed: %v", err)
	}
	var zeroLBStarts []int
	_, ok, err = patZeroLBWord.DFAMatch(ctx, epol, "0", pcre.DFAMatchConfig{
		StartOffset: 1,
		NotEmpty:    true,
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			zeroLBStarts = append(zeroLBStarts, v.StartMatch())
			return pcre.CalloutPass()
		},
	})
	if err != nil || ok || !slices.Equal(zeroLBStarts, []int{1, 1, 1}) {
		t.Fatalf("DFAMatch((?<!)+ExtraMatchWord, \"0\"@1, DFAMatchNotEmpty) = (ok=%v, starts=%v, err=%v), want (false, [1 1 1], nil)",
			ok, zeroLBStarts, err)
	}
}

func TestDFAUTFQuantifiedDotUnicodeNewlines(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	collectSpans := func(r pcre.DFAMatchResult) []pcre.Span {
		out := make([]pcre.Span, r.Count())
		for i := range out {
			out[i], _ = r.At(i)
		}
		return out
	}

	// 1. UTF (with and without UCP) under NewlineAny and (*ANY): quantified '.' and '\N'
	// must stop before U+2028 (LS, 3 bytes), U+2029 (PS, 3 bytes), and U+0085 (NEL, 2 bytes).
	for _, optSet := range []struct {
		name string
		cfg  pcre.CompileConfig
		hdr  string
	}{
		{name: "OptUTF+NewlineAny", cfg: pcre.CompileConfig{UTF: true, Newline: pcre.NewlineAny}},
		{name: "OptUTF+OptUCP+NewlineAny", cfg: pcre.CompileConfig{UTF: true, UCP: true, Newline: pcre.NewlineAny}},
		{name: "HeaderUTFAny", cfg: pcre.CompileConfig{Newline: pcre.NewlineDefault}, hdr: "(*UTF)(*ANY)"},
	} {
		type spanCase struct {
			pat      string
			subj     string
			shortest bool
			wantOK   bool
			want     []pcre.Span
		}
		cases := []spanCase{
			{pat: `.+`, subj: "", wantOK: false},
			{pat: `.+`, subj: "\u2028", wantOK: false},
			{pat: `.+`, subj: "\u2029", wantOK: false},
			{pat: `.+`, subj: "\u0085", wantOK: false},
			{pat: `.+`, subj: "\u2028\u2029", wantOK: false},
			{pat: `.+`, subj: "a\u2028b", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 1)}},
			{pat: `.+`, subj: "ab\u2029cd", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 2)}},
			{pat: `.+`, subj: "\u2028ab\u2029", wantOK: true, want: []pcre.Span{pcre.NewSpan(3, 5)}},
			{pat: `.+`, subj: "é\u2028Ω", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 2)}},
			{pat: `.+?`, subj: "ab\u2028cd", shortest: true, wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 1)}},
			{pat: `.++`, subj: "\u2028", wantOK: false},
			{pat: `.++`, subj: "ab\u2028cd", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 2)}},
			{pat: `.*`, subj: "\u2028", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 0)}},
			{pat: `.*`, subj: "a\u2028b", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 1)}},
			{pat: `(*NO_AUTO_POSSESS).*`, subj: "a\u2028b", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 1), pcre.NewSpan(0, 0)}},
			{pat: `.?`, subj: "\u2028", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 0)}},
			{pat: `(*NO_AUTO_POSSESS).?`, subj: "a\u2029", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 1), pcre.NewSpan(0, 0)}},
			{pat: `.{2}`, subj: "a\u2028b", wantOK: false},
			{pat: `.{2}`, subj: "a\u2028bc", wantOK: true, want: []pcre.Span{pcre.NewSpan(4, 6)}},
			{pat: `.{1,3}`, subj: "\u2029", wantOK: false},
			{pat: `(*NO_AUTO_POSSESS).{1,3}`, subj: "ab\u2028cd", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 2), pcre.NewSpan(0, 1)}},
			{pat: `.{1,3}?`, subj: "ab\u2029cd", shortest: true, wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 1)}},
			{pat: `\N+`, subj: "\u2028", wantOK: false},
			{pat: `\N+`, subj: "\u2029", wantOK: false},
			{pat: `\N+`, subj: "a\u2028b", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 1)}},
			{pat: `\N*`, subj: "\u2029", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 0)}},
			{pat: `\N{2,4}`, subj: "a\u2028bcd\u2029", wantOK: true, want: []pcre.Span{pcre.NewSpan(4, 7)}},
			{pat: `a.+|.`, subj: "abc\u2028de", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 3), pcre.NewSpan(0, 1)}},
			{pat: `(*NO_AUTO_POSSESS)a.+|.`, subj: "abc\u2028de", wantOK: true, want: []pcre.Span{pcre.NewSpan(0, 3), pcre.NewSpan(0, 2), pcre.NewSpan(0, 1)}},
		}
		for _, tc := range cases {
			fullPat := optSet.hdr + tc.pat
			p, err := pcre.Compile(ctx, cpol, fullPat, optSet.cfg)
			if err != nil {
				t.Fatalf("%s Compile(%q) failed: %v", optSet.name, fullPat, err)
			}
			resStr, okStr, errStr := p.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{Shortest: tc.shortest})
			resBytes, okBytes, errBytes := p.DFAMatchBytes(ctx, epol, []byte(tc.subj), pcre.DFAMatchConfig{Shortest: tc.shortest})
			if errStr != nil || errBytes != nil {
				t.Fatalf("%s DFAMatch(%q, %q) err=(%v, %v)", optSet.name, fullPat, tc.subj, errStr, errBytes)
			}
			if okStr != tc.wantOK || okBytes != tc.wantOK {
				t.Fatalf("%s DFAMatch(%q, %q) ok=(%v, %v), want %v", optSet.name, fullPat, tc.subj, okStr, okBytes, tc.wantOK)
			}
			if tc.wantOK {
				gotStr := collectSpans(resStr)
				gotBytes := collectSpans(resBytes)
				if resStr.Count() != len(tc.want) || !slices.Equal(gotStr, tc.want) || !slices.Equal(gotBytes, tc.want) {
					t.Fatalf("%s DFAMatch(%q, %q) spans=(%v, %v) count=%d, want %v",
						optSet.name, fullPat, tc.subj, gotStr, gotBytes, resStr.Count(), tc.want)
				}
			}
		}
	}

	// 2. DOTALL control: OptDotAll lets '.' cross U+2028/U+2029, whereas '\N' still excludes them.
	patDotAll, err := pcre.Compile(ctx, cpol, `.+`, pcre.CompileConfig{
		UTF:     true,
		DotAll:  true,
		Newline: pcre.NewlineAny,
	})
	if err != nil {
		t.Fatalf("Compile(.+, OptUTF|OptDotAll, NewlineAny) failed: %v", err)
	}
	if res, ok, err := patDotAll.DFAMatch(ctx, epol, "a\u2028b\u2029c", pcre.DFAMatchConfig{}); err != nil || !ok || res.Span() != pcre.NewSpan(0, 9) {
		t.Fatalf("DFAMatch(.+ DOTALL, \"a\\u2028b\\u2029c\") = (%+v, %v, %v), want [0, 9]", res, ok, err)
	}

	patSlashNDotAll, err := pcre.Compile(ctx, cpol, `\N+`, pcre.CompileConfig{
		UTF:     true,
		DotAll:  true,
		Newline: pcre.NewlineAny,
	})
	if err != nil {
		t.Fatalf("Compile(\\N+, OptUTF|OptDotAll, NewlineAny) failed: %v", err)
	}
	if _, ok, err := patSlashNDotAll.DFAMatch(ctx, epol, "\u2028", pcre.DFAMatchConfig{}); err != nil || ok {
		t.Fatalf("DFAMatch(\\N+ DOTALL, \"\\u2028\") = (ok=%v, err=%v), want (false, nil)", ok, err)
	}
	if res, ok, err := patSlashNDotAll.DFAMatch(ctx, epol, "a\u2028b", pcre.DFAMatchConfig{}); err != nil || !ok || res.Span() != pcre.NewSpan(0, 1) {
		t.Fatalf("DFAMatch(\\N+ DOTALL, \"a\\u2028b\") = (%+v, %v, %v), want [0, 1]", res, ok, err)
	}

	// 3. Newline mode controls: under LF, CR, CRLF, AnyCRLF, and NUL, U+2028 and U+2029 are ordinary characters.
	for _, nl := range []pcre.NewlineMode{
		pcre.NewlineLF,
		pcre.NewlineCR,
		pcre.NewlineCRLF,
		pcre.NewlineAnyCRLF,
		pcre.NewlineNUL,
	} {
		for _, patStr := range []string{`.+`, `\N+`} {
			p, err := pcre.Compile(ctx, cpol, patStr, pcre.CompileConfig{
				UTF:     true,
				Newline: nl,
			})
			if err != nil {
				t.Fatalf("Compile(%q, nl=%v) failed: %v", patStr, nl, err)
			}
			res, ok, err := p.DFAMatch(ctx, epol, "a\u2028b\u2029c", pcre.DFAMatchConfig{})
			if err != nil || !ok || res.Span() != pcre.NewSpan(0, 9) {
				t.Fatalf("DFAMatch(%q, nl=%v, \"a\\u2028b\\u2029c\") = (%+v, %v, %v), want [0, 9]", patStr, nl, res, ok, err)
			}
		}
	}

	// 4. MaxResults truncation/overflow and partial matching on Unicode newlines.
	patMulti, err := pcre.Compile(ctx, cpol, `(*NO_AUTO_POSSESS).+`, pcre.CompileConfig{
		UTF:     true,
		Newline: pcre.NewlineAny,
	})
	if err != nil {
		t.Fatalf("Compile((*NO_AUTO_POSSESS).+) failed: %v", err)
	}
	truncRes, ok, err := patMulti.DFAMatch(ctx, epol, "ab\u2028cd", pcre.DFAMatchConfig{
		MaxResults: pcre.SomeInt(1),
	})
	if err != nil || !ok || truncRes.Count() != 1 || !truncRes.Overflow() || truncRes.Span() != pcre.NewSpan(0, 2) {
		t.Fatalf("DFAMatch(MaxResults=1, \"ab\\u2028cd\") = (count=%d, overflow=%v, span=%+v, ok=%v, err=%v), want (count=1, overflow=true, [0, 2], true, nil)",
			truncRes.Count(), truncRes.Overflow(), truncRes.Span(), ok, err)
	}

	patNeedB, err := pcre.Compile(ctx, cpol, `.+b`, pcre.CompileConfig{
		UTF:     true,
		Newline: pcre.NewlineAny,
	})
	if err != nil {
		t.Fatalf("Compile(.+b) failed: %v", err)
	}
	for _, pmode := range []pcre.PartialMode{pcre.PartialSoft, pcre.PartialHard} {
		pResStr, errStr := patNeedB.DFAPartialMatch(ctx, epol, "a\u2028", pcre.DFAPartialMatchConfig{Mode: pmode})
		pResBytes, errBytes := patNeedB.DFAPartialMatchBytes(ctx, epol, []byte("a\u2028"), pcre.DFAPartialMatchConfig{Mode: pmode})
		if errStr != nil || errBytes != nil || pResStr.Outcome() != pcre.PartialOutcomeNoMatch || pResBytes.Outcome() != pcre.PartialOutcomeNoMatch {
			t.Fatalf("DFAPartialMatch(.+b, \"a\\u2028\", %v) = (%+v/%v, %+v/%v), want NoMatch",
				pmode, pResStr, errStr, pResBytes, errBytes)
		}
	}
}

func TestDFANewlineLengthIsolationAcrossCircMAndAssertions(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	cases := []struct {
		name string
		pat  string
		cfg  pcre.CompileConfig
		subj string
	}{
		{
			name: "CircMClobberEODN_FalseMatchGuard",
			pat:  `(?m)(?:.|^^\Z)`,
			cfg:  pcre.CompileConfig{Newline: pcre.NewlineAnyCRLF},
			subj: "\r\n\n\n",
		},
		{
			name: "CircMClobberEODN_MissedMatchGuard",
			pat:  `(?:.|(?m:^)\Z)`,
			cfg:  pcre.CompileConfig{Newline: pcre.NewlineAnyCRLF},
			subj: "\n\r\n",
		},
		{
			name: "LookaheadDollarClobberOuterDollar_MissedMatchGuard",
			pat:  `(?:.|(?=\r$)$)`,
			cfg:  pcre.CompileConfig{Newline: pcre.NewlineAnyCRLF},
			subj: "\r\n",
		},
		{
			name: "NegLookbehindClobberOuterDollar_FalseMatchGuard",
			pat:  `(?:.|(?<!.)$)`,
			cfg:  pcre.CompileConfig{Newline: pcre.NewlineAnyCRLF},
			subj: "\r\n\n",
		},
		{
			name: "UTF3ByteLS_LookaheadClobberOuterEODN",
			pat:  `(?:.|(?=\n$)\Z)`,
			cfg:  pcre.CompileConfig{UTF: true, Newline: pcre.NewlineAny},
			subj: "\n\u2028",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
			if err != nil {
				t.Fatalf("Compile(%q): %v", tc.pat, err)
			}
			vmRes, vmOK, err := p.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
			if err != nil {
				t.Fatalf("Find(%q, %q): %v", tc.pat, tc.subj, err)
			}
			dfaRes, dfaOK, err := p.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{})
			if err != nil {
				t.Fatalf("DFAMatch(%q, %q): %v", tc.pat, tc.subj, err)
			}
			if dfaOK != vmOK {
				t.Fatalf("DFAMatch ok=%v, want %v (vm span=%v, dfa span=%v)", dfaOK, vmOK, vmRes.Span(), dfaRes.Span())
			}
			if vmOK && dfaRes.StartCharOffset() != vmRes.StartChar() {
				t.Fatalf("DFAMatch startChar=%d, want %d (vm span=%v, dfa span=%v)",
					dfaRes.StartCharOffset(), vmRes.StartChar(), vmRes.Span(), dfaRes.Span())
			}
			// Verify DFA spans at winning start offset include vmRes.Span().
			if vmOK {
				found := false
				for i := 0; i < dfaRes.Count(); i++ {
					if sp, ok := dfaRes.At(i); ok && sp == vmRes.Span() {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("DFAMatch spans at offset %d missing VM span %v (got primary %v, count=%d)",
						dfaRes.StartCharOffset(), vmRes.Span(), dfaRes.Span(), dfaRes.Count())
				}
			}

			// Force the 4,096-step LinearFallback threshold at offset 0 (~3^9 = 19,683 steps < 1ms
			// in standard VM) without altering tc.subj so eligible cases exercise LinearFallback DFA.
			lfPat, err := pcre.Compile(ctx, cpol, `(?:|\A|\G){9}z|`+tc.pat, tc.cfg)
			if err != nil {
				t.Fatalf("Compile(lf %q): %v", tc.pat, err)
			}
			vmLF, vmLFOK, err := lfPat.Find(ctx, epol, tc.subj, pcre.MatchConfig{})
			if err != nil {
				t.Fatalf("Find(base %q): %v", tc.pat, err)
			}
			gotLF, gotLFOK, err := lfPat.Find(ctx, epol, tc.subj, pcre.MatchConfig{LinearFallback: true})
			if err != nil {
				t.Fatalf("Find(LinearFallback %q): %v", tc.pat, err)
			}
			if gotLFOK != vmLFOK || (vmLFOK && gotLF.Span() != vmLF.Span()) {
				t.Fatalf("LinearFallback mismatch: got (%v, %v), want (%v, %v)", gotLF.Span(), gotLFOK, vmLF.Span(), vmLFOK)
			}
		})
	}
}

func TestDFAWorkspaceTypedBankRestartAndErrorInvalidation(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `alpha_[0-9]{2}(?=[0-9])[0-9]{2}_omega`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	ws := pcre.NewDFAWorkspace(16)

	// 1. Multi-chunk odd/even length streaming flips active/next banks cleanly.
	p1, err := pat.DFAPartialMatch(ctx, epol, "xx alpha_1", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: ws,
	})
	if err != nil || p1.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("chunk1 partial = (%v, %v), want PartialOutcomePartial", p1.Outcome(), err)
	}
	p2, err := pat.DFAPartialMatch(ctx, epol, "23", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Restart:   true,
		Workspace: ws,
	})
	if err != nil || p2.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("chunk2 restart partial = (%v, %v), want PartialOutcomePartial", p2.Outcome(), err)
	}
	r3, ok, err := pat.DFAMatch(ctx, epol, "4_omega!", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	})
	if err != nil || !ok || r3.Span() != pcre.NewSpan(0, 7) {
		t.Fatalf("chunk3 restart match = (%v, %v, %v), want [0,7)", r3.Span(), ok, err)
	}

	// 2. Hard runtime errors (work limit, WSSize, unsupported item, callout panic)
	// must invalidate savedCount while releasing workspace.inUse cleanly.
	seedPartial := func() {
		t.Helper()
		pr, perr := pat.DFAPartialMatch(ctx, epol, "alpha_99", pcre.DFAPartialMatchConfig{
			Mode:      pcre.PartialSoft,
			Workspace: ws,
		})
		if perr != nil || pr.Outcome() != pcre.PartialOutcomePartial {
			t.Fatalf("seedPartial failed: (%v, %v)", pr.Outcome(), perr)
		}
	}

	// (a) Work limit failure mid-Restart (inside nested lookahead) invalidates restart state.
	seedPartial()
	workPol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](1),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy: %v", err)
	}
	_, _, err = pat.DFAMatch(ctx, workPol, "99_omega", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	})
	var limErr *pcre.LimitError
	if !errors.As(err, &limErr) || limErr.Kind != pcre.LimitWork {
		t.Fatalf("expected LimitWork during restart, got %v", err)
	}
	_, _, err = pat.DFAMatch(ctx, epol, "99_omega", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	})
	var pre *pcre.PatternRuntimeError
	if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFABadRestart {
		t.Fatalf("restart after LimitWork = %v, want RuntimeErrorDFABadRestart", err)
	}

	// (b) Callout panic unwinds via dfaMatchExecGuarded, releases inUse, and invalidates restart.
	calloutPat, err := pcre.Compile(ctx, cpol, `ab(?C1)cd`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(calloutPat): %v", err)
	}
	prCall, err := calloutPat.DFAPartialMatch(ctx, epol, "a", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: ws,
	})
	if err != nil || prCall.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("calloutPat partial = (%v, %v)", prCall.Outcome(), err)
	}
	func() {
		defer func() {
			if rec := recover(); rec != "dfa-callout-boom" {
				t.Fatalf("recover = %v, want dfa-callout-boom", rec)
			}
		}()
		_, _, _ = calloutPat.DFAMatch(ctx, epol, "bcd", pcre.DFAMatchConfig{
			Restart:   true,
			Workspace: ws,
			Callout: func(pcre.CalloutView) pcre.CalloutAction {
				panic("dfa-callout-boom")
			},
		})
	}()
	if ws.MBRetainsPointersForTest() {
		t.Fatalf("workspace retained internal pointers after callout panic")
	}
	_, _, err = calloutPat.DFAMatch(ctx, epol, "bcd", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	})
	if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFABadRestart {
		t.Fatalf("restart after callout panic = %v, want RuntimeErrorDFABadRestart", err)
	}
	// Non-restart reuse must succeed cleanly (inUse was cleared).
	if res, ok, err := calloutPat.DFAMatch(ctx, epol, "abcd", pcre.DFAMatchConfig{Workspace: ws}); err != nil || !ok || res.Span() != pcre.NewSpan(0, 4) {
		t.Fatalf("fresh DFAMatch after panic = (%v, %v, %v), want [0,4)", res.Span(), ok, err)
	}

	// 3. Corrupted active-bank state offsets (0, +codeLen, -codeLen) are rejected.
	codeLen := int32(pat.DFACodeLenForTest())
	for _, badOff := range []int32{0, codeLen, -codeLen} {
		seedPartial()
		pcre.CorruptDFAWorkspaceActiveOffsetForTest(ws, 0, badOff)
		_, _, err = pat.DFAMatch(ctx, epol, "99_omega", pcre.DFAMatchConfig{
			Restart:   true,
			Workspace: ws,
		})
		if !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFABadRestart {
			t.Fatalf("CorruptDFAWorkspaceActiveOffsetForTest(%d) = %v, want RuntimeErrorDFABadRestart", badOff, err)
		}
	}

	// 4. Same-*Pattern non-Restart calls that exit in prefilter, OffsetLimit, or
	// pre-exec UTF-8 validation must invalidate any prior stream's saved restart
	// state (matching NoStartOptimize rather than splicing two streams).
	anchPat, err := pcre.Compile(ctx, cpol, `^xyz`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(^xyz): %v", err)
	}
	if pr, err := anchPat.DFAPartialMatch(ctx, epol, "x", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: ws,
	}); err != nil || pr.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("anchPat seed partial = (%v, %v)", pr.Outcome(), err)
	}
	// Non-Restart PartialSoft on "bbb" skips internalDFAMatch via anchored firstCU prefilter.
	if pr, err := anchPat.DFAPartialMatch(ctx, epol, "bbb", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: ws,
	}); err != nil || pr.Outcome() != pcre.PartialOutcomeNoMatch {
		t.Fatalf("anchPat non-restart \"bbb\" = (%v, %v), want NoMatch", pr.Outcome(), err)
	}
	if _, _, err := anchPat.DFAMatch(ctx, epol, "yz", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	}); !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFABadRestart {
		t.Fatalf("anchPat restart after prefilter NoMatch = %v, want RuntimeErrorDFABadRestart", err)
	}

	// Unanchored non-Restart DFAMatch prefilter skip and UTF-8 validation error on same *Pattern.
	utfPat, err := pcre.Compile(ctx, cpol, `xyz`, pcre.CompileConfig{UTF: true, UseOffsetLimit: true})
	if err != nil {
		t.Fatalf("Compile(xyz UTF): %v", err)
	}
	for _, breakStream := range []func(){
		func() {
			// Unanchored firstCU prefilter NoMatch.
			if _, ok, err := utfPat.DFAMatch(ctx, epol, "bbb", pcre.DFAMatchConfig{Workspace: ws}); err != nil || ok {
				t.Fatalf("utfPat non-restart \"bbb\" = (%v, %v), want (false, nil)", ok, err)
			}
		},
		func() {
			// OffsetLimit early exit before internalDFAMatch ('x' at 3 > OffsetLimit 1).
			if _, ok, err := utfPat.DFAMatch(ctx, epol, "bbbxyz", pcre.DFAMatchConfig{
				OffsetLimit: pcre.SomeInt(1),
				Workspace:   ws,
			}); err != nil || ok {
				t.Fatalf("utfPat OffsetLimit = (%v, %v), want (false, nil)", ok, err)
			}
		},
		func() {
			// Pre-exec invalid UTF-8 ConfigError.
			var ce *pcre.ConfigError
			if _, _, err := utfPat.DFAMatchBytes(ctx, epol, []byte{0xff}, pcre.DFAMatchConfig{Workspace: ws}); !errors.As(err, &ce) || ce.Kind != pcre.ConfigErrorInvalidUTF8 {
				t.Fatalf("utfPat invalid UTF-8 = %v, want ConfigErrorInvalidUTF8", err)
			}
		},
		func() {
			// Pre-dfaMatchInternal canceled context on DFAMatch.
			canceledCtx, cancel := context.WithCancel(ctx)
			cancel()
			if _, _, err := utfPat.DFAMatch(canceledCtx, epol, "bbb", pcre.DFAMatchConfig{Workspace: ws}); !errors.Is(err, context.Canceled) {
				t.Fatalf("utfPat canceled DFAMatch = %v, want context.Canceled", err)
			}
		},
		func() {
			// Pre-dfaMatchInternal zero PartialMode on DFAPartialMatch.
			var ce *pcre.ConfigError
			if _, err := utfPat.DFAPartialMatch(ctx, epol, "bbb", pcre.DFAPartialMatchConfig{Workspace: ws}); !errors.As(err, &ce) || ce.Kind != pcre.ConfigErrorInvalidOption {
				t.Fatalf("utfPat zero Mode DFAPartialMatch = %v, want ConfigErrorInvalidOption", err)
			}
		},
		func() {
			// Pre-dfaMatchInternal uninitialized ExecPolicy{} on DFAMatchBytes.
			var ce *pcre.ConfigError
			if _, _, err := utfPat.DFAMatchBytes(ctx, pcre.ExecPolicy{}, []byte("bbb"), pcre.DFAMatchConfig{Workspace: ws}); !errors.As(err, &ce) || ce.Kind != pcre.ConfigErrorInvalidPolicy {
				t.Fatalf("utfPat zero ExecPolicy DFAMatchBytes = %v, want ConfigErrorInvalidPolicy", err)
			}
		},
		func() {
			// Pre-dfaMatchInternal nil *Pattern on DFAPartialMatchBytes.
			var nilPat *pcre.Pattern
			var ce *pcre.ConfigError
			if _, err := nilPat.DFAPartialMatchBytes(ctx, epol, []byte("bbb"), pcre.DFAPartialMatchConfig{
				Mode:      pcre.PartialSoft,
				Workspace: ws,
			}); !errors.As(err, &ce) || ce.Kind != pcre.ConfigErrorInvalidOption {
				t.Fatalf("nilPat DFAPartialMatchBytes = %v, want ConfigErrorInvalidOption", err)
			}
		},
	} {
		if pr, err := utfPat.DFAPartialMatch(ctx, epol, "x", pcre.DFAPartialMatchConfig{
			Mode:      pcre.PartialSoft,
			Workspace: ws,
		}); err != nil || pr.Outcome() != pcre.PartialOutcomePartial {
			t.Fatalf("utfPat seed partial = (%v, %v)", pr.Outcome(), err)
		}
		breakStream()
		if _, _, err := utfPat.DFAMatch(ctx, epol, "yz", pcre.DFAMatchConfig{
			Restart:   true,
			Workspace: ws,
		}); !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFABadRestart {
			t.Fatalf("utfPat restart after non-restart exit = %v, want RuntimeErrorDFABadRestart", err)
		}
	}
}

func TestDFARecursionWorkspaceVirtualAndSingleVsThompsonParity(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	// 1. (*LIMIT_HEAP=0) allows 7 nested assertion frames (1004 virtual units each)
	// and 2 recursive subroutine frames (3000 virtual units each) in base_rws (7676
	// virtual units), rejecting the 8th assertion frame and the 3rd subroutine frame.
	pat7, err := pcre.Compile(ctx, cpol, `(*LIMIT_HEAP=0)(?=(?=(?=(?=(?=(?=(?=a))))))).`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat7): %v", err)
	}
	if _, ok, err := pat7.DFAMatch(ctx, epol, "a", pcre.DFAMatchConfig{}); err != nil || !ok {
		t.Fatalf("pat7 DFAMatch = (%v, %v), want (true, nil)", ok, err)
	}
	pat8, err := pcre.Compile(ctx, cpol, `(*LIMIT_HEAP=0)(?=(?=(?=(?=(?=(?=(?=(?=a)))))))).`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat8): %v", err)
	}
	_, _, err = pat8.DFAMatch(ctx, epol, "a", pcre.DFAMatchConfig{})
	var limErr *pcre.LimitError
	if !errors.As(err, &limErr) || limErr.Kind != pcre.LimitMemory || !limErr.FromPatternDirective {
		t.Fatalf("pat8 DFAMatch = %v, want pattern-directive LimitMemory", err)
	}

	patRec, err := pcre.Compile(ctx, cpol, `(*LIMIT_HEAP=0)^((.)(?1)|.)$`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patRec): %v", err)
	}
	if _, ok, err := patRec.DFAMatch(ctx, epol, "ab", pcre.DFAMatchConfig{}); err != nil || !ok {
		t.Fatalf("patRec DFAMatch(ab) = (%v, %v), want (true, nil)", ok, err)
	}
	_, _, err = patRec.DFAMatch(ctx, epol, "abc", pcre.DFAMatchConfig{})
	if !errors.As(err, &limErr) || limErr.Kind != pcre.LimitMemory || !limErr.FromPatternDirective {
		t.Fatalf("patRec DFAMatch(abc) = %v, want pattern-directive LimitMemory", err)
	}

	patOnceRep, err := pcre.Compile(ctx, cpol, `(*NO_AUTO_POSSESS)(?>(?C1)ab)+z`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patOnceRep): %v", err)
	}
	onceCallouts := 0
	onceRes, onceOK, err := patOnceRep.DFAMatch(ctx, epol, "abz", pcre.DFAMatchConfig{
		Callout: func(pcre.CalloutView) pcre.CalloutAction {
			onceCallouts++
			return pcre.CalloutPass()
		},
	})
	if err != nil || !onceOK || onceRes.Span() != pcre.NewSpan(0, 3) || onceCallouts != 2 {
		t.Fatalf("patOnceRep DFAMatch = (%v, %v, %v, callouts=%d), want ([0,3), true, nil, 2)", onceRes.Span(), onceOK, err, onceCallouts)
	}

	// 2. Single-origin DFAMatch and multi-origin Thompson LinearFallback parity
	// across dfaOpTypePlus, dfaOpOnce (unquantified atomic group), dfaOpBraPos, and UTF-8.
	// MaxWork=12000 forces backtracking VM (> 19,683 steps on (?:|\A|\G){9}z) to fail
	// with LimitWork unless Thompson LinearFallback executes (switching at 4,096 steps).
	lfPol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](12000),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(lfPol): %v", err)
	}
	cases := []struct {
		pat  string
		cfg  pcre.CompileConfig
		subj string
		want pcre.Span
	}{
		{pat: `(?:|\A|\G){9}z|\s+\d+\w+\D+!`, cfg: pcre.CompileConfig{}, subj: "xx   123abc_def--!yy", want: pcre.NewSpan(2, 18)},
		{pat: `(?:|\A|\G){9}z|(?>ab)a`, cfg: pcre.CompileConfig{}, subj: "xxxaba", want: pcre.NewSpan(3, 6)},
		{pat: `x(?:|\b|\B){13}z|bd|(?>ab)z`, cfg: pcre.CompileConfig{}, subj: "xxxabd", want: pcre.NewSpan(4, 6)},
		{pat: `(?:|\A|\G){9}z|(?>é+)\s+\w+`, cfg: pcre.CompileConfig{UTF: true}, subj: "xxééé   ok9!", want: pcre.NewSpan(2, 14)},
		{pat: `(?:|\A|\G){9}z|(?:ab)++c`, cfg: pcre.CompileConfig{}, subj: "xxxababc", want: pcre.NewSpan(3, 8)},
		{pat: `x(?:|\b|\B){13}z|bd|(?:ab)++z`, cfg: pcre.CompileConfig{}, subj: "xxxabd", want: pcre.NewSpan(4, 6)},
		{pat: `(?:|\A|\G){9}z|(?:é+)++\s+\w+`, cfg: pcre.CompileConfig{UTF: true}, subj: "xxééé   ok9!", want: pcre.NewSpan(2, 14)},
	}
	for _, tc := range cases {
		p, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q): %v", tc.pat, err)
		}
		if _, _, vmErr := p.Find(ctx, lfPol, tc.subj, pcre.MatchConfig{}); !errors.As(vmErr, &limErr) || limErr.Kind != pcre.LimitWork {
			t.Fatalf("Find(no fallback, %q) = %v, want LimitWork proving DFA fallback is required", tc.pat, vmErr)
		}
		dfaRes, dfaOK, err := p.DFAMatch(ctx, epol, tc.subj, pcre.DFAMatchConfig{})
		if err != nil || !dfaOK || dfaRes.Span() != tc.want {
			t.Fatalf("DFAMatch(%q) = (%v, %v, %v), want %v", tc.pat, dfaRes.Span(), dfaOK, err, tc.want)
		}
		lfRes, lfOK, err := p.Find(ctx, lfPol, tc.subj, pcre.MatchConfig{LinearFallback: true})
		if err != nil || !lfOK || lfRes.Span() != tc.want {
			t.Fatalf("Find(LinearFallback, %q) = (%v, %v, %v), want %v", tc.pat, lfRes.Span(), lfOK, err, tc.want)
		}
	}
}
