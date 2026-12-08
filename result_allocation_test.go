package pcre

import (
	"bytes"
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"testing"
	"weak"
)

func resultAllocMemPolicy(t *testing.T, maxMem uint64) ExecPolicy {
	t.Helper()
	pol, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit(maxMem),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(%d) failed: %v", maxMem, err)
	}
	return pol
}

func assertResultLimitMemory(t *testing.T, label string, err error, phase OperationPhase, limit uint64) {
	t.Helper()
	var le *LimitError
	if !errors.As(err, &le) || le.Kind != LimitMemory || le.Phase != phase || le.Limit != limit {
		t.Fatalf("%s: err = %#v (%v), want LimitMemory(phase=%v, limit=%d)", label, le, err, phase, limit)
	}
}

func TestMatchValueCopyIndependence(t *testing.T) {
	// UnsetSpan(), zero-length NewSpan(0, 0), and retrograde Span{Start: 2, End: 1} IsSet() / Len() semantics.
	if UnsetSpan().IsSet() || UnsetSpan().Len() != 0 {
		t.Fatalf("UnsetSpan() = %+v, IsSet=%v, Len=%d", UnsetSpan(), UnsetSpan().IsSet(), UnsetSpan().Len())
	}
	if !NewSpan(0, 0).IsSet() || NewSpan(0, 0).Len() != 0 {
		t.Fatalf("NewSpan(0, 0) = %+v, IsSet=%v, Len=%d", NewSpan(0, 0), NewSpan(0, 0).IsSet(), NewSpan(0, 0).Len())
	}
	if !(Span{Start: 2, End: 1}).IsSet() || (Span{Start: 2, End: 1}).Len() != 0 {
		t.Fatalf("retrograde Span{2, 1} IsSet=%v, Len=%d", (Span{Start: 2, End: 1}).IsSet(), (Span{Start: 2, End: 1}).Len())
	}

	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// Exercise inline storage at exact capacity (8 groups = 1 + 7 captures, with unset
	// optional group and duplicate named groups), plus (*MARK) and CopyMatchedSubject.
	patInline, err := Compile(ctx, cpol, `(?<tag>a)(?<tag>b)(c)?(d)(e)(f)(g)(*MARK:m1)`, CompileConfig{DupNames: true})
	if err != nil {
		t.Fatalf("Compile(patInline) failed: %v", err)
	}
	subj1 := []byte("abdefg")
	orig, ok, err := patInline.FindBytes(ctx, epol, subj1, MatchConfig{CopyMatchedSubject: true})
	if err != nil || !ok {
		t.Fatalf("FindBytes(patInline, subj1) = (%v, %v), want (true, nil)", ok, err)
	}
	if orig.groups != nil || orig.GroupCount() != inlineMatchSpans {
		t.Fatalf("inline Match layout: groups=%v count=%d, want nil/%d", orig.groups != nil, orig.GroupCount(), inlineMatchSpans)
	}
	copied := orig
	// Overwrite original variable, mutate caller subject, and reuse VM scratch with a different match.
	orig = Match{}
	copy(subj1, "XXXXXX")
	other, ok, err := patInline.FindBytes(ctx, epol, []byte("zzabcdefg"), MatchConfig{CopyMatchedSubject: true})
	if err != nil || !ok {
		t.Fatalf("FindBytes(patInline, other) = (%v, %v)", ok, err)
	}
	if other.Span() != NewSpan(2, 9) {
		t.Fatalf("other.Span() = %+v, want [2,9)", other.Span())
	}
	if copied.Span() != NewSpan(0, 6) || copied.StartChar() != 0 {
		t.Fatalf("copied inline Span/StartChar = (%+v, %d), want ([0,6), 0)", copied.Span(), copied.StartChar())
	}
	if g3, set := copied.Group(3); set || g3 != UnsetSpan() {
		t.Fatalf("copied optional group 3 = (%+v, %v), want (Unset, false)", g3, set)
	}
	if g7, set := copied.Group(7); !set || g7 != NewSpan(5, 6) {
		t.Fatalf("copied group 7 = (%+v, %v), want ([5,6), true)", g7, set)
	}
	if tag, set := copied.GroupByName("tag"); !set || tag != NewSpan(0, 1) {
		t.Fatalf("copied GroupByName(tag) = (%+v, %v), want ([0,1), true)", tag, set)
	}
	wantTags := []Span{NewSpan(0, 1), NewSpan(1, 2)}
	if tags := copied.GroupsByName("tag"); !slices.Equal(tags, wantTags) {
		t.Fatalf("copied GroupsByName(tag) = %+v, want %+v", tags, wantTags)
	}
	if mark, ok := copied.Mark(); !ok || mark != "m1" {
		t.Fatalf("copied Mark() = (%q, %v), want (\"m1\", true)", mark, ok)
	}
	markBytes, ok := copied.MarkBytes()
	if !ok || string(markBytes) != "m1" {
		t.Fatalf("copied MarkBytes() = (%q, %v), want (\"m1\", true)", markBytes, ok)
	}
	markBytes[0] = 'Z'
	if mark2, ok := copied.Mark(); !ok || mark2 != "m1" {
		t.Fatalf("mutating MarkBytes() mutated Match: got (%q, %v)", mark2, ok)
	}
	subjCopy, ok := copied.CopiedSubject()
	if !ok || string(subjCopy) != "abdefg" {
		t.Fatalf("copied CopiedSubject() = (%q, %v), want (\"abdefg\", true)", subjCopy, ok)
	}
	subjCopy[0] = 'Z'
	if subjCopy2, ok := copied.CopiedSubject(); !ok || string(subjCopy2) != "abdefg" {
		t.Fatalf("mutating CopiedSubject() mutated Match: got (%q, %v)", subjCopy2, ok)
	}

	// Exercise retrograde group-0 span (\K inside positive lookahead) in inline Span storage.
	patRetro, err := Compile(ctx, cpol, `(?=(a)\K)`, CompileConfig{AllowLookaroundBsK: true})
	if err != nil {
		t.Fatalf("Compile(patRetro) failed: %v", err)
	}
	mRetro, ok, err := patRetro.Find(ctx, epol, "a", MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(patRetro) = (%v, %v)", ok, err)
	}
	mRetroCopy := mRetro
	mRetro = Match{}
	if got := mRetroCopy.Span(); !got.IsSet() || got.Start != 1 || got.End != 0 {
		t.Fatalf("retrograde inline Span() = %+v, want {1, 0}", got)
	}
	if s, ok := mRetroCopy.GroupString("a", 0); ok || s != "" {
		t.Fatalf("retrograde GroupString = (%q, %v), want (\"\", false)", s, ok)
	}

	// Exercise heap storage (> inlineMatchSpans: 9 groups = 1 + 8 captures) across Find and slab-packed FindAll.
	patHeap, err := Compile(ctx, cpol, `(a)(b)(c)?(d)(e)(f)(g)(?<last>h)(*MARK:mh)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patHeap) failed: %v", err)
	}
	mHeap, ok, err := patHeap.Find(ctx, epol, "abdefgh", MatchConfig{CopyMatchedSubject: true})
	if err != nil || !ok {
		t.Fatalf("Find(patHeap) = (%v, %v)", ok, err)
	}
	if mHeap.groups == nil || len(mHeap.groups) != 9 || cap(mHeap.groups) != 9 {
		t.Fatalf("heap Match layout: nil=%v len=%d cap=%d, want false/9/9", mHeap.groups == nil, len(mHeap.groups), cap(mHeap.groups))
	}
	mHeapCopy := mHeap
	mHeap = Match{}
	if _, ok, err := patHeap.Find(ctx, epol, "zzabcdefgh", MatchConfig{}); err != nil || !ok {
		t.Fatalf("second Find(patHeap) failed: %v %v", ok, err)
	}
	if g3, set := mHeapCopy.Group(3); set || g3 != UnsetSpan() {
		t.Fatalf("heap Match unset group 3 = (%+v, %v), want (Unset, false)", g3, set)
	}
	if g8, set := mHeapCopy.GroupByName("last"); !set || g8 != NewSpan(6, 7) {
		t.Fatalf("heap Match GroupByName(last) = (%+v, %v), want ([6,7), true)", g8, set)
	}

	// Slab-packed FindAll across > 8 matches (spans multiple slab chunks) with value copies and capacity restriction.
	multiSubj := strings.Repeat("abcdefgh ", 20)
	all, err := patHeap.FindAll(ctx, epol, multiSubj, -1, MatchConfig{CopyMatchedSubject: true})
	if err != nil || len(all) != 20 {
		t.Fatalf("FindAll(patHeap, 20 matches) = (len=%d, err=%v), want (20, nil)", len(all), err)
	}
	saved := make([]Match, len(all))
	copy(saved, all)
	for i := range all {
		all[i] = Match{}
	}
	for i, m := range saved {
		base := i * 9
		if m.groups == nil || len(m.groups) != 9 || cap(m.groups) != 9 {
			t.Fatalf("slab Match[%d]: groups nil=%v len=%d cap=%d, want false/9/9", i, m.groups == nil, len(m.groups), cap(m.groups))
		}
		if m.Span() != NewSpan(base, base+8) || m.StartChar() != base {
			t.Fatalf("slab Match[%d]: Span=%+v StartChar=%d, want [%d,%d) / %d", i, m.Span(), m.StartChar(), base, base+8, base)
		}
		if g8, ok := m.Group(8); !ok || g8 != NewSpan(base+7, base+8) {
			t.Fatalf("slab Match[%d] Group(8) = (%+v, %v), want ([%d,%d), true)", i, g8, ok, base+7, base+8)
		}
		if mark, ok := m.Mark(); !ok || mark != "mh" {
			t.Fatalf("slab Match[%d] Mark() = (%q, %v), want (\"mh\", true)", i, mark, ok)
		}
		if cs, ok := m.CopiedSubject(); !ok || len(cs) != len(multiSubj) {
			t.Fatalf("slab Match[%d] CopiedSubject() len=%d ok=%v", i, len(cs), ok)
		}
	}
	// Bounded n > 0 on slab-packed FindAll respects n exactly.
	bounded, err := patHeap.FindAll(ctx, epol, multiSubj, 3, MatchConfig{})
	if err != nil || len(bounded) != 3 {
		t.Fatalf("FindAll(patHeap, n=3) = (len=%d, err=%v), want (3, nil)", len(bounded), err)
	}
	for i, m := range bounded {
		base := i * 9
		if m.Span() != NewSpan(base, base+8) || cap(m.groups) != 9 {
			t.Fatalf("bounded slab Match[%d]: Span=%+v cap=%d", i, m.Span(), cap(m.groups))
		}
	}

	// Slab-packed FindAll combining \K (StartChar() != Span().Start) with alternating unset/set optional groups.
	patHeapBsK, err := Compile(ctx, cpol, `(a)(b)(c)?(d)(e)(f)(g)(h)\Ki`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patHeapBsK) failed: %v", err)
	}
	bskSubj := strings.Repeat("abdefghi abcdefghi ", 6) // 12 matches across multiple slab chunks
	bskAll, err := patHeapBsK.FindAll(ctx, epol, bskSubj, -1, MatchConfig{})
	if err != nil || len(bskAll) != 12 {
		t.Fatalf("FindAll(patHeapBsK) = (len=%d, err=%v), want (12, nil)", len(bskAll), err)
	}
	for i, m := range bskAll {
		pairBase := (i / 2) * 19
		if i%2 == 0 {
			// "abdefghi" (len 8) starting at pairBase; group 3 is unset, \K resets Span().Start to pairBase+7.
			if m.StartChar() != pairBase || m.Span() != NewSpan(pairBase+7, pairBase+8) {
				t.Fatalf("slab bsk Match[%d]: StartChar=%d Span=%+v, want %d / [%d,%d)", i, m.StartChar(), m.Span(), pairBase, pairBase+7, pairBase+8)
			}
			if g3, set := m.Group(3); set || g3 != UnsetSpan() {
				t.Fatalf("slab bsk Match[%d] unset group 3 = (%+v, %v), want (Unset, false)", i, g3, set)
			}
		} else {
			// "abcdefghi" (len 9) starting at pairBase+9; group 3 is set, \K resets Span().Start to pairBase+17.
			start := pairBase + 9
			if m.StartChar() != start || m.Span() != NewSpan(start+8, start+9) {
				t.Fatalf("slab bsk Match[%d]: StartChar=%d Span=%+v, want %d / [%d,%d)", i, m.StartChar(), m.Span(), start, start+8, start+9)
			}
			if g3, set := m.Group(3); !set || g3 != NewSpan(start+2, start+3) {
				t.Fatalf("slab bsk Match[%d] set group 3 = (%+v, %v), want ([%d,%d), true)", i, g3, set, start+2, start+3)
			}
		}
	}
}

func TestDFAMatchResultValueCopyIndependence(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	ws := NewDFAWorkspace(128)
	// Inline boundary: 4 spans (== inlineDFASpans).
	patInline, err := Compile(ctx, cpol, `a|aa|aaa|aaaa`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patInline) failed: %v", err)
	}
	subj4 := []byte("aaaa")
	r4, ok, err := patInline.DFAMatchBytes(ctx, epol, subj4, DFAMatchConfig{
		Workspace:          ws,
		MaxResults:         SomeInt(8),
		CopyMatchedSubject: true,
	})
	if err != nil || !ok {
		t.Fatalf("DFAMatchBytes(4 spans) = (%v, %v)", ok, err)
	}
	if r4.spans != nil || r4.Count() != inlineDFASpans || r4.Overflow() {
		t.Fatalf("inline DFAMatchResult layout: spansNil=%v count=%d overflow=%v", r4.spans == nil, r4.Count(), r4.Overflow())
	}
	r4Copy := r4
	r4 = DFAMatchResult{}
	copy(subj4, "XXXX")
	// Reuse ws for a completely different match.
	if _, ok, err := patInline.DFAMatchBytes(ctx, epol, []byte("zzza"), DFAMatchConfig{Workspace: ws}); err != nil || !ok {
		t.Fatalf("workspace reuse match failed: %v %v", ok, err)
	}
	spSlice := r4Copy.Spans()
	if len(spSlice) != 4 || spSlice[0] != NewSpan(0, 4) || spSlice[3] != NewSpan(0, 1) {
		t.Fatalf("copied inline Spans() = %+v", spSlice)
	}
	spSlice[0] = UnsetSpan()
	if r4Copy.Span() != NewSpan(0, 4) {
		t.Fatalf("mutating Spans() mutated DFAMatchResult: got %+v", r4Copy.Span())
	}
	if sp, ok := r4Copy.At(4); ok || sp != UnsetSpan() {
		t.Fatalf("At(4) = (%+v, %v), want (Unset, false)", sp, ok)
	}
	cs, ok := r4Copy.CopiedSubject()
	if !ok || string(cs) != "aaaa" {
		t.Fatalf("copied DFA CopiedSubject() = (%q, %v), want (\"aaaa\", true)", cs, ok)
	}
	cs[0] = 'Z'
	if cs2, ok := r4Copy.CopiedSubject(); !ok || string(cs2) != "aaaa" {
		t.Fatalf("mutating DFA CopiedSubject() mutated result: got (%q, %v)", cs2, ok)
	}

	// Heap boundary: 5 spans (> inlineDFASpans) plus overflow case.
	patHeap, err := Compile(ctx, cpol, `a|aa|aaa|aaaa|aaaaa|aaaaaa`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patHeap) failed: %v", err)
	}
	r5, ok, err := patHeap.DFAMatchBytes(ctx, epol, []byte("aaaaaa"), DFAMatchConfig{
		Workspace:  ws,
		MaxResults: SomeInt(5),
	})
	if err != nil || !ok {
		t.Fatalf("DFAMatchBytes(5 spans, overflow) = (%v, %v)", ok, err)
	}
	if r5.spans == nil || r5.Count() != 5 || !r5.Overflow() {
		t.Fatalf("heap DFAMatchResult layout: spansNil=%v count=%d overflow=%v", r5.spans == nil, r5.Count(), r5.Overflow())
	}
	r5Copy := r5
	r5 = DFAMatchResult{}
	if _, ok, err := patHeap.DFAMatchBytes(ctx, epol, []byte("ba"), DFAMatchConfig{Workspace: ws}); err != nil || !ok {
		t.Fatalf("workspace reuse after heap DFA failed: %v %v", ok, err)
	}
	if r5Copy.Span() != NewSpan(0, 6) {
		t.Fatalf("copied heap DFA Span() = %+v, want [0,6)", r5Copy.Span())
	}
	if sp4, ok := r5Copy.At(4); !ok || sp4 != NewSpan(0, 2) {
		t.Fatalf("copied heap DFA At(4) = (%+v, %v), want ([0,2), true)", sp4, ok)
	}
}

func TestMatchAndDFAResultMemoryBoundaries(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()

	// 1. Inline Match (8 groups = 1 + 7 captures) needs zero heap bytes for groups.
	// Using (?(DEFINE)...) declares the groups without emitting runtime capture-undo pushes.
	pat8, err := Compile(ctx, cpol, `a(?(DEFINE)`+strings.Repeat(`(b)`, 7)+`)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat8) failed: %v", err)
	}
	base8 := uint64(64) + 8*(bytesPerSpan+wordBytes)
	if _, _, err := pat8.Find(ctx, resultAllocMemPolicy(t, base8-1), "a", MatchConfig{}); err == nil {
		t.Fatal("pat8 under base8-1 succeeded, want LimitMemory")
	} else {
		assertResultLimitMemory(t, "pat8 base8-1", err, PhaseMatch, base8-1)
	}
	if m, ok, err := pat8.Find(ctx, resultAllocMemPolicy(t, base8), "a", MatchConfig{}); err != nil || !ok || m.heapBytes() != 0 {
		t.Fatalf("pat8 under exact base8 = (ok=%v, heap=%d, err=%v), want (true, 0, nil)", ok, m.heapBytes(), err)
	}

	// 2. Heap Match (9 groups = 1 + 8 captures) charges exact 9*bytesPerSpan.
	pat9, err := Compile(ctx, cpol, `a(?(DEFINE)`+strings.Repeat(`(b)`, 8)+`)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat9) failed: %v", err)
	}
	base9 := uint64(64) + 9*(bytesPerSpan+wordBytes)
	need9 := base9 + 9*bytesPerSpan
	if _, _, err := pat9.Find(ctx, resultAllocMemPolicy(t, need9-1), "a", MatchConfig{}); err == nil {
		t.Fatal("pat9 under need9-1 succeeded, want LimitMemory")
	} else {
		assertResultLimitMemory(t, "pat9 need9-1", err, PhaseMatch, need9-1)
	}
	if m, ok, err := pat9.Find(ctx, resultAllocMemPolicy(t, need9), "a", MatchConfig{}); err != nil || !ok || m.heapBytes() != 9*bytesPerSpan {
		t.Fatalf("pat9 under exact need9 = (ok=%v, heap=%d, err=%v), want (true, %d, nil)", ok, m.heapBytes(), err, 9*bytesPerSpan)
	}

	// 3. matchExtras accounting: non-empty (*MARK) and MatchCopyMatchedSubject.
	// Use a 250-byte mark / 300-byte copied subject so execution scratch (btFrame + capLog) fits
	// strictly below the post-reclamation matchExtras result boundary.
	base1 := uint64(64) + bytesPerSpan + wordBytes
	markName := strings.Repeat("m", 250)
	patMark, err := Compile(ctx, cpol, `a(*MARK:`+markName+`)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patMark) failed: %v", err)
	}
	needMark := base1 + bytesPerMatchExtras + uint64(len(markName))
	if _, _, err := patMark.Find(ctx, resultAllocMemPolicy(t, needMark-1), "a", MatchConfig{}); err == nil {
		t.Fatal("patMark under needMark-1 succeeded, want LimitMemory")
	} else {
		assertResultLimitMemory(t, "patMark needMark-1", err, PhaseMatch, needMark-1)
	}
	if m, ok, err := patMark.Find(ctx, resultAllocMemPolicy(t, needMark), "a", MatchConfig{}); err != nil || !ok || m.heapBytes() != bytesPerMatchExtras+uint64(len(markName)) {
		t.Fatalf("patMark under exact needMark = (ok=%v, heap=%d, err=%v)", ok, m.heapBytes(), err)
	}

	subj10 := "a123456789"
	needMarkCopy := base1 + bytesPerMatchExtras + uint64(len(markName)) + uint64(len(subj10))
	if _, _, err := patMark.Find(ctx, resultAllocMemPolicy(t, needMarkCopy-1), subj10, MatchConfig{CopyMatchedSubject: true}); err == nil {
		t.Fatal("patMark+Copy under needMarkCopy-1 succeeded, want LimitMemory")
	} else {
		assertResultLimitMemory(t, "patMark+Copy needMarkCopy-1", err, PhaseMatch, needMarkCopy-1)
	}
	if m, ok, err := patMark.Find(ctx, resultAllocMemPolicy(t, needMarkCopy), subj10, MatchConfig{CopyMatchedSubject: true}); err != nil || !ok || m.heapBytes() != bytesPerMatchExtras+uint64(len(markName))+uint64(len(subj10)) {
		t.Fatalf("patMark+Copy under exact needMarkCopy = (ok=%v, heap=%d, err=%v)", ok, m.heapBytes(), err)
	}

	patCopyOnly, err := Compile(ctx, cpol, `a`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patCopyOnly) failed: %v", err)
	}
	subj300 := "a" + strings.Repeat("x", 299)
	needCopyOnly := base1 + bytesPerMatchExtras + uint64(len(subj300))
	if _, _, err := patCopyOnly.Find(ctx, resultAllocMemPolicy(t, needCopyOnly-1), subj300, MatchConfig{CopyMatchedSubject: true}); err == nil {
		t.Fatal("patCopyOnly under needCopyOnly-1 succeeded, want LimitMemory")
	} else {
		assertResultLimitMemory(t, "patCopyOnly needCopyOnly-1", err, PhaseMatch, needCopyOnly-1)
	}
	mCopyOnly, ok, err := patCopyOnly.Find(ctx, resultAllocMemPolicy(t, needCopyOnly), subj300, MatchConfig{CopyMatchedSubject: true})
	if err != nil || !ok || mCopyOnly.heapBytes() != bytesPerMatchExtras+uint64(len(subj300)) {
		t.Fatalf("patCopyOnly under exact needCopyOnly = (ok=%v, heap=%d, err=%v)", ok, mCopyOnly.heapBytes(), err)
	}
	if _, has := mCopyOnly.Mark(); has {
		t.Fatal("patCopyOnly Mark() = true, want false")
	}
	if cs, has := mCopyOnly.CopiedSubject(); !has || string(cs) != subj300 {
		t.Fatalf("patCopyOnly CopiedSubject() = (len=%d, %v), want (300, true)", len(cs), has)
	}

	// 4. Inline vs heap DFAMatchResult memory boundaries (4 vs 5 spans with reusable workspace).
	ws := NewDFAWorkspace(128)
	offsetsBytes := uint64(8) * uint64(2*wordBytes)
	patDFA4, err := Compile(ctx, cpol, `a|aa|aaa|aaaa`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patDFA4) failed: %v", err)
	}
	if _, _, err := patDFA4.DFAMatch(ctx, resultAllocMemPolicy(t, offsetsBytes-1), "aaaa", DFAMatchConfig{
		Workspace:  ws,
		MaxResults: SomeInt(8),
	}); err == nil {
		t.Fatal("DFA 4 spans under offsetsBytes-1 succeeded, want LimitMemory")
	} else {
		assertResultLimitMemory(t, "DFA 4 spans offsetsBytes-1", err, PhaseMatch, offsetsBytes-1)
	}
	if r, ok, err := patDFA4.DFAMatch(ctx, resultAllocMemPolicy(t, offsetsBytes), "aaaa", DFAMatchConfig{
		Workspace:  ws,
		MaxResults: SomeInt(8),
	}); err != nil || !ok || r.Count() != 4 {
		t.Fatalf("DFA 4 spans under exact offsetsBytes = (ok=%v, spans=%d, err=%v)", ok, r.Count(), err)
	}

	patDFA5, err := Compile(ctx, cpol, `a|aa|aaa|aaaa|aaaaa`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patDFA5) failed: %v", err)
	}
	needDFA5 := offsetsBytes + 5*bytesPerSpan
	if _, _, err := patDFA5.DFAMatch(ctx, resultAllocMemPolicy(t, needDFA5-1), "aaaaa", DFAMatchConfig{
		Workspace:  ws,
		MaxResults: SomeInt(8),
	}); err == nil {
		t.Fatal("DFA 5 spans under needDFA5-1 succeeded, want LimitMemory")
	} else {
		assertResultLimitMemory(t, "DFA 5 spans needDFA5-1", err, PhaseMatch, needDFA5-1)
	}
	if r, ok, err := patDFA5.DFAMatch(ctx, resultAllocMemPolicy(t, needDFA5), "aaaaa", DFAMatchConfig{
		Workspace:  ws,
		MaxResults: SomeInt(8),
	}); err != nil || !ok || r.Count() != 5 {
		t.Fatalf("DFA 5 spans under exact needDFA5 = (ok=%v, spans=%d, err=%v)", ok, r.Count(), err)
	}

	// 5. FindAll (> 8 groups) under tight memLimited does not speculatively allocate an 8-match slab.
	// Budget admits base9 + 2 heap Match group arrays + out growth (1 -> 2, overlap 1 + 2 = 3 structs),
	// which is strictly smaller than an 8-match slab (8 * 9 * bytesPerSpan).
	// Prime scratch so no fixed slack exists, then verify 2 matches succeed cleanly.
	twoMatchLim := base9 + 2*9*bytesPerSpan + 3*bytesPerMatchStruct
	if twoMatchLim >= base9+8*9*bytesPerSpan {
		t.Fatalf("test invariant violated: twoMatchLim=%d must be < 8-match slab=%d", twoMatchLim, base9+8*9*bytesPerSpan)
	}
	if ok, err := pat9.Matches(ctx, resultAllocMemPolicy(t, base9), "a", MatchConfig{}); err != nil || !ok {
		t.Fatalf("prime pat9 scratch failed: %v %v", ok, err)
	}
	got2, err := pat9.FindAll(ctx, resultAllocMemPolicy(t, twoMatchLim), "a a", -1, MatchConfig{})
	if err != nil || len(got2) != 2 {
		t.Fatalf("FindAll(pat9, tight memLimited) = (len=%d, err=%v), want (2, nil)", len(got2), err)
	}

	// 6. SplitBytes under tight memLimited does not speculatively pre-allocate cap=4.
	patComma, err := Compile(ctx, cpol, `,`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(,) failed: %v", err)
	}
	if ok, err := patComma.MatchesBytes(ctx, resultAllocMemPolicy(t, base1), []byte(","), MatchConfig{}); err != nil || !ok {
		t.Fatalf("prime patComma scratch failed: %v %v", ok, err)
	}
	split2Pol := resultAllocMemPolicy(t, base1+2*bytesPerSpan)
	parts, err := patComma.SplitBytes(ctx, split2Pol, []byte("x,y"), -1, MatchConfig{})
	if err != nil || len(parts) != 2 || string(parts[0]) != "x" || string(parts[1]) != "y" || cap(parts) > 2 {
		t.Fatalf("SplitBytes(tight 2-field memLimited) = (len=%d, cap=%d, err=%v), want (2, cap<=2, nil)", len(parts), cap(parts), err)
	}
}

func TestSubstituteNonEscapingTemplateAndBoundaries(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// 1. Non-escaping template Substitute exercises > 8 captures, $+, ${name:-...}, ${name:+...:...},
	// \g<name>, $*MARK, and multi-match global state without allocating Match.groups or matchExtras.
	pat, err := Compile(ctx, cpol, `(a)(b)(c)(d)(e)(f)(g)(h)(?:(?<opt>X)(*MARK:hasX)|(?<alt>Y)(*MARK:hasY))`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat) failed: %v", err)
	}
	subj := "abcdefghX-abcdefghY"
	repl := `[$0|$+|${opt:-none}|${alt:+ALT:noalt}|\g<opt>|$*MARK]`
	cfg := SubstituteConfig{Global: true, Extended: true, UnsetEmpty: true}
	gotNoCallout, cnt, err := pat.Substitute(ctx, epol, subj, repl, cfg)
	if err != nil || cnt != 2 {
		t.Fatalf("Substitute(no callout) = (%q, %d, %v)", gotNoCallout, cnt, err)
	}
	// Compare verbatim against callout-bearing Substitute (which uses matchRefFromMatch(&m)).
	var calloutMatches []Match
	cfgCallout := cfg
	cfgCallout.SubstituteCallout = func(scb SubstituteCalloutView) SubstituteCalloutAction {
		calloutMatches = append(calloutMatches, scb.Match())
		return SubstituteCalloutAccept
	}
	gotWithCallout, cnt2, err := pat.Substitute(ctx, epol, subj, repl, cfgCallout)
	if err != nil || cnt2 != 2 || gotWithCallout != gotNoCallout {
		t.Fatalf("Substitute(callout vs no-callout) = (%q, %d, %v) vs (%q, %d)", gotWithCallout, cnt2, err, gotNoCallout, cnt)
	}
	want := `[abcdefghX|X|X|noalt|X|hasX]-[abcdefghY|Y|none|ALT||hasY]`
	if gotNoCallout != want {
		t.Fatalf("Substitute output = %q, want %q", gotNoCallout, want)
	}
	if len(calloutMatches) != 2 {
		t.Fatalf("calloutMatches len = %d, want 2", len(calloutMatches))
	}
	if mk0, ok := calloutMatches[0].Mark(); !ok || mk0 != "hasX" {
		t.Fatalf("calloutMatches[0].Mark() = (%q, %v), want (\"hasX\", true)", mk0, ok)
	}
	if mk1, ok := calloutMatches[1].Mark(); !ok || mk1 != "hasY" {
		t.Fatalf("calloutMatches[1].Mark() = (%q, %v), want (\"hasY\", true)", mk1, ok)
	}

	// 2. Non-escaping template Substitute with CopyMatchedSubject does not allocate a subject copy,
	// whereas SubstituteCallout and SubstituteFunc materialize CopiedSubject and charge it against LimitMemory.
	bigSubj := "a" + strings.Repeat("z", 2000)
	patA, err := Compile(ctx, cpol, `a`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a) failed: %v", err)
	}
	tightCopyPol := resultAllocMemPolicy(t, 512)
	if got, n, err := patA.SubstituteBytes(ctx, tightCopyPol, []byte(bigSubj), []byte("[$0]"), SubstituteConfig{
		ReplacementOnly:    true,
		CopyMatchedSubject: true,
	}); err != nil || n != 1 || string(got) != "[a]" {
		t.Fatalf("non-escaping SubstituteBytes with CopyMatchedSubject under 512B = (%q, %d, %v), want (\"[a]\", 1, nil)", got, n, err)
	}
	if _, _, err := patA.SubstituteBytes(ctx, tightCopyPol, []byte(bigSubj), []byte("[$0]"), SubstituteConfig{
		ReplacementOnly:    true,
		CopyMatchedSubject: true,
		SubstituteCallout: func(scb SubstituteCalloutView) SubstituteCalloutAction {
			return SubstituteCalloutAccept
		},
	}); err == nil {
		t.Fatal("SubstituteBytes with SubstituteCallout + CopyMatchedSubject under 512B succeeded, want LimitMemory")
	} else {
		assertResultLimitMemory(t, "callout+CopyMatchedSubject", err, PhaseSubstitute, 512)
	}
	var cbCopied []byte
	if got, n, err := patA.SubstituteFuncBytes(ctx, epol, []byte("abc"), SubstituteFuncConfig{
		ReplacementOnly:    true,
		CopyMatchedSubject: true,
	}, func(m Match) ([]byte, error) {
		cbCopied, _ = m.CopiedSubject()
		return []byte("ok"), nil
	}); err != nil || n != 1 || string(got) != "ok" || string(cbCopied) != "abc" {
		t.Fatalf("SubstituteFuncBytes with CopyMatchedSubject = (%q, %d, copied=%q, err=%v)", got, n, cbCopied, err)
	}

	// 3. memLimited disables speculative initCapHint headroom when replacement shrinks a long subject.
	patLong, err := Compile(ctx, cpol, `x+`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(x+) failed: %v", err)
	}
	longX := bytes.Repeat([]byte("x"), 200)
	baseLong := uint64(64) + bytesPerSpan + wordBytes
	// Budget fits baseLong + minCap(64) bytes of output, far below subjLen + subjLen/8 (225B).
	shrinkPol := resultAllocMemPolicy(t, baseLong+64)
	if ok, err := patLong.MatchesBytes(ctx, resultAllocMemPolicy(t, baseLong), longX, MatchConfig{}); err != nil || !ok {
		t.Fatalf("prime patLong failed: %v %v", ok, err)
	}
	gotShrink, n, err := patLong.SubstituteBytes(ctx, shrinkPol, longX, []byte("y"), SubstituteConfig{})
	if err != nil || n != 1 || string(gotShrink) != "y" || uint64(cap(gotShrink)) > 64 {
		t.Fatalf("SubstituteBytes shrink under memLimited = (%q, cap=%d, %d, %v), want (\"y\", cap<=64, 1, nil)", gotShrink, cap(gotShrink), n, err)
	}
	// String Substitute under the same tight budget also exercises finishSubstitute's live-memory check.
	if gotStr, n, err := patLong.Substitute(ctx, shrinkPol, string(longX), "y", SubstituteConfig{}); err != nil || n != 1 || gotStr != "y" {
		t.Fatalf("Substitute shrink under memLimited = (%q, %d, %v), want (\"y\", 1, nil)", gotStr, n, err)
	}

	// 4. Unified appendCaptureSpan rejects retrograde spans across $+, ${g:-alt}, and $g.
	patCap, err := Compile(ctx, cpol, `(a)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((a)) failed: %v", err)
	}
	mRetroCap := Match{
		pattern:   patCap,
		numGroups: 2,
		inlineGroups: [inlineMatchSpans]Span{
			{Start: 0, End: 1},
			{Start: 1, End: 0}, // retrograde group 1
		},
	}
	for _, tc := range []struct {
		name string
		repl string
		cfg  ExpandConfig
	}{
		{name: "last-group-plus", repl: `$+`},
		{name: "conditional-default", repl: `${1:-fallback}`, cfg: ExpandConfig{Extended: true}},
		{name: "direct-group", repl: `$1`},
	} {
		_, err := patCap.Expand(ctx, epol, "a", mRetroCap, tc.repl, tc.cfg)
		var mse *MatchSpanError
		if !errors.As(err, &mse) || mse.Start != 1 || mse.End != 0 {
			t.Fatalf("Expand(%s, %q) err = %#v (%v), want MatchSpanError(1, 0)", tc.name, tc.repl, mse, err)
		}
	}
}

func TestSubstituteGlobalReleasesPriorMatchHeapRoots(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()

	// Declare >8 groups via (?(DEFINE)...) and a callout before matching 'a' so
	// match 1 materializes both heap m.groups and m.extras (CopyMatchedSubject),
	// and match 2's callout executes inside vm.searchFrom before match 2 populates dst.
	pat, err := Compile(ctx, cpol, `(?C1)a(?(DEFINE)`+strings.Repeat(`(b)`, 8)+`)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat) failed: %v", err)
	}
	subj := append([]byte("aa"), bytes.Repeat([]byte("x"), 4094)...) // 4096 B
	base9 := uint64(64) + 9*(bytesPerSpan+wordBytes)
	// Tight budget fits exactly one live Match (heap groups + matchExtras + 4096B copy)
	// plus initial output capacity, never two simultaneously live Matches.
	singleMatchMem := base9 + 9*bytesPerSpan + bytesPerMatchExtras + uint64(len(subj)) + 64
	tightPol := resultAllocMemPolicy(t, singleMatchMem)
	if ok, err := pat.MatchesBytes(ctx, resultAllocMemPolicy(t, base9), []byte("a"), MatchConfig{}); err != nil || !ok {
		t.Fatalf("prime scratch failed: %v %v", ok, err)
	}

	var (
		weakExtras weak.Pointer[matchExtras]
		weakGroups weak.Pointer[Span]
		seenMatch1 bool
		checkedGC  bool
	)
	callout := func(cv CalloutView) CalloutAction {
		if seenMatch1 && !checkedGC {
			checkedGC = true
			runtime.GC()
			runtime.GC()
			if weakExtras.Value() != nil {
				t.Errorf("prior Match.extras remained live on stack across next global searchFrom after budget release")
			}
			if weakGroups.Value() != nil {
				t.Errorf("prior Match.groups remained live on stack across next global searchFrom after budget release")
			}
		}
		return CalloutPass()
	}

	out, cnt, err := pat.SubstituteFuncBytes(ctx, tightPol, subj, SubstituteFuncConfig{
		Global:             true,
		ReplacementOnly:    true,
		CopyMatchedSubject: true,
		Callout:            callout,
	}, func(m Match) ([]byte, error) {
		if !seenMatch1 {
			if m.extras == nil || len(m.groups) == 0 {
				t.Errorf("match 1 expected heap extras and groups: extras=%v groups=%d", m.extras != nil, len(m.groups))
			} else {
				weakExtras = weak.Make(m.extras)
				weakGroups = weak.Make(&m.groups[0])
			}
			seenMatch1 = true
		}
		return []byte("!"), nil
	})
	if err != nil || cnt != 2 || string(out) != "!!" {
		t.Fatalf("SubstituteFuncBytes(global tight) = (%q, %d, %v), want (\"!!\", 2, nil)", out, cnt, err)
	}
	if !checkedGC {
		t.Fatal("callout did not run on second global match iteration")
	}
}
