package pcre

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func growthTestBudget(limit uint64) execBudget {
	return newExecBudget(context.Background(), PhaseMatch, effectiveExecLimits{memLimited: true, maxMem: limit})
}

func growthTestPolicy(limit uint64) ExecPolicy {
	p := UnlimitedExecPolicy()
	p.unlimitedMemory, p.maxMemoryBytes = false, limit
	return p
}

func requireGrowthLimit(t *testing.T, err error, kind LimitKind, phase OperationPhase, limit uint64, fromPattern bool) {
	t.Helper()
	var le *LimitError
	if !errors.As(err, &le) || le.Kind != kind || le.Phase != phase || le.Limit != limit || le.FromPatternDirective != fromPattern {
		t.Fatalf("error = %#v, want %v in %v limit=%d fromPattern=%v", err, kind, phase, limit, fromPattern)
	}
}

// Exhaustively sample small source capacities, requested lengths and available
// destination headroom. Admission must depend on the overlap, while settled
// accounting must own only the returned buffer plus unrelated live storage.
func TestGrowthAccountedOverlap(t *testing.T) {
	for oldCap := 0; oldCap <= 32; oldCap++ {
		for add := 1; add <= 5; add++ {
			for headroom := 0; headroom <= 80; headroom++ {
				b := growthTestBudget(uint64(18 + oldCap + headroom))
				b.baseMem, b.extraMem = 7, uint64(11+oldCap)
				s := make([]byte, oldCap)
				for i := range s {
					s[i] = 42
				}
				out, err := growAccountedSlice(&b, s, add, 1, "test output")
				if len(out) != oldCap {
					t.Fatal("growth changed the populated length")
				}
				for i := range s {
					if s[i] != 42 || out[i] != 42 {
						t.Fatal("growth changed populated source or destination bytes")
					}
				}
				wantLen := oldCap + add
				if headroom < wantLen {
					if err == nil || !bytes.Equal(out, s) || cap(out) != oldCap || b.extraMem != uint64(11+oldCap) {
						t.Fatalf("cap=%d add=%d headroom=%d: failed growth changed ownership or succeeded", oldCap, add, headroom)
					}
					if oldCap > 0 && &out[0] != &s[0] {
						t.Fatal("failed growth replaced its source")
					}
					continue
				}
				if err != nil || !bytes.Equal(out, s) || cap(out) < wantLen || cap(out) > headroom || b.extraMem != uint64(11+cap(out)) {
					t.Fatalf("cap=%d add=%d headroom=%d: cap(out)=%d extra=%d err=%v", oldCap, add, headroom, cap(out), b.extraMem, err)
				}
			}
		}
	}
}

func TestGrowthScratchOverlap(t *testing.T) {
	for _, headroom := range []uint64{2*bytesPerCapUndo - 1, 2 * bytesPerCapUndo, 2*bytesPerCapUndo + 1} {
		t.Run(fmt.Sprint(headroom), func(t *testing.T) {
			sc := vmScratch{capLog: []capUndo{{slot: 17, val1: 29, kind: capUndoStart}}}
			old := &sc.capLog[0]
			b := growthTestBudget(19 + bytesPerCapUndo + headroom)
			b.baseMem, b.extraMem, b.sc = 7, 12, &sc
			err := growScratchSlice(&b, &sc.capLog, 1, bytesPerCapUndo, 0, false, "test scratch")
			if headroom < 2*bytesPerCapUndo {
				requireGrowthLimit(t, err, LimitMemory, PhaseMatch, b.eff.maxMem, false)
				if &sc.capLog[0] != old || cap(sc.capLog) != 1 {
					t.Fatal("failed growth replaced source")
				}
			} else if err != nil || cap(sc.capLog) != 2 || &sc.capLog[0] == old {
				t.Fatalf("growth: cap=%d err=%v", cap(sc.capLog), err)
			}
			if sc.capLog[0] != (capUndo{slot: 17, val1: 29, kind: capUndoStart}) || b.extraMem != 12 || b.liveMemory() != 19+uint64(cap(sc.capLog))*bytesPerCapUndo {
				t.Fatal("scratch contents or settled accounting changed")
			}
		})
	}
}

func TestGrowthScratchReclaimsEmptySource(t *testing.T) {
	sc := vmScratch{capLog: make([]capUndo, 0, 1)}
	b := growthTestBudget(2 * bytesPerCapUndo)
	b.sc = &sc
	if err := growScratchSlice(&b, &sc.capLog, 2, bytesPerCapUndo, 0, false, "test scratch"); err != nil {
		t.Fatal(err)
	}
	if len(sc.capLog) != 0 || cap(sc.capLog) != 2 || b.extraMem != 0 || b.liveMemory() != 2*bytesPerCapUndo {
		t.Fatal("growth did not use the reclaimed source and settled dynamic charge")
	}
}

func TestGrowthGuardsAndCapping(t *testing.T) {
	b := growthTestBudget(192)
	b.phase, b.eff.memFromPat = PhaseSubstitute, true
	b.extraMem = 64
	s := make([]byte, 64)
	out, err := growAccountedSliceCapped(&b, s, 1, 65, 1, "test cap")
	if err != nil || cap(out) != 65 || b.extraMem != 65 {
		t.Fatalf("explicit cap: cap=%d extra=%d err=%v", cap(out), b.extraMem, err)
	}
	// No allocation is needed within capacity, including zero/negative adds.
	for _, add := range []int{-1, 0, 1} {
		before := b.extraMem
		got, err := growAccountedSlice(&b, out[:63], add, 1, "no growth")
		if err != nil || &got[0] != &out[0] || b.extraMem != before {
			t.Fatal("no-growth call changed storage")
		}
	}
	_, err = growAccountedSlice(&b, out, maxInt, 1, "overflow")
	requireGrowthLimit(t, err, LimitMemory, PhaseSubstitute, 192, true)
	sc := vmScratch{frames: make([]btFrame, 1, 2)}
	b.sc = &sc
	b.eff.maxDepth, b.eff.depthFromPat = 1, true
	err = growScratchSlice(&b, &sc.frames, 1, bytesPerBTFrame, 1, true, "depth")
	requireGrowthLimit(t, err, LimitDepth, PhaseSubstitute, 1, true)
	err = growScratchSlice(&b, &sc.frames, maxInt, bytesPerBTFrame, 0, false, "overflow")
	requireGrowthLimit(t, err, LimitMemory, PhaseSubstitute, 192, true)
	if len(sc.frames) != 1 || cap(sc.frames) != 2 {
		t.Fatal("guard failure changed scratch")
	}
	b = growthTestBudget(8 * bytesPerBTFrame)
	sc = vmScratch{}
	b.sc = &sc
	if err := growScratchSlice(&b, &sc.frames, 2, bytesPerBTFrame, 2, true, "depth cap"); err != nil || cap(sc.frames) != 2 {
		t.Fatalf("exact depth capacity: cap=%d err=%v", cap(sc.frames), err)
	}
	for _, add := range []int{-1, 0, 1} {
		if err := growScratchSlice(&b, &sc.frames, add, bytesPerBTFrame, 2, true, "no growth"); err != nil || cap(sc.frames) != 2 || b.extraMem != 0 {
			t.Fatal("no-growth scratch call changed capacity or accounting")
		}
	}
}

func TestGrowthUnsafeFixedCompaction(t *testing.T) {
	// Publicly reachable: an unlimited 33-capture invocation leaves capacities
	// 34; acquireScratch admits these for 32 captures. Control that admitted
	// state directly, without assuming sync.Pool scheduling or inspecting an
	// object after returning it to the pool.
	const groups = 33
	base := uint64(64) + groups*(bytesPerSpan+wordBytes)
	limit := base + 8*(bytesPerSpan+wordBytes)
	rem, slack := limit-base, uint64(0)
	sc := vmScratch{}
	sc.captures = prepFixedPoolSlice(make([]Span, groups+1), groups, bytesPerSpan, &rem, &slack)
	sc.groupStarts = prepFixedPoolSlice(make([]int, groups+1), groups, wordBytes, &rem, &slack)
	sc.fixedSlackBytes = slack
	if cap(sc.captures) != groups+1 || cap(sc.groupStarts) != groups+1 || slack != bytesPerSpan+wordBytes {
		t.Fatal("public fixed-pool admission premise changed")
	}
	// Capture instructions fill this undo log before requesting its next slot.
	capLogLen := int((limit - base - slack) / bytesPerCapUndo)
	sc.capLog = make([]capUndo, capLogLen)
	b := growthTestBudget(limit)
	b.baseMem, b.sc = base, &sc
	captures, starts := &sc.captures[0], &sc.groupStarts[0]
	err := b.checkCanAllocate(uint64(capLogLen+1)*bytesPerCapUndo, "pressure")
	requireGrowthLimit(t, err, LimitMemory, PhaseMatch, limit, false)
	if &sc.captures[0] != captures || &sc.groupStarts[0] != starts || sc.fixedSlackBytes != slack {
		t.Fatal("pressure copied fixed storage without sufficient overlap headroom")
	}
	if b.extraMem != 0 {
		t.Fatal("failed compaction leaked a reservation")
	}
}

func TestGrowthSafeFixedCompaction(t *testing.T) {
	base := uint64(64) + bytesPerSpan + wordBytes
	slack := bytesPerSpan + wordBytes
	sc := vmScratch{captures: make([]Span, 1, 2), groupStarts: make([]int, 1, 2), fixedSlackBytes: slack}
	sc.captures[0], sc.groupStarts[0] = NewSpan(3, 7), 3
	b := growthTestBudget(base + 8*slack)
	b.baseMem, b.sc = base, &sc
	request := 7*slack + 1
	if err := b.reserveMemory(request, "pressure"); err != nil {
		t.Fatal(err)
	}
	if sc.fixedSlackBytes != 0 || cap(sc.captures) != 1 || cap(sc.groupStarts) != 1 || sc.captures[0] != NewSpan(3, 7) || sc.groupStarts[0] != 3 || b.extraMem != request || b.liveMemory() != base+request {
		t.Fatal("safe compaction lost contents, slack, or reservation accounting")
	}
}

func TestGrowthCompactionRetriesAndDropsIdleFirst(t *testing.T) {
	// The capture destination initially cannot fit. Compacting the smaller
	// starts array frees enough slack to admit it on the next pass.
	sc := vmScratch{captures: make([]Span, 2, 3), groupStarts: make([]int, 1, 5)}
	sc.fixedSlackBytes = bytesPerSpan + 4*wordBytes
	sc.captures[1], sc.groupStarts[0] = NewSpan(9, 12), 9
	b := growthTestBudget(2*bytesPerSpan + wordBytes + sc.fixedSlackBytes + 2*bytesPerSpan - 1)
	b.baseMem, b.sc = 2*bytesPerSpan+wordBytes, &sc
	b.reclaimIdleScratch()
	if cap(sc.captures) != 2 || cap(sc.groupStarts) != 1 || sc.fixedSlackBytes != 0 || sc.captures[1] != NewSpan(9, 12) || sc.groupStarts[0] != 9 || b.extraMem != 0 {
		t.Fatal("did not retry an admitted compaction after headroom increased")
	}
	// Zero-length fixed storage and idle dynamic arrays need no copy. They
	// must be dropped before considering a nonempty fixed destination.
	sc = vmScratch{captures: make([]Span, 1, 2), groupStarts: make([]int, 0, 8), capLog: make([]capUndo, 0, 1)}
	sc.fixedSlackBytes = bytesPerSpan + 8*wordBytes
	b = growthTestBudget(2*bytesPerSpan + 8*wordBytes + bytesPerCapUndo)
	b.baseMem, b.sc = bytesPerSpan, &sc
	b.reclaimIdleScratch()
	if cap(sc.captures) != 1 || sc.groupStarts != nil || sc.capLog != nil || sc.fixedSlackBytes != 0 {
		t.Fatal("idle storage was not reclaimed before compaction")
	}
	// A saved recursion-exit frame still owns restoration capacity.
	sc = vmScratch{
		frames:       make([]btFrame, 1),
		recurseStack: make([]recurseFrame, 0, 1),
		savedRecurse: make([]recurseFrame, 1),
	}
	b.sc = &sc
	b.reclaimIdleScratch()
	if cap(sc.recurseStack) != 1 || cap(sc.savedRecurse) != 1 {
		t.Fatal("reclaimed recursion capacity while a frame can restore it")
	}
	sc.frames = sc.frames[:0]
	sc.savedRecurse = sc.savedRecurse[:0]
	b.reclaimIdleScratch()
	if sc.frames != nil || sc.recurseStack != nil || sc.savedRecurse != nil {
		t.Fatal("fully idle recursion storage was retained")
	}
}

func TestGrowthExpandPublicBoundaries(t *testing.T) {
	ctx := context.Background()
	p, err := Compile(ctx, UnlimitedCompilePolicy(), "a", CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	m, ok, err := p.Find(ctx, UnlimitedExecPolicy(), "a", MatchConfig{})
	if err != nil || !ok {
		t.Fatal("missing setup match", err)
	}
	// 1. Single-span bulk literal template ("x"*65) allocates 65 bytes directly
	// without an intermediate 64-byte slice: ExpandBytes needs 65 bytes; Expand
	// additionally needs 65 bytes for the simultaneous string conversion (130 total).
	litReplacement := bytes.Repeat([]byte("x"), 65)
	for _, limit := range []uint64{64, 65, 66} {
		out, err := p.ExpandBytes(ctx, growthTestPolicy(limit), []byte("a"), m, litReplacement, ExpandConfig{})
		if limit < 65 {
			requireGrowthLimit(t, err, LimitMemory, PhaseSubstitute, limit, false)
			if out != nil {
				t.Fatal("failed single-span expansion returned partial output")
			}
			continue
		}
		if err != nil || !bytes.Equal(out, litReplacement) || uint64(cap(out)) > limit {
			t.Fatalf("single-span limit=%d cap=%d err=%v", limit, cap(out), err)
		}
	}
	for _, limit := range []uint64{129, 130, 131} {
		out, err := p.Expand(ctx, growthTestPolicy(limit), "a", m, string(litReplacement), ExpandConfig{})
		if limit < 130 {
			requireGrowthLimit(t, err, LimitMemory, PhaseSubstitute, limit, false)
			if out != "" {
				t.Fatal("failed single-span string expansion returned partial output")
			}
		} else if err != nil || out != string(litReplacement) {
			t.Fatalf("single-span string limit=%d err=%v", limit, err)
		}
	}

	// 2. Multi-segment template ("$0" + "x"*64 -> "a" + "x"*64 = 65 bytes) allocates
	// minCap=64 on "$0" and relocates 64->65+ on the 64-byte literal suffix, requiring
	// 64+65=129 bytes for ExpandBytes and 128+65=193 bytes for Expand when cap doubles to 128.
	replacement := append([]byte("$0"), bytes.Repeat([]byte("x"), 64)...)
	wantExpanded := append([]byte("a"), bytes.Repeat([]byte("x"), 64)...)
	for _, limit := range []uint64{127, 128, 129, 130, 191, 192, 193} {
		out, err := p.ExpandBytes(ctx, growthTestPolicy(limit), []byte("a"), m, replacement, ExpandConfig{})
		if limit < 129 {
			requireGrowthLimit(t, err, LimitMemory, PhaseSubstitute, limit, false)
			if out != nil {
				t.Fatal("failed expansion returned partial output")
			}
			continue
		}
		if err != nil || !bytes.Equal(out, wantExpanded) || uint64(cap(out)) > limit-64 {
			t.Fatalf("limit=%d cap=%d err=%v", limit, cap(out), err)
		}
	}
	for _, limit := range []uint64{192, 193, 194} {
		out, err := p.Expand(ctx, growthTestPolicy(limit), "a", m, string(replacement), ExpandConfig{})
		if limit == 192 {
			requireGrowthLimit(t, err, LimitMemory, PhaseSubstitute, limit, false)
			if out != "" {
				t.Fatal("failed string expansion returned partial output")
			}
		} else if err != nil || out != string(wantExpanded) {
			t.Fatalf("string limit=%d err=%v", limit, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if out, err := p.ExpandBytes(canceled, growthTestPolicy(192), []byte("a"), m, replacement, ExpandConfig{}); !errors.Is(err, context.Canceled) || out != nil {
		t.Fatalf("canceled expansion: out=%q err=%v", out, err)
	}
}

func TestGrowthPublicConsumersRejectAtomically(t *testing.T) {
	ctx := context.Background()
	p, err := Compile(ctx, UnlimitedCompilePolicy(), "a", CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	commaPat, err := Compile(ctx, UnlimitedCompilePolicy(), ",", CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	subject := strings.Repeat("a", 100)
	policy := growthTestPolicy(1000)
	if out, err := p.FindAll(ctx, policy, subject, -1, MatchConfig{}); out != nil || err == nil {
		t.Fatalf("collection retained partial output: len=%d err=%v", len(out), err)
	} else {
		requireGrowthLimit(t, err, LimitMemory, PhaseMatch, 1000, false)
	}
	if out, err := p.SplitBytes(ctx, policy, []byte(subject), -1, MatchConfig{}); out != nil || err == nil {
		t.Fatalf("split retained partial output: len=%d err=%v", len(out), err)
	} else {
		requireGrowthLimit(t, err, LimitMemory, PhaseMatch, 1000, false)
	}
	// Splitting 32 separators grows fields to cap=32 in-loop, retires VM scratch
	// via it.Close() (both on natural exhaustion n=-1 and on bounded break n=33),
	// and then relocates cap=32->33+ for the trailing field (needing 65*splitElem).
	splitBase := uint64(64) + bytesPerSpan + wordBytes
	splitElem := 2 * wordBytes
	for _, tc := range []struct {
		n    int
		subj string
	}{
		{n: -1, subj: strings.Repeat("a,", 32) + "z"},
		{n: 33, subj: strings.Repeat("a,", 33) + "z"},
	} {
		for _, limit := range []uint64{65*splitElem - 1, 65 * splitElem} {
			if ok, err := commaPat.Matches(ctx, growthTestPolicy(splitBase), "", MatchConfig{}); ok || err != nil {
				t.Fatalf("prime scratch: matched=%v err=%v", ok, err)
			}
			out, err := commaPat.Split(ctx, growthTestPolicy(limit), tc.subj, tc.n, MatchConfig{})
			if limit < 65*splitElem {
				requireGrowthLimit(t, err, LimitMemory, PhaseMatch, limit, false)
				if out != nil {
					t.Fatalf("n=%d limit=%d: partial split output len=%d", tc.n, limit, len(out))
				}
			} else if err != nil || len(out) != 33 {
				t.Fatalf("n=%d limit=%d: len=%d err=%v, want 33 fields", tc.n, limit, len(out), err)
			}
		}
	}
	// Use an active rollback checkpoint (alternation) so capture undo logging
	// exercises capLog growth under bounded execution memory.
	p, err = Compile(ctx, UnlimitedCompilePolicy(), "(?:"+strings.Repeat("()", 32)+"|x)", CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	policy = growthTestPolicy(1376)
	if ok, err := p.Matches(ctx, policy, "", MatchConfig{}); ok || err == nil {
		t.Fatalf("VM pressure: matched=%v err=%v", ok, err)
	}
	entries := 0
	for m, err := range p.All(ctx, policy, "", MatchConfig{}) {
		entries++
		requireGrowthLimit(t, err, LimitMemory, PhaseMatch, 1376, false)
		if m.pattern != nil {
			t.Fatal("iterator failure returned a match")
		}
	}
	if entries != 1 {
		t.Fatalf("iterator error entries=%d", entries)
	}
}

func TestIteratorDetachedBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p, err := Compile(ctx, UnlimitedCompilePolicy(), "(*LIMIT_HEAP=1),", CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	subj := newStringSubject("a,b")
	var budget execBudget
	pol := growthTestPolicy(4096)
	var mcfg MatchConfig
	effOpts, checkOff, err := validateMatchEntryInto(&budget, ctx, p, &pol, &subj, &mcfg, PhaseMatch, false)
	if err != nil {
		t.Fatal(err)
	}
	var it iteratorState
	p.attachIteratorVM(&it, subj, &budget, effOpts, checkOff, &mcfg)
	if it.err != nil || it.vm == nil {
		t.Fatalf("attachIteratorVM: vm=%v err=%v", it.vm, it.err)
	}
	it.vm.budget.workUsed, it.vm.budget.scanTicks = 91, 250
	it.vm.budget.extraMem = 768
	want := it.vm.budget
	want.sc, want.baseMem = nil, 0

	it.Close()
	if it.vm != nil || it.activeBudget() != &it.budget || it.budget != want {
		t.Fatalf("after Close: vm=%v budget=%+v, want %+v", it.vm, it.budget, want)
	}
	it.Close()
	if it.budget != want {
		t.Fatalf("after second Close: budget=%+v, want %+v", it.budget, want)
	}
	if err := it.activeBudget().checkCanAllocate(256, "fits after baseMem retired"); err != nil {
		t.Fatalf("256B after baseMem retirement failed: %v", err)
	}
	requireGrowthLimit(t, it.activeBudget().checkCanAllocate(257, "exceeds preserved extraMem"), LimitMemory, PhaseMatch, 1024, true)
	cancel()
	if err := it.activeBudget().scanTicksN(6, "detached cancel"); !errors.Is(err, context.Canceled) {
		t.Fatalf("detached iterator cancellation = %v", err)
	}
}

func TestGrowthSubroutineRelocationBoundary(t *testing.T) {
	if wordBytes != 8 {
		t.Skip("boundary derived for 64-bit frame sizes")
	}
	ctx := context.Background()
	p, err := Compile(ctx, UnlimitedCompilePolicy(), `^(aa|bb)(?1)(?:cc|dd)(?:cc|dd)z`, CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatal(err)
	}
	// At the recursion-exit boundary, base=p.baseMem, capLog=2*bytesPerCapUndo
	// (2 entries recorded inside the subroutine; outer uncheckpointed captures
	// elide undo logging), retained recursion stack=bytesPerRecurseFrame, and
	// savedRecurse=bytesPerRecurseFrame.
	// Growing two btFrames to four needs both old and new frame arrays simultaneously:
	settled := p.baseMem + 2*bytesPerCapUndo + 2*bytesPerRecurseFrame + 4*bytesPerBTFrame
	relocPeak := settled + 2*bytesPerBTFrame
	for _, loopSlack := range []uint64{0, 12} {
		for _, limit := range []uint64{settled, relocPeak - 1 + loopSlack, relocPeak + loopSlack, relocPeak + 1 + loopSlack} {
			subj := newStringSubject("bbbbccccz")
			var budget execBudget
			pol := growthTestPolicy(limit)
			var mcfg MatchConfig
			opts, check, err := validateMatchEntryInto(&budget, ctx, p, &pol, &subj, &mcfg, PhaseMatch, false)
			if err != nil {
				t.Fatal(err)
			}
			vm, err := p.acquireVMExec(subj, &budget, opts, 0, check, OptInt{}, nil, "setup")
			if err != nil {
				t.Fatal(err)
			}
			// Force a fresh dynamic workspace rather than relying on pool reuse.
			vm.sc.frames, vm.sc.capLog, vm.sc.loopLog, vm.sc.srLog, vm.sc.recurseStack, vm.sc.savedRecurse = nil, nil, nil, nil, nil, nil
			vm.sc.captures, vm.sc.groupStarts = make([]Span, 2), make([]int, 2)
			vm.sc.loopCounts, vm.sc.loopLastPos, vm.sc.scriptRuns = nil, nil, nil
			vm.sc.fixedSlackBytes = 0
			if loopSlack > 0 {
				// A preceding counted-repeat invocation can leave these admissible
				// fixed arrays idle. Their slack clips geometric growth unless the
				// bound also leaves room for it at the relocation boundary.
				vm.sc.loopCounts = make([]uint32, 0, 1)
				vm.sc.loopLastPos = make([]int, 0, 1)
				vm.sc.fixedSlackBytes = loopSlack
			}
			_, ok, runErr := vm.searchFrom(0, opts, nil)
			releaseScratch(vm.sc)
			if limit < relocPeak+loopSlack {
				requireGrowthLimit(t, runErr, LimitMemory, PhaseMatch, limit, false)
				if ok {
					t.Fatal("match succeeded after overlap rejection")
				}
			} else if runErr != nil || !ok {
				t.Fatalf("limit=%d matched=%v err=%v", limit, ok, runErr)
			}
		}
	}
}
