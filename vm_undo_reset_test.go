package pcre

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/greatliontech/pcre-go/internal/strategy"
	"github.com/greatliontech/pcre-go/internal/ucp"
)

func runInternalVMAttempt(t *testing.T, patSrc, subjStr string, cfg CompileConfig) (*vmExec, bool) {
	t.Helper()
	ctx := context.Background()
	p, err := Compile(ctx, UnlimitedCompilePolicy(), patSrc, cfg)
	if err != nil {
		t.Fatalf("Compile(%q) failed: %v", patSrc, err)
	}
	subj := newStringSubject(subjStr)
	var budget execBudget
	epol := UnlimitedExecPolicy()
	var mcfg MatchConfig
	opts, check, err := validateMatchEntryInto(&budget, ctx, p, &epol, &subj, &mcfg, PhaseMatch, false)
	if err != nil {
		t.Fatalf("validateMatchEntryInto(%q) failed: %v", patSrc, err)
	}
	vm, err := p.acquireVMExec(subj, &budget, opts, 0, check, OptInt{}, nil, "setup")
	if err != nil {
		t.Fatalf("acquireVMExec(%q) failed: %v", patSrc, err)
	}
	// Start from fresh dynamic slices so pool reuse cannot mask undo allocations.
	vm.sc.frames, vm.sc.capLog, vm.sc.loopLog, vm.sc.srLog, vm.sc.recurseStack, vm.sc.savedRecurse = nil, nil, nil, nil, nil, nil
	vm.resetAttemptState()
	_, ok, runErr := vm.runAttemptAt(0, uint32(len(vm.pat.prog)), 0, 0, 0, true)
	if runErr != nil {
		releaseScratch(vm.sc)
		t.Fatalf("runAttemptAt(%q) error: %v", patSrc, runErr)
	}
	return vm, ok
}

func TestUndoElisionUncheckpointed(t *testing.T) {
	t.Run("captures", func(t *testing.T) {
		pat := "^" + strings.Repeat("(a)", 16)
		vm, ok := runInternalVMAttempt(t, pat, strings.Repeat("a", 16), CompileConfig{NoStartOptimize: true})
		defer releaseScratch(vm.sc)
		if !ok {
			t.Fatal("expected match")
		}
		if len(vm.sc.capLog) != 0 || cap(vm.sc.capLog) != 0 {
			t.Fatalf("uncheckpointed captures allocated capLog: len=%d cap=%d", len(vm.sc.capLog), cap(vm.sc.capLog))
		}
		for g := 1; g <= 16; g++ {
			want := NewSpan(g-1, g)
			if vm.sc.captures[g] != want {
				t.Fatalf("group %d = %+v, want %+v", g, vm.sc.captures[g], want)
			}
		}
	})

	t.Run("fixedLoop", func(t *testing.T) {
		vm, ok := runInternalVMAttempt(t, `^(?:ab){6}`, strings.Repeat("ab", 6), CompileConfig{NoStartOptimize: true})
		defer releaseScratch(vm.sc)
		if !ok {
			t.Fatal("expected match")
		}
		if len(vm.sc.loopLog) != 0 || cap(vm.sc.loopLog) != 0 {
			t.Fatalf("uncheckpointed fixed loop allocated loopLog: len=%d cap=%d", len(vm.sc.loopLog), cap(vm.sc.loopLog))
		}
	})

	t.Run("scriptRunAndAtomic", func(t *testing.T) {
		vm, ok := runInternalVMAttempt(t, `^(*sr:abc)(?>def)`, "abcdef", CompileConfig{UTF: true, NoStartOptimize: true})
		defer releaseScratch(vm.sc)
		if !ok {
			t.Fatal("expected match")
		}
		if len(vm.sc.srLog) != 0 || cap(vm.sc.srLog) != 0 {
			t.Fatalf("uncheckpointed script-run/atomic allocated srLog: len=%d cap=%d", len(vm.sc.srLog), cap(vm.sc.srLog))
		}
	})

	t.Run("backslashK", func(t *testing.T) {
		vm, ok := runInternalVMAttempt(t, `^ab\Kcd`, "abcd", CompileConfig{NoStartOptimize: true})
		defer releaseScratch(vm.sc)
		if !ok {
			t.Fatal("expected match")
		}
		if len(vm.sc.capLog) != 0 || cap(vm.sc.capLog) != 0 {
			t.Fatalf("uncheckpointed \\K allocated capLog: len=%d cap=%d", len(vm.sc.capLog), cap(vm.sc.capLog))
		}
		if vm.sc.startMatch != 2 {
			t.Fatalf("startMatch = %d, want 2", vm.sc.startMatch)
		}
	})
}

func TestUndoCoalescingWithinSingleEpoch(t *testing.T) {
	t.Run("captureAndLoopCoalesce", func(t *testing.T) {
		// One active frame from alternation; the fixed {8} loop mutates capture 1
		// and loop slot 0 eight times within a single rollback epoch.
		vm, ok := runInternalVMAttempt(t, `^(?:(?:(a)){8}|x)`, strings.Repeat("a", 8), CompileConfig{NoStartOptimize: true})
		defer releaseScratch(vm.sc)
		if !ok {
			t.Fatal("expected match")
		}
		// Only 1 capUndoStart + 1 capUndoSpan for group 1, and 1 loopUndo for slot 0.
		if len(vm.sc.capLog) != 2 {
			t.Fatalf("coalesced capLog len = %d, want 2", len(vm.sc.capLog))
		}
		if len(vm.sc.loopLog) != 1 {
			t.Fatalf("coalesced loopLog len = %d, want 1", len(vm.sc.loopLog))
		}
		if vm.sc.captures[1] != NewSpan(7, 8) {
			t.Fatalf("group 1 = %+v, want [7,8)", vm.sc.captures[1])
		}
	})

	t.Run("somCoalesceAndRollback", func(t *testing.T) {
		vm, ok := runInternalVMAttempt(t, `^(?:a\Kb\Kc\K|x)`, "abc", CompileConfig{NoStartOptimize: true})
		defer releaseScratch(vm.sc)
		if !ok {
			t.Fatal("expected match")
		}
		if len(vm.sc.capLog) != 1 {
			t.Fatalf("coalesced SOM capLog len = %d, want 1", len(vm.sc.capLog))
		}
		if vm.sc.startMatch != 3 {
			t.Fatalf("startMatch = %d, want 3", vm.sc.startMatch)
		}

		// Failing branch must roll startMatch all the way back to 0.
		p, err := Compile(context.Background(), UnlimitedCompilePolicy(), `^(?:a\Kb\Kc\Kz|abc)`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := p.Find(context.Background(), UnlimitedExecPolicy(), "abc", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find = (%v, %v), want match", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(0, 3) {
			t.Fatalf("rolled-back Span = %+v, want [0,3)", sp)
		}
	})

	t.Run("srCoalesce", func(t *testing.T) {
		vm, ok := runInternalVMAttempt(t, `^(?:(?:(*sr:a)(?>b)){6}|x)`, strings.Repeat("ab", 6), CompileConfig{UTF: true, NoStartOptimize: true})
		defer releaseScratch(vm.sc)
		if !ok {
			t.Fatal("expected match")
		}
		if len(vm.sc.srLog) != 2 {
			t.Fatalf("coalesced srLog len = %d, want 2 (1 script-run + 1 atomic)", len(vm.sc.srLog))
		}
	})
}

func TestUndoEpochRollbackFidelityAcrossTransitions(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	t.Run("repeatRetryBumpsEpochOnRestoreUndo", func(t *testing.T) {
		// btFrameRepeat stays on stack across retries; each retry calls restoreUndo
		// and must bump undoEpoch so group 1 writes on retry #2 still record undo.
		p, err := Compile(ctx, cpol, `^(?:a+(a)c|a+)`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := p.Find(ctx, epol, "aaa", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(0, 3) {
			t.Fatalf("Span = %+v, want [0,3)", sp)
		}
		if g1, set := m.Group(1); set {
			t.Fatalf("group 1 leaked across btFrameRepeat retries: %+v", g1)
		}
	})

	t.Run("inCapacityFramePushBumpsEpoch", func(t *testing.T) {
		// Prime frames capacity >= 4 so subsequent pushes take allocFrame's
		// in-capacity fast path, then verify an inner alternation frame bumps
		// undoEpoch so inner \K does not coalesce with outer \K.
		p, err := Compile(ctx, cpol, `^(?:a\Kb(?:c\Kd|c)e|z)`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		for range 4 {
			m, ok, err := p.Find(ctx, epol, "abce", MatchConfig{})
			if err != nil || !ok {
				t.Fatalf("Find = (%v, %v)", ok, err)
			}
			if sp := m.Span(); sp != NewSpan(1, 4) {
				t.Fatalf("Span = %+v, want [1,4) (in-capacity allocFrame failed to bump undoEpoch)", sp)
			}
		}
	})

	t.Run("framelessNegativeAssertWithoutOuterFrames", func(t *testing.T) {
		// Entering opAssertNot / opCondAssert with len(frames)==0 must still
		// treat assertDepth > 0 as an active checkpoint so captures written inside
		// the assertion do not elide undo and leak after rollback.
		pNeg, err := Compile(ctx, cpol, `^(?!(a)b)a`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := pNeg.Find(ctx, epol, "ac", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("frameless negative assert Find = (%v, %v)", ok, err)
		}
		if g1, set := m.Group(1); set {
			t.Fatalf("group 1 leaked out of frameless negative lookahead: %+v", g1)
		}

		pCond, err := Compile(ctx, cpol, `^(?(?=(a)b)c|a)`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err = pCond.Find(ctx, epol, "ac", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("frameless cond assert Find = (%v, %v)", ok, err)
		}
		if g1, set := m.Group(1); set {
			t.Fatalf("group 1 leaked out of frameless conditional lookahead: %+v", g1)
		}
	})

	t.Run("framelessNegativeAssertBumpsEpoch", func(t *testing.T) {
		// Outer alternation sets epoch E1; a\K records SOM undo in E1; frameless
		// negative lookahead runs c\K and fails (succeeding the assertion), then
		// calls restoreUndo. Without an epoch bump on opAssertNot entry, c\K would
		// coalesce with a\K and corrupt startMatch from 1 to 3.
		p, err := Compile(ctx, cpol, `^(?:a\Kb(?!c\Kd)ce|z)`, CompileConfig{
			NoStartOptimize:    true,
			AllowLookaroundBsK: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := p.Find(ctx, epol, "abce", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(1, 4) {
			t.Fatalf("Span = %+v, want [1,4) (startMatch corrupted across opAssertNot)", sp)
		}
	})

	t.Run("conditionalAssertBumpsEpoch", func(t *testing.T) {
		// Iteration 1 matches (?=(.)b) with okSub==true, setting group 1 = [0,1)
		// inside the outer alternation's epoch. Fixed-loop iteration 2 enters
		// opCondAssert without pushing a frame; (.) captures [2,3) before 'b'
		// fails. Without an epoch bump on opCondAssert entry, [2,3) coalesces and
		// restoreUndo(capIdx) leaves group 1 corrupted at [2,3) instead of [0,1).
		p, err := Compile(ctx, cpol, `^(?:(?:(?(?=(.)b)..|a)){2}|z)`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := p.Find(ctx, epol, "aba", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(0, 3) {
			t.Fatalf("Span = %+v, want [0,3)", sp)
		}
		if g1, set := m.Group(1); !set || g1 != NewSpan(0, 1) {
			t.Fatalf("group 1 = (%+v, %v), want ([0,1), true) (corrupted across opCondAssert)", g1, set)
		}
	})

	t.Run("nestedNonAtomicAssertionsPreserveNADepth", func(t *testing.T) {
		// Nested non-atomic lookaheads push multiple isNADepth records in srLog.
		// None may be elided or coalesced, and outer failure on \1c must backtrack
		// through both exit records into the inner (*napla:(a|ab)) to retry "ab".
		p, err := Compile(ctx, cpol, `^(*napla:(*napla:(a|ab)))\1c`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := p.Find(ctx, epol, "abc", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find = (%v, %v)", ok, err)
		}
		if sp, set := m.Group(1); !set || sp != NewSpan(0, 2) {
			t.Fatalf("group 1 = (%+v, %v), want ([0,2), true)", sp, set)
		}

		// Force inner (*ACCEPT) inside nested non-atomic lookahead to jump to
		// inner naAssertExitPC, restore outer naAssertExitPC via the isNADepth
		// scan, and then hit outer (*ACCEPT) to exit the outer lookahead.
		pAcc, err := Compile(ctx, cpol, `^(*napla:(*napla:a(*ACCEPT)z)a(*ACCEPT)z)(ab|a)d`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err = pAcc.Find(ctx, epol, "abd", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("nested napla (*ACCEPT) Find = (%v, %v)", ok, err)
		}
		if g1, set := m.Group(1); !set || g1 != NewSpan(0, 2) {
			t.Fatalf("nested napla (*ACCEPT) group 1 = (%+v, %v), want ([0,2), true)", g1, set)
		}
	})

	t.Run("nestedScanSubstringPreservesSubjectBounds", func(t *testing.T) {
		// Distinct inner [2,4) and outer [0,4) bounds smaller than fullLen=5.
		// Both inner and outer opAssertExitSCS must execute, record isNADepth,
		// and restore trueSubjEnd=5 and subj.end=5 so trailing 'z' matches.
		pExit, err := Compile(ctx, cpol, `^(ab(cd))(*scs:(1)(*scs:(2)cd$)abcd$)z`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := pExit.Find(ctx, epol, "abcdz", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("nested scs positive exit Find = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(0, 5) {
			t.Fatalf("nested scs positive exit Span = %+v, want [0,5)", sp)
		}

		// Inner (*ACCEPT) inside nested (*scs:...) jumps via naAssertExitPC
		// restored by the isNADepth scan, then outer (*ACCEPT) exits cleanly.
		pAcc, err := Compile(ctx, cpol, `^(ab(cd))(*scs:(1)(*scs:(2)c(*ACCEPT)x)ab(*ACCEPT)x)z`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err = pAcc.Find(ctx, epol, "abcdz", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("nested scs (*ACCEPT) Find = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(0, 5) {
			t.Fatalf("nested scs (*ACCEPT) Span = %+v, want [0,5)", sp)
		}

		// Backtrack through both completed opAssertExitSCS frames when trailing 'w'
		// fails, falling back to |^abcdz with groups 1 and 2 unset.
		pBack, err := Compile(ctx, cpol, `^(ab(cd))(*scs:(1)(*scs:(2)cd$)abcd$)w|^abcdz`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err = pBack.Find(ctx, epol, "abcdz", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("nested scs backtrack Find = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(0, 5) {
			t.Fatalf("Span = %+v, want [0,5)", sp)
		}
		if g1, set := m.Group(1); set {
			t.Fatalf("group 1 leaked after nested scs backtrack: %+v", g1)
		}
		if g2, set := m.Group(2); set {
			t.Fatalf("group 2 leaked after nested scs backtrack: %+v", g2)
		}
	})

	t.Run("subroutineReturnAndBacktrackAcrossExit", func(t *testing.T) {
		// Capturing inner group 2 inside subroutine (?1) forces restoreCallerCaptures
		// to execute its capUndoSpan reverse-undo path and restore caller's group 2.
		p, err := Compile(ctx, cpol, `^((a|b){2})(?1)(?:c|d)x|^ababdx`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := p.Find(ctx, epol, "ababdx", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(0, 6) {
			t.Fatalf("Span = %+v, want [0,6)", sp)
		}
		if g1, set := m.Group(1); !set || g1 != NewSpan(0, 2) {
			t.Fatalf("subroutine caller group 1 = (%+v, %v), want ([0,2), true)", g1, set)
		}
		if g2, set := m.Group(2); !set || g2 != NewSpan(1, 2) {
			t.Fatalf("subroutine caller group 2 = (%+v, %v), want ([1,2), true)", g2, set)
		}

		// Backtrack across btFrameRecurseExit into (?1) so reverse capUndoSpan
		// entries restore subroutine captures on retry, then restore caller captures
		// on the second return.
		pRetry, err := Compile(ctx, cpol, `^((a|aa))(?1)a$`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err = pRetry.Find(ctx, epol, "aaaa", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("subroutine retry Find = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(0, 4) {
			t.Fatalf("subroutine retry Span = %+v, want [0,4)", sp)
		}
		if g1, set := m.Group(1); !set || g1 != NewSpan(0, 1) {
			t.Fatalf("subroutine retry group 1 = (%+v, %v), want ([0,1), true)", g1, set)
		}
		if g2, set := m.Group(2); !set || g2 != NewSpan(0, 1) {
			t.Fatalf("subroutine retry group 2 = (%+v, %v), want ([0,1), true)", g2, set)
		}

		// Force complete unwind past (?1) to fallback branch.
		pBack, err := Compile(ctx, cpol, `^((a|aa))(?1)z|aaaa`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err = pBack.Find(ctx, epol, "aaaa", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find = (%v, %v)", ok, err)
		}
		if g1, set := m.Group(1); set {
			t.Fatalf("group 1 leaked after subroutine unwind: %+v", g1)
		}
		if g2, set := m.Group(2); set {
			t.Fatalf("group 2 leaked after subroutine unwind: %+v", g2)
		}
	})

	t.Run("subroutineAcceptRestoresCaller", func(t *testing.T) {
		// Gate (*ACCEPT) on (?(R)...) so top-level group 1 matches normally,
		// then (?1) enters the subroutine, mutates group 2, hits (*ACCEPT),
		// calls acceptFromSubroutine -> restoreCallerCaptures, and matches 'b'.
		p, err := Compile(ctx, cpol, `^((a)(?(R)(*ACCEPT)x))(?1)b`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := p.Find(ctx, epol, "aab", MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(0, 3) {
			t.Fatalf("Span = %+v, want [0,3)", sp)
		}
		if g1, set := m.Group(1); !set || g1 != NewSpan(0, 1) {
			t.Fatalf("group 1 = (%+v, %v), want ([0,1), true)", g1, set)
		}
		if g2, set := m.Group(2); !set || g2 != NewSpan(0, 1) {
			t.Fatalf("group 2 = (%+v, %v), want ([0,1), true)", g2, set)
		}
	})

	t.Run("slotsAbove64RollbackCorrectly", func(t *testing.T) {
		// Slots >= 64 exceed the 64-bit coalescing mask and must still record and
		// restore undo entries accurately.
		pat := "^(?:" + strings.Repeat("(a)", 70) + "z|a{70})"
		p, err := Compile(ctx, cpol, pat, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		m, ok, err := p.Find(ctx, epol, strings.Repeat("a", 70), MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("Find = (%v, %v)", ok, err)
		}
		for g := 1; g <= 70; g++ {
			if sp, set := m.Group(g); set {
				t.Fatalf("group %d leaked after rollback: %+v", g, sp)
			}
		}
	})
}

func TestResetAttemptStateTouchedSlots(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// Possessive optional group commits groups 1 and 2, loop slot 0, and
	// script-run slot 0 via opAtomicExit (discarding frames without restoreUndo)
	// before failing on 'q' at offset 0. Attempt 7 at 'q' skips the optional
	// group, so resetAttemptState must clear every dirty slot from attempt 0.
	p, err := Compile(ctx, cpol, `(?:(a)(b)(?:x){2}(*sr:cd))?+(q)`, CompileConfig{UTF: true, NoStartOptimize: true})
	if err != nil {
		t.Fatal(err)
	}
	subj := "abxxcd_q"
	m, ok, err := p.Find(ctx, epol, subj, MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find = (%v, %v)", ok, err)
	}
	if sp := m.Span(); sp != NewSpan(7, 8) {
		t.Fatalf("Span = %+v, want [7,8)", sp)
	}
	for g := 1; g <= 2; g++ {
		if sp, set := m.Group(g); set {
			t.Fatalf("stale group %d leaked from failed attempt: %+v", g, sp)
		}
	}
	if g3, set := m.Group(3); !set || g3 != NewSpan(7, 8) {
		t.Fatalf("group 3 = (%+v, %v), want ([7,8), true)", g3, set)
	}

	// Possessive optional group commits capture 1 via opAtomicExit (discarding
	// frames without restoreUndo) before failing on 'y' at offset 0. Attempt 3
	// at 'y' skips the optional group, so resetAttemptState must clear dirty
	// captures from failed attempt 0.
	pPoss, err := Compile(ctx, cpol, `(?:(a)x)?+y`, CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatal(err)
	}
	m, ok, err = pPoss.Find(ctx, epol, "ax_y", MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("possessive Find = (%v, %v)", ok, err)
	}
	if sp := m.Span(); sp != NewSpan(3, 4) {
		t.Fatalf("possessive Span = %+v, want [3,4)", sp)
	}
	if g1, set := m.Group(1); set {
		t.Fatalf("stale group 1 leaked from failed possessive attempt: %+v", g1)
	}

	// Repeated matches via FindAll reuse the same vmExec across matches; match 2
	// must not inherit group 1 populated by match 1.
	pAlt, err := Compile(ctx, cpol, `(a)x|y`, CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatal(err)
	}
	ms, err := pAlt.FindAll(ctx, epol, "axy", -1, MatchConfig{})
	if err != nil || len(ms) != 2 {
		t.Fatalf("FindAll = (len=%d, err=%v), want 2 matches", len(ms), err)
	}
	if g1, set := ms[0].Group(1); !set || g1 != NewSpan(0, 1) {
		t.Fatalf("match 0 group 1 = (%+v, %v), want ([0,1), true)", g1, set)
	}
	if g1, set := ms[1].Group(1); set {
		t.Fatalf("match 1 inherited stale group 1 from match 0: %+v", g1)
	}

	// Verify pooled scratch reuse clears all slots on acquireVMExec even when a
	// previous invocation wrote high-numbered capture slots.
	pMany, err := Compile(ctx, cpol, strings.Repeat("(a)", 12), CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok, err := pMany.Find(ctx, epol, strings.Repeat("a", 12), MatchConfig{}); err != nil || !ok {
		t.Fatalf("prime Find failed: ok=%v err=%v", ok, err)
	}
	pOpt, err := Compile(ctx, cpol, strings.Repeat("(a)?", 12)+"b", CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatal(err)
	}
	m, ok, err = pOpt.Find(ctx, epol, "b", MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("reused scratch Find failed: ok=%v err=%v", ok, err)
	}
	for g := 1; g <= 12; g++ {
		if sp, set := m.Group(g); set {
			t.Fatalf("stale pooled group %d leaked into subsequent invocation: %+v", g, sp)
		}
	}
}

func refDecodeRuneInSpan(b []byte, i, end int) (rune, int) {
	if b0 := b[i]; b0 < 0x80 {
		return rune(b0), 1
	}
	r, sz := utf8.DecodeRune(b[i:end])
	if r == utf8.RuneError && sz == 1 && i+2 < end {
		b0, b1, b2 := b[i], b[i+1], b[i+2]
		if b0 == 0xED && (b1&0xE0) == 0xA0 && (b2&0xC0) == 0x80 {
			return rune(((uint32(b0 & 0x0F)) << 12) | ((uint32(b1 & 0x3F)) << 6) | uint32(b2&0x3F)), 3
		}
	}
	return r, sz
}

func refDecodeLastRuneBefore(b []byte, i int) (rune, int) {
	if b0 := b[i-1]; b0 < 0x80 {
		return rune(b0), 1
	}
	r, sz := utf8.DecodeLastRune(b[:i])
	if r == utf8.RuneError && sz == 1 && i >= 3 {
		b0, b1, b2 := b[i-3], b[i-2], b[i-1]
		if b0 == 0xED && (b1&0xE0) == 0xA0 && (b2&0xC0) == 0x80 {
			return rune(((uint32(b0 & 0x0F)) << 12) | ((uint32(b1 & 0x3F)) << 6) | uint32(b2&0x3F)), 3
		}
	}
	return r, sz
}

func refValidateUTF8Span(b []byte, from, to int) (int, bool) {
	for i := from; i < to; {
		if b[i] < 0x80 {
			i++
			continue
		}
		r, sz := utf8.DecodeRune(b[i:to])
		if r == utf8.RuneError && sz <= 1 {
			return i, false
		}
		i += sz
	}
	return 0, true
}

func TestUTF8DecodeAndValidateEquivalence(t *testing.T) {
	// Representative boundary inputs covering ASCII, valid 2/3/4-byte, overlongs,
	// surrogates, >U+10FFFF, lone continuations, invalid lead bytes, and truncation.
	samples := [][]byte{
		{0x00}, {0x41}, {0x7F}, {0x80}, {0xBF}, {0xC0}, {0xC1}, {0xC2}, {0xDF},
		{0xE0}, {0xED}, {0xEF}, {0xF0}, {0xF4}, {0xF5}, {0xFF},
		{0xC0, 0x80}, {0xC1, 0xBF}, {0xC2, 0x7F}, {0xC2, 0x80}, {0xC2, 0xBF}, {0xC2, 0xC0},
		{0xDF, 0x80}, {0xDF, 0xBF},
		{0xE0, 0x80, 0x80}, {0xE0, 0x9F, 0xBF}, {0xE0, 0xA0, 0x80}, {0xE0, 0xBF, 0xBF},
		{0xE0, 0xA0}, {0xE0, 0xA0, 0x41},
		{0xE1, 0x80, 0x80}, {0xEC, 0xBF, 0xBF},
		{0xED, 0x80, 0x80}, {0xED, 0x9F, 0xBF}, // U+D000..U+D7FF valid
		{0xED, 0xA0, 0x80}, {0xED, 0xAD, 0xBF}, {0xED, 0xBF, 0xBF}, // U+D800..U+DFFF surrogates
		{0xED, 0xA0}, {0xED, 0xA0, 0x41}, {0xED, 0xA0, 0x80, 0x80},
		{0xEE, 0x80, 0x80}, {0xEF, 0xBF, 0xBD}, {0xEF, 0xBF, 0xBF},
		{0xF0, 0x80, 0x80, 0x80}, {0xF0, 0x8F, 0xBF, 0xBF}, {0xF0, 0x90, 0x80, 0x80},
		{0xF0, 0x90, 0x80}, {0xF0, 0x90, 0x80, 0x41},
		{0xF1, 0x80, 0x80, 0x80}, {0xF3, 0xBF, 0xBF, 0xBF},
		{0xF4, 0x80, 0x80, 0x80}, {0xF4, 0x8F, 0xBF, 0xBF},
		{0xF4, 0x90, 0x80, 0x80}, {0xF4, 0xBF, 0xBF, 0xBF},
		{0xF5, 0x80, 0x80, 0x80}, {0xFF, 0x80, 0x80, 0x80},
		[]byte("aé€😀z"),
		append([]byte("0123456789abcdef"), 0xED, 0xA0, 0x80, 'x'),
		append([]byte("0123456789abcdef"), 0xE0, 0x80, 0x80, 'x'),
		append([]byte("0123456789abcdef"), 0xF0, 0x8F, 0x80, 0x80, 'x'),
		append([]byte("0123456789abcdef"), 0xF4, 0x90, 0x80, 0x80, 'x'),
		append([]byte("0123456789abcdef"), 0xC2),
	}

	for _, raw := range samples {
		vb := newBytesSubject(raw)
		vs := newStringSubject(string(raw))

		for start := 0; start < len(raw); start++ {
			for end := start + 1; end <= len(raw); end++ {
				wantR, wantSz := refDecodeRuneInSpan(raw, start, end)
				if gotR, gotSz := vb.decodeRuneInSpan(start, end); gotR != wantR || gotSz != wantSz {
					t.Fatalf("bytes decodeRuneInSpan(%x, %d, %d) = (%U, %d), want (%U, %d)", raw, start, end, gotR, gotSz, wantR, wantSz)
				}
				if gotR, gotSz := vs.decodeRuneInSpan(start, end); gotR != wantR || gotSz != wantSz {
					t.Fatalf("string decodeRuneInSpan(%x, %d, %d) = (%U, %d), want (%U, %d)", raw, start, end, gotR, gotSz, wantR, wantSz)
				}
			}
		}

		for pos := 1; pos <= len(raw); pos++ {
			wantR, wantSz := refDecodeLastRuneBefore(raw, pos)
			if gotR, gotSz := vb.decodeLastRuneBefore(pos); gotR != wantR || gotSz != wantSz {
				t.Fatalf("bytes decodeLastRuneBefore(%x, %d) = (%U, %d), want (%U, %d)", raw, pos, gotR, gotSz, wantR, wantSz)
			}
			if gotR, gotSz := vs.decodeLastRuneBefore(pos); gotR != wantR || gotSz != wantSz {
				t.Fatalf("string decodeLastRuneBefore(%x, %d) = (%U, %d), want (%U, %d)", raw, pos, gotR, gotSz, wantR, wantSz)
			}
		}

		for from := 0; from <= len(raw); from++ {
			for to := from; to <= len(raw); to++ {
				wantOff, wantOK := refValidateUTF8Span(raw, from, to)

				// Unbudgeted (nil and unlimited).
				if off, ok, err := vb.validateUTF8SpanBudget(from, to, nil); err != nil || ok != wantOK || off != wantOff {
					t.Fatalf("bytes unbudgeted validate(%x, %d, %d) = (%d, %v, %v), want (%d, %v, nil)", raw, from, to, off, ok, err, wantOff, wantOK)
				}
				if off, ok, err := vs.validateUTF8SpanBudget(from, to, nil); err != nil || ok != wantOK || off != wantOff {
					t.Fatalf("string unbudgeted validate(%x, %d, %d) = (%d, %v, %v), want (%d, %v, nil)", raw, from, to, off, ok, err, wantOff, wantOK)
				}

				// Budgeted (bounded work policy, ample budget).
				b := newExecBudget(context.Background(), PhaseMatch, effectiveExecLimits{workLimited: true, maxWork: 10000})
				if off, ok, err := vb.validateUTF8SpanBudget(from, to, &b); err != nil || ok != wantOK || off != wantOff {
					t.Fatalf("bytes budgeted validate(%x, %d, %d) = (%d, %v, %v), want (%d, %v, nil)", raw, from, to, off, ok, err, wantOff, wantOK)
				}
				b2 := newExecBudget(context.Background(), PhaseMatch, effectiveExecLimits{workLimited: true, maxWork: 10000})
				if off, ok, err := vs.validateUTF8SpanBudget(from, to, &b2); err != nil || ok != wantOK || off != wantOff {
					t.Fatalf("string budgeted validate(%x, %d, %d) = (%d, %v, %v), want (%d, %v, nil)", raw, from, to, off, ok, err, wantOff, wantOK)
				}
			}
		}
	}

	// Verify budgeted validation enforces work limits and cancellation on multi-byte UTF-8.
	longUTF8 := strings.Repeat("é€😀", 200)
	vs := newStringSubject(longUTF8)
	tight := newExecBudget(context.Background(), PhaseMatch, effectiveExecLimits{workLimited: true, maxWork: 2})
	if _, _, err := vs.validateUTF8SpanBudget(0, len(longUTF8), &tight); err == nil {
		t.Fatal("budgeted UTF-8 validation did not enforce work limit on multi-byte text")
	} else {
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitWork {
			t.Fatalf("budgeted UTF-8 validation error = %v, want LimitWork", err)
		}
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled := newExecBudget(cancelCtx, PhaseMatch, effectiveExecLimits{})
	if _, _, err := vs.validateUTF8SpanBudget(0, len(longUTF8), &cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled UTF-8 validation error = %v, want context.Canceled", err)
	}

	// Verify OptMatchInvalidUTF splits identically on surrogate and overlong boundaries
	// in both unlimited and bounded-work modes.
	pInv, err := Compile(context.Background(), UnlimitedCompilePolicy(), `abc`, CompileConfig{UTF: true, MatchInvalidUTF: true})
	if err != nil {
		t.Fatal(err)
	}
	badSubj := append([]byte("zz"), 0xED, 0xA0, 0x80)
	badSubj = append(badSubj, []byte("abc")...)
	for _, pol := range []ExecPolicy{UnlimitedExecPolicy(), DefaultExecPolicy()} {
		m, ok, err := pInv.FindBytes(context.Background(), pol, badSubj, MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("OptMatchInvalidUTF FindBytes = (%v, %v)", ok, err)
		}
		if sp := m.Span(); sp != NewSpan(5, 8) {
			t.Fatalf("OptMatchInvalidUTF Span = %+v, want [5,8)", sp)
		}
	}
}

func TestUTF8SWARAndChunkBoundaryEquivalence(t *testing.T) {
	checkBoth := func(t *testing.T, raw []byte) {
		t.Helper()
		wantOff, wantOK := refValidateUTF8Span(raw, 0, len(raw))
		vb := newBytesSubject(raw)
		vs := newStringSubject(string(raw))
		if off, ok, err := vb.validateUTF8SpanBudget(0, len(raw), nil); err != nil || ok != wantOK || off != wantOff {
			t.Fatalf("bytes unbudgeted(%x) = (%d, %v, %v), want (%d, %v, nil)", raw, off, ok, err, wantOff, wantOK)
		}
		if off, ok, err := vs.validateUTF8SpanBudget(0, len(raw), nil); err != nil || ok != wantOK || off != wantOff {
			t.Fatalf("string unbudgeted(%x) = (%d, %v, %v), want (%d, %v, nil)", raw, off, ok, err, wantOff, wantOK)
		}
		b1 := newExecBudget(context.Background(), PhaseMatch, effectiveExecLimits{workLimited: true, maxWork: 10000})
		if off, ok, err := vb.validateUTF8SpanBudget(0, len(raw), &b1); err != nil || ok != wantOK || off != wantOff {
			t.Fatalf("bytes budgeted(%x) = (%d, %v, %v), want (%d, %v, nil)", raw, off, ok, err, wantOff, wantOK)
		}
		b2 := newExecBudget(context.Background(), PhaseMatch, effectiveExecLimits{workLimited: true, maxWork: 10000})
		if off, ok, err := vs.validateUTF8SpanBudget(0, len(raw), &b2); err != nil || ok != wantOK || off != wantOff {
			t.Fatalf("string budgeted(%x) = (%d, %v, %v), want (%d, %v, nil)", raw, off, ok, err, wantOff, wantOK)
		}
	}

	// 1. ASCII 16-byte / 8-byte / tail alignment transitions (lengths 0..34).
	trailers := [][]byte{
		{},
		{'a'},
		{0x80},
		{0xC0, 0x80},
		{0xC1, 0xBF},
		{0xC2},
		{0xC2, 0x80},
		{0xC2, 0x41},
		{0xDF, 0xBF},
		{0xE0, 0x9F, 0xBF},
		{0xE0, 0xA0, 0x80},
		{0xED},
		{0xED, 0x9F, 0xBF},
		{0xED, 0xA0, 0x80},
		{0xF0, 0x8F, 0xBF, 0xBF},
		{0xF0, 0x90, 0x80, 0x80},
		{0xF4, 0x8F, 0xBF, 0xBF},
		{0xF4, 0x90, 0x80, 0x80},
		{0xF5, 0x80, 0x80, 0x80},
		[]byte("Привет мир!"),
		[]byte("日本語テスト🚀🔥"),
	}
	for asciiLen := 0; asciiLen <= 34; asciiLen++ {
		prefix := strings.Repeat("a", asciiLen)
		for _, tr := range trailers {
			buf := append([]byte(prefix), tr...)
			checkBoth(t, buf)
			buf = append(buf, []byte("tail12345678")...)
			checkBoth(t, buf)
		}
	}

	// 2. Exhaustive 2-byte SWAR lane coverage across all 4 16-bit lanes with and
	// without a leading 8-byte valid 2-byte word ("Прив") and trailing ASCII/UTF-8.
	b1Probe := []byte{0x00, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xFF}
	for _, lead := range []int{0x00, 0x7F, 0x80, 0xBF, 0xC0, 0xC1, 0xC2, 0xC3, 0xD0, 0xDE, 0xDF, 0xE0, 0xED, 0xF0, 0xF4, 0xF5, 0xFF} {
		for _, b1 := range b1Probe {
			for lane := 0; lane < 4; lane++ {
				for _, withPrefix := range []bool{false, true} {
					var buf []byte
					if withPrefix {
						buf = append(buf, []byte("Прив")...) // 8 bytes (4 valid 2-byte runes)
					}
					for l := 0; l < 4; l++ {
						if l == lane {
							buf = append(buf, byte(lead), b1)
						} else {
							buf = append(buf, 0xD0, 0xB0) // 'а'
						}
					}
					checkBoth(t, buf)
					checkBoth(t, append(append([]byte(nil), buf...), ' '))
				}
			}
		}
	}
	// Valid 8-byte 2-byte run immediately followed by ASCII / 3-byte / 4-byte / invalid bytes.
	for _, next := range [][]byte{
		[]byte(" ascii tail 12345678"),
		[]byte("日本語テスト 東京"),
		[]byte("🚀🔥🌊🎯🌟🎉"),
		{0x80, 'a', 'b', 'c', 'd', 'e', 'f', 'g'},
		{0xC2, 'a', 'b', 'c', 'd', 'e', 'f', 'g'},
	} {
		checkBoth(t, append([]byte("Прив"), next...))
	}

	// 3. Exhaustive 3-byte SWAR lane coverage (slots 0 and 1, overlongs, surrogates, valid 0xE0/0xED).
	b1Probe3 := []byte{0x7F, 0x80, 0x9F, 0xA0, 0xBF, 0xC0}
	b2Probe3 := []byte{0x7F, 0x80, 0xBF, 0xC0}
	for b0 := 0xDF; b0 <= 0xF0; b0++ {
		for _, b1 := range b1Probe3 {
			for _, b2 := range b2Probe3 {
				for slot := 0; slot < 2; slot++ {
					var buf []byte
					buf = append(buf, []byte("日本")...) // 6-byte valid prefix
					if slot == 0 {
						buf = append(buf, byte(b0), b1, b2, 0xE6, 0x9C, 0xAC, 'x', 'y')
					} else {
						buf = append(buf, 0xE6, 0x9C, 0xAC, byte(b0), b1, b2, 'x', 'y')
					}
					checkBoth(t, buf)
					checkBoth(t, buf[6:]) // without prefix
				}
			}
		}
	}

	// 4. Exhaustive 4-byte SWAR lane coverage (slots 0 and 1, F0 overlong, F4 > U+10FFFF, F5..F8).
	b1Probe4 := []byte{0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xBF, 0xC0}
	for b0 := 0xEF; b0 <= 0xF8; b0++ {
		for _, b1 := range b1Probe4 {
			for _, b2 := range []byte{0x7F, 0x80, 0xBF, 0xC0} {
				for _, b3 := range []byte{0x7F, 0x80, 0xBF, 0xC0} {
					for slot := 0; slot < 2; slot++ {
						var buf []byte
						buf = append(buf, []byte("🚀🔥")...) // 8-byte valid prefix
						if slot == 0 {
							buf = append(buf, byte(b0), b1, b2, b3, 0xF0, 0x9F, 0x9A, 0x80)
						} else {
							buf = append(buf, 0xF0, 0x9F, 0x9A, 0x80, byte(b0), b1, b2, b3)
						}
						checkBoth(t, buf)
						checkBoth(t, buf[8:]) // without prefix
					}
				}
			}
		}
	}

	// 5. Budgeted 64-byte chunk boundaries (straddling valid runes and adversarial continuation runs).
	boundaryCases := [][]byte{
		// Valid 2-, 3-, 4-byte runes straddling offset 64.
		append(bytes.Repeat([]byte("a"), 63), append([]byte("é"), bytes.Repeat([]byte("b"), 16)...)...),
		append(bytes.Repeat([]byte("a"), 62), append([]byte("€"), bytes.Repeat([]byte("b"), 16)...)...),
		append(bytes.Repeat([]byte("a"), 63), append([]byte("€"), bytes.Repeat([]byte("b"), 16)...)...),
		append(bytes.Repeat([]byte("a"), 61), append([]byte("😀"), bytes.Repeat([]byte("b"), 16)...)...),
		append(bytes.Repeat([]byte("a"), 62), append([]byte("😀"), bytes.Repeat([]byte("b"), 16)...)...),
		append(bytes.Repeat([]byte("a"), 63), append([]byte("😀"), bytes.Repeat([]byte("b"), 16)...)...),
		// Valid 2/3/4-byte rune followed by lone continuations across offset 64 (must NOT split the valid rune).
		append(bytes.Repeat([]byte("a"), 60), 0xC2, 0x80, 0x80, 0x80, 0x80, 'z'),
		append(bytes.Repeat([]byte("a"), 60), 0xE2, 0x82, 0xAC, 0x80, 0x80, 'z'),
		append(bytes.Repeat([]byte("a"), 60), 0xF0, 0x90, 0x80, 0x80, 0x80, 'z'),
		append(bytes.Repeat([]byte("a"), 61), 0x80, 0x80, 0x80, 0x80, 'z'),
		append(bytes.Repeat([]byte("a"), 63), 0xC2, 'A', 'B', 'C'),
		append(bytes.Repeat([]byte("a"), 62), 0xED, 0xA0, 0x80, 'z'),
		append(bytes.Repeat([]byte("a"), 63), 0xED, 0xA0, 0x80, 'z'),
	}
	for _, raw := range boundaryCases {
		checkBoth(t, raw)
	}

	// 6. Pattern UTF-8 validation across the 4096-byte chunk boundary.
	for _, tc := range []struct {
		name    string
		pat     []byte
		wantOK  bool
		wantOff int
	}{
		{
			name:   "valid4ByteStraddling4096",
			pat:    append(bytes.Repeat([]byte("a"), 4094), []byte("😀z")...),
			wantOK: true,
		},
		{
			name:    "valid2ByteThenLoneContinuationsAcross4096",
			pat:     append(bytes.Repeat([]byte("a"), 4092), 0xC2, 0x80, 0x80, 0x80, 0x80, 'z'),
			wantOK:  false,
			wantOff: 4094,
		},
		{
			name:    "surrogateStraddling4096",
			pat:     append(bytes.Repeat([]byte("a"), 4095), 0xED, 0xA0, 0x80, 'z'),
			wantOK:  false,
			wantOff: 4095,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := CompileBytes(context.Background(), UnlimitedCompilePolicy(), tc.pat, CompileConfig{UTF: true})
			if tc.wantOK {
				if err != nil {
					t.Fatalf("CompileBytes failed: %v", err)
				}
				return
			}
			var ce *CompileError
			if !errors.As(err, &ce) || ce.Code != CompileErrBadUTF8Pattern || ce.Offset != tc.wantOff {
				t.Fatalf("CompileBytes err = %v (ce=%+v), want CompileErrBadUTF8Pattern at %d", err, ce, tc.wantOff)
			}
		})
	}

	// 7. Cross-16-byte-word prevLead propagation (w0->w1 p1=0x80 and iter0->iter1 prevLead=0x80)
	// and non-zero span [from, to) offset accuracy with hostile surrounding bytes.
	straddle16Valid := []byte("aaaaaaa\xC2\x80aaaaaa\xC2\x80aaaaaa\xC2\x80aaaaaa\xC2\x80tail")
	checkBoth(t, straddle16Valid)
	straddle16BadW1 := []byte("aaaaaaa\xC2Aaaaaaa\xC2\x80aaaaaa\xC2\x80tail12345678")
	checkBoth(t, straddle16BadW1)
	straddle16BadIter2 := []byte("aaaaaaa\xC2\x80aaaaaa\xC2Aaaaaaa\xC2\x80tail12345678")
	checkBoth(t, straddle16BadIter2)
	for _, inner := range [][]byte{
		[]byte("abcdefg\xE0\x80\x80xyz"),
		[]byte("abcdefg\xF4\x90\x80\x80xyz"),
		straddle16Valid,
		straddle16BadIter2,
		append([]byte{0x80}, bytes.Repeat([]byte("a"), 16)...),
		append(bytes.Repeat([]byte("a"), 16), 0xC2),
		append(bytes.Repeat([]byte("a"), 15), 0xC2),
		append(bytes.Repeat([]byte("a"), 63), append([]byte("é"), bytes.Repeat([]byte("b"), 16)...)...),
	} {
		// Surround [from, to) with a dangling lead before and continuation after.
		wrapped := make([]byte, 0, len(inner)+8)
		wrapped = append(wrapped, 'x', 'y', 'z', 0xFF, 0xC2)
		from := len(wrapped)
		wrapped = append(wrapped, inner...)
		to := len(wrapped)
		wrapped = append(wrapped, 0x80, 0x80, 0xFF)
		wantOff, wantOK := refValidateUTF8Span(wrapped, from, to)
		for _, isBytes := range []bool{true, false} {
			var v subjectView
			if isBytes {
				v = newBytesSubject(wrapped)
			} else {
				v = newStringSubject(string(wrapped))
			}
			if off, ok, err := v.validateUTF8SpanBudget(from, to, nil); err != nil || ok != wantOK || off != wantOff {
				t.Fatalf("non-zero span unbudgeted(bytes=%v, [%d:%d]) = (%d, %v, %v), want (%d, %v, nil)", isBytes, from, to, off, ok, err, wantOff, wantOK)
			}
			b := newExecBudget(context.Background(), PhaseMatch, effectiveExecLimits{workLimited: true, maxWork: 10000})
			if off, ok, err := v.validateUTF8SpanBudget(from, to, &b); err != nil || ok != wantOK || off != wantOff {
				t.Fatalf("non-zero span budgeted(bytes=%v, [%d:%d]) = (%d, %v, %v), want (%d, %v, nil)", isBytes, from, to, off, ok, err, wantOff, wantOK)
			}
		}
	}

	// 8. Tight work-limit precedence: invalid byte at index 63 triggers LimitWork
	// (64 ticks crosses a 64-tick work step), whereas an early invalid byte at
	// index 5 charges only badOff-i+1 == 6 ticks and reports invalid UTF-8 rather
	// than overcharging the full 64-byte chunk.
	rawLim := append(bytes.Repeat([]byte("a"), 63), 0xFF)
	bLim := newExecBudget(context.Background(), PhaseMatch, effectiveExecLimits{workLimited: true, maxWork: 1})
	bLim.workUsed = 1
	if _, _, err := newBytesSubject(rawLim).validateUTF8SpanBudget(0, len(rawLim), &bLim); err == nil {
		t.Fatal("expected LimitWork before reporting invalid UTF-8 at offset 63")
	} else {
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitWork {
			t.Fatalf("err = %v, want LimitWork", err)
		}
	}
	rawEarly := append(append([]byte("aaaaa"), 0xFF), bytes.Repeat([]byte("a"), 58)...)
	bEarly := newExecBudget(context.Background(), PhaseMatch, effectiveExecLimits{workLimited: true, maxWork: 1})
	bEarly.workUsed = 1
	if off, ok, err := newBytesSubject(rawEarly).validateUTF8SpanBudget(0, len(rawEarly), &bEarly); err != nil || ok || off != 5 || bEarly.scanTicks != 6 {
		t.Fatalf("early invalid budgeted = (off=%d, ok=%v, err=%v, scanTicks=%d), want (5, false, nil, 6)", off, ok, err, bEarly.scanTicks)
	}
}

func TestUCPLookupAndMatchPropertyBoundaries(t *testing.T) {
	if got := ucp.Lookup(-1); got != ucp.DummyRecord {
		t.Fatalf("Lookup(-1) = %+v, want DummyRecord", got)
	}
	if got := ucp.Lookup(ucp.MaxCodePoint + 1); got != ucp.DummyRecord {
		t.Fatalf("Lookup(MaxCodePoint+1) = %+v, want DummyRecord", got)
	}
	// Verify PTSpace/PTPXSpace ASCII shortcut matches full UCP table for 0..0x250.
	for r := rune(0); r <= 0x250; r++ {
		want := ucp.IsHSpace(r) || ucp.IsVSpace(r) || uint16(ucp.Lookup(r).Category()) == ucp.UcpZ
		for _, pt := range []uint16{ucp.PTSpace, ucp.PTPXSpace} {
			if got := ucp.MatchProperty(r, pt, 0); got != want {
				t.Fatalf("MatchProperty(%U, %d) = %v, want %v", r, pt, got, want)
			}
		}
	}
}

func countProgOp(p *Pattern, op opCode) int {
	n := 0
	for _, inst := range p.prog {
		if inst.Op == op {
			n++
		}
	}
	return n
}

func TestOpLiteralFusionAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	checkMatchBoth := func(t *testing.T, p *Pattern, subj []byte, cfg MatchConfig, wantOK bool, wantSpan Span) {
		t.Helper()
		for _, mode := range []strategy.Mode{strategy.Auto, strategy.PrefilterVM, strategy.VM} {
			mctx := strategy.WithForced(ctx, mode)
			mb, okB, errB := p.FindBytes(mctx, epol, subj, cfg)
			if errB != nil || okB != wantOK || (wantOK && mb.Span() != wantSpan) {
				t.Fatalf("FindBytes(mode=%v) = (ok=%v, span=%+v, err=%v), want (ok=%v, span=%+v, nil)", mode, okB, mb.Span(), errB, wantOK, wantSpan)
			}
			ms, okS, errS := p.Find(mctx, epol, string(subj), cfg)
			if errS != nil || okS != wantOK || (wantOK && ms.Span() != wantSpan) {
				t.Fatalf("Find(mode=%v) = (ok=%v, span=%+v, err=%v), want (ok=%v, span=%+v, nil)", mode, okS, ms.Span(), errS, wantOK, wantSpan)
			}
		}
	}

	// 1. Exact byte-mode, exact UTF-8 multi-byte, caseless byte-mode, and caseless UTF-8 ASCII emit opLiteral.
	for _, tc := range []struct {
		name         string
		pat          string
		cfg          CompileConfig
		subj         string
		wantOK       bool
		wantSpan     Span
		noMatchSubjs []string
		wantLits     int
	}{
		{
			name:         "byteExact",
			pat:          `[a-z]+: user=([a-z0-9_]+)`,
			subj:         "svc: user=alice",
			wantOK:       true,
			wantSpan:     NewSpan(0, 15),
			noMatchSubjs: []string{"svc: user!alice", "svc: us"},
			wantLits:     1,
		},
		{
			name:         "utf8MultiByteExact",
			pat:          `\p{Han}+\s+漢字 🌟🎉`,
			cfg:          CompileConfig{UTF: true, UCP: true},
			subj:         "東京 漢字 🌟🎉!",
			wantOK:       true,
			wantSpan:     NewSpan(0, len("東京 漢字 🌟🎉")),
			noMatchSubjs: []string{"東京 漢字 🌟!", "東京 漢"},
			wantLits:     1,
		},
		{
			name:         "byteCaseless",
			pat:          `[0-9]+NEEDLE_TOKEN_42`,
			cfg:          CompileConfig{Caseless: true},
			subj:         "xx99needle_Token_42zz",
			wantOK:       true,
			wantSpan:     NewSpan(2, 19),
			noMatchSubjs: []string{"99needle_Token_43", "99needle"},
			wantLits:     1,
		},
		{
			name:         "utf8CaselessASCII",
			pat:          `\p{L}+alpha_beta`,
			cfg:          CompileConfig{UTF: true, Caseless: true},
			subj:         "ΩAlPhA_bEtA!",
			wantOK:       true,
			wantSpan:     NewSpan(0, len("ΩAlPhA_bEtA")),
			noMatchSubjs: []string{"ΩAlPhA_bEtX", "ΩAlPh"},
			wantLits:     1,
		},
		{
			name:         "utf8CaselessRestrictFusesKS",
			pat:          `[0-9]+ks_tag`,
			cfg:          CompileConfig{UTF: true, Caseless: true, CaselessRestrict: true},
			subj:         "7KS_TAG",
			wantOK:       true,
			wantSpan:     NewSpan(0, 7),
			noMatchSubjs: []string{"7\u212A\u017F_TAG", "7KS_TA", "7KS_TXG"},
			wantLits:     1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, tc.pat, tc.cfg)
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
			}
			if got := countProgOp(p, opLiteral); got < tc.wantLits {
				t.Fatalf("Compile(%q) opLiteral count = %d, want >= %d", tc.pat, got, tc.wantLits)
			}
			checkMatchBoth(t, p, []byte(tc.subj), MatchConfig{}, tc.wantOK, tc.wantSpan)
			for _, bad := range tc.noMatchSubjs {
				checkMatchBoth(t, p, []byte(bad), MatchConfig{}, false, Span{})
			}
		})
	}

	// 2. UTF-8 caseless 'k'/'s' without ExtraCaselessRestrict MUST NOT fuse into opLiteral
	// and MUST still match Kelvin sign (U+212A) and long s (U+017F).
	patKS, err := Compile(ctx, cpol, `(?i)ks`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile((?i)ks) failed: %v", err)
	}
	if got := countProgOp(patKS, opLiteral); got != 0 {
		t.Fatalf("Compile((?i)ks) opLiteral count = %d, want 0", got)
	}
	checkMatchBoth(t, patKS, []byte("\u212A\u017F"), MatchConfig{}, true, NewSpan(0, len("\u212A\u017F")))

	// 3. U+FFFD in UTF mode MUST NOT fuse into opLiteral so MatchNoUTFCheck raw-byte
	// decoding to RuneError stays identical to opChar.
	patFFFD, err := Compile(ctx, cpol, `[0-9]\x{FFFD}\x{FFFD}`, CompileConfig{UTF: true, NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(FFFD) failed: %v", err)
	}
	if got := countProgOp(patFFFD, opLiteral); got != 0 {
		t.Fatalf("U+FFFD pattern emitted %d opLiteral, want 0", got)
	}
	if m, ok, err := patFFFD.FindBytes(strategy.WithForced(ctx, strategy.VM), epol, []byte{'1', 0x80, 0x80}, MatchConfig{NoUTFCheck: true}); err != nil || !ok || m.Span() != NewSpan(0, 3) {
		t.Fatalf("FindBytes(FFFD NoCheck VM) = (ok=%v, span=%+v, err=%v), want [0,3]", ok, m.Span(), err)
	}

	// 4. CompilePolicy memory budget deterministically accounts for Pattern.literals storage.
	// Compare two patterns with identical pattern byte length, AST shape, VM inst count,
	// disabled DFA (via backreference), and OptNoStartOptimize, differing only in UTF-8
	// literal byte length (400*4 = 1600 vs 400*1 = 400 -> exact 1200-byte delta).
	patLit4B := `(a)\1` + strings.Repeat(`\x{1F600}`, 400)
	patLit1B := `(a)\1` + strings.Repeat(`\x{00001}`, 400)
	litMemCfg := CompileConfig{UTF: true, NoStartOptimize: true}
	pLit4B, err := Compile(ctx, cpol, patLit4B, litMemCfg)
	if err != nil {
		t.Fatalf("Compile(patLit4B) failed: %v", err)
	}
	pLit1B, err := Compile(ctx, cpol, patLit1B, litMemCfg)
	if err != nil {
		t.Fatalf("Compile(patLit1B) failed: %v", err)
	}
	if len(pLit4B.literals) != 1600 || len(pLit1B.literals) != 400 {
		t.Fatalf("literal lengths = (%d, %d), want (1600, 400)", len(pLit4B.literals), len(pLit1B.literals))
	}
	minCompileMem := func(pat string) uint64 {
		lo, hi := uint64(1), uint64(1<<20)
		for lo < hi {
			mid := lo + (hi-lo)/2
			pol, err := NewCompilePolicy(CompilePolicyLimits{
				MaxWork:        UnlimitedLimit[uint64](),
				MaxMemoryBytes: BoundedLimit[uint64](mid),
				MaxParensNest:  UnlimitedLimit[uint32](),
			})
			if err != nil {
				t.Fatalf("NewCompilePolicy(%d) failed: %v", mid, err)
			}
			_, err = Compile(ctx, pol, pat, litMemCfg)
			if err == nil {
				hi = mid
			} else {
				var le *LimitError
				if !errors.As(err, &le) || le.Phase != PhaseCompile || le.Kind != LimitMemory {
					t.Fatalf("Compile(%d) unexpected err = %v", mid, err)
				}
				lo = mid + 1
			}
		}
		return lo
	}
	minMem4B := minCompileMem(patLit4B)
	minMem1B := minCompileMem(patLit1B)
	wantDelta := uint64(len(pLit4B.literals) - len(pLit1B.literals))
	if minMem4B <= minMem1B || minMem4B-minMem1B != wantDelta {
		t.Fatalf("compile memory delta = %d (min4B=%d, min1B=%d), want %d", minMem4B-minMem1B, minMem4B, minMem1B, wantDelta)
	}
	bracketPol, err := NewCompilePolicy(CompilePolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit[uint64](minMem1B + 1),
		MaxParensNest:  UnlimitedLimit[uint32](),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy(bracket) failed: %v", err)
	}
	if _, err := Compile(ctx, bracketPol, patLit4B, litMemCfg); err == nil {
		t.Fatalf("expected LimitMemory compiling 1600B literal under budget %d (min1B=%d)", minMem1B+1, minMem1B)
	} else {
		var le *LimitError
		if !errors.As(err, &le) || le.Phase != PhaseCompile || le.Kind != LimitMemory {
			t.Fatalf("Compile(patLit4B, bracket) err = %v, want PhaseCompile LimitMemory", err)
		}
	}

	// 5. PartialSoft & PartialHard on opLiteral (exact ASCII, caseless ASCII, UTF-8 rune boundary vs mid-rune).
	for _, tc := range []struct {
		name       string
		pat        string
		ccfg       CompileConfig
		noUTFCheck bool
		subj       []byte
		wantOut    PartialMatchOutcome
		wantSpan   Span
	}{
		{
			name:     "exactASCIIPartial",
			pat:      `[0-9]abcde`,
			subj:     []byte("1abc"),
			wantOut:  PartialOutcomePartial,
			wantSpan: NewSpan(0, 4),
		},
		{
			name:     "caselessASCIIPartial",
			pat:      `[0-9]abcde`,
			ccfg:     CompileConfig{Caseless: true},
			subj:     []byte("1AbC"),
			wantOut:  PartialOutcomePartial,
			wantSpan: NewSpan(0, 4),
		},
		{
			name:     "utf8RuneBoundaryPartial",
			pat:      `[0-9]漢字`,
			ccfg:     CompileConfig{UTF: true},
			subj:     []byte("1漢"),
			wantOut:  PartialOutcomePartial,
			wantSpan: NewSpan(0, len("1漢")),
		},
		{
			name:       "utf8MidRuneNoPartial",
			pat:        `[0-9]漢字`,
			ccfg:       CompileConfig{UTF: true},
			noUTFCheck: true,
			subj:       []byte{'1', 0xE6, 0xBC, 0xA2, 0xE5},
			wantOut:    PartialOutcomeNoMatch,
		},
		{
			name:       "utf8FirstRuneTruncatedNoPartial",
			pat:        `[0-9]漢字`,
			ccfg:       CompileConfig{UTF: true},
			noUTFCheck: true,
			subj:       []byte{'1', 0xE6, 0xBC},
			wantOut:    PartialOutcomeNoMatch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, tc.pat, tc.ccfg)
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
			}
			if countProgOp(p, opLiteral) == 0 {
				t.Fatalf("Compile(%q) expected opLiteral", tc.pat)
			}
			for _, pmode := range []PartialMode{PartialSoft, PartialHard} {
				resB, errB := p.FindPartialBytes(ctx, epol, tc.subj, PartialMatchConfig{Mode: pmode, NoUTFCheck: tc.noUTFCheck})
				spB, _ := resB.PartialSpan()
				if errB != nil || resB.Outcome() != tc.wantOut || (tc.wantOut == PartialOutcomePartial && spB != tc.wantSpan) {
					t.Fatalf("FindPartialBytes(mode=%v) = (out=%v, span=%+v, err=%v), want (out=%v, span=%+v, nil)", pmode, resB.Outcome(), spB, errB, tc.wantOut, tc.wantSpan)
				}
				resS, errS := p.FindPartial(ctx, epol, string(tc.subj), PartialMatchConfig{Mode: pmode, NoUTFCheck: tc.noUTFCheck})
				spS, _ := resS.PartialSpan()
				if errS != nil || resS.Outcome() != tc.wantOut || (tc.wantOut == PartialOutcomePartial && spS != tc.wantSpan) {
					t.Fatalf("FindPartial(mode=%v) = (out=%v, span=%+v, err=%v), want (out=%v, span=%+v, nil)", pmode, resS.Outcome(), spS, errS, tc.wantOut, tc.wantSpan)
				}
			}
		})
	}

	// 6. LimitWork enforcement inside long opLiteral (exact & caseless) and >65535-byte chunk splitting.
	longLit := strings.Repeat("a", 100)
	tightWork, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](5),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy failed: %v", err)
	}
	for _, caseless := range []bool{false, true} {
		pLong, err := Compile(ctx, cpol, "[0-9]"+longLit, CompileConfig{Caseless: caseless})
		if err != nil {
			t.Fatalf("Compile(longLit, caseless=%v) failed: %v", caseless, err)
		}
		if countProgOp(pLong, opLiteral) == 0 {
			t.Fatalf("expected opLiteral for longLit")
		}
		_, _, err = pLong.Find(strategy.WithForced(ctx, strategy.VM), tightWork, "1"+longLit, MatchConfig{})
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitWork {
			t.Fatalf("Find(longLit, caseless=%v, MaxWork=5) err = %v, want LimitWork", caseless, err)
		}
	}

	// 7. UTF-8 literal > 65535 bytes splits cleanly on rune boundaries (3-byte runes: 21846*3 = 65538 bytes).
	hugeHan := strings.Repeat("漢", 21846)
	pHuge, err := Compile(ctx, cpol, "x"+hugeHan, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(hugeHan) failed: %v", err)
	}
	if got := countProgOp(pHuge, opLiteral); got != 2 {
		t.Fatalf("hugeHan opLiteral count = %d, want 2", got)
	}
	for _, inst := range pHuge.prog {
		if inst.Op == opLiteral {
			chunk := pHuge.literals[inst.Arg : inst.Arg+uint32(inst.Aux)]
			if !utf8.ValidString(chunk) {
				t.Fatalf("hugeHan opLiteral chunk split mid-rune (len=%d)", len(chunk))
			}
		}
	}
	checkMatchBoth(t, pHuge, []byte("x"+hugeHan), MatchConfig{}, true, NewSpan(0, 1+len(hugeHan)))

	// 8. opLiteral partial-prefix mismatch must advance lastUsedPos identically to unfused ops
	// for recursion-loop detection (both inside recursion and in lookahead prior to recursion).
	for _, tc := range []struct {
		name     string
		pat      string
		ccfg     CompileConfig
		mcfg     MatchConfig
		subj     []byte
		wantLoop bool
		wantSpan Span
	}{
		{
			name:     "exactMismatchAdvances",
			pat:      `((?(2)a|(?(3)(?!ab)()(?1)|()(?1))))`,
			subj:     []byte("ax"),
			wantSpan: NewSpan(0, 1),
		},
		{
			name:     "exactShortSubjectAdvances",
			pat:      `((?(2)a|(?(3)(?!ab)()(?1)|()(?1))))`,
			subj:     []byte("a"),
			wantSpan: NewSpan(0, 1),
		},
		{
			name:     "exactNoStartOptimizeAdvances",
			pat:      `((?(2)a|(?(3)(?!ab)()(?1)|()(?1))))`,
			ccfg:     CompileConfig{NoStartOptimize: true},
			subj:     []byte("ax"),
			wantSpan: NewSpan(0, 1),
		},
		{
			name:     "exactNoStartOptVerbShortAdvances",
			pat:      `(*NO_START_OPT)((?(2)a|(?(3)(?!ab)()(?1)|()(?1))))`,
			subj:     []byte("a"),
			wantSpan: NewSpan(0, 1),
		},
		{
			name:     "exactZeroPrefixLoops",
			pat:      `((?(2)x|(?(3)(?!ab)()(?1)|()(?1))))`,
			subj:     []byte("x"),
			wantLoop: true,
		},
		{
			name:     "leadingLookaheadBeforeRecurseSetsBaseline",
			pat:      `(?!ab)((?(2)a|(?(3)(?!ab)()(?1)|()(?1))))`,
			subj:     []byte("ax"),
			wantLoop: true,
		},
		{
			name:     "caselessMismatchAdvances",
			pat:      `(?i)((?(2)a|(?(3)(?!ab)()(?1)|()(?1))))`,
			subj:     []byte("Ax"),
			wantSpan: NewSpan(0, 1),
		},
		{
			name:     "caselessZeroPrefixLoops",
			pat:      `(?i)((?(2)x|(?(3)(?!ab)()(?1)|()(?1))))`,
			subj:     []byte("Xx"),
			wantLoop: true,
		},
		{
			name:     "utf8CompleteRuneAdvances",
			pat:      `((?(2)é|(?(3)(?!éx)()(?1)|()(?1))))`,
			ccfg:     CompileConfig{UTF: true},
			subj:     []byte("éy"),
			wantSpan: NewSpan(0, len("é")),
		},
		{
			name:     "utf8ShortSubjectCompleteRuneAdvances",
			pat:      `((?(2)é|(?(3)(?!éx)()(?1)|()(?1))))`,
			ccfg:     CompileConfig{UTF: true},
			subj:     []byte("é"),
			wantSpan: NewSpan(0, len("é")),
		},
		{
			name:     "utf8MidRunePrefixDoesNotAdvance",
			pat:      `((?(2)\C|(?(3)(?!éx)()(?1)|()(?1))))`,
			ccfg:     CompileConfig{UTF: true},
			mcfg:     MatchConfig{NoUTFCheck: true},
			subj:     []byte{0xC3, 'y'},
			wantLoop: true,
		},
		{
			name:     "utf8ShortMidRuneDoesNotAdvance",
			pat:      `((?(2)\C|(?(3)(?!éx)()(?1)|()(?1))))`,
			ccfg:     CompileConfig{UTF: true},
			mcfg:     MatchConfig{NoUTFCheck: true},
			subj:     []byte{0xC3},
			wantLoop: true,
		},
	} {
		t.Run("recurseLastUsed_"+tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, tc.pat, tc.ccfg)
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
			}
			if countProgOp(p, opLiteral) == 0 {
				t.Fatalf("Compile(%q) expected opLiteral", tc.pat)
			}
			for _, mode := range []strategy.Mode{strategy.Auto, strategy.VM} {
				mctx := strategy.WithForced(ctx, mode)
				if tc.wantLoop {
					_, _, errB := p.FindBytes(mctx, epol, tc.subj, tc.mcfg)
					var pre *PatternRuntimeError
					if !errors.As(errB, &pre) || pre.Kind != RuntimeErrorRecurseLoop {
						t.Fatalf("FindBytes(mode=%v) err = %v, want RuntimeErrorRecurseLoop", mode, errB)
					}
					_, _, errS := p.Find(mctx, epol, string(tc.subj), tc.mcfg)
					if !errors.As(errS, &pre) || pre.Kind != RuntimeErrorRecurseLoop {
						t.Fatalf("Find(mode=%v) err = %v, want RuntimeErrorRecurseLoop", mode, errS)
					}
				} else {
					mb, okB, errB := p.FindBytes(mctx, epol, tc.subj, tc.mcfg)
					if errB != nil || !okB || mb.Span() != tc.wantSpan {
						t.Fatalf("FindBytes(mode=%v) = (ok=%v, span=%+v, err=%v), want (true, %+v, nil)", mode, okB, mb.Span(), errB, tc.wantSpan)
					}
					ms, okS, errS := p.Find(mctx, epol, string(tc.subj), tc.mcfg)
					if errS != nil || !okS || ms.Span() != tc.wantSpan {
						t.Fatalf("Find(mode=%v) = (ok=%v, span=%+v, err=%v), want (true, %+v, nil)", mode, okS, ms.Span(), errS, tc.wantSpan)
					}
				}
			}
		})
	}

	// 8b. Short-subject opLiteral mismatch inside a subroutine MUST still enforce LimitWork
	// rather than scanning up to 65,534 bytes uncharged.
	longSubLit := strings.Repeat("a", 1000)
	medWork, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](50),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(medWork) failed: %v", err)
	}
	for _, caseless := range []bool{false, true} {
		pSubLit, err := Compile(ctx, cpol, `^(?:`+longSubLit+`|(?(DEFINE)(x))(?1))`, CompileConfig{Caseless: caseless})
		if err != nil {
			t.Fatalf("Compile(shortSubLit, caseless=%v) failed: %v", caseless, err)
		}
		if countProgOp(pSubLit, opLiteral) == 0 {
			t.Fatalf("expected opLiteral for shortSubLit")
		}
		_, _, err = pSubLit.Find(ctx, medWork, strings.Repeat("a", 999), MatchConfig{})
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitWork {
			t.Fatalf("Find(shortSubLit, caseless=%v, MaxWork=50) err = %v, want LimitWork", caseless, err)
		}
	}

	// 9. compilerState.scrubForPool must zero literalBuf contents both in-place and after
	// an oversized reallocation past maxPooledCompileLiterals.
	cs := &compilerState{compileScratch: compileScratch{literalBuf: make([]byte, 0, 64)}}
	cs.literals = append(cs.literalBuf, "secret_literal_bytes"...)
	cs.scrubForPool()
	if cap(cs.literalBuf) == 0 {
		t.Fatal("expected small literalBuf to be retained in pool")
	}
	retained := cs.literalBuf[:cap(cs.literalBuf)]
	for idx, b := range retained {
		if b != 0 {
			t.Fatalf("scrubForPool left non-zero byte 0x%02x in literalBuf[%d]", b, idx)
		}
	}
	csOver := &compilerState{compileScratch: compileScratch{literalBuf: make([]byte, 0, 64)}}
	csOver.literals = csOver.literalBuf[:0]
	csOver.literals = append(csOver.literals, "secret_prefix"...)
	csOver.literals = append(csOver.literals, make([]byte, maxPooledCompileLiterals+512)...)
	csOver.scrubForPool()
	if cap(csOver.literalBuf) != 64 {
		t.Fatalf("expected fallback literalBuf cap=64, got %d", cap(csOver.literalBuf))
	}
	for idx, b := range csOver.literalBuf[:cap(csOver.literalBuf)] {
		if b != 0 {
			t.Fatalf("scrubForPool left non-zero byte 0x%02x in fallback literalBuf[%d] after oversized realloc", b, idx)
		}
	}
}

func TestPatternFastMetadataInvariants(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// Stateless pattern (with fused UTF-8 UCP repeaters) must have needsAttemptReset == false, hasPatLimits == false.
	pStateless, err := Compile(ctx, cpol, `\p{Cyrillic}+\s+\p{Greek}+`, CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatalf("Compile stateless failed: %v", err)
	}
	if pStateless.needsAttemptReset {
		t.Fatalf("expected needsAttemptReset=false for fused UCP pattern, got true (loops=%d sr=%d)", pStateless.loopCount, pStateless.scriptRunCount)
	}
	if pStateless.hasPatLimits {
		t.Fatal("expected hasPatLimits=false")
	}
	wantBase := uint64(64) + bytesPerSpan + wordBytes
	if pStateless.baseMem != wantBase {
		t.Fatalf("baseMem = %d, want %d", pStateless.baseMem, wantBase)
	}

	// Stateful patterns must have needsAttemptReset == true (each predicate isolated).
	for _, tc := range []struct {
		pat         string
		wantZeroCap bool
		wantLoops   bool
	}{
		{`(abc)`, false, false},
		{`(?:ab)+`, true, true},
		{`(?=a)a`, true, false},
		{`a(*MARK:M)b`, true, false},
		{`a\Kb`, true, false},
		{`a(*ACCEPT)`, true, false},
		{`a(*COMMIT)b`, true, false},
		{`a(*PRUNE)b`, true, false},
		{`a(*SKIP)b`, true, false},
		{`a(?0)`, true, false},
		{`a(?C1)b`, true, false},
	} {
		p, err := Compile(ctx, cpol, tc.pat, CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		if !p.needsAttemptReset {
			t.Fatalf("Compile(%q) needsAttemptReset = false, want true", tc.pat)
		}
		if tc.wantZeroCap && p.captureCount != 0 {
			t.Fatalf("Compile(%q) captureCount = %d, want 0 to isolate predicate", tc.pat, p.captureCount)
		}
		if tc.wantLoops && p.loopCount == 0 {
			t.Fatalf("Compile(%q) loopCount = 0, want > 0", tc.pat)
		}
	}

	// a(*ACCEPT) under EndAnchored must cleanly reset vm.abortAttempt between bumpalong attempts.
	pAccept, err := Compile(ctx, cpol, `a(*ACCEPT)`, CompileConfig{EndAnchored: true})
	if err != nil {
		t.Fatalf("Compile(a(*ACCEPT)) failed: %v", err)
	}
	if m, ok, err := pAccept.Find(ctx, epol, "aba", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(2, 3) {
		t.Fatalf("Find(a(*ACCEPT) EndAnchored on aba) = (ok=%v, span=%+v, err=%v), want [2,3]", ok, m.Span(), err)
	}
	if _, ok, err := pAccept.Find(ctx, epol, "ab", MatchConfig{}); err != nil || ok {
		t.Fatalf("Find(a(*ACCEPT) EndAnchored on ab) = (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	// Pattern directives must set hasPatLimits == true and enforce limits even under UnlimitedExecPolicy.
	for _, tc := range []struct {
		pat      string
		wantKind LimitKind
	}{
		{`(*LIMIT_MATCH=0)a`, LimitWork},
		{`(*LIMIT_DEPTH=0)a`, LimitDepth},
		{`(*LIMIT_HEAP=0)a`, LimitMemory},
	} {
		p, err := Compile(ctx, cpol, tc.pat, CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		if !p.hasPatLimits {
			t.Fatalf("Compile(%q) hasPatLimits = false, want true", tc.pat)
		}
		_, _, err = p.Find(ctx, UnlimitedExecPolicy(), "a", MatchConfig{})
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != tc.wantKind || !le.FromPatternDirective {
			t.Fatalf("Find(%q) err = %v, want LimitError(kind=%v, FromPatternDirective=true)", tc.pat, err, tc.wantKind)
		}
	}
}

func TestFusedUTF8RepeatersAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// 1. Verify all 7 UTF-8 single-atom repeaters + opRepeatExtUni emit fused ops with zero loop/atomic slots.
	for _, tc := range []struct {
		name   string
		pat    string
		ccfg   CompileConfig
		wantOp opCode
		subj   string
		want   Span
	}{
		{"charPoss", `é++!`, CompileConfig{UTF: true}, opRepeatChar, "ééé!", NewSpan(0, len("ééé!"))},
		{"charGreedy", `é+é`, CompileConfig{UTF: true}, opRepeatChar, "ééé", NewSpan(0, len("ééé"))},
		{"charLazy", `é+?é`, CompileConfig{UTF: true}, opRepeatChar, "ééé", NewSpan(0, len("éé"))},
		{"charCaselessUTF", `(?i)α+α`, CompileConfig{UTF: true}, opRepeatChar, "ΑαΑ", NewSpan(0, len("ΑαΑ"))},
		{"dotGreedyLF", `.+!`, CompileConfig{UTF: true}, opRepeatDot, "Привет!мир!", NewSpan(0, len("Привет!мир!"))},
		{"dotLazyLF", `.+?!`, CompileConfig{UTF: true}, opRepeatDot, "Привет!мир!", NewSpan(0, len("Привет!"))},
		{"dotAllGreedy", `(?s).+!`, CompileConfig{UTF: true}, opRepeatDot, "a\nЖ!", NewSpan(0, len("a\nЖ!"))},
		{"propUTF", `\d+5`, CompileConfig{UTF: true}, opRepeatProp, "12345", NewSpan(0, 5)},
		{"propHSpaceUTF", `\h+!`, CompileConfig{UTF: true}, opRepeatProp, " \u00A0\u2003!", NewSpan(0, len(" \u00A0\u2003!"))},
		{"ucpPropScriptX", `\p{Cyrillic}+!`, CompileConfig{UTF: true, UCP: true}, opRepeatUCPProp, "Привет!", NewSpan(0, len("Привет!"))},
		{"ucpPropSpace", `\s+!`, CompileConfig{UTF: true, UCP: true}, opRepeatUCPProp, " \u2003\u3000!", NewSpan(0, len(" \u2003\u3000!"))},
		{"ucpPropWord", `\w+!`, CompileConfig{UTF: true, UCP: true}, opRepeatUCPProp, "мир_42!", NewSpan(0, len("мир_42!"))},
		{"ucpPropBool", `\p{Emoji}+!`, CompileConfig{UTF: true, UCP: true}, opRepeatUCPProp, "🚀🔥!", NewSpan(0, len("🚀🔥!"))},
		{"classUTF", `[^\s]+!`, CompileConfig{UTF: true}, opRepeatClass, "Привет!", NewSpan(0, len("Привет!"))},
		{"xclassUTF", `[\p{L}\p{N}]+9`, CompileConfig{UTF: true, UCP: true}, opRepeatXClass, "東京129!", NewSpan(0, len("東京129"))},
		{"extUniPoss", `\X++`, CompileConfig{UTF: true}, opRepeatExtUni, "e\u0301🚀", NewSpan(0, len("e\u0301🚀"))},
		{"extUniLazy", `\X+?a`, CompileConfig{UTF: true}, opRepeatExtUni, "e\u0301ab", NewSpan(0, len("e\u0301a"))},
		{"extUniGreedySingleRune", `^\X+мир`, CompileConfig{UTF: true}, opRepeatExtUni, "Привет мир", NewSpan(0, len("Привет мир"))},
		{"extUniGreedyMultiCluster", `^\X+!`, CompileConfig{UTF: true}, opRepeatExtUni, "abe\u0301\r\n!z", NewSpan(0, len("abe\u0301\r\n!"))},
		{"extUniGreedy3RIs", `^\X+\x{1F1FA}`, CompileConfig{UTF: true}, opRepeatExtUni, "\U0001F1FA\U0001F1F8\U0001F1FA", NewSpan(0, 12)},
		{"byteUCPProp", `\p{L}+!`, CompileConfig{UCP: true}, opRepeatUCPProp, "abc!", NewSpan(0, 4)},
		{"byteCharCaselessUCP", `\xE0+!`, CompileConfig{UCP: true, Caseless: true}, opRepeatChar, "\xE0\xC0!", NewSpan(0, 3)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, tc.pat, tc.ccfg)
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
			}
			if countProgOp(p, tc.wantOp) == 0 {
				t.Fatalf("Compile(%q) missing expected fused op %d", tc.pat, tc.wantOp)
			}
			if p.loopCount != 0 || p.scriptRunCount != 0 {
				t.Fatalf("Compile(%q) allocated loopCount=%d scriptRunCount=%d, want 0/0", tc.pat, p.loopCount, p.scriptRunCount)
			}
			for _, mode := range []strategy.Mode{strategy.Auto, strategy.PrefilterVM, strategy.VM} {
				mctx := strategy.WithForced(ctx, mode)
				mB, okB, errB := p.FindBytes(mctx, epol, []byte(tc.subj), MatchConfig{})
				if errB != nil || !okB || mB.Span() != tc.want {
					t.Fatalf("FindBytes(mode=%v) = (ok=%v, span=%+v, err=%v), want (true, %+v, nil)", mode, okB, mB.Span(), errB, tc.want)
				}
				mS, okS, errS := p.Find(mctx, epol, tc.subj, MatchConfig{})
				if errS != nil || !okS || mS.Span() != tc.want {
					t.Fatalf("Find(mode=%v) = (ok=%v, span=%+v, err=%v), want (true, %+v, nil)", mode, okS, mS.Span(), errS, tc.want)
				}
			}
		})
	}

	// 2. Greedy UTF-8 backtrack exactness on MatchNoUTFCheck lone continuations,
	// OptMatchInvalidUTF fragment boundaries, AND \C-split valid 4-byte rune.
	pInvalidDot, err := Compile(ctx, cpol, `^.*(\C)\z`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile invalid-UTF dot failed: %v", err)
	}
	rawLoneCont := []byte{0x80, 0x80, 0x80}
	if m, ok, err := pInvalidDot.FindBytes(ctx, epol, rawLoneCont, MatchConfig{NoUTFCheck: true}); err != nil || !ok {
		t.Fatalf("FindBytes(lone continuations) = (ok=%v, err=%v), want true", ok, err)
	} else if g1, ok1 := m.Group(1); !ok1 || g1 != NewSpan(2, 3) {
		t.Fatalf("group 1 = (%+v, %v), want [2,3] (1-byte backtrack, not multi-byte skip)", g1, ok1)
	}

	// OptMatchInvalidUTF splits around invalid bytes; fused UTF-8 repeaters must respect fragment boundaries.
	pFrag, err := Compile(ctx, cpol, `\p{Cyrillic}+`, CompileConfig{UTF: true, UCP: true, MatchInvalidUTF: true})
	if err != nil {
		t.Fatalf("Compile fragment UCP failed: %v", err)
	}
	fragSubj := append(append([]byte("Привет"), 0xFF), []byte("мир")...)
	allFrag, err := pFrag.FindAllBytes(ctx, epol, fragSubj, -1, MatchConfig{})
	if err != nil || len(allFrag) != 2 || allFrag[0].Span() != NewSpan(0, len("Привет")) || allFrag[1].Span() != NewSpan(len("Привет")+1, len(fragSubj)) {
		t.Fatalf("FindAllBytes(OptMatchInvalidUTF) = (%d matches, err=%v), want 2 fragments", len(allFrag), err)
	}

	// \C enters valid 4-byte UTF-8 rune 😀 = [F0 9F 98 80] at byte 1; .* matches [9F, 98, 80]
	// as 3 1-byte items and MUST backtrack 4 -> 3 (NOT 4 -> 1!).
	pAnyByteSplit, err := Compile(ctx, cpol, `^\C.*(\C)\z`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile \\C split failed: %v", err)
	}
	if m, ok, err := pAnyByteSplit.FindBytes(ctx, epol, []byte("😀"), MatchConfig{}); err != nil || !ok {
		t.Fatalf("FindBytes(\\C split) = (ok=%v, err=%v), want true", ok, err)
	} else if g1, ok1 := m.Group(1); !ok1 || g1 != NewSpan(3, 4) {
		t.Fatalf("\\C split group 1 = (%+v, %v), want [3,4]", g1, ok1)
	}

	// 3. PartialHard on NewlineCRLF trailing '\r' (opRepeatDot) and post-match EOF on opRepeatExtUni.
	pDotCRLF, err := Compile(ctx, cpol, `.{1}`, CompileConfig{UTF: true, Newline: NewlineCRLF})
	if err != nil {
		t.Fatalf("Compile(.{1} CRLF) failed: %v", err)
	}
	if res, err := pDotCRLF.FindPartial(ctx, epol, "\r", PartialMatchConfig{Mode: PartialHard}); err != nil || res.Outcome() != PartialOutcomePartial {
		t.Fatalf("FindPartial(.{1} CRLF on \\r) = (out=%v, err=%v), want PartialOutcomePartial", res.Outcome(), err)
	}
	for _, pat := range []string{`\X{1}`, `\X{2}`, `\X+`, `\X+?`, `\X+?z`} {
		pX, err := Compile(ctx, cpol, pat, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", pat, err)
		}
		subj := "ab"
		if pat == `\X{1}` || pat == `\X+?` {
			subj = "a"
		}
		if res, err := pX.FindPartial(ctx, epol, subj, PartialMatchConfig{Mode: PartialHard}); err != nil || res.Outcome() != PartialOutcomePartial {
			t.Fatalf("FindPartial(%q, %q, PartialHard) = (out=%v, err=%v), want PartialOutcomePartial", pat, subj, res.Outcome(), err)
		}
	}
	// PartialSoft on \X+ / \X? returns complete match when available, and partial when mandatory suffix/min is incomplete.
	for _, tc := range []struct {
		pat     string
		subj    string
		wantOut PartialMatchOutcome
	}{
		{`\X+`, "ab", PartialOutcomeComplete},
		{`\X?`, "a", PartialOutcomeComplete},
		{`\X+z`, "a", PartialOutcomePartial},
		{`\X{2}`, "a", PartialOutcomePartial},
	} {
		pX, err := Compile(ctx, cpol, tc.pat, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		if res, err := pX.FindPartial(ctx, epol, tc.subj, PartialMatchConfig{Mode: PartialSoft}); err != nil || res.Outcome() != tc.wantOut {
			t.Fatalf("FindPartial(%q, %q, PartialSoft) = (out=%v, err=%v), want %v", tc.pat, tc.subj, res.Outcome(), err, tc.wantOut)
		}
	}
	// UTF opRepeatDot with wantMin > 0 under PartialSoft & PartialHard (both LF and DotAll fast paths).
	for _, tc := range []struct {
		pat     string
		subj    string
		mode    PartialMode
		wantOut PartialMatchOutcome
	}{
		{`.{2,}`, "é", PartialSoft, PartialOutcomePartial},
		{`.{2,}`, "é", PartialHard, PartialOutcomePartial},
		{`(?s).{2,}`, "é", PartialSoft, PartialOutcomePartial},
		{`(?s).{2,}`, "é", PartialHard, PartialOutcomePartial},
		{`.{2,}`, "éé", PartialSoft, PartialOutcomeComplete},
		{`.{2,}`, "éé", PartialHard, PartialOutcomePartial},
		{`.{2,}`, "é\n", PartialHard, PartialOutcomeNoMatch},
	} {
		pDot, err := Compile(ctx, cpol, tc.pat, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		if res, err := pDot.FindPartial(ctx, epol, tc.subj, PartialMatchConfig{Mode: tc.mode}); err != nil || res.Outcome() != tc.wantOut {
			t.Fatalf("FindPartial(%q, %q, mode=%v) = (out=%v, err=%v), want %v", tc.pat, tc.subj, tc.mode, res.Outcome(), err, tc.wantOut)
		}
	}

	// 4. NewlineAny in UTF opRepeatDot stops at U+2028/U+2029/U+0085.
	pDotAny, err := Compile(ctx, cpol, `.+`, CompileConfig{UTF: true, Newline: NewlineAny})
	if err != nil {
		t.Fatalf("Compile(.+ NewlineAny) failed: %v", err)
	}
	if m, ok, err := pDotAny.Find(ctx, epol, "abc\u2028def", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 3) {
		t.Fatalf("Find(.+ NewlineAny) = (ok=%v, span=%+v, err=%v), want [0,3]", ok, m.Span(), err)
	}

	// 5. LimitWork in UTF (?s).{100} and lazy/greedy \X on combining marks.
	tightWork, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](5),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy failed: %v", err)
	}
	pDot100, err := Compile(ctx, cpol, `(?s).{100}`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile((?s).{100} UTF) failed: %v", err)
	}
	if _, _, err := pDot100.Find(ctx, tightWork, strings.Repeat("é", 100), MatchConfig{}); err == nil {
		t.Fatal("expected LimitWork for UTF (?s).{100} under MaxWork=5")
	} else {
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitWork {
			t.Fatalf("err = %v, want LimitWork", err)
		}
	}
	comb := "e" + strings.Repeat("\u0301", 1000)
	for _, pat := range []string{`\X+?z`, `\X+z`} {
		pXLim, err := Compile(ctx, cpol, pat, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", pat, err)
		}
		if _, _, err := pXLim.Find(ctx, tightWork, comb, MatchConfig{}); err == nil {
			t.Fatalf("expected LimitWork for %q on long combining mark run", pat)
		} else {
			var le *LimitError
			if !errors.As(err, &le) || le.Kind != LimitWork {
				t.Fatalf("Find(%q) err = %v, want LimitWork", pat, err)
			}
		}
	}
	// LimitDepth and LimitMemory during greedy multi-cluster opRepeatExtUni btFrameBranch pushes.
	pXMulti, err := Compile(ctx, cpol, `^\X+z`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(^\\X+z) failed: %v", err)
	}
	multiClusters := strings.Repeat("e\u0301", 20)
	vmCtx := strategy.WithForced(ctx, strategy.VM)
	tightDepth, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       BoundedLimit[uint64](5),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(depth) failed: %v", err)
	}
	if _, _, err := pXMulti.Find(vmCtx, tightDepth, multiClusters, MatchConfig{}); err == nil {
		t.Fatal("expected LimitDepth for greedy multi-cluster \\X+z under MaxDepth=5")
	} else {
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitDepth {
			t.Fatalf("Find(multiClusters, MaxDepth=5) err = %v, want LimitDepth", err)
		}
	}
	tightExecMem, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit[uint64](pXMulti.baseMem + 256),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(mem) failed: %v", err)
	}
	if _, _, err := pXMulti.Find(vmCtx, tightExecMem, multiClusters, MatchConfig{}); err == nil {
		t.Fatal("expected LimitMemory for greedy multi-cluster \\X+z under tight MaxMemoryBytes")
	} else {
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitMemory {
			t.Fatalf("Find(multiClusters, tightMem) err = %v, want LimitMemory", err)
		}
	}

	// 6. Fused repeaters (byte-mode, UTF-8, and opRepeatExtUni) must advance lastUsedPos
	// across matched prefix items on count < spec.min failure for recursion-loop detection.
	for _, tc := range []struct {
		name     string
		pat      string
		ccfg     CompileConfig
		wantOp   opCode
		subj     string
		wantLoop bool
		wantSpan Span
	}{
		{"utfCharExact", `((?(2)é|(?(3)(?!é{2})()(?1)|()(?1))))`, CompileConfig{UTF: true}, opRepeatChar, "éx", false, NewSpan(0, len("é"))},
		{"utfCharPoss", `((?(2)é|(?(3)(?!é{2}+)()(?1)|()(?1))))`, CompileConfig{UTF: true}, opRepeatChar, "é", false, NewSpan(0, len("é"))},
		{"utfCharLazy", `((?(2)é|(?(3)(?!é{2,3}?)()(?1)|()(?1))))`, CompileConfig{UTF: true}, opRepeatChar, "éx", false, NewSpan(0, len("é"))},
		{"utfCharZeroLoops", `((?(2)x|(?(3)(?!é{2})()(?1)|()(?1))))`, CompileConfig{UTF: true}, opRepeatChar, "x", true, Span{}},
		{"extUniExact", `((?(2)é|(?(3)(?!\X{2})()(?1)|()(?1))))`, CompileConfig{UTF: true}, opRepeatExtUni, "é", false, NewSpan(0, len("é"))},
		{"extUniPoss", `((?(2)é|(?(3)(?!\X{2}+)()(?1)|()(?1))))`, CompileConfig{UTF: true}, opRepeatExtUni, "é", false, NewSpan(0, len("é"))},
		{"extUniLazy", `((?(2)é|(?(3)(?!\X{2,3}?)()(?1)|()(?1))))`, CompileConfig{UTF: true}, opRepeatExtUni, "é", false, NewSpan(0, len("é"))},
		{"extUniZeroLoops", `((?(2)|(?(3)(?!\X{2})()(?1)|()(?1))))`, CompileConfig{UTF: true}, opRepeatExtUni, "", true, Span{}},
		{"byteExact", `((?(2)a|(?(3)(?!a{2})()(?1)|()(?1))))`, CompileConfig{}, opRepeatByte, "ax", false, NewSpan(0, 1)},
		{"bytePoss", `((?(2)a|(?(3)(?!a{2}+)()(?1)|()(?1))))`, CompileConfig{}, opRepeatByte, "a", false, NewSpan(0, 1)},
		{"byteLazy", `((?(2)a|(?(3)(?!a{2,3}?)()(?1)|()(?1))))`, CompileConfig{}, opRepeatByte, "ax", false, NewSpan(0, 1)},
		{"byteZeroLoops", `((?(2)x|(?(3)(?!a{2})()(?1)|()(?1))))`, CompileConfig{}, opRepeatByte, "x", true, Span{}},
	} {
		t.Run("recurseLastUsed_"+tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, tc.pat, tc.ccfg)
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
			}
			if countProgOp(p, tc.wantOp) == 0 {
				t.Fatalf("Compile(%q) missing expected fused op %d", tc.pat, tc.wantOp)
			}
			for _, mode := range []strategy.Mode{strategy.Auto, strategy.VM} {
				mctx := strategy.WithForced(ctx, mode)
				mB, okB, errB := p.FindBytes(mctx, epol, []byte(tc.subj), MatchConfig{})
				mS, okS, errS := p.Find(mctx, epol, tc.subj, MatchConfig{})
				if tc.wantLoop {
					var pre *PatternRuntimeError
					if !errors.As(errB, &pre) || pre.Kind != RuntimeErrorRecurseLoop {
						t.Fatalf("FindBytes(mode=%v) err = %v, want RuntimeErrorRecurseLoop", mode, errB)
					}
					if !errors.As(errS, &pre) || pre.Kind != RuntimeErrorRecurseLoop {
						t.Fatalf("Find(mode=%v) err = %v, want RuntimeErrorRecurseLoop", mode, errS)
					}
				} else {
					if errB != nil || !okB || mB.Span() != tc.wantSpan {
						t.Fatalf("FindBytes(mode=%v) = (ok=%v, span=%+v, err=%v), want (true, %+v, nil)", mode, okB, mB.Span(), errB, tc.wantSpan)
					}
					if errS != nil || !okS || mS.Span() != tc.wantSpan {
						t.Fatalf("Find(mode=%v) = (ok=%v, span=%+v, err=%v), want (true, %+v, nil)", mode, okS, mS.Span(), errS, tc.wantSpan)
					}
				}
			}
		})
	}
}

// countdownCancelCtx wraps a cancellable context and fires context.Canceled on
// the cancelOn-th Err() poll so tests exercise mid-scan cancellation rather
// than entry-gate short-circuits.
type countdownCancelCtx struct {
	context.Context
	cancel   context.CancelFunc
	cancelOn int
	polls    int
}

func newCountdownCancelCtx(parent context.Context, cancelOn int) (*countdownCancelCtx, context.CancelFunc) {
	base, cancel := context.WithCancel(parent)
	return &countdownCancelCtx{Context: base, cancel: cancel, cancelOn: cancelOn}, cancel
}

func (c *countdownCancelCtx) Err() error {
	c.polls++
	if c.polls >= c.cancelOn {
		c.cancel()
		return context.Canceled
	}
	return c.Context.Err()
}

func TestPrefilterSIMDSWARAndBumpalongEdgeCases(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// 1. Caseless pure-literal SIMD anchor selection:
	// non-space case-invariant ('_'), space-only (' '), all-cased 2-byte pair ('n'/'N'),
	// custom non-ASCII reciprocal table pair (0xE0 <-> 0xC0), OffsetLimit, and bounded limits.
	pNonSpace, err := Compile(ctx, cpol, `NEEDLE_TOKEN_42`, CompileConfig{Caseless: true, UseOffsetLimit: true})
	if err != nil {
		t.Fatalf("Compile(NEEDLE_TOKEN_42) failed: %v", err)
	}
	if !pNonSpace.study.isPureLiteral || !pNonSpace.study.pureLiteralCaseless ||
		pNonSpace.study.pureLiteralAnchorOff != 6 || pNonSpace.study.pureLiteralAnchor0 != '_' || pNonSpace.study.pureLiteralAnchor1 != '_' {
		t.Fatalf("unexpected anchor for NEEDLE_TOKEN_42: off=%d b0=%q b1=%q",
			pNonSpace.study.pureLiteralAnchorOff, pNonSpace.study.pureLiteralAnchor0, pNonSpace.study.pureLiteralAnchor1)
	}
	for _, mode := range []strategy.Mode{strategy.Auto, strategy.Literal, strategy.PrefilterVM, strategy.VM} {
		mctx := strategy.WithForced(ctx, mode)
		subj := "prefix _ false _ nEeDlE_tOkEn_42 tail"
		want := NewSpan(17, 32)
		if m, ok, err := pNonSpace.Find(mctx, epol, subj, MatchConfig{}); err != nil || !ok || m.Span() != want {
			t.Fatalf("Find(mode=%v) = (%v, %+v, %v), want %+v", mode, ok, m.Span(), err, want)
		}
		if m, ok, err := pNonSpace.FindBytes(mctx, epol, []byte(subj), MatchConfig{}); err != nil || !ok || m.Span() != want {
			t.Fatalf("FindBytes(mode=%v) = (%v, %+v, %v), want %+v", mode, ok, m.Span(), err, want)
		}
		// OffsetLimit before match start must reject, OffsetLimit at match start must match.
		if _, ok, err := pNonSpace.Find(mctx, epol, subj, MatchConfig{OffsetLimit: SomeInt(16)}); err != nil || ok {
			t.Fatalf("Find(mode=%v, offLim=16) = (%v, %v), want (false, nil)", mode, ok, err)
		}
		if m, ok, err := pNonSpace.Find(mctx, epol, subj, MatchConfig{OffsetLimit: SomeInt(17)}); err != nil || !ok || m.Span() != want {
			t.Fatalf("Find(mode=%v, offLim=17) = (%v, %+v, %v), want %+v", mode, ok, m.Span(), err, want)
		}
	}

	pSpaceOnly, err := Compile(ctx, cpol, `foo bar`, CompileConfig{Caseless: true})
	if err != nil {
		t.Fatalf("Compile(foo bar) failed: %v", err)
	}
	if pSpaceOnly.study.pureLiteralAnchorOff != 3 || pSpaceOnly.study.pureLiteralAnchor0 != ' ' || pSpaceOnly.study.pureLiteralAnchor1 != ' ' {
		t.Fatalf("unexpected space-only anchor: off=%d b0=%q b1=%q",
			pSpaceOnly.study.pureLiteralAnchorOff, pSpaceOnly.study.pureLiteralAnchor0, pSpaceOnly.study.pureLiteralAnchor1)
	}
	if m, ok, err := pSpaceOnly.Find(ctx, epol, "xx FOO BAR yy", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(3, 10) {
		t.Fatalf("Find(foo bar) = (%v, %+v, %v), want [3,10]", ok, m.Span(), err)
	}

	// All-cased 2-byte pair must honor strict leftmost-first regardless of case order.
	pAllCased, err := Compile(ctx, cpol, `NEEDLE`, CompileConfig{Caseless: true})
	if err != nil {
		t.Fatalf("Compile(NEEDLE) failed: %v", err)
	}
	if pAllCased.study.pureLiteralAnchorOff != 0 || pAllCased.study.pureLiteralAnchor0 != 'n' || pAllCased.study.pureLiteralAnchor1 != 'N' {
		t.Fatalf("unexpected all-cased anchor: off=%d b0=%q b1=%q",
			pAllCased.study.pureLiteralAnchorOff, pAllCased.study.pureLiteralAnchor0, pAllCased.study.pureLiteralAnchor1)
	}
	for _, tc := range []struct {
		subj string
		want Span
	}{
		{"xxxNeedle yyyneedle", NewSpan(3, 9)},
		{"xxxneedle yyyNeedle", NewSpan(3, 9)},
		{"nnnnNeeeNeedle", NewSpan(8, 14)},
	} {
		if m, ok, err := pAllCased.Find(strategy.WithForced(ctx, strategy.Literal), epol, tc.subj, MatchConfig{}); err != nil || !ok || m.Span() != tc.want {
			t.Fatalf("Find(%q) = (%v, %+v, %v), want %+v", tc.subj, ok, m.Span(), err, tc.want)
		}
	}

	// Custom Tables non-ASCII reciprocal pair 0xE0 (lower) <-> 0xC0 (upper).
	spec := DefaultTableSpec()
	spec.Lower[0xC0] = 0xE0
	spec.Upper[0xE0] = 0xC0
	spec.Props[0xC0] = CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Props[0xE0] = CharProps{Lower: true, Word: true, Graph: true, Print: true}
	customTbl, err := NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}
	pCustomLit, err := Compile(ctx, cpol, "\xE0\xE0x", CompileConfig{Caseless: true, Tables: customTbl})
	if err != nil {
		t.Fatalf("Compile(customLit) failed: %v", err)
	}
	if !pCustomLit.study.isPureLiteral || !pCustomLit.study.pureLiteralCaseless ||
		pCustomLit.study.pureLiteralAnchor0 != 0xE0 || pCustomLit.study.pureLiteralAnchor1 != 0xC0 {
		t.Fatalf("unexpected custom-table anchor: pure=%v caseless=%v b0=0x%02x b1=0x%02x",
			pCustomLit.study.isPureLiteral, pCustomLit.study.pureLiteralCaseless,
			pCustomLit.study.pureLiteralAnchor0, pCustomLit.study.pureLiteralAnchor1)
	}
	if m, ok, err := pCustomLit.FindBytes(strategy.WithForced(ctx, strategy.Literal), epol, []byte{'z', 'z', 0xC0, 0xE0, 'X', '!'}, MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(2, 5) {
		t.Fatalf("FindBytes(customLit) = (%v, %+v, %v), want [2,5]", ok, m.Span(), err)
	}

	// Bounded MaxWork and cancelled context on both 0%-hit and 100%-hit caseless literals.
	tightWork, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](3),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy failed: %v", err)
	}
	pAAAB, err := Compile(ctx, cpol, `aaab`, CompileConfig{Caseless: true})
	if err != nil {
		t.Fatalf("Compile(aaab) failed: %v", err)
	}
	for _, subj := range []string{strings.Repeat("z", 20000), strings.Repeat("a", 20000)} {
		_, _, err := pAAAB.Find(strategy.WithForced(ctx, strategy.Literal), tightWork, subj, MatchConfig{})
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitWork {
			t.Fatalf("Find(aaab, len=%d, tightWork) err = %v, want LimitWork", len(subj), err)
		}
		cctx, cleanup := newCountdownCancelCtx(ctx, 3)
		_, _, err = pAAAB.Find(strategy.WithForced(cctx, strategy.Literal), epol, subj, MatchConfig{})
		cleanup()
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Find(aaab, mid-scan canceled) err = %v, want context.Canceled", err)
		}
		if cctx.polls < 3 {
			t.Fatalf("Find(aaab, mid-scan canceled) polls = %d, want >= 3 (must cancel inside scan)", cctx.polls)
		}
	}

	// 2. startBits cardinality 1 (SIMD), 2 (2-byte SIMD), 3..6 (8-byte SWAR including
	// extreme bytes 0x00/0x7F/0x80/0xFF and borrow-trap lanes), >6 (4x unrolled),
	// count==0 fallback, and budgeted MaxWork / mid-scan cancel across VM and DFA.
	for _, tc := range []struct {
		name      string
		pat       string
		ccfg      CompileConfig
		wantCount uint8
		hitToken  string
		multiWord string // 8+ byte string containing two start bytes in one 8-byte word; first must win
		multiOff  int
		multiLen  int
	}{
		{"card1_utf8Caseless", `αθήνα`, CompileConfig{UTF: true, UCP: true, Caseless: true}, 1, "ΑΘΉΝΑ", "zzΑΘΉΝΑ", 2, len("ΑΘΉΝΑ")},
		{"card2_twoLiterals", `foo|bar`, CompileConfig{}, 2, "foo", "zzbarfoo", 2, 3},
		{"card3_swar3", `a1|b2|c3`, CompileConfig{}, 3, "c3", "zzc3b2a1", 2, 2},
		{"card4_swar4", `a1|b2|c3|d4`, CompileConfig{}, 4, "d4", "zzd4c3a1", 2, 2},
		{"card4_extremeBytes", "\\x00a|\\x7fb|\\x80c|\\xffd", CompileConfig{}, 4, "\xffd", "zz\xffd\x00a\x80c", 2, 2},
		{"card5_swar5", `ERROR|WARN|FATAL|CRITICAL|TIMEOUT`, CompileConfig{}, 5, "WARN", "zzWARNTIME", 2, 4},
		{"card6_swar6", `a1|b2|c3|d4|e5|f6`, CompileConfig{}, 6, "f6", "zzf6e5a1", 2, 2},
		{"cardGT6_unrolled", `[a-z][0-9]`, CompileConfig{}, 7, "q9", "ZZq9a1ZZ", 2, 2},
	} {
		t.Run("startBits_"+tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, tc.pat, tc.ccfg)
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
			}
			if !p.study.hasStartBits || p.study.startBitsCount != tc.wantCount {
				t.Fatalf("startBits has=%v count=%d, want true/%d", p.study.hasStartBits, p.study.startBitsCount, tc.wantCount)
			}
			if p.dfa.hasStartBits && p.dfa.startBitsCount != tc.wantCount {
				t.Fatalf("dfa.startBitsCount = %d, want %d", p.dfa.startBitsCount, tc.wantCount)
			}
			// Sweep every offset 0..17 (all 8 SWAR lanes + tail + multi-word) using a non-matching pad byte.
			pad := "!"
			for off := 0; off <= 17; off++ {
				subj := strings.Repeat(pad, off) + tc.hitToken + "!!"
				want := NewSpan(off, off+len(tc.hitToken))
				if m, ok, err := p.Find(ctx, epol, subj, MatchConfig{}); err != nil || !ok || m.Span() != want {
					t.Fatalf("VM Find(off=%d) = (%v, %+v, %v), want %+v", off, ok, m.Span(), err, want)
				}
				if m, ok, err := p.FindBytes(ctx, epol, []byte(subj), MatchConfig{}); err != nil || !ok || m.Span() != want {
					t.Fatalf("VM FindBytes(off=%d) = (%v, %+v, %v), want %+v", off, ok, m.Span(), err, want)
				}
				if d, ok, err := p.DFAMatch(ctx, epol, subj, DFAMatchConfig{}); err != nil || !ok || d.Span() != want {
					t.Fatalf("DFA Find(off=%d) = (%v, %+v, %v), want %+v", off, ok, d.Span(), err, want)
				}
				if d, ok, err := p.DFAMatchBytes(ctx, epol, []byte(subj), DFAMatchConfig{}); err != nil || !ok || d.Span() != want {
					t.Fatalf("DFA FindBytes(off=%d) = (%v, %+v, %v), want %+v", off, ok, d.Span(), err, want)
				}
				if p.study.startBitsCount >= 3 && p.study.startBitsCount <= 6 {
					if got := findStartBitsSmallFrom(subj, p.study.startBitsCount, p.study.startBitsBytes, &p.study.startBits); got != off {
						t.Fatalf("findStartBitsSmallFrom(string, off=%d) = %d, want %d", off, got, off)
					}
					if got := findStartBitsSmallFrom([]byte(subj), p.study.startBitsCount, p.study.startBitsBytes, &p.study.startBits); got != off {
						t.Fatalf("findStartBitsSmallFrom([]byte, off=%d) = %d, want %d", off, got, off)
					}
				}
			}
			// SWAR borrow-propagation traps: precede the matching byte in an 8-byte word with
			// near-miss bytes (b^0x01, b-1, b+1, 0x00, 0x7F, 0x80, 0xFF) not in startBits.
			if p.study.startBitsCount >= 3 && p.study.startBitsCount <= 6 {
				hitByte := tc.hitToken[0]
				nearMiss := []byte{hitByte ^ 0x01, hitByte - 1, hitByte + 1, 0x00, 0x7F, 0x80, 0xFF}
				for _, nm := range nearMiss {
					if startBitsHas(&p.study.startBits, nm) {
						continue
					}
					buf := make([]byte, 16)
					for i := range buf {
						buf[i] = nm
					}
					buf[6] = hitByte
					if got := findStartBitsSmallFrom(buf, p.study.startBitsCount, p.study.startBitsBytes, &p.study.startBits); got != 6 {
						t.Fatalf("borrow trap (nm=0x%02x, hit=0x%02x) = %d, want 6", nm, hitByte, got)
					}
					if got := findStartBitsSmallFrom(string(buf), p.study.startBitsCount, p.study.startBitsBytes, &p.study.startBits); got != 6 {
						t.Fatalf("borrow trap string (nm=0x%02x, hit=0x%02x) = %d, want 6", nm, hitByte, got)
					}
				}
			}
			// Exhaustive firstSWARHitLane lane-index check across all 255 non-zero byte-lane masks.
			if p.study.startBitsCount == 3 {
				for mask := 1; mask < 256; mask++ {
					var hit uint64
					wantLane := -1
					for lane := 0; lane < 8; lane++ {
						if (mask & (1 << lane)) != 0 {
							hit |= uint64(0x80) << (uint(lane) * 8)
							if wantLane < 0 {
								wantLane = lane
							}
						}
					}
					if got := firstSWARHitLane(hit); got != wantLane {
						t.Fatalf("firstSWARHitLane(0x%016x) = %d, want %d", hit, got, wantLane)
					}
				}
			}
			// Multiple hits in the same 8-byte SWAR word: leftmost must win.
			wantMulti := NewSpan(tc.multiOff, tc.multiOff+tc.multiLen)
			if m, ok, err := p.Find(ctx, epol, tc.multiWord, MatchConfig{}); err != nil || !ok || m.Span() != wantMulti {
				t.Fatalf("VM Find(multiWord=%q) = (%v, %+v, %v), want %+v", tc.multiWord, ok, m.Span(), err, wantMulti)
			}
			if d, ok, err := p.DFAMatch(ctx, epol, tc.multiWord, DFAMatchConfig{}); err != nil || !ok || d.Span() != wantMulti {
				t.Fatalf("DFA Find(multiWord=%q) = (%v, %+v, %v), want %+v", tc.multiWord, ok, d.Span(), err, wantMulti)
			}
			// No-match across 0..17 lengths.
			for n := 0; n <= 17; n++ {
				subj := strings.Repeat(pad, n)
				if _, ok, err := p.Find(ctx, epol, subj, MatchConfig{}); err != nil || ok {
					t.Fatalf("VM Find(nomatch len=%d) = (%v, %v), want (false, nil)", n, ok, err)
				}
				if _, ok, err := p.DFAMatch(ctx, epol, subj, DFAMatchConfig{}); err != nil || ok {
					t.Fatalf("DFA Find(nomatch len=%d) = (%v, %v), want (false, nil)", n, ok, err)
				}
			}
			// Bounded MaxWork and mid-scan cancellation on a 20 KiB 0%-hit subject in both VM and DFA.
			// Bypass upfront UTF-8 validation on UTF patterns so budgeted scanning/cancel happens inside prefilterFindStartBits.
			if tc.wantCount == 1 || tc.wantCount == 2 || tc.wantCount == 5 || tc.wantCount == 7 {
				longNoMatch := strings.Repeat("!", 20000)
				var vmCfg MatchConfig
				var dfaCfg DFAMatchConfig
				if tc.ccfg.UTF {
					vmCfg.NoUTFCheck = true
					dfaCfg.NoUTFCheck = true
				}
				_, _, err := p.Find(ctx, tightWork, longNoMatch, vmCfg)
				var le *LimitError
				if !errors.As(err, &le) || le.Kind != LimitWork {
					t.Fatalf("VM Find(tightWork, card=%d) err = %v, want LimitWork", tc.wantCount, err)
				}
				_, _, err = p.DFAMatch(ctx, tightWork, longNoMatch, dfaCfg)
				le = nil
				if !errors.As(err, &le) || le.Kind != LimitWork {
					t.Fatalf("DFA Find(tightWork, card=%d) err = %v, want LimitWork", tc.wantCount, err)
				}
				cctxVM, cleanVM := newCountdownCancelCtx(ctx, 3)
				_, _, err = p.Find(cctxVM, epol, longNoMatch, vmCfg)
				cleanVM()
				if !errors.Is(err, context.Canceled) || cctxVM.polls < 3 {
					t.Fatalf("VM Find(mid-scan cancel, card=%d) err=%v polls=%d, want Canceled with polls>=3", tc.wantCount, err, cctxVM.polls)
				}
				cctxDFA, cleanDFA := newCountdownCancelCtx(ctx, 3)
				_, _, err = p.DFAMatch(cctxDFA, epol, longNoMatch, dfaCfg)
				cleanDFA()
				if !errors.Is(err, context.Canceled) || cctxDFA.polls < 3 {
					t.Fatalf("DFA Find(mid-scan cancel, card=%d) err=%v polls=%d, want Canceled with polls>=3", tc.wantCount, err, cctxDFA.polls)
				}
			}
		})
	}
	t.Run("startBits_card0_emptyBitset", func(t *testing.T) {
		pEmpty, err := Compile(ctx, cpol, `[^\x00-\xff]`, CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(empty class) failed: %v", err)
		}
		if !pEmpty.study.hasStartBits || pEmpty.study.startBitsCount != 0 {
			t.Fatalf("startBits has=%v count=%d, want true/0", pEmpty.study.hasStartBits, pEmpty.study.startBitsCount)
		}
		for n := 0; n <= 17; n++ {
			subj := strings.Repeat("a", n)
			if _, ok, err := pEmpty.Find(ctx, epol, subj, MatchConfig{}); err != nil || ok {
				t.Fatalf("VM Find(empty class, len=%d) = (%v, %v), want (false, nil)", n, ok, err)
			}
			if _, ok, err := pEmpty.DFAMatch(ctx, epol, subj, DFAMatchConfig{}); err != nil || ok {
				t.Fatalf("DFA Find(empty class, len=%d) = (%v, %v), want (false, nil)", n, ok, err)
			}
		}
	})

	// 3. Gated isSkippedMidCRLF: CRLF/Any/AnyCRLF skip between \r and \n; LF/CR/NUL do not.
	// Single-item negated class [^\r] does not set hasCRorLF per PCRE2 rules, fails at offset 0 ('\r'),
	// and matches either offset 1 ('\n', [1,2]) or offset 2 ('x', [2,3]) depending on mid-CRLF skipping.
	for _, tc := range []struct {
		name     string
		nl       NewlineMode
		wantSpan Span
	}{
		{"lfDoesNotSkipMidCRLF", NewlineLF, NewSpan(1, 2)},
		{"crDoesNotSkipMidCRLF", NewlineCR, NewSpan(1, 2)},
		{"nulDoesNotSkipMidCRLF", NewlineNUL, NewSpan(1, 2)},
		{"crlfSkipsMidCRLF", NewlineCRLF, NewSpan(2, 3)},
		{"anySkipsMidCRLF", NewlineAny, NewSpan(2, 3)},
		{"anycrlfSkipsMidCRLF", NewlineAnyCRLF, NewSpan(2, 3)},
	} {
		t.Run("midCRLF_"+tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, `[^\r]`, CompileConfig{Newline: tc.nl})
			if err != nil {
				t.Fatalf("Compile failed: %v", err)
			}
			if p.hasCRorLF {
				t.Fatalf("expected hasCRorLF=false for [^\\r]")
			}
			for _, mode := range []strategy.Mode{strategy.Auto, strategy.PrefilterVM, strategy.VM} {
				mctx := strategy.WithForced(ctx, mode)
				if m, ok, err := p.Find(mctx, epol, "\r\nx", MatchConfig{}); err != nil || !ok || m.Span() != tc.wantSpan {
					t.Fatalf("VM Find(mode=%v, nl=%v) = (%v, %+v, %v), want %+v", mode, tc.nl, ok, m.Span(), err, tc.wantSpan)
				}
			}
			if d, ok, err := p.DFAMatch(ctx, epol, "\r\nx", DFAMatchConfig{}); err != nil || !ok || d.Span() != tc.wantSpan {
				t.Fatalf("DFA Find(nl=%v) = (%v, %+v, %v), want %+v", tc.nl, ok, d.Span(), err, tc.wantSpan)
			}
		})
	}

	// 4. Inline lazy opRepeatClass & opRepeatProp (including backtrack expansion, recursion lastUsedPos, and budgeted LimitWork).
	pLazy, err := Compile(ctx, cpol, `[a-z]{2,5}?\s+?[0-9]{2,4}?x`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(lazy) failed: %v", err)
	}
	for _, mode := range []strategy.Mode{strategy.Auto, strategy.PrefilterVM, strategy.VM} {
		mctx := strategy.WithForced(ctx, mode)
		if m, ok, err := pLazy.Find(mctx, epol, "!!abcde   1234x!!", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(2, 15) {
			t.Fatalf("Find(lazy mode=%v) = (%v, %+v, %v), want [2,15]", mode, ok, m.Span(), err)
		}
		if m, ok, err := pLazy.FindBytes(mctx, epol, []byte("!!abcde   1234x!!"), MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(2, 15) {
			t.Fatalf("FindBytes(lazy mode=%v) = (%v, %+v, %v), want [2,15]", mode, ok, m.Span(), err)
		}
	}
	for _, tc := range []struct {
		pat  string
		subj string
		want Span
	}{
		{`((?(2)a|(?(3)(?![a-z]{2,4}?)()(?1)|()(?1))))`, "a!", NewSpan(0, 1)},
		{`((?(2)1|(?(3)(?!\d{2,4}?)()(?1)|()(?1))))`, "1!", NewSpan(0, 1)},
	} {
		pRec, err := Compile(ctx, cpol, tc.pat, CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		if m, ok, err := pRec.Find(ctx, epol, tc.subj, MatchConfig{}); err != nil || !ok || m.Span() != tc.want {
			t.Fatalf("Find(%q, %q) = (%v, %+v, %v), want %+v", tc.pat, tc.subj, ok, m.Span(), err, tc.want)
		}
	}
	// Budgeted byte-mode (?s).{200} via stepRepeatSpanBudgeted must enforce LimitWork.
	pDot200, err := Compile(ctx, cpol, `(?s).{200}`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?s).{200}) failed: %v", err)
	}
	if _, _, err := pDot200.Find(ctx, tightWork, strings.Repeat("x", 200), MatchConfig{}); err == nil {
		t.Fatal("expected LimitWork for (?s).{200} under tightWork")
	} else {
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitWork {
			t.Fatalf("Find((?s).{200}) err = %v, want LimitWork", err)
		}
	}

	// 5. Overlong 2-byte UTF-8 sequence (\xC1\xA1 = overlong 'a') under MatchNoUTFCheck
	// reaches stepRepeatSpanUTFUnlimited -> decodeTwoByteRuneFrom directly and must NOT
	// decode as ASCII 'a'; OptMatchInvalidUTF must also reject it via fragment splitting.
	pUTFPropNoCheck, err := Compile(ctx, cpol, `\p{L}+`, CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatalf("Compile(\\p{L}+) failed: %v", err)
	}
	for _, mode := range []strategy.Mode{strategy.Auto, strategy.PrefilterVM, strategy.VM} {
		mctx := strategy.WithForced(ctx, mode)
		if _, ok, err := pUTFPropNoCheck.Find(mctx, epol, "\xc1\xa1", MatchConfig{NoUTFCheck: true}); err != nil || ok {
			t.Fatalf("Find(mode=%v, MatchNoUTFCheck overlong \\xc1\\xa1) = (%v, %v), want (false, nil)", mode, ok, err)
		}
		if _, ok, err := pUTFPropNoCheck.FindBytes(mctx, epol, []byte{0xc1, 0xa1}, MatchConfig{NoUTFCheck: true}); err != nil || ok {
			t.Fatalf("FindBytes(mode=%v, MatchNoUTFCheck overlong \\xc1\\xa1) = (%v, %v), want (false, nil)", mode, ok, err)
		}
	}
	pUTFProp, err := Compile(ctx, cpol, `\p{L}+`, CompileConfig{UTF: true, UCP: true, MatchInvalidUTF: true})
	if err != nil {
		t.Fatalf("Compile(\\p{L}+ invalid) failed: %v", err)
	}
	if _, ok, err := pUTFProp.Find(ctx, epol, "\xc1\xa1", MatchConfig{}); err != nil || ok {
		t.Fatalf("Find(OptMatchInvalidUTF overlong \\xc1\\xa1) = (%v, %v), want (false, nil)", ok, err)
	}

	// 6. DFA workspace overflow (dfaErrDFAWSSize) exercising each inlined overflow guard directly:
	// dfaOpBraZero, dfaOpCRRange, dfaOpCRPosRange, dfaOpTypePlus, and startup dfaOpBra.
	tinyWS := NewDFAWorkspace(3) // 3 active states per bank max
	for _, tc := range []struct {
		name string
		pat  string
		subj string
	}{
		{"braZeroOverflow", `(?:ab|a(?:cd)?)z`, "acdz"},
		{"crRangeOverflow", `(?:a[a-z]{1,4}|a[a-z]{1,4})z`, "abcz"},
		{"crPosRangeOverflow", `(?:a[a-z]{1,4}+|a[a-z]{1,4}+)z`, "abcz"},
		{"typePlusOverflow", `(?:a\d+|a\d+)z`, "a12z"},
		{"startupBraOverflow", `a|b|c|d`, "a"},
	} {
		t.Run("dfaWS_"+tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, tc.pat, CompileConfig{})
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
			}
			_, _, err = p.DFAMatch(ctx, epol, tc.subj, DFAMatchConfig{Workspace: tinyWS})
			var pre *PatternRuntimeError
			if !errors.As(err, &pre) || pre.Kind != RuntimeErrorDFAWSSize {
				t.Fatalf("DFAMatch(%q, tinyWS) err = %v, want RuntimeErrorDFAWSSize", tc.pat, err)
			}
		})
	}
}

// panickingCancelCtx triggers a panic on the panicOn-th Err() poll so tests
// verify defer releaseScratch unwinds cleanly when cfg.Callout == nil and only
// budget.ctx != nil enables panic-safe unwinding.
type panickingCancelCtx struct {
	context.Context
	panicOn int
	polls   int
}

func (c *panickingCancelCtx) Err() error {
	c.polls++
	if c.polls >= c.panicOn {
		panic("synthetic context Err panic")
	}
	return c.Context.Err()
}

func TestMatchEntryPureLiteralAndScratchLifecycle(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// 1. Zero-limit precedence, pattern-embedded zero limits, and baseMem enforcement
	// across scratch-free pure-literal fast path and all forced strategies.
	pExact, err := Compile(ctx, cpol, `NEEDLE_TOKEN_42`, CompileConfig{UseOffsetLimit: true})
	if err != nil {
		t.Fatalf("Compile(exact) failed: %v", err)
	}
	pCaseless, err := Compile(ctx, cpol, `NEEDLE_TOKEN_42`, CompileConfig{Caseless: true, UseOffsetLimit: true})
	if err != nil {
		t.Fatalf("Compile(caseless) failed: %v", err)
	}
	pCaseless2, err := Compile(ctx, cpol, `NEEDLE`, CompileConfig{Caseless: true, UseOffsetLimit: true})
	if err != nil {
		t.Fatalf("Compile(caseless2) failed: %v", err)
	}

	mustPolicy := func(lim ExecPolicyLimits) ExecPolicy {
		t.Helper()
		pol, err := NewExecPolicy(lim)
		if err != nil {
			t.Fatalf("NewExecPolicy failed: %v", err)
		}
		return pol
	}

	polZeroWork := mustPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](0),
		MaxDepth:       BoundedLimit[uint64](0),
		MaxMemoryBytes: BoundedLimit[uint64](0),
	})
	polZeroDepth := mustPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       BoundedLimit[uint64](0),
		MaxMemoryBytes: BoundedLimit[uint64](0),
	})
	polZeroMem := mustPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit[uint64](0),
	})
	polSubBaseMem := mustPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit[uint64](pExact.baseMem - 1),
	})

	for _, p := range []*Pattern{pExact, pCaseless, pCaseless2} {
		for _, mode := range []strategy.Mode{strategy.Auto, strategy.Literal, strategy.PrefilterVM, strategy.VM} {
			mctx := ctx
			if mode != strategy.Auto {
				mctx = strategy.WithForced(ctx, mode)
			}
			for _, tc := range []struct {
				name     string
				pol      ExecPolicy
				wantKind LimitKind
			}{
				{"zeroWorkPrecedence", polZeroWork, LimitWork},
				{"zeroDepthPrecedence", polZeroDepth, LimitDepth},
				{"zeroMem", polZeroMem, LimitMemory},
				{"belowBaseMem", polSubBaseMem, LimitMemory},
			} {
				_, _, err := p.Find(mctx, tc.pol, "xx NEEDLE_TOKEN_42 yy", MatchConfig{})
				var le *LimitError
				if !errors.As(err, &le) || le.Kind != tc.wantKind || le.FromPatternDirective {
					t.Fatalf("%s (mode=%v) err = %v, want LimitError(kind=%v, fromPat=false)", tc.name, mode, err, tc.wantKind)
				}
			}
		}
	}

	// Pattern-embedded zero limits must NOT be bypassed by the zero-execBudget pure-literal shortcut.
	for _, tc := range []struct {
		pat      string
		wantKind LimitKind
	}{
		{`(*LIMIT_MATCH=0)NEEDLE`, LimitWork},
		{`(*LIMIT_DEPTH=0)NEEDLE`, LimitDepth},
		{`(*LIMIT_HEAP=0)NEEDLE`, LimitMemory},
	} {
		pLim, err := Compile(ctx, cpol, tc.pat, CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		_, _, err = pLim.Find(ctx, epol, "xx NEEDLE yy", MatchConfig{})
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != tc.wantKind || !le.FromPatternDirective {
			t.Fatalf("Find(%q, Unlimited) err = %v, want LimitError(kind=%v, fromPat=true)", tc.pat, err, tc.wantKind)
		}
	}

	// MatchCopyMatchedSubject tight memory boundary on scratch-free runPureLiteralFast.
	copySubj := []byte("prefix NEEDLE_TOKEN_42 suffix")
	needCopyMem := pExact.baseMem + bytesPerMatchExtras + uint64(len(copySubj))
	polCopyFail := mustPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit[uint64](needCopyMem - 1),
	})
	polCopyOK := mustPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit[uint64](needCopyMem),
	})
	if _, _, err := pExact.FindBytes(ctx, polCopyFail, copySubj, MatchConfig{CopyMatchedSubject: true}); err == nil {
		t.Fatal("expected LimitMemory when MatchCopyMatchedSubject exceeds MaxMemoryBytes by 1 byte")
	} else {
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitMemory {
			t.Fatalf("FindBytes(polCopyFail) err = %v, want LimitMemory", err)
		}
	}
	subjMut := append([]byte(nil), copySubj...)
	mCopy, ok, err := pExact.FindBytes(ctx, polCopyOK, subjMut, MatchConfig{CopyMatchedSubject: true})
	if err != nil || !ok || mCopy.Span() != NewSpan(7, 22) {
		t.Fatalf("FindBytes(polCopyOK) = (%v, %+v, %v), want [7,22]", ok, mCopy.Span(), err)
	}
	// Mutating caller slice must not alter the independent copied subject stored on Match.
	copy(subjMut, strings.Repeat("X", len(subjMut)))
	gotCopy, ok := mCopy.CopiedSubject()
	if !ok || !bytes.Equal(gotCopy, copySubj) {
		t.Fatalf("CopiedSubject() = (%q, %v), want (%q, true)", gotCopy, ok, copySubj)
	}

	// 2. Scratch-free runPureLiteralFast semantics: anchored, endAnchored, both,
	// StartOffset, OffsetLimit, 1-byte and 2-byte caseless anchors with false-hit retries,
	// Matches/MatchesBytes (dst==nil), OptMatchInvalidUTF fallthrough, and forced ErrInapplicable.
	if ok, err := pExact.Matches(ctx, epol, "xx NEEDLE_TOKEN_42 yy", MatchConfig{}); err != nil || !ok {
		t.Fatalf("Matches(exact) = (%v, %v), want (true, nil)", ok, err)
	}
	if ok, err := pExact.MatchesBytes(ctx, epol, []byte("xx NEEDLE_TOKEN_42 yy"), MatchConfig{}); err != nil || !ok {
		t.Fatalf("MatchesBytes(exact) = (%v, %v), want (true, nil)", ok, err)
	}
	// StartOffset > 0: skip an earlier occurrence and match a later one, or report no match.
	for _, p := range []*Pattern{pExact, pCaseless, pCaseless2} {
		subj := "NEEDLE_TOKEN_42 mid NEEDLE_TOKEN_42"
		wantStart := 20
		wantLen := len(p.study.pureLiteralBytes)
		if m, ok, err := p.Find(ctx, epol, subj, MatchConfig{StartOffset: 1}); err != nil || !ok || m.Span() != NewSpan(wantStart, wantStart+wantLen) {
			t.Fatalf("Find(StartOffset=1) = (%v, %+v, %v), want [%d,%d]", ok, m.Span(), err, wantStart, wantStart+wantLen)
		}
		if _, ok, err := p.Find(ctx, epol, subj, MatchConfig{StartOffset: 21}); err != nil || ok {
			t.Fatalf("Find(StartOffset=21) = (%v, %v), want (false, nil)", ok, err)
		}
	}
	// Anchored, EndAnchored, and Anchored|EndAnchored exact + caseless.
	for _, p := range []*Pattern{pExact, pCaseless} {
		if m, ok, err := p.Find(ctx, epol, "needle_token_42 tail", MatchConfig{Anchored: true}); err != nil || (p == pExact && ok) || (p == pCaseless && (!ok || m.Span() != NewSpan(0, 15))) {
			t.Fatalf("Find(MatchAnchored) = (%v, %+v, %v)", ok, m.Span(), err)
		}
		if _, ok, err := p.Find(ctx, epol, "NEEDLE_TOKEN_42 tail", MatchConfig{Anchored: true, EndAnchored: true}); err != nil || ok {
			t.Fatalf("Find(MatchAnchored|MatchEndAnchored mismatch) = (%v, %v), want (false, nil)", ok, err)
		}
		if m, ok, err := p.Find(ctx, epol, "NEEDLE_TOKEN_42", MatchConfig{Anchored: true, EndAnchored: true}); err != nil || !ok || m.Span() != NewSpan(0, 15) {
			t.Fatalf("Find(MatchAnchored|MatchEndAnchored match) = (%v, %+v, %v), want [0,15]", ok, m.Span(), err)
		}
		if m, ok, err := p.Find(ctx, epol, "head NEEDLE_TOKEN_42", MatchConfig{EndAnchored: true}); err != nil || !ok || m.Span() != NewSpan(5, 20) {
			t.Fatalf("Find(MatchEndAnchored) = (%v, %+v, %v), want [5,20]", ok, m.Span(), err)
		}
		if _, ok, err := p.Find(ctx, epol, "head NEEDLE_TOKEN_42", MatchConfig{EndAnchored: true, OffsetLimit: SomeInt(4)}); err != nil || ok {
			t.Fatalf("Find(MatchEndAnchored, offLim=4) = (%v, %v), want (false, nil)", ok, err)
		}
	}
	// 1-byte caseless anchor (anchor0 == anchor1 == '_') with repeated false anchor hits (cand++ retry).
	for _, subj := range []string{"___false_anchor_here_nEeDlE_tOkEn_42!", "___false_anchor_only___"} {
		wantOK := strings.Contains(strings.ToLower(subj), "needle_token_42")
		mStr, okStr, errStr := pCaseless.Find(ctx, epol, subj, MatchConfig{})
		mByt, okByt, errByt := pCaseless.FindBytes(ctx, epol, []byte(subj), MatchConfig{})
		mVM, okVM, errVM := pCaseless.Find(strategy.WithForced(ctx, strategy.VM), epol, subj, MatchConfig{})
		if errStr != nil || errByt != nil || errVM != nil || okStr != wantOK || okByt != wantOK || okVM != wantOK || mStr.Span() != mVM.Span() || mByt.Span() != mVM.Span() {
			t.Fatalf("caseless1(%q): str=(%v,%+v,%v) byt=(%v,%+v,%v) vm=(%v,%+v,%v)",
				subj, okStr, mStr.Span(), errStr, okByt, mByt.Span(), errByt, okVM, mVM.Span(), errVM)
		}
	}
	// 2-byte caseless anchor (anchor0='n', anchor1='N') with repeated false hits refreshing found0/found1.
	for _, subj := range []string{"nnNnnNNnNxXNeedle!", "NNnNNnNnnxXneedle!", "nnnnNNNNzzzz"} {
		wantOK := strings.Contains(strings.ToLower(subj), "needle")
		mStr, okStr, errStr := pCaseless2.Find(ctx, epol, subj, MatchConfig{})
		mByt, okByt, errByt := pCaseless2.FindBytes(ctx, epol, []byte(subj), MatchConfig{})
		mVM, okVM, errVM := pCaseless2.Find(strategy.WithForced(ctx, strategy.VM), epol, subj, MatchConfig{})
		if errStr != nil || errByt != nil || errVM != nil || okStr != wantOK || okByt != wantOK || okVM != wantOK || mStr.Span() != mVM.Span() || mByt.Span() != mVM.Span() {
			t.Fatalf("caseless2(%q): str=(%v,%+v,%v) byt=(%v,%+v,%v) vm=(%v,%+v,%v)",
				subj, okStr, mStr.Span(), errStr, okByt, mByt.Span(), errByt, okVM, mVM.Span(), errVM)
		}
	}
	// OptMatchInvalidUTF on pure literal must fall through to invalid-UTF fragment partitioning.
	pInvUTF, err := Compile(ctx, cpol, `NEEDLE_TOKEN_42`, CompileConfig{UTF: true, MatchInvalidUTF: true})
	if err != nil {
		t.Fatalf("Compile(OptMatchInvalidUTF literal) failed: %v", err)
	}
	if m, ok, err := pInvUTF.Find(ctx, epol, "\xff NEEDLE_TOKEN_42", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(2, 17) {
		t.Fatalf("Find(OptMatchInvalidUTF valid frag) = (%v, %+v, %v), want [2,17]", ok, m.Span(), err)
	}
	if _, ok, err := pInvUTF.Find(ctx, epol, "\xff NEEDLE\xffTOKEN_42", MatchConfig{}); err != nil || ok {
		t.Fatalf("Find(OptMatchInvalidUTF split needle) = (%v, %v), want (false, nil)", ok, err)
	}
	// Fragment-boundary MatchAnchored and MatchEndAnchored distinguish invalid-UTF fragment
	// partitioning from runPureLiteralFast (which inspects the unpartitioned subject).
	if m, ok, err := pInvUTF.Find(ctx, epol, "\xffNEEDLE_TOKEN_42", MatchConfig{Anchored: true}); err != nil || !ok || m.Span() != NewSpan(1, 16) {
		t.Fatalf("Find(OptMatchInvalidUTF anchored frag) = (%v, %+v, %v), want [1,16]", ok, m.Span(), err)
	}
	if m, ok, err := pInvUTF.Find(ctx, epol, "NEEDLE_TOKEN_42\xff", MatchConfig{EndAnchored: true}); err != nil || !ok || m.Span() != NewSpan(0, 15) {
		t.Fatalf("Find(OptMatchInvalidUTF end-anchored frag) = (%v, %+v, %v), want [0,15]", ok, m.Span(), err)
	}
	// Forced strategy.Literal on non-literal pattern must still return strategy.ErrInapplicable.
	pNonLit, err := Compile(ctx, cpol, `[a-z]+`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile([a-z]+) failed: %v", err)
	}
	if _, _, err := pNonLit.Find(strategy.WithForced(ctx, strategy.Literal), epol, "abc", MatchConfig{}); !errors.Is(err, strategy.ErrInapplicable) {
		t.Fatalf("Find(forced Literal on non-literal) err = %v, want ErrInapplicable", err)
	}

	// 3. Context sentinel fast path (nil, Background, TODO), canceled error precedence,
	// WithForced(Background), and mid-scan cancel on pure literal.
	for _, c := range []context.Context{nil, context.Background(), context.TODO()} {
		if m, ok, err := pExact.Find(c, epol, "xx NEEDLE_TOKEN_42", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(3, 18) {
			t.Fatalf("Find(sentinel ctx=%v) = (%v, %+v, %v), want [3,18]", c, ok, m.Span(), err)
		}
	}
	canceledCtx, cancelNow := context.WithCancel(ctx)
	cancelNow()
	// Canceled context must take precedence over nil Pattern and uninitialized ExecPolicy.
	var nilPat *Pattern
	if _, _, err := nilPat.Find(canceledCtx, ExecPolicy{}, "abc", MatchConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("nilPat.Find(canceledCtx) err = %v, want context.Canceled", err)
	}
	if _, _, err := pExact.Find(strategy.WithForced(canceledCtx, strategy.Literal), epol, "NEEDLE_TOKEN_42", MatchConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Find(WithForced(canceledCtx)) err = %v, want context.Canceled", err)
	}
	cMid, cleanMid := newCountdownCancelCtx(ctx, 3)
	_, _, err = pExact.Find(cMid, epol, strings.Repeat("z", 20000), MatchConfig{})
	cleanMid()
	if !errors.Is(err, context.Canceled) || cMid.polls < 3 {
		t.Fatalf("Find(exact, mid-scan cancel) err=%v polls=%d, want Canceled with polls>=3", err, cMid.polls)
	}

	// 4. Conditional defer releaseScratch panic-unwind:
	// (a) callout panic with (*MARK:PANIC) proves releaseScratch scrubbed markBytes on calloutState
	//     (calloutFrameState.invoke's own defer only clears captures and bumps gen);
	// (b) custom Context.Err() panic with cfg.Callout == nil proves defer releaseScratch ran via budget.ctx != nil.
	pCallout, err := Compile(ctx, cpol, `(*MARK:PANIC)a(?C1)b`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(callout) failed: %v", err)
	}
	var leakedView CalloutView
	var leakedMark []byte
	func() {
		defer func() {
			r := recover()
			if r != "boom callout" {
				t.Fatalf("callout panic recovered = %v, want %q", r, "boom callout")
			}
		}()
		_, _, _ = pCallout.Find(ctx, epol, "ab", MatchConfig{
			Callout: func(v CalloutView) CalloutAction {
				leakedView = v
				leakedMark = v.state.markBytes
				panic("boom callout")
			},
		})
	}()
	if string(leakedMark) != "PANIC" {
		t.Fatalf("callout did not observe active (*MARK:PANIC): %q", leakedMark)
	}
	// releaseScratch scrubs calloutState.markBytes to nil during unwind; invoke's defer does not.
	if leakedView.state.markBytes != nil {
		t.Fatalf("defer releaseScratch did not run on callout panic: markBytes = %q, want nil", leakedView.state.markBytes)
	}
	// Post-callback access to leakedView must panic via generation check.
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected panic accessing CalloutView after callout handler panicked")
			}
		}()
		_ = leakedView.CurrentPosition()
	}()
	// Subsequent callout match reusing pooled scratch must succeed cleanly.
	calls := 0
	if m, ok, err := pCallout.Find(ctx, epol, "ab", MatchConfig{
		Callout: func(v CalloutView) CalloutAction {
			calls++
			return CalloutPass()
		},
	}); err != nil || !ok || calls != 1 || m.Span() != NewSpan(0, 2) {
		t.Fatalf("Find(callout post-panic) = (%v, %+v, %v, calls=%d), want match with 1 call", ok, m.Span(), err, calls)
	}
	// Custom context panicking mid-scan with cfg.Callout == nil must unwind through defer releaseScratch.
	// This test is sequential (no t.Parallel()), so no other goroutine accesses scratchPool concurrently.
	pScan, err := Compile(ctx, cpol, `[a-z]{4,8}\s+NEEDLE`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pScan) failed: %v", err)
	}
	baseCancel, cancelCleanup := context.WithCancel(ctx)
	defer cancelCleanup()
	const probeEpoch uint64 = 0x55aa55aa12345678
	probeHit := false
	for attempt := 0; attempt < 32; attempt++ {
		scProbe := &vmScratch{}
		scProbe.vm.undoEpoch = probeEpoch
		// Vacate this P's private slot so Put(scProbe) lands in private for the next Get.
		_ = scratchPool.Get()
		scratchPool.Put(scProbe)
		pCtx := &panickingCancelCtx{Context: baseCancel, panicOn: 3}
		func() {
			defer func() {
				r := recover()
				if r != "synthetic context Err panic" {
					t.Fatalf("context panic recovered = %v, want %q", r, "synthetic context Err panic")
				}
			}()
			_, _, _ = pScan.Find(pCtx, epol, strings.Repeat("abcd ", 4000), MatchConfig{})
		}()
		if pCtx.polls < 3 {
			t.Fatalf("panickingCancelCtx polls = %d, want >= 3", pCtx.polls)
		}
		if scProbe.vm.undoEpoch != probeEpoch {
			probeHit = true
			if scProbe.vm.pat != nil || scProbe.vm.ctx != nil || scProbe.vm.sc != nil {
				t.Fatalf("defer releaseScratch did not run on context panic: pat=%v ctx=%v sc=%v",
					scProbe.vm.pat, scProbe.vm.ctx, scProbe.vm.sc)
			}
			break
		}
	}
	if !probeHit {
		t.Fatal("failed to observe scProbe acquisition during panicking context test")
	}
	if m, ok, err := pScan.Find(ctx, epol, "abcd NEEDLE", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 11) {
		t.Fatalf("Find(pScan post context-panic) = (%v, %+v, %v), want [0,11]", ok, m.Span(), err)
	}

	// 5. Direct scrubScratchForPool pointer-scrubbing (no use-after-Put race),
	// oversized calloutState.gen preservation, dirty vmRunState/activeMark/wraparound
	// re-acquisition verification, repeated epoch-collision reuse, and slack eviction.
	pCap, err := Compile(ctx, cpol, `(?:(a)b|(a)c)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pCap) failed: %v", err)
	}
	scOversize := &vmScratch{
		calloutState: &calloutFrameState{gen: 77, calloutData: calloutData{markBytes: []byte("stale")}},
		frames:       make([]btFrame, 0, maxPooledScratchBytes/bytesPerBTFrame+10),
	}
	scOversize.vm.calloutHandler = func(CalloutView) CalloutAction { return CalloutPass() }
	scrubScratchForPool(scOversize)
	if scOversize.calloutState == nil || scOversize.calloutState.gen != 77 || scOversize.calloutState.markBytes != nil || cap(scOversize.frames) != 0 {
		t.Fatalf("oversize scrubScratchForPool corrupted calloutState or retained frames: cs=%+v cap(frames)=%d",
			scOversize.calloutState, cap(scOversize.frames))
	}

	var bCap execBudget
	subjAC := newStringSubject("ac")
	var zeroMCfg MatchConfig
	effOpts, checkOff, err := validateMatchEntryInto(&bCap, ctx, pCap, &epol, &subjAC, &zeroMCfg, PhaseMatch, false)
	if err != nil {
		t.Fatalf("validateMatchEntryInto failed: %v", err)
	}
	makeDirtyScratch := func() *vmScratch {
		sc := &vmScratch{
			calloutState: &calloutFrameState{gen: 42, calloutData: calloutData{markBytes: []byte("stale")}},
		}
		sc.vm.ctx = ctx
		sc.vm.pat = pCap
		sc.vm.subj = newStringSubject("ac")
		sc.vm.budget = bCap
		sc.vm.budget.ctx = ctx
		sc.vm.budget.sc = sc
		sc.vm.sc = sc
		sc.vm.calloutHandler = func(CalloutView) CalloutAction { return CalloutPass() }
		sc.vm.calloutState = sc.calloutState
		sc.vm.committed = true
		sc.vm.skipToPos = 99
		sc.vm.abortAttempt = true
		sc.vm.hitEnd = true
		sc.vm.hardPartialMatched = true
		sc.vm.partialMode = PartialHard
		sc.vm.assertDepth = 3
		sc.vm.activeMark = 5
		sc.vm.undoEpoch = ^uint64(0)
		sc.vm.capSpanEpoch = ^uint64(0)
		sc.vm.capSpanMask = ^uint64(0)
		sc.vm.capStartEpoch = ^uint64(0)
		sc.vm.capStartMask = ^uint64(0)
		sc.vm.loopEpoch = ^uint64(0)
		sc.vm.srEpoch = ^uint64(0)
		sc.vm.somUndoEpoch = ^uint64(0)
		sc.vm.markUndoEpoch = ^uint64(0)
		return sc
	}

	// Verify pointer scrubbing directly before pooling, then re-acquire through
	// acquireVMExec and assert every vmRunState field, activeMark, and wraparound
	// undoEpoch was reset cleanly while holding exclusive ownership of vmReused.sc.
	dirtyVerified := false
	for attempt := 0; attempt < 32; attempt++ {
		scDirty := makeDirtyScratch()
		scrubScratchForPool(scDirty)
		if scDirty.vm.ctx != nil || scDirty.vm.pat != nil || scDirty.vm.subj.b != nil || scDirty.vm.subj.s != "" ||
			scDirty.vm.budget.ctx != nil || scDirty.vm.budget.sc != nil || scDirty.vm.sc != nil ||
			scDirty.vm.calloutHandler != nil || scDirty.vm.calloutState != nil ||
			scDirty.calloutState.gen != 42 || scDirty.calloutState.markBytes != nil {
			t.Fatalf("scrubScratchForPool retained pointers or corrupted calloutState: vm=%+v cs=%+v", scDirty.vm, scDirty.calloutState)
		}
		_ = scratchPool.Get()
		scratchPool.Put(scDirty)
		vmReused, err := pCap.acquireVMExec(newStringSubject("ac"), &bCap, effOpts, 0, checkOff, OptInt{}, nil, "setup")
		if err != nil {
			t.Fatalf("acquireVMExec failed: %v", err)
		}
		if vmReused.sc == scDirty {
			dirtyVerified = true
			if vmReused.vmRunState != (vmRunState{}) {
				releaseScratch(vmReused.sc)
				t.Fatalf("acquireVMExec did not clear vmRunState: %+v", vmReused.vmRunState)
			}
			if vmReused.activeMark != -1 {
				releaseScratch(vmReused.sc)
				t.Fatalf("acquireVMExec did not reset activeMark: %d", vmReused.activeMark)
			}
			if vmReused.undoEpoch != 1 || vmReused.capSpanEpoch != 0 || vmReused.capStartEpoch != 0 ||
				vmReused.loopEpoch != 0 || vmReused.srEpoch != 0 || vmReused.somUndoEpoch != 0 || vmReused.markUndoEpoch != 0 {
				releaseScratch(vmReused.sc)
				t.Fatalf("acquireVMExec wraparound did not reset undo epochs: epoch=%d capSpan=%d", vmReused.undoEpoch, vmReused.capSpanEpoch)
			}
			releaseScratch(vmReused.sc)
			break
		}
		releaseScratch(vmReused.sc)
	}
	if !dirtyVerified {
		t.Fatal("failed to re-acquire scDirty via acquireVMExec")
	}

	// Repeated backtracking reuse of pooled vmScratch must never collide with stale
	// capSpanEpoch from a prior invocation (requires monotonic nextUndoEpoch on acquire).
	for i := 0; i < 8; i++ {
		mReuse, ok, err := pCap.Find(ctx, epol, "ac", MatchConfig{})
		if err != nil || !ok || mReuse.Span() != NewSpan(0, 2) {
			t.Fatalf("iter %d: Find(pCap, ac) = (%v, %+v, %v), want [0,2]", i, ok, mReuse.Span(), err)
		}
		if g1, set := mReuse.Group(1); set {
			t.Fatalf("iter %d: Group(1) = (%+v, true), want unset (stale capSpanEpoch skipped undo)", i, g1)
		}
		if g2, set := mReuse.Group(2); !set || g2 != NewSpan(0, 1) {
			t.Fatalf("iter %d: Group(2) = (%+v, %v), want ([0,1], true)", i, g2, set)
		}
	}

	// REQ-match-scratch-isolation: warm scratchPool with genuinely large multi-atom loops,
	// captures, and script-runs under UnlimitedExecPolicy, then verify a tight-memory
	// acquireScratch/Find on a 0-loop/0-sr pattern trims slack exceeding rem/8.
	pBigLoops, err := Compile(ctx, cpol, `(?:ab){1,2}(?:cd){1,2}(?:ef){1,2}(?:gh){1,2}(a)(b)(c)(d)(e)(f)(g)(h)(*sr:ab)(*sr:cd)(*sr:ef)(*sr:gh)`, CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatalf("Compile(pBigLoops) failed: %v", err)
	}
	if pBigLoops.loopCount < 4 || pBigLoops.captureCount < 8 || pBigLoops.scriptRunCount < 4 {
		t.Fatalf("pBigLoops did not allocate expected fixed slots: loops=%d caps=%d sr=%d",
			pBigLoops.loopCount, pBigLoops.captureCount, pBigLoops.scriptRunCount)
	}
	if _, ok, err := pBigLoops.Find(ctx, epol, "abcdefghabcdefghabcdefgh", MatchConfig{}); err != nil || !ok {
		t.Fatalf("warm pBigLoops failed: (%v, %v)", ok, err)
	}
	pSmall, err := Compile(ctx, cpol, `(a|b)c`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pSmall) failed: %v", err)
	}
	// Exact headroom for 1 btFrame (rem = bytesPerBTFrame = 56B => rem/8 = 7B);
	// 4 loops (16B + 32B), 9 captures (216B slack), and 4 scriptRuns (32B) all exceed rem/8.
	tightLimit := pSmall.baseMem + bytesPerBTFrame
	tightMem := mustPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit[uint64](tightLimit),
	})
	slackEvicted := false
	for attempt := 0; attempt < 32; attempt++ {
		scSlack := &vmScratch{
			captures:    make([]Span, 0, 16),
			groupStarts: make([]int, 0, 16),
			loopCounts:  make([]uint32, 0, 8),
			loopLastPos: make([]int, 0, 8),
			scriptRuns:  make([]int, 0, 8),
		}
		_ = scratchPool.Get()
		scratchPool.Put(scSlack)
		gotSC := acquireScratch(int(pSmall.captureCount)+1, 0, 0, effectiveExecLimits{memLimited: true, maxMem: tightLimit}, pSmall.baseMem)
		if gotSC == scSlack {
			slackEvicted = true
			if cap(gotSC.loopCounts) != 0 || cap(gotSC.loopLastPos) != 0 || cap(gotSC.scriptRuns) != 0 || gotSC.fixedSlackBytes != 0 {
				releaseScratch(gotSC)
				t.Fatalf("acquireScratch failed to evict oversized fixed slack: loopCounts=%d loopLastPos=%d sr=%d slack=%d",
					cap(gotSC.loopCounts), cap(gotSC.loopLastPos), cap(gotSC.scriptRuns), gotSC.fixedSlackBytes)
			}
			releaseScratch(gotSC)
			break
		}
		releaseScratch(gotSC)
	}
	if !slackEvicted {
		t.Fatal("failed to acquire scSlack to verify fixed-slice eviction")
	}
	if m, ok, err := pSmall.Find(ctx, tightMem, "bc", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 2) {
		t.Fatalf("Find(pSmall, tightMem after big-loop pool warm) = (%v, %+v, %v), want [0,2]", ok, m.Span(), err)
	}
}

func TestScanSubstringNotEOLRestoration(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	t.Run("extraMatchLineAndCallerNotEOL", func(t *testing.T) {
		p, err := Compile(ctx, cpol, `(\C)(*scs:(1))`, CompileConfig{
			UTF:       true,
			MatchLine: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := p.Find(ctx, epol, "0", MatchConfig{NotEOL: true}); err != nil || ok {
			t.Fatalf("Find with MatchNotEOL = (%v, %v), want (false, nil)", ok, err)
		}
		if m, ok, err := p.Find(ctx, epol, "0", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 1) {
			t.Fatalf("Find without MatchNotEOL = (%v, %+v, %v), want (true, [0,1), nil)", ok, m.Span(), err)
		}
	})

	t.Run("innerDollarClearsNotEOLWhileOuterDollarRestoresIt", func(t *testing.T) {
		pInnerOnly, err := Compile(ctx, cpol, `(a)(*scs:(1)a$)`, CompileConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if m, ok, err := pInnerOnly.Find(ctx, epol, "a", MatchConfig{NotEOL: true}); err != nil || !ok || m.Span() != NewSpan(0, 1) {
			t.Fatalf("inner $ with MatchNotEOL = (%v, %+v, %v), want (true, [0,1), nil)", ok, m.Span(), err)
		}

		pInnerAndOuter, err := Compile(ctx, cpol, `(a)(*scs:(1)a$)$`, CompileConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := pInnerAndOuter.Find(ctx, epol, "a", MatchConfig{NotEOL: true}); err != nil || ok {
			t.Fatalf("inner+outer $ with MatchNotEOL = (%v, %v), want (false, nil)", ok, err)
		}
		if m, ok, err := pInnerAndOuter.Find(ctx, epol, "a\n", MatchConfig{NotEOL: true}); err != nil || ok {
			t.Fatalf("inner+outer $ on \"a\\n\" with MatchNotEOL = (%v, %+v, %v), want (false, nil)", ok, m.Span(), err)
		}
		if m, ok, err := pInnerAndOuter.Find(ctx, epol, "a", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 1) {
			t.Fatalf("inner+outer $ without MatchNotEOL = (%v, %+v, %v), want (true, [0,1), nil)", ok, m.Span(), err)
		}
	})

	t.Run("matchInvalidUTFFragmentBarrierRestored", func(t *testing.T) {
		pOuterMultiline, err := Compile(ctx, cpol, `(?m)(..)(*scs:(1)ab)$`, CompileConfig{MatchInvalidUTF: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := pOuterMultiline.FindBytes(ctx, epol, []byte("ab\x80cde"), MatchConfig{}); err != nil || ok {
			t.Fatalf("FindBytes on non-terminal invalid-UTF fragment = (%v, %v), want (false, nil)", ok, err)
		}
		if m, ok, err := pOuterMultiline.FindBytes(ctx, epol, []byte("ab\ncde"), MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 2) {
			t.Fatalf("FindBytes before real newline = (%v, %+v, %v), want (true, [0,2), nil)", ok, m.Span(), err)
		}
		if m, ok, err := pOuterMultiline.FindBytes(ctx, epol, []byte("xx\x80ab"), MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(3, 5) {
			t.Fatalf("FindBytes on terminal valid-UTF fragment = (%v, %+v, %v), want (true, [3,5), nil)", ok, m.Span(), err)
		}

		pInnerOnly, err := Compile(ctx, cpol, `(..)(*scs:(1)ab$)`, CompileConfig{MatchInvalidUTF: true})
		if err != nil {
			t.Fatal(err)
		}
		if m, ok, err := pInnerOnly.FindBytes(ctx, epol, []byte("ab\x80cde"), MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 2) {
			t.Fatalf("inner $ on non-terminal invalid-UTF fragment = (%v, %+v, %v), want (true, [0,2), nil)", ok, m.Span(), err)
		}
	})

	t.Run("backtrackIntoScanSubstringAndRecursiveSubroutine", func(t *testing.T) {
		// Outer failure on unset \3 backtracks across opAssertExitSCS into (*scs:...),
		// requiring restoreUndo to clear MatchNotEOL again so (ab$) succeeds on retry.
		pBackInto, err := Compile(ctx, cpol, `^(ab)(*scs:(1)(a)|(ab$))\3`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		if m, ok, err := pBackInto.Find(ctx, epol, "abab", MatchConfig{NotEOL: true}); err != nil || !ok || m.Span() != NewSpan(0, 4) {
			t.Fatalf("backtrack into scs with MatchNotEOL = (%v, %+v, %v), want (true, [0,4), nil)", ok, m.Span(), err)
		}

		// Failure inside (*scs:...) unwinds btFrameAssertNAEnter, requiring restoreUndo
		// to reinstate caller MatchNotEOL before the fallback branch evaluates ab$.
		pBackOut, err := Compile(ctx, cpol, `^(?:(ab)(*scs:(1)z)|ab$)`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := pBackOut.Find(ctx, epol, "ab", MatchConfig{NotEOL: true}); err != nil || ok {
			t.Fatalf("backtrack out of failed scs with MatchNotEOL = (%v, %v), want (false, nil)", ok, err)
		}

		// Recursive subroutine re-entering (*scs:...) preserves outer MatchNotEOL.
		pRec, err := Compile(ctx, cpol, `^(ab)(*scs:(1)a(?&f)|b)$(?(DEFINE)(?<f>(*scs:(1)ab$)))`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok, err := pRec.Find(ctx, epol, "ab", MatchConfig{NotEOL: true}); err != nil || ok {
			t.Fatalf("recursive scs with MatchNotEOL = (%v, %v), want (false, nil)", ok, err)
		}
		if m, ok, err := pRec.Find(ctx, epol, "ab", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 2) {
			t.Fatalf("recursive scs without MatchNotEOL = (%v, %+v, %v), want (true, [0,2), nil)", ok, m.Span(), err)
		}
	})
}

func TestQuantifiedAlwaysFalseConditionalIgnored(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	t.Run("partialAutoCalloutOnQuantifiedDefine", func(t *testing.T) {
		p, err := Compile(ctx, cpol, `(?(DEFINE)(?<d>))*(.00)0`, CompileConfig{
			Anchored:      true,
			AutoCallout:   true,
			DollarEndOnly: true,
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []PartialMode{PartialSoft, PartialHard} {
			count := 0
			res, err := p.FindPartial(ctx, epol, "", PartialMatchConfig{
				Mode: mode,
				Callout: func(v CalloutView) CalloutAction {
					count++
					if !v.NeverBacktrack() {
						t.Errorf("mode=%v callout %d NeverBacktrack=false, want true", mode, count)
					}
					return CalloutPass()
				},
			})
			if err != nil {
				t.Fatalf("mode=%v FindPartial error: %v", mode, err)
			}
			if res.Outcome() != PartialOutcomeNoMatch {
				t.Fatalf("mode=%v outcome=%v, want PartialOutcomeNoMatch", mode, res.Outcome())
			}
			if count != 3 {
				t.Fatalf("mode=%v callout count=%d, want 3", mode, count)
			}
		}
	})

	t.Run("quantifiedDefineAndSingleBranchFalseVersionCalloutsAndSubroutines", func(t *testing.T) {
		for _, pat := range []string{
			`(?(DEFINE)(?<d>a))*(?C1)b`,
			`(?(DEFINE)(?<d>a))*+(?C1)b`,
			`(?(DEFINE)(?<d>a)){2,5}(?C1)b`,
			`(?(VERSION=99.0)a)*(?C1)b`,
			`(?(VERSION=99.0)a)*+(?C1)b`,
		} {
			p, err := Compile(ctx, cpol, pat, CompileConfig{NoStartOptimize: true})
			if err != nil {
				t.Fatalf("Compile(%q): %v", pat, err)
			}
			count := 0
			_, ok, err := p.Find(ctx, epol, "", MatchConfig{
				Callout: func(v CalloutView) CalloutAction {
					count++
					if !v.NeverBacktrack() || v.BacktrackOccurred() {
						t.Errorf("pat=%q callout %d NeverBacktrack=%v BacktrackOccurred=%v, want (true, false)",
							pat, count, v.NeverBacktrack(), v.BacktrackOccurred())
					}
					return CalloutPass()
				},
			})
			if err != nil || ok {
				t.Fatalf("pat=%q Find(\"\") = (%v, %v), want (false, nil)", pat, ok, err)
			}
			if count != 1 {
				t.Fatalf("pat=%q callout count=%d, want 1", pat, count)
			}
		}

		// Zero-repeat {0} on DEFINE or single-branch false VERSION still retains callable subroutines.
		for _, pat := range []string{
			`(?(DEFINE)(?<d>ab)){0}(?&d)`,
			`(?(VERSION=99.0)(?<d>ab)){0}(?&d)`,
		} {
			p, err := Compile(ctx, cpol, pat, CompileConfig{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", pat, err)
			}
			m, ok, err := p.Find(ctx, epol, "ab", MatchConfig{})
			if err != nil || !ok || m.Span() != NewSpan(0, 2) {
				t.Fatalf("pat=%q Find(\"ab\") = (%v, %+v, %v), want (true, [0,2), nil)", pat, ok, m.Span(), err)
			}
		}

		// Two-branch false VERSION conditional is NOT ignored when quantified.
		pTwoBranch, err := Compile(ctx, cpol, `(?(VERSION=99.0)a|)*(?C1)b`, CompileConfig{NoStartOptimize: true})
		if err != nil {
			t.Fatal(err)
		}
		twoCount := 0
		if _, ok, err := pTwoBranch.Find(ctx, epol, "", MatchConfig{
			Callout: func(v CalloutView) CalloutAction {
				twoCount++
				return CalloutPass()
			},
		}); err != nil || ok {
			t.Fatalf("two-branch Find(\"\") = (%v, %v), want (false, nil)", ok, err)
		}
		if twoCount != 2 {
			t.Fatalf("two-branch false conditional callout count=%d, want 2", twoCount)
		}
	})

	t.Run("autoPossessAcrossIgnoredQuantifiedConditional", func(t *testing.T) {
		for _, pat := range []string{
			`(?(DEFINE)a+)*b`,
			`(?(VERSION=99.0)a+)*b`,
		} {
			p, err := Compile(ctx, cpol, pat, CompileConfig{})
			if err != nil {
				t.Fatalf("Compile(%q): %v", pat, err)
			}
			if got := p.AutoPossessedCountForTest(); got != 1 {
				t.Fatalf("Compile(%q) AutoPossessedCountForTest() = %d, want 1", pat, got)
			}
		}
		pTwo, err := Compile(ctx, cpol, `(?(VERSION=99.0)a+|c)*b`, CompileConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if got := pTwo.AutoPossessedCountForTest(); got != 0 {
			t.Fatalf("two-branch AutoPossessedCountForTest() = %d, want 0", got)
		}
	})
}

func TestSavedRecurseSideStackAndBulkTruncate(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// 1. Nested subroutine exits backtracked in LIFO order restore inner choices
	// and caller captures accurately.
	pNested, err := Compile(ctx, cpol, `(?(DEFINE)(?<inner>ab|a)(?<outer>(?&inner)(?:c|d)))^(?<keep>x)(?&outer)dz$`, CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(pNested): %v", err)
	}
	m, ok, err := pNested.Find(ctx, epol, "xabddz", MatchConfig{})
	if err != nil || !ok || m.Span() != NewSpan(0, 6) {
		t.Fatalf("pNested.Find = (%+v, %v, %v), want [0,6)", m.Span(), ok, err)
	}
	if gKeep, okKeep := m.GroupByNameString("xabddz", "keep"); !okKeep || gKeep != "x" {
		t.Fatalf("pNested group keep = (%q, %v), want (\"x\", true)", gKeep, okKeep)
	}

	// 2. (*THEN) and (*PRUNE) unwinding across btFrameRecurseExit pop savedRecurse cleanly.
	pThen, err := Compile(ctx, cpol, `(?(DEFINE)(?<s>a|b))^(?:(?&s)z(*THEN)w|bc)$`, CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(pThen): %v", err)
	}
	if mThen, okThen, err := pThen.Find(ctx, epol, "bc", MatchConfig{}); err != nil || !okThen || mThen.Span() != NewSpan(0, 2) {
		t.Fatalf("pThen.Find = (%+v, %v, %v), want [0,2)", mThen.Span(), okThen, err)
	}

	pPrune, err := Compile(ctx, cpol, `(?(DEFINE)(?<s>a|b))(?:(?&s)(*PRUNE)z|c)`, CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(pPrune): %v", err)
	}
	if mPrune, okPrune, err := pPrune.Find(ctx, epol, "abc", MatchConfig{}); err != nil || !okPrune || mPrune.Span() != NewSpan(2, 3) {
		t.Fatalf("pPrune.Find = (%+v, %v, %v), want [2,3)", mPrune.Span(), okPrune, err)
	}

	// 3. All 6 bulk sc.frames truncation sites (opAtomicExit, opAssert, opAssertNot,
	// opCondAssert, opAccept in non-atomic assertion, and acceptFromSubroutine)
	// must reclaim discarded savedRecurse entries via truncateFrames so len(savedRecurse)
	// returns to 0 (and subsequent btFrameRecurseExit pushes stay synchronized).
	truncPatterns := []struct {
		name string
		pat  string
		subj string
	}{
		{
			name: "atomicExitLoop",
			pat:  `(?(DEFINE)(?<s>a|ab))^((?>(?&s))+)(?&s)z$`,
			subj: "aaaaaz",
		},
		{
			name: "posLookahead",
			pat:  `(?(DEFINE)(?<s>a|ab))^(?=(?&s)b)(?&s)bz$`,
			subj: "abz",
		},
		{
			name: "negLookahead",
			pat:  `(?(DEFINE)(?<s>a|ab))^(?:(?!(?&s)b)w|(?&s)bz)$`,
			subj: "abz",
		},
		{
			name: "condAssert",
			pat:  `(?(DEFINE)(?<s>a|ab))^(?(?=(?&s)b)(?&s)bz|w)$`,
			subj: "abz",
		},
		{
			name: "naAssertAccept",
			pat:  `(?(DEFINE)(?<s>a|ab))^(?*(?&s)(*ACCEPT))(?&s)bz$`,
			subj: "abz",
		},
		{
			name: "acceptFromSubroutine",
			pat:  `(?(DEFINE)(?<inner>a|ab)(?<acc>(?&inner)(*ACCEPT)))^(?&acc)(?&inner)z$`,
			subj: "aaz",
		},
	}
	for _, tc := range truncPatterns {
		t.Run(tc.name, func(t *testing.T) {
			vm, matched := runInternalVMAttempt(t, tc.pat, tc.subj, CompileConfig{NoStartOptimize: true})
			defer releaseScratch(vm.sc)
			if !matched {
				t.Fatalf("runInternalVMAttempt(%q, %q) = false, want true", tc.pat, tc.subj)
			}
			// Only the trailing top-level (?&s)/(?&inner) exit remains on sc.frames (1 entry),
			// never any discarded subroutine exits from inside the atomic/assertion/ACCEPT scope.
			wantSaved := 0
			for _, f := range vm.sc.frames {
				if f.kind == btFrameRecurseExit {
					wantSaved++
				}
			}
			if len(vm.sc.savedRecurse) != wantSaved {
				t.Fatalf("len(savedRecurse) = %d, want %d (frames=%d)", len(vm.sc.savedRecurse), wantSaved, len(vm.sc.frames))
			}
			// Also verify backtracking across the surviving outer (?&s) exit works cleanly:
			p, err := Compile(ctx, cpol, tc.pat, CompileConfig{NoStartOptimize: true})
			if err != nil {
				t.Fatal(err)
			}
			// Replace trailing 'z' with 'x' to force full backtrack unwind to 0 frames & 0 savedRecurse.
			failSubj := tc.subj[:len(tc.subj)-1] + "x"
			vmFail, okFail := runInternalVMAttempt(t, tc.pat, failSubj, CompileConfig{NoStartOptimize: true})
			defer releaseScratch(vmFail.sc)
			if okFail {
				t.Fatalf("expected %q on %q to fail", tc.pat, failSubj)
			}
			if len(vmFail.sc.frames) != 0 || len(vmFail.sc.savedRecurse) != 0 || len(vmFail.sc.recurseStack) != 0 {
				t.Fatalf("after full backtrack: frames=%d savedRecurse=%d recurseStack=%d, want 0/0/0",
					len(vmFail.sc.frames), len(vmFail.sc.savedRecurse), len(vmFail.sc.recurseStack))
			}
			if _, okPub, err := p.Find(ctx, epol, tc.subj, MatchConfig{}); err != nil || !okPub {
				t.Fatalf("p.Find(%q) = (%v, %v), want match", tc.subj, okPub, err)
			}
		})
	}
}

func TestInlineDoBacktrackRepeatAndBranchInvariants(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// 1. lastUsedPos update during inline doBacktrack (greedy repeat, lazy repeat, and branch):
	// Outer branch `abz` advances lastUsedPos to 2 before entering subroutine `r` at offset 0.
	// Inside `r`, only the inline repeat/branch backtrack at pos > 2 advances lastUsedPos past 2
	// before unwinding back to pos <= 2 and recursing `(?&r)`, so PCRE2's recursion-loop check
	// must NOT fire on `(?&r)` #2 (callouts == 2), firing only on `(?&r)` #3.
	for _, tc := range []struct {
		name string
		pat  string
		subj string
	}{
		{"greedyRepeatAdvancesLastUsedPos", `(?(DEFINE)(?<r>(?C1)(?:[a-z]{2,4}z|(?&r))))^(?:abz|(?&r))$`, "abcd"},
		{"lazyRepeatAdvancesLastUsedPos", `(?(DEFINE)(?<r>(?C1)(?:[a-z]{1,4}?z|(?&r))))^(?:abz|(?&r))$`, "abcd"},
		{"branchAdvancesLastUsedPos", `(?(DEFINE)(?<r>(?C1)(?:abcz|(?&r))))^(?:abz|(?&r))$`, "abcd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, tc.pat, CompileConfig{NoAutoPossess: true, NoStartOptimize: true})
			if err != nil {
				t.Fatal(err)
			}
			callouts := 0
			_, _, err = p.Find(ctx, epol, tc.subj, MatchConfig{
				Callout: func(CalloutView) CalloutAction {
					callouts++
					return CalloutPass()
				},
			})
			var pre *PatternRuntimeError
			if !errors.As(err, &pre) || pre.Kind != RuntimeErrorRecurseLoop {
				t.Fatalf("err = %v, want RuntimeErrorRecurseLoop", err)
			}
			// Entry 0 (callouts=1) -> inspects >0 -> backtracks -> enters (?1) #1 (callouts=2) ->
			// inspects same span -> backtracks -> (?1) #2 sees rf.lastUsedPos == vm.lastUsedPos and aborts!
			// Without vm.lastUsedPos = pos in inline doBacktrack, (?1) #1 would abort at callouts == 1!
			if callouts != 2 {
				t.Fatalf("callouts before RecurseLoop = %d, want 2", callouts)
			}
		})
	}

	// 2. CalloutView.BacktrackOccurred() and bounded lazy repStep >= spec.max pop:
	pLazyMax, err := Compile(ctx, cpol, `^[a-z]{1,3}?(?C1)d$`, CompileConfig{NoAutoPossess: true, NoStartOptimize: true})
	if err != nil {
		t.Fatal(err)
	}
	var btFlags []bool
	_, okLazy, err := pLazyMax.Find(ctx, epol, "abcd", MatchConfig{
		Callout: func(v CalloutView) CalloutAction {
			btFlags = append(btFlags, v.BacktrackOccurred())
			return CalloutPass()
		},
	})
	if err != nil || !okLazy {
		t.Fatalf("pLazyMax.Find(\"abcd\") = (%v, %v), want match", okLazy, err)
	}
	// Try len 1 ("a", bt=false) -> fail 'b'!='d'; len 2 ("ab", bt=true) -> fail; len 3 ("abc", bt=true) -> match 'd'!
	if len(btFlags) != 3 || btFlags[0] || !btFlags[1] || !btFlags[2] {
		t.Fatalf("pLazyMax btFlags = %v, want [false true true]", btFlags)
	}
	// On "abcde", [a-z]{1,3}? must stop at max=3 (3 callouts total, NOT 4!).
	btFlags = btFlags[:0]
	if _, okTooLong, err := pLazyMax.Find(ctx, epol, "abcde", MatchConfig{
		Callout: func(v CalloutView) CalloutAction {
			btFlags = append(btFlags, v.BacktrackOccurred())
			return CalloutPass()
		},
	}); err != nil || okTooLong || len(btFlags) != 3 {
		t.Fatalf("pLazyMax.Find(\"abcde\") = (ok=%v, err=%v, callouts=%d), want (false, nil, 3)", okTooLong, err, len(btFlags))
	}

	// 3. Inline lazy negated prop (\S+?) and capture undo restoration directly on btFrameRepeat:
	// At len=1 ("a"), branch 1 'z' fails and pops btFrameBranch so branch 2 `(x)q` captures "x"
	// with btFrameRepeat at the top of sc.frames, then fails on 'q'; inline lazy backtrack to
	// len=2 ("ax") must restoreUndo so winning branch 1 'z' leaves group 1 unset.
	pLazyPropUndo, err := Compile(ctx, cpol, `^\S{1,3}?(?:z|(x)q)$`, CompileConfig{NoAutoPossess: true, NoStartOptimize: true})
	if err != nil {
		t.Fatal(err)
	}
	mUndo, okUndo, err := pLazyPropUndo.Find(ctx, epol, "axz", MatchConfig{})
	if err != nil || !okUndo || mUndo.Span() != NewSpan(0, 3) {
		t.Fatalf("pLazyPropUndo.Find(\"axz\") = (%+v, %v, %v), want [0,3)", mUndo.Span(), okUndo, err)
	}
	if _, set1 := mUndo.Group(1); set1 {
		t.Fatalf("expected group 1 to be undone after inline lazy backtrack, got %+v", mUndo)
	}
}

func TestSingleMatchUnlimitedFastPathParity(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	unlim := UnlimitedExecPolicy()
	defPol := DefaultExecPolicy()

	litPat, err := Compile(ctx, cpol, `needle`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatal(err)
	}
	vmPat, err := Compile(ctx, cpol, `[a-z]{3,6}=[0-9]+`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatal(err)
	}

	// Forced strategy checks on unlimited fast path:
	litCtx := strategy.WithForced(ctx, strategy.Literal)
	if m, ok, err := litPat.Find(litCtx, unlim, "xx needleyy", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(3, 9) {
		t.Fatalf("litPat forced Literal = (%+v, %v, %v), want [3,9)", m.Span(), ok, err)
	}
	if _, err := vmPat.Matches(litCtx, unlim, "abc=12", MatchConfig{}); !errors.Is(err, strategy.ErrInapplicable) {
		t.Fatalf("vmPat forced Literal = %v, want ErrInapplicable", err)
	}

	// Invalid UTF-8 subject must fail on unlimited fast path unless NoUTFCheck is set:
	var ce *ConfigError
	badUTF := []byte{'a', 'b', 0xff, 'n', 'e', 'e', 'd', 'l', 'e'}
	if _, _, err := litPat.FindBytes(ctx, unlim, badUTF, MatchConfig{}); !errors.As(err, &ce) || ce.Kind != ConfigErrorInvalidUTF8 {
		t.Fatalf("litPat invalid UTF-8 = %v, want ConfigErrorInvalidUTF8", err)
	}
	if _, err := vmPat.MatchesBytes(ctx, unlim, badUTF, MatchConfig{}); !errors.As(err, &ce) || ce.Kind != ConfigErrorInvalidUTF8 {
		t.Fatalf("vmPat invalid UTF-8 = %v, want ConfigErrorInvalidUTF8", err)
	}
	if m, ok, err := litPat.FindBytes(ctx, unlim, badUTF, MatchConfig{NoUTFCheck: true}); err != nil || !ok || m.Span() != NewSpan(3, 9) {
		t.Fatalf("litPat NoUTFCheck = (%+v, %v, %v), want [3,9)", m.Span(), ok, err)
	}

	// Error precedence: canceled ctx, nil Pattern, uninitialized policy, bad StartOffset, bad OffsetLimit:
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := litPat.Matches(canceledCtx, unlim, "needle", MatchConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled Matches = %v, want context.Canceled", err)
	}
	var nilPat *Pattern
	if _, err := nilPat.Matches(ctx, unlim, "needle", MatchConfig{}); !errors.As(err, &ce) || ce.Kind != ConfigErrorInvalidOption {
		t.Fatalf("nilPat Matches = %v, want ConfigErrorInvalidOption", err)
	}
	if _, err := litPat.Matches(ctx, ExecPolicy{}, "needle", MatchConfig{}); !errors.As(err, &ce) || ce.Kind != ConfigErrorInvalidPolicy {
		t.Fatalf("zero policy Matches = %v, want ConfigErrorInvalidPolicy", err)
	}
	if _, err := litPat.Matches(ctx, unlim, "needle", MatchConfig{StartOffset: 99}); !errors.As(err, &ce) || ce.Kind != ConfigErrorInvalidOffset {
		t.Fatalf("bad StartOffset = %v, want ConfigErrorInvalidOffset", err)
	}
	if _, err := litPat.Matches(ctx, unlim, "needle", MatchConfig{OffsetLimit: SomeInt(2)}); !errors.As(err, &ce) || ce.Kind != ConfigErrorInvalidOffset {
		t.Fatalf("OffsetLimit without UseOffsetLimit = %v, want ConfigErrorInvalidOffset", err)
	}

	// Parity between UnlimitedExecPolicy and DefaultExecPolicy across FindAll and All:
	allU, err := vmPat.FindAll(ctx, unlim, "abc=1 def=22 ghi=333", -1, MatchConfig{})
	if err != nil {
		t.Fatal(err)
	}
	allD, err := vmPat.FindAll(ctx, defPol, "abc=1 def=22 ghi=333", -1, MatchConfig{})
	if err != nil || len(allU) != 3 || len(allD) != 3 {
		t.Fatalf("FindAll parity: unlim=%d def=%d err=%v", len(allU), len(allD), err)
	}
	for i := range allU {
		if allU[i].Span() != allD[i].Span() {
			t.Fatalf("match %d span mismatch: %+v vs %+v", i, allU[i].Span(), allD[i].Span())
		}
	}

	// Bounded pure-literal nil-budget fast path: exact zero-limit, baseMem, UTF-8,
	// and CopyMatchedSubject memory accounting parity.
	if _, _, err := litPat.FindBytes(ctx, defPol, badUTF, MatchConfig{}); !errors.As(err, &ce) || ce.Kind != ConfigErrorInvalidUTF8 {
		t.Fatalf("litPat defPol invalid UTF-8 = %v, want ConfigErrorInvalidUTF8", err)
	}
	for _, tc := range []struct {
		name string
		lim  ExecPolicyLimits
		want LimitKind
	}{
		{"zeroWork", ExecPolicyLimits{MaxWork: BoundedLimit[uint64](0), MaxDepth: UnlimitedLimit[uint64](), MaxMemoryBytes: UnlimitedLimit[uint64]()}, LimitWork},
		{"zeroDepth", ExecPolicyLimits{MaxWork: UnlimitedLimit[uint64](), MaxDepth: BoundedLimit[uint64](0), MaxMemoryBytes: UnlimitedLimit[uint64]()}, LimitDepth},
		{"zeroMem", ExecPolicyLimits{MaxWork: UnlimitedLimit[uint64](), MaxDepth: UnlimitedLimit[uint64](), MaxMemoryBytes: BoundedLimit[uint64](0)}, LimitMemory},
		{"subBaseMem", ExecPolicyLimits{MaxWork: UnlimitedLimit[uint64](), MaxDepth: UnlimitedLimit[uint64](), MaxMemoryBytes: BoundedLimit[uint64](litPat.baseMem - 1)}, LimitMemory},
	} {
		pol, err := NewExecPolicy(tc.lim)
		if err != nil {
			t.Fatalf("NewExecPolicy(%s): %v", tc.name, err)
		}
		_, err = litPat.Matches(ctx, pol, "needle", MatchConfig{NoUTFCheck: true})
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != tc.want {
			t.Fatalf("litPat.Matches(%s) = %v, want LimitError(%v)", tc.name, err, tc.want)
		}
		// Short/empty subjects (< len(needle)) must still enforce initial zero/baseMem checks.
		_, err = litPat.Matches(ctx, pol, "zz", MatchConfig{NoUTFCheck: true})
		if !errors.As(err, &le) || le.Kind != tc.want {
			t.Fatalf("litPat.Matches(%s, short) = %v, want LimitError(%v)", tc.name, err, tc.want)
		}
	}
	// Case-exact pure literal exceeding prefilterCancelWindow (4096 B) under MaxWork=1
	// must NOT enter nil-budget runPureLiteralFast and must fail with LimitWork.
	oneStepPol, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](1),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatal(err)
	}
	var le *LimitError
	if _, err := litPat.Matches(ctx, oneStepPol, strings.Repeat("x", 8192), MatchConfig{NoUTFCheck: true}); !errors.As(err, &le) || le.Kind != LimitWork {
		t.Fatalf("litPat MaxWork=1 on 8192B = %v, want LimitWork", err)
	}
	exactBasePol, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](16),
		MaxDepth:       BoundedLimit[uint64](1),
		MaxMemoryBytes: BoundedLimit[uint64](litPat.baseMem),
	})
	if err != nil {
		t.Fatal(err)
	}
	if okM, err := litPat.Matches(ctx, exactBasePol, "xx needle yy", MatchConfig{NoUTFCheck: true, CopyMatchedSubject: true}); err != nil || !okM {
		t.Fatalf("litPat exactBasePol Matches(CopyMatchedSubject) = (%v, %v), want (true, nil)", okM, err)
	}
	if m, ok, err := litPat.Find(ctx, exactBasePol, "xx needle yy", MatchConfig{NoUTFCheck: true}); err != nil || !ok || m.Span() != NewSpan(3, 9) {
		t.Fatalf("litPat exactBasePol Find = (%+v, %v, %v), want [3,9)", m.Span(), ok, err)
	}
	if _, _, err := litPat.Find(ctx, exactBasePol, "xx needle yy", MatchConfig{NoUTFCheck: true, CopyMatchedSubject: true}); !errors.As(err, &le) || le.Kind != LimitMemory {
		t.Fatalf("litPat exactBasePol CopyMatchedSubject = %v, want LimitMemory", err)
	}
}

func TestUTF8ASCIIByteLoweringAndInlineRepeatLoops(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	defPol := DefaultExecPolicy()
	unlimPol := UnlimitedExecPolicy()

	// Single ASCII astChar (< 0x80, exact and caseless, surrounded by non-literal
	// atoms so emitConcat emits a single-character instruction rather than opLiteral)
	// lowers directly to opByte and must match valid ASCII bytes, honor custom ASCII
	// case tables, reject all bytes >= 0x80 under NoUTFCheck, respect MatchInvalidUTF
	// fragment barriers, and report PartialSoft at EOF.
	spec := DefaultTableSpec()
	spec.Upper['a'] = 'B'
	spec.Lower['B'] = 'a'
	spec.Upper['b'] = 'A'
	spec.Lower['A'] = 'b'
	customTbl, err := NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables: %v", err)
	}

	exactPat, err := Compile(ctx, cpol, `^([0-9]{2})-([0-9]{2})$`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(exactPat): %v", err)
	}
	if gotChar, gotByte := countProgOp(exactPat, opChar), countProgOp(exactPat, opByte); gotChar != 0 || gotByte != 1 {
		t.Fatalf("exactPat ops: opChar=%d opByte=%d, want 0 and 1", gotChar, gotByte)
	}
	casePat, err := Compile(ctx, cpol, `^(\d{2})a(\w{2,4})!(\S+)$`, CompileConfig{
		UTF:      true,
		Caseless: true,
		Tables:   customTbl,
	})
	if err != nil {
		t.Fatalf("Compile(casePat): %v", err)
	}
	nonASCIICharPat, err := Compile(ctx, cpol, `^(\d+)ω(\D+)$`, CompileConfig{
		UTF:      true,
		Caseless: true,
	})
	if err != nil {
		t.Fatalf("Compile(nonASCIICharPat): %v", err)
	}
	byteNegPropPat, err := Compile(ctx, cpol, `^(\d{2})z(\D{2,3})$`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(byteNegPropPat): %v", err)
	}

	for _, pol := range []ExecPolicy{defPol, unlimPol} {
		for _, subj := range []string{"12-34"} {
			if okS, err := exactPat.Matches(ctx, pol, subj, MatchConfig{NoUTFCheck: true}); err != nil || !okS {
				t.Fatalf("exactPat.Matches(%q) = (%v, %v), want true", subj, okS, err)
			}
			if okB, err := exactPat.MatchesBytes(ctx, pol, []byte(subj), MatchConfig{NoUTFCheck: true}); err != nil || !okB {
				t.Fatalf("exactPat.MatchesBytes(%q) = (%v, %v), want true", subj, okB, err)
			}
		}
		for _, bad := range []string{"12+34", "12\xad34", "1\x80-34"} {
			if okS, err := exactPat.Matches(ctx, pol, bad, MatchConfig{NoUTFCheck: true}); err != nil || okS {
				t.Fatalf("exactPat.Matches(%x) = (%v, %v), want false", bad, okS, err)
			}
			if okB, err := exactPat.MatchesBytes(ctx, pol, []byte(bad), MatchConfig{NoUTFCheck: true}); err != nil || okB {
				t.Fatalf("exactPat.MatchesBytes(%x) = (%v, %v), want false", bad, okB, err)
			}
		}

		// Custom table maps 'a' <-> 'B' (not 'A').
		for _, hit := range []string{"12aXY!z", "12Bxy_9!#"} {
			if mS, okS, err := casePat.Find(ctx, pol, hit, MatchConfig{NoUTFCheck: true}); err != nil || !okS || mS.Span() != NewSpan(0, len(hit)) {
				t.Fatalf("casePat.Find(%q) = (%v, %v, %v)", hit, mS.Span(), okS, err)
			}
			if mB, okB, err := casePat.FindBytes(ctx, pol, []byte(hit), MatchConfig{NoUTFCheck: true}); err != nil || !okB || mB.Span() != NewSpan(0, len(hit)) {
				t.Fatalf("casePat.FindBytes(%q) = (%v, %v, %v)", hit, mB.Span(), okB, err)
			}
		}
		for _, miss := range []string{"12AXY!z", "12\xc2XY!z", "12\xffXY!z", "12aX!z", "12aXY! "} {
			if okS, err := casePat.Matches(ctx, pol, miss, MatchConfig{NoUTFCheck: true}); err != nil || okS {
				t.Fatalf("casePat.Matches(%x) = (%v, %v), want false", miss, okS, err)
			}
			if okB, err := casePat.MatchesBytes(ctx, pol, []byte(miss), MatchConfig{NoUTFCheck: true}); err != nil || okB {
				t.Fatalf("casePat.MatchesBytes(%x) = (%v, %v), want false", miss, okB, err)
			}
		}

		// Non-ASCII caseless opChar ('ω' <-> 'Ω').
		for _, hit := range []string{"99ωabc", "99Ωxyz"} {
			if okS, err := nonASCIICharPat.Matches(ctx, pol, hit, MatchConfig{NoUTFCheck: true}); err != nil || !okS {
				t.Fatalf("nonASCIICharPat.Matches(%q) = (%v, %v), want true", hit, okS, err)
			}
			if okB, err := nonASCIICharPat.MatchesBytes(ctx, pol, []byte(hit), MatchConfig{NoUTFCheck: true}); err != nil || !okB {
				t.Fatalf("nonASCIICharPat.MatchesBytes(%q) = (%v, %v), want true", hit, okB, err)
			}
		}
		if okS, err := nonASCIICharPat.Matches(ctx, pol, "99ωabc1", MatchConfig{NoUTFCheck: true}); err != nil || okS {
			t.Fatalf("nonASCIICharPat.Matches(digit in \\D+) = (%v, %v), want false", okS, err)
		}
		if okB, err := nonASCIICharPat.MatchesBytes(ctx, pol, []byte("99ωabc1"), MatchConfig{NoUTFCheck: true}); err != nil || okB {
			t.Fatalf("nonASCIICharPat.MatchesBytes(digit in \\D+) = (%v, %v), want false", okB, err)
		}

		// Non-UTF inline opRepeatProp covering both !neg (\d{2}) and neg (\D{2,3}) loops on string and []byte.
		if okS, err := byteNegPropPat.Matches(ctx, pol, "42z_!", MatchConfig{}); err != nil || !okS {
			t.Fatalf("byteNegPropPat.Matches(hit) = (%v, %v), want true", okS, err)
		}
		if okB, err := byteNegPropPat.MatchesBytes(ctx, pol, []byte("42z_!"), MatchConfig{}); err != nil || !okB {
			t.Fatalf("byteNegPropPat.MatchesBytes(hit) = (%v, %v), want true", okB, err)
		}
		for _, miss := range []string{"42z_9", "42z____"} {
			if okS, err := byteNegPropPat.Matches(ctx, pol, miss, MatchConfig{}); err != nil || okS {
				t.Fatalf("byteNegPropPat.Matches(%q) = (%v, %v), want false", miss, okS, err)
			}
			if okB, err := byteNegPropPat.MatchesBytes(ctx, pol, []byte(miss), MatchConfig{}); err != nil || okB {
				t.Fatalf("byteNegPropPat.MatchesBytes(%q) = (%v, %v), want false", miss, okB, err)
			}
		}
	}

	// Latin-1 (< 0x100, >= 0x80) astChar must stay on opChar (2-byte UTF-8),
	// greedy repeat backtrack must step back full UTF-8 code points across both
	// multi-byte (>= 0x80) and ASCII (< 0x80) trailing bytes, and bounded
	// possessive opRepeatClass must stop at pos + maxSteps.
	latin1Pat, err := Compile(ctx, cpol, `^(\d)é(\d)$`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(latin1Pat): %v", err)
	}
	if gotChar, gotByte := countProgOp(latin1Pat, opChar), countProgOp(latin1Pat, opByte); gotChar != 1 || gotByte != 0 {
		t.Fatalf("latin1Pat ops: opChar=%d opByte=%d, want 1 and 0", gotChar, gotByte)
	}
	if ok, err := latin1Pat.Matches(ctx, defPol, "1é2", MatchConfig{}); err != nil || !ok {
		t.Fatalf("latin1Pat.Matches(\"1é2\") = (%v, %v), want true", ok, err)
	}
	if ok, err := latin1Pat.MatchesBytes(ctx, defPol, []byte{0x31, 0xE9, 0x32}, MatchConfig{NoUTFCheck: true}); err != nil || ok {
		t.Fatalf("latin1Pat.MatchesBytes(raw 0xE9) = (%v, %v), want false", ok, err)
	}
	btUTFPat, err := Compile(ctx, cpol, `^(.+).$`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(btUTFPat): %v", err)
	}
	for _, tc := range []struct {
		subj    string
		wantEnd int
	}{
		{"αω", len("α")},
		{"αz", len("α")},
	} {
		for _, isBytes := range []bool{false, true} {
			var m Match
			var ok bool
			if isBytes {
				m, ok, err = btUTFPat.FindBytes(ctx, defPol, []byte(tc.subj), MatchConfig{})
			} else {
				m, ok, err = btUTFPat.Find(ctx, defPol, tc.subj, MatchConfig{})
			}
			if err != nil || !ok {
				t.Fatalf("btUTFPat.Find(%q, bytes=%v) = (%v, %v, %v)", tc.subj, isBytes, m.Span(), ok, err)
			}
			if g1, ok1 := m.Group(1); !ok1 || g1 != NewSpan(0, tc.wantEnd) {
				t.Fatalf("btUTFPat(%q, bytes=%v) Group(1) = (%v, %v), want [0,%d)", tc.subj, isBytes, g1, ok1, tc.wantEnd)
			}
		}
	}
	boundedClassPat, err := Compile(ctx, cpol, `^([0-9]{2}+)([0-9]{2})$`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(boundedClassPat): %v", err)
	}
	for _, isBytes := range []bool{false, true} {
		var m Match
		var ok bool
		if isBytes {
			m, ok, err = boundedClassPat.FindBytes(ctx, defPol, []byte("1234"), MatchConfig{NoUTFCheck: true})
		} else {
			m, ok, err = boundedClassPat.Find(ctx, defPol, "1234", MatchConfig{NoUTFCheck: true})
		}
		g1, ok1 := m.Group(1)
		g2, ok2 := m.Group(2)
		if err != nil || !ok || !ok1 || !ok2 || g1 != NewSpan(0, 2) || g2 != NewSpan(2, 4) {
			t.Fatalf("boundedClassPat(bytes=%v) = (ok=%v, g1=%v, g2=%v, err=%v)", isBytes, ok, g1, g2, err)
		}
	}

	// PartialSoft at EOF right on ASCII opByte '-'.
	pm, err := exactPat.FindPartial(ctx, defPol, "12", PartialMatchConfig{Mode: PartialSoft})
	pSpan, pOK := pm.PartialSpan()
	if err != nil || pm.Outcome() != PartialOutcomePartial || !pOK || pSpan != NewSpan(0, 2) {
		t.Fatalf("exactPat.FindPartial(\"12\") = (%v, %v, %v, %v), want Partial [0,2)", pm.Outcome(), pSpan, pOK, err)
	}

	// AnchoredByteDFA over UTF-mode ASCII opByte (exact and custom-table caseless).
	if dfaExact, ok := exactPat.CompileAnchoredByteDFA(256); !ok || !dfaExact.MatchesString("12-34") || dfaExact.MatchesString("12+34") {
		t.Fatalf("exactPat.CompileAnchoredByteDFA parity failed (ok=%v)", ok)
	}
	if dfaCase, ok := casePat.CompileAnchoredByteDFA(256); !ok || !dfaCase.MatchesString("12Bxy!z") || dfaCase.MatchesString("12Axy!z") || dfaCase.Matches([]byte("12\xc2\x80xy!z")) {
		t.Fatalf("casePat.CompileAnchoredByteDFA parity failed (ok=%v)", ok)
	}

	// Multi-partner caseless ASCII ('k' <-> U+212A Kelvin, Turkish 'i' <-> U+0130)
	// stays on astUCPProp/PTClist rather than opByte.
	kelvinPat, err := Compile(ctx, cpol, `^(\d)k(\d)$`, CompileConfig{UTF: true, Caseless: true})
	if err != nil {
		t.Fatalf("Compile(kelvinPat): %v", err)
	}
	if ok, err := kelvinPat.Matches(ctx, defPol, "1\u212a2", MatchConfig{}); err != nil || !ok {
		t.Fatalf("kelvinPat.Matches(\"1\\u212a2\") = (%v, %v), want true", ok, err)
	}
	turkPat, err := Compile(ctx, cpol, `^(\d)i(\d)$`, CompileConfig{UTF: true, Caseless: true, TurkishCasing: true})
	if err != nil {
		t.Fatalf("Compile(turkPat): %v", err)
	}
	if ok, err := turkPat.Matches(ctx, defPol, "1\u01302", MatchConfig{}); err != nil || !ok {
		t.Fatalf("turkPat.Matches(\"1\\u01302\") = (%v, %v), want true", ok, err)
	}
	if ok, err := turkPat.Matches(ctx, defPol, "1I2", MatchConfig{}); err != nil || ok {
		t.Fatalf("turkPat.Matches(\"1I2\") = (%v, %v), want false", ok, err)
	}

	// MatchInvalidUTF fragment boundary truncating a 2-byte lead byte before valid fragment.
	fragPat, err := Compile(ctx, cpol, `(\d+)ω`, CompileConfig{MatchInvalidUTF: true})
	if err != nil {
		t.Fatalf("Compile(fragPat): %v", err)
	}
	fragSubj := []byte("12\xcf\xff34ω")
	if m, ok, err := fragPat.FindBytes(ctx, defPol, fragSubj, MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(4, len(fragSubj)) {
		t.Fatalf("fragPat.FindBytes = (%v, %v, %v), want [4,%d)", m.Span(), ok, err, len(fragSubj))
	}
}
