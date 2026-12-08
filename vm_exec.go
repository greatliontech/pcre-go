package pcre

import (
	"bytes"
	"context"
	"slices"
	"strings"
	"sync"

	"github.com/greatliontech/pcre-go/internal/strategy"
	"github.com/greatliontech/pcre-go/internal/ucp"
)

// Undo log entries for backtracking restoration.
type capUndoKind uint8

const (
	capUndoSpan capUndoKind = iota
	capUndoStart
	capUndoSOM
	capUndoMark
)

type capUndo struct {
	val1       int
	val2       int
	slot       uint16
	oldCapLast uint16
	oldCapTop  uint16
	kind       capUndoKind
}

type loopUndo struct {
	slot       uint16
	oldCount   uint32
	oldLastPos int
}

type scriptRunUndo struct {
	oldStart     int
	oldEnd       int
	oldTrueEnd   int
	oldMatchOpts matchOption
	oldExitPC    uint32
	slot         uint16
	isNADepth    bool
}

type btFrameKind uint8

const (
	btFrameBranch btFrameKind = iota
	btFrameRepeat
	btFrameAlt
	btFrameThen
	btFrameMark
	btFramePrune
	btFrameSkip
	btFrameCommit
	btFrameRecurseEnter
	btFrameRecurseExit
	btFrameAssertNAEnter
	btFrameAtomProbe
)

type recurseFrame struct {
	returnPC         uint32
	scsSpecIdx       uint32
	entryPos         int
	lastUsedPos      int
	enterCapUndoIdx  int
	enterLoopUndoIdx int
	enterSRUndoIdx   int
	groupNum         uint16
	callerCapLast    uint16
	callerCapTop     uint16
}

type btFrame struct {
	pos         int
	capUndoIdx  int
	loopUndoIdx int
	srUndoIdx   int
	repMinPos   int
	pc          uint32
	repStep     uint32
	markIdx     int32
	altID       uint16
	kind        btFrameKind
}

type vmScratch struct {
	vm              vmExec
	calloutState    *calloutFrameState
	subCalloutState *substituteCalloutFrameState
	frames          []btFrame
	capLog          []capUndo
	loopLog         []loopUndo
	srLog           []scriptRunUndo
	recurseStack    []recurseFrame
	savedRecurse    []recurseFrame
	captures        []Span
	groupStarts     []int
	loopCounts      []uint32
	loopLastPos     []int
	scriptRuns      []int
	fixedSlackBytes uint64
	startMatch      int
	currentMark     int32
	captureLast     uint16
	captureTop      uint16
	naAssertDepth   int
	naAssertExitPC  uint32
}

var scratchPool = sync.Pool{
	New: func() any {
		return &vmScratch{}
	},
}

const (
	bytesPerSpan           = 2 * wordBytes
	bytesPerMatchExtras    = 7 * wordBytes
	bytesPerMatchStruct    = 23 * wordBytes
	bytesPerDFAMatchResult = 19 * wordBytes
	bytesPerCapUndo        = 2*wordBytes + 8
	bytesPerLoopUndo       = wordBytes + 8
	bytesPerSRUndo         = 4*wordBytes + 8
	bytesPerRecurseFrame   = 5*wordBytes + 16
	bytesPerBTFrame        = 5*wordBytes + 16

	maxPooledScratchBytes = 1 << 20
)

func (sc *vmScratch) dynamicCapBytes() uint64 {
	return uint64(cap(sc.frames))*bytesPerBTFrame +
		uint64(cap(sc.capLog))*bytesPerCapUndo +
		uint64(cap(sc.loopLog))*bytesPerLoopUndo +
		uint64(cap(sc.srLog))*bytesPerSRUndo +
		uint64(cap(sc.recurseStack))*bytesPerRecurseFrame +
		uint64(cap(sc.savedRecurse))*bytesPerRecurseFrame
}

func (sc *vmScratch) resetDynamicSlices() {
	sc.frames = sc.frames[:0]
	sc.capLog = sc.capLog[:0]
	sc.loopLog = sc.loopLog[:0]
	sc.srLog = sc.srLog[:0]
	sc.recurseStack = sc.recurseStack[:0]
	sc.savedRecurse = sc.savedRecurse[:0]
}

func (sc *vmScratch) dropDynamicSlices() {
	sc.frames = nil
	sc.capLog = nil
	sc.loopLog = nil
	sc.srLog = nil
	sc.recurseStack = nil
	sc.savedRecurse = nil
}

func (sc *vmScratch) dynamicLiveBytes() uint64 {
	if sc == nil {
		return 0
	}
	return sc.fixedSlackBytes + sc.dynamicCapBytes()
}

// trimFixedSlice compacts only when the complete destination fits beside its
// source. Skipped slack remains charged and can be retried after other arrays
// have released storage.
func trimFixedSlice[T any](b *execBudget, sp *[]T, fixedSlackBytes *uint64, elemBytes uint64, emptyOnly bool) bool {
	s := *sp
	if cap(s) <= len(s) || (emptyOnly && len(s) != 0) {
		return false
	}
	newBytes := mulUint64Sat(uint64(len(s)), elemBytes)
	if len(s) != 0 && !b.canAllocate(newBytes) {
		return false
	}
	slack := uint64(cap(s)-len(s)) * elemBytes
	if len(s) == 0 {
		*sp = nil
	} else {
		relocateScratchSlice(b, sp, s, len(s), newBytes)
	}
	if slack >= *fixedSlackBytes {
		*fixedSlackBytes = 0
	} else {
		*fixedSlackBytes -= slack
	}
	return true
}

func (sc *vmScratch) trimFixedStorage(b *execBudget, emptyOnly bool) bool {
	progress := trimFixedSlice(b, &sc.captures, &sc.fixedSlackBytes, bytesPerSpan, emptyOnly)
	progress = trimFixedSlice(b, &sc.groupStarts, &sc.fixedSlackBytes, wordBytes, emptyOnly) || progress
	progress = trimFixedSlice(b, &sc.loopCounts, &sc.fixedSlackBytes, 4, emptyOnly) || progress
	progress = trimFixedSlice(b, &sc.loopLastPos, &sc.fixedSlackBytes, wordBytes, emptyOnly) || progress
	progress = trimFixedSlice(b, &sc.scriptRuns, &sc.fixedSlackBytes, wordBytes, emptyOnly) || progress
	return progress
}

func (sc *vmScratch) reclaimIdleDynamic(b *execBudget) {
	if sc == nil {
		return
	}
	if len(sc.frames) == 0 && cap(sc.frames) > 0 {
		sc.frames = nil
	}
	if len(sc.capLog) == 0 && cap(sc.capLog) > 0 {
		sc.capLog = nil
	}
	if len(sc.loopLog) == 0 && cap(sc.loopLog) > 0 {
		sc.loopLog = nil
	}
	if len(sc.srLog) == 0 && cap(sc.srLog) > 0 {
		sc.srLog = nil
	}
	if len(sc.savedRecurse) == 0 && cap(sc.savedRecurse) > 0 {
		sc.savedRecurse = nil
	}
	// Retain recurseStack capacity while frames or savedRecurse entries remain
	// live so btFrameRecurseExit unwinds can restore subroutine frames without
	// exceeding maxMem.
	if len(sc.recurseStack) == 0 && len(sc.frames) == 0 && len(sc.savedRecurse) == 0 && cap(sc.recurseStack) > 0 {
		sc.recurseStack = nil
	}
	if sc.fixedSlackBytes > 0 {
		sc.trimFixedStorage(b, true)
	}
	// Each successful compaction reduces live memory, potentially admitting an
	// earlier skipped array. At most five arrays can make progress. Zero-length
	// arrays release their slack without needing destination storage.
	for sc.fixedSlackBytes > 0 {
		if !sc.trimFixedStorage(b, false) {
			break
		}
	}
}

func (sc *vmScratch) capacityBytes() uint64 {
	if sc == nil {
		return 0
	}
	return sc.dynamicCapBytes() +
		uint64(cap(sc.captures))*bytesPerSpan +
		uint64(cap(sc.groupStarts))*wordBytes +
		uint64(cap(sc.loopCounts))*4 +
		uint64(cap(sc.loopLastPos))*wordBytes +
		uint64(cap(sc.scriptRuns))*wordBytes
}

func boundDynamicPoolSlice[T any](s []T, maxElems uint64, limited bool) []T {
	if !limited {
		return s[:0]
	}
	if uint64(cap(s)) <= maxElems {
		return s[:0]
	}
	return nil
}

func prepFixedPoolSlice[T any](s []T, want int, elemBytes uint64, rem, slack *uint64) []T {
	if cap(s) < want {
		return make([]T, want)
	}
	extraBytes := mulUint64Sat(uint64(cap(s)-want), elemBytes)
	if extraBytes > *rem/8 {
		if want == 0 {
			return nil
		}
		return make([]T, want)
	}
	*rem -= extraBytes
	*slack = addUint64Sat(*slack, extraBytes)
	return s[:want]
}

func (sc *vmScratch) initUnlimitedSlices(numGroups, numLoops, numScriptRuns int) {
	if cap(sc.captures) >= numGroups {
		sc.captures = sc.captures[:numGroups]
	} else {
		sc.captures = make([]Span, numGroups)
	}
	if cap(sc.groupStarts) >= numGroups {
		sc.groupStarts = sc.groupStarts[:numGroups]
	} else {
		sc.groupStarts = make([]int, numGroups)
	}
	if numLoops == 0 {
		sc.loopCounts = sc.loopCounts[:0]
		sc.loopLastPos = sc.loopLastPos[:0]
	} else {
		if cap(sc.loopCounts) >= numLoops {
			sc.loopCounts = sc.loopCounts[:numLoops]
		} else {
			sc.loopCounts = make([]uint32, numLoops)
		}
		if cap(sc.loopLastPos) >= numLoops {
			sc.loopLastPos = sc.loopLastPos[:numLoops]
		} else {
			sc.loopLastPos = make([]int, numLoops)
		}
	}
	if numScriptRuns == 0 {
		sc.scriptRuns = sc.scriptRuns[:0]
	} else if cap(sc.scriptRuns) >= numScriptRuns {
		sc.scriptRuns = sc.scriptRuns[:numScriptRuns]
	} else {
		sc.scriptRuns = make([]int, numScriptRuns)
	}
	sc.capLog = sc.capLog[:0]
	sc.loopLog = sc.loopLog[:0]
	sc.srLog = sc.srLog[:0]
	sc.recurseStack = sc.recurseStack[:0]
	sc.savedRecurse = sc.savedRecurse[:0]
}

func acquireScratch(numGroups, numLoops, numScriptRuns int, eff effectiveExecLimits, baseMem uint64) *vmScratch {
	sc := scratchPool.Get().(*vmScratch)
	sc.fixedSlackBytes = 0
	sc.frames = boundDynamicPoolSlice(sc.frames, eff.maxDepth, eff.depthLimited)

	if !eff.memLimited {
		sc.initUnlimitedSlices(numGroups, numLoops, numScriptRuns)
		return sc
	}

	var rem uint64
	if eff.maxMem > baseMem {
		rem = eff.maxMem - baseMem
	}

	sc.captures = prepFixedPoolSlice(sc.captures, numGroups, bytesPerSpan, &rem, &sc.fixedSlackBytes)
	sc.groupStarts = prepFixedPoolSlice(sc.groupStarts, numGroups, wordBytes, &rem, &sc.fixedSlackBytes)
	sc.loopCounts = prepFixedPoolSlice(sc.loopCounts, numLoops, 4, &rem, &sc.fixedSlackBytes)
	sc.loopLastPos = prepFixedPoolSlice(sc.loopLastPos, numLoops, wordBytes, &rem, &sc.fixedSlackBytes)
	sc.scriptRuns = prepFixedPoolSlice(sc.scriptRuns, numScriptRuns, wordBytes, &rem, &sc.fixedSlackBytes)

	subRem := func(used uint64) {
		if used >= rem {
			rem = 0
		} else {
			rem -= used
		}
	}
	sc.frames = boundDynamicPoolSlice(sc.frames, (rem/8)/bytesPerBTFrame, true)
	subRem(uint64(cap(sc.frames)) * bytesPerBTFrame)
	sc.capLog = boundDynamicPoolSlice(sc.capLog, (rem/8)/bytesPerCapUndo, true)
	subRem(uint64(cap(sc.capLog)) * bytesPerCapUndo)
	sc.loopLog = boundDynamicPoolSlice(sc.loopLog, (rem/8)/bytesPerLoopUndo, true)
	subRem(uint64(cap(sc.loopLog)) * bytesPerLoopUndo)
	sc.srLog = boundDynamicPoolSlice(sc.srLog, (rem/8)/bytesPerSRUndo, true)
	subRem(uint64(cap(sc.srLog)) * bytesPerSRUndo)
	sc.recurseStack = boundDynamicPoolSlice(sc.recurseStack, (rem/8)/bytesPerRecurseFrame, true)
	subRem(uint64(cap(sc.recurseStack)) * bytesPerRecurseFrame)
	sc.savedRecurse = boundDynamicPoolSlice(sc.savedRecurse, (rem/8)/bytesPerRecurseFrame, true)

	return sc
}

func scrubScratchForPool(sc *vmScratch) {
	cs := sc.calloutState
	if cs != nil && sc.vm.calloutHandler != nil {
		*cs = calloutFrameState{gen: cs.gen}
	}
	scs := sc.subCalloutState
	if scs != nil {
		*scs = substituteCalloutFrameState{gen: scs.gen}
	}
	sc.fixedSlackBytes = 0
	if sc.capacityBytes() > maxPooledScratchBytes {
		*sc = vmScratch{calloutState: cs, subCalloutState: scs}
		return
	}
	// Clear only pointer-bearing fields on sc.vm so GC does not retain caller
	// buffers, patterns, contexts, or callbacks while pooled; scalar run state
	// is reset by acquireVMExec on next acquisition.
	sc.vm.ctx = nil
	sc.vm.pat = nil
	sc.vm.subj = subjectView{}
	sc.vm.budget.ctx = nil
	sc.vm.budget.sc = nil
	sc.vm.sc = nil
	sc.vm.calloutHandler = nil
	sc.vm.calloutState = nil
	sc.resetDynamicSlices()
}

func releaseScratch(sc *vmScratch) {
	if sc == nil {
		return
	}
	scrubScratchForPool(sc)
	scratchPool.Put(sc)
}

// vmRunState groups all per-invocation zero-initialized scalar state on vmExec
// so acquireVMExec resets every mutable field in one compact write without
// zeroing the entire vmExec twice across release/acquire.
type vmRunState struct {
	trueSubjEnd        int
	assertDepth        int
	negAssertBaseIdx   int
	lastUsedPos        int
	skipToPos          int
	attemptStartPos    int
	earliestUsedPos    int
	abortAttempt       bool
	abortRecurse       bool
	committed          bool
	calloutBacktracked bool
	calloutStartMatch  bool
	partialMode        PartialMode
	hitEnd             bool
	hardPartialMatched bool
}

type vmExec struct {
	ctx            context.Context
	pat            *Pattern
	subj           subjectView
	matchOpts      matchOption
	startOff       int
	checkSubjOff   int
	offsetLim      int
	hasOffLim      bool
	budget         execBudget
	sc             *vmScratch
	calloutHandler CalloutHandler
	calloutState   *calloutFrameState
	activeMark     int32
	forced         strategy.Mode
	// Monotonic rollback-checkpoint epoch and per-epoch coalescing bitmasks.
	// Advancing undoEpoch via nextUndoEpoch on each acquisition invalidates
	// prior per-slot epochs without zeroing all 10 fields on every match call.
	undoEpoch        uint64
	capSpanEpoch     uint64
	capSpanMask      uint64
	capStartEpoch    uint64
	capStartMask     uint64
	loopEpoch        uint64
	loopMask         uint64
	srEpoch          uint64
	srMask           uint64
	somUndoEpoch     uint64
	markUndoEpoch    uint64
	dirtyCaptures    int
	dirtyGroupStarts int
	dirtyLoops       int
	dirtySR          int
	vmRunState
}

func (vm *vmExec) workErrMsg() string {
	if vm.budget.phase == PhaseSubstitute {
		return "substitute work step limit exceeded"
	}
	return "match work step limit exceeded"
}

func (vm *vmExec) checkLimitsAndCancel(steps uint64) error {
	if vm.budget.unlimited {
		return nil
	}
	return vm.checkLimitsSlow(steps)
}

//go:noinline
func (vm *vmExec) checkLimitsSlow(steps uint64) error {
	return vm.budget.stepSlow(steps, vm.workErrMsg())
}

func (vm *vmExec) canFastBudgetSpan(start, subjLen int, maxSteps uint32) bool {
	if vm.budget.ctx != nil {
		return false
	}
	rem := subjLen - start
	if rem < 0 {
		rem = 0
	}
	if rem > 0x7FFFFFFF {
		return false
	}
	if !vm.budget.eff.workLimited {
		return true
	}
	if vm.budget.workUsed > vm.budget.eff.maxWork {
		return false
	}
	maxCharges := uint64(rem) + 1
	if maxSteps != unboundedRepeat && uint64(maxSteps) < maxCharges {
		maxCharges = uint64(maxSteps)
	}
	return maxCharges <= vm.budget.eff.maxWork-vm.budget.workUsed
}

func (vm *vmExec) chargeFastBudgetSpan(count, maxSteps uint32) {
	steps := uint64(count) + 1
	if maxSteps != unboundedRepeat && count == maxSteps {
		steps = uint64(count)
	}
	vm.budget.workUsed += steps
}

func (vm *vmExec) chargeFastBudgetSpanBytes(matchedBytes int, maxSteps uint32) {
	steps := uint64(matchedBytes) + 1
	if maxSteps != unboundedRepeat && uint64(matchedBytes) == uint64(maxSteps) {
		steps = uint64(matchedBytes)
	}
	vm.budget.workUsed += steps
}

//go:noinline
func (vm *vmExec) resetUndoEpochs() {
	vm.undoEpoch = 1
	vm.capSpanEpoch = 0
	vm.capStartEpoch = 0
	vm.loopEpoch = 0
	vm.srEpoch = 0
	vm.somUndoEpoch = 0
	vm.markUndoEpoch = 0
}

func (vm *vmExec) nextUndoEpoch() {
	vm.undoEpoch++
	if vm.undoEpoch == 0 {
		vm.resetUndoEpochs()
	}
}

func (vm *vmExec) hasUndoCheckpoint() bool {
	return len(vm.sc.frames) > 0 || vm.assertDepth > 0 || len(vm.sc.recurseStack) > 0
}

// acquireScratch and growScratchSlice keep cap(sc.frames) <= eff.maxDepth
// whenever depthLimited is true, so n < cap(sc.frames) guarantees depth headroom.
func (vm *vmExec) allocFrame() (*btFrame, error) {
	sc := vm.sc
	n := len(sc.frames)
	if n < cap(sc.frames) {
		sc.frames = sc.frames[:n+1]
		vm.nextUndoEpoch()
		return &sc.frames[n], nil
	}
	return vm.allocFrameSlow()
}

//go:noinline
func (vm *vmExec) allocFrameSlow() (*btFrame, error) {
	if err := growScratchSlice(
		&vm.budget,
		&vm.sc.frames,
		1,
		bytesPerBTFrame,
		vm.budget.eff.maxDepth,
		vm.budget.eff.depthLimited,
		"execution memory limit exceeded",
	); err != nil {
		return nil, err
	}
	sc := vm.sc
	n := len(sc.frames)
	sc.frames = sc.frames[:n+1]
	vm.nextUndoEpoch()
	return &sc.frames[n], nil
}

func (vm *vmExec) pushFrame(f btFrame) error {
	dst, err := vm.allocFrame()
	if err != nil {
		return err
	}
	*dst = f
	return nil
}

func (vm *vmExec) pushBranchFrame(pc uint32, pos int, kind btFrameKind) error {
	dst, err := vm.allocFrame()
	if err != nil {
		return err
	}
	sc := vm.sc
	dst.pc = pc
	dst.pos = pos
	dst.capUndoIdx = len(sc.capLog)
	dst.loopUndoIdx = len(sc.loopLog)
	dst.srUndoIdx = len(sc.srLog)
	dst.kind = kind
	return nil
}

func (vm *vmExec) pushRepeatFrame(pc uint32, pos, repMinPos int, repStep uint32) error {
	dst, err := vm.allocFrame()
	if err != nil {
		return err
	}
	sc := vm.sc
	dst.pc = pc
	dst.pos = pos
	dst.capUndoIdx = len(sc.capLog)
	dst.loopUndoIdx = len(sc.loopLog)
	dst.srUndoIdx = len(sc.srLog)
	dst.repMinPos = repMinPos
	dst.repStep = repStep
	dst.kind = btFrameRepeat
	return nil
}

func appendScratchEntry[T any](b *execBudget, sp *[]T, elemBytes uint64, u T) error {
	s := *sp
	if n := len(s); n < cap(s) {
		s = s[:n+1]
		s[n] = u
		*sp = s
		return nil
	}
	if err := growScratchSlice(b, sp, 1, elemBytes, 0, false, "execution memory limit exceeded"); err != nil {
		return err
	}
	*sp = append(*sp, u)
	return nil
}

func isCoalescedSlot(slot uint16, slotEpoch, undoEpoch, slotMask uint64) bool {
	return slot < 64 && slotEpoch == undoEpoch && (slotMask&(uint64(1)<<slot)) != 0
}

func markCoalescedSlot(slot uint16, slotEpoch *uint64, undoEpoch uint64, slotMask *uint64) {
	if slot < 64 {
		bit := uint64(1) << slot
		if *slotEpoch == undoEpoch {
			*slotMask |= bit
		} else {
			*slotEpoch = undoEpoch
			*slotMask = bit
		}
	}
}

func (vm *vmExec) appendCapUndoRaw(u capUndo) error {
	return appendScratchEntry(&vm.budget, &vm.sc.capLog, bytesPerCapUndo, u)
}

func (vm *vmExec) pushCapUndoStart(slot uint16, oldStart int) error {
	if !vm.hasUndoCheckpoint() || isCoalescedSlot(slot, vm.capStartEpoch, vm.undoEpoch, vm.capStartMask) {
		return nil
	}
	if err := vm.appendCapUndoRaw(capUndo{
		val1: oldStart,
		slot: slot,
		kind: capUndoStart,
	}); err != nil {
		return err
	}
	markCoalescedSlot(slot, &vm.capStartEpoch, vm.undoEpoch, &vm.capStartMask)
	return nil
}

func (vm *vmExec) pushCapUndoSpan(slot uint16, oldSpan Span, oldCapLast, oldCapTop uint16) error {
	if !vm.hasUndoCheckpoint() || isCoalescedSlot(slot, vm.capSpanEpoch, vm.undoEpoch, vm.capSpanMask) {
		return nil
	}
	if err := vm.appendCapUndoRaw(capUndo{
		val1:       oldSpan.Start,
		val2:       oldSpan.End,
		slot:       slot,
		oldCapLast: oldCapLast,
		oldCapTop:  oldCapTop,
		kind:       capUndoSpan,
	}); err != nil {
		return err
	}
	markCoalescedSlot(slot, &vm.capSpanEpoch, vm.undoEpoch, &vm.capSpanMask)
	return nil
}

func (vm *vmExec) pushCapUndoSOM(oldStart int) error {
	if !vm.hasUndoCheckpoint() || vm.somUndoEpoch == vm.undoEpoch {
		return nil
	}
	if err := vm.appendCapUndoRaw(capUndo{
		val1: oldStart,
		kind: capUndoSOM,
	}); err != nil {
		return err
	}
	vm.somUndoEpoch = vm.undoEpoch
	return nil
}

func (vm *vmExec) appendLoopUndoRaw(u loopUndo) error {
	return appendScratchEntry(&vm.budget, &vm.sc.loopLog, bytesPerLoopUndo, u)
}

func (vm *vmExec) pushLoopUndo(slot uint16, oldCount uint32, oldLastPos int) error {
	if !vm.hasUndoCheckpoint() || isCoalescedSlot(slot, vm.loopEpoch, vm.undoEpoch, vm.loopMask) {
		return nil
	}
	if err := vm.appendLoopUndoRaw(loopUndo{
		slot:       slot,
		oldCount:   oldCount,
		oldLastPos: oldLastPos,
	}); err != nil {
		return err
	}
	markCoalescedSlot(slot, &vm.loopEpoch, vm.undoEpoch, &vm.loopMask)
	return nil
}

// appendSRUndoRaw records script-run or non-atomic assertion stack entries
// unconditionally without elision or coalescing (required for isNADepth stack
// entries scanned by opAssertExitNA/opAssertExitSCS and for reverse undos).
func (vm *vmExec) appendSRUndoRaw(items ...scriptRunUndo) error {
	if err := growScratchSlice(&vm.budget, &vm.sc.srLog, len(items), bytesPerSRUndo, 0, false, "execution memory limit exceeded"); err != nil {
		return err
	}
	vm.sc.srLog = append(vm.sc.srLog, items...)
	return nil
}

func (vm *vmExec) pushSRUndoSlot(slot uint16, oldStart int) error {
	if !vm.hasUndoCheckpoint() || isCoalescedSlot(slot, vm.srEpoch, vm.undoEpoch, vm.srMask) {
		return nil
	}
	if err := appendScratchEntry(&vm.budget, &vm.sc.srLog, bytesPerSRUndo, scriptRunUndo{
		slot:     slot,
		oldStart: oldStart,
	}); err != nil {
		return err
	}
	markCoalescedSlot(slot, &vm.srEpoch, vm.undoEpoch, &vm.srMask)
	return nil
}

func (vm *vmExec) pushRecurseFrame(rf recurseFrame) error {
	if err := growScratchSlice(&vm.budget, &vm.sc.recurseStack, 1, bytesPerRecurseFrame, 0, false, "execution memory limit exceeded"); err != nil {
		return err
	}
	vm.sc.recurseStack = append(vm.sc.recurseStack, rf)
	return nil
}

func (vm *vmExec) pushSavedRecurseFrame(rf recurseFrame) (int, error) {
	sc := vm.sc
	idx := len(sc.savedRecurse)
	if idx < cap(sc.savedRecurse) {
		sc.savedRecurse = sc.savedRecurse[:idx+1]
		sc.savedRecurse[idx] = rf
		return idx, nil
	}
	if err := growScratchSlice(&vm.budget, &sc.savedRecurse, 1, bytesPerRecurseFrame, 0, false, "execution memory limit exceeded"); err != nil {
		return 0, err
	}
	sc.savedRecurse = append(sc.savedRecurse, rf)
	return idx, nil
}

func (sc *vmScratch) popSavedRecurseFrame(idx int) recurseFrame {
	rf := sc.savedRecurse[idx]
	sc.savedRecurse = sc.savedRecurse[:idx]
	return rf
}

func (sc *vmScratch) truncateFrames(targetIdx int) {
	if len(sc.savedRecurse) > 0 {
		discarded := sc.frames[targetIdx:]
		for i := range discarded {
			if discarded[i].kind == btFrameRecurseExit {
				sc.savedRecurse = sc.savedRecurse[:discarded[i].pos]
				break
			}
		}
	}
	sc.frames = sc.frames[:targetIdx]
}

func (vm *vmExec) restoreUndo(capIdx, loopIdx, srIdx int) {
	sc := vm.sc
	if len(sc.capLog) > capIdx {
		for i := len(sc.capLog) - 1; i >= capIdx; i-- {
			u := sc.capLog[i]
			switch u.kind {
			case capUndoSpan:
				sc.captures[u.slot] = Span{Start: u.val1, End: u.val2}
				sc.captureLast = u.oldCapLast
				sc.captureTop = u.oldCapTop
			case capUndoStart:
				sc.groupStarts[u.slot] = u.val1
			case capUndoSOM:
				sc.startMatch = u.val1
			case capUndoMark:
				sc.currentMark = int32(u.val1)
			}
		}
		sc.capLog = sc.capLog[:capIdx]
	}

	if len(sc.loopLog) > loopIdx {
		for i := len(sc.loopLog) - 1; i >= loopIdx; i-- {
			u := sc.loopLog[i]
			sc.loopCounts[u.slot] = u.oldCount
			sc.loopLastPos[u.slot] = u.oldLastPos
		}
		sc.loopLog = sc.loopLog[:loopIdx]
	}

	if len(sc.srLog) > srIdx {
		for i := len(sc.srLog) - 1; i >= srIdx; i-- {
			u := sc.srLog[i]
			if u.isNADepth {
				sc.naAssertDepth = u.oldStart
				sc.naAssertExitPC = u.oldExitPC
				vm.subj.end = u.oldEnd
				vm.trueSubjEnd = u.oldTrueEnd
				vm.matchOpts = u.oldMatchOpts
			} else {
				sc.scriptRuns[u.slot] = u.oldStart
			}
		}
		sc.srLog = sc.srLog[:srIdx]
	}
	vm.nextUndoEpoch()
}

func (vm *vmExec) recordMark(markIdx int32) error {
	if markIdx < 0 {
		return nil
	}
	if vm.hasUndoCheckpoint() && vm.markUndoEpoch != vm.undoEpoch {
		if err := vm.appendCapUndoRaw(capUndo{
			val1: int(vm.sc.currentMark),
			kind: capUndoMark,
		}); err != nil {
			return err
		}
		vm.markUndoEpoch = vm.undoEpoch
	}
	vm.sc.currentMark = markIdx
	vm.activeMark = markIdx
	return nil
}

func (vm *vmExec) updateEarliestUsedPos(pos int) {
	if pos < vm.earliestUsedPos {
		vm.earliestUsedPos = pos
	}
}

func (vm *vmExec) noteHitEnd() bool {
	if vm.partialMode == 0 {
		return false
	}
	vm.hitEnd = true
	if vm.partialMode == PartialHard {
		vm.hardPartialMatched = true
		return true
	}
	return false
}

func (vm *vmExec) checkPartial(pos int) bool {
	if vm.partialMode == 0 || pos < vm.subj.len() {
		return false
	}
	if pos > vm.earliestUsedPos || vm.pat.maxLookbehind > 0 || vm.pat.dfa.matchEmpty {
		return vm.noteHitEnd()
	}
	return false
}

func (vm *vmExec) checkTopLevelBackslashK(pos int) error {
	if (vm.sc.startMatch < vm.startOff || vm.sc.startMatch > pos) && (vm.pat.effExtraOpts&extraAllowLookaroundBsK) == 0 {
		return &PatternRuntimeError{
			Kind:          RuntimeErrorBadBackslashK,
			SubjectOffset: pos,
			Message:       `disallowed use of \K in lookaround`,
		}
	}
	return nil
}

func (vm *vmExec) resetSearchState() {
	vm.calloutBacktracked = false
	vm.calloutStartMatch = false
	vm.activeMark = -1
}

func (vm *vmExec) resetAttemptState() {
	sc := vm.sc
	sc.resetDynamicSlices()
	sc.currentMark = -1
	sc.captureLast = 0
	sc.captureTop = 1
	sc.naAssertDepth = 0
	sc.naAssertExitPC = 0
	vm.assertDepth = 0
	vm.negAssertBaseIdx = -1
	vm.abortAttempt = false
	vm.abortRecurse = false
	vm.skipToPos = -1
	vm.committed = false
	vm.calloutStartMatch = true
	vm.nextUndoEpoch()
	if n := vm.dirtyCaptures; n > 0 {
		if n > len(sc.captures) {
			n = len(sc.captures)
		}
		caps := sc.captures[:n]
		for i := range caps {
			caps[i] = UnsetSpan()
		}
		vm.dirtyCaptures = 0
	}
	if n := vm.dirtyGroupStarts; n > 0 {
		if n > len(sc.groupStarts) {
			n = len(sc.groupStarts)
		}
		gs := sc.groupStarts[:n]
		for i := range gs {
			gs[i] = -1
		}
		vm.dirtyGroupStarts = 0
	}
	if n := vm.dirtyLoops; n > 0 {
		if n > len(sc.loopCounts) {
			n = len(sc.loopCounts)
		}
		clear(sc.loopCounts[:n])
		lp := sc.loopLastPos[:n]
		for i := range lp {
			lp[i] = -1
		}
		vm.dirtyLoops = 0
	}
	if n := vm.dirtySR; n > 0 {
		if n > len(sc.scriptRuns) {
			n = len(sc.scriptRuns)
		}
		sr := sc.scriptRuns[:n]
		for i := range sr {
			sr[i] = -1
		}
		vm.dirtySR = 0
	}
}

const prefilterCancelWindow = 4096

func (v subjectView) indexBetween(from, to int, needle []byte) int {
	if from < 0 || to > v.len() || from+len(needle) > to {
		return -1
	}
	if v.isBytes {
		idx := bytes.Index(v.b[from:to], needle)
		if idx < 0 {
			return -1
		}
		return from + idx
	}
	idx := strings.Index(v.s[from:to], string(needle))
	if idx < 0 {
		return -1
	}
	return from + idx
}

// matchPureLiteralAt compares needle at pos in subj without budget or
// cancellation checks. Callers must ensure pos >= 0 && pos+len(needle) <= subj.len().
func matchPureLiteralAt(subj subjectView, pos int, needle []byte, caseless bool, tbl *Tables) bool {
	n := len(needle)
	if !caseless {
		if subj.isBytes {
			return bytes.Equal(subj.b[pos:pos+n], needle)
		}
		return subj.s[pos:pos+n] == string(needle)
	}
	lower := &tbl.lower
	if subj.isBytes {
		b := subj.b[pos : pos+n]
		for i := 0; i < n; i++ {
			if lower[b[i]] != lower[needle[i]] {
				return false
			}
		}
		return true
	}
	s := subj.s[pos : pos+n]
	for i := 0; i < n; i++ {
		if lower[s[i]] != lower[needle[i]] {
			return false
		}
	}
	return true
}

// findCaselessLiteralFast locates the leftmost occurrence in [startOffset, maxStart]
// of a caseless pure literal using 1- or 2-byte SIMD IndexByte on its precomputed
// anchor byte(s), without acquiring vmScratch or vmExec.
func findCaselessLiteralFast(
	subj subjectView,
	startOffset, maxStart int,
	needle []byte,
	anchorOff int,
	anchor0, anchor1 byte,
	tbl *Tables,
) int {
	anchorEnd := maxStart + anchorOff + 1
	if anchor0 == anchor1 {
		if subj.isBytes {
			b := subj.b
			for cand := startOffset; cand <= maxStart; {
				rel := bytes.IndexByte(b[cand+anchorOff:anchorEnd], anchor0)
				if rel < 0 {
					return -1
				}
				cand += rel
				if matchPureLiteralAt(subj, cand, needle, true, tbl) {
					return cand
				}
				cand++
			}
			return -1
		}
		s := subj.s
		for cand := startOffset; cand <= maxStart; {
			rel := strings.IndexByte(s[cand+anchorOff:anchorEnd], anchor0)
			if rel < 0 {
				return -1
			}
			cand += rel
			if matchPureLiteralAt(subj, cand, needle, true, tbl) {
				return cand
			}
			cand++
		}
		return -1
	}
	found0 := -1
	found1 := -1
	for cand := startOffset; cand <= maxStart; {
		from := cand + anchorOff
		if found0 >= 0 && found0 < from {
			found0 = -1
		}
		if found0 < 0 {
			found0 = subj.indexByteBetween(from, anchorEnd, anchor0)
			if found0 < 0 {
				found0 = anchorEnd
			}
		}
		if found1 >= 0 && found1 < from {
			found1 = -1
		}
		if found1 < 0 {
			found1 = subj.indexByteBetween(from, anchorEnd, anchor1)
			if found1 < 0 {
				found1 = anchorEnd
			}
		}
		hit := found0
		if found1 < hit {
			hit = found1
		}
		if hit >= anchorEnd {
			return -1
		}
		cand = hit - anchorOff
		if matchPureLiteralAt(subj, cand, needle, true, tbl) {
			return cand
		}
		cand++
	}
	return -1
}

func (vm *vmExec) matchesLiteralAt(pos int, needle []byte, caseless bool, tbl *Tables, msg string) (bool, error) {
	if pos < 0 || pos+len(needle) > vm.subj.len() {
		return false, nil
	}
	if vm.budget.unlimited {
		return matchPureLiteralAt(vm.subj, pos, needle, caseless, tbl), nil
	}
	if !caseless {
		for off := 0; off < len(needle); off += prefilterCancelWindow {
			if off > 0 {
				if err := vm.checkLimitsAndCancel(1); err != nil {
					return false, err
				}
			}
			end := min(len(needle), off+prefilterCancelWindow)
			if vm.subj.isBytes {
				if !bytes.Equal(vm.subj.b[pos+off:pos+end], needle[off:end]) {
					return false, nil
				}
			} else if vm.subj.s[pos+off:pos+end] != string(needle[off:end]) {
				return false, nil
			}
		}
		return true, nil
	}
	for i := 0; i < len(needle); i++ {
		if err := vm.budget.scanTick(msg); err != nil {
			return false, err
		}
		if tbl.ToLower(vm.subj.at(pos+i)) != tbl.ToLower(needle[i]) {
			return false, nil
		}
	}
	return true, nil
}

func (p *Pattern) hasPrefilter() bool {
	s := &p.study
	if !s.studied {
		return false
	}
	return s.hasFirstCU || s.hasReqCU || s.hasStartBits || len(s.literalPrefix) > 0 || len(s.literalSubstr) > 0 || s.isAnchored || s.isStartLine || s.minMatchLen > 0
}

func (p *Pattern) canRunPureLiteral(matchOpts matchOption) bool {
	s := &p.study
	return s.studied && s.isPureLiteral && !s.hasCallout && !s.hasMark &&
		(matchOpts&(matchNotEmpty|matchNotEmptyAtStart|matchPartialSoft|matchPartialHard)) == 0 &&
		(p.effOpts&optFirstLine) == 0 &&
		(p.effExtraOpts&(extraMatchWord|extraMatchLine)) == 0
}

func (p *Pattern) canRunPureLiteralFast(matchOpts matchOption, forced strategy.Mode) bool {
	return p.study.isPureLiteral &&
		(p.effOpts&optMatchInvalidUTF) == 0 &&
		(forced == strategy.Auto || forced == strategy.Literal) &&
		p.canRunPureLiteral(matchOpts)
}

func (p *Pattern) canRunPrefilterVM(matchOpts matchOption) bool {
	s := &p.study
	if !s.studied {
		return false
	}
	if (matchOpts & (matchPartialSoft | matchPartialHard)) != 0 {
		return false
	}
	return p.hasPrefilter()
}

func (p *Pattern) canRunUnacceleratedVM() bool {
	s := &p.study
	if !s.studied || !p.hasPrefilter() {
		return true
	}
	if s.hasCallout || s.hasMark || s.hasSubroutine {
		return false
	}
	if (p.effOpts&optMatchInvalidUTF) != 0 && s.isStartLine {
		return false
	}
	if !s.isAnchored && !s.hasFirstCU && s.isStartLine && p.hasCRorLF &&
		(p.effNewline == NewlineAny || p.effNewline == NewlineAnyCRLF) {
		return false
	}
	return true
}

func startBitsHas(bits *[32]byte, b byte) bool {
	return (bits[b>>3] & (1 << (b & 7))) != 0
}

func findStartBitsFrom[S ~[]byte | ~string](s S, bitset *[32]byte) int {
	n := len(s)
	i := 0
	for i+4 <= n {
		b0, b1, b2, b3 := s[i], s[i+1], s[i+2], s[i+3]
		if ((bitset[b0>>3] & (1 << (b0 & 7))) |
			(bitset[b1>>3] & (1 << (b1 & 7))) |
			(bitset[b2>>3] & (1 << (b2 & 7))) |
			(bitset[b3>>3] & (1 << (b3 & 7)))) != 0 {
			if (bitset[b0>>3] & (1 << (b0 & 7))) != 0 {
				return i
			}
			if (bitset[b1>>3] & (1 << (b1 & 7))) != 0 {
				return i + 1
			}
			if (bitset[b2>>3] & (1 << (b2 & 7))) != 0 {
				return i + 2
			}
			return i + 3
		}
		i += 4
	}
	for ; i < n; i++ {
		b := s[i]
		if (bitset[b>>3] & (1 << (b & 7))) != 0 {
			return i
		}
	}
	return n
}

// firstSWARHitLane returns the byte index (0..7) of the lowest set 0x80 lane in hit (hit != 0).
func firstSWARHitLane(hit uint64) int {
	off := 0
	if (hit & 0x00000000FFFFFFFF) == 0 {
		hit >>= 32
		off += 4
	}
	if (hit & 0x0000FFFF) == 0 {
		hit >>= 16
		off += 2
	}
	if (hit & 0x00FF) == 0 {
		off++
	}
	return off
}

// findStartBitsSmallFrom scans s using pure-Go 8-byte SWAR zero-byte detection
// when startBits has 3..6 set bytes (b[0..count-1]).
func findStartBitsSmallFrom[S ~[]byte | ~string](s S, count uint8, b [6]byte, bitset *[32]byte) int {
	const loOnes = uint64(0x0101010101010101)
	const hiBits = uint64(0x8080808080808080)
	n := len(s)
	i := 0
	switch count {
	case 3:
		m0 := uint64(b[0]) * loOnes
		m1 := uint64(b[1]) * loOnes
		m2 := uint64(b[2]) * loOnes
		for i+8 <= n {
			w := readLE64At(s, i)
			x0 := w ^ m0
			x1 := w ^ m1
			x2 := w ^ m2
			hit := ((x0 - loOnes) & ^x0) |
				((x1 - loOnes) & ^x1) |
				((x2 - loOnes) & ^x2)
			if hit &= hiBits; hit != 0 {
				return i + firstSWARHitLane(hit)
			}
			i += 8
		}
	case 4:
		m0 := uint64(b[0]) * loOnes
		m1 := uint64(b[1]) * loOnes
		m2 := uint64(b[2]) * loOnes
		m3 := uint64(b[3]) * loOnes
		for i+8 <= n {
			w := readLE64At(s, i)
			x0 := w ^ m0
			x1 := w ^ m1
			x2 := w ^ m2
			x3 := w ^ m3
			hit := ((x0 - loOnes) & ^x0) |
				((x1 - loOnes) & ^x1) |
				((x2 - loOnes) & ^x2) |
				((x3 - loOnes) & ^x3)
			if hit &= hiBits; hit != 0 {
				return i + firstSWARHitLane(hit)
			}
			i += 8
		}
	case 5:
		m0 := uint64(b[0]) * loOnes
		m1 := uint64(b[1]) * loOnes
		m2 := uint64(b[2]) * loOnes
		m3 := uint64(b[3]) * loOnes
		m4 := uint64(b[4]) * loOnes
		for i+8 <= n {
			w := readLE64At(s, i)
			x0 := w ^ m0
			x1 := w ^ m1
			x2 := w ^ m2
			x3 := w ^ m3
			x4 := w ^ m4
			hit := ((x0 - loOnes) & ^x0) |
				((x1 - loOnes) & ^x1) |
				((x2 - loOnes) & ^x2) |
				((x3 - loOnes) & ^x3) |
				((x4 - loOnes) & ^x4)
			if hit &= hiBits; hit != 0 {
				return i + firstSWARHitLane(hit)
			}
			i += 8
		}
	case 6:
		m0 := uint64(b[0]) * loOnes
		m1 := uint64(b[1]) * loOnes
		m2 := uint64(b[2]) * loOnes
		m3 := uint64(b[3]) * loOnes
		m4 := uint64(b[4]) * loOnes
		m5 := uint64(b[5]) * loOnes
		for i+8 <= n {
			w := readLE64At(s, i)
			x0 := w ^ m0
			x1 := w ^ m1
			x2 := w ^ m2
			x3 := w ^ m3
			x4 := w ^ m4
			x5 := w ^ m5
			hit := ((x0 - loOnes) & ^x0) |
				((x1 - loOnes) & ^x1) |
				((x2 - loOnes) & ^x2) |
				((x3 - loOnes) & ^x3) |
				((x4 - loOnes) & ^x4) |
				((x5 - loOnes) & ^x5)
			if hit &= hiBits; hit != 0 {
				return i + firstSWARHitLane(hit)
			}
			i += 8
		}
	}
	for ; i < n; i++ {
		c := s[i]
		if (bitset[c>>3] & (1 << (c & 7))) != 0 {
			return i
		}
	}
	return n
}

// scanStartBitsSubj returns the relative index in [0, end-start] of the first
// byte in subj[start:end] matching bitset (count >= 1), dispatching directly to
// 8-byte SWAR (count <= 6) or 4x-unrolled bitset scanning (count > 6) without
// generic dictionary overhead.
func scanStartBitsSubj(subj subjectView, start, end int, count uint8, smallBytes [6]byte, bitset *[32]byte) int {
	if count <= 6 {
		if subj.isBytes {
			return findStartBitsSmallFrom(subj.b[start:end], count, smallBytes, bitset)
		}
		return findStartBitsSmallFrom(subj.s[start:end], count, smallBytes, bitset)
	}
	if subj.isBytes {
		return findStartBitsFrom(subj.b[start:end], bitset)
	}
	return findStartBitsFrom(subj.s[start:end], bitset)
}

// prefilterFindStartBits advances cand to the first offset in [cand, scanEnd)
// matching bitset, promoting cardinality 1-2 sets to SIMD IndexByte and 3-6 sets
// to 8-byte SWAR while sharing bounded scanning across VM and DFA.
func prefilterFindStartBits(
	vm *vmExec, mb *dfaMatchBlock,
	cand, scanEnd int,
	bitset *[32]byte, count uint8, smallBytes [6]byte,
	found1, found2 *int,
) (int, error) {
	if cand >= scanEnd {
		return cand, nil
	}
	var subj subjectView
	var unlimited bool
	if mb != nil {
		subj = mb.subj
		unlimited = mb.unlimited
	} else {
		subj = vm.subj
		unlimited = vm.budget.unlimited
	}
	if startBitsHas(bitset, subj.at(cand)) {
		return cand, nil
	}
	if count == 1 {
		return prefilterFindFirstCU(vm, mb, cand+1, scanEnd, smallBytes[0], smallBytes[0], found1, found2)
	}
	if count == 2 {
		return prefilterFindFirstCU(vm, mb, cand+1, scanEnd, smallBytes[0], smallBytes[1], found1, found2)
	}
	if unlimited {
		if count == 0 {
			return scanEnd, nil
		}
		if cand+1 < scanEnd && startBitsHas(bitset, subj.at(cand+1)) {
			return cand + 1, nil
		}
		return cand + 2 + scanStartBitsSubj(subj, min(cand+2, scanEnd), scanEnd, count, smallBytes, bitset), nil
	}
	return prefilterFindStartBitsBudgeted(vm, mb, cand, scanEnd, bitset, count, smallBytes)
}

func prefilterFindStartBitsBudgeted(
	vm *vmExec, mb *dfaMatchBlock,
	cand, scanEnd int,
	bitset *[32]byte, count uint8, smallBytes [6]byte,
) (int, error) {
	if mb == nil && vm.budget.ctx == nil && scanEnd-cand <= 0x7FFFFFFF &&
		(!vm.budget.eff.workLimited || (vm.budget.workUsed <= vm.budget.eff.maxWork &&
			((uint64(vm.budget.scanTicks&63)+uint64(scanEnd-cand))>>6) <= vm.budget.eff.maxWork-vm.budget.workUsed)) {
		subj := vm.subj
		res := scanEnd
		if count > 0 {
			res = cand + 1 + scanStartBitsSubj(subj, cand+1, scanEnd, count, smallBytes, bitset)
		}
		ticks := uint64(res - cand + 1)
		if res >= scanEnd {
			ticks = uint64(scanEnd - cand)
		}
		old := vm.budget.scanTicks
		vm.budget.scanTicks = old + uint32(ticks)
		vm.budget.workUsed += (uint64(old&63) + ticks) >> 6
		return res, nil
	}
	return prefilterAdvanceStartBitsLimited(vm, mb, cand, scanEnd, bitset)
}

// prefilterIndexByte, prefilterFindFirstCU, prefilterCheckReqCU,
// prefilterAdvanceStartBitsLimited, prefilterFindFirstLineEnd, and
// prefilterAdvanceStartLine unify windowed firstCU/firstCU2, reqCU/reqCU2,
// budgeted startBits, and firstline/startline subject scanning across VM
// (*vmExec) and DFA (*dfaMatchBlock) without closures, interface dispatch, or
// per-search scanner struct setup. Exactly one of vm or mb must be non-nil.
func prefilterIndexByte(vm *vmExec, mb *dfaMatchBlock, from, to int, c byte) (int, error) {
	var subj *subjectView
	var unlimited bool
	if mb != nil {
		subj = &mb.subj
		unlimited = mb.unlimited
	} else {
		subj = &vm.subj
		unlimited = vm.budget.unlimited
	}
	if from < 0 {
		from = 0
	}
	n := subj.len()
	if to > n {
		to = n
	}
	if unlimited {
		return subj.indexByteBetween(from, to, c), nil
	}
	var workMsg string
	if mb == nil {
		workMsg = vm.workErrMsg()
	}
	pos := from
	for pos < to {
		if mb != nil {
			if mb.ctx != nil {
				if err := mb.ctx.Err(); err != nil {
					mb.abortErr = err
					return -1, err
				}
			}
			if pos > from {
				mb.matchCallCount++
				if mb.workLimited && mb.matchCallCount > mb.matchLimit {
					return -1, mb.finishError(dfaStatusMatchLimit)
				}
			}
		} else {
			if vm.budget.ctx != nil {
				if err := vm.budget.ctx.Err(); err != nil {
					return -1, err
				}
			}
			if pos > from {
				if err := vm.budget.step(1, workMsg); err != nil {
					return -1, err
				}
			}
		}
		winEnd := min(to, pos+prefilterCancelWindow)
		if idx := subj.indexByteBetween(pos, winEnd, c); idx >= 0 {
			return idx, nil
		}
		pos = winEnd
	}
	return -1, nil
}

func prefilterFindFirstCU(vm *vmExec, mb *dfaMatchBlock, cand, scanEnd int, firstCU, firstCU2 byte, found1, found2 *int) (int, error) {
	if firstCU != firstCU2 {
		var pp1, pp2 int
		if *found1 < 0 || cand > *found1 {
			idx, err := prefilterIndexByte(vm, mb, cand, scanEnd, firstCU)
			if err != nil {
				return 0, err
			}
			if idx < 0 {
				pp1 = -1
				*found1 = scanEnd
			} else {
				pp1 = idx
				*found1 = idx
			}
		} else if *found1 >= scanEnd {
			pp1 = -1
		} else {
			pp1 = *found1
		}

		if *found2 < 0 || cand > *found2 {
			idx, err := prefilterIndexByte(vm, mb, cand, scanEnd, firstCU2)
			if err != nil {
				return 0, err
			}
			if idx < 0 {
				pp2 = -1
				*found2 = scanEnd
			} else {
				pp2 = idx
				*found2 = idx
			}
		} else if *found2 >= scanEnd {
			pp2 = -1
		} else {
			pp2 = *found2
		}

		if pp1 < 0 {
			if pp2 < 0 {
				return scanEnd, nil
			}
			return pp2, nil
		}
		if pp2 < 0 || pp1 < pp2 {
			return pp1, nil
		}
		return pp2, nil
	}

	idx, err := prefilterIndexByte(vm, mb, cand, scanEnd, firstCU)
	if err != nil {
		return 0, err
	}
	if idx < 0 {
		return scanEnd, nil
	}
	return idx, nil
}

func prefilterCheckReqCU(vm *vmExec, mb *dfaMatchBlock, startMatch, pIdx, subjLen int, anchored bool, reqCU, reqCU2 byte, reqCUPtr *int) (bool, error) {
	checkLength := subjLen - startMatch
	if checkLength >= dfaReqCUMax && (anchored || checkLength >= dfaReqCUMax*1000) {
		return true, nil
	}
	found, err := prefilterIndexByte(vm, mb, pIdx, subjLen, reqCU)
	if err != nil {
		return false, err
	}
	if found < 0 && reqCU != reqCU2 {
		found, err = prefilterIndexByte(vm, mb, pIdx, subjLen, reqCU2)
		if err != nil {
			return false, err
		}
	}
	if found < 0 {
		return false, nil
	}
	*reqCUPtr = found
	return true, nil
}

func prefilterAdvanceStartBitsLimited(vm *vmExec, mb *dfaMatchBlock, cand, scanEnd int, bits *[32]byte) (int, error) {
	if mb != nil {
		for cand < scanEnd {
			if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
				return cand, mb.finishError(stepSt)
			}
			b := mb.subj.at(cand)
			if (bits[b>>3] & (1 << (b & 7))) != 0 {
				break
			}
			cand++
		}
		return cand, nil
	}
	workMsg := vm.workErrMsg()
	for cand < scanEnd {
		if err := vm.budget.scanTick(workMsg); err != nil {
			return cand, err
		}
		b := vm.subj.at(cand)
		if (bits[b>>3] & (1 << (b & 7))) != 0 {
			break
		}
		cand++
	}
	return cand, nil
}

func prefilterFindFirstLineEnd(vm *vmExec, mb *dfaMatchBlock, cand, limit int, nl NewlineMode, utf bool) (int, error) {
	var subj subjectView
	var unlimited bool
	var workMsg string
	if mb != nil {
		subj = mb.subj
		unlimited = mb.unlimited
	} else {
		subj = vm.subj
		unlimited = vm.budget.unlimited
		if !unlimited {
			workMsg = vm.workErrMsg()
		}
	}
	t := cand
	for t < limit && matchNewlineBytesView(subj, t, nl, utf) == 0 {
		if !unlimited {
			if mb != nil {
				if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
					return 0, mb.finishError(stepSt)
				}
			} else if err := vm.budget.scanTick(workMsg); err != nil {
				return 0, err
			}
		}
		t++
		if utf {
			for t < limit && (subj.at(t)&0xC0) == 0x80 {
				if !unlimited {
					if mb != nil {
						if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
							return 0, mb.finishError(stepSt)
						}
					} else if err := vm.budget.scanTick(workMsg); err != nil {
						return 0, err
					}
				}
				t++
			}
		}
	}
	return t, nil
}

func prefilterAdvanceStartLine(vm *vmExec, mb *dfaMatchBlock, cand, scanEnd int, nl NewlineMode, utf bool) (int, error) {
	var subj subjectView
	var unlimited bool
	var workMsg string
	if mb != nil {
		subj = mb.subj
		unlimited = mb.unlimited
	} else {
		subj = vm.subj
		unlimited = vm.budget.unlimited
		if !unlimited {
			workMsg = vm.workErrMsg()
		}
	}
	for cand < scanEnd && wasNewlineBytesView(subj, cand, nl, utf) == 0 {
		if !unlimited {
			if mb != nil {
				if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
					return 0, mb.finishError(stepSt)
				}
			} else if err := vm.budget.scanTick(workMsg); err != nil {
				return 0, err
			}
		}
		cand++
		if utf {
			for cand < scanEnd && (subj.at(cand)&0xC0) == 0x80 {
				if !unlimited {
					if mb != nil {
						if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
							return 0, mb.finishError(stepSt)
						}
					} else if err := vm.budget.scanTick(workMsg); err != nil {
						return 0, err
					}
				}
				cand++
			}
		}
	}
	if isStartLineMidCRLF(subj, cand, scanEnd, nl) {
		cand++
	}
	return cand, nil
}

func (vm *vmExec) indexLiteralChunked(from, to int, needle []byte) (int, error) {
	if len(needle) == 0 {
		return from, nil
	}
	n := vm.subj.len()
	if to > n {
		to = n
	}
	if vm.budget.unlimited {
		return vm.subj.indexBetween(from, to, needle), nil
	}
	pos := from
	for pos+len(needle) <= to {
		if vm.ctx != nil {
			if err := vm.ctx.Err(); err != nil {
				return -1, err
			}
		}
		if pos != from {
			if err := vm.checkLimitsAndCancel(1); err != nil {
				return -1, err
			}
		}
		winEnd := min(to, pos+prefilterCancelWindow+len(needle)-1)
		if idx := vm.subj.indexBetween(pos, winEnd, needle); idx >= 0 {
			return idx, nil
		}
		pos += prefilterCancelWindow
	}
	return -1, nil
}

// copyMatchedSubjectBytes allocates an independent byte copy of subj for
// matchCopyMatchedSubject without retaining the caller's slice/string backing.
func copyMatchedSubjectBytes(subj subjectView) []byte {
	if subj.isBytes {
		if len(subj.b) == 0 {
			return nil
		}
		copied := make([]byte, len(subj.b))
		copy(copied, subj.b)
		return copied
	}
	if len(subj.s) == 0 {
		return nil
	}
	copied := make([]byte, len(subj.s))
	copy(copied, subj.s)
	return copied
}

func (vm *vmExec) buildMatchExtras(groupsBytes uint64) (*matchExtras, uint64, error) {
	var markSrc []byte
	hasMark := false
	var markBytes uint64
	if vm.sc.currentMark >= 0 && int(vm.sc.currentMark) < len(vm.pat.marks) {
		hasMark = true
		markSrc = vm.pat.marks[vm.sc.currentMark]
		markBytes = uint64(len(markSrc))
	}
	hasCopied := (vm.matchOpts & matchCopyMatchedSubject) != 0
	var copiedBytes uint64
	if hasCopied {
		copiedBytes = uint64(vm.subj.fullLen())
	}
	var extrasBytes uint64
	if hasMark || hasCopied {
		extrasBytes = addUint64Sat(bytesPerMatchExtras, addUint64Sat(markBytes, copiedBytes))
	}
	needBytes := addUint64Sat(groupsBytes, extrasBytes)
	if needBytes > 0 {
		if err := vm.budget.checkCanAllocate(needBytes, "execution memory limit exceeded by match result"); err != nil {
			return nil, 0, err
		}
	}
	if !hasMark && !hasCopied {
		return nil, 0, nil
	}
	var mark []byte
	if hasMark && len(markSrc) > 0 {
		mark = make([]byte, len(markSrc))
		copy(mark, markSrc)
	}
	var copied []byte
	if hasCopied {
		copied = copyMatchedSubjectBytes(vm.subj)
	}
	return &matchExtras{
		mark:               mark,
		copiedSubjectBytes: copied,
		hasMark:            hasMark,
		hasCopiedSubject:   hasCopied,
	}, extrasBytes, nil
}

// populateMatch writes the winning capture spans and optional matchExtras into
// dst. When preallocatedGroups is non-nil, its backing memory is owned and
// accounted by the caller (such as slab-packed FindAll) and groupsBytes is 0.
func (vm *vmExec) populateMatch(startChar, start, end int, dst *Match, preallocatedGroups []Span) (uint64, error) {
	numGroups := len(vm.sc.captures)
	var groupsBytes uint64
	if preallocatedGroups == nil && numGroups > inlineMatchSpans {
		groupsBytes = mulUint64Sat(uint64(numGroups), bytesPerSpan)
	}
	var extras *matchExtras
	var extrasBytes uint64
	if groupsBytes > 0 || vm.sc.currentMark >= 0 || (vm.matchOpts&matchCopyMatchedSubject) != 0 {
		var err error
		extras, extrasBytes, err = vm.buildMatchExtras(groupsBytes)
		if err != nil {
			return 0, err
		}
	}
	dst.pattern = vm.pat
	dst.extras = extras
	dst.startChar = startChar
	dst.numGroups = numGroups
	if preallocatedGroups != nil {
		copy(preallocatedGroups, vm.sc.captures)
		dst.groups = preallocatedGroups
	} else if numGroups > inlineMatchSpans {
		dst.groups = slices.Clone(vm.sc.captures)
	} else {
		dst.groups = nil
		dst.inlineGroups[0] = Span{Start: start, End: end}
		if numGroups > 1 {
			copy(dst.inlineGroups[1:numGroups], vm.sc.captures[1:numGroups])
		}
	}
	return extrasBytes, nil
}

func (vm *vmExec) makeMatchResult(startChar, start, end int, dst *Match) error {
	vm.sc.resetDynamicSlices()
	vm.sc.captures[0] = NewSpan(start, end)
	if vm.dirtyCaptures < 1 {
		vm.dirtyCaptures = 1
	}
	if dst == nil {
		return nil
	}
	_, err := vm.populateMatch(startChar, start, end, dst, nil)
	return err
}

func (vm *vmExec) setupFirstInvalidUTFFragment(startOffset, trueEnd int) (int, int, int, matchOption, error) {
	msg := vm.workErrMsg()
	startMatch := startOffset
	skippedBadStart := false
	for startMatch < trueEnd && (vm.subj.at(startMatch)&0xC0) == 0x80 {
		if err := vm.budget.scanTick(msg); err != nil {
			return 0, 0, 0, 0, err
		}
		startMatch++
		skippedBadStart = true
	}
	checkSubj := startMatch
	if !skippedBadStart {
		var err error
		checkSubj, err = vm.subj.computeCheckSubjectOffsetBudget(startMatch, int(vm.pat.maxLookbehind), &vm.budget)
		if err != nil {
			return 0, 0, 0, 0, err
		}
	}
	for {
		badOff, ok, err := vm.subj.validateUTF8SpanBudget(checkSubj, trueEnd, &vm.budget)
		if err != nil {
			return 0, 0, 0, 0, err
		}
		if ok {
			return startMatch, trueEnd, checkSubj, 0, nil
		}
		endSubj := badOff
		if endSubj < startMatch {
			checkSubj = endSubj + 1
			for checkSubj < startMatch && (vm.subj.at(checkSubj)&0xC0) == 0x80 {
				if err := vm.budget.scanTick(msg); err != nil {
					return 0, 0, 0, 0, err
				}
				checkSubj++
			}
			continue
		}
		return startMatch, endSubj, checkSubj, matchNotEOL, nil
	}
}

func (vm *vmExec) nextInvalidUTFFragment(prevEnd, trueEnd int) (int, int, int, matchOption, bool, error) {
	msg := vm.workErrMsg()
	endSubj := prevEnd
	for {
		startMatch := endSubj + 1
		for startMatch < trueEnd && (vm.subj.at(startMatch)&0xC0) == 0x80 {
			if err := vm.budget.scanTick(msg); err != nil {
				return 0, 0, 0, 0, false, err
			}
			startMatch++
		}
		if startMatch >= trueEnd {
			return 0, 0, 0, 0, false, nil
		}
		checkSubj := startMatch
		badOff, valid, err := vm.subj.validateUTF8SpanBudget(startMatch, trueEnd, &vm.budget)
		if err != nil {
			return 0, 0, 0, 0, false, err
		}
		if valid {
			return startMatch, trueEnd, checkSubj, matchNotBOL, true, nil
		}
		endSubj = badOff
		if endSubj > startMatch {
			return startMatch, endSubj, checkSubj, matchNotBOL | matchNotEOL, true, nil
		}
	}
}

func (vm *vmExec) searchFrom(startOffset int, matchOpts matchOption, dst *Match) (int, bool, error) {
	trueEnd := vm.subj.len()
	vm.trueSubjEnd = trueEnd
	vm.startOff = startOffset
	vm.matchOpts = matchOpts
	vm.resetSearchState()

	forced := vm.forced
	switch forced {
	case strategy.Literal:
		if !vm.pat.canRunPureLiteral(matchOpts) {
			return 0, false, strategy.ErrInapplicable
		}
	case strategy.PrefilterVM:
		if !vm.pat.canRunPrefilterVM(matchOpts) {
			return 0, false, strategy.ErrInapplicable
		}
	case strategy.VM:
		if !vm.pat.canRunUnacceleratedVM() {
			return 0, false, strategy.ErrInapplicable
		}
	}

	if (vm.pat.effOpts & optMatchInvalidUTF) == 0 {
		return vm.searchFragmentFrom(forced, startOffset, matchOpts, dst)
	}

	defer func() {
		vm.subj.end = trueEnd
		vm.trueSubjEnd = trueEnd
	}()

	fragStart, fragEnd, checkSubj, fragOpts, err := vm.setupFirstInvalidUTFFragment(startOffset, trueEnd)
	if err != nil {
		return 0, false, err
	}
	for {
		vm.subj.end = fragEnd
		vm.checkSubjOff = checkSubj
		effFragOpts := matchOpts | fragOpts
		vm.matchOpts = effFragOpts
		startChar, matched, err := vm.searchFragmentFrom(forced, fragStart, effFragOpts, dst)
		if err != nil || matched {
			return startChar, matched, err
		}
		if fragEnd == trueEnd {
			return 0, false, nil
		}
		var ok bool
		fragStart, fragEnd, checkSubj, fragOpts, ok, err = vm.nextInvalidUTFFragment(fragEnd, trueEnd)
		if err != nil {
			return 0, false, err
		}
		if !ok {
			return 0, false, nil
		}
	}
}

func (vm *vmExec) searchFragmentFrom(forced strategy.Mode, startOffset int, matchOpts matchOption, dst *Match) (int, bool, error) {
	switch forced {
	case strategy.Literal:
		return vm.runLiteralSearch(startOffset, matchOpts, dst)
	case strategy.PrefilterVM:
		return vm.runPrefilterVMSearch(startOffset, matchOpts, dst)
	case strategy.VM:
		return vm.runUnacceleratedVMSearch(startOffset, matchOpts, dst)
	default:
		if vm.pat.canRunPureLiteral(matchOpts) {
			return vm.runLiteralSearch(startOffset, matchOpts, dst)
		}
		if vm.pat.canRunPrefilterVM(matchOpts) {
			return vm.runPrefilterVMSearch(startOffset, matchOpts, dst)
		}
		return vm.runUnacceleratedVMSearch(startOffset, matchOpts, dst)
	}
}

func (vm *vmExec) runLiteralSearch(startOffset int, matchOpts matchOption, dst *Match) (int, bool, error) {
	if err := vm.checkLimitsAndCancel(1); err != nil {
		return 0, false, err
	}
	subjLen := vm.subj.len()
	needle := vm.pat.study.pureLiteralBytes
	litLen := len(needle)
	caseless := vm.pat.study.pureLiteralCaseless
	tbl := vm.pat.tables

	maxStart := subjLen
	if vm.hasOffLim && vm.offsetLim < maxStart {
		maxStart = vm.offsetLim
	}
	if subjLen-litLen < maxStart {
		maxStart = subjLen - litLen
	}
	if startOffset > maxStart {
		return 0, false, nil
	}

	anchored := (vm.pat.effOpts&optAnchored) != 0 || (matchOpts&matchAnchored) != 0 || vm.pat.study.isAnchored
	endAnchored := (vm.pat.effOpts&optEndAnchored) != 0 || (matchOpts&matchEndAnchored) != 0

	var msg string
	if !vm.budget.unlimited {
		msg = vm.workErrMsg()
	}

	if anchored {
		if endAnchored && startOffset+litLen != subjLen {
			return 0, false, nil
		}
		ok, err := vm.matchesLiteralAt(startOffset, needle, caseless, tbl, msg)
		if err != nil {
			return 0, false, err
		}
		if ok {
			vm.resetAttemptState()
			if err := vm.makeMatchResult(startOffset, startOffset, startOffset+litLen, dst); err != nil {
				return 0, false, err
			}
			return startOffset, true, nil
		}
		return 0, false, nil
	}

	if endAnchored {
		cand := subjLen - litLen
		if cand < startOffset || cand > maxStart {
			return 0, false, nil
		}
		ok, err := vm.matchesLiteralAt(cand, needle, caseless, tbl, msg)
		if err != nil {
			return 0, false, err
		}
		if ok {
			vm.resetAttemptState()
			if err := vm.makeMatchResult(cand, cand, cand+litLen, dst); err != nil {
				return 0, false, err
			}
			return cand, true, nil
		}
		return 0, false, nil
	}

	if !caseless {
		idx, err := vm.indexLiteralChunked(startOffset, maxStart+litLen, needle)
		if err != nil {
			return 0, false, err
		}
		if idx >= startOffset && idx <= maxStart {
			vm.resetAttemptState()
			if err := vm.makeMatchResult(idx, idx, idx+litLen, dst); err != nil {
				return 0, false, err
			}
			return idx, true, nil
		}
		return 0, false, nil
	}

	// extractPureLiteral guarantees len(pureLiteralBytes) > 0 whenever isPureLiteral is true.
	anchorOff := vm.pat.study.pureLiteralAnchorOff
	anchor0 := vm.pat.study.pureLiteralAnchor0
	anchor1 := vm.pat.study.pureLiteralAnchor1
	anchorEnd := maxStart + anchorOff + 1
	found0 := -1
	found1 := -1
	for cand := startOffset; cand <= maxStart; {
		hit, err := prefilterFindFirstCU(vm, nil, cand+anchorOff, anchorEnd, anchor0, anchor1, &found0, &found1)
		if err != nil {
			return 0, false, err
		}
		if hit >= anchorEnd {
			return 0, false, nil
		}
		cand = hit - anchorOff
		ok, err := vm.matchesLiteralAt(cand, needle, true, tbl, msg)
		if err != nil {
			return 0, false, err
		}
		if ok {
			vm.resetAttemptState()
			if err := vm.makeMatchResult(cand, cand, cand+litLen, dst); err != nil {
				return 0, false, err
			}
			return cand, true, nil
		}
		cand++
	}
	return 0, false, nil
}

func (vm *vmExec) runPrefilterVMSearch(startOffset int, matchOpts matchOption, dst *Match) (int, bool, error) {
	subjLen := vm.subj.len()
	utf := (vm.pat.effOpts & optUTF) != 0
	s := &vm.pat.study
	anchored := (vm.pat.effOpts&optAnchored) != 0 || (matchOpts&matchAnchored) != 0 || s.isAnchored
	firstLine := !anchored && (vm.pat.effOpts&optFirstLine) != 0
	useStartLine := !anchored && s.isStartLine

	maxStart := subjLen
	if vm.hasOffLim && vm.offsetLim < maxStart {
		maxStart = vm.offsetLim
	}
	if s.minMatchLen > 0 && subjLen-s.minMatchLen < maxStart {
		maxStart = subjLen - s.minMatchLen
	}

	var firstCU, firstCU2 byte
	if s.hasFirstCU {
		firstCU = s.firstCU
		firstCU2 = s.firstCU2
	}
	var reqCU, reqCU2 byte
	if s.hasReqCU {
		reqCU = s.reqCU
		reqCU2 = s.reqCU2
	}

	prefix := s.literalPrefix
	substr := s.literalSubstr
	subMinOff := s.literalSubstrMinOff
	subMaxOff := s.literalSubstrMaxOff
	nextSubstrPos := -1
	memchrFoundFirstCU := -1
	memchrFoundFirstCU2 := -1
	reqCUPtr := startOffset - 1
	unlimited := vm.budget.unlimited
	var workMsg string
	if !unlimited {
		workMsg = vm.workErrMsg()
	}
	nl := vm.pat.effNewline
	skipMidCRLF := !vm.pat.hasCRorLF && (nl == NewlineCRLF || nl == NewlineAny || nl == NewlineAnyCRLF)
	subjBytes := vm.subj.b
	subjStr := vm.subj.s
	isBytes := vm.subj.isBytes
	fastSimpleStart := !anchored && !firstLine && len(prefix) == 0 && !useStartLine && (s.hasFirstCU || s.hasStartBits)
	fastScanEnd := subjLen
	if maxStart+1 < fastScanEnd {
		fastScanEnd = maxStart + 1
	}

	needsReset := vm.pat.needsAttemptReset
	if !needsReset {
		vm.resetAttemptState()
	}
	useLeadPossRepeat := vm.pat.hasLeadPossRepeat && !anchored && !firstLine && !useStartLine &&
		(matchOpts&(matchAnchored|matchNotEmpty|matchNotEmptyAtStart)) == 0
	progLen := uint32(len(vm.pat.prog))
	cand := startOffset
	skippedBytes := 0
	for cand <= maxStart {
		if !unlimited && !vm.budget.tryFastStep1() {
			if err := vm.budget.stepSlow(1, workMsg); err != nil {
				return 0, false, err
			}
		}

		// Jump to next literal prefix occurrence when unanchored and not constrained by firstLine,
		// otherwise run PCRE2's start-of-match candidate optimization.
		if fastSimpleStart {
			if s.hasFirstCU {
				if cand < fastScanEnd {
					var b byte
					if isBytes {
						b = subjBytes[cand]
					} else {
						b = subjStr[cand]
					}
					if b != firstCU && b != firstCU2 {
						var err error
						cand, err = prefilterFindFirstCU(vm, nil, cand+1, fastScanEnd, firstCU, firstCU2, &memchrFoundFirstCU, &memchrFoundFirstCU2)
						if err != nil {
							return 0, false, err
						}
					}
				}
				if cand > maxStart || cand >= subjLen {
					return 0, false, nil
				}
			} else {
				if cand < fastScanEnd {
					var b byte
					if isBytes {
						b = subjBytes[cand]
					} else {
						b = subjStr[cand]
					}
					if (s.startBits[b>>3] & (1 << (b & 7))) == 0 {
						var err error
						cand, err = prefilterFindStartBits(
							vm, nil, cand, fastScanEnd,
							&s.startBits, s.startBitsCount, s.startBitsBytes,
							&memchrFoundFirstCU, &memchrFoundFirstCU2,
						)
						if err != nil {
							return 0, false, err
						}
					}
				}
				if cand > maxStart || cand >= subjLen {
					return 0, false, nil
				}
			}
		} else if !anchored && !firstLine && len(prefix) > 0 {
			idx, err := vm.indexLiteralChunked(cand, maxStart+len(prefix), prefix)
			if err != nil {
				return 0, false, err
			}
			if idx < 0 || idx > maxStart {
				return 0, false, nil
			}
			if idx > cand {
				var cont bool
				cand, cont, err = vm.alignUTF8Candidate(idx, maxStart)
				if err != nil {
					return 0, false, err
				}
				if cont {
					continue
				}
				if skipMidCRLF && vm.isSkippedMidCRLF(cand, vm.startOff) {
					cand++
					if cand > maxStart {
						return 0, false, nil
					}
					continue
				}
			}
		} else {
			var ok bool
			var err error
			cand, ok, err = vm.advanceStartOfMatch(
				cand, subjLen, maxStart,
				anchored, firstLine, useStartLine, false, utf,
				firstCU, firstCU2,
				&memchrFoundFirstCU, &memchrFoundFirstCU2,
			)
			if err != nil {
				return 0, false, err
			}
			if !ok {
				return 0, false, nil
			}
		}

		// Verify mandatory literal substring exists at >= cand + subMinOff.
		if !anchored && !firstLine && len(substr) > 0 {
			reqFrom := cand + subMinOff
			if reqFrom+len(substr) > subjLen {
				return 0, false, nil
			}
			if nextSubstrPos < reqFrom {
				idx, err := vm.indexLiteralChunked(reqFrom, subjLen, substr)
				if err != nil {
					return 0, false, err
				}
				if idx < 0 {
					return 0, false, nil
				}
				nextSubstrPos = idx
			}
			if subMaxOff >= 0 && nextSubstrPos-subMaxOff > cand {
				var err error
				cand, _, err = vm.alignUTF8Candidate(nextSubstrPos-subMaxOff, maxStart)
				if err != nil {
					return 0, false, err
				}
				if skipMidCRLF && vm.isSkippedMidCRLF(cand, vm.startOff) {
					cand++
				}
				if cand > maxStart {
					return 0, false, nil
				}
				continue
			}
		}

		if subjLen-cand < s.minMatchLen {
			return 0, false, nil
		}

		if s.hasReqCU {
			pIdx := cand
			if s.hasFirstCU {
				pIdx++
			}
			if pIdx > reqCUPtr {
				hasReq, err := prefilterCheckReqCU(vm, nil, cand, pIdx, subjLen, anchored, reqCU, reqCU2, &reqCUPtr)
				if err != nil {
					return 0, false, err
				}
				if !hasReq {
					return 0, false, nil
				}
			}
		}

		if useLeadPossRepeat {
			cEnd, okLead, err := vm.stepLeadPossRepeat(cand, subjLen, utf, unlimited, workMsg)
			if err != nil {
				return 0, false, err
			}
			if okLead {
				if needsReset {
					vm.resetAttemptState()
				}
				endPos, matched, err := vm.runAttemptAt(1, progLen, cand, cEnd, 0, true)
				if err != nil {
					return 0, false, err
				}
				if matched {
					if err := vm.makeMatchResult(cand, vm.sc.startMatch, endPos, dst); err != nil {
						return 0, false, err
					}
					return cand, true, nil
				}
				if vm.committed {
					return 0, false, nil
				}
			}
			if cEnd >= subjLen {
				return 0, false, nil
			}
			cand = cEnd
		} else {
			if needsReset {
				vm.resetAttemptState()
			}
			endPos, matched, err := vm.runAttemptAt(0, progLen, cand, cand, 0, true)
			if err != nil {
				return 0, false, err
			}
			if matched {
				if err := vm.makeMatchResult(cand, vm.sc.startMatch, endPos, dst); err != nil {
					return 0, false, err
				}
				return cand, true, nil
			}
			if vm.committed {
				return 0, false, nil
			}
		}

		if anchored {
			break
		}
		if (unlimited || (!utf && vm.ctx == nil)) && !firstLine && !skipMidCRLF && vm.skipToPos <= cand {
			var next int
			if isBytes {
				next = advanceSimpleBumpalong(subjBytes, cand, subjLen, utf)
			} else {
				next = advanceSimpleBumpalong(subjStr, cand, subjLen, utf)
			}
			if next > maxStart {
				break
			}
			cand = next
			continue
		}

		var sz int
		var ok bool
		var err error
		cand, sz, ok, err = vm.nextBumpalongCandidate(cand, maxStart, anchored, firstLine, utf, workMsg)
		if err != nil {
			return 0, false, err
		}
		if !ok {
			break
		}
		if !unlimited {
			skippedBytes += sz
			if skippedBytes >= prefilterCancelWindow {
				skippedBytes = 0
				if vm.ctx != nil {
					if err := vm.ctx.Err(); err != nil {
						return 0, false, err
					}
				}
			}
		}
	}

	return 0, false, nil
}

func (vm *vmExec) runUnacceleratedVMSearch(startOffset int, matchOpts matchOption, dst *Match) (int, bool, error) {
	subjLen := vm.subj.len()
	utf := (vm.pat.effOpts & optUTF) != 0
	anchored := (vm.pat.effOpts&optAnchored) != 0 || (matchOpts&matchAnchored) != 0 || vm.pat.study.isAnchored
	firstLine := !anchored && (vm.pat.effOpts&optFirstLine) != 0
	unlimited := vm.budget.unlimited
	var workMsg string
	if !unlimited {
		workMsg = vm.workErrMsg()
	}
	nl := vm.pat.effNewline
	skipMidCRLF := !vm.pat.hasCRorLF && (nl == NewlineCRLF || nl == NewlineAny || nl == NewlineAnyCRLF)
	subjBytes := vm.subj.b
	subjStr := vm.subj.s
	isBytes := vm.subj.isBytes

	maxStart := subjLen
	if vm.hasOffLim && vm.offsetLim < maxStart {
		maxStart = vm.offsetLim
	}

	needsReset := vm.pat.needsAttemptReset
	if !needsReset {
		vm.resetAttemptState()
	}
	cand := startOffset
	for cand <= maxStart {
		if !unlimited && !vm.budget.tryFastStep1() {
			if err := vm.budget.stepSlow(1, workMsg); err != nil {
				return 0, false, err
			}
		}
		if needsReset {
			vm.resetAttemptState()
		}
		endPos, matched, err := vm.runAttemptAt(0, uint32(len(vm.pat.prog)), cand, cand, 0, true)
		if err != nil {
			return 0, false, err
		}
		if matched {
			if err := vm.makeMatchResult(cand, vm.sc.startMatch, endPos, dst); err != nil {
				return 0, false, err
			}
			return cand, true, nil
		}
		if vm.committed {
			return 0, false, nil
		}
		if anchored {
			break
		}
		if (unlimited || (!utf && vm.ctx == nil)) && !firstLine && !skipMidCRLF && vm.skipToPos <= cand {
			var next int
			if isBytes {
				next = advanceSimpleBumpalong(subjBytes, cand, subjLen, utf)
			} else {
				next = advanceSimpleBumpalong(subjStr, cand, subjLen, utf)
			}
			if next > maxStart {
				break
			}
			cand = next
			continue
		}

		var ok bool
		cand, _, ok, err = vm.nextBumpalongCandidate(cand, maxStart, anchored, firstLine, utf, workMsg)
		if err != nil {
			return 0, false, err
		}
		if !ok {
			break
		}
	}

	return 0, false, nil
}

func (vm *vmExec) alignUTF8Candidate(cand, maxStart int) (int, bool, error) {
	subjLen := vm.subj.len()
	if (vm.pat.effOpts&optUTF) != 0 && cand < subjLen && (vm.subj.at(cand)&0xC0) == 0x80 {
		msg := vm.workErrMsg()
		for cand <= maxStart && cand < subjLen && (vm.subj.at(cand)&0xC0) == 0x80 {
			if err := vm.budget.scanTick(msg); err != nil {
				return 0, false, err
			}
			cand++
		}
		return cand, true, nil
	}
	return cand, false, nil
}

func (vm *vmExec) advanceStartOfMatch(
	cand, subjEnd, maxStart int,
	anchored, firstLine, useStartLine, partial, utf bool,
	firstCU, firstCU2 byte,
	memchrFoundFirstCU, memchrFoundFirstCU2 *int,
) (int, bool, error) {
	s := &vm.pat.study
	scanEnd := subjEnd
	if firstLine {
		var err error
		scanEnd, err = prefilterFindFirstLineEnd(vm, nil, cand, subjEnd, vm.pat.effNewline, utf)
		if err != nil {
			return 0, false, err
		}
	} else if !partial && maxStart+1 < scanEnd {
		scanEnd = maxStart + 1
	}

	if anchored {
		if s.hasFirstCU || s.hasStartBits {
			ok := cand < scanEnd
			if ok {
				b := vm.subj.at(cand)
				ok = s.hasFirstCU && (b == firstCU || b == firstCU2)
				if !ok && s.hasStartBits {
					ok = (s.startBits[b>>3] & (1 << (b & 7))) != 0
				}
			}
			if !ok {
				return cand, false, nil
			}
		}
	} else if s.hasFirstCU {
		if cand >= scanEnd || (vm.subj.at(cand) != firstCU && vm.subj.at(cand) != firstCU2) {
			var err error
			cand, err = prefilterFindFirstCU(vm, nil, cand, scanEnd, firstCU, firstCU2, memchrFoundFirstCU, memchrFoundFirstCU2)
			if err != nil {
				return 0, false, err
			}
		}
		if !partial && cand >= subjEnd {
			return cand, false, nil
		}
	} else if useStartLine {
		if cand > vm.startOff {
			var err error
			cand, err = prefilterAdvanceStartLine(vm, nil, cand, scanEnd, vm.pat.effNewline, utf)
			if err != nil {
				return 0, false, err
			}
		}
	} else if s.hasStartBits {
		if cand >= scanEnd || !startBitsHas(&s.startBits, vm.subj.at(cand)) {
			var err error
			cand, err = prefilterFindStartBits(
				vm, nil, cand, scanEnd,
				&s.startBits, s.startBitsCount, s.startBitsBytes,
				memchrFoundFirstCU, memchrFoundFirstCU2,
			)
			if err != nil {
				return 0, false, err
			}
		}
		if !partial && cand >= subjEnd {
			return cand, false, nil
		}
	}

	if cand > maxStart {
		return cand, false, nil
	}
	return cand, true, nil
}

// advanceSimpleBumpalong advances one code unit (or one UTF-8 rune when utf is
// true) from cand when no budget, firstline, skipToPos, or mid-CRLF guard applies.
func advanceSimpleBumpalong[S ~[]byte | ~string](s S, cand, subjLen int, utf bool) int {
	next := cand + 1
	if utf {
		for next < subjLen && (s[next]&0xC0) == 0x80 {
			next++
		}
	}
	return next
}

func (vm *vmExec) isSkippedMidCRLF(cand, startOffset int) bool {
	nl := vm.pat.effNewline
	if nl != NewlineCRLF && nl != NewlineAny && nl != NewlineAnyCRLF {
		return false
	}
	if vm.pat.hasCRorLF || cand <= startOffset || cand >= vm.subj.len() {
		return false
	}
	return vm.subj.at(cand-1) == '\r' && vm.subj.at(cand) == '\n'
}

func (vm *vmExec) nextBumpalongCandidate(cand, maxStart int, anchored, firstLine, utf bool, workMsg string) (int, int, bool, error) {
	if anchored {
		return 0, 0, false, nil
	}
	if firstLine && matchNewlineBytesView(vm.subj, cand, vm.pat.effNewline, utf) > 0 {
		return 0, 0, false, nil
	}
	var next int
	if vm.skipToPos > cand {
		next = vm.skipToPos
	} else {
		next = cand + 1
		if utf {
			subjLen := vm.subj.len()
			for next < subjLen && (vm.subj.at(next)&0xC0) == 0x80 {
				if err := vm.budget.scanTick(workMsg); err != nil {
					return 0, 0, false, err
				}
				next++
			}
		}
	}
	if vm.isSkippedMidCRLF(next, vm.startOff) {
		next++
	}
	if next > maxStart {
		return 0, 0, false, nil
	}
	return next, next - cand, true, nil
}

func (vm *vmExec) unwindAbove(targetIdx int) error {
	sc := vm.sc
	for len(sc.frames) > targetIdx {
		f := sc.frames[len(sc.frames)-1]
		sc.frames = sc.frames[:len(sc.frames)-1]
		vm.restoreUndo(f.capUndoIdx, f.loopUndoIdx, f.srUndoIdx)
		switch f.kind {
		case btFrameRecurseEnter:
			if len(sc.recurseStack) > 0 {
				sc.recurseStack = sc.recurseStack[:len(sc.recurseStack)-1]
			}
		case btFrameRecurseExit:
			rf := sc.popSavedRecurseFrame(f.pos)
			if err := vm.pushRecurseFrame(rf); err != nil {
				return err
			}
		}
	}
	return nil
}

func (vm *vmExec) restoreCallerCaptures(rf recurseFrame, ignoreKeepGroups bool) (int, int, int, error) {
	sc := vm.sc
	sc.recurseStack = sc.recurseStack[:len(sc.recurseStack)-1]
	vm.nextUndoEpoch()

	exitCapIdx := len(sc.capLog)
	exitLoopIdx := len(sc.loopLog)
	exitSRIdx := len(sc.srLog)
	subCapTop := sc.captureTop
	var keepGroups []uint32
	if !ignoreKeepGroups && rf.scsSpecIdx > 0 {
		keepGroups = vm.pat.scsSpecs[rf.scsSpecIdx-1].groups
	}

	for i := exitCapIdx - 1; i >= rf.enterCapUndoIdx; i-- {
		u := sc.capLog[i]
		switch u.kind {
		case capUndoStart:
			if err := vm.appendCapUndoRaw(capUndo{
				val1: sc.groupStarts[u.slot],
				slot: u.slot,
				kind: capUndoStart,
			}); err != nil {
				return 0, 0, 0, err
			}
			sc.groupStarts[u.slot] = u.val1
		case capUndoSpan:
			if len(keepGroups) > 0 {
				if _, kept := slices.BinarySearch(keepGroups, uint32(u.slot)); kept {
					continue
				}
			}
			cur := sc.captures[u.slot]
			if err := vm.appendCapUndoRaw(capUndo{
				val1:       cur.Start,
				val2:       cur.End,
				slot:       u.slot,
				oldCapLast: sc.captureLast,
				oldCapTop:  sc.captureTop,
				kind:       capUndoSpan,
			}); err != nil {
				return 0, 0, 0, err
			}
			sc.captures[u.slot] = Span{Start: u.val1, End: u.val2}
			sc.captureLast = u.oldCapLast
			sc.captureTop = u.oldCapTop
		}
	}
	if len(keepGroups) > 0 {
		targetCapTop := rf.callerCapTop
		for _, g := range keepGroups {
			if uint16(g) >= subCapTop {
				break
			}
			if uint16(g)+1 > targetCapTop {
				targetCapTop = uint16(g) + 1
			}
		}
		if sc.captureLast != rf.callerCapLast || sc.captureTop != targetCapTop {
			cur0 := sc.captures[0]
			if err := vm.appendCapUndoRaw(capUndo{
				val1:       cur0.Start,
				val2:       cur0.End,
				slot:       0,
				oldCapLast: sc.captureLast,
				oldCapTop:  sc.captureTop,
				kind:       capUndoSpan,
			}); err != nil {
				return 0, 0, 0, err
			}
			sc.captureLast = rf.callerCapLast
			sc.captureTop = targetCapTop
		}
	}
	for i := exitLoopIdx - 1; i >= rf.enterLoopUndoIdx; i-- {
		u := sc.loopLog[i]
		if err := vm.appendLoopUndoRaw(loopUndo{
			slot:       u.slot,
			oldCount:   sc.loopCounts[u.slot],
			oldLastPos: sc.loopLastPos[u.slot],
		}); err != nil {
			return 0, 0, 0, err
		}
		sc.loopCounts[u.slot] = u.oldCount
		sc.loopLastPos[u.slot] = u.oldLastPos
	}
	for i := exitSRIdx - 1; i >= rf.enterSRUndoIdx; i-- {
		u := sc.srLog[i]
		if u.isNADepth {
			continue
		}
		if err := vm.appendSRUndoRaw(scriptRunUndo{
			slot:     u.slot,
			oldStart: sc.scriptRuns[u.slot],
		}); err != nil {
			return 0, 0, 0, err
		}
		sc.scriptRuns[u.slot] = u.oldStart
	}
	vm.nextUndoEpoch()
	return exitCapIdx, exitLoopIdx, exitSRIdx, nil
}

func (vm *vmExec) returnFromSubroutine() (uint32, error) {
	sc := vm.sc
	rf := sc.recurseStack[len(sc.recurseStack)-1]
	exitCapIdx, exitLoopIdx, exitSRIdx, err := vm.restoreCallerCaptures(rf, false)
	if err != nil {
		return 0, err
	}
	savedIdx, err := vm.pushSavedRecurseFrame(rf)
	if err != nil {
		return 0, err
	}
	if err := vm.pushFrame(btFrame{
		kind:        btFrameRecurseExit,
		pos:         savedIdx,
		capUndoIdx:  exitCapIdx,
		loopUndoIdx: exitLoopIdx,
		srUndoIdx:   exitSRIdx,
	}); err != nil {
		sc.savedRecurse = sc.savedRecurse[:savedIdx]
		return 0, err
	}
	return rf.returnPC, nil
}

func (vm *vmExec) findEnclosingRecurseEnter() int {
	stopIdx := 0
	if vm.negAssertBaseIdx > 0 {
		stopIdx = vm.negAssertBaseIdx
	}
	frames := vm.sc.frames
	subDepth := 0
	for i := len(frames) - 1; i >= stopIdx; i-- {
		switch frames[i].kind {
		case btFrameRecurseExit:
			subDepth++
		case btFrameRecurseEnter:
			if subDepth > 0 {
				subDepth--
			} else {
				return i
			}
		}
	}
	return -1
}

func (vm *vmExec) acceptFromSubroutine(baseFrameIdx int) (uint32, error) {
	sc := vm.sc
	rf := sc.recurseStack[len(sc.recurseStack)-1]
	if _, _, _, err := vm.restoreCallerCaptures(rf, true); err != nil {
		return 0, err
	}
	subDepth := 0
	for i := len(sc.frames) - 1; i >= baseFrameIdx; i-- {
		switch sc.frames[i].kind {
		case btFrameRecurseExit:
			subDepth++
		case btFrameRecurseEnter:
			if subDepth > 0 {
				subDepth--
			} else {
				sc.truncateFrames(i)
				return rf.returnPC, nil
			}
		}
	}
	return rf.returnPC, nil
}

func (vm *vmExec) backtrack(baseFrameIdx int, utf bool, pos int) (uint32, int, bool, error) {
	if pos > vm.lastUsedPos {
		vm.lastUsedPos = pos
	}
	sc := vm.sc
	for len(sc.frames) > baseFrameIdx {
		top := &sc.frames[len(sc.frames)-1]
		if top.kind == btFrameAtomProbe {
			vm.restoreUndo(top.capUndoIdx, top.loopUndoIdx, top.srUndoIdx)
			newPC := top.pc
			newPos := top.pos
			sc.frames = sc.frames[:len(sc.frames)-1]
			return newPC, newPos, true, nil
		}
		vm.calloutBacktracked = true
		vm.restoreUndo(top.capUndoIdx, top.loopUndoIdx, top.srUndoIdx)
		switch top.kind {
		case btFrameRepeat:
			repInst := vm.pat.prog[top.pc-1]
			if repInst.Op == opVReverse {
				if utf {
					_, sz := vm.subj.decodeRuneAt(top.pos)
					if sz <= 0 {
						sz = 1
					}
					top.pos += sz
				} else {
					top.pos++
				}
				newPos := top.pos
				newPC := top.pc
				if top.pos >= top.repMinPos {
					sc.frames = sc.frames[:len(sc.frames)-1]
				}
				return newPC, newPos, true, nil
			}
			spec := vm.pat.repeats[repInst.Arg]
			asciiOnly := (repInst.Flags & flagRepeatASCIIOnly) != 0
			if (repInst.Flags & flagLazy) != 0 {
				// Lazy repeat: try advancing by 1 item if within max and matching.
				var nextPos int
				var ok bool
				if (!utf || asciiOnly) && vm.partialMode == 0 && top.pos < vm.subj.end {
					if okLazy, handled := matchLazyByteRepeat(repInst.Op, spec, vm.pat, vm.subj.at(top.pos)); handled {
						ok = okLazy
						nextPos = top.pos + 1
						goto lazyDone
					}
				}
				{
					var err error
					nextPos, ok, err = vm.stepRepeatOnce(repInst.Op, spec, top.pos, utf)
					if err != nil {
						return 0, pos, false, err
					}
					if vm.hardPartialMatched {
						return 0, pos, false, vm.unwindAbove(baseFrameIdx)
					}
				}
			lazyDone:
				if !ok {
					sc.frames = sc.frames[:len(sc.frames)-1]
					continue
				}
				top.pos = nextPos
				newPC := top.pc
				if spec.max != unboundedRepeat {
					top.repStep++
					if top.repStep >= spec.max {
						sc.frames = sc.frames[:len(sc.frames)-1]
					}
				}
				return newPC, nextPos, true, nil
			}
			// Greedy repeat: shrink by 1 code unit (byte mode or ASCII-only UTF-8) or
			// 1 codepoint (UTF mode, exact inverse of decodeRuneInSpan) toward top.repMinPos.
			if utf && !asciiOnly {
				_, sz := vm.subj.decodeLastRuneInSpan(top.repMinPos, top.pos)
				top.pos -= sz
			} else {
				top.pos--
			}
			newPos := top.pos
			newPC := top.pc
			if top.pos <= top.repMinPos {
				sc.frames = sc.frames[:len(sc.frames)-1]
			}
			return newPC, newPos, true, nil

		case btFrameBranch:
			newPC := top.pc
			newPos := top.pos
			sc.frames = sc.frames[:len(sc.frames)-1]
			return newPC, newPos, true, nil

		case btFrameAlt:
			nextPC := top.pc
			nextPos := top.pos
			sc.frames = sc.frames[:len(sc.frames)-1]
			if nextPC == noAltPC {
				continue
			}
			return nextPC, nextPos, true, nil

		case btFrameMark, btFrameAssertNAEnter:
			sc.frames = sc.frames[:len(sc.frames)-1]
			continue

		case btFrameRecurseEnter:
			sc.frames = sc.frames[:len(sc.frames)-1]
			if len(sc.recurseStack) > 0 {
				sc.recurseStack = sc.recurseStack[:len(sc.recurseStack)-1]
			}
			continue

		case btFrameRecurseExit:
			rf := sc.popSavedRecurseFrame(top.pos)
			sc.frames = sc.frames[:len(sc.frames)-1]
			if err := vm.pushRecurseFrame(rf); err != nil {
				return 0, pos, false, err
			}
			continue

		case btFrameCommit:
			sc.frames = sc.frames[:len(sc.frames)-1]
			if recIdx := vm.findEnclosingRecurseEnter(); recIdx >= 0 {
				if recIdx >= baseFrameIdx {
					if err := vm.unwindAbove(recIdx + 1); err != nil {
						return 0, pos, false, err
					}
					continue
				}
				vm.abortRecurse = true
				return 0, pos, false, vm.unwindAbove(baseFrameIdx)
			}
			if vm.negAssertBaseIdx < 0 {
				vm.committed = true
			}
			vm.abortAttempt = true
			return 0, pos, false, vm.unwindAbove(baseFrameIdx)

		case btFramePrune:
			sc.frames = sc.frames[:len(sc.frames)-1]
			if recIdx := vm.findEnclosingRecurseEnter(); recIdx >= 0 {
				if recIdx >= baseFrameIdx {
					if err := vm.unwindAbove(recIdx + 1); err != nil {
						return 0, pos, false, err
					}
					continue
				}
				vm.abortRecurse = true
				return 0, pos, false, vm.unwindAbove(baseFrameIdx)
			}
			vm.abortAttempt = true
			return 0, pos, false, vm.unwindAbove(baseFrameIdx)

		case btFrameSkip:
			markIdx := top.markIdx
			skipPos := top.pos
			sc.frames = sc.frames[:len(sc.frames)-1]
			if markIdx >= 0 {
				wantMark := vm.pat.marks[markIdx]
				subDepth := 0
				foundMark := false
				stopIdx := 0
				if vm.negAssertBaseIdx > 0 {
					stopIdx = vm.negAssertBaseIdx
				}
				for i := len(sc.frames) - 1; i >= stopIdx; i-- {
					f := &sc.frames[i]
					if f.kind == btFrameRecurseExit {
						subDepth++
					} else if f.kind == btFrameRecurseEnter {
						if subDepth > 0 {
							subDepth--
						} else {
							break
						}
					} else if f.kind == btFrameMark && f.markIdx >= 0 {
						if bytes.Equal(vm.pat.marks[f.markIdx], wantMark) {
							foundMark = true
							skipPos = f.pos
							break
						}
					}
				}
				if !foundMark {
					continue
				}
			}
			if recIdx := vm.findEnclosingRecurseEnter(); recIdx >= 0 {
				if recIdx >= baseFrameIdx {
					if err := vm.unwindAbove(recIdx + 1); err != nil {
						return 0, pos, false, err
					}
					continue
				}
				vm.abortRecurse = true
				return 0, pos, false, vm.unwindAbove(baseFrameIdx)
			}
			if vm.negAssertBaseIdx < 0 {
				vm.skipToPos = skipPos
			}
			vm.abortAttempt = true
			return 0, pos, false, vm.unwindAbove(baseFrameIdx)

		case btFrameThen:
			targetAltID := top.altID
			sc.frames = sc.frames[:len(sc.frames)-1]
			subDepth := 0
			startNADepth := sc.naAssertDepth
			var resumedPC uint32
			var resumedPos int
			resumed := false
			for len(sc.frames) > baseFrameIdx {
				f := sc.frames[len(sc.frames)-1]
				sc.frames = sc.frames[:len(sc.frames)-1]
				vm.restoreUndo(f.capUndoIdx, f.loopUndoIdx, f.srUndoIdx)
				if f.kind == btFrameRecurseExit {
					subDepth++
					rf := sc.popSavedRecurseFrame(f.pos)
					if err := vm.pushRecurseFrame(rf); err != nil {
						return 0, pos, false, err
					}
					continue
				}
				if f.kind == btFrameRecurseEnter {
					if len(sc.recurseStack) > 0 {
						sc.recurseStack = sc.recurseStack[:len(sc.recurseStack)-1]
					}
					if subDepth > 0 {
						subDepth--
						continue
					}
					break
				}
				if subDepth == 0 && sc.naAssertDepth < startNADepth {
					break
				}
				if subDepth == 0 && targetAltID != 0 && f.kind == btFrameAlt && f.altID == targetAltID {
					if f.pc != noAltPC {
						resumedPC = f.pc
						resumedPos = f.pos
						resumed = true
					}
					break
				}
			}
			if resumed {
				return resumedPC, resumedPos, true, nil
			}
			continue
		}
	}
	vm.calloutBacktracked = true
	return 0, pos, false, nil
}

func (vm *vmExec) stepLeadPossRepeat(cand, subjLen int, utf, unlimited bool, workMsg string) (int, bool, error) {
	if !unlimited && !vm.budget.tryFastStep1() {
		if err := vm.budget.stepSlow(1, workMsg); err != nil {
			return 0, false, err
		}
	}
	inst0 := vm.pat.prog[0]
	spec := vm.pat.repeats[inst0.Arg]
	if !utf {
		cEnd, err := vm.stepRepeatSpan(inst0.Op, spec, cand, subjLen, spec.max)
		if err != nil {
			return 0, false, err
		}
		return cEnd, cEnd-cand >= int(spec.min), nil
	}
	var cEnd int
	var count uint32
	if spec.max == 0 {
		cEnd = cand
	} else if unlimited || vm.canFastBudgetSpan(cand, subjLen, spec.max) {
		if vm.subj.isBytes {
			cEnd, _, count = stepRepeatSpanUTFUnlimited(vm.subj.b[:subjLen], inst0, spec, cand, spec.max, spec.min, unlimited, vm)
		} else {
			cEnd, _, count = stepRepeatSpanUTFUnlimited(vm.subj.s[:subjLen], inst0, spec, cand, spec.max, spec.min, unlimited, vm)
		}
		if !unlimited {
			vm.chargeFastBudgetSpan(count, spec.max)
		}
	} else {
		var err error
		cEnd, _, count, err = vm.stepRepeatSpanBudgeted(inst0.Op, spec, cand, subjLen, spec.max, spec.min, true)
		if err != nil {
			return 0, false, err
		}
	}
	return cEnd, count >= spec.min, nil
}

func (vm *vmExec) runAttemptAt(startPC, stopPC uint32, attemptStartPos, startPos int, baseFrameIdx int, isTopLevel bool) (int, bool, error) {
	sc := vm.sc
	if isTopLevel {
		vm.attemptStartPos = attemptStartPos
		sc.startMatch = attemptStartPos
		vm.lastUsedPos = startPos
		vm.earliestUsedPos = attemptStartPos
		vm.hitEnd = false
		vm.hardPartialMatched = false
	}
	prog := vm.pat.prog
	pc := startPC
	pos := startPos
	subjLen := vm.subj.end
	subjBytes := vm.subj.b
	subjStr := vm.subj.s
	isBytes := vm.subj.isBytes
	utf := (vm.pat.effOpts & optUTF) != 0
	tbl := vm.pat.tables
	endAnchored := (vm.pat.effOpts&optEndAnchored) != 0 || (vm.matchOpts&matchEndAnchored) != 0
	baseRecurseIdx := len(sc.recurseStack)
	baseNADepth := sc.naAssertDepth
	unlimited := vm.budget.unlimited

	var workMsg string
	if !unlimited {
		workMsg = vm.workErrMsg()
	}

	for pc != stopPC || len(sc.recurseStack) > baseRecurseIdx {
		subjLen = vm.subj.end
		if !unlimited && !vm.budget.tryFastStep1() {
			if err := vm.budget.stepSlow(1, workMsg); err != nil {
				return 0, false, err
			}
		}
		inst := prog[pc]
		switch inst.Op {
		case opNop:
			pc++

		case opMatch:
			if len(sc.recurseStack) > baseRecurseIdx && sc.recurseStack[len(sc.recurseStack)-1].groupNum == 0 {
				var err error
				pc, err = vm.returnFromSubroutine()
				if err != nil {
					return 0, false, err
				}
				continue
			}
			if isTopLevel {
				if (vm.matchOpts&matchNotEmpty) != 0 && pos == sc.startMatch {
					goto doBacktrack
				}
				if (vm.matchOpts&matchNotEmptyAtStart) != 0 && sc.startMatch == vm.startOff && pos == sc.startMatch {
					goto doBacktrack
				}
				if endAnchored && pos != subjLen {
					goto doBacktrack
				}
				if sc.startMatch < vm.startOff || sc.startMatch > pos {
					if err := vm.checkTopLevelBackslashK(pos); err != nil {
						return 0, false, err
					}
				}
			}
			if pos > vm.lastUsedPos {
				vm.lastUsedPos = pos
			}
			return pos, true, nil

		case opJump:
			pc = inst.Arg

		case opSplit:
			if (inst.Flags & flagLazy) != 0 {
				if err := vm.pushBranchFrame(pc+1, pos, btFrameBranch); err != nil {
					return 0, false, err
				}
				pc = inst.Arg
			} else {
				if err := vm.pushBranchFrame(inst.Arg, pos, btFrameBranch); err != nil {
					return 0, false, err
				}
				pc++
			}

		case opLiteral:
			litLen := int(inst.Aux)
			lit := vm.pat.literals[inst.Arg : inst.Arg+uint32(litLen)]
			caseless := (inst.Flags & flagCaseless) != 0
			rem := subjLen - pos
			if rem < litLen {
				hasSub := len(vm.pat.groupEntryPC) > 0
				needPartial := vm.partialMode != 0 && (!utf || (lit[rem]&0xC0) != 0x80)
				if (needPartial || hasSub) && rem > 0 {
					matched, err := vm.matchLiteralPrefix(pos, lit[:rem], caseless, tbl, unlimited)
					if err != nil {
						return 0, false, err
					}
					if needPartial && matched == rem && vm.checkPartial(subjLen) {
						return 0, false, vm.unwindAbove(baseFrameIdx)
					}
					if hasSub {
						if utf {
							matched = clampLiteralPrefixUTF8(lit, matched)
						}
						pos += matched
					}
				} else if needPartial && rem == 0 && vm.checkPartial(subjLen) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			if unlimited {
				var okLit bool
				if !caseless {
					okLit = vm.matchLiteralExact(pos, lit)
				} else {
					okLit = vm.matchLiteralCaseless(pos, lit, tbl)
				}
				if !okLit {
					if len(vm.pat.groupEntryPC) > 0 {
						matched, _ := vm.matchLiteralPrefix(pos, lit, caseless, tbl, true)
						if utf {
							matched = clampLiteralPrefixUTF8(lit, matched)
						}
						pos += matched
					}
					goto doBacktrack
				}
			} else {
				matched, err := vm.matchLiteralPrefix(pos, lit, caseless, tbl, false)
				if err != nil {
					return 0, false, err
				}
				if matched < litLen {
					if len(vm.pat.groupEntryPC) > 0 {
						if utf {
							matched = clampLiteralPrefixUTF8(lit, matched)
						}
						pos += matched
					}
					goto doBacktrack
				}
			}
			pos += litLen
			pc++

		case opByte:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			var b byte
			if isBytes {
				b = subjBytes[pos]
			} else {
				b = subjStr[pos]
			}
			want := byte(inst.Arg)
			var match bool
			if (inst.Flags & flagCaseless) != 0 {
				match = tbl.lower[b] == tbl.lower[want]
			} else {
				match = b == want
			}
			if !match {
				goto doBacktrack
			}
			pos++
			pc++

		case opChar:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			var r rune
			var sz int
			if utf {
				r, sz = vm.subj.decodeRuneInSpan(pos, subjLen)
			} else if isBytes {
				r, sz = rune(subjBytes[pos]), 1
			} else {
				r, sz = rune(subjStr[pos]), 1
			}
			if !matchCharRune(rune(inst.Arg), (inst.Flags&flagCaseless) != 0, &tbl.lower, r) {
				goto doBacktrack
			}
			pos += sz
			pc++

		case opAnyByte:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			pos++
			pc++

		case opDot:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			if (inst.Flags & flagDotAll) == 0 {
				if vm.pat.effNewline == NewlineCRLF && pos+1 == subjLen && vm.subj.at(pos) == '\r' {
					if vm.noteHitEnd() {
						return 0, false, vm.unwindAbove(baseFrameIdx)
					}
				}
				if matchNewlineBytesView(vm.subj, pos, vm.pat.effNewline, utf) > 0 {
					goto doBacktrack
				}
			}
			if utf {
				_, sz := vm.subj.decodeRuneAt(pos)
				pos += sz
			} else {
				pos++
			}
			pc++

		case opBSR:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			if inst.Flags == 0 && vm.subj.at(pos) == '\r' && pos+1 >= subjLen {
				if vm.checkPartial(pos + 1) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
			}
			n := matchBSRBytesView(vm.subj, pos, vm.pat.effBSR, utf)
			if n <= 0 {
				goto doBacktrack
			}
			pos += n
			pc++

		case opCharProp:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			step, okProp := vm.matchCharPropAt(pos, inst.Aux, (inst.Flags&flagNegated) != 0, utf)
			if !okProp {
				goto doBacktrack
			}
			pos += step
			pc++

		case opUCPProp:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			var r rune
			var sz int
			if utf {
				r, sz = vm.subj.decodeRuneInSpan(pos, subjLen)
			} else if isBytes {
				r, sz = rune(subjBytes[pos]), 1
			} else {
				r, sz = rune(subjStr[pos]), 1
			}
			if ucp.MatchProperty(r, inst.Aux, uint16(inst.Arg)) == ((inst.Flags & flagNegated) != 0) {
				goto doBacktrack
			}
			pos += sz
			pc++

		case opClass:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			bitset := &vm.pat.classes[inst.Arg]
			if utf {
				r, sz := vm.subj.decodeRuneInSpan(pos, subjLen)
				if !matchClassRune(bitset, (inst.Flags&flagNegated) != 0, r) {
					goto doBacktrack
				}
				pos += sz
			} else {
				var b byte
				if isBytes {
					b = subjBytes[pos]
				} else {
					b = subjStr[pos]
				}
				if (bitset[b>>3] & (1 << (b & 7))) == 0 {
					goto doBacktrack
				}
				pos++
			}
			pc++

		case opXClass:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			var r rune
			var sz int
			if utf {
				r, sz = vm.subj.decodeRuneAt(pos)
			} else {
				r, sz = rune(vm.subj.at(pos)), 1
			}
			xc := &vm.pat.xclasses[inst.Arg]
			if !xc.matches(r) {
				goto doBacktrack
			}
			pos += sz
			pc++

		case opExtUni:
			if pos >= subjLen {
				if vm.checkPartial(pos) {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				goto doBacktrack
			}
			var firstR rune
			var firstSz int
			if utf {
				firstR, firstSz = vm.subj.decodeRuneAt(pos)
			} else {
				firstR, firstSz = rune(vm.subj.at(pos)), 1
			}
			nextPos, err := vm.matchExtUni(firstR, pos+firstSz, subjLen, utf)
			if err != nil {
				return 0, false, err
			}
			pos = nextPos
			if pos >= subjLen && vm.checkPartial(pos) {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			pc++

		case opScriptRunEnter:
			slot := inst.Aux
			if vm.hasUndoCheckpoint() {
				if err := vm.pushSRUndoSlot(slot, sc.scriptRuns[slot]); err != nil {
					return 0, false, err
				}
			}
			sc.scriptRuns[slot] = pos
			if int(slot)+1 > vm.dirtySR {
				vm.dirtySR = int(slot) + 1
			}
			pc++

		case opScriptRunCheck:
			slot := inst.Aux
			start := sc.scriptRuns[slot]
			okSR, err := vm.checkScriptRun(start, pos, utf)
			if err != nil {
				return 0, false, err
			}
			if !okSR {
				goto doBacktrack
			}
			pc++

		case opAnchor:
			okAnchor := vm.evalAnchor(inst.Aux, inst.Flags, pos, utf)
			if vm.hardPartialMatched {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			if !okAnchor {
				goto doBacktrack
			}
			pc++

		case opCaptureStart:
			slot := inst.Aux
			if vm.hasUndoCheckpoint() {
				if err := vm.pushCapUndoStart(slot, sc.groupStarts[slot]); err != nil {
					return 0, false, err
				}
			}
			sc.groupStarts[slot] = pos
			if int(slot)+1 > vm.dirtyGroupStarts {
				vm.dirtyGroupStarts = int(slot) + 1
			}
			pc++

		case opCaptureEnd:
			if len(sc.recurseStack) > baseRecurseIdx {
				rf := sc.recurseStack[len(sc.recurseStack)-1]
				if rf.groupNum == inst.Aux && int(rf.groupNum) < len(vm.pat.groupExitPC) && pc == vm.pat.groupExitPC[rf.groupNum] {
					var err error
					pc, err = vm.returnFromSubroutine()
					if err != nil {
						return 0, false, err
					}
					continue
				}
			}
			slot := inst.Aux
			if vm.hasUndoCheckpoint() {
				if err := vm.pushCapUndoSpan(slot, sc.captures[slot], sc.captureLast, sc.captureTop); err != nil {
					return 0, false, err
				}
			}
			sc.captures[slot] = NewSpan(sc.groupStarts[slot], pos)
			if int(slot)+1 > vm.dirtyCaptures {
				vm.dirtyCaptures = int(slot) + 1
			}
			sc.captureLast = slot
			if slot+1 > sc.captureTop {
				sc.captureTop = slot + 1
			}
			pc++

		case opCloseCap:
			if len(sc.recurseStack) == 0 {
				slot := inst.Aux
				if int(slot) < len(sc.groupStarts) && sc.groupStarts[slot] >= 0 {
					if vm.hasUndoCheckpoint() {
						if err := vm.pushCapUndoSpan(slot, sc.captures[slot], sc.captureLast, sc.captureTop); err != nil {
							return 0, false, err
						}
					}
					sc.captures[slot] = NewSpan(sc.groupStarts[slot], pos)
					if int(slot)+1 > vm.dirtyCaptures {
						vm.dirtyCaptures = int(slot) + 1
					}
					sc.captureLast = slot
					if slot+1 > sc.captureTop {
						sc.captureTop = slot + 1
					}
				}
			}
			pc++

		case opAtomicEnter:
			slot := inst.Aux
			if vm.hasUndoCheckpoint() {
				if err := vm.pushSRUndoSlot(slot, sc.scriptRuns[slot]); err != nil {
					return 0, false, err
				}
			}
			sc.scriptRuns[slot] = len(sc.frames)
			if int(slot)+1 > vm.dirtySR {
				vm.dirtySR = int(slot) + 1
			}
			pc++

		case opAtomicExit:
			slot := inst.Aux
			savedIdx := sc.scriptRuns[slot]
			if savedIdx >= baseFrameIdx && savedIdx < len(sc.frames) {
				sc.truncateFrames(savedIdx)
			}
			pc++

		case opRecurse:
			grp := inst.Aux
			if (vm.matchOpts & matchDisableRecurseLoopCheck) == 0 {
				for i := len(sc.recurseStack) - 1; i >= 0; i-- {
					rf := sc.recurseStack[i]
					if rf.groupNum == grp {
						if rf.entryPos == pos && rf.lastUsedPos == vm.lastUsedPos {
							return 0, false, &PatternRuntimeError{
								Kind:          RuntimeErrorRecurseLoop,
								SubjectOffset: pos,
								Message:       "nested recursion at the same subject position",
							}
						}
						break
					}
				}
			}
			rf := recurseFrame{
				returnPC:         pc + 1,
				scsSpecIdx:       inst.Arg,
				entryPos:         pos,
				lastUsedPos:      vm.lastUsedPos,
				enterCapUndoIdx:  len(sc.capLog),
				enterLoopUndoIdx: len(sc.loopLog),
				enterSRUndoIdx:   len(sc.srLog),
				groupNum:         grp,
				callerCapLast:    sc.captureLast,
				callerCapTop:     sc.captureTop,
			}
			if err := vm.pushRecurseFrame(rf); err != nil {
				return 0, false, err
			}
			if err := vm.pushFrame(btFrame{
				kind:        btFrameRecurseEnter,
				capUndoIdx:  len(sc.capLog),
				loopUndoIdx: len(sc.loopLog),
				srUndoIdx:   len(sc.srLog),
			}); err != nil {
				return 0, false, err
			}
			pc = vm.pat.groupEntryPC[grp]

		case opCond:
			spec := vm.pat.conds[inst.Aux]
			condTrue := false
			switch spec.kind {
			case condKindNumber, condKindName:
				for _, g := range spec.groups {
					if int(g) < len(sc.captures) && sc.captures[g].IsSet() {
						condTrue = true
						break
					}
				}
			case condKindRAny:
				condTrue = len(sc.recurseStack) > 0
			case condKindRNumber, condKindRName:
				if len(sc.recurseStack) > 0 {
					activeGrp := sc.recurseStack[len(sc.recurseStack)-1].groupNum
					for _, g := range spec.groups {
						if uint16(g) == activeGrp {
							condTrue = true
							break
						}
					}
				}
			case condKindTrue:
				condTrue = true
			case condKindFalse:
				condTrue = false
			}
			if condTrue {
				pc++
			} else {
				pc = inst.Arg
			}

		case opCondAssert:
			spec := vm.pat.conds[inst.Aux]
			slot := spec.slot
			savedPos := pos
			savedStartMatch := sc.startMatch
			oldSlot := sc.scriptRuns[slot]
			sc.scriptRuns[slot] = pos
			subBase := len(sc.frames)
			capIdx := len(sc.capLog)
			loopIdx := len(sc.loopLog)
			srIdx := len(sc.srLog)
			prevNegBase := vm.negAssertBaseIdx
			vm.negAssertBaseIdx = subBase
			vm.assertDepth++
			vm.nextUndoEpoch()
			_, okSub, err := vm.runAttemptAt(pc+1, spec.assertEndPC, pos, pos, subBase, false)
			vm.assertDepth--
			vm.negAssertBaseIdx = prevNegBase
			sc.scriptRuns[slot] = oldSlot
			sc.startMatch = savedStartMatch
			sc.truncateFrames(subBase)
			if !okSub {
				vm.restoreUndo(capIdx, loopIdx, srIdx)
			}
			if err != nil {
				return 0, false, err
			}
			if vm.hardPartialMatched {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			vm.calloutBacktracked = true
			if vm.committed {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			vm.abortAttempt = false
			pos = savedPos
			condTrue := okSub != ((inst.Flags & flagCondNegAssert) != 0)
			if condTrue {
				pc = spec.assertEndPC
			} else {
				pc = inst.Arg
			}

		case opMark:
			markIdx := int32(inst.Arg)
			if err := vm.pushFrame(btFrame{
				kind:        btFrameMark,
				pos:         pos,
				markIdx:     markIdx,
				capUndoIdx:  len(sc.capLog),
				loopUndoIdx: len(sc.loopLog),
				srUndoIdx:   len(sc.srLog),
			}); err != nil {
				return 0, false, err
			}
			if err := vm.recordMark(markIdx); err != nil {
				return 0, false, err
			}
			pc++

		case opFail:
			goto doBacktrack

		case opAccept:
			if (inst.Flags&flagAssertAccept) == 0 && len(sc.recurseStack) > baseRecurseIdx {
				var err error
				pc, err = vm.acceptFromSubroutine(baseFrameIdx)
				if err != nil {
					return 0, false, err
				}
				continue
			}
			if sc.naAssertDepth > baseNADepth {
				vm.calloutBacktracked = true
				subDepth := 0
				for i := len(sc.frames) - 1; i >= baseFrameIdx; i-- {
					switch sc.frames[i].kind {
					case btFrameRecurseExit:
						subDepth++
					case btFrameRecurseEnter:
						if subDepth > 0 {
							subDepth--
						}
					case btFrameAssertNAEnter:
						if subDepth == 0 && int(sc.frames[i].altID) == sc.naAssertDepth {
							sc.truncateFrames(i + 1)
							i = -1
						}
					}
				}
				pc = sc.naAssertExitPC
				continue
			}
			if isTopLevel {
				if (vm.matchOpts&matchNotEmpty) != 0 && pos == sc.startMatch {
					goto doBacktrack
				}
				if (vm.matchOpts&matchNotEmptyAtStart) != 0 && sc.startMatch == vm.startOff && pos == sc.startMatch {
					goto doBacktrack
				}
				if endAnchored && pos != subjLen {
					vm.abortAttempt = true
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				if sc.startMatch < vm.startOff || sc.startMatch > pos {
					if err := vm.checkTopLevelBackslashK(pos); err != nil {
						return 0, false, err
					}
				}
			} else {
				vm.calloutBacktracked = true
			}
			if pos > vm.lastUsedPos {
				vm.lastUsedPos = pos
			}
			return pos, true, nil

		case opCommit:
			markIdx := int32(inst.Arg)
			if err := vm.pushFrame(btFrame{
				kind:        btFrameCommit,
				pos:         pos,
				markIdx:     markIdx,
				capUndoIdx:  len(sc.capLog),
				loopUndoIdx: len(sc.loopLog),
				srUndoIdx:   len(sc.srLog),
			}); err != nil {
				return 0, false, err
			}
			if err := vm.recordMark(markIdx); err != nil {
				return 0, false, err
			}
			pc++

		case opPrune:
			markIdx := int32(inst.Arg)
			if err := vm.pushFrame(btFrame{
				kind:        btFramePrune,
				pos:         pos,
				markIdx:     markIdx,
				capUndoIdx:  len(sc.capLog),
				loopUndoIdx: len(sc.loopLog),
				srUndoIdx:   len(sc.srLog),
			}); err != nil {
				return 0, false, err
			}
			if err := vm.recordMark(markIdx); err != nil {
				return 0, false, err
			}
			pc++

		case opSkip:
			markIdx := int32(inst.Arg)
			if err := vm.pushFrame(btFrame{
				kind:        btFrameSkip,
				pos:         pos,
				markIdx:     markIdx,
				capUndoIdx:  len(sc.capLog),
				loopUndoIdx: len(sc.loopLog),
				srUndoIdx:   len(sc.srLog),
			}); err != nil {
				return 0, false, err
			}
			pc++

		case opThen:
			markIdx := int32(inst.Arg)
			if err := vm.pushFrame(btFrame{
				kind:        btFrameThen,
				pos:         pos,
				altID:       inst.Aux,
				markIdx:     markIdx,
				capUndoIdx:  len(sc.capLog),
				loopUndoIdx: len(sc.loopLog),
				srUndoIdx:   len(sc.srLog),
			}); err != nil {
				return 0, false, err
			}
			if err := vm.recordMark(markIdx); err != nil {
				return 0, false, err
			}
			pc++

		case opAltEnter:
			if err := vm.pushFrame(btFrame{
				kind:        btFrameAlt,
				pc:          inst.Arg,
				pos:         pos,
				altID:       inst.Aux,
				capUndoIdx:  len(sc.capLog),
				loopUndoIdx: len(sc.loopLog),
				srUndoIdx:   len(sc.srLog),
			}); err != nil {
				return 0, false, err
			}
			pc++

		case opLoopEnter:
			slot := inst.Aux
			spec := vm.pat.loops[inst.Arg]
			if vm.hasUndoCheckpoint() {
				if err := vm.pushLoopUndo(slot, sc.loopCounts[slot], sc.loopLastPos[slot]); err != nil {
					return 0, false, err
				}
			}
			sc.loopCounts[slot] = 0
			sc.loopLastPos[slot] = pos
			if int(slot)+1 > vm.dirtyLoops {
				vm.dirtyLoops = int(slot) + 1
			}
			if spec.min == 0 {
				if spec.lazy {
					if err := vm.pushBranchFrame(spec.bodyPC, pos, btFrameBranch); err != nil {
						return 0, false, err
					}
					pc = spec.exitPC
				} else {
					fk := btFrameBranch
					if spec.singleAtom {
						fk = btFrameAtomProbe
					}
					if err := vm.pushBranchFrame(spec.exitPC, pos, fk); err != nil {
						return 0, false, err
					}
					pc = spec.bodyPC
				}
			} else {
				pc = spec.bodyPC
			}

		case opLoopStep:
			slot := inst.Aux
			spec := vm.pat.loops[inst.Arg]
			oldCount := sc.loopCounts[slot]
			oldLastPos := sc.loopLastPos[slot]
			if vm.hasUndoCheckpoint() {
				if err := vm.pushLoopUndo(slot, oldCount, oldLastPos); err != nil {
					return 0, false, err
				}
			}
			newCount := oldCount + 1
			sc.loopCounts[slot] = newCount
			sc.loopLastPos[slot] = pos
			if int(slot)+1 > vm.dirtyLoops {
				vm.dirtyLoops = int(slot) + 1
			}

			if spec.possKetMin > 0 && newCount >= spec.possKetMin {
				vm.calloutBacktracked = true
			}
			if spec.singleAtom && !spec.lazy {
				if pos == oldLastPos && newCount >= spec.min {
					if len(sc.frames) > baseFrameIdx &&
						sc.frames[len(sc.frames)-1].kind == btFrameAtomProbe &&
						sc.frames[len(sc.frames)-1].pc == spec.exitPC {
						sc.frames = sc.frames[:len(sc.frames)-1]
					}
					pc = spec.exitPC
					continue
				}
				if len(sc.frames) > baseFrameIdx &&
					sc.frames[len(sc.frames)-1].kind == btFrameAtomProbe &&
					sc.frames[len(sc.frames)-1].pc == spec.exitPC {
					sc.frames[len(sc.frames)-1].kind = btFrameBranch
				}
			}

			if newCount < spec.min {
				pc = spec.bodyPC
				continue
			}
			if spec.max != unboundedRepeat && newCount >= spec.max {
				pc = spec.exitPC
				continue
			}
			// Zero-length match after reaching min repetitions breaks unbounded repeat loops
			// (matching PCRE2 OP_KETRMAX / OP_KETRMIN Feptr == P->eptr behavior).
			if spec.max == unboundedRepeat && pos == oldLastPos {
				pc = spec.exitPC
				continue
			}
			if spec.lazy {
				if err := vm.pushBranchFrame(spec.bodyPC, pos, btFrameBranch); err != nil {
					return 0, false, err
				}
				pc = spec.exitPC
			} else {
				fk := btFrameBranch
				if spec.singleAtom {
					fk = btFrameAtomProbe
				}
				if err := vm.pushBranchFrame(spec.exitPC, pos, fk); err != nil {
					return 0, false, err
				}
				pc = spec.bodyPC
			}

		case opSetSOM:
			if vm.hasUndoCheckpoint() {
				if err := vm.pushCapUndoSOM(sc.startMatch); err != nil {
					return 0, false, err
				}
			}
			sc.startMatch = pos
			pc++

		case opAssert:
			slot := inst.Aux
			savedPos := pos
			oldSlot := sc.scriptRuns[slot]
			sc.scriptRuns[slot] = pos
			subBase := len(sc.frames)
			vm.assertDepth++
			vm.nextUndoEpoch()
			_, okSub, err := vm.runAttemptAt(pc+1, inst.Arg, pos, pos, subBase, false)
			vm.assertDepth--
			sc.scriptRuns[slot] = oldSlot
			sc.truncateFrames(subBase)
			if err != nil {
				return 0, false, err
			}
			if vm.hardPartialMatched {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			if vm.abortRecurse {
				if recIdx := vm.findEnclosingRecurseEnter(); recIdx >= baseFrameIdx {
					vm.abortRecurse = false
					if err := vm.unwindAbove(recIdx + 1); err != nil {
						return 0, false, err
					}
					goto doBacktrack
				}
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			if vm.abortAttempt || vm.committed {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			if !okSub {
				goto doBacktrack
			}
			pos = savedPos
			pc = inst.Arg

		case opAssertNot:
			slot := inst.Aux
			savedPos := pos
			oldSlot := sc.scriptRuns[slot]
			sc.scriptRuns[slot] = pos
			subBase := len(sc.frames)
			capIdx := len(sc.capLog)
			loopIdx := len(sc.loopLog)
			srIdx := len(sc.srLog)
			prevNegBase := vm.negAssertBaseIdx
			vm.negAssertBaseIdx = subBase
			vm.assertDepth++
			vm.nextUndoEpoch()
			_, okSub, err := vm.runAttemptAt(pc+1, inst.Arg, pos, pos, subBase, false)
			vm.assertDepth--
			vm.negAssertBaseIdx = prevNegBase
			sc.scriptRuns[slot] = oldSlot
			sc.truncateFrames(subBase)
			vm.restoreUndo(capIdx, loopIdx, srIdx)
			if err != nil {
				return 0, false, err
			}
			if vm.hardPartialMatched {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			if vm.committed {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			vm.abortAttempt = false
			if okSub {
				goto doBacktrack
			}
			pos = savedPos
			pc = inst.Arg

		case opAssertEnterNA:
			slot := inst.Aux
			if err := vm.pushFrame(btFrame{
				kind:        btFrameAssertNAEnter,
				altID:       uint16(sc.naAssertDepth + 1),
				capUndoIdx:  len(sc.capLog),
				loopUndoIdx: len(sc.loopLog),
				srUndoIdx:   len(sc.srLog),
			}); err != nil {
				return 0, false, err
			}
			if err := vm.appendSRUndoRaw(
				scriptRunUndo{slot: slot, oldStart: sc.scriptRuns[slot]},
				scriptRunUndo{
					oldStart:     sc.naAssertDepth,
					oldEnd:       vm.subj.end,
					oldTrueEnd:   vm.trueSubjEnd,
					oldMatchOpts: vm.matchOpts,
					oldExitPC:    sc.naAssertExitPC,
					isNADepth:    true,
				},
			); err != nil {
				return 0, false, err
			}
			sc.scriptRuns[slot] = pos
			if int(slot)+1 > vm.dirtySR {
				vm.dirtySR = int(slot) + 1
			}
			sc.naAssertDepth++
			sc.naAssertExitPC = inst.Arg
			pc++

		case opAssertExitNA:
			slot := inst.Aux
			if err := vm.appendSRUndoRaw(
				scriptRunUndo{
					oldStart:     sc.naAssertDepth,
					oldEnd:       vm.subj.end,
					oldTrueEnd:   vm.trueSubjEnd,
					oldMatchOpts: vm.matchOpts,
					oldExitPC:    sc.naAssertExitPC,
					isNADepth:    true,
				},
			); err != nil {
				return 0, false, err
			}
			sc.naAssertDepth--
			if sc.naAssertDepth > 0 {
				for i := len(sc.srLog) - 2; i >= 0; i-- {
					u := sc.srLog[i]
					if u.isNADepth && u.oldStart == sc.naAssertDepth {
						sc.naAssertExitPC = u.oldExitPC
						break
					}
				}
			} else {
				sc.naAssertExitPC = 0
			}
			if pos > vm.lastUsedPos {
				vm.lastUsedPos = pos
			}
			pos = sc.scriptRuns[slot]
			pc++

		case opAssertEnterSCS:
			slot := inst.Aux
			spec := vm.pat.scsSpecs[inst.Arg]
			var sp Span
			found := false
			for _, g := range spec.groups {
				if int(g) < len(sc.captures) && sc.captures[g].IsSet() {
					sp = sc.captures[g]
					found = true
					break
				}
			}
			if !found {
				goto doBacktrack
			}
			if err := vm.pushFrame(btFrame{
				kind:        btFrameAssertNAEnter,
				altID:       uint16(sc.naAssertDepth + 1),
				capUndoIdx:  len(sc.capLog),
				loopUndoIdx: len(sc.loopLog),
				srUndoIdx:   len(sc.srLog),
			}); err != nil {
				return 0, false, err
			}
			if err := vm.appendSRUndoRaw(
				scriptRunUndo{slot: slot, oldStart: sc.scriptRuns[slot]},
				scriptRunUndo{slot: slot + 1, oldStart: sc.scriptRuns[slot+1]},
				scriptRunUndo{slot: slot + 2, oldStart: sc.scriptRuns[slot+2]},
				scriptRunUndo{
					oldStart:     sc.naAssertDepth,
					oldEnd:       vm.subj.end,
					oldTrueEnd:   vm.trueSubjEnd,
					oldMatchOpts: vm.matchOpts,
					oldExitPC:    sc.naAssertExitPC,
					isNADepth:    true,
				},
			); err != nil {
				return 0, false, err
			}
			sc.scriptRuns[slot] = pos
			sc.scriptRuns[slot+1] = vm.subj.end
			sc.scriptRuns[slot+2] = int(vm.matchOpts)
			if int(slot)+3 > vm.dirtySR {
				vm.dirtySR = int(slot) + 3
			}
			sc.naAssertDepth++
			sc.naAssertExitPC = spec.exitPC
			vm.matchOpts &^= matchNotEOL
			vm.updateEarliestUsedPos(sp.Start)
			pos = sp.Start
			vm.subj.end = sp.End
			vm.trueSubjEnd = sp.End
			pc++

		case opAssertExitSCS:
			slot := inst.Aux
			if err := vm.appendSRUndoRaw(
				scriptRunUndo{
					oldStart:     sc.naAssertDepth,
					oldEnd:       vm.subj.end,
					oldTrueEnd:   vm.trueSubjEnd,
					oldMatchOpts: vm.matchOpts,
					oldExitPC:    sc.naAssertExitPC,
					isNADepth:    true,
				},
			); err != nil {
				return 0, false, err
			}
			sc.naAssertDepth--
			sc.naAssertExitPC = 0
			for i := len(sc.srLog) - 2; i >= 0; i-- {
				u := sc.srLog[i]
				if u.isNADepth && u.oldStart == sc.naAssertDepth {
					sc.naAssertExitPC = u.oldExitPC
					vm.trueSubjEnd = u.oldTrueEnd
					break
				}
			}
			if pos > vm.lastUsedPos {
				vm.lastUsedPos = pos
			}
			pos = sc.scriptRuns[slot]
			vm.subj.end = sc.scriptRuns[slot+1]
			vm.matchOpts = matchOption(sc.scriptRuns[slot+2])
			pc++

		case opLookbehindCheck:
			if pos != sc.scriptRuns[inst.Aux] {
				goto doBacktrack
			}
			pc++

		case opReverse:
			targetPos := sc.scriptRuns[inst.Aux]
			k := int(inst.Arg)
			if !utf {
				if targetPos-vm.checkSubjOff < k {
					goto doBacktrack
				}
				pos = targetPos - k
				vm.updateEarliestUsedPos(pos)
				pc++
				continue
			}
			cur := targetPos
			okBack := true
			for i := 0; i < k; i++ {
				if err := vm.budget.scanTick(workMsg); err != nil {
					return 0, false, err
				}
				if cur <= vm.checkSubjOff {
					okBack = false
					break
				}
				_, sz := vm.subj.decodeLastRuneBefore(cur)
				if sz <= 0 {
					sz = 1
				}
				cur -= sz
			}
			if !okBack {
				goto doBacktrack
			}
			pos = cur
			vm.updateEarliestUsedPos(pos)
			pc++

		case opVReverse:
			targetPos := sc.scriptRuns[inst.Aux]
			spec := vm.pat.vreverses[inst.Arg]
			minChar := int(spec.minChar)
			maxChar := int(spec.maxChar)
			cur := targetPos
			limitPos := -1
			if minChar == 0 {
				limitPos = targetPos
			}
			steps := 0
			for steps < maxChar && cur > vm.checkSubjOff {
				if err := vm.budget.scanTick(workMsg); err != nil {
					return 0, false, err
				}
				if utf {
					_, sz := vm.subj.decodeLastRuneBefore(cur)
					if sz <= 0 {
						sz = 1
					}
					cur -= sz
				} else {
					cur--
				}
				steps++
				if steps == minChar {
					limitPos = cur
				}
			}
			if limitPos < 0 {
				goto doBacktrack
			}
			firstPos := cur
			if firstPos < limitPos {
				if err := vm.pushRepeatFrame(pc+1, firstPos, limitPos, 0); err != nil {
					return 0, false, err
				}
			}
			pos = firstPos
			vm.updateEarliestUsedPos(pos)
			pc++

		case opBackref:
			spec := vm.pat.backrefs[inst.Arg]
			var sp Span
			foundSet := false
			for _, g := range spec.groups {
				if int(g) < len(sc.captures) && sc.captures[g].IsSet() {
					sp = sc.captures[g]
					foundSet = true
					break
				}
			}
			if !foundSet {
				if (vm.pat.effOpts & optMatchUnsetBackref) != 0 {
					pc++
					continue
				}
				goto doBacktrack
			}
			if sp.End <= sp.Start {
				pc++
				continue
			}
			newPos, okRef, err := vm.matchBackrefAt(pos, sp.Start, sp.End, spec, utf)
			if err != nil {
				return 0, false, err
			}
			if vm.hardPartialMatched {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			if !okRef {
				goto doBacktrack
			}
			pos = newPos
			pc++

		case opRepeatByte, opRepeatChar, opRepeatDot, opRepeatProp, opRepeatUCPProp, opRepeatClass, opRepeatXClass:
			spec := vm.pat.repeats[inst.Arg]
			if (!utf || (inst.Flags&flagRepeatASCIIOnly) != 0) && vm.partialMode == 0 && (inst.Op == opRepeatClass || inst.Op == opRepeatProp) {
				lazy := (inst.Flags & flagLazy) != 0
				maxSteps := spec.max
				if lazy {
					maxSteps = spec.min
				}
				if unlimited || vm.canFastBudgetSpan(pos, subjLen, maxSteps) {
					var handled bool
					cur := pos
					// Kept inline here because runAttemptAt's size lowers Go's caller
					// inlining budget below stepRepeatClassFrom / stepRepeatPropFrom.
					if inst.Op == opRepeatClass {
						handled = true
						if maxSteps > 0 && pos < subjLen {
							limit := subjLen
							if maxSteps != unboundedRepeat && uint64(maxSteps) < uint64(subjLen-pos) {
								limit = pos + int(maxSteps)
							}
							bitset := &vm.pat.classes[spec.arg]
							if isBytes {
								for cur < limit {
									c := subjBytes[cur]
									if (bitset[c>>3] & (1 << (c & 7))) == 0 {
										break
									}
									cur++
								}
							} else {
								for cur < limit {
									c := subjStr[cur]
									if (bitset[c>>3] & (1 << (c & 7))) == 0 {
										break
									}
									cur++
								}
							}
						}
					} else if mask := charPropMask(spec.prop); mask != 0 {
						handled = true
						if maxSteps > 0 && pos < subjLen {
							limit := subjLen
							if maxSteps != unboundedRepeat && uint64(maxSteps) < uint64(subjLen-pos) {
								limit = pos + int(maxSteps)
							}
							props := &tbl.props
							neg := (spec.flags & flagNegated) != 0
							if isBytes {
								if !neg {
									for cur < limit && (props[subjBytes[cur]]&mask) != 0 {
										cur++
									}
								} else {
									for cur < limit && (props[subjBytes[cur]]&mask) == 0 {
										cur++
									}
								}
							} else {
								if !neg {
									for cur < limit && (props[subjStr[cur]]&mask) != 0 {
										cur++
									}
								} else {
									for cur < limit && (props[subjStr[cur]]&mask) == 0 {
										cur++
									}
								}
							}
						}
					}
					if handled {
						if !unlimited && maxSteps > 0 {
							vm.chargeFastBudgetSpanBytes(cur-pos, maxSteps)
						}
						minPos := pos + int(spec.min)
						if cur < minPos {
							pos = cur
							goto doBacktrack
						}
						if lazy {
							if spec.max > spec.min {
								if err := vm.pushRepeatFrame(pc+1, cur, cur, spec.min); err != nil {
									return 0, false, err
								}
							}
						} else if (inst.Flags&flagPossessive) == 0 && cur > minPos {
							if err := vm.pushRepeatFrame(pc+1, cur, minPos, 0); err != nil {
								return 0, false, err
							}
						}
						pos = cur
						pc++
						continue
					}
				}
			}
			if !utf {
				if (inst.Flags & flagLazy) != 0 {
					cur := pos
					if spec.min > 0 {
						var err error
						cur, err = vm.stepRepeatSpan(inst.Op, spec, pos, subjLen, spec.min)
						if err != nil {
							return 0, false, err
						}
						if vm.hardPartialMatched {
							return 0, false, vm.unwindAbove(baseFrameIdx)
						}
						if cur-pos < int(spec.min) {
							pos = cur
							goto doBacktrack
						}
					}
					if spec.max > spec.min {
						if err := vm.pushRepeatFrame(pc+1, cur, cur, spec.min); err != nil {
							return 0, false, err
						}
					}
					pos = cur
					pc++
					continue
				}

				cur, err := vm.stepRepeatSpan(inst.Op, spec, pos, subjLen, spec.max)
				if err != nil {
					return 0, false, err
				}
				if vm.hardPartialMatched {
					return 0, false, vm.unwindAbove(baseFrameIdx)
				}
				minPos := pos + int(spec.min)
				if cur < minPos {
					pos = cur
					goto doBacktrack
				}
				if (inst.Flags&flagPossessive) == 0 && cur > minPos {
					if err := vm.pushRepeatFrame(pc+1, cur, minPos, 0); err != nil {
						return 0, false, err
					}
				}
				pos = cur
				pc++
				continue
			}

			if (inst.Flags & flagLazy) != 0 {
				cur := pos
				if spec.min > 0 {
					var count uint32
					if unlimited || vm.canFastBudgetSpan(pos, subjLen, spec.min) {
						if isBytes {
							cur, _, count = stepRepeatSpanUTFUnlimited(subjBytes[:subjLen], inst, spec, pos, spec.min, 0, unlimited, vm)
						} else {
							cur, _, count = stepRepeatSpanUTFUnlimited(subjStr[:subjLen], inst, spec, pos, spec.min, 0, unlimited, vm)
						}
						if !unlimited {
							vm.chargeFastBudgetSpan(count, spec.min)
						}
					} else {
						var err error
						cur, _, count, err = vm.stepRepeatSpanBudgeted(inst.Op, spec, pos, subjLen, spec.min, 0, true)
						if err != nil {
							return 0, false, err
						}
					}
					if vm.hardPartialMatched {
						return 0, false, vm.unwindAbove(baseFrameIdx)
					}
					if count < spec.min {
						pos = cur
						goto doBacktrack
					}
				}
				if spec.max > spec.min {
					if err := vm.pushRepeatFrame(pc+1, cur, cur, spec.min); err != nil {
						return 0, false, err
					}
				}
				pos = cur
				pc++
				continue
			}

			var cur, minPos int
			var count uint32
			if spec.max == 0 {
				cur, minPos = pos, pos
			} else if unlimited || vm.canFastBudgetSpan(pos, subjLen, spec.max) {
				if isBytes {
					cur, minPos, count = stepRepeatSpanUTFUnlimited(subjBytes[:subjLen], inst, spec, pos, spec.max, spec.min, unlimited, vm)
				} else {
					cur, minPos, count = stepRepeatSpanUTFUnlimited(subjStr[:subjLen], inst, spec, pos, spec.max, spec.min, unlimited, vm)
				}
				if !unlimited {
					vm.chargeFastBudgetSpan(count, spec.max)
				}
			} else {
				var err error
				cur, minPos, count, err = vm.stepRepeatSpanBudgeted(inst.Op, spec, pos, subjLen, spec.max, spec.min, true)
				if err != nil {
					return 0, false, err
				}
			}
			if vm.hardPartialMatched {
				return 0, false, vm.unwindAbove(baseFrameIdx)
			}
			if count < spec.min {
				pos = cur
				goto doBacktrack
			}
			if (inst.Flags&flagPossessive) == 0 && cur > minPos {
				if err := vm.pushRepeatFrame(pc+1, cur, minPos, 0); err != nil {
					return 0, false, err
				}
			}
			pos = cur
			pc++

		case opRepeatExtUni:
			nextPos, shouldBT, done, err := vm.execRepeatExtUni(inst, pc, pos, subjLen, baseFrameIdx, utf, unlimited, workMsg)
			if err != nil || done {
				return 0, false, err
			}
			pos = nextPos
			if shouldBT {
				goto doBacktrack
			}
			pc++

		case opCallout:
			if vm.calloutHandler == nil {
				pc++
				continue
			}
			spec := vm.pat.callouts[inst.Arg]
			vm.calloutState.captureTop = int(sc.captureTop)
			vm.calloutState.captureLast = int(sc.captureLast)
			vm.calloutState.captures = sc.captures
			if vm.activeMark >= 0 && int(vm.activeMark) < len(vm.pat.marks) {
				vm.calloutState.hasMark = true
				vm.calloutState.markBytes = vm.pat.marks[vm.activeMark]
			} else {
				vm.calloutState.hasMark = false
				vm.calloutState.markBytes = nil
			}
			vm.calloutState.neverBacktrack = len(sc.frames) == baseFrameIdx
			vm.calloutState.backtrackOccurred = vm.calloutBacktracked
			vm.calloutState.startMatchChanged = vm.calloutStartMatch
			vm.calloutBacktracked = false
			vm.calloutStartMatch = false

			action, abortErr := vm.calloutState.invoke(vm.ctx, vm.calloutHandler, spec, vm.attemptStartPos, pos)
			if abortErr != nil {
				_ = vm.unwindAbove(baseFrameIdx)
				return 0, false, abortErr
			}
			if action.IsFail() {
				goto doBacktrack
			}
			pc++
		}
		continue

	doBacktrack:
		nFrames := len(sc.frames)
		if nFrames == baseFrameIdx {
			if pos > vm.lastUsedPos {
				vm.lastUsedPos = pos
			}
			vm.calloutBacktracked = true
			return 0, false, nil
		}
		top := &sc.frames[nFrames-1]
		switch top.kind {
		case btFrameRepeat:
			repInst := prog[top.pc-1]
			if repInst.Op != opVReverse && (!utf || (repInst.Flags&flagRepeatASCIIOnly) != 0) {
				if (repInst.Flags & flagLazy) == 0 {
					if pos > vm.lastUsedPos {
						vm.lastUsedPos = pos
					}
					vm.calloutBacktracked = true
					if len(sc.capLog) > top.capUndoIdx || len(sc.loopLog) > top.loopUndoIdx || len(sc.srLog) > top.srUndoIdx {
						vm.restoreUndo(top.capUndoIdx, top.loopUndoIdx, top.srUndoIdx)
					}
					newPos := top.pos - 1
					pc = top.pc
					pos = newPos
					if newPos <= top.repMinPos {
						sc.frames = sc.frames[:nFrames-1]
					} else {
						top.pos = newPos
					}
					continue
				}
				if vm.partialMode == 0 && top.pos < subjLen && (repInst.Op == opRepeatClass || repInst.Op == opRepeatProp) {
					spec := vm.pat.repeats[repInst.Arg]
					var b byte
					if isBytes {
						b = subjBytes[top.pos]
					} else {
						b = subjStr[top.pos]
					}
					if okLazy, handled := matchLazyByteRepeat(repInst.Op, spec, vm.pat, b); handled {
						if pos > vm.lastUsedPos {
							vm.lastUsedPos = pos
						}
						vm.calloutBacktracked = true
						if len(sc.capLog) > top.capUndoIdx || len(sc.loopLog) > top.loopUndoIdx || len(sc.srLog) > top.srUndoIdx {
							vm.restoreUndo(top.capUndoIdx, top.loopUndoIdx, top.srUndoIdx)
						}
						if !okLazy {
							sc.frames = sc.frames[:nFrames-1]
							goto doBacktrack
						}
						nextPos := top.pos + 1
						pc = top.pc
						pos = nextPos
						if spec.max != unboundedRepeat {
							top.repStep++
							if top.repStep >= spec.max {
								sc.frames = sc.frames[:nFrames-1]
							} else {
								top.pos = nextPos
							}
						} else {
							top.pos = nextPos
						}
						continue
					}
				}
			}
		case btFrameBranch:
			if pos > vm.lastUsedPos {
				vm.lastUsedPos = pos
			}
			vm.calloutBacktracked = true
			if len(sc.capLog) > top.capUndoIdx || len(sc.loopLog) > top.loopUndoIdx || len(sc.srLog) > top.srUndoIdx {
				vm.restoreUndo(top.capUndoIdx, top.loopUndoIdx, top.srUndoIdx)
			}
			pc = top.pc
			pos = top.pos
			sc.frames = sc.frames[:nFrames-1]
			continue
		}
		var btOK bool
		var btErr error
		pc, pos, btOK, btErr = vm.backtrack(baseFrameIdx, utf, pos)
		if btErr != nil || !btOK {
			return 0, false, btErr
		}
	}

	if pos > vm.lastUsedPos {
		vm.lastUsedPos = pos
	}
	return pos, true, nil
}

func (vm *vmExec) matchLiteralExact(pos int, lit string) bool {
	if vm.subj.isBytes {
		return string(vm.subj.b[pos:pos+len(lit)]) == lit
	}
	return vm.subj.s[pos:pos+len(lit)] == lit
}

func (vm *vmExec) matchLiteralCaseless(pos int, lit string, tbl *Tables) bool {
	lower := &tbl.lower
	n := len(lit)
	if vm.subj.isBytes {
		b := vm.subj.b[pos : pos+n]
		for i := 0; i < n; i++ {
			if lower[b[i]] != lit[i] {
				return false
			}
		}
		return true
	}
	s := vm.subj.s[pos : pos+n]
	for i := 0; i < n; i++ {
		if lower[s[i]] != lit[i] {
			return false
		}
	}
	return true
}

// clampLiteralPrefixUTF8 backs matched down to the preceding UTF-8 lead byte when
// lit[matched] is a continuation byte, so only complete matched runes advance lastUsedPos.
func clampLiteralPrefixUTF8(lit string, matched int) int {
	if matched > 0 && matched < len(lit) && (lit[matched]&0xC0) == 0x80 {
		matched--
		for matched > 0 && (lit[matched]&0xC0) == 0x80 {
			matched--
		}
	}
	return matched
}

// matchLiteralPrefix matches lit at pos and returns the number of leading matching
// bytes. Under a bounded ExecPolicy (!unlimited), each byte past the first charges
// checkLimitsAndCancel(1) so long literal prefix scans remain bounded and cancellable.
func (vm *vmExec) matchLiteralPrefix(pos int, lit string, caseless bool, tbl *Tables, unlimited bool) (int, error) {
	n := len(lit)
	if n == 0 {
		return 0, nil
	}
	if unlimited {
		matched := 0
		if !caseless {
			if vm.subj.isBytes {
				b := vm.subj.b[pos : pos+n]
				for matched < n && b[matched] == lit[matched] {
					matched++
				}
			} else {
				s := vm.subj.s[pos : pos+n]
				for matched < n && s[matched] == lit[matched] {
					matched++
				}
			}
		} else {
			lower := &tbl.lower
			if vm.subj.isBytes {
				b := vm.subj.b[pos : pos+n]
				for matched < n && lower[b[matched]] == lit[matched] {
					matched++
				}
			} else {
				s := vm.subj.s[pos : pos+n]
				for matched < n && lower[s[matched]] == lit[matched] {
					matched++
				}
			}
		}
		return matched, nil
	}
	if !caseless {
		for i := 0; i < n; i++ {
			if i > 0 {
				if err := vm.checkLimitsAndCancel(1); err != nil {
					return i, err
				}
			}
			if vm.subj.at(pos+i) != lit[i] {
				return i, nil
			}
		}
		return n, nil
	}
	lower := &tbl.lower
	for i := 0; i < n; i++ {
		if i > 0 {
			if err := vm.checkLimitsAndCancel(1); err != nil {
				return i, err
			}
		}
		if lower[vm.subj.at(pos+i)] != lit[i] {
			return i, nil
		}
	}
	return n, nil
}

func (vm *vmExec) matchExtUni(firstR rune, eptr, subjLen int, utf bool) (int, error) {
	if n := vm.subj.len(); subjLen > n {
		subjLen = n
	}
	if eptr >= subjLen {
		return eptr, nil
	}
	lgb := ucp.InitialGbProp(firstR)
	var nextR rune
	if b1 := vm.subj.at(eptr); !utf || b1 < 0x80 {
		nextR = rune(b1)
	} else {
		nextR, _ = vm.subj.decodeRuneInSpan(eptr, subjLen)
	}
	if _, breaks := ucp.GraphemeBreaksBefore(lgb, nextR); breaks {
		if !vm.budget.unlimited {
			if err := vm.budget.scanTick(vm.workErrMsg()); err != nil {
				return 0, err
			}
		}
		return eptr, nil
	}
	return vm.matchExtUniSlow(firstR, eptr, subjLen, utf)
}

func (vm *vmExec) matchExtUniSlow(firstR rune, eptr, subjLen int, utf bool) (int, error) {
	if vm.budget.unlimited {
		nextPos, _, _ := ucp.MatchExtUni(nil, vm.subj.toUCPSubject(utf), firstR, eptr, vm.checkSubjOff, subjLen, 0, ^uint64(0))
		return nextPos, nil
	}
	oldTicks := vm.budget.scanTicks
	limitTick := ucp.ScanTickLimit(oldTicks, vm.budget.eff.workLimited, vm.budget.workUsed, vm.budget.eff.maxWork)
	nextPos, endTicks, st := ucp.MatchExtUni(vm.budget.ctx, vm.subj.toUCPSubject(utf), firstR, eptr, vm.checkSubjOff, subjLen, oldTicks, limitTick)
	if err := vm.finishUCPScan(oldTicks, endTicks, st); err != nil {
		return 0, err
	}
	return nextPos, nil
}

func (vm *vmExec) checkScriptRun(start, end int, utf bool) (bool, error) {
	if vm.budget.unlimited {
		ok, _, _ := ucp.CheckScriptRun(nil, vm.subj.toUCPSubject(utf), start, end, 0, ^uint64(0))
		return ok, nil
	}
	oldTicks := vm.budget.scanTicks
	limitTick := ucp.ScanTickLimit(oldTicks, vm.budget.eff.workLimited, vm.budget.workUsed, vm.budget.eff.maxWork)
	ok, endTicks, st := ucp.CheckScriptRun(vm.budget.ctx, vm.subj.toUCPSubject(utf), start, end, oldTicks, limitTick)
	if err := vm.finishUCPScan(oldTicks, endTicks, st); err != nil {
		return false, err
	}
	return ok, nil
}

func (vm *vmExec) finishUCPScan(oldTicks uint32, endTicks uint64, st ucp.ScanStatus) error {
	steps := (endTicks >> 6) - (uint64(oldTicks) >> 6)
	vm.budget.scanTicks = uint32(endTicks)
	if st == ucp.ScanCancelled {
		if steps > 0 {
			vm.budget.workUsed = addUint64Sat(vm.budget.workUsed, steps)
		}
		return vm.budget.ctx.Err()
	}
	if steps > 0 {
		if err := vm.budget.step(steps, vm.workErrMsg()); err != nil {
			return err
		}
	}
	if st == ucp.ScanWorkLimit {
		return vm.budget.workLimitError(vm.workErrMsg())
	}
	return nil
}

func (vm *vmExec) matchBackrefAt(pos, refStart, refEnd int, spec backrefSpec, utf bool) (int, bool, error) {
	subjLen := vm.subj.len()
	refLen := refEnd - refStart
	tbl := vm.pat.tables
	ucpMode := (vm.pat.effOpts & optUCP) != 0

	if (spec.flags & flagCaseless) == 0 {
		for i := 0; i < refLen; i++ {
			if pos+i >= subjLen {
				vm.checkPartial(pos + i)
				return pos, false, nil
			}
			if (i & 63) == 63 {
				if err := vm.checkLimitsAndCancel(1); err != nil {
					return pos, false, err
				}
			}
			if vm.subj.at(refStart+i) != vm.subj.at(pos+i) {
				return pos, false, nil
			}
		}
		return pos + refLen, true, nil
	}

	turkish := (spec.caseless & charTurkishCasing) != 0
	restrict := (spec.caseless & charCaselessRestrict) != 0

	if !utf && !ucpMode && !turkish {
		for i := 0; i < refLen; i++ {
			if pos+i >= subjLen {
				vm.checkPartial(pos + i)
				return pos, false, nil
			}
			if (i & 63) == 63 {
				if err := vm.checkLimitsAndCancel(1); err != nil {
					return pos, false, err
				}
			}
			b1 := vm.subj.at(refStart + i)
			b2 := vm.subj.at(pos + i)
			if restrict && (b1 < 128) != (b2 < 128) {
				return pos, false, nil
			}
			if tbl.ToLower(b1) != tbl.ToLower(b2) {
				return pos, false, nil
			}
		}
		return pos + refLen, true, nil
	}

	refCur := refStart
	cur := pos
	step := 0
	for refCur < refEnd {
		if cur >= subjLen {
			vm.checkPartial(cur)
			return pos, false, nil
		}
		if (step & 63) == 63 {
			if err := vm.checkLimitsAndCancel(1); err != nil {
				return pos, false, err
			}
		}
		step++
		var c, d rune
		var cSz, dSz int
		if utf {
			c, cSz = vm.subj.decodeRuneInSpan(refCur, refEnd)
			d, dSz = vm.subj.decodeRuneAt(cur)
		} else {
			c, cSz = rune(vm.subj.at(refCur)), 1
			d, dSz = rune(vm.subj.at(cur)), 1
		}
		refCur += cSz
		cur += dSz
		if c == d {
			continue
		}
		if restrict && (c < 128) != (d < 128) {
			return pos, false, nil
		}
		if turkish {
			if ucp.IsAnyI(c) || ucp.IsAnyI(d) {
				if !(ucp.IsAnyI(c) && ucp.IsAnyI(d) && ucp.IsDottedI(c) == ucp.IsDottedI(d)) {
					return pos, false, nil
				}
				continue
			}
		}
		if !utf && !ucpMode {
			if tbl.ToLower(byte(c)) != tbl.ToLower(byte(d)) {
				return pos, false, nil
			}
			continue
		}
		if ucp.OtherCase(c) == d {
			continue
		}
		rec := ucp.Lookup(c)
		if rec.Caseset != 0 && ucp.MatchProperty(d, ucp.PTClist, uint16(rec.Caseset)) {
			continue
		}
		return pos, false, nil
	}
	return cur, true, nil
}

func stepRepeatClassFrom[S ~[]byte | ~string](s S, bitset *[32]byte) int {
	_ = bitset[0]
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (bitset[c>>3] & (1 << (c & 7))) == 0 {
			return i
		}
	}
	return len(s)
}

func stepRepeatByteFrom[S ~[]byte | ~string](s S, ch byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] != ch {
			return i
		}
	}
	return len(s)
}

func stepRepeatByteCaselessFrom[S ~[]byte | ~string](s S, lower *[256]byte, want byte) int {
	_ = lower[0]
	for i := 0; i < len(s); i++ {
		if lower[s[i]] != want {
			return i
		}
	}
	return len(s)
}

func stepRepeatPropFrom[S ~[]byte | ~string](s S, props *[256]charProp, mask charProp, negated bool) int {
	_ = props[0]
	if !negated {
		for i := 0; i < len(s); i++ {
			if (props[s[i]] & mask) == 0 {
				return i
			}
		}
		return len(s)
	}
	for i := 0; i < len(s); i++ {
		if (props[s[i]] & mask) != 0 {
			return i
		}
	}
	return len(s)
}

// charPropMask returns the non-zero table charProp bitmask for propDigit,
// propSpace, or propWord, or 0 for other properties.
func charPropMask(prop uint16) charProp {
	switch prop {
	case propDigit:
		return charDigit
	case propSpace:
		return charSpace
	case propWord:
		return charWord
	default:
		return 0
	}
}

func matchLazyByteRepeat(op opCode, spec repeatSpec, pat *Pattern, b byte) (ok, handled bool) {
	if op == opRepeatClass {
		return (pat.classes[spec.arg][b>>3] & (1 << (b & 7))) != 0, true
	}
	if op == opRepeatProp {
		if mask := charPropMask(spec.prop); mask != 0 {
			return ((pat.tables.props[b] & mask) != 0) != ((spec.flags & flagNegated) != 0), true
		}
	}
	return false, false
}

// matchCharPropByte evaluates a non-UTF character property (\d, \s, \w, \h, \v) on one byte.
func matchCharPropByte(prop uint16, props *[256]charProp, b byte, negated bool) bool {
	var m bool
	switch prop {
	case propDigit:
		m = (props[b] & charDigit) != 0
	case propSpace:
		m = (props[b] & charSpace) != 0
	case propWord:
		m = (props[b] & charWord) != 0
	case propHSpace:
		m = isByteHSpace(b)
	case propVSpace:
		m = isByteVSpace(b)
	}
	return m != negated
}

// matchCharPropRune evaluates a UTF-without-UCP character property (\d, \s, \w, \h, \v) on one rune.
func matchCharPropRune(prop uint16, props *[256]charProp, r rune, negated bool) bool {
	var m bool
	switch prop {
	case propDigit:
		// In UTF mode without UCP (REQ-compat-utf-ucp-orthogonality), \d uses the 8-bit table.
		m = r < 256 && (props[byte(r)]&charDigit) != 0
	case propSpace:
		m = r < 256 && (props[byte(r)]&charSpace) != 0
	case propWord:
		m = r < 256 && (props[byte(r)]&charWord) != 0
	case propHSpace:
		m = ucp.IsHSpace(r)
	case propVSpace:
		m = ucp.IsVSpace(r)
	}
	return m != negated
}

// matchClassRune evaluates an 8-bit class bitset plus negatedHigh flag against one rune.
func matchClassRune(bitset *[32]byte, negatedHigh bool, r rune) bool {
	if r < 256 {
		b := byte(r)
		return (bitset[b>>3] & (1 << (b & 7))) != 0
	}
	return negatedHigh
}

//go:noinline
func matchCharRuneCaseless(want rune, lower *[256]byte, r rune) bool {
	if want < 128 {
		return r < 0x80 && lower[byte(r)] == lower[byte(want)]
	}
	return r == want || r == ucp.OtherCase(want)
}

// matchCharRune evaluates an exact or 2-partner caseless character atom against one rune.
func matchCharRune(want rune, caseless bool, lower *[256]byte, r rune) bool {
	if !caseless {
		return r == want
	}
	return matchCharRuneCaseless(want, lower, r)
}

func (vm *vmExec) stepRepeatSpanBudgeted(
	op opCode,
	spec repeatSpec,
	start, subjLen int,
	maxSteps, wantMin uint32,
	utf bool,
) (cur, minPos int, count uint32, err error) {
	cur = start
	minPos = start
	unbounded := maxSteps == unboundedRepeat
	for unbounded || count < maxSteps {
		if err := vm.checkLimitsAndCancel(1); err != nil {
			return cur, minPos, count, err
		}
		nextPos, ok, err := vm.stepRepeatOnce(op, spec, cur, utf)
		if err != nil {
			return cur, minPos, count, err
		}
		if !ok {
			return cur, minPos, count, nil
		}
		cur = nextPos
		count++
		if count == wantMin {
			minPos = cur
		}
	}
	return cur, minPos, count, nil
}

func stepRepeatSpanUnlimited[S ~[]byte | ~string](
	s S,
	op opCode,
	spec repeatSpec,
	cur, subjLen int,
	vm *vmExec,
) int {
	limit := len(s)
	switch op {
	case opRepeatClass:
		return cur + stepRepeatClassFrom(s[cur:], &vm.pat.classes[spec.arg])

	case opRepeatXClass:
		xc := &vm.pat.xclasses[spec.arg]
		for cur < limit {
			b := s[cur]
			if ((xc.bitset[b>>3] & (1 << (b & 7))) != 0) == xc.negated {
				return cur
			}
			cur++
		}

	case opRepeatByte:
		ch := byte(spec.arg)
		if (spec.flags & flagCaseless) == 0 {
			return cur + stepRepeatByteFrom(s[cur:], ch)
		}
		lower := &vm.pat.tables.lower
		return cur + stepRepeatByteCaselessFrom(s[cur:], lower, lower[ch])

	case opRepeatChar:
		want := rune(spec.arg)
		if (spec.flags & flagCaseless) == 0 {
			if want < 256 {
				return cur + stepRepeatByteFrom(s[cur:], byte(want))
			}
			return cur
		}
		if want < 128 {
			lower := &vm.pat.tables.lower
			return cur + stepRepeatByteCaselessFrom(s[cur:], lower, lower[byte(want)])
		}
		other := ucp.OtherCase(want)
		for cur < limit {
			r := rune(s[cur])
			if r != want && r != other {
				return cur
			}
			cur++
		}

	case opRepeatUCPProp:
		ptype := spec.prop
		pdata := uint16(spec.arg)
		negated := (spec.flags & flagNegated) != 0
		for cur < limit {
			if ucp.MatchProperty(rune(s[cur]), ptype, pdata) == negated {
				return cur
			}
			cur++
		}

	case opRepeatProp:
		negated := (spec.flags & flagNegated) != 0
		props := &vm.pat.tables.props
		if mask := charPropMask(spec.prop); mask != 0 {
			return cur + stepRepeatPropFrom(s[cur:], props, mask, negated)
		}
		for cur < limit {
			if !matchCharPropByte(spec.prop, props, s[cur], negated) {
				return cur
			}
			cur++
		}

	case opRepeatDot:
		if (spec.flags & flagDotAll) != 0 {
			return limit
		}
		nl := vm.pat.effNewline
		if nl == NewlineLF || nl == NewlineDefault {
			if idx := vm.subj.indexByteBetween(cur, limit, '\n'); idx >= 0 {
				return idx
			}
			return limit
		}
		for cur < limit {
			if nl == NewlineCRLF && cur+1 == subjLen && s[cur] == '\r' {
				if vm.noteHitEnd() {
					return cur
				}
			}
			if matchNewlineBytesView(vm.subj, cur, nl, false) > 0 {
				return cur
			}
			cur++
		}
	}
	return cur
}

func (vm *vmExec) stepRepeatSpan(op opCode, spec repeatSpec, cur, subjLen int, maxSteps uint32) (int, error) {
	if maxSteps == 0 {
		return cur, nil
	}
	unlimited := vm.budget.unlimited
	if !unlimited && !vm.canFastBudgetSpan(cur, subjLen, maxSteps) {
		endCur, _, _, err := vm.stepRepeatSpanBudgeted(op, spec, cur, subjLen, maxSteps, 0, false)
		return endCur, err
	}
	start := cur
	rem := subjLen - cur
	if rem < 0 {
		rem = 0
	}
	needEOF := maxSteps == unboundedRepeat || uint64(maxSteps) > uint64(rem)
	limit := subjLen
	if !needEOF {
		limit = cur + int(maxSteps)
	}
	if cur < limit {
		if vm.subj.isBytes {
			cur = stepRepeatSpanUnlimited(vm.subj.b[:limit], op, spec, cur, subjLen, vm)
		} else {
			cur = stepRepeatSpanUnlimited(vm.subj.s[:limit], op, spec, cur, subjLen, vm)
		}
	}
	if !unlimited {
		vm.chargeFastBudgetSpanBytes(cur-start, maxSteps)
	}
	if needEOF && cur >= limit {
		vm.checkPartial(cur)
	}
	return cur, nil
}

// stepRepeatUCPPropUTF scans a contiguous UTF-8 span matching a UCP property
// without budget/cancellation overhead. Splitting it into its own small frame
// avoids register spills from unrelated repeater ops, while hoisting the five
// hot ucp.Lookup property kinds avoids a per-rune switch inside tight UCP loops
// and keeps ucp.DecodeTwoByteRune inlined at each call site.
func stepRepeatUCPPropUTF[S ~[]byte | ~string](
	s S,
	ptype, pdata uint16,
	negated bool,
	start int,
	maxSteps, wantMin uint32,
) (cur, minPos int, count uint32) {
	cur = start
	minPos = start
	subjLen := len(s)
	unbounded := maxSteps == unboundedRepeat
	switch ptype {
	case ucp.PTGC:
		for cur < subjLen && (unbounded || count < maxSteps) {
			var r rune
			var sz int
			if b0 := s[cur]; b0 < 0x80 {
				r, sz = rune(b0), 1
			} else if b0 < 0xE0 {
				r, sz = ucp.DecodeTwoByteRune(s[cur:], b0)
			} else {
				r, sz = ucp.Decode34ByteRune(s[cur:])
			}
			if (uint16(ucp.Lookup(r).Category()) == pdata) == negated {
				return cur, minPos, count
			}
			cur += sz
			count++
			if count == wantMin {
				minPos = cur
			}
		}
	case ucp.PTSC:
		for cur < subjLen && (unbounded || count < maxSteps) {
			var r rune
			var sz int
			if b0 := s[cur]; b0 < 0x80 {
				r, sz = rune(b0), 1
			} else if b0 < 0xE0 {
				r, sz = ucp.DecodeTwoByteRune(s[cur:], b0)
			} else {
				r, sz = ucp.Decode34ByteRune(s[cur:])
			}
			if (uint16(ucp.Lookup(r).Script) == pdata) == negated {
				return cur, minPos, count
			}
			cur += sz
			count++
			if count == wantMin {
				minPos = cur
			}
		}
	case ucp.PTSCX:
		for cur < subjLen && (unbounded || count < maxSteps) {
			var r rune
			var sz int
			if b0 := s[cur]; b0 < 0x80 {
				r, sz = rune(b0), 1
			} else if b0 < 0xE0 {
				r, sz = ucp.DecodeTwoByteRune(s[cur:], b0)
			} else {
				r, sz = ucp.Decode34ByteRune(s[cur:])
			}
			if ucp.Lookup(r).HasScriptX(pdata) == negated {
				return cur, minPos, count
			}
			cur += sz
			count++
			if count == wantMin {
				minPos = cur
			}
		}
	case ucp.PTPC:
		for cur < subjLen && (unbounded || count < maxSteps) {
			var r rune
			var sz int
			if b0 := s[cur]; b0 < 0x80 {
				r, sz = rune(b0), 1
			} else if b0 < 0xE0 {
				r, sz = ucp.DecodeTwoByteRune(s[cur:], b0)
			} else {
				r, sz = ucp.Decode34ByteRune(s[cur:])
			}
			if (uint16(ucp.Lookup(r).Chartype) == pdata) == negated {
				return cur, minPos, count
			}
			cur += sz
			count++
			if count == wantMin {
				minPos = cur
			}
		}
	case ucp.PTBool:
		for cur < subjLen && (unbounded || count < maxSteps) {
			var r rune
			var sz int
			if b0 := s[cur]; b0 < 0x80 {
				r, sz = rune(b0), 1
			} else if b0 < 0xE0 {
				r, sz = ucp.DecodeTwoByteRune(s[cur:], b0)
			} else {
				r, sz = ucp.Decode34ByteRune(s[cur:])
			}
			if ucp.Lookup(r).HasBoolProp(pdata) == negated {
				return cur, minPos, count
			}
			cur += sz
			count++
			if count == wantMin {
				minPos = cur
			}
		}
	default:
		for cur < subjLen && (unbounded || count < maxSteps) {
			var r rune
			var sz int
			if b0 := s[cur]; b0 < 0x80 {
				r, sz = rune(b0), 1
			} else if b0 < 0xE0 {
				r, sz = ucp.DecodeTwoByteRune(s[cur:], b0)
			} else {
				r, sz = ucp.Decode34ByteRune(s[cur:])
			}
			if ucp.MatchProperty(r, ptype, pdata) == negated {
				return cur, minPos, count
			}
			cur += sz
			count++
			if count == wantMin {
				minPos = cur
			}
		}
	}
	return cur, minPos, count
}

// stepRepeatXClassUTF scans a contiguous UTF-8 span matching an extended class
// with an inline ASCII bitset fast path and inlined ucp.DecodeTwoByteRune.
func stepRepeatXClassUTF[S ~[]byte | ~string](
	s S,
	xc *xclassSpec,
	start int,
	maxSteps, wantMin uint32,
) (cur, minPos int, count uint32) {
	cur = start
	minPos = start
	subjLen := len(s)
	unbounded := maxSteps == unboundedRepeat
	for cur < subjLen && (unbounded || count < maxSteps) {
		b0 := s[cur]
		if b0 < 0x80 {
			if ((xc.bitset[b0>>3] & (1 << (b0 & 7))) != 0) == xc.negated {
				return cur, minPos, count
			}
			cur++
			count++
			if count == wantMin {
				minPos = cur
			}
			continue
		}
		var r rune
		var sz int
		if b0 < 0xE0 {
			r, sz = ucp.DecodeTwoByteRune(s[cur:], b0)
		} else {
			r, sz = ucp.Decode34ByteRune(s[cur:])
		}
		if !xc.matches(r) {
			return cur, minPos, count
		}
		cur += sz
		count++
		if count == wantMin {
			minPos = cur
		}
	}
	return cur, minPos, count
}

func stepRepeatSpanUTFUnlimited[S ~[]byte | ~string](
	s S,
	in inst,
	spec repeatSpec,
	start int,
	maxSteps, wantMin uint32,
	unlimited bool,
	vm *vmExec,
) (cur, minPos int, count uint32) {
	op := in.Op
	asciiOnly := (in.Flags & flagRepeatASCIIOnly) != 0
	cur = start
	minPos = start
	subjLen := len(s)
	unbounded := maxSteps == unboundedRepeat

	switch op {
	case opRepeatUCPProp:
		cur, minPos, count = stepRepeatUCPPropUTF(s, spec.prop, uint16(spec.arg), (spec.flags&flagNegated) != 0, start, maxSteps, wantMin)
		if cur >= subjLen && (unbounded || count < maxSteps) {
			vm.checkPartial(cur)
		}
		return cur, minPos, count

	case opRepeatXClass:
		cur, minPos, count = stepRepeatXClassUTF(s, &vm.pat.xclasses[spec.arg], start, maxSteps, wantMin)
		if cur >= subjLen && (unbounded || count < maxSteps) {
			vm.checkPartial(cur)
		}
		return cur, minPos, count
	}

	var (
		negated     bool
		bitset      *[32]byte
		negatedHigh bool
		props       *[256]charProp
		propMask    charProp
		want, other rune
		dotAll      bool
		dotFastJump bool
		nl          NewlineMode
	)

	switch op {
	case opRepeatClass:
		bitset = &vm.pat.classes[spec.arg]
		if asciiOnly {
			if cur < subjLen {
				limit := subjLen
				if !unbounded && uint64(maxSteps) < uint64(subjLen-cur) {
					limit = cur + int(maxSteps)
				}
				cur += stepRepeatClassFrom(s[cur:limit], bitset)
				count = uint32(cur - start)
				if count >= wantMin {
					minPos = start + int(wantMin)
				}
			}
			if cur >= subjLen && (unbounded || count < maxSteps) {
				vm.checkPartial(cur)
			}
			return cur, minPos, count
		}
		negatedHigh = (spec.flags & flagNegated) != 0

	case opRepeatChar:
		want = rune(spec.arg)
		caseless := (spec.flags & flagCaseless) != 0
		if want < 0x80 {
			if cur < subjLen {
				limit := subjLen
				if !unbounded && uint64(maxSteps) < uint64(subjLen-cur) {
					limit = cur + int(maxSteps)
				}
				if !caseless {
					cur += stepRepeatByteFrom(s[cur:limit], byte(want))
				} else {
					lower := &vm.pat.tables.lower
					cur += stepRepeatByteCaselessFrom(s[cur:limit], lower, lower[byte(want)])
				}
				count = uint32(cur - start)
				if count >= wantMin {
					minPos = start + int(wantMin)
				}
			}
			if cur >= subjLen && (unbounded || count < maxSteps) {
				vm.checkPartial(cur)
			}
			return cur, minPos, count
		}
		other = want
		if caseless {
			other = ucp.OtherCase(want)
		}

	case opRepeatProp:
		negated = (spec.flags & flagNegated) != 0
		props = &vm.pat.tables.props
		propMask = charPropMask(spec.prop)
		if asciiOnly {
			if cur < subjLen {
				limit := subjLen
				if !unbounded && uint64(maxSteps) < uint64(subjLen-cur) {
					limit = cur + int(maxSteps)
				}
				cur += stepRepeatPropFrom(s[cur:limit], props, propMask, false)
				count = uint32(cur - start)
				if count >= wantMin {
					minPos = start + int(wantMin)
				}
			}
			if cur >= subjLen && (unbounded || count < maxSteps) {
				vm.checkPartial(cur)
			}
			return cur, minPos, count
		}

	case opRepeatDot:
		dotAll = (spec.flags & flagDotAll) != 0
		nl = vm.pat.effNewline
		dotFastJump = unlimited && unbounded && (dotAll || nl == NewlineLF || nl == NewlineDefault)
		if dotFastJump && wantMin == 0 {
			if dotAll {
				cur = subjLen
			} else if cur < subjLen {
				if idx := vm.subj.indexByteBetween(cur, subjLen, '\n'); idx >= 0 {
					return idx, minPos, count
				}
				cur = subjLen
			}
			if cur >= subjLen {
				vm.checkPartial(cur)
			}
			return cur, minPos, count
		}
	}

	for cur < subjLen && (unbounded || count < maxSteps) {
		b0 := s[cur]
		var r rune
		var sz int
		if b0 < 0x80 {
			r, sz = rune(b0), 1
		} else if b0 < 0xE0 {
			r, sz = ucp.DecodeTwoByteRune(s[cur:], b0)
		} else {
			r, sz = ucp.Decode34ByteRune(s[cur:])
		}
		var ok bool
		switch op {
		case opRepeatClass:
			ok = matchClassRune(bitset, negatedHigh, r)
		case opRepeatChar:
			ok = r == want || r == other
		case opRepeatProp:
			if propMask != 0 {
				ok = (r < 256 && (props[byte(r)]&propMask) != 0) != negated
			} else {
				ok = matchCharPropRune(spec.prop, props, r, negated)
			}
		case opRepeatDot:
			if !dotAll {
				if nl == NewlineCRLF && cur+1 == subjLen && b0 == '\r' {
					if vm.noteHitEnd() {
						return cur, minPos, count
					}
				}
				if matchNewlineBytesView(vm.subj, cur, nl, true) > 0 {
					return cur, minPos, count
				}
			}
			ok = true
		}
		if !ok {
			return cur, minPos, count
		}
		cur += sz
		count++
		if count == wantMin {
			minPos = cur
			if dotFastJump {
				if dotAll {
					cur = subjLen
					break
				}
				if cur < subjLen {
					if idx := vm.subj.indexByteBetween(cur, subjLen, '\n'); idx >= 0 {
						return idx, minPos, count
					}
					cur = subjLen
				}
				break
			}
		}
	}

	if cur >= subjLen && (unbounded || count < maxSteps) {
		vm.checkPartial(cur)
	}
	return cur, minPos, count
}

type extUniCursor struct {
	r     rune
	sz    int
	lgb   uint16
	valid bool
}

func (c *extUniCursor) step(vm *vmExec, cur, subjLen int, utf, unlimited bool, workMsg string) (nextPos, eptr int, err error) {
	var firstR rune
	var firstSz int
	var lgb uint16
	if c.valid {
		firstR, firstSz, lgb = c.r, c.sz, c.lgb
		c.valid = false
	} else {
		if utf {
			firstR, firstSz = vm.subj.decodeRuneInSpan(cur, subjLen)
		} else {
			firstR, firstSz = rune(vm.subj.at(cur)), 1
		}
		lgb = ucp.InitialGbProp(firstR)
	}
	eptr = cur + firstSz
	if eptr >= subjLen {
		return eptr, eptr, nil
	}
	var nextR rune
	var nextSz int
	if b1 := vm.subj.at(eptr); !utf || b1 < 0x80 {
		nextR, nextSz = rune(b1), 1
	} else {
		nextR, nextSz = vm.subj.decodeRuneInSpan(eptr, subjLen)
	}
	if rgb, breaks := ucp.GraphemeBreaksBefore(lgb, nextR); breaks {
		if !unlimited {
			if err := vm.budget.scanTick(workMsg); err != nil {
				return 0, 0, err
			}
		}
		c.r, c.sz, c.lgb, c.valid = nextR, nextSz, rgb, true
		return eptr, eptr, nil
	}
	nextPos, err = vm.matchExtUniSlow(firstR, eptr, subjLen, utf)
	return nextPos, eptr, err
}

func (vm *vmExec) execRepeatExtUni(
	inst inst,
	pc uint32,
	pos, subjLen, baseFrameIdx int,
	utf, unlimited bool,
	workMsg string,
) (nextOut int, shouldBacktrack, hardPartialDone bool, err error) {
	spec := vm.pat.repeats[inst.Arg]
	if (inst.Flags & flagLazy) != 0 {
		cur := pos
		if spec.min > 0 {
			var count uint32
			cur, count, err = vm.stepRepeatSpanExtUni(pos, subjLen, spec.min, utf)
			if err != nil {
				return 0, false, false, err
			}
			if vm.hardPartialMatched {
				return 0, false, true, vm.unwindAbove(baseFrameIdx)
			}
			if count < spec.min {
				return cur, true, false, nil
			}
		}
		if spec.max > spec.min {
			if err := vm.pushRepeatFrame(pc+1, cur, cur, spec.min); err != nil {
				return 0, false, false, err
			}
		}
		return cur, false, false, nil
	}
	if (inst.Flags & flagPossessive) != 0 {
		cur, count, err := vm.stepRepeatSpanExtUni(pos, subjLen, spec.max, utf)
		if err != nil {
			return 0, false, false, err
		}
		if vm.hardPartialMatched {
			return 0, false, true, vm.unwindAbove(baseFrameIdx)
		}
		if count < spec.min {
			return cur, true, false, nil
		}
		return cur, false, false, nil
	}

	cur := pos
	if spec.min > 0 {
		var count uint32
		cur, count, err = vm.stepRepeatSpanExtUni(pos, subjLen, spec.min, utf)
		if err != nil {
			return 0, false, false, err
		}
		if vm.hardPartialMatched {
			return 0, false, true, vm.unwindAbove(baseFrameIdx)
		}
		if count < spec.min {
			return cur, true, false, nil
		}
	}
	minPos := cur
	count := spec.min
	allSingleRune := true
	var cursor extUniCursor
	for spec.max == unboundedRepeat || count < spec.max {
		if cur >= subjLen {
			if !unlimited {
				if err := vm.checkLimitsAndCancel(1); err != nil {
					return 0, false, false, err
				}
			}
			if vm.checkPartial(cur) {
				return 0, false, true, vm.unwindAbove(baseFrameIdx)
			}
			break
		}
		if !unlimited {
			if err := vm.checkLimitsAndCancel(1); err != nil {
				return 0, false, false, err
			}
		}
		nextPos, eptr, err := cursor.step(vm, cur, subjLen, utf, unlimited, workMsg)
		if err != nil {
			return 0, false, false, err
		}
		if allSingleRune {
			if nextPos > eptr {
				if cur > minPos {
					if err := vm.pushRepeatFrame(pc+1, cur, minPos, 1); err != nil {
						return 0, false, false, err
					}
				}
				allSingleRune = false
				if err := vm.pushBranchFrame(pc+1, cur, btFrameBranch); err != nil {
					return 0, false, false, err
				}
			}
		} else {
			if err := vm.pushBranchFrame(pc+1, cur, btFrameBranch); err != nil {
				return 0, false, false, err
			}
		}
		cur = nextPos
		count++
		if cur >= subjLen && vm.checkPartial(cur) {
			return 0, false, true, vm.unwindAbove(baseFrameIdx)
		}
	}
	if allSingleRune && cur > minPos {
		if err := vm.pushRepeatFrame(pc+1, cur, minPos, 1); err != nil {
			return 0, false, false, err
		}
	}
	return cur, false, false, nil
}

func (vm *vmExec) stepRepeatSpanExtUni(start, subjLen int, maxSteps uint32, utf bool) (cur int, count uint32, err error) {
	cur = start
	if maxSteps == 0 {
		return cur, 0, nil
	}
	if n := vm.subj.len(); subjLen > n {
		subjLen = n
	}
	unbounded := maxSteps == unboundedRepeat
	unlimited := vm.budget.unlimited
	var workMsg string
	if !unlimited {
		workMsg = vm.workErrMsg()
	}
	var cursor extUniCursor
	for unbounded || count < maxSteps {
		if cur >= subjLen {
			if !unlimited {
				if err := vm.checkLimitsAndCancel(1); err != nil {
					return cur, count, err
				}
			}
			vm.checkPartial(cur)
			return cur, count, nil
		}
		if !unlimited {
			if err := vm.checkLimitsAndCancel(1); err != nil {
				return cur, count, err
			}
		}
		var nextPos int
		nextPos, _, err = cursor.step(vm, cur, subjLen, utf, unlimited, workMsg)
		if err != nil {
			return cur, count, err
		}
		cur = nextPos
		count++
		if cur >= subjLen && vm.checkPartial(cur) {
			return cur, count, nil
		}
	}
	return cur, count, nil
}

func (vm *vmExec) stepRepeatOnce(op opCode, spec repeatSpec, pos int, utf bool) (int, bool, error) {
	subjLen := vm.subj.len()
	if pos >= subjLen {
		vm.checkPartial(pos)
		return pos, false, nil
	}
	switch op {
	case opRepeatByte:
		b := vm.subj.at(pos)
		want := byte(spec.arg)
		if (spec.flags & flagCaseless) != 0 {
			if vm.pat.tables.ToLower(b) != vm.pat.tables.ToLower(want) {
				return pos, false, nil
			}
		} else if b != want {
			return pos, false, nil
		}
		return pos + 1, true, nil

	case opRepeatChar:
		var r rune
		var sz int
		if utf {
			r, sz = vm.subj.decodeRuneInSpan(pos, subjLen)
		} else {
			r, sz = rune(vm.subj.at(pos)), 1
		}
		if !matchCharRune(rune(spec.arg), (spec.flags&flagCaseless) != 0, &vm.pat.tables.lower, r) {
			return pos, false, nil
		}
		return pos + sz, true, nil

	case opRepeatDot:
		if (spec.flags & flagDotAll) == 0 {
			if vm.pat.effNewline == NewlineCRLF && pos+1 == subjLen && vm.subj.at(pos) == '\r' {
				if vm.noteHitEnd() {
					return pos, false, nil
				}
			}
			if matchNewlineBytesView(vm.subj, pos, vm.pat.effNewline, utf) > 0 {
				return pos, false, nil
			}
		}
		if utf {
			_, sz := vm.subj.decodeRuneInSpan(pos, subjLen)
			return pos + sz, true, nil
		}
		return pos + 1, true, nil

	case opRepeatProp:
		step, ok := vm.matchCharPropAt(pos, spec.prop, (spec.flags&flagNegated) != 0, utf)
		if !ok {
			return pos, false, nil
		}
		return pos + step, true, nil

	case opRepeatUCPProp:
		var r rune
		var sz int
		if utf {
			r, sz = vm.subj.decodeRuneInSpan(pos, subjLen)
		} else {
			r, sz = rune(vm.subj.at(pos)), 1
		}
		if ucp.MatchProperty(r, spec.prop, uint16(spec.arg)) == ((spec.flags & flagNegated) != 0) {
			return pos, false, nil
		}
		return pos + sz, true, nil

	case opRepeatClass:
		bitset := &vm.pat.classes[spec.arg]
		if utf {
			r, sz := vm.subj.decodeRuneInSpan(pos, subjLen)
			if !matchClassRune(bitset, (spec.flags&flagNegated) != 0, r) {
				return pos, false, nil
			}
			return pos + sz, true, nil
		}
		b := vm.subj.at(pos)
		if (bitset[b>>3] & (1 << (b & 7))) == 0 {
			return pos, false, nil
		}
		return pos + 1, true, nil

	case opRepeatXClass:
		var r rune
		var sz int
		if utf {
			r, sz = vm.subj.decodeRuneInSpan(pos, subjLen)
		} else {
			r, sz = rune(vm.subj.at(pos)), 1
		}
		if !vm.pat.xclasses[spec.arg].matches(r) {
			return pos, false, nil
		}
		return pos + sz, true, nil

	case opRepeatExtUni:
		var firstR rune
		var firstSz int
		if utf {
			firstR, firstSz = vm.subj.decodeRuneInSpan(pos, subjLen)
		} else {
			firstR, firstSz = rune(vm.subj.at(pos)), 1
		}
		nextPos, err := vm.matchExtUni(firstR, pos+firstSz, subjLen, utf)
		if err != nil {
			return pos, false, err
		}
		if nextPos >= subjLen && vm.checkPartial(nextPos) {
			return nextPos, false, nil
		}
		return nextPos, true, nil
	}
	return pos, false, nil
}

func (vm *vmExec) matchCharPropAt(pos int, prop uint16, negated bool, utf bool) (int, bool) {
	props := &vm.pat.tables.props
	if !utf {
		return 1, matchCharPropByte(prop, props, vm.subj.at(pos), negated)
	}
	r, sz := vm.subj.decodeRuneAt(pos)
	return sz, matchCharPropRune(prop, props, r, negated)
}

func (vm *vmExec) evalAnchor(anchor uint16, flags uint8, pos int, utf bool) bool {
	subjLen := vm.subj.len()
	nl := vm.pat.effNewline

	switch anchor {
	case anchorBOL:
		if (flags & flagMultiline) == 0 {
			return pos == 0 && (vm.matchOpts&matchNotBOL) == 0
		}
		if pos == 0 {
			return (vm.matchOpts & matchNotBOL) == 0
		}
		if pos == subjLen && (flags&flagAltCircumflex) == 0 {
			return false
		}
		return wasNewlineBytesView(vm.subj, pos, nl, utf) > 0

	case anchorEOL:
		if (flags & flagMultiline) == 0 {
			if (vm.matchOpts & matchNotEOL) != 0 {
				return false
			}
			if (flags & flagDollarEndOnly) == 0 {
				if pos < vm.trueSubjEnd {
					if nl == NewlineCRLF && pos+1 == subjLen && vm.subj.at(pos) == '\r' {
						vm.noteHitEnd()
						return false
					}
					n := matchNewlineBytesView(vm.subj, pos, nl, utf)
					if n <= 0 || pos+n != vm.trueSubjEnd {
						return false
					}
					if vm.noteHitEnd() {
						return false
					}
					return true
				}
			} else if pos < vm.trueSubjEnd {
				return false
			}
			if vm.noteHitEnd() {
				return false
			}
			return true
		}
		if pos < subjLen {
			if nl == NewlineCRLF && pos+1 == subjLen && vm.subj.at(pos) == '\r' {
				vm.noteHitEnd()
				return false
			}
			return matchNewlineBytesView(vm.subj, pos, nl, utf) > 0
		}
		if (vm.matchOpts & matchNotEOL) != 0 {
			return false
		}
		if vm.checkPartial(pos) {
			return false
		}
		return true

	case anchorSOL:
		return pos == 0

	case anchorEOS:
		if pos < vm.trueSubjEnd {
			return false
		}
		if vm.noteHitEnd() {
			return false
		}
		return true

	case anchorEODN:
		if pos < vm.trueSubjEnd {
			if nl == NewlineCRLF && pos+1 == subjLen && vm.subj.at(pos) == '\r' {
				vm.noteHitEnd()
				return false
			}
			n := matchNewlineBytesView(vm.subj, pos, nl, utf)
			if n <= 0 || pos+n != vm.trueSubjEnd {
				return false
			}
		}
		if vm.noteHitEnd() {
			return false
		}
		return true

	case anchorStartG:
		return pos == vm.startOff

	case anchorWordBound, anchorNotWordBound:
		prevWord := pos > vm.checkSubjOff && vm.isWordBefore(pos, utf)
		if pos >= subjLen {
			if vm.checkPartial(pos) {
				return false
			}
		}
		currWord := false
		if pos < subjLen {
			nextPos := pos + 1
			if utf {
				_, sz := vm.subj.decodeRuneAt(pos)
				if sz > 1 {
					nextPos = pos + sz
				}
			}
			if nextPos > vm.lastUsedPos {
				vm.lastUsedPos = nextPos
			}
			currWord = vm.isWordAt(pos, utf)
		}
		if anchor == anchorWordBound {
			return prevWord != currWord
		}
		return prevWord == currWord

	case anchorUCPWordBound, anchorNotUCPWordBound:
		prevWord := pos > vm.checkSubjOff && vm.isUCPWordBefore(pos, utf)
		if pos >= subjLen {
			if vm.checkPartial(pos) {
				return false
			}
		}
		currWord := false
		if pos < subjLen {
			nextPos := pos + 1
			if utf {
				_, sz := vm.subj.decodeRuneAt(pos)
				if sz > 1 {
					nextPos = pos + sz
				}
			}
			if nextPos > vm.lastUsedPos {
				vm.lastUsedPos = nextPos
			}
			currWord = vm.isUCPWordAt(pos, utf)
		}
		if anchor == anchorUCPWordBound {
			return prevWord != currWord
		}
		return prevWord == currWord
	}
	return false
}

func (vm *vmExec) isWordAt(pos int, utf bool) bool {
	if !utf {
		return (vm.pat.tables.rawProps(vm.subj.at(pos)) & charWord) != 0
	}
	r, _ := vm.subj.decodeRuneAt(pos)
	return r < 256 && (vm.pat.tables.rawProps(byte(r))&charWord) != 0
}

func (vm *vmExec) isWordBefore(pos int, utf bool) bool {
	if !utf {
		vm.updateEarliestUsedPos(pos - 1)
		return (vm.pat.tables.rawProps(vm.subj.at(pos-1)) & charWord) != 0
	}
	r, sz := vm.subj.decodeLastRuneBefore(pos)
	if sz <= 0 {
		sz = 1
	}
	vm.updateEarliestUsedPos(pos - sz)
	return r < 256 && (vm.pat.tables.rawProps(byte(r))&charWord) != 0
}

func (vm *vmExec) isUCPWordAt(pos int, utf bool) bool {
	if !utf {
		return ucp.IsUCPWord(rune(vm.subj.at(pos)))
	}
	r, _ := vm.subj.decodeRuneAt(pos)
	return ucp.IsUCPWord(r)
}

func (vm *vmExec) isUCPWordBefore(pos int, utf bool) bool {
	if !utf {
		vm.updateEarliestUsedPos(pos - 1)
		return ucp.IsUCPWord(rune(vm.subj.at(pos - 1)))
	}
	r, sz := vm.subj.decodeLastRuneBefore(pos)
	if sz <= 0 {
		sz = 1
	}
	vm.updateEarliestUsedPos(pos - sz)
	return ucp.IsUCPWord(r)
}

func matchNewlineBytesView(v subjectView, pos int, nl NewlineMode, utf bool) int {
	n := v.len()
	if pos >= n {
		return 0
	}
	c := v.at(pos)
	switch nl {
	case NewlineLF, NewlineDefault:
		if c == '\n' {
			return 1
		}
		return 0
	case NewlineCR:
		if c == '\r' {
			return 1
		}
		return 0
	case NewlineCRLF:
		if c == '\r' && pos+1 < n && v.at(pos+1) == '\n' {
			return 2
		}
		return 0
	case NewlineNUL:
		if c == 0x00 {
			return 1
		}
		return 0
	case NewlineAnyCRLF:
		if c == '\n' {
			return 1
		}
		if c == '\r' {
			if pos+1 < n && v.at(pos+1) == '\n' {
				return 2
			}
			return 1
		}
		return 0
	case NewlineAny:
		return matchBSRBytesView(v, pos, BSRUnicode, utf)
	}
	return 0
}

func wasNewlineBytesView(v subjectView, pos int, nl NewlineMode, utf bool) int {
	if pos <= 0 {
		return 0
	}
	c := v.at(pos - 1)
	switch nl {
	case NewlineLF, NewlineDefault:
		if c == '\n' {
			return 1
		}
		return 0
	case NewlineCR:
		if c == '\r' {
			return 1
		}
		return 0
	case NewlineCRLF:
		if c == '\n' && pos >= 2 && v.at(pos-2) == '\r' {
			return 2
		}
		return 0
	case NewlineNUL:
		if c == 0x00 {
			return 1
		}
		return 0
	case NewlineAnyCRLF:
		if c == '\n' {
			if pos >= 2 && v.at(pos-2) == '\r' {
				return 2
			}
			return 1
		}
		if c == '\r' {
			return 1
		}
		return 0
	case NewlineAny:
		if c == '\n' {
			if pos >= 2 && v.at(pos-2) == '\r' {
				return 2
			}
			return 1
		}
		if c == '\v' || c == '\f' || c == '\r' || (!utf && c == 0x85) {
			return 1
		}
		if utf {
			r, sz := v.decodeLastRuneBefore(pos)
			if r == 0x85 || r == 0x2028 || r == 0x2029 {
				return sz
			}
		}
		return 0
	}
	return 0
}

func matchBSRBytesView(v subjectView, pos int, bsr BSRMode, utf bool) int {
	n := v.len()
	if pos >= n {
		return 0
	}
	c := v.at(pos)
	if bsr == BSRAnyCRLF {
		if c == '\n' {
			return 1
		}
		if c == '\r' {
			if pos+1 < n && v.at(pos+1) == '\n' {
				return 2
			}
			return 1
		}
		return 0
	}
	// BSRUnicode
	switch c {
	case '\n', '\v', '\f':
		return 1
	case '\r':
		if pos+1 < n && v.at(pos+1) == '\n' {
			return 2
		}
		return 1
	}
	if !utf {
		if c == 0x85 {
			return 1
		}
		return 0
	}
	r, sz := v.decodeRuneAt(pos)
	if r == 0x85 || r == 0x2028 || r == 0x2029 {
		return sz
	}
	return 0
}
