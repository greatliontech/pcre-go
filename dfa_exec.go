package pcre

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/greatliontech/pcre-go/internal/ucp"
)

// Breadth-first active-state DFA execution engine (REQ-match-dfa, REQ-match-linear-fallback).

// dfaStatus represents the outcome of internal DFA stepping or matching.
// Error statuses are translated into public structured errors (*LimitError,
// *PatternRuntimeError, *CalloutError, or context cancellation errors) by
// dfaMatchBlock.finishError.
type dfaStatus uint8

const (
	dfaStatusOK dfaStatus = iota
	dfaStatusNoMatch
	dfaStatusPartial
	dfaStatusMatchLimit
	dfaStatusDepthLimit
	dfaStatusHeapLimit
	dfaStatusRecurseLoop
	dfaStatusUItem
	dfaStatusUCond
	dfaStatusRecurseOverflow
	dfaStatusWSSize
	dfaStatusAborted
)

const (
	// Virtual int32-slot accounting constants matching PCRE2 10.49's base_rws
	// layout so (*LIMIT_HEAP=d) overflows into heap RWS blocks at the exact
	// reference recursion/assertion depth (REQ-match-dfa, REQ-verify-upstream-corpus).
	dfaRWSVirtBaseUnits    uint32 = 30720 / 4 // 7680
	dfaRWSVirtHeaderUnits  uint32 = 4
	dfaRWSVirtAssertUnits  uint32 = 1000 + 4    // RWS_RSIZE + OVEC_OSIZE
	dfaRWSVirtRecurseUnits uint32 = 1000 + 2000 // RWS_RSIZE + OVEC_RSIZE

	// Typed dfaState capacity per recursive internalDFAMatch frame (2 banks of
	// 166 active states = 332 dfaStates = 3,984 bytes; local offsets live in
	// DFAWorkspace.localOffsetsBuf and dfaRecOffsetBuf rather than dfaRWSBlock).
	dfaRWSBankStates  = 166
	dfaRWSFrameStates = 2 * dfaRWSBankStates
	dfaRWSBaseFrames  = int((dfaRWSVirtBaseUnits - dfaRWSVirtHeaderUnits) / dfaRWSVirtAssertUnits) // 7
	dfaRWSBaseStates  = dfaRWSBaseFrames * dfaRWSFrameStates                                       // 2324
	dfaReqCUMax       = 5000

	dfaRecOffsetBufBytes = (1000 + 5) * wordBytes
)

type dfaRecOffsetBuf struct {
	next    *dfaRecOffsetBuf
	rec     dfaRecursionInfo
	offsets [1000]int
}

type dfaRWSBlock struct {
	next      *dfaRWSBlock
	virtSize  uint32
	virtFree  uint32
	stateUsed int
	states    []dfaState
}

func (b *dfaRWSBlock) borrowFrame(virtNeed uint32) []dfaState {
	start := b.stateUsed
	b.stateUsed = start + dfaRWSFrameStates
	b.virtFree -= virtNeed
	return b.states[start : start+dfaRWSFrameStates]
}

func (b *dfaRWSBlock) releaseFrame(virtNeed uint32) {
	b.virtFree += virtNeed
	b.stateUsed -= dfaRWSFrameStates
}

var dfaBaseRWSPool = sync.Pool{
	New: func() any {
		return &dfaRWSBlock{
			virtSize: dfaRWSVirtBaseUnits,
			virtFree: dfaRWSVirtBaseUnits - dfaRWSVirtHeaderUnits,
			states:   make([]dfaState, dfaRWSBaseStates),
		}
	},
}

var dfaDefaultWorkspacePool = sync.Pool{
	New: func() any {
		return &DFAWorkspace{
			states:    make([]dfaState, defaultDFAWorkspaceSlots),
			maxStates: DefaultDFAWorkspaceStates,
		}
	},
}

type dfaRecursionInfo struct {
	prevrec         *dfaRecursionInfo
	subjectPosition int
	lastUsedPtr     int
	groupNum        uint32
}

type dfaThompsonState struct {
	nextOrigins         []int32
	staging             []dfaStagedState
	bestStart           int32
	iter                int
	memchrFoundFirstCU  int
	memchrFoundFirstCU2 int
	carriedCount        int
	stageIdx            int
	prevNextLen         int
	seededPtrGroup      bool
}

type dfaMatchScalars struct {
	startSubject        int
	endSubject          int
	startOffset         int
	checkSubjOff        int
	startUsedPtr        int
	lastUsedPtr         int
	lastErrPos          int
	moptions            dfaMatchOption
	poptions            compileOption
	bsr                 BSRMode
	nl                  NewlineMode
	allowEmptyPart      bool
	matchLimit          uint64
	workLimited         bool
	unlimited           bool
	workFromPat         bool
	depthLimit          uint64
	depthLimited        bool
	depthFromPat        bool
	patMaxMemBytes      uint64
	patMemLimited       bool
	polMaxMemBytes      uint64
	polMemLimited       bool
	polMemFromPat       bool
	polLiveBytes        uint64
	wsPermBytes         uint64
	offsetsBytes        uint64
	rwsHeapBytes        uint64
	memErrLimit         uint64
	memErrFromPat       bool
	matchCallCount      uint64
	workSteps           uint32
	scanTicks           uint32
	scanMask            uint32
	prefilterMask       uint32
	pooledBaseRWS       bool
	linearFallbackMode  bool
	thompsonSearch      bool
	thompsonSkipMidCRLF bool
	thompsonSeedMax     int
	thompsonWinStart    int
}

type dfaMatchBlock struct {
	dfaMatchScalars
	ws             *DFAWorkspace
	ctx            context.Context
	pat            *Pattern
	prog           *dfaProgram
	subj           subjectView
	baseRWS        *dfaRWSBlock
	ownedRWSSlot   **dfaRWSBlock
	dedupBuf       *[dfaFallbackDedupInts]int32
	freeRecOffsets *dfaRecOffsetBuf
	recursive      *dfaRecursionInfo
	calloutHandler CalloutHandler
	calloutState   *calloutFrameState
	abortErr       error
}

func (mb *dfaMatchBlock) localOffsetsSlot(rlevel uint32) []int {
	if mb.ws != nil {
		base := int(rlevel) * 2
		if base >= 0 && base+2 <= len(mb.ws.localOffsetsBuf) {
			return mb.ws.localOffsetsBuf[base : base+2]
		}
	}
	return make([]int, 2)
}

func isStartLineMidCRLF(subj subjectView, ptr, scanEnd int, nl NewlineMode) bool {
	return ptr > 0 && ptr < scanEnd &&
		(nl == NewlineAny || nl == NewlineAnyCRLF) &&
		subj.at(ptr-1) == '\r' && subj.at(ptr) == '\n'
}

func (mb *dfaMatchBlock) initCommon(
	wsObj *DFAWorkspace,
	ctx context.Context,
	p *Pattern,
	subj *subjectView,
	startOffset int,
	options dfaMatchOption,
	eff *effectiveExecLimits,
) {
	var patMaxMemBytes uint64
	patMemLimited := false
	if p.hasPatLimits {
		if heapLim, ok := p.patLimits.HeapLimitKiB(); ok {
			patMemLimited = true
			patMaxMemBytes = uint64(heapLim) * 1024
		}
	}
	unlimited := ctx == nil && !eff.workLimited
	scanMask := uint32(63)
	prefMask := uint32(4095)
	if unlimited {
		scanMask = 0xFFFFFFFF
		prefMask = 0xFFFFFFFF
	} else if ctx != nil {
		prefMask = 63
	}
	mb.startSubject = 0
	mb.endSubject = subj.len()
	mb.startOffset = startOffset
	mb.checkSubjOff = 0
	mb.startUsedPtr = 0
	mb.lastUsedPtr = 0
	mb.lastErrPos = startOffset
	mb.moptions = options
	mb.poptions = p.effOpts
	mb.bsr = p.effBSR
	mb.nl = p.effNewline
	mb.allowEmptyPart = p.maxLookbehind > 0 || p.dfa.matchEmpty
	mb.matchLimit = eff.maxWork
	mb.workLimited = eff.workLimited
	mb.unlimited = unlimited
	mb.workFromPat = eff.workFromPat
	mb.depthLimit = eff.maxDepth
	mb.depthLimited = eff.depthLimited
	mb.depthFromPat = eff.depthFromPat
	mb.patMaxMemBytes = patMaxMemBytes
	mb.patMemLimited = patMemLimited
	mb.rwsHeapBytes = 0
	mb.memErrLimit = eff.maxMem
	mb.memErrFromPat = eff.memFromPat
	mb.workSteps = 0
	mb.scanTicks = 0
	mb.scanMask = scanMask
	mb.prefilterMask = prefMask
	mb.pooledBaseRWS = false
	mb.linearFallbackMode = false
	mb.thompsonSearch = false
	mb.ws = wsObj
	mb.ctx = ctx
	mb.pat = p
	mb.prog = &p.dfa
	mb.subj = *subj
}

func (mb *dfaMatchBlock) initThompson(nextLen, stateCap, currentSubject int) *dfaThompsonState {
	th := &mb.ws.th
	*th = dfaThompsonState{
		nextOrigins:         mb.ws.nextOrigins[:stateCap],
		staging:             mb.ws.staging[:stateCap],
		bestStart:           -1,
		memchrFoundFirstCU:  -1,
		memchrFoundFirstCU2: -1,
	}
	for k := 0; k < nextLen; k++ {
		th.nextOrigins[k] = int32(currentSubject)
	}
	return th
}

func (mb *dfaMatchBlock) thompsonStageByte(
	th *dfaThompsonState,
	active []dfaState,
	activeLen, ptr, startOffset, endSubject int,
	utf bool,
) (int, dfaStatus, bool) {
	if activeLen == 0 && th.bestStart < 0 && th.iter > 0 {
		if mb.thompsonSkipMidCRLF && ptr > startOffset && ptr < endSubject &&
			mb.subj.at(ptr-1) == '\r' && mb.subj.at(ptr) == '\n' {
			ptr++
		}
		if (mb.poptions&optNoStartOptimize) == 0 && ptr <= mb.thompsonSeedMax {
			var advSt dfaStatus
			ptr, advSt = mb.thompsonAdvanceStarter(ptr, startOffset, endSubject, utf, &th.memchrFoundFirstCU, &th.memchrFoundFirstCU2)
			if advSt != dfaStatusOK {
				return 0, advSt, false
			}
		}
		if ptr > mb.thompsonSeedMax {
			return ptr, dfaStatusOK, true
		}
	}

	carriedCount := activeLen
	for k := 0; k < carriedCount; k++ {
		org := th.nextOrigins[k]
		if th.bestStart >= 0 && org > th.bestStart {
			carriedCount = k
			break
		}
		th.staging[k] = dfaStagedState{state: active[k], origin: org}
	}
	th.carriedCount = carriedCount
	th.stageIdx = 0
	return ptr, dfaStatusOK, false
}

func (mb *dfaMatchBlock) thompsonLoadGroup(
	th *dfaThompsonState,
	active []dfaState,
	nextLen int,
	code []dfaInst,
	thisStartCode, ptr int,
	dedupSeen *[dfaFallbackDedupInts]int32,
	dedupGen int32,
) (activeLen, origin int, status dfaStatus, ok bool) {
	th.prevNextLen = nextLen
	if th.stageIdx < th.carriedCount {
		org := th.staging[th.stageIdx].origin
		if th.bestStart >= 0 && org > th.bestStart {
			return 0, 0, dfaStatusOK, false
		}
		origin = int(org)
		aLen := 0
		for ; th.stageIdx < th.carriedCount && th.staging[th.stageIdx].origin == org; th.stageIdx++ {
			st := th.staging[th.stageIdx].state
			if st.offset >= 0 && aLen > 0 {
				if dedupSeen != nil && st.offset < 256 && uint32(st.count) <= 1 {
					if dedupSeen[(int(st.offset)<<1)|int(st.count)] == dedupGen {
						continue
					}
				} else {
					dup := false
					for j := 0; j < aLen; j++ {
						if active[j].offset == st.offset && active[j].count == st.count {
							dup = true
							break
						}
					}
					if dup {
						continue
					}
				}
			}
			if aLen >= len(active) {
				mb.lastErrPos = ptr
				return 0, 0, dfaStatusWSSize, false
			}
			active[aLen] = st
			aLen++
		}
		return aLen, origin, dfaStatusOK, true
	}
	if !th.seededPtrGroup {
		th.seededPtrGroup = true
		if th.bestStart >= 0 && int32(ptr) > th.bestStart {
			return 0, 0, dfaStatusOK, false
		}
		origin = ptr
		aLen := 0
		bCode := thisStartCode
		for {
			if aLen >= len(active) {
				mb.lastErrPos = ptr
				return 0, 0, dfaStatusWSSize, false
			}
			active[aLen] = dfaState{offset: int32(bCode + 1)}
			aLen++
			bCode += int(code[bCode].link)
			if code[bCode].op != dfaOpAlt {
				break
			}
		}
		return aLen, origin, dfaStatusOK, true
	}
	return 0, 0, dfaStatusOK, false
}

func (mb *dfaMatchBlock) thompsonFirstGroup(
	th *dfaThompsonState,
	active []dfaState,
	nextLen int,
	code []dfaInst,
	thisStartCode, ptr, clen, startOffset, endSubject int,
	dedupSeen *[dfaFallbackDedupInts]int32,
	dedupGen int32,
) (int, int, dfaStatus, bool) {
	seedAtPtr := false
	if th.iter > 0 && th.bestStart < 0 && ptr <= mb.thompsonSeedMax {
		isMidCRLF := mb.thompsonSkipMidCRLF && ptr > startOffset && ptr < endSubject &&
			mb.subj.at(ptr-1) == '\r' && mb.subj.at(ptr) == '\n'
		if !isMidCRLF {
			seedAtPtr = mb.thompsonMatchesStarter(ptr, clen, startOffset, endSubject)
		}
	}
	th.iter++
	th.seededPtrGroup = !seedAtPtr
	return mb.thompsonLoadGroup(th, active, nextLen, code, thisStartCode, ptr, dedupSeen, dedupGen)
}

func (mb *dfaMatchBlock) thompsonNextGroup(
	th *dfaThompsonState,
	active []dfaState,
	nextLen int,
	code []dfaInst,
	thisStartCode, ptr, prevOrigin int,
	dedupSeen *[dfaFallbackDedupInts]int32,
	dedupGen int32,
) (int, int, dfaStatus, bool) {
	org32 := int32(prevOrigin)
	for nSlot := th.prevNextLen; nSlot < nextLen; nSlot++ {
		th.nextOrigins[nSlot] = org32
	}
	return mb.thompsonLoadGroup(th, active, nextLen, code, thisStartCode, ptr, dedupSeen, dedupGen)
}

func (mb *dfaMatchBlock) thompsonAdvanceStarter(
	ptr, startOffset, endSubject int,
	utf bool,
	found1, found2 *int,
) (int, dfaStatus) {
	prog := mb.prog
	var err error
	if prog.hasFirstCU {
		ptr, err = prefilterFindFirstCU(nil, mb, ptr, endSubject, prog.firstCU, prog.firstCU2, found1, found2)
		if err == nil && ptr >= endSubject {
			ptr = endSubject + 1
		}
	} else if prog.isStartLine {
		if ptr > startOffset {
			ptr, err = prefilterAdvanceStartLine(nil, mb, ptr, endSubject, mb.nl, utf)
		}
	} else if prog.hasStartBits {
		ptr, err = prefilterFindStartBits(nil, mb, ptr, endSubject, &prog.startBits, prog.startBitsCount, prog.startBitsBytes, found1, found2)
		if err == nil && ptr >= endSubject {
			ptr = endSubject + 1
		}
	}
	if err != nil {
		if mb.abortErr != nil {
			return 0, dfaStatusAborted
		}
		return 0, dfaStatusMatchLimit
	}
	return ptr, dfaStatusOK
}

func (mb *dfaMatchBlock) thompsonMatchesStarter(ptr, clen, startOffset, endSubject int) bool {
	if (mb.poptions & optNoStartOptimize) != 0 {
		return true
	}
	prog := mb.prog
	if prog.hasFirstCU {
		return clen > 0 && (mb.subj.at(ptr) == prog.firstCU || mb.subj.at(ptr) == prog.firstCU2)
	}
	if prog.isStartLine {
		return ptr == startOffset ||
			(!isStartLineMidCRLF(mb.subj, ptr, endSubject, mb.nl) &&
				(ptr == endSubject || mb.wasNewline(ptr)))
	}
	if prog.hasStartBits {
		if clen <= 0 {
			return false
		}
		return startBitsHas(&prog.startBits, mb.subj.at(ptr))
	}
	return true
}

func dfaInspectsChar(op dfaOp) bool {
	return (op >= dfaOpNotWordBoundary && op <= dfaOpExtUni) ||
		(op >= dfaOpChar && op <= dfaOpEClass) ||
		op == dfaOpNotUCPWordBoundary || op == dfaOpUCPWordBoundary
}

func (mb *dfaMatchBlock) isNewline(ptr int) bool {
	return matchNewlineBytesView(mb.subj, ptr, mb.nl, (mb.poptions&optUTF) != 0) > 0
}

func (mb *dfaMatchBlock) evalNewlineSlow(ptr, clen int, c uint32, nl NewlineMode) int8 {
	if clen <= 0 {
		return 0
	}
	if nl == NewlineLF {
		if c == '\n' {
			return 1
		}
		return 0
	}
	return int8(matchNewlineBytesView(mb.subj, ptr, nl, (mb.poptions&optUTF) != 0))
}

// evalNewline returns the cached newline byte length at ptr (0 = not a newline,
// 1..3 = newline byte length), evaluating it lazily when cached < 0.
func (mb *dfaMatchBlock) evalNewline(ptr, clen int, c uint32, nl NewlineMode, cached int8) int8 {
	if cached < 0 {
		return mb.evalNewlineSlow(ptr, clen, c, nl)
	}
	return cached
}

func (mb *dfaMatchBlock) wasNewline(ptr int) bool {
	return wasNewlineBytesView(mb.subj, ptr, mb.nl, (mb.poptions&optUTF) != 0) > 0
}

func (mb *dfaMatchBlock) countUTFCharsInSpan(from, to int, utf bool) (int, dfaStatus) {
	charcount := to - from
	if utf {
		for p := from; p < to; p++ {
			if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
				return 0, stepSt
			}
			if (mb.subj.at(p) & 0xC0) == 0x80 {
				charcount--
			}
		}
	}
	return charcount, dfaStatusOK
}

func (mb *dfaMatchBlock) scanStepSlow() dfaStatus {
	if mb.unlimited {
		return dfaStatusOK
	}
	if mb.ctx != nil && (mb.scanTicks&255) == 0 {
		if err := mb.ctx.Err(); err != nil {
			mb.abortErr = err
			return dfaStatusAborted
		}
	}
	mb.matchCallCount++
	if mb.workLimited && mb.matchCallCount > mb.matchLimit {
		return dfaStatusMatchLimit
	}
	return dfaStatusOK
}

func (mb *dfaMatchBlock) prefilterStepSlow() dfaStatus {
	if mb.unlimited {
		return dfaStatusOK
	}
	if mb.ctx != nil && (mb.workSteps&63) == 0 {
		if err := mb.ctx.Err(); err != nil {
			mb.abortErr = err
			return dfaStatusAborted
		}
	}
	if (mb.workSteps & 4095) == 0 {
		mb.matchCallCount++
		if mb.workLimited && mb.matchCallCount > mb.matchLimit {
			return dfaStatusMatchLimit
		}
	}
	return dfaStatusOK
}

func (mb *dfaMatchBlock) scanStep() dfaStatus {
	mb.scanTicks++
	if mb.scanTicks&mb.scanMask == 0 {
		return mb.scanStepSlow()
	}
	return dfaStatusOK
}

func (mb *dfaMatchBlock) prefilterStep() dfaStatus {
	mb.workSteps++
	if mb.workSteps&mb.prefilterMask == 0 {
		return mb.prefilterStepSlow()
	}
	return dfaStatusOK
}

func (mb *dfaMatchBlock) matchExtUni(firstChar rune, eptr, endSubject int, utf bool) (int, int, dfaStatus) {
	if eptr >= endSubject {
		return eptr, 0, dfaStatusOK
	}
	if firstChar >= 0x20 && firstChar < 0x7F {
		if b1 := mb.subj.at(eptr); b1 >= 0x20 && b1 < 0x7F {
			if st := mb.scanStep(); st != dfaStatusOK {
				return 0, 0, st
			}
			return eptr, 0, dfaStatusOK
		}
	}
	minBound := max(mb.startSubject, mb.checkSubjOff)
	var nptr int
	if mb.unlimited {
		nptr, _, _ = ucp.MatchExtUni(nil, mb.subj.toUCPSubject(utf), firstChar, eptr, minBound, endSubject, 0, ^uint64(0))
	} else {
		oldTicks := mb.scanTicks
		limitTick := ucp.ScanTickLimit(oldTicks, mb.workLimited, mb.matchCallCount, mb.matchLimit)
		var endTicks uint64
		var st ucp.ScanStatus
		nptr, endTicks, st = ucp.MatchExtUni(mb.ctx, mb.subj.toUCPSubject(utf), firstChar, eptr, minBound, endSubject, oldTicks, limitTick)
		mb.scanTicks = uint32(endTicks)
		mb.matchCallCount += (endTicks >> 6) - (uint64(oldTicks) >> 6)
		if st == ucp.ScanCancelled {
			mb.abortErr = mb.ctx.Err()
			return 0, 0, dfaStatusAborted
		}
		if st == ucp.ScanWorkLimit {
			return 0, 0, dfaStatusMatchLimit
		}
	}
	ncount := nptr - eptr
	if utf {
		for p := eptr; p < nptr; p++ {
			if st := mb.prefilterStep(); st != dfaStatusOK {
				return 0, 0, st
			}
			if (mb.subj.at(p) & 0xC0) == 0x80 {
				ncount--
			}
		}
	}
	return nptr, ncount, dfaStatusOK
}

func (mb *dfaMatchBlock) doCallout(calloutIdx uint32, currentSubject, ptr int) (failed bool, status dfaStatus) {
	if (mb.pat.effExtraOpts&extraNeverCallout) != 0 || mb.calloutHandler == nil {
		return false, dfaStatusOK
	}
	spec := mb.pat.callouts[calloutIdx]
	mb.calloutState.captureTop = 1
	mb.calloutState.captureLast = 0
	mb.calloutState.captures = nil
	mb.calloutState.hasMark = false
	mb.calloutState.markBytes = nil
	mb.calloutState.neverBacktrack = false
	mb.calloutState.backtrackOccurred = false
	mb.calloutState.startMatchChanged = false

	action, abortErr := mb.calloutState.invoke(mb.ctx, mb.calloutHandler, spec, currentSubject, ptr)
	if abortErr != nil {
		mb.abortErr = abortErr
		return false, dfaStatusAborted
	}
	return action.IsFail(), dfaStatusOK
}

func (mb *dfaMatchBlock) reclaimIdleRecOffsets() {
	for mb.freeRecOffsets != nil {
		mb.freeRecOffsets = mb.freeRecOffsets.next
		if mb.polMemLimited {
			if dfaRecOffsetBufBytes >= mb.polLiveBytes {
				mb.polLiveBytes = 0
			} else {
				mb.polLiveBytes -= dfaRecOffsetBufBytes
			}
		}
	}
}

func (mb *dfaMatchBlock) acquireRecOffsets() (*dfaRecOffsetBuf, dfaStatus) {
	if buf := mb.freeRecOffsets; buf != nil {
		mb.freeRecOffsets = buf.next
		buf.next = nil
		return buf, dfaStatusOK
	}
	if mb.polMemLimited {
		if mb.polLiveBytes > mb.polMaxMemBytes || dfaRecOffsetBufBytes > mb.polMaxMemBytes-mb.polLiveBytes {
			mb.memErrLimit = mb.polMaxMemBytes
			mb.memErrFromPat = false
			return nil, dfaStatusHeapLimit
		}
		mb.polLiveBytes += dfaRecOffsetBufBytes
	}
	return new(dfaRecOffsetBuf), dfaStatusOK
}

func (mb *dfaMatchBlock) releaseRecOffsets(buf *dfaRecOffsetBuf) {
	if buf == nil {
		return
	}
	buf.rec = dfaRecursionInfo{}
	buf.next = mb.freeRecOffsets
	mb.freeRecOffsets = buf
}

func (mb *dfaMatchBlock) releaseBaseRWS() {
	mb.reclaimIdleRecOffsets()
	if mb.baseRWS == nil {
		return
	}
	blk := mb.baseRWS
	mb.baseRWS = nil
	blk.next = nil
	blk.stateUsed = 0
	if mb.pooledBaseRWS {
		mb.pooledBaseRWS = false
		blk.virtSize = dfaRWSVirtBaseUnits
		blk.virtFree = dfaRWSVirtBaseUnits - dfaRWSVirtHeaderUnits
		dfaBaseRWSPool.Put(blk)
	}
}

func (mb *dfaMatchBlock) ensureRWS(rws *dfaRWSBlock, virtNeed uint32) (*dfaRWSBlock, dfaStatus) {
	if rws == nil {
		if mb.baseRWS == nil {
			virtRequested := virtNeed + dfaRWSVirtHeaderUnits
			virtBase := dfaRWSVirtBaseUnits
			stateCount := dfaRWSBaseStates
			usePool := true
			if mb.polMemLimited {
				if mb.polLiveBytes >= mb.polMaxMemBytes {
					mb.memErrLimit = mb.polMaxMemBytes
					mb.memErrFromPat = mb.polMemFromPat
					return nil, dfaStatusHeapLimit
				}
				availBytes := mb.polMaxMemBytes - mb.polLiveBytes
				availStates := availBytes / bytesPerDFAState
				if availStates < dfaRWSFrameStates {
					mb.memErrLimit = mb.polMaxMemBytes
					mb.memErrFromPat = mb.polMemFromPat
					return nil, dfaStatusHeapLimit
				}
				if availStates < uint64(stateCount) {
					frames := int(availStates / dfaRWSFrameStates)
					stateCount = frames * dfaRWSFrameStates
					virtFromFrames := dfaRWSVirtHeaderUnits + uint32(frames)*dfaRWSVirtAssertUnits
					if availInts := availBytes / 4; availInts > uint64(virtFromFrames) && availInts < uint64(virtBase) {
						virtBase = uint32(availInts)
					} else if virtFromFrames < virtBase {
						virtBase = virtFromFrames
					}
					usePool = false
				}
			}
			if virtBase < virtRequested || stateCount < dfaRWSFrameStates {
				mb.memErrLimit = mb.polMaxMemBytes
				mb.memErrFromPat = mb.polMemFromPat
				return nil, dfaStatusHeapLimit
			}
			if mb.polMemLimited {
				mb.polLiveBytes = addUint64Sat(mb.polLiveBytes, mulUint64Sat(uint64(stateCount), bytesPerDFAState))
			}
			if mb.ownedRWSSlot != nil {
				blk := *mb.ownedRWSSlot
				if blk != nil && len(blk.states) == stateCount {
					blk.next = nil
					blk.virtSize = virtBase
					blk.virtFree = virtBase - dfaRWSVirtHeaderUnits
					blk.stateUsed = 0
					mb.baseRWS = blk
				} else {
					*mb.ownedRWSSlot = nil
					blk = &dfaRWSBlock{
						virtSize: virtBase,
						virtFree: virtBase - dfaRWSVirtHeaderUnits,
						states:   make([]dfaState, stateCount),
					}
					mb.baseRWS = blk
					if stateCount == dfaRWSBaseStates {
						*mb.ownedRWSSlot = blk
					}
				}
			} else if usePool {
				blk := dfaBaseRWSPool.Get().(*dfaRWSBlock)
				blk.next = nil
				blk.virtSize = dfaRWSVirtBaseUnits
				blk.virtFree = dfaRWSVirtBaseUnits - dfaRWSVirtHeaderUnits
				blk.stateUsed = 0
				mb.baseRWS = blk
				mb.pooledBaseRWS = true
			} else {
				mb.baseRWS = &dfaRWSBlock{
					virtSize: virtBase,
					virtFree: virtBase - dfaRWSVirtHeaderUnits,
					states:   make([]dfaState, stateCount),
				}
			}
		}
		rws = mb.baseRWS
	}
	if rws.virtFree < virtNeed || rws.stateUsed+dfaRWSFrameStates > len(rws.states) {
		return mb.moreWorkspace(rws, virtNeed)
	}
	return rws, dfaStatusOK
}

func (mb *dfaMatchBlock) moreWorkspace(rws *dfaRWSBlock, virtNeed uint32) (*dfaRWSBlock, dfaStatus) {
	virtRequested := virtNeed + dfaRWSVirtHeaderUnits

	var newBlock *dfaRWSBlock
	if rws.next != nil {
		if rws.next.virtSize < virtRequested || len(rws.next.states) < dfaRWSFrameStates {
			return rws, dfaStatusHeapLimit
		}
		newBlock = rws.next
	} else {
		var newVirtSize uint32
		if rws.virtSize >= (0xFFFFFFFF/4)/2 {
			newVirtSize = 0xFFFFFFFF / 4
		} else {
			newVirtSize = rws.virtSize * 2
		}

		if mb.patMemLimited {
			if mb.rwsHeapBytes >= mb.patMaxMemBytes {
				newVirtSize = 0
				mb.memErrLimit = mb.patMaxMemBytes
				mb.memErrFromPat = true
			} else {
				availUnits := (mb.patMaxMemBytes - mb.rwsHeapBytes) / 4
				if uint64(newVirtSize) > availUnits {
					newVirtSize = uint32(availUnits)
					mb.memErrLimit = mb.patMaxMemBytes
					mb.memErrFromPat = true
				}
			}
		}

		var wantStates uint64
		if newVirtSize >= virtRequested {
			frames := uint64((newVirtSize - dfaRWSVirtHeaderUnits) / dfaRWSVirtAssertUnits)
			if frames < 1 {
				frames = 1
			}
			wantStates = mulUint64Sat(frames, dfaRWSFrameStates)
		}

		if mb.polMemLimited {
			if mb.polLiveBytes >= mb.polMaxMemBytes || (mb.polMaxMemBytes-mb.polLiveBytes)/bytesPerDFAState < wantStates {
				mb.reclaimIdleRecOffsets()
			}
			if mb.polLiveBytes >= mb.polMaxMemBytes {
				if newVirtSize > 0 || !mb.patMemLimited || mb.polMaxMemBytes < mb.patMaxMemBytes {
					mb.memErrLimit = mb.polMaxMemBytes
					mb.memErrFromPat = mb.polMemFromPat
				}
				newVirtSize = 0
				wantStates = 0
			} else {
				availStates := (mb.polMaxMemBytes - mb.polLiveBytes) / bytesPerDFAState
				if wantStates > availStates {
					frames := availStates / dfaRWSFrameStates
					wantStates = frames * dfaRWSFrameStates
					mb.memErrLimit = mb.polMaxMemBytes
					mb.memErrFromPat = mb.polMemFromPat
				} else if wantStates == availStates && (!mb.patMemLimited || mb.polMaxMemBytes < mb.patMaxMemBytes) {
					mb.memErrLimit = mb.polMaxMemBytes
					mb.memErrFromPat = mb.polMemFromPat
				}
			}
		}

		if newVirtSize < virtRequested || wantStates < dfaRWSFrameStates || wantStates > uint64(maxInt) {
			return rws, dfaStatusHeapLimit
		}
		mb.rwsHeapBytes = addUint64Sat(mb.rwsHeapBytes, uint64(newVirtSize)*4)
		if mb.polMemLimited {
			mb.polLiveBytes = addUint64Sat(mb.polLiveBytes, mulUint64Sat(wantStates, bytesPerDFAState))
		}
		newBlock = &dfaRWSBlock{
			virtSize: newVirtSize,
			states:   make([]dfaState, int(wantStates)),
		}
		rws.next = newBlock
	}

	newBlock.virtFree = newBlock.virtSize - dfaRWSVirtHeaderUnits
	newBlock.stateUsed = 0
	return newBlock, dfaStatusOK
}

func dfaWorkspaceSavedBank(ws *DFAWorkspace) (saved []dfaState, ok bool) {
	if ws == nil || ws.savedBank > 1 || len(ws.states) < 2*minDFAWorkspaceStates {
		return nil, false
	}
	stateCap := len(ws.states) / 2
	if ws.savedCount < 1 || ws.savedCount > stateCap {
		return nil, false
	}
	base := int(ws.savedBank) * stateCap
	return ws.states[base : base+ws.savedCount], true
}

func dfaCharOtherCase(tbl *Tables, utfOrUCP bool, d uint32) uint32 {
	if utfOrUCP && d >= 128 {
		return uint32(ucp.OtherCase(rune(d)))
	}
	if d < 256 {
		return uint32(tbl.FlipCase(byte(d)))
	}
	return d
}

func dfaCharMatches(c, d uint32, caseless, utfOrUCP bool, tbl *Tables) bool {
	if c == d {
		return true
	}
	return caseless && c == dfaCharOtherCase(tbl, utfOrUCP, d)
}

func dfaTypeMatchesProps(props *[256]charProp, d dfaOp, c byte) bool {
	p := props[c]
	switch d {
	case dfaOpDigit:
		return (p & charDigit) != 0
	case dfaOpNotDigit:
		return (p & charDigit) == 0
	case dfaOpWhitespace:
		return (p & charSpace) != 0
	case dfaOpNotWhitespace:
		return (p & charSpace) == 0
	case dfaOpWordchar:
		return (p & charWord) != 0
	case dfaOpNotWordchar:
		return (p & charWord) == 0
	case dfaOpAny, dfaOpAllAny:
		return true
	default:
		return false
	}
}

func dfaAddState(buf []dfaState, n int, offset, count int32) (int, bool) {
	if uint(n) >= uint(len(buf)) {
		return n, false
	}
	buf[n] = dfaState{offset: offset, count: count}
	return n + 1, true
}

func dfaAddStateData(buf []dfaState, n int, offset, count, data int32) (int, bool) {
	if uint(n) >= uint(len(buf)) {
		return n, false
	}
	buf[n] = dfaState{offset: offset, count: count, data: data}
	return n + 1, true
}

func dfaSkipAltChain(code []dfaInst, p int) int {
	for code[p].op == dfaOpAlt {
		p += int(code[p].link)
	}
	return p
}

func dfaGroupEnd(code []dfaInst, braPC int) int {
	return dfaSkipAltChain(code, braPC+int(code[braPC].link))
}

func nextDedupGen(ws *DFAWorkspace, seen *[dfaFallbackDedupInts]int32) int32 {
	gen := ws.dedupGen + 1
	if gen <= 0 {
		clear(seen[:])
		gen = 1
	}
	ws.dedupGen = gen
	return gen
}

func (mb *dfaMatchBlock) initLookbehindStart(
	thisStartCode, currentSubject int,
	utf bool,
	next []dfaState,
	nextLen int,
) (endCode, newCurrentSubject, newNextLen int, status dfaStatus) {
	code := mb.prog.code
	maxBack := 0
	endCode = thisStartCode
	for {
		if endCode+1 < len(code) && code[endCode+1].op == dfaOpReverse {
			back := int(code[endCode+1].ch)
			if back > maxBack {
				maxBack = back
			}
		}
		endCode += int(code[endCode].link)
		if code[endCode].op != dfaOpAlt {
			break
		}
	}

	var goneBack int
	if utf {
		for goneBack = 0; goneBack < maxBack; goneBack++ {
			if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
				return 0, 0, 0, stepSt
			}
			if currentSubject <= mb.checkSubjOff {
				break
			}
			currentSubject--
			for currentSubject > mb.checkSubjOff && (mb.subj.at(currentSubject)&0xC0) == 0x80 {
				if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
					return 0, 0, 0, stepSt
				}
				currentSubject--
			}
		}
	} else {
		availBack := max(0, currentSubject-mb.checkSubjOff)
		goneBack = min(availBack, maxBack)
		currentSubject -= goneBack
	}

	if currentSubject < mb.startUsedPtr {
		mb.startUsedPtr = currentSubject
	}

	endCode = thisStartCode
	for {
		revlen := 0
		back := 0
		if endCode+1 < len(code) && code[endCode+1].op == dfaOpReverse {
			revlen = 1
			back = int(code[endCode+1].ch)
		}
		if back <= goneBack {
			bstate := endCode + 1 + revlen
			var ok bool
			nextLen, ok = dfaAddStateData(next, nextLen, -int32(bstate), 0, int32(goneBack-back))
			if !ok {
				mb.lastErrPos = currentSubject
				return 0, 0, 0, dfaStatusWSSize
			}
		}
		endCode += int(code[endCode].link)
		if code[endCode].op != dfaOpAlt {
			break
		}
	}
	return endCode, currentSubject, nextLen, dfaStatusOK
}

func (mb *dfaMatchBlock) evalWordBoundary(codevalue dfaOp, ptr, clen, endSubject int, c uint32, utf bool) (bool, dfaStatus) {
	tblProps := &mb.pat.tables.props
	var leftWord, rightWord bool
	if ptr > mb.checkSubjOff {
		temp := ptr - 1
		if utf {
			for temp > mb.checkSubjOff && (mb.subj.at(temp)&0xC0) == 0x80 {
				if st := mb.scanStep(); st != dfaStatusOK {
					return false, st
				}
				temp--
			}
		}
		if temp < mb.startUsedPtr {
			mb.startUsedPtr = temp
		}
		var prevC rune
		if utf {
			prevC, _ = mb.subj.decodeRuneInSpan(temp, endSubject)
		} else {
			prevC = rune(mb.subj.at(temp))
		}
		if codevalue == dfaOpUCPWordBoundary || codevalue == dfaOpNotUCPWordBoundary {
			leftWord = ucp.IsUCPWord(prevC)
		} else {
			leftWord = prevC < 256 && (tblProps[byte(prevC)]&charWord) != 0
		}
	}
	if clen > 0 {
		if ptr >= mb.lastUsedPtr {
			temp := ptr + clen
			if temp > mb.lastUsedPtr {
				mb.lastUsedPtr = temp
			}
		}
		if codevalue == dfaOpUCPWordBoundary || codevalue == dfaOpNotUCPWordBoundary {
			rightWord = ucp.IsUCPWord(rune(c))
		} else {
			rightWord = c < 256 && (tblProps[byte(c)]&charWord) != 0
		}
	}
	return (leftWord == rightWord) == (codevalue == dfaOpNotWordBoundary || codevalue == dfaOpNotUCPWordBoundary), dfaStatusOK
}

// saveTopWorkspaceHeader records the active bank metadata in mb.ws for top-level
// (rlevel == 1) non-error outcomes (match, partial, or no-match, matching
// PCRE2's pcre2_dfa_match workspace semantics); hard errors never call this
// helper, leaving mb.ws invalidated (savedCount == 0).
func (mb *dfaMatchBlock) saveTopWorkspaceHeader(rlevel uint32, bankToggle uint8, startActiveLen int) {
	if rlevel == 1 {
		mb.ws.savedBank = bankToggle
		mb.ws.savedCount = startActiveLen
	}
}

func (mb *dfaMatchBlock) execDollarOp(
	codevalue dfaOp,
	stateOffset, ptr, clen int,
	c uint32,
	nlLen int8,
	couldContinue, partialNewline, resetCouldContinue bool,
	endSubject int,
	moptions dfaMatchOption,
	poptions compileOption,
	nl NewlineMode,
	partialMode, linearFallback bool,
	active []dfaState,
	activeLen int,
	next []dfaState,
	nextLen int,
) (int, int, int8, bool, bool, bool, dfaStatus) {
	if codevalue == dfaOpDoll {
		if (moptions & dfaMatchNotEOL) == 0 {
			if clen == 0 && (moptions&dfaMatchPartialHard) != 0 {
				couldContinue = true
			} else {
				atNL := false
				if clen > 0 && (poptions&optDollarEndOnly) == 0 {
					nlLen = mb.evalNewline(ptr, clen, c, nl, nlLen)
					atNL = nlLen > 0
				}
				if clen == 0 || (atNL && ptr == endSubject-int(nlLen)) {
					var ok bool
					activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
					if !ok {
						mb.lastErrPos = ptr
						return activeLen, nextLen, nlLen, couldContinue, partialNewline, resetCouldContinue, dfaStatusWSSize
					}
				} else if ptr+1 >= endSubject && partialMode && nl == NewlineCRLF && c == '\r' {
					if (moptions & dfaMatchPartialHard) != 0 {
						resetCouldContinue = true
						var ok bool
						nextLen, ok = dfaAddStateData(next, nextLen, -int32(stateOffset+1), 0, 1)
						if !ok {
							mb.lastErrPos = ptr
							return activeLen, nextLen, nlLen, couldContinue, partialNewline, resetCouldContinue, dfaStatusWSSize
						}
					} else {
						couldContinue = true
						partialNewline = true
					}
				}
			}
		}
		return activeLen, nextLen, nlLen, couldContinue, partialNewline, resetCouldContinue, dfaStatusOK
	}

	nlLen = mb.evalNewline(ptr, clen, c, nl, nlLen)
	atNL := nlLen > 0
	if (moptions & dfaMatchNotEOL) == 0 {
		if clen == 0 && (moptions&dfaMatchPartialHard) != 0 {
			couldContinue = true
		} else if clen == 0 || ((linearFallback || (poptions&optDollarEndOnly) == 0) && atNL) {
			var ok bool
			activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
			if !ok {
				mb.lastErrPos = ptr
				return activeLen, nextLen, nlLen, couldContinue, partialNewline, resetCouldContinue, dfaStatusWSSize
			}
		} else if ptr+1 >= endSubject && partialMode && nl == NewlineCRLF && c == '\r' {
			if (moptions & dfaMatchPartialHard) != 0 {
				resetCouldContinue = true
				var ok bool
				nextLen, ok = dfaAddStateData(next, nextLen, -int32(stateOffset+1), 0, 1)
				if !ok {
					mb.lastErrPos = ptr
					return activeLen, nextLen, nlLen, couldContinue, partialNewline, resetCouldContinue, dfaStatusWSSize
				}
			} else {
				couldContinue = true
				partialNewline = true
			}
		}
	} else if atNL {
		var ok bool
		activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
		if !ok {
			mb.lastErrPos = ptr
			return activeLen, nextLen, nlLen, couldContinue, partialNewline, resetCouldContinue, dfaStatusWSSize
		}
	}
	return activeLen, nextLen, nlLen, couldContinue, partialNewline, resetCouldContinue, dfaStatusOK
}

func (mb *dfaMatchBlock) execAnyNLOp(
	stateOffset, ptr int,
	c uint32,
	endSubject int,
	moptions dfaMatchOption,
	resetCouldContinue bool,
	next []dfaState,
	nextLen int,
) (int, bool, dfaStatus) {
	switch c {
	case 0x0B, 0x0C, 0x85, 0x2028, 0x2029:
		if mb.bsr == BSRAnyCRLF {
			return nextLen, resetCouldContinue, dfaStatusOK
		}
		fallthrough
	case '\n':
		var ok bool
		nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
		if !ok {
			mb.lastErrPos = ptr
			return nextLen, resetCouldContinue, dfaStatusWSSize
		}
	case '\r':
		var ok bool
		if ptr+1 >= endSubject {
			nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
			if (moptions & dfaMatchPartialHard) != 0 {
				resetCouldContinue = true
			}
		} else if mb.subj.at(ptr+1) == '\n' {
			nextLen, ok = dfaAddStateData(next, nextLen, -int32(stateOffset+1), 0, 1)
		} else {
			nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
		}
		if !ok {
			mb.lastErrPos = ptr
			return nextLen, resetCouldContinue, dfaStatusWSSize
		}
	}
	return nextLen, resetCouldContinue, dfaStatusOK
}

func (mb *dfaMatchBlock) execCharBoundRepeatOp(
	codevalue dfaOp,
	inst *dfaInst,
	stateOffset, ptr, clen int,
	curCount int32,
	c, d uint32,
	utfOrUCP bool,
	active []dfaState,
	activeLen int,
	next []dfaState,
	nextLen int,
) (int, int, dfaStatus) {
	caseless := false
	switch codevalue {
	case dfaOpExacti, dfaOpNotExacti,
		dfaOpUptoi, dfaOpMinUptoi, dfaOpPosUptoi,
		dfaOpNotUptoi, dfaOpNotMinUptoi, dfaOpNotPosUptoi:
		caseless = true
		codevalue -= dfaOpStari - dfaOpStar
	}
	isExact := codevalue == dfaOpExact || codevalue == dfaOpNotExact
	if !isExact {
		var ok bool
		activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
		if !ok {
			mb.lastErrPos = ptr
			return activeLen, nextLen, dfaStatusWSSize
		}
	}
	if clen > 0 {
		if dfaCharMatches(c, d, caseless, utfOrUCP, mb.pat.tables) == (codevalue < dfaOpNotStar) {
			if !isExact && (codevalue == dfaOpPosUpto || codevalue == dfaOpNotPosUpto) {
				activeLen--
			}
			count := int(curCount) + 1
			var ok bool
			if count >= int(inst.max) {
				nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
			} else {
				nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset), int32(count))
			}
			if !ok {
				mb.lastErrPos = ptr
				return activeLen, nextLen, dfaStatusWSSize
			}
		}
	}
	return activeLen, nextLen, dfaStatusOK
}

func (mb *dfaMatchBlock) execAssertOp(
	codevalue dfaOp,
	inst *dfaInst,
	stateOffset, ptr int,
	rlevel uint32,
	rws *dfaRWSBlock,
	active []dfaState,
	activeLen int,
	bankToggle uint8,
	startActiveLen int,
) (*dfaRWSBlock, int, dfaStatus, bool) {
	code := mb.prog.code
	endasscode := dfaGroupEnd(code, stateOffset)
	var rwsSt dfaStatus
	if rws, rwsSt = mb.ensureRWS(rws, dfaRWSVirtAssertUnits); rwsSt != dfaStatusOK {
		return rws, activeLen, rwsSt, true
	}
	localStates := rws.borrowFrame(dfaRWSVirtAssertUnits)
	_, st := mb.internalDFAMatch(stateOffset, ptr, ptr, nil, 0, localStates, rlevel, rws)
	rws.releaseFrame(dfaRWSVirtAssertUnits)
	if st != dfaStatusOK && st != dfaStatusNoMatch {
		if st == dfaStatusPartial {
			mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
		}
		return rws, activeLen, st, true
	}
	if (st == dfaStatusOK) == (codevalue == dfaOpAssert || codevalue == dfaOpAssertBack) {
		var ok bool
		activeLen, ok = dfaAddState(active, activeLen, int32(endasscode+1), 0)
		if !ok {
			mb.lastErrPos = ptr
			return rws, activeLen, dfaStatusWSSize, true
		}
	}
	return rws, activeLen, dfaStatusOK, false
}

func (mb *dfaMatchBlock) execCondOp(
	inst *dfaInst,
	stateOffset, currentSubject, ptr int,
	rlevel uint32,
	rws *dfaRWSBlock,
	active []dfaState,
	activeLen int,
	bankToggle uint8,
	startActiveLen int,
) (*dfaRWSBlock, int, dfaStatus, bool) {
	code := mb.prog.code
	codelink := int(inst.link)
	condPC := stateOffset + 1
	if code[condPC].op == dfaOpCallout || code[condPC].op == dfaOpCalloutStr {
		failed, callSt := mb.doCallout(code[condPC].ch, currentSubject, ptr)
		if callSt != dfaStatusOK {
			return rws, activeLen, callSt, true
		}
		if failed {
			return rws, activeLen, dfaStatusOK, false
		}
		condPC++
	}
	condcode := code[condPC].op
	if condcode == dfaOpCRef || condcode == dfaOpDNCRef || condcode == dfaOpDNRRef {
		mb.lastErrPos = ptr
		return rws, activeLen, dfaStatusUCond, true
	}
	var target int32
	switch condcode {
	case dfaOpFalse, dfaOpFail:
		target = int32(stateOffset + codelink + 1)
	case dfaOpTrue:
		target = int32(condPC + 1)
	case dfaOpRRef:
		if code[condPC].ch != dfaRRefAny {
			mb.lastErrPos = ptr
			return rws, activeLen, dfaStatusUCond, true
		}
		if mb.recursive != nil {
			target = int32(condPC + 1)
		} else {
			target = int32(stateOffset + codelink + 1)
		}
	default:
		asscode := condPC
		endasscode := dfaGroupEnd(code, asscode)
		var rwsSt dfaStatus
		if rws, rwsSt = mb.ensureRWS(rws, dfaRWSVirtAssertUnits); rwsSt != dfaStatusOK {
			return rws, activeLen, rwsSt, true
		}
		localStates := rws.borrowFrame(dfaRWSVirtAssertUnits)
		_, st := mb.internalDFAMatch(asscode, ptr, ptr, nil, 0, localStates, rlevel, rws)
		rws.releaseFrame(dfaRWSVirtAssertUnits)
		if st != dfaStatusOK && st != dfaStatusNoMatch {
			if st == dfaStatusPartial {
				mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
			}
			return rws, activeLen, st, true
		}
		if (st == dfaStatusOK) == (condcode == dfaOpAssert || condcode == dfaOpAssertBack) {
			target = int32(endasscode + 1)
		} else {
			target = int32(stateOffset + codelink + 1)
		}
	}
	var ok bool
	activeLen, ok = dfaAddState(active, activeLen, target, 0)
	if !ok {
		mb.lastErrPos = ptr
		return rws, activeLen, dfaStatusWSSize, true
	}
	return rws, activeLen, dfaStatusOK, false
}

func (mb *dfaMatchBlock) execRecurseOp(
	inst *dfaInst,
	stateOffset, ptr int,
	utf bool,
	rlevel uint32,
	rws *dfaRWSBlock,
	active []dfaState,
	activeLen int,
	next []dfaState,
	nextLen int,
	bankToggle uint8,
	startActiveLen int,
) (*dfaRWSBlock, int, int, dfaStatus, bool) {
	code := mb.prog.code
	callpat := int(inst.link)
	var recno uint32
	if callpat != 0 {
		recno = code[callpat].ch
	}
	if stateOffset+1 < len(code) && code[stateOffset+1].op == dfaOpCRef {
		mb.lastErrPos = ptr
		return rws, activeLen, nextLen, dfaStatusUItem, true
	}
	var rwsSt dfaStatus
	if rws, rwsSt = mb.ensureRWS(rws, dfaRWSVirtRecurseUnits); rwsSt != dfaStatusOK {
		return rws, activeLen, nextLen, rwsSt, true
	}
	localStates := rws.borrowFrame(dfaRWSVirtRecurseUnits)

	for ri := mb.recursive; ri != nil; ri = ri.prevrec {
		if recno == ri.groupNum && ptr == ri.subjectPosition && mb.lastUsedPtr == ri.lastUsedPtr {
			rws.releaseFrame(dfaRWSVirtRecurseUnits)
			mb.lastErrPos = ptr
			return rws, activeLen, nextLen, dfaStatusRecurseLoop, true
		}
	}

	recBuf, allocSt := mb.acquireRecOffsets()
	if allocSt != dfaStatusOK {
		rws.releaseFrame(dfaRWSVirtRecurseUnits)
		return rws, activeLen, nextLen, allocSt, true
	}

	recBuf.rec = dfaRecursionInfo{
		prevrec:         mb.recursive,
		subjectPosition: ptr,
		lastUsedPtr:     mb.lastUsedPtr,
		groupNum:        recno,
	}
	mb.recursive = &recBuf.rec
	localOffsets := recBuf.offsets[:]

	rc, st := mb.internalDFAMatch(callpat, ptr, ptr, localOffsets, 1000, localStates, rlevel, rws)

	rws.releaseFrame(dfaRWSVirtRecurseUnits)
	mb.recursive = recBuf.rec.prevrec

	if st == dfaStatusOK {
		if rc == 0 {
			mb.releaseRecOffsets(recBuf)
			mb.lastErrPos = ptr
			return rws, activeLen, nextLen, dfaStatusRecurseOverflow, true
		}
		for k := rc*2 - 2; k >= 0; k -= 2 {
			charcount, stepSt := mb.countUTFCharsInSpan(localOffsets[k], localOffsets[k+1], utf)
			if stepSt != dfaStatusOK {
				mb.releaseRecOffsets(recBuf)
				return rws, activeLen, nextLen, stepSt, true
			}
			var ok bool
			if charcount > 0 {
				nextLen, ok = dfaAddStateData(next, nextLen, -int32(stateOffset+1), 0, int32(charcount-1))
			} else {
				activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
			}
			if !ok {
				mb.releaseRecOffsets(recBuf)
				mb.lastErrPos = ptr
				return rws, activeLen, nextLen, dfaStatusWSSize, true
			}
		}
		mb.releaseRecOffsets(recBuf)
		return rws, activeLen, nextLen, dfaStatusOK, false
	}
	mb.releaseRecOffsets(recBuf)
	if st != dfaStatusNoMatch {
		if st == dfaStatusPartial {
			mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
		}
		return rws, activeLen, nextLen, st, true
	}
	return rws, activeLen, nextLen, dfaStatusOK, false
}

func (mb *dfaMatchBlock) execBraPosOp(
	codevalue dfaOp,
	stateOffset, curIdx, ptr, clen int,
	nlLen int8,
	utf, linearFallback, hasThompson bool,
	rlevel uint32,
	rws *dfaRWSBlock,
	active []dfaState,
	activeLen int,
	next []dfaState,
	nextLen int,
	bankToggle uint8,
	startActiveLen int,
) (*dfaRWSBlock, int, int, int, int, int8, dfaStatus, bool) {
	code := mb.prog.code
	var rwsSt dfaStatus
	if rws, rwsSt = mb.ensureRWS(rws, dfaRWSVirtAssertUnits); rwsSt != dfaStatusOK {
		return rws, activeLen, nextLen, ptr, clen, nlLen, rwsSt, true
	}
	localStates := rws.borrowFrame(dfaRWSVirtAssertUnits)

	allowZero := false
	subCode := stateOffset
	if codevalue == dfaOpBraPosZero {
		allowZero = true
		subCode++
	}

	localPtr := ptr
	matchedCount := 0
	localOffsets := mb.localOffsetsSlot(rlevel)
	for {
		_, st := mb.internalDFAMatch(subCode, localPtr, ptr, localOffsets, 2, localStates, rlevel, rws)
		if st != dfaStatusOK {
			if st != dfaStatusNoMatch {
				rws.releaseFrame(dfaRWSVirtAssertUnits)
				if st == dfaStatusPartial {
					mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
				}
				return rws, activeLen, nextLen, ptr, clen, nlLen, st, true
			}
			break
		}
		charcount := localOffsets[1] - localOffsets[0]
		if charcount == 0 {
			if linearFallback {
				matchedCount++
			}
			break
		}
		localPtr += charcount
		matchedCount++
	}
	rws.releaseFrame(dfaRWSVirtAssertUnits)

	if matchedCount > 0 || allowZero {
		endSubpattern := dfaGroupEnd(code, subCode)
		nextStateOffset := endSubpattern + 1
		var ok bool
		if linearFallback && localPtr == ptr {
			activeLen, ok = dfaAddState(active, activeLen, int32(nextStateOffset), 0)
		} else if !hasThompson && curIdx+1 >= activeLen && nextLen == 0 {
			ptr = localPtr
			clen = 0
			nlLen = -1
			nextLen, ok = dfaAddState(next, nextLen, int32(nextStateOffset), 0)
		} else {
			charcount, stepSt := mb.countUTFCharsInSpan(ptr, localPtr, utf)
			if stepSt != dfaStatusOK {
				return rws, activeLen, nextLen, ptr, clen, nlLen, stepSt, true
			}
			nextLen, ok = dfaAddStateData(next, nextLen, -int32(nextStateOffset), 0, int32(charcount-1))
		}
		if !ok {
			mb.lastErrPos = ptr
			return rws, activeLen, nextLen, ptr, clen, nlLen, dfaStatusWSSize, true
		}
	}
	return rws, activeLen, nextLen, ptr, clen, nlLen, dfaStatusOK, false
}

func (mb *dfaMatchBlock) execOnceOp(
	stateOffset, curIdx, ptr, clen int,
	nlLen int8,
	utf, hasThompson bool,
	rlevel uint32,
	rws *dfaRWSBlock,
	active []dfaState,
	activeLen int,
	next []dfaState,
	nextLen int,
	bankToggle uint8,
	startActiveLen int,
) (*dfaRWSBlock, int, int, int, int, int, int8, dfaStatus, bool) {
	code := mb.prog.code
	var rwsSt dfaStatus
	if rws, rwsSt = mb.ensureRWS(rws, dfaRWSVirtAssertUnits); rwsSt != dfaStatusOK {
		return rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, rwsSt, true
	}
	localStates := rws.borrowFrame(dfaRWSVirtAssertUnits)
	localOffsets := mb.localOffsetsSlot(rlevel)
	_, st := mb.internalDFAMatch(stateOffset, ptr, ptr, localOffsets, 2, localStates, rlevel, rws)
	rws.releaseFrame(dfaRWSVirtAssertUnits)

	if st == dfaStatusOK {
		endSubpattern := dfaGroupEnd(code, stateOffset)
		nextStateOffset := endSubpattern + 1
		charcount := localOffsets[1] - localOffsets[0]

		repeatStateOffset := -1
		if code[endSubpattern].op == dfaOpKetRMax || code[endSubpattern].op == dfaOpKetRMin {
			repeatStateOffset = endSubpattern - int(code[endSubpattern].link)
		}

		var ok bool
		if charcount == 0 {
			activeLen, ok = dfaAddState(active, activeLen, int32(nextStateOffset), 0)
			if !ok {
				mb.lastErrPos = ptr
				return rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, dfaStatusWSSize, true
			}
		} else if !hasThompson && curIdx+1 >= activeLen && nextLen == 0 {
			ptr += charcount
			clen = 0
			nlLen = -1
			nextLen, ok = dfaAddState(next, nextLen, int32(nextStateOffset), 0)
			if !ok {
				mb.lastErrPos = ptr
				return rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, dfaStatusWSSize, true
			}
			if repeatStateOffset >= 0 {
				activeLen = 0
				curIdx = -1
				activeLen, ok = dfaAddState(active, activeLen, int32(repeatStateOffset), 0)
				if !ok {
					mb.lastErrPos = ptr
					return rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, dfaStatusWSSize, true
				}
			}
		} else {
			var stepSt dfaStatus
			charcount, stepSt = mb.countUTFCharsInSpan(localOffsets[0], localOffsets[1], utf)
			if stepSt != dfaStatusOK {
				return rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, stepSt, true
			}
			nextLen, ok = dfaAddStateData(next, nextLen, -int32(nextStateOffset), 0, int32(charcount-1))
			if !ok {
				mb.lastErrPos = ptr
				return rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, dfaStatusWSSize, true
			}
			if repeatStateOffset >= 0 {
				nextLen, ok = dfaAddStateData(next, nextLen, -int32(repeatStateOffset), 0, int32(charcount-1))
				if !ok {
					mb.lastErrPos = ptr
					return rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, dfaStatusWSSize, true
				}
			}
		}
	} else if st != dfaStatusNoMatch {
		if st == dfaStatusPartial {
			mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
		}
		return rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, st, true
	}
	return rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, dfaStatusOK, false
}

// dfaRunMatchLoop executes the breadth-first DFA active-state machine,
// monomorphized across GCShapes uint8 (standard single-origin DFAMatch and
// DFAPartialMatch), uint16 (single-origin LinearFallback), and uint32
// (multi-origin Thompson search for unanchored LinearFallback). Because
// uint32(^M(0)) folds to a compile-time constant in each GCShape instantiation
// without dictionary indirection, standard DFAMatch eliminates all
// LinearFallback, dedupSeen, and Thompson branches at compile time.
func dfaRunMatchLoop[M uint8 | uint16 | uint32](
	mb *dfaMatchBlock,
	_ M,
	thisStartCode, endCode, currentSubject, startOffset int,
	offsets []int,
	offsetcount int,
	states []dfaState,
	nextLen int,
	rlevel uint32,
	isAssertSubpat bool,
	rws *dfaRWSBlock,
) (int, dfaStatus) {
	linearFallback := uint32(^M(0)) != 0xFF
	isThompson := uint32(^M(0)) > 0xFFFF

	code := mb.prog.code
	classes := mb.pat.classes
	subj := mb.subj
	endSubject := mb.endSubject
	subjBytes := subj.b
	subjStr := subj.s
	isBytes := subj.isBytes
	if isBytes {
		subjBytes = subjBytes[:endSubject]
	} else {
		subjStr = subjStr[:endSubject]
	}
	moptions := mb.moptions
	poptions := mb.poptions
	nl := mb.nl
	utf := (poptions & optUTF) != 0
	utfOrUCP := utf || (poptions&optUCP) != 0
	unlimited := mb.unlimited
	tbl := mb.pat.tables
	tblProps := &tbl.props
	tblLower := &tbl.lower
	partialMode := (moptions & (dfaMatchPartialHard | dfaMatchPartialSoft)) != 0

	stateCap := len(states) / 2
	active := states[:stateCap]
	next := states[stateCap : 2*stateCap]
	activeLen := 0

	if rlevel == 1 {
		mb.ws.invalidateRestart()
	}
	bankToggle := uint8(0)
	startActiveLen := 0

	var th *dfaThompsonState
	if isThompson {
		th = &mb.ws.th
	}
	var dedupSeen *[dfaFallbackDedupInts]int32
	if isThompson || (linearFallback && rlevel == 1) {
		dedupSeen = mb.dedupBuf
	}

	ptr := currentSubject
	curOrigin := currentSubject
	var dedupGen int32
	hasMatch := false
	matchCount := 0
	couldContinue := false
	partialNewline := false
	resetCouldContinue := false

	for {
		if !unlimited {
			if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
				return 0, stepSt
			}
		}
		if linearFallback && dedupSeen != nil {
			dedupGen = nextDedupGen(mb.ws, dedupSeen)
		}

		partialNewline = false
		couldContinue = resetCouldContinue
		resetCouldContinue = false

		active, next = next, active
		activeLen = nextLen
		nextLen = 0
		startActiveLen = activeLen
		bankToggle ^= 1

		if isThompson {
			var advSt dfaStatus
			var done bool
			ptr, advSt, done = mb.thompsonStageByte(th, active, activeLen, ptr, startOffset, endSubject, utf)
			if advSt != dfaStatusOK {
				return 0, advSt
			}
			if done {
				break
			}
			activeLen = 0
		}

		if ptr > mb.lastUsedPtr {
			mb.lastUsedPtr = ptr
		}

		var c uint32
		var clen int
		if uint(ptr) < uint(endSubject) {
			if !utf {
				if isBytes {
					c = uint32(subjBytes[ptr])
				} else {
					c = uint32(subjStr[ptr])
				}
				clen = 1
			} else {
				var b0 byte
				if isBytes {
					b0 = subjBytes[ptr]
				} else {
					b0 = subjStr[ptr]
				}
				if b0 < 0x80 {
					c = uint32(b0)
					clen = 1
				} else {
					r, sz := subj.decodeRuneInSpan(ptr, endSubject)
					c = uint32(r)
					clen = sz
				}
			}
		}
		nlLen := int8(-1)

		hasStates := true
		if isThompson {
			var grpSt dfaStatus
			activeLen, curOrigin, grpSt, hasStates = mb.thompsonFirstGroup(th, active, nextLen, code, thisStartCode, ptr, clen, startOffset, endSubject, dedupSeen, dedupGen)
			if grpSt != dfaStatusOK {
				return 0, grpSt
			}
		}

		for hasStates {
			for curIdx := 0; curIdx < activeLen; curIdx++ {
				if !unlimited {
					if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
						return 0, stepSt
					}
				}
				stEntry := active[curIdx]
				so32 := stEntry.offset
				curCount := stEntry.count

				if so32 < 0 {
					curData := stEntry.data
					if curData > 0 {
						if linearFallback && curIdx > 0 {
							dup := false
							prev := active[:curIdx]
							for j := range prev {
								if !unlimited {
									if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
										return 0, stepSt
									}
								}
								if prev[j] == stEntry {
									dup = true
									break
								}
							}
							if dup {
								continue
							}
						}
						var ok bool
						nextLen, ok = dfaAddStateData(next, nextLen, so32, curCount, curData-1)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
						if couldContinue {
							resetCouldContinue = true
						}
						continue
					}
					so32 = -so32
					active[curIdx].offset = so32
				}
				stateOffset := int(so32)

				if linearFallback && dedupSeen != nil && uint32(so32) < 256 && uint32(curCount) <= 1 {
					dKey := (uint32(so32) << 1) | uint32(curCount)
					if dedupSeen[dKey] == dedupGen {
						continue
					}
					dedupSeen[dKey] = dedupGen
				} else if curIdx > 0 {
					dup := false
					prev := active[:curIdx]
					if unlimited {
						for j := range prev {
							if prev[j].offset == so32 && prev[j].count == curCount {
								dup = true
								break
							}
						}
					} else {
						for j := range prev {
							if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
								return 0, stepSt
							}
							if prev[j].offset == so32 && prev[j].count == curCount {
								dup = true
								break
							}
						}
					}
					if dup {
						continue
					}
				}

				inst := &code[stateOffset]
				codevalue := inst.op

				if clen == 0 && partialMode && dfaInspectsChar(codevalue) {
					couldContinue = true
				}

				d := inst.ch
				caseless := false

				switch codevalue {
				case dfaOpKet, dfaOpKetRMin, dfaOpKetRMax, dfaOpKetRPos:
					if stateOffset != endCode {
						if uint(activeLen) >= uint(len(active)) {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
						active[activeLen] = dfaState{offset: int32(stateOffset + 1)}
						activeLen++
						if codevalue != dfaOpKet {
							if uint(activeLen) >= uint(len(active)) {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
							active[activeLen] = dfaState{offset: int32(stateOffset - int(inst.link))}
							activeLen++
						}
					} else {
						matchOrigin := curOrigin
						endAnchored := (moptions&dfaMatchEndAnchored) != 0 || (poptions&optEndAnchored) != 0
						allowMatch := (!linearFallback || rlevel > 1 || !endAnchored || ptr == endSubject) &&
							((linearFallback && rlevel > 1) ||
								ptr > matchOrigin ||
								((moptions&dfaMatchNotEmpty) == 0 &&
									((moptions&dfaMatchNotEmptyAtStart) == 0 ||
										matchOrigin > mb.startOffset)))
						if allowMatch {
							if isThompson && (th.bestStart < 0 || int32(matchOrigin) < th.bestStart) {
								th.bestStart = int32(matchOrigin)
								hasMatch = false
								matchCount = 0
							}
							if !isThompson || int32(matchOrigin) == th.bestStart {
								if !hasMatch {
									hasMatch = true
									if offsetcount >= 2 {
										matchCount = 1
									} else {
										matchCount = 0
									}
								} else if matchCount > 0 {
									matchCount++
									if matchCount*2 > offsetcount {
										matchCount = 0
									}
								}
								cnt := matchCount*2 - 2
								if matchCount == 0 {
									cnt = offsetcount - 2
								}
								if cnt > 0 {
									copy(offsets[2:2+cnt], offsets[0:cnt])
								}
								if offsetcount >= 2 {
									offsets[0] = matchOrigin
									offsets[1] = ptr
								}
								if (moptions&dfaMatchShortest) != 0 && (!linearFallback || rlevel == 1) ||
									(linearFallback && isAssertSubpat) {
									if isThompson {
										mb.thompsonWinStart = matchOrigin
									}
									mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
									return matchCount, dfaStatusOK
								}
							}
						}
					}

				case dfaOpAlt:
					p := dfaSkipAltChain(code, stateOffset)
					var ok bool
					activeLen, ok = dfaAddState(active, activeLen, int32(p), 0)
					if !ok {
						mb.lastErrPos = ptr
						return 0, dfaStatusWSSize
					}

				case dfaOpBra, dfaOpSBra, dfaOpCBra, dfaOpSCBra:
					p := stateOffset
					end := activeLen
					for {
						if uint(end) >= uint(len(active)) {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
						active[end] = dfaState{offset: int32(p + 1)}
						end++
						p += int(code[p].link)
						if code[p].op != dfaOpAlt {
							break
						}
					}
					activeLen = end

				case dfaOpBraZero, dfaOpBraMinZero:
					aLen := activeLen
					if aLen < 0 || aLen+2 > len(active) {
						mb.lastErrPos = ptr
						return 0, dfaStatusWSSize
					}
					active[aLen] = dfaState{offset: int32(stateOffset + 1)}
					p := dfaGroupEnd(code, stateOffset+1)
					active[aLen+1] = dfaState{offset: int32(p + 1)}
					activeLen = aLen + 2

				case dfaOpSkipZero:
					p := dfaGroupEnd(code, stateOffset+1)
					var ok bool
					activeLen, ok = dfaAddState(active, activeLen, int32(p+1), 0)
					if !ok {
						mb.lastErrPos = ptr
						return 0, dfaStatusWSSize
					}

				case dfaOpCirc:
					if ptr == 0 && (moptions&dfaMatchNotBOL) == 0 {
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpCircM:
					if (ptr == 0 && (moptions&dfaMatchNotBOL) == 0) ||
						((ptr != endSubject || (poptions&optAltCircumflex) != 0) &&
							mb.wasNewline(ptr)) {
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpEOD:
					if ptr >= endSubject {
						if (moptions & dfaMatchPartialHard) != 0 {
							mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
							return 0, dfaStatusPartial
						}
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpSOD:
					if ptr == 0 {
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpSOM:
					somTarget := startOffset
					if linearFallback {
						somTarget = mb.startOffset
					}
					if ptr == somTarget {
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpAny:
					if clen > 0 {
						nlLen = mb.evalNewline(ptr, clen, c, nl, nlLen)
						if nlLen == 0 {
							if ptr+1 >= endSubject &&
								(moptions&dfaMatchPartialHard) != 0 &&
								nl == NewlineCRLF &&
								c == '\r' {
								couldContinue = true
								partialNewline = true
							} else {
								var ok bool
								nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
								if !ok {
									mb.lastErrPos = ptr
									return 0, dfaStatusWSSize
								}
							}
						}
					}

				case dfaOpAllAny:
					if clen > 0 {
						var ok bool
						nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpEODN:
					if clen > 0 {
						nlLen = mb.evalNewline(ptr, clen, c, nl, nlLen)
					}
					if clen == 0 || (nlLen > 0 && ptr == endSubject-int(nlLen)) {
						if (moptions & dfaMatchPartialHard) != 0 {
							mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
							return 0, dfaStatusPartial
						}
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpDoll, dfaOpDollM:
					var dollSt dfaStatus
					activeLen, nextLen, nlLen, couldContinue, partialNewline, resetCouldContinue, dollSt = mb.execDollarOp(
						codevalue, stateOffset, ptr, clen, c, nlLen,
						couldContinue, partialNewline, resetCouldContinue,
						endSubject, moptions, poptions, nl, partialMode, linearFallback,
						active, activeLen, next, nextLen,
					)
					if dollSt != dfaStatusOK {
						return 0, dollSt
					}

				case dfaOpDigit, dfaOpWhitespace, dfaOpWordchar:
					if clen > 0 && c < 256 && dfaTypeMatchesProps(tblProps, codevalue, byte(c)) {
						var ok bool
						nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpNotDigit, dfaOpNotWhitespace, dfaOpNotWordchar:
					if clen > 0 && (c >= 256 || dfaTypeMatchesProps(tblProps, codevalue, byte(c))) {
						var ok bool
						nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpWordBoundary, dfaOpNotWordBoundary, dfaOpNotUCPWordBoundary, dfaOpUCPWordBoundary:
					wbMatched, wbSt := mb.evalWordBoundary(codevalue, ptr, clen, endSubject, c, utf)
					if wbSt != dfaStatusOK {
						return 0, wbSt
					}
					if wbMatched {
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpProp, dfaOpNotProp:
					if clen > 0 {
						if ucp.MatchProperty(rune(c), inst.propType, inst.propData) == (codevalue == dfaOpProp) {
							var ok bool
							nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}
					}

				case dfaOpTypeStar, dfaOpTypeMinStar, dfaOpTypePlus, dfaOpTypeMinPlus,
					dfaOpTypeQuery, dfaOpTypeMinQuery, dfaOpTypeUpto, dfaOpTypeMinUpto,
					dfaOpTypeExact, dfaOpTypePosStar, dfaOpTypePosPlus, dfaOpTypePosQuery,
					dfaOpTypePosUpto:
					subOp := inst.subOp
					if (codevalue == dfaOpTypePlus || codevalue == dfaOpTypeMinPlus || codevalue == dfaOpTypePosPlus) &&
						(subOp >= dfaOpNotDigit && subOp <= dfaOpWordchar || subOp == dfaOpAllAny) {
						count := int(curCount)
						if count > 0 {
							if uint(activeLen) >= uint(len(active)) {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
							active[activeLen] = dfaState{offset: int32(stateOffset + 1)}
							activeLen++
						}
						if clen > 0 {
							var matched bool
							if c >= 256 {
								matched = subOp != dfaOpDigit && subOp != dfaOpWhitespace && subOp != dfaOpWordchar
							} else {
								matched = dfaTypeMatchesProps(tblProps, subOp, byte(c))
							}
							if matched {
								if count > 0 && codevalue == dfaOpTypePosPlus {
									activeLen--
								}
								nextCount := count + 1
								if linearFallback {
									nextCount = 1
								}
								if uint(nextLen) >= uint(len(next)) {
									mb.lastErrPos = ptr
									return 0, dfaStatusWSSize
								}
								next[nextLen] = dfaState{offset: int32(stateOffset), count: int32(nextCount)}
								nextLen++
							}
						}
						break
					}
					if subOp == dfaOpAnyByte {
						mb.lastErrPos = ptr
						return 0, dfaStatusUItem
					}
					isPlus := codevalue == dfaOpTypePlus || codevalue == dfaOpTypeMinPlus || codevalue == dfaOpTypePosPlus
					isQuery := codevalue == dfaOpTypeQuery || codevalue == dfaOpTypeMinQuery || codevalue == dfaOpTypePosQuery
					isStar := codevalue == dfaOpTypeStar || codevalue == dfaOpTypeMinStar || codevalue == dfaOpTypePosStar
					isExact := codevalue == dfaOpTypeExact
					isPos := codevalue >= dfaOpTypePosStar

					count := int(curCount)
					if isPlus {
						if count > 0 {
							var ok bool
							activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}
					} else if !isExact {
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

					if clen > 0 {
						matched := false
						useData := false
						ncount := 0
						switch subOp {
						case dfaOpProp, dfaOpNotProp:
							matched = ucp.MatchProperty(rune(c), inst.propType, inst.propData) == (subOp == dfaOpProp)
						case dfaOpExtUni:
							var nptr int
							var st dfaStatus
							nptr, ncount, st = mb.matchExtUni(rune(c), ptr+clen, endSubject, utf)
							if st != dfaStatusOK {
								return 0, st
							}
							if !isPlus && !isQuery && !isStar && nptr >= endSubject && (moptions&dfaMatchPartialHard) != 0 {
								resetCouldContinue = true
							}
							matched = true
							useData = true
						case dfaOpAnyNL:
							switch c {
							case 0x0B, 0x0C, 0x85, 0x2028, 0x2029:
								matched = mb.bsr != BSRAnyCRLF
							case '\r':
								if ptr+1 < endSubject && mb.subj.at(ptr+1) == '\n' {
									ncount = 1
								}
								matched = true
							case '\n':
								matched = true
							}
							useData = true
						case dfaOpVSpace, dfaOpNotVSpace:
							matched = ucp.IsVSpace(rune(c)) == (subOp == dfaOpVSpace)
							useData = true
						case dfaOpHSpace, dfaOpNotHSpace:
							matched = ucp.IsHSpace(rune(c)) == (subOp == dfaOpHSpace)
							useData = true
						case dfaOpAny:
							if ptr+1 >= endSubject &&
								(moptions&dfaMatchPartialHard) != 0 &&
								nl == NewlineCRLF && c == '\r' {
								couldContinue = true
								partialNewline = true
							} else {
								nlLen = mb.evalNewline(ptr, clen, c, nl, nlLen)
								if nlLen == 0 {
									matched = true
								}
							}
						default:
							if c >= 256 {
								matched = subOp != dfaOpDigit && subOp != dfaOpWhitespace && subOp != dfaOpWordchar
							} else {
								matched = dfaTypeMatchesProps(tblProps, subOp, byte(c))
							}
						}
						if matched {
							if isPos && (!isPlus || count > 0) {
								activeLen--
							}
							nextOff := stateOffset
							nextCount := 0
							switch {
							case isPlus:
								if linearFallback {
									nextCount = 1
								} else {
									nextCount = count + 1
								}
							case isQuery:
								nextOff = stateOffset + 1
							case isStar:
							default:
								count++
								if count >= int(inst.max) {
									nextOff = stateOffset + 1
								} else {
									nextCount = count
								}
							}
							var ok bool
							if useData {
								nextLen, ok = dfaAddStateData(next, nextLen, -int32(nextOff), int32(nextCount), int32(ncount))
							} else {
								nextLen, ok = dfaAddState(next, nextLen, int32(nextOff), int32(nextCount))
							}
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}
					}

				case dfaOpChar:
					if clen > 0 && c == d {
						if uint(nextLen) >= uint(len(next)) {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
						next[nextLen] = dfaState{offset: int32(stateOffset + 1)}
						nextLen++
					}

				case dfaOpChari:
					if clen > 0 {
						var matched bool
						if utfOrUCP {
							matched = c == d || d == dfaCharOtherCase(tbl, true, c)
						} else {
							matched = tblLower[byte(c)] == tblLower[byte(d)]
						}
						if matched {
							var ok bool
							nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}
					}

				case dfaOpExtUni:
					if clen > 0 {
						nptr, ncount, st := mb.matchExtUni(rune(c), ptr+clen, endSubject, utf)
						if st != dfaStatusOK {
							return 0, st
						}
						if nptr >= endSubject && (moptions&dfaMatchPartialHard) != 0 {
							resetCouldContinue = true
						}
						var ok bool
						nextLen, ok = dfaAddStateData(next, nextLen, -int32(stateOffset+1), 0, int32(ncount))
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpAnyNL:
					if clen > 0 {
						var anySt dfaStatus
						nextLen, resetCouldContinue, anySt = mb.execAnyNLOp(stateOffset, ptr, c, endSubject, moptions, resetCouldContinue, next, nextLen)
						if anySt != dfaStatusOK {
							return 0, anySt
						}
					}

				case dfaOpNotVSpace:
					if clen > 0 && !ucp.IsVSpace(rune(c)) {
						var ok bool
						nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpVSpace:
					if clen > 0 && ucp.IsVSpace(rune(c)) {
						var ok bool
						nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpNotHSpace:
					if clen > 0 && !ucp.IsHSpace(rune(c)) {
						var ok bool
						nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpHSpace:
					if clen > 0 && ucp.IsHSpace(rune(c)) {
						var ok bool
						nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpNot:
					if clen > 0 && c != d {
						var ok bool
						nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				case dfaOpNoti:
					if clen > 0 {
						otherd := dfaCharOtherCase(tbl, utfOrUCP, d)
						if c != d && c != otherd {
							var ok bool
							nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}
					}

				case dfaOpPlusi, dfaOpMinPlusi, dfaOpPosPlusi,
					dfaOpNotPlusi, dfaOpNotMinPlusi, dfaOpNotPosPlusi:
					caseless = true
					codevalue -= dfaOpStari - dfaOpStar
					fallthrough
				case dfaOpPlus, dfaOpMinPlus, dfaOpPosPlus,
					dfaOpNotPlus, dfaOpNotMinPlus, dfaOpNotPosPlus:
					count := int(curCount)
					if count > 0 {
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}
					if clen > 0 {
						if dfaCharMatches(c, d, caseless, utfOrUCP, tbl) == (codevalue < dfaOpNotStar) {
							if count > 0 && (codevalue == dfaOpPosPlus || codevalue == dfaOpNotPosPlus) {
								activeLen--
							}
							if linearFallback {
								count = 1
							} else {
								count++
							}
							var ok bool
							nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset), int32(count))
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}
					}

				case dfaOpQueryi, dfaOpMinQueryi, dfaOpPosQueryi,
					dfaOpNotQueryi, dfaOpNotMinQueryi, dfaOpNotPosQueryi:
					caseless = true
					codevalue -= dfaOpStari - dfaOpStar
					fallthrough
				case dfaOpQuery, dfaOpMinQuery, dfaOpPosQuery,
					dfaOpNotQuery, dfaOpNotMinQuery, dfaOpNotPosQuery:
					var ok bool
					activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
					if !ok {
						mb.lastErrPos = ptr
						return 0, dfaStatusWSSize
					}
					if clen > 0 {
						if dfaCharMatches(c, d, caseless, utfOrUCP, tbl) == (codevalue < dfaOpNotStar) {
							if codevalue == dfaOpPosQuery || codevalue == dfaOpNotPosQuery {
								activeLen--
							}
							nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset+1), 0)
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}
					}

				case dfaOpStari, dfaOpMinStari, dfaOpPosStari,
					dfaOpNotStari, dfaOpNotMinStari, dfaOpNotPosStari:
					caseless = true
					codevalue -= dfaOpStari - dfaOpStar
					fallthrough
				case dfaOpStar, dfaOpMinStar, dfaOpPosStar,
					dfaOpNotStar, dfaOpNotMinStar, dfaOpNotPosStar:
					var ok bool
					activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
					if !ok {
						mb.lastErrPos = ptr
						return 0, dfaStatusWSSize
					}
					if clen > 0 {
						if dfaCharMatches(c, d, caseless, utfOrUCP, tbl) == (codevalue < dfaOpNotStar) {
							if codevalue == dfaOpPosStar || codevalue == dfaOpNotPosStar {
								activeLen--
							}
							nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset), 0)
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}
					}

				case dfaOpExacti, dfaOpNotExacti, dfaOpExact, dfaOpNotExact,
					dfaOpUptoi, dfaOpMinUptoi, dfaOpPosUptoi,
					dfaOpNotUptoi, dfaOpNotMinUptoi, dfaOpNotPosUptoi,
					dfaOpUpto, dfaOpMinUpto, dfaOpPosUpto,
					dfaOpNotUpto, dfaOpNotMinUpto, dfaOpNotPosUpto:
					var bSt dfaStatus
					activeLen, nextLen, bSt = mb.execCharBoundRepeatOp(codevalue, inst, stateOffset, ptr, clen, curCount, c, d, utfOrUCP, active, activeLen, next, nextLen)
					if bSt != dfaStatusOK {
						return 0, bSt
					}

				case dfaOpClass, dfaOpNClass, dfaOpXClass, dfaOpEClass:
					isInClass := false
					if clen > 0 {
						if codevalue == dfaOpClass {
							if c < 256 {
								bits := &classes[inst.ch]
								isInClass = (bits[c>>3] & (1 << (c & 7))) != 0
							}
						} else if codevalue == dfaOpNClass {
							if c > 255 {
								isInClass = true
							} else {
								bits := &classes[inst.ch]
								isInClass = (bits[c>>3] & (1 << (c & 7))) != 0
							}
						} else {
							xc := &mb.pat.xclasses[inst.ch]
							isInClass = xc.matches(rune(c))
						}
					}
					nextStateOffset := stateOffset + 1
					var nextInst *dfaInst
					var ecodeOp dfaOp
					if nextStateOffset < len(code) {
						nextInst = &code[nextStateOffset]
						ecodeOp = nextInst.op
					}
					switch ecodeOp {
					case dfaOpCRStar, dfaOpCRMinStar, dfaOpCRPosStar:
						if uint(activeLen) >= uint(len(active)) {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
						if !isInClass || ecodeOp != dfaOpCRPosStar {
							active[activeLen] = dfaState{offset: int32(nextStateOffset + 1)}
							activeLen++
						}
						if isInClass {
							var ok bool
							nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset), 0)
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}

					case dfaOpCRPlus, dfaOpCRMinPlus, dfaOpCRPosPlus:
						count := int(curCount)
						if count > 0 {
							if uint(activeLen) >= uint(len(active)) {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
							if !isInClass || ecodeOp != dfaOpCRPosPlus {
								active[activeLen] = dfaState{offset: int32(nextStateOffset + 1)}
								activeLen++
							}
						}
						if isInClass {
							nextCount := count + 1
							if linearFallback {
								nextCount = 1
							}
							var ok bool
							nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset), int32(nextCount))
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}

					case dfaOpCRQuery, dfaOpCRMinQuery, dfaOpCRPosQuery:
						if uint(activeLen) >= uint(len(active)) {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
						if !isInClass || ecodeOp != dfaOpCRPosQuery {
							active[activeLen] = dfaState{offset: int32(nextStateOffset + 1)}
							activeLen++
						}
						if isInClass {
							var ok bool
							nextLen, ok = dfaAddState(next, nextLen, int32(nextStateOffset+1), 0)
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}

					case dfaOpCRRange, dfaOpCRMinRange, dfaOpCRPosRange:
						count := int(curCount)
						rMin := int(nextInst.min)
						rMax := int(nextInst.max)
						if count >= rMin {
							if uint(activeLen) >= uint(len(active)) {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
							if !isInClass || ecodeOp != dfaOpCRPosRange {
								active[activeLen] = dfaState{offset: int32(nextStateOffset + 1)}
								activeLen++
							}
						}
						if isInClass {
							if !linearFallback || rMax != 0 || count < rMin {
								count++
							}
							var ok bool
							if count >= rMax && rMax != 0 {
								nextLen, ok = dfaAddState(next, nextLen, int32(nextStateOffset+1), 0)
							} else {
								nextLen, ok = dfaAddState(next, nextLen, int32(stateOffset), int32(count))
							}
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}

					default:
						if isInClass {
							var ok bool
							nextLen, ok = dfaAddState(next, nextLen, int32(nextStateOffset), 0)
							if !ok {
								mb.lastErrPos = ptr
								return 0, dfaStatusWSSize
							}
						}
					}

				case dfaOpFail:
					// Always fails this state thread.

				case dfaOpAssert, dfaOpAssertNot, dfaOpAssertBack, dfaOpAssertBackNot:
					var retSt dfaStatus
					var ret bool
					rws, activeLen, retSt, ret = mb.execAssertOp(codevalue, inst, stateOffset, ptr, rlevel, rws, active, activeLen, bankToggle, startActiveLen)
					if ret {
						return 0, retSt
					}

				case dfaOpCond, dfaOpSCond:
					var retSt dfaStatus
					var ret bool
					rws, activeLen, retSt, ret = mb.execCondOp(inst, stateOffset, currentSubject, ptr, rlevel, rws, active, activeLen, bankToggle, startActiveLen)
					if ret {
						return 0, retSt
					}

				case dfaOpRecurse:
					var retSt dfaStatus
					var ret bool
					rws, activeLen, nextLen, retSt, ret = mb.execRecurseOp(inst, stateOffset, ptr, utf, rlevel, rws, active, activeLen, next, nextLen, bankToggle, startActiveLen)
					if ret {
						return 0, retSt
					}

				case dfaOpBraPos, dfaOpSBraPos, dfaOpCBraPos, dfaOpSCBraPos, dfaOpBraPosZero:
					var retSt dfaStatus
					var ret bool
					rws, activeLen, nextLen, ptr, clen, nlLen, retSt, ret = mb.execBraPosOp(
						codevalue, stateOffset, curIdx, ptr, clen, nlLen, utf, linearFallback, isThompson,
						rlevel, rws, active, activeLen, next, nextLen, bankToggle, startActiveLen,
					)
					if ret {
						return 0, retSt
					}

				case dfaOpOnce:
					var retSt dfaStatus
					var ret bool
					rws, activeLen, nextLen, curIdx, ptr, clen, nlLen, retSt, ret = mb.execOnceOp(
						stateOffset, curIdx, ptr, clen, nlLen, utf, isThompson,
						rlevel, rws, active, activeLen, next, nextLen, bankToggle, startActiveLen,
					)
					if ret {
						return 0, retSt
					}

				case dfaOpCallout, dfaOpCalloutStr:
					failed, callSt := mb.doCallout(inst.ch, curOrigin, ptr)
					if callSt != dfaStatusOK {
						return 0, callSt
					}
					if !failed {
						var ok bool
						activeLen, ok = dfaAddState(active, activeLen, int32(stateOffset+1), 0)
						if !ok {
							mb.lastErrPos = ptr
							return 0, dfaStatusWSSize
						}
					}

				default:
					mb.lastErrPos = ptr
					return 0, dfaStatusUItem
				}
			}

			if !isThompson {
				break
			}
			var grpSt dfaStatus
			activeLen, curOrigin, grpSt, hasStates = mb.thompsonNextGroup(th, active, nextLen, code, thisStartCode, ptr, curOrigin, dedupSeen, dedupGen)
			if grpSt != dfaStatusOK {
				return 0, grpSt
			}
		}

		if isThompson {
			if clen == 0 {
				break
			}
			if nextLen == 0 && (th.bestStart >= 0 || ptr+clen > mb.thompsonSeedMax) {
				break
			}
		} else if nextLen == 0 {
			if couldContinue &&
				((moptions&dfaMatchPartialHard) != 0 ||
					((moptions&dfaMatchPartialSoft) != 0 && !hasMatch)) &&
				(partialNewline ||
					(ptr >= endSubject &&
						(ptr > mb.startUsedPtr || mb.allowEmptyPart))) {
				mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
				return 0, dfaStatusPartial
			}
			break
		}

		ptr += clen
	}

	if !isThompson && hasMatch &&
		(!linearFallback || rlevel == 1) &&
		((moptions&dfaMatchEndAnchored) != 0 || (poptions&optEndAnchored) != 0) &&
		ptr < endSubject {
		hasMatch = false
		matchCount = 0
	}

	if hasMatch {
		if isThompson {
			mb.thompsonWinStart = int(th.bestStart)
		}
		mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
		return matchCount, dfaStatusOK
	}
	mb.saveTopWorkspaceHeader(rlevel, bankToggle, startActiveLen)
	return 0, dfaStatusNoMatch
}

// internalDFAMatch executes single-origin breadth-first DFA matching (used for
// all DFAMatch, DFAPartialMatch, and recursive assertion/atomic/subroutine subpatterns).
func (mb *dfaMatchBlock) internalDFAMatch(
	thisStartCode int,
	currentSubject int,
	startOffset int,
	offsets []int,
	offsetcount int,
	states []dfaState,
	rlevel uint32,
	rws *dfaRWSBlock,
) (int, dfaStatus) {
	if !mb.unlimited {
		mb.matchCallCount++
		if mb.workLimited && mb.matchCallCount > mb.matchLimit {
			return 0, dfaStatusMatchLimit
		}
	}
	if mb.depthLimited && uint64(rlevel) > mb.depthLimit {
		return 0, dfaStatusDepthLimit
	}
	rlevel++
	offsetcount &^= 1

	code := mb.prog.code
	utf := (mb.poptions & optUTF) != 0
	stateCap := len(states) / 2
	active := states[:stateCap]
	next := states[stateCap : 2*stateCap]
	nextLen := 0

	var endCode int
	startOp := code[thisStartCode].op
	isAssertSubpat := startOp == dfaOpAssert || startOp == dfaOpAssertNot ||
		startOp == dfaOpAssertBack || startOp == dfaOpAssertBackNot
	if startOp == dfaOpAssertBack || startOp == dfaOpAssertBackNot {
		var initSt dfaStatus
		endCode, currentSubject, nextLen, initSt = mb.initLookbehindStart(thisStartCode, currentSubject, utf, next, nextLen)
		if initSt != dfaStatusOK {
			return 0, initSt
		}
	} else {
		endCode = thisStartCode
		if rlevel == 1 && (mb.moptions&dfaMatchRestart) != 0 {
			endCode = dfaGroupEnd(code, thisStartCode)
			nextLen = mb.ws.savedCount
			if mb.ws.savedBank == 0 {
				copy(next[:nextLen], active[:nextLen])
			}
		} else {
			end := nextLen
			for {
				if end >= len(next) {
					mb.lastErrPos = currentSubject
					return 0, dfaStatusWSSize
				}
				next[end] = dfaState{offset: int32(endCode + 1)}
				end++
				endCode += int(code[endCode].link)
				if code[endCode].op != dfaOpAlt {
					break
				}
			}
			nextLen = end
		}
	}

	if mb.linearFallbackMode {
		return dfaRunMatchLoop(
			mb, uint16(0),
			thisStartCode, endCode, currentSubject, startOffset,
			offsets, offsetcount, states, nextLen, rlevel, isAssertSubpat, rws,
		)
	}
	return dfaRunMatchLoop(
		mb, uint8(0),
		thisStartCode, endCode, currentSubject, startOffset,
		offsets, offsetcount, states, nextLen, rlevel, isAssertSubpat, rws,
	)
}

// thompsonDFAMatch executes top-level multi-origin Thompson DFA search for
// unanchored hybrid linear-time fallback (REQ-match-linear-fallback).
func (mb *dfaMatchBlock) thompsonDFAMatch(
	currentSubject int,
	startOffset int,
	offsets []int,
	offsetcount int,
	states []dfaState,
) (int, dfaStatus) {
	if !mb.unlimited {
		mb.matchCallCount++
		if mb.workLimited && mb.matchCallCount > mb.matchLimit {
			return 0, dfaStatusMatchLimit
		}
	}
	if mb.depthLimited && mb.depthLimit == 0 {
		return 0, dfaStatusDepthLimit
	}
	offsetcount &^= 1

	code := mb.prog.code
	stateCap := len(states) / 2
	next := states[stateCap : 2*stateCap]
	nextLen := 0

	endCode := 0
	for {
		if nextLen >= len(next) {
			mb.lastErrPos = currentSubject
			return 0, dfaStatusWSSize
		}
		next[nextLen] = dfaState{offset: int32(endCode + 1)}
		nextLen++
		endCode += int(code[endCode].link)
		if code[endCode].op != dfaOpAlt {
			break
		}
	}

	mb.initThompson(nextLen, stateCap, currentSubject)
	return dfaRunMatchLoop(
		mb, uint32(0),
		0, endCode, currentSubject, startOffset,
		offsets, offsetcount, states, nextLen, 1, false, mb.baseRWS,
	)
}

func invalidateNonRestartDFAWorkspace(ws *DFAWorkspace, restart bool) {
	if ws != nil && !ws.inUse && !restart {
		ws.invalidateRestart()
	}
}

// DFAMatch executes PCRE2's breadth-first alternative DFA matching engine on
// subject, finding all matches starting at the earliest matching position in
// descending length order (or only the shortest match when [DFAMatchConfig.Shortest] is set).
func (p *Pattern) DFAMatch(ctx context.Context, policy ExecPolicy, subject string, cfg DFAMatchConfig) (res DFAMatchResult, ok bool, err error) {
	invalidateNonRestartDFAWorkspace(cfg.Workspace, cfg.Restart)
	if err = validateMatchCallPrefix(ctx, p, policy); err != nil {
		return
	}
	subj := newStringSubject(subject)
	outcome, err := p.dfaMatchInternal(ctx, &policy, &subj, cfg.toInternalMask(), cfg.StartOffset, cfg.OffsetLimit, cfg.MaxResults, cfg.Workspace, cfg.Callout, &res, nil)
	return res, err == nil && outcome == PartialOutcomeComplete, err
}

// DFAMatchBytes executes PCRE2's breadth-first alternative DFA matching engine
// on subject byte slice.
func (p *Pattern) DFAMatchBytes(ctx context.Context, policy ExecPolicy, subject []byte, cfg DFAMatchConfig) (res DFAMatchResult, ok bool, err error) {
	invalidateNonRestartDFAWorkspace(cfg.Workspace, cfg.Restart)
	if err = validateMatchCallPrefix(ctx, p, policy); err != nil {
		return
	}
	subj := newBytesSubject(subject)
	outcome, err := p.dfaMatchInternal(ctx, &policy, &subj, cfg.toInternalMask(), cfg.StartOffset, cfg.OffsetLimit, cfg.MaxResults, cfg.Workspace, cfg.Callout, &res, nil)
	return res, err == nil && outcome == PartialOutcomeComplete, err
}

// DFAPartialMatch executes an explicit partial match on subject using PCRE2's
// breadth-first alternative DFA matching engine.
func (p *Pattern) DFAPartialMatch(ctx context.Context, policy ExecPolicy, subject string, cfg DFAPartialMatchConfig) (res DFAPartialMatchResult, err error) {
	invalidateNonRestartDFAWorkspace(cfg.Workspace, cfg.Restart)
	if err = validateMatchCallPrefix(ctx, p, policy); err != nil {
		return
	}
	subj := newStringSubject(subject)
	err = p.runDFAPartialMatch(ctx, &policy, &subj, &cfg, &res)
	return
}

// DFAPartialMatchBytes executes an explicit partial match on subject byte slice
// using PCRE2's breadth-first alternative DFA matching engine.
func (p *Pattern) DFAPartialMatchBytes(ctx context.Context, policy ExecPolicy, subject []byte, cfg DFAPartialMatchConfig) (res DFAPartialMatchResult, err error) {
	invalidateNonRestartDFAWorkspace(cfg.Workspace, cfg.Restart)
	if err = validateMatchCallPrefix(ctx, p, policy); err != nil {
		return
	}
	subj := newBytesSubject(subject)
	err = p.runDFAPartialMatch(ctx, &policy, &subj, &cfg, &res)
	return
}

func (p *Pattern) runDFAPartialMatch(ctx context.Context, policy *ExecPolicy, subj *subjectView, cfg *DFAPartialMatchConfig, dst *DFAPartialMatchResult) error {
	if cfg.Mode != PartialSoft && cfg.Mode != PartialHard {
		return &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Message: "DFAPartialMatchConfig.Mode must be PartialSoft or PartialHard",
		}
	}
	pOpt := dfaMatchPartialSoft
	if cfg.Mode == PartialHard {
		pOpt = dfaMatchPartialHard
	}
	_, err := p.dfaMatchInternal(ctx, policy, subj, cfg.toInternalMask(pOpt), cfg.StartOffset, cfg.OffsetLimit, cfg.MaxResults, cfg.Workspace, cfg.Callout, &dst.match, dst)
	return err
}

func (mb *dfaMatchBlock) finishError(status dfaStatus) error {
	switch status {
	case dfaStatusAborted:
		return mb.abortErr
	case dfaStatusMatchLimit:
		return &LimitError{
			Phase:                PhaseMatch,
			Kind:                 LimitWork,
			Limit:                mb.matchLimit,
			FromPatternDirective: mb.workFromPat,
			Message:              "DFA match work limit exceeded",
		}
	case dfaStatusDepthLimit:
		return &LimitError{
			Phase:                PhaseMatch,
			Kind:                 LimitDepth,
			Limit:                mb.depthLimit,
			FromPatternDirective: mb.depthFromPat,
			Message:              "DFA recursion depth limit exceeded",
		}
	case dfaStatusHeapLimit:
		return &LimitError{
			Phase:                PhaseMatch,
			Kind:                 LimitMemory,
			Limit:                mb.memErrLimit,
			FromPatternDirective: mb.memErrFromPat,
			Message:              "DFA recursion workspace memory limit exceeded",
		}
	case dfaStatusRecurseLoop:
		return &PatternRuntimeError{
			Kind:          RuntimeErrorRecurseLoop,
			SubjectOffset: mb.lastErrPos,
			Message:       "recursion loop detected in DFA match",
		}
	case dfaStatusUItem:
		return &PatternRuntimeError{
			Kind:          RuntimeErrorDFAUItem,
			SubjectOffset: mb.lastErrPos,
			Message:       "pattern item is not supported by DFA matching",
		}
	case dfaStatusUCond:
		return &PatternRuntimeError{
			Kind:          RuntimeErrorDFAUCond,
			SubjectOffset: mb.lastErrPos,
			Message:       "conditional construct is not supported by DFA matching",
		}
	case dfaStatusRecurseOverflow:
		return &PatternRuntimeError{
			Kind:          RuntimeErrorDFARecurse,
			SubjectOffset: mb.lastErrPos,
			Message:       "too many results from recursive subpattern in DFA matching",
		}
	case dfaStatusWSSize:
		return &PatternRuntimeError{
			Kind:          RuntimeErrorDFAWSSize,
			SubjectOffset: mb.lastErrPos,
			Message:       "DFA workspace size exceeded",
		}
	default:
		return &PatternRuntimeError{
			Kind:          RuntimeErrorDFAUItem,
			SubjectOffset: mb.lastErrPos,
			Message:       "unexpected DFA runtime error",
		}
	}
}

func (p *Pattern) dfaMatchInternal(
	ctx context.Context,
	policy *ExecPolicy,
	subj *subjectView,
	options dfaMatchOption,
	startOffset int,
	offsetLimit OptInt,
	maxResultsOpt OptInt,
	workspace *DFAWorkspace,
	callout CalloutHandler,
	dstMatch *DFAMatchResult,
	dstPartial *DFAPartialMatchResult,
) (PartialMatchOutcome, error) {
	// Callers (DFAMatch, DFAPartialMatch) already validated ctx/p/policy via validateMatchCallPrefix.
	if workspace != nil && workspace.inUse {
		return PartialOutcomeNoMatch, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Message: "DFAWorkspace is already in use by an active DFA match",
		}
	}
	if workspace != nil && (options&dfaMatchRestart) == 0 {
		workspace.invalidateRestart()
		workspace.pat = p
	}

	const maxDFAResults = maxInt / int(max(uint64(2*wordBytes), bytesPerSpan))
	cfgMaxRes, hasMaxRes := maxResultsOpt.Get()
	if hasMaxRes {
		if cfgMaxRes < 0 {
			return PartialOutcomeNoMatch, &ConfigError{
				Kind:    ConfigErrorInvalidOption,
				Message: fmt.Sprintf("MaxResults %d must be non-negative", cfgMaxRes),
			}
		}
		if cfgMaxRes > maxDFAResults {
			return PartialOutcomeNoMatch, &ConfigError{
				Kind:    ConfigErrorInvalidOption,
				Message: fmt.Sprintf("MaxResults %d exceeds maximum slice capacity", cfgMaxRes),
			}
		}
	}

	if workspace != nil && (workspace.hasCustom || len(workspace.states) > 0) &&
		(workspace.maxStates < minDFAWorkspaceStates || len(workspace.states) < 2*minDFAWorkspaceStates) {
		return PartialOutcomeNoMatch, &PatternRuntimeError{
			Kind:          RuntimeErrorDFAWSSize,
			SubjectOffset: startOffset,
			Message:       "DFA workspace maxStates must be at least 3",
		}
	}

	length := subj.len()
	if err := validateStartOffset(startOffset, length); err != nil {
		return PartialOutcomeNoMatch, err
	}

	if (options&(dfaMatchPartialSoft|dfaMatchPartialHard)) != 0 &&
		(p.effOpts&optEndAnchored) != 0 {
		return PartialOutcomeNoMatch, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Message: "partial matching is incompatible with EndAnchored",
		}
	}

	if (p.effOpts & optMatchInvalidUTF) != 0 {
		return PartialOutcomeNoMatch, &PatternRuntimeError{
			Kind:          RuntimeErrorDFAUInvalidUTF,
			SubjectOffset: startOffset,
			Message:       "MatchInvalidUTF is not supported by DFA matching",
		}
	}

	options |= dfaMatchOption(p.patMatchOpts)

	if (options & dfaMatchRestart) != 0 {
		if workspace == nil || (!workspace.hasCustom && len(workspace.states) == 0) || workspace.pat != p {
			return PartialOutcomeNoMatch, &PatternRuntimeError{
				Kind:          RuntimeErrorDFABadRestart,
				SubjectOffset: startOffset,
				Message:       "invalid or uninitialized DFA workspace for Restart",
			}
		}
		saved, ok := dfaWorkspaceSavedBank(workspace)
		if !ok {
			return PartialOutcomeNoMatch, &PatternRuntimeError{
				Kind:          RuntimeErrorDFABadRestart,
				SubjectOffset: startOffset,
				Message:       "invalid or uninitialized DFA workspace for Restart",
			}
		}
		codeLen := int64(len(p.dfa.code))
		for idx := range saved {
			rawOff := int64(saved[idx].offset)
			if rawOff < 0 {
				rawOff = -rawOff
			}
			if rawOff <= 0 || rawOff >= codeLen {
				return PartialOutcomeNoMatch, &PatternRuntimeError{
					Kind:          RuntimeErrorDFABadRestart,
					SubjectOffset: startOffset,
					Message:       "invalid DFA workspace state offset for Restart",
				}
			}
		}
	}

	if err := validateOffsetLimit(p, offsetLimit); err != nil {
		return PartialOutcomeNoMatch, err
	}
	bumpalongLimit := length
	if offLim, ok := offsetLimit.Get(); ok && offLim < bumpalongLimit {
		bumpalongLimit = offLim
	}

	var eff effectiveExecLimits
	if !p.hasPatLimits {
		eff = computePolicyExecLimits(*policy)
	} else {
		eff = computeEffectiveExecLimits(*policy, p.patLimits)
	}
	polMemLimited := !policy.unlimitedMemory
	polMaxMemBytes := policy.maxMemoryBytes

	var cctx context.Context
	if !isSentinelContext(ctx) {
		cctx = cancellableContext(ctx)
	}
	var utfWorkUsed uint64
	utf := (p.effOpts & optUTF) != 0
	if utf && (options&dfaMatchNoUTFCheck) == 0 {
		dfaBudget := execBudget{
			ctx:       cctx,
			phase:     PhaseMatch,
			eff:       eff,
			unlimited: cctx == nil && !eff.workLimited,
		}
		badOff, _, ok, err := subj.validateUTF8SubjectBudget(startOffset, int(p.maxLookbehind), &dfaBudget)
		if err != nil {
			return PartialOutcomeNoMatch, err
		}
		if !ok {
			return PartialOutcomeNoMatch, &ConfigError{
				Kind:    ConfigErrorInvalidUTF8,
				Offset:  badOff,
				Message: "invalid UTF-8 byte sequence in subject",
			}
		}
		utfWorkUsed = dfaBudget.workUsed
	}

	maxResults := max(int(p.captureCount)+1, 100)
	if hasMaxRes {
		maxResults = cfgMaxRes
	}
	offsetsBytes := uint64(maxResults) * uint64(2*wordBytes)

	var wsPermBytes, wsTempBytes uint64
	needInitCustomWS := workspace != nil && !workspace.hasCustom && len(workspace.states) == 0
	if needInitCustomWS {
		wsPermBytes = defaultDFAWorkspaceBytes
	} else if workspace == nil {
		wsTempBytes = defaultDFAWorkspaceBytes
	}
	wsAllocBytes := wsPermBytes + wsTempBytes
	if polMemLimited && wsAllocBytes > polMaxMemBytes {
		return PartialOutcomeNoMatch, &LimitError{
			Phase:                PhaseMatch,
			Kind:                 LimitMemory,
			Limit:                polMaxMemBytes,
			FromPatternDirective: false,
			Message:              "DFA workspace allocation exceeds memory limit",
		}
	}
	if polMemLimited && offsetsBytes > polMaxMemBytes-wsAllocBytes {
		return PartialOutcomeNoMatch, &LimitError{
			Phase:                PhaseMatch,
			Kind:                 LimitMemory,
			Limit:                polMaxMemBytes,
			FromPatternDirective: false,
			Message:              "DFA match offsets allocation exceeds memory limit",
		}
	}

	wsObj := workspace
	pooledWS := false
	if wsObj != nil {
		if needInitCustomWS {
			wsObj.states = make([]dfaState, defaultDFAWorkspaceSlots)
			wsObj.maxStates = DefaultDFAWorkspaceStates
			wsObj.hasCustom = true
		}
	} else {
		wsObj = dfaDefaultWorkspacePool.Get().(*DFAWorkspace)
		pooledWS = true
	}
	wantOffsetsLen := maxResults * 2
	if polMemLimited && cap(wsObj.offsets) > wantOffsetsLen {
		wsObj.offsets = nil
	}
	if wantOffsetsLen > 0 {
		if cap(wsObj.offsets) < wantOffsetsLen {
			wsObj.offsets = make([]int, wantOffsetsLen)
		} else {
			wsObj.offsets = wsObj.offsets[:wantOffsetsLen]
		}
	}

	mb := &wsObj.mb
	mb.initCommon(wsObj, cctx, p, subj, startOffset, options, &eff)
	mb.polMaxMemBytes = polMaxMemBytes
	mb.polMemLimited = polMemLimited
	mb.polMemFromPat = false
	mb.polLiveBytes = wsAllocBytes + offsetsBytes
	mb.wsPermBytes = wsPermBytes
	mb.offsetsBytes = offsetsBytes
	mb.matchCallCount = utfWorkUsed
	mb.calloutHandler = callout
	if callout != nil {
		if wsObj.calloutState == nil {
			wsObj.calloutState = new(calloutFrameState)
		}
		mb.calloutState = wsObj.calloutState
	} else {
		mb.calloutState = nil
	}

	wsObj.inUse = true
	if callout != nil || cctx != nil {
		return p.dfaMatchExecGuarded(wsObj, pooledWS, maxResults, bumpalongLimit, dstMatch, dstPartial)
	}
	outcome, err := p.dfaMatchExec(wsObj, maxResults, bumpalongLimit, dstMatch, dstPartial)
	releaseDFAWorkspace(wsObj, pooledWS)
	return outcome, err
}

//go:noinline
func (p *Pattern) dfaMatchExecGuarded(
	wsObj *DFAWorkspace,
	pooledWS bool,
	maxResults int,
	bumpalongLimit int,
	dstMatch *DFAMatchResult,
	dstPartial *DFAPartialMatchResult,
) (PartialMatchOutcome, error) {
	defer releaseDFAWorkspace(wsObj, pooledWS)
	return p.dfaMatchExec(wsObj, maxResults, bumpalongLimit, dstMatch, dstPartial)
}

func releaseDFAWorkspace(wsObj *DFAWorkspace, pooledWS bool) {
	wsObj.inUse = false
	mb := &wsObj.mb
	if mb.baseRWS != nil || mb.freeRecOffsets != nil {
		mb.releaseBaseRWS()
	}
	if mb.calloutState != nil {
		*mb.calloutState = calloutFrameState{gen: mb.calloutState.gen}
		mb.calloutState = nil
	}
	if mb.thompsonSearch {
		wsObj.th.nextOrigins = nil
		wsObj.th.staging = nil
	}
	mb.ws = nil
	mb.pat = nil
	mb.prog = nil
	mb.subj = subjectView{}
	if mb.ctx != nil {
		mb.ctx = nil
	}
	if mb.linearFallbackMode {
		mb.ownedRWSSlot = nil
		mb.dedupBuf = nil
	}
	if mb.recursive != nil {
		mb.recursive = nil
	}
	if mb.calloutHandler != nil {
		mb.calloutHandler = nil
	}
	if mb.abortErr != nil {
		mb.abortErr = nil
	}
	if pooledWS {
		wsObj.pat = nil
		wsObj.invalidateRestart()
		if cap(wsObj.offsets) > 4096 {
			wsObj.offsets = nil
		}
		if cap(wsObj.nextOrigins) > 1024 {
			wsObj.nextOrigins = nil
		}
		if cap(wsObj.staging) > 1024 {
			wsObj.staging = nil
		}
		dfaDefaultWorkspacePool.Put(wsObj)
	}
}

func (p *Pattern) dfaMatchExec(
	wsObj *DFAWorkspace,
	maxResults int,
	bumpalongLimit int,
	dstMatch *DFAMatchResult,
	dstPartial *DFAPartialMatchResult,
) (PartialMatchOutcome, error) {
	mb := &wsObj.mb
	wsStates := wsObj.states
	stateCap := len(wsStates) / 2
	var offsets []int
	if maxResults > 0 {
		offsets = wsObj.offsets
	}
	prog := mb.prog
	subj := mb.subj
	length := mb.endSubject
	options := mb.moptions
	startOffset := mb.startOffset
	utf := (p.effOpts & optUTF) != 0

	startMatch := startOffset
	endSubject := length
	reqCUPtr := startMatch - 1
	anchored := (options&(dfaMatchAnchored|dfaMatchRestart)) != 0 || prog.isAnchored
	startline := prog.isStartLine
	firstline := !anchored && (p.effOpts&optFirstLine) != 0

	hasFirstCU := false
	var firstCU, firstCU2 byte
	var startBits *[32]byte
	if prog.hasFirstCU {
		hasFirstCU = true
		firstCU = prog.firstCU
		firstCU2 = prog.firstCU2
	} else if !startline && prog.hasStartBits {
		startBits = &prog.startBits
	}

	hasReqCU := false
	var reqCU, reqCU2 byte
	if prog.hasReqCU {
		hasReqCU = true
		reqCU = prog.reqCU
		reqCU2 = prog.reqCU2
	}

	memchrFoundFirstCU := -1
	memchrFoundFirstCU2 := -1
	skipMidCRLF := !p.hasCRorLF && (p.effNewline == NewlineAny || p.effNewline == NewlineAnyCRLF || p.effNewline == NewlineCRLF)

	var matchCount int
	var status dfaStatus
	for {
		if (p.effOpts&optNoStartOptimize) == 0 && (options&dfaMatchRestart) == 0 {
			if firstline {
				var err error
				endSubject, err = prefilterFindFirstLineEnd(nil, mb, startMatch, endSubject, p.effNewline, utf)
				if err != nil {
					wsObj.invalidateRestart()
					return PartialOutcomeNoMatch, err
				}
			}

			if anchored {
				if hasFirstCU || startBits != nil {
					ok := startMatch < endSubject
					if ok {
						c := subj.at(startMatch)
						ok = hasFirstCU && (c == firstCU || c == firstCU2)
						if !ok && startBits != nil {
							ok = (startBits[c>>3] & (1 << (c & 7))) != 0
						}
					}
					if !ok {
						status = dfaStatusNoMatch
						break
					}
				}
			} else {
				if hasFirstCU {
					var err error
					startMatch, err = prefilterFindFirstCU(nil, mb, startMatch, endSubject, firstCU, firstCU2, &memchrFoundFirstCU, &memchrFoundFirstCU2)
					if err != nil {
						wsObj.invalidateRestart()
						return PartialOutcomeNoMatch, err
					}
					if (options&(dfaMatchPartialHard|dfaMatchPartialSoft)) == 0 && startMatch >= mb.endSubject {
						status = dfaStatusNoMatch
						break
					}
				} else if startline {
					if startMatch > startOffset {
						var err error
						startMatch, err = prefilterAdvanceStartLine(nil, mb, startMatch, endSubject, p.effNewline, utf)
						if err != nil {
							wsObj.invalidateRestart()
							return PartialOutcomeNoMatch, err
						}
					}
				} else if startBits != nil {
					var err error
					startMatch, err = prefilterFindStartBits(
						nil, mb, startMatch, endSubject,
						startBits, prog.startBitsCount, prog.startBitsBytes,
						&memchrFoundFirstCU, &memchrFoundFirstCU2,
					)
					if err != nil {
						wsObj.invalidateRestart()
						return PartialOutcomeNoMatch, err
					}
					if (options&(dfaMatchPartialHard|dfaMatchPartialSoft)) == 0 && startMatch >= mb.endSubject {
						status = dfaStatusNoMatch
						break
					}
				}
			}

			endSubject = mb.endSubject

			if (options & (dfaMatchPartialHard | dfaMatchPartialSoft)) == 0 {
				if endSubject-startMatch < prog.minLen {
					status = dfaStatusNoMatch
					break
				}
				if hasReqCU {
					pIdx := startMatch
					if hasFirstCU {
						pIdx++
					}
					if pIdx > reqCUPtr {
						hasReq, err := prefilterCheckReqCU(nil, mb, startMatch, pIdx, endSubject, anchored, reqCU, reqCU2, &reqCUPtr)
						if err != nil {
							wsObj.invalidateRestart()
							return PartialOutcomeNoMatch, err
						}
						if !hasReq {
							status = dfaStatusNoMatch
							break
						}
					}
				}
			}
		}

		if startMatch > bumpalongLimit {
			status = dfaStatusNoMatch
			break
		}

		mb.startUsedPtr = startMatch
		mb.lastUsedPtr = startMatch
		mb.recursive = nil
		if mb.baseRWS != nil {
			mb.baseRWS.virtFree = mb.baseRWS.virtSize - dfaRWSVirtHeaderUnits
			mb.baseRWS.stateUsed = 0
		}

		if mb.linearFallbackMode && !anchored && !firstline && endSubject <= 0x7ffffffe &&
			len(wsObj.nextOrigins) >= stateCap && len(wsObj.staging) >= stateCap {
			seedMax := bumpalongLimit
			if (options&(dfaMatchPartialHard|dfaMatchPartialSoft)) == 0 && endSubject-prog.minLen < seedMax {
				seedMax = endSubject - prog.minLen
			}
			mb.thompsonSearch = true
			mb.thompsonSkipMidCRLF = skipMidCRLF
			mb.thompsonSeedMax = seedMax
			mb.thompsonWinStart = startMatch
			matchCount, status = mb.thompsonDFAMatch(startMatch, startOffset, offsets, maxResults*2, wsStates)
			if status == dfaStatusOK {
				startMatch = mb.thompsonWinStart
			}
			break
		}

		matchCount, status = mb.internalDFAMatch(
			0,
			startMatch,
			startOffset,
			offsets,
			maxResults*2,
			wsStates,
			0,
			mb.baseRWS,
		)

		if status != dfaStatusNoMatch || anchored {
			break
		}

		if firstline && mb.isNewline(startMatch) {
			status = dfaStatusNoMatch
			break
		}
		startMatch++
		if utf {
			for startMatch < endSubject && (subj.at(startMatch)&0xC0) == 0x80 {
				if stepSt := mb.prefilterStep(); stepSt != dfaStatusOK {
					wsObj.invalidateRestart()
					return PartialOutcomeNoMatch, mb.finishError(stepSt)
				}
				startMatch++
			}
		}
		if startMatch > endSubject {
			status = dfaStatusNoMatch
			break
		}
		if skipMidCRLF &&
			startMatch < endSubject &&
			subj.at(startMatch-1) == '\r' &&
			subj.at(startMatch) == '\n' {
			startMatch++
		}
	}

	if mb.baseRWS != nil || mb.freeRecOffsets != nil {
		mb.releaseBaseRWS()
	}

	switch status {
	case dfaStatusOK:
		spanCount := matchCount
		overflow := false
		if matchCount == 0 {
			spanCount = maxResults
			overflow = true
		}
		var copiedBytes uint64
		if (options&dfaMatchCopyMatchedSubject) != 0 && length > 0 {
			copiedBytes = uint64(length)
		}
		var spansBytes uint64
		if spanCount > inlineDFASpans {
			spansBytes = mulUint64Sat(uint64(spanCount), bytesPerSpan)
		}
		if mb.polMemLimited {
			need := addUint64Sat(addUint64Sat(mb.wsPermBytes, mb.offsetsBytes), addUint64Sat(copiedBytes, spansBytes))
			if need > mb.polMaxMemBytes {
				wsObj.invalidateRestart()
				return PartialOutcomeNoMatch, &LimitError{
					Phase:                PhaseMatch,
					Kind:                 LimitMemory,
					Limit:                mb.polMaxMemBytes,
					FromPatternDirective: mb.polMemFromPat,
					Message:              "DFA match result allocation exceeds memory limit",
				}
			}
		}
		var copied []byte
		if (options & dfaMatchCopyMatchedSubject) != 0 {
			copied = copyMatchedSubjectBytes(subj)
		}
		if dstMatch != nil {
			dstMatch.spanCount = spanCount
			dstMatch.overflow = overflow
			dstMatch.startCharOffset = startMatch
			dstMatch.leftCharOffset = mb.startUsedPtr
			dstMatch.rightCharOffset = mb.lastUsedPtr
			dstMatch.copiedSubjectBytes = copied
			dstMatch.hasCopiedSubject = (options & dfaMatchCopyMatchedSubject) != 0
			if spanCount > inlineDFASpans {
				spans := make([]Span, spanCount)
				for k := 0; k < spanCount; k++ {
					spans[k] = Span{Start: offsets[k*2], End: offsets[k*2+1]}
				}
				dstMatch.spans = spans
			} else {
				dstMatch.spans = nil
				for k := 0; k < spanCount; k++ {
					dstMatch.inlineSpans[k] = Span{Start: offsets[k*2], End: offsets[k*2+1]}
				}
			}
		}
		if dstPartial != nil {
			dstPartial.outcome = PartialOutcomeComplete
		}
		return PartialOutcomeComplete, nil

	case dfaStatusPartial:
		if dstPartial != nil {
			dstPartial.outcome = PartialOutcomePartial
			dstPartial.partialSpan = NewSpan(startMatch, endSubject)
			dstPartial.lookbehindOffset = mb.startUsedPtr
			dstPartial.rightCharOffset = mb.lastUsedPtr
		}
		return PartialOutcomePartial, nil

	case dfaStatusNoMatch:
		if dstPartial != nil {
			dstPartial.outcome = PartialOutcomeNoMatch
		}
		return PartialOutcomeNoMatch, nil

	default:
		wsObj.invalidateRestart()
		return PartialOutcomeNoMatch, mb.finishError(status)
	}
}

func (v *subjectView) indexByteBetween(from, to int, b byte) int {
	if from < 0 {
		from = 0
	}
	if to > v.end {
		to = v.end
	}
	if from >= to {
		return -1
	}
	if v.isBytes {
		idx := bytes.IndexByte(v.b[from:to], b)
		if idx < 0 {
			return -1
		}
		return from + idx
	}
	idx := strings.IndexByte(v.s[from:to], b)
	if idx < 0 {
		return -1
	}
	return from + idx
}
