package pcre

import "github.com/greatliontech/pcre-go/internal/strategy"

const (
	linearFallbackVMStepThreshold uint64 = 4096
	maxDynamicFallbackDFAStates   int    = 10922
	dfaFallbackDedupInts          int    = 512

	matchToDFAOptionMask matchOption = matchAnchored | matchNoUTFCheck | matchEndAnchored |
		matchNotBOL | matchNotEOL | matchNotEmpty | matchNotEmptyAtStart
)

func isSingleCharFixedDFAOp(op dfaOp) bool {
	switch op {
	case dfaOpNotDigit, dfaOpDigit,
		dfaOpNotWhitespace, dfaOpWhitespace,
		dfaOpNotWordchar, dfaOpWordchar,
		dfaOpAny, dfaOpAllAny,
		dfaOpNotProp, dfaOpProp,
		dfaOpAnyNL,
		dfaOpNotHSpace, dfaOpHSpace,
		dfaOpNotVSpace, dfaOpVSpace,
		dfaOpExtUni,
		dfaOpChar, dfaOpChari, dfaOpNot, dfaOpNoti:
		return true
	default:
		return false
	}
}

func isZeroWidthDFAOp(op dfaOp) bool {
	switch op {
	case dfaOpSOD, dfaOpSOM,
		dfaOpNotWordBoundary, dfaOpWordBoundary,
		dfaOpNotUCPWordBoundary, dfaOpUCPWordBoundary,
		dfaOpEODN, dfaOpEOD,
		dfaOpDoll, dfaOpDollM,
		dfaOpCirc, dfaOpCircM,
		dfaOpCallout, dfaOpCalloutStr:
		return true
	default:
		return false
	}
}

func isGreedySingleItemDFARepeat(op dfaOp) bool {
	switch op {
	case dfaOpStar, dfaOpPlus, dfaOpQuery, dfaOpUpto, dfaOpExact,
		dfaOpPosStar, dfaOpPosPlus, dfaOpPosQuery, dfaOpPosUpto,
		dfaOpStari, dfaOpPlusi, dfaOpQueryi, dfaOpUptoi, dfaOpExacti,
		dfaOpPosStari, dfaOpPosPlusi, dfaOpPosQueryi, dfaOpPosUptoi,
		dfaOpNotStar, dfaOpNotPlus, dfaOpNotQuery, dfaOpNotUpto, dfaOpNotExact,
		dfaOpNotPosStar, dfaOpNotPosPlus, dfaOpNotPosQuery, dfaOpNotPosUpto,
		dfaOpNotStari, dfaOpNotPlusi, dfaOpNotQueryi, dfaOpNotUptoi, dfaOpNotExacti,
		dfaOpNotPosStari, dfaOpNotPosPlusi, dfaOpNotPosQueryi, dfaOpNotPosUptoi,
		dfaOpTypeStar, dfaOpTypePlus, dfaOpTypeQuery, dfaOpTypeUpto, dfaOpTypeExact,
		dfaOpTypePosStar, dfaOpTypePosPlus, dfaOpTypePosQuery, dfaOpTypePosUpto:
		return true
	default:
		return false
	}
}

func isGreedyClassDFARepeat(op dfaOp) bool {
	switch op {
	case dfaOpCRStar, dfaOpCRPlus, dfaOpCRQuery, dfaOpCRRange,
		dfaOpCRPosStar, dfaOpCRPosPlus, dfaOpCRPosQuery, dfaOpCRPosRange:
		return true
	default:
		return false
	}
}

// isUnambiguousOnceSubpattern reports whether an explicit atomic group
// (dfaOpOnce) or possessive group repeat (dfaOpBraPos*) at startIdx has a
// single-branch body whose longest match at any position is guaranteed to equal
// Perl leftmost-first greedy matching: zero or more fixed single-character or
// zero-width items, optionally followed by one trailing greedy single-item
// quantifier immediately before the closing Ket/KetRPos.
func isUnambiguousOnceSubpattern(code []dfaInst, startIdx int) bool {
	if startIdx < 0 || startIdx >= len(code) {
		return false
	}
	endIdx := startIdx + int(code[startIdx].link)
	if endIdx <= startIdx || endIdx >= len(code) {
		return false
	}
	endOp := code[endIdx].op
	if endOp != dfaOpKet && endOp != dfaOpKetRPos {
		return false
	}
	for i := startIdx + 1; i < endIdx; i++ {
		op := code[i].op
		if isZeroWidthDFAOp(op) {
			continue
		}
		if isSingleCharFixedDFAOp(op) {
			continue
		}
		if op == dfaOpClass || op == dfaOpNClass || op == dfaOpXClass || op == dfaOpEClass {
			if i+1 < endIdx && code[i+1].op >= dfaOpCRStar && code[i+1].op <= dfaOpCRPosRange {
				if !isGreedyClassDFARepeat(code[i+1].op) || i+2 != endIdx {
					return false
				}
				i++
			}
			continue
		}
		if isGreedySingleItemDFARepeat(op) && !(op >= dfaOpTypeStar && op <= dfaOpTypePosUpto && code[i].subOp == dfaOpAnyByte) {
			if i+1 != endIdx {
				return false
			}
			continue
		}
		return false
	}
	return true
}

func analyzeDFAFallbackEligibility(prog *dfaProgram, effOpts compileOption) bool {
	if (effOpts & optMatchInvalidUTF) != 0 {
		return false
	}
	code := prog.code
	if len(code) == 0 {
		return false
	}
	for i := 0; i < len(code); i++ {
		inst := code[i]
		switch inst.op {
		case dfaOpAnyByte, dfaOpSetSOM,
			dfaOpRef, dfaOpRefi, dfaOpDNRef, dfaOpDNRefi,
			dfaOpRecurse,
			dfaOpCRef, dfaOpDNCRef, dfaOpRRef, dfaOpDNRRef,
			dfaOpAssertNA, dfaOpAssertBackNA, dfaOpAssertSCS,
			dfaOpScriptRun,
			dfaOpMark,
			dfaOpPrune, dfaOpPruneArg,
			dfaOpSkip, dfaOpSkipArg,
			dfaOpThen, dfaOpThenArg,
			dfaOpCommit, dfaOpCommitArg,
			dfaOpAccept, dfaOpAssertAccept:
			return false

		case dfaOpTypeStar, dfaOpTypeMinStar, dfaOpTypePlus, dfaOpTypeMinPlus,
			dfaOpTypeQuery, dfaOpTypeMinQuery, dfaOpTypeUpto, dfaOpTypeMinUpto,
			dfaOpTypeExact, dfaOpTypePosStar, dfaOpTypePosPlus, dfaOpTypePosQuery,
			dfaOpTypePosUpto:
			if inst.subOp == dfaOpAnyByte {
				return false
			}

		case dfaOpOnce, dfaOpBraPos, dfaOpSBraPos, dfaOpCBraPos, dfaOpSCBraPos:
			if !isUnambiguousOnceSubpattern(code, i) {
				return false
			}

		case dfaOpBraPosZero:
			if i+1 >= len(code) || !isUnambiguousOnceSubpattern(code, i+1) {
				return false
			}
		}
	}
	return true
}

func (vm *vmExec) searchWithFallback(
	startOffset int,
	matchOpts matchOption,
	dst *Match,
	needSpan bool,
	ownedDFAWS **DFAWorkspace,
) (int, bool, error) {
	if (matchOpts&matchLinearFallback) == 0 ||
		!vm.pat.dfaFallbackEligible ||
		vm.calloutHandler != nil ||
		vm.forced != strategy.Auto ||
		vm.pat.canRunPureLiteral(matchOpts) {
		return vm.searchFrom(startOffset, matchOpts, dst)
	}

	origWorkLimited := vm.budget.eff.workLimited
	origMaxWork := vm.budget.eff.maxWork
	origUnlimited := vm.budget.unlimited
	startWork := vm.budget.workUsed

	var fastCap uint64
	if !origWorkLimited {
		fastCap = addUint64Sat(startWork, linearFallbackVMStepThreshold)
	} else {
		if origMaxWork <= startWork {
			return vm.searchFrom(startOffset, matchOpts, dst)
		}
		rem := origMaxWork - startWork
		if rem <= 16 {
			return vm.searchFrom(startOffset, matchOpts, dst)
		}
		fastCap = startWork + min(linearFallbackVMStepThreshold, rem/2)
	}

	vm.budget.eff.workLimited = true
	vm.budget.eff.maxWork = fastCap
	vm.budget.unlimited = false
	vm.budget.fastFallbackActive = true
	startChar, matched, err := vm.searchFrom(startOffset, matchOpts, dst)
	vm.budget.eff.workLimited = origWorkLimited
	vm.budget.eff.maxWork = origMaxWork
	vm.budget.unlimited = origUnlimited
	vm.budget.fastFallbackActive = false
	if err == nil {
		return startChar, matched, nil
	}
	if err != errInternalFallbackThreshold {
		return 0, false, err
	}

	vm.resetAttemptState()

	fbStart, fbMatched, unavailable, fbErr := vm.runLinearDFAFallback(startOffset, matchOpts, dst, needSpan, ownedDFAWS)
	if unavailable {
		if vm.ctx != nil {
			if ctxErr := vm.ctx.Err(); ctxErr != nil {
				return 0, false, ctxErr
			}
		}
		var dfaSpent uint64
		if vm.budget.workUsed > fastCap {
			dfaSpent = vm.budget.workUsed - fastCap
		}
		vm.budget.workUsed = addUint64Sat(startWork, dfaSpent)
		return vm.searchFrom(startOffset, matchOpts, dst)
	}
	return fbStart, fbMatched, fbErr
}

func fallbackDFAAllocBytes(stateCap int, useThompson bool) uint64 {
	total := addUint64Sat(mulUint64Sat(uint64(2*stateCap), bytesPerDFAState), uint64(dfaFallbackDedupInts)*4)
	if useThompson && stateCap >= minDFAWorkspaceStates {
		total = addUint64Sat(total, addUint64Sat(uint64(stateCap)*4, mulUint64Sat(uint64(stateCap), bytesPerDFAStagedState)))
	}
	return total
}

func admitOwnedRWS(rws *dfaRWSBlock, priorLive, wsAllocBytes, offsetsBytes uint64, eff effectiveExecLimits) *dfaRWSBlock {
	if rws == nil {
		return nil
	}
	if eff.memLimited {
		rwsBytes := mulUint64Sat(uint64(cap(rws.states)), bytesPerDFAState)
		if addUint64Sat(priorLive, addUint64Sat(wsAllocBytes, addUint64Sat(offsetsBytes, rwsBytes))) > eff.maxMem {
			return nil
		}
	}
	return rws
}

func (vm *vmExec) execFallbackDFAOnce(
	wsObj *DFAWorkspace,
	pooledWS bool,
	dfaOpts dfaMatchOption,
	startOffset int,
	bumpalongLimit int,
	maxResults int,
	useThompson bool,
	priorLive uint64,
	wsAllocBytes uint64,
	offsetsBytes uint64,
	dstMatch *DFAMatchResult,
) (PartialMatchOutcome, error) {
	p := vm.pat
	stateCap := len(wsObj.states) / 2
	wantOffsetsLen := maxResults * 2
	wantOriginCap := 0
	if useThompson {
		wantOriginCap = stateCap
	}
	statesAndDedupBytes := addUint64Sat(mulUint64Sat(uint64(len(wsObj.states)), bytesPerDFAState), uint64(dfaFallbackDedupInts)*4)
	if vm.budget.eff.memLimited {
		if cap(wsObj.offsets) > wantOffsetsLen {
			retainedOffBytes := uint64(cap(wsObj.offsets)) * uint64(wordBytes)
			if addUint64Sat(priorLive, addUint64Sat(wsAllocBytes, retainedOffBytes)) > vm.budget.eff.maxMem {
				wsObj.offsets = nil
			} else {
				offsetsBytes = retainedOffBytes
			}
		}
		if cap(wsObj.nextOrigins) > wantOriginCap || cap(wsObj.staging) > wantOriginCap {
			retainedThBytes := addUint64Sat(
				uint64(cap(wsObj.nextOrigins))*4,
				mulUint64Sat(uint64(cap(wsObj.staging)), bytesPerDFAStagedState),
			)
			candWSBytes := addUint64Sat(statesAndDedupBytes, retainedThBytes)
			if addUint64Sat(priorLive, addUint64Sat(candWSBytes, offsetsBytes)) > vm.budget.eff.maxMem {
				wsObj.nextOrigins = nil
				wsObj.staging = nil
			} else {
				wsAllocBytes = candWSBytes
			}
		}
		wsObj.ownedRWS = admitOwnedRWS(wsObj.ownedRWS, priorLive, wsAllocBytes, offsetsBytes, vm.budget.eff)
	}
	if cap(wsObj.offsets) < wantOffsetsLen {
		wsObj.offsets = make([]int, wantOffsetsLen)
	} else {
		wsObj.offsets = wsObj.offsets[:wantOffsetsLen]
	}
	if wsObj.dedupBuf == nil {
		wsObj.dedupBuf = new([dfaFallbackDedupInts]int32)
	}
	if useThompson {
		if cap(wsObj.nextOrigins) < stateCap {
			wsObj.nextOrigins = make([]int32, stateCap)
		} else {
			wsObj.nextOrigins = wsObj.nextOrigins[:stateCap]
		}
		if cap(wsObj.staging) < stateCap {
			wsObj.staging = make([]dfaStagedState, stateCap)
		} else {
			wsObj.staging = wsObj.staging[:stateCap]
		}
	}

	mb := &wsObj.mb
	mb.initCommon(wsObj, vm.ctx, p, &vm.subj, startOffset, dfaOpts, &vm.budget.eff)
	mb.checkSubjOff = vm.checkSubjOff
	mb.polMaxMemBytes = vm.budget.eff.maxMem
	mb.polMemLimited = vm.budget.eff.memLimited
	mb.polMemFromPat = vm.budget.eff.memFromPat
	mb.polLiveBytes = addUint64Sat(priorLive, addUint64Sat(wsAllocBytes, offsetsBytes))
	mb.wsPermBytes = addUint64Sat(priorLive, wsAllocBytes)
	mb.offsetsBytes = offsetsBytes
	mb.matchCallCount = vm.budget.workUsed
	mb.calloutHandler = nil
	mb.calloutState = nil
	mb.linearFallbackMode = true
	mb.dedupBuf = wsObj.dedupBuf
	if !pooledWS {
		mb.ownedRWSSlot = &wsObj.ownedRWS
	}

	wsObj.invalidateRestart()
	wsObj.inUse = true
	if vm.ctx != nil {
		return vm.execFallbackDFAGuarded(p, wsObj, pooledWS, maxResults, bumpalongLimit, dstMatch)
	}
	outcome, err := p.dfaMatchExec(wsObj, maxResults, bumpalongLimit, dstMatch, nil)
	vm.budget.workUsed = wsObj.mb.matchCallCount
	releaseDFAWorkspace(wsObj, pooledWS)
	return outcome, err
}

//go:noinline
func (vm *vmExec) execFallbackDFAGuarded(
	p *Pattern,
	wsObj *DFAWorkspace,
	pooledWS bool,
	maxResults int,
	bumpalongLimit int,
	dstMatch *DFAMatchResult,
) (PartialMatchOutcome, error) {
	defer func() {
		vm.budget.workUsed = wsObj.mb.matchCallCount
		releaseDFAWorkspace(wsObj, pooledWS)
	}()
	return p.dfaMatchExec(wsObj, maxResults, bumpalongLimit, dstMatch, nil)
}

func (vm *vmExec) runLinearDFAFallback(
	startOffset int,
	matchOpts matchOption,
	dst *Match,
	needSpan bool,
	ownedDFAWS **DFAWorkspace,
) (startChar int, matched bool, unavailable bool, err error) {
	p := vm.pat
	bumpalongLimit := vm.subj.len()
	if vm.hasOffLim && vm.offsetLim < bumpalongLimit {
		bumpalongLimit = vm.offsetLim
	}
	if startOffset > bumpalongLimit {
		return 0, false, false, nil
	}

	maxResults := 1
	useShortest := !needSpan
	if needSpan && p.captureCount == 0 {
		maxResults = 2
	}

	dfaOpts := dfaMatchOption(matchOpts&matchToDFAOptionMask) | dfaMatchNoUTFCheck | dfaMatchOption(p.patMatchOpts)
	if useShortest {
		dfaOpts |= dfaMatchShortest
	}

	anchored := (dfaOpts&dfaMatchAnchored) != 0 || p.dfa.isAnchored
	firstline := !anchored && (p.effOpts&optFirstLine) != 0
	useThompson := !anchored && !firstline && vm.subj.len() <= 0x7ffffffe

	priorLive := vm.budget.liveMemoryWithoutIdleDFA()
	offsetsBytes := uint64(maxResults) * uint64(2*wordBytes)

	var wsObj *DFAWorkspace
	pooledWS := false
	attemptStateCap := DefaultDFAWorkspaceStates
	var wsAllocBytes uint64
	if ownedDFAWS != nil {
		stateCap := DefaultDFAWorkspaceStates
		if *ownedDFAWS != nil && len((*ownedDFAWS).states) >= 2*minDFAWorkspaceStates {
			stateCap = len((*ownedDFAWS).states) / 2
		}
		wsAllocBytes = fallbackDFAAllocBytes(stateCap, useThompson)
		if vm.budget.eff.memLimited && addUint64Sat(priorLive, addUint64Sat(wsAllocBytes, offsetsBytes)) > vm.budget.eff.maxMem {
			vm.sc.reclaimIdleDynamic(&vm.budget)
			priorLive = vm.budget.liveMemoryWithoutIdleDFA()
			if stateCap > DefaultDFAWorkspaceStates && addUint64Sat(priorLive, addUint64Sat(wsAllocBytes, offsetsBytes)) > vm.budget.eff.maxMem {
				*ownedDFAWS = nil
				stateCap = DefaultDFAWorkspaceStates
				wsAllocBytes = fallbackDFAAllocBytes(stateCap, useThompson)
			}
			if addUint64Sat(priorLive, addUint64Sat(wsAllocBytes, offsetsBytes)) > vm.budget.eff.maxMem {
				*ownedDFAWS = nil
				return 0, false, true, nil
			}
		}
		if *ownedDFAWS == nil {
			*ownedDFAWS = &DFAWorkspace{
				states:    make([]dfaState, defaultDFAWorkspaceSlots),
				maxStates: DefaultDFAWorkspaceStates,
				hasCustom: true,
			}
		}
		wsObj = *ownedDFAWS
		attemptStateCap = stateCap
	} else {
		wsAllocBytes = fallbackDFAAllocBytes(DefaultDFAWorkspaceStates, useThompson)
		if vm.budget.eff.memLimited && addUint64Sat(priorLive, addUint64Sat(wsAllocBytes, offsetsBytes)) > vm.budget.eff.maxMem {
			vm.sc.reclaimIdleDynamic(&vm.budget)
			priorLive = vm.budget.liveMemoryWithoutIdleDFA()
			if addUint64Sat(priorLive, addUint64Sat(wsAllocBytes, offsetsBytes)) > vm.budget.eff.maxMem {
				return 0, false, true, nil
			}
		}
		wsObj = dfaDefaultWorkspacePool.Get().(*DFAWorkspace)
		pooledWS = true
	}

	var dfaRes DFAMatchResult
	var dstMatch *DFAMatchResult
	if needSpan {
		dstMatch = &dfaRes
	}

	outcome, dfaErr := vm.execFallbackDFAOnce(
		wsObj, pooledWS, dfaOpts, startOffset, bumpalongLimit, maxResults, useThompson,
		priorLive, wsAllocBytes, offsetsBytes, dstMatch,
	)
	if pooledWS {
		// execFallbackDFAOnce already returned wsObj to dfaDefaultWorkspacePool;
		// clear the local pointer immediately so retry paths never read it post-Put.
		wsObj = nil
	}
	if dfaErr != nil {
		if limErr, ok := dfaErr.(*LimitError); ok && limErr.Kind == LimitMemory {
			return 0, false, true, nil
		}
		if rtErr, ok := dfaErr.(*PatternRuntimeError); ok {
			if rtErr.Kind == RuntimeErrorDFAWSSize {
				grownStateCap := min(maxDynamicFallbackDFAStates, max(682, len(p.dfa.code)*2))
				grownBytes := fallbackDFAAllocBytes(grownStateCap, useThompson)
				if grownStateCap > attemptStateCap {
					if vm.budget.eff.memLimited && addUint64Sat(priorLive, addUint64Sat(grownBytes, offsetsBytes)) > vm.budget.eff.maxMem {
						vm.sc.reclaimIdleDynamic(&vm.budget)
						priorLive = vm.budget.liveMemoryWithoutIdleDFA()
					}
					if !vm.budget.eff.memLimited || addUint64Sat(priorLive, addUint64Sat(grownBytes, offsetsBytes)) <= vm.budget.eff.maxMem {
						var carryRWS *dfaRWSBlock
						if wsObj != nil {
							carryRWS = admitOwnedRWS(wsObj.ownedRWS, priorLive, grownBytes, offsetsBytes, vm.budget.eff)
						}
						// Drop the previous caller-owned workspace before allocating grownWS so old and new
						// workspace buffers never coexist simultaneously under MaxMemoryBytes.
						if ownedDFAWS != nil {
							*ownedDFAWS = nil
						}
						wsObj = nil
						grownWS := &DFAWorkspace{
							states:    make([]dfaState, 2*grownStateCap),
							ownedRWS:  carryRWS,
							maxStates: grownStateCap,
							hasCustom: true,
						}
						if ownedDFAWS != nil {
							*ownedDFAWS = grownWS
						}
						outcome, dfaErr = vm.execFallbackDFAOnce(
							grownWS, false, dfaOpts, startOffset, bumpalongLimit, maxResults, useThompson,
							priorLive, grownBytes, offsetsBytes, dstMatch,
						)
						if dfaErr == nil {
							goto handleOutcome
						}
						if limErr2, ok := dfaErr.(*LimitError); ok && limErr2.Kind == LimitMemory {
							return 0, false, true, nil
						}
						if _, ok := dfaErr.(*PatternRuntimeError); ok {
							return 0, false, true, nil
						}
					}
				}
			}
			return 0, false, true, nil
		}
		return 0, false, false, dfaErr
	}

handleOutcome:
	if outcome != PartialOutcomeComplete {
		return 0, false, false, nil
	}
	if !needSpan {
		return 0, true, false, nil
	}

	winStart := dfaRes.StartCharOffset()
	if p.captureCount == 0 && dfaRes.Count() == 1 {
		sp := dfaRes.Span()
		vm.startOff = startOffset
		vm.matchOpts = matchOpts
		vm.resetSearchState()
		vm.resetAttemptState()
		if err := vm.makeMatchResult(winStart, sp.Start, sp.End, dst); err != nil {
			return 0, false, false, err
		}
		return winStart, true, false, nil
	}

	attStart, attMatched, attErr := vm.runSingleAttemptAt(startOffset, winStart, matchOpts, dst)
	return attStart, attMatched, false, attErr
}

func (vm *vmExec) runSingleAttemptAt(
	searchStartOffset int,
	candPos int,
	matchOpts matchOption,
	dst *Match,
) (int, bool, error) {
	vm.trueSubjEnd = vm.subj.len()
	vm.startOff = searchStartOffset
	vm.matchOpts = matchOpts
	vm.resetSearchState()
	vm.resetAttemptState()
	if !vm.budget.unlimited {
		if err := vm.checkLimitsAndCancel(1); err != nil {
			return 0, false, err
		}
	}
	endPos, matched, err := vm.runAttemptAt(0, uint32(len(vm.pat.prog)), candPos, candPos, 0, true)
	if err != nil {
		return 0, false, err
	}
	if !matched {
		return 0, false, nil
	}
	if err := vm.makeMatchResult(candPos, vm.sc.startMatch, endPos, dst); err != nil {
		return 0, false, err
	}
	return candPos, true, nil
}
