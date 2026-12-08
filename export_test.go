package pcre

import (
	"context"
	"reflect"
)

func newExecBudget(ctx context.Context, phase OperationPhase, eff effectiveExecLimits) execBudget {
	cctx, forced := splitMatchContext(ctx)
	return execBudget{
		ctx:       cctx,
		phase:     phase,
		eff:       eff,
		unlimited: cctx == nil && !eff.workLimited,
		forced:    forced,
	}
}

type StructSizeEntryForTest struct {
	Name   string
	Const  uint64
	Actual uint64
}

func ScratchAndResultStructSizesForTest() []StructSizeEntryForTest {
	return []StructSizeEntryForTest{
		{Name: "Span", Const: bytesPerSpan, Actual: uint64(reflect.TypeFor[Span]().Size())},
		{Name: "matchExtras", Const: bytesPerMatchExtras, Actual: uint64(reflect.TypeFor[matchExtras]().Size())},
		{Name: "Match", Const: bytesPerMatchStruct, Actual: uint64(reflect.TypeFor[Match]().Size())},
		{Name: "DFAMatchResult", Const: bytesPerDFAMatchResult, Actual: uint64(reflect.TypeFor[DFAMatchResult]().Size())},
		{Name: "capUndo", Const: bytesPerCapUndo, Actual: uint64(reflect.TypeFor[capUndo]().Size())},
		{Name: "loopUndo", Const: bytesPerLoopUndo, Actual: uint64(reflect.TypeFor[loopUndo]().Size())},
		{Name: "scriptRunUndo", Const: bytesPerSRUndo, Actual: uint64(reflect.TypeFor[scriptRunUndo]().Size())},
		{Name: "recurseFrame", Const: bytesPerRecurseFrame, Actual: uint64(reflect.TypeFor[recurseFrame]().Size())},
		{Name: "btFrame", Const: bytesPerBTFrame, Actual: uint64(reflect.TypeFor[btFrame]().Size())},
		{Name: "dfaState", Const: bytesPerDFAState, Actual: uint64(reflect.TypeFor[dfaState]().Size())},
		{Name: "dfaStagedState", Const: bytesPerDFAStagedState, Actual: uint64(reflect.TypeFor[dfaStagedState]().Size())},
		{Name: "dfaRecOffsetBuf", Const: dfaRecOffsetBufBytes, Actual: uint64(reflect.TypeFor[dfaRecOffsetBuf]().Size())},
		{Name: "astNode", Const: astNodeBytes, Actual: uint64(reflect.TypeFor[astNode]().Size())},
		{Name: "scsCaptureItem", Const: bytesPerSCSItem, Actual: uint64(reflect.TypeFor[scsCaptureItem]().Size())},
		{Name: "eclassToken", Const: bytesPerEClassToken, Actual: uint64(reflect.TypeFor[eclassToken]().Size())},
		{Name: "dfaInst", Const: dfaInstBytes, Actual: uint64(reflect.TypeFor[dfaInst]().Size())},
		{Name: "inst", Const: bytesPerInst, Actual: uint64(reflect.TypeFor[inst]().Size())},
		{Name: "repeatSpec", Const: bytesPerRepeatSpec, Actual: uint64(reflect.TypeFor[repeatSpec]().Size())},
		{Name: "loopSpec", Const: bytesPerLoopSpec, Actual: uint64(reflect.TypeFor[loopSpec]().Size())},
		{Name: "vreverseSpec", Const: bytesPerVReverseSpec, Actual: uint64(reflect.TypeFor[vreverseSpec]().Size())},
		{Name: "backrefSpec", Const: bytesPerBackrefSpec, Actual: uint64(reflect.TypeFor[backrefSpec]().Size())},
		{Name: "calloutSpec", Const: bytesPerCalloutSpec, Actual: uint64(reflect.TypeFor[calloutSpec]().Size())},
		{Name: "condSpec", Const: bytesPerCondSpec, Actual: uint64(reflect.TypeFor[condSpec]().Size())},
		{Name: "scsSpec", Const: bytesPerSCSSpec, Actual: uint64(reflect.TypeFor[scsSpec]().Size())},
		{Name: "xclassSpec", Const: bytesPerXClassSpec, Actual: uint64(reflect.TypeFor[xclassSpec]().Size())},
		{Name: "xclassRange", Const: bytesPerXClassRange, Actual: uint64(reflect.TypeFor[xclassRange]().Size())},
		{Name: "xclassProp", Const: bytesPerXClassProp, Actual: uint64(reflect.TypeFor[xclassProp]().Size())},
		{Name: "eclassOp", Const: bytesPerEClassOp, Actual: uint64(reflect.TypeFor[eclassOp]().Size())},
	}
}

func (p *Pattern) AutoPossessedCountForTest() int {
	return p.autoPossessedCount
}

func (p *Pattern) IsStudiedForTest() bool {
	return p.study.studied
}

func (p *Pattern) IsAnchoredStudyForTest() bool {
	return p.study.isAnchored
}

func (p *Pattern) HasDotStarAnchorForTest() bool {
	return p.study.hasDotStarAnchor
}

func (p *Pattern) IsStartLineForTest() bool {
	return p.study.isStartLine
}

func (p *Pattern) HasStartBitsForTest() bool {
	return p.study.hasStartBits
}

func (p *Pattern) StartBitsForTest() [32]byte {
	return p.study.startBits
}

func (p *Pattern) LiteralPrefixForTest() []byte {
	return p.study.literalPrefix
}

func (p *Pattern) LiteralSubstrForTest() (substr []byte, minOff, maxOff int) {
	return p.study.literalSubstr, p.study.literalSubstrMinOff, p.study.literalSubstrMaxOff
}

func (p *Pattern) IsPureLiteralForTest() (lit []byte, caseless, ok bool) {
	return p.study.pureLiteralBytes, p.study.pureLiteralCaseless, p.study.isPureLiteral
}

func (it *Iterator) HasLiveVMForTest() bool {
	return it != nil && it.state != nil && it.state.vm != nil
}

func (it *Iterator) ScratchFrameCapForTest() int {
	if it == nil || it.state == nil || it.state.vm == nil || it.state.vm.sc == nil {
		return 0
	}
	return cap(it.state.vm.sc.frames)
}

func (p *Pattern) DFACodeLenForTest() int {
	if p == nil {
		return 0
	}
	return len(p.dfa.code)
}

func CorruptDFAWorkspaceActiveOffsetForTest(ws *DFAWorkspace, slotIdx int, rawOff int32) {
	if ws == nil || ws.savedCount <= 0 || ws.savedBank > 1 {
		return
	}
	stateCap := len(ws.states) / 2
	if slotIdx < 0 || slotIdx >= ws.savedCount || ws.savedCount > stateCap {
		return
	}
	ws.states[int(ws.savedBank)*stateCap+slotIdx].offset = rawOff
}

func (ws *DFAWorkspace) HasAllocatedBufForTest() bool {
	return ws != nil && len(ws.states) > 0
}

func (ws *DFAWorkspace) MBRetainsPointersForTest() bool {
	if ws == nil {
		return false
	}
	mb := &ws.mb
	cs := ws.calloutState
	return mb.ws != nil ||
		mb.ctx != nil ||
		mb.pat != nil ||
		mb.prog != nil ||
		mb.subj.s != "" ||
		mb.subj.b != nil ||
		mb.baseRWS != nil ||
		mb.ownedRWSSlot != nil ||
		mb.dedupBuf != nil ||
		mb.freeRecOffsets != nil ||
		mb.recursive != nil ||
		mb.calloutHandler != nil ||
		mb.calloutState != nil ||
		mb.abortErr != nil ||
		ws.th.nextOrigins != nil ||
		ws.th.staging != nil ||
		(cs != nil && (cs.calloutStringBytes != nil || cs.captures != nil || cs.markBytes != nil))
}

func (ws *DFAWorkspace) OffsetsCapForTest() int {
	if ws == nil {
		return 0
	}
	return cap(ws.offsets)
}
