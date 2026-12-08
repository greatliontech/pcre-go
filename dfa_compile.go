package pcre

import (
	"slices"

	"github.com/greatliontech/pcre-go/internal/ucp"
)

const inlineDFASpans = 4

// DFAMatchResult holds the result of a [Pattern.DFAMatch] or
// [Pattern.DFAMatchBytes] operation.
// Unlike standard backtracking [Match] results, DFA matching produces all (or
// up to MaxResults) match spans starting at the earliest matching subject
// position, ordered from longest to shortest (or only the shortest match when
// [DFAMatchConfig.Shortest] is active), without capturing group spans or (*MARK) names.
// Copying a DFAMatchResult by value is safe.
type DFAMatchResult struct {
	spans              []Span
	copiedSubjectBytes []byte
	spanCount          int
	startCharOffset    int
	leftCharOffset     int
	rightCharOffset    int
	// When spanCount <= inlineDFASpans, spans is nil and inlineSpans holds all
	// matched spans directly so copying DFAMatchResult by value never aliases
	// self-referential slice storage.
	inlineSpans      [inlineDFASpans]Span
	overflow         bool
	hasCopiedSubject bool
}

func (m DFAMatchResult) spanAt(index int) Span {
	if m.spans != nil {
		return m.spans[index]
	}
	return m.inlineSpans[index]
}

// Spans returns a copy of the matched byte spans starting at StartCharOffset(),
// ordered from longest to shortest.
func (m DFAMatchResult) Spans() []Span {
	if m.spanCount == 0 {
		return nil
	}
	if m.spans != nil {
		return slices.Clone(m.spans[:m.spanCount])
	}
	return slices.Clone(m.inlineSpans[:m.spanCount])
}

// Count returns the number of match spans stored in m (0..MaxResults). Use
// [DFAMatchResult.Overflow] to check whether additional matches at the winning
// start offset exceeded MaxResults.
func (m DFAMatchResult) Count() int {
	return m.spanCount
}

// At returns the index-th match span (0..Count()-1) and true, or
// (UnsetSpan(), false) if index is out of range.
func (m DFAMatchResult) At(index int) (Span, bool) {
	if index < 0 || index >= m.spanCount {
		return UnsetSpan(), false
	}
	return m.spanAt(index), true
}

// Span returns the primary (longest, or shortest when Shortest is set)
// match span at index 0, or UnsetSpan() if no spans were stored.
func (m DFAMatchResult) Span() Span {
	if m.spanCount == 0 {
		return UnsetSpan()
	}
	return m.spanAt(0)
}

// Overflow reports whether more matches existed at the winning start offset
// than fit in MaxResults (including when MaxResults was 0).
func (m DFAMatchResult) Overflow() bool {
	return m.overflow
}

// StartCharOffset returns the subject byte offset where the winning match
// started.
func (m DFAMatchResult) StartCharOffset() int {
	return m.startCharOffset
}

// LeftCharOffset returns the earliest subject byte offset inspected during the
// match (including any lookbehind assertions).
func (m DFAMatchResult) LeftCharOffset() int {
	return m.leftCharOffset
}

// RightCharOffset returns the highest subject byte offset inspected during the
// match.
func (m DFAMatchResult) RightCharOffset() int {
	return m.rightCharOffset
}

// Text returns a substring of subject for the primary (index 0) DFA match span,
// or ("", false) if no span is stored or the span is out of bounds for subject.
func (m DFAMatchResult) Text(subject string) (string, bool) {
	return m.SpanString(subject, 0)
}

// Bytes returns a capacity-restricted view subject[Start:End:End] for the
// primary (index 0) DFA match span, or (nil, false) if no span is stored or
// the span is out of bounds for subject.
func (m DFAMatchResult) Bytes(subject []byte) ([]byte, bool) {
	return m.SpanBytes(subject, 0)
}

// SpanBytes returns a capacity-restricted view into subject for the index-th
// DFA match span, or (nil, false) if index is out of range or out of bounds.
func (m DFAMatchResult) SpanBytes(subject []byte, index int) ([]byte, bool) {
	sp, ok := m.At(index)
	return sliceSpanBytes(subject, sp, ok)
}

// SpanString returns a substring of subject for the index-th DFA match span,
// or ("", false) if index is out of range or out of bounds.
func (m DFAMatchResult) SpanString(subject string, index int) (string, bool) {
	sp, ok := m.At(index)
	return sliceSpanString(subject, sp, ok)
}

// CopiedSubject returns a copy of the matched subject bytes when
// CopyMatchedSubject was specified and the match succeeded.
func (m DFAMatchResult) CopiedSubject() ([]byte, bool) {
	return cloneCopiedSubject(m.copiedSubjectBytes, m.hasCopiedSubject)
}

// CopiedSubjectString returns the matched subject as a string when
// CopyMatchedSubject was specified and the match succeeded.
func (m DFAMatchResult) CopiedSubjectString() (string, bool) {
	if !m.hasCopiedSubject {
		return "", false
	}
	return string(m.copiedSubjectBytes), true
}

// DFAPartialMatchResult holds the outcome of a DFAPartialMatch or
// DFAPartialMatchBytes operation.
type DFAPartialMatchResult struct {
	outcome          PartialMatchOutcome
	match            DFAMatchResult
	partialSpan      Span
	lookbehindOffset int
	rightCharOffset  int
}

// Outcome returns the classification of the DFA partial match query.
func (r DFAPartialMatchResult) Outcome() PartialMatchOutcome {
	return r.outcome
}

// Match returns the completed DFAMatchResult and true when Outcome() == PartialOutcomeComplete.
func (r DFAPartialMatchResult) Match() (DFAMatchResult, bool) {
	if r.outcome == PartialOutcomeComplete {
		return r.match, true
	}
	return DFAMatchResult{}, false
}

// PartialSpan returns the partial match byte span and true when Outcome() == PartialOutcomePartial.
func (r DFAPartialMatchResult) PartialSpan() (Span, bool) {
	if r.outcome == PartialOutcomePartial {
		return r.partialSpan, true
	}
	return UnsetSpan(), false
}

// LookbehindOffset returns the earliest inspected byte offset and true when
// Outcome() == PartialOutcomePartial.
func (r DFAPartialMatchResult) LookbehindOffset() (int, bool) {
	if r.outcome == PartialOutcomePartial {
		return r.lookbehindOffset, true
	}
	return 0, false
}

// StartCharOffset returns the subject byte offset where the complete or partial
// match started and true when Outcome() is PartialOutcomeComplete or PartialOutcomePartial.
func (r DFAPartialMatchResult) StartCharOffset() (int, bool) {
	switch r.outcome {
	case PartialOutcomeComplete:
		return r.match.startCharOffset, true
	case PartialOutcomePartial:
		return r.partialSpan.Start, true
	default:
		return 0, false
	}
}

// LeftCharOffset returns the earliest subject byte offset inspected during the
// match and true when Outcome() is PartialOutcomeComplete or PartialOutcomePartial.
func (r DFAPartialMatchResult) LeftCharOffset() (int, bool) {
	switch r.outcome {
	case PartialOutcomeComplete:
		return r.match.leftCharOffset, true
	case PartialOutcomePartial:
		return r.lookbehindOffset, true
	default:
		return 0, false
	}
}

// RightCharOffset returns the highest subject byte offset inspected during the
// match and true when Outcome() is PartialOutcomeComplete or PartialOutcomePartial.
func (r DFAPartialMatchResult) RightCharOffset() (int, bool) {
	switch r.outcome {
	case PartialOutcomeComplete:
		return r.match.rightCharOffset, true
	case PartialOutcomePartial:
		return r.rightCharOffset, true
	default:
		return 0, false
	}
}

// CopiedSubject returns a copy of the matched subject bytes when
// CopyMatchedSubject was specified and a complete match succeeded.
func (r DFAPartialMatchResult) CopiedSubject() ([]byte, bool) {
	if r.outcome == PartialOutcomeComplete {
		return r.match.CopiedSubject()
	}
	return nil, false
}

// CopiedSubjectString returns the matched subject as a string when
// CopyMatchedSubject was specified and a complete match succeeded.
func (r DFAPartialMatchResult) CopiedSubjectString() (string, bool) {
	if r.outcome == PartialOutcomeComplete {
		return r.match.CopiedSubjectString()
	}
	return "", false
}

// dfaOp mirrors PCRE2's internal OP_* enumeration in pcre2_internal.h so that
// opcode arithmetic and lookup tables in pcre2_auto_possess.c, pcre2_study.c,
// and pcre2_dfa_match.c preserve exact numeric equivalence.
type dfaOp uint16

const (
	dfaOpEnd             dfaOp = iota // 0
	dfaOpSOD                          // 1 \A
	dfaOpSOM                          // 2 \G
	dfaOpSetSOM                       // 3 \K
	dfaOpNotWordBoundary              // 4 \B
	dfaOpWordBoundary                 // 5 \b
	dfaOpNotDigit                     // 6 \D
	dfaOpDigit                        // 7 \d
	dfaOpNotWhitespace                // 8 \S
	dfaOpWhitespace                   // 9 \s
	dfaOpNotWordchar                  // 10 \W
	dfaOpWordchar                     // 11 \w

	dfaOpAny       // 12 . (non-DOTALL) / \N
	dfaOpAllAny    // 13 . (DOTALL) / [^]
	dfaOpAnyByte   // 14 \C
	dfaOpNotProp   // 15 \P
	dfaOpProp      // 16 \p
	dfaOpAnyNL     // 17 \R
	dfaOpNotHSpace // 18 \H
	dfaOpHSpace    // 19 \h
	dfaOpNotVSpace // 20 \V
	dfaOpVSpace    // 21 \v
	dfaOpExtUni    // 22 \X
	dfaOpEODN      // 23 \Z
	dfaOpEOD       // 24 \z

	dfaOpDoll  // 25 $ (non-multiline)
	dfaOpDollM // 26 $ (multiline)
	dfaOpCirc  // 27 ^ (non-multiline)
	dfaOpCircM // 28 ^ (multiline)

	dfaOpChar  // 29
	dfaOpChari // 30
	dfaOpNot   // 31
	dfaOpNoti  // 32

	dfaOpStar     // 33
	dfaOpMinStar  // 34
	dfaOpPlus     // 35
	dfaOpMinPlus  // 36
	dfaOpQuery    // 37
	dfaOpMinQuery // 38
	dfaOpUpto     // 39
	dfaOpMinUpto  // 40
	dfaOpExact    // 41
	dfaOpPosStar  // 42
	dfaOpPosPlus  // 43
	dfaOpPosQuery // 44
	dfaOpPosUpto  // 45

	dfaOpStari     // 46
	dfaOpMinStari  // 47
	dfaOpPlusi     // 48
	dfaOpMinPlusi  // 49
	dfaOpQueryi    // 50
	dfaOpMinQueryi // 51
	dfaOpUptoi     // 52
	dfaOpMinUptoi  // 53
	dfaOpExacti    // 54
	dfaOpPosStari  // 55
	dfaOpPosPlusi  // 56
	dfaOpPosQueryi // 57
	dfaOpPosUptoi  // 58

	dfaOpNotStar     // 59
	dfaOpNotMinStar  // 60
	dfaOpNotPlus     // 61
	dfaOpNotMinPlus  // 62
	dfaOpNotQuery    // 63
	dfaOpNotMinQuery // 64
	dfaOpNotUpto     // 65
	dfaOpNotMinUpto  // 66
	dfaOpNotExact    // 67
	dfaOpNotPosStar  // 68
	dfaOpNotPosPlus  // 69
	dfaOpNotPosQuery // 70
	dfaOpNotPosUpto  // 71

	dfaOpNotStari     // 72
	dfaOpNotMinStari  // 73
	dfaOpNotPlusi     // 74
	dfaOpNotMinPlusi  // 75
	dfaOpNotQueryi    // 76
	dfaOpNotMinQueryi // 77
	dfaOpNotUptoi     // 78
	dfaOpNotMinUptoi  // 79
	dfaOpNotExacti    // 80
	dfaOpNotPosStari  // 81
	dfaOpNotPosPlusi  // 82
	dfaOpNotPosQueryi // 83
	dfaOpNotPosUptoi  // 84

	dfaOpTypeStar     // 85
	dfaOpTypeMinStar  // 86
	dfaOpTypePlus     // 87
	dfaOpTypeMinPlus  // 88
	dfaOpTypeQuery    // 89
	dfaOpTypeMinQuery // 90
	dfaOpTypeUpto     // 91
	dfaOpTypeMinUpto  // 92
	dfaOpTypeExact    // 93
	dfaOpTypePosStar  // 94
	dfaOpTypePosPlus  // 95
	dfaOpTypePosQuery // 96
	dfaOpTypePosUpto  // 97

	dfaOpCRStar     // 98
	dfaOpCRMinStar  // 99
	dfaOpCRPlus     // 100
	dfaOpCRMinPlus  // 101
	dfaOpCRQuery    // 102
	dfaOpCRMinQuery // 103
	dfaOpCRRange    // 104
	dfaOpCRMinRange // 105
	dfaOpCRPosStar  // 106
	dfaOpCRPosPlus  // 107
	dfaOpCRPosQuery // 108
	dfaOpCRPosRange // 109

	dfaOpClass      // 110
	dfaOpNClass     // 111
	dfaOpXClass     // 112
	dfaOpEClass     // 113
	dfaOpRef        // 114
	dfaOpRefi       // 115
	dfaOpDNRef      // 116
	dfaOpDNRefi     // 117
	dfaOpRecurse    // 118
	dfaOpCallout    // 119
	dfaOpCalloutStr // 120

	dfaOpAlt     // 121
	dfaOpKet     // 122
	dfaOpKetRMax // 123
	dfaOpKetRMin // 124
	dfaOpKetRPos // 125

	dfaOpReverse       // 126
	dfaOpVReverse      // 127
	dfaOpAssert        // 128
	dfaOpAssertNot     // 129
	dfaOpAssertBack    // 130
	dfaOpAssertBackNot // 131
	dfaOpAssertNA      // 132
	dfaOpAssertBackNA  // 133
	dfaOpAssertSCS     // 134

	dfaOpOnce      // 135
	dfaOpScriptRun // 136
	dfaOpBra       // 137
	dfaOpBraPos    // 138
	dfaOpCBra      // 139
	dfaOpCBraPos   // 140
	dfaOpCond      // 141

	dfaOpSBra     // 142
	dfaOpSBraPos  // 143
	dfaOpSCBra    // 144
	dfaOpSCBraPos // 145
	dfaOpSCond    // 146

	dfaOpCRef   // 147
	dfaOpDNCRef // 148
	dfaOpRRef   // 149
	dfaOpDNRRef // 150
	dfaOpFalse  // 151
	dfaOpTrue   // 152

	dfaOpBraZero    // 153
	dfaOpBraMinZero // 154
	dfaOpBraPosZero // 155

	dfaOpMark      // 156
	dfaOpPrune     // 157
	dfaOpPruneArg  // 158
	dfaOpSkip      // 159
	dfaOpSkipArg   // 160
	dfaOpThen      // 161
	dfaOpThenArg   // 162
	dfaOpCommit    // 163
	dfaOpCommitArg // 164

	dfaOpFail         // 165
	dfaOpAccept       // 166
	dfaOpAssertAccept // 167
	dfaOpSkipZero     // 168

	dfaOpNotUCPWordBoundary // 169
	dfaOpUCPWordBoundary    // 170
)

const dfaRRefAny = 0xFFFF

type dfaInst struct {
	op       dfaOp
	subOp    dfaOp
	propType uint16
	propData uint16
	ch       uint32
	min      uint32
	max      uint32
	link     int32
}

type dfaProgram struct {
	code             []dfaInst
	isAnchored       bool
	hasDotStarAnchor bool
	isStartLine      bool
	hasFirstCU       bool
	firstCU          byte
	firstCU2         byte
	hasReqCU         bool
	reqCU            byte
	reqCU2           byte
	hasStartBits     bool
	startBitsCount   uint8
	startBitsBytes   [6]byte
	startBits        [32]byte
	minLen           int
	matchEmpty       bool
}

// resolveCodeUnitCasePartner returns the 8-bit case-folded partner byte for a
// prefilter firstCU/reqCU code unit (or cu itself when no distinct partner
// exists), matching PCRE2 10.49's 8-bit fcc / uint8_t UCD_OTHERCASE rule so
// prefilter candidate stops preserve observable callout traces.
func resolveCodeUnitCasePartner(cu byte, utf, ucpMode bool, tbl *Tables) byte {
	if cu < 128 || (!utf && !ucpMode) {
		return tbl.FlipCase(cu)
	}
	if !utf && ucpMode {
		return byte(ucp.OtherCase(rune(cu)))
	}
	return cu
}

// trueCodeUnitPartner returns the distinct 8-bit code unit that can match cu
// caselessly in a single-byte literal comparison (or cu itself when no 8-bit
// partner exists, such as !utf && ucpMode characters whose Unicode other-case
// code point is >= 256).
func trueCodeUnitPartner(cu byte, utf, ucpMode bool, tbl *Tables) byte {
	if cu < 128 || (!utf && !ucpMode) {
		return tbl.FlipCase(cu)
	}
	if !utf && ucpMode {
		if oc := ucp.OtherCase(rune(cu)); oc < 256 {
			return byte(oc)
		}
	}
	return cu
}

func codeUnitsOverlap(a0, a1, b0, b1 byte) bool {
	return a0 == b0 || a0 == b1 || a1 == b0 || a1 == b1
}

const (
	dfaReqCaseOpt = 0x0001
	dfaReqVary    = 0x0002
	dfaReqNone    = 0x0004
	dfaReqUnset   = 0x0008
)

type dfaBuilder struct {
	c           *compilerState
	code        []dfaInst
	memReserved uint64
	err         error
	reqVaryOpt  uint32
	hadAccept   bool
	hadRecurse  bool
}

func (b *dfaBuilder) reserveInsts(add uint64) bool {
	if b.err != nil {
		return false
	}
	if add == 0 {
		return true
	}
	needed := addUint64Sat(uint64(len(b.code)), add)
	if needed > b.memReserved {
		if err := b.c.chargeMemory(mulUint64Sat(needed-b.memReserved, dfaInstBytes)); err != nil {
			b.err = err
			return false
		}
		b.memReserved = needed
	}
	if needed > maxDFAProgramInsts {
		b.err = &CompileError{
			Code:    CompileErrPatternTooLarge,
			Offset:  len(b.c.pat),
			Message: "regular expression is too large",
		}
		return false
	}
	return true
}

func (b *dfaBuilder) checkedLink(delta int) int32 {
	if delta < 0 || uint64(delta) > maxDFAProgramInsts {
		if b.err == nil {
			b.err = &CompileError{
				Code:    CompileErrPatternTooLarge,
				Offset:  len(b.c.pat),
				Message: "regular expression is too large",
			}
		}
		return 0
	}
	return int32(delta)
}

func (b *dfaBuilder) emit(inst dfaInst) int {
	if !b.reserveInsts(1) {
		return max(0, len(b.code)-1)
	}
	pc := len(b.code)
	b.code = append(b.code, inst)
	return pc
}

func (c *compilerState) compileDFA(root *astNode, prog *dfaProgram) error {
	const initDFACap = 64
	if err := c.chargeMemory(initDFACap * dfaInstBytes); err != nil {
		return err
	}
	var b dfaBuilder
	b.c = c
	b.code = c.dfaCodeBuf[:0]
	b.memReserved = initDFACap

	retainCode := func() {
		c.dfaCodeBuf = retainPointerFreeBuf(b.code, c.dfaCodeBuf, maxPooledCompileDFAInsts)
	}

	b.emit(dfaInst{op: dfaOpBra})
	regexRC, cu, err := b.compileRegex(root)
	if err != nil {
		retainCode()
		return err
	}
	firstCU, firstFlags, reqCU, reqFlags := cu.firstCU, cu.firstFlags, cu.reqCU, cu.reqFlags
	if b.err != nil {
		retainCode()
		return b.err
	}
	b.emit(dfaInst{op: dfaOpEnd})
	if b.err != nil {
		retainCode()
		return b.err
	}

	prog.code = b.code
	prog.matchEmpty = regexRC < 0

	if b.hadAccept {
		reqCU = 0
		reqFlags = dfaReqNone
	}

	// Patch OP_RECURSE targets to their target group's opening bracket PC.
	if b.hadRecurse {
		groupTableLen := int(c.captureCount) + 1
		if err := c.chargeMemory(mulUint64Sat(uint64(groupTableLen), 4)); err != nil {
			retainCode()
			return err
		}
		var stackGroupPC [16]int32
		var groupPC []int32
		if groupTableLen <= len(stackGroupPC) {
			groupPC = stackGroupPC[:groupTableLen]
		} else {
			groupPC = make([]int32, groupTableLen)
		}
		for i := range groupPC {
			groupPC[i] = -1
		}
		groupPC[0] = 0
		for pc := 0; pc < len(prog.code); pc++ {
			if (pc & 63) == 0 {
				if err := c.chargeWork(1); err != nil {
					retainCode()
					return err
				}
			}
			op := prog.code[pc].op
			if op == dfaOpCBra || op == dfaOpSCBra || op == dfaOpCBraPos || op == dfaOpSCBraPos {
				g := int(prog.code[pc].ch)
				if g >= 0 && g < len(groupPC) && groupPC[g] < 0 {
					groupPC[g] = b.checkedLink(pc)
				}
			}
		}
		for pc := 0; pc < len(prog.code); pc++ {
			if (pc & 63) == 0 {
				if err := c.chargeWork(1); err != nil {
					retainCode()
					return err
				}
			}
			if prog.code[pc].op == dfaOpRecurse {
				g := int(prog.code[pc].ch)
				if g >= 0 && g < len(groupPC) && groupPC[g] >= 0 {
					prog.code[pc].link = groupPC[g]
				}
			}
		}
		if b.err != nil {
			retainCode()
			return b.err
		}
	}

	// Determine implicit anchoring matching pcre2_compile()'s post-compile study pass.
	dotStarAnchor := (c.effOpts & optNoDotStarAnchor) == 0
	if (c.effOpts & optAnchored) != 0 {
		prog.isAnchored = true
	} else {
		hasDotStar := false
		if b.isAnchored(prog.code, 0, 0, 0, false, dotStarAnchor, &hasDotStar) {
			prog.isAnchored = true
			prog.hasDotStarAnchor = hasDotStar
		}
	}
	if b.err != nil {
		retainCode()
		return b.err
	}

	// Determine start-of-match optimization metadata matching pcre2_compile().
	if (c.effOpts & optNoStartOptimize) == 0 {
		utf := (c.effOpts & optUTF) != 0
		ucpMode := (c.effOpts & optUCP) != 0
		minMinLen := 0

		if firstFlags >= dfaReqNone {
			assertedCU, assertedFlags := b.findFirstAssertedCU(prog.code, 0, 0)
			if b.err != nil {
				retainCode()
				return b.err
			}
			if assertedFlags < dfaReqNone && assertedCU != reqCU {
				promoteAsserted := true
				if reqFlags < dfaReqNone {
					a0 := byte(assertedCU)
					a1 := a0
					if (assertedFlags & dfaReqCaseOpt) != 0 {
						a1 = trueCodeUnitPartner(a0, utf, ucpMode, c.tables)
					}
					r0 := byte(reqCU)
					r1 := r0
					if (reqFlags & dfaReqCaseOpt) != 0 {
						r1 = trueCodeUnitPartner(r0, utf, ucpMode, c.tables)
					}
					promoteAsserted = !codeUnitsOverlap(a0, a1, r0, r1)
				}
				if promoteAsserted {
					firstCU = assertedCU
					firstFlags = assertedFlags
				}
			}
		}

		if firstFlags < dfaReqNone {
			prog.firstCU = byte(firstCU)
			prog.firstCU2 = byte(firstCU)
			prog.hasFirstCU = true
			minMinLen++
			if (firstFlags & dfaReqCaseOpt) != 0 {
				prog.firstCU2 = resolveCodeUnitCasePartner(byte(firstCU), utf, ucpMode, c.tables)
			}
		} else if !prog.isAnchored {
			if b.isStartLine(prog.code, 0, 0, 0, false, dotStarAnchor) {
				prog.isStartLine = true
			}
			if b.err != nil {
				retainCode()
				return b.err
			}
		}

		if reqFlags < dfaReqNone {
			if !utf || firstFlags >= dfaReqNone || (firstCU&0x80) == 0 || (reqCU&0x80) == 0 {
				minMinLen++
			}
			if !prog.isAnchored || (reqFlags&dfaReqVary) != 0 {
				prog.reqCU = byte(reqCU)
				prog.reqCU2 = byte(reqCU)
				prog.hasReqCU = true
				if (reqFlags & dfaReqCaseOpt) != 0 {
					prog.reqCU2 = resolveCodeUnitCasePartner(byte(reqCU), utf, ucpMode, c.tables)
				}
			}
		}

		b.studyDFA(prog, minMinLen)
		if b.err != nil {
			retainCode()
			return b.err
		}
	}

	dfaCode := make([]dfaInst, len(b.code))
	copy(dfaCode, b.code)
	prog.code = dfaCode
	retainCode()
	return nil
}

// opcodePossessifyTable maps a quantifier opcode (< dfaOpCallout) to its
// possessive form, matching opcode_possessify[] in pcre2_compile.c.
func dfaOpcodePossessify(op dfaOp) dfaOp {
	switch {
	case op >= dfaOpStar && op <= dfaOpMinUpto:
		return dfaOpPosStar + (op-dfaOpStar)/2
	case op >= dfaOpPosStar && op <= dfaOpPosUpto:
		return op
	case op >= dfaOpStari && op <= dfaOpMinUptoi:
		return dfaOpPosStari + (op-dfaOpStari)/2
	case op >= dfaOpPosStari && op <= dfaOpPosUptoi:
		return op
	case op >= dfaOpNotStar && op <= dfaOpNotMinUpto:
		return dfaOpNotPosStar + (op-dfaOpNotStar)/2
	case op >= dfaOpNotPosStar && op <= dfaOpNotPosUpto:
		return op
	case op >= dfaOpNotStari && op <= dfaOpNotMinUptoi:
		return dfaOpNotPosStari + (op-dfaOpNotStari)/2
	case op >= dfaOpNotPosStari && op <= dfaOpNotPosUptoi:
		return op
	case op >= dfaOpTypeStar && op <= dfaOpTypeMinUpto:
		return dfaOpTypePosStar + (op-dfaOpTypeStar)/2
	case op >= dfaOpTypePosStar && op <= dfaOpTypePosUpto:
		return op
	case op >= dfaOpCRStar && op <= dfaOpCRMinRange:
		return dfaOpCRPosStar + (op-dfaOpCRStar)/2
	case op >= dfaOpCRPosStar && op <= dfaOpCRPosRange:
		return op
	default:
		return 0
	}
}

type dfaCUInfo struct {
	firstCU    uint32
	firstFlags uint32
	reqCU      uint32
	reqFlags   uint32
}

type dfaBranchState struct {
	b               *dfaBuilder
	utf             bool
	ucpMode         bool
	fcu             uint32
	fFlags          uint32
	rcu             uint32
	rFlags          uint32
	zeroFirstCU     uint32
	zeroFirstFlags  uint32
	zeroReqCU       uint32
	zeroReqFlags    uint32
	branchHadAccept bool
}

func (s *dfaBranchState) setLiteralCU(r rune, caseless bool) {
	var buf [4]byte
	mclen := 1
	if s.utf && r >= 0x80 {
		mclen = encodeRuneUTF8(buf[:], r)
	} else {
		buf[0] = byte(r)
	}
	caseOpt := uint32(0)
	if caseless {
		caseOpt = dfaReqCaseOpt
	}
	if s.fFlags == dfaReqUnset {
		s.zeroFirstFlags = dfaReqNone
		s.zeroReqCU = s.rcu
		s.zeroReqFlags = s.rFlags
		if mclen == 1 || !caseless {
			s.fcu = uint32(buf[0])
			s.fFlags = caseOpt
			if mclen > 1 {
				s.rcu = uint32(buf[mclen-1])
				s.rFlags = s.b.reqVaryOpt
			}
		} else {
			s.fFlags = dfaReqNone
		}
	} else {
		s.zeroFirstCU = s.fcu
		s.zeroFirstFlags = s.fFlags
		s.zeroReqCU = s.rcu
		s.zeroReqFlags = s.rFlags
		if mclen == 1 || !caseless {
			s.rcu = uint32(buf[mclen-1])
			if mclen > 1 {
				s.rFlags = s.b.reqVaryOpt
			} else {
				s.rFlags = caseOpt | s.b.reqVaryOpt
			}
		}
	}
}

func (s *dfaBranchState) markNonLiteralChar() {
	if s.fFlags == dfaReqUnset {
		s.fFlags = dfaReqNone
	}
	s.zeroFirstCU = s.fcu
	s.zeroFirstFlags = s.fFlags
	s.zeroReqCU = s.rcu
	s.zeroReqFlags = s.rFlags
}

func (s *dfaBranchState) applySubgroupCU(tempReqVary uint32, sub dfaCUInfo) bool {
	groupSetFirst := false
	if s.fFlags == dfaReqUnset && sub.firstFlags != dfaReqUnset {
		if sub.firstFlags < dfaReqNone {
			s.fcu = sub.firstCU
			s.fFlags = sub.firstFlags
			groupSetFirst = true
		} else {
			s.fFlags = dfaReqNone
		}
		s.zeroFirstFlags = dfaReqNone
	} else if sub.firstFlags < dfaReqNone && sub.reqFlags >= dfaReqNone {
		sub.reqCU = sub.firstCU
		sub.reqFlags = sub.firstFlags | tempReqVary
	}
	if sub.reqFlags < dfaReqNone {
		s.rcu = sub.reqCU
		s.rFlags = sub.reqFlags
	}
	return groupSetFirst
}

func (s *dfaBranchState) emitSingleItem(it *astNode, isQuantified bool) (int, bool, bool, error) {
	if it == nil || it.kind == astEmpty {
		return -1, false, false, nil
	}
	b := s.b
	prevPC := len(b.code)
	switch it.kind {
	case astByte:
		caseless := (it.flags & flagCaseless) != 0
		s.setLiteralCU(rune(it.ch), caseless)
		op := dfaOpChar
		if caseless {
			op = dfaOpChari
		}
		b.emit(dfaInst{op: op, ch: uint32(it.ch)})
		return prevPC, true, false, nil

	case astChar:
		caseless := (it.flags & flagCaseless) != 0
		s.setLiteralCU(it.chRune, caseless)
		op := dfaOpChar
		if caseless {
			op = dfaOpChari
		}
		b.emit(dfaInst{op: op, ch: uint32(it.chRune)})
		return prevPC, true, false, nil

	case astAnyByte:
		s.markNonLiteralChar()
		op := dfaOpAllAny
		if s.utf {
			op = dfaOpAnyByte
		}
		b.emit(dfaInst{op: op})
		return prevPC, true, false, nil

	case astDot:
		s.markNonLiteralChar()
		if (it.flags & flagDotAll) != 0 {
			b.emit(dfaInst{op: dfaOpAllAny})
		} else {
			b.emit(dfaInst{op: dfaOpAny})
		}
		return prevPC, true, false, nil

	case astBSR:
		s.markNonLiteralChar()
		b.emit(dfaInst{op: dfaOpAnyNL})
		return prevPC, true, false, nil

	case astExtUni:
		s.markNonLiteralChar()
		b.emit(dfaInst{op: dfaOpExtUni})
		return prevPC, true, false, nil

	case astProp:
		s.markNonLiteralChar()
		neg := (it.flags & flagNegated) != 0
		var op dfaOp
		switch it.prop {
		case propDigit:
			if neg {
				op = dfaOpNotDigit
			} else {
				op = dfaOpDigit
			}
		case propSpace:
			if neg {
				op = dfaOpNotWhitespace
			} else {
				op = dfaOpWhitespace
			}
		case propWord:
			if neg {
				op = dfaOpNotWordchar
			} else {
				op = dfaOpWordchar
			}
		case propHSpace:
			if neg {
				op = dfaOpNotHSpace
			} else {
				op = dfaOpHSpace
			}
		case propVSpace:
			if neg {
				op = dfaOpNotVSpace
			} else {
				op = dfaOpVSpace
			}
		}
		b.emit(dfaInst{op: op})
		return prevPC, true, false, nil

	case astUCPProp:
		if it.prop == ucp.PTClist && (it.flags&flagNegated) == 0 {
			if s.fFlags == dfaReqUnset {
				s.fFlags = dfaReqNone
				s.zeroFirstFlags = dfaReqNone
			}
		} else {
			s.markNonLiteralChar()
		}
		op := dfaOpProp
		if (it.flags & flagNegated) != 0 {
			op = dfaOpNotProp
		}
		b.emit(dfaInst{op: op, propType: it.prop, propData: it.propVal})
		return prevPC, true, false, nil

	case astClass, astXClass:
		if it.hasSingleChar {
			r := it.singleChar
			caseless := it.singleCharCaseless
			var caseset uint32
			if (s.utf || s.ucpMode) && caseless {
				caseset = lookupCaseset(r, it.singleCharTurkish, it.singleCharRestrict)
			}
			if !it.singleCharNeg {
				if caseset != 0 {
					if s.fFlags == dfaReqUnset {
						s.fFlags = dfaReqNone
						s.zeroFirstFlags = dfaReqNone
					}
					b.emit(dfaInst{op: dfaOpProp, propType: ucp.PTClist, propData: uint16(caseset)})
					return prevPC, true, false, nil
				}
				s.setLiteralCU(r, caseless)
				op := dfaOpChar
				if caseless {
					op = dfaOpChari
				}
				b.emit(dfaInst{op: op, ch: uint32(r)})
				return prevPC, true, false, nil
			}
			// Negative single-character class [^c]
			s.markNonLiteralChar()
			if caseset != 0 {
				b.emit(dfaInst{op: dfaOpNotProp, propType: ucp.PTClist, propData: uint16(caseset)})
				return prevPC, true, false, nil
			}
			op := dfaOpNot
			if caseless {
				op = dfaOpNoti
			}
			b.emit(dfaInst{op: op, ch: uint32(r)})
			return prevPC, true, false, nil
		}

		if it.isEmptyClass {
			if s.fFlags == dfaReqUnset {
				s.fFlags = dfaReqNone
			}
			s.zeroFirstCU = s.fcu
			s.zeroFirstFlags = s.fFlags
		} else {
			s.markNonLiteralChar()
		}
		if it.kind == astClass {
			// Check for [^] (all 0xFF and flagNegated or non-UTF) -> OP_ALLANY
			bits := &b.c.classes[it.classIdx]
			allFF := true
			for _, v := range bits {
				if v != 0xFF {
					allFF = false
					break
				}
			}
			if allFF && (!s.utf || (it.flags&flagNegated) != 0) {
				b.emit(dfaInst{op: dfaOpAllAny})
				return prevPC, true, false, nil
			}
			op := dfaOpClass
			if (it.flags & flagNegated) != 0 {
				op = dfaOpNClass
			}
			b.emit(dfaInst{op: op, ch: it.classIdx})
			return prevPC, true, false, nil
		}
		xc := &b.c.xclasses[it.classIdx]
		op := dfaOpXClass
		if len(xc.rpn) > 1 || (len(xc.rpn) == 1 && xc.rpn[0].kind != eclassOpLeaf) {
			op = dfaOpEClass
		}
		b.emit(dfaInst{op: op, ch: it.classIdx})
		return prevPC, true, false, nil

	case astAnchor:
		switch it.anchor {
		case anchorSOL:
			b.emit(dfaInst{op: dfaOpSOD})
		case anchorStartG:
			b.emit(dfaInst{op: dfaOpSOM})
		case anchorEOS:
			b.emit(dfaInst{op: dfaOpEOD})
		case anchorEODN:
			b.emit(dfaInst{op: dfaOpEODN})
		case anchorBOL:
			if (it.flags & flagMultiline) != 0 {
				if s.fFlags == dfaReqUnset {
					s.fFlags = dfaReqNone
					s.zeroFirstFlags = dfaReqNone
				}
				b.emit(dfaInst{op: dfaOpCircM})
			} else {
				b.emit(dfaInst{op: dfaOpCirc})
			}
		case anchorEOL:
			if (it.flags & flagMultiline) != 0 {
				b.emit(dfaInst{op: dfaOpDollM})
			} else {
				b.emit(dfaInst{op: dfaOpDoll})
			}
		case anchorWordBound:
			b.emit(dfaInst{op: dfaOpWordBoundary})
		case anchorNotWordBound:
			b.emit(dfaInst{op: dfaOpNotWordBoundary})
		case anchorUCPWordBound:
			b.emit(dfaInst{op: dfaOpUCPWordBoundary})
		case anchorNotUCPWordBound:
			b.emit(dfaInst{op: dfaOpNotUCPWordBoundary})
		}
		return prevPC, false, false, nil

	case astBackslashK:
		b.emit(dfaInst{op: dfaOpSetSOM})
		return prevPC, false, false, nil

	case astBackref:
		if s.fFlags == dfaReqUnset {
			s.fFlags = dfaReqNone
			s.zeroFirstFlags = dfaReqNone
		}
		caseless := (it.flags & flagCaseless) != 0
		var op dfaOp
		var chVal uint32
		if len(it.groups) > 1 {
			if caseless {
				op = dfaOpDNRefi
			} else {
				op = dfaOpDNRef
			}
			if idx := slices.Index(b.c.groupNames, it.refName); idx >= 0 {
				chVal = uint32(idx)
			}
		} else {
			if caseless {
				op = dfaOpRefi
			} else {
				op = dfaOpRef
			}
			chVal = it.groupNum
			if len(it.groups) == 1 {
				chVal = it.groups[0]
			}
		}
		b.emit(dfaInst{op: op, ch: chVal})
		return prevPC, false, false, nil

	case astSubroutine:
		b.hadRecurse = true
		if s.fFlags == dfaReqUnset {
			s.fFlags = dfaReqNone
		}
		s.zeroFirstCU = s.fcu
		s.zeroFirstFlags = s.fFlags
		b.emit(dfaInst{op: dfaOpRecurse, ch: it.groupNum})
		for _, g := range it.groups {
			b.emit(dfaInst{op: dfaOpCRef, ch: g})
		}
		return prevPC, false, false, nil

	case astCallout:
		idx, callErr := b.c.registerCallout(it)
		if callErr != nil {
			b.err = callErr
			return -1, false, false, callErr
		}
		op := dfaOpCallout
		if it.hasCalloutStr {
			op = dfaOpCalloutStr
		}
		b.emit(dfaInst{op: op, ch: idx})
		return -1, false, false, b.err

	case astVerb:
		switch it.verb {
		case verbFail:
			if it.markIdx >= 0 {
				b.emit(dfaInst{op: dfaOpMark})
			}
			b.emit(dfaInst{op: dfaOpFail})
		case verbAccept:
			b.hadAccept = true
			s.branchHadAccept = true
			if s.fFlags == dfaReqUnset {
				s.fFlags = dfaReqNone
			}
			if it.markIdx >= 0 {
				b.emit(dfaInst{op: dfaOpMark})
			}
			b.emit(dfaInst{op: dfaOpAccept})
		case verbMark:
			b.emit(dfaInst{op: dfaOpMark})
		case verbCommit:
			if it.markIdx >= 0 {
				b.emit(dfaInst{op: dfaOpCommitArg})
			} else {
				b.emit(dfaInst{op: dfaOpCommit})
			}
		case verbPrune:
			if it.markIdx >= 0 {
				b.emit(dfaInst{op: dfaOpPruneArg})
			} else {
				b.emit(dfaInst{op: dfaOpPrune})
			}
		case verbSkip:
			if it.markIdx >= 0 {
				b.emit(dfaInst{op: dfaOpSkipArg})
			} else {
				b.emit(dfaInst{op: dfaOpSkip})
			}
		case verbThen:
			if it.markIdx >= 0 {
				b.emit(dfaInst{op: dfaOpThenArg})
			} else {
				b.emit(dfaInst{op: dfaOpThen})
			}
		}
		return -1, false, false, nil

	case astDefine:
		// (?(DEFINE)...) compiles as OP_COND, OP_FALSE, <body...>, OP_KET.
		condPC := b.emit(dfaInst{op: dfaOpCond})
		b.emit(dfaInst{op: dfaOpFalse})
		var inner *astNode
		if len(it.children) > 0 {
			inner = it.children[0]
		}
		if _, _, err := b.compileBranch(inner); err != nil {
			return -1, false, false, err
		}
		ketPC := b.emit(dfaInst{op: dfaOpKet})
		b.code[ketPC].link = b.checkedLink(ketPC - condPC)
		b.code[condPC].link = b.checkedLink(ketPC - condPC)
		if b.err != nil {
			return -1, false, false, b.err
		}
		return prevPC, false, false, nil

	case astLookaround:
		// Unquantified empty (?!) is optimized to OP_FAIL in pcre2_compile().
		var inner *astNode
		if len(it.children) > 0 {
			inner = it.children[0]
		}
		if !isQuantified && it.assertKind == assertNegativeLookahead && (inner == nil || inner.kind == astEmpty) {
			b.emit(dfaInst{op: dfaOpFail})
			return prevPC, false, false, nil
		}
		s.zeroFirstCU = s.fcu
		s.zeroFirstFlags = s.fFlags
		s.zeroReqCU = s.rcu
		s.zeroReqFlags = s.rFlags
		switch it.assertKind {
		case assertPositiveLookahead, assertNegativeLookahead, assertNonAtomicLookahead:
			op := dfaOpAssert
			if it.assertKind == assertNegativeLookahead {
				op = dfaOpAssertNot
			} else if it.assertKind == assertNonAtomicLookahead {
				op = dfaOpAssertNA
			}
			b.emit(dfaInst{op: op})
			_, sub, err := b.compileRegex(inner)
			if err != nil {
				return -1, false, false, err
			}
			if (op == dfaOpAssert || op == dfaOpAssertNA) && sub.reqFlags < dfaReqNone && sub.firstFlags < dfaReqNone {
				s.rcu = sub.reqCU
				s.rFlags = sub.reqFlags
			}
		case assertPositiveLookbehind, assertNegativeLookbehind, assertNonAtomicLookbehind:
			op := dfaOpAssertBack
			if it.assertKind == assertNegativeLookbehind {
				op = dfaOpAssertBackNot
			} else if it.assertKind == assertNonAtomicLookbehind {
				op = dfaOpAssertBackNA
			}
			b.emit(dfaInst{op: op})
			if err := b.compileLookbehindRegex(it); err != nil {
				return -1, false, false, err
			}
		case assertScanSubstring:
			b.emit(dfaInst{op: dfaOpAssertSCS})
			if _, _, err := b.compileRegex(inner); err != nil {
				return -1, false, false, err
			}
		}
		return prevPC, false, false, nil

	case astGroup, astAtomic, astScriptRun:
		tempReqVary := b.reqVaryOpt

		var op dfaOp
		switch it.kind {
		case astAtomic:
			op = dfaOpOnce
		case astScriptRun:
			op = dfaOpScriptRun
		default:
			if it.groupNum > 0 {
				op = dfaOpCBra
			} else {
				op = dfaOpBra
			}
		}
		b.emit(dfaInst{op: op, ch: it.groupNum})
		var inner *astNode
		if len(it.children) > 0 {
			inner = it.children[0]
		}
		groupReturn, sub, err := b.compileRegex(inner)
		if err != nil {
			return -1, false, false, err
		}
		s.zeroFirstCU = s.fcu
		s.zeroFirstFlags = s.fFlags
		s.zeroReqCU = s.rcu
		s.zeroReqFlags = s.rFlags
		groupSetFirst := s.applySubgroupCU(tempReqVary, sub)
		// If it's an atomic script_run (*asr:...), PCRE2 wraps OP_SCRIPT_RUN in OP_ONCE.
		if it.kind == astScriptRun && (it.flags&flagPossessive) != 0 {
			bodyLen := uint64(len(b.code) - prevPC)
			if err := b.c.chargeMemory(mulUint64Sat(bodyLen, dfaInstBytes)); err != nil {
				b.err = err
				return -1, false, false, err
			}
			if !b.reserveInsts(2) {
				return -1, false, false, b.err
			}
			body := slices.Clone(b.code[prevPC:])
			b.code = b.code[:prevPC]
			oncePC := b.emit(dfaInst{op: dfaOpOnce})
			b.code = append(b.code, body...)
			ketPC := b.emit(dfaInst{op: dfaOpKet})
			b.code[ketPC].link = b.checkedLink(ketPC - oncePC)
			b.code[oncePC].link = b.checkedLink(ketPC - oncePC)
			if b.err != nil {
				return -1, false, false, b.err
			}
		}
		return prevPC, groupReturn > 0, groupSetFirst, b.err

	case astCond:
		tempReqVary := b.reqVaryOpt

		condPC := b.emit(dfaInst{op: dfaOpCond})
		var condBranch0Prefix [2]*astNode
		if it.condKind == condKindAssert {
			condBranch0Prefix = [2]*astNode{it.condCallout, it.condAssert}
		} else {
			if it.condCallout != nil {
				if _, _, _, err := s.emitSingleItem(it.condCallout, false); err != nil {
					return -1, false, false, err
				}
			}
			switch it.condKind {
			case condKindNumber, condKindName:
				if len(it.groups) > 1 {
					b.emit(dfaInst{op: dfaOpDNCRef})
				} else {
					var g uint32
					if len(it.groups) == 1 {
						g = it.groups[0]
					}
					b.emit(dfaInst{op: dfaOpCRef, ch: g})
				}
			case condKindRAny:
				b.emit(dfaInst{op: dfaOpRRef, ch: dfaRRefAny})
			case condKindRNumber, condKindRName:
				if len(it.groups) > 1 {
					b.emit(dfaInst{op: dfaOpDNRRef})
				} else {
					var g uint32
					if len(it.groups) == 1 {
						g = it.groups[0]
					}
					b.emit(dfaInst{op: dfaOpRRef, ch: g})
				}
			case condKindTrue:
				b.emit(dfaInst{op: dfaOpTrue})
			case condKindFalse:
				b.emit(dfaInst{op: dfaOpFalse})
			}
		}

		groupReturn, sub, err := b.compileBranches(condPC, it.children, condBranch0Prefix)
		if err != nil {
			return -1, false, false, err
		}
		if len(it.children) < 2 {
			sub.firstFlags = dfaReqNone
			sub.reqFlags = dfaReqNone
			groupReturn = -1
		}
		s.zeroFirstCU = s.fcu
		s.zeroFirstFlags = s.fFlags
		s.zeroReqCU = s.rcu
		s.zeroReqFlags = s.rFlags
		groupSetFirst := s.applySubgroupCU(tempReqVary, sub)
		return condPC, groupReturn > 0, groupSetFirst, nil

	case astAlt, astConcat:
		// Synthetic non-capturing group (e.g. from extraMatchWord/extraMatchLine).
		if err := b.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			b.err = err
			return -1, false, false, err
		}
		syntGroup := b.c.newASTNode(astNode{kind: astGroup, groupNum: 0, children: b.c.newChildSlice1(it)})
		return s.emitSingleItem(syntGroup, isQuantified)
	}
	return -1, false, false, b.err
}

func (b *dfaBuilder) compileRegex(node *astNode) (int, dfaCUInfo, error) {
	openPC := len(b.code) - 1
	var singleBranch [1]*astNode
	var branches []*astNode
	if node != nil && node.kind == astAlt {
		branches = node.children
	} else {
		singleBranch[0] = node
		branches = singleBranch[:]
	}
	return b.compileBranches(openPC, branches, [2]*astNode{})
}

func (b *dfaBuilder) compileBranches(
	openPC int,
	branches []*astNode,
	branch0Prefix [2]*astNode,
) (int, dfaCUInfo, error) {
	lastBranchPC := openPC
	okReturn := 1

	var fcu, rcu uint32
	fFlags := uint32(dfaReqUnset)
	rFlags := uint32(dfaReqUnset)

	for i, br := range branches {
		if i > 0 {
			altPC := b.emit(dfaInst{op: dfaOpAlt})
			b.code[lastBranchPC].link = b.checkedLink(altPC - lastBranchPC)
			lastBranchPC = altPC
		}

		var prefix [2]*astNode
		if i == 0 {
			prefix = branch0Prefix
		}
		matchedChar, bcu, err := b.compileBranchWithPrefix(prefix, br)
		if err != nil {
			return 0, dfaCUInfo{}, err
		}
		if !matchedChar {
			okReturn = -1
		}

		if i == 0 {
			fcu = bcu.firstCU
			fFlags = bcu.firstFlags
			rcu = bcu.reqCU
			rFlags = bcu.reqFlags
		} else {
			if fFlags != bcu.firstFlags || fcu != bcu.firstCU {
				if fFlags < dfaReqNone {
					if rFlags >= dfaReqNone {
						rcu = fcu
						rFlags = fFlags
					}
				}
				fFlags = dfaReqNone
			}
			if fFlags >= dfaReqNone && bcu.firstFlags < dfaReqNone && bcu.reqFlags >= dfaReqNone {
				bcu.reqCU = bcu.firstCU
				bcu.reqFlags = bcu.firstFlags
			}
			if (rFlags&^dfaReqVary) != (bcu.reqFlags&^dfaReqVary) || rcu != bcu.reqCU {
				rFlags = dfaReqNone
			} else {
				rcu = bcu.reqCU
				rFlags |= bcu.reqFlags
			}
		}
	}

	ketPC := b.emit(dfaInst{op: dfaOpKet})
	b.code[ketPC].link = b.checkedLink(ketPC - openPC)
	b.code[lastBranchPC].link = b.checkedLink(ketPC - lastBranchPC)
	if b.err != nil {
		return 0, dfaCUInfo{}, b.err
	}

	return okReturn, dfaCUInfo{firstCU: fcu, firstFlags: fFlags, reqCU: rcu, reqFlags: rFlags}, nil
}

func (b *dfaBuilder) compileLookbehindRegex(node *astNode) error {
	openPC := len(b.code) - 1
	var inner *astNode
	if len(node.children) > 0 {
		inner = node.children[0]
	}
	var singleBranch [1]*astNode
	var branches []*astNode
	if inner != nil && inner.kind == astAlt {
		branches = inner.children
	} else {
		singleBranch[0] = inner
		branches = singleBranch[:]
	}

	lastBranchPC := openPC
	for i, br := range branches {
		if i > 0 {
			altPC := b.emit(dfaInst{op: dfaOpAlt})
			b.code[lastBranchPC].link = b.checkedLink(altPC - lastBranchPC)
			lastBranchPC = altPC
		}
		var bMin, bMax uint32
		if i < len(node.branchMin) {
			bMin = node.branchMin[i]
		}
		if i < len(node.branchMax) {
			bMax = node.branchMax[i]
		}
		if bMin != bMax {
			b.emit(dfaInst{op: dfaOpVReverse, min: bMin, max: bMax})
		} else if bMax > 0 {
			b.emit(dfaInst{op: dfaOpReverse, ch: bMax})
		}
		if _, _, err := b.compileBranch(br); err != nil {
			return err
		}
	}

	ketPC := b.emit(dfaInst{op: dfaOpKet})
	b.code[ketPC].link = b.checkedLink(ketPC - openPC)
	b.code[lastBranchPC].link = b.checkedLink(ketPC - lastBranchPC)
	return b.err
}

func (b *dfaBuilder) compileBranch(node *astNode) (bool, dfaCUInfo, error) {
	return b.compileBranchWithPrefix([2]*astNode{}, node)
}

func (b *dfaBuilder) compileBranchWithPrefix(
	prefix [2]*astNode,
	node *astNode,
) (bool, dfaCUInfo, error) {
	if b.err != nil {
		return false, dfaCUInfo{}, b.err
	}
	if err := b.c.chargeWork(1); err != nil {
		b.err = err
		return false, dfaCUInfo{}, err
	}
	hasPrefix := prefix[0] != nil || prefix[1] != nil
	var singleItem [1]*astNode
	var items []*astNode
	if node == nil || node.kind == astEmpty {
		if !hasPrefix {
			return false, dfaCUInfo{firstFlags: dfaReqUnset, reqFlags: dfaReqUnset}, nil
		}
	} else if node.kind == astConcat {
		items = node.children
	} else {
		singleItem[0] = node
		items = singleItem[:]
	}

	st := dfaBranchState{
		b:              b,
		utf:            (b.c.effOpts & optUTF) != 0,
		ucpMode:        (b.c.effOpts & optUCP) != 0,
		fFlags:         dfaReqUnset,
		rFlags:         dfaReqUnset,
		zeroFirstFlags: dfaReqUnset,
		zeroReqFlags:   dfaReqUnset,
	}
	branchMatchedChar := false

	for _, pre := range prefix {
		if pre == nil {
			continue
		}
		if _, itemMatched, _, err := st.emitSingleItem(pre, false); err != nil {
			return false, dfaCUInfo{}, err
		} else if itemMatched && !st.branchHadAccept {
			branchMatchedChar = true
		}
		if b.err != nil {
			return false, dfaCUInfo{}, b.err
		}
	}

	for _, item := range items {
		if item == nil || item.kind == astEmpty {
			continue
		}
		if item.kind != astRepeat {
			if _, itemMatched, _, err := st.emitSingleItem(item, false); err != nil {
				return false, dfaCUInfo{}, err
			} else if itemMatched && !st.branchHadAccept {
				branchMatchedChar = true
			}
			if b.err != nil {
				return false, dfaCUInfo{}, b.err
			}
			continue
		}

		// Quantified item (astRepeat).
		if len(item.children) == 0 {
			continue
		}
		child := item.children[0]
		rc := item.repCopies
		if rc != nil {
			switch {
			case item.max == unboundedRepeat && item.min >= 3:
				child = rc.earlyChild
			case item.max == unboundedRepeat:
				child = rc.preTailChild
			case item.min >= 2:
				child = rc.mandChild
			default:
				child = rc.optChild
			}
		}
		previous, prevMatchedChar, groupSetFirstCU, err := st.emitSingleItem(child, true)
		if err != nil {
			return false, dfaCUInfo{}, err
		}
		if b.err != nil {
			return false, dfaCUInfo{}, b.err
		}
		if previous < 0 {
			continue
		}
		repeatMin := item.min
		repeatMax := item.max
		if prevMatchedChar && repeatMin > 0 && !st.branchHadAccept {
			branchMatchedChar = true
		}

		reqVary := uint32(0)
		if repeatMin != repeatMax {
			reqVary = dfaReqVary
		}
		if repeatMin == 0 {
			st.fcu = st.zeroFirstCU
			st.fFlags = st.zeroFirstFlags
			st.rcu = st.zeroReqCU
			st.rFlags = st.zeroReqFlags
		}

		possessiveQuantifier := item.poss
		var repeatType dfaOp
		if possessiveQuantifier {
			repeatType = 0
		} else if item.lazy {
			repeatType = 1
		} else {
			repeatType = 0
		}

		tempcode := previous
		opPrevious := b.code[previous].op

		switch opPrevious {
		case dfaOpChar, dfaOpChari, dfaOpNot, dfaOpNoti:
			if repeatMax == 1 && repeatMin == 1 {
				goto endRepeat
			}
			chVal := b.code[previous].ch
			if (opPrevious == dfaOpChar || opPrevious == dfaOpChari) && repeatMin > 1 {
				caseless := opPrevious == dfaOpChari
				var buf [4]byte
				mclen := 1
				if st.utf && chVal >= 0x80 {
					mclen = encodeRuneUTF8(buf[:], rune(chVal))
				} else {
					buf[0] = byte(chVal)
				}
				if mclen == 1 || !caseless {
					st.rcu = uint32(buf[mclen-1])
					if mclen > 1 {
						st.rFlags = b.reqVaryOpt
					} else if caseless {
						st.rFlags = dfaReqCaseOpt | b.reqVaryOpt
					} else {
						st.rFlags = b.reqVaryOpt
					}
				}
			}
			opType := dfaOp(0)
			switch opPrevious {
			case dfaOpChari:
				opType = dfaOpStari - dfaOpStar
			case dfaOpNot:
				opType = dfaOpNotStar - dfaOpStar
			case dfaOpNoti:
				opType = dfaOpNotStari - dfaOpStar
			}
			b.emitSingleRepeat(previous, repeatMin, repeatMax, repeatType, opType, chVal, 0, 0, 0)

		case dfaOpClass, dfaOpNClass, dfaOpXClass, dfaOpEClass,
			dfaOpRef, dfaOpRefi, dfaOpDNRef, dfaOpDNRefi:
			if !b.emitCRRepeat(previous, repeatMin, repeatMax, repeatType) {
				goto endRepeat
			}

		case dfaOpFail:
			if repeatMin == 0 {
				b.code = b.code[:previous]
			}
			goto endRepeat

		case dfaOpBra, dfaOpCBra, dfaOpOnce, dfaOpScriptRun, dfaOpCond,
			dfaOpAssert, dfaOpAssertNot, dfaOpAssertBack, dfaOpAssertBackNot,
			dfaOpAssertNA, dfaOpAssertBackNA, dfaOpAssertSCS, dfaOpRecurse:
			// If previous was OP_RECURSE, replicate unwrapped min copies (except
			// unbounded {1,}) and wrap the remaining copy in OP_BRA...OP_KET.
			if opPrevious == dfaOpRecurse {
				if repeatMin == 1 && repeatMax == 1 {
					if possessiveQuantifier {
						goto endGroupRepeat
					}
					goto endRepeat
				}
				if repeatMin > 0 && (repeatMin != 1 || repeatMax != unboundedRepeat) {
					replicate := repeatMin
					if repeatMin == repeatMax {
						replicate--
					}
					if replicate > 0 {
						recLenUnits := uint64(len(b.code) - previous)
						if err := b.c.chargeMemory(mulUint64Sat(recLenUnits, dfaInstBytes)); err != nil {
							b.err = err
							return false, dfaCUInfo{}, err
						}
						if !b.reserveInsts(mulUint64Sat(uint64(replicate), recLenUnits)) {
							return false, dfaCUInfo{}, b.err
						}
						recSlice := slices.Clone(b.code[previous:])
						for i := uint32(0); i < replicate; i++ {
							if err := b.c.chargeWork(1); err != nil {
								b.err = err
								return false, dfaCUInfo{}, err
							}
							previous = len(b.code)
							b.code = append(b.code, recSlice...)
						}
					}
					if repeatMin == repeatMax {
						goto endGroupRepeat
					}
					if repeatMax != unboundedRepeat {
						repeatMax -= repeatMin
					}
					repeatMin = 0
				}
				recLenUnits := uint64(len(b.code) - previous)
				if err := b.c.chargeMemory(mulUint64Sat(recLenUnits, dfaInstBytes)); err != nil {
					b.err = err
					return false, dfaCUInfo{}, err
				}
				if !b.reserveInsts(2) {
					return false, dfaCUInfo{}, b.err
				}
				recSlice := slices.Clone(b.code[previous:])
				recLen := b.checkedLink(len(recSlice) + 1)
				b.code = b.code[:previous]
				b.emit(dfaInst{op: dfaOpBra, link: recLen})
				b.code = append(b.code, recSlice...)
				b.emit(dfaInst{op: dfaOpKet, link: recLen})
				if b.err != nil {
					return false, dfaCUInfo{}, b.err
				}
				opPrevious = dfaOpBra
				prevMatchedChar = false
			}

			if repeatMin == 1 && repeatMax == 1 && !possessiveQuantifier {
				goto endRepeat
			}
			// Repeating a DEFINE group (or any single-branch always-FALSE conditional)
			// is ignored in PCRE2 even when possessively quantified.
			if opPrevious == dfaOpCond && previous+1 < len(b.code) && b.code[previous+1].op == dfaOpFalse &&
				b.code[previous+int(b.code[previous].link)].op != dfaOpAlt {
				goto endRepeat
			}
			if repeatMin == 1 && repeatMax == 1 {
				if opPrevious == dfaOpOnce {
					possessiveQuantifier = false
				}
				goto endGroupRepeat
			}
			// Unbounded assertion quantifiers lower to {min, min+1} in PCRE2.
			if opPrevious >= dfaOpAssert && opPrevious <= dfaOpAssertSCS && repeatMax == unboundedRepeat {
				repeatMax = repeatMin + 1
			}

			origLen := uint64(len(b.code) - previous)
			if err := b.c.chargeMemory(mulUint64Sat(origLen, dfaInstBytes)); err != nil {
				b.err = err
				return false, dfaCUInfo{}, err
			}
			origGroup := slices.Clone(b.code[previous:])
			optSlice := origGroup
			finalSlice := origGroup
			preTailSlice := origGroup
			tailSlice := origGroup
			if rc != nil {
				emitDetached := func(alt *astNode) ([]dfaInst, bool) {
					savedST := st
					savedReqVary := b.reqVaryOpt
					altStart := len(b.code)
					_, _, _, altErr := st.emitSingleItem(alt, true)
					if altErr != nil || b.err != nil {
						if b.err == nil {
							b.err = altErr
						}
						return nil, false
					}
					altLen := uint64(len(b.code) - altStart)
					if err := b.c.chargeMemory(mulUint64Sat(altLen, dfaInstBytes)); err != nil {
						b.err = err
						return nil, false
					}
					cloned := slices.Clone(b.code[altStart:])
					b.code = b.code[:altStart]
					st = savedST
					b.reqVaryOpt = savedReqVary
					if altLen > origLen {
						origLen = altLen
					}
					return cloned, true
				}
				if repeatMax == unboundedRepeat {
					var ok bool
					if repeatMin >= 3 {
						preTailSlice, ok = emitDetached(rc.preTailChild)
						if !ok {
							return false, dfaCUInfo{}, b.err
						}
					}
					tailSlice, ok = emitDetached(rc.tailChild)
					if !ok {
						return false, dfaCUInfo{}, b.err
					}
				} else {
					var ok bool
					if repeatMin >= 2 && repeatMin < repeatMax {
						optSlice, ok = emitDetached(rc.optChild)
						if !ok {
							return false, dfaCUInfo{}, b.err
						}
					}
					finalSlice, ok = emitDetached(rc.finalChild)
					if !ok {
						return false, dfaCUInfo{}, b.err
					}
				}
			}
			var braZeroIndex int = -1
			var braLinkStack []int

			if repeatMin == 0 {
				if repeatMax <= 1 || repeatMax == unboundedRepeat {
					if !b.reserveInsts(1) {
						return false, dfaCUInfo{}, b.err
					}
					b.code = b.code[:previous]
					if repeatMax == 0 {
						b.emit(dfaInst{op: dfaOpSkipZero})
						b.code = append(b.code, origGroup...)
						goto endRepeat
					}
					braZeroIndex = b.emit(dfaInst{op: dfaOpBraZero + repeatType})
					previous = len(b.code)
					b.code = append(b.code, origGroup...)
				} else {
					if err := b.c.chargeMemory(wordBytes); err != nil {
						b.err = err
						return false, dfaCUInfo{}, err
					}
					if !b.reserveInsts(2) {
						return false, dfaCUInfo{}, b.err
					}
					b.code = b.code[:previous]
					b.emit(dfaInst{op: dfaOpBraZero + repeatType})
					braPC := b.emit(dfaInst{op: dfaOpBra})
					braLinkStack = append(braLinkStack, braPC)
					previous = len(b.code)
					b.code = append(b.code, optSlice...)
				}
				if repeatMax != unboundedRepeat {
					repeatMax--
				}
			} else {
				if repeatMin > 1 {
					if !b.reserveInsts(mulUint64Sat(uint64(repeatMin-1), origLen)) {
						return false, dfaCUInfo{}, b.err
					}
					if groupSetFirstCU && st.rFlags >= dfaReqNone {
						st.rcu = st.fcu
						st.rFlags = st.fFlags
					}
					for i := uint32(1); i < repeatMin; i++ {
						if err := b.c.chargeWork(1); err != nil {
							b.err = err
							return false, dfaCUInfo{}, err
						}
						copySlice := origGroup
						if repeatMax == unboundedRepeat {
							if i == repeatMin-1 {
								copySlice = tailSlice
							} else if repeatMin >= 3 && i == repeatMin-2 {
								copySlice = preTailSlice
							}
						} else if i == repeatMin-1 {
							if repeatMin == repeatMax {
								copySlice = finalSlice
							} else {
								copySlice = optSlice
							}
						}
						previous = len(b.code)
						b.code = append(b.code, copySlice...)
					}
				}
				if repeatMax != unboundedRepeat {
					repeatMax -= repeatMin
				}
			}

			if repeatMax != unboundedRepeat {
				stackAdd := uint64(0)
				instAdd := uint64(len(braLinkStack))
				if repeatMax > 0 {
					stackAdd = uint64(repeatMax - 1)
					instAdd = addUint64Sat(
						instAdd,
						addUint64Sat(
							mulUint64Sat(uint64(repeatMax), addUint64Sat(origLen, 1)),
							mulUint64Sat(stackAdd, 2),
						),
					)
				}
				if stackAdd > 0 {
					if err := b.c.chargeMemory(mulUint64Sat(stackAdd, wordBytes)); err != nil {
						b.err = err
						return false, dfaCUInfo{}, err
					}
				}
				if !b.reserveInsts(instAdd) {
					return false, dfaCUInfo{}, b.err
				}
				for i := int(repeatMax); i >= 1; i-- {
					if err := b.c.chargeWork(1); err != nil {
						b.err = err
						return false, dfaCUInfo{}, err
					}
					b.emit(dfaInst{op: dfaOpBraZero + repeatType})
					if i != 1 {
						braPC := b.emit(dfaInst{op: dfaOpBra})
						braLinkStack = append(braLinkStack, braPC)
					}
					copySlice := optSlice
					if i == 1 {
						copySlice = finalSlice
					}
					previous = len(b.code)
					b.code = append(b.code, copySlice...)
				}
				for idx := len(braLinkStack) - 1; idx >= 0; idx-- {
					braPC := braLinkStack[idx]
					ketPC := b.emit(dfaInst{op: dfaOpKet})
					b.code[ketPC].link = b.checkedLink(ketPC - braPC)
					b.code[braPC].link = b.checkedLink(ketPC - braPC)
				}
				if b.err != nil {
					return false, dfaCUInfo{}, b.err
				}
			} else {
				ketPC := len(b.code) - 1
				braPC := ketPC - int(b.code[ketPC].link)
				braOp := b.code[braPC].op
				if braOp == dfaOpOnce && possessiveQuantifier {
					b.code[braPC].op = dfaOpBra
					braOp = dfaOpBra
				}
				if braOp == dfaOpOnce || braOp == dfaOpScriptRun {
					b.code[ketPC].op = dfaOpKetRMax + repeatType
				} else {
					if !prevMatchedChar {
						b.code[braPC].op += dfaOpSBra - dfaOpBra
					}
					if b.code[braPC].op == dfaOpCond && b.code[braPC+int(b.code[braPC].link)].op != dfaOpAlt {
						b.code[braPC].op = dfaOpSCond
					}
					if possessiveQuantifier {
						if b.code[braPC].op == dfaOpCond || b.code[braPC].op == dfaOpSCond {
							wrapOp := dfaOpBraPos
							if b.code[braPC].op == dfaOpSCond {
								wrapOp = dfaOpSBraPos
							}
							condLen := uint64(len(b.code) - braPC)
							if err := b.c.chargeMemory(mulUint64Sat(condLen, dfaInstBytes)); err != nil {
								b.err = err
								return false, dfaCUInfo{}, err
							}
							if !b.reserveInsts(2) {
								return false, dfaCUInfo{}, b.err
							}
							condSlice := slices.Clone(b.code[braPC:])
							b.code = b.code[:braPC]
							wrapPC := b.emit(dfaInst{op: wrapOp})
							b.code = append(b.code, condSlice...)
							wrapKet := b.emit(dfaInst{op: dfaOpKetRPos})
							b.code[wrapKet].link = b.checkedLink(wrapKet - wrapPC)
							b.code[wrapPC].link = b.checkedLink(wrapKet - wrapPC)
							if b.err != nil {
								return false, dfaCUInfo{}, b.err
							}
						} else {
							b.code[braPC].op++
							b.code[ketPC].op = dfaOpKetRPos
						}
						if braZeroIndex >= 0 {
							b.code[braZeroIndex].op = dfaOpBraPosZero
						}
						if repeatMin < 2 {
							possessiveQuantifier = false
						}
					} else {
						b.code[ketPC].op = dfaOpKetRMax + repeatType
					}
				}
			}

		default:
			// Repeated character type (\d, \p{...}, ., \R, \X, \h, \v, etc.).
			if repeatMax == 1 && repeatMin == 1 {
				goto endRepeat
			}
			opType := dfaOpTypeStar - dfaOpStar
			subOp := opPrevious
			pType := b.code[previous].propType
			pData := b.code[previous].propData
			b.emitSingleRepeat(previous, repeatMin, repeatMax, repeatType, opType, 0, subOp, pType, pData)
		}

	endGroupRepeat:
		if b.err != nil {
			return false, dfaCUInfo{}, b.err
		}
		if possessiveQuantifier {
			tc := tempcode
			if tc < len(b.code) {
				switch b.code[tc].op {
				case dfaOpNotDigit, dfaOpDigit,
					dfaOpNotWhitespace, dfaOpWhitespace,
					dfaOpNotWordchar, dfaOpWordchar,
					dfaOpAny, dfaOpAllAny, dfaOpAnyByte,
					dfaOpNotProp, dfaOpProp, dfaOpAnyNL,
					dfaOpNotHSpace, dfaOpHSpace,
					dfaOpNotVSpace, dfaOpVSpace, dfaOpExtUni,
					dfaOpTypeExact, dfaOpChar, dfaOpChari, dfaOpNot, dfaOpNoti,
					dfaOpExact, dfaOpExacti, dfaOpNotExact, dfaOpNotExacti,
					dfaOpClass, dfaOpNClass, dfaOpXClass, dfaOpEClass,
					dfaOpRef, dfaOpRefi, dfaOpDNRef, dfaOpDNRefi:
					tc++
				}
			}
			if tc < len(b.code) {
				repOp := b.code[tc].op
				if repOp < dfaOpCallout && dfaOpcodePossessify(repOp) > 0 {
					b.code[tc].op = dfaOpcodePossessify(repOp)
				} else {
					bodyLen := uint64(len(b.code) - tc)
					if err := b.c.chargeMemory(mulUint64Sat(bodyLen, dfaInstBytes)); err != nil {
						b.err = err
						return false, dfaCUInfo{}, err
					}
					if !b.reserveInsts(2) {
						return false, dfaCUInfo{}, b.err
					}
					body := slices.Clone(b.code[tc:])
					b.code = b.code[:tc]
					oncePC := b.emit(dfaInst{op: dfaOpOnce})
					b.code = append(b.code, body...)
					ketPC := b.emit(dfaInst{op: dfaOpKet})
					b.code[ketPC].link = b.checkedLink(ketPC - oncePC)
					b.code[oncePC].link = b.checkedLink(ketPC - oncePC)
					if b.err != nil {
						return false, dfaCUInfo{}, b.err
					}
				}
			}
		}

	endRepeat:
		if b.err != nil {
			return false, dfaCUInfo{}, b.err
		}
		b.reqVaryOpt |= reqVary
	}

	if b.err != nil {
		return false, dfaCUInfo{}, b.err
	}

	return branchMatchedChar, dfaCUInfo{firstCU: st.fcu, firstFlags: st.fFlags, reqCU: st.rcu, reqFlags: st.rFlags}, nil
}

func (b *dfaBuilder) emitSingleRepeat(
	previous int,
	repeatMin, repeatMax uint32,
	repeatType, opType dfaOp,
	chVal uint32,
	subOp dfaOp,
	propType, propData uint16,
) {
	if repeatMax == 0 {
		b.code = b.code[:previous]
		return
	}
	combType := repeatType + opType
	makeInst := func(op dfaOp, max uint32) dfaInst {
		return dfaInst{
			op:       op,
			subOp:    subOp,
			propType: propType,
			propData: propData,
			ch:       chVal,
			max:      max,
		}
	}

	if repeatMin == 0 {
		b.code = b.code[:previous]
		if repeatMax == unboundedRepeat {
			b.emit(makeInst(dfaOpStar+combType, 0))
		} else if repeatMax == 1 {
			b.emit(makeInst(dfaOpQuery+combType, 0))
		} else {
			b.emit(makeInst(dfaOpUpto+combType, repeatMax))
		}
		return
	}

	if repeatMin == 1 {
		if repeatMax == unboundedRepeat {
			b.code = b.code[:previous]
			b.emit(makeInst(dfaOpPlus+combType, 0))
		} else if repeatMax > 1 {
			// Leave previous single item in place and emit OP_UPTO(repeatMax - 1).
			b.emit(makeInst(dfaOpUpto+combType, repeatMax-1))
		}
		return
	}

	// repeatMin > 1: emit OP_EXACT(repeatMin) followed optionally by STAR/QUERY/UPTO.
	b.code = b.code[:previous]
	b.emit(makeInst(dfaOpExact+opType, repeatMin))
	if repeatMax != repeatMin {
		if repeatMax == unboundedRepeat {
			b.emit(makeInst(dfaOpStar+combType, 0))
		} else {
			rem := repeatMax - repeatMin
			if rem == 1 {
				b.emit(makeInst(dfaOpQuery+combType, 0))
			} else {
				b.emit(makeInst(dfaOpUpto+combType, rem))
			}
		}
	}
}

func (b *dfaBuilder) emitCRRepeat(previous int, repeatMin, repeatMax uint32, repeatType dfaOp) bool {
	if repeatMax == 0 {
		b.code = b.code[:previous]
		return false
	}
	if repeatMin == 1 && repeatMax == 1 {
		return false
	}
	if repeatMin == 0 && repeatMax == unboundedRepeat {
		b.emit(dfaInst{op: dfaOpCRStar + repeatType})
	} else if repeatMin == 1 && repeatMax == unboundedRepeat {
		b.emit(dfaInst{op: dfaOpCRPlus + repeatType})
	} else if repeatMin == 0 && repeatMax == 1 {
		b.emit(dfaInst{op: dfaOpCRQuery + repeatType})
	} else {
		maxField := repeatMax
		if repeatMax == unboundedRepeat {
			maxField = 0
		}
		b.emit(dfaInst{op: dfaOpCRRange + repeatType, min: repeatMin, max: maxField})
	}
	return true
}

func (b *dfaBuilder) firstSignificantCode(code []dfaInst, pc int, skipAssertions bool) int {
	for pc < len(code) {
		switch code[pc].op {
		case dfaOpNotWordBoundary, dfaOpWordBoundary, dfaOpNotUCPWordBoundary, dfaOpUCPWordBoundary:
			if !skipAssertions {
				return pc
			}
			pc++
			continue
		case dfaOpCallout, dfaOpCalloutStr,
			dfaOpMark, dfaOpCommitArg, dfaOpPruneArg, dfaOpSkipArg, dfaOpThenArg,
			dfaOpCRef, dfaOpDNCRef, dfaOpRRef, dfaOpDNRRef, dfaOpFalse, dfaOpTrue:
			pc++
			continue
		case dfaOpAssertNot, dfaOpAssertBack, dfaOpAssertBackNot, dfaOpAssertBackNA:
			if !skipAssertions {
				return pc
			}
			for {
				pc += int(code[pc].link)
				if code[pc].op != dfaOpAlt {
					break
				}
			}
			pc++
			continue
		case dfaOpCond, dfaOpSCond:
			if pc+1 < len(code) && code[pc+1].op == dfaOpFalse {
				pc += int(code[pc].link)
				if code[pc].op != dfaOpAlt {
					pc++
					continue
				}
			}
			return pc
		case dfaOpSkipZero:
			pc++
			for {
				pc += int(code[pc].link)
				if code[pc].op != dfaOpAlt {
					break
				}
			}
			pc++
			continue
		}
		return pc
	}
	return pc
}

func (b *dfaBuilder) isAnchored(code []dfaInst, pc int, bracketMap uint32, atomCount int, inAssert, dotStarAnchor bool, hasDotStar *bool) bool {
	for {
		if b.err != nil {
			return false
		}
		if err := b.c.chargeWork(1); err != nil {
			b.err = err
			return false
		}
		spc := b.firstSignificantCode(code, pc+1, false)
		op := code[spc].op
		switch op {
		case dfaOpBra, dfaOpBraPos, dfaOpSBra, dfaOpSBraPos:
			if !b.isAnchored(code, spc, bracketMap, atomCount, inAssert, dotStarAnchor, hasDotStar) {
				return false
			}
		case dfaOpCBra, dfaOpCBraPos, dfaOpSCBra, dfaOpSCBraPos:
			n := code[spc].ch
			bit := uint32(1)
			if n < 32 {
				bit = 1 << n
			}
			if !b.isAnchored(code, spc, bracketMap|bit, atomCount, inAssert, dotStarAnchor, hasDotStar) {
				return false
			}
		case dfaOpAssert, dfaOpAssertNA:
			if !b.isAnchored(code, spc, bracketMap, atomCount, true, dotStarAnchor, hasDotStar) {
				return false
			}
		case dfaOpCond, dfaOpSCond:
			if code[spc+int(code[spc].link)].op != dfaOpAlt {
				return false
			}
			if !b.isAnchored(code, spc, bracketMap, atomCount, inAssert, dotStarAnchor, hasDotStar) {
				return false
			}
		case dfaOpOnce:
			if !b.isAnchored(code, spc, bracketMap, atomCount+1, inAssert, dotStarAnchor, hasDotStar) {
				return false
			}
		case dfaOpTypeStar, dfaOpTypeMinStar, dfaOpTypePosStar:
			if code[spc].subOp != dfaOpAllAny || (bracketMap&b.c.backrefMap) != 0 ||
				atomCount > 0 || b.c.hasPruneOrSkip || inAssert || !dotStarAnchor {
				return false
			}
			*hasDotStar = true
		default:
			if op != dfaOpSOD && op != dfaOpSOM && op != dfaOpCirc {
				return false
			}
		}
		pc += int(code[pc].link)
		if code[pc].op != dfaOpAlt {
			break
		}
	}
	return true
}

func (b *dfaBuilder) isStartLine(code []dfaInst, pc int, bracketMap uint32, atomCount int, inAssert, dotStarAnchor bool) bool {
	for {
		if b.err != nil {
			return false
		}
		if err := b.c.chargeWork(1); err != nil {
			b.err = err
			return false
		}
		spc := b.firstSignificantCode(code, pc+1, false)
		op := code[spc].op
		if op == dfaOpCond {
			spc++
			if code[spc].op == dfaOpCallout || code[spc].op == dfaOpCalloutStr {
				spc++
			}
			switch code[spc].op {
			case dfaOpCRef, dfaOpDNCRef, dfaOpRRef, dfaOpDNRRef, dfaOpFail, dfaOpFalse, dfaOpTrue:
				return false
			default:
				if !b.isStartLine(code, spc, bracketMap, atomCount, true, dotStarAnchor) {
					return false
				}
				for {
					spc += int(code[spc].link)
					if code[spc].op != dfaOpAlt {
						break
					}
				}
				spc++
			}
			spc = b.firstSignificantCode(code, spc, false)
			op = code[spc].op
		}

		switch op {
		case dfaOpBra, dfaOpBraPos, dfaOpSBra, dfaOpSBraPos:
			if !b.isStartLine(code, spc, bracketMap, atomCount, inAssert, dotStarAnchor) {
				return false
			}
		case dfaOpCBra, dfaOpCBraPos, dfaOpSCBra, dfaOpSCBraPos:
			n := code[spc].ch
			bit := uint32(1)
			if n < 32 {
				bit = 1 << n
			}
			if !b.isStartLine(code, spc, bracketMap|bit, atomCount, inAssert, dotStarAnchor) {
				return false
			}
		case dfaOpAssert, dfaOpAssertNA:
			if !b.isStartLine(code, spc, bracketMap, atomCount, true, dotStarAnchor) {
				return false
			}
		case dfaOpOnce:
			if !b.isStartLine(code, spc, bracketMap, atomCount+1, inAssert, dotStarAnchor) {
				return false
			}
		case dfaOpTypeStar, dfaOpTypeMinStar, dfaOpTypePosStar:
			if code[spc].subOp != dfaOpAny || (bracketMap&b.c.backrefMap) != 0 ||
				atomCount > 0 || b.c.hasPruneOrSkip || inAssert || !dotStarAnchor {
				return false
			}
		default:
			if op != dfaOpCirc && op != dfaOpCircM {
				return false
			}
		}
		pc += int(code[pc].link)
		if code[pc].op != dfaOpAlt {
			break
		}
	}
	return true
}

func (b *dfaBuilder) findFirstAssertedCU(code []dfaInst, pc int, inAssert uint32) (uint32, uint32) {
	var c uint32
	cflags := uint32(dfaReqNone)
	utf := (b.c.effOpts & optUTF) != 0

	for {
		if b.err != nil {
			return 0, dfaReqNone
		}
		if err := b.c.chargeWork(1); err != nil {
			b.err = err
			return 0, dfaReqNone
		}
		spc := b.firstSignificantCode(code, pc+1, true)
		op := code[spc].op
		switch op {
		case dfaOpBra, dfaOpBraPos, dfaOpCBra, dfaOpSCBra, dfaOpCBraPos, dfaOpSCBraPos,
			dfaOpAssert, dfaOpAssertNA, dfaOpOnce, dfaOpScriptRun:
			add := uint32(0)
			if op == dfaOpAssert || op == dfaOpAssertNA {
				add = 1
			}
			d, dflags := b.findFirstAssertedCU(code, spc, inAssert+add)
			if dflags >= dfaReqNone {
				return 0, dfaReqNone
			}
			if cflags >= dfaReqNone {
				c = d
				cflags = dflags
			} else if c != d || cflags != dflags {
				return 0, dfaReqNone
			}
		case dfaOpExact, dfaOpChar, dfaOpPlus, dfaOpMinPlus, dfaOpPosPlus:
			if inAssert == 0 {
				return 0, dfaReqNone
			}
			ch := code[spc].ch
			if utf && ch >= 0x80 {
				var buf [4]byte
				encodeRuneUTF8(buf[:], rune(ch))
				ch = uint32(buf[0])
			}
			if cflags >= dfaReqNone {
				c = ch
				cflags = 0
			} else if c != ch {
				return 0, dfaReqNone
			}
		case dfaOpExacti, dfaOpChari, dfaOpPlusi, dfaOpMinPlusi, dfaOpPosPlusi:
			if inAssert == 0 {
				return 0, dfaReqNone
			}
			ch := code[spc].ch
			if ch >= 0x80 {
				return 0, dfaReqNone
			}
			if cflags >= dfaReqNone {
				c = ch
				cflags = dfaReqCaseOpt
			} else if c != ch {
				return 0, dfaReqNone
			} else {
				cflags |= dfaReqCaseOpt
			}
		default:
			return 0, dfaReqNone
		}
		pc += int(code[pc].link)
		if code[pc].op != dfaOpAlt {
			break
		}
	}
	return c, cflags
}

func (b *dfaBuilder) studyDFA(prog *dfaProgram, minMinLen int) {
	utf := (b.c.effOpts & optUTF) != 0
	ucpMode := (b.c.effOpts & optUCP) != 0
	if !prog.hasFirstCU && !prog.isStartLine {
		var bits [32]byte
		if b.setDFAStartBits(prog.code, 0, &bits, utf) == dfaSSBDone {
			if minMinLen == 0 {
				minMinLen = 1
			}
			promote := true
			a := -1
			pairB := -1
			for byteIdx := 0; byteIdx < 32; byteIdx++ {
				x := bits[byteIdx]
				if x == 0 {
					continue
				}
				if (x & (x - 1)) != 0 {
					promote = false
					break
				}
				c := byteIdx * 8
				for tmp := x; tmp > 1; tmp >>= 1 {
					c++
				}
				if utf && c > 127 {
					promote = false
					break
				}
				if a < 0 {
					a = c
				} else if pairB < 0 {
					if (utf || ucpMode) && ucp.Lookup(rune(c)).Caseset != 0 {
						promote = false
						break
					}
					if trueCodeUnitPartner(byte(c), utf, ucpMode, b.c.tables) != byte(a) {
						promote = false
						break
					}
					pairB = c
				} else {
					promote = false
					break
				}
			}
			if promote && a >= 0 {
				p0 := byte(a)
				p1 := p0
				if pairB >= 0 {
					p1 = byte(pairB)
				}
				if prog.hasReqCU {
					r0 := prog.reqCU
					r1 := r0
					if prog.reqCU2 != r0 {
						r1 = trueCodeUnitPartner(r0, utf, ucpMode, b.c.tables)
					}
					if codeUnitsOverlap(p0, p1, r0, r1) {
						prog.hasReqCU = false
						prog.reqCU = 0
						prog.reqCU2 = 0
					}
				}
				prog.firstCU = p0
				prog.firstCU2 = p1
				prog.hasFirstCU = true
			} else if b.c.hasCallout || !isAllStartBitsSet(&bits, utf) {
				prog.hasStartBits = true
				prog.startBits = bits
				prog.startBitsCount, prog.startBitsBytes = summarizeStartBits(&bits)
			}
		}
	}
	if !prog.matchEmpty && !b.hadAccept && b.c.topBackref <= 128 {
		minLen := b.findDFAMinLength(prog.code, 0)
		if minLen >= 0 {
			if minLen > 65535 {
				minLen = 65535
			}
			prog.minLen = minLen
		}
	}
	if prog.hasStartBits && minMinLen == 0 {
		minMinLen = 1
	}
	if prog.minLen < minMinLen {
		prog.minLen = minMinLen
	}
}

const (
	dfaSSBFail = iota
	dfaSSBDone
	dfaSSBContinue
	dfaSSBTooDeep
)

func dfaSetBit(bits *[32]byte, n byte) {
	bits[n>>3] |= 1 << (n & 7)
}

// summarizeStartBits counts set bits in bits (clamped at 7 to denote >6) and
// returns up to the first 6 set byte values in ascending order for SIMD/SWAR
// start-byte prefiltering.
func summarizeStartBits(bits *[32]byte) (uint8, [6]byte) {
	var out [6]byte
	var count uint8
	for byteIdx := 0; byteIdx < 32; byteIdx++ {
		x := bits[byteIdx]
		for x != 0 {
			lsb := x & -x
			bit := 0
			for tmp := lsb; tmp > 1; tmp >>= 1 {
				bit++
			}
			if count < 6 {
				out[count] = byte(byteIdx*8 + bit)
			}
			count++
			if count > 6 {
				return 7, out
			}
			x &^= lsb
		}
	}
	return count, out
}

func mergeClassMapStartBits(startBits, classMap *[32]byte, utf bool) {
	if !utf {
		for i := 0; i < 32; i++ {
			startBits[i] |= classMap[i]
		}
		return
	}
	for i := 0; i < 16; i++ {
		startBits[i] |= classMap[i]
	}
	for i := 16; i < 24; i++ {
		if classMap[i] != 0 {
			dfaSetBit(startBits, 0xC2)
			break
		}
	}
	for i := 24; i < 32; i++ {
		if classMap[i] != 0 {
			dfaSetBit(startBits, 0xC3)
			break
		}
	}
}

func setHighUTF8StarterBits(startBits *[32]byte) {
	startBits[24] |= 0xF0 // 0xC4..0xC7
	for i := 25; i < 32; i++ {
		startBits[i] = 0xFF // 0xC8..0xFF
	}
}

func (b *dfaBuilder) setDFATypeBits(bits *[32]byte, c dfaOp, utf bool) {
	switch c {
	case dfaOpNotDigit, dfaOpNotWhitespace, dfaOpNotWordchar:
		limit := 32
		if utf {
			limit = 16
		}
		for i := 0; i < limit; i++ {
			bits[i] |= ^b.dfaCBitMask(c-dfaOpNotDigit, i)
		}
		if utf {
			for i := 24; i < 32; i++ {
				bits[i] = 0xFF
			}
		}
	case dfaOpDigit, dfaOpWhitespace, dfaOpWordchar:
		if !utf {
			for i := 0; i < 32; i++ {
				bits[i] |= b.dfaCBitMask(c-dfaOpNotDigit, i)
			}
			return
		}
		for i := 0; i < 16; i++ {
			bits[i] |= b.dfaCBitMask(c-dfaOpNotDigit, i)
		}
		for i := 16; i < 24; i++ {
			if b.dfaCBitMask(c-dfaOpNotDigit, i) != 0 {
				dfaSetBit(bits, 0xC2)
				break
			}
		}
		for i := 24; i < 32; i++ {
			if b.dfaCBitMask(c-dfaOpNotDigit, i) != 0 {
				dfaSetBit(bits, 0xC3)
				break
			}
		}
	case dfaOpAnyNL:
		dfaSetBit(bits, '\r')
		dfaSetBit(bits, '\n')
		if b.c.effBSR == BSRUnicode {
			dfaSetBit(bits, 0x0B)
			dfaSetBit(bits, 0x0C)
			if utf {
				dfaSetBit(bits, 0xC2)
				dfaSetBit(bits, 0xE2)
			} else {
				dfaSetBit(bits, 0x85)
			}
		}
	case dfaOpVSpace:
		dfaSetBit(bits, 0x0A)
		dfaSetBit(bits, 0x0B)
		dfaSetBit(bits, 0x0C)
		dfaSetBit(bits, 0x0D)
		if utf {
			dfaSetBit(bits, 0xC2)
			dfaSetBit(bits, 0xE2)
		} else {
			dfaSetBit(bits, 0x85)
		}
	case dfaOpHSpace:
		dfaSetBit(bits, 0x09)
		dfaSetBit(bits, 0x20)
		if utf {
			dfaSetBit(bits, 0xC2)
			dfaSetBit(bits, 0xE1)
			dfaSetBit(bits, 0xE2)
			dfaSetBit(bits, 0xE3)
		} else {
			dfaSetBit(bits, 0xA0)
		}
	}
}

func (b *dfaBuilder) dfaCBitMask(kind dfaOp, byteIdx int) byte {
	switch kind {
	case 0, 1:
		return b.c.tables.cbitsBitmap(cbitDigit)[byteIdx]
	case 2, 3:
		return b.c.tables.cbitsBitmap(cbitSpace)[byteIdx]
	default:
		return b.c.tables.cbitsBitmap(cbitWord)[byteIdx]
	}
}

func advanceOptionalCRRepeat(code []dfaInst, tcode int) (int, bool) {
	if tcode < len(code) {
		switch code[tcode].op {
		case dfaOpCRStar, dfaOpCRMinStar, dfaOpCRPosStar,
			dfaOpCRQuery, dfaOpCRMinQuery, dfaOpCRPosQuery:
			return tcode + 1, true
		case dfaOpCRRange, dfaOpCRMinRange, dfaOpCRPosRange:
			if code[tcode].min == 0 {
				return tcode + 1, true
			}
		}
	}
	return tcode, false
}

func isAllStartBitsSet(bits *[32]byte, utf bool) bool {
	if !utf {
		for i := 0; i < 32; i++ {
			if bits[i] != 0xFF {
				return false
			}
		}
		return true
	}
	for i := 0; i < 16; i++ {
		if bits[i] != 0xFF {
			return false
		}
	}
	if (bits[24] & 0xFC) != 0xFC {
		return false
	}
	for i := 25; i < 30; i++ {
		if bits[i] != 0xFF {
			return false
		}
	}
	return (bits[30] & 0x1F) == 0x1F
}

func canAssertionPeekStartBit(code []dfaInst, ncode int, hasCallout bool) bool {
	inst := code[ncode]
	switch inst.op {
	case dfaOpProp:
		if hasCallout {
			return inst.propType == ucp.PTClist
		}
		return true
	case dfaOpNotProp:
		return !hasCallout
	case dfaOpTypePlus, dfaOpTypeMinPlus, dfaOpTypePosPlus, dfaOpTypeExact:
		if hasCallout {
			return false
		}
		switch inst.subOp {
		case dfaOpProp, dfaOpNotProp, dfaOpHSpace, dfaOpAnyNL, dfaOpVSpace,
			dfaOpNotDigit, dfaOpDigit, dfaOpNotWhitespace, dfaOpWhitespace,
			dfaOpNotWordchar, dfaOpWordchar:
			return true
		default:
			return false
		}
	case dfaOpAnyNL, dfaOpChar, dfaOpChari, dfaOpExact, dfaOpExacti,
		dfaOpHSpace, dfaOpMinPlus, dfaOpMinPlusi, dfaOpPlus, dfaOpPlusi,
		dfaOpPosPlus, dfaOpPosPlusi, dfaOpVSpace,
		dfaOpDigit, dfaOpNotDigit, dfaOpWordchar, dfaOpNotWordchar,
		dfaOpWhitespace, dfaOpNotWhitespace:
		return true
	case dfaOpClass, dfaOpNClass, dfaOpXClass, dfaOpEClass:
		if hasCallout {
			return false
		}
		_, optional := advanceOptionalCRRepeat(code, ncode+1)
		return !optional
	default:
		return false
	}
}

func (b *dfaBuilder) setDFAStartBits(code []dfaInst, pc int, startBits *[32]byte, utf bool) int {
	depth := 0
	return b.setDFAStartBitsDepth(code, pc, startBits, utf, &depth)
}

func (b *dfaBuilder) setDFAStartBitsDepth(code []dfaInst, pc int, startBits *[32]byte, utf bool, depth *int) int {
	*depth++
	if *depth > 1000 {
		return dfaSSBTooDeep
	}
	if code[pc].op == dfaOpCond || code[pc].op == dfaOpSCond {
		return dfaSSBFail
	}
	yield := dfaSSBDone
	for {
		if b.err != nil {
			return dfaSSBFail
		}
		if err := b.c.chargeWork(1); err != nil {
			b.err = err
			return dfaSSBFail
		}
		tryNext := true
		tcode := pc + 1

		for tryNext && tcode < len(code) {
			var rc int
			inst := code[tcode]
			op := inst.op
			switch op {
			case dfaOpAssert, dfaOpAssertNA:
				ncode := tcode
				for {
					ncode += int(code[ncode].link)
					if code[ncode].op != dfaOpAlt {
						break
					}
				}
				ncode++
				for ncode < len(code) {
					switch code[ncode].op {
					case dfaOpAssert, dfaOpAssertNot, dfaOpAssertBack, dfaOpAssertBackNot,
						dfaOpAssertNA, dfaOpAssertBackNA, dfaOpAssertSCS:
						for {
							ncode += int(code[ncode].link)
							if code[ncode].op != dfaOpAlt {
								break
							}
						}
						ncode++
						continue
					case dfaOpWordBoundary, dfaOpNotWordBoundary,
						dfaOpUCPWordBoundary, dfaOpNotUCPWordBoundary,
						dfaOpCallout, dfaOpCalloutStr:
						ncode++
						continue
					}
					break
				}
				if ncode < len(code) && canAssertionPeekStartBit(code, ncode, b.c.hasCallout) {
					tcode = ncode
					continue
				}
				fallthrough

			case dfaOpBra, dfaOpSBra, dfaOpCBra, dfaOpSCBra,
				dfaOpBraPos, dfaOpSBraPos, dfaOpCBraPos, dfaOpSCBraPos,
				dfaOpOnce, dfaOpScriptRun:
				rc = b.setDFAStartBitsDepth(code, tcode, startBits, utf, depth)
				if rc == dfaSSBDone {
					tryNext = false
				} else if rc == dfaSSBContinue {
					for {
						tcode += int(code[tcode].link)
						if code[tcode].op != dfaOpAlt {
							break
						}
					}
					tcode++
				} else {
					return rc
				}

			case dfaOpAlt:
				yield = dfaSSBContinue
				tryNext = false

			case dfaOpKet, dfaOpKetRMax, dfaOpKetRMin, dfaOpKetRPos:
				return dfaSSBContinue

			case dfaOpBraZero, dfaOpBraMinZero, dfaOpBraPosZero:
				tcode++
				rc = b.setDFAStartBitsDepth(code, tcode, startBits, utf, depth)
				if rc == dfaSSBTooDeep || rc == dfaSSBFail {
					return rc
				}
				for {
					tcode += int(code[tcode].link)
					if code[tcode].op != dfaOpAlt {
						break
					}
				}
				tcode++

			case dfaOpSkipZero:
				tcode++
				for {
					tcode += int(code[tcode].link)
					if code[tcode].op != dfaOpAlt {
						break
					}
				}
				tcode++

			case dfaOpCirc, dfaOpNotWordBoundary, dfaOpWordBoundary,
				dfaOpNotUCPWordBoundary, dfaOpUCPWordBoundary,
				dfaOpCallout, dfaOpCalloutStr:
				tcode++

			case dfaOpAssertNot, dfaOpAssertBack, dfaOpAssertBackNot, dfaOpAssertBackNA, dfaOpAssertSCS:
				for {
					tcode += int(code[tcode].link)
					if code[tcode].op != dfaOpAlt {
						break
					}
				}
				tcode++

			case dfaOpStar, dfaOpMinStar, dfaOpPosStar, dfaOpQuery, dfaOpMinQuery, dfaOpPosQuery,
				dfaOpUpto, dfaOpMinUpto, dfaOpPosUpto:
				tryNext = true
				tcode++
				b.setDFACharBit(startBits, inst.ch, false, utf)

			case dfaOpStari, dfaOpMinStari, dfaOpPosStari, dfaOpQueryi, dfaOpMinQueryi, dfaOpPosQueryi,
				dfaOpUptoi, dfaOpMinUptoi, dfaOpPosUptoi:
				tryNext = true
				tcode++
				b.setDFACharBit(startBits, inst.ch, true, utf)

			case dfaOpChar, dfaOpPlus, dfaOpMinPlus, dfaOpPosPlus, dfaOpExact:
				tryNext = false
				b.setDFACharBit(startBits, inst.ch, false, utf)

			case dfaOpChari, dfaOpPlusi, dfaOpMinPlusi, dfaOpPosPlusi, dfaOpExacti:
				tryNext = false
				b.setDFACharBit(startBits, inst.ch, true, utf)

			case dfaOpTypeStar, dfaOpTypeMinStar, dfaOpTypePosStar,
				dfaOpTypeQuery, dfaOpTypeMinQuery, dfaOpTypePosQuery,
				dfaOpTypeUpto, dfaOpTypeMinUpto, dfaOpTypePosUpto:
				switch inst.subOp {
				case dfaOpHSpace, dfaOpAnyNL, dfaOpVSpace,
					dfaOpNotDigit, dfaOpDigit, dfaOpNotWhitespace, dfaOpWhitespace,
					dfaOpNotWordchar, dfaOpWordchar:
					b.setDFATypeBits(startBits, inst.subOp, utf)
				case dfaOpProp:
					if b.c.hasCallout || !b.setDFAPropBits(startBits, inst.propType, inst.propData, false, utf) {
						return dfaSSBFail
					}
				case dfaOpNotProp:
					if b.c.hasCallout || !b.setDFAPropBits(startBits, inst.propType, inst.propData, true, utf) {
						return dfaSSBFail
					}
				default:
					return dfaSSBFail
				}
				tcode++

			case dfaOpTypePlus, dfaOpTypeMinPlus, dfaOpTypePosPlus, dfaOpTypeExact:
				tryNext = false
				switch inst.subOp {
				case dfaOpHSpace, dfaOpAnyNL, dfaOpVSpace,
					dfaOpNotDigit, dfaOpDigit, dfaOpNotWhitespace, dfaOpWhitespace,
					dfaOpNotWordchar, dfaOpWordchar:
					b.setDFATypeBits(startBits, inst.subOp, utf)
				case dfaOpProp:
					if !b.setDFAPropBits(startBits, inst.propType, inst.propData, false, utf) {
						return dfaSSBFail
					}
				case dfaOpNotProp:
					if b.c.hasCallout || !b.setDFAPropBits(startBits, inst.propType, inst.propData, true, utf) {
						return dfaSSBFail
					}
				default:
					return dfaSSBFail
				}

			case dfaOpProp:
				tryNext = false
				if !b.setDFAPropBits(startBits, inst.propType, inst.propData, false, utf) {
					return dfaSSBFail
				}

			case dfaOpNotProp:
				if b.c.hasCallout {
					return dfaSSBFail
				}
				tryNext = false
				if !b.setDFAPropBits(startBits, inst.propType, inst.propData, true, utf) {
					return dfaSSBFail
				}

			case dfaOpNotDigit, dfaOpDigit, dfaOpNotWhitespace, dfaOpWhitespace,
				dfaOpNotWordchar, dfaOpWordchar, dfaOpAnyNL,
				dfaOpHSpace, dfaOpVSpace:
				tryNext = false
				b.setDFATypeBits(startBits, op, utf)

			case dfaOpNClass:
				if utf {
					setHighUTF8StarterBits(startBits)
				}
				fallthrough
			case dfaOpClass:
				mergeClassMapStartBits(startBits, &b.c.classes[inst.ch], utf)
				tcode, tryNext = advanceOptionalCRRepeat(code, tcode+1)

			case dfaOpXClass, dfaOpEClass:
				xc := &b.c.xclasses[inst.ch]
				if b.c.hasCallout {
					if op == dfaOpEClass || len(xc.rpn) != 1 || xc.rpn[0].kind != eclassOpLeaf {
						return dfaSSBFail
					}
					leaf := &xc.leaves[xc.rpn[0].leafIdx]
					if len(leaf.props) > 0 {
						return dfaSSBFail
					}
					if leaf.negated {
						allFF := true
						for _, v := range xc.bitset {
							if v != 0xFF {
								allFF = false
								break
							}
						}
						if allFF {
							return dfaSSBFail
						}
					}
					if utf {
						if leaf.negated {
							setHighUTF8StarterBits(startBits)
						} else {
							orUTF8RangeLeadBits(startBits, leaf.ranges, 0x80)
						}
					}
					mergeClassMapStartBits(startBits, &xc.bitset, utf)
					tcode, tryNext = advanceOptionalCRRepeat(code, tcode+1)
					break
				}
				if !setDFAXClassBits(startBits, xc, utf) {
					return dfaSSBFail
				}
				tcode, tryNext = advanceOptionalCRRepeat(code, tcode+1)

			default:
				return dfaSSBFail
			}
		}

		pc += int(code[pc].link)
		if code[pc].op != dfaOpAlt {
			break
		}
	}
	return yield
}

func (b *dfaBuilder) setDFACharBit(startBits *[32]byte, ch uint32, caseless, utf bool) {
	if utf && ch >= 0x80 {
		var buf [4]byte
		encodeRuneUTF8(buf[:], rune(ch))
		dfaSetBit(startBits, buf[0])
		if caseless {
			oc := ucp.OtherCase(rune(ch))
			if oc != rune(ch) {
				encodeRuneUTF8(buf[:], oc)
				dfaSetBit(startBits, buf[0])
			}
		}
		return
	}
	c := byte(ch)
	dfaSetBit(startBits, c)
	if caseless {
		dfaSetBit(startBits, trueCodeUnitPartner(c, utf, (b.c.effOpts&optUCP) != 0, b.c.tables))
	}
}

func (b *dfaBuilder) setDFAPropBits(startBits *[32]byte, pType, pData uint16, negated, utf bool) bool {
	if b.c.hasCallout {
		if !negated && pType == ucp.PTClist {
			var buf [4]byte
			for _, ch := range ucp.CaselessSet(uint32(pData)) {
				if utf && ch >= 0x80 {
					encodeRuneUTF8(buf[:], rune(ch))
					dfaSetBit(startBits, buf[0])
				} else if ch < 256 {
					dfaSetBit(startBits, byte(ch))
				}
			}
			return true
		}
		return false
	}
	return ucp.OrPropertyStarterBitmap(startBits, pType, pData, negated, utf)
}

func orUTF8RangeLeadBits(dst *[32]byte, ranges []xclassRange, floor rune) {
	var sBuf, eBuf [4]byte
	for _, rng := range ranges {
		if rng.end < floor {
			continue
		}
		lo := max(rng.start, floor)
		encodeRuneUTF8(sBuf[:], lo)
		encodeRuneUTF8(eBuf[:], rng.end)
		for lead := sBuf[0]; lead <= eBuf[0]; lead++ {
			dfaSetBit(dst, lead)
			if lead == 0xFF {
				break
			}
		}
	}
}

func xclassLeafHighStarterBits(leaf *xclassSpec, dst *[32]byte) bool {
	if leaf.negated {
		if len(leaf.ranges) == 0 && len(leaf.props) == 1 {
			p := leaf.props[0]
			var tmp [32]byte
			if !ucp.OrPropertyStarterBitmap(&tmp, p.ptype, p.pdata, !p.negated, true) {
				return false
			}
			dst[24] |= tmp[24] & 0xF0
			for i := 25; i < 32; i++ {
				dst[i] |= tmp[i]
			}
			return true
		}
		setHighUTF8StarterBits(dst)
		return true
	}
	orUTF8RangeLeadBits(dst, leaf.ranges, 0x100)
	for _, p := range leaf.props {
		var tmp [32]byte
		if !ucp.OrPropertyStarterBitmap(&tmp, p.ptype, p.pdata, p.negated, true) {
			return false
		}
		dst[24] |= tmp[24] & 0xF0
		for i := 25; i < 32; i++ {
			dst[i] |= tmp[i]
		}
	}
	return true
}

func setDFAXClassBits(startBits *[32]byte, xc *xclassSpec, utf bool) bool {
	var localBits [32]byte
	if xc.negated {
		var inv [32]byte
		for i := range inv {
			inv[i] = ^xc.bitset[i]
		}
		mergeClassMapStartBits(&localBits, &inv, utf)
	} else {
		mergeClassMapStartBits(&localBits, &xc.bitset, utf)
	}
	if utf {
		if len(xc.rpn) == 0 {
			if !xclassLeafHighStarterBits(xc, &localBits) {
				return false
			}
		} else {
			var stackBuf [64][8]byte
			stack := stackBuf[:0]
			fallbackHigh := xc.negated
			for _, op := range xc.rpn {
				if fallbackHigh {
					break
				}
				switch op.kind {
				case eclassOpLeaf:
					if len(stack) >= len(stackBuf) {
						fallbackHigh = true
						break
					}
					var leafBits [32]byte
					if !xclassLeafHighStarterBits(&xc.leaves[op.leafIdx], &leafBits) {
						return false
					}
					var hi [8]byte
					copy(hi[:], leafBits[24:32])
					stack = append(stack, hi)
				case eclassOpOr:
					if len(stack) < 2 {
						fallbackHigh = true
						break
					}
					rhs := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					for i := 0; i < 8; i++ {
						stack[len(stack)-1][i] |= rhs[i]
					}
				case eclassOpAnd:
					if len(stack) < 2 {
						fallbackHigh = true
						break
					}
					rhs := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					for i := 0; i < 8; i++ {
						stack[len(stack)-1][i] &= rhs[i]
					}
				default:
					// eclassOpNot / eclassOpXor over coarse lead-byte buckets: use
					// conservative high-UTF8 upper bound while keeping exact 0..255 bits.
					fallbackHigh = true
				}
			}
			if fallbackHigh || len(stack) != 1 {
				setHighUTF8StarterBits(&localBits)
			} else {
				top := stack[0]
				localBits[24] |= top[0] & 0xF0
				for i := 1; i < 8; i++ {
					localBits[24+i] |= top[i]
				}
			}
		}
	}
	for i := 0; i < 32; i++ {
		startBits[i] |= localBits[i]
	}
	return true
}

func (b *dfaBuilder) findDFAMinLength(code []dfaInst, startPC int) int {
	utf := (b.c.effOpts & optUTF) != 0
	findBracket := func(from int, group uint32) int {
		for i := from; i < len(code); i++ {
			if (code[i].op == dfaOpCBra || code[i].op == dfaOpSCBra || code[i].op == dfaOpCBraPos || code[i].op == dfaOpSCBraPos) &&
				code[i].ch == group {
				return i
			}
		}
		return -1
	}
	closingKet := func(pc int) int {
		ce := pc
		for {
			ce += int(code[ce].link)
			if code[ce].op != dfaOpAlt {
				return ce
			}
		}
	}
	const maxCacheBackref = 128
	var backrefCache [maxCacheBackref]int
	backrefHigh := 0
	dupcapused := b.c.hasDupNumbers
	var recBuf [16]int
	recStack := recBuf[:0]
	count := 0

	var scan func(pc int) int
	scan = func(pc int) int {
		if code[pc].op >= dfaOpSBra && code[pc].op <= dfaOpSCond {
			return 0
		}
		prevCount := count
		count = prevCount + 1
		if prevCount > 1000 {
			return -1
		}
		branchLength := 0
		minLength := -1
		prevCapRecno := -1
		prevCapD := 0
		prevRecurseRecno := -1
		prevRecurseD := 0
		skipWrapperKet := false
		hadRecurse := false
		nextBranch := pc + int(code[pc].link)
		cc := pc + 1

		scanGroupRef := func(grp uint32, refPC int) (int, bool) {
			recno := int(grp)
			if recno > 0 && recno <= backrefHigh && recno <= maxCacheBackref && backrefCache[recno-1] >= 0 {
				return backrefCache[recno-1], true
			}
			cs := findBracket(0, grp)
			if cs < 0 {
				return -2, false
			}
			ce := closingKet(cs)
			dd := 0
			if !dupcapused || findBracket(ce+1, grp) < 0 {
				if refPC > cs && refPC < ce {
					hadRecurse = true
				} else if slices.Contains(recStack, cs) {
					hadRecurse = true
				} else {
					recStack = append(recStack, cs)
					dd = scan(cs)
					recStack = recStack[:len(recStack)-1]
					if dd < 0 {
						return dd, false
					}
				}
			}
			if recno > 0 && recno <= maxCacheBackref {
				idx := recno - 1
				backrefCache[idx] = dd
				for i := backrefHigh; i < idx; i++ {
					backrefCache[i] = -1
				}
				if recno > backrefHigh {
					backrefHigh = recno
				}
			}
			return dd, true
		}

		for {
			if b.err != nil {
				return -1
			}
			if err := b.c.chargeWork(1); err != nil {
				b.err = err
				return -1
			}
			if branchLength >= 65535 {
				branchLength = 65535
				cc = nextBranch
			}
			inst := code[cc]
			op := inst.op
			switch op {
			case dfaOpCond, dfaOpSCond:
				cs := cc + int(code[cc].link)
				if code[cs].op != dfaOpAlt {
					cc = cs + 1
					continue
				}
				d := scan(cc)
				if d < 0 {
					return d
				}
				branchLength += d
				cc = closingKet(cc) + 1

			case dfaOpBra:
				if cc+2 < len(code) && code[cc+1].op == dfaOpRecurse && code[cc+2].op == dfaOpKet {
					skipWrapperKet = true
					cc++
					continue
				}
				fallthrough

			case dfaOpSBra, dfaOpOnce, dfaOpScriptRun, dfaOpBraPos, dfaOpSBraPos:
				d := scan(cc)
				if d < 0 {
					return d
				}
				branchLength += d
				cc = closingKet(cc) + 1

			case dfaOpCBra, dfaOpSCBra, dfaOpCBraPos, dfaOpSCBraPos:
				recno := int(inst.ch)
				if dupcapused || recno != prevCapRecno {
					prevCapRecno = recno
					prevCapD = scan(cc)
					if prevCapD < 0 {
						return prevCapD
					}
				}
				branchLength += prevCapD
				cc = closingKet(cc) + 1

			case dfaOpAccept, dfaOpAssertAccept:
				return -1

			case dfaOpAlt, dfaOpKet, dfaOpKetRMax, dfaOpKetRMin, dfaOpKetRPos, dfaOpEnd:
				if minLength < 0 || (!hadRecurse && branchLength < minLength) {
					minLength = branchLength
				}
				if op != dfaOpAlt || minLength == 0 {
					return minLength
				}
				nextBranch = cc + int(code[cc].link)
				cc++
				branchLength = 0
				hadRecurse = false

			case dfaOpBraZero, dfaOpBraMinZero, dfaOpBraPosZero, dfaOpSkipZero,
				dfaOpAssert, dfaOpAssertNot, dfaOpAssertBack, dfaOpAssertBackNot,
				dfaOpAssertNA, dfaOpAssertBackNA, dfaOpAssertSCS:
				if op == dfaOpBraZero || op == dfaOpBraMinZero || op == dfaOpBraPosZero || op == dfaOpSkipZero {
					cc++
				}
				cc = closingKet(cc) + 1

			case dfaOpChar, dfaOpChari, dfaOpNot, dfaOpNoti,
				dfaOpPlus, dfaOpPlusi, dfaOpMinPlus, dfaOpMinPlusi, dfaOpPosPlus, dfaOpPosPlusi,
				dfaOpNotPlus, dfaOpNotPlusi, dfaOpNotMinPlus, dfaOpNotMinPlusi, dfaOpNotPosPlus, dfaOpNotPosPlusi:
				branchLength++
				cc++

			case dfaOpExact, dfaOpExacti, dfaOpNotExact, dfaOpNotExacti, dfaOpTypeExact:
				branchLength += int(inst.max)
				cc++

			case dfaOpAnyByte:
				if utf {
					return -1
				}
				branchLength++
				cc++

			case dfaOpProp, dfaOpNotProp, dfaOpTypePlus, dfaOpTypeMinPlus, dfaOpTypePosPlus,
				dfaOpAny, dfaOpAllAny, dfaOpAnyNL, dfaOpNotDigit, dfaOpDigit,
				dfaOpNotWhitespace, dfaOpWhitespace, dfaOpNotWordchar, dfaOpWordchar,
				dfaOpNotHSpace, dfaOpHSpace, dfaOpNotVSpace, dfaOpVSpace, dfaOpExtUni:
				branchLength++
				cc++

			case dfaOpClass, dfaOpNClass, dfaOpXClass, dfaOpEClass:
				cc++
				if cc < len(code) {
					switch code[cc].op {
					case dfaOpCRPlus, dfaOpCRMinPlus, dfaOpCRPosPlus:
						branchLength++
						cc++
					case dfaOpCRRange, dfaOpCRMinRange, dfaOpCRPosRange:
						branchLength += int(code[cc].min)
						cc++
					case dfaOpCRStar, dfaOpCRMinStar, dfaOpCRPosStar,
						dfaOpCRQuery, dfaOpCRMinQuery, dfaOpCRPosQuery:
						cc++
					default:
						branchLength++
					}
				} else {
					branchLength++
				}

			case dfaOpDNRef, dfaOpDNRefi, dfaOpRef, dfaOpRefi:
				d := 0
				if op == dfaOpDNRef || op == dfaOpDNRefi {
					if !dupcapused && (b.c.effOpts&optMatchUnsetBackref) == 0 && int(inst.ch) < len(b.c.groupNames) {
						groups := b.c.nameToGroups[b.c.groupNames[inst.ch]]
						best := -1
						for _, grp := range groups {
							dd, ok := scanGroupRef(grp, cc)
							if !ok {
								return dd
							}
							if best < 0 || dd < best {
								best = dd
							}
							if best <= 0 {
								break
							}
						}
						if best > 0 {
							d = best
						}
					}
				} else {
					recno := int(inst.ch)
					if recno > 0 && recno <= backrefHigh && recno <= maxCacheBackref && backrefCache[recno-1] >= 0 {
						d = backrefCache[recno-1]
					} else if (b.c.effOpts & optMatchUnsetBackref) == 0 {
						dd, ok := scanGroupRef(inst.ch, cc)
						if !ok {
							return dd
						}
						d = dd
					} else if recno > 0 && recno <= maxCacheBackref {
						idx := recno - 1
						backrefCache[idx] = 0
						for i := backrefHigh; i < idx; i++ {
							backrefCache[i] = -1
						}
						if recno > backrefHigh {
							backrefHigh = recno
						}
					}
				}
				cc++
				qmin := 1
				if cc < len(code) {
					switch code[cc].op {
					case dfaOpCRStar, dfaOpCRMinStar, dfaOpCRPosStar,
						dfaOpCRQuery, dfaOpCRMinQuery, dfaOpCRPosQuery:
						qmin = 0
						cc++
					case dfaOpCRPlus, dfaOpCRMinPlus, dfaOpCRPosPlus:
						qmin = 1
						cc++
					case dfaOpCRRange, dfaOpCRMinRange, dfaOpCRPosRange:
						qmin = int(code[cc].min)
						cc++
					}
				}
				if d > 0 && qmin > 0 {
					prod := mulUint64Sat(uint64(d), uint64(qmin))
					if addUint64Sat(uint64(branchLength), prod) >= 65535 {
						branchLength = 65535
					} else {
						branchLength += int(prod)
					}
				}

			case dfaOpRecurse:
				cs := int(inst.link)
				recno := int(code[cs].ch)
				if cs > 0 && recno == prevRecurseRecno {
					branchLength += prevRecurseD
				} else {
					ce := closingKet(cs)
					if cc > cs && cc < ce {
						hadRecurse = true
					} else if slices.Contains(recStack, cs) {
						hadRecurse = true
					} else {
						recStack = append(recStack, cs)
						prevRecurseD = scan(cs)
						recStack = recStack[:len(recStack)-1]
						if prevRecurseD < 0 {
							return prevRecurseD
						}
						prevRecurseRecno = recno
						branchLength += prevRecurseD
					}
				}
				if skipWrapperKet {
					cc += 2
					skipWrapperKet = false
				} else {
					cc++
				}

			default:
				cc++
			}
		}
	}
	return scan(startPC)
}
