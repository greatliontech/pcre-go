package pcre

import "github.com/greatliontech/pcre-go/internal/ucp"

// opCode identifies an instruction in the fixed-width 8-byte VM bytecode.
type opCode uint8

const (
	opNop opCode = iota
	opMatch
	opJump
	opSplit           // greedy/lazy 2-way branch: PC+1 vs int32(Arg); Flags&flagLazy swaps priority
	opByte            // match single byte byte(Arg); Flags&flagCaseless enables table caseless match
	opChar            // match single Unicode code point rune(Arg); Flags&flagCaseless, Aux=caselessMode
	opAnyByte         // \C: match any single byte
	opDot             // . or \N: match 1 char (Flags&flagDotAll allows newline)
	opBSR             // \R: match newline sequence per BSRMode
	opCharProp        // \d, \D, \s, \S, \w, \W, \h, \H, \v, \V (Aux=propKind, Flags&flagNegated)
	opUCPProp         // \p{...}, \P{...}, or UCP \d/\s/\w/caseless-clist (Aux=ptype, Arg=pdata, Flags&flagNegated)
	opClass           // [...] 8-bit character class bitset at classBitsets[Arg] (Flags&flagNegated for UTF >255)
	opXClass          // [...] extended Unicode character class at xclasses[Arg]
	opExtUni          // \X: match Unicode extended grapheme cluster
	opAnchor          // ^, $, \A, \z, \Z, \G, \b, \B (Aux=anchorKind, Flags=anchorFlags)
	opCaptureStart    // record groupStarts[Aux] = pos
	opCaptureEnd      // commit captures[Aux] = (groupStarts[Aux], pos)
	opLoopEnter       // initialize loop counter slot Aux to 0 and lastPos to -1
	opLoopStep        // increment loop counter slot Aux; check zero-length progress after min reps (Aux=slot, Arg=targetPC, Flags)
	opScriptRunEnter  // record script-run start offset in scriptRuns[Aux] = pos
	opScriptRunCheck  // verify ucp.CheckScriptRun(scriptRuns[Aux], pos)
	opAssert          // atomic positive lookahead/lookbehind [PC+1 .. Arg), Aux=slot
	opAssertNot       // negative lookahead/lookbehind [PC+1 .. Arg), Aux=slot
	opAssertEnterNA   // non-atomic positive lookahead/lookbehind entry, Aux=slot
	opAssertExitNA    // non-atomic positive lookahead/lookbehind exit, Aux=slot, Flags&1=isLookbehind
	opAssertEnterSCS  // scan-substring assertion entry, Aux=slot, Arg=scsSpecs index
	opAssertExitSCS   // scan-substring assertion exit, Aux=slot
	opLookbehindCheck // verify pos == scriptRuns[Aux] at end of lookbehind branch
	opReverse         // step back Arg characters from scriptRuns[Aux]
	opVReverse        // step back vreverseSpecs[Arg] characters from scriptRuns[Aux]
	opBackref         // match backreference backrefSpecs[Arg]
	opSetSOM          // \K: reset start-of-match offset to current pos
	opAtomicEnter     // save frame-stack depth in scriptRuns[Aux]
	opAtomicExit      // truncate frame stack to scriptRuns[Aux] and restore scriptRuns[Aux]
	opRecurse         // call subroutine/whole-pattern recursion for group Aux (0 = whole pattern), Arg=targetPC
	opCond            // branch to Arg (falsePC) if condition condSpecs[Aux] is false, else PC+1
	opCondAssert      // evaluate assertion [PC+1 .. condSpecs[Aux].assertEndPC); if false jump to Arg (falsePC), else jump to assertEndPC
	opMark            // record (*MARK:NAME) markSpecs[Arg] and push mark frame
	opFail            // (*FAIL): immediate backtrack
	opAccept          // (*ACCEPT): immediate success of current pattern/subroutine/assertion scope (Flags&flagAssertAccept)
	opCloseCap        // close capturing group Aux at current pos before opAccept
	opCommit          // (*COMMIT) or (*COMMIT:NAME): push commit frame (Arg=markIdx+1 if named, 0 if unnamed)
	opPrune           // (*PRUNE) or (*PRUNE:NAME): push prune frame (Arg=markIdx+1 if named, 0 if unnamed)
	opSkip            // (*SKIP) or (*SKIP:NAME): push skip frame (Arg=markIdx+1 if named, 0 if unnamed)
	opThen            // (*THEN) or (*THEN:NAME): push then frame (Aux=altSlot, Arg=markIdx+1 if named, 0 if unnamed)
	opAltEnter        // save enclosing Then-trap target in scriptRuns[Aux] and set current Then-trap target to Arg
	opCallout         // invoke callout handler with callouts[Arg]
	opLiteral         // match multi-byte literal literals[Arg : Arg+Aux]; Flags&flagCaseless for 8-bit/ASCII table caseless
	opRepeatByte      // fused repeater for opByte
	opRepeatChar      // fused repeater for opChar
	opRepeatDot       // fused repeater for opDot
	opRepeatProp      // fused repeater for opCharProp
	opRepeatUCPProp   // fused repeater for opUCPProp
	opRepeatClass     // fused repeater for opClass
	opRepeatXClass    // fused repeater for opXClass
	opRepeatExtUni    // fused repeater for opExtUni
)

// Additional instruction flags and sentinel operands for opAccept, opCondAssert,
// opAltEnter, and opRepeat*.
const (
	flagAssertAccept    uint8 = 1 << 0
	flagCondNegAssert   uint8 = 1 << 0
	flagRepeatASCIIOnly uint8 = 1 << 0

	unboundedRepeat uint32 = ^uint32(0)
	noAltPC         uint32 = ^uint32(0)
)

// Condition kinds for condSpec.
type condKind uint8

const (
	condKindNumber condKind = iota + 1
	condKindName
	condKindRAny
	condKindRNumber
	condKindRName
	condKindRNumberOrName
	condKindTrue
	condKindFalse
	condKindAssert
)

// condSpec holds parameters for a conditional group (opCond / opCondAssert).
type condSpec struct {
	groups      []uint32
	assertEndPC uint32
	slot        uint16
	kind        condKind
}

// scsSpec holds parameters for a scan-substring assertion (opAssertEnterSCS)
// or a subroutine capture-group argument list (opRecurse when inst.Arg > 0).
type scsSpec struct {
	groups []uint32
	exitPC uint32
}

// Instruction flags stored in inst.Flags.
const (
	flagCaseless      uint8 = 1 << 0
	flagNegated       uint8 = 1 << 1
	flagDotAll        uint8 = 1 << 2
	flagMultiline     uint8 = 1 << 3
	flagDollarEndOnly uint8 = 1 << 4
	flagAltCircumflex uint8 = 1 << 5
	flagLazy          uint8 = 1 << 6
	flagPossessive    uint8 = 1 << 7
)

// Caseless mode flags stored in inst.Aux for opChar and backrefSpec.caseless.
const (
	charCaselessRestrict uint16 = 1 << 0
	charTurkishCasing    uint16 = 1 << 1
)

// Built-in character property kinds for opCharProp / opRepeatProp.
const (
	propDigit uint16 = iota + 1
	propSpace
	propWord
	propHSpace
	propVSpace
)

// Anchor kinds for opAnchor.
const (
	anchorBOL uint16 = iota + 1
	anchorEOL
	anchorSOL
	anchorEOS
	anchorEODN
	anchorStartG
	anchorWordBound
	anchorNotWordBound
	anchorUCPWordBound
	anchorNotUCPWordBound
)

// xclassRange represents an inclusive Unicode code point range [start, end] in an xclassSpec.
type xclassRange struct {
	start rune
	end   rune
}

// xclassProp represents a Unicode property check inside an xclassSpec.
type xclassProp struct {
	ptype   uint16
	pdata   uint16
	negated bool
}

type eclassOpKind uint8

const (
	eclassOpLeaf eclassOpKind = iota + 1
	eclassOpAnd
	eclassOpOr
	eclassOpXor
	eclassOpNot
)

type eclassOp struct {
	kind    eclassOpKind
	leafIdx uint16
}

// xclassSpec holds a compiled extended character class ([...] with code points >= 256,
// Unicode properties, or boolean set operations).
type xclassSpec struct {
	bitset  [32]byte
	ranges  []xclassRange
	props   []xclassProp
	leaves  []xclassSpec
	rpn     []eclassOp
	negated bool
}

func (xc *xclassSpec) matchesLeafHigh(ch rune) bool {
	matched := false
	for _, r := range xc.ranges {
		if ch >= r.start && ch <= r.end {
			matched = true
			break
		}
	}
	if !matched {
		for _, p := range xc.props {
			if ucp.MatchProperty(ch, p.ptype, p.pdata) != p.negated {
				matched = true
				break
			}
		}
	}
	return matched != xc.negated
}

func (xc *xclassSpec) matches(ch rune) bool {
	if ch < 256 {
		b := byte(ch)
		inMap := (xc.bitset[b>>3] & (1 << (b & 7))) != 0
		return inMap != xc.negated
	}
	if len(xc.rpn) > 0 {
		var stackBuf [64]bool
		stack := stackBuf[:0]
		for _, op := range xc.rpn {
			switch op.kind {
			case eclassOpLeaf:
				stack = append(stack, xc.leaves[op.leafIdx].matchesLeafHigh(ch))
			case eclassOpNot:
				stack[len(stack)-1] = !stack[len(stack)-1]
			case eclassOpAnd:
				rhs := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				stack[len(stack)-1] = stack[len(stack)-1] && rhs
			case eclassOpOr:
				rhs := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				stack[len(stack)-1] = stack[len(stack)-1] || rhs
			case eclassOpXor:
				rhs := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				stack[len(stack)-1] = stack[len(stack)-1] != rhs
			}
		}
		if len(stack) == 0 {
			return xc.negated
		}
		return stack[0] != xc.negated
	}
	return xc.matchesLeafHigh(ch)
}

// repeatSpec holds parameters for fused single-atom repeaters
// (opRepeatByte, opRepeatChar, opRepeatDot, opRepeatProp, opRepeatUCPProp,
// opRepeatClass, opRepeatXClass, opRepeatExtUni). ASCII-only UTF-8 status is
// stored in inst.Flags (flagRepeatASCIIOnly).
type repeatSpec struct {
	min   uint32
	max   uint32 // unboundedRepeat = unbounded
	arg   uint32 // byte(ch) | rune(chRune) | classIdx | uint32(propVal)
	prop  uint16 // propKind | ptype
	flags uint8  // flagCaseless | flagNegated | flagDotAll
}

// loopSpec holds bounds for general group repeaters (opLoopEnter / opLoopStep).
type loopSpec struct {
	slot       uint16
	min        uint32
	max        uint32 // unboundedRepeat = unbounded
	bodyPC     uint32
	exitPC     uint32
	possKetMin uint32 // 0 = disabled; >0 = 1-based iteration at which OP_KETRPOS sets calloutBacktracked
	lazy       bool
	canEmpty   bool
	singleAtom bool
}

// vreverseSpec holds character-length bounds for a variable-length lookbehind branch (opVReverse).
type vreverseSpec struct {
	minChar uint32
	maxChar uint32
}

// backrefSpec holds target group number(s) and active caseless flags for a backreference (opBackref).
type backrefSpec struct {
	groups   []uint32
	caseless uint16 // charCaselessRestrict / charTurkishCasing bits when Flags&flagCaseless != 0
	flags    uint8  // flagCaseless
}

// calloutSpec holds compile-time metadata for a manual or automatic callout (opCallout).
type calloutSpec struct {
	str          []byte
	stringOffset int
	patternPos   int
	nextItemLen  int
	number       uint32
	hasString    bool
}

// inst is a fixed-width 8-byte bytecode instruction.
type inst struct {
	Op    opCode
	Flags uint8
	Aux   uint16
	Arg   uint32
}
