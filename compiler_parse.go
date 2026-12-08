package pcre

import (
	"bytes"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/greatliontech/pcre-go/internal/ucp"
)

// AST node types for Pass 2.
type astKind uint8

const (
	astEmpty astKind = iota
	astByte
	astChar
	astAnyByte
	astDot
	astBSR
	astProp
	astUCPProp
	astClass
	astXClass
	astExtUni
	astAnchor
	astConcat
	astAlt
	astGroup
	astRepeat
	astScriptRun
	astAtomic
	astLookaround
	astBackslashK
	astBackref
	astSubroutine
	astDefine
	astCond
	astVerb
	astCallout
)

type verbKind uint8

const (
	verbMark verbKind = iota + 1
	verbAccept
	verbFail
	verbCommit
	verbPrune
	verbSkip
	verbThen
)

type assertKind uint8

const (
	assertPositiveLookahead assertKind = iota + 1
	assertNegativeLookahead
	assertNonAtomicLookahead
	assertPositiveLookbehind
	assertNegativeLookbehind
	assertNonAtomicLookbehind
	assertScanSubstring
)

type scsCaptureItem struct {
	name   string
	offset int
	num    uint32
	isName bool
}

// repeatCopies holds position-specific child AST variants for a multi-copy
// group repeat when callouts are active and auto-possessification produces
// distinct inner quantifiers across mandatory, optional, and final copies.
type repeatCopies struct {
	earlyChild   *astNode
	preTailChild *astNode
	tailChild    *astNode
	mandChild    *astNode
	optChild     *astNode
	finalChild   *astNode
}

type astNode struct {
	kind       astKind
	assertKind assertKind
	condKind   condKind
	verb       verbKind
	ch         byte
	chRune     rune
	flags      uint8
	caseless   uint16
	prop       uint16
	propVal    uint16
	anchor     uint16
	classIdx   uint32
	groupNum   uint32
	min        uint32
	max        uint32 // unboundedRepeat = unbounded
	openOffset int
	nameOffset int
	markIdx    int32
	refName    string
	groups     []uint32
	scsItems   []scsCaptureItem
	// Nil bounds identify assertions skipped by native-compatible lookbehind
	// analysis. Their retained bodies execute without reversal or an endpoint
	// constraint, even when reached through a callable capture definition.
	branchMin          []uint32
	branchMax          []uint32
	condAssert         *astNode
	condCallout        *astNode
	calloutStr         []byte
	stringOffset       int
	patternPos         int
	nextItemLen        int
	calloutNum         uint32
	calloutIdxPlusOne  uint32
	hasCalloutStr      bool
	lazy               bool
	poss               bool
	hasSingleChar      bool
	singleCharNeg      bool
	singleCharCaseless bool
	singleCharRestrict bool
	singleCharTurkish  bool
	isEmptyClass       bool
	endCompat          bool
	hasEndNL           bool
	hasLit             bool
	singleChar         rune
	repCopies          *repeatCopies
	children           []*astNode
}

func (c *compilerState) parseSubroutineParenSpec(openPos int, bracount uint32, allocAST bool) (*astNode, int, error) {
	pat := c.pat
	p := openPos + 2 // after "(?"
	var groupNum uint32
	var refName string
	var errOff, pAfter int

	if pat[p] == 'R' {
		p++
		if p >= len(pat) || (pat[p] != ')' && pat[p] != '(') {
			return nil, 0, &CompileError{
				Code:    CompileErrParensQueryRMissingClosing,
				Offset:  p,
				Message: "missing ) after (?R",
			}
		}
		errOff = p
		pAfter = p
	} else if (pat[p] >= '0' && pat[p] <= '9') || pat[p] == '+' || pat[p] == '-' {
		if pat[p] == '+' {
			if p+1 >= len(pat) {
				return nil, 0, &CompileError{
					Code:    CompileErrMissingClosingParenthesis,
					Offset:  p + 1,
					Message: "missing terminating )",
				}
			}
			if pat[p+1] < '0' || pat[p+1] > '9' {
				return nil, 0, &CompileError{
					Code:    CompileErrBadRelativeReference,
					Offset:  escapeFailedForward(pat, p+1, (c.effOpts&optUTF) != 0),
					Message: "digit expected after (?+",
				}
			}
		}
		allowSign := int32(-1)
		if pat[p] == '+' || pat[p] == '-' {
			allowSign = int32(bracount)
		}
		s, nextP, _, numErr := c.readSubpatternNumber(p, allowSign, 65535, CompileErrSubpatternNumberTooBig)
		if numErr != nil {
			return nil, 0, numErr
		}
		groupNum = uint32(s)
		errOff = nextP
		pAfter = nextP
	} else {
		// (?&name) or (?P>name)
		delimPos := p
		if pat[p] == 'P' {
			delimPos = p + 1
		}
		name, nameOff, nextP, nameErr := c.readSubpatternName(delimPos, 0)
		if nameErr != nil {
			return nil, 0, nameErr
		}
		refName = name
		errOff = nameOff
		pAfter = nextP
	}

	var scsItems []scsCaptureItem
	if pAfter < len(pat) && pat[pAfter] == '(' {
		var err error
		scsItems, pAfter, err = c.parseScanSubstrCaptureList(pAfter, bracount, allocAST)
		if err != nil {
			return nil, 0, err
		}
	}
	if pAfter >= len(pat) || pat[pAfter] != ')' {
		return nil, 0, &CompileError{
			Code:    CompileErrMissingClosingParenthesis,
			Offset:  pAfter,
			Message: "missing terminating )",
		}
	}
	if !allocAST {
		return nil, pAfter + 1, nil
	}
	if err := c.chargeASTNodes(1); err != nil {
		return nil, 0, err
	}
	c.hasSubroutine = true
	return c.newASTNode(astNode{kind: astSubroutine, groupNum: groupNum, refName: refName, openOffset: errOff, scsItems: scsItems}), pAfter + 1, nil
}

func (c *compilerState) parseCondConditionSpec(openPos int, p int, bracount uint32, allocAST bool) (*astNode, int, error) {
	pat := c.pat
	if p >= len(pat) {
		return nil, 0, &CompileError{
			Code:    CompileErrMissingClosingParenthesis,
			Offset:  len(pat),
			Message: "missing terminating )",
		}
	}

	s, pAfter, hasNum, numErr := c.readSubpatternNumber(p, int32(bracount), 65535, CompileErrSubpatternNumberTooBig)
	if numErr != nil {
		return nil, 0, numErr
	}
	if hasNum {
		if s <= 0 {
			return nil, 0, &CompileError{
				Code:    CompileErrBadSubpatternReference,
				Offset:  pAfter,
				Message: "reference to non-existent subpattern",
			}
		}
		if pAfter >= len(pat) || pat[pAfter] != ')' {
			return nil, 0, &CompileError{
				Code:    CompileErrMissingConditionClosing,
				Offset:  pAfter,
				Message: "missing closing ) for condition",
			}
		}
		if !allocAST {
			return nil, pAfter + 1, nil
		}
		if err := c.chargeASTNodes(1); err != nil {
			return nil, 0, err
		}
		return c.newASTNode(astNode{
			kind:       astCond,
			condKind:   condKindNumber,
			groupNum:   uint32(s),
			openOffset: openPos,
			nameOffset: pAfter - 2,
		}), pAfter + 1, nil
	}

	if len(pat)-p >= 10 && string(pat[p:p+7]) == "VERSION" && pat[p+7] != ')' {
		utf := (c.effOpts & optUTF) != 0
		ptr := p + 7
		ge := false
		if pat[ptr] == '>' {
			ge = true
			ptr++
		}
		if ptr >= len(pat) || pat[ptr] != '=' {
			off := ptr
			if !ge {
				off = escapeFailedForward(pat, ptr, utf)
			}
			return nil, 0, &CompileError{
				Code:    CompileErrConditionSyntaxError,
				Offset:  off,
				Message: "syntax error in (?(VERSION...) condition",
			}
		}
		ptr++
		if ptr >= len(pat) || pat[ptr] < '0' || pat[ptr] > '9' {
			off := ptr
			if !ge {
				off = escapeFailedForward(pat, ptr, utf)
			}
			return nil, 0, &CompileError{
				Code:    CompileErrConditionSyntaxError,
				Offset:  off,
				Message: "syntax error in (?(VERSION...) condition",
			}
		}
		major, pAfterMaj, okMaj, majErr := c.readSubpatternNumber(ptr, -1, 1000, CompileErrConditionSyntaxError)
		if majErr != nil || !okMaj {
			return nil, 0, majErr
		}
		ptr = pAfterMaj
		minor := 0
		if ptr < len(pat) && pat[ptr] == '.' {
			ptr++
			if ptr >= len(pat) || pat[ptr] < '0' || pat[ptr] > '9' {
				off := ptr
				if ptr < len(pat) {
					off = escapeFailedForward(pat, ptr, utf)
				}
				return nil, 0, &CompileError{
					Code:    CompileErrConditionSyntaxError,
					Offset:  off,
					Message: "syntax error in (?(VERSION...) condition",
				}
			}
			minVal, pAfterMin, okMin, minErr := c.readSubpatternNumber(ptr, -1, 1000, CompileErrConditionSyntaxError)
			if minErr != nil || !okMin {
				return nil, 0, minErr
			}
			minor = minVal
			ptr = pAfterMin
		}
		if ptr >= len(pat) || pat[ptr] != ')' {
			off := ptr
			if ptr < len(pat) {
				off = escapeFailedForward(pat, ptr, utf)
			}
			return nil, 0, &CompileError{
				Code:    CompileErrConditionSyntaxError,
				Offset:  off,
				Message: "syntax error in (?(VERSION...) condition",
			}
		}
		if !allocAST {
			return nil, ptr + 1, nil
		}
		if err := c.chargeASTNodes(1); err != nil {
			return nil, 0, err
		}
		const pcre2Major = 10
		const pcre2Minor = 49
		var condTrue bool
		if ge {
			condTrue = pcre2Major > major || (pcre2Major == major && pcre2Minor >= minor)
		} else {
			condTrue = pcre2Major == major && pcre2Minor == minor
		}
		ck := condKindFalse
		if condTrue {
			ck = condKindTrue
		}
		return c.newASTNode(astNode{
			kind:       astCond,
			condKind:   ck,
			openOffset: openPos,
		}), ptr + 1, nil
	}

	wasRAmpersand := false
	var terminator byte
	delimPos := p
	if pat[p] == 'R' && len(pat)-p > 1 && pat[p+1] == '&' {
		terminator = ')'
		wasRAmpersand = true
		delimPos = p + 1
	} else if pat[p] == '<' {
		terminator = '>'
		delimPos = p
	} else if pat[p] == '\'' {
		terminator = '\''
		delimPos = p
	} else {
		terminator = ')'
		delimPos = p - 1
	}

	name, nameOff, nextPos, nameErr := c.readSubpatternName(delimPos, terminator)
	if nameErr != nil {
		return nil, 0, nameErr
	}

	var ck condKind
	if wasRAmpersand {
		ck = condKindRName
		nextPos--
	} else if terminator == ')' {
		nextPos--
		if name == "DEFINE" {
			if nextPos >= len(pat) || pat[nextPos] != ')' {
				return nil, 0, &CompileError{
					Code:    CompileErrMissingConditionClosing,
					Offset:  nextPos,
					Message: "missing closing ) for condition",
				}
			}
			if !allocAST {
				return nil, nextPos + 1, nil
			}
			if err := c.chargeASTNodes(1); err != nil {
				return nil, 0, err
			}
			return c.newASTNode(astNode{
				kind:       astDefine,
				openOffset: openPos,
				nameOffset: nameOff,
			}), nextPos + 1, nil
		}
		allDigits := true
		for i := 1; i < len(name); i++ {
			if name[i] < '0' || name[i] > '9' {
				allDigits = false
				break
			}
		}
		if name[0] == 'R' && allDigits {
			ck = condKindRNumberOrName
		} else {
			ck = condKindName
		}
	} else {
		ck = condKindName
	}

	if nextPos >= len(pat) || pat[nextPos] != ')' {
		return nil, 0, &CompileError{
			Code:    CompileErrMissingConditionClosing,
			Offset:  nextPos,
			Message: "missing closing ) for condition",
		}
	}
	if !allocAST {
		return nil, nextPos + 1, nil
	}
	if err := c.chargeASTNodes(1); err != nil {
		return nil, 0, err
	}
	return c.newASTNode(astNode{
		kind:       astCond,
		condKind:   ck,
		refName:    name,
		openOffset: openPos,
		nameOffset: nameOff,
	}), nextPos + 1, nil
}

func (c *compilerState) parseScanSubstrCaptureList(pos int, bracount uint32, allocSlice bool) ([]scsCaptureItem, int, error) {
	pat := c.pat
	ptr := pos
	if ptr >= len(pat) || pat[ptr] != '(' {
		return nil, ptr, &CompileError{
			Code:    CompileErrMissingOpeningParenthesis,
			Offset:  ptr,
			Message: "missing opening ( after (*scan_substring: or (*scs:",
		}
	}
	var items []scsCaptureItem
	for {
		if err := c.chargeWork(1); err != nil {
			return nil, ptr, err
		}
		ptr++
		nextOffset := ptr
		if ptr >= len(pat) {
			return nil, ptr, &CompileError{
				Code:    CompileErrExpectedCaptureGroup,
				Offset:  ptr,
				Message: "capture group number or name expected",
			}
		}
		s, pAfter, hasNum, numErr := c.readSubpatternNumber(ptr, int32(bracount), 65535, CompileErrSubpatternNumberTooBig)
		if numErr != nil {
			return nil, pAfter, numErr
		}
		if hasNum {
			if s <= 0 {
				return nil, pAfter, &CompileError{
					Code:    CompileErrBadSubpatternReference,
					Offset:  pAfter,
					Message: "reference to non-existent subpattern",
				}
			}
			if allocSlice {
				if err := c.chargeMemory(bytesPerSCSItem); err != nil {
					return nil, pAfter, err
				}
				items = append(items, scsCaptureItem{
					offset: nextOffset,
					num:    uint32(s),
					isName: false,
				})
			}
			ptr = pAfter
		} else {
			var terminator byte
			if pat[ptr] == '<' {
				terminator = '>'
			} else if pat[ptr] == '\'' {
				terminator = '\''
			} else {
				return nil, ptr, &CompileError{
					Code:    CompileErrExpectedCaptureGroup,
					Offset:  ptr,
					Message: "capture group number or name expected",
				}
			}
			name, nameOff, pAfterName, nameErr := c.readSubpatternName(ptr, terminator)
			if nameErr != nil {
				return nil, pAfterName, nameErr
			}
			if allocSlice {
				if err := c.chargeMemory(bytesPerSCSItem); err != nil {
					return nil, pAfterName, err
				}
				items = append(items, scsCaptureItem{
					name:   name,
					offset: nameOff,
					isName: true,
				})
			}
			ptr = pAfterName
		}
		if ptr >= len(pat) {
			return nil, ptr, &CompileError{
				Code:    CompileErrMissingClosingParenthesis,
				Offset:  ptr,
				Message: "missing terminating )",
			}
		}
		if pat[ptr] == ')' {
			ptr++
			break
		}
		if pat[ptr] != ',' {
			return nil, ptr, &CompileError{
				Code:    CompileErrMissingConditionClosing,
				Offset:  ptr,
				Message: "missing closing ) for condition",
			}
		}
	}
	return items, ptr, nil
}

func (c *compilerState) scanBacktrackVerbPass1(openPos int, bracount uint32, curOpts compileOption, curXOpts extraCompileOption) (verbKind, int, error) {
	verb, _, nextPos, err := c.parseBacktrackVerbSpec(openPos, bracount, curOpts, curXOpts, false)
	return verb, nextPos, err
}

func (c *compilerState) parseBacktrackVerbSpec(openPos int, bracount uint32, curOpts compileOption, curXOpts extraCompileOption, recordMark bool) (verbKind, *astNode, int, error) {
	pat := c.pat
	ptr := openPos + 2 // after "(*"
	verbName := ""
	if pat[ptr] != ':' {
		var nameErr *CompileError
		verbName, _, ptr, nameErr = c.readSubpatternName(openPos+1, 0)
		if nameErr != nil {
			return 0, nil, 0, nameErr
		}
		if verbName == "" || ptr >= len(pat) || (pat[ptr] != ':' && pat[ptr] != ')') {
			return 0, nil, 0, &CompileError{
				Code:    CompileErrVerbUnknownOrMalformed,
				Offset:  ptr,
				Message: "(*VERB) not recognized or malformed",
			}
		}
	}

	var verb verbKind
	switch verbName {
	case "", "MARK":
		verb = verbMark
	case "ACCEPT":
		verb = verbAccept
	case "F", "FAIL":
		verb = verbFail
	case "COMMIT":
		verb = verbCommit
	case "PRUNE":
		verb = verbPrune
	case "SKIP":
		verb = verbSkip
	case "THEN":
		verb = verbThen
	default:
		return 0, nil, 0, &CompileError{
			Code:    CompileErrVerbUnknownOrMalformed,
			Offset:  ptr,
			Message: "(*VERB) not recognized or malformed",
		}
	}

	if pat[ptr] == ':' && ptr+1 < len(pat) && pat[ptr+1] == ')' {
		ptr++
	}
	if pat[ptr] != ':' {
		if verb == verbMark {
			return 0, nil, 0, &CompileError{
				Code:    CompileErrMarkMissingArgument,
				Offset:  ptr,
				Message: "(*MARK) must have an argument",
			}
		}
		ptr++ // skip ')'
		if !recordMark {
			return verb, nil, ptr, nil
		}
		if verb == verbCommit {
			c.hasMark = true
		}
		if verb == verbThen {
			c.hasThen = true
		}
		if verb == verbAccept {
			c.hasAccept = true
		}
		if verb == verbPrune || verb == verbSkip {
			c.hasPruneOrSkip = true
		}
		if err := c.chargeASTNodes(1); err != nil {
			return 0, nil, 0, err
		}
		return verb, c.newASTNode(astNode{kind: astVerb, verb: verb, markIdx: -1}), ptr, nil
	}

	ptr++ // skip ':'
	argStart := ptr
	utf := (c.effOpts & optUTF) != 0
	altVerbNames := (curOpts & optAltVerbNames) != 0
	ext := (curOpts & (optExtended | optExtendedMore)) != 0
	inVerbQuote := false
	var argBytes []byte
	appendArg := func(bs ...byte) error {
		if !recordMark {
			return nil
		}
		if err := c.chargeMemory(uint64(len(bs))); err != nil {
			return err
		}
		argBytes = append(argBytes, bs...)
		return nil
	}

	for ptr < len(pat) {
		if err := c.chargeWork(1); err != nil {
			return 0, nil, 0, err
		}
		ch := pat[ptr]
		if !inVerbQuote && ch == ')' {
			break
		}
		if inVerbQuote {
			if ch == '\\' && ptr+1 < len(pat) && pat[ptr+1] == 'E' {
				inVerbQuote = false
				ptr += 2
				continue
			}
			if utf && ch >= 0x80 {
				_, sz := utf8.DecodeRune(pat[ptr:])
				if err := appendArg(pat[ptr : ptr+sz]...); err != nil {
					return 0, nil, 0, err
				}
				ptr += sz
			} else {
				if err := appendArg(ch); err != nil {
					return 0, nil, 0, err
				}
				ptr++
			}
			continue
		}

		if altVerbNames {
			if ext {
				if n := c.matchExtendedSpace(ptr, utf); n > 0 {
					ptr += n
					continue
				}
				if ch == '#' {
					nextPtr, err := c.skipLineComment(ptr+1, utf)
					if err != nil {
						return 0, nil, 0, err
					}
					ptr = nextPtr
					continue
				}
			}
			if ch == '\\' {
				ptr++
				if ptr < len(pat) && pat[ptr] == 'Q' {
					inVerbQuote = true
					ptr++
					continue
				}
				if ptr < len(pat) && pat[ptr] == 'E' {
					ptr++
					continue
				}
				cp, isUB, nextPtr, escErr := c.parseEscapeInVerbName(ptr, bracount, curOpts, curXOpts)
				if escErr != nil {
					return 0, nil, 0, escErr
				}
				ptr = nextPtr
				if recordMark {
					if isUB {
						if err := appendArg('u', '{'); err != nil {
							return 0, nil, 0, err
						}
					} else if utf {
						var buf [utf8.UTFMax]byte
						sz := encodeRuneUTF8(buf[:], rune(cp))
						if err := appendArg(buf[:sz]...); err != nil {
							return 0, nil, 0, err
						}
					} else {
						if err := appendArg(byte(cp)); err != nil {
							return 0, nil, 0, err
						}
					}
				}
				continue
			}
		}

		if utf && ch >= 0x80 {
			_, sz := utf8.DecodeRune(pat[ptr:])
			if err := appendArg(pat[ptr : ptr+sz]...); err != nil {
				return 0, nil, 0, err
			}
			ptr += sz
		} else {
			if err := appendArg(ch); err != nil {
				return 0, nil, 0, err
			}
			ptr++
		}
	}

	if ptr >= len(pat) {
		return 0, nil, 0, &CompileError{
			Code:    CompileErrVerbUnknownOrMalformed,
			Offset:  ptr,
			Message: "(*VERB) not recognized or malformed",
		}
	}
	if ptr-argStart > 255 {
		return 0, nil, 0, &CompileError{
			Code:    CompileErrNameTooLongInMarkOrVerb,
			Offset:  ptr,
			Message: "name is too long in (*MARK), (*PRUNE), (*SKIP), or (*THEN)",
		}
	}
	ptr++ // skip ')'
	if !recordMark {
		return verb, nil, ptr, nil
	}

	if err := c.chargeMemory(astNodeBytes + 3*wordBytes); err != nil {
		return 0, nil, 0, err
	}
	c.hasMark = true
	if verb == verbThen {
		c.hasThen = true
	}
	if verb == verbAccept {
		c.hasAccept = true
	}
	if verb == verbPrune || verb == verbSkip {
		c.hasPruneOrSkip = true
	}
	markIdx := int32(len(c.marks))
	c.marks = append(c.marks, argBytes)
	return verb, c.newASTNode(astNode{kind: astVerb, verb: verb, markIdx: markIdx}), ptr, nil
}

// classifyNonZeroDigitEscape implements check_escape's \1..\9 Perl/Python
// backreference-versus-octal disambiguation from pcre2_compile.c.
func (c *compilerState) classifyNonZeroDigitEscape(
	esc byte,
	escPos, pos int,
	bracount uint32,
	curXOpts extraCompileOption,
	utf, badIsLit bool,
) (isBackref, isLitEsc bool, grpNum, octVal uint32, nextPos int, err error) {
	pat := c.pat
	if (curXOpts & extraPythonOctal) != 0 {
		if esc <= '7' && pos+1 < len(pat) && pat[pos] >= '0' && pat[pos] <= '7' && pat[pos+1] >= '0' && pat[pos+1] <= '7' {
			// 3-digit octal under extraPythonOctal: fall through to octal parsing below.
		} else {
			s, pAfter, ok, _ := c.readSubpatternNumber(escPos, -1, 65535, 0)
			if !ok {
				if badIsLit {
					return false, true, 0, uint32(esc), escPos + 1, nil
				}
				return false, false, 0, 0, pAfter, &CompileError{
					Code:    CompileErrSubpatternNumberTooBig,
					Offset:  pAfter,
					Message: "subpattern number is too big",
				}
			}
			return true, false, uint32(s), 0, pAfter, nil
		}
	} else {
		s, pAfter, ok, _ := c.readSubpatternNumber(escPos, -1, 65535, 0)
		if !ok {
			s = 0x7FFFFFFF
		}
		if s < 10 || esc >= '8' || uint32(s) <= bracount {
			if uint32(s) > 65535 {
				if badIsLit {
					return false, true, 0, uint32(esc), escPos + 1, nil
				}
				return false, false, 0, 0, pAfter, &CompileError{
					Code:    CompileErrSubpatternNumberTooBig,
					Offset:  pAfter,
					Message: "subpattern number is too big",
				}
			}
			return true, false, uint32(s), 0, pAfter, nil
		}
	}
	octVal = uint32(esc - '0')
	digits := 1
	for digits < 3 && pos < len(pat) && pat[pos] >= '0' && pat[pos] <= '7' {
		octVal = octVal*8 + uint32(pat[pos]-'0')
		pos++
		digits++
	}
	if octVal > 0xFF {
		if badIsLit {
			return false, true, 0, uint32(esc), escPos + 1, nil
		}
		if (curXOpts & extraPythonOctal) != 0 {
			return false, false, 0, 0, pos, &CompileError{
				Code:    CompileErrPythonOctalTooBig,
				Offset:  pos,
				Message: `octal value given by \ddd is greater than \377 (forbidden by PCRE2_EXTRA_PYTHON_OCTAL)`,
			}
		}
		if !utf {
			return false, false, 0, 0, pos, &CompileError{
				Code:    CompileErrOctalByteTooBig,
				Offset:  pos,
				Message: `octal value is greater than \377 in 8-bit non-UTF-8 mode`,
			}
		}
	}
	return false, false, 0, octVal, pos, nil
}

func (c *compilerState) parseEscapeInVerbName(pos int, bracount uint32, curOpts compileOption, curXOpts extraCompileOption) (uint32, bool, int, error) {
	pat := c.pat
	utf := (c.effOpts & optUTF) != 0

	if pos >= len(pat) {
		return 0, false, pos, &CompileError{
			Code:    CompileErrEndBackslash,
			Offset:  pos,
			Message: `\ at end of pattern`,
		}
	}
	if utf && pat[pos] >= 0x80 {
		r, sz := utf8.DecodeRune(pat[pos:])
		return uint32(r), false, pos + sz, nil
	}
	escPos := pos
	esc := pat[pos]
	pos++

	validateCP := func(val uint32, errOff int) (uint32, bool, int, error) {
		if err := c.validateEscapedCodePoint(val, errOff); err != nil {
			return 0, false, errOff, err
		}
		return val, false, errOff, nil
	}

	switch esc {
	case 'a':
		return '\a', false, pos, nil
	case 'e':
		return 0x1B, false, pos, nil
	case 'f':
		return '\f', false, pos, nil
	case 'n':
		return '\n', false, pos, nil
	case 'r':
		if (curXOpts & extraEscapedCrIsLf) != 0 {
			return '\n', false, pos, nil
		}
		return '\r', false, pos, nil
	case 't':
		return '\t', false, pos, nil
	case 'c':
		b, nextPos, err := parseControlEscape(pat, pos, utf, false)
		if err != nil {
			return 0, false, pos, err
		}
		return uint32(b), false, nextPos, nil

	case 'A', 'b', 'B', 'C', 'd', 'D', 'G', 'h', 'H', 'K', 'p', 'P', 'R', 's', 'S', 'v', 'V', 'w', 'W', 'X', 'z', 'Z', 'k':
		return 0, false, pos, &CompileError{
			Code:    CompileErrEscapeInvalidInVerb,
			Offset:  pos,
			Message: "escape sequence is invalid in a verb name",
		}

	case 'g':
		res, err := c.parseCheckEscapeG(pos, bracount, false)
		if err != nil {
			return 0, false, pos, err
		}
		return 0, false, res.nextPos, &CompileError{
			Code:    CompileErrEscapeInvalidInVerb,
			Offset:  res.nextPos,
			Message: "escape sequence is invalid in a verb name",
		}

	case 'N':
		if pos < len(pat) && pat[pos] == '{' {
			q := pos + 1
			for q < len(pat) && (pat[q] == ' ' || pat[q] == '\t') {
				q++
			}
			if q+1 < len(pat) && pat[q] == 'U' && pat[q+1] == '+' {
				val, nextPos, err := c.parseBracedUnicodeEscape(q + 2)
				if err != nil {
					return 0, false, nextPos, err
				}
				return validateCP(val, nextPos)
			}
			_, _, _, validBrace, qErr := c.tryParseBracedQuantifier(pos)
			if qErr != nil {
				if ce, ok := qErr.(*CompileError); ok {
					ce.Offset = pos
				}
				return 0, false, pos, qErr
			}
			if !validBrace {
				return 0, false, pos + 1, &CompileError{
					Code:    CompileErrUnsupportedEscapeSequence,
					Offset:  pos + 1,
					Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
				}
			}
		}
		return 0, false, pos, &CompileError{
			Code:    CompileErrEscapeInvalidInVerb,
			Offset:  pos,
			Message: "escape sequence is invalid in a verb name",
		}

	case 'o':
		val, nextPos, err := c.parseBracedOctal(pos)
		if err != nil {
			return 0, false, nextPos, err
		}
		return validateCP(val, nextPos)

	case 'x':
		val, isLit, nextPos, err := c.parseHexEscape(pos, (curOpts&optAltBsUX) != 0 || (curXOpts&extraAltBsUX) != 0)
		if err != nil {
			return 0, false, nextPos, err
		}
		if isLit {
			return 'x', false, pos, nil
		}
		return validateCP(val, nextPos)

	case 'u':
		altBsUX := (curOpts&optAltBsUX) != 0 || (curXOpts&extraAltBsUX) != 0
		if !altBsUX {
			return 0, false, pos, &CompileError{
				Code:    CompileErrUnsupportedEscapeSequence,
				Offset:  pos,
				Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
			}
		}
		if pos < len(pat) && pat[pos] == '{' && (curXOpts&extraAltBsUX) == 0 {
			return 0, true, pos + 1, nil
		}
		val, isLit, _, nextPos, err := c.parseAltBsUXEscapeU(pos, true, curXOpts)
		if err != nil {
			return 0, false, nextPos, err
		}
		if isLit {
			return 'u', false, pos, nil
		}
		return validateCP(val, nextPos)

	case 'U':
		altBsUX := (curOpts&optAltBsUX) != 0 || (curXOpts&extraAltBsUX) != 0
		if !altBsUX {
			return 0, false, pos, &CompileError{
				Code:    CompileErrUnsupportedEscapeSequence,
				Offset:  pos,
				Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
			}
		}
		return 'U', false, pos, nil

	case 'F', 'l', 'L':
		return 0, false, pos, &CompileError{
			Code:    CompileErrUnsupportedEscapeSequence,
			Offset:  pos,
			Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
		}

	case '0':
		var val uint32
		digits := 0
		for digits < 2 && pos < len(pat) && pat[pos] >= '0' && pat[pos] <= '7' {
			val = val*8 + uint32(pat[pos]-'0')
			pos++
			digits++
		}
		if (curXOpts&extraNoBs0) != 0 && val == 0 && digits == 0 {
			return 0, false, pos, &CompileError{
				Code:    CompileErrNoBs0,
				Offset:  pos,
				Message: `octal digit missing after \0 (PCRE2_EXTRA_NO_BS0 is set)`,
			}
		}
		return validateCP(val, pos)

	case '1', '2', '3', '4', '5', '6', '7', '8', '9':
		isBackref, _, _, octVal, nextPos, err := c.classifyNonZeroDigitEscape(esc, escPos, pos, bracount, curXOpts, utf, false)
		if err != nil {
			return 0, false, nextPos, err
		}
		if isBackref {
			return 0, false, nextPos, &CompileError{
				Code:    CompileErrEscapeInvalidInVerb,
				Offset:  nextPos,
				Message: "escape sequence is invalid in a verb name",
			}
		}
		return validateCP(octVal, nextPos)

	default:
		if isASCIIAlpha(esc) {
			return 0, false, pos, &CompileError{
				Code:    CompileErrUnknownEscape,
				Offset:  pos,
				Message: fmt.Sprintf(`unrecognized character %q follows \`, esc),
			}
		}
		return uint32(esc), false, pos, nil
	}
}

func lookupCaseset(r rune, turkish, restrict bool) uint32 {
	if turkish && !restrict && ucp.IsAnyI(r) {
		caseset := uint32(ucp.TurkishDottedICaseset)
		if !ucp.IsDottedI(r) {
			caseset += 3
		}
		return caseset
	}
	caseset := uint32(ucp.Lookup(r).Caseset)
	if set := ucp.CaselessSet(caseset); len(set) > 0 && restrict && set[0] < 128 {
		return 0
	}
	return caseset
}

func (c *compilerState) makeCharNode(r rune, curOpts compileOption, curXOpts extraCompileOption) *astNode {
	if r == '\r' || r == '\n' {
		c.hasCRorLF = true
	}
	utf := (c.effOpts & optUTF) != 0
	ucpMode := (c.effOpts & optUCP) != 0
	caseless := (curOpts & optCaseless) != 0

	if (utf || ucpMode) && caseless {
		caseset := lookupCaseset(r, (curXOpts&extraTurkishCasing) != 0, (curXOpts&extraCaselessRestrict) != 0)
		if caseset != 0 {
			nd := c.allocASTNode()
			nd.kind = astUCPProp
			nd.prop = ucp.PTClist
			nd.propVal = uint16(caseset)
			c.recordASTNode(nd)
			return nd
		}
	}

	var fl uint8
	if caseless {
		fl |= flagCaseless
	}
	nd := c.allocASTNode()
	if utf || (ucpMode && caseless && r >= 128) {
		nd.kind = astChar
		nd.chRune = r
		nd.flags = fl
		c.recordASTNode(nd)
		return nd
	}
	nd.kind = astByte
	nd.ch = byte(r)
	nd.flags = fl
	c.recordASTNode(nd)
	return nd
}

type parserPass2 struct {
	c                  *compilerState
	pos                int
	nextGroup          uint32
	prevCallout        *astNode
	afterManualCallout int
	lastCallout255     bool
}

func (p *parserPass2) manageCallouts(pos int) (*astNode, error) {
	if p.prevCallout != nil {
		p.prevCallout.nextItemLen = pos - p.prevCallout.patternPos
	}
	if (p.c.effOpts & optAutoCallout) == 0 {
		p.prevCallout = nil
		p.lastCallout255 = false
		return nil, nil
	}
	if p.lastCallout255 && p.prevCallout != nil {
		p.prevCallout.patternPos = pos
		return nil, nil
	}
	if err := p.c.chargeASTNodes(1); err != nil {
		return nil, err
	}
	nd := p.c.newASTNode(astNode{
		kind:       astCallout,
		calloutNum: 255,
		patternPos: pos,
	})
	p.c.hasCallout = true
	p.prevCallout = nd
	p.lastCallout255 = true
	return nd, nil
}

func (p *parserPass2) beforeItem(pos int) (*astNode, error) {
	p.afterManualCallout--
	if p.afterManualCallout < 0 {
		return p.manageCallouts(pos)
	}
	return nil, nil
}

func (c *compilerState) pass2Parse(start int) (*astNode, error) {
	p := &c.p2
	p.c = c
	p.pos = start
	initOpts := c.effOpts
	if (initOpts & optExtendedMore) != 0 {
		initOpts |= optExtended
	}
	return p.parseAlternation(initOpts, c.effExtraOpts, false, false, 0)
}

func (p *parserPass2) parseAlternation(curOpts compileOption, curXOpts extraCompileOption, inGroup, isBranchReset bool, baseGroup uint32) (*astNode, error) {
	baseOpts := curOpts
	baseXOpts := curXOpts
	maxGroup := p.nextGroup
	firstBranch, nextOpts, nextXOpts, err := p.parseConcat(baseOpts, baseXOpts, inGroup)
	if err != nil {
		return nil, err
	}
	baseOpts = nextOpts
	baseXOpts = nextXOpts
	if p.pos >= len(p.c.pat) || p.c.pat[p.pos] != '|' {
		if isBranchReset {
			if p.nextGroup > maxGroup {
				maxGroup = p.nextGroup
			}
			p.nextGroup = maxGroup
		}
		return firstBranch, nil
	}
	if err := p.c.chargeMemory(wordBytes); err != nil {
		return nil, err
	}
	var stackBranches [8]*astNode
	stackBranches[0] = firstBranch
	branches := stackBranches[:1]

	for p.pos < len(p.c.pat) && p.c.pat[p.pos] == '|' {
		p.pos++
		if isBranchReset {
			if p.nextGroup > maxGroup {
				maxGroup = p.nextGroup
			}
			p.nextGroup = baseGroup
		}
		if err := p.c.chargeMemory(wordBytes); err != nil {
			return nil, err
		}
		br, nextOpts, nextXOpts, err := p.parseConcat(baseOpts, baseXOpts, inGroup)
		if err != nil {
			return nil, err
		}
		baseOpts = nextOpts
		baseXOpts = nextXOpts
		branches = append(branches, br)
	}
	if isBranchReset {
		if p.nextGroup > maxGroup {
			maxGroup = p.nextGroup
		}
		p.nextGroup = maxGroup
	}
	if err := p.c.chargeASTNodes(1); err != nil {
		return nil, err
	}
	nd := p.c.allocASTNode()
	nd.kind = astAlt
	nd.children = p.c.copyChildSlice(branches)
	p.c.recordASTNode(nd)
	return nd, nil
}

func (p *parserPass2) skipIgnorable(curOpts compileOption) error {
	nextPos, err := p.c.skipIgnorableAt(p.pos, curOpts, false)
	if err != nil {
		return err
	}
	p.pos = nextPos
	return nil
}

func (p *parserPass2) parseConcat(curOpts compileOption, curXOpts extraCompileOption, inGroup bool) (*astNode, compileOption, extraCompileOption, error) {
	var stackItems [16]*astNode
	items := stackItems[:0]
	pat := p.c.pat
	utf := (p.c.effOpts & optUTF) != 0
	canQuantify := false
	appendItem := func(nd *astNode) error {
		if err := p.c.chargeMemory(wordBytes); err != nil {
			return err
		}
		items = append(items, nd)
		return nil
	}

	for {
		if err := p.c.chargeWork(1); err != nil {
			return nil, curOpts, curXOpts, err
		}
		if err := p.skipIgnorable(curOpts); err != nil {
			return nil, curOpts, curXOpts, err
		}
		if p.pos >= len(pat) {
			if !inGroup {
				co, err := p.manageCallouts(p.pos)
				if err != nil {
					return nil, curOpts, curXOpts, err
				}
				if co != nil {
					if err := appendItem(co); err != nil {
						return nil, curOpts, curXOpts, err
					}
				}
			}
			break
		}
		ch := pat[p.pos]

		// Handle \Q...\E before beforeItem so each quoted character triggers its own auto-callout.
		if ch == '\\' && p.pos+1 < len(pat) && pat[p.pos+1] == 'Q' {
			p.pos += 2
			for p.pos < len(pat) {
				if err := p.c.chargeWork(1); err != nil {
					return nil, curOpts, curXOpts, err
				}
				if pat[p.pos] == '\\' && p.pos+1 < len(pat) && pat[p.pos+1] == 'E' {
					p.pos += 2
					break
				}
				charPos := p.pos
				var r rune
				if utf {
					var sz int
					r, sz = utf8.DecodeRune(pat[p.pos:])
					p.pos += sz
				} else {
					r = rune(pat[p.pos])
					p.pos++
				}
				co, err := p.beforeItem(charPos)
				if err != nil {
					return nil, curOpts, curXOpts, err
				}
				if co != nil {
					if err := appendItem(co); err != nil {
						return nil, curOpts, curXOpts, err
					}
				}
				if err := p.c.chargeASTNodes(1); err != nil {
					return nil, curOpts, curXOpts, err
				}
				if err := appendItem(p.c.makeCharNode(r, curOpts, curXOpts)); err != nil {
					return nil, curOpts, curXOpts, err
				}
				p.lastCallout255 = false
				canQuantify = true
			}
			continue
		}

		if ch == '|' || (ch == ')' && inGroup) {
			co, err := p.beforeItem(p.pos)
			if err != nil {
				return nil, curOpts, curXOpts, err
			}
			if co != nil {
				if err := appendItem(co); err != nil {
					return nil, curOpts, curXOpts, err
				}
			}
			p.lastCallout255 = false
			break
		}
		if ch == ')' {
			return nil, curOpts, curXOpts, &CompileError{
				Code:    CompileErrUnmatchedClosingParenthesis,
				Offset:  p.pos + 1,
				Message: "unmatched closing parenthesis",
			}
		}

		// Quantifiers at the start of a branch or after an anchor/quantifier/option-directive are invalid.
		if ch == '*' || ch == '+' || ch == '?' || ch == '{' {
			applyQuantifier := func(min, max uint32) error {
				lazy, poss, err := p.parseQuantifierSuffix(curOpts)
				if err != nil {
					return err
				}
				last := items[len(items)-1]
				if last.kind == astVerb && last.verb == verbAccept {
					if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
						return err
					}
					last = p.c.newASTNode(astNode{
						kind:     astGroup,
						groupNum: 0,
						children: p.c.newChildSlice1(last),
					})
				}
				if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
					return err
				}
				rep := p.c.allocASTNode()
				rep.kind = astRepeat
				rep.min = min
				rep.max = max
				rep.lazy = lazy
				rep.poss = poss
				rep.children = p.c.newChildSlice1(last)
				p.c.recordASTNode(rep)
				items[len(items)-1] = rep
				p.lastCallout255 = false
				canQuantify = false
				return nil
			}
			if ch == '{' {
				min, max, afterBrace, validBrace, err := p.c.tryParseBracedQuantifier(p.pos)
				if err != nil {
					return nil, curOpts, curXOpts, err
				}
				if validBrace {
					if !canQuantify || len(items) == 0 || !isRepeatable(items[len(items)-1]) {
						return nil, curOpts, curXOpts, &CompileError{
							Code:    CompileErrQuantifierInvalid,
							Offset:  afterBrace,
							Message: "nothing to repeat",
						}
					}
					p.pos = afterBrace
					if err := applyQuantifier(min, max); err != nil {
						return nil, curOpts, curXOpts, err
					}
					continue
				}
				// Not a valid {n,m} quantifier: treat '{' as a literal!
			} else {
				if !canQuantify || len(items) == 0 || !isRepeatable(items[len(items)-1]) {
					return nil, curOpts, curXOpts, &CompileError{
						Code:    CompileErrQuantifierInvalid,
						Offset:  p.pos + 1,
						Message: "nothing to repeat",
					}
				}
				var min, max uint32
				switch ch {
				case '*':
					min, max = 0, unboundedRepeat
				case '+':
					min, max = 1, unboundedRepeat
				case '?':
					min, max = 0, 1
				}
				p.pos++
				if err := applyQuantifier(min, max); err != nil {
					return nil, curOpts, curXOpts, err
				}
				continue
			}
		}

		co, err := p.beforeItem(p.pos)
		if err != nil {
			return nil, curOpts, curXOpts, err
		}
		if co != nil {
			if err := appendItem(co); err != nil {
				return nil, curOpts, curXOpts, err
			}
		}

		switch ch {
		case '^':
			p.pos++
			var fl uint8
			if (curOpts & optMultiline) != 0 {
				fl |= flagMultiline
			}
			if (curOpts & optAltCircumflex) != 0 {
				fl |= flagAltCircumflex
			}
			if err := p.c.chargeASTNodes(1); err != nil {
				return nil, curOpts, curXOpts, err
			}
			if err := appendItem(p.c.newASTNode(astNode{kind: astAnchor, anchor: anchorBOL, flags: fl})); err != nil {
				return nil, curOpts, curXOpts, err
			}
			p.lastCallout255 = false
			canQuantify = false

		case '$':
			p.pos++
			var fl uint8
			if (curOpts & optMultiline) != 0 {
				fl |= flagMultiline
			}
			if (curOpts & optDollarEndOnly) != 0 {
				fl |= flagDollarEndOnly
			}
			if err := p.c.chargeASTNodes(1); err != nil {
				return nil, curOpts, curXOpts, err
			}
			if err := appendItem(p.c.newASTNode(astNode{kind: astAnchor, anchor: anchorEOL, flags: fl})); err != nil {
				return nil, curOpts, curXOpts, err
			}
			p.lastCallout255 = false
			canQuantify = false

		case '.':
			p.pos++
			var fl uint8
			if (curOpts & optDotAll) != 0 {
				fl |= flagDotAll
			}
			if err := p.c.chargeASTNodes(1); err != nil {
				return nil, curOpts, curXOpts, err
			}
			if err := appendItem(p.c.newASTNode(astNode{kind: astDot, flags: fl})); err != nil {
				return nil, curOpts, curXOpts, err
			}
			p.lastCallout255 = false
			canQuantify = true

		case '[':
			if bytes.HasPrefix(pat[p.pos+1:], []byte("[:<:]]")) || bytes.HasPrefix(pat[p.pos+1:], []byte("[:>:]]")) {
				isStartWord := pat[p.pos+3] == '<'
				p.pos += 7
				if err := p.c.chargeMemory(3*astNodeBytes + 3*wordBytes); err != nil {
					return nil, curOpts, curXOpts, err
				}
				ucpMode := (p.c.effOpts & optUCP) != 0
				wbAnchor := anchorWordBound
				if ucpMode && (curXOpts&extraASCIIBSW) == 0 {
					wbAnchor = anchorUCPWordBound
				}
				var wordNode *astNode
				if ucpMode && (curXOpts&extraASCIIBSW) == 0 {
					wordNode = p.c.newASTNode(astNode{kind: astUCPProp, prop: ucp.PTWord})
				} else {
					wordNode = p.c.newASTNode(astNode{kind: astProp, prop: propWord})
				}
				ak := assertPositiveLookbehind
				if isStartWord {
					ak = assertPositiveLookahead
				}
				items = append(items,
					p.c.newASTNode(astNode{kind: astAnchor, anchor: wbAnchor}),
					p.c.newASTNode(astNode{kind: astLookaround, assertKind: ak, openOffset: 0, children: p.c.newChildSlice1(wordNode)}),
				)
				p.lastCallout255 = false
				canQuantify = true
				continue
			}
			node, err := p.parseCharClass(curOpts, curXOpts)
			if err != nil {
				return nil, curOpts, curXOpts, err
			}
			if err := appendItem(node); err != nil {
				return nil, curOpts, curXOpts, err
			}
			p.lastCallout255 = false
			canQuantify = true

		case '(':
			if p.pos+2 < len(pat) && pat[p.pos+1] == '?' && pat[p.pos+2] == 'C' {
				if (p.c.effOpts&optAutoCallout) != 0 && p.lastCallout255 && len(items) > 0 && items[len(items)-1] == p.prevCallout {
					items = items[:len(items)-1]
				}
				coNode, err := p.parseCalloutNode()
				if err != nil {
					return nil, curOpts, curXOpts, err
				}
				if err := appendItem(coNode); err != nil {
					return nil, curOpts, curXOpts, err
				}
				canQuantify = false
				continue
			}
			oldOpts := curOpts
			oldXOpts := curXOpts
			prevLastCallout255 := p.lastCallout255
			p.lastCallout255 = false
			node, updatedOpts, updatedXOpts, hasNode, err := p.parseGroupOrDirective(curOpts, curXOpts)
			if err != nil {
				return nil, curOpts, curXOpts, err
			}
			curOpts = updatedOpts
			curXOpts = updatedXOpts
			if hasNode {
				if err := appendItem(node); err != nil {
					return nil, curOpts, curXOpts, err
				}
				if node.kind != astCallout {
					p.lastCallout255 = false
				}
				canQuantify = isRepeatable(node)
			} else {
				if updatedOpts == oldOpts && updatedXOpts == oldXOpts {
					p.lastCallout255 = prevLastCallout255
				} else {
					p.lastCallout255 = false
				}
				canQuantify = false
			}

		case '\\':
			n1, n2, err := p.parseEscapeOutsideClass(curOpts, curXOpts)
			if err != nil {
				return nil, curOpts, curXOpts, err
			}
			if n1 != nil {
				if err := appendItem(n1); err != nil {
					return nil, curOpts, curXOpts, err
				}
				lastEsc := n1
				if n2 != nil {
					if err := appendItem(n2); err != nil {
						return nil, curOpts, curXOpts, err
					}
					lastEsc = n2
				}
				p.lastCallout255 = false
				canQuantify = isRepeatable(lastEsc)
			}

		default:
			var r rune
			if utf {
				var sz int
				r, sz = utf8.DecodeRune(pat[p.pos:])
				p.pos += sz
			} else {
				r = rune(ch)
				p.pos++
			}
			if err := p.c.chargeASTNodes(1); err != nil {
				return nil, curOpts, curXOpts, err
			}
			if err := appendItem(p.c.makeCharNode(r, curOpts, curXOpts)); err != nil {
				return nil, curOpts, curXOpts, err
			}
			p.lastCallout255 = false
			canQuantify = true
		}
	}

	if len(items) == 0 {
		if err := p.c.chargeASTNodes(1); err != nil {
			return nil, curOpts, curXOpts, err
		}
		nd := p.c.allocASTNode()
		nd.kind = astEmpty
		p.c.recordASTNode(nd)
		return nd, curOpts, curXOpts, nil
	}
	if len(items) == 1 {
		return items[0], curOpts, curXOpts, nil
	}
	if err := p.c.chargeASTNodes(1); err != nil {
		return nil, curOpts, curXOpts, err
	}
	nd := p.c.allocASTNode()
	nd.kind = astConcat
	nd.children = p.c.copyChildSlice(items)
	p.c.recordASTNode(nd)
	return nd, curOpts, curXOpts, nil
}

func isRepeatable(n *astNode) bool {
	if n == nil {
		return false
	}
	if n.kind == astVerb {
		return n.verb == verbAccept
	}
	return n.kind != astAnchor && n.kind != astRepeat && n.kind != astBackslashK && n.kind != astCallout
}

func (p *parserPass2) parseQuantifierSuffix(curOpts compileOption) (lazy bool, poss bool, err error) {
	ungreedy := (curOpts & optUngreedy) != 0
	if err := p.skipIgnorable(curOpts); err != nil {
		return false, false, err
	}
	if p.pos < len(p.c.pat) {
		switch p.c.pat[p.pos] {
		case '?':
			p.pos++
			return !ungreedy, false, nil
		case '+':
			p.pos++
			return false, true, nil
		}
	}
	return ungreedy, false, nil
}

func (c *compilerState) tryParseBracedQuantifier(bracePos int) (min, max uint32, afterPos int, valid bool, err error) {
	pat := c.pat
	i := bracePos + 1
	for i < len(pat) && (pat[i] == ' ' || pat[i] == '\t') {
		i++
	}

	// Pre-check syntax so non-quantifier sequences like "a{70000x" are treated as literals.
	pp := i
	hadMin := false
	if pp < len(pat) && pat[pp] >= '0' && pat[pp] <= '9' {
		hadMin = true
		for pp < len(pat) && pat[pp] >= '0' && pat[pp] <= '9' {
			pp++
		}
	}
	for pp < len(pat) && (pat[pp] == ' ' || pat[pp] == '\t') {
		pp++
	}
	if pp >= len(pat) {
		return 0, 0, 0, false, nil
	}
	if pat[pp] == '}' {
		if !hadMin {
			return 0, 0, 0, false, nil
		}
	} else {
		if pat[pp] != ',' {
			return 0, 0, 0, false, nil
		}
		pp++
		for pp < len(pat) && (pat[pp] == ' ' || pat[pp] == '\t') {
			pp++
		}
		if pp >= len(pat) {
			return 0, 0, 0, false, nil
		}
		if pat[pp] >= '0' && pat[pp] <= '9' {
			for pp < len(pat) && pat[pp] >= '0' && pat[pp] <= '9' {
				pp++
			}
		} else if !hadMin {
			return 0, 0, 0, false, nil
		}
		for pp < len(pat) && (pat[pp] == ' ' || pat[pp] == '\t') {
			pp++
		}
		if pp >= len(pat) || pat[pp] != '}' {
			return 0, 0, 0, false, nil
		}
	}

	readRepeatNumber := func(pos int) (val uint32, nextPos int, hasNum bool, numErr error) {
		if pos >= len(pat) || pat[pos] < '0' || pat[pos] > '9' {
			return 0, pos, false, nil
		}
		var n uint64
		for pos < len(pat) && pat[pos] >= '0' && pat[pos] <= '9' {
			n = n*10 + uint64(pat[pos]-'0')
			pos++
			if n > 65535 {
				for pos < len(pat) && pat[pos] >= '0' && pat[pos] <= '9' {
					pos++
				}
				return 0, pos, false, &CompileError{
					Code:    CompileErrQuantifierTooBig,
					Offset:  pos,
					Message: "number too big in {} quantifier",
				}
			}
		}
		return uint32(n), pos, true, nil
	}

	minVal, i, hasMin, err := readRepeatNumber(i)
	if err != nil {
		return 0, 0, 0, false, err
	}
	if !hasMin {
		// {,m} form: min defaults to 0.
		i++ // skip ','
		for i < len(pat) && (pat[i] == ' ' || pat[i] == '\t') {
			i++
		}
		maxVal, nextI, _, err := readRepeatNumber(i)
		if err != nil {
			return 0, 0, 0, false, err
		}
		i = nextI
		for i < len(pat) && (pat[i] == ' ' || pat[i] == '\t') {
			i++
		}
		return 0, maxVal, i + 1, true, nil
	}

	for i < len(pat) && (pat[i] == ' ' || pat[i] == '\t') {
		i++
	}
	if pat[i] == '}' {
		return minVal, minVal, i + 1, true, nil
	}
	i++ // skip ','
	for i < len(pat) && (pat[i] == ' ' || pat[i] == '\t') {
		i++
	}
	maxVal, nextI, hasMax, err := readRepeatNumber(i)
	if err != nil {
		return 0, 0, 0, false, err
	}
	i = nextI
	if !hasMax {
		maxVal = unboundedRepeat
	} else if maxVal < minVal {
		return 0, 0, 0, false, &CompileError{
			Code:    CompileErrQuantifierOutOfOrder,
			Offset:  i,
			Message: "numbers out of order in {} quantifier",
		}
	}
	for i < len(pat) && (pat[i] == ' ' || pat[i] == '\t') {
		i++
	}
	return minVal, maxVal, i + 1, true, nil
}

func (p *parserPass2) parseGroupOrDirective(curOpts compileOption, curXOpts extraCompileOption) (*astNode, compileOption, extraCompileOption, bool, error) {
	openPos := p.pos
	pat := p.c.pat
	p.pos++ // skip '('

	parseCapturingBody := func(grpNum uint32) (*astNode, compileOption, extraCompileOption, bool, error) {
		extraCapBytes := wordBytes
		if grpNum > 0 {
			extraCapBytes += 3 * wordBytes
		}
		if err := p.c.chargeMemory(astNodeBytes + extraCapBytes); err != nil {
			return nil, curOpts, curXOpts, false, err
		}
		inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
		if err != nil {
			return nil, curOpts, curXOpts, false, err
		}
		p.pos++ // ')'
		nd := p.c.allocASTNode()
		nd.kind = astGroup
		nd.groupNum = grpNum
		nd.children = p.c.newChildSlice1(inner)
		p.c.recordASTNode(nd)
		if grpNum > 0 {
			p.c.recordGroupDef(grpNum, nd, openPos, p.pos)
		}
		return nd, curOpts, curXOpts, true, nil
	}

	if pat[p.pos] == '*' && p.pos+1 < len(pat) && pat[p.pos+1] != ')' {
		// (*...) alpha assertion or verb
		if (p.c.tables.rawProps(pat[p.pos+1]) & charLower) != 0 {
			alphaName, q, alphaErr := p.c.parseAlphaAssertionHeader(p.pos)
			if alphaErr != nil {
				return nil, curOpts, curXOpts, false, alphaErr
			}
			switch alphaName {
			case "sr", "script_run", "asr", "atomic_script_run":
				if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				p.pos = q + 1
				inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
				if err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				if p.pos >= len(pat) || pat[p.pos] != ')' {
					return nil, curOpts, curXOpts, false, &CompileError{
						Code:    CompileErrMissingClosingParenthesis,
						Offset:  p.pos,
						Message: "missing terminating )",
					}
				}
				p.pos++
				var fl uint8
				if alphaName == "asr" || alphaName == "atomic_script_run" {
					fl |= flagPossessive
				}
				return p.c.newASTNode(astNode{kind: astScriptRun, flags: fl, children: p.c.newChildSlice1(inner)}), curOpts, curXOpts, true, nil
			case "pla", "positive_lookahead", "nla", "negative_lookahead", "napla", "non_atomic_positive_lookahead":
				if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				p.pos = q + 1
				inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
				if err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				if p.pos >= len(pat) || pat[p.pos] != ')' {
					return nil, curOpts, curXOpts, false, &CompileError{
						Code:    CompileErrMissingClosingParenthesis,
						Offset:  p.pos,
						Message: "missing terminating )",
					}
				}
				p.pos++
				ak := assertPositiveLookahead
				switch alphaName {
				case "nla", "negative_lookahead":
					ak = assertNegativeLookahead
				case "napla", "non_atomic_positive_lookahead":
					ak = assertNonAtomicLookahead
				}
				return p.c.newASTNode(astNode{kind: astLookaround, assertKind: ak, openOffset: openPos, children: p.c.newChildSlice1(inner)}), curOpts, curXOpts, true, nil
			case "plb", "positive_lookbehind", "nlb", "negative_lookbehind", "naplb", "non_atomic_positive_lookbehind":
				if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				p.pos = q + 1
				inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
				if err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				if p.pos >= len(pat) || pat[p.pos] != ')' {
					return nil, curOpts, curXOpts, false, &CompileError{
						Code:    CompileErrMissingClosingParenthesis,
						Offset:  p.pos,
						Message: "missing terminating )",
					}
				}
				p.pos++
				ak := assertPositiveLookbehind
				switch alphaName {
				case "nlb", "negative_lookbehind":
					ak = assertNegativeLookbehind
				case "naplb", "non_atomic_positive_lookbehind":
					ak = assertNonAtomicLookbehind
				}
				return p.c.newASTNode(astNode{kind: astLookaround, assertKind: ak, openOffset: q - 3, children: p.c.newChildSlice1(inner)}), curOpts, curXOpts, true, nil
			case "atomic":
				if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				p.pos = q + 1
				inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
				if err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				if p.pos >= len(pat) || pat[p.pos] != ')' {
					return nil, curOpts, curXOpts, false, &CompileError{
						Code:    CompileErrMissingClosingParenthesis,
						Offset:  p.pos,
						Message: "missing terminating )",
					}
				}
				p.pos++
				return p.c.newASTNode(astNode{kind: astAtomic, children: p.c.newChildSlice1(inner)}), curOpts, curXOpts, true, nil
			case "scs", "scan_substring":
				scsItems, nextPos, scsErr := p.c.parseScanSubstrCaptureList(q+1, p.nextGroup, true)
				if scsErr != nil {
					return nil, curOpts, curXOpts, false, scsErr
				}
				if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				p.pos = nextPos
				inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
				if err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				if p.pos >= len(pat) || pat[p.pos] != ')' {
					return nil, curOpts, curXOpts, false, &CompileError{
						Code:    CompileErrMissingClosingParenthesis,
						Offset:  p.pos,
						Message: "missing terminating )",
					}
				}
				p.pos++
				return p.c.newASTNode(astNode{
					kind:       astLookaround,
					assertKind: assertScanSubstring,
					scsItems:   scsItems,
					children:   p.c.newChildSlice1(inner),
				}), curOpts, curXOpts, true, nil
			}
		}

		_, node, nextPos, verbErr := p.c.parseBacktrackVerbSpec(openPos, p.nextGroup, curOpts, curXOpts, true)
		if verbErr != nil {
			return nil, curOpts, curXOpts, false, verbErr
		}
		p.pos = nextPos
		return node, curOpts, curXOpts, true, nil
	}

	if pat[p.pos] == '?' {
		p.pos++
		ch := pat[p.pos]
		if ch == '#' {
			end, err := p.c.indexByteBounded(p.pos+1, ')')
			if err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			p.pos += 1 + end + 1
			return nil, curOpts, curXOpts, false, nil
		}
		if ch == '|' {
			if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			p.pos++
			baseGroup := p.nextGroup
			inner, err := p.parseAlternation(curOpts, curXOpts, true, true, baseGroup)
			if err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			if p.pos >= len(pat) || pat[p.pos] != ')' {
				return nil, curOpts, curXOpts, false, &CompileError{
					Code:    CompileErrMissingClosingParenthesis,
					Offset:  p.pos,
					Message: "missing terminating )",
				}
			}
			p.pos++
			return p.c.newASTNode(astNode{kind: astGroup, groupNum: 0, children: p.c.newChildSlice1(inner)}), curOpts, curXOpts, true, nil
		}
		if ch == '>' {
			if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			p.pos++
			inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
			if err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			if p.pos >= len(pat) || pat[p.pos] != ')' {
				return nil, curOpts, curXOpts, false, &CompileError{
					Code:    CompileErrMissingClosingParenthesis,
					Offset:  p.pos,
					Message: "missing terminating )",
				}
			}
			p.pos++
			return p.c.newASTNode(astNode{kind: astAtomic, children: p.c.newChildSlice1(inner)}), curOpts, curXOpts, true, nil
		}
		if ch == '=' || ch == '!' || ch == '*' {
			if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			p.pos++
			inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
			if err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			if p.pos >= len(pat) || pat[p.pos] != ')' {
				return nil, curOpts, curXOpts, false, &CompileError{
					Code:    CompileErrMissingClosingParenthesis,
					Offset:  p.pos,
					Message: "missing terminating )",
				}
			}
			p.pos++
			ak := assertPositiveLookahead
			if ch == '!' {
				ak = assertNegativeLookahead
			} else if ch == '*' {
				ak = assertNonAtomicLookahead
			}
			return p.c.newASTNode(astNode{kind: astLookaround, assertKind: ak, openOffset: openPos, children: p.c.newChildSlice1(inner)}), curOpts, curXOpts, true, nil
		}
		if ch == '<' {
			if p.pos+1 < len(pat) && (pat[p.pos+1] == '=' || pat[p.pos+1] == '!' || pat[p.pos+1] == '*') {
				if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				lbCh := pat[p.pos+1]
				p.pos += 2
				inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
				if err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				if p.pos >= len(pat) || pat[p.pos] != ')' {
					return nil, curOpts, curXOpts, false, &CompileError{
						Code:    CompileErrMissingClosingParenthesis,
						Offset:  p.pos,
						Message: "missing terminating )",
					}
				}
				p.pos++
				ak := assertPositiveLookbehind
				if lbCh == '!' {
					ak = assertNegativeLookbehind
				} else if lbCh == '*' {
					ak = assertNonAtomicLookbehind
				}
				return p.c.newASTNode(astNode{kind: astLookaround, assertKind: ak, openOffset: openPos, children: p.c.newChildSlice1(inner)}), curOpts, curXOpts, true, nil
			}
			// (?<name>...)
			end := bytes.IndexByte(pat[p.pos+1:], '>')
			p.pos += 1 + end + 1
			p.nextGroup++
			return parseCapturingBody(p.nextGroup)
		}
		if ch == '\'' {
			end := bytes.IndexByte(pat[p.pos+1:], '\'')
			p.pos += 1 + end + 1
			p.nextGroup++
			return parseCapturingBody(p.nextGroup)
		}
		if ch == 'P' {
			if pat[p.pos+1] == '<' {
				end := bytes.IndexByte(pat[p.pos+2:], '>')
				p.pos += 2 + end + 1
				p.nextGroup++
				return parseCapturingBody(p.nextGroup)
			}
			if pat[p.pos+1] == '=' {
				name, nameOff, nextPos, nameErr := p.c.readSubpatternName(p.pos+1, ')')
				if nameErr != nil {
					return nil, curOpts, curXOpts, false, nameErr
				}
				if err := p.c.chargeASTNodes(1); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				p.pos = nextPos
				return p.makeBackrefNode(0, name, nameOff, curOpts, curXOpts), curOpts, curXOpts, true, nil
			}
			if pat[p.pos+1] == '>' {
				node, nextPos, subErr := p.c.parseSubroutineParenSpec(openPos, p.nextGroup, true)
				if subErr != nil {
					return nil, curOpts, curXOpts, false, subErr
				}
				p.pos = nextPos
				return node, curOpts, curXOpts, true, nil
			}
			return nil, curOpts, curXOpts, false, &CompileError{
				Code:    CompileErrMissingGroupNameStart,
				Offset:  escapeFailedForward(pat, p.pos+1, (p.c.effOpts&optUTF) != 0),
				Message: "(?P must be followed by <, =, or >",
			}
		}
		if ch == 'C' {
			coNode, err := p.parseCalloutNodeFromOpen(openPos)
			if err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			return coNode, curOpts, curXOpts, true, nil
		}
		if ch == '[' {
			p.pos++ // skip '['
			ecNode, err := p.parseExtendedCharClass(classModePerlExt, curOpts, curXOpts)
			if err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			return ecNode, curOpts, curXOpts, true, nil
		}
		if ch == '(' {
			condStart := p.pos + 1
			if condStart < len(pat) && (pat[condStart] == '?' || pat[condStart] == '*') {
				if err := p.c.chargeASTNodes(1); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				if err := p.skipIgnorable(curOpts); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				var condCo *astNode
				if p.pos+2 < len(pat) && pat[p.pos] == '(' && pat[p.pos+1] == '?' && pat[p.pos+2] == 'C' {
					if _, err := p.beforeItem(p.pos); err != nil {
						return nil, curOpts, curXOpts, false, err
					}
					var err error
					condCo, err = p.parseCalloutNode()
					if err != nil {
						return nil, curOpts, curXOpts, false, err
					}
					if err := p.skipIgnorable(curOpts); err != nil {
						return nil, curOpts, curXOpts, false, err
					}
					if _, err := p.beforeItem(p.pos); err != nil {
						return nil, curOpts, curXOpts, false, err
					}
				} else {
					var err error
					condCo, err = p.beforeItem(p.pos)
					if err != nil {
						return nil, curOpts, curXOpts, false, err
					}
				}
				p.lastCallout255 = false
				assertNode, _, _, _, err := p.parseGroupOrDirective(curOpts, curXOpts)
				if err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
				if err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				if p.pos >= len(pat) || pat[p.pos] != ')' {
					return nil, curOpts, curXOpts, false, &CompileError{
						Code:    CompileErrMissingClosingParenthesis,
						Offset:  p.pos,
						Message: "missing terminating )",
					}
				}
				p.pos++
				var branches []*astNode
				if inner != nil && inner.kind == astAlt {
					branches = inner.children
				} else {
					if err := p.c.chargeMemory(wordBytes); err != nil {
						return nil, curOpts, curXOpts, false, err
					}
					branches = p.c.newChildSlice1(inner)
				}
				return p.c.newASTNode(astNode{
					kind:        astCond,
					condKind:    condKindAssert,
					condAssert:  assertNode,
					condCallout: condCo,
					openOffset:  openPos,
					children:    branches,
				}), curOpts, curXOpts, true, nil
			}
			condNode, nextPos, condErr := p.c.parseCondConditionSpec(openPos, condStart, p.nextGroup, true)
			if condErr != nil {
				return nil, curOpts, curXOpts, false, condErr
			}
			p.pos = nextPos
			inner, err := p.parseAlternation(curOpts, curXOpts, true, false, 0)
			if err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			if p.pos >= len(pat) || pat[p.pos] != ')' {
				return nil, curOpts, curXOpts, false, &CompileError{
					Code:    CompileErrMissingClosingParenthesis,
					Offset:  p.pos,
					Message: "missing terminating )",
				}
			}
			p.pos++
			if condNode.kind == astDefine {
				if err := p.c.chargeMemory(wordBytes); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				condNode.children = p.c.newChildSlice1(inner)
			} else if inner != nil && inner.kind == astAlt {
				condNode.children = inner.children
			} else {
				if err := p.c.chargeMemory(wordBytes); err != nil {
					return nil, curOpts, curXOpts, false, err
				}
				condNode.children = p.c.newChildSlice1(inner)
			}
			if condNode.kind == astCond {
				for _, ch := range condNode.children {
					if ch != nil && ch.hasLit {
						condNode.hasLit = true
						break
					}
				}
			}
			return condNode, curOpts, curXOpts, true, nil
		}
		if ch == 'R' || (ch >= '0' && ch <= '9') || ch == '&' || ch == '+' ||
			(ch == '-' && p.pos+1 < len(pat) && pat[p.pos+1] >= '0' && pat[p.pos+1] <= '9') {
			node, nextPos, subErr := p.c.parseSubroutineParenSpec(openPos, p.nextGroup, true)
			if subErr != nil {
				return nil, curOpts, curXOpts, false, subErr
			}
			p.pos = nextPos
			return node, curOpts, curXOpts, true, nil
		}

		// Inline options (?imsxUJn-imsxUJn) or (?imsxUJn:...)
		newOpts, newXOpts, afterPos, isStandalone, ok, optErr := parseInlineOptions(pat, p.pos, curOpts, curXOpts)
		if optErr != nil {
			return nil, curOpts, curXOpts, false, optErr
		}
		if ok {
			p.pos = afterPos
			if isStandalone {
				return nil, newOpts, newXOpts, false, nil
			}
			if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			inner, err := p.parseAlternation(newOpts, newXOpts, true, false, 0)
			if err != nil {
				return nil, curOpts, curXOpts, false, err
			}
			p.pos++ // ')'
			return p.c.newASTNode(astNode{kind: astGroup, groupNum: 0, children: p.c.newChildSlice1(inner)}), curOpts, curXOpts, true, nil
		}

		return nil, curOpts, curXOpts, false, &CompileError{
			Code:    CompileErrInvalidAfterParensQuery,
			Offset:  p.pos + 1,
			Message: "unrecognized character after (?",
		}
	}

	// Ordinary capturing (or non-capturing under optNoAutoCapture) group.
	var grpNum uint32
	if (curOpts & optNoAutoCapture) == 0 {
		p.nextGroup++
		grpNum = p.nextGroup
	}
	return parseCapturingBody(grpNum)
}

func (p *parserPass2) parseCalloutNode() (*astNode, error) {
	openPos := p.pos
	return p.parseCalloutNodeFromOpen(openPos)
}

func (p *parserPass2) parseCalloutNodeFromOpen(openPos int) (*astNode, error) {
	pat := p.c.pat
	pos := openPos + 3 // after "(?C"
	if err := p.c.chargeASTNodes(1); err != nil {
		return nil, err
	}
	nd := p.c.newASTNode(astNode{
		kind: astCallout,
	})
	if pos < len(pat) && pat[pos] != ')' && (pat[pos] < '0' || pat[pos] > '9') {
		var endDelim byte
		switch pat[pos] {
		case '`', '\'', '"', '^', '%', '#', '$':
			endDelim = pat[pos]
		case '{':
			endDelim = '}'
		default:
			return nil, &CompileError{
				Code:    CompileErrCalloutBadDelimiter,
				Offset:  escapeFailedForward(pat, pos, (p.c.effOpts&optUTF) != 0),
				Message: "unrecognized delimiter after (?C",
			}
		}
		startPos := pos
		var strBuf []byte
		pos++ // skip opening delimiter
		for {
			if err := p.c.chargeWork(1); err != nil {
				return nil, err
			}
			if pos >= len(pat) {
				return nil, &CompileError{
					Code:    CompileErrCalloutNoCloseDelimiter,
					Offset:  startPos,
					Message: "missing closing delimiter for callout string",
				}
			}
			if pat[pos] == endDelim {
				pos++
				if pos >= len(pat) || pat[pos] != endDelim {
					break
				}
			}
			if err := p.c.chargeMemory(1); err != nil {
				return nil, err
			}
			strBuf = append(strBuf, pat[pos])
			pos++
		}
		nd.hasCalloutStr = true
		nd.calloutStr = strBuf
		nd.stringOffset = startPos + 1
	} else {
		var n uint32
		for pos < len(pat) && pat[pos] >= '0' && pat[pos] <= '9' {
			n = n*10 + uint32(pat[pos]-'0')
			pos++
			if n > 255 {
				return nil, &CompileError{
					Code:    CompileErrCalloutNumberTooBig,
					Offset:  pos,
					Message: "number after (?C is greater than 255",
				}
			}
		}
		nd.calloutNum = n
	}
	if pos >= len(pat) || pat[pos] != ')' {
		return nil, &CompileError{
			Code:    CompileErrClosingParenthesisExpected,
			Offset:  pos,
			Message: "closing ) for (?C expected",
		}
	}
	pos++
	p.pos = pos
	nd.patternPos = pos
	nd.nextItemLen = 0
	p.c.hasCallout = true
	p.prevCallout = nd
	p.afterManualCallout = 1
	p.lastCallout255 = !nd.hasCalloutStr && nd.calloutNum == 255
	return nd, nil
}

func (p *parserPass2) makeBackrefNode(groupNum uint32, refName string, errOffset int, curOpts compileOption, curXOpts extraCompileOption) *astNode {
	var fl uint8
	var cl uint16
	if (curOpts & optCaseless) != 0 {
		fl |= flagCaseless
		if (curXOpts & extraCaselessRestrict) != 0 {
			cl |= charCaselessRestrict
		}
		if (curXOpts & extraTurkishCasing) != 0 {
			cl |= charTurkishCasing
		}
	}
	if groupNum > 0 && groupNum < 10 && p.c.smallRefOffsets[groupNum] < 0 {
		p.c.smallRefOffsets[groupNum] = errOffset
	}
	return p.c.newASTNode(astNode{
		kind:       astBackref,
		groupNum:   groupNum,
		refName:    refName,
		openOffset: errOffset,
		flags:      fl,
		caseless:   cl,
	})
}

func parseControlEscape(pat []byte, pos int, utf, badIsLit bool) (byte, int, error) {
	if pos >= len(pat) {
		if badIsLit {
			return 'c', pos, nil
		}
		return 0, pos, &CompileError{
			Code:    CompileErrEndBackslashC,
			Offset:  pos,
			Message: `\c at end of pattern`,
		}
	}
	if pat[pos] < 0x20 || pat[pos] > 0x7e {
		if badIsLit {
			return 'c', pos, nil
		}
		return 0, pos, &CompileError{
			Code:    CompileErrBackslashCRequiresPrintable,
			Offset:  escapeFailedForward(pat, pos, utf),
			Message: `\c must be followed by a printable ASCII character`,
		}
	}
	b := pat[pos]
	if b >= 'a' && b <= 'z' {
		b -= 32
	}
	return b ^ 0x40, pos + 1, nil
}

func (c *compilerState) validateSurrogateCodePoint(val uint64, errOff int) error {
	if (c.effOpts&optUTF) != 0 && val >= 0xD800 && val <= 0xDFFF && (c.effExtraOpts&extraAllowSurrogateEscapes) == 0 {
		return &CompileError{
			Code:    CompileErrBadUTF8Pattern,
			Offset:  errOff,
			Message: "disallowed Unicode code point (>= 0xd800 && <= 0xdfff)",
		}
	}
	return nil
}

func (c *compilerState) validateEscapedCodePoint(val uint32, errOff int) error {
	if (c.effOpts & optUTF) == 0 {
		if val > 0xFF {
			return &CompileError{
				Code:    CompileErrCharacterValueTooLarge,
				Offset:  errOff,
				Message: `character code point value in \x{} or \o{} is too large for 8-bit non-UTF mode`,
			}
		}
		return nil
	}
	if val > 0x10FFFF {
		return &CompileError{
			Code:    CompileErrCharacterValueTooLarge,
			Offset:  errOff,
			Message: "invalid Unicode code point in escape",
		}
	}
	return c.validateSurrogateCodePoint(uint64(val), errOff)
}

func escapeFailedForward(pat []byte, pos int, utf bool) int {
	if pos >= len(pat) {
		return pos
	}
	if utf && pat[pos] >= 0x80 {
		_, sz := utf8.DecodeRune(pat[pos:])
		if sz > 0 {
			return pos + sz
		}
	}
	return pos + 1
}

type outsideEscapeKind uint8

const (
	outEscChar outsideEscapeKind = iota + 1
	outEscUB
	outEscAnchor
	outEscTableProp
	outEscUCPProp
	outEscBSR
	outEscDotNonNL
	outEscAnyByte
	outEscBackslashK
	outEscExtUni
	outEscBackrefNum
	outEscGK
	outEscEmpty
)

type outsideEscapeResult struct {
	kind       outsideEscapeKind
	nextPos    int
	repeatable bool
	cpVal      uint32
	anchor     uint16
	tableProp  uint16
	propType   uint16
	propData   uint16
	negated    bool
	groupNum   uint32
	errOff     int
	gkRes      gkEscapeResult
}

func (c *compilerState) scanEscapeOutsideClass(slashPos int, bracount uint32, curOpts compileOption, curXOpts extraCompileOption) (outsideEscapeResult, error) {
	pat := c.pat
	utf := (c.effOpts & optUTF) != 0
	ucpMode := (c.effOpts & optUCP) != 0
	badIsLit := (curXOpts & extraBadEscapeIsLiteral) != 0
	pos := slashPos + 1
	if pos >= len(pat) {
		if badIsLit {
			return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: '\\'}, nil
		}
		return outsideEscapeResult{}, &CompileError{
			Code:    CompileErrEndBackslash,
			Offset:  pos,
			Message: `\ at end of pattern`,
		}
	}
	escPos := pos
	esc := pat[pos]
	if utf && esc >= 0x80 {
		r, sz := utf8.DecodeRune(pat[pos:])
		return outsideEscapeResult{kind: outEscChar, nextPos: pos + sz, repeatable: true, cpVal: uint32(r)}, nil
	}
	pos++

	checkCP := func(val uint32, next int) (outsideEscapeResult, error) {
		if err := c.validateEscapedCodePoint(val, next); err != nil {
			if badIsLit {
				return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: uint32(esc)}, nil
			}
			return outsideEscapeResult{}, err
		}
		return outsideEscapeResult{kind: outEscChar, nextPos: next, repeatable: true, cpVal: val}, nil
	}

	switch esc {
	case 'E':
		return outsideEscapeResult{kind: outEscEmpty, nextPos: pos, repeatable: false}, nil

	case 'a':
		return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: '\a'}, nil
	case 'e':
		return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: 0x1B}, nil
	case 'f':
		return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: '\f'}, nil
	case 'n':
		return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: '\n'}, nil
	case 'r':
		ch := uint32('\r')
		if (curXOpts & extraEscapedCrIsLf) != 0 {
			ch = '\n'
		}
		return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: ch}, nil
	case 't':
		return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: '\t'}, nil

	case 'c':
		b, nextPos, err := parseControlEscape(pat, pos, utf, badIsLit)
		if err != nil {
			return outsideEscapeResult{}, err
		}
		return outsideEscapeResult{kind: outEscChar, nextPos: nextPos, repeatable: true, cpVal: uint32(b)}, nil

	case 'A':
		return outsideEscapeResult{kind: outEscAnchor, nextPos: pos, repeatable: false, anchor: anchorSOL}, nil
	case 'z':
		return outsideEscapeResult{kind: outEscAnchor, nextPos: pos, repeatable: false, anchor: anchorEOS}, nil
	case 'Z':
		return outsideEscapeResult{kind: outEscAnchor, nextPos: pos, repeatable: false, anchor: anchorEODN}, nil
	case 'G':
		return outsideEscapeResult{kind: outEscAnchor, nextPos: pos, repeatable: false, anchor: anchorStartG}, nil
	case 'b':
		ak := anchorWordBound
		if ucpMode && (curXOpts&extraASCIIBSW) == 0 {
			ak = anchorUCPWordBound
		}
		return outsideEscapeResult{kind: outEscAnchor, nextPos: pos, repeatable: false, anchor: ak}, nil
	case 'B':
		ak := anchorNotWordBound
		if ucpMode && (curXOpts&extraASCIIBSW) == 0 {
			ak = anchorNotUCPWordBound
		}
		return outsideEscapeResult{kind: outEscAnchor, nextPos: pos, repeatable: false, anchor: ak}, nil

	case 'd', 'D':
		neg := esc == 'D'
		if ucpMode && (curXOpts&extraASCIIBSD) == 0 {
			return outsideEscapeResult{kind: outEscUCPProp, nextPos: pos, repeatable: true, propType: ucp.PTPC, propData: ucp.UcpNd, negated: neg}, nil
		}
		return outsideEscapeResult{kind: outEscTableProp, nextPos: pos, repeatable: true, tableProp: propDigit, negated: neg}, nil
	case 's', 'S':
		neg := esc == 'S'
		if ucpMode && (curXOpts&extraASCIIBSS) == 0 {
			return outsideEscapeResult{kind: outEscUCPProp, nextPos: pos, repeatable: true, propType: ucp.PTPXSpace, propData: 0, negated: neg}, nil
		}
		return outsideEscapeResult{kind: outEscTableProp, nextPos: pos, repeatable: true, tableProp: propSpace, negated: neg}, nil
	case 'w', 'W':
		neg := esc == 'W'
		if ucpMode && (curXOpts&extraASCIIBSW) == 0 {
			return outsideEscapeResult{kind: outEscUCPProp, nextPos: pos, repeatable: true, propType: ucp.PTWord, propData: 0, negated: neg}, nil
		}
		return outsideEscapeResult{kind: outEscTableProp, nextPos: pos, repeatable: true, tableProp: propWord, negated: neg}, nil
	case 'h', 'H':
		return outsideEscapeResult{kind: outEscTableProp, nextPos: pos, repeatable: true, tableProp: propHSpace, negated: esc == 'H'}, nil
	case 'v', 'V':
		return outsideEscapeResult{kind: outEscTableProp, nextPos: pos, repeatable: true, tableProp: propVSpace, negated: esc == 'V'}, nil

	case 'R':
		return outsideEscapeResult{kind: outEscBSR, nextPos: pos, repeatable: true}, nil
	case 'N':
		if pos < len(pat) && pat[pos] == '{' {
			q := pos + 1
			for q < len(pat) && (pat[q] == ' ' || pat[q] == '\t') {
				q++
			}
			if q+1 < len(pat) && pat[q] == 'U' && pat[q+1] == '+' {
				val, nextPos, err := c.parseBracedUnicodeEscape(q + 2)
				if err != nil {
					if badIsLit {
						return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: 'N'}, nil
					}
					return outsideEscapeResult{}, err
				}
				return checkCP(val, nextPos)
			}
			_, _, _, validBrace, qErr := c.tryParseBracedQuantifier(pos)
			if qErr != nil {
				if badIsLit {
					return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: 'N'}, nil
				}
				if ce, ok := qErr.(*CompileError); ok {
					ce.Offset = pos
				}
				return outsideEscapeResult{}, qErr
			}
			if !validBrace {
				if badIsLit {
					return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: 'N'}, nil
				}
				return outsideEscapeResult{}, &CompileError{
					Code:    CompileErrUnsupportedEscapeSequence,
					Offset:  pos + 1,
					Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
				}
			}
		}
		// \N matches any single non-newline character (ignoring optDotAll).
		return outsideEscapeResult{kind: outEscDotNonNL, nextPos: pos, repeatable: true}, nil

	case 'C':
		if (c.effOpts & optNeverBackslashC) != 0 {
			if badIsLit {
				return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: 'C'}, nil
			}
			return outsideEscapeResult{}, &CompileError{
				Code:    CompileErrUsingBackslashCDisabled,
				Offset:  escPos + 1,
				Message: `using \C is disabled by NeverBackslashC`,
			}
		}
		return outsideEscapeResult{kind: outEscAnyByte, nextPos: pos, repeatable: true, errOff: escPos + 1}, nil

	case 'K':
		return outsideEscapeResult{kind: outEscBackslashK, nextPos: pos, repeatable: false}, nil

	case 'X':
		return outsideEscapeResult{kind: outEscExtUni, nextPos: pos, repeatable: true, errOff: escPos + 1}, nil

	case 'p', 'P':
		ptype, pdata, propNeg, nextPos, propErr := parseUCPProperty(pat, pos, utf)
		if propErr != nil {
			if badIsLit {
				return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: uint32(esc)}, nil
			}
			return outsideEscapeResult{}, propErr
		}
		if esc == 'P' {
			propNeg = !propNeg
		}
		if (curOpts&optCaseless) != 0 && ptype == ucp.PTPC && (pdata == ucp.UcpLu || pdata == ucp.UcpLl || pdata == ucp.UcpLt) {
			ptype = ucp.PTLamp
			pdata = 0
		}
		return outsideEscapeResult{kind: outEscUCPProp, nextPos: nextPos, repeatable: true, propType: ptype, propData: pdata, negated: propNeg}, nil

	case 'k', 'g':
		gkRes, err := c.parseEscapeGKSpec(esc, pos, bracount, badIsLit)
		if err != nil {
			return outsideEscapeResult{}, err
		}
		if gkRes.kind == gkLiteralEsc {
			return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: uint32(esc)}, nil
		}
		return outsideEscapeResult{kind: outEscGK, nextPos: gkRes.nextPos, repeatable: true, gkRes: gkRes}, nil

	case 'o':
		val, nextPos, err := c.parseBracedOctal(pos)
		if err != nil {
			if badIsLit {
				return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: 'o'}, nil
			}
			return outsideEscapeResult{}, err
		}
		return checkCP(val, nextPos)

	case 'x':
		val, isLit, nextPos, err := c.parseHexEscape(pos, (curOpts&optAltBsUX) != 0 || (curXOpts&extraAltBsUX) != 0)
		if err != nil {
			if badIsLit {
				return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: 'x'}, nil
			}
			return outsideEscapeResult{}, err
		}
		if isLit {
			return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: 'x'}, nil
		}
		return checkCP(val, nextPos)

	case 'u':
		altBsUX := (curOpts&optAltBsUX) != 0 || (curXOpts&extraAltBsUX) != 0
		if !altBsUX {
			if !badIsLit {
				return outsideEscapeResult{}, &CompileError{
					Code:    CompileErrUnsupportedEscapeSequence,
					Offset:  pos,
					Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
				}
			}
			return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: 'u'}, nil
		}
		val, isLit, isUB, nextPos, err := c.parseAltBsUXEscapeU(pos, false, curXOpts)
		if err != nil {
			if badIsLit {
				return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: 'u'}, nil
			}
			return outsideEscapeResult{}, err
		}
		if isUB {
			return outsideEscapeResult{kind: outEscUB, nextPos: nextPos, repeatable: true}, nil
		}
		if isLit {
			return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: 'u'}, nil
		}
		return checkCP(val, nextPos)

	case 'U':
		altBsUX := (curOpts&optAltBsUX) != 0 || (curXOpts&extraAltBsUX) != 0
		if !altBsUX && !badIsLit {
			return outsideEscapeResult{}, &CompileError{
				Code:    CompileErrUnsupportedEscapeSequence,
				Offset:  pos,
				Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
			}
		}
		return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: 'U'}, nil

	case 'F', 'l', 'L':
		if !badIsLit {
			return outsideEscapeResult{}, &CompileError{
				Code:    CompileErrUnsupportedEscapeSequence,
				Offset:  pos,
				Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
			}
		}
		return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: uint32(esc)}, nil

	case '0':
		var val uint32
		digits := 0
		for digits < 2 && pos < len(pat) && pat[pos] >= '0' && pat[pos] <= '7' {
			val = val*8 + uint32(pat[pos]-'0')
			pos++
			digits++
		}
		if (curXOpts&extraNoBs0) != 0 && val == 0 && digits == 0 {
			if badIsLit {
				return outsideEscapeResult{kind: outEscChar, nextPos: escPos + 1, repeatable: true, cpVal: '0'}, nil
			}
			return outsideEscapeResult{}, &CompileError{
				Code:    CompileErrNoBs0,
				Offset:  pos,
				Message: `octal digit missing after \0 (PCRE2_EXTRA_NO_BS0 is set)`,
			}
		}
		return checkCP(val, pos)

	case '1', '2', '3', '4', '5', '6', '7', '8', '9':
		isBackref, isLitEsc, grpNum, octVal, nextPos, err := c.classifyNonZeroDigitEscape(esc, escPos, pos, bracount, curXOpts, utf, badIsLit)
		if err != nil {
			return outsideEscapeResult{}, err
		}
		if isLitEsc {
			return outsideEscapeResult{kind: outEscChar, nextPos: nextPos, repeatable: true, cpVal: octVal}, nil
		}
		if isBackref {
			return outsideEscapeResult{kind: outEscBackrefNum, nextPos: nextPos, repeatable: true, groupNum: grpNum, errOff: nextPos}, nil
		}
		return checkCP(octVal, nextPos)

	default:
		if isASCIIAlpha(esc) && !badIsLit {
			return outsideEscapeResult{}, &CompileError{
				Code:    CompileErrUnknownEscape,
				Offset:  pos,
				Message: fmt.Sprintf(`unrecognized character %q follows \`, esc),
			}
		}
		return outsideEscapeResult{kind: outEscChar, nextPos: pos, repeatable: true, cpVal: uint32(esc)}, nil
	}
}

func (p *parserPass2) parseEscapeOutsideClass(curOpts compileOption, curXOpts extraCompileOption) (*astNode, *astNode, error) {
	escRes, err := p.c.scanEscapeOutsideClass(p.pos, p.nextGroup, curOpts, curXOpts)
	if err != nil {
		return nil, nil, err
	}
	p.pos = escRes.nextPos

	switch escRes.kind {
	case outEscEmpty:
		return nil, nil, nil
	case outEscChar:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		return p.c.makeCharNode(rune(escRes.cpVal), curOpts, curXOpts), nil, nil
	case outEscUB:
		if err := p.c.chargeMemory(2*astNodeBytes + 2*wordBytes); err != nil {
			return nil, nil, err
		}
		return p.c.makeCharNode('u', curOpts, curXOpts), p.c.makeCharNode('{', curOpts, curXOpts), nil
	case outEscAnchor:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		return p.c.newASTNode(astNode{kind: astAnchor, anchor: escRes.anchor}), nil, nil
	case outEscTableProp:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		var fl uint8
		if escRes.negated {
			fl |= flagNegated
		}
		return p.c.newASTNode(astNode{kind: astProp, prop: escRes.tableProp, flags: fl}), nil, nil
	case outEscUCPProp:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		var fl uint8
		if escRes.negated {
			fl |= flagNegated
		}
		return p.c.newASTNode(astNode{kind: astUCPProp, prop: escRes.propType, propVal: escRes.propData, flags: fl}), nil, nil
	case outEscBSR:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		return p.c.newASTNode(astNode{kind: astBSR}), nil, nil
	case outEscDotNonNL:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		return p.c.newASTNode(astNode{kind: astDot, flags: 0}), nil, nil
	case outEscAnyByte:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		return p.c.newASTNode(astNode{kind: astAnyByte, openOffset: escRes.errOff}), nil, nil
	case outEscBackslashK:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		p.c.hasBsK = true
		return p.c.newASTNode(astNode{kind: astBackslashK}), nil, nil
	case outEscExtUni:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		return p.c.newASTNode(astNode{kind: astExtUni, openOffset: escRes.errOff}), nil, nil
	case outEscBackrefNum:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		return p.makeBackrefNode(escRes.groupNum, "", escRes.errOff, curOpts, curXOpts), nil, nil
	case outEscGK:
		if err := p.c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, nil, err
		}
		switch escRes.gkRes.kind {
		case gkBackrefNum:
			return p.makeBackrefNode(escRes.gkRes.groupNum, "", escRes.gkRes.errOff, curOpts, curXOpts), nil, nil
		case gkBackrefName:
			return p.makeBackrefNode(0, escRes.gkRes.name, escRes.gkRes.errOff, curOpts, curXOpts), nil, nil
		case gkSubroutineNum:
			p.c.hasSubroutine = true
			return p.c.newASTNode(astNode{
				kind:       astSubroutine,
				groupNum:   escRes.gkRes.groupNum,
				openOffset: escRes.gkRes.errOff,
			}), nil, nil
		case gkSubroutineName:
			p.c.hasSubroutine = true
			return p.c.newASTNode(astNode{
				kind:       astSubroutine,
				refName:    escRes.gkRes.name,
				openOffset: escRes.gkRes.errOff,
			}), nil, nil
		}
	}
	return nil, nil, &CompileError{
		Code:    CompileErrInternalUnexpectedRepeat,
		Offset:  p.pos,
		Message: "internal error in escape sequence",
	}
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func (c *compilerState) parseBracedOctal(pos int) (uint32, int, error) {
	pat := c.pat
	utf := (c.effOpts & optUTF) != 0
	if pos >= len(pat) || pat[pos] != '{' {
		return 0, pos, &CompileError{
			Code:    CompileErrMissingBraceAfterO,
			Offset:  pos,
			Message: `missing opening brace after \o`,
		}
	}
	pos++ // skip '{'
	for pos < len(pat) && (pat[pos] == ' ' || pat[pos] == '\t') {
		pos++
	}
	if pos >= len(pat) || pat[pos] == '}' {
		return 0, pos, &CompileError{
			Code:    CompileErrDigitsMissingInXBrace,
			Offset:  pos,
			Message: `digits missing in \o{}`,
		}
	}
	var val uint64
	overflow := false
	maxVal := uint64(0xFF)
	if utf {
		maxVal = 0x10FFFF
	}
	for pos < len(pat) && pat[pos] >= '0' && pat[pos] <= '7' {
		d := uint64(pat[pos] - '0')
		pos++
		if val == 0 && d == 0 {
			continue
		}
		val = (val << 3) + d
		if val > maxVal {
			overflow = true
			break
		}
	}
	for pos < len(pat) && (pat[pos] == ' ' || pat[pos] == '\t') {
		pos++
	}
	if overflow {
		for pos < len(pat) && pat[pos] >= '0' && pat[pos] <= '7' {
			pos++
		}
		return 0, pos, &CompileError{
			Code:    CompileErrCharacterValueTooLarge,
			Offset:  pos,
			Message: `character code point value in \o{} is too large`,
		}
	}
	if err := c.validateSurrogateCodePoint(val, pos); err != nil {
		return 0, pos, err
	}
	if pos < len(pat) && pat[pos] == '}' {
		pos++
		return uint32(val), pos, nil
	}
	return 0, pos, &CompileError{
		Code:    CompileErrInvalidOctalEscape,
		Offset:  escapeFailedForward(pat, pos, utf),
		Message: `non-octal character in \o{} (closing brace missing?)`,
	}
}

func (c *compilerState) parseHexEscape(pos int, altBsUX bool) (uint32, bool, int, error) {
	pat := c.pat
	if altBsUX {
		if pos+1 < len(pat) {
			h0, ok0 := hexDigit(pat[pos])
			h1, ok1 := hexDigit(pat[pos+1])
			if ok0 && ok1 {
				return (uint32(h0) << 4) | uint32(h1), false, pos + 2, nil
			}
		}
		return 0, true, pos, nil
	}
	if pos < len(pat) && pat[pos] == '{' {
		pos++ // skip '{'
		for pos < len(pat) && (pat[pos] == ' ' || pat[pos] == '\t') {
			pos++
		}
		val, nextPos, err := c.parseBracedHexDigits(pos)
		return val, false, nextPos, err
	}
	// \xhh (1 or 2 hex digits; 0 hex digits is CompileErrDigitsMissingInXBrace in PCRE2 10.49)
	if pos >= len(pat) {
		return 0, false, pos, &CompileError{
			Code:    CompileErrDigitsMissingInXBrace,
			Offset:  pos,
			Message: `digits missing after \x`,
		}
	}
	hv0, ok0 := hexDigit(pat[pos])
	if !ok0 {
		return 0, false, pos, &CompileError{
			Code:    CompileErrDigitsMissingInXBrace,
			Offset:  pos,
			Message: `digits missing after \x`,
		}
	}
	pos++
	val := uint32(hv0)
	if pos < len(pat) {
		if hv1, ok1 := hexDigit(pat[pos]); ok1 {
			val = (val << 4) | uint32(hv1)
			pos++
		}
	}
	return val, false, pos, nil
}

func (c *compilerState) parseBracedHexDigits(pos int) (uint32, int, error) {
	pat := c.pat
	utf := (c.effOpts & optUTF) != 0
	if pos >= len(pat) || pat[pos] == '}' {
		return 0, pos, &CompileError{
			Code:    CompileErrDigitsMissingInXBrace,
			Offset:  pos,
			Message: `digits missing in \x{} or \N{U+}`,
		}
	}
	var val uint64
	overflow := false
	maxVal := uint64(0xFF)
	if utf {
		maxVal = 0x10FFFF
	}
	for pos < len(pat) {
		hv, ok := hexDigit(pat[pos])
		if !ok {
			break
		}
		pos++
		if val == 0 && hv == 0 {
			continue
		}
		val = (val << 4) | uint64(hv)
		if val > maxVal {
			overflow = true
			break
		}
	}
	for pos < len(pat) && (pat[pos] == ' ' || pat[pos] == '\t') {
		pos++
	}
	if overflow {
		for pos < len(pat) {
			if _, ok := hexDigit(pat[pos]); !ok {
				break
			}
			pos++
		}
		return 0, pos, &CompileError{
			Code:    CompileErrCharacterValueTooLarge,
			Offset:  pos,
			Message: `character code point value in \x{} is too large`,
		}
	}
	if err := c.validateSurrogateCodePoint(val, pos); err != nil {
		return 0, pos, err
	}
	if pos < len(pat) && pat[pos] == '}' {
		pos++
		return uint32(val), pos, nil
	}
	return 0, pos, &CompileError{
		Code:    CompileErrNonHexCharacterInXBrace,
		Offset:  escapeFailedForward(pat, pos, utf),
		Message: `non-hex character in \x{} (closing brace missing?)`,
	}
}

func (c *compilerState) parseBracedUnicodeEscape(hexStartPos int) (uint32, int, error) {
	pat := c.pat
	utf := (c.effOpts & optUTF) != 0
	pos := hexStartPos
	if !utf {
		for pos < len(pat) {
			if _, ok := hexDigit(pat[pos]); !ok {
				break
			}
			pos++
		}
		for pos < len(pat) && (pat[pos] == ' ' || pat[pos] == '\t') {
			pos++
		}
		if pos < len(pat) && pat[pos] == '}' {
			pos++
		}
		return 0, pos, &CompileError{
			Code:    CompileErrBackslashNURequiresUTF,
			Offset:  pos,
			Message: `\N{U+dddd} is supported only in Unicode (UTF) mode`,
		}
	}
	return c.parseBracedHexDigits(pos)
}

func (c *compilerState) parseAltBsUXEscapeU(pos int, inClass bool, curXOpts extraCompileOption) (val uint32, isLit bool, isUB bool, nextPos int, err error) {
	pat := c.pat
	utf := (c.effOpts & optUTF) != 0
	if pos >= len(pat) {
		return 0, true, false, pos, nil
	}
	if pat[pos] == '{' && (curXOpts&extraAltBsUX) != 0 {
		hptr := pos + 1
		var cc uint64
		for hptr < len(pat) {
			hv, ok := hexDigit(pat[hptr])
			if !ok {
				break
			}
			if (cc & 0xF0000000) != 0 {
				return 0, false, false, pos, &CompileError{
					Code:    CompileErrCharCodeDisallowedInNonUTF,
					Offset:  hptr,
					Message: `character code point value in \u.... sequence is too large`,
				}
			}
			cc = (cc << 4) | uint64(hv)
			hptr++
		}
		if hptr == pos+1 || hptr >= len(pat) || pat[hptr] != '}' {
			if inClass {
				return 0, true, false, pos, nil
			}
			return 0, false, true, pos + 1, nil
		}
		pos = hptr + 1
		if utf {
			if cc > 0x10FFFF {
				return 0, false, false, pos, &CompileError{
					Code:    CompileErrCharCodeDisallowedInNonUTF,
					Offset:  pos,
					Message: `character code point value in \u.... sequence is too large`,
				}
			}
			if err := c.validateSurrogateCodePoint(cc, pos); err != nil {
				return 0, false, false, pos, err
			}
		} else if cc > 0xFF {
			return 0, false, false, pos, &CompileError{
				Code:    CompileErrCharCodeDisallowedInNonUTF,
				Offset:  pos,
				Message: `character code point value in \u.... sequence is too large`,
			}
		}
		return uint32(cc), false, false, pos, nil
	}
	if pos+3 >= len(pat) {
		return 0, true, false, pos, nil
	}
	h0, ok0 := hexDigit(pat[pos])
	h1, ok1 := hexDigit(pat[pos+1])
	h2, ok2 := hexDigit(pat[pos+2])
	h3, ok3 := hexDigit(pat[pos+3])
	if !ok0 || !ok1 || !ok2 || !ok3 {
		return 0, true, false, pos, nil
	}
	pos += 4
	cc := (uint32(h0) << 12) | (uint32(h1) << 8) | (uint32(h2) << 4) | uint32(h3)
	if utf {
		if err := c.validateSurrogateCodePoint(uint64(cc), pos); err != nil {
			return 0, false, false, pos, err
		}
	} else if cc > 0xFF {
		return 0, false, false, pos, &CompileError{
			Code:    CompileErrCharCodeDisallowedInNonUTF,
			Offset:  pos,
			Message: `character code point value in \u.... sequence is too large`,
		}
	}
	return cc, false, false, pos, nil
}

func hexDigit(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func (p *parserPass2) parseCharClass(curOpts compileOption, curXOpts extraCompileOption) (*astNode, error) {
	p.pos++ // skip '['
	mode := classModeNormal
	if (curOpts & optAltExtendedClass) != 0 {
		mode = classModeAltExt
	}
	return p.parseExtendedCharClass(mode, curOpts, curXOpts)
}

func (p *parserPass2) addClassEscapeShorthand(bitset *[32]byte, xranges *[]xclassRange, xprops *[]xclassProp, esc byte, curXOpts extraCompileOption) {
	utf := (p.c.effOpts & optUTF) != 0
	ucpMode := (p.c.effOpts & optUCP) != 0
	tbl := p.c.tables

	addProp := func(ptype, pdata uint16, neg bool) {
		ucp.OrLatin1PropertyBitmap(bitset, ptype, pdata, neg)
		if utf {
			*xprops = append(*xprops, xclassProp{ptype: ptype, pdata: pdata, negated: neg})
		}
	}

	addRange := func(start, end rune) {
		if start < 256 {
			endBit := min(end, 255)
			for c := start; c <= endBit; c++ {
				b := byte(c)
				bitset[b>>3] |= 1 << (b & 7)
			}
		}
		if utf && end >= 256 {
			rStart := max(start, 256)
			*xranges = append(*xranges, xclassRange{start: rStart, end: end})
		}
	}

	switch esc {
	case 'd', 'D':
		if ucpMode && (curXOpts&extraASCIIBSD) == 0 {
			addProp(ucp.PTPC, ucp.UcpNd, esc == 'D')
			return
		}
		tbl.orCBits(bitset, cbitDigit, esc == 'D')
		if esc == 'D' && utf {
			addRange(0x100, 0x10FFFF)
		}

	case 's', 'S':
		if ucpMode && (curXOpts&extraASCIIBSS) == 0 {
			addProp(ucp.PTPXSpace, 0, esc == 'S')
			return
		}
		tbl.orCBits(bitset, cbitSpace, esc == 'S')
		if esc == 'S' && utf {
			addRange(0x100, 0x10FFFF)
		}

	case 'w', 'W':
		if ucpMode && (curXOpts&extraASCIIBSW) == 0 {
			addProp(ucp.PTWord, 0, esc == 'W')
			return
		}
		tbl.orCBits(bitset, cbitWord, esc == 'W')
		if esc == 'W' && utf {
			addRange(0x100, 0x10FFFF)
		}

	case 'h':
		addRange(0x09, 0x09)
		addRange(0x20, 0x20)
		addRange(0xA0, 0xA0)
		if utf {
			addRange(0x1680, 0x1680)
			addRange(0x180E, 0x180E)
			addRange(0x2000, 0x200A)
			addRange(0x202F, 0x202F)
			addRange(0x205F, 0x205F)
			addRange(0x3000, 0x3000)
		}

	case 'H':
		addRange(0x00, 0x08)
		addRange(0x0A, 0x1F)
		addRange(0x21, 0x9F)
		if utf {
			addRange(0xA1, 0x167F)
			addRange(0x1681, 0x180D)
			addRange(0x180F, 0x1FFF)
			addRange(0x200B, 0x202E)
			addRange(0x2030, 0x205E)
			addRange(0x2060, 0x2FFF)
			addRange(0x3001, 0x10FFFF)
		} else {
			addRange(0xA1, 0xFF)
		}

	case 'v':
		addRange(0x0A, 0x0D)
		addRange(0x85, 0x85)
		if utf {
			addRange(0x2028, 0x2029)
		}

	case 'V':
		addRange(0x00, 0x09)
		addRange(0x0E, 0x84)
		if utf {
			addRange(0x86, 0x2027)
			addRange(0x202A, 0x10FFFF)
		} else {
			addRange(0x86, 0xFF)
		}
	}
}

func (p *parserPass2) addPOSIXClass(bitset *[32]byte, xranges *[]xclassRange, xprops *[]xclassProp, spec string, errOffset int, curOpts compileOption, curXOpts extraCompileOption) error {
	neg := false
	if len(spec) > 0 && spec[0] == '^' {
		neg = true
		spec = spec[1:]
	}
	utf := (p.c.effOpts & optUTF) != 0
	ucpMode := (p.c.effOpts & optUCP) != 0
	tbl := p.c.tables
	caseless := (curOpts & optCaseless) != 0

	if spec == "blank" && ucpMode && (curXOpts&extraASCIIPOSIX) == 0 {
		esc := byte('h')
		if neg {
			esc = 'H'
		}
		p.addClassEscapeShorthand(bitset, xranges, xprops, esc, curXOpts)
		return nil
	}

	if ucpMode && (curXOpts&extraASCIIPOSIX) == 0 && spec != "ascii" &&
		!((curXOpts&extraASCIIDigit) != 0 && (spec == "digit" || spec == "xdigit")) {
		var ptype, pdata uint16
		var ok bool
		switch spec {
		case "alpha":
			ptype, pdata, ok = ucp.PTGC, ucp.UcpL, true
		case "alnum":
			ptype, pdata, ok = ucp.PTAlnum, 0, true
		case "cntrl":
			ptype, pdata, ok = ucp.PTPC, ucp.UcpCc, true
		case "digit":
			ptype, pdata, ok = ucp.PTPC, ucp.UcpNd, true
		case "graph":
			ptype, pdata, ok = ucp.PTPXGraph, 0, true
		case "lower":
			ptype, pdata, ok = ucp.PTPC, ucp.UcpLl, true
		case "print":
			ptype, pdata, ok = ucp.PTPXPrint, 0, true
		case "punct":
			ptype, pdata, ok = ucp.PTPXPunct, 0, true
		case "space":
			ptype, pdata, ok = ucp.PTPXSpace, 0, true
		case "upper":
			ptype, pdata, ok = ucp.PTPC, ucp.UcpLu, true
		case "word":
			ptype, pdata, ok = ucp.PTWord, 0, true
		case "xdigit":
			ptype, pdata, ok = ucp.PTPXXDigit, 0, true
		}
		if ok {
			ucp.OrLatin1PropertyBitmap(bitset, ptype, pdata, neg)
			if utf {
				*xprops = append(*xprops, xclassProp{ptype: ptype, pdata: pdata, negated: neg})
			}
			return nil
		}
	}

	if !tbl.orPOSIXClass(bitset, spec, caseless, neg) {
		return &CompileError{
			Code:    CompileErrUnknownPOSIXClass,
			Offset:  errOffset,
			Message: fmt.Sprintf("unknown POSIX class name %q", spec),
		}
	}
	if neg && utf {
		*xranges = append(*xranges, xclassRange{start: 0x100, end: 0x10FFFF})
	}
	return nil
}

type classModeState uint8

const (
	classModeNormal      classModeState = 0
	classModeAltExt      classModeState = 1
	classModePerlExt     classModeState = 2
	classModePerlExtLeaf classModeState = 3
)

type classRangeState uint8

const (
	classRangeNo classRangeState = iota
	classRangeStarted
	classRangeForbidNo
	classRangeForbidStarted
	classRangeOKEscaped
	classRangeOKLiteral
)

type classOpState uint8

const (
	classOpEmpty classOpState = iota
	classOpOperand
	classOpOperator
)

type eclassTokKind uint8

const (
	eclassTokClass eclassTokKind = iota + 1
	eclassTokEmpty
	eclassTokEnd
	eclassTokOr
	eclassTokAnd
	eclassTokXor
	eclassTokSub
	eclassTokNot
	eclassTokChar
	eclassTokRange
	eclassTokEsc
	eclassTokProp
	eclassTokPOSIX
)

type eclassToken struct {
	kind      eclassTokKind
	negated   bool
	isEClass  bool
	ch        rune
	esc       byte
	ptype     uint16
	pdata     uint16
	posixSpec string
	errOffset int
}

func (c *compilerState) tokenizeCharClass(pos int, initMode classModeState, curOpts compileOption, curXOpts extraCompileOption, emitTokens bool) ([]eclassToken, int, error) {
	const eclassNestLimit = 15
	pat := c.pat
	utf := (c.effOpts & optUTF) != 0
	caseless := (curOpts & optCaseless) != 0
	ptr := pos
	ch := rune('[')
	classMode := initMode
	classDepthM1 := -1
	classMaxDepthM1 := -1
	rangeState := classRangeNo
	var rangeStartCh rune
	var rangeForbidPtr int
	opState := classOpEmpty
	classStartIdx := -1
	inEscQ := false
	var classOpUsed [eclassNestLimit]byte
	var tokens []eclassToken
	if emitTokens {
		tokens = c.eclassTokBuf[:0]
	}

	pushToken := func(tok eclassToken) error {
		if !emitTokens {
			return nil
		}
		if err := c.chargeMemory(bytesPerEClassToken); err != nil {
			return err
		}
		tokens = append(tokens, tok)
		c.eclassTokBuf = tokens
		if len(tokens) > c.eclassTokHigh {
			c.eclassTokHigh = len(tokens)
		}
		return nil
	}

	readNextChar := func() rune {
		if utf && pat[ptr] >= 0x80 {
			r, sz := utf8.DecodeRune(pat[ptr:])
			ptr += sz
			return r
		}
		r := rune(pat[ptr])
		ptr++
		return r
	}

	for {
		if err := c.chargeWork(1); err != nil {
			return nil, 0, err
		}
		charIsLiteral := true

		if inEscQ {
			if ch == '\\' && ptr < len(pat) && pat[ptr] == 'E' {
				inEscQ = false
				ptr++
				goto classContinue
			}
			if classMode == classModePerlExt {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassUnexpectedChar,
					Offset:  ptr,
					Message: "unexpected character in (?[...]) extended character class",
				}
			}
			goto classLiteral
		}

		if (ch == ' ' || ch == '\t') && ((curOpts&optExtendedMore) != 0 || classMode >= classModePerlExt) {
			goto classContinue
		}

		if classDepthM1 >= 0 && ch == '[' && len(pat)-ptr >= 3 &&
			(pat[ptr] == ':' || pat[ptr] == '.' || pat[ptr] == '=') {
			if endPos, ok := checkPosixSyntax(pat, ptr); ok {
				posixEnd := endPos + 2
				if rangeState == classRangeStarted {
					return nil, 0, &CompileError{
						Code:    CompileErrClassInvalidRange,
						Offset:  posixEnd,
						Message: "invalid range in character class",
					}
				}
				if rangeState == classRangeForbidStarted {
					return nil, 0, &CompileError{
						Code:    CompileErrClassInvalidRange,
						Offset:  rangeForbidPtr,
						Message: "invalid range in character class",
					}
				}
				if opState == classOpOperand && classMode == classModePerlExt {
					return nil, 0, &CompileError{
						Code:    CompileErrEClassUnexpectedExpression,
						Offset:  posixEnd,
						Message: "unexpected expression in (?[...]) extended character class (no preceding operator)",
					}
				}
				if pat[ptr] != ':' {
					return nil, 0, &CompileError{
						Code:    CompileErrPOSIXNoSupportCollation,
						Offset:  posixEnd,
						Message: "POSIX collating elements are not supported",
					}
				}
				posixNeg := false
				nameStart := ptr + 1
				if nameStart < endPos && pat[nameStart] == '^' {
					posixNeg = true
					nameStart++
				}
				posixName := string(pat[nameStart:endPos])
				ptr = posixEnd
				if !isPOSIXClassName(posixName) {
					return nil, 0, &CompileError{
						Code:    CompileErrUnknownPOSIXClass,
						Offset:  posixEnd,
						Message: fmt.Sprintf("unknown POSIX class name %q", posixName),
					}
				}
				rangeState = classRangeForbidNo
				opState = classOpOperand
				if emitTokens {
					spec := posixName
					if posixNeg {
						spec = "^" + posixName
					}
					if err := pushToken(eclassToken{
						kind:      eclassTokPOSIX,
						negated:   posixNeg,
						posixSpec: spec,
						errOffset: posixEnd,
					}); err != nil {
						return nil, 0, err
					}
				}
				goto classContinue
			}
		}

		if (ch == '[' && (classDepthM1 < 0 || classMode == classModeAltExt || classMode == classModePerlExt)) ||
			(ch == '(' && classMode == classModePerlExt) {
			startC := ch
			newClassMode := classMode
			if startC == '[' && classMode == classModePerlExt && classDepthM1 >= 0 {
				newClassMode = classModePerlExtLeaf
			}
			if rangeState == classRangeStarted && emitTokens {
				tokens[len(tokens)-1] = eclassToken{kind: eclassTokChar, ch: '-'}
			}
			if opState == classOpOperand && classMode == classModePerlExt {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassUnexpectedExpression,
					Offset:  ptr,
					Message: "unexpected expression in (?[...]) extended character class (no preceding operator)",
				}
			}
			if classDepthM1 >= eclassNestLimit-1 {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassNestTooDeep,
					Offset:  ptr - 1,
					Message: "extended character class nesting is too deep",
				}
			}
			negateClass := false
			for {
				if err := c.chargeWork(1); err != nil {
					return nil, 0, err
				}
				if ptr >= len(pat) {
					if startC == '(' {
						return nil, 0, &CompileError{
							Code:    CompileErrMissingClosingParenthesis,
							Offset:  ptr,
							Message: "missing terminating )",
						}
					}
					return nil, 0, &CompileError{
						Code:    CompileErrMissingSquareBracket,
						Offset:  ptr,
						Message: "missing terminating ] for character class",
					}
				}
				ch = readNextChar()
				if newClassMode == classModePerlExt {
					break
				} else if ch == '\\' {
					if ptr < len(pat) && pat[ptr] == 'E' {
						ptr++
					} else if len(pat)-ptr >= 3 && pat[ptr] == 'Q' && pat[ptr+1] == '\\' && pat[ptr+2] == 'E' {
						ptr += 3
					} else {
						break
					}
				} else if (ch == ' ' || ch == '\t') && ((curOpts&optExtendedMore) != 0 || newClassMode >= classModePerlExt) {
					continue
				} else if !negateClass && ch == '^' {
					negateClass = true
				} else {
					break
				}
			}
			if ch == ']' && (c.effOpts&optAllowEmptyClass) != 0 && newClassMode < classModePerlExt {
				if emitTokens && classStartIdx >= 0 {
					tokens[classStartIdx].isEClass = true
					classStartIdx = -1
				}
				if err := pushToken(eclassToken{
					kind:    eclassTokEmpty,
					negated: negateClass,
				}); err != nil {
					return nil, 0, err
				}
				if classDepthM1 < 0 {
					break
				}
				rangeState = classRangeNo
				opState = classOpOperand
				goto classContinue
			}
			if emitTokens {
				if classStartIdx >= 0 {
					tokens[classStartIdx].isEClass = true
				}
				classStartIdx = len(tokens)
			}
			if err := pushToken(eclassToken{
				kind:    eclassTokClass,
				negated: negateClass,
			}); err != nil {
				return nil, 0, err
			}
			rangeState = classRangeNo
			opState = classOpEmpty
			classMode = newClassMode
			classDepthM1++
			if classMaxDepthM1 < classDepthM1 {
				classMaxDepthM1 = classDepthM1
			}
			classOpUsed[classDepthM1] = 0
			if ch == ']' && newClassMode != classModePerlExt {
				rangeState = classRangeOKLiteral
				rangeStartCh = ']'
				opState = classOpOperand
				if err := pushToken(eclassToken{kind: eclassTokChar, ch: ']'}); err != nil {
					return nil, 0, err
				}
				goto classContinue
			}
			continue
		}

		if ch == ']' || (ch == ')' && classMode == classModePerlExt) {
			if classMode == classModePerlExt {
				if ch == ']' && classDepthM1 != 0 {
					return nil, 0, &CompileError{
						Code:    CompileErrMissingClosingParenthesis,
						Offset:  ptr - 1,
						Message: "missing terminating )",
					}
				}
				if ch == ')' && classDepthM1 < 1 {
					return nil, 0, &CompileError{
						Code:    CompileErrUnmatchedClosingParenthesis,
						Offset:  ptr,
						Message: "unmatched closing parenthesis",
					}
				}
			}
			if opState == classOpOperator {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassExpectedOperand,
					Offset:  ptr,
					Message: "expected operand after operator in extended character class",
				}
			}
			if classMode == classModePerlExt && opState == classOpEmpty {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassEmptyExpression,
					Offset:  ptr,
					Message: "empty expression in (?[...]) extended character class",
				}
			}
			if rangeState == classRangeStarted && emitTokens {
				tokens[len(tokens)-1] = eclassToken{kind: eclassTokChar, ch: '-'}
			}
			if err := pushToken(eclassToken{kind: eclassTokEnd}); err != nil {
				return nil, 0, err
			}
			classDepthM1--
			if classDepthM1 < 0 {
				if classMode == classModePerlExt {
					if ptr >= len(pat) || pat[ptr] != ')' {
						return nil, 0, &CompileError{
							Code:    CompileErrEClassMissingClosingParen,
							Offset:  ptr,
							Message: "terminating ] with no following closing parenthesis in (?[...",
						}
					}
					ptr++
				}
				break
			}
			rangeState = classRangeNo
			opState = classOpOperand
			if classMode == classModePerlExtLeaf {
				classMode = classModePerlExt
			}
			classStartIdx = -1
			goto classContinue
		}

		if classMode == classModePerlExt && (ch == '+' || ch == '|' || ch == '-' || ch == '&' || ch == '^') {
			if opState != classOpOperand {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassUnexpectedOperator,
					Offset:  ptr,
					Message: "unexpected operator in extended character class (no preceding operand)",
				}
			}
			if emitTokens && classStartIdx >= 0 {
				tokens[classStartIdx].isEClass = true
				classStartIdx = -1
			}
			var opKind eclassTokKind
			switch ch {
			case '+', '|':
				opKind = eclassTokOr
			case '-':
				opKind = eclassTokSub
			case '&':
				opKind = eclassTokAnd
			default:
				opKind = eclassTokXor
			}
			if err := pushToken(eclassToken{kind: opKind}); err != nil {
				return nil, 0, err
			}
			rangeState = classRangeNo
			opState = classOpOperator
			goto classContinue
		}

		if classMode == classModePerlExt && ch == '!' {
			if opState == classOpOperand {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassUnexpectedExpression,
					Offset:  ptr,
					Message: "unexpected expression in (?[...]) extended character class (no preceding operator)",
				}
			}
			if emitTokens && classStartIdx >= 0 {
				tokens[classStartIdx].isEClass = true
				classStartIdx = -1
			}
			if err := pushToken(eclassToken{kind: eclassTokNot}); err != nil {
				return nil, 0, err
			}
			rangeState = classRangeNo
			opState = classOpOperator
			goto classContinue
		}

		if classMode == classModeAltExt && (ch == '|' || ch == '-' || ch == '&' || ch == '~') && ptr < len(pat) && rune(pat[ptr]) == ch {
			ptr++
			if ptr < len(pat) && rune(pat[ptr]) == ch {
				for ptr < len(pat) && rune(pat[ptr]) == ch {
					ptr++
				}
				return nil, 0, &CompileError{
					Code:    CompileErrEClassInvalidOperator,
					Offset:  ptr,
					Message: "invalid operator in extended character class",
				}
			}
			if opState != classOpOperand {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassUnexpectedOperator,
					Offset:  ptr,
					Message: "unexpected operator in extended character class (no preceding operand)",
				}
			}
			if classOpUsed[classDepthM1] != 0 && classOpUsed[classDepthM1] != byte(ch) {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassPrecedenceAmbiguous,
					Offset:  ptr,
					Message: "square brackets needed to clarify operator precedence in extended character class",
				}
			}
			if emitTokens && classStartIdx >= 0 {
				tokens[classStartIdx].isEClass = true
				classStartIdx = -1
			}
			if rangeState == classRangeStarted && emitTokens {
				tokens[len(tokens)-1] = eclassToken{kind: eclassTokChar, ch: '-'}
			}
			var opKind eclassTokKind
			switch ch {
			case '|':
				opKind = eclassTokOr
			case '-':
				opKind = eclassTokSub
			case '&':
				opKind = eclassTokAnd
			default:
				opKind = eclassTokXor
			}
			if err := pushToken(eclassToken{kind: opKind}); err != nil {
				return nil, 0, err
			}
			rangeState = classRangeNo
			opState = classOpOperator
			classOpUsed[classDepthM1] = byte(ch)
			goto classContinue
		}

		if ch == '\\' {
			badIsLit := (curXOpts&extraBadEscapeIsLiteral) != 0 && classMode < classModePerlExt
			if ptr >= len(pat) {
				if badIsLit {
					ch = '\\'
					charIsLiteral = false
					goto classLiteral
				}
				return nil, 0, &CompileError{
					Code:    CompileErrEndBackslash,
					Offset:  ptr,
					Message: `\ at end of pattern`,
				}
			}
			escPos := ptr
			esc := pat[ptr]
			if utf && esc >= 0x80 {
				r, sz := utf8.DecodeRune(pat[ptr:])
				ptr += sz
				ch = r
				charIsLiteral = false
				goto classLiteral
			}
			ptr++

			switch esc {
			case 'Q':
				inEscQ = true
				goto classContinue
			case 'E':
				goto classContinue
			case 'a':
				ch = '\a'
				charIsLiteral = false
				goto classLiteral
			case 'b':
				ch = '\b'
				charIsLiteral = false
				goto classLiteral
			case 'e':
				ch = 0x1B
				charIsLiteral = false
				goto classLiteral
			case 'f':
				ch = '\f'
				charIsLiteral = false
				goto classLiteral
			case 'n':
				ch = '\n'
				charIsLiteral = false
				goto classLiteral
			case 'r':
				ch = '\r'
				if (curXOpts & extraEscapedCrIsLf) != 0 {
					ch = '\n'
				}
				charIsLiteral = false
				goto classLiteral
			case 't':
				ch = '\t'
				charIsLiteral = false
				goto classLiteral
			case 'g', 'k':
				ch = rune(esc)
				charIsLiteral = false
				goto classLiteral
			case 'c':
				b, nextPos, err := parseControlEscape(pat, ptr, utf, badIsLit)
				if err != nil {
					return nil, 0, err
				}
				ptr = nextPos
				ch = rune(b)
				charIsLiteral = false
				goto classLiteral
			case 'o':
				val, nextPos, err := c.parseBracedOctal(ptr)
				ptr = nextPos
				if err != nil {
					if badIsLit {
						ptr = escPos + 1
						ch = 'o'
						charIsLiteral = false
						goto classLiteral
					}
					return nil, 0, err
				}
				ch = rune(val)
				charIsLiteral = false
				goto classLiteral
			case 'x':
				val, isLit, nextPos, err := c.parseHexEscape(ptr, (curOpts&optAltBsUX) != 0 || (curXOpts&extraAltBsUX) != 0)
				ptr = nextPos
				if err != nil {
					if badIsLit {
						ptr = escPos + 1
						ch = 'x'
						charIsLiteral = false
						goto classLiteral
					}
					return nil, 0, err
				}
				if isLit {
					val = 'x'
				}
				ch = rune(val)
				charIsLiteral = false
				goto classLiteral
			case 'u':
				altBsUX := (curOpts&optAltBsUX) != 0 || (curXOpts&extraAltBsUX) != 0
				if !altBsUX {
					if !badIsLit {
						return nil, 0, &CompileError{
							Code:    CompileErrUnsupportedEscapeSequence,
							Offset:  ptr,
							Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
						}
					}
					ch = 'u'
					charIsLiteral = false
					goto classLiteral
				}
				val, isLit, _, nextPos, err := c.parseAltBsUXEscapeU(ptr, true, curXOpts)
				ptr = nextPos
				if err != nil {
					if badIsLit {
						ptr = escPos + 1
						ch = 'u'
						charIsLiteral = false
						goto classLiteral
					}
					return nil, 0, err
				}
				if isLit {
					val = 'u'
				}
				ch = rune(val)
				charIsLiteral = false
				goto classLiteral
			case 'U':
				altBsUX := (curOpts&optAltBsUX) != 0 || (curXOpts&extraAltBsUX) != 0
				if !altBsUX && !badIsLit {
					return nil, 0, &CompileError{
						Code:    CompileErrUnsupportedEscapeSequence,
						Offset:  ptr,
						Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
					}
				}
				ch = 'U'
				charIsLiteral = false
				goto classLiteral
			case 'F', 'l', 'L':
				if !badIsLit {
					return nil, 0, &CompileError{
						Code:    CompileErrUnsupportedEscapeSequence,
						Offset:  ptr,
						Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
					}
				}
				ch = rune(esc)
				charIsLiteral = false
				goto classLiteral
			case '0', '1', '2', '3', '4', '5', '6', '7':
				val := uint32(esc - '0')
				digits := 1
				for digits < 3 && ptr < len(pat) && pat[ptr] >= '0' && pat[ptr] <= '7' {
					val = val*8 + uint32(pat[ptr]-'0')
					ptr++
					digits++
				}
				if esc == '0' && (curXOpts&extraNoBs0) != 0 && val == 0 && digits == 1 {
					if badIsLit {
						ptr = escPos + 1
						ch = '0'
						charIsLiteral = false
						goto classLiteral
					}
					return nil, 0, &CompileError{
						Code:    CompileErrNoBs0,
						Offset:  ptr,
						Message: `octal digit missing after \0 (PCRE2_EXTRA_NO_BS0 is set)`,
					}
				}
				if val > 0xFF {
					if badIsLit {
						ptr = escPos + 1
						ch = rune(esc)
						charIsLiteral = false
						goto classLiteral
					}
					if (curXOpts & extraPythonOctal) != 0 {
						return nil, 0, &CompileError{
							Code:    CompileErrPythonOctalTooBig,
							Offset:  ptr,
							Message: `octal value given by \ddd is greater than \377 (forbidden by PCRE2_EXTRA_PYTHON_OCTAL)`,
						}
					}
					if !utf {
						return nil, 0, &CompileError{
							Code:    CompileErrOctalByteTooBig,
							Offset:  ptr,
							Message: `octal value is greater than \377 in 8-bit non-UTF-8 mode`,
						}
					}
				}
				ch = rune(val)
				charIsLiteral = false
				goto classLiteral
			case '8', '9':
				ch = rune(esc)
				charIsLiteral = false
				goto classLiteral
			case 'd', 'D', 's', 'S', 'w', 'W', 'h', 'H', 'v', 'V':
				if rangeState == classRangeStarted {
					return nil, 0, &CompileError{
						Code:    CompileErrClassInvalidRange,
						Offset:  ptr,
						Message: "invalid range in character class",
					}
				}
				if rangeState == classRangeForbidStarted {
					return nil, 0, &CompileError{
						Code:    CompileErrClassInvalidRange,
						Offset:  rangeForbidPtr,
						Message: "invalid range in character class",
					}
				}
				if opState == classOpOperand && classMode == classModePerlExt {
					return nil, 0, &CompileError{
						Code:    CompileErrEClassUnexpectedExpression,
						Offset:  ptr,
						Message: "unexpected expression in (?[...]) extended character class (no preceding operator)",
					}
				}
				if err := pushToken(eclassToken{kind: eclassTokEsc, esc: esc}); err != nil {
					return nil, 0, err
				}
				rangeState = classRangeForbidNo
				opState = classOpOperand
				goto classContinue
			case 'A', 'G', 'Z', 'z', 'C', 'K', 'B', 'R', 'X':
				return nil, 0, &CompileError{
					Code:    CompileErrEscapeInvalidInClass,
					Offset:  ptr,
					Message: fmt.Sprintf(`\%c is not valid inside a character class`, esc),
				}
			case 'N':
				if ptr < len(pat) && pat[ptr] == '{' {
					q := ptr + 1
					for q < len(pat) && (pat[q] == ' ' || pat[q] == '\t') {
						q++
					}
					if q+1 < len(pat) && pat[q] == 'U' && pat[q+1] == '+' {
						val, nextPos, err := c.parseBracedUnicodeEscape(q + 2)
						ptr = nextPos
						if err != nil {
							if badIsLit {
								ptr = escPos + 1
								ch = 'N'
								charIsLiteral = false
								goto classLiteral
							}
							return nil, 0, err
						}
						ch = rune(val)
						charIsLiteral = false
						goto classLiteral
					}
					if badIsLit {
						ptr = escPos + 1
						ch = 'N'
						charIsLiteral = false
						goto classLiteral
					}
					return nil, 0, &CompileError{
						Code:    CompileErrUnsupportedEscapeSequence,
						Offset:  ptr + 1,
						Message: `PCRE2 does not support \F, \L, \l, \N{name}, \U, or \u`,
					}
				}
				return nil, 0, &CompileError{
					Code:    CompileErrBackslashNInClass,
					Offset:  ptr,
					Message: `\N is not supported in a class`,
				}
			case 'p', 'P':
				ptype, pdata, propNeg, nextPos, propErr := parseUCPProperty(pat, ptr, utf)
				if propErr != nil {
					return nil, 0, propErr
				}
				ptr = nextPos
				if rangeState == classRangeStarted {
					return nil, 0, &CompileError{
						Code:    CompileErrClassInvalidRange,
						Offset:  ptr,
						Message: "invalid range in character class",
					}
				}
				if rangeState == classRangeForbidStarted {
					return nil, 0, &CompileError{
						Code:    CompileErrClassInvalidRange,
						Offset:  rangeForbidPtr,
						Message: "invalid range in character class",
					}
				}
				if opState == classOpOperand && classMode == classModePerlExt {
					return nil, 0, &CompileError{
						Code:    CompileErrEClassUnexpectedExpression,
						Offset:  ptr,
						Message: "unexpected expression in (?[...]) extended character class (no preceding operator)",
					}
				}
				if esc == 'P' {
					propNeg = !propNeg
				}
				if caseless && ptype == ucp.PTPC && (pdata == ucp.UcpLu || pdata == ucp.UcpLl || pdata == ucp.UcpLt) {
					ptype = ucp.PTLamp
					pdata = 0
				}
				if err := pushToken(eclassToken{
					kind:    eclassTokProp,
					ptype:   ptype,
					pdata:   pdata,
					negated: propNeg,
				}); err != nil {
					return nil, 0, err
				}
				rangeState = classRangeForbidNo
				opState = classOpOperand
				goto classContinue
			default:
				if isASCIIAlpha(esc) && !badIsLit {
					return nil, 0, &CompileError{
						Code:    CompileErrUnknownEscape,
						Offset:  ptr,
						Message: fmt.Sprintf(`unrecognized character %q follows \`, esc),
					}
				}
				ch = rune(esc)
				charIsLiteral = false
				goto classLiteral
			}
		}

		if classMode == classModePerlExt {
			return nil, 0, &CompileError{
				Code:    CompileErrEClassUnexpectedChar,
				Offset:  ptr,
				Message: "unexpected character in (?[...]) extended character class",
			}
		}

		if ch == '-' && rangeState >= classRangeOKEscaped {
			if err := pushToken(eclassToken{kind: eclassTokRange}); err != nil {
				return nil, 0, err
			}
			rangeState = classRangeStarted
			goto classContinue
		}

		if ch == '-' && rangeState == classRangeForbidNo {
			if err := pushToken(eclassToken{kind: eclassTokChar, ch: '-'}); err != nil {
				return nil, 0, err
			}
			rangeState = classRangeForbidStarted
			rangeForbidPtr = ptr
			goto classContinue
		}

	classLiteral:
		if opState == classOpOperand && classMode == classModePerlExt {
			return nil, 0, &CompileError{
				Code:    CompileErrEClassUnexpectedExpression,
				Offset:  ptr,
				Message: "unexpected expression in (?[...]) extended character class (no preceding operator)",
			}
		}
		if rangeState == classRangeStarted {
			startCh := rangeStartCh
			if ch == startCh {
				if emitTokens {
					tokens = tokens[:len(tokens)-1]
				}
			} else if startCh > ch {
				return nil, 0, &CompileError{
					Code:    CompileErrClassRangeOrder,
					Offset:  ptr,
					Message: "range out of order in character class",
				}
			} else {
				if err := pushToken(eclassToken{kind: eclassTokChar, ch: ch}); err != nil {
					return nil, 0, err
				}
			}
			rangeState = classRangeNo
			opState = classOpOperand
		} else if rangeState == classRangeForbidStarted {
			return nil, 0, &CompileError{
				Code:    CompileErrClassInvalidRange,
				Offset:  rangeForbidPtr,
				Message: "invalid range in character class",
			}
		} else {
			if charIsLiteral {
				rangeState = classRangeOKLiteral
			} else {
				rangeState = classRangeOKEscaped
			}
			rangeStartCh = ch
			opState = classOpOperand
			if err := pushToken(eclassToken{kind: eclassTokChar, ch: ch}); err != nil {
				return nil, 0, err
			}
		}

	classContinue:
		if ptr >= len(pat) {
			if classMode == classModeAltExt && classDepthM1 == 0 && classMaxDepthM1 == 1 {
				return nil, 0, &CompileError{
					Code:    CompileErrEClassMissingClosingBracket,
					Offset:  ptr,
					Message: "missing terminating ] for character class (note: PCRE2_ALT_EXTENDED_CLASS is enabled)",
				}
			}
			return nil, 0, &CompileError{
				Code:    CompileErrMissingSquareBracket,
				Offset:  ptr,
				Message: "missing terminating ] for character class",
			}
		}
		ch = readNextChar()
	}

	return tokens, ptr, nil
}

type eclassVal struct {
	bits        [32]byte
	isConstHigh bool
	constHigh   bool
	isSingle    bool
	rpn         []eclassOp
}

type eclassEvalCtx struct {
	p           *parserPass2
	tokens      []eclassToken
	curOpts     compileOption
	curXOpts    extraCompileOption
	topIsEClass bool
	leaves      []xclassSpec
}

func normalizeXRanges(xr []xclassRange) []xclassRange {
	if len(xr) <= 1 {
		return xr
	}
	slices.SortFunc(xr, func(a, b xclassRange) int {
		if a.start != b.start {
			if a.start < b.start {
				return -1
			}
			return 1
		}
		if a.end < b.end {
			return -1
		}
		if a.end > b.end {
			return 1
		}
		return 0
	})
	out := xr[:1]
	for _, r := range xr[1:] {
		last := &out[len(out)-1]
		if r.start <= last.end+1 {
			if r.end > last.end {
				last.end = r.end
			}
		} else {
			out = append(out, r)
		}
	}
	return out
}

func foldEClassNegation(v *eclassVal, ctx *eclassEvalCtx, preserveBits bool) {
	if v.isConstHigh {
		v.constHigh = !v.constHigh
	} else if v.isSingle {
		ctx.leaves[v.rpn[0].leafIdx].negated = !ctx.leaves[v.rpn[0].leafIdx].negated
	} else {
		v.rpn = append(v.rpn, eclassOp{kind: eclassOpNot})
	}
	if !preserveBits {
		for i := range v.bits {
			v.bits[i] = ^v.bits[i]
		}
	}
}

func foldEClassBinary(op eclassOpKind, lhs *eclassVal, rhs eclassVal, ctx *eclassEvalCtx) {
	switch op {
	case eclassOpAnd:
		if rhs.isConstHigh && rhs.constHigh {
			// LHS & ANY -> LHS
		} else if lhs.isConstHigh && lhs.constHigh {
			// ANY & RHS -> RHS
			lhs.isConstHigh = rhs.isConstHigh
			lhs.constHigh = rhs.constHigh
			lhs.isSingle = rhs.isSingle
			lhs.rpn = rhs.rpn
		} else if (rhs.isConstHigh && !rhs.constHigh) || (lhs.isConstHigh && !lhs.constHigh) {
			// * & NONE or NONE & * -> NONE
			lhs.isConstHigh = true
			lhs.constHigh = false
			lhs.isSingle = false
			lhs.rpn = nil
		} else {
			lhs.rpn = append(lhs.rpn, rhs.rpn...)
			lhs.rpn = append(lhs.rpn, eclassOp{kind: eclassOpAnd})
			lhs.isConstHigh = false
			lhs.isSingle = false
		}
		for i := 0; i < 32; i++ {
			lhs.bits[i] &= rhs.bits[i]
		}

	case eclassOpOr:
		if rhs.isConstHigh && !rhs.constHigh {
			// LHS | NONE -> LHS
		} else if lhs.isConstHigh && !lhs.constHigh {
			// NONE | RHS -> RHS
			lhs.isConstHigh = rhs.isConstHigh
			lhs.constHigh = rhs.constHigh
			lhs.isSingle = rhs.isSingle
			lhs.rpn = rhs.rpn
		} else if (rhs.isConstHigh && rhs.constHigh) || (lhs.isConstHigh && lhs.constHigh) {
			// * | ANY or ANY | * -> ANY
			lhs.isConstHigh = true
			lhs.constHigh = true
			lhs.isSingle = false
			lhs.rpn = nil
		} else {
			lhs.rpn = append(lhs.rpn, rhs.rpn...)
			lhs.rpn = append(lhs.rpn, eclassOp{kind: eclassOpOr})
			lhs.isConstHigh = false
			lhs.isSingle = false
		}
		for i := 0; i < 32; i++ {
			lhs.bits[i] |= rhs.bits[i]
		}

	case eclassOpXor:
		if rhs.isConstHigh && !rhs.constHigh {
			// LHS ^ NONE -> LHS
		} else if lhs.isConstHigh && !lhs.constHigh {
			// NONE ^ RHS -> RHS
			lhs.isConstHigh = rhs.isConstHigh
			lhs.constHigh = rhs.constHigh
			lhs.isSingle = rhs.isSingle
			lhs.rpn = rhs.rpn
		} else if rhs.isConstHigh && rhs.constHigh {
			// LHS ^ ANY -> !LHS
			foldEClassNegation(lhs, ctx, true)
		} else if lhs.isConstHigh && lhs.constHigh {
			// ANY ^ RHS -> !RHS
			lhs.isConstHigh = rhs.isConstHigh
			lhs.constHigh = rhs.constHigh
			lhs.isSingle = rhs.isSingle
			lhs.rpn = rhs.rpn
			foldEClassNegation(lhs, ctx, true)
		} else {
			lhs.rpn = append(lhs.rpn, rhs.rpn...)
			lhs.rpn = append(lhs.rpn, eclassOp{kind: eclassOpXor})
			lhs.isConstHigh = false
			lhs.isSingle = false
		}
		for i := 0; i < 32; i++ {
			lhs.bits[i] ^= rhs.bits[i]
		}
	}
}

type eclassLeafBuilder struct {
	c                *compilerState
	bitset           [32]byte
	xranges          []xclassRange
	xprops           []xclassProp
	utf              bool
	ucpMode          bool
	caseless         bool
	turkishCasing    bool
	caselessRestrict bool
}

func (b *eclassLeafBuilder) setCodeRangeRaw(start, end rune) {
	if start > end {
		return
	}
	if start < 256 {
		endBit := min(end, 255)
		for c := start; c <= endBit; c++ {
			ch := byte(c)
			b.bitset[ch>>3] |= 1 << (ch & 7)
		}
	}
	if b.utf && end >= 256 {
		rStart := max(start, 256)
		if n := len(b.xranges); n > 0 && b.xranges[n-1].end+1 >= rStart && b.xranges[n-1].start <= end+1 {
			if rStart < b.xranges[n-1].start {
				b.xranges[n-1].start = rStart
			}
			if end > b.xranges[n-1].end {
				b.xranges[n-1].end = end
			}
		} else {
			b.xranges = append(b.xranges, xclassRange{start: rStart, end: end})
		}
	}
}

func (b *eclassLeafBuilder) addRangeWithCaseless(start, end rune) {
	b.setCodeRangeRaw(start, end)
	if !b.caseless {
		return
	}
	if !b.utf && !b.ucpMode {
		for c := start; c <= end && c < 256; c++ {
			ch := byte(c)
			lo := b.c.tables.ToLower(ch)
			up := b.c.tables.ToUpper(ch)
			b.bitset[lo>>3] |= 1 << (lo & 7)
			b.bitset[up>>3] |= 1 << (up & 7)
		}
		return
	}
	if !b.utf && b.ucpMode {
		for c := start; c <= end && c < 256; c++ {
			if c < 128 {
				ch := byte(c)
				lo := b.c.tables.ToLower(ch)
				up := b.c.tables.ToUpper(ch)
				b.bitset[lo>>3] |= 1 << (lo & 7)
				b.bitset[up>>3] |= 1 << (up & 7)
			} else {
				if oc := ucp.OtherCase(c); oc != c && oc < 256 {
					ch := byte(oc)
					b.bitset[ch>>3] |= 1 << (ch & 7)
				}
				if set := ucp.CaselessSet(uint32(ucp.Lookup(c).Caseset)); len(set) > 0 && (!b.caselessRestrict || set[0] >= 128) {
					for _, cp := range set {
						if cp < 256 {
							ch := byte(cp)
							b.bitset[ch>>3] |= 1 << (ch & 7)
						}
					}
				}
			}
		}
		return
	}
	rc := start
	noCaseIdx := 0
	for rc <= end {
		for ucp.NoCaseRanges[noCaseIdx][1] <= uint32(rc) {
			noCaseIdx++
		}
		if ucp.NoCaseRanges[noCaseIdx][0] < uint32(rc) {
			rc = rune(ucp.NoCaseRanges[noCaseIdx][1])
			if rc > end {
				break
			}
		}
		if b.turkishCasing && !b.caselessRestrict && ucp.IsAnyI(rc) {
			off := uint32(ucp.TurkishDottedICaseset)
			if !ucp.IsDottedI(rc) {
				off += 3
			}
			for _, cp := range ucp.CaselessSet(off) {
				eq := rune(cp)
				b.setCodeRangeRaw(eq, eq)
			}
		} else if set := ucp.CaselessSet(uint32(ucp.Lookup(rc).Caseset)); len(set) > 0 && (!b.caselessRestrict || set[0] >= 128) {
			for _, cp := range set {
				eq := rune(cp)
				b.setCodeRangeRaw(eq, eq)
			}
		} else if oc := ucp.OtherCase(rc); oc != rc {
			b.setCodeRangeRaw(oc, oc)
		}
		rc++
	}
}

func (b *eclassLeafBuilder) addPropertyToClass(ptype, pdata uint16, propNeg bool) {
	if ptype == ucp.PTAny {
		if !propNeg {
			b.setCodeRangeRaw(0, 0x10FFFF)
		}
		return
	}
	ucp.OrLatin1PropertyBitmap(&b.bitset, ptype, pdata, propNeg)
	if b.utf {
		b.xprops = append(b.xprops, xclassProp{
			ptype:   ptype,
			pdata:   pdata,
			negated: propNeg,
		})
	}
}

func (p *parserPass2) compileEClassLeafRun(ctx *eclassEvalCtx, negated bool, idx *int) (eclassVal, error) {
	if err := p.c.chargeWork(1); err != nil {
		return eclassVal{}, err
	}
	lb := eclassLeafBuilder{
		c:                p.c,
		xranges:          p.c.xrangeBuf[:0],
		xprops:           p.c.xpropBuf[:0],
		utf:              (p.c.effOpts & optUTF) != 0,
		ucpMode:          (p.c.effOpts & optUCP) != 0,
		caseless:         (ctx.curOpts & optCaseless) != 0,
		turkishCasing:    (ctx.curXOpts & extraTurkishCasing) != 0,
		caselessRestrict: (ctx.curXOpts & extraCaselessRestrict) != 0,
	}
	var classItems int
	var hasExplicitCRorLF bool

	for *idx < len(ctx.tokens) {
		tok := ctx.tokens[*idx]
		switch tok.kind {
		case eclassTokPOSIX:
			*idx++
			classItems += 2
			if err := p.addPOSIXClass(&lb.bitset, &lb.xranges, &lb.xprops, tok.posixSpec, tok.errOffset, ctx.curOpts, ctx.curXOpts); err != nil {
				p.c.xrangeBuf = retainPointerFreeBuf(lb.xranges, p.c.xrangeBuf, maxPooledCompileXRanges)
				p.c.xpropBuf = retainPointerFreeBuf(lb.xprops, p.c.xpropBuf, maxPooledCompileXProps)
				return eclassVal{}, err
			}
		case eclassTokEsc:
			*idx++
			classItems += 2
			p.addClassEscapeShorthand(&lb.bitset, &lb.xranges, &lb.xprops, tok.esc, ctx.curXOpts)
		case eclassTokProp:
			*idx++
			classItems += 2
			lb.addPropertyToClass(tok.ptype, tok.pdata, tok.negated)
		case eclassTokChar:
			*idx++
			startCh := tok.ch
			if startCh == '\r' || startCh == '\n' {
				hasExplicitCRorLF = true
			}
			if *idx < len(ctx.tokens) && ctx.tokens[*idx].kind == eclassTokRange {
				*idx++ // skip eclassTokRange
				endCh := ctx.tokens[*idx].ch
				*idx++
				if endCh == '\r' || endCh == '\n' {
					hasExplicitCRorLF = true
				}
				lb.addRangeWithCaseless(startCh, endCh)
				classItems += 3
			} else {
				lb.addRangeWithCaseless(startCh, startCh)
				classItems++
			}
		default:
			goto doneLeaf
		}
	}

doneLeaf:
	if hasExplicitCRorLF && (ctx.topIsEClass || !negated || classItems > 1) {
		p.c.hasCRorLF = true
	}

	if negated {
		for i := range lb.bitset {
			lb.bitset[i] = ^lb.bitset[i]
		}
	}

	lb.xranges = normalizeXRanges(lb.xranges)

	if !lb.utf {
		p.c.xrangeBuf = retainPointerFreeBuf(lb.xranges, p.c.xrangeBuf, maxPooledCompileXRanges)
		p.c.xpropBuf = retainPointerFreeBuf(lb.xprops, p.c.xpropBuf, maxPooledCompileXProps)
		return eclassVal{
			bits:        lb.bitset,
			isConstHigh: true,
			constHigh:   negated,
		}, nil
	}
	if len(lb.xranges) == 0 && len(lb.xprops) == 0 {
		p.c.xrangeBuf = retainPointerFreeBuf(lb.xranges, p.c.xrangeBuf, maxPooledCompileXRanges)
		p.c.xpropBuf = retainPointerFreeBuf(lb.xprops, p.c.xpropBuf, maxPooledCompileXProps)
		return eclassVal{
			bits:        lb.bitset,
			isConstHigh: true,
			constHigh:   negated,
		}, nil
	}
	if len(lb.xranges) == 1 && lb.xranges[0].start <= 0x100 && lb.xranges[0].end >= 0x10FFFF {
		p.c.xrangeBuf = retainPointerFreeBuf(lb.xranges, p.c.xrangeBuf, maxPooledCompileXRanges)
		p.c.xpropBuf = retainPointerFreeBuf(lb.xprops, p.c.xpropBuf, maxPooledCompileXProps)
		return eclassVal{
			bits:        lb.bitset,
			isConstHigh: true,
			constHigh:   !negated,
		}, nil
	}

	leafMem := addUint64Sat(
		bytesPerXClassSpec,
		addUint64Sat(
			mulUint64Sat(uint64(len(lb.xranges)), bytesPerXClassRange),
			mulUint64Sat(uint64(len(lb.xprops)), bytesPerXClassProp),
		),
	)
	if err := p.c.chargeMemory(leafMem); err != nil {
		p.c.xrangeBuf = retainPointerFreeBuf(lb.xranges, p.c.xrangeBuf, maxPooledCompileXRanges)
		p.c.xpropBuf = retainPointerFreeBuf(lb.xprops, p.c.xpropBuf, maxPooledCompileXProps)
		return eclassVal{}, err
	}
	var rangesCopy []xclassRange
	if len(lb.xranges) > 0 {
		rangesCopy = make([]xclassRange, len(lb.xranges))
		copy(rangesCopy, lb.xranges)
	}
	var propsCopy []xclassProp
	if len(lb.xprops) > 0 {
		propsCopy = make([]xclassProp, len(lb.xprops))
		copy(propsCopy, lb.xprops)
	}
	p.c.xrangeBuf = retainPointerFreeBuf(lb.xranges, p.c.xrangeBuf, maxPooledCompileXRanges)
	p.c.xpropBuf = retainPointerFreeBuf(lb.xprops, p.c.xpropBuf, maxPooledCompileXProps)
	leafIdx := uint16(len(ctx.leaves))
	ctx.leaves = append(ctx.leaves, xclassSpec{
		ranges:  rangesCopy,
		props:   propsCopy,
		negated: negated,
	})
	return eclassVal{
		bits:        lb.bitset,
		isConstHigh: false,
		isSingle:    true,
		rpn:         []eclassOp{{kind: eclassOpLeaf, leafIdx: leafIdx}},
	}, nil
}

func (p *parserPass2) evalEClassOperand(ctx *eclassEvalCtx, negated bool, idx *int) (eclassVal, error) {
	tok := ctx.tokens[*idx]
	switch tok.kind {
	case eclassTokEmpty:
		*idx++
		var val eclassVal
		val.isConstHigh = true
		if (!tok.negated) == negated {
			val.constHigh = true
			for i := range val.bits {
				val.bits[i] = 0xFF
			}
		} else {
			val.constHigh = false
		}
		return val, nil

	case eclassTokClass:
		if tok.isEClass {
			val, err := p.evalEClassNested(ctx, negated, idx)
			if err != nil {
				return eclassVal{}, err
			}
			*idx++ // consume eclassTokEnd
			return val, nil
		}
		*idx++ // consume eclassTokClass
		val, err := p.compileEClassLeafRun(ctx, (!tok.negated) == negated, idx)
		if err != nil {
			return eclassVal{}, err
		}
		*idx++ // consume eclassTokEnd
		return val, nil

	default:
		return p.compileEClassLeafRun(ctx, negated, idx)
	}
}

func (p *parserPass2) evalEClassJuxtaposition(ctx *eclassEvalCtx, negated bool, idx *int) (eclassVal, error) {
	lhs, err := p.evalEClassOperand(ctx, negated, idx)
	if err != nil {
		return eclassVal{}, err
	}
	for *idx < len(ctx.tokens) {
		k := ctx.tokens[*idx].kind
		if k == eclassTokEnd || k == eclassTokOr || k == eclassTokAnd || k == eclassTokXor || k == eclassTokSub || k == eclassTokNot {
			break
		}
		op := eclassOpOr
		rhsNeg := false
		if negated {
			op = eclassOpAnd
			rhsNeg = true
		}
		rhs, err := p.evalEClassOperand(ctx, rhsNeg, idx)
		if err != nil {
			return eclassVal{}, err
		}
		foldEClassBinary(op, &lhs, rhs, ctx)
	}
	return lhs, nil
}

func (p *parserPass2) evalEClassUnary(ctx *eclassEvalCtx, negated bool, idx *int) (eclassVal, error) {
	for *idx < len(ctx.tokens) && ctx.tokens[*idx].kind == eclassTokNot {
		*idx++
		negated = !negated
	}
	return p.evalEClassJuxtaposition(ctx, negated, idx)
}

func (p *parserPass2) evalEClassTight(ctx *eclassEvalCtx, negated bool, idx *int) (eclassVal, error) {
	lhs, err := p.evalEClassUnary(ctx, negated, idx)
	if err != nil {
		return eclassVal{}, err
	}
	for *idx < len(ctx.tokens) && ctx.tokens[*idx].kind == eclassTokAnd {
		*idx++
		op := eclassOpAnd
		rhsNeg := false
		if negated {
			op = eclassOpOr
			rhsNeg = true
		}
		rhs, err := p.evalEClassUnary(ctx, rhsNeg, idx)
		if err != nil {
			return eclassVal{}, err
		}
		foldEClassBinary(op, &lhs, rhs, ctx)
	}
	return lhs, nil
}

func (p *parserPass2) evalEClassLoose(ctx *eclassEvalCtx, negated bool, idx *int) (eclassVal, error) {
	lhs, err := p.evalEClassTight(ctx, negated, idx)
	if err != nil {
		return eclassVal{}, err
	}
	for *idx < len(ctx.tokens) {
		k := ctx.tokens[*idx].kind
		if k != eclassTokOr && k != eclassTokSub && k != eclassTokXor {
			break
		}
		*idx++
		var op eclassOpKind
		var opNeg bool
		var rhsNeg bool
		if negated {
			switch k {
			case eclassTokOr:
				op = eclassOpAnd
				rhsNeg = true
			case eclassTokSub:
				op = eclassOpOr
				rhsNeg = false
			case eclassTokXor:
				op = eclassOpXor
				opNeg = true
				rhsNeg = true
			}
		} else {
			switch k {
			case eclassTokOr:
				op = eclassOpOr
				rhsNeg = false
			case eclassTokSub:
				op = eclassOpAnd
				rhsNeg = true
			case eclassTokXor:
				op = eclassOpXor
				rhsNeg = false
			}
		}
		rhs, err := p.evalEClassTight(ctx, rhsNeg, idx)
		if err != nil {
			return eclassVal{}, err
		}
		foldEClassBinary(op, &lhs, rhs, ctx)
		if opNeg {
			foldEClassNegation(&lhs, ctx, false)
		}
	}
	return lhs, nil
}

func (p *parserPass2) evalEClassNested(ctx *eclassEvalCtx, negated bool, idx *int) (eclassVal, error) {
	tok := ctx.tokens[*idx]
	if tok.negated {
		negated = !negated
	}
	*idx++
	return p.evalEClassLoose(ctx, negated, idx)
}

func (p *parserPass2) parseExtendedCharClass(initMode classModeState, curOpts compileOption, curXOpts extraCompileOption) (*astNode, error) {
	tokens, nextPos, err := p.c.tokenizeCharClass(p.pos, initMode, curOpts, curXOpts, true)
	if err != nil {
		return nil, err
	}
	p.pos = nextPos

	var ctx eclassEvalCtx
	ctx.p = p
	ctx.tokens = tokens
	ctx.curOpts = curOpts
	ctx.curXOpts = curXOpts
	ctx.topIsEClass = len(tokens) > 0 && tokens[0].isEClass
	idx := 0
	val, err := p.evalEClassOperand(&ctx, false, &idx)
	if err != nil {
		return nil, err
	}

	utf := (p.c.effOpts & optUTF) != 0
	ucpMode := (p.c.effOpts & optUCP) != 0
	var hasSingleChar, singleCharNeg, singleCharCaseless bool
	var singleChar rune
	singleCharRestrict := (curXOpts & extraCaselessRestrict) != 0
	singleCharTurkish := (curXOpts & extraTurkishCasing) != 0
	isEmptyClass := !ctx.topIsEClass && len(tokens) == 1 && tokens[0].kind == eclassTokEmpty
	if !ctx.topIsEClass {
		if len(tokens) == 3 && tokens[0].kind == eclassTokClass && tokens[1].kind == eclassTokChar && tokens[2].kind == eclassTokEnd {
			hasSingleChar = true
			singleChar = tokens[1].ch
			singleCharNeg = tokens[0].negated
			singleCharCaseless = (curOpts & optCaseless) != 0
		} else if len(tokens) == 4 && tokens[0].kind == eclassTokClass && !tokens[0].negated &&
			tokens[1].kind == eclassTokChar && tokens[2].kind == eclassTokChar && tokens[3].kind == eclassTokEnd {
			c1 := tokens[1].ch
			c2 := tokens[2].ch
			if (ucp.Lookup(c1).Caseset == 0 || (singleCharRestrict && c1 < 128 && c2 < 128)) &&
				!(singleCharTurkish && !singleCharRestrict && ucp.IsAnyI(c1)) {
				var d rune
				if (utf || ucpMode) && c1 > 127 {
					d = ucp.OtherCase(c1)
				} else if c1 <= 255 {
					d = rune(p.c.tables.FlipCase(byte(c1)))
				} else {
					d = c1
				}
				if c1 != d && c2 == d {
					hasSingleChar = true
					singleChar = c1
					singleCharNeg = false
					singleCharCaseless = true
				}
			}
		}
	}
	if !utf || val.isConstHigh {
		if err := p.c.chargeMemory(32 + astNodeBytes); err != nil {
			return nil, err
		}
		classIdx := uint32(len(p.c.classes))
		p.c.classes = append(p.c.classes, val.bits)
		var fl uint8
		if val.isConstHigh && val.constHigh {
			fl |= flagNegated
		}
		nd := p.c.allocASTNode()
		nd.kind = astClass
		nd.classIdx = classIdx
		nd.flags = fl
		nd.hasSingleChar = hasSingleChar
		nd.singleCharNeg = singleCharNeg
		nd.singleCharCaseless = singleCharCaseless
		nd.singleCharRestrict = singleCharRestrict
		nd.singleCharTurkish = singleCharTurkish
		nd.isEmptyClass = isEmptyClass
		nd.singleChar = singleChar
		p.c.recordASTNode(nd)
		return nd, nil
	}

	memBytes := addUint64Sat(
		bytesPerXClassSpec+astNodeBytes,
		mulUint64Sat(uint64(len(val.rpn)), bytesPerEClassOp),
	)
	if err := p.c.chargeMemory(memBytes); err != nil {
		return nil, err
	}
	xcIdx := uint32(len(p.c.xclasses))
	p.c.xclasses = append(p.c.xclasses, xclassSpec{
		bitset:  val.bits,
		leaves:  ctx.leaves,
		rpn:     val.rpn,
		negated: false,
	})
	nd := p.c.allocASTNode()
	nd.kind = astXClass
	nd.classIdx = xcIdx
	nd.hasSingleChar = hasSingleChar
	nd.singleCharNeg = singleCharNeg
	nd.singleCharCaseless = singleCharCaseless
	nd.singleCharRestrict = singleCharRestrict
	nd.singleCharTurkish = singleCharTurkish
	nd.singleChar = singleChar
	p.c.recordASTNode(nd)
	return nd, nil
}

func isByteHSpace(b byte) bool {
	return b == '\t' || b == ' ' || b == 0xA0
}

func isByteVSpace(b byte) bool {
	return b == '\n' || b == '\v' || b == '\f' || b == '\r' || b == 0x85
}
