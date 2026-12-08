// Package testinput parses upstream PCRE2 testdata/testinput* files into
// structured pattern and subject test cases for differential verification.
package testinput

import (
	"bytes"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
)

// File represents a parsed PCRE2 testinput file.
type File struct {
	Path      string
	ForbidUTF bool
	Cases     []PatternCase
}

// PatternCase represents one pattern block and its associated subject lines.
type PatternCase struct {
	Line               int
	RawPattern         []byte
	Pattern            []byte
	Delimiter          byte
	RawModifiers       string
	DefaultModLists    []string
	SubjectDefModLists []string
	Subjects           []SubjectCase
}

// SubjectCase represents one subject line under a PatternCase.
type SubjectCase struct {
	Line         int
	RawLine      []byte
	Subject      []byte
	RawModifiers string
}

// ParseFile reads and parses a PCRE2 testinput file at path.
func ParseFile(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseBytes(path, data)
}

// ParseBytes parses raw testinput bytes from path.
func ParseBytes(path string, data []byte) (*File, error) {
	out := &File{Path: path}
	lines := splitLinesPreserveNewline(data)

	var (
		insideIf           bool
		skipIf             bool
		defaultPatModLists []string
		defaultSubModLists []string
	)

	lineIdx := 0
	for lineIdx < len(lines) {
		rawLine := lines[lineIdx]
		lineNum := lineIdx + 1
		lineIdx++

		trimmed := bytes.TrimSpace(rawLine)

		// Handle #if / #endif even when skipping an #if block.
		if len(rawLine) > 0 && rawLine[0] == '#' {
			if isPatternComment(rawLine) {
				continue
			}
			cmdLine := strings.TrimSpace(string(rawLine[1:]))
			cmd, arg, _ := strings.Cut(cmdLine, " ")
			arg = strings.TrimSpace(arg)
			if cmd == "endif" {
				insideIf = false
				skipIf = false
				continue
			}
			if skipIf {
				continue
			}
			switch cmd {
			case "if":
				insideIf = true
				condMet := evalIfCondition(arg)
				if !condMet {
					skipIf = true
				}
			case "forbid_utf":
				out.ForbidUTF = true
			case "pattern":
				if arg == "" {
					defaultPatModLists = nil
				} else {
					defaultPatModLists = append(defaultPatModLists, arg)
				}
			case "subject":
				if arg == "" {
					defaultSubModLists = nil
				} else {
					defaultSubModLists = append(defaultSubModLists, arg)
				}
			default:
				// #newline_default, #perltest, #pop, #save, #load, #loadtables, etc.
				_ = insideIf
			}
			continue
		}

		if skipIf || len(trimmed) == 0 {
			continue
		}

		// Pattern line must start with a valid pcre2test delimiter at byte 0.
		delim := rawLine[0]
		if !isValidDelimiter(delim) {
			continue
		}

		// Accumulate multi-line pattern until unescaped closing delimiter,
		// unescaping \<delim> to <delim> while preserving all other \x sequences.
		buf := append([]byte(nil), rawLine...)
		pos := 1
		var rawPat []byte
		for {
			for pos < len(buf) {
				if buf[pos] == '\\' && pos+1 < len(buf) {
					if buf[pos+1] == delim {
						rawPat = append(rawPat, delim)
					} else {
						rawPat = append(rawPat, buf[pos], buf[pos+1])
					}
					pos += 2
					continue
				}
				if buf[pos] == delim {
					break
				}
				rawPat = append(rawPat, buf[pos])
				pos++
			}
			if pos < len(buf) {
				break
			}
			if lineIdx >= len(lines) {
				break
			}
			buf = append(buf, lines[lineIdx]...)
			lineIdx++
		}

		var modBytes []byte
		if pos < len(buf) {
			if pos+1 < len(buf) && buf[pos+1] == '\\' {
				rawPat = append(rawPat, '\\')
				modBytes = buf[pos+2:]
			} else {
				modBytes = buf[pos+1:]
			}
		}

		rawMods := strings.TrimSpace(string(modBytes))
		patBytes := decodePatternBytes(rawPat, defaultPatModLists, rawMods)
		subjectLiteral := hasEffectiveModifier(defaultPatModLists, rawMods, "subject_literal")
		literalMode := hasEffectiveModifier(defaultPatModLists, rawMods, "literal")
		utfMode := (hasUTFModifier(defaultPatModLists, rawMods) || (!literalMode && hasLeadingUTFVerb(patBytes))) && !out.ForbidUTF

		pcase := PatternCase{
			Line:               lineNum,
			RawPattern:         rawPat,
			Pattern:            patBytes,
			Delimiter:          delim,
			RawModifiers:       rawMods,
			DefaultModLists:    slices.Clone(defaultPatModLists),
			SubjectDefModLists: slices.Clone(defaultSubModLists),
		}

		// Read subject lines until a blank line.
		for lineIdx < len(lines) {
			subLine := lines[lineIdx]
			subLineNum := lineIdx + 1
			lineIdx++

			subTrim := bytes.TrimSpace(subLine)
			if len(subTrim) == 0 {
				break
			}
			if len(subLine) > 0 && subLine[0] == '#' {
				lineIdx--
				break
			}
			// Check for data comment line: "\=" followed by space or EOL.
			if len(subTrim) >= 2 && subTrim[0] == '\\' && subTrim[1] == '=' &&
				(len(subTrim) == 2 || isASCIISpace(subTrim[2])) {
				continue
			}

			// Strip leading & trailing whitespace like pcre2test process_data.
			p := subLine
			for len(p) > 0 && isASCIISpace(p[len(p)-1]) {
				p = p[:len(p)-1]
			}
			for len(p) > 0 && isASCIISpace(p[0]) {
				p = p[1:]
			}

			subj, subjMods := DecodeSubjectLine(p, utfMode, subjectLiteral)
			pcase.Subjects = append(pcase.Subjects, SubjectCase{
				Line:         subLineNum,
				RawLine:      append([]byte(nil), p...),
				Subject:      subj,
				RawModifiers: subjMods,
			})
		}

		out.Cases = append(out.Cases, pcase)
	}

	return out, nil
}

func splitLinesPreserveNewline(data []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] == '\n' {
			lines = append(lines, data[start:i+1])
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}

func isPatternComment(line []byte) bool {
	if len(line) == 0 || line[0] != '#' {
		return false
	}
	if len(line) == 1 || line[1] == '!' || isASCIISpace(line[1]) {
		return true
	}
	return false
}

func isASCIISpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f'
}

func isValidDelimiter(b byte) bool {
	return strings.IndexByte("/!\"'`%&-=_:;,@~", b) >= 0
}

func evalIfCondition(arg string) bool {
	inv := false
	if strings.HasPrefix(arg, "!") {
		inv = true
		arg = strings.TrimSpace(arg[1:])
	}
	var val bool
	switch arg {
	case "backslash-C", "pcre2-8", "unicode":
		val = true
	default:
		val = false
	}
	if inv {
		return !val
	}
	return val
}

func hasEffectiveModifier(defLists []string, rawMods, target string) bool {
	negTarget := "-" + target
	enabled := false
	apply := func(list string) {
		for _, tok := range strings.Split(list, ",") {
			tok = strings.TrimSpace(tok)
			if tok == target {
				enabled = true
			} else if tok == negTarget {
				enabled = false
			}
		}
	}
	for _, list := range defLists {
		apply(list)
	}
	apply(rawMods)
	return enabled
}

func hasUTFModifier(defLists []string, rawMods string) bool {
	utf := false
	apply := func(list string) {
		for _, p := range strings.Split(list, ",") {
			p = strings.TrimSpace(p)
			if p == "utf" || p == "match_invalid_utf" {
				utf = true
			} else if p == "-utf" || p == "-match_invalid_utf" {
				utf = false
			}
		}
	}
	for _, list := range defLists {
		apply(list)
	}
	apply(rawMods)
	return utf
}

func hasLeadingUTFVerb(pat []byte) bool {
	for bytes.HasPrefix(pat, []byte("(*")) {
		end := bytes.IndexByte(pat, ')')
		if end < 0 {
			return false
		}
		if string(pat[2:end]) == "UTF" {
			return true
		}
		pat = pat[end+1:]
	}
	return false
}

func decodePatternBytes(raw []byte, defLists []string, rawMods string) []byte {
	if hasEffectiveModifier(defLists, rawMods, "hex") {
		if out, ok := decodeHexPattern(raw); ok {
			return out
		}
	}
	if hasEffectiveModifier(defLists, rawMods, "expand") {
		return decodeExpandedPattern(raw)
	}
	return append([]byte(nil), raw...)
}

func decodeHexPattern(raw []byte) ([]byte, bool) {
	var out []byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if isASCIISpace(c) {
			continue
		}
		if c == '\'' || c == '"' {
			quote := c
			i++
			for i < len(raw) && raw[i] != quote {
				out = append(out, raw[i])
				i++
			}
			if i >= len(raw) {
				return nil, false
			}
			continue
		}
		hi, ok1 := hexVal(c)
		if !ok1 || i+1 >= len(raw) {
			return nil, false
		}
		i++
		lo, ok2 := hexVal(raw[i])
		if !ok2 {
			return nil, false
		}
		out = append(out, (hi<<4)|lo)
	}
	return out, true
}

func decodeExpandedPattern(raw []byte) []byte {
	var out []byte
	for i := 0; i < len(raw); i++ {
		if i+1 < len(raw) && raw[i] == '\\' && raw[i+1] == '[' {
			endBracket := bytes.Index(raw[i+2:], []byte("]{"))
			if endBracket >= 0 {
				content := raw[i+2 : i+2+endBracket]
				rest := raw[i+2+endBracket+2:]
				closeBrace := bytes.IndexByte(rest, '}')
				if closeBrace > 0 {
					if count, err := strconv.Atoi(string(rest[:closeBrace])); err == nil && count > 0 && count <= 1<<20 {
						for k := 0; k < count; k++ {
							out = append(out, content...)
						}
						i += 2 + endBracket + 2 + closeBrace
						continue
					}
				}
			}
		}
		out = append(out, raw[i])
	}
	return out
}

// DecodeSubjectLine decodes a trimmed pcre2test subject line into subject bytes
// and any trailing \= modifier string.
func DecodeSubjectLine(line []byte, utfMode, subjectLiteral bool) (subject []byte, modifiers string) {
	if subjectLiteral {
		return append([]byte(nil), line...), ""
	}
	var out []byte
	repStart := -1
	i := 0
	for i < len(line) {
		c := line[i]
		i++
		if c == ']' && repStart >= 0 {
			if i < len(line) && line[i] == '{' {
				i++
				endBrace := bytes.IndexByte(line[i:], '}')
				if endBrace > 0 {
					if count, err := strconv.Atoi(string(line[i : i+endBrace])); err == nil && count > 0 && count <= 1<<20 {
						chunk := append([]byte(nil), out[repStart:]...)
						for k := 1; k < count; k++ {
							out = append(out, chunk...)
						}
						i += endBrace + 1
						repStart = -1
						continue
					}
				}
			}
			repStart = -1
		}
		if c != '\\' {
			out = append(out, c)
			continue
		}
		if i >= len(line) {
			// Trailing backslash at end of line allows an empty line or escapes trailing space.
			break
		}
		esc := line[i]
		i++
		switch esc {
		case '\\':
			out = append(out, '\\')
		case 'a':
			out = append(out, '\a')
		case 'b':
			out = append(out, '\b')
		case 'e':
			out = append(out, 0x1B)
		case 'f':
			out = append(out, '\f')
		case 'n':
			out = append(out, '\n')
		case 'r':
			out = append(out, '\r')
		case 't':
			out = append(out, '\t')
		case 'v':
			out = append(out, '\v')
		case '=':
			return out, strings.TrimSpace(string(line[i:]))
		case '[':
			repStart = len(out)
		case '0', '1', '2', '3', '4', '5', '6', '7':
			val := uint32(esc - '0')
			digits := 0
			for digits < 2 && i < len(line) && line[i] >= '0' && line[i] <= '7' {
				val = val*8 + uint32(line[i]-'0')
				i++
				digits++
			}
			if utfMode && val > 255 {
				out = appendOrdUTF8(out, val)
			} else {
				out = append(out, byte(val))
			}
		case 'o':
			if i < len(line) && line[i] == '{' {
				endBrace := bytes.IndexByte(line[i+1:], '}')
				if endBrace > 0 {
					if val, err := strconv.ParseUint(string(line[i+1:i+1+endBrace]), 8, 32); err == nil {
						i += 1 + endBrace + 1
						if utfMode {
							out = appendOrdUTF8(out, uint32(val))
						} else {
							out = append(out, byte(val))
						}
						continue
					}
				}
			}
			out = append(out, 'o')
		case 'x':
			if i < len(line) && line[i] == '{' {
				endBrace := bytes.IndexByte(line[i+1:], '}')
				if endBrace > 0 {
					hexStr := string(line[i+1 : i+1+endBrace])
					if len(hexStr) > 8 {
						hexStr = hexStr[:8]
					}
					if val, err := strconv.ParseUint(hexStr, 16, 32); err == nil {
						i += 1 + endBrace + 1
						if utfMode {
							out = appendOrdUTF8(out, uint32(val))
						} else {
							out = append(out, byte(val))
						}
						continue
					}
				}
			}
			var val byte
			digits := 0
			for digits < 2 && i < len(line) {
				hv, ok := hexVal(line[i])
				if !ok {
					break
				}
				val = val*16 + hv
				i++
				digits++
			}
			out = append(out, val)
		case 'N':
			if i+3 < len(line) && string(line[i:i+3]) == "{U+" {
				endBrace := bytes.IndexByte(line[i+3:], '}')
				if endBrace > 0 {
					if val, err := strconv.ParseUint(string(line[i+3:i+3+endBrace]), 16, 32); err == nil {
						i += 3 + endBrace + 1
						out = appendOrdUTF8(out, uint32(val))
						continue
					}
				}
			}
			out = append(out, 'N')
		default:
			out = append(out, esc)
		}
	}
	return out, ""
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

var (
	utf8Table1 = [6]uint32{0x7f, 0x7ff, 0xffff, 0x1fffff, 0x3ffffff, 0x7fffffff}
	utf8Table2 = [6]byte{0, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc}
)

func appendOrdUTF8(dst []byte, cvalue uint32) []byte {
	if cvalue > 0x7fffffff {
		return dst
	}
	var i int
	for i = 0; i < len(utf8Table1); i++ {
		if cvalue <= utf8Table1[i] {
			break
		}
	}
	var buf [6]byte
	for j := i; j > 0; j-- {
		buf[j] = 0x80 | byte(cvalue&0x3f)
		cvalue >>= 6
	}
	buf[0] = utf8Table2[i] | byte(cvalue)
	return append(dst, buf[:i+1]...)
}

// PatternConfig holds the parsed compile and pattern-default execution settings
// extracted from pcre2test pattern modifiers.
type PatternConfig struct {
	Options             uint32
	ExtraOptions        uint32
	Newline             uint32
	BSR                 uint32
	ParensNestLimit     uint32
	MaxPatternLength    uint64
	MaxVarLookbehind    uint32
	HasMaxVarLookbehind bool
	ReplaceTemplate     []byte
	HasReplace          bool
	SubOptions          uint32
	SubstituteCallout   bool
	SubstituteSkip      int
	SubstituteStop      int
	HasConvert          bool
	ConvertOptions      uint32
	ConvertGlobSep      byte
	ConvertGlobEscape   byte
	HasConvertGlobEsc   bool
	ConvertLength       int
	HasConvertLength    bool
	Global              bool
	AltGlobal           bool
	DFA                 bool
	Unsupported         bool
}

// SubjectConfig holds the parsed per-subject match, partial-match, or
// substitution settings extracted from pcre2test subject modifiers.
type SubjectConfig struct {
	MatchOptions      uint32
	PartialMode       int // 0 = none, 1 = soft, 2 = hard
	StartOffset       int
	HasOffsetLimit    bool
	OffsetLimit       uint64
	MatchLimit        uint32
	DepthLimit        uint32
	HasHeapLimit      bool
	HeapLimit         uint32
	HasCalloutFail    bool
	CalloutFailNum    uint32
	CalloutFailAt     int
	HasCalloutError   bool
	CalloutErrorNum   uint32
	CalloutErrorAt    int
	HasCalloutData    bool
	CalloutData       int32
	CalloutNone       bool
	HasReplace        bool
	ReplaceTemplate   []byte
	SubOptions        uint32
	SubstituteCallout bool
	SubstituteSkip    int
	SubstituteStop    int
	Global            bool
	AltGlobal         bool
	DFA               bool
	HasOvector        bool
	Ovector           uint32
	Unsupported       bool
}

// Option bit constants matching pcre2.h / pcre-go.
const (
	optAnchored          uint32 = 0x80000000
	optNoUTFCheck        uint32 = 0x40000000
	optEndAnchored       uint32 = 0x20000000
	optAllowEmptyClass   uint32 = 0x00000001
	optAltBsUX           uint32 = 0x00000002
	optAutoCallout       uint32 = 0x00000004
	optCaseless          uint32 = 0x00000008
	optDollarEndOnly     uint32 = 0x00000010
	optDotAll            uint32 = 0x00000020
	optDupNames          uint32 = 0x00000040
	optExtended          uint32 = 0x00000080
	optFirstLine         uint32 = 0x00000100
	optMatchUnsetBackref uint32 = 0x00000200
	optMultiline         uint32 = 0x00000400
	optNeverUCP          uint32 = 0x00000800
	optNeverUTF          uint32 = 0x00001000
	optNoAutoCapture     uint32 = 0x00002000
	optNoAutoPossess     uint32 = 0x00004000
	optNoDotStar         uint32 = 0x00008000
	optNoStartOpt        uint32 = 0x00010000
	optUCP               uint32 = 0x00020000
	optUngreedy          uint32 = 0x00040000
	optUTF               uint32 = 0x00080000
	optNeverBackslashC   uint32 = 0x00100000
	optAltCircumflex     uint32 = 0x00200000
	optAltVerbNames      uint32 = 0x00400000
	optUseOffsetLimit    uint32 = 0x00800000
	optExtendedMore      uint32 = 0x01000000
	optLiteral           uint32 = 0x02000000
	optMatchInvalidUTF   uint32 = 0x04000000
	optAltExtendedClass  uint32 = 0x08000000

	optNotBOL                  uint32 = 0x00000001
	optNotEOL                  uint32 = 0x00000002
	optNotEmpty                uint32 = 0x00000004
	optNotEmptyAtStart         uint32 = 0x00000008
	optPartialSoft             uint32 = 0x00000010
	optPartialHard             uint32 = 0x00000020
	optDFARestart              uint32 = 0x00000040
	optDFAShortest             uint32 = 0x00000080
	optCopyMatchedSubject      uint32 = 0x00004000
	optDisableRecurseLoopCheck uint32 = 0x00040000

	optSubGlobal          uint32 = 0x00000100
	optSubExtended        uint32 = 0x00000200
	optSubUnsetEmpty      uint32 = 0x00000400
	optSubUnknownUnset    uint32 = 0x00000800
	optSubLiteral         uint32 = 0x00008000
	optSubMatched         uint32 = 0x00010000
	optSubReplacementOnly uint32 = 0x00020000

	convertUTF                 uint32 = 0x00000001
	convertNoUTFCheck          uint32 = 0x00000002
	convertPosixBasic          uint32 = 0x00000004
	convertPosixExtended       uint32 = 0x00000008
	convertGlob                uint32 = 0x00000010
	convertGlobNoWildSeparator uint32 = 0x00000030
	convertGlobNoStarStar      uint32 = 0x00000050

	extraAllowSurrogateEscapes uint32 = 0x00000001
	extraBadEscapeIsLiteral    uint32 = 0x00000002
	extraMatchWord             uint32 = 0x00000004
	extraMatchLine             uint32 = 0x00000008
	extraEscapedCrIsLf         uint32 = 0x00000010
	extraAltBsUX               uint32 = 0x00000020
	extraAllowLookaroundBsK    uint32 = 0x00000040
	extraCaselessRestrict      uint32 = 0x00000080
	extraASCIIBSD              uint32 = 0x00000100
	extraASCIIBSS              uint32 = 0x00000200
	extraASCIIBSW              uint32 = 0x00000400
	extraASCIIPOSIX            uint32 = 0x00000800
	extraASCIIDigit            uint32 = 0x00001000
	extraPythonOctal           uint32 = 0x00002000
	extraNoBs0                 uint32 = 0x00004000
	extraNeverCallout          uint32 = 0x00008000
	extraTurkishCasing         uint32 = 0x00010000
)

func hasFixedBufferPrefix(repl []byte) bool {
	if len(repl) < 3 || repl[0] != '[' {
		return false
	}
	closeIdx := bytes.IndexByte(repl, ']')
	if closeIdx <= 1 {
		return false
	}
	for i := 1; i < closeIdx; i++ {
		if repl[i] < '0' || repl[i] > '9' {
			return false
		}
	}
	return true
}

func applyBitFlag(dst *uint32, bit uint32, neg bool) {
	if neg {
		*dst &^= bit
	} else {
		*dst |= bit
	}
}

func applyCommonFlagModifier(name string, neg bool, subOptions *uint32, global, altGlobal, subCallout, dfa *bool) bool {
	switch name {
	case "global", "g":
		*global = !neg
		applyBitFlag(subOptions, optSubGlobal, neg)
	case "altglobal":
		*altGlobal = !neg
	case "substitute_extended":
		applyBitFlag(subOptions, optSubExtended, neg)
	case "substitute_literal":
		applyBitFlag(subOptions, optSubLiteral, neg)
	case "substitute_unset_empty":
		applyBitFlag(subOptions, optSubUnsetEmpty, neg)
	case "substitute_unknown_unset":
		applyBitFlag(subOptions, optSubUnknownUnset, neg)
	case "substitute_replacement_only":
		applyBitFlag(subOptions, optSubReplacementOnly, neg)
	case "substitute_matched":
		applyBitFlag(subOptions, optSubMatched, neg)
	case "substitute_callout":
		*subCallout = !neg
	case "dfa":
		*dfa = !neg
	default:
		return false
	}
	return true
}

func parseCalloutThreshold(v string) (num uint32, at int, ok bool) {
	numStr, cntStr, hasColon := strings.Cut(v, ":")
	n, err := strconv.ParseUint(numStr, 10, 32)
	if err != nil || n > 255 {
		return 0, 0, false
	}
	if !hasColon {
		return uint32(n), 0, true
	}
	m, err := strconv.ParseUint(cntStr, 10, 31)
	if err != nil {
		return 0, 0, false
	}
	return uint32(n), int(m), true
}

// ParseConfig evaluates the pattern's inherited #pattern modifier lists
// followed by its local modifier list, preserving each list's leading
// shorthand boundary and default-to-local override order.
func (tc PatternCase) ParseConfig(forbidUTF bool) PatternConfig {
	lists := make([]string, 0, len(tc.DefaultModLists)+1)
	lists = append(lists, tc.DefaultModLists...)
	if tc.RawModifiers != "" {
		lists = append(lists, tc.RawModifiers)
	}
	return ParsePatternConfigLists(forbidUTF, lists...)
}

// ParseSubjectConfig evaluates the pattern's inherited #subject modifier lists
// followed by sub's local modifier list.
func (tc PatternCase) ParseSubjectConfig(patCfg PatternConfig, sub SubjectCase) SubjectConfig {
	lists := make([]string, 0, len(tc.SubjectDefModLists)+1)
	lists = append(lists, tc.SubjectDefModLists...)
	if sub.RawModifiers != "" {
		lists = append(lists, sub.RawModifiers)
	}
	return ParseSubjectConfigLists(patCfg, lists...)
}

// ParseCompileModifiers extracts basic PCRE2 compile option flags for tc,
// preserving #pattern default and local modifier list boundaries.
func (tc PatternCase) ParseCompileModifiers(forbidUTF bool) (options uint32, unsupported bool) {
	cfg := tc.ParseConfig(forbidUTF)
	return compileModifiersFromConfig(cfg)
}

// ParsePatternConfig extracts compile options, extra compile options, context
// parameters, and pattern-level default replacement/global settings from a
// single pcre2test modifier list.
func ParsePatternConfig(mods string, forbidUTF bool) PatternConfig {
	return ParsePatternConfigLists(forbidUTF, mods)
}

// ParsePatternConfigLists evaluates one or more pcre2test pattern modifier
// lists in order (such as sequential #pattern directives followed by a
// pattern's local modifier list). Single-letter shorthand modifiers are
// permitted only in token zero of each individual modifier list.
func ParsePatternConfigLists(forbidUTF bool, modLists ...string) PatternConfig {
	var cfg PatternConfig
	if forbidUTF {
		cfg.Options |= optNeverUTF | optNeverUCP
	}
	for _, mods := range modLists {
		applyPatternModifierList(&cfg, mods)
		if cfg.Unsupported {
			return cfg
		}
	}
	if cfg.HasConvert {
		if (cfg.Options & optUTF) != 0 {
			cfg.ConvertOptions |= convertUTF
		}
		if (cfg.Options & optNoUTFCheck) != 0 {
			cfg.ConvertOptions |= convertNoUTFCheck
		}
	}
	return cfg
}

func applyPatternModifierList(cfg *PatternConfig, mods string) {
	parts := strings.Split(mods, ",")
	for idx, rawPart := range parts {
		p := strings.TrimSpace(rawPart)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "replace=") {
			val := rawPart[strings.Index(rawPart, "replace=")+len("replace="):]
			if hasFixedBufferPrefix([]byte(val)) {
				cfg.Unsupported = true
				return
			}
			cfg.ReplaceTemplate = []byte(val)
			cfg.HasReplace = true
			continue
		}
		neg := false
		name := p
		if strings.HasPrefix(p, "-") {
			neg = true
			name = p[1:]
		}
		applyOpt := func(bit uint32) {
			applyBitFlag(&cfg.Options, bit, neg)
		}
		applyExtra := func(bit uint32) {
			applyBitFlag(&cfg.ExtraOptions, bit, neg)
		}

		if k, v, hasEq := strings.Cut(name, "="); hasEq {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			switch k {
			case "newline":
				switch strings.ToLower(v) {
				case "cr":
					cfg.Newline = 1
				case "lf":
					cfg.Newline = 2
				case "crlf":
					cfg.Newline = 3
				case "any":
					cfg.Newline = 4
				case "anycrlf":
					cfg.Newline = 5
				case "nul":
					cfg.Newline = 6
				default:
					cfg.Unsupported = true
				}
			case "bsr":
				switch strings.ToLower(v) {
				case "default":
					cfg.BSR = 0
				case "unicode":
					cfg.BSR = 1
				case "anycrlf":
					cfg.BSR = 2
				default:
					cfg.Unsupported = true
				}
			case "parens_nest_limit":
				if n, err := strconv.ParseUint(v, 10, 32); err == nil {
					cfg.ParensNestLimit = uint32(n)
				} else {
					cfg.Unsupported = true
				}
			case "max_pattern_length":
				if n, err := strconv.ParseUint(v, 10, 64); err == nil {
					cfg.MaxPatternLength = n
				} else {
					cfg.Unsupported = true
				}
			case "max_varlookbehind":
				if n, err := strconv.ParseUint(v, 10, 32); err == nil {
					cfg.MaxVarLookbehind = uint32(n)
					cfg.HasMaxVarLookbehind = true
				} else {
					cfg.Unsupported = true
				}
			case "substitute_skip":
				if n, err := strconv.ParseUint(v, 10, 31); err == nil {
					cfg.SubstituteSkip = int(n)
				} else {
					cfg.Unsupported = true
				}
			case "substitute_stop":
				if n, err := strconv.ParseUint(v, 10, 31); err == nil {
					cfg.SubstituteStop = int(n)
				} else {
					cfg.Unsupported = true
				}
			case "convert":
				for _, tok := range strings.Split(v, ":") {
					switch strings.ToLower(strings.TrimSpace(tok)) {
					case "unset":
						cfg.ConvertOptions = 0
						cfg.HasConvert = false
					case "glob":
						cfg.ConvertOptions |= convertGlob
						cfg.HasConvert = true
					case "glob_no_wild_separator":
						cfg.ConvertOptions |= convertGlobNoWildSeparator
						cfg.HasConvert = true
					case "glob_no_starstar":
						cfg.ConvertOptions |= convertGlobNoStarStar
						cfg.HasConvert = true
					case "posix_basic":
						cfg.ConvertOptions |= convertPosixBasic
						cfg.HasConvert = true
					case "posix_extended":
						cfg.ConvertOptions |= convertPosixExtended
						cfg.HasConvert = true
					case "utf":
						cfg.ConvertOptions |= convertUTF
						cfg.HasConvert = true
					case "no_utf_check":
						cfg.ConvertOptions |= convertNoUTFCheck
						cfg.HasConvert = true
					default:
						cfg.Unsupported = true
					}
				}
			case "convert_glob_escape":
				if v == "0" {
					cfg.ConvertGlobEscape = 0
					cfg.HasConvertGlobEsc = true
				} else if len(v) == 1 {
					cfg.ConvertGlobEscape = v[0]
					cfg.HasConvertGlobEsc = true
				} else {
					cfg.Unsupported = true
				}
			case "convert_glob_separator":
				if len(v) == 1 {
					cfg.ConvertGlobSep = v[0]
				} else {
					cfg.Unsupported = true
				}
			case "convert_length":
				if n, err := strconv.ParseUint(v, 10, 31); err == nil {
					cfg.ConvertLength = int(n)
					cfg.HasConvertLength = (n > 0)
				} else {
					cfg.Unsupported = true
				}
			default:
				cfg.Unsupported = true
			}
			continue
		}

		if applyCommonFlagModifier(name, neg, &cfg.SubOptions, &cfg.Global, &cfg.AltGlobal, &cfg.SubstituteCallout, &cfg.DFA) {
			continue
		}

		switch name {
		case "caseless":
			applyOpt(optCaseless)
		case "multiline":
			applyOpt(optMultiline)
		case "dotall":
			applyOpt(optDotAll)
		case "extended":
			applyOpt(optExtended)
		case "extended_more":
			applyOpt(optExtendedMore)
		case "dupnames":
			applyOpt(optDupNames)
		case "ungreedy":
			applyOpt(optUngreedy)
		case "no_auto_capture":
			applyOpt(optNoAutoCapture)
		case "no_auto_possess":
			applyOpt(optNoAutoPossess)
		case "no_dotstar_anchor":
			applyOpt(optNoDotStar)
		case "no_start_optimize":
			applyOpt(optNoStartOpt)
		case "utf":
			applyOpt(optUTF)
		case "ucp":
			applyOpt(optUCP)
		case "literal":
			applyOpt(optLiteral)
			if !neg {
				cfg.Options &^= (optNeverUTF | optNeverUCP)
			}
		case "anchored":
			applyOpt(optAnchored)
		case "endanchored":
			applyOpt(optEndAnchored)
		case "allow_empty_class":
			applyOpt(optAllowEmptyClass)
		case "alt_bsux":
			applyOpt(optAltBsUX)
		case "alt_circumflex":
			applyOpt(optAltCircumflex)
		case "alt_verbnames":
			applyOpt(optAltVerbNames)
		case "auto_callout":
			applyOpt(optAutoCallout)
		case "dollar_endonly":
			applyOpt(optDollarEndOnly)
		case "firstline":
			applyOpt(optFirstLine)
		case "match_unset_backref":
			applyOpt(optMatchUnsetBackref)
		case "never_backslash_c":
			applyOpt(optNeverBackslashC)
		case "never_ucp":
			applyOpt(optNeverUCP)
		case "never_utf":
			applyOpt(optNeverUTF)
		case "no_utf_check":
			applyOpt(optNoUTFCheck)
		case "use_offset_limit":
			applyOpt(optUseOffsetLimit)
		case "match_invalid_utf":
			applyOpt(optMatchInvalidUTF)
		case "alt_extended_class":
			applyOpt(optAltExtendedClass)

		case "allow_surrogate_escapes":
			applyExtra(extraAllowSurrogateEscapes)
		case "bad_escape_is_literal":
			applyExtra(extraBadEscapeIsLiteral)
		case "match_word":
			applyExtra(extraMatchWord)
		case "match_line":
			applyExtra(extraMatchLine)
		case "escaped_cr_is_lf":
			applyExtra(extraEscapedCrIsLf)
		case "alt_bsux_extra", "extra_alt_bsux":
			applyExtra(extraAltBsUX)
		case "allow_lookaround_bsk":
			applyExtra(extraAllowLookaroundBsK)
		case "caseless_restrict":
			applyExtra(extraCaselessRestrict)
		case "ascii_bsd":
			applyExtra(extraASCIIBSD)
		case "ascii_bss":
			applyExtra(extraASCIIBSS)
		case "ascii_bsw":
			applyExtra(extraASCIIBSW)
		case "ascii_posix":
			applyExtra(extraASCIIPOSIX)
		case "ascii_digit":
			applyExtra(extraASCIIDigit)
		case "ascii_all":
			applyExtra(extraASCIIBSD | extraASCIIBSS | extraASCIIBSW | extraASCIIPOSIX)
		case "python_octal":
			applyExtra(extraPythonOctal)
		case "no_bs0":
			applyExtra(extraNoBs0)
		case "never_callout":
			applyExtra(extraNeverCallout)
		case "turkish_casing":
			applyExtra(extraTurkishCasing)

		case "substitute_overflow_length":
			cfg.Unsupported = true

		case "info", "bincode", "fullbincode", "debug", "mark", "startchar", "aftertext", "allaftertext", "allcaptures", "allusedtext", "subject_literal", "expand", "hex", "use_length", "memory", "framesize", "heapframes_size", "callout_info", "callout_extra", "no_jit", "null_context":
			// Valid control/display modifiers.
		default:
			if !neg && idx == 0 && !strings.Contains(p, "=") && !strings.Contains(p, "_") {
				for k := 0; k < len(p); k++ {
					switch p[k] {
					case 'i':
						cfg.Options |= optCaseless
					case 'm':
						cfg.Options |= optMultiline
					case 's':
						cfg.Options |= optDotAll
					case 'n':
						cfg.Options |= optNoAutoCapture
					case 'x':
						if (cfg.Options & optExtended) != 0 {
							cfg.Options &^= optExtended
							cfg.Options |= optExtendedMore
						} else {
							cfg.Options |= optExtended
						}
					case 'r':
						cfg.ExtraOptions |= extraCaselessRestrict
					case 'a':
						cfg.ExtraOptions |= extraASCIIBSD | extraASCIIBSS | extraASCIIBSW | extraASCIIPOSIX
					case 'g':
						cfg.Global = true
						cfg.SubOptions |= optSubGlobal
					case 'B', 'I':
					default:
						cfg.Unsupported = true
					}
				}
			} else {
				cfg.Unsupported = true
			}
		}
	}
}

// ParseSubjectConfig extracts per-subject match, partial-match, and
// substitution settings from pcre2test default and subject-line modifiers.
func ParseSubjectConfig(patCfg PatternConfig, defSubMods, subRawMods string) SubjectConfig {
	return ParseSubjectConfigLists(patCfg, defSubMods, subRawMods)
}

// ParseSubjectConfigLists evaluates one or more pcre2test subject modifier
// lists sequentially against patCfg.
func ParseSubjectConfigLists(patCfg PatternConfig, modLists ...string) SubjectConfig {
	sc := SubjectConfig{
		HasReplace:        patCfg.HasReplace,
		ReplaceTemplate:   patCfg.ReplaceTemplate,
		SubOptions:        patCfg.SubOptions,
		SubstituteCallout: patCfg.SubstituteCallout,
		SubstituteSkip:    patCfg.SubstituteSkip,
		SubstituteStop:    patCfg.SubstituteStop,
		Global:            patCfg.Global,
		AltGlobal:         patCfg.AltGlobal,
		DFA:               patCfg.DFA,
	}
	for _, mods := range modLists {
		applySubjectModifierList(&sc, mods)
		if sc.Unsupported {
			return sc
		}
	}
	if sc.HasReplace && (sc.PartialMode != 0 || sc.DFA) {
		sc.Unsupported = true
	}
	return sc
}

func applySubjectModifierList(sc *SubjectConfig, mods string) {
	if mods == "" {
		return
	}
	for _, rawPart := range strings.Split(mods, ",") {
		p := strings.TrimSpace(rawPart)
		if p == "" {
			continue
		}
		if strings.HasPrefix(p, "replace=") {
			val := rawPart[strings.Index(rawPart, "replace=")+len("replace="):]
			if hasFixedBufferPrefix([]byte(val)) {
				sc.Unsupported = true
				return
			}
			sc.ReplaceTemplate = []byte(val)
			sc.HasReplace = true
			continue
		}
		neg := false
		name := p
		if strings.HasPrefix(p, "-") {
			neg = true
			name = p[1:]
		}
		applyMatchOpt := func(bit uint32) {
			applyBitFlag(&sc.MatchOptions, bit, neg)
		}

		if k, v, hasEq := strings.Cut(name, "="); hasEq {
			k = strings.TrimSpace(k)
			v = strings.TrimSpace(v)
			switch k {
			case "offset":
				if n, err := strconv.Atoi(v); err == nil {
					sc.StartOffset = n
				} else {
					sc.Unsupported = true
				}
			case "offset_limit":
				if n, err := strconv.ParseUint(v, 10, 62); err == nil {
					sc.HasOffsetLimit = true
					sc.OffsetLimit = n
				} else {
					sc.Unsupported = true
				}
			case "match_limit":
				if n, err := strconv.ParseUint(v, 10, 32); err == nil {
					sc.MatchLimit = uint32(n)
				} else {
					sc.Unsupported = true
				}
			case "depth_limit":
				if n, err := strconv.ParseUint(v, 10, 32); err == nil {
					sc.DepthLimit = uint32(n)
				} else {
					sc.Unsupported = true
				}
			case "heap_limit":
				if n, err := strconv.ParseUint(v, 10, 32); err == nil {
					sc.HasHeapLimit = true
					sc.HeapLimit = uint32(n)
				} else {
					sc.Unsupported = true
				}
			case "callout_fail":
				if num, at, ok := parseCalloutThreshold(v); ok {
					sc.HasCalloutFail = true
					sc.CalloutFailNum = num
					sc.CalloutFailAt = at
				} else {
					sc.Unsupported = true
				}
			case "callout_error":
				if num, at, ok := parseCalloutThreshold(v); ok {
					sc.HasCalloutError = true
					sc.CalloutErrorNum = num
					sc.CalloutErrorAt = at
				} else {
					sc.Unsupported = true
				}
			case "callout_data":
				if n, err := strconv.ParseInt(v, 10, 32); err == nil {
					sc.HasCalloutData = true
					sc.CalloutData = int32(n)
				} else {
					sc.Unsupported = true
				}
			case "substitute_skip":
				if n, err := strconv.ParseUint(v, 10, 31); err == nil {
					sc.SubstituteSkip = int(n)
				} else {
					sc.Unsupported = true
				}
			case "substitute_stop":
				if n, err := strconv.ParseUint(v, 10, 31); err == nil {
					sc.SubstituteStop = int(n)
				} else {
					sc.Unsupported = true
				}
			case "ovector":
				if n, err := strconv.ParseUint(v, 10, 16); err == nil {
					sc.HasOvector = true
					sc.Ovector = uint32(n)
				} else {
					sc.Unsupported = true
				}
			case "get", "copy":
				// Display-only substring extraction in pcre2test.
			default:
				sc.Unsupported = true
			}
			continue
		}

		if applyCommonFlagModifier(name, neg, &sc.SubOptions, &sc.Global, &sc.AltGlobal, &sc.SubstituteCallout, &sc.DFA) {
			continue
		}

		switch name {
		case "anchored":
			applyMatchOpt(optAnchored)
		case "endanchored":
			applyMatchOpt(optEndAnchored)
		case "notbol":
			applyMatchOpt(optNotBOL)
		case "noteol":
			applyMatchOpt(optNotEOL)
		case "notempty":
			applyMatchOpt(optNotEmpty)
		case "notempty_atstart":
			applyMatchOpt(optNotEmptyAtStart)
		case "no_utf_check":
			applyMatchOpt(optNoUTFCheck)
		case "copy_matched_subject":
			applyMatchOpt(optCopyMatchedSubject)
		case "disable_recurseloop_check":
			applyMatchOpt(optDisableRecurseLoopCheck)
		case "dfa_restart":
			applyMatchOpt(optDFARestart)
		case "dfa_shortest":
			applyMatchOpt(optDFAShortest)
		case "partial_soft", "ps":
			if neg {
				sc.PartialMode = 0
				sc.MatchOptions &^= optPartialSoft
			} else {
				sc.PartialMode = 1
				sc.MatchOptions &^= optPartialHard
				sc.MatchOptions |= optPartialSoft
			}
		case "partial_hard", "ph":
			if neg {
				sc.PartialMode = 0
				sc.MatchOptions &^= optPartialHard
			} else {
				sc.PartialMode = 2
				sc.MatchOptions &^= optPartialSoft
				sc.MatchOptions |= optPartialHard
			}
		case "callout_none":
			sc.CalloutNone = !neg
		case "mark", "startchar", "aftertext", "allaftertext", "allcaptures", "allusedtext", "memory", "framesize", "heapframes_size", "getall", "callout_capture", "callout_no_where", "callout_extra", "no_jit", "null_context", "zero_terminate", "find_limits", "find_limits_noheap":
			// Display-only modifiers in pcre2test.
		default:
			sc.Unsupported = true
		}
	}
}

// ParseCompileModifiers extracts basic PCRE2 compile option flags from a
// pcre2test modifier string.
func ParseCompileModifiers(mods string, forbidUTF bool) (options uint32, unsupported bool) {
	return compileModifiersFromConfig(ParsePatternConfig(mods, forbidUTF))
}

func compileModifiersFromConfig(cfg PatternConfig) (options uint32, unsupported bool) {
	if cfg.ExtraOptions != 0 || cfg.Newline != 0 || cfg.BSR != 0 || cfg.ParensNestLimit != 0 || cfg.MaxPatternLength != 0 || cfg.HasMaxVarLookbehind || cfg.HasConvert {
		return cfg.Options, true
	}
	return cfg.Options, cfg.Unsupported
}

func (f *File) String() string {
	return fmt.Sprintf("File(%s, %d cases)", f.Path, len(f.Cases))
}
