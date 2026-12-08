package pcre

import "strings"

const (
	pcre2EscapedLiterals = `\?*+|.^${}[]()`
	posixMetaEscapes     = "(){}123456789"
)

var (
	pcre2EscapedLiteralTable = makeEscapedByteTable(pcre2EscapedLiterals)
	posixMetaEscapeTable     = makeEscapedByteTable(posixMetaEscapes)
)

// makeEscapedByteTable builds a 256-entry membership table containing byte 0x00
// (so embedded NUL bytes are escaped identically to pcre2_pattern_convert) plus
// every byte in set.
func makeEscapedByteTable(set string) [256]bool {
	var tbl [256]bool
	tbl[0] = true
	for i := 0; i < len(set); i++ {
		tbl[set[i]] = true
	}
	return tbl
}

func isGlobPunct(b byte) bool {
	return (b >= '!' && b <= '/') ||
		(b >= ':' && b <= '@') ||
		(b >= '[' && b <= '`') ||
		(b >= '{' && b <= '~')
}

func validateConvertConfig(cfg ConvertConfig, subj subjectView) (sep, esc byte, maxOutLen int, hasMaxLen, utf bool, err error) {
	sep = cfg.GlobSeparator
	if sep == 0 {
		sep = '/'
	} else if sep != '/' && sep != '\\' && sep != '.' {
		return 0, 0, 0, false, false, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Byte:    SomeInt(int(sep)),
			Message: "invalid glob separator (must be '/', '\\', or '.')",
		}
	}

	esc, _ = cfg.GlobEscape.Byte()
	if cfg.GlobEscape.IsCustom() && esc != 0 && !isGlobPunct(esc) {
		return 0, 0, 0, false, false, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Byte:    SomeInt(int(esc)),
			Message: "invalid glob escape character (must be 0 or ASCII punctuation)",
		}
	}

	maxOutLen, hasMaxLen = cfg.MaxOutputLength.Get()
	if hasMaxLen && maxOutLen < 0 {
		return 0, 0, 0, false, false, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Message: "negative maximum output length",
		}
	}

	switch cfg.Mode {
	case ConvertModeGlob:
	case ConvertModePosixBasic, ConvertModePosixExtended:
		if cfg.GlobNoWildSeparator || cfg.GlobNoStarStar {
			return 0, 0, 0, false, false, &ConfigError{
				Kind:    ConfigErrorInvalidOption,
				Offset:  0,
				Message: "glob convert options are not allowed with POSIX convert modes",
			}
		}
	default:
		return 0, 0, 0, false, false, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Offset:  0,
			Message: "invalid or unset ConvertMode",
		}
	}

	utf = cfg.UTF
	if utf && !cfg.NoUTFCheck {
		if badOff, ok := subj.validateUTF8(0); !ok {
			return 0, 0, 0, false, false, &CompileError{
				Code:    CompileErrBadUTF8Pattern,
				Offset:  badOff,
				Message: "invalid UTF-8 string in pattern",
			}
		}
	}
	return sep, esc, maxOutLen, hasMaxLen, utf, nil
}

// ConvertPattern translates a glob, basic POSIX, or extended POSIX pattern
// string into a PCRE2 regular expression string according to cfg, matching
// upstream pcre2_pattern_convert().
func ConvertPattern(pattern string, cfg ConvertConfig) (string, error) {
	sep, esc, maxOutLen, hasMaxLen, utf, err := validateConvertConfig(cfg, newStringSubject(pattern))
	if err != nil {
		return "", err
	}
	var out []byte
	if cfg.Mode == ConvertModeGlob {
		out, err = convertGlob(cfg.toInternalMask(), pattern, utf, sep, esc, hasMaxLen, maxOutLen)
	} else {
		out, err = convertPosix(cfg.Mode == ConvertModePosixExtended, pattern, utf, hasMaxLen, maxOutLen)
	}
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ConvertPatternBytes translates a glob, basic POSIX, or extended POSIX pattern
// byte slice into a PCRE2 regular expression byte slice according to cfg,
// matching upstream pcre2_pattern_convert().
func ConvertPatternBytes(pattern []byte, cfg ConvertConfig) ([]byte, error) {
	sep, esc, maxOutLen, hasMaxLen, utf, err := validateConvertConfig(cfg, newBytesSubject(pattern))
	if err != nil {
		return nil, err
	}
	if cfg.Mode == ConvertModeGlob {
		return convertGlob(cfg.toInternalMask(), pattern, utf, sep, esc, hasMaxLen, maxOutLen)
	}
	return convertPosix(cfg.Mode == ConvertModePosixExtended, pattern, utf, hasMaxLen, maxOutLen)
}

func convertUTF8CharLen[S ~[]byte | ~string](data S, utf bool) (uint32, int) {
	b0 := data[0]
	if !utf || b0 < 0xc0 {
		return uint32(b0), 1
	}
	var extra int
	var mask byte
	switch {
	case (b0 & 0x20) == 0:
		extra = 1
		mask = 0x1f
	case (b0 & 0x10) == 0:
		extra = 2
		mask = 0x0f
	case (b0 & 0x08) == 0:
		extra = 3
		mask = 0x07
	case (b0 & 0x04) == 0:
		extra = 4
		mask = 0x03
	default:
		extra = 5
		mask = 0x01
	}
	if 1+extra > len(data) {
		extra = len(data) - 1
	}
	c := uint32(b0 & mask)
	for i := 1; i <= extra; i++ {
		c = (c << 6) | uint32(data[i]&0x3f)
	}
	return c, 1 + extra
}

const (
	posixStartRegex = iota
	posixAnchored
	posixNotBracket
	posixClassNotStarted
	posixClassStarting
	posixClassStarted
)

func convertInitCap(patLen, mult, overhead int, hasMaxLen bool, maxLen int) int {
	initCap := maxInt
	if patLen <= (maxInt-overhead)/mult {
		initCap = patLen*mult + overhead
	}
	if hasMaxLen && initCap > maxLen {
		initCap = maxLen
	}
	return initCap
}

func convertMaxLenError(maxLen int) error {
	return &LimitError{
		Phase:   PhaseCompile,
		Kind:    LimitMemory,
		Limit:   uint64(maxLen),
		Message: "converted pattern exceeds maximum output length",
	}
}

type convertBuf struct {
	out        []byte
	maxBytes   int
	limited    bool
	overflowed bool
}

func (b *convertBuf) putByte(c byte) bool {
	if b.limited {
		if b.overflowed || len(b.out) >= b.maxBytes {
			b.overflowed = true
			return false
		}
	}
	b.out = append(b.out, c)
	return true
}

func (b *convertBuf) putString(s string) bool {
	if len(s) == 0 {
		return true
	}
	if b.limited {
		if b.overflowed || len(s) > b.maxBytes-len(b.out) {
			b.overflowed = true
			return false
		}
	}
	b.out = append(b.out, s...)
	return true
}

func putConvertSpan[S ~[]byte | ~string](b *convertBuf, s S) bool {
	if len(s) == 0 {
		return true
	}
	if b.limited {
		if b.overflowed || len(s) > b.maxBytes-len(b.out) {
			b.overflowed = true
			return false
		}
	}
	b.out = append(b.out, s...)
	return true
}

func convertPosix[S ~[]byte | ~string](extended bool, pattern S, utf bool, hasMaxLen bool, maxLen int) ([]byte, error) {
	out := convertBuf{
		out:      make([]byte, 0, convertInitCap(len(pattern), 1, 16, hasMaxLen, maxLen)),
		maxBytes: maxLen,
		limited:  hasMaxLen,
	}
	if !out.putString("(*NUL)") {
		return nil, convertMaxLenError(maxLen)
	}

	var (
		bracount      uint32
		posixState    = posixStartRegex
		lastspecial   uint32
		nextisliteral bool
	)

	pos := 0
	for pos < len(pattern) {
		charStart := pos
		c, clength := convertUTF8CharLen(pattern[pos:], utf)
		pos += clength

		sc := c
		if nextisliteral {
			sc = 0
		}
		nextisliteral = false

		if posixState >= posixClassNotStarted {
			if c == ']' {
				if !out.putByte(']') {
					return nil, convertMaxLenError(maxLen)
				}
				posixState = posixNotBracket
			} else {
				switch posixState {
				case posixClassStarted:
					if c >= 'a' && c <= 'z' {
						break
					}
					posixState = posixClassNotStarted
					if c == ':' && pos < len(pattern) && pattern[pos] == ']' {
						if !out.putString(":]") {
							return nil, convertMaxLenError(maxLen)
						}
						pos++
						continue
					}
					fallthrough
				case posixClassNotStarted:
					if c == '[' {
						posixState = posixClassStarting
					}
				case posixClassStarting:
					if c == ':' {
						posixState = posixClassStarted
					}
				}
				if c == '\\' && !out.putByte('\\') {
					return nil, convertMaxLenError(maxLen)
				}
				if !putConvertSpan(&out, pattern[charStart:pos]) {
					return nil, convertMaxLenError(maxLen)
				}
			}
			continue
		}

		switch sc {
		case '[':
			if !out.putByte('[') {
				return nil, convertMaxLenError(maxLen)
			}
			posixState = posixClassNotStarted
			if pos < len(pattern) {
				if pattern[pos] == '^' {
					pos++
					if !out.putByte('^') {
						return nil, convertMaxLenError(maxLen)
					}
				}
				if pos < len(pattern) && pattern[pos] == ']' {
					pos++
					if !out.putByte(']') {
						return nil, convertMaxLenError(maxLen)
					}
				}
			}

		case '\\':
			if pos >= len(pattern) {
				return nil, &CompileError{
					Code:    CompileErrEndBackslash,
					Offset:  len(pattern),
					Message: `\ at end of pattern`,
				}
			}
			if extended {
				nextisliteral = true
			} else {
				nb := pattern[pos]
				if nb < 255 && posixMetaEscapeTable[nb] {
					if nb >= '0' && nb <= '9' && !out.putByte('\\') {
						return nil, convertMaxLenError(maxLen)
					}
					if !out.putByte(nb) {
						return nil, convertMaxLenError(maxLen)
					}
					lastspecial = uint32(nb)
					pos++
				} else {
					nextisliteral = true
				}
			}

		case ')':
			if !extended || bracount == 0 {
				if !out.putByte('\\') || !putConvertSpan(&out, pattern[charStart:pos]) {
					return nil, convertMaxLenError(maxLen)
				}
				lastspecial = 0xff
				posixState = posixNotBracket
				break
			}
			bracount--
			lastspecial = c
			if !out.putByte(byte(c)) {
				return nil, convertMaxLenError(maxLen)
			}

		case '(':
			bracount++
			fallthrough
		case '?', '+', '{', '}', '|':
			if !extended {
				if !out.putByte('\\') || !putConvertSpan(&out, pattern[charStart:pos]) {
					return nil, convertMaxLenError(maxLen)
				}
				lastspecial = 0xff
				posixState = posixNotBracket
				break
			}
			fallthrough
		case '.', '$':
			posixState = posixNotBracket
			lastspecial = c
			if !out.putByte(byte(c)) {
				return nil, convertMaxLenError(maxLen)
			}

		case '*':
			if lastspecial != '*' {
				if !extended && (posixState < posixNotBracket || lastspecial == '(') {
					if !out.putByte('\\') || !putConvertSpan(&out, pattern[charStart:pos]) {
						return nil, convertMaxLenError(maxLen)
					}
					lastspecial = 0xff
					posixState = posixNotBracket
					break
				}
				lastspecial = c
				if !out.putByte(byte(c)) {
					return nil, convertMaxLenError(maxLen)
				}
			}

		case '^':
			if extended {
				lastspecial = c
				if !out.putByte(byte(c)) {
					return nil, convertMaxLenError(maxLen)
				}
				break
			}
			if posixState == posixStartRegex || lastspecial == '(' {
				posixState = posixAnchored
				lastspecial = c
				if !out.putByte(byte(c)) {
					return nil, convertMaxLenError(maxLen)
				}
				break
			}
			fallthrough

		default:
			if c < 255 && pcre2EscapedLiteralTable[byte(c)] {
				if !out.putByte('\\') || !putConvertSpan(&out, pattern[charStart:pos]) {
					return nil, convertMaxLenError(maxLen)
				}
				lastspecial = 0xff
				posixState = posixNotBracket
				break
			}
			lastspecial = 0xff
			if !putConvertSpan(&out, pattern[charStart:pos]) {
				return nil, convertMaxLenError(maxLen)
			}
			posixState = posixNotBracket
		}
	}

	if posixState >= posixClassNotStarted {
		return nil, &CompileError{
			Code:    CompileErrMissingSquareBracket,
			Offset:  len(pattern),
			Message: "missing terminating ] for character class",
		}
	}

	return out.out, nil
}

func convertGlobParseClass[S ~[]byte | ~string](pattern S, pos int, out *convertBuf, separator byte) (nextPos int, matchesSep, ok bool) {
	start := pos + 1
	p := start
	var c byte
	for {
		if p >= len(pattern) {
			return pos, false, false
		}
		c = pattern[p]
		p++
		if c < 'a' || c > 'z' {
			break
		}
	}
	if c != ':' || p >= len(pattern) || pattern[p] != ']' {
		return pos, false, false
	}
	name := string(pattern[start : p-1])
	matchesSep, ok = defaultTables.matchPOSIXClassByte(name, separator)
	if !ok {
		return pos, false, false
	}
	putConvertSpan(out, pattern[start-2:p+1])
	return p + 1, matchesSep, true
}

func convertGlobPrintSeparator(out *convertBuf, separator byte, withEscape bool) {
	if withEscape {
		out.putByte('\\')
	}
	out.putByte(separator)
}

func convertGlobPrintWildcard(out *convertBuf, separator byte, withEscape bool) {
	out.putString("[^")
	convertGlobPrintSeparator(out, separator, withEscape)
	out.putByte(']')
}

func convertSyntaxCompileError(code CompileErrorCode, offset int) error {
	msg := "syntax error in pattern conversion"
	if code == CompileErrMissingSquareBracket {
		msg = "missing terminating ] for character class"
	}
	return &CompileError{
		Code:    code,
		Offset:  offset,
		Message: msg,
	}
}

func convertGlobParseRange[S ~[]byte | ~string](pattern S, p int, out *convertBuf, utf bool, separator byte, withEscape bool, escape byte, noWildSep bool) (int, error) {
	if p >= len(pattern) {
		return p, convertSyntaxCompileError(CompileErrMissingSquareBracket, p)
	}

	isNegative := false
	separatorSeen := false

	if pattern[p] == '!' || pattern[p] == '^' {
		p++
		if p >= len(pattern) {
			return p, convertSyntaxCompileError(CompileErrMissingSquareBracket, p)
		}
		isNegative = true
		out.putString("[^")
		if !noWildSep {
			convertGlobPrintSeparator(out, separator, withEscape)
		}
	} else {
		out.putByte('[')
	}

	hasPrevC := false
	var prevC uint32

	if pattern[p] == ']' {
		out.putString(`\]`)
		hasPrevC = true
		prevC = ']'
		p++
	}

	for p < len(pattern) {
		charStart := p
		c, clen := convertUTF8CharLen(pattern[p:], utf)
		p += clen

		if c == ']' {
			out.putByte(']')
			if !isNegative && !noWildSep && separatorSeen {
				out.putString("(?<!")
				convertGlobPrintSeparator(out, separator, withEscape)
				out.putByte(')')
			}
			return p, nil
		}

		if p >= len(pattern) {
			break
		}

		if c == '[' && pattern[p] == ':' {
			if nextP, matchesSep, ok := convertGlobParseClass(pattern, p, out, separator); ok {
				p = nextP
				hasPrevC = false
				prevC = 0
				if !isNegative && matchesSep {
					separatorSeen = true
				}
				continue
			}
		} else if c == '-' && hasPrevC && pattern[p] != ']' {
			out.putByte('-')
			charStart = p
			c, clen = convertUTF8CharLen(pattern[p:], utf)
			p += clen

			if p >= len(pattern) {
				break
			}

			if escape != 0 && c == uint32(escape) {
				charStart = p
				c, clen = convertUTF8CharLen(pattern[p:], utf)
				p += clen
			} else if c == '[' && pattern[p] == ':' {
				return p, convertSyntaxCompileError(CompileErrConvertSyntax, p)
			}

			if prevC > c {
				return p, convertSyntaxCompileError(CompileErrConvertSyntax, p)
			}

			if prevC < uint32(separator) && uint32(separator) < c {
				separatorSeen = true
			}

			hasPrevC = false
			prevC = 0
		} else {
			if escape != 0 && c == uint32(escape) {
				charStart = p
				c, clen = convertUTF8CharLen(pattern[p:], utf)
				p += clen
				if p >= len(pattern) {
					break
				}
			}
			hasPrevC = true
			prevC = c
		}

		if c == '[' || c == ']' || c == '\\' || c == '-' {
			out.putByte('\\')
		}
		if c == uint32(separator) {
			separatorSeen = true
		}
		putConvertSpan(out, pattern[charStart:p])
	}

	return p, convertSyntaxCompileError(CompileErrMissingSquareBracket, p)
}

func convertGlob[S ~[]byte | ~string](options convertOption, pattern S, utf bool, separator byte, escape byte, hasMaxLen bool, maxLen int) ([]byte, error) {
	noWildSep := (options & convertGlobNoWildSeparator) != 0
	noStarStar := (options & convertGlobNoStarStar) != 0
	withEscape := strings.IndexByte(pcre2EscapedLiterals, separator) >= 0

	out := convertBuf{
		out:      make([]byte, 0, convertInitCap(len(pattern), 2, 16, hasMaxLen, maxLen)),
		maxBytes: maxLen,
		limited:  hasMaxLen,
	}
	out.putString("(?s)")

	isStart := true
	if len(pattern) > 0 && pattern[0] == '*' {
		if noWildSep {
			isStart = false
		} else if !noStarStar && len(pattern) > 1 && pattern[1] == '*' {
			isStart = false
		}
	}
	if isStart {
		out.putString(`\A`)
	}

	var (
		inAtomic      bool
		afterStarStar bool
		noSlashZ      bool
	)

	pos := 0
	for pos < len(pattern) {
		c := pattern[pos]
		pos++

		if c == '*' {
			isStart = (pos == 1)
			if inAtomic {
				out.putByte(')')
				inAtomic = false
			}

			if !noStarStar && pos < len(pattern) && pattern[pos] == '*' {
				afterSeparator := isStart || (pattern[pos-2] == separator)
				for pos < len(pattern) && pattern[pos] == '*' {
					pos++
				}
				if pos >= len(pattern) {
					noSlashZ = true
					break
				}
				afterStarStar = true
				if afterSeparator && escape != 0 && pattern[pos] == escape &&
					pos+1 < len(pattern) && pattern[pos+1] == separator {
					pos++
				}
				if isStart {
					if pattern[pos] != separator {
						continue
					}
					out.putString(`(?:\A|`)
					convertGlobPrintSeparator(&out, separator, withEscape)
					out.putByte(')')
					pos++
					continue
				}

				out.putString("(*COMMIT)")
				if !afterSeparator || pattern[pos] != separator {
					out.putString(".*?")
					continue
				}

				out.putString("(?:.*?")
				convertGlobPrintSeparator(&out, separator, withEscape)
				out.putString(")??")
				pos++
				continue
			}

			for pos < len(pattern) && pattern[pos] == '*' {
				pos++
			}

			if noWildSep {
				if pos >= len(pattern) {
					noSlashZ = true
					break
				}
				if isStart {
					continue
				}
			}

			if !isStart {
				if afterStarStar {
					out.putString("(?>")
					inAtomic = true
				} else {
					out.putString("(*COMMIT)")
				}
			}

			if noWildSep {
				out.putByte('.')
			} else {
				convertGlobPrintWildcard(&out, separator, withEscape)
			}

			if pos >= len(pattern) {
				out.putString("*+")
			} else {
				out.putString("*?")
			}
			continue
		}

		if c == '?' {
			if noWildSep {
				out.putByte('.')
			} else {
				convertGlobPrintWildcard(&out, separator, withEscape)
			}
			continue
		}

		if c == '[' {
			nextPos, err := convertGlobParseRange(pattern, pos, &out, utf, separator, withEscape, escape, noWildSep)
			if err != nil {
				return nil, err
			}
			pos = nextPos
			continue
		}

		if escape != 0 && c == escape {
			if pos >= len(pattern) {
				return nil, convertSyntaxCompileError(CompileErrConvertSyntax, pos)
			}
			c = pattern[pos]
			pos++
		}

		if c < 255 && pcre2EscapedLiteralTable[c] {
			out.putByte('\\')
		}
		out.putByte(c)
	}

	if !noSlashZ {
		out.putString(`\z`)
	}
	if inAtomic {
		out.putByte(')')
	}

	if hasMaxLen && (out.overflowed || len(out.out) > maxLen) {
		return nil, convertMaxLenError(maxLen)
	}

	return out.out, nil
}
