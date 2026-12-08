package pcre

import (
	"fmt"

	"github.com/greatliontech/pcre-go/internal/ucp"
)

const (
	// TargetPCRE2Version is the pinned upstream PCRE2 release version.
	TargetPCRE2Version = "10.49"

	// TargetUnicodeVersion is the pinned Unicode Character Database version
	// bundled with TargetPCRE2Version.
	TargetUnicodeVersion = ucp.UnicodeVersion
)

// charProp is the compact internal 10-bit bitmap of fundamental 8-bit character
// classes stored in PCRE2's cbits table.
type charProp uint16

const (
	charSpace charProp = 1 << iota
	charXDigit
	charDigit
	charUpper
	charLower
	charWord
	charGraph
	charPrint
	charPunct
	charCntrl
)

// CharProps specifies the 10 fundamental 8-bit character-class memberships for
// a single byte in a [TableSpec].
//
// In PCRE2, the remaining POSIX character classes (alnum, alpha, blank, and
// ascii) are derived from these 10 fundamental classes:
//   - alnum = Word excluding '_'
//   - alpha = Word excluding Digit and '_'
//   - blank = Space excluding 0x0A..0x0D
//   - ascii = Print || Cntrl
type CharProps struct {
	// Space marks whitespace bytes ([:space:] and \s in non-UCP mode).
	Space bool
	// XDigit marks hexadecimal digit bytes ([:xdigit:]).
	XDigit bool
	// Digit marks decimal digit bytes ([:digit:] and \d in non-UCP mode).
	Digit bool
	// Upper marks uppercase letter bytes ([:upper:]).
	Upper bool
	// Lower marks lowercase letter bytes ([:lower:]).
	Lower bool
	// Word marks word bytes ([:word:] and \w in non-UCP mode: alphanumeric or '_').
	Word bool
	// Graph marks graphical non-space bytes ([:graph:]).
	Graph bool
	// Print marks printable bytes including space ([:print:]).
	Print bool
	// Punct marks punctuation bytes ([:punct:]).
	Punct bool
	// Cntrl marks control bytes ([:cntrl:]).
	Cntrl bool
}

func (p CharProps) toBitmask() charProp {
	var m charProp
	if p.Space {
		m |= charSpace
	}
	if p.XDigit {
		m |= charXDigit
	}
	if p.Digit {
		m |= charDigit
	}
	if p.Upper {
		m |= charUpper
	}
	if p.Lower {
		m |= charLower
	}
	if p.Word {
		m |= charWord
	}
	if p.Graph {
		m |= charGraph
	}
	if p.Print {
		m |= charPrint
	}
	if p.Punct {
		m |= charPunct
	}
	if p.Cntrl {
		m |= charCntrl
	}
	return m
}

func (m charProp) toCharProps() CharProps {
	return CharProps{
		Space:  (m & charSpace) != 0,
		XDigit: (m & charXDigit) != 0,
		Digit:  (m & charDigit) != 0,
		Upper:  (m & charUpper) != 0,
		Lower:  (m & charLower) != 0,
		Word:   (m & charWord) != 0,
		Graph:  (m & charGraph) != 0,
		Print:  (m & charPrint) != 0,
		Punct:  (m & charPunct) != 0,
		Cntrl:  (m & charCntrl) != 0,
	}
}

// cbit indices matching charProp bit order (charSpace = 1<<0 .. charCntrl = 1<<9).
const (
	cbitSpace  = 0
	cbitXDigit = 1
	cbitDigit  = 2
	cbitUpper  = 3
	cbitLower  = 4
	cbitWord   = 5
	cbitGraph  = 6
	cbitPrint  = 7
	cbitPunct  = 8
	cbitCntrl  = 9
)

// TableSpec defines the 8-bit character mappings and fundamental character
// class memberships used to build an immutable *[Tables] value.
type TableSpec struct {
	// Lower maps each byte b to its lowercase equivalent (or b itself).
	Lower [256]byte
	// Upper maps each byte b to its uppercase equivalent (or b itself).
	Upper [256]byte
	// Props holds the fundamental CharProps memberships for each byte b.
	Props [256]CharProps
}

// Tables is an immutable, concurrency-safe 8-bit character table holding case
// mappings and precomputed class bitmaps.
// Construct custom tables with [NewTables] or obtain the standard ASCII table
// with [DefaultTables]; passing an uninitialized zero-value &Tables{} to
// [Compile] or [CompileBytes] returns a [ConfigError] ([ConfigErrorInvalidTables]).
type Tables struct {
	lower       [256]byte
	upper       [256]byte
	flipCase    [256]byte
	cbits       [10][32]byte
	props       [256]charProp
	asciiProps  charProp
	initialized bool
}

func (t *Tables) effective() *Tables {
	if t == nil || !t.initialized {
		return defaultTables
	}
	return t
}

func (t *Tables) rawProps(b byte) charProp {
	return t.effective().props[b]
}

var (
	defaultTableSpec = buildDefaultTableSpec()
	defaultTables    = mustBuildDefaultTables()
)

func buildDefaultTableSpec() TableSpec {
	var s TableSpec
	for i := 0; i < 256; i++ {
		b := byte(i)
		s.Lower[i] = b
		s.Upper[i] = b
		switch {
		case b >= 'A' && b <= 'Z':
			s.Lower[i] = b + ('a' - 'A')
			s.Props[i] = CharProps{
				Upper:  true,
				Word:   true,
				Graph:  true,
				Print:  true,
				XDigit: b <= 'F',
			}
		case b >= 'a' && b <= 'z':
			s.Upper[i] = b - ('a' - 'A')
			s.Props[i] = CharProps{
				Lower:  true,
				Word:   true,
				Graph:  true,
				Print:  true,
				XDigit: b <= 'f',
			}
		case b >= '0' && b <= '9':
			s.Props[i] = CharProps{
				Digit:  true,
				XDigit: true,
				Word:   true,
				Graph:  true,
				Print:  true,
			}
		case b == ' ':
			s.Props[i] = CharProps{
				Space: true,
				Print: true,
			}
		case b >= 0x09 && b <= 0x0D:
			s.Props[i] = CharProps{
				Space: true,
				Cntrl: true,
			}
		case b < 0x20 || b == 0x7F:
			s.Props[i] = CharProps{
				Cntrl: true,
			}
		case b >= 0x21 && b <= 0x7E:
			s.Props[i] = CharProps{
				Punct: true,
				Graph: true,
				Print: true,
				Word:  b == '_',
			}
		}
	}
	return s
}

func mustBuildDefaultTables() *Tables {
	t, err := NewTables(defaultTableSpec)
	if err != nil {
		panic("pcre: invalid default tables: " + err.Error())
	}
	return t
}

// DefaultTableSpec returns a copy of the default ASCII/C-locale TableSpec.
func DefaultTableSpec() TableSpec {
	return defaultTableSpec
}

// DefaultTables returns the default immutable ASCII/C-locale character tables
// matching PCRE2's pcre2_chartables.c.dist.
func DefaultTables() *Tables {
	return defaultTables
}

// NewTables validates spec and constructs an immutable *Tables.
//
// Validation enforces:
//   - Lower and Upper must form reciprocal 2-element case pairs (no 3-cycles,
//     and Lower[Upper[b]] == b / Upper[Lower[b]] == b for every cased byte).
//   - Case mappings must not cross the ASCII boundary (< 0x80 vs >= 0x80).
//   - Upper and Lower in Props must be mutually exclusive and consistent with
//     any byte where Lower[b] != b or Upper[b] != b.
//   - '_' (0x5F) must have Word set and must not be marked as Lower, Upper, or Digit.
//   - Every byte with Lower, Upper, or Digit must also have Word set, every
//     byte with Digit must also have XDigit set, and Digit must be disjoint
//     from Lower and Upper, preserving PCRE2's identities for [:alnum:],
//     [:alpha:], and ctypes.
func NewTables(spec TableSpec) (*Tables, error) {
	if !spec.Props['_'].Word {
		return nil, &ConfigError{
			Kind:    ConfigErrorInvalidTables,
			Byte:    SomeInt('_'),
			Message: "underscore '_' (0x5f) must have Word set",
		}
	}
	if spec.Props['_'].Lower || spec.Props['_'].Upper || spec.Props['_'].Digit {
		return nil, &ConfigError{
			Kind:    ConfigErrorInvalidTables,
			Byte:    SomeInt('_'),
			Message: "underscore '_' (0x5f) must not have Lower, Upper, or Digit set",
		}
	}

	var (
		props     [256]charProp
		flipCase  [256]byte
		cbits     [10][32]byte
		highProps charProp
	)
	for i := 0; i < 256; i++ {
		props[i] = spec.Props[i].toBitmask()
		if i >= 128 {
			highProps |= props[i]
		}
	}

	for i := 0; i < 256; i++ {
		b := byte(i)
		lo := spec.Lower[i]
		up := spec.Upper[i]
		p := props[i]

		if (p&charLower) != 0 && (p&charUpper) != 0 {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidTables,
				Byte:    SomeInt(i),
				Message: "Lower and Upper cannot both be set on the same byte",
			}
		}
		if lo != b && up != b {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidTables,
				Byte:    SomeInt(i),
				Message: fmt.Sprintf("byte 0x%02x has both Lower=0x%02x and Upper=0x%02x (must be 2-element reciprocal pair)", b, lo, up),
			}
		}
		if lo != b {
			if (b < 0x80) != (lo < 0x80) {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidTables,
					Byte:    SomeInt(i),
					Message: fmt.Sprintf("case mapping 0x%02x -> 0x%02x crosses ASCII boundary", b, lo),
				}
			}
			if spec.Upper[lo] != b {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidTables,
					Byte:    SomeInt(i),
					Message: fmt.Sprintf("non-reciprocal Lower mapping 0x%02x -> 0x%02x (Upper[0x%02x]=0x%02x)", b, lo, lo, spec.Upper[lo]),
				}
			}
			if (p & charUpper) == 0 {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidTables,
					Byte:    SomeInt(i),
					Message: fmt.Sprintf("byte 0x%02x with Lower[b]=0x%02x must have Upper set", b, lo),
				}
			}
			if (props[lo] & charLower) == 0 {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidTables,
					Byte:    SomeInt(int(lo)),
					Message: fmt.Sprintf("lowercase target 0x%02x (from 0x%02x) must have Lower set", lo, b),
				}
			}
		}
		if up != b {
			if (b < 0x80) != (up < 0x80) {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidTables,
					Byte:    SomeInt(i),
					Message: fmt.Sprintf("case mapping 0x%02x -> 0x%02x crosses ASCII boundary", b, up),
				}
			}
			if spec.Lower[up] != b {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidTables,
					Byte:    SomeInt(i),
					Message: fmt.Sprintf("non-reciprocal Upper mapping 0x%02x -> 0x%02x (Lower[0x%02x]=0x%02x)", b, up, up, spec.Lower[up]),
				}
			}
			if (p & charLower) == 0 {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidTables,
					Byte:    SomeInt(i),
					Message: fmt.Sprintf("byte 0x%02x with Upper[b]=0x%02x must have Lower set", b, up),
				}
			}
			if (props[up] & charUpper) == 0 {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidTables,
					Byte:    SomeInt(int(up)),
					Message: fmt.Sprintf("uppercase target 0x%02x (from 0x%02x) must have Upper set", up, b),
				}
			}
		}
		if (p&(charLower|charUpper|charDigit)) != 0 && (p&charWord) == 0 {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidTables,
				Byte:    SomeInt(i),
				Message: "bytes with Lower, Upper, or Digit must also have Word set",
			}
		}
		if (p&charDigit) != 0 && (p&(charLower|charUpper)) != 0 {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidTables,
				Byte:    SomeInt(i),
				Message: "Digit cannot be combined with Lower or Upper",
			}
		}
		if (p&charDigit) != 0 && (p&charXDigit) == 0 {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidTables,
				Byte:    SomeInt(i),
				Message: "bytes with Digit must also have XDigit set",
			}
		}

		if lo != b {
			flipCase[i] = lo
		} else {
			flipCase[i] = up
		}

		for classIdx := 0; classIdx < 10; classIdx++ {
			if (p & (charProp(1) << classIdx)) != 0 {
				cbits[classIdx][i>>3] |= byte(1 << (i & 7))
			}
		}
	}

	return &Tables{
		lower:       spec.Lower,
		upper:       spec.Upper,
		flipCase:    flipCase,
		cbits:       cbits,
		props:       props,
		asciiProps:  ^highProps,
		initialized: true,
	}, nil
}

// Spec reconstructs and returns a value copy of the TableSpec represented by t.
// If t is nil or uninitialized, DefaultTableSpec() is returned.
func (t *Tables) Spec() TableSpec {
	t = t.effective()
	spec := TableSpec{
		Lower: t.lower,
		Upper: t.upper,
	}
	for i, p := range t.props {
		spec.Props[i] = p.toCharProps()
	}
	return spec
}

// ToLower returns the lowercase mapping for b in t.
func (t *Tables) ToLower(b byte) byte {
	return t.effective().lower[b]
}

// ToUpper returns the uppercase mapping for b in t.
func (t *Tables) ToUpper(b byte) byte {
	return t.effective().upper[b]
}

// FlipCase returns the case-flipped partner of b in t (or b itself if uncased).
func (t *Tables) FlipCase(b byte) byte {
	return t.effective().flipCase[b]
}

// Props returns the fundamental CharProps memberships for b in t.
func (t *Tables) Props(b byte) CharProps {
	return t.effective().props[b].toCharProps()
}

// cbitsBitmap returns the precomputed 256-bit class bitmap for fundamental
// class cbitIdx in t.
func (t *Tables) cbitsBitmap(cbitIdx int) *[32]byte {
	t = t.effective()
	return &t.cbits[cbitIdx]
}

func (t *Tables) orCBits(dst *[32]byte, cbitIdx int, negated bool) {
	src := t.cbitsBitmap(cbitIdx)
	if negated {
		for i := range dst {
			dst[i] |= ^src[i]
		}
		return
	}
	for i := range dst {
		dst[i] |= src[i]
	}
}

func isPOSIXClassName(spec string) bool {
	switch spec {
	case "alpha", "alnum", "ascii", "blank", "cntrl", "digit", "graph",
		"lower", "print", "punct", "space", "upper", "word", "xdigit":
		return true
	default:
		return false
	}
}

// orPOSIXClass ORs the 256-bit POSIX class bitmap (or its complement when
// negated is true) into dst using t's precomputed cbits tables without
// closure allocations or per-byte loops. Returns false for unknown names.
func (t *Tables) orPOSIXClass(dst *[32]byte, spec string, caseless, negated bool) bool {
	t = t.effective()
	switch spec {
	case "cntrl":
		t.orCBits(dst, cbitCntrl, negated)
		return true
	case "digit":
		t.orCBits(dst, cbitDigit, negated)
		return true
	case "graph":
		t.orCBits(dst, cbitGraph, negated)
		return true
	case "lower":
		if !caseless {
			t.orCBits(dst, cbitLower, negated)
			return true
		}
	case "print":
		t.orCBits(dst, cbitPrint, negated)
		return true
	case "punct":
		t.orCBits(dst, cbitPunct, negated)
		return true
	case "space":
		t.orCBits(dst, cbitSpace, negated)
		return true
	case "upper":
		if !caseless {
			t.orCBits(dst, cbitUpper, negated)
			return true
		}
	case "word":
		t.orCBits(dst, cbitWord, negated)
		return true
	case "xdigit":
		t.orCBits(dst, cbitXDigit, negated)
		return true
	case "alpha":
	case "alnum":
		word := &t.cbits[cbitWord]
		for i := range dst {
			w := word[i]
			if i == '_'/8 {
				w &^= 1 << ('_' & 7)
			}
			if negated {
				w = ^w
			}
			dst[i] |= w
		}
		return true
	case "ascii":
		pr := &t.cbits[cbitPrint]
		ct := &t.cbits[cbitCntrl]
		for i := range dst {
			w := pr[i] | ct[i]
			if negated {
				w = ^w
			}
			dst[i] |= w
		}
		return true
	case "blank":
		sp := &t.cbits[cbitSpace]
		for i := range dst {
			w := sp[i]
			if i == 1 {
				// Clear 0x0A, 0x0B, 0x0C, 0x0D (bits 2..5 of byte 1).
				w &^= 0x3C
			}
			if negated {
				w = ^w
			}
			dst[i] |= w
		}
		return true
	default:
		return false
	}

	// "alpha", plus caseless "lower" and "upper": word &^ digit &^ {'_'}.
	word := &t.cbits[cbitWord]
	dig := &t.cbits[cbitDigit]
	for i := range dst {
		w := word[i] &^ dig[i]
		if i == '_'/8 {
			w &^= 1 << ('_' & 7)
		}
		if negated {
			w = ^w
		}
		dst[i] |= w
	}
	return true
}

// IsLower reports whether b has the Lower property in t.
func (t *Tables) IsLower(b byte) bool {
	return (t.rawProps(b) & charLower) != 0
}

// IsUpper reports whether b has the Upper property in t.
func (t *Tables) IsUpper(b byte) bool {
	return (t.rawProps(b) & charUpper) != 0
}

// IsDigit reports whether b has the Digit property in t.
func (t *Tables) IsDigit(b byte) bool {
	return (t.rawProps(b) & charDigit) != 0
}

// IsXDigit reports whether b has the XDigit property in t.
func (t *Tables) IsXDigit(b byte) bool {
	return (t.rawProps(b) & charXDigit) != 0
}

// IsSpace reports whether b has the Space property in t.
func (t *Tables) IsSpace(b byte) bool {
	return (t.rawProps(b) & charSpace) != 0
}

// IsWord reports whether b has the Word property in t.
func (t *Tables) IsWord(b byte) bool {
	return (t.rawProps(b) & charWord) != 0
}

// IsPunct reports whether b has the Punct property in t.
func (t *Tables) IsPunct(b byte) bool {
	return (t.rawProps(b) & charPunct) != 0
}

// IsGraph reports whether b has the Graph property in t.
func (t *Tables) IsGraph(b byte) bool {
	return (t.rawProps(b) & charGraph) != 0
}

// IsPrint reports whether b has the Print property in t.
func (t *Tables) IsPrint(b byte) bool {
	return (t.rawProps(b) & charPrint) != 0
}

// IsCntrl reports whether b has the Cntrl property in t.
func (t *Tables) IsCntrl(b byte) bool {
	return (t.rawProps(b) & charCntrl) != 0
}

// IsAlpha reports whether b belongs to the derived POSIX [:alpha:] class in t
// (word &^ digit &^ {'_'}).
func (t *Tables) IsAlpha(b byte) bool {
	p := t.rawProps(b)
	return (p&charWord) != 0 && (p&charDigit) == 0 && b != '_'
}

// IsAlnum reports whether b belongs to the derived POSIX [:alnum:] class in t
// (word &^ {'_'}).
func (t *Tables) IsAlnum(b byte) bool {
	return (t.rawProps(b)&charWord) != 0 && b != '_'
}

// IsBlank reports whether b belongs to the derived POSIX [:blank:] class in t
// (space &^ {0x0A, 0x0B, 0x0C, 0x0D}).
func (t *Tables) IsBlank(b byte) bool {
	return (t.rawProps(b)&charSpace) != 0 && (b < 0x0A || b > 0x0D)
}

// IsASCII reports whether b belongs to the derived POSIX [:ascii:] class in t
// (print | cntrl).
func (t *Tables) IsASCII(b byte) bool {
	return (t.rawProps(b) & (charPrint | charCntrl)) != 0
}

// matchPOSIXClassByte reports whether b belongs to the named POSIX class in t
// (case-sensitively) and whether spec is a recognized POSIX class name.
func (t *Tables) matchPOSIXClassByte(spec string, b byte) (matched, ok bool) {
	var bits [32]byte
	if !t.orPOSIXClass(&bits, spec, false, false) {
		return false, false
	}
	return (bits[b>>3] & (1 << (b & 7))) != 0, true
}
