package pcre

import "fmt"

type noCopy struct{}

func (*noCopy) Lock()   {}
func (*noCopy) Unlock() {}

// OptInt represents an optional int configuration setting. A zero-value
// OptInt is unset.
type OptInt struct {
	val int
	set bool
}

// SomeInt returns an OptInt set to v.
func SomeInt(v int) OptInt {
	return OptInt{val: v, set: true}
}

// NoInt returns an unset OptInt.
func NoInt() OptInt {
	return OptInt{}
}

// IsSet reports whether o has an explicit value.
func (o OptInt) IsSet() bool {
	return o.set
}

// Get returns the configured value and true if set, or (0, false) if unset.
func (o OptInt) Get() (int, bool) {
	if !o.set {
		return 0, false
	}
	return o.val, true
}

// ValueOr returns the configured value if set, or def if unset.
func (o OptInt) ValueOr(def int) int {
	if !o.set {
		return def
	}
	return o.val
}

// OptUint32 represents an optional uint32 configuration setting. A zero-value
// OptUint32 is unset.
type OptUint32 struct {
	val uint32
	set bool
}

// SomeUint32 returns an OptUint32 set to v.
func SomeUint32(v uint32) OptUint32 {
	return OptUint32{val: v, set: true}
}

// NoUint32 returns an unset OptUint32.
func NoUint32() OptUint32 {
	return OptUint32{}
}

// IsSet reports whether o has an explicit value.
func (o OptUint32) IsSet() bool {
	return o.set
}

// Get returns the configured value and true if set, or (0, false) if unset.
func (o OptUint32) Get() (uint32, bool) {
	if !o.set {
		return 0, false
	}
	return o.val, true
}

// ValueOr returns the configured value if set, or def if unset.
func (o OptUint32) ValueOr(def uint32) uint32 {
	if !o.set {
		return def
	}
	return o.val
}

// GlobEscape specifies the escape character for glob pattern conversion.
// A zero-value GlobEscape selects the compatibility target default ('\\').
type GlobEscape struct {
	esc    byte
	custom bool
}

// DefaultGlobEscape returns a GlobEscape that selects the default escape byte ('\\').
func DefaultGlobEscape() GlobEscape {
	return GlobEscape{}
}

// NoGlobEscape returns a GlobEscape that disables escape handling in glob conversion.
func NoGlobEscape() GlobEscape {
	return GlobEscape{esc: 0, custom: true}
}

// GlobEscapeByte returns a GlobEscape configured with byte b (0 disables escape
// handling; non-zero values are validated by ConvertPattern to be ASCII punctuation).
func GlobEscapeByte(b byte) GlobEscape {
	return GlobEscape{esc: b, custom: true}
}

// IsCustom reports whether g overrides the default glob escape character.
func (g GlobEscape) IsCustom() bool {
	return g.custom
}

// Byte returns the effective glob escape byte and true if escape handling is
// enabled, or (0, false) if disabled via NoGlobEscape() or GlobEscapeByte(0).
func (g GlobEscape) Byte() (byte, bool) {
	if !g.custom {
		return '\\', true
	}
	if g.esc == 0 {
		return 0, false
	}
	return g.esc, true
}

// Internal engine bitmasks mirroring upstream PCRE2 flag positions.
type compileOption uint32

const (
	optAnchored          compileOption = 0x80000000
	optNoUTFCheck        compileOption = 0x40000000
	optEndAnchored       compileOption = 0x20000000
	optAllowEmptyClass   compileOption = 0x00000001
	optAltBsUX           compileOption = 0x00000002
	optAutoCallout       compileOption = 0x00000004
	optCaseless          compileOption = 0x00000008
	optDollarEndOnly     compileOption = 0x00000010
	optDotAll            compileOption = 0x00000020
	optDupNames          compileOption = 0x00000040
	optExtended          compileOption = 0x00000080
	optFirstLine         compileOption = 0x00000100
	optMatchUnsetBackref compileOption = 0x00000200
	optMultiline         compileOption = 0x00000400
	optNeverUCP          compileOption = 0x00000800
	optNeverUTF          compileOption = 0x00001000
	optNoAutoCapture     compileOption = 0x00002000
	optNoAutoPossess     compileOption = 0x00004000
	optNoDotStarAnchor   compileOption = 0x00008000
	optNoStartOptimize   compileOption = 0x00010000
	optUCP               compileOption = 0x00020000
	optUngreedy          compileOption = 0x00040000
	optUTF               compileOption = 0x00080000
	optNeverBackslashC   compileOption = 0x00100000
	optAltCircumflex     compileOption = 0x00200000
	optAltVerbNames      compileOption = 0x00400000
	optUseOffsetLimit    compileOption = 0x00800000
	optExtendedMore      compileOption = 0x01000000
	optLiteral           compileOption = 0x02000000
	optMatchInvalidUTF   compileOption = 0x04000000
	optAltExtendedClass  compileOption = 0x08000000
)

type extraCompileOption uint32

const (
	extraAllowSurrogateEscapes extraCompileOption = 0x00000001
	extraBadEscapeIsLiteral    extraCompileOption = 0x00000002
	extraMatchWord             extraCompileOption = 0x00000004
	extraMatchLine             extraCompileOption = 0x00000008
	extraEscapedCrIsLf         extraCompileOption = 0x00000010
	extraAltBsUX               extraCompileOption = 0x00000020
	extraAllowLookaroundBsK    extraCompileOption = 0x00000040
	extraCaselessRestrict      extraCompileOption = 0x00000080
	extraASCIIBSD              extraCompileOption = 0x00000100
	extraASCIIBSS              extraCompileOption = 0x00000200
	extraASCIIBSW              extraCompileOption = 0x00000400
	extraASCIIPOSIX            extraCompileOption = 0x00000800
	extraASCIIDigit            extraCompileOption = 0x00001000
	extraPythonOctal           extraCompileOption = 0x00002000
	extraNoBs0                 extraCompileOption = 0x00004000
	extraNeverCallout          extraCompileOption = 0x00008000
	extraTurkishCasing         extraCompileOption = 0x00010000
)

type matchOption uint32

const (
	matchAnchored                matchOption = 0x80000000
	matchNoUTFCheck              matchOption = 0x40000000
	matchEndAnchored             matchOption = 0x20000000
	matchNotBOL                  matchOption = 0x00000001
	matchNotEOL                  matchOption = 0x00000002
	matchNotEmpty                matchOption = 0x00000004
	matchNotEmptyAtStart         matchOption = 0x00000008
	matchPartialSoft             matchOption = 0x00000010
	matchPartialHard             matchOption = 0x00000020
	matchCopyMatchedSubject      matchOption = 0x00004000
	matchDisableRecurseLoopCheck matchOption = 0x00040000
	matchLinearFallback          matchOption = 0x00080000
)

type dfaMatchOption uint32

const (
	dfaMatchAnchored           dfaMatchOption = 0x80000000
	dfaMatchNoUTFCheck         dfaMatchOption = 0x40000000
	dfaMatchEndAnchored        dfaMatchOption = 0x20000000
	dfaMatchNotBOL             dfaMatchOption = 0x00000001
	dfaMatchNotEOL             dfaMatchOption = 0x00000002
	dfaMatchNotEmpty           dfaMatchOption = 0x00000004
	dfaMatchNotEmptyAtStart    dfaMatchOption = 0x00000008
	dfaMatchPartialSoft        dfaMatchOption = 0x00000010
	dfaMatchPartialHard        dfaMatchOption = 0x00000020
	dfaMatchRestart            dfaMatchOption = 0x00000040
	dfaMatchShortest           dfaMatchOption = 0x00000080
	dfaMatchCopyMatchedSubject dfaMatchOption = 0x00004000
)

type substituteOption uint32

const (
	substituteGlobal          substituteOption = 0x00000100
	substituteExtended        substituteOption = 0x00000200
	substituteUnsetEmpty      substituteOption = 0x00000400
	substituteUnknownUnset    substituteOption = 0x00000800
	substituteLiteral         substituteOption = 0x00008000
	substituteReplacementOnly substituteOption = 0x00020000
)

type convertOption uint32

const (
	convertUTF                 convertOption = 0x00000001
	convertNoUTFCheck          convertOption = 0x00000002
	convertGlobNoWildSeparator convertOption = 0x00000020
	convertGlobNoStarStar      convertOption = 0x00000040
)

// NewlineMode specifies the active newline convention for '.', '^', and '$'.
type NewlineMode uint8

const (
	// NewlineDefault selects the compatibility target default ([NewlineLF]).
	NewlineDefault NewlineMode = 0
	// NewlineCR treats carriage return (0x0D) as the sole newline sequence (PCRE2_NEWLINE_CR).
	NewlineCR NewlineMode = 1
	// NewlineLF treats linefeed (0x0A) as the sole newline sequence (PCRE2_NEWLINE_LF).
	NewlineLF NewlineMode = 2
	// NewlineCRLF treats the two-byte CRLF sequence (0x0D 0x0A) as the sole newline sequence (PCRE2_NEWLINE_CRLF).
	NewlineCRLF NewlineMode = 3
	// NewlineAny recognizes any Unicode newline sequence (CR, LF, CRLF, VT, FF, NEL, U+2028, U+2029 in UTF mode) (PCRE2_NEWLINE_ANY).
	NewlineAny NewlineMode = 4
	// NewlineAnyCRLF recognizes CR, LF, and CRLF as newline sequences (PCRE2_NEWLINE_ANYCRLF).
	NewlineAnyCRLF NewlineMode = 5
	// NewlineNUL treats the NUL byte (0x00) as the sole newline sequence (PCRE2_NEWLINE_NUL).
	NewlineNUL NewlineMode = 6
)

// String returns the human-readable name of m.
func (m NewlineMode) String() string {
	switch m {
	case NewlineDefault:
		return "default"
	case NewlineCR:
		return "cr"
	case NewlineLF:
		return "lf"
	case NewlineCRLF:
		return "crlf"
	case NewlineAny:
		return "any"
	case NewlineAnyCRLF:
		return "anycrlf"
	case NewlineNUL:
		return "nul"
	default:
		return fmt.Sprintf("NewlineMode(%d)", uint8(m))
	}
}

// BSRMode specifies what \R matches.
type BSRMode uint8

const (
	// BSRDefault selects the compatibility target default ([BSRUnicode]).
	BSRDefault BSRMode = 0
	// BSRUnicode makes '\R' match any Unicode newline sequence (PCRE2_BSR_UNICODE).
	BSRUnicode BSRMode = 1
	// BSRAnyCRLF makes '\R' match only CR, LF, or CRLF (PCRE2_BSR_ANYCRLF).
	BSRAnyCRLF BSRMode = 2
)

// String returns the human-readable name of m.
func (m BSRMode) String() string {
	switch m {
	case BSRDefault:
		return "default"
	case BSRUnicode:
		return "unicode"
	case BSRAnyCRLF:
		return "anycrlf"
	default:
		return fmt.Sprintf("BSRMode(%d)", uint8(m))
	}
}

// PartialMode specifies the explicit partial-matching mode for [Pattern.FindPartial],
// [Pattern.FindPartialBytes], [Pattern.DFAPartialMatch], and [Pattern.DFAPartialMatchBytes].
type PartialMode uint8

const (
	// PartialSoft requests PCRE2_PARTIAL_SOFT (complete matches take precedence over partial matches).
	PartialSoft PartialMode = 1
	// PartialHard requests PCRE2_PARTIAL_HARD (partial match at end of subject takes precedence over complete match).
	PartialHard PartialMode = 2
)

// String returns the human-readable name of m ("unset", "soft", or "hard").
func (m PartialMode) String() string {
	switch m {
	case 0:
		return "unset"
	case PartialSoft:
		return "soft"
	case PartialHard:
		return "hard"
	default:
		return fmt.Sprintf("PartialMode(%d)", uint8(m))
	}
}

// CompileConfig holds compile-phase settings for [Compile] and [CompileBytes].
// Zero-value fields select the compatibility target defaults (8-bit byte mode,
// [NewlineLF], [BSRUnicode], policy MaxParensNest, unlimited pattern length,
// MaxVarLookbehind 255, and [DefaultTables]).
type CompileConfig struct {
	// UTF interprets pattern and subject bytes as UTF-8 code points
	// (PCRE2_UTF, equivalent to (*UTF)).
	UTF bool
	// UCP enables Unicode 17.0.0 character properties for \b, \B, \d, \D, \s,
	// \S, \w, \W, and POSIX character classes (PCRE2_UCP, equivalent to (*UCP)).
	UCP bool
	// NoUTFCheck disables UTF-8 validation of the pattern during compilation
	// only (PCRE2_NO_UTF_CHECK); runtime subject and replacement UTF-8 checks
	// are controlled by NoUTFCheck on the match, DFA, substitution, or
	// expansion config.
	NoUTFCheck bool
	// MatchInvalidUTF implies UTF and allows NFA matching, splitting, and
	// substitution to search subjects containing invalid UTF-8 sequences by
	// treating invalid bytes as unmatchable barriers (PCRE2_MATCH_INVALID_UTF).
	MatchInvalidUTF bool
	// NeverUTF forbids enabling UTF-8 mode via UTF, MatchInvalidUTF, or (*UTF)
	// (PCRE2_NEVER_UTF).
	NeverUTF bool
	// NeverUCP forbids enabling Unicode property mode via UCP or (*UCP)
	// (PCRE2_NEVER_UCP).
	NeverUCP bool
	// NeverBackslashC forbids the single-code-unit '\C' escape at compile time
	// (PCRE2_NEVER_BACKSLASH_C).
	NeverBackslashC bool

	// Caseless enables case-insensitive matching (PCRE2_CASELESS, equivalent to (?i)).
	Caseless bool
	// CaselessRestrict prevents case-insensitive matching from crossing between
	// ASCII and non-ASCII characters (PCRE2_EXTRA_CASELESS_RESTRICT, equivalent to (?r)).
	CaselessRestrict bool
	// TurkishCasing uses Turkish dotted/dotless 'I'/'i' case-folding rules in
	// UTF mode (PCRE2_EXTRA_TURKISH_CASING; incompatible with CaselessRestrict).
	TurkishCasing bool
	// ASCIIBSD keeps '\d' and '\D' restricted to ASCII digits even when UCP is
	// active (PCRE2_EXTRA_ASCII_BSD, equivalent to (?aD)).
	ASCIIBSD bool
	// ASCIIBSS keeps '\s' and '\S' restricted to ASCII whitespace even when UCP
	// is active (PCRE2_EXTRA_ASCII_BSS, equivalent to (?aS)).
	ASCIIBSS bool
	// ASCIIBSW keeps '\w', '\W', '\b', and '\B' restricted to ASCII word
	// characters even when UCP is active (PCRE2_EXTRA_ASCII_BSW, equivalent to (?aW)).
	ASCIIBSW bool
	// ASCIIPOSIX keeps POSIX character classes (such as [[:alpha:]] and
	// [[:space:]]) restricted to ASCII even when UCP is active
	// (PCRE2_EXTRA_ASCII_POSIX, equivalent to (?aP)).
	ASCIIPOSIX bool
	// ASCIIDigit keeps POSIX [[:digit:]] and [[:xdigit:]] restricted to ASCII
	// digits even when UCP is active (PCRE2_EXTRA_ASCII_DIGIT, equivalent to (?aT)).
	ASCIIDigit bool

	// Anchored anchors matching to the first candidate position (PCRE2_ANCHORED).
	Anchored bool
	// EndAnchored requires any match to end at the end of the subject (PCRE2_ENDANCHORED).
	EndAnchored bool
	// FirstLine requires an unanchored match to start before or at the first
	// newline sequence in the subject (PCRE2_FIRSTLINE).
	FirstLine bool
	// Multiline allows '^' and '$' to match immediately after and before
	// internal newline sequences in the subject (PCRE2_MULTILINE, equivalent to (?m)).
	Multiline bool
	// DollarEndOnly restricts '$' (without Multiline) to match only at the very
	// end of the subject, not before a trailing newline (PCRE2_DOLLAR_ENDONLY).
	DollarEndOnly bool
	// AltCircumflex allows '^' in Multiline mode to match immediately after a
	// newline at the very end of the subject (PCRE2_ALT_CIRCUMFLEX).
	AltCircumflex bool
	// DotAll allows '.' to match newline sequences (PCRE2_DOTALL, equivalent to (?s)).
	DotAll bool
	// MatchWord wraps the pattern so it matches only complete words bounded by
	// '\b' (PCRE2_EXTRA_MATCH_WORD).
	MatchWord bool
	// MatchLine wraps the pattern so it matches only whole lines
	// (PCRE2_EXTRA_MATCH_LINE).
	MatchLine bool

	// Literal treats the entire pattern as a literal byte or UTF-8 string with
	// all metacharacters disabled (PCRE2_LITERAL).
	Literal bool
	// Extended ignores unescaped whitespace and '#' comments outside character
	// classes (PCRE2_EXTENDED, equivalent to (?x)).
	Extended bool
	// ExtendedMore behaves like Extended and additionally ignores unescaped
	// spaces and horizontal tabs inside [...] character classes
	// (PCRE2_EXTENDED_MORE, equivalent to (?xx)).
	ExtendedMore bool
	// Ungreedy inverts default quantifier greediness so quantifiers are lazy by
	// default and '?' makes them greedy (PCRE2_UNGREEDY, equivalent to (?U)).
	Ungreedy bool
	// NoAutoCapture makes unnamed (subpattern) groups non-capturing while
	// keeping named (?<name>...) groups capturing (PCRE2_NO_AUTO_CAPTURE, equivalent to (?n)).
	NoAutoCapture bool
	// DupNames allows multiple capturing groups to share the same name
	// (PCRE2_DUPNAMES, equivalent to (?J)).
	DupNames bool
	// MatchUnsetBackref causes a backreference to an unset capturing group to
	// match an empty string rather than failing (PCRE2_MATCH_UNSET_BACKREF).
	MatchUnsetBackref bool
	// AllowEmptyClass treats [] as an empty character class that never matches
	// and [^] as matching any character (PCRE2_ALLOW_EMPTY_CLASS).
	AllowEmptyClass bool
	// AltExtendedClass enables UTS #18 / ECMAScript v-flag nested classes and
	// set operators (||, &&, --, ~~) inside standard [...] character classes
	// (PCRE2_ALT_EXTENDED_CLASS).
	AltExtendedClass bool
	// AltBsUX enables ECMAScript-style \U, \uHHHH, and \xHH escape handling
	// (PCRE2_ALT_BSUX).
	AltBsUX bool
	// ExtraAltBsUX enables ECMAScript 6 '\u{HEX}' code-point escape syntax in
	// addition to AltBsUX behavior (PCRE2_EXTRA_ALT_BSUX).
	ExtraAltBsUX bool
	// BadEscapeIsLiteral treats unrecognized or malformed escapes as literal
	// characters instead of reporting a [CompileError] (PCRE2_EXTRA_BAD_ESCAPE_IS_LITERAL).
	BadEscapeIsLiteral bool
	// EscapedCrIsLf interprets '\r' in the pattern as LF (0x0A) rather than CR
	// (0x0D) (PCRE2_EXTRA_ESCAPED_CR_IS_LF).
	EscapedCrIsLf bool
	// AllowSurrogateEscapes allows escape sequences (\x{...}, \o{...}, \u...) in
	// UTF mode to encode UTF-16 surrogate code points U+D800..U+DFFF
	// (PCRE2_EXTRA_ALLOW_SURROGATE_ESCAPES).
	AllowSurrogateEscapes bool
	// PythonOctal applies Python 3 octal escape rules where up to 3 octal digits
	// are read and values > \377 fail with [CompileErrPythonOctalTooBig]
	// (PCRE2_EXTRA_PYTHON_OCTAL).
	PythonOctal bool
	// NoBs0 rejects '\0' unless followed by another octal digit
	// (PCRE2_EXTRA_NO_BS0).
	NoBs0 bool
	// AllowLookaroundBsK permits '\K' inside lookaround assertions
	// (PCRE2_EXTRA_ALLOW_LOOKAROUND_BSK).
	AllowLookaroundBsK bool
	// AltVerbNames enables backslash escape processing (and extended-mode
	// whitespace/comment stripping) inside (*MARK:...), (*PRUNE:...),
	// (*SKIP:...), and (*THEN:...) verb names (PCRE2_ALT_VERBNAMES).
	AltVerbNames bool

	// AutoCallout inserts numbered callout 255 before each pattern item
	// (PCRE2_AUTO_CALLOUT).
	AutoCallout bool
	// NeverCallout forbids callouts in the pattern at compile time with
	// [CompileErrCalloutNotAllowed] and suppresses callouts at match time
	// (PCRE2_EXTRA_NEVER_CALLOUT).
	NeverCallout bool
	// UseOffsetLimit permits matching calls on the compiled [Pattern] to specify
	// a non-unset OffsetLimit in [MatchConfig], [PartialMatchConfig],
	// [DFAMatchConfig], [DFAPartialMatchConfig], [SubstituteConfig], or
	// [SubstituteFuncConfig] (PCRE2_USE_OFFSET_LIMIT).
	UseOffsetLimit bool
	// NoAutoPossess disables compile-time auto-possessification of quantifiers
	// (PCRE2_NO_AUTO_POSSESS, equivalent to (*NO_AUTO_POSSESS)).
	NoAutoPossess bool
	// NoDotStarAnchor disables implicit start-of-subject anchoring for leading
	// '.*' under DotAll (and '[^]*' under AllowEmptyClass) as well as implicit
	// line-start study optimization for leading '.*' and '\N*' without DotAll
	// (PCRE2_NO_DOTSTAR_ANCHOR, equivalent to (*NO_DOTSTAR_ANCHOR)).
	NoDotStarAnchor bool
	// NoStartOptimize disables compile-time start-of-match study optimizations
	// such as starter bitmaps, required code units, and literal prefiltering
	// (PCRE2_NO_START_OPTIMIZE, equivalent to (*NO_START_OPT)).
	NoStartOptimize bool

	// Newline selects the newline convention for '.', '^', and '$'
	// (defaults to [NewlineLF] when [NewlineDefault] / zero).
	Newline NewlineMode
	// BSR selects what '\R' matches (defaults to [BSRUnicode] when [BSRDefault] / zero).
	BSR BSRMode
	// ParensNestLimit optionally tightens (never relaxes) the active
	// [CompilePolicy]'s parentheses nesting limit for this compilation.
	ParensNestLimit OptUint32
	// MaxPatternLength optionally rejects patterns longer than the specified byte
	// length with [CompileErrPatternStringTooLong].
	MaxPatternLength OptInt
	// MaxVarLookbehind sets the maximum character length permitted in a
	// variable-length lookbehind branch (defaults to 255 when unset).
	MaxVarLookbehind OptUint32
	// Tables supplies a custom 8-bit character table built with [NewTables]. When
	// nil, [DefaultTables] is used; an uninitialized &Tables{} is rejected with
	// [ConfigErrorInvalidTables].
	Tables *Tables
}

func (cfg *CompileConfig) toInternalMasks() (compileOption, extraCompileOption) {
	var o compileOption
	if cfg.Anchored {
		o |= optAnchored
	}
	if cfg.NoUTFCheck {
		o |= optNoUTFCheck
	}
	if cfg.EndAnchored {
		o |= optEndAnchored
	}
	if cfg.AllowEmptyClass {
		o |= optAllowEmptyClass
	}
	if cfg.AltBsUX {
		o |= optAltBsUX
	}
	if cfg.AutoCallout {
		o |= optAutoCallout
	}
	if cfg.Caseless {
		o |= optCaseless
	}
	if cfg.DollarEndOnly {
		o |= optDollarEndOnly
	}
	if cfg.DotAll {
		o |= optDotAll
	}
	if cfg.DupNames {
		o |= optDupNames
	}
	if cfg.Extended {
		o |= optExtended
	}
	if cfg.FirstLine {
		o |= optFirstLine
	}
	if cfg.MatchUnsetBackref {
		o |= optMatchUnsetBackref
	}
	if cfg.Multiline {
		o |= optMultiline
	}
	if cfg.NeverUCP {
		o |= optNeverUCP
	}
	if cfg.NeverUTF {
		o |= optNeverUTF
	}
	if cfg.NoAutoCapture {
		o |= optNoAutoCapture
	}
	if cfg.NoAutoPossess {
		o |= optNoAutoPossess
	}
	if cfg.NoDotStarAnchor {
		o |= optNoDotStarAnchor
	}
	if cfg.NoStartOptimize {
		o |= optNoStartOptimize
	}
	if cfg.UCP {
		o |= optUCP
	}
	if cfg.Ungreedy {
		o |= optUngreedy
	}
	if cfg.UTF {
		o |= optUTF
	}
	if cfg.NeverBackslashC {
		o |= optNeverBackslashC
	}
	if cfg.AltCircumflex {
		o |= optAltCircumflex
	}
	if cfg.AltVerbNames {
		o |= optAltVerbNames
	}
	if cfg.UseOffsetLimit {
		o |= optUseOffsetLimit
	}
	if cfg.ExtendedMore {
		o |= optExtendedMore
	}
	if cfg.Literal {
		o |= optLiteral
	}
	if cfg.MatchInvalidUTF {
		o |= optMatchInvalidUTF
	}
	if cfg.AltExtendedClass {
		o |= optAltExtendedClass
	}

	var x extraCompileOption
	if cfg.AllowSurrogateEscapes {
		x |= extraAllowSurrogateEscapes
	}
	if cfg.BadEscapeIsLiteral {
		x |= extraBadEscapeIsLiteral
	}
	if cfg.MatchWord {
		x |= extraMatchWord
	}
	if cfg.MatchLine {
		x |= extraMatchLine
	}
	if cfg.EscapedCrIsLf {
		x |= extraEscapedCrIsLf
	}
	if cfg.ExtraAltBsUX {
		x |= extraAltBsUX
	}
	if cfg.AllowLookaroundBsK {
		x |= extraAllowLookaroundBsK
	}
	if cfg.CaselessRestrict {
		x |= extraCaselessRestrict
	}
	if cfg.ASCIIBSD {
		x |= extraASCIIBSD
	}
	if cfg.ASCIIBSS {
		x |= extraASCIIBSS
	}
	if cfg.ASCIIBSW {
		x |= extraASCIIBSW
	}
	if cfg.ASCIIPOSIX {
		x |= extraASCIIPOSIX
	}
	if cfg.ASCIIDigit {
		x |= extraASCIIDigit
	}
	if cfg.PythonOctal {
		x |= extraPythonOctal
	}
	if cfg.NoBs0 {
		x |= extraNoBs0
	}
	if cfg.NeverCallout {
		x |= extraNeverCallout
	}
	if cfg.TurkishCasing {
		x |= extraTurkishCasing
	}
	return o, x
}

// EffectiveOptions reports the effective compile options, pattern-header match
// directives ((*NOTEMPTY) and (*NOTEMPTY_ATSTART)), [NewlineMode], and
// [BSRMode] of a compiled [Pattern] after combining caller [CompileConfig]
// settings with in-pattern header directives.
type EffectiveOptions struct {
	UTF             bool
	UCP             bool
	NoUTFCheck      bool
	MatchInvalidUTF bool
	NeverUTF        bool
	NeverUCP        bool
	NeverBackslashC bool

	Caseless         bool
	CaselessRestrict bool
	TurkishCasing    bool
	ASCIIBSD         bool
	ASCIIBSS         bool
	ASCIIBSW         bool
	ASCIIPOSIX       bool
	ASCIIDigit       bool

	Anchored      bool
	EndAnchored   bool
	FirstLine     bool
	Multiline     bool
	DollarEndOnly bool
	AltCircumflex bool
	DotAll        bool
	MatchWord     bool
	MatchLine     bool

	Literal               bool
	Extended              bool
	ExtendedMore          bool
	Ungreedy              bool
	NoAutoCapture         bool
	DupNames              bool
	MatchUnsetBackref     bool
	AllowEmptyClass       bool
	AltExtendedClass      bool
	AltBsUX               bool
	ExtraAltBsUX          bool
	BadEscapeIsLiteral    bool
	EscapedCrIsLf         bool
	AllowSurrogateEscapes bool
	PythonOctal           bool
	NoBs0                 bool
	AllowLookaroundBsK    bool
	AltVerbNames          bool

	AutoCallout     bool
	NeverCallout    bool
	UseOffsetLimit  bool
	NoAutoPossess   bool
	NoDotStarAnchor bool
	NoStartOptimize bool

	// NotEmpty reports whether (*NOTEMPTY) was set in the pattern header.
	NotEmpty bool
	// NotEmptyAtStart reports whether (*NOTEMPTY_ATSTART) was set in the pattern header.
	NotEmptyAtStart bool

	// Newline is the effective newline convention (never NewlineDefault).
	Newline NewlineMode
	// BSR is the effective '\R' convention (never BSRDefault).
	BSR BSRMode
}

func effectiveOptionsFromInternal(
	o compileOption,
	x extraCompileOption,
	m matchOption,
	nl NewlineMode,
	bsr BSRMode,
) EffectiveOptions {
	return EffectiveOptions{
		UTF:             (o & optUTF) != 0,
		UCP:             (o & optUCP) != 0,
		NoUTFCheck:      (o & optNoUTFCheck) != 0,
		MatchInvalidUTF: (o & optMatchInvalidUTF) != 0,
		NeverUTF:        (o & optNeverUTF) != 0,
		NeverUCP:        (o & optNeverUCP) != 0,
		NeverBackslashC: (o & optNeverBackslashC) != 0,

		Caseless:         (o & optCaseless) != 0,
		CaselessRestrict: (x & extraCaselessRestrict) != 0,
		TurkishCasing:    (x & extraTurkishCasing) != 0,
		ASCIIBSD:         (x & extraASCIIBSD) != 0,
		ASCIIBSS:         (x & extraASCIIBSS) != 0,
		ASCIIBSW:         (x & extraASCIIBSW) != 0,
		ASCIIPOSIX:       (x & extraASCIIPOSIX) != 0,
		ASCIIDigit:       (x & extraASCIIDigit) != 0,

		Anchored:      (o & optAnchored) != 0,
		EndAnchored:   (o & optEndAnchored) != 0,
		FirstLine:     (o & optFirstLine) != 0,
		Multiline:     (o & optMultiline) != 0,
		DollarEndOnly: (o & optDollarEndOnly) != 0,
		AltCircumflex: (o & optAltCircumflex) != 0,
		DotAll:        (o & optDotAll) != 0,
		MatchWord:     (x & extraMatchWord) != 0,
		MatchLine:     (x & extraMatchLine) != 0,

		Literal:               (o & optLiteral) != 0,
		Extended:              (o & optExtended) != 0,
		ExtendedMore:          (o & optExtendedMore) != 0,
		Ungreedy:              (o & optUngreedy) != 0,
		NoAutoCapture:         (o & optNoAutoCapture) != 0,
		DupNames:              (o & optDupNames) != 0,
		MatchUnsetBackref:     (o & optMatchUnsetBackref) != 0,
		AllowEmptyClass:       (o & optAllowEmptyClass) != 0,
		AltExtendedClass:      (o & optAltExtendedClass) != 0,
		AltBsUX:               (o & optAltBsUX) != 0,
		ExtraAltBsUX:          (x & extraAltBsUX) != 0,
		BadEscapeIsLiteral:    (x & extraBadEscapeIsLiteral) != 0,
		EscapedCrIsLf:         (x & extraEscapedCrIsLf) != 0,
		AllowSurrogateEscapes: (x & extraAllowSurrogateEscapes) != 0,
		PythonOctal:           (x & extraPythonOctal) != 0,
		NoBs0:                 (x & extraNoBs0) != 0,
		AllowLookaroundBsK:    (x & extraAllowLookaroundBsK) != 0,
		AltVerbNames:          (o & optAltVerbNames) != 0,

		AutoCallout:     (o & optAutoCallout) != 0,
		NeverCallout:    (x & extraNeverCallout) != 0,
		UseOffsetLimit:  (o & optUseOffsetLimit) != 0,
		NoAutoPossess:   (o & optNoAutoPossess) != 0,
		NoDotStarAnchor: (o & optNoDotStarAnchor) != 0,
		NoStartOptimize: (o & optNoStartOptimize) != 0,

		NotEmpty:        (m & matchNotEmpty) != 0,
		NotEmptyAtStart: (m & matchNotEmptyAtStart) != 0,

		Newline: nl,
		BSR:     bsr,
	}
}

// MatchConfig holds match-phase settings for [Pattern.Matches], [Pattern.Find],
// [Pattern.FindIter], [Pattern.All], [Pattern.FindAll], [Pattern.Split], and
// their []byte counterparts.
type MatchConfig struct {
	// Anchored anchors matching to StartOffset (PCRE2_ANCHORED).
	Anchored bool
	// EndAnchored requires any match to end at the end of the subject (PCRE2_ENDANCHORED).
	EndAnchored bool
	// NotBOL prevents '^' from matching at the start of the subject (PCRE2_NOTBOL).
	NotBOL bool
	// NotEOL prevents '$' from matching at the end of the subject (PCRE2_NOTEOL).
	NotEOL bool
	// NotEmpty rejects any zero-length overall match (PCRE2_NOTEMPTY).
	NotEmpty bool
	// NotEmptyAtStart rejects a zero-length overall match at StartOffset while
	// allowing empty matches at later positions (PCRE2_NOTEMPTY_ATSTART).
	NotEmptyAtStart bool
	// NoUTFCheck disables UTF-8 validation of the subject for the current call
	// (PCRE2_NO_UTF_CHECK).
	NoUTFCheck bool
	// CopyMatchedSubject stores an independent byte copy of the subject on each
	// successful [Match], accessible via [Match.CopiedSubject] and
	// [Match.CopiedSubjectString] (PCRE2_COPY_MATCHED_SUBJECT).
	CopyMatchedSubject bool
	// DisableRecurseLoopCheck disables PCRE2's runtime same-offset recursion
	// loop guard (PCRE2_DISABLE_RECURSELOOP_CHECK).
	DisableRecurseLoopCheck bool
	// LinearFallback enables automatic hybrid VM-to-DFA tiering when Callout is
	// nil and the compiled pattern belongs to the DFA-compatible subset without
	// ordered-branch atomic ambiguity: after an internal fast backtracking step
	// threshold is exceeded with caller work budget remaining, execution switches
	// to the linear-time breadth-first DFA engine under the remaining ExecPolicy
	// budget instead of exhausting MaxWork on catastrophic backtracking.
	LinearFallback bool

	// StartOffset is the byte offset in subject at which searching begins
	// (must satisfy 0 <= StartOffset <= len(subject)).
	StartOffset int
	// OffsetLimit optionally bounds the highest starting byte offset considered
	// (requires [CompileConfig.UseOffsetLimit] at compilation).
	OffsetLimit OptInt
	// Callout is invoked synchronously at each active callout point when non-nil.
	Callout CalloutHandler
}

func buildMatchOptionMask(
	anchored, noUTFCheck, endAnchored, notBOL, notEOL, notEmpty, notEmptyAtStart, copyMatchedSubject, disableRecurseLoopCheck, linearFallback bool,
) matchOption {
	var m matchOption
	if anchored {
		m |= matchAnchored
	}
	if noUTFCheck {
		m |= matchNoUTFCheck
	}
	if endAnchored {
		m |= matchEndAnchored
	}
	if notBOL {
		m |= matchNotBOL
	}
	if notEOL {
		m |= matchNotEOL
	}
	if notEmpty {
		m |= matchNotEmpty
	}
	if notEmptyAtStart {
		m |= matchNotEmptyAtStart
	}
	if copyMatchedSubject {
		m |= matchCopyMatchedSubject
	}
	if disableRecurseLoopCheck {
		m |= matchDisableRecurseLoopCheck
	}
	if linearFallback {
		m |= matchLinearFallback
	}
	return m
}

func (cfg *MatchConfig) toInternalMask() matchOption {
	var m matchOption
	if cfg.Anchored {
		m |= matchAnchored
	}
	if cfg.NoUTFCheck {
		m |= matchNoUTFCheck
	}
	if cfg.EndAnchored {
		m |= matchEndAnchored
	}
	if cfg.NotBOL {
		m |= matchNotBOL
	}
	if cfg.NotEOL {
		m |= matchNotEOL
	}
	if cfg.NotEmpty {
		m |= matchNotEmpty
	}
	if cfg.NotEmptyAtStart {
		m |= matchNotEmptyAtStart
	}
	if cfg.CopyMatchedSubject {
		m |= matchCopyMatchedSubject
	}
	if cfg.DisableRecurseLoopCheck {
		m |= matchDisableRecurseLoopCheck
	}
	if cfg.LinearFallback {
		m |= matchLinearFallback
	}
	return m
}

// PartialMatchConfig holds settings for [Pattern.FindPartial] and
// [Pattern.FindPartialBytes]. EndAnchored is omitted because PCRE2 forbids
// end-anchoring during partial matching.
type PartialMatchConfig struct {
	// Mode selects [PartialSoft] or [PartialHard] (required; a zero Mode fails
	// with [ConfigErrorInvalidOption]).
	Mode PartialMode

	// Anchored anchors matching to StartOffset (PCRE2_ANCHORED).
	Anchored bool
	// NotBOL prevents '^' from matching at the start of the subject (PCRE2_NOTBOL).
	NotBOL bool
	// NotEOL prevents '$' from matching at the end of the subject (PCRE2_NOTEOL).
	NotEOL bool
	// NotEmpty rejects any zero-length overall match (PCRE2_NOTEMPTY).
	NotEmpty bool
	// NotEmptyAtStart rejects a zero-length overall match at StartOffset while
	// allowing empty matches at later positions (PCRE2_NOTEMPTY_ATSTART).
	NotEmptyAtStart bool
	// NoUTFCheck disables UTF-8 validation of the subject for the current call
	// (PCRE2_NO_UTF_CHECK).
	NoUTFCheck bool
	// CopyMatchedSubject stores an independent byte copy of the subject on the
	// result (PCRE2_COPY_MATCHED_SUBJECT).
	CopyMatchedSubject bool
	// DisableRecurseLoopCheck disables PCRE2's runtime same-offset recursion
	// loop guard (PCRE2_DISABLE_RECURSELOOP_CHECK).
	DisableRecurseLoopCheck bool

	// StartOffset is the byte offset in subject at which searching begins.
	StartOffset int
	// OffsetLimit optionally bounds the highest starting byte offset considered
	// (requires [CompileConfig.UseOffsetLimit] at compilation).
	OffsetLimit OptInt
	// Callout is invoked synchronously at each active callout point when non-nil.
	Callout CalloutHandler
}

func (cfg *PartialMatchConfig) toMatchConfig() MatchConfig {
	return MatchConfig{
		Anchored:                cfg.Anchored,
		NotBOL:                  cfg.NotBOL,
		NotEOL:                  cfg.NotEOL,
		NotEmpty:                cfg.NotEmpty,
		NotEmptyAtStart:         cfg.NotEmptyAtStart,
		NoUTFCheck:              cfg.NoUTFCheck,
		CopyMatchedSubject:      cfg.CopyMatchedSubject,
		DisableRecurseLoopCheck: cfg.DisableRecurseLoopCheck,
		StartOffset:             cfg.StartOffset,
		OffsetLimit:             cfg.OffsetLimit,
		Callout:                 cfg.Callout,
	}
}

// SubstituteCalloutAction controls how Substitute proceeds after a substitution callout.
type SubstituteCalloutAction uint8

const (
	// SubstituteCalloutAccept accepts the expanded replacement and continues.
	SubstituteCalloutAccept SubstituteCalloutAction = 0
	// SubstituteCalloutSkip cancels the current replacement (keeping the matched subject substring unless ReplacementOnly is set) and continues.
	SubstituteCalloutSkip SubstituteCalloutAction = 1
	// SubstituteCalloutStop cancels the current replacement (keeping the matched subject substring unless ReplacementOnly is set) and stops further global substitutions.
	SubstituteCalloutStop SubstituteCalloutAction = 2
)

// String returns the human-readable name of a ("accept", "skip", or "stop").
func (a SubstituteCalloutAction) String() string {
	switch a {
	case SubstituteCalloutAccept:
		return "accept"
	case SubstituteCalloutSkip:
		return "skip"
	case SubstituteCalloutStop:
		return "stop"
	default:
		return fmt.Sprintf("SubstituteCalloutAction(%d)", uint8(a))
	}
}

type substituteCalloutFrameState struct {
	gen        uint64
	subsCount  int
	match      Match
	outputSpan Span
	output     []byte
}

// SubstituteCalloutView provides zero-allocation, generation-checked read-only
// access to the current substitution step during a [SubstituteCalloutHandler]
// invocation. Retaining a SubstituteCalloutView and calling any method on it
// after the handler returns (or unwinds via panic) panics deterministically.
type SubstituteCalloutView struct {
	state *substituteCalloutFrameState
	gen   uint64
}

func (v SubstituteCalloutView) checkValid() {
	if v.state == nil || v.state.gen == 0 || v.state.gen != v.gen {
		panic("pcre: SubstituteCalloutView accessed after SubstituteCalloutHandler returned")
	}
}

// SubsCount returns the 1-based count of substitutions attempted so far (including this one).
func (v SubstituteCalloutView) SubsCount() int {
	v.checkValid()
	return v.state.subsCount
}

// Match returns the completed match being replaced.
func (v SubstituteCalloutView) Match() Match {
	v.checkValid()
	return v.state.match
}

// OutputSpan returns the byte span [Start, End) of the expanded replacement within Output.
func (v SubstituteCalloutView) OutputSpan() Span {
	v.checkValid()
	return v.state.outputSpan
}

// Output returns an independent copy of the output buffer constructed so far (up to OutputSpan.End).
func (v SubstituteCalloutView) Output() []byte {
	v.checkValid()
	out, _ := cloneCopiedSubject(v.state.output, true)
	return out
}

// OutputString returns the output constructed so far (up to OutputSpan.End) as a string.
func (v SubstituteCalloutView) OutputString() string {
	v.checkValid()
	return string(v.state.output)
}

// SubstituteCalloutHandler is invoked after each replacement expansion during
// [Pattern.Substitute], [Pattern.SubstituteBytes], [Pattern.SubstituteFunc],
// and [Pattern.SubstituteFuncBytes].
type SubstituteCalloutHandler func(SubstituteCalloutView) SubstituteCalloutAction

// SubstituteConfig holds settings for [Pattern.Substitute] and
// [Pattern.SubstituteBytes].
type SubstituteConfig struct {
	// Global replaces all non-overlapping matches rather than only the first
	// match (PCRE2_SUBSTITUTE_GLOBAL).
	Global bool
	// Extended enables extended PCRE2 replacement syntax including backslash
	// escapes, case-forcing (\U, \L, \u, \l, \E), \Q...\E literal spans, and
	// ${n:+set:unset} conditionals (PCRE2_SUBSTITUTE_EXTENDED). Ignored when
	// Literal is true.
	Extended bool
	// Literal treats the replacement template as literal text without
	// interpreting '$' or '\' escapes, taking precedence over Extended
	// (PCRE2_SUBSTITUTE_LITERAL).
	Literal bool
	// UnsetEmpty treats references to unset capturing groups in a replacement
	// template as empty strings instead of returning a [ReplacementError]
	// (PCRE2_SUBSTITUTE_UNSET_EMPTY).
	UnsetEmpty bool
	// UnknownUnset treats references to unknown numbered or named capturing
	// groups in a replacement template as unset groups
	// (PCRE2_SUBSTITUTE_UNKNOWN_UNSET; typically paired with UnsetEmpty).
	UnknownUnset bool
	// ReplacementOnly outputs only the expanded replacements, omitting unmatched
	// subject text before, between, and after matches
	// (PCRE2_SUBSTITUTE_REPLACEMENT_ONLY).
	ReplacementOnly bool

	// Anchored anchors matching to StartOffset (PCRE2_ANCHORED).
	Anchored bool
	// EndAnchored requires matches to end at the end of the subject (PCRE2_ENDANCHORED).
	EndAnchored bool
	// NotBOL prevents '^' from matching at the start of the subject (PCRE2_NOTBOL).
	NotBOL bool
	// NotEOL prevents '$' from matching at the end of the subject (PCRE2_NOTEOL).
	NotEOL bool
	// NotEmpty rejects any zero-length overall match (PCRE2_NOTEMPTY).
	NotEmpty bool
	// NotEmptyAtStart rejects a zero-length overall match at StartOffset (PCRE2_NOTEMPTY_ATSTART).
	NotEmptyAtStart bool
	// NoUTFCheck disables UTF-8 validation of the subject and replacement
	// template for the current call (PCRE2_NO_UTF_CHECK).
	NoUTFCheck bool
	// CopyMatchedSubject stores an independent byte copy of the subject on each
	// [Match] passed to SubstituteCallout (PCRE2_COPY_MATCHED_SUBJECT).
	CopyMatchedSubject bool
	// DisableRecurseLoopCheck disables PCRE2's runtime same-offset recursion
	// loop guard (PCRE2_DISABLE_RECURSELOOP_CHECK).
	DisableRecurseLoopCheck bool

	// StartOffset is the byte offset in subject where substitution searching begins;
	// unless ReplacementOnly is set, bytes before StartOffset are copied verbatim
	// to the output.
	StartOffset int
	// OffsetLimit optionally bounds the highest starting byte offset considered
	// when searching for matches (requires [CompileConfig.UseOffsetLimit] at compilation).
	OffsetLimit OptInt
	// Callout is invoked at each active pattern callout during matching when non-nil.
	Callout CalloutHandler
	// SubstituteCallout is invoked after each replacement expansion when non-nil
	// to accept, skip, or stop substitution.
	SubstituteCallout SubstituteCalloutHandler
}

func buildTemplateSubstituteMask(extended, unsetEmpty, unknownUnset, literal bool) substituteOption {
	var s substituteOption
	if extended {
		s |= substituteExtended
	}
	if unsetEmpty {
		s |= substituteUnsetEmpty
	}
	if unknownUnset {
		s |= substituteUnknownUnset
	}
	if literal {
		s |= substituteLiteral
	}
	return s
}

func (cfg *SubstituteConfig) toInternalMasks() (substituteOption, matchOption) {
	s := buildTemplateSubstituteMask(cfg.Extended, cfg.UnsetEmpty, cfg.UnknownUnset, cfg.Literal)
	if cfg.Global {
		s |= substituteGlobal
	}
	if cfg.ReplacementOnly {
		s |= substituteReplacementOnly
	}
	m := buildMatchOptionMask(
		cfg.Anchored,
		cfg.NoUTFCheck,
		cfg.EndAnchored,
		cfg.NotBOL,
		cfg.NotEOL,
		cfg.NotEmpty,
		cfg.NotEmptyAtStart,
		cfg.CopyMatchedSubject,
		cfg.DisableRecurseLoopCheck,
		false,
	)
	return s, m
}

// SubstituteFuncConfig holds settings for [Pattern.SubstituteFunc] and
// [Pattern.SubstituteFuncBytes]. Template-parsing flags are omitted because
// callback outputs are always inserted literally without '$' template parsing.
type SubstituteFuncConfig struct {
	// Global replaces all non-overlapping matches rather than only the first
	// match (PCRE2_SUBSTITUTE_GLOBAL).
	Global bool
	// ReplacementOnly outputs only the callback replacements, omitting unmatched
	// subject text before, between, and after matches
	// (PCRE2_SUBSTITUTE_REPLACEMENT_ONLY).
	ReplacementOnly bool

	// Anchored anchors matching to StartOffset (PCRE2_ANCHORED).
	Anchored bool
	// EndAnchored requires matches to end at the end of the subject (PCRE2_ENDANCHORED).
	EndAnchored bool
	// NotBOL prevents '^' from matching at the start of the subject (PCRE2_NOTBOL).
	NotBOL bool
	// NotEOL prevents '$' from matching at the end of the subject (PCRE2_NOTEOL).
	NotEOL bool
	// NotEmpty rejects any zero-length overall match (PCRE2_NOTEMPTY).
	NotEmpty bool
	// NotEmptyAtStart rejects a zero-length overall match at StartOffset (PCRE2_NOTEMPTY_ATSTART).
	NotEmptyAtStart bool
	// NoUTFCheck disables UTF-8 validation of the subject and callback-returned
	// replacement output for the current call (PCRE2_NO_UTF_CHECK).
	NoUTFCheck bool
	// CopyMatchedSubject stores an independent byte copy of the subject on each
	// [Match] passed to fn and SubstituteCallout (PCRE2_COPY_MATCHED_SUBJECT).
	CopyMatchedSubject bool
	// DisableRecurseLoopCheck disables PCRE2's runtime same-offset recursion
	// loop guard (PCRE2_DISABLE_RECURSELOOP_CHECK).
	DisableRecurseLoopCheck bool

	// StartOffset is the byte offset in subject where substitution searching begins;
	// unless ReplacementOnly is set, bytes before StartOffset are copied verbatim
	// to the output.
	StartOffset int
	// OffsetLimit optionally bounds the highest starting byte offset considered
	// when searching for matches (requires [CompileConfig.UseOffsetLimit] at compilation).
	OffsetLimit OptInt
	// Callout is invoked at each active pattern callout during matching when non-nil.
	Callout CalloutHandler
	// SubstituteCallout is invoked after each callback replacement when non-nil
	// to accept, skip, or stop substitution.
	SubstituteCallout SubstituteCalloutHandler
}

func (cfg *SubstituteFuncConfig) toSubstituteConfig() SubstituteConfig {
	return SubstituteConfig{
		Global:                  cfg.Global,
		ReplacementOnly:         cfg.ReplacementOnly,
		Anchored:                cfg.Anchored,
		EndAnchored:             cfg.EndAnchored,
		NotBOL:                  cfg.NotBOL,
		NotEOL:                  cfg.NotEOL,
		NotEmpty:                cfg.NotEmpty,
		NotEmptyAtStart:         cfg.NotEmptyAtStart,
		NoUTFCheck:              cfg.NoUTFCheck,
		CopyMatchedSubject:      cfg.CopyMatchedSubject,
		DisableRecurseLoopCheck: cfg.DisableRecurseLoopCheck,
		StartOffset:             cfg.StartOffset,
		OffsetLimit:             cfg.OffsetLimit,
		Callout:                 cfg.Callout,
		SubstituteCallout:       cfg.SubstituteCallout,
	}
}

// ExpandConfig holds settings for [Pattern.Expand] and [Pattern.ExpandBytes].
type ExpandConfig struct {
	// Extended enables extended PCRE2 replacement syntax including backslash
	// escapes, case-forcing (\U, \L, \u, \l, \E), \Q...\E literal spans, and
	// ${n:+set:unset} conditionals (PCRE2_SUBSTITUTE_EXTENDED). Ignored when
	// Literal is true.
	Extended bool
	// Literal treats the replacement template as literal text without
	// interpreting '$' or '\' escapes, taking precedence over Extended
	// (PCRE2_SUBSTITUTE_LITERAL).
	Literal bool
	// UnsetEmpty treats references to unset capturing groups as empty strings
	// instead of returning a [ReplacementError] (PCRE2_SUBSTITUTE_UNSET_EMPTY).
	UnsetEmpty bool
	// UnknownUnset treats references to unknown numbered or named capturing
	// groups as unset groups (PCRE2_SUBSTITUTE_UNKNOWN_UNSET).
	UnknownUnset bool
	// NoUTFCheck disables UTF-8 validation of the subject and replacement
	// template for the current [Pattern.Expand] or [Pattern.ExpandBytes] call
	// (PCRE2_NO_UTF_CHECK).
	NoUTFCheck bool
}

func (cfg *ExpandConfig) toInternalMask() substituteOption {
	return buildTemplateSubstituteMask(cfg.Extended, cfg.UnsetEmpty, cfg.UnknownUnset, cfg.Literal)
}

// PatternLimits reports any pattern-embedded (*LIMIT_MATCH=d),
// (*LIMIT_DEPTH=d), and (*LIMIT_HEAP=d) directives declared in the pattern.
type PatternLimits struct {
	matchLimit   OptUint32
	depthLimit   OptUint32
	heapLimitKiB OptUint32
}

// MatchLimit returns the pattern-embedded (*LIMIT_MATCH=d) bound and true if present.
func (l PatternLimits) MatchLimit() (uint32, bool) {
	return l.matchLimit.Get()
}

// DepthLimit returns the pattern-embedded (*LIMIT_DEPTH=d) bound and true if present.
func (l PatternLimits) DepthLimit() (uint32, bool) {
	return l.depthLimit.Get()
}

// HeapLimitKiB returns the pattern-embedded (*LIMIT_HEAP=d) bound in KiB and true if present.
func (l PatternLimits) HeapLimitKiB() (uint32, bool) {
	return l.heapLimitKiB.Get()
}

// ConvertMode specifies the source pattern syntax for [ConvertPattern] and
// [ConvertPatternBytes]. A zero-value ConvertMode is unset and rejected with a
// *[ConfigError].
type ConvertMode uint8

const (
	// ConvertModeGlob translates shell/filesystem glob syntax (PCRE2_CONVERT_GLOB).
	ConvertModeGlob ConvertMode = iota + 1
	// ConvertModePosixBasic translates POSIX Basic Regular Expression (BRE) syntax (PCRE2_CONVERT_POSIX_BASIC).
	ConvertModePosixBasic
	// ConvertModePosixExtended translates POSIX Extended Regular Expression (ERE) syntax (PCRE2_CONVERT_POSIX_EXTENDED).
	ConvertModePosixExtended
)

// String returns the human-readable name of m.
func (m ConvertMode) String() string {
	switch m {
	case 0:
		return "unset"
	case ConvertModeGlob:
		return "glob"
	case ConvertModePosixBasic:
		return "posix-basic"
	case ConvertModePosixExtended:
		return "posix-extended"
	default:
		return fmt.Sprintf("ConvertMode(%d)", uint8(m))
	}
}

// ConvertConfig holds settings for [ConvertPattern] and [ConvertPatternBytes].
// Mode is required ([ConvertModeGlob], [ConvertModePosixBasic], or [ConvertModePosixExtended]).
// Zero-value GlobSeparator and GlobEscape fields select the compatibility
// target defaults ('/' and '\\'). Use [NoGlobEscape] or [GlobEscapeByte] to
// customize glob escape handling, or [SomeInt] on MaxOutputLength to enforce
// an explicit output byte length bound.
type ConvertConfig struct {
	// Mode selects the input pattern syntax (required).
	Mode ConvertMode
	// UTF interprets the input pattern as UTF-8 and validates UTF-8 unless
	// NoUTFCheck is also set (PCRE2_CONVERT_UTF).
	UTF bool
	// NoUTFCheck skips UTF-8 validation of the input pattern when UTF is set
	// (PCRE2_CONVERT_NO_UTF_CHECK).
	NoUTFCheck bool
	// GlobNoWildSeparator allows '*', '?', and negated '[!...]' / '[^...]'
	// bracket classes in [ConvertModeGlob] to match path separators rather than
	// excluding GlobSeparator by default (PCRE2_CONVERT_GLOB_NO_WILD_SEPARATOR).
	GlobNoWildSeparator bool
	// GlobNoStarStar disables '**' wildcard directory matching in
	// [ConvertModeGlob] while leaving single '*' behavior unchanged
	// (PCRE2_CONVERT_GLOB_NO_STARSTAR).
	GlobNoStarStar bool
	// GlobSeparator sets the path separator byte for [ConvertModeGlob] ('/', '\\',
	// or '.'; zero selects '/').
	GlobSeparator byte
	// GlobEscape configures escape character handling for [ConvertModeGlob]
	// (zero value selects '\\').
	GlobEscape GlobEscape
	// MaxOutputLength optionally caps the converted pattern length in bytes
	// (without a trailing C NUL byte); exceeding it returns a [LimitError]
	// ([LimitMemory]).
	MaxOutputLength OptInt
}

func (cfg *ConvertConfig) toInternalMask() convertOption {
	var c convertOption
	if cfg.UTF {
		c |= convertUTF
	}
	if cfg.NoUTFCheck {
		c |= convertNoUTFCheck
	}
	if cfg.GlobNoWildSeparator {
		c |= convertGlobNoWildSeparator
	}
	if cfg.GlobNoStarStar {
		c |= convertGlobNoStarStar
	}
	return c
}

const (
	// DefaultDFAWorkspaceStates is the default active-state capacity per bank in
	// a [DFAWorkspace].
	DefaultDFAWorkspaceStates = 256

	minDFAWorkspaceStates    = 3
	defaultDFAWorkspaceSlots = 2 * DefaultDFAWorkspaceStates
	bytesPerDFAState         = uint64(12)
	bytesPerDFAStagedState   = uint64(16)
	defaultDFAWorkspaceBytes = uint64(defaultDFAWorkspaceSlots) * bytesPerDFAState
)

type dfaState struct {
	offset int32
	count  int32
	data   int32
}

type dfaStagedState struct {
	state  dfaState
	origin int32
}

// DFAWorkspace holds the caller-managed active-state workspace for [Pattern.DFAMatch],
// [Pattern.DFAMatchBytes], [Pattern.DFAPartialMatch], and [Pattern.DFAPartialMatchBytes],
// preserving state across streaming chunks when Restart is set. A DFAWorkspace
// must not be copied after first use or shared concurrently across active calls.
type DFAWorkspace struct {
	noCopy          noCopy
	pat             *Pattern
	states          []dfaState
	dedupBuf        *[dfaFallbackDedupInts]int32
	nextOrigins     []int32
	staging         []dfaStagedState
	offsets         []int
	ownedRWS        *dfaRWSBlock
	calloutState    *calloutFrameState
	maxStates       int
	savedCount      int
	dedupGen        int32
	savedBank       uint8
	hasCustom       bool
	inUse           bool
	localOffsetsBuf [16]int
	th              dfaThompsonState
	mb              dfaMatchBlock
}

func (ws *DFAWorkspace) invalidateRestart() {
	ws.savedCount = 0
}

func (ws *DFAWorkspace) retainedBytes() uint64 {
	if ws == nil {
		return 0
	}
	total := addUint64Sat(
		mulUint64Sat(uint64(cap(ws.states)), bytesPerDFAState),
		addUint64Sat(
			uint64(cap(ws.nextOrigins))*4,
			addUint64Sat(
				mulUint64Sat(uint64(cap(ws.staging)), bytesPerDFAStagedState),
				uint64(cap(ws.offsets))*uint64(wordBytes),
			),
		),
	)
	if ws.dedupBuf != nil {
		total = addUint64Sat(total, uint64(dfaFallbackDedupInts)*4)
	}
	if ws.ownedRWS != nil {
		total = addUint64Sat(total, mulUint64Sat(uint64(cap(ws.ownedRWS.states)), bytesPerDFAState))
	}
	return total
}

// MaxStates returns the configured active-state capacity per bank (or
// [DefaultDFAWorkspaceStates] on a zero-value DFAWorkspace, or 0 if ws is nil).
func (ws *DFAWorkspace) MaxStates() int {
	if ws == nil {
		return 0
	}
	if !ws.hasCustom && ws.maxStates == 0 {
		return DefaultDFAWorkspaceStates
	}
	return ws.maxStates
}

// NewDFAWorkspace returns a DFAWorkspace configured with the given maximum
// active DFA state capacity per bank (requiring maxStates >= 3 at match time).
func NewDFAWorkspace(maxStates int) *DFAWorkspace {
	var states []dfaState
	if maxStates >= minDFAWorkspaceStates {
		slots := maxInt
		if maxStates <= maxInt/2 {
			slots = 2 * maxStates
		}
		states = make([]dfaState, slots)
	}
	if maxStates < 0 {
		maxStates = 0
	}
	return &DFAWorkspace{
		states:    states,
		maxStates: maxStates,
		hasCustom: true,
	}
}

// DFAMatchConfig holds match-phase settings for [Pattern.DFAMatch] and
// [Pattern.DFAMatchBytes]. When MaxResults is unset, a default output capacity
// of max(CaptureCount()+1, 100) spans is used.
type DFAMatchConfig struct {
	// Anchored anchors DFA matching to StartOffset (PCRE2_ANCHORED).
	Anchored bool
	// EndAnchored requires any DFA match to end at the end of the subject (PCRE2_ENDANCHORED).
	EndAnchored bool
	// NotBOL prevents '^' from matching at the start of the subject (PCRE2_NOTBOL).
	NotBOL bool
	// NotEOL prevents '$' from matching at the end of the subject (PCRE2_NOTEOL).
	NotEOL bool
	// NotEmpty rejects any zero-length overall DFA match (PCRE2_NOTEMPTY).
	NotEmpty bool
	// NotEmptyAtStart rejects a zero-length overall DFA match at StartOffset
	// (PCRE2_NOTEMPTY_ATSTART).
	NotEmptyAtStart bool
	// NoUTFCheck disables UTF-8 validation of the subject for the current DFA
	// matching call (PCRE2_NO_UTF_CHECK).
	NoUTFCheck bool
	// Shortest stops after finding the shortest match at the winning start
	// offset rather than collecting all matches from longest to shortest
	// (PCRE2_DFA_SHORTEST).
	Shortest bool
	// Restart resumes an interrupted partial DFA match on the next streaming
	// subject chunk using the saved active states in Workspace
	// (PCRE2_DFA_RESTART).
	Restart bool
	// CopyMatchedSubject stores an independent byte copy of the subject on a
	// successful [DFAMatchResult] (PCRE2_COPY_MATCHED_SUBJECT).
	CopyMatchedSubject bool

	// StartOffset is the byte offset in subject at which DFA searching begins.
	StartOffset int
	// OffsetLimit optionally bounds the highest starting byte offset considered
	// (requires [CompileConfig.UseOffsetLimit] at compilation).
	OffsetLimit OptInt
	// MaxResults optionally caps the number of match spans stored in
	// [DFAMatchResult] (0 checks for a match without storing spans and sets
	// [DFAMatchResult.Overflow]).
	MaxResults OptInt
	// Workspace optionally supplies a caller-managed [DFAWorkspace] for scratch
	// reuse or multi-chunk Restart continuation.
	Workspace *DFAWorkspace
	// Callout is invoked synchronously at each active callout point when non-nil.
	Callout CalloutHandler
}

func (cfg *DFAMatchConfig) toInternalMask() dfaMatchOption {
	var o dfaMatchOption
	if cfg.Anchored {
		o |= dfaMatchAnchored
	}
	if cfg.NoUTFCheck {
		o |= dfaMatchNoUTFCheck
	}
	if cfg.EndAnchored {
		o |= dfaMatchEndAnchored
	}
	if cfg.NotBOL {
		o |= dfaMatchNotBOL
	}
	if cfg.NotEOL {
		o |= dfaMatchNotEOL
	}
	if cfg.NotEmpty {
		o |= dfaMatchNotEmpty
	}
	if cfg.NotEmptyAtStart {
		o |= dfaMatchNotEmptyAtStart
	}
	if cfg.Restart {
		o |= dfaMatchRestart
	}
	if cfg.Shortest {
		o |= dfaMatchShortest
	}
	if cfg.CopyMatchedSubject {
		o |= dfaMatchCopyMatchedSubject
	}
	return o
}

// DFAPartialMatchConfig holds settings for [Pattern.DFAPartialMatch] and
// [Pattern.DFAPartialMatchBytes]. EndAnchored is omitted because PCRE2 forbids
// end-anchoring during partial matching. When MaxResults is unset, a default
// output capacity of max(CaptureCount()+1, 100) spans is used.
type DFAPartialMatchConfig struct {
	// Mode selects [PartialSoft] or [PartialHard] (required; a zero Mode fails
	// with [ConfigErrorInvalidOption]).
	Mode PartialMode

	// Anchored anchors DFA matching to StartOffset (PCRE2_ANCHORED).
	Anchored bool
	// NotBOL prevents '^' from matching at the start of the subject (PCRE2_NOTBOL).
	NotBOL bool
	// NotEOL prevents '$' from matching at the end of the subject (PCRE2_NOTEOL).
	NotEOL bool
	// NotEmpty rejects any zero-length overall DFA match (PCRE2_NOTEMPTY).
	NotEmpty bool
	// NotEmptyAtStart rejects a zero-length overall DFA match at StartOffset
	// (PCRE2_NOTEMPTY_ATSTART).
	NotEmptyAtStart bool
	// NoUTFCheck disables UTF-8 validation of the subject for the current DFA
	// matching call (PCRE2_NO_UTF_CHECK).
	NoUTFCheck bool
	// Shortest stops after finding the shortest complete match at the winning
	// start offset (PCRE2_DFA_SHORTEST).
	Shortest bool
	// Restart resumes an interrupted partial DFA match on the next streaming
	// subject chunk using the saved active states in Workspace
	// (PCRE2_DFA_RESTART).
	Restart bool
	// CopyMatchedSubject stores an independent byte copy of the subject on the
	// result (PCRE2_COPY_MATCHED_SUBJECT).
	CopyMatchedSubject bool

	// StartOffset is the byte offset in subject at which DFA searching begins.
	StartOffset int
	// OffsetLimit optionally bounds the highest starting byte offset considered
	// (requires [CompileConfig.UseOffsetLimit] at compilation).
	OffsetLimit OptInt
	// MaxResults optionally caps the number of match spans stored when Outcome is
	// [PartialOutcomeComplete].
	MaxResults OptInt
	// Workspace optionally supplies a caller-managed [DFAWorkspace] so partial
	// active states can be resumed on subsequent chunks with Restart.
	Workspace *DFAWorkspace
	// Callout is invoked synchronously at each active callout point when non-nil.
	Callout CalloutHandler
}

func (cfg *DFAPartialMatchConfig) toInternalMask(pOpt dfaMatchOption) dfaMatchOption {
	o := pOpt
	if cfg.Anchored {
		o |= dfaMatchAnchored
	}
	if cfg.NoUTFCheck {
		o |= dfaMatchNoUTFCheck
	}
	if cfg.NotBOL {
		o |= dfaMatchNotBOL
	}
	if cfg.NotEOL {
		o |= dfaMatchNotEOL
	}
	if cfg.NotEmpty {
		o |= dfaMatchNotEmpty
	}
	if cfg.NotEmptyAtStart {
		o |= dfaMatchNotEmptyAtStart
	}
	if cfg.Restart {
		o |= dfaMatchRestart
	}
	if cfg.Shortest {
		o |= dfaMatchShortest
	}
	if cfg.CopyMatchedSubject {
		o |= dfaMatchCopyMatchedSubject
	}
	return o
}
