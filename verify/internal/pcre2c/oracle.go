// Package pcre2c provides a cgo wrapper around the pinned PCRE2 10.49 (8-bit)
// C reference library for differential verification.
package pcre2c

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// Option and configuration constants from pcre2.h.
const (
	OptAnchored                uint32 = cOptAnchored
	OptNoUTFCheck              uint32 = cOptNoUTFCheck
	OptEndAnchored             uint32 = cOptEndAnchored
	OptAllowEmptyClass         uint32 = cOptAllowEmptyClass
	OptAltBsUX                 uint32 = cOptAltBsUX
	OptAutoCallout             uint32 = cOptAutoCallout
	OptCaseless                uint32 = cOptCaseless
	OptDollarEndOnly           uint32 = cOptDollarEndOnly
	OptDotAll                  uint32 = cOptDotAll
	OptDupNames                uint32 = cOptDupNames
	OptExtended                uint32 = cOptExtended
	OptFirstLine               uint32 = cOptFirstLine
	OptMatchUnsetBackref       uint32 = cOptMatchUnsetBackref
	OptMultiline               uint32 = cOptMultiline
	OptNeverUCP                uint32 = cOptNeverUCP
	OptNeverUTF                uint32 = cOptNeverUTF
	OptNoAutoCapture           uint32 = cOptNoAutoCapture
	OptNoAutoPossess           uint32 = cOptNoAutoPossess
	OptNoDotStarAnchor         uint32 = cOptNoDotStarAnchor
	OptNoStartOptimize         uint32 = cOptNoStartOptimize
	OptUCP                     uint32 = cOptUCP
	OptUngreedy                uint32 = cOptUngreedy
	OptUTF                     uint32 = cOptUTF
	OptNeverBackslashC         uint32 = cOptNeverBackslashC
	OptAltCircumflex           uint32 = cOptAltCircumflex
	OptAltVerbNames            uint32 = cOptAltVerbNames
	OptUseOffsetLimit          uint32 = cOptUseOffsetLimit
	OptExtendedMore            uint32 = cOptExtendedMore
	OptLiteral                 uint32 = cOptLiteral
	OptMatchInvalidUTF         uint32 = cOptMatchInvalidUTF
	OptAltExtendedClass        uint32 = cOptAltExtendedClass
	OptNotBOL                  uint32 = cOptNotBOL
	OptNotEOL                  uint32 = cOptNotEOL
	OptNotEmpty                uint32 = cOptNotEmpty
	OptNotEmptyAtStart         uint32 = cOptNotEmptyAtStart
	OptPartialSoft             uint32 = cOptPartialSoft
	OptPartialHard             uint32 = cOptPartialHard
	OptDFAShortest             uint32 = cOptDFAShortest
	OptDFARestart              uint32 = cOptDFARestart
	OptCopyMatchedSubject      uint32 = cOptCopyMatchedSubject
	OptDisableRecurseLoopCheck uint32 = cOptDisableRecurseLoopCheck

	ExtraAllowSurrogateEscapes uint32 = cExtraAllowSurrogateEscapes
	ExtraBadEscapeIsLiteral    uint32 = cExtraBadEscapeIsLiteral
	ExtraMatchWord             uint32 = cExtraMatchWord
	ExtraMatchLine             uint32 = cExtraMatchLine
	ExtraEscapedCrIsLf         uint32 = cExtraEscapedCrIsLf
	ExtraAltBsUX               uint32 = cExtraAltBsUX
	ExtraAllowLookaroundBsK    uint32 = cExtraAllowLookaroundBsK
	ExtraCaselessRestrict      uint32 = cExtraCaselessRestrict
	ExtraASCIIBSD              uint32 = cExtraASCIIBSD
	ExtraASCIIBSS              uint32 = cExtraASCIIBSS
	ExtraASCIIBSW              uint32 = cExtraASCIIBSW
	ExtraASCIIPOSIX            uint32 = cExtraASCIIPOSIX
	ExtraASCIIDigit            uint32 = cExtraASCIIDigit
	ExtraPythonOctal           uint32 = cExtraPythonOctal
	ExtraNoBs0                 uint32 = cExtraNoBs0
	ExtraNeverCallout          uint32 = cExtraNeverCallout
	ExtraTurkishCasing         uint32 = cExtraTurkishCasing

	OptSubstituteGlobal          uint32 = cOptSubstituteGlobal
	OptSubstituteExtended        uint32 = cOptSubstituteExtended
	OptSubstituteUnsetEmpty      uint32 = cOptSubstituteUnsetEmpty
	OptSubstituteUnknownUnset    uint32 = cOptSubstituteUnknownUnset
	OptSubstituteOverflowLength  uint32 = cOptSubstituteOverflowLength
	OptSubstituteLiteral         uint32 = cOptSubstituteLiteral
	OptSubstituteMatched         uint32 = cOptSubstituteMatched
	OptSubstituteReplacementOnly uint32 = cOptSubstituteReplacementOnly

	ConvertUTF                 uint32 = cConvertUTF
	ConvertNoUTFCheck          uint32 = cConvertNoUTFCheck
	ConvertPosixBasic          uint32 = cConvertPosixBasic
	ConvertPosixExtended       uint32 = cConvertPosixExtended
	ConvertGlob                uint32 = cConvertGlob
	ConvertGlobNoWildSeparator uint32 = cConvertGlobNoWildSeparator
	ConvertGlobNoStarStar      uint32 = cConvertGlobNoStarStar

	NewlineCR      uint32 = cNewlineCR
	NewlineLF      uint32 = cNewlineLF
	NewlineCRLF    uint32 = cNewlineCRLF
	NewlineAny     uint32 = cNewlineAny
	NewlineAnyCRLF uint32 = cNewlineAnyCRLF
	NewlineNUL     uint32 = cNewlineNUL

	BSRUnicode uint32 = cBSRUnicode
	BSRAnyCRLF uint32 = cBSRAnyCRLF

	ErrorNoMatch       int = cErrorNoMatch
	ErrorPartial       int = cErrorPartial
	ErrorCallout       int = cErrorCallout
	ErrorJITStackLimit int = cErrorJITStackLimit
	ErrorMatchLimit    int = cErrorMatchLimit
	ErrorDepthLimit    int = cErrorDepthLimit
	ErrorHeapLimit     int = cErrorHeapLimit
)

// Version returns the PCRE2 version string reported by pcre2_config_8.
func Version() string { return cVersion() }

// UnicodeVersion returns the Unicode version string reported by pcre2_config_8.
func UnicodeVersion() string { return cUnicodeVersion() }

// ConfigUint32 queries a uint32 pcre2_config_8 parameter.
func ConfigUint32(what uint32) uint32 { return cConfigUint32(what) }

// DefaultNewline returns the default newline code reported by pcre2_config_8.
func DefaultNewline() uint32 { return cConfigUint32(cConfigNewline) }

// DefaultBSR returns the default BSR code reported by pcre2_config_8.
func DefaultBSR() uint32 { return cConfigUint32(cConfigBSR) }

// DefaultParensLimit returns the default parens nest limit reported by pcre2_config_8.
func DefaultParensLimit() uint32 { return cConfigUint32(cConfigParensLimit) }

// DefaultTablesBytes returns the 1088-byte _pcre2_default_tables_8 array.
func DefaultTablesBytes() [1088]byte { return cDefaultTablesBytes() }

// MakeTablesBytes returns the 1088-byte table produced at runtime by pcre2_maketables_8(NULL).
func MakeTablesBytes() [1088]byte { return cMakeTablesBytes() }

// UCDRecord holds the fields of a PCRE2 ucd_record for differential comparison.
type UCDRecord struct {
	Script           uint8
	Chartype         uint8
	GbProp           uint8
	Caseset          uint8
	OtherCase        int32
	ScriptxBidiClass uint16
	Bprops           uint16
}

// LookupUCD returns the C _pcre2_ucd_records_8 entry for code point cp.
func LookupUCD(cp uint32) UCDRecord { return cLookupUCD(cp) }

// FormatError returns the PCRE2 error message string for error code errCode.
func FormatError(errCode int) string { return cFormatError(errCode) }

// CompileError represents a PCRE2 C oracle compilation error.
type CompileError struct {
	Code    int
	Offset  int
	Message string
}

func (e *CompileError) Error() string {
	return fmt.Sprintf("pcre2_compile error %d at offset %d: %s", e.Code, e.Offset, e.Message)
}

// MatchError represents a negative PCRE2 error code returned during MatchAll or DFAMatchAll.
type MatchError struct {
	Code    int
	Message string
}

func (e *MatchError) Error() string {
	return fmt.Sprintf("pcre2 match error %d: %s", e.Code, e.Message)
}

// NamedGroup holds a unique group name and its associated 1-based group numbers
// from PCRE2_INFO_NAMETABLE in table order.
type NamedGroup struct {
	Name    string
	Numbers []int
}

// CompileConfig configures a C oracle pattern compilation.
type CompileConfig struct {
	Options             uint32
	ExtraOptions        uint32
	Newline             uint32
	BSR                 uint32
	ParensNestLimit     uint32
	MaxPatternLength    uint64
	MaxVarLookbehind    uint32
	HasMaxVarLookbehind bool
	Tables              *[1088]byte
}

// Pattern wraps a compiled C pcre2_code_8 pointer.
type Pattern struct {
	handle *cPatternHandle
}

// Compile compiles pattern using the pinned PCRE2 10.49 C library.
func Compile(pattern []byte, cfg CompileConfig) (*Pattern, error) {
	h, err := cCompile(pattern, cfg)
	if err != nil {
		return nil, err
	}
	return &Pattern{handle: h}, nil
}

// ConvertConfig configures a C oracle pcre2_pattern_convert_8 call.
type ConvertConfig struct {
	Options            uint32
	GlobSeparator      byte
	GlobEscape         byte
	HasGlobEscape      bool
	MaxOutputLength    int
	HasMaxOutputLength bool
}

// ConvertPattern converts pattern using the pinned PCRE2 10.49 C library's
// pcre2_pattern_convert_8 function.
func ConvertPattern(pattern []byte, cfg ConvertConfig) ([]byte, error) {
	return cConvertPattern(pattern, cfg)
}

// Close frees the underlying C pcre2_code_8 and any custom table buffer.
func (p *Pattern) Close() {
	if p != nil && p.handle != nil {
		cClose(p.handle)
		p.handle = nil
	}
}

// CaptureCount returns PCRE2_INFO_CAPTURECOUNT for p.
func (p *Pattern) CaptureCount() uint32 {
	if p == nil {
		return 0
	}
	return cCaptureCount(p.handle)
}

// EffectiveOptions returns PCRE2_INFO_ALLOPTIONS for p.
func (p *Pattern) EffectiveOptions() uint32 {
	if p == nil {
		return 0
	}
	return cEffectiveOptions(p.handle)
}

// HasZeroLenLookbehind reports whether p contains any lookbehind assertion
// branch without an OP_REVERSE or OP_VREVERSE instruction (zero-length branch).
func (p *Pattern) HasZeroLenLookbehind() bool {
	if p == nil {
		return false
	}
	return cHasZeroLenLookbehind(p.handle)
}

// HasVReverse reports whether p contains any OP_VREVERSE variable-length
// lookbehind instruction in its compiled C bytecode.
func (p *Pattern) HasVReverse() bool {
	if p == nil {
		return false
	}
	return cHasVReverse(p.handle)
}

// CanInspectBeforeStart reports whether p contains any OP_REVERSE,
// OP_VREVERSE, OP_WORD_BOUNDARY, OP_NOT_WORD_BOUNDARY, OP_UCP_WORD_BOUNDARY,
// or OP_NOT_UCP_WORD_BOUNDARY instruction capable of moving start_used_ptr
// before start_match during matching.
func (p *Pattern) CanInspectBeforeStart() bool {
	if p == nil {
		return false
	}
	return cCanInspectBeforeStart(p.handle)
}

// HasPatternNotEmpty reports whether p sets (*NOTEMPTY) or (*NOTEMPTY_ATSTART).
func (p *Pattern) HasPatternNotEmpty() bool {
	if p == nil {
		return false
	}
	return cHasPatternNotEmpty(p.handle)
}

// HasQuantifiedAnyNewlineBug reports whether p compiles with effective UTF mode
// and PCRE2_NEWLINE_ANY and contains at least one quantified OP_ANY instruction
// (OP_TYPESTAR..OP_TYPEPOSUPTO or OP_TYPEEXACT with OP_ANY), the exact compiled
// configuration where native pcre2_dfa_match.c accepts code points >= 256
// without checking IS_NEWLINE.
func (p *Pattern) HasQuantifiedAnyNewlineBug() bool {
	if p == nil {
		return false
	}
	return cHasQuantifiedAnyNewlineBug(p.handle)
}

// HasStartOptimizeCaseBug reports whether p compiles with start-of-match
// optimization enabled and hits one of PCRE2 10.49's 8-bit case-partner
// start-optimization defects: overlapping first_codeunit / last_codeunit case
// partners (pcre2_compile.c:11201 or pcre2_study.c:2031, including anchored
// asserted-firstCU minlength=2 inflation), mixed caseful/caseless asserted
// first code units omitting REQ_CASELESS (pcre2_compile.c:9368), custom-table
// caseless byte 0xFF omitting PCRE2_FIRSTCASELESS / PCRE2_LASTCASELESS
// (pcre2_compile.c:11220,11290), or custom ASCII (< 0x80) case partners under
// UTF/UCP using UCD_OTHERCASE in set_start_bits instead of tables[fcc_offset + c]
// (pcre2_study.c:825).
func (p *Pattern) HasStartOptimizeCaseBug() bool {
	if p == nil {
		return false
	}
	return cHasStartOptimizeCaseBug(p.handle)
}

// CloneWithSoundStartOpt returns an independent Pattern copy with start-of-match
// case-partner metadata repaired to match REQ-compile-study-analysis when p hits
// HasStartOptimizeCaseBug, or (nil, false) when p is unaffected.
func (p *Pattern) CloneWithSoundStartOpt() (*Pattern, bool) {
	if p == nil {
		return nil, false
	}
	h := cCloneSoundStartOpt(p.handle)
	if h == nil {
		return nil, false
	}
	return &Pattern{handle: h}, true
}

// HasAutoPossessBugCandidate reports whether p was compiled with auto-possessification
// enabled and contains both a possessive single-item repeater and a Unicode property
// or custom-table 0xFF word opcode that could hit PCRE2 10.49's pcre2_auto_possess.c
// false auto-possessification defects.
func (p *Pattern) HasAutoPossessBugCandidate() bool {
	if p == nil {
		return false
	}
	return cHasAutoPossessBugCandidate(p.handle)
}

// CloneWithSoundAutoPossess compares p against noPoss (the identical pattern
// compiled with OptNoAutoPossess) and returns an independent Pattern copy that
// reverts only the single-item repeat opcodes falsely auto-possessified by
// PCRE2 10.49's pcre2_auto_possess.c (chr < 255 on OP_WORDCHAR, check_char_prop
// on PT_WORD, or propposstab/posspropstab on overlapping UCP properties), or
// (nil, false) when every auto-possessification in p is sound.
func (p *Pattern) CloneWithSoundAutoPossess(noPoss *Pattern) (*Pattern, bool) {
	if p == nil || noPoss == nil {
		return nil, false
	}
	h := cCloneSoundAutoPossess(p.handle, noPoss.handle)
	if h == nil {
		return nil, false
	}
	return &Pattern{handle: h}, true
}

// HasBumpalongVerb reports whether p's compiled bytecode contains any (*COMMIT)
// or (*SKIP) verb (OP_COMMIT, OP_COMMIT_ARG, OP_SKIP, or OP_SKIP_ARG) that can
// abort or advance outer bumpalong when OptNoStartOptimize enters the VM at a
// non-matching offset skipped by sound start-of-match optimization.
func (p *Pattern) HasBumpalongVerb() bool {
	if p == nil {
		return false
	}
	return cHasBumpalongVerb(p.handle)
}

// HasScanSubstringNotEOLBug reports whether p's compiled bytecode combines
// OP_ASSERT_SCS ((*scs:...) / (?*...)) with an outer OP_DOLL/OP_DOLLM (or an
// inner OP_DOLL/OP_DOLLM alongside OP_RECURSE), the exact configuration where
// PCRE2 10.49's pcre2_match.c:6463 omits restoring mb->moptions upon normal
// OP_KET completion of OP_ASSERT_SCS and leaves PCRE2_NOTEOL cleared.
func (p *Pattern) HasScanSubstringNotEOLBug() bool {
	if p == nil {
		return false
	}
	return cHasScanSubstringNotEOLBug(p.handle)
}

// CanCrossCheckScanSubstringNotEOLWithJIT reports whether p contains
// OP_ASSERT_SCS and has neither inner OP_DOLL/OP_DOLLM inside OP_ASSERT_SCS nor
// OP_RECURSE, so PCRE2 10.49 JIT evaluates outer OP_DOLL/OP_DOLLM with sound
// PCRE2_NOTEOL and PCRE2_MATCH_INVALID_UTF semantics.
func (p *Pattern) CanCrossCheckScanSubstringNotEOLWithJIT() bool {
	if p == nil {
		return false
	}
	return cCanCrossCheckScanSubstringNotEOLWithJIT(p.handle)
}

// CloneWithNotEOLOuterDollarFail returns an independent Pattern copy for
// invocations with OptNotEOL set by replacing outer single-line OP_DOLL
// instructions (outside OP_ASSERT_SCS) with OP_FAIL when p contains
// OP_ASSERT_SCS and outer OP_DOLL without OP_DOLLM or OP_RECURSE, or
// (nil, false) when inapplicable.
func (p *Pattern) CloneWithNotEOLOuterDollarFail() (*Pattern, bool) {
	if p == nil {
		return nil, false
	}
	h := cCloneNotEOLOuterDollarFail(p.handle)
	if h == nil {
		return nil, false
	}
	return &Pattern{handle: h}, true
}

// CanCrossCheckDFAExistenceWithOrdinary reports whether p's compiled bytecode is
// free of constructs (such as \K, backreferences, subroutines, conditionals,
// atomic/possessive subpatterns, non-terminal possessive quantifiers, script
// runs, variable-length lookbehinds, UTF \C, and backtracking verbs) that can
// make pcre2_dfa_match and standard pcre2_match disagree on match existence or
// winning startchar offset when no DFA-specific runtime error or callout
// fail/abort occurs.
func (p *Pattern) CanCrossCheckDFAExistenceWithOrdinary() bool {
	if p == nil {
		return false
	}
	return cCanCrossCheckDFAExistenceWithOrdinary(p.handle)
}

// HasSingleGreedyQuantifierForDFA reports whether CanCrossCheckDFAExistenceWithOrdinary
// holds and p has no alternations, no lazy quantifiers, and at most one
// variable-length quantifier, so standard pcre2_match's Ovector[0] equals the
// longest DFA match span At(0) when DFAMatchShortest is not set.
func (p *Pattern) HasSingleGreedyQuantifierForDFA() bool {
	if p == nil {
		return false
	}
	return cHasSingleGreedyQuantifierForDFA(p.handle)
}

// CanCrossCheckDFAPartialSoftWithOrdinary reports whether HasSingleGreedyQuantifierForDFA
// holds and p contains no end-of-subject/line anchors (\z, \Z, $), \G,
// (*NOTEMPTY_ATSTART), \X, \R, PCRE2_NEWLINE_CRLF '.', or (*FAIL) instructions
// where standard pcre2_match sets sticky hitend under PARTIAL_SOFT or depends
// on the call's initial start_offset while pcre2_dfa_match checks active-state
// character inspection per starting offset.
func (p *Pattern) CanCrossCheckDFAPartialSoftWithOrdinary() bool {
	if p == nil {
		return false
	}
	return cCanCrossCheckDFAPartialSoftWithOrdinary(p.handle)
}

// HasBackref reports whether p contains any backreference (PCRE2_INFO_BACKREFMAX > 0).
func (p *Pattern) HasBackref() bool {
	if p == nil {
		return false
	}
	return cHasBackref(p.handle)
}

// NamedGroups returns the unique named groups and their definition-ordered
// 1-based group numbers from PCRE2_INFO_NAMETABLE.
func (p *Pattern) NamedGroups() []NamedGroup {
	if p == nil {
		return nil
	}
	return cNamedGroups(p.handle)
}

// CalloutRecord records a single invocation of a match callout in C.
type CalloutRecord struct {
	CalloutNumber       uint32
	HasCalloutString    bool
	CalloutString       []byte
	CalloutStringOffset int
	CaptureTop          int
	CaptureLast         int
	Captures            []Span
	StartMatch          int
	CurrentPosition     int
	PatternPosition     int
	NextItemLength      int
	HasMark             bool
	Mark                []byte
	BacktrackOccurred   bool
	StartMatchChanged   bool
}

// MatchConfig configures a C oracle match execution.
type MatchConfig struct {
	Options         uint32
	StartOffset     int
	MatchLimit      uint32
	DepthLimit      uint32
	HeapLimit       uint32
	HasHeapLimit    bool
	OffsetLimit     uint64
	HasOffsetLimit  bool
	HasCalloutFail  bool
	CalloutFailNum  uint32
	CalloutFailAt   int
	HasCalloutError bool
	CalloutErrorNum uint32
	CalloutErrorAt  int
	HasCalloutData  bool
	CalloutData     int32
	RecordCallouts  bool
	HasOvector      bool
	Ovector         uint32
	DFAWorkspace    []int32
}

// SubstituteCalloutRecord records a single invocation of a substitute callout.
type SubstituteCalloutRecord struct {
	SubsCount   int
	MatchStart  int
	MatchEnd    int
	OutputStart int
	OutputEnd   int
}

// SubstituteConfig configures a C oracle pcre2_substitute_8 execution.
type SubstituteConfig struct {
	MatchConfig
	SubstituteCallout bool
	SubstituteSkip    int
	SubstituteStop    int
}

// SubstituteResult holds the result of a C oracle pcre2_substitute_8 execution.
type SubstituteResult struct {
	Output      []byte
	Count       int
	ErrorCode   int
	ErrorOffset int
	Callouts    []SubstituteCalloutRecord
}

// Span represents a [Start, End) byte span or Unset (-1, -1).
type Span struct {
	Start int
	End   int
	Set   bool
}

// MatchResult holds the result of a C oracle match execution.
type MatchResult struct {
	Matched       bool
	Partial       bool
	ErrorCode     int
	Count         int
	StartChar     int
	LeftChar      int
	RightChar     int
	Ovector       []Span
	Mark          []byte
	HasMark       bool
	CopiedSubject []byte
	HasCopiedSubj bool
	CalloutCount  int
	Callouts      []CalloutRecord
}

// Match executes pcre2_match_8 on subject with cfg.
func (p *Pattern) Match(subject []byte, cfg MatchConfig) MatchResult {
	if p == nil {
		return cMatch(nil, subject, cfg)
	}
	return cMatch(p.handle, subject, cfg)
}

// DFAMatch executes pcre2_dfa_match_8 on subject with cfg.
func (p *Pattern) DFAMatch(subject []byte, cfg MatchConfig) MatchResult {
	if p == nil {
		return cDFAMatch(nil, subject, cfg)
	}
	return cDFAMatch(p.handle, subject, cfg)
}

// MatchAll executes a global match loop using pcre2_next_match_8.
func (p *Pattern) MatchAll(subject []byte, cfg MatchConfig) ([]MatchResult, error) {
	if p == nil {
		return cMatchAll(nil, subject, cfg)
	}
	return cMatchAll(p.handle, subject, cfg)
}

// DFAMatchAll executes a global DFA match loop using pcre2_dfa_match_8 and pcre2_next_match_8.
func (p *Pattern) DFAMatchAll(subject []byte, cfg MatchConfig) ([]MatchResult, error) {
	if p == nil {
		return cDFAMatchAll(nil, subject, cfg)
	}
	return cDFAMatchAll(p.handle, subject, cfg)
}

// Substitute executes pcre2_substitute_8 on subject and replacement with cfg.
func (p *Pattern) Substitute(subject, replacement []byte, cfg SubstituteConfig) SubstituteResult {
	if p == nil {
		return cSubstitute(nil, subject, replacement, cfg)
	}
	return cSubstitute(p.handle, subject, replacement, cfg)
}

// SubstitutePerMatch executes global substitution by driving pcre2_match_8 and
// pcre2_next_match_8 and expanding each match independently via
// pcre2_substitute_8 with PCRE2_SUBSTITUTE_MATCHED | PCRE2_SUBSTITUTE_REPLACEMENT_ONLY,
// avoiding pcre2_substitute.c's cross-match escaped_literal (\Q) state leak.
func (p *Pattern) SubstitutePerMatch(subject, replacement []byte, cfg SubstituteConfig) SubstituteResult {
	if p == nil {
		return cSubstitute(nil, subject, replacement, cfg)
	}
	return cSubstitutePerMatch(p.handle, subject, replacement, cfg)
}

// JITSize returns the compiled JIT code size reported by PCRE2_INFO_JITSIZE,
// or 0 when p has not been JIT-compiled.
func (p *Pattern) JITSize() uint64 {
	if p == nil {
		return 0
	}
	return cJITSize(p.handle)
}

// JITCompile compiles JIT machine code for p using pcre2_jit_compile_8 with
// PCRE2_JIT_COMPLETE. For the reference oracle interpreter, JITCompile is never
// called; it is used only by the secondary PCRE2 JIT benchmark baseline.
func (p *Pattern) JITCompile() error {
	if p == nil {
		return cJITCompile(nil)
	}
	return cJITCompile(p.handle)
}

// JITMatchPartial compiles complete + partial JIT code onto an isolated copy of
// p and executes a JIT-enabled match without mutating p, returning (result, true)
// when JIT supports p and cfg.
func (p *Pattern) JITMatchPartial(subject []byte, cfg MatchConfig) (MatchResult, bool) {
	if p == nil {
		return MatchResult{}, false
	}
	return cJITMatchPartial(p.handle, subject, cfg)
}

// JITMatchAll compiles complete JIT code onto an isolated copy of p and
// executes a global match loop via pcre2_next_match_8 without mutating p,
// returning (results, err, true) when JIT handles every step.
func (p *Pattern) JITMatchAll(subject []byte, cfg MatchConfig) ([]MatchResult, error, bool) {
	if p == nil {
		return nil, nil, false
	}
	return cJITMatchAll(p.handle, subject, cfg)
}

// BatchSubjects packs a slice of byte rows into a contiguous arena with
// precomputed offsets and lengths for single-cgo-crossing batch benchmarks.
type BatchSubjects struct {
	arena   []byte
	offsets []int
	lengths []int
}

// PackBatch packs rows into an immutable BatchSubjects buffer with 0x00
// sentinels isolating every row boundary from backward UTF-8 continuation-byte
// scans under PCRE2_NO_UTF_CHECK.
func PackBatch(rows [][]byte) BatchSubjects {
	total := 1
	for _, r := range rows {
		total += 1 + len(r)
	}
	arena := make([]byte, 1, total)
	offsets := make([]int, len(rows))
	lengths := make([]int, len(rows))
	for i, r := range rows {
		offsets[i] = len(arena)
		lengths[i] = len(r)
		arena = append(arena, r...)
		arena = append(arena, 0)
	}
	return BatchSubjects{
		arena:   arena,
		offsets: offsets,
		lengths: lengths,
	}
}

// MatchBatchRepeatedC executes pcre2_match_8 (with PCRE2_NO_JIT) across every
// row in batch for iterations passes inside a single C loop reusing one
// pcre2_match_data_8 and one pcre2_match_context_8, returning the hit count of
// the final pass or a negative PCRE2 error code.
func (p *Pattern) MatchBatchRepeatedC(batch BatchSubjects, cfg MatchConfig, iterations int) int {
	if p == nil {
		return cMatchBatchRepeated(nil, batch, cfg, iterations)
	}
	return cMatchBatchRepeated(p.handle, batch, cfg, iterations)
}

// MatchBatchRepeatedJITC executes JIT matching across every row in batch for
// iterations passes inside a single C loop reusing one pcre2_match_data_8 and
// one pcre2_match_context_8, returning the hit count of the final pass or a
// negative PCRE2 error code.
func (p *Pattern) MatchBatchRepeatedJITC(batch BatchSubjects, cfg MatchConfig, iterations int) int {
	if p == nil {
		return cMatchBatchRepeatedJIT(nil, batch, cfg, iterations)
	}
	return cMatchBatchRepeatedJIT(p.handle, batch, cfg, iterations)
}

// MatchRepeatedC executes pcre2_match_8 iterations times inside a single C loop
// to separate native C interpreter execution time from per-call cgo transition
// and match-data allocation overhead.
func (p *Pattern) MatchRepeatedC(subject []byte, cfg MatchConfig, iterations int) int {
	if p == nil {
		return cMatchRepeated(nil, subject, cfg, iterations)
	}
	return cMatchRepeated(p.handle, subject, cfg, iterations)
}

// MatchRepeatedJITC executes JIT matching iterations times inside a single C
// loop on a JIT-compiled pattern. For UTF patterns without OptNoUTFCheck, it
// dispatches through pcre2_match_8 (verifying PCRE2_MATCHEDBY_JIT) so UTF-8
// validation matches interpreter and pcre-go benchmarks; otherwise it calls
// pcre2_jit_match_8 directly.
func (p *Pattern) MatchRepeatedJITC(subject []byte, cfg MatchConfig, iterations int) int {
	if p == nil {
		return cMatchRepeatedJIT(nil, subject, cfg, iterations)
	}
	return cMatchRepeatedJIT(p.handle, subject, cfg, iterations)
}

// MatchAllRepeatedC executes a full global match loop (pcre2_match_8 with
// PCRE2_NO_JIT + pcre2_next_match_8) iterations times inside a single C loop,
// returning the match count of the final iteration or a negative PCRE2 error code.
func (p *Pattern) MatchAllRepeatedC(subject []byte, cfg MatchConfig, iterations int) int {
	if p == nil {
		return cMatchAllRepeated(nil, subject, cfg, iterations)
	}
	return cMatchAllRepeated(p.handle, subject, cfg, iterations)
}

// MatchAllRepeatedJITC executes a full global JIT match loop
// (pcre2_jit_match_8 / UTF-validated pcre2_match_8 + pcre2_next_match_8)
// iterations times inside a single C loop, returning the match count of the
// final iteration or a negative PCRE2 error code.
func (p *Pattern) MatchAllRepeatedJITC(subject []byte, cfg MatchConfig, iterations int) int {
	if p == nil {
		return cMatchAllRepeatedJIT(nil, subject, cfg, iterations)
	}
	return cMatchAllRepeatedJIT(p.handle, subject, cfg, iterations)
}

// SubstituteRepeatedC executes pcre2_substitute_8 iterations times inside a
// single C loop to separate native C substitution time from per-call cgo overhead.
func (p *Pattern) SubstituteRepeatedC(subject, replacement []byte, cfg SubstituteConfig, iterations int) int {
	if p == nil {
		return cSubstituteRepeated(nil, subject, replacement, cfg, iterations)
	}
	return cSubstituteRepeated(p.handle, subject, replacement, cfg, iterations)
}

// DFAMatchRepeatedC executes pcre2_dfa_match_8 iterations times inside a single
// C loop to separate native C DFA execution time from per-call cgo transition
// and match-data allocation overhead.
func (p *Pattern) DFAMatchRepeatedC(subject []byte, cfg MatchConfig, iterations int) int {
	if p == nil {
		return cDFAMatchRepeated(nil, subject, cfg, iterations)
	}
	return cDFAMatchRepeated(p.handle, subject, cfg, iterations)
}

// VerifySHA256Manifest verifies that every entry in SHA256SUMS resides under
// verify/internal/pcre2c/.pcre2 and matches its SHA-256 digest, that the
// compiled static archive verify/internal/pcre2c/.pcre2/build/libpcre2_oracle.a
// exists and is non-empty, that no .c or .h files reside directly in
// verify/internal/pcre2c, and that no unlisted files or symlinks exist anywhere
// under verify/internal/pcre2c/.pcre2.
func VerifySHA256Manifest(manifestPath string) error {
	absManifest, err := filepath.Abs(manifestPath)
	if err != nil {
		return fmt.Errorf("abs %s: %w", manifestPath, err)
	}
	pcre2cDir := filepath.Dir(absManifest)
	oracleRoot := filepath.Clean(filepath.Join(pcre2cDir, ".pcre2"))
	rootInfo, err := os.Lstat(oracleRoot)
	if err != nil {
		return fmt.Errorf("missing fetched PCRE2 10.49 directory %s (run \"task oracle\" from the repository root): %w", oracleRoot, err)
	}
	if !rootInfo.IsDir() {
		return fmt.Errorf("fetched PCRE2 10.49 path %s is not a directory (%s)", oracleRoot, rootInfo.Mode())
	}

	f, err := os.Open(absManifest)
	if err != nil {
		return fmt.Errorf("open manifest %s: %w", manifestPath, err)
	}
	defer f.Close()

	expected := make(map[string]string)
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return fmt.Errorf("malformed manifest line: %q", line)
		}
		hashHex := fields[0]
		if !strings.HasPrefix(fields[1], ".pcre2/") {
			return fmt.Errorf("manifest path %q must reside under .pcre2/", fields[1])
		}
		relPath := filepath.Clean(filepath.Join(pcre2cDir, filepath.FromSlash(fields[1])))
		if rel, relErr := filepath.Rel(oracleRoot, relPath); relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return fmt.Errorf("manifest path %q escapes %s", fields[1], oracleRoot)
		}
		if _, dup := expected[relPath]; dup {
			return fmt.Errorf("duplicate manifest entry for %s", fields[1])
		}
		expected[relPath] = hashHex

		st, err := os.Lstat(relPath)
		if err != nil {
			return fmt.Errorf("stat %s (run \"task oracle\" from the repository root): %w", relPath, err)
		}
		if !st.Mode().IsRegular() {
			return fmt.Errorf("non-regular file %s (%s)", relPath, st.Mode())
		}
		data, err := os.ReadFile(relPath)
		if err != nil {
			return fmt.Errorf("read %s: %w", relPath, err)
		}
		sum := sha256.Sum256(data)
		gotHex := hex.EncodeToString(sum[:])
		if gotHex != hashHex {
			return fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", relPath, gotHex, hashHex)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("scan manifest: %w", err)
	}
	if len(expected) == 0 {
		return fmt.Errorf("manifest %s is empty", manifestPath)
	}

	libPath := filepath.Clean(filepath.Join(oracleRoot, "build", "libpcre2_oracle.a"))
	libInfo, err := os.Lstat(libPath)
	if err != nil {
		return fmt.Errorf("missing static oracle archive %s (run \"task oracle\" from the repository root): %w", libPath, err)
	}
	if !libInfo.Mode().IsRegular() || libInfo.Size() == 0 {
		return fmt.Errorf("invalid or empty static oracle archive %s (mode=%s size=%d; run \"task oracle\" from the repository root)", libPath, libInfo.Mode(), libInfo.Size())
	}

	// Ensure no native source, object, or library files exist directly inside verify/internal/pcre2c.
	pkgEntries, err := os.ReadDir(pcre2cDir)
	if err != nil {
		return fmt.Errorf("readdir %s: %w", pcre2cDir, err)
	}
	for _, e := range pkgEntries {
		if e.IsDir() {
			continue
		}
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".c", ".h", ".s", ".cc", ".cpp", ".cxx", ".syso", ".a", ".o", ".so", ".dylib", ".dll", ".lib":
			return fmt.Errorf("unexpected native file in Go package directory %s: %s", pcre2cDir, e.Name())
		}
	}

	// Ensure every non-directory entry under .pcre2 is a regular file in SHA256SUMS
	// or the built static archive libpcre2_oracle.a.
	if err := filepath.WalkDir(oracleRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("unexpected symlink in oracle directory: %s", path)
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("unexpected non-regular entry in oracle directory: %s", path)
		}
		clean := filepath.Clean(path)
		if clean == libPath {
			return nil
		}
		if _, ok := expected[clean]; !ok {
			return fmt.Errorf("unlisted file in oracle directory not in SHA256SUMS: %s", clean)
		}
		return nil
	}); err != nil {
		return err
	}
	return nil
}
