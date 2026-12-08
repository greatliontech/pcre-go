package pcre

import (
	"bytes"
	"context"
	"fmt"
	"math/bits"
	"sync"
	"unicode/utf8"

	"github.com/greatliontech/pcre-go/internal/ucp"
)

type studySpan16 struct {
	start uint16
	end   uint16
}

// studySummary holds precomputed candidate-acceleration and structural metadata
// derived at compilation time unless disabled by optNoStartOptimize.
type studySummary struct {
	literalPrefix           []byte
	literalSubstr           []byte
	pureLiteralBytes        []byte
	studyArena              []byte
	requiredAnyOf           [][]byte
	minMatchLen             int
	literalSubstrMinOff     int
	literalSubstrMaxOff     int
	pureLiteralAnchorOff    int
	pushdownSubstrMinOff    int32
	pushdownSubstrMaxOff    int32
	asciiFoldedSubstrMinOff int32
	asciiFoldedSubstrMaxOff int32
	pushdownPrefixSpan      studySpan16
	pushdownSubstrSpan      studySpan16
	asciiFoldedPrefixSpan   studySpan16
	asciiFoldedSubstrSpan   studySpan16
	startBits               [32]byte
	startBitsBytes          [6]byte
	startBitsCount          uint8
	firstCU                 byte
	firstCU2                byte
	reqCU                   byte
	reqCU2                  byte
	pureLiteralAnchor0      byte
	pureLiteralAnchor1      byte
	studied                 bool
	isAnchored              bool
	hasDotStarAnchor        bool
	isStartLine             bool
	hasLookbehind           bool
	hasCallout              bool
	hasMark                 bool
	hasSubroutine           bool
	hasFirstCU              bool
	hasReqCU                bool
	hasStartBits            bool
	isPureLiteral           bool
	pureLiteralCaseless     bool
	pushdownAnchored        bool
	pushdownPureLiteral     bool
	pushdownASCIIPure       bool
	requiredAnyOfFolded     bool
}

func (s *studySummary) sliceSpan(sp studySpan16) []byte {
	if sp.end == 0 {
		return nil
	}
	return s.studyArena[sp.start:sp.end:sp.end]
}

// StudyInfo holds immutable candidate-filtering and index-pushdown metadata
// derived at compilation time unless disabled by [CompileConfig.NoStartOptimize]
// or an in-pattern (*NO_START_OPT) directive.
//
// Every non-empty predicate in StudyInfo is conservative (zero false negatives):
// if a compiled [Pattern] matches a valid subject at match-attempt start byte
// offset startchar ([Match.StartChar]), the subject satisfies all populated
// bounds in StudyInfo.
type StudyInfo struct {
	// Studied reports whether compile-time start-of-match study ran (false when
	// disabled by [CompileConfig.NoStartOptimize] or (*NO_START_OPT)).
	Studied bool

	// MinMatchLen is the minimum byte length required in subject[startchar:]
	// for any match attempt starting at startchar to succeed.
	MinMatchLen int

	// IsAnchored reports whether every match starting from search offset 0 must
	// begin at byte offset 0 (startchar == 0), without an implicit leading .*
	// wildcard, multiline ^ anchor, or [CompileConfig.MatchInvalidUTF] fragment
	// restarts. When IsAnchored is true, LiteralPrefix and ASCIIFoldedPrefix
	// constrain subject[0:].
	IsAnchored bool

	// IsPureLiteral reports whether the pattern is an unanchored, case-exact
	// pure byte literal with no captures, anchors, lookarounds, callouts,
	// (*MARK) verbs, or pattern-header match restrictions, so matching a valid
	// subject from offset 0 with a zero-value [MatchConfig] reduces to
	// bytes.Contains(subject, LiteralPrefix).
	IsPureLiteral bool

	// LiteralPrefix is the required case-exact byte prefix at subject[startchar:],
	// or nil if none was derived.
	LiteralPrefix []byte

	// LiteralSubstr is the longest required case-exact byte substring within
	// subject[startchar:], or nil if none was derived.
	LiteralSubstr []byte

	// LiteralSubstrMinOffset is the minimum starting byte offset of
	// LiteralSubstr relative to startchar when LiteralSubstr is non-empty.
	LiteralSubstrMinOffset int

	// LiteralSubstrMaxOffset is the inclusive maximum starting byte offset of
	// LiteralSubstr relative to startchar when bounded and LiteralSubstr is
	// non-empty, or unset ([NoInt]) when unbounded.
	LiteralSubstrMaxOffset OptInt

	// ASCIIFoldedPrefix is the required ASCII lowercase-normalized ('A'-'Z'
	// folded to 'a'-'z', all bytes < 0x80) prefix at subject[startchar:],
	// excluding any character whose case-equivalence set includes multi-byte
	// UTF-8 or non-ASCII-letter partners, or nil if none was derived.
	ASCIIFoldedPrefix []byte

	// ASCIIFoldedSubstr is the longest required ASCII lowercase-normalized
	// ('A'-'Z' folded to 'a'-'z', all bytes < 0x80) substring within
	// subject[startchar:], excluding any character whose case-equivalence set
	// includes multi-byte UTF-8 or non-ASCII-letter partners, or nil if none
	// was derived.
	ASCIIFoldedSubstr []byte

	// ASCIIFoldedSubstrMinOffset is the minimum starting byte offset of
	// ASCIIFoldedSubstr relative to startchar when ASCIIFoldedSubstr is
	// non-empty.
	ASCIIFoldedSubstrMinOffset int

	// ASCIIFoldedSubstrMaxOffset is the inclusive maximum starting byte offset
	// of ASCIIFoldedSubstr relative to startchar when bounded and
	// ASCIIFoldedSubstr is non-empty, or unset ([NoInt]) when unbounded.
	ASCIIFoldedSubstrMaxOffset OptInt

	// RequiredAnyOf holds between 2 and 16 non-empty required literal
	// alternatives such that every match contains at least one branch byte
	// slice within subject[startchar:] (exact bytes when
	// RequiredAnyOfASCIIFolded is false; ASCII lowercase-normalized bytes < 0x80
	// when RequiredAnyOfASCIIFolded is true), or nil if none was derived.
	RequiredAnyOf [][]byte

	// RequiredAnyOfASCIIFolded reports whether RequiredAnyOf entries are ASCII
	// lowercase-normalized ('A'-'Z' folded to 'a'-'z') rather than case-exact.
	RequiredAnyOfASCIIFolded bool
}

// Pattern is an immutable, concurrency-safe compiled regular expression.
// Construct compiled patterns with [Compile] or [CompileBytes]; passing a nil
// or uninitialized zero-value Pattern to any execution method returns a
// [ConfigError] ([ConfigErrorInvalidOption]).
type Pattern struct {
	prog                   []inst
	literals               string
	classes                [][32]byte
	xclasses               []xclassSpec
	repeats                []repeatSpec
	loops                  []loopSpec
	vreverses              []vreverseSpec
	backrefs               []backrefSpec
	conds                  []condSpec
	scsSpecs               []scsSpec
	callouts               []calloutSpec
	marks                  [][]byte
	groupEntryPC           []uint32
	groupExitPC            []uint32
	groupNames             []string
	nameToGroups           map[string][]uint32
	tables                 *Tables
	baseMem                uint64
	effOpts                compileOption
	patLimits              PatternLimits
	minMatchLen            int
	maxLookbehind          int
	autoPossessedCount     int
	loopCount              uint32
	scriptRunCount         uint32
	captureCount           uint32
	effExtraOpts           extraCompileOption
	patMatchOpts           matchOption
	effNewline             NewlineMode
	effBSR                 BSRMode
	hasPatLimits           bool
	needsAttemptReset      bool
	hasExcludedAnchoredDFA bool
	dfaFallbackEligible    bool
	hasLeadPossRepeat      bool
	hasCRorLF              bool
	study                  studySummary
	dfa                    dfaProgram
}

func (p *Pattern) isInitialized() bool {
	return p != nil && len(p.prog) > 0
}

// CaptureCount returns the total number of numbered capturing groups (1..N).
func (p *Pattern) CaptureCount() int {
	if !p.isInitialized() {
		return 0
	}
	return int(p.captureCount)
}

// GroupNames returns an ordered copy of the unique named capturing group
// identifiers declared in p.
func (p *Pattern) GroupNames() []string {
	if !p.isInitialized() || len(p.groupNames) == 0 {
		return nil
	}
	out := make([]string, len(p.groupNames))
	copy(out, p.groupNames)
	return out
}

// GroupNumbers returns a copy of the 1-based group numbers associated with
// name in definition order, or nil if name is not declared in p.
func (p *Pattern) GroupNumbers(name string) []int {
	if !p.isInitialized() || p.nameToGroups == nil {
		return nil
	}
	nums, ok := p.nameToGroups[name]
	if !ok {
		return nil
	}
	out := make([]int, len(nums))
	for i, n := range nums {
		out[i] = int(n)
	}
	return out
}

// EffectiveOptions returns the effective compile options, pattern-header match
// directives ((*NOTEMPTY) and (*NOTEMPTY_ATSTART)), [NewlineMode], and
// [BSRMode] after combining caller [CompileConfig] settings with in-pattern
// header directives.
func (p *Pattern) EffectiveOptions() EffectiveOptions {
	if !p.isInitialized() {
		return EffectiveOptions{Newline: NewlineLF, BSR: BSRUnicode}
	}
	return effectiveOptionsFromInternal(p.effOpts, p.effExtraOpts, p.patMatchOpts, p.effNewline, p.effBSR)
}

// EffectiveNewline returns the effective NewlineMode after combining caller
// CompileConfig.Newline with in-pattern header directives.
func (p *Pattern) EffectiveNewline() NewlineMode {
	if !p.isInitialized() {
		return NewlineLF
	}
	return p.effNewline
}

// EffectiveBSR returns the effective BSRMode after combining caller
// CompileConfig.BSR with in-pattern header directives.
func (p *Pattern) EffectiveBSR() BSRMode {
	if !p.isInitialized() {
		return BSRUnicode
	}
	return p.effBSR
}

// PatternLimits returns any pattern-embedded (*LIMIT_MATCH=d),
// (*LIMIT_DEPTH=d), and (*LIMIT_HEAP=d) bounds declared in p.
func (p *Pattern) PatternLimits() PatternLimits {
	if !p.isInitialized() {
		return PatternLimits{}
	}
	return p.patLimits
}

// MinMatchLength returns the computed minimum byte length of any match of p.
func (p *Pattern) MinMatchLength() int {
	if !p.isInitialized() {
		return 0
	}
	return p.minMatchLen
}

// MaxLookbehind returns the maximum lookbehind character count of p.
func (p *Pattern) MaxLookbehind() int {
	if !p.isInitialized() {
		return 0
	}
	return p.maxLookbehind
}

// Tables returns the immutable character table used by p.
func (p *Pattern) Tables() *Tables {
	if !p.isInitialized() || p.tables == nil {
		return DefaultTables()
	}
	return p.tables
}

// StudyInfo returns an immutable copy of the candidate-filtering and
// index-pushdown metadata derived for p. All returned slices are independent
// copies that callers may mutate without affecting p.
func (p *Pattern) StudyInfo() StudyInfo {
	if !p.isInitialized() {
		return StudyInfo{}
	}
	s := &p.study
	if !s.studied {
		return StudyInfo{}
	}
	info := StudyInfo{
		Studied:                  true,
		MinMatchLen:              s.minMatchLen,
		IsAnchored:               s.pushdownAnchored,
		IsPureLiteral:            s.pushdownPureLiteral,
		RequiredAnyOfASCIIFolded: s.requiredAnyOfFolded,
	}
	if s.pushdownASCIIPure && len(s.pureLiteralBytes) > 0 {
		info.LiteralPrefix = bytes.Clone(s.pureLiteralBytes)
		info.LiteralSubstr = bytes.Clone(s.pureLiteralBytes)
		info.LiteralSubstrMinOffset = 0
		info.LiteralSubstrMaxOffset = SomeInt(0)
		info.ASCIIFoldedPrefix = cloneASCIIFoldedBytes(s.pureLiteralBytes)
		info.ASCIIFoldedSubstr = cloneASCIIFoldedBytes(s.pureLiteralBytes)
		info.ASCIIFoldedSubstrMinOffset = 0
		info.ASCIIFoldedSubstrMaxOffset = SomeInt(0)
		return info
	}
	if pushPref := s.sliceSpan(s.pushdownPrefixSpan); len(pushPref) > 0 {
		info.LiteralPrefix = bytes.Clone(pushPref)
	}
	if pushSub := s.sliceSpan(s.pushdownSubstrSpan); len(pushSub) > 0 {
		info.LiteralSubstr = bytes.Clone(pushSub)
		info.LiteralSubstrMinOffset = int(s.pushdownSubstrMinOff)
		if s.pushdownSubstrMaxOff >= 0 {
			info.LiteralSubstrMaxOffset = SomeInt(int(s.pushdownSubstrMaxOff))
		}
	}
	if foldPref := s.sliceSpan(s.asciiFoldedPrefixSpan); len(foldPref) > 0 {
		info.ASCIIFoldedPrefix = bytes.Clone(foldPref)
	}
	if foldSub := s.sliceSpan(s.asciiFoldedSubstrSpan); len(foldSub) > 0 {
		info.ASCIIFoldedSubstr = bytes.Clone(foldSub)
		info.ASCIIFoldedSubstrMinOffset = int(s.asciiFoldedSubstrMinOff)
		if s.asciiFoldedSubstrMaxOff >= 0 {
			info.ASCIIFoldedSubstrMaxOffset = SomeInt(int(s.asciiFoldedSubstrMaxOff))
		}
	}
	if len(s.requiredAnyOf) > 0 {
		branches := make([][]byte, len(s.requiredAnyOf))
		for i, br := range s.requiredAnyOf {
			branches[i] = bytes.Clone(br)
		}
		info.RequiredAnyOf = branches
	}
	return info
}

// Compile compiles pattern string into an immutable, concurrency-safe [Pattern]
// under policy and cfg, eagerly preparing all bytecode and study metadata
// before returning.
func Compile(ctx context.Context, policy CompilePolicy, pattern string, cfg CompileConfig) (*Pattern, error) {
	return compileInternal(ctx, policy, pattern, nil, false, &cfg)
}

// CompileBytes compiles pattern byte slice into an immutable, concurrency-safe
// [Pattern] under policy and cfg without retaining the caller's pattern slice.
func CompileBytes(ctx context.Context, policy CompilePolicy, pattern []byte, cfg CompileConfig) (*Pattern, error) {
	return compileInternal(ctx, policy, "", pattern, true, &cfg)
}

type namedGroupEntry struct {
	name     string
	groupNum uint32
}

type groupDefInfo struct {
	node  *astNode
	span  [2]int
	count uint32
}

const (
	compilerASTChunkSize   = 64
	compilerChildChunkSize = 64

	maxPooledCompilePatBytes   = 4096
	maxPooledCompileASTChunks  = 4
	maxPooledCompileChildChunk = 4
	maxPooledCompileGroupDefs  = 128
	maxPooledCompileProgInsts  = 1024
	maxPooledCompileLiterals   = 4096
	maxPooledCompileDFAInsts   = 1024
	maxPooledCompileClasses    = 64
	maxPooledCompileXRanges    = 64
	maxPooledCompileXProps     = 64
	maxPooledCompileRepeats    = 64
	maxPooledCompileLoops      = 64
	maxPooledCompileTokens     = 256
	maxPooledCompileFlatten    = 256
	maxPooledCompileGroupStack = 128
	maxPooledCompileOpenCaps   = 128
	maxPooledCompileNamedEnts  = 64
	maxPooledCompileLBBounds   = 128
)

// compileRunState holds all per-compilation state that must be reset cleanly
// between compilations. Keeping it in a dedicated embedded struct allows bulk
// zero-reset on pool release so no flag, counter, or slice header can leak.
type compileRunState struct {
	ctx           context.Context
	policy        CompilePolicy
	pat           []byte
	unlimitedWork bool
	workUsed      uint64
	memUsed       uint64
	maxParensNest uint32
	parensLimited bool

	effOpts      compileOption
	effExtraOpts extraCompileOption
	effNewline   NewlineMode
	effBSR       BSRMode
	patMatchOpts matchOption
	patLimits    PatternLimits
	tables       *Tables

	captureCount uint32
	namedEntries []namedGroupEntry
	groupNames   []string
	nameToGroups map[string][]uint32

	maxVarLookbehind       uint32
	maxLookbehind          uint32
	hasLookbehind          bool
	hasZeroWidthLBAnchor   bool
	hasDupNumbers          bool
	hasBsK                 bool
	hasBackrefNode         bool
	hasCondOrDefine        bool
	hasSubroutine          bool
	hasScanSubstr          bool
	hasMark                bool
	hasThen                bool
	hasAccept              bool
	hasPruneOrSkip         bool
	hasCommitOrSkip        bool
	hasCallout             bool
	hasAlt                 bool
	hasScriptRun           bool
	hasExcludedAnchoredDFA bool
	hasASCIIFoldBenefit    bool
	hasNonASCIILit         bool
	hasASCIIUpperLit       bool
	hasASCIILowerLit       bool
	backrefMap             uint32
	topBackref             uint32
	smallRefOffsets        [10]int

	prog               []inst
	literals           []byte
	classes            [][32]byte
	xclasses           []xclassSpec
	repeats            []repeatSpec
	loops              []loopSpec
	vreverses          []vreverseSpec
	backrefs           []backrefSpec
	conds              []condSpec
	scsSpecs           []scsSpec
	callouts           []calloutSpec
	marks              [][]byte
	groupEntryPC       []uint32
	groupExitPC        []uint32
	curAltSlot         uint16
	altIDCount         uint32
	openCaps           []uint16
	emitAssertDepth    int
	loopCount          uint32
	scriptRunCount     uint32
	autoPossessedCount int
	hasCRorLF          bool
	p2                 parserPass2
}

type studyDepthScratch struct {
	bestEx [maxPushdownLiteralLen]byte
	bestFo [maxPushdownLiteralLen]byte
	curEx  [maxPushdownLiteralLen]byte
	curFo  [maxPushdownLiteralLen]byte
}

type studyScratch struct {
	pureBuf         [maxPushdownLiteralLen]byte
	prefixBuf       [maxPushdownLiteralLen]byte
	substrBuf       [maxPushdownLiteralLen]byte
	pushPrefixBuf   [maxPushdownLiteralLen]byte
	pushSubstrBuf   [maxPushdownLiteralLen]byte
	foldedPrefixBuf [maxPushdownLiteralLen]byte
	foldedSubstrBuf [maxPushdownLiteralLen]byte
	curRunBuf       [maxPushdownLiteralLen]byte
	arenaStage      [7 * maxPushdownLiteralLen]byte
	depth           [maxPushdownDepth + 1]studyDepthScratch
}

// compileScratch holds strictly transient compilation buffers pooled across
// calls. No compiled *Pattern ever retains a reference to these slices; all
// pointer-bearing slots are scrubbed and oversized capacities dropped on release.
type compileScratch struct {
	patBuf          []byte
	astInline       [64]astNode
	astInlineUsed   int
	astChunks       [][]astNode
	astChunkIdx     int
	astChunkPos     int
	childInline     [128]*astNode
	childInlineUsed int
	childChunks     [][]*astNode
	childChunkIdx   int
	childChunkPos   int
	apInline        [32]autoPossessFrame
	apInlineHigh    int
	apUsingInline   bool
	apSlab          []autoPossessFrame
	groupDefs       []groupDefInfo
	progBuf         []inst
	literalBuf      []byte
	dfaCodeBuf      []dfaInst
	classBuf        [][32]byte
	xrangeBuf       []xclassRange
	xpropBuf        []xclassProp
	repeatBuf       []repeatSpec
	loopBuf         []loopSpec
	eclassTokBuf    []eclassToken
	eclassTokHigh   int
	flattenBuf      []*astNode
	flattenHigh     int
	groupStackBuf   []groupStackFrame
	openCapsBuf     []uint16
	namedEntBuf     []namedGroupEntry
	lbBoundsBuf     []uint32
	study           studyScratch
}

type compilerState struct {
	compileRunState
	compileScratch
}

var compilerStatePool = sync.Pool{
	New: func() any {
		return new(compilerState)
	},
}

func retainPointerFreeBuf[T any](used, pooled []T, maxCap int) []T {
	if cap(used) <= maxCap && cap(used) >= cap(pooled) {
		return used[:0]
	}
	if cap(pooled) <= maxCap {
		return pooled[:0]
	}
	return nil
}

func acquireCompilerState(
	ctx context.Context,
	policy CompilePolicy,
	maxParens uint32,
	parensLimited bool,
	effOpts compileOption,
	effExtraOpts extraCompileOption,
	effNewline NewlineMode,
	effBSR BSRMode,
	tables *Tables,
	maxVarLB uint32,
) *compilerState {
	c := compilerStatePool.Get().(*compilerState)
	cctx := cancellableContext(ctx)
	c.compileRunState = compileRunState{
		ctx:              cctx,
		policy:           policy,
		unlimitedWork:    cctx == nil && policy.unlimitedWork,
		maxParensNest:    maxParens,
		parensLimited:    parensLimited,
		effOpts:          effOpts,
		effExtraOpts:     effExtraOpts,
		effNewline:       effNewline,
		effBSR:           effBSR,
		tables:           tables,
		maxVarLookbehind: maxVarLB,
		smallRefOffsets:  [10]int{-1, -1, -1, -1, -1, -1, -1, -1, -1, -1},
		prog:             c.progBuf[:0],
		literals:         c.literalBuf[:0],
		classes:          c.classBuf[:0],
		repeats:          c.repeatBuf[:0],
		loops:            c.loopBuf[:0],
		openCaps:         c.openCapsBuf[:0],
		namedEntries:     c.namedEntBuf[:0],
	}
	c.apSlab = c.apInline[:0]
	c.apInlineHigh = 0
	c.apUsingInline = true
	return c
}

func (c *compilerState) scrubForPool() {
	if cap(c.patBuf) > maxPooledCompilePatBytes {
		c.patBuf = nil
	} else {
		if len(c.pat) > 0 && len(c.pat) <= cap(c.patBuf) {
			clear(c.patBuf[:len(c.pat)])
		}
		c.patBuf = c.patBuf[:0]
	}

	clear(c.astInline[:c.astInlineUsed])
	c.astInlineUsed = 0
	if cap(c.astChunks) > maxPooledCompileASTChunks {
		c.astChunks = nil
	} else {
		for idx := 0; idx <= c.astChunkIdx && idx < len(c.astChunks); idx++ {
			chunk := c.astChunks[idx]
			used := len(chunk)
			if idx == c.astChunkIdx {
				used = c.astChunkPos
			}
			clear(chunk[:used])
		}
	}
	c.astChunkIdx = 0
	c.astChunkPos = 0

	clear(c.childInline[:c.childInlineUsed])
	c.childInlineUsed = 0
	if cap(c.childChunks) > maxPooledCompileChildChunk {
		c.childChunks = nil
	} else {
		for idx := 0; idx <= c.childChunkIdx && idx < len(c.childChunks); idx++ {
			chunk := c.childChunks[idx]
			used := len(chunk)
			if idx == c.childChunkIdx {
				used = c.childChunkPos
			}
			clear(chunk[:used])
		}
	}
	c.childChunkIdx = 0
	c.childChunkPos = 0

	if c.apInlineHigh > 0 {
		clear(c.apInline[:c.apInlineHigh])
		c.apInlineHigh = 0
	}
	c.apUsingInline = false
	c.apSlab = nil

	if cap(c.groupDefs) > maxPooledCompileGroupDefs {
		c.groupDefs = nil
	} else {
		clear(c.groupDefs)
		c.groupDefs = c.groupDefs[:0]
	}

	c.progBuf = retainPointerFreeBuf(c.prog, c.progBuf, maxPooledCompileProgInsts)
	if cap(c.literals) <= maxPooledCompileLiterals && cap(c.literals) >= cap(c.literalBuf) {
		clear(c.literals)
		c.literalBuf = c.literals[:0]
	} else if cap(c.literalBuf) <= maxPooledCompileLiterals {
		clear(c.literalBuf[:cap(c.literalBuf)])
		c.literalBuf = c.literalBuf[:0]
	} else {
		c.literalBuf = nil
	}
	if cap(c.dfaCodeBuf) > maxPooledCompileDFAInsts {
		c.dfaCodeBuf = nil
	} else {
		c.dfaCodeBuf = c.dfaCodeBuf[:0]
	}
	c.classBuf = retainPointerFreeBuf(c.classes, c.classBuf, maxPooledCompileClasses)
	if cap(c.xrangeBuf) > maxPooledCompileXRanges {
		c.xrangeBuf = nil
	} else {
		c.xrangeBuf = c.xrangeBuf[:0]
	}
	if cap(c.xpropBuf) > maxPooledCompileXProps {
		c.xpropBuf = nil
	} else {
		c.xpropBuf = c.xpropBuf[:0]
	}
	c.repeatBuf = retainPointerFreeBuf(c.repeats, c.repeatBuf, maxPooledCompileRepeats)
	c.loopBuf = retainPointerFreeBuf(c.loops, c.loopBuf, maxPooledCompileLoops)
	if cap(c.groupStackBuf) > maxPooledCompileGroupStack {
		c.groupStackBuf = nil
	} else {
		c.groupStackBuf = c.groupStackBuf[:0]
	}
	c.openCapsBuf = retainPointerFreeBuf(c.openCaps, c.openCapsBuf, maxPooledCompileOpenCaps)
	if cap(c.lbBoundsBuf) > maxPooledCompileLBBounds {
		c.lbBoundsBuf = nil
	} else {
		c.lbBoundsBuf = c.lbBoundsBuf[:0]
	}

	if cap(c.eclassTokBuf) > maxPooledCompileTokens {
		c.eclassTokBuf = nil
	} else {
		if hi := min(c.eclassTokHigh, cap(c.eclassTokBuf)); hi > 0 {
			clear(c.eclassTokBuf[:hi])
		}
		c.eclassTokBuf = c.eclassTokBuf[:0]
	}
	c.eclassTokHigh = 0

	if cap(c.flattenBuf) > maxPooledCompileFlatten {
		c.flattenBuf = nil
	} else {
		if hi := min(c.flattenHigh, cap(c.flattenBuf)); hi > 0 {
			clear(c.flattenBuf[:hi])
		}
		c.flattenBuf = c.flattenBuf[:0]
	}
	c.flattenHigh = 0

	if cap(c.namedEntries) <= maxPooledCompileNamedEnts && cap(c.namedEntries) >= cap(c.namedEntBuf) {
		clear(c.namedEntries)
		c.namedEntBuf = c.namedEntries[:0]
	} else if cap(c.namedEntBuf) <= maxPooledCompileNamedEnts {
		clear(c.namedEntBuf[:cap(c.namedEntBuf)])
		c.namedEntBuf = c.namedEntBuf[:0]
	} else {
		c.namedEntBuf = nil
	}

	c.compileRunState = compileRunState{}
}

func releaseCompilerState(c *compilerState) {
	c.scrubForPool()
	compilerStatePool.Put(c)
}

func (c *compilerState) recordGroupDef(grpNum uint32, nd *astNode, openPos, closePos int) {
	idx := int(grpNum)
	if idx >= len(c.groupDefs) {
		need := idx + 1
		if need > cap(c.groupDefs) {
			grown := make([]groupDefInfo, need, max(need, cap(c.groupDefs)*2))
			copy(grown, c.groupDefs)
			c.groupDefs = grown
		} else {
			c.groupDefs = c.groupDefs[:need]
		}
	}
	d := &c.groupDefs[idx]
	if d.count == 0 {
		d.node = nd
		d.span = [2]int{openPos, closePos}
	}
	d.count++
}

func (c *compilerState) lookupGroupDef(grpNum uint32) groupDefInfo {
	if int(grpNum) >= len(c.groupDefs) {
		return groupDefInfo{}
	}
	return c.groupDefs[grpNum]
}

const (
	astNodeBytes            uint64 = 30*wordBytes + 56
	bytesPerRepeatCopies    uint64 = 6 * wordBytes
	noGroupPC               uint32 = ^uint32(0)
	bytesPerGroupStackFrame uint64 = 24
	bytesPerNamedEntry      uint64 = 2*wordBytes + 8
	bytesPerSCSItem         uint64 = 3*wordBytes + 8
	bytesPerEClassToken     uint64 = 3*wordBytes + 16
	dfaInstBytes            uint64 = 24
	bytesPerInst            uint64 = 8
	bytesPerRepeatSpec      uint64 = 16
	bytesPerLoopSpec        uint64 = 28
	bytesPerVReverseSpec    uint64 = 8
	bytesPerBackrefSpec     uint64 = 4 * wordBytes
	bytesPerCalloutSpec     uint64 = 6*wordBytes + 8
	bytesPerCondSpec        uint64 = 3*wordBytes + 8
	bytesPerSCSSpec         uint64 = 4 * wordBytes
	bytesPerXClassSpec      uint64 = 13*wordBytes + 32
	bytesPerXClassRange     uint64 = 8
	bytesPerXClassProp      uint64 = 6
	bytesPerEClassOp        uint64 = 4

	maxCompiledBlockBytes  uint64 = 1 << 30
	maxVMProgramInsts      int    = int(maxCompiledBlockBytes / bytesPerInst)
	maxDFAProgramInsts     uint64 = maxCompiledBlockBytes / dfaInstBytes
	maxCompilerParensDepth uint32 = 32768
)

func (c *compilerState) chargeWork(steps uint64) error {
	if c.unlimitedWork {
		return nil
	}
	return c.chargeWorkSlow(steps)
}

//go:noinline
func (c *compilerState) chargeWorkSlow(steps uint64) error {
	if c.ctx != nil && (c.workUsed&63) == 0 {
		if err := c.ctx.Err(); err != nil {
			return err
		}
	}
	c.workUsed = addUint64Sat(c.workUsed, steps)
	if !c.policy.unlimitedWork && c.workUsed > c.policy.maxWork {
		return &LimitError{
			Phase:   PhaseCompile,
			Kind:    LimitWork,
			Limit:   c.policy.maxWork,
			Message: "compilation work budget exceeded",
		}
	}
	return nil
}

func (c *compilerState) chargeMemory(bytes uint64) error {
	if c.policy.unlimitedMemory {
		return nil
	}
	return c.chargeMemorySlow(bytes)
}

//go:noinline
func (c *compilerState) chargeMemorySlow(bytes uint64) error {
	c.memUsed = addUint64Sat(c.memUsed, bytes)
	if c.memUsed > c.policy.maxMemoryBytes {
		return &LimitError{
			Phase:   PhaseCompile,
			Kind:    LimitMemory,
			Limit:   c.policy.maxMemoryBytes,
			Message: "compilation memory budget exceeded",
		}
	}
	return nil
}

func (c *compilerState) chargeASTNodes(count uint64) error {
	if c.policy.unlimitedMemory {
		return nil
	}
	return c.chargeMemorySlow(mulUint64Sat(count, astNodeBytes))
}

// allocASTNode returns a pre-zeroed *astNode from the transient compiler arena.
func (c *compilerState) allocASTNode() *astNode {
	if c.astInlineUsed < len(c.astInline) {
		ptr := &c.astInline[c.astInlineUsed]
		c.astInlineUsed++
		return ptr
	}
	return c.allocASTNodeSlow()
}

//go:noinline
func (c *compilerState) allocASTNodeSlow() *astNode {
	if c.astChunkIdx >= len(c.astChunks) {
		c.astChunks = append(c.astChunks, make([]astNode, compilerASTChunkSize))
	}
	chunk := c.astChunks[c.astChunkIdx]
	ptr := &chunk[c.astChunkPos]
	c.astChunkPos++
	if c.astChunkPos == len(chunk) {
		c.astChunkIdx++
		c.astChunkPos = 0
	}
	return ptr
}

func (c *compilerState) recordByteSummary(n *astNode) {
	n.hasLit = true
	if (n.flags & flagCaseless) != 0 {
		c.hasASCIIFoldBenefit = true
	}
	if n.ch >= 0x80 {
		c.hasNonASCIILit = true
	} else if uint8(n.ch-'A') < 26 {
		c.hasASCIIUpperLit = true
	} else if uint8(n.ch-'a') < 26 {
		c.hasASCIILowerLit = true
	}
}

func (c *compilerState) recordCharSummary(n *astNode) {
	n.hasLit = true
	if (n.flags & flagCaseless) != 0 {
		c.hasASCIIFoldBenefit = true
	}
	if n.chRune >= 0x80 || n.chRune < 0 {
		c.hasNonASCIILit = true
	} else if uint32(n.chRune-'A') < 26 {
		c.hasASCIIUpperLit = true
	} else if uint32(n.chRune-'a') < 26 {
		c.hasASCIILowerLit = true
	}
}

func (c *compilerState) recordASTNode(n *astNode) {
	switch n.kind {
	case astEmpty:
		n.endCompat = true
	case astByte:
		c.recordByteSummary(n)
	case astChar:
		c.recordCharSummary(n)
	case astAnyByte:
		if (c.effOpts & optUTF) != 0 {
			c.hasExcludedAnchoredDFA = true
		}
	case astDot:
		if (n.flags&flagDotAll) == 0 && c.effNewline == NewlineCRLF {
			c.hasExcludedAnchoredDFA = true
		}
	case astUCPProp:
		if n.prop == ucp.PTClist {
			c.hasASCIIFoldBenefit = true
			if (n.flags & flagNegated) == 0 {
				n.hasLit = true
			}
		}
	case astClass:
		if (n.flags&flagNegated) == 0 && int(n.classIdx) < len(c.classes) {
			bm := &c.classes[n.classIdx]
			cnt := 0
			var b0, b1 int
			for byteIdx, x := range bm {
				for x != 0 {
					lsb := x & -x
					bit := bits.TrailingZeros8(lsb)
					if cnt == 0 {
						b0 = byteIdx*8 + bit
					} else if cnt == 1 {
						b1 = byteIdx*8 + bit
					}
					cnt++
					if cnt > 2 {
						break
					}
					x &^= lsb
				}
				if cnt > 2 {
					break
				}
			}
			if cnt == 1 {
				n.hasLit = true
				if b0 >= 0x80 {
					c.hasNonASCIILit = true
				} else if uint8(byte(b0)-'A') < 26 {
					c.hasASCIIUpperLit = true
				} else if uint8(byte(b0)-'a') < 26 {
					c.hasASCIILowerLit = true
				}
			} else if cnt == 2 && b0 < 0x80 && b1 < 0x80 && asciiFoldByte(byte(b0)) == asciiFoldByte(byte(b1)) {
				n.hasLit = true
				c.hasASCIIFoldBenefit = true
			}
		}
	case astXClass, astProp:
	case astAnchor:
		switch n.anchor {
		case anchorEOS:
			n.endCompat = true
		case anchorSOL:
			c.hasZeroWidthLBAnchor = true
		case anchorStartG:
		case anchorBOL:
			if (n.flags & flagMultiline) != 0 {
				c.hasExcludedAnchoredDFA = true
			}
		case anchorEOL:
			if (n.flags & flagMultiline) != 0 {
				c.hasExcludedAnchoredDFA = true
			} else if (n.flags & flagDollarEndOnly) != 0 {
				n.endCompat = true
			} else {
				n.endCompat = true
				n.hasEndNL = true
			}
		case anchorEODN:
			n.endCompat = true
			n.hasEndNL = true
		case anchorWordBound, anchorNotWordBound, anchorUCPWordBound, anchorNotUCPWordBound:
			c.hasZeroWidthLBAnchor = true
			c.hasExcludedAnchoredDFA = true
		default:
			c.hasExcludedAnchoredDFA = true
		}
	case astConcat:
		tailAtEnd := true
		allEndCompat := true
		anyEndNL := false
		anyLit := false
		for i := len(n.children) - 1; i >= 0; i-- {
			ch := n.children[i]
			if ch == nil {
				continue
			}
			if ch.hasLit {
				anyLit = true
			}
			if ch.hasEndNL {
				if !tailAtEnd {
					c.hasExcludedAnchoredDFA = true
				} else {
					anyEndNL = true
				}
			}
			if !ch.endCompat {
				allEndCompat = false
				tailAtEnd = false
			}
		}
		n.endCompat = allEndCompat
		n.hasEndNL = anyEndNL
		n.hasLit = anyLit
	case astGroup:
		allEndCompat := true
		anyEndNL := false
		anyLit := false
		for _, ch := range n.children {
			if ch == nil {
				continue
			}
			if ch.hasLit {
				anyLit = true
			}
			if ch.hasEndNL {
				anyEndNL = true
			}
			if !ch.endCompat {
				allEndCompat = false
			}
		}
		n.endCompat = allEndCompat
		n.hasEndNL = anyEndNL
		n.hasLit = anyLit
	case astAlt:
		c.hasAlt = true
		for _, ch := range n.children {
			if ch == nil {
				continue
			}
			if ch.hasEndNL {
				n.hasEndNL = true
			}
			if ch.hasLit {
				n.hasLit = true
			}
		}
	case astAtomic, astScriptRun:
		if n.kind == astScriptRun {
			c.hasScriptRun = true
		}
		c.hasExcludedAnchoredDFA = true
		for _, ch := range n.children {
			if ch != nil && ch.hasLit {
				n.hasLit = true
				break
			}
		}
	case astRepeat:
		if n.poss {
			c.hasExcludedAnchoredDFA = true
		}
		for _, ch := range n.children {
			if ch == nil {
				continue
			}
			if ch.hasEndNL {
				c.hasExcludedAnchoredDFA = true
			}
			if n.max > 0 && ch.hasLit {
				n.hasLit = true
			}
		}
		n.endCompat = n.max == 0
	case astLookaround:
		c.hasExcludedAnchoredDFA = true
		switch n.assertKind {
		case assertPositiveLookbehind, assertNegativeLookbehind, assertNonAtomicLookbehind:
			c.hasLookbehind = true
		case assertScanSubstring:
			c.hasScanSubstr = true
		}
	case astBackref:
		c.hasBackrefNode = true
		c.hasExcludedAnchoredDFA = true
	case astSubroutine:
		c.hasSubroutine = true
		c.hasExcludedAnchoredDFA = true
	case astDefine:
		c.hasCondOrDefine = true
		c.hasExcludedAnchoredDFA = true
	case astCond:
		c.hasCondOrDefine = true
		c.hasExcludedAnchoredDFA = true
		for _, ch := range n.children {
			if ch != nil && ch.hasLit {
				n.hasLit = true
				break
			}
		}
	case astBackslashK:
		c.hasBsK = true
		c.hasExcludedAnchoredDFA = true
	case astVerb:
		if n.verb == verbCommit || n.verb == verbSkip {
			c.hasCommitOrSkip = true
		}
		c.hasExcludedAnchoredDFA = true
	default:
		c.hasExcludedAnchoredDFA = true
	}
}

func (c *compilerState) newASTNode(n astNode) *astNode {
	ptr := c.allocASTNode()
	*ptr = n
	if n.kind == astByte {
		c.recordByteSummary(ptr)
		return ptr
	}
	if n.kind == astChar {
		c.recordCharSummary(ptr)
		return ptr
	}
	c.recordASTNode(ptr)
	return ptr
}

func (c *compilerState) allocLBBounds(n int) (branchMin, branchMax []uint32) {
	need := n * 2
	start := len(c.lbBoundsBuf)
	if start+need <= cap(c.lbBoundsBuf) {
		c.lbBoundsBuf = c.lbBoundsBuf[:start+need]
		s := c.lbBoundsBuf[start : start+need : start+need]
		return s[:n:n], s[n:need:need]
	}
	if need <= maxPooledCompileLBBounds {
		newCap := max(need, max(16, cap(c.lbBoundsBuf)*2))
		if newCap > maxPooledCompileLBBounds {
			newCap = maxPooledCompileLBBounds
		}
		buf := make([]uint32, need, newCap)
		c.lbBoundsBuf = buf
		return buf[:n:n], buf[n:need:need]
	}
	buf := make([]uint32, need)
	return buf[:n:n], buf[n:need:need]
}

func (c *compilerState) allocChildSlice(n int) []*astNode {
	if n == 0 {
		return nil
	}
	if c.childInlineUsed+n <= len(c.childInline) {
		start := c.childInlineUsed
		c.childInlineUsed = start + n
		return c.childInline[start : start+n : start+n]
	}
	if n > compilerChildChunkSize {
		return make([]*astNode, n)
	}
	if c.childChunkIdx < len(c.childChunks) && c.childChunkPos+n > len(c.childChunks[c.childChunkIdx]) {
		c.childChunkIdx++
		c.childChunkPos = 0
	}
	if c.childChunkIdx >= len(c.childChunks) {
		c.childChunks = append(c.childChunks, make([]*astNode, compilerChildChunkSize))
	}
	chunk := c.childChunks[c.childChunkIdx]
	start := c.childChunkPos
	c.childChunkPos = start + n
	if c.childChunkPos == len(chunk) {
		c.childChunkIdx++
		c.childChunkPos = 0
	}
	return chunk[start : start+n : start+n]
}

func (c *compilerState) newChildSlice1(ch *astNode) []*astNode {
	s := c.allocChildSlice(1)
	s[0] = ch
	return s
}

func (c *compilerState) newChildSlice3(c0, c1, c2 *astNode) []*astNode {
	s := c.allocChildSlice(3)
	s[0] = c0
	s[1] = c1
	s[2] = c2
	return s
}

func (c *compilerState) copyChildSlice(items []*astNode) []*astNode {
	s := c.allocChildSlice(len(items))
	copy(s, items)
	return s
}

func (c *compilerState) newAPFrame(f autoPossessFrame) *autoPossessFrame {
	if len(c.apSlab) == cap(c.apSlab) {
		c.apSlab = make([]autoPossessFrame, 0, 64)
		c.apUsingInline = false
	}
	i := len(c.apSlab)
	c.apSlab = c.apSlab[:i+1]
	if c.apUsingInline && i+1 > c.apInlineHigh {
		c.apInlineHigh = i + 1
	}
	ptr := &c.apSlab[i]
	*ptr = f
	return ptr
}

func (c *compilerState) restoreAPSlab(savedAP []autoPossessFrame) {
	if cap(c.apSlab) > 0 && cap(savedAP) > 0 && &c.apSlab[:1][0] == &savedAP[:1][0] {
		c.apSlab = savedAP
	} else {
		c.apSlab = c.apSlab[:0]
	}
}

func (c *compilerState) validatePatternUTF8() error {
	const chunkBytes = 4096
	pat := c.pat
	for i := 0; i < len(pat); {
		if err := c.chargeWork(1); err != nil {
			return err
		}
		limit := i + chunkBytes
		if limit >= len(pat) {
			limit = len(pat)
		} else {
			limit = clampUTF8ChunkEnd(pat, limit)
		}
		if badOff, ok := validateUTF8FastFrom(pat, i, limit); !ok {
			return &CompileError{
				Code:    CompileErrBadUTF8Pattern,
				Offset:  badOff,
				Message: "invalid UTF-8 string in pattern",
			}
		}
		i = limit
	}
	return nil
}

const (
	allowedLiteralOptions = optAnchored | optNoUTFCheck | optEndAnchored |
		optCaseless | optFirstLine | optNoStartOptimize | optUTF |
		optUseOffsetLimit | optLiteral | optMatchInvalidUTF | optAutoCallout
	allowedLiteralExtraOptions = extraMatchWord | extraMatchLine |
		extraCaselessRestrict | extraTurkishCasing
)

func compileInternal(ctx context.Context, policy CompilePolicy, patStr string, patBytes []byte, isBytes bool, cfg *CompileConfig) (*Pattern, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if !policy.IsInitialized() {
		return nil, &ConfigError{
			Kind:    ConfigErrorInvalidPolicy,
			Message: "CompilePolicy is uninitialized; use DefaultCompilePolicy, UnlimitedCompilePolicy, or NewCompilePolicy",
		}
	}
	if !policy.unlimitedWork && policy.maxWork == 0 {
		return nil, &LimitError{
			Phase:   PhaseCompile,
			Kind:    LimitWork,
			Limit:   0,
			Message: "compilation work limit is 0",
		}
	}
	if !policy.unlimitedMemory && policy.maxMemoryBytes == 0 {
		return nil, &LimitError{
			Phase:   PhaseCompile,
			Kind:    LimitMemory,
			Limit:   0,
			Message: "compilation memory limit is 0",
		}
	}

	patLen := len(patStr)
	if isBytes {
		patLen = len(patBytes)
	}
	var opts compileOption
	var extraOpts extraCompileOption
	effNewline := NewlineLF
	effBSR := BSRUnicode
	maxParens := policy.maxParensNest
	parensLimited := !policy.unlimitedParensNest
	var tables *Tables
	maxVarLB := uint32(255)
	var neverUTF, neverUCP bool

	if *cfg == (CompileConfig{}) {
		tables = DefaultTables()
	} else {
		// Validate options and config.
		if cfg.Newline > NewlineNUL {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidOption,
				Message: fmt.Sprintf("invalid NewlineMode: %d", cfg.Newline),
			}
		}
		if cfg.BSR > BSRAnyCRLF {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidOption,
				Message: fmt.Sprintf("invalid BSRMode: %d", cfg.BSR),
			}
		}
		opts, extraOpts = cfg.toInternalMasks()
		if (opts & optMatchInvalidUTF) != 0 {
			opts |= optUTF
		}
		if (opts&optUTF) != 0 && (opts&optNeverUTF) != 0 {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidOption,
				Message: "UTF and NeverUTF cannot be combined",
			}
		}
		if (opts&optUCP) != 0 && (opts&optNeverUCP) != 0 {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidOption,
				Message: "UCP and NeverUCP cannot be combined",
			}
		}
		if (opts & optLiteral) != 0 {
			if (opts&^allowedLiteralOptions) != 0 || (extraOpts&^allowedLiteralExtraOptions) != 0 {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidOption,
					Message: "incompatible compile options combined with Literal",
				}
			}
		}
		if maxPatLen, ok := cfg.MaxPatternLength.Get(); ok {
			if maxPatLen < 0 {
				return nil, &ConfigError{
					Kind:    ConfigErrorInvalidOption,
					Message: fmt.Sprintf("MaxPatternLength %d must be non-negative", maxPatLen),
				}
			}
			if patLen > maxPatLen {
				return nil, &CompileError{
					Code:    CompileErrPatternStringTooLong,
					Offset:  0,
					Message: "pattern string is longer than the limit set by the application",
				}
			}
		}
		if cfg.Newline != NewlineDefault {
			effNewline = cfg.Newline
		}
		if cfg.BSR != BSRDefault {
			effBSR = cfg.BSR
		}
		if cfgParens, ok := cfg.ParensNestLimit.Get(); ok {
			if !parensLimited || cfgParens < maxParens {
				maxParens = cfgParens
			}
			parensLimited = true
		}
		tables = cfg.Tables
		if tables == nil {
			tables = DefaultTables()
		} else if !tables.initialized {
			return nil, &ConfigError{
				Kind:    ConfigErrorInvalidTables,
				Message: "Tables is uninitialized; use DefaultTables or NewTables",
			}
		}
		maxVarLB = cfg.MaxVarLookbehind.ValueOr(255)
		neverUTF = cfg.NeverUTF
		neverUCP = cfg.NeverUCP
	}

	c := acquireCompilerState(
		ctx,
		policy,
		maxParens,
		parensLimited,
		opts,
		extraOpts,
		effNewline,
		effBSR,
		tables,
		maxVarLB,
	)
	patOut, err := c.compileBody(patStr, patBytes, isBytes, patLen, neverUTF, neverUCP)
	releaseCompilerState(c)
	return patOut, err
}

func (c *compilerState) compileBody(patStr string, patBytes []byte, isBytes bool, patLen int, neverUTF, neverUCP bool) (*Pattern, error) {
	if err := c.chargeWork(1); err != nil {
		return nil, err
	}
	if err := c.chargeMemory(addUint64Sat(uint64(patLen), 256)); err != nil {
		return nil, err
	}
	// Copy pattern bytes after charging budget so caller mutations during or after compilation cannot affect state.
	if patLen > cap(c.patBuf) {
		c.patBuf = make([]byte, patLen)
	}
	pat := c.patBuf[:patLen]
	if isBytes {
		copy(pat, patBytes)
	} else {
		copy(pat, patStr)
	}
	c.pat = pat

	// Step 1: Parse pattern-start (*...) header directives (unless Literal).
	bodyStart := 0
	if (c.effOpts & optLiteral) == 0 {
		var err error
		bodyStart, err = c.parseHeaderDirectives()
		if err != nil {
			return nil, err
		}
	}

	// Step 2: Check post-header UTF/UCP lockouts, pattern UTF-8 encoding, and
	// TurkishCasing compatibility in pcre2_compile()'s post-header validation order.
	if (c.effOpts & optUTF) != 0 {
		if neverUTF {
			return nil, &CompileError{
				Code:    CompileErrUTFOptionNotAllowed,
				Offset:  bodyStart,
				Message: "(*UTF) is not allowed when NeverUTF is set",
			}
		}
		if (c.effOpts & optNoUTFCheck) == 0 {
			if err := c.validatePatternUTF8(); err != nil {
				return nil, err
			}
		}
	}
	if (c.effOpts&optUCP) != 0 && neverUCP {
		return nil, &CompileError{
			Code:    CompileErrUCPOptionNotAllowed,
			Offset:  bodyStart,
			Message: "(*UCP) is not allowed when NeverUCP is set",
		}
	}
	if (c.effExtraOpts & extraTurkishCasing) != 0 {
		if (c.effOpts & (optUTF | optUCP)) == 0 {
			return nil, &CompileError{
				Code:    CompileErrTurkishCasingRequiresUTFOrUCP,
				Offset:  bodyStart,
				Message: "TurkishCasing requires UTF or UCP",
			}
		}
		if (c.effOpts & optUTF) == 0 {
			return nil, &CompileError{
				Code:    CompileErrTurkishCasingNotSupportedIn8BitNonUTF,
				Offset:  bodyStart,
				Message: "TurkishCasing requires UTF in 8-bit mode",
			}
		}
		if (c.effExtraOpts & extraCaselessRestrict) != 0 {
			return nil, &CompileError{
				Code:    CompileErrTurkishCasingAndCaselessRestrictConflict,
				Offset:  bodyStart,
				Message: "TurkishCasing and CaselessRestrict are not compatible",
			}
		}
	}

	// Step 3: Build AST (literal mode bypasses regex syntax parsing).
	var root *astNode
	if (c.effOpts & optLiteral) != 0 {
		var err error
		root, err = c.buildLiteralAST(bodyStart)
		if err != nil {
			return nil, err
		}
	} else {
		// Step 4: Pass 1 — Full-pattern structural & group-catalog scan.
		if err := c.pass1Scan(bodyStart); err != nil {
			return nil, err
		}

		// Step 5: Pass 2 — Parse AST with complete group catalog and semantic validation.
		var err error
		root, err = c.pass2Parse(bodyStart)
		if err != nil {
			return nil, err
		}
	}

	// Wrap with extraMatchLine / extraMatchWord if requested (extraMatchLine
	// takes precedence over extraMatchWord and groups the pattern body).
	if (c.effExtraOpts & extraMatchLine) != 0 {
		var anchorFlags uint8
		if (c.effOpts & optMultiline) != 0 {
			anchorFlags |= flagMultiline
		}
		if (c.effOpts & optDollarEndOnly) != 0 {
			anchorFlags |= flagDollarEndOnly
		}
		if (c.effOpts & optAltCircumflex) != 0 {
			anchorFlags |= flagAltCircumflex
		}
		var err error
		root, err = c.wrapRootAnchors(
			root,
			astNode{kind: astAnchor, anchor: anchorBOL, flags: anchorFlags},
			astNode{kind: astAnchor, anchor: anchorEOL, flags: anchorFlags},
		)
		if err != nil {
			return nil, err
		}
	} else if (c.effExtraOpts & extraMatchWord) != 0 {
		if c.maxLookbehind == 0 {
			c.maxLookbehind = 1
		}
		wbAnchor := anchorWordBound
		if (c.effOpts&optUCP) != 0 && (c.effExtraOpts&extraASCIIBSW) == 0 {
			wbAnchor = anchorUCPWordBound
		}
		var err error
		root, err = c.wrapRootAnchors(
			root,
			astNode{kind: astAnchor, anchor: wbAnchor},
			astNode{kind: astAnchor, anchor: wbAnchor},
		)
		if err != nil {
			return nil, err
		}
	}

	if (c.effOpts & optLiteral) == 0 {
		if c.hasLookbehind {
			if err := c.validateLookbehinds(root); err != nil {
				return nil, err
			}
		} else if c.hasZeroWidthLBAnchor && c.maxLookbehind == 0 {
			c.maxLookbehind = 1
		}
		if c.hasBsK || c.hasBackrefNode || c.hasSubroutine || c.hasCondOrDefine || c.hasScanSubstr {
			if err := c.validateBackrefs(root, false); err != nil {
				return nil, err
			}
		}
		if c.hasCondOrDefine {
			if err := c.validateCondBranches(root); err != nil {
				return nil, err
			}
		}
	}

	// Step 5a: Compile-time auto-possessification on the AST before DFA and VM
	// lowering (REQ-compile-auto-possessification); source-explicit possessives
	// were already recorded in c.hasExcludedAnchoredDFA during AST construction.
	if (c.effOpts & optNoAutoPossess) == 0 {
		if err := c.autoPossessify(root); err != nil {
			return nil, err
		}
	}

	out := new(Pattern)

	// Step 5b: Lower DFA bytecode directly from the possessified AST (REQ-match-dfa).
	if err := c.compileDFA(root, &out.dfa); err != nil {
		return nil, err
	}
	hasExcludedAnchoredDFA := c.hasExcludedAnchoredDFA ||
		c.hasCallout || c.hasSubroutine || c.hasCondOrDefine ||
		c.hasBsK || c.hasMark || c.hasAccept || c.hasPruneOrSkip ||
		c.topBackref > 0 || c.hasLookbehind ||
		(c.effOpts&optMatchInvalidUTF) != 0 ||
		(c.effExtraOpts&(extraMatchWord|extraAllowSurrogateEscapes)) != 0
	dfaFallbackEligible := analyzeDFAFallbackEligibility(&out.dfa, c.effOpts)

	// Step 5c: Compile-time study analysis (REQ-compile-study-analysis).
	minLen := 0
	if !c.hasAccept {
		minLen = max(c.computeMinLength(root), out.dfa.minLen)
	}
	if err := c.analyzeStudy(root, minLen, &out.dfa, &out.study); err != nil {
		return nil, err
	}

	// Step 6: Lower AST to fixed-width 8-byte bytecode.
	if err := c.chargeMemory(uint64(c.captureCount+1) * 8); err != nil {
		return nil, err
	}
	if c.hasSubroutine {
		groupSlots := int(c.captureCount) + 1
		groupPCs := make([]uint32, groupSlots*2)
		c.groupEntryPC = groupPCs[:groupSlots:groupSlots]
		c.groupExitPC = groupPCs[groupSlots:]
		for i := 1; i < groupSlots; i++ {
			c.groupEntryPC[i] = noGroupPC
		}
	}
	if err := c.emitNode(root); err != nil {
		return nil, err
	}
	if err := c.emit(inst{Op: opMatch}); err != nil {
		return nil, err
	}
	if len(c.groupExitPC) > 0 {
		c.groupExitPC[0] = uint32(len(c.prog) - 1)
	}

	if c.ctx != nil {
		if err := c.ctx.Err(); err != nil {
			return nil, err
		}
	}

	if len(c.prog) > 0 {
		out.prog = make([]inst, len(c.prog))
		copy(out.prog, c.prog)
	}
	if len(c.literals) > 0 {
		out.literals = string(c.literals)
	}
	if len(c.classes) > 0 {
		out.classes = make([][32]byte, len(c.classes))
		copy(out.classes, c.classes)
	}
	if len(c.repeats) > 0 {
		out.repeats = make([]repeatSpec, len(c.repeats))
		copy(out.repeats, c.repeats)
	}
	if len(c.loops) > 0 {
		out.loops = make([]loopSpec, len(c.loops))
		copy(out.loops, c.loops)
	}

	numGroups := uint64(c.captureCount) + 1
	baseMem := addUint64Sat(
		64,
		addUint64Sat(
			mulUint64Sat(numGroups, bytesPerSpan+wordBytes),
			addUint64Sat(
				mulUint64Sat(uint64(c.loopCount), 4+wordBytes),
				mulUint64Sat(uint64(c.scriptRunCount), wordBytes),
			),
		),
	)
	_, hasMatchLim := c.patLimits.MatchLimit()
	_, hasDepthLim := c.patLimits.DepthLimit()
	_, hasHeapLim := c.patLimits.HeapLimitKiB()
	out.xclasses = c.xclasses
	out.vreverses = c.vreverses
	out.backrefs = c.backrefs
	out.conds = c.conds
	out.scsSpecs = c.scsSpecs
	out.callouts = c.callouts
	out.marks = c.marks
	out.groupEntryPC = c.groupEntryPC
	out.groupExitPC = c.groupExitPC
	out.loopCount = c.loopCount
	out.scriptRunCount = c.scriptRunCount
	out.captureCount = c.captureCount
	out.baseMem = baseMem
	out.hasPatLimits = hasMatchLim || hasDepthLim || hasHeapLim
	out.needsAttemptReset = c.captureCount > 0 ||
		c.loopCount > 0 ||
		c.scriptRunCount > 0 ||
		c.hasMark ||
		c.hasBsK ||
		c.hasAccept ||
		c.hasPruneOrSkip ||
		c.hasSubroutine ||
		c.hasCallout
	out.groupNames = c.groupNames
	out.nameToGroups = c.nameToGroups
	out.effOpts = c.effOpts
	out.effExtraOpts = c.effExtraOpts
	out.effNewline = c.effNewline
	out.effBSR = c.effBSR
	out.patMatchOpts = c.patMatchOpts
	out.patLimits = c.patLimits
	out.minMatchLen = minLen
	out.maxLookbehind = int(c.maxLookbehind)
	out.autoPossessedCount = c.autoPossessedCount
	out.hasExcludedAnchoredDFA = hasExcludedAnchoredDFA
	out.dfaFallbackEligible = dfaFallbackEligible
	out.hasLeadPossRepeat = canUseLeadPossRepeat(out.prog, out.repeats, &out.study, c)
	out.hasCRorLF = c.hasCRorLF
	out.tables = c.tables
	return out, nil
}

func canUseLeadPossRepeat(prog []inst, repeats []repeatSpec, study *studySummary, c *compilerState) bool {
	if !study.studied || study.isAnchored || study.isStartLine || study.hasLookbehind {
		return false
	}
	if (c.effOpts & (optAnchored | optFirstLine | optMatchInvalidUTF)) != 0 {
		return false
	}
	if (c.effExtraOpts & (extraMatchWord | extraMatchLine)) != 0 {
		return false
	}
	if c.maxLookbehind > 0 || c.scriptRunCount > 0 ||
		c.hasCallout || c.hasMark || c.hasBsK || c.hasAccept ||
		c.hasPruneOrSkip || c.hasThen || c.hasSubroutine {
		return false
	}
	if len(prog) < 2 {
		return false
	}
	inst0 := prog[0]
	if (inst0.Flags&flagPossessive) == 0 || (inst0.Flags&flagLazy) != 0 {
		return false
	}
	utf := (c.effOpts & optUTF) != 0
	switch inst0.Op {
	case opRepeatByte:
		if utf {
			return false
		}
	case opRepeatChar, opRepeatProp, opRepeatUCPProp, opRepeatClass, opRepeatXClass:
	default:
		// Exclude opRepeatDot (2-byte \r\n under NewlineCRLF/Any) and opRepeatExtUni
		// (grapheme cluster boundaries are not memoryless across suffix starts).
		return false
	}
	if int(inst0.Arg) >= len(repeats) {
		return false
	}
	spec := repeats[inst0.Arg]
	return spec.min >= 1 && spec.max == unboundedRepeat
}

func (c *compilerState) parseHeaderDirectives() (int, error) {
	pos := 0
	pat := c.pat
	for pos+2 <= len(pat) && pat[pos] == '(' && pat[pos+1] == '*' {
		if err := c.chargeWork(1); err != nil {
			return 0, err
		}
		rest := pat[pos+2:]
		switch {
		case hasBytesPrefix(rest, "UTF)"):
			c.effOpts |= optUTF
			pos += 2 + len("UTF)")
		case hasBytesPrefix(rest, "UTF8)"):
			c.effOpts |= optUTF
			pos += 2 + len("UTF8)")
		case hasBytesPrefix(rest, "UCP)"):
			c.effOpts |= optUCP
			pos += 2 + len("UCP)")
		case hasBytesPrefix(rest, "CR)"):
			c.effNewline = NewlineCR
			pos += 2 + len("CR)")
		case hasBytesPrefix(rest, "LF)"):
			c.effNewline = NewlineLF
			pos += 2 + len("LF)")
		case hasBytesPrefix(rest, "CRLF)"):
			c.effNewline = NewlineCRLF
			pos += 2 + len("CRLF)")
		case hasBytesPrefix(rest, "ANY)"):
			c.effNewline = NewlineAny
			pos += 2 + len("ANY)")
		case hasBytesPrefix(rest, "ANYCRLF)"):
			c.effNewline = NewlineAnyCRLF
			pos += 2 + len("ANYCRLF)")
		case hasBytesPrefix(rest, "NUL)"):
			c.effNewline = NewlineNUL
			pos += 2 + len("NUL)")
		case hasBytesPrefix(rest, "BSR_ANYCRLF)"):
			c.effBSR = BSRAnyCRLF
			pos += 2 + len("BSR_ANYCRLF)")
		case hasBytesPrefix(rest, "BSR_UNICODE)"):
			c.effBSR = BSRUnicode
			pos += 2 + len("BSR_UNICODE)")
		case hasBytesPrefix(rest, "NO_AUTO_POSSESS)"):
			c.effOpts |= optNoAutoPossess
			pos += 2 + len("NO_AUTO_POSSESS)")
		case hasBytesPrefix(rest, "NO_DOTSTAR_ANCHOR)"):
			c.effOpts |= optNoDotStarAnchor
			pos += 2 + len("NO_DOTSTAR_ANCHOR)")
		case hasBytesPrefix(rest, "NO_START_OPT)"):
			c.effOpts |= optNoStartOptimize
			pos += 2 + len("NO_START_OPT)")
		case hasBytesPrefix(rest, "NO_JIT)"):
			// Valid PCRE2 header directive; no-op in pure-Go VM.
			pos += 2 + len("NO_JIT)")
		case hasBytesPrefix(rest, "NOTEMPTY)"):
			c.patMatchOpts |= matchNotEmpty
			pos += 2 + len("NOTEMPTY)")
		case hasBytesPrefix(rest, "NOTEMPTY_ATSTART)"):
			c.patMatchOpts |= matchNotEmptyAtStart
			pos += 2 + len("NOTEMPTY_ATSTART)")
		case hasBytesPrefix(rest, "CASELESS_RESTRICT)"):
			c.effExtraOpts |= extraCaselessRestrict
			pos += 2 + len("CASELESS_RESTRICT)")
		case hasBytesPrefix(rest, "TURKISH_CASING)"):
			c.effExtraOpts |= extraTurkishCasing
			pos += 2 + len("TURKISH_CASING)")
		case hasBytesPrefix(rest, "LIMIT_MATCH="):
			val, nextPos, err := c.parseHeaderLimit(pos+2+len("LIMIT_MATCH="), "(*LIMIT_MATCH=...) value malformed or too large")
			if err != nil {
				return 0, err
			}
			c.patLimits.matchLimit = SomeUint32(val)
			pos = nextPos
		case hasBytesPrefix(rest, "LIMIT_DEPTH="), hasBytesPrefix(rest, "LIMIT_RECURSION="):
			prefixLen := len("LIMIT_DEPTH=")
			if hasBytesPrefix(rest, "LIMIT_RECURSION=") {
				prefixLen = len("LIMIT_RECURSION=")
			}
			val, nextPos, err := c.parseHeaderLimit(pos+2+prefixLen, "(*LIMIT_DEPTH=...) value malformed or too large")
			if err != nil {
				return 0, err
			}
			c.patLimits.depthLimit = SomeUint32(val)
			pos = nextPos
		case hasBytesPrefix(rest, "LIMIT_HEAP="):
			val, nextPos, err := c.parseHeaderLimit(pos+2+len("LIMIT_HEAP="), "(*LIMIT_HEAP=...) value malformed or too large")
			if err != nil {
				return 0, err
			}
			c.patLimits.heapLimitKiB = SomeUint32(val)
			pos = nextPos
		default:
			return pos, nil
		}
	}
	return pos, nil
}

func hasBytesPrefix(b []byte, prefix string) bool {
	return len(b) >= len(prefix) && string(b[:len(prefix)]) == prefix
}

func (c *compilerState) parseHeaderLimit(start int, errMsg string) (uint32, int, error) {
	pat := c.pat
	pp := start
	nextTick := start + prefilterCancelWindow
	var val uint32
	for pp < len(pat) && pat[pp] >= '0' && pat[pp] <= '9' {
		if pp >= nextTick {
			if err := c.chargeWork(1); err != nil {
				return 0, 0, err
			}
			nextTick = pp + prefilterCancelWindow
		}
		if val > ^uint32(0)/10-1 {
			break
		}
		val = val*10 + uint32(pat[pp]-'0')
		pp++
	}
	if pp >= len(pat) || pp == start || pat[pp] != ')' {
		return 0, 0, &CompileError{
			Code:    CompileErrVerbUnknownOrMalformed,
			Offset:  pp,
			Message: errMsg,
		}
	}
	return val, pp + 1, nil
}

func (c *compilerState) wrapRootAnchors(root *astNode, left, right astNode) (*astNode, error) {
	if err := c.chargeMemory(4*astNodeBytes + 4*wordBytes); err != nil {
		return nil, err
	}
	leftPtr := c.newASTNode(left)
	rightPtr := c.newASTNode(right)
	wrapped := c.newASTNode(astNode{
		kind:     astGroup,
		groupNum: 0,
		children: c.newChildSlice1(root),
	})
	return c.newASTNode(astNode{
		kind:     astConcat,
		children: c.newChildSlice3(leftPtr, wrapped, rightPtr),
	}), nil
}

func (c *compilerState) buildLiteralAST(start int) (*astNode, error) {
	utf := (c.effOpts & optUTF) != 0
	autoCallout := (c.effOpts & optAutoCallout) != 0
	p := &c.p2
	*p = parserPass2{c: c, pos: start}
	var stackNodes [16]*astNode
	nodes := stackNodes[:0]
	pos := start
	for pos < len(c.pat) {
		if err := c.chargeWork(1); err != nil {
			return nil, err
		}
		thisPos := pos
		var r rune
		if utf {
			var sz int
			r, sz = utf8.DecodeRune(c.pat[pos:])
			pos += sz
		} else {
			r = rune(c.pat[pos])
			pos++
		}
		if autoCallout {
			co, err := p.manageCallouts(thisPos)
			if err != nil {
				return nil, err
			}
			if co != nil {
				if err := c.chargeMemory(wordBytes); err != nil {
					return nil, err
				}
				nodes = append(nodes, co)
			}
		}
		if err := c.chargeMemory(astNodeBytes + wordBytes); err != nil {
			return nil, err
		}
		nodes = append(nodes, c.makeCharNode(r, c.effOpts, c.effExtraOpts))
		p.lastCallout255 = false
	}
	if autoCallout {
		co, err := p.manageCallouts(len(c.pat))
		if err != nil {
			return nil, err
		}
		if co != nil {
			if err := c.chargeMemory(wordBytes); err != nil {
				return nil, err
			}
			nodes = append(nodes, co)
		}
	}
	if err := c.chargeASTNodes(1); err != nil {
		return nil, err
	}
	return c.newASTNode(astNode{kind: astConcat, children: c.copyChildSlice(nodes)}), nil
}

type groupStackFrame struct {
	opts          compileOption
	xopts         extraCompileOption
	isBranchReset bool
	isCondAssert  bool
	baseGroup     uint32
	maxGroup      uint32
}

// pass1Scan performs the full-pattern structural and group-catalog scan
// required by REQ-compat-compile-error-precedence.
func (c *compilerState) pass1Scan(start int) error {
	pat := c.pat
	pos := start
	curOpts := c.effOpts
	if (curOpts & optExtendedMore) != 0 {
		curOpts |= optExtended
	}
	curXOpts := c.effExtraOpts
	utf := (c.effOpts & optUTF) != 0
	stack := c.groupStackBuf[:0]
	stackCapReserved := 0
	var nextGroup uint32
	inEscQ := false
	okQuantifier := false
	prevQuantifier := false

	checkParensDepth := func(errOff int) error {
		depth := uint32(len(stack))
		if c.parensLimited && depth > c.maxParensNest {
			return &LimitError{
				Phase:   PhaseCompile,
				Kind:    LimitParensNest,
				Limit:   uint64(c.maxParensNest),
				Message: "parentheses nesting depth exceeded",
			}
		}
		if depth > maxCompilerParensDepth {
			return &CompileError{
				Code:    CompileErrParenthesesNestedTooDeeply,
				Offset:  errOff,
				Message: "parentheses are too deeply nested (stack check)",
			}
		}
		return nil
	}

	pushFrame := func(f groupStackFrame) error {
		if len(stack) == stackCapReserved {
			nextCap := max(8, stackCapReserved*2)
			if err := c.chargeMemory(uint64(nextCap-stackCapReserved) * bytesPerGroupStackFrame); err != nil {
				return err
			}
			stackCapReserved = nextCap
		}
		stack = append(stack, f)
		c.groupStackBuf = stack
		return nil
	}

	for pos < len(pat) {
		if err := checkParensDepth(pos); err != nil {
			return err
		}
		if err := c.chargeWork(1); err != nil {
			return err
		}
		ch := pat[pos]

		if inEscQ {
			if ch == '\\' && pos+1 < len(pat) && pat[pos+1] == 'E' {
				inEscQ = false
				pos += 2
				continue
			}
			if utf && ch >= 0x80 {
				_, sz := utf8.DecodeRune(pat[pos:])
				pos += sz
			} else {
				pos++
			}
			okQuantifier = true
			prevQuantifier = false
			continue
		}

		// Handle comments and whitespace in extended mode before resetting quantifier state.
		if (curOpts & (optExtended | optExtendedMore)) != 0 {
			if n := c.matchExtendedSpace(pos, utf); n > 0 {
				pos += n
				continue
			}
			if ch == '#' {
				nextPos, err := c.skipLineComment(pos+1, utf)
				if err != nil {
					return err
				}
				pos = nextPos
				continue
			}
		}

		// Handle \Q and orphan \E before resetting quantifier state.
		if ch == '\\' && pos+1 < len(pat) {
			if pat[pos+1] == 'Q' {
				inEscQ = true
				pos += 2
				continue
			}
			if pat[pos+1] == 'E' {
				pos += 2
				continue
			}
		}

		// Handle (?#...) comments before resetting quantifier state.
		if ch == '(' && pos+2 < len(pat) && pat[pos+1] == '?' && pat[pos+2] == '#' {
			end, err := c.indexByteBounded(pos+3, ')')
			if err != nil {
				return err
			}
			if end < 0 {
				return &CompileError{
					Code:    CompileErrMissingCommentClosing,
					Offset:  len(pat),
					Message: "missing ) after (?# comment",
				}
			}
			pos += 3 + end + 1
			continue
		}

		prevOkQuantifier := okQuantifier
		wasQuantifier := prevQuantifier
		okQuantifier = false
		prevQuantifier = false

		if wasQuantifier && (ch == '?' || ch == '+') {
			pos++
			continue
		}

		switch ch {
		case '*', '+', '?':
			if !prevOkQuantifier {
				return &CompileError{
					Code:    CompileErrQuantifierInvalid,
					Offset:  pos + 1,
					Message: "nothing to repeat",
				}
			}
			pos++
			prevQuantifier = true

		case '{':
			_, _, afterBrace, validBrace, qErr := c.tryParseBracedQuantifier(pos)
			if qErr != nil {
				return qErr
			}
			if !validBrace {
				pos++
				okQuantifier = true
				continue
			}
			if !prevOkQuantifier {
				return &CompileError{
					Code:    CompileErrQuantifierInvalid,
					Offset:  afterBrace,
					Message: "nothing to repeat",
				}
			}
			pos = afterBrace
			prevQuantifier = true

		case '\\':
			escRes, escErr := c.scanEscapeOutsideClass(pos, nextGroup, curOpts, curXOpts)
			if escErr != nil {
				return escErr
			}
			pos = escRes.nextPos
			okQuantifier = escRes.repeatable

		case '[':
			endPos, err := c.scanClassPass1(pos+1, curOpts, curXOpts)
			if err != nil {
				return err
			}
			pos = endPos
			okQuantifier = true

		case '^', '$':
			pos++

		case '.':
			pos++
			okQuantifier = true

		case '(':
			pos++
			if pos >= len(pat) {
				return &CompileError{
					Code:    CompileErrMissingClosingParenthesis,
					Offset:  pos,
					Message: "missing terminating )",
				}
			}
			if pat[pos] == '?' {
				pos++
				if pos >= len(pat) {
					return &CompileError{
						Code:    CompileErrMissingClosingParenthesis,
						Offset:  pos,
						Message: "missing terminating )",
					}
				}
				if pat[pos] == '|' {
					// (?|...) branch reset group.
					pos++
					c.hasDupNumbers = true
					if err := pushFrame(groupStackFrame{
						opts:          curOpts,
						xopts:         curXOpts,
						isBranchReset: true,
						baseGroup:     nextGroup,
						maxGroup:      nextGroup,
					}); err != nil {
						return err
					}
					continue
				}
				if pat[pos] == '<' && (pos+1 >= len(pat) || (pat[pos+1] != '=' && pat[pos+1] != '!' && pat[pos+1] != '*')) {
					// (?<name>...)
					newPos, err := c.registerNamedGroup(pos, '>', &nextGroup, curOpts)
					if err != nil {
						return err
					}
					pos = newPos
					if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
						return err
					}
					continue
				}
				if pat[pos] == '\'' {
					// (?'name'...)
					newPos, err := c.registerNamedGroup(pos, '\'', &nextGroup, curOpts)
					if err != nil {
						return err
					}
					pos = newPos
					if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
						return err
					}
					continue
				}
				if pat[pos] == 'P' {
					if pos+1 >= len(pat) {
						return &CompileError{
							Code:    CompileErrMissingClosingParenthesis,
							Offset:  len(pat),
							Message: "missing terminating )",
						}
					}
					if pat[pos+1] == '<' {
						newPos, err := c.registerNamedGroup(pos+1, '>', &nextGroup, curOpts)
						if err != nil {
							return err
						}
						pos = newPos
						if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
							return err
						}
						continue
					}
					if pat[pos+1] == '=' {
						_, _, nextPos, nameErr := c.readSubpatternName(pos+1, ')')
						if nameErr != nil {
							return nameErr
						}
						pos = nextPos
						okQuantifier = true
						continue
					}
					if pat[pos+1] == '>' {
						_, nextPos, subErr := c.parseSubroutineParenSpec(pos-2, nextGroup, false)
						if subErr != nil {
							return subErr
						}
						pos = nextPos
						okQuantifier = true
						continue
					}
					return &CompileError{
						Code:    CompileErrMissingGroupNameStart,
						Offset:  escapeFailedForward(pat, pos+1, utf),
						Message: "(?P must be followed by <, =, or >",
					}
				}
				if pat[pos] == '[' {
					_, endPos, err := c.tokenizeCharClass(pos+1, classModePerlExt, curOpts, curXOpts, false)
					if err != nil {
						return err
					}
					pos = endPos
					okQuantifier = true
					continue
				}
				if pat[pos] == 'C' {
					if (curXOpts & extraNeverCallout) != 0 {
						return &CompileError{
							Code:    CompileErrCalloutNotAllowed,
							Offset:  pos + 1,
							Message: "callouts are disabled by NeverCallout",
						}
					}
					endPos, err := c.scanCalloutPass1(pos + 1)
					if err != nil {
						return err
					}
					pos = endPos
					continue
				}
				if pat[pos] == '(' {
					openCondPos := pos - 2
					p := pos + 1
					if p < len(pat) && (pat[p] == '?' || pat[p] == '*') {
						if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
							return err
						}
						q, skipErr := c.skipCondIgnorable(pos, curOpts)
						if skipErr != nil {
							return skipErr
						}
						if q >= len(pat) {
							return &CompileError{
								Code:    CompileErrMissingClosingParenthesis,
								Offset:  len(pat),
								Message: "missing terminating )",
							}
						}
						if !c.isCondAssertToken(q, true) {
							return &CompileError{
								Code:    CompileErrConditionAssertionExpected,
								Offset:  escapeFailedForward(pat, q, utf),
								Message: "assertion expected after (?( or (?(?C)",
							}
						}
						if pat[q+1] == '?' && pat[q+2] == 'C' {
							if (curXOpts & extraNeverCallout) != 0 {
								return &CompileError{
									Code:    CompileErrCalloutNotAllowed,
									Offset:  q + 3,
									Message: "callouts are disabled by NeverCallout",
								}
							}
							if err := checkParensDepth(q); err != nil {
								return err
							}
							afterCallout, callErr := c.scanCalloutPass1(q + 3)
							if callErr != nil {
								return callErr
							}
							q, skipErr = c.skipCondIgnorable(afterCallout, curOpts)
							if skipErr != nil {
								return skipErr
							}
							if q >= len(pat) {
								return &CompileError{
									Code:    CompileErrMissingClosingParenthesis,
									Offset:  len(pat),
									Message: "missing terminating )",
								}
							}
							if !c.isCondAssertToken(q, false) {
								return &CompileError{
									Code:    CompileErrConditionAssertionExpected,
									Offset:  q,
									Message: "assertion expected after (?( or (?(?C)",
								}
							}
						}
						if err := checkParensDepth(q); err != nil {
							return err
						}
						if pat[q+1] == '?' {
							if pat[q+2] == '<' {
								pos = q + 4
							} else {
								pos = q + 3
							}
							if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts, isCondAssert: true}); err != nil {
								return err
							}
							continue
						}
						// pat[q+1] == '*' (alpha assertion as condition)
						alphaName, colonPos, alphaErr := c.parseAlphaAssertionHeader(q + 1)
						if alphaErr != nil {
							return alphaErr
						}
						if !isCondAllowedAlphaAssertion(alphaName) {
							return &CompileError{
								Code:    CompileErrConditionAssertionExpected,
								Offset:  colonPos,
								Message: "assertion expected after (?( or (?(?C)",
							}
						}
						pos = colonPos + 1
						if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts, isCondAssert: true}); err != nil {
							return err
						}
						continue
					}
					_, nextPos, condErr := c.parseCondConditionSpec(openCondPos, p, nextGroup, false)
					if condErr != nil {
						return condErr
					}
					pos = nextPos
					if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
						return err
					}
					continue
				}
				if pat[pos] == 'R' || (pat[pos] >= '0' && pat[pos] <= '9') || pat[pos] == '&' || pat[pos] == '+' ||
					(pat[pos] == '-' && pos+1 < len(pat) && pat[pos+1] >= '0' && pat[pos+1] <= '9') {
					_, nextPos, subErr := c.parseSubroutineParenSpec(pos-2, nextGroup, false)
					if subErr != nil {
						return subErr
					}
					pos = nextPos
					okQuantifier = true
					continue
				}
				// Check for inline option setting (?imsxUJn-imsxUJn) or (?imsxUJn:...)
				newOpts, newXOpts, afterPos, isStandalone, ok, optErr := parseInlineOptions(pat, pos, curOpts, curXOpts)
				if optErr != nil {
					return optErr
				}
				if ok {
					pos = afterPos
					if isStandalone {
						curOpts = newOpts
						curXOpts = newXOpts
						continue
					}
					if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
						return err
					}
					curOpts = newOpts
					curXOpts = newXOpts
					continue
				}
				// Other (?...) constructs (assertions, atomic groups, etc.)
				isValidParenQuery := pat[pos] == '=' || pat[pos] == '!' || pat[pos] == '>' || pat[pos] == '*' ||
					(pat[pos] == '<' && pos+1 < len(pat) && (pat[pos+1] == '=' || pat[pos+1] == '!' || pat[pos+1] == '*'))
				if !isValidParenQuery {
					return &CompileError{
						Code:    CompileErrInvalidAfterParensQuery,
						Offset:  pos + 1,
						Message: "unrecognized character after (? or (?-",
					}
				}
				if pat[pos] == '<' {
					pos += 2
				} else {
					pos++
				}
				if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
					return err
				}
				continue
			}
			if pat[pos] == '*' {
				if pos+1 >= len(pat) || pat[pos+1] == ')' {
					return &CompileError{
						Code:    CompileErrQuantifierInvalid,
						Offset:  pos + 1,
						Message: "nothing to repeat",
					}
				}
				if (c.tables.rawProps(pat[pos+1]) & charLower) != 0 {
					// Alpha assertion such as (*pla:...), (*sr:...), etc.
					alphaName, colonPos, alphaErr := c.parseAlphaAssertionHeader(pos)
					if alphaErr != nil {
						return alphaErr
					}
					if alphaName == "scs" || alphaName == "scan_substring" {
						_, nextPos, scsErr := c.parseScanSubstrCaptureList(colonPos+1, nextGroup, false)
						if scsErr != nil {
							return scsErr
						}
						pos = nextPos
						if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
							return err
						}
						continue
					}
					pos = colonPos + 1
					if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
						return err
					}
					continue
				}
				// (*VERB) or (*VERB:arg) or (*:arg)
				verbKindVal, nextPos, verbErr := c.scanBacktrackVerbPass1(pos-1, nextGroup, curOpts, curXOpts)
				if verbErr != nil {
					return verbErr
				}
				pos = nextPos
				okQuantifier = verbKindVal == verbAccept
				continue
			}

			// Ordinary (...) group: capturing unless optNoAutoCapture is active.
			if (curOpts & optNoAutoCapture) == 0 {
				nextGroup++
				if nextGroup > 65535 {
					return &CompileError{
						Code:    CompileErrTooManyCapturingGroups,
						Offset:  pos,
						Message: "too many capturing groups (maximum 65535)",
					}
				}
				if nextGroup > c.captureCount {
					c.captureCount = nextGroup
				}
			}
			if err := pushFrame(groupStackFrame{opts: curOpts, xopts: curXOpts}); err != nil {
				return err
			}

		case '|':
			pos++
			if len(stack) > 0 {
				top := &stack[len(stack)-1]
				if top.isBranchReset {
					if nextGroup > top.maxGroup {
						top.maxGroup = nextGroup
					}
					nextGroup = top.baseGroup
				}
			}

		case ')':
			if len(stack) == 0 {
				return &CompileError{
					Code:    CompileErrUnmatchedClosingParenthesis,
					Offset:  pos + 1,
					Message: "unmatched closing parenthesis",
				}
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			curOpts = top.opts
			curXOpts = top.xopts
			if top.isBranchReset {
				if nextGroup > top.maxGroup {
					top.maxGroup = nextGroup
				}
				nextGroup = top.maxGroup
				if nextGroup > c.captureCount {
					c.captureCount = nextGroup
				}
			}
			okQuantifier = !top.isCondAssert
			pos++

		default:
			if utf && ch >= 0x80 {
				_, sz := utf8.DecodeRune(pat[pos:])
				if sz > 0 {
					pos += sz
					okQuantifier = true
					continue
				}
			}
			pos++
			okQuantifier = true
		}
	}

	if len(stack) > 0 {
		return &CompileError{
			Code:    CompileErrMissingClosingParenthesis,
			Offset:  len(pat),
			Message: "missing terminating )",
		}
	}
	return nil
}

func isRecognizedAlphaAssertion(name string) bool {
	switch name {
	case "pla", "plb", "napla", "naplb", "nla", "nlb",
		"positive_lookahead", "positive_lookbehind",
		"non_atomic_positive_lookahead", "non_atomic_positive_lookbehind",
		"negative_lookahead", "negative_lookbehind",
		"scs", "scan_substring", "atomic",
		"sr", "asr", "script_run", "atomic_script_run":
		return true
	default:
		return false
	}
}

func isCondAllowedAlphaAssertion(name string) bool {
	switch name {
	case "pla", "positive_lookahead", "nla", "negative_lookahead",
		"plb", "positive_lookbehind", "nlb", "negative_lookbehind":
		return true
	default:
		return false
	}
}

func (c *compilerState) parseAlphaAssertionHeader(starPos int) (string, int, error) {
	pat := c.pat
	alphaName, _, q, nameErr := c.readSubpatternName(starPos, 0)
	if nameErr != nil {
		return "", 0, nameErr
	}
	if q >= len(pat) {
		return "", 0, &CompileError{
			Code:    CompileErrMissingClosingParenthesis,
			Offset:  len(pat),
			Message: "missing terminating )",
		}
	}
	if pat[q] != ':' {
		return "", 0, &CompileError{
			Code:    CompileErrAlphaAssertionUnknown,
			Offset:  escapeFailedForward(pat, q, (c.effOpts&optUTF) != 0),
			Message: "(*alpha_assertion) not recognized",
		}
	}
	if !isRecognizedAlphaAssertion(alphaName) {
		return "", 0, &CompileError{
			Code:    CompileErrAlphaAssertionUnknown,
			Offset:  q,
			Message: "(*alpha_assertion) not recognized",
		}
	}
	return alphaName, q, nil
}

func (c *compilerState) skipCondIgnorable(pos int, curOpts compileOption) (int, error) {
	return c.skipIgnorableAt(pos, curOpts, true)
}

func (c *compilerState) skipIgnorableAt(pos int, curOpts compileOption, inCondAssert bool) (int, error) {
	pat := c.pat
	utf := (c.effOpts & optUTF) != 0
	ext := (curOpts & (optExtended | optExtendedMore)) != 0
	q := pos
	for q < len(pat) {
		if ext {
			if n := c.matchExtendedSpace(q, utf); n > 0 {
				if err := c.chargeWork(1); err != nil {
					return 0, err
				}
				q += n
				continue
			}
			if pat[q] == '#' {
				if err := c.chargeWork(1); err != nil {
					return 0, err
				}
				next, err := c.skipLineComment(q+1, utf)
				if err != nil {
					return 0, err
				}
				q = next
				continue
			}
		}
		if pat[q] == '(' && q+2 < len(pat) && pat[q+1] == '?' && pat[q+2] == '#' {
			if err := c.chargeWork(1); err != nil {
				return 0, err
			}
			end, err := c.indexByteBounded(q+3, ')')
			if err != nil {
				return 0, err
			}
			if end < 0 {
				return 0, &CompileError{
					Code:    CompileErrMissingCommentClosing,
					Offset:  len(pat),
					Message: "missing ) after (?# comment",
				}
			}
			q += 3 + end + 1
			continue
		}
		if pat[q] == '\\' && q+1 < len(pat) {
			if pat[q+1] == 'E' {
				if err := c.chargeWork(1); err != nil {
					return 0, err
				}
				q += 2
				continue
			}
			if pat[q+1] == 'Q' {
				if q+3 < len(pat) && pat[q+2] == '\\' && pat[q+3] == 'E' {
					if err := c.chargeWork(1); err != nil {
						return 0, err
					}
					q += 4
					continue
				}
				if inCondAssert {
					return 0, &CompileError{
						Code:    CompileErrConditionAssertionExpected,
						Offset:  q,
						Message: "assertion expected after (?( or (?(?C)",
					}
				}
			}
		}
		break
	}
	return q, nil
}

func (c *compilerState) isCondAssertToken(pos int, allowCallout bool) bool {
	pat := c.pat
	if len(pat)-pos < 4 || pat[pos] != '(' {
		return false
	}
	p := pos + 1
	if pat[p] == '*' {
		return (c.tables.rawProps(pat[p+1]) & charLower) != 0
	}
	if pat[p] == '?' {
		switch pat[p+1] {
		case 'C':
			return allowCallout
		case '=', '!':
			return true
		case '<':
			return pat[p+2] == '=' || pat[p+2] == '!'
		}
	}
	return false
}

func checkPosixSyntax(pat []byte, pos int) (int, bool) {
	term := pat[pos]
	for i := pos + 1; i+1 < len(pat); i++ {
		if pat[i] == '\\' && (pat[i+1] == ']' || pat[i+1] == '\\') {
			i++
		} else if (pat[i] == '[' && pat[i+1] == term) || pat[i] == ']' {
			return 0, false
		} else if pat[i] == term && pat[i+1] == ']' {
			return i, true
		}
	}
	return 0, false
}

func (c *compilerState) scanCalloutPass1(pos int) (int, error) {
	pat := c.pat
	if pos >= len(pat) {
		return 0, &CompileError{
			Code:    CompileErrMissingClosingParenthesis,
			Offset:  pos,
			Message: "missing terminating )",
		}
	}
	if pat[pos] != ')' && (pat[pos] < '0' || pat[pos] > '9') {
		var endDelim byte
		switch pat[pos] {
		case '`', '\'', '"', '^', '%', '#', '$':
			endDelim = pat[pos]
		case '{':
			endDelim = '}'
		default:
			return 0, &CompileError{
				Code:    CompileErrCalloutBadDelimiter,
				Offset:  escapeFailedForward(pat, pos, (c.effOpts&optUTF) != 0),
				Message: "unrecognized delimiter after (?C",
			}
		}
		startPos := pos
		for {
			if err := c.chargeWork(1); err != nil {
				return 0, err
			}
			pos++
			if pos >= len(pat) {
				return 0, &CompileError{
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
		}
	} else {
		n := 0
		for pos < len(pat) && pat[pos] >= '0' && pat[pos] <= '9' {
			n = n*10 + int(pat[pos]-'0')
			pos++
			if n > 255 {
				return 0, &CompileError{
					Code:    CompileErrCalloutNumberTooBig,
					Offset:  pos,
					Message: "number after (?C is greater than 255",
				}
			}
		}
	}
	if pos >= len(pat) || pat[pos] != ')' {
		return 0, &CompileError{
			Code:    CompileErrClosingParenthesisExpected,
			Offset:  pos,
			Message: "closing ) for (?C expected",
		}
	}
	return pos + 1, nil
}

func (c *compilerState) scanClassPass1(pos int, curOpts compileOption, curXOpts extraCompileOption) (int, error) {
	pat := c.pat
	if bytes.HasPrefix(pat[pos:], []byte("[:<:]]")) || bytes.HasPrefix(pat[pos:], []byte("[:>:]]")) {
		return pos + 6, nil
	}
	if pos < len(pat) && (pat[pos] == ':' || pat[pos] == '.' || pat[pos] == '=') {
		if endPos, ok := checkPosixSyntax(pat, pos); ok {
			code := CompileErrPOSIXNoSupportCollation
			msg := "POSIX collating elements are not supported"
			if pat[pos] == ':' {
				code = CompileErrPOSIXClassNotInClass
				msg = "POSIX named classes are supported only within a class"
			}
			return 0, &CompileError{
				Code:    code,
				Offset:  endPos + 2,
				Message: msg,
			}
		}
	}
	mode := classModeNormal
	if (curOpts & optAltExtendedClass) != 0 {
		mode = classModeAltExt
	}
	_, endPos, err := c.tokenizeCharClass(pos, mode, curOpts, curXOpts, false)
	return endPos, err
}

// parseUCPProperty parses a \p or \P specification starting at pos (the byte
// immediately after 'p' or 'P'), matching get_ucp in pcre2_compile.c.
func parseUCPProperty(pat []byte, pos int, utf bool) (ptype, pdata uint16, negated bool, nextPos int, err error) {
	ptr := pos
	if ptr >= len(pat) {
		return 0, 0, false, ptr, &CompileError{
			Code:    CompileErrMalformedUnicodeProperty,
			Offset:  ptr,
			Message: `malformed \P or \p sequence`,
		}
	}
	decodeNext := func() rune {
		if utf && pat[ptr] >= 0x80 {
			r, sz := utf8.DecodeRune(pat[ptr:])
			ptr += sz
			return r
		}
		r := rune(pat[ptr])
		ptr++
		return r
	}

	c := decodeNext()
	var rawBuf [50]byte
	rawLen := 0
	if c == '{' {
		if ptr >= len(pat) {
			return 0, 0, false, ptr, &CompileError{
				Code:    CompileErrMalformedUnicodeProperty,
				Offset:  ptr,
				Message: `malformed \P or \p sequence`,
			}
		}
		seenCaret := false
		closed := false
		for rawLen < 49 {
			if ptr >= len(pat) {
				return 0, 0, false, ptr, &CompileError{
					Code:    CompileErrMalformedUnicodeProperty,
					Offset:  ptr,
					Message: `malformed \P or \p sequence`,
				}
			}
			c = decodeNext()
			if c == '_' || c == '-' || c == ' ' || (c >= '\t' && c <= '\r') {
				continue
			}
			if rawLen == 0 && !seenCaret && c == '^' {
				seenCaret = true
				negated = true
				continue
			}
			if c == '}' {
				closed = true
				break
			}
			if c < '&' || c > 'z' {
				return 0, 0, false, ptr, &CompileError{
					Code:    CompileErrMalformedUnicodeProperty,
					Offset:  ptr,
					Message: `malformed \P or \p sequence`,
				}
			}
			rawBuf[rawLen] = byte(c)
			rawLen++
		}
		if !closed {
			return 0, 0, false, ptr, &CompileError{
				Code:    CompileErrMalformedUnicodeProperty,
				Offset:  ptr,
				Message: `malformed \P or \p sequence`,
			}
		}
	} else if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') {
		rawBuf[0] = byte(c)
		rawLen = 1
	} else {
		return 0, 0, false, ptr, &CompileError{
			Code:    CompileErrMalformedUnicodeProperty,
			Offset:  ptr,
			Message: `malformed \P or \p sequence`,
		}
	}

	pt, pd, _, malformed, unrecognized := ucp.ResolveProperty(string(rawBuf[:rawLen]))
	if malformed {
		return 0, 0, false, ptr, &CompileError{
			Code:    CompileErrMalformedUnicodeProperty,
			Offset:  ptr,
			Message: `malformed \P or \p sequence`,
		}
	}
	if unrecognized {
		return 0, 0, false, ptr, &CompileError{
			Code:    CompileErrUnknownUnicodeProperty,
			Offset:  ptr,
			Message: `unknown property name after \P or \p`,
		}
	}
	return pt, pd, negated, ptr, nil
}

// readSubpatternNumber reads an optionally signed subpattern number starting at
// pos, matching read_number in pcre2_compile.c.
func (c *compilerState) readSubpatternNumber(pos int, allowSign int32, maxValue uint32, maxError CompileErrorCode) (val int, nextPos int, ok bool, err *CompileError) {
	pat := c.pat
	ptr := pos
	sign := 0
	if allowSign >= 0 && ptr < len(pat) {
		if pat[ptr] == '+' {
			sign = 1
			maxValue -= uint32(allowSign)
			ptr++
		} else if pat[ptr] == '-' {
			sign = -1
			ptr++
		}
	}
	if ptr >= len(pat) || pat[ptr] < '0' || pat[ptr] > '9' {
		return 0, pos, false, nil
	}
	var n uint64
	for ptr < len(pat) && pat[ptr] >= '0' && pat[ptr] <= '9' {
		n = n*10 + uint64(pat[ptr]-'0')
		ptr++
		if n > uint64(maxValue) {
			for ptr < len(pat) && pat[ptr] >= '0' && pat[ptr] <= '9' {
				ptr++
			}
			if maxError != 0 {
				return 0, ptr, false, &CompileError{
					Code:    maxError,
					Offset:  ptr,
					Message: "subpattern number is too big",
				}
			}
			return 0, ptr, false, nil
		}
	}
	res := int(n)
	if allowSign >= 0 && sign != 0 {
		if n == 0 {
			return 0, ptr, false, &CompileError{
				Code:    CompileErrZeroRelativeReference,
				Offset:  ptr,
				Message: "a relative value of zero is not allowed",
			}
		}
		if sign > 0 {
			res = int(n) + int(allowSign)
		} else if n > uint64(allowSign) {
			return 0, ptr, false, &CompileError{
				Code:    CompileErrBadSubpatternReference,
				Offset:  ptr,
				Message: "reference to non-existent subpattern",
			}
		} else {
			res = int(allowSign) + 1 - int(n)
		}
	}
	return res, ptr, true, nil
}

// isUTFGroupNameRune reports whether r is permitted in a UTF-mode subpattern
// group name or replacement group-name reference (Unicode General Category L,
// Chartype Nd, or '_'), matching read_name in pcre2_compile.c and
// read_name_subst in pcre2_substitute.c. Group definitions additionally forbid
// a leading UcpNd rune at the call site.
func isUTFGroupNameRune(r rune) bool {
	if r == '_' {
		return true
	}
	rec := ucp.Lookup(r)
	return uint16(rec.Chartype) == ucp.UcpNd || uint16(rec.Category()) == ucp.UcpL
}

// readSubpatternName reads a subpattern name starting at delimPos (the opening
// delimiter byte before the name), matching read_name in pcre2_compile.c.
func (c *compilerState) readSubpatternName(delimPos int, term byte) (name string, nameOffset int, nextPos int, err *CompileError) {
	pat := c.pat
	utf := (c.effOpts & optUTF) != 0
	isGroup := pat[delimPos] != '*'
	ptr := delimPos + 1
	isBraced := term == '}'
	if isBraced {
		for ptr < len(pat) && (pat[ptr] == ' ' || pat[ptr] == '\t') {
			ptr++
		}
	}
	if ptr >= len(pat) {
		code := CompileErrSubpatternNameExpected
		msg := "subpattern name expected"
		if !isGroup {
			code = CompileErrVerbUnknownOrMalformed
			msg = "(*VERB) not recognized or malformed"
		}
		return "", ptr, ptr, &CompileError{
			Code:    code,
			Offset:  ptr,
			Message: msg,
		}
	}
	nameStart := ptr
	if utf && isGroup {
		r, sz := utf8.DecodeRune(pat[ptr:])
		if uint16(ucp.Lookup(r).Chartype) == ucp.UcpNd {
			return "", nameStart, ptr + sz, &CompileError{
				Code:    CompileErrGroupNameStartsWithDigit,
				Offset:  ptr + sz,
				Message: "group name must start with a non-digit",
			}
		}
		for ptr < len(pat) {
			r, sz = utf8.DecodeRune(pat[ptr:])
			if isUTFGroupNameRune(r) {
				ptr += sz
				continue
			}
			break
		}
	} else {
		if isGroup && pat[ptr] >= '0' && pat[ptr] <= '9' {
			return "", nameStart, ptr + 1, &CompileError{
				Code:    CompileErrGroupNameStartsWithDigit,
				Offset:  ptr + 1,
				Message: "group name must start with a non-digit",
			}
		}
		for ptr < len(pat) && (c.tables.rawProps(pat[ptr])&charWord) != 0 {
			ptr++
		}
	}
	if ptr-nameStart > 128 {
		return "", nameStart, ptr, &CompileError{
			Code:    CompileErrSubpatternNameTooLong,
			Offset:  ptr,
			Message: "subpattern name is too long (maximum 128 code units)",
		}
	}
	nameEnd := ptr
	if isGroup {
		if ptr == nameStart {
			return "", nameStart, ptr, &CompileError{
				Code:    CompileErrSubpatternNameExpected,
				Offset:  ptr,
				Message: "subpattern name expected",
			}
		}
		if isBraced {
			for ptr < len(pat) && (pat[ptr] == ' ' || pat[ptr] == '\t') {
				ptr++
			}
		}
		if term != 0 {
			if ptr >= len(pat) || pat[ptr] != term {
				return "", nameStart, ptr, &CompileError{
					Code:    CompileErrMissingNameTerminator,
					Offset:  ptr,
					Message: "syntax error in subpattern name (missing terminator)",
				}
			}
			ptr++
		}
	}
	return string(pat[nameStart:nameEnd]), nameStart, ptr, nil
}

type gkEscapeKind uint8

const (
	gkLiteralEsc gkEscapeKind = iota
	gkBackrefNum
	gkBackrefName
	gkSubroutineNum
	gkSubroutineName
)

type gkEscapeResult struct {
	kind     gkEscapeKind
	groupNum uint32
	name     string
	errOff   int
	nextPos  int
}

// parseCheckEscapeG implements check_escape's \g handling from pcre2_compile.c
// (returning gkSubroutineName for ESC_g on '<' or single-quote, gkBackrefName for ESC_k on
// '{' without a leading number, or gkBackrefNum when a plain or braced number
// is parsed). Callers outside verb names follow up ESC_g / ESC_k via
// parseEscapeGKSpec.
func (c *compilerState) parseCheckEscapeG(pos int, bracount uint32, badIsLit bool) (gkEscapeResult, error) {
	pat := c.pat
	if pos >= len(pat) {
		if badIsLit {
			return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
		}
		return gkEscapeResult{}, &CompileError{
			Code:    CompileErrMissingGOpenBrace,
			Offset:  pos,
			Message: `\g is not followed by a braced, angle-bracketed, or quoted name/number or by a plain number`,
		}
	}
	if pat[pos] == '<' || pat[pos] == '\'' {
		return gkEscapeResult{kind: gkSubroutineName, nextPos: pos}, nil
	}
	if pat[pos] == '{' {
		p := pos + 1
		for p < len(pat) && (pat[p] == ' ' || pat[p] == '\t') {
			p++
		}
		s, pAfter, hasNum, numErr := c.readSubpatternNumber(p, int32(bracount), 65535, CompileErrSubpatternNumberTooBig)
		if numErr != nil {
			if badIsLit {
				return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
			}
			numErr.Offset = pos
			return gkEscapeResult{}, numErr
		}
		if !hasNum {
			return gkEscapeResult{kind: gkBackrefName, nextPos: pos}, nil
		}
		for pAfter < len(pat) && (pat[pAfter] == ' ' || pat[pAfter] == '\t') {
			pAfter++
		}
		if pAfter >= len(pat) || pat[pAfter] != '}' {
			if badIsLit {
				return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
			}
			return gkEscapeResult{}, &CompileError{
				Code:    CompileErrMissingNumberTerminator,
				Offset:  pAfter,
				Message: "syntax error in subpattern number (missing terminator?)",
			}
		}
		if s <= 0 {
			if badIsLit {
				return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
			}
			return gkEscapeResult{}, &CompileError{
				Code:    CompileErrBadSubpatternReference,
				Offset:  pAfter + 1,
				Message: "reference to non-existent subpattern",
			}
		}
		return gkEscapeResult{
			kind:     gkBackrefNum,
			groupNum: uint32(s),
			errOff:   pAfter + 1,
			nextPos:  pAfter + 1,
		}, nil
	}
	s, pAfter, hasNum, numErr := c.readSubpatternNumber(pos, int32(bracount), 65535, CompileErrSubpatternNumberTooBig)
	if numErr != nil {
		if badIsLit {
			return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
		}
		return gkEscapeResult{}, numErr
	}
	if !hasNum {
		if badIsLit {
			return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
		}
		return gkEscapeResult{}, &CompileError{
			Code:    CompileErrMissingGOpenBrace,
			Offset:  pAfter,
			Message: `\g is not followed by a braced, angle-bracketed, or quoted name/number or by a plain number`,
		}
	}
	if s <= 0 {
		if badIsLit {
			return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
		}
		return gkEscapeResult{}, &CompileError{
			Code:    CompileErrBadSubpatternReference,
			Offset:  pAfter,
			Message: "reference to non-existent subpattern",
		}
	}
	return gkEscapeResult{
		kind:     gkBackrefNum,
		groupNum: uint32(s),
		errOff:   pAfter,
		nextPos:  pAfter,
	}, nil
}

func (c *compilerState) parseEscapeGKSpec(esc byte, pos int, bracount uint32, badIsLit bool) (gkEscapeResult, error) {
	pat := c.pat
	if esc == 'g' {
		res, err := c.parseCheckEscapeG(pos, bracount, badIsLit)
		if err != nil || res.kind == gkLiteralEsc || res.kind == gkBackrefNum {
			return res, err
		}
		if res.kind == gkSubroutineName {
			term := byte('>')
			if pat[pos] == '\'' {
				term = '\''
			}
			s, pAfter, hasNum, numErr := c.readSubpatternNumber(pos+1, int32(bracount), 65535, CompileErrSubpatternNumberTooBig)
			if numErr != nil {
				if badIsLit {
					return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
				}
				numErr.Offset = pos
				return gkEscapeResult{}, numErr
			}
			if hasNum {
				if pAfter >= len(pat) || pat[pAfter] != term {
					if badIsLit {
						return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
					}
					return gkEscapeResult{}, &CompileError{
						Code:    CompileErrMissingNumberTerminator,
						Offset:  pAfter,
						Message: "syntax error in subpattern number (missing terminator?)",
					}
				}
				return gkEscapeResult{
					kind:     gkSubroutineNum,
					groupNum: uint32(s),
					errOff:   pAfter + 1,
					nextPos:  pAfter + 1,
				}, nil
			}
			name, nameOff, nextPos, nameErr := c.readSubpatternName(pos, term)
			if nameErr != nil {
				if badIsLit {
					return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
				}
				return gkEscapeResult{}, nameErr
			}
			return gkEscapeResult{
				kind:    gkSubroutineName,
				name:    name,
				errOff:  nameOff,
				nextPos: nextPos,
			}, nil
		}
		name, nameOff, nextPos, nameErr := c.readSubpatternName(pos, '}')
		if nameErr != nil {
			if badIsLit {
				return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
			}
			return gkEscapeResult{}, nameErr
		}
		return gkEscapeResult{
			kind:    gkBackrefName,
			name:    name,
			errOff:  nameOff,
			nextPos: nextPos,
		}, nil
	}

	// esc == 'k'
	if pos >= len(pat) || (pat[pos] != '{' && pat[pos] != '<' && pat[pos] != '\'') {
		if badIsLit {
			return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
		}
		return gkEscapeResult{}, &CompileError{
			Code:    CompileErrMissingKDelimiter,
			Offset:  pos,
			Message: `\k is not followed by a braced, angle-bracketed, or quoted name`,
		}
	}
	term := byte('}')
	if pat[pos] == '<' {
		term = '>'
	} else if pat[pos] == '\'' {
		term = '\''
	}
	name, nameOff, nextPos, nameErr := c.readSubpatternName(pos, term)
	if nameErr != nil {
		if badIsLit {
			return gkEscapeResult{kind: gkLiteralEsc, nextPos: pos}, nil
		}
		return gkEscapeResult{}, nameErr
	}
	return gkEscapeResult{
		kind:    gkBackrefName,
		name:    name,
		errOff:  nameOff,
		nextPos: nextPos,
	}, nil
}

func (c *compilerState) registerNamedGroup(delimPos int, term byte, nextGroup *uint32, curOpts compileOption) (int, error) {
	name, _, afterTerm, nameErr := c.readSubpatternName(delimPos, term)
	if nameErr != nil {
		return 0, nameErr
	}

	*nextGroup++
	groupNum := *nextGroup
	if groupNum > 65535 {
		return 0, &CompileError{
			Code:    CompileErrTooManyCapturingGroups,
			Offset:  afterTerm,
			Message: "too many capturing groups (maximum 65535)",
		}
	}
	if groupNum > c.captureCount {
		c.captureCount = groupNum
	}

	if len(c.namedEntries) >= 10000 {
		return 0, &CompileError{
			Code:    CompileErrTooManyNamedSubpatterns,
			Offset:  afterTerm,
			Message: "too many named subpatterns (maximum 10000)",
		}
	}

	for i, ent := range c.namedEntries {
		if ent.name == name {
			if ent.groupNum == groupNum {
				return afterTerm, nil
			}
			if (curOpts & optDupNames) == 0 {
				return 0, &CompileError{
					Code:    CompileErrDuplicateSubpatternName,
					Offset:  afterTerm,
					Message: "two named subpatterns have the same name",
				}
			}
			for _, ent2 := range c.namedEntries[i+1:] {
				if ent2.name == name && ent2.groupNum == groupNum {
					return afterTerm, nil
				}
			}
			break
		} else if ent.groupNum == groupNum {
			return 0, &CompileError{
				Code:    CompileErrDifferentNamesSameNumber,
				Offset:  afterTerm,
				Message: "different names for subpatterns of the same number are not allowed",
			}
		}
	}

	existingNums, seen := c.nameToGroups[name]
	if seen {
		if err := c.chargeMemory(bytesPerNamedEntry + 4); err != nil {
			return 0, err
		}
		c.namedEntries = append(c.namedEntries, namedGroupEntry{name: name, groupNum: groupNum})
		c.nameToGroups[name] = append(existingNums, groupNum)
	} else {
		if err := c.chargeMemory(uint64(len(name)) + bytesPerNamedEntry + 5*wordBytes + 4); err != nil {
			return 0, err
		}
		if c.nameToGroups == nil {
			c.nameToGroups = make(map[string][]uint32)
		}
		c.namedEntries = append(c.namedEntries, namedGroupEntry{name: name, groupNum: groupNum})
		c.groupNames = append(c.groupNames, name)
		c.nameToGroups[name] = []uint32{groupNum}
	}

	return afterTerm, nil
}

func (c *compilerState) matchExtendedSpace(pos int, utf bool) int {
	pat := c.pat
	if pos >= len(pat) {
		return 0
	}
	b := pat[pos]
	if !utf {
		if (c.tables.rawProps(b)&charSpace) != 0 || b == 0x85 {
			return 1
		}
		return 0
	}
	if b < 0x80 {
		if (c.tables.rawProps(b) & charSpace) != 0 {
			return 1
		}
		return 0
	}
	r, sz := utf8.DecodeRune(pat[pos:])
	if (r < 256 && (c.tables.rawProps(byte(r))&charSpace) != 0) ||
		r == 0x85 || r == 0x200E || r == 0x200F || r == 0x2028 || r == 0x2029 {
		return sz
	}
	return 0
}

func (c *compilerState) indexByteBounded(start int, target byte) (int, error) {
	pat := c.pat
	for off := start; off < len(pat); {
		end := min(off+prefilterCancelWindow, len(pat))
		if idx := bytes.IndexByte(pat[off:end], target); idx >= 0 {
			return (off - start) + idx, nil
		}
		off = end
		if off < len(pat) {
			if err := c.chargeWork(1); err != nil {
				return -1, err
			}
		}
	}
	return -1, nil
}

func (c *compilerState) skipLineComment(pos int, utf bool) (int, error) {
	pat := c.pat
	subj := newBytesSubject(pat)
	nextTick := pos + prefilterCancelWindow
	for pos < len(pat) {
		if pos >= nextTick {
			if err := c.chargeWork(1); err != nil {
				return 0, err
			}
			nextTick = pos + prefilterCancelWindow
		}
		if n := matchNewlineBytesView(subj, pos, c.effNewline, utf); n > 0 {
			return pos + n, nil
		}
		if utf && pat[pos] >= 0x80 {
			_, sz := utf8.DecodeRune(pat[pos:])
			if sz > 0 {
				pos += sz
				continue
			}
		}
		pos++
	}
	return pos, nil
}

func parseInlineOptions(pat []byte, pos int, curOpts compileOption, curXOpts extraCompileOption) (compileOption, extraCompileOption, int, bool, bool, error) {
	i := pos
	opts := curOpts
	xopts := curXOpts
	var set, unset compileOption
	var xset, xunset extraCompileOption
	neg := false
	hyphenOK := true
	seenAny := false
	if i < len(pat) && pat[i] == '^' {
		opts &^= (optCaseless | optMultiline | optDotAll | optExtended | optExtendedMore | optNoAutoCapture)
		xopts &^= extraCaselessRestrict
		hyphenOK = false
		seenAny = true
		i++
	}
	for i < len(pat) {
		ch := pat[i]
		if ch == ')' {
			if (set&(optExtended|optExtendedMore)) == optExtended || (unset&optExtended) != 0 {
				unset |= optExtendedMore
			}
			opts = (opts | set) &^ unset
			xopts = (xopts | xset) &^ xunset
			return opts, xopts, i + 1, true, true, nil
		}
		if ch == ':' {
			if (set&(optExtended|optExtendedMore)) == optExtended || (unset&optExtended) != 0 {
				unset |= optExtendedMore
			}
			opts = (opts | set) &^ unset
			xopts = (xopts | xset) &^ xunset
			return opts, xopts, i + 1, false, true, nil
		}
		if ch == '-' {
			if !hyphenOK {
				return 0, 0, 0, false, false, &CompileError{
					Code:    CompileErrHyphenAfterCaretInOptions,
					Offset:  i + 1,
					Message: "invalid hyphen in option setting",
				}
			}
			neg = true
			hyphenOK = false
			seenAny = true
			i++
			continue
		}
		var bit compileOption
		var xbit extraCompileOption
		switch ch {
		case 'i':
			bit = optCaseless
		case 'm':
			bit = optMultiline
		case 's':
			bit = optDotAll
		case 'U':
			bit = optUngreedy
		case 'J':
			bit = optDupNames
		case 'n':
			bit = optNoAutoCapture
		case 'r':
			xbit = extraCaselessRestrict
		case 'a':
			if i+1 < len(pat) {
				switch pat[i+1] {
				case 'D':
					xbit = extraASCIIBSD
					i++
				case 'P':
					xbit = extraASCIIPOSIX | extraASCIIDigit
					i++
				case 'S':
					xbit = extraASCIIBSS
					i++
				case 'T':
					xbit = extraASCIIDigit
					i++
				case 'W':
					xbit = extraASCIIBSW
					i++
				}
			}
			if xbit == 0 {
				xbit = extraASCIIBSD | extraASCIIBSS | extraASCIIBSW | extraASCIIDigit | extraASCIIPOSIX
			}
		case 'x':
			if i+1 < len(pat) && pat[i+1] == 'x' {
				i++
				bit = optExtended | optExtendedMore
			} else {
				bit = optExtended
			}
		default:
			if seenAny {
				return 0, 0, 0, false, false, &CompileError{
					Code:    CompileErrInvalidAfterParensQuery,
					Offset:  i + 1,
					Message: "unrecognized character after (? or (?-",
				}
			}
			return 0, 0, 0, false, false, nil
		}
		if neg {
			unset |= bit
			xunset |= xbit
		} else {
			set |= bit
			xset |= xbit
		}
		seenAny = true
		i++
	}
	if seenAny {
		return 0, 0, 0, false, false, &CompileError{
			Code:    CompileErrMissingClosingParenthesis,
			Offset:  len(pat),
			Message: "missing terminating )",
		}
	}
	return 0, 0, 0, false, false, nil
}
