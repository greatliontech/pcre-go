package pcre

import (
	"math/bits"
	"slices"
	"unicode/utf8"

	"github.com/greatliontech/pcre-go/internal/ucp"
)

const (
	anchoredDFADeadState     uint32 = 0
	noAnchoredOutByte        uint16 = 0xFFFF
	hardMaxAnchoredDFAStates int    = 1 << 18
	hardMaxAnchoredNFAStates int    = 1 << 18
	unsetLocalNFAState       uint32 = ^uint32(0)
)

// AnchoredByteDFA is an immutable, concurrency-safe deterministic byte-level
// finite automaton recognizing the full-input language of a pure regular
// [Pattern] (anchored at both start and end of input, and rejecting ill-formed
// UTF-8 byte sequences when [CompileConfig.UTF] is active).
//
// State 0 is the absorbing dead state ([AnchoredByteDFA.IsDead] returns true
// and [AnchoredByteDFA.IsAccept] returns false). All non-dead states are
// coaccessible (each can reach at least one accepting state).
type AnchoredByteDFA struct {
	trans          []uint32
	accept         []uint64
	outMask        [][4]uint64
	firstOutByte   []uint16
	minSuffixSteps []uint32
	root           uint32
	numStates      int
}

// Root returns the initial automaton state (0 when the language is empty or d
// is nil).
func (d *AnchoredByteDFA) Root() uint32 {
	if d == nil {
		return anchoredDFADeadState
	}
	return d.root
}

// Step returns the next state reached from state on byte b, or 0 (the absorbing
// dead state) when no transition can lead to an accepting state.
func (d *AnchoredByteDFA) Step(state uint32, b byte) uint32 {
	if d == nil || int(state) >= d.numStates {
		return anchoredDFADeadState
	}
	return d.trans[(int(state)<<8)|int(b)]
}

// IsAccept reports whether state is an accepting full-input state.
func (d *AnchoredByteDFA) IsAccept(state uint32) bool {
	if d == nil || int(state) >= d.numStates {
		return false
	}
	return (d.accept[state>>6] & (uint64(1) << (state & 63))) != 0
}

// IsDead reports whether state is the absorbing dead state (0) or outside d's
// state range, from which no byte sequence can ever reach an accepting state.
func (d *AnchoredByteDFA) IsDead(state uint32) bool {
	return d == nil || state == anchoredDFADeadState || int(state) >= d.numStates
}

// StateCount returns the total number of states in d (including dead state 0).
func (d *AnchoredByteDFA) StateCount() int {
	if d == nil {
		return 0
	}
	return d.numStates
}

// Matches reports whether term is accepted by d across the full slice [0, len(term)).
func (d *AnchoredByteDFA) Matches(term []byte) bool {
	if d == nil || d.root == anchoredDFADeadState {
		return false
	}
	s := d.root
	for i := 0; i < len(term); i++ {
		s = d.trans[(int(s)<<8)|int(term[i])]
		if s == anchoredDFADeadState {
			return false
		}
	}
	return (d.accept[s>>6] & (uint64(1) << (s & 63))) != 0
}

// MatchesString reports whether term is accepted by d across the full string [0, len(term)).
func (d *AnchoredByteDFA) MatchesString(term string) bool {
	if d == nil || d.root == anchoredDFADeadState {
		return false
	}
	s := d.root
	for i := 0; i < len(term); i++ {
		s = d.trans[(int(s)<<8)|int(term[i])]
		if s == anchoredDFADeadState {
			return false
		}
	}
	return (d.accept[s>>6] & (uint64(1) << (s & 63))) != 0
}

// populateMinSuffixSteps computes minSuffixSteps[s] for every state s in
// O(StateCount) time over the functional graph f(s) = trans[s, firstOutByte[s]]:
//   - If following firstOutByte reaches an accepting state without cycling,
//     minSuffixSteps[s] is the exact path length to that first accepting state.
//   - If following firstOutByte enters a non-accepting cycle of length lam (an
//     infinite lexicographically descending chain such as `a*b`) after mu tail
//     edges, minSuffixSteps[s] is mu + lam (the exact count of distinct states
//     before the first cycle repetition).
func (d *AnchoredByteDFA) populateMinSuffixSteps() {
	n := d.numStates
	if n <= 1 {
		return
	}
	const (
		unvisited uint8 = 0
		visiting  uint8 = 1
		done      uint8 = 2
	)
	color := make([]uint8, n)
	pathIdx := make([]uint32, n)
	path := make([]uint32, 0, min(n, 256))
	color[anchoredDFADeadState] = done

	for start := 1; start < n; start++ {
		if color[start] != unvisited {
			continue
		}
		path = path[:0]
		cur := uint32(start)
		for color[cur] == unvisited {
			if (d.accept[cur>>6]&(uint64(1)<<(cur&63))) != 0 || d.firstOutByte[cur] == noAnchoredOutByte {
				d.minSuffixSteps[cur] = 0
				color[cur] = done
				break
			}
			color[cur] = visiting
			pathIdx[cur] = uint32(len(path))
			path = append(path, cur)
			cur = d.trans[(int(cur)<<8)|int(d.firstOutByte[cur])]
		}
		tailEnd := len(path)
		var baseSteps uint32
		if color[cur] == visiting {
			cycStart := int(pathIdx[cur])
			cycLen := uint32(len(path) - cycStart)
			for i := cycStart; i < len(path); i++ {
				u := path[i]
				d.minSuffixSteps[u] = cycLen
				color[u] = done
			}
			tailEnd = cycStart
			baseSteps = cycLen
		} else {
			baseSteps = d.minSuffixSteps[cur]
		}
		for i := tailEnd - 1; i >= 0; i-- {
			baseSteps++
			u := path[i]
			d.minSuffixSteps[u] = baseSteps
			color[u] = done
		}
	}
}

// SeekGE returns a lexicographic lower-bound candidate >= term for stepping
// sorted term dictionaries, appending into dst[:0] to avoid heap allocation
// when cap(dst) suffices:
//   - If d accepts term, SeekGE returns (term, true).
//   - If no byte sequence accepted by d is lexicographically >= term, SeekGE
//     returns (nil, false).
//   - Otherwise, SeekGE returns (cand, true) with bytes.Compare(cand, term) > 0
//     and bytes.Compare(cand, w) <= 0 for every sequence w accepted by d with
//     bytes.Compare(w, term) >= 0. Whenever a lexicographically smallest
//     accepted sequence > term exists, cand equals that exact accepted
//     sequence; when the language contains an infinite lexicographically
//     descending chain above term (such as `a*b`), cand is a strict prefix
//     lower bound that advances sorted iterators past term without skipping any
//     matching term.
func (d *AnchoredByteDFA) SeekGE(term []byte, dst []byte) ([]byte, bool) {
	if d == nil || d.root == anchoredDFADeadState {
		return nil, false
	}
	cur := d.root
	stoppedAt := len(term)
	for i := 0; i < len(term); i++ {
		next := d.trans[(int(cur)<<8)|int(term[i])]
		if next == anchoredDFADeadState {
			stoppedAt = i
			cur = anchoredDFADeadState
			break
		}
		cur = next
	}

	if cur != anchoredDFADeadState {
		if (d.accept[cur>>6] & (uint64(1) << (cur & 63))) != 0 {
			out := append(dst[:0], term...)
			if out == nil {
				out = []byte{}
			}
			return out, true
		}
		if d.firstOutByte[cur] != noAnchoredOutByte {
			out := append(dst[:0], term...)
			state := cur
			steps := int(d.minSuffixSteps[state])
			for i := 0; i < steps; i++ {
				fb := d.firstOutByte[state]
				if fb == noAnchoredOutByte {
					break
				}
				out = append(out, byte(fb))
				state = d.trans[(int(state)<<8)|int(fb)]
			}
			return out, true
		}
	}

	limit := stoppedAt
	if cur != anchoredDFADeadState {
		limit = len(term) - 1
	}
	lastBranchIdx := -1
	var lastBranchByte byte
	var lastBranchTarget uint32
	scanCur := d.root
	for i := 0; i <= limit && i < len(term); i++ {
		b := term[i]
		if b < 0xFF {
			m := &d.outMask[scanCur]
			nb := uint(b) + 1
			w := nb >> 6
			var found int = -1
			if v := m[w] & (^uint64(0) << (nb & 63)); v != 0 {
				found = int((w << 6) | uint(bits.TrailingZeros64(v)))
			} else if w < 1 && m[1] != 0 {
				found = 64 | bits.TrailingZeros64(m[1])
			} else if w < 2 && m[2] != 0 {
				found = 128 | bits.TrailingZeros64(m[2])
			} else if w < 3 && m[3] != 0 {
				found = 192 | bits.TrailingZeros64(m[3])
			}
			if found >= 0 {
				lastBranchIdx = i
				lastBranchByte = byte(found)
				lastBranchTarget = d.trans[(int(scanCur)<<8)|found]
			}
		}
		if i == stoppedAt {
			break
		}
		scanCur = d.trans[(int(scanCur)<<8)|int(b)]
	}
	if lastBranchIdx < 0 {
		return nil, false
	}

	out := append(dst[:0], term[:lastBranchIdx]...)
	out = append(out, lastBranchByte)
	state := lastBranchTarget
	steps := int(d.minSuffixSteps[state])
	for i := 0; i < steps; i++ {
		fb := d.firstOutByte[state]
		if fb == noAnchoredOutByte {
			break
		}
		out = append(out, byte(fb))
		state = d.trans[(int(state)<<8)|int(fb)]
	}
	return out, true
}

type nfaByteRange struct {
	lo byte
	hi byte
	_  uint16
	to uint32
}

type anchoredNFAState struct {
	eps      []uint32
	startEps []uint32
	endEps   []uint32
	ranges   []nfaByteRange
}

type ucpPropCacheKey struct {
	ptype   uint16
	pdata   uint16
	negated bool
}

type utf8PrefixKey struct {
	src     uint32
	dst     uint32
	prefix  uint32
	origLen uint8
	rem     uint8
}

type anchoredDFABuilder struct {
	pat          *Pattern
	utf          bool
	states       []anchoredNFAState
	contTailMemo []uint32
	prefixMemo   map[utf8PrefixKey]uint32
	acceptState  uint32
	propCache    map[ucpPropCacheKey][][2]rune
}

// CompileAnchoredByteDFA determinizes p into an [AnchoredByteDFA] with at most
// maxStates total states (including dead state 0, up to an internal ceiling of
// 262,144 NFA/DFA states) when p belongs to the pure regular full-input subset.
//
// CompileAnchoredByteDFA returns (nil, false) cleanly when p is nil or
// uninitialized, maxStates <= 0, determinization exceeds maxStates or the
// 262,144-state internal ceiling, or p contains lookarounds, backreferences,
// subroutines, conditionals or DEFINE groups, explicit atomic groups or
// possessive quantifiers, word boundaries, multiline anchors, non-terminal $
// (without [CompileConfig.DollarEndOnly]) or \Z, \R, \X, \C in UTF-8 mode,
// [NewlineCRLF] non-[CompileConfig.DotAll] ., script runs, \K, backtracking
// control verbs, callouts, pattern-header (*NOTEMPTY) / (*NOTEMPTY_ATSTART) /
// (*LIMIT_...) directives, [CompileConfig.MatchInvalidUTF], or
// [CompileConfig.AllowSurrogateEscapes].
func (p *Pattern) CompileAnchoredByteDFA(maxStates int) (*AnchoredByteDFA, bool) {
	if !p.isInitialized() || maxStates <= 0 {
		return nil, false
	}
	if p.hasExcludedAnchoredDFA || p.hasPatLimits || p.patMatchOpts != 0 {
		return nil, false
	}
	if (p.effOpts & optMatchInvalidUTF) != 0 {
		return nil, false
	}
	if (p.effExtraOpts & (extraMatchWord | extraAllowSurrogateEscapes)) != 0 {
		return nil, false
	}
	if len(p.prog) == 0 || p.prog[len(p.prog)-1].Op != opMatch {
		return nil, false
	}

	cappedMaxStates := min(maxStates, hardMaxAnchoredDFAStates)
	b := anchoredDFABuilder{
		pat:    p,
		utf:    (p.effOpts & optUTF) != 0,
		states: make([]anchoredNFAState, 0, min(hardMaxAnchoredNFAStates, max(32, len(p.prog)*2))),
	}
	acceptSt, ok := b.newState()
	if !ok {
		return nil, false
	}
	b.acceptState = acceptSt

	entrySt, ok := b.lowerProgRange(0, uint32(len(p.prog)-1), acceptSt, false)
	if !ok {
		return nil, false
	}

	b.pruneDeadNFABranches()
	entrySt = b.mergeIsomorphicRangeStates(entrySt)
	return b.determinize(entrySt, cappedMaxStates)
}

func (b *anchoredDFABuilder) newState() (uint32, bool) {
	if len(b.states) >= hardMaxAnchoredNFAStates {
		return 0, false
	}
	id := uint32(len(b.states))
	b.states = append(b.states, anchoredNFAState{})
	return id, true
}

func (b *anchoredDFABuilder) addEps(src, dst uint32) {
	if src == dst {
		return
	}
	b.states[src].eps = append(b.states[src].eps, dst)
}

func (b *anchoredDFABuilder) addStartAnchorEps(src, dst uint32) {
	b.states[src].startEps = append(b.states[src].startEps, dst)
}

func (b *anchoredDFABuilder) addEndAnchorEps(src, dst uint32) {
	b.states[src].endEps = append(b.states[src].endEps, dst)
}

func (b *anchoredDFABuilder) addByteRange(src uint32, lo, hi byte, dst uint32) {
	if lo > hi {
		return
	}
	rgs := b.states[src].ranges
	if n := len(rgs); n > 0 && rgs[n-1].to == dst && int(rgs[n-1].hi)+1 == int(lo) {
		b.states[src].ranges[n-1].hi = hi
		return
	}
	b.states[src].ranges = append(rgs, nfaByteRange{lo: lo, hi: hi, to: dst})
}

func (b *anchoredDFABuilder) addBitmapBytes(src uint32, bits *[32]byte, maxByte int, dst uint32) {
	inRun := false
	var runLo byte
	for c := 0; c <= maxByte; c++ {
		set := (bits[c>>3] & (1 << (uint(c) & 7))) != 0
		if set && !inRun {
			runLo = byte(c)
			inRun = true
		} else if !set && inRun {
			b.addByteRange(src, runLo, byte(c-1), dst)
			inRun = false
		}
	}
	if inRun {
		b.addByteRange(src, runLo, byte(maxByte), dst)
	}
}

func (b *anchoredDFABuilder) contTail(dst uint32) (uint32, bool) {
	if int(dst) < len(b.contTailMemo) && b.contTailMemo[dst] != 0 {
		return b.contTailMemo[dst] - 1, true
	}
	st, ok := b.newState()
	if !ok {
		return 0, false
	}
	b.addByteRange(st, 0x80, 0xBF, dst)
	if int(dst) >= len(b.contTailMemo) {
		grown := make([]uint32, int(dst)+1, max(int(dst)+1, len(b.states)))
		copy(grown, b.contTailMemo)
		b.contTailMemo = grown
	}
	b.contTailMemo[dst] = st + 1
	return st, true
}

func utf8LeadBase(origLen int) byte {
	switch origLen {
	case 2:
		return 0xC0
	case 3:
		return 0xE0
	default:
		return 0xF0
	}
}

func (b *anchoredDFABuilder) addUTF8FixedLen(origLen, rem int, pLo, pHi uint32, src, dst uint32) bool {
	if pLo > pHi {
		return true
	}
	if rem == 1 {
		base := utf8LeadBase(origLen)
		b.addByteRange(src, base|byte(pLo), base|byte(pHi), dst)
		return true
	}
	if (pLo >> 6) == (pHi >> 6) {
		key := utf8PrefixKey{
			src:     src,
			dst:     dst,
			prefix:  pLo >> 6,
			origLen: uint8(origLen),
			rem:     uint8(rem),
		}
		mid, exists := b.prefixMemo[key]
		if !exists {
			var ok bool
			mid, ok = b.newState()
			if !ok {
				return false
			}
			if !b.addUTF8FixedLen(origLen, rem-1, pLo>>6, pLo>>6, src, mid) {
				return false
			}
			if b.prefixMemo == nil {
				b.prefixMemo = make(map[utf8PrefixKey]uint32, 32)
			}
			b.prefixMemo[key] = mid
		}
		b.addByteRange(mid, 0x80|byte(pLo&0x3F), 0x80|byte(pHi&0x3F), dst)
		return true
	}
	if (pLo & 0x3F) != 0 {
		if !b.addUTF8FixedLen(origLen, rem, pLo, pLo|0x3F, src, dst) {
			return false
		}
		pLo = (pLo | 0x3F) + 1
	}
	if (pHi & 0x3F) != 0x3F {
		if !b.addUTF8FixedLen(origLen, rem, pHi&^0x3F, pHi, src, dst) {
			return false
		}
		pHi = (pHi &^ 0x3F) - 1
	}
	if pLo <= pHi {
		tailDst, ok := b.contTail(dst)
		if !ok {
			return false
		}
		if !b.addUTF8FixedLen(origLen, rem-1, pLo>>6, pHi>>6, src, tailDst) {
			return false
		}
	}
	return true
}

func (b *anchoredDFABuilder) addUTF8ScalarSpan(lo, hi rune, src, dst uint32) bool {
	if lo < 0 {
		lo = 0
	}
	if hi > ucp.MaxCodePoint {
		hi = ucp.MaxCodePoint
	}
	if lo > hi {
		return true
	}
	if lo <= 0xDFFF && hi >= 0xD800 {
		if lo < 0xD800 {
			if !b.addUTF8ScalarSpan(lo, 0xD7FF, src, dst) {
				return false
			}
		}
		if hi > 0xDFFF {
			return b.addUTF8ScalarSpan(0xE000, hi, src, dst)
		}
		return true
	}

	if lo <= 0x7F {
		end1 := min(hi, 0x7F)
		b.addByteRange(src, byte(lo), byte(end1), dst)
		if hi <= 0x7F {
			return true
		}
		lo = 0x80
	}
	if lo <= 0x7FF {
		end2 := min(hi, 0x7FF)
		if !b.addUTF8FixedLen(2, 2, uint32(lo), uint32(end2), src, dst) {
			return false
		}
		if hi <= 0x7FF {
			return true
		}
		lo = 0x800
	}
	if lo <= 0xFFFF {
		end3 := min(hi, 0xFFFF)
		if !b.addUTF8FixedLen(3, 3, uint32(lo), uint32(end3), src, dst) {
			return false
		}
		if hi <= 0xFFFF {
			return true
		}
		lo = 0x10000
	}
	return b.addUTF8FixedLen(4, 4, uint32(lo), uint32(hi), src, dst)
}

func (b *anchoredDFABuilder) addUTF8ScalarRanges(rgs [][2]rune, src, dst uint32) bool {
	for _, rg := range rgs {
		if !b.addUTF8ScalarSpan(rg[0], rg[1], src, dst) {
			return false
		}
	}
	return true
}

func (b *anchoredDFABuilder) ucpPropRanges(ptype, pdata uint16, negated bool) [][2]rune {
	key := ucpPropCacheKey{ptype: ptype, pdata: pdata, negated: negated}
	if b.propCache != nil {
		if cached, ok := b.propCache[key]; ok {
			return cached
		}
	} else {
		b.propCache = make(map[ucpPropCacheKey][][2]rune, 4)
	}
	rgs := ucp.AppendPropertyRuneRanges(nil, ptype, pdata, negated)
	b.propCache[key] = rgs
	return rgs
}

func reachesTopMatchDirectly(prog []inst, pc uint32) bool {
	if len(prog) == 0 {
		return false
	}
	topMatch := uint32(len(prog) - 1)
	for steps := 0; steps <= len(prog); steps++ {
		if pc == topMatch {
			return prog[pc].Op == opMatch
		}
		if int(pc) >= len(prog) {
			return false
		}
		in := prog[pc]
		switch in.Op {
		case opNop, opCaptureStart, opCaptureEnd, opAtomicEnter, opAtomicExit:
			pc++
		case opAnchor:
			switch in.Aux {
			case anchorEOS, anchorEODN:
				pc++
			case anchorEOL:
				if (in.Flags & flagMultiline) != 0 {
					return false
				}
				pc++
			default:
				return false
			}
		case opJump:
			if in.Arg <= pc {
				return false
			}
			pc = in.Arg
		default:
			return false
		}
	}
	return false
}

func (b *anchoredDFABuilder) emitByteAtom(want byte, caseless bool, src, dst uint32) bool {
	if !caseless {
		b.addByteRange(src, want, want, dst)
		return true
	}
	lower := &b.pat.tables.lower
	targetLower := lower[want]
	maxByte := 255
	if b.utf {
		maxByte = 127
	}
	var bits [32]byte
	for c := 0; c <= maxByte; c++ {
		if lower[c] == targetLower {
			bits[c>>3] |= 1 << (uint(c) & 7)
		}
	}
	b.addBitmapBytes(src, &bits, maxByte, dst)
	return true
}

func (b *anchoredDFABuilder) emitCharAtom(want rune, caseless bool, src, dst uint32) bool {
	if !b.utf {
		lower := &b.pat.tables.lower
		var bits [32]byte
		for c := 0; c < 256; c++ {
			if matchCharRune(want, caseless, lower, rune(c)) {
				bits[c>>3] |= 1 << (uint(c) & 7)
			}
		}
		b.addBitmapBytes(src, &bits, 255, dst)
		return true
	}
	if want < 0 || want > ucp.MaxCodePoint || (want >= 0xD800 && want <= 0xDFFF) {
		return false
	}
	if !caseless {
		return b.addUTF8ScalarSpan(want, want, src, dst)
	}
	if want < 128 {
		return b.emitByteAtom(byte(want), true, src, dst)
	}
	other := ucp.OtherCase(want)
	if other != want && other >= 0 && other <= ucp.MaxCodePoint && (other < 0xD800 || other > 0xDFFF) {
		lo, hi := min(want, other), max(want, other)
		if !b.addUTF8ScalarSpan(lo, lo, src, dst) {
			return false
		}
		return b.addUTF8ScalarSpan(hi, hi, src, dst)
	}
	return b.addUTF8ScalarSpan(want, want, src, dst)
}

func (b *anchoredDFABuilder) emitDotAtom(dotAll bool, src, dst uint32) bool {
	nl := b.pat.effNewline
	if !dotAll && nl == NewlineCRLF {
		return false
	}
	if !b.utf {
		var bits [32]byte
		for i := range bits {
			bits[i] = 0xFF
		}
		if !dotAll {
			switch nl {
			case NewlineLF, NewlineDefault:
				bits['\n'>>3] &^= 1 << ('\n' & 7)
			case NewlineCR:
				bits['\r'>>3] &^= 1 << ('\r' & 7)
			case NewlineNUL:
				bits[0] &^= 1
			case NewlineAnyCRLF:
				bits['\n'>>3] &^= 1 << ('\n' & 7)
				bits['\r'>>3] &^= 1 << ('\r' & 7)
			case NewlineAny:
				for _, excl := range []byte{'\n', '\v', '\f', '\r', 0x85} {
					bits[excl>>3] &^= 1 << (excl & 7)
				}
			}
		}
		b.addBitmapBytes(src, &bits, 255, dst)
		return true
	}

	if dotAll {
		return b.addUTF8ScalarSpan(0, ucp.MaxCodePoint, src, dst)
	}
	switch nl {
	case NewlineLF, NewlineDefault:
		return b.addUTF8ScalarSpan(0, 0x09, src, dst) &&
			b.addUTF8ScalarSpan(0x0B, ucp.MaxCodePoint, src, dst)
	case NewlineCR:
		return b.addUTF8ScalarSpan(0, 0x0C, src, dst) &&
			b.addUTF8ScalarSpan(0x0E, ucp.MaxCodePoint, src, dst)
	case NewlineNUL:
		return b.addUTF8ScalarSpan(0x01, ucp.MaxCodePoint, src, dst)
	case NewlineAnyCRLF:
		return b.addUTF8ScalarSpan(0, 0x09, src, dst) &&
			b.addUTF8ScalarSpan(0x0B, 0x0C, src, dst) &&
			b.addUTF8ScalarSpan(0x0E, ucp.MaxCodePoint, src, dst)
	case NewlineAny:
		return b.addUTF8ScalarSpan(0, 0x09, src, dst) &&
			b.addUTF8ScalarSpan(0x0E, 0x84, src, dst) &&
			b.addUTF8ScalarSpan(0x86, 0x2027, src, dst) &&
			b.addUTF8ScalarSpan(0x202A, ucp.MaxCodePoint, src, dst)
	default:
		return false
	}
}

func (b *anchoredDFABuilder) emitCharPropAtom(prop uint16, negated bool, src, dst uint32) bool {
	props := &b.pat.tables.props
	if !b.utf {
		var bits [32]byte
		for c := 0; c < 256; c++ {
			if matchCharPropByte(prop, props, byte(c), negated) {
				bits[c>>3] |= 1 << (uint(c) & 7)
			}
		}
		b.addBitmapBytes(src, &bits, 255, dst)
		return true
	}

	switch prop {
	case propDigit, propSpace, propWord:
		var rgs [][2]rune
		for c := rune(0); c < 256; c++ {
			if matchCharPropRune(prop, props, c, negated) {
				rgs = ucp.AppendScalarSpanFrom(rgs, 0, c, c)
			}
		}
		if negated {
			rgs = appendHighScalarSpan(rgs, 0x100, ucp.MaxCodePoint)
		}
		return b.addUTF8ScalarRanges(rgs, src, dst)
	case propHSpace:
		return b.addUTF8ScalarRanges(ucp.AppendHSpaceRuneRanges(nil, negated), src, dst)
	case propVSpace:
		return b.addUTF8ScalarRanges(ucp.AppendVSpaceRuneRanges(nil, negated), src, dst)
	default:
		return false
	}
}

func (b *anchoredDFABuilder) emitUCPPropAtom(ptype, pdata uint16, negated bool, src, dst uint32) bool {
	if !b.utf {
		var bits [32]byte
		ucp.OrLatin1PropertyBitmap(&bits, ptype, pdata, negated)
		b.addBitmapBytes(src, &bits, 255, dst)
		return true
	}
	rgs := b.ucpPropRanges(ptype, pdata, negated)
	return b.addUTF8ScalarRanges(rgs, src, dst)
}

func (b *anchoredDFABuilder) emitClassAtom(classIdx uint32, negatedHigh bool, src, dst uint32) bool {
	if int(classIdx) >= len(b.pat.classes) {
		return false
	}
	bitset := &b.pat.classes[classIdx]
	if !b.utf {
		b.addBitmapBytes(src, bitset, 255, dst)
		return true
	}
	var rgs [][2]rune
	for c := rune(0); c < 256; c++ {
		if (bitset[c>>3] & (1 << (uint(c) & 7))) != 0 {
			rgs = ucp.AppendScalarSpanFrom(rgs, 0, c, c)
		}
	}
	if negatedHigh {
		rgs = appendHighScalarSpan(rgs, 0x100, ucp.MaxCodePoint)
	}
	return b.addUTF8ScalarRanges(rgs, src, dst)
}

func (b *anchoredDFABuilder) emitXClassAtom(xcIdx uint32, src, dst uint32) bool {
	if int(xcIdx) >= len(b.pat.xclasses) {
		return false
	}
	xc := &b.pat.xclasses[xcIdx]
	if !b.utf {
		var bits [32]byte
		for c := 0; c < 256; c++ {
			if xc.matches(rune(c)) {
				bits[c>>3] |= 1 << (uint(c) & 7)
			}
		}
		b.addBitmapBytes(src, &bits, 255, dst)
		return true
	}
	var rgs [][2]rune
	for c := rune(0); c < 256; c++ {
		if xc.matches(c) {
			rgs = ucp.AppendScalarSpanFrom(rgs, 0, c, c)
		}
	}
	high := b.evalXClassHighRanges(xc)
	for _, rg := range high {
		rgs = ucp.AppendScalarSpanFrom(rgs, 0, rg[0], rg[1])
	}
	return b.addUTF8ScalarRanges(rgs, src, dst)
}

func (b *anchoredDFABuilder) evalXClassLeafHigh(leaf *xclassSpec) [][2]rune {
	var raw [][2]rune
	for _, rg := range leaf.ranges {
		if rg.end >= 0x100 {
			raw = appendHighScalarSpan(raw, rg.start, rg.end)
		}
	}
	res := normalizeHighRanges(raw)
	for _, pr := range leaf.props {
		propAll := b.ucpPropRanges(pr.ptype, pr.pdata, pr.negated)
		var propHigh [][2]rune
		for _, rg := range propAll {
			if rg[1] >= 0x100 {
				propHigh = appendHighScalarSpan(propHigh, rg[0], rg[1])
			}
		}
		res = unionRanges(res, propHigh)
	}
	if leaf.negated {
		res = complementHighRanges(res)
	}
	return res
}

func (b *anchoredDFABuilder) evalXClassHighRanges(xc *xclassSpec) [][2]rune {
	if len(xc.rpn) == 0 {
		return b.evalXClassLeafHigh(xc)
	}
	var stack [][][2]rune
	for _, op := range xc.rpn {
		switch op.kind {
		case eclassOpLeaf:
			if int(op.leafIdx) >= len(xc.leaves) {
				return nil
			}
			stack = append(stack, b.evalXClassLeafHigh(&xc.leaves[op.leafIdx]))
		case eclassOpNot:
			if len(stack) == 0 {
				return nil
			}
			stack[len(stack)-1] = complementHighRanges(stack[len(stack)-1])
		case eclassOpAnd:
			if len(stack) < 2 {
				return nil
			}
			rhs := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			stack[len(stack)-1] = intersectRanges(stack[len(stack)-1], rhs)
		case eclassOpOr:
			if len(stack) < 2 {
				return nil
			}
			rhs := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			stack[len(stack)-1] = unionRanges(stack[len(stack)-1], rhs)
		case eclassOpXor:
			if len(stack) < 2 {
				return nil
			}
			rhs := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			stack[len(stack)-1] = xorRanges(stack[len(stack)-1], rhs)
		}
	}
	if len(stack) == 0 {
		if xc.negated {
			return complementHighRanges(nil)
		}
		return nil
	}
	top := stack[0]
	if xc.negated {
		top = complementHighRanges(top)
	}
	return top
}

func appendHighScalarSpan(dst [][2]rune, lo, hi rune) [][2]rune {
	if lo < 0x100 {
		lo = 0x100
	}
	return ucp.AppendScalarSpanFrom(dst, 0, lo, hi)
}

func normalizeHighRanges(in [][2]rune) [][2]rune {
	if len(in) == 0 {
		return nil
	}
	slices.SortFunc(in, func(a, b [2]rune) int {
		if a[0] != b[0] {
			if a[0] < b[0] {
				return -1
			}
			return 1
		}
		if a[1] < b[1] {
			return -1
		}
		if a[1] > b[1] {
			return 1
		}
		return 0
	})
	var out [][2]rune
	for _, rg := range in {
		out = appendHighScalarSpan(out, rg[0], rg[1])
	}
	return out
}

func unionRanges(a, b [][2]rune) [][2]rune {
	if len(a) == 0 {
		return slices.Clone(b)
	}
	if len(b) == 0 {
		return slices.Clone(a)
	}
	out := make([][2]rune, 0, len(a)+len(b))
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		var pick [2]rune
		if j >= len(b) || (i < len(a) && a[i][0] <= b[j][0]) {
			pick = a[i]
			i++
		} else {
			pick = b[j]
			j++
		}
		out = appendHighScalarSpan(out, pick[0], pick[1])
	}
	return out
}

func complementHighRanges(a [][2]rune) [][2]rune {
	var out [][2]rune
	cur := rune(0x100)
	for _, rg := range a {
		if rg[0] > cur {
			out = appendHighScalarSpan(out, cur, rg[0]-1)
		}
		if rg[1]+1 > cur {
			cur = rg[1] + 1
		}
	}
	if cur <= ucp.MaxCodePoint {
		out = appendHighScalarSpan(out, cur, ucp.MaxCodePoint)
	}
	return out
}

func intersectRanges(a, b [][2]rune) [][2]rune {
	var out [][2]rune
	i, j := 0, 0
	for i < len(a) && j < len(b) {
		lo := max(a[i][0], b[j][0])
		hi := min(a[i][1], b[j][1])
		if lo <= hi {
			out = appendHighScalarSpan(out, lo, hi)
		}
		if a[i][1] < b[j][1] {
			i++
		} else {
			j++
		}
	}
	return out
}

func xorRanges(a, b [][2]rune) [][2]rune {
	return unionRanges(
		intersectRanges(a, complementHighRanges(b)),
		intersectRanges(complementHighRanges(a), b),
	)
}

func (b *anchoredDFABuilder) emitSingleRepeatOp(op opCode, spec repeatSpec, s, d uint32) bool {
	caseless := (spec.flags & flagCaseless) != 0
	negated := (spec.flags & flagNegated) != 0
	dotAll := (spec.flags & flagDotAll) != 0
	switch op {
	case opRepeatByte:
		return b.emitByteAtom(byte(spec.arg), caseless, s, d)
	case opRepeatChar:
		return b.emitCharAtom(rune(spec.arg), caseless, s, d)
	case opRepeatDot:
		return b.emitDotAtom(dotAll, s, d)
	case opRepeatProp:
		return b.emitCharPropAtom(spec.prop, negated, s, d)
	case opRepeatUCPProp:
		return b.emitUCPPropAtom(spec.prop, uint16(spec.arg), negated, s, d)
	case opRepeatClass:
		return b.emitClassAtom(spec.arg, negated, s, d)
	case opRepeatXClass:
		return b.emitXClassAtom(spec.arg, s, d)
	default:
		return false
	}
}

func (b *anchoredDFABuilder) emitRepeatedAtom(op opCode, spec repeatSpec, src, dst uint32) bool {
	if spec.max == 0 {
		b.addEps(src, dst)
		return true
	}
	cur := src
	for i := uint32(0); i < spec.min; i++ {
		if i+1 == spec.min && spec.max == spec.min {
			return b.emitSingleRepeatOp(op, spec, cur, dst)
		}
		next, ok := b.newState()
		if !ok {
			return false
		}
		if !b.emitSingleRepeatOp(op, spec, cur, next) {
			return false
		}
		cur = next
	}
	if spec.max == unboundedRepeat {
		loopSt, ok := b.newState()
		if !ok {
			return false
		}
		b.addEps(cur, dst)
		b.addEps(cur, loopSt)
		if !b.emitSingleRepeatOp(op, spec, loopSt, loopSt) {
			return false
		}
		b.addEps(loopSt, dst)
		return true
	}
	for i := spec.min; i < spec.max; i++ {
		b.addEps(cur, dst)
		if i+1 == spec.max {
			return b.emitSingleRepeatOp(op, spec, cur, dst)
		}
		next, ok := b.newState()
		if !ok {
			return false
		}
		if !b.emitSingleRepeatOp(op, spec, cur, next) {
			return false
		}
		cur = next
	}
	return true
}

func (b *anchoredDFABuilder) lowerProgRange(startPC, endPC uint32, outState uint32, inLoopBody bool) (uint32, bool) {
	prog := b.pat.prog
	if startPC > endPC || int(endPC) > len(prog) {
		return 0, false
	}
	if startPC == endPC {
		return outState, true
	}

	spanLen := int(endPC-startPC) + 1
	localStates := make([]uint32, spanLen)
	for i := range localStates {
		localStates[i] = unsetLocalNFAState
	}
	localStates[spanLen-1] = outState

	for pc := startPC; pc < endPC; {
		st, ok := b.newState()
		if !ok {
			return 0, false
		}
		localStates[pc-startPC] = st
		in := prog[pc]
		if in.Op == opLoopEnter {
			if int(in.Arg) >= len(b.pat.loops) {
				return 0, false
			}
			lp := b.pat.loops[in.Arg]
			if lp.bodyPC != pc+1 || lp.exitPC <= lp.bodyPC || lp.exitPC > endPC {
				return 0, false
			}
			if prog[lp.exitPC-1].Op != opLoopStep || prog[lp.exitPC-1].Arg != in.Arg {
				return 0, false
			}
			pc = lp.exitPC
			continue
		}
		pc++
	}

	for pc := startPC; pc < endPC; {
		src := localStates[pc-startPC]
		in := prog[pc]
		switch in.Op {
		case opNop, opCaptureStart, opCaptureEnd, opAtomicEnter, opAtomicExit:
			dst := localStates[pc+1-startPC]
			if dst == unsetLocalNFAState {
				return 0, false
			}
			b.addEps(src, dst)
			pc++

		case opJump:
			if in.Arg <= pc || in.Arg > endPC {
				return 0, false
			}
			dst := localStates[in.Arg-startPC]
			if dst == unsetLocalNFAState {
				return 0, false
			}
			b.addEps(src, dst)
			pc++

		case opSplit:
			if in.Arg <= pc || in.Arg > endPC {
				return 0, false
			}
			dst1 := localStates[pc+1-startPC]
			dst2 := localStates[in.Arg-startPC]
			if dst1 == unsetLocalNFAState || dst2 == unsetLocalNFAState {
				return 0, false
			}
			b.addEps(src, dst1)
			b.addEps(src, dst2)
			pc++

		case opByte:
			dst := localStates[pc+1-startPC]
			if !b.emitByteAtom(byte(in.Arg), (in.Flags&flagCaseless) != 0, src, dst) {
				return 0, false
			}
			pc++

		case opChar:
			dst := localStates[pc+1-startPC]
			if !b.emitCharAtom(rune(in.Arg), (in.Flags&flagCaseless) != 0, src, dst) {
				return 0, false
			}
			pc++

		case opLiteral:
			dst := localStates[pc+1-startPC]
			litOff := int(in.Arg)
			litLen := int(in.Aux)
			if litOff < 0 || litLen < 0 || litOff+litLen > len(b.pat.literals) {
				return 0, false
			}
			lit := b.pat.literals[litOff : litOff+litLen]
			caseless := (in.Flags & flagCaseless) != 0
			if b.utf && !caseless && !utf8.ValidString(lit) {
				return 0, false
			}
			cur := src
			for i := 0; i < len(lit); i++ {
				stepDst := dst
				if i+1 < len(lit) {
					var ok bool
					stepDst, ok = b.newState()
					if !ok {
						return 0, false
					}
				}
				if !b.emitByteAtom(lit[i], caseless, cur, stepDst) {
					return 0, false
				}
				cur = stepDst
			}
			if len(lit) == 0 {
				b.addEps(src, dst)
			}
			pc++

		case opAnyByte:
			if b.utf {
				return 0, false
			}
			dst := localStates[pc+1-startPC]
			b.addByteRange(src, 0x00, 0xFF, dst)
			pc++

		case opDot:
			dst := localStates[pc+1-startPC]
			if !b.emitDotAtom((in.Flags&flagDotAll) != 0, src, dst) {
				return 0, false
			}
			pc++

		case opCharProp:
			dst := localStates[pc+1-startPC]
			if !b.emitCharPropAtom(in.Aux, (in.Flags&flagNegated) != 0, src, dst) {
				return 0, false
			}
			pc++

		case opUCPProp:
			dst := localStates[pc+1-startPC]
			if !b.emitUCPPropAtom(in.Aux, uint16(in.Arg), (in.Flags&flagNegated) != 0, src, dst) {
				return 0, false
			}
			pc++

		case opClass:
			dst := localStates[pc+1-startPC]
			if !b.emitClassAtom(in.Arg, (in.Flags&flagNegated) != 0, src, dst) {
				return 0, false
			}
			pc++

		case opXClass:
			dst := localStates[pc+1-startPC]
			if !b.emitXClassAtom(in.Arg, src, dst) {
				return 0, false
			}
			pc++

		case opAnchor:
			dst := localStates[pc+1-startPC]
			switch in.Aux {
			case anchorSOL, anchorStartG:
				b.addStartAnchorEps(src, dst)
			case anchorBOL:
				if (in.Flags & flagMultiline) != 0 {
					return 0, false
				}
				b.addStartAnchorEps(src, dst)
			case anchorEOS:
				b.addEndAnchorEps(src, dst)
			case anchorEOL:
				if (in.Flags & flagMultiline) != 0 {
					return 0, false
				}
				if (in.Flags & flagDollarEndOnly) != 0 {
					b.addEndAnchorEps(src, dst)
				} else if !inLoopBody && reachesTopMatchDirectly(prog, pc+1) {
					b.addEndAnchorEps(src, dst)
				} else {
					return 0, false
				}
			case anchorEODN:
				if !inLoopBody && reachesTopMatchDirectly(prog, pc+1) {
					b.addEndAnchorEps(src, dst)
				} else {
					return 0, false
				}
			default:
				return 0, false
			}
			pc++

		case opRepeatByte, opRepeatChar, opRepeatDot, opRepeatProp, opRepeatUCPProp, opRepeatClass, opRepeatXClass:
			if int(in.Arg) >= len(b.pat.repeats) {
				return 0, false
			}
			dst := localStates[pc+1-startPC]
			if !b.emitRepeatedAtom(in.Op, b.pat.repeats[in.Arg], src, dst) {
				return 0, false
			}
			pc++

		case opLoopEnter:
			lp := b.pat.loops[in.Arg]
			dst := localStates[lp.exitPC-startPC]
			if dst == unsetLocalNFAState {
				return 0, false
			}
			if !b.emitUnrolledLoop(lp, src, dst) {
				return 0, false
			}
			pc = lp.exitPC

		default:
			return 0, false
		}
	}

	return localStates[0], true
}

func (b *anchoredDFABuilder) emitUnrolledLoop(lp loopSpec, src, dst uint32) bool {
	if lp.max == 0 {
		b.addEps(src, dst)
		return true
	}
	bodyStart := lp.bodyPC
	bodyEnd := lp.exitPC - 1

	cur := src
	for i := uint32(0); i < lp.min; i++ {
		next := dst
		if !(i+1 == lp.min && lp.max == lp.min) {
			var ok bool
			next, ok = b.newState()
			if !ok {
				return false
			}
		}
		bodyEntry, ok := b.lowerProgRange(bodyStart, bodyEnd, next, true)
		if !ok {
			return false
		}
		b.addEps(cur, bodyEntry)
		cur = next
	}

	if lp.max == unboundedRepeat {
		loopExit, ok := b.newState()
		if !ok {
			return false
		}
		bodyEntry, ok := b.lowerProgRange(bodyStart, bodyEnd, loopExit, true)
		if !ok {
			return false
		}
		b.addEps(cur, dst)
		b.addEps(cur, bodyEntry)
		b.addEps(loopExit, dst)
		b.addEps(loopExit, bodyEntry)
		return true
	}

	for i := lp.min; i < lp.max; i++ {
		b.addEps(cur, dst)
		next := dst
		if i+1 < lp.max {
			var ok bool
			next, ok = b.newState()
			if !ok {
				return false
			}
		}
		bodyEntry, ok := b.lowerProgRange(bodyStart, bodyEnd, next, true)
		if !ok {
			return false
		}
		b.addEps(cur, bodyEntry)
		cur = next
	}
	return true
}

// pruneDeadNFABranches removes byte transitions whose target NFA state cannot
// reach acceptState at position > 0 (i.e. via eps/ranges followed by eps/endEps,
// without startEps). Pre-pruning on the NFA eliminates dead branches such as
// `(?:a{70}\Az|x)` or `(?:foo\zbar|x)` before subset construction allocates DFA
// states for them.
func (b *anchoredDFABuilder) pruneDeadNFABranches() {
	n := len(b.states)
	if n == 0 {
		return
	}
	revEpsEnd := make([][]uint32, n)
	revStep := make([][]uint32, n)
	for u := 0; u < n; u++ {
		su := uint32(u)
		st := &b.states[u]
		for _, v := range st.eps {
			revEpsEnd[v] = append(revEpsEnd[v], su)
			revStep[v] = append(revStep[v], su)
		}
		for _, v := range st.endEps {
			revEpsEnd[v] = append(revEpsEnd[v], su)
		}
		for _, rg := range st.ranges {
			revStep[rg.to] = append(revStep[rg.to], su)
		}
	}

	liveAfterByte := make([]bool, n)
	q := make([]uint32, 0, n)
	liveAfterByte[b.acceptState] = true
	q = append(q, b.acceptState)
	for head := 0; head < len(q); head++ {
		u := q[head]
		for _, p := range revEpsEnd[u] {
			if !liveAfterByte[p] {
				liveAfterByte[p] = true
				q = append(q, p)
			}
		}
	}
	for head := 0; head < len(q); head++ {
		u := q[head]
		for _, p := range revStep[u] {
			if !liveAfterByte[p] {
				liveAfterByte[p] = true
				q = append(q, p)
			}
		}
	}

	for u := 0; u < n; u++ {
		rgs := b.states[u].ranges
		w := 0
		for _, rg := range rgs {
			if liveAfterByte[rg.to] {
				rgs[w] = rg
				w++
			}
		}
		b.states[u].ranges = rgs[:w]
	}
}

// canonicalizeStateRanges sorts and coalesces adjacent byte intervals targeting
// the same NFA state so bisimilar intermediate UTF-8 states produce identical
// range signatures.
func canonicalizeStateRanges(rgs []nfaByteRange) []nfaByteRange {
	if len(rgs) <= 1 {
		return rgs
	}
	slices.SortFunc(rgs, func(a, b nfaByteRange) int {
		if a.to != b.to {
			if a.to < b.to {
				return -1
			}
			return 1
		}
		if a.lo != b.lo {
			return int(a.lo) - int(b.lo)
		}
		return int(a.hi) - int(b.hi)
	})
	w := 0
	for i := 0; i < len(rgs); i++ {
		cur := rgs[i]
		if w > 0 && rgs[w-1].to == cur.to && int(rgs[w-1].hi)+1 >= int(cur.lo) {
			if cur.hi > rgs[w-1].hi {
				rgs[w-1].hi = cur.hi
			}
			continue
		}
		rgs[w] = cur
		w++
	}
	return rgs[:w]
}

// mergeIsomorphicRangeStates collapses epsilon-free intermediate NFA states
// (such as UTF-8 continuation states in \p{Ll}) bottom-up when they have
// identical outgoing byte-range transitions, shrinking fragmented Unicode
// properties to their minimal UTF-8 suffix DAWG before subset construction.
func (b *anchoredDFABuilder) mergeIsomorphicRangeStates(entrySt uint32) uint32 {
	n := len(b.states)
	if n <= 2 {
		return entrySt
	}
	for u := 0; u < n; u++ {
		b.states[u].ranges = canonicalizeStateRanges(b.states[u].ranges)
	}

	remap := make([]uint32, n)
	var sigBuf []byte
	for pass := 0; pass < 4; pass++ {
		for i := 0; i < n; i++ {
			remap[i] = uint32(i)
		}
		sigMap := make(map[string]uint32, 64)
		changed := false
		for u := 0; u < n; u++ {
			if uint32(u) == b.acceptState {
				continue
			}
			st := &b.states[u]
			if len(st.eps) != 0 || len(st.startEps) != 0 || len(st.endEps) != 0 || len(st.ranges) == 0 {
				continue
			}
			need := len(st.ranges) * 6
			if cap(sigBuf) < need {
				sigBuf = make([]byte, need)
			}
			sb := sigBuf[:need]
			off := 0
			for _, rg := range st.ranges {
				sb[off] = rg.lo
				sb[off+1] = rg.hi
				sb[off+2] = byte(rg.to)
				sb[off+3] = byte(rg.to >> 8)
				sb[off+4] = byte(rg.to >> 16)
				sb[off+5] = byte(rg.to >> 24)
				off += 6
			}
			if canon, exists := sigMap[string(sb)]; exists {
				remap[u] = canon
				changed = true
			} else {
				sigMap[string(sb)] = uint32(u)
			}
		}
		if !changed {
			break
		}
		entrySt = remap[entrySt]
		for u := 0; u < n; u++ {
			if remap[u] != uint32(u) {
				b.states[u].ranges = nil
				continue
			}
			st := &b.states[u]
			for i := range st.eps {
				st.eps[i] = remap[st.eps[i]]
			}
			for i := range st.startEps {
				st.startEps[i] = remap[st.startEps[i]]
			}
			for i := range st.endEps {
				st.endEps[i] = remap[st.endEps[i]]
			}
			for i := range st.ranges {
				st.ranges[i].to = remap[st.ranges[i].to]
			}
			st.ranges = canonicalizeStateRanges(st.ranges)
		}
	}
	return entrySt
}

func (b *anchoredDFABuilder) determinize(entryNFA uint32, maxStates int) (*AnchoredByteDFA, bool) {
	numNFA := len(b.states)
	seenGen := make([]uint32, numNFA)
	var curGen uint32
	stack := make([]uint32, 0, 64)

	epsClosure := func(seeds []uint32, allowStart, allowEnd bool, dst []uint32) ([]uint32, bool) {
		curGen++
		gen := curGen
		out := dst[:0]
		stk := stack[:0]
		reachesAccept := false
		for _, s := range seeds {
			if seenGen[s] != gen {
				seenGen[s] = gen
				out = append(out, s)
				stk = append(stk, s)
			}
		}
		for len(stk) > 0 {
			u := stk[len(stk)-1]
			stk = stk[:len(stk)-1]
			if u == b.acceptState {
				reachesAccept = true
			}
			st := &b.states[u]
			for _, v := range st.eps {
				if seenGen[v] != gen {
					seenGen[v] = gen
					out = append(out, v)
					stk = append(stk, v)
				}
			}
			if allowStart {
				for _, v := range st.startEps {
					if seenGen[v] != gen {
						seenGen[v] = gen
						out = append(out, v)
						stk = append(stk, v)
					}
				}
			}
			if allowEnd {
				for _, v := range st.endEps {
					if seenGen[v] != gen {
						seenGen[v] = gen
						out = append(out, v)
						stk = append(stk, v)
					}
				}
			}
		}
		slices.Sort(out)
		return out, reachesAccept
	}

	canAccept := func(set []uint32, allowStart bool) bool {
		curGen++
		gen := curGen
		stk := stack[:0]
		for _, s := range set {
			if s == b.acceptState {
				return true
			}
			if seenGen[s] != gen {
				seenGen[s] = gen
				stk = append(stk, s)
			}
		}
		for len(stk) > 0 {
			u := stk[len(stk)-1]
			stk = stk[:len(stk)-1]
			st := &b.states[u]
			for _, v := range st.eps {
				if v == b.acceptState {
					return true
				}
				if seenGen[v] != gen {
					seenGen[v] = gen
					stk = append(stk, v)
				}
			}
			if allowStart {
				for _, v := range st.startEps {
					if v == b.acceptState {
						return true
					}
					if seenGen[v] != gen {
						seenGen[v] = gen
						stk = append(stk, v)
					}
				}
			}
			for _, v := range st.endEps {
				if v == b.acceptState {
					return true
				}
				if seenGen[v] != gen {
					seenGen[v] = gen
					stk = append(stk, v)
				}
			}
		}
		return false
	}

	rootClosure, _ := epsClosure([]uint32{entryNFA}, true, false, nil)
	if len(rootClosure) == 0 {
		return emptyAnchoredByteDFA(), true
	}
	rootHasEdges := false
	for _, q := range rootClosure {
		if len(b.states[q].ranges) > 0 {
			rootHasEdges = true
			break
		}
	}
	if !rootHasEdges && !canAccept(rootClosure, true) {
		return emptyAnchoredByteDFA(), true
	}

	initCap := min(maxStates, 32)
	rawSets := make([][]uint32, 1, initCap) // 0 = deadState
	setArena := make([]uint32, 0, initCap*4)
	rawAccept := make([]bool, 1, initCap)
	rawTrans := make([]uint32, 256, initCap*256)
	var zeroTrans [256]uint32
	stateMap := make(map[string]uint32, initCap)
	var keyBuf []byte

	encodeKey := func(set []uint32, atStart bool) []byte {
		maxNeed := 1 + len(set)*5
		if cap(keyBuf) < maxNeed {
			keyBuf = make([]byte, maxNeed)
		}
		kb := keyBuf[:1]
		if atStart {
			kb[0] = 1
		} else {
			kb[0] = 0
		}
		var prev uint32
		for _, v := range set {
			d := v - prev
			prev = v
			for d >= 0x80 {
				kb = append(kb, byte(d)|0x80)
				d >>= 7
			}
			kb = append(kb, byte(d))
		}
		return kb
	}

	internState := func(set []uint32, atStart bool) (uint32, bool) {
		if len(set) == 0 {
			return anchoredDFADeadState, true
		}
		kb := encodeKey(set, atStart)
		if id, exists := stateMap[string(kb)]; exists {
			return id, true
		}
		if len(rawSets) >= maxStates {
			return 0, false
		}
		id := uint32(len(rawSets))
		arenaStart := len(setArena)
		setArena = append(setArena, set...)
		cloned := setArena[arenaStart:len(setArena):len(setArena)]
		rawSets = append(rawSets, cloned)
		rawAccept = append(rawAccept, canAccept(cloned, atStart))
		rawTrans = append(rawTrans, zeroTrans[:]...)
		stateMap[string(kb)] = id
		return id, true
	}

	rawRoot, ok := internState(rootClosure, true)
	if !ok {
		return nil, false
	}

	var rawTargets []uint32
	var nextSetBuf []uint32
	for workIdx := 1; workIdx < len(rawSets); workIdx++ {
		curSet := rawSets[workIdx]
		var isSplit [257]bool
		hasAnyRange := false
		for _, q := range curSet {
			for _, rg := range b.states[q].ranges {
				isSplit[int(rg.lo)] = true
				isSplit[int(rg.hi)+1] = true
				hasAnyRange = true
			}
		}
		if !hasAnyRange {
			continue
		}

		transBase := workIdx << 8
		for c := 0; c < 256; {
			cEnd := c
			for cEnd+1 < 256 && !isSplit[cEnd+1] {
				cEnd++
			}
			rawTargets = rawTargets[:0]
			bc := byte(c)
			for _, q := range curSet {
				for _, rg := range b.states[q].ranges {
					if rg.lo <= bc && bc <= rg.hi {
						rawTargets = append(rawTargets, rg.to)
					}
				}
			}
			if len(rawTargets) > 0 {
				var targetID uint32
				nextSetBuf, _ = epsClosure(rawTargets, false, false, nextSetBuf)
				targetID, ok = internState(nextSetBuf, false)
				if !ok {
					return nil, false
				}
				if targetID != anchoredDFADeadState {
					for fill := c; fill <= cEnd; fill++ {
						rawTrans[transBase+fill] = targetID
					}
				}
			}
			c = cEnd + 1
		}
	}

	finalCount := len(rawSets)
	firstOutByte := make([]uint16, finalCount)
	firstOutByte[0] = noAnchoredOutByte
	dfa := &AnchoredByteDFA{
		trans:          rawTrans,
		accept:         make([]uint64, (finalCount+63)>>6),
		outMask:        make([][4]uint64, finalCount),
		firstOutByte:   firstOutByte,
		minSuffixSteps: make([]uint32, finalCount),
		root:           rawRoot,
		numStates:      finalCount,
	}
	for s := 1; s < finalCount; s++ {
		if rawAccept[s] {
			dfa.accept[s>>6] |= uint64(1) << (uint(s) & 63)
		}
		srcBase := s << 8
		var mask [4]uint64
		fb := noAnchoredOutByte
		for c := 0; c < 256; c++ {
			if rawTrans[srcBase+c] != anchoredDFADeadState {
				mask[c>>6] |= uint64(1) << (uint(c) & 63)
				if fb == noAnchoredOutByte {
					fb = uint16(c)
				}
			}
		}
		dfa.outMask[s] = mask
		dfa.firstOutByte[s] = fb
	}
	dfa.populateMinSuffixSteps()
	return dfa, true
}

func emptyAnchoredByteDFA() *AnchoredByteDFA {
	return &AnchoredByteDFA{
		trans:          make([]uint32, 256),
		accept:         make([]uint64, 1),
		outMask:        make([][4]uint64, 1),
		firstOutByte:   []uint16{noAnchoredOutByte},
		minSuffixSteps: make([]uint32, 1),
		root:           anchoredDFADeadState,
		numStates:      1,
	}
}
