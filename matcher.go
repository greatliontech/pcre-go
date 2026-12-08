package pcre

import (
	"context"
	"fmt"

	"github.com/greatliontech/pcre-go/internal/strategy"
)

// Matcher is a caller-owned, non-concurrent reusable matching handle bound to a
// compiled [Pattern], [ExecPolicy], and [MatchConfig].
//
// Constructing a Matcher via [Pattern.NewMatcher] validates the pattern,
// execution policy, non-negative starting offset, and offset-limit settings once,
// owns dedicated VM scratch storage, and retains any [MatchConfig.LinearFallback]
// DFA workspace across calls so steady-state [Matcher.Matches],
// [Matcher.MatchesBytes], [Matcher.Find], and [Matcher.FindBytes] calls execute
// with fresh per-call resource accounting, zero sync.Pool traffic, and zero heap
// allocations (when captures fit inline and [MatchConfig.CopyMatchedSubject] is
// false).
//
// A Matcher must not be copied after creation or used concurrently across
// goroutines (including reentrant calls from inside a [CalloutHandler]). Create
// one Matcher per worker goroutine.
type Matcher struct {
	noCopy             noCopy
	pat                *Pattern
	eff                effectiveExecLimits
	effMatchOpts       matchOption
	startOffset        int
	offsetLimit        OptInt
	callout            CalloutHandler
	zeroLimitErr       error
	dfaWS              *DFAWorkspace
	sc                 vmScratch
	needsUTF8Check     bool
	canPureLiteralFast bool
	pureLitBaseFits    bool
	fastNoCheckLiteral bool
	inUse              bool
}

// NewMatcher validates p, policy, and cfg once and returns a reusable [Matcher]
// owning dedicated execution scratch storage for p.
func (p *Pattern) NewMatcher(policy ExecPolicy, cfg MatchConfig) (*Matcher, error) {
	if err := validatePatternAndPolicy(p, policy); err != nil {
		return nil, err
	}
	if cfg.StartOffset < 0 {
		return nil, &ConfigError{
			Kind:    ConfigErrorInvalidOffset,
			Offset:  cfg.StartOffset,
			Message: fmt.Sprintf("StartOffset %d must be non-negative", cfg.StartOffset),
		}
	}
	if cfg.OffsetLimit.IsSet() {
		if err := validateOffsetLimit(p, cfg.OffsetLimit); err != nil {
			return nil, err
		}
	}

	effMatchOpts := cfg.toInternalMask() | p.patMatchOpts
	eff := computeEffectiveExecLimits(policy, p.patLimits)
	zeroLimitErr := checkInitialZeroLimits(PhaseMatch, eff)

	needsUTF8Check := (p.effOpts&optUTF) != 0 &&
		(p.effOpts&optMatchInvalidUTF) == 0 &&
		(effMatchOpts&matchNoUTFCheck) == 0
	canPureLiteralFast := p.canRunPureLiteralFast(effMatchOpts, strategy.Auto)
	pureLitBaseFits := !eff.memLimited || p.baseMem <= eff.maxMem

	m := &Matcher{
		pat:                p,
		eff:                eff,
		effMatchOpts:       effMatchOpts,
		startOffset:        cfg.StartOffset,
		offsetLimit:        cfg.OffsetLimit,
		callout:            cfg.Callout,
		zeroLimitErr:       zeroLimitErr,
		needsUTF8Check:     needsUTF8Check,
		canPureLiteralFast: canPureLiteralFast,
		pureLitBaseFits:    pureLitBaseFits,
		fastNoCheckLiteral: zeroLimitErr == nil && !needsUTF8Check && canPureLiteralFast && pureLitBaseFits,
	}

	skipEagerScratch := canPureLiteralFast && (!eff.workLimited || eff.maxWork >= 256)
	if zeroLimitErr == nil && !skipEagerScratch && pureLitBaseFits {
		m.initVMScratch()
	}

	return m, nil
}

func (m *Matcher) initVMScratch() {
	p := m.pat
	numGroups := int(p.captureCount) + 1
	numLoops := int(p.loopCount)
	numSR := int(p.scriptRunCount)

	m.sc.captures = make([]Span, numGroups)
	for i := range m.sc.captures {
		m.sc.captures[i] = UnsetSpan()
	}
	m.sc.groupStarts = make([]int, numGroups)
	for i := range m.sc.groupStarts {
		m.sc.groupStarts[i] = -1
	}
	if numLoops > 0 {
		m.sc.loopCounts = make([]uint32, numLoops)
		m.sc.loopLastPos = make([]int, numLoops)
		for i := range m.sc.loopLastPos {
			m.sc.loopLastPos[i] = -1
		}
	}
	if numSR > 0 {
		m.sc.scriptRuns = make([]int, numSR)
		for i := range m.sc.scriptRuns {
			m.sc.scriptRuns[i] = -1
		}
	}
	if m.callout != nil {
		m.sc.calloutState = new(calloutFrameState)
	}

	offsetLim, hasOffLim := m.offsetLimit.Get()
	vm := &m.sc.vm
	vm.pat = p
	vm.matchOpts = m.effMatchOpts
	vm.startOff = m.startOffset
	vm.offsetLim = offsetLim
	vm.hasOffLim = hasOffLim
	vm.sc = &m.sc
	vm.calloutHandler = m.callout
	vm.calloutState = m.sc.calloutState
	vm.activeMark = -1
	vm.undoEpoch = 1
}

func (m *Matcher) allocatedBaseMem() uint64 {
	if m.sc.captures != nil {
		return m.pat.baseMem
	}
	return 0
}

// Pattern returns the compiled [*Pattern] bound to m, or nil if m is nil or uninitialized.
func (m *Matcher) Pattern() *Pattern {
	if m == nil {
		return nil
	}
	return m.pat
}

// Matches reports whether m's pattern matches subject under m's bound policy and
// configuration without constructing a returned [Match] value.
func (m *Matcher) Matches(ctx context.Context, subject string) (bool, error) {
	return m.runMatchString(ctx, subject, nil)
}

// MatchesBytes reports whether m's pattern matches subject byte slice under m's
// bound policy and configuration without constructing a returned [Match] value.
func (m *Matcher) MatchesBytes(ctx context.Context, subject []byte) (bool, error) {
	return m.runMatchBytes(ctx, subject, nil)
}

// Find returns the first [Match] of m's pattern in subject under m's bound
// policy and configuration.
func (m *Matcher) Find(ctx context.Context, subject string) (res Match, ok bool, err error) {
	ok, err = m.runMatchString(ctx, subject, &res)
	return
}

// FindBytes returns the first [Match] of m's pattern in subject byte slice
// under m's bound policy and configuration.
func (m *Matcher) FindBytes(ctx context.Context, subject []byte) (res Match, ok bool, err error) {
	ok, err = m.runMatchBytes(ctx, subject, &res)
	return
}

func (m *Matcher) runMatchString(ctx context.Context, subject string, dst *Match) (bool, error) {
	subj := newStringSubject(subject)
	return m.runMatch(ctx, &subj, dst)
}

func (m *Matcher) runMatchBytes(ctx context.Context, subject []byte, dst *Match) (bool, error) {
	subj := newBytesSubject(subject)
	return m.runMatch(ctx, &subj, dst)
}

const maxMatcherScratchBytes = 4 << 20

func (m *Matcher) finishCall() {
	sc := &m.sc
	if m.callout != nil && sc.calloutState != nil {
		*sc.calloutState = calloutFrameState{gen: sc.calloutState.gen}
	}
	sc.vm.ctx = nil
	sc.vm.subj = subjectView{}
	sc.vm.budget.ctx = nil
	sc.resetDynamicSlices()
	if sc.dynamicLiveBytes() > maxMatcherScratchBytes {
		sc.dropDynamicSlices()
	}
	if m.dfaWS.retainedBytes() > maxMatcherScratchBytes {
		m.dfaWS = nil
	}
	m.inUse = false
}

func (m *Matcher) canNilBudgetPureLiteral(dst *Match) bool {
	return !m.eff.memLimited ||
		(m.pureLitBaseFits &&
			(dst == nil || (m.effMatchOpts&matchCopyMatchedSubject) == 0) &&
			m.sc.dynamicLiveBytes() == 0 &&
			m.dfaWS == nil)
}

func (m *Matcher) runMatch(ctx context.Context, subjPtr *subjectView, dst *Match) (bool, error) {
	if m == nil || m.pat == nil {
		return false, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Message: "Matcher is nil or uninitialized; use Pattern.NewMatcher",
		}
	}
	if m.inUse {
		return false, &ConfigError{
			Kind:    ConfigErrorInvalidOption,
			Message: "Matcher is already in use by an active match call",
		}
	}

	subj := *subjPtr
	subjLen := subj.len()
	if m.fastNoCheckLiteral &&
		isSentinelContext(ctx) &&
		m.startOffset <= subjLen &&
		m.pat.pureLiteralFitsExecLimits(subjLen, &m.eff, 0, 0) &&
		m.canNilBudgetPureLiteral(dst) {
		return m.pat.runPureLiteralFast(subj, nil, m.effMatchOpts, m.startOffset, m.offsetLimit, dst)
	}

	var cctx context.Context
	forced := strategy.Auto
	if !isSentinelContext(ctx) {
		var err error
		cctx, forced, err = unwrapMatchContext(ctx)
		if err != nil {
			return false, err
		}
	}

	if m.startOffset > subjLen {
		return false, validateStartOffset(m.startOffset, subjLen)
	}
	if m.zeroLimitErr != nil {
		return false, m.zeroLimitErr
	}

	if !m.needsUTF8Check && m.canPureLiteralFast && cctx == nil &&
		(forced == strategy.Auto || forced == strategy.Literal) &&
		m.pat.pureLiteralFitsExecLimits(subjLen, &m.eff, 0, 0) {
		if m.canNilBudgetPureLiteral(dst) {
			return m.pat.runPureLiteralFast(subj, nil, m.effMatchOpts, m.startOffset, m.offsetLimit, dst)
		}
		litBudget := execBudget{
			phase:     PhaseMatch,
			eff:       m.eff,
			baseMem:   m.allocatedBaseMem(),
			sc:        &m.sc,
			idleDFAWS: &m.dfaWS,
			unlimited: true,
		}
		return m.pat.runPureLiteralFast(subj, &litBudget, m.effMatchOpts, m.startOffset, m.offsetLimit, dst)
	}

	budget := execBudget{
		ctx:       cctx,
		phase:     PhaseMatch,
		eff:       m.eff,
		baseMem:   m.allocatedBaseMem(),
		sc:        &m.sc,
		idleDFAWS: &m.dfaWS,
		unlimited: cctx == nil && !m.eff.workLimited,
		forced:    forced,
	}

	var checkSubjOff int
	if m.needsUTF8Check {
		var err error
		checkSubjOff, err = validateSubjectUTF8Entry(m.pat, subj, m.startOffset, m.effMatchOpts, &budget)
		if err != nil {
			return false, err
		}
	}

	if m.canPureLiteralFast && cctx == nil &&
		(forced == strategy.Auto || forced == strategy.Literal) &&
		m.pat.pureLiteralFitsExecLimits(subjLen, &m.eff, budget.workUsed, budget.scanTicks) {
		return m.pat.runPureLiteralFast(subj, &budget, m.effMatchOpts, m.startOffset, m.offsetLimit, dst)
	}

	if m.sc.captures == nil {
		if m.eff.memLimited {
			if err := budget.checkCanAllocate(m.pat.baseMem, "execution memory limit exceeded by initial match frame"); err != nil {
				return false, err
			}
		}
		m.initVMScratch()
		budget.baseMem = m.pat.baseMem
	} else if m.eff.memLimited {
		if err := budget.checkCanAllocate(0, "execution memory limit exceeded by initial match frame"); err != nil {
			return false, err
		}
	}

	sc := &m.sc
	vm := &sc.vm
	vm.budget = budget
	vm.ctx = cctx
	vm.subj = subj
	vm.matchOpts = m.effMatchOpts
	vm.startOff = m.startOffset
	vm.checkSubjOff = checkSubjOff
	vm.activeMark = -1
	vm.forced = forced
	vm.nextUndoEpoch()
	vm.vmRunState = vmRunState{}

	needSpan := dst != nil
	m.inUse = true
	if m.callout != nil || cctx != nil {
		defer m.finishCall()
		_, matched, err := vm.searchWithFallback(m.startOffset, m.effMatchOpts, dst, needSpan, &m.dfaWS)
		return matched, err
	}
	_, matched, err := vm.searchWithFallback(m.startOffset, m.effMatchOpts, dst, needSpan, &m.dfaWS)
	m.finishCall()
	return matched, err
}
