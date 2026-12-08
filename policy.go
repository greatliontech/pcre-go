package pcre

import (
	"context"
	"errors"

	"github.com/greatliontech/pcre-go/internal/strategy"
)

const (
	wordBytes uint64 = 4 << (^uintptr(0) >> 63)
	maxUint64 uint64 = ^uint64(0)
	maxInt    int    = int(^uint(0) >> 1)
)

// Default resource bounds for [DefaultCompilePolicy] and [DefaultExecPolicy].
// Work steps measure engine-controlled compilation and execution steps rather
// than raw PCRE2 match() entries, [DefaultMaxExecDepth] bounds active
// backtracking frames to a safe production default (10,000), and
// [DefaultMaxExecMemoryBytes] bounds live engine-owned execution memory to
// 20,000 KiB.
const (
	// DefaultMaxCompileWork is the default maximum compilation work-step budget
	// (1,000,000) used by [DefaultCompilePolicy].
	DefaultMaxCompileWork uint64 = 1_000_000
	// DefaultMaxCompileMemoryBytes is the default maximum deterministic
	// compilation memory budget in bytes (16 MiB) used by [DefaultCompilePolicy].
	DefaultMaxCompileMemoryBytes uint64 = 16 << 20
	// DefaultMaxParensNest is the default maximum parentheses nesting depth
	// (250, matching upstream PCRE2's default PARENS_NEST_LIMIT) used by
	// [DefaultCompilePolicy] and [UnlimitedCompilePolicy].
	DefaultMaxParensNest uint32 = 250

	// DefaultMaxExecWork is the default maximum execution work-step budget
	// (10,000,000) used by [DefaultExecPolicy].
	DefaultMaxExecWork uint64 = 10_000_000
	// DefaultMaxExecDepth is the default maximum active backtracking frame
	// depth (10,000) used by [DefaultExecPolicy].
	DefaultMaxExecDepth uint64 = 10_000
	// DefaultMaxExecMemoryBytes is the default maximum live engine-owned
	// execution memory budget in bytes (20,000 KiB) used by [DefaultExecPolicy].
	DefaultMaxExecMemoryBytes uint64 = 20_000 * 1024
)

// Limit represents a resource bound that is either explicitly bounded to a
// maximum value (BoundedLimit) or explicitly unbounded (UnlimitedLimit).
// A zero-value Limit is uninitialized and rejected by NewCompilePolicy and
// NewExecPolicy with a *ConfigError.
type Limit[T uint32 | uint64] struct {
	max       T
	unlimited bool
	set       bool
}

// BoundedLimit returns a Limit bounded to max (including 0, which enforces a
// zero budget).
func BoundedLimit[T uint32 | uint64](max T) Limit[T] {
	return Limit[T]{max: max, set: true}
}

// UnlimitedLimit returns an unbounded Limit.
func UnlimitedLimit[T uint32 | uint64]() Limit[T] {
	return Limit[T]{unlimited: true, set: true}
}

// IsSet reports whether l was constructed via BoundedLimit or UnlimitedLimit.
func (l Limit[T]) IsSet() bool {
	return l.set
}

// IsUnlimited reports whether l is an unbounded limit constructed via UnlimitedLimit.
func (l Limit[T]) IsUnlimited() bool {
	return l.set && l.unlimited
}

// Max returns the maximum bound and true when l was constructed via
// BoundedLimit, or (0, false) when l is uninitialized or unlimited.
func (l Limit[T]) Max() (T, bool) {
	if !l.set || l.unlimited {
		return 0, false
	}
	return l.max, true
}

// CompilePolicyLimits specifies the compilation resource bounds for [NewCompilePolicy].
// Every field must be explicitly initialized with [BoundedLimit] or [UnlimitedLimit].
type CompilePolicyLimits struct {
	// MaxWork bounds deterministic parsing, analysis, and code-generation work steps.
	MaxWork Limit[uint64]
	// MaxMemoryBytes bounds structural byte capacity across intermediate and
	// compiled pattern structures.
	MaxMemoryBytes Limit[uint64]
	// MaxParensNest bounds parentheses nesting depth (may be further tightened
	// per call by [CompileConfig.ParensNestLimit], and never exceeds the hard
	// compiler ceiling of 32768 reported as [CompileErrParenthesesNestedTooDeeply]).
	MaxParensNest Limit[uint32]
}

// CompilePolicy is an immutable compilation resource policy governing maximum
// compilation work steps, structural compilation memory bytes, and parentheses
// nesting depth. A zero-value CompilePolicy is uninitialized and rejected by
// Compile and CompileBytes with a *ConfigError.
type CompilePolicy struct {
	initialized         bool
	maxWork             uint64
	maxMemoryBytes      uint64
	maxParensNest       uint32
	unlimitedWork       bool
	unlimitedMemory     bool
	unlimitedParensNest bool
}

// DefaultCompilePolicy returns an initialized CompilePolicy with conservative
// default compilation bounds (1,000,000 work steps, 16 MiB memory, 250 parens depth).
func DefaultCompilePolicy() CompilePolicy {
	return CompilePolicy{
		initialized:    true,
		maxWork:        DefaultMaxCompileWork,
		maxMemoryBytes: DefaultMaxCompileMemoryBytes,
		maxParensNest:  DefaultMaxParensNest,
	}
}

// UnlimitedCompilePolicy returns an initialized [CompilePolicy] with unlimited
// compilation work and memory budgets while retaining [DefaultMaxParensNest]
// (250) as the parentheses nesting ceiling to match upstream PCRE2 defaults.
// To allow deeper parentheses nesting, construct a policy via [NewCompilePolicy]
// with a larger [BoundedLimit] or [UnlimitedLimit] on [CompilePolicyLimits.MaxParensNest].
func UnlimitedCompilePolicy() CompilePolicy {
	return CompilePolicy{
		initialized:     true,
		maxParensNest:   DefaultMaxParensNest,
		unlimitedWork:   true,
		unlimitedMemory: true,
	}
}

// NewCompilePolicy constructs an initialized CompilePolicy from limits.
func NewCompilePolicy(limits CompilePolicyLimits) (CompilePolicy, error) {
	if !limits.MaxWork.IsSet() || !limits.MaxMemoryBytes.IsSet() || !limits.MaxParensNest.IsSet() {
		return CompilePolicy{}, &ConfigError{
			Kind:    ConfigErrorInvalidPolicy,
			Message: "CompilePolicyLimits has uninitialized Limit field; use BoundedLimit or UnlimitedLimit",
		}
	}
	return CompilePolicy{
		initialized:         true,
		maxWork:             limits.MaxWork.max,
		maxMemoryBytes:      limits.MaxMemoryBytes.max,
		maxParensNest:       limits.MaxParensNest.max,
		unlimitedWork:       limits.MaxWork.unlimited,
		unlimitedMemory:     limits.MaxMemoryBytes.unlimited,
		unlimitedParensNest: limits.MaxParensNest.unlimited,
	}, nil
}

// IsInitialized reports whether p was constructed via DefaultCompilePolicy,
// UnlimitedCompilePolicy, or NewCompilePolicy.
func (p CompilePolicy) IsInitialized() bool {
	return p.initialized
}

// Limits returns a copy of the policy's configured compilation limits.
func (p CompilePolicy) Limits() CompilePolicyLimits {
	if !p.initialized {
		return CompilePolicyLimits{}
	}
	work := BoundedLimit(p.maxWork)
	if p.unlimitedWork {
		work = UnlimitedLimit[uint64]()
	}
	mem := BoundedLimit(p.maxMemoryBytes)
	if p.unlimitedMemory {
		mem = UnlimitedLimit[uint64]()
	}
	parens := BoundedLimit(p.maxParensNest)
	if p.unlimitedParensNest {
		parens = UnlimitedLimit[uint32]()
	}
	return CompilePolicyLimits{
		MaxWork:        work,
		MaxMemoryBytes: mem,
		MaxParensNest:  parens,
	}
}

// ExecPolicyLimits specifies the execution resource bounds for [NewExecPolicy].
// Every field must be explicitly initialized with [BoundedLimit] or [UnlimitedLimit].
type ExecPolicyLimits struct {
	// MaxWork bounds engine-controlled execution steps (match_limit).
	MaxWork Limit[uint64]
	// MaxDepth bounds active backtracking or recursion frame depth (depth_limit).
	MaxDepth Limit[uint64]
	// MaxMemoryBytes bounds live engine-owned execution and output memory in
	// bytes (heap_limit).
	MaxMemoryBytes Limit[uint64]
}

// ExecPolicy is an immutable execution resource policy governing maximum
// execution work steps (match_limit), backtracking frame depth (depth_limit),
// and live engine-owned execution memory bytes (heap_limit). A zero-value
// ExecPolicy is uninitialized and rejected by all execution operations with a
// *ConfigError.
type ExecPolicy struct {
	initialized     bool
	maxWork         uint64
	maxDepth        uint64
	maxMemoryBytes  uint64
	unlimitedWork   bool
	unlimitedDepth  bool
	unlimitedMemory bool
}

// DefaultExecPolicy returns an initialized ExecPolicy with safe default
// execution bounds (10,000,000 engine work steps, 10,000 active backtracking
// frames, and 20,000 KiB live engine-owned memory).
func DefaultExecPolicy() ExecPolicy {
	return ExecPolicy{
		initialized:    true,
		maxWork:        DefaultMaxExecWork,
		maxDepth:       DefaultMaxExecDepth,
		maxMemoryBytes: DefaultMaxExecMemoryBytes,
	}
}

// UnlimitedExecPolicy returns an initialized ExecPolicy with unlimited work,
// depth, and memory bounds (subject still to any pattern-embedded (*LIMIT_*)
// directives).
func UnlimitedExecPolicy() ExecPolicy {
	return ExecPolicy{
		initialized:     true,
		unlimitedWork:   true,
		unlimitedDepth:  true,
		unlimitedMemory: true,
	}
}

// NewExecPolicy constructs an initialized ExecPolicy from limits.
func NewExecPolicy(limits ExecPolicyLimits) (ExecPolicy, error) {
	if !limits.MaxWork.IsSet() || !limits.MaxDepth.IsSet() || !limits.MaxMemoryBytes.IsSet() {
		return ExecPolicy{}, &ConfigError{
			Kind:    ConfigErrorInvalidPolicy,
			Message: "ExecPolicyLimits has uninitialized Limit field; use BoundedLimit or UnlimitedLimit",
		}
	}
	return ExecPolicy{
		initialized:     true,
		maxWork:         limits.MaxWork.max,
		maxDepth:        limits.MaxDepth.max,
		maxMemoryBytes:  limits.MaxMemoryBytes.max,
		unlimitedWork:   limits.MaxWork.unlimited,
		unlimitedDepth:  limits.MaxDepth.unlimited,
		unlimitedMemory: limits.MaxMemoryBytes.unlimited,
	}, nil
}

// IsInitialized reports whether p was constructed via DefaultExecPolicy,
// UnlimitedExecPolicy, or NewExecPolicy.
func (p ExecPolicy) IsInitialized() bool {
	return p.initialized
}

// Limits returns a copy of the policy's configured execution limits.
func (p ExecPolicy) Limits() ExecPolicyLimits {
	if !p.initialized {
		return ExecPolicyLimits{}
	}
	work := BoundedLimit(p.maxWork)
	if p.unlimitedWork {
		work = UnlimitedLimit[uint64]()
	}
	depth := BoundedLimit(p.maxDepth)
	if p.unlimitedDepth {
		depth = UnlimitedLimit[uint64]()
	}
	mem := BoundedLimit(p.maxMemoryBytes)
	if p.unlimitedMemory {
		mem = UnlimitedLimit[uint64]()
	}
	return ExecPolicyLimits{
		MaxWork:        work,
		MaxDepth:       depth,
		MaxMemoryBytes: mem,
	}
}

type effectiveExecLimits struct {
	maxWork      uint64
	workLimited  bool
	workFromPat  bool
	maxDepth     uint64
	depthLimited bool
	depthFromPat bool
	maxMem       uint64
	memLimited   bool
	memFromPat   bool
}

func computePolicyExecLimits(pol ExecPolicy) effectiveExecLimits {
	if pol.unlimitedWork && pol.unlimitedDepth && pol.unlimitedMemory {
		return effectiveExecLimits{}
	}
	return effectiveExecLimits{
		maxWork:      pol.maxWork,
		workLimited:  !pol.unlimitedWork,
		maxDepth:     pol.maxDepth,
		depthLimited: !pol.unlimitedDepth,
		maxMem:       pol.maxMemoryBytes,
		memLimited:   !pol.unlimitedMemory,
	}
}

func computeEffectiveExecLimits(pol ExecPolicy, patLimits PatternLimits) effectiveExecLimits {
	eff := computePolicyExecLimits(pol)
	if matchLim, ok := patLimits.MatchLimit(); ok {
		patWork := uint64(matchLim)
		if !eff.workLimited || patWork < eff.maxWork {
			eff.workLimited = true
			eff.maxWork = patWork
			eff.workFromPat = true
		}
	}
	if depthLim, ok := patLimits.DepthLimit(); ok {
		patDepth := uint64(depthLim)
		if !eff.depthLimited || patDepth < eff.maxDepth {
			eff.depthLimited = true
			eff.maxDepth = patDepth
			eff.depthFromPat = true
		}
	}
	if heapLim, ok := patLimits.HeapLimitKiB(); ok {
		patMem := uint64(heapLim) * 1024
		if !eff.memLimited || patMem < eff.maxMem {
			eff.memLimited = true
			eff.maxMem = patMem
			eff.memFromPat = true
		}
	}
	return eff
}

func checkInitialZeroLimits(phase OperationPhase, eff effectiveExecLimits) error {
	if eff.workLimited && eff.maxWork == 0 {
		return &LimitError{
			Phase:                phase,
			Kind:                 LimitWork,
			Limit:                0,
			FromPatternDirective: eff.workFromPat,
			Message:              "effective match work limit is 0",
		}
	}
	if eff.depthLimited && eff.maxDepth == 0 {
		return &LimitError{
			Phase:                phase,
			Kind:                 LimitDepth,
			Limit:                0,
			FromPatternDirective: eff.depthFromPat,
			Message:              "effective backtracking depth limit is 0",
		}
	}
	if eff.memLimited && eff.maxMem == 0 {
		return &LimitError{
			Phase:                phase,
			Kind:                 LimitMemory,
			Limit:                0,
			FromPatternDirective: eff.memFromPat,
			Message:              "effective execution memory limit is 0",
		}
	}
	return nil
}

func addUint64Sat(a, b uint64) uint64 {
	if a > maxUint64-b {
		return maxUint64
	}
	return a + b
}

func mulUint64Sat(a, b uint64) uint64 {
	if a == 0 || b == 0 {
		return 0
	}
	if a > maxUint64/b {
		return maxUint64
	}
	return a * b
}

// execBudget tracks cumulative work steps and live engine-owned memory bytes
// across all stages of a single execution invocation.
var errInternalFallbackThreshold = errors.New("internal fallback step threshold")

type execBudget struct {
	ctx                context.Context
	phase              OperationPhase
	eff                effectiveExecLimits
	workUsed           uint64
	baseMem            uint64
	extraMem           uint64
	sc                 *vmScratch
	idleDFAWS          **DFAWorkspace
	scanTicks          uint32
	unlimited          bool
	fastFallbackActive bool
	forced             strategy.Mode
}

func isSentinelContext(ctx context.Context) bool {
	return ctx == nil || ctx == context.Background() || ctx == context.TODO()
}

func splitMatchContext(ctx context.Context) (context.Context, strategy.Mode) {
	if isSentinelContext(ctx) {
		return nil, strategy.Auto
	}
	inner, forced := strategy.Unwrap(ctx)
	if isSentinelContext(inner) {
		return nil, forced
	}
	return inner, forced
}

func cancellableContext(ctx context.Context) context.Context {
	inner, _ := splitMatchContext(ctx)
	return inner
}

// unwrapMatchContext checks cancellation and extracts both the inner
// cancellable context and any forced strategy in a single pass, taking a
// zero-dispatch sentinel fast path for nil, context.Background(), and
// context.TODO().
func unwrapMatchContext(ctx context.Context) (context.Context, strategy.Mode, error) {
	if isSentinelContext(ctx) {
		return nil, strategy.Auto, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, strategy.Auto, err
	}
	inner, forced := splitMatchContext(ctx)
	return inner, forced, nil
}

func (b *execBudget) workLimitError(msg string) error {
	if b.fastFallbackActive {
		return errInternalFallbackThreshold
	}
	return &LimitError{
		Phase:                b.phase,
		Kind:                 LimitWork,
		Limit:                b.eff.maxWork,
		FromPatternDirective: b.eff.workFromPat,
		Message:              msg,
	}
}

func (b *execBudget) depthLimitError(msg string) error {
	return &LimitError{
		Phase:                b.phase,
		Kind:                 LimitDepth,
		Limit:                b.eff.maxDepth,
		FromPatternDirective: b.eff.depthFromPat,
		Message:              msg,
	}
}

func (b *execBudget) memLimitError(msg string) error {
	return &LimitError{
		Phase:                b.phase,
		Kind:                 LimitMemory,
		Limit:                b.eff.maxMem,
		FromPatternDirective: b.eff.memFromPat,
		Message:              msg,
	}
}

func (b *execBudget) liveMemoryWithoutIdleDFA() uint64 {
	total := addUint64Sat(b.baseMem, b.extraMem)
	if b.sc != nil {
		total = addUint64Sat(total, b.sc.dynamicLiveBytes())
	}
	return total
}

func (b *execBudget) liveMemory() uint64 {
	total := b.liveMemoryWithoutIdleDFA()
	if b.idleDFAWS != nil && *b.idleDFAWS != nil && !(*b.idleDFAWS).inUse {
		total = addUint64Sat(total, (*b.idleDFAWS).retainedBytes())
	}
	return total
}

func (b *execBudget) reclaimIdleScratch() {
	if b.sc != nil {
		b.sc.reclaimIdleDynamic(b)
	}
	if b.idleDFAWS != nil && *b.idleDFAWS != nil && !(*b.idleDFAWS).inUse {
		*b.idleDFAWS = nil
	}
}

// canAllocate checks headroom without reclaiming or allocating storage.
func (b *execBudget) canAllocate(addBytes uint64) bool {
	if !b.eff.memLimited {
		return true
	}
	live := b.liveMemory()
	return live <= b.eff.maxMem && addBytes <= b.eff.maxMem-live
}

func (b *execBudget) checkCanAllocate(addBytes uint64, msg string) error {
	if !b.canAllocate(addBytes) {
		b.reclaimIdleScratch()
		if !b.canAllocate(addBytes) {
			return b.memLimitError(msg)
		}
	}
	return nil
}

func (b *execBudget) reserveMemory(addBytes uint64, msg string) error {
	if err := b.checkCanAllocate(addBytes, msg); err != nil {
		return err
	}
	b.extraMem = addUint64Sat(b.extraMem, addBytes)
	return nil
}

func (b *execBudget) releaseMemory(bytes uint64) {
	if bytes >= b.extraMem {
		b.extraMem = 0
		return
	}
	b.extraMem -= bytes
}

func (b *execBudget) tryFastStep1() bool {
	if b.ctx == nil && b.workUsed < b.eff.maxWork {
		b.workUsed++
		return true
	}
	return false
}

func (b *execBudget) step(steps uint64, msg string) error {
	if b.unlimited {
		return nil
	}
	return b.stepSlow(steps, msg)
}

//go:noinline
func (b *execBudget) stepSlow(steps uint64, msg string) error {
	if steps == 1 && b.tryFastStep1() {
		return nil
	}
	old := b.workUsed
	next := addUint64Sat(old, steps)
	checkNext := next
	if b.eff.workLimited {
		maxCheck := addUint64Sat(b.eff.maxWork, 1)
		if checkNext > maxCheck {
			checkNext = maxCheck
		}
	}
	if b.ctx != nil && (old == 0 || (old>>6) != (checkNext>>6)) {
		if err := b.ctx.Err(); err != nil {
			return err
		}
	}
	b.workUsed = next
	if b.eff.workLimited && next > b.eff.maxWork {
		return b.workLimitError(msg)
	}
	return nil
}

func (b *execBudget) scanTick(msg string) error {
	if b.unlimited {
		return nil
	}
	b.scanTicks++
	t := b.scanTicks
	if b.ctx != nil && (t&255) == 0 {
		if err := b.ctx.Err(); err != nil {
			return err
		}
	}
	if (t & 63) == 0 {
		return b.step(1, msg)
	}
	return nil
}

// scanTicksN advances scanTicks by n (where 0 < n <= 64) and performs the same
// 256-tick context check and 64-tick work step charge as n sequential scanTick calls.
func (b *execBudget) scanTicksN(n uint32, msg string) error {
	if b.unlimited {
		return nil
	}
	old := b.scanTicks
	next := old + n
	b.scanTicks = next
	if b.ctx != nil && (old>>8) != (next>>8) {
		if err := b.ctx.Err(); err != nil {
			return err
		}
	}
	if (old >> 6) != (next >> 6) {
		return b.step(1, msg)
	}
	return nil
}

func (b *execBudget) computeMaxGrowElems(
	wantLen int,
	elemBytes uint64,
	memMsg string,
) (uint64, error) {
	if !b.eff.memLimited {
		return maxUint64, nil
	}
	var maxTotalElems uint64
	checkFit := func() bool {
		live := b.liveMemory()
		if live > b.eff.maxMem {
			return false
		}
		// The source remains owned until copying into the destination ends.
		maxTotalElems = (b.eff.maxMem - live) / elemBytes
		return uint64(wantLen) <= maxTotalElems
	}
	if !checkFit() {
		b.reclaimIdleScratch()
		if !checkFit() {
			return 0, b.memLimitError(memMsg)
		}
	}
	return maxTotalElems, nil
}

func computeNextSliceCap(curCap, wantLen int, elemBytes, capLimit uint64) int {
	newCap := curCap
	if newCap > maxInt/2 {
		newCap = wantLen
	} else {
		newCap *= 2
	}
	if newCap < wantLen {
		newCap = wantLen
	}
	minCap := max(1, int(64/max(elemBytes, 1)))
	if newCap < minCap {
		newCap = minCap
	}
	if uint64(newCap) > capLimit {
		newCap = int(capLimit)
	}
	return newCap
}

// relocateScratchSlice copies s into a newly allocated slice of capacity newCap
// while temporarily reserving newCapBytes on b.extraMem across the overlap, then
// installs the slice at *sp and releases the temporary reservation once settled
// scratch accounting owns it.
func relocateScratchSlice[T any](b *execBudget, sp *[]T, s []T, newCap int, newCapBytes uint64) {
	b.extraMem = addUint64Sat(b.extraMem, newCapBytes)
	next := make([]T, len(s), newCap)
	copy(next, s)
	*sp = next
	b.releaseMemory(newCapBytes)
}

func growScratchSlice[T any](
	b *execBudget,
	sp *[]T,
	addCount int,
	elemBytes uint64,
	maxDepthCap uint64,
	hasDepthCap bool,
	memMsg string,
) error {
	if addCount <= 0 {
		return nil
	}
	curLen := len(*sp)
	if hasDepthCap {
		if uint64(addCount) > maxDepthCap || uint64(curLen) > maxDepthCap-uint64(addCount) {
			return b.depthLimitError("backtracking frame depth limit exceeded")
		}
	}
	if curLen > maxInt-addCount {
		return b.memLimitError(memMsg)
	}
	wantLen := curLen + addCount
	if wantLen <= cap(*sp) {
		return nil
	}
	capLimit, err := b.computeMaxGrowElems(wantLen, elemBytes, memMsg)
	if err != nil {
		return err
	}
	if hasDepthCap && maxDepthCap < capLimit {
		capLimit = maxDepthCap
	}
	// Reclamation may have discarded an empty source. Obtain it only after
	// admission so no stale backing array is retained across reclamation.
	s := *sp
	newCap := computeNextSliceCap(cap(s), wantLen, elemBytes, capLimit)
	newCapBytes := mulUint64Sat(uint64(newCap), elemBytes)
	relocateScratchSlice(b, sp, s, newCap, newCapBytes)
	return nil
}

func growAccountedSlice[T any](
	b *execBudget,
	s []T,
	addCount int,
	elemBytes uint64,
	memMsg string,
) ([]T, error) {
	return growAccountedSliceCapped(b, s, addCount, 0, elemBytes, memMsg)
}

// growAccountedSliceHinted behaves like growAccountedSliceCapped, except on
// the initial allocation of a nil slice under an unbounded memory budget it
// pre-sizes up to initCap (clamped to maxCap when maxCap > 0) without risking
// speculative LimitMemory failures on bounded-memory policies.
func growAccountedSliceHinted[T any](
	b *execBudget,
	s []T,
	addCount, maxCap, initCap int,
	elemBytes uint64,
	memMsg string,
) ([]T, error) {
	if addCount <= 0 || addCount <= cap(s)-len(s) {
		return s, nil
	}
	if s == nil && !b.eff.memLimited && initCap > addCount {
		if maxCap > 0 && maxCap < initCap {
			initCap = maxCap
		}
		if initCap > addCount {
			b.extraMem = addUint64Sat(b.extraMem, mulUint64Sat(uint64(initCap), elemBytes))
			return make([]T, 0, initCap), nil
		}
	}
	return growAccountedSliceCapped(b, s, addCount, maxCap, elemBytes, memMsg)
}

func growAccountedSliceCapped[T any](
	b *execBudget,
	s []T,
	addCount int,
	maxCap int,
	elemBytes uint64,
	memMsg string,
) ([]T, error) {
	if addCount <= 0 {
		return s, nil
	}
	if len(s) > maxInt-addCount {
		return s, b.memLimitError(memMsg)
	}
	wantLen := len(s) + addCount
	if wantLen <= cap(s) {
		return s, nil
	}
	oldCapBytes := mulUint64Sat(uint64(cap(s)), elemBytes)
	capLimit, err := b.computeMaxGrowElems(wantLen, elemBytes, memMsg)
	if err != nil {
		return s, err
	}
	if maxCap > 0 && wantLen <= maxCap && uint64(maxCap) < capLimit {
		capLimit = uint64(maxCap)
	}
	newCap := computeNextSliceCap(cap(s), wantLen, elemBytes, capLimit)
	newCapBytes := mulUint64Sat(uint64(newCap), elemBytes)
	// computeMaxGrowElems admitted the entire destination with s still live.
	b.extraMem = addUint64Sat(b.extraMem, newCapBytes)
	next := make([]T, len(s), newCap)
	copy(next, s)
	b.releaseMemory(oldCapBytes)
	return next, nil
}
