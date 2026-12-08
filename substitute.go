package pcre

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/greatliontech/pcre-go/internal/ucp"
)

// Substitute applies PCRE2 replacement template syntax to matches of p in
// subject under policy and cfg (replacing the first match by default, or all
// non-overlapping matches when [SubstituteConfig.Global] is set), returning the
// resulting string and the number of substitutions attempted (including matches
// skipped or stopped by [SubstituteConfig.SubstituteCallout], matching
// pcre2_substitute).
func (p *Pattern) Substitute(ctx context.Context, policy ExecPolicy, subject, replacement string, cfg SubstituteConfig) (string, int, error) {
	subj := newStringSubject(subject)
	repl := newStringSubject(replacement)
	out, count, err := p.runSubstitute(ctx, &policy, &subj, &repl, &cfg, nil, nil, true, releaseScratch)
	if err != nil {
		return "", 0, err
	}
	return string(out), count, nil
}

// SubstituteBytes applies PCRE2 replacement template syntax to matches of p in
// subject byte slice under policy and cfg, returning a newly allocated byte
// slice and the number of substitutions attempted (including matches skipped or
// stopped by [SubstituteConfig.SubstituteCallout], matching pcre2_substitute).
func (p *Pattern) SubstituteBytes(ctx context.Context, policy ExecPolicy, subject, replacement []byte, cfg SubstituteConfig) ([]byte, int, error) {
	subj := newBytesSubject(subject)
	repl := newBytesSubject(replacement)
	return p.runSubstitute(ctx, &policy, &subj, &repl, &cfg, nil, nil, false, releaseScratch)
}

// SubstituteFunc invokes fn sequentially for matches of p in subject (the first
// match by default, or all non-overlapping matches when
// [SubstituteFuncConfig.Global] is set), inserts fn's returned string literally
// without parsing '$' template syntax, and returns the resulting string and the
// number of substitutions attempted (including matches skipped or stopped by
// [SubstituteFuncConfig.SubstituteCallout]). When UTF-8 mode is active and
// [SubstituteFuncConfig.NoUTFCheck] is not set, fn's returned string is
// validated as UTF-8 ([ConfigErrorInvalidUTF8]). If fn returns a non-nil error,
// substitution aborts immediately and returns that error with empty output and
// 0 count.
func (p *Pattern) SubstituteFunc(ctx context.Context, policy ExecPolicy, subject string, cfg SubstituteFuncConfig, fn func(Match) (string, error)) (string, int, error) {
	if fn == nil {
		if err := validateMatchCallPrefix(ctx, p, policy); err != nil {
			return "", 0, err
		}
		return "", 0, &ConfigError{Kind: ConfigErrorInvalidOption, Message: "replacement callback fn is nil"}
	}
	subj := newStringSubject(subject)
	repl := newStringSubject("")
	subCfg := cfg.toSubstituteConfig()
	out, count, err := p.runSubstitute(ctx, &policy, &subj, &repl, &subCfg, fn, nil, true, releaseScratch)
	if err != nil {
		return "", 0, err
	}
	return string(out), count, nil
}

// SubstituteFuncBytes invokes fn sequentially for matches of p in subject byte
// slice, inserts fn's returned bytes literally without parsing '$' template
// syntax, and returns a newly allocated byte slice and the number of
// substitutions attempted (including matches skipped or stopped by
// [SubstituteFuncConfig.SubstituteCallout]). When UTF-8 mode is active and
// [SubstituteFuncConfig.NoUTFCheck] is not set, fn's returned slice is
// validated as UTF-8 ([ConfigErrorInvalidUTF8]). If fn returns a non-nil error,
// substitution aborts immediately and returns that error with nil output and
// 0 count.
func (p *Pattern) SubstituteFuncBytes(ctx context.Context, policy ExecPolicy, subject []byte, cfg SubstituteFuncConfig, fn func(Match) ([]byte, error)) ([]byte, int, error) {
	if fn == nil {
		if err := validateMatchCallPrefix(ctx, p, policy); err != nil {
			return nil, 0, err
		}
		return nil, 0, &ConfigError{Kind: ConfigErrorInvalidOption, Message: "replacement callback fn is nil"}
	}
	subj := newBytesSubject(subject)
	repl := newBytesSubject(nil)
	subCfg := cfg.toSubstituteConfig()
	return p.runSubstitute(ctx, &policy, &subj, &repl, &subCfg, nil, fn, false, releaseScratch)
}

// Expand applies a PCRE2 replacement template to an existing [Match] produced
// by p on subject without re-running pattern matching. Passing a [Match] from a
// different [Pattern] returns a [ConfigError] ([ConfigErrorForeignMatch]), and
// retrograde or out-of-bounds spans return a [MatchSpanError].
func (p *Pattern) Expand(ctx context.Context, policy ExecPolicy, subject string, m Match, replacement string, cfg ExpandConfig) (string, error) {
	out, err := p.runExpand(ctx, policy, newStringSubject(subject), &m, newStringSubject(replacement), cfg, true)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

// ExpandBytes applies a PCRE2 replacement template to an existing [Match]
// produced by p on subject byte slice without re-running pattern matching.
func (p *Pattern) ExpandBytes(ctx context.Context, policy ExecPolicy, subject []byte, m Match, replacement []byte, cfg ExpandConfig) ([]byte, error) {
	return p.runExpand(ctx, policy, newBytesSubject(subject), &m, newBytesSubject(replacement), cfg, false)
}

// runSubstitute returns acquired scratch through release exactly once, either
// at the output-only handoff or during early-return/panic unwinding.
func (p *Pattern) runSubstitute(
	ctx context.Context,
	policy *ExecPolicy,
	subjPtr, replPtr *subjectView,
	cfg *SubstituteConfig,
	stringFn func(Match) (string, error),
	bytesFn func(Match) ([]byte, error),
	stringOutput bool,
	release func(*vmScratch),
) ([]byte, int, error) {
	if err := validateMatchCallPrefix(ctx, p, *policy); err != nil {
		return nil, 0, err
	}
	var budget execBudget
	if err := initExecBudget(&budget, ctx, p, *policy, PhaseSubstitute); err != nil {
		return nil, 0, err
	}
	subj := *subjPtr
	repl := *replPtr
	subOpts, mOpts := cfg.toInternalMasks()
	effMatchOpts := mOpts | p.patMatchOpts
	utf := (p.effOpts & optUTF) != 0
	hasCallback := stringFn != nil || bytesFn != nil
	if !hasCallback && utf && (effMatchOpts&matchNoUTFCheck) == 0 {
		if err := repl.validateUTF8FullBudget(&budget, "invalid UTF-8 byte sequence in replacement template"); err != nil {
			return nil, 0, err
		}
	}
	if err := validateStartOffset(cfg.StartOffset, subj.len()); err != nil {
		return nil, 0, err
	}
	if err := validateOffsetLimit(p, cfg.OffsetLimit); err != nil {
		return nil, 0, err
	}
	checkSubjOff, err := validateSubjectUTF8Entry(p, subj, cfg.StartOffset, effMatchOpts, &budget)
	if err != nil {
		return nil, 0, err
	}

	vm, err := p.acquireVMExec(
		subj, &budget, effMatchOpts, cfg.StartOffset, checkSubjOff, cfg.OffsetLimit, cfg.Callout,
		"execution memory limit exceeded by initial substitute frame",
	)
	if err != nil {
		return nil, 0, err
	}
	sc := vm.sc
	defer func() {
		if sc != nil {
			release(sc)
		}
	}()

	cctx := vm.budget.ctx
	subjLen := subj.len()
	replOnly := cfg.ReplacementOnly
	global := cfg.Global
	buildResult := cfg.SubstituteCallout != nil || hasCallback
	initCapHint := 0
	if !replOnly {
		headroom := min(subjLen/8, 4096)
		if subjLen <= maxInt-headroom {
			initCapHint = subjLen + headroom
		} else {
			initCapHint = subjLen
		}
	} else if !hasCallback {
		initCapHint = repl.len()
	}
	writer := subWriter{
		pat:            p,
		subj:           subj,
		repl:           repl,
		opts:           subOpts,
		utf:            utf,
		ucpMode:        (p.effOpts & optUCP) != 0,
		borrowedBudget: &vm.budget,
		initCapHint:    initCapHint,
	}

	nextOff := cfg.StartOffset
	nextOpts := effMatchOpts
	lastEnd := cfg.StartOffset
	copyFrom := 0
	subCount := 0

	var m Match
	var dst *Match
	if buildResult {
		dst = &m
	}
	for {
		if cctx != nil {
			if err := cctx.Err(); err != nil {
				return nil, 0, err
			}
		}
		_, matched, err := vm.searchFrom(nextOff, nextOpts, dst)
		if err != nil {
			return nil, 0, err
		}
		if !matched {
			break
		}

		var mMem uint64
		var sp Span
		if buildResult {
			mMem = m.heapBytesPtr()
			if err := vm.budget.reserveMemory(mMem, "substitute output memory limit exceeded"); err != nil {
				return nil, 0, err
			}
			sp = m.spanPtr()
		} else {
			sp = vm.sc.captures[0]
		}
		if !sp.IsSet() || sp.Start > sp.End || sp.Start < lastEnd || sp.Start < 0 || sp.End > subjLen {
			return nil, 0, &MatchSpanError{
				Start:    sp.Start,
				End:      sp.End,
				PriorEnd: lastEnd,
				Message:  "match span is retrograde or precedes prior match end",
			}
		}

		if !replOnly && sp.Start > copyFrom {
			if err := writer.appendRawSlice(subj, copyFrom, sp.Start); err != nil {
				return nil, 0, err
			}
		}

		subCount++
		outStart := len(writer.out)

		if hasCallback {
			if cctx != nil {
				if err := cctx.Err(); err != nil {
					return nil, 0, err
				}
			}
			var stringReplacement string
			var bytesReplacement []byte
			var cbErr error
			if stringFn != nil {
				stringReplacement, cbErr = stringFn(m)
			} else {
				bytesReplacement, cbErr = bytesFn(m)
			}
			if cbErr != nil {
				return nil, 0, cbErr
			}
			if cctx != nil {
				if err := cctx.Err(); err != nil {
					return nil, 0, err
				}
			}
			var replView subjectView
			if stringFn != nil {
				replView = newStringSubject(stringReplacement)
			} else {
				replView = newBytesSubject(bytesReplacement)
			}
			if utf && (effMatchOpts&matchNoUTFCheck) == 0 {
				if err := replView.validateUTF8FullBudget(&vm.budget, "invalid UTF-8 byte sequence in replacement output"); err != nil {
					return nil, 0, err
				}
			}
			if err := writer.appendRawSlice(replView, 0, replView.len()); err != nil {
				return nil, 0, err
			}
		} else {
			writer.resetCaseState()
			var ref subMatchRef
			if buildResult {
				ref = matchRefFromMatch(&m)
			} else {
				ref = matchRefFromVM(vm)
			}
			if err := writer.expandTemplate(&ref); err != nil {
				return nil, 0, err
			}
		}

		if cfg.SubstituteCallout != nil {
			outEnd := len(writer.out)
			scs := vm.sc.subCalloutState
			if scs == nil {
				scs = new(substituteCalloutFrameState)
				vm.sc.subCalloutState = scs
			}
			action, err := scs.invoke(cctx, cfg.SubstituteCallout, subCount, m, NewSpan(outStart, outEnd), writer.out[:outEnd])
			if err != nil {
				return nil, 0, err
			}
			switch action {
			case SubstituteCalloutAccept:
			case SubstituteCalloutSkip, SubstituteCalloutStop:
				writer.out = writer.out[:outStart]
				if !replOnly && sp.End > sp.Start {
					if err := writer.appendRawSlice(subj, sp.Start, sp.End); err != nil {
						return nil, 0, err
					}
				}
				if action == SubstituteCalloutStop {
					global = false
				}
			default:
				return nil, 0, &ConfigError{
					Kind:    ConfigErrorInvalidOption,
					Message: fmt.Sprintf("invalid SubstituteCalloutAction(%d)", uint8(action)),
				}
			}
		}

		lastEnd = sp.End
		copyFrom = sp.End

		if buildResult {
			// Clear stack references to m.groups and m.extras before releasing
			// mMem so subsequent global iterations cannot keep the prior Match's
			// heap storage live while allocating its replacement.
			m.clearHeader()
			vm.budget.releaseMemory(mMem)
		}
		if !global {
			break
		}
		var ok bool
		nextOff, nextOpts, ok, err = nextMatchState(subj, p.effNewline, utf, effMatchOpts, nextOff, sp, &vm.budget)
		if err != nil {
			return nil, 0, err
		}
		if !ok {
			break
		}
		// Matching pcre2_substitute() (`if (utf) options |= PCRE2_NO_UTF_CHECK;`),
		// subsequent global match attempts run with PCRE2_NO_UTF_CHECK and mb->check_subject = 0.
		vm.checkSubjOff = 0
	}

	// Detach the accumulated output and work budget from the pooled VM before
	// releasing scratch so trailing subject copies and final string conversion
	// observe only live output storage without aliasing pooled VM state.
	sc = nil
	detachSubstituteWriter(&writer, vm, release)

	if !replOnly && copyFrom < subjLen {
		if err := writer.appendRawSlice(subj, copyFrom, subjLen); err != nil {
			return nil, 0, err
		}
	}
	out, err := finishSubstitute(writer.activeBudget(), writer.out, stringOutput)
	if err != nil {
		return nil, 0, err
	}
	return out, subCount, nil
}

func (p *Pattern) runExpand(ctx context.Context, policy ExecPolicy, subj subjectView, m *Match, repl subjectView, cfg ExpandConfig, stringOutput bool) ([]byte, error) {
	if err := validateMatchCallPrefix(ctx, p, policy); err != nil {
		return nil, err
	}
	if m.pattern != p {
		return nil, &ConfigError{
			Kind:    ConfigErrorForeignMatch,
			Message: "Match was not produced by this Pattern",
		}
	}
	var budget execBudget
	if err := initExecBudget(&budget, ctx, p, policy, PhaseSubstitute); err != nil {
		return nil, err
	}
	utf := (p.effOpts & optUTF) != 0
	if utf && !cfg.NoUTFCheck {
		if (p.effOpts & optMatchInvalidUTF) == 0 {
			if err := subj.validateUTF8FullBudget(&budget, "invalid UTF-8 byte sequence in subject"); err != nil {
				return nil, err
			}
		}
		if err := repl.validateUTF8FullBudget(&budget, "invalid UTF-8 byte sequence in replacement template"); err != nil {
			return nil, err
		}
	}
	sp := m.spanPtr()
	if !sp.IsSet() || sp.Start > sp.End {
		return nil, &MatchSpanError{
			Start:    sp.Start,
			End:      sp.End,
			PriorEnd: 0,
			Message:  "unset or retrograde Match span for Expand",
		}
	}
	if sp.Start < 0 || sp.End > subj.len() {
		return nil, &MatchSpanError{
			Start:    sp.Start,
			End:      sp.End,
			PriorEnd: 0,
			Message:  fmt.Sprintf("Match span [%d, %d] out of range for subject length %d", sp.Start, sp.End, subj.len()),
		}
	}

	writer := subWriter{
		pat:         p,
		subj:        subj,
		repl:        repl,
		opts:        cfg.toInternalMask(),
		utf:         utf,
		ucpMode:     (p.effOpts & optUCP) != 0,
		ownedBudget: budget,
		initCapHint: repl.len(),
	}
	writer.resetCaseState()
	ref := matchRefFromMatch(m)
	if err := writer.expandTemplate(&ref); err != nil {
		return nil, err
	}
	return finishSubstitute(writer.activeBudget(), writer.out, stringOutput)
}

// detachSubstituteWriter moves vm's budget into w.ownedBudget and retires vm's
// pooled scratch via vm.detachBudget so post-loop work and output accounting
// never read or mutate pooled VM state after returning to scratchPool.
func detachSubstituteWriter(w *subWriter, vm *vmExec, release func(*vmScratch)) {
	w.borrowedBudget = nil
	w.initCapHint = 0
	vm.detachBudget(&w.ownedBudget, release)
}

// finishSubstitute transfers the output buffer, admitting the simultaneous
// destination for a string result while the source capacity remains charged.
// This is the terminal budget check: no later operation observes the ledger,
// and the string wrapper's immediate conversion is the next engine allocation.
// Consequently the destination needs admission but no counter update.
func finishSubstitute(budget *execBudget, out []byte, stringOutput bool) ([]byte, error) {
	if stringOutput && budget.eff.memLimited {
		if err := budget.checkCanAllocate(uint64(len(out)), "substitute output memory limit exceeded"); err != nil {
			return nil, err
		}
	}
	if out == nil {
		return []byte{}, nil
	}
	return out, nil
}

type subCaseMode uint8

const (
	subCaseNone subCaseMode = iota
	subCaseLower
	subCaseUpper
	subCaseTitleFirst
	subCaseReverseTitleFirst
)

// subMatchRef reads capture spans and mark state from either a materialized
// Match (Expand or callout-bearing Substitute) or directly from live vmScratch
// during non-escaping template Substitute.
type subMatchRef struct {
	match    *Match
	captures []Span
	mark     []byte
	hasMark  bool
}

func matchRefFromMatch(m *Match) subMatchRef {
	mark, hasMark := m.rawMarkBytesPtr()
	return subMatchRef{
		match:   m,
		mark:    mark,
		hasMark: hasMark,
	}
}

func matchRefFromVM(vm *vmExec) subMatchRef {
	var mark []byte
	hasMark := false
	if vm.sc.currentMark >= 0 && int(vm.sc.currentMark) < len(vm.pat.marks) {
		mark = vm.pat.marks[vm.sc.currentMark]
		hasMark = true
	}
	return subMatchRef{
		captures: vm.sc.captures,
		mark:     mark,
		hasMark:  hasMark,
	}
}

func (r *subMatchRef) span() Span {
	if r.match != nil {
		return r.match.spanPtr()
	}
	if len(r.captures) == 0 {
		return UnsetSpan()
	}
	return r.captures[0]
}

func (r *subMatchRef) group(index int) (Span, bool) {
	if r.match != nil {
		return r.match.groupPtr(index)
	}
	if index < 0 || index >= len(r.captures) {
		return UnsetSpan(), false
	}
	sp := r.captures[index]
	if !sp.IsSet() {
		return UnsetSpan(), false
	}
	return sp, true
}

type subWriter struct {
	pat            *Pattern
	subj           subjectView
	repl           subjectView
	opts           substituteOption
	utf            bool
	ucpMode        bool
	borrowedBudget *execBudget
	ownedBudget    execBudget
	out            []byte
	initCapHint    int
	caseTo         subCaseMode
	caseSingle     bool
	inLiteral      bool
}

func (w *subWriter) activeBudget() *execBudget {
	if w.borrowedBudget != nil {
		return w.borrowedBudget
	}
	return &w.ownedBudget
}

func (w *subWriter) resetCaseState() {
	w.caseTo = subCaseNone
	w.caseSingle = false
	w.inLiteral = false
}

func (w *subWriter) scanStep() error {
	return w.activeBudget().scanTick("substitute work step limit exceeded")
}

func (w *subWriter) chargeWorkAndMem(steps uint64, addBytes int) error {
	b := w.activeBudget()
	if steps > 0 && !b.unlimited {
		if err := b.step(steps, "substitute work step limit exceeded"); err != nil {
			return err
		}
	}
	if addBytes > 0 && addBytes > cap(w.out)-len(w.out) {
		next, err := growAccountedSliceHinted(b, w.out, addBytes, 0, w.initCapHint, 1, "substitute output memory limit exceeded")
		if err != nil {
			return err
		}
		w.out = next
	}
	return nil
}

func (w *subWriter) appendRawByte(c byte) error {
	if err := w.chargeWorkAndMem(1, 1); err != nil {
		return err
	}
	w.out = append(w.out, c)
	return nil
}

func (w *subWriter) appendRawBytes(b []byte) error {
	if len(b) == 0 {
		return nil
	}
	steps := uint64(1 + len(b)/64)
	if err := w.chargeWorkAndMem(steps, len(b)); err != nil {
		return err
	}
	w.out = append(w.out, b...)
	return nil
}

func (w *subWriter) appendRawSlice(v subjectView, start, end int) error {
	if end <= start {
		return nil
	}
	n := end - start
	steps := uint64(1 + n/64)
	if err := w.chargeWorkAndMem(steps, n); err != nil {
		return err
	}
	if v.isBytes {
		w.out = append(w.out, v.b[start:end]...)
	} else {
		w.out = append(w.out, v.s[start:end]...)
	}
	return nil
}

func (w *subWriter) transformRune(r rune) rune {
	mode := w.caseTo
	if mode == subCaseNone {
		return r
	}
	var wantUpper bool
	switch mode {
	case subCaseLower:
		wantUpper = false
	case subCaseUpper:
		wantUpper = true
	case subCaseTitleFirst:
		wantUpper = true
		w.caseTo = subCaseLower
	case subCaseReverseTitleFirst:
		wantUpper = false
		w.caseTo = subCaseUpper
	}
	if w.caseSingle {
		w.caseTo = subCaseNone
		w.caseSingle = false
	}

	if (w.utf || w.ucpMode) && r >= 128 {
		rec := ucp.Lookup(r)
		ct := uint16(rec.Chartype)
		if ct == ucp.UcpLl || ct == ucp.UcpLu || ct == ucp.UcpLt || ct == ucp.UcpLm || ct == ucp.UcpLo {
			target := ucp.UcpLl
			if wantUpper {
				target = ucp.UcpLu
			}
			if ct != target && rec.OtherCase != 0 {
				return r + rune(rec.OtherCase)
			}
		}
		return r
	}
	if r >= 0 && r < 256 {
		b := byte(r)
		tbl := w.pat.tables
		if wantUpper {
			if (tbl.rawProps(b) & charUpper) == 0 {
				return rune(tbl.FlipCase(b))
			}
			return r
		}
		if (tbl.rawProps(b) & charLower) == 0 {
			return rune(tbl.FlipCase(b))
		}
		return r
	}
	return r
}

func (w *subWriter) appendTransformedRune(r rune) error {
	if w.caseTo == subCaseNone && r < 0x80 {
		return w.appendRawByte(byte(r))
	}
	tr := w.transformRune(r)
	if w.utf {
		var buf [4]byte
		n := encodeRuneUTF8(buf[:], tr)
		return w.appendRawBytes(buf[:n])
	}
	return w.appendRawByte(byte(tr))
}

func (w *subWriter) appendTransformedSpan(v subjectView, pos, sz int, r rune) error {
	if w.caseTo == subCaseNone {
		return w.appendRawSlice(v, pos, pos+sz)
	}
	tr := w.transformRune(r)
	if w.utf {
		if r == utf8.RuneError && sz == 1 {
			return w.appendRawSlice(v, pos, pos+1)
		}
		var buf [4]byte
		n := encodeRuneUTF8(buf[:], tr)
		return w.appendRawBytes(buf[:n])
	}
	return w.appendRawByte(byte(tr))
}

func (w *subWriter) appendTransformedViewSlice(v subjectView, start, end int) error {
	if end <= start {
		return w.chargeWorkAndMem(1, 0)
	}
	if w.caseTo == subCaseNone {
		return w.appendRawSlice(v, start, end)
	}
	cur := start
	for cur < end {
		var r rune
		var sz int
		if w.utf {
			r, sz = v.decodeRuneAt(cur)
			if sz <= 0 {
				sz = 1
			}
		} else {
			r, sz = rune(v.at(cur)), 1
		}
		if err := w.appendTransformedSpan(v, cur, sz, r); err != nil {
			return err
		}
		cur += sz
		if w.caseTo == subCaseNone && cur < end {
			return w.appendRawSlice(v, cur, end)
		}
	}
	return nil
}

func (w *subWriter) appendTransformedBytes(b []byte) error {
	return w.appendTransformedViewSlice(newBytesSubject(b), 0, len(b))
}

func (w *subWriter) appendCaptureSpan(sp Span) error {
	if sp.Start > sp.End {
		return &MatchSpanError{
			Start:   sp.Start,
			End:     sp.End,
			Message: "retrograde capture span in substitution",
		}
	}
	if sp.Start < 0 || sp.End > w.subj.len() {
		return &MatchSpanError{
			Start:   sp.Start,
			End:     sp.End,
			Message: fmt.Sprintf("capture span [%d, %d] out of range for subject length %d", sp.Start, sp.End, w.subj.len()),
		}
	}
	return w.appendTransformedViewSlice(w.subj, sp.Start, sp.End)
}

const (
	maxSubstCondDepth    = 10
	substLiteralChunkMax = 4096
)

type replSpan struct {
	pos int
	end int
}

type substCondSpec struct {
	special  byte
	hasText2 bool
	text1    replSpan
	text2    replSpan
}

type replCursor struct {
	pos   int
	end   int
	depth int
	stack [maxSubstCondDepth]replSpan
}

func (c *replCursor) advanceOrPop() bool {
	for c.pos >= c.end {
		if c.depth == 0 {
			return false
		}
		c.depth--
		top := c.stack[c.depth]
		c.pos = top.pos
		c.end = top.end
	}
	return true
}

func (c *replCursor) pushBranch(branch replSpan) error {
	if c.depth >= len(c.stack) {
		return &ReplacementError{
			Kind:    ReplacementErrorSyntax,
			Offset:  c.pos,
			Message: "nested conditional substitution depth exceeded",
		}
	}
	c.stack[c.depth] = replSpan{pos: c.pos, end: c.end}
	c.depth++
	c.pos = branch.pos
	c.end = branch.end
	return nil
}

func indexByteSubject(v subjectView, start, end int, c byte) int {
	if v.isBytes {
		if i := bytes.IndexByte(v.b[start:end], c); i >= 0 {
			return start + i
		}
		return end
	}
	if i := strings.IndexByte(v.s[start:end], c); i >= 0 {
		return start + i
	}
	return end
}

func findReplSpecial(v subjectView, start, end int, extended bool) int {
	d := indexByteSubject(v, start, end, '$')
	if !extended {
		return d
	}
	return indexByteSubject(v, start, d, '\\')
}

func (w *subWriter) expandTemplate(ref *subMatchRef) error {
	repLen := w.repl.len()
	if (w.opts & substituteLiteral) != 0 {
		return w.appendRawSlice(w.repl, 0, repLen)
	}

	extended := (w.opts & substituteExtended) != 0
	cur := replCursor{pos: 0, end: repLen}

	for cur.advanceOrPop() {
		if w.inLiteral {
			if w.caseTo == subCaseNone && w.repl.at(cur.pos) != '\\' {
				chunkEnd := min(cur.end, cur.pos+substLiteralChunkMax)
				slashPos := indexByteSubject(w.repl, cur.pos+1, chunkEnd, '\\')
				if err := w.appendRawSlice(w.repl, cur.pos, slashPos); err != nil {
					return err
				}
				cur.pos = slashPos
				if slashPos == chunkEnd {
					continue
				}
			}
			if err := w.chargeWorkAndMem(1, 0); err != nil {
				return err
			}
			if w.repl.at(cur.pos) == '\\' && cur.pos+1 < cur.end && w.repl.at(cur.pos+1) == 'E' {
				w.inLiteral = false
				cur.pos += 2
				continue
			}
			var r rune
			var sz int
			if w.utf {
				r, sz = w.repl.decodeRuneAt(cur.pos)
				if sz <= 0 {
					sz = 1
				}
			} else {
				r, sz = rune(w.repl.at(cur.pos)), 1
			}
			if err := w.appendTransformedSpan(w.repl, cur.pos, sz, r); err != nil {
				return err
			}
			cur.pos += sz
			continue
		}

		c := w.repl.at(cur.pos)
		if w.caseTo == subCaseNone && c != '$' && (!extended || c != '\\') {
			if cur.pos+1 >= cur.end {
				if err := w.appendRawByte(c); err != nil {
					return err
				}
				cur.pos++
				continue
			}
			c1 := w.repl.at(cur.pos + 1)
			if c1 == '$' || (extended && c1 == '\\') {
				if err := w.appendRawByte(c); err != nil {
					return err
				}
				cur.pos++
				c = c1
			} else {
				chunkEnd := min(cur.end, cur.pos+substLiteralChunkMax)
				specPos := findReplSpecial(w.repl, cur.pos+2, chunkEnd, extended)
				if err := w.appendRawSlice(w.repl, cur.pos, specPos); err != nil {
					return err
				}
				cur.pos = specPos
				if specPos == chunkEnd {
					continue
				}
				c = w.repl.at(cur.pos)
			}
		}

		if err := w.chargeWorkAndMem(1, 0); err != nil {
			return err
		}
		if c == '$' {
			cur.pos++
			if cur.pos >= cur.end {
				return &ReplacementError{
					Kind:    ReplacementErrorSyntax,
					Offset:  cur.pos,
					Message: "lone $ at end of replacement",
				}
			}
			next := w.repl.at(cur.pos)
			if next == '$' {
				if err := w.appendTransformedRune('$'); err != nil {
					return err
				}
				cur.pos++
				continue
			}

			var (
				cond     substCondSpec
				group    = -1
				inparens bool
				inangle  bool
				star     bool
				nameSpan replSpan
			)

			if next == '&' {
				cur.pos++
				sp := ref.span()
				if err := w.appendTransformedViewSlice(w.subj, sp.Start, sp.End); err != nil {
					return err
				}
				continue
			}
			if next == '`' {
				cur.pos++
				sp := ref.span()
				if err := w.appendTransformedViewSlice(w.subj, 0, sp.Start); err != nil {
					return err
				}
				continue
			}
			if next == '\'' {
				cur.pos++
				sp := ref.span()
				if err := w.appendTransformedViewSlice(w.subj, sp.End, w.subj.len()); err != nil {
					return err
				}
				continue
			}
			if next == '_' {
				cur.pos++
				if err := w.appendTransformedViewSlice(w.subj, 0, w.subj.len()); err != nil {
					return err
				}
				continue
			}
			if next == '+' && !(cur.pos+1 < cur.end && w.repl.at(cur.pos+1) == '{') {
				cur.pos++
				var sp Span
				if w.pat.captureCount == 0 {
					if (w.opts & substituteUnknownUnset) == 0 {
						return &ReplacementError{
							Kind:    ReplacementErrorUnknownGroup,
							Offset:  cur.pos,
							Message: "no capturing groups in pattern for $+",
						}
					}
					group = 0
				} else {
					group = 0
					for g := int(w.pat.captureCount); g > 0; g-- {
						if err := w.scanStep(); err != nil {
							return err
						}
						if gsp, ok := ref.group(g); ok {
							group = g
							sp = gsp
							break
						}
					}
				}
				if group == 0 {
					if (w.opts & substituteUnsetEmpty) != 0 {
						continue
					}
					return &ReplacementError{
						Kind:    ReplacementErrorUnsetGroup,
						Offset:  cur.pos,
						Message: "no set capturing group for $+",
					}
				}
				if err := w.appendCaptureSpan(sp); err != nil {
					return err
				}
				continue
			}

			if next == '{' {
				cur.pos++
				if cur.pos >= cur.end {
					return &ReplacementError{
						Kind:    ReplacementErrorSyntax,
						Offset:  cur.pos,
						Message: "unclosed ${ in replacement",
					}
				}
				next = w.repl.at(cur.pos)
				inparens = true
			} else if next == '<' {
				cur.pos++
				if cur.pos >= cur.end {
					return &ReplacementError{
						Kind:    ReplacementErrorSyntax,
						Offset:  cur.pos,
						Message: "unclosed $< in replacement",
					}
				}
				next = w.repl.at(cur.pos)
				inangle = true
			}

			if !inangle && next == '*' {
				cur.pos++
				if cur.pos >= cur.end {
					return &ReplacementError{
						Kind:    ReplacementErrorSyntax,
						Offset:  cur.pos,
						Message: "incomplete $* in replacement",
					}
				}
				next = w.repl.at(cur.pos)
				star = true
			}

			if !star && !inangle && next >= '0' && next <= '9' {
				group = int(next - '0')
				for {
					if err := w.scanStep(); err != nil {
						return err
					}
					cur.pos++
					if cur.pos >= cur.end {
						break
					}
					next = w.repl.at(cur.pos)
					if next < '0' || next > '9' {
						break
					}
					group = group*10 + int(next-'0')
					if group > int(w.pat.captureCount) {
						if (w.opts & substituteUnknownUnset) != 0 {
							for {
								if err := w.scanStep(); err != nil {
									return err
								}
								cur.pos++
								if cur.pos >= cur.end || w.repl.at(cur.pos) < '0' || w.repl.at(cur.pos) > '9' {
									break
								}
							}
							break
						}
						return &ReplacementError{
							Kind:    ReplacementErrorUnknownGroup,
							Offset:  cur.pos,
							Message: fmt.Sprintf("capture group %d does not exist", group),
						}
					}
				}
			} else {
				var okName bool
				var err error
				nameSpan.pos = cur.pos
				cur.pos, okName, err = w.readNameSubst(cur.pos, cur.end)
				if err != nil {
					return err
				}
				if !okName {
					return &ReplacementError{
						Kind:    ReplacementErrorSyntax,
						Offset:  cur.pos,
						Message: "invalid subpattern name in replacement",
					}
				}
				nameSpan.end = cur.pos
			}

			if inparens {
				if extended && !star && cur.pos < cur.end-2 && w.repl.at(cur.pos) == ':' {
					cur.pos++
					cond.special = w.repl.at(cur.pos)
					if cond.special != '+' && cond.special != '-' {
						return &ReplacementError{
							Kind:    ReplacementErrorSyntax,
							Offset:  cur.pos,
							Message: "expected '+' or '-' after ':' in ${...} replacement",
						}
					}
					cur.pos++
					cond.text1.pos = cur.pos
					t1End, err := w.findTextEnd(cur.pos, cur.end, cond.special == '-')
					if err != nil {
						return err
					}
					cur.pos = t1End
					cond.text1.end = cur.pos
					if cond.special == '+' && cur.pos < cur.end && w.repl.at(cur.pos) == ':' {
						cur.pos++
						cond.text2.pos = cur.pos
						cond.hasText2 = true
						t2End, err := w.findTextEnd(cur.pos, cur.end, true)
						if err != nil {
							return err
						}
						cur.pos = t2End
						cond.text2.end = cur.pos
					}
				} else if cur.pos >= cur.end || w.repl.at(cur.pos) != '}' {
					return &ReplacementError{
						Kind:    ReplacementErrorMissingBrace,
						Offset:  cur.pos,
						Message: "missing closing '}' in replacement",
					}
				}
				cur.pos++
			}

			if inangle {
				if cur.pos >= cur.end || w.repl.at(cur.pos) != '>' {
					return &ReplacementError{
						Kind:    ReplacementErrorSyntax,
						Offset:  cur.pos,
						Message: "missing closing '>' in $<name> replacement",
					}
				}
				cur.pos++
			}

			if star {
				if (w.repl.isBytes && string(w.repl.b[nameSpan.pos:nameSpan.end]) != "MARK") ||
					(!w.repl.isBytes && w.repl.s[nameSpan.pos:nameSpan.end] != "MARK") {
					return &ReplacementError{
						Kind:    ReplacementErrorSyntax,
						Offset:  cur.pos,
						Message: "unrecognized $* verb in replacement",
					}
				}
				if ref.hasMark {
					if err := w.appendTransformedBytes(ref.mark); err != nil {
						return err
					}
				}
				continue
			}

			if err := w.substituteGroup(ref, group, nameSpan, cond, &cur); err != nil {
				return err
			}
			continue
		}

		if extended && c == '\\' {
			if cur.pos+1 < cur.end {
				switch w.repl.at(cur.pos + 1) {
				case 'L':
					w.caseTo = subCaseLower
					w.caseSingle = false
					cur.pos += 2
					continue
				case 'l':
					w.caseTo = subCaseLower
					w.caseSingle = true
					cur.pos += 2
					if cur.pos+2 < cur.end && w.repl.at(cur.pos) == '\\' && w.repl.at(cur.pos+1) == 'U' {
						w.caseTo = subCaseReverseTitleFirst
						w.caseSingle = false
						cur.pos += 2
					}
					continue
				case 'U':
					w.caseTo = subCaseUpper
					w.caseSingle = false
					cur.pos += 2
					continue
				case 'u':
					w.caseTo = subCaseTitleFirst
					w.caseSingle = true
					cur.pos += 2
					if cur.pos+2 < cur.end && w.repl.at(cur.pos) == '\\' && w.repl.at(cur.pos+1) == 'L' {
						w.caseTo = subCaseTitleFirst
						w.caseSingle = false
						cur.pos += 2
					}
					continue
				}
			}

			kind, ch, groupNum, nextPtr, err := w.checkEscapeSubst(cur.pos+1, cur.end)
			if err != nil {
				return err
			}
			cur.pos = nextPtr
			switch kind {
			case substEscE:
				w.caseTo = subCaseNone
				w.caseSingle = false
				continue
			case substEscQ:
				w.inLiteral = true
				continue
			case substEscChar:
				if err := w.appendTransformedRune(ch); err != nil {
					return err
				}
				continue
			case substEscGName:
				if cur.pos >= cur.end || w.repl.at(cur.pos) != '<' {
					return &ReplacementError{
						Kind:    ReplacementErrorBadEscape,
						Offset:  cur.pos,
						Message: `expected '<' after \g in replacement`,
					}
				}
				cur.pos++
				nameStart := cur.pos
				endNamePtr, okName, err := w.readNameSubst(cur.pos, cur.end)
				if err != nil {
					return err
				}
				if !okName {
					return &ReplacementError{
						Kind:    ReplacementErrorBadEscape,
						Offset:  endNamePtr,
						Message: `invalid group name in \g<...> replacement`,
					}
				}
				cur.pos = endNamePtr
				if cur.pos >= cur.end || w.repl.at(cur.pos) != '>' {
					return &ReplacementError{
						Kind:    ReplacementErrorBadEscape,
						Offset:  cur.pos,
						Message: `missing '>' in \g<...> replacement`,
					}
				}
				cur.pos++
				if err := w.substituteGroup(ref, -1, replSpan{pos: nameStart, end: endNamePtr}, substCondSpec{}, &cur); err != nil {
					return err
				}
				continue
			case substEscGroupNum:
				if err := w.substituteGroup(ref, groupNum, replSpan{}, substCondSpec{}, &cur); err != nil {
					return err
				}
				continue
			}
		}

		var r rune
		var sz int
		if w.utf {
			r, sz = w.repl.decodeRuneAt(cur.pos)
			if sz <= 0 {
				sz = 1
			}
		} else {
			r, sz = rune(c), 1
		}
		if err := w.appendTransformedSpan(w.repl, cur.pos, sz, r); err != nil {
			return err
		}
		cur.pos += sz
	}
	return nil
}

func (w *subWriter) replString(sp replSpan) string {
	if w.repl.isBytes {
		return string(w.repl.b[sp.pos:sp.end])
	}
	return w.repl.s[sp.pos:sp.end]
}

func (w *subWriter) substituteGroup(
	ref *subMatchRef,
	group int,
	name replSpan,
	cond substCondSpec,
	cur *replCursor,
) error {
	if group < 0 {
		if w.pat.nameToGroups == nil {
			if (w.opts & substituteUnknownUnset) != 0 {
				group = int(w.pat.captureCount) + 1
			} else {
				return &ReplacementError{
					Kind:    ReplacementErrorUnknownGroup,
					Offset:  cur.pos,
					Message: fmt.Sprintf("unknown subpattern name %q", w.replString(name)),
				}
			}
		} else {
			var nums []uint32
			var ok bool
			if w.repl.isBytes {
				nums, ok = w.pat.nameToGroups[string(w.repl.b[name.pos:name.end])]
			} else {
				nums, ok = w.pat.nameToGroups[w.repl.s[name.pos:name.end]]
			}
			if !ok {
				if (w.opts & substituteUnknownUnset) != 0 {
					group = int(w.pat.captureCount) + 1
				} else {
					return &ReplacementError{
						Kind:    ReplacementErrorUnknownGroup,
						Offset:  cur.pos,
						Message: fmt.Sprintf("unknown subpattern name %q", w.replString(name)),
					}
				}
			} else {
				group = int(nums[0])
				for _, n := range nums {
					if _, set := ref.group(int(n)); set {
						group = int(n)
						break
					}
				}
			}
		}
	}

	var sp Span
	var isSet bool
	if group == 0 {
		sp = ref.span()
		isSet = sp.IsSet()
	} else if group > int(w.pat.captureCount) {
		if (w.opts & substituteUnknownUnset) == 0 {
			return &ReplacementError{
				Kind:    ReplacementErrorUnknownGroup,
				Offset:  cur.pos,
				Message: fmt.Sprintf("capture group %d does not exist", group),
			}
		}
		isSet = false
	} else {
		sp, isSet = ref.group(group)
	}

	if !isSet && cond.special == 0 {
		if (w.opts & substituteUnsetEmpty) != 0 {
			return nil
		}
		return &ReplacementError{
			Kind:    ReplacementErrorUnsetGroup,
			Offset:  cur.pos,
			Message: fmt.Sprintf("capture group %d is unset", group),
		}
	}

	if cond.special != 0 {
		if cond.special == '-' {
			if isSet {
				return w.appendCaptureSpan(sp)
			}
			cond.text2 = cond.text1
			cond.hasText2 = true
		}

		var branch replSpan
		if isSet {
			branch = cond.text1
		} else if cond.hasText2 {
			branch = cond.text2
		} else {
			branch = replSpan{pos: cond.text1.end, end: cond.text1.end}
		}
		return cur.pushBranch(branch)
	}

	return w.appendCaptureSpan(sp)
}

func (w *subWriter) readNameSubst(start, end int) (int, bool, error) {
	if start >= end {
		return start, false, nil
	}
	ptr := start
	if w.utf {
		for ptr < end {
			if err := w.scanStep(); err != nil {
				return ptr, false, err
			}
			r, sz := w.repl.decodeRuneAt(ptr)
			if sz <= 0 {
				sz = 1
			}
			if !isUTFGroupNameRune(r) {
				break
			}
			ptr += sz
		}
	} else {
		for ptr < end && (w.pat.tables.rawProps(w.repl.at(ptr))&charWord) != 0 {
			if err := w.scanStep(); err != nil {
				return ptr, false, err
			}
			ptr++
		}
	}
	if ptr == start || ptr-start > 128 {
		return ptr, false, nil
	}
	return ptr, true, nil
}

func (w *subWriter) findTextEnd(start, end int, last bool) (int, error) {
	nestLevel := 0
	literal := false
	ptr := start
	for ptr < end {
		if err := w.scanStep(); err != nil {
			return ptr, err
		}
		ch := w.repl.at(ptr)
		if literal {
			if ch == '\\' && ptr+1 < end && w.repl.at(ptr+1) == 'E' {
				literal = false
				ptr += 2
				continue
			}
			ptr++
			continue
		}
		if ch == '}' {
			if nestLevel == 0 {
				return ptr, nil
			}
			nestLevel--
			ptr++
			continue
		}
		if ch == ':' && !last && nestLevel == 0 {
			return ptr, nil
		}
		if ch == '$' {
			if ptr+1 < end && w.repl.at(ptr+1) == '{' {
				nestLevel++
				ptr += 2
				continue
			}
			ptr++
			continue
		}
		if ch == '\\' {
			if ptr+1 < end {
				nc := w.repl.at(ptr + 1)
				if nc == 'L' || nc == 'l' || nc == 'U' || nc == 'u' {
					ptr += 2
					continue
				}
			}
			kind, _, _, nextPtr, err := w.checkEscapeSubst(ptr+1, end)
			if err != nil {
				return nextPtr, err
			}
			if kind == substEscQ {
				literal = true
			}
			ptr = nextPtr
			continue
		}
		ptr++
	}
	return ptr, &ReplacementError{
		Kind:    ReplacementErrorMissingBrace,
		Offset:  ptr,
		Message: "unclosed ${...} conditional in replacement",
	}
}

type substEscKind uint8

const (
	substEscChar substEscKind = iota
	substEscE
	substEscQ
	substEscGName
	substEscGroupNum
)

func (w *subWriter) readGroupNumberSubst(start, end int) (int, int, bool, error) {
	p := start
	s := 0
	for p < end && w.repl.at(p) >= '0' && w.repl.at(p) <= '9' {
		if err := w.scanStep(); err != nil {
			return 0, p, false, err
		}
		s = s*10 + int(w.repl.at(p)-'0')
		p++
		if s > 65535 {
			for p < end && w.repl.at(p) >= '0' && w.repl.at(p) <= '9' {
				if err := w.scanStep(); err != nil {
					return 0, p, false, err
				}
				p++
			}
			return 0, p, true, nil
		}
	}
	return s, p, false, nil
}

func (w *subWriter) advanceOneChar(i, end int) int {
	if i >= end {
		return i
	}
	if w.utf {
		_, sz := w.repl.decodeRuneAt(i)
		if sz <= 0 {
			sz = 1
		}
		return i + sz
	}
	return i + 1
}

func (w *subWriter) parseBracedHexSubst(i, end int) (substEscKind, rune, int, int, error) {
	if i >= end || w.repl.at(i) == '}' {
		return 0, 0, 0, i, &ReplacementError{
			Kind:    ReplacementErrorBadEscape,
			Offset:  i,
			Message: `empty \x{} or \N{U+} in replacement`,
		}
	}
	var val uint32
	overflow := false
	for i < end {
		if err := w.scanStep(); err != nil {
			return 0, 0, 0, i, err
		}
		hv, ok := hexDigit(w.repl.at(i))
		if !ok {
			break
		}
		i++
		if val == 0 && hv == 0 {
			continue
		}
		val = (val << 4) | uint32(hv)
		if (w.utf && val > 0x10FFFF) || (!w.utf && val > 0xFF) {
			overflow = true
			break
		}
	}
	for i < end && (w.repl.at(i) == ' ' || w.repl.at(i) == '\t') {
		if err := w.scanStep(); err != nil {
			return 0, 0, 0, i, err
		}
		i++
	}
	if overflow {
		for i < end {
			if err := w.scanStep(); err != nil {
				return 0, 0, 0, i, err
			}
			if _, ok := hexDigit(w.repl.at(i)); !ok {
				break
			}
			i++
		}
		return 0, 0, 0, i, &ReplacementError{
			Kind:    ReplacementErrorBadEscape,
			Offset:  i,
			Message: `hex escape value too large in \x{...}`,
		}
	}
	if w.utf && val >= 0xD800 && val <= 0xDFFF && (w.pat.effExtraOpts&extraAllowSurrogateEscapes) == 0 {
		return 0, 0, 0, i, &ReplacementError{
			Kind:    ReplacementErrorBadEscape,
			Offset:  i,
			Message: `invalid surrogate code point in \x{...}`,
		}
	}
	if i < end && w.repl.at(i) == '}' {
		return substEscChar, rune(val), 0, i + 1, nil
	}
	i = w.advanceOneChar(i, end)
	return 0, 0, 0, i, &ReplacementError{
		Kind:    ReplacementErrorBadEscape,
		Offset:  i,
		Message: `invalid or unclosed \x{...} in replacement`,
	}
}

func (w *subWriter) checkEscapeSubst(i, end int) (substEscKind, rune, int, int, error) {
	if i >= end {
		return 0, 0, 0, i, &ReplacementError{
			Kind:    ReplacementErrorBadEscape,
			Offset:  i,
			Message: `trailing \ in replacement`,
		}
	}
	var c rune
	var firstSz int
	if w.utf {
		c, firstSz = w.repl.decodeRuneAt(i)
		if firstSz <= 0 {
			firstSz = 1
		}
	} else {
		c, firstSz = rune(w.repl.at(i)), 1
	}
	i += firstSz

	if !(c >= '0' && c <= '9') && !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') {
		return substEscChar, c, 0, i, nil
	}

	switch c {
	case 'a':
		return substEscChar, '\a', 0, i, nil
	case 'b':
		return substEscChar, '\b', 0, i, nil
	case 'e':
		return substEscChar, 0x1B, 0, i, nil
	case 'f':
		return substEscChar, '\f', 0, i, nil
	case 'n':
		return substEscChar, '\n', 0, i, nil
	case 'r':
		ch := rune('\r')
		if (w.pat.effExtraOpts & extraEscapedCrIsLf) != 0 {
			ch = '\n'
		}
		return substEscChar, ch, 0, i, nil
	case 't':
		return substEscChar, '\t', 0, i, nil
	case 'v':
		return substEscChar, '\v', 0, i, nil
	case 'E':
		return substEscE, 0, 0, i, nil
	case 'Q':
		return substEscQ, 0, 0, i, nil

	case 'N':
		if i < end && w.repl.at(i) == '{' {
			p := i + 1
			for p < end && (w.repl.at(p) == ' ' || w.repl.at(p) == '\t') {
				if err := w.scanStep(); err != nil {
					return 0, 0, 0, p, err
				}
				p++
			}
			if end-p > 1 && w.repl.at(p) == 'U' && w.repl.at(p+1) == '+' {
				if w.utf {
					return w.parseBracedHexSubst(p+2, end)
				}
				p += 2
				for p < end {
					if err := w.scanStep(); err != nil {
						return 0, 0, 0, p, err
					}
					if _, ok := hexDigit(w.repl.at(p)); !ok {
						break
					}
					p++
				}
				for p < end && (w.repl.at(p) == ' ' || w.repl.at(p) == '\t') {
					if err := w.scanStep(); err != nil {
						return 0, 0, 0, p, err
					}
					p++
				}
				if p < end && w.repl.at(p) == '}' {
					p++
				}
				return 0, 0, 0, p, &ReplacementError{
					Kind:    ReplacementErrorBadEscape,
					Offset:  p,
					Message: `\N{U+dddd} is supported only in UTF mode`,
				}
			}
			return 0, 0, 0, i + 1, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i + 1,
				Message: `invalid \N{...} in replacement`,
			}
		}
		return 0, 0, 0, i, &ReplacementError{
			Kind:    ReplacementErrorBadEscape,
			Offset:  i,
			Message: `\N is not allowed in replacement`,
		}

	case 'c':
		if i >= end {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `\c at end of replacement`,
			}
		}
		var cc rune
		if w.utf {
			var sz int
			cc, sz = w.repl.decodeRuneAt(i)
			if sz <= 0 {
				sz = 1
			}
			i += sz
		} else {
			cc = rune(w.repl.at(i))
			i++
		}
		if cc < 0x20 || cc > 0x7E {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `invalid character after \c in replacement`,
			}
		}
		if cc >= 'a' && cc <= 'z' {
			cc -= 32
		}
		return substEscChar, cc ^ 0x40, 0, i, nil

	case 'g':
		if i >= end || w.repl.at(i) != '<' {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `expected '<' after \g in replacement`,
			}
		}
		p := i + 1
		if p < end && w.repl.at(p) >= '0' && w.repl.at(p) <= '9' {
			s, pAfter, overflow, err := w.readGroupNumberSubst(p, end)
			if err != nil {
				return 0, 0, 0, pAfter, err
			}
			if overflow {
				return 0, 0, 0, i, &ReplacementError{
					Kind:    ReplacementErrorBadEscape,
					Offset:  i,
					Message: `group number too large in \g<...>`,
				}
			}
			if pAfter >= end || w.repl.at(pAfter) != '>' {
				return 0, 0, 0, pAfter, &ReplacementError{
					Kind:    ReplacementErrorBadEscape,
					Offset:  pAfter,
					Message: `missing '>' after number in \g<...>`,
				}
			}
			return substEscGroupNum, 0, s, pAfter + 1, nil
		}
		return substEscGName, 0, 0, i, nil

	case '1', '2', '3', '4', '5', '6', '7', '8', '9':
		if (w.pat.effExtraOpts & extraPythonOctal) != 0 {
			if c <= '7' && i+1 < end &&
				w.repl.at(i) >= '0' && w.repl.at(i) <= '7' &&
				w.repl.at(i+1) >= '0' && w.repl.at(i+1) <= '7' {
				// Fall through to 3-digit octal handling.
			} else {
				s, p, overflow, err := w.readGroupNumberSubst(i-1, end)
				if err != nil {
					return 0, 0, 0, p, err
				}
				if overflow {
					return 0, 0, 0, p, &ReplacementError{
						Kind:    ReplacementErrorBadEscape,
						Offset:  p,
						Message: "group number too large in replacement backreference",
					}
				}
				return substEscGroupNum, 0, s, p, nil
			}
		} else {
			s, p, overflow, err := w.readGroupNumberSubst(i-1, end)
			if err != nil {
				return 0, 0, 0, p, err
			}
			if (!overflow && (s < 10 || uint32(s) <= w.pat.captureCount)) || c >= '8' {
				if overflow {
					return 0, 0, 0, p, &ReplacementError{
						Kind:    ReplacementErrorBadEscape,
						Offset:  p,
						Message: "group number too large in replacement backreference",
					}
				}
				return substEscGroupNum, 0, s, p, nil
			}
		}
		fallthrough

	case '0':
		val := c - '0'
		digits := 1
		for digits < 3 && i < end && w.repl.at(i) >= '0' && w.repl.at(i) <= '7' {
			val = val*8 + rune(w.repl.at(i)-'0')
			i++
			digits++
		}
		if val > 0xFF && (!w.utf || (w.pat.effExtraOpts&extraPythonOctal) != 0) {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: "octal escape value exceeds 0xFF",
			}
		}
		if (w.pat.effExtraOpts&extraNoBs0) != 0 && val == 0 && digits == 1 {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `\0 is forbidden by NoBs0`,
			}
		}
		return substEscChar, val, 0, i, nil

	case 'o':
		if i >= end || w.repl.at(i) != '{' {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `missing '{' after \o in replacement`,
			}
		}
		i++
		for i < end && (w.repl.at(i) == ' ' || w.repl.at(i) == '\t') {
			if err := w.scanStep(); err != nil {
				return 0, 0, 0, i, err
			}
			i++
		}
		if i >= end || w.repl.at(i) == '}' {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `empty \o{} in replacement`,
			}
		}
		var val uint32
		overflow := false
		for i < end && w.repl.at(i) >= '0' && w.repl.at(i) <= '7' {
			if err := w.scanStep(); err != nil {
				return 0, 0, 0, i, err
			}
			d := w.repl.at(i)
			i++
			if val == 0 && d == '0' {
				continue
			}
			val = (val << 3) + uint32(d-'0')
			if (w.utf && val > 0x10FFFF) || (!w.utf && val > 0xFF) {
				overflow = true
				break
			}
		}
		for i < end && (w.repl.at(i) == ' ' || w.repl.at(i) == '\t') {
			if err := w.scanStep(); err != nil {
				return 0, 0, 0, i, err
			}
			i++
		}
		if overflow {
			for i < end && w.repl.at(i) >= '0' && w.repl.at(i) <= '7' {
				if err := w.scanStep(); err != nil {
					return 0, 0, 0, i, err
				}
				i++
			}
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `octal escape value too large in \o{...}`,
			}
		}
		if w.utf && val >= 0xD800 && val <= 0xDFFF && (w.pat.effExtraOpts&extraAllowSurrogateEscapes) == 0 {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `invalid surrogate code point in \o{...}`,
			}
		}
		if i < end && w.repl.at(i) == '}' {
			return substEscChar, rune(val), 0, i + 1, nil
		}
		i = w.advanceOneChar(i, end)
		return 0, 0, 0, i, &ReplacementError{
			Kind:    ReplacementErrorBadEscape,
			Offset:  i,
			Message: `invalid or unclosed \o{...} in replacement`,
		}

	case 'x':
		if i < end && w.repl.at(i) == '{' {
			i++
			for i < end && (w.repl.at(i) == ' ' || w.repl.at(i) == '\t') {
				if err := w.scanStep(); err != nil {
					return 0, 0, 0, i, err
				}
				i++
			}
			return w.parseBracedHexSubst(i, end)
		}
		if i >= end {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `missing hex digits after \x in replacement`,
			}
		}
		hv0, ok0 := hexDigit(w.repl.at(i))
		if !ok0 {
			return 0, 0, 0, i, &ReplacementError{
				Kind:    ReplacementErrorBadEscape,
				Offset:  i,
				Message: `missing hex digits after \x in replacement`,
			}
		}
		i++
		val := rune(hv0)
		if i < end {
			if hv1, ok1 := hexDigit(w.repl.at(i)); ok1 {
				val = (val << 4) | rune(hv1)
				i++
			}
		}
		return substEscChar, val, 0, i, nil
	}

	return 0, 0, 0, i, &ReplacementError{
		Kind:    ReplacementErrorBadEscape,
		Offset:  i,
		Message: fmt.Sprintf(`unknown escape \%c in replacement`, c),
	}
}
