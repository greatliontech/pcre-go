package pcre

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/greatliontech/pcre-go/internal/strategy"
	"github.com/greatliontech/pcre-go/internal/ucp"
)

type countdownCancelContext struct {
	context.Context
	remaining atomic.Int64
	doneCh    chan struct{}
	once      sync.Once
}

func newCountdownCancelContext(polls int64) *countdownCancelContext {
	c := &countdownCancelContext{
		Context: context.Background(),
		doneCh:  make(chan struct{}),
	}
	c.remaining.Store(polls)
	return c
}

func (c *countdownCancelContext) Done() <-chan struct{} {
	return c.doneCh
}

func (c *countdownCancelContext) Err() error {
	if c.remaining.Add(-1) <= 0 {
		c.once.Do(func() { close(c.doneCh) })
		return context.Canceled
	}
	return nil
}

type panickingCancelContext struct {
	context.Context
	remaining atomic.Int64
	doneCh    chan struct{}
	panicVal  any
}

func newPanickingCancelContext(polls int64, panicVal any) *panickingCancelContext {
	c := &panickingCancelContext{
		Context:  context.Background(),
		doneCh:   make(chan struct{}),
		panicVal: panicVal,
	}
	c.remaining.Store(polls)
	return c
}

func (c *panickingCancelContext) Done() <-chan struct{} {
	return c.doneCh
}

func (c *panickingCancelContext) Err() error {
	if c.remaining.Add(-1) <= 0 {
		panic(c.panicVal)
	}
	return nil
}

func makeCustomHighByteTables(t *testing.T) *Tables {
	t.Helper()
	spec := DefaultTableSpec()
	// Add reciprocal high-byte case pairs 0xC0 <-> 0xE0, 0xC1 <-> 0xE1, and 0xDE <-> 0xFF.
	spec.Lower[0xC0] = 0xE0
	spec.Upper[0xE0] = 0xC0
	spec.Props[0xC0] = CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Props[0xE0] = CharProps{Lower: true, Word: true, Graph: true, Print: true}

	spec.Lower[0xC1] = 0xE1
	spec.Upper[0xE1] = 0xC1
	spec.Props[0xC1] = CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Props[0xE1] = CharProps{Lower: true, Word: true, Graph: true, Print: true}

	spec.Lower[0xDE] = 0xFF
	spec.Upper[0xFF] = 0xDE
	spec.Props[0xDE] = CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Props[0xFF] = CharProps{Lower: true, Word: true, Graph: true, Print: true}

	// Mark 0xB0 as a custom digit + xdigit + word.
	spec.Props[0xB0] = CharProps{Digit: true, XDigit: true, Word: true, Graph: true, Print: true}

	tbl, err := NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables(custom) failed: %v", err)
	}
	return tbl
}

func TestCompilerPoolScrubbingAndIsolation(t *testing.T) {
	ctx := context.Background()
	unlim := UnlimitedCompilePolicy()
	epol := DefaultExecPolicy()
	customTbl := makeCustomHighByteTables(t)

	// Build a large pattern exceeding every pooled scratch cap (patBuf > 4096,
	// > 256 AST nodes, > 128 child ptrs, > 64 classes/repeats, > 64 named groups,
	// header directives, lookbehind, subroutine, (*MARK), (*ACCEPT), UCP class).
	var big strings.Builder
	big.WriteString("(*UTF)(*UCP)(*CRLF)(*BSR_ANYCRLF)(*LIMIT_MATCH=17)(*LIMIT_DEPTH=9)(*LIMIT_HEAP=4)")
	big.WriteString("(?(DEFINE)(?<sub0>(?<=a|bb)c))")
	for i := 0; i < 70; i++ {
		big.WriteString("(?<g")
		big.WriteString(strings.Repeat("x", (i%5)+1))
		big.WriteByte(byte('a' + (i % 26)))
		big.WriteByte(byte('0' + (i / 26)))
		big.WriteString(">[a-z0-9]{1,3})")
	}
	big.WriteString("(*MARK:tag1)[\\p{L}\\p{N}_]{2,4}(?&sub0)")
	big.WriteString(strings.Repeat("(?:foo|bar|baz)", 280))
	big.WriteString("(*ACCEPT)")
	if big.Len() <= maxPooledCompilePatBytes {
		t.Fatalf("big pattern len = %d, want > %d", big.Len(), maxPooledCompilePatBytes)
	}

	patBig, err := Compile(ctx, unlim, big.String(), CompileConfig{
		Caseless:  true,
		Multiline: true,
		Tables:    customTbl,
	})
	if err != nil {
		t.Fatalf("Compile(big) failed: %v", err)
	}
	if patBig.CaptureCount() < 71 {
		t.Fatalf("patBig.CaptureCount() = %d, want >= 71", patBig.CaptureCount())
	}

	// Immediately compile a minimal pattern with default config; zero state from
	// patBig may leak across pool reuse.
	patSimple, err := Compile(ctx, unlim, "abc", CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(simple) failed: %v", err)
	}
	if got := patSimple.EffectiveOptions(); got != (EffectiveOptions{Newline: NewlineLF, BSR: BSRUnicode}) {
		t.Fatalf("leaked options: eff=%+v", got)
	}
	if patSimple.EffectiveNewline() != NewlineLF || patSimple.EffectiveBSR() != BSRUnicode {
		t.Fatalf("leaked newline/bsr: nl=%v bsr=%v", patSimple.EffectiveNewline(), patSimple.EffectiveBSR())
	}
	if _, ok := patSimple.PatternLimits().MatchLimit(); ok {
		t.Fatalf("leaked pattern match limit")
	}
	if _, ok := patSimple.PatternLimits().DepthLimit(); ok {
		t.Fatalf("leaked pattern depth limit")
	}
	if _, ok := patSimple.PatternLimits().HeapLimitKiB(); ok {
		t.Fatalf("leaked pattern heap limit")
	}
	if patSimple.CaptureCount() != 0 || patSimple.GroupNames() != nil || patSimple.MaxLookbehind() != 0 || patSimple.MinMatchLength() != 3 {
		t.Fatalf("leaked metadata: caps=%d names=%v lb=%d min=%d",
			patSimple.CaptureCount(), patSimple.GroupNames(), patSimple.MaxLookbehind(), patSimple.MinMatchLength())
	}
	if patSimple.Tables() != DefaultTables() {
		t.Fatalf("leaked custom tables onto default pattern")
	}
	if m, ok, err := patSimple.Find(ctx, epol, "xxabcyy", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(2, 5) {
		t.Fatalf("patSimple.Find failed: m=%+v ok=%v err=%v", m, ok, err)
	}
	if ok, err := patSimple.Matches(ctx, epol, "ABC", MatchConfig{}); err != nil || ok {
		t.Fatalf("patSimple matched uppercase (caseless leaked): ok=%v err=%v", ok, err)
	}

	// Error paths mid-parse / mid-class / mid-lookbehind / mid-budget must scrub
	// pooled scratch cleanly and never poison subsequent compilations.
	badPatterns := []string{
		"[a-z",
		"([a-z]+",
		"(?<=a+)b",
		`(?<dup>a)(?<dup>b)`,
		`(?[\p{L}&`,
		`\k<missing>`,
	}
	for _, bp := range badPatterns {
		if _, err := Compile(ctx, unlim, bp, CompileConfig{UTF: true, UCP: true}); err == nil {
			t.Fatalf("Compile(%q) unexpectedly succeeded", bp)
		}
	}

	// Verify Pattern output slices (prog, dfa.code, classes, repeats, loops)
	// never alias pooled buffers across back-to-back compilations.
	p1, err := Compile(ctx, unlim, `[a-z]{2,4}\d+`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(p1) failed: %v", err)
	}
	p2, err := Compile(ctx, unlim, `[0-9]{1,3}[A-Z]+`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(p2) failed: %v", err)
	}
	if ok, err := p1.Matches(ctx, epol, "abc123", MatchConfig{}); err != nil || !ok {
		t.Fatalf("p1 failed after p2 compile: ok=%v err=%v", ok, err)
	}
	if ok, err := p1.Matches(ctx, epol, "12ABC", MatchConfig{}); err != nil || ok {
		t.Fatalf("p1 falsely matched p2 subject (buffer aliasing): ok=%v err=%v", ok, err)
	}
	if _, ok, err := p1.DFAMatch(ctx, epol, "abc123", DFAMatchConfig{}); err != nil || !ok {
		t.Fatalf("p1.DFAMatch failed after p2 compile: ok=%v err=%v", ok, err)
	}
	if _, ok, err := p2.DFAMatch(ctx, epol, "12ABC", DFAMatchConfig{}); err != nil || !ok {
		t.Fatalf("p2.DFAMatch failed: ok=%v err=%v", ok, err)
	}

	// Verify caller pattern byte-slice mutation after CompileBytes never affects compiled pattern.
	mutPat := []byte("hello_[a-z]+_world")
	pMut, err := CompileBytes(ctx, unlim, mutPat, CompileConfig{})
	if err != nil {
		t.Fatalf("CompileBytes failed: %v", err)
	}
	for i := range mutPat {
		mutPat[i] = 'X'
	}
	if ok, err := pMut.Matches(ctx, epol, "hello_abc_world", MatchConfig{}); err != nil || !ok {
		t.Fatalf("pMut affected by caller slice mutation: ok=%v err=%v", ok, err)
	}

	// Concurrent compilation + execution stress under -race.
	patterns := []string{
		`NEEDLE_TOKEN_42`,
		`^(?P<ts>\d{4}-\d{2}-\d{2})\s+(?P<lvl>[A-Z]+)\s+(?P<msg>\w+)$`,
		`[\p{L}\p{N}_]{2,8}\s+[\p{L}]{2,6}`,
		`(?<=foo|bar)baz`,
		`(?(DEFINE)(?<num>\d+))(?&num)-(?&num)`,
		`[unclosed`,
	}
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for iter := 0; iter < 40; iter++ {
				src := patterns[(id+iter)%len(patterns)]
				var cfg CompileConfig
				if strings.Contains(src, `\p{`) {
					cfg = CompileConfig{UTF: true, UCP: true}
				}
				p, err := Compile(ctx, unlim, src, cfg)
				if src == `[unclosed` {
					if err == nil {
						t.Errorf("expected error for %q", src)
					}
					continue
				}
				if err != nil {
					t.Errorf("Compile(%q) failed: %v", src, err)
					continue
				}
				if _, _, err := p.Find(ctx, epol, "2026-11-21 INFO ok foo baz 12-34 NEEDLE_TOKEN_42", MatchConfig{}); err != nil {
					t.Errorf("Find(%q) error: %v", src, err)
				}
				if _, _, err := p.DFAMatch(ctx, epol, "2026-11-21 INFO ok foo baz 12-34 NEEDLE_TOKEN_42", DFAMatchConfig{}); err != nil {
					t.Errorf("DFAMatch(%q) error: %v", src, err)
				}
			}
		}(g)
	}
	wg.Wait()

	// White-box deterministic pool scrubbing & capacity-cap verification.
	// (a) Mid-size compile below caps: retained scratch slices must have all
	// used/backing slots zeroed after scrubForPool (no leaked bytes or *astNode ptrs).
	midSrc := `(?<k1>[a-z]{1,3})(?<k2>(?[[a-z]&[a-m]])+)(?<=aa|bbb)` + strings.Repeat(`(?:ab|cd)`, 24)
	cMid := acquireCompilerState(nil, unlim, 0, false, 0, 0, NewlineLF, BSRUnicode, DefaultTables(), 255)
	if _, err := cMid.compileBody(midSrc, nil, false, len(midSrc), false, false); err != nil {
		t.Fatalf("compileBody(midSrc) failed: %v", err)
	}
	if len(cMid.astChunks) == 0 || len(cMid.childChunks) == 0 || len(cMid.groupDefs) == 0 || cMid.eclassTokHigh == 0 || cMid.flattenHigh == 0 {
		t.Fatalf("midSrc did not exercise retained scratch buffers: astChunks=%d childChunks=%d groupDefs=%d eclassTokHigh=%d flattenHigh=%d",
			len(cMid.astChunks), len(cMid.childChunks), len(cMid.groupDefs), cMid.eclassTokHigh, cMid.flattenHigh)
	}
	cMid.scrubForPool()
	for i, b := range cMid.patBuf[:cap(cMid.patBuf)] {
		if b != 0 {
			t.Fatalf("patBuf[%d] = 0x%02x after scrub, want 0", i, b)
		}
	}
	for i := range cMid.astInline {
		n := &cMid.astInline[i]
		if n.kind != 0 || n.children != nil || n.condAssert != nil || n.refName != "" || n.calloutStr != nil {
			t.Fatalf("astInline[%d] not zeroed after scrub", i)
		}
	}
	for ci, chunk := range cMid.astChunks {
		for i := range chunk {
			n := &chunk[i]
			if n.kind != 0 || n.children != nil || n.condAssert != nil || n.refName != "" || n.calloutStr != nil {
				t.Fatalf("astChunks[%d][%d] not zeroed after scrub", ci, i)
			}
		}
	}
	for i, ptr := range cMid.childInline {
		if ptr != nil {
			t.Fatalf("childInline[%d] = %p after scrub, want nil", i, ptr)
		}
	}
	for ci, chunk := range cMid.childChunks {
		for i, ptr := range chunk {
			if ptr != nil {
				t.Fatalf("childChunks[%d][%d] = %p after scrub, want nil", ci, i, ptr)
			}
		}
	}
	for i, d := range cMid.groupDefs[:cap(cMid.groupDefs)] {
		if d != (groupDefInfo{}) {
			t.Fatalf("groupDefs[%d] = %+v after scrub, want zero", i, d)
		}
	}
	for i, tok := range cMid.eclassTokBuf[:cap(cMid.eclassTokBuf)] {
		if tok != (eclassToken{}) {
			t.Fatalf("eclassTokBuf[%d] = %+v after scrub, want zero", i, tok)
		}
	}
	for i, ptr := range cMid.flattenBuf[:cap(cMid.flattenBuf)] {
		if ptr != nil {
			t.Fatalf("flattenBuf[%d] = %p after scrub, want nil", i, ptr)
		}
	}
	for i, ent := range cMid.namedEntBuf[:cap(cMid.namedEntBuf)] {
		if ent != (namedGroupEntry{}) {
			t.Fatalf("namedEntBuf[%d] = %+v after scrub, want zero", i, ent)
		}
	}

	// (b) Oversized compile exceeding every cap (including groupDefs > 128,
	// eclassTokBuf > 256, astChunks/childChunks > 4, patBuf > 4096):
	// scrubForPool must release all oversized backing arrays completely.
	var huge strings.Builder
	for i := 0; i < 140; i++ {
		huge.WriteString("(?<n")
		huge.WriteByte(byte('a' + (i / 26)))
		huge.WriteByte(byte('a' + (i % 26)))
		huge.WriteString(">[a-z])")
	}
	huge.WriteString("(?[")
	for i := 0; i < 150; i++ {
		if i > 0 {
			huge.WriteByte('|')
		}
		huge.WriteString("[a-z]")
	}
	huge.WriteString("])")
	huge.WriteString(strings.Repeat("(?:aa|bb)", 350))
	hugeSrc := huge.String()
	cHuge := acquireCompilerState(nil, unlim, 0, false, 0, 0, NewlineLF, BSRUnicode, DefaultTables(), 255)
	if _, err := cHuge.compileBody(hugeSrc, nil, false, len(hugeSrc), false, false); err != nil {
		t.Fatalf("compileBody(hugeSrc) failed: %v", err)
	}
	if cap(cHuge.patBuf) <= maxPooledCompilePatBytes ||
		cap(cHuge.astChunks) <= maxPooledCompileASTChunks ||
		cap(cHuge.childChunks) <= maxPooledCompileChildChunk ||
		cap(cHuge.groupDefs) <= maxPooledCompileGroupDefs ||
		cap(cHuge.eclassTokBuf) <= maxPooledCompileTokens ||
		cap(cHuge.flattenBuf) <= maxPooledCompileFlatten ||
		cap(cHuge.namedEntries) <= maxPooledCompileNamedEnts {
		t.Fatalf("hugeSrc did not exceed all expected caps: pat=%d ast=%d child=%d grp=%d tok=%d flat=%d named=%d",
			cap(cHuge.patBuf), cap(cHuge.astChunks), cap(cHuge.childChunks),
			cap(cHuge.groupDefs), cap(cHuge.eclassTokBuf), cap(cHuge.flattenBuf), cap(cHuge.namedEntries))
	}
	cHuge.scrubForPool()
	if cap(cHuge.patBuf) != 0 ||
		cap(cHuge.astChunks) != 0 ||
		cap(cHuge.childChunks) != 0 ||
		cap(cHuge.groupDefs) != 0 ||
		cap(cHuge.eclassTokBuf) != 0 ||
		cap(cHuge.flattenBuf) != 0 ||
		cap(cHuge.namedEntBuf) > maxPooledCompileNamedEnts {
		t.Fatalf("oversized scratch backing arrays retained after scrubForPool: pat=%d ast=%d child=%d grp=%d tok=%d flat=%d named=%d",
			cap(cHuge.patBuf), cap(cHuge.astChunks), cap(cHuge.childChunks),
			cap(cHuge.groupDefs), cap(cHuge.eclassTokBuf), cap(cHuge.flattenBuf), cap(cHuge.namedEntBuf))
	}
	for i, ent := range cHuge.namedEntBuf[:cap(cHuge.namedEntBuf)] {
		if ent != (namedGroupEntry{}) {
			t.Fatalf("cHuge.namedEntBuf[%d] = %+v after scrub, want zero", i, ent)
		}
	}
}

func TestCompilerBudgetDeterminismAndCancelAcrossPoolReuse(t *testing.T) {
	ctx := context.Background()
	unlim := UnlimitedCompilePolicy()

	findMinMem := func(pat string) uint64 {
		lo, hi := uint64(1), uint64(200_000)
		for lo < hi {
			mid := lo + (hi-lo)/2
			pol, err := NewCompilePolicy(CompilePolicyLimits{
				MaxWork:        UnlimitedLimit[uint64](),
				MaxMemoryBytes: BoundedLimit[uint64](mid),
				MaxParensNest:  UnlimitedLimit[uint32](),
			})
			if err != nil {
				t.Fatalf("NewCompilePolicy failed: %v", err)
			}
			if _, err := Compile(ctx, pol, pat, CompileConfig{}); err == nil {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		return lo
	}

	findMinWork := func(pat string) uint64 {
		lo, hi := uint64(1), uint64(100_000)
		for lo < hi {
			mid := lo + (hi-lo)/2
			pol, err := NewCompilePolicy(CompilePolicyLimits{
				MaxWork:        BoundedLimit[uint64](mid),
				MaxMemoryBytes: UnlimitedLimit[uint64](),
				MaxParensNest:  UnlimitedLimit[uint32](),
			})
			if err != nil {
				t.Fatalf("NewCompilePolicy failed: %v", err)
			}
			if _, err := Compile(ctx, pol, pat, CompileConfig{}); err == nil {
				hi = mid
			} else {
				lo = mid + 1
			}
		}
		return lo
	}

	targets := []string{
		strings.Repeat("a", 40),
		`(?<k>[a-z_]+)=(?<v>[0-9]+)`,
		strings.Repeat("(", 12) + "a" + strings.Repeat(")", 12),
	}
	beforeMem := make([]uint64, len(targets))
	beforeWork := make([]uint64, len(targets))
	for i, pat := range targets {
		beforeMem[i] = findMinMem(pat)
		beforeWork[i] = findMinWork(pat)
		if beforeMem[i] <= 1024 {
			t.Fatalf("pattern %d: min memory = %d, expected non-trivial accounting > 1024", i, beforeMem[i])
		}
		if beforeWork[i] <= 10 {
			t.Fatalf("pattern %d: min work = %d, expected non-trivial accounting > 10", i, beforeWork[i])
		}
	}
	if mem41 := findMinMem(targets[0] + "a"); mem41 <= beforeMem[0] {
		t.Fatalf("41-char pattern min memory %d did not exceed 40-char min memory %d", mem41, beforeMem[0])
	}

	// Warm pooled scratch slabs with a much larger pattern.
	warmPat := strings.Repeat("(", 40) + strings.Repeat("[a-z0-9]{1,3}", 30) + strings.Repeat(")", 40)
	if _, err := Compile(ctx, unlim, warmPat, CompileConfig{}); err != nil {
		t.Fatalf("Compile(warmPat) failed: %v", err)
	}

	// Pooled capacities must never relax or perturb deterministic memory/work limits.
	var le *LimitError
	for i, pat := range targets {
		afterMem := findMinMem(pat)
		afterWork := findMinWork(pat)
		if afterMem != beforeMem[i] {
			t.Fatalf("pattern %d: min memory shifted after pool warmup: %d -> %d", i, beforeMem[i], afterMem)
		}
		if afterWork != beforeWork[i] {
			t.Fatalf("pattern %d: min work shifted after pool warmup: %d -> %d", i, beforeWork[i], afterWork)
		}
		memBelow, _ := NewCompilePolicy(CompilePolicyLimits{
			MaxWork:        UnlimitedLimit[uint64](),
			MaxMemoryBytes: BoundedLimit[uint64](afterMem - 1),
			MaxParensNest:  UnlimitedLimit[uint32](),
		})
		if _, err := Compile(ctx, memBelow, pat, CompileConfig{}); !errors.As(err, &le) || le.Phase != PhaseCompile || le.Kind != LimitMemory {
			t.Fatalf("pattern %d at maxMem-1: err = %v, want LimitMemory", i, err)
		}
		workBelow, _ := NewCompilePolicy(CompilePolicyLimits{
			MaxWork:        BoundedLimit[uint64](afterWork - 1),
			MaxMemoryBytes: UnlimitedLimit[uint64](),
			MaxParensNest:  UnlimitedLimit[uint32](),
		})
		if _, err := Compile(ctx, workBelow, pat, CompileConfig{}); !errors.As(err, &le) || le.Phase != PhaseCompile || le.Kind != LimitWork {
			t.Fatalf("pattern %d at maxWork-1: err = %v, want LimitWork", i, err)
		}
	}

	// Parens nest limit must remain exact after warming groupStackBuf to depth 40.
	nestPol, _ := NewCompilePolicy(CompilePolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
		MaxParensNest:  BoundedLimit[uint32](10),
	})
	if _, err := Compile(ctx, nestPol, strings.Repeat("(", 10)+"a"+strings.Repeat(")", 10), CompileConfig{}); err != nil {
		t.Fatalf("Compile(depth=10, limit=10) failed: %v", err)
	}
	if _, err := Compile(ctx, nestPol, strings.Repeat("(", 11)+"a"+strings.Repeat(")", 11), CompileConfig{}); !errors.As(err, &le) || le.Kind != LimitParensNest {
		t.Fatalf("Compile(depth=11, limit=10) = %v, want LimitParensNest", err)
	}

	// Cancellation mid-compilation must be honored even under UnlimitedCompilePolicy
	// after passing the entry ctx.Err() check.
	longPat := strings.Repeat("(?:[a-z]+|[0-9]+)", 120)
	cancelCtx := newCountdownCancelContext(3) // passes entry check, cancels on mid-compile work tick
	if _, err := Compile(cancelCtx, unlim, longPat, CompileConfig{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("Compile(unlimited, mid-compile cancel) = %v, want context.Canceled", err)
	}
}

func TestUCPLatin1PropertyBitmapAndTablesCBitsEquivalence(t *testing.T) {
	checkUCP := func(ptype, pdata uint16) {
		for _, negated := range []bool{false, true} {
			// Seed dst with a non-zero bit pattern to verify OR semantics preserve prior bits.
			var seed [32]byte
			seed[0] = 0x05 // bits 0 and 2
			seed[31] = 0x80
			got := seed
			ucp.OrLatin1PropertyBitmap(&got, ptype, pdata, negated)

			want := seed
			for i := 0; i < 256; i++ {
				if ucp.MatchProperty(rune(i), ptype, pdata) != negated {
					want[i>>3] |= 1 << (uint(i) & 7)
				}
			}
			if got != want {
				t.Fatalf("OrLatin1PropertyBitmap(ptype=%d, pdata=%d, neg=%v) mismatch:\n got=%x\nwant=%x",
					ptype, pdata, negated, got, want)
			}
		}
	}

	for gc := uint16(0); gc <= ucp.UcpZ+2; gc++ {
		checkUCP(ucp.PTGC, gc)
	}
	for pc := uint16(0); pc <= ucp.UcpZs+2; pc++ {
		checkUCP(ucp.PTPC, pc)
	}
	for _, pt := range []uint16{
		ucp.PTAny,
		ucp.PTLamp,
		ucp.PTAlnum,
		ucp.PTSpace,
		ucp.PTPXSpace,
		ucp.PTWord,
		ucp.PTUCNC,
		ucp.PTPXGraph,
		ucp.PTPXPrint,
		ucp.PTPXPunct,
		ucp.PTPXXDigit,
	} {
		checkUCP(pt, 0)
	}
	// Fallback property types (scripts, bool props, bidi class, caseset, unknown).
	checkUCP(ucp.PTSC, ucp.UcpLatin)
	checkUCP(ucp.PTSC, ucp.UcpCommon)
	checkUCP(ucp.PTSCX, ucp.UcpLatin)
	checkUCP(ucp.PTBool, ucp.UcpASCII)
	checkUCP(ucp.PTBool, ucp.UcpAlphabetic)
	checkUCP(ucp.PTBidiCl, ucp.UcpBidiL)
	checkUCP(ucp.PTClist, 1)
	checkUCP(999, 0)

	// Verify (*Tables).orCBits matches Props(b) across all 10 fundamental classes
	// and (*Tables).orPOSIXClass / matchPOSIXClassByte match exported Props/Is*
	// predicates across all 14 POSIX classes on both DefaultTables() and a custom *Tables.
	customTbl := makeCustomHighByteTables(t)
	posixOracle := func(tbl *Tables, spec string, caseless bool, b byte) bool {
		switch spec {
		case "alpha":
			return tbl.IsAlpha(b)
		case "alnum":
			return tbl.IsAlnum(b)
		case "ascii":
			return tbl.IsASCII(b)
		case "blank":
			return tbl.IsBlank(b)
		case "cntrl":
			return tbl.Props(b).Cntrl
		case "digit":
			return tbl.Props(b).Digit
		case "graph":
			return tbl.Props(b).Graph
		case "lower":
			if caseless {
				return tbl.IsAlpha(b)
			}
			return tbl.Props(b).Lower
		case "print":
			return tbl.Props(b).Print
		case "punct":
			return tbl.Props(b).Punct
		case "space":
			return tbl.Props(b).Space
		case "upper":
			if caseless {
				return tbl.IsAlpha(b)
			}
			return tbl.Props(b).Upper
		case "word":
			return tbl.Props(b).Word
		case "xdigit":
			return tbl.Props(b).XDigit
		default:
			t.Fatalf("unexpected POSIX spec %q", spec)
			return false
		}
	}
	posixNames := []string{
		"alpha", "alnum", "ascii", "blank", "cntrl", "digit", "graph",
		"lower", "print", "punct", "space", "upper", "word", "xdigit",
	}
	for _, tbl := range []*Tables{DefaultTables(), customTbl} {
		for classIdx := 0; classIdx < 10; classIdx++ {
			propBit := charProp(1) << classIdx
			for _, negated := range []bool{false, true} {
				var seed [32]byte
				seed[1] = 0xA1
				got := seed
				tbl.orCBits(&got, classIdx, negated)

				want := seed
				for i := 0; i < 256; i++ {
					matched := (tbl.rawProps(byte(i)) & propBit) != 0
					if matched != negated {
						want[i>>3] |= 1 << (uint(i) & 7)
					}
				}
				if got != want {
					t.Fatalf("orCBits(classIdx=%d, neg=%v) mismatch:\n got=%x\nwant=%x",
						classIdx, negated, got, want)
				}
			}
		}
		for _, spec := range posixNames {
			if !isPOSIXClassName(spec) {
				t.Fatalf("isPOSIXClassName(%q) = false, want true", spec)
			}
			for _, caseless := range []bool{false, true} {
				for _, negated := range []bool{false, true} {
					var seed [32]byte
					seed[0] = 0x11
					seed[31] = 0x42
					got := seed
					if !tbl.orPOSIXClass(&got, spec, caseless, negated) {
						t.Fatalf("orPOSIXClass(%q, %v, %v) returned false", spec, caseless, negated)
					}
					want := seed
					for i := 0; i < 256; i++ {
						if posixOracle(tbl, spec, caseless, byte(i)) != negated {
							want[i>>3] |= 1 << (uint(i) & 7)
						}
					}
					if got != want {
						t.Fatalf("orPOSIXClass(%q, caseless=%v, neg=%v) mismatch:\n got=%x\nwant=%x",
							spec, caseless, negated, got, want)
					}
				}
			}
			for _, sample := range []byte{'/', '\\', ' ', '\t', '\n', 'a', 'A', '0', '_', 0xB0, 0xDE, 0xFF} {
				m, ok := tbl.matchPOSIXClassByte(spec, sample)
				if !ok || m != posixOracle(tbl, spec, false, sample) {
					t.Fatalf("matchPOSIXClassByte(%q, 0x%02x) = (%v, %v), want (%v, true)",
						spec, sample, m, ok, posixOracle(tbl, spec, false, sample))
				}
			}
		}
		var scratch [32]byte
		if tbl.orPOSIXClass(&scratch, "bogus", false, false) || isPOSIXClassName("bogus") {
			t.Fatalf("unknown POSIX class name unexpectedly accepted")
		}
		if m, ok := tbl.matchPOSIXClassByte("bogus", '/'); ok || m {
			t.Fatalf("matchPOSIXClassByte(bogus) = (%v, %v), want (false, false)", m, ok)
		}
	}
}

func TestTableCasePartnerFlipCaseEquivalence(t *testing.T) {
	customTbl := makeCustomHighByteTables(t)
	for name, tbl := range map[string]*Tables{
		"default": DefaultTables(),
		"custom":  customTbl,
	} {
		for i := 0; i < 256; i++ {
			b := byte(i)
			target := tbl.ToLower(b)
			var partners []byte
			for j := 0; j < 256; j++ {
				if byte(j) != b && tbl.ToLower(byte(j)) == target {
					partners = append(partners, byte(j))
				}
			}
			flipped := tbl.FlipCase(b)
			if len(partners) == 0 {
				if flipped != b {
					t.Fatalf("%s table byte 0x%02x: FlipCase=0x%02x, want self (no ToLower partner)", name, b, flipped)
				}
			} else if len(partners) != 1 || flipped != partners[0] {
				t.Fatalf("%s table byte 0x%02x: FlipCase=0x%02x, ToLower partners=%x", name, b, flipped, partners)
			}
		}
	}

	// Verify caseless custom-table compilation study & matching across VM and DFA.
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	epol := DefaultExecPolicy()
	pat, err := CompileBytes(ctx, cpol, []byte{0xC0, 'a', 0xE1}, CompileConfig{
		Caseless: true,
		Tables:   customTbl,
	})
	if err != nil {
		t.Fatalf("CompileBytes(custom caseless) failed: %v", err)
	}
	subj := []byte{'x', 'x', 0xE0, 'A', 0xC1, 'y'}
	m, ok, err := pat.FindBytes(ctx, epol, subj, MatchConfig{})
	if err != nil || !ok || m.Span() != NewSpan(2, 5) {
		t.Fatalf("FindBytes(custom caseless) = (%+v, %v, %v), want [2,5)", m, ok, err)
	}
	dr, dok, err := pat.DFAMatchBytes(ctx, epol, subj, DFAMatchConfig{})
	if err != nil || !dok || dr.Span() != NewSpan(2, 5) {
		t.Fatalf("DFAMatchBytes(custom caseless) = (%+v, %v, %v), want [2,5)", dr, dok, err)
	}

	// Verify mixed caseless + case-sensitive literal rejects pure-literal caseless fast path
	// (exercising byteHasTableCasePartner on both default and custom high-byte tables).
	patMixedDefault, err := Compile(ctx, cpol, `(?i)a(?-i)b`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(mixed default) failed: %v", err)
	}
	if patMixedDefault.study.isPureLiteral {
		t.Fatalf("mixed caseless/case-sensitive literal must not be classified as pure literal")
	}
	if ok, err := patMixedDefault.Matches(ctx, epol, "AB", MatchConfig{}); err != nil || ok {
		t.Fatalf("mixed default matched \"AB\": ok=%v err=%v", ok, err)
	}
	if ok, err := patMixedDefault.Matches(ctx, epol, "Ab", MatchConfig{}); err != nil || !ok {
		t.Fatalf("mixed default failed on \"Ab\": ok=%v err=%v", ok, err)
	}

	patMixedCustom, err := CompileBytes(ctx, cpol, []byte{'(', '?', 'i', ')', 0xC0, '(', '?', '-', 'i', ')', 0xE1}, CompileConfig{
		Tables: customTbl,
	})
	if err != nil {
		t.Fatalf("CompileBytes(mixed custom) failed: %v", err)
	}
	if patMixedCustom.study.isPureLiteral {
		t.Fatalf("mixed custom-table literal must not be classified as pure literal")
	}
	if ok, err := patMixedCustom.MatchesBytes(ctx, epol, []byte{0xE0, 0xC1}, MatchConfig{}); err != nil || ok {
		t.Fatalf("mixed custom falsely matched flipped case-sensitive byte: ok=%v err=%v", ok, err)
	}
	if ok, err := patMixedCustom.MatchesBytes(ctx, epol, []byte{0xE0, 0xE1}, MatchConfig{}); err != nil || !ok {
		t.Fatalf("mixed custom failed to match valid subject: ok=%v err=%v", ok, err)
	}

	// Verify byte 0xFF caseless firstCU and reqCU prefiltering with custom tables (0xDE <-> 0xFF).
	patFFFirst, err := Compile(ctx, cpol, `(?i)\xff`, CompileConfig{Tables: customTbl})
	if err != nil {
		t.Fatalf("Compile((?i)\\xff) failed: %v", err)
	}
	if !patFFFirst.dfa.hasFirstCU || patFFFirst.dfa.firstCU != 0xFF || patFFFirst.dfa.firstCU2 != 0xDE || patFFFirst.study.firstCU2 != 0xDE {
		t.Fatalf("patFFFirst dfa study = (has=%v cu=0x%02x cu2=0x%02x studyCU2=0x%02x), want (true, 0xff, 0xde, 0xde)",
			patFFFirst.dfa.hasFirstCU, patFFFirst.dfa.firstCU, patFFFirst.dfa.firstCU2, patFFFirst.study.firstCU2)
	}
	if m, ok, err := patFFFirst.FindBytes(ctx, epol, []byte{0xDE}, MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 1) {
		t.Fatalf("FindBytes((?i)\\xff, 0xDE) = (%+v, %v, %v), want [0,1)", m, ok, err)
	}
	// Also force PrefilterVM and FindPartialBytes so study.firstCU2 is exercised directly
	// rather than bypassed by runPureLiteralFast.
	if m, ok, err := patFFFirst.FindBytes(strategy.WithForced(ctx, strategy.PrefilterVM), epol, []byte{'z', 0xDE}, MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(1, 2) {
		t.Fatalf("FindBytes(PrefilterVM (?i)\\xff, z+0xDE) = (%+v, %v, %v), want [1,2)", m, ok, err)
	}
	patFFPartial, err := Compile(ctx, cpol, `(?i)\xffa`, CompileConfig{Tables: customTbl})
	if err != nil {
		t.Fatalf("Compile((?i)\\xffa) failed: %v", err)
	}
	if pr, err := patFFPartial.FindPartialBytes(ctx, epol, []byte{'z', 0xDE}, PartialMatchConfig{Mode: PartialSoft}); err != nil || pr.Outcome() != PartialOutcomePartial {
		t.Fatalf("FindPartialBytes((?i)\\xffa, z+0xDE) = (%+v, %v), want Partial", pr, err)
	} else if psp, ok := pr.PartialSpan(); !ok || psp != NewSpan(1, 2) {
		t.Fatalf("FindPartialBytes((?i)\\xffa) PartialSpan = (%+v, %v), want ([1,2), true)", psp, ok)
	}
	if dr, dok, err := patFFFirst.DFAMatchBytes(ctx, epol, []byte{0xDE}, DFAMatchConfig{}); err != nil || !dok || dr.Span() != NewSpan(0, 1) {
		t.Fatalf("DFAMatchBytes((?i)\\xff, 0xDE) = (%+v, %v, %v), want [0,1)", dr, dok, err)
	}

	patFFReq, err := Compile(ctx, cpol, `(?i)[a-z]+\xff`, CompileConfig{Tables: customTbl})
	if err != nil {
		t.Fatalf("Compile((?i)[a-z]+\\xff) failed: %v", err)
	}
	if !patFFReq.dfa.hasReqCU || patFFReq.dfa.reqCU != 0xFF || patFFReq.dfa.reqCU2 != 0xDE || patFFReq.study.reqCU2 != 0xDE {
		t.Fatalf("patFFReq dfa study = (has=%v cu=0x%02x cu2=0x%02x studyCU2=0x%02x), want (true, 0xff, 0xde, 0xde)",
			patFFReq.dfa.hasReqCU, patFFReq.dfa.reqCU, patFFReq.dfa.reqCU2, patFFReq.study.reqCU2)
	}
	if m, ok, err := patFFReq.FindBytes(ctx, epol, []byte{'a', 0xDE}, MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 2) {
		t.Fatalf("FindBytes((?i)[a-z]+\\xff, a+0xDE) = (%+v, %v, %v), want [0,2)", m, ok, err)
	}
	if dr, dok, err := patFFReq.DFAMatchBytes(ctx, epol, []byte{'a', 0xDE}, DFAMatchConfig{}); err != nil || !dok || dr.Span() != NewSpan(0, 2) {
		t.Fatalf("DFAMatchBytes((?i)[a-z]+\\xff, a+0xDE) = (%+v, %v, %v), want [0,2)", dr, dok, err)
	}

	// In 8-bit !UTF + UCP mode, Latin-1 pairs < 256 (0xC0 <-> 0xE0) resolve their UCP partner,
	// and 0xFF (UCD_OTHERCASE 0x0178) preserves PCRE2 10.49's uint8_t truncation (0x78 'x') so
	// callout/abort candidate traces match upstream byte-for-byte.
	patUCPLatin, err := Compile(ctx, cpol, `(?i)\xc0[0-9]+\xd8`, CompileConfig{UCP: true})
	if err != nil {
		t.Fatalf("Compile(UCP Latin-1) failed: %v", err)
	}
	if patUCPLatin.dfa.firstCU2 != 0xE0 || patUCPLatin.study.firstCU2 != 0xE0 || patUCPLatin.dfa.reqCU2 != 0xF8 || patUCPLatin.study.reqCU2 != 0xF8 {
		t.Fatalf("patUCPLatin study = (fCU2=0x%02x/%02x rCU2=0x%02x/%02x), want (0xe0, 0xf8)",
			patUCPLatin.dfa.firstCU2, patUCPLatin.study.firstCU2, patUCPLatin.dfa.reqCU2, patUCPLatin.study.reqCU2)
	}
	if m, ok, err := patUCPLatin.FindBytes(ctx, epol, []byte{0xE0, '7', 0xF8}, MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 3) {
		t.Fatalf("FindBytes(UCP Latin-1) = (%+v, %v, %v), want [0,3)", m, ok, err)
	}
	if pr, err := patUCPLatin.FindPartialBytes(ctx, epol, []byte{'x', 0xE0, '7'}, PartialMatchConfig{Mode: PartialSoft}); err != nil || pr.Outcome() != PartialOutcomePartial {
		t.Fatalf("FindPartialBytes(UCP Latin-1) = (%+v, %v), want Partial", pr, err)
	} else if psp, ok := pr.PartialSpan(); !ok || psp != NewSpan(1, 3) {
		t.Fatalf("FindPartialBytes(UCP Latin-1) PartialSpan = (%+v, %v), want ([1,3), true)", psp, ok)
	}
	patUCPCallout, err := Compile(ctx, cpol, `(?C1)(?i)\xff`, CompileConfig{UCP: true})
	if err != nil {
		t.Fatalf("Compile((?C1)(?i)\\xff) failed: %v", err)
	}
	if patUCPCallout.dfa.firstCU != 0xFF || patUCPCallout.dfa.firstCU2 != 0x78 || patUCPCallout.study.firstCU2 != 0x78 {
		t.Fatalf("patUCPCallout study = (cu=0x%02x cu2=0x%02x studyCU2=0x%02x), want (0xff, 0x78, 0x78)",
			patUCPCallout.dfa.firstCU, patUCPCallout.dfa.firstCU2, patUCPCallout.study.firstCU2)
	}
	abortHandler := func(CalloutView) CalloutAction { return CalloutAbort(7) }
	var ce *CalloutError
	if _, _, err := patUCPCallout.Find(ctx, epol, "x", MatchConfig{Callout: abortHandler}); !errors.As(err, &ce) || ce.AbortCode != 7 {
		t.Fatalf("Find((?C1)(?i)\\xff on \"x\") err = %v, want CalloutError(7)", err)
	}
	if _, err := patUCPCallout.FindPartial(ctx, epol, "x", PartialMatchConfig{Mode: PartialSoft, Callout: abortHandler}); !errors.As(err, &ce) || ce.AbortCode != 7 {
		t.Fatalf("FindPartial((?C1)(?i)\\xff on \"x\") err = %v, want CalloutError(7)", err)
	}
	if _, _, err := patUCPCallout.DFAMatch(ctx, epol, "x", DFAMatchConfig{Callout: abortHandler}); !errors.As(err, &ce) || ce.AbortCode != 7 {
		t.Fatalf("DFAMatch((?C1)(?i)\\xff on \"x\") err = %v, want CalloutError(7)", err)
	}

	// DFAMatchCopyMatchedSubject via shared copyMatchedSubjectBytes (non-empty and empty subjects).
	patDFAEmpty, err := Compile(ctx, cpol, `a*`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a*) failed: %v", err)
	}
	origBuf := []byte("aa")
	drCopy, dok, err := patDFAEmpty.DFAMatchBytes(ctx, epol, origBuf, DFAMatchConfig{CopyMatchedSubject: true})
	if err != nil || !dok {
		t.Fatalf("DFAMatchBytes(copy non-empty) failed: (%v, %v)", dok, err)
	}
	origBuf[0] = 'z'
	if got, has := drCopy.CopiedSubject(); !has || string(got) != "aa" {
		t.Fatalf("DFAMatchBytes(copy non-empty) CopiedSubject = (%q, %v), want (\"aa\", true)", got, has)
	}
	drEmpty, dok, err := patDFAEmpty.DFAMatch(ctx, epol, "", DFAMatchConfig{CopyMatchedSubject: true})
	if err != nil || !dok {
		t.Fatalf("DFAMatch(copy empty) failed: (%v, %v)", dok, err)
	}
	if got, has := drEmpty.CopiedSubject(); !has || len(got) != 0 {
		t.Fatalf("DFAMatch(copy empty) CopiedSubject = (%q, %v), want (\"\", true)", got, has)
	}

	// studyDFA start-bitmap caseless pair promotion ((?:A0|a1)) populates firstCU2 = pairB.
	patPromote, err := Compile(ctx, cpol, `(?:A0|a1)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?:A0|a1)) failed: %v", err)
	}
	if !patPromote.dfa.hasFirstCU || patPromote.dfa.firstCU != 'A' || patPromote.dfa.firstCU2 != 'a' || patPromote.study.firstCU2 != 'a' {
		t.Fatalf("patPromote study = (has=%v cu=%q cu2=%q studyCU2=%q), want (true, 'A', 'a', 'a')",
			patPromote.dfa.hasFirstCU, patPromote.dfa.firstCU, patPromote.dfa.firstCU2, patPromote.study.firstCU2)
	}
	if m, ok, err := patPromote.Find(ctx, epol, "zzz a1", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(4, 6) {
		t.Fatalf("Find(patPromote, \"zzz a1\") = (%+v, %v, %v), want [4,6)", m, ok, err)
	}
}

func TestSharedPrefilterVMAndDFAParityAndBudgets(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	unlimExec := UnlimitedExecPolicy()

	type subjExpect struct {
		subj   string
		wantOK bool
		want   string // expected matched substring when wantOK
	}
	cases := []struct {
		name     string
		pattern  string
		cfg      CompileConfig
		subjects []subjExpect
	}{
		{
			name:    "SingleFirstCU",
			pattern: `NEEDLE_[0-9]+`,
			subjects: []subjExpect{
				{strings.Repeat("alpha beta ", 200) + "NEEDLE_42 tail", true, "NEEDLE_42"},
				{strings.Repeat("N_miss ", 40) + "NEEDLE_99", true, "NEEDLE_99"},
				{strings.Repeat("alpha beta ", 200), false, ""},
			},
		},
		{
			name:    "CaselessDualFirstCU",
			pattern: `(?i)needle_[0-9]+`,
			subjects: []subjExpect{
				// Both case orders where BOTH firstCU and firstCU2 match earlier vs later:
				// ensures findFirstCU returns min(pp1, pp2), never max(pp1, pp2).
				{"xx needle_1 NEEDLE_2", true, "needle_1"},
				{"xx NEEDLE_1 needle_2", true, "NEEDLE_1"},
				{strings.Repeat("alpha ", 100) + "n_bad " + strings.Repeat("beta ", 50) + "N_bad " + "nEeDlE_7!", true, "nEeDlE_7"},
				{strings.Repeat("alpha ", 100) + "N_bad " + "n_bad " + "NEEDLE_1", true, "NEEDLE_1"},
				{strings.Repeat("alpha ", 100) + "needle_5", true, "needle_5"},
				{strings.Repeat("alpha ", 100) + "N_only_no_match", false, ""},
				{strings.Repeat("alpha ", 100) + "n_only_no_match", false, ""},
			},
		},
		{
			name:    "CaselessReqCU",
			pattern: `(?i)[a-y]+z`,
			subjects: []subjExpect{
				{strings.Repeat("abcd ", 80) + "abcZ", true, "abcZ"},
				{strings.Repeat("abcd ", 80) + "abcz", true, "abcz"},
				{strings.Repeat("abcd ", 80) + "abcy", false, ""},
			},
		},
		{
			name:    "StartBitsMultiAlt",
			pattern: `(?:alpha|beta|gamma|delta)_[0-9]+`,
			subjects: []subjExpect{
				{strings.Repeat("xyz 123 ", 600) + "alpha_bad " + strings.Repeat("qrs ", 400) + "delta_88", true, "delta_88"},
				{strings.Repeat("xyz 123 ", 600) + "gamma_7", true, "gamma_7"},
				{strings.Repeat("xyz 123 ", 600), false, ""},
			},
		},
		{
			name:    "FirstLineWithDualFirstCUAndStartBits",
			pattern: `(?i)needle_[0-9]+`,
			cfg:     CompileConfig{FirstLine: true},
			subjects: []subjExpect{
				{"first line n_bad NEEDLE_1\nsecond line NEEDLE_2", true, "NEEDLE_1"},
				{"first line no hit\nsecond line NEEDLE_2", false, ""},
				{"first line N_bad n_bad\nNEEDLE_3", false, ""},
			},
		},
		{
			name:    "FirstLineWithStartBits",
			pattern: `(?:alpha|beta)_[0-9]+`,
			cfg:     CompileConfig{FirstLine: true},
			subjects: []subjExpect{
				{"xxxx alpha_1\nbeta_2", true, "alpha_1"},
				{"xxxx yyyy\nalpha_1", false, ""},
			},
		},
		{
			name:    "FirstLineUTFAndCRLF",
			pattern: `(*ANYCRLF)(?:α|β)_[0-9]+`,
			cfg:     CompileConfig{FirstLine: true, UTF: true},
			subjects: []subjExpect{
				{"привет α_1\r\nβ_2", true, "α_1"},
				{"привет мир\r\nα_1", false, ""},
			},
		},
		{
			name:    "StartLineMultilineUTFAndCRLF",
			pattern: `(*ANYCRLF)^.*(?:foo|bar)_[0-9]+`,
			cfg:     CompileConfig{Multiline: true, UTF: true},
			subjects: []subjExpect{
				{"первая строка\r\nвторая foo_7\r\nтретья", true, "вторая foo_7"},
				{"line1\r\nline2\r\nbar_9", true, "bar_9"},
				{"line1\r\nline2\r\nnope", false, ""},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pat, err := Compile(ctx, cpol, tc.pattern, tc.cfg)
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", tc.pattern, err)
			}
			for _, se := range tc.subjects {
				subj := se.subj
				subjBytes := []byte(subj)
				mS, okS, err := pat.Find(ctx, unlimExec, subj, MatchConfig{})
				if err != nil {
					t.Fatalf("Find(string) error: %v", err)
				}
				mB, okB, err := pat.FindBytes(ctx, unlimExec, subjBytes, MatchConfig{})
				if err != nil {
					t.Fatalf("FindBytes error: %v", err)
				}
				dS, dokS, err := pat.DFAMatch(ctx, unlimExec, subj, DFAMatchConfig{})
				if err != nil {
					t.Fatalf("DFAMatch(string) error: %v", err)
				}
				dB, dokB, err := pat.DFAMatchBytes(ctx, unlimExec, subjBytes, DFAMatchConfig{})
				if err != nil {
					t.Fatalf("DFAMatchBytes error: %v", err)
				}
				if okS != se.wantOK || okB != se.wantOK || dokS != se.wantOK || dokB != se.wantOK {
					t.Fatalf("match mismatch on %q/%q: want=%v got vmS=%v vmB=%v dfaS=%v dfaB=%v",
						tc.pattern, subj, se.wantOK, okS, okB, dokS, dokB)
				}
				if se.wantOK {
					wantIdx := strings.Index(subj, se.want)
					wantSpan := NewSpan(wantIdx, wantIdx+len(se.want))
					if mS.Span() != wantSpan || mB.Span() != wantSpan || dS.Span() != wantSpan || dB.Span() != wantSpan {
						t.Fatalf("span mismatch on %q: want=%v got vmS=%v vmB=%v dfaS=%v dfaB=%v",
							tc.pattern, wantSpan, mS.Span(), mB.Span(), dS.Span(), dB.Span())
					}
				}
			}
		})
	}

	// Finite pattern-embedded (*LIMIT_MATCH=d) under UnlimitedExecPolicy + context.Background()
	// must disable mb.unlimited and enforce LimitWork with FromPatternDirective=true.
	patLim, err := Compile(ctx, cpol, `(*LIMIT_MATCH=4)(?:alpha|beta|gamma)[0-9]+`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patLim) failed: %v", err)
	}
	missSubj := strings.Repeat("alphaX betaX gammaX ", 50)
	var le *LimitError
	if _, _, err := patLim.DFAMatch(ctx, unlimExec, missSubj, DFAMatchConfig{}); !errors.As(err, &le) || le.Kind != LimitWork || !le.FromPatternDirective || le.Limit != 4 {
		t.Fatalf("DFAMatch((*LIMIT_MATCH=4)) = %v, want LimitWork(FromPatternDirective=true, Limit=4)", err)
	}

	// Post-entry cancellation under UnlimitedExecPolicy must fire inside:
	// (a) startBits scan, (b) firstCU multi-window scan, (c) reqCU multi-window scan,
	// (d) internalDFAMatch state-bank duplicate loop, (e) firstline scan (VM + DFA),
	// and (f) startline scan (VM + DFA).
	checkMidCancelDFA := func(label string, pat *Pattern, subj string, polls int64) {
		t.Helper()
		cctx := newCountdownCancelContext(polls)
		if _, _, err := pat.DFAMatch(cctx, unlimExec, subj, DFAMatchConfig{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("DFAMatch(%s cancel) = %v, want context.Canceled (remaining=%d)", label, err, cctx.remaining.Load())
		}
		if got := cctx.remaining.Load(); got != 0 {
			t.Fatalf("DFAMatch(%s cancel) remaining polls = %d, want 0 (mid-execution poll)", label, got)
		}
	}
	checkMidCancelVM := func(label string, pat *Pattern, subj string, polls int64) {
		t.Helper()
		cctx := newCountdownCancelContext(polls)
		if _, _, err := pat.Find(cctx, unlimExec, subj, MatchConfig{}); !errors.Is(err, context.Canceled) {
			t.Fatalf("Find(%s cancel) = %v, want context.Canceled (remaining=%d)", label, err, cctx.remaining.Load())
		}
		if got := cctx.remaining.Load(); got != 0 {
			t.Fatalf("Find(%s cancel) remaining polls = %d, want 0 (mid-execution poll)", label, got)
		}
	}
	patSB, _ := Compile(ctx, cpol, `(?:alpha|beta)[0-9]+`, CompileConfig{})
	checkMidCancelDFA("startBits", patSB, strings.Repeat("z", 16384), 2)
	// Countdown 3 passes entry check + window 0 and cancels on window 1 (>= 4096 bytes).
	patFCU, _ := Compile(ctx, cpol, `NEEDLE_42`, CompileConfig{})
	checkMidCancelDFA("firstCU", patFCU, strings.Repeat("z", 16384), 3)
	patReq, _ := Compile(ctx, cpol, `[a-y]+Z`, CompileConfig{})
	checkMidCancelDFA("reqCU", patReq, "a"+strings.Repeat("b", 16384), 3)
	// 12 alternation branches on 1-byte "a" with OptNoStartOptimize (no prefilter
	// polls): outer+inner ticks stay ~28 (< 64), while the dup-check loop adds 66 ticks
	// so the 64-tick cancellation poll fires exclusively inside the dup-check loop.
	patDup, _ := Compile(ctx, cpol, `(?:`+strings.Repeat("a|", 11)+`a)`, CompileConfig{NoStartOptimize: true})
	checkMidCancelDFA("dup-loop", patDup, "a", 2)
	// Non-vacuous firstline cancel: (?:z|y) has hasFirstCU=false, hasReqCU=false, and
	// subj[0]=='z' matches immediately at offset 0 if prefilterFindFirstLineEnd skips polling.
	patFL, _ := Compile(ctx, cpol, `(?:z|y)`, CompileConfig{FirstLine: true})
	flSubj := "z" + strings.Repeat("a", 16384) + "\n"
	checkMidCancelDFA("firstline", patFL, flSubj, 2)
	checkMidCancelVM("firstline", patFL, flSubj, 2)
	// Non-vacuous startline cancel: ^(?:foo|bar) has no reqCU and fails at offset 0 ('x')
	// in < 10 ticks, then enters prefilterAdvanceStartLine at offset 1; if polling is
	// skipped, both VM and DFA jump directly to "\nfoo" and match without polling again.
	patSL, _ := Compile(ctx, cpol, `^(?:foo|bar)`, CompileConfig{Multiline: true})
	slSubj := "x" + strings.Repeat("z", 16384) + "\nfoo"
	checkMidCancelDFA("startline", patSL, slSubj, 2)
	checkMidCancelVM("startline", patSL, slSubj, 2)

	// checkReqCU early-rejection and reqCUOffset boundary under tight MaxWork:
	// (1) [a-y]+Z has hasStartBits=true, hasReqCU=true ('Z'). On 200 'a' bytes with no 'Z',
	// checkReqCU rejects at candidate 0 before exhausting MaxWork=5 on either VM or DFA.
	tightPol, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](5),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(MaxWork=5) failed: %v", err)
	}
	noZ := strings.Repeat("a", 200)
	if _, ok, err := patReq.Find(ctx, tightPol, noZ, MatchConfig{}); err != nil || ok {
		t.Fatalf("Find([a-y]+Z, noZ, MaxWork=5) = (%v, %v), want (false, nil)", ok, err)
	}
	if _, ok, err := patReq.DFAMatch(ctx, tightPol, noZ, DFAMatchConfig{}); err != nil || ok {
		t.Fatalf("DFAMatch([a-y]+Z, noZ, MaxWork=5) = (%v, %v), want (false, nil)", ok, err)
	}

	// (2) a[0-9]+a has hasFirstCU=true ('a'), hasReqCU=true ('a'), so reqCUOffset=1.
	// On "axa123", candidate 0 finds reqCU at index 2 (setting reqLimit = 2 - 1 = 1) and
	// runs 1 DFA match call; at candidate 2, 2 <= reqLimit must be false so checkReqCU
	// searches subj[3:] and rejects before a second DFA match call would exceed MaxWork=1.
	patFirstAndReq, err := Compile(ctx, cpol, `a[0-9]+a`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a[0-9]+a) failed: %v", err)
	}
	tightPol1, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](1),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(MaxWork=1) failed: %v", err)
	}
	if _, ok, err := patFirstAndReq.DFAMatch(ctx, tightPol1, "axa123", DFAMatchConfig{}); err != nil || ok {
		t.Fatalf("DFAMatch(a[0-9]+a, axa123, MaxWork=1) = (%v, %v), want (false, nil)", ok, err)
	}
	// (3) startBits skipping non-matching bytes must avoid per-offset engine attempts under tight MaxWork.
	// Use disjoint branch characters so hasStartBits=true and hasReqCU=false.
	patSBNoReq, err := Compile(ctx, cpol, `(?:ab|cd)[0-9]+`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?:ab|cd)[0-9]+) failed: %v", err)
	}
	noSB := strings.Repeat("z", 200)
	if _, ok, err := patSBNoReq.Find(ctx, tightPol, noSB, MatchConfig{}); err != nil || ok {
		t.Fatalf("Find((?:ab|cd)[0-9]+, noSB, MaxWork=5) = (%v, %v), want (false, nil)", ok, err)
	}
	if _, ok, err := patSBNoReq.DFAMatch(ctx, tightPol, noSB, DFAMatchConfig{}); err != nil || ok {
		t.Fatalf("DFAMatch((?:ab|cd)[0-9]+, noSB, MaxWork=5) = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestDFAWorkspaceHeaderConsistencyAcrossPartialRestartShortestAndError(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	epol := UnlimitedExecPolicy()

	// 1. Multi-chunk partial-soft + restart across both workspace banks (string & bytes).
	pat, err := Compile(ctx, cpol, `NEEDLE_[0-9]{4}`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	ws := NewDFAWorkspace(128)
	p1, err := pat.DFAPartialMatch(ctx, epol, "xx NEED", DFAPartialMatchConfig{
		Mode:      PartialSoft,
		Workspace: ws,
	})
	if err != nil || p1.Outcome() != PartialOutcomePartial {
		t.Fatalf("chunk 1 partial = (%+v, %v), want Partial", p1, err)
	}
	p2, err := pat.DFAPartialMatchBytes(ctx, epol, []byte("LE_12"), DFAPartialMatchConfig{
		Mode:      PartialSoft,
		Restart:   true,
		Workspace: ws,
	})
	if err != nil || p2.Outcome() != PartialOutcomePartial {
		t.Fatalf("chunk 2 partial = (%+v, %v), want Partial", p2, err)
	}
	res, ok, err := pat.DFAMatch(ctx, epol, "34 tail", DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	})
	if err != nil || !ok || res.Span() != NewSpan(0, 2) {
		t.Fatalf("chunk 3 restart = (%+v, %v, %v), want [0,2)", res, ok, err)
	}

	// 2. PartialHard at dfaOpEOD (\z) and dfaOpEODN (\Z) saves workspace header for restart.
	for _, src := range []string{`abc\z`, `abc\Z`} {
		peod, err := Compile(ctx, cpol, src, CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", src, err)
		}
		wsEOD := NewDFAWorkspace(128)
		pr, err := peod.DFAPartialMatch(ctx, epol, "abc", DFAPartialMatchConfig{
			Mode:      PartialHard,
			Workspace: wsEOD,
		})
		if err != nil || pr.Outcome() != PartialOutcomePartial {
			t.Fatalf("%q PartialHard = (%+v, %v), want Partial", src, pr, err)
		}
		if wsEOD.savedCount < 1 || wsEOD.savedBank > 1 {
			t.Fatalf("%q PartialHard left invalid restart header (count=%d bank=%d)", src, wsEOD.savedCount, wsEOD.savedBank)
		}
		rEOD, okEOD, err := peod.DFAMatch(ctx, epol, "", DFAMatchConfig{
			Restart:   true,
			Workspace: wsEOD,
		})
		if err != nil || !okEOD || rEOD.Span() != NewSpan(0, 0) {
			t.Fatalf("%q DFAMatchRestart(\"\") = (%+v, %v, %v), want [0,0)", src, rEOD, okEOD, err)
		}
	}

	// 3. DFAMatchShortest returns shortest match and writes valid header.
	patAlt, err := Compile(ctx, cpol, `a|ab|abc`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(a|ab|abc) failed: %v", err)
	}
	wsShort := NewDFAWorkspace(128)
	rShort, ok, err := patAlt.DFAMatch(ctx, epol, "abc", DFAMatchConfig{
		Shortest:  true,
		Workspace: wsShort,
	})
	if err != nil || !ok || rShort.Count() != 1 || rShort.Span() != NewSpan(0, 1) {
		t.Fatalf("DFAMatchShortest = (%+v, %v, %v), want count=1 [0,1)", rShort, ok, err)
	}
	if wsShort.savedCount < 1 || wsShort.savedBank > 1 {
		t.Fatalf("DFAMatchShortest left invalid restart header (count=%d bank=%d)", wsShort.savedCount, wsShort.savedBank)
	}

	// 4. Mid-loop DFA workspace overflow invalidates ws.savedCount = 0 so a subsequent
	// DFAMatchRestart fails with RuntimeErrorDFABadRestart rather than resuming stale state.
	patWide, err := Compile(ctx, cpol, `(?:a|a|a|a|a|a|a|a|a|a)b`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patWide) failed: %v", err)
	}
	wsTiny := NewDFAWorkspace(3) // 3 active states per bank max
	var pre *PatternRuntimeError
	if _, _, err := patWide.DFAMatch(ctx, epol, "ab", DFAMatchConfig{Workspace: wsTiny}); !errors.As(err, &pre) || pre.Kind != RuntimeErrorDFAWSSize {
		t.Fatalf("DFAMatch(tiny ws) = %v, want RuntimeErrorDFAWSSize", err)
	}
	if _, _, err := patWide.DFAMatch(ctx, epol, "b", DFAMatchConfig{
		Restart:   true,
		Workspace: wsTiny,
	}); !errors.As(err, &pre) || pre.Kind != RuntimeErrorDFABadRestart {
		t.Fatalf("DFAMatchRestart after overflow = %v, want RuntimeErrorDFABadRestart", err)
	}

	// 5. PartialSoft + DFAMatchRestart across all five recursive internalDFAMatch
	// constructs (dfaOpOnce, dfaOpAssert, dfaOpCond, dfaOpBraPos, dfaOpRecurse).
	recursiveCases := []struct {
		name    string
		pattern string
		first   string
		rest    string
		wantEnd int
	}{
		{"AtomicOnce", `a(?>bc)`, "a", "bc", 2},
		{"PositiveLookahead", `a(?=bc)bc`, "a", "bc", 2},
		{"ConditionalAssert", `a(?(?=bc)bc|de)`, "a", "bc", 2},
		{"PossessiveGroup", `a(?:bc)++`, "a", "bc", 2},
		{"SubroutineRecurse", `(?(DEFINE)(?<x>bc))a(?&x)`, "a", "bc", 2},
	}
	for _, rc := range recursiveCases {
		t.Run("RecursivePartialRestart/"+rc.name, func(t *testing.T) {
			rp, err := Compile(ctx, cpol, rc.pattern, CompileConfig{})
			if err != nil {
				t.Fatalf("Compile(%q) failed: %v", rc.pattern, err)
			}
			rws := NewDFAWorkspace(128)
			pr, err := rp.DFAPartialMatch(ctx, epol, rc.first, DFAPartialMatchConfig{
				Mode:      PartialSoft,
				Workspace: rws,
			})
			if err != nil || pr.Outcome() != PartialOutcomePartial {
				t.Fatalf("%s PartialSoft(%q) = (%+v, %v), want Partial", rc.name, rc.first, pr, err)
			}
			if rws.savedCount < 1 || rws.savedBank > 1 {
				t.Fatalf("%s PartialSoft left invalid restart header (count=%d bank=%d)", rc.name, rws.savedCount, rws.savedBank)
			}
			res, ok, err := rp.DFAMatch(ctx, epol, rc.rest, DFAMatchConfig{
				Restart:   true,
				Workspace: rws,
			})
			if err != nil || !ok || res.Span() != NewSpan(0, rc.wantEnd) {
				t.Fatalf("%s DFAMatchRestart(%q) = (%+v, %v, %v), want [0,%d)", rc.name, rc.rest, res, ok, err, rc.wantEnd)
			}
		})
	}

	// 6. Pre-loop LimitWork (after an earlier bumpalong no-match) and prefilter errors
	// must leave ws.savedCount == 0 so a subsequent DFAMatchRestart fails with RuntimeErrorDFABadRestart.
	patAB, err := Compile(ctx, cpol, `ab`, CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(ab) failed: %v", err)
	}
	wsLim := NewDFAWorkspace(128)
	polWork1, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](1),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(MaxWork=1) failed: %v", err)
	}
	var le *LimitError
	if _, _, err := patAB.DFAMatch(ctx, polWork1, "xx", DFAMatchConfig{Workspace: wsLim}); !errors.As(err, &le) || le.Kind != LimitWork {
		t.Fatalf("DFAMatch(ab, xx, MaxWork=1) = %v, want LimitWork", err)
	}
	if wsLim.savedCount != 0 {
		t.Fatalf("wsLim.savedCount = %d after LimitWork, want 0", wsLim.savedCount)
	}
	if _, _, err := patAB.DFAMatch(ctx, epol, "ab", DFAMatchConfig{
		Restart:   true,
		Workspace: wsLim,
	}); !errors.As(err, &pre) || pre.Kind != RuntimeErrorDFABadRestart {
		t.Fatalf("DFAMatchRestart after pre-loop LimitWork = %v, want RuntimeErrorDFABadRestart", err)
	}

	// Prefilter cancellation on a workspace holding a prior partial match must also
	// invalidate ws.savedCount = 0.
	wsPref := NewDFAWorkspace(128)
	if pr, err := pat.DFAPartialMatch(ctx, epol, "xx NEED", DFAPartialMatchConfig{
		Mode:      PartialSoft,
		Workspace: wsPref,
	}); err != nil || pr.Outcome() != PartialOutcomePartial {
		t.Fatalf("seed partial failed: (%+v, %v)", pr, err)
	}
	cctx := newCountdownCancelContext(2)
	if _, _, err := pat.DFAMatch(cctx, epol, strings.Repeat("z", 16384), DFAMatchConfig{Workspace: wsPref}); !errors.Is(err, context.Canceled) {
		t.Fatalf("DFAMatch(prefilter cancel) = %v, want context.Canceled", err)
	}
	if wsPref.savedCount != 0 {
		t.Fatalf("wsPref.savedCount = %d after prefilter cancel, want 0", wsPref.savedCount)
	}
	if _, _, err := pat.DFAMatch(ctx, epol, "LE_1234", DFAMatchConfig{
		Restart:   true,
		Workspace: wsPref,
	}); !errors.As(err, &pre) || pre.Kind != RuntimeErrorDFABadRestart {
		t.Fatalf("DFAMatchRestart after prefilter cancel = %v, want RuntimeErrorDFABadRestart", err)
	}

	// Matching PCRE2 C pcre2_dfa_match semantics (testinput6): a non-error no-match
	// writes a valid workspace header so a subsequent DFAMatchRestart returns NoMatch
	// (err == nil) rather than RuntimeErrorDFABadRestart.
	patLB, err := Compile(ctx, cpol, `(?<=foo)bar`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?<=foo)bar) failed: %v", err)
	}
	wsNoMatch := NewDFAWorkspace(128)
	if pr, err := patLB.DFAPartialMatch(ctx, epol, "xyzfo", DFAPartialMatchConfig{
		Mode:      PartialSoft,
		Workspace: wsNoMatch,
	}); err != nil || pr.Outcome() != PartialOutcomeNoMatch {
		t.Fatalf("DFAPartialMatch((?<=foo)bar, xyzfo) = (%+v, %v), want NoMatch", pr, err)
	}
	if _, ok, err := patLB.DFAMatch(ctx, epol, "obar", DFAMatchConfig{
		Restart:   true,
		Workspace: wsNoMatch,
	}); err != nil || ok {
		t.Fatalf("DFAMatchRestart after no-match = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestDFACalloutPanicPooledWorkspaceCleanup(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	epol := UnlimitedExecPolicy()

	// Pattern uses lookahead (acquires baseRWS) before triggering callout so we
	// test both baseRWS release and pooled default DFAWorkspace scrubbing on panic.
	pat, err := Compile(ctx, cpol, `(?=abc)a(?C1)bc`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	// 1. Caller-supplied DFAWorkspace: verify releaseDFAWorkspace scrubs mb and
	// releases baseRWS during panic unwind so no baseRWS, subject, or pattern leaks.
	ws := NewDFAWorkspace(128)
	var leakedView CalloutView
	var hasView bool
	var sawBaseRWS bool
	var panicked any
	func() {
		defer func() { panicked = recover() }()
		_, _, _ = pat.DFAMatch(ctx, epol, "abc", DFAMatchConfig{
			Workspace: ws,
			Callout: func(v CalloutView) CalloutAction {
				leakedView = v
				hasView = true
				sawBaseRWS = ws.mb.baseRWS != nil
				panic("dfa-callout-boom")
			},
		})
	}()
	if panicked != "dfa-callout-boom" {
		t.Fatalf("panic value = %v, want dfa-callout-boom", panicked)
	}
	if !hasView || !sawBaseRWS {
		t.Fatalf("expected callout after lookahead baseRWS acquisition: hasView=%v sawBaseRWS=%v", hasView, sawBaseRWS)
	}
	if ws.mb.baseRWS != nil || ws.mb.pat != nil || ws.mb.prog != nil || ws.mb.calloutHandler != nil || ws.mb.subj.s != "" || ws.mb.subj.b != nil {
		t.Fatalf("DFA workspace mb not scrubbed on callout panic unwind: baseRWS=%v pat=%v callout=%v",
			ws.mb.baseRWS, ws.mb.pat, ws.mb.calloutHandler != nil)
	}

	// 2. Default pooled DFAWorkspace (Workspace == nil): panic unwind propagates
	// cleanly and subsequent pooled matches succeed.
	panicked = nil
	func() {
		defer func() { panicked = recover() }()
		_, _, _ = pat.DFAMatch(ctx, epol, "abc", DFAMatchConfig{
			Callout: func(v CalloutView) CalloutAction {
				panic("dfa-pooled-callout-boom")
			},
		})
	}()
	if panicked != "dfa-pooled-callout-boom" {
		t.Fatalf("pooled panic value = %v, want dfa-pooled-callout-boom", panicked)
	}

	// Subsequent match on default pooled workspace must work cleanly with no stale state.
	for i := 0; i < 8; i++ {
		res, ok, err := pat.DFAMatch(ctx, epol, "abc", DFAMatchConfig{})
		if err != nil || !ok || res.Span() != NewSpan(0, 3) {
			t.Fatalf("post-panic DFAMatch iter %d = (%+v, %v, %v), want [0,3)", i, res, ok, err)
		}
	}

	// Accessing leaked CalloutView after panic unwind must panic via generation check.
	var stalePanic any
	func() {
		defer func() { stalePanic = recover() }()
		_ = leakedView.CurrentPosition()
	}()
	if stalePanic == nil {
		t.Fatalf("expected stale CalloutView access after panic to panic")
	}

	// Sanity check bytes vs string identical result with pooled workspace.
	resB, okB, err := pat.DFAMatchBytes(ctx, epol, bytes.Clone([]byte("zzabc")), DFAMatchConfig{})
	if err != nil || !okB || resB.Span() != NewSpan(2, 5) {
		t.Fatalf("post-panic DFAMatchBytes = (%+v, %v, %v), want [2,5)", resB, okB, err)
	}

	// 3. Panicking context.Context.Err() when Callout == nil must still scrub caller-supplied
	// DFAWorkspace (releasing baseRWS, subject, and accounting state) so subsequent reuse
	// under tight MaxMemoryBytes cannot bypass LimitMemory via leaked baseRWS.
	patRWS, err := Compile(ctx, cpol, `(?=a+)a+`, CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatalf("Compile(patRWS) failed: %v", err)
	}
	wsCtx := NewDFAWorkspace(128)
	pctx := newPanickingCancelContext(2, "dfa-ctx-boom")
	panicked = nil
	func() {
		defer func() { panicked = recover() }()
		_, _, _ = patRWS.DFAMatch(pctx, epol, strings.Repeat("a", 400), DFAMatchConfig{
			Workspace: wsCtx,
		})
	}()
	if panicked != "dfa-ctx-boom" {
		t.Fatalf("ctx panic value = %v, want dfa-ctx-boom", panicked)
	}
	if wsCtx.mb.baseRWS != nil || wsCtx.mb.pat != nil || wsCtx.mb.prog != nil || wsCtx.mb.ctx != nil || wsCtx.mb.subj.s != "" || wsCtx.mb.subj.b != nil || wsCtx.mb.rwsHeapBytes != 0 {
		t.Fatalf("DFA workspace mb not scrubbed on ctx.Err() panic: baseRWS=%v pat=%v ctx=%v rwsHeap=%d",
			wsCtx.mb.baseRWS, wsCtx.mb.pat, wsCtx.mb.ctx != nil, wsCtx.mb.rwsHeapBytes)
	}
	// Reuse wsCtx under MaxMemoryBytes=2048 (enough for offsetsBytes=1600, below ensureRWS's 3984-byte minimum).
	tightMemPol, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        UnlimitedLimit[uint64](),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit[uint64](2048),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(MaxMemoryBytes=2048) failed: %v", err)
	}
	var le *LimitError
	if _, _, err := patRWS.DFAMatch(ctx, tightMemPol, "aaa", DFAMatchConfig{Workspace: wsCtx}); !errors.As(err, &le) || le.Kind != LimitMemory {
		t.Fatalf("post-ctx-panic DFAMatch(MaxMemoryBytes=2048) = %v, want LimitMemory", err)
	}
}

func TestStudyCaselessFirstReqSoundness(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// Custom table pairing 0xDE (lower) <-> 0xFF (upper) for 8-bit non-UTF/non-UCP tests.
	specDEFF := DefaultTableSpec()
	specDEFF.Lower[0xFF] = 0xDE
	specDEFF.Upper[0xFF] = 0xFF
	specDEFF.Props[0xFF] = CharProps{Upper: true, Word: true, Graph: true, Print: true}
	specDEFF.Lower[0xDE] = 0xDE
	specDEFF.Upper[0xDE] = 0xFF
	specDEFF.Props[0xDE] = CharProps{Lower: true, Word: true, Graph: true, Print: true}
	tblDEFF, err := NewTables(specDEFF)
	if err != nil {
		t.Fatalf("NewTables(0xDE<->0xFF) failed: %v", err)
	}

	// Custom table pairing 0x80 (upper) <-> 0x81 (lower) to verify UCP ignores
	// character-table case partners on bytes >= 0x80.
	spec8081 := DefaultTableSpec()
	spec8081.Lower[0x80] = 0x81
	spec8081.Upper[0x80] = 0x80
	spec8081.Props[0x80] = CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec8081.Lower[0x81] = 0x81
	spec8081.Upper[0x81] = 0x80
	spec8081.Props[0x81] = CharProps{Lower: true, Word: true, Graph: true, Print: true}
	tbl8081, err := NewTables(spec8081)
	if err != nil {
		t.Fatalf("NewTables(0x80<->0x81) failed: %v", err)
	}

	type soundCase struct {
		name       string
		pat        []byte
		cfg        CompileConfig
		wantMinLen int
		subj       []byte
		wantSpan   Span
	}

	cases := []soundCase{
		// 1. Starter-bitmap 1-bit promotion colliding with caseless reqCU in studyDFA.
		{
			name:       "study_promote_upper_starter_lower_caseless_req",
			pat:        []byte(`A?(?=A)(?:(?i:a))`),
			wantMinLen: 1,
			subj:       []byte("A"),
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "study_promote_with_trailing_non_match",
			pat:        []byte(`A?(?=A)(?:(?i:a))`),
			wantMinLen: 1,
			subj:       []byte("xAX"),
			wantSpan:   NewSpan(1, 2),
		},
		{
			name:       "study_promote_lower_starter_upper_caseless_req",
			pat:        []byte(`a?(?=a)(?:(?i:A))`),
			wantMinLen: 1,
			subj:       []byte("a"),
			wantSpan:   NewSpan(0, 1),
		},
		// 2. Asserted firstCU colliding with reqCU in compileDFA (unanchored & anchored).
		{
			name:       "asserted_caseful_req_caseless",
			pat:        []byte(`(?=A)b?(?i:a)`),
			wantMinLen: 1,
			subj:       []byte("A"),
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "asserted_caseless_req_caseful",
			pat:        []byte(`(?=(?i:a))b?A`),
			wantMinLen: 1,
			subj:       []byte("A"),
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "asserted_caseless_req_caseless_swapped",
			pat:        []byte(`(?=(?i:a))b?(?i:A)`),
			wantMinLen: 1,
			subj:       []byte("a"),
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "asserted_alt_req_caseless",
			pat:        []byte(`(?=A)(?:(?i:a)|b(?i:a))`),
			wantMinLen: 1,
			subj:       []byte("xA"),
			wantSpan:   NewSpan(1, 2),
		},
		{
			name:       "anchored_asserted_no_reqvary_minlen_1",
			pat:        []byte(`(?=A)^(?:(?i:a)|[ab](?i:a))`),
			wantMinLen: 1,
			subj:       []byte("A"),
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "opt_anchored_asserted_no_reqvary_minlen_1",
			pat:        []byte(`(?=A)(?:(?i:a)|[ab](?i:a))`),
			cfg:        CompileConfig{Anchored: true},
			wantMinLen: 1,
			subj:       []byte("A"),
			wantSpan:   NewSpan(0, 1),
		},
		// 3. Custom character table 0xDE <-> 0xFF (including 0xFF caseless firstCU/reqCU).
		{
			name:       "custom_table_0xff_caseless_firstcu",
			pat:        []byte{'(', '?', 'i', ')', 0xFF},
			cfg:        CompileConfig{Tables: tblDEFF},
			wantMinLen: 1,
			subj:       []byte{0xDE, 0xFF},
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "custom_table_0xff_caseless_reqcu",
			pat:        []byte{'a', '.', '*', '(', '?', 'i', ':', 0xFF, ')'},
			cfg:        CompileConfig{Tables: tblDEFF},
			wantMinLen: 2,
			subj:       []byte{'a', 0xDE},
			wantSpan:   NewSpan(0, 2),
		},
		{
			name:       "custom_table_0xde_starter_0xff_caseless_req",
			pat:        []byte(`\xde?(?=\xde)(?:(?i:\xff))`),
			cfg:        CompileConfig{Tables: tblDEFF},
			wantMinLen: 1,
			subj:       []byte{0xDE},
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "custom_table_0xde_asserted_0xff_caseless_req",
			pat:        []byte(`(?=\xde)b?(?i:\xff)`),
			cfg:        CompileConfig{Tables: tblDEFF},
			wantMinLen: 1,
			subj:       []byte{0xDE},
			wantSpan:   NewSpan(0, 1),
		},
		// 4. Non-UTF + UCP 8-bit Latin-1 partner (< 256: 0xC0 <-> 0xE0) and ASCII under UTF/UCP.
		{
			name:       "ucp_ascii_starter_lower_caseless_req",
			pat:        []byte(`A?(?=A)(?:(?i:a))`),
			cfg:        CompileConfig{UCP: true},
			wantMinLen: 1,
			subj:       []byte("A"),
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "utf_ucp_ascii_asserted_caseless_req",
			pat:        []byte(`(?=A)b?(?i:a)`),
			cfg:        CompileConfig{UTF: true, UCP: true},
			wantMinLen: 1,
			subj:       []byte("A"),
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "ucp_8bit_c0_starter_e0_caseless_req",
			pat:        []byte(`\xc0?(?=\xc0)(?:(?i:\xe0))`),
			cfg:        CompileConfig{UCP: true},
			wantMinLen: 1,
			subj:       []byte{0xC0},
			wantSpan:   NewSpan(0, 1),
		},
		{
			name:       "ucp_8bit_c0_asserted_e0_caseless_req",
			pat:        []byte(`(?=\xc0)b?(?i:\xe0)`),
			cfg:        CompileConfig{UCP: true},
			wantMinLen: 1,
			subj:       []byte{0xC0},
			wantSpan:   NewSpan(0, 1),
		},
	}

	for _, tc := range cases {
		pat, err := CompileBytes(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("%s: CompileBytes failed: %v", tc.name, err)
		}
		if pat.MinMatchLength() != tc.wantMinLen {
			t.Fatalf("%s: MinMatchLength() = %d, want %d", tc.name, pat.MinMatchLength(), tc.wantMinLen)
		}
		noOptCfg := tc.cfg
		noOptCfg.NoStartOptimize = true
		noOptPat, err := CompileBytes(ctx, cpol, tc.pat, noOptCfg)
		if err != nil {
			t.Fatalf("%s: CompileBytes(OptNoStartOptimize) failed: %v", tc.name, err)
		}
		if pat.MinMatchLength() < noOptPat.MinMatchLength() {
			t.Fatalf("%s: MinMatchLength() = %d < OptNoStartOptimize %d", tc.name, pat.MinMatchLength(), noOptPat.MinMatchLength())
		}

		for _, mode := range []strategy.Mode{strategy.Auto, strategy.VM, strategy.PrefilterVM, strategy.Literal} {
			mctx := strategy.WithForced(ctx, mode)
			m, ok, err := pat.FindBytes(mctx, epol, tc.subj, MatchConfig{})
			if errors.Is(err, strategy.ErrInapplicable) {
				if mode == strategy.Auto {
					t.Fatalf("%s: strategy.Auto returned ErrInapplicable", tc.name)
				}
				continue
			}
			if err != nil || !ok || m.Span() != tc.wantSpan {
				t.Fatalf("%s (mode=%v): FindBytes = (%v, %v, %v), want (%v, true, nil)",
					tc.name, mode, m.Span(), ok, err, tc.wantSpan)
			}
			matched, err := pat.MatchesBytes(mctx, epol, tc.subj, MatchConfig{})
			if err != nil || !matched {
				t.Fatalf("%s (mode=%v): MatchesBytes = (%v, %v), want (true, nil)", tc.name, mode, matched, err)
			}
		}

		pRes, err := pat.FindPartialBytes(ctx, epol, tc.subj, PartialMatchConfig{Mode: PartialSoft})
		pm, pmOK := pRes.Match()
		if err != nil || pRes.Outcome() != PartialOutcomeComplete || !pmOK || pm.Span() != tc.wantSpan {
			t.Fatalf("%s: FindPartialBytes = (outcome=%v, ok=%v, span=%v, err=%v), want Complete %v",
				tc.name, pRes.Outcome(), pmOK, pm.Span(), err, tc.wantSpan)
		}

		dfaRes, dfaOK, err := pat.DFAMatchBytes(ctx, epol, tc.subj, DFAMatchConfig{})
		if err != nil || !dfaOK || dfaRes.Span() != tc.wantSpan {
			t.Fatalf("%s: DFAMatchBytes = (%v, %v, %v), want (%v, true, nil)",
				tc.name, dfaRes.Span(), dfaOK, err, tc.wantSpan)
		}

		subOut, subCnt, err := pat.SubstituteBytes(ctx, epol, tc.subj, []byte("!"), SubstituteConfig{})
		if err != nil || subCnt != 1 || len(subOut) == 0 {
			t.Fatalf("%s: SubstituteBytes = (%q, %d, %v), want count=1", tc.name, subOut, subCnt, err)
		}
	}

	// 5. Negative control for trueCodeUnitPartner vs resolveCodeUnitCasePartner in !UTF + OptUCP:
	// 0xFF ('ÿ') has UCD_OTHERCASE == U+0178 (>= 256), whose low byte 0x78 is 'x'.
	// Because U+0178 cannot match any single 8-bit byte, x?(?=x)(?:(?C1)(?i:\xff)) and
	// (?=x)(?C1)b?(?i:\xff) genuinely require >= 2 bytes and MUST preserve reqCU=0xFF / firstCU='x'
	// (firing 0 callouts on "xz"), while still stopping on truncated reqCU2='x' on "xxz".
	for _, negFF := range []struct {
		pat     string
		wantMin int
	}{
		{`x?(?=x)(?:(?C1)(?i:\xff))`, 1}, // studyDFA promotes startBits={'x'} without clearing reqCU=0xFF
		{`(?=x)(?C1)b?(?i:\xff)`, 2},     // compileDFA promotes assertedCU='x' alongside reqCU=0xFF
	} {
		patStr := negFF.pat
		patFF, err := Compile(ctx, cpol, patStr, CompileConfig{UCP: true})
		if err != nil {
			t.Fatalf("Compile(%q, OptUCP) failed: %v", patStr, err)
		}
		if patFF.MinMatchLength() != negFF.wantMin {
			t.Fatalf("Compile(%q, OptUCP) MinMatchLength() = %d, want %d", patStr, patFF.MinMatchLength(), negFF.wantMin)
		}
		calls := 0
		_, ok, err := patFF.FindBytes(ctx, epol, []byte("xz"), MatchConfig{
			Callout: func(CalloutView) CalloutAction {
				calls++
				return CalloutPass()
			},
		})
		if err != nil || ok || calls != 0 {
			t.Fatalf("%q on \"xz\": ok=%v err=%v calls=%d, want (false, nil, 0)", patStr, ok, err, calls)
		}
		calls = 0
		_, ok, err = patFF.FindBytes(ctx, epol, []byte("xxz"), MatchConfig{
			Callout: func(CalloutView) CalloutAction {
				calls++
				return CalloutPass()
			},
		})
		if err != nil || ok || calls == 0 {
			t.Fatalf("%q on \"xxz\": ok=%v err=%v calls=%d, want truncated reqCU2='x' to invoke callout", patStr, ok, err, calls)
		}
	}

	// 6. Under !UTF + OptUCP with a custom character table mapping 0x80 <-> 0x81,
	// setDFACharBit must use UCD_OTHERCASE (not tables.FlipCase) for bytes >= 0x80,
	// firing 0 callouts on "\x81" for (?i)(?C1)(?:\x80|\x82).
	patUCPTbl, err := Compile(ctx, cpol, `(?i)(?C1)(?:\x80|\x82)`, CompileConfig{
		UCP:    true,
		Tables: tbl8081,
	})
	if err != nil {
		t.Fatalf("Compile(patUCPTbl) failed: %v", err)
	}
	vmCalls := 0
	_, ok, err := patUCPTbl.FindBytes(ctx, epol, []byte{0x81}, MatchConfig{
		Callout: func(CalloutView) CalloutAction {
			vmCalls++
			return CalloutPass()
		},
	})
	if err != nil || ok || vmCalls != 0 {
		t.Fatalf("patUCPTbl FindBytes(\\x81): ok=%v err=%v calls=%d, want (false, nil, 0)", ok, err, vmCalls)
	}
	dfaCalls := 0
	_, dfaOK, err := patUCPTbl.DFAMatchBytes(ctx, epol, []byte{0x81}, DFAMatchConfig{
		Callout: func(CalloutView) CalloutAction {
			dfaCalls++
			return CalloutPass()
		},
	})
	if err != nil || dfaOK || dfaCalls != 0 {
		t.Fatalf("patUCPTbl DFAMatchBytes(\\x81): ok=%v err=%v calls=%d, want (false, nil, 0)", dfaOK, err, dfaCalls)
	}

	// 7. Asserted NUL byte (?=\x00)(?C1)(?:a|b) with unset reqCU (reqCU == 0, reqFlags >= dfaReqNone)
	// must continue declining assertedCU == 0 promotion identically to PCRE2 10.49.
	patNulAssert, err := Compile(ctx, cpol, `(?=\x00)(?C1)(?:a|b)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patNulAssert) failed: %v", err)
	}
	nulCalls := 0
	_, _, err = patNulAssert.FindBytes(ctx, epol, []byte("a"), MatchConfig{
		Callout: func(CalloutView) CalloutAction {
			nulCalls++
			return CalloutPass()
		},
	})
	if err != nil || nulCalls != 0 {
		t.Fatalf("patNulAssert FindBytes(\"a\"): err=%v calls=%d, want (nil, 0)", err, nulCalls)
	}

	// 8. Custom ASCII (< 0x80) reciprocal case pairs ('a' <-> 'B', 'b' <-> 'A') must be
	// honored by caseless starter-bitmap construction and 2-bit promotion even under OptUTF and OptUCP.
	asciiSpec := DefaultTableSpec()
	asciiSpec.Lower['B'] = 'a'
	asciiSpec.Upper['B'] = 'B'
	asciiSpec.Lower['a'] = 'a'
	asciiSpec.Upper['a'] = 'B'
	asciiSpec.Lower['A'] = 'b'
	asciiSpec.Upper['A'] = 'A'
	asciiSpec.Lower['b'] = 'b'
	asciiSpec.Upper['b'] = 'A'
	customASCIITbl, err := NewTables(asciiSpec)
	if err != nil {
		t.Fatalf("NewTables(custom ASCII a<->B, b<->A) failed: %v", err)
	}
	for _, uCfg := range []CompileConfig{
		{UTF: true, Tables: customASCIITbl},
		{UCP: true, Tables: customASCIITbl},
		{UTF: true, UCP: true, Tables: customASCIITbl},
	} {
		patASCIIBits, err := Compile(ctx, cpol, `(?i)(?C1)(?:a0|c1)`, uCfg)
		if err != nil {
			t.Fatalf("Compile(custom ASCII bits cfg=%+v) failed: %v", uCfg, err)
		}
		if m, ok, err := patASCIIBits.Find(ctx, epol, "xxB0", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(2, 4) {
			t.Fatalf("Find(custom ASCII bits cfg=%+v, \"xxB0\") = (%+v, %v, %v), want [2,4)", uCfg, m, ok, err)
		}
		calloutHits := 0
		if ok, err := patASCIIBits.Matches(ctx, epol, "A0", MatchConfig{
			Callout: func(CalloutView) CalloutAction {
				calloutHits++
				return CalloutPass()
			},
		}); err != nil || ok || calloutHits != 0 {
			t.Fatalf("Matches(custom ASCII bits cfg=%+v, \"A0\") = (ok=%v, err=%v, callouts=%d), want (false, nil, 0)",
				uCfg, ok, err, calloutHits)
		}

		patASCIIProm, err := Compile(ctx, cpol, `(?i)(?:a0|B1)`, uCfg)
		if err != nil {
			t.Fatalf("Compile(custom ASCII promote cfg=%+v) failed: %v", uCfg, err)
		}
		if !patASCIIProm.dfa.hasFirstCU || patASCIIProm.dfa.firstCU != 'B' || patASCIIProm.dfa.firstCU2 != 'a' || patASCIIProm.study.firstCU2 != 'a' {
			t.Fatalf("patASCIIProm(cfg=%+v) = (has=%v cu=%q cu2=%q studyCU2=%q), want (true, 'B', 'a', 'a')",
				uCfg, patASCIIProm.dfa.hasFirstCU, patASCIIProm.dfa.firstCU, patASCIIProm.dfa.firstCU2, patASCIIProm.study.firstCU2)
		}
		if m, ok, err := patASCIIProm.Find(ctx, epol, "xxa0", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(2, 4) {
			t.Fatalf("Find(custom ASCII promote cfg=%+v, \"xxa0\") = (%+v, %v, %v), want [2,4)", uCfg, m, ok, err)
		}
	}

	// 9. Mixed caseful/caseless positive-lookahead starter branches must preserve caselessness.
	patMixedAssert, err := Compile(ctx, cpol, `(?=a|(?i)a)(?i:[ab])z`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(mixed asserted firstCU) failed: %v", err)
	}
	if !patMixedAssert.dfa.hasFirstCU || patMixedAssert.dfa.firstCU != 'a' || patMixedAssert.dfa.firstCU2 != 'A' {
		t.Fatalf("patMixedAssert study = (has=%v cu=%q cu2=%q), want (true, 'a', 'A')",
			patMixedAssert.dfa.hasFirstCU, patMixedAssert.dfa.firstCU, patMixedAssert.dfa.firstCU2)
	}
	if m, ok, err := patMixedAssert.Find(ctx, epol, "Az", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 2) {
		t.Fatalf("Find(mixed asserted firstCU, \"Az\") = (%+v, %v, %v), want [0,2)", m, ok, err)
	}

	// 10. Non-ASCII caseless asserted starter in !UTF mode must not preempt start_bitmap (preserving callout skipping).
	patNonASCIIAssert, err := Compile(ctx, cpol, `(?:(?=(?i:\xe0))(?C1)b|(?=(?i:\xe0))(?C1)c)`, CompileConfig{UCP: true})
	if err != nil {
		t.Fatalf("Compile(non-ASCII asserted !UTF+UCP) failed: %v", err)
	}
	nonASCIICallouts := 0
	if ok, err := patNonASCIIAssert.MatchesBytes(ctx, epol, []byte{0xE0}, MatchConfig{
		Callout: func(CalloutView) CalloutAction {
			nonASCIICallouts++
			return CalloutPass()
		},
	}); err != nil || ok || nonASCIICallouts != 0 {
		t.Fatalf("MatchesBytes(non-ASCII asserted !UTF+UCP, 0xE0) = (ok=%v, err=%v, callouts=%d), want (false, nil, 0)",
			ok, err, nonASCIICallouts)
	}

	// 11. Zero-minimum repeats on backreferences, multi-case PT_CLIST items, and
	// syntactic empty classes [] / [^] roll back reqCU/firstCU identically to
	// pcre2_compile.c so DFAMatch runtime errors and callouts match PCRE2 10.49.
	for _, dfaCase := range []struct {
		name string
		expr string
		cfg  CompileConfig
	}{
		{"backref_zero_repeat_rolls_back_reqcu", `(*NUL)()\1A\1*`, CompileConfig{}},
		{"ptclist_char_zero_repeat_rolls_back_reqcu", `(?i)()\1Ak*`, CompileConfig{UTF: true}},
		{"ptclist_class_zero_repeat_rolls_back_reqcu", `(?i)()\1A[k]*`, CompileConfig{UTF: true}},
		{"empty_class_zero_repeat_rolls_back_reqcu", `()\1A[]*`, CompileConfig{AllowEmptyClass: true}},
		{"empty_neg_class_zero_repeat_rolls_back_reqcu", `()\1A[^]*`, CompileConfig{AllowEmptyClass: true}},
	} {
		pDFA, err := Compile(ctx, cpol, dfaCase.expr, dfaCase.cfg)
		if err != nil {
			t.Fatalf("%s: Compile(%q) failed: %v", dfaCase.name, dfaCase.expr, err)
		}
		if pDFA.dfa.hasReqCU {
			t.Fatalf("%s: %q unexpectedly retained dfa.hasReqCU=true (reqCU=%q)", dfaCase.name, dfaCase.expr, pDFA.dfa.reqCU)
		}
		_, _, err = pDFA.DFAMatch(ctx, epol, "0", DFAMatchConfig{})
		var pre *PatternRuntimeError
		if !errors.As(err, &pre) || pre.Kind != RuntimeErrorDFAUItem {
			t.Fatalf("%s: DFAMatch(%q, \"0\") = %v, want RuntimeErrorDFAUItem", dfaCase.name, dfaCase.expr, err)
		}
	}

	// Non-empty [\P{Any}]* goes through CLASS_END_PROCESSING (retaining reqCU='A').
	patNotAny, err := Compile(ctx, cpol, `()\1A[\P{Any}]*`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(not-any class) failed: %v", err)
	}
	if !patNotAny.dfa.hasReqCU || patNotAny.dfa.reqCU != 'A' {
		t.Fatalf("patNotAny reqCU = (%v, %q), want (true, 'A')", patNotAny.dfa.hasReqCU, patNotAny.dfa.reqCU)
	}
	if _, ok, err := patNotAny.DFAMatch(ctx, epol, "0", DFAMatchConfig{}); err != nil || ok {
		t.Fatalf("DFAMatch(patNotAny, \"0\") = (%v, %v), want (false, nil)", ok, err)
	}

	// Leading zero-minimum backref / PT_CLIST / empty class must still clear firstCU (zeroFirstFlags = dfaReqNone).
	for _, leadCase := range []struct {
		expr string
		cfg  CompileConfig
		subj string
	}{
		{`(?=(x)|(y))\1*B`, CompileConfig{}, "xB"},
		{`(?i)k*B`, CompileConfig{UTF: true}, "kB"},
		{`(?i)[k]*B`, CompileConfig{UTF: true}, "kB"},
		{`[^]*B`, CompileConfig{AllowEmptyClass: true}, "xB"},
	} {
		pLead, err := Compile(ctx, cpol, leadCase.expr, leadCase.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", leadCase.expr, err)
		}
		if pLead.dfa.hasFirstCU {
			t.Fatalf("%q unexpectedly set dfa.hasFirstCU=true (%q)", leadCase.expr, pLead.dfa.firstCU)
		}
		if m, ok, err := pLead.Find(ctx, epol, leadCase.subj, MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, len(leadCase.subj)) {
			t.Fatalf("Find(%q, %q) = (%+v, %v, %v), want [0,%d)", leadCase.expr, leadCase.subj, m, ok, err, len(leadCase.subj))
		}
	}
}
