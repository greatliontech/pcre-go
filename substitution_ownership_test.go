package pcre

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func substitutionPolicy(t *testing.T, memory uint64) ExecPolicy {
	t.Helper()
	p, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork: UnlimitedLimit[uint64](), MaxDepth: UnlimitedLimit[uint64](),
		MaxMemoryBytes: BoundedLimit(memory),
	})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func substitutionPattern(t *testing.T, expression string) *Pattern {
	t.Helper()
	p, err := Compile(context.Background(), DefaultCompilePolicy(), expression, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func substitutionLimit(t *testing.T, err error, kind LimitKind, bound uint64, fromPattern bool) {
	t.Helper()
	var le *LimitError
	if !errors.As(err, &le) || le.Kind != kind || le.Phase != PhaseSubstitute || le.Limit != bound || le.FromPatternDirective != fromPattern {
		t.Fatalf("limit error = %#v (%v), want kind=%v bound=%d pattern=%v", le, err, kind, bound, fromPattern)
	}
}

// Run this test alone for a fresh-process cold-scratch control. The second
// pass deliberately warms the pool with larger capture storage first.
func TestSubstitutionInitialScratchBoundary(t *testing.T) {
	ctx := context.Background()
	p := substitutionPattern(t, "a")
	large := substitutionPattern(t, strings.Repeat("(a)", 40))
	initial := uint64(64) + bytesPerSpan + wordBytes
	for _, warm := range []bool{false, true} {
		for _, bound := range []uint64{initial - 1, initial, initial + 1} {
			if warm {
				if _, ok, err := large.Find(ctx, DefaultExecPolicy(), strings.Repeat("a", 40), MatchConfig{}); !ok || err != nil {
					t.Fatalf("warm captures: %v %v", ok, err)
				}
			}
			b, count, err := p.SubstituteBytes(ctx, substitutionPolicy(t, bound), nil, nil, SubstituteConfig{Literal: true})
			if bound < initial {
				substitutionLimit(t, err, LimitMemory, bound, false)
				if b != nil || count != 0 {
					t.Fatal("partial initial-frame failure")
				}
			} else if b == nil || len(b) != 0 || count != 0 || err != nil {
				t.Fatalf("warm=%v bound=%d: output=%#v count=%d err=%v", warm, bound, b, count, err)
			}
		}
	}
}

func TestSubstitutionFinalRepresentationBoundary(t *testing.T) {
	ctx := context.Background()
	p := substitutionPattern(t, "a")
	text := strings.Repeat("x", 4096)
	m, ok, err := p.Find(ctx, DefaultExecPolicy(), "a", MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find = %v, %v", ok, err)
	}
	for _, shape := range []string{"no-match", "tail", "replacement-only", "global", "template", "expand"} {
		for _, api := range []string{"template-string", "template-bytes", "callback-string", "callback-bytes"} {
			if (shape == "expand" || shape == "template") && strings.HasPrefix(api, "callback") {
				continue
			}
			t.Run(shape+"/"+api, func(t *testing.T) {
				asString := strings.HasSuffix(api, "string")
				for _, limit := range []uint64{8191, 8192, 8193, 0} {
					pol := substitutionPolicy(t, limit)
					if limit == 0 {
						pol, err = NewExecPolicy(ExecPolicyLimits{MaxWork: UnlimitedLimit[uint64](), MaxDepth: UnlimitedLimit[uint64](), MaxMemoryBytes: UnlimitedLimit[uint64]()})
						if err != nil {
							t.Fatal(err)
						}
					}
					subj, repl, wantCount := "a", text, 1
					cfg := SubstituteConfig{Literal: true, ReplacementOnly: true}
					fnCfg := SubstituteFuncConfig{ReplacementOnly: true}
					switch shape {
					case "no-match":
						subj, repl, wantCount, cfg, fnCfg = text, "", 0, SubstituteConfig{Literal: true}, SubstituteFuncConfig{}
					case "tail":
						subj, repl, cfg, fnCfg = "a"+text, "", SubstituteConfig{Literal: true}, SubstituteFuncConfig{}
					case "global":
						cfg.Global = true
						fnCfg.Global = true
					case "template":
						subj, repl, cfg = "a"+text, "$'", SubstituteConfig{ReplacementOnly: true}
					}
					var got string
					var b []byte
					var count int
					var err error
					if shape == "expand" {
						count = 1
						if asString {
							got, err = p.Expand(ctx, pol, "a", m, text, ExpandConfig{Literal: true})
						} else {
							b, err = p.ExpandBytes(ctx, pol, []byte("a"), m, []byte(text), ExpandConfig{Literal: true})
						}
						if err != nil {
							count = 0
						}
					} else {
						switch api {
						case "template-string":
							got, count, err = p.Substitute(ctx, pol, subj, repl, cfg)
						case "template-bytes":
							b, count, err = p.SubstituteBytes(ctx, pol, []byte(subj), []byte(repl), cfg)
						case "callback-string":
							got, count, err = p.SubstituteFunc(ctx, pol, subj, fnCfg, func(Match) (string, error) { return repl, nil })
						case "callback-bytes":
							replacement := []byte(repl)
							b, count, err = p.SubstituteFuncBytes(ctx, pol, []byte(subj), fnCfg, func(Match) ([]byte, error) { return replacement, nil })
						}
					}
					if asString && limit == 8191 {
						substitutionLimit(t, err, LimitMemory, limit, false)
						if got != "" || count != 0 {
							t.Fatalf("partial failure output: %d bytes, count=%d", len(got), count)
						}
						continue
					}
					if !asString {
						got = string(b)
					}
					if err != nil || got != text || count != wantCount {
						t.Fatalf("limit=%d: output=%d bytes count=%d err=%v", limit, len(got), count, err)
					}
				}
			})
		}
	}
	// A byte result transfers its backing storage, including at the exact bound.
	for _, limit := range []uint64{4095, 4096, 4097} {
		pol := substitutionPolicy(t, limit)
		b, n, err := p.SubstituteBytes(ctx, pol, []byte(text), nil, SubstituteConfig{})
		if limit < 4096 {
			substitutionLimit(t, err, LimitMemory, limit, false)
			if b != nil || n != 0 {
				t.Fatal("partial bytes on failure")
			}
		} else if err != nil || string(b) != text || n != 0 {
			t.Fatalf("byte boundary: %d %v", limit, err)
		}
		b, err = p.ExpandBytes(ctx, pol, []byte("a"), m, []byte(text), ExpandConfig{Literal: true})
		if limit < 4096 {
			substitutionLimit(t, err, LimitMemory, limit, false)
			if b != nil {
				t.Fatal("partial expansion on failure")
			}
		} else if err != nil || string(b) != text {
			t.Fatalf("expansion boundary: %d %v", limit, err)
		}
	}
	// An unlimited caller does not make a pattern's memory bound unlimited.
	// At 8 KiB the source and destination fit exactly only after scratch release.
	unlimited, err := NewExecPolicy(ExecPolicyLimits{MaxWork: UnlimitedLimit[uint64](), MaxDepth: UnlimitedLimit[uint64](), MaxMemoryBytes: UnlimitedLimit[uint64]()})
	if err != nil {
		t.Fatal(err)
	}
	for _, kib := range []uint64{7, 8} {
		bounded := substitutionPattern(t, fmt.Sprintf("(*LIMIT_HEAP=%d)a", kib))
		out, count, err := bounded.Substitute(ctx, unlimited, "a", text, SubstituteConfig{Literal: true})
		if kib == 7 {
			substitutionLimit(t, err, LimitMemory, 7*1024, true)
			if out != "" || count != 0 {
				t.Fatal("partial pattern-limited output")
			}
		} else if err != nil || out != text || count != 1 {
			t.Fatalf("exact pattern-bound string result: len=%d count=%d err=%v", len(out), count, err)
		}
	}
}

func TestSubstitutionDetachedBudget(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := substitutionPattern(t, "(*LIMIT_HEAP=1)a")
	var budget execBudget
	if err := initExecBudget(&budget, ctx, p, substitutionPolicy(t, 4096), PhaseSubstitute); err != nil {
		t.Fatal(err)
	}
	vm, err := p.acquireVMExec(newStringSubject("a"), &budget, 0, 0, 0, OptInt{}, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	vm.budget.workUsed, vm.budget.scanTicks = 123, 17
	vm.budget.extraMem = 768
	w := subWriter{borrowedBudget: &vm.budget, out: make([]byte, 700, 768), initCapHint: 2048}
	want := vm.budget
	want.sc, want.baseMem = nil, 0
	releases := 0
	detachSubstituteWriter(&w, vm, func(sc *vmScratch) {
		releases++
		if releases > 1 {
			t.Error("scratch released more than once")
			return // Do not corrupt the pool when testing a double-release defect.
		}
		if w.borrowedBudget != nil || w.initCapHint != 0 || w.activeBudget() != &w.ownedBudget || w.ownedBudget.sc != nil || w.ownedBudget.baseMem != 0 || w.ownedBudget.extraMem != 768 {
			t.Errorf("release must follow budget detachment and scratch charge retirement: %+v", w.ownedBudget)
		}
		releaseScratch(sc)
	})
	if releases != 1 {
		t.Fatalf("scratch release calls = %d, want 1", releases)
	}
	// Never dereference the pooled VM after release: another invocation owns it.
	if w.borrowedBudget != nil || w.activeBudget() != &w.ownedBudget || w.ownedBudget != want {
		t.Fatalf("detached budget = %+v, want %+v", w.ownedBudget, want)
	}
	if w.ownedBudget.liveMemory() != 768 {
		t.Fatalf("lost output charge: %d", w.ownedBudget.liveMemory())
	}
	_, err = finishSubstitute(w.activeBudget(), w.out, true)
	substitutionLimit(t, err, LimitMemory, 1024, true)
	cancel()
	if err := w.appendRawSlice(newStringSubject(strings.Repeat("x", 4096)), 0, 4096); !errors.Is(err, context.Canceled) {
		t.Fatalf("detached cancellation = %v", err)
	}
}

func TestSubstitutionScratchReleaseExactlyOnce(t *testing.T) {
	p := substitutionPattern(t, "a")
	sentinel := errors.New("replacement error")
	panicValue := new(int)
	for _, asString := range []bool{false, true} {
		for _, mode := range []string{"success", "no-match", "replacement-only-suffix", "empty-no-match", "unlimited-success", "unlimited-replacement-only-suffix", "unlimited-empty-no-match", "callback-error", "callback-cancel", "callback-panic", "callout-panic", "tail-error", "final-string-error", "handoff-cancel-no-match", "handoff-cancel-tail", "entry-error"} {
			if mode == "final-string-error" && !asString {
				continue
			}
			t.Run(fmt.Sprintf("string=%v/%s", asString, mode), func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				policy := substitutionPolicy(t, 16384)
				if strings.HasPrefix(mode, "unlimited-") {
					unlimited, err := NewExecPolicy(ExecPolicyLimits{MaxWork: UnlimitedLimit[uint64](), MaxDepth: UnlimitedLimit[uint64](), MaxMemoryBytes: UnlimitedLimit[uint64]()})
					if err != nil {
						t.Fatal(err)
					}
					policy = unlimited
				}
				subject, replacement := "a", "ok"
				cfg := SubstituteConfig{Literal: true}
				var callback func(Match) (string, error)
				switch mode {
				case "no-match":
					subject = "unmodified"
				case "replacement-only-suffix", "unlimited-replacement-only-suffix":
					subject = "a suffix"
					cfg.ReplacementOnly = true
				case "empty-no-match", "unlimited-empty-no-match":
					subject = ""
				case "callback-error", "callback-cancel", "callback-panic":
					callback = func(Match) (string, error) {
						switch mode {
						case "callback-error":
							return "", sentinel
						case "callback-cancel":
							cancel()
						default:
							panic(panicValue)
						}
						return "ok", nil
					}
				case "callout-panic":
					cfg.SubstituteCallout = func(SubstituteCalloutView) SubstituteCalloutAction { panic(panicValue) }
				case "tail-error":
					subject, replacement = "a"+strings.Repeat("x", 8192), ""
					policy = substitutionPolicy(t, 4096)
				case "final-string-error":
					replacement = strings.Repeat("x", 4096)
					policy = substitutionPolicy(t, 8191)
				case "handoff-cancel-no-match", "handoff-cancel-tail":
					subject, replacement = strings.Repeat("x", 4096), ""
					if mode == "handoff-cancel-tail" {
						subject = "a" + subject
					}
				case "entry-error":
					cancel()
				}
				releases := 0
				release := func(sc *vmScratch) {
					releases++
					if releases > 1 {
						t.Error("scratch released more than once")
						return // Forward only the first call, even under deliberate mutation.
					}
					if sc == nil {
						t.Error("released nil scratch")
					}
					releaseScratch(sc)
					if mode == "handoff-cancel-no-match" || mode == "handoff-cancel-tail" {
						// Deterministically schedule asynchronous cancellation after
						// real scratch release and before the bounded tail append.
						// No pooled state is read after release.
						cancel()
					}
				}
				var out []byte
				var count int
				var err error
				var recovered any
				stringFn := callback
				var bytesFn func(Match) ([]byte, error)
				if !asString && callback != nil {
					stringFn = nil
					bytesFn = func(m Match) ([]byte, error) {
						s, err := callback(m)
						return []byte(s), err
					}
				}
				func() {
					defer func() { recovered = recover() }()
					subjView := newStringSubject(subject)
					replView := newStringSubject(replacement)
					out, count, err = p.runSubstitute(ctx, &policy, &subjView, &replView, &cfg, stringFn, bytesFn, asString, release)
				}()
				wantReleases := 1
				if mode == "entry-error" {
					wantReleases = 0
				}
				if releases != wantReleases {
					t.Fatalf("release calls = %d, want %d", releases, wantReleases)
				}
				if mode == "callback-panic" || mode == "callout-panic" {
					if recovered != panicValue {
						t.Fatalf("panic = %v, want original token", recovered)
					}
					return
				}
				if recovered != nil {
					t.Fatalf("unexpected panic: %v", recovered)
				}
				switch mode {
				case "success", "no-match", "replacement-only-suffix", "empty-no-match", "unlimited-success", "unlimited-replacement-only-suffix", "unlimited-empty-no-match":
					want, wantCount := "ok", 1
					if mode == "no-match" || mode == "empty-no-match" || mode == "unlimited-empty-no-match" {
						want, wantCount = subject, 0
					}
					got := string(out)
					if err != nil || got != want || count != wantCount || (!asString && out == nil) {
						t.Fatalf("result = %q, %d, %v", got, count, err)
					}
					return
				case "callback-error":
					if err != sentinel {
						t.Fatalf("callback error = %v", err)
					}
				case "callback-cancel", "handoff-cancel-no-match", "handoff-cancel-tail", "entry-error":
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("cancellation = %v", err)
					}
				case "tail-error":
					substitutionLimit(t, err, LimitMemory, 4096, false)
				case "final-string-error":
					substitutionLimit(t, err, LimitMemory, 8191, false)
				}
				if out != nil || count != 0 {
					t.Fatal("partial output on error")
				}
			})
		}
	}
}

func TestSubstitutionFinalizationAttributionAndWork(t *testing.T) {
	ctx := context.Background()
	text := strings.Repeat("x", 4096)
	// No match means the output is copied only after releasing VM scratch.
	// Its 4096-byte buffer fits, but the simultaneous string destination does not.
	p := substitutionPattern(t, "(*LIMIT_HEAP=6)a")
	for _, bound := range []uint64{6144, 5000} {
		callerBound := bound
		if bound == 6144 {
			callerBound = 10000
		}
		out, n, err := p.Substitute(ctx, substitutionPolicy(t, callerBound), text, "", SubstituteConfig{})
		substitutionLimit(t, err, LimitMemory, bound, bound == 6144)
		if out != "" || n != 0 {
			t.Fatal("partial finalization output")
		}
	}
	// The final append costs 65 steps on its own. Work already spent matching
	// must survive the handoff, so this invocation cannot fit a 65-step budget.
	p = substitutionPattern(t, "(*NO_START_OPT)a")
	pol, err := NewExecPolicy(ExecPolicyLimits{MaxWork: BoundedLimit[uint64](65), MaxDepth: UnlimitedLimit[uint64](), MaxMemoryBytes: UnlimitedLimit[uint64]()})
	if err != nil {
		t.Fatal(err)
	}
	out, n, err := p.Substitute(ctx, pol, "a"+text, "", SubstituteConfig{Literal: true})
	substitutionLimit(t, err, LimitWork, 65, false)
	if out != "" || n != 0 {
		t.Fatal("partial work-limited output")
	}
	// Existing output survives the handoff as a live charge during tail growth.
	p = substitutionPattern(t, "a")
	b, n, err := p.SubstituteBytes(ctx, substitutionPolicy(t, 5000), []byte("a"+text), []byte(text), SubstituteConfig{Literal: true})
	substitutionLimit(t, err, LimitMemory, 5000, false)
	if b != nil || n != 0 {
		t.Fatal("partial charged-tail output")
	}
}

func TestSubstitutionCallbackEmptyCancellation(t *testing.T) {
	p := substitutionPattern(t, "a")
	for _, bytesAPI := range []bool{false, true} {
		t.Run(fmt.Sprintf("bytes=%v", bytesAPI), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var text string
			var bytes []byte
			var count int
			var err error
			// An empty replacement and no tail leave no later append to notice
			// cancellation. Only the immediate post-callback check can reject it.
			if bytesAPI {
				bytes, count, err = p.SubstituteFuncBytes(ctx, DefaultExecPolicy(), []byte("a"), SubstituteFuncConfig{}, func(Match) ([]byte, error) {
					cancel()
					return nil, nil
				})
			} else {
				text, count, err = p.SubstituteFunc(ctx, DefaultExecPolicy(), "a", SubstituteFuncConfig{}, func(Match) (string, error) {
					cancel()
					return "", nil
				})
			}
			if !errors.Is(err, context.Canceled) || text != "" || bytes != nil || count != 0 {
				t.Fatalf("canceled callback result = %q, %#v, %d, %v", text, bytes, count, err)
			}
		})
	}
}

func TestSubstitutionCallbackPreallocation(t *testing.T) {
	p := substitutionPattern(t, "a")
	pol := substitutionPolicy(t, 65536)
	large := strings.Repeat("x", 8<<20)
	largeBytes := []byte(large)
	sentinel := errors.New("callback failure")
	for _, bytesAPI := range []bool{false, true} {
		for _, mode := range []string{"memory", "cancel", "error"} {
			t.Run(fmt.Sprintf("bytes=%v/%s", bytesAPI, mode), func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				callbackEnd := func() error {
					if mode != "memory" {
						cancel()
					}
					if mode == "error" {
						return sentinel
					}
					return nil
				}
				// Warm the matching path before measuring. Inputs and callbacks are
				// prebuilt; the generous allowance detects a full 8 MiB engine copy.
				_, _, _ = p.Substitute(context.Background(), pol, "a", "", SubstituteConfig{})
				stringFn := func(Match) (string, error) { return large, callbackEnd() }
				bytesFn := func(Match) ([]byte, error) { return largeBytes, callbackEnd() }
				var before, after runtime.MemStats
				runtime.ReadMemStats(&before)
				var out string
				var b []byte
				var count int
				var err error
				if bytesAPI {
					b, count, err = p.SubstituteFuncBytes(ctx, pol, []byte("a"), SubstituteFuncConfig{}, bytesFn)
				} else {
					out, count, err = p.SubstituteFunc(ctx, pol, "a", SubstituteFuncConfig{}, stringFn)
				}
				runtime.ReadMemStats(&after)
				if delta := after.TotalAlloc - before.TotalAlloc; delta >= 4<<20 {
					t.Fatalf("allocated %d bytes before rejection", delta)
				}
				if out != "" || b != nil || count != 0 {
					t.Fatal("partial callback output")
				}
				switch mode {
				case "memory":
					substitutionLimit(t, err, LimitMemory, 65536, false)
				case "cancel":
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("cancel: %v", err)
					}
				case "error":
					if err != sentinel {
						t.Fatalf("callback error precedence: %v", err)
					}
				}
			})
		}
	}
}

func TestSubstitutionCallbackUnwindAndReuse(t *testing.T) {
	ctx := context.Background()
	p := substitutionPattern(t, "a")
	pol := substitutionPolicy(t, 16384)
	token := new(int)
	for _, bytesAPI := range []bool{false, true} {
		func() {
			defer func() {
				if recover() != token {
					t.Fatal("callback panic changed or swallowed")
				}
			}()
			if bytesAPI {
				_, _, _ = p.SubstituteFuncBytes(ctx, pol, []byte("a"), SubstituteFuncConfig{}, func(Match) ([]byte, error) { panic(token) })
			} else {
				_, _, _ = p.SubstituteFunc(ctx, pol, "a", SubstituteFuncConfig{}, func(Match) (string, error) { panic(token) })
			}
		}()
	}
	replacement := []byte("retained")
	retained, n, err := p.SubstituteFuncBytes(ctx, pol, []byte("a"), SubstituteFuncConfig{}, func(Match) ([]byte, error) { return replacement, nil })
	if err != nil || n != 1 {
		t.Fatalf("reuse after panic: %d %v", n, err)
	}
	replacement[0] = '!'
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				out, count, err := p.Substitute(ctx, pol, "aaaa", "xy", SubstituteConfig{Global: true})
				if err != nil || out != "xyxyxyxy" || count != 4 {
					t.Errorf("concurrent reuse: %q %d %v", out, count, err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if string(retained) != "retained" {
		t.Fatalf("retained output changed: %q", retained)
	}
	for _, replOnly := range []bool{false, true} {
		out, n, err := p.SubstituteBytes(ctx, pol, nil, nil, SubstituteConfig{ReplacementOnly: replOnly})
		if out == nil || len(out) != 0 || n != 0 || err != nil {
			t.Fatalf("empty byte result: %#v %d %v", out, n, err)
		}
		out, n, err = p.SubstituteFuncBytes(ctx, pol, []byte("a"), SubstituteFuncConfig{ReplacementOnly: replOnly}, func(Match) ([]byte, error) { return nil, nil })
		if out == nil || len(out) != 0 || n != 1 || err != nil {
			t.Fatalf("empty callback result: %#v %d %v", out, n, err)
		}
	}
	m, ok, err := p.Find(ctx, pol, "a", MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find: %v %v", ok, err)
	}
	empty, err := p.ExpandBytes(ctx, pol, []byte("a"), m, nil, ExpandConfig{})
	if empty == nil || len(empty) != 0 || err != nil {
		t.Fatalf("empty expansion: %#v %v", empty, err)
	}
	for _, expand := range []bool{false, true} {
		input := []byte("independent")
		var output []byte
		if expand {
			output, err = p.ExpandBytes(ctx, pol, []byte("a"), m, input, ExpandConfig{Literal: true})
		} else {
			output, _, err = p.SubstituteBytes(ctx, pol, []byte("a"), input, SubstituteConfig{Literal: true})
		}
		if err != nil {
			t.Fatal(err)
		}
		input[0] = '!'
		if string(output) != "independent" {
			t.Fatalf("aliased result: %q", output)
		}
	}
}

func TestSubstitutionByteTemplateNameZeroAlloc(t *testing.T) {
	ctx := context.Background()
	name128 := strings.Repeat("a", 128)
	patNamed := substitutionPattern(t, "b|(?<"+name128+">c)")
	m, ok, err := patNamed.Find(ctx, DefaultExecPolicy(), "b", MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(patNamed) = (%v, %v)", ok, err)
	}
	patPlain := substitutionPattern(t, "b")
	mPlain, ok, err := patPlain.Find(ctx, DefaultExecPolicy(), "b", MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(patPlain) = (%v, %v)", ok, err)
	}

	templates := []struct {
		pat  *Pattern
		m    Match
		repl []byte
		cfg  ExpandConfig
	}{
		{patNamed, m, bytes.Repeat([]byte("${"+name128+":-}"), 16), ExpandConfig{Extended: true}},
		{patNamed, m, bytes.Repeat([]byte("$"+name128), 16), ExpandConfig{UnsetEmpty: true}},
		{patNamed, m, bytes.Repeat([]byte(`\g<`+name128+`>`), 16), ExpandConfig{Extended: true, UnsetEmpty: true}},
		{patPlain, mPlain, bytes.Repeat([]byte("${"+name128+":-}"), 16), ExpandConfig{Extended: true, UnknownUnset: true}},
		{patPlain, mPlain, bytes.Repeat([]byte("$*MARK"), 16), ExpandConfig{}},
	}

	subjBytes := []byte("b")
	tightPol := substitutionPolicy(t, 1)
	for _, tc := range templates {
		if out, err := tc.pat.ExpandBytes(ctx, tightPol, subjBytes, tc.m, tc.repl, tc.cfg); err != nil || out == nil || len(out) != 0 {
			t.Fatalf("ExpandBytes(%q) = (%#v, %v), want empty slice", tc.repl, out, err)
		}
	}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := 0; i < 16; i++ {
		for _, tc := range templates {
			out, err := tc.pat.ExpandBytes(ctx, tightPol, subjBytes, tc.m, tc.repl, tc.cfg)
			if err != nil || len(out) != 0 {
				t.Fatalf("ExpandBytes(%q) = (%#v, %v)", tc.repl, out, err)
			}
		}
	}
	runtime.ReadMemStats(&after)
	// Four 16x128-byte templates across 16 iterations would allocate >= 128 KiB on
	// the heap if byte-template name scanning materialized transient strings, while
	// fixed per-call ExpandBytes state across 80 calls stays under 16 KiB.
	if delta := after.TotalAlloc - before.TotalAlloc; delta >= 32<<10 {
		t.Fatalf("byte-template name scanning allocated %d bytes across 80 calls", delta)
	}

	// SubstituteBytes with exact initial-frame + Match-result budget (120 bytes on
	// 64-bit, leaving zero room for a 128-byte transient name string) succeeds and
	// formats unknown-group diagnostics identically when UnknownUnset is omitted.
	subTight := substitutionPolicy(t, uint64(64)+bytesPerSpan+wordBytes+bytesPerSpan)
	if out, n, err := patPlain.SubstituteBytes(
		ctx, subTight, subjBytes, []byte("${"+name128+":-}"),
		SubstituteConfig{Extended: true, UnknownUnset: true, ReplacementOnly: true},
	); err != nil || n != 1 || out == nil || len(out) != 0 {
		t.Fatalf("SubstituteBytes(named conditional) = (%#v, %d, %v)", out, n, err)
	}
	var re *ReplacementError
	if _, err := patPlain.ExpandBytes(ctx, DefaultExecPolicy(), []byte("b"), mPlain, []byte("$"+name128), ExpandConfig{}); !errors.As(err, &re) || re.Kind != ReplacementErrorUnknownGroup || !strings.Contains(re.Message, name128) {
		t.Fatalf("unknown-group error = %#v (%v)", re, err)
	}
}
