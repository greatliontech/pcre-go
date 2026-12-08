package pcre_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/greatliontech/pcre-go"
)

type uncompCalloutErr struct {
	tags  []string
	inner error
}

func (e uncompCalloutErr) Error() string {
	return "uncomp(" + strings.Join(e.tags, ",") + "): " + e.inner.Error()
}

func (e uncompCalloutErr) Unwrap() error {
	return e.inner
}

func TestZeroValueAndNilPatternSafety(t *testing.T) {
	ctx := context.Background()
	epol := pcre.DefaultExecPolicy()

	for _, tc := range []struct {
		name string
		pat  *pcre.Pattern
	}{
		{"nil", nil},
		{"zero", new(pcre.Pattern)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.pat
			if got := p.CaptureCount(); got != 0 {
				t.Fatalf("CaptureCount() = %d, want 0", got)
			}
			if got := p.GroupNames(); got != nil {
				t.Fatalf("GroupNames() = %v, want nil", got)
			}
			if got := p.GroupNumbers("x"); got != nil {
				t.Fatalf("GroupNumbers() = %v, want nil", got)
			}
			if got := p.EffectiveOptions(); got != (pcre.EffectiveOptions{Newline: pcre.NewlineLF, BSR: pcre.BSRUnicode}) {
				t.Fatalf("EffectiveOptions() = %+v, want default LF/Unicode", got)
			}
			if got := p.EffectiveNewline(); got != pcre.NewlineLF {
				t.Fatalf("EffectiveNewline() = %v, want NewlineLF", got)
			}
			if got := p.EffectiveBSR(); got != pcre.BSRUnicode {
				t.Fatalf("EffectiveBSR() = %v, want BSRUnicode", got)
			}
			if got := p.PatternLimits(); got != (pcre.PatternLimits{}) {
				t.Fatalf("PatternLimits() = %+v, want zero", got)
			}
			if got := p.MinMatchLength(); got != 0 {
				t.Fatalf("MinMatchLength() = %d, want 0", got)
			}
			if got := p.MaxLookbehind(); got != 0 {
				t.Fatalf("MaxLookbehind() = %d, want 0", got)
			}
			if got := p.Tables(); got != pcre.DefaultTables() {
				t.Fatalf("Tables() = %p, want DefaultTables()", got)
			}

			assertInvalidOpt := func(label string, err error) {
				t.Helper()
				var ce *pcre.ConfigError
				if !errors.As(err, &ce) || ce.Kind != pcre.ConfigErrorInvalidOption {
					t.Fatalf("%s err = %v (%T), want *ConfigError(ConfigErrorInvalidOption)", label, err, err)
				}
			}

			if ok, err := p.Matches(ctx, epol, "a", pcre.MatchConfig{}); ok || err == nil {
				t.Fatalf("Matches = (%v, %v), want error", ok, err)
			} else {
				assertInvalidOpt("Matches", err)
			}
			if ok, err := p.MatchesBytes(ctx, epol, []byte("a"), pcre.MatchConfig{}); ok || err == nil {
				t.Fatalf("MatchesBytes = (%v, %v), want error", ok, err)
			} else {
				assertInvalidOpt("MatchesBytes", err)
			}
			if _, ok, err := p.Find(ctx, epol, "a", pcre.MatchConfig{}); ok || err == nil {
				t.Fatalf("Find = (%v, %v), want error", ok, err)
			} else {
				assertInvalidOpt("Find", err)
			}
			if _, ok, err := p.FindBytes(ctx, epol, []byte("a"), pcre.MatchConfig{}); ok || err == nil {
				t.Fatalf("FindBytes = (%v, %v), want error", ok, err)
			} else {
				assertInvalidOpt("FindBytes", err)
			}

			it := p.FindIter(ctx, epol, "a", pcre.MatchConfig{})
			if it.Next() {
				t.Fatal("FindIter.Next() = true, want false")
			}
			assertInvalidOpt("FindIter", it.Err())
			it.Close()

			bit := p.FindIterBytes(ctx, epol, []byte("a"), pcre.MatchConfig{})
			if bit.Next() {
				t.Fatal("FindIterBytes.Next() = true, want false")
			}
			assertInvalidOpt("FindIterBytes", bit.Err())
			bit.Close()

			var seqErr error
			for _, err := range p.All(ctx, epol, "a", pcre.MatchConfig{}) {
				seqErr = err
			}
			assertInvalidOpt("All", seqErr)

			seqErr = nil
			for _, err := range p.AllBytes(ctx, epol, []byte("a"), pcre.MatchConfig{}) {
				seqErr = err
			}
			assertInvalidOpt("AllBytes", seqErr)

			if ms, err := p.FindAll(ctx, epol, "a", -1, pcre.MatchConfig{}); ms != nil || err == nil {
				t.Fatalf("FindAll = (%v, %v), want error", ms, err)
			} else {
				assertInvalidOpt("FindAll", err)
			}
			if ms, err := p.FindAllBytes(ctx, epol, []byte("a"), -1, pcre.MatchConfig{}); ms != nil || err == nil {
				t.Fatalf("FindAllBytes = (%v, %v), want error", ms, err)
			} else {
				assertInvalidOpt("FindAllBytes", err)
			}

			if _, err := p.FindPartial(ctx, epol, "a", pcre.PartialMatchConfig{Mode: pcre.PartialSoft}); err == nil {
				t.Fatal("FindPartial = nil, want error")
			} else {
				assertInvalidOpt("FindPartial", err)
			}
			if _, err := p.FindPartialBytes(ctx, epol, []byte("a"), pcre.PartialMatchConfig{Mode: pcre.PartialSoft}); err == nil {
				t.Fatal("FindPartialBytes = nil, want error")
			} else {
				assertInvalidOpt("FindPartialBytes", err)
			}

			if _, ok, err := p.DFAMatch(ctx, epol, "a", pcre.DFAMatchConfig{}); ok || err == nil {
				t.Fatalf("DFAMatch = (%v, %v), want error", ok, err)
			} else {
				assertInvalidOpt("DFAMatch", err)
			}
			if _, ok, err := p.DFAMatchBytes(ctx, epol, []byte("a"), pcre.DFAMatchConfig{}); ok || err == nil {
				t.Fatalf("DFAMatchBytes = (%v, %v), want error", ok, err)
			} else {
				assertInvalidOpt("DFAMatchBytes", err)
			}
			if _, err := p.DFAPartialMatch(ctx, epol, "a", pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft}); err == nil {
				t.Fatal("DFAPartialMatch = nil, want error")
			} else {
				assertInvalidOpt("DFAPartialMatch", err)
			}
			if _, err := p.DFAPartialMatchBytes(ctx, epol, []byte("a"), pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft}); err == nil {
				t.Fatal("DFAPartialMatchBytes = nil, want error")
			} else {
				assertInvalidOpt("DFAPartialMatchBytes", err)
			}

			if parts, err := p.Split(ctx, epol, "a", -1, pcre.MatchConfig{}); parts != nil || err == nil {
				t.Fatalf("Split = (%v, %v), want error", parts, err)
			} else {
				assertInvalidOpt("Split", err)
			}
			if parts, err := p.SplitBytes(ctx, epol, []byte("a"), -1, pcre.MatchConfig{}); parts != nil || err == nil {
				t.Fatalf("SplitBytes = (%v, %v), want error", parts, err)
			} else {
				assertInvalidOpt("SplitBytes", err)
			}

			if out, n, err := p.Substitute(ctx, epol, "a", "b", pcre.SubstituteConfig{}); out != "" || n != 0 || err == nil {
				t.Fatalf("Substitute = (%q, %d, %v), want error", out, n, err)
			} else {
				assertInvalidOpt("Substitute", err)
			}
			if out, n, err := p.SubstituteBytes(ctx, epol, []byte("a"), []byte("b"), pcre.SubstituteConfig{}); out != nil || n != 0 || err == nil {
				t.Fatalf("SubstituteBytes = (%v, %d, %v), want error", out, n, err)
			} else {
				assertInvalidOpt("SubstituteBytes", err)
			}
			if out, n, err := p.SubstituteFunc(ctx, epol, "a", pcre.SubstituteFuncConfig{}, func(pcre.Match) (string, error) { return "b", nil }); out != "" || n != 0 || err == nil {
				t.Fatalf("SubstituteFunc = (%q, %d, %v), want error", out, n, err)
			} else {
				assertInvalidOpt("SubstituteFunc", err)
			}
			if out, n, err := p.SubstituteFuncBytes(ctx, epol, []byte("a"), pcre.SubstituteFuncConfig{}, func(pcre.Match) ([]byte, error) { return []byte("b"), nil }); out != nil || n != 0 || err == nil {
				t.Fatalf("SubstituteFuncBytes = (%v, %d, %v), want error", out, n, err)
			} else {
				assertInvalidOpt("SubstituteFuncBytes", err)
			}
			if out, err := p.Expand(ctx, epol, "a", pcre.Match{}, "b", pcre.ExpandConfig{}); out != "" || err == nil {
				t.Fatalf("Expand = (%q, %v), want error", out, err)
			} else {
				assertInvalidOpt("Expand", err)
			}
			if out, err := p.ExpandBytes(ctx, epol, []byte("a"), pcre.Match{}, []byte("b"), pcre.ExpandConfig{}); out != nil || err == nil {
				t.Fatalf("ExpandBytes = (%v, %v), want error", out, err)
			} else {
				assertInvalidOpt("ExpandBytes", err)
			}
		})
	}
}

func TestIteratorValueCopyCannotDoubleReleaseScratch(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `(\w+)-(\d+)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				m, ok, err := pat.Find(ctx, epol, "alpha-12 beta-34 gamma-56", pcre.MatchConfig{})
				if err != nil || !ok {
					t.Errorf("concurrent Find = (%+v, %v, %v)", m, ok, err)
					return
				}
			}
		}()
	}

	for range 100 {
		it1 := pat.FindIter(ctx, epol, "alpha-12 beta-34 gamma-56", pcre.MatchConfig{})
		// Copy *it1 via reflection so go vet copylocks stays green on test code
		// while verifying runtime value-copy safety of Iterator.
		it2Val := reflect.New(reflect.TypeFor[pcre.Iterator]())
		it2Val.Elem().Set(reflect.ValueOf(it1).Elem())
		it2 := it2Val.Interface().(*pcre.Iterator)

		if !it1.Next() {
			t.Fatal("it1.Next() failed")
		}
		it1.Close()
		if it2.Next() {
			t.Fatal("copied Iterator unexpectedly advanced after Close on original")
		}
		it2.Close()
	}

	close(stop)
	wg.Wait()
}

func TestDFAWorkspaceReentrancyAndPanicUnwindSafety(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat, err := pcre.Compile(ctx, cpol, `ab(?C1)cd`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	ws := pcre.NewDFAWorkspace(256)
	var innerErr error
	var outerCalloutNum uint32
	var outerCaptures []pcre.Span

	res, ok, err := pat.DFAMatch(ctx, epol, "abcd", pcre.DFAMatchConfig{
		Workspace: ws,
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			_, _, innerErr = pat.DFAMatch(ctx, epol, "abcd", pcre.DFAMatchConfig{
				Workspace: ws,
			})
			// Outer CalloutView must remain valid after rejected re-entrant call.
			outerCalloutNum = v.CalloutNumber()
			outerCaptures = v.Captures()
			return pcre.CalloutPass()
		},
	})
	if err != nil || !ok || res.Span() != pcre.NewSpan(0, 4) {
		t.Fatalf("outer DFAMatch = (%+v, %v, %v), want [0,4)", res, ok, err)
	}
	var cfgErr *pcre.ConfigError
	if !errors.As(innerErr, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidOption {
		t.Fatalf("re-entrant DFAMatch err = %v, want *ConfigError(ConfigErrorInvalidOption)", innerErr)
	}
	if outerCalloutNum != 1 || len(outerCaptures) != 1 || outerCaptures[0].IsSet() {
		t.Fatalf("outer CalloutView after re-entrant rejection: num=%d caps=%+v", outerCalloutNum, outerCaptures)
	}

	// Populate both workspace state banks via a multi-byte partial match, then
	// panic midway through a subsequent DFAMatchRestart call after advancing a
	// byte; ws must be unlocked and its restart header invalidated even though
	// both state banks hold non-zero bytecode offsets.
	pat2, err := pcre.Compile(ctx, cpol, `abcd(?C1)ef`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat2) failed: %v", err)
	}
	pRes, err := pat2.DFAPartialMatch(ctx, epol, "abc", pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: ws,
	})
	if err != nil || pRes.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("DFAPartialMatch(abc) = (%+v, %v), want PartialOutcomePartial", pRes, err)
	}

	func() {
		defer func() {
			if r := recover(); r != "boom" {
				t.Fatalf("recovered %v, want \"boom\"", r)
			}
		}()
		_, _, _ = pat2.DFAMatch(ctx, epol, "def", pcre.DFAMatchConfig{
			Restart:   true,
			Workspace: ws,
			Callout: func(pcre.CalloutView) pcre.CalloutAction {
				panic("boom")
			},
		})
	}()

	var pre *pcre.PatternRuntimeError
	if _, _, err := pat2.DFAMatch(ctx, epol, "ef", pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	}); !errors.As(err, &pre) || pre.Kind != pcre.RuntimeErrorDFABadRestart {
		t.Fatalf("DFAMatch(Restart) after panic unwind = %v, want RuntimeErrorDFABadRestart", err)
	}

	// Normal non-restart reuse of ws after panic unwind must succeed cleanly.
	if res2, ok2, err2 := pat2.DFAMatch(ctx, epol, "abcdef", pcre.DFAMatchConfig{Workspace: ws}); err2 != nil || !ok2 || res2.Span() != pcre.NewSpan(0, 6) {
		t.Fatalf("DFAMatch after panic unwind = (%+v, %v, %v), want [0,6)", res2, ok2, err2)
	}
}

func TestZeroValueTablesRejectedAndPredicates(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()

	zeroTbl := new(pcre.Tables)
	var cfgErr *pcre.ConfigError
	if _, err := pcre.Compile(ctx, cpol, `a`, pcre.CompileConfig{Tables: zeroTbl}); !errors.As(err, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidTables {
		t.Fatalf("Compile(zero Tables) = %v, want ConfigErrorInvalidTables", err)
	}
	if strings.Contains(cfgErr.Error(), "0x00") {
		t.Fatalf("ConfigError.Error() on uninitialized Tables formatted bogus byte 0x00: %q", cfgErr.Error())
	}

	def := pcre.DefaultTables()
	for _, tbl := range []*pcre.Tables{nil, zeroTbl, def} {
		if tbl.Spec() != def.Spec() {
			t.Fatal("nil/zero Tables Spec mismatch vs DefaultTables")
		}
		for i := range 256 {
			b := byte(i)
			if tbl.ToLower(b) != def.ToLower(b) || tbl.ToUpper(b) != def.ToUpper(b) || tbl.FlipCase(b) != def.FlipCase(b) || tbl.Props(b) != def.Props(b) {
				t.Fatalf("case/props mismatch at 0x%02x", b)
			}
			p := def.Props(b)
			if tbl.IsLower(b) != p.Lower ||
				tbl.IsUpper(b) != p.Upper ||
				tbl.IsDigit(b) != p.Digit ||
				tbl.IsXDigit(b) != p.XDigit ||
				tbl.IsSpace(b) != p.Space ||
				tbl.IsWord(b) != p.Word ||
				tbl.IsPunct(b) != p.Punct ||
				tbl.IsGraph(b) != p.Graph ||
				tbl.IsPrint(b) != p.Print ||
				tbl.IsCntrl(b) != p.Cntrl {
				t.Fatalf("predicate mismatch at 0x%02x", b)
			}
		}
	}
}

func TestSubstituteFuncUTF8Validation(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	for _, tc := range []struct {
		name string
		cfg  pcre.CompileConfig
	}{
		{"UTF", pcre.CompileConfig{UTF: true}},
		{"MatchInvalidUTF", pcre.CompileConfig{MatchInvalidUTF: true}},
	} {
		pat, err := pcre.Compile(ctx, cpol, `a+`, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%s) failed: %v", tc.name, err)
		}

		badRepl := "ok\xffbad"
		var cfgErr *pcre.ConfigError
		outS, nS, err := pat.SubstituteFunc(ctx, epol, "xaaay", pcre.SubstituteFuncConfig{}, func(pcre.Match) (string, error) {
			return badRepl, nil
		})
		if outS != "" || nS != 0 || !errors.As(err, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidUTF8 || cfgErr.Offset != 2 {
			t.Fatalf("SubstituteFunc(invalid UTF-8, %s) = (%q, %d, %v), want ConfigErrorInvalidUTF8 at offset 2", tc.name, outS, nS, err)
		}

		cfgErr = nil
		outB, nB, err := pat.SubstituteFuncBytes(ctx, epol, []byte("xaaay"), pcre.SubstituteFuncConfig{}, func(pcre.Match) ([]byte, error) {
			return []byte(badRepl), nil
		})
		if outB != nil || nB != 0 || !errors.As(err, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidUTF8 || cfgErr.Offset != 2 {
			t.Fatalf("SubstituteFuncBytes(invalid UTF-8, %s) = (%v, %d, %v), want ConfigErrorInvalidUTF8 at offset 2", tc.name, outB, nB, err)
		}

		// NoUTFCheck permits raw bytes in callback replacement output.
		outAllow, nAllow, err := pat.SubstituteFunc(ctx, epol, "xaaay", pcre.SubstituteFuncConfig{
			NoUTFCheck: true,
		}, func(pcre.Match) (string, error) {
			return badRepl, nil
		})
		if err != nil || nAllow != 1 || outAllow != "x"+badRepl+"y" {
			t.Fatalf("SubstituteFunc(NoUTFCheck) = (%q, %d, %v)", outAllow, nAllow, err)
		}

		// Global failing UTF-8 check on match #2 discards match #1 output and returns ("", 0, err) / (nil, 0, err).
		callIdx := 0
		cfgErr = nil
		outGlobalS, nGlobalS, err := pat.SubstituteFunc(ctx, epol, "a-aa", pcre.SubstituteFuncConfig{
			Global: true,
		}, func(pcre.Match) (string, error) {
			callIdx++
			if callIdx == 1 {
				return "valid", nil
			}
			return "second\xfe", nil
		})
		if outGlobalS != "" || nGlobalS != 0 || !errors.As(err, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidUTF8 || cfgErr.Offset != 6 {
			t.Fatalf("SubstituteFunc(global match #2 invalid UTF-8) = (%q, %d, %v), want (\"\", 0, ConfigErrorInvalidUTF8@6)", outGlobalS, nGlobalS, err)
		}

		callIdx = 0
		cfgErr = nil
		outGlobalB, nGlobalB, err := pat.SubstituteFuncBytes(ctx, epol, []byte("a-aa"), pcre.SubstituteFuncConfig{
			Global: true,
		}, func(pcre.Match) ([]byte, error) {
			callIdx++
			if callIdx == 1 {
				return []byte("valid"), nil
			}
			return []byte("second\xfe"), nil
		})
		if outGlobalB != nil || nGlobalB != 0 || !errors.As(err, &cfgErr) || cfgErr.Kind != pcre.ConfigErrorInvalidUTF8 || cfgErr.Offset != 6 {
			t.Fatalf("SubstituteFuncBytes(global match #2 invalid UTF-8) = (%v, %d, %v), want (nil, 0, ConfigErrorInvalidUTF8@6)", outGlobalB, nGlobalB, err)
		}

		// Callback output containing $ references or \ escapes is emitted literally.
		litS, litNS, err := pat.SubstituteFunc(ctx, epol, "a+aa", pcre.SubstituteFuncConfig{
			Global: true,
		}, func(pcre.Match) (string, error) {
			return `$99\n${unknown}`, nil
		})
		if err != nil || litNS != 2 || litS != `$99\n${unknown}+$99\n${unknown}` {
			t.Fatalf("SubstituteFunc(literal callback output) = (%q, %d, %v)", litS, litNS, err)
		}
		litB, litNB, err := pat.SubstituteFuncBytes(ctx, epol, []byte("a+aa"), pcre.SubstituteFuncConfig{
			Global: true,
		}, func(pcre.Match) ([]byte, error) {
			return []byte(`$99\n${unknown}`), nil
		})
		if err != nil || litNB != 2 || string(litB) != `$99\n${unknown}+$99\n${unknown}` {
			t.Fatalf("SubstituteFuncBytes(literal callback output) = (%q, %d, %v)", litB, litNB, err)
		}
	}
}

func TestCalloutActionEncodingAndZeroAbortNormalization(t *testing.T) {
	var zero pcre.CalloutAction
	if zero != pcre.CalloutPass() || !zero.IsPass() || zero.IsFail() || zero.String() != "pass" {
		t.Fatalf("zero CalloutAction = %v (str=%q)", zero, zero.String())
	}
	if code, ok := zero.AbortCode(); ok || code != 0 {
		t.Fatalf("CalloutPass().AbortCode() = (%d, %v)", code, ok)
	}
	fail := pcre.CalloutFail()
	if !fail.IsFail() || fail.IsPass() || fail.String() != "fail" {
		t.Fatalf("CalloutFail() = %v (str=%q)", fail, fail.String())
	}
	if code, ok := fail.AbortCode(); ok || code != 0 {
		t.Fatalf("CalloutFail().AbortCode() = (%d, %v)", code, ok)
	}

	// CalloutAbort(0) and CalloutAbortError(nil) normalize to DefaultCalloutAbortCode (-37).
	for _, act := range []pcre.CalloutAction{pcre.CalloutAbort(0), pcre.CalloutAbortError(nil)} {
		code, ok := act.AbortCode()
		if !ok || code != pcre.DefaultCalloutAbortCode || act.IsPass() || act.IsFail() || act.String() != "abort(-37)" || act.AbortError() != nil {
			t.Fatalf("act=%v -> AbortCode=(%d, %v), str=%q", act, code, ok, act.String())
		}
	}

	for _, want := range []int{1, 7, -1, -37, -99, math.MinInt32, math.MaxInt32} {
		act := pcre.CalloutAbort(want)
		got, ok := act.AbortCode()
		if !ok || got != want || act.IsPass() || act.IsFail() {
			t.Fatalf("CalloutAbort(%d).AbortCode() = (%d, %v)", want, got, ok)
		}
	}
	if math.MaxInt > math.MaxInt32 {
		bigPos := int(int64(1) << 40)
		if got, ok := pcre.CalloutAbort(bigPos).AbortCode(); !ok || got != math.MaxInt32 {
			t.Fatalf("CalloutAbort(1<<40) = (%d, %v), want MaxInt32", got, ok)
		}
		bigNeg := -bigPos
		if got, ok := pcre.CalloutAbort(bigNeg).AbortCode(); !ok || got != math.MinInt32 {
			t.Fatalf("CalloutAbort(-(1<<40)) = (%d, %v), want MinInt32", got, ok)
		}
	}

	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `a(?C1)b`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	var ce *pcre.CalloutError
	_, _, err = pat.Find(ctx, pcre.DefaultExecPolicy(), "ab", pcre.MatchConfig{
		Callout: func(pcre.CalloutView) pcre.CalloutAction {
			return pcre.CalloutAbort(0)
		},
	})
	if !errors.As(err, &ce) || ce.AbortCode != pcre.DefaultCalloutAbortCode {
		t.Fatalf("Find(CalloutAbort(0)) = %v, want *CalloutError(AbortCode=%d)", err, pcre.DefaultCalloutAbortCode)
	}
}

func TestConvertGlobBoundedMaxOutputLengthAndSyntaxPrecedence(t *testing.T) {
	hugeBytes := bytes.Repeat([]byte("a"), 2<<20)
	for _, mode := range []pcre.ConvertMode{
		pcre.ConvertModeGlob,
		pcre.ConvertModePosixBasic,
		pcre.ConvertModePosixExtended,
	} {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		var le *pcre.LimitError
		_, err := pcre.ConvertPatternBytes(hugeBytes, pcre.ConvertConfig{
			Mode:            mode,
			MaxOutputLength: pcre.SomeInt(32),
		})
		runtime.ReadMemStats(&after)
		if !errors.As(err, &le) || le.Phase != pcre.PhaseCompile || le.Kind != pcre.LimitMemory || le.Limit != 32 {
			t.Fatalf("ConvertPatternBytes(mode=%s, MaxOutputLength=32) = %v, want LimitMemory(32)", mode, err)
		}
		if delta := after.TotalAlloc - before.TotalAlloc; delta > 256<<10 {
			t.Fatalf("ConvertPatternBytes(mode=%s, MaxOutputLength=32) allocated %d bytes on 2 MiB input, want bounded by MaxOutputLength", mode, delta)
		}
	}

	// Trailing syntax error after output overflow in glob mode must still report *CompileError.
	hugeGlob := strings.Repeat("?", 128<<10)
	var ce *pcre.CompileError
	_, err := pcre.ConvertPattern(hugeGlob+"[unclosed", pcre.ConvertConfig{
		Mode:            pcre.ConvertModeGlob,
		MaxOutputLength: pcre.SomeInt(32),
	})
	if !errors.As(err, &ce) || ce.Code != pcre.CompileErrMissingSquareBracket {
		t.Fatalf("ConvertPattern(overflow + syntax error) = %v, want CompileErrMissingSquareBracket", err)
	}
}

func TestTypedNilStructuredErrorsAndEnumStrings(t *testing.T) {
	checkNilErr := func(label string, err error, unwrap func() error, sentinel error) {
		t.Helper()
		if got := err.Error(); got != "<nil>" {
			t.Fatalf("%s.Error() = %q, want \"<nil>\"", label, got)
		}
		if errors.Is(err, sentinel) {
			t.Fatalf("typed-nil %s unexpectedly matched %v", label, sentinel)
		}
		if got := unwrap(); got != nil {
			t.Fatalf("%s.Unwrap() = %v, want nil", label, got)
		}
	}

	var nilCE *pcre.CompileError
	checkNilErr("CompileError", nilCE, nilCE.Unwrap, pcre.ErrCompile)
	var nilLE *pcre.LimitError
	checkNilErr("LimitError", nilLE, nilLE.Unwrap, pcre.ErrLimitExceeded)
	var nilCfg *pcre.ConfigError
	checkNilErr("ConfigError", nilCfg, nilCfg.Unwrap, pcre.ErrInvalidConfig)
	var nilCal *pcre.CalloutError
	checkNilErr("CalloutError", nilCal, nilCal.Unwrap, pcre.ErrCalloutAbort)
	var nilPRE *pcre.PatternRuntimeError
	checkNilErr("PatternRuntimeError", nilPRE, nilPRE.Unwrap, pcre.ErrPatternRuntime)
	var nilRE *pcre.ReplacementError
	checkNilErr("ReplacementError", nilRE, nilRE.Unwrap, pcre.ErrReplacement)
	var nilMSE *pcre.MatchSpanError
	checkNilErr("MatchSpanError", nilMSE, nilMSE.Unwrap, pcre.ErrMatchSpan)

	// Verify human-readable String() formatting on enums and structured errors.
	le := &pcre.LimitError{Phase: pcre.PhaseMatch, Kind: pcre.LimitWork, Limit: 10, Message: "exceeded"}
	if !strings.Contains(le.Error(), "phase=match") || !strings.Contains(le.Error(), "kind=work") {
		t.Fatalf("LimitError.Error() = %q", le.Error())
	}
	pre := &pcre.PatternRuntimeError{Kind: pcre.RuntimeErrorRecurseLoop, SubjectOffset: 3, Message: "loop"}
	if !strings.Contains(pre.Error(), "kind=recurse-loop") {
		t.Fatalf("PatternRuntimeError.Error() = %q", pre.Error())
	}
	re := &pcre.ReplacementError{Kind: pcre.ReplacementErrorUnknownGroup, Offset: 1, Message: "unknown"}
	if !strings.Contains(re.Error(), "kind=unknown-group") {
		t.Fatalf("ReplacementError.Error() = %q", re.Error())
	}

	compileCodeCases := []struct {
		code pcre.CompileErrorCode
		want string
	}{
		{pcre.CompileErrEndBackslash, "CompileErrEndBackslash"},
		{pcre.CompileErrEndBackslashC, "CompileErrEndBackslashC"},
		{pcre.CompileErrUnknownEscape, "CompileErrUnknownEscape"},
		{pcre.CompileErrQuantifierOutOfOrder, "CompileErrQuantifierOutOfOrder"},
		{pcre.CompileErrQuantifierTooBig, "CompileErrQuantifierTooBig"},
		{pcre.CompileErrMissingSquareBracket, "CompileErrMissingSquareBracket"},
		{pcre.CompileErrEscapeInvalidInClass, "CompileErrEscapeInvalidInClass"},
		{pcre.CompileErrClassRangeOrder, "CompileErrClassRangeOrder"},
		{pcre.CompileErrQuantifierInvalid, "CompileErrQuantifierInvalid"},
		{pcre.CompileErrInternalUnexpectedRepeat, "CompileErrInternalUnexpectedRepeat"},
		{pcre.CompileErrInvalidAfterParensQuery, "CompileErrInvalidAfterParensQuery"},
		{pcre.CompileErrPOSIXClassNotInClass, "CompileErrPOSIXClassNotInClass"},
		{pcre.CompileErrPOSIXNoSupportCollation, "CompileErrPOSIXNoSupportCollation"},
		{pcre.CompileErrMissingClosingParenthesis, "CompileErrMissingClosingParenthesis"},
		{pcre.CompileErrBadSubpatternReference, "CompileErrBadSubpatternReference"},
		{pcre.CompileErrMissingCommentClosing, "CompileErrMissingCommentClosing"},
		{pcre.CompileErrPatternTooLarge, "CompileErrPatternTooLarge"},
		{pcre.CompileErrUnmatchedClosingParenthesis, "CompileErrUnmatchedClosingParenthesis"},
		{pcre.CompileErrMissingConditionClosing, "CompileErrMissingConditionClosing"},
		{pcre.CompileErrLookbehindNotFixedLength, "CompileErrLookbehindNotFixedLength"},
		{pcre.CompileErrZeroRelativeReference, "CompileErrZeroRelativeReference"},
		{pcre.CompileErrTooManyConditionBranches, "CompileErrTooManyConditionBranches"},
		{pcre.CompileErrConditionAssertionExpected, "CompileErrConditionAssertionExpected"},
		{pcre.CompileErrBadRelativeReference, "CompileErrBadRelativeReference"},
		{pcre.CompileErrUnknownPOSIXClass, "CompileErrUnknownPOSIXClass"},
		{pcre.CompileErrCharacterValueTooLarge, "CompileErrCharacterValueTooLarge"},
		{pcre.CompileErrLookbehindTooComplicated, "CompileErrLookbehindTooComplicated"},
		{pcre.CompileErrBackslashCInLookbehind, "CompileErrBackslashCInLookbehind"},
		{pcre.CompileErrUnsupportedEscapeSequence, "CompileErrUnsupportedEscapeSequence"},
		{pcre.CompileErrCalloutNumberTooBig, "CompileErrCalloutNumberTooBig"},
		{pcre.CompileErrClosingParenthesisExpected, "CompileErrClosingParenthesisExpected"},
		{pcre.CompileErrEscapeInvalidInVerb, "CompileErrEscapeInvalidInVerb"},
		{pcre.CompileErrMissingGroupNameStart, "CompileErrMissingGroupNameStart"},
		{pcre.CompileErrMissingNameTerminator, "CompileErrMissingNameTerminator"},
		{pcre.CompileErrDuplicateSubpatternName, "CompileErrDuplicateSubpatternName"},
		{pcre.CompileErrGroupNameStartsWithDigit, "CompileErrGroupNameStartsWithDigit"},
		{pcre.CompileErrMalformedUnicodeProperty, "CompileErrMalformedUnicodeProperty"},
		{pcre.CompileErrUnknownUnicodeProperty, "CompileErrUnknownUnicodeProperty"},
		{pcre.CompileErrSubpatternNameTooLong, "CompileErrSubpatternNameTooLong"},
		{pcre.CompileErrTooManyNamedSubpatterns, "CompileErrTooManyNamedSubpatterns"},
		{pcre.CompileErrClassInvalidRange, "CompileErrClassInvalidRange"},
		{pcre.CompileErrOctalByteTooBig, "CompileErrOctalByteTooBig"},
		{pcre.CompileErrSubroutineMustBeSingle, "CompileErrSubroutineMustBeSingle"},
		{pcre.CompileErrMissingBraceAfterO, "CompileErrMissingBraceAfterO"},
		{pcre.CompileErrMissingGOpenBrace, "CompileErrMissingGOpenBrace"},
		{pcre.CompileErrParensQueryRMissingClosing, "CompileErrParensQueryRMissingClosing"},
		{pcre.CompileErrVerbUnknownOrMalformed, "CompileErrVerbUnknownOrMalformed"},
		{pcre.CompileErrSubpatternNumberTooBig, "CompileErrSubpatternNumberTooBig"},
		{pcre.CompileErrSubpatternNameExpected, "CompileErrSubpatternNameExpected"},
		{pcre.CompileErrInvalidOctalEscape, "CompileErrInvalidOctalEscape"},
		{pcre.CompileErrDifferentNamesSameNumber, "CompileErrDifferentNamesSameNumber"},
		{pcre.CompileErrMarkMissingArgument, "CompileErrMarkMissingArgument"},
		{pcre.CompileErrNonHexCharacterInXBrace, "CompileErrNonHexCharacterInXBrace"},
		{pcre.CompileErrBackslashCRequiresPrintable, "CompileErrBackslashCRequiresPrintable"},
		{pcre.CompileErrMissingKDelimiter, "CompileErrMissingKDelimiter"},
		{pcre.CompileErrBackslashNInClass, "CompileErrBackslashNInClass"},
		{pcre.CompileErrBadUTF8Pattern, "CompileErrBadUTF8Pattern"},
		{pcre.CompileErrUTFOptionNotAllowed, "CompileErrUTFOptionNotAllowed"},
		{pcre.CompileErrUCPOptionNotAllowed, "CompileErrUCPOptionNotAllowed"},
		{pcre.CompileErrNameTooLongInMarkOrVerb, "CompileErrNameTooLongInMarkOrVerb"},
		{pcre.CompileErrCharCodeDisallowedInNonUTF, "CompileErrCharCodeDisallowedInNonUTF"},
		{pcre.CompileErrDigitsMissingInXBrace, "CompileErrDigitsMissingInXBrace"},
		{pcre.CompileErrConditionSyntaxError, "CompileErrConditionSyntaxError"},
		{pcre.CompileErrCalloutNoCloseDelimiter, "CompileErrCalloutNoCloseDelimiter"},
		{pcre.CompileErrCalloutBadDelimiter, "CompileErrCalloutBadDelimiter"},
		{pcre.CompileErrUsingBackslashCDisabled, "CompileErrUsingBackslashCDisabled"},
		{pcre.CompileErrParenthesesNestedTooDeeply, "CompileErrParenthesesNestedTooDeeply"},
		{pcre.CompileErrLookbehindTooLong, "CompileErrLookbehindTooLong"},
		{pcre.CompileErrPatternStringTooLong, "CompileErrPatternStringTooLong"},
		{pcre.CompileErrBackslashNURequiresUTF, "CompileErrBackslashNURequiresUTF"},
		{pcre.CompileErrHyphenAfterCaretInOptions, "CompileErrHyphenAfterCaretInOptions"},
		{pcre.CompileErrAlphaAssertionUnknown, "CompileErrAlphaAssertionUnknown"},
		{pcre.CompileErrTooManyCapturingGroups, "CompileErrTooManyCapturingGroups"},
		{pcre.CompileErrNoBs0, "CompileErrNoBs0"},
		{pcre.CompileErrBackslashKInLookaround, "CompileErrBackslashKInLookaround"},
		{pcre.CompileErrVariableLookbehindTooLong, "CompileErrVariableLookbehindTooLong"},
		{pcre.CompileErrPythonOctalTooBig, "CompileErrPythonOctalTooBig"},
		{pcre.CompileErrCalloutNotAllowed, "CompileErrCalloutNotAllowed"},
		{pcre.CompileErrTurkishCasingRequiresUTFOrUCP, "CompileErrTurkishCasingRequiresUTFOrUCP"},
		{pcre.CompileErrTurkishCasingNotSupportedIn8BitNonUTF, "CompileErrTurkishCasingNotSupportedIn8BitNonUTF"},
		{pcre.CompileErrTurkishCasingAndCaselessRestrictConflict, "CompileErrTurkishCasingAndCaselessRestrictConflict"},
		{pcre.CompileErrEClassNestTooDeep, "CompileErrEClassNestTooDeep"},
		{pcre.CompileErrEClassInvalidOperator, "CompileErrEClassInvalidOperator"},
		{pcre.CompileErrEClassUnexpectedOperator, "CompileErrEClassUnexpectedOperator"},
		{pcre.CompileErrEClassExpectedOperand, "CompileErrEClassExpectedOperand"},
		{pcre.CompileErrEClassPrecedenceAmbiguous, "CompileErrEClassPrecedenceAmbiguous"},
		{pcre.CompileErrEClassMissingClosingBracket, "CompileErrEClassMissingClosingBracket"},
		{pcre.CompileErrEClassUnexpectedExpression, "CompileErrEClassUnexpectedExpression"},
		{pcre.CompileErrEClassEmptyExpression, "CompileErrEClassEmptyExpression"},
		{pcre.CompileErrEClassMissingClosingParen, "CompileErrEClassMissingClosingParen"},
		{pcre.CompileErrEClassUnexpectedChar, "CompileErrEClassUnexpectedChar"},
		{pcre.CompileErrExpectedCaptureGroup, "CompileErrExpectedCaptureGroup"},
		{pcre.CompileErrMissingOpeningParenthesis, "CompileErrMissingOpeningParenthesis"},
		{pcre.CompileErrMissingNumberTerminator, "CompileErrMissingNumberTerminator"},
		{pcre.CompileErrConvertSyntax, "CompileErrConvertSyntax"},
		{pcre.CompileErrorCode(0), "CompileErrorCode(0)"},
		{pcre.CompileErrorCode(255), "CompileErrorCode(255)"},
	}
	for _, tc := range compileCodeCases {
		if got := tc.code.String(); got != tc.want {
			t.Fatalf("CompileErrorCode(%d).String() = %q, want %q", int(tc.code), got, tc.want)
		}
	}

	if pcre.PhaseCompile.String() != "compile" ||
		pcre.PhaseMatch.String() != "match" ||
		pcre.PhaseSubstitute.String() != "substitute" ||
		pcre.OperationPhase(99).String() != "OperationPhase(99)" ||
		pcre.LimitWork.String() != "work" ||
		pcre.LimitDepth.String() != "depth" ||
		pcre.LimitMemory.String() != "memory" ||
		pcre.LimitParensNest.String() != "parens-nest" ||
		pcre.LimitKind(99).String() != "LimitKind(99)" ||
		pcre.ConfigErrorInvalidTables.String() != "invalid-tables" ||
		pcre.ConfigErrorInvalidPolicy.String() != "invalid-policy" ||
		pcre.ConfigErrorInvalidOption.String() != "invalid-option" ||
		pcre.ConfigErrorInvalidOffset.String() != "invalid-offset" ||
		pcre.ConfigErrorForeignMatch.String() != "foreign-match" ||
		pcre.ConfigErrorInvalidUTF8.String() != "invalid-utf8" ||
		pcre.ConfigErrorKind(99).String() != "ConfigErrorKind(99)" ||
		pcre.RuntimeErrorRecurseLoop.String() != "recurse-loop" ||
		pcre.RuntimeErrorBadBackslashK.String() != "bad-backslash-k" ||
		pcre.RuntimeErrorDFABadRestart.String() != "dfa-badrestart" ||
		pcre.RuntimeErrorDFARecurse.String() != "dfa-recurse" ||
		pcre.RuntimeErrorDFAUCond.String() != "dfa-ucond" ||
		pcre.RuntimeErrorDFAUItem.String() != "dfa-uitem" ||
		pcre.RuntimeErrorDFAWSSize.String() != "dfa-wssize" ||
		pcre.RuntimeErrorDFAUInvalidUTF.String() != "dfa-uinvalid-utf" ||
		pcre.PatternRuntimeErrorKind(99).String() != "PatternRuntimeErrorKind(99)" ||
		pcre.ReplacementErrorSyntax.String() != "syntax" ||
		pcre.ReplacementErrorBadEscape.String() != "bad-escape" ||
		pcre.ReplacementErrorMissingBrace.String() != "missing-brace" ||
		pcre.ReplacementErrorUnknownGroup.String() != "unknown-group" ||
		pcre.ReplacementErrorUnsetGroup.String() != "unset-group" ||
		pcre.ReplacementErrorKind(99).String() != "ReplacementErrorKind(99)" ||
		pcre.PartialOutcomeNoMatch.String() != "no-match" ||
		pcre.PartialOutcomeComplete.String() != "complete" ||
		pcre.PartialOutcomePartial.String() != "partial" ||
		pcre.PartialMatchOutcome(99).String() != "PartialMatchOutcome(99)" ||
		pcre.PartialMode(0).String() != "unset" ||
		pcre.PartialSoft.String() != "soft" ||
		pcre.PartialHard.String() != "hard" ||
		pcre.PartialMode(99).String() != "PartialMode(99)" ||
		pcre.NewlineDefault.String() != "default" ||
		pcre.NewlineCR.String() != "cr" ||
		pcre.NewlineLF.String() != "lf" ||
		pcre.NewlineCRLF.String() != "crlf" ||
		pcre.NewlineAny.String() != "any" ||
		pcre.NewlineAnyCRLF.String() != "anycrlf" ||
		pcre.NewlineNUL.String() != "nul" ||
		pcre.NewlineMode(99).String() != "NewlineMode(99)" ||
		pcre.BSRDefault.String() != "default" ||
		pcre.BSRUnicode.String() != "unicode" ||
		pcre.BSRAnyCRLF.String() != "anycrlf" ||
		pcre.BSRMode(99).String() != "BSRMode(99)" ||
		pcre.ConvertMode(0).String() != "unset" ||
		pcre.ConvertModeGlob.String() != "glob" ||
		pcre.ConvertModePosixBasic.String() != "posix-basic" ||
		pcre.ConvertModePosixExtended.String() != "posix-extended" ||
		pcre.ConvertMode(99).String() != "ConvertMode(99)" ||
		pcre.SubstituteCalloutAccept.String() != "accept" ||
		pcre.SubstituteCalloutSkip.String() != "skip" ||
		pcre.SubstituteCalloutStop.String() != "stop" ||
		pcre.SubstituteCalloutAction(99).String() != "SubstituteCalloutAction(99)" {
		t.Fatal("enum String() mismatch")
	}
}

func TestSplitAtSubjectEndEffectiveMatchOptionsAndAdditiveHelpers(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	// Split and SplitBytes with StartOffset == len(subject) on a non-empty subject match empty-subject semantics.
	emptyPat, err := pcre.Compile(ctx, cpol, ``, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile empty failed: %v", err)
	}
	for _, n := range []int{-1, 1, 2} {
		got, err := emptyPat.Split(ctx, epol, "abc", n, pcre.MatchConfig{StartOffset: 3})
		if err != nil || got == nil || len(got) != 0 {
			t.Fatalf("emptyPat.Split(\"abc\", n=%d, StartOffset=3) = (%#v, %v), want non-nil []string{}", n, got, err)
		}
		gotB, err := emptyPat.SplitBytes(ctx, epol, []byte("abc"), n, pcre.MatchConfig{StartOffset: 3})
		if err != nil || gotB == nil || len(gotB) != 0 {
			t.Fatalf("emptyPat.SplitBytes(\"abc\", n=%d, StartOffset=3) = (%#v, %v), want non-nil [][]byte{}", n, gotB, err)
		}
	}
	xPat, err := pcre.Compile(ctx, cpol, `x`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(x) failed: %v", err)
	}
	if got, err := xPat.Split(ctx, epol, "abc", 1, pcre.MatchConfig{StartOffset: 3}); err != nil || len(got) != 1 || got[0] != "" {
		t.Fatalf("xPat.Split(\"abc\", n=1, StartOffset=3) = (%q, %v), want [\"\"]", got, err)
	}
	if gotB, err := xPat.SplitBytes(ctx, epol, []byte("abc"), 1, pcre.MatchConfig{StartOffset: 3}); err != nil || len(gotB) != 1 || len(gotB[0]) != 0 {
		t.Fatalf("xPat.SplitBytes(\"abc\", n=1, StartOffset=3) = (%q, %v), want [\"\"]", gotB, err)
	}

	// EffectiveOptions exposes (*NOTEMPTY) and (*NOTEMPTY_ATSTART) directives alongside effective Newline and BSR.
	nePat, err := pcre.Compile(ctx, cpol, `(*NOTEMPTY)a*`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*NOTEMPTY)) failed: %v", err)
	}
	if got := nePat.EffectiveOptions(); got != (pcre.EffectiveOptions{NotEmpty: true, Newline: pcre.NewlineLF, BSR: pcre.BSRUnicode}) {
		t.Fatalf("EffectiveOptions() = %+v, want NotEmpty=true", got)
	}
	neasPat, err := pcre.Compile(ctx, cpol, `(*NOTEMPTY_ATSTART)a*`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((*NOTEMPTY_ATSTART)) failed: %v", err)
	}
	if got := neasPat.EffectiveOptions(); got != (pcre.EffectiveOptions{NotEmptyAtStart: true, Newline: pcre.NewlineLF, BSR: pcre.BSRUnicode}) {
		t.Fatalf("EffectiveOptions() = %+v, want NotEmptyAtStart=true", got)
	}

	// Span, Match, PartialMatchResult, DFAMatchResult, CalloutView, and SubstituteCalloutBlock helpers.
	if pcre.UnsetSpan().Len() != 0 || pcre.NewSpan(5, 2).Len() != 0 || pcre.NewSpan(2, 5).Len() != 3 {
		t.Fatal("Span.Len() mismatch")
	}
	sp := pcre.NewSpan(1, 4)
	if s, ok := sp.SliceString("hello"); !ok || s != "ell" {
		t.Fatalf("Span.SliceString = (%q, %v)", s, ok)
	}
	raw := []byte("hello")
	sb, ok := sp.SliceBytes(raw)
	if !ok || string(sb) != "ell" || cap(sb) != len(sb) {
		t.Fatalf("Span.SliceBytes = (%q, cap=%d, ok=%v)", sb, cap(sb), ok)
	}
	_ = append(sb, 'X')
	if string(raw) != "hello" {
		t.Fatalf("append on Span.SliceBytes overwrote subject: %q", raw)
	}

	namedPat, err := pcre.Compile(ctx, cpol, `(?<k>\w+)=(?<v>\d+)(?C1)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(namedPat) failed: %v", err)
	}
	var viewCaps []pcre.Span
	var snapCaps []pcre.Span
	var staleView pcre.CalloutView
	subjStr := "port=8080"
	m, ok, err := namedPat.Find(ctx, epol, subjStr, pcre.MatchConfig{
		CopyMatchedSubject: true,
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			staleView = v
			viewCaps = v.Captures()
			snapCaps = v.Snapshot().Captures()
			return pcre.CalloutPass()
		},
	})
	if err != nil || !ok {
		t.Fatalf("namedPat.Find = (%v, %v)", ok, err)
	}
	if !reflect.DeepEqual(viewCaps, snapCaps) || len(viewCaps) != 3 {
		t.Fatalf("CalloutView.Captures() = %+v vs Snapshot().Captures() = %+v", viewCaps, snapCaps)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected stale CalloutView.Captures() to panic")
			}
		}()
		_ = staleView.Captures()
	}()

	if m.Pattern() != namedPat {
		t.Fatalf("Match.Pattern() = %p, want %p", m.Pattern(), namedPat)
	}
	if gs := m.Groups(); len(gs) != 3 || gs[0] != pcre.NewSpan(0, 9) || gs[1] != pcre.NewSpan(0, 4) || gs[2] != pcre.NewSpan(5, 9) {
		t.Fatalf("Match.Groups() = %+v", gs)
	}
	if txt, ok := m.Text(subjStr); !ok || txt != "port=8080" {
		t.Fatalf("Match.Text() = (%q, %v)", txt, ok)
	}
	if bs, ok := m.Bytes([]byte(subjStr)); !ok || string(bs) != "port=8080" || cap(bs) != len(bs) {
		t.Fatalf("Match.Bytes() = (%q, cap=%d, ok=%v)", bs, cap(bs), ok)
	}
	if k, ok := m.GroupByNameString(subjStr, "k"); !ok || k != "port" {
		t.Fatalf("GroupByNameString(k) = (%q, %v)", k, ok)
	}
	if vb, ok := m.GroupByNameBytes([]byte(subjStr), "v"); !ok || string(vb) != "8080" || cap(vb) != len(vb) {
		t.Fatalf("GroupByNameBytes(v) = (%q, cap=%d, ok=%v)", vb, cap(vb), ok)
	}
	if cp, ok := m.CopiedSubjectString(); !ok || cp != subjStr {
		t.Fatalf("Match.CopiedSubjectString() = (%q, %v)", cp, ok)
	}

	// Expand out-of-bounds MatchSpanError message clarity.
	var mse *pcre.MatchSpanError
	if _, err := namedPat.Expand(ctx, epol, "short", m, "$0", pcre.ExpandConfig{}); !errors.As(err, &mse) || !strings.Contains(mse.Message, "out of range") {
		t.Fatalf("Expand(short subject) = %v, want out-of-range MatchSpanError", err)
	}

	// PartialMatchResult, DFAMatchResult, DFAPartialMatchResult CopiedSubjectString & SubstituteCalloutBlock.OutputString.
	pm, err := namedPat.FindPartial(ctx, epol, subjStr, pcre.PartialMatchConfig{
		Mode:               pcre.PartialSoft,
		CopyMatchedSubject: true,
	})
	if err != nil {
		t.Fatalf("FindPartial failed: %v", err)
	}
	if cp, ok := pm.CopiedSubjectString(); !ok || cp != subjStr {
		t.Fatalf("PartialMatchResult.CopiedSubjectString() = (%q, %v)", cp, ok)
	}

	dfaPat, err := pcre.Compile(ctx, cpol, `port=\d+`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(dfaPat) failed: %v", err)
	}
	dm, ok, err := dfaPat.DFAMatch(ctx, epol, subjStr, pcre.DFAMatchConfig{
		CopyMatchedSubject: true,
	})
	if err != nil || !ok {
		t.Fatalf("DFAMatch failed: (%v, %v)", ok, err)
	}
	if cp, ok := dm.CopiedSubjectString(); !ok || cp != subjStr {
		t.Fatalf("DFAMatchResult.CopiedSubjectString() = (%q, %v)", cp, ok)
	}
	dpm, err := dfaPat.DFAPartialMatch(ctx, epol, subjStr, pcre.DFAPartialMatchConfig{
		Mode:               pcre.PartialSoft,
		CopyMatchedSubject: true,
	})
	if err != nil {
		t.Fatalf("DFAPartialMatch failed: %v", err)
	}
	if cp, ok := dpm.CopiedSubjectString(); !ok || cp != subjStr {
		t.Fatalf("DFAPartialMatchResult.CopiedSubjectString() = (%q, %v)", cp, ok)
	}

	var staleSubView pcre.SubstituteCalloutView
	var calloutOutStr string
	var calloutOutBytes []byte
	var calloutSpan pcre.Span
	subOut, subCnt, err := dfaPat.Substitute(ctx, epol, "x port=8080 y", "[PORT]", pcre.SubstituteConfig{
		SubstituteCallout: func(b pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			staleSubView = b
			calloutOutStr = b.OutputString()
			calloutOutBytes = b.Output()
			calloutSpan = b.OutputSpan()
			return pcre.SubstituteCalloutAccept
		},
	})
	if err != nil || subCnt != 1 || subOut != "x [PORT] y" {
		t.Fatalf("Substitute = (%q, %d, %v)", subOut, subCnt, err)
	}
	if calloutOutStr != "x [PORT]" || !bytes.Equal(calloutOutBytes, []byte("x [PORT]")) || calloutSpan != pcre.NewSpan(2, 8) {
		t.Fatalf("SubstituteCalloutView OutputString=%q Output=%q Span=%+v", calloutOutStr, calloutOutBytes, calloutSpan)
	}
	for _, fn := range []func(){
		func() { _ = (pcre.SubstituteCalloutView{}).SubsCount() },
		func() { _ = staleSubView.SubsCount() },
		func() { _ = staleSubView.Match() },
		func() { _ = staleSubView.OutputSpan() },
		func() { _ = staleSubView.Output() },
		func() { _ = staleSubView.OutputString() },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatal("expected zero or stale SubstituteCalloutView access to panic")
				}
			}()
			fn()
		}()
	}

	// Recovered panic inside SubstituteCalloutHandler must invalidate a retained
	// SubstituteCalloutView via generation advance and return pooled scratch cleanly.
	var panicSubView pcre.SubstituteCalloutView
	func() {
		defer func() {
			if got := recover(); got != "sub-callout-boom" {
				t.Fatalf("SubstituteCallout panic = %v, want sub-callout-boom", got)
			}
		}()
		_, _, _ = dfaPat.Substitute(ctx, epol, "x port=8080 y", "[PORT]", pcre.SubstituteConfig{
			SubstituteCallout: func(b pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
				panicSubView = b
				panic("sub-callout-boom")
			},
		})
	}()
	func() {
		defer func() {
			if recover() == nil {
				t.Fatal("expected retained SubstituteCalloutView access after panic unwind to panic")
			}
		}()
		_ = panicSubView.OutputString()
	}()
	afterPanicOut, afterPanicCnt, err := dfaPat.Substitute(ctx, epol, "x port=8080 y", "[PORT]", pcre.SubstituteConfig{})
	if err != nil || afterPanicCnt != 1 || afterPanicOut != "x [PORT] y" {
		t.Fatalf("Substitute after panic unwind = (%q, %d, %v)", afterPanicOut, afterPanicCnt, err)
	}

	// Invalid SubstituteCalloutAction returns *ConfigError(ConfigErrorInvalidOption) on both Substitute and SubstituteFunc.
	var subCfgErr *pcre.ConfigError
	if _, _, err := dfaPat.Substitute(ctx, epol, "port=8080", "X", pcre.SubstituteConfig{
		SubstituteCallout: func(pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			return pcre.SubstituteCalloutAction(99)
		},
	}); !errors.As(err, &subCfgErr) || subCfgErr.Kind != pcre.ConfigErrorInvalidOption {
		t.Fatalf("Substitute(invalid action) = %v, want ConfigErrorInvalidOption", err)
	}
	if _, _, err := dfaPat.SubstituteFunc(ctx, epol, "port=8080", pcre.SubstituteFuncConfig{
		SubstituteCallout: func(pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			return pcre.SubstituteCalloutAction(99)
		},
	}, func(pcre.Match) (string, error) {
		return "X", nil
	}); !errors.As(err, &subCfgErr) || subCfgErr.Kind != pcre.ConfigErrorInvalidOption {
		t.Fatalf("SubstituteFunc(invalid action) = %v, want ConfigErrorInvalidOption", err)
	}

	// CalloutAction zero-value pass, == comparability (even with uncomparable custom error struct), and CalloutAbortError unwrap.
	customSentinel := errors.New("custom abort cause")
	var zeroAct pcre.CalloutAction
	if !zeroAct.IsPass() || zeroAct != pcre.CalloutPass() || pcre.CalloutPass().IsFail() || !pcre.CalloutFail().IsFail() {
		t.Fatalf("CalloutAction pass/fail predicates failed: zero=%+v pass=%+v fail=%+v", zeroAct, pcre.CalloutPass(), pcre.CalloutFail())
	}
	uncompVal := uncompCalloutErr{tags: []string{"ok", "trace"}, inner: fmt.Errorf("wrapped: %w", customSentinel)}
	actErr := pcre.CalloutAbortError(uncompVal)
	actErrOther := pcre.CalloutAbortError(uncompVal)
	if actErr != actErr || actErr == actErrOther || actErr == pcre.CalloutPass() || actErr.AbortError() == nil {
		t.Fatalf("CalloutAbortError comparability/AbortError failed: %+v", actErr)
	}
	_, _, abortErr := namedPat.Find(ctx, epol, subjStr, pcre.MatchConfig{
		Callout: func(pcre.CalloutView) pcre.CalloutAction {
			return actErr
		},
	})
	var ce *pcre.CalloutError
	var gotUncomp uncompCalloutErr
	if !errors.Is(abortErr, pcre.ErrCalloutAbort) || !errors.Is(abortErr, customSentinel) || !errors.As(abortErr, &gotUncomp) || len(gotUncomp.tags) != 2 || !errors.As(abortErr, &ce) || ce.AbortCode != pcre.DefaultCalloutAbortCode || ce.Cause == nil {
		t.Fatalf("CalloutAbortError Find err = %v (ce=%+v), want ErrCalloutAbort + customSentinel + uncompCalloutErr", abortErr, ce)
	}

	// ConfigError.Byte OptInt distinguishes byte 0x00 (SomeInt(0)) from unset (NoInt()).
	var zeroTblErr *pcre.ConfigError
	_, err = pcre.Compile(ctx, cpol, `a`, pcre.CompileConfig{Tables: new(pcre.Tables)})
	if !errors.As(err, &zeroTblErr) || zeroTblErr.Byte.IsSet() {
		t.Fatalf("uninitialized Tables ConfigError.Byte = %+v, want NoInt()", zeroTblErr.Byte)
	}
	badZeroByteSpec := pcre.DefaultTableSpec()
	badZeroByteSpec.Props[0].Lower = true
	badZeroByteSpec.Props[0].Upper = true
	_, err = pcre.NewTables(badZeroByteSpec)
	if !errors.As(err, &zeroTblErr) || zeroTblErr.Byte != pcre.SomeInt(0) || !strings.Contains(zeroTblErr.Error(), "0x00") {
		t.Fatalf("byte 0x00 NewTables ConfigError = %+v (%q), want Byte=SomeInt(0)", zeroTblErr, err)
	}

	// ConvertConfig.MaxOutputLength = SomeInt(len(out)) exact Go byte boundary (without trailing C NUL):
	// ConvertModePosixExtended on "" emits "(*NUL)" (6 bytes), so SomeInt(0) and SomeInt(5) fail while SomeInt(6) succeeds.
	if _, err0 := pcre.ConvertPattern("", pcre.ConvertConfig{Mode: pcre.ConvertModePosixExtended, MaxOutputLength: pcre.SomeInt(0)}); !errors.Is(err0, pcre.ErrLimitExceeded) {
		t.Fatalf("ConvertPattern(\"\", PosixExtended, MaxOutputLength=0) = %v, want ErrLimitExceeded", err0)
	}
	if _, err5 := pcre.ConvertPattern("", pcre.ConvertConfig{Mode: pcre.ConvertModePosixExtended, MaxOutputLength: pcre.SomeInt(5)}); !errors.Is(err5, pcre.ErrLimitExceeded) {
		t.Fatalf("ConvertPattern(\"\", PosixExtended, MaxOutputLength=5) = %v, want ErrLimitExceeded", err5)
	}
	if got6, err6 := pcre.ConvertPattern("", pcre.ConvertConfig{Mode: pcre.ConvertModePosixExtended, MaxOutputLength: pcre.SomeInt(6)}); err6 != nil || got6 != "(*NUL)" {
		t.Fatalf("ConvertPattern(\"\", PosixExtended, MaxOutputLength=6) = (%q, %v), want (\"(*NUL)\", nil)", got6, err6)
	}

	// DFAWorkspace.MaxStates() on nil, zero-value, negative, and positive workspaces.
	var nilWS *pcre.DFAWorkspace
	if nilWS.MaxStates() != 0 || (&pcre.DFAWorkspace{}).MaxStates() != pcre.DefaultDFAWorkspaceStates || pcre.NewDFAWorkspace(-5).MaxStates() != 0 || pcre.NewDFAWorkspace(16).MaxStates() != 16 {
		t.Fatal("DFAWorkspace.MaxStates() mismatch")
	}

	// Bulk literal scanning (>4096B chunks with multi-byte UTF-8 runes straddling
	// byte 4096 both outside and inside \Q...\E, non-\E backslashes, case-forcing,
	// and depth-10 vs depth-11 conditionals).
	straddleOuter := strings.Repeat("a", 4095) + "é🚀" + strings.Repeat("b", 1200)
	straddleInner := strings.Repeat("c", 4093) + "🚀é" + strings.Repeat("d", 1200)
	subLongPat, err := pcre.Compile(ctx, cpol, `(\w+)=(\d+)`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(subLongPat) failed: %v", err)
	}
	replExtended := straddleOuter + `\Q` + straddleInner + `raw\$1\path\E:\u$1=$2`
	wantExtended := straddleOuter + straddleInner + `raw\$1\path:Port=8080`
	gotSub, cntSub, err := subLongPat.Substitute(ctx, epol, "port=8080", replExtended, pcre.SubstituteConfig{Extended: true})
	if err != nil || cntSub != 1 || gotSub != wantExtended {
		t.Fatalf("Substitute(bulk UTF-8 straddle + \\Q...\\E) = (len=%d, cnt=%d, err=%v), want len=%d", len(gotSub), cntSub, err, len(wantExtended))
	}
	// Exact Expand work-step accounting across a 4096B UTF-8-straddling literal span:
	// first 4096B chunk costs 1 + 4096/64 = 65 steps, remaining 4B ("é" tail + "zz") costs 1 step -> 66 total steps (no fallthrough extra steps).
	mPort, okPort, err := subLongPat.Find(ctx, epol, "port=8080", pcre.MatchConfig{})
	if err != nil || !okPort {
		t.Fatalf("Find(port=8080) failed: %v", err)
	}
	straddle4100 := strings.Repeat("a", 4095) + "ézz" // 4100 bytes: 'é' (0xC3 0xA9) straddles 4095..4096
	pol65, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](65),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatal(err)
	}
	pol66, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](66),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := subLongPat.Expand(ctx, pol65, "port=8080", mPort, straddle4100, pcre.ExpandConfig{NoUTFCheck: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		t.Fatalf("Expand(straddle4100, MaxWork=65) = %v, want ErrLimitExceeded", err)
	}
	if expOut, err := subLongPat.Expand(ctx, pol66, "port=8080", mPort, straddle4100, pcre.ExpandConfig{NoUTFCheck: true}); err != nil || expOut != straddle4100 {
		t.Fatalf("Expand(straddle4100, MaxWork=66) = (len=%d, err=%v), want exact 66-step pass", len(expOut), err)
	}
	if expOutQ, err := subLongPat.Expand(ctx, pol66, "port=8080", mPort, `\Q`+straddle4100+`\E`, pcre.ExpandConfig{NoUTFCheck: true, Extended: true}); !errors.Is(err, pcre.ErrLimitExceeded) {
		// \Q (1 step) + 4096B chunk (65 steps) + 4B chunk (1 step) + \E (1 step) = 68 steps > 66.
		t.Fatalf("Expand(\\Qstraddle4100\\E, MaxWork=66) = (len=%d, err=%v), want ErrLimitExceeded", len(expOutQ), err)
	}
	pol68, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](68),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatal(err)
	}
	if expOutQ, err := subLongPat.Expand(ctx, pol68, "port=8080", mPort, `\Q`+straddle4100+`\E`, pcre.ExpandConfig{NoUTFCheck: true, Extended: true}); err != nil || expOutQ != straddle4100 {
		t.Fatalf("Expand(\\Qstraddle4100\\E, MaxWork=68) = (len=%d, err=%v), want exact 68-step pass", len(expOutQ), err)
	}

	// Nested conditional substitution: depth 10 succeeds, depth 11 fails with ReplacementErrorSyntax.
	buildNestedCond := func(depth int) string {
		var b strings.Builder
		for i := 0; i < depth; i++ {
			b.WriteString("${1:+")
		}
		b.WriteString("$2")
		for i := 0; i < depth; i++ {
			b.WriteByte('}')
		}
		return b.String()
	}
	if got10, cnt10, err := subLongPat.Substitute(ctx, epol, "port=8080", buildNestedCond(10)+"-tail", pcre.SubstituteConfig{Extended: true}); err != nil || cnt10 != 1 || got10 != "8080-tail" {
		t.Fatalf("Substitute(depth 10 conditional) = (%q, %d, %v), want (\"8080-tail\", 1, nil)", got10, cnt10, err)
	}
	if got1B, cnt1B, err := subLongPat.Substitute(ctx, epol, "port=8080", "${1:+x}-tail", pcre.SubstituteConfig{Extended: true}); err != nil || cnt1B != 1 || got1B != "x-tail" {
		t.Fatalf("Substitute(1-byte conditional + tail) = (%q, %d, %v), want (\"x-tail\", 1, nil)", got1B, cnt1B, err)
	}
	var repErr *pcre.ReplacementError
	if _, _, err := subLongPat.Substitute(ctx, epol, "port=8080", buildNestedCond(11), pcre.SubstituteConfig{Extended: true}); !errors.As(err, &repErr) || repErr.Kind != pcre.ReplacementErrorSyntax {
		t.Fatalf("Substitute(depth 11 conditional) = %v, want ReplacementErrorSyntax", err)
	}

	// Extended grapheme cluster (\X) VM inline base-break fast path vs Prepend continuation.
	extUniPat, err := pcre.Compile(ctx, cpol, `\X`, pcre.CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatal(err)
	}
	if mPrep, ok, err := extUniPat.Find(ctx, epol, "\u0600x!", pcre.MatchConfig{}); err != nil || !ok || mPrep.Span() != (pcre.Span{Start: 0, End: len("\u0600x")}) {
		t.Fatalf("\\X on Prepend+ASCII = (%v, %v, %v), want span [0,%d)", mPrep.Span(), ok, err, len("\u0600x"))
	}
	if mGreek, ok, err := extUniPat.Find(ctx, epol, "Ωβ", pcre.MatchConfig{}); err != nil || !ok || mGreek.Span() != (pcre.Span{Start: 0, End: len("Ω")}) {
		t.Fatalf("\\X on \"Ωβ\" = (%v, %v, %v), want span [0,%d)", mGreek.Span(), ok, err, len("Ω"))
	}
	extUniRepPat, err := pcre.Compile(ctx, cpol, `^\X{5}`, pcre.CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatal(err)
	}
	repSubj := "Ωβ\u0600xe\u0301!tail" // clusters: "Ω", "β", "\u0600x", "e\u0301", "!"
	wantEnd := len("Ωβ\u0600xe\u0301!")
	if mRep, ok, err := extUniRepPat.Find(ctx, epol, repSubj, pcre.MatchConfig{}); err != nil || !ok || mRep.Span() != (pcre.Span{Start: 0, End: wantEnd}) {
		t.Fatalf("^\\X{5} = (%v, %v, %v), want span [0,%d)", mRep.Span(), ok, err, wantEnd)
	}
}
