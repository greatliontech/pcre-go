package verify_test

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/greatliontech/pcre-go"
	"github.com/greatliontech/pcre-go/internal/strategy"
	"github.com/greatliontech/pcre-go/verify/internal/pcre2c"
)

// Unlike a sampling fuzzer, this regression requires the expected compilation
// outcome and treats resource failures as failures for these small examples.
func compareTerminatedLookbehind(t *testing.T, pat string, accepted bool) {
	t.Helper()
	ctx := context.Background()
	for _, optCase := range []struct {
		cOpts uint32
		goCfg pcre.CompileConfig
	}{
		{0, pcre.CompileConfig{}},
		{pcre2c.OptUTF, pcre.CompileConfig{UTF: true}},
		{pcre2c.OptNoStartOptimize | pcre2c.OptNoAutoPossess, pcre.CompileConfig{NoStartOptimize: true, NoAutoPossess: true}},
	} {
		cp, ce := pcre2c.Compile([]byte(pat), pcre2c.CompileConfig{Options: optCase.cOpts})
		if cp != nil {
			defer cp.Close()
		}
		if (ce == nil) != accepted {
			t.Fatalf("native pattern=%q opts=%x accepted=%v err=%v", pat, optCase.cOpts, accepted, ce)
		}
		for _, bytes := range []bool{false, true} {
			var gp *pcre.Pattern
			var ge error
			cfg := optCase.goCfg
			if bytes {
				gp, ge = pcre.CompileBytes(ctx, pcre.UnlimitedCompilePolicy(), []byte(pat), cfg)
			} else {
				gp, ge = pcre.Compile(ctx, pcre.UnlimitedCompilePolicy(), pat, cfg)
			}
			label := fmt.Sprintf("%q opts=%x compileBytes=%v", pat, optCase.cOpts, bytes)
			if (ge == nil) != accepted {
				t.Fatalf("%s: Go err=%v", label, ge)
			}
			if !accepted {
				checkCompileErrorParity(t, label, ce, ge)
				continue
			}
			if gp.CaptureCount() != int(cp.CaptureCount()) {
				t.Fatalf("%s: capture count Go=%d C=%d", label, gp.CaptureCount(), cp.CaptureCount())
			}
			compareNamedGroups(t, label, gp, cp)
			for _, subject := range []string{"", "a", "b", "ab", "ba", "aaa", "aaab", "bc", "éa"} {
				starts := []int{0, len(subject)}
				if len(subject) > 1 && subject != "éa" {
					starts = append(starts, 1)
				}
				for _, start := range starts {
					cr := cp.Match([]byte(subject), pcre2c.MatchConfig{StartOffset: start})
					if cr.ErrorCode < -1 {
						t.Fatalf("%s subject=%q: native error=%d", label, subject, cr.ErrorCode)
					}
					for _, mode := range allForcedStrategies {
						for _, subjectBytes := range []bool{false, true} {
							mc := strategy.WithForced(ctx, mode)
							var m pcre.Match
							var ok bool
							var err error
							cfg := pcre.MatchConfig{StartOffset: start}
							if subjectBytes {
								m, ok, err = gp.FindBytes(mc, pcre.UnlimitedExecPolicy(), []byte(subject), cfg)
							} else {
								m, ok, err = gp.Find(mc, pcre.UnlimitedExecPolicy(), subject, cfg)
							}
							if errors.Is(err, strategy.ErrInapplicable) {
								if mode == strategy.Auto {
									t.Fatalf("%s: Auto declined", label)
								}
								continue
							}
							where := fmt.Sprintf("%s subject=%q start=%d mode=%v subjectBytes=%v", label, subject, start, mode, subjectBytes)
							if err != nil || ok != cr.Matched {
								t.Fatalf("%s: Go=(%v,%v) C=%v", where, ok, err, cr.Matched)
							}
							if ok {
								compareSingleMatchDetails(t, where, m, cr)
							}
						}
					}
				}
			}
		}
	}
}

func TestLookbehindTerminatedTailMatrixNative(t *testing.T) {
	count := 0
	for _, outer := range []string{`(?<=%s)`, `(?<!%s)`, `(*naplb:%s)`} {
		for _, verb := range []string{`(*ACCEPT)`, `(*FAIL)`, `(*F)`} {
			for _, tail := range []string{`(?<=a)`, `(?<!a)`, `(?<=a*)`, `(?=a)`, `(?:(?<=a))`, `(?<x>(?<=a))`, `(?(?<=a)b|c)`, `(?<=a)|(?<=b)`} {
				pat := fmt.Sprintf(outer, verb+tail)
				count++
				t.Run(pat, func(t *testing.T) {
					compareTerminatedLookbehind(t, pat, true)
					compareTerminatedLookbehind(t, pat+`(?<out>.)`, true)
				})
			}
		}
	}
	if count != 72 {
		t.Fatalf("matrix count=%d", count)
	}
}

func TestLookbehindTerminatedTailCallableNative(t *testing.T) {
	for _, pat := range []string{
		`(?<=(*ACCEPT)(?<x>(?<=a)a))(?&x)`,
		`(?<=(*ACCEPT)(?<x>(?<=a)a))(?1)`,
		`(?<=(*ACCEPT)(?<x>(?<!a)b))(?&x)`,
		`(?<=(*ACCEPT)(?<x>(?<=(?<y>a*))a))(?&x)`,
		`(?<=(*ACCEPT)(?<x>(?(?<=a)a|b)))(?&x)`,
		`(?<=(*ACCEPT)(?<x>(*naplb:a)a))(?&x)`,
		`(?:(?<=(*FAIL)(?<x>(?<=a)a))|(?&x))`,
		`(?:(?<=(*F)(?<x>(?<=a)a))|(?&x))`,
		`(?<=(*ACCEPT)(?<=(?<x>a)))(?&x)`,
		`(?<=(*ACCEPT)(?<x>(?<=a|b)[ab]))(?&x)`,
		`(?<!(*FAIL)(?<x>(?<=a)a))(?&x)`,
		`(*naplb:(*ACCEPT)(?<x>(?<=a)a))(?&x)`,
		`(?<=(*ACCEPT)(?<x>(?<=é)é))(?&x)`,
		`(?<=(*ACCEPT)(?<x>(?=a)a))(?&x)`,
		`(?=(*ACCEPT)(?<x>(?<=a)a))(?&x)`,
		`(?<=(*ACCEPT)(?<x>(?<=a)a))(?<=(?&x))`,
		`(?<=(*FAIL)(?<=a*)|b)c`,
		`(?<=a)b`, `(?<=a{1,2})b`, `(?<!a)b`,
	} {
		t.Run(pat, func(t *testing.T) { compareTerminatedLookbehind(t, pat, true) })
	}
	for _, pat := range []string{
		`(?<=a*)`, `(*ACCEPT)(?<=a*)`, `(*FAIL)(?<=a*)`,
		`(?=(*ACCEPT)(?<=a*))`, `(?!(*FAIL)(?<=a*))`,
		`(?<=(*ACCEPT)(?<x>(?<=a*)a))(?<=(?&x))`,
	} {
		t.Run(pat, func(t *testing.T) { compareTerminatedLookbehind(t, pat, false) })
	}
}
