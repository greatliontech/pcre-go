package pcre_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/greatliontech/pcre-go"
	"github.com/greatliontech/pcre-go/internal/benchcorpus"
	"github.com/greatliontech/pcre-go/internal/strategy"
)

//gofresh:pure
func BenchmarkCompile(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()

	b.Run("Literal", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(benchcorpus.PatLiteral)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p, err := pcre.Compile(ctx, cpol, benchcorpus.PatLiteral, pcre.CompileConfig{})
			if err != nil || p == nil {
				b.Fatalf("Compile(Literal) failed: %v", err)
			}
		}
	})

	b.Run("LogParser", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(benchcorpus.PatMultiCaptureNamed)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p, err := pcre.Compile(ctx, cpol, benchcorpus.PatMultiCaptureNamed, pcre.CompileConfig{})
			if err != nil || p == nil {
				b.Fatalf("Compile(LogParser) failed: %v", err)
			}
		}
	})

	b.Run("UCPClassAndDFA", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(benchcorpus.PatUTF8Class)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p, err := pcre.Compile(ctx, cpol, benchcorpus.PatUTF8Class, pcre.CompileConfig{
				UTF: true,
				UCP: true,
			})
			if err != nil || p == nil {
				b.Fatalf("Compile(UCPClassAndDFA) failed: %v", err)
			}
		}
	})

	b.Run("NestedLookbehind", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(benchcorpus.PatLookbehindNested)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p, err := pcre.Compile(ctx, cpol, benchcorpus.PatLookbehindNested, pcre.CompileConfig{})
			if err != nil || p == nil {
				b.Fatalf("Compile(NestedLookbehind) failed: %v", err)
			}
		}
	})

	b.Run("CallableDefine", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(benchcorpus.PatLookbehindDefine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p, err := pcre.Compile(ctx, cpol, benchcorpus.PatLookbehindDefine, pcre.CompileConfig{})
			if err != nil || p == nil {
				b.Fatalf("Compile(CallableDefine) failed: %v", err)
			}
		}
	})
}

//gofresh:pure
func BenchmarkLiteralPrefilter(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	shortSubj := benchcorpus.MakeShortNeedle()
	longSubj := benchcorpus.MakeLongNeedle()

	litPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatLiteral, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(litPat) failed: %v", err)
	}
	prefPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatPrefilter, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(prefPat) failed: %v", err)
	}

	litCtx := strategy.WithForced(ctx, strategy.Literal)
	prefCtx := strategy.WithForced(ctx, strategy.PrefilterVM)
	vmCtx := strategy.WithForced(ctx, strategy.VM)

	b.Run("PureLiteralShort", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(shortSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := litPat.FindBytes(litCtx, epol, shortSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(PureLiteralShort) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("PureLiteralLong", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(longSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := litPat.FindBytes(litCtx, epol, longSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(PureLiteralLong) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("PrefilterVMLong", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(longSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := prefPat.FindBytes(prefCtx, epol, longSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(PrefilterVMLong) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("UnacceleratedVMLong", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(longSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := prefPat.FindBytes(vmCtx, epol, longSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(UnacceleratedVMLong) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	altSubj := benchcorpus.MakeMultiLiteralAltSubject()
	altPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatMultiLiteralAlt, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(altPat) failed: %v", err)
	}
	b.Run("MultiLiteralAlt", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(altSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := altPat.FindBytes(ctx, epol, altSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(MultiLiteralAlt) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	caselessSubj := benchcorpus.MakeLongCaselessNeedle()
	caselessLitPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatLiteral, pcre.CompileConfig{
		Caseless: true,
	})
	if err != nil {
		b.Fatalf("Compile(caselessLitPat) failed: %v", err)
	}
	b.Run("CaselessLiteral", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(caselessSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := caselessLitPat.FindBytes(ctx, epol, caselessSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(CaselessLiteral) failed: ok=%v err=%v", ok, err)
			}
		}
	})
}

//gofresh:pure
func BenchmarkClassQuantifier(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	asciiSubj := benchcorpus.MakeClassSubject(32)
	utf8Subj := benchcorpus.MakeUTF8Subject()

	greedyPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatClassGreedy, pcre.CompileConfig{
		NoAutoPossess: true,
	})
	if err != nil {
		b.Fatalf("Compile(greedyPat) failed: %v", err)
	}
	lazyPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatClassLazy, pcre.CompileConfig{
		NoAutoPossess: true,
	})
	if err != nil {
		b.Fatalf("Compile(lazyPat) failed: %v", err)
	}
	possPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatClassPossess, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(possPat) failed: %v", err)
	}
	utf8ClassPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatUTF8Class, pcre.CompileConfig{
		UTF: true,
		UCP: true,
	})
	if err != nil {
		b.Fatalf("Compile(utf8ClassPat) failed: %v", err)
	}

	b.Run("ASCIIGreedy", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(asciiSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := greedyPat.FindBytes(ctx, epol, asciiSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(ASCIIGreedy) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("ASCIILazy", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(asciiSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := lazyPat.FindBytes(ctx, epol, asciiSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(ASCIILazy) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("ASCIIPossessified", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(asciiSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := possPat.FindBytes(ctx, epol, asciiSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(ASCIIPossessified) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("UTF8UCPClass", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(utf8Subj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := utf8ClassPat.FindBytes(ctx, epol, utf8Subj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(UTF8UCPClass) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	caselessClassSubj := benchcorpus.MakeCaselessClassSubject(32)
	caselessClassPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatClassCaseless, pcre.CompileConfig{
		Caseless: true,
	})
	if err != nil {
		b.Fatalf("Compile(caselessClassPat) failed: %v", err)
	}
	b.Run("CaselessClass", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(caselessClassSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := caselessClassPat.FindBytes(ctx, epol, caselessClassSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(CaselessClass) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	noMatchSubj := benchcorpus.MakeNoMatchSubject()
	noMatchPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatNoMatch, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(noMatchPat) failed: %v", err)
	}
	b.Run("NoMatchLong", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(noMatchSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := noMatchPat.FindBytes(ctx, epol, noMatchSubj, pcre.MatchConfig{})
			if err != nil || ok {
				b.Fatalf("FindBytes(NoMatchLong) failed: ok=%v err=%v", ok, err)
			}
		}
	})
}

//gofresh:pure
func BenchmarkMultiGroupCapture(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	logLine := benchcorpus.MakeLogLine()
	logPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatMultiCaptureNamed, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(logPat) failed: %v", err)
	}
	kvPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatKeyValNamed, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(kvPat) failed: %v", err)
	}

	b.Run("Matches", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			ok, err := logPat.MatchesBytes(ctx, epol, logLine, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("MatchesBytes failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("Find", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			m, ok, err := logPat.FindBytes(ctx, epol, logLine, pcre.MatchConfig{})
			if err != nil || !ok || m.GroupCount() != 8 {
				b.Fatalf("FindBytes failed: ok=%v groups=%d err=%v", ok, m.GroupCount(), err)
			}
		}
	})

	b.Run("FindAll", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			matches, err := kvPat.FindAllBytes(ctx, epol, logLine, -1, pcre.MatchConfig{})
			if err != nil || len(matches) != 5 {
				b.Fatalf("FindAllBytes failed: len=%d err=%v", len(matches), err)
			}
		}
	})

	b.Run("AllIterator", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			count := 0
			for _, err := range kvPat.AllBytes(ctx, epol, logLine, pcre.MatchConfig{}) {
				if err != nil {
					b.Fatalf("AllBytes failed: %v", err)
				}
				count++
			}
			if count != 5 {
				b.Fatalf("AllBytes count=%d, want 5", count)
			}
		}
	})

	longLogLines := benchcorpus.MakeLongLogLines()
	b.Run("FindAllLong", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(longLogLines)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			matches, err := kvPat.FindAllBytes(ctx, epol, longLogLines, -1, pcre.MatchConfig{})
			if err != nil || len(matches) != 80 {
				b.Fatalf("FindAllBytes(Long) failed: len=%d err=%v", len(matches), err)
			}
		}
	})
}

//gofresh:pure
func BenchmarkUTF8UCPScan(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	utf8Subj := benchcorpus.MakeUTF8Subject()
	ucpOpts := pcre.CompileConfig{UTF: true, UCP: true}

	propPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatUCPProps, ucpOpts)
	if err != nil {
		b.Fatalf("Compile(propPat) failed: %v", err)
	}
	graphPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatGrapheme, ucpOpts)
	if err != nil {
		b.Fatalf("Compile(graphPat) failed: %v", err)
	}
	srPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatScriptRun, ucpOpts)
	if err != nil {
		b.Fatalf("Compile(srPat) failed: %v", err)
	}

	b.Run("UCPPropertiesValidate", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(utf8Subj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := propPat.FindBytes(ctx, epol, utf8Subj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(UCPPropertiesValidate) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("GraphemeClusters", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(utf8Subj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := graphPat.FindBytes(ctx, epol, utf8Subj, pcre.MatchConfig{
				NoUTFCheck: true,
			})
			if err != nil || !ok {
				b.Fatalf("FindBytes(GraphemeClusters) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("ScriptRun", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(utf8Subj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := srPat.FindBytes(ctx, epol, utf8Subj, pcre.MatchConfig{
				NoUTFCheck: true,
			})
			if err != nil || !ok {
				b.Fatalf("FindBytes(ScriptRun) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("UCPPropertiesNoCheck", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(utf8Subj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := propPat.FindBytes(ctx, epol, utf8Subj, pcre.MatchConfig{
				NoUTFCheck: true,
			})
			if err != nil || !ok {
				b.Fatalf("FindBytes(UCPPropertiesNoCheck) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	utf8LateSubj := benchcorpus.MakeUTF8LateSubject()
	latePat, err := pcre.Compile(ctx, cpol, benchcorpus.PatUCPLate, ucpOpts)
	if err != nil {
		b.Fatalf("Compile(latePat) failed: %v", err)
	}
	b.Run("UCPPropertiesLateMatch", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(utf8LateSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := latePat.FindBytes(ctx, epol, utf8LateSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(UCPPropertiesLateMatch) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	cjkSubj := benchcorpus.MakeCJKAndEmojiSubject()
	cjkPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatCJKAndEmoji, ucpOpts)
	if err != nil {
		b.Fatalf("Compile(cjkPat) failed: %v", err)
	}
	b.Run("CJKAndEmojiValidate", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(cjkSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := cjkPat.FindBytes(ctx, epol, cjkSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(CJKAndEmojiValidate) failed: ok=%v err=%v", ok, err)
			}
		}
	})
	b.Run("CJKAndEmojiNoCheck", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(cjkSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := cjkPat.FindBytes(ctx, epol, cjkSubj, pcre.MatchConfig{NoUTFCheck: true})
			if err != nil || !ok {
				b.Fatalf("FindBytes(CJKAndEmojiNoCheck) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	utf8CaselessSubj := benchcorpus.MakeUTF8CaselessSubject()
	utf8CaselessPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatUTF8Caseless, pcre.CompileConfig{
		UTF:      true,
		UCP:      true,
		Caseless: true,
	})
	if err != nil {
		b.Fatalf("Compile(utf8CaselessPat) failed: %v", err)
	}
	b.Run("CaselessUTF8", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(utf8CaselessSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := utf8CaselessPat.FindBytes(ctx, epol, utf8CaselessSubj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(CaselessUTF8) failed: ok=%v err=%v", ok, err)
			}
		}
	})
}

//gofresh:pure
func BenchmarkPCRE2Constructs(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	subj := benchcorpus.MakeConstructSubject()

	laPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatLookaroundAtom, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(laPat) failed: %v", err)
	}
	brPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatBackrefCond, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(brPat) failed: %v", err)
	}
	subPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatSubroutineIPv4, pcre.CompileConfig{
		Extended: true,
	})
	if err != nil {
		b.Fatalf("Compile(subPat) failed: %v", err)
	}

	b.Run("LookaroundAndAtomic", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(subj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := laPat.FindBytes(ctx, epol, subj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(LookaroundAndAtomic) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("BackrefAndConditional", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(subj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := brPat.FindBytes(ctx, epol, subj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(BackrefAndConditional) failed: ok=%v err=%v", ok, err)
			}
		}
	})

	b.Run("SubroutineIPv4", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(subj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := subPat.FindBytes(ctx, epol, subj, pcre.MatchConfig{})
			if err != nil || !ok {
				b.Fatalf("FindBytes(SubroutineIPv4) failed: ok=%v err=%v", ok, err)
			}
		}
	})
}

//gofresh:pure
func BenchmarkDFA(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	longSubj := benchcorpus.MakeLongNeedle()
	chunk1 := []byte(benchcorpus.DFAPartialChunk1)
	chunk2 := []byte(benchcorpus.DFAPartialChunk2)

	dfaPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatDFA, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(dfaPat) failed: %v", err)
	}
	partPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatDFAPartial, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(partPat) failed: %v", err)
	}
	ws := pcre.NewDFAWorkspace(256)

	b.Run("DFAMatch", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(longSubj)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res, ok, err := dfaPat.DFAMatchBytes(ctx, epol, longSubj, pcre.DFAMatchConfig{
				Workspace: ws,
			})
			if err != nil || !ok || res.Count() == 0 {
				b.Fatalf("DFAMatchBytes failed: ok=%v count=%d err=%v", ok, res.Count(), err)
			}
		}
	})

	b.Run("DFAPartialAndRestart", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(chunk1) + len(chunk2)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p1, err := partPat.DFAPartialMatchBytes(ctx, epol, chunk1, pcre.DFAPartialMatchConfig{
				Mode:      pcre.PartialSoft,
				Workspace: ws,
			})
			if err != nil || p1.Outcome() != pcre.PartialOutcomePartial {
				b.Fatalf("DFAPartialMatchBytes failed: outcome=%v err=%v", p1.Outcome(), err)
			}
			r2, ok, err := partPat.DFAMatchBytes(ctx, epol, chunk2, pcre.DFAMatchConfig{
				Restart:   true,
				Workspace: ws,
			})
			if err != nil || !ok || r2.Count() == 0 {
				b.Fatalf("DFAMatchBytes(Restart) failed: ok=%v count=%d err=%v", ok, r2.Count(), err)
			}
		}
	})
}

//gofresh:pure
func BenchmarkSubstituteSplit(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()
	finitePol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](64 << 10),
	})
	if err != nil {
		b.Fatalf("NewExecPolicy(finitePol) failed: %v", err)
	}

	logLine := benchcorpus.MakeLogLine()
	logLineStr := string(logLine)
	subPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatSubstituteNamed, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("Compile(subPat) failed: %v", err)
	}
	utfSubPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatSubstituteUTFName, pcre.CompileConfig{
		UTF: true,
	})
	if err != nil {
		b.Fatalf("Compile(utfSubPat) failed: %v", err)
	}
	firstMatch, ok, err := subPat.Find(ctx, epol, logLineStr, pcre.MatchConfig{})
	if err != nil || !ok {
		b.Fatalf("Find(firstMatch) failed: ok=%v err=%v", ok, err)
	}
	litRepl := []byte(benchcorpus.ReplLiteral)
	extRepl := []byte(benchcorpus.ReplExtended)
	expandTpl := strings.Repeat("${k}:${v};", 8)

	b.Run("SubstituteLiteralGlobal", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out, count, err := subPat.SubstituteBytes(ctx, epol, logLine, litRepl, pcre.SubstituteConfig{
				Global:  true,
				Literal: true,
			})
			if err != nil || count != 3 || len(out) == 0 {
				b.Fatalf("SubstituteBytes(LiteralGlobal) failed: count=%d err=%v", count, err)
			}
		}
	})

	b.Run("SubstituteExtendedGlobal", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out, count, err := subPat.SubstituteBytes(ctx, epol, logLine, extRepl, pcre.SubstituteConfig{
				Global:   true,
				Extended: true,
			})
			if err != nil || count != 3 || len(out) == 0 {
				b.Fatalf("SubstituteBytes(ExtendedGlobal) failed: count=%d err=%v", count, err)
			}
		}
	})

	b.Run("SubstituteFuncGlobal", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out, count, err := subPat.SubstituteFuncBytes(ctx, epol, logLine, pcre.SubstituteFuncConfig{
				Global: true,
			}, func(m pcre.Match) ([]byte, error) {
				v, _ := m.GroupBytes(logLine, 2)
				return v, nil
			})
			if err != nil || count != 3 || len(out) == 0 {
				b.Fatalf("SubstituteFuncBytes failed: count=%d err=%v", count, err)
			}
		}
	})

	b.Run("SubstituteStringFuncFinite", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLineStr)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out, count, err := subPat.SubstituteFunc(ctx, finitePol, logLineStr, pcre.SubstituteFuncConfig{
				Global: true,
			}, func(m pcre.Match) (string, error) {
				v, _ := m.GroupString(logLineStr, 2)
				return v, nil
			})
			if err != nil || count != 3 || len(out) == 0 {
				b.Fatalf("SubstituteFunc(Finite) failed: count=%d err=%v", count, err)
			}
		}
	})

	b.Run("SubstituteUTFNamedGlobal", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLineStr)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out, count, err := utfSubPat.Substitute(ctx, epol, logLineStr, benchcorpus.ReplUTFNamed, pcre.SubstituteConfig{
				Global:   true,
				Extended: true,
			})
			if err != nil || count != 3 || len(out) == 0 {
				b.Fatalf("Substitute(UTFNamedGlobal) failed: count=%d err=%v", count, err)
			}
		}
	})

	b.Run("ExpandFinite", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(expandTpl)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out, err := subPat.Expand(ctx, finitePol, logLineStr, firstMatch, expandTpl, pcre.ExpandConfig{
				Extended: true,
			})
			if err != nil || len(out) != 72 {
				b.Fatalf("Expand(Finite) failed: len=%d err=%v", len(out), err)
			}
		}
	})

	b.Run("Split", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			parts, err := subPat.SplitBytes(ctx, epol, logLine, -1, pcre.MatchConfig{})
			if err != nil || len(parts) != 4 {
				b.Fatalf("SplitBytes failed: len=%d err=%v", len(parts), err)
			}
		}
	})
}

func benchColumnarMatcherMatches(b *testing.B, ctx context.Context, m *pcre.Matcher, rows [][]byte, totalBytes int64, wantHits int) {
	if _, err := m.MatchesBytes(ctx, rows[0]); err != nil {
		b.Fatalf("warm-up Matcher.MatchesBytes failed: %v", err)
	}
	b.ReportAllocs()
	b.SetBytes(totalBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := 0
		for _, row := range rows {
			ok, err := m.MatchesBytes(ctx, row)
			if err != nil {
				b.Fatalf("Matcher.MatchesBytes failed: %v", err)
			}
			if ok {
				got++
			}
		}
		if got != wantHits {
			b.Fatalf("Matcher.MatchesBytes hits = %d, want %d", got, wantHits)
		}
	}
}

func benchColumnarPerCallMatches(b *testing.B, ctx context.Context, epol pcre.ExecPolicy, pat *pcre.Pattern, rows [][]byte, totalBytes int64, wantHits int) {
	cfg := pcre.MatchConfig{NoUTFCheck: true}
	b.ReportAllocs()
	b.SetBytes(totalBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := 0
		for _, row := range rows {
			ok, err := pat.MatchesBytes(ctx, epol, row, cfg)
			if err != nil {
				b.Fatalf("Pattern.MatchesBytes failed: %v", err)
			}
			if ok {
				got++
			}
		}
		if got != wantHits {
			b.Fatalf("Pattern.MatchesBytes hits = %d, want %d", got, wantHits)
		}
	}
}

func benchColumnarMatcherFind(b *testing.B, ctx context.Context, m *pcre.Matcher, rows [][]byte, totalBytes int64, wantHits int) {
	if _, _, err := m.FindBytes(ctx, rows[0]); err != nil {
		b.Fatalf("warm-up Matcher.FindBytes failed: %v", err)
	}
	b.ReportAllocs()
	b.SetBytes(totalBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := 0
		for _, row := range rows {
			res, ok, err := m.FindBytes(ctx, row)
			if err != nil {
				b.Fatalf("Matcher.FindBytes failed: %v", err)
			}
			if ok && res.GroupCount() == 4 {
				got++
			}
		}
		if got != wantHits {
			b.Fatalf("Matcher.FindBytes hits = %d, want %d", got, wantHits)
		}
	}
}

func benchColumnarPerCallFind(b *testing.B, ctx context.Context, epol pcre.ExecPolicy, pat *pcre.Pattern, rows [][]byte, totalBytes int64, wantHits int) {
	cfg := pcre.MatchConfig{NoUTFCheck: true}
	b.ReportAllocs()
	b.SetBytes(totalBytes)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		got := 0
		for _, row := range rows {
			res, ok, err := pat.FindBytes(ctx, epol, row, cfg)
			if err != nil {
				b.Fatalf("Pattern.FindBytes failed: %v", err)
			}
			if ok && res.GroupCount() == 4 {
				got++
			}
		}
		if got != wantHits {
			b.Fatalf("Pattern.FindBytes hits = %d, want %d", got, wantHits)
		}
	}
}

//gofresh:pure
func BenchmarkColumnarBatch2048(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()
	utfCfg := pcre.CompileConfig{UTF: true}
	mCfg := pcre.MatchConfig{NoUTFCheck: true}

	rows10, bytes10, hits10 := benchcorpus.MakeColumnarBatch2048(10, false)
	rows100, bytes100, hits100 := benchcorpus.MakeColumnarBatch2048(1, false)
	rowsCase10, bytesCase10, hitsCase10 := benchcorpus.MakeColumnarBatch2048(10, true)
	rowsCase100, bytesCase100, hitsCase100 := benchcorpus.MakeColumnarBatch2048(1, true)

	litPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatBatchLiteral, utfCfg)
	if err != nil {
		b.Fatalf("Compile(litPat): %v", err)
	}
	litMatcher, err := litPat.NewMatcher(epol, mCfg)
	if err != nil {
		b.Fatalf("NewMatcher(litPat): %v", err)
	}

	casePat, err := pcre.Compile(ctx, cpol, benchcorpus.PatBatchCaseless, utfCfg)
	if err != nil {
		b.Fatalf("Compile(casePat): %v", err)
	}
	caseMatcher, err := casePat.NewMatcher(epol, mCfg)
	if err != nil {
		b.Fatalf("NewMatcher(casePat): %v", err)
	}

	altPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatBatchAlt5, utfCfg)
	if err != nil {
		b.Fatalf("Compile(altPat): %v", err)
	}
	altMatcher, err := altPat.NewMatcher(epol, mCfg)
	if err != nil {
		b.Fatalf("NewMatcher(altPat): %v", err)
	}

	capPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatBatchCapture3, utfCfg)
	if err != nil {
		b.Fatalf("Compile(capPat): %v", err)
	}
	capMatcher, err := capPat.NewMatcher(epol, mCfg)
	if err != nil {
		b.Fatalf("NewMatcher(capPat): %v", err)
	}

	b.Run("Literal10Pct/Matcher", func(b *testing.B) {
		benchColumnarMatcherMatches(b, ctx, litMatcher, rows10, bytes10, hits10)
	})
	b.Run("Literal10Pct/PerCall", func(b *testing.B) {
		benchColumnarPerCallMatches(b, ctx, epol, litPat, rows10, bytes10, hits10)
	})
	b.Run("Literal100Pct/Matcher", func(b *testing.B) {
		benchColumnarMatcherMatches(b, ctx, litMatcher, rows100, bytes100, hits100)
	})
	b.Run("Literal100Pct/PerCall", func(b *testing.B) {
		benchColumnarPerCallMatches(b, ctx, epol, litPat, rows100, bytes100, hits100)
	})

	b.Run("Caseless10Pct/Matcher", func(b *testing.B) {
		benchColumnarMatcherMatches(b, ctx, caseMatcher, rowsCase10, bytesCase10, hitsCase10)
	})
	b.Run("Caseless10Pct/PerCall", func(b *testing.B) {
		benchColumnarPerCallMatches(b, ctx, epol, casePat, rowsCase10, bytesCase10, hitsCase10)
	})
	b.Run("Caseless100Pct/Matcher", func(b *testing.B) {
		benchColumnarMatcherMatches(b, ctx, caseMatcher, rowsCase100, bytesCase100, hitsCase100)
	})
	b.Run("Caseless100Pct/PerCall", func(b *testing.B) {
		benchColumnarPerCallMatches(b, ctx, epol, casePat, rowsCase100, bytesCase100, hitsCase100)
	})

	b.Run("Alt5Way10Pct/Matcher", func(b *testing.B) {
		benchColumnarMatcherMatches(b, ctx, altMatcher, rows10, bytes10, hits10)
	})
	b.Run("Alt5Way10Pct/PerCall", func(b *testing.B) {
		benchColumnarPerCallMatches(b, ctx, epol, altPat, rows10, bytes10, hits10)
	})
	b.Run("Alt5Way100Pct/Matcher", func(b *testing.B) {
		benchColumnarMatcherMatches(b, ctx, altMatcher, rows100, bytes100, hits100)
	})
	b.Run("Alt5Way100Pct/PerCall", func(b *testing.B) {
		benchColumnarPerCallMatches(b, ctx, epol, altPat, rows100, bytes100, hits100)
	})

	b.Run("Capture3Log10Pct/Matcher", func(b *testing.B) {
		benchColumnarMatcherFind(b, ctx, capMatcher, rows10, bytes10, hits10)
	})
	b.Run("Capture3Log10Pct/PerCall", func(b *testing.B) {
		benchColumnarPerCallFind(b, ctx, epol, capPat, rows10, bytes10, hits10)
	})
	b.Run("Capture3Log100Pct/Matcher", func(b *testing.B) {
		benchColumnarMatcherFind(b, ctx, capMatcher, rows100, bytes100, hits100)
	})
	b.Run("Capture3Log100Pct/PerCall", func(b *testing.B) {
		benchColumnarPerCallFind(b, ctx, epol, capPat, rows100, bytes100, hits100)
	})
}

func benchLinearFallbackCase(b *testing.B, ctx context.Context, m *pcre.Matcher, subj []byte) {
	if ok, err := m.MatchesBytes(ctx, subj); err != nil || ok {
		b.Fatalf("warm-up LinearFallback MatchesBytes = (%v, %v), want (false, nil)", ok, err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(subj)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ok, err := m.MatchesBytes(ctx, subj)
		if err != nil || ok {
			b.Fatalf("LinearFallback MatchesBytes = (%v, %v), want (false, nil)", ok, err)
		}
	}
}

//gofresh:pure
func BenchmarkLinearFallbackReDoS(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()
	utfCfg := pcre.CompileConfig{UTF: true}
	fbCfg := pcre.MatchConfig{NoUTFCheck: true, LinearFallback: true}

	patNestedPlus, err := pcre.Compile(ctx, cpol, benchcorpus.PatReDoSNestedPlus, utfCfg)
	if err != nil {
		b.Fatalf("Compile(NestedPlus): %v", err)
	}
	mNestedPlus, err := patNestedPlus.NewMatcher(epol, fbCfg)
	if err != nil {
		b.Fatalf("NewMatcher(NestedPlus): %v", err)
	}

	patClassStar, err := pcre.Compile(ctx, cpol, benchcorpus.PatReDoSClassStar, pcre.CompileConfig{
		UTF:             true,
		NoStartOptimize: true,
	})
	if err != nil {
		b.Fatalf("Compile(ClassStar): %v", err)
	}
	mClassStar, err := patClassStar.NewMatcher(epol, fbCfg)
	if err != nil {
		b.Fatalf("NewMatcher(ClassStar): %v", err)
	}

	patAltPlus, err := pcre.Compile(ctx, cpol, benchcorpus.PatReDoSAltPlus, utfCfg)
	if err != nil {
		b.Fatalf("Compile(AltPlus): %v", err)
	}
	mAltPlus, err := patAltPlus.NewMatcher(epol, fbCfg)
	if err != nil {
		b.Fatalf("NewMatcher(AltPlus): %v", err)
	}

	patDotStar24Z, err := pcre.Compile(ctx, cpol, benchcorpus.PatReDoSDotStar24Z, utfCfg)
	if err != nil {
		b.Fatalf("Compile(DotStar24Z): %v", err)
	}
	mDotStar24Z, err := patDotStar24Z.NewMatcher(epol, fbCfg)
	if err != nil {
		b.Fatalf("NewMatcher(DotStar24Z): %v", err)
	}

	subj64B := benchcorpus.MakeReDoSSubject(64, 'b')
	subj512B := benchcorpus.MakeReDoSSubject(512, 'b')
	subj4096B := benchcorpus.MakeReDoSSubject(4096, 'b')
	subj64PureA := benchcorpus.MakeReDoSSubject(64, 0)
	subj512PureA := benchcorpus.MakeReDoSSubject(512, 0)
	subj4096PureA := benchcorpus.MakeReDoSSubject(4096, 0)
	subj64Z := benchcorpus.MakeReDoSSubject(64, 'z')
	subj512Z := benchcorpus.MakeReDoSSubject(512, 'z')
	subj4096Z := benchcorpus.MakeReDoSSubject(4096, 'z')

	b.Run("NestedPlus/64B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mNestedPlus, subj64B)
	})
	b.Run("NestedPlus/512B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mNestedPlus, subj512B)
	})
	b.Run("NestedPlus/4096B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mNestedPlus, subj4096B)
	})

	b.Run("NestedClassStar/64B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mClassStar, subj64PureA)
	})
	b.Run("NestedClassStar/512B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mClassStar, subj512PureA)
	})
	b.Run("NestedClassStar/4096B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mClassStar, subj4096PureA)
	})

	b.Run("OverlappingAltPlus/64B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mAltPlus, subj64B)
	})
	b.Run("OverlappingAltPlus/512B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mAltPlus, subj512B)
	})
	b.Run("OverlappingAltPlus/4096B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mAltPlus, subj4096B)
	})

	b.Run("DotStar24Z/64B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mDotStar24Z, subj64Z)
	})
	b.Run("DotStar24Z/512B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mDotStar24Z, subj512Z)
	})
	b.Run("DotStar24Z/4096B", func(b *testing.B) {
		benchLinearFallbackCase(b, ctx, mDotStar24Z, subj4096Z)
	})
}

func benchAnchoredSeekGECase(b *testing.B, dfa *pcre.AnchoredByteDFA, dict [][]byte, totalBytes int64, wantMatches int) {
	b.ReportAllocs()
	b.SetBytes(totalBytes)
	b.ResetTimer()
	var lastStepped int
	for i := 0; i < b.N; i++ {
		gotMatches, stepped := benchcorpus.StepAnchoredByteDFASeekGE(dfa, dict)
		if gotMatches != wantMatches {
			b.Fatalf("SeekGE matches = %d, want %d", gotMatches, wantMatches)
		}
		lastStepped = stepped
	}
	skippedPct := float64(len(dict)-lastStepped) * 100.0 / float64(len(dict))
	b.ReportMetric(skippedPct, "skipped_%")
}

//gofresh:pure
func BenchmarkAnchoredByteDFASeekGE(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	utfCfg := pcre.CompileConfig{UTF: true}
	dict, totalBytes := benchcorpus.MakeSortedUTF8Dict32K()

	compileDFA := func(patSrc string) *pcre.AnchoredByteDFA {
		pat, err := pcre.Compile(ctx, cpol, patSrc, utfCfg)
		if err != nil {
			b.Fatalf("Compile(%q): %v", patSrc, err)
		}
		dfa, ok := pat.CompileAnchoredByteDFA(4096)
		if !ok {
			b.Fatalf("CompileAnchoredByteDFA(%q) returned false", patSrc)
		}
		return dfa
	}

	dfaPrefix := compileDFA(benchcorpus.PatSeekPrefix)
	dfaSubstr := compileDFA(benchcorpus.PatSeekSubstr)
	dfaClassDig := compileDFA(benchcorpus.PatSeekClassDig)
	dfaCaseless := compileDFA(benchcorpus.PatSeekCaseless)

	b.Run("PrefixCompac", func(b *testing.B) {
		benchAnchoredSeekGECase(b, dfaPrefix, dict, totalBytes, benchcorpus.SeekPrefixHits)
	})
	b.Run("SubstrNeedle", func(b *testing.B) {
		benchAnchoredSeekGECase(b, dfaSubstr, dict, totalBytes, benchcorpus.SeekSubstrHits)
	})
	b.Run("Class3Digits2To4", func(b *testing.B) {
		benchAnchoredSeekGECase(b, dfaClassDig, dict, totalBytes, benchcorpus.SeekClassDigHits)
	})
	b.Run("CaselessErrDigits", func(b *testing.B) {
		benchAnchoredSeekGECase(b, dfaCaseless, dict, totalBytes, benchcorpus.SeekCaselessHits)
	})
}

func TestRootBenchmarkSuite(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	shortSubj := benchcorpus.MakeShortNeedle()
	longSubj := benchcorpus.MakeLongNeedle()
	classSubj := benchcorpus.MakeClassSubject(32)
	logLine := benchcorpus.MakeLogLine()
	utf8Subj := benchcorpus.MakeUTF8Subject()
	constructSubj := benchcorpus.MakeConstructSubject()

	// 1. Literal & prefilter strategies.
	litPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatLiteral, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(litPat) failed: %v", err)
	}
	prefPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatPrefilter, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(prefPat) failed: %v", err)
	}
	if m, ok, err := litPat.FindBytes(strategy.WithForced(ctx, strategy.Literal), epol, shortSubj, pcre.MatchConfig{}); err != nil || !ok || m.Span() != pcre.NewSpan(23, 38) {
		t.Fatalf("PureLiteralShort = (%+v, %v, %v), want [23,38)", m.Span(), ok, err)
	}
	wantLongSpan := pcre.NewSpan(len(longSubj)-len("NEEDLE_TOKEN_42 trailing text"), len(longSubj)-len(" trailing text"))
	if m, ok, err := litPat.FindBytes(strategy.WithForced(ctx, strategy.Literal), epol, longSubj, pcre.MatchConfig{}); err != nil || !ok || m.Span() != wantLongSpan {
		t.Fatalf("PureLiteralLong = (%+v, %v, %v), want %+v", m.Span(), ok, err, wantLongSpan)
	}
	for _, mode := range []strategy.Mode{strategy.PrefilterVM, strategy.VM} {
		if m, ok, err := prefPat.FindBytes(strategy.WithForced(ctx, mode), epol, longSubj, pcre.MatchConfig{}); err != nil || !ok || m.Span() != wantLongSpan {
			t.Fatalf("prefPat(%v) = (%+v, %v, %v), want %+v", mode, m.Span(), ok, err, wantLongSpan)
		}
	}
	altSubj := benchcorpus.MakeMultiLiteralAltSubject()
	altPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatMultiLiteralAlt, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(altPat) failed: %v", err)
	}
	wantAltSpan := pcre.NewSpan(len(altSubj)-len("CRITICAL disk full"), len(altSubj)-len(" disk full"))
	if m, ok, err := altPat.FindBytes(ctx, epol, altSubj, pcre.MatchConfig{}); err != nil || !ok || m.Span() != wantAltSpan {
		t.Fatalf("altPat.FindBytes = (%+v, %v, %v), want %+v", m.Span(), ok, err, wantAltSpan)
	} else if got, _ := m.GroupBytes(altSubj, 0); string(got) != "CRITICAL" {
		t.Fatalf("altPat match = %q, want \"CRITICAL\"", got)
	}
	caselessSubj := benchcorpus.MakeLongCaselessNeedle()
	caselessLitPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatLiteral, pcre.CompileConfig{Caseless: true})
	if err != nil {
		t.Fatalf("Compile(caselessLitPat) failed: %v", err)
	}
	wantCaselessSpan := pcre.NewSpan(len(caselessSubj)-len("needle_token_42 trailing text"), len(caselessSubj)-len(" trailing text"))
	if m, ok, err := caselessLitPat.FindBytes(ctx, epol, caselessSubj, pcre.MatchConfig{}); err != nil || !ok || m.Span() != wantCaselessSpan {
		t.Fatalf("caselessLitPat.FindBytes = (%+v, %v, %v), want %+v", m.Span(), ok, err, wantCaselessSpan)
	} else if got, _ := m.GroupBytes(caselessSubj, 0); string(got) != "needle_token_42" {
		t.Fatalf("caselessLitPat match = %q, want \"needle_token_42\"", got)
	}

	// 2. Character-class quantifiers (including NoAutoPossess on greedy/lazy, caseless, and full-scan miss).
	caselessClassSubj := benchcorpus.MakeCaselessClassSubject(32)
	wantClassSpan := pcre.NewSpan(len(classSubj)-len("alpha beta gamma NEEDLE"), len(classSubj))
	wantCaselessClassSpan := pcre.NewSpan(len(caselessClassSubj)-len("Alpha BETA needle"), len(caselessClassSubj))
	for _, tc := range []struct {
		pat      string
		cfg      pcre.CompileConfig
		subj     []byte
		wantSpan pcre.Span
		wantText string
	}{
		{benchcorpus.PatClassGreedy, pcre.CompileConfig{NoAutoPossess: true}, classSubj, wantClassSpan, "alpha beta gamma NEEDLE"},
		{benchcorpus.PatClassLazy, pcre.CompileConfig{NoAutoPossess: true}, classSubj, wantClassSpan, "alpha beta gamma NEEDLE"},
		{benchcorpus.PatClassPossess, pcre.CompileConfig{}, classSubj, wantClassSpan, "alpha beta gamma NEEDLE"},
		{benchcorpus.PatClassCaseless, pcre.CompileConfig{Caseless: true}, caselessClassSubj, wantCaselessClassSpan, "Alpha BETA needle"},
	} {
		p, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		m, ok, err := p.FindBytes(ctx, epol, tc.subj, pcre.MatchConfig{})
		if err != nil || !ok || m.Span() != tc.wantSpan {
			t.Fatalf("FindBytes(%q) = (%+v, %v, %v), want %+v", tc.pat, m.Span(), ok, err, tc.wantSpan)
		}
		if got, _ := m.GroupBytes(tc.subj, 0); string(got) != tc.wantText {
			t.Fatalf("FindBytes(%q) text = %q, want %q", tc.pat, got, tc.wantText)
		}
	}
	noMatchSubj := benchcorpus.MakeNoMatchSubject()
	noMatchPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatNoMatch, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(noMatchPat) failed: %v", err)
	}
	if _, ok, err := noMatchPat.FindBytes(ctx, epol, noMatchSubj, pcre.MatchConfig{}); err != nil || ok {
		t.Fatalf("noMatchPat.FindBytes = (ok=%v, err=%v), want (false, nil)", ok, err)
	}

	// 3. Multi-group capture & iteration (MatchesBytes, FindBytes, FindAllBytes, AllBytes).
	logPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatMultiCaptureNamed, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(logPat) failed: %v", err)
	}
	if ok, err := logPat.MatchesBytes(ctx, epol, logLine, pcre.MatchConfig{}); err != nil || !ok {
		t.Fatalf("logPat.MatchesBytes = (ok=%v, err=%v), want true", ok, err)
	}
	if m, ok, err := logPat.FindBytes(ctx, epol, logLine, pcre.MatchConfig{}); err != nil || !ok || m.GroupCount() != 8 {
		t.Fatalf("logPat.FindBytes = (groups=%d, ok=%v, err=%v), want 8 groups", m.GroupCount(), ok, err)
	}
	kvPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatKeyValNamed, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(kvPat) failed: %v", err)
	}
	if all, err := kvPat.FindAllBytes(ctx, epol, logLine, -1, pcre.MatchConfig{}); err != nil || len(all) != 5 {
		t.Fatalf("kvPat.FindAllBytes = (len=%d, err=%v), want 5", len(all), err)
	}
	longLogLines := benchcorpus.MakeLongLogLines()
	allLong, err := kvPat.FindAllBytes(ctx, epol, longLogLines, -1, pcre.MatchConfig{})
	if err != nil || len(allLong) != 80 {
		t.Fatalf("kvPat.FindAllBytes(long) = (len=%d, err=%v), want 80", len(allLong), err)
	}
	if got, _ := allLong[0].GroupBytes(longLogLines, 0); string(got) != "service=auth-gateway" {
		t.Fatalf("FindAllBytes(long)[0] = %q, want \"service=auth-gateway\"", got)
	}
	wantLastKV := pcre.NewSpan(len(longLogLines)-len("status=200 "), len(longLogLines)-1)
	if allLong[79].Span() != wantLastKV {
		t.Fatalf("FindAllBytes(long)[79] span = %+v, want %+v", allLong[79].Span(), wantLastKV)
	}
	iterCount := 0
	for _, err := range kvPat.AllBytes(ctx, epol, logLine, pcre.MatchConfig{}) {
		if err != nil {
			t.Fatalf("kvPat.AllBytes failed: %v", err)
		}
		iterCount++
	}
	if iterCount != 5 {
		t.Fatalf("kvPat.AllBytes count = %d, want 5", iterCount)
	}

	// 4. UTF-8 & UCP scanning (validated, NoUTFCheck, late match, CJK/emoji, caseless).
	utf8LateSubj := benchcorpus.MakeUTF8LateSubject()
	cjkSubj := benchcorpus.MakeCJKAndEmojiSubject()
	utf8CaselessSubj := benchcorpus.MakeUTF8CaselessSubject()
	for _, tc := range []struct {
		pat      string
		cCfg     pcre.CompileConfig
		mCfg     pcre.MatchConfig
		subj     []byte
		wantSpan pcre.Span
		wantText string
	}{
		{benchcorpus.PatUTF8Class, pcre.CompileConfig{UTF: true, UCP: true}, pcre.MatchConfig{}, utf8Subj, pcre.NewSpan(0, len("Привет мир")), "Привет мир"},
		{benchcorpus.PatUCPProps, pcre.CompileConfig{UTF: true, UCP: true}, pcre.MatchConfig{}, utf8Subj, pcre.NewSpan(0, len("Привет мир Αθήνα")), "Привет мир Αθήνα"},
		{benchcorpus.PatUCPProps, pcre.CompileConfig{UTF: true, UCP: true}, pcre.MatchConfig{NoUTFCheck: true}, utf8Subj, pcre.NewSpan(0, len("Привет мир Αθήνα")), "Привет мир Αθήνα"},
		{benchcorpus.PatUCPLate, pcre.CompileConfig{UTF: true, UCP: true}, pcre.MatchConfig{}, utf8LateSubj, pcre.NewSpan(len(utf8Subj), len(utf8LateSubj)), "Αθήνα 2026 Πειραιάς"},
		{benchcorpus.PatCJKAndEmoji, pcre.CompileConfig{UTF: true, UCP: true}, pcre.MatchConfig{}, cjkSubj, pcre.NewSpan(len(cjkSubj)-len("漢字 🌟🎉"), len(cjkSubj)), "漢字 🌟🎉"},
		{benchcorpus.PatCJKAndEmoji, pcre.CompileConfig{UTF: true, UCP: true}, pcre.MatchConfig{NoUTFCheck: true}, cjkSubj, pcre.NewSpan(len(cjkSubj)-len("漢字 🌟🎉"), len(cjkSubj)), "漢字 🌟🎉"},
		{benchcorpus.PatUTF8Caseless, pcre.CompileConfig{UTF: true, UCP: true, Caseless: true}, pcre.MatchConfig{}, utf8CaselessSubj, pcre.NewSpan(len(utf8CaselessSubj)-len("ΑΘΉΝΑ"), len(utf8CaselessSubj)), "ΑΘΉΝΑ"},
		{benchcorpus.PatGrapheme, pcre.CompileConfig{UTF: true, UCP: true}, pcre.MatchConfig{NoUTFCheck: true}, utf8Subj, pcre.NewSpan(0, len(utf8Subj)), string(utf8Subj)},
		{benchcorpus.PatScriptRun, pcre.CompileConfig{UTF: true, UCP: true}, pcre.MatchConfig{NoUTFCheck: true}, utf8Subj, pcre.NewSpan(0, len("Привет мир")), "Привет мир"},
	} {
		p, err := pcre.Compile(ctx, cpol, tc.pat, tc.cCfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		m, ok, err := p.FindBytes(ctx, epol, tc.subj, tc.mCfg)
		if err != nil || !ok || m.Span() != tc.wantSpan {
			t.Fatalf("FindBytes(%q) = (%+v, %v, %v), want %+v", tc.pat, m.Span(), ok, err, tc.wantSpan)
		}
		if got, _ := m.GroupBytes(tc.subj, 0); string(got) != tc.wantText {
			t.Fatalf("FindBytes(%q) text = %q, want %q", tc.pat, got, tc.wantText)
		}
	}

	// 5. PCRE2 constructs.
	for _, tc := range []struct {
		pat  string
		cfg  pcre.CompileConfig
		want string
	}{
		{benchcorpus.PatLookaroundAtom, pcre.CompileConfig{}, "auth-gateway"},
		{benchcorpus.PatBackrefCond, pcre.CompileConfig{}, `"alpha-01"`},
		{benchcorpus.PatSubroutineIPv4, pcre.CompileConfig{Extended: true}, "192.168.10.42"},
	} {
		p, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		m, ok, err := p.FindBytes(ctx, epol, constructSubj, pcre.MatchConfig{})
		if err != nil || !ok {
			t.Fatalf("FindBytes(%q) failed: ok=%v err=%v", tc.pat, ok, err)
		}
		got, _ := m.GroupBytes(constructSubj, 0)
		if string(got) != tc.want {
			t.Fatalf("FindBytes(%q) = %q, want %q", tc.pat, got, tc.want)
		}
	}

	// 6. Alternative DFA matching & partial restart.
	dfaPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatDFA, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(dfaPat) failed: %v", err)
	}
	ws := pcre.NewDFAWorkspace(256)
	if res, ok, err := dfaPat.DFAMatchBytes(ctx, epol, longSubj, pcre.DFAMatchConfig{Workspace: ws}); err != nil || !ok || res.Count() == 0 {
		t.Fatalf("DFAMatchBytes = (count=%d, ok=%v, err=%v)", res.Count(), ok, err)
	}
	partPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatDFAPartial, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(partPat) failed: %v", err)
	}
	p1, err := partPat.DFAPartialMatchBytes(ctx, epol, []byte(benchcorpus.DFAPartialChunk1), pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: ws,
	})
	if err != nil || p1.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("DFAPartialMatchBytes = (%v, %v), want PartialOutcomePartial", p1.Outcome(), err)
	}
	r2, ok, err := partPat.DFAMatchBytes(ctx, epol, []byte(benchcorpus.DFAPartialChunk2), pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	})
	if err != nil || !ok || r2.Count() == 0 {
		t.Fatalf("DFAMatchBytes(Restart) = (count=%d, ok=%v, err=%v)", r2.Count(), ok, err)
	}

	// 7. Substitute, Expand & Split (including finite-budget, string, and UTF named-group workloads)
	// plus lookbehind/callable compile benchmark workloads.
	for _, pat := range []string{benchcorpus.PatLookbehindNested, benchcorpus.PatLookbehindDefine} {
		lbPat, err := pcre.Compile(ctx, cpol, pat, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", pat, err)
		}
		if m, ok, err := lbPat.Find(ctx, epol, "ab", pcre.MatchConfig{}); err != nil || !ok || m.Span() != pcre.NewSpan(1, 2) {
			t.Fatalf("Find(%q, \"ab\") = (%v, %v, %v), want [1,2)", pat, m.Span(), ok, err)
		}
		if _, ok, err := lbPat.Find(ctx, epol, "cb", pcre.MatchConfig{}); err != nil || ok {
			t.Fatalf("Find(%q, \"cb\") = (%v, %v), want false", pat, ok, err)
		}
	}
	finitePol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxDepth:       pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](64 << 10),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(finitePol) failed: %v", err)
	}
	logLineStr := string(logLine)
	subPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatSubstituteNamed, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(subPat) failed: %v", err)
	}
	if out, count, err := subPat.SubstituteBytes(ctx, epol, logLine, []byte(benchcorpus.ReplLiteral), pcre.SubstituteConfig{
		Global:  true,
		Literal: true,
	}); err != nil || count != 3 || string(out) != "2026-10-28T14:22:09.123Z [INFO] service=auth-gateway [REDACTED]f8e7d6c-5b4a-3210 user=nikolas [REDACTED] [REDACTED]" {
		t.Fatalf("SubstituteBytes(Literal) = (count=%d, output=%q, err=%v)", count, out, err)
	}
	if out, count, err := subPat.SubstituteBytes(ctx, epol, logLine, []byte(benchcorpus.ReplExtended), pcre.SubstituteConfig{
		Global:   true,
		Extended: true,
	}); err != nil || count != 3 || !bytes.Equal(out, logLine) {
		t.Fatalf("SubstituteBytes(Extended) = (count=%d, output=%q, err=%v)", count, out, err)
	}
	if out, count, err := subPat.SubstituteFuncBytes(ctx, epol, logLine, pcre.SubstituteFuncConfig{
		Global: true,
	}, func(m pcre.Match) ([]byte, error) {
		v, _ := m.GroupBytes(logLine, 2)
		return v, nil
	}); err != nil || count != 3 || string(out) != "2026-10-28T14:22:09.123Z [INFO] service=auth-gateway 9f8e7d6c-5b4a-3210 user=nikolas 18 200" {
		t.Fatalf("SubstituteFuncBytes = (count=%d, output=%q, err=%v)", count, out, err)
	}
	if out, count, err := subPat.SubstituteFunc(ctx, finitePol, logLineStr, pcre.SubstituteFuncConfig{
		Global: true,
	}, func(m pcre.Match) (string, error) {
		v, _ := m.GroupString(logLineStr, 2)
		return v, nil
	}); err != nil || count != 3 || out != "2026-10-28T14:22:09.123Z [INFO] service=auth-gateway 9f8e7d6c-5b4a-3210 user=nikolas 18 200" {
		t.Fatalf("SubstituteFunc(Finite) = (count=%d, output=%q, err=%v)", count, out, err)
	}
	utfSubPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatSubstituteUTFName, pcre.CompileConfig{
		UTF: true,
	})
	if err != nil {
		t.Fatalf("Compile(utfSubPat) failed: %v", err)
	}
	if out, count, err := utfSubPat.Substitute(ctx, epol, logLineStr, benchcorpus.ReplUTFNamed, pcre.SubstituteConfig{
		Global:   true,
		Extended: true,
	}); err != nil || count != 3 || out != "2026-10-28T14:22:09.123Z [INFO] service=auth-gateway req_id=[9]f8e7d6c-5b4a-3210 user=nikolas latency_ms=[18] status=[200]" {
		t.Fatalf("Substitute(UTFNamedGlobal) = (count=%d, output=%q, err=%v)", count, out, err)
	}
	firstMatch, ok, err := subPat.Find(ctx, epol, logLineStr, pcre.MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("Find(firstMatch) = (%v, %v)", ok, err)
	}
	if out, err := subPat.Expand(ctx, finitePol, logLineStr, firstMatch, strings.Repeat("${k}:${v};", 8), pcre.ExpandConfig{
		Extended: true,
	}); err != nil || out != strings.Repeat("req_id:9;", 8) {
		t.Fatalf("Expand(Finite) = (%q, %v)", out, err)
	}
	parts, err := subPat.SplitBytes(ctx, epol, logLine, -1, pcre.MatchConfig{})
	if err != nil || len(parts) != 4 {
		t.Fatalf("SplitBytes = (len=%d, err=%v), want 4", len(parts), err)
	}
	for i, want := range []string{"2026-10-28T14:22:09.123Z [INFO] service=auth-gateway ", "f8e7d6c-5b4a-3210 user=nikolas ", " ", ""} {
		if string(parts[i]) != want {
			t.Fatalf("SplitBytes part %d = %q, want %q", i, parts[i], want)
		}
	}

	// 8. ColumnarBatch2048, LinearFallbackReDoS, and AnchoredByteDFASeekGE workloads (+ 0 B/op assertions).
	for _, hitEvery := range []int{10, 1} {
		for _, mixed := range []bool{false, true} {
			rows, _, wantHits := benchcorpus.MakeColumnarBatch2048(hitEvery, mixed)
			if len(rows) != 2048 {
				t.Fatalf("batch len = %d, want 2048", len(rows))
			}
			for rIdx, row := range rows {
				if len(row) < 24 || len(row) > 120 {
					t.Fatalf("row[%d] len = %d, want in [24, 120]", rIdx, len(row))
				}
			}
			patSrc := benchcorpus.PatBatchLiteral
			if mixed {
				patSrc = benchcorpus.PatBatchCaseless
			}
			pBatch, err := pcre.Compile(ctx, cpol, patSrc, pcre.CompileConfig{UTF: true})
			if err != nil {
				t.Fatalf("Compile(%q): %v", patSrc, err)
			}
			mBatch, err := pBatch.NewMatcher(epol, pcre.MatchConfig{NoUTFCheck: true})
			if err != nil {
				t.Fatalf("NewMatcher(%q): %v", patSrc, err)
			}
			gotM, gotP := 0, 0
			for _, row := range rows {
				okM, errM := mBatch.MatchesBytes(ctx, row)
				okP, errP := pBatch.MatchesBytes(ctx, epol, row, pcre.MatchConfig{NoUTFCheck: true})
				if errM != nil || errP != nil || okM != okP {
					t.Fatalf("batch parity (%q): Matcher=(%v,%v) vs Pattern=(%v,%v)", patSrc, okM, errM, okP, errP)
				}
				if okM {
					gotM++
				}
				if okP {
					gotP++
				}
			}
			if gotM != wantHits || gotP != wantHits {
				t.Fatalf("batch hits (%q, hitEvery=%d) = (%d, %d), want %d", patSrc, hitEvery, gotM, gotP, wantHits)
			}
			if allocs := testing.AllocsPerRun(5, func() {
				for _, row := range rows {
					if _, err := mBatch.MatchesBytes(ctx, row); err != nil {
						t.Fatalf("Matcher.MatchesBytes: %v", err)
					}
				}
			}); allocs != 0 {
				t.Fatalf("Matcher.MatchesBytes(%q) allocs = %v, want 0", patSrc, allocs)
			}
		}
	}
	rows10, _, wantHits10 := benchcorpus.MakeColumnarBatch2048(10, false)
	for _, patSrc := range []string{benchcorpus.PatBatchAlt5, benchcorpus.PatBatchCapture3} {
		pB, err := pcre.Compile(ctx, cpol, patSrc, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q): %v", patSrc, err)
		}
		mB, err := pB.NewMatcher(epol, pcre.MatchConfig{NoUTFCheck: true})
		if err != nil {
			t.Fatalf("NewMatcher(%q): %v", patSrc, err)
		}
		gotHits := 0
		for _, row := range rows10 {
			mRes, okM, errM := mB.FindBytes(ctx, row)
			pRes, okP, errP := pB.FindBytes(ctx, epol, row, pcre.MatchConfig{NoUTFCheck: true})
			if errM != nil || errP != nil || okM != okP {
				t.Fatalf("FindBytes parity (%q) mismatch", patSrc)
			}
			if okM {
				if mRes.GroupCount() != pRes.GroupCount() {
					t.Fatalf("FindBytes GroupCount (%q) = %d, want %d", patSrc, mRes.GroupCount(), pRes.GroupCount())
				}
				for g := 0; g < mRes.GroupCount(); g++ {
					spM, setM := mRes.Group(g)
					spP, setP := pRes.Group(g)
					if setM != setP || spM != spP {
						t.Fatalf("FindBytes group %d (%q) = (%v,%v), want (%v,%v)", g, patSrc, spM, setM, spP, setP)
					}
				}
				gotHits++
			}
		}
		if gotHits != wantHits10 {
			t.Fatalf("FindBytes hits (%q) = %d, want %d", patSrc, gotHits, wantHits10)
		}
		if allocs := testing.AllocsPerRun(5, func() {
			for _, row := range rows10 {
				if _, _, err := mB.FindBytes(ctx, row); err != nil {
					t.Fatalf("Matcher.FindBytes: %v", err)
				}
			}
		}); allocs != 0 {
			t.Fatalf("Matcher.FindBytes(%q) allocs = %v, want 0", patSrc, allocs)
		}
	}

	tightReDoSPol, err := benchcorpus.NewTightReDoSExecPolicy()
	if err != nil {
		t.Fatalf("NewTightReDoSExecPolicy: %v", err)
	}
	for _, tc := range benchcorpus.MakeReDoSCases() {
		pR, err := pcre.Compile(ctx, cpol, tc.Pat, tc.Cfg)
		if err != nil {
			t.Fatalf("Compile(%q): %v", tc.Pat, err)
		}
		mR, err := pR.NewMatcher(tightReDoSPol, pcre.MatchConfig{NoUTFCheck: true, LinearFallback: true})
		if err != nil {
			t.Fatalf("NewMatcher(%q): %v", tc.Pat, err)
		}
		for _, sz := range benchcorpus.MakeReDoSSizes() {
			subj := benchcorpus.MakeReDoSSubject(sz.Size, tc.Term)
			_, errNoFB := pR.MatchesBytes(ctx, tightReDoSPol, subj, pcre.MatchConfig{NoUTFCheck: true})
			var limErr *pcre.LimitError
			if !errors.As(errNoFB, &limErr) || limErr.Kind != pcre.LimitWork {
				t.Fatalf("expected LimitWork without LinearFallback on %q (%dB), got %v", tc.Pat, sz.Size, errNoFB)
			}
			if ok, errFB := mR.MatchesBytes(ctx, subj); errFB != nil || ok {
				t.Fatalf("LinearFallback(%q, %dB) = (%v, %v), want (false, nil)", tc.Pat, sz.Size, ok, errFB)
			}
			if allocs := testing.AllocsPerRun(5, func() {
				if ok, err := mR.MatchesBytes(ctx, subj); err != nil || ok {
					t.Fatalf("LinearFallback(%q, %dB) = (%v, %v)", tc.Pat, sz.Size, ok, err)
				}
			}); allocs != 0 {
				t.Fatalf("LinearFallback Matcher(%q, %dB) allocs = %v, want 0", tc.Pat, sz.Size, allocs)
			}
		}
	}

	dict32K, _ := benchcorpus.MakeSortedUTF8Dict32K()
	if len(dict32K) != 32768 {
		t.Fatalf("dict32K len = %d, want 32768", len(dict32K))
	}
	for i := 1; i < len(dict32K); i++ {
		if bytes.Compare(dict32K[i-1], dict32K[i]) >= 0 {
			t.Fatalf("dict32K not strictly sorted/unique at %d: %q >= %q", i, dict32K[i-1], dict32K[i])
		}
	}
	for _, tc := range benchcorpus.MakeSeekGECases() {
		pS, err := pcre.Compile(ctx, cpol, tc.Pat, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q): %v", tc.Pat, err)
		}
		dfa, ok := pS.CompileAnchoredByteDFA(4096)
		if !ok {
			t.Fatalf("CompileAnchoredByteDFA(%q) = false", tc.Pat)
		}
		gotMatches, stepped := benchcorpus.StepAnchoredByteDFASeekGE(dfa, dict32K)
		if gotMatches != tc.WantHits {
			t.Fatalf("SeekGE(%q) matches = %d, want %d", tc.Pat, gotMatches, tc.WantHits)
		}
		if tc.ExpectSkip && stepped >= len(dict32K)/2 {
			t.Fatalf("SeekGE(%q) stepped %d/%d terms, expected >50%% skipped", tc.Pat, stepped, len(dict32K))
		}
		if allocs := testing.AllocsPerRun(5, func() {
			got, _ := benchcorpus.StepAnchoredByteDFASeekGE(dfa, dict32K)
			if got != tc.WantHits {
				t.Fatalf("SeekGE(%q) = %d, want %d", tc.Pat, got, tc.WantHits)
			}
		}); allocs != 0 {
			t.Fatalf("SeekGE(%q) allocs = %v, want 0", tc.Pat, allocs)
		}
		fullHits := 0
		for _, term := range dict32K {
			mOK, mErr := pS.MatchesBytes(ctx, epol, term, pcre.MatchConfig{
				Anchored:    true,
				EndAnchored: true,
				NoUTFCheck:  true,
			})
			if mErr != nil {
				t.Fatalf("MatchesBytes(%q): %v", tc.Pat, mErr)
			}
			if mOK {
				fullHits++
			}
		}
		if fullHits != gotMatches {
			t.Fatalf("SeekGE(%q) = %d vs full-scan MatchesBytes = %d", tc.Pat, gotMatches, fullHits)
		}
	}
}
