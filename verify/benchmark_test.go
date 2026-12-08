package verify_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/greatliontech/pcre-go"
	"github.com/greatliontech/pcre-go/internal/benchcorpus"
	"github.com/greatliontech/pcre-go/verify/internal/pcre2c"
)

type benchMatchWorkload struct {
	name          string
	pat           string
	goCfg         pcre.CompileConfig
	goMatchCfg    pcre.MatchConfig
	cOpts         uint32
	cMatchOpts    uint32
	rePat         string
	subject       []byte
	wantNoMatch   bool
	minMatchStart int
}

func makeBenchWLCompile() benchMatchWorkload {
	return benchMatchWorkload{
		name:    "Compile",
		pat:     benchcorpus.PatCompileLog,
		rePat:   benchcorpus.PatCompileLog,
		subject: benchcorpus.MakeLogLine(),
	}
}

func makeBenchWLMultiGroupCapture() benchMatchWorkload {
	return benchMatchWorkload{
		name:    "MultiGroupCapture",
		pat:     benchcorpus.PatMultiCaptureNumbered,
		rePat:   benchcorpus.PatMultiCaptureNumbered,
		subject: benchcorpus.MakeLogLine(),
	}
}

func makeBenchWLLiteralPrefilter() benchMatchWorkload {
	return benchMatchWorkload{
		name:          "LiteralPrefilter",
		pat:           benchcorpus.PatLiteral,
		rePat:         benchcorpus.PatLiteral,
		subject:       benchcorpus.MakeLongNeedle(),
		minMatchStart: len(benchcorpus.MakeNoMatchSubject()),
	}
}

func makeBenchWLMultiLiteralAlt() benchMatchWorkload {
	subj := benchcorpus.MakeMultiLiteralAltSubject()
	return benchMatchWorkload{
		name:          "MultiLiteralAlt",
		pat:           benchcorpus.PatMultiLiteralAlt,
		rePat:         benchcorpus.PatMultiLiteralAlt,
		subject:       subj,
		minMatchStart: len(subj) - len("CRITICAL disk full"),
	}
}

func makeBenchWLCaselessASCII() benchMatchWorkload {
	return benchMatchWorkload{
		name:          "CaselessASCII",
		pat:           benchcorpus.PatLiteral,
		goCfg:         pcre.CompileConfig{Caseless: true},
		cOpts:         pcre2c.OptCaseless,
		rePat:         `(?i)` + benchcorpus.PatLiteral,
		subject:       benchcorpus.MakeLongCaselessNeedle(),
		minMatchStart: len(benchcorpus.MakeNoMatchSubject()),
	}
}

func makeBenchWLClassQuantifier() benchMatchWorkload {
	return benchMatchWorkload{
		name:    "ClassQuantifier",
		pat:     benchcorpus.PatClassQuantShort,
		rePat:   benchcorpus.PatClassQuantShort,
		subject: benchcorpus.MakeNoMatchSubject(),
	}
}

func makeBenchWLClassQuantifierScan() benchMatchWorkload {
	return benchMatchWorkload{
		name:          "ClassQuantifierScan",
		pat:           benchcorpus.PatClassGreedy,
		rePat:         benchcorpus.PatClassGreedy,
		subject:       benchcorpus.MakeClassSubject(64),
		minMatchStart: len(benchcorpus.MakeNoMatchSubject()),
	}
}

func makeBenchWLCaselessClass() benchMatchWorkload {
	return benchMatchWorkload{
		name:          "CaselessClass",
		pat:           benchcorpus.PatClassCaseless,
		goCfg:         pcre.CompileConfig{Caseless: true},
		cOpts:         pcre2c.OptCaseless,
		rePat:         `(?i)` + benchcorpus.PatClassCaseless,
		subject:       benchcorpus.MakeCaselessClassSubject(64),
		minMatchStart: len(benchcorpus.MakeNoMatchSubject()),
	}
}

func makeBenchWLNoMatchLong() benchMatchWorkload {
	return benchMatchWorkload{
		name:        "NoMatchLong",
		pat:         benchcorpus.PatNoMatch,
		rePat:       benchcorpus.PatNoMatch,
		subject:     benchcorpus.MakeNoMatchSubject(),
		wantNoMatch: true,
	}
}

func makeBenchWLUTF8UCPScan() benchMatchWorkload {
	return benchMatchWorkload{
		name:    "UTF8UCPScan",
		pat:     benchcorpus.PatUCPProps,
		goCfg:   pcre.CompileConfig{UTF: true, UCP: true},
		cOpts:   pcre2c.OptUTF | pcre2c.OptUCP,
		rePat:   benchcorpus.PatUCPProps,
		subject: benchcorpus.MakeUTF8Subject(),
	}
}

func makeBenchWLUTF8UCPScanNoCheck() benchMatchWorkload {
	return benchMatchWorkload{
		name:       "UTF8UCPScanNoCheck",
		pat:        benchcorpus.PatUCPProps,
		goCfg:      pcre.CompileConfig{UTF: true, UCP: true},
		goMatchCfg: pcre.MatchConfig{NoUTFCheck: true},
		cOpts:      pcre2c.OptUTF | pcre2c.OptUCP,
		cMatchOpts: pcre2c.OptNoUTFCheck,
		rePat:      benchcorpus.PatUCPProps,
		subject:    benchcorpus.MakeUTF8Subject(),
	}
}

func makeBenchWLUTF8UCPLateMatch() benchMatchWorkload {
	return benchMatchWorkload{
		name:          "UTF8UCPLateMatch",
		pat:           benchcorpus.PatUCPLate,
		goCfg:         pcre.CompileConfig{UTF: true, UCP: true},
		cOpts:         pcre2c.OptUTF | pcre2c.OptUCP,
		rePat:         benchcorpus.PatUCPLate,
		subject:       benchcorpus.MakeUTF8LateSubject(),
		minMatchStart: len(benchcorpus.MakeUTF8Subject()),
	}
}

func makeBenchWLUTF8CJKAndEmoji() benchMatchWorkload {
	subj := benchcorpus.MakeCJKAndEmojiSubject()
	return benchMatchWorkload{
		name:          "UTF8CJKAndEmoji",
		pat:           benchcorpus.PatCJKAndEmoji,
		goCfg:         pcre.CompileConfig{UTF: true, UCP: true},
		cOpts:         pcre2c.OptUTF | pcre2c.OptUCP,
		rePat:         benchcorpus.PatCJKAndEmoji,
		subject:       subj,
		minMatchStart: len(subj) - len("漢字 🌟🎉"),
	}
}

func makeBenchWLUTF8CJKAndEmojiNoCheck() benchMatchWorkload {
	subj := benchcorpus.MakeCJKAndEmojiSubject()
	return benchMatchWorkload{
		name:          "UTF8CJKAndEmojiNoCheck",
		pat:           benchcorpus.PatCJKAndEmoji,
		goCfg:         pcre.CompileConfig{UTF: true, UCP: true},
		goMatchCfg:    pcre.MatchConfig{NoUTFCheck: true},
		cOpts:         pcre2c.OptUTF | pcre2c.OptUCP,
		cMatchOpts:    pcre2c.OptNoUTFCheck,
		rePat:         benchcorpus.PatCJKAndEmoji,
		subject:       subj,
		minMatchStart: len(subj) - len("漢字 🌟🎉"),
	}
}

func makeBenchWLCaselessUTF8() benchMatchWorkload {
	subj := benchcorpus.MakeUTF8CaselessSubject()
	return benchMatchWorkload{
		name:          "CaselessUTF8",
		pat:           benchcorpus.PatUTF8Caseless,
		goCfg:         pcre.CompileConfig{UTF: true, UCP: true, Caseless: true},
		cOpts:         pcre2c.OptUTF | pcre2c.OptUCP | pcre2c.OptCaseless,
		rePat:         `(?i)` + benchcorpus.PatUTF8Caseless,
		subject:       subj,
		minMatchStart: len(subj) - len("ΑΘΉΝΑ"),
	}
}

func makeBenchWLPCRE2Constructs() benchMatchWorkload {
	return benchMatchWorkload{
		name:    "PCRE2Constructs",
		pat:     benchcorpus.PatBranchResetConstructs,
		subject: benchcorpus.MakeLogLine(),
	}
}

func makeAllBenchMatchWorkloads() []benchMatchWorkload {
	return []benchMatchWorkload{
		makeBenchWLCompile(),
		makeBenchWLMultiGroupCapture(),
		makeBenchWLLiteralPrefilter(),
		makeBenchWLMultiLiteralAlt(),
		makeBenchWLCaselessASCII(),
		makeBenchWLClassQuantifier(),
		makeBenchWLClassQuantifierScan(),
		makeBenchWLCaselessClass(),
		makeBenchWLNoMatchLong(),
		makeBenchWLUTF8UCPScan(),
		makeBenchWLUTF8UCPScanNoCheck(),
		makeBenchWLUTF8UCPLateMatch(),
		makeBenchWLUTF8CJKAndEmoji(),
		makeBenchWLUTF8CJKAndEmojiNoCheck(),
		makeBenchWLCaselessUTF8(),
		makeBenchWLPCRE2Constructs(),
	}
}

func runBenchmarkMatchWorkload(b *testing.B, wl benchMatchWorkload) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()
	wantMatch := !wl.wantNoMatch

	goPat, err := pcre.Compile(ctx, cpol, wl.pat, wl.goCfg)
	if err != nil {
		b.Fatalf("pcre.Compile(%q) failed: %v", wl.pat, err)
	}

	cPat, err := pcre2c.Compile([]byte(wl.pat), pcre2c.CompileConfig{Options: wl.cOpts})
	if err != nil {
		b.Fatalf("pcre2c.Compile(%q) failed: %v", wl.pat, err)
	}
	defer cPat.Close()

	jitPat, err := pcre2c.Compile([]byte(wl.pat), pcre2c.CompileConfig{Options: wl.cOpts})
	if err != nil {
		b.Fatalf("pcre2c.Compile(%q) for JIT failed: %v", wl.pat, err)
	}
	defer jitPat.Close()
	jitErr := jitPat.JITCompile()

	goMCfg := wl.goMatchCfg
	cMCfg := pcre2c.MatchConfig{Options: wl.cMatchOpts}

	b.Run("pcre-go", func(b *testing.B) {
		b.SetBytes(int64(len(wl.subject)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			_, ok, err := goPat.FindBytes(ctx, epol, wl.subject, goMCfg)
			if err != nil || ok != wantMatch {
				b.Fatalf("FindBytes failed: ok=%v want=%v err=%v", ok, wantMatch, err)
			}
		}
	})

	b.Run("pcre2-c-loop", func(b *testing.B) {
		b.SetBytes(int64(len(wl.subject)))
		b.ResetTimer()
		rc := cPat.MatchRepeatedC(wl.subject, cMCfg, b.N)
		if (wantMatch && rc <= 0) || (!wantMatch && rc != pcre2c.ErrorNoMatch) {
			b.Fatalf("MatchRepeatedC failed: rc=%d wantMatch=%v", rc, wantMatch)
		}
	})

	b.Run("pcre2-cgo", func(b *testing.B) {
		b.SetBytes(int64(len(wl.subject)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res := cPat.Match(wl.subject, cMCfg)
			if wantMatch {
				if !res.Matched {
					b.Fatalf("cPat.Match failed: err=%d", res.ErrorCode)
				}
			} else if res.Matched || res.ErrorCode != pcre2c.ErrorNoMatch {
				b.Fatalf("cPat.Match unexpected: matched=%v err=%d", res.Matched, res.ErrorCode)
			}
		}
	})

	if jitErr == nil {
		b.Run("pcre2-jit", func(b *testing.B) {
			b.SetBytes(int64(len(wl.subject)))
			b.ResetTimer()
			rc := jitPat.MatchRepeatedJITC(wl.subject, cMCfg, b.N)
			if (wantMatch && rc <= 0) || (!wantMatch && rc != pcre2c.ErrorNoMatch) {
				b.Fatalf("MatchRepeatedJITC failed: rc=%d wantMatch=%v", rc, wantMatch)
			}
		})
	}

	if wl.rePat != "" {
		re := regexp.MustCompile(wl.rePat)
		useSubmatch := goPat.CaptureCount() > 0
		b.Run("go-regexp", func(b *testing.B) {
			b.SetBytes(int64(len(wl.subject)))
			b.ResetTimer()
			if useSubmatch {
				for i := 0; i < b.N; i++ {
					if (re.FindSubmatchIndex(wl.subject) != nil) != wantMatch {
						b.Fatalf("regexp.FindSubmatchIndex wantMatch=%v failed", wantMatch)
					}
				}
			} else {
				for i := 0; i < b.N; i++ {
					if (re.FindIndex(wl.subject) != nil) != wantMatch {
						b.Fatalf("regexp.FindIndex wantMatch=%v failed", wantMatch)
					}
				}
			}
		})
	}
}

//gofresh:pure
func BenchmarkCompile(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	patBytes := []byte(benchcorpus.PatCompileLog)

	b.Run("pcre-go", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			p, err := pcre.Compile(ctx, cpol, benchcorpus.PatCompileLog, pcre.CompileConfig{})
			if err != nil || p == nil {
				b.Fatalf("Compile failed: %v", err)
			}
		}
	})

	b.Run("pcre2-cgo", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			p, err := pcre2c.Compile(patBytes, pcre2c.CompileConfig{})
			if err != nil {
				b.Fatalf("pcre2c.Compile failed: %v", err)
			}
			p.Close()
		}
	})

	b.Run("pcre2-jit", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			p, err := pcre2c.Compile(patBytes, pcre2c.CompileConfig{})
			if err != nil {
				b.Fatalf("pcre2c.Compile failed: %v", err)
			}
			if err := p.JITCompile(); err != nil {
				p.Close()
				b.Fatalf("JITCompile failed: %v", err)
			}
			p.Close()
		}
	})

	b.Run("go-regexp", func(b *testing.B) {
		for i := 0; i < b.N; i++ {
			if _, err := regexp.Compile(benchcorpus.PatCompileLog); err != nil {
				b.Fatalf("regexp.Compile failed: %v", err)
			}
		}
	})
}

//gofresh:pure
func BenchmarkLiteralPrefilter(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLLiteralPrefilter())
}

//gofresh:pure
func BenchmarkMultiLiteralAlt(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLMultiLiteralAlt())
}

//gofresh:pure
func BenchmarkCaselessASCII(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLCaselessASCII())
}

//gofresh:pure
func BenchmarkClassQuantifier(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLClassQuantifier())
}

//gofresh:pure
func BenchmarkClassQuantifierScan(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLClassQuantifierScan())
}

//gofresh:pure
func BenchmarkCaselessClass(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLCaselessClass())
}

//gofresh:pure
func BenchmarkNoMatchLong(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLNoMatchLong())
}

//gofresh:pure
func BenchmarkMultiGroupCapture(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLMultiGroupCapture())
}

//gofresh:pure
func BenchmarkFindAllLong(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()
	longLogLines := benchcorpus.MakeLongLogLines()

	goPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatKeyValNumbered, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("pcre.Compile(%q) failed: %v", benchcorpus.PatKeyValNumbered, err)
	}
	cPat, err := pcre2c.Compile([]byte(benchcorpus.PatKeyValNumbered), pcre2c.CompileConfig{})
	if err != nil {
		b.Fatalf("pcre2c.Compile(%q) failed: %v", benchcorpus.PatKeyValNumbered, err)
	}
	defer cPat.Close()
	jitPat, err := pcre2c.Compile([]byte(benchcorpus.PatKeyValNumbered), pcre2c.CompileConfig{})
	if err != nil {
		b.Fatalf("pcre2c.Compile(%q) for JIT failed: %v", benchcorpus.PatKeyValNumbered, err)
	}
	defer jitPat.Close()
	jitErr := jitPat.JITCompile()
	re := regexp.MustCompile(benchcorpus.PatKeyValNumbered)

	b.Run("pcre-go-findall", func(b *testing.B) {
		b.SetBytes(int64(len(longLogLines)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			matches, err := goPat.FindAllBytes(ctx, epol, longLogLines, -1, pcre.MatchConfig{})
			if err != nil || len(matches) != 80 {
				b.Fatalf("FindAllBytes failed: len=%d err=%v", len(matches), err)
			}
		}
	})

	b.Run("pcre-go-all-iter", func(b *testing.B) {
		b.SetBytes(int64(len(longLogLines)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			count := 0
			for _, err := range goPat.AllBytes(ctx, epol, longLogLines, pcre.MatchConfig{}) {
				if err != nil {
					b.Fatalf("AllBytes failed: %v", err)
				}
				count++
			}
			if count != 80 {
				b.Fatalf("AllBytes count=%d, want 80", count)
			}
		}
	})

	b.Run("pcre2-c-loop", func(b *testing.B) {
		b.SetBytes(int64(len(longLogLines)))
		b.ResetTimer()
		rc := cPat.MatchAllRepeatedC(longLogLines, pcre2c.MatchConfig{}, b.N)
		if rc != 80 {
			b.Fatalf("MatchAllRepeatedC failed: rc=%d, want 80", rc)
		}
	})

	b.Run("pcre2-cgo", func(b *testing.B) {
		b.SetBytes(int64(len(longLogLines)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			matches, err := cPat.MatchAll(longLogLines, pcre2c.MatchConfig{})
			if err != nil || len(matches) != 80 {
				b.Fatalf("cPat.MatchAll failed: len=%d err=%v", len(matches), err)
			}
		}
	})

	if jitErr == nil {
		b.Run("pcre2-jit", func(b *testing.B) {
			b.SetBytes(int64(len(longLogLines)))
			b.ResetTimer()
			rc := jitPat.MatchAllRepeatedJITC(longLogLines, pcre2c.MatchConfig{}, b.N)
			if rc != 80 {
				b.Fatalf("MatchAllRepeatedJITC failed: rc=%d, want 80", rc)
			}
		})
	}

	b.Run("go-regexp", func(b *testing.B) {
		b.SetBytes(int64(len(longLogLines)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			matches := re.FindAllSubmatchIndex(longLogLines, -1)
			if len(matches) != 80 {
				b.Fatalf("regexp.FindAllSubmatchIndex len=%d, want 80", len(matches))
			}
		}
	})
}

//gofresh:pure
func BenchmarkUTF8UCPScan(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLUTF8UCPScan())
}

//gofresh:pure
func BenchmarkUTF8UCPScanNoCheck(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLUTF8UCPScanNoCheck())
}

//gofresh:pure
func BenchmarkUTF8UCPLateMatch(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLUTF8UCPLateMatch())
}

//gofresh:pure
func BenchmarkUTF8CJKAndEmoji(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLUTF8CJKAndEmoji())
}

//gofresh:pure
func BenchmarkUTF8CJKAndEmojiNoCheck(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLUTF8CJKAndEmojiNoCheck())
}

//gofresh:pure
func BenchmarkCaselessUTF8(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLCaselessUTF8())
}

//gofresh:pure
func BenchmarkPCRE2Constructs(b *testing.B) {
	runBenchmarkMatchWorkload(b, makeBenchWLPCRE2Constructs())
}

//gofresh:pure
func BenchmarkDFA(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()
	longNeedle := benchcorpus.MakeLongNeedle()

	goPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatDFA, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("pcre.Compile(PatDFA) failed: %v", err)
	}
	cPat, err := pcre2c.Compile([]byte(benchcorpus.PatDFA), pcre2c.CompileConfig{})
	if err != nil {
		b.Fatalf("pcre2c.Compile(PatDFA) failed: %v", err)
	}
	defer cPat.Close()
	re := regexp.MustCompile(benchcorpus.PatDFA)

	goPartPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatDFAPartial, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("pcre.Compile(PatDFAPartial) failed: %v", err)
	}
	cPartPat, err := pcre2c.Compile([]byte(benchcorpus.PatDFAPartial), pcre2c.CompileConfig{})
	if err != nil {
		b.Fatalf("pcre2c.Compile(PatDFAPartial) failed: %v", err)
	}
	defer cPartPat.Close()

	goWS := pcre.NewDFAWorkspace(256)
	cWS := make([]int32, 256)
	chunk1 := []byte(benchcorpus.DFAPartialChunk1)
	chunk2 := []byte(benchcorpus.DFAPartialChunk2)

	b.Run("pcre-go", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(longNeedle)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res, ok, err := goPat.DFAMatchBytes(ctx, epol, longNeedle, pcre.DFAMatchConfig{
				Workspace: goWS,
			})
			if err != nil || !ok || res.Count() == 0 {
				b.Fatalf("DFAMatchBytes failed: ok=%v count=%d err=%v", ok, res.Count(), err)
			}
		}
	})

	b.Run("pcre2-c-loop", func(b *testing.B) {
		b.SetBytes(int64(len(longNeedle)))
		b.ResetTimer()
		rc := cPat.DFAMatchRepeatedC(longNeedle, pcre2c.MatchConfig{
			DFAWorkspace: cWS,
		}, b.N)
		if rc <= 0 {
			b.Fatalf("DFAMatchRepeatedC failed: rc=%d", rc)
		}
	})

	b.Run("pcre2-cgo", func(b *testing.B) {
		b.SetBytes(int64(len(longNeedle)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			cWS[0] = -1
			res := cPat.DFAMatch(longNeedle, pcre2c.MatchConfig{
				DFAWorkspace: cWS,
			})
			if !res.Matched || res.Count <= 0 {
				b.Fatalf("cPat.DFAMatch failed: matched=%v count=%d err=%d", res.Matched, res.Count, res.ErrorCode)
			}
		}
	})

	b.Run("go-regexp", func(b *testing.B) {
		b.SetBytes(int64(len(longNeedle)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			if re.FindIndex(longNeedle) == nil {
				b.Fatalf("regexp.FindIndex failed")
			}
		}
	})

	b.Run("pcre-go-partial-restart", func(b *testing.B) {
		b.ReportAllocs()
		b.SetBytes(int64(len(chunk1) + len(chunk2)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			p1, err := goPartPat.DFAPartialMatchBytes(ctx, epol, chunk1, pcre.DFAPartialMatchConfig{
				Mode:      pcre.PartialSoft,
				Workspace: goWS,
			})
			if err != nil || p1.Outcome() != pcre.PartialOutcomePartial {
				b.Fatalf("DFAPartialMatchBytes failed: outcome=%v err=%v", p1.Outcome(), err)
			}
			r2, ok, err := goPartPat.DFAMatchBytes(ctx, epol, chunk2, pcre.DFAMatchConfig{
				Restart:   true,
				Workspace: goWS,
			})
			if err != nil || !ok || r2.Count() == 0 {
				b.Fatalf("DFAMatchBytes(Restart) failed: ok=%v count=%d err=%v", ok, r2.Count(), err)
			}
		}
	})

	b.Run("pcre2-cgo-partial-restart", func(b *testing.B) {
		b.SetBytes(int64(len(chunk1) + len(chunk2)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			cWS[0] = -1
			p1 := cPartPat.DFAMatch(chunk1, pcre2c.MatchConfig{
				Options:      pcre2c.OptPartialSoft,
				DFAWorkspace: cWS,
			})
			if !p1.Partial {
				b.Fatalf("cPartPat.DFAMatch(PartialSoft) failed: err=%d", p1.ErrorCode)
			}
			r2 := cPartPat.DFAMatch(chunk2, pcre2c.MatchConfig{
				Options:      pcre2c.OptDFARestart,
				DFAWorkspace: cWS,
			})
			if !r2.Matched || r2.Count <= 0 {
				b.Fatalf("cPartPat.DFAMatch(DFARestart) failed: matched=%v count=%d err=%d", r2.Matched, r2.Count, r2.ErrorCode)
			}
		}
	})
}

//gofresh:pure
func BenchmarkSubstituteSplit(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()
	logLine := benchcorpus.MakeLogLine()

	goPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatSubstituteSimple, pcre.CompileConfig{})
	if err != nil {
		b.Fatalf("pcre.Compile failed: %v", err)
	}
	cPat, err := pcre2c.Compile([]byte(benchcorpus.PatSubstituteSimple), pcre2c.CompileConfig{})
	if err != nil {
		b.Fatalf("pcre2c.Compile failed: %v", err)
	}
	defer cPat.Close()
	re := regexp.MustCompile(benchcorpus.PatSubstituteSimple)
	replBytes := []byte(benchcorpus.ReplBracketedMatch)

	b.Run("pcre-go-substitute", func(b *testing.B) {
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out, count, err := goPat.SubstituteBytes(ctx, epol, logLine, replBytes, pcre.SubstituteConfig{
				Global: true,
			})
			if err != nil || count == 0 || len(out) == 0 {
				b.Fatalf("SubstituteBytes failed: count=%d err=%v", count, err)
			}
		}
	})

	b.Run("pcre2-c-loop-substitute", func(b *testing.B) {
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		rc := cPat.SubstituteRepeatedC(logLine, replBytes, pcre2c.SubstituteConfig{
			MatchConfig: pcre2c.MatchConfig{Options: pcre2c.OptSubstituteGlobal},
		}, b.N)
		if rc <= 0 {
			b.Fatalf("SubstituteRepeatedC failed: rc=%d", rc)
		}
	})

	b.Run("pcre2-cgo-substitute", func(b *testing.B) {
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			res := cPat.Substitute(logLine, replBytes, pcre2c.SubstituteConfig{
				MatchConfig: pcre2c.MatchConfig{Options: pcre2c.OptSubstituteGlobal},
			})
			if res.Count <= 0 {
				b.Fatalf("cPat.Substitute failed: count=%d err=%d", res.Count, res.ErrorCode)
			}
		}
	})

	b.Run("go-regexp-substitute", func(b *testing.B) {
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			out := re.ReplaceAll(logLine, replBytes)
			if len(out) == 0 {
				b.Fatalf("ReplaceAll failed")
			}
		}
	})

	b.Run("pcre-go-split", func(b *testing.B) {
		b.SetBytes(int64(len(logLine)))
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			parts, err := goPat.SplitBytes(ctx, epol, logLine, -1, pcre.MatchConfig{})
			if err != nil || len(parts) < 2 {
				b.Fatalf("SplitBytes failed: len=%d err=%v", len(parts), err)
			}
		}
	})
}

//gofresh:pure
func BenchmarkColumnarBatch2048(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()
	mCfg := pcre.MatchConfig{NoUTFCheck: true}
	cMCfg := pcre2c.MatchConfig{Options: pcre2c.OptNoUTFCheck}

	rows10, bytes10, hits10 := benchcorpus.MakeColumnarBatch2048(10, false)
	rows100, bytes100, hits100 := benchcorpus.MakeColumnarBatch2048(1, false)
	rowsCase10, bytesCase10, hitsCase10 := benchcorpus.MakeColumnarBatch2048(10, true)
	rowsCase100, bytesCase100, hitsCase100 := benchcorpus.MakeColumnarBatch2048(1, true)

	packed10 := pcre2c.PackBatch(rows10)
	packed100 := pcre2c.PackBatch(rows100)
	packedCase10 := pcre2c.PackBatch(rowsCase10)
	packedCase100 := pcre2c.PackBatch(rowsCase100)

	workloads := []struct {
		name     string
		pat      string
		captures bool
		rows     [][]byte
		packed   pcre2c.BatchSubjects
		totalB   int64
		wantHits int
	}{
		{"Literal10Pct", benchcorpus.PatBatchLiteral, false, rows10, packed10, bytes10, hits10},
		{"Literal100Pct", benchcorpus.PatBatchLiteral, false, rows100, packed100, bytes100, hits100},
		{"Caseless10Pct", benchcorpus.PatBatchCaseless, false, rowsCase10, packedCase10, bytesCase10, hitsCase10},
		{"Caseless100Pct", benchcorpus.PatBatchCaseless, false, rowsCase100, packedCase100, bytesCase100, hitsCase100},
		{"Alt5Way10Pct", benchcorpus.PatBatchAlt5, false, rows10, packed10, bytes10, hits10},
		{"Alt5Way100Pct", benchcorpus.PatBatchAlt5, false, rows100, packed100, bytes100, hits100},
		{"Capture3Log10Pct", benchcorpus.PatBatchCapture3, true, rows10, packed10, bytes10, hits10},
		{"Capture3Log100Pct", benchcorpus.PatBatchCapture3, true, rows100, packed100, bytes100, hits100},
	}

	for _, wl := range workloads {
		b.Run(wl.name, func(b *testing.B) {
			goPat, err := pcre.Compile(ctx, cpol, wl.pat, pcre.CompileConfig{UTF: true})
			if err != nil {
				b.Fatalf("pcre.Compile(%q): %v", wl.pat, err)
			}
			matcher, err := goPat.NewMatcher(epol, mCfg)
			if err != nil {
				b.Fatalf("NewMatcher(%q): %v", wl.pat, err)
			}
			cPat, err := pcre2c.Compile([]byte(wl.pat), pcre2c.CompileConfig{Options: pcre2c.OptUTF})
			if err != nil {
				b.Fatalf("pcre2c.Compile(%q): %v", wl.pat, err)
			}
			defer cPat.Close()
			jitPat, err := pcre2c.Compile([]byte(wl.pat), pcre2c.CompileConfig{Options: pcre2c.OptUTF})
			if err != nil {
				b.Fatalf("pcre2c.Compile(%q) for JIT: %v", wl.pat, err)
			}
			defer jitPat.Close()
			jitErr := jitPat.JITCompile()
			re := regexp.MustCompile(wl.pat)

			b.Run("pcre-go-matcher", func(b *testing.B) {
				if wl.captures {
					_, _, _ = matcher.FindBytes(ctx, wl.rows[0])
				} else {
					_, _ = matcher.MatchesBytes(ctx, wl.rows[0])
				}
				b.ReportAllocs()
				b.SetBytes(wl.totalB)
				b.ResetTimer()
				if wl.captures {
					for i := 0; i < b.N; i++ {
						got := 0
						for _, row := range wl.rows {
							res, ok, err := matcher.FindBytes(ctx, row)
							if err != nil {
								b.Fatalf("Matcher.FindBytes: %v", err)
							}
							if ok && res.GroupCount() == 4 {
								got++
							}
						}
						if got != wl.wantHits {
							b.Fatalf("hits = %d, want %d", got, wl.wantHits)
						}
					}
				} else {
					for i := 0; i < b.N; i++ {
						got := 0
						for _, row := range wl.rows {
							ok, err := matcher.MatchesBytes(ctx, row)
							if err != nil {
								b.Fatalf("Matcher.MatchesBytes: %v", err)
							}
							if ok {
								got++
							}
						}
						if got != wl.wantHits {
							b.Fatalf("hits = %d, want %d", got, wl.wantHits)
						}
					}
				}
			})

			b.Run("pcre-go-per-call", func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(wl.totalB)
				b.ResetTimer()
				if wl.captures {
					for i := 0; i < b.N; i++ {
						got := 0
						for _, row := range wl.rows {
							res, ok, err := goPat.FindBytes(ctx, epol, row, mCfg)
							if err != nil {
								b.Fatalf("Pattern.FindBytes: %v", err)
							}
							if ok && res.GroupCount() == 4 {
								got++
							}
						}
						if got != wl.wantHits {
							b.Fatalf("hits = %d, want %d", got, wl.wantHits)
						}
					}
				} else {
					for i := 0; i < b.N; i++ {
						got := 0
						for _, row := range wl.rows {
							ok, err := goPat.MatchesBytes(ctx, epol, row, mCfg)
							if err != nil {
								b.Fatalf("Pattern.MatchesBytes: %v", err)
							}
							if ok {
								got++
							}
						}
						if got != wl.wantHits {
							b.Fatalf("hits = %d, want %d", got, wl.wantHits)
						}
					}
				}
			})

			b.Run("pcre2-c-loop", func(b *testing.B) {
				b.SetBytes(wl.totalB)
				b.ResetTimer()
				got := cPat.MatchBatchRepeatedC(wl.packed, cMCfg, b.N)
				if got != wl.wantHits {
					b.Fatalf("MatchBatchRepeatedC = %d, want %d", got, wl.wantHits)
				}
			})

			b.Run("pcre2-cgo", func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(wl.totalB)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					got := 0
					for _, row := range wl.rows {
						res := cPat.Match(row, cMCfg)
						if res.Matched {
							got++
						} else if res.ErrorCode != pcre2c.ErrorNoMatch {
							b.Fatalf("cPat.Match err=%d", res.ErrorCode)
						}
					}
					if got != wl.wantHits {
						b.Fatalf("cPat hits = %d, want %d", got, wl.wantHits)
					}
				}
			})

			if jitErr == nil {
				b.Run("pcre2-jit", func(b *testing.B) {
					b.SetBytes(wl.totalB)
					b.ResetTimer()
					got := jitPat.MatchBatchRepeatedJITC(wl.packed, cMCfg, b.N)
					if got != wl.wantHits {
						b.Fatalf("MatchBatchRepeatedJITC = %d, want %d", got, wl.wantHits)
					}
				})
			}

			b.Run("go-regexp", func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(wl.totalB)
				b.ResetTimer()
				if wl.captures {
					for i := 0; i < b.N; i++ {
						got := 0
						for _, row := range wl.rows {
							if len(re.FindSubmatchIndex(row)) == 8 {
								got++
							}
						}
						if got != wl.wantHits {
							b.Fatalf("regexp hits = %d, want %d", got, wl.wantHits)
						}
					}
				} else {
					for i := 0; i < b.N; i++ {
						got := 0
						for _, row := range wl.rows {
							if re.Match(row) {
								got++
							}
						}
						if got != wl.wantHits {
							b.Fatalf("regexp hits = %d, want %d", got, wl.wantHits)
						}
					}
				}
			})
		})
	}
}

//gofresh:pure
func BenchmarkLinearFallbackReDoS(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()
	fbCfg := pcre.MatchConfig{NoUTFCheck: true, LinearFallback: true}

	for _, tc := range benchcorpus.MakeReDoSCases() {
		goPat, err := pcre.Compile(ctx, cpol, tc.Pat, tc.Cfg)
		if err != nil {
			b.Fatalf("pcre.Compile(%q): %v", tc.Pat, err)
		}
		matcher, err := goPat.NewMatcher(epol, fbCfg)
		if err != nil {
			b.Fatalf("NewMatcher(%q): %v", tc.Pat, err)
		}
		re := regexp.MustCompile(tc.Pat)

		for _, sz := range benchcorpus.MakeReDoSSizes() {
			subj := benchcorpus.MakeReDoSSubject(sz.Size, tc.Term)
			b.Run(tc.Name+"_"+sz.Label, func(b *testing.B) {
				b.Run("pcre-go-matcher", func(b *testing.B) {
					if ok, err := matcher.MatchesBytes(ctx, subj); err != nil || ok {
						b.Fatalf("warm-up Matcher.MatchesBytes = (%v, %v), want (false, nil)", ok, err)
					}
					b.ReportAllocs()
					b.SetBytes(int64(len(subj)))
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						ok, err := matcher.MatchesBytes(ctx, subj)
						if err != nil || ok {
							b.Fatalf("Matcher.MatchesBytes = (%v, %v), want (false, nil)", ok, err)
						}
					}
				})

				b.Run("pcre-go-pattern", func(b *testing.B) {
					if ok, err := goPat.MatchesBytes(ctx, epol, subj, fbCfg); err != nil || ok {
						b.Fatalf("warm-up Pattern.MatchesBytes = (%v, %v), want (false, nil)", ok, err)
					}
					b.ReportAllocs()
					b.SetBytes(int64(len(subj)))
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						ok, err := goPat.MatchesBytes(ctx, epol, subj, fbCfg)
						if err != nil || ok {
							b.Fatalf("Pattern.MatchesBytes = (%v, %v), want (false, nil)", ok, err)
						}
					}
				})

				b.Run("go-regexp", func(b *testing.B) {
					b.ReportAllocs()
					b.SetBytes(int64(len(subj)))
					b.ResetTimer()
					for i := 0; i < b.N; i++ {
						if re.Match(subj) {
							b.Fatal("regexp.Match unexpectedly returned true")
						}
					}
				})
			})
		}
	}
}

//gofresh:pure
func BenchmarkAnchoredByteDFASeekGE(b *testing.B) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	dict, totalBytes := benchcorpus.MakeSortedUTF8Dict32K()

	for _, tc := range benchcorpus.MakeSeekGECases() {
		goPat, err := pcre.Compile(ctx, cpol, tc.Pat, pcre.CompileConfig{UTF: true})
		if err != nil {
			b.Fatalf("pcre.Compile(%q): %v", tc.Pat, err)
		}
		dfa, ok := goPat.CompileAnchoredByteDFA(4096)
		if !ok {
			b.Fatalf("CompileAnchoredByteDFA(%q) returned false", tc.Pat)
		}
		re := regexp.MustCompile(tc.REPat)

		b.Run(tc.Name, func(b *testing.B) {
			b.Run("pcre-go-seek-ge", func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(totalBytes)
				b.ResetTimer()
				var lastStepped int
				for i := 0; i < b.N; i++ {
					got, stepped := benchcorpus.StepAnchoredByteDFASeekGE(dfa, dict)
					if got != tc.WantHits {
						b.Fatalf("SeekGE matches = %d, want %d", got, tc.WantHits)
					}
					lastStepped = stepped
				}
				skippedPct := float64(len(dict)-lastStepped) * 100.0 / float64(len(dict))
				b.ReportMetric(skippedPct, "skipped_%")
			})

			b.Run("go-regexp-full-scan", func(b *testing.B) {
				b.ReportAllocs()
				b.SetBytes(totalBytes)
				b.ResetTimer()
				for i := 0; i < b.N; i++ {
					got := 0
					for _, term := range dict {
						if re.Match(term) {
							got++
						}
					}
					if got != tc.WantHits {
						b.Fatalf("regexp matches = %d, want %d", got, tc.WantHits)
					}
				}
			})
		})
	}
}

func TestBenchmarkMatrixSuite(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	for _, wl := range makeAllBenchMatchWorkloads() {
		wl := wl
		t.Run(wl.name, func(t *testing.T) {
			wantMatch := !wl.wantNoMatch
			goPat, err := pcre.Compile(ctx, cpol, wl.pat, wl.goCfg)
			if err != nil {
				t.Fatalf("pcre.Compile failed: %v", err)
			}
			cPat, err := pcre2c.Compile([]byte(wl.pat), pcre2c.CompileConfig{Options: wl.cOpts})
			if err != nil {
				t.Fatalf("pcre2c.Compile failed: %v", err)
			}
			defer cPat.Close()

			goMCfg := wl.goMatchCfg
			cMCfg := pcre2c.MatchConfig{Options: wl.cMatchOpts}

			goMatch, ok, err := goPat.FindBytes(ctx, epol, wl.subject, goMCfg)
			if err != nil || ok != wantMatch {
				t.Fatalf("FindBytes failed: ok=%v want=%v err=%v", ok, wantMatch, err)
			}
			cRes := cPat.Match(wl.subject, cMCfg)
			if cRes.Matched != wantMatch {
				t.Fatalf("cPat.Match mismatch: matched=%v want=%v code=%d", cRes.Matched, wantMatch, cRes.ErrorCode)
			}
			if wantMatch {
				if goMatch.Span().Start < wl.minMatchStart {
					t.Fatalf("match start %d < minMatchStart %d (matched early in prefix?)", goMatch.Span().Start, wl.minMatchStart)
				}
				if len(cRes.Ovector) < goMatch.GroupCount() {
					t.Fatalf("cRes.Ovector len=%d < GroupCount=%d", len(cRes.Ovector), goMatch.GroupCount())
				}
				for g := 0; g < goMatch.GroupCount(); g++ {
					sp, gok := goMatch.Group(g)
					if !gok || !cRes.Ovector[g].Set || sp.Start != cRes.Ovector[g].Start || sp.End != cRes.Ovector[g].End {
						t.Fatalf("group %d mismatch Go=(%+v,%v) vs C=%+v", g, sp, gok, cRes.Ovector[g])
					}
				}
				if rc := cPat.MatchRepeatedC(wl.subject, cMCfg, 3); rc <= 0 {
					t.Fatalf("MatchRepeatedC returned %d, want > 0", rc)
				}
			} else {
				if cRes.ErrorCode != pcre2c.ErrorNoMatch {
					t.Fatalf("cPat.Match error=%d, want ErrorNoMatch", cRes.ErrorCode)
				}
				if rc := cPat.MatchRepeatedC(wl.subject, cMCfg, 3); rc != pcre2c.ErrorNoMatch {
					t.Fatalf("MatchRepeatedC returned %d, want ErrorNoMatch", rc)
				}
			}

			jitPat, err := pcre2c.Compile([]byte(wl.pat), pcre2c.CompileConfig{Options: wl.cOpts})
			if err != nil {
				t.Fatalf("JIT pcre2c.Compile failed: %v", err)
			}
			defer jitPat.Close()
			if err := jitPat.JITCompile(); err != nil {
				t.Fatalf("JITCompile failed: %v", err)
			}
			if wantMatch {
				if rc := jitPat.MatchRepeatedJITC(wl.subject, cMCfg, 3); rc <= 0 {
					t.Fatalf("MatchRepeatedJITC returned %d, want > 0", rc)
				}
			} else if rc := jitPat.MatchRepeatedJITC(wl.subject, cMCfg, 3); rc != pcre2c.ErrorNoMatch {
				t.Fatalf("MatchRepeatedJITC returned %d, want ErrorNoMatch", rc)
			}

			if wl.rePat != "" {
				re := regexp.MustCompile(wl.rePat)
				if !wantMatch {
					if loc := re.FindIndex(wl.subject); loc != nil {
						t.Fatalf("regexp unexpectedly matched at %v", loc)
					}
				} else if goPat.CaptureCount() > 0 {
					loc := re.FindSubmatchIndex(wl.subject)
					wantLen := goMatch.GroupCount() * 2
					if len(loc) != wantLen {
						t.Fatalf("regexp FindSubmatchIndex len=%d, want %d", len(loc), wantLen)
					}
					for g := 0; g < goMatch.GroupCount(); g++ {
						sp, gok := goMatch.Group(g)
						if !gok || loc[2*g] != sp.Start || loc[2*g+1] != sp.End {
							t.Fatalf("group %d regexp=[%d,%d] vs Go=(%+v, %v)", g, loc[2*g], loc[2*g+1], sp, gok)
						}
					}
				} else {
					loc := re.FindIndex(wl.subject)
					if loc == nil || loc[0] != goMatch.Span().Start || loc[1] != goMatch.Span().End {
						t.Fatalf("regexp span=%v vs Go=%+v", loc, goMatch.Span())
					}
				}
			}
		})
	}

	// Verify FindAllLong workload parity across baselines.
	longLogLines := benchcorpus.MakeLongLogLines()
	logLine := benchcorpus.MakeLogLine()
	longNeedle := benchcorpus.MakeLongNeedle()

	kvGoPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatKeyValNumbered, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(PatKeyValNumbered) failed: %v", err)
	}
	kvCPat, err := pcre2c.Compile([]byte(benchcorpus.PatKeyValNumbered), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("pcre2c.Compile(PatKeyValNumbered) failed: %v", err)
	}
	defer kvCPat.Close()
	kvJITPat, err := pcre2c.Compile([]byte(benchcorpus.PatKeyValNumbered), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("pcre2c.Compile(PatKeyValNumbered) for JIT failed: %v", err)
	}
	defer kvJITPat.Close()
	if err := kvJITPat.JITCompile(); err != nil {
		t.Fatalf("JITCompile(PatKeyValNumbered) failed: %v", err)
	}
	goAll, err := kvGoPat.FindAllBytes(ctx, epol, longLogLines, -1, pcre.MatchConfig{})
	if err != nil || len(goAll) != 80 {
		t.Fatalf("FindAllBytes(long) = (len=%d, err=%v), want 80", len(goAll), err)
	}
	cAll, err := kvCPat.MatchAll(longLogLines, pcre2c.MatchConfig{})
	if err != nil || len(cAll) != len(goAll) {
		t.Fatalf("cPat.MatchAll(long) = (len=%d, err=%v), want %d", len(cAll), err, len(goAll))
	}
	if rc := kvCPat.MatchAllRepeatedC(longLogLines, pcre2c.MatchConfig{}, 3); rc != len(goAll) {
		t.Fatalf("MatchAllRepeatedC(long) = %d, want %d", rc, len(goAll))
	}
	if rc := kvJITPat.MatchAllRepeatedJITC(longLogLines, pcre2c.MatchConfig{}, 3); rc != len(goAll) {
		t.Fatalf("MatchAllRepeatedJITC(long) = %d, want %d", rc, len(goAll))
	}
	kvRE := regexp.MustCompile(benchcorpus.PatKeyValNumbered)
	reAll := kvRE.FindAllSubmatchIndex(longLogLines, -1)
	if len(reAll) != len(goAll) {
		t.Fatalf("regexp.FindAllSubmatchIndex(long) len=%d, want %d", len(reAll), len(goAll))
	}
	iterCount := 0
	for m, err := range kvGoPat.AllBytes(ctx, epol, longLogLines, pcre.MatchConfig{}) {
		if err != nil {
			t.Fatalf("AllBytes(long) error at %d: %v", iterCount, err)
		}
		if iterCount >= len(goAll) {
			t.Fatalf("AllBytes(long) yielded extra match at index %d (span=%+v), want %d matches", iterCount, m.Span(), len(goAll))
		}
		if m.GroupCount() != goAll[iterCount].GroupCount() {
			t.Fatalf("AllBytes(long) match %d group count=%d, want %d", iterCount, m.GroupCount(), goAll[iterCount].GroupCount())
		}
		for g := 0; g < m.GroupCount(); g++ {
			gotSp, gotOK := m.Group(g)
			wantSp, wantOK := goAll[iterCount].Group(g)
			if gotOK != wantOK || gotSp != wantSp {
				t.Fatalf("AllBytes(long) match %d group %d = (%+v,%v), want (%+v,%v)", iterCount, g, gotSp, gotOK, wantSp, wantOK)
			}
		}
		iterCount++
	}
	if iterCount != len(goAll) {
		t.Fatalf("AllBytes(long) count=%d, want %d", iterCount, len(goAll))
	}
	for i := range goAll {
		wantGroups := goAll[i].GroupCount()
		if len(cAll[i].Ovector) < wantGroups {
			t.Fatalf("FindAllLong[%d] C ovector len=%d, want >= %d", i, len(cAll[i].Ovector), wantGroups)
		}
		if len(reAll[i]) != wantGroups*2 {
			t.Fatalf("FindAllLong[%d] regexp submatch len=%d, want %d", i, len(reAll[i]), wantGroups*2)
		}
		for g := 0; g < wantGroups; g++ {
			sp, ok := goAll[i].Group(g)
			if !ok || !cAll[i].Ovector[g].Set || sp.Start != cAll[i].Ovector[g].Start || sp.End != cAll[i].Ovector[g].End {
				t.Fatalf("FindAllLong[%d] group %d: Go=(%+v,%v) vs C=%+v", i, g, sp, ok, cAll[i].Ovector[g])
			}
			if sp.Start != reAll[i][2*g] || sp.End != reAll[i][2*g+1] {
				t.Fatalf("FindAllLong[%d] group %d: Go=%+v vs regexp=[%d,%d]", i, g, sp, reAll[i][2*g], reAll[i][2*g+1])
			}
		}
	}

	// Verify Substitute and Split workload parity across baselines.
	subGoPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatSubstituteSimple, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(PatSubstituteSimple) failed: %v", err)
	}
	subCPat, err := pcre2c.Compile([]byte(benchcorpus.PatSubstituteSimple), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("pcre2c.Compile(PatSubstituteSimple) failed: %v", err)
	}
	defer subCPat.Close()

	repl := []byte(benchcorpus.ReplBracketedMatch)
	cSub := subCPat.Substitute(logLine, repl, pcre2c.SubstituteConfig{
		MatchConfig: pcre2c.MatchConfig{Options: pcre2c.OptSubstituteGlobal},
	})
	if cSub.Count <= 0 {
		t.Fatalf("cPat.Substitute failed: count=%d err=%d", cSub.Count, cSub.ErrorCode)
	}
	goOut, goCount, err := subGoPat.SubstituteBytes(ctx, epol, logLine, repl, pcre.SubstituteConfig{
		Global: true,
	})
	if err != nil {
		t.Fatalf("SubstituteBytes failed: %v", err)
	}
	if goCount != cSub.Count || !bytes.Equal(goOut, cSub.Output) {
		t.Fatalf("Substitute mismatch: Go=(%d, %q) vs C=(%d, %q)", goCount, goOut, cSub.Count, cSub.Output)
	}
	if rc := subCPat.SubstituteRepeatedC(logLine, repl, pcre2c.SubstituteConfig{
		MatchConfig: pcre2c.MatchConfig{Options: pcre2c.OptSubstituteGlobal},
	}, 3); rc != cSub.Count {
		t.Fatalf("SubstituteRepeatedC returned %d, want %d", rc, cSub.Count)
	}
	parts, err := subGoPat.SplitBytes(ctx, epol, logLine, -1, pcre.MatchConfig{})
	if err != nil || len(parts) != cSub.Count+1 {
		t.Fatalf("SplitBytes returned %d parts (err=%v), want %d", len(parts), err, cSub.Count+1)
	}

	// Verify DFA workload and DFAMatchRepeatedC parity across baselines.
	dfaGoPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatDFA, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(PatDFA) failed: %v", err)
	}
	dfaCPat, err := pcre2c.Compile([]byte(benchcorpus.PatDFA), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("pcre2c.Compile(PatDFA) failed: %v", err)
	}
	defer dfaCPat.Close()

	goWS := pcre.NewDFAWorkspace(256)
	cWS := make([]int32, 256)
	cWS[0] = -1
	goDFARes, dfaOK, err := dfaGoPat.DFAMatchBytes(ctx, epol, longNeedle, pcre.DFAMatchConfig{
		Workspace: goWS,
	})
	if err != nil || !dfaOK || goDFARes.Count() <= 0 {
		t.Fatalf("DFAMatchBytes(PatDFA) failed: ok=%v count=%d err=%v", dfaOK, goDFARes.Count(), err)
	}
	cDFARes := dfaCPat.DFAMatch(longNeedle, pcre2c.MatchConfig{
		DFAWorkspace: cWS,
	})
	if !cDFARes.Matched || goDFARes.Overflow() || cDFARes.Count != goDFARes.Count() || len(cDFARes.Ovector) != goDFARes.Count() {
		t.Fatalf("DFA count mismatch: Go=(count=%d overflow=%v) vs C=(matched=%v count=%d ovec=%d)",
			goDFARes.Count(), goDFARes.Overflow(), cDFARes.Matched, cDFARes.Count, len(cDFARes.Ovector))
	}
	for i := 0; i < goDFARes.Count(); i++ {
		sp, _ := goDFARes.At(i)
		if sp.Start != cDFARes.Ovector[i].Start || sp.End != cDFARes.Ovector[i].End {
			t.Fatalf("DFA span[%d] mismatch: Go=%+v vs C=%+v", i, sp, cDFARes.Ovector[i])
		}
	}
	if rc := dfaCPat.DFAMatchRepeatedC(longNeedle, pcre2c.MatchConfig{
		DFAWorkspace: cWS,
	}, 3); rc != cDFARes.Count {
		t.Fatalf("DFAMatchRepeatedC returned %d, want %d", rc, cDFARes.Count)
	}
	dfaRE := regexp.MustCompile(benchcorpus.PatDFA)
	if loc := dfaRE.FindIndex(longNeedle); loc == nil || loc[0] != goDFARes.Span().Start || loc[1] != goDFARes.Span().End {
		t.Fatalf("DFA regexp FindIndex=%v, want %+v", loc, goDFARes.Span())
	}

	// Verify DFA partial + restart benchmark workload parity.
	partGoPat, err := pcre.Compile(ctx, cpol, benchcorpus.PatDFAPartial, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(PatDFAPartial) failed: %v", err)
	}
	partCPat, err := pcre2c.Compile([]byte(benchcorpus.PatDFAPartial), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("pcre2c.Compile(PatDFAPartial) failed: %v", err)
	}
	defer partCPat.Close()
	chunk1 := []byte(benchcorpus.DFAPartialChunk1)
	chunk2 := []byte(benchcorpus.DFAPartialChunk2)
	goP1, err := partGoPat.DFAPartialMatchBytes(ctx, epol, chunk1, pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: goWS,
	})
	if err != nil || goP1.Outcome() != pcre.PartialOutcomePartial {
		t.Fatalf("DFAPartialMatchBytes(chunk1) = (%v, %v), want PartialOutcomePartial", goP1.Outcome(), err)
	}
	cWS[0] = -1
	cP1 := partCPat.DFAMatch(chunk1, pcre2c.MatchConfig{
		Options:      pcre2c.OptPartialSoft,
		DFAWorkspace: cWS,
	})
	ps1, _ := goP1.PartialSpan()
	if !cP1.Partial || len(cP1.Ovector) == 0 || ps1.Start != cP1.Ovector[0].Start || ps1.End != cP1.Ovector[0].End {
		t.Fatalf("DFA partial span mismatch: Go=%+v vs C=%+v", ps1, cP1)
	}
	goR2, r2OK, err := partGoPat.DFAMatchBytes(ctx, epol, chunk2, pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: goWS,
	})
	if err != nil || !r2OK {
		t.Fatalf("DFAMatchBytes(Restart) failed: ok=%v err=%v", r2OK, err)
	}
	cR2 := partCPat.DFAMatch(chunk2, pcre2c.MatchConfig{
		Options:      pcre2c.OptDFARestart,
		DFAWorkspace: cWS,
	})
	if !cR2.Matched || goR2.Overflow() || cR2.Count != goR2.Count() || len(cR2.Ovector) != goR2.Count() {
		t.Fatalf("DFA restart count mismatch: Go=(count=%d spans=%+v) vs C=(matched=%v count=%d ovec=%+v)",
			goR2.Count(), goR2.Spans(), cR2.Matched, cR2.Count, cR2.Ovector)
	}
	for k := 0; k < goR2.Count(); k++ {
		gsp, ok := goR2.At(k)
		if !ok || gsp != pcre.NewSpan(cR2.Ovector[k].Start, cR2.Ovector[k].End) {
			t.Fatalf("DFA restart span[%d] mismatch: Go=(%+v, %v) vs C=%+v", k, gsp, ok, cR2.Ovector[k])
		}
	}

	// Verify ColumnarBatch2048, LinearFallbackReDoS, and AnchoredByteDFASeekGE cross-engine parity (+ 0 B/op targets).
	batchRows10, _, batchHits10 := benchcorpus.MakeColumnarBatch2048(10, false)
	batchRowsCase10, _, batchHitsCase10 := benchcorpus.MakeColumnarBatch2048(10, true)
	packedRows10 := pcre2c.PackBatch(batchRows10)
	packedRowsCase10 := pcre2c.PackBatch(batchRowsCase10)
	for _, bwl := range []struct {
		pat      string
		rows     [][]byte
		packed   pcre2c.BatchSubjects
		wantHits int
		captures bool
	}{
		{benchcorpus.PatBatchLiteral, batchRows10, packedRows10, batchHits10, false},
		{benchcorpus.PatBatchCaseless, batchRowsCase10, packedRowsCase10, batchHitsCase10, false},
		{benchcorpus.PatBatchAlt5, batchRows10, packedRows10, batchHits10, false},
		{benchcorpus.PatBatchCapture3, batchRows10, packedRows10, batchHits10, true},
	} {
		gP, err := pcre.Compile(ctx, cpol, bwl.pat, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q): %v", bwl.pat, err)
		}
		mP, err := gP.NewMatcher(epol, pcre.MatchConfig{NoUTFCheck: true})
		if err != nil {
			t.Fatalf("NewMatcher(%q): %v", bwl.pat, err)
		}
		cP, err := pcre2c.Compile([]byte(bwl.pat), pcre2c.CompileConfig{Options: pcre2c.OptUTF})
		if err != nil {
			t.Fatalf("pcre2c.Compile(%q): %v", bwl.pat, err)
		}
		jitP, err := pcre2c.Compile([]byte(bwl.pat), pcre2c.CompileConfig{Options: pcre2c.OptUTF})
		if err != nil {
			cP.Close()
			t.Fatalf("pcre2c.Compile(%q) for JIT: %v", bwl.pat, err)
		}
		if err := jitP.JITCompile(); err != nil {
			cP.Close()
			jitP.Close()
			t.Fatalf("JITCompile(%q): %v", bwl.pat, err)
		}
		reP := regexp.MustCompile(bwl.pat)
		hits := 0
		for _, row := range bwl.rows {
			if len(row) < 24 || len(row) > 120 {
				cP.Close()
				jitP.Close()
				t.Fatalf("row len %d outside [24, 120]", len(row))
			}
			cRes := cP.Match(row, pcre2c.MatchConfig{Options: pcre2c.OptNoUTFCheck})
			if bwl.captures {
				mRes, mOK, mErr := mP.FindBytes(ctx, row)
				loc := reP.FindSubmatchIndex(row)
				if mErr != nil || mOK != cRes.Matched || mOK != (loc != nil) {
					cP.Close()
					jitP.Close()
					t.Fatalf("capture batch mismatch on %q", bwl.pat)
				}
				if mOK {
					hits++
					for g := 0; g < mRes.GroupCount(); g++ {
						sp, _ := mRes.Group(g)
						if sp.Start != cRes.Ovector[g].Start || sp.End != cRes.Ovector[g].End || sp.Start != loc[2*g] || sp.End != loc[2*g+1] {
							cP.Close()
							jitP.Close()
							t.Fatalf("capture group %d mismatch on %q", g, bwl.pat)
						}
					}
				}
			} else {
				mOK, mErr := mP.MatchesBytes(ctx, row)
				reOK := reP.Match(row)
				if mErr != nil || mOK != cRes.Matched || mOK != reOK {
					cP.Close()
					jitP.Close()
					t.Fatalf("boolean batch mismatch on %q", bwl.pat)
				}
				if mOK {
					hits++
				}
			}
		}
		cLoopHits := cP.MatchBatchRepeatedC(bwl.packed, pcre2c.MatchConfig{Options: pcre2c.OptNoUTFCheck}, 2)
		jitHits := jitP.MatchBatchRepeatedJITC(bwl.packed, pcre2c.MatchConfig{Options: pcre2c.OptNoUTFCheck}, 2)
		cP.Close()
		jitP.Close()
		if hits != bwl.wantHits || cLoopHits != bwl.wantHits || jitHits != bwl.wantHits {
			t.Fatalf("batch %q hits = (go=%d, cLoop=%d, jit=%d), want %d", bwl.pat, hits, cLoopHits, jitHits, bwl.wantHits)
		}
		if allocs := testing.AllocsPerRun(5, func() {
			if bwl.captures {
				for _, row := range bwl.rows {
					_, _, _ = mP.FindBytes(ctx, row)
				}
			} else {
				for _, row := range bwl.rows {
					_, _ = mP.MatchesBytes(ctx, row)
				}
			}
		}); allocs != 0 {
			t.Fatalf("batch %q Matcher allocs = %v, want 0", bwl.pat, allocs)
		}
	}

	tightPol, err := benchcorpus.NewTightReDoSExecPolicy()
	if err != nil {
		t.Fatalf("NewTightReDoSExecPolicy: %v", err)
	}
	for _, rwl := range benchcorpus.MakeReDoSCases() {
		gR, err := pcre.Compile(ctx, cpol, rwl.Pat, rwl.Cfg)
		if err != nil {
			t.Fatalf("Compile(%q): %v", rwl.Pat, err)
		}
		mR, err := gR.NewMatcher(tightPol, pcre.MatchConfig{NoUTFCheck: true, LinearFallback: true})
		if err != nil {
			t.Fatalf("NewMatcher(%q): %v", rwl.Pat, err)
		}
		reR := regexp.MustCompile(rwl.Pat)
		for _, sz := range benchcorpus.MakeReDoSSizes() {
			subj := benchcorpus.MakeReDoSSubject(sz.Size, rwl.Term)
			_, errNoFB := gR.MatchesBytes(ctx, tightPol, subj, pcre.MatchConfig{NoUTFCheck: true})
			var limErr *pcre.LimitError
			if !errors.As(errNoFB, &limErr) || limErr.Kind != pcre.LimitWork {
				t.Fatalf("expected LimitWork without LinearFallback on %q (%dB), got %v", rwl.Pat, sz.Size, errNoFB)
			}
			mOK, mErr := mR.MatchesBytes(ctx, subj)
			reOK := reR.Match(subj)
			if mErr != nil || mOK || reOK {
				t.Fatalf("ReDoS(%q, %dB): Matcher=(%v,%v) regexp=%v", rwl.Pat, sz.Size, mOK, mErr, reOK)
			}
			if allocs := testing.AllocsPerRun(5, func() {
				_, _ = mR.MatchesBytes(ctx, subj)
			}); allocs != 0 {
				t.Fatalf("ReDoS(%q, %dB) Matcher allocs = %v, want 0", rwl.Pat, sz.Size, allocs)
			}
		}
	}

	dict32K, _ := benchcorpus.MakeSortedUTF8Dict32K()
	for _, swl := range benchcorpus.MakeSeekGECases() {
		gS, err := pcre.Compile(ctx, cpol, swl.Pat, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q): %v", swl.Pat, err)
		}
		dfa, ok := gS.CompileAnchoredByteDFA(4096)
		if !ok {
			t.Fatalf("CompileAnchoredByteDFA(%q) = false", swl.Pat)
		}
		reS := regexp.MustCompile(swl.REPat)
		gotMatches, stepped := benchcorpus.StepAnchoredByteDFASeekGE(dfa, dict32K)
		if gotMatches != swl.WantHits {
			t.Fatalf("SeekGE(%q) = %d, want %d", swl.Pat, gotMatches, swl.WantHits)
		}
		if swl.ExpectSkip && stepped >= len(dict32K)/2 {
			t.Fatalf("SeekGE(%q) stepped %d/%d, expected >50%% skipped", swl.Pat, stepped, len(dict32K))
		}
		if allocs := testing.AllocsPerRun(5, func() {
			_, _ = benchcorpus.StepAnchoredByteDFASeekGE(dfa, dict32K)
		}); allocs != 0 {
			t.Fatalf("SeekGE(%q) allocs = %v, want 0", swl.Pat, allocs)
		}
		reHits := 0
		for _, term := range dict32K {
			if reS.Match(term) {
				reHits++
			}
		}
		if reHits != gotMatches {
			t.Fatalf("SeekGE(%q) = %d vs regexp = %d", swl.Pat, gotMatches, reHits)
		}
	}

	// Verify root benchmark suite completeness against ../benchmark_test.go,
	// that ephemeral benchmark/profile directories are gitignored, and that no
	// raw benchmark recordings are committed under ../benchmarks
	// (REQ-verify-benchmark-matrix).
	gitignoreBytes, err := os.ReadFile(filepath.Join("..", ".gitignore"))
	if err != nil {
		t.Fatalf("read ../.gitignore: %v", err)
	}
	benchmarkTestSrc, err := os.ReadFile(filepath.Join("..", "benchmark_test.go"))
	if err != nil {
		t.Fatalf("read ../benchmark_test.go: %v", err)
	}
	if _, err := os.Stat(filepath.Join("..", "benchmarks")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("unexpected ../benchmarks directory in root module (err=%v); keep benchmark artifacts untracked", err)
	}
	if err := validateRootBenchmarkSuite(gitignoreBytes, benchmarkTestSrc); err != nil {
		t.Fatalf("root benchmark suite hygiene check failed: %v", err)
	}
	// Negative controls ensure the validator rejects missing .gitignore rules,
	// missing required benchmark families, and dynamic b.Run names for the
	// right reason.
	if err := validateRootBenchmarkSuite([]byte("# no bench/profiles rules\n"), benchmarkTestSrc); err == nil || !strings.Contains(err.Error(), ".bench/") || !strings.Contains(err.Error(), ".profiles/") {
		t.Fatalf("validateRootBenchmarkSuite missing both .bench/ and .profiles/: got %v", err)
	}
	if err := validateRootBenchmarkSuite([]byte(".profiles/\n"), benchmarkTestSrc); err == nil || !strings.Contains(err.Error(), ".bench/") {
		t.Fatalf("validateRootBenchmarkSuite missing .bench/: got %v", err)
	}
	if err := validateRootBenchmarkSuite([]byte(".bench/\n"), benchmarkTestSrc); err == nil || !strings.Contains(err.Error(), ".profiles/") {
		t.Fatalf("validateRootBenchmarkSuite missing .profiles/: got %v", err)
	}
	if err := validateRootBenchmarkSuite(gitignoreBytes, []byte("package pcre_test\nimport \"testing\"\nfunc BenchmarkCompile(b *testing.B) {}\n")); err == nil || !strings.Contains(err.Error(), "missing required benchmark suite") {
		t.Fatalf("validateRootBenchmarkSuite incomplete benchmark suite: got %v", err)
	}
	dynamicRunSrc := append(append([]byte(nil), benchmarkTestSrc...), []byte(`
func BenchmarkDynamic(b *testing.B) {
	name := "Sub"
	b.Run(name, func(b *testing.B) {})
}
`)...)
	if err := validateRootBenchmarkSuite(gitignoreBytes, dynamicRunSrc); err == nil || !strings.Contains(err.Error(), "non-literal") {
		t.Fatalf("validateRootBenchmarkSuite non-literal b.Run sub-benchmark name: got %v", err)
	}
}

var requiredRootBenchmarks = []string{
	"BenchmarkCompile",
	"BenchmarkLiteralPrefilter",
	"BenchmarkClassQuantifier",
	"BenchmarkMultiGroupCapture",
	"BenchmarkUTF8UCPScan",
	"BenchmarkPCRE2Constructs",
	"BenchmarkDFA",
	"BenchmarkSubstituteSplit",
	"BenchmarkColumnarBatch2048",
	"BenchmarkLinearFallbackReDoS",
	"BenchmarkAnchoredByteDFASeekGE",
}

func validateRootBenchmarkSuite(gitignoreBytes, benchmarkTestSrc []byte) error {
	ignoresBench := false
	ignoresProfiles := false
	for _, rawLine := range strings.Split(string(gitignoreBytes), "\n") {
		switch strings.TrimSpace(rawLine) {
		case ".bench/", "/.bench/":
			ignoresBench = true
		case ".profiles/", "/.profiles/":
			ignoresProfiles = true
		}
	}
	if !ignoresBench || !ignoresProfiles {
		return fmt.Errorf("root .gitignore must ignore both .bench/ and .profiles/")
	}

	declared, err := parseExpectedRootBenchmarks(benchmarkTestSrc)
	if err != nil {
		return err
	}
	for _, name := range requiredRootBenchmarks {
		if len(declared[name]) == 0 {
			return fmt.Errorf("benchmark_test.go missing required benchmark suite %s", name)
		}
	}
	return nil
}

func parseExpectedRootBenchmarks(benchmarkTestSrc []byte) (map[string][]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "benchmark_test.go", benchmarkTestSrc, 0)
	if err != nil {
		return nil, fmt.Errorf("parse benchmark_test.go: %w", err)
	}
	expected := make(map[string][]string)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || !isGoBenchmarkName(fn.Name.Name) {
			continue
		}
		bParam, ok := extractTestingBParam(fn.Type)
		if !ok || fn.Body == nil {
			return nil, fmt.Errorf("benchmark_test.go: %s does not have signature func(*testing.B)", fn.Name.Name)
		}
		subs, err := collectBenchmarkSubRuns(fn.Body, bParam, "")
		if err != nil {
			return nil, fmt.Errorf("benchmark_test.go: %s: %w", fn.Name.Name, err)
		}
		if len(subs) == 0 {
			subs = []string{""}
		}
		expected[fn.Name.Name] = subs
	}
	if len(expected) == 0 {
		return nil, fmt.Errorf("benchmark_test.go declares no Benchmark* functions")
	}
	return expected, nil
}

func isGoBenchmarkName(name string) bool {
	if !strings.HasPrefix(name, "Benchmark") {
		return false
	}
	if len(name) == len("Benchmark") {
		return true
	}
	ch := name[len("Benchmark")]
	return ch < 'a' || ch > 'z'
}

func extractTestingBParam(ft *ast.FuncType) (string, bool) {
	if ft == nil || (ft.TypeParams != nil && ft.TypeParams.NumFields() != 0) || (ft.Results != nil && ft.Results.NumFields() != 0) {
		return "", false
	}
	if ft.Params == nil || len(ft.Params.List) != 1 || len(ft.Params.List[0].Names) > 1 {
		return "", false
	}
	star, ok := ft.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return "", false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "B" {
		return "", false
	}
	pkgIdent, ok := sel.X.(*ast.Ident)
	if !ok || pkgIdent.Name != "testing" {
		return "", false
	}
	if len(ft.Params.List[0].Names) == 0 || ft.Params.List[0].Names[0].Name == "_" {
		return "", true
	}
	return ft.Params.List[0].Names[0].Name, true
}

func collectBenchmarkSubRuns(body *ast.BlockStmt, bParam, prefix string) ([]string, error) {
	if body == nil || bParam == "" {
		return nil, nil
	}
	var subs []string
	seenAtScope := make(map[string]struct{})
	var walkErr error
	ast.Inspect(body, func(n ast.Node) bool {
		if walkErr != nil || n == nil {
			return false
		}
		switch node := n.(type) {
		case *ast.CallExpr:
			sel, ok := node.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "Run" {
				return true
			}
			recvIdent, ok := sel.X.(*ast.Ident)
			if !ok || recvIdent.Name != bParam {
				return true
			}
			if len(node.Args) != 2 {
				walkErr = fmt.Errorf("unexpected %s.Run arity %d", bParam, len(node.Args))
				return false
			}
			lit, ok := node.Args[0].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				walkErr = fmt.Errorf("non-literal %s.Run sub-benchmark name", bParam)
				return false
			}
			subName, err := strconv.Unquote(lit.Value)
			if err != nil || subName == "" {
				walkErr = fmt.Errorf("invalid %s.Run sub-benchmark literal %s", bParam, lit.Value)
				return false
			}
			if _, dup := seenAtScope[subName]; dup {
				walkErr = fmt.Errorf("duplicate %s.Run sub-benchmark name %q", bParam, subName)
				return false
			}
			seenAtScope[subName] = struct{}{}
			fullSub := subName
			if prefix != "" {
				fullSub = prefix + "/" + subName
			}
			fnLit, ok := node.Args[1].(*ast.FuncLit)
			if !ok {
				walkErr = fmt.Errorf("%s.Run(%q) callback must be an inline func(*testing.B)", bParam, subName)
				return false
			}
			innerParam, ok := extractTestingBParam(fnLit.Type)
			if !ok {
				walkErr = fmt.Errorf("%s.Run(%q) callback does not have signature func(*testing.B)", bParam, subName)
				return false
			}
			nested, err := collectBenchmarkSubRuns(fnLit.Body, innerParam, fullSub)
			if err != nil {
				walkErr = err
				return false
			}
			if len(nested) > 0 {
				subs = append(subs, nested...)
			} else {
				subs = append(subs, fullSub)
			}
			return false
		case *ast.FuncLit:
			return !funcLitShadowsIdent(node.Type, bParam)
		}
		return true
	})
	if walkErr != nil {
		return nil, walkErr
	}
	return subs, nil
}

func funcLitShadowsIdent(ft *ast.FuncType, ident string) bool {
	if ft == nil {
		return false
	}
	for _, list := range []*ast.FieldList{ft.Params, ft.Results} {
		if list == nil {
			continue
		}
		for _, f := range list.List {
			for _, n := range f.Names {
				if n.Name == ident {
					return true
				}
			}
		}
	}
	return false
}
