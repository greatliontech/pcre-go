package pcre

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestLinearFallbackReDoSAndEquivalence(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	defPol := DefaultExecPolicy()
	tightWorkPol, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](16000),
		MaxDepth:       BoundedLimit[uint64](10000),
		MaxMemoryBytes: BoundedLimit[uint64](8 << 20),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy: %v", err)
	}

	t.Run("ReDoSNonMatchingLinearCompletionAndZeroAllocs", func(t *testing.T) {
		patterns := []struct {
			name   string
			pat    string
			cfg    CompileConfig
			rep    byte
			suffix string
		}{
			{name: "nested_plus", pat: `(a+)+b`, cfg: CompileConfig{UTF: true}, rep: 'a', suffix: "#b"},
			{name: "nested_class_star", pat: `([a-zA-Z]+)*!`, cfg: CompileConfig{UTF: true, NoStartOptimize: true}, rep: 'a', suffix: ""},
			{name: "nested_class_star_anchored", pat: `^([a-zA-Z]+)*!`, cfg: CompileConfig{UTF: true}, rep: 'a', suffix: "#!"},
			{name: "nested_class_range_unbounded", pat: `([a-z]{3,})+!`, cfg: CompileConfig{UTF: true}, rep: 'a', suffix: "#!"},
			{name: "nested_type_plus", pat: `(\d+)+z`, cfg: CompileConfig{UTF: true}, rep: '7', suffix: "#z"},
			{name: "overlapping_alt_plus", pat: `(a|aa)+b`, cfg: CompileConfig{UTF: true}, rep: 'a', suffix: "#b"},
			{name: "dotstar_24_z", pat: `(.*a){24}z`, cfg: CompileConfig{UTF: true, NoStartOptimize: true}, rep: 'a', suffix: ""},
			{name: "capturing_nested_plus", pat: `((a+)+)b`, cfg: CompileConfig{UTF: true}, rep: 'a', suffix: "#b"},
			{name: "named_capturing_alt", pat: `(?P<outer>(a|aa)+)b`, cfg: CompileConfig{UTF: true}, rep: 'a', suffix: "#b"},
			{name: "lookahead_redos", pat: `(?=a+)(a+)+b`, cfg: CompileConfig{UTF: true}, rep: 'a', suffix: "#b"},
			{name: "unambiguous_atomic_prefix", pat: `(?>x+)(a+)+b`, cfg: CompileConfig{UTF: true}, rep: 'a', suffix: "#b"},
			{name: "delayed_once_branches", pat: `(?:(?>aaa)|(?>aaa))+b`, cfg: CompileConfig{UTF: true}, rep: 'a', suffix: "#b"},
		}

		sizes := []int{64, 512, 4096}
		for _, tc := range patterns {
			t.Run(tc.name, func(t *testing.T) {
				pat, err := Compile(ctx, cpol, tc.pat, tc.cfg)
				if err != nil {
					t.Fatalf("Compile(%q): %v", tc.pat, err)
				}
				if !pat.dfaFallbackEligible {
					t.Fatalf("expected dfaFallbackEligible == true")
				}

				matcher, err := pat.NewMatcher(defPol, MatchConfig{NoUTFCheck: true, LinearFallback: true})
				if err != nil {
					t.Fatalf("NewMatcher: %v", err)
				}

				for _, sz := range sizes {
					var base []byte
					if tc.name == "unambiguous_atomic_prefix" {
						base = append([]byte("xxxx"), bytes.Repeat([]byte{tc.rep}, sz)...)
					} else {
						base = bytes.Repeat([]byte{tc.rep}, sz)
					}
					subjReqDefeat := append(append([]byte(nil), base...), tc.suffix...)

					// Without LinearFallback, tightWorkPol hits LimitWork on >= 64B pathological input.
					if sz == 64 {
						_, errNoFB := pat.MatchesBytes(ctx, tightWorkPol, subjReqDefeat, MatchConfig{NoUTFCheck: true})
						var limErr *LimitError
						if !errors.As(errNoFB, &limErr) || limErr.Kind != LimitWork {
							t.Fatalf("(64B without fallback): err = %v, want LimitWork", errNoFB)
						}
					}

					for _, subj := range [][]byte{base, subjReqDefeat} {
						subjStr := string(subj)
						// With LinearFallback, both tightWorkPol and defPol complete cleanly with (false, nil).
						for _, pol := range []ExecPolicy{tightWorkPol, defPol} {
							okB, errB := pat.MatchesBytes(ctx, pol, subj, MatchConfig{NoUTFCheck: true, LinearFallback: true})
							if errB != nil || okB {
								t.Fatalf("(%dB MatchesBytes): got (%v, %v), want (false, nil)", sz, okB, errB)
							}
							okS, errS := pat.Matches(ctx, pol, subjStr, MatchConfig{NoUTFCheck: true, LinearFallback: true})
							if errS != nil || okS {
								t.Fatalf("(%dB Matches): got (%v, %v), want (false, nil)", sz, okS, errS)
							}
							_, fOK, fErr := pat.FindBytes(ctx, pol, subj, MatchConfig{NoUTFCheck: true, LinearFallback: true})
							if fErr != nil || fOK {
								t.Fatalf("(%dB FindBytes): got (%v, %v), want (false, nil)", sz, fOK, fErr)
							}
						}

						mOK, mErr := matcher.MatchesBytes(ctx, subj)
						if mErr != nil || mOK {
							t.Fatalf("(%dB Matcher.MatchesBytes): got (%v, %v), want (false, nil)", sz, mOK, mErr)
						}
						_, mfOK, mfErr := matcher.FindBytes(ctx, subj)
						if mfErr != nil || mfOK {
							t.Fatalf("(%dB Matcher.FindBytes): got (%v, %v), want (false, nil)", sz, mfOK, mfErr)
						}
					}
				}

				// Verify 0 B/op on reusable Matcher even under -race (proving zero sync.Pool traffic and zero heap allocs,
				// including lookahead RWS reuse!). Pooled Pattern.MatchesBytes 0-alloc check lives in result_allocation_norace_test.go.
				probe := append(bytes.Repeat([]byte{tc.rep}, 64), tc.suffix...)
				if tc.name == "unambiguous_atomic_prefix" {
					probe = append([]byte("xxxx"), probe...)
				}
				allocsMatcher := testing.AllocsPerRun(10, func() {
					ok, err := matcher.MatchesBytes(ctx, probe)
					if err != nil || ok {
						t.Fatalf("unexpected (%v, %v)", ok, err)
					}
					_, fok, ferr := matcher.FindBytes(ctx, probe)
					if ferr != nil || fok {
						t.Fatalf("unexpected FindBytes (%v, %v)", fok, ferr)
					}
				})
				if allocsMatcher != 0 {
					t.Fatalf("Matcher(LinearFallback) allocs = %v, want 0", allocsMatcher)
				}
			})
		}
	})

	t.Run("MatchingPathologicalAndPerlLeftmostDisambiguation", func(t *testing.T) {
		// 1. CaptureCount == 0 with unique match end at startPos: direct DFA span extraction in O(N).
		patNoCap, err := Compile(ctx, cpol, `(?:a+)+b|a+c`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		subjC := strings.Repeat("a", 1024) + "c"
		mNoCap, ok, err := patNoCap.Find(ctx, tightWorkPol, subjC, MatchConfig{LinearFallback: true})
		if err != nil || !ok || mNoCap.Span() != NewSpan(0, 1025) {
			t.Fatalf("Find((?:a+)+b|a+c) = (%v, %v, %v), want [0, 1025)", mNoCap.Span(), ok, err)
		}

		// 2. CaptureCount > 0 after non-matching pathological prefix: DFA skips prefix in O(N),
		// then anchored VM extracts exact captures at winning startPos.
		patCap, err := Compile(ctx, cpol, `((a+)+)b`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		subjPrefixThenHit := strings.Repeat("a", 128) + " " + "aaab!"
		mCap, ok, err := patCap.Find(ctx, tightWorkPol, subjPrefixThenHit, MatchConfig{LinearFallback: true})
		if err != nil || !ok {
			t.Fatalf("Find(((a+)+)b) = (%v, %v), want match", ok, err)
		}
		if mCap.Span() != NewSpan(129, 133) {
			t.Fatalf("Span = %v, want [129, 133)", mCap.Span())
		}
		if g1, set := mCap.Group(1); !set || g1 != NewSpan(129, 132) {
			t.Fatalf("Group(1) = (%v, %v), want ([129, 132), true)", g1, set)
		}
		if g2, set := mCap.Group(2); !set || g2 != NewSpan(129, 132) {
			t.Fatalf("Group(2) = (%v, %v), want ([129, 132), true)", g2, set)
		}

		// 3. Perl leftmost-first vs DFA longest when >= 2 match lengths exist at startPos and CaptureCount == 0:
		// (?:ab?a?)+ on "aaba" matches [0, 2) ("aa") in Perl, whereas DFA longest is [0, 4) ("aaba").
		// Prepend 6000 'x' bytes with NoStartOptimize so Phase 1 exceeds 4096 steps and triggers DFA fallback!
		patAmbig, err := Compile(ctx, cpol, `(?:ab?a?)+`, CompileConfig{UTF: true, NoStartOptimize: true})
		if err != nil {
			t.Fatalf("Compile((?:ab?a?)+): %v", err)
		}
		subjAmbig := strings.Repeat("x", 6000) + "aaba"
		wantAmbig, wantOK, err := patAmbig.Find(ctx, defPol, subjAmbig, MatchConfig{})
		if err != nil || !wantOK || wantAmbig.Span() != NewSpan(6000, 6002) {
			t.Fatalf("baseline Perl Find((?:ab?a?)+) = (%v, %v, %v), want [6000, 6002)", wantAmbig.Span(), wantOK, err)
		}
		gotAmbig, gotOK, err := patAmbig.Find(ctx, defPol, subjAmbig, MatchConfig{LinearFallback: true})
		if err != nil || !gotOK || gotAmbig.Span() != wantAmbig.Span() {
			t.Fatalf("LinearFallback Find((?:ab?a?)+) = (%v, %v, %v), want %v", gotAmbig.Span(), gotOK, err, wantAmbig.Span())
		}

		// 4. Ordered-branch atomic group (?>a|ab)c is excluded from DFA fallback so "...abc" returns false (Perl), not true (DFA),
		// even when a pathological prefix exceeds 4096 VM steps.
		patOrdAtomic, err := Compile(ctx, cpol, `(?:x+)+y|(?>a|ab)c`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if patOrdAtomic.dfaFallbackEligible {
			t.Fatal("expected dfaFallbackEligible == false on ordered-branch (?>a|ab)c")
		}
		if ok, err := patOrdAtomic.Matches(ctx, defPol, strings.Repeat("x", 16)+"abc", MatchConfig{LinearFallback: true}); err != nil || ok {
			t.Fatalf("Matches((?>a|ab)c, \"...abc\") = (%v, %v), want (false, nil)", ok, err)
		}

		// 5. Unambiguous multi-item atomic group (?>za+)b with NoAutoPossess (emits dfaOpOnce + dfaOpPlus)
		// when Phase 1 exceeds 4096 steps: Matches must NOT pass dfaMatchShortest into rlevel > 1 dfaOpOnce!
		patOnceGreedy, err := Compile(ctx, cpol, `(?:x+)+y|(?>za+)b`, CompileConfig{UTF: true, NoStartOptimize: true, NoAutoPossess: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if !patOnceGreedy.dfaFallbackEligible {
			t.Fatalf("expected eligible=true")
		}
		subjOnce := strings.Repeat("x", 64) + "zaab"
		if ok, err := patOnceGreedy.Matches(ctx, defPol, subjOnce, MatchConfig{LinearFallback: true}); err != nil || !ok {
			t.Fatalf("Matches((?>za+)b after ReDoS prefix) = (%v, %v), want (true, nil)", ok, err)
		}

		// 6. \G and NotEmptyAtStart semantics preserved when DFA finds a match at winStart > StartOffset.
		patStartG, err := Compile(ctx, cpol, `\G_never|(?:a+)+b|(c*)`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(\\G): %v", err)
		}
		subjStartG := strings.Repeat("a", 12) + " "
		// At StartOffset=0 with NotEmptyAtStart: pos=0 fails (no _never, no b, and c* is empty at StartOffset=0!),
		// so Phase 1 exceeds 4096 steps at pos=0, DFA finds winStart=1, and anchored VM extracts empty (c*) at pos=1!
		mG, okG, errG := patStartG.Find(ctx, defPol, subjStartG, MatchConfig{NotEmptyAtStart: true, LinearFallback: true})
		wantMG, wantOKG, wantErrG := patStartG.Find(ctx, defPol, subjStartG, MatchConfig{NotEmptyAtStart: true})
		if errG != nil || wantErrG != nil || okG != wantOKG || mG.Span() != wantMG.Span() {
			t.Fatalf("LinearFallback(\\G + NotEmptyAtStart) = (%v, %v, %v), want (%v, %v, %v)",
				mG.Span(), okG, errG, wantMG.Span(), wantOKG, wantErrG)
		}

		// 7. Dynamic workspace growth when active DFA states exceed DefaultDFAWorkspaceStates (256 states),
		// never leaking RuntimeErrorDFAWSSize.
		patWideDFA, err := Compile(ctx, cpol, `(?:.*a){300}z`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(wide DFA): %v", err)
		}
		wideMatcher, err := patWideDFA.NewMatcher(defPol, MatchConfig{LinearFallback: true})
		if err != nil {
			t.Fatalf("NewMatcher(wide): %v", err)
		}
		subjWide := strings.Repeat("a", 340)
		if ok, err := wideMatcher.Matches(ctx, subjWide); err != nil || ok {
			t.Fatalf("wideMatcher.Matches = (%v, %v), want (false, nil)", ok, err)
		}

		// 8. Iterator / FindAll / Split with LinearFallback: true across multiple pathological segments (non-zero prior startWork)!
		patSep, err := Compile(ctx, cpol, `(?:,+)+;`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(sep): %v", err)
		}
		subjSplit := "alpha" + strings.Repeat(",", 80) + " beta,;" + strings.Repeat(",", 80) + " gamma,;delta"
		parts, err := patSep.Split(ctx, tightWorkPol, subjSplit, -1, MatchConfig{LinearFallback: true})
		if err != nil || len(parts) != 3 ||
			parts[0] != "alpha"+strings.Repeat(",", 80)+" beta" ||
			parts[1] != strings.Repeat(",", 80)+" gamma" ||
			parts[2] != "delta" {
			t.Fatalf("Split(LinearFallback) = (%q, %v), want 3 fields", parts, err)
		}
		allMatches, err := patSep.FindAll(ctx, tightWorkPol, subjSplit, -1, MatchConfig{LinearFallback: true})
		if err != nil || len(allMatches) != 2 {
			t.Fatalf("FindAll(LinearFallback) = (len=%d, err=%v), want (2, nil)", len(allMatches), err)
		}

		// 9. Nested subpattern boundary parity (\G, NotEmpty/NotEmptyAtStart, EndAnchored) under LinearFallback.
		patNestedSOM, err := Compile(ctx, cpol, `(?:x+)+y|(?=\Ga)a`, CompileConfig{UTF: true, NoStartOptimize: true})
		if err != nil {
			t.Fatalf("Compile(nested \\G): %v", err)
		}
		subjNestedSOM := strings.Repeat("x", 80) + "a"
		if ok, err := patNestedSOM.Matches(ctx, defPol, subjNestedSOM, MatchConfig{LinearFallback: true}); err != nil || ok {
			t.Fatalf("nested \\G inside lookahead at offset 80 = (%v, %v), want (false, nil)", ok, err)
		}

		patNestedNotEmpty, err := Compile(ctx, cpol, `(?:x+)+y|(?!$)|z`, CompileConfig{UTF: true, NoStartOptimize: true})
		if err != nil {
			t.Fatalf("Compile(nested NotEmptyAtStart): %v", err)
		}
		// At end of subject (StartOffset == len), $ matches empty inside (?!$), so (?!$) is FALSE even with NotEmptyAtStart!
		subjNestedNE := strings.Repeat("x", 80)
		if ok, err := patNestedNotEmpty.Matches(ctx, defPol, subjNestedNE, MatchConfig{
			StartOffset:     0,
			NotEmpty:        true,
			NotEmptyAtStart: true,
			LinearFallback:  true,
		}); err != nil || ok {
			t.Fatalf("nested (?!$) under NotEmpty/NotEmptyAtStart = (%v, %v), want (false, nil)", ok, err)
		}
		// Empty atomic prefix (?>a?)b is overall 1-byte non-empty on "b" even under NotEmpty: true.
		patEmptyOnce, err := Compile(ctx, cpol, `(?:x+)+y|(?>a?)b`, CompileConfig{UTF: true, NoStartOptimize: true})
		if err != nil {
			t.Fatalf("Compile(empty once): %v", err)
		}
		if ok, err := patEmptyOnce.Matches(ctx, defPol, strings.Repeat("x", 80)+"b", MatchConfig{
			NotEmpty:       true,
			LinearFallback: true,
		}); err != nil || !ok {
			t.Fatalf("(?>a?)b under NotEmpty = (%v, %v), want (true, nil)", ok, err)
		}

		// EndAnchored: dead longer branch ..z advancing ptr to endSubject must NOT validate shorter non-end-anchored match!
		patEndAnchFalse, err := Compile(ctx, cpol, `(?:x+)+y|a|..z`, CompileConfig{UTF: true, NoStartOptimize: true})
		if err != nil {
			t.Fatalf("Compile(EndAnchored false): %v", err)
		}
		if ok, err := patEndAnchFalse.Matches(ctx, defPol, strings.Repeat("x", 80)+"au", MatchConfig{
			EndAnchored:    true,
			LinearFallback: true,
		}); err != nil || ok {
			t.Fatalf("EndAnchored a|..z on ...au = (%v, %v), want (false, nil)", ok, err)
		}
		// EndAnchored with inner lookahead (?=a)ab finishing before endSubject inside rlevel > 1 must STILL match "ab" at end!
		patEndAnchLA, err := Compile(ctx, cpol, `(?:x+)+y|(?=a)ab`, CompileConfig{UTF: true, NoStartOptimize: true})
		if err != nil {
			t.Fatalf("Compile(EndAnchored lookahead): %v", err)
		}
		mEndLA, okEndLA, errEndLA := patEndAnchLA.Find(ctx, defPol, strings.Repeat("x", 80)+"ab", MatchConfig{
			EndAnchored:    true,
			LinearFallback: true,
		})
		if errEndLA != nil || !okEndLA || mEndLA.Span() != NewSpan(80, 82) {
			t.Fatalf("EndAnchored (?=a)ab = (%v, %v, %v), want [80, 82)", mEndLA.Span(), okEndLA, errEndLA)
		}

		// Leftmost-start priority in Thompson unanchored DFA (both captureless and capturing!):
		// later-starting shorter branch "b" finishes at 82 while earlier-starting longer branch "a..z" is still in flight until 84; [80, 84) must win!
		patLeftmost, err := Compile(ctx, cpol, `(?:x+)+y|a..z|b`, CompileConfig{UTF: true, NoStartOptimize: true})
		if err != nil {
			t.Fatalf("Compile(leftmost): %v", err)
		}
		mLeft, okLeft, errLeft := patLeftmost.Find(ctx, defPol, strings.Repeat("x", 80)+"abqz", MatchConfig{LinearFallback: true})
		if errLeft != nil || !okLeft || mLeft.Span() != NewSpan(80, 84) {
			t.Fatalf("Thompson leftmost Find = (%v, %v, %v), want [80, 84)", mLeft.Span(), okLeft, errLeft)
		}
		patLeftmostCap, err := Compile(ctx, cpol, `(?:x+)+y|(a..z)|(b)`, CompileConfig{UTF: true, NoStartOptimize: true})
		if err != nil {
			t.Fatalf("Compile(leftmostCap): %v", err)
		}
		mLeftCap, okLeftCap, errLeftCap := patLeftmostCap.Find(ctx, defPol, strings.Repeat("x", 80)+"abqz", MatchConfig{LinearFallback: true})
		if errLeftCap != nil || !okLeftCap || mLeftCap.Span() != NewSpan(80, 84) {
			t.Fatalf("Thompson leftmost capturing Find = (%v, %v, %v), want [80, 84)", mLeftCap.Span(), okLeftCap, errLeftCap)
		}
		if g1, set := mLeftCap.Group(1); !set || g1 != NewSpan(80, 84) {
			t.Fatalf("Thompson leftmost Group(1) = (%v, %v), want ([80, 84), true)", g1, set)
		}

		// 10. Possessive group repeats matching zero bytes ((?:bc)*+a and nullable (?:b?)++a).
		for _, patSrc := range []string{`(?:x+)+y|(?:bc)*+a`, `(?:x+)+y|(?:b?)++a`} {
			patBraPos, err := Compile(ctx, cpol, patSrc, CompileConfig{UTF: true})
			if err != nil {
				t.Fatalf("Compile(%q): %v", patSrc, err)
			}
			subjBraPos := strings.Repeat("x", 14) + "a"
			wantBP, wantBPOK, err := patBraPos.Find(ctx, defPol, subjBraPos, MatchConfig{})
			if err != nil || !wantBPOK || wantBP.Span() != NewSpan(14, 15) {
				t.Fatalf("baseline Find(%q) = (%v, %v, %v), want [14, 15)", patSrc, wantBP.Span(), wantBPOK, err)
			}
			gotBP, gotBPOK, err := patBraPos.Find(ctx, defPol, subjBraPos, MatchConfig{LinearFallback: true})
			if err != nil || !gotBPOK || gotBP.Span() != wantBP.Span() {
				t.Fatalf("LinearFallback Find(%q) = (%v, %v, %v), want %v", patSrc, gotBP.Span(), gotBPOK, err, wantBP.Span())
			}
		}

		// 11. Multiline startline advancement and active-thread Thompson seeding with explicit \n/\r (hasCRorLF == true) under ANYCRLF/ANY:
		// NoStartOptimize: false skips mid-CRLF (\r\n) both when idle and when an earlier origin thread remains active across \r\n,
		// whereas NoStartOptimize: true checks every byte.
		for _, patSrc := range []string{
			`(*ANYCRLF)(?m)^(?:a+)+b|^\n`,
			`(*ANY)(?m)^(?:(?:a|\r)+)+b|^\n`,
		} {
			for _, noStartOpt := range []bool{false, true} {
				patMidCRLF, err := Compile(ctx, cpol, patSrc, CompileConfig{
					UTF:             true,
					NoStartOptimize: noStartOpt,
				})
				if err != nil {
					t.Fatalf("Compile(%q, noStartOpt=%v): %v", patSrc, noStartOpt, err)
				}
				subjMidCRLF := strings.Repeat("a", 14) + "\r\n"
				wantMC, wantMCOK, err := patMidCRLF.Find(ctx, defPol, subjMidCRLF, MatchConfig{})
				if err != nil {
					t.Fatalf("baseline Find(%q): %v", patSrc, err)
				}
				gotMC, gotMCOK, err := patMidCRLF.Find(ctx, defPol, subjMidCRLF, MatchConfig{LinearFallback: true})
				if err != nil || gotMCOK != wantMCOK || (wantMCOK && gotMC.Span() != wantMC.Span()) {
					t.Fatalf("LinearFallback Find(%q, noStartOpt=%v) = (%v, %v, %v), want (%v, %v)",
						patSrc, noStartOpt, gotMC.Span(), gotMCOK, err, wantMC.Span(), wantMCOK)
				}
			}
		}

		// 12. Multiline $ ignores DollarEndOnly in standard PCRE2 matching.
		patDollM, err := Compile(ctx, cpol, `(?m)(?:x+)+y|a$`, CompileConfig{UTF: true, DollarEndOnly: true})
		if err != nil {
			t.Fatalf("Compile(DollM): %v", err)
		}
		subjDollM := strings.Repeat("x", 14) + "a\nb"
		gotDM, okDM, errDM := patDollM.Find(ctx, defPol, subjDollM, MatchConfig{LinearFallback: true})
		if errDM != nil || !okDM || gotDM.Span() != NewSpan(14, 15) {
			t.Fatalf("LinearFallback Find(Multiline+DollarEndOnly) = (%v, %v, %v), want [14, 15)", gotDM.Span(), okDM, errDM)
		}

		// 13. Checked-UTF checkSubjOff boundary enforcement across word boundaries, nested lookbehinds, and \X Regional Indicators
		// (matching VM behavior and never reading unvalidated UTF-8 bytes before checkSubjOff).
		patCheckWB, err := Compile(ctx, cpol, `(?<!\bx)(?:a+)+z|(?<!\bx)(a)`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(checkSubjOff WB): %v", err)
		}
		// StartOffset=2 with maxLookbehind=1 => checkSubjOff=1, so \b at pos=1 treats prevWord as false!
		subjValidPrefix := []byte("wx" + strings.Repeat("a", 14))
		subjInvalidPrefix := append([]byte{0xFF, 'x'}, bytes.Repeat([]byte("a"), 14)...)
		for _, subjB := range [][]byte{subjValidPrefix, subjInvalidPrefix} {
			wantWB, wantWBOK, err := patCheckWB.FindBytes(ctx, defPol, subjB, MatchConfig{StartOffset: 2})
			if err != nil || !wantWBOK || wantWB.Span() != NewSpan(3, 4) {
				t.Fatalf("baseline FindBytes(checkSubjOff WB) = (%v, %v, %v), want [3, 4)", wantWB.Span(), wantWBOK, err)
			}
			gotWB, gotWBOK, err := patCheckWB.FindBytes(ctx, defPol, subjB, MatchConfig{StartOffset: 2, LinearFallback: true})
			if err != nil || !gotWBOK || gotWB.Span() != wantWB.Span() {
				t.Fatalf("LinearFallback FindBytes(checkSubjOff WB) = (%v, %v, %v), want %v", gotWB.Span(), gotWBOK, err, wantWB.Span())
			}
			mWB, err := patCheckWB.NewMatcher(defPol, MatchConfig{StartOffset: 2, LinearFallback: true})
			if err != nil {
				t.Fatalf("NewMatcher(checkSubjOff WB): %v", err)
			}
			gotMWB, gotMWBOK, err := mWB.FindBytes(ctx, subjB)
			if err != nil || !gotMWBOK || gotMWB.Span() != wantWB.Span() {
				t.Fatalf("Matcher.FindBytes(checkSubjOff WB) = (%v, %v, %v), want %v", gotMWB.Span(), gotMWBOK, err, wantWB.Span())
			}
		}

		// FindAll recomputes checkSubjOff per iteration when UTF checking is active.
		patIterWB, err := Compile(ctx, cpol, `^wx|(?<!\bx)(?:a+)+z|(?<!\bx)(a)`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(iter WB): %v", err)
		}
		wantAllWB, err := patIterWB.FindAll(ctx, defPol, string(subjValidPrefix), 2, MatchConfig{})
		if err != nil || len(wantAllWB) != 2 || wantAllWB[1].Span() != NewSpan(3, 4) {
			t.Fatalf("baseline FindAll(iter WB) = (%v, %v)", wantAllWB, err)
		}
		gotAllWB, err := patIterWB.FindAll(ctx, defPol, string(subjValidPrefix), 2, MatchConfig{LinearFallback: true})
		if err != nil || len(gotAllWB) != 2 || gotAllWB[1].Span() != wantAllWB[1].Span() {
			t.Fatalf("LinearFallback FindAll(iter WB) = (%v, %v), want [3, 4)", gotAllWB, err)
		}

		// Nested lookbehind (?<!(?<=a)b) at StartOffset=2 (maxLookbehind=1 => checkSubjOff=1): inner (?<=a) cannot step to 0,
		// so (?<!(?<=a)b)(x) matches right at offset 2 ([2, 3)) rather than skipping to [3, 4).
		patCheckLB, err := Compile(ctx, cpol, `(?<!(?<=a)b)(?:x+)+z|(?<!(?<=a)b)(x)`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(checkSubjOff LB): %v", err)
		}
		for _, subjLB := range [][]byte{
			[]byte("ab" + strings.Repeat("x", 14)),
			append([]byte{0xFF, 'b'}, bytes.Repeat([]byte("x"), 14)...),
		} {
			wantLB, wantLBOK, err := patCheckLB.FindBytes(ctx, defPol, subjLB, MatchConfig{StartOffset: 2})
			if err != nil || !wantLBOK || wantLB.Span() != NewSpan(2, 3) {
				t.Fatalf("baseline FindBytes(checkSubjOff LB) = (%v, %v, %v), want [2, 3)", wantLB.Span(), wantLBOK, err)
			}
			gotLB, okLB, err := patCheckLB.FindBytes(ctx, defPol, subjLB, MatchConfig{StartOffset: 2, LinearFallback: true})
			if err != nil || !okLB || gotLB.Span() != wantLB.Span() {
				t.Fatalf("LinearFallback FindBytes(checkSubjOff LB) = (%v, %v, %v), want %v", gotLB.Span(), okLB, err, wantLB.Span())
			}
		}

		// \X Regional Indicators at StartOffset=4 (maxLookbehind=0 => checkSubjOff=4): preceding RI (or invalid UTF-8) at 0..4 is not inspected,
		// so the first two RIs at [4, 12) pair into a single 8-byte grapheme cluster rather than stopping at [4, 8).
		const riU = "\U0001F1FA" // 4 UTF-8 bytes
		const riS = "\U0001F1F8" // 4 UTF-8 bytes
		patCheckRI, err := Compile(ctx, cpol, `(?:`+riS+`+)+z|\X`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(checkSubjOff RI): %v", err)
		}
		for _, subjRIB := range [][]byte{
			[]byte(riU + strings.Repeat(riS, 14)),
			append([]byte{0xFF, 0xFF, 0xFF, 0xFF}, []byte(strings.Repeat(riS, 14))...),
		} {
			wantRI, wantRIOK, err := patCheckRI.FindBytes(ctx, defPol, subjRIB, MatchConfig{StartOffset: 4})
			if err != nil || !wantRIOK || wantRI.Span() != NewSpan(4, 12) {
				t.Fatalf("baseline FindBytes(RI pair) = (%v, %v, %v), want [4, 12)", wantRI.Span(), wantRIOK, err)
			}
			gotRI, gotRIOK, err := patCheckRI.FindBytes(ctx, defPol, subjRIB, MatchConfig{StartOffset: 4, LinearFallback: true})
			if err != nil || !gotRIOK || gotRI.Span() != wantRI.Span() {
				t.Fatalf("LinearFallback FindBytes(RI pair) = (%v, %v, %v), want %v", gotRI.Span(), gotRIOK, err, wantRI.Span())
			}
		}
	})

	t.Run("ZeroLimitsAndTinyMemoryFallbackPreserved", func(t *testing.T) {
		pat, err := Compile(ctx, cpol, `(a+)+b`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		for _, tc := range []struct {
			name string
			lim  ExecPolicyLimits
			kind LimitKind
		}{
			{
				name: "zero_work",
				lim: ExecPolicyLimits{
					MaxWork:        BoundedLimit[uint64](0),
					MaxDepth:       UnlimitedLimit[uint64](),
					MaxMemoryBytes: UnlimitedLimit[uint64](),
				},
				kind: LimitWork,
			},
			{
				name: "zero_depth",
				lim: ExecPolicyLimits{
					MaxWork:        UnlimitedLimit[uint64](),
					MaxDepth:       BoundedLimit[uint64](0),
					MaxMemoryBytes: UnlimitedLimit[uint64](),
				},
				kind: LimitDepth,
			},
			{
				name: "zero_memory",
				lim: ExecPolicyLimits{
					MaxWork:        UnlimitedLimit[uint64](),
					MaxDepth:       UnlimitedLimit[uint64](),
					MaxMemoryBytes: BoundedLimit[uint64](0),
				},
				kind: LimitMemory,
			},
		} {
			pol, err := NewExecPolicy(tc.lim)
			if err != nil {
				t.Fatalf("%s: NewExecPolicy: %v", tc.name, err)
			}
			_, err1 := pat.Matches(ctx, pol, "ab", MatchConfig{LinearFallback: true})
			var limErr *LimitError
			if !errors.As(err1, &limErr) || limErr.Kind != tc.kind {
				t.Fatalf("%s: Matches err = %v, want LimitError(%v)", tc.name, err1, tc.kind)
			}
			m, err := pat.NewMatcher(pol, MatchConfig{LinearFallback: true})
			if err != nil {
				t.Fatalf("%s: NewMatcher: %v", tc.name, err)
			}
			_, err2 := m.Matches(ctx, "ab")
			if !errors.As(err2, &limErr) || limErr.Kind != tc.kind {
				t.Fatalf("%s: Matcher.Matches err = %v, want LimitError(%v)", tc.name, err2, tc.kind)
			}
		}

		// Tiny memory budget (512 bytes) where DefaultDFAWorkspaceStates (6144 bytes) cannot fit,
		// on a bounded-memory VM loop pattern exceeding 4096 steps: unavailable DFA falls back to VM and succeeds!
		patLoopOnly, err := Compile(ctx, cpol, `(?:a{200}){30}b`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(loopOnly): %v", err)
		}
		tinyMemPol, err := NewExecPolicy(ExecPolicyLimits{
			MaxWork:        BoundedLimit[uint64](50000),
			MaxDepth:       BoundedLimit[uint64](64),
			MaxMemoryBytes: BoundedLimit[uint64](512),
		})
		if err != nil {
			t.Fatalf("NewExecPolicy(tinyMem): %v", err)
		}
		subjLoop := strings.Repeat("a", 6000) + "b"
		ok, err := patLoopOnly.Matches(ctx, tinyMemPol, subjLoop, MatchConfig{LinearFallback: true})
		if err != nil || !ok {
			t.Fatalf("tinyMem Matches = (%v, %v), want (true, nil)", ok, err)
		}

		// Memory budget (14500 bytes) that fits DefaultDFAWorkspaceStates + aux buffers (13312 bytes) but NOT lookahead RWS (3984 bytes):
		// DFA RWS LimitMemory falls back cleanly to VM (which executes (?=a) in place) and succeeds!
		patLoopLA, err := Compile(ctx, cpol, `(?=a)(?:a{200}){30}b`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(loopLA): %v", err)
		}
		rwsTightMemPol, err := NewExecPolicy(ExecPolicyLimits{
			MaxWork:        BoundedLimit[uint64](50000),
			MaxDepth:       BoundedLimit[uint64](64),
			MaxMemoryBytes: BoundedLimit[uint64](14500),
		})
		if err != nil {
			t.Fatalf("NewExecPolicy(rwsTightMem): %v", err)
		}
		okLA, errLA := patLoopLA.Matches(ctx, rwsTightMemPol, subjLoop, MatchConfig{LinearFallback: true})
		if errLA != nil || !okLA {
			t.Fatalf("rwsTightMem Matches = (%v, %v), want (true, nil)", okLA, errLA)
		}
	})
}

func TestReusableMatcher(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	epol := DefaultExecPolicy()

	t.Run("ValidationAndNilZeroSafety", func(t *testing.T) {
		var nilPat *Pattern
		if m, err := nilPat.NewMatcher(epol, MatchConfig{}); err == nil || m != nil {
			t.Fatalf("nilPat.NewMatcher = (%v, %v), want ConfigError", m, err)
		}
		var zeroPat Pattern
		if m, err := zeroPat.NewMatcher(epol, MatchConfig{}); err == nil || m != nil {
			t.Fatalf("zeroPat.NewMatcher = (%v, %v), want ConfigError", m, err)
		}

		pat, err := Compile(ctx, cpol, `err_[0-9]+`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		if m, err := pat.NewMatcher(ExecPolicy{}, MatchConfig{}); err == nil || m != nil {
			t.Fatalf("uninit ExecPolicy NewMatcher = (%v, %v), want ConfigError", m, err)
		}
		if m, err := pat.NewMatcher(epol, MatchConfig{StartOffset: -1}); err == nil || m != nil {
			t.Fatalf("negative StartOffset NewMatcher = (%v, %v), want ConfigError", m, err)
		}
		if m, err := pat.NewMatcher(epol, MatchConfig{OffsetLimit: SomeInt(4)}); err == nil || m != nil {
			t.Fatalf("OffsetLimit without UseOffsetLimit NewMatcher = (%v, %v), want ConfigError", m, err)
		}

		var nilM *Matcher
		if nilM.Pattern() != nil {
			t.Fatal("nilM.Pattern() != nil")
		}
		if _, err := nilM.Matches(ctx, "err_1"); err == nil {
			t.Fatal("nilM.Matches expected ConfigError")
		}
		var zeroM Matcher
		if zeroM.Pattern() != nil {
			t.Fatal("zeroM.Pattern() != nil")
		}
		if _, _, err := zeroM.FindBytes(ctx, []byte("err_1")); err == nil {
			t.Fatal("zeroM.FindBytes expected ConfigError")
		}

		mOff, err := pat.NewMatcher(epol, MatchConfig{StartOffset: 5})
		if err != nil || mOff.Pattern() != pat {
			t.Fatalf("NewMatcher(StartOffset=5): (%v, %v)", mOff, err)
		}
		if _, err := mOff.Matches(ctx, "abc"); err == nil {
			t.Fatal("StartOffset > len(subject) expected ConfigError")
		}
		if ok, err := mOff.Matches(ctx, "12345err_9"); err != nil || !ok {
			t.Fatalf("Matches from StartOffset=5 = (%v, %v), want (true, nil)", ok, err)
		}
	})

	t.Run("ReentrancyPanicUnwindAndBorrowScrubbing", func(t *testing.T) {
		pat, err := Compile(ctx, cpol, `(a+)(?C1)-(b+)|c+`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}

		var m *Matcher
		var reentrantErr error
		mode := "reenter"
		m, err = pat.NewMatcher(epol, MatchConfig{
			Callout: func(v CalloutView) CalloutAction {
				if mode == "reenter" {
					_, reentrantErr = m.Matches(ctx, "c")
					return CalloutPass()
				}
				if mode == "panic" {
					panic("boom-callout")
				}
				return CalloutPass()
			},
		})
		if err != nil {
			t.Fatalf("NewMatcher: %v", err)
		}

		got, ok, err := m.Find(ctx, "aa-bb")
		if err != nil || !ok || got.Span() != NewSpan(0, 5) {
			t.Fatalf("outer Find = (%v, %v, %v), want [0, 5)", got.Span(), ok, err)
		}
		var cfgErr *ConfigError
		if !errors.As(reentrantErr, &cfgErr) {
			t.Fatalf("reentrant Matcher call err = %v, want *ConfigError", reentrantErr)
		}
		if m.inUse || m.sc.vm.subj.b != nil || m.sc.vm.subj.s != "" || m.sc.vm.subj.end != 0 || m.sc.vm.ctx != nil || m.sc.vm.budget.ctx != nil {
			t.Fatal("Matcher retained inUse or borrowed subject/ctx state after returning")
		}

		mode = "panic"
		panicked := false
		func() {
			defer func() {
				if r := recover(); r == "boom-callout" {
					panicked = true
				} else if r != nil {
					panic(r)
				}
			}()
			_, _, _ = m.Find(ctx, "aa-bb")
		}()
		if !panicked {
			t.Fatal("expected panic propagation from CalloutHandler")
		}
		if m.inUse || m.sc.vm.subj.b != nil || m.sc.vm.subj.s != "" || m.sc.vm.subj.end != 0 {
			t.Fatal("Matcher failed to unwind inUse/subj on panic")
		}

		mode = "normal"
		gotAfter, okAfter, errAfter := m.Find(ctx, "ccc")
		if errAfter != nil || !okAfter || gotAfter.Span() != NewSpan(0, 3) {
			t.Fatalf("Find after panic recovery = (%v, %v, %v), want [0, 3)", gotAfter.Span(), okAfter, errAfter)
		}
		if g1, set := gotAfter.Group(1); set {
			t.Fatalf("Group(1) leaked dirty span after panic: %v", g1)
		}
	})

	t.Run("FreshBudgetPerCallAndZeroAllocColumnarBatch", func(t *testing.T) {
		// 1. Fresh work budget per call: 2048 calls under MaxWork=300 never accumulate prior calls' steps.
		smallPol, err := NewExecPolicy(ExecPolicyLimits{
			MaxWork:        BoundedLimit[uint64](300),
			MaxDepth:       BoundedLimit[uint64](128),
			MaxMemoryBytes: BoundedLimit[uint64](64 << 10),
		})
		if err != nil {
			t.Fatalf("NewExecPolicy: %v", err)
		}
		patAlt, err := Compile(ctx, cpol, `(?:ERROR|WARN|FATAL|CRITICAL|TIMEOUT)`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		mSmall, err := patAlt.NewMatcher(smallPol, MatchConfig{NoUTFCheck: true})
		if err != nil {
			t.Fatalf("NewMatcher: %v", err)
		}
		row := []byte("2026-11-24T00:00:00Z service=billing level=CRITICAL msg=retry")
		for i := 0; i < 2048; i++ {
			ok, err := mSmall.MatchesBytes(ctx, row)
			if err != nil || !ok {
				t.Fatalf("iter %d: MatchesBytes = (%v, %v), want (true, nil)", i, ok, err)
			}
		}

		// 2. Zero allocations across all 4 varve columnar batch workloads:
		// (a) pure literal, (b) (?i) caseless literal, (c) 5-way alternation, (d) 3-capture log extraction.
		workloads := []struct {
			name string
			pat  string
			cfg  CompileConfig
			hit  []byte
			miss []byte
		}{
			{
				name: "pure_literal",
				pat:  `DEADLINE_EXCEEDED`,
				cfg:  CompileConfig{UTF: true},
				hit:  []byte("2026-11-24 rpc=/varve.Query status=DEADLINE_EXCEEDED dur_ms=501"),
				miss: []byte("2026-11-24 rpc=/varve.Query status=OK dur_ms=2"),
			},
			{
				name: "caseless_literal",
				pat:  `(?i)deadline_exceeded`,
				cfg:  CompileConfig{UTF: true},
				hit:  []byte("2026-11-24 rpc=/varve.Query status=DeAdLiNe_ExCeEdEd dur_ms=501"),
				miss: []byte("2026-11-24 rpc=/varve.Query status=OK dur_ms=2"),
			},
			{
				name: "alt_5way",
				pat:  `(?:ERROR|WARN|FATAL|CRITICAL|TIMEOUT)`,
				cfg:  CompileConfig{UTF: true},
				hit:  []byte("2026-11-24 component=compactor level=TIMEOUT shard=17"),
				miss: []byte("2026-11-24 component=compactor level=INFO shard=17"),
			},
			{
				name: "log_3captures",
				pat:  `^([0-9]{4}-[0-9]{2}-[0-9]{2}) level=([A-Z]+) msg=([a-z0-9_]+)$`,
				cfg:  CompileConfig{UTF: true},
				hit:  []byte("2026-11-24 level=ERROR msg=disk_full_01"),
				miss: []byte("2026-11-24 level=info msg=disk_full_01"),
			},
		}

		for _, wl := range workloads {
			pat, err := Compile(ctx, cpol, wl.pat, wl.cfg)
			if err != nil {
				t.Fatalf("%s: Compile: %v", wl.name, err)
			}
			m, err := pat.NewMatcher(epol, MatchConfig{NoUTFCheck: true})
			if err != nil {
				t.Fatalf("%s: NewMatcher: %v", wl.name, err)
			}
			hitStr := string(wl.hit)
			missStr := string(wl.miss)

			allocs := testing.AllocsPerRun(100, func() {
				ok1, err1 := m.MatchesBytes(ctx, wl.hit)
				ok2, err2 := m.MatchesBytes(ctx, wl.miss)
				ok3, err3 := m.Matches(ctx, hitStr)
				res, ok4, err4 := m.FindBytes(ctx, wl.hit)
				_, ok5, err5 := m.Find(ctx, missStr)
				if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil ||
					!ok1 || ok2 || !ok3 || !ok4 || ok5 || res.Span().Len() == 0 {
					t.Fatalf("%s: unexpected result", wl.name)
				}
			})
			if allocs != 0 {
				t.Fatalf("%s: Matcher allocs = %v, want 0", wl.name, allocs)
			}

			// Differential check against Pattern.FindBytes.
			wantM, wantOK, wantErr := pat.FindBytes(ctx, epol, wl.hit, MatchConfig{NoUTFCheck: true})
			gotM, gotOK, gotErr := m.FindBytes(ctx, wl.hit)
			if wantErr != nil || gotErr != nil || wantOK != gotOK || !equalMatches(wantM, gotM) {
				t.Fatalf("%s: Matcher.FindBytes mismatch: got (%+v, %v), want (%+v, %v)", wl.name, gotM.Groups(), gotOK, wantM.Groups(), wantOK)
			}
		}

		// 3. UTF-8 validation enforced on Matcher when NoUTFCheck is false, plus CopyMatchedSubject & ctx cancel precedence.
		patUTF, err := Compile(ctx, cpol, `foo_[0-9]+`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		mChecked, err := patUTF.NewMatcher(epol, MatchConfig{CopyMatchedSubject: true})
		if err != nil {
			t.Fatalf("NewMatcher: %v", err)
		}
		if _, err := mChecked.MatchesBytes(ctx, []byte{0xff, 'f', 'o', 'o', '_', '1'}); err == nil {
			t.Fatal("expected ConfigErrorInvalidUTF8 on invalid UTF-8 subject")
		}
		rawSubj := []byte("prefix foo_42 suffix")
		resCopy, okCopy, errCopy := mChecked.FindBytes(ctx, rawSubj)
		if errCopy != nil || !okCopy {
			t.Fatalf("FindBytes(CopyMatchedSubject): (%v, %v)", okCopy, errCopy)
		}
		rawSubj[0] = 'X'
		if cpStr, has := resCopy.CopiedSubjectString(); !has || cpStr != "prefix foo_42 suffix" {
			t.Fatalf("CopiedSubjectString = (%q, %v)", cpStr, has)
		}

		cancelCtx, cancel := context.WithCancel(ctx)
		cancel()
		zeroWorkPol, _ := NewExecPolicy(ExecPolicyLimits{
			MaxWork:        BoundedLimit[uint64](0),
			MaxDepth:       UnlimitedLimit[uint64](),
			MaxMemoryBytes: UnlimitedLimit[uint64](),
		})
		mZero, err := patUTF.NewMatcher(zeroWorkPol, MatchConfig{})
		if err != nil {
			t.Fatalf("NewMatcher(zeroWork): %v", err)
		}
		if _, err := mZero.Matches(cancelCtx, fmt.Sprintf("foo_%d", 1)); !errors.Is(err, context.Canceled) {
			t.Fatalf("cancelled ctx precedence: got %v, want context.Canceled", err)
		}

		// 4. Bounded-memory Matcher accounts for and reclaims retained m.dfaWS storage when subsequent calls need headroom.
		patMemReclaim, err := Compile(ctx, cpol, `(?:a+)+b|(?=c)d|z`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(memReclaim): %v", err)
		}
		memReclaimPol, err := NewExecPolicy(ExecPolicyLimits{
			MaxWork:        UnlimitedLimit[uint64](),
			MaxDepth:       BoundedLimit[uint64](128),
			MaxMemoryBytes: BoundedLimit[uint64](50_000),
		})
		if err != nil {
			t.Fatalf("NewExecPolicy(memReclaim): %v", err)
		}
		mMemReclaim, err := patMemReclaim.NewMatcher(memReclaimPol, MatchConfig{
			CopyMatchedSubject: true,
			LinearFallback:     true,
		})
		if err != nil {
			t.Fatalf("NewMatcher(memReclaim): %v", err)
		}
		// Call 1 triggers DFA fallback + lookahead RWS, retaining ~40 KiB in mMemReclaim.dfaWS.
		if ok, err := mMemReclaim.Matches(ctx, strings.Repeat("a", 16)+"cx"); err != nil || ok {
			t.Fatalf("Call 1 Matches = (%v, %v), want (false, nil)", ok, err)
		}
		if mMemReclaim.dfaWS == nil || mMemReclaim.dfaWS.ownedRWS == nil {
			t.Fatalf("expected Call 1 to populate mMemReclaim.dfaWS + ownedRWS (got %v)", mMemReclaim.dfaWS)
		}
		// Call 2 finishes in Phase 1 VM and copies a 38,001-byte subject: must reclaim idle mMemReclaim.dfaWS (~40 KiB) to stay <= 50,000B!
		bigHit := strings.Repeat("q", 38_000) + "z"
		resBig, okBig, errBig := mMemReclaim.Find(ctx, bigHit)
		if errBig != nil || !okBig || resBig.Span() != NewSpan(38_000, 38_001) {
			t.Fatalf("Call 2 Find = (%v, %v, %v), want [38000, 38001)", resBig.Span(), okBig, errBig)
		}
		if mMemReclaim.dfaWS != nil {
			t.Fatal("expected idle mMemReclaim.dfaWS to be reclaimed so total live memory stays within 50,000B")
		}
		// Call 3 on a 55,000-byte subject exceeds 50,000B even after reclamation and must return LimitMemory.
		_, _, errTooBig := mMemReclaim.Find(ctx, strings.Repeat("q", 55_000)+"z")
		var limErr *LimitError
		if !errors.As(errTooBig, &limErr) || limErr.Kind != LimitMemory {
			t.Fatalf("Call 3 Find(50KB) err = %v, want LimitMemory", errTooBig)
		}

		// 5. Pure-literal Matcher under exact baseMem budget: transitioning from a cancellable-ctx call
		// (which initializes m.sc.captures) to Background() must not double-count p.baseMem on either
		// the non-UTF or checked-UTF pure-literal fast path.
		for _, utfMode := range []bool{false, true} {
			patPureLit, err := Compile(ctx, cpol, "needle", CompileConfig{UTF: utfMode})
			if err != nil {
				t.Fatalf("Compile(needle, utf=%v): %v", utfMode, err)
			}
			exactBasePol, err := NewExecPolicy(ExecPolicyLimits{
				MaxWork:        UnlimitedLimit[uint64](),
				MaxDepth:       UnlimitedLimit[uint64](),
				MaxMemoryBytes: BoundedLimit[uint64](patPureLit.baseMem),
			})
			if err != nil {
				t.Fatalf("NewExecPolicy(exactBase): %v", err)
			}
			mPureLit, err := patPureLit.NewMatcher(exactBasePol, MatchConfig{})
			if err != nil {
				t.Fatalf("NewMatcher(exactBase): %v", err)
			}
			liveCtx, liveCancel := context.WithCancel(ctx)
			okCancel, errCancel := mPureLit.Matches(liveCtx, "haystack needle")
			liveCancel()
			if errCancel != nil || !okCancel {
				t.Fatalf("cancellable Matches(utf=%v) = (%v, %v), want (true, nil)", utfMode, okCancel, errCancel)
			}
			if mPureLit.sc.captures == nil {
				t.Fatalf("expected cancellable call to initialize mPureLit.sc.captures (utf=%v)", utfMode)
			}
			okBG, errBG := mPureLit.Matches(ctx, "haystack needle")
			if errBG != nil || !okBG {
				t.Fatalf("Background Matches after VM init (utf=%v) = (%v, %v), want (true, nil)", utfMode, okBG, errBG)
			}
		}

		// 6. Dynamic RuntimeErrorDFAWSSize workspace growth under bounded MaxMemoryBytes drops prior ownedRWS
		// and releases old workspace before allocating grownWS (and pooled Pattern calls never touch wsObj post-Put).
		patGrowRWS, err := Compile(ctx, cpol, `(?:c(?=d)e|(?:.*a){260}z)`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(growRWS): %v", err)
		}
		growMemPol, err := NewExecPolicy(ExecPolicyLimits{
			MaxWork:        BoundedLimit[uint64](50_000),
			MaxDepth:       BoundedLimit[uint64](256),
			MaxMemoryBytes: BoundedLimit[uint64](110_000),
		})
		if err != nil {
			t.Fatalf("NewExecPolicy(growMem): %v", err)
		}
		mGrow, err := patGrowRWS.NewMatcher(growMemPol, MatchConfig{LinearFallback: true})
		if err != nil {
			t.Fatalf("NewMatcher(growMem): %v", err)
		}
		// Call 1 (short subject with 'c') stays within DefaultDFAWorkspaceStates and populates mGrow.dfaWS.ownedRWS (~30 KiB).
		if ok1, err1 := mGrow.Matches(ctx, strings.Repeat("a", 16)+"cx"); err1 != nil || ok1 {
			t.Fatalf("mGrow Call 1 = (%v, %v), want (false, nil)", ok1, err1)
		}
		if mGrow.dfaWS == nil || mGrow.dfaWS.ownedRWS == nil {
			t.Fatalf("expected mGrow Call 1 to populate ownedRWS, got %v", mGrow.dfaWS)
		}
		// Call 2 (300 'a's, no 'c' so ensureRWS is never entered) triggers RuntimeErrorDFAWSSize -> grownWS (~96 KiB)
		// and must drop the idle 30 KiB ownedRWS so total retained memory stays <= 110,000B.
		subjGrow := strings.Repeat("a", 300)
		okGrow, errGrow := mGrow.Matches(ctx, subjGrow)
		if errGrow != nil || okGrow {
			t.Fatalf("mGrow Call 2 = (%v, %v), want (false, nil)", okGrow, errGrow)
		}
		if mGrow.dfaWS == nil || mGrow.dfaWS.MaxStates() <= DefaultDFAWorkspaceStates {
			t.Fatalf("expected grown workspace on mGrow.dfaWS, got %v", mGrow.dfaWS)
		}
		if mGrow.dfaWS.ownedRWS != nil {
			t.Fatal("expected admitOwnedRWS to drop ownedRWS when grown workspace + 30 KiB ownedRWS exceeds 110,000B")
		}
		if gotLive := mGrow.allocatedBaseMem() + mGrow.sc.dynamicLiveBytes() + mGrow.dfaWS.retainedBytes(); gotLive > 110_000 {
			t.Fatalf("retained live memory after grownWS = %d, want <= 110000", gotLive)
		}
		// Pooled Pattern-level grownWS path under -race.
		if okPool, errPool := patGrowRWS.Matches(ctx, epol, "c"+subjGrow, MatchConfig{LinearFallback: true}); errPool != nil || okPool {
			t.Fatalf("pooled patGrowRWS.Matches = (%v, %v), want (false, nil)", okPool, errPool)
		}

		// 7. Matcher LinearFallback on 4096B capturing alternation ((a|aa)+b) retains 4096-step Phase 1 VM scratch
		// (~672 KiB > 256 KiB) with 0 allocs/op, while oversized unlimited-policy scratch (> maxMatcherScratchBytes)
		// is evicted by finishCall.
		patAltReDoS, err := Compile(ctx, cpol, `(a|aa)+b`, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile((a|aa)+b): %v", err)
		}
		mAltReDoS, err := patAltReDoS.NewMatcher(DefaultExecPolicy(), MatchConfig{NoUTFCheck: true, LinearFallback: true})
		if err != nil {
			t.Fatalf("NewMatcher((a|aa)+b): %v", err)
		}
		subj4096Alt := append(bytes.Repeat([]byte{'a'}, 4094), '#', 'b')
		if okWarm, errWarm := mAltReDoS.MatchesBytes(ctx, subj4096Alt); errWarm != nil || okWarm {
			t.Fatalf("warm mAltReDoS.MatchesBytes = (%v, %v), want (false, nil)", okWarm, errWarm)
		}
		if allocs := testing.AllocsPerRun(10, func() {
			if ok, err := mAltReDoS.MatchesBytes(ctx, subj4096Alt); err != nil || ok {
				t.Fatalf("mAltReDoS.MatchesBytes = (%v, %v)", ok, err)
			}
		}); allocs != 0 {
			t.Fatalf("mAltReDoS.MatchesBytes(4096B) allocs = %v, want 0", allocs)
		}

		mOversize, err := patAltReDoS.NewMatcher(UnlimitedExecPolicy(), MatchConfig{NoUTFCheck: true})
		if err != nil {
			t.Fatalf("NewMatcher(mOversize): %v", err)
		}
		mOversize.sc.frames = make([]btFrame, 0, maxMatcherScratchBytes/bytesPerBTFrame+16)
		mOversize.sc.capLog = make([]capUndo, 0, 16)
		mOversize.sc.loopLog = make([]loopUndo, 0, 16)
		mOversize.sc.srLog = make([]scriptRunUndo, 0, 16)
		mOversize.sc.recurseStack = make([]recurseFrame, 0, 16)
		mOversize.sc.savedRecurse = make([]recurseFrame, 0, 16)
		mOversize.dfaWS = &DFAWorkspace{states: make([]dfaState, maxMatcherScratchBytes/int(bytesPerDFAState)+16), hasCustom: true}
		if okOv, errOv := mOversize.Matches(ctx, "ab"); errOv != nil || !okOv {
			t.Fatalf("mOversize.Matches(\"ab\") = (%v, %v), want (true, nil)", okOv, errOv)
		}
		if cap(mOversize.sc.frames) != 0 ||
			cap(mOversize.sc.capLog) != 0 || cap(mOversize.sc.loopLog) != 0 ||
			cap(mOversize.sc.srLog) != 0 || cap(mOversize.sc.recurseStack) != 0 ||
			cap(mOversize.sc.savedRecurse) != 0 ||
			mOversize.dfaWS != nil {
			t.Fatalf("expected finishCall to evict oversized Matcher scratch: cap(frames)=%d cap(savedRecurse)=%d dfaWS=%v",
				cap(mOversize.sc.frames), cap(mOversize.sc.savedRecurse), mOversize.dfaWS)
		}

		// Also verify eviction triggered solely by oversized savedRecurse capacity.
		mOversize.sc.savedRecurse = make([]recurseFrame, 0, maxMatcherScratchBytes/bytesPerRecurseFrame+16)
		if okOv, errOv := mOversize.Matches(ctx, "ab"); errOv != nil || !okOv {
			t.Fatalf("mOversize(savedRecurse).Matches(\"ab\") = (%v, %v), want (true, nil)", okOv, errOv)
		}
		if cap(mOversize.sc.savedRecurse) != 0 {
			t.Fatalf("expected finishCall to evict oversized savedRecurse: cap=%d", cap(mOversize.sc.savedRecurse))
		}
	})
}

func equalMatches(a, b Match) bool {
	if a.StartChar() != b.StartChar() || a.GroupCount() != b.GroupCount() {
		return false
	}
	for i := 0; i < a.GroupCount(); i++ {
		ga, sa := a.Group(i)
		gb, sb := b.Group(i)
		if sa != sb || ga != gb {
			return false
		}
	}
	return true
}

func TestBoundedWorkFastPathExactAccountingParity(t *testing.T) {
	bgCtx := context.Background()
	slowCtx, cancel := context.WithCancel(bgCtx)
	defer cancel()
	cpol := DefaultCompilePolicy()

	makeWorkPol := func(maxWork uint64) ExecPolicy {
		t.Helper()
		pol, err := NewExecPolicy(ExecPolicyLimits{
			MaxWork:        BoundedLimit[uint64](maxWork),
			MaxDepth:       BoundedLimit[uint64](1000),
			MaxMemoryBytes: BoundedLimit[uint64](4 << 20),
		})
		if err != nil {
			t.Fatalf("NewExecPolicy(%d): %v", maxWork, err)
		}
		return pol
	}

	isWorkLimitErr := func(err error) bool {
		var le *LimitError
		return errors.As(err, &le) && le.Kind == LimitWork
	}

	// 1. Pure literal under DefaultExecPolicy skips eager VM scratch allocation in NewMatcher.
	patExactLit, err := Compile(bgCtx, cpol, `NEEDLE_TOKEN`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(NEEDLE_TOKEN): %v", err)
	}
	mDefLit, err := patExactLit.NewMatcher(DefaultExecPolicy(), MatchConfig{})
	if err != nil {
		t.Fatalf("NewMatcher(NEEDLE_TOKEN): %v", err)
	}
	if mDefLit.sc.captures != nil {
		t.Fatal("expected pure-literal Matcher under DefaultExecPolicy to skip eager VM scratch allocation")
	}
	if m, ok, err := mDefLit.Find(bgCtx, "prefix NEEDLE_TOKEN suffix"); err != nil || !ok || m.Span() != NewSpan(7, 19) {
		t.Fatalf("mDefLit.Find = (%+v, %v, %v), want [7,19)", m.Span(), ok, err)
	}
	if mDefLit.sc.captures != nil {
		t.Fatal("expected pure-literal fast path not to allocate VM scratch on normal subjects")
	}

	// CopyMatchedSubject on pure-literal Matcher.Find when baseMem fits maxMem
	// but matchExtras + copied subject exceeds maxMem must fail with LimitMemory
	// (never bypassing budget via fastNoCheckLiteral), while Matches (dst == nil) succeeds.
	tightCopyMemPol, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](10000),
		MaxDepth:       BoundedLimit[uint64](1000),
		MaxMemoryBytes: BoundedLimit[uint64](patExactLit.baseMem + 8),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy(tightCopyMemPol): %v", err)
	}
	mCopyLit, err := patExactLit.NewMatcher(tightCopyMemPol, MatchConfig{CopyMatchedSubject: true})
	if err != nil {
		t.Fatalf("NewMatcher(CopyMatchedSubject): %v", err)
	}
	copySubj := "prefix NEEDLE_TOKEN suffix with extra bytes exceeding 8B headroom"
	if ok, err := mCopyLit.Matches(bgCtx, copySubj); err != nil || !ok {
		t.Fatalf("mCopyLit.Matches(dst==nil) = (%v, %v), want (true, nil)", ok, err)
	}
	if _, _, err := mCopyLit.Find(bgCtx, copySubj); err == nil {
		t.Fatal("expected LimitMemory from mCopyLit.Find(CopyMatchedSubject) under tight MaxMemoryBytes")
	} else {
		var le *LimitError
		if !errors.As(err, &le) || le.Kind != LimitMemory {
			t.Fatalf("mCopyLit.Find err = %v, want LimitMemory", err)
		}
	}

	// On a 5000B miss with MaxWork=1, pureLiteralFitsWorkBudget declines (1 + 5000/4096 = 2 > 1)
	// and falls back to runLiteralSearch, which lazily allocates scratch and returns LimitWork.
	miss5000 := strings.Repeat("x", 5000)
	pol1 := makeWorkPol(1)
	mLit1, err := patExactLit.NewMatcher(pol1, MatchConfig{})
	if err != nil {
		t.Fatalf("NewMatcher(pol1): %v", err)
	}
	if _, err := mLit1.Matches(bgCtx, miss5000); !isWorkLimitErr(err) {
		t.Fatalf("mLit1.Matches(5000B miss, MaxWork=1) err = %v, want LimitWork", err)
	}
	if _, err := patExactLit.Matches(bgCtx, pol1, miss5000, MatchConfig{}); !isWorkLimitErr(err) {
		t.Fatalf("patExactLit.Matches(5000B miss, MaxWork=1) err = %v, want LimitWork", err)
	}
	pol2 := makeWorkPol(2)
	if ok, err := patExactLit.Matches(bgCtx, pol2, miss5000, MatchConfig{}); err != nil || ok {
		t.Fatalf("patExactLit.Matches(5000B miss, MaxWork=2) = (%v, %v), want (false, nil)", ok, err)
	}

	// Caseless pure literal with dense false anchors ("nnnn..."): tight MaxWork must hit LimitWork,
	// while DefaultExecPolicy completes via runPureLiteralFast.
	patCaseLit, err := Compile(bgCtx, cpol, `(?i)needle`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile((?i)needle): %v", err)
	}
	denseCaseSubj := strings.Repeat("n", 256)
	if _, err := patCaseLit.Matches(bgCtx, makeWorkPol(2), denseCaseSubj, MatchConfig{}); !isWorkLimitErr(err) {
		t.Fatalf("patCaseLit.Matches(dense 256B, MaxWork=2) err = %v, want LimitWork", err)
	}
	if ok, err := patCaseLit.Matches(bgCtx, DefaultExecPolicy(), denseCaseSubj+"NeEdLe", MatchConfig{}); err != nil || !ok {
		t.Fatalf("patCaseLit.Matches(DefaultExecPolicy) = (%v, %v), want (true, nil)", ok, err)
	}

	// 2. Exact work-step accounting parity between fast-budget path (bgCtx, cctx == nil) and
	// per-step/per-tick path (slowCtx, cctx != nil) across repeaters and startBits prefilters.
	cases := []struct {
		name string
		pat  string
		cfg  CompileConfig
		subj string
	}{
		{"ByteInlineClassBounded", `^[a-z]{5}[0-9]{3}$`, CompileConfig{}, "abcde12x"},
		{"ByteInlineClassUnbounded", `^[a-z]+z$`, CompileConfig{}, "abcdefghij!"},
		{"ByteInlinePropBounded", `^\w{5}\d{3}$`, CompileConfig{}, "abcde12x"},
		{"ByteDotUnbounded", `^.+z$`, CompileConfig{}, "abcdefghij\n"},
		{"ByteDotAllBounded", `^(?s).{6}z$`, CompileConfig{}, "abcdef!"},
		{"UTFInlineClassBounded", `^[a-z]{5}[0-9]{3}$`, CompileConfig{UTF: true}, "abcde12x"},
		{"UTFDotUnbounded", `^.+z$`, CompileConfig{UTF: true}, "αβγδεζη!"},
		{"UTFDotBacktrackExactPlus1", `^.+[0-9]{2}z$`, CompileConfig{UTF: true}, "αβγz"},
		{"UTFLeadPossUCP", `\p{Han}+\s+\p{So}+`, CompileConfig{UTF: true, UCP: true}, "漢字x 漢字y 漢字 🌟"},
		{"StartBitsSWAR4CrossTick", `(?:AAA|BBB|CCC|DDD)`, CompileConfig{}, "A" + strings.Repeat("x", 60) + "B" + strings.Repeat("x", 60) + "CCX"},
		{"StartBitsSWAR5", `(?:ERROR|WARN|FATAL|CRITICAL|TIMEOUT)`, CompileConfig{}, strings.Repeat("x", 260) + "WARN"},
		{"StartBitsBitmap10", `(?:AA|BB|CC|DD|EE|FF|GG|HH|II|JJ)9`, CompileConfig{}, strings.Repeat("x", 260) + "JJ9"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Compile(bgCtx, cpol, tc.pat, tc.cfg)
			if err != nil {
				t.Fatalf("Compile(%q): %v", tc.pat, err)
			}
			subjBytes := []byte(tc.subj)
			for maxW := uint64(1); maxW <= 40; maxW++ {
				pol := makeWorkPol(maxW)
				mFast, okFast, errFast := p.Find(bgCtx, pol, tc.subj, MatchConfig{NoUTFCheck: true})
				mSlow, okSlow, errSlow := p.Find(slowCtx, pol, tc.subj, MatchConfig{NoUTFCheck: true})
				if isWorkLimitErr(errFast) != isWorkLimitErr(errSlow) || (errFast == nil) != (errSlow == nil) || okFast != okSlow {
					t.Fatalf("Find(maxWork=%d): fast=(ok=%v, err=%v) != slow=(ok=%v, err=%v)", maxW, okFast, errFast, okSlow, errSlow)
				}
				if okFast && !equalMatches(mFast, mSlow) {
					t.Fatalf("Find(maxWork=%d) match mismatch: fast=%+v slow=%+v", maxW, mFast.Groups(), mSlow.Groups())
				}

				mMatcher, err := p.NewMatcher(pol, MatchConfig{NoUTFCheck: true})
				if err != nil {
					t.Fatalf("NewMatcher(maxWork=%d): %v", maxW, err)
				}
				mmFast, mokFast, merrFast := mMatcher.FindBytes(bgCtx, subjBytes)
				mmSlow, mokSlow, merrSlow := mMatcher.FindBytes(slowCtx, subjBytes)
				if isWorkLimitErr(merrFast) != isWorkLimitErr(errFast) ||
					isWorkLimitErr(merrSlow) != isWorkLimitErr(errSlow) ||
					(merrFast == nil) != (errFast == nil) ||
					(merrSlow == nil) != (errSlow == nil) ||
					mokFast != okFast ||
					mokSlow != okSlow {
					t.Fatalf(
						"Matcher.FindBytes(maxWork=%d): fast=(ok=%v, err=%v) slow=(ok=%v, err=%v), want Pattern=(ok=%v, err=%v)",
						maxW, mokFast, merrFast, mokSlow, merrSlow, okSlow, errSlow,
					)
				}
				if mokFast && (!equalMatches(mmFast, mFast) || !equalMatches(mmSlow, mSlow)) {
					t.Fatalf("Matcher.FindBytes(maxWork=%d) match mismatch", maxW)
				}
			}
		})
	}
}

func TestUTF8ASCIIOnlyRepeaterCustomTablesAndBacktrack(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	epol := DefaultExecPolicy()

	spec := DefaultTableSpec()
	// Mark Latin-1 0xC9 ('É') and 0xE9 ('é') as a reciprocal cased word pair.
	spec.Lower[0xC9] = 0xE9
	spec.Upper[0xC9] = 0xC9
	spec.Props[0xC9] = CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Lower[0xE9] = 0xE9
	spec.Upper[0xE9] = 0xC9
	spec.Props[0xE9] = CharProps{Lower: true, Word: true, Graph: true, Print: true}

	customTbl, err := NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables(custom Latin-1 word): %v", err)
	}

	utfCustomCfg := CompileConfig{UTF: true, Tables: customTbl}

	hasRepeatASCIIOnlyFlag := func(p *Pattern) bool {
		for _, in := range p.prog {
			if in.Op >= opRepeatByte && in.Op <= opRepeatExtUni {
				return (in.Flags & flagRepeatASCIIOnly) != 0
			}
		}
		t.Fatalf("expected fused opRepeat* instruction in prog=%+v", p.prog)
		return false
	}

	// 1. \w+ under UTF:true, UCP:false with custom Latin-1 word byte 0xE9 must NOT set flagRepeatASCIIOnly
	// and must match 2-byte UTF-8 'é' (U+00E9 = 0xC3 0xA9) and 'É' (U+00C9 = 0xC3 0x89).
	patWord, err := Compile(ctx, cpol, `\w+`, utfCustomCfg)
	if err != nil {
		t.Fatalf("Compile(\\w+): %v", err)
	}
	if hasRepeatASCIIOnlyFlag(patWord) {
		t.Fatalf("expected \\w+ with Latin-1 word table to omit flagRepeatASCIIOnly, got prog=%+v", patWord.prog)
	}
	subjCafe := "café_É42!" // 'c'(1)+'a'(1)+'f'(1)+'é'(2)+'_' (1)+'É'(2)+'4'(1)+'2'(1) = 10 bytes before '!'
	if m, ok, err := patWord.Find(ctx, epol, subjCafe, MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 10) {
		t.Fatalf("patWord.Find(%q) = (%+v, %v, %v), want [0,10)", subjCafe, m.Span(), ok, err)
	}

	// Greedy backtracking across 2-byte 'é' when flagRepeatASCIIOnly is unset vs 1-byte shrink when set.
	patWordBT, err := Compile(ctx, cpol, `^(\w+)é$`, utfCustomCfg)
	if err != nil {
		t.Fatalf("Compile(^(\\w+)é$): %v", err)
	}
	if m, ok, err := patWordBT.Find(ctx, epol, "caféé", MatchConfig{}); err != nil || !ok {
		t.Fatalf("patWordBT.Find = (%v, %v), want match", ok, err)
	} else if g1, _ := m.GroupString("caféé", 1); g1 != "café" {
		t.Fatalf("patWordBT group 1 = %q, want %q", g1, "café")
	}

	// Lazy \w+? with custom Latin-1 word byte advances across 2-byte 'é'.
	patWordLazy, err := Compile(ctx, cpol, `^(\w+?)_42$`, utfCustomCfg)
	if err != nil {
		t.Fatalf("Compile(^(\\w+?)_42$): %v", err)
	}
	if m, ok, err := patWordLazy.Find(ctx, epol, "café_42", MatchConfig{}); err != nil || !ok {
		t.Fatalf("patWordLazy.Find = (%v, %v), want match", ok, err)
	} else if g1, _ := m.GroupString("café_42", 1); g1 != "café" {
		t.Fatalf("patWordLazy group 1 = %q, want %q", g1, "café")
	}

	// 2. \d+ and [a-z]+ on the same custom table have no high-byte Digit / class members -> flagRepeatASCIIOnly set.
	patDigit, err := Compile(ctx, cpol, `\d+`, utfCustomCfg)
	if err != nil {
		t.Fatalf("Compile(\\d+): %v", err)
	}
	if !hasRepeatASCIIOnlyFlag(patDigit) {
		t.Fatalf("expected \\d+ to set flagRepeatASCIIOnly, got %+v", patDigit.prog)
	}
	if m, ok, err := patDigit.Find(ctx, epol, "123é45", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 3) {
		t.Fatalf("patDigit.Find = (%+v, %v, %v), want [0,3)", m.Span(), ok, err)
	}

	patASCIIClass, err := Compile(ctx, cpol, `^([a-z]+)f$`, utfCustomCfg)
	if err != nil {
		t.Fatalf("Compile(^([a-z]+)f$): %v", err)
	}
	if !hasRepeatASCIIOnlyFlag(patASCIIClass) {
		t.Fatalf("expected [a-z]+ to set flagRepeatASCIIOnly, got %+v", patASCIIClass.prog)
	}
	if m, ok, err := patASCIIClass.Find(ctx, epol, "caf", MatchConfig{}); err != nil || !ok {
		t.Fatalf("patASCIIClass.Find(\"caf\") = (%v, %v), want match", ok, err)
	} else if g1, _ := m.GroupString("caf", 1); g1 != "ca" {
		t.Fatalf("patASCIIClass group 1 = %q, want %q", g1, "ca")
	}

	patHighClass, err := Compile(ctx, cpol, `[a-z\xe9]+`, utfCustomCfg)
	if err != nil {
		t.Fatalf("Compile([a-z\\xe9]+): %v", err)
	}
	if hasRepeatASCIIOnlyFlag(patHighClass) {
		t.Fatalf("expected [a-z\\xe9]+ to omit flagRepeatASCIIOnly, got %+v", patHighClass.prog)
	}
	if m, ok, err := patHighClass.Find(ctx, epol, "café!", MatchConfig{}); err != nil || !ok || m.Span() != NewSpan(0, 5) {
		t.Fatalf("patHighClass.Find(\"café!\") = (%+v, %v, %v), want [0,5)", m.Span(), ok, err)
	}

	// 3. Overlong 2-byte UTF-8 'a' (\xC1\xA1) under NoUTFCheck must never match ASCII-only repeaters.
	overlongA := []byte{0xC1, 0xA1}
	for _, patSrc := range []string{`[a-z]+`, `\w+`, `a+`, `(?i)a+`} {
		pUTF, err := Compile(ctx, cpol, patSrc, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q): %v", patSrc, err)
		}
		if ok, err := pUTF.MatchesBytes(ctx, epol, overlongA, MatchConfig{NoUTFCheck: true}); err != nil || ok {
			t.Fatalf("MatchesBytes(%q, overlong 'a') = (%v, %v), want (false, nil)", patSrc, ok, err)
		}
	}
}
