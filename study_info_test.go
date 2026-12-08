package pcre

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/greatliontech/pcre-go/internal/strategy"
	"github.com/greatliontech/pcre-go/internal/ucp"
)

func asciiLowerCopy(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			out[i] = c + ('a' - 'A')
		} else {
			out[i] = c
		}
	}
	return out
}

func assertStudyInfoHoldsOnMatch(t *testing.T, patStr string, pat *Pattern, subj []byte, m Match, startOffset int) {
	t.Helper()
	si := pat.StudyInfo()
	sc := m.StartChar()
	if sc < 0 || sc > len(subj) {
		t.Fatalf("%q on %q: StartChar=%d out of bounds [0,%d]", patStr, subj, sc, len(subj))
	}
	if si.IsAnchored && startOffset == 0 && sc != 0 {
		t.Fatalf("%q on %q: IsAnchored=true from offset 0, got StartChar=%d", patStr, subj, sc)
	}
	if !si.Studied {
		if si.IsAnchored || si.IsPureLiteral || si.MinMatchLen != 0 ||
			si.LiteralPrefix != nil || si.LiteralSubstr != nil ||
			si.ASCIIFoldedPrefix != nil || si.ASCIIFoldedSubstr != nil ||
			si.RequiredAnyOf != nil {
			t.Fatalf("%q: Studied=false populated StudyInfo fields: %+v", patStr, si)
		}
		return
	}
	tail := subj[sc:]
	if len(tail) < si.MinMatchLen {
		t.Fatalf("%q on %q: len(subj[startchar:])=%d < MinMatchLen=%d", patStr, subj, len(tail), si.MinMatchLen)
	}
	if si.IsPureLiteral {
		if len(si.LiteralPrefix) == 0 || !bytes.Contains(subj[startOffset:], si.LiteralPrefix) {
			t.Fatalf("%q on %q: IsPureLiteral=true but subj[%d:] missing %q", patStr, subj, startOffset, si.LiteralPrefix)
		}
	}
	if len(si.LiteralPrefix) > 0 && !bytes.HasPrefix(tail, si.LiteralPrefix) {
		t.Fatalf("%q on %q: tail %q missing LiteralPrefix %q", patStr, subj, tail, si.LiteralPrefix)
	}
	if len(si.LiteralSubstr) > 0 {
		if si.LiteralSubstrMinOffset < 0 || si.LiteralSubstrMinOffset > len(tail) {
			t.Fatalf("%q on %q: LiteralSubstrMinOffset=%d > len(tail)=%d", patStr, subj, si.LiteralSubstrMinOffset, len(tail))
		}
		windowEnd := len(tail)
		if maxOff, ok := si.LiteralSubstrMaxOffset.Get(); ok {
			windowEnd = min(len(tail), maxOff+len(si.LiteralSubstr))
		}
		window := tail[si.LiteralSubstrMinOffset:windowEnd]
		if !bytes.Contains(window, si.LiteralSubstr) {
			t.Fatalf("%q on %q: window %q [%d:%d] missing LiteralSubstr %q",
				patStr, subj, window, si.LiteralSubstrMinOffset, windowEnd, si.LiteralSubstr)
		}
	}
	foldedTail := asciiLowerCopy(tail)
	if len(si.ASCIIFoldedPrefix) > 0 {
		for _, b := range si.ASCIIFoldedPrefix {
			if b >= 0x80 || (b >= 'A' && b <= 'Z') {
				t.Fatalf("%q: non-normalized byte 0x%02x in ASCIIFoldedPrefix %q", patStr, b, si.ASCIIFoldedPrefix)
			}
		}
		if !bytes.HasPrefix(foldedTail, si.ASCIIFoldedPrefix) {
			t.Fatalf("%q on %q: foldedTail %q missing ASCIIFoldedPrefix %q", patStr, subj, foldedTail, si.ASCIIFoldedPrefix)
		}
	}
	if len(si.ASCIIFoldedSubstr) > 0 {
		for _, b := range si.ASCIIFoldedSubstr {
			if b >= 0x80 || (b >= 'A' && b <= 'Z') {
				t.Fatalf("%q: non-normalized byte 0x%02x in ASCIIFoldedSubstr %q", patStr, b, si.ASCIIFoldedSubstr)
			}
		}
		if si.ASCIIFoldedSubstrMinOffset < 0 || si.ASCIIFoldedSubstrMinOffset > len(foldedTail) {
			t.Fatalf("%q on %q: ASCIIFoldedSubstrMinOffset=%d > len(foldedTail)=%d",
				patStr, subj, si.ASCIIFoldedSubstrMinOffset, len(foldedTail))
		}
		windowEnd := len(foldedTail)
		if maxOff, ok := si.ASCIIFoldedSubstrMaxOffset.Get(); ok {
			windowEnd = min(len(foldedTail), maxOff+len(si.ASCIIFoldedSubstr))
		}
		window := foldedTail[si.ASCIIFoldedSubstrMinOffset:windowEnd]
		if !bytes.Contains(window, si.ASCIIFoldedSubstr) {
			t.Fatalf("%q on %q: folded window %q [%d:%d] missing ASCIIFoldedSubstr %q",
				patStr, subj, window, si.ASCIIFoldedSubstrMinOffset, windowEnd, si.ASCIIFoldedSubstr)
		}
	}
	if len(si.RequiredAnyOf) > 0 {
		if len(si.RequiredAnyOf) < 2 || len(si.RequiredAnyOf) > 16 {
			t.Fatalf("%q: len(RequiredAnyOf)=%d outside [2,16]", patStr, len(si.RequiredAnyOf))
		}
		hay := tail
		if si.RequiredAnyOfASCIIFolded {
			hay = foldedTail
		}
		hit := false
		for _, br := range si.RequiredAnyOf {
			if len(br) == 0 {
				t.Fatalf("%q: empty branch in RequiredAnyOf", patStr)
			}
			if si.RequiredAnyOfASCIIFolded {
				for _, b := range br {
					if b >= 0x80 || (b >= 'A' && b <= 'Z') {
						t.Fatalf("%q: non-normalized byte 0x%02x in RequiredAnyOf branch %q", patStr, b, br)
					}
				}
			}
			if bytes.Contains(hay, br) {
				hit = true
			}
		}
		if !hit {
			t.Fatalf("%q on %q: subject tail %q matched none of RequiredAnyOf=%q (folded=%v)",
				patStr, subj, tail, si.RequiredAnyOf, si.RequiredAnyOfASCIIFolded)
		}
	}
}

func TestStudyInfoAndUCPStartBits(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	// 1. Nil and zero-value Pattern safety + NoStartOptimize.
	var nilPat *Pattern
	if got := nilPat.StudyInfo(); got.Studied || got.IsPureLiteral || got.LiteralPrefix != nil || got.RequiredAnyOf != nil {
		t.Fatalf("nilPat.StudyInfo() = %+v, want zero StudyInfo", got)
	}
	var zeroPat Pattern
	if got := zeroPat.StudyInfo(); got.Studied || got.IsPureLiteral || got.LiteralPrefix != nil || got.RequiredAnyOf != nil {
		t.Fatalf("zeroPat.StudyInfo() = %+v, want zero StudyInfo", got)
	}

	patNoOpt, err := Compile(ctx, cpol, "^compac.*", CompileConfig{NoStartOptimize: true})
	if err != nil {
		t.Fatal(err)
	}
	if si := patNoOpt.StudyInfo(); si.Studied || si.LiteralPrefix != nil || si.IsAnchored {
		t.Fatalf("NoStartOptimize StudyInfo = %+v, want zero StudyInfo", si)
	}

	// MatchInvalidUTF + Anchored restarts anchored searches at each valid UTF-8
	// fragment (StartChar > 0), so IsAnchored must be false.
	patInvalidUTFAnchored, err := Compile(ctx, cpol, "compac.*", CompileConfig{MatchInvalidUTF: true, Anchored: true})
	if err != nil {
		t.Fatal(err)
	}
	if si := patInvalidUTFAnchored.StudyInfo(); si.IsAnchored || si.IsPureLiteral || string(si.LiteralPrefix) != "compac" {
		t.Fatalf("MatchInvalidUTF+Anchored StudyInfo = %+v, want IsAnchored=false, LiteralPrefix=\"compac\"", si)
	}
	fragSubj := []byte("abc\xffcompac_ok")
	mFrag, okFrag, err := patInvalidUTFAnchored.FindBytes(ctx, epol, fragSubj, MatchConfig{})
	if err != nil || !okFrag || mFrag.StartChar() != 4 {
		t.Fatalf("MatchInvalidUTF+Anchored FindBytes = (%+v, %v, %v), want StartChar=4", mFrag, okFrag, err)
	}
	assertStudyInfoHoldsOnMatch(t, "compac.* (MatchInvalidUTF+Anchored)", patInvalidUTFAnchored, fragSubj, mFrag, 0)

	// 2. Pure literal vs anchored / end-anchored / header-restricted / caseless literals.
	patPure, err := Compile(ctx, cpol, "Needle_42", CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	siPure := patPure.StudyInfo()
	if !siPure.Studied || !siPure.IsPureLiteral || siPure.IsAnchored || siPure.MinMatchLen != 9 ||
		string(siPure.LiteralPrefix) != "Needle_42" || string(siPure.LiteralSubstr) != "Needle_42" ||
		siPure.LiteralSubstrMinOffset != 0 || siPure.LiteralSubstrMaxOffset != SomeInt(0) ||
		string(siPure.ASCIIFoldedPrefix) != "needle_42" || string(siPure.ASCIIFoldedSubstr) != "needle_42" ||
		siPure.RequiredAnyOf != nil {
		t.Fatalf("pure literal StudyInfo = %+v", siPure)
	}

	for _, tc := range []struct {
		name       string
		pat        string
		cfg        CompileConfig
		wantAnchor bool
		wantPrefix string
	}{
		{"anchored_opt", "Needle", CompileConfig{Anchored: true}, true, "Needle"},
		{"end_anchored_opt", "Needle", CompileConfig{EndAnchored: true}, false, "Needle"},
		{"caret_non_multiline", "^compac.*", CompileConfig{}, true, "compac"},
		{"backslash_A", `\Aauth-api`, CompileConfig{}, true, "auth-api"},
		{"caret_multiline", "(?m)^compac.*", CompileConfig{}, false, "compac"},
		{"dotstar_anchor", "(?s).*foo", CompileConfig{}, false, ""},
		{"notempty_header", "(*NOTEMPTY)Needle", CompileConfig{}, false, "Needle"},
	} {
		p, err := Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("%s: Compile(%q) failed: %v", tc.name, tc.pat, err)
		}
		si := p.StudyInfo()
		if si.IsPureLiteral {
			t.Fatalf("%s (%q): IsPureLiteral = true, want false", tc.name, tc.pat)
		}
		if si.IsAnchored != tc.wantAnchor {
			t.Fatalf("%s (%q): IsAnchored = %v, want %v", tc.name, tc.pat, si.IsAnchored, tc.wantAnchor)
		}
		if string(si.LiteralPrefix) != tc.wantPrefix {
			t.Fatalf("%s (%q): LiteralPrefix = %q, want %q", tc.name, tc.pat, si.LiteralPrefix, tc.wantPrefix)
		}
	}

	// 3. ASCIIFolded soundness across UTF 'k'/'s' (Kelvin U+212A, long s U+017F),
	// CaselessRestrict, TurkishCasing, custom *Tables, and character classes.
	patDeadline, err := Compile(ctx, cpol, `(?i)^\d{4}.*DEADLINE_EXCEEDED`, CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatal(err)
	}
	siDeadline := patDeadline.StudyInfo()
	if !siDeadline.IsAnchored || string(siDeadline.LiteralSubstr) != "_" {
		t.Fatalf("(?i)^\\d{4}.*DEADLINE_EXCEEDED exact StudyInfo = %+v, want IsAnchored=true, LiteralSubstr=\"_\"", siDeadline)
	}
	if string(siDeadline.ASCIIFoldedSubstr) != "deadline_exceeded" ||
		siDeadline.ASCIIFoldedSubstrMinOffset != 4 || siDeadline.ASCIIFoldedSubstrMaxOffset.IsSet() {
		t.Fatalf("(?i)^\\d{4}.*DEADLINE_EXCEEDED StudyInfo = %+v", siDeadline)
	}

	patDiskUTF, err := Compile(ctx, cpol, `(?i)disk_full`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatal(err)
	}
	siDiskUTF := patDiskUTF.StudyInfo()
	if string(siDiskUTF.ASCIIFoldedPrefix) != "di" ||
		string(siDiskUTF.ASCIIFoldedSubstr) != "_full" ||
		siDiskUTF.ASCIIFoldedSubstrMinOffset != 4 ||
		siDiskUTF.ASCIIFoldedSubstrMaxOffset != SomeInt(7) {
		t.Fatalf("(?i)disk_full (UTF, unrestricted) StudyInfo = %+v, want prefix=\"di\", substr=\"_full\" [4..7]", siDiskUTF)
	}
	// Verify Kelvin U+212A and Latin small long s U+017F match patDiskUTF AND satisfy StudyInfo!
	kelvinSubj := []byte("xxDI\u017f\u212a_FULLyy")
	mKelvin, ok, err := patDiskUTF.FindBytes(ctx, epol, kelvinSubj, MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("patDiskUTF.FindBytes(%q) = (%v, %v), want match", kelvinSubj, ok, err)
	}
	assertStudyInfoHoldsOnMatch(t, `(?i)disk_full`, patDiskUTF, kelvinSubj, mKelvin, 0)

	patDiskRestrict, err := Compile(ctx, cpol, `(?i)disk_full`, CompileConfig{UTF: true, CaselessRestrict: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(patDiskRestrict.StudyInfo().ASCIIFoldedSubstr); got != "disk_full" {
		t.Fatalf("(?i)disk_full (CaselessRestrict) ASCIIFoldedSubstr = %q, want \"disk_full\"", got)
	}

	patDiskByte, err := Compile(ctx, cpol, `(?i)disk_full`, CompileConfig{UTF: false})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(patDiskByte.StudyInfo().ASCIIFoldedSubstr); got != "disk_full" {
		t.Fatalf("(?i)disk_full (byte mode) ASCIIFoldedSubstr = %q, want \"disk_full\"", got)
	}

	patTurkish, err := Compile(ctx, cpol, `(?i)limIt_exceeded`, CompileConfig{UTF: true, TurkishCasing: true})
	if err != nil {
		t.Fatal(err)
	}
	siTurkish := patTurkish.StudyInfo()
	if string(siTurkish.ASCIIFoldedSubstr) != "t_exceeded" {
		t.Fatalf("(?i)limIt_exceeded (TurkishCasing, UTF) ASCIIFoldedSubstr = %q, want \"t_exceeded\"", siTurkish.ASCIIFoldedSubstr)
	}
	turkishSubj := []byte("L\u0130M\u0131T_EXCEEDED")
	mTurk, ok, err := patTurkish.FindBytes(ctx, epol, turkishSubj, MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("patTurkish.FindBytes(%q) = (%v, %v), want match", turkishSubj, ok, err)
	}
	assertStudyInfoHoldsOnMatch(t, `(?i)limIt_exceeded`, patTurkish, turkishSubj, mTurk, 0)

	// Custom character table pairing 'a' (0x61) <-> '1' (0x31) in byte mode: 'a' must split ASCIIFolded!
	customSpec := DefaultTableSpec()
	customSpec.Upper['A'] = 'A'
	customSpec.Lower['A'] = 'A'
	customSpec.Props['A'] = CharProps{Word: true, Graph: true, Print: true}
	customSpec.Lower['1'] = 'a'
	customSpec.Upper['a'] = '1'
	customSpec.Props['1'] = CharProps{Upper: true, Word: true, Graph: true, Print: true}
	customTbl, err := NewTables(customSpec)
	if err != nil {
		t.Fatalf("NewTables(custom '1'<->'a') failed: %v", err)
	}
	patCustomFold, err := Compile(ctx, cpol, `(?i)bad_token`, CompileConfig{Tables: customTbl})
	if err != nil {
		t.Fatal(err)
	}
	siCustomFold := patCustomFold.StudyInfo()
	if string(siCustomFold.ASCIIFoldedSubstr) != "d_token" {
		t.Fatalf("custom table ('1'<->'a') ASCIIFoldedSubstr = %q, want \"d_token\"", siCustomFold.ASCIIFoldedSubstr)
	}
	customSubj := []byte("B1D_TOKEN")
	mCust, ok, err := patCustomFold.FindBytes(ctx, epol, customSubj, MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("patCustomFold.FindBytes(%q) = (%v, %v), want match", customSubj, ok, err)
	}
	assertStudyInfoHoldsOnMatch(t, `(?i)bad_token`, patCustomFold, customSubj, mCust, 0)

	// Character class case-pair folding: [dD][eE][aA][dD]
	patClassFold, err := Compile(ctx, cpol, `[dD][eE][aA][dD]_line`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(patClassFold.StudyInfo().ASCIIFoldedPrefix); got != "dead_line" {
		t.Fatalf("[dD][eE][aA][dD]_line ASCIIFoldedPrefix = %q, want \"dead_line\"", got)
	}

	// 4. RequiredAnyOf disjunctions + (*COMMIT) VM-prefilter isolation + slice immutability.
	patLogLevels, err := Compile(ctx, cpol, `(?:ERROR|WARN|FATAL|CRITICAL|TIMEOUT)`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatal(err)
	}
	siLevels := patLogLevels.StudyInfo()
	wantLevels := []string{"ERROR", "WARN", "FATAL", "CRITICAL", "TIMEOUT"}
	if siLevels.RequiredAnyOfASCIIFolded || len(siLevels.RequiredAnyOf) != len(wantLevels) {
		t.Fatalf("log levels StudyInfo = %+v", siLevels)
	}
	for i, w := range wantLevels {
		if string(siLevels.RequiredAnyOf[i]) != w {
			t.Fatalf("RequiredAnyOf[%d] = %q, want %q", i, siLevels.RequiredAnyOf[i], w)
		}
	}

	patAuthAPI, err := Compile(ctx, cpol, `(?i)^(?:auth|billing)-api`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatal(err)
	}
	siAuth := patAuthAPI.StudyInfo()
	if !siAuth.IsAnchored || !siAuth.RequiredAnyOfASCIIFolded || len(siAuth.RequiredAnyOf) != 2 ||
		string(siAuth.RequiredAnyOf[0]) != "auth-api" || string(siAuth.RequiredAnyOf[1]) != "billing-api" {
		t.Fatalf("(?i)^(?:auth|billing)-api StudyInfo = %+v", siAuth)
	}

	patDiskOrTimeout, err := Compile(ctx, cpol, `(?i)(?:disk_full|timeout)`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatal(err)
	}
	siDiskOrTimeout := patDiskOrTimeout.StudyInfo()
	if !siDiskOrTimeout.RequiredAnyOfASCIIFolded || len(siDiskOrTimeout.RequiredAnyOf) != 2 ||
		string(siDiskOrTimeout.RequiredAnyOf[0]) != "_full" || string(siDiskOrTimeout.RequiredAnyOf[1]) != "timeout" {
		t.Fatalf("(?i)(?:disk_full|timeout) StudyInfo = %+v", siDiskOrTimeout)
	}

	patTooManyAlts, err := Compile(ctx, cpol, `(?:a01|a02|a03|a04|a05|a06|a07|a08|a09|a10|a11|a12|a13|a14|a15|a16|a17)`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if patTooManyAlts.StudyInfo().RequiredAnyOf != nil {
		t.Fatalf(">16 branches RequiredAnyOf = %q, want nil", patTooManyAlts.StudyInfo().RequiredAnyOf)
	}

	patNestedTooManyAlts, err := Compile(ctx, cpol, `(?:(?:a01|a02|a03|a04|a05|a06|a07|a08|a09|a10)|(?:b01|b02|b03|b04|b05|b06|b07|b08))`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if patNestedTooManyAlts.StudyInfo().RequiredAnyOf != nil {
		t.Fatalf("nested >16 branches RequiredAnyOf = %q, want nil", patNestedTooManyAlts.StudyInfo().RequiredAnyOf)
	}

	patWildBranch, err := Compile(ctx, cpol, `(?:ERROR|\d+)`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if patWildBranch.StudyInfo().RequiredAnyOf != nil {
		t.Fatalf("(?:ERROR|\\d+) RequiredAnyOf = %q, want nil", patWildBranch.StudyInfo().RequiredAnyOf)
	}

	// Verify (*COMMIT) and (*SKIP) isolation: StudyInfo exposes pushdown literals,
	// while internal VM prefilter never skips (*COMMIT) or (*SKIP) at earlier candidates!
	patCommit, err := Compile(ctx, cpol, `(?<=a)(*COMMIT)ERROR`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(patCommit.StudyInfo().LiteralSubstr); got != "ERROR" {
		t.Fatalf("(?<=a)(*COMMIT)ERROR StudyInfo.LiteralSubstr = %q, want \"ERROR\"", got)
	}
	if ok, err := patCommit.Matches(ctx, epol, "aXXXX ERROR", MatchConfig{}); err != nil || ok {
		t.Fatalf("(?<=a)(*COMMIT)ERROR matched \"aXXXX ERROR\" = (%v, %v), want (false, nil)", ok, err)
	}

	patLeadCommit, err := Compile(ctx, cpol, `(*COMMIT)ab`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(patLeadCommit.StudyInfo().LiteralPrefix); got != "ab" {
		t.Fatalf("(*COMMIT)ab StudyInfo.LiteralPrefix = %q, want \"ab\"", got)
	}
	for _, mode := range []strategy.Mode{strategy.Auto, strategy.PrefilterVM} {
		if ok, err := patLeadCommit.Matches(strategy.WithForced(ctx, mode), epol, "axab", MatchConfig{}); err != nil || ok {
			t.Fatalf("(*COMMIT)ab on \"axab\" (mode=%v) = (%v, %v), want (false, nil)", mode, ok, err)
		}
		if ok, err := patLeadCommit.Matches(strategy.WithForced(ctx, mode), epol, "bxab", MatchConfig{}); err != nil || !ok {
			t.Fatalf("(*COMMIT)ab on \"bxab\" (mode=%v) = (%v, %v), want (true, nil)", mode, ok, err)
		}
	}

	patGroupSkip, err := Compile(ctx, cpol, `\d\d(?:(*SKIP)def){2}`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(patGroupSkip.StudyInfo().LiteralSubstr); got != "defdef" {
		t.Fatalf("\\d\\d(?:(*SKIP)def){2} StudyInfo.LiteralSubstr = %q, want \"defdef\"", got)
	}
	for _, mode := range []strategy.Mode{strategy.Auto, strategy.PrefilterVM} {
		if ok, err := patGroupSkip.Matches(strategy.WithForced(ctx, mode), epol, "123defdef", MatchConfig{}); err != nil || ok {
			t.Fatalf("\\d\\d(?:(*SKIP)def){2} on \"123defdef\" (mode=%v) = (%v, %v), want (false, nil)", mode, ok, err)
		}
	}

	// Verify (*ACCEPT) suppresses pushdown literal extraction.
	patAccept, err := Compile(ctx, cpol, `(?:a(*ACCEPT)|b)DEADLINE_EXCEEDED`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if si := patAccept.StudyInfo(); si.LiteralSubstr != nil || si.ASCIIFoldedSubstr != nil || si.RequiredAnyOf != nil {
		t.Fatalf("(*ACCEPT) StudyInfo extracted unsound literals: %+v", si)
	}

	// Mutating every slice returned by StudyInfo must never alias or mutate Pattern.
	mutInfo := patLogLevels.StudyInfo()
	mutInfo.RequiredAnyOf[0][0] = 'X'
	mutInfo.RequiredAnyOf[0] = []byte("MUTATED")
	if got := string(patLogLevels.StudyInfo().RequiredAnyOf[0]); got != "ERROR" {
		t.Fatalf("mutating RequiredAnyOf corrupted Pattern: got %q", got)
	}
	mutPure := patPure.StudyInfo()
	mutPure.LiteralPrefix[0] ^= 0xFF
	mutPure.LiteralSubstr[0] ^= 0xFF
	mutPure.ASCIIFoldedPrefix[0] ^= 0xFF
	mutPure.ASCIIFoldedSubstr[0] ^= 0xFF
	freshPure := patPure.StudyInfo()
	if string(freshPure.LiteralPrefix) != "Needle_42" || string(freshPure.LiteralSubstr) != "Needle_42" ||
		string(freshPure.ASCIIFoldedPrefix) != "needle_42" || string(freshPure.ASCIIFoldedSubstr) != "needle_42" {
		t.Fatalf("mutating StudyInfo slices corrupted Pattern: %+v", freshPure)
	}

	// Verify tight CompilePolicy work budget aborts disjunction and unrolled repeat analysis cleanly,
	// and exponential nested repeats over 0-byte or literal bodies remain bounded.
	tightCompile, err := NewCompilePolicy(CompilePolicyLimits{
		MaxWork:        BoundedLimit[uint64](12),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
		MaxParensNest:  BoundedLimit[uint32](250),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(ctx, tightCompile, `(?:alpha|bravo|charlie)-(?:delta|echo|foxtrot)-(?:golf|hotel)`, CompileConfig{}); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("Compile under tight MaxWork = %v, want ErrLimitExceeded", err)
	}

	expZeroPat := strings.Repeat("(?:", 15) + "(?(DEFINE)){64}" + strings.Repeat("){2}", 15)
	if _, err := Compile(ctx, DefaultCompilePolicy(), expZeroPat, CompileConfig{}); err != nil {
		t.Fatalf("Compile(expZeroPat, DefaultCompilePolicy) failed: %v", err)
	}
	// Verify study-phase work limit enforcement after compileDFA succeeds:
	// binary-search exact min work for expZeroPat and assert minWork-1 returns LimitWork.
	loW, hiW := uint64(1), uint64(20_000)
	for loW < hiW {
		mid := loW + (hiW-loW)/2
		pol, _ := NewCompilePolicy(CompilePolicyLimits{
			MaxWork:        BoundedLimit[uint64](mid),
			MaxMemoryBytes: UnlimitedLimit[uint64](),
			MaxParensNest:  BoundedLimit[uint32](250),
		})
		if _, err := Compile(ctx, pol, expZeroPat, CompileConfig{}); err == nil {
			hiW = mid
		} else {
			loW = mid + 1
		}
	}
	if loW > 5_000 {
		t.Fatalf("expZeroPat required %d work steps, want <= 5000 (0-byte repeat short-circuit)", loW)
	}
	expZeroBelow, err := NewCompilePolicy(CompilePolicyLimits{
		MaxWork:        BoundedLimit[uint64](loW - 1),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
		MaxParensNest:  BoundedLimit[uint32](250),
	})
	if err != nil {
		t.Fatal(err)
	}
	var le *LimitError
	if _, err := Compile(ctx, expZeroBelow, expZeroPat, CompileConfig{}); !errors.As(err, &le) || le.Phase != PhaseCompile || le.Kind != LimitWork {
		t.Fatalf("Compile(expZeroPat, MaxWork=%d) = %v, want PhaseCompile LimitWork", loW-1, err)
	}

	expLitPat := strings.Repeat("(?:", 15) + "a{64}" + strings.Repeat("){2}", 15)
	pExpLit, err := Compile(ctx, DefaultCompilePolicy(), expLitPat, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(expLitPat, DefaultCompilePolicy) failed: %v", err)
	}
	if len(pExpLit.StudyInfo().LiteralPrefix) != maxPushdownLiteralLen ||
		len(pExpLit.study.literalPrefix) != maxPushdownLiteralLen {
		t.Fatalf("expLitPat prefix lens = (push=%d, internal=%d), want %d",
			len(pExpLit.StudyInfo().LiteralPrefix), len(pExpLit.study.literalPrefix), maxPushdownLiteralLen)
	}
	// Compile expLitPat with MaxWork just enough for compileDFA (NoStartOptimize: true)
	// and assert enabling study exceeds that tight work budget via appendCaseExactBytes/appendPushdownBytes!
	loNoOpt, hiNoOpt := uint64(1), uint64(20_000)
	for loNoOpt < hiNoOpt {
		mid := loNoOpt + (hiNoOpt-loNoOpt)/2
		pol, _ := NewCompilePolicy(CompilePolicyLimits{
			MaxWork:        BoundedLimit[uint64](mid),
			MaxMemoryBytes: UnlimitedLimit[uint64](),
			MaxParensNest:  BoundedLimit[uint32](250),
		})
		if _, err := Compile(ctx, pol, expLitPat, CompileConfig{NoStartOptimize: true}); err == nil {
			hiNoOpt = mid
		} else {
			loNoOpt = mid + 1
		}
	}
	studyTightWork, err := NewCompilePolicy(CompilePolicyLimits{
		MaxWork:        BoundedLimit[uint64](loNoOpt + 10),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
		MaxParensNest:  BoundedLimit[uint32](250),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Compile(ctx, studyTightWork, expLitPat, CompileConfig{}); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("Compile(expLitPat, studyTightWork=%d) = %v, want ErrLimitExceeded", loNoOpt+10, err)
	}

	// 5. UCP & xclass UTF-8 lead-byte startBits verification.
	patHanEmoji, err := Compile(ctx, cpol, `\p{Han}+\s+\p{So}+`, CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatal(err)
	}
	if !patHanEmoji.study.hasStartBits {
		t.Fatalf("\\p{Han}+\\s+\\p{So}+ missing study.hasStartBits")
	}
	var wantHanSCXBits [32]byte
	ucp.OrPropertyStarterBitmap(&wantHanSCXBits, ucp.PTSCX, ucp.UcpHan, false, true)
	if patHanEmoji.study.startBits != wantHanSCXBits {
		t.Fatalf("\\p{Han} startBits = %x, want %x", patHanEmoji.study.startBits, wantHanSCXBits)
	}
	for b := 0; b < 0x80; b++ {
		if (patHanEmoji.study.startBits[b>>3] & (1 << (uint(b) & 7))) != 0 {
			t.Fatalf("\\p{Han} unexpectedly set ASCII starter bit 0x%02x", b)
		}
	}

	patStrictHan, err := Compile(ctx, cpol, `\p{sc=Han}+`, CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatal(err)
	}
	var wantHanSCBits [32]byte
	ucp.OrPropertyStarterBitmap(&wantHanSCBits, ucp.PTSC, ucp.UcpHan, false, true)
	if patStrictHan.study.startBits != wantHanSCBits {
		t.Fatalf("\\p{sc=Han} startBits = %x, want %x", patStrictHan.study.startBits, wantHanSCBits)
	}
	for b := 0; b < 0xE0; b++ {
		if (patStrictHan.study.startBits[b>>3] & (1 << (uint(b) & 7))) != 0 {
			t.Fatalf("\\p{sc=Han} unexpectedly set starter bit 0x%02x (< 0xE0)", b)
		}
	}

	// Callout-bearing patterns must preserve PCRE2 10.49 candidate callout order
	// (no extended UCP/class starter-peek skipping past leading callouts).
	patCalloutHan, err := Compile(ctx, cpol, `(?C1)\p{Han}`, CompileConfig{UTF: true, UCP: true})
	if err != nil {
		t.Fatal(err)
	}
	calloutCount := 0
	_, _, err = patCalloutHan.Find(ctx, epol, "abc", MatchConfig{
		Callout: func(v CalloutView) CalloutAction {
			_ = v.CalloutNumber()
			calloutCount++
			return CalloutPass()
		},
	})
	if err != nil || calloutCount != 3 {
		t.Fatalf("(?C1)\\p{Han} on \"abc\": calloutCount=%d err=%v, want 3", calloutCount, err)
	}

	// Anchored all-set startBits with callouts on empty subject in partial match
	// must retain hasStartBits and invoke 0 callouts, matching PCRE2 10.49.
	patCalloutAllSet, err := Compile(ctx, cpol, `^(?C1)(?:[\x00]|[\x01-\xff])`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	partialCallouts := 0
	pr, err := patCalloutAllSet.FindPartial(ctx, epol, "", PartialMatchConfig{
		Mode: PartialSoft,
		Callout: func(CalloutView) CalloutAction {
			partialCallouts++
			return CalloutPass()
		},
	})
	if err != nil || pr.Outcome() != PartialOutcomeNoMatch || partialCallouts != 0 {
		t.Fatalf("FindPartial(^(?C1)(?:[\\x00]|[\\x01-\\xff]), \"\") = (%v, callouts=%d, err=%v), want NoMatch & 0 callouts",
			pr.Outcome(), partialCallouts, err)
	}
	dfaPartialCallouts := 0
	dpr, err := patCalloutAllSet.DFAPartialMatch(ctx, epol, "", DFAPartialMatchConfig{
		Mode: PartialSoft,
		Callout: func(CalloutView) CalloutAction {
			dfaPartialCallouts++
			return CalloutPass()
		},
	})
	if err != nil || dpr.Outcome() != PartialOutcomeNoMatch || dfaPartialCallouts != 0 {
		t.Fatalf("DFAPartialMatch(^(?C1)(?:[\\x00]|[\\x01-\\xff]), \"\") = (%v, callouts=%d, err=%v), want NoMatch & 0 callouts",
			dpr.Outcome(), dfaPartialCallouts, err)
	}

	// Verify strategy parity across VM, PrefilterVM, Auto, and DFAMatch on UCP/xclass/eclass patterns.
	ucpPatterns := []string{
		`\p{Han}+\s+\p{So}+`,
		`\P{Han}+`,
		`\P{Any}`,
		`[\p{Han}\p{Hiragana}]+`,
		`(?[\p{L} - [a-z]])+`,
		`(?=a)[\p{Han}]*|b`,
		`(?=[a-z])[\p{L}]+`,
	}
	ucpSubjects := [][]byte{
		[]byte(""),
		[]byte("ascii only log line 12345"),
		[]byte("prefix 漢字 🚀✨ suffix"),
		[]byte("漢字かなカナ"),
		[]byte("abc UPPER ΩЖ漢"),
		[]byte("b"),
	}
	for _, patStr := range ucpPatterns {
		p, err := Compile(ctx, cpol, patStr, CompileConfig{UTF: true, UCP: true})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", patStr, err)
		}
		for _, subj := range ucpSubjects {
			mAuto, okAuto, err := p.FindBytes(strategy.WithForced(ctx, strategy.Auto), epol, subj, MatchConfig{})
			if err != nil {
				t.Fatalf("Auto FindBytes(%q, %q) err: %v", patStr, subj, err)
			}
			mVM, okVM, err := p.FindBytes(strategy.WithForced(ctx, strategy.VM), epol, subj, MatchConfig{})
			if err != nil {
				t.Fatalf("VM FindBytes(%q, %q) err: %v", patStr, subj, err)
			}
			if okAuto != okVM || (okAuto && mAuto.Span() != mVM.Span()) {
				t.Fatalf("Auto vs VM mismatch on %q / %q: auto=(%v,%+v) vm=(%v,%+v)",
					patStr, subj, okAuto, mAuto.Span(), okVM, mVM.Span())
			}
			if p.canRunPrefilterVM(0) {
				mPre, okPre, err := p.FindBytes(strategy.WithForced(ctx, strategy.PrefilterVM), epol, subj, MatchConfig{})
				if err != nil {
					t.Fatalf("PrefilterVM FindBytes(%q, %q) err: %v", patStr, subj, err)
				}
				if okPre != okVM || (okPre && mPre.Span() != mVM.Span()) {
					t.Fatalf("PrefilterVM vs VM mismatch on %q / %q: pre=(%v,%+v) vm=(%v,%+v)",
						patStr, subj, okPre, mPre.Span(), okVM, mVM.Span())
				}
			}
			_, okDFA, err := p.DFAMatchBytes(ctx, epol, subj, DFAMatchConfig{Shortest: true, MaxResults: SomeInt(1)})
			if err != nil {
				t.Fatalf("DFAMatchBytes(%q, %q) err: %v", patStr, subj, err)
			}
			if okDFA != okVM {
				t.Fatalf("DFA vs VM boolean mismatch on %q / %q: dfa=%v vm=%v", patStr, subj, okDFA, okVM)
			}
			if okAuto {
				assertStudyInfoHoldsOnMatch(t, patStr, p, subj, mAuto, 0)
			}
		}
	}

	// 6. Property matrix check: zero false negatives across diverse StudyInfo patterns and subjects.
	soundnessPatterns := []struct {
		pat string
		cfg CompileConfig
	}{
		{`^compac.*`, CompileConfig{UTF: true}},
		{`(?i)^\d{4}.*DEADLINE_EXCEEDED`, CompileConfig{UTF: true, UCP: true}},
		{`(?i)disk_full`, CompileConfig{UTF: true}},
		{`(?i)(?:ERROR|WARN|FATAL|CRITICAL|TIMEOUT)`, CompileConfig{UTF: true}},
		{`(?i).*(?:auth|billing)-api.*`, CompileConfig{UTF: true}},
		{`^\w{2}_(?:\d{4}:DEADLINE_EXCEEDED)+`, CompileConfig{UTF: true}},
		{`(?:foo.*DEADLINE_EXCEEDED|bar.*DEADLINE_EXCEEDED)`, CompileConfig{UTF: true}},
		{`abc\Kdef`, CompileConfig{UTF: true}},
		{`(?=abcd)abc`, CompileConfig{UTF: true}},
		{`(x)?(?(1)alpha_one|bravo_two)`, CompileConfig{UTF: true}},
		{`(?:ab){2,}-service`, CompileConfig{UTF: true}},
		{`^compac.*`, CompileConfig{NoStartOptimize: true}},
		{`compac.*`, CompileConfig{MatchInvalidUTF: true, Anchored: true}},
		{`(?i)disk_full`, CompileConfig{UTF: false, UCP: true}},
		{`(?i)service_token`, CompileConfig{UTF: true, MatchWord: true}},
		{`(?i)status=cRiTiCaL`, CompileConfig{UTF: true, MatchLine: true}},
		{`(?:foo(*THEN)bar|bravo_two)`, CompileConfig{UTF: true}},
		{`xx(*PRUNE)abcdef`, CompileConfig{UTF: true}},
		{`xx(*SKIP)abcdef`, CompileConfig{UTF: true}},
	}
	soundnessSubjects := [][]byte{
		[]byte("compact_table_01"),
		[]byte("abc\xffcompact_table_01"),
		[]byte("2026-11-23 err: deadline_exceeded in rpc"),
		[]byte("2026\nDEADLINE_EXCEEDED"),
		[]byte("warn: DI\u017f\u212a_FULL on shard 3"),
		[]byte("warn: DISK_FULL on shard 3"),
		[]byte("rpc service_token ok"),
		[]byte("status=cRiTiCaL"),
		[]byte("https://internal/v2/Billing-API/health"),
		[]byte("az_2026:DEADLINE_EXCEEDED2027:DEADLINE_EXCEEDED"),
		[]byte("bar---DEADLINE_EXCEEDED"),
		[]byte("xxabcdefyy"),
		[]byte("abcd"),
		[]byte("bravo_two"),
		[]byte("foo_wrong bravo_two"),
		[]byte("ababab-service"),
	}
	allCompiled := make([]*Pattern, len(soundnessPatterns))
	for i, sp := range soundnessPatterns {
		p, err := Compile(ctx, cpol, sp.pat, sp.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", sp.pat, err)
		}
		allCompiled[i] = p
	}
	for i, sp := range soundnessPatterns {
		p := allCompiled[i]
		matchedAtLeastOnce := false
		for _, subj := range soundnessSubjects {
			for _, startOff := range []int{0, min(2, len(subj))} {
				m, ok, err := p.FindBytes(ctx, epol, subj, MatchConfig{StartOffset: startOff})
				if err != nil {
					if errors.Is(err, ErrInvalidConfig) {
						continue
					}
					t.Fatalf("FindBytes(%q, %q, off=%d) err: %v", sp.pat, subj, startOff, err)
				}
				if ok {
					if startOff == 0 {
						matchedAtLeastOnce = true
					}
					assertStudyInfoHoldsOnMatch(t, sp.pat, p, subj, m, startOff)
				}
			}
		}
		if !matchedAtLeastOnce {
			t.Fatalf("pattern %q matched zero test subjects; soundness check would be vacuous", sp.pat)
		}
		// Verify StudyInfo deterministic stability across repeated calls.
		s1 := p.StudyInfo()
		s2 := p.StudyInfo()
		if !bytes.Equal(s1.LiteralPrefix, s2.LiteralPrefix) ||
			!bytes.Equal(s1.LiteralSubstr, s2.LiteralSubstr) ||
			!bytes.Equal(s1.ASCIIFoldedPrefix, s2.ASCIIFoldedPrefix) ||
			!bytes.Equal(s1.ASCIIFoldedSubstr, s2.ASCIIFoldedSubstr) ||
			!slices.EqualFunc(s1.RequiredAnyOf, s2.RequiredAnyOf, bytes.Equal) {
			t.Fatalf("non-deterministic StudyInfo on %q", sp.pat)
		}
	}
}

func TestUCPAutoPossessAndLeadRepeatBumpalong(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	epol := DefaultExecPolicy()

	// Custom character table marking 'a' as Space to verify propDisjointFromCharOp
	// evaluates custom 8-bit character tables rather than assuming default ASCII classes.
	customSpec := DefaultTables().Spec()
	customSpec.Props['a'].Space = true
	customTbl, err := NewTables(customSpec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}

	// 1. Overlapping UCP properties must never be falsely auto-possessified.
	overlapCases := []struct {
		name string
		pat  string
		cfg  CompileConfig
		subj string
		want Span
	}{
		{
			name: "Hiragana_scx_Katakana_scx_shared_U30FC",
			pat:  `\p{Hiragana}+\p{Katakana}`,
			cfg:  CompileConfig{UTF: true},
			subj: "あー",
			want: NewSpan(0, 6),
		},
		{
			name: "Common_sc_Hiragana_scx_shared_U30FC",
			pat:  `\p{sc=Common}+\p{scx=Hiragana}`,
			cfg:  CompileConfig{UTF: true},
			subj: "-ー",
			want: NewSpan(0, 4),
		},
		{
			name: "Not_Hiragana_sc_Hiragana_scx_shared_U30FC",
			pat:  `\P{sc=Hiragana}+\p{scx=Hiragana}`,
			cfg:  CompileConfig{UTF: true},
			subj: "aー",
			want: NewSpan(0, 4),
		},
		{
			name: "Ogham_Space_shared_U1680",
			pat:  `\p{Ogham}+\s`,
			cfg:  CompileConfig{UTF: true, UCP: true},
			subj: "\u1680\u1680",
			want: NewSpan(0, 6),
		},
		{
			name: "Mongolian_Space_shared_U180E",
			pat:  `\p{Mongolian}+\s`,
			cfg:  CompileConfig{UTF: true, UCP: true},
			subj: "\u180e\u180e",
			want: NewSpan(0, 6),
		},
		{
			name: "UCP_Word_Mn_shared_U0301",
			pat:  `\w+\p{Mn}`,
			cfg:  CompileConfig{UTF: true, UCP: true},
			subj: "a\u0301",
			want: NewSpan(0, 3),
		},
		{
			name: "UCP_Word_Pc_shared_underscore",
			pat:  `\w+\p{Pc}`,
			cfg:  CompileConfig{UTF: true, UCP: true},
			subj: "a_",
			want: NewSpan(0, 2),
		},
		{
			name: "UCP_Word_Pc_shared_undertie",
			pat:  `\w+\p{Pc}`,
			cfg:  CompileConfig{UTF: true, UCP: true},
			subj: "a\u203f",
			want: NewSpan(0, 4),
		},
		{
			name: "UCP_Word_char_U0301",
			pat:  `\w+\x{0301}`,
			cfg:  CompileConfig{UTF: true, UCP: true},
			subj: "a\u0301",
			want: NewSpan(0, 3),
		},
		{
			name: "Custom_Tables_Ll_Space_overlap",
			pat:  `\p{Ll}+\s`,
			cfg:  CompileConfig{UTF: true, Tables: customTbl},
			subj: "aa",
			want: NewSpan(0, 2),
		},
		{
			name: "UCP_Space_Cf_shared_U180E",
			pat:  `\s+\p{Cf}`,
			cfg:  CompileConfig{UTF: true, UCP: true},
			subj: "\u180e\u180e",
			want: NewSpan(0, 6),
		},
		{
			name: "Not_Lu_Not_Ll_shared_digit",
			pat:  `\P{Lu}+\P{Ll}`,
			cfg:  CompileConfig{UTF: true},
			subj: "00",
			want: NewSpan(0, 2),
		},
		{
			name: "Not_Lamp_Alnum_shared_digit",
			pat:  `\P{L&}+\p{Xan}`,
			cfg:  CompileConfig{UTF: true},
			subj: "00",
			want: NewSpan(0, 2),
		},
		{
			name: "UCP_Word_GC_M_shared_U0301",
			pat:  `\w+\p{M}`,
			cfg:  CompileConfig{UTF: true, UCP: true},
			subj: "a\u0301",
			want: NewSpan(0, 3),
		},
	}
	for _, tc := range overlapCases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Compile(ctx, cpol, tc.pat, tc.cfg)
			if err != nil {
				t.Fatalf("Compile(%q) err: %v", tc.pat, err)
			}
			if p.autoPossessedCount != 0 {
				t.Fatalf("Compile(%q) autoPossessedCount = %d, want 0", tc.pat, p.autoPossessedCount)
			}
			m, ok, err := p.Find(ctx, epol, tc.subj, MatchConfig{})
			if err != nil || !ok || m.Span() != tc.want {
				t.Fatalf("Find(%q, %q) = (%v, %+v, %v), want (true, %+v, nil)", tc.pat, tc.subj, ok, m.Span(), err, tc.want)
			}
			dr, okDFA, err := p.DFAMatchBytes(ctx, epol, []byte(tc.subj), DFAMatchConfig{})
			if err != nil || !okDFA || len(dr.Spans()) == 0 || dr.Spans()[0] != tc.want {
				t.Fatalf("DFAMatchBytes(%q, %q) = (%v, %+v, %v), want (true, %+v, nil)", tc.pat, tc.subj, okDFA, dr.Spans(), err, tc.want)
			}
		})
	}

	// 2. Disjoint UCP / character-property / class pairs MUST be auto-possessified.
	possessCountCases := []struct {
		pat       string
		cfg       CompileConfig
		wantCount int
		wantLead  bool
	}{
		{`\p{Han}+\s+\p{So}+`, CompileConfig{UTF: true}, 3, true},
		{`\p{Han}+\s+\p{So}+`, CompileConfig{UTF: true, UCP: true}, 3, true},
		{`\p{Han}+\h+\p{So}+`, CompileConfig{UTF: true}, 3, true},
		{`\p{Han}+\v+\p{So}+`, CompileConfig{UTF: true}, 3, true},
		{`[0-9]+\p{Ll}+`, CompileConfig{UTF: true}, 2, true},
		{`\p{Ll}+[0-9]+`, CompileConfig{UTF: true}, 2, true},
		{`\p{Cc}+\p{Xuc}+`, CompileConfig{UTF: true}, 2, true},
		{`.++\r`, CompileConfig{Newline: NewlineCRLF}, 0, false},
		{`\X++!`, CompileConfig{UTF: true}, 0, false},
		{`a++(?<=ba)x`, CompileConfig{UTF: true}, 0, false},
		{`\p{Han}++\K\s+`, CompileConfig{UTF: true}, 1, false},
		{`\p{Han}+\s+\p{So}+`, CompileConfig{UTF: true, NoStartOptimize: true}, 3, false},
		// Callout preservation: generalized UCP/class/charProp auto-possessification
		// must be suppressed when explicit or automatic callouts are present.
		{`^[0-9]+(?C1)\p{Space}`, CompileConfig{UTF: true}, 0, false},
		{`^\p{Han}+(?C1)\s`, CompileConfig{UTF: true}, 0, false},
		{`^\p{Han}+\s`, CompileConfig{UTF: true, AutoCallout: true}, 0, false},
		{`\p{L}+(?C1)\p{Lt}`, CompileConfig{UCP: true}, 0, false},
		{`\w+(?C1)\p{Po}`, CompileConfig{UTF: true, UCP: true}, 0, false},
		{`^\p{Pc}+(?C1)\W`, CompileConfig{UTF: true, UCP: true}, 0, false},
		{`^\p{Mn}+(?C1)\W`, CompileConfig{UTF: true, UCP: true}, 0, false},
		{`^\W+(?C1)\p{Pc}`, CompileConfig{UTF: true, UCP: true}, 0, false},
		{`^\P{sc=Common}+(?C1)\P{sc=Latin}`, CompileConfig{UTF: false, UCP: true}, 1, false},
		{`\p{L}+(?C1)\p{N}`, CompileConfig{UTF: true}, 1, false},
	}
	for _, tc := range possessCountCases {
		p, err := Compile(ctx, cpol, tc.pat, tc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) err: %v", tc.pat, err)
		}
		if p.autoPossessedCount != tc.wantCount {
			t.Fatalf("Compile(%q, %+v) autoPossessedCount = %d, want %d", tc.pat, tc.cfg, p.autoPossessedCount, tc.wantCount)
		}
		if p.hasLeadPossRepeat != tc.wantLead {
			t.Fatalf("Compile(%q, %+v) hasLeadPossRepeat = %v, want %v", tc.pat, tc.cfg, p.hasLeadPossRepeat, tc.wantLead)
		}
	}

	// Verify callout invocation count and flags on generalized pairs under (?C1) and AutoCallout.
	for _, cc := range []struct {
		pat       string
		cfg       CompileConfig
		subj      string
		wantCalls int
	}{
		{`^[0-9]+(?C1)\p{Space}`, CompileConfig{UTF: true}, "12x", 2},
		{`^\p{Han}+(?C1)\s`, CompileConfig{UTF: true}, "漢字x", 2},
		{`^\p{L}+(?C1)\p{Lt}`, CompileConfig{UCP: true}, "ab", 2},
		{`^\w+(?C1)\p{Po}`, CompileConfig{UTF: true, UCP: true}, "ab", 2},
		{`^\p{Pc}+(?C1)\W`, CompileConfig{UTF: true, UCP: true}, "__a", 2},
		{`^\W+(?C1)\p{Pc}`, CompileConfig{UTF: true, UCP: true}, "!!a", 2},
		{`^\P{sc=Common}+(?C1)\P{sc=Latin}`, CompileConfig{UTF: false, UCP: true}, "AAB", 1},
	} {
		pCall, err := Compile(ctx, cpol, cc.pat, cc.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) err: %v", cc.pat, err)
		}
		calls := 0
		_, ok, err := pCall.Find(ctx, epol, cc.subj, MatchConfig{
			Callout: func(CalloutView) CalloutAction {
				calls++
				return CalloutPass()
			},
		})
		if err != nil || ok || calls != cc.wantCalls {
			t.Fatalf("Find(%q, %q) = (ok=%v, calls=%d, err=%v), want (false, %d, nil)",
				cc.pat, cc.subj, ok, calls, err, cc.wantCalls)
		}
	}

	// 3. Verify strategy parity and edge cases for leading possessive repeater bumpalong
	// (including opRepeatChar, captures in prog[1..], min >= 2, non-UTF, CRLF, NotEmpty,
	// EndAnchored, OffsetLimit, StartOffset > 0, LinearFallback, and excluded opRepeatDot / opRepeatExtUni / \K).
	parityPatterns := []struct {
		pat string
		cfg CompileConfig
	}{
		{`\p{Han}+\s+(\p{So}+)`, CompileConfig{UTF: true, UseOffsetLimit: true}},
		{`\p{Han}{2,}+\s+(\p{So}+)`, CompileConfig{UTF: true, UseOffsetLimit: true}},
		{`[\p{Han}\p{Greek}]+\s+(\d+)`, CompileConfig{UTF: true, UseOffsetLimit: true}},
		{`\x{0100}++(a+)`, CompileConfig{UTF: true, UseOffsetLimit: true}},
		{`(?i)\xff++(a+)`, CompileConfig{UTF: false, UCP: true, UseOffsetLimit: true}},
		{`[a-z]++([0-9]+)`, CompileConfig{UTF: false, UseOffsetLimit: true}},
		{`a++(b+)`, CompileConfig{UTF: false, UseOffsetLimit: true}},
		{`[a-z]{3,}+!`, CompileConfig{UTF: false, UseOffsetLimit: true}},
		{`\w++!`, CompileConfig{Newline: NewlineCRLF, UseOffsetLimit: true}},
		{`.++\r`, CompileConfig{Newline: NewlineCRLF, UseOffsetLimit: true}},
		{`\X++\x{0301}`, CompileConfig{UTF: true, UseOffsetLimit: true}},
		{`\p{Han}++\K\s+`, CompileConfig{UTF: true, UseOffsetLimit: true}},
	}
	paritySubjects := []string{
		"",
		"日本語",
		"日本語テスト 🚀🔥 東京 2026 🌊🎯 alpha 漢字 🌟✨",
		"日 テスト 東 2026 漢字 🌟",
		"xxx\u0100\u0100\u0100yyy\u0100aa",
		string([]byte{'x', 0xFF, 0xFF, 'y', 0xFF, 'a', 'a'}),
		"ab!cd!efg!h",
		"aaaaa",
		"foo\r\nbar!",
		"\r\n\r",
		"e\u0301x\u0301",
	}
	matchConfigs := []MatchConfig{
		{},
		{NoUTFCheck: true},
		{LinearFallback: true},
		{NotEmpty: true},
		{NotEmptyAtStart: true},
		{Anchored: true},
		{EndAnchored: true},
		{StartOffset: 3},
		{OffsetLimit: SomeInt(12)},
	}
	for _, pp := range parityPatterns {
		pOpt, err := Compile(ctx, cpol, pp.pat, pp.cfg)
		if err != nil {
			t.Fatalf("Compile(%q) err: %v", pp.pat, err)
		}
		noOptCfg := pp.cfg
		noOptCfg.NoStartOptimize = true
		pRef, err := Compile(ctx, cpol, pp.pat, noOptCfg)
		if err != nil {
			t.Fatalf("Compile(%q, NoStartOptimize) err: %v", pp.pat, err)
		}
		for _, subj := range paritySubjects {
			for _, mcfg := range matchConfigs {
				if mcfg.NoUTFCheck && !pp.cfg.UTF {
					continue
				}
				if mcfg.StartOffset > len(subj) {
					continue
				}
				if pp.cfg.UTF && mcfg.StartOffset > 0 && mcfg.StartOffset < len(subj) && (subj[mcfg.StartOffset]&0xC0) == 0x80 {
					continue
				}
				mGotStr, okGotStr, errGotStr := pOpt.Find(ctx, epol, subj, mcfg)
				mGotBytes, okGotBytes, errGotBytes := pOpt.FindBytes(ctx, epol, []byte(subj), mcfg)
				mRef, okRef, errRef := pRef.Find(strategy.WithForced(ctx, strategy.VM), epol, subj, mcfg)
				if (errGotStr != nil) != (errRef != nil) || (errGotBytes != nil) != (errRef != nil) {
					t.Fatalf("err mismatch on %q / %q / %+v: str=%v bytes=%v ref=%v",
						pp.pat, subj, mcfg, errGotStr, errGotBytes, errRef)
				}
				if errRef != nil {
					continue
				}
				if okGotStr != okRef || okGotBytes != okRef {
					t.Fatalf("ok mismatch on %q / %q / %+v: str=%v bytes=%v ref=%v",
						pp.pat, subj, mcfg, okGotStr, okGotBytes, okRef)
				}
				if okRef {
					if mGotStr.Span() != mRef.Span() || mGotBytes.Span() != mRef.Span() ||
						mGotStr.StartChar() != mRef.StartChar() || mGotBytes.StartChar() != mRef.StartChar() {
						t.Fatalf("span/startchar mismatch on %q / %q / %+v: str=(%+v,%d) bytes=(%+v,%d) ref=(%+v,%d)",
							pp.pat, subj, mcfg,
							mGotStr.Span(), mGotStr.StartChar(),
							mGotBytes.Span(), mGotBytes.StartChar(),
							mRef.Span(), mRef.StartChar())
					}
					if pOpt.CaptureCount() >= 1 {
						gGot, okG := mGotBytes.Group(1)
						gRef, okGRef := mRef.Group(1)
						if okG != okGRef || gGot != gRef {
							t.Fatalf("group 1 mismatch on %q / %q: got=(%+v,%v) ref=(%+v,%v)",
								pp.pat, subj, gGot, okG, gRef, okGRef)
						}
					}
				}
			}
		}
	}

	// 4. Verify bounded ExecPolicy MaxWork enforcement inside stepLeadPossRepeat.
	pBounded, err := Compile(ctx, cpol, `\p{Han}+\s+\p{So}+`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile err: %v", err)
	}
	tightPol, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](8),
		MaxDepth:       UnlimitedLimit[uint64](),
		MaxMemoryBytes: UnlimitedLimit[uint64](),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy err: %v", err)
	}
	longHan := strings.Repeat("漢字", 256)
	_, _, err = pBounded.Find(ctx, tightPol, longHan, MatchConfig{})
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("Find under MaxWork=8 err = %v, want ErrLimitExceeded", err)
	}
	_, _, err = pBounded.FindBytes(ctx, tightPol, []byte(longHan), MatchConfig{})
	if !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("FindBytes under MaxWork=8 err = %v, want ErrLimitExceeded", err)
	}
}

func TestCompileFusedStudyAndDFAPossess(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	epol := DefaultExecPolicy()

	// 1. \d{1,3}+a and auto-possessified \d{1,3}a lower directly to [dfaOpBra, dfaOpDigit, dfaOpTypePosUpto, ...] without dfaOpOnce wrapper.
	for _, patStr := range []string{`\d{1,3}+a`, `\d{1,3}a`} {
		p, err := Compile(ctx, cpol, patStr, CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q): %v", patStr, err)
		}
		if len(p.dfa.code) < 3 || p.dfa.code[1].op != dfaOpDigit || p.dfa.code[2].op != dfaOpTypePosUpto {
			t.Fatalf("%q dfa.code[1..2] = (%v, %v), want (dfaOpDigit, dfaOpTypePosUpto)", patStr, p.dfa.code[1].op, p.dfa.code[2].op)
		}
		if !p.dfaFallbackEligible {
			t.Fatalf("%q dfaFallbackEligible = false, want true", patStr)
		}
		dm, ok, err := p.DFAMatch(ctx, epol, "xx12a", DFAMatchConfig{})
		if err != nil || !ok || dm.Span() != NewSpan(2, 5) {
			t.Fatalf("DFAMatch(%q, \"xx12a\") = (%v, %v, %v), want [2,5)", patStr, dm.Span(), ok, err)
		}
	}

	// 2. MaxLookbehind() gated fast path (\A, \b, \B -> 1) vs (*FAIL) stop inside lookbehind (-> 0).
	for _, patStr := range []string{`\Afoo`, `\bfoo`, `\Bfoo`} {
		p, err := Compile(ctx, cpol, patStr, CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(%q): %v", patStr, err)
		}
		if p.MaxLookbehind() != 1 {
			t.Fatalf("%q MaxLookbehind() = %d, want 1", patStr, p.MaxLookbehind())
		}
	}
	pFailLB, err := Compile(ctx, cpol, `(?<=(*FAIL)\A)b`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if pFailLB.MaxLookbehind() != 0 {
		t.Fatalf("(?<=(*FAIL)\\A)b MaxLookbehind() = %d, want 0", pFailLB.MaxLookbehind())
	}

	// 3. Guarded ASCII-folded pushdown extraction:
	// - [Aa]b (case-sensitive bracket pair) sets hasASCIIFoldBenefit -> ASCIIFoldedPrefix = "ab", LiteralPrefix = nil.
	pBracketPair, err := Compile(ctx, cpol, `[Aa][Zz]_tail`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	siPair := pBracketPair.StudyInfo()
	if len(siPair.LiteralPrefix) != 0 || string(siPair.ASCIIFoldedPrefix) != "az_tail" || string(siPair.ASCIIFoldedSubstr) != "az_tail" {
		t.Fatalf("[Aa][Zz]_tail StudyInfo = (exPref=%q, foPref=%q, foSub=%q), want (\"\", \"az_tail\", \"az_tail\")",
			siPair.LiteralPrefix, siPair.ASCIIFoldedPrefix, siPair.ASCIIFoldedSubstr)
	}

	// - (?:αhello|βhello) (case-sensitive non-ASCII prefix + shared ASCII tail) promotes ASCIIFoldedSubstr = "hello".
	pGreekAlt, err := Compile(ctx, cpol, `(?:αhello|βhello)`, CompileConfig{UTF: true})
	if err != nil {
		t.Fatal(err)
	}
	siGreek := pGreekAlt.StudyInfo()
	if string(siGreek.ASCIIFoldedSubstr) != "hello" || len(siGreek.RequiredAnyOf) != 2 || siGreek.RequiredAnyOfASCIIFolded {
		t.Fatalf("(?:αhello|βhello) StudyInfo = (foSub=%q, anyOf=%q, folded=%v)",
			siGreek.ASCIIFoldedSubstr, siGreek.RequiredAnyOf, siGreek.RequiredAnyOfASCIIFolded)
	}

	// - (?:foo|FOO) (case-sensitive mixed ASCII upper+lower) promotes ASCIIFoldedSubstr = "foo" alongside exact RequiredAnyOf.
	pMixedAlt, err := Compile(ctx, cpol, `(?:foo|FOO)`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	siMixed := pMixedAlt.StudyInfo()
	if string(siMixed.ASCIIFoldedSubstr) != "foo" || len(siMixed.RequiredAnyOf) != 2 || siMixed.RequiredAnyOfASCIIFolded {
		t.Fatalf("(?:foo|FOO) StudyInfo = (foSub=%q, anyOf=%q, folded=%v)",
			siMixed.ASCIIFoldedSubstr, siMixed.RequiredAnyOf, siMixed.RequiredAnyOfASCIIFolded)
	}

	// - Adjacent literal coalescing in evalPushdownDisjunction: `(?:GET|POST) HTTP/1\.1`
	pHTTPAlt, err := Compile(ctx, cpol, `(?:GET|POST) HTTP/1\.1`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	siHTTP := pHTTPAlt.StudyInfo()
	if len(siHTTP.RequiredAnyOf) != 2 || string(siHTTP.RequiredAnyOf[0]) != "GET HTTP/1.1" || string(siHTTP.RequiredAnyOf[1]) != "POST HTTP/1.1" {
		t.Fatalf("HTTP disjunction = %q, want [\"GET HTTP/1.1\", \"POST HTTP/1.1\"]", siHTTP.RequiredAnyOf)
	}

	// 4. findDFAMinLength 0-indexed backrefCache (including repeated cache hits after lower group) and skipWrapperKet on quantified recursion.
	pBackrefMin, err := Compile(ctx, cpol, `(abc)(defg)\2\1\2\1`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if pBackrefMin.MinMatchLength() != 21 {
		t.Fatalf("(abc)(defg)\\2\\1\\2\\1 MinMatchLength() = %d, want 21", pBackrefMin.MinMatchLength())
	}
	pRecWrap, err := Compile(ctx, cpol, `a|(?:b(?R)+c)`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if pRecWrap.MinMatchLength() != 1 {
		t.Fatalf("a|(?:b(?R)+c) MinMatchLength() = %d, want 1", pRecWrap.MinMatchLength())
	}

	// 5. Conditional astCond children hasLit propagation and fused VM+pushdown (*COMMIT) max-offset split.
	pCondDisj, err := Compile(ctx, cpol, `(x)?(?(1)FOO|BAR)`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	siCond := pCondDisj.StudyInfo()
	if len(siCond.RequiredAnyOf) != 2 || string(siCond.RequiredAnyOf[0]) != "FOO" || string(siCond.RequiredAnyOf[1]) != "BAR" {
		t.Fatalf("(x)?(?(1)FOO|BAR) RequiredAnyOf = %q, want [\"FOO\", \"BAR\"]", siCond.RequiredAnyOf)
	}

	for _, patStr := range []string{`a(*COMMIT)\d{2}bcdef`, `a(?:(*COMMIT)x|\d{2})bcdef`} {
		pCommitSplit, err := Compile(ctx, cpol, patStr, CompileConfig{})
		if err != nil {
			t.Fatal(err)
		}
		wantMin := 3
		if patStr == `a(?:(*COMMIT)x|\d{2})bcdef` {
			wantMin = 2
		}
		if string(pCommitSplit.study.literalSubstr) != "bcdef" || pCommitSplit.study.literalSubstrMinOff != wantMin || pCommitSplit.study.literalSubstrMaxOff != -1 {
			t.Fatalf("%s VM substr = (%q, %d, %d), want (\"bcdef\", %d, -1)",
				patStr, pCommitSplit.study.literalSubstr, pCommitSplit.study.literalSubstrMinOff, pCommitSplit.study.literalSubstrMaxOff, wantMin)
		}
		siCommit := pCommitSplit.StudyInfo()
		if string(siCommit.LiteralSubstr) != "bcdef" || siCommit.LiteralSubstrMinOffset != wantMin || siCommit.LiteralSubstrMaxOffset != SomeInt(3) {
			t.Fatalf("%s pushdown substr = (%q, %d, %v), want (\"bcdef\", %d, SomeInt(3))",
				patStr, siCommit.LiteralSubstr, siCommit.LiteralSubstrMinOffset, siCommit.LiteralSubstrMaxOffset, wantMin)
		}
	}

	// 6. Script-run StudyInfo inner substring unwrapping via c.hasScriptRun.
	for _, tc := range []struct {
		pat     string
		wantSub string
		wantMin int
	}{
		{`(*sr:\d+foobar)`, "foobar", 1},
		{`(*sr:foo\d+barbaz)`, "barbaz", 4},
		{`(*asr:\d+DEADLINE_EXCEEDED)`, "DEADLINE_EXCEEDED", 1},
	} {
		pSR, err := Compile(ctx, cpol, tc.pat, CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(%q): %v", tc.pat, err)
		}
		siSR := pSR.StudyInfo()
		if string(siSR.LiteralSubstr) != tc.wantSub || siSR.LiteralSubstrMinOffset != tc.wantMin || siSR.LiteralSubstrMaxOffset.IsSet() {
			t.Fatalf("%s StudyInfo substr = (%q, min=%d, max=%v), want (%q, %d, NoInt)",
				tc.pat, siSR.LiteralSubstr, siSR.LiteralSubstrMinOffset, siSR.LiteralSubstrMaxOffset, tc.wantSub, tc.wantMin)
		}
	}

	// 7. Auto-possessification across callouts before and inside repeated groups, plus pc==0 subroutine group target and budget enforcement.
	for _, tc := range []struct {
		pat             string
		subj            string
		utf             bool
		failCallout     bool
		wantVMCallouts  int
		wantDFACallouts int
		skipDFACheck    bool
	}{
		{pat: `^[0-9]+(?C1)(?:a)++b`, subj: "12xb", wantVMCallouts: 2, wantDFACallouts: 2},
		{pat: `^[0-9]+(?C1)(a)++b`, subj: "12xb", wantVMCallouts: 2, wantDFACallouts: 2},
		{pat: `^[0-9]+(?C1)(?>a)++b`, subj: "12xb", wantVMCallouts: 2, wantDFACallouts: 2},
		{pat: `^[0-9]+(?C1)(?:a?){1,2}+b`, subj: "12xb", wantVMCallouts: 2, wantDFACallouts: 2},
		{pat: `^[0-9]+(?C1)(?:a?){2,}+b`, subj: "12xb", wantVMCallouts: 2, wantDFACallouts: 2},
		{pat: `^[0-9]+(?C1)(?:a){1,2}+b`, subj: "12xb", wantVMCallouts: 1, wantDFACallouts: 1},
		{pat: `^(?:[0-9]+(?C1)){1}+0`, subj: "12x0", wantVMCallouts: 1, wantDFACallouts: 1},
		{pat: `^(?:[0-9]+(?C1)){1}+0`, subj: "12x0", failCallout: true, wantVMCallouts: 1, wantDFACallouts: 1},
		{pat: `^(?:[0-9]+(?C1))?+0`, subj: "12x0", wantVMCallouts: 1, wantDFACallouts: 1},
		{pat: `^(?:[0-9]+(?C1))++b`, subj: "12xb", wantVMCallouts: 1, wantDFACallouts: 1},
		{pat: `^(?:[0-9]+(?C1))++b`, subj: "12xb", failCallout: true, wantVMCallouts: 1, wantDFACallouts: 1},
		{pat: `^(?:[0-9]+(?C1))*+b`, subj: "12xb", wantVMCallouts: 1, wantDFACallouts: 1},
		{pat: `^(?>[0-9]+(?C1))++0`, subj: "12x0", wantVMCallouts: 1, wantDFACallouts: 2},
		{pat: `^(?>[0-9]+(?C1))++0`, subj: "12x0", failCallout: true, wantVMCallouts: 2, wantDFACallouts: 2},
		{pat: `^(?>[0-9]+(?C1))+0`, subj: "12x0", wantVMCallouts: 1, wantDFACallouts: 2},
		{pat: `^(?>[0-9]+(?C1))+0`, subj: "12x0", failCallout: true, wantVMCallouts: 2, wantDFACallouts: 2},
		{pat: `^(*asr:[0-9]+(?C1))0`, subj: "12x0", utf: true, failCallout: true, wantVMCallouts: 1, skipDFACheck: true},
		{pat: `^(*asr:a+(?C1))+a`, subj: "aaxa", utf: true, failCallout: true, wantVMCallouts: 1, skipDFACheck: true},
		{pat: `^(?:[0-9]+(?C1)){2}b`, subj: "123xb", wantVMCallouts: 5, wantDFACallouts: 4},
		{pat: `^(?:[0-9]+(?C1)){1,2}b`, subj: "123xb", wantVMCallouts: 5, wantDFACallouts: 4},
		{pat: `^(?:[0-9]+(?C1)){0,2}b`, subj: "123xb", wantVMCallouts: 5, wantDFACallouts: 4},
		{pat: `^(?:[0-9]+(?C1)){2}+0`, subj: "123x0", wantVMCallouts: 3, wantDFACallouts: 4},
		{pat: `^(?:[0-9]+(?C1)){2,}+0`, subj: "123x0", wantVMCallouts: 3, wantDFACallouts: 5},
		{pat: `^(?:a[0-9]+(?C1)){2}0`, subj: "a12a34x0", failCallout: true, wantVMCallouts: 1, wantDFACallouts: 1},
		{pat: `^(?:a[0-9]+(?C1)){2}`, subj: "a123", wantVMCallouts: 1, wantDFACallouts: 1},
	} {
		pPossCo, err := Compile(ctx, cpol, tc.pat, CompileConfig{UTF: tc.utf, UCP: tc.utf})
		if err != nil {
			t.Fatalf("Compile(%q): %v", tc.pat, err)
		}
		vmCount := 0
		if _, _, err := pPossCo.Find(ctx, epol, tc.subj, MatchConfig{
			Callout: func(CalloutView) CalloutAction {
				vmCount++
				if tc.failCallout {
					return CalloutFail()
				}
				return CalloutPass()
			},
		}); err != nil {
			t.Fatalf("Find(%q): %v", tc.pat, err)
		}
		if vmCount != tc.wantVMCallouts {
			t.Fatalf("Find(%q, %q, fail=%v) callouts = %d, want %d", tc.pat, tc.subj, tc.failCallout, vmCount, tc.wantVMCallouts)
		}
		if !tc.skipDFACheck {
			dfaCount := 0
			if _, _, err := pPossCo.DFAMatch(ctx, epol, tc.subj, DFAMatchConfig{
				Callout: func(CalloutView) CalloutAction {
					dfaCount++
					if tc.failCallout {
						return CalloutFail()
					}
					return CalloutPass()
				},
			}); err != nil {
				t.Fatalf("DFAMatch(%q): %v", tc.pat, err)
			}
			if dfaCount != tc.wantDFACallouts {
				t.Fatalf("DFAMatch(%q, %q, fail=%v) callouts = %d, want %d", tc.pat, tc.subj, tc.failCallout, dfaCount, tc.wantDFACallouts)
			}
		}
	}

	pDupSub, err := Compile(ctx, cpol, `(?|(a))(b)(?|(c))(?1)`, CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if m, ok, err := pDupSub.Find(ctx, epol, "abca", MatchConfig{}); err != nil || !ok || m.Span() != (Span{Start: 0, End: 4}) {
		t.Fatalf("(?|(a))(b)(?|(c))(?1) on \"abca\" = (%+v, %v, %v), want span {0,4}", m, ok, err)
	}
	if _, ok, err := pDupSub.Find(ctx, epol, "abcc", MatchConfig{}); err != nil || ok {
		t.Fatalf("(?|(a))(b)(?|(c))(?1) on \"abcc\" = (ok=%v, err=%v), want no match", ok, err)
	}

	tightMemPol, err := NewCompilePolicy(CompilePolicyLimits{
		MaxWork:        BoundedLimit[uint64](50_000),
		MaxMemoryBytes: BoundedLimit[uint64](8 * 1024),
		MaxParensNest:  BoundedLimit[uint32](250),
	})
	if err != nil {
		t.Fatal(err)
	}
	var limErr *LimitError
	if _, err := Compile(ctx, tightMemPol, `((((((((((a+(?C1)){2}){2}){2}){2}){2}){2}){2}){2}){2}){2}b`, CompileConfig{}); !errors.As(err, &limErr) || limErr.Phase != PhaseCompile || limErr.Kind != LimitMemory {
		t.Fatalf("Compile(nested multi-copy callout repeat) err = %v, want PhaseCompile/LimitMemory", err)
	}
}
