package ucp_test

import (
	"context"
	"strings"
	"testing"
	"testing/quick"

	"github.com/greatliontech/pcre-go/internal/ucp"
)

func TestUnicodeVersion(t *testing.T) {
	if ucp.UnicodeVersion != "17.0.0" {
		t.Fatalf("UnicodeVersion = %q, want %q", ucp.UnicodeVersion, "17.0.0")
	}
}

func TestLookupAndOtherCase(t *testing.T) {
	// 'A' (0x41) -> Lu, Latin, OtherCase 'a' (0x61)
	recA := ucp.Lookup('A')
	if uint16(recA.Chartype) != ucp.UcpLu {
		t.Fatalf("Lookup('A').Chartype = %d, want %d (UcpLu)", recA.Chartype, ucp.UcpLu)
	}
	if uint16(recA.Script) != ucp.UcpLatin {
		t.Fatalf("Lookup('A').Script = %d, want %d (UcpLatin)", recA.Script, ucp.UcpLatin)
	}
	if uint16(recA.Category()) != ucp.UcpL {
		t.Fatalf("Lookup('A').Category() = %d, want %d (UcpL)", recA.Category(), ucp.UcpL)
	}
	if uint16(recA.BidiClass()) != ucp.UcpBidiL {
		t.Fatalf("Lookup('A').BidiClass() = %d, want %d (UcpBidiL)", recA.BidiClass(), ucp.UcpBidiL)
	}
	if got := ucp.OtherCase('A'); got != 'a' {
		t.Fatalf("OtherCase('A') = %U, want 'a'", got)
	}
	if got := ucp.OtherCase('a'); got != 'A' {
		t.Fatalf("OtherCase('a') = %U, want 'A'", got)
	}
	if got := ucp.OtherCase('0'); got != '0' {
		t.Fatalf("OtherCase('0') = %U, want '0'", got)
	}
	// Boundary code points where ch-1, ch, and ch+1 have distinct records,
	// plus cross-block code points (BlockSize = 128).
	if got := uint16(ucp.Lookup('@').Chartype); got != ucp.UcpPo {
		t.Fatalf("Lookup('@').Chartype = %d, want %d (UcpPo)", got, ucp.UcpPo)
	}
	if got := ucp.OtherCase('Z'); got != 'z' {
		t.Fatalf("OtherCase('Z') = %U, want 'z'", got)
	}
	if got := uint16(ucp.Lookup('[').Chartype); got != ucp.UcpPs {
		t.Fatalf("Lookup('[').Chartype = %d, want %d (UcpPs)", got, ucp.UcpPs)
	}
	if got := ucp.OtherCase('z'); got != 'Z' {
		t.Fatalf("OtherCase('z') = %U, want 'Z'", got)
	}
	if got := uint16(ucp.Lookup('{').Chartype); got != ucp.UcpPs {
		t.Fatalf("Lookup('{').Chartype = %d, want %d (UcpPs)", got, ucp.UcpPs)
	}
	// U+00DF ('ß', block 1) maps to U+1E9E ('ẞ'), and 'k' has multi-char Caseset != 0 (k/K/K).
	if got := ucp.OtherCase(0x00DF); got != 0x1E9E {
		t.Fatalf("OtherCase(U+00DF) = %U, want U+1E9E", got)
	}
	if recK := ucp.Lookup('k'); recK.Caseset == 0 {
		t.Fatalf("Lookup('k').Caseset = 0, want non-zero")
	}

	// Out-of-range codepoints return DummyRecord.
	for _, cp := range []rune{-1, -100, 0x110000, 0x1FFFFF} {
		rec := ucp.Lookup(cp)
		if rec != ucp.DummyRecord {
			t.Fatalf("Lookup(%#x) = %+v, want DummyRecord %+v", cp, rec, ucp.DummyRecord)
		}
		if got := ucp.OtherCase(cp); got != cp {
			t.Fatalf("OtherCase(%#x) = %#x, want %#x", cp, got, cp)
		}
	}

	if err := quick.Check(func(raw uint32) bool {
		cp := rune(raw % (ucp.MaxCodePoint + 1))
		rec := ucp.Lookup(cp)
		other := ucp.OtherCase(cp)
		if other < 0 || other > ucp.MaxCodePoint {
			return false
		}
		if uint16(rec.Chartype) > ucp.UcpZs {
			return false
		}
		if uint16(rec.Category()) > ucp.UcpZ {
			return false
		}
		if uint16(rec.Script) >= ucp.UcpScriptCount {
			return false
		}
		return true
	}, nil); err != nil {
		t.Fatalf("LookupAndOtherCase property failed: %v", err)
	}
}

func TestHasBoolPropAndScriptX(t *testing.T) {
	recA := ucp.Lookup('A')
	if !recA.HasBoolProp(ucp.UcpASCII) || !ucp.HasBoolProp('A', ucp.UcpASCII) {
		t.Fatalf("'A' should have UcpASCII")
	}
	if !recA.HasBoolProp(ucp.UcpAlphabetic) {
		t.Fatalf("'A' should have UcpAlphabetic")
	}
	if !recA.HasBoolProp(ucp.UcpUppercase) {
		t.Fatalf("'A' should have UcpUppercase")
	}
	if recA.HasBoolProp(ucp.UcpLowercase) {
		t.Fatalf("'A' should not have UcpLowercase")
	}
	if recA.HasBoolProp(ucp.UcpBpropCount) {
		t.Fatalf("out-of-range bool prop should return false")
	}

	// U+0640 ARABIC TATWEEL is Common script with Arabic and Syriac in Script_Extensions.
	recTatweel := ucp.Lookup(0x0640)
	if !recTatweel.HasScriptX(ucp.UcpArabic) || !ucp.HasScriptX(0x0640, ucp.UcpArabic) {
		t.Fatalf("U+0640 should have ScriptX Arabic")
	}
	if !recTatweel.HasScriptX(ucp.UcpSyriac) {
		t.Fatalf("U+0640 should have ScriptX Syriac")
	}
	if recTatweel.HasScriptX(ucp.UcpLatin) {
		t.Fatalf("U+0640 should not have ScriptX Latin")
	}
	if recTatweel.HasScriptX(ucp.UcpScriptCount) {
		t.Fatalf("out-of-range script should return false")
	}
}

func TestResolveProperty(t *testing.T) {
	tests := []struct {
		spec        string
		wantType    uint16
		wantVal     uint16
		wantNeg     bool
		wantMalform bool
		wantUnrecog bool
	}{
		{spec: "L", wantType: ucp.PTGC, wantVal: ucp.UcpL},
		{spec: "^L", wantType: ucp.PTGC, wantVal: ucp.UcpL, wantNeg: true},
		{spec: "Lu", wantType: ucp.PTPC, wantVal: ucp.UcpLu},
		{spec: "L&", wantType: ucp.PTLamp, wantVal: 0},
		{spec: "Lc", wantType: ucp.PTLamp, wantVal: 0},
		{spec: "Any", wantType: ucp.PTAny, wantVal: 0},
		{spec: "Latin", wantType: ucp.PTSCX, wantVal: ucp.UcpLatin},
		{spec: "sc=Latin", wantType: ucp.PTSC, wantVal: ucp.UcpLatin},
		{spec: "script:Latin", wantType: ucp.PTSC, wantVal: ucp.UcpLatin},
		{spec: "sc=TaiTham", wantType: ucp.PTSC, wantVal: ucp.UcpTaiTham},
		{spec: "scx=Latin", wantType: ucp.PTSCX, wantVal: ucp.UcpLatin},
		{spec: "script_extensions = Latin", wantType: ucp.PTSCX, wantVal: ucp.UcpLatin},
		{spec: "bc=L", wantType: ucp.PTBidiCl, wantVal: ucp.UcpBidiL},
		{spec: "bidi_class:AL", wantType: ucp.PTBidiCl, wantVal: ucp.UcpBidiAL},
		{spec: "Xan", wantType: ucp.PTAlnum, wantVal: 0},
		{spec: "Xsp", wantType: ucp.PTSpace, wantVal: 0},
		{spec: "Xps", wantType: ucp.PTPXSpace, wantVal: 0},
		{spec: "Xwd", wantType: ucp.PTWord, wantVal: 0},
		{spec: "Xuc", wantType: ucp.PTUCNC, wantVal: 0},
		// Invalid cases: empty or all-ignored characters -> ERR47 (unrecognized);
		// >48 normalized characters or non-ASCII/disallowed char -> ERR46 (malformed).
		{spec: "", wantUnrecog: true},
		{spec: "___", wantUnrecog: true},
		{spec: "^", wantUnrecog: true},
		{spec: "sc=NotAScript", wantUnrecog: true},
		{spec: "sc=Lu", wantUnrecog: true},
		{spec: "scx=Lu", wantUnrecog: true},
		{spec: "bc=Latin", wantUnrecog: true},
		{spec: "unknown_prefix=Latin", wantUnrecog: true},
		{spec: "L$u", wantMalform: true},
		{spec: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", wantUnrecog: true},  // 48 chars: fits buffer, unknown property
		{spec: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", wantMalform: true}, // 49 chars: overflows 48-char limit
	}

	for _, tc := range tests {
		gotType, gotVal, gotNeg, gotMalform, gotUnrecog := ucp.ResolveProperty(tc.spec)
		if gotMalform != tc.wantMalform || gotUnrecog != tc.wantUnrecog {
			t.Errorf("ResolveProperty(%q) err = (malformed=%v, unrecognized=%v), want (%v, %v)",
				tc.spec, gotMalform, gotUnrecog, tc.wantMalform, tc.wantUnrecog)
			continue
		}
		if tc.wantMalform || tc.wantUnrecog {
			continue
		}
		if gotType != tc.wantType || gotVal != tc.wantVal || gotNeg != tc.wantNeg {
			t.Errorf("ResolveProperty(%q) = (%d, %d, %v), want (%d, %d, %v)",
				tc.spec, gotType, gotVal, gotNeg, tc.wantType, tc.wantVal, tc.wantNeg)
		}
	}
}

func TestMatchPropertyAndHelpers(t *testing.T) {
	if !ucp.IsAnyI('i') || !ucp.IsAnyI('I') || !ucp.IsAnyI(0x0130) || !ucp.IsAnyI(0x0131) || ucp.IsAnyI('a') {
		t.Fatal("IsAnyI mismatch")
	}
	if !ucp.IsDottedI('i') || !ucp.IsDottedI(0x0130) || ucp.IsDottedI('I') || ucp.IsDottedI(0x0131) {
		t.Fatal("IsDottedI mismatch")
	}
	if !ucp.IsUCPWord('A') || !ucp.IsUCPWord('9') || !ucp.IsUCPWord('_') || !ucp.IsUCPWord('é') || !ucp.IsUCPWord(0x0300) || ucp.IsUCPWord(' ') {
		t.Fatal("IsUCPWord mismatch")
	}
	for _, r := range []rune{0x09, 0x20, 0xA0, 0x1680, 0x180E, 0x2000, 0x200A, 0x202F, 0x205F, 0x3000} {
		if !ucp.IsHSpace(r) || ucp.IsVSpace(r) {
			t.Fatalf("IsHSpace(%#x) expected true, IsVSpace false", r)
		}
	}
	for _, r := range []rune{0x0A, 0x0B, 0x0C, 0x0D, 0x85, 0x2028, 0x2029} {
		if !ucp.IsVSpace(r) || ucp.IsHSpace(r) {
			t.Fatalf("IsVSpace(%#x) expected true, IsHSpace false", r)
		}
	}

	// PTAny, PTLamp, PTGC, PTPC, PTSC, PTSCX, PTBool, PTWord, PTAlnum, PTSpace, PTPXSpace, PTUCNC, PTBidiCl, PTClist.
	if !ucp.MatchProperty('x', ucp.PTAny, 0) {
		t.Fatal("PTAny should match 'x'")
	}
	if !ucp.MatchProperty('A', ucp.PTLamp, 0) || !ucp.MatchProperty('a', ucp.PTLamp, 0) || !ucp.MatchProperty(0x01C5, ucp.PTLamp, 0) || ucp.MatchProperty('0', ucp.PTLamp, 0) {
		t.Fatal("PTLamp mismatch")
	}
	if !ucp.MatchProperty('A', ucp.PTGC, ucp.UcpL) || ucp.MatchProperty('0', ucp.PTGC, ucp.UcpL) {
		t.Fatal("PTGC mismatch")
	}
	if !ucp.MatchProperty('A', ucp.PTPC, ucp.UcpLu) || ucp.MatchProperty('a', ucp.PTPC, ucp.UcpLu) {
		t.Fatal("PTPC mismatch")
	}
	if !ucp.MatchProperty('A', ucp.PTSC, ucp.UcpLatin) || ucp.MatchProperty('Ω', ucp.PTSC, ucp.UcpLatin) {
		t.Fatal("PTSC mismatch")
	}
	if !ucp.MatchProperty(0x0640, ucp.PTSCX, ucp.UcpArabic) || ucp.MatchProperty(0x0640, ucp.PTSC, ucp.UcpArabic) {
		t.Fatal("PTSCX vs PTSC mismatch on U+0640")
	}
	if !ucp.MatchProperty('A', ucp.PTBool, ucp.UcpASCII) || ucp.MatchProperty('é', ucp.PTBool, ucp.UcpASCII) {
		t.Fatal("PTBool mismatch")
	}
	if !ucp.MatchProperty('_', ucp.PTWord, 0) || ucp.MatchProperty('_', ucp.PTAlnum, 0) || !ucp.MatchProperty('A', ucp.PTAlnum, 0) {
		t.Fatal("PTWord/PTAlnum mismatch")
	}
	if !ucp.MatchProperty('\t', ucp.PTSpace, 0) || !ucp.MatchProperty('\v', ucp.PTSpace, 0) || !ucp.MatchProperty(0x00A0, ucp.PTSpace, 0) {
		t.Fatal("PTSpace/PTPXSpace mismatch")
	}
	if !ucp.MatchProperty('$', ucp.PTUCNC, 0) || !ucp.MatchProperty('é', ucp.PTUCNC, 0) || ucp.MatchProperty('a', ucp.PTUCNC, 0) || ucp.MatchProperty(0xD800, ucp.PTUCNC, 0) {
		t.Fatal("PTUCNC mismatch")
	}
	if !ucp.MatchProperty('A', ucp.PTBidiCl, ucp.UcpBidiL) || ucp.MatchProperty('0', ucp.PTBidiCl, ucp.UcpBidiL) {
		t.Fatal("PTBidiCl mismatch")
	}
	recK := ucp.Lookup('k')
	if !ucp.MatchProperty('K', ucp.PTClist, uint16(recK.Caseset)) || !ucp.MatchProperty(0x212A, ucp.PTClist, uint16(recK.Caseset)) || ucp.MatchProperty('a', ucp.PTClist, uint16(recK.Caseset)) {
		t.Fatal("PTClist mismatch")
	}
}

func TestMatchExtUniAndCheckScriptRun(t *testing.T) {
	// Combining mark sequence: 'e' + U+0301 (combining acute accent) -> single \X cluster.
	comb := "e\u0301x"
	end, _, st := ucp.MatchExtUni(nil, ucp.NewStringSubject(comb, true), 'e', 1, 0, len(comb), 0, ^uint64(0))
	if st != ucp.ScanOK || end != len("e\u0301") {
		t.Fatalf("MatchExtUni(\"e\\u0301x\") = (%d, %v), want (%d, ScanOK)", end, st, len("e\u0301"))
	}
	endB, _, stB := ucp.MatchExtUni(nil, ucp.NewBytesSubject([]byte(comb), true), 'e', 1, 0, len(comb), 0, ^uint64(0))
	if stB != ucp.ScanOK || endB != len("e\u0301") {
		t.Fatalf("MatchExtUni([]byte(\"e\\u0301x\")) = (%d, %v), want (%d, ScanOK)", endB, stB, len("e\u0301"))
	}

	// CRLF -> single \X cluster of 2 bytes across both UTF and raw 8-bit modes.
	crlf := []byte("\r\nx")
	if end, _, st := ucp.MatchExtUni(nil, ucp.NewBytesSubject(crlf, false), '\r', 1, 0, len(crlf), 0, ^uint64(0)); st != ucp.ScanOK || end != 2 {
		t.Fatalf("MatchExtUni(\"\\r\\nx\") = (%d, %v), want (2, ScanOK)", end, st)
	}

	// Regional indicator pairs (U+1F1FA U+1F1F8 U+1F1FA -> first two pair up = 8 bytes).
	flags := "\U0001F1FA\U0001F1F8\U0001F1FA"
	if end, _, st := ucp.MatchExtUni(nil, ucp.NewStringSubject(flags, true), '\U0001F1FA', 4, 0, len(flags), 0, ^uint64(0)); st != ucp.ScanOK || end != 8 {
		t.Fatalf("MatchExtUni(3 regional indicators) = (%d, %v), want (8, ScanOK)", end, st)
	}

	// Prepend (U+0600) does not break before printable ASCII, while non-ASCII Other ("Ωβ") breaks immediately.
	prep := "\u0600x!"
	if end, _, st := ucp.MatchExtUni(nil, ucp.NewStringSubject(prep, true), '\u0600', len("\u0600"), 0, len(prep), 0, ^uint64(0)); st != ucp.ScanOK || end != len("\u0600x") {
		t.Fatalf("MatchExtUni(Prepend+ASCII) = (%d, %v), want (%d, ScanOK)", end, st, len("\u0600x"))
	}
	nonASCII := "Ωβ"
	if end, _, st := ucp.MatchExtUni(nil, ucp.NewStringSubject(nonASCII, true), 'Ω', len("Ω"), 0, len(nonASCII), 0, ^uint64(0)); st != ucp.ScanOK || end != len("Ω") {
		t.Fatalf("MatchExtUni(\"Ωβ\") = (%d, %v), want (%d, ScanOK)", end, st, len("Ω"))
	}

	// Script run check: pure Latin + Common digits succeeds; mixing Latin and Greek fails;
	// mixing ASCII digits ('1', DigitSets[0]) and Arabic-Indic digits ('\u0661', DigitSets[1]) fails;
	// last DigitSets entry (Segmented digits U+1FBF0..U+1FBF9) succeeds within its own digit set and fails mixed with '1'.
	if ok, _, st := ucp.CheckScriptRun(nil, ucp.NewStringSubject("Hello123", true), 0, len("Hello123"), 0, ^uint64(0)); st != ucp.ScanOK || !ok {
		t.Fatalf("CheckScriptRun(\"Hello123\") = (%v, %v), want (true, ScanOK)", ok, st)
	}
	if ok, _, st := ucp.CheckScriptRun(nil, ucp.NewBytesSubject([]byte("HelloΩ"), true), 0, len("HelloΩ"), 0, ^uint64(0)); st != ucp.ScanOK || ok {
		t.Fatalf("CheckScriptRun(\"HelloΩ\") = (%v, %v), want (false, ScanOK)", ok, st)
	}
	if ok, _, st := ucp.CheckScriptRun(nil, ucp.NewStringSubject("1\u0661", true), 0, len("1\u0661"), 0, ^uint64(0)); st != ucp.ScanOK || ok {
		t.Fatalf("CheckScriptRun(\"1\\u0661\") (mixed decimal digit scripts) = (%v, %v), want (false, ScanOK)", ok, st)
	}
	if ok, _, st := ucp.CheckScriptRun(nil, ucp.NewStringSubject("\U0001FBF0\U0001FBF9", true), 0, len("\U0001FBF0\U0001FBF9"), 0, ^uint64(0)); st != ucp.ScanOK || !ok {
		t.Fatalf("CheckScriptRun(segmented digits) = (%v, %v), want (true, ScanOK)", ok, st)
	}
	if ok, _, st := ucp.CheckScriptRun(nil, ucp.NewStringSubject("9\U0001FBF9", true), 0, len("9\U0001FBF9"), 0, ^uint64(0)); st != ucp.ScanOK || ok {
		t.Fatalf("CheckScriptRun(\"9\\U0001FBF9\") = (%v, %v), want (false, ScanOK)", ok, st)
	}

	// Bounded ScanWorkLimit and ScanCancelled enforcement without closures.
	longComb := "e" + strings.Repeat("\u0301", 300)
	limTick := ucp.ScanTickLimit(0, true, 0, 0) // 64th tick exceeds maxWork=0
	if _, ticks, st := ucp.MatchExtUni(nil, ucp.NewStringSubject(longComb, true), 'e', 1, 0, len(longComb), 0, limTick); st != ucp.ScanWorkLimit || ticks != 64 {
		t.Fatalf("MatchExtUni(ScanWorkLimit) = (ticks=%d, st=%v), want (64, ScanWorkLimit)", ticks, st)
	}
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ticks, st := ucp.CheckScriptRun(cctx, ucp.NewStringSubject(strings.Repeat("a", 300), true), 0, 300, 0, ^uint64(0)); st != ucp.ScanCancelled || ticks != 256 {
		t.Fatalf("CheckScriptRun(ScanCancelled) = (ticks=%d, st=%v), want (256, ScanCancelled)", ticks, st)
	}

	// CaselessSet bounds and Turkish dotted/dotless slices.
	if got := ucp.CaselessSet(0); len(got) != 0 {
		t.Fatalf("CaselessSet(0) = %v, want empty", got)
	}
	if got := ucp.CaselessSet(9999); len(got) != 0 {
		t.Fatalf("CaselessSet(9999) = %v, want empty", got)
	}
	if got := ucp.CaselessSet(0x80000000); len(got) != 0 {
		t.Fatalf("CaselessSet(0x80000000) = %v, want empty", got)
	}
	if got := ucp.CaselessSet(^uint32(0)); len(got) != 0 {
		t.Fatalf("CaselessSet(^uint32(0)) = %v, want empty", got)
	}
	dotted := ucp.CaselessSet(ucp.TurkishDottedICaseset)
	dotless := ucp.CaselessSet(ucp.TurkishDottedICaseset + 3)
	if len(dotted) != 2 || dotted[0] != 'i' || dotted[1] != 0x0130 || len(dotless) != 2 || dotless[0] != 'I' || dotless[1] != 0x0131 {
		t.Fatalf("Turkish CaselessSet slices = %v / %v", dotted, dotless)
	}

	// DecodeUTF8Rune and DecodeMultiByteRune parity across ASCII, 2..4-byte UTF-8,
	// surrogates, overlongs, and truncated sequences on both string and []byte.
	for _, tc := range []struct {
		raw   string
		wantR rune
		wantN int
	}{
		{"\x00", 0x00, 1},
		{"A", 'A', 1},
		{"\x7f", 0x7F, 1},
		{"α", 'α', 2},
		{"\xe0\xa0\x80", 0x0800, 3},
		{"€", '€', 3},
		{"\xed\xa0\x80", 0xD800, 3},
		{"😀", '😀', 4},
		{"\xc0\xaf", 0xFFFD, 1},
		{"\xe2\x82", 0xFFFD, 1},
		{"\xf0\x9f\x98", 0xFFFD, 1},
	} {
		rS, nS := ucp.DecodeUTF8Rune(tc.raw)
		rB, nB := ucp.DecodeUTF8Rune([]byte(tc.raw))
		if rS != tc.wantR || nS != tc.wantN || rB != tc.wantR || nB != tc.wantN {
			t.Fatalf("DecodeUTF8Rune(%x) = str(%U,%d) bytes(%U,%d), want (%U,%d)", tc.raw, rS, nS, rB, nB, tc.wantR, tc.wantN)
		}
		if tc.raw[0] >= 0x80 {
			mS, mnS := ucp.DecodeMultiByteRune(tc.raw, tc.raw[0])
			mB, mnB := ucp.DecodeMultiByteRune([]byte(tc.raw), tc.raw[0])
			if mS != tc.wantR || mnS != tc.wantN || mB != tc.wantR || mnB != tc.wantN {
				t.Fatalf("DecodeMultiByteRune(%x) = str(%U,%d) bytes(%U,%d), want (%U,%d)", tc.raw, mS, mnS, mB, mnB, tc.wantR, tc.wantN)
			}
		}
	}
}

func TestOrPropertyStarterBitmapExhaustive(t *testing.T) {
	type propSpec struct {
		name  string
		ptype uint16
		pdata uint16
	}
	specs := make([]propSpec, 0, len(ucp.PropertyTable)+8)
	seen := make(map[[2]uint16]bool, len(ucp.PropertyTable)+8)
	addSpec := func(name string, pt, pd uint16) {
		key := [2]uint16{pt, pd}
		if !seen[key] {
			seen[key] = true
			specs = append(specs, propSpec{name: name, ptype: pt, pdata: pd})
		}
	}
	for _, entry := range ucp.PropertyTable {
		addSpec(entry.Name, entry.Type, entry.Value)
		if entry.Type == ucp.PTSCX {
			addSpec("sc:"+entry.Name, ucp.PTSC, entry.Value)
		}
		if entry.Type == ucp.PTSC {
			addSpec("scx:"+entry.Name, ucp.PTSCX, entry.Value)
		}
	}
	for _, rec := range ucp.Records {
		for sc := uint16(ucp.UcpUnknown); sc <= ucp.UcpScriptCount+1; sc++ {
			got := rec.HasScriptX(sc)
			want := sc < ucp.UcpScriptCount && uint16(rec.Script) == sc
			if got != want {
				t.Fatalf("Record(Script=%d, ScriptX=%d).HasScriptX(%d) = %v, want %v", rec.Script, rec.ScriptX(), sc, got, want)
			}
		}
	}
	addSpec("PTAny", ucp.PTAny, 0)
	addSpec("PTPXSpace", ucp.PTPXSpace, 0)
	addSpec("PTPXGraph", ucp.PTPXGraph, 0)
	addSpec("PTPXPrint", ucp.PTPXPrint, 0)
	addSpec("PTPXPunct", ucp.PTPXPunct, 0)
	addSpec("PTPXXDigit", ucp.PTPXXDigit, 0)
	addSpec("PTClist_k", ucp.PTClist, uint16(ucp.Lookup('k').Caseset))
	addSpec("PTClist_s", ucp.PTClist, uint16(ucp.Lookup('s').Caseset))
	addSpec("PTClist_turkish_i", ucp.PTClist, ucp.TurkishDottedICaseset)
	addSpec("PTClist_turkish_dotless_i", ucp.PTClist, ucp.TurkishDottedICaseset+3)
	for _, rec := range ucp.Records {
		if rec.Caseset != 0 {
			addSpec("PTClist_rec", ucp.PTClist, uint16(rec.Caseset))
		}
	}

	for _, negated := range []bool{false, true} {
		hRanges := ucp.AppendHSpaceRuneRanges(nil, negated)
		vRanges := ucp.AppendVSpaceRuneRanges(nil, negated)
		inSet := func(rgs [][2]rune, r rune) bool {
			lo, hi := 0, len(rgs)
			for lo < hi {
				mid := int(uint(lo+hi) >> 1)
				if r < rgs[mid][0] {
					hi = mid
				} else if r > rgs[mid][1] {
					lo = mid + 1
				} else {
					return true
				}
			}
			return false
		}
		for r := rune(0); r <= ucp.MaxCodePoint; r++ {
			if r >= 0xD800 && r <= 0xDFFF {
				if inSet(hRanges, r) || inSet(vRanges, r) {
					t.Fatalf("HSpace/VSpace ranges included surrogate %#x", r)
				}
				continue
			}
			if got, want := inSet(hRanges, r), (ucp.IsHSpace(r) != negated); got != want {
				t.Fatalf("AppendHSpaceRuneRanges(neg=%v) at %#x = %v, want %v", negated, r, got, want)
			}
			if got, want := inSet(vRanges, r), (ucp.IsVSpace(r) != negated); got != want {
				t.Fatalf("AppendVSpaceRuneRanges(neg=%v) at %#x = %v, want %v", negated, r, got, want)
			}
		}
	}

	// Deduplicate 128-rune blocks purely by (utf8LeadByte, [128]Lookup(cp))
	// without referencing Stage1 or any hardcoded special-block list, while
	// sweeping all 0..MaxCodePoint runes unconditionally for non-table properties.
	type blockKey struct {
		lead byte
		recs [ucp.BlockSize]ucp.Record
	}
	utf8Starter := func(r rune) byte {
		if r < 0x80 {
			return byte(r)
		}
		if r < 0x800 {
			return byte(0xC0 | (r >> 6))
		}
		if r < 0x10000 {
			return byte(0xE0 | (r >> 12))
		}
		return byte(0xF0 | (r >> 18))
	}

	repRunes := make([]rune, 0, 65536)
	for cp := rune(0); cp < 0x800; cp++ {
		repRunes = append(repRunes, cp)
	}
	seenBlocks := make(map[blockKey]bool, 1024)
	for blk := uint32(0x800 >> 7); blk <= ucp.MaxCodePoint>>7; blk++ {
		cp0 := rune(blk << 7)
		var bk blockKey
		bk.lead = utf8Starter(cp0)
		for off := rune(0); off < ucp.BlockSize; off++ {
			bk.recs[off] = ucp.Lookup(cp0 + off)
		}
		if seenBlocks[bk] {
			repRunes = append(repRunes, cp0, cp0+ucp.BlockSize-1)
			continue
		}
		seenBlocks[bk] = true
		for off := rune(0); off < ucp.BlockSize; off++ {
			repRunes = append(repRunes, cp0+off)
		}
	}

	isFullSweepProp := func(pt uint16) bool {
		switch pt {
		case ucp.PTGC, ucp.PTPC, ucp.PTSC, ucp.PTSCX, ucp.PTBidiCl, ucp.PTBool:
			return false
		default:
			return true
		}
	}

	for _, sp := range specs {
		fullSweep := isFullSweepProp(sp.ptype)
		for _, negated := range []bool{false, true} {
			var gotLatin1, wantLatin1 [32]byte
			if !ucp.OrPropertyStarterBitmap(&gotLatin1, sp.ptype, sp.pdata, negated, false) {
				t.Fatalf("OrPropertyStarterBitmap(%s, neg=%v, utf=false) returned false", sp.name, negated)
			}
			for i := 0; i < 256; i++ {
				if ucp.MatchProperty(rune(i), sp.ptype, sp.pdata) != negated {
					wantLatin1[i>>3] |= 1 << (uint(i) & 7)
				}
			}
			if gotLatin1 != wantLatin1 {
				t.Fatalf("OrPropertyStarterBitmap(%s, neg=%v, utf=false) mismatch:\ngot  %x\nwant %x", sp.name, negated, gotLatin1, wantLatin1)
			}

			var gotUTF8, wantUTF8 [32]byte
			if !ucp.OrPropertyStarterBitmap(&gotUTF8, sp.ptype, sp.pdata, negated, true) {
				t.Fatalf("OrPropertyStarterBitmap(%s, neg=%v, utf=true) returned false", sp.name, negated)
			}
			if fullSweep {
				for r := rune(0); r <= ucp.MaxCodePoint; r++ {
					if ucp.MatchProperty(r, sp.ptype, sp.pdata) != negated {
						b := utf8Starter(r)
						wantUTF8[b>>3] |= 1 << (b & 7)
					}
				}
			} else {
				for _, r := range repRunes {
					if ucp.MatchProperty(r, sp.ptype, sp.pdata) != negated {
						b := utf8Starter(r)
						wantUTF8[b>>3] |= 1 << (b & 7)
					}
				}
			}
			if gotUTF8 != wantUTF8 {
				t.Fatalf("OrPropertyStarterBitmap(%s, neg=%v, utf=true) mismatch:\ngot  %x\nwant %x", sp.name, negated, gotUTF8, wantUTF8)
			}

			ranges := ucp.AppendPropertyRuneRanges(nil, sp.ptype, sp.pdata, negated)
			for i, rg := range ranges {
				if rg[0] < 0 || rg[0] > rg[1] || rg[1] > ucp.MaxCodePoint {
					t.Fatalf("AppendPropertyRuneRanges(%s, neg=%v) invalid interval [%#x, %#x]", sp.name, negated, rg[0], rg[1])
				}
				if rg[0] <= 0xDFFF && rg[1] >= 0xD800 {
					t.Fatalf("AppendPropertyRuneRanges(%s, neg=%v) overlaps surrogate range: [%#x, %#x]", sp.name, negated, rg[0], rg[1])
				}
				if i > 0 && ranges[i-1][1]+1 >= rg[0] {
					t.Fatalf("AppendPropertyRuneRanges(%s, neg=%v) uncoalesced/unsorted intervals [%#x, %#x] then [%#x, %#x]",
						sp.name, negated, ranges[i-1][0], ranges[i-1][1], rg[0], rg[1])
				}
			}
			inRanges := func(r rune) bool {
				lo, hi := 0, len(ranges)
				for lo < hi {
					mid := int(uint(lo+hi) >> 1)
					if r < ranges[mid][0] {
						hi = mid
					} else if r > ranges[mid][1] {
						lo = mid + 1
					} else {
						return true
					}
				}
				return false
			}
			if fullSweep {
				for r := rune(0); r <= ucp.MaxCodePoint; r++ {
					if r >= 0xD800 && r <= 0xDFFF {
						if inRanges(r) {
							t.Fatalf("AppendPropertyRuneRanges(%s, neg=%v) included surrogate %#x", sp.name, negated, r)
						}
						continue
					}
					want := ucp.MatchProperty(r, sp.ptype, sp.pdata) != negated
					if got := inRanges(r); got != want {
						t.Fatalf("AppendPropertyRuneRanges(%s, neg=%v) at %#x = %v, want %v", sp.name, negated, r, got, want)
					}
				}
			} else {
				for _, r := range repRunes {
					if r >= 0xD800 && r <= 0xDFFF {
						continue
					}
					want := ucp.MatchProperty(r, sp.ptype, sp.pdata) != negated
					if got := inRanges(r); got != want {
						t.Fatalf("AppendPropertyRuneRanges(%s, neg=%v) at %#x = %v, want %v", sp.name, negated, r, got, want)
					}
				}
			}
		}
	}
}

func TestPropertiesDisjointExhaustive(t *testing.T) {
	// Pin specific UCD overlap and disjointness invariants.
	pinned := []struct {
		name               string
		pt1, pd1           uint16
		neg1               bool
		pt2, pd2           uint16
		neg2               bool
		utf                bool
		wantDisjoint       bool
		witnessOverlapRune rune
	}{
		{
			name: "Han_vs_Space_disjoint",
			pt1:  ucp.PTSCX, pd1: ucp.UcpHan,
			pt2: ucp.PTSpace, pd2: 0,
			utf: true, wantDisjoint: true,
		},
		{
			name: "Hiragana_scx_vs_Katakana_scx_overlap_U30FC",
			pt1:  ucp.PTSCX, pd1: ucp.UcpHiragana,
			pt2: ucp.PTSCX, pd2: ucp.UcpKatakana,
			utf: true, wantDisjoint: false, witnessOverlapRune: 0x30FC,
		},
		{
			name: "Common_sc_vs_Hiragana_scx_overlap_U30FC",
			pt1:  ucp.PTSC, pd1: ucp.UcpCommon,
			pt2: ucp.PTSCX, pd2: ucp.UcpHiragana,
			utf: true, wantDisjoint: false, witnessOverlapRune: 0x30FC,
		},
		{
			name: "Not_Hiragana_sc_vs_Hiragana_scx_overlap_U30FC",
			pt1:  ucp.PTSC, pd1: ucp.UcpHiragana, neg1: true,
			pt2: ucp.PTSCX, pd2: ucp.UcpHiragana,
			utf: true, wantDisjoint: false, witnessOverlapRune: 0x30FC,
		},
		{
			name: "Ogham_vs_Space_overlap_U1680",
			pt1:  ucp.PTSC, pd1: ucp.UcpOgham,
			pt2: ucp.PTSpace, pd2: 0,
			utf: true, wantDisjoint: false, witnessOverlapRune: 0x1680,
		},
		{
			name: "Mongolian_vs_Space_overlap_U180E",
			pt1:  ucp.PTSC, pd1: ucp.UcpMongolian,
			pt2: ucp.PTSpace, pd2: 0,
			utf: true, wantDisjoint: false, witnessOverlapRune: 0x180E,
		},
		{
			name: "Word_vs_Mn_overlap_U0301",
			pt1:  ucp.PTWord, pd1: 0,
			pt2: ucp.PTPC, pd2: ucp.UcpMn,
			utf: true, wantDisjoint: false, witnessOverlapRune: 0x0301,
		},
		{
			name: "Word_vs_Pc_overlap_underscore",
			pt1:  ucp.PTWord, pd1: 0,
			pt2: ucp.PTPC, pd2: ucp.UcpPc,
			utf: true, wantDisjoint: false, witnessOverlapRune: '_',
		},
		{
			name: "Cc_vs_UCNC_disjoint_UTF",
			pt1:  ucp.PTPC, pd1: ucp.UcpCc,
			pt2: ucp.PTUCNC, pd2: 0,
			utf: true, wantDisjoint: true,
		},
		{
			name: "PXGraph_vs_PXPrint_overlap",
			pt1:  ucp.PTPXGraph, pd1: 0,
			pt2: ucp.PTPXPrint, pd2: 0,
			utf: true, wantDisjoint: false, witnessOverlapRune: 'a',
		},
		{
			name: "Not_PXPrint_vs_PXGraph_disjoint",
			pt1:  ucp.PTPXPrint, pd1: 0, neg1: true,
			pt2: ucp.PTPXGraph, pd2: 0,
			utf: true, wantDisjoint: true,
		},
	}
	for _, tc := range pinned {
		if !tc.wantDisjoint {
			m1 := ucp.MatchProperty(tc.witnessOverlapRune, tc.pt1, tc.pd1) != tc.neg1
			m2 := ucp.MatchProperty(tc.witnessOverlapRune, tc.pt2, tc.pd2) != tc.neg2
			if !m1 || !m2 {
				t.Fatalf("%s: witness %#x did not match both properties (m1=%v, m2=%v)", tc.name, tc.witnessOverlapRune, m1, m2)
			}
		} else {
			maxCP := rune(0xFF)
			if tc.utf {
				maxCP = ucp.MaxCodePoint
			}
			for r := rune(0); r <= maxCP; r++ {
				if (ucp.MatchProperty(r, tc.pt1, tc.pd1) != tc.neg1) &&
					(ucp.MatchProperty(r, tc.pt2, tc.pd2) != tc.neg2) {
					t.Fatalf("%s: unexpected overlap at %#x", tc.name, r)
				}
			}
		}
		if got := ucp.PropertiesDisjoint(tc.pt1, tc.pd1, tc.neg1, tc.pt2, tc.pd2, tc.neg2, tc.utf); got != tc.wantDisjoint {
			t.Fatalf("%s: PropertiesDisjoint = %v, want %v", tc.name, got, tc.wantDisjoint)
		}
		if got := ucp.PropertiesDisjoint(tc.pt2, tc.pd2, tc.neg2, tc.pt1, tc.pd1, tc.neg1, tc.utf); got != tc.wantDisjoint {
			t.Fatalf("%s (reversed): PropertiesDisjoint = %v, want %v", tc.name, got, tc.wantDisjoint)
		}
	}

	type signedProp struct {
		name  string
		ptype uint16
		pdata uint16
		neg   bool
	}
	baseProps := []struct {
		name  string
		ptype uint16
		pdata uint16
	}{
		{"Any", ucp.PTAny, 0},
		{"Lamp", ucp.PTLamp, 0},
		{"GC_C", ucp.PTGC, ucp.UcpC},
		{"GC_L", ucp.PTGC, ucp.UcpL},
		{"GC_M", ucp.PTGC, ucp.UcpM},
		{"GC_N", ucp.PTGC, ucp.UcpN},
		{"GC_P", ucp.PTGC, ucp.UcpP},
		{"GC_S", ucp.PTGC, ucp.UcpS},
		{"GC_Z", ucp.PTGC, ucp.UcpZ},
		{"GC_oob", ucp.PTGC, 999},
		{"PC_Cc", ucp.PTPC, ucp.UcpCc},
		{"PC_Cf", ucp.PTPC, ucp.UcpCf},
		{"PC_Cs", ucp.PTPC, ucp.UcpCs},
		{"PC_Ll", ucp.PTPC, ucp.UcpLl},
		{"PC_Lu", ucp.PTPC, ucp.UcpLu},
		{"PC_Mn", ucp.PTPC, ucp.UcpMn},
		{"PC_Nd", ucp.PTPC, ucp.UcpNd},
		{"PC_Nl", ucp.PTPC, ucp.UcpNl},
		{"PC_Pc", ucp.PTPC, ucp.UcpPc},
		{"PC_Po", ucp.PTPC, ucp.UcpPo},
		{"PC_Sc", ucp.PTPC, ucp.UcpSc},
		{"PC_So", ucp.PTPC, ucp.UcpSo},
		{"PC_Zl", ucp.PTPC, ucp.UcpZl},
		{"PC_Zs", ucp.PTPC, ucp.UcpZs},
		{"PC_oob", ucp.PTPC, 999},
		{"SC_Common", ucp.PTSC, ucp.UcpCommon},
		{"SC_Latin", ucp.PTSC, ucp.UcpLatin},
		{"SC_Han", ucp.PTSC, ucp.UcpHan},
		{"SC_Hiragana", ucp.PTSC, ucp.UcpHiragana},
		{"SC_Katakana", ucp.PTSC, ucp.UcpKatakana},
		{"SC_Ogham", ucp.PTSC, ucp.UcpOgham},
		{"SC_Mongolian", ucp.PTSC, ucp.UcpMongolian},
		{"SC_oob", ucp.PTSC, 999},
		{"SCX_Common", ucp.PTSCX, ucp.UcpCommon},
		{"SCX_Latin", ucp.PTSCX, ucp.UcpLatin},
		{"SCX_Han", ucp.PTSCX, ucp.UcpHan},
		{"SCX_Hiragana", ucp.PTSCX, ucp.UcpHiragana},
		{"SCX_Katakana", ucp.PTSCX, ucp.UcpKatakana},
		{"SCX_Arabic", ucp.PTSCX, ucp.UcpArabic},
		{"SCX_oob", ucp.PTSCX, 999},
		{"Alnum", ucp.PTAlnum, 0},
		{"Space", ucp.PTSpace, 0},
		{"PXSpace", ucp.PTPXSpace, 0},
		{"Word", ucp.PTWord, 0},
		{"UCNC", ucp.PTUCNC, 0},
		{"Bidi_L", ucp.PTBidiCl, ucp.UcpBidiL},
		{"Bidi_R", ucp.PTBidiCl, ucp.UcpBidiR},
		{"Bidi_WS", ucp.PTBidiCl, ucp.UcpBidiWS},
		{"Bidi_oob", ucp.PTBidiCl, 999},
		{"Bool_ASCII", ucp.PTBool, ucp.UcpASCII},
		{"Bool_AHex", ucp.PTBool, ucp.UcpASCIIHexDigit},
		{"Bool_Emoji", ucp.PTBool, ucp.UcpEmoji},
		{"Bool_oob", ucp.PTBool, 999},
		{"PXGraph", ucp.PTPXGraph, 0},
		{"PXPrint", ucp.PTPXPrint, 0},
		{"PXPunct", ucp.PTPXPunct, 0},
		{"PXXDigit", ucp.PTPXXDigit, 0},
		{"Clist_k", ucp.PTClist, uint16(ucp.Lookup('k').Caseset)},
		{"Clist_s", ucp.PTClist, uint16(ucp.Lookup('s').Caseset)},
		{"Clist_turkish", ucp.PTClist, ucp.TurkishDottedICaseset},
		{"Clist_oob", ucp.PTClist, 65535},
		{"UnknownPT", 250, 0},
	}

	var props []signedProp
	for _, bp := range baseProps {
		props = append(props,
			signedProp{name: bp.name, ptype: bp.ptype, pdata: bp.pdata, neg: false},
			signedProp{name: "!" + bp.name, ptype: bp.ptype, pdata: bp.pdata, neg: true},
		)
	}

	// Build an independent representative code-point sample covering all 0..0x7FF,
	// all special/boundary blocks, and every unique 128-rune Record block in 0..MaxCodePoint.
	type recBlock struct {
		recs [ucp.BlockSize]ucp.Record
	}
	sample := make([]rune, 0, 40960)
	for cp := rune(0); cp < 0x800; cp++ {
		sample = append(sample, cp)
	}
	seenRecBlocks := make(map[recBlock]bool, 512)
	for blk := uint32(0x800 >> 7); blk <= ucp.MaxCodePoint>>7; blk++ {
		cp0 := rune(blk << 7)
		forceFull := (cp0 >= 0x1600 && cp0 <= 0x2100) ||
			(cp0 >= 0x3000 && cp0 <= 0x3100) ||
			(cp0 >= 0xD800 && cp0 <= 0xE000) ||
			(cp0 >= 0xFF00 && cp0 <= 0xFFFF)
		var rb recBlock
		for off := rune(0); off < ucp.BlockSize; off++ {
			rb.recs[off] = ucp.Lookup(cp0 + off)
		}
		if !forceFull && seenRecBlocks[rb] {
			continue
		}
		seenRecBlocks[rb] = true
		for off := rune(0); off < ucp.BlockSize; off++ {
			sample = append(sample, cp0+off)
		}
	}
	// Explicitly include every code point listed in CaselessSets so PTClist
	// coverage never relies on Record-block deduplication.
	for _, cp := range ucp.CaselessSets {
		if cp <= ucp.MaxCodePoint {
			sample = append(sample, rune(cp))
		}
	}

	words := (len(sample) + 63) / 64
	utfBits := make([][]uint64, len(props))
	latin1Bits := make([][4]uint64, len(props))
	for i, p := range props {
		bm := make([]uint64, words)
		for idx, r := range sample {
			if ucp.MatchProperty(r, p.ptype, p.pdata) != p.neg {
				bm[idx>>6] |= 1 << (uint(idx) & 63)
				if r < 256 {
					latin1Bits[i][r>>6] |= 1 << (uint(r) & 63)
				}
			}
		}
		utfBits[i] = bm
	}

	for i, p1 := range props {
		for j, p2 := range props {
			wantLatin1 := (latin1Bits[i][0]&latin1Bits[j][0] |
				latin1Bits[i][1]&latin1Bits[j][1] |
				latin1Bits[i][2]&latin1Bits[j][2] |
				latin1Bits[i][3]&latin1Bits[j][3]) == 0
			gotLatin1 := ucp.PropertiesDisjoint(p1.ptype, p1.pdata, p1.neg, p2.ptype, p2.pdata, p2.neg, false)
			hasNegClist := (p1.ptype == ucp.PTClist && p1.neg) || (p2.ptype == ucp.PTClist && p2.neg)
			if gotLatin1 && !wantLatin1 {
				t.Fatalf("PropertiesDisjoint(%s, %s, utf=false) = true, want false (unsound!)", p1.name, p2.name)
			}
			if !hasNegClist && gotLatin1 != wantLatin1 {
				t.Fatalf("PropertiesDisjoint(%s, %s, utf=false) = %v, want %v", p1.name, p2.name, gotLatin1, wantLatin1)
			}

			wantUTF := true
			b1, b2 := utfBits[i], utfBits[j]
			for w := 0; w < words; w++ {
				if (b1[w] & b2[w]) != 0 {
					wantUTF = false
					break
				}
			}
			gotUTF := ucp.PropertiesDisjoint(p1.ptype, p1.pdata, p1.neg, p2.ptype, p2.pdata, p2.neg, true)
			if gotUTF && !wantUTF {
				t.Fatalf("PropertiesDisjoint(%s, %s, utf=true) = true, want false (unsound!)", p1.name, p2.name)
			}
			if !hasNegClist && gotUTF != wantUTF {
				t.Fatalf("PropertiesDisjoint(%s, %s, utf=true) = %v, want %v", p1.name, p2.name, gotUTF, wantUTF)
			}
		}

		for _, utf := range []bool{false, true} {
			wantH := true
			wantV := true
			maxCP := rune(0xFF)
			if utf {
				maxCP = ucp.MaxCodePoint
			}
			for _, r := range sample {
				if r > maxCP {
					continue
				}
				if ucp.MatchProperty(r, p1.ptype, p1.pdata) != p1.neg {
					if ucp.IsHSpace(r) {
						wantH = false
					}
					if ucp.IsVSpace(r) {
						wantV = false
					}
				}
			}
			if gotH := ucp.HSpaceDisjointFromProp(p1.ptype, p1.pdata, p1.neg, utf); gotH != wantH {
				t.Fatalf("HSpaceDisjointFromProp(%s, utf=%v) = %v, want %v", p1.name, utf, gotH, wantH)
			}
			if gotV := ucp.VSpaceDisjointFromProp(p1.ptype, p1.pdata, p1.neg, utf); gotV != wantV {
				t.Fatalf("VSpaceDisjointFromProp(%s, utf=%v) = %v, want %v", p1.name, utf, gotV, wantV)
			}
		}
	}
}
