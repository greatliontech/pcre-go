package verify_test

import (
	"testing"

	"github.com/greatliontech/pcre-go"
	"github.com/greatliontech/pcre-go/verify/internal/pcre2c"
)

func mapFuzzCompileOptions(mask uint32) uint32 {
	table := [...]uint32{
		pcre2c.OptAnchored,
		pcre2c.OptEndAnchored,
		pcre2c.OptAllowEmptyClass,
		pcre2c.OptAltBsUX,
		pcre2c.OptAutoCallout,
		pcre2c.OptCaseless,
		pcre2c.OptDollarEndOnly,
		pcre2c.OptDotAll,
		pcre2c.OptDupNames,
		pcre2c.OptExtended,
		pcre2c.OptFirstLine,
		pcre2c.OptMatchUnsetBackref,
		pcre2c.OptMultiline,
		pcre2c.OptNeverUCP,
		pcre2c.OptNeverUTF,
		pcre2c.OptNoAutoCapture,
		pcre2c.OptNoAutoPossess,
		pcre2c.OptNoDotStarAnchor,
		pcre2c.OptNoStartOptimize,
		pcre2c.OptUCP,
		pcre2c.OptUngreedy,
		pcre2c.OptUTF,
		pcre2c.OptNeverBackslashC,
		pcre2c.OptAltCircumflex,
		pcre2c.OptAltVerbNames,
		pcre2c.OptUseOffsetLimit,
		pcre2c.OptExtendedMore,
		pcre2c.OptLiteral,
		pcre2c.OptMatchInvalidUTF,
		pcre2c.OptAltExtendedClass,
		pcre2c.OptNoUTFCheck,
	}
	var out uint32
	for i, flag := range table {
		if (mask & (1 << uint(i))) != 0 {
			out |= flag
		}
	}
	return out
}

func mapFuzzExtraOptions(mask uint32) uint32 {
	table := [...]uint32{
		pcre2c.ExtraAllowSurrogateEscapes,
		pcre2c.ExtraBadEscapeIsLiteral,
		pcre2c.ExtraMatchWord,
		pcre2c.ExtraMatchLine,
		pcre2c.ExtraEscapedCrIsLf,
		pcre2c.ExtraAltBsUX,
		pcre2c.ExtraAllowLookaroundBsK,
		pcre2c.ExtraCaselessRestrict,
		pcre2c.ExtraASCIIBSD,
		pcre2c.ExtraASCIIBSS,
		pcre2c.ExtraASCIIBSW,
		pcre2c.ExtraASCIIPOSIX,
		pcre2c.ExtraASCIIDigit,
		pcre2c.ExtraPythonOctal,
		pcre2c.ExtraNoBs0,
		pcre2c.ExtraNeverCallout,
		pcre2c.ExtraTurkishCasing,
	}
	var out uint32
	for i, flag := range table {
		if (mask & (1 << uint(i))) != 0 {
			out |= flag
		}
	}
	return out
}

func mapFuzzMatchOptions(mask uint8) uint32 {
	table := [...]uint32{
		pcre2c.OptAnchored,
		pcre2c.OptEndAnchored,
		pcre2c.OptNotBOL,
		pcre2c.OptNotEOL,
		pcre2c.OptNotEmpty,
		pcre2c.OptNotEmptyAtStart,
		pcre2c.OptCopyMatchedSubject,
		pcre2c.OptDisableRecurseLoopCheck,
	}
	var out uint32
	for i, flag := range table {
		if (mask & (1 << uint(i))) != 0 {
			out |= flag
		}
	}
	return out
}

func mapFuzzSubOptions(mask uint8) uint32 {
	table := [...]uint32{
		pcre2c.OptSubstituteGlobal,
		pcre2c.OptSubstituteExtended,
		pcre2c.OptSubstituteUnsetEmpty,
		pcre2c.OptSubstituteUnknownUnset,
		pcre2c.OptSubstituteLiteral,
		pcre2c.OptSubstituteReplacementOnly,
	}
	var out uint32
	for i, flag := range table {
		if (mask & (1 << uint(i))) != 0 {
			out |= flag
		}
	}
	return out
}

func FuzzDifferentialCompileAndMatch(f *testing.F) {
	seeds := []struct {
		pat      []byte
		subj     []byte
		compMask uint32
		extMask  uint32
		mMask    uint8
		nl       uint8
		startOff uint8
	}{
		{[]byte(`(?<=(*ACCEPT)(?<=a))`), []byte("a"), 0, 0, 0, 0, 0},
		{[]byte(`(?<=(*FAIL)(?<=a*))`), []byte("aaa"), 0, 0, 0, 0, 0},
		{[]byte(`(?<=(*ACCEPT)(?<x>(?<=(?<y>a*))a))(?&x)`), []byte("aaa"), 0, 0, 0, 0, 0},
		{[]byte(`a+(?C1)b`), []byte("aaab"), 0, 0, 0, 0, 0},
		{[]byte(`(?<k>[a-z]+)=(?<v>\d+)`), []byte("foo=42 bar=7"), 1 << 5, 0, 1 << 6, 0, 0},
		{[]byte(`(?|(?<a>x)|(?<a>y))\k<a>`), []byte("xx yy xy"), 1 << 8, 0, 0, 0, 0},
		{[]byte(`(?(DEFINE)(?<d>\d+))(?&d)-(?&d)`), []byte("12-34"), 0, 0, 0, 0, 0},
		{[]byte(`a+b?(*PRUNE)c+(*FAIL)|ab`), []byte("aaac ab"), 1 << 4, 0, 0, 0, 0},
		{[]byte(`(?<=[a-z]{1,3})\K\d+(?C'hit')`), []byte("abc123"), 0, 0, 0, 2, 0},
		{[]byte(`(?[[a-f]&[c-z]-[d]])+`), []byte("cefgd"), 0, 0, 0, 0, 0},
		{[]byte(`[a-f&&c-z--d]+`), []byte("cefgd"), 1 << 29, 0, 0, 0, 0},
		{[]byte(`(a)?(?(1)b|c)`), []byte("ab c b"), 0, 0, 0, 0, 0},
		{[]byte(`(\w+)(*scs:(1)^a)`), []byte("xyz abc"), 0, 0, 0, 0, 0},
		{[]byte(`[z-a](`), []byte("a"), 0, 0, 0, 0, 0},
		{[]byte(`(?<=a*)b`), []byte("ab"), 0, 0, 0, 0, 0},
		{[]byte(`((x)|(?<a>0))\k<a>`), []byte("x"), 1 << 8, 0, 0, 0, 0},
		{[]byte(`((x)|(?<a>))\k<a>`), []byte("x"), (1 << 0) | (1 << 4) | (1 << 8), 0, 0, 0, 0},
		{[]byte(`0`), []byte("0"), 32, 92, 10, 9, 0},
		{[]byte(`((0)*(?<a>))\k<a>`), []byte("0"), 273, 0, 'V', 0, 19},
		{[]byte(`(?C)`), []byte("0"), 80, 0, 0, 2, 0},
		{[]byte(`^`), []byte(" "), 536871048, 6, 0, '<', 0},
		{[]byte(`((x)|(?<a>))\k<a>`), []byte("x"), 320, 0, 'o', 0, 0},
		{[]byte(`(?C1)[ab]c`), []byte("x\nac"), 1 << 10, 0, 0, 0, 0},
		{[]byte(`(?m)(?C1)^ac`), []byte("x\nac"), 1 << 10, 0, 0, 0, 0},
		{[]byte(`((?1))abc`), []byte("c"), 0, 0, 0, 0, 0},
		{[]byte(`(?:(\K)){0}(?=(?1))abc`), []byte("axc"), 0, 0, 0, 0, 0},
		{[]byte(`0\K`), []byte("0"), 60, 0, 0, 2, 0},
		{[]byte(`(?<!)`), []byte("0"), 49, 134, 'V', '\\', '@'},
		{[]byte(`\g{-1}`), []byte("a"), 0, 0, 0, 0, 0},
		{[]byte(`(?(+1)a|b)`), []byte("a"), 0, 0, 0, 0, 0},
		{[]byte(`(?=\K\1)`), []byte("a"), 0, 0, 0, 0, 0},
		{[]byte(`(?=\1\K)`), []byte("a"), 0, 0, 0, 0, 0},
		{[]byte(`(|(?<a>0))\k<a>`), []byte("0"), 57, 83, 0, 0, '+'},
		{[]byte(`A?(?=A)(?:(?i:a))`), []byte("A"), 0, 0, 0, 0, 0},
		{[]byte(`(?=A)b?(?i:a)`), []byte("xA"), 0, 0, 0, 0, 0},
		{[]byte(`(?=A)^(?:(?i:a)|[ab](?i:a))`), []byte("A"), 0, 0, 0, 0, 0},
		{[]byte("\x00\\K0\x00"), []byte("\x00"), 0, 0, 0, 12, 0},
		{[]byte(`a\K0(?i:A)`), []byte("a"), 0, 0, 0, 0, 0},
		{[]byte(`A?\K(?=A)(?:(?i:a))`), []byte("ZXA"), 0, 0, 0, 0, 0},
		{[]byte(`(?:(?=a|(?i)a)(?i:[ab])z|(?=a)cz)`), []byte("Az"), 0, 0, 0, 0, 0},
		{[]byte(`(*COMMIT:m)(?=a|(?i)a)(?i:[ab])z`), []byte("xAz"), 0, 0, 0, 0, 0},
		{[]byte(`(?=A)(?C1)z{0}A(?i:a)`), []byte("Ab"), 0, 0, 0, 0, 0},
		{[]byte(`(?=A)z{0}A\K(?i:a)`), []byte("Ab"), 0, 0, 0, 0, 0},
		{[]byte(`(\C)(*scs:(1))`), []byte("0"), 51, 76, '\v', '\x11', 0},
		{[]byte(`(a)(*scs:(1)a$)$`), []byte("a"), 0, 0, 1 << 3, 0, 0},
		{[]byte(`(*NUL)()\1A\1*`), []byte("0"), 0, 0, 0, 0, 0},
		{[]byte(`(?(DEFINE)(?<d>))*(.00)0`), []byte(""), 81, 0, 0, 0, 0},
		{[]byte(`(?(VERSION=99.0)a)*(?C1)b`), []byte(""), 0, 0, 0, 0, 0},
	}
	for _, s := range seeds {
		f.Add(s.pat, s.subj, s.compMask, s.extMask, s.mMask, s.nl, s.startOff)
	}

	f.Fuzz(func(t *testing.T, pat, subj []byte, compMask, extMask uint32, mMask, nl, startOff uint8) {
		if len(pat) > 512 || len(subj) > 1024 {
			return
		}
		start := 0
		if len(subj) > 0 {
			start = int(startOff) % (len(subj) + 2)
		}
		mOpts := mapFuzzMatchOptions(mMask)
		if (compMask & (1 << 31)) != 0 {
			mOpts |= pcre2c.OptNoUTFCheck
		}
		runDifferentialFuzzCase(t, fuzzDifferentialSpec{
			Pat:         pat,
			Subj:        subj,
			CompOpts:    mapFuzzCompileOptions(compMask),
			ExtraOpts:   mapFuzzExtraOptions(extMask),
			Newline:     pcre.NewlineMode(nl % 7),
			BSR:         pcre.BSRMode((nl / 7) % 3),
			MatchOpts:   mOpts,
			StartOffset: start,
			RunDFA:      true,
			DFAShortest: (nl & 1) != 0,
			DFAMaxRes:   int(nl % 4),
			RunPartial:  true,
			CalloutMode: int(startOff % 3),
		})
	})
}

func FuzzDifferentialUTFAndDFA(f *testing.F) {
	seeds := []struct {
		pat      []byte
		subj     []byte
		compMask uint32
		mMask    uint8
		nl       uint8
		shortest bool
	}{
		{[]byte(`\p{Greek}+\s+\p{Nd}+`), []byte("Αθήνα 2026"), 0, 0, 0, false},
		{[]byte(`(*sr:\w+)`), []byte("Привет123 abc"), 0, 0, 0, false},
		{[]byte(`\X{2,3}`), []byte("e\u0301x\r\ny"), 0, 0, 0, true},
		{[]byte(`(?<=Привет )\p{L}+`), []byte("Привет мир"), 0, 0, 0, false},
		{[]byte(`(?i)k+`), []byte("kK\u212A"), 0, 0, 0, false},
		{[]byte(`(?m)(?C1)^[ab]c`), []byte("cd\xffac"), 1 << 28, 0, 0, false},
		{[]byte(`\N{U+03A9}+`), []byte("ΩΩ"), 0, 0, 0, false},
		{[]byte{0xff, 'a'}, []byte("a"), 0, 0, 0, false},
		{[]byte(`(?:(x)|cd\1|\Bde)`), []byte("cd"), 1, 0, 0, false},
		{[]byte(`((?1))Привет`), []byte("Пт123"), 0, 0, 0, false},
		{[]byte(""), []byte("\xe2"), 91, 0, 0, true},
		{[]byte(`a+`), []byte("x\xff"), 1 << 30, 0, 0, false},
		{[]byte(`(\C)`), []byte("é"), 1 << 4, 0, 0, false},
		{[]byte("(?폪"), []byte(""), 1 << 28, 0, 0, false},
		{[]byte("(?C폪)"), []byte(""), 0, 0, 0, false},
		{[]byte(`.+`), []byte("\u2028"), 0, 0, uint8(pcre.NewlineAny), false},
		{[]byte(`.+`), []byte("a\u2028b"), 0, 0, uint8(pcre.NewlineAny), false},
		{[]byte(`\N+`), []byte("ab\u2029cd"), 1 << 7, 0, uint8(pcre.NewlineAny), false},
		{[]byte(`(*ANY)(*NO_AUTO_POSSESS).*`), []byte("a\u2028b"), 0, 0, 0, false},
		{[]byte(`.{1,3}`), []byte("\u2029ab"), 1, 0, uint8(pcre.NewlineAny), true},
		{[]byte(`(?m)^`), []byte("\x8a0\x88\x88"), 268435551, '\b', 'Q', false},
		{[]byte(`(?m)(..)(*scs:(1)ab)$`), []byte("ab\x80cde"), 1 << 28, 0, 0, false},
	}
	for _, s := range seeds {
		f.Add(s.pat, s.subj, s.compMask, s.mMask, s.nl, s.shortest)
	}

	f.Fuzz(func(t *testing.T, pat, subj []byte, compMask uint32, mMask, nl uint8, shortest bool) {
		if len(pat) > 512 || len(subj) > 1024 {
			return
		}
		compOpts := (mapFuzzCompileOptions(compMask) | pcre2c.OptUTF) &^ pcre2c.OptNeverUTF
		if (compMask & 1) != 0 {
			compOpts |= pcre2c.OptUCP
			compOpts &^= pcre2c.OptNeverUCP
		}
		mOpts := mapFuzzMatchOptions(mMask)
		if (compMask & (1 << 31)) != 0 {
			mOpts |= pcre2c.OptNoUTFCheck
		}
		runDifferentialFuzzCase(t, fuzzDifferentialSpec{
			Pat:         pat,
			Subj:        subj,
			CompOpts:    compOpts,
			Newline:     pcre.NewlineMode(nl % 7),
			BSR:         pcre.BSRMode((nl / 7) % 3),
			MatchOpts:   mOpts,
			RunDFA:      true,
			DFAShortest: shortest,
			DFAMaxRes:   int(mMask % 4),
			RunPartial:  true,
		})
	})
}

func FuzzDifferentialSubstitute(f *testing.F) {
	seeds := []struct {
		pat     []byte
		subj    []byte
		repl    []byte
		utf     bool
		subMask uint8
		skip    uint8
		stop    uint8
	}{
		{[]byte(`(?<k>[a-z]+)=(?<v>\d+)(*MARK:kv)`), []byte("a=1 b=22"), []byte("[${k}->${v}:$*MARK]"), false, 1, 0, 0},
		{[]byte(`(?<a>foo)|(?<b>bar)`), []byte("foo bar"), []byte("${a:+A=${a}:B=\\U$0\\E}"), false, 3, 0, 0},
		{[]byte(`(\p{Ll}+)-(\p{Lu}+)`), []byte("привет-МИР"), []byte(`\u$1-\l$2`), true, 2, 0, 0},
		{[]byte(`(a)(b)?`), []byte("a"), []byte("[$1:$2:${missing}]"), false, 12, 0, 0},
		{[]byte(`[a-z]+`), []byte("one two three"), []byte("X"), false, 1, 2, 3},
		{[]byte(`(?=a\K)`), []byte("a"), []byte("X"), false, 1, 0, 0},
		{[]byte(`(a)`), []byte("a"), []byte("${unclosed"), false, 2, 0, 0},
		{[]byte(`a+`), []byte{'x', 0xff}, []byte{'o', 'k', 0xff, 'z'}, true, 1, 0, 0},
		{[]byte(`a+`), []byte{'a', 'b', 0xff}, []byte("[$0]"), true, 1, 0, 0},
		{[]byte(`a+`), []byte("aa"), []byte{'o', 'k', 0xff}, true, 0x41, 0, 0},
		{[]byte(""), []byte("0"), []byte(`\Q`), true, 0x63, 0, 0},
		{[]byte(`(a)?(b)?`), []byte("a"), []byte(`${1:+\Q:}$2`), false, 0x03, 0, 0},
		{[]byte(`(a)|b`), []byte("bb"), []byte(`${1:+\E$99:\Q}`), false, 0x03, 0, 0},
		{[]byte("$"), []byte("0"), []byte("$\u07ad"), true, byte('E'), byte('\x02'), byte('\x17')},
		{[]byte("0"), []byte("0"), []byte(`\100000`), false, byte('\x02'), byte('"'), byte('R')},
	}
	for _, s := range seeds {
		f.Add(s.pat, s.subj, s.repl, s.utf, s.subMask, s.skip, s.stop)
	}

	f.Fuzz(func(t *testing.T, pat, subj, repl []byte, utf bool, subMask, skip, stop uint8) {
		if len(pat) > 256 || len(subj) > 512 || len(repl) > 256 {
			return
		}
		var compOpts uint32
		var extraOpts uint32
		if utf {
			compOpts = pcre2c.OptUTF | pcre2c.OptUCP
			if (subMask & 0x40) != 0 {
				compOpts |= pcre2c.OptNoUTFCheck
			}
		}
		if (subMask & 0x80) != 0 {
			extraOpts |= pcre2c.ExtraAllowLookaroundBsK
		}
		runDifferentialFuzzCase(t, fuzzDifferentialSpec{
			Pat:       pat,
			Subj:      subj,
			Repl:      repl,
			CompOpts:  compOpts,
			ExtraOpts: extraOpts,
			RunSub:    true,
			SubOpts:   mapFuzzSubOptions(subMask),
			SubSkip:   int(skip % 4),
			SubStop:   int(stop % 4),
		})
	})
}

func FuzzDifferentialConvert(f *testing.F) {
	seeds := []struct {
		pat     []byte
		subj    []byte
		mode    uint8
		optMask uint8
		sepIdx  uint8
		escIdx  uint8
		maxLen  uint8
	}{
		{[]byte("[!a]"), []byte("s"), 1, 1 << 2, 0, 0, 0},
		{[]byte("[^a]"), []byte("s"), 1, 1 << 2, 0, 0, 0},
		{[]byte("/**[!a]"), []byte("/?"), 1, 1 << 2, 0, 0, 0},
		{[]byte("**/[!a]"), []byte("/:"), 1, 1 << 2, 0, 0, 0},
		{[]byte("p*[!a]"), []byte("pC"), 1, 1 << 2, 0, 0, 0},
		{[]byte("**/x*[!a]"), []byte("x>"), 1, 1 << 2, 0, 0, 0},
		{[]byte("[!a]?[!b]*[!c]"), []byte("s/sd"), 1, 1 << 2, 0, 0, 0},
		{[]byte(`\[!a]`), []byte("[!a]"), 1, 1 << 2, 0, 0, 0},
		{[]byte("dir.`*[!α-ω]"), []byte("dir.*s"), 1, (1 << 0) | (1 << 2), 3, 2, 0},
		{[]byte("[!a]"), []byte("s"), 1, 1 << 2, 0, 0, 13},
		{[]byte("src/**/*.go"), []byte("src/a/b.go"), 1, 0, 1, 0, 0},
		{[]byte(`\(a\)\1b*c+`), []byte("aabbc+"), 2, 0, 0, 0, 0},
		{[]byte(`(a)\1b***[[:digit:]c]`), []byte("a1bc"), 3, 0, 0, 0, 0},
		{[]byte("[!z-a]"), []byte("b"), 1, 1 << 2, 0, 0, 0},
		{[]byte("0"), []byte("0"), 3, 1 << 2, 0, 0, 0},
		{[]byte("0"), []byte("0"), 2, 1 << 3, 0, 0, 0},
		{[]byte("0"), []byte("0"), 0, 1 << 2, 0, 0, 0},
		{[]byte(`\(\)\1A\1*`), []byte("0"), 2, 0, '!', 0, 0},
	}
	for _, s := range seeds {
		f.Add(s.pat, s.subj, s.mode, s.optMask, s.sepIdx, s.escIdx, s.maxLen)
	}

	seps := [...]byte{0, '/', '\\', '.', ':'}
	f.Fuzz(func(t *testing.T, pat, subj []byte, mode, optMask, sepIdx, escIdx, maxLen uint8) {
		if len(pat) > 256 || len(subj) > 512 {
			return
		}
		var convMode pcre.ConvertMode
		switch mode % 5 {
		case 1:
			convMode = pcre.ConvertModeGlob
		case 2:
			convMode = pcre.ConvertModePosixBasic
		case 3:
			convMode = pcre.ConvertModePosixExtended
		case 4:
			convMode = pcre.ConvertMode(99)
		}
		var esc pcre.GlobEscape
		switch escIdx % 4 {
		case 0:
			esc = pcre.DefaultGlobEscape()
		case 1:
			esc = pcre.NoGlobEscape()
		case 2:
			esc = pcre.GlobEscapeByte('`')
		case 3:
			esc = pcre.GlobEscapeByte('x')
		}
		maxOut := pcre.NoInt()
		if maxLen > 0 {
			maxOut = pcre.SomeInt(int(maxLen))
		}
		runDifferentialConvertFuzzCase(t, pat, subj, pcre.ConvertConfig{
			Mode:                convMode,
			UTF:                 (optMask & (1 << 0)) != 0,
			NoUTFCheck:          (optMask & (1 << 1)) != 0,
			GlobNoWildSeparator: (optMask & (1 << 2)) != 0,
			GlobNoStarStar:      (optMask & (1 << 3)) != 0,
			GlobSeparator:       seps[int(sepIdx)%len(seps)],
			GlobEscape:          esc,
			MaxOutputLength:     maxOut,
		})
	})
}
