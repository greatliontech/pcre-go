package pcre

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/bits"
	"os"
	"reflect"
	"strings"
	"testing"
)

func boolFieldNames(t reflect.Type) []string {
	var names []string
	for i := range t.NumField() {
		f := t.Field(i)
		if f.Type.Kind() == reflect.Bool {
			names = append(names, f.Name)
		}
	}
	return names
}

func TestConfigInternalMaskBijection(t *testing.T) {
	// 1. CompileConfig <-> (compileOption, extraCompileOption) <-> EffectiveOptions
	const wantCompileMask = optAnchored | optNoUTFCheck | optEndAnchored |
		optAllowEmptyClass | optAltBsUX | optAutoCallout | optCaseless |
		optDollarEndOnly | optDotAll | optDupNames | optExtended |
		optFirstLine | optMatchUnsetBackref | optMultiline | optNeverUCP |
		optNeverUTF | optNoAutoCapture | optNoAutoPossess | optNoDotStarAnchor |
		optNoStartOptimize | optUCP | optUngreedy | optUTF | optNeverBackslashC |
		optAltCircumflex | optAltVerbNames | optUseOffsetLimit | optExtendedMore |
		optLiteral | optMatchInvalidUTF | optAltExtendedClass
	const wantExtraMask = extraAllowSurrogateEscapes | extraBadEscapeIsLiteral |
		extraMatchWord | extraMatchLine | extraEscapedCrIsLf | extraAltBsUX |
		extraAllowLookaroundBsK | extraCaselessRestrict | extraASCIIBSD |
		extraASCIIBSS | extraASCIIBSW | extraASCIIPOSIX | extraASCIIDigit |
		extraPythonOctal | extraNoBs0 | extraNeverCallout | extraTurkishCasing

	var zeroCompile CompileConfig
	if zO, zX := zeroCompile.toInternalMasks(); zO != 0 || zX != 0 {
		t.Fatalf("zero CompileConfig.toInternalMasks() = (0x%x, 0x%x), want (0, 0)", zO, zX)
	}

	compileType := reflect.TypeFor[CompileConfig]()
	effType := reflect.TypeFor[EffectiveOptions]()
	compileBoolNames := boolFieldNames(compileType)
	if len(compileBoolNames) != 48 {
		t.Fatalf("CompileConfig bool field count = %d, want 48", len(compileBoolNames))
	}
	effBoolNames := boolFieldNames(effType)
	if len(effBoolNames) != 50 {
		t.Fatalf("EffectiveOptions bool field count = %d, want 50", len(effBoolNames))
	}

	type compilePair struct {
		o compileOption
		x extraCompileOption
	}
	wantCompilePairs := map[string]compilePair{
		"Anchored":              {o: optAnchored},
		"NoUTFCheck":            {o: optNoUTFCheck},
		"EndAnchored":           {o: optEndAnchored},
		"AllowEmptyClass":       {o: optAllowEmptyClass},
		"AltBsUX":               {o: optAltBsUX},
		"AutoCallout":           {o: optAutoCallout},
		"Caseless":              {o: optCaseless},
		"DollarEndOnly":         {o: optDollarEndOnly},
		"DotAll":                {o: optDotAll},
		"DupNames":              {o: optDupNames},
		"Extended":              {o: optExtended},
		"FirstLine":             {o: optFirstLine},
		"MatchUnsetBackref":     {o: optMatchUnsetBackref},
		"Multiline":             {o: optMultiline},
		"NeverUCP":              {o: optNeverUCP},
		"NeverUTF":              {o: optNeverUTF},
		"NoAutoCapture":         {o: optNoAutoCapture},
		"NoAutoPossess":         {o: optNoAutoPossess},
		"NoDotStarAnchor":       {o: optNoDotStarAnchor},
		"NoStartOptimize":       {o: optNoStartOptimize},
		"UCP":                   {o: optUCP},
		"Ungreedy":              {o: optUngreedy},
		"UTF":                   {o: optUTF},
		"NeverBackslashC":       {o: optNeverBackslashC},
		"AltCircumflex":         {o: optAltCircumflex},
		"AltVerbNames":          {o: optAltVerbNames},
		"UseOffsetLimit":        {o: optUseOffsetLimit},
		"ExtendedMore":          {o: optExtendedMore},
		"Literal":               {o: optLiteral},
		"MatchInvalidUTF":       {o: optMatchInvalidUTF},
		"AltExtendedClass":      {o: optAltExtendedClass},
		"AllowSurrogateEscapes": {x: extraAllowSurrogateEscapes},
		"BadEscapeIsLiteral":    {x: extraBadEscapeIsLiteral},
		"MatchWord":             {x: extraMatchWord},
		"MatchLine":             {x: extraMatchLine},
		"EscapedCrIsLf":         {x: extraEscapedCrIsLf},
		"ExtraAltBsUX":          {x: extraAltBsUX},
		"AllowLookaroundBsK":    {x: extraAllowLookaroundBsK},
		"CaselessRestrict":      {x: extraCaselessRestrict},
		"ASCIIBSD":              {x: extraASCIIBSD},
		"ASCIIBSS":              {x: extraASCIIBSS},
		"ASCIIBSW":              {x: extraASCIIBSW},
		"ASCIIPOSIX":            {x: extraASCIIPOSIX},
		"ASCIIDigit":            {x: extraASCIIDigit},
		"PythonOctal":           {x: extraPythonOctal},
		"NoBs0":                 {x: extraNoBs0},
		"NeverCallout":          {x: extraNeverCallout},
		"TurkishCasing":         {x: extraTurkishCasing},
	}
	seenCompile := make(map[compilePair]string, 48)
	var unionO compileOption
	var unionX extraCompileOption
	for _, name := range compileBoolNames {
		var cfg CompileConfig
		reflect.ValueOf(&cfg).Elem().FieldByName(name).SetBool(true)
		o, x := cfg.toInternalMasks()
		if bits.OnesCount32(uint32(o))+bits.OnesCount32(uint32(x)) != 1 {
			t.Fatalf("CompileConfig.%s mapped to (%#x, %#x), want exactly 1 bit", name, uint32(o), uint32(x))
		}
		wantPair, ok := wantCompilePairs[name]
		if !ok || (compilePair{o, x}) != wantPair {
			t.Fatalf("CompileConfig.%s mapped to (%#x, %#x), want (%#x, %#x)", name, uint32(o), uint32(x), uint32(wantPair.o), uint32(wantPair.x))
		}
		if prev, dup := seenCompile[compilePair{o, x}]; dup {
			t.Fatalf("CompileConfig.%s and %s share internal bit (%#x, %#x)", name, prev, uint32(o), uint32(x))
		}
		seenCompile[compilePair{o, x}] = name
		unionO |= o
		unionX |= x

		eff := effectiveOptionsFromInternal(o, x, 0, NewlineCRLF, BSRAnyCRLF)
		if eff.Newline != NewlineCRLF || eff.BSR != BSRAnyCRLF {
			t.Fatalf("effectiveOptionsFromInternal Newline/BSR = (%v, %v)", eff.Newline, eff.BSR)
		}
		ev := reflect.ValueOf(eff)
		for _, effField := range effBoolNames {
			got := ev.FieldByName(effField).Bool()
			want := effField == name
			if got != want {
				t.Fatalf("CompileConfig.%s -> EffectiveOptions.%s = %v, want %v", name, effField, got, want)
			}
		}
	}
	if unionO != wantCompileMask || unionX != wantExtraMask {
		t.Fatalf("CompileConfig union = (%#x, %#x), want (%#x, %#x)", unionO, unionX, wantCompileMask, wantExtraMask)
	}

	for _, tc := range []struct {
		field string
		m     matchOption
	}{
		{"NotEmpty", matchNotEmpty},
		{"NotEmptyAtStart", matchNotEmptyAtStart},
	} {
		eff := effectiveOptionsFromInternal(0, 0, tc.m, NewlineLF, BSRUnicode)
		ev := reflect.ValueOf(eff)
		for _, effField := range effBoolNames {
			got := ev.FieldByName(effField).Bool()
			want := effField == tc.field
			if got != want {
				t.Fatalf("matchOption %#x -> EffectiveOptions.%s = %v, want %v", uint32(tc.m), effField, got, want)
			}
		}
	}

	// 2. MatchConfig & PartialMatchConfig
	const wantCommonMatchMask = matchAnchored | matchNoUTFCheck | matchEndAnchored |
		matchNotBOL | matchNotEOL | matchNotEmpty | matchNotEmptyAtStart |
		matchCopyMatchedSubject | matchDisableRecurseLoopCheck
	const wantMatchMask = wantCommonMatchMask | matchLinearFallback
	var zeroMatch MatchConfig
	if got := zeroMatch.toInternalMask(); got != 0 {
		t.Fatalf("zero MatchConfig.toInternalMask() = %#x, want 0", got)
	}
	matchBools := boolFieldNames(reflect.TypeFor[MatchConfig]())
	if len(matchBools) != 10 {
		t.Fatalf("MatchConfig bool field count = %d, want 10", len(matchBools))
	}
	wantCommonMatchBits := map[string]matchOption{
		"Anchored":                matchAnchored,
		"NoUTFCheck":              matchNoUTFCheck,
		"EndAnchored":             matchEndAnchored,
		"NotBOL":                  matchNotBOL,
		"NotEOL":                  matchNotEOL,
		"NotEmpty":                matchNotEmpty,
		"NotEmptyAtStart":         matchNotEmptyAtStart,
		"CopyMatchedSubject":      matchCopyMatchedSubject,
		"DisableRecurseLoopCheck": matchDisableRecurseLoopCheck,
	}
	wantMatchBits := map[string]matchOption{
		"Anchored":                matchAnchored,
		"NoUTFCheck":              matchNoUTFCheck,
		"EndAnchored":             matchEndAnchored,
		"NotBOL":                  matchNotBOL,
		"NotEOL":                  matchNotEOL,
		"NotEmpty":                matchNotEmpty,
		"NotEmptyAtStart":         matchNotEmptyAtStart,
		"CopyMatchedSubject":      matchCopyMatchedSubject,
		"DisableRecurseLoopCheck": matchDisableRecurseLoopCheck,
		"LinearFallback":          matchLinearFallback,
	}
	seenMatch := make(map[matchOption]string, 10)
	var unionM matchOption
	for _, name := range matchBools {
		var cfg MatchConfig
		reflect.ValueOf(&cfg).Elem().FieldByName(name).SetBool(true)
		m := cfg.toInternalMask()
		if bits.OnesCount32(uint32(m)) != 1 {
			t.Fatalf("MatchConfig.%s mapped to %#x, want 1 bit", name, uint32(m))
		}
		if want, ok := wantMatchBits[name]; !ok || m != want {
			t.Fatalf("MatchConfig.%s mapped to %#x, want %#x", name, uint32(m), uint32(want))
		}
		if prev, dup := seenMatch[m]; dup {
			t.Fatalf("MatchConfig.%s and %s share %#x", name, prev, uint32(m))
		}
		seenMatch[m] = name
		unionM |= m
	}
	if unionM != wantMatchMask {
		t.Fatalf("MatchConfig union = %#x, want %#x", unionM, wantMatchMask)
	}

	partialType := reflect.TypeFor[PartialMatchConfig]()
	if _, has := partialType.FieldByName("EndAnchored"); has {
		t.Fatal("PartialMatchConfig must not have EndAnchored")
	}
	if _, has := partialType.FieldByName("LinearFallback"); has {
		t.Fatal("PartialMatchConfig must not have LinearFallback")
	}
	partialBools := boolFieldNames(partialType)
	if len(partialBools) != 8 {
		t.Fatalf("PartialMatchConfig bool field count = %d, want 8", len(partialBools))
	}
	for _, name := range partialBools {
		var pcfg PartialMatchConfig
		reflect.ValueOf(&pcfg).Elem().FieldByName(name).SetBool(true)
		mcfg := pcfg.toMatchConfig()
		mv := reflect.ValueOf(mcfg)
		for _, mName := range matchBools {
			if mv.FieldByName(mName).Bool() != (mName == name) {
				t.Fatalf("PartialMatchConfig.%s -> MatchConfig.%s mismatch", name, mName)
			}
		}
	}
	sentinelCallout := func(CalloutView) CalloutAction { return CalloutPass() }
	pcfg := PartialMatchConfig{
		Mode:        PartialHard,
		StartOffset: 17,
		OffsetLimit: SomeInt(42),
		Callout:     sentinelCallout,
	}
	mcfg := pcfg.toMatchConfig()
	if mcfg.StartOffset != 17 || mcfg.OffsetLimit != SomeInt(42) || mcfg.Callout == nil {
		t.Fatalf("PartialMatchConfig.toMatchConfig() dropped non-bool fields: %+v", mcfg)
	}

	// 3. SubstituteConfig, SubstituteFuncConfig, & ExpandConfig
	const wantSubMask = substituteGlobal | substituteExtended | substituteUnsetEmpty |
		substituteUnknownUnset | substituteLiteral | substituteReplacementOnly
	var zeroSub SubstituteConfig
	if s, m := zeroSub.toInternalMasks(); s != 0 || m != 0 {
		t.Fatalf("zero SubstituteConfig.toInternalMasks() = (%#x, %#x)", s, m)
	}
	subBools := boolFieldNames(reflect.TypeFor[SubstituteConfig]())
	if len(subBools) != 15 {
		t.Fatalf("SubstituteConfig bool field count = %d, want 15", len(subBools))
	}
	wantSubOnlyBits := map[string]substituteOption{
		"Global":          substituteGlobal,
		"Extended":        substituteExtended,
		"UnsetEmpty":      substituteUnsetEmpty,
		"UnknownUnset":    substituteUnknownUnset,
		"Literal":         substituteLiteral,
		"ReplacementOnly": substituteReplacementOnly,
	}
	type subPair struct {
		s substituteOption
		m matchOption
	}
	seenSub := make(map[subPair]string, 15)
	var unionSubS substituteOption
	var unionSubM matchOption
	for _, name := range subBools {
		var cfg SubstituteConfig
		reflect.ValueOf(&cfg).Elem().FieldByName(name).SetBool(true)
		s, m := cfg.toInternalMasks()
		if bits.OnesCount32(uint32(s))+bits.OnesCount32(uint32(m)) != 1 {
			t.Fatalf("SubstituteConfig.%s mapped to (%#x, %#x), want 1 bit", name, uint32(s), uint32(m))
		}
		if wantS, ok := wantSubOnlyBits[name]; ok {
			if s != wantS || m != 0 {
				t.Fatalf("SubstituteConfig.%s mapped to (%#x, %#x), want (%#x, 0)", name, uint32(s), uint32(m), uint32(wantS))
			}
		} else if wantM, ok := wantCommonMatchBits[name]; ok {
			if s != 0 || m != wantM {
				t.Fatalf("SubstituteConfig.%s mapped to (%#x, %#x), want (0, %#x)", name, uint32(s), uint32(m), uint32(wantM))
			}
		} else {
			t.Fatalf("unexpected SubstituteConfig bool field %s", name)
		}
		if prev, dup := seenSub[subPair{s, m}]; dup {
			t.Fatalf("SubstituteConfig.%s and %s share (%#x, %#x)", name, prev, uint32(s), uint32(m))
		}
		seenSub[subPair{s, m}] = name
		unionSubS |= s
		unionSubM |= m
	}
	if unionSubS != wantSubMask || unionSubM != wantCommonMatchMask {
		t.Fatalf("SubstituteConfig union = (%#x, %#x), want (%#x, %#x)", unionSubS, unionSubM, wantSubMask, wantCommonMatchMask)
	}

	subFuncType := reflect.TypeFor[SubstituteFuncConfig]()
	for _, dead := range []string{"Extended", "Literal", "UnsetEmpty", "UnknownUnset"} {
		if _, has := subFuncType.FieldByName(dead); has {
			t.Fatalf("SubstituteFuncConfig must not expose template-only field %s", dead)
		}
	}
	subFuncBools := boolFieldNames(subFuncType)
	if len(subFuncBools) != 11 {
		t.Fatalf("SubstituteFuncConfig bool field count = %d, want 11", len(subFuncBools))
	}
	for _, name := range subFuncBools {
		var fcfg SubstituteFuncConfig
		reflect.ValueOf(&fcfg).Elem().FieldByName(name).SetBool(true)
		scfg := fcfg.toSubstituteConfig()
		sv := reflect.ValueOf(scfg)
		for _, sName := range subBools {
			if sv.FieldByName(sName).Bool() != (sName == name) {
				t.Fatalf("SubstituteFuncConfig.%s -> SubstituteConfig.%s mismatch", name, sName)
			}
		}
	}
	sentinelSubCallout := func(SubstituteCalloutView) SubstituteCalloutAction { return SubstituteCalloutAccept }
	fcfg := SubstituteFuncConfig{
		StartOffset:       9,
		OffsetLimit:       SomeInt(33),
		Callout:           sentinelCallout,
		SubstituteCallout: sentinelSubCallout,
	}
	scfg := fcfg.toSubstituteConfig()
	if scfg.StartOffset != 9 || scfg.OffsetLimit != SomeInt(33) || scfg.Callout == nil || scfg.SubstituteCallout == nil {
		t.Fatalf("SubstituteFuncConfig.toSubstituteConfig() dropped non-bool fields: %+v", scfg)
	}

	var zeroExp ExpandConfig
	if got := zeroExp.toInternalMask(); got != 0 {
		t.Fatalf("zero ExpandConfig.toInternalMask() = %#x, want 0", got)
	}
	expBools := boolFieldNames(reflect.TypeFor[ExpandConfig]())
	if len(expBools) != 5 {
		t.Fatalf("ExpandConfig bool field count = %d, want 5", len(expBools))
	}
	var unionExp substituteOption
	seenExp := make(map[substituteOption]string, 4)
	for _, name := range expBools {
		var cfg ExpandConfig
		reflect.ValueOf(&cfg).Elem().FieldByName(name).SetBool(true)
		s := cfg.toInternalMask()
		if name == "NoUTFCheck" {
			if s != 0 {
				t.Fatalf("ExpandConfig.NoUTFCheck mapped to %#x, want 0", uint32(s))
			}
			continue
		}
		if bits.OnesCount32(uint32(s)) != 1 {
			t.Fatalf("ExpandConfig.%s mapped to %#x, want 1 bit", name, uint32(s))
		}
		if wantS, ok := wantSubOnlyBits[name]; !ok || s != wantS {
			t.Fatalf("ExpandConfig.%s mapped to %#x, want %#x", name, uint32(s), uint32(wantS))
		}
		if prev, dup := seenExp[s]; dup {
			t.Fatalf("ExpandConfig.%s and %s share %#x", name, prev, uint32(s))
		}
		seenExp[s] = name
		unionExp |= s
	}
	if unionExp != (substituteExtended | substituteLiteral | substituteUnsetEmpty | substituteUnknownUnset) {
		t.Fatalf("ExpandConfig union = %#x", unionExp)
	}

	// 4. ConvertConfig
	const wantConvMask = convertUTF | convertNoUTFCheck | convertGlobNoWildSeparator | convertGlobNoStarStar
	wantConvBits := map[string]convertOption{
		"UTF":                 convertUTF,
		"NoUTFCheck":          convertNoUTFCheck,
		"GlobNoWildSeparator": convertGlobNoWildSeparator,
		"GlobNoStarStar":      convertGlobNoStarStar,
	}
	var zeroConv ConvertConfig
	if got := zeroConv.toInternalMask(); got != 0 {
		t.Fatalf("zero ConvertConfig.toInternalMask() = %#x, want 0", got)
	}
	convBools := boolFieldNames(reflect.TypeFor[ConvertConfig]())
	if len(convBools) != 4 {
		t.Fatalf("ConvertConfig bool field count = %d, want 4", len(convBools))
	}
	var unionConv convertOption
	seenConv := make(map[convertOption]string, 4)
	for _, name := range convBools {
		var cfg ConvertConfig
		reflect.ValueOf(&cfg).Elem().FieldByName(name).SetBool(true)
		c := cfg.toInternalMask()
		if bits.OnesCount32(uint32(c)) != 1 {
			t.Fatalf("ConvertConfig.%s mapped to %#x, want 1 bit", name, uint32(c))
		}
		if wantC, ok := wantConvBits[name]; !ok || c != wantC {
			t.Fatalf("ConvertConfig.%s mapped to %#x, want %#x", name, uint32(c), uint32(wantC))
		}
		if prev, dup := seenConv[c]; dup {
			t.Fatalf("ConvertConfig.%s and %s share %#x", name, prev, uint32(c))
		}
		seenConv[c] = name
		unionConv |= c
	}
	if unionConv != wantConvMask {
		t.Fatalf("ConvertConfig union = %#x, want %#x", unionConv, wantConvMask)
	}

	// 5. DFAMatchConfig & DFAPartialMatchConfig
	const wantDFAMask = dfaMatchAnchored | dfaMatchNoUTFCheck | dfaMatchEndAnchored |
		dfaMatchNotBOL | dfaMatchNotEOL | dfaMatchNotEmpty | dfaMatchNotEmptyAtStart |
		dfaMatchRestart | dfaMatchShortest | dfaMatchCopyMatchedSubject
	wantDFABits := map[string]dfaMatchOption{
		"Anchored":           dfaMatchAnchored,
		"NoUTFCheck":         dfaMatchNoUTFCheck,
		"EndAnchored":        dfaMatchEndAnchored,
		"NotBOL":             dfaMatchNotBOL,
		"NotEOL":             dfaMatchNotEOL,
		"NotEmpty":           dfaMatchNotEmpty,
		"NotEmptyAtStart":    dfaMatchNotEmptyAtStart,
		"Restart":            dfaMatchRestart,
		"Shortest":           dfaMatchShortest,
		"CopyMatchedSubject": dfaMatchCopyMatchedSubject,
	}
	var zeroDFA DFAMatchConfig
	if got := zeroDFA.toInternalMask(); got != 0 {
		t.Fatalf("zero DFAMatchConfig.toInternalMask() = %#x, want 0", got)
	}
	dfaBools := boolFieldNames(reflect.TypeFor[DFAMatchConfig]())
	if len(dfaBools) != 10 {
		t.Fatalf("DFAMatchConfig bool field count = %d, want 10", len(dfaBools))
	}
	seenDFA := make(map[dfaMatchOption]string, 10)
	var unionDFA dfaMatchOption
	for _, name := range dfaBools {
		var cfg DFAMatchConfig
		reflect.ValueOf(&cfg).Elem().FieldByName(name).SetBool(true)
		d := cfg.toInternalMask()
		if bits.OnesCount32(uint32(d)) != 1 {
			t.Fatalf("DFAMatchConfig.%s mapped to %#x, want 1 bit", name, uint32(d))
		}
		if wantD, ok := wantDFABits[name]; !ok || d != wantD {
			t.Fatalf("DFAMatchConfig.%s mapped to %#x, want %#x", name, uint32(d), uint32(wantD))
		}
		if prev, dup := seenDFA[d]; dup {
			t.Fatalf("DFAMatchConfig.%s and %s share %#x", name, prev, uint32(d))
		}
		seenDFA[d] = name
		unionDFA |= d
	}
	if unionDFA != wantDFAMask {
		t.Fatalf("DFAMatchConfig union = %#x, want %#x", unionDFA, wantDFAMask)
	}

	dfaPartialType := reflect.TypeFor[DFAPartialMatchConfig]()
	if _, has := dfaPartialType.FieldByName("EndAnchored"); has {
		t.Fatal("DFAPartialMatchConfig must not have EndAnchored")
	}
	dfaPartialBools := boolFieldNames(dfaPartialType)
	if len(dfaPartialBools) != 9 {
		t.Fatalf("DFAPartialMatchConfig bool field count = %d, want 9", len(dfaPartialBools))
	}
	var zeroDFAPartial DFAPartialMatchConfig
	if got := zeroDFAPartial.toInternalMask(dfaMatchPartialSoft); got != dfaMatchPartialSoft {
		t.Fatalf("zero DFAPartialMatchConfig.toInternalMask(Soft) = %#x, want %#x", got, dfaMatchPartialSoft)
	}
	var unionDFAPartial dfaMatchOption
	for _, name := range dfaPartialBools {
		var pcfg DFAPartialMatchConfig
		reflect.ValueOf(&pcfg).Elem().FieldByName(name).SetBool(true)
		d := pcfg.toInternalMask(dfaMatchPartialHard)
		if (d & dfaMatchPartialHard) == 0 {
			t.Fatalf("DFAPartialMatchConfig.%s lost pOpt bit", name)
		}
		flag := d &^ dfaMatchPartialHard
		if flag != seenDFAKey(t, seenDFA, name) {
			t.Fatalf("DFAPartialMatchConfig.%s mapped to %#x, want %#x", name, flag, seenDFAKey(t, seenDFA, name))
		}
		unionDFAPartial |= flag
	}
	if unionDFAPartial != (wantDFAMask &^ dfaMatchEndAnchored) {
		t.Fatalf("DFAPartialMatchConfig union = %#x", unionDFAPartial)
	}

	// 6. CharProps <-> charProp
	wantPropBits := map[string]charProp{
		"Space":  charSpace,
		"XDigit": charXDigit,
		"Digit":  charDigit,
		"Upper":  charUpper,
		"Lower":  charLower,
		"Word":   charWord,
		"Graph":  charGraph,
		"Print":  charPrint,
		"Punct":  charPunct,
		"Cntrl":  charCntrl,
	}
	var zeroProps CharProps
	if got := zeroProps.toBitmask(); got != 0 {
		t.Fatalf("zero CharProps.toBitmask() = %#x, want 0", got)
	}
	propBools := boolFieldNames(reflect.TypeFor[CharProps]())
	if len(propBools) != 10 {
		t.Fatalf("CharProps bool field count = %d, want 10", len(propBools))
	}
	seenProp := make(map[charProp]string, 10)
	var unionProp charProp
	for _, name := range propBools {
		var cp CharProps
		reflect.ValueOf(&cp).Elem().FieldByName(name).SetBool(true)
		m := cp.toBitmask()
		if bits.OnesCount16(uint16(m)) != 1 {
			t.Fatalf("CharProps.%s mapped to %#x, want 1 bit", name, uint16(m))
		}
		if wantP, ok := wantPropBits[name]; !ok || m != wantP {
			t.Fatalf("CharProps.%s mapped to %#x, want %#x", name, uint16(m), uint16(wantP))
		}
		if prev, dup := seenProp[m]; dup {
			t.Fatalf("CharProps.%s and %s share %#x", name, prev, uint16(m))
		}
		seenProp[m] = name
		unionProp |= m
	}
	const wantPropMask = charSpace | charXDigit | charDigit | charUpper | charLower |
		charWord | charGraph | charPrint | charPunct | charCntrl
	if wantPropMask != 0x03FF {
		t.Fatalf("wantPropMask = %#x, want 0x03ff", uint16(wantPropMask))
	}
	if unionProp != wantPropMask {
		t.Fatalf("CharProps union = %#x, want %#x", unionProp, wantPropMask)
	}

	// 7. End-to-end Substitute & SubstituteFunc match-flag behavioral checks.
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	epol := DefaultExecPolicy()
	patA, err := Compile(ctx, cpol, "a", CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(\"a\") failed: %v", err)
	}
	if out, n, err := patA.Substitute(ctx, epol, "ab", "X", SubstituteConfig{EndAnchored: true}); err != nil || n != 0 || out != "ab" {
		t.Fatalf("Substitute(EndAnchored) = (%q, %d, %v), want (\"ab\", 0, nil)", out, n, err)
	}
	if out, n, err := patA.SubstituteFunc(ctx, epol, "ab", SubstituteFuncConfig{EndAnchored: true}, func(Match) (string, error) {
		return "X", nil
	}); err != nil || n != 0 || out != "ab" {
		t.Fatalf("SubstituteFunc(EndAnchored) = (%q, %d, %v), want (\"ab\", 0, nil)", out, n, err)
	}
	patBOL, err := Compile(ctx, cpol, "^a", CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(\"^a\") failed: %v", err)
	}
	if out, n, err := patBOL.Substitute(ctx, epol, "a", "X", SubstituteConfig{NotBOL: true}); err != nil || n != 0 || out != "a" {
		t.Fatalf("Substitute(NotBOL) = (%q, %d, %v), want (\"a\", 0, nil)", out, n, err)
	}
	patEOL, err := Compile(ctx, cpol, "a$", CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(\"a$\") failed: %v", err)
	}
	if out, n, err := patEOL.Substitute(ctx, epol, "a", "X", SubstituteConfig{NotEOL: true}); err != nil || n != 0 || out != "a" {
		t.Fatalf("Substitute(NotEOL) = (%q, %d, %v), want (\"a\", 0, nil)", out, n, err)
	}
	patRec, err := Compile(ctx, cpol, `(?R)?a`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(\"(?R)?a\") failed: %v", err)
	}
	limitedPol, err := NewExecPolicy(ExecPolicyLimits{
		MaxWork:        BoundedLimit[uint64](100),
		MaxDepth:       BoundedLimit[uint64](20),
		MaxMemoryBytes: BoundedLimit[uint64](64 << 10),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy failed: %v", err)
	}
	if _, _, err := patRec.Substitute(ctx, limitedPol, "a", "X", SubstituteConfig{DisableRecurseLoopCheck: true}); err == nil || strings.Contains(err.Error(), "recurse-loop") {
		t.Fatalf("Substitute(DisableRecurseLoopCheck) err = %v, want depth/work limit error rather than recurse-loop", err)
	}
}

func seenDFAKey(t *testing.T, m map[dfaMatchOption]string, wantName string) dfaMatchOption {
	t.Helper()
	for k, v := range m {
		if v == wantName {
			return k
		}
	}
	t.Fatalf("missing DFAMatchConfig field %s", wantName)
	return 0
}

func TestOptionErrorMessagesReferenceExportedFields(t *testing.T) {
	ctx := context.Background()
	cpol := DefaultCompilePolicy()
	epol := DefaultExecPolicy()

	for _, tc := range []struct {
		name      string
		pattern   string
		cfg       CompileConfig
		wantField string
		forbid    string
	}{
		{
			name:      "callout_never_callout",
			pattern:   "(?C1)a",
			cfg:       CompileConfig{NeverCallout: true},
			wantField: "NeverCallout",
			forbid:    "extraNeverCallout",
		},
		{
			name:      "cond_callout_never_callout",
			pattern:   "(?(?C1)(?=a)a)",
			cfg:       CompileConfig{NeverCallout: true},
			wantField: "NeverCallout",
			forbid:    "extraNeverCallout",
		},
		{
			name:      "backslash_c_disabled",
			pattern:   `\C`,
			cfg:       CompileConfig{NeverBackslashC: true},
			wantField: "NeverBackslashC",
			forbid:    "optNeverBackslashC",
		},
	} {
		_, err := Compile(ctx, cpol, tc.pattern, tc.cfg)
		if err == nil {
			t.Fatalf("%s: Compile(%q) succeeded, want error", tc.name, tc.pattern)
		}
		msg := err.Error()
		if !strings.Contains(msg, tc.wantField) || strings.Contains(msg, tc.forbid) {
			t.Fatalf("%s: err.Error() = %q, want %q and forbid %q", tc.name, msg, tc.wantField, tc.forbid)
		}
	}

	pat, err := Compile(ctx, cpol, "a", CompileConfig{NoBs0: true})
	if err != nil {
		t.Fatalf("Compile(NoBs0) failed: %v", err)
	}
	_, _, subErr := pat.Substitute(ctx, epol, "a", `\0`, SubstituteConfig{Extended: true})
	if subErr == nil {
		t.Fatal("Substitute(\\0) under NoBs0 succeeded, want error")
	}
	subMsg := subErr.Error()
	if !strings.Contains(subMsg, "NoBs0") || strings.Contains(subMsg, "extraNoBs0") {
		t.Fatalf("Substitute(\\0) err.Error() = %q, want \"NoBs0\" without \"extraNoBs0\"", subMsg)
	}
}

func TestExportedDocCommentsReferenceStructuredConfigs(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("ReadDir(.): %v", err)
	}
	sources := make(map[string][]byte, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", name, err)
		}
		sources[name] = src
	}
	if len(sources) == 0 {
		t.Fatal("checked 0 non-test Go files")
	}

	forbidden, err := buildForbiddenStaleOptionIdentifiers(sources)
	if err != nil {
		t.Fatalf("buildForbiddenStaleOptionIdentifiers: %v", err)
	}
	for name, src := range sources {
		if err := checkExportedDocCommentsForStaleOptions(name, src, forbidden); err != nil {
			t.Fatal(err)
		}
	}

	// Negative controls verify stale exported bitmask names and leaked internal
	// option identifiers are caught across file, function, type, interface
	// method, embedded struct-field, multi-param generic receiver, and const/var
	// doc comments.
	for _, badSrc := range []string{
		"// Package pcre supports OptLiteral.\npackage pcre\n",
		"package pcre\n// QuoteMeta quotes non-OptLiteral modes.\nfunc QuoteMeta(s string) string { return s }\n",
		"package pcre\n// Foo uses DFAMatchRestart.\ntype Foo struct{}\n",
		"package pcre\ntype Foo struct {\n\t// Bar sets optNeverCallout.\n\tBar bool\n}\n",
		"package pcre\n// DefaultFoo enables CharLower.\nconst DefaultFoo = 1\n",
		"package pcre\n// F sets substituteGlobal.\nfunc F() {}\n",
		"package pcre\n// F sets convertUTF.\nfunc F() {}\n",
		"package pcre\n// F sets MatchPartialSoft.\nfunc F() {}\n",
		"package pcre\n// F sets DFAMatchPartialHard.\nfunc F() {}\n",
		"package pcre\ntype I interface {\n\t// OptLiteral\n\tM()\n}\n",
		"package pcre\ntype S struct {\n\t// OptLiteral\n\tSpan\n}\n",
		"package pcre\ntype P[A, B any] struct{}\n// OptLiteral\nfunc (P[A, B]) M() {}\n",
	} {
		if err := checkExportedDocCommentsForStaleOptions("synthetic.go", []byte(badSrc), forbidden); err == nil {
			t.Fatalf("checkExportedDocCommentsForStaleOptions accepted stale doc comment:\n%s", badSrc)
		}
	}
}

func buildForbiddenStaleOptionIdentifiers(sources map[string][]byte) (map[string]struct{}, error) {
	internalBitmaskTypes := map[string]struct{}{
		"compileOption":      {},
		"extraCompileOption": {},
		"matchOption":        {},
		"dfaMatchOption":     {},
		"substituteOption":   {},
		"convertOption":      {},
		"charProp":           {},
	}
	forbidden := map[string]struct{}{
		"CompileOption":                   {},
		"ExtraCompileOption":              {},
		"MatchOption":                     {},
		"DFAMatchOption":                  {},
		"SubstituteOption":                {},
		"ExpandOption":                    {},
		"ConvertOption":                   {},
		"CharProp":                        {},
		"SubstituteOverflowLength":        {},
		"SubstituteMatchInitialised":      {},
		"ConvertPosixBasic":               {},
		"ConvertPosixExtended":            {},
		"ConvertGlob":                     {},
		"ConvertGlobNoStarstar":           {},
		"DFAMatchDisableRecurseLoopCheck": {},
	}
	for k := range internalBitmaskTypes {
		forbidden[k] = struct{}{}
	}

	// Harvest all unexported constants declared with internal option/property
	// bitmask types directly from the non-test package AST, and derive their
	// former exported counterparts from the same single source of truth.
	harvestedConsts := 0
	fset := token.NewFileSet()
	for name, src := range sources {
		file, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, decl := range file.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			activeType := ""
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if ident, ok := vs.Type.(*ast.Ident); ok {
					activeType = ident.Name
				} else if vs.Type != nil {
					activeType = ""
				}
				if _, tracked := internalBitmaskTypes[activeType]; !tracked {
					continue
				}
				for _, n := range vs.Names {
					cname := n.Name
					if cname == "_" || n.IsExported() {
						continue
					}
					harvestedConsts++
					forbidden[cname] = struct{}{}
					if after, ok := strings.CutPrefix(cname, "dfaMatch"); ok {
						forbidden["DFAMatch"+after] = struct{}{}
					} else if len(cname) > 0 && cname[0] >= 'a' && cname[0] <= 'z' {
						forbidden[string(cname[0]-('a'-'A'))+cname[1:]] = struct{}{}
					}
				}
			}
		}
	}
	if harvestedConsts == 0 {
		return nil, fmt.Errorf("harvested 0 internal option/property constants from non-test sources")
	}

	for _, name := range boolFieldNames(reflect.TypeFor[CompileConfig]()) {
		if name == "ExtraAltBsUX" {
			continue
		}
		forbidden["Opt"+name] = struct{}{}
		forbidden["opt"+name] = struct{}{}
		forbidden["Extra"+name] = struct{}{}
		forbidden["extra"+name] = struct{}{}
	}
	for _, name := range boolFieldNames(reflect.TypeFor[ExpandConfig]()) {
		forbidden["Expand"+name] = struct{}{}
	}
	for _, typ := range []reflect.Type{
		reflect.TypeFor[CompileConfig](),
		reflect.TypeFor[EffectiveOptions](),
		reflect.TypeFor[MatchConfig](),
		reflect.TypeFor[PartialMatchConfig](),
		reflect.TypeFor[DFAMatchConfig](),
		reflect.TypeFor[DFAPartialMatchConfig](),
		reflect.TypeFor[SubstituteConfig](),
		reflect.TypeFor[SubstituteFuncConfig](),
		reflect.TypeFor[ExpandConfig](),
		reflect.TypeFor[ConvertConfig](),
		reflect.TypeFor[CharProps](),
	} {
		for i := range typ.NumField() {
			if f := typ.Field(i); f.IsExported() {
				delete(forbidden, f.Name)
			}
		}
	}
	return forbidden, nil
}

func checkExportedDocCommentsForStaleOptions(filename string, src []byte, forbidden map[string]struct{}) error {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filename, src, parser.ParseComments)
	if err != nil {
		return fmt.Errorf("parse %s: %w", filename, err)
	}
	checkGroup := func(cg *ast.CommentGroup) error {
		if cg == nil {
			return nil
		}
		for _, c := range cg.List {
			text := c.Text
			for i := 0; i < len(text); {
				ch := text[i]
				if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || ch == '_' {
					j := i + 1
					for j < len(text) {
						c2 := text[j]
						if (c2 >= 'A' && c2 <= 'Z') || (c2 >= 'a' && c2 <= 'z') || (c2 >= '0' && c2 <= '9') || c2 == '_' {
							j++
						} else {
							break
						}
					}
					ident := text[i:j]
					if _, bad := forbidden[ident]; bad {
						pos := fset.Position(c.Slash)
						return fmt.Errorf("%s:%d: exported GoDoc references stale or internal option identifier %q", pos.Filename, pos.Line, ident)
					}
					i = j
					continue
				}
				i++
			}
		}
		return nil
	}

	if err := checkGroup(file.Doc); err != nil {
		return err
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name.IsExported() {
				if d.Recv == nil || recvTypeExported(d.Recv) {
					if err := checkGroup(d.Doc); err != nil {
						return err
					}
				}
			}
		case *ast.GenDecl:
			anyExported := false
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if !s.Name.IsExported() {
						continue
					}
					anyExported = true
					if err := checkGroup(s.Doc); err != nil {
						return err
					}
					switch t := s.Type.(type) {
					case *ast.StructType:
						if t.Fields != nil {
							for _, field := range t.Fields.List {
								if fieldIsExported(field) {
									if err := checkGroup(field.Doc); err != nil {
										return err
									}
								}
							}
						}
					case *ast.InterfaceType:
						if t.Methods != nil {
							for _, method := range t.Methods.List {
								if fieldIsExported(method) {
									if err := checkGroup(method.Doc); err != nil {
										return err
									}
								}
							}
						}
					}
				case *ast.ValueSpec:
					specExported := false
					for _, vn := range s.Names {
						if vn.IsExported() {
							specExported = true
							anyExported = true
						}
					}
					if specExported {
						if err := checkGroup(s.Doc); err != nil {
							return err
						}
					}
				}
			}
			if anyExported {
				if err := checkGroup(d.Doc); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func fieldIsExported(field *ast.Field) bool {
	if len(field.Names) == 0 {
		return exportedTypeExpr(field.Type)
	}
	for _, fn := range field.Names {
		if fn.IsExported() {
			return true
		}
	}
	return false
}

func recvTypeExported(recv *ast.FieldList) bool {
	if recv == nil || len(recv.List) == 0 {
		return false
	}
	return exportedTypeExpr(recv.List[0].Type)
}

func exportedTypeExpr(expr ast.Expr) bool {
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	switch idx := expr.(type) {
	case *ast.IndexExpr:
		expr = idx.X
	case *ast.IndexListExpr:
		expr = idx.X
	}
	if sel, ok := expr.(*ast.SelectorExpr); ok {
		return sel.Sel.IsExported()
	}
	ident, ok := expr.(*ast.Ident)
	return ok && ident.IsExported()
}
