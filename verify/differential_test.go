package verify_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/greatliontech/pcre-go"
	"github.com/greatliontech/pcre-go/internal/strategy"
	"github.com/greatliontech/pcre-go/internal/tablebin"
	"github.com/greatliontech/pcre-go/verify/internal/pcre2c"
	"github.com/greatliontech/pcre-go/verify/testinput"
)

var allForcedStrategies = []strategy.Mode{
	strategy.Auto,
	strategy.VM,
	strategy.PrefilterVM,
	strategy.Literal,
}

func expectedGoCompileErrorCode(cCode int) (pcre.CompileErrorCode, bool) {
	switch cCode {
	case 101:
		return pcre.CompileErrEndBackslash, true
	case 102:
		return pcre.CompileErrEndBackslashC, true
	case 103:
		return pcre.CompileErrUnknownEscape, true
	case 104:
		return pcre.CompileErrQuantifierOutOfOrder, true
	case 105:
		return pcre.CompileErrQuantifierTooBig, true
	case 106:
		return pcre.CompileErrMissingSquareBracket, true
	case 107:
		return pcre.CompileErrEscapeInvalidInClass, true
	case 108:
		return pcre.CompileErrClassRangeOrder, true
	case 109:
		return pcre.CompileErrQuantifierInvalid, true
	case 110:
		return pcre.CompileErrInternalUnexpectedRepeat, true
	case 111:
		return pcre.CompileErrInvalidAfterParensQuery, true
	case 112:
		return pcre.CompileErrPOSIXClassNotInClass, true
	case 113:
		return pcre.CompileErrPOSIXNoSupportCollation, true
	case 114:
		return pcre.CompileErrMissingClosingParenthesis, true
	case 115:
		return pcre.CompileErrBadSubpatternReference, true
	case 118:
		return pcre.CompileErrMissingCommentClosing, true
	case 120:
		return pcre.CompileErrPatternTooLarge, true
	case 122:
		return pcre.CompileErrUnmatchedClosingParenthesis, true
	case 124:
		return pcre.CompileErrMissingConditionClosing, true
	case 125:
		return pcre.CompileErrLookbehindNotFixedLength, true
	case 126:
		return pcre.CompileErrZeroRelativeReference, true
	case 127:
		return pcre.CompileErrTooManyConditionBranches, true
	case 128:
		return pcre.CompileErrConditionAssertionExpected, true
	case 129:
		return pcre.CompileErrBadRelativeReference, true
	case 130:
		return pcre.CompileErrUnknownPOSIXClass, true
	case 134:
		return pcre.CompileErrCharacterValueTooLarge, true
	case 135:
		return pcre.CompileErrLookbehindTooComplicated, true
	case 136:
		return pcre.CompileErrBackslashCInLookbehind, true
	case 137:
		return pcre.CompileErrUnsupportedEscapeSequence, true
	case 138:
		return pcre.CompileErrCalloutNumberTooBig, true
	case 139:
		return pcre.CompileErrClosingParenthesisExpected, true
	case 140:
		return pcre.CompileErrEscapeInvalidInVerb, true
	case 141:
		return pcre.CompileErrMissingGroupNameStart, true
	case 142:
		return pcre.CompileErrMissingNameTerminator, true
	case 143:
		return pcre.CompileErrDuplicateSubpatternName, true
	case 144:
		return pcre.CompileErrGroupNameStartsWithDigit, true
	case 146:
		return pcre.CompileErrMalformedUnicodeProperty, true
	case 147:
		return pcre.CompileErrUnknownUnicodeProperty, true
	case 148:
		return pcre.CompileErrSubpatternNameTooLong, true
	case 149:
		return pcre.CompileErrTooManyNamedSubpatterns, true
	case 150:
		return pcre.CompileErrClassInvalidRange, true
	case 151:
		return pcre.CompileErrOctalByteTooBig, true
	case 154:
		return pcre.CompileErrSubroutineMustBeSingle, true
	case 155:
		return pcre.CompileErrMissingBraceAfterO, true
	case 157:
		return pcre.CompileErrMissingGOpenBrace, true
	case 158:
		return pcre.CompileErrParensQueryRMissingClosing, true
	case 160:
		return pcre.CompileErrVerbUnknownOrMalformed, true
	case 161:
		return pcre.CompileErrSubpatternNumberTooBig, true
	case 162:
		return pcre.CompileErrSubpatternNameExpected, true
	case 164:
		return pcre.CompileErrInvalidOctalEscape, true
	case 165:
		return pcre.CompileErrDifferentNamesSameNumber, true
	case 166:
		return pcre.CompileErrMarkMissingArgument, true
	case 167:
		return pcre.CompileErrNonHexCharacterInXBrace, true
	case 168:
		return pcre.CompileErrBackslashCRequiresPrintable, true
	case 169:
		return pcre.CompileErrMissingKDelimiter, true
	case 171:
		return pcre.CompileErrBackslashNInClass, true
	case 173:
		return pcre.CompileErrBadUTF8Pattern, true
	case 174:
		return pcre.CompileErrUTFOptionNotAllowed, true
	case 175:
		return pcre.CompileErrUCPOptionNotAllowed, true
	case 176:
		return pcre.CompileErrNameTooLongInMarkOrVerb, true
	case 177:
		return pcre.CompileErrCharCodeDisallowedInNonUTF, true
	case 178:
		return pcre.CompileErrDigitsMissingInXBrace, true
	case 179:
		return pcre.CompileErrConditionSyntaxError, true
	case 181:
		return pcre.CompileErrCalloutNoCloseDelimiter, true
	case 182:
		return pcre.CompileErrCalloutBadDelimiter, true
	case 183:
		return pcre.CompileErrUsingBackslashCDisabled, true
	case 184:
		return pcre.CompileErrParenthesesNestedTooDeeply, true
	case 187:
		return pcre.CompileErrLookbehindTooLong, true
	case 188:
		return pcre.CompileErrPatternStringTooLong, true
	case 193:
		return pcre.CompileErrBackslashNURequiresUTF, true
	case 194:
		return pcre.CompileErrHyphenAfterCaretInOptions, true
	case 195:
		return pcre.CompileErrAlphaAssertionUnknown, true
	case 197:
		return pcre.CompileErrTooManyCapturingGroups, true
	case 198:
		return pcre.CompileErrNoBs0, true
	case 199:
		return pcre.CompileErrBackslashKInLookaround, true
	case 200:
		return pcre.CompileErrVariableLookbehindTooLong, true
	case 202:
		return pcre.CompileErrPythonOctalTooBig, true
	case 203:
		return pcre.CompileErrCalloutNotAllowed, true
	case 204:
		return pcre.CompileErrTurkishCasingRequiresUTFOrUCP, true
	case 205:
		return pcre.CompileErrTurkishCasingNotSupportedIn8BitNonUTF, true
	case 206:
		return pcre.CompileErrTurkishCasingAndCaselessRestrictConflict, true
	case 207:
		return pcre.CompileErrEClassNestTooDeep, true
	case 208:
		return pcre.CompileErrEClassInvalidOperator, true
	case 209:
		return pcre.CompileErrEClassUnexpectedOperator, true
	case 210:
		return pcre.CompileErrEClassExpectedOperand, true
	case 211:
		return pcre.CompileErrEClassPrecedenceAmbiguous, true
	case 212:
		return pcre.CompileErrEClassMissingClosingBracket, true
	case 213:
		return pcre.CompileErrEClassUnexpectedExpression, true
	case 214:
		return pcre.CompileErrEClassEmptyExpression, true
	case 215:
		return pcre.CompileErrEClassMissingClosingParen, true
	case 216:
		return pcre.CompileErrEClassUnexpectedChar, true
	case 217:
		return pcre.CompileErrExpectedCaptureGroup, true
	case 218:
		return pcre.CompileErrMissingOpeningParenthesis, true
	case 219:
		return pcre.CompileErrMissingNumberTerminator, true
	case -64:
		return pcre.CompileErrConvertSyntax, true
	default:
		return 0, false
	}
}

func expectedCRuntimeErrorCode(kind pcre.PatternRuntimeErrorKind) int {
	switch kind {
	case pcre.RuntimeErrorDFABadRestart:
		return -38
	case pcre.RuntimeErrorDFARecurse:
		return -39
	case pcre.RuntimeErrorDFAUCond:
		return -40
	case pcre.RuntimeErrorDFAUItem:
		return -42
	case pcre.RuntimeErrorDFAWSSize:
		return -43
	case pcre.RuntimeErrorRecurseLoop:
		return -52
	case pcre.RuntimeErrorDFAUInvalidUTF:
		return -66
	case pcre.RuntimeErrorBadBackslashK:
		return -75
	default:
		return 0
	}
}

func utf8LeadIndex(subj []byte, idx int) int {
	for idx > 0 && idx < len(subj) && (subj[idx]&0xC0) == 0x80 {
		idx--
	}
	return idx
}

func dfaLeftCharMatches(goLB, cLB, startPos int, subj []byte, utfMode, hasZeroLenLB bool) bool {
	if goLB == cLB {
		return true
	}
	if utfMode && cLB >= 0 && cLB < len(subj) && (subj[cLB]&0xC0) == 0x80 && goLB == utf8LeadIndex(subj, cLB) {
		return true
	}
	if hasZeroLenLB && cLB <= goLB && goLB <= startPos {
		return true
	}
	return false
}

func isCUTF8ErrorCode(code int) bool {
	return code >= -23 && code <= -3
}

func expectedConfigErrorKind(cErrorCode int) (pcre.ConfigErrorKind, bool) {
	if isCUTF8ErrorCode(cErrorCode) || cErrorCode == -36 {
		return pcre.ConfigErrorInvalidUTF8, true
	}
	switch cErrorCode {
	case -30:
		return pcre.ConfigErrorInvalidTables, true
	case -33, -56, -67:
		return pcre.ConfigErrorInvalidOffset, true
	case -29, -31, -32, -34, -51, -62, -74, -76:
		return pcre.ConfigErrorInvalidOption, true
	default:
		return 0, false
	}
}

const (
	allGoMatchCFlags = pcre2c.OptAnchored | pcre2c.OptNoUTFCheck | pcre2c.OptEndAnchored |
		pcre2c.OptNotBOL | pcre2c.OptNotEOL | pcre2c.OptNotEmpty | pcre2c.OptNotEmptyAtStart |
		pcre2c.OptCopyMatchedSubject | pcre2c.OptDisableRecurseLoopCheck

	allGoPartialMatchCFlags = allGoMatchCFlags &^ pcre2c.OptEndAnchored

	allGoDFAMatchCFlags = pcre2c.OptAnchored | pcre2c.OptNoUTFCheck | pcre2c.OptEndAnchored |
		pcre2c.OptNotBOL | pcre2c.OptNotEOL | pcre2c.OptNotEmpty | pcre2c.OptNotEmptyAtStart |
		pcre2c.OptDFARestart | pcre2c.OptDFAShortest | pcre2c.OptCopyMatchedSubject

	allGoDFAPartialMatchCFlags = allGoDFAMatchCFlags &^ pcre2c.OptEndAnchored
)

func goCompileConfigFromC(
	cOpts, cExtra uint32,
	nl pcre.NewlineMode,
	bsr pcre.BSRMode,
	maxPatLen pcre.OptInt,
	maxVarLB pcre.OptUint32,
	tables *pcre.Tables,
) pcre.CompileConfig {
	return pcre.CompileConfig{
		UTF:                   (cOpts & pcre2c.OptUTF) != 0,
		UCP:                   (cOpts & pcre2c.OptUCP) != 0,
		NoUTFCheck:            (cOpts & pcre2c.OptNoUTFCheck) != 0,
		MatchInvalidUTF:       (cOpts & pcre2c.OptMatchInvalidUTF) != 0,
		NeverUTF:              (cOpts & pcre2c.OptNeverUTF) != 0,
		NeverUCP:              (cOpts & pcre2c.OptNeverUCP) != 0,
		NeverBackslashC:       (cOpts & pcre2c.OptNeverBackslashC) != 0,
		Caseless:              (cOpts & pcre2c.OptCaseless) != 0,
		CaselessRestrict:      (cExtra & pcre2c.ExtraCaselessRestrict) != 0,
		TurkishCasing:         (cExtra & pcre2c.ExtraTurkishCasing) != 0,
		ASCIIBSD:              (cExtra & pcre2c.ExtraASCIIBSD) != 0,
		ASCIIBSS:              (cExtra & pcre2c.ExtraASCIIBSS) != 0,
		ASCIIBSW:              (cExtra & pcre2c.ExtraASCIIBSW) != 0,
		ASCIIPOSIX:            (cExtra & pcre2c.ExtraASCIIPOSIX) != 0,
		ASCIIDigit:            (cExtra & pcre2c.ExtraASCIIDigit) != 0,
		Anchored:              (cOpts & pcre2c.OptAnchored) != 0,
		EndAnchored:           (cOpts & pcre2c.OptEndAnchored) != 0,
		FirstLine:             (cOpts & pcre2c.OptFirstLine) != 0,
		Multiline:             (cOpts & pcre2c.OptMultiline) != 0,
		DollarEndOnly:         (cOpts & pcre2c.OptDollarEndOnly) != 0,
		AltCircumflex:         (cOpts & pcre2c.OptAltCircumflex) != 0,
		DotAll:                (cOpts & pcre2c.OptDotAll) != 0,
		MatchWord:             (cExtra & pcre2c.ExtraMatchWord) != 0,
		MatchLine:             (cExtra & pcre2c.ExtraMatchLine) != 0,
		Literal:               (cOpts & pcre2c.OptLiteral) != 0,
		Extended:              (cOpts & pcre2c.OptExtended) != 0,
		ExtendedMore:          (cOpts & pcre2c.OptExtendedMore) != 0,
		Ungreedy:              (cOpts & pcre2c.OptUngreedy) != 0,
		NoAutoCapture:         (cOpts & pcre2c.OptNoAutoCapture) != 0,
		DupNames:              (cOpts & pcre2c.OptDupNames) != 0,
		MatchUnsetBackref:     (cOpts & pcre2c.OptMatchUnsetBackref) != 0,
		AllowEmptyClass:       (cOpts & pcre2c.OptAllowEmptyClass) != 0,
		AltExtendedClass:      (cOpts & pcre2c.OptAltExtendedClass) != 0,
		AltBsUX:               (cOpts & pcre2c.OptAltBsUX) != 0,
		ExtraAltBsUX:          (cExtra & pcre2c.ExtraAltBsUX) != 0,
		BadEscapeIsLiteral:    (cExtra & pcre2c.ExtraBadEscapeIsLiteral) != 0,
		EscapedCrIsLf:         (cExtra & pcre2c.ExtraEscapedCrIsLf) != 0,
		AllowSurrogateEscapes: (cExtra & pcre2c.ExtraAllowSurrogateEscapes) != 0,
		PythonOctal:           (cExtra & pcre2c.ExtraPythonOctal) != 0,
		NoBs0:                 (cExtra & pcre2c.ExtraNoBs0) != 0,
		AllowLookaroundBsK:    (cExtra & pcre2c.ExtraAllowLookaroundBsK) != 0,
		AltVerbNames:          (cOpts & pcre2c.OptAltVerbNames) != 0,
		AutoCallout:           (cOpts & pcre2c.OptAutoCallout) != 0,
		NeverCallout:          (cExtra & pcre2c.ExtraNeverCallout) != 0,
		UseOffsetLimit:        (cOpts & pcre2c.OptUseOffsetLimit) != 0,
		NoAutoPossess:         (cOpts & pcre2c.OptNoAutoPossess) != 0,
		NoDotStarAnchor:       (cOpts & pcre2c.OptNoDotStarAnchor) != 0,
		NoStartOptimize:       (cOpts & pcre2c.OptNoStartOptimize) != 0,
		Newline:               nl,
		BSR:                   bsr,
		MaxPatternLength:      maxPatLen,
		MaxVarLookbehind:      maxVarLB,
		Tables:                tables,
	}
}

func goMatchConfigFromC(cOpts uint32, startOff int, offLim pcre.OptInt, callout pcre.CalloutHandler) pcre.MatchConfig {
	return pcre.MatchConfig{
		Anchored:                (cOpts & pcre2c.OptAnchored) != 0,
		EndAnchored:             (cOpts & pcre2c.OptEndAnchored) != 0,
		NotBOL:                  (cOpts & pcre2c.OptNotBOL) != 0,
		NotEOL:                  (cOpts & pcre2c.OptNotEOL) != 0,
		NotEmpty:                (cOpts & pcre2c.OptNotEmpty) != 0,
		NotEmptyAtStart:         (cOpts & pcre2c.OptNotEmptyAtStart) != 0,
		NoUTFCheck:              (cOpts & pcre2c.OptNoUTFCheck) != 0,
		CopyMatchedSubject:      (cOpts & pcre2c.OptCopyMatchedSubject) != 0,
		DisableRecurseLoopCheck: (cOpts & pcre2c.OptDisableRecurseLoopCheck) != 0,
		StartOffset:             startOff,
		OffsetLimit:             offLim,
		Callout:                 callout,
	}
}

func goPartialMatchConfigFromC(pmode pcre.PartialMode, cOpts uint32, startOff int, offLim pcre.OptInt, callout pcre.CalloutHandler) pcre.PartialMatchConfig {
	return pcre.PartialMatchConfig{
		Mode:                    pmode,
		Anchored:                (cOpts & pcre2c.OptAnchored) != 0,
		NotBOL:                  (cOpts & pcre2c.OptNotBOL) != 0,
		NotEOL:                  (cOpts & pcre2c.OptNotEOL) != 0,
		NotEmpty:                (cOpts & pcre2c.OptNotEmpty) != 0,
		NotEmptyAtStart:         (cOpts & pcre2c.OptNotEmptyAtStart) != 0,
		NoUTFCheck:              (cOpts & pcre2c.OptNoUTFCheck) != 0,
		CopyMatchedSubject:      (cOpts & pcre2c.OptCopyMatchedSubject) != 0,
		DisableRecurseLoopCheck: (cOpts & pcre2c.OptDisableRecurseLoopCheck) != 0,
		StartOffset:             startOff,
		OffsetLimit:             offLim,
		Callout:                 callout,
	}
}

func goDFAMatchConfigFromC(cOpts uint32, startOff int, offLim, maxRes pcre.OptInt, ws *pcre.DFAWorkspace, callout pcre.CalloutHandler) pcre.DFAMatchConfig {
	return pcre.DFAMatchConfig{
		Anchored:           (cOpts & pcre2c.OptAnchored) != 0,
		EndAnchored:        (cOpts & pcre2c.OptEndAnchored) != 0,
		NotBOL:             (cOpts & pcre2c.OptNotBOL) != 0,
		NotEOL:             (cOpts & pcre2c.OptNotEOL) != 0,
		NotEmpty:           (cOpts & pcre2c.OptNotEmpty) != 0,
		NotEmptyAtStart:    (cOpts & pcre2c.OptNotEmptyAtStart) != 0,
		NoUTFCheck:         (cOpts & pcre2c.OptNoUTFCheck) != 0,
		Shortest:           (cOpts & pcre2c.OptDFAShortest) != 0,
		Restart:            (cOpts & pcre2c.OptDFARestart) != 0,
		CopyMatchedSubject: (cOpts & pcre2c.OptCopyMatchedSubject) != 0,
		StartOffset:        startOff,
		OffsetLimit:        offLim,
		MaxResults:         maxRes,
		Workspace:          ws,
		Callout:            callout,
	}
}

func goDFAPartialMatchConfigFromC(pmode pcre.PartialMode, cOpts uint32, startOff int, offLim, maxRes pcre.OptInt, ws *pcre.DFAWorkspace, callout pcre.CalloutHandler) pcre.DFAPartialMatchConfig {
	return pcre.DFAPartialMatchConfig{
		Mode:               pmode,
		Anchored:           (cOpts & pcre2c.OptAnchored) != 0,
		NotBOL:             (cOpts & pcre2c.OptNotBOL) != 0,
		NotEOL:             (cOpts & pcre2c.OptNotEOL) != 0,
		NotEmpty:           (cOpts & pcre2c.OptNotEmpty) != 0,
		NotEmptyAtStart:    (cOpts & pcre2c.OptNotEmptyAtStart) != 0,
		NoUTFCheck:         (cOpts & pcre2c.OptNoUTFCheck) != 0,
		Shortest:           (cOpts & pcre2c.OptDFAShortest) != 0,
		Restart:            (cOpts & pcre2c.OptDFARestart) != 0,
		CopyMatchedSubject: (cOpts & pcre2c.OptCopyMatchedSubject) != 0,
		StartOffset:        startOff,
		OffsetLimit:        offLim,
		MaxResults:         maxRes,
		Workspace:          ws,
		Callout:            callout,
	}
}

func goSubstituteConfigFromC(
	cSubOpts, cMatchOpts uint32,
	startOff int,
	offLim pcre.OptInt,
	callout pcre.CalloutHandler,
	subCallout pcre.SubstituteCalloutHandler,
) pcre.SubstituteConfig {
	return pcre.SubstituteConfig{
		Global:                  (cSubOpts & pcre2c.OptSubstituteGlobal) != 0,
		Extended:                (cSubOpts & pcre2c.OptSubstituteExtended) != 0,
		Literal:                 (cSubOpts & pcre2c.OptSubstituteLiteral) != 0,
		UnsetEmpty:              (cSubOpts & pcre2c.OptSubstituteUnsetEmpty) != 0,
		UnknownUnset:            (cSubOpts & pcre2c.OptSubstituteUnknownUnset) != 0,
		ReplacementOnly:         (cSubOpts & pcre2c.OptSubstituteReplacementOnly) != 0,
		Anchored:                (cMatchOpts & pcre2c.OptAnchored) != 0,
		EndAnchored:             (cMatchOpts & pcre2c.OptEndAnchored) != 0,
		NotBOL:                  (cMatchOpts & pcre2c.OptNotBOL) != 0,
		NotEOL:                  (cMatchOpts & pcre2c.OptNotEOL) != 0,
		NotEmpty:                (cMatchOpts & pcre2c.OptNotEmpty) != 0,
		NotEmptyAtStart:         (cMatchOpts & pcre2c.OptNotEmptyAtStart) != 0,
		NoUTFCheck:              (cMatchOpts & pcre2c.OptNoUTFCheck) != 0,
		CopyMatchedSubject:      (cMatchOpts & pcre2c.OptCopyMatchedSubject) != 0,
		DisableRecurseLoopCheck: (cMatchOpts & pcre2c.OptDisableRecurseLoopCheck) != 0,
		StartOffset:             startOff,
		OffsetLimit:             offLim,
		Callout:                 callout,
		SubstituteCallout:       subCallout,
	}
}

func goConvertConfigFromC(
	mode pcre.ConvertMode,
	cConvOpts uint32,
	sep byte,
	esc pcre.GlobEscape,
	maxLen pcre.OptInt,
) pcre.ConvertConfig {
	return pcre.ConvertConfig{
		Mode:                mode,
		UTF:                 (cConvOpts & pcre2c.ConvertUTF) != 0,
		NoUTFCheck:          (cConvOpts & pcre2c.ConvertNoUTFCheck) != 0,
		GlobNoWildSeparator: (cConvOpts & (pcre2c.ConvertGlobNoWildSeparator &^ pcre2c.ConvertGlob)) != 0,
		GlobNoStarStar:      (cConvOpts & (pcre2c.ConvertGlobNoStarStar &^ pcre2c.ConvertGlob)) != 0,
		GlobSeparator:       sep,
		GlobEscape:          esc,
		MaxOutputLength:     maxLen,
	}
}

func isCLimitErrorCode(code int) bool {
	switch code {
	case pcre2c.ErrorJITStackLimit, pcre2c.ErrorMatchLimit, -48, pcre2c.ErrorDepthLimit, pcre2c.ErrorHeapLimit, -61, -70:
		return true
	default:
		return false
	}
}

func checkCompileErrorParity(t testing.TB, label string, cErr, goErr error) {
	t.Helper()
	var cce *pcre2c.CompileError
	if !errors.As(cErr, &cce) {
		t.Errorf("%s: C err %v (%T) is not *pcre2c.CompileError", label, cErr, cErr)
		return
	}
	if cce.Code == -29 || cce.Code == -34 {
		var gcfg *pcre.ConfigError
		if !errors.As(goErr, &gcfg) || gcfg.Kind != pcre.ConfigErrorInvalidOption {
			t.Errorf("%s: C config compile error %d, Go err=%v (%T) want ConfigErrorInvalidOption", label, cce.Code, goErr, goErr)
		}
		return
	}
	switch cce.Code {
	case 117, 156, 174, 175, 192:
		var gcfg *pcre.ConfigError
		if errors.As(goErr, &gcfg) && gcfg.Kind == pcre.ConfigErrorInvalidOption {
			return
		}
	}
	if cce.Code == 119 || cce.Code == int(pcre.CompileErrParenthesesNestedTooDeeply) {
		var gle *pcre.LimitError
		if errors.As(goErr, &gle) && gle.Phase == pcre.PhaseCompile && gle.Kind == pcre.LimitParensNest {
			return
		}
		var gce *pcre.CompileError
		if errors.As(goErr, &gce) && gce.Code == pcre.CompileErrParenthesesNestedTooDeeply && gce.Offset == cce.Offset {
			return
		}
		t.Errorf("%s: C parens-nest error (%d at %d), Go err=%v (%T)", label, cce.Code, cce.Offset, goErr, goErr)
		return
	}
	var gce *pcre.CompileError
	if !errors.As(goErr, &gce) {
		t.Errorf("%s: C compile error (code=%d, offset=%d), Go returned non-CompileError %T: %v",
			label, cce.Code, cce.Offset, goErr, goErr)
		return
	}
	wantCode, ok := expectedGoCompileErrorCode(cce.Code)
	codeMatch := (ok && gce.Code == wantCode) || (isCUTF8ErrorCode(cce.Code) && gce.Code == pcre.CompileErrBadUTF8Pattern)
	if !codeMatch || gce.Offset != cce.Offset {
		t.Errorf("%s: compile error mismatch: Go=(code=%s, offset=%d) vs C=(code=%d, offset=%d)",
			label, gce.Code, gce.Offset, cce.Code, cce.Offset)
	}
}

func compareNamedGroups(t testing.TB, label string, goPat *pcre.Pattern, cPat *pcre2c.Pattern) {
	t.Helper()
	goNames := goPat.GroupNames()
	cNamed := cPat.NamedGroups()
	seen := make(map[string]struct{}, len(goNames))
	for _, n := range goNames {
		if _, dup := seen[n]; dup {
			t.Errorf("%s: duplicate group name %q in GroupNames()", label, n)
			return
		}
		seen[n] = struct{}{}
	}
	if len(goNames) != len(cNamed) {
		t.Errorf("%s: unique GroupNames count Go=%d (%v) vs C=%d (%+v)", label, len(goNames), goNames, len(cNamed), cNamed)
		return
	}
	sortedGo := slices.Clone(goNames)
	slices.Sort(sortedGo)
	for i, cg := range cNamed {
		if sortedGo[i] != cg.Name {
			t.Errorf("%s: sorted GroupNames[%d] Go=%q vs C=%q", label, i, sortedGo[i], cg.Name)
			return
		}
		goNums := goPat.GroupNumbers(cg.Name)
		if !slices.Equal(goNums, cg.Numbers) {
			t.Errorf("%s: GroupNumbers(%q) Go=%v vs C=%v", label, cg.Name, goNums, cg.Numbers)
			return
		}
	}
	if got := goPat.GroupNumbers("\x00__nonexistent__"); got != nil {
		t.Errorf("%s: GroupNumbers(nonexistent) = %v, want nil", label, got)
	}
}

type goCalloutTrace struct {
	count   int
	records []pcre2c.CalloutRecord
}

func snapshotToCalloutRecord(snap pcre.CalloutSnapshot) pcre2c.CalloutRecord {
	cStr, hasCStr := snap.CalloutStringBytes()
	markB, hasMark := snap.MarkBytes()
	goCaps := snap.Captures()
	var caps []pcre2c.Span
	if len(goCaps) > 0 {
		caps = make([]pcre2c.Span, len(goCaps))
		for i, sp := range goCaps {
			caps[i] = pcre2c.Span{Start: sp.Start, End: sp.End, Set: sp.IsSet()}
		}
	}
	return pcre2c.CalloutRecord{
		CalloutNumber:       snap.CalloutNumber(),
		HasCalloutString:    hasCStr,
		CalloutString:       cStr,
		CalloutStringOffset: snap.CalloutStringOffset(),
		CaptureTop:          snap.CaptureTop(),
		CaptureLast:         snap.CaptureLast(),
		Captures:            caps,
		StartMatch:          snap.StartMatch(),
		CurrentPosition:     snap.CurrentPosition(),
		PatternPosition:     snap.PatternPosition(),
		NextItemLength:      snap.NextItemLength(),
		HasMark:             hasMark,
		Mark:                markB,
		BacktrackOccurred:   snap.BacktrackOccurred(),
		StartMatchChanged:   snap.StartMatchChanged(),
	}
}

func makeGoCalloutWithTrace(sc testinput.SubjectConfig, record bool) (pcre.CalloutHandler, *goCalloutTrace) {
	if sc.CalloutNone {
		return nil, nil
	}
	if !record && !sc.HasCalloutFail && !sc.HasCalloutError && !sc.HasCalloutData {
		return nil, nil
	}
	trace := &goCalloutTrace{}
	thresholdCount := 0
	handler := func(cv pcre.CalloutView) pcre.CalloutAction {
		trace.count++
		if record && len(trace.records) < 256 {
			trace.records = append(trace.records, snapshotToCalloutRecord(cv.Snapshot()))
		}
		num := cv.CalloutNumber()
		if num != 99 {
			thresholdCount++
		}
		if sc.HasCalloutData {
			if sc.CalloutData > 0 {
				return pcre.CalloutFail()
			}
			if sc.CalloutData < 0 {
				return pcre.CalloutAbort(int(sc.CalloutData))
			}
			return pcre.CalloutPass()
		}
		if sc.HasCalloutFail && num == sc.CalloutFailNum && thresholdCount >= sc.CalloutFailAt {
			return pcre.CalloutFail()
		}
		if sc.HasCalloutError && num == sc.CalloutErrorNum && thresholdCount >= sc.CalloutErrorAt {
			return pcre.CalloutAbort(pcre2c.ErrorCallout)
		}
		return pcre.CalloutPass()
	}
	return handler, trace
}

func calloutRecordEqualCore(a, b pcre2c.CalloutRecord) bool {
	return a.CalloutNumber == b.CalloutNumber &&
		a.HasCalloutString == b.HasCalloutString &&
		bytes.Equal(a.CalloutString, b.CalloutString) &&
		a.CalloutStringOffset == b.CalloutStringOffset &&
		a.CaptureTop == b.CaptureTop &&
		a.CaptureLast == b.CaptureLast &&
		slices.Equal(a.Captures, b.Captures) &&
		a.StartMatch == b.StartMatch &&
		a.CurrentPosition == b.CurrentPosition &&
		a.PatternPosition == b.PatternPosition &&
		a.NextItemLength == b.NextItemLength &&
		a.HasMark == b.HasMark &&
		bytes.Equal(a.Mark, b.Mark)
}

func calloutRecordEqual(a, b pcre2c.CalloutRecord) bool {
	return calloutRecordEqualCore(a, b) &&
		a.BacktrackOccurred == b.BacktrackOccurred &&
		a.StartMatchChanged == b.StartMatchChanged
}

func compareCalloutTraces(t testing.TB, label string, goTrace *goCalloutTrace, cRes pcre2c.MatchResult) {
	t.Helper()
	compareDFACalloutTraces(t, label, goTrace, cRes, false)
}

func compareDFACalloutTraces(t testing.TB, label string, goTrace *goCalloutTrace, cRes pcre2c.MatchResult, hasZeroLenLB bool) {
	t.Helper()
	if goTrace == nil {
		return
	}
	if goTrace.count != cRes.CalloutCount {
		t.Errorf("%s: CalloutCount Go=%d vs C=%d", label, goTrace.count, cRes.CalloutCount)
		return
	}
	if len(goTrace.records) != len(cRes.Callouts) {
		t.Errorf("%s: len(Callouts) Go=%d vs C=%d", label, len(goTrace.records), len(cRes.Callouts))
		return
	}
	for i := range goTrace.records {
		g := goTrace.records[i]
		c := cRes.Callouts[i]
		if hasZeroLenLB && c.StartMatch <= g.StartMatch && g.StartMatch <= g.CurrentPosition {
			c.StartMatch = g.StartMatch
		}
		if !calloutRecordEqual(g, c) {
			t.Errorf("%s: callout[%d] Go=%+v vs C=%+v", label, i, goTrace.records[i], cRes.Callouts[i])
			return
		}
	}
}

func compareJITCoreCalloutTraces(t testing.TB, label string, goTrace *goCalloutTrace, jitRes pcre2c.MatchResult, strictCount bool) {
	t.Helper()
	if goTrace == nil {
		return
	}
	if !strictCount && goTrace.count != jitRes.CalloutCount {
		return
	}
	if goTrace.count != jitRes.CalloutCount {
		t.Errorf("%s: JIT CalloutCount Go=%d vs C=%d", label, goTrace.count, jitRes.CalloutCount)
		return
	}
	if len(goTrace.records) != len(jitRes.Callouts) {
		t.Errorf("%s: JIT len(Callouts) Go=%d vs C=%d", label, len(goTrace.records), len(jitRes.Callouts))
		return
	}
	for i := range goTrace.records {
		if !calloutRecordEqualCore(goTrace.records[i], jitRes.Callouts[i]) {
			t.Errorf("%s: JIT callout[%d] Go=%+v vs C=%+v", label, i, goTrace.records[i], jitRes.Callouts[i])
			return
		}
	}
}

func comparePartialCalloutTraces(t testing.TB, label string, goTrace *goCalloutTrace, cInterpRes, cOracleRes pcre2c.MatchResult, usedJIT bool) {
	t.Helper()
	if !usedJIT {
		compareCalloutTraces(t, label, goTrace, cOracleRes)
		return
	}
	if goTrace == nil {
		return
	}
	// Up to the C interpreter's premature partial return, full callout records
	// (including callout_flags) must match the C interpreter prefix; across the
	// entire trace, core callout records must match PCRE2 JIT (which leaves
	// callout_flags zeroed).
	for i := 0; i < len(cInterpRes.Callouts) && i < len(goTrace.records); i++ {
		if !calloutRecordEqual(goTrace.records[i], cInterpRes.Callouts[i]) {
			t.Errorf("%s: interp prefix callout[%d] Go=%+v vs C=%+v", label, i, goTrace.records[i], cInterpRes.Callouts[i])
			return
		}
	}
	compareJITCoreCalloutTraces(t, label, goTrace, cOracleRes, true)
}

func compareSingleMatchDetails(t testing.TB, label string, goMatch pcre.Match, cRes pcre2c.MatchResult) {
	t.Helper()
	if goMatch.StartChar() != cRes.StartChar {
		t.Errorf("%s: StartChar Go=%d vs C=%d", label, goMatch.StartChar(), cRes.StartChar)
	}
	if goMatch.GroupCount() != len(cRes.Ovector) {
		t.Errorf("%s: GroupCount Go=%d vs C=%d", label, goMatch.GroupCount(), len(cRes.Ovector))
	} else {
		for i, cSpan := range cRes.Ovector {
			gSpan, gSet := goMatch.Group(i)
			if gSet != cSpan.Set || gSpan.Start != cSpan.Start || gSpan.End != cSpan.End {
				t.Errorf("%s group %d: Go=%+v vs C=%+v", label, i, gSpan, cSpan)
			}
		}
	}
	gMark, gHasMark := goMatch.MarkBytes()
	if gHasMark != cRes.HasMark || !bytes.Equal(gMark, cRes.Mark) {
		t.Errorf("%s Mark: Go=(%q, %v) vs C=(%q, %v)", label, gMark, gHasMark, cRes.Mark, cRes.HasMark)
	}
	gCopied, gHasCopied := goMatch.CopiedSubject()
	if gHasCopied != cRes.HasCopiedSubj || !bytes.Equal(gCopied, cRes.CopiedSubject) {
		t.Errorf("%s CopiedSubject: Go=(%q, %v) vs C=(%q, %v)", label, gCopied, gHasCopied, cRes.CopiedSubject, cRes.HasCopiedSubj)
	}
}

func checkMatchErrorCodeParity(t testing.TB, label string, goErr error, cErrorCode, cErrorOffset int) bool {
	t.Helper()
	if errors.Is(goErr, pcre.ErrCalloutAbort) {
		var ce *pcre.CalloutError
		wantCode := pcre2c.ErrorCallout
		if errors.As(goErr, &ce) && ce != nil && ce.AbortCode < 0 {
			wantCode = ce.AbortCode
		}
		if cErrorCode != wantCode {
			t.Errorf("%s: Go ErrCalloutAbort=%v (wantCode=%d) vs C ErrorCode=%d", label, goErr, wantCode, cErrorCode)
			return false
		}
		return true
	}
	if errors.Is(goErr, pcre.ErrInvalidConfig) {
		var cfgErr *pcre.ConfigError
		if !errors.As(goErr, &cfgErr) {
			t.Errorf("%s: Go ErrInvalidConfig=%v missing *ConfigError", label, goErr)
			return false
		}
		wantKind, ok := expectedConfigErrorKind(cErrorCode)
		if !ok || cfgErr.Kind != wantKind {
			t.Errorf("%s: Go ConfigError=%+v (Kind=%d) vs C ErrorCode=%d (wantKind=%d, ok=%v)",
				label, cfgErr, cfgErr.Kind, cErrorCode, wantKind, ok)
			return false
		}
		if isCUTF8ErrorCode(cErrorCode) && cErrorOffset >= 0 && cfgErr.Offset != cErrorOffset {
			t.Errorf("%s: Go UTF-8 ConfigError.Offset=%d vs C offset=%d (C ErrorCode=%d)",
				label, cfgErr.Offset, cErrorOffset, cErrorCode)
			return false
		}
		return true
	}
	if errors.Is(goErr, pcre.ErrPatternRuntime) {
		var pre *pcre.PatternRuntimeError
		if !errors.As(goErr, &pre) {
			t.Errorf("%s: Go ErrPatternRuntime=%v missing *PatternRuntimeError", label, goErr)
			return false
		}
		wantCode := expectedCRuntimeErrorCode(pre.Kind)
		if cErrorCode != wantCode {
			t.Errorf("%s: Go runtime err=%v (want=%d) vs C ErrorCode=%d", label, goErr, wantCode, cErrorCode)
			return false
		}
		return true
	}
	t.Errorf("%s: unexpected Go error %T (%v) vs C ErrorCode=%d", label, goErr, goErr, cErrorCode)
	return false
}

func checkMatchAllParity(t testing.TB, label string, goAll []pcre.Match, goAllErr error, cAll []pcre2c.MatchResult, cAllErr error) {
	t.Helper()
	var cme *pcre2c.MatchError
	hasCME := errors.As(cAllErr, &cme)
	cHitLimit := hasCME && isCLimitErrorCode(cme.Code)
	goHitLimit := errors.Is(goAllErr, pcre.ErrLimitExceeded)
	if cHitLimit || goHitLimit {
		return
	}
	if (cAllErr != nil) != (goAllErr != nil) {
		t.Errorf("%s: MatchAll error mismatch: Go err=%v (len=%d) vs C err=%v (len=%d)",
			label, goAllErr, len(goAll), cAllErr, len(cAll))
		return
	}
	if cAllErr != nil {
		if !hasCME {
			t.Errorf("%s: C MatchAll err %v (%T) is not *pcre2c.MatchError", label, cAllErr, cAllErr)
			return
		}
		checkMatchErrorCodeParity(t, label, goAllErr, cme.Code, -1)
		return
	}
	if len(goAll) != len(cAll) {
		t.Errorf("%s: len(FindAll)=%d vs len(C MatchAll)=%d", label, len(goAll), len(cAll))
		return
	}
	for idx := range cAll {
		compareSingleMatchDetails(t, fmt.Sprintf("%s match[%d]", label, idx), goAll[idx], cAll[idx])
	}
}

type diffSubjectOutcome uint8

const (
	subOutcomeContinue diffSubjectOutcome = iota
	subOutcomeExecuted
	subOutcomeInconclusive
	subOutcomeFailed
)

type tbErrorTracker struct {
	testing.TB
	failed bool
}

func (tr *tbErrorTracker) Errorf(format string, args ...any) {
	tr.failed = true
	tr.TB.Errorf(format, args...)
}

type tbProbeRecorder struct {
	testing.TB
	msgs []string
}

func (r *tbProbeRecorder) Helper() {}

func (r *tbProbeRecorder) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

func (r *tbProbeRecorder) Fatalf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

func (r *tbProbeRecorder) Failed() bool {
	return len(r.msgs) > 0
}

func checkSubstituteErrorParity(t testing.TB, label string, subErr error, cSubRes pcre2c.SubstituteResult) (bool, diffSubjectOutcome) {
	t.Helper()
	if errors.Is(subErr, pcre.ErrLimitExceeded) || isCLimitErrorCode(cSubRes.ErrorCode) {
		return true, subOutcomeInconclusive
	}
	if cSubRes.ErrorCode >= 0 {
		return false, subOutcomeContinue
	}
	if subErr == nil {
		t.Errorf("%s: C substitute err=%d (offset=%d), Go succeeded", label, cSubRes.ErrorCode, cSubRes.ErrorOffset)
		return true, subOutcomeFailed
	}
	tr := &tbErrorTracker{TB: t}
	if errors.Is(subErr, pcre.ErrCalloutAbort) {
		if !checkMatchErrorCodeParity(tr, label, subErr, cSubRes.ErrorCode, cSubRes.ErrorOffset) || tr.failed {
			return true, subOutcomeFailed
		}
		return true, subOutcomeExecuted
	}
	switch cSubRes.ErrorCode {
	case -35, -59: // BADREPLACEMENT, BADSUBSTITUTION
		var re *pcre.ReplacementError
		if !errors.As(subErr, &re) || re.Kind != pcre.ReplacementErrorSyntax || (cSubRes.ErrorOffset >= 0 && re.Offset != cSubRes.ErrorOffset) {
			tr.Errorf("%s: C substitute syntax err=%d at %d, Go err=%T (%v)", label, cSubRes.ErrorCode, cSubRes.ErrorOffset, subErr, subErr)
		}
	case -57: // BADREPESCAPE
		var re *pcre.ReplacementError
		if !errors.As(subErr, &re) || re.Kind != pcre.ReplacementErrorBadEscape || (cSubRes.ErrorOffset >= 0 && re.Offset != cSubRes.ErrorOffset) {
			tr.Errorf("%s: C substitute bad-escape err=%d at %d, Go err=%T (%v)", label, cSubRes.ErrorCode, cSubRes.ErrorOffset, subErr, subErr)
		}
	case -58: // REPMISSINGBRACE
		var re *pcre.ReplacementError
		if !errors.As(subErr, &re) || re.Kind != pcre.ReplacementErrorMissingBrace || (cSubRes.ErrorOffset >= 0 && re.Offset != cSubRes.ErrorOffset) {
			tr.Errorf("%s: C substitute missing-brace err=%d at %d, Go err=%T (%v)", label, cSubRes.ErrorCode, cSubRes.ErrorOffset, subErr, subErr)
		}
	case -49: // NOSUBSTRING
		var re *pcre.ReplacementError
		if !errors.As(subErr, &re) || re.Kind != pcre.ReplacementErrorUnknownGroup || (cSubRes.ErrorOffset >= 0 && re.Offset != cSubRes.ErrorOffset) {
			tr.Errorf("%s: C substitute unknown-group err=%d at %d, Go err=%T (%v)", label, cSubRes.ErrorCode, cSubRes.ErrorOffset, subErr, subErr)
		}
	case -55: // UNSET
		var re *pcre.ReplacementError
		if !errors.As(subErr, &re) || re.Kind != pcre.ReplacementErrorUnsetGroup || (cSubRes.ErrorOffset >= 0 && re.Offset != cSubRes.ErrorOffset) {
			tr.Errorf("%s: C substitute unset-group err=%d at %d, Go err=%T (%v)", label, cSubRes.ErrorCode, cSubRes.ErrorOffset, subErr, subErr)
		}
	case -60: // BADSUBSPATTERN
		if !errors.Is(subErr, pcre.ErrMatchSpan) {
			tr.Errorf("%s: C BADSUBSPATTERN (-60), Go err=%T (%v) want ErrMatchSpan", label, subErr, subErr)
		}
	default:
		if !checkMatchErrorCodeParity(tr, label, subErr, cSubRes.ErrorCode, cSubRes.ErrorOffset) {
			return true, subOutcomeFailed
		}
	}
	if tr.failed {
		return true, subOutcomeFailed
	}
	return true, subOutcomeExecuted
}

func compareDFAMatchDetails(t testing.TB, label string, goMatch pcre.DFAMatchResult, cRes pcre2c.MatchResult, subj []byte, utfMode, hasZeroLenLB bool) {
	t.Helper()
	wantOverflow := cRes.Count == 0
	if goMatch.Overflow() != wantOverflow {
		t.Errorf("%s: Overflow Go=%v vs C=%v (C Count=%d)", label, goMatch.Overflow(), wantOverflow, cRes.Count)
	}
	if goMatch.StartCharOffset() != cRes.StartChar ||
		!dfaLeftCharMatches(goMatch.LeftCharOffset(), cRes.LeftChar, goMatch.StartCharOffset(), subj, utfMode, hasZeroLenLB) ||
		goMatch.RightCharOffset() != cRes.RightChar {
		t.Errorf("%s: Offsets Go=(start=%d, left=%d, right=%d) vs C=(start=%d, left=%d, right=%d)",
			label,
			goMatch.StartCharOffset(), goMatch.LeftCharOffset(), goMatch.RightCharOffset(),
			cRes.StartChar, cRes.LeftChar, cRes.RightChar)
	}
	if goMatch.Count() != len(cRes.Ovector) {
		t.Errorf("%s: Count Go=%d vs C=%d", label, goMatch.Count(), len(cRes.Ovector))
	} else {
		for i, cSpan := range cRes.Ovector {
			gSpan, _ := goMatch.At(i)
			if gSpan.Start != cSpan.Start || gSpan.End != cSpan.End {
				t.Errorf("%s span %d: Go=%+v vs C=%+v", label, i, gSpan, cSpan)
			}
		}
	}
	gCopied, gHasCopied := goMatch.CopiedSubject()
	if gHasCopied != cRes.HasCopiedSubj || !bytes.Equal(gCopied, cRes.CopiedSubject) {
		t.Errorf("%s CopiedSubject: Go=(%q, %v) vs C=(%q, %v)",
			label, gCopied, gHasCopied, cRes.CopiedSubject, cRes.HasCopiedSubj)
	}
}

func checkDFAPartialOutcome(
	t testing.TB,
	label string,
	cPat *pcre2c.Pattern,
	sc testinput.SubjectConfig,
	pmode pcre.PartialMode,
	dfaOpts uint32,
	goRes pcre.DFAPartialMatchResult,
	pErr error,
	goTrace *goCalloutTrace,
	cRes pcre2c.MatchResult,
	subj []byte,
	utfMode, hasZeroLenLB bool,
) diffSubjectOutcome {
	t.Helper()
	if errors.Is(pErr, pcre.ErrLimitExceeded) || isCLimitErrorCode(cRes.ErrorCode) {
		return subOutcomeInconclusive
	}
	tr := &tbErrorTracker{TB: t}
	if cRes.ErrorCode < -2 {
		if pErr == nil {
			tr.Errorf("%s: C err=%d, Go outcome=%v", label, cRes.ErrorCode, goRes.Outcome())
			return subOutcomeFailed
		}
		if checkMatchErrorCodeParity(tr, label, pErr, cRes.ErrorCode, cRes.StartChar) {
			compareDFACalloutTraces(tr, label, goTrace, cRes, hasZeroLenLB)
			if tr.failed {
				return subOutcomeFailed
			}
			return subOutcomeExecuted
		}
		return subOutcomeFailed
	}
	if pErr != nil {
		var ce *pcre.CalloutError
		if errors.As(pErr, &ce) && ce != nil && ce.AbortCode == -1 &&
			!cRes.Matched && !cRes.Partial && cRes.ErrorCode == pcre2c.ErrorNoMatch {
			compareDFACalloutTraces(tr, label, goTrace, cRes, hasZeroLenLB)
			if tr.failed {
				return subOutcomeFailed
			}
			return subOutcomeExecuted
		}
		tr.Errorf("%s: Go err=%v, C=(matched=%v, partial=%v, err=%d)",
			label, pErr, cRes.Matched, cRes.Partial, cRes.ErrorCode)
		return subOutcomeFailed
	}
	compareDFACalloutTraces(tr, label, goTrace, cRes, hasZeroLenLB)
	switch {
	case cRes.Matched:
		goMatch, hasGoMatch := goRes.Match()
		if goRes.Outcome() != pcre.PartialOutcomeComplete || !hasGoMatch {
			tr.Errorf("%s: Go=%+v vs C=Complete count=%d %+v",
				label, goRes, cRes.Count, cRes.Ovector)
		} else {
			compareDFAMatchDetails(tr, label, goMatch, cRes, subj, utfMode, hasZeroLenLB)
		}
	case cRes.Partial:
		// Native pcre2_dfa_match steps current_subject backward on zero-length
		// lookbehind branches without OP_REVERSE, setting start_used_ptr < end_subject
		// and falsely enabling ptr > start_used_ptr empty partial matches at end_subject.
		if hasZeroLenLB && goRes.Outcome() == pcre.PartialOutcomeNoMatch &&
			len(cRes.Ovector) > 0 &&
			cRes.Ovector[0].Start == len(subj) && cRes.Ovector[0].End == len(subj) &&
			cRes.LeftChar < len(subj) && cPat != nil {
			cOrdPRes := cPat.Match(subj, makeCMatchConfig(sc, dfaToOrdinaryMatchOptions(dfaOpts, true, pmode)))
			if isCLimitErrorCode(cOrdPRes.ErrorCode) {
				return subOutcomeInconclusive
			}
			if !cOrdPRes.Matched && !cOrdPRes.Partial && cOrdPRes.ErrorCode == pcre2c.ErrorNoMatch {
				break
			}
		}
		goPS, hasGoPS := goRes.PartialSpan()
		goLB, hasGoLB := goRes.LookbehindOffset()
		goRC, hasGoRC := goRes.RightCharOffset()
		if goRes.Outcome() != pcre.PartialOutcomePartial ||
			!hasGoPS || !hasGoLB || !hasGoRC ||
			goPS.Start != cRes.Ovector[0].Start ||
			goPS.End != cRes.Ovector[0].End ||
			!dfaLeftCharMatches(goLB, cRes.LeftChar, goPS.Start, subj, utfMode, hasZeroLenLB) ||
			goRC != cRes.RightChar {
			tr.Errorf("%s: Go=%+v vs C=Partial %+v LB=%d Right=%d",
				label, goRes, cRes.Ovector[0], cRes.LeftChar, cRes.RightChar)
		}
	default:
		if goRes.Outcome() != pcre.PartialOutcomeNoMatch {
			tr.Errorf("%s: Go=%+v vs C=NoMatch (err=%d)",
				label, goRes, cRes.ErrorCode)
		}
	}
	if tr.failed {
		return subOutcomeFailed
	}
	return subOutcomeExecuted
}

type dfaParityKind uint8

const (
	dfaParityExact dfaParityKind = iota
	dfaParityApprovedUnicodeNewlineException
	dfaParityInconclusive
	dfaParityFailed
)

var (
	utf8LineSeparator = []byte("\u2028")
	utf8ParaSeparator = []byte("\u2029")
)

func subjectHasUTF8LSOrPS(subj []byte) bool {
	return bytes.Contains(subj, utf8LineSeparator) || bytes.Contains(subj, utf8ParaSeparator)
}

func isEligibleForCDFAUnicodeNewlineException(cPat *pcre2c.Pattern, subj []byte) bool {
	return cPat != nil && cPat.HasQuantifiedAnyNewlineBug() && subjectHasUTF8LSOrPS(subj)
}

func dfaToOrdinaryMatchOptions(dfaOpts uint32, partial bool, pmode pcre.PartialMode) uint32 {
	ordOpts := dfaOpts & (pcre2c.OptAnchored | pcre2c.OptEndAnchored |
		pcre2c.OptNotBOL | pcre2c.OptNotEOL | pcre2c.OptNotEmpty | pcre2c.OptNotEmptyAtStart |
		pcre2c.OptNoUTFCheck)
	if partial {
		if pmode == pcre.PartialHard {
			ordOpts |= pcre2c.OptPartialHard
		} else {
			ordOpts |= pcre2c.OptPartialSoft
		}
	}
	return ordOpts
}

// canCrossCheckDFACallWithOrdinary reports whether the invocation options and
// callout configuration allow comparing Go DFA match existence and winning start
// offset against standard pcre2_match. EndAnchored (both compile-time and
// match-time), DFAMatchRestart, and callout fail/abort settings are excluded
// because upstream pcre2_dfa_match checks EndAnchored against final scan ptr
// (and skips it under DFAMatchShortest) rather than individual match ends.
func canCrossCheckDFACallWithOrdinary(
	cPat *pcre2c.Pattern,
	sc testinput.SubjectConfig,
	dfaOpts uint32,
) bool {
	if cPat == nil || !cPat.CanCrossCheckDFAExistenceWithOrdinary() {
		return false
	}
	if (cPat.EffectiveOptions()&pcre2c.OptEndAnchored) != 0 ||
		(dfaOpts&(pcre2c.OptEndAnchored|pcre2c.OptDFARestart)) != 0 {
		return false
	}
	if sc.HasCalloutFail || sc.HasCalloutError || (sc.HasCalloutData && sc.CalloutData != 0) {
		return false
	}
	return true
}

func checkDFAExceptionErrorPreamble(
	t testing.TB,
	label string,
	err error,
	cRes pcre2c.MatchResult,
) (bool, dfaParityKind) {
	t.Helper()
	_, cIsCfgErr := expectedConfigErrorKind(cRes.ErrorCode)
	if (cRes.ErrorCode < -2 && (cIsCfgErr || cRes.ErrorCode == -68)) || errors.Is(err, pcre.ErrInvalidConfig) {
		tr := &tbErrorTracker{TB: t}
		if !checkMatchErrorCodeParity(tr, label, err, cRes.ErrorCode, cRes.StartChar) || tr.failed {
			return true, dfaParityFailed
		}
		return true, dfaParityExact
	}
	if err != nil {
		var rte *pcre.PatternRuntimeError
		var ce *pcre.CalloutError
		if !errors.As(err, &rte) && !errors.As(err, &ce) {
			t.Errorf("%s: unexpected Go DFA error %v (raw C DFA err=%d)", label, err, cRes.ErrorCode)
			return true, dfaParityFailed
		}
		if cRes.ErrorCode < -2 {
			tr := &tbErrorTracker{TB: t}
			if !checkMatchErrorCodeParity(tr, label, err, cRes.ErrorCode, cRes.StartChar) || tr.failed {
				return true, dfaParityFailed
			}
			return true, dfaParityExact
		}
		return true, dfaParityApprovedUnicodeNewlineException
	}
	return false, dfaParityExact
}

func validateGoDFAPartialInvariants(
	t testing.TB,
	label string,
	goRes pcre.DFAPartialMatchResult,
	subj []byte,
	dfaOpts uint32,
	hasMaxResults bool,
	maxResults int,
) {
	t.Helper()
	switch goRes.Outcome() {
	case pcre.PartialOutcomeComplete:
		gm, ok := goRes.Match()
		if !ok {
			t.Errorf("%s: PartialOutcomeComplete without Match()", label)
			return
		}
		validateGoDFAMatchInvariants(t, label, gm, subj, dfaOpts, hasMaxResults, maxResults)
	case pcre.PartialOutcomePartial:
		ps, hasPS := goRes.PartialSpan()
		lb, hasLB := goRes.LookbehindOffset()
		rc, hasRC := goRes.RightCharOffset()
		if !hasPS || !hasLB || !hasRC ||
			lb < 0 || lb > ps.Start || ps.Start < 0 || ps.Start > ps.End || ps.End > len(subj) ||
			rc < ps.Start || rc > len(subj) {
			t.Errorf("%s: invalid Go DFA partial result %+v (len=%d)", label, goRes, len(subj))
		}
	case pcre.PartialOutcomeNoMatch:
	default:
		t.Errorf("%s: unknown Go DFA partial outcome %v", label, goRes.Outcome())
	}
}

func validateGoDFAMatchInvariants(
	t testing.TB,
	label string,
	goMatch pcre.DFAMatchResult,
	subj []byte,
	dfaOpts uint32,
	hasMaxResults bool,
	maxResults int,
) {
	t.Helper()
	startChar := goMatch.StartCharOffset()
	leftChar := goMatch.LeftCharOffset()
	rightChar := goMatch.RightCharOffset()
	if startChar < 0 || startChar > len(subj) || leftChar < 0 || leftChar > startChar || rightChar < startChar || rightChar > len(subj) {
		t.Errorf("%s: invalid Go DFA offsets start=%d left=%d right=%d (len=%d)",
			label, startChar, leftChar, rightChar, len(subj))
	}
	count := goMatch.Count()
	overflow := goMatch.Overflow()
	switch {
	case hasMaxResults && maxResults == 0:
		if count != 0 || !overflow {
			t.Errorf("%s: MaxResults=0 Go DFA count=%d overflow=%v, want (0, true)", label, count, overflow)
		}
	case hasMaxResults:
		if count < 1 || count > maxResults || (overflow && count != maxResults) {
			t.Errorf("%s: MaxResults=%d Go DFA count=%d overflow=%v invalid", label, maxResults, count, overflow)
		}
	default:
		if count < 1 || overflow {
			t.Errorf("%s: Go DFA count=%d overflow=%v invalid", label, count, overflow)
		}
	}
	if (dfaOpts&pcre2c.OptDFAShortest) != 0 && count > 1 {
		t.Errorf("%s: DFAMatchShortest returned %d spans, want <= 1", label, count)
	}
	prevEnd := len(subj) + 1
	for i := 0; i < count; i++ {
		sp, ok := goMatch.At(i)
		if !ok || sp.Start != startChar || sp.End < sp.Start || sp.End > len(subj) {
			t.Errorf("%s: invalid Go DFA span[%d]=%+v ok=%v (startChar=%d len=%d)",
				label, i, sp, ok, startChar, len(subj))
			break
		}
		if i > 0 && sp.End >= prevEnd {
			t.Errorf("%s: non-descending Go DFA spans[%d]=%+v after end=%d", label, i, sp, prevEnd)
			break
		}
		prevEnd = sp.End
	}
	wantCopied := (dfaOpts & pcre2c.OptCopyMatchedSubject) != 0
	gotCopied, hasCopied := goMatch.CopiedSubject()
	if hasCopied != wantCopied || (wantCopied && !bytes.Equal(gotCopied, subj)) {
		t.Errorf("%s: Go DFA CopiedSubject=(%q, %v), wantCopied=%v", label, gotCopied, hasCopied, wantCopied)
	}
}

func runStrictDFAMatchParity(
	t testing.TB,
	path string,
	line int,
	pat, subj []byte,
	label string,
	goMatch pcre.DFAMatchResult,
	goOK bool,
	mErr error,
	goTrace *goCalloutTrace,
	cRes pcre2c.MatchResult,
	utfMode, hasZeroLenLB bool,
) diffSubjectOutcome {
	t.Helper()
	tr := &tbErrorTracker{TB: t}
	switch checkCommonMatchError(tr, path, line, pat, subj, " (DFA)", mErr, goOK, cRes) {
	case subOutcomeInconclusive:
		return subOutcomeInconclusive
	case subOutcomeFailed:
		return subOutcomeFailed
	case subOutcomeExecuted:
		compareDFACalloutTraces(tr, label, goTrace, cRes, hasZeroLenLB)
		if tr.failed {
			return subOutcomeFailed
		}
		return subOutcomeExecuted
	}
	compareDFACalloutTraces(tr, label, goTrace, cRes, hasZeroLenLB)
	if goOK {
		compareDFAMatchDetails(tr, label, goMatch, cRes, subj, utfMode, hasZeroLenLB)
	}
	if tr.failed {
		return subOutcomeFailed
	}
	return subOutcomeExecuted
}

func compareDifferentialDFAMatch(
	t testing.TB,
	path string,
	line int,
	pat, subj []byte,
	label string,
	cPat *pcre2c.Pattern,
	sc testinput.SubjectConfig,
	dfaOpts uint32,
	hasMaxResults bool,
	maxResults int,
	goMatch pcre.DFAMatchResult,
	goOK bool,
	mErr error,
	goTrace *goCalloutTrace,
	cRes pcre2c.MatchResult,
	utfMode, hasZeroLenLB bool,
) dfaParityKind {
	t.Helper()
	if errors.Is(mErr, pcre.ErrLimitExceeded) || isCLimitErrorCode(cRes.ErrorCode) {
		return dfaParityInconclusive
	}
	if !isEligibleForCDFAUnicodeNewlineException(cPat, subj) {
		switch runStrictDFAMatchParity(t, path, line, pat, subj, label, goMatch, goOK, mErr, goTrace, cRes, utfMode, hasZeroLenLB) {
		case subOutcomeInconclusive:
			return dfaParityInconclusive
		case subOutcomeFailed:
			return dfaParityFailed
		default:
			return dfaParityExact
		}
	}

	if handled, kind := checkDFAExceptionErrorPreamble(t, label, mErr, cRes); handled {
		return kind
	}

	tr := &tbErrorTracker{TB: t}
	if goOK {
		validateGoDFAMatchInvariants(tr, label, goMatch, subj, dfaOpts, hasMaxResults, maxResults)
	}
	if canCrossCheckDFACallWithOrdinary(cPat, sc, dfaOpts) {
		cOrdRes := cPat.Match(subj, makeCMatchConfig(sc, dfaToOrdinaryMatchOptions(dfaOpts, false, 0)))
		if isCLimitErrorCode(cOrdRes.ErrorCode) {
			return dfaParityInconclusive
		}
		if cOrdRes.ErrorCode >= -1 {
			if goOK != cOrdRes.Matched {
				tr.Errorf("%s: Go DFA matched=%v disagrees with native ordinary matched=%v (raw C DFA matched=%v ovec=%+v)",
					label, goOK, cOrdRes.Matched, cRes.Matched, cRes.Ovector)
			} else if goOK {
				if goMatch.StartCharOffset() != cOrdRes.StartChar {
					tr.Errorf("%s: Go DFA startChar=%d disagrees with native ordinary startChar=%d (raw C DFA startChar=%d)",
						label, goMatch.StartCharOffset(), cOrdRes.StartChar, cRes.StartChar)
				} else if goMatch.Count() > 0 && (dfaOpts&pcre2c.OptDFAShortest) == 0 {
					if cOrdRes.Ovector[0].End > goMatch.Span().End {
						tr.Errorf("%s: Go DFA longest span %+v shorter than native ordinary span %+v",
							label, goMatch.Span(), cOrdRes.Ovector[0])
					} else if cPat.HasSingleGreedyQuantifierForDFA() &&
						goMatch.Span() != pcre.NewSpan(cOrdRes.Ovector[0].Start, cOrdRes.Ovector[0].End) {
						tr.Errorf("%s: Go DFA span %+v disagrees with native ordinary greedy span %+v (raw C DFA ovec=%+v)",
							label, goMatch.Span(), cOrdRes.Ovector[0], cRes.Ovector)
					}
				}
			}
		}
	}
	if tr.failed {
		return dfaParityFailed
	}

	probe := &tbProbeRecorder{TB: t}
	if runStrictDFAMatchParity(probe, path, line, pat, subj, label, goMatch, goOK, mErr, goTrace, cRes, utfMode, hasZeroLenLB) == subOutcomeExecuted && !probe.Failed() {
		return dfaParityExact
	}
	return dfaParityApprovedUnicodeNewlineException
}

func compareDifferentialDFAPartial(
	t testing.TB,
	label string,
	cPat *pcre2c.Pattern,
	sc testinput.SubjectConfig,
	pmode pcre.PartialMode,
	dfaOpts uint32,
	hasMaxResults bool,
	maxResults int,
	goRes pcre.DFAPartialMatchResult,
	pErr error,
	goTrace *goCalloutTrace,
	cRes pcre2c.MatchResult,
	subj []byte,
	utfMode, hasZeroLenLB bool,
) dfaParityKind {
	t.Helper()
	if errors.Is(pErr, pcre.ErrLimitExceeded) || isCLimitErrorCode(cRes.ErrorCode) {
		return dfaParityInconclusive
	}
	if !isEligibleForCDFAUnicodeNewlineException(cPat, subj) {
		switch checkDFAPartialOutcome(t, label, cPat, sc, pmode, dfaOpts, goRes, pErr, goTrace, cRes, subj, utfMode, hasZeroLenLB) {
		case subOutcomeInconclusive:
			return dfaParityInconclusive
		case subOutcomeFailed:
			return dfaParityFailed
		default:
			return dfaParityExact
		}
	}

	if handled, kind := checkDFAExceptionErrorPreamble(t, label, pErr, cRes); handled {
		return kind
	}

	tr := &tbErrorTracker{TB: t}
	validateGoDFAPartialInvariants(tr, label, goRes, subj, dfaOpts, hasMaxResults, maxResults)
	if pmode == pcre.PartialSoft && canCrossCheckDFACallWithOrdinary(cPat, sc, dfaOpts) {
		cOrdPRes := cPat.Match(subj, makeCMatchConfig(sc, dfaToOrdinaryMatchOptions(dfaOpts, true, pmode)))
		if isCLimitErrorCode(cOrdPRes.ErrorCode) {
			return dfaParityInconclusive
		}
		if cOrdPRes.ErrorCode >= -2 {
			switch goRes.Outcome() {
			case pcre.PartialOutcomeComplete:
				gm, _ := goRes.Match()
				if !cOrdPRes.Matched {
					tr.Errorf("%s: Go DFA partial complete=%+v disagrees with native ordinary matched=false (raw C DFA=%+v)",
						label, gm, cRes)
				} else if gm.StartCharOffset() != cOrdPRes.StartChar {
					tr.Errorf("%s: Go DFA partial startChar=%d disagrees with native ordinary startChar=%d",
						label, gm.StartCharOffset(), cOrdPRes.StartChar)
				} else if gm.Count() > 0 && (dfaOpts&pcre2c.OptDFAShortest) == 0 {
					if cOrdPRes.Ovector[0].End > gm.Span().End {
						tr.Errorf("%s: Go DFA partial longest span %+v shorter than native ordinary span %+v",
							label, gm.Span(), cOrdPRes.Ovector[0])
					} else if cPat.HasSingleGreedyQuantifierForDFA() &&
						gm.Span() != pcre.NewSpan(cOrdPRes.Ovector[0].Start, cOrdPRes.Ovector[0].End) {
						tr.Errorf("%s: Go DFA partial span %+v disagrees with native ordinary greedy span %+v",
							label, gm.Span(), cOrdPRes.Ovector[0])
					}
				}
			case pcre.PartialOutcomeNoMatch:
				if cOrdPRes.Matched || (cPat.CanCrossCheckDFAPartialSoftWithOrdinary() && cOrdPRes.Partial) {
					tr.Errorf("%s: Go DFA partial NoMatch disagrees with native ordinary (matched=%v partial=%v raw C DFA=%+v)",
						label, cOrdPRes.Matched, cOrdPRes.Partial, cRes)
				}
			case pcre.PartialOutcomePartial:
				ps, _ := goRes.PartialSpan()
				if cOrdPRes.Matched {
					if ps.Start >= cOrdPRes.StartChar {
						tr.Errorf("%s: Go DFA partial span %+v did not precede native ordinary complete match at startChar=%d (ovec=%+v)",
							label, ps, cOrdPRes.StartChar, cOrdPRes.Ovector)
					} else if cPat.CanCrossCheckDFAPartialSoftWithOrdinary() {
						ancSC := sc
						ancSC.StartOffset = ps.Start
						ancOpts := dfaOpts | pcre2c.OptAnchored
						if ps.Start > sc.StartOffset {
							ancOpts &^= pcre2c.OptNotEmptyAtStart
						}
						cAnc := cPat.Match(subj, makeCMatchConfig(ancSC, dfaToOrdinaryMatchOptions(ancOpts, true, pmode)))
						if isCLimitErrorCode(cAnc.ErrorCode) {
							return dfaParityInconclusive
						}
						if !cAnc.Partial || cAnc.Matched {
							tr.Errorf("%s: Go DFA partial span %+v disagrees with anchored native ordinary at %d (matched=%v partial=%v err=%d)",
								label, ps, ps.Start, cAnc.Matched, cAnc.Partial, cAnc.ErrorCode)
						}
					}
				} else if cPat.CanCrossCheckDFAPartialSoftWithOrdinary() {
					if !cOrdPRes.Partial || len(cOrdPRes.Ovector) == 0 ||
						ps != pcre.NewSpan(cOrdPRes.Ovector[0].Start, cOrdPRes.Ovector[0].End) {
						tr.Errorf("%s: Go DFA partial span %+v disagrees with native ordinary partial=%v ovec=%+v (raw C DFA=%+v)",
							label, ps, cOrdPRes.Partial, cOrdPRes.Ovector, cRes)
					}
				}
			}
		}
	}
	if tr.failed {
		return dfaParityFailed
	}

	probe := &tbProbeRecorder{TB: t}
	if checkDFAPartialOutcome(probe, label, cPat, sc, pmode, dfaOpts, goRes, pErr, goTrace, cRes, subj, utfMode, hasZeroLenLB) == subOutcomeExecuted && !probe.Failed() {
		return dfaParityExact
	}
	return dfaParityApprovedUnicodeNewlineException
}

type convertParityKind uint8

const (
	convertParityExact convertParityKind = iota
	convertParityApprovedNegClassException
	convertParityRejectedExact
	convertParityInconclusive
	convertParityFailed
)

type globNegatedClassSite struct {
	goAfterCaretOffset int
	wantCScratchByte   byte
}

func isValidPOSIXClassName(name string) bool {
	switch name {
	case "alpha", "alnum", "ascii", "blank", "cntrl", "digit", "graph",
		"lower", "print", "punct", "space", "upper", "word", "xdigit":
		return true
	default:
		return false
	}
}

func testScanConvertUTF8Char(data []byte, utf bool) (uint32, int) {
	b0 := data[0]
	if !utf || b0 < 0xc0 {
		return uint32(b0), 1
	}
	var extra int
	var mask byte
	switch {
	case (b0 & 0x20) == 0:
		extra, mask = 1, 0x1f
	case (b0 & 0x10) == 0:
		extra, mask = 2, 0x0f
	case (b0 & 0x08) == 0:
		extra, mask = 3, 0x07
	case (b0 & 0x04) == 0:
		extra, mask = 4, 0x03
	default:
		extra, mask = 5, 0x01
	}
	if 1+extra > len(data) {
		extra = len(data) - 1
	}
	c := uint32(b0 & mask)
	for i := 1; i <= extra; i++ {
		c = (c << 6) | uint32(data[i]&0x3f)
	}
	return c, 1 + extra
}

// scanGlobNoWildSepNegatedClasses syntax-parses a source glob pattern under
// ConvertModeGlob + ConvertGlobNoWildSeparator to locate the exact byte offsets
// in Go's converted regex immediately after each unescaped negated bracket
// class prefix ("[^") and the deterministic byte left in native pcre2_convert's
// out.out_str[2] scratch slot at each site.
func scanGlobNoWildSepNegatedClasses(pattern []byte, cfg pcre.ConvertConfig) ([]globNegatedClassSite, bool) {
	if cfg.Mode != pcre.ConvertModeGlob || !cfg.GlobNoWildSeparator {
		return nil, false
	}
	sep := cfg.GlobSeparator
	if sep == 0 {
		sep = '/'
	} else if sep != '/' && sep != '\\' && sep != '.' {
		return nil, false
	}
	esc, _ := cfg.GlobEscape.Byte()
	if cfg.GlobEscape.IsCustom() && esc != 0 {
		isPunct := (esc >= '!' && esc <= '/') || (esc >= ':' && esc <= '@') ||
			(esc >= '[' && esc <= '`') || (esc >= '{' && esc <= '~')
		if !isPunct {
			return nil, false
		}
	}
	if maxLen, hasMax := cfg.MaxOutputLength.Get(); hasMax && maxLen < 0 {
		return nil, false
	}
	utf := cfg.UTF
	if utf && !cfg.NoUTFCheck && !utf8.Valid(pattern) {
		return nil, false
	}

	const escapedLits = `\?*+|.^${}[]()`
	noStarStar := cfg.GlobNoStarStar
	sepOutLen := 1
	if strings.IndexByte(escapedLits, sep) >= 0 {
		sepOutLen = 2
	}

	outLen := 4 // "(?s)"
	cScratch2 := byte('s')
	if !(len(pattern) > 0 && pattern[0] == '*') {
		outLen += 2 // `\A`
	}

	var (
		sites         []globNegatedClassSite
		inAtomic      bool
		afterStarStar bool
	)
	pos := 0
	for pos < len(pattern) {
		c := pattern[pos]
		pos++
		if c == '*' {
			isStart := pos == 1
			if inAtomic {
				outLen++
				inAtomic = false
			}
			if !noStarStar && pos < len(pattern) && pattern[pos] == '*' {
				afterSep := isStart || pattern[pos-2] == sep
				for pos < len(pattern) && pattern[pos] == '*' {
					pos++
				}
				if pos >= len(pattern) {
					break
				}
				afterStarStar = true
				if afterSep && esc != 0 && pattern[pos] == esc && pos+1 < len(pattern) && pattern[pos+1] == sep {
					pos++
				}
				if isStart {
					if pattern[pos] != sep {
						continue
					}
					outLen += 6 + sepOutLen + 1 // "(?:\A|" + sep + ")"
					cScratch2 = ':'
					pos++
					continue
				}
				outLen += 9 // "(*COMMIT)"
				cScratch2 = 'C'
				if !afterSep || pattern[pos] != sep {
					outLen += 3 // ".*?"
					cScratch2 = '?'
					continue
				}
				outLen += 6 + sepOutLen + 3 // "(?:.*?" + sep + ")??"
				cScratch2 = '?'
				pos++
				continue
			}
			for pos < len(pattern) && pattern[pos] == '*' {
				pos++
			}
			if pos >= len(pattern) {
				break
			}
			if isStart {
				continue
			}
			if afterStarStar {
				outLen += 3 // "(?>"
				cScratch2 = '>'
				inAtomic = true
			} else {
				outLen += 9 // "(*COMMIT)"
				cScratch2 = 'C'
			}
			outLen += 3 // ".*+" or ".*?"
			continue
		}
		if c == '?' {
			outLen++
			continue
		}
		if c == '[' {
			if pos >= len(pattern) {
				return nil, false
			}
			if pattern[pos] == '!' || pattern[pos] == '^' {
				pos++
				if pos >= len(pattern) {
					return nil, false
				}
				sites = append(sites, globNegatedClassSite{
					goAfterCaretOffset: outLen + 2,
					wantCScratchByte:   cScratch2,
				})
				outLen += 2
			} else {
				outLen++
			}
			hasPrevC := false
			var prevC uint32
			if pattern[pos] == ']' {
				outLen += 2
				hasPrevC = true
				prevC = ']'
				pos++
			}
			closed := false
			for pos < len(pattern) {
				charStart := pos
				ch, clen := testScanConvertUTF8Char(pattern[pos:], utf)
				pos += clen
				if ch == ']' {
					outLen++
					closed = true
					break
				}
				if pos >= len(pattern) {
					return nil, false
				}
				if ch == '[' && pattern[pos] == ':' {
					p := pos + 1
					var cb byte
					okScan := true
					for {
						if p >= len(pattern) {
							okScan = false
							break
						}
						cb = pattern[p]
						p++
						if cb < 'a' || cb > 'z' {
							break
						}
					}
					if okScan && cb == ':' && p < len(pattern) && pattern[p] == ']' && isValidPOSIXClassName(string(pattern[pos+1:p-1])) {
						outLen += (p + 1) - charStart
						pos = p + 1
						hasPrevC = false
						prevC = 0
						continue
					}
				} else if ch == '-' && hasPrevC && pattern[pos] != ']' {
					outLen++
					charStart = pos
					ch, clen = testScanConvertUTF8Char(pattern[pos:], utf)
					pos += clen
					if pos >= len(pattern) {
						return nil, false
					}
					if esc != 0 && ch == uint32(esc) {
						charStart = pos
						ch, clen = testScanConvertUTF8Char(pattern[pos:], utf)
						pos += clen
					} else if ch == '[' && pattern[pos] == ':' {
						return nil, false
					}
					if prevC > ch {
						return nil, false
					}
					hasPrevC = false
					prevC = 0
				} else {
					if esc != 0 && ch == uint32(esc) {
						charStart = pos
						ch, clen = testScanConvertUTF8Char(pattern[pos:], utf)
						pos += clen
						if pos >= len(pattern) {
							return nil, false
						}
					}
					hasPrevC = true
					prevC = ch
				}
				if ch == '[' || ch == ']' || ch == '\\' || ch == '-' {
					outLen++
				}
				outLen += pos - charStart
			}
			if !closed {
				return nil, false
			}
			continue
		}
		if esc != 0 && c == esc {
			if pos >= len(pattern) {
				return nil, false
			}
			c = pattern[pos]
			pos++
		}
		if c == 0 || strings.IndexByte(escapedLits, c) >= 0 {
			outLen++
		}
		outLen++
	}
	return sites, len(sites) > 0
}

func matchApprovedGlobNegatedClassDiff(goConv, cConv []byte, sites []globNegatedClassSite) bool {
	if len(sites) == 0 || len(cConv) != len(goConv)+len(sites) {
		return false
	}
	prevGo := 0
	prevC := 0
	for k, site := range sites {
		goOff := site.goAfterCaretOffset
		cOff := goOff + k
		if goOff < 2 || goOff > len(goConv) || cOff >= len(cConv) {
			return false
		}
		if goConv[goOff-2] != '[' || goConv[goOff-1] != '^' {
			return false
		}
		if !bytes.Equal(goConv[prevGo:goOff], cConv[prevC:cOff]) {
			return false
		}
		if cConv[cOff] != site.wantCScratchByte {
			return false
		}
		prevGo = goOff
		prevC = cOff + 1
	}
	return bytes.Equal(goConv[prevGo:], cConv[prevC:])
}

func compareDifferentialConvert(
	t testing.TB,
	label string,
	patBytes []byte,
	goCfg pcre.ConvertConfig,
	cCfg pcre2c.ConvertConfig,
	goConv []byte,
	goConvErr error,
	cConv []byte,
	cConvErr error,
) convertParityKind {
	t.Helper()
	sites, hasNegSites := scanGlobNoWildSepNegatedClasses(patBytes, goCfg)
	if maxLen, hasMax := goCfg.MaxOutputLength.Get(); hasMax && maxLen >= 0 && goConvErr == nil && len(goConv) > maxLen {
		t.Errorf("%s: Go convert succeeded with len=%d exceeding MaxOutputLength=%d",
			label, len(goConv), maxLen)
		return convertParityFailed
	}

	if cConvErr != nil {
		var cce *pcre2c.CompileError
		if errors.As(cConvErr, &cce) && cce.Code == -48 && goConvErr == nil && hasNegSites {
			if maxLen, hasMax := goCfg.MaxOutputLength.Get(); hasMax &&
				len(goConv) <= maxLen && len(goConv)+len(sites) > maxLen {
				unboundedCCfg := cCfg
				unboundedCCfg.HasMaxOutputLength = false
				unboundedCCfg.MaxOutputLength = 0
				cUnbounded, cUnboundedErr := pcre2c.ConvertPattern(patBytes, unboundedCCfg)
				if cUnboundedErr == nil && matchApprovedGlobNegatedClassDiff(goConv, cUnbounded, sites) {
					return convertParityApprovedNegClassException
				}
			}
		}
		if goConvErr == nil {
			t.Errorf("%s: C convert failed with %v, Go succeeded with %q", label, cConvErr, goConv)
			return convertParityFailed
		}
		tr := &tbErrorTracker{TB: t}
		if errors.As(cConvErr, &cce) {
			switch cce.Code {
			case -29, -34: // PCRE2_ERROR_BADDATA, PCRE2_ERROR_BADOPTION
				var gcfg *pcre.ConfigError
				if !errors.As(goConvErr, &gcfg) || gcfg.Kind != pcre.ConfigErrorInvalidOption {
					tr.Errorf("%s: C convert err=%d, Go err=%v (want ConfigErrorInvalidOption)", label, cce.Code, goConvErr)
				}
			case -48: // PCRE2_ERROR_NOMEMORY
				if !errors.Is(goConvErr, pcre.ErrLimitExceeded) {
					tr.Errorf("%s: C convert err=%d, Go err=%v (want ErrLimitExceeded)", label, cce.Code, goConvErr)
				}
			default:
				var gce *pcre.CompileError
				if !errors.As(goConvErr, &gce) {
					tr.Errorf("%s: C convert err=%d at %d, Go err=%v (want *CompileError)", label, cce.Code, cce.Offset, goConvErr)
				} else {
					wantCode, ok := expectedGoCompileErrorCode(cce.Code)
					codeMatch := (ok && gce.Code == wantCode) || (isCUTF8ErrorCode(cce.Code) && gce.Code == pcre.CompileErrBadUTF8Pattern)
					if !codeMatch || gce.Offset != cce.Offset {
						tr.Errorf("%s: convert error Go=(code=%s, offset=%d) vs C=(code=%d, offset=%d)",
							label, gce.Code, gce.Offset, cce.Code, cce.Offset)
					}
				}
			}
		} else {
			tr.Errorf("%s: unexpected C convert error %v (Go=%v)", label, cConvErr, goConvErr)
		}
		if tr.failed {
			return convertParityFailed
		}
		if errors.Is(goConvErr, pcre.ErrLimitExceeded) {
			return convertParityInconclusive
		}
		return convertParityRejectedExact
	}

	if goConvErr != nil {
		if errors.Is(goConvErr, pcre.ErrLimitExceeded) {
			return convertParityInconclusive
		}
		t.Errorf("%s: C convert succeeded (%q), Go failed with %v", label, cConv, goConvErr)
		return convertParityFailed
	}

	if hasNegSites {
		if matchApprovedGlobNegatedClassDiff(goConv, cConv, sites) {
			compCfg := pcre.CompileConfig{
				UTF:        goCfg.UTF,
				NoUTFCheck: goCfg.UTF && goCfg.NoUTFCheck,
			}
			if _, err := pcre.CompileBytes(context.Background(), pcre.UnlimitedCompilePolicy(), goConv, compCfg); err != nil {
				t.Errorf("%s: Go converted glob %q failed to compile: %v (raw C=%q)", label, goConv, err, cConv)
				return convertParityFailed
			}
			return convertParityApprovedNegClassException
		}
		t.Errorf("%s: negated-class glob mismatch Go=%q vs raw C=%q (sites=%+v)", label, goConv, cConv, sites)
		return convertParityFailed
	}

	if !bytes.Equal(goConv, cConv) {
		t.Errorf("%s: converted pattern Go=%q vs C=%q", label, goConv, cConv)
		return convertParityFailed
	}
	return convertParityExact
}

func runAndCompareDifferentialSubstitute(
	t testing.TB,
	ctx context.Context,
	pol pcre.ExecPolicy,
	replLabel string,
	goPat *pcre.Pattern,
	cPat *pcre2c.Pattern,
	subj, repl []byte,
	sc testinput.SubjectConfig,
	startOff int,
	offLim pcre.OptInt,
	cOpts uint32,
	matchOpts uint32,
	subOpts uint32,
) diffSubjectOutcome {
	t.Helper()
	useSubCallout := sc.SubstituteCallout || sc.SubstituteSkip > 0 || sc.SubstituteStop > 0
	cSubCfg := pcre2c.SubstituteConfig{
		MatchConfig:       makeCMatchConfig(sc, cOpts),
		SubstituteCallout: useSubCallout,
		SubstituteSkip:    sc.SubstituteSkip,
		SubstituteStop:    sc.SubstituteStop,
	}
	var cSubRes pcre2c.SubstituteResult
	if (subOpts&(pcre2c.OptSubstituteGlobal|pcre2c.OptSubstituteExtended)) == (pcre2c.OptSubstituteGlobal|pcre2c.OptSubstituteExtended) &&
		(subOpts&pcre2c.OptSubstituteLiteral) == 0 &&
		bytes.Contains(repl, []byte(`\Q`)) {
		cSubRes = cPat.SubstitutePerMatch(subj, repl, cSubCfg)
	} else {
		cSubRes = cPat.Substitute(subj, repl, cSubCfg)
	}
	var goSubCallouts []pcre2c.SubstituteCalloutRecord
	var goSubHandler pcre.SubstituteCalloutHandler
	if useSubCallout {
		goSubHandler = func(scb pcre.SubstituteCalloutView) pcre.SubstituteCalloutAction {
			if len(goSubCallouts) < 64 {
				sp := scb.Match().Span()
				outSp := scb.OutputSpan()
				goSubCallouts = append(goSubCallouts, pcre2c.SubstituteCalloutRecord{
					SubsCount:   scb.SubsCount(),
					MatchStart:  sp.Start,
					MatchEnd:    sp.End,
					OutputStart: outSp.Start,
					OutputEnd:   outSp.End,
				})
			}
			if sc.SubstituteStop > 0 && scb.SubsCount() == sc.SubstituteStop {
				return pcre.SubstituteCalloutStop
			}
			if sc.SubstituteSkip > 0 && scb.SubsCount() == sc.SubstituteSkip {
				return pcre.SubstituteCalloutSkip
			}
			return pcre.SubstituteCalloutAccept
		}
	}
	goCallout, _ := makeGoCalloutWithTrace(sc, false)
	goOut, goCount, subErr := goPat.SubstituteBytes(
		ctx,
		pol,
		subj,
		repl,
		goSubstituteConfigFromC(subOpts, matchOpts, startOff, offLim, goCallout, goSubHandler),
	)
	if handled, outcome := checkSubstituteErrorParity(t, replLabel, subErr, cSubRes); handled {
		return outcome
	}
	if subErr != nil {
		t.Errorf("%s: Go substitute err=%v, C=(%d, %q)", replLabel, subErr, cSubRes.Count, cSubRes.Output)
		return subOutcomeFailed
	}
	if goCount != cSubRes.Count || !bytes.Equal(goOut, cSubRes.Output) {
		t.Errorf("%s: Go=(%d, %q) vs C=(%d, %q)", replLabel, goCount, goOut, cSubRes.Count, cSubRes.Output)
		return subOutcomeFailed
	}
	if len(goSubCallouts) != len(cSubRes.Callouts) {
		t.Errorf("%s: sub callout count Go=%d vs C=%d", replLabel, len(goSubCallouts), len(cSubRes.Callouts))
		return subOutcomeFailed
	}
	for ci := range goSubCallouts {
		if goSubCallouts[ci] != cSubRes.Callouts[ci] {
			t.Errorf("%s sub callout %d: Go=%+v vs C=%+v", replLabel, ci, goSubCallouts[ci], cSubRes.Callouts[ci])
			return subOutcomeFailed
		}
	}
	return subOutcomeExecuted
}

func checkRepairedVsNoStartOptParity(
	t testing.TB,
	label string,
	goMatch pcre.Match,
	goOK bool,
	goAll []pcre.Match,
	goAllErr error,
	cRepairedRes pcre2c.MatchResult,
	cNSRes pcre2c.MatchResult,
	cNSAll []pcre2c.MatchResult,
	cNSAllErr error,
) {
	t.Helper()
	if !isCLimitErrorCode(cNSRes.ErrorCode) && cNSRes.ErrorCode >= -1 {
		if goOK != cNSRes.Matched || cRepairedRes.Matched != cNSRes.Matched {
			t.Errorf("%s vs C(OptNoStartOptimize): Go=%v C(Repaired)=%v C(NoStartOpt)=%v",
				label, goOK, cRepairedRes.Matched, cNSRes.Matched)
			return
		}
		if goOK {
			compareSingleMatchDetails(t, label+" vs C(OptNoStartOptimize)", goMatch, cNSRes)
		}
	}
	if cNSAllErr == nil || goAllErr != nil {
		checkMatchAllParity(t, label+" MatchAll vs C(OptNoStartOptimize)", goAll, goAllErr, cNSAll, cNSAllErr)
	}
}

func compareMatchAndMatchAll(t *testing.T, pat []byte, opts uint32, tables *pcre.Tables, subjects [][]byte) {
	t.Helper()
	compareMatchAndMatchAllTB(t, pat, opts, tables, subjects)
}

func compareMatchAndMatchAllTB(t testing.TB, pat []byte, opts uint32, tables *pcre.Tables, subjects [][]byte) {
	t.Helper()
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	var cTables *[1088]byte
	if tables != nil {
		bin := tablebin.Encode(tables)
		cTables = &bin
	}

	cPat, cErr := pcre2c.Compile(pat, pcre2c.CompileConfig{
		Options: opts,
		Tables:  cTables,
	})
	goPat, goErr := pcre.CompileBytes(ctx, cpol, pat, goCompileConfigFromC(opts, 0, 0, 0, pcre.NoInt(), pcre.NoUint32(), tables))

	if errors.Is(goErr, pcre.ErrLimitExceeded) {
		if cPat != nil {
			cPat.Close()
		}
		return
	}

	if (cErr != nil) != (goErr != nil) {
		if cPat != nil {
			cPat.Close()
		}
		t.Fatalf("pattern %q (opts=0x%x): C err=%v vs Go err=%v", pat, opts, cErr, goErr)
	}
	if cErr != nil {
		checkCompileErrorParity(t, fmt.Sprintf("pattern %q (opts=0x%x)", pat, opts), cErr, goErr)
		return
	}
	defer cPat.Close()

	if goPat.CaptureCount() != int(cPat.CaptureCount()) {
		t.Fatalf("pattern %q CaptureCount: Go=%d vs C=%d", pat, goPat.CaptureCount(), cPat.CaptureCount())
	}
	compareNamedGroups(t, fmt.Sprintf("pattern %q", pat), goPat, cPat)

	cOraclePat := cPat
	hasBumpalongVerb := cPat.HasBumpalongVerb()
	if cOraclePat.HasAutoPossessBugCandidate() {
		cNoPoss, npErr := pcre2c.Compile(pat, pcre2c.CompileConfig{
			Options: opts | pcre2c.OptNoAutoPossess,
			Tables:  cTables,
		})
		if npErr != nil {
			t.Fatalf("pattern %q (opts=0x%x): C OptNoAutoPossess compile failed: %v", pat, opts, npErr)
		}
		apRepaired, apOK := cOraclePat.CloneWithSoundAutoPossess(cNoPoss)
		cNoPoss.Close()
		if apOK {
			defer apRepaired.Close()
			cOraclePat = apRepaired
			compareMatchAndMatchAllTB(t, pat, opts|pcre2c.OptNoAutoPossess, tables, subjects)
		}
	}
	var cNoStartPat *pcre2c.Pattern
	var goNoStartPat *pcre.Pattern
	if repaired, ok := cOraclePat.CloneWithSoundStartOpt(); ok {
		defer repaired.Close()
		cOraclePat = repaired
		var nsErr error
		cNoStartPat, nsErr = pcre2c.Compile(pat, pcre2c.CompileConfig{
			Options: opts | pcre2c.OptNoStartOptimize,
			Tables:  cTables,
		})
		if nsErr != nil {
			t.Fatalf("pattern %q (opts=0x%x): C OptNoStartOptimize compile failed: %v", pat, opts, nsErr)
		}
		defer cNoStartPat.Close()
		if cNoStartPat.HasAutoPossessBugCandidate() {
			cNSNoPoss, npErr := pcre2c.Compile(pat, pcre2c.CompileConfig{
				Options: opts | pcre2c.OptNoStartOptimize | pcre2c.OptNoAutoPossess,
				Tables:  cTables,
			})
			if npErr != nil {
				t.Fatalf("pattern %q (opts=0x%x): C OptNoStartOptimize|OptNoAutoPossess compile failed: %v", pat, opts, npErr)
			}
			apNS, apNSOK := cNoStartPat.CloneWithSoundAutoPossess(cNSNoPoss)
			cNSNoPoss.Close()
			if apNSOK {
				defer apNS.Close()
				cNoStartPat = apNS
			}
		}
		goNoStartPat, nsErr = pcre.CompileBytes(ctx, cpol, pat, goCompileConfigFromC(opts|pcre2c.OptNoStartOptimize, 0, 0, 0, pcre.NoInt(), pcre.NoUint32(), tables))
		if nsErr != nil {
			t.Fatalf("pattern %q (opts=0x%x): Go OptNoStartOptimize compile failed: %v", pat, opts, nsErr)
		}
	}

	for _, subj := range subjects {
		cRawRes := cPat.Match(subj, pcre2c.MatchConfig{RecordCallouts: true})
		if isEligibleForCSCSNotEOLException(cOraclePat, subj, 0, 0) {
			strictJITCallouts := (cOraclePat.EffectiveOptions() & pcre2c.OptNoStartOptimize) != 0
			var jitRes pcre2c.MatchResult
			var hasJIT bool
			var jitAll []pcre2c.MatchResult
			var jitAllErr error
			var hasJITAll bool
			if cOraclePat.CanCrossCheckScanSubstringNotEOLWithJIT() {
				jitRes, hasJIT = cOraclePat.JITMatchPartial(subj, pcre2c.MatchConfig{RecordCallouts: true})
				jitAll, jitAllErr, hasJITAll = cOraclePat.JITMatchAll(subj, pcre2c.MatchConfig{})
			}
			for _, mode := range allForcedStrategies {
				modeCtx := strategy.WithForced(ctx, mode)
				goHandler, goTrace := makeGoCalloutWithTrace(testinput.SubjectConfig{}, true)
				goMatch, goOK, err := goPat.FindBytes(modeCtx, epol, subj, pcre.MatchConfig{Callout: goHandler})
				if errors.Is(err, strategy.ErrInapplicable) {
					if mode == strategy.Auto {
						t.Fatalf("pattern %q on %q: strategy.Auto returned ErrInapplicable", pat, subj)
					}
					continue
				}
				if errors.Is(err, pcre.ErrLimitExceeded) || (hasJIT && isCLimitErrorCode(jitRes.ErrorCode)) {
					continue
				}
				label := fmt.Sprintf("pattern %q on %q (mode=%v, scs-noteol)", pat, subj, mode)
				if hasJIT {
					if err != nil {
						checkMatchErrorCodeParity(t, label, err, jitRes.ErrorCode, jitRes.StartChar)
						compareJITCoreCalloutTraces(t, label, goTrace, jitRes, strictJITCallouts)
						continue
					}
					if jitRes.ErrorCode < -1 {
						t.Fatalf("%s: Go=(ok=%v, err=nil) vs C JIT ErrorCode=%d", label, goOK, jitRes.ErrorCode)
					}
					compareJITCoreCalloutTraces(t, label, goTrace, jitRes, strictJITCallouts)
					if goOK != jitRes.Matched {
						t.Fatalf("%s: Go matched=%v vs C JIT matched=%v (rawC matched=%v err=%d)",
							label, goOK, jitRes.Matched, cRawRes.Matched, cRawRes.ErrorCode)
					}
					if goOK {
						compareSingleMatchDetails(t, label, goMatch, jitRes)
					}
				}
				goAll, goAllErr := goPat.FindAllBytes(modeCtx, epol, subj, -1, pcre.MatchConfig{})
				if errors.Is(goAllErr, strategy.ErrInapplicable) {
					if mode == strategy.Auto {
						t.Fatalf("%s: strategy.Auto FindAllBytes returned ErrInapplicable", label)
					}
					continue
				}
				if hasJITAll {
					checkMatchAllParity(t, label+" vs JIT", goAll, goAllErr, jitAll, jitAllErr)
				}
			}
			continue
		}
		cRes := cRawRes
		var cNSRes pcre2c.MatchResult
		var cNSAll []pcre2c.MatchResult
		var cNSAllErr error
		if cOraclePat != cPat {
			cRes = cOraclePat.Match(subj, pcre2c.MatchConfig{RecordCallouts: true})
		}
		if cNoStartPat != nil {
			cNSRes = cNoStartPat.Match(subj, pcre2c.MatchConfig{RecordCallouts: true})
			cNSAll, cNSAllErr = cNoStartPat.MatchAll(subj, pcre2c.MatchConfig{})
			nsHandler, nsTrace := makeGoCalloutWithTrace(testinput.SubjectConfig{}, true)
			nsMatch, nsOK, nsErr := goNoStartPat.FindBytes(ctx, epol, subj, pcre.MatchConfig{Callout: nsHandler})
			nsLabel := fmt.Sprintf("pattern %q on %q (OptNoStartOptimize)", pat, subj)
			if !errors.Is(nsErr, pcre.ErrLimitExceeded) && !isCLimitErrorCode(cNSRes.ErrorCode) {
				if nsErr != nil {
					checkMatchErrorCodeParity(t, nsLabel, nsErr, cNSRes.ErrorCode, cNSRes.StartChar)
					compareCalloutTraces(t, nsLabel, nsTrace, cNSRes)
				} else {
					if cNSRes.ErrorCode < -1 {
						t.Fatalf("%s: Go=(ok=%v, err=nil) vs C ErrorCode=%d", nsLabel, nsOK, cNSRes.ErrorCode)
					}
					compareCalloutTraces(t, nsLabel, nsTrace, cNSRes)
					if nsOK != cNSRes.Matched {
						t.Fatalf("%s: Go(NoStartOpt)=%v vs C(NoStartOpt)=%v (repaired=%v, rawC=%v err=%d)",
							nsLabel, nsOK, cNSRes.Matched, cRes.Matched, cRawRes.Matched, cRawRes.ErrorCode)
					}
					if nsOK {
						compareSingleMatchDetails(t, nsLabel, nsMatch, cNSRes)
					}
				}
			}
			nsAll, nsAllErr := goNoStartPat.FindAllBytes(ctx, epol, subj, -1, pcre.MatchConfig{})
			checkMatchAllParity(t, nsLabel+" MatchAll", nsAll, nsAllErr, cNSAll, cNSAllErr)
		}
		cAll, cAllErr := cOraclePat.MatchAll(subj, pcre2c.MatchConfig{})

		for _, mode := range allForcedStrategies {
			modeCtx := strategy.WithForced(ctx, mode)
			goHandler, goTrace := makeGoCalloutWithTrace(testinput.SubjectConfig{}, true)
			goMatch, goOK, err := goPat.FindBytes(modeCtx, epol, subj, pcre.MatchConfig{Callout: goHandler})
			if errors.Is(err, strategy.ErrInapplicable) {
				if mode == strategy.Auto {
					t.Fatalf("pattern %q on %q: strategy.Auto returned ErrInapplicable", pat, subj)
				}
				continue
			}
			if errors.Is(err, pcre.ErrLimitExceeded) || isCLimitErrorCode(cRes.ErrorCode) {
				continue
			}
			label := fmt.Sprintf("pattern %q on %q (mode=%v)", pat, subj, mode)
			if err != nil {
				checkMatchErrorCodeParity(t, label, err, cRes.ErrorCode, cRes.StartChar)
				compareCalloutTraces(t, label, goTrace, cRes)
				continue
			}
			if cRes.ErrorCode < -1 {
				t.Fatalf("%s: Go=(ok=%v, err=nil) vs C ErrorCode=%d (rawC=%d)", label, goOK, cRes.ErrorCode, cRawRes.ErrorCode)
			}
			compareCalloutTraces(t, label, goTrace, cRes)
			if goOK != cRes.Matched {
				t.Fatalf("%s: Go matched=%v vs C matched=%v (cErr=%d, rawC matched=%v err=%d)",
					label, goOK, cRes.Matched, cRes.ErrorCode, cRawRes.Matched, cRawRes.ErrorCode)
			}
			if goOK {
				compareSingleMatchDetails(t, label, goMatch, cRes)
			}

			goAll, goAllErr := goPat.FindAllBytes(modeCtx, epol, subj, -1, pcre.MatchConfig{})
			if errors.Is(goAllErr, strategy.ErrInapplicable) {
				if mode == strategy.Auto {
					t.Fatalf("%s: strategy.Auto FindAllBytes returned ErrInapplicable", label)
				}
				continue
			}
			checkMatchAllParity(t, label, goAll, goAllErr, cAll, cAllErr)
			if cNoStartPat != nil && !hasBumpalongVerb {
				checkRepairedVsNoStartOptParity(t, label, goMatch, goOK, goAll, goAllErr, cRes, cNSRes, cNSAll, cNSAllErr)
			}
		}
	}
}

func TestDifferentialParityByteMode(t *testing.T) {
	subjects := [][]byte{
		[]byte(""),
		[]byte("a"),
		[]byte("aa"),
		[]byte("aba"),
		[]byte("abc123xyz"),
		[]byte("foo\nbar\r\nbaz"),
		[]byte("   \t\x00abc_DEF-09!"),
		{0xC0, 0xE0, 'a', 'A', '0', '_'},
	}

	patterns := []struct {
		pat  string
		opts uint32
	}{
		{`a*`, 0},
		{`a*?`, 0},
		{`a*+`, 0},
		{`^([a-z]+?)([0-9]*)$`, pcre2c.OptMultiline},
		{`(?i)([a-f0-9]{2,4})`, 0},
		{`(?|(?<x>a)(?<y>b)|(?<x>f)(?<y>o+))`, 0},
		{`(?m)^[a-z]+\R`, 0},
		{`(*CRLF)(?m)^bar$`, 0},
		{`(*ANYCRLF)\R+`, 0},
		{`\b\w+\b`, 0},
		{`\B[0-9]+\B`, 0},
		{`[[:alpha:]][[:digit:]][[:space:]]?`, 0},
		{`(?x) a b c # comment` + "\n" + ` [0-9]+ `, 0},
		{`(?xx) [ a - z \t ]+ `, 0},
		{`\Qa+b*c?\E[0-9]*`, 0},
		{`\cA\x00\101\o{102}`, 0},
		// Compile error parity cases (including multi-fault):
		{`(abc`, 0},
		{`abc)`, 0},
		{`[z-a]`, 0},
		{`a{5,3}`, 0},
		{`a{70000}`, 0},
		{`*abc`, 0},
		{`\9(a)(b)`, 0},
		{`(?<1abc>x)`, 0},
		{`(?<a>x)(?<a>y)`, 0},
		// Possessive sub-attempts, bounded empty loops, class ignorables, quantifier suffixes, and verbs:
		{`(a|b)++a`, pcre2c.OptEndAnchored},
		{`(*NOTEMPTY)(a|b)*+a`, 0},
		{`(?:(^)|a){1,2}b`, 0},
		{`(?:(b?)|(a)){1,2}b`, 0},
		{`(?xx)[ ])]`, 0},
		{`(?xx)[ ](a)]`, 0},
		{`[\Q\E)]`, 0},
		{`[\E)]`, 0},
		{`[a-\Q\E]`, 0},
		{`(?x)a* +`, 0},
		{`a*(?#comment)+`, 0},
		{`a(?#comment)+`, 0},
		{`(?#comment)+`, 0},
		{`a*\Q\E+`, 0},
		{`a(?i)+`, 0},
		{`(*FOO:a(b)`, 0},
		{`(*foo:a)`, 0},
		{`(*MARK)`, 0},
		// Lookarounds, atomic groups, backreferences, and \K:
		{`[a-z]+(?=\d)`, 0},
		{`[a-z]+(*pla:\d)`, 0},
		{`a(?!b)\w`, 0},
		{`a(*nla:b)\w`, 0},
		{`(?*([a-z]+))\1`, 0},
		{`(*napla:([a-z]+))\1`, 0},
		{`(?<=ab|c)[0-9]+`, 0},
		{`(*plb:ab|c)[0-9]+`, 0},
		{`(?<!foo)bar`, 0},
		{`(*nlb:foo)bar`, 0},
		{`(?<=(a{1,3}))b`, 0},
		{`(?<*(a{1,3}))b\1`, 0},
		{`(*naplb:(a{1,3}))b\1`, 0},
		{`[[:<:]]abc[[:>:]]`, 0},
		{`(?>a+|ab)b`, 0},
		{`(*atomic:a+|ab)b`, 0},
		{`([a-z])\1`, 0},
		{`(?i)([a-z])\1`, 0},
		{`(?<w>[a-z])-\k<w>-\g{w}-(?P=w)-\g1-\g{-1}`, 0},
		{`ab\Kcd`, 0},
		{`a\K`, 0},
		// Compile error parity for lookarounds and backreferences:
		{`(?<=a+)b`, 0},
		{`(?<=a{1,256})b`, 0},
		{`(?<=a{65535}a)b`, 0},
		{`(?=a\K)a`, 0},
		{`\g`, 0},
		{`\g{0}`, 0},
		{`\g{1a}`, 0},
		{`\k`, 0},
		{`\k<1a>`, 0},
		{`\k<unclosed`, 0},
		{`(?P=unclosed`, 0},
		// Recursion, subroutines, DEFINE, conditionals, and backtracking control verbs:
		{`a(?R)?z`, 0},
		{`a(?0)?b`, 0},
		{`([a-z])(?1)?`, 0},
		{`(?+1)-([0-9]+)`, 0},
		{`([a-z]+)-(?-1)`, 0},
		{`(?<w>[a-z])(?&w)?`, 0},
		{`(?P<w>[a-z])(?P>w)?`, 0},
		{`([a-z])\g<1>?\g'1'?`, 0},
		{`(?(DEFINE)([a-z]+)(?<d>[0-9]+))(?1)-(?&d)`, 0},
		{`(a)?(?(1)b|c)`, 0},
		{`(?<a>x)?(?(<a)b|c)`, 0},
		{`(?<a>x)?(?(` + `<a>` + `)b|c)`, 0},
		{`(?<a>x)?(?('a')b|c)`, 0},
		{`(?<a>x)?(?(a)b|c)`, 0},
		{`((?(R)a|(?1)))`, 0},
		{`((?(R1)a|(?1)))`, 0},
		{`(?<n>(?(R&n)a|(?&n)))`, 0},
		{`(?(VERSION>=10.49)a|b)`, 0},
		{`(?(VERSION=10.49)a|b)`, 0},
		{`(?(?=[a-z])[a-z]+|[0-9]+)`, 0},
		{`(?(?!(a))b|a\1)`, 0},
		{`a(*MARK:m1)b|a(*:m2)c`, 0},
		{`a(*FAIL)|ab`, 0},
		{`a(b(*ACCEPT)c)d`, 0},
		{`a+(*PRUNE)b|ab`, 0},
		{`a+(*SKIP)b|ab`, 0},
		{`(*MARK:m)a(*SKIP:m)b|ab`, 0},
		{`a(*MARK:FOO)x|b(*ACCEPT)y`, 0},
		{`(*MARK:FOO)(*MARK:BAR)a(*ACCEPT)`, 0},
		{`(?*a(*ACCEPT)|a(c))a\1`, 0},
		{`a(*THEN)b|ab`, 0},
		{`a(*COMMIT)b|ab`, 0},
		{`a?(?R)|b`, 0},
		{`(?1)(?(DEFINE)((?(2)a|())(?1)|b))`, 0},
		{`(?=(?1))ab(?(DEFINE)(a\K))`, 0},
		{`(?=(?1))a(?(DEFINE)(ab\K))`, 0},
		// Compile error parity for subroutines, conditionals, and verbs:
		{`(?(DEFINE)a|b)`, 0},
		{`(a)(?(1)b|c|d)`, 0},
		{`(?(*napla:a)b|c)`, 0},
		{`(?R`, 0},
		{`(*MARK:a\Kb)`, 0},
	}

	for _, tc := range patterns {
		compareMatchAndMatchAll(t, []byte(tc.pat), tc.opts, nil, subjects)
	}

	// Custom character table parity (ISO-8859-1 0xC0 <-> 0xE0).
	spec := pcre.DefaultTableSpec()
	spec.Lower[0xC0] = 0xE0
	spec.Upper[0xE0] = 0xC0
	spec.Props[0xC0] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Props[0xE0] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}
	customTbl, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}
	compareMatchAndMatchAll(t, []byte("(?i)^\xc0\\w+"), 0, customTbl, subjects)
}

func makeCMatchConfig(sc testinput.SubjectConfig, opts uint32) pcre2c.MatchConfig {
	cfg := pcre2c.MatchConfig{
		Options:        opts,
		StartOffset:    sc.StartOffset,
		MatchLimit:     sc.MatchLimit,
		DepthLimit:     sc.DepthLimit,
		HeapLimit:      sc.HeapLimit,
		HasHeapLimit:   sc.HasHeapLimit,
		OffsetLimit:    sc.OffsetLimit,
		HasOffsetLimit: sc.HasOffsetLimit,
		HasOvector:     sc.HasOvector,
		Ovector:        sc.Ovector,
	}
	if !sc.CalloutNone {
		cfg.HasCalloutFail = sc.HasCalloutFail
		cfg.CalloutFailNum = sc.CalloutFailNum
		cfg.CalloutFailAt = sc.CalloutFailAt
		cfg.HasCalloutError = sc.HasCalloutError
		cfg.CalloutErrorNum = sc.CalloutErrorNum
		cfg.CalloutErrorAt = sc.CalloutErrorAt
		cfg.HasCalloutData = sc.HasCalloutData
		cfg.CalloutData = sc.CalloutData
	}
	return cfg
}

func optIntIf(cond bool, v int) pcre.OptInt {
	if cond {
		return pcre.SomeInt(v)
	}
	return pcre.NoInt()
}

func optUint32If(cond bool, v uint32) pcre.OptUint32 {
	if cond {
		return pcre.SomeUint32(v)
	}
	return pcre.NoUint32()
}

func makeSubExecPolicy(base pcre.ExecPolicy, sc testinput.SubjectConfig) pcre.ExecPolicy {
	if sc.MatchLimit == 0 && sc.DepthLimit == 0 && !sc.HasHeapLimit {
		return base
	}
	lims := base.Limits()
	if sc.MatchLimit > 0 {
		lims.MaxWork = pcre.BoundedLimit(uint64(sc.MatchLimit))
	}
	if sc.DepthLimit > 0 {
		lims.MaxDepth = pcre.BoundedLimit(uint64(sc.DepthLimit))
	}
	if sc.HasHeapLimit {
		lims.MaxMemoryBytes = pcre.BoundedLimit(uint64(sc.HeapLimit) * 1024)
	}
	pol, _ := pcre.NewExecPolicy(lims)
	return pol
}

func checkCommonMatchError(
	t testing.TB,
	path string,
	line int,
	pat, subj []byte,
	label string,
	mErr error,
	goOK bool,
	cRes pcre2c.MatchResult,
) diffSubjectOutcome {
	t.Helper()
	if errors.Is(mErr, pcre.ErrLimitExceeded) {
		return subOutcomeInconclusive
	}
	errLabel := fmt.Sprintf("%s line %d pat=%q sub=%q%s", path, line, pat, subj, label)
	if mErr != nil {
		var ce *pcre.CalloutError
		if errors.As(mErr, &ce) && ce != nil && ce.AbortCode == -1 {
			if !cRes.Matched && !cRes.Partial && cRes.ErrorCode == pcre2c.ErrorNoMatch {
				return subOutcomeExecuted
			}
			t.Errorf("%s: Go callout abort(-1)=%v, C=(matched=%v, partial=%v, err=%d)",
				errLabel, mErr, cRes.Matched, cRes.Partial, cRes.ErrorCode)
			return subOutcomeFailed
		}
		if cRes.ErrorCode >= -1 {
			t.Errorf("%s: Go match err=%v, C=(matched=%v, err=%d)", errLabel, mErr, cRes.Matched, cRes.ErrorCode)
			return subOutcomeFailed
		}
		if isCLimitErrorCode(cRes.ErrorCode) {
			return subOutcomeInconclusive
		}
		if checkMatchErrorCodeParity(t, errLabel, mErr, cRes.ErrorCode, cRes.StartChar) {
			return subOutcomeExecuted
		}
		return subOutcomeFailed
	}
	if cRes.ErrorCode < -1 {
		if isCLimitErrorCode(cRes.ErrorCode) {
			return subOutcomeInconclusive
		}
		t.Errorf("%s: C ErrorCode=%d, Go=(ok=%v, err=%v)", errLabel, cRes.ErrorCode, goOK, mErr)
		return subOutcomeFailed
	}
	if goOK != cRes.Matched {
		t.Errorf("%s: goOK=%v, cMatched=%v", errLabel, goOK, cRes.Matched)
		return subOutcomeFailed
	}
	return subOutcomeContinue
}

func isEligibleForCSCSNotEOLException(cPat *pcre2c.Pattern, subj []byte, startOffset int, matchOpts uint32) bool {
	if cPat == nil || !cPat.HasScanSubstringNotEOLBug() || startOffset < 0 || startOffset > len(subj) {
		return false
	}
	if (matchOpts & pcre2c.OptNotEOL) != 0 {
		return true
	}
	if (cPat.EffectiveOptions() & pcre2c.OptMatchInvalidUTF) == 0 {
		return false
	}
	aligned := startOffset
	for aligned < len(subj) && (subj[aligned]&0xC0) == 0x80 {
		aligned++
	}
	return !utf8.Valid(subj[aligned:])
}

func recoverJITPartialLeftChar(jitRes *pcre2c.MatchResult, cPat *pcre2c.Pattern, subj []byte, cCfg pcre2c.MatchConfig) {
	if !jitRes.Partial || len(jitRes.Ovector) == 0 {
		return
	}
	jitStart := jitRes.Ovector[0].Start
	probeCfg := cCfg
	probeCfg.RecordCallouts = false
	probeCfg.StartOffset = jitStart
	probeCfg.Options |= pcre2c.OptAnchored
	if jitStart > cCfg.StartOffset {
		probeCfg.Options &^= pcre2c.OptNotEmptyAtStart
	}
	probeRes := cPat.Match(subj, probeCfg)
	if probeRes.Partial && len(probeRes.Ovector) > 0 && probeRes.Ovector[0] == jitRes.Ovector[0] {
		jitRes.LeftChar = probeRes.LeftChar
	} else {
		jitRes.LeftChar = jitStart
	}
}

func resolvePartialOracleResult(goRes pcre.PartialMatchResult, goFailed bool, goTrace *goCalloutTrace, cRes pcre2c.MatchResult, cPat *pcre2c.Pattern, subj []byte, cCfg pcre2c.MatchConfig) (pcre2c.MatchResult, bool) {
	if cPat == nil {
		return cRes, false
	}
	if isEligibleForCSCSNotEOLException(cPat, subj, cCfg.StartOffset, cCfg.Options) && cPat.CanCrossCheckScanSubstringNotEOLWithJIT() {
		if jitRes, ok := cPat.JITMatchPartial(subj, cCfg); ok {
			recoverJITPartialLeftChar(&jitRes, cPat, subj, cCfg)
			return jitRes, true
		}
	}
	if !cRes.Partial {
		return cRes, false
	}
	// When PCRE2 10.49's C interpreter hits an unset backreference at end_subject
	// (pcre2_match.c:5312/5346/5370), CHECK_PARTIAL() runs on rrc == -1, reporting
	// a false partial match (or aborting early under PartialHard before valid later
	// branches), whereas PCRE2 10.49 JIT (pcre2_jit_compile.c:8174/8208) backtracks
	// normally. Cross-check against PCRE2 10.49 JIT when this discrepancy triggers,
	// including when a later branch produces an error or the same partial span
	// after additional callouts.
	goPS, _ := goRes.PartialSpan()
	calloutDiverged := goTrace != nil && goTrace.count > cRes.CalloutCount
	if cPat.HasBackref() && (cPat.EffectiveOptions()&pcre2c.OptMatchUnsetBackref) == 0 &&
		(goFailed ||
			goRes.Outcome() != pcre.PartialOutcomePartial ||
			goPS.Start != cRes.Ovector[0].Start ||
			goPS.End != cRes.Ovector[0].End ||
			calloutDiverged) {
		if jitRes, ok := cPat.JITMatchPartial(subj, cCfg); ok {
			// pcre2_jit_match_inc.h:195 hardcodes match_data->leftchar = 0 on all
			// JIT matches rather than exporting JIT's internal start_used_ptr.
			// When JIT reports a partial match, probe the C interpreter anchored at
			// JIT's winning partial start offset to recover LeftChar when available.
			recoverJITPartialLeftChar(&jitRes, cPat, subj, cCfg)
			return jitRes, true
		}
	}
	return cRes, false
}

func checkPartialDifferentialParity(
	t testing.TB,
	label string,
	goRes pcre.PartialMatchResult,
	pErr error,
	goTrace *goCalloutTrace,
	cRes pcre2c.MatchResult,
	cPat *pcre2c.Pattern,
	subj []byte,
	cCfg pcre2c.MatchConfig,
) diffSubjectOutcome {
	t.Helper()
	if errors.Is(pErr, pcre.ErrLimitExceeded) || isCLimitErrorCode(cRes.ErrorCode) {
		return subOutcomeInconclusive
	}
	scsNotEOL := isEligibleForCSCSNotEOLException(cPat, subj, cCfg.StartOffset, cCfg.Options)
	partTr := &tbErrorTracker{TB: t}
	if cRes.ErrorCode < -2 && !scsNotEOL {
		if pErr == nil {
			partTr.Errorf("%s: C err=%d, Go outcome=%v", label, cRes.ErrorCode, goRes.Outcome())
		} else if checkMatchErrorCodeParity(partTr, label, pErr, cRes.ErrorCode, cRes.StartChar) {
			compareCalloutTraces(partTr, label, goTrace, cRes)
		}
		if partTr.failed {
			return subOutcomeFailed
		}
		return subOutcomeExecuted
	}

	cOrigRes := cRes
	cOracleRes, usedJIT := resolvePartialOracleResult(goRes, pErr != nil, goTrace, cRes, cPat, subj, cCfg)
	if scsNotEOL && !usedJIT {
		if _, isCfgErr := expectedConfigErrorKind(cRes.ErrorCode); (cRes.ErrorCode < -2 && isCfgErr) || errors.Is(pErr, pcre.ErrInvalidConfig) {
			checkMatchErrorCodeParity(partTr, label, pErr, cRes.ErrorCode, cRes.StartChar)
			if partTr.failed {
				return subOutcomeFailed
			}
			return subOutcomeExecuted
		}
		return subOutcomeInconclusive
	}
	if usedJIT && isCLimitErrorCode(cOracleRes.ErrorCode) {
		return subOutcomeInconclusive
	}
	strictJITCallouts := cPat != nil && (cPat.EffectiveOptions()&pcre2c.OptNoStartOptimize) != 0
	comparePartCallouts := func() {
		if scsNotEOL && usedJIT {
			compareJITCoreCalloutTraces(partTr, label, goTrace, cOracleRes, strictJITCallouts)
			return
		}
		comparePartialCalloutTraces(partTr, label, goTrace, cOrigRes, cOracleRes, usedJIT)
	}
	if cOracleRes.ErrorCode < -2 {
		if pErr == nil {
			partTr.Errorf("%s: C JIT err=%d, Go outcome=%v", label, cOracleRes.ErrorCode, goRes.Outcome())
		} else if checkMatchErrorCodeParity(partTr, label, pErr, cOracleRes.ErrorCode, cOracleRes.StartChar) {
			comparePartCallouts()
		}
		if partTr.failed {
			return subOutcomeFailed
		}
		return subOutcomeExecuted
	}
	if pErr != nil {
		var ce *pcre.CalloutError
		if errors.As(pErr, &ce) && ce != nil && ce.AbortCode == -1 &&
			!cOracleRes.Matched && !cOracleRes.Partial && cOracleRes.ErrorCode == pcre2c.ErrorNoMatch {
			comparePartCallouts()
			if partTr.failed {
				return subOutcomeFailed
			}
			return subOutcomeExecuted
		}
		partTr.Errorf("%s: Go err=%v, C=(matched=%v, partial=%v, err=%d)",
			label, pErr, cOracleRes.Matched, cOracleRes.Partial, cOracleRes.ErrorCode)
		return subOutcomeFailed
	}
	comparePartCallouts()
	checkPartialMatchOutcome(partTr, label, goRes, cOracleRes, cPat, usedJIT)
	if partTr.failed {
		return subOutcomeFailed
	}
	return subOutcomeExecuted
}

func checkPartialMatchOutcome(t testing.TB, ctxLabel string, goRes pcre.PartialMatchResult, cRes pcre2c.MatchResult, cPat *pcre2c.Pattern, usedJIT bool) {
	t.Helper()
	hasVReverse := cPat != nil && cPat.HasVReverse()
	canInspectBeforeStart := cPat != nil && cPat.CanInspectBeforeStart()
	switch {
	case cRes.Matched:
		goMatch, hasGoMatch := goRes.Match()
		if goRes.Outcome() != pcre.PartialOutcomeComplete ||
			!hasGoMatch ||
			goMatch.Span().Start != cRes.Ovector[0].Start ||
			goMatch.Span().End != cRes.Ovector[0].End {
			t.Errorf("%s: Go=%+v vs C=Complete %+v", ctxLabel, goRes, cRes.Ovector[0])
		}
	case cRes.Partial:
		goPS, hasGoPS := goRes.PartialSpan()
		goLB, hasGoLB := goRes.LookbehindOffset()
		var lbMatch bool
		switch {
		case usedJIT && !canInspectBeforeStart:
			lbMatch = goLB == goPS.Start
		case usedJIT:
			lbMatch = 0 <= goLB && goLB <= cRes.LeftChar && cRes.LeftChar <= goPS.Start
		default:
			lbMatch = goLB == cRes.LeftChar || (hasVReverse && 0 <= goLB && goLB <= cRes.LeftChar && cRes.LeftChar <= goPS.Start)
		}
		if goRes.Outcome() != pcre.PartialOutcomePartial ||
			!hasGoPS || !hasGoLB ||
			goPS.Start != cRes.Ovector[0].Start ||
			goPS.End != cRes.Ovector[0].End ||
			!lbMatch {
			t.Errorf("%s: Go=%+v vs C=Partial %+v LB=%d", ctxLabel, goRes, cRes.Ovector[0], cRes.LeftChar)
		}
	case cRes.ErrorCode == pcre2c.ErrorNoMatch:
		if goRes.Outcome() != pcre.PartialOutcomeNoMatch {
			t.Errorf("%s: Go=%+v vs C=NoMatch (err=%d)", ctxLabel, goRes, cRes.ErrorCode)
		}
	default:
		t.Errorf("%s: unexpected C error code %d vs Go=%+v", ctxLabel, cRes.ErrorCode, goRes)
	}
}

type corpusBlockOutcome uint8

const (
	blockUnsupported corpusBlockOutcome = iota
	blockCompileRejected
	blockCompileInconclusive
	blockCompiled
	blockFailed
)

type corpusBlockRecord struct {
	Line                 int
	Outcome              corpusBlockOutcome
	TotalSubjects        int
	UnsupportedSubjects  int
	InconclusiveSubjects int
	FailedSubjects       int
	ExecutedOrdinary     int
	ExecutedDFAMatches   int
	ExecutedSubstitutes  int
}

type corpusRunReport struct {
	TotalBlocks                  int
	UnsupportedBlocks            int
	CompileRejected              int
	CompileInconclusive          int
	CompiledBlocks               int
	FailedBlocks                 int
	ApprovedConvertExceptions    int
	CompiledBlockSubjects        int
	UnsupportedSubjects          int
	InconclusiveSubjects         int
	FailedSubjects               int
	ExecutedOrdinary             int
	ExecutedDFAMatches           int
	ApprovedDFANewlineExceptions int
	ExecutedSubstitutes          int
	BlocksByLine                 map[int]corpusBlockRecord
}

func runUpstreamTestInputCorpus(t *testing.T, path string, minPatterns, minMatches, minDFAMatches int) {
	t.Helper()
	_ = runUpstreamTestInputCorpusWithReport(t, path, minPatterns, minMatches, minDFAMatches)
}

func runUpstreamTestInputCorpusWithReport(t *testing.T, path string, minPatterns, minMatches, minDFAMatches int) corpusRunReport {
	t.Helper()
	ctx := context.Background()
	epol := pcre.DefaultExecPolicy()

	f, err := testinput.ParseFile(path)
	if err != nil {
		t.Fatalf("ParseFile(%s) failed (run \"task oracle\" from repository root if missing): %v", path, err)
	}

	rep := corpusRunReport{
		TotalBlocks:  len(f.Cases),
		BlocksByLine: make(map[int]corpusBlockRecord, len(f.Cases)),
	}
	executedPatterns := 0
	executedMatches := 0
	executedDFAMatches := 0

	for _, tc := range f.Cases {
		rec := corpusBlockRecord{Line: tc.Line}
		patCfg := tc.ParseConfig(f.ForbidUTF)
		if patCfg.Unsupported {
			rec.Outcome = blockUnsupported
			rep.UnsupportedBlocks++
			rep.BlocksByLine[tc.Line] = rec
			continue
		}

		parensNest := uint32(pcre.DefaultMaxParensNest)
		if patCfg.ParensNestLimit > 0 {
			parensNest = patCfg.ParensNestLimit
		}
		cpol, _ := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
			MaxWork:        pcre.UnlimitedLimit[uint64](),
			MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
			MaxParensNest:  pcre.BoundedLimit(parensNest),
		})

		patBytes := tc.Pattern
		if patCfg.HasConvert {
			cConvCfg := pcre2c.ConvertConfig{
				Options:            patCfg.ConvertOptions,
				GlobSeparator:      patCfg.ConvertGlobSep,
				GlobEscape:         patCfg.ConvertGlobEscape,
				HasGlobEscape:      patCfg.HasConvertGlobEsc,
				MaxOutputLength:    patCfg.ConvertLength,
				HasMaxOutputLength: patCfg.HasConvertLength,
			}
			cConv, cConvErr := pcre2c.ConvertPattern(patBytes, cConvCfg)
			cTypeMask := pcre2c.ConvertGlob | pcre2c.ConvertPosixBasic | pcre2c.ConvertPosixExtended
			cType := patCfg.ConvertOptions & cTypeMask
			var goConvMode pcre.ConvertMode
			if (cType & (cType - 1)) == 0 {
				switch cType {
				case pcre2c.ConvertGlob:
					goConvMode = pcre.ConvertModeGlob
				case pcre2c.ConvertPosixBasic:
					goConvMode = pcre.ConvertModePosixBasic
				case pcre2c.ConvertPosixExtended:
					goConvMode = pcre.ConvertModePosixExtended
				}
			}
			goGlobEsc := pcre.DefaultGlobEscape()
			if patCfg.HasConvertGlobEsc {
				if patCfg.ConvertGlobEscape == 0 {
					goGlobEsc = pcre.NoGlobEscape()
				} else {
					goGlobEsc = pcre.GlobEscapeByte(patCfg.ConvertGlobEscape)
				}
			}
			goMaxOut := pcre.NoInt()
			if patCfg.HasConvertLength {
				// Upstream pcre2test convert_length includes the trailing C NUL byte.
				goMaxOut = pcre.SomeInt(max(patCfg.ConvertLength-1, 0))
			}
			goConvCfg := goConvertConfigFromC(
				goConvMode,
				patCfg.ConvertOptions&^cTypeMask,
				patCfg.ConvertGlobSep,
				goGlobEsc,
				goMaxOut,
			)
			goConv, goConvErr := pcre.ConvertPatternBytes(patBytes, goConvCfg)
			convLabel := fmt.Sprintf("%s line %d pat=%q", path, tc.Line, patBytes)
			switch compareDifferentialConvert(t, convLabel, patBytes, goConvCfg, cConvCfg, goConv, goConvErr, cConv, cConvErr) {
			case convertParityFailed:
				rec.Outcome = blockFailed
				rep.FailedBlocks++
				rep.BlocksByLine[tc.Line] = rec
				continue
			case convertParityRejectedExact:
				executedPatterns++
				rec.Outcome = blockCompileRejected
				rep.CompileRejected++
				rep.BlocksByLine[tc.Line] = rec
				continue
			case convertParityInconclusive:
				if cConvErr != nil {
					executedPatterns++
					rec.Outcome = blockCompileRejected
					rep.CompileRejected++
				} else {
					rec.Outcome = blockCompileInconclusive
					rep.CompileInconclusive++
				}
				rep.BlocksByLine[tc.Line] = rec
				continue
			case convertParityApprovedNegClassException:
				rep.ApprovedConvertExceptions++
				patBytes = goConv
			case convertParityExact:
				patBytes = goConv
			}
		}

		cPat, cErr := pcre2c.Compile(patBytes, pcre2c.CompileConfig{
			Options:             patCfg.Options,
			ExtraOptions:        patCfg.ExtraOptions,
			Newline:             patCfg.Newline,
			BSR:                 patCfg.BSR,
			ParensNestLimit:     patCfg.ParensNestLimit,
			MaxPatternLength:    patCfg.MaxPatternLength,
			MaxVarLookbehind:    patCfg.MaxVarLookbehind,
			HasMaxVarLookbehind: patCfg.HasMaxVarLookbehind,
		})
		goPat, goErr := pcre.CompileBytes(
			ctx,
			cpol,
			patBytes,
			goCompileConfigFromC(
				patCfg.Options,
				patCfg.ExtraOptions,
				pcre.NewlineMode(patCfg.Newline),
				pcre.BSRMode(patCfg.BSR),
				optIntIf(patCfg.MaxPatternLength > 0, int(patCfg.MaxPatternLength)),
				optUint32If(patCfg.HasMaxVarLookbehind, patCfg.MaxVarLookbehind),
				nil,
			),
		)
		if cErr != nil {
			if cPat != nil {
				cPat.Close()
			}
			if goErr == nil {
				// C's 16-bit LINK_SIZE=2 bytecode representation (error 120 when no
				// explicit max_pattern_length was set) and C's fixed Pass-1 / compile
				// workspace buffers (errors 184 and 186) reject patterns that exceed
				// C's internal 16-bit offset / stack-buffer limits while remaining
				// valid PCRE2 patterns within parens_nest_limit.
				var cce *pcre2c.CompileError
				if errors.As(cErr, &cce) && ((cce.Code == 120 && patCfg.MaxPatternLength == 0) || cce.Code == 184 || cce.Code == 186) {
					rec.Outcome = blockCompileInconclusive
					rep.CompileInconclusive++
					rep.BlocksByLine[tc.Line] = rec
					continue
				}
				t.Errorf("%s line %d pat=%q (opts=0x%x): C failed with %v, Go compiled cleanly", path, tc.Line, tc.Pattern, patCfg.Options, cErr)
				rec.Outcome = blockFailed
				rep.FailedBlocks++
			} else {
				compTr := &tbErrorTracker{TB: t}
				checkCompileErrorParity(compTr, fmt.Sprintf("%s line %d pat=%q (opts=0x%x)", path, tc.Line, tc.Pattern, patCfg.Options), cErr, goErr)
				if compTr.failed {
					rec.Outcome = blockFailed
					rep.FailedBlocks++
				} else {
					executedPatterns++
					rec.Outcome = blockCompileRejected
					rep.CompileRejected++
				}
			}
			rep.BlocksByLine[tc.Line] = rec
			continue
		}
		if goErr != nil {
			if errors.Is(goErr, pcre.ErrLimitExceeded) {
				rec.Outcome = blockCompileInconclusive
				rep.CompileInconclusive++
			} else {
				t.Errorf("%s line %d pat=%q (opts=0x%x): C compiled cleanly, Go failed with %v", path, tc.Line, tc.Pattern, patCfg.Options, goErr)
				rec.Outcome = blockFailed
				rep.FailedBlocks++
			}
			cPat.Close()
			rep.BlocksByLine[tc.Line] = rec
			continue
		}
		executedPatterns++
		rec.Outcome = blockCompiled
		rec.TotalSubjects = len(tc.Subjects)
		rep.CompiledBlocks++
		rep.CompiledBlockSubjects += len(tc.Subjects)

		patLabel := fmt.Sprintf("%s line %d pat=%q", path, tc.Line, tc.Pattern)
		if goPat.CaptureCount() != int(cPat.CaptureCount()) {
			t.Errorf("%s: CaptureCount Go=%d vs C=%d", patLabel, goPat.CaptureCount(), cPat.CaptureCount())
		}
		compareNamedGroups(t, patLabel, goPat, cPat)

		utfMode := (cPat.EffectiveOptions() & pcre2c.OptUTF) != 0
		hasZeroLenLB := cPat.HasZeroLenLookbehind()

		cDFAWS := make([]int32, 1000)
		cDFAWS[0] = -1
		goDFAWS := pcre.NewDFAWorkspace(1000)

		for _, sub := range tc.Subjects {
			sc := tc.ParseSubjectConfig(patCfg, sub)
			if sc.Unsupported {
				rec.UnsupportedSubjects++
				rep.UnsupportedSubjects++
				continue
			}
			subPol := makeSubExecPolicy(epol, sc)
			subLabel := fmt.Sprintf("%s line %d pat=%q sub=%q", path, sub.Line, tc.Pattern, sub.Subject)

			if sc.DFA {
				maxResults := 0
				hasMaxResults := sc.HasOvector
				if hasMaxResults {
					maxResults = max(int(sc.Ovector), 1)
				}
				if sc.PartialMode != 0 {
					pmode := pcre.PartialSoft
					if sc.PartialMode == 2 {
						pmode = pcre.PartialHard
					}
					cCfg := makeCMatchConfig(sc, sc.MatchOptions)
					cCfg.DFAWorkspace = cDFAWS
					cCfg.RecordCallouts = !sc.CalloutNone
					cRes := cPat.DFAMatch(sub.Subject, cCfg)
					dfaPartOpts := sc.MatchOptions &^ (pcre2c.OptPartialSoft | pcre2c.OptPartialHard)
					if (dfaPartOpts &^ allGoDFAPartialMatchCFlags) != 0 {
						if cRes.ErrorCode != -34 {
							t.Errorf("%s (DFA partial unrepresentable opts=0x%x): C ErrorCode=%d, want -34", subLabel, dfaPartOpts, cRes.ErrorCode)
							rec.FailedSubjects++
							rep.FailedSubjects++
						} else {
							executedMatches++
							executedDFAMatches++
							rec.ExecutedDFAMatches++
							rep.ExecutedDFAMatches++
						}
						continue
					}
					goHandler, goTrace := makeGoCalloutWithTrace(sc, !sc.CalloutNone)
					goRes, pErr := goPat.DFAPartialMatchBytes(
						ctx,
						subPol,
						sub.Subject,
						goDFAPartialMatchConfigFromC(
							pmode,
							dfaPartOpts,
							sc.StartOffset,
							optIntIf(sc.HasOffsetLimit, int(sc.OffsetLimit)),
							optIntIf(hasMaxResults, maxResults),
							goDFAWS,
							goHandler,
						),
					)
					switch compareDifferentialDFAPartial(t, subLabel+" (DFA partial)", cPat, sc, pmode, dfaPartOpts, hasMaxResults, maxResults, goRes, pErr, goTrace, cRes, sub.Subject, utfMode, hasZeroLenLB) {
					case dfaParityExact:
						executedMatches++
						executedDFAMatches++
						rec.ExecutedDFAMatches++
						rep.ExecutedDFAMatches++
					case dfaParityApprovedUnicodeNewlineException:
						executedMatches++
						executedDFAMatches++
						rec.ExecutedDFAMatches++
						rep.ExecutedDFAMatches++
						rep.ApprovedDFANewlineExceptions++
					case dfaParityInconclusive:
						rec.InconclusiveSubjects++
						rep.InconclusiveSubjects++
					case dfaParityFailed:
						rec.FailedSubjects++
						rep.FailedSubjects++
					}
					continue
				}

				cCfg := makeCMatchConfig(sc, sc.MatchOptions)
				cCfg.DFAWorkspace = cDFAWS
				cCfg.RecordCallouts = !sc.CalloutNone
				cRes := cPat.DFAMatch(sub.Subject, cCfg)
				dfaOpts := sc.MatchOptions
				if (dfaOpts &^ allGoDFAMatchCFlags) != 0 {
					if cRes.ErrorCode != -34 {
						t.Errorf("%s (DFA unrepresentable opts=0x%x): C ErrorCode=%d, want -34", subLabel, dfaOpts, cRes.ErrorCode)
						rec.FailedSubjects++
						rep.FailedSubjects++
					} else {
						executedMatches++
						executedDFAMatches++
						rec.ExecutedDFAMatches++
						rep.ExecutedDFAMatches++
					}
					continue
				}
				goHandler, goTrace := makeGoCalloutWithTrace(sc, !sc.CalloutNone)
				goMatch, goOK, mErr := goPat.DFAMatchBytes(
					ctx,
					subPol,
					sub.Subject,
					goDFAMatchConfigFromC(
						dfaOpts,
						sc.StartOffset,
						optIntIf(sc.HasOffsetLimit, int(sc.OffsetLimit)),
						optIntIf(hasMaxResults, maxResults),
						goDFAWS,
						goHandler,
					),
				)
				dfaKind := compareDifferentialDFAMatch(
					t, path, sub.Line, tc.Pattern, sub.Subject, subLabel+" (DFA)",
					cPat, sc, dfaOpts, hasMaxResults, maxResults,
					goMatch, goOK, mErr, goTrace, cRes, utfMode, hasZeroLenLB,
				)
				switch dfaKind {
				case dfaParityInconclusive:
					rec.InconclusiveSubjects++
					rep.InconclusiveSubjects++
					continue
				case dfaParityFailed:
					rec.FailedSubjects++
					rep.FailedSubjects++
					continue
				}
				dfaTr := &tbErrorTracker{TB: t}
				if goOK && mErr == nil && dfaKind == dfaParityExact && sc.Global && !sc.AltGlobal {
					cAll, cAllErr := cPat.DFAMatchAll(sub.Subject, makeCMatchConfig(sc, sc.MatchOptions))
					var goAll []pcre.DFAMatchResult
					var goLoopErr error
					gStart := sc.StartOffset
					gOpts := dfaOpts
					gWS := pcre.NewDFAWorkspace(1000)
					gCallout, _ := makeGoCalloutWithTrace(sc, false)
					for {
						gm, gok, gerr := goPat.DFAMatchBytes(
							ctx,
							subPol,
							sub.Subject,
							goDFAMatchConfigFromC(
								gOpts,
								gStart,
								optIntIf(sc.HasOffsetLimit, int(sc.OffsetLimit)),
								optIntIf(hasMaxResults, maxResults),
								gWS,
								gCallout,
							),
						)
						if gerr != nil {
							goLoopErr = gerr
							break
						}
						if !gok {
							break
						}
						goAll = append(goAll, gm)
						sp0 := gm.Span()
						if sp0.Start == sp0.End {
							if sp0.End >= len(sub.Subject) {
								break
							}
							gStart = sp0.End
							gOpts = dfaOpts | pcre2c.OptNotEmptyAtStart
						} else {
							gStart = sp0.End
							gOpts = dfaOpts
						}
					}
					var cme *pcre2c.MatchError
					hasCME := errors.As(cAllErr, &cme)
					cHitLimit := hasCME && isCLimitErrorCode(cme.Code)
					goHitLimit := errors.Is(goLoopErr, pcre.ErrLimitExceeded)
					if !cHitLimit && !goHitLimit {
						if (cAllErr != nil) != (goLoopErr != nil) {
							dfaTr.Errorf("%s (DFA Global): error mismatch Go=%v vs C=%v", subLabel, goLoopErr, cAllErr)
						} else if cAllErr != nil && hasCME {
							checkMatchErrorCodeParity(dfaTr, subLabel+" (DFA Global)", goLoopErr, cme.Code, -1)
						} else if len(goAll) != len(cAll) {
							dfaTr.Errorf("%s (DFA Global) len: Go=%d vs C=%d", subLabel, len(goAll), len(cAll))
						} else {
							for mi, cm := range cAll {
								gm := goAll[mi]
								if gm.Span() != pcre.NewSpan(cm.Ovector[0].Start, cm.Ovector[0].End) {
									dfaTr.Errorf("%s (DFA Global) match %d: Go=%+v vs C=%+v",
										subLabel, mi, gm.Span(), cm.Ovector[0])
								}
							}
						}
					}
				}
				if dfaTr.failed {
					rec.FailedSubjects++
					rep.FailedSubjects++
				} else {
					executedMatches++
					executedDFAMatches++
					rec.ExecutedDFAMatches++
					rep.ExecutedDFAMatches++
					if dfaKind == dfaParityApprovedUnicodeNewlineException {
						rep.ApprovedDFANewlineExceptions++
					}
				}
				continue
			}

			if sc.HasReplace {
				replLabel := fmt.Sprintf("%s repl=%q", subLabel, sc.ReplaceTemplate)
				if (sc.MatchOptions &^ allGoMatchCFlags) != 0 {
					cSubRes := cPat.Substitute(sub.Subject, sc.ReplaceTemplate, pcre2c.SubstituteConfig{
						MatchConfig:       makeCMatchConfig(sc, sc.MatchOptions|sc.SubOptions),
						SubstituteCallout: sc.SubstituteCallout || sc.SubstituteSkip > 0 || sc.SubstituteStop > 0,
						SubstituteSkip:    sc.SubstituteSkip,
						SubstituteStop:    sc.SubstituteStop,
					})
					if cSubRes.ErrorCode != -34 {
						t.Errorf("%s (Substitute unrepresentable mopts=0x%x): C ErrorCode=%d, want -34", replLabel, sc.MatchOptions, cSubRes.ErrorCode)
						rec.FailedSubjects++
						rep.FailedSubjects++
					} else {
						executedMatches++
						rec.ExecutedSubstitutes++
						rep.ExecutedSubstitutes++
					}
					continue
				}
				switch runAndCompareDifferentialSubstitute(
					t, ctx, subPol, replLabel, goPat, cPat,
					sub.Subject, sc.ReplaceTemplate, sc,
					sc.StartOffset, optIntIf(sc.HasOffsetLimit, int(sc.OffsetLimit)),
					sc.MatchOptions|sc.SubOptions,
					sc.MatchOptions,
					sc.SubOptions&^pcre2c.OptSubstituteMatched,
				) {
				case subOutcomeExecuted:
					executedMatches++
					rec.ExecutedSubstitutes++
					rep.ExecutedSubstitutes++
				case subOutcomeInconclusive:
					rec.InconclusiveSubjects++
					rep.InconclusiveSubjects++
				case subOutcomeFailed:
					rec.FailedSubjects++
					rep.FailedSubjects++
				}
				continue
			}

			if sc.PartialMode != 0 {
				pmode := pcre.PartialSoft
				if sc.PartialMode == 2 {
					pmode = pcre.PartialHard
				}
				cCfg := makeCMatchConfig(sc, sc.MatchOptions)
				cCfg.RecordCallouts = !sc.CalloutNone
				cRes := cPat.Match(sub.Subject, cCfg)
				partOpts := sc.MatchOptions &^ (pcre2c.OptPartialSoft | pcre2c.OptPartialHard)
				if (partOpts &^ allGoPartialMatchCFlags) != 0 {
					if cRes.ErrorCode != -34 {
						t.Errorf("%s (partial unrepresentable opts=0x%x): C ErrorCode=%d, want -34", subLabel, partOpts, cRes.ErrorCode)
						rec.FailedSubjects++
						rep.FailedSubjects++
					} else {
						executedMatches++
						rec.ExecutedOrdinary++
						rep.ExecutedOrdinary++
					}
					continue
				}
				goHandler, goTrace := makeGoCalloutWithTrace(sc, !sc.CalloutNone)
				goRes, pErr := goPat.FindPartialBytes(
					ctx,
					subPol,
					sub.Subject,
					goPartialMatchConfigFromC(
						pmode,
						partOpts,
						sc.StartOffset,
						optIntIf(sc.HasOffsetLimit, int(sc.OffsetLimit)),
						goHandler,
					),
				)
				switch checkPartialDifferentialParity(t, subLabel+" (partial)", goRes, pErr, goTrace, cRes, cPat, sub.Subject, cCfg) {
				case subOutcomeInconclusive:
					rec.InconclusiveSubjects++
					rep.InconclusiveSubjects++
				case subOutcomeFailed:
					rec.FailedSubjects++
					rep.FailedSubjects++
				default:
					executedMatches++
					rec.ExecutedOrdinary++
					rep.ExecutedOrdinary++
				}
				continue
			}

			cCfg := makeCMatchConfig(sc, sc.MatchOptions)
			cCfg.RecordCallouts = !sc.CalloutNone
			cRes := cPat.Match(sub.Subject, cCfg)
			if (sc.MatchOptions &^ allGoMatchCFlags) != 0 {
				if cRes.ErrorCode != -34 {
					t.Errorf("%s (match unrepresentable opts=0x%x): C ErrorCode=%d, want -34", subLabel, sc.MatchOptions, cRes.ErrorCode)
					rec.FailedSubjects++
					rep.FailedSubjects++
				} else {
					executedMatches++
					rec.ExecutedOrdinary++
					rep.ExecutedOrdinary++
				}
				continue
			}

			subTr := &tbErrorTracker{TB: t}
			autoOutcome := subOutcomeExecuted
			for _, mode := range allForcedStrategies {
				modeCtx := strategy.WithForced(ctx, mode)
				goHandler, goTrace := makeGoCalloutWithTrace(sc, !sc.CalloutNone)
				goMatch, goOK, mErr := goPat.FindBytes(
					modeCtx,
					subPol,
					sub.Subject,
					goMatchConfigFromC(
						sc.MatchOptions,
						sc.StartOffset,
						optIntIf(sc.HasOffsetLimit, int(sc.OffsetLimit)),
						goHandler,
					),
				)
				if errors.Is(mErr, strategy.ErrInapplicable) {
					if mode == strategy.Auto {
						subTr.Errorf("%s: strategy.Auto returned ErrInapplicable", subLabel)
						autoOutcome = subOutcomeFailed
					}
					continue
				}
				modeSuffix := ""
				if mode != strategy.Auto {
					modeSuffix = fmt.Sprintf(" (mode=%v)", mode)
				}
				switch checkCommonMatchError(subTr, path, sub.Line, tc.Pattern, sub.Subject, modeSuffix, mErr, goOK, cRes) {
				case subOutcomeInconclusive:
					if mode == strategy.Auto {
						autoOutcome = subOutcomeInconclusive
					}
					continue
				case subOutcomeFailed:
					if mode == strategy.Auto {
						autoOutcome = subOutcomeFailed
					}
					continue
				case subOutcomeExecuted:
					compareCalloutTraces(subTr, subLabel+modeSuffix, goTrace, cRes)
					continue
				}
				compareCalloutTraces(subTr, subLabel+modeSuffix, goTrace, cRes)
				if goOK {
					compareSingleMatchDetails(subTr, subLabel+modeSuffix, goMatch, cRes)
				}
				if sc.Global && !sc.AltGlobal {
					cAll, cAllErr := cPat.MatchAll(sub.Subject, makeCMatchConfig(sc, sc.MatchOptions))
					goAllCallout, _ := makeGoCalloutWithTrace(sc, false)
					goAll, goAllErr := goPat.FindAllBytes(
						modeCtx,
						subPol,
						sub.Subject,
						-1,
						goMatchConfigFromC(
							sc.MatchOptions,
							sc.StartOffset,
							optIntIf(sc.HasOffsetLimit, int(sc.OffsetLimit)),
							goAllCallout,
						),
					)
					if errors.Is(goAllErr, strategy.ErrInapplicable) {
						if mode == strategy.Auto {
							subTr.Errorf("%s Global: strategy.Auto FindAllBytes returned ErrInapplicable", subLabel)
						}
						continue
					}
					checkMatchAllParity(subTr, subLabel+modeSuffix+" Global", goAll, goAllErr, cAll, cAllErr)
				}
			}
			if subTr.failed {
				autoOutcome = subOutcomeFailed
			}
			switch autoOutcome {
			case subOutcomeExecuted:
				executedMatches++
				rec.ExecutedOrdinary++
				rep.ExecutedOrdinary++
			case subOutcomeInconclusive:
				rec.InconclusiveSubjects++
				rep.InconclusiveSubjects++
			case subOutcomeFailed:
				rec.FailedSubjects++
				rep.FailedSubjects++
			}
		}
		cPat.Close()
		rep.BlocksByLine[tc.Line] = rec
	}

	if executedPatterns < minPatterns || executedMatches < minMatches || executedDFAMatches < minDFAMatches {
		t.Fatalf("%s corpus run: executedPatterns=%d (min %d), executedMatches=%d (min %d), executedDFAMatches=%d (min %d)",
			path, executedPatterns, minPatterns, executedMatches, minMatches, executedDFAMatches, minDFAMatches)
	}
	return rep
}

func TestUpstreamTestInputCorpusByteMode(t *testing.T) {
	rep1 := runUpstreamTestInputCorpusWithReport(t, "internal/pcre2c/.pcre2/testdata/testinput1", 1378, 2629, 0)
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput6", 900, 2000, 1800)
	rep8 := runUpstreamTestInputCorpusWithReport(t, "internal/pcre2c/.pcre2/testdata/testinput8", 77, 2, 0)
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput9", 30, 10, 0)
	rep15 := runUpstreamTestInputCorpusWithReport(t, "internal/pcre2c/.pcre2/testdata/testinput15", 55, 70, 0)
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput21", 6, 2, 0)
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput24", 100, 100, 0)
	repHeap := runUpstreamTestInputCorpusWithReport(t, "internal/pcre2c/.pcre2/testdata/testinputheap", 8, 12, 0)

	assertRestoredCorpusModifierInventory(t, rep1, rep8, rep15, repHeap)
}

func assertRestoredCorpusModifierInventory(t *testing.T, rep1, rep8, rep15, repHeap corpusRunReport) {
	t.Helper()
	for _, chk := range []struct {
		name string
		rep  corpusRunReport
	}{
		{name: "testinput1", rep: rep1},
		{name: "testinput8", rep: rep8},
		{name: "testinput15", rep: rep15},
		{name: "testinputheap", rep: repHeap},
	} {
		gotBlocks := chk.rep.UnsupportedBlocks + chk.rep.CompileRejected + chk.rep.CompileInconclusive + chk.rep.CompiledBlocks + chk.rep.FailedBlocks
		if gotBlocks != chk.rep.TotalBlocks || chk.rep.FailedBlocks != 0 {
			t.Fatalf("%s block outcome partition = %d (unsupported=%d rejected=%d inconclusive=%d compiled=%d failed=%d), want %d with 0 failed",
				chk.name, gotBlocks, chk.rep.UnsupportedBlocks, chk.rep.CompileRejected, chk.rep.CompileInconclusive, chk.rep.CompiledBlocks, chk.rep.FailedBlocks, chk.rep.TotalBlocks)
		}
		gotSubs := chk.rep.UnsupportedSubjects + chk.rep.InconclusiveSubjects + chk.rep.FailedSubjects +
			chk.rep.ExecutedOrdinary + chk.rep.ExecutedDFAMatches + chk.rep.ExecutedSubstitutes
		if gotSubs != chk.rep.CompiledBlockSubjects || chk.rep.FailedSubjects != 0 {
			t.Fatalf("%s subject outcome partition = %d (unsupported=%d inconclusive=%d failed=%d ord=%d dfa=%d sub=%d), want %d with 0 failed",
				chk.name, gotSubs, chk.rep.UnsupportedSubjects, chk.rep.InconclusiveSubjects, chk.rep.FailedSubjects,
				chk.rep.ExecutedOrdinary, chk.rep.ExecutedDFAMatches, chk.rep.ExecutedSubstitutes, chk.rep.CompiledBlockSubjects)
		}
	}

	if rep1.UnsupportedBlocks != 1 || rep1.CompileRejected != 0 || rep1.CompileInconclusive != 0 || rep1.CompiledBlocks != 1378 ||
		rep1.UnsupportedSubjects != 0 || rep1.InconclusiveSubjects != 0 || rep1.ExecutedOrdinary != 2629 || rep1.ExecutedDFAMatches != 0 || rep1.ExecutedSubstitutes != 0 {
		t.Fatalf("testinput1 report mismatch: %+v", rep1)
	}
	if rep8.UnsupportedBlocks != 0 || rep8.CompileRejected != 3 || rep8.CompileInconclusive != 3 || rep8.CompiledBlocks != 74 ||
		rep8.UnsupportedSubjects != 0 || rep8.InconclusiveSubjects != 0 || rep8.ExecutedOrdinary != 2 || rep8.ExecutedDFAMatches != 0 || rep8.ExecutedSubstitutes != 0 {
		t.Fatalf("testinput8 report mismatch: %+v", rep8)
	}
	if repHeap.UnsupportedBlocks != 0 || repHeap.CompileRejected != 0 || repHeap.CompileInconclusive != 0 || repHeap.CompiledBlocks != 8 ||
		repHeap.UnsupportedSubjects != 0 || repHeap.InconclusiveSubjects != 0 || repHeap.ExecutedOrdinary != 11 || repHeap.ExecutedDFAMatches != 0 || repHeap.ExecutedSubstitutes != 1 {
		t.Fatalf("testinputheap report mismatch: %+v", repHeap)
	}

	// Assert exact per-block compilation and subject-execution outcomes across all 21 shorthand-restored
	// blocks (50 subjects) and all 4 heapframes_size-restored blocks/subjects (zero overlap).
	type wantBlock struct {
		line int
		ord  int
		sub  int
	}
	for _, wb := range []wantBlock{
		{line: 6444, ord: 1},
		{line: 6447, ord: 1},
		{line: 6450, ord: 1},
		{line: 6453, ord: 1},
		{line: 6456, ord: 1},
		{line: 6509, ord: 6},
		{line: 6703, ord: 17},
		{line: 6834, ord: 4},
		{line: 6841, ord: 4},
		{line: 7157, ord: 6},
		{line: 7166, ord: 6},
	} {
		rec, ok := rep1.BlocksByLine[wb.line]
		if !ok || rec.Outcome != blockCompiled || rec.ExecutedOrdinary != wb.ord || rec.InconclusiveSubjects != 0 || rec.UnsupportedSubjects != 0 {
			t.Fatalf("testinput1:%d record = %+v (present=%v), want compiled with ord=%d", wb.line, rec, ok, wb.ord)
		}
	}

	for _, line := range []int{20, 22, 72, 74, 76, 102, 106, 108, 110} {
		rec, ok := rep8.BlocksByLine[line]
		if !ok || rec.Outcome != blockCompiled || rec.ExecutedOrdinary != 0 || rec.InconclusiveSubjects != 0 || rec.UnsupportedSubjects != 0 {
			t.Fatalf("testinput8:%d record = %+v (present=%v), want compiled bincode/info block", line, rec, ok)
		}
	}

	for _, wb := range []wantBlock{
		{line: 7, ord: 2},          // local /x after #pattern framesize, memory
		{line: 22, ord: 1},         // subject line 23: ovector=1,heapframes_size
		{line: 25, ord: 1},         // /a/heapframes_size,framesize
		{line: 28, ord: 2},         // /a|(b){200}/g,expand,heapframes_size
		{line: 32, ord: 0, sub: 1}, // subject line 33: /(a)/replace=>$1< with cat\=heapframes_size
	} {
		rec, ok := repHeap.BlocksByLine[wb.line]
		if !ok || rec.Outcome != blockCompiled || rec.ExecutedOrdinary != wb.ord || rec.ExecutedSubstitutes != wb.sub ||
			rec.InconclusiveSubjects != 0 || rec.UnsupportedSubjects != 0 {
			t.Fatalf("testinputheap:%d record = %+v (present=%v), want compiled with ord=%d sub=%d",
				wb.line, rec, ok, wb.ord, wb.sub)
		}
	}
}

func runGrammarFuzzer(
	t *testing.T,
	seed int64,
	iterations int,
	maxExtraTerms int,
	atoms []string,
	quants []string,
	isNoQuant func(string) bool,
	condBranch string,
	scsPattern string,
	makeOpts func(*rand.Rand) uint32,
	subjects [][]byte,
) {
	t.Helper()
	rng := rand.New(rand.NewSource(seed))
	for i := 0; i < iterations; i++ {
		nTerms := 1 + rng.Intn(maxExtraTerms)
		var pat string
		hasCap := false
		for j := 0; j < nTerms; j++ {
			atom := atoms[rng.Intn(len(atoms))]
			q := ""
			if !isNoQuant(atom) {
				q = quants[rng.Intn(len(quants))]
			}
			term := atom + q
			if rng.Intn(4) == 0 {
				term = "(" + term + ")"
				hasCap = true
			} else if hasCap && rng.Intn(6) == 0 {
				switch rng.Intn(5) {
				case 0:
					term = `\1`
				case 1:
					term = condBranch
				case 2:
					term = scsPattern
				case 3:
					term = `(?1(1))`
				default:
					term = `(?1)`
				}
			}
			if j > 0 && rng.Intn(5) == 0 {
				pat += "|" + term
			} else {
				pat += term
			}
		}
		compareMatchAndMatchAll(t, []byte(pat), makeOpts(rng), nil, subjects)
	}
}

func TestGrammarDifferentialByteMode(t *testing.T) {
	atoms := []string{
		"a", "b", "c", ".", `\d`, `\w`, `\s`, `\D`, `\W`, `\S`, `\h`, `\v`, `\R`,
		`[a-c]`, `[^a-c]`, `[[:alpha:]]`, `[[:digit:]]`, `(?[[a-c]&[b-d]])`, `[a-c&&b-d]`,
		`\b`, `\B`, `^`, `$`, `\A`, `\z`, `\Z`,
		`[[:<:]]`, `[[:>:]]`, `(?=a)`, `(?!b)`, `(?*a)`, `(?<=a)`, `(?<!b)`, `(?<=a{1,2})`, `(?>a+)`, `\K`,
		`(*MARK:m)`, `(*PRUNE)`, `(*SKIP)`, `(*THEN)`, `(?(?=\d)\d|[a-c])`,
		`(?<=(*ACCEPT)(?<=a))`, `(?<!(*FAIL)(?<=a*))`,
		`(*naplb:(*F)(?:(?<=b)))`, `(?<=(*ACCEPT)((?<=a)a))`,
	}
	quants := []string{"", "*", "+", "?", "*?", "+?", "??", "*+", "++", "?+", "{1,3}", "{0,2}?"}
	subjects := [][]byte{
		[]byte(""),
		[]byte("a"),
		[]byte("ab"),
		[]byte("abc123 "),
		[]byte("aaabbbccc\n123"),
		[]byte("b\r\na_c"),
	}
	runGrammarFuzzer(
		t, 1049, 150, 4, atoms, quants,
		func(atom string) bool {
			return atom == `\b` || atom == `\B` || atom == `^` || atom == `$` || atom == `\A` || atom == `\z` || atom == `\Z` ||
				atom == `[[:<:]]` || atom == `[[:>:]]` || atom == `\K` ||
				atom == `(*MARK:m)` || atom == `(*PRUNE)` || atom == `(*SKIP)` || atom == `(*THEN)`
		},
		`(?(1)a|b)`,
		`(*scs:(1)a)`,
		func(rng *rand.Rand) uint32 {
			var opts uint32
			if rng.Intn(2) == 0 {
				opts |= pcre2c.OptCaseless
			}
			if rng.Intn(2) == 0 {
				opts |= pcre2c.OptMultiline
			}
			if rng.Intn(3) == 0 {
				opts |= pcre2c.OptDotAll
			}
			if rng.Intn(3) == 0 {
				opts |= pcre2c.OptAltExtendedClass
			}
			return opts
		},
		subjects,
	)
}

func TestDifferentialParityUTFAndUCPMode(t *testing.T) {
	subjects := [][]byte{
		[]byte(""),
		[]byte("Hello 123"),
		[]byte("Привет мир 123"),
		[]byte("Αθήνα 2026"),
		[]byte("café_١٢٣"),
		[]byte("e\u0301x\r\ny"),
		[]byte("kK\u212A"),
		[]byte("iI\u0130\u0131"),
		[]byte("HelloΩ"),
		[]byte("1\u0661"),
		[]byte("\u0640"),
		[]byte("ss\u00df\u1e9e"),
	}

	patterns := []struct {
		pat  string
		opts uint32
	}{
		{`^\p{Lu}\p{Ll}+`, pcre2c.OptUTF},
		{`(?i)^\p{Lu}+`, pcre2c.OptUTF},
		{`\p{sc=Greek}+`, pcre2c.OptUTF},
		{`\p{scx=Arabic}+`, pcre2c.OptUTF},
		{`\p{sc=Arabic}+`, pcre2c.OptUTF},
		{`\P{Nd}+`, pcre2c.OptUTF},
		{`\p{Xan}+`, pcre2c.OptUTF},
		{`\p{Xwd}+`, pcre2c.OptUTF},
		{`\p{Xsp}+`, pcre2c.OptUTF},
		{`\p{Xps}+`, pcre2c.OptUTF},
		{`\p{Xuc}+`, pcre2c.OptUTF},
		{`^\w+$`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`^\w+$`, pcre2c.OptUTF},
		{`\b\w+\b`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`[[:alpha:]]+`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`[[:digit:]]+`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`[[:alnum:]]+`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`(?aW)^\w+$`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`(?aD)\d+`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`(?aS)\s+`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`(?aP)[[:alpha:]]+`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`\X`, pcre2c.OptUTF},
		{`\X+`, pcre2c.OptUTF},
		{`(*sr:.+)`, pcre2c.OptUTF},
		{`(*asr:.+)`, pcre2c.OptUTF},
		{`(?i)^k+$`, pcre2c.OptUTF},
		{`(?i)(?r)^k+$`, pcre2c.OptUTF},
		{`(?i)[a-z]+`, pcre2c.OptUTF},
		{`(?i)(?r)[a-z]+`, pcre2c.OptUTF},
		{`[\p{L}\p{Nd}_]+`, pcre2c.OptUTF},
		{`[^\P{L}]+`, pcre2c.OptUTF},
		{`[\x{0100}-\x{04ff}]+`, pcre2c.OptUTF},
		{`\N{U+03A9}`, pcre2c.OptUTF},
		// UTF/UCP lookarounds, atomic groups, backreferences, and \K:
		{`(?<=Привет )\p{L}+`, pcre2c.OptUTF},
		{`(?<=\p{L}{1,6})\s+\d+`, pcre2c.OptUTF},
		{`[[:<:]]\w+[[:>:]]`, pcre2c.OptUTF | pcre2c.OptUCP},
		{`(?i)(\p{L}+)\s*\1`, pcre2c.OptUTF},
		{`(?i)(\x{212a})\1`, pcre2c.OptUTF},
		{`\p{Greek}+\K\s+\d+`, pcre2c.OptUTF},
		{`(?<=\C)a`, pcre2c.OptUTF},
		// UTF/UCP recursion, subroutines, conditionals, and verbs:
		{`(?(DEFINE)(?<w>\p{L}+))(?&w)\s+(?&w)`, pcre2c.OptUTF},
		{`(\p{Lu})?(?(1)\p{Ll}+|\d+)`, pcre2c.OptUTF},
		{`\p{L}+(*MARK:word)\s+\d+`, pcre2c.OptUTF},
		{`\p{L}+(*PRUNE)\d+|\p{L}+`, pcre2c.OptUTF},
		{`\p{L}+(*SKIP)\d+|\p{L}+`, pcre2c.OptUTF},
		{`\p{L}+(*THEN)\d+|\p{L}+`, pcre2c.OptUTF},
		{`(?[[\p{L}]&![A-Z]])+`, pcre2c.OptUTF},
		{`[\p{L}--[A-Z]]+`, pcre2c.OptUTF | pcre2c.OptAltExtendedClass},
		{`(\p{L}+)(*scs:(1)^\p{Lu})`, pcre2c.OptUTF},
	}

	for _, tc := range patterns {
		compareMatchAndMatchAll(t, []byte(tc.pat), tc.opts, nil, subjects)
	}
}

func TestUpstreamTestInput2Corpus(t *testing.T) {
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput2", 2220, 2240, 0)
}

func TestUpstreamTestInput4Corpus(t *testing.T) {
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput4", 600, 1500, 0)
	rep5 := runUpstreamTestInputCorpusWithReport(t, "internal/pcre2c/.pcre2/testdata/testinput5", 750, 1400, 0)
	rep7 := runUpstreamTestInputCorpusWithReport(t, "internal/pcre2c/.pcre2/testdata/testinput7", 460, 1020, 920)
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput10", 180, 270, 0)
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput14", 6, 6, 6)
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput22", 5, 5, 0)
	rep25 := runUpstreamTestInputCorpusWithReport(t, "internal/pcre2c/.pcre2/testdata/testinput25", 1, 0, 0)
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput26", 100, 250, 0)
	runUpstreamTestInputCorpus(t, "internal/pcre2c/.pcre2/testdata/testinput27", 65, 120, 0)

	if rec5, ok := rep5.BlocksByLine[2702]; !ok || rec5.Outcome != blockCompiled || rec5.ExecutedOrdinary != 1 {
		t.Fatalf("testinput5:2702 (ascii_all) = %+v (present=%v), want compiled with ord=1", rec5, ok)
	}
	for _, line := range []int{2219, 2614, 2642} {
		if rec7, ok := rep7.BlocksByLine[line]; !ok || rec7.Outcome != blockCompiled || (rec7.ExecutedOrdinary+rec7.ExecutedDFAMatches) == 0 {
			t.Fatalf("testinput7:%d ('r'/'a' shorthand) = %+v (present=%v), want compiled and executed", line, rec7, ok)
		}
	}
	if rep25.TotalBlocks != 2 || rep25.CompiledBlocks != 1 || rep25.CompileInconclusive != 1 || rep25.UnsupportedBlocks != 0 || rep25.FailedBlocks != 0 {
		t.Fatalf("testinput25 report = %+v, want 1 compiled + 1 C link-size inconclusive", rep25)
	}
}

func TestGrammarDifferentialUTFAndUCPMode(t *testing.T) {
	atoms := []string{
		"a", "é", "Ω", ".", `\d`, `\w`, `\s`, `\D`, `\W`, `\S`, `\X`,
		`\p{L}`, `\p{Lu}`, `\p{Ll}`, `\p{Nd}`, `\P{Nd}`, `\p{Latin}`,
		`[a-z\p{Nd}]`, `[^\p{Lu}]`, `[[:alpha:]]`, `(?[[\p{L}]&![A-Z]])`, `\b`, `\B`, `^`, `$`,
		`(*sr:\w+)`, `(*asr:\w+)`,
		`[[:<:]]`, `[[:>:]]`, `(?=\p{L})`, `(?!\d)`, `(?<=é)`, `(?<=\p{L}{1,2})`, `(?>\w+)`, `\K`,
		`(*MARK:u)`, `(*PRUNE)`, `(*SKIP)`, `(*THEN)`, `(?(?=\p{L})\p{L}|\d)`,
		`(?<=(*ACCEPT)(?<=é))`, `(?<!(*FAIL)(?<=\p{L}*))`,
		`(*naplb:(*F)((?<=Ω)))`,
	}
	quants := []string{"", "*", "+", "?", "*?", "+?", "??", "*+", "++", "?+", "{1,2}"}
	subjects := [][]byte{
		[]byte(""),
		[]byte("a"),
		[]byte("éΩ"),
		[]byte("abc123 Привет"),
		[]byte("e\u0301\r\nΑθήνα"),
		[]byte("café_١٢٣"),
	}
	runGrammarFuzzer(
		t, 2049, 120, 3, atoms, quants,
		func(atom string) bool {
			return atom == `\b` || atom == `\B` || atom == `^` || atom == `$` || atom == `(*sr:\w+)` || atom == `(*asr:\w+)` ||
				atom == `[[:<:]]` || atom == `[[:>:]]` || atom == `\K` ||
				atom == `(*MARK:u)` || atom == `(*PRUNE)` || atom == `(*SKIP)` || atom == `(*THEN)`
		},
		`(?(1)é|Ω)`,
		`(*scs:(1)\p{L})`,
		func(rng *rand.Rand) uint32 {
			opts := pcre2c.OptUTF
			if rng.Intn(2) == 0 {
				opts |= pcre2c.OptUCP
			}
			if rng.Intn(2) == 0 {
				opts |= pcre2c.OptCaseless
			}
			if rng.Intn(2) == 0 {
				opts |= pcre2c.OptMultiline
			}
			if rng.Intn(3) == 0 {
				opts |= pcre2c.OptAltExtendedClass
			}
			return opts
		},
		subjects,
	)
}

func TestForcedStrategiesDifferentialParity(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	subjects := [][]byte{
		[]byte(""),
		[]byte("hello world"),
		[]byte("HELLO WORLD"),
		[]byte("xxx foo123bar yyy foo456bar"),
		[]byte("999needleabc 111needle"),
		[]byte("first\nline123\r\nline456"),
		[]byte("\r\n"),
		[]byte("\r\na"),
		[]byte("baa babaa abc bac Ωa aΩ"),
		[]byte("Привет мир 2026 αβγ123"),
		[]byte("prefix a+b*c suffix"),
	}

	type strategyCase struct {
		pat           string
		opts          uint32
		expectLiteral bool
		expectPrefilt bool
		expectUnaccel bool
	}

	cases := []strategyCase{
		// Pure literal patterns: all 4 modes (Auto, VM, PrefilterVM, Literal) eligible.
		{pat: `hello`, opts: 0, expectLiteral: true, expectPrefilt: true, expectUnaccel: true},
		{pat: `(?i)world`, opts: 0, expectLiteral: true, expectPrefilt: true, expectUnaccel: true},
		{pat: `Привет`, opts: pcre2c.OptUTF, expectLiteral: true, expectPrefilt: true, expectUnaccel: true},
		{pat: `a+b*c`, opts: pcre2c.OptLiteral, expectLiteral: true, expectPrefilt: true, expectUnaccel: true},

		// Prefilter-eligible non-literal patterns: Auto, VM, PrefilterVM eligible; Literal declines.
		{pat: `foo([0-9]+)bar`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `[0-9]+needle([a-z]*)`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `.*world`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(?m)^line[0-9]+`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `[abc]+[0-9]+`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `α+[0-9]+`, opts: pcre2c.OptUTF, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(?:ba+)+a`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(?:ba+){2}a`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(?:a|ab)+c`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(?:ba??)+c`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*UTF)(*sr:aΩ)`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*UTF)(?s)(*sr:.*a)`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*UTF)(*sr:.*[ab])`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*CRLF).*.`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*CRLF).a`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*CRLF)[^\r]a`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*CRLF).{1,2}a`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*CRLF)[^\r-]`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*CRLF)[^\r-\Q\E]`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*ANYCRLF)(?m)^.`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*ANYCRLF)(?m)^\n`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: false},
		{pat: `(*ANYCRLF)(?m)\r^\n`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*ANY)(?m)\r^\n`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(*ANYCRLF).*\n`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: false},
		{pat: `(*CRLF)\n`, opts: 0, expectLiteral: true, expectPrefilt: true, expectUnaccel: true},
		{pat: `(?<=foo)([0-9]+)(?=bar)`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(?>foo[0-9]+)bar`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(foo)\d+\1`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `foo\K[0-9]+bar`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `(?!.bcd).*`, opts: 0, expectLiteral: false, expectPrefilt: false, expectUnaccel: true},
		{pat: `(?(DEFINE)([0-9]+))foo(?1)bar`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: false},
		{pat: `((?1))abc`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: false},
		{pat: `(*ANYCRLF)(?m)^[\r\n]`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: false},
		{pat: `foo([0-9]+)?(?(1)bar|baz)`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `foo(*PRUNE)[0-9]+bar|foobar`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: true},
		{pat: `foo(*MARK:m)[0-9]+bar`, opts: 0, expectLiteral: false, expectPrefilt: true, expectUnaccel: false},

		// Unaccelerated-only patterns: Auto, VM eligible; PrefilterVM and Literal decline.
		{pat: `a*`, opts: 0, expectLiteral: false, expectPrefilt: false, expectUnaccel: true},
		{pat: `foo([0-9]+)bar`, opts: pcre2c.OptNoStartOptimize, expectLiteral: false, expectPrefilt: false, expectUnaccel: true},
		{pat: `(*ANYCRLF).*\n`, opts: pcre2c.OptNoStartOptimize, expectLiteral: false, expectPrefilt: false, expectUnaccel: true},
	}

	for _, tc := range cases {
		compareMatchAndMatchAll(t, []byte(tc.pat), tc.opts, nil, subjects)

		goPat, err := pcre.Compile(ctx, cpol, tc.pat, goCompileConfigFromC(tc.opts, 0, 0, 0, pcre.NoInt(), pcre.NoUint32(), nil))
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}

		checkEligibility := func(mode strategy.Mode, wantEligible bool) {
			mCtx := strategy.WithForced(ctx, mode)
			_, _, err := goPat.FindBytes(mCtx, epol, subjects[1], pcre.MatchConfig{})
			if wantEligible {
				if err != nil {
					t.Fatalf("pattern %q mode=%v: expected eligible, got err=%v", tc.pat, mode, err)
				}
			} else {
				if !errors.Is(err, strategy.ErrInapplicable) {
					t.Fatalf("pattern %q mode=%v: expected ErrInapplicable, got err=%v", tc.pat, mode, err)
				}
			}
		}

		checkEligibility(strategy.Auto, true)
		checkEligibility(strategy.VM, tc.expectUnaccel)
		checkEligibility(strategy.PrefilterVM, tc.expectPrefilt)
		checkEligibility(strategy.Literal, tc.expectLiteral)
	}

	// Verify match-time options that forbid literal / prefilter strategies decline explicitly.
	litPat, err := pcre.Compile(ctx, cpol, `hello`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(hello) failed: %v", err)
	}
	for _, mcfg := range []pcre.MatchConfig{{NotEmpty: true}, {NotEmptyAtStart: true}} {
		_, _, err := litPat.Find(strategy.WithForced(ctx, strategy.Literal), epol, "hello world", mcfg)
		if !errors.Is(err, strategy.ErrInapplicable) {
			t.Fatalf("mode=Literal with cfg=%+v: expected ErrInapplicable, got %v", mcfg, err)
		}
	}
	for _, pmode := range []pcre.PartialMode{pcre.PartialSoft, pcre.PartialHard} {
		for _, smode := range []strategy.Mode{strategy.Literal, strategy.PrefilterVM} {
			_, err := litPat.FindPartial(strategy.WithForced(ctx, smode), epol, "hel", pcre.PartialMatchConfig{Mode: pmode})
			if !errors.Is(err, strategy.ErrInapplicable) {
				t.Fatalf("FindPartial(%v) with strategy %v: expected ErrInapplicable, got %v", pmode, smode, err)
			}
		}
	}
}

func TestPartialMatchAndSubstituteDifferentialParity(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	// 1. Partial matching differential parity (PartialSoft and PartialHard).
	partialPatterns := []struct {
		pat  string
		opts uint32
		nl   pcre.NewlineMode
	}{
		{pat: `abc|ab`, opts: 0},
		{pat: `ab|abc`, opts: 0},
		{pat: `(?<=foo)bar`, opts: 0},
		{pat: `(?<=foo|ba)z`, opts: 0},
		{pat: `foo\Kbar`, opts: 0},
		{pat: `\bfoo\b`, opts: 0},
		{pat: `\Bfoo\B`, opts: 0},
		{pat: `foo$`, opts: 0},
		{pat: `(?m)foo$`, opts: 0},
		{pat: `foo\Z`, opts: 0},
		{pat: `foo\z`, opts: 0},
		{pat: `foo.`, opts: 0, nl: pcre.NewlineCRLF},
		{pat: `foo.+`, opts: 0, nl: pcre.NewlineCRLF},
		{pat: `foo$`, opts: 0, nl: pcre.NewlineCRLF},
		{pat: `(?m)foo$`, opts: 0, nl: pcre.NewlineCRLF},
		{pat: `foo\Z`, opts: 0, nl: pcre.NewlineCRLF},
		{pat: `foo\R`, opts: 0},
		{pat: `\R`, opts: 0},
		{pat: `\R?`, opts: 0},
		{pat: `\R+`, opts: 0},
		{pat: `\R+?`, opts: 0},
		{pat: `\R{1}`, opts: 0},
		{pat: `\R{1,2}`, opts: 0},
		{pat: `\R{2}`, opts: 0},
		{pat: `(foo)\1`, opts: 0},
		{pat: `(?i)(foo)\1`, opts: 0},
		{pat: `a+?b`, opts: 0},
		{pat: `a*b`, opts: 0},
		{pat: `\X\X`, opts: pcre2c.OptUTF},
		{pat: `(?<=Привет)мир`, opts: pcre2c.OptUTF},
	}
	partialSubjects := [][]byte{
		[]byte(""),
		[]byte("\r"),
		[]byte("\r\n"),
		[]byte("a"),
		[]byte("ab"),
		[]byte("abc"),
		[]byte("xxfoo"),
		[]byte("xxfoob"),
		[]byte("xxfooba"),
		[]byte("xxfoobar"),
		[]byte("foo"),
		[]byte("foo "),
		[]byte("foo\r"),
		[]byte("foo\r\n"),
		[]byte("foofoo"),
		[]byte("foofo"),
		[]byte("aaa"),
		[]byte("aaab"),
		[]byte("e\u0301"),
		[]byte("Приветм"),
		[]byte("Приветмир"),
	}

	for _, tc := range partialPatterns {
		cOpts := tc.opts
		cNL := uint32(0)
		if tc.nl == pcre.NewlineCRLF {
			cNL = pcre2c.NewlineCRLF
		}
		goPat, err := pcre.Compile(ctx, cpol, tc.pat, goCompileConfigFromC(tc.opts, 0, tc.nl, 0, pcre.NoInt(), pcre.NoUint32(), nil))
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		cPat, err := pcre2c.Compile([]byte(tc.pat), pcre2c.CompileConfig{Options: cOpts, Newline: cNL})
		if err != nil {
			t.Fatalf("pcre2c.Compile(%q) failed: %v", tc.pat, err)
		}

		for _, subj := range partialSubjects {
			for _, pmode := range []pcre.PartialMode{pcre.PartialSoft, pcre.PartialHard} {
				cMatchOpt := pcre2c.OptPartialSoft
				if pmode == pcre.PartialHard {
					cMatchOpt = pcre2c.OptPartialHard
				}
				goRes, err := goPat.FindPartialBytes(ctx, epol, subj, pcre.PartialMatchConfig{Mode: pmode})
				if err != nil {
					t.Fatalf("FindPartialBytes(%q, %q, mode=%v) failed: %v", tc.pat, subj, pmode, err)
				}
				cPCfg := pcre2c.MatchConfig{Options: cMatchOpt}
				cRes, usedJIT := resolvePartialOracleResult(goRes, false, nil, cPat.Match(subj, cPCfg), cPat, subj, cPCfg)
				checkPartialMatchOutcome(t, fmt.Sprintf("pat=%q subj=%q mode=%v", tc.pat, subj, pmode), goRes, cRes, cPat, usedJIT)
			}
		}
		cPat.Close()
	}

	// 2. SubstituteBytes differential parity against pcre2_substitute_8.
	type subCase struct {
		pat      string
		compOpts uint32
		subj     string
		repl     string
		cSubOpts uint32
	}
	subCases := []subCase{
		{
			pat:      `(?<k>[a-z]+)=(?<v>[0-9]+)(*MARK:kv)`,
			compOpts: 0,
			subj:     "a=1 b=22 c=333",
			repl:     "$<v>:${k}:$$:$&:$0:$+:$`:$':$_:$*MARK:${*MARK}",
			cSubOpts: 0,
		},
		{
			pat:      `(?<k>[a-z]+)=(?<v>[0-9]+)(*MARK:kv)`,
			compOpts: 0,
			subj:     "a=1 b=22 c=333",
			repl:     "[${k}->${v}]",
			cSubOpts: pcre2c.OptSubstituteGlobal,
		},
		{
			pat:      `(?<k>[a-z]+)=(?<v>[0-9]+)`,
			compOpts: 0,
			subj:     "a=1 b=22",
			repl:     "[${k}->${v}]",
			cSubOpts: pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteReplacementOnly,
		},
		{
			pat:      `(?<k>[a-z]+)=(?<v>[0-9]+)`,
			compOpts: 0,
			subj:     "a=1",
			repl:     "$1 $$ ${k} \\Ufoo",
			cSubOpts: pcre2c.OptSubstituteLiteral,
		},
		{
			pat:      `(?<a>foo)|(?<b>bar)`,
			compOpts: 0,
			subj:     "foo bar",
			repl:     "${a:+A=${a}:B=${b:-\\U$0\\E}}",
			cSubOpts: pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended,
		},
		{
			pat:      `([a-z]+)-([A-Z]+)`,
			compOpts: 0,
			subj:     "hello-WORLD",
			repl:     `\u$1-\l$2|\U$1\E-\L$2\E|\U$1\L$2\E|\n\t\x41\o{102}`,
			cSubOpts: pcre2c.OptSubstituteExtended,
		},
		{
			pat:      `(a)(b)?`,
			compOpts: 0,
			subj:     "a",
			repl:     "[$1:$2:$9:${unknown}]",
			cSubOpts: pcre2c.OptSubstituteUnsetEmpty | pcre2c.OptSubstituteUnknownUnset,
		},
		{
			pat:      `(\p{Ll}+)-(\p{Lu}+)`,
			compOpts: pcre2c.OptUTF | pcre2c.OptUCP,
			subj:     "привет-МИР",
			repl:     `\u$1-\l$2|\U$1\E-\L$2\E|\u\L$2\E|\L\u$2\E|\l\U$1\E|\U\l$1\E|\N{U+0041}|\uǅ\Lǅ\E|\Uǅ\E`,
			cSubOpts: pcre2c.OptSubstituteExtended,
		},
		{
			pat:      `(a)?(b)`,
			compOpts: 0,
			subj:     "b",
			repl:     `${1:+$1:fallback}:${2:+\x{ 41 }\o{ 102 }\c}\c:\b\2\g<2>\g<0>}`,
			cSubOpts: pcre2c.OptSubstituteExtended,
		},
		{
			pat:      `(a)?(b)`,
			compOpts: 0,
			subj:     "ab",
			repl:     `${1:+yes:$9}:${1:+\Q:}$1\E:no}`,
			cSubOpts: pcre2c.OptSubstituteExtended,
		},
	}

	for _, sc := range subCases {
		goPat, err := pcre.Compile(ctx, cpol, sc.pat, goCompileConfigFromC(sc.compOpts, 0, 0, 0, pcre.NoInt(), pcre.NoUint32(), nil))
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", sc.pat, err)
		}
		cPat, err := pcre2c.Compile([]byte(sc.pat), pcre2c.CompileConfig{Options: sc.compOpts})
		if err != nil {
			t.Fatalf("pcre2c.Compile(%q) failed: %v", sc.pat, err)
		}
		goOut, goCount, err := goPat.SubstituteBytes(ctx, epol, []byte(sc.subj), []byte(sc.repl), goSubstituteConfigFromC(sc.cSubOpts, 0, 0, pcre.NoInt(), nil, nil))
		if err != nil {
			t.Fatalf("SubstituteBytes(%q, %q, %q) failed: %v", sc.pat, sc.subj, sc.repl, err)
		}
		cRes := cPat.Substitute([]byte(sc.subj), []byte(sc.repl), pcre2c.SubstituteConfig{
			MatchConfig: pcre2c.MatchConfig{Options: sc.cSubOpts},
		})
		if goCount != cRes.Count || !bytes.Equal(goOut, cRes.Output) {
			t.Fatalf("Substitute(%q, %q, %q): Go=(%d, %q) vs C=(%d, %q, err=%d)",
				sc.pat, sc.subj, sc.repl, goCount, goOut, cRes.Count, cRes.Output, cRes.ErrorCode)
		}
		cPat.Close()
	}

	// Per-match \Q...\E literal-mode reset in SubstituteGlobal | SubstituteExtended
	// (REQ-compat-target / REQ-match-substitute): cross-checked against per-match C oracle.
	perMatchLiteralCases := []struct {
		name     string
		pat      string
		compOpts uint32
		subj     string
		repl     string
		cSubOpts uint32
	}{
		{
			name:     "closed-Q-E-global",
			pat:      `(.)`,
			compOpts: 0,
			subj:     "xy",
			repl:     `[$1\Q$1\E]`,
			cSubOpts: pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended,
		},
		{
			name:     "unclosed-Q-global-replacement-only",
			pat:      ``,
			compOpts: pcre2c.OptUTF | pcre2c.OptUCP | pcre2c.OptNoUTFCheck,
			subj:     "0",
			repl:     `\Q`,
			cSubOpts: pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended | pcre2c.OptSubstituteReplacementOnly,
		},
		{
			name:     "unclosed-Q-conditional-unset-on-second-match",
			pat:      `(a)?(b)?`,
			compOpts: 0,
			subj:     "a",
			repl:     `${1:+\Q:}$2`,
			cSubOpts: pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended,
		},
		{
			name:     "unclosed-Q-conditional-skip-unknown-on-second-match",
			pat:      `(a)|b`,
			compOpts: 0,
			subj:     "bb",
			repl:     `${1:+\E$99:\Q}`,
			cSubOpts: pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended,
		},
	}
	for _, tc := range perMatchLiteralCases {
		goPat, err := pcre.Compile(ctx, cpol, tc.pat, goCompileConfigFromC(tc.compOpts, 0, 0, 0, pcre.NoInt(), pcre.NoUint32(), nil))
		if err != nil {
			t.Fatalf("%s: Compile(%q) failed: %v", tc.name, tc.pat, err)
		}
		cPat, err := pcre2c.Compile([]byte(tc.pat), pcre2c.CompileConfig{Options: tc.compOpts})
		if err != nil {
			t.Fatalf("%s: pcre2c.Compile(%q) failed: %v", tc.name, tc.pat, err)
		}
		runAndCompareDifferentialSubstitute(
			t,
			ctx,
			epol,
			tc.name,
			goPat,
			cPat,
			[]byte(tc.subj),
			[]byte(tc.repl),
			testinput.SubjectConfig{SubstituteCallout: true},
			0,
			pcre.OptInt{},
			tc.cSubOpts,
			0,
			tc.cSubOpts,
		)
		cPat.Close()
	}

	// 3. UTF replacement-name grammar parity against pcre2_substitute_8:
	// all 10 targeted option/template combinations plus Unicode category, leading-Nd,
	// length-boundary, UTF/UCP orthogonality, and byte/custom-table controls.
	utfNameTemplates := []string{
		"$a\u0301",
		"$a\u203f",
		"$\u07ad",
		"${a\u0301}",
		"\\g<a\u0301>",
		"$a\u2160",
		"$a\u00b2",
		"$a\u0903",
		"$a\u20dd",
		"$a\u2040",
		"$a\ufe33",
		"$\u2160",
		"$\u00b2",
		"$<a\u0301>",
		"$<a\u203f>",
		"${a\u2160:+yes:no}",
		"$\u0661",
		"${\u0661}",
		"$<1a>",
		"\\g<\u0661>",
		"$*a\u0301",
		"${" + strings.Repeat("α", 64) + "}",
		"${" + strings.Repeat("α", 64) + "a}",
		"\\g<" + strings.Repeat("α", 65) + ">",
	}
	utfSubOptPairs := []struct {
		name string
		cOpt uint32
	}{
		{
			name: "extended",
			cOpt: pcre2c.OptSubstituteExtended,
		},
		{
			name: "extended-unknown-unset-empty",
			cOpt: pcre2c.OptSubstituteExtended | pcre2c.OptSubstituteUnknownUnset | pcre2c.OptSubstituteUnsetEmpty,
		},
	}
	for _, compOpts := range []uint32{pcre2c.OptUTF, pcre2c.OptUTF | pcre2c.OptUCP} {
		goPat, err := pcre.Compile(ctx, cpol, `(?<a>a)`, goCompileConfigFromC(compOpts, 0, 0, 0, pcre.NoInt(), pcre.NoUint32(), nil))
		if err != nil {
			t.Fatalf("Compile((?<a>a), 0x%x) failed: %v", compOpts, err)
		}
		cPat, err := pcre2c.Compile([]byte(`(?<a>a)`), pcre2c.CompileConfig{Options: compOpts})
		if err != nil {
			t.Fatalf("pcre2c.Compile((?<a>a), 0x%x) failed: %v", compOpts, err)
		}
		for _, op := range utfSubOptPairs {
			for _, repl := range utfNameTemplates {
				label := fmt.Sprintf("utf-name-grammar/comp=0x%x/%s/repl=%q", compOpts, op.name, repl)
				runAndCompareDifferentialSubstitute(
					t, ctx, epol, label, goPat, cPat,
					[]byte("a"), []byte(repl),
					testinput.SubjectConfig{}, 0, pcre.OptInt{},
					op.cOpt, 0, op.cOpt,
				)
			}
		}
		cPat.Close()
	}

	// Valid UTF group definitions across L (Lu, Ll, Lt, Lm, Lo), Nd, and '_' vs trailing Mn/Nl/No/Pc.
	utfValidGoPat, err := pcre.Compile(ctx, cpol, `(?<Ωαǅʰא_9١>a)(?<_u>b)?`, pcre.CompileConfig{UTF: true})
	if err != nil {
		t.Fatalf("Compile(utfValidGoPat) failed: %v", err)
	}
	utfValidCPat, err := pcre2c.Compile([]byte(`(?<Ωαǅʰא_9١>a)(?<_u>b)?`), pcre2c.CompileConfig{Options: pcre2c.OptUTF})
	if err != nil {
		t.Fatalf("pcre2c.Compile(utfValidCPat) failed: %v", err)
	}
	for _, repl := range []string{
		"$Ωαǅʰא_9١\u0301:${Ωαǅʰא_9١}:$<Ωαǅʰא_9١>:\\g<Ωαǅʰא_9١>:${_u:-d\u203f}",
		"$Ωαǅʰא_9١\u2160|$Ωαǅʰא_9١\u00b2",
	} {
		runAndCompareDifferentialSubstitute(
			t, ctx, epol, fmt.Sprintf("utf-valid-defined/%q", repl),
			utfValidGoPat, utfValidCPat, []byte("a"), []byte(repl),
			testinput.SubjectConfig{}, 0, pcre.OptInt{},
			pcre2c.OptSubstituteExtended, 0, pcre2c.OptSubstituteExtended,
		)
	}
	utfValidCPat.Close()

	// Non-UTF custom character table control (including OptUCP without OptUTF).
	tblSpec := pcre.DefaultTableSpec()
	tblSpec.Lower[0xC9] = 0xE9
	tblSpec.Upper[0xC9] = 0xC9
	tblSpec.Props[0xC9] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	tblSpec.Lower[0xE9] = 0xE9
	tblSpec.Upper[0xE9] = 0xC9
	tblSpec.Props[0xE9] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}
	customTbl, err := pcre.NewTables(tblSpec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}
	cCustomBin := tablebin.Encode(customTbl)
	for _, byteOpts := range []uint32{0, pcre2c.OptUCP} {
		goBytePat, err := pcre.CompileBytes(ctx, cpol, []byte("(?<\xe9>a)"), goCompileConfigFromC(byteOpts, 0, 0, 0, pcre.NoInt(), pcre.NoUint32(), customTbl))
		if err != nil {
			t.Fatalf("CompileBytes(customTbl, 0x%x) failed: %v", byteOpts, err)
		}
		cBytePat, err := pcre2c.Compile([]byte("(?<\xe9>a)"), pcre2c.CompileConfig{
			Options: byteOpts,
			Tables:  &cCustomBin,
		})
		if err != nil {
			t.Fatalf("pcre2c.Compile(customTbl, 0x%x) failed: %v", byteOpts, err)
		}
		for _, repl := range [][]byte{
			[]byte("$\xe9\xfe"),
			[]byte("${\xe9}"),
			[]byte("$<\xe9>"),
			[]byte("\\g<\xe9>"),
			[]byte("$\xfe"),
		} {
			for _, op := range utfSubOptPairs {
				runAndCompareDifferentialSubstitute(
					t, ctx, epol, fmt.Sprintf("custom-table-byte/opts=0x%x/%s/%x", byteOpts, op.name, repl),
					goBytePat, cBytePat, []byte("a"), repl,
					testinput.SubjectConfig{}, 0, pcre.OptInt{},
					op.cOpt, 0, op.cOpt,
				)
			}
		}
		cBytePat.Close()
	}

	// Perl-style octal fallback vs backreference overflow in pcre2_substitute_8.
	for _, xopt := range []struct {
		name string
		cEx  uint32
		utf  bool
	}{
		{name: "byte-perl", cEx: 0, utf: false},
		{name: "utf-perl", cEx: 0, utf: true},
		{name: "byte-python-octal", cEx: pcre2c.ExtraPythonOctal, utf: false},
	} {
		var cComp uint32
		if xopt.utf {
			cComp = pcre2c.OptUTF
		}
		goOctPat, err := pcre.Compile(ctx, cpol, `0`, goCompileConfigFromC(cComp, xopt.cEx, 0, 0, pcre.NoInt(), pcre.NoUint32(), nil))
		if err != nil {
			t.Fatalf("Compile(0, %s) failed: %v", xopt.name, err)
		}
		cOctPat, err := pcre2c.Compile([]byte(`0`), pcre2c.CompileConfig{Options: cComp, ExtraOptions: xopt.cEx})
		if err != nil {
			t.Fatalf("pcre2c.Compile(0, %s) failed: %v", xopt.name, err)
		}
		for _, repl := range []string{`\100000`, `\180000`, `\700000`, `\800000`, `\900000`, `\g<70000>`} {
			runAndCompareDifferentialSubstitute(
				t, ctx, epol, fmt.Sprintf("octal-overflow/%s/%s", xopt.name, repl),
				goOctPat, cOctPat, []byte("0"), []byte(repl),
				testinput.SubjectConfig{}, 0, pcre.OptInt{},
				pcre2c.OptSubstituteExtended, 0, pcre2c.OptSubstituteExtended,
			)
		}
		cOctPat.Close()
	}

	// Conditional-branch-end \u\L and \l\U lookahead boundaries and conditional \g<number> overflow.
	goCasePat, err := pcre.Compile(ctx, cpol, `(a)(BC|bc)`, pcre.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(goCasePat) failed: %v", err)
	}
	cCasePat, err := pcre2c.Compile([]byte(`(a)(BC|bc)`), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("pcre2c.Compile(cCasePat) failed: %v", err)
	}
	for _, subj := range []string{"aBC", "abc"} {
		for _, repl := range []string{
			`${1:+\u\L}$2`,
			`${1:+\u\Lx}$2`,
			`${1:+\l\U}$2`,
			`${1:+\l\UX}$2`,
			`${1:+\g<70000>}`,
		} {
			runAndCompareDifferentialSubstitute(
				t, ctx, epol, fmt.Sprintf("cond-case-g-overflow/%s/%s", subj, repl),
				goCasePat, cCasePat, []byte(subj), []byte(repl),
				testinput.SubjectConfig{}, 0, pcre.OptInt{},
				pcre2c.OptSubstituteExtended, 0, pcre2c.OptSubstituteExtended,
			)
		}
	}
	cCasePat.Close()
}

func TestCompilerTwoPassLimitsAndDFARepeatsDifferentialParity(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	// 1. Multi-fault Pass-1 vs Pass-2 compile error code and exact byte offset parity.
	type errCase struct {
		pat   string
		opts  uint32
		xopts uint32
	}
	errCases := []errCase{
		{pat: `\`},
		{pat: `\q(`},
		{pat: `\x{zz}(`},
		{pat: `\x{4)`},
		{pat: `\o{4)`},
		{pat: `\N{U+4)`, opts: pcre2c.OptUTF},
		{pat: `\N{foo}(`, opts: pcre2c.OptUTF},
		{pat: `\N{99999}(`, opts: pcre2c.OptUTF},
		{pat: `[\q](`},
		{pat: `[]-A](`},
		{pat: `[\p{bogus}](`, opts: pcre2c.OptUTF},
		{pat: `[\p{bogus}](`, opts: pcre2c.OptUTF, xopts: pcre2c.ExtraBadEscapeIsLiteral},
		{pat: `*(`},
		{pat: `a{5,3}(`},
		{pat: `(*`},
		{pat: `(*)`},
		{pat: `(*BOGUS`},
		{pat: `(?(?=a)+b)`},
		{pat: `^\Q\E+`},
		{pat: "(?폪", opts: pcre2c.OptUTF},
		{pat: "(?폪", opts: pcre2c.OptUTF | pcre2c.OptMatchInvalidUTF},
		{pat: "(?-폪", opts: pcre2c.OptUTF},
		{pat: "(?C폪)"},
		{pat: "(?C폪)", opts: pcre2c.OptUTF},
		{pat: string(bytes.Repeat([]byte("(?<=a)"), 2002))},
		{pat: string(bytes.Repeat([]byte("(*plb:a)"), 2002))},
		{pat: `\g{-1}`},
		{pat: `\g{-2}`},
		{pat: `(a)\g{-2}`},
		{pat: `\g{ -1 }`},
		{pat: `\g{-0}`},
		{pat: `\g{70000}`},
		{pat: `\g<-1>`},
		{pat: `\g'-1'`},
		{pat: `\g-1`},
		{pat: `\g{0}`},
		{pat: `\g{2}`},
		{pat: `\g{name}`},
		{pat: "αβ  \\g{-1}", opts: pcre2c.OptUTF | pcre2c.OptExtended},
		{pat: `(?(1)a|b)`},
		{pat: `(?(2)a|b)`},
		{pat: `(?(+1)a|b)`},
		{pat: `(a)(?(2)a|b)`},
		{pat: `(?(12)a|b)`},
		{pat: `(?(+12)a|b)`},
		{pat: `(?(-1)a|b)`},
		{pat: `(?(<name>)a|b)`},
		{pat: `(?(name)a|b)`},
		{pat: `(?(R2)a|b)`},
		{pat: `(?(R&name)a|b)`},
		{pat: "αβ  (?(+1)a|b)", opts: pcre2c.OptUTF | pcre2c.OptExtended},
		{pat: `(?=\K\1)`},
		{pat: `(?=\1\K)`},
		{pat: `(?=\K\g{name})`},
		{pat: `(?=\g{name}\K)`},
		{pat: `(?=\K(?&name))`},
		{pat: `(?=(?&name)\K)`},
		{pat: `(?=\K(?(1)a|b))`},
		{pat: `(?=(?(1)a|b)\K)`},
		{pat: `(?<=a\K)\1`},
		{pat: `(?<=a*\K\1)`},
		{pat: `(?=\K\1)(`},
		{pat: `(?=\K\1)`, xopts: pcre2c.ExtraAllowLookaroundBsK},
		{pat: "(?=\\K\\1)αβ", opts: pcre2c.OptUTF},
		{pat: `(?(1)a|b|c)`},
		{pat: `\1(?(DEFINE)a|b)`},
		{pat: `(?(DEFINE)a|b)\1`},
		{pat: `(?(DEFINE)a|b)(?=\K)`},
		{pat: `(?(DEFINE)(?<=a*)|b)`},
		{pat: `(?<=(?(1)a*|b|c))`},
		{pat: `(a)(?(DEFINE)(?(1)a|b|c)|d)`},
		{pat: `(?(+1)a|b|c)(d)`},
		{pat: `(a)(?(?=b)c|d|e)`},
		{pat: `(?<n>a)(?(n)b|c|d)`},
		{pat: `(a)(?(R1)b|c|d)`},
		{pat: `(a)(?(VERSION>=10.0)b|c|d)`},
		{pat: `(a)\1x(?(?=b)c|d|e)`},
		{pat: `(?C'tag')(?(?=b)c|d|e)`},
		{pat: `(a)(?(DEFINE)(?(?=b)c|d|e)|f)`},
		{pat: `(?(?C'tag')(?=b)(?(?=x)y|z|w)|d)`},
		{pat: `(?<=(?(DEFINE)(?<=a*)|b))`},
		{pat: `(*MARK:\g{-1})`, opts: pcre2c.OptAltVerbNames},
		{pat: `(*MARK:\g{-0})`, opts: pcre2c.OptAltVerbNames},
		{pat: `(*MARK:\g{70000})`, opts: pcre2c.OptAltVerbNames},
		{pat: `(*MARK:\g{1x})`, opts: pcre2c.OptAltVerbNames},
		{pat: `(*MARK:\g{0})`, opts: pcre2c.OptAltVerbNames},
		{pat: `(*MARK:\g{1})`, opts: pcre2c.OptAltVerbNames},
		{pat: `(*MARK:\g{name})`, opts: pcre2c.OptAltVerbNames},
		{pat: `(*MARK:\g{!})`, opts: pcre2c.OptAltVerbNames},
		{pat: `(*MARK:\g<1>)`, opts: pcre2c.OptAltVerbNames},
	}
	var sb10000 bytes.Buffer
	for i := range 10000 {
		fmt.Fprintf(&sb10000, "(?<g%d>)", i)
	}
	pat10k := sb10000.String()
	errCases = append(errCases,
		errCase{pat: pat10k + "(?<g10000>)"},
		errCase{pat: "(*" + string(bytes.Repeat([]byte("A"), 129)) + ")"},
		errCase{pat: "(*" + string(bytes.Repeat([]byte("a"), 129)) + ":x)"},
		errCase{pat: `(?<b>x)(?|(?<a>y)|(?<b>z))`},
		errCase{pat: `(?J)(?|(?<a>y)|(?<b>z))`},
		errCase{pat: `(?<=a{40000}(a{40000}){0})`},
		errCase{pat: `(*NO_START_OPTIMIZE)a`},
		errCase{pat: pat10k + "(?<g0>)"},
	)

	for i, tc := range errCases {
		_, cErr := pcre2c.Compile([]byte(tc.pat), pcre2c.CompileConfig{
			Options:      tc.opts,
			ExtraOptions: tc.xopts,
		})
		goCfg := goCompileConfigFromC(tc.opts, tc.xopts, 0, 0, pcre.NoInt(), pcre.NoUint32(), nil)
		_, goErr := pcre.Compile(ctx, cpol, tc.pat, goCfg)
		var cce *pcre2c.CompileError
		var gce *pcre.CompileError
		if !errors.As(cErr, &cce) || !errors.As(goErr, &gce) {
			t.Fatalf("case %d: expected CompileError in both C (%v) and Go (%v)", i, cErr, goErr)
		}
		wantCode, ok := expectedGoCompileErrorCode(cce.Code)
		if !ok || gce.Code != wantCode || gce.Offset != cce.Offset {
			t.Fatalf("case %d (%q): Go=(code=%s, offset=%d) vs C=(code=%d, offset=%d)",
				i, tc.pat, gce.Code, gce.Offset, cce.Code, cce.Offset)
		}
		_, goBytesErr := pcre.CompileBytes(ctx, cpol, []byte(tc.pat), goCfg)
		var gceBytes *pcre.CompileError
		if !errors.As(goBytesErr, &gceBytes) || gceBytes.Code != wantCode || gceBytes.Offset != cce.Offset {
			t.Fatalf("case %d CompileBytes(%q): Go=(%v) vs C=(code=%d, offset=%d)",
				i, tc.pat, goBytesErr, cce.Code, cce.Offset)
		}
	}

	// Multi-fault generated compiler diagnostic parity across relative references,
	// numeric/named conditions, lookaround \K orderings, lookbehinds, and Pass-1 syntax.
	multiFaultPieces := []string{
		`a`, `(a)`, `(?<n>b)`, "αβ", ` `, `(?C'tag')`,
		`\g{-1}`, `\g{-2}`, `\g-1`, `\g<-1>`, `\g'-1'`, `\g{2}`, `\g{missing}`, `\1`, `\2`,
		`(?(1)a|b)`, `(?(2)a|b)`, `(?(+1)a|b)`, `(?(12)a|b)`, `(?(-1)a|b)`, `(?(<missing>)a|b)`, `(?(R2)a|b)`,
		`(?=\K)`, `(?=a\K)`, `(?=\K\1)`, `(?=\1\K)`, `(?=\K\g{missing})`, `(?=\g{missing}\K)`,
		`(?<=a*)b`, `(*scs:(2)a)`, `(?&missing)`, `(?(DEFINE)a|b)`, `(?(1)a|b|c)`,
		`(?(?=b)c|d|e)`, `(?(n)b|c|d)`, `(?(R1)b|c|d)`, `(?<=(?(DEFINE)(?<=a*)))`, `(?<=(?(DEFINE)(?<=a*)|b))`,
		`(*MARK:\g{-1})`, `(*MARK:\g{1})`, `(*MARK:\g{name})`, `[z-a]`, `(`,
	}
	diagRNG := rand.New(rand.NewSource(20261119))
	for iter := 0; iter < 1500; iter++ {
		nParts := 2 + diagRNG.Intn(3)
		var b strings.Builder
		for k := 0; k < nParts; k++ {
			b.WriteString(multiFaultPieces[diagRNG.Intn(len(multiFaultPieces))])
		}
		patStr := b.String()
		var opts uint32
		var xopts uint32
		if iter%2 == 1 {
			opts |= pcre2c.OptUTF
		}
		if diagRNG.Intn(3) == 0 {
			opts |= pcre2c.OptExtended
		}
		if diagRNG.Intn(4) == 0 {
			opts |= pcre2c.OptAltVerbNames
		}
		if diagRNG.Intn(5) == 0 {
			xopts |= pcre2c.ExtraAllowLookaroundBsK
		}
		cPat, cErr := pcre2c.Compile([]byte(patStr), pcre2c.CompileConfig{
			Options:      opts,
			ExtraOptions: xopts,
		})
		if cPat != nil {
			cPat.Close()
		}
		_, goErr := pcre.CompileBytes(ctx, cpol, []byte(patStr), goCompileConfigFromC(opts, xopts, 0, 0, pcre.NoInt(), pcre.NoUint32(), nil))
		if (cErr == nil) != (goErr == nil) {
			t.Fatalf("multi-fault iter %d (%q, opts=0x%x, xopts=0x%x): Go err=%v vs C err=%v",
				iter, patStr, opts, xopts, goErr, cErr)
		}
		if cErr != nil {
			var cce *pcre2c.CompileError
			var gce *pcre.CompileError
			if !errors.As(cErr, &cce) || !errors.As(goErr, &gce) {
				t.Fatalf("multi-fault iter %d (%q): non-CompileError Go=%T(%v) C=%T(%v)",
					iter, patStr, goErr, goErr, cErr, cErr)
			}
			wantCode, ok := expectedGoCompileErrorCode(cce.Code)
			if !ok || gce.Code != wantCode || gce.Offset != cce.Offset {
				t.Fatalf("multi-fault iter %d (%q, opts=0x%x, xopts=0x%x): Go=(%s, %d) vs C=(%d, %d)",
					iter, patStr, opts, xopts, gce.Code, gce.Offset, cce.Code, cce.Offset)
			}
		}
	}

	// 2. Valid boundary patterns (alternation option persistence, 2001 lookbehinds, 2001 quantified atoms,
	// duplicate (*LIMIT_*) headers, and DFA assertion/DEFINE repeats) match C identically.
	subjects := [][]byte{
		[]byte(""),
		[]byte("a"),
		[]byte("b"),
		[]byte("x"),
		[]byte("y"),
		[]byte("xxab"),
		[]byte("xxac"),
		[]byte("xab"),
		[]byte("yab"),
		[]byte("ab12cd"),
		[]byte("aaab"),
	}
	for _, patStr := range []string{
		`(?n)(?-n:a|(b))`,
		`(?n:a|(b))`,
		`(?J)(?<a>x)|(?<a>y)`,
		`(?J)(?<b>x)(?|(?<a>y)|(?<b>z))`,
		`(?(?#c)(?=a)b)`,
		`(?(?#c)(?C1)(?#d)(?=a)b)`,
		`(?x)(?(?#c) (?=a) b)`,
		`(*ACCEPT){0}b`,
		`(*ACCEPT:m){0}b`,
		`(?:a(*ACCEPT)??x|ab)`,
		`a\Q\E+`,
		string(bytes.Repeat([]byte("(?<=a)"), 2001)) + "b",
		"(?<=" + string(bytes.Repeat([]byte("a{2}"), 2001)) + ")b",
		`(*LIMIT_MATCH=1)(*LIMIT_MATCH=50)(?:a+)+b`,
		`(?=a)+ab`,
		`(?!b)*ab`,
		`(?<=(?(DEFINE)(?<=a*)))a`,
		`(?<=(?(DEFINE)(?<x>(?<=a)a)))(?&x)`,
		`(?<=x)+ab`,
		`(?(DEFINE)(?<d>[0-9])){1}+(?&d){2}`,
		`(?(VERSION>=999)x){1}+a`,
	} {
		compareMatchAndMatchAll(t, []byte(patStr), 0, nil, subjects)
	}

	// 3. DFA parity on quantified assertions, possessive (?(DEFINE)...){1}+, conditionals, (*ACCEPT){0}, and custom 0xFF wordchar table.
	spec := pcre.DefaultTableSpec()
	spec.Props[0xFF] = pcre.CharProps{Word: true, Lower: true, Graph: true, Print: true}
	spec.Props[0xA0].Space = true
	tbl, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables(0xFF word) failed: %v", err)
	}
	tblBin := tablebin.Encode(tbl)
	cDFAWS := make([]int32, 4000)
	cDFAWS[0] = -1
	goDFAWS := pcre.NewDFAWorkspace(4000)

	dfaCases := []struct {
		pat    []byte
		opts   uint32
		cOpts  uint32
		tables *pcre.Tables
		cTbl   *[1088]byte
		subjs  [][]byte
	}{
		{pat: []byte(`(?=a)+ab`), subjs: subjects},
		{pat: []byte(`(?!b)*ab`), subjs: subjects},
		{pat: []byte(`(?<=x)+ab`), subjs: subjects},
		{pat: []byte(`(?(DEFINE)(?<d>[0-9])){1}+(?&d){2}`), subjs: subjects},
		{pat: []byte(`(?(VERSION>=999)x){1}+a`), subjs: subjects},
		{pat: []byte(`(?:|ac)b`), subjs: append(subjects, []byte("acb"))},
		{pat: []byte(`(?=.*X)X$`), subjs: [][]byte{[]byte("X"), []byte("aX"), []byte("Xa")}},
		{pat: []byte(`(?(?=abc)d|e)`), subjs: [][]byte{[]byte("e"), []byte("abc"), []byte("x")}},
		{pat: []byte(`(?(VERSION>=1)x|abcdef)`), subjs: [][]byte{[]byte("x"), []byte("abcdef"), []byte("y")}},
		{pat: []byte(`(?(DEFINE)((?(R)x|ab)))(?:(?1)|abcdef)`), subjs: [][]byte{[]byte("x"), []byte("ab"), []byte("abcdef"), []byte("y")}},
		{pat: []byte(`(?(R)abcdef)`), subjs: [][]byte{[]byte(""), []byte("abcdef")}},
		{pat: []byte(`(*ACCEPT){0}b`), subjs: subjects},
		{pat: []byte(`(*ACCEPT:m){0}b`), subjs: subjects},
		{pat: []byte{'a', 0xA0, 'b'}, opts: pcre2c.OptExtended, tables: tbl, cTbl: &tblBin, subjs: [][]byte{[]byte("ab"), {'a', 0xA0, 'b'}}},
		{pat: []byte(`(a*)+b`), subjs: subjects},
		{pat: []byte(`[a\xe9]`), opts: pcre2c.OptUTF, subjs: [][]byte{[]byte("a"), []byte("é"), []byte("x")}},
		{pat: []byte(`[^\x{100}a]`), opts: pcre2c.OptUTF, subjs: [][]byte{[]byte("a"), []byte("b"), []byte("é"), []byte("\u0100"), []byte("\u0101")}},
		{pat: []byte(`[\xe9\x{100}]`), opts: pcre2c.OptUTF, subjs: [][]byte{[]byte("a"), []byte("é"), []byte("\u0100")}},
		{pat: []byte(`(abc)\1`), subjs: [][]byte{[]byte("abc"), []byte("abcabc")}},
		{pat: []byte(`(?<foo>abc)\k<foo>`), subjs: [][]byte{[]byte("abc"), []byte("abcabc")}},
		{pat: []byte(`(?J)(?:(?<n>a)|(?<n>b))\k<n>`), subjs: [][]byte{[]byte("a"), []byte("aa")}},
		{pat: []byte(`(?:a|A)*a`), subjs: [][]byte{[]byte("a"), []byte("Aa"), []byte("b")}},
		{pat: []byte(`(?1)(?(DEFINE)(a\Kbc))`), subjs: [][]byte{[]byte("ab"), []byte("abc")}},
		{pat: []byte(strings.Repeat("()", 128) + `(a\Kbc)\129`), subjs: [][]byte{[]byte("ab"), []byte("abc")}},
		{pat: []byte(strings.Repeat("()", 129) + `(?(129)a\Kbc|a\Kbd)`), subjs: [][]byte{[]byte("ab"), []byte("a")}},
		{pat: []byte(`^a\K\Cb`), opts: pcre2c.OptUTF, subjs: [][]byte{[]byte("a"), []byte("ab")}},
		{pat: []byte(`^[abc]\K\C`), opts: pcre2c.OptUTF, subjs: [][]byte{[]byte(""), []byte("a"), []byte("x")}},
		{pat: []byte(`(bbb|a\K(?:(?1)))`), subjs: [][]byte{[]byte("ab"), []byte("bbb")}},
		{pat: []byte(`(a\Kbc){1005}`), subjs: [][]byte{[]byte("ab"), []byte("abc")}},
		{pat: []byte(`(a\Kbc)` + strings.Repeat(`\1`, 1005)), subjs: [][]byte{[]byte("ab"), []byte("abc")}},
		{pat: []byte(`(a\Kbc)(?:(?1)){1005}`), subjs: [][]byte{[]byte("ab"), []byte("abc")}},
		{pat: []byte(`a\K` + strings.Repeat("b", 1005)), subjs: [][]byte{[]byte("ab"), []byte("abc")}},
		{pat: []byte(`(?J)(?<n>a\Kbc)` + strings.Repeat("()", 128) + `(?<n>def)\k<n>`), subjs: [][]byte{[]byte("ab"), []byte("abf")}},
		// Compare Go with auto-possessification enabled against C with PCRE2_NO_AUTO_POSSESS
		// where PCRE2 10.49's pcre2_auto_possess.c has chr < 255, propposstab, posspropstab,
		// or check_char_prop defects, alongside unpossessified C-agreeing cases (cOpts: 0).
		{pat: []byte(`\xff+\w`), cOpts: pcre2c.OptNoAutoPossess, tables: tbl, cTbl: &tblBin, subjs: [][]byte{{0xFF}, {0xFF, 0xFF}, {0xFF, 'a'}}},
		{pat: []byte(`\w+\xff`), cOpts: pcre2c.OptNoAutoPossess, tables: tbl, cTbl: &tblBin, subjs: [][]byte{{0xFF}, {0xFF, 0xFF}, {'a', 0xFF}}},
		{pat: []byte(`\p{Hiragana}+\p{Katakana}`), opts: pcre2c.OptUTF, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("あー"), []byte("あア"), []byte("ー")}},
		{pat: []byte(`\p{sc=Common}+\p{scx=Hiragana}`), opts: pcre2c.OptUTF, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("-ー"), []byte("-あ"), []byte("ー")}},
		{pat: []byte(`\P{sc=Hiragana}+\p{scx=Hiragana}`), opts: pcre2c.OptUTF, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("aー"), []byte("aあ"), []byte("ああ")}},
		{pat: []byte(`\P{Lu}+\P{Ll}`), opts: pcre2c.OptUTF, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("00"), []byte("Aa"), []byte("0")}},
		{pat: []byte(`\P{L&}+\p{Xan}`), opts: pcre2c.OptUTF, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("00"), []byte("!a"), []byte("!!")}},
		{pat: []byte(`\p{Xan}+\P{L&}`), opts: pcre2c.OptUTF, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("00"), []byte("a!"), []byte("aa")}},
		{pat: []byte(`\w+\p{M}`), opts: pcre2c.OptUTF | pcre2c.OptUCP, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("a\u0301"), []byte("\u0301\u0301"), []byte("ab")}},
		{pat: []byte(`\w+\p{Mn}`), opts: pcre2c.OptUTF | pcre2c.OptUCP, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("a\u0301"), []byte("\u0301\u0301"), []byte("ab")}},
		{pat: []byte(`\w+\p{Pc}`), opts: pcre2c.OptUTF | pcre2c.OptUCP, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("a_"), []byte("a\u203f"), []byte("__"), []byte("ab")}},
		{pat: []byte(`\w+\x{0301}`), opts: pcre2c.OptUTF | pcre2c.OptUCP, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("a\u0301"), []byte("\u0301\u0301"), []byte("ab")}},
		{pat: []byte(`\s+\p{Cf}`), opts: pcre2c.OptUTF | pcre2c.OptUCP, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("\u180e\u180e"), []byte(" \u200b"), []byte("  ")}},
		{pat: []byte(`\p{Xsp}+\p{Cf}`), opts: pcre2c.OptUTF, cOpts: pcre2c.OptNoAutoPossess, subjs: [][]byte{[]byte("\u180e\u180e"), []byte(" \u200b"), []byte("  ")}},
		{pat: []byte(`\p{Ogham}+\s`), opts: pcre2c.OptUTF | pcre2c.OptUCP, subjs: [][]byte{[]byte("\u1680\u1680"), []byte("\u1680 ")}},
		{pat: []byte(`\p{Mongolian}+\s`), opts: pcre2c.OptUTF | pcre2c.OptUCP, subjs: [][]byte{[]byte("\u180e\u180e"), []byte("\u180e ")}},
	}
	for _, dc := range dfaCases {
		cPat, err := pcre2c.Compile(dc.pat, pcre2c.CompileConfig{Options: dc.opts | dc.cOpts, Tables: dc.cTbl})
		if err != nil {
			t.Fatalf("pcre2c.Compile(%q) failed: %v", dc.pat, err)
		}
		goPat, err := pcre.CompileBytes(ctx, cpol, dc.pat, goCompileConfigFromC(dc.opts, 0, 0, 0, pcre.NoInt(), pcre.NoUint32(), dc.tables))
		if err != nil {
			cPat.Close()
			t.Fatalf("pcre.CompileBytes(%q) failed: %v", dc.pat, err)
		}
		for _, sub := range dc.subjs {
			if dc.cOpts == pcre2c.OptNoAutoPossess {
				cVM := cPat.Match(sub, pcre2c.MatchConfig{})
				goVM, goVMOK, vmErr := goPat.FindBytes(ctx, epol, sub, pcre.MatchConfig{})
				if vmErr != nil {
					cPat.Close()
					t.Fatalf("FindBytes(%q, %x) err=%v", dc.pat, sub, vmErr)
				}
				if goVMOK != cVM.Matched {
					cPat.Close()
					t.Fatalf("FindBytes(%q, %x): Go ok=%v vs C ok=%v", dc.pat, sub, goVMOK, cVM.Matched)
				}
				if goVMOK && (goVM.Span().Start != cVM.Ovector[0].Start || goVM.Span().End != cVM.Ovector[0].End) {
					cPat.Close()
					t.Fatalf("FindBytes(%q, %x): Go span=%+v vs C span=%+v", dc.pat, sub, goVM.Span(), cVM.Ovector[0])
				}
			}
			cRes := cPat.DFAMatch(sub, pcre2c.MatchConfig{DFAWorkspace: cDFAWS})
			goRes, goOK, mErr := goPat.DFAMatchBytes(ctx, epol, sub, pcre.DFAMatchConfig{Workspace: goDFAWS})
			if mErr != nil {
				var pre *pcre.PatternRuntimeError
				if !errors.As(mErr, &pre) || expectedCRuntimeErrorCode(pre.Kind) != int(cRes.ErrorCode) {
					cPat.Close()
					t.Fatalf("DFAMatchBytes(%q, %x) err=%v vs C err=%d", dc.pat, sub, mErr, cRes.ErrorCode)
				}
				continue
			}
			if cRes.ErrorCode < 0 && cRes.ErrorCode != pcre2c.ErrorNoMatch {
				cPat.Close()
				t.Fatalf("DFAMatch(%q, %x): Go err=nil (ok=%v) vs C err=%d", dc.pat, sub, goOK, cRes.ErrorCode)
			}
			cOK := cRes.Matched
			if goOK != cOK {
				cPat.Close()
				t.Fatalf("DFAMatch(%q, %x): Go ok=%v vs C ok=%v (err=%d)", dc.pat, sub, goOK, cOK, cRes.ErrorCode)
			}
			if goOK {
				wantOverflow := cRes.Count == 0
				if goRes.Overflow() != wantOverflow || goRes.Count() != len(cRes.Ovector) {
					cPat.Close()
					t.Fatalf("DFAMatch(%q, %x) count/overflow: Go=(count=%d, overflow=%v) vs C=(count=%d, ovec=%d)",
						dc.pat, sub, goRes.Count(), goRes.Overflow(), cRes.Count, len(cRes.Ovector))
				}
				goSpans := goRes.Spans()
				wantSpans := len(cRes.Ovector)
				if len(goSpans) != wantSpans {
					cPat.Close()
					t.Fatalf("DFAMatch(%q, %x) span count: Go=%d vs C=%d", dc.pat, sub, len(goSpans), wantSpans)
				}
				for idx := range goSpans {
					if goSpans[idx].Start != cRes.Ovector[idx].Start || goSpans[idx].End != cRes.Ovector[idx].End {
						cPat.Close()
						t.Fatalf("DFAMatch(%q, %x) span[%d]: Go=%+v vs C=%+v", dc.pat, sub, idx, goSpans[idx], cRes.Ovector[idx])
					}
				}
			}
		}
		cPat.Close()
	}

	// 4. Verify start-of-match optimization, OptFirstLine, subroutine runtime faults, UCP partial word boundaries,
	// DFA partial complete spans/callouts, and Substitute UTF-8 validation precedence/offset parity against C 10.49.
	for _, spec := range []fuzzDifferentialSpec{
		{Pat: []byte(`(?m)(?C1)^[ab]c`), Subj: []byte("ad\xffac"), CompOpts: pcre2c.OptMatchInvalidUTF},
		{Pat: []byte(`(?m)(?C1)^[ab]c`), Subj: []byte("cd\xffac"), CompOpts: pcre2c.OptMatchInvalidUTF},
		{Pat: []byte(`(*MARK:orig)(?C'payload')a(?C1)b`), Subj: []byte("xab")},
		{Pat: []byte(`(*MARK:orig)(?C'payload')a(?C1)b`), Subj: []byte("xab"), CompOpts: pcre2c.OptNoStartOptimize},
		{Pat: []byte(`(?C1)[ab]c`), Subj: []byte("x\nac"), CompOpts: pcre2c.OptFirstLine, RunPartial: true, RunDFA: true},
		{Pat: []byte(`(?m)(?C1)^ac`), Subj: []byte("x\nac"), CompOpts: pcre2c.OptFirstLine, RunPartial: true, RunDFA: true},
		{Pat: []byte(`\n(*SKIP)b|a`), Subj: []byte("\na"), CompOpts: pcre2c.OptFirstLine, RunPartial: true},
		{Pat: []byte(`(*NO_START_OPT)^(?C1)a`), Subj: []byte("ba"), RunPartial: true, RunDFA: true},
		{Pat: []byte(`(*ANY)(?m)^\n`), Subj: []byte("\r\n"), RunPartial: true, RunDFA: true},
		{Pat: []byte(`(*NO_START_OPT)(*ANY)(?m)^\n`), Subj: []byte("\r\n"), RunPartial: true, RunDFA: true},
		{Pat: []byte(`((?1))abc`), Subj: []byte("c"), RunPartial: true, RunDFA: true},
		{Pat: []byte(`((?1))abc`), Subj: []byte("xbc"), RunPartial: true, RunDFA: true},
		{Pat: []byte(`(*UTF)((?1))Привет`), Subj: []byte("Пт123"), RunPartial: true, RunDFA: true},
		{Pat: []byte(`(?:(\K)){0}(?=(?1))abc`), Subj: []byte("axc"), RunPartial: true},
		{Pat: []byte(`(?:(ba\K)){0}a(?=(?1))`), Subj: []byte("aba"), RunPartial: true},
		{Pat: []byte(`(*UCP)(?:(x)|cd\1|\Bde)`), Subj: []byte("cd"), RunPartial: true},
		{Pat: []byte(`(?C1)a+`), Subj: []byte("aaa"), RunPartial: true, RunDFA: true, DFAMaxRes: 1},
		{Pat: []byte(`^[0-9]+(?C1)\p{Space}`), Subj: []byte("12x"), CompOpts: pcre2c.OptUTF, CalloutMode: 2, RunDFA: true},
		{Pat: []byte(`^[0-9]+(?C1)\p{Space}`), Subj: []byte("12 "), CompOpts: pcre2c.OptUTF, RunDFA: true},
		{Pat: []byte(`^\p{Han}+(?C1)\s`), Subj: []byte("漢字x"), CompOpts: pcre2c.OptUTF, CalloutMode: 2, RunDFA: true},
		{Pat: []byte(`^\p{Han}+\s`), Subj: []byte("漢字x"), CompOpts: pcre2c.OptUTF | pcre2c.OptAutoCallout, RunDFA: true},
		{Pat: []byte(`\p{L}+(?C1)\p{Lt}`), Subj: []byte("ab"), CompOpts: pcre2c.OptUCP, CalloutMode: 2, RunDFA: true},
		{Pat: []byte(`\w+(?C1)\p{Po}`), Subj: []byte("ab"), CompOpts: pcre2c.OptUTF | pcre2c.OptUCP, CalloutMode: 2, RunDFA: true},
		{Pat: []byte(`^\p{Pc}+(?C1)\W`), Subj: []byte("__a"), CompOpts: pcre2c.OptUTF | pcre2c.OptUCP, CalloutMode: 2, RunDFA: true},
		{Pat: []byte(`^\W+(?C1)\p{Pc}`), Subj: []byte("!!a"), CompOpts: pcre2c.OptUTF | pcre2c.OptUCP, CalloutMode: 2, RunDFA: true},
		{Pat: []byte(`^\p{Mn}+(?C1)\W`), Subj: []byte("\u0301\u0301a"), CompOpts: pcre2c.OptUTF | pcre2c.OptUCP, CalloutMode: 2, RunDFA: true},
		{Pat: []byte(`^\P{sc=Common}+(?C1)\P{sc=Latin}`), Subj: []byte("AAB"), CompOpts: pcre2c.OptUCP, CalloutMode: 2, RunDFA: true},
		{Pat: []byte(`\w+\p{Mn}`), Subj: []byte("a\u0301"), CompOpts: pcre2c.OptUTF | pcre2c.OptUCP, RunDFA: true},
		{Pat: []byte(`\p{Hiragana}+\p{Katakana}`), Subj: []byte("あー"), CompOpts: pcre2c.OptUTF, RunDFA: true},
		{Pat: []byte(`\s+\p{Cf}`), Subj: []byte("\u180e\u180e"), CompOpts: pcre2c.OptUTF | pcre2c.OptUCP, RunDFA: true},
		{Pat: []byte(`\P{Lu}+\P{Ll}`), Subj: []byte("00"), CompOpts: pcre2c.OptUTF, RunDFA: true},
		{Pat: []byte(`\P{L&}+\p{Xan}`), Subj: []byte("00"), CompOpts: pcre2c.OptUTF, RunDFA: true},
		{Pat: []byte(`a+(?C1)\s+\w+(?C1)\p{Mn}`), Subj: []byte("aa a\u0301"), CompOpts: pcre2c.OptUTF | pcre2c.OptUCP, RunDFA: true},
		{Pat: []byte(`a+(?C1)\s+\w+(?C1)\p{Mn}`), Subj: []byte("aa ax"), CompOpts: pcre2c.OptUTF | pcre2c.OptUCP, CalloutMode: 2, RunDFA: true},
		{Pat: []byte(`a+`), Subj: []byte("xy\xffz"), Repl: []byte("[$0]"), CompOpts: pcre2c.OptUTF, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
		{Pat: []byte(`a+`), Subj: []byte("aa"), Repl: []byte("ok\xff"), CompOpts: pcre2c.OptUTF, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
		{Pat: []byte(`a+`), Subj: []byte("x\xff"), Repl: []byte("ok\xffz"), CompOpts: pcre2c.OptUTF, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
		{Pat: []byte(`a+`), Subj: []byte("aa"), Repl: []byte("ok\xff"), CompOpts: pcre2c.OptUTF, StartOffset: 99, RunSub: true},
		{Pat: []byte(""), Subj: []byte("\xe2"), CompOpts: pcre2c.OptUTF | pcre2c.OptEndAnchored, RunPartial: true, RunDFA: true},
		{Pat: []byte(`0\K`), Subj: []byte("0"), CompOpts: pcre2c.OptAllowEmptyClass | pcre2c.OptAltBsUX | pcre2c.OptAutoCallout | pcre2c.OptCaseless, Newline: pcre.NewlineLF, RunPartial: true, RunDFA: true},
		{Pat: []byte(`^(*MARK:m1)(a)(?C42)b\K(?C'hello''world')(c)$`), Subj: []byte("abc"), RunPartial: true},
		{Pat: []byte(`a+`), Subj: []byte("aa"), Repl: []byte("ok\xff"), CompOpts: pcre2c.OptUTF | pcre2c.OptNoUTFCheck, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
		{Pat: []byte(`a+`), Subj: []byte("x\xff"), Repl: []byte("[$0]"), CompOpts: pcre2c.OptUTF | pcre2c.OptNoUTFCheck, RunPartial: true, RunDFA: true, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
		{Pat: []byte(`(?<!)`), Subj: []byte(""), MatchOpts: pcre2c.OptNotEmpty, RunPartial: true, RunDFA: true},
		{Pat: []byte(`(\C)`), Subj: []byte("é"), CompOpts: pcre2c.OptUTF | pcre2c.OptAutoCallout, Repl: []byte("X"), RunPartial: true, RunDFA: true, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
		{Pat: []byte(`(?:^\C|b)`), Subj: []byte("€b"), CompOpts: pcre2c.OptUTF, Repl: []byte("X"), RunPartial: true, RunDFA: true, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
	} {
		runDifferentialFuzzCase(t, spec)
	}
}

type fuzzDifferentialSpec struct {
	Pat         []byte
	Subj        []byte
	Repl        []byte
	CompOpts    uint32
	ExtraOpts   uint32
	Newline     pcre.NewlineMode
	BSR         pcre.BSRMode
	Tables      *pcre.Tables
	MatchOpts   uint32
	StartOffset int
	HasOffLim   bool
	OffsetLimit int
	RunDFA      bool
	DFAShortest bool
	DFAMaxRes   int
	RunPartial  bool
	RunSub      bool
	SubOpts     uint32
	SubSkip     int
	SubStop     int
	CalloutMode int // 0=pass, 1=fail on first non-99, 2=abort(ErrorCallout) on second
}

func newlineModeToC(nl pcre.NewlineMode) uint32 {
	switch nl {
	case pcre.NewlineCR:
		return pcre2c.NewlineCR
	case pcre.NewlineLF:
		return pcre2c.NewlineLF
	case pcre.NewlineCRLF:
		return pcre2c.NewlineCRLF
	case pcre.NewlineAny:
		return pcre2c.NewlineAny
	case pcre.NewlineAnyCRLF:
		return pcre2c.NewlineAnyCRLF
	case pcre.NewlineNUL:
		return pcre2c.NewlineNUL
	default:
		return 0
	}
}

func bsrModeToC(bsr pcre.BSRMode) uint32 {
	switch bsr {
	case pcre.BSRUnicode:
		return pcre2c.BSRUnicode
	case pcre.BSRAnyCRLF:
		return pcre2c.BSRAnyCRLF
	default:
		return 0
	}
}

func runDifferentialFuzzCase(t testing.TB, spec fuzzDifferentialSpec) {
	t.Helper()
	if (spec.CompOpts&pcre2c.OptNoUTFCheck) != 0 && !utf8.Valid(spec.Pat) {
		spec.CompOpts &^= pcre2c.OptNoUTFCheck
	}
	if (spec.MatchOpts & pcre2c.OptNoUTFCheck) != 0 {
		midUTFOff := spec.StartOffset > 0 && spec.StartOffset < len(spec.Subj) && (spec.Subj[spec.StartOffset]&0xC0) == 0x80
		if !utf8.Valid(spec.Subj) || midUTFOff || (spec.RunSub && !utf8.Valid(spec.Repl)) {
			spec.MatchOpts &^= pcre2c.OptNoUTFCheck
		}
	}
	ctx := context.Background()
	cpol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](100_000),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](16 << 20),
		MaxParensNest:  pcre.BoundedLimit[uint32](pcre.DefaultMaxParensNest),
	})
	if err != nil {
		t.Fatalf("NewCompilePolicy failed: %v", err)
	}
	epol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](10_000),
		MaxDepth:       pcre.BoundedLimit[uint64](250),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](4 << 20),
	})
	if err != nil {
		t.Fatalf("NewExecPolicy failed: %v", err)
	}

	var cTables *[1088]byte
	if spec.Tables != nil {
		bin := tablebin.Encode(spec.Tables)
		cTables = &bin
	}

	cPat, cErr := pcre2c.Compile(spec.Pat, pcre2c.CompileConfig{
		Options:      spec.CompOpts,
		ExtraOptions: spec.ExtraOpts,
		Newline:      newlineModeToC(spec.Newline),
		BSR:          bsrModeToC(spec.BSR),
		Tables:       cTables,
	})
	goPat, goErr := pcre.CompileBytes(
		ctx,
		cpol,
		spec.Pat,
		goCompileConfigFromC(spec.CompOpts, spec.ExtraOpts, spec.Newline, spec.BSR, pcre.NoInt(), pcre.NoUint32(), spec.Tables),
	)
	if cPat != nil {
		defer cPat.Close()
	}

	label := fmt.Sprintf("pat=%q opts=0x%x xopts=0x%x nl=%d bsr=%d",
		spec.Pat, spec.CompOpts, spec.ExtraOpts, spec.Newline, spec.BSR)

	if errors.Is(goErr, pcre.ErrLimitExceeded) {
		var gle *pcre.LimitError
		if errors.As(goErr, &gle) && gle.Kind == pcre.LimitParensNest && cErr != nil {
			checkCompileErrorParity(t, label, cErr, goErr)
		}
		return
	}
	if cErr != nil {
		if goErr == nil {
			var cce *pcre2c.CompileError
			if errors.As(cErr, &cce) && (cce.Code == 120 || cce.Code == 184 || cce.Code == 186 || cce.Code == -48) {
				return
			}
			t.Errorf("%s: C failed with %v, Go compiled cleanly", label, cErr)
			return
		}
		checkCompileErrorParity(t, label, cErr, goErr)
		return
	}
	if goErr != nil {
		t.Errorf("%s: C compiled cleanly, Go failed with %v", label, goErr)
		return
	}

	if goPat.CaptureCount() != int(cPat.CaptureCount()) {
		t.Errorf("%s: CaptureCount Go=%d vs C=%d", label, goPat.CaptureCount(), cPat.CaptureCount())
		return
	}
	compareNamedGroups(t, label, goPat, cPat)

	cOraclePat := cPat
	if cOraclePat.HasAutoPossessBugCandidate() {
		cNoPoss, npErr := pcre2c.Compile(spec.Pat, pcre2c.CompileConfig{
			Options:      spec.CompOpts | pcre2c.OptNoAutoPossess,
			ExtraOptions: spec.ExtraOpts,
			Newline:      newlineModeToC(spec.Newline),
			BSR:          bsrModeToC(spec.BSR),
			Tables:       cTables,
		})
		if npErr != nil {
			t.Errorf("%s: C OptNoAutoPossess compile failed: %v", label, npErr)
			return
		}
		apRepaired, apOK := cOraclePat.CloneWithSoundAutoPossess(cNoPoss)
		cNoPoss.Close()
		if apOK {
			defer apRepaired.Close()
			cOraclePat = apRepaired
			noPossSpec := spec
			noPossSpec.CompOpts |= pcre2c.OptNoAutoPossess
			runDifferentialFuzzCase(t, noPossSpec)
		}
	}
	var cNoStartPat *pcre2c.Pattern
	if repaired, ok := cOraclePat.CloneWithSoundStartOpt(); ok {
		defer repaired.Close()
		cOraclePat = repaired
		// Also verify full unaccelerated bytecode + callout + DFA parity against
		// independent pcre2_compile_8(..., PCRE2_NO_START_OPTIMIZE) (terminates in 1 step).
		noStartSpec := spec
		noStartSpec.CompOpts |= pcre2c.OptNoStartOptimize
		runDifferentialFuzzCase(t, noStartSpec)
		if spec.CalloutMode == 0 && !cPat.HasBumpalongVerb() {
			var nsErr error
			cNoStartPat, nsErr = pcre2c.Compile(spec.Pat, pcre2c.CompileConfig{
				Options:      spec.CompOpts | pcre2c.OptNoStartOptimize,
				ExtraOptions: spec.ExtraOpts,
				Newline:      newlineModeToC(spec.Newline),
				BSR:          bsrModeToC(spec.BSR),
				Tables:       cTables,
			})
			if nsErr != nil {
				t.Errorf("%s: C OptNoStartOptimize compile failed: %v", label, nsErr)
			} else {
				defer cNoStartPat.Close()
				if cNoStartPat.HasAutoPossessBugCandidate() {
					cNSNoPoss, npErr := pcre2c.Compile(spec.Pat, pcre2c.CompileConfig{
						Options:      spec.CompOpts | pcre2c.OptNoStartOptimize | pcre2c.OptNoAutoPossess,
						ExtraOptions: spec.ExtraOpts,
						Newline:      newlineModeToC(spec.Newline),
						BSR:          bsrModeToC(spec.BSR),
						Tables:       cTables,
					})
					if npErr == nil {
						apNS, apNSOK := cNoStartPat.CloneWithSoundAutoPossess(cNSNoPoss)
						cNSNoPoss.Close()
						if apNSOK {
							defer apNS.Close()
							cNoStartPat = apNS
						}
					}
				}
			}
		}
	}

	var sc testinput.SubjectConfig
	sc.StartOffset = spec.StartOffset
	if spec.HasOffLim && spec.OffsetLimit >= 0 {
		sc.HasOffsetLimit = true
		sc.OffsetLimit = uint64(spec.OffsetLimit)
	}
	sc.MatchLimit = 10_000
	sc.DepthLimit = 250
	sc.HeapLimit = 4096
	sc.HasHeapLimit = true
	switch spec.CalloutMode {
	case 1:
		sc.HasCalloutFail = true
		sc.CalloutFailNum = 1
		sc.CalloutFailAt = 1
	case 2:
		sc.HasCalloutError = true
		sc.CalloutErrorNum = 1
		sc.CalloutErrorAt = 2
	}

	cMatchCfg := makeCMatchConfig(sc, spec.MatchOpts)
	cMatchCfg.RecordCallouts = true
	cMatchOracle := cOraclePat
	cNSMatchOracle := cNoStartPat
	if (spec.MatchOpts & pcre2c.OptNotEOL) != 0 {
		if notEOLPat, ok := cOraclePat.CloneWithNotEOLOuterDollarFail(); ok {
			defer notEOLPat.Close()
			cMatchOracle = notEOLPat
		}
		if cNoStartPat != nil {
			if nsNotEOLPat, ok := cNoStartPat.CloneWithNotEOLOuterDollarFail(); ok {
				defer nsNotEOLPat.Close()
				cNSMatchOracle = nsNotEOLPat
			}
		}
	}
	if cMatchOracle != cPat {
		_ = cPat.Match(spec.Subj, cMatchCfg) // preserve raw reference-oracle execution
	}
	cRes := cMatchOracle.Match(spec.Subj, cMatchCfg)
	var cNSRes pcre2c.MatchResult
	if cNSMatchOracle != nil {
		cNSRes = cNSMatchOracle.Match(spec.Subj, cMatchCfg)
	}

	scsNotEOLEligible := isEligibleForCSCSNotEOLException(cMatchOracle, spec.Subj, spec.StartOffset, spec.MatchOpts)
	var scsJITRes pcre2c.MatchResult
	var hasSCSJIT bool
	if scsNotEOLEligible && cMatchOracle.CanCrossCheckScanSubstringNotEOLWithJIT() {
		scsJITRes, hasSCSJIT = cMatchOracle.JITMatchPartial(spec.Subj, cMatchCfg)
	}
	strictSCSJITCallouts := (cMatchOracle.EffectiveOptions() & pcre2c.OptNoStartOptimize) != 0

	var autoMatch pcre.Match
	var autoOK bool
	var autoErr error
	hasAuto := false

	offLim := optIntIf(spec.HasOffLim && spec.OffsetLimit >= 0, spec.OffsetLimit)
	for _, mode := range allForcedStrategies {
		modeCtx := strategy.WithForced(ctx, mode)
		goHandler, goTrace := makeGoCalloutWithTrace(sc, true)
		goMatch, goOK, mErr := goPat.FindBytes(
			modeCtx,
			epol,
			spec.Subj,
			goMatchConfigFromC(spec.MatchOpts, spec.StartOffset, offLim, goHandler),
		)
		if errors.Is(mErr, strategy.ErrInapplicable) {
			if mode == strategy.Auto {
				t.Errorf("%s: strategy.Auto returned ErrInapplicable", label)
			}
			continue
		}
		modeSuffix := fmt.Sprintf(" (mode=%v mopts=0x%x start=%d)", mode, spec.MatchOpts, spec.StartOffset)
		if scsNotEOLEligible {
			if mode == strategy.Auto {
				autoMatch, autoOK, autoErr, hasAuto = goMatch, goOK, mErr, true
			} else if hasAuto && !errors.Is(autoErr, pcre.ErrLimitExceeded) && !errors.Is(mErr, pcre.ErrLimitExceeded) {
				if (autoErr != nil) != (mErr != nil) || autoOK != goOK {
					t.Errorf("%s%s vs Auto: Go=(ok=%v, err=%v) Auto=(ok=%v, err=%v)",
						label, modeSuffix, goOK, mErr, autoOK, autoErr)
				} else if goOK && (goMatch.Span() != autoMatch.Span() || goMatch.StartChar() != autoMatch.StartChar()) {
					t.Errorf("%s%s vs Auto span: Go=%v(start=%d) Auto=%v(start=%d)",
						label, modeSuffix, goMatch.Span(), goMatch.StartChar(), autoMatch.Span(), autoMatch.StartChar())
				}
			}
			if hasSCSJIT {
				switch checkCommonMatchError(t, "fuzz", 0, spec.Pat, spec.Subj, modeSuffix+" (JIT)", mErr, goOK, scsJITRes) {
				case subOutcomeExecuted:
					compareJITCoreCalloutTraces(t, label+modeSuffix, goTrace, scsJITRes, strictSCSJITCallouts)
					continue
				case subOutcomeInconclusive, subOutcomeFailed:
					continue
				}
				compareJITCoreCalloutTraces(t, label+modeSuffix, goTrace, scsJITRes, strictSCSJITCallouts)
				if goOK {
					compareSingleMatchDetails(t, label+modeSuffix+" (JIT)", goMatch, scsJITRes)
				}
			} else if _, isCfgErr := expectedConfigErrorKind(cRes.ErrorCode); (cRes.ErrorCode < -2 && isCfgErr) || errors.Is(mErr, pcre.ErrInvalidConfig) {
				checkMatchErrorCodeParity(t, label+modeSuffix, mErr, cRes.ErrorCode, cRes.StartChar)
			}
			continue
		}
		switch checkCommonMatchError(t, "fuzz", 0, spec.Pat, spec.Subj, modeSuffix, mErr, goOK, cRes) {
		case subOutcomeExecuted:
			compareCalloutTraces(t, label+modeSuffix, goTrace, cRes)
			continue
		case subOutcomeInconclusive, subOutcomeFailed:
			continue
		}
		compareCalloutTraces(t, label+modeSuffix, goTrace, cRes)
		if goOK {
			compareSingleMatchDetails(t, label+modeSuffix, goMatch, cRes)
		}
		if cNSMatchOracle != nil && !isCLimitErrorCode(cNSRes.ErrorCode) && cNSRes.ErrorCode >= -1 {
			if goOK != cNSRes.Matched || cRes.Matched != cNSRes.Matched {
				t.Errorf("%s%s vs C(OptNoStartOptimize): Go=%v C(Repaired)=%v C(NoStartOpt)=%v",
					label, modeSuffix, goOK, cRes.Matched, cNSRes.Matched)
			} else if goOK {
				compareSingleMatchDetails(t, label+modeSuffix+" vs C(OptNoStartOptimize)", goMatch, cNSRes)
			}
		}
	}

	// Global MatchAll parity when StartOffset is within bounds and no MatchNotEmptyAtStart / OffsetLimit mismatch.
	if scsNotEOLEligible {
		if cMatchOracle.CanCrossCheckScanSubstringNotEOLWithJIT() && spec.StartOffset >= 0 && spec.StartOffset <= len(spec.Subj) {
			cAllCfg := makeCMatchConfig(sc, spec.MatchOpts)
			if jitAll, jitAllErr, okAll := cMatchOracle.JITMatchAll(spec.Subj, cAllCfg); okAll {
				goAllCallout, _ := makeGoCalloutWithTrace(sc, false)
				goAll, goAllErr := goPat.FindAllBytes(
					ctx,
					epol,
					spec.Subj,
					-1,
					goMatchConfigFromC(spec.MatchOpts, spec.StartOffset, offLim, goAllCallout),
				)
				checkMatchAllParity(t, label+" MatchAll (JIT)", goAll, goAllErr, jitAll, jitAllErr)
			}
		}
	} else if cRes.ErrorCode >= -1 && spec.StartOffset >= 0 && spec.StartOffset <= len(spec.Subj) {
		cAllCfg := makeCMatchConfig(sc, spec.MatchOpts)
		cAll, cAllErr := cMatchOracle.MatchAll(spec.Subj, cAllCfg)
		goAllCallout, _ := makeGoCalloutWithTrace(sc, false)
		goAll, goAllErr := goPat.FindAllBytes(
			ctx,
			epol,
			spec.Subj,
			-1,
			goMatchConfigFromC(spec.MatchOpts, spec.StartOffset, offLim, goAllCallout),
		)
		checkMatchAllParity(t, label+" MatchAll", goAll, goAllErr, cAll, cAllErr)
		if cNSMatchOracle != nil {
			cNSAll, cNSAllErr := cNSMatchOracle.MatchAll(spec.Subj, cAllCfg)
			if cNSAllErr == nil || goAllErr != nil {
				checkMatchAllParity(t, label+" MatchAll vs C(OptNoStartOptimize)", goAll, goAllErr, cNSAll, cNSAllErr)
			}
		}
	}

	if spec.RunPartial && (spec.CompOpts&pcre2c.OptUseOffsetLimit) == 0 && !spec.HasOffLim {
		for _, pmode := range []pcre.PartialMode{pcre.PartialSoft, pcre.PartialHard} {
			basePartOpt := spec.MatchOpts &^ (pcre2c.OptAnchored | pcre2c.OptEndAnchored)
			cPartOpt := basePartOpt
			if pmode == pcre.PartialHard {
				cPartOpt |= pcre2c.OptPartialHard
			} else {
				cPartOpt |= pcre2c.OptPartialSoft
			}
			cPCfg := makeCMatchConfig(sc, cPartOpt)
			cPCfg.RecordCallouts = true
			cPRes := cMatchOracle.Match(spec.Subj, cPCfg)
			goHandler, goTrace := makeGoCalloutWithTrace(sc, true)
			goPRes, pErr := goPat.FindPartialBytes(
				ctx,
				epol,
				spec.Subj,
				goPartialMatchConfigFromC(pmode, basePartOpt, spec.StartOffset, pcre.NoInt(), goHandler),
			)
			pLabel := fmt.Sprintf("%s partial(%v)", label, pmode)
			checkPartialDifferentialParity(t, pLabel, goPRes, pErr, goTrace, cPRes, cMatchOracle, spec.Subj, cPCfg)
		}
	}

	if spec.RunDFA && (spec.CompOpts&pcre2c.OptMatchInvalidUTF) == 0 {
		utfMode := (cOraclePat.EffectiveOptions() & pcre2c.OptUTF) != 0
		hasZeroLenLB := cOraclePat.HasZeroLenLookbehind()
		dfaOpts := spec.MatchOpts & (pcre2c.OptAnchored | pcre2c.OptEndAnchored |
			pcre2c.OptNotBOL | pcre2c.OptNotEOL | pcre2c.OptNotEmpty | pcre2c.OptNotEmptyAtStart |
			pcre2c.OptNoUTFCheck | pcre2c.OptCopyMatchedSubject)
		if spec.DFAShortest {
			dfaOpts |= pcre2c.OptDFAShortest
		}
		maxRes := spec.DFAMaxRes
		hasMaxRes := maxRes > 0
		cDFACfg := makeCMatchConfig(sc, dfaOpts)
		if hasMaxRes {
			cDFACfg.HasOvector = true
			cDFACfg.Ovector = uint32(maxRes)
		}
		cDFAWS := make([]int32, 1000)
		cDFAWS[0] = -1
		cDFACfg.DFAWorkspace = cDFAWS
		cDFACfg.RecordCallouts = true
		cDFARes := cOraclePat.DFAMatch(spec.Subj, cDFACfg)

		goDFAWS := pcre.NewDFAWorkspace(1000)
		goHandler, goTrace := makeGoCalloutWithTrace(sc, true)
		goDFARes, goDFAOK, dfaErr := goPat.DFAMatchBytes(
			ctx,
			epol,
			spec.Subj,
			goDFAMatchConfigFromC(dfaOpts, spec.StartOffset, offLim, optIntIf(hasMaxRes, maxRes), goDFAWS, goHandler),
		)
		unvalidatedPrefixBadUTF := utfMode && (dfaOpts&pcre2c.OptNoUTFCheck) == 0 &&
			spec.StartOffset > 0 && spec.StartOffset <= len(spec.Subj) && !utf8.Valid(spec.Subj[:spec.StartOffset])
		cDFAZeroLenDivergent := hasZeroLenLB && len(spec.Subj) > 0 &&
			((dfaOpts&(pcre2c.OptNotEmpty|pcre2c.OptNotEmptyAtStart)) != 0 ||
				cOraclePat.HasPatternNotEmpty() ||
				unvalidatedPrefixBadUTF ||
				(utfMode && (dfaOpts&pcre2c.OptNoUTFCheck) != 0 && !utf8.Valid(spec.Subj)))
		if !cDFAZeroLenDivergent {
			compareDifferentialDFAMatch(
				t, "fuzz", 0, spec.Pat, spec.Subj, label+" (DFA)",
				cOraclePat, sc, dfaOpts, hasMaxRes, maxRes,
				goDFARes, goDFAOK, dfaErr, goTrace, cDFARes, utfMode, hasZeroLenLB,
			)
		} else if _, isCfgErr := expectedConfigErrorKind(cDFARes.ErrorCode); (cDFARes.ErrorCode < -2 && (isCfgErr || cDFARes.ErrorCode == -68)) || errors.Is(dfaErr, pcre.ErrInvalidConfig) {
			checkMatchErrorCodeParity(t, label+" (DFA)", dfaErr, cDFARes.ErrorCode, cDFARes.StartChar)
		}

		if spec.RunPartial && (spec.CompOpts&pcre2c.OptUseOffsetLimit) == 0 && !spec.HasOffLim && !spec.DFAShortest {
			dfaPartOpts := dfaOpts &^ (pcre2c.OptAnchored | pcre2c.OptEndAnchored)
			cDPACfg := makeCMatchConfig(sc, dfaPartOpts|pcre2c.OptPartialSoft)
			if hasMaxRes {
				cDPACfg.HasOvector = true
				cDPACfg.Ovector = uint32(maxRes)
			}
			cDFAWS[0] = -1
			cDPACfg.DFAWorkspace = cDFAWS
			cDPACfg.RecordCallouts = true
			cDPARes := cOraclePat.DFAMatch(spec.Subj, cDPACfg)
			goDFAWS = pcre.NewDFAWorkspace(1000)
			goSubCallout, goDPATrace := makeGoCalloutWithTrace(sc, true)
			goDPARes, dpaErr := goPat.DFAPartialMatchBytes(
				ctx,
				epol,
				spec.Subj,
				goDFAPartialMatchConfigFromC(pcre.PartialSoft, dfaPartOpts, spec.StartOffset, pcre.NoInt(), optIntIf(hasMaxRes, maxRes), goDFAWS, goSubCallout),
			)
			if !cDFAZeroLenDivergent {
				compareDifferentialDFAPartial(
					t, label+" (DFA partial)", cOraclePat, sc, pcre.PartialSoft, dfaPartOpts, hasMaxRes, maxRes,
					goDPARes, dpaErr, goDPATrace, cDPARes, spec.Subj, utfMode, hasZeroLenLB,
				)
			} else if _, isCfgErr := expectedConfigErrorKind(cDPARes.ErrorCode); (cDPARes.ErrorCode < -2 && (isCfgErr || cDPARes.ErrorCode == -68)) || errors.Is(dpaErr, pcre.ErrInvalidConfig) {
				checkMatchErrorCodeParity(t, label+" (DFA partial)", dpaErr, cDPARes.ErrorCode, cDPARes.StartChar)
			}
		}
	}

	if spec.RunSub && !scsNotEOLEligible {
		subMatchOpts := spec.MatchOpts &^ pcre2c.OptCopyMatchedSubject
		subSC := sc
		subSC.SubstituteSkip = spec.SubSkip
		subSC.SubstituteStop = spec.SubStop
		subSC.SubstituteCallout = spec.SubSkip > 0 || spec.SubStop > 0
		replLabel := fmt.Sprintf("%s sub=%q repl=%q subOpts=0x%x", label, spec.Subj, spec.Repl, spec.SubOpts)
		runAndCompareDifferentialSubstitute(
			t, ctx, epol, replLabel, goPat, cMatchOracle,
			spec.Subj, spec.Repl, subSC,
			spec.StartOffset, offLim,
			subMatchOpts|spec.SubOpts,
			subMatchOpts, spec.SubOpts,
		)
	}
}

func TestGrammarDifferentialComprehensive(t *testing.T) {
	headers := []string{
		"", "", "",
		"(*LF)", "(*CR)", "(*CRLF)", "(*ANYCRLF)", "(*ANY)", "(*NUL)",
		"(*BSR_ANYCRLF)", "(*BSR_UNICODE)",
		"(*NOTEMPTY)", "(*NOTEMPTY_ATSTART)",
		"(*NO_AUTO_POSSESS)", "(*NO_DOTSTAR_ANCHOR)", "(*NO_START_OPT)",
		"(*LIMIT_MATCH=400)", "(*LIMIT_DEPTH=60)", "(*LIMIT_HEAP=256)",
	}
	inlineFlags := []string{
		"", "(?i)", "(?m)", "(?s)", "(?x)", "(?xx)", "(?J)", "(?U)", "(?n)", "(?r)",
		"(?a)", "(?aD)", "(?aS)", "(?aW)", "(?aP)", "(?aT)", "(?^i)",
	}
	byteAtoms := []string{
		"a", "b", "c", `\x00`, `\x{41}`, `\o{141}`, `\cA`, `\Qa+b\E`, ".", `\N`, `\C`, `\R`,
		`\d`, `\D`, `\w`, `\W`, `\s`, `\S`, `\h`, `\H`, `\v`, `\V`,
		`[a-c]`, `[^a-c]`, `[[:alpha:]]`, `[[:^digit:]]`, `(?[[a-d]&[b-e]-[c]])`, `[a-d&&b-e--c]`,
		`^`, `$`, `\A`, `\Z`, `\z`, `\G`, `\b`, `\B`, `[[:<:]]`, `[[:>:]]`,
		`(?=a)`, `(?!b)`, `(?*a)`, `(*pla:a)`, `(*nla:b)`, `(*napla:a)`,
		`(?<=a)`, `(?<!b)`, `(?<=a{1,2})`, `(?<*a)`, `(*plb:a)`, `(*nlb:b)`, `(*naplb:a)`,
		`(?>a+)`, `(*atomic:a+)`, `\K`,
		`(?C)`, `(?C1)`, `(?C'tag')`, `(?#cmt)`,
		`(*MARK:m)`, `(*:m)`, `(*PRUNE)`, `(*PRUNE:p)`, `(*SKIP)`, `(*SKIP:s)`,
		`(*THEN)`, `(*THEN:t)`, `(*COMMIT)`, `(*FAIL)`, `(*ACCEPT)`, `(*ACCEPT:ac)`,
		`(?(VERSION>=10.49)a|b)`, `(?(?=a)ab|b)`,
	}
	utfAtoms := []string{
		"a", "é", "Ω", "П", ".", `\N`, `\N{U+03A9}`, `\X`, `\b{g}`, `\B{g}`,
		`\p{L}`, `\p{Lu}`, `\p{Ll}`, `\p{Nd}`, `\P{Nd}`, `\p{sc=Greek}`, `\p{scx=Arabic}`, `\p{Xan}`, `\p{Xwd}`,
		`[a-z\p{Nd}]`, `[^\p{Lu}]`, `[[:alpha:]]`, `(?[[\p{L}]&![A-Z]])`, `[\p{L}--[A-Z]]`,
		`(*sr:\w+)`, `(*asr:\w+)`, `(?<=\p{L}{1,2})`, `(?=\p{L})`, `(?!\d)`, `(?>\w+)`,
		`(?C1)`, `(*MARK:u)`, `(*PRUNE)`, `(*SKIP)`, `(*THEN)`, `\K`,
	}
	groupForms := []func(string) string{
		func(s string) string { return "(" + s + ")" },
		func(s string) string { return "(?:" + s + ")" },
		func(s string) string { return "(?i:" + s + ")" },
		func(s string) string { return "(?<g>" + s + ")" },
		func(s string) string { return "(?'g'" + s + ")" },
		func(s string) string { return "(?P<g>" + s + ")" },
		func(s string) string { return "(?|(?<g>" + s + ")|(?<g>b))" },
		func(s string) string { return "(?(DEFINE)(?<s>" + s + "))(?&s)" },
		func(s string) string { return "(?<=(*ACCEPT)(?<g>(?<=" + s + ")a))(?&g)" },
		func(s string) string { return "(?<!(*FAIL)(?<g>(?<=" + s + ")))" },
		func(s string) string { return "(*naplb:(*F)(?:(?<=" + s + ")))" },
	}
	refForms := []string{
		`\1`, `\g1`, `\g{1}`, `\g{-1}`, `\k<g>`, `\k'g'`, `\k{g}`, `(?P=g)`,
		`(?1)`, `(?-1)`, `(?1(1))`, `(?&g)`, `(?P>g)`, `\g<g>`,
		`(?(1)a|b)`, `(?(<g>)a|b)`, `(?(R)a|b)`, `(?(R1)a|b)`, `(?(R&g)a|b)`,
		`(*scs:(1)a)`,
	}
	quants := []string{"", "*", "+", "?", "*?", "+?", "??", "*+", "++", "?+", "{0}", "{1,2}", "{0,2}?", "{1,2}+"}
	malformedFragments := []string{
		`(`, `)`, `[z-a]`, `\`, `\q`, `\x{zz}`, `\o{99}`, `\N{bad}`, `*a`, `a{5,2}`,
		`(?<=a*)b`, `\99`, `(?<9bad>a)`, `(?C999)`, `(*BOGUS)`, `(?<a>x)(?<a>y)`, `(?=a\K)b`,
		`\g{-1}`, `\g-1`, `\g<-1>`, `(?(1)a|b)`, `(?(+1)a|b)`, `(?(12)a|b)`, `(?=\K\1)`, `(?=\1\K)`, `(?=\K\g{g})`,
	}
	replacements := [][]byte{
		[]byte("$0"),
		[]byte("[$1:${g}:$<g>:$$:$&:$`:$':$_:$+:$*MARK]"),
		[]byte(`\u$0-\U$1\E-\L$&`),
		[]byte("${1:+set=$1:unset}"),
		[]byte("$99"),
		[]byte("${unclosed"),
		[]byte(`\x{zz}`),
		{0xff, '$', '0'},
		[]byte("$g\u0301:$g\u203f:$g\u2160:$g\u00b2"),
		[]byte("$\u07ad"),
		[]byte("$\u0661"),
		[]byte("${g\u0301}"),
		[]byte("$<g\u203f>"),
		[]byte(`\g<g` + "\u0301" + `>`),
		[]byte("$<g"),
		[]byte(`\g<g`),
	}
	subjects := [][]byte{
		[]byte(""),
		[]byte("a"),
		[]byte("ab"),
		[]byte("\u2028"),
		[]byte("a\u2028b\u2029c\u0085d"),
		[]byte("aaabbb\r\nabc\x00123"),
		[]byte("éΩ Привет Αθήνα ١٢٣ e\u0301"),
		[]byte("bad\xffutf8\x80ab"),
	}

	isNonQuantifiable := func(atom string) bool {
		switch atom {
		case `^`, `$`, `\A`, `\Z`, `\z`, `\G`, `\b`, `\B`, `\b{g}`, `\B{g}`, `[[:<:]]`, `[[:>:]]`, `\K`,
			`(?C)`, `(?C1)`, `(?C'tag')`, `(?#cmt)`,
			`(*MARK:m)`, `(*:m)`, `(*PRUNE)`, `(*PRUNE:p)`, `(*SKIP)`, `(*SKIP:s)`,
			`(*THEN)`, `(*THEN:t)`, `(*COMMIT)`, `(*FAIL)`:
			return true
		default:
			return false
		}
	}

	allCompileFlags := []uint32{
		pcre2c.OptAnchored, pcre2c.OptNoUTFCheck, pcre2c.OptEndAnchored, pcre2c.OptAllowEmptyClass,
		pcre2c.OptAltBsUX, pcre2c.OptAutoCallout, pcre2c.OptCaseless, pcre2c.OptDollarEndOnly,
		pcre2c.OptDotAll, pcre2c.OptDupNames, pcre2c.OptExtended, pcre2c.OptFirstLine,
		pcre2c.OptMatchUnsetBackref, pcre2c.OptMultiline, pcre2c.OptNeverUCP, pcre2c.OptNeverUTF,
		pcre2c.OptNoAutoCapture, pcre2c.OptNoAutoPossess, pcre2c.OptNoDotStarAnchor, pcre2c.OptNoStartOptimize,
		pcre2c.OptUCP, pcre2c.OptUngreedy, pcre2c.OptUTF, pcre2c.OptNeverBackslashC,
		pcre2c.OptAltCircumflex, pcre2c.OptAltVerbNames, pcre2c.OptUseOffsetLimit, pcre2c.OptExtendedMore,
		pcre2c.OptLiteral, pcre2c.OptMatchInvalidUTF, pcre2c.OptAltExtendedClass,
	}
	allExtraFlags := []uint32{
		pcre2c.ExtraAllowSurrogateEscapes, pcre2c.ExtraBadEscapeIsLiteral, pcre2c.ExtraMatchWord,
		pcre2c.ExtraMatchLine, pcre2c.ExtraEscapedCrIsLf, pcre2c.ExtraAltBsUX,
		pcre2c.ExtraAllowLookaroundBsK, pcre2c.ExtraCaselessRestrict, pcre2c.ExtraASCIIBSD,
		pcre2c.ExtraASCIIBSS, pcre2c.ExtraASCIIBSW, pcre2c.ExtraASCIIPOSIX,
		pcre2c.ExtraASCIIDigit, pcre2c.ExtraPythonOctal, pcre2c.ExtraNoBs0,
		pcre2c.ExtraNeverCallout, pcre2c.ExtraTurkishCasing,
	}
	allNewlines := []pcre.NewlineMode{
		pcre.NewlineDefault, pcre.NewlineLF, pcre.NewlineCR, pcre.NewlineCRLF,
		pcre.NewlineAny, pcre.NewlineAnyCRLF, pcre.NewlineNUL,
	}
	allBSRs := []pcre.BSRMode{pcre.BSRDefault, pcre.BSRUnicode, pcre.BSRAnyCRLF}
	allMatchFlags := []uint32{
		0, pcre2c.OptAnchored, pcre2c.OptEndAnchored, pcre2c.OptNotBOL, pcre2c.OptNotEOL,
		pcre2c.OptNotEmpty, pcre2c.OptNotEmptyAtStart, pcre2c.OptCopyMatchedSubject,
		pcre2c.OptDisableRecurseLoopCheck,
	}
	allSubFlags := []uint32{
		0,
		pcre2c.OptSubstituteGlobal,
		pcre2c.OptSubstituteExtended,
		pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended,
		pcre2c.OptSubstituteUnsetEmpty | pcre2c.OptSubstituteUnknownUnset,
		pcre2c.OptSubstituteLiteral,
		pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteReplacementOnly,
	}

	rng := rand.New(rand.NewSource(104905))
	for iter := 0; iter < 320; iter++ {
		utfCase := iter%2 == 1
		atoms := byteAtoms
		if utfCase {
			atoms = utfAtoms
		}

		var b strings.Builder
		b.WriteString(headers[rng.Intn(len(headers))])
		if rng.Intn(3) == 0 {
			b.WriteString(inlineFlags[rng.Intn(len(inlineFlags))])
		}

		hasNamedG := false
		nTerms := 1 + rng.Intn(4)
		for j := 0; j < nTerms; j++ {
			atom := atoms[rng.Intn(len(atoms))]
			q := ""
			if !isNonQuantifiable(atom) {
				q = quants[rng.Intn(len(quants))]
			}
			term := atom + q
			if !hasNamedG && rng.Intn(3) == 0 {
				gf := groupForms[rng.Intn(len(groupForms))]
				term = gf(term)
				if strings.Contains(term, "g>") || strings.Contains(term, "g'") {
					hasNamedG = true
				}
			} else if hasNamedG && rng.Intn(4) == 0 {
				term = refForms[rng.Intn(len(refForms))]
			}
			if j > 0 && rng.Intn(4) == 0 {
				b.WriteByte('|')
			}
			b.WriteString(term)
		}
		if rng.Intn(7) == 0 {
			b.WriteString(malformedFragments[rng.Intn(len(malformedFragments))])
		}

		var compOpts uint32
		if utfCase {
			compOpts |= pcre2c.OptUTF
			if rng.Intn(2) == 0 {
				compOpts |= pcre2c.OptUCP
			}
		}
		for k := 0; k < 2; k++ {
			if rng.Intn(3) == 0 {
				compOpts |= allCompileFlags[rng.Intn(len(allCompileFlags))]
			}
		}
		if hasNamedG && rng.Intn(2) == 0 {
			compOpts |= pcre2c.OptDupNames
		}
		var extraOpts uint32
		if rng.Intn(3) == 0 {
			extraOpts |= allExtraFlags[rng.Intn(len(allExtraFlags))]
		}

		subj := subjects[rng.Intn(len(subjects))]
		if utfCase && (compOpts&pcre2c.OptMatchInvalidUTF) == 0 && bytes.Contains(subj, []byte{0xff}) && rng.Intn(2) == 0 {
			subj = subjects[4]
		}
		startOff := 0
		if len(subj) > 0 && rng.Intn(4) == 0 {
			startOff = rng.Intn(len(subj) + 1)
			if utfCase && (compOpts&pcre2c.OptMatchInvalidUTF) == 0 {
				for startOff > 0 && startOff < len(subj) && (subj[startOff]&0xC0) == 0x80 {
					startOff--
				}
			}
		}
		hasOffLim := (compOpts&pcre2c.OptUseOffsetLimit) != 0 && rng.Intn(2) == 0
		offLim := 0
		if hasOffLim {
			offLim = rng.Intn(len(subj) + 2)
		}

		mOpts := allMatchFlags[rng.Intn(len(allMatchFlags))]
		repl := replacements[rng.Intn(len(replacements))]
		subOpts := allSubFlags[rng.Intn(len(allSubFlags))]

		runDifferentialFuzzCase(t, fuzzDifferentialSpec{
			Pat:         []byte(b.String()),
			Subj:        subj,
			Repl:        repl,
			CompOpts:    compOpts,
			ExtraOpts:   extraOpts,
			Newline:     allNewlines[rng.Intn(len(allNewlines))],
			BSR:         allBSRs[rng.Intn(len(allBSRs))],
			MatchOpts:   mOpts,
			StartOffset: startOff,
			HasOffLim:   hasOffLim,
			OffsetLimit: offLim,
			RunDFA:      true,
			DFAShortest: rng.Intn(4) == 0,
			DFAMaxRes:   rng.Intn(4),
			RunPartial:  rng.Intn(2) == 0,
			RunSub:      true,
			SubOpts:     subOpts,
			SubSkip:     rng.Intn(3),
			SubStop:     rng.Intn(3),
			CalloutMode: rng.Intn(3),
		})
	}
}

func makeCConvertConfig(cfg pcre.ConvertConfig) pcre2c.ConvertConfig {
	var cOpts uint32
	switch cfg.Mode {
	case pcre.ConvertModeGlob:
		cOpts |= pcre2c.ConvertGlob
	case pcre.ConvertModePosixBasic:
		cOpts |= pcre2c.ConvertPosixBasic
	case pcre.ConvertModePosixExtended:
		cOpts |= pcre2c.ConvertPosixExtended
	case 0:
	default:
		cOpts |= pcre2c.ConvertGlob | pcre2c.ConvertPosixBasic
	}
	if cfg.UTF {
		cOpts |= pcre2c.ConvertUTF
	}
	if cfg.NoUTFCheck {
		cOpts |= pcre2c.ConvertNoUTFCheck
	}
	// In PCRE2 C, PCRE2_CONVERT_GLOB_NO_WILD_SEPARATOR (0x30) and
	// PCRE2_CONVERT_GLOB_NO_STARSTAR (0x50) include the PCRE2_CONVERT_GLOB bit
	// (0x10), so combining them with POSIX modes triggers PCRE2_ERROR_BADOPTION.
	// When cfg.Mode == 0 (unset mode in Go), omit bit 0x10 so C also sees
	// pattype == 0 and returns PCRE2_ERROR_BADOPTION.
	if cfg.GlobNoWildSeparator {
		if cfg.Mode != 0 {
			cOpts |= pcre2c.ConvertGlobNoWildSeparator
		} else {
			cOpts |= pcre2c.ConvertGlobNoWildSeparator &^ pcre2c.ConvertGlob
		}
	}
	if cfg.GlobNoStarStar {
		if cfg.Mode != 0 {
			cOpts |= pcre2c.ConvertGlobNoStarStar
		} else {
			cOpts |= pcre2c.ConvertGlobNoStarStar &^ pcre2c.ConvertGlob
		}
	}
	esc, _ := cfg.GlobEscape.Byte()
	maxLen, hasMax := cfg.MaxOutputLength.Get()
	cMaxLen := maxLen
	if hasMax && maxLen >= 0 && maxLen < math.MaxInt {
		// C's pcre2_pattern_convert blength includes the trailing NUL terminator.
		cMaxLen = maxLen + 1
	}
	return pcre2c.ConvertConfig{
		Options:            cOpts,
		GlobSeparator:      cfg.GlobSeparator,
		GlobEscape:         esc,
		HasGlobEscape:      cfg.GlobEscape.IsCustom(),
		MaxOutputLength:    cMaxLen,
		HasMaxOutputLength: hasMax,
	}
}

func runDifferentialConvertFuzzCase(t testing.TB, pat, subj []byte, goCfg pcre.ConvertConfig) convertParityKind {
	t.Helper()
	if goCfg.NoUTFCheck && !utf8.Valid(pat) {
		goCfg.NoUTFCheck = false
	}
	cCfg := makeCConvertConfig(goCfg)
	if cCfg.HasMaxOutputLength && cCfg.MaxOutputLength < 0 {
		// Negative MaxOutputLength is Go-specific ConfigError; C uses unsigned PCRE2_SIZE.
		_, goErr := pcre.ConvertPatternBytes(pat, goCfg)
		if !errors.Is(goErr, pcre.ErrInvalidConfig) {
			t.Errorf("ConvertPatternBytes(%q, MaxOutputLength=%d) = %v, want ErrInvalidConfig", pat, cCfg.MaxOutputLength, goErr)
			return convertParityFailed
		}
		return convertParityRejectedExact
	}

	cConv, cConvErr := pcre2c.ConvertPattern(pat, cCfg)
	goConv, goConvErr := pcre.ConvertPatternBytes(pat, goCfg)
	label := fmt.Sprintf("convert pat=%q cfg=%+v", pat, goCfg)
	kind := compareDifferentialConvert(t, label, pat, goCfg, cCfg, goConv, goConvErr, cConv, cConvErr)
	if kind == convertParityExact || kind == convertParityApprovedNegClassException {
		var compOpts uint32
		if goCfg.UTF {
			compOpts |= pcre2c.OptUTF
			if goCfg.NoUTFCheck {
				compOpts |= pcre2c.OptNoUTFCheck
			}
		}
		runDifferentialFuzzCase(t, fuzzDifferentialSpec{
			Pat:      goConv,
			Subj:     subj,
			CompOpts: compOpts,
			RunDFA:   true,
		})
	}
	return kind
}

func TestApprovedNativeCompatibilityExceptions(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	collectSpans := func(r pcre.DFAMatchResult) []pcre.Span {
		out := make([]pcre.Span, r.Count())
		for i := range out {
			out[i], _ = r.At(i)
		}
		return out
	}

	// --- Part 1: DFA UTF quantified OP_ANY Unicode newline exception ---
	// 1a. Positive approved divergences: verify raw C DFA exhibits the native >=256
	// bug, Go DFA matches expected spans, ordinary C matcher cross-checks where
	// valid, and compareDifferentialDFAMatch classifies them as approved exceptions
	// rather than exact parity.
	type dfaApprovedCase struct {
		name          string
		pat           string
		opts          uint32
		nl            pcre.NewlineMode
		subj          string
		dfaOpts       uint32
		maxResults    pcre.OptInt
		wantGoOK      bool
		wantGoSpans   []pcre.Span
		wantGoCount   int
		wantCMatched  bool
		wantCFirstEnd int
		wantKind      dfaParityKind
	}
	dfaCases := []dfaApprovedCase{
		{
			name:          "dot_plus_ls_only",
			pat:           `.+`,
			opts:          pcre2c.OptUTF,
			nl:            pcre.NewlineAny,
			subj:          "\u2028",
			wantGoOK:      false,
			wantCMatched:  true,
			wantCFirstEnd: 3,
			wantKind:      dfaParityApprovedUnicodeNewlineException,
		},
		{
			name:          "dot_plus_ps_only_ucp",
			pat:           `.+`,
			opts:          pcre2c.OptUTF | pcre2c.OptUCP,
			nl:            pcre.NewlineAny,
			subj:          "\u2029",
			wantGoOK:      false,
			wantCMatched:  true,
			wantCFirstEnd: 3,
			wantKind:      dfaParityApprovedUnicodeNewlineException,
		},
		{
			name:          "dot_plus_surrounding_text",
			pat:           `.+`,
			opts:          pcre2c.OptUTF,
			nl:            pcre.NewlineAny,
			subj:          "a\u2028b",
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(0, 1)},
			wantGoCount:   1,
			wantCMatched:  true,
			wantCFirstEnd: 5,
			wantKind:      dfaParityApprovedUnicodeNewlineException,
		},
		{
			name:          "dot_star_no_auto_possess_all_spans",
			pat:           `(*NO_AUTO_POSSESS).*`,
			opts:          pcre2c.OptUTF,
			nl:            pcre.NewlineAny,
			subj:          "a\u2028b",
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(0, 1), pcre.NewSpan(0, 0)},
			wantGoCount:   2,
			wantCMatched:  true,
			wantCFirstEnd: 5,
			wantKind:      dfaParityApprovedUnicodeNewlineException,
		},
		{
			name:          "bounded_repeat_exact_2",
			pat:           `.{2}`,
			opts:          pcre2c.OptUTF,
			nl:            pcre.NewlineAny,
			subj:          "a\u2028bc",
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(4, 6)},
			wantGoCount:   1,
			wantCMatched:  true,
			wantCFirstEnd: 4,
			wantKind:      dfaParityApprovedUnicodeNewlineException,
		},
		{
			name:          "bounded_repeat_upto_shortest",
			pat:           `.{2,3}?`,
			opts:          pcre2c.OptUTF,
			nl:            pcre.NewlineAny,
			subj:          "a\u2029bc",
			dfaOpts:       pcre2c.OptDFAShortest,
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(4, 6)},
			wantGoCount:   1,
			wantCMatched:  true,
			wantCFirstEnd: 4,
			wantKind:      dfaParityApprovedUnicodeNewlineException,
		},
		{
			name:          "slashN_under_dotall_still_excludes_ls",
			pat:           `\N+`,
			opts:          pcre2c.OptUTF | pcre2c.OptDotAll,
			nl:            pcre.NewlineAny,
			subj:          "a\u2028b",
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(0, 1)},
			wantGoCount:   1,
			wantCMatched:  true,
			wantCFirstEnd: 5,
			wantKind:      dfaParityApprovedUnicodeNewlineException,
		},
		{
			name:          "alternation_full_span_list",
			pat:           `(*NO_AUTO_POSSESS)a.+|.`,
			opts:          pcre2c.OptUTF,
			nl:            pcre.NewlineAny,
			subj:          "abc\u2028d",
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(0, 3), pcre.NewSpan(0, 2), pcre.NewSpan(0, 1)},
			wantGoCount:   3,
			wantCMatched:  true,
			wantCFirstEnd: 7,
			wantKind:      dfaParityApprovedUnicodeNewlineException,
		},
		{
			name:          "max_results_overflow_truncation",
			pat:           `(*NO_AUTO_POSSESS).+`,
			opts:          pcre2c.OptUTF,
			nl:            pcre.NewlineAny,
			subj:          "ab\u2029cd",
			maxResults:    pcre.SomeInt(1),
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(0, 2)},
			wantGoCount:   1,
			wantCMatched:  true,
			wantCFirstEnd: 7,
			wantKind:      dfaParityApprovedUnicodeNewlineException,
		},
		// Exact-parity controls (U+0085 < 256, NewlineLF, OptDotAll on '.'):
		{
			name:          "control_nel_exact_parity",
			pat:           `.+`,
			opts:          pcre2c.OptUTF,
			nl:            pcre.NewlineAny,
			subj:          "a\u0085b",
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(0, 1)},
			wantGoCount:   1,
			wantCMatched:  true,
			wantCFirstEnd: 1,
			wantKind:      dfaParityExact,
		},
		{
			name:          "control_newline_lf_exact_parity",
			pat:           `.+`,
			opts:          pcre2c.OptUTF,
			nl:            pcre.NewlineLF,
			subj:          "a\u2028b",
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(0, 5)},
			wantGoCount:   1,
			wantCMatched:  true,
			wantCFirstEnd: 5,
			wantKind:      dfaParityExact,
		},
		{
			name:          "control_dotall_dot_exact_parity",
			pat:           `.+`,
			opts:          pcre2c.OptUTF | pcre2c.OptDotAll,
			nl:            pcre.NewlineAny,
			subj:          "a\u2028b",
			wantGoOK:      true,
			wantGoSpans:   []pcre.Span{pcre.NewSpan(0, 5)},
			wantGoCount:   1,
			wantCMatched:  true,
			wantCFirstEnd: 5,
			wantKind:      dfaParityExact,
		},
	}

	approvedDFACount := 0
	exactDFACount := 0
	for _, tc := range dfaCases {
		cPat, err := pcre2c.Compile([]byte(tc.pat), pcre2c.CompileConfig{
			Options: tc.opts,
			Newline: newlineModeToC(tc.nl),
		})
		if err != nil {
			t.Fatalf("%s: pcre2c.Compile failed: %v", tc.name, err)
		}
		goPat, err := pcre.Compile(ctx, cpol, tc.pat, goCompileConfigFromC(tc.opts, 0, tc.nl, 0, pcre.NoInt(), pcre.NoUint32(), nil))
		if err != nil {
			cPat.Close()
			t.Fatalf("%s: pcre.Compile failed: %v", tc.name, err)
		}

		maxR, hasMaxR := tc.maxResults.Get()
		cWS := make([]int32, 1000)
		cWS[0] = -1
		cCfg := pcre2c.MatchConfig{
			Options:        tc.dfaOpts,
			HasOvector:     hasMaxR,
			Ovector:        uint32(max(maxR, 0)),
			DFAWorkspace:   cWS,
			RecordCallouts: true,
		}
		cRes := cPat.DFAMatch([]byte(tc.subj), cCfg)
		if cRes.Matched != tc.wantCMatched || (tc.wantCMatched && len(cRes.Ovector) > 0 && cRes.Ovector[0].End != tc.wantCFirstEnd) {
			cPat.Close()
			t.Fatalf("%s: raw C DFA = (matched=%v, ovec=%+v), want (matched=%v, firstEnd=%d)",
				tc.name, cRes.Matched, cRes.Ovector, tc.wantCMatched, tc.wantCFirstEnd)
		}

		goRes, goOK, mErr := goPat.DFAMatchBytes(
			ctx,
			epol,
			[]byte(tc.subj),
			goDFAMatchConfigFromC(tc.dfaOpts, 0, pcre.NoInt(), tc.maxResults, pcre.NewDFAWorkspace(1000), nil),
		)
		if mErr != nil || goOK != tc.wantGoOK {
			cPat.Close()
			t.Fatalf("%s: Go DFA = (ok=%v, err=%v), want (ok=%v, nil)", tc.name, goOK, mErr, tc.wantGoOK)
		}
		if goOK {
			gotSpans := collectSpans(goRes)
			if goRes.Count() != tc.wantGoCount || !slices.Equal(gotSpans, tc.wantGoSpans) {
				cPat.Close()
				t.Fatalf("%s: Go DFA spans=%v count=%d, want spans=%v count=%d",
					tc.name, gotSpans, goRes.Count(), tc.wantGoSpans, tc.wantGoCount)
			}
		}

		kind := compareDifferentialDFAMatch(
			t, "test", 0, []byte(tc.pat), []byte(tc.subj), tc.name,
			cPat, testinput.SubjectConfig{}, tc.dfaOpts, hasMaxR, maxR,
			goRes, goOK, mErr, &goCalloutTrace{}, cRes, true, false,
		)
		cPat.Close()
		if kind != tc.wantKind {
			t.Fatalf("%s: compareDifferentialDFAMatch kind=%v, want %v", tc.name, kind, tc.wantKind)
		}
		switch kind {
		case dfaParityApprovedUnicodeNewlineException:
			approvedDFACount++
		case dfaParityExact:
			exactDFACount++
		}
	}
	if approvedDFACount != 9 || exactDFACount != 3 {
		t.Fatalf("DFA parity classification counts = (approved=%d, exact=%d), want (9, 3)", approvedDFACount, exactDFACount)
	}

	// 1b. Negative DFA comparator checks: prove both a wrong Go newline result (including
	// copying C's [0,3] / [0,5] bug!) and unrelated DFA discrepancies fail verification.
	cDotPlusAny, err := pcre2c.Compile([]byte(`.+`), pcre2c.CompileConfig{
		Options: pcre2c.OptUTF,
		Newline: pcre2c.NewlineAny,
	})
	if err != nil {
		t.Fatalf("pcre2c.Compile(.+) failed: %v", err)
	}
	defer cDotPlusAny.Close()

	goDotAllPat, err := pcre.Compile(ctx, cpol, `.+`, pcre.CompileConfig{
		UTF:     true,
		DotAll:  true,
		Newline: pcre.NewlineAny,
	})
	if err != nil {
		t.Fatalf("pcre.Compile(.+ DOTALL) failed: %v", err)
	}
	wrongSpanOnLS, _, _ := goDotAllPat.DFAMatchBytes(ctx, epol, []byte("\u2028"), pcre.DFAMatchConfig{})
	wrongSpanOnSurrounding, _, _ := goDotAllPat.DFAMatchBytes(ctx, epol, []byte("a\u2028b"), pcre.DFAMatchConfig{})
	wrongPartialOnLS, _ := goDotAllPat.DFAPartialMatchBytes(ctx, epol, []byte("\u2028"), pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft})

	goShortPat, err := pcre.Compile(ctx, cpol, `.{2}`, pcre.CompileConfig{UTF: true, Newline: pcre.NewlineAny})
	if err != nil {
		t.Fatalf("pcre.Compile(.{2}) failed: %v", err)
	}
	wrongTwoByteSpan, _, _ := goShortPat.DFAMatchBytes(ctx, epol, []byte("abc"), pcre.DFAMatchConfig{})

	cWS := make([]int32, 1000)
	cWS[0] = -1
	rawCOnLS := cDotPlusAny.DFAMatch([]byte("\u2028"), pcre2c.MatchConfig{DFAWorkspace: cWS})
	cWS[0] = -1
	rawCOnSurrounding := cDotPlusAny.DFAMatch([]byte("a\u2028b"), pcre2c.MatchConfig{DFAWorkspace: cWS})
	cWS[0] = -1
	rawCOnABC := cDotPlusAny.DFAMatch([]byte("abc"), pcre2c.MatchConfig{DFAWorkspace: cWS})
	cWS[0] = -1
	rawCPartialOnLS := cDotPlusAny.DFAMatch([]byte("\u2028"), pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft, DFAWorkspace: cWS})

	// Wrong Go newline result on "\u2028" (copying C's [0,3] bug!) must fail.
	rec1 := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAMatch(rec1, "neg", 0, []byte(`.+`), []byte("\u2028"), "wrong-go-ls", cDotPlusAny, testinput.SubjectConfig{}, 0, false, 0, wrongSpanOnLS, true, nil, &goCalloutTrace{}, rawCOnLS, true, false); got != dfaParityFailed || !rec1.Failed() {
		t.Fatalf("wrong Go [0,3] on \\u2028 passed comparator: kind=%v msgs=%v", got, rec1.msgs)
	}
	// Wrong Go newline result on "a\u2028b" (copying C's [0,5] bug!) must fail.
	rec2 := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAMatch(rec2, "neg", 0, []byte(`.+`), []byte("a\u2028b"), "wrong-go-surrounding", cDotPlusAny, testinput.SubjectConfig{}, 0, false, 0, wrongSpanOnSurrounding, true, nil, &goCalloutTrace{}, rawCOnSurrounding, true, false); got != dfaParityFailed || !rec2.Failed() {
		t.Fatalf("wrong Go [0,5] on a\\u2028b passed comparator: kind=%v msgs=%v", got, rec2.msgs)
	}
	// Wrong Go false-negative NoMatch on "a\u2028b" must fail.
	rec3 := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAMatch(rec3, "neg", 0, []byte(`.+`), []byte("a\u2028b"), "wrong-go-nomatch", cDotPlusAny, testinput.SubjectConfig{}, 0, false, 0, pcre.DFAMatchResult{}, false, nil, &goCalloutTrace{}, rawCOnSurrounding, true, false); got != dfaParityFailed || !rec3.Failed() {
		t.Fatalf("wrong Go NoMatch on a\\u2028b passed comparator: kind=%v msgs=%v", got, rec3.msgs)
	}
	// Wrong Go partial Complete [0,3] on "\u2028" must fail (both single-quantifier and alternation).
	rec4 := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAPartial(rec4, "wrong-go-partial-ls", cDotPlusAny, testinput.SubjectConfig{}, pcre.PartialSoft, 0, false, 0, wrongPartialOnLS, nil, &goCalloutTrace{}, rawCPartialOnLS, []byte("\u2028"), true, false); got != dfaParityFailed || !rec4.Failed() {
		t.Fatalf("wrong Go partial Complete [0,3] on \\u2028 passed comparator: kind=%v msgs=%v", got, rec4.msgs)
	}
	cAltAny, err := pcre2c.Compile([]byte(`a.+|.`), pcre2c.CompileConfig{
		Options: pcre2c.OptUTF,
		Newline: pcre2c.NewlineAny,
	})
	if err != nil {
		t.Fatalf("pcre2c.Compile(a.+|.) failed: %v", err)
	}
	defer cAltAny.Close()
	cWS[0] = -1
	rawCAltPartialOnLS := cAltAny.DFAMatch([]byte("\u2028"), pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft, DFAWorkspace: cWS})
	rec4Alt := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAPartial(rec4Alt, "wrong-go-partial-alt-ls", cAltAny, testinput.SubjectConfig{}, pcre.PartialSoft, 0, false, 0, wrongPartialOnLS, nil, &goCalloutTrace{}, rawCAltPartialOnLS, []byte("\u2028"), true, false); got != dfaParityFailed || !rec4Alt.Failed() {
		t.Fatalf("wrong Go partial Complete [0,3] on a.+|. against \\u2028 passed comparator: kind=%v msgs=%v", got, rec4Alt.msgs)
	}
	// Wrong Go PartialOutcomeNoMatch on ".+b" against "\u2028a" (where ordinary pcre2_match
	// returns PCRE2_ERROR_PARTIAL = -2 at [3,4]) must also fail.
	cDotPlusBAny, err := pcre2c.Compile([]byte(`.+b`), pcre2c.CompileConfig{
		Options: pcre2c.OptUTF,
		Newline: pcre2c.NewlineAny,
	})
	if err != nil {
		t.Fatalf("pcre2c.Compile(.+b) failed: %v", err)
	}
	defer cDotPlusBAny.Close()
	cWS[0] = -1
	rawCDotPlusBPartial := cDotPlusBAny.DFAMatch([]byte("\u2028a"), pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft, DFAWorkspace: cWS})
	rec4MissPart := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAPartial(rec4MissPart, "wrong-go-missing-partial", cDotPlusBAny, testinput.SubjectConfig{}, pcre.PartialSoft, 0, false, 0, pcre.DFAPartialMatchResult{}, nil, &goCalloutTrace{}, rawCDotPlusBPartial, []byte("\u2028a"), true, false); got != dfaParityFailed || !rec4MissPart.Failed() {
		t.Fatalf("wrong Go PartialOutcomeNoMatch on .+b against \\u2028a passed comparator: kind=%v msgs=%v", got, rec4MissPart.msgs)
	}
	// Wrong Go partial at ps.Start >= cOrdPRes.StartChar (missing a complete match at ps.Start)
	// and wrong Go early partial at ps.Start < cOrdPRes.StartChar (no partial match at ps.Start) must fail.
	cAltBumpPat, err := pcre2c.Compile([]byte(`.{3}|b`), pcre2c.CompileConfig{
		Options: pcre2c.OptUTF,
		Newline: pcre2c.NewlineAny,
	})
	if err != nil {
		t.Fatalf("pcre2c.Compile(.{3}|b) failed: %v", err)
	}
	defer cAltBumpPat.Close()
	goLatePartPat, err := pcre.Compile(ctx, cpol, `b.{2}`, pcre.CompileConfig{UTF: true, Newline: pcre.NewlineAny})
	if err != nil {
		t.Fatalf("pcre.Compile(b.{2}) failed: %v", err)
	}
	wrongLatePartial, _ := goLatePartPat.DFAPartialMatchBytes(ctx, epol, []byte("\u2028ab"), pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft})
	cWS[0] = -1
	rawCAltBump := cAltBumpPat.DFAMatch([]byte("\u2028ab"), pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft, DFAWorkspace: cWS})
	rec4LatePart := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAPartial(rec4LatePart, "wrong-go-late-partial", cAltBumpPat, testinput.SubjectConfig{}, pcre.PartialSoft, 0, false, 0, wrongLatePartial, nil, &goCalloutTrace{}, rawCAltBump, []byte("\u2028ab"), true, false); got != dfaParityFailed || !rec4LatePart.Failed() {
		t.Fatalf("wrong Go late partial [4,5] on .{3}|b against \\u2028ab passed comparator: kind=%v msgs=%v", got, rec4LatePart.msgs)
	}

	cSingleBumpPat, err := pcre2c.Compile([]byte(`(?:xbcde)?b.{2}`), pcre2c.CompileConfig{
		Options: pcre2c.OptUTF,
		Newline: pcre2c.NewlineAny,
	})
	if err != nil {
		t.Fatalf("pcre2c.Compile((?:xbcde)?b.{2}) failed: %v", err)
	}
	defer cSingleBumpPat.Close()
	if !cSingleBumpPat.CanCrossCheckDFAPartialSoftWithOrdinary() {
		t.Fatalf("CanCrossCheckDFAPartialSoftWithOrdinary((?:xbcde)?b.{2}) = false, want true")
	}
	goEarlyPartPat, err := pcre.Compile(ctx, cpol, `.{8}`, pcre.CompileConfig{UTF: true, DotAll: true, Newline: pcre.NewlineAny})
	if err != nil {
		t.Fatalf("pcre.Compile(.{8} DOTALL) failed: %v", err)
	}
	wrongEarlyPartial, _ := goEarlyPartPat.DFAPartialMatchBytes(ctx, epol, []byte("\u2028xbcd"), pcre.DFAPartialMatchConfig{Mode: pcre.PartialSoft})
	cWS[0] = -1
	rawCSingleBump := cSingleBumpPat.DFAMatch([]byte("\u2028xbcd"), pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft, DFAWorkspace: cWS})
	rec4EarlyPart := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAPartial(rec4EarlyPart, "wrong-go-early-partial", cSingleBumpPat, testinput.SubjectConfig{}, pcre.PartialSoft, 0, false, 0, wrongEarlyPartial, nil, &goCalloutTrace{}, rawCSingleBump, []byte("\u2028xbcd"), true, false); got != dfaParityFailed || !rec4EarlyPart.Failed() {
		t.Fatalf("wrong Go early partial [0,7] on (?:xbcde)?b.{2} against \\u2028xbcd passed comparator: kind=%v msgs=%v", got, rec4EarlyPart.msgs)
	}
	goMidUTFPartPat, err := pcre.Compile(ctx, cpol, `.{8}`, pcre.CompileConfig{DotAll: true})
	if err != nil {
		t.Fatalf("pcre.Compile(.{8} byte DOTALL) failed: %v", err)
	}
	wrongMidUTFPartial, _ := goMidUTFPartPat.DFAPartialMatchBytes(ctx, epol, []byte("\u2028xbcd"), pcre.DFAPartialMatchConfig{
		Mode:        pcre.PartialSoft,
		StartOffset: 1,
	})
	rec4MidUTFPart := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAPartial(rec4MidUTFPart, "wrong-go-midutf-partial", cSingleBumpPat, testinput.SubjectConfig{}, pcre.PartialSoft, 0, false, 0, wrongMidUTFPartial, nil, &goCalloutTrace{}, rawCSingleBump, []byte("\u2028xbcd"), true, false); got != dfaParityFailed || !rec4MidUTFPart.Failed() {
		t.Fatalf("wrong Go mid-UTF partial [1,7] on (?:xbcde)?b.{2} against \\u2028xbcd passed comparator: kind=%v msgs=%v", got, rec4MidUTFPart.msgs)
	}

	// Valid EndAnchored + DFAMatchShortest, EndAnchored + alternation, and PartialSoft
	// anchor/\X/DFAMatchShortest/bumpalong combinations must not false-fail against ordinary pcre2_match.
	for _, edge := range []fuzzDifferentialSpec{
		{
			Pat:         []byte(`.+`),
			Subj:        []byte("a\u2028"),
			CompOpts:    pcre2c.OptUTF | pcre2c.OptEndAnchored,
			Newline:     pcre.NewlineAny,
			RunDFA:      true,
			DFAShortest: true,
		},
		{
			Pat:      []byte(".+|ab\u2028c"),
			Subj:     []byte("ab\u2028"),
			CompOpts: pcre2c.OptUTF | pcre2c.OptEndAnchored,
			Newline:  pcre.NewlineAny,
			RunDFA:   true,
		},
		{
			Pat:        []byte(`.{3}|b`),
			Subj:       []byte("\u2028ab"),
			CompOpts:   pcre2c.OptUTF,
			Newline:    pcre.NewlineAny,
			RunDFA:     true,
			RunPartial: true,
		},
		{
			Pat:        []byte(`(?:xbcde)?b.{2}`),
			Subj:       []byte("\u2028xbcd"),
			CompOpts:   pcre2c.OptUTF,
			Newline:    pcre.NewlineAny,
			RunDFA:     true,
			RunPartial: true,
		},
		{
			Pat:        []byte(`.{2}\z\A`),
			Subj:       []byte("\u2028ab"),
			CompOpts:   pcre2c.OptUTF,
			Newline:    pcre.NewlineAny,
			RunDFA:     true,
			RunPartial: true,
		},
		{
			Pat:        []byte(`.{2}$(?!)`),
			Subj:       []byte("\u2028ab"),
			CompOpts:   pcre2c.OptUTF,
			Newline:    pcre.NewlineAny,
			RunDFA:     true,
			RunPartial: true,
		},
		{
			Pat:        []byte(`a.{2}\z^`),
			Subj:       []byte("\u2028abb"),
			CompOpts:   pcre2c.OptUTF,
			Newline:    pcre.NewlineAny,
			RunDFA:     true,
			RunPartial: true,
		},
		{
			Pat:        []byte(`a.{2}\R^`),
			Subj:       []byte("\u2028abb\r"),
			CompOpts:   pcre2c.OptUTF,
			Newline:    pcre.NewlineAny,
			RunDFA:     true,
			RunPartial: true,
		},
		{
			Pat:        []byte(`a.{2}\X^`),
			Subj:       []byte("\u2028abbc"),
			CompOpts:   pcre2c.OptUTF,
			Newline:    pcre.NewlineAny,
			RunDFA:     true,
			RunPartial: true,
		},
		{
			Pat:        []byte(`(*NO_AUTO_POSSESS).+\R^`),
			Subj:       []byte("\u2028ab\r"),
			CompOpts:   pcre2c.OptUTF,
			Newline:    pcre.NewlineAny,
			RunDFA:     true,
			RunPartial: true,
		},
	} {
		runDifferentialFuzzCase(t, edge)
	}
	for _, crlfPat := range []string{`.\A`, `.+\A`, `\R\A`, `\R{1,2}\A`} {
		cPSBlock, err := pcre2c.Compile([]byte(crlfPat), pcre2c.CompileConfig{
			Options: pcre2c.OptUTF,
			Newline: pcre2c.NewlineCRLF,
		})
		if err != nil {
			t.Fatalf("pcre2c.Compile(%q, CRLF) failed: %v", crlfPat, err)
		}
		gotOK := cPSBlock.CanCrossCheckDFAPartialSoftWithOrdinary()
		cPSBlock.Close()
		if gotOK {
			t.Fatalf("CanCrossCheckDFAPartialSoftWithOrdinary(%q, CRLF) = true, want false", crlfPat)
		}
	}
	for _, anyCase := range []struct {
		pat  string
		want bool
	}{
		{`(?:xa)?b.{2}`, true},
		{`(?:\Ga)?b.{2}`, false},
		{`(?:a.{3})?`, true},
		{`(*NOTEMPTY_ATSTART)(?:a.{3})?`, false},
	} {
		cPSAny, err := pcre2c.Compile([]byte(anyCase.pat), pcre2c.CompileConfig{
			Options: pcre2c.OptUTF,
			Newline: pcre2c.NewlineAny,
		})
		if err != nil {
			t.Fatalf("pcre2c.Compile(%q, ANY) failed: %v", anyCase.pat, err)
		}
		gotOK := cPSAny.CanCrossCheckDFAPartialSoftWithOrdinary()
		cPSAny.Close()
		if gotOK != anyCase.want {
			t.Fatalf("CanCrossCheckDFAPartialSoftWithOrdinary(%q, ANY) = %v, want %v", anyCase.pat, gotOK, anyCase.want)
		}
	}
	cNoAutoAny, err := pcre2c.Compile([]byte(`(*NO_AUTO_POSSESS).+`), pcre2c.CompileConfig{
		Options: pcre2c.OptUTF,
		Newline: pcre2c.NewlineAny,
	})
	if err != nil {
		t.Fatalf("pcre2c.Compile((*NO_AUTO_POSSESS).+) failed: %v", err)
	}
	defer cNoAutoAny.Close()
	goNoAutoAny, err := pcre.Compile(ctx, cpol, `(*NO_AUTO_POSSESS).+`, pcre.CompileConfig{
		UTF:     true,
		Newline: pcre.NewlineAny,
	})
	if err != nil {
		t.Fatalf("pcre.Compile((*NO_AUTO_POSSESS).+) failed: %v", err)
	}
	cWS[0] = -1
	cPartShort := cNoAutoAny.DFAMatch([]byte("ab\u2028"), pcre2c.MatchConfig{
		Options:      pcre2c.OptPartialSoft | pcre2c.OptDFAShortest,
		DFAWorkspace: cWS,
	})
	goPartShort, pShortErr := goNoAutoAny.DFAPartialMatchBytes(ctx, epol, []byte("ab\u2028"), pcre.DFAPartialMatchConfig{
		Mode:     pcre.PartialSoft,
		Shortest: true,
	})
	if got := compareDifferentialDFAPartial(t, "partial-shortest-ab-ls", cNoAutoAny, testinput.SubjectConfig{}, pcre.PartialSoft, pcre2c.OptDFAShortest, false, 0, goPartShort, pShortErr, &goCalloutTrace{}, cPartShort, []byte("ab\u2028"), true, false); got == dfaParityFailed {
		t.Fatalf("valid PartialSoft+DFAMatchShortest on ab\\u2028 failed comparator")
	}
	// Unrelated DFA discrepancy on ASCII subject "abc" ([0,2] vs [0,3]) must fail.
	rec5 := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAMatch(rec5, "neg", 0, []byte(`.+`), []byte("abc"), "unrelated-abc", cDotPlusAny, testinput.SubjectConfig{}, 0, false, 0, wrongTwoByteSpan, true, nil, &goCalloutTrace{}, rawCOnABC, true, false); got != dfaParityFailed || !rec5.Failed() {
		t.Fatalf("unrelated DFA discrepancy on abc passed comparator: kind=%v msgs=%v", got, rec5.msgs)
	}
	// Unrelated DFA discrepancy under NewlineLF on "a\u2028b" ([0,1] vs [0,5]) must fail.
	cDotPlusLF, err := pcre2c.Compile([]byte(`.+`), pcre2c.CompileConfig{
		Options: pcre2c.OptUTF,
		Newline: pcre2c.NewlineLF,
	})
	if err != nil {
		t.Fatalf("pcre2c.Compile(.+ LF) failed: %v", err)
	}
	defer cDotPlusLF.Close()
	goOneBytePat, _ := pcre.Compile(ctx, cpol, `.`, pcre.CompileConfig{UTF: true})
	oneByteSpan, _, _ := goOneBytePat.DFAMatchBytes(ctx, epol, []byte("a\u2028b"), pcre.DFAMatchConfig{})
	cWS[0] = -1
	rawCLF := cDotPlusLF.DFAMatch([]byte("a\u2028b"), pcre2c.MatchConfig{DFAWorkspace: cWS})
	rec6 := &tbProbeRecorder{TB: t}
	if got := compareDifferentialDFAMatch(rec6, "neg", 0, []byte(`.+`), []byte("a\u2028b"), "unrelated-lf", cDotPlusLF, testinput.SubjectConfig{}, 0, false, 0, oneByteSpan, true, nil, &goCalloutTrace{}, rawCLF, true, false); got != dfaParityFailed || !rec6.Failed() {
		t.Fatalf("unrelated DFA discrepancy under NewlineLF passed comparator: kind=%v msgs=%v", got, rec6.msgs)
	}
	// Multi-span discrepancies where longest span matches ordinary pcre2_match must still fail
	// whenever HasQuantifiedAnyNewlineBug is false (no OP_ANY, NewlineLF, or OptDotAll).
	for _, nonBug := range []struct {
		name string
		pat  string
		opts uint32
		nl   uint32
		subj string
		go1  pcre.DFAMatchResult
	}{
		{
			name: "non_op_any_multi_span",
			pat:  `a+|ab`,
			opts: pcre2c.OptUTF,
			nl:   pcre2c.NewlineAny,
			subj: "ab\u2028",
			go1:  wrongTwoByteSpan, // [0,2] only, missing [0,1]
		},
		{
			name: "newline_lf_multi_span",
			pat:  `(*NO_AUTO_POSSESS).+`,
			opts: pcre2c.OptUTF,
			nl:   pcre2c.NewlineLF,
			subj: "a\u2028b",
			go1:  wrongSpanOnSurrounding, // [0,5] only, missing [0,4] and [0,1]
		},
		{
			name: "dotall_multi_span",
			pat:  `(*NO_AUTO_POSSESS).+`,
			opts: pcre2c.OptUTF | pcre2c.OptDotAll,
			nl:   pcre2c.NewlineAny,
			subj: "a\u2028b",
			go1:  wrongSpanOnSurrounding, // [0,5] only, missing [0,4] and [0,1]
		},
	} {
		cNB, err := pcre2c.Compile([]byte(nonBug.pat), pcre2c.CompileConfig{
			Options: nonBug.opts,
			Newline: nonBug.nl,
		})
		if err != nil {
			t.Fatalf("%s: pcre2c.Compile failed: %v", nonBug.name, err)
		}
		if cNB.HasQuantifiedAnyNewlineBug() {
			cNB.Close()
			t.Fatalf("%s: HasQuantifiedAnyNewlineBug() = true, want false", nonBug.name)
		}
		cWS[0] = -1
		rawCNB := cNB.DFAMatch([]byte(nonBug.subj), pcre2c.MatchConfig{DFAWorkspace: cWS})
		recNB := &tbProbeRecorder{TB: t}
		got := compareDifferentialDFAMatch(recNB, "neg", 0, []byte(nonBug.pat), []byte(nonBug.subj), nonBug.name, cNB, testinput.SubjectConfig{}, 0, false, 0, nonBug.go1, true, nil, &goCalloutTrace{}, rawCNB, true, false)
		cNB.Close()
		if got != dfaParityFailed || !recNB.Failed() {
			t.Fatalf("%s passed comparator despite missing secondary DFA spans: kind=%v msgs=%v", nonBug.name, got, recNB.msgs)
		}
	}

	// --- Part 2: Glob negated-class ConvertGlobNoWildSeparator exception ---
	// 2a. Positive approved divergences & exact-parity controls against native pcre2_pattern_convert.
	type globDiffCase struct {
		name      string
		pat       string
		cfg       pcre.ConvertConfig
		wantGo    string
		wantRawC  string
		wantKind  convertParityKind
		probeSubj string
		wantGoHit bool
		wantCHit  bool
	}
	globCases := []globDiffCase{
		{
			name:      "bang_scratch_s",
			pat:       "[!a]",
			cfg:       pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			wantGo:    `(?s)\A[^a]\z`,
			wantRawC:  `(?s)\A[^sa]\z`,
			wantKind:  convertParityApprovedNegClassException,
			probeSubj: "s",
			wantGoHit: true,
			wantCHit:  false,
		},
		{
			name:      "caret_scratch_s",
			pat:       "[^a]",
			cfg:       pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			wantGo:    `(?s)\A[^a]\z`,
			wantRawC:  `(?s)\A[^sa]\z`,
			wantKind:  convertParityApprovedNegClassException,
			probeSubj: "s",
			wantGoHit: true,
			wantCHit:  false,
		},
		{
			name:      "slash_starstar_scratch_qmark",
			pat:       "/**[!a]",
			cfg:       pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			wantGo:    `(?s)\A/(*COMMIT).*?[^a]\z`,
			wantRawC:  `(?s)\A/(*COMMIT).*?[^?a]\z`,
			wantKind:  convertParityApprovedNegClassException,
			probeSubj: "/?",
			wantGoHit: true,
			wantCHit:  false,
		},
		{
			name:      "leading_starstar_slash_scratch_colon",
			pat:       "**/[!a]",
			cfg:       pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			wantGo:    `(?s)(?:\A|/)[^a]\z`,
			wantRawC:  `(?s)(?:\A|/)[^:a]\z`,
			wantKind:  convertParityApprovedNegClassException,
			probeSubj: "/:",
			wantGoHit: true,
			wantCHit:  false,
		},
		{
			name:      "single_star_commit_scratch_C",
			pat:       "p*[!a]",
			cfg:       pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			wantGo:    `(?s)\Ap(*COMMIT).*?[^a]\z`,
			wantRawC:  `(?s)\Ap(*COMMIT).*?[^Ca]\z`,
			wantKind:  convertParityApprovedNegClassException,
			probeSubj: "pC",
			wantGoHit: true,
			wantCHit:  false,
		},
		{
			name:      "after_starstar_single_star_scratch_gt",
			pat:       "**/x*[!a]",
			cfg:       pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			wantGo:    `(?s)(?:\A|/)x(?>.*?[^a]\z)`,
			wantRawC:  `(?s)(?:\A|/)x(?>.*?[^>a]\z)`,
			wantKind:  convertParityApprovedNegClassException,
			probeSubj: "x>",
			wantGoHit: true,
			wantCHit:  false,
		},
		{
			name:      "control_escaped_open_bracket_exact_parity",
			pat:       `\[!a]`,
			cfg:       pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
			wantGo:    `(?s)\A\[!a\]\z`,
			wantRawC:  `(?s)\A\[!a\]\z`,
			wantKind:  convertParityExact,
			probeSubj: "[!a]",
			wantGoHit: true,
			wantCHit:  true,
		},
		{
			name:      "control_default_wild_sep_exact_parity",
			pat:       "[!a]",
			cfg:       pcre.ConvertConfig{Mode: pcre.ConvertModeGlob},
			wantGo:    `(?s)\A[^/a]\z`,
			wantRawC:  `(?s)\A[^/a]\z`,
			wantKind:  convertParityExact,
			probeSubj: "s",
			wantGoHit: true,
			wantCHit:  true,
		},
	}

	for _, tc := range globCases {
		cCfg := makeCConvertConfig(tc.cfg)
		cConv, cErr := pcre2c.ConvertPattern([]byte(tc.pat), cCfg)
		goConv, goErr := pcre.ConvertPatternBytes([]byte(tc.pat), tc.cfg)
		if cErr != nil || goErr != nil {
			t.Fatalf("%s: ConvertPattern err=(Go=%v, C=%v)", tc.name, goErr, cErr)
		}
		if string(goConv) != tc.wantGo || string(cConv) != tc.wantRawC {
			t.Fatalf("%s: outputs Go=%q C=%q, want Go=%q C=%q", tc.name, goConv, cConv, tc.wantGo, tc.wantRawC)
		}
		kind := compareDifferentialConvert(t, tc.name, []byte(tc.pat), tc.cfg, cCfg, goConv, nil, cConv, nil)
		if kind != tc.wantKind {
			t.Fatalf("%s: compareDifferentialConvert kind=%v, want %v", tc.name, kind, tc.wantKind)
		}
		goComp, err := pcre.CompileBytes(ctx, cpol, goConv, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("%s: pcre.CompileBytes(%q) failed: %v", tc.name, goConv, err)
		}
		cComp, err := pcre2c.Compile(cConv, pcre2c.CompileConfig{})
		if err != nil {
			t.Fatalf("%s: pcre2c.Compile(%q) failed: %v", tc.name, cConv, err)
		}
		goHit, err := goComp.Matches(ctx, epol, tc.probeSubj, pcre.MatchConfig{})
		if err != nil || goHit != tc.wantGoHit {
			cComp.Close()
			t.Fatalf("%s: goComp.Matches(%q) = (%v, %v), want (%v, nil)", tc.name, tc.probeSubj, goHit, err, tc.wantGoHit)
		}
		cHit := cComp.Match([]byte(tc.probeSubj), pcre2c.MatchConfig{}).Matched
		cComp.Close()
		if cHit != tc.wantCHit {
			t.Fatalf("%s: raw cComp.Match(%q) = %v, want %v", tc.name, tc.probeSubj, cHit, tc.wantCHit)
		}
	}

	// MaxOutputLength boundary where Go's exact 12-byte output fits in MaxOutputLength=12
	// (translated to C blength=13 including NUL) while C's 13-byte scratch-inflated output (+NUL=14) fails with PCRE2_ERROR_NOMEMORY (-48).
	boundGoCfg := pcre.ConvertConfig{
		Mode:                pcre.ConvertModeGlob,
		GlobNoWildSeparator: true,
		MaxOutputLength:     pcre.SomeInt(12),
	}
	boundCCfg := makeCConvertConfig(boundGoCfg)
	cBoundConv, cBoundErr := pcre2c.ConvertPattern([]byte("[!a]"), boundCCfg)
	goBoundConv, goBoundErr := pcre.ConvertPatternBytes([]byte("[!a]"), boundGoCfg)
	if goBoundErr != nil || cBoundErr == nil {
		t.Fatalf("MaxOutputLength=12 boundary: Go=(%q, %v) C=(%q, %v)", goBoundConv, goBoundErr, cBoundConv, cBoundErr)
	}
	if kind := compareDifferentialConvert(t, "maxout-12", []byte("[!a]"), boundGoCfg, boundCCfg, goBoundConv, goBoundErr, cBoundConv, cBoundErr); kind != convertParityApprovedNegClassException {
		t.Fatalf("MaxOutputLength=12 boundary kind=%v, want convertParityApprovedNegClassException", kind)
	}

	// 2b. Negative glob conversion comparator checks: deliberately wrong Go output,
	// escaped/literal "[^" normalization attacks, wrong scratch bytes, and altered errors must fail.
	noWildGoCfg := pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true}
	for _, neg := range []struct {
		name   string
		pat    string
		goCfg  pcre.ConvertConfig
		goConv string
		goErr  error
		cConv  string
		cErr   error
	}{
		{
			name:   "wrong_go_copies_c_bug",
			pat:    "[!a]",
			goCfg:  noWildGoCfg,
			goConv: `(?s)\A[^sa]\z`,
			cConv:  `(?s)\A[^sa]\z`,
		},
		{
			name:   "wrong_go_class_body",
			pat:    "[!a]",
			goCfg:  noWildGoCfg,
			goConv: `(?s)\A[^b]\z`,
			cConv:  `(?s)\A[^sa]\z`,
		},
		{
			name:   "unrelated_c_scratch_byte",
			pat:    "[!a]",
			goCfg:  noWildGoCfg,
			goConv: `(?s)\A[^a]\z`,
			cConv:  `(?s)\A[^xa]\z`,
		},
		{
			name:   "escaped_open_bracket_caret_normalization_attack",
			pat:    `\[!a]`,
			goCfg:  noWildGoCfg,
			goConv: `(?s)\A[^a]\z`,
			cConv:  `(?s)\A[^sa]\z`,
		},
		{
			name:   "positive_class_mismatch",
			pat:    "[a]",
			goCfg:  noWildGoCfg,
			goConv: `(?s)\A[a]\z`,
			cConv:  `(?s)\A[sa]\z`,
		},
		{
			name:   "default_wild_separator_mismatch",
			pat:    "[!a]",
			goCfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob},
			goConv: `(?s)\A[^a]\z`,
			cConv:  `(?s)\A[^/a]\z`,
		},
		{
			name:  "wrong_compile_error_offset",
			pat:   "[!z-a]",
			goCfg: noWildGoCfg,
			goErr: &pcre.CompileError{Code: pcre.CompileErrConvertSyntax, Offset: 4},
			cErr:  &pcre2c.CompileError{Code: -64, Offset: 5},
		},
		{
			name:   "go_exceeds_max_output_length",
			pat:    "[!a]",
			goCfg:  pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true, MaxOutputLength: pcre.SomeInt(10)},
			goConv: `(?s)\A[^a]\z`,
			cErr:   &pcre2c.CompileError{Code: -48, Offset: 14},
		},
	} {
		rec := &tbProbeRecorder{TB: t}
		got := compareDifferentialConvert(rec, neg.name, []byte(neg.pat), neg.goCfg, makeCConvertConfig(neg.goCfg), []byte(neg.goConv), neg.goErr, []byte(neg.cConv), neg.cErr)
		if got != convertParityFailed || !rec.Failed() {
			t.Fatalf("%s unexpectedly passed compareDifferentialConvert: kind=%v msgs=%v", neg.name, got, rec.msgs)
		}
	}

	// 2c. Deterministic generated glob-flag differential campaign confirming both exact
	// parity and approved negated-class exceptions are exercised and accounted distinctly.
	globTokens := []string{
		"a", "s", "/", ".", `\`, `?`, `*`, `**`, `**/`, `/**`,
		`[ab]`, `[a-d]`, `[!a]`, `[^b]`, `[!a-c]`, `[!]]`, `[![:digit:]]`, `[[:alpha:]]`,
		`\[!a]`, "\\*", "`[!a]", "Ω", "[!α-ω]", "[!", "[z-a]",
	}
	seps := []byte{0, '/', '\\', '.'}
	escs := []pcre.GlobEscape{pcre.DefaultGlobEscape(), pcre.NoGlobEscape(), pcre.GlobEscapeByte('`')}
	optSets := []pcre.ConvertConfig{
		{Mode: pcre.ConvertModeGlob},
		{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true},
		{Mode: pcre.ConvertModeGlob, GlobNoStarStar: true},
		{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true, GlobNoStarStar: true},
		{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true, UTF: true},
	}
	genSubjs := [][]byte{
		[]byte("s"), []byte("a"), []byte("/?"), []byte("dir/s"), []byte("x>"), []byte("Ω"),
	}
	rng := rand.New(rand.NewSource(104911))
	var exactCount, approvedCount, rejectedCount int
	for i := 0; i < 400; i++ {
		var sb strings.Builder
		n := 1 + rng.Intn(4)
		for j := 0; j < n; j++ {
			sb.WriteString(globTokens[rng.Intn(len(globTokens))])
		}
		cfg := optSets[rng.Intn(len(optSets))]
		cfg.GlobSeparator = seps[rng.Intn(len(seps))]
		cfg.GlobEscape = escs[rng.Intn(len(escs))]
		if rng.Intn(6) == 0 {
			cfg.MaxOutputLength = pcre.SomeInt(8 + rng.Intn(28))
		}
		subj := genSubjs[rng.Intn(len(genSubjs))]
		switch runDifferentialConvertFuzzCase(t, []byte(sb.String()), subj, cfg) {
		case convertParityExact:
			exactCount++
		case convertParityApprovedNegClassException:
			approvedCount++
		case convertParityRejectedExact, convertParityInconclusive:
			rejectedCount++
		case convertParityFailed:
			t.Fatalf("generated glob iteration %d failed", i)
		}
	}
	if exactCount == 0 || approvedCount == 0 || rejectedCount == 0 {
		t.Fatalf("generated glob campaign buckets under-exercised: exact=%d approved=%d rejected=%d",
			exactCount, approvedCount, rejectedCount)
	}
}

func TestPartialUnsetBackrefSameSpanCalloutDivergence(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()

	pat := []byte(`(|(?<a>0))\k<a>`)
	subj := []byte("0")
	compOpts := pcre2c.OptAnchored | pcre2c.OptAltBsUX | pcre2c.OptAutoCallout | pcre2c.OptCaseless
	extraOpts := pcre2c.ExtraAllowSurrogateEscapes | pcre2c.ExtraBadEscapeIsLiteral | pcre2c.ExtraEscapedCrIsLf | pcre2c.ExtraAllowLookaroundBsK

	goPat, err := pcre.CompileBytes(ctx, cpol, pat, goCompileConfigFromC(compOpts, extraOpts, 0, 0, pcre.NoInt(), pcre.NoUint32(), nil))
	if err != nil {
		t.Fatalf("go CompileBytes failed: %v", err)
	}
	cPat, err := pcre2c.Compile(pat, pcre2c.CompileConfig{
		Options:      compOpts,
		ExtraOptions: extraOpts,
	})
	if err != nil {
		t.Fatalf("c Compile failed: %v", err)
	}
	defer cPat.Close()

	sc := testinput.SubjectConfig{StartOffset: 1}
	cCfg := makeCMatchConfig(sc, pcre2c.OptPartialHard)
	cCfg.RecordCallouts = true
	cInterpRes := cPat.Match(subj, cCfg)
	if !cInterpRes.Partial || len(cInterpRes.Ovector) == 0 || cInterpRes.Ovector[0] != (pcre2c.Span{Start: 1, End: 1, Set: true}) {
		t.Fatalf("expected raw C interpreter partial {1,1}, got %+v", cInterpRes)
	}
	if cInterpRes.CalloutCount != 3 {
		t.Fatalf("expected raw C interpreter premature partial CalloutCount=3, got %d", cInterpRes.CalloutCount)
	}

	goHandler, goTrace := makeGoCalloutWithTrace(sc, true)
	goRes, err := goPat.FindPartialBytes(ctx, epol, subj, pcre.PartialMatchConfig{
		Mode:        pcre.PartialHard,
		StartOffset: 1,
		Callout:     goHandler,
	})
	if err != nil {
		t.Fatalf("go FindPartialBytes failed: %v", err)
	}
	goPS, ok := goRes.PartialSpan()
	if goRes.Outcome() != pcre.PartialOutcomePartial || !ok || goPS != pcre.NewSpan(1, 1) {
		t.Fatalf("expected Go partial {1,1}, got outcome=%v span=%+v", goRes.Outcome(), goPS)
	}
	if goTrace.count != 5 {
		t.Fatalf("expected Go CalloutCount=5 after backtracking past unset backref, got %d", goTrace.count)
	}

	// Positive case: identical partial span {1,1} with extra Go callouts triggers JIT cross-check.
	cOracleRes, usedJIT := resolvePartialOracleResult(goRes, false, goTrace, cInterpRes, cPat, subj, cCfg)
	if !usedJIT {
		t.Fatalf("expected resolvePartialOracleResult to cross-check JIT on same-span callout divergence")
	}
	if !cOracleRes.Partial || cOracleRes.CalloutCount != 5 {
		t.Fatalf("expected JIT partial with CalloutCount=5, got partial=%v count=%d", cOracleRes.Partial, cOracleRes.CalloutCount)
	}
	comparePartialCalloutTraces(t, "same-span-unset-backref-callout", goTrace, cInterpRes, cOracleRes, usedJIT)
	checkPartialMatchOutcome(t, "same-span-unset-backref-callout", goRes, cOracleRes, cPat, usedJIT)

	// Negative control: equal, lower, or nil callout trace on the same partial span must not invoke JIT.
	for _, tc := range []struct {
		name  string
		trace *goCalloutTrace
	}{
		{"nil_trace", nil},
		{"equal_count", &goCalloutTrace{count: cInterpRes.CalloutCount}},
		{"lower_count", &goCalloutTrace{count: cInterpRes.CalloutCount - 1}},
	} {
		if _, gotJIT := resolvePartialOracleResult(goRes, false, tc.trace, cInterpRes, cPat, subj, cCfg); gotJIT {
			t.Fatalf("%s: unexpectedly triggered JIT cross-check", tc.name)
		}
	}

	// Negative control: wrong Go callout count still fails against JIT oracle.
	badTrace := &goCalloutTrace{count: 6, records: goTrace.records}
	rec := &tbProbeRecorder{TB: t}
	comparePartialCalloutTraces(rec, "wrong-go-count", badTrace, cInterpRes, cOracleRes, true)
	if !rec.Failed() {
		t.Fatalf("comparePartialCalloutTraces unexpectedly accepted mismatched Go callout count 6 vs JIT 5")
	}

	// Negative control: corrupted interpreter-prefix callout flags still fail even when usedJIT == true.
	badFlagRecords := append([]pcre2c.CalloutRecord(nil), goTrace.records...)
	badFlagRecords[0].StartMatchChanged = !badFlagRecords[0].StartMatchChanged
	badFlagTrace := &goCalloutTrace{count: goTrace.count, records: badFlagRecords}
	flagRec := &tbProbeRecorder{TB: t}
	comparePartialCalloutTraces(flagRec, "wrong-prefix-flag", badFlagTrace, cInterpRes, cOracleRes, true)
	if !flagRec.Failed() {
		t.Fatalf("comparePartialCalloutTraces unexpectedly accepted corrupted prefix StartMatchChanged flag")
	}

	// Negative control: checkPartialMatchOutcome must never treat C error codes < -2 as NoMatch.
	var emptyGoRes pcre.PartialMatchResult
	for _, code := range []int{-75, pcre2c.ErrorCallout, pcre2c.ErrorJITStackLimit} {
		errRec := &tbProbeRecorder{TB: t}
		checkPartialMatchOutcome(errRec, fmt.Sprintf("err-%d", code), emptyGoRes, pcre2c.MatchResult{ErrorCode: code}, cPat, true)
		if !errRec.Failed() {
			t.Fatalf("checkPartialMatchOutcome silently treated C error %d as NoMatch", code)
		}
	}
	if !isCLimitErrorCode(pcre2c.ErrorJITStackLimit) {
		t.Fatalf("isCLimitErrorCode(ErrorJITStackLimit) = false, want true")
	}

	// Branch-2 callout abort after C interpreter premature partial on Branch 1:
	// verify checkPartialDifferentialParity passes when both Go and JIT abort
	// identically and fails when Go wrongly returns NoMatch with nil error.
	abortPatBytes := []byte(`(|(?C1)(?<a>0))\k<a>`)
	goAbortPat, err := pcre.CompileBytes(ctx, cpol, abortPatBytes, pcre.CompileConfig{Anchored: true})
	if err != nil {
		t.Fatalf("go CompileBytes(abortPat) failed: %v", err)
	}
	cAbortPat, err := pcre2c.Compile(abortPatBytes, pcre2c.CompileConfig{Options: pcre2c.OptAnchored})
	if err != nil {
		t.Fatalf("c Compile(abortPat) failed: %v", err)
	}
	defer cAbortPat.Close()
	abortSC := testinput.SubjectConfig{
		StartOffset:     1,
		HasCalloutError: true,
		CalloutErrorNum: 1,
		CalloutErrorAt:  1,
	}
	abortCCfg := makeCMatchConfig(abortSC, pcre2c.OptPartialHard)
	abortCCfg.RecordCallouts = true
	cAbortInterp := cAbortPat.Match(subj, abortCCfg)
	if !cAbortInterp.Partial {
		t.Fatalf("expected raw C interpreter premature partial on abortPat, got %+v", cAbortInterp)
	}
	goAbortHandler, goAbortTrace := makeGoCalloutWithTrace(abortSC, true)
	goAbortRes, goAbortErr := goAbortPat.FindPartialBytes(ctx, epol, subj, pcre.PartialMatchConfig{
		Mode:        pcre.PartialHard,
		StartOffset: 1,
		Callout:     goAbortHandler,
	})
	if goAbortErr == nil {
		t.Fatalf("expected Go CalloutError on Branch 2, got outcome=%v", goAbortRes.Outcome())
	}
	if out := checkPartialDifferentialParity(t, "branch2-callout-abort", goAbortRes, goAbortErr, goAbortTrace, cAbortInterp, cAbortPat, subj, abortCCfg); out != subOutcomeExecuted {
		t.Fatalf("checkPartialDifferentialParity(branch2-callout-abort) = %v, want subOutcomeExecuted", out)
	}
	maskRec := &tbProbeRecorder{TB: t}
	if out := checkPartialDifferentialParity(maskRec, "branch2-jit-err-vs-go-nomatch", emptyGoRes, nil, goAbortTrace, cAbortInterp, cAbortPat, subj, abortCCfg); out != subOutcomeFailed || !maskRec.Failed() {
		t.Fatalf("checkPartialDifferentialParity masked JIT error as NoMatch: out=%v msgs=%v", out, maskRec.msgs)
	}

	// Branch-2 JIT limit exhaustion after C interpreter premature partial on Branch 1
	// must be classified as inconclusive rather than failing as C=NoMatch.
	limPatBytes := []byte(`(|(?:()|()){12}(?!)(?<a>0))\k<a>`)
	cLimPat, err := pcre2c.Compile(limPatBytes, pcre2c.CompileConfig{Options: pcre2c.OptAnchored})
	if err != nil {
		t.Fatalf("c Compile(limPat) failed: %v", err)
	}
	defer cLimPat.Close()
	limCCfg := pcre2c.MatchConfig{
		StartOffset: 1,
		Options:     pcre2c.OptPartialHard,
		MatchLimit:  10,
	}
	cLimInterp := cLimPat.Match(subj, limCCfg)
	if !cLimInterp.Partial {
		t.Fatalf("expected raw C interpreter premature partial on limPat, got %+v", cLimInterp)
	}
	if jitLimRes, ok := cLimPat.JITMatchPartial(subj, limCCfg); !ok || jitLimRes.ErrorCode != pcre2c.ErrorMatchLimit {
		t.Fatalf("expected JIT ErrorMatchLimit on limPat, got (ok=%v, res=%+v)", ok, jitLimRes)
	}
	limRec := &tbProbeRecorder{TB: t}
	if out := checkPartialDifferentialParity(limRec, "branch2-jit-matchlimit", emptyGoRes, nil, nil, cLimInterp, cLimPat, subj, limCCfg); out != subOutcomeInconclusive || limRec.Failed() {
		t.Fatalf("checkPartialDifferentialParity(branch2-jit-matchlimit) = (out=%v, failed=%v, msgs=%v), want (subOutcomeInconclusive, false)", out, limRec.Failed(), limRec.msgs)
	}

	// Negative control: OptMatchUnsetBackref must not trigger JIT cross-check even with higher callout count.
	cUnsetOKPat, err := pcre2c.Compile(pat, pcre2c.CompileConfig{
		Options:      compOpts | pcre2c.OptMatchUnsetBackref,
		ExtraOptions: extraOpts,
	})
	if err != nil {
		t.Fatalf("c Compile(OptMatchUnsetBackref) failed: %v", err)
	}
	defer cUnsetOKPat.Close()
	if _, gotJIT := resolvePartialOracleResult(goRes, false, goTrace, cInterpRes, cUnsetOKPat, subj, cCfg); gotJIT {
		t.Fatalf("OptMatchUnsetBackref unexpectedly triggered JIT cross-check")
	}

	// Negative control: pattern without backreferences must not trigger JIT cross-check.
	cNoRefPat, err := pcre2c.Compile([]byte(`(|0)0`), pcre2c.CompileConfig{Options: compOpts})
	if err != nil {
		t.Fatalf("c Compile(no backref) failed: %v", err)
	}
	defer cNoRefPat.Close()
	if _, gotJIT := resolvePartialOracleResult(goRes, false, goTrace, cInterpRes, cNoRefPat, subj, cCfg); gotJIT {
		t.Fatalf("non-backref pattern unexpectedly triggered JIT cross-check")
	}
}

func TestStartOptimizeCasePartnerCompatibilityException(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	specDEFF := pcre.DefaultTableSpec()
	specDEFF.Lower[0xFF] = 0xDE
	specDEFF.Upper[0xFF] = 0xFF
	specDEFF.Props[0xFF] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	specDEFF.Lower[0xDE] = 0xDE
	specDEFF.Upper[0xDE] = 0xFF
	specDEFF.Props[0xDE] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}
	tblDEFF, err := pcre.NewTables(specDEFF)
	if err != nil {
		t.Fatalf("NewTables(0xDE<->0xFF) failed: %v", err)
	}
	binDEFF := tablebin.Encode(tblDEFF)

	spec8081 := pcre.DefaultTableSpec()
	spec8081.Lower[0x80] = 0x81
	spec8081.Upper[0x80] = 0x80
	spec8081.Props[0x80] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec8081.Lower[0x81] = 0x81
	spec8081.Upper[0x81] = 0x80
	spec8081.Props[0x81] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}
	tbl8081, err := pcre.NewTables(spec8081)
	if err != nil {
		t.Fatalf("NewTables(0x80<->0x81) failed: %v", err)
	}

	specASCII := pcre.DefaultTableSpec()
	specASCII.Lower['B'] = 'a'
	specASCII.Upper['B'] = 'B'
	specASCII.Lower['a'] = 'a'
	specASCII.Upper['a'] = 'B'
	specASCII.Lower['A'] = 'b'
	specASCII.Upper['A'] = 'A'
	specASCII.Lower['b'] = 'b'
	specASCII.Upper['b'] = 'A'
	tblASCII, err := pcre.NewTables(specASCII)
	if err != nil {
		t.Fatalf("NewTables(custom ASCII a<->B, b<->A) failed: %v", err)
	}
	binASCII := tablebin.Encode(tblASCII)

	// 6a. Demonstrate raw PCRE2 10.49 false negative vs PCRE2_NO_START_OPTIMIZE & pcre-go match,
	// and exercise full compareMatchAndMatchAllTB + runDifferentialFuzzCase (including callouts,
	// partial, DFA, and substitute).
	startOptCases := []struct {
		name   string
		pat    []byte
		opts   uint32
		tables *pcre.Tables
		cTbl   *[1088]byte
		subj   []byte
	}{
		{"study_promote_overlap", []byte(`A?(?=A)(?:(?i:a))`), 0, nil, nil, []byte("A")},
		{"asserted_unanchored_overlap", []byte(`(?=A)b?(?i:a)`), 0, nil, nil, []byte("A")},
		{"asserted_varlen_group_2char_overlap", []byte(`(?=(?i:a))(?C1)(?:z{2})?A[bc]`), 0, nil, nil, []byte("Ab")},
		{"asserted_anchored_caret_after_assert_overlap", []byte(`(?=A)^(?:(?i:a)|[ab](?i:a))`), 0, nil, nil, []byte("A")},
		{"asserted_anchored_disjoint_class_overlap", []byte(`(?=A)^(?:(?i:a)|[bc](?i:a))`), 0, nil, nil, []byte("A")},
		{"asserted_opt_anchored_minlen2_overlap", []byte(`(?=A)(?:(?i:a)|[ab](?i:a))`), pcre2c.OptAnchored, nil, nil, []byte("A")},
		{"nonempty_zero_quant_group_overlap", []byte(`(?=(?i:a))(?C1)(?:z){0}A`), 0, nil, nil, []byte("A")},
		{"erased_zero_quant_char_overlap", []byte(`(?=A)a{0}(?i:a)`), 0, nil, nil, []byte("A")},
		{"mixed_caseful_caseless_asserted_firstcu", []byte(`(?=a|(?i)a)(?i:[ab])z`), 0, nil, nil, []byte("Az")},
		{"nested_mixed_asserted_outer_alt_demoted", []byte(`(?:(?=a|(?i)a)(?i:[ab])z|(?=a)cz)`), 0, nil, nil, []byte("Az")},
		{"nested_mixed_asserted_outer_alt_empty_match", []byte(`(?:(?=a|(?i)a)|(?=a))`), 0, nil, nil, []byte("A")},
		{"ucp_8bit_latin1_overlap", []byte(`\xc0?(?=\xc0)(?:(?i:\xe0))`), pcre2c.OptUCP, nil, nil, []byte{0xC0}},
		{"custom_0xff_caseless_firstcu", []byte{'(', '?', 'i', ')', 0xFF}, 0, tblDEFF, &binDEFF, []byte{0xDE}},
		{"custom_0xff_caseless_reqcu", []byte{'a', '.', '*', '(', '?', 'i', ':', 0xFF, ')'}, 0, tblDEFF, &binDEFF, []byte{'a', 0xDE}},
		{"custom_0xff_direct_0xde_first_caseless_0xff_req", []byte{0xDE, '(', '?', 'C', '1', ')', '(', '?', 'i', ':', 0xFF, ')'}, 0, tblDEFF, &binDEFF, []byte{0xDE, 0xDE}},
		{"custom_0xde_starter_0xff_req", []byte(`\xde?(?=\xde)(?:(?i:\xff))`), 0, tblDEFF, &binDEFF, []byte{0xDE}},
		{"custom_ascii_utf_start_bits", []byte(`(?i)(?C1)(?:a0|c1)`), pcre2c.OptUTF, tblASCII, &binASCII, []byte("B0")},
		{"custom_ascii_ucp_start_bits", []byte(`(?i)(?C1)(?:a0|c1)`), pcre2c.OptUCP, tblASCII, &binASCII, []byte("B0")},
		{"custom_ascii_utf_promote_pair", []byte(`(?:a{0}(?i:a)0|(?i:a)1)`), pcre2c.OptUTF, tblASCII, &binASCII, []byte("B0")},
	}
	for _, tc := range startOptCases {
		rawCPat, err := pcre2c.Compile(tc.pat, pcre2c.CompileConfig{Options: tc.opts, Tables: tc.cTbl})
		if err != nil {
			t.Fatalf("%s: raw C compile failed: %v", tc.name, err)
		}
		if !rawCPat.HasStartOptimizeCaseBug() {
			rawCPat.Close()
			t.Fatalf("%s: expected HasStartOptimizeCaseBug() = true", tc.name)
		}
		rawM := rawCPat.Match(tc.subj, pcre2c.MatchConfig{})
		rawCPat.Close()
		if rawM.Matched {
			t.Fatalf("%s: expected raw PCRE2 10.49 without NO_START_OPTIMIZE to exhibit false negative on %q", tc.name, tc.subj)
		}

		extraSubjs := [][]byte{tc.subj, []byte("zz"), append([]byte("x"), tc.subj...), []byte("A0"), {0xDE, 'a'}}
		compareMatchAndMatchAllTB(t, tc.pat, tc.opts, tc.tables, extraSubjs)
		runDifferentialFuzzCase(t, fuzzDifferentialSpec{
			Pat:        tc.pat,
			Subj:       tc.subj,
			Repl:       []byte("<$&>"),
			CompOpts:   tc.opts,
			Tables:     tc.tables,
			RunDFA:     true,
			RunPartial: true,
			RunSub:     true,
			SubOpts:    pcre2c.OptSubstituteGlobal,
		})
	}

	// Custom ASCII (< 0x80) 2-bit promotion where raw PCRE2 10.49 widens {'B','a'} into 4-bit {'A','B','a','b'}
	// (invoking extra callouts on "A0" and "b0" rather than rejecting valid matches): CloneWithSoundStartOpt()
	// promotes {'B','a'} to first_codeunit='B' | PCRE2_FIRSTCASELESS, preserving exact callout skipping.
	compareMatchAndMatchAllTB(t, []byte(`(?i)(?C1)(?:a0|B1)`), pcre2c.OptUTF, tblASCII, [][]byte{[]byte("A0"), []byte("b0"), []byte("a0"), []byte("B1")})

	// Nested mixed caseful/caseless asserted starter on uncased digit ('1') and zero-length match,
	// erased non-group {0} prefixes before matching literal A, bumpalong verbs (*COMMIT:m) / (*SKIP:m)
	// before repaired starters, and dead-offset runtime errors skipped by repaired reqCU.
	compareMatchAndMatchAllTB(t, []byte(`(?:(?=1|(?i)1)(?C1)[23]|(?=1)(?C1)4)`), 0, nil, [][]byte{[]byte("1"), []byte("2"), []byte("14")})
	compareMatchAndMatchAllTB(t, []byte(`(?=A)(?C1)z{0}A(?i:a)`), 0, nil, [][]byte{[]byte("Ab"), []byte("Aa"), []byte("AA"), []byte("xAb")})
	compareMatchAndMatchAllTB(t, []byte(`(*UTF)(?C1)(?=A)[ab]{0}A(?i:a)`), 0, nil, [][]byte{[]byte("Ab"), []byte("Aa")})
	compareMatchAndMatchAllTB(t, []byte(`(*COMMIT:m)(?=a|(?i)a)(?i:[ab])z`), 0, nil, [][]byte{[]byte("xAz"), []byte("Az"), []byte("xz")})
	compareMatchAndMatchAllTB(t, []byte(`(*SKIP:m)(?=a|(?i)a)(?i:[ab])z`), 0, nil, [][]byte{[]byte("xAz"), []byte("Az")})
	compareMatchAndMatchAllTB(t, []byte{'.', '(', '*', 'C', 'O', 'M', 'M', 'I', 'T', ')', '(', '?', 'i', ':', 0xFF, ')'}, 0, tblDEFF, [][]byte{{'x', 'y', 0xDE}, {'x', 0xDE}})
	compareMatchAndMatchAllTB(t, []byte{'(', '(', '?', '1', ')', '|', 'z', ')', '(', '?', 'i', ':', 0xFF, ')'}, 0, tblDEFF, [][]byte{[]byte("xx"), {'z', 0xDE}})
	for _, extraSpec := range []fuzzDifferentialSpec{
		{Pat: []byte(`(?:(?=a|(?i)a)(?i:[ab])z|(?=a)cz)`), Subj: []byte("xAz"), Repl: []byte("!"), RunDFA: true, RunPartial: true, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
		{Pat: []byte(`(?:(?=a|(?i)a)|(?=a))`), Subj: []byte(""), RunDFA: true, RunPartial: true},
		{Pat: []byte(`(?:(?=a|(?i)a)|(?=a))`), Subj: []byte("A"), RunDFA: true, RunPartial: true},
		{Pat: []byte(`(?=A)z{0}A\K(?i:a)`), Subj: []byte("Ab"), RunDFA: true, RunPartial: true},
		{Pat: []byte(`(?=A)A\K(?i:a)`), Subj: []byte("Ab"), RunDFA: true, RunPartial: true},
		{Pat: []byte(`(*COMMIT:m)(?=a|(?i)a)(?i:[ab])z`), Subj: []byte("xAz"), Repl: []byte("!"), RunDFA: true, RunPartial: true, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
		{Pat: []byte(`(*SKIP)(?=a|(?i)a)(?i:[ab])z`), Subj: []byte("xAz"), Repl: []byte("!"), RunDFA: true, RunPartial: true, RunSub: true, SubOpts: pcre2c.OptSubstituteGlobal},
		{Pat: []byte{'(', '(', '?', '1', ')', '|', 'z', ')', '(', '?', 'i', ':', 0xFF, ')'}, Subj: []byte("xx"), Tables: tblDEFF, RunDFA: true, RunPartial: true},
	} {
		runDifferentialFuzzCase(t, extraSpec)
	}

	// Active callout fail/abort parity on start-opt collision pattern via runDifferentialFuzzCase.
	for _, cmode := range []int{0, 1, 2} {
		runDifferentialFuzzCase(t, fuzzDifferentialSpec{
			Pat:         []byte(`(?C1)A?(?=A)(?:(?i:a))`),
			Subj:        []byte("xA"),
			Repl:        []byte("!"),
			RunDFA:      true,
			RunPartial:  true,
			RunSub:      true,
			CalloutMode: cmode,
		})
	}

	// Exact callout-trace parity on patterns where HasStartOptimizeCaseBug() MUST be false:
	// - Anchored 2-char disjoint alternatives ((?=A)^(?C1)(?:(?i:a)b|cd), (?=A)^(?:(?i:a)b|c\Kd), (?=A)^(?:(?i:a)|b)c)
	// - DEFINE and {0} groups preceding direct mandatory firstCU ((?=(?i:a))(?C1)(?(DEFINE)(?<x>z))A(?i:a), (?=(?i:a))(?C1)(?:z){0}A(?i:a), (?=(?i:a))(?C1)(?:){0}A)
	// - Caseful 0xFF firstCU/reqCU sharing pattern with unrelated caseless 0xFF (a(?C1)(?:(?i:\xff)b)?\xff, (?=(?i:\xff)z|a)(?C1)\xffa)
	// - !UTF + OptUCP 0xFF (UCD_OTHERCASE == U+0178 >= 256, truncated byte 'x')
	// - !UTF + OptUCP non-ASCII asserted caseless starter ((?:(?=(?i:\xe0))(?C1)b|(?=(?i:\xe0))(?C1)c))
	// - !UTF + OptUCP + custom table 0x80<->0x81 setDFACharBit starter bitmap
	nonBugCalloutCases := []struct {
		name   string
		pat    []byte
		opts   uint32
		tables *pcre.Tables
		cTbl   *[1088]byte
		subjs  [][]byte
	}{
		{"anchored_2char_disjoint_alt", []byte(`(?=A)^(?C1)(?:(?i:a)b|cd)`), 0, nil, nil, [][]byte{[]byte("cd"), []byte("Ab"), []byte("Ac")}},
		{"anchored_2char_bsk_alt", []byte(`(?=A)^(?:(?i:a)b|c\Kd)`), 0, nil, nil, [][]byte{[]byte("cd"), []byte("Ab")}},
		{"anchored_trailing_char", []byte(`(?=A)^(?:(?i:a)|b)c`), 0, nil, nil, [][]byte{[]byte("bc"), []byte("Ac")}},
		{"define_before_direct_firstcu", []byte(`(?=(?i:a))(?C1)(?(DEFINE)(?<x>z))A(?i:a)`), 0, nil, nil, [][]byte{[]byte("Ab"), []byte("Aa"), []byte("AA")}},
		{"zero_quant_group_two_chars", []byte(`(?=(?i:a))(?C1)(?:z){0}A(?i:a)`), 0, nil, nil, [][]byte{[]byte("Ab"), []byte("Aa")}},
		{"empty_zero_quant_group_direct_firstcu", []byte(`(?=(?i:a))(?C1)(?:){0}A`), 0, nil, nil, [][]byte{[]byte("a"), []byte("A")}},
		{"caseful_0xff_req_with_opt_caseless_0xff", []byte(`a(?C1)(?:(?i:\xff)b)?\xff`), 0, tblDEFF, &binDEFF, [][]byte{{'a', 0xDE, 'b'}, {'a', 0xFF}, {'a', 0xDE, 'b', 0xFF}}},
		{"caseful_0xff_first_with_lookahead_caseless_0xff", []byte(`(?=(?i:\xff)z|a)(?C1)\xffa`), 0, tblDEFF, &binDEFF, [][]byte{{0xDE, 'a'}, {0xFF, 'a'}}},
		{"ucp_8bit_0xff_truncated_partner", []byte(`x?(?=x)(?:(?C1)(?i:\xff))`), pcre2c.OptUCP, nil, nil, [][]byte{[]byte("xz"), []byte("xxz"), []byte("x\xff")}},
		{"ucp_8bit_nonascii_asserted_starter", []byte(`(?:(?=(?i:\xe0))(?C1)b|(?=(?i:\xe0))(?C1)c)`), pcre2c.OptUCP, nil, nil, [][]byte{{0xE0}, {'b'}, {'c'}}},
		{"ucp_8bit_custom_8081_startbits", []byte(`(?i)(?C1)(?:\x80|\x82)`), pcre2c.OptUCP, tbl8081, nil, [][]byte{{0x81}, {0x80}, {0x82}}},
	}
	for _, nbc := range nonBugCalloutCases {
		var cBin *[1088]byte
		if nbc.tables != nil {
			b := tablebin.Encode(nbc.tables)
			cBin = &b
		}
		cp, err := pcre2c.Compile(nbc.pat, pcre2c.CompileConfig{Options: nbc.opts, Tables: cBin})
		if err != nil {
			t.Fatalf("%s: C compile failed: %v", nbc.name, err)
		}
		hasBug := cp.HasStartOptimizeCaseBug()
		cp.Close()
		if hasBug {
			t.Fatalf("%s (%q): HasStartOptimizeCaseBug() = true, want false", nbc.name, nbc.pat)
		}
		compareMatchAndMatchAllTB(t, nbc.pat, nbc.opts, nbc.tables, nbc.subjs)
		for _, s := range nbc.subjs {
			runDifferentialFuzzCase(t, fuzzDifferentialSpec{
				Pat:        nbc.pat,
				Subj:       s,
				CompOpts:   nbc.opts,
				Tables:     nbc.tables,
				RunDFA:     true,
				RunPartial: true,
			})
		}
	}

	// DFA \K interaction regressions:
	// - Genuine multi-character patterns (\x00\K0\x00, a\K0(?i:A), (?=(?i:a)\Kb)A anchored)
	//   must NOT be misclassified as HasStartOptimizeCaseBug() and must return DFA NOMATCH on 1-byte subjects.
	// - Collision pattern with \K (A?\K(?=A)(?:(?i:a))) must preserve firstCU='A' skipping on "Z" (NOMATCH)
	//   while reporting ErrorDFAUItem at StartChar=0 on "A" and StartChar=2 on "ZXA".
	for _, dfaKSpec := range []fuzzDifferentialSpec{
		{Pat: []byte("\x00\\K0\x00"), Subj: []byte("\x00"), RunDFA: true, RunPartial: true},
		{Pat: []byte(`a\K0(?i:A)`), Subj: []byte("a"), RunDFA: true, RunPartial: true},
		{Pat: []byte(`(?=(?i:a)b)A\K`), Subj: []byte("A"), CompOpts: pcre2c.OptAnchored, RunDFA: true, RunPartial: true},
		{Pat: []byte(`(?=(?i:a)\Kb)A`), Subj: []byte("A"), CompOpts: pcre2c.OptAnchored, ExtraOpts: pcre2c.ExtraAllowLookaroundBsK, RunDFA: true, RunPartial: true},
		{Pat: []byte(`A?\K(?=A)(?:(?i:a))`), Subj: []byte("Z"), RunDFA: true, RunPartial: true},
		{Pat: []byte(`A?\K(?=A)(?:(?i:a))`), Subj: []byte("A"), RunDFA: true, RunPartial: true},
		{Pat: []byte(`A?\K(?=A)(?:(?i:a))`), Subj: []byte("ZXA"), RunDFA: true, RunPartial: true},
	} {
		runDifferentialFuzzCase(t, dfaKSpec)
	}

	// 6b. Negative controls:
	// (i) When HasStartOptimizeCaseBug() == false, checkCommonMatchError must reject Go/C match disagreement.
	cPlainAB, err := pcre2c.Compile([]byte(`ab`), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(ab) failed: %v", err)
	}
	defer cPlainAB.Close()
	if cPlainAB.HasStartOptimizeCaseBug() {
		t.Fatalf("HasStartOptimizeCaseBug(ab) = true, want false")
	}
	cPlainRes := cPlainAB.Match([]byte("a"), pcre2c.MatchConfig{})
	negRecPlain := &tbProbeRecorder{TB: t}
	if out := checkCommonMatchError(negRecPlain, "neg", 0, []byte(`ab`), []byte("a"), "", nil, true, cPlainRes); out != subOutcomeFailed || !negRecPlain.Failed() {
		t.Fatalf("fabricated Go match on ab against \"a\" passed checkCommonMatchError: out=%v msgs=%v", out, negRecPlain.msgs)
	}
	// (ii) Even when HasStartOptimizeCaseBug() == true, C OptNoStartOptimize still rejects wrong Go match/no-match/span.
	cNoStartOverlap, err := pcre2c.Compile([]byte(`A?(?=A)(?:(?i:a))`), pcre2c.CompileConfig{Options: pcre2c.OptNoStartOptimize})
	if err != nil {
		t.Fatalf("Compile(A?(?=A)(?:(?i:a)), OptNoStartOptimize) failed: %v", err)
	}
	defer cNoStartOverlap.Close()
	cNoStartOnA := cNoStartOverlap.Match([]byte("A"), pcre2c.MatchConfig{})
	negRecFalseNeg := &tbProbeRecorder{TB: t}
	if out := checkCommonMatchError(negRecFalseNeg, "neg", 0, []byte(`A?(?=A)(?:(?i:a))`), []byte("A"), "", nil, false, cNoStartOnA); out != subOutcomeFailed || !negRecFalseNeg.Failed() {
		t.Fatalf("fabricated Go false-negative on A?(?=A)(?:(?i:a)) against \"A\" passed C OptNoStartOptimize check")
	}
	cNoStartOnZ := cNoStartOverlap.Match([]byte("Z"), pcre2c.MatchConfig{})
	negRecFalsePos := &tbProbeRecorder{TB: t}
	if out := checkCommonMatchError(negRecFalsePos, "neg", 0, []byte(`A?(?=A)(?:(?i:a))`), []byte("Z"), "", nil, true, cNoStartOnZ); out != subOutcomeFailed || !negRecFalsePos.Failed() {
		t.Fatalf("fabricated Go false-positive on A?(?=A)(?:(?i:a)) against \"Z\" passed C OptNoStartOptimize check")
	}
	goTwoBytePat, _ := pcre.Compile(ctx, cpol, `..`, pcre.CompileConfig{})
	wrongTwoByteMatch, _, _ := goTwoBytePat.FindBytes(ctx, epol, []byte("AA"), pcre.MatchConfig{})
	cNoStartOnAX := cNoStartOverlap.Match([]byte("AX"), pcre2c.MatchConfig{})
	negRecWrongSpan := &tbProbeRecorder{TB: t}
	compareSingleMatchDetails(negRecWrongSpan, "wrong-span", wrongTwoByteMatch, cNoStartOnAX)
	if !negRecWrongSpan.Failed() {
		t.Fatalf("fabricated Go wrong span [0,2) on \"AX\" passed C OptNoStartOptimize detail check")
	}

	// (iii) Even if both Go and CloneWithSoundStartOpt() agreed on a shifted [1,2) match or wrong MatchAll
	// while C OptNoStartOptimize matched [0,1), checkRepairedVsNoStartOptParity must fail.
	goShiftedPat, _ := pcre.Compile(ctx, cpol, `b`, pcre.CompileConfig{})
	shiftedGoMatch, _, _ := goShiftedPat.FindBytes(ctx, epol, []byte("ab"), pcre.MatchConfig{})
	shiftedGoAll, _ := goShiftedPat.FindAllBytes(ctx, epol, []byte("ab"), -1, pcre.MatchConfig{})
	cShiftedPat, _ := pcre2c.Compile([]byte(`b`), pcre2c.CompileConfig{})
	defer cShiftedPat.Close()
	cFakeRepairedRes := cShiftedPat.Match([]byte("ab"), pcre2c.MatchConfig{})
	cNSFirstOnAB := cNoStartOverlap.Match([]byte("Ab"), pcre2c.MatchConfig{})
	cNSAllOnAB, cNSAllErrOnAB := cNoStartOverlap.MatchAll([]byte("Ab"), pcre2c.MatchConfig{})
	negRecShifted := &tbProbeRecorder{TB: t}
	checkRepairedVsNoStartOptParity(
		negRecShifted, "shifted-span", shiftedGoMatch, true, shiftedGoAll, nil,
		cFakeRepairedRes, cNSFirstOnAB, cNSAllOnAB, cNSAllErrOnAB,
	)
	if !negRecShifted.Failed() {
		t.Fatalf("fabricated Go+Repaired shifted [1,2) agreement passed checkRepairedVsNoStartOptParity")
	}
}

func TestConvertConfigOptionMappingParity(t *testing.T) {
	// Exercise all four glob option combinations on a wildcard pattern sensitive to
	// both GlobNoWildSeparator and GlobNoStarStar, confirming four distinct
	// converted outputs matching C identically.
	globFlagCases := []struct {
		name string
		cfg  pcre.ConvertConfig
	}{
		{"glob_default", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob}},
		{"glob_no_wild_sep", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true}},
		{"glob_no_starstar", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoStarStar: true}},
		{"glob_both_flags", pcre.ConvertConfig{Mode: pcre.ConvertModeGlob, GlobNoWildSeparator: true, GlobNoStarStar: true}},
	}
	seenGlobOutputs := make(map[string]string, len(globFlagCases))
	for _, tc := range globFlagCases {
		t.Run(tc.name, func(t *testing.T) {
			got := runDifferentialConvertFuzzCase(t, []byte("**/?*"), []byte("a/b"), tc.cfg)
			if got != convertParityExact {
				t.Fatalf("runDifferentialConvertFuzzCase(%+v) = %v, want convertParityExact", tc.cfg, got)
			}
			conv, err := pcre.ConvertPattern("**/?*", tc.cfg)
			if err != nil {
				t.Fatalf("ConvertPattern(%+v) failed: %v", tc.cfg, err)
			}
			if prev, dup := seenGlobOutputs[conv]; dup {
				t.Fatalf("%s produced same output %q as %s (glob flags not distinct)", tc.name, conv, prev)
			}
			seenGlobOutputs[conv] = tc.name
		})
	}

	rejectCases := []struct {
		name string
		cfg  pcre.ConvertConfig
	}{
		{
			name: "posix_extended_with_glob_no_wild_sep_rejected",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModePosixExtended, GlobNoWildSeparator: true},
		},
		{
			name: "posix_basic_with_glob_no_starstar_rejected",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertModePosixBasic, GlobNoStarStar: true},
		},
		{
			name: "unset_mode_with_glob_no_wild_sep_rejected",
			cfg:  pcre.ConvertConfig{Mode: 0, GlobNoWildSeparator: true},
		},
		{
			name: "unset_mode_with_glob_no_starstar_rejected",
			cfg:  pcre.ConvertConfig{Mode: 0, GlobNoStarStar: true},
		},
		{
			name: "unset_mode_rejected",
			cfg:  pcre.ConvertConfig{Mode: 0},
		},
		{
			name: "invalid_mode_enum_rejected",
			cfg:  pcre.ConvertConfig{Mode: pcre.ConvertMode(99)},
		},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			got := runDifferentialConvertFuzzCase(t, []byte("0"), []byte("0"), tc.cfg)
			if got != convertParityRejectedExact {
				t.Fatalf("runDifferentialConvertFuzzCase(%+v) = %v, want convertParityRejectedExact", tc.cfg, got)
			}
		})
	}
}

func TestScanSubstringNotEOLCompatibilityException(t *testing.T) {
	// 1. Reproduce the fuzzer crash: (\C)(*scs:(1)) under ExtraMatchLine + MatchNotEOL.
	runDifferentialFuzzCase(t, fuzzDifferentialSpec{
		Pat:         []byte(`(\C)(*scs:(1))`),
		Subj:        []byte("0"),
		CompOpts:    mapFuzzCompileOptions(51),
		ExtraOpts:   mapFuzzExtraOptions(76),
		Newline:     pcre.NewlineMode('\x11' % 7),
		BSR:         pcre.BSRMode(('\x11' / 7) % 3),
		MatchOpts:   mapFuzzMatchOptions('\v'),
		StartOffset: 0,
		RunDFA:      true,
		DFAShortest: true,
		DFAMaxRes:   1,
		RunPartial:  true,
	})

	// 2. Inner + outer single-line $ with callout and Substitute under MatchNotEOL
	// (exercising CloneWithNotEOLOuterDollarFail across Find, MatchAll, Partial, and Substitute).
	runDifferentialFuzzCase(t, fuzzDifferentialSpec{
		Pat:        []byte(`(a)(?C1)(*scs:(1)a$)$`),
		Subj:       []byte("a"),
		Repl:       []byte("[$0]"),
		MatchOpts:  pcre2c.OptNotEOL,
		RunPartial: true,
		RunSub:     true,
		SubOpts:    pcre2c.OptSubstituteGlobal,
	})

	// 3. Multiline $ + OptMatchInvalidUTF on non-terminal and terminal UTF-8 fragments
	// (exercising JITMatchPartial + JITMatchAll cross-checking).
	for _, subj := range [][]byte{
		[]byte("ab\x80cde"),
		[]byte("ab\x80cde\nxx\x80ab"),
		[]byte("ab\ncde"),
	} {
		runDifferentialFuzzCase(t, fuzzDifferentialSpec{
			Pat:        []byte(`(?m)(..)(?C1)(*scs:(1)ab)$`),
			Subj:       subj,
			CompOpts:   pcre2c.OptMatchInvalidUTF,
			RunPartial: true,
		})
		compareMatchAndMatchAll(t, []byte(`(?m)(..)(*scs:(1)ab)$`), pcre2c.OptMatchInvalidUTF, nil, [][]byte{subj})
	}

	for _, startOff := range []int{2, 3} {
		runDifferentialFuzzCase(t, fuzzDifferentialSpec{
			Pat:         []byte(`(?m)(..)(?C1)(*scs:(1)ab)$`),
			Subj:        []byte("xx\x80ab"),
			Repl:        []byte("[$0]"),
			CompOpts:    pcre2c.OptMatchInvalidUTF,
			StartOffset: startOff,
			RunPartial:  true,
			RunSub:      true,
			SubOpts:     pcre2c.OptSubstituteGlobal,
		})
	}

	// 4. Residual UTF \C + (?m)$ + MatchNotEOL (neither CloneWithNotEOLOuterDollarFail nor JIT applies;
	// verifies forced-strategy self-consistency and config-error parity).
	runDifferentialFuzzCase(t, fuzzDifferentialSpec{
		Pat:        []byte(`(?m)(\C)(*scs:(1))$`),
		Subj:       []byte("0"),
		CompOpts:   pcre2c.OptUTF,
		MatchOpts:  pcre2c.OptNotEOL,
		RunPartial: true,
	})

	// 5. Backtracking into (*scs:...) and out of failed (*scs:...) under MatchNotEOL
	// where C interpreter agrees with Go (unaffected by HasScanSubstringNotEOLBug).
	runDifferentialFuzzCase(t, fuzzDifferentialSpec{
		Pat:        []byte(`^(ab)(*scs:(1)(a)|(ab$))\3`),
		Subj:       []byte("abab"),
		MatchOpts:  pcre2c.OptNotEOL,
		RunPartial: true,
	})
	runDifferentialFuzzCase(t, fuzzDifferentialSpec{
		Pat:        []byte(`^(?:(ab)(*scs:(1)z)|ab$)`),
		Subj:       []byte("ab"),
		MatchOpts:  pcre2c.OptNotEOL,
		RunPartial: true,
	})

	// Zero-minimum repeats on backrefs, multi-case PT_CLIST, and empty classes [] / [^]
	// must match C's reqCU/firstCU rollback for both DFAMatch (DFA_UITEM) and callouts.
	for _, zc := range []struct {
		pat  string
		opts uint32
	}{
		{`(*NUL)(?C1)()\1A\1*`, 0},
		{`(?i)(?C1)()\1Ak*`, pcre2c.OptUTF},
		{`(?i)(?C1)()\1A[k]*`, pcre2c.OptUTF},
		{`(?C1)()\1A[]*`, pcre2c.OptAllowEmptyClass},
		{`(?C1)()\1A[^]*`, pcre2c.OptAllowEmptyClass},
		{`(?C1)()\1A[\P{Any}]*`, pcre2c.OptUTF},
		{`(?(DEFINE)(?<d>))*(.00)0`, pcre2c.OptAnchored | pcre2c.OptAutoCallout | pcre2c.OptDollarEndOnly},
		{`(?(DEFINE)(?<d>a))*+(?C1)b`, 0},
		{`(?(DEFINE)(?<d>a)){0}(?&d)`, 0},
		{`(?(VERSION=99.0)a)*(?C1)b`, 0},
		{`(?(VERSION=99.0)(?<d>a)){0}(?&d)`, 0},
		{`(?(VERSION=99.0)a|)*(?C1)b`, 0},
	} {
		for _, subj := range [][]byte{[]byte(""), []byte("0"), []byte("a")} {
			runDifferentialFuzzCase(t, fuzzDifferentialSpec{
				Pat:        []byte(zc.pat),
				Subj:       subj,
				CompOpts:   zc.opts,
				RunDFA:     true,
				RunPartial: true,
			})
		}
	}

	// 6. Negative controls: unaffected (*scs:...) patterns (inner $ only, or valid UTF without MatchNotEOL)
	// must NOT be exempted and must fail if Go and C disagree.
	cInnerOnly, err := pcre2c.Compile([]byte(`(..)(*scs:(1)ab$)`), pcre2c.CompileConfig{Options: pcre2c.OptMatchInvalidUTF})
	if err != nil {
		t.Fatalf("pcre2c.Compile(inner-only $) failed: %v", err)
	}
	defer cInnerOnly.Close()
	if isEligibleForCSCSNotEOLException(cInnerOnly, []byte("ab\x80cde"), 0, pcre2c.OptNotEOL) {
		t.Fatal("inner-only $ must not be eligible for CSCSNotEOL exception")
	}

	cOuterMulti, err := pcre2c.Compile([]byte(`(?m)(..)(*scs:(1)ab)$`), pcre2c.CompileConfig{Options: pcre2c.OptMatchInvalidUTF})
	if err != nil {
		t.Fatalf("pcre2c.Compile(outer multiline $) failed: %v", err)
	}
	defer cOuterMulti.Close()
	if isEligibleForCSCSNotEOLException(cOuterMulti, []byte("ab\ncde"), 0, 0) {
		t.Fatal("valid UTF-8 subject without OptNotEOL must not be eligible for CSCSNotEOL exception")
	}
	if !isEligibleForCSCSNotEOLException(cOuterMulti, []byte("ab\x80cde"), 0, 0) {
		t.Fatal("invalid UTF-8 subject under OptMatchInvalidUTF must be eligible for CSCSNotEOL exception")
	}
	if isEligibleForCSCSNotEOLException(cOuterMulti, []byte("xx\x80ab"), 3, 0) {
		t.Fatal("valid UTF-8 suffix starting after invalid byte must not be eligible for CSCSNotEOL exception")
	}
	if isEligibleForCSCSNotEOLException(cOuterMulti, []byte("xx\x80ab"), 2, 0) {
		t.Fatal("leading continuation byte skipped to valid UTF-8 suffix must not be eligible for CSCSNotEOL exception")
	}
	if isEligibleForCSCSNotEOLException(cOuterMulti, []byte("ab\x80cde"), 100, pcre2c.OptNotEOL) {
		t.Fatal("out-of-range StartOffset must not be eligible for CSCSNotEOL exception")
	}

	// Verify checkPartialDifferentialParity rejects a forged mismatch against JIT on eligible (*scs:...) partial match.
	rec := &tbProbeRecorder{TB: t}
	rawPart := cOuterMulti.Match([]byte("ab\x80cde"), pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft})
	ctx := context.Background()
	cpol := pcre.UnlimitedCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()
	goMatchPat, err := pcre.Compile(ctx, cpol, `ab`, pcre.CompileConfig{})
	if err != nil {
		t.Fatal(err)
	}
	forgedGoPart, err := goMatchPat.FindPartialBytes(ctx, epol, []byte("ab\x80cde"), pcre.PartialMatchConfig{Mode: pcre.PartialSoft})
	if err != nil {
		t.Fatal(err)
	}
	if out := checkPartialDifferentialParity(rec, "forged-scs-partial", forgedGoPart, nil, nil, rawPart, cOuterMulti, []byte("ab\x80cde"), pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft}); out != subOutcomeFailed || !rec.Failed() {
		t.Fatalf("forged Go match on non-terminal invalid-UTF fragment passed checkPartialDifferentialParity: out=%v msgs=%v", out, rec.msgs)
	}
}

func TestCrossPhaseFlagsRejectedByCOracle(t *testing.T) {
	const allGoCompileCFlags = pcre2c.OptAnchored | pcre2c.OptNoUTFCheck | pcre2c.OptEndAnchored |
		pcre2c.OptAllowEmptyClass | pcre2c.OptAltBsUX | pcre2c.OptAutoCallout |
		pcre2c.OptCaseless | pcre2c.OptDollarEndOnly | pcre2c.OptDotAll |
		pcre2c.OptDupNames | pcre2c.OptExtended | pcre2c.OptFirstLine |
		pcre2c.OptMatchUnsetBackref | pcre2c.OptMultiline | pcre2c.OptNeverUCP |
		pcre2c.OptNeverUTF | pcre2c.OptNoAutoCapture | pcre2c.OptNoAutoPossess |
		pcre2c.OptNoDotStarAnchor | pcre2c.OptNoStartOptimize | pcre2c.OptUCP |
		pcre2c.OptUngreedy | pcre2c.OptUTF | pcre2c.OptNeverBackslashC |
		pcre2c.OptAltCircumflex | pcre2c.OptAltVerbNames | pcre2c.OptUseOffsetLimit |
		pcre2c.OptExtendedMore | pcre2c.OptLiteral | pcre2c.OptMatchInvalidUTF |
		pcre2c.OptAltExtendedClass

	const allGoExtraCompileCFlags = pcre2c.ExtraAllowSurrogateEscapes | pcre2c.ExtraBadEscapeIsLiteral |
		pcre2c.ExtraMatchWord | pcre2c.ExtraMatchLine | pcre2c.ExtraEscapedCrIsLf |
		pcre2c.ExtraAltBsUX | pcre2c.ExtraAllowLookaroundBsK | pcre2c.ExtraCaselessRestrict |
		pcre2c.ExtraASCIIBSD | pcre2c.ExtraASCIIBSS | pcre2c.ExtraASCIIBSW |
		pcre2c.ExtraASCIIPOSIX | pcre2c.ExtraASCIIDigit | pcre2c.ExtraPythonOctal |
		pcre2c.ExtraNoBs0 | pcre2c.ExtraNeverCallout | pcre2c.ExtraTurkishCasing

	const allGoSubOnlyCFlags = pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended |
		pcre2c.OptSubstituteUnsetEmpty | pcre2c.OptSubstituteUnknownUnset |
		pcre2c.OptSubstituteLiteral | pcre2c.OptSubstituteReplacementOnly

	// 1. Exhaustive 32-bit compile Options check against pcre2_compile.
	var gotCompileFlags uint32
	for bit := 0; bit < 32; bit++ {
		flag := uint32(1) << bit
		pat, err := pcre2c.Compile([]byte("a"), pcre2c.CompileConfig{Options: flag})
		if err == nil && pat != nil {
			pat.Close()
			gotCompileFlags |= flag
		} else if (allGoCompileCFlags & flag) != 0 {
			t.Errorf("represented compile flag 0x%08x rejected by pcre2_compile: %v", flag, err)
		}
	}
	if gotCompileFlags != allGoCompileCFlags {
		t.Fatalf("pcre2_compile accepted Options mask = 0x%08x, want 0x%08x (diff=0x%08x)", gotCompileFlags, allGoCompileCFlags, gotCompileFlags^allGoCompileCFlags)
	}

	// 2. Exhaustive 32-bit ExtraOptions check against pcre2_compile (under OptUTF so TurkishCasing is valid).
	var gotExtraFlags uint32
	for bit := 0; bit < 32; bit++ {
		flag := uint32(1) << bit
		pat, err := pcre2c.Compile([]byte("a"), pcre2c.CompileConfig{
			Options:      pcre2c.OptUTF,
			ExtraOptions: flag,
		})
		if err == nil && pat != nil {
			pat.Close()
			gotExtraFlags |= flag
		} else if (allGoExtraCompileCFlags & flag) != 0 {
			t.Errorf("represented extra compile flag 0x%08x rejected by pcre2_compile: %v", flag, err)
		}
	}
	if gotExtraFlags != allGoExtraCompileCFlags {
		t.Fatalf("pcre2_compile accepted ExtraOptions mask = 0x%08x, want 0x%08x (diff=0x%08x)", gotExtraFlags, allGoExtraCompileCFlags, gotExtraFlags^allGoExtraCompileCFlags)
	}

	// 3. Exhaustive 32-bit runtime option checks against pcre2_match, pcre2_dfa_match, and pcre2_substitute.
	cPat, err := pcre2c.Compile([]byte("ab"), pcre2c.CompileConfig{})
	if err != nil || cPat == nil {
		t.Fatalf("pcre2c.Compile(\"ab\") failed: %v", err)
	}
	defer cPat.Close()
	subj := []byte("ab")
	dfaWS := make([]int32, 256)

	var (
		gotMatchFlags    uint32
		gotPartSoftFlags uint32
		gotPartHardFlags uint32
		gotDFAFlags      uint32
		gotDFASoftFlags  uint32
		gotDFAHardFlags  uint32
		gotSubFlags      uint32
	)
	for bit := 0; bit < 32; bit++ {
		flag := uint32(1) << bit
		if res := cPat.Match(subj, pcre2c.MatchConfig{Options: flag}); res.ErrorCode != -34 {
			gotMatchFlags |= flag
		}
		isPartialModeBit := flag == pcre2c.OptPartialSoft || flag == pcre2c.OptPartialHard
		if !isPartialModeBit {
			if res := cPat.Match(subj, pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft | flag}); res.ErrorCode != -34 {
				gotPartSoftFlags |= flag
			}
			if res := cPat.Match(subj, pcre2c.MatchConfig{Options: pcre2c.OptPartialHard | flag}); res.ErrorCode != -34 {
				gotPartHardFlags |= flag
			}
		}
		if res := cPat.DFAMatch(subj, pcre2c.MatchConfig{Options: flag, DFAWorkspace: dfaWS}); res.ErrorCode != -34 {
			gotDFAFlags |= flag
		}
		if !isPartialModeBit {
			if res := cPat.DFAMatch(subj, pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft | flag, DFAWorkspace: dfaWS}); res.ErrorCode != -34 {
				gotDFASoftFlags |= flag
			}
			if res := cPat.DFAMatch(subj, pcre2c.MatchConfig{Options: pcre2c.OptPartialHard | flag, DFAWorkspace: dfaWS}); res.ErrorCode != -34 {
				gotDFAHardFlags |= flag
			}
		}
		if res := cPat.Substitute(subj, []byte("x"), pcre2c.SubstituteConfig{MatchConfig: pcre2c.MatchConfig{Options: flag}}); res.ErrorCode != -34 {
			gotSubFlags |= flag
		}
	}

	// PCRE2_NO_JIT (0x00002000) is a C-only JIT-bypass flag accepted by
	// pcre2_match and pcre2_substitute (never pcre2_dfa_match); pcre-go is pure
	// Go with no JIT (REQ-compat-pure-go).
	const cOnlyNoJITFlag uint32 = 0x00002000

	wantMatchWithPartial := allGoMatchCFlags | pcre2c.OptPartialSoft | pcre2c.OptPartialHard | cOnlyNoJITFlag
	if gotMatchFlags != wantMatchWithPartial {
		t.Fatalf("pcre2_match accepted mask = 0x%08x, want 0x%08x (diff=0x%08x)", gotMatchFlags, wantMatchWithPartial, gotMatchFlags^wantMatchWithPartial)
	}
	wantPartFlags := allGoPartialMatchCFlags | cOnlyNoJITFlag
	if gotPartSoftFlags != wantPartFlags {
		t.Fatalf("pcre2_match(PartialSoft) accepted mask = 0x%08x, want 0x%08x (diff=0x%08x)", gotPartSoftFlags, wantPartFlags, gotPartSoftFlags^wantPartFlags)
	}
	if gotPartHardFlags != wantPartFlags {
		t.Fatalf("pcre2_match(PartialHard) accepted mask = 0x%08x, want 0x%08x (diff=0x%08x)", gotPartHardFlags, wantPartFlags, gotPartHardFlags^wantPartFlags)
	}

	wantDFAWithPartial := allGoDFAMatchCFlags | pcre2c.OptPartialSoft | pcre2c.OptPartialHard
	if gotDFAFlags != wantDFAWithPartial {
		t.Fatalf("pcre2_dfa_match accepted mask = 0x%08x, want 0x%08x (diff=0x%08x)", gotDFAFlags, wantDFAWithPartial, gotDFAFlags^wantDFAWithPartial)
	}
	if gotDFASoftFlags != allGoDFAPartialMatchCFlags {
		t.Fatalf("pcre2_dfa_match(PartialSoft) accepted mask = 0x%08x, want 0x%08x (diff=0x%08x)", gotDFASoftFlags, allGoDFAPartialMatchCFlags, gotDFASoftFlags^allGoDFAPartialMatchCFlags)
	}
	if gotDFAHardFlags != allGoDFAPartialMatchCFlags {
		t.Fatalf("pcre2_dfa_match(PartialHard) accepted mask = 0x%08x, want 0x%08x (diff=0x%08x)", gotDFAHardFlags, allGoDFAPartialMatchCFlags, gotDFAHardFlags^allGoDFAPartialMatchCFlags)
	}

	gotSubRelevant := gotSubFlags &^ (pcre2c.OptSubstituteOverflowLength | pcre2c.OptSubstituteMatched | cOnlyNoJITFlag)
	wantSubFlags := allGoMatchCFlags | allGoSubOnlyCFlags
	if gotSubRelevant != wantSubFlags {
		t.Fatalf("pcre2_substitute accepted mask = 0x%08x, want 0x%08x (diff=0x%08x)", gotSubRelevant, wantSubFlags, gotSubRelevant^wantSubFlags)
	}
}

func TestPossessiveGroupRepeatCalloutParity(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.DefaultExecPolicy()
	cWS := make([]int32, 512)
	goWS := pcre.NewDFAWorkspace(512)

	for _, tc := range []struct {
		pat     string
		subj    string
		utf     bool
		skipDFA bool
	}{
		{pat: `^[0-9]+(?C1)(?:a)++b`, subj: "12xb"},
		{pat: `^[0-9]+(?C1)(a)++b`, subj: "12xb"},
		{pat: `^[0-9]+(?C1)(?>a)++b`, subj: "12xb"},
		{pat: `^[0-9]+(?C1)(?:a?){1,2}+b`, subj: "12xb"},
		{pat: `^[0-9]+(?C1)(?:a?){2,}+b`, subj: "12xb"},
		{pat: `^[0-9]+(?C1)(?:a){1,2}+b`, subj: "12xb"},
		{pat: `^(?:[0-9]+(?C1)){1}+0`, subj: "12x0"},
		{pat: `^(?:[0-9]+(?C1))?+0`, subj: "12x0"},
		{pat: `^(?:[0-9]+(?C1))++b`, subj: "12xb"},
		{pat: `^(?:[0-9]+(?C1))*+b`, subj: "12xb"},
		{pat: `^(?>[0-9]+(?C1))++0`, subj: "12x0"},
		{pat: `^(?>[0-9]+(?C1))*+0`, subj: "12x0"},
		{pat: `^(?>[0-9]+(?C1))+0`, subj: "12x0"},
		{pat: `^(*sr:a+(?C1))b`, subj: "aaxb", utf: true, skipDFA: true},
		{pat: `^(*sr:a+(?C1))?+a`, subj: "aaxa", utf: true, skipDFA: true},
		{pat: `^(*sr:a+(?C1))++b`, subj: "aaxb", utf: true, skipDFA: true},
		{pat: `^(*asr:a+(?C1))a`, subj: "aaxa", utf: true, skipDFA: true},
		{pat: `^(*asr:a+(?C1))+a`, subj: "aaxa", utf: true, skipDFA: true},
		{pat: `^(*asr:a+(?C1))++a`, subj: "aaxa", utf: true, skipDFA: true},
		{pat: `^(*asr:a+(?C1))++b`, subj: "aaxb", utf: true, skipDFA: true},
		{pat: `^(?:[0-9]+(?C1)){2}b`, subj: "123xb"},
		{pat: `^(?:[0-9]+(?C1)){3}b`, subj: "1234xb"},
		{pat: `^(?:[0-9]+(?C1)){1,2}b`, subj: "123xb"},
		{pat: `^(?:[0-9]+(?C1)){0,2}b`, subj: "123xb"},
		{pat: `^(?:[0-9]+(?C1)){0,3}?b`, subj: "123xb"},
		{pat: `^(?:[0-9]+(?C1)){2}+0`, subj: "123x0"},
		{pat: `^(?:[0-9]+(?C1)){1,2}+0`, subj: "123x0"},
		{pat: `^(?:[0-9]+(?C1)){0,2}+0`, subj: "123x0"},
		{pat: `^(?:[0-9]+(?C1)){2,}b`, subj: "123xb"},
		{pat: `^(?:[0-9]+(?C1)){2,}+0`, subj: "123x0"},
		{pat: `^(?:[0-9]+(?C1)){3,}+0`, subj: "1234x0"},
		{pat: `^(?>[0-9]+(?C1)){2,}0`, subj: "123x0"},
		{pat: `^(?:a[0-9]+(?C1)){2}0`, subj: "a12a34x0"},
		{pat: `^(?:a[0-9]+(?C1)){3,4}0`, subj: "a12a34a56x0"},
		{pat: `^(?:a[0-9]+(?C1)){2,}0`, subj: "a12a34x0"},
		{pat: `^(?:a[0-9]+(?C1)){2,}+0`, subj: "a12a34x0"},
		{pat: `^(?:a[0-9]+(?C1)){3,}+0`, subj: "a12a34a56x0"},
		{pat: `^(?:(?:[0-9]+(?C1)){2}){2}b`, subj: "12345xb"},
		{pat: `^(?:a[0-9]+(?C1)){2}`, subj: "a123"},
		{pat: `(?|(a(?C1)))(b)(?|(c))(?1)`, subj: "abca", skipDFA: true},
		{pat: `([0-9]+(?C1)){2}b(?1)`, subj: "123b45"},
	} {
		patBytes := []byte(tc.pat)
		subj := []byte(tc.subj)
		var cCompOpts uint32
		if tc.utf {
			cCompOpts = pcre2c.OptUTF | pcre2c.OptUCP
		}
		cPat, err := pcre2c.Compile(patBytes, pcre2c.CompileConfig{Options: cCompOpts})
		if err != nil {
			t.Fatalf("pcre2c.Compile(%q): %v", tc.pat, err)
		}
		goPat, err := pcre.CompileBytes(ctx, cpol, patBytes, pcre.CompileConfig{UTF: tc.utf, UCP: tc.utf})
		if err != nil {
			cPat.Close()
			t.Fatalf("pcre.CompileBytes(%q): %v", tc.pat, err)
		}

		for _, failCallout := range []bool{false, true} {
			cMCfg := pcre2c.MatchConfig{
				RecordCallouts: true,
				HasCalloutFail: failCallout,
				CalloutFailNum: 1,
			}
			cMatch := cPat.Match(subj, cMCfg)
			var goVMTrace []int
			var goVMBacktrack []bool
			_, goVMOK, err := goPat.FindBytes(ctx, epol, subj, pcre.MatchConfig{
				Callout: func(v pcre.CalloutView) pcre.CalloutAction {
					goVMTrace = append(goVMTrace, v.CurrentPosition())
					goVMBacktrack = append(goVMBacktrack, v.BacktrackOccurred())
					if failCallout {
						return pcre.CalloutFail()
					}
					return pcre.CalloutPass()
				},
			})
			if err != nil || goVMOK != cMatch.Matched {
				cPat.Close()
				t.Fatalf("FindBytes(%q, %q, fail=%v) = (ok=%v, err=%v), C matched=%v", tc.pat, tc.subj, failCallout, goVMOK, err, cMatch.Matched)
			}
			if len(goVMTrace) != len(cMatch.Callouts) {
				cPat.Close()
				t.Fatalf("FindBytes(%q, %q, fail=%v) callouts = %v, C callouts = %+v", tc.pat, tc.subj, failCallout, goVMTrace, cMatch.Callouts)
			}
			for i, pos := range goVMTrace {
				if pos != cMatch.Callouts[i].CurrentPosition || goVMBacktrack[i] != cMatch.Callouts[i].BacktrackOccurred {
					cPat.Close()
					t.Fatalf("FindBytes(%q, %q, fail=%v) callout[%d] = (pos=%d, bt=%v), want (pos=%d, bt=%v)",
						tc.pat, tc.subj, failCallout, i, pos, goVMBacktrack[i], cMatch.Callouts[i].CurrentPosition, cMatch.Callouts[i].BacktrackOccurred)
				}
			}

			if !tc.skipDFA {
				cWS[0] = -1
				cDFACfg := cMCfg
				cDFACfg.DFAWorkspace = cWS
				cDFA := cPat.DFAMatch(subj, cDFACfg)
				var goDFATrace []int
				_, goDFAOK, err := goPat.DFAMatchBytes(ctx, epol, subj, pcre.DFAMatchConfig{
					Workspace: goWS,
					Callout: func(v pcre.CalloutView) pcre.CalloutAction {
						goDFATrace = append(goDFATrace, v.CurrentPosition())
						if failCallout {
							return pcre.CalloutFail()
						}
						return pcre.CalloutPass()
					},
				})
				if err != nil || goDFAOK != cDFA.Matched {
					cPat.Close()
					t.Fatalf("DFAMatchBytes(%q, %q, fail=%v) = (ok=%v, err=%v), C matched=%v", tc.pat, tc.subj, failCallout, goDFAOK, err, cDFA.Matched)
				}
				if len(goDFATrace) != len(cDFA.Callouts) {
					cPat.Close()
					t.Fatalf("DFAMatchBytes(%q, %q, fail=%v) callouts = %v, C callouts = %+v", tc.pat, tc.subj, failCallout, goDFATrace, cDFA.Callouts)
				}
				for i, pos := range goDFATrace {
					if pos != cDFA.Callouts[i].CurrentPosition {
						cPat.Close()
						t.Fatalf("DFAMatchBytes(%q, %q, fail=%v) callout[%d] pos = %d, want %d", tc.pat, tc.subj, failCallout, i, pos, cDFA.Callouts[i].CurrentPosition)
					}
				}
			}
		}
		cPat.Close()
	}
}
