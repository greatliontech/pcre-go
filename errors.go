package pcre

import (
	"errors"
	"fmt"
)

// Sentinel errors for programmatic classification via errors.Is.
var (
	// ErrCompile matches *CompileError.
	ErrCompile = errors.New("pcre: compile error")
	// ErrLimitExceeded matches *LimitError.
	ErrLimitExceeded = errors.New("pcre: resource limit exceeded")
	// ErrInvalidConfig matches *ConfigError.
	ErrInvalidConfig = errors.New("pcre: invalid configuration")
	// ErrCalloutAbort matches *CalloutError.
	ErrCalloutAbort = errors.New("pcre: callout aborted matching")
	// ErrPatternRuntime matches *PatternRuntimeError.
	ErrPatternRuntime = errors.New("pcre: pattern runtime error")
	// ErrReplacement matches *ReplacementError.
	ErrReplacement = errors.New("pcre: invalid replacement")
	// ErrMatchSpan matches *MatchSpanError.
	ErrMatchSpan = errors.New("pcre: invalid match span")
)

// CompileErrorCode identifies a PCRE2 compilation or pattern-conversion error
// category. A zero CompileErrorCode is unset.
type CompileErrorCode uint8

const (
	// CompileErrEndBackslash reports '\' at the end of the pattern (PCRE2 101).
	CompileErrEndBackslash CompileErrorCode = iota + 1
	// CompileErrEndBackslashC reports '\c' at the end of the pattern (PCRE2 102).
	CompileErrEndBackslashC
	// CompileErrUnknownEscape reports an unrecognized character following '\' (PCRE2 103).
	CompileErrUnknownEscape
	// CompileErrQuantifierOutOfOrder reports numbers out of order in a {m,n} quantifier (PCRE2 104).
	CompileErrQuantifierOutOfOrder
	// CompileErrQuantifierTooBig reports a number exceeding 65535 in a {m,n} quantifier (PCRE2 105).
	CompileErrQuantifierTooBig
	// CompileErrMissingSquareBracket reports a missing terminating ']' for a character class (PCRE2 106).
	CompileErrMissingSquareBracket
	// CompileErrEscapeInvalidInClass reports an escape sequence that is invalid inside a character class (PCRE2 107).
	CompileErrEscapeInvalidInClass
	// CompileErrClassRangeOrder reports an out-of-order range in a character class (PCRE2 108).
	CompileErrClassRangeOrder
	// CompileErrQuantifierInvalid reports a quantifier that does not follow a repeatable item (PCRE2 109).
	CompileErrQuantifierInvalid
	// CompileErrInternalUnexpectedRepeat reports an unexpected internal repeat state (PCRE2 110).
	CompileErrInternalUnexpectedRepeat
	// CompileErrInvalidAfterParensQuery reports an unrecognized character after '(?' or '(?-' (PCRE2 111).
	CompileErrInvalidAfterParensQuery
	// CompileErrPOSIXClassNotInClass reports a POSIX named class used outside a bracket character class (PCRE2 112).
	CompileErrPOSIXClassNotInClass
	// CompileErrPOSIXNoSupportCollation reports unsupported POSIX collating or equivalence syntax (PCRE2 113).
	CompileErrPOSIXNoSupportCollation
	// CompileErrMissingClosingParenthesis reports a missing closing ')' (PCRE2 114).
	CompileErrMissingClosingParenthesis
	// CompileErrBadSubpatternReference reports a reference to a non-existent subpattern (PCRE2 115).
	CompileErrBadSubpatternReference
	// CompileErrMissingCommentClosing reports a missing ')' after a (?# comment (PCRE2 118).
	CompileErrMissingCommentClosing
	// CompileErrPatternTooLarge reports a regular expression exceeding internal size limits (PCRE2 120).
	CompileErrPatternTooLarge
	// CompileErrUnmatchedClosingParenthesis reports an unmatched closing ')' (PCRE2 122).
	CompileErrUnmatchedClosingParenthesis
	// CompileErrMissingConditionClosing reports a missing closing ')' for a condition (PCRE2 124).
	CompileErrMissingConditionClosing
	// CompileErrLookbehindNotFixedLength reports an unbounded lookbehind assertion (PCRE2 125).
	CompileErrLookbehindNotFixedLength
	// CompileErrZeroRelativeReference reports a disallowed relative reference of zero (PCRE2 126).
	CompileErrZeroRelativeReference
	// CompileErrTooManyConditionBranches reports a conditional subpattern with more than two branches (PCRE2 127).
	CompileErrTooManyConditionBranches
	// CompileErrConditionAssertionExpected reports a missing atomic assertion after '(?(' or '(?(?C)' (PCRE2 128).
	CompileErrConditionAssertionExpected
	// CompileErrBadRelativeReference reports a missing digit after '(?+' (PCRE2 129).
	CompileErrBadRelativeReference
	// CompileErrUnknownPOSIXClass reports an unknown POSIX character class name (PCRE2 130).
	CompileErrUnknownPOSIXClass
	// CompileErrCharacterValueTooLarge reports a code point in \x{} or \o{} that exceeds the mode maximum (PCRE2 134).
	CompileErrCharacterValueTooLarge
	// CompileErrLookbehindTooComplicated reports a lookbehind construct not supported by PCRE2 (PCRE2 135).
	CompileErrLookbehindTooComplicated
	// CompileErrBackslashCInLookbehind reports '\C' inside a lookbehind assertion in UTF-8 mode (PCRE2 136).
	CompileErrBackslashCInLookbehind
	// CompileErrUnsupportedEscapeSequence reports an unsupported Perl escape (\F, \L, \l, \N{name}, \U, or \u) (PCRE2 137).
	CompileErrUnsupportedEscapeSequence
	// CompileErrCalloutNumberTooBig reports a numeric callout argument greater than 255 (PCRE2 138).
	CompileErrCalloutNumberTooBig
	// CompileErrClosingParenthesisExpected reports a missing closing ')' for a (?C callout (PCRE2 139).
	CompileErrClosingParenthesisExpected
	// CompileErrEscapeInvalidInVerb reports an invalid escape sequence in a (*VERB) argument (PCRE2 140).
	CompileErrEscapeInvalidInVerb
	// CompileErrMissingGroupNameStart reports an unrecognized character after '(?P' (PCRE2 141).
	CompileErrMissingGroupNameStart
	// CompileErrMissingNameTerminator reports syntax errors or missing terminators in a subpattern name (PCRE2 142).
	CompileErrMissingNameTerminator
	// CompileErrDuplicateSubpatternName reports duplicate group names when [CompileConfig.DupNames] / (?J) is not active (PCRE2 143).
	CompileErrDuplicateSubpatternName
	// CompileErrGroupNameStartsWithDigit reports a subpattern name beginning with a digit (PCRE2 144).
	CompileErrGroupNameStartsWithDigit
	// CompileErrMalformedUnicodeProperty reports a malformed '\p' or '\P' property sequence (PCRE2 146).
	CompileErrMalformedUnicodeProperty
	// CompileErrUnknownUnicodeProperty reports an unrecognized Unicode property name in '\p' or '\P' (PCRE2 147).
	CompileErrUnknownUnicodeProperty
	// CompileErrSubpatternNameTooLong reports a subpattern name exceeding 128 code units (PCRE2 148).
	CompileErrSubpatternNameTooLong
	// CompileErrTooManyNamedSubpatterns reports more than 10,000 named subpatterns (PCRE2 149).
	CompileErrTooManyNamedSubpatterns
	// CompileErrClassInvalidRange reports an invalid character range in a bracket class (PCRE2 150).
	CompileErrClassInvalidRange
	// CompileErrOctalByteTooBig reports an octal escape greater than \377 in 8-bit non-UTF mode (PCRE2 151).
	CompileErrOctalByteTooBig
	// CompileErrSubroutineMustBeSingle reports a (?(DEFINE)...) group with more than one branch (PCRE2 154).
	CompileErrSubroutineMustBeSingle
	// CompileErrMissingBraceAfterO reports a missing '{' after '\o' (PCRE2 155).
	CompileErrMissingBraceAfterO
	// CompileErrMissingGOpenBrace reports '\g' without a valid braced, angle-bracketed, quoted, or numeric reference (PCRE2 157).
	CompileErrMissingGOpenBrace
	// CompileErrParensQueryRMissingClosing reports '(?R' not followed by ')' or a subroutine argument list '(' (PCRE2 158).
	CompileErrParensQueryRMissingClosing
	// CompileErrVerbUnknownOrMalformed reports an unrecognized or malformed (*VERB) directive (PCRE2 160).
	CompileErrVerbUnknownOrMalformed
	// CompileErrSubpatternNumberTooBig reports a subpattern reference number that overflows limits (PCRE2 161).
	CompileErrSubpatternNumberTooBig
	// CompileErrSubpatternNameExpected reports a missing subpattern name where one is required (PCRE2 162).
	CompileErrSubpatternNameExpected
	// CompileErrInvalidOctalEscape reports a non-octal character inside '\o{...}' (PCRE2 164).
	CompileErrInvalidOctalEscape
	// CompileErrDifferentNamesSameNumber reports distinct names bound to the same group number in branch-reset groups (PCRE2 165).
	CompileErrDifferentNamesSameNumber
	// CompileErrMarkMissingArgument reports (*MARK) without a name argument (PCRE2 166).
	CompileErrMarkMissingArgument
	// CompileErrNonHexCharacterInXBrace reports a non-hexadecimal character inside '\x{...}' (PCRE2 167).
	CompileErrNonHexCharacterInXBrace
	// CompileErrBackslashCRequiresPrintable reports '\c' not followed by printable ASCII (PCRE2 168).
	CompileErrBackslashCRequiresPrintable
	// CompileErrMissingKDelimiter reports '\k' not followed by '{name}', '<name>', or "'name'" (PCRE2 169).
	CompileErrMissingKDelimiter
	// CompileErrBackslashNInClass reports '\N' inside a bracket character class (PCRE2 171).
	CompileErrBackslashNInClass
	// CompileErrBadUTF8Pattern reports invalid UTF-8 bytes or disallowed surrogate code points in a pattern (PCRE2 173).
	CompileErrBadUTF8Pattern
	// CompileErrUTFOptionNotAllowed reports (*UTF) when [CompileConfig.NeverUTF] is set (PCRE2 174).
	CompileErrUTFOptionNotAllowed
	// CompileErrUCPOptionNotAllowed reports (*UCP) when [CompileConfig.NeverUCP] is set (PCRE2 175).
	CompileErrUCPOptionNotAllowed
	// CompileErrNameTooLongInMarkOrVerb reports an overly long name in (*MARK), (*PRUNE), (*SKIP), or (*THEN) (PCRE2 176).
	CompileErrNameTooLongInMarkOrVerb
	// CompileErrCharCodeDisallowedInNonUTF reports a code point value in a '\u...' escape sequence exceeding the mode maximum (0xFF in non-UTF mode, or 0x10FFFF in [CompileConfig.UTF] mode with [CompileConfig.ExtraAltBsUX]) (PCRE2 177).
	CompileErrCharCodeDisallowedInNonUTF
	// CompileErrDigitsMissingInXBrace reports missing digits in '\x', '\x{}', '\o{}', or '\N{U+}' (PCRE2 178).
	CompileErrDigitsMissingInXBrace
	// CompileErrConditionSyntaxError reports syntax errors in a (?(VERSION...) condition (PCRE2 179).
	CompileErrConditionSyntaxError
	// CompileErrCalloutNoCloseDelimiter reports an unterminated string argument in (?C...) (PCRE2 181).
	CompileErrCalloutNoCloseDelimiter
	// CompileErrCalloutBadDelimiter reports an unrecognized string delimiter after '(?C' (PCRE2 182).
	CompileErrCalloutBadDelimiter
	// CompileErrUsingBackslashCDisabled reports '\C' when [CompileConfig.NeverBackslashC] is set (PCRE2 183).
	CompileErrUsingBackslashCDisabled
	// CompileErrParenthesesNestedTooDeeply reports parentheses nesting exceeding the hard compiler ceiling of 32768 (PCRE2 184).
	CompileErrParenthesesNestedTooDeeply
	// CompileErrLookbehindTooLong reports a lookbehind branch exceeding 65535 characters (PCRE2 187).
	CompileErrLookbehindTooLong
	// CompileErrPatternStringTooLong reports a pattern exceeding [CompileConfig.MaxPatternLength] (PCRE2 188).
	CompileErrPatternStringTooLong
	// CompileErrBackslashNURequiresUTF reports '\N{U+dddd}' used without [CompileConfig.UTF] (PCRE2 193).
	CompileErrBackslashNURequiresUTF
	// CompileErrHyphenAfterCaretInOptions reports an invalid '-' in '(?...)' option settings (such as after '^' or a second '-') (PCRE2 194).
	CompileErrHyphenAfterCaretInOptions
	// CompileErrAlphaAssertionUnknown reports an unrecognized or missing-':' '(*alpha_assertion:...)' construct (PCRE2 195).
	CompileErrAlphaAssertionUnknown
	// CompileErrTooManyCapturingGroups reports more than 65535 numbered capturing groups (PCRE2 197).
	CompileErrTooManyCapturingGroups
	// CompileErrNoBs0 reports '\0' not followed by an octal digit when [CompileConfig.NoBs0] is set (PCRE2 198).
	CompileErrNoBs0
	// CompileErrBackslashKInLookaround reports '\K' directly inside a lookaround when [CompileConfig.AllowLookaroundBsK] is not set (PCRE2 199).
	CompileErrBackslashKInLookaround
	// CompileErrVariableLookbehindTooLong reports a variable-length lookbehind branch exceeding [CompileConfig.MaxVarLookbehind] (PCRE2 200).
	CompileErrVariableLookbehindTooLong
	// CompileErrPythonOctalTooBig reports an octal escape > \377 when [CompileConfig.PythonOctal] is set (PCRE2 202).
	CompileErrPythonOctalTooBig
	// CompileErrCalloutNotAllowed reports a callout in the pattern when [CompileConfig.NeverCallout] is set (PCRE2 203).
	CompileErrCalloutNotAllowed
	// CompileErrTurkishCasingRequiresUTFOrUCP reports [CompileConfig.TurkishCasing] without [CompileConfig.UTF] or [CompileConfig.UCP] (PCRE2 204).
	CompileErrTurkishCasingRequiresUTFOrUCP
	// CompileErrTurkishCasingNotSupportedIn8BitNonUTF reports [CompileConfig.TurkishCasing] without [CompileConfig.UTF] in 8-bit mode (PCRE2 205).
	CompileErrTurkishCasingNotSupportedIn8BitNonUTF
	// CompileErrTurkishCasingAndCaselessRestrictConflict reports [CompileConfig.TurkishCasing] combined with [CompileConfig.CaselessRestrict] (PCRE2 206).
	CompileErrTurkishCasingAndCaselessRestrictConflict
	// CompileErrEClassNestTooDeep reports overly deep nesting in an extended character class (PCRE2 207).
	CompileErrEClassNestTooDeep
	// CompileErrEClassInvalidOperator reports an invalid operator in an extended character class (PCRE2 208).
	CompileErrEClassInvalidOperator
	// CompileErrEClassUnexpectedOperator reports an operator with no preceding operand in an extended character class (PCRE2 209).
	CompileErrEClassUnexpectedOperator
	// CompileErrEClassExpectedOperand reports a missing operand after an operator in an extended character class (PCRE2 210).
	CompileErrEClassExpectedOperand
	// CompileErrEClassPrecedenceAmbiguous reports unparenthesized mixed operators in an extended character class (PCRE2 211).
	CompileErrEClassPrecedenceAmbiguous
	// CompileErrEClassMissingClosingBracket reports a missing terminating ']' for an extended character class (PCRE2 212).
	CompileErrEClassMissingClosingBracket
	// CompileErrEClassUnexpectedExpression reports an operand with no preceding operator in an extended character class (PCRE2 213).
	CompileErrEClassUnexpectedExpression
	// CompileErrEClassEmptyExpression reports an empty expression in '(?[...])' (PCRE2 214).
	CompileErrEClassEmptyExpression
	// CompileErrEClassMissingClosingParen reports a missing ')' after ']' in '(?[...])' (PCRE2 215).
	CompileErrEClassMissingClosingParen
	// CompileErrEClassUnexpectedChar reports an unexpected bare character in '(?[...])' (PCRE2 216).
	CompileErrEClassUnexpectedChar
	// CompileErrExpectedCaptureGroup reports a missing capture group number or name in a scan-substring or subroutine capture-group list (PCRE2 217).
	CompileErrExpectedCaptureGroup
	// CompileErrMissingOpeningParenthesis reports a missing '(' at the start of a (*scs:...) / (*scan_substring:...) capture-group list (PCRE2 218).
	CompileErrMissingOpeningParenthesis
	// CompileErrMissingNumberTerminator reports syntax errors or missing terminators in a subpattern number (PCRE2 219).
	CompileErrMissingNumberTerminator
	// CompileErrConvertSyntax reports malformed glob or POSIX input passed to [ConvertPattern] or [ConvertPatternBytes] (PCRE2_ERROR_CONVERT_SYNTAX = -64).
	CompileErrConvertSyntax
)

var compileErrorCodeNames = [...]string{
	CompileErrEndBackslash:                             "CompileErrEndBackslash",
	CompileErrEndBackslashC:                            "CompileErrEndBackslashC",
	CompileErrUnknownEscape:                            "CompileErrUnknownEscape",
	CompileErrQuantifierOutOfOrder:                     "CompileErrQuantifierOutOfOrder",
	CompileErrQuantifierTooBig:                         "CompileErrQuantifierTooBig",
	CompileErrMissingSquareBracket:                     "CompileErrMissingSquareBracket",
	CompileErrEscapeInvalidInClass:                     "CompileErrEscapeInvalidInClass",
	CompileErrClassRangeOrder:                          "CompileErrClassRangeOrder",
	CompileErrQuantifierInvalid:                        "CompileErrQuantifierInvalid",
	CompileErrInternalUnexpectedRepeat:                 "CompileErrInternalUnexpectedRepeat",
	CompileErrInvalidAfterParensQuery:                  "CompileErrInvalidAfterParensQuery",
	CompileErrPOSIXClassNotInClass:                     "CompileErrPOSIXClassNotInClass",
	CompileErrPOSIXNoSupportCollation:                  "CompileErrPOSIXNoSupportCollation",
	CompileErrMissingClosingParenthesis:                "CompileErrMissingClosingParenthesis",
	CompileErrBadSubpatternReference:                   "CompileErrBadSubpatternReference",
	CompileErrMissingCommentClosing:                    "CompileErrMissingCommentClosing",
	CompileErrPatternTooLarge:                          "CompileErrPatternTooLarge",
	CompileErrUnmatchedClosingParenthesis:              "CompileErrUnmatchedClosingParenthesis",
	CompileErrMissingConditionClosing:                  "CompileErrMissingConditionClosing",
	CompileErrLookbehindNotFixedLength:                 "CompileErrLookbehindNotFixedLength",
	CompileErrZeroRelativeReference:                    "CompileErrZeroRelativeReference",
	CompileErrTooManyConditionBranches:                 "CompileErrTooManyConditionBranches",
	CompileErrConditionAssertionExpected:               "CompileErrConditionAssertionExpected",
	CompileErrBadRelativeReference:                     "CompileErrBadRelativeReference",
	CompileErrUnknownPOSIXClass:                        "CompileErrUnknownPOSIXClass",
	CompileErrCharacterValueTooLarge:                   "CompileErrCharacterValueTooLarge",
	CompileErrLookbehindTooComplicated:                 "CompileErrLookbehindTooComplicated",
	CompileErrBackslashCInLookbehind:                   "CompileErrBackslashCInLookbehind",
	CompileErrUnsupportedEscapeSequence:                "CompileErrUnsupportedEscapeSequence",
	CompileErrCalloutNumberTooBig:                      "CompileErrCalloutNumberTooBig",
	CompileErrClosingParenthesisExpected:               "CompileErrClosingParenthesisExpected",
	CompileErrEscapeInvalidInVerb:                      "CompileErrEscapeInvalidInVerb",
	CompileErrMissingGroupNameStart:                    "CompileErrMissingGroupNameStart",
	CompileErrMissingNameTerminator:                    "CompileErrMissingNameTerminator",
	CompileErrDuplicateSubpatternName:                  "CompileErrDuplicateSubpatternName",
	CompileErrGroupNameStartsWithDigit:                 "CompileErrGroupNameStartsWithDigit",
	CompileErrMalformedUnicodeProperty:                 "CompileErrMalformedUnicodeProperty",
	CompileErrUnknownUnicodeProperty:                   "CompileErrUnknownUnicodeProperty",
	CompileErrSubpatternNameTooLong:                    "CompileErrSubpatternNameTooLong",
	CompileErrTooManyNamedSubpatterns:                  "CompileErrTooManyNamedSubpatterns",
	CompileErrClassInvalidRange:                        "CompileErrClassInvalidRange",
	CompileErrOctalByteTooBig:                          "CompileErrOctalByteTooBig",
	CompileErrSubroutineMustBeSingle:                   "CompileErrSubroutineMustBeSingle",
	CompileErrMissingBraceAfterO:                       "CompileErrMissingBraceAfterO",
	CompileErrMissingGOpenBrace:                        "CompileErrMissingGOpenBrace",
	CompileErrParensQueryRMissingClosing:               "CompileErrParensQueryRMissingClosing",
	CompileErrVerbUnknownOrMalformed:                   "CompileErrVerbUnknownOrMalformed",
	CompileErrSubpatternNumberTooBig:                   "CompileErrSubpatternNumberTooBig",
	CompileErrSubpatternNameExpected:                   "CompileErrSubpatternNameExpected",
	CompileErrInvalidOctalEscape:                       "CompileErrInvalidOctalEscape",
	CompileErrDifferentNamesSameNumber:                 "CompileErrDifferentNamesSameNumber",
	CompileErrMarkMissingArgument:                      "CompileErrMarkMissingArgument",
	CompileErrNonHexCharacterInXBrace:                  "CompileErrNonHexCharacterInXBrace",
	CompileErrBackslashCRequiresPrintable:              "CompileErrBackslashCRequiresPrintable",
	CompileErrMissingKDelimiter:                        "CompileErrMissingKDelimiter",
	CompileErrBackslashNInClass:                        "CompileErrBackslashNInClass",
	CompileErrBadUTF8Pattern:                           "CompileErrBadUTF8Pattern",
	CompileErrUTFOptionNotAllowed:                      "CompileErrUTFOptionNotAllowed",
	CompileErrUCPOptionNotAllowed:                      "CompileErrUCPOptionNotAllowed",
	CompileErrNameTooLongInMarkOrVerb:                  "CompileErrNameTooLongInMarkOrVerb",
	CompileErrCharCodeDisallowedInNonUTF:               "CompileErrCharCodeDisallowedInNonUTF",
	CompileErrDigitsMissingInXBrace:                    "CompileErrDigitsMissingInXBrace",
	CompileErrConditionSyntaxError:                     "CompileErrConditionSyntaxError",
	CompileErrCalloutNoCloseDelimiter:                  "CompileErrCalloutNoCloseDelimiter",
	CompileErrCalloutBadDelimiter:                      "CompileErrCalloutBadDelimiter",
	CompileErrUsingBackslashCDisabled:                  "CompileErrUsingBackslashCDisabled",
	CompileErrParenthesesNestedTooDeeply:               "CompileErrParenthesesNestedTooDeeply",
	CompileErrLookbehindTooLong:                        "CompileErrLookbehindTooLong",
	CompileErrPatternStringTooLong:                     "CompileErrPatternStringTooLong",
	CompileErrBackslashNURequiresUTF:                   "CompileErrBackslashNURequiresUTF",
	CompileErrHyphenAfterCaretInOptions:                "CompileErrHyphenAfterCaretInOptions",
	CompileErrAlphaAssertionUnknown:                    "CompileErrAlphaAssertionUnknown",
	CompileErrTooManyCapturingGroups:                   "CompileErrTooManyCapturingGroups",
	CompileErrNoBs0:                                    "CompileErrNoBs0",
	CompileErrBackslashKInLookaround:                   "CompileErrBackslashKInLookaround",
	CompileErrVariableLookbehindTooLong:                "CompileErrVariableLookbehindTooLong",
	CompileErrPythonOctalTooBig:                        "CompileErrPythonOctalTooBig",
	CompileErrCalloutNotAllowed:                        "CompileErrCalloutNotAllowed",
	CompileErrTurkishCasingRequiresUTFOrUCP:            "CompileErrTurkishCasingRequiresUTFOrUCP",
	CompileErrTurkishCasingNotSupportedIn8BitNonUTF:    "CompileErrTurkishCasingNotSupportedIn8BitNonUTF",
	CompileErrTurkishCasingAndCaselessRestrictConflict: "CompileErrTurkishCasingAndCaselessRestrictConflict",
	CompileErrEClassNestTooDeep:                        "CompileErrEClassNestTooDeep",
	CompileErrEClassInvalidOperator:                    "CompileErrEClassInvalidOperator",
	CompileErrEClassUnexpectedOperator:                 "CompileErrEClassUnexpectedOperator",
	CompileErrEClassExpectedOperand:                    "CompileErrEClassExpectedOperand",
	CompileErrEClassPrecedenceAmbiguous:                "CompileErrEClassPrecedenceAmbiguous",
	CompileErrEClassMissingClosingBracket:              "CompileErrEClassMissingClosingBracket",
	CompileErrEClassUnexpectedExpression:               "CompileErrEClassUnexpectedExpression",
	CompileErrEClassEmptyExpression:                    "CompileErrEClassEmptyExpression",
	CompileErrEClassMissingClosingParen:                "CompileErrEClassMissingClosingParen",
	CompileErrEClassUnexpectedChar:                     "CompileErrEClassUnexpectedChar",
	CompileErrExpectedCaptureGroup:                     "CompileErrExpectedCaptureGroup",
	CompileErrMissingOpeningParenthesis:                "CompileErrMissingOpeningParenthesis",
	CompileErrMissingNumberTerminator:                  "CompileErrMissingNumberTerminator",
	CompileErrConvertSyntax:                            "CompileErrConvertSyntax",
}

// String returns the symbolic identifier of c, or "CompileErrorCode(<n>)" for
// unrecognized numeric values.
func (c CompileErrorCode) String() string {
	if int(c) > 0 && int(c) < len(compileErrorCodeNames) {
		return compileErrorCodeNames[c]
	}
	return fmt.Sprintf("CompileErrorCode(%d)", uint8(c))
}

// CompileError represents a structured pattern compilation or pattern-conversion
// error (category compile-error).
type CompileError struct {
	// Code identifies the PCRE2 compile or conversion error category.
	Code CompileErrorCode
	// Offset is the 0-based byte offset in the source pattern where the error was detected.
	Offset int
	// Message describes the error in human-readable form.
	Message string
}

// Error implements the error interface.
func (e *CompileError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("pcre: compile error (%s) at offset %d: %s", e.Code, e.Offset, e.Message)
}

// Is reports whether e is non-nil and target is ErrCompile.
func (e *CompileError) Is(target error) bool {
	return e != nil && target == ErrCompile
}

// Unwrap returns ErrCompile when e is non-nil.
func (e *CompileError) Unwrap() error {
	if e == nil {
		return nil
	}
	return ErrCompile
}

// OperationPhase identifies the lifecycle phase where a resource limit was exceeded.
type OperationPhase uint8

const (
	// PhaseCompile indicates compilation or pattern-conversion phase.
	PhaseCompile OperationPhase = iota + 1
	// PhaseMatch indicates matching, iteration, or splitting phase.
	PhaseMatch
	// PhaseSubstitute indicates substitution or template expansion phase.
	PhaseSubstitute
)

// String returns the human-readable name of p ("compile", "match", or "substitute").
func (p OperationPhase) String() string {
	switch p {
	case PhaseCompile:
		return "compile"
	case PhaseMatch:
		return "match"
	case PhaseSubstitute:
		return "substitute"
	default:
		return fmt.Sprintf("OperationPhase(%d)", uint8(p))
	}
}

// LimitKind identifies the resource budget dimension that was exceeded.
type LimitKind uint8

const (
	// LimitWork indicates compilation or execution work steps (match_limit).
	LimitWork LimitKind = iota + 1
	// LimitDepth indicates backtracking frame depth (depth_limit).
	LimitDepth
	// LimitMemory indicates compilation or execution memory bytes (heap_limit).
	LimitMemory
	// LimitParensNest indicates parentheses nesting depth (parens_nest_limit).
	LimitParensNest
)

// String returns the human-readable name of k ("work", "depth", "memory", or "parens-nest").
func (k LimitKind) String() string {
	switch k {
	case LimitWork:
		return "work"
	case LimitDepth:
		return "depth"
	case LimitMemory:
		return "memory"
	case LimitParensNest:
		return "parens-nest"
	default:
		return fmt.Sprintf("LimitKind(%d)", uint8(k))
	}
}

// LimitError represents a resource budget exhaustion error during compilation,
// pattern conversion, matching, or substitution (category limit-error).
type LimitError struct {
	// Phase identifies the operation phase ([PhaseCompile], [PhaseMatch], or [PhaseSubstitute]).
	Phase OperationPhase
	// Kind identifies the exhausted budget dimension ([LimitWork], [LimitDepth],
	// [LimitMemory], or [LimitParensNest]).
	Kind LimitKind
	// Limit is the numeric bound that was exceeded (in steps, frames, bytes, or nesting levels).
	Limit uint64
	// FromPatternDirective reports whether Limit originated from an in-pattern
	// (*LIMIT_MATCH=d), (*LIMIT_DEPTH=d), or (*LIMIT_HEAP=d) directive rather
	// than the caller's policy or configuration.
	FromPatternDirective bool
	// Message describes the limit exhaustion in human-readable form.
	Message string
}

// Error implements the error interface.
func (e *LimitError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("pcre: limit exceeded (phase=%s, kind=%s, limit=%d, patternDirective=%v): %s",
		e.Phase, e.Kind, e.Limit, e.FromPatternDirective, e.Message)
}

// Is reports whether e is non-nil and target is ErrLimitExceeded.
func (e *LimitError) Is(target error) bool {
	return e != nil && target == ErrLimitExceeded
}

// Unwrap returns ErrLimitExceeded when e is non-nil.
func (e *LimitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return ErrLimitExceeded
}

// ConfigErrorKind classifies a configuration or character-table validation error.
type ConfigErrorKind uint8

const (
	// ConfigErrorInvalidTables indicates an invalid, uninitialized, or inconsistent character table.
	ConfigErrorInvalidTables ConfigErrorKind = iota + 1
	// ConfigErrorInvalidPolicy indicates an uninitialized or invalid CompilePolicy or ExecPolicy.
	ConfigErrorInvalidPolicy
	// ConfigErrorInvalidOption indicates an invalid option combination, nil/uninitialized Pattern, or newline/BSR setting.
	ConfigErrorInvalidOption
	// ConfigErrorInvalidOffset indicates an out-of-range starting offset or offset limit.
	ConfigErrorInvalidOffset
	// ConfigErrorForeignMatch indicates a Match passed to Expand that was not produced by the target Pattern.
	ConfigErrorForeignMatch
	// ConfigErrorInvalidUTF8 indicates invalid UTF-8 bytes in a subject or replacement input.
	ConfigErrorInvalidUTF8
)

// String returns the human-readable name of k.
func (k ConfigErrorKind) String() string {
	switch k {
	case ConfigErrorInvalidTables:
		return "invalid-tables"
	case ConfigErrorInvalidPolicy:
		return "invalid-policy"
	case ConfigErrorInvalidOption:
		return "invalid-option"
	case ConfigErrorInvalidOffset:
		return "invalid-offset"
	case ConfigErrorForeignMatch:
		return "foreign-match"
	case ConfigErrorInvalidUTF8:
		return "invalid-utf8"
	default:
		return fmt.Sprintf("ConfigErrorKind(%d)", uint8(k))
	}
}

// ConfigError represents a structured configuration, policy, offset, UTF-8, or
// character-table validation error (category config-error).
type ConfigError struct {
	// Kind classifies the configuration failure.
	Kind ConfigErrorKind
	// Byte optionally holds the offending byte value (0x00..0xFF) for [NewTables]
	// validation errors and invalid glob separator or escape byte errors; it is
	// unset ([NoInt]) when no specific byte value applies.
	Byte OptInt
	// Offset holds the offending byte offset in the subject or replacement input
	// ([ConfigErrorInvalidUTF8]) or the invalid offset value
	// ([ConfigErrorInvalidOffset]), or 0 when not applicable.
	Offset int
	// Message describes the configuration failure in human-readable form.
	Message string
}

// Error implements the error interface.
func (e *ConfigError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if b, ok := e.Byte.Get(); ok {
		return fmt.Sprintf("pcre: config error at byte 0x%02x: %s", b, e.Message)
	}
	if e.Offset > 0 || e.Kind == ConfigErrorInvalidUTF8 || e.Kind == ConfigErrorInvalidOffset {
		return fmt.Sprintf("pcre: config error at offset %d: %s", e.Offset, e.Message)
	}
	return "pcre: config error: " + e.Message
}

// Is reports whether e is non-nil and target is ErrInvalidConfig.
func (e *ConfigError) Is(target error) bool {
	return e != nil && target == ErrInvalidConfig
}

// Unwrap returns ErrInvalidConfig when e is non-nil.
func (e *ConfigError) Unwrap() error {
	if e == nil {
		return nil
	}
	return ErrInvalidConfig
}

// CalloutError represents termination requested by a callout returning an abort
// action via [CalloutAbort] or [CalloutAbortError] (category callout-error).
type CalloutError struct {
	// AbortCode is the non-zero signed 32-bit abort code ([DefaultCalloutAbortCode]
	// -37 when CalloutAbort(0) or CalloutAbortError was returned).
	AbortCode int
	// Cause holds the optional caller-supplied error passed to [CalloutAbortError].
	Cause error
	// CalloutNumber is the numeric callout ID (0..255, 255 for [CompileConfig.AutoCallout],
	// or 0 for string callouts).
	CalloutNumber uint32
	// PatternPosition is the byte offset in the pattern of the item following the callout.
	PatternPosition int
	// SubjectOffset is the byte offset in the subject when the callout aborted.
	SubjectOffset int
	// Message describes the callout abort in human-readable form.
	Message string
}

// Error implements the error interface.
func (e *CalloutError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Cause != nil {
		return fmt.Sprintf("pcre: callout %d aborted with code %d at pattern offset %d, subject offset %d: %s: %v",
			e.CalloutNumber, e.AbortCode, e.PatternPosition, e.SubjectOffset, e.Message, e.Cause)
	}
	return fmt.Sprintf("pcre: callout %d aborted with code %d at pattern offset %d, subject offset %d: %s",
		e.CalloutNumber, e.AbortCode, e.PatternPosition, e.SubjectOffset, e.Message)
}

// Is reports whether e is non-nil and target is ErrCalloutAbort.
func (e *CalloutError) Is(target error) bool {
	return e != nil && target == ErrCalloutAbort
}

// Unwrap returns e.Cause when non-nil, ErrCalloutAbort when e is non-nil without
// a Cause, or nil when e is nil.
func (e *CalloutError) Unwrap() error {
	if e == nil {
		return nil
	}
	if e.Cause != nil {
		return e.Cause
	}
	return ErrCalloutAbort
}

// PatternRuntimeErrorKind classifies a deterministic runtime pattern fault.
type PatternRuntimeErrorKind uint8

const (
	// RuntimeErrorRecurseLoop indicates nested recursion at the same subject position (PCRE2_ERROR_RECURSELOOP).
	RuntimeErrorRecurseLoop PatternRuntimeErrorKind = iota + 1
	// RuntimeErrorBadBackslashK indicates \K executed inside a lookaround via a subroutine (PCRE2_ERROR_BAD_BACKSLASH_K).
	RuntimeErrorBadBackslashK
	// RuntimeErrorDFABadRestart indicates [DFAMatchConfig.Restart] or [DFAPartialMatchConfig.Restart] was used with an invalid or uninitialized workspace (PCRE2_ERROR_DFA_BADRESTART).
	RuntimeErrorDFABadRestart
	// RuntimeErrorDFARecurse indicates recursion could not be workspace-handled in DFA mode (PCRE2_ERROR_DFA_RECURSE).
	RuntimeErrorDFARecurse
	// RuntimeErrorDFAUCond indicates a conditional construct not supported by DFA matching (PCRE2_ERROR_DFA_UCOND).
	RuntimeErrorDFAUCond
	// RuntimeErrorDFAUItem indicates a pattern construct not supported by DFA matching (PCRE2_ERROR_DFA_UITEM).
	RuntimeErrorDFAUItem
	// RuntimeErrorDFAWSSize indicates the DFA active-state workspace overflowed or has capacity below 3 active states per bank (PCRE2_ERROR_DFA_WSSIZE).
	RuntimeErrorDFAWSSize
	// RuntimeErrorDFAUInvalidUTF indicates [CompileConfig.MatchInvalidUTF] was used with DFA matching (PCRE2_ERROR_DFA_UINVALID_UTF).
	RuntimeErrorDFAUInvalidUTF
)

// String returns the human-readable name of k.
func (k PatternRuntimeErrorKind) String() string {
	switch k {
	case RuntimeErrorRecurseLoop:
		return "recurse-loop"
	case RuntimeErrorBadBackslashK:
		return "bad-backslash-k"
	case RuntimeErrorDFABadRestart:
		return "dfa-badrestart"
	case RuntimeErrorDFARecurse:
		return "dfa-recurse"
	case RuntimeErrorDFAUCond:
		return "dfa-ucond"
	case RuntimeErrorDFAUItem:
		return "dfa-uitem"
	case RuntimeErrorDFAWSSize:
		return "dfa-wssize"
	case RuntimeErrorDFAUInvalidUTF:
		return "dfa-uinvalid-utf"
	default:
		return fmt.Sprintf("PatternRuntimeErrorKind(%d)", uint8(k))
	}
}

// PatternRuntimeError represents a deterministic runtime pattern fault during
// matching (category pattern-runtime-error).
type PatternRuntimeError struct {
	// Kind classifies the runtime pattern fault.
	Kind PatternRuntimeErrorKind
	// SubjectOffset is the byte offset in the subject associated with the fault.
	SubjectOffset int
	// Message describes the runtime fault in human-readable form.
	Message string
}

// Error implements the error interface.
func (e *PatternRuntimeError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("pcre: pattern runtime error (kind=%s) at subject offset %d: %s",
		e.Kind, e.SubjectOffset, e.Message)
}

// Is reports whether e is non-nil and target is ErrPatternRuntime.
func (e *PatternRuntimeError) Is(target error) bool {
	return e != nil && target == ErrPatternRuntime
}

// Unwrap returns ErrPatternRuntime when e is non-nil.
func (e *PatternRuntimeError) Unwrap() error {
	if e == nil {
		return nil
	}
	return ErrPatternRuntime
}

// ReplacementErrorKind classifies a replacement template error.
type ReplacementErrorKind uint8

const (
	// ReplacementErrorSyntax indicates malformed $ replacement template syntax.
	ReplacementErrorSyntax ReplacementErrorKind = iota + 1
	// ReplacementErrorBadEscape indicates an invalid escape in a replacement template.
	ReplacementErrorBadEscape
	// ReplacementErrorMissingBrace indicates a missing closing brace in ${...}.
	ReplacementErrorMissingBrace
	// ReplacementErrorUnknownGroup indicates a reference to a non-existent numbered or named group.
	ReplacementErrorUnknownGroup
	// ReplacementErrorUnsetGroup indicates a reference to an unset group when [SubstituteConfig.UnsetEmpty] or [ExpandConfig.UnsetEmpty] is not active (PCRE2_SUBSTITUTE_UNSET_EMPTY).
	ReplacementErrorUnsetGroup
)

// String returns the human-readable name of k.
func (k ReplacementErrorKind) String() string {
	switch k {
	case ReplacementErrorSyntax:
		return "syntax"
	case ReplacementErrorBadEscape:
		return "bad-escape"
	case ReplacementErrorMissingBrace:
		return "missing-brace"
	case ReplacementErrorUnknownGroup:
		return "unknown-group"
	case ReplacementErrorUnsetGroup:
		return "unset-group"
	default:
		return fmt.Sprintf("ReplacementErrorKind(%d)", uint8(k))
	}
}

// ReplacementError represents an invalid replacement template syntax or
// disallowed capture reference during substitution or expansion
// (category replacement-error).
type ReplacementError struct {
	// Kind classifies the replacement template fault.
	Kind ReplacementErrorKind
	// Offset is the byte offset within the replacement template where the fault occurred.
	Offset int
	// Message describes the replacement fault in human-readable form.
	Message string
}

// Error implements the error interface.
func (e *ReplacementError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("pcre: replacement error (kind=%s) at offset %d: %s", e.Kind, e.Offset, e.Message)
}

// Is reports whether e is non-nil and target is ErrReplacement.
func (e *ReplacementError) Is(target error) bool {
	return e != nil && target == ErrReplacement
}

// Unwrap returns ErrReplacement when e is non-nil.
func (e *ReplacementError) Unwrap() error {
	if e == nil {
		return nil
	}
	return ErrReplacement
}

// MatchSpanError represents a retrograde (Start > End), overlapping
// (Start < PriorEnd), or out-of-bounds match span encountered during
// splitting, substitution, or template expansion (category match-span-error).
type MatchSpanError struct {
	// Start is the reported start byte offset of the offending span.
	Start int
	// End is the reported end byte offset of the offending span.
	End int
	// PriorEnd is the end byte offset of the previously consumed match (or
	// StartOffset on the first match; 0 during [Pattern.Expand] and [Pattern.ExpandBytes]).
	PriorEnd int
	// Message describes the invalid span in human-readable form.
	Message string
}

// Error implements the error interface.
func (e *MatchSpanError) Error() string {
	if e == nil {
		return "<nil>"
	}
	return fmt.Sprintf("pcre: invalid match span [%d, %d] (priorEnd=%d): %s",
		e.Start, e.End, e.PriorEnd, e.Message)
}

// Is reports whether e is non-nil and target is ErrMatchSpan.
func (e *MatchSpanError) Is(target error) bool {
	return e != nil && target == ErrMatchSpan
}

// Unwrap returns ErrMatchSpan when e is non-nil.
func (e *MatchSpanError) Unwrap() error {
	if e == nil {
		return nil
	}
	return ErrMatchSpan
}
