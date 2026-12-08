package pcre_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"github.com/greatliontech/pcre-go"
)

func TestAnchoredByteDFAAndSeekGE(t *testing.T) {
	ctx := context.Background()
	cpol := pcre.DefaultCompilePolicy()
	epol := pcre.UnlimitedExecPolicy()

	t.Run("NilAndZeroSafety", func(t *testing.T) {
		var nilPat *pcre.Pattern
		if dfa, ok := nilPat.CompileAnchoredByteDFA(64); ok || dfa != nil {
			t.Fatalf("nilPat.CompileAnchoredByteDFA = (%v, %v), want (nil, false)", dfa, ok)
		}
		var zeroPat pcre.Pattern
		if dfa, ok := zeroPat.CompileAnchoredByteDFA(64); ok || dfa != nil {
			t.Fatalf("zeroPat.CompileAnchoredByteDFA = (%v, %v), want (nil, false)", dfa, ok)
		}

		var nilDFA *pcre.AnchoredByteDFA
		if nilDFA.Root() != 0 || !nilDFA.IsDead(0) || !nilDFA.IsDead(1) || nilDFA.IsAccept(0) || nilDFA.StateCount() != 0 {
			t.Fatal("nil AnchoredByteDFA basic accessors failed")
		}
		if nilDFA.Step(0, 'a') != 0 || nilDFA.Matches([]byte("a")) || nilDFA.MatchesString("a") {
			t.Fatal("nil AnchoredByteDFA matching/stepping failed")
		}
		if cand, ok := nilDFA.SeekGE([]byte("a"), nil); ok || cand != nil {
			t.Fatalf("nilDFA.SeekGE = (%v, %v), want (nil, false)", cand, ok)
		}

		var zeroDFA pcre.AnchoredByteDFA
		if zeroDFA.Root() != 0 || !zeroDFA.IsDead(0) || zeroDFA.IsAccept(0) || zeroDFA.StateCount() != 0 {
			t.Fatal("zero AnchoredByteDFA accessors failed")
		}
		if cand, ok := zeroDFA.SeekGE(nil, nil); ok || cand != nil {
			t.Fatalf("zeroDFA.SeekGE = (%v, %v), want (nil, false)", cand, ok)
		}
	})

	t.Run("IneligiblePatternsCleanlyRejected", func(t *testing.T) {
		ineligible := []struct {
			name string
			pat  string
			cfg  pcre.CompileConfig
			maxS int
		}{
			{name: "maxStates_zero", pat: `abc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 0},
			{name: "maxStates_neg", pat: `abc`, cfg: pcre.CompileConfig{UTF: true}, maxS: -5},
			{name: "maxStates_exceeded_literal", pat: `abcdefghij`, cfg: pcre.CompileConfig{UTF: true}, maxS: 5},
			{name: "maxStates_exceeded_nfa_repeat", pat: `a{500}`, cfg: pcre.CompileConfig{UTF: true}, maxS: 100},
			{name: "possessive_plus", pat: `a++a`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "possessive_star", pat: `(?:a|b)*+a`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "possessive_quest", pat: `a?+a`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "possessive_brace", pat: `a{1,3}+a`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "atomic_group", pat: `(?>a|ab)c`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "alpha_atomic", pat: `(*atomic:a|ab)c`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "atomic_script_run", pat: `(*asr:\w+)`, cfg: pcre.CompileConfig{UTF: true, UCP: true}, maxS: 256},
			{name: "script_run", pat: `(*sr:\w+)`, cfg: pcre.CompileConfig{UTF: true, UCP: true}, maxS: 256},
			{name: "pos_lookahead", pat: `(?=a)ab`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "neg_lookahead", pat: `(?!b)a`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "pos_lookbehind", pat: `a(?<=a)b`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "neg_lookbehind", pat: `a(?<!b)b`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "non_atomic_la", pat: `(?*a)ab`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "backref", pat: `(a)\1`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "subroutine", pat: `(a)(?1)`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "conditional", pat: `(a)?(?(1)b|c)`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "word_boundary", pat: `\bfoo\b`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "non_word_boundary", pat: `\Bfoo`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "ucp_word_boundary", pat: `\bfoo\b`, cfg: pcre.CompileConfig{UTF: true, UCP: true}, maxS: 256},
			{name: "match_word_opt", pat: `foo`, cfg: pcre.CompileConfig{UTF: true, MatchWord: true}, maxS: 256},
			{name: "multiline_caret", pat: `^foo`, cfg: pcre.CompileConfig{UTF: true, Multiline: true}, maxS: 256},
			{name: "multiline_dollar", pat: `foo$`, cfg: pcre.CompileConfig{UTF: true, Multiline: true}, maxS: 256},
			{name: "multiline_matchline", pat: `foo`, cfg: pcre.CompileConfig{UTF: true, Multiline: true, MatchLine: true}, maxS: 256},
			{name: "interior_dollar_no_endonly", pat: `^foo$\n`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "looped_dollar_no_endonly", pat: `(?:foo$)+`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "interior_Z", pat: `foo\Z\n`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "bsr", pat: `\R`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "extuni", pat: `\X`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "repeat_extuni", pat: `\X+`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "anybyte_utf", pat: `\C`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "crlf_dot", pat: `.`, cfg: pcre.CompileConfig{UTF: true, Newline: pcre.NewlineCRLF}, maxS: 256},
			{name: "crlf_dot_byte", pat: `.`, cfg: pcre.CompileConfig{Newline: pcre.NewlineCRLF}, maxS: 256},
			{name: "crlf_repeat_dot", pat: `.+`, cfg: pcre.CompileConfig{UTF: true, Newline: pcre.NewlineCRLF}, maxS: 256},
			{name: "backslash_K", pat: `a\Kb`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "verb_mark", pat: `(*MARK:A)a`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "verb_commit", pat: `(*COMMIT)a`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "verb_prune", pat: `(*PRUNE)a`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "verb_skip", pat: `(*SKIP)a`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "verb_then", pat: `a(*THEN)b|c`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "verb_accept", pat: `a(*ACCEPT)b`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "verb_fail", pat: `(*FAIL)`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "callout", pat: `a(?C1)b`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "auto_callout", pat: `ab`, cfg: pcre.CompileConfig{UTF: true, AutoCallout: true}, maxS: 256},
			{name: "header_notempty", pat: `(*NOTEMPTY)a*`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "header_notempty_atstart", pat: `(*NOTEMPTY_ATSTART)a*`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "header_limit_match", pat: `(*LIMIT_MATCH=100)a+`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "match_invalid_utf", pat: `abc`, cfg: pcre.CompileConfig{MatchInvalidUTF: true}, maxS: 256},
			{name: "allow_surrogate_escapes", pat: `abc`, cfg: pcre.CompileConfig{UTF: true, AllowSurrogateEscapes: true}, maxS: 256},
			{name: "define_group", pat: `(?(DEFINE)a)bc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "define_group_starred", pat: `(?(DEFINE)a)*bc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "zero_repeat_lookahead", pat: `(?=a){0}bc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "zero_repeat_backref", pat: `(a)(\1){0}bc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "zero_repeat_callout", pat: `((?C1)){0}bc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "zero_repeat_bsk", pat: `(a\Kb){0}c`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "zero_repeat_cond", pat: `(a)?(?(1)b){0}c`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "zero_repeat_mark", pat: `((*MARK:A)){0}bc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "zero_repeat_atomic", pat: `((?>a)){0}bc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "zero_repeat_possessive", pat: `a{0}+bc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "zero_repeat_interior_dollar", pat: `(foo$){0}bc`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
			{name: "dollar_before_start_anchor", pat: `a*$\A`, cfg: pcre.CompileConfig{UTF: true}, maxS: 256},
		}
		for _, tc := range ineligible {
			pat, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
			if err != nil {
				t.Fatalf("%s: Compile(%q) unexpected error: %v", tc.name, tc.pat, err)
			}
			if dfa, ok := pat.CompileAnchoredByteDFA(tc.maxS); ok || dfa != nil {
				t.Fatalf("%s: CompileAnchoredByteDFA(%q, %d) = (%v, %v), want (nil, false)", tc.name, tc.pat, tc.maxS, dfa, ok)
			}
		}
	})

	// Build a custom character table swapping case of '@' (0x40) and '`' (0x60) does not work
	// because both are non-alpha unless Upper/Lower set; instead map '!' (0x21) <-> '?' (0x3F) as Upper/Lower!
	customSpec := pcre.DefaultTableSpec()
	customSpec.Props['!'] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	customSpec.Props['?'] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}
	customSpec.Lower['!'] = '?'
	customSpec.Upper['!'] = '!'
	customSpec.Lower['?'] = '?'
	customSpec.Upper['?'] = '!'
	customTables, err := pcre.NewTables(customSpec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}

	t.Run("DifferentialEquivalenceWithFullInputPattern", func(t *testing.T) {
		cases := []struct {
			name string
			pat  string
			cfg  pcre.CompileConfig
		}{
			{name: "empty", pat: ``, cfg: pcre.CompileConfig{UTF: true}},
			{name: "empty_class", pat: `[]`, cfg: pcre.CompileConfig{UTF: true, AllowEmptyClass: true}},
			{name: "exact_lit", pat: `compaction_2026`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "literal_mode_caseless", pat: `a+b*c`, cfg: pcre.CompileConfig{UTF: true, Literal: true, Caseless: true}},
			{name: "caseless_kelvin_longs", pat: `(?i)disk_kelvin_s`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "caseless_restrict", pat: `(?i)disk_kelvin_s`, cfg: pcre.CompileConfig{UTF: true, CaselessRestrict: true}},
			{name: "caseless_turkish", pat: `(?i)limIt`, cfg: pcre.CompileConfig{UTF: true, TurkishCasing: true}},
			{name: "caseless_non_ascii_2partner", pat: `(?i)éΩ`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "caseless_custom_tables_utf", pat: `(?i)\!a`, cfg: pcre.CompileConfig{UTF: true, Tables: customTables}},
			{name: "caseless_custom_tables_byte", pat: `(?i)\!a`, cfg: pcre.CompileConfig{Tables: customTables}},
			{name: "ucp_non_utf_caseless", pat: "(?i)\xe9\xff", cfg: pcre.CompileConfig{UCP: true}},
			{name: "class_basic", pat: `[a-z]{2,4}_[0-9]{1,3}`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "class_negated_utf", pat: `[^a-z0-9]+`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "class_negated_byte", pat: `[^a-z0-9]+`, cfg: pcre.CompileConfig{}},
			{name: "xclass_ranges_and_props", pat: `[\x{0100}-\x{017f}\p{Nd}]+`, cfg: pcre.CompileConfig{UTF: true, UCP: true}},
			{name: "eclass_boolean_ops", pat: `(?[(\p{L} - [a-z]) ^ [\x{0391}-\x{03a9}]])+`, cfg: pcre.CompileConfig{UTF: true, UCP: true}},
			{name: "ucp_han_and_emoji", pat: `\p{Han}+\s+\p{So}+`, cfg: pcre.CompileConfig{UTF: true, UCP: true}},
			{name: "ucp_negated_prop", pat: `\P{L}{1,3}`, cfg: pcre.CompileConfig{UTF: true, UCP: true}},
			{name: "utf_without_ucp_props", pat: `\d+\s+\w+\h+\v+`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "utf_without_ucp_neg_props", pat: `\D\S\W\H\V`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "byte_props", pat: `\d+\s+\w+\h+\v+\C`, cfg: pcre.CompileConfig{}},
			{name: "dot_lf", pat: `.+`, cfg: pcre.CompileConfig{UTF: true, Newline: pcre.NewlineLF}},
			{name: "dot_cr", pat: `.+`, cfg: pcre.CompileConfig{UTF: true, Newline: pcre.NewlineCR}},
			{name: "dot_nul", pat: `.+`, cfg: pcre.CompileConfig{UTF: true, Newline: pcre.NewlineNUL}},
			{name: "dot_anycrlf", pat: `.+`, cfg: pcre.CompileConfig{UTF: true, Newline: pcre.NewlineAnyCRLF}},
			{name: "dot_any_utf", pat: `.+`, cfg: pcre.CompileConfig{UTF: true, Newline: pcre.NewlineAny}},
			{name: "dot_any_byte", pat: `.+`, cfg: pcre.CompileConfig{Newline: pcre.NewlineAny}},
			{name: "dot_crlf_dotall", pat: `(?s).+`, cfg: pcre.CompileConfig{UTF: true, Newline: pcre.NewlineCRLF}},
			{name: "anchors_caret_dollar", pat: `^err_[0-9]+$`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_capturing_caret_dollar", pat: `(^err_[0-9]+$)`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_alt_dollar", pat: `^(?:err_[0-9]+$|warn_[0-9]+$)`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_match_line", pat: `err_[0-9]+`, cfg: pcre.CompileConfig{UTF: true, MatchLine: true}},
			{name: "anchors_match_line_caret_dollar", pat: `^foo$`, cfg: pcre.CompileConfig{UTF: true, MatchLine: true}},
			{name: "anchors_double_dollar", pat: `foo$$`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_dollar_eos", pat: `foo$\z`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_Z_eos", pat: `foo\Z\z`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_dollar_zero_repeat", pat: `foo$(?:a){0}`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_dollar_endonly_mid", pat: `(?:foo$|bar)x?`, cfg: pcre.CompileConfig{UTF: true, DollarEndOnly: true}},
			{name: "anchors_Z_terminal", pat: `\Afoo\Z`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_loop_start_only_pos0", pat: `(?:^a|b)*`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_end_then_start_empty_only", pat: `a*\z\A`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_impossible_mid_start", pat: `a\Ab`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_impossible_root_end", pat: `\zbar`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_impossible_mid_end", pat: `foo\zbar`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "anchors_loop_end_nullable", pat: `(?:a|\z){2}`, cfg: pcre.CompileConfig{UTF: true}},
			{name: "lazy_quantifiers_and_groups", pat: `(?:a{0}b+?|c{2,4}?)(?:d|ef){0,3}?`, cfg: pcre.CompileConfig{UTF: true}},
		}

		sampleTerms := [][]byte{
			{},
			[]byte("a"),
			[]byte("aa"),
			[]byte("ab"),
			[]byte("abb"),
			[]byte("ba"),
			[]byte("b"),
			[]byte("bc"),
			[]byte("cc"),
			[]byte("ccccdefef"),
			[]byte("compaction_2026"),
			[]byte("compaction_2026\n"),
			[]byte("a+b*c"),
			[]byte("A+B*C"),
			[]byte("DIS\u212a_KELVIN_\u017f"),
			[]byte("disk_kelvin_s"),
			[]byte("L\u0130M\u0131T"),
			[]byte("limit"),
			[]byte("Éω"),
			[]byte("!A"),
			[]byte("?a"),
			{0xc9, 0xff},
			[]byte("ab_42"),
			[]byte("xyz_999"),
			[]byte("!!!"),
			[]byte("ĀNd9"),
			[]byte("ΩΨ"),
			[]byte("ΑΒ"),
			[]byte("漢字 🚀✨"),
			[]byte("123 \t\n\x00"),
			[]byte("99 abc_1 \u2000\u2028"),
			[]byte("x\ny\rz\x00\u0085\u2028\u2029"),
			{'0', ' ', 'a', ' ', '\n', 0xff},
			[]byte("err_0"),
			[]byte("err_42"),
			[]byte("err_42\n"),
			[]byte("warn_7"),
			[]byte("foo"),
			[]byte("foo\n"),
			[]byte("foox"),
			[]byte("bar"),
			[]byte("barx"),
			[]byte("foobar"),
			// Ill-formed UTF-8 sequences (overlong, lone continuation, surrogate, truncated, >U+10FFFF):
			{0x80},
			{0xc0, 0xaf},
			{0xe0, 0x80, 0x80},
			{0xed, 0xa0, 0x80},
			{0xed, 0xbf, 0xbf},
			{0xe4, 0xb8},
			{0xf0, 0x80, 0x80, 0x80},
			{0xf4, 0x90, 0x80, 0x80},
			{0xff},
		}

		anchorMatchCfg := pcre.MatchConfig{Anchored: true, EndAnchored: true}
		for _, tc := range cases {
			pat, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
			if err != nil {
				t.Fatalf("%s: Compile(%q) error: %v", tc.name, tc.pat, err)
			}
			dfa, ok := pat.CompileAnchoredByteDFA(4096)
			if !ok || dfa == nil {
				t.Fatalf("%s: CompileAnchoredByteDFA(%q) returned false", tc.name, tc.pat)
			}
			if dfa.StateCount() < 1 || dfa.StateCount() > 4096 {
				t.Fatalf("%s: StateCount() = %d out of [1, 4096]", tc.name, dfa.StateCount())
			}

			effUTF := pat.EffectiveOptions().UTF
			for _, term := range sampleTerms {
				gotBytes := dfa.Matches(term)
				gotStr := dfa.MatchesString(string(term))
				if gotBytes != gotStr {
					t.Fatalf("%s on %x: Matches=%v != MatchesString=%v", tc.name, term, gotBytes, gotStr)
				}

				// Verify manual Step loop matches Matches().
				st := dfa.Root()
				for _, b := range term {
					if dfa.IsDead(st) {
						break
					}
					st = dfa.Step(st, b)
				}
				if dfa.IsAccept(st) != gotBytes {
					t.Fatalf("%s on %x: manual Step IsAccept=%v != Matches=%v", tc.name, term, dfa.IsAccept(st), gotBytes)
				}

				if effUTF && !utf8.Valid(term) {
					if gotBytes {
						t.Fatalf("%s (UTF) accepted invalid UTF-8 %x", tc.name, term)
					}
					continue
				}

				want, err := pat.MatchesBytes(ctx, epol, term, anchorMatchCfg)
				if err != nil {
					t.Fatalf("%s: pat.MatchesBytes(%x) error: %v", tc.name, term, err)
				}
				if gotBytes != want {
					t.Fatalf("%s (%q) on %q (%x): dfa.Matches=%v, pat.MatchesBytes=%v",
						tc.name, tc.pat, term, term, gotBytes, want)
				}
			}
		}
	})

	t.Run("SortedDictionarySeekGECompletenessAndOptimality", func(t *testing.T) {
		// Build a 4,096+ term sorted UTF-8 dictionary covering ASCII, CJK, Greek,
		// Kelvin/long-s caseless partners, numbers, prefixes, and 0xF4 high runes.
		rng := rand.New(rand.NewPCG(0x5eed1234, 0x9abcdef0))
		rawDict := make([][]byte, 0, 4400)
		fixed := []string{
			"", "\x00", "0", "000", "a", "aa", "aaa", "aaaa", "aaaab", "aaab", "aab", "ab",
			"aba", "abb", "abc_0", "abc_00", "abc_42", "abc_9999", "abc_10000",
			"b", "ba", "baba", "babac", "bac", "bb", "c",
			"compaa", "compab", "compac", "compact", "compaction", "compaction_01", "compaz",
			"disk_0", "DIS\u212a_42", "disk_99", "di\u017fk_7",
			"ERR_0", "err_007", "Err_42", "err_999", "err_999x", "error_1",
			"needle", "a_needle_b", " prefix_needle", "needle_suffix", "zzz_needle_000",
			"漢_0", "漢字_42", "Ω_1", "ω_2", "\U0010ffff", "zzzz", "zzzzzzzz",
		}
		for _, s := range fixed {
			rawDict = append(rawDict, []byte(s))
		}
		alpha := []rune("abcde01239_xyzAEKSiI\u017f\u212a漢Ω🚀")
		for len(rawDict) < 4200 {
			n := rng.IntN(10)
			var buf []byte
			for j := 0; j < n; j++ {
				buf = utf8.AppendRune(buf, alpha[rng.IntN(len(alpha))])
			}
			rawDict = append(rawDict, buf)
		}
		slices.SortFunc(rawDict, bytes.Compare)
		dict := slices.CompactFunc(rawDict, bytes.Equal)

		seekPatterns := []struct {
			pat      string
			cfg      pcre.CompileConfig
			exactMin bool
		}{
			{pat: ``, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `[]`, cfg: pcre.CompileConfig{UTF: true, AllowEmptyClass: true}, exactMin: true},
			{pat: `a*`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `a*b`, cfg: pcre.CompileConfig{UTF: true}, exactMin: false},
			{pat: `(?:ba)*c`, cfg: pcre.CompileConfig{UTF: true}, exactMin: false},
			{pat: `x(?:ba)*c`, cfg: pcre.CompileConfig{UTF: true}, exactMin: false},
			{pat: `[a-z]*0`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `c*a`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `compac.*`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `.*needle.*`, cfg: pcre.CompileConfig{UTF: true}, exactMin: false},
			{pat: `[a-z]{3}_[0-9]{2,4}`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `(?i)err_[0-9]+`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `(?i)disk_[0-9]+`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `\p{Han}+_[0-9]+`, cfg: pcre.CompileConfig{UTF: true, UCP: true}, exactMin: true},
			{pat: `(?[\p{L} - [a-zA-Z]])_[0-9]+`, cfg: pcre.CompileConfig{UTF: true, UCP: true}, exactMin: true},
			{pat: `(?:^a|b)*`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `a*\z\A`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `(?:ab\Ac|d)`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
			{pat: `(?:a\zb|d)`, cfg: pcre.CompileConfig{UTF: true}, exactMin: true},
		}

		for _, sp := range seekPatterns {
			pat, err := pcre.Compile(ctx, cpol, sp.pat, sp.cfg)
			if err != nil {
				t.Fatalf("Compile(%q): %v", sp.pat, err)
			}
			dfa, ok := pat.CompileAnchoredByteDFA(4096)
			if !ok {
				t.Fatalf("CompileAnchoredByteDFA(%q) returned false", sp.pat)
			}

			// Ground-truth linear scan of all dictionary terms.
			var wantHits [][]byte
			for _, term := range dict {
				if dfa.Matches(term) {
					wantHits = append(wantHits, term)
				}
			}

			// Step dictionary using SeekGE (simulating search/fts lexicon stepping).
			var gotHits [][]byte
			var scratch [128]byte
			idx := 0
			steps := 0
			for idx < len(dict) {
				steps++
				if steps > len(dict)*2+8 {
					t.Fatalf("SeekGE(%q) failed to make forward progress at idx=%d (%q)", sp.pat, idx, dict[idx])
				}
				term := dict[idx]
				cand, ok := dfa.SeekGE(term, scratch[:0])
				if !ok {
					break
				}
				cmp := bytes.Compare(cand, term)
				if cmp < 0 {
					t.Fatalf("SeekGE(%q, %q) returned %q < term", sp.pat, term, cand)
				}
				if cmp == 0 {
					if !dfa.Matches(term) {
						t.Fatalf("SeekGE(%q, %q) returned cand == term on non-matching term", sp.pat, term)
					}
					gotHits = append(gotHits, term)
					idx++
					continue
				}
				if sp.exactMin && !dfa.Matches(cand) {
					t.Fatalf("SeekGE(%q, %q) returned non-accepted candidate %q when exact minimum exists", sp.pat, term, cand)
				}
				// Advance sorted dictionary via binary search to first entry >= cand.
				nextIdx, _ := slices.BinarySearchFunc(dict[idx+1:], cand, bytes.Compare)
				idx = idx + 1 + nextIdx
			}

			if len(gotHits) != len(wantHits) {
				t.Fatalf("SeekGE(%q) found %d hits, want %d", sp.pat, len(gotHits), len(wantHits))
			}
			for i := range wantHits {
				if !bytes.Equal(gotHits[i], wantHits[i]) {
					t.Fatalf("SeekGE(%q) hit[%d] = %q, want %q", sp.pat, i, gotHits[i], wantHits[i])
				}
			}

			// Also verify dst aliasing term[:0] works identically.
			for k := 0; k < len(dict); k += 37 {
				orig := bytes.Clone(dict[k])
				aliasedBuf := bytes.Clone(dict[k])
				wantCand, wantOK := dfa.SeekGE(orig, nil)
				gotCand, gotOK := dfa.SeekGE(aliasedBuf, aliasedBuf[:0])
				if gotOK != wantOK || !bytes.Equal(gotCand, wantCand) {
					t.Fatalf("SeekGE(%q) aliased dst mismatch on %q: got (%q, %v), want (%q, %v)",
						sp.pat, orig, gotCand, gotOK, wantCand, wantOK)
				}
			}
		}

		// Verify 0xFF byte boundary handling in 8-bit mode (no outgoing byte > 0xFF).
		patFF, err := pcre.Compile(ctx, cpol, `[\xfe\xff]{1,3}`, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile([\\xfe\\xff]{1,3}): %v", err)
		}
		dfaFF, ok := patFF.CompileAnchoredByteDFA(64)
		if !ok {
			t.Fatal("CompileAnchoredByteDFA([\\xfe\\xff]{1,3}) returned false")
		}
		if cand, ok := dfaFF.SeekGE([]byte{0xff, 0xff, 0xff, 0x00}, nil); ok || cand != nil {
			t.Fatalf("SeekGE past maximal 0xff^3 = (%x, %v), want (nil, false)", cand, ok)
		}
		if cand, ok := dfaFF.SeekGE([]byte{0xfe, 0xff, 0xff, 0x00}, nil); !ok || !bytes.Equal(cand, []byte{0xff}) {
			t.Fatalf("SeekGE([fe ff ff 00]) = (%x, %v), want ([ff], true)", cand, ok)
		}

		// Verify coaccessibility pruning collapses dead non-accepting subpaths to deadState (0).
		patPruneLo, err := pcre.Compile(ctx, cpol, `(?:ab\Ac|d)`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile((?:ab\\Ac|d)): %v", err)
		}
		dfaPruneLo, ok := patPruneLo.CompileAnchoredByteDFA(64)
		if !ok {
			t.Fatal("CompileAnchoredByteDFA((?:ab\\Ac|d)) returned false")
		}
		if !dfaPruneLo.IsDead(dfaPruneLo.Step(dfaPruneLo.Root(), 'a')) {
			t.Fatal("Step(Root, 'a') on (?:ab\\Ac|d) must be pruned to deadState")
		}
		if cand, ok := dfaPruneLo.SeekGE(nil, nil); !ok || !bytes.Equal(cand, []byte("d")) {
			t.Fatalf("SeekGE(nil) on (?:ab\\Ac|d) = (%q, %v), want (\"d\", true)", cand, ok)
		}

		patPruneHi, err := pcre.Compile(ctx, cpol, `(?:d|z\Ac)`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile((?:d|z\\Ac)): %v", err)
		}
		dfaPruneHi, ok := patPruneHi.CompileAnchoredByteDFA(64)
		if !ok {
			t.Fatal("CompileAnchoredByteDFA((?:d|z\\Ac)) returned false")
		}
		if !dfaPruneHi.IsDead(dfaPruneHi.Step(dfaPruneHi.Root(), 'z')) {
			t.Fatal("Step(Root, 'z') on (?:d|z\\Ac) must be pruned to deadState")
		}
		if cand, ok := dfaPruneHi.SeekGE([]byte("e"), nil); ok || cand != nil {
			t.Fatalf("SeekGE(\"e\") on (?:d|z\\Ac) = (%q, %v), want (nil, false)", cand, ok)
		}

		// Exact minimal accepted candidate when lastBranchTarget re-enters a loop state whose
		// firstByte exits to an accepting state ([a-z]*0 on "a9" -> "aa0", c*a on "cb" -> "cca").
		patLoopExit0, err := pcre.Compile(ctx, cpol, `[a-z]*0`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile([a-z]*0): %v", err)
		}
		dfaLoopExit0, ok := patLoopExit0.CompileAnchoredByteDFA(256)
		if !ok {
			t.Fatal("CompileAnchoredByteDFA([a-z]*0) returned false")
		}
		if cand, ok := dfaLoopExit0.SeekGE([]byte("a9"), nil); !ok || !bytes.Equal(cand, []byte("aa0")) || !dfaLoopExit0.Matches(cand) {
			t.Fatalf("SeekGE([a-z]*0, \"a9\") = (%q, %v), want (\"aa0\", true)", cand, ok)
		}

		patLoopExitA, err := pcre.Compile(ctx, cpol, `c*a`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(c*a): %v", err)
		}
		dfaLoopExitA, ok := patLoopExitA.CompileAnchoredByteDFA(256)
		if !ok {
			t.Fatal("CompileAnchoredByteDFA(c*a) returned false")
		}
		if cand, ok := dfaLoopExitA.SeekGE([]byte("cb"), nil); !ok || !bytes.Equal(cand, []byte("cca")) || !dfaLoopExitA.Matches(cand) {
			t.Fatalf("SeekGE(c*a, \"cb\") = (%q, %v), want (\"cca\", true)", cand, ok)
		}

		// Non-zero pre-period (mu=2) + multi-state cycle (lam=2) in Brent cycle detection.
		patCycleMuLam, err := pcre.Compile(ctx, cpol, `[a-z]x(?:cb)*d`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile([a-z]x(?:cb)*d): %v", err)
		}
		dfaCycleMuLam, ok := patCycleMuLam.CompileAnchoredByteDFA(256)
		if !ok {
			t.Fatal("CompileAnchoredByteDFA([a-z]x(?:cb)*d) returned false")
		}
		if cand, ok := dfaCycleMuLam.SeekGE([]byte("ay"), nil); !ok || !bytes.Equal(cand, []byte("bxcbc")) || bytes.Compare(cand, []byte("bxcbcbcbd")) >= 0 {
			t.Fatalf("SeekGE([a-z]x(?:cb)*d, \"ay\") = (%q, %v), want (\"bxcbc\", true)", cand, ok)
		}

		// UTF-8 prefix/suffix DAWG sharing on fragmented UCP properties (\p{Ll}), monotonicity in maxStates, and pre-determinization NFA pruning.
		patLl1, err := pcre.Compile(ctx, cpol, `\p{Ll}`, pcre.CompileConfig{UTF: true, UCP: true})
		if err != nil {
			t.Fatalf("Compile(\\p{Ll}): %v", err)
		}
		dfaLl1, ok := patLl1.CompileAnchoredByteDFA(128)
		if !ok || dfaLl1.StateCount() > 105 || !dfaLl1.MatchesString("a") || !dfaLl1.MatchesString("ā") || dfaLl1.MatchesString("A") {
			t.Fatalf("CompileAnchoredByteDFA(\\p{Ll}, 128) failed: ok=%v, states=%d", ok, dfaLl1.StateCount())
		}

		patLl3, err := pcre.Compile(ctx, cpol, `\p{Ll}{3}`, pcre.CompileConfig{UTF: true, UCP: true})
		if err != nil {
			t.Fatalf("Compile(\\p{Ll}{3}): %v", err)
		}
		dfaLl3, ok := patLl3.CompileAnchoredByteDFA(320)
		if !ok || dfaLl3.StateCount() > 310 || !dfaLl3.MatchesString("abc") || !dfaLl3.MatchesString("āăą") || dfaLl3.MatchesString("ABC") {
			t.Fatalf("CompileAnchoredByteDFA(\\p{Ll}{3}, 320) failed: ok=%v, states=%d", ok, dfaLl3.StateCount())
		}
		if _, okBelow := patLl3.CompileAnchoredByteDFA(dfaLl3.StateCount() - 1); okBelow {
			t.Fatalf("CompileAnchoredByteDFA(\\p{Ll}{3}, %d) unexpectedly succeeded below StateCount=%d", dfaLl3.StateCount()-1, dfaLl3.StateCount())
		}
		if dfaExact, okExact := patLl3.CompileAnchoredByteDFA(dfaLl3.StateCount()); !okExact || dfaExact.StateCount() != dfaLl3.StateCount() {
			t.Fatalf("CompileAnchoredByteDFA(\\p{Ll}{3}, %d) monotonicity check failed: ok=%v", dfaLl3.StateCount(), okExact)
		}

		patLl40, err := pcre.Compile(ctx, cpol, `\p{Ll}{40}`, pcre.CompileConfig{UTF: true, UCP: true})
		if err != nil {
			t.Fatalf("Compile(\\p{Ll}{40}): %v", err)
		}
		if dfaLl40, ok := patLl40.CompileAnchoredByteDFA(4096); !ok || dfaLl40.StateCount() > 4096 {
			t.Fatalf("CompileAnchoredByteDFA(\\p{Ll}{40}, 4096) failed: ok=%v", ok)
		}

		// 320 repetitions of \p{Ll} would exceed 262,144 NFA states without top-down UTF-8 prefixMemo sharing.
		patLl320, err := pcre.Compile(ctx, cpol, `\p{Ll}{320}`, pcre.CompileConfig{UTF: true, UCP: true})
		if err != nil {
			t.Fatalf("Compile(\\p{Ll}{320}): %v", err)
		}
		if dfaLl320, ok := patLl320.CompileAnchoredByteDFA(32000); !ok || dfaLl320.StateCount() > 32000 {
			t.Fatalf("CompileAnchoredByteDFA(\\p{Ll}{320}, 32000) failed: ok=%v, states=%d", ok, dfaLl320.StateCount())
		}

		// Bottom-up isomorphic UTF-8 suffix DAWG merging: U+0101/U+0103 (0xC4 0x81/0x83) and
		// U+0141/U+0143 (0xC5 0x81/0x83) share continuation set {0x81, 0x83}, yielding 4 minimal states (dead, root, mid, accept).
		patDAWG, err := pcre.Compile(ctx, cpol, "[\u0101\u0103\u0141\u0143]", pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(DAWG): %v", err)
		}
		dfaDAWG, ok := patDAWG.CompileAnchoredByteDFA(4)
		if !ok || dfaDAWG.StateCount() != 4 || !dfaDAWG.MatchesString("ā") || !dfaDAWG.MatchesString("Ń") || dfaDAWG.MatchesString("Ą") {
			t.Fatalf("CompileAnchoredByteDFA([āăŁŃ], 4) = (ok=%v, states=%d), want (true, 4)", ok, dfaDAWG.StateCount())
		}

		patA65535, err := pcre.Compile(ctx, cpol, `a{65535}`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(a{65535}): %v", err)
		}
		if dfaA65535, ok := patA65535.CompileAnchoredByteDFA(100000); !ok || dfaA65535.StateCount() != 65537 {
			t.Fatalf("CompileAnchoredByteDFA(a{65535}, 100000) = (ok=%v, states=%d), want (true, 65537)", ok, dfaA65535.StateCount())
		}

		patDead70, err := pcre.Compile(ctx, cpol, `(?:a{70}\Az|x)`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile((?:a{70}\\Az|x)): %v", err)
		}
		dfaDead70, ok := patDead70.CompileAnchoredByteDFA(4)
		if !ok || dfaDead70.StateCount() != 3 || !dfaDead70.MatchesString("x") || dfaDead70.MatchesString("a") {
			t.Fatalf("CompileAnchoredByteDFA((?:a{70}\\Az|x), 4) = (ok=%v, states=%d), want (true, 3)", ok, dfaDead70.StateCount())
		}
	})

	t.Run("ZeroAllocsAndConcurrentSafety", func(t *testing.T) {
		pat, err := pcre.Compile(ctx, cpol, `(?i)err_[0-9]{2,4}`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile: %v", err)
		}
		dfa, ok := pat.CompileAnchoredByteDFA(256)
		if !ok {
			t.Fatal("CompileAnchoredByteDFA returned false")
		}

		termHit := []byte("ERR_042")
		termMiss := []byte("era_999")
		var dst [64]byte

		allocsMatch := testing.AllocsPerRun(100, func() {
			if !dfa.Matches(termHit) || dfa.Matches(termMiss) || !dfa.MatchesString("err_12") {
				t.Fatal("unexpected match result")
			}
		})
		if allocsMatch != 0 {
			t.Fatalf("Matches/MatchesString allocs = %v, want 0", allocsMatch)
		}

		allocsSeek := testing.AllocsPerRun(100, func() {
			cand, ok := dfa.SeekGE(termMiss, dst[:0])
			if !ok || len(cand) == 0 {
				t.Fatal("unexpected SeekGE miss")
			}
			cand2, ok2 := dfa.SeekGE(termHit, dst[:0])
			if !ok2 || !bytes.Equal(cand2, termHit) {
				t.Fatal("unexpected SeekGE hit")
			}
		})
		if allocsSeek != 0 {
			t.Fatalf("SeekGE allocs = %v, want 0", allocsSeek)
		}

		// Zero allocations even when StateCount() > 16,384 (verified via O(1)-space Brent cycle walk).
		patLarge, err := pcre.Compile(ctx, cpol, `a{17000}`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile(a{17000}): %v", err)
		}
		dfaLarge, ok := patLarge.CompileAnchoredByteDFA(20000)
		if !ok || dfaLarge.StateCount() != 17002 {
			t.Fatalf("CompileAnchoredByteDFA(a{17000}, 20000) = (ok=%v, states=%d), want (true, 17002)", ok, dfaLarge.StateCount())
		}
		largeDst := make([]byte, 0, 17010)
		allocsLargeSeek := testing.AllocsPerRun(20, func() {
			cand, ok := dfaLarge.SeekGE([]byte("0"), largeDst[:0])
			if !ok || len(cand) != 17000 {
				t.Fatalf("SeekGE(a{17000}, \"0\") = (len=%d, ok=%v), want (17000, true)", len(cand), ok)
			}
		})
		if allocsLargeSeek != 0 {
			t.Fatalf("SeekGE(>16K states) allocs = %v, want 0", allocsLargeSeek)
		}

		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				var local [64]byte
				probe := []byte(fmt.Sprintf("erd_%d", id))
				probeUpper := []byte(fmt.Sprintf("ERD_%d", id))
				for iter := 0; iter < 200; iter++ {
					cand, ok := dfa.SeekGE(probe, local[:0])
					if !ok || !bytes.Equal(cand, []byte("err_00")) {
						t.Errorf("goroutine %d: SeekGE(%q) = (%q, %v), want (\"err_00\", true)", id, probe, cand, ok)
						return
					}
					candU, okU := dfa.SeekGE(probeUpper, local[:0])
					if !okU || !bytes.Equal(candU, []byte("ERR_00")) {
						t.Errorf("goroutine %d: SeekGE(%q) = (%q, %v), want (\"ERR_00\", true)", id, probeUpper, candU, okU)
						return
					}
				}
			}(g)
		}
		wg.Wait()
	})

	t.Run("LinearTimeNestedEndCompatibleASTAndWorkBudget", func(t *testing.T) {
		nested250 := strings.Repeat(`(\z`, 250) + strings.Repeat(`\z`, 20000) + strings.Repeat(`)`, 250)
		pat250, err := pcre.Compile(ctx, cpol, nested250, pcre.CompileConfig{UTF: true, NoAutoCapture: true})
		if err != nil {
			t.Fatalf("Compile(nested250): %v", err)
		}
		dfa250, ok := pat250.CompileAnchoredByteDFA(16)
		if !ok || !dfa250.MatchesString("") || dfa250.MatchesString("a") {
			t.Fatalf("CompileAnchoredByteDFA(nested250) = (ok=%v)", ok)
		}

		// Verify non-terminal $ in nested concat sets hasExcludedAnchoredDFA eagerly at compile time
		// so CompileAnchoredByteDFA rejects in O(1) with 0 allocations.
		patMidDollar, err := pcre.Compile(ctx, cpol, `(foo$)(bar)`, pcre.CompileConfig{UTF: true})
		if err != nil {
			t.Fatalf("Compile((foo$)(bar)): %v", err)
		}
		allocsIneligible := testing.AllocsPerRun(50, func() {
			if dfa, ok := patMidDollar.CompileAnchoredByteDFA(256); ok || dfa != nil {
				t.Fatal("expected (nil, false)")
			}
		})
		if allocsIneligible != 0 {
			t.Fatalf("CompileAnchoredByteDFA((foo$)(bar)) allocs = %v, want 0 (eager AST flag)", allocsIneligible)
		}

		// Literal+AutoCallout and backreference patterns must also set hasExcludedAnchoredDFA
		// eagerly so CompileAnchoredByteDFA rejects in O(1) with 0 allocations.
		for _, tc := range []struct {
			name string
			pat  string
			cfg  pcre.CompileConfig
		}{
			{name: "LiteralAutoCallout", pat: "abc", cfg: pcre.CompileConfig{Literal: true, AutoCallout: true}},
			{name: "Backref", pat: `(a)\1`, cfg: pcre.CompileConfig{}},
		} {
			patInelig, err := pcre.Compile(ctx, cpol, tc.pat, tc.cfg)
			if err != nil {
				t.Fatalf("Compile(%s): %v", tc.name, err)
			}
			allocs := testing.AllocsPerRun(50, func() {
				if dfa, ok := patInelig.CompileAnchoredByteDFA(256); ok || dfa != nil {
					t.Fatalf("%s: expected (nil, false)", tc.name)
				}
			})
			if allocs != 0 {
				t.Fatalf("CompileAnchoredByteDFA(%s) allocs = %v, want 0", tc.name, allocs)
			}
		}

		// Pin linear O(StateCount) minSuffixSteps precomputation near the 262,144-state ceiling.
		patChain, err := pcre.Compile(ctx, cpol, `a{65535}a{65535}a{65535}a{65535}`, pcre.CompileConfig{})
		if err != nil {
			t.Fatalf("Compile(chain): %v", err)
		}
		dfaChain, ok := patChain.CompileAnchoredByteDFA(262144)
		if !ok || dfaChain == nil {
			t.Fatal("CompileAnchoredByteDFA(chain, 262144) returned (_, false), want true")
		}
		if dfaChain.StateCount() != 262142 {
			t.Fatalf("chain StateCount() = %d, want 262142", dfaChain.StateCount())
		}
		cand, ok := dfaChain.SeekGE(nil, nil)
		if !ok || len(cand) != 262140 {
			t.Fatalf("chain SeekGE(\"\") len = %d, ok = %v, want len 262140", len(cand), ok)
		}

		deep32K := strings.Repeat(`(\z`, 32768) + strings.Repeat(`)`, 32768)
		tightPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
			MaxWork:        pcre.BoundedLimit[uint64](300_000),
			MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
			MaxParensNest:  pcre.UnlimitedLimit[uint32](),
		})
		if err != nil {
			t.Fatalf("NewCompilePolicy(tightPol): %v", err)
		}
		_, err = pcre.Compile(ctx, tightPol, deep32K, pcre.CompileConfig{UTF: true, NoAutoCapture: true})
		var limErr *pcre.LimitError
		if !errors.As(err, &limErr) || limErr.Phase != pcre.PhaseCompile || limErr.Kind != pcre.LimitWork {
			t.Fatalf("Compile(deep32K, 300K) err = %v, want PhaseCompile/LimitWork", err)
		}

		// Pin linear O(D) total work on deep32K (~98,305 AST nodes): succeeds within 450,000 steps.
		linearPol, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
			MaxWork:        pcre.BoundedLimit[uint64](450_000),
			MaxMemoryBytes: pcre.UnlimitedLimit[uint64](),
			MaxParensNest:  pcre.UnlimitedLimit[uint32](),
		})
		if err != nil {
			t.Fatalf("NewCompilePolicy(linearPol): %v", err)
		}
		if _, err := pcre.Compile(ctx, linearPol, deep32K, pcre.CompileConfig{UTF: true, NoAutoCapture: true}); err != nil {
			t.Fatalf("Compile(deep32K, 450K) unexpected error: %v", err)
		}

		// Source-explicit possessive quantifiers exclude AnchoredByteDFA, whereas
		// compiler-synthesized auto-possessified quantifiers remain eligible.
		explicitPossPat, err := pcre.Compile(ctx, cpol, `a++b`, pcre.CompileConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := explicitPossPat.CompileAnchoredByteDFA(128); ok {
			t.Fatal("CompileAnchoredByteDFA(a++b) = true, want false on explicit possessive quantifier")
		}
		autoPossPat, err := pcre.Compile(ctx, cpol, `a+b`, pcre.CompileConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if dfaAuto, ok := autoPossPat.CompileAnchoredByteDFA(128); !ok || !dfaAuto.MatchesString("aaab") || dfaAuto.MatchesString("aaa") {
			t.Fatalf("CompileAnchoredByteDFA(a+b) = (_, %v), want eligible matching \"aaab\"", ok)
		}
		deadEndNLPat, err := pcre.Compile(ctx, cpol, `($){0}a`, pcre.CompileConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := deadEndNLPat.CompileAnchoredByteDFA(128); ok {
			t.Fatal("CompileAnchoredByteDFA(($){0}a) = true, want false on non-terminal $ inside {0}")
		}
		matchLineEndPat, err := pcre.Compile(ctx, cpol, `foo$`, pcre.CompileConfig{MatchLine: true})
		if err != nil {
			t.Fatal(err)
		}
		if dfaLine, ok := matchLineEndPat.CompileAnchoredByteDFA(128); !ok || !dfaLine.MatchesString("foo") {
			t.Fatalf("CompileAnchoredByteDFA(foo$ under MatchLine) = (_, %v), want eligible", ok)
		}
	})
}
