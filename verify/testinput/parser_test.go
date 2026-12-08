package testinput_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/greatliontech/pcre-go/verify/internal/pcre2c"
	"github.com/greatliontech/pcre-go/verify/testinput"
)

func upstreamTestInputFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("readdir %s: %w", dir, err)
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		files = append(files, filepath.Join(dir, entry.Name()))
	}
	if len(files) != 25 {
		return nil, fmt.Errorf("expected 25 upstream testinput files, got %d", len(files))
	}
	return files, nil
}

func TestUpstreamTestInputFiles(t *testing.T) {
	for _, count := range []int{24, 25, 26} {
		t.Run(fmt.Sprintf("files_%d", count), func(t *testing.T) {
			dir := t.TempDir()
			var want []string
			for i := 0; i < count; i++ {
				name := fmt.Sprintf("testinput%d", i+1)
				if i == 25 {
					name = "stray-file"
				}
				path := filepath.Join(dir, name)
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
				want = append(want, path)
			}
			for _, seed := range []bool{false, true} {
				fuzz := filepath.Join(dir, "fuzz", "parser")
				if err := os.MkdirAll(fuzz, 0700); err != nil {
					t.Fatal(err)
				}
				if seed {
					if err := os.WriteFile(filepath.Join(fuzz, "seed"), []byte("seed"), 0600); err != nil {
						t.Fatal(err)
					}
				}
				got, err := upstreamTestInputFiles(dir)
				if count != 25 {
					if err == nil {
						t.Fatalf("seed=%v: accepted %d ordinary files", seed, count)
					}
					continue
				}
				if err != nil {
					t.Fatalf("seed=%v: %v", seed, err)
				}
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Fatalf("seed=%v: files = %v, want %v", seed, got, want)
				}
			}
		})
	}
	t.Run("missing_directory", func(t *testing.T) {
		_, err := upstreamTestInputFiles(filepath.Join(t.TempDir(), "missing"))
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("error = %v, want os.ErrNotExist", err)
		}
	})
}

func TestParseAllUpstreamTestInputs(t *testing.T) {
	files, err := upstreamTestInputFiles("../internal/pcre2c/.pcre2/testdata")
	if err != nil {
		t.Fatalf("upstreamTestInputFiles failed (run \"task oracle\" from repository root if missing): %v", err)
	}

	totalCases := 0
	totalSubjects := 0
	for _, path := range files {
		f, err := testinput.ParseFile(path)
		if err != nil {
			t.Fatalf("ParseFile(%s) failed: %v", path, err)
		}
		if len(f.Cases) == 0 {
			t.Fatalf("ParseFile(%s) produced 0 pattern cases", path)
		}
		totalCases += len(f.Cases)
		for _, c := range f.Cases {
			totalSubjects += len(c.Subjects)
		}
	}
	if totalCases < 5000 || totalSubjects < 10000 {
		t.Fatalf("unexpectedly small corpus: %d cases, %d subjects", totalCases, totalSubjects)
	}
}

func TestExecuteTestInput1AgainstCOracle(t *testing.T) {
	f, err := testinput.ParseFile("../internal/pcre2c/.pcre2/testdata/testinput1")
	if err != nil {
		t.Fatalf("ParseFile(testinput1) failed (run \"task oracle\" from repository root if missing): %v", err)
	}
	if !f.ForbidUTF {
		t.Fatal("testinput1 should have ForbidUTF = true")
	}

	compiled := 0
	matched := 0
	for _, tc := range f.Cases {
		opts, unsupported := tc.ParseCompileModifiers(f.ForbidUTF)
		if unsupported {
			continue
		}
		pat, err := pcre2c.Compile(tc.Pattern, pcre2c.CompileConfig{
			Options: opts,
		})
		if err != nil {
			continue
		}
		compiled++
		for _, sub := range tc.Subjects {
			if sub.RawModifiers != "" {
				continue
			}
			res := pat.Match(sub.Subject, pcre2c.MatchConfig{})
			if res.Matched {
				matched++
			}
		}
		pat.Close()
	}
	if compiled < 1300 || matched < 1900 {
		t.Fatalf("testinput1 oracle run: compiled=%d, matched=%d (expected >=1300 compiled, >=1900 matched)",
			compiled, matched)
	}
}

func TestDecodeSubjectLineAndDirectives(t *testing.T) {
	src := strings.Join([]string{
		"# Comment line",
		"#forbid_utf",
		"#if ebcdic",
		"/should_be_skipped/",
		"    skip",
		"#endif",
		"#if !ebcdic",
		"/a\\[b]{3}c/expand",
		"    a\\[b]{3}c\\=offset=0",
		"\\= Expect no match",
		"    \\x41\\101\\t\\n\\r\\f\\a\\e\\\\",
		"#endif",
		"",
		"/'ab' 63/hex",
		"    abc",
		"",
	}, "\n")

	f, err := testinput.ParseBytes("synthetic", []byte(src))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if !f.ForbidUTF {
		t.Fatal("expected ForbidUTF = true")
	}
	if len(f.Cases) != 2 {
		t.Fatalf("len(Cases) = %d, want 2", len(f.Cases))
	}
	if string(f.Cases[0].Pattern) != "abbbc" {
		t.Fatalf("Cases[0].Pattern = %q, want %q", f.Cases[0].Pattern, "abbbc")
	}
	if len(f.Cases[0].Subjects) != 2 {
		t.Fatalf("len(Cases[0].Subjects) = %d, want 2", len(f.Cases[0].Subjects))
	}
	if string(f.Cases[0].Subjects[0].Subject) != "abbbc" || f.Cases[0].Subjects[0].RawModifiers != "offset=0" {
		t.Fatalf("Subjects[0] = (%q, %q), want (\"abbbc\", \"offset=0\")",
			f.Cases[0].Subjects[0].Subject, f.Cases[0].Subjects[0].RawModifiers)
	}
	if string(f.Cases[0].Subjects[1].Subject) != "AA\t\n\r\f\a\x1b\\" {
		t.Fatalf("Subjects[1].Subject = %q, want %q", f.Cases[0].Subjects[1].Subject, "AA\t\n\r\f\a\x1b\\")
	}
	if string(f.Cases[1].Pattern) != "abc" {
		t.Fatalf("Cases[1].Pattern = %q, want %q", f.Cases[1].Pattern, "abc")
	}
}

func TestEscapedDelimiterInPatternUTFAndNegatedModifiers(t *testing.T) {
	src := strings.Join([]string{
		"#pattern utf,no_start_optimize",
		"#pattern -no_start_optimize",
		`/a\/b\\c/-utf`,
		`    \x{100}`,
		"",
		"#pattern",
		`/(*UCP)(*UTF)^\x{0660}$/`,
		`    \x{0660}`,
		"",
	}, "\n")

	f, err := testinput.ParseBytes("synthetic_utf", []byte(src))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if len(f.Cases) != 2 {
		t.Fatalf("len(Cases) = %d, want 2", len(f.Cases))
	}

	// Case 0: \<delim> unescaped to '/', while '\\c' preserved as '\\c';
	// -utf overrides #pattern utf so \x{100} truncates to single byte 0x00 in non-UTF mode.
	if got, want := string(f.Cases[0].Pattern), `a/b\\c`; got != want {
		t.Fatalf("Cases[0].Pattern = %q, want %q", got, want)
	}
	if want := []string{"utf,no_start_optimize", "-no_start_optimize"}; !slices.Equal(f.Cases[0].DefaultModLists, want) {
		t.Fatalf("Cases[0].DefaultModLists = %v, want %v", f.Cases[0].DefaultModLists, want)
	}
	opts0, unsup0 := f.Cases[0].ParseCompileModifiers(false)
	if unsup0 || opts0 != 0 {
		t.Fatalf("ParseCompileModifiers(Case 0) = (0x%x, %v), want (0, false)", opts0, unsup0)
	}
	if got := f.Cases[0].Subjects[0].Subject; len(got) != 1 || got[0] != 0x00 {
		t.Fatalf("Cases[0].Subjects[0].Subject = %x, want [00]", got)
	}

	// Case 1: leading (*UCP)(*UTF) enables UTF mode for subject line even without /utf modifier.
	if got, want := f.Cases[1].Subjects[0].Subject, []byte("\u0660"); string(got) != string(want) {
		t.Fatalf("Cases[1].Subjects[0].Subject = %x, want UTF-8 %x", got, want)
	}
	pat1, err := pcre2c.Compile(f.Cases[1].Pattern, pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile Case 1 failed: %v", err)
	}
	defer pat1.Close()
	if res := pat1.Match(f.Cases[1].Subjects[0].Subject, pcre2c.MatchConfig{}); !res.Matched {
		t.Fatalf("expected Case 1 (*UCP)(*UTF) pattern to match UTF-8 subject, got %+v", res)
	}
}

func TestSubjectDefaultModifierInheritanceAndReset(t *testing.T) {
	src := strings.Join([]string{
		"#subject dfa,partial_soft",
		"/foo|foobar/",
		"    fo",
		"    foobar\\=-dfa,-partial_soft",
		"",
		"#subject",
		"/foo|foobar/",
		"    foobar",
		"",
	}, "\n")

	f, err := testinput.ParseBytes("synthetic_subject_defaults", []byte(src))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if len(f.Cases) != 2 {
		t.Fatalf("len(Cases) = %d, want 2", len(f.Cases))
	}

	patCfg0 := f.Cases[0].ParseConfig(f.ForbidUTF)
	sc0Plain := f.Cases[0].ParseSubjectConfig(patCfg0, f.Cases[0].Subjects[0])
	if !sc0Plain.DFA || sc0Plain.PartialMode != 1 {
		t.Fatalf("plain subject under #subject dfa,partial_soft: got DFA=%v PartialMode=%d, want true, 1", sc0Plain.DFA, sc0Plain.PartialMode)
	}

	sc0Neg := f.Cases[0].ParseSubjectConfig(patCfg0, f.Cases[0].Subjects[1])
	if sc0Neg.DFA || sc0Neg.PartialMode != 0 {
		t.Fatalf("negated subject \\=-dfa,-partial_soft: got DFA=%v PartialMode=%d, want false, 0", sc0Neg.DFA, sc0Neg.PartialMode)
	}

	patCfg1 := f.Cases[1].ParseConfig(f.ForbidUTF)
	sc1Plain := f.Cases[1].ParseSubjectConfig(patCfg1, f.Cases[1].Subjects[0])
	if sc1Plain.DFA || sc1Plain.PartialMode != 0 {
		t.Fatalf("subject after empty #subject reset: got DFA=%v PartialMode=%d, want false, 0", sc1Plain.DFA, sc1Plain.PartialMode)
	}

	for _, tc := range []struct {
		file   string
		minDFA int
	}{
		{file: "../internal/pcre2c/.pcre2/testdata/testinput6", minDFA: 1800},
		{file: "../internal/pcre2c/.pcre2/testdata/testinput7", minDFA: 900},
		{file: "../internal/pcre2c/.pcre2/testdata/testinput14", minDFA: 6},
	} {
		parsed, err := testinput.ParseFile(tc.file)
		if err != nil {
			t.Fatalf("ParseFile(%s) failed: %v", tc.file, err)
		}
		dfaCount := 0
		for _, pc := range parsed.Cases {
			pcfg := pc.ParseConfig(parsed.ForbidUTF)
			if pcfg.Unsupported {
				continue
			}
			for _, sub := range pc.Subjects {
				sc := pc.ParseSubjectConfig(pcfg, sub)
				if !sc.Unsupported && sc.DFA {
					dfaCount++
				}
			}
		}
		if dfaCount < tc.minDFA {
			t.Fatalf("%s: parsed %d DFA subjects, want >= %d", tc.file, dfaCount, tc.minDFA)
		}
	}
}

func TestPatternDefaultModifierBoundariesAndHeapframesSize(t *testing.T) {
	// Single modifier list still restricts shorthand flags to token zero and rejects unknown/negated shorthands.
	for _, bad := range []string{
		"no_start_optimize,-no_start_optimize,xi",
		"utf,i",
		"caseless,xx",
		"utf,B",
		"utf,I",
		"-B",
		"-I",
		"-i",
		"iz",
		"unknown_modifier",
		"heapframes_size=1",
	} {
		if cfg := testinput.ParsePatternConfig(bad, false); !cfg.Unsupported {
			t.Fatalf("ParsePatternConfig(%q) = %+v, want Unsupported=true", bad, cfg)
		}
	}

	// Non-adjacent 'x' in token zero, 'r'/'a' shorthands, ascii_all, and full-modifier 'g' (testinput2:4319).
	if cfg := testinput.ParsePatternConfig("xix", false); cfg.Unsupported || cfg.Options != (pcre2c.OptExtendedMore|pcre2c.OptCaseless) {
		t.Fatalf("ParsePatternConfig(\"xix\") = %+v, want OptExtendedMore|OptCaseless", cfg)
	}
	wantASCIIAll := pcre2c.ExtraASCIIBSD | pcre2c.ExtraASCIIBSS | pcre2c.ExtraASCIIBSW | pcre2c.ExtraASCIIPOSIX
	if cfg := testinput.ParsePatternConfig("ir,utf", false); cfg.Unsupported || cfg.Options != (pcre2c.OptCaseless|pcre2c.OptUTF) || cfg.ExtraOptions != pcre2c.ExtraCaselessRestrict {
		t.Fatalf("ParsePatternConfig(\"ir,utf\") = %+v", cfg)
	}
	if cfg := testinput.ParsePatternConfig("a,utf,ucp", false); cfg.Unsupported || cfg.ExtraOptions != wantASCIIAll {
		t.Fatalf("ParsePatternConfig(\"a,utf,ucp\") = %+v, want ExtraOptions=0x%x", cfg, wantASCIIAll)
	}
	if cfg := testinput.ParsePatternConfig("ascii_all,-ascii_posix", false); cfg.Unsupported || cfg.ExtraOptions != (wantASCIIAll&^pcre2c.ExtraASCIIPOSIX) {
		t.Fatalf("ParsePatternConfig(\"ascii_all,-ascii_posix\") = %+v", cfg)
	}
	if cfg := testinput.ParsePatternConfig("hex,g,replace=${*MARK}", false); cfg.Unsupported || !cfg.Global || !cfg.HasReplace {
		t.Fatalf("ParsePatternConfig(\"hex,g,replace=${*MARK}\") = %+v", cfg)
	}

	// Verify bsr=default / bsr=unicode / bsr=anycrlf constants and native oracle \R behavior on U+2028.
	cfgBSRDef := testinput.ParsePatternConfig("utf,bsr=default", false)
	cfgBSRUni := testinput.ParsePatternConfig("utf,bsr=unicode", false)
	cfgBSRAny := testinput.ParsePatternConfig("utf,bsr=anycrlf", false)
	if cfgBSRDef.BSR != 0 || cfgBSRUni.BSR != pcre2c.BSRUnicode || cfgBSRAny.BSR != pcre2c.BSRAnyCRLF {
		t.Fatalf("BSR constants = (def=%d, uni=%d, anycrlf=%d), want (0, %d, %d)",
			cfgBSRDef.BSR, cfgBSRUni.BSR, cfgBSRAny.BSR, pcre2c.BSRUnicode, pcre2c.BSRAnyCRLF)
	}
	patUni, err := pcre2c.Compile([]byte(`\R`), pcre2c.CompileConfig{Options: cfgBSRUni.Options, BSR: cfgBSRUni.BSR})
	if err != nil {
		t.Fatal(err)
	}
	defer patUni.Close()
	patAny, err := pcre2c.Compile([]byte(`\R`), pcre2c.CompileConfig{Options: cfgBSRAny.Options, BSR: cfgBSRAny.BSR})
	if err != nil {
		t.Fatal(err)
	}
	defer patAny.Close()
	if !patUni.Match([]byte("\u2028"), pcre2c.MatchConfig{}).Matched || patAny.Match([]byte("\u2028"), pcre2c.MatchConfig{}).Matched {
		t.Fatalf("expected \\R on U+2028 to match under bsr=unicode and not match under bsr=anycrlf")
	}

	// Sequential #pattern directives + local shorthand preserve pcre2test list boundaries and state transitions.
	src := strings.Join([]string{
		"#pattern no_start_optimize",
		"#pattern -no_start_optimize",
		`/   (?<word> \w+ )*    \.   /xi`,
		"    pokus.",
		"",
		"#pattern",
		"#pattern caseless,multiline",
		"/abc/x,-caseless",
		"    abc",
		"",
		"#pattern",
		"#pattern -caseless,no_start_optimize",
		"/abc/i,-no_start_optimize",
		"    ABC",
		"",
		"#pattern",
		"#pattern extended",
		"/[a b]/x",
		"    a",
		"",
		"#pattern",
		"#pattern extended",
		"/[a b]/xx",
		"    a",
		"",
		"#pattern",
		"#pattern xx",
		"/[a b]/-extended_more",
		"    a",
		"",
		"#pattern",
		"#pattern i",
		"#pattern ms",
		"/(a)/nx,g",
		"    a",
		"",
		"#pattern",
		"#pattern utf,convert=glob",
		"/a*/-utf",
		"    a",
		"",
		"#pattern",
		"#pattern convert=glob",
		"/a*/utf",
		"    a",
		"",
		"#pattern",
		"#pattern framesize, memory",
		`/\[(a)]{1000}/expand,framesize`,
		`    \[a]{1000}\=ovector=1,heapframes_size`,
		"",
		`/a/heapframes_size,framesize`,
		`    a\=ovector=0,find_limits_noheap`,
		"",
		`/a|(b){200}/g,expand,heapframes_size`,
		`    abacus z\[b]{200}z`,
		`    a\=ovector=0,-heapframes_size`,
		"",
		`/(a)/replace=>$1<`,
		`    cat\=heapframes_size`,
		`    cat\=heapframes_size,bogus_subject_mod`,
		"",
	}, "\n")

	f, err := testinput.ParseBytes("synthetic_boundaries", []byte(src))
	if err != nil {
		t.Fatalf("ParseBytes failed: %v", err)
	}
	if len(f.Cases) != 13 {
		t.Fatalf("len(Cases) = %d, want 13", len(f.Cases))
	}

	wantOpts := []uint32{
		pcre2c.OptExtended | pcre2c.OptCaseless,
		pcre2c.OptMultiline | pcre2c.OptExtended,
		pcre2c.OptCaseless,
		pcre2c.OptExtendedMore,
		pcre2c.OptExtended | pcre2c.OptExtendedMore,
		0,
		pcre2c.OptCaseless | pcre2c.OptMultiline | pcre2c.OptDotAll | pcre2c.OptNoAutoCapture | pcre2c.OptExtended,
	}
	for i, want := range wantOpts {
		cfg := f.Cases[i].ParseConfig(false)
		if cfg.Unsupported || cfg.Options != want {
			t.Fatalf("Cases[%d].ParseConfig() = (Options=0x%x, Unsupported=%v), want (0x%x, false)",
				i, cfg.Options, cfg.Unsupported, want)
		}
	}
	// Cross-check Cases[3] (#pattern extended + /[a b]/x -> OptExtendedMore: ' ' ignored in class)
	// and Cases[5] (#pattern xx + /[a b]/-extended_more -> 0: ' ' matched in class) against C.
	pat3, err := pcre2c.Compile(f.Cases[3].Pattern, pcre2c.CompileConfig{Options: f.Cases[3].ParseConfig(false).Options})
	if err != nil {
		t.Fatal(err)
	}
	defer pat3.Close()
	pat5, err := pcre2c.Compile(f.Cases[5].Pattern, pcre2c.CompileConfig{Options: f.Cases[5].ParseConfig(false).Options})
	if err != nil {
		t.Fatal(err)
	}
	defer pat5.Close()
	if pat3.Match([]byte(" "), pcre2c.MatchConfig{}).Matched || !pat5.Match([]byte(" "), pcre2c.MatchConfig{}).Matched {
		t.Fatalf("expected /[a b]/ on \" \" not to match under #pattern extended + /x and to match under #pattern xx + /-extended_more")
	}

	if cfg6 := f.Cases[6].ParseConfig(false); !cfg6.Global {
		t.Fatalf("Cases[6].ParseConfig().Global = false, want true")
	}
	if cfg7 := f.Cases[7].ParseConfig(false); cfg7.Unsupported || (cfg7.ConvertOptions&pcre2c.ConvertUTF) != 0 {
		t.Fatalf("Cases[7] (-utf after utf,convert=glob): ConvertOptions=0x%x Unsupported=%v, want no ConvertUTF",
			cfg7.ConvertOptions, cfg7.Unsupported)
	}
	if cfg8 := f.Cases[8].ParseConfig(false); cfg8.Unsupported || (cfg8.ConvertOptions&pcre2c.ConvertUTF) == 0 {
		t.Fatalf("Cases[8] (utf after convert=glob): ConvertOptions=0x%x Unsupported=%v, want ConvertUTF",
			cfg8.ConvertOptions, cfg8.Unsupported)
	}

	// heapframes_size and find_limits_noheap preserve semantic flags at both scopes while rejecting unknown flags.
	cfg9 := f.Cases[9].ParseConfig(false)
	sc9 := f.Cases[9].ParseSubjectConfig(cfg9, f.Cases[9].Subjects[0])
	if cfg9.Unsupported || sc9.Unsupported || !sc9.HasOvector || sc9.Ovector != 1 {
		t.Fatalf("Case 9 ovector=1,heapframes_size: patUnsupported=%v sub=%+v", cfg9.Unsupported, sc9)
	}
	cfg10 := f.Cases[10].ParseConfig(false)
	sc10 := f.Cases[10].ParseSubjectConfig(cfg10, f.Cases[10].Subjects[0])
	if cfg10.Unsupported || sc10.Unsupported || !sc10.HasOvector || sc10.Ovector != 0 {
		t.Fatalf("Case 10 /a/heapframes_size,framesize + find_limits_noheap: pat=%+v sub=%+v", cfg10, sc10)
	}
	cfg11 := f.Cases[11].ParseConfig(false)
	if cfg11.Unsupported || !cfg11.Global || string(f.Cases[11].Pattern) != "a|(b){200}" {
		t.Fatalf("Case 11 g,expand,heapframes_size: cfg=%+v pat=%q", cfg11, f.Cases[11].Pattern)
	}
	if sc11b := f.Cases[11].ParseSubjectConfig(cfg11, f.Cases[11].Subjects[1]); sc11b.Unsupported || !sc11b.HasOvector || sc11b.Ovector != 0 {
		t.Fatalf("Case 11 subject 1 ovector=0,-heapframes_size: %+v", sc11b)
	}
	cfg12 := f.Cases[12].ParseConfig(false)
	sc12a := f.Cases[12].ParseSubjectConfig(cfg12, f.Cases[12].Subjects[0])
	sc12b := f.Cases[12].ParseSubjectConfig(cfg12, f.Cases[12].Subjects[1])
	if cfg12.Unsupported || sc12a.Unsupported || !sc12a.HasReplace || string(sc12a.ReplaceTemplate) != ">$1<" {
		t.Fatalf("Case 12 replace + heapframes_size: pat=%+v sub=%+v", cfg12, sc12a)
	}
	if !sc12b.Unsupported {
		t.Fatalf("Case 12 bogus_subject_mod alongside heapframes_size should be Unsupported=true")
	}

	// Verify exact non-overlapping inventory of restored blocks and subjects across all 25 fetched testinput files.
	files, err := upstreamTestInputFiles("../internal/pcre2c/.pcre2/testdata")
	if err != nil {
		t.Fatalf("upstreamTestInputFiles failed (run \"task oracle\" from repository root if missing): %v", err)
	}
	shorthandBlocksByFile := make(map[string][]int)
	shorthandSubjects := 0
	heapPatternBlocks := make(map[string][]int)
	heapExtraSubjects := make(map[string][]int)

	hasToken := func(lists []string, raw, target string) bool {
		check := func(s string) bool {
			for _, tok := range strings.Split(s, ",") {
				tok = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(tok), "-"))
				if tok == target {
					return true
				}
			}
			return false
		}
		for _, l := range lists {
			if check(l) {
				return true
			}
		}
		return check(raw)
	}

	concatLists := func(lists []string, raw string) string {
		var parts []string
		for _, l := range lists {
			if l != "" {
				parts = append(parts, l)
			}
		}
		if raw != "" {
			parts = append(parts, raw)
		}
		return strings.Join(parts, ",")
	}

	for _, path := range files {
		base := filepath.Base(path)
		parsed, err := testinput.ParseFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, pc := range parsed.Cases {
			newCfg := pc.ParseConfig(parsed.ForbidUTF)
			if newCfg.Unsupported {
				continue
			}
			combined := concatLists(pc.DefaultModLists, pc.RawModifiers)
			oldConcatCfg := testinput.ParsePatternConfig(combined, parsed.ForbidUTF)
			patHasHeap := hasToken(pc.DefaultModLists, pc.RawModifiers, "heapframes_size")

			switch {
			case oldConcatCfg.Unsupported && patHasHeap:
				t.Fatalf("%s:%d unexpectedly overlaps shorthand-boundary and heapframes_size exclusions", base, pc.Line)
			case oldConcatCfg.Unsupported:
				shorthandBlocksByFile[base] = append(shorthandBlocksByFile[base], pc.Line)
				shorthandSubjects += len(pc.Subjects)
			case patHasHeap:
				heapPatternBlocks[base] = append(heapPatternBlocks[base], pc.Line)
			default:
				for _, sub := range pc.Subjects {
					sc := pc.ParseSubjectConfig(newCfg, sub)
					if !sc.Unsupported && hasToken(pc.SubjectDefModLists, sub.RawModifiers, "heapframes_size") {
						heapExtraSubjects[base] = append(heapExtraSubjects[base], sub.Line)
					}
				}
			}
		}
	}

	wantShorthand := map[string][]int{
		"testinput1":    {6444, 6447, 6450, 6453, 6456, 6509, 6703, 6834, 6841, 7157, 7166},
		"testinput8":    {20, 22, 72, 74, 76, 102, 106, 108, 110},
		"testinputheap": {7},
	}
	if len(shorthandBlocksByFile) != len(wantShorthand) || shorthandSubjects != 50 {
		t.Fatalf("shorthand inventory files=%v subjects=%d, want %v and 50 subjects",
			shorthandBlocksByFile, shorthandSubjects, wantShorthand)
	}
	for file, wantLines := range wantShorthand {
		if !slices.Equal(shorthandBlocksByFile[file], wantLines) {
			t.Fatalf("shorthand blocks in %s = %v, want %v", file, shorthandBlocksByFile[file], wantLines)
		}
	}
	if len(heapPatternBlocks) != 1 || !slices.Equal(heapPatternBlocks["testinputheap"], []int{25, 28}) {
		t.Fatalf("heapframes_size pattern blocks = %v, want testinputheap:[25 28]", heapPatternBlocks)
	}
	if len(heapExtraSubjects) != 1 || !slices.Equal(heapExtraSubjects["testinputheap"], []int{23, 33}) {
		t.Fatalf("heapframes_size extra subjects = %v, want testinputheap:[23 33]", heapExtraSubjects)
	}
}
