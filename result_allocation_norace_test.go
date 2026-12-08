//go:build !race

package pcre

import (
	"context"
	"strings"
	"testing"
)

func TestAllocationBudgetsUnlimitedHotPaths(t *testing.T) {
	ctx := context.Background()
	cpol := UnlimitedCompilePolicy()
	epol := UnlimitedExecPolicy()

	pat8, err := Compile(ctx, cpol, `(a)(b)(c)(d)(e)(f)(g)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat8) failed: %v", err)
	}
	subj8 := []byte("abcdefg")
	if _, ok, err := pat8.FindBytes(ctx, epol, subj8, MatchConfig{}); err != nil || !ok {
		t.Fatalf("warm FindBytes failed: %v %v", ok, err)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		m, ok, err := pat8.FindBytes(ctx, epol, subj8, MatchConfig{})
		if err != nil || !ok || m.GroupCount() != 8 {
			t.Fatalf("FindBytes failed: %v %v %d", ok, err, m.GroupCount())
		}
	}); allocs != 0 {
		t.Fatalf("FindBytes(8 groups) allocs/run = %.1f, want 0", allocs)
	}

	// Scratch-free pure-literal fast paths (exact, caseless 1-byte anchor, caseless 2-byte anchor).
	for _, tc := range []struct {
		name     string
		pat      string
		caseless bool
		subj     string
	}{
		{"exact", `NEEDLE_TOKEN_42`, false, "alpha beta NEEDLE_TOKEN_42 tail"},
		{"caseless1ByteAnchor", `NEEDLE_TOKEN_42`, true, "alpha_beta_gamma needle_token_42 tail"},
		{"caseless2ByteAnchor", `NEEDLE`, true, "none Neat nEeDlE tail"},
	} {
		pl, err := Compile(ctx, cpol, tc.pat, CompileConfig{Caseless: tc.caseless})
		if err != nil {
			t.Fatalf("Compile(%s) failed: %v", tc.name, err)
		}
		subjB := []byte(tc.subj)
		if allocs := testing.AllocsPerRun(50, func() {
			m, ok, err := pl.Find(ctx, epol, tc.subj, MatchConfig{})
			if err != nil || !ok || !m.Span().IsSet() {
				t.Fatalf("Find(%s) failed: %v %v", tc.name, ok, err)
			}
		}); allocs != 0 {
			t.Fatalf("Find(%s) allocs/run = %.1f, want 0", tc.name, allocs)
		}
		if allocs := testing.AllocsPerRun(50, func() {
			m, ok, err := pl.FindBytes(ctx, epol, subjB, MatchConfig{})
			if err != nil || !ok || !m.Span().IsSet() {
				t.Fatalf("FindBytes(%s) failed: %v %v", tc.name, ok, err)
			}
		}); allocs != 0 {
			t.Fatalf("FindBytes(%s) allocs/run = %.1f, want 0", tc.name, allocs)
		}
		if allocs := testing.AllocsPerRun(50, func() {
			ok, err := pl.Matches(ctx, epol, tc.subj, MatchConfig{})
			if err != nil || !ok {
				t.Fatalf("Matches(%s) failed: %v %v", tc.name, ok, err)
			}
		}); allocs != 0 {
			t.Fatalf("Matches(%s) allocs/run = %.1f, want 0", tc.name, allocs)
		}
	}

	ws := NewDFAWorkspace(128)
	patDFA4, err := Compile(ctx, cpol, `a|aa|aaa|aaaa`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patDFA4) failed: %v", err)
	}
	subj4 := []byte("aaaa")
	if _, ok, err := patDFA4.DFAMatchBytes(ctx, epol, subj4, DFAMatchConfig{Workspace: ws}); err != nil || !ok {
		t.Fatalf("warm DFAMatchBytes failed: %v %v", ok, err)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		r, ok, err := patDFA4.DFAMatchBytes(ctx, epol, subj4, DFAMatchConfig{Workspace: ws})
		if err != nil || !ok || r.Count() != 4 {
			t.Fatalf("DFAMatchBytes failed: %v %v %d", ok, err, r.Count())
		}
	}); allocs != 0 {
		t.Fatalf("DFAMatchBytes(4 spans, reusable ws) allocs/run = %.1f, want 0", allocs)
	}

	patSub, err := Compile(ctx, cpol, `(?<k>[a-z]+)=(?<v>[0-9]+)`, CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(patSub) failed: %v", err)
	}
	subSubj := []byte("alpha=1 beta=2 gamma=3 delta=4")
	subRepl := []byte(`${k}=\U${v}\E`)
	if _, cnt, err := patSub.SubstituteBytes(ctx, epol, subSubj, subRepl, SubstituteConfig{Global: true, Extended: true}); err != nil || cnt != 4 {
		t.Fatalf("warm SubstituteBytes failed: %d %v", cnt, err)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		out, cnt, err := patSub.SubstituteBytes(ctx, epol, subSubj, subRepl, SubstituteConfig{Global: true, Extended: true})
		if err != nil || cnt != 4 || len(out) == 0 {
			t.Fatalf("SubstituteBytes failed: %d %v", cnt, err)
		}
	}); allocs != 1 {
		t.Fatalf("SubstituteBytes(template global, unlimited) allocs/run = %.1f, want 1", allocs)
	}
	subCalloutFn := func(v SubstituteCalloutView) SubstituteCalloutAction {
		if v.SubsCount() <= 0 || !v.Match().Span().IsSet() || !v.OutputSpan().IsSet() {
			t.Fatal("unexpected SubstituteCalloutView state")
		}
		return SubstituteCalloutAccept
	}
	if _, cnt, err := patSub.SubstituteBytes(ctx, epol, subSubj, subRepl, SubstituteConfig{Global: true, Extended: true, SubstituteCallout: subCalloutFn}); err != nil || cnt != 4 {
		t.Fatalf("warm SubstituteBytes(callout) failed: %d %v", cnt, err)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		out, cnt, err := patSub.SubstituteBytes(ctx, epol, subSubj, subRepl, SubstituteConfig{Global: true, Extended: true, SubstituteCallout: subCalloutFn})
		if err != nil || cnt != 4 || len(out) == 0 {
			t.Fatalf("SubstituteBytes(callout) failed: %d %v", cnt, err)
		}
	}); allocs != 1 {
		t.Fatalf("SubstituteBytes(template global + SubstituteCalloutView, unlimited) allocs/run = %.1f, want 1", allocs)
	}

	// ExpandBytes on non-escaping Match under unlimited policy allocates 1 output buffer.
	mSub, ok, err := patSub.FindBytes(ctx, epol, subSubj, MatchConfig{})
	if err != nil || !ok {
		t.Fatalf("FindBytes(patSub) failed: %v %v", ok, err)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		out, err := patSub.ExpandBytes(ctx, epol, subSubj, mSub, subRepl, ExpandConfig{Extended: true})
		if err != nil || len(out) == 0 {
			t.Fatalf("ExpandBytes failed: %v", err)
		}
	}); allocs != 1 {
		t.Fatalf("ExpandBytes(unlimited) allocs/run = %.1f, want 1", allocs)
	}

	// 4-part SplitBytes under unlimited policy allocates 1 slice (cap 4).
	splitSubj := []byte("a=1 b=2 c=3 ")
	if parts, err := patSub.SplitBytes(ctx, epol, splitSubj, -1, MatchConfig{}); err != nil || len(parts) != 4 {
		t.Fatalf("warm SplitBytes failed: %d %v", len(parts), err)
	}
	if allocs := testing.AllocsPerRun(50, func() {
		parts, err := patSub.SplitBytes(ctx, epol, splitSubj, -1, MatchConfig{})
		if err != nil || len(parts) != 4 {
			t.Fatalf("SplitBytes failed: %d %v", len(parts), err)
		}
	}); allocs != 1 {
		t.Fatalf("SplitBytes(4 parts, unlimited) allocs/run = %.1f, want 1", allocs)
	}

	// 20-match FindAll on 9-group pattern uses chunked slabs (8 + 16 = 2 slabs) + 3 out growths (8 -> 16 -> 32) = 5 allocs total.
	pat9, err := Compile(ctx, cpol, strings.Repeat(`(a)`, 8), CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(pat9) failed: %v", err)
	}
	subj9 := []byte(strings.Repeat("aaaaaaaa ", 20))
	if got, err := pat9.FindAllBytes(ctx, epol, subj9, -1, MatchConfig{}); err != nil || len(got) != 20 {
		t.Fatalf("warm FindAllBytes(pat9) failed: %d %v", len(got), err)
	}
	if allocs := testing.AllocsPerRun(20, func() {
		got, err := pat9.FindAllBytes(ctx, epol, subj9, -1, MatchConfig{})
		if err != nil || len(got) != 20 {
			t.Fatalf("FindAllBytes(pat9) failed: %d %v", len(got), err)
		}
	}); allocs != 5 {
		t.Fatalf("FindAllBytes(9 groups, 20 matches, unlimited) allocs/run = %.1f, want 5", allocs)
	}

	// Pooled Pattern.MatchesBytes / FindBytes with LinearFallback: true achieves 0 allocs once pooled scratch + DFA workspace are warm,
	// including 4096B capturing alternation ((a|aa)+b) whose 4096-step Phase 1 probe reaches ~672 KiB of vmScratch capacity.
	defPol := DefaultExecPolicy()
	for _, tc := range []struct {
		pat  string
		subj []byte
	}{
		{`(a+)+b`, []byte(strings.Repeat("a", 64) + "#b")},
		{`(?=a+)(a+)+b`, []byte(strings.Repeat("a", 64) + "#b")},
		{`(a|aa)+b`, []byte(strings.Repeat("a", 4094) + "#b")},
		{`(.*a){24}z`, []byte(strings.Repeat("a", 4094) + "#z")},
	} {
		patFB, err := Compile(ctx, cpol, tc.pat, CompileConfig{UTF: true, NoStartOptimize: true})
		if err != nil {
			t.Fatalf("Compile(%q) failed: %v", tc.pat, err)
		}
		if _, err := patFB.MatchesBytes(ctx, defPol, tc.subj, MatchConfig{NoUTFCheck: true, LinearFallback: true}); err != nil {
			t.Fatalf("warm MatchesBytes(%q) failed: %v", tc.pat, err)
		}
		if _, _, err := patFB.FindBytes(ctx, defPol, tc.subj, MatchConfig{NoUTFCheck: true, LinearFallback: true}); err != nil {
			t.Fatalf("warm FindBytes(%q) failed: %v", tc.pat, err)
		}
		if allocs := testing.AllocsPerRun(20, func() {
			ok, err := patFB.MatchesBytes(ctx, defPol, tc.subj, MatchConfig{NoUTFCheck: true, LinearFallback: true})
			if err != nil || ok {
				t.Fatalf("MatchesBytes(%q) = (%v, %v), want (false, nil)", tc.pat, ok, err)
			}
			_, fok, ferr := patFB.FindBytes(ctx, defPol, tc.subj, MatchConfig{NoUTFCheck: true, LinearFallback: true})
			if ferr != nil || fok {
				t.Fatalf("FindBytes(%q) = (%v, %v), want (false, nil)", tc.pat, fok, ferr)
			}
		}); allocs != 0 {
			t.Fatalf("Pattern LinearFallback(%q) allocs/run = %.1f, want 0", tc.pat, allocs)
		}
	}

	// ConvertPattern(string) avoids copying input string to []byte:
	// 1 alloc (*ConfigError only) on invalid config, 2 allocs on 61B glob (output []byte + returned string), 1 alloc on ConvertPatternBytes.
	globStr := strings.Repeat("dir/", 14) + "*.log"
	globBytes := []byte(globStr)
	if allocs := testing.AllocsPerRun(20, func() {
		if _, err := ConvertPattern(globStr, ConvertConfig{}); err == nil {
			t.Fatal("expected invalid ConvertMode error")
		}
	}); allocs > 1 {
		// Only the returned *ConfigError allocates (no []byte(pattern) copy).
		t.Fatalf("ConvertPattern(invalid cfg) allocs/run = %.1f, want <= 1", allocs)
	}
	if allocs := testing.AllocsPerRun(20, func() {
		out, err := ConvertPattern(globStr, ConvertConfig{Mode: ConvertModeGlob, UTF: true})
		if err != nil || len(out) == 0 {
			t.Fatalf("ConvertPattern failed: %v", err)
		}
	}); allocs != 2 {
		t.Fatalf("ConvertPattern(string) allocs/run = %.1f, want 2 (no input []byte copy)", allocs)
	}
	if allocs := testing.AllocsPerRun(20, func() {
		out, err := ConvertPatternBytes(globBytes, ConvertConfig{Mode: ConvertModeGlob, UTF: true})
		if err != nil || len(out) == 0 {
			t.Fatalf("ConvertPatternBytes failed: %v", err)
		}
	}); allocs != 1 {
		t.Fatalf("ConvertPatternBytes allocs/run = %.1f, want 1", allocs)
	}
}
