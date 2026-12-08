package pcre_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/greatliontech/pcre-go"
)

func TestLookbehindTerminatedTailMatrix(t *testing.T) {
	ctx := context.Background()
	count := 0
	for _, outer := range []string{`(?<=%s)`, `(?<!%s)`, `(*naplb:%s)`} {
		for _, verb := range []string{`(*ACCEPT)`, `(*FAIL)`, `(*F)`} {
			for _, tail := range []string{`(?<=a)`, `(?<!a)`, `(?<=a*)`, `(?=a)`, `(?:(?<=a))`, `(?<x>(?<=a))`, `(?(?<=a)b|c)`, `(?<=a)|(?<=b)`} {
				pat := fmt.Sprintf(outer, verb+tail)
				count++
				t.Run(pat, func(t *testing.T) {
					for _, bytes := range []bool{false, true} {
						var re *pcre.Pattern
						var err error
						if bytes {
							re, err = pcre.CompileBytes(ctx, pcre.UnlimitedCompilePolicy(), []byte(pat), pcre.CompileConfig{})
						} else {
							re, err = pcre.Compile(ctx, pcre.UnlimitedCompilePolicy(), pat, pcre.CompileConfig{})
						}
						if err != nil {
							t.Fatalf("bytes=%v: %v", bytes, err)
						}
						wantCaptures := 0
						if strings.Contains(tail, "<x>") {
							wantCaptures = 1
						}
						if re.CaptureCount() != wantCaptures {
							t.Fatalf("captures=%d, want %d", re.CaptureCount(), wantCaptures)
						}
						wantLookbehind := 0
						if tail == `(?<=a)|(?<=b)` {
							wantLookbehind = 1
						}
						if re.MaxLookbehind() != wantLookbehind {
							t.Fatalf("max lookbehind=%d, want %d", re.MaxLookbehind(), wantLookbehind)
						}
						if wantCaptures == 1 && (!slices.Equal(re.GroupNames(), []string{"x"}) || !slices.Equal(re.GroupNumbers("x"), []int{1})) {
							t.Fatal("lost callable capture metadata")
						}
						for _, subject := range []string{"", "a", "b", "ab", "ba", "aaab"} {
							m, ok, err := re.Find(ctx, pcre.UnlimitedExecPolicy(), subject, pcre.MatchConfig{})
							mb, okb, errb := re.FindBytes(ctx, pcre.UnlimitedExecPolicy(), []byte(subject), pcre.MatchConfig{})
							if err != nil || errb != nil || ok != okb || (ok && m.Span() != mb.Span()) {
								t.Fatalf("subject=%q: string=(%v,%v) bytes=(%v,%v)", subject, ok, err, okb, errb)
							}
							if ok && wantCaptures == 1 {
								if _, set := m.Group(1); set {
									t.Fatal("dead-tail capture participated")
								}
							}
						}
					}
				})
			}
		}
	}
	if count != 72 {
		t.Fatalf("matrix count=%d", count)
	}
}

func TestLookbehindTerminatedTailCallable(t *testing.T) {
	for _, tc := range []struct {
		pat, subject string
		end          int
	}{
		{`(?<=(*ACCEPT)(?<x>(?<=a)a))(?&x)`, "a", 1},
		{`(?<=(*ACCEPT)(?<x>(?<=a)a))(?1)`, "a", 1},
		{`(?<=(*ACCEPT)(?<x>(?<!a)b))(?&x)`, "b", 1},
		{`(?<=(*ACCEPT)(?<x>(?<=(?<y>a*))a))(?&x)`, "aaa", 1},
		{`(?<=(*ACCEPT)(?<x>(?(?<=a)a|b)))(?&x)`, "a", 1},
		{`(?<=(*ACCEPT)(?<x>(*naplb:a)a))(?&x)`, "a", 1},
		{`(?:(?<=(*FAIL)(?<x>(?<=a)a))|(?&x))`, "a", 1},
		{`(?<=(*ACCEPT)(?<=(?<x>a)))(?&x)`, "a", 1},
	} {
		t.Run(tc.pat, func(t *testing.T) {
			re, err := pcre.Compile(context.Background(), pcre.UnlimitedCompilePolicy(), tc.pat, pcre.CompileConfig{})
			if err != nil {
				t.Fatal(err)
			}
			m, ok, err := re.Find(context.Background(), pcre.UnlimitedExecPolicy(), tc.subject, pcre.MatchConfig{})
			if err != nil || !ok || m.Span() != pcre.NewSpan(0, tc.end) {
				t.Fatalf("match=%v ok=%v err=%v", m.Span(), ok, err)
			}
		})
	}
}

func TestLookbehindTerminatedTailValidation(t *testing.T) {
	for _, tc := range []struct {
		pat      string
		accepted bool
	}{
		{`(?<=(*ACCEPT)(?<=a*))`, true},
		{`(?<=(*FAIL)(?<=a*))`, true},
		{`(?<=a*)`, false},
		{`(*ACCEPT)(?<=a*)`, false},
		{`(?=(*ACCEPT)(?<=a*))`, false},
		{`(?<=(*ACCEPT)(?<x>(?<=a*)a))(?<=(?&x))`, false},
		{`(?<=(*ACCEPT)(?<x>(?<=a)a))(?<=(?&x))`, true},
		{`(?<=(*FAIL)(?<=a*)|b)c`, true},
	} {
		t.Run(tc.pat, func(t *testing.T) {
			for _, bytes := range []bool{false, true} {
				var err error
				if bytes {
					_, err = pcre.CompileBytes(context.Background(), pcre.UnlimitedCompilePolicy(), []byte(tc.pat), pcre.CompileConfig{})
				} else {
					_, err = pcre.Compile(context.Background(), pcre.UnlimitedCompilePolicy(), tc.pat, pcre.CompileConfig{})
				}
				if (err == nil) != tc.accepted {
					t.Fatalf("bytes=%v accepted=%v err=%v", bytes, tc.accepted, err)
				}
			}
		})
	}
}
