package pcre_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/greatliontech/pcre-go"
)

func Example() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<key>\w+)=(?<val>\d+)`, pcre.CompileConfig{
		UTF: true,
		UCP: true,
	})
	if err != nil {
		panic(err)
	}

	subject := "host=db01 port=5432 retries=3"
	for m, err := range pat.All(ctx, pcre.DefaultExecPolicy(), subject, pcre.MatchConfig{}) {
		if err != nil {
			panic(err)
		}
		key, _ := m.GroupByNameString(subject, "key")
		val, _ := m.GroupByNameString(subject, "val")
		fmt.Printf("%s -> %s\n", key, val)
	}
	// Output:
	// port -> 5432
	// retries -> 3
}

func ExampleCompile() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `^(?<proto>https?)://(?<host>[^/:]+)`, pcre.CompileConfig{
		Caseless: true,
	})
	if err != nil {
		panic(err)
	}

	fmt.Println("captures:", pat.CaptureCount())
	fmt.Println("names:", pat.GroupNames())
	// Output:
	// captures: 2
	// names: [proto host]
}

func ExampleNewCompilePolicy() {
	ctx := context.Background()
	policy, err := pcre.NewCompilePolicy(pcre.CompilePolicyLimits{
		MaxWork:        pcre.UnlimitedLimit[uint64](),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](1 << 20),
		MaxParensNest:  pcre.BoundedLimit[uint32](3),
	})
	if err != nil {
		panic(err)
	}

	_, err = pcre.Compile(ctx, policy, `((((a))))`, pcre.CompileConfig{})
	var limitErr *pcre.LimitError
	if errors.Is(err, pcre.ErrLimitExceeded) && errors.As(err, &limitErr) {
		fmt.Printf("phase=%s kind=%s limit=%d\n", limitErr.Phase, limitErr.Kind, limitErr.Limit)
	}
	// Output:
	// phase=compile kind=parens-nest limit=3
}

func ExampleNewTables() {
	ctx := context.Background()
	spec := pcre.DefaultTableSpec()
	// Treat '-' (0x2D) as an additional word character in byte/ASCII mode.
	spec.Props['-'].Word = true

	tables, err := pcre.NewTables(spec)
	if err != nil {
		panic(err)
	}

	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `^\w+$`, pcre.CompileConfig{
		Tables: tables,
	})
	if err != nil {
		panic(err)
	}

	ok, err := pat.Matches(ctx, pcre.DefaultExecPolicy(), "service-auth-01", pcre.MatchConfig{})
	if err != nil {
		panic(err)
	}
	fmt.Println(ok)
	// Output:
	// true
}

func ExampleConvertPattern() {
	ctx := context.Background()
	regex, err := pcre.ConvertPattern("src/**/test_*.go", pcre.ConvertConfig{
		Mode: pcre.ConvertModeGlob,
	})
	if err != nil {
		panic(err)
	}

	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), regex, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	ok, _ := pat.Matches(ctx, pcre.DefaultExecPolicy(), "src/pkg/sub/test_parser.go", pcre.MatchConfig{})
	no, _ := pat.Matches(ctx, pcre.DefaultExecPolicy(), "src/pkg/sub/parser.go", pcre.MatchConfig{})
	fmt.Println(ok, no)
	// Output:
	// true false
}

func ExampleQuoteMeta() {
	ctx := context.Background()
	literal := "price: $10.00 (USD) # net"
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), pcre.QuoteMeta(literal), pcre.CompileConfig{
		Extended: true,
	})
	if err != nil {
		panic(err)
	}

	ok, err := pat.Matches(ctx, pcre.DefaultExecPolicy(), "total "+literal, pcre.MatchConfig{})
	if err != nil {
		panic(err)
	}
	fmt.Println(ok)
	// Output:
	// true
}

func ExamplePattern_Matches() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `\b([a-z]+)\s+\1\b`, pcre.CompileConfig{
		Caseless: true,
	})
	if err != nil {
		panic(err)
	}

	ok, err := pat.Matches(ctx, pcre.DefaultExecPolicy(), "the THE quick fox", pcre.MatchConfig{})
	if err != nil {
		panic(err)
	}
	fmt.Println(ok)
	// Output:
	// true
}

func ExamplePattern_Find() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<lvl>WARN|ERROR)(*MARK:alert): (\d+)`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	subject := "INFO: 10, ERROR: 42"
	m, ok, err := pat.Find(ctx, pcre.DefaultExecPolicy(), subject, pcre.MatchConfig{})
	if err != nil {
		panic(err)
	}
	if ok {
		full, _ := m.Text(subject)
		lvl, _ := m.GroupByNameString(subject, "lvl")
		code, _ := m.GroupString(subject, 2)
		mark, _ := m.Mark()
		fmt.Printf("match=%q lvl=%s code=%s mark=%s\n", full, lvl, code, mark)
	}
	// Output:
	// match="ERROR: 42" lvl=ERROR code=42 mark=alert
}

func ExamplePattern_All() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `\p{Greek}+`, pcre.CompileConfig{
		UTF: true,
		UCP: true,
	})
	if err != nil {
		panic(err)
	}

	subject := "alpha Αθήνα beta Σπάρτη"
	for m, err := range pat.All(ctx, pcre.DefaultExecPolicy(), subject, pcre.MatchConfig{}) {
		if err != nil {
			panic(err)
		}
		word, _ := m.Text(subject)
		fmt.Println(word)
	}
	// Output:
	// Αθήνα
	// Σπάρτη
}

func ExamplePattern_FindIter() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `\d+`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	subject := "10, 20, 30, 40"
	it := pat.FindIter(ctx, pcre.DefaultExecPolicy(), subject, pcre.MatchConfig{})
	defer it.Close()

	for it.Next() {
		tok, _ := it.Match().Text(subject)
		fmt.Println(tok)
		if tok == "20" {
			break // early exit; defer it.Close() returns pooled VM scratch promptly
		}
	}
	if err := it.Err(); err != nil {
		panic(err)
	}
	// Output:
	// 10
	// 20
}

func ExamplePattern_FindAll() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `[a-z]+`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	subject := "one two three four"
	matches, err := pat.FindAll(ctx, pcre.DefaultExecPolicy(), subject, 3, pcre.MatchConfig{})
	if err != nil {
		panic(err)
	}
	for _, m := range matches {
		tok, _ := m.Text(subject)
		fmt.Println(tok)
	}
	// Output:
	// one
	// two
	// three
}

func ExamplePattern_FindPartial() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<=id=)[0-9]{4}`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	chunk := "user id=12"
	res, err := pat.FindPartial(ctx, pcre.DefaultExecPolicy(), chunk, pcre.PartialMatchConfig{
		Mode: pcre.PartialSoft,
	})
	if err != nil {
		panic(err)
	}
	if res.Outcome() == pcre.PartialOutcomePartial {
		sp, _ := res.PartialSpan()
		lb, _ := res.LookbehindOffset()
		fmt.Printf("outcome=%s partial=%q retainFrom=%q\n", res.Outcome(), chunk[sp.Start:sp.End], chunk[lb:])
	}
	// Output:
	// outcome=partial partial="12" retainFrom="id=12"
}

func ExamplePattern_DFAMatch() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `a|ab|abc`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	subject := "xxabcd"
	res, ok, err := pat.DFAMatch(ctx, pcre.DefaultExecPolicy(), subject, pcre.DFAMatchConfig{})
	if err != nil {
		panic(err)
	}
	if ok {
		for i := 0; i < res.Count(); i++ {
			s, _ := res.SpanString(subject, i)
			fmt.Println(s)
		}
	}
	// Output:
	// abc
	// ab
	// a
}

func ExamplePattern_DFAPartialMatch() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `TOKEN_[0-9]{4}`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}
	epol := pcre.DefaultExecPolicy()
	ws := pcre.NewDFAWorkspace(pcre.DefaultDFAWorkspaceStates)

	firstChunk := "header TOKEN_42"
	p1, err := pat.DFAPartialMatch(ctx, epol, firstChunk, pcre.DFAPartialMatchConfig{
		Mode:      pcre.PartialSoft,
		Workspace: ws,
	})
	if err != nil {
		panic(err)
	}
	fmt.Println("chunk1:", p1.Outcome())

	secondChunk := "99 trailer"
	r2, ok, err := pat.DFAMatch(ctx, epol, secondChunk, pcre.DFAMatchConfig{
		Restart:   true,
		Workspace: ws,
	})
	if err != nil {
		panic(err)
	}
	if ok {
		tail, _ := r2.Text(secondChunk)
		fmt.Printf("chunk2: matched tail=%q\n", tail)
	}
	// Output:
	// chunk1: partial
	// chunk2: matched tail="99"
}

func ExamplePattern_Split() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `\s*,\s*`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	fields, err := pat.Split(ctx, pcre.DefaultExecPolicy(), "alpha, beta , ,gamma", -1, pcre.MatchConfig{})
	if err != nil {
		panic(err)
	}
	fmt.Printf("%q\n", fields)
	// Output:
	// ["alpha" "beta" "" "gamma"]
}

func ExamplePattern_Substitute() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<word>[a-z]+)`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	out, count, err := pat.Substitute(ctx, pcre.DefaultExecPolicy(), "hello world", `\U${word}\E`, pcre.SubstituteConfig{
		Global:   true,
		Extended: true,
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s (%d)\n", out, count)
	// Output:
	// HELLO WORLD (2)
}

func ExamplePattern_SubstituteFunc() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `\b[a-z]+\b`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	subject := "one two three"
	out, count, err := pat.SubstituteFunc(ctx, pcre.DefaultExecPolicy(), subject, pcre.SubstituteFuncConfig{
		Global: true,
	}, func(m pcre.Match) (string, error) {
		word, _ := m.Text(subject)
		return "$" + strings.ToUpper(word), nil // inserted literally without '$' template parsing
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("%s (%d)\n", out, count)
	// Output:
	// $ONE $TWO $THREE (3)
}

func ExamplePattern_Expand() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(?<user>[a-z]+)@(?<host>[a-z.]+)`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}
	epol := pcre.DefaultExecPolicy()

	subject := "contact: ops@example.com"
	m, ok, err := pat.Find(ctx, epol, subject, pcre.MatchConfig{})
	if err != nil || !ok {
		panic(err)
	}

	expanded, err := pat.Expand(ctx, epol, subject, m, `${user} at ${host}`, pcre.ExpandConfig{})
	if err != nil {
		panic(err)
	}
	fmt.Println(expanded)
	// Output:
	// ops at example.com
}

func ExampleCalloutView_Snapshot() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `([a-z]+)(?C'check')=[0-9]+`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	var saved pcre.CalloutSnapshot
	subject := "secret=42"
	_, err = pat.Matches(ctx, pcre.DefaultExecPolicy(), subject, pcre.MatchConfig{
		Callout: func(v pcre.CalloutView) pcre.CalloutAction {
			saved = v.Snapshot()
			if sp, ok := v.Capture(1); ok && subject[sp.Start:sp.End] == "secret" {
				return pcre.CalloutAbort(7)
			}
			return pcre.CalloutPass()
		},
	})

	var ce *pcre.CalloutError
	if errors.Is(err, pcre.ErrCalloutAbort) && errors.As(err, &ce) {
		sp, _ := saved.Capture(1)
		cStr, _ := saved.CalloutString()
		fmt.Printf("callout=%q cap1=%q abort=%d\n", cStr, subject[sp.Start:sp.End], ce.AbortCode)
	}
	// Output:
	// callout="check" cap1="secret" abort=7
}

func ExampleCompileError() {
	ctx := context.Background()
	_, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `(abc`, pcre.CompileConfig{})
	var ce *pcre.CompileError
	if errors.Is(err, pcre.ErrCompile) && errors.As(err, &ce) {
		fmt.Printf("code=%s offset=%d\n", ce.Code, ce.Offset)
	}
	// Output:
	// code=CompileErrMissingClosingParenthesis offset=4
}

func ExampleNewExecPolicy() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `^(a+)+$`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}
	epol, err := pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](500),
		MaxDepth:       pcre.BoundedLimit[uint64](500),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](1 << 20),
	})
	if err != nil {
		panic(err)
	}

	_, err = pat.Matches(ctx, epol, strings.Repeat("a", 30)+"!", pcre.MatchConfig{})
	var le *pcre.LimitError
	if errors.Is(err, pcre.ErrLimitExceeded) && errors.As(err, &le) {
		fmt.Printf("phase=%s kind=%s limit=%d\n", le.Phase, le.Kind, le.Limit)
	}
	// Output:
	// phase=match kind=work limit=500
}

func ExamplePattern_NewMatcher() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `^(a+)+$`, pcre.CompileConfig{
		UTF: true,
	})
	if err != nil {
		panic(err)
	}
	m, err := pat.NewMatcher(pcre.DefaultExecPolicy(), pcre.MatchConfig{
		NoUTFCheck:     true,
		LinearFallback: true,
	})
	if err != nil {
		panic(err)
	}

	rows := [][]byte{
		[]byte("aaa"),
		[]byte(strings.Repeat("a", 64) + "!"),
		[]byte("a"),
	}
	hits := 0
	for _, row := range rows {
		ok, err := m.MatchesBytes(ctx, row)
		if err != nil {
			panic(err)
		}
		if ok {
			hits++
		}
	}
	fmt.Println("hits:", hits)
	// Output:
	// hits: 2
}

func ExamplePattern_StudyInfo() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `^(?:ERROR|WARN): service=[a-z]+`, pcre.CompileConfig{})
	if err != nil {
		panic(err)
	}

	info := pat.StudyInfo()
	alts := make([]string, len(info.RequiredAnyOf))
	for i, b := range info.RequiredAnyOf {
		alts[i] = string(b)
	}
	fmt.Printf("studied=%v anchored=%v minLen=%d substr=%q anyOf=%q\n",
		info.Studied, info.IsAnchored, info.MinMatchLen, string(info.LiteralSubstr), alts)
	// Output:
	// studied=true anchored=true minLen=15 substr=": service=" anyOf=["ERROR: service=" "WARN: service="]
}

func ExamplePattern_CompileAnchoredByteDFA() {
	ctx := context.Background()
	pat, err := pcre.Compile(ctx, pcre.DefaultCompilePolicy(), `err_[0-9]+`, pcre.CompileConfig{
		UTF: true,
	})
	if err != nil {
		panic(err)
	}
	dfa, ok := pat.CompileAnchoredByteDFA(4096)
	if !ok {
		panic("expected anchored byte DFA")
	}

	terms := [][]byte{
		[]byte("acct_01"),
		[]byte("billing_01"),
		[]byte("err_001"),
		[]byte("err_042"),
		[]byte("err_foo"),
		[]byte("metric_99"),
	}

	var scratch [64]byte
	var hits []string
	for idx := 0; idx < len(terms); {
		if dfa.Matches(terms[idx]) {
			hits = append(hits, string(terms[idx]))
			idx++
			continue
		}
		nextPrefix, canSeek := dfa.SeekGE(terms[idx], scratch[:0])
		if !canSeek {
			break
		}
		step := sort.Search(len(terms)-(idx+1), func(i int) bool {
			return bytes.Compare(terms[idx+1+i], nextPrefix) >= 0
		})
		idx = idx + 1 + step
	}
	fmt.Println("hits:", hits)
	// Output:
	// hits: [err_001 err_042]
}
