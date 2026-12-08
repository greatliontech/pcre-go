// Package benchcorpus provides deterministic pure-Go benchmark datasets,
// pattern constants, and generic SeekGE dictionary-stepping helpers shared
// between root benchmarks and cross-engine verification benchmarks.
package benchcorpus

import (
	"bytes"
	"fmt"
	"slices"

	"github.com/greatliontech/pcre-go"
)

// Benchmark pattern, replacement, and streaming-chunk constants shared across
// root benchmark suites and cross-engine verification benchmarks.
const (
	PatLiteral               = `NEEDLE_TOKEN_42`
	PatPrefilter             = `NEEDLE_TOKEN_[0-9]{2}`
	PatMultiLiteralAlt       = `(?:ERROR|WARN|FATAL|CRITICAL|TIMEOUT)`
	PatClassQuantShort       = `[a-z]{4,8}\s+[a-z]{3,6}\s+[a-z]{4,8}`
	PatClassGreedy           = `[a-z]{4,8}\s+[a-z]{3,6}\s+[a-z]{4,8}\s+NEEDLE`
	PatClassLazy             = `[a-z]{4,8}?\s+?[a-z]{3,6}?\s+?[a-z]{4,8}?\s+NEEDLE`
	PatClassPossess          = `[a-z]{4,8}+\s++[a-z]{3,6}+\s++[a-z]{4,8}+\s++NEEDLE`
	PatClassCaseless         = `[a-z]{4,8}\s+[a-z]{3,6}\s+NEEDLE`
	PatNoMatch               = `[a-z]{4,8}\s+[0-9]{4}\s+[a-z]{4,8}`
	PatUTF8Class             = `[\p{L}\p{N}_]{4,12}\s+[\p{L}\p{N}_]{3,10}`
	PatCompileLog            = `^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+\[(?P<lvl>[A-Z]+)\]\s+service=(?P<svc>[a-z0-9-]+)\s+req_id=(?P<req>[0-9a-f-]+)\s+user=(?P<usr>\w+)\s+latency_ms=(?P<lat>\d+)\s+status=(?P<st>\d{3})$`
	PatMultiCaptureNamed     = `^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d+Z)\s+\[(?P<lvl>[A-Z]+)\]\s+service=(?P<svc>[a-z0-9-]+)\s+req_id=(?P<req>[0-9a-f-]+)\s+user=(?P<usr>\w+)\s+latency_ms=(?P<lat>\d+)\s+status=(?P<st>\d{3})$`
	PatMultiCaptureNumbered  = `(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})\.(\d+)Z\s+\[([A-Z]+)\]\s+service=([a-z0-9-]+)\s+req_id=([0-9a-f-]+)\s+user=(\w+)\s+latency_ms=(\d+)\s+status=(\d{3})`
	PatKeyValNamed           = `(?P<k>[a-z_]+)=(?P<v>[a-z0-9-]+)`
	PatKeyValNumbered        = `([a-z_]+)=([a-z0-9-]+)`
	PatUCPProps              = `\p{Lu}\p{Ll}+\s+\p{Ll}+\s+\p{Lu}\p{Ll}+`
	PatUCPLate               = `\p{Lu}\p{Ll}+\s+\p{Nd}{4}\s+\p{Lu}\p{Ll}+`
	PatCJKAndEmoji           = `\p{Han}+\s+\p{So}+`
	PatUTF8Caseless          = `αθήνα`
	PatGrapheme              = `^(?:\X+\s+){3}\X+`
	PatScriptRun             = `(*sr:\p{L}+)\s+(*sr:\p{L}+)`
	PatLookaroundAtom        = `(?<=service=)(?>[a-z0-9-]+)(?=\s+req_id=)`
	PatBackrefCond           = `(?<q>["'])(?<val>[a-z0-9-]+)(?(<q>)\k<q>)`
	PatSubroutineIPv4        = `(?(DEFINE)(?<octet>25[0-5]|2[0-4]\d|[01]?\d\d?))(?&octet)\.(?&octet)\.(?&octet)\.(?&octet)`
	PatBranchResetConstructs = `(?|(?<k>service)=(?<v>[a-z0-9-]++)|(?<k>status)=(?<v>[0-9]++))\s++req_id=[0-9a-f-]++`
	PatDFA                   = `(?:alpha|beta|gamma|delta)\s+(?:[a-z]{3,8}\s+){1,4}NEEDLE_TOKEN_[0-9]+`
	PatDFAPartial            = `NEEDLE_TOKEN_[0-9]{2,4}`
	PatLookbehindNested      = `(?<=a(?<=a))b`
	PatLookbehindDefine      = `(?(DEFINE)(?<suffix>(?<=a)b))(?&suffix)`
	PatSubstituteNamed       = `(?<k>[a-z_]+)=(?<v>[0-9]+)`
	PatSubstituteUTFName     = `(?<κλειδί>[a-z_]+)=(?<τιμή>[0-9]+)`
	PatSubstituteSimple      = `[a-z]+=[0-9]+`
	ReplLiteral              = `[REDACTED]`
	ReplExtended             = `${k}=\U${v}\E`
	ReplUTFNamed             = `$κλειδί=[$τιμή]`
	ReplBracketedMatch       = `[$0]`
	DFAPartialChunk1         = `prefix alpha beta NEEDLE_TOKEN_`
	DFAPartialChunk2         = `4299 suffix`

	PatBatchLiteral  = `DEADLINE_EXCEEDED`
	PatBatchCaseless = `(?i)deadline_exceeded`
	PatBatchAlt5     = PatMultiLiteralAlt
	PatBatchCapture3 = `^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z) url=(/[a-z0-9/_-]+) level=(ERROR|WARN|FATAL|CRITICAL|TIMEOUT)`

	PatReDoSNestedPlus = `(a+)+b`
	PatReDoSClassStar  = `([a-zA-Z]+)*!`
	PatReDoSAltPlus    = `(a|aa)+b`
	PatReDoSDotStar24Z = `(.*a){24}z`

	PatSeekPrefix   = `compac.*`
	PatSeekSubstr   = `.*needle.*`
	PatSeekClassDig = `[a-z]{3}_[0-9]{2,4}`
	PatSeekCaseless = `(?i)err_[0-9]+`

	SeekPrefixHits   = 512
	SeekSubstrHits   = 256
	SeekClassDigHits = 1500
	SeekCaselessHits = 1000
)

const greekFillerLine = "alpha beta gamma delta epsilon zeta eta theta "

// MakeGreekPrefix repeats the 46-byte lowercase ASCII word sequence repeats
// times and appends suffix.
func MakeGreekPrefix(repeats int, suffix string) []byte {
	prefix := bytes.Repeat([]byte(greekFillerLine), repeats)
	if suffix == "" {
		return prefix
	}
	return append(prefix, suffix...)
}

// MakeShortNeedle returns a short ASCII subject containing PatLiteral.
func MakeShortNeedle() []byte {
	return []byte("alpha beta gamma delta NEEDLE_TOKEN_42 trailing text")
}

// MakeLongNeedle returns a 64-repeat ASCII filler subject ending with PatLiteral.
func MakeLongNeedle() []byte {
	return MakeGreekPrefix(64, "NEEDLE_TOKEN_42 trailing text")
}

// MakeLongCaselessNeedle returns a 64-repeat ASCII filler subject ending with
// lowercase needle_token_42.
func MakeLongCaselessNeedle() []byte {
	return MakeGreekPrefix(64, "needle_token_42 trailing text")
}

// MakeMultiLiteralAltSubject returns a deterministic log-prefix buffer ending
// with a CRITICAL alert matching PatMultiLiteralAlt.
func MakeMultiLiteralAltSubject() []byte {
	prefix := bytes.Repeat([]byte("info debug trace notice ok status latency_ms=12 "), 60)
	return append(prefix, "CRITICAL disk full"...)
}

// MakeClassSubject returns repeats of the ASCII word sequence followed by a
// terminal uppercase NEEDLE suffix matching PatClassGreedy/Lazy/Possess.
func MakeClassSubject(repeats int) []byte {
	return MakeGreekPrefix(repeats, "alpha beta gamma NEEDLE")
}

// MakeCaselessClassSubject returns repeats of the ASCII word sequence followed
// by a mixed-case needle suffix matching PatClassCaseless under Caseless mode.
func MakeCaselessClassSubject(repeats int) []byte {
	return MakeGreekPrefix(repeats, "Alpha BETA needle")
}

// MakeNoMatchSubject returns 64 repeats of the ASCII word sequence with no
// 4-digit token.
func MakeNoMatchSubject() []byte {
	return MakeGreekPrefix(64, "")
}

// MakeLogLine returns a single structured access-log line with 5 key=value pairs.
func MakeLogLine() []byte {
	return []byte("2026-10-28T14:22:09.123Z [INFO] service=auth-gateway req_id=9f8e7d6c-5b4a-3210 user=nikolas latency_ms=18 status=200")
}

// MakeLongLogLines returns 16 space-joined copies of MakeLogLine (80 key=value pairs).
func MakeLongLogLines() []byte {
	line := append(MakeLogLine(), ' ')
	return bytes.Repeat(line, 16)
}

// MakeUTF8Subject returns 32 repeats of a multilingual UTF-8 phrase (Cyrillic,
// Greek, Latin, and Arabic-Indic digits).
func MakeUTF8Subject() []byte {
	return bytes.Repeat([]byte("Привет мир Αθήνα 2026 café_١٢٣ "), 32)
}

// MakeUTF8LateSubject appends a trailing Greek phrase with 4 ASCII digits to
// MakeUTF8Subject so PatUCPLate matches at the end of the buffer.
func MakeUTF8LateSubject() []byte {
	return append(MakeUTF8Subject(), "Αθήνα 2026 Πειραιάς"...)
}

// MakeCJKAndEmojiSubject returns 32 repeats of mixed CJK/emoji text ending with
// adjacent Han characters and emoji symbols matching PatCJKAndEmoji.
func MakeCJKAndEmojiSubject() []byte {
	prefix := bytes.Repeat([]byte("日本語テスト 🚀🔥 東京 2026 🌊🎯 alpha "), 32)
	return append(prefix, "漢字 🌟🎉"...)
}

// MakeUTF8CaselessSubject returns 32 repeats of multilingual text ending with
// uppercase Greek ΑΘΉΝΑ matching PatUTF8Caseless under UTF+UCP+Caseless.
func MakeUTF8CaselessSubject() []byte {
	prefix := bytes.Repeat([]byte("Привет мир 2026 café_١٢٣ "), 32)
	return append(prefix, "ΑΘΉΝΑ"...)
}

// MakeConstructSubject returns a structured host/service/tag line exercising
// lookarounds, backreferences, conditionals, and IPv4 subroutines.
func MakeConstructSubject() []byte {
	return []byte(`host=192.168.10.42 service=auth-gateway req_id=9f8e7d6c tag="alpha-01"`)
}

// MakeColumnarBatch2048 constructs 2,048 deterministic log/URL byte rows (each
// 24..120 bytes) where every hitEvery-th row matches the batch patterns.
func MakeColumnarBatch2048(hitEvery int, mixedCase bool) ([][]byte, int64, int) {
	const batchRows = 2048
	hitLevels := [...]string{"ERROR", "WARN", "FATAL", "CRITICAL", "TIMEOUT"}
	endpoints := [...]string{"/v1/query", "/v1/ingest/batch_01", "/v2/search/lexicon_scan_shard_07", "/healthz"}
	rows := make([][]byte, batchRows)
	var totalBytes int64
	hits := 0
	for i := 0; i < batchRows; i++ {
		ep := endpoints[i%len(endpoints)]
		var line string
		if i%hitEvery == 0 {
			hits++
			lvl := hitLevels[(hits-1)%len(hitLevels)]
			tok := "DEADLINE_EXCEEDED"
			if mixedCase {
				tok = "DeAdLiNe_ExCeEdEd"
			}
			line = fmt.Sprintf("2026-11-24T03:%02d:%02dZ url=%s level=%s status=%s", (i/60)%60, i%60, ep, lvl, tok)
		} else if i%4 == 1 {
			line = fmt.Sprintf("2026-11-24T03:%02d:%02dZ url=/ok/%02d level=INFO", (i/60)%60, i%60, i%100)
		} else {
			line = fmt.Sprintf("2026-11-24T03:%02d:%02dZ url=%s level=INFO status=OK req=%04d", (i/60)%60, i%60, ep, i)
		}
		b := []byte(line)
		rows[i] = b
		totalBytes += int64(len(b))
	}
	return rows, totalBytes, hits
}

// MakeReDoSSubject constructs a non-matching buffer of exact byte length size
// filled with 'a', optionally terminated by '#' and termByte when termByte != 0.
func MakeReDoSSubject(size int, termByte byte) []byte {
	buf := bytes.Repeat([]byte{'a'}, size)
	if termByte != 0 {
		buf[size-2] = '#'
		buf[size-1] = termByte
	}
	return buf
}

// MakeSortedUTF8Dict32K constructs 32,768 unique UTF-8 dictionary terms sorted
// in strict ascending byte order.
func MakeSortedUTF8Dict32K() ([][]byte, int64) {
	terms := make([][]byte, 0, 32768)
	bgPrefixes := [...]string{"acct_", "auth_token_", "billing_inv_", "cache_shard_", "metric_cpu_", "trace_span_"}
	for _, pfx := range bgPrefixes {
		for i := 0; i < 4000; i++ {
			terms = append(terms, []byte(fmt.Sprintf("%s%05d", pfx, i)))
		}
	}
	for i := 0; i < 2000; i++ {
		terms = append(terms, []byte(fmt.Sprintf("αβγ_term_%04d", i)))
		terms = append(terms, []byte(fmt.Sprintf("漢字_索引_%04d", i)))
	}
	for i := 0; i < 512; i++ {
		if i == 0 {
			terms = append(terms, []byte("compac"))
			continue
		}
		terms = append(terms, []byte(fmt.Sprintf("compactor_seg_%04d", i)))
	}
	for i := 0; i < 256; i++ {
		terms = append(terms, []byte(fmt.Sprintf("doc_needle_hit_%03d", i)))
	}
	shortPrefixes := [...]string{"api", "dbx", "fts", "sql"}
	for pIdx, pfx := range shortPrefixes {
		base := 10 + pIdx*300
		for i := 0; i < 250; i++ {
			terms = append(terms, []byte(fmt.Sprintf("%s_%d", pfx, base+i)))
		}
		for i := 0; i < 500; i++ {
			terms = append(terms, []byte(fmt.Sprintf("%s_meta_%03d", pfx, i)))
		}
	}
	for i := 0; i < 500; i++ {
		terms = append(terms, []byte(fmt.Sprintf("ERR_%04d", i)))
		terms = append(terms, []byte(fmt.Sprintf("err_%04d", i)))
	}
	slices.SortFunc(terms, bytes.Compare)
	var totalBytes int64
	for _, t := range terms {
		totalBytes += int64(len(t))
	}
	return terms, totalBytes
}

// ReDoSCase describes one pathological backtracking pattern and its subject
// terminator byte for LinearFallback benchmarks and parity tests.
type ReDoSCase struct {
	Name string
	Pat  string
	Cfg  pcre.CompileConfig
	Term byte
}

// ReDoSSize pairs a human-readable byte-length label with its exact byte length.
type ReDoSSize struct {
	Label string
	Size  int
}

// MakeReDoSCases returns the canonical 4 pathological backtracking workloads.
func MakeReDoSCases() [4]ReDoSCase {
	return [4]ReDoSCase{
		{Name: "NestedPlus", Pat: PatReDoSNestedPlus, Cfg: pcre.CompileConfig{UTF: true}, Term: 'b'},
		{Name: "NestedClassStar", Pat: PatReDoSClassStar, Cfg: pcre.CompileConfig{UTF: true, NoStartOptimize: true}, Term: 0},
		{Name: "OverlappingAltPlus", Pat: PatReDoSAltPlus, Cfg: pcre.CompileConfig{UTF: true}, Term: 'b'},
		{Name: "DotStar24Z", Pat: PatReDoSDotStar24Z, Cfg: pcre.CompileConfig{UTF: true}, Term: 'z'},
	}
}

// MakeReDoSSizes returns the canonical subject byte sizes for ReDoS workloads.
func MakeReDoSSizes() [3]ReDoSSize {
	return [3]ReDoSSize{
		{Label: "64B", Size: 64},
		{Label: "512B", Size: 512},
		{Label: "4096B", Size: 4096},
	}
}

// NewTightReDoSExecPolicy constructs the bounded execution policy used to verify
// that pathological backtracking exhausts work without LinearFallback while
// succeeding in 0 B/op with LinearFallback enabled.
func NewTightReDoSExecPolicy() (pcre.ExecPolicy, error) {
	return pcre.NewExecPolicy(pcre.ExecPolicyLimits{
		MaxWork:        pcre.BoundedLimit[uint64](16_000),
		MaxDepth:       pcre.BoundedLimit[uint64](10_000),
		MaxMemoryBytes: pcre.BoundedLimit[uint64](8 << 20),
	})
}

// SeekGECase describes one AnchoredByteDFA SeekGE dictionary-skipping workload.
type SeekGECase struct {
	Name       string
	Pat        string
	REPat      string
	WantHits   int
	ExpectSkip bool
}

// MakeSeekGECases returns the canonical 4 AnchoredByteDFA SeekGE workloads.
func MakeSeekGECases() [4]SeekGECase {
	return [4]SeekGECase{
		{Name: "PrefixCompac", Pat: PatSeekPrefix, REPat: `^(?:` + PatSeekPrefix + `)\z`, WantHits: SeekPrefixHits, ExpectSkip: true},
		{Name: "SubstrNeedle", Pat: PatSeekSubstr, REPat: `^(?:` + PatSeekSubstr + `)\z`, WantHits: SeekSubstrHits, ExpectSkip: false},
		{Name: "Class3Digits2To4", Pat: PatSeekClassDig, REPat: `^(?:` + PatSeekClassDig + `)\z`, WantHits: SeekClassDigHits, ExpectSkip: true},
		{Name: "CaselessErrDigits", Pat: PatSeekCaseless, REPat: `^(?:` + PatSeekCaseless + `)\z`, WantHits: SeekCaselessHits, ExpectSkip: true},
	}
}

// StepAnchoredByteDFASeekGE evaluates concrete *pcre.AnchoredByteDFA across
// sorted UTF-8 dictionary dict, skipping dead lexicographic subtrees via SeekGE
// and binary search with inlined byte transitions and zero heap allocations.
func StepAnchoredByteDFASeekGE(dfa *pcre.AnchoredByteDFA, dict [][]byte) (matches, stepped int) {
	var scratch [128]byte
	root := dfa.Root()
	n := len(dict)
	idx := 0
	for idx < n {
		term := dict[idx]
		stepped++
		st := root
		dead := false
		for j := 0; j < len(term); j++ {
			st = dfa.Step(st, term[j])
			if dfa.IsDead(st) {
				dead = true
				break
			}
		}
		if !dead && dfa.IsAccept(st) {
			matches++
			idx++
			continue
		}
		nextCand, ok := dfa.SeekGE(term, scratch[:0])
		if !ok {
			break
		}
		if bytes.Compare(nextCand, term) <= 0 {
			idx++
			continue
		}
		lo, hi := idx+1, n
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if bytes.Compare(dict[mid], nextCand) < 0 {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		idx = lo
	}
	return matches, stepped
}
