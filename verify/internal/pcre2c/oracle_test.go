package pcre2c_test

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/greatliontech/pcre-go"
	"github.com/greatliontech/pcre-go/internal/tablebin"
	"github.com/greatliontech/pcre-go/internal/ucp"
	"github.com/greatliontech/pcre-go/verify/internal/pcre2c"
	"github.com/greatliontech/stipulator/stipulate/structural"
)

func mustRejectCleanly(t *testing.T, err error, desc string) {
	t.Helper()
	if err == nil {
		t.Fatalf("VerifySHA256Manifest accepted %s", desc)
	}
	if strings.Contains(err.Error(), "%!") {
		t.Fatalf("VerifySHA256Manifest returned malformed format string for %s: %q", desc, err.Error())
	}
}

func isNativeArtifactExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".c", ".h", ".s", ".cc", ".cpp", ".cxx", ".syso", ".a", ".o", ".so", ".dylib", ".dll", ".lib":
		return true
	default:
		return false
	}
}

func TestHermeticOracleSHA256Manifest(t *testing.T) {
	if err := pcre2c.VerifySHA256Manifest("SHA256SUMS"); err != nil {
		t.Fatalf("VerifySHA256Manifest failed: %v", err)
	}

	// Verify Taskfile.yml derives C preprocessor defines from cgo_bridge.go
	// rather than duplicating -DPCRE2_CODE_UNIT_WIDTH.
	taskfileBytes, err := os.ReadFile(filepath.Join("..", "..", "..", "Taskfile.yml"))
	if err != nil {
		t.Fatalf("read Taskfile.yml: %v", err)
	}
	if bytes.Contains(taskfileBytes, []byte("-DPCRE2_CODE_UNIT_WIDTH")) {
		t.Fatal("Taskfile.yml must derive PCRE2 CFLAGS from cgo_bridge.go rather than duplicating -DPCRE2_CODE_UNIT_WIDTH")
	}

	// Negative controls: VerifySHA256Manifest must reject missing/non-dir .pcre2 trees,
	// SHA-256 mismatches, missing/0-byte static archives, stray native files in internal/pcre2c,
	// and unlisted files or symlinks under .pcre2.
	tmp := t.TempDir()
	pkgDir := filepath.Join(tmp, "internal", "pcre2c")
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifestPath := filepath.Join(pkgDir, "SHA256SUMS")
	const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	validManifest := emptySHA256 + "  .pcre2/src/dummy.c\n" +
		emptySHA256 + "  .pcre2/deps/sljit/sljit_src/dummy.h\n" +
		emptySHA256 + "  .pcre2/deps/sljit/sljit_src/allocator_src/dummy_alloc.c\n" +
		emptySHA256 + "  .pcre2/testdata/testinput1\n"
	if err := os.WriteFile(manifestPath, []byte(validManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	// 1. Missing or non-directory .pcre2 fails cleanly without %!w(<nil>).
	mustRejectCleanly(t, pcre2c.VerifySHA256Manifest(manifestPath), "missing .pcre2 directory")
	dotPcre2 := filepath.Join(pkgDir, ".pcre2")
	if err := os.WriteFile(dotPcre2, []byte("file"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRejectCleanly(t, pcre2c.VerifySHA256Manifest(manifestPath), "non-directory .pcre2")
	_ = os.Remove(dotPcre2)
	for _, rel := range []string{
		".pcre2/src/dummy.c",
		".pcre2/deps/sljit/sljit_src/dummy.h",
		".pcre2/deps/sljit/sljit_src/allocator_src/dummy_alloc.c",
		".pcre2/testdata/testinput1",
	} {
		full := filepath.Join(pkgDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// 2. Missing or 0-byte static archive libpcre2_oracle.a fails cleanly.
	mustRejectCleanly(t, pcre2c.VerifySHA256Manifest(manifestPath), "missing libpcre2_oracle.a")
	libPath := filepath.Join(pkgDir, ".pcre2", "build", "libpcre2_oracle.a")
	if err := os.MkdirAll(filepath.Dir(libPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(libPath, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	mustRejectCleanly(t, pcre2c.VerifySHA256Manifest(manifestPath), "0-byte libpcre2_oracle.a")
	if err := os.WriteFile(libPath, []byte("arch"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := pcre2c.VerifySHA256Manifest(manifestPath); err != nil {
		t.Fatalf("VerifySHA256Manifest rejected valid minimal fixture: %v", err)
	}
	// 3. Stray native files in internal/pcre2c fail.
	for _, strayName := range []string{"stray.c", "stray.h", "stray.dylib", "stray.syso"} {
		strayPkg := filepath.Join(pkgDir, strayName)
		if err := os.WriteFile(strayPkg, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		mustRejectCleanly(t, pcre2c.VerifySHA256Manifest(manifestPath), "stray "+strayName)
		_ = os.Remove(strayPkg)
	}
	// 4. Unlisted file or symlink in .pcre2 fails.
	straySrcC := filepath.Join(pkgDir, ".pcre2", "src", "extra.c")
	if err := os.WriteFile(straySrcC, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	mustRejectCleanly(t, pcre2c.VerifySHA256Manifest(manifestPath), "unlisted .c file in .pcre2/src")
	_ = os.Remove(straySrcC)
	straySymlink := filepath.Join(pkgDir, ".pcre2", "src", "link.c")
	if err := os.Symlink("dummy.c", straySymlink); err == nil {
		mustRejectCleanly(t, pcre2c.VerifySHA256Manifest(manifestPath), "symlink in .pcre2/src")
		_ = os.Remove(straySymlink)
	}
	// 5. Empty, malformed, non-.pcre2/, escaping (with matching digest), or duplicate manifest lines fail.
	outsideFile := filepath.Join(pkgDir, "outside.txt")
	if err := os.WriteFile(outsideFile, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(outsideFile)
	for _, badManifest := range []string{
		"# comment only\n",
		"only_one_field\n",
		emptySHA256 + "  src/dummy.c\n",
		validManifest + emptySHA256 + "  .pcre2/../outside.txt\n",
		validManifest + emptySHA256 + "  .pcre2/src/dummy.c\n",
	} {
		if err := os.WriteFile(manifestPath, []byte(badManifest), 0o644); err != nil {
			t.Fatal(err)
		}
		mustRejectCleanly(t, pcre2c.VerifySHA256Manifest(manifestPath), "invalid manifest:\n"+badManifest)
	}
	if err := os.WriteFile(manifestPath, []byte(validManifest), 0o644); err != nil {
		t.Fatal(err)
	}
	// 6. Digest mismatch fails.
	if err := os.WriteFile(filepath.Join(pkgDir, ".pcre2", "src", "dummy.c"), []byte("tampered"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustRejectCleanly(t, pcre2c.VerifySHA256Manifest(manifestPath), "tampered source file")
}

func checkRepoOracleIsolation(repoRoot string) error {
	gitignoreBytes, err := os.ReadFile(filepath.Join(repoRoot, ".gitignore"))
	if err != nil {
		return fmt.Errorf("read .gitignore: %w", err)
	}
	hasIgnore := false
	for _, raw := range strings.Split(string(gitignoreBytes), "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "!") && strings.Contains(line, ".pcre2") {
			return fmt.Errorf(".gitignore must not un-ignore .pcre2: %q", line)
		}
		if line == "/verify/internal/pcre2c/.pcre2/" || line == "verify/internal/pcre2c/.pcre2/" {
			hasIgnore = true
		}
	}
	if !hasIgnore {
		return fmt.Errorf("root .gitignore must ignore /verify/internal/pcre2c/.pcre2/")
	}

	oracleRel := filepath.Join("verify", "internal", "pcre2c", ".pcre2")
	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if rel == ".git" || rel == ".task" || rel == ".profiles" || rel == ".bench" || rel == oracleRel {
				return filepath.SkipDir
			}
			return nil
		}
		base := d.Name()
		if isNativeArtifactExt(filepath.Ext(base)) {
			return fmt.Errorf("upstream/native artifact outside gitignored %s: %s", oracleRel, rel)
		}
		if strings.HasPrefix(base, "testinput") {
			return fmt.Errorf("upstream testinput corpus file outside gitignored %s: %s", oracleRel, rel)
		}
		return nil
	})
	if err != nil {
		return err
	}

	if _, statErr := os.Stat(filepath.Join(repoRoot, ".git")); statErr == nil {
		if gitBin, lookErr := exec.LookPath("git"); lookErr == nil {
			out, cmdErr := exec.Command(gitBin, "-C", repoRoot, "ls-files", "-z").Output()
			if cmdErr != nil {
				return fmt.Errorf("git ls-files: %w", cmdErr)
			}
			for _, entry := range bytes.Split(out, []byte{0}) {
				if len(entry) == 0 {
					continue
				}
				f := string(entry)
				base := filepath.Base(f)
				if strings.HasPrefix(f, "verify/internal/pcre2c/.pcre2/") ||
					isNativeArtifactExt(filepath.Ext(base)) ||
					strings.HasPrefix(base, "testinput") {
					return fmt.Errorf("upstream/native file must not be tracked in git index: %s", f)
				}
			}
		}
	}
	return nil
}

func TestNoUpstreamOracleFilesTrackedInGit(t *testing.T) {
	repoRoot := filepath.Clean(filepath.Join("..", "..", ".."))
	if err := checkRepoOracleIsolation(repoRoot); err != nil {
		t.Fatalf("checkRepoOracleIsolation failed: %v", err)
	}

	// Negative controls in an isolated temp repo layout.
	tmp := t.TempDir()
	if err := os.WriteFile(filepath.Join(tmp, ".gitignore"), []byte(".profiles/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkRepoOracleIsolation(tmp); err == nil {
		t.Fatal("accepted .gitignore missing /verify/internal/pcre2c/.pcre2/")
	}
	if err := os.WriteFile(filepath.Join(tmp, ".gitignore"), []byte("/verify/internal/pcre2c/.pcre2/\n!/verify/internal/pcre2c/.pcre2/src\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkRepoOracleIsolation(tmp); err == nil {
		t.Fatal("accepted .gitignore with !.pcre2 negation rule")
	}
	if err := os.WriteFile(filepath.Join(tmp, ".gitignore"), []byte("/verify/internal/pcre2c/.pcre2/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	allowedC := filepath.Join(tmp, "verify", "internal", "pcre2c", ".pcre2", "src", "pcre2_compile.c")
	if err := os.MkdirAll(filepath.Dir(allowedC), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(allowedC, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := checkRepoOracleIsolation(tmp); err != nil {
		t.Fatalf("rejected clean repo layout: %v", err)
	}
	for _, strayRel := range []string{
		filepath.Join("verify", "internal", "pcre2c", "pcre2_compile.c"),
		filepath.Join("verify", "internal", "pcre2c", "libpcre2.dylib"),
		filepath.Join("verify", "testdata", "testinput1"),
	} {
		strayPath := filepath.Join(tmp, strayRel)
		if err := os.MkdirAll(filepath.Dir(strayPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(strayPath, nil, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := checkRepoOracleIsolation(tmp); err == nil {
			t.Fatalf("accepted stray file outside .pcre2/: %s", strayRel)
		}
		_ = os.Remove(strayPath)
	}
	// Force-tracked file inside .pcre2/ (git add -f) must be rejected via git index check.
	if gitBin, lookErr := exec.LookPath("git"); lookErr == nil {
		if out, err := exec.Command(gitBin, "init", "-q", tmp).CombinedOutput(); err != nil {
			t.Fatalf("git init tmp: %v (%s)", err, out)
		}
		if err := checkRepoOracleIsolation(tmp); err != nil {
			t.Fatalf("rejected clean git repo with untracked .pcre2/: %v", err)
		}
		if out, err := exec.Command(gitBin, "-C", tmp, "add", "-f", "verify/internal/pcre2c/.pcre2/src/pcre2_compile.c").CombinedOutput(); err != nil {
			t.Fatalf("git add -f: %v (%s)", err, out)
		}
		if err := checkRepoOracleIsolation(tmp); err == nil {
			t.Fatal("accepted force-tracked file inside verify/internal/pcre2c/.pcre2/")
		}
	}
}

func TestModuleIsolation(t *testing.T) {
	structural.NoImport(t, "github.com/greatliontech/pcre-go", "runtime/cgo", "github.com/greatliontech/pcre-go/verify/...")
	structural.NoImport(t, "github.com/greatliontech/pcre-go/internal/ucp", "runtime/cgo", "github.com/greatliontech/pcre-go/verify/...")
	structural.NoImport(t, "github.com/greatliontech/pcre-go/internal/strategy", "runtime/cgo", "github.com/greatliontech/pcre-go/verify/...")
	structural.NoImport(t, "github.com/greatliontech/pcre-go/internal/benchcorpus", "runtime/cgo", "github.com/greatliontech/pcre-go/verify/...")
	structural.NoImport(t, "github.com/greatliontech/pcre-go/internal/tablebin", "runtime/cgo", "github.com/greatliontech/pcre-go/verify/...")
	structural.ImportAllowlist(t, "github.com/greatliontech/pcre-go", map[string]structural.ImportRule{
		"github.com/greatliontech/pcre-go": {
			Internal: []string{
				"github.com/greatliontech/pcre-go/internal/strategy",
				"github.com/greatliontech/pcre-go/internal/ucp",
			},
			StandardLibrary:         []string{"bytes", "context", "errors", "fmt", "iter", "math/bits", "slices", "strings", "sync", "unicode/utf8"},
			RestrictStandardLibrary: true,
		},
	})
	structural.ImportAllowlist(t, "github.com/greatliontech/pcre-go/internal/ucp", map[string]structural.ImportRule{
		"github.com/greatliontech/pcre-go/internal/ucp": {
			StandardLibrary:         []string{"math/bits"},
			RestrictStandardLibrary: true,
		},
	})
	structural.ImportAllowlist(t, "github.com/greatliontech/pcre-go/internal/strategy", map[string]structural.ImportRule{
		"github.com/greatliontech/pcre-go/internal/strategy": {
			StandardLibrary:         []string{"context", "errors"},
			RestrictStandardLibrary: true,
		},
	})
	structural.ImportAllowlist(t, "github.com/greatliontech/pcre-go/internal/benchcorpus", map[string]structural.ImportRule{
		"github.com/greatliontech/pcre-go/internal/benchcorpus": {
			Internal: []string{
				"github.com/greatliontech/pcre-go",
			},
			StandardLibrary:         []string{"bytes", "fmt", "slices"},
			RestrictStandardLibrary: true,
		},
	})
	structural.ImportAllowlist(t, "github.com/greatliontech/pcre-go/internal/tablebin", map[string]structural.ImportRule{
		"github.com/greatliontech/pcre-go/internal/tablebin": {
			Internal: []string{
				"github.com/greatliontech/pcre-go",
			},
			RestrictStandardLibrary: true,
		},
	})

	rootMod, err := os.ReadFile("../../../go.mod")
	if err != nil {
		t.Fatalf("read root go.mod: %v", err)
	}
	if strings.Contains(string(rootMod), "pcre-go/verify") {
		t.Fatalf("root go.mod must not reference verify module:\n%s", rootMod)
	}
	if strings.Contains(string(rootMod), "require") {
		t.Fatalf("root go.mod must not have external dependencies:\n%s", rootMod)
	}
}

func TestOracleTargetMetadata(t *testing.T) {
	if got := pcre2c.Version(); got != pcre.TargetPCRE2Version {
		t.Fatalf("pcre2c.Version() = %q, want %q", got, pcre.TargetPCRE2Version)
	}
	if got := pcre2c.UnicodeVersion(); got != pcre.TargetUnicodeVersion {
		t.Fatalf("pcre2c.UnicodeVersion() = %q, want %q", got, pcre.TargetUnicodeVersion)
	}
	if got := pcre2c.DefaultNewline(); got != pcre2c.NewlineLF {
		t.Fatalf("DefaultNewline() = %d, want %d (NEWLINE_LF)", got, pcre2c.NewlineLF)
	}
	if got := pcre2c.DefaultBSR(); got != pcre2c.BSRUnicode {
		t.Fatalf("DefaultBSR() = %d, want %d (BSR_UNICODE)", got, pcre2c.BSRUnicode)
	}
	if got := pcre2c.DefaultParensLimit(); got != 250 {
		t.Fatalf("DefaultParensLimit() = %d, want 250", got)
	}
}

func TestDefaultTablesMatchCOracle(t *testing.T) {
	goBin := tablebin.Encode(pcre.DefaultTables())
	cDefault := pcre2c.DefaultTablesBytes()
	cMake := pcre2c.MakeTablesBytes()

	if goBin != cDefault {
		for i := range goBin {
			if goBin[i] != cDefault[i] {
				t.Fatalf("tablebin.Encode(DefaultTables())[%d] = 0x%02x, want C _pcre2_default_tables_8[%d] = 0x%02x",
					i, goBin[i], i, cDefault[i])
			}
		}
	}
	if goBin != cMake {
		for i := range goBin {
			if goBin[i] != cMake[i] {
				t.Fatalf("tablebin.Encode(DefaultTables())[%d] = 0x%02x, want C pcre2_maketables_8[%d] = 0x%02x",
					i, goBin[i], i, cMake[i])
			}
		}
	}
}

func TestCustomTablesInCOracle(t *testing.T) {
	spec := pcre.DefaultTableSpec()
	// Add Latin-1 0xC0 ('À') <-> 0xE0 ('à') as cased word characters.
	spec.Lower[0xC0] = 0xE0
	spec.Upper[0xE0] = 0xC0
	spec.Props[0xC0] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Props[0xE0] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}

	tbl, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}
	bin := tablebin.Encode(tbl)

	// With default tables in 8-bit non-UTF mode, /(?i)^\xc0\w$/ does not match "\xe0\xc0".
	patDefault, err := pcre2c.Compile([]byte("(?i)^\xc0\\w$"), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile with default tables failed: %v", err)
	}
	defer patDefault.Close()
	if res := patDefault.Match([]byte{0xE0, 0xC0}, pcre2c.MatchConfig{}); res.Matched {
		t.Fatal("expected default tables not to match 0xE0 0xC0 against /(?i)^\\xc0\\w$/")
	}

	// With custom tables passed to pcre2_set_character_tables_8, it matches.
	patCustom, err := pcre2c.Compile([]byte("(?i)^\xc0\\w([[:alpha:]])([[:alnum:]])$"), pcre2c.CompileConfig{
		Tables: &bin,
	})
	if err != nil {
		t.Fatalf("Compile with custom tables failed: %v", err)
	}
	defer patCustom.Close()
	res := patCustom.Match([]byte{0xE0, 0xC0, 0xE0, 0xC0}, pcre2c.MatchConfig{})
	if !res.Matched {
		t.Fatalf("expected custom tables to match 0xE0 0xC0 0xE0 0xC0, got error code %d", res.ErrorCode)
	}
	if len(res.Ovector) < 3 || res.Ovector[0].Start != 0 || res.Ovector[0].End != 4 {
		t.Fatalf("unexpected ovector: %+v", res.Ovector)
	}
}

func TestOracleMatchStartCharAndErrorPaths(t *testing.T) {
	pat, err := pcre2c.Compile([]byte("(*MARK:seen)a+"), pcre2c.CompileConfig{
		Options: pcre2c.OptUTF,
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	defer pat.Close()

	// Invalid UTF-8 at byte offset 1 must report negative ErrorCode, StartChar == 1, and HasMark == false.
	resUTFErr := pat.Match([]byte{'a', 0xff}, pcre2c.MatchConfig{})
	if resUTFErr.Matched || resUTFErr.ErrorCode >= 0 {
		t.Fatalf("expected UTF-8 validation error, got %+v", resUTFErr)
	}
	if resUTFErr.StartChar != 1 {
		t.Fatalf("StartChar on invalid UTF-8 at index 1 = %d, want 1", resUTFErr.StartChar)
	}
	if resUTFErr.HasMark {
		t.Fatalf("expected HasMark == false on early UTF-8 validation error, got mark %q", resUTFErr.Mark)
	}

	// Early error return (StartOffset > len(subject)) must not read uninitialized mark pointer.
	resBadOff := pat.Match([]byte("aaa"), pcre2c.MatchConfig{StartOffset: 10})
	if resBadOff.Matched || resBadOff.ErrorCode >= 0 || resBadOff.HasMark {
		t.Fatalf("expected early error with HasMark == false on bad StartOffset, got %+v", resBadOff)
	}
}

func TestOracleSubstitute(t *testing.T) {
	pat, err := pcre2c.Compile([]byte("(\\w+)"), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	defer pat.Close()

	// Single substitution.
	sub1 := pat.Substitute([]byte("hello world"), []byte("[$1]"), pcre2c.SubstituteConfig{})
	if sub1.ErrorCode != 0 || sub1.Count != 1 || string(sub1.Output) != "[hello] world" {
		t.Fatalf("single Substitute = %+v (output=%q), want Count=1, Output=\"[hello] world\"", sub1, sub1.Output)
	}

	// Global substitution with extended replacement and overflow reallocation.
	longRepl := []byte("[" + strings.Repeat("X", 1500) + ":$1]")
	subGlobal := pat.Substitute([]byte("hello world"), longRepl, pcre2c.SubstituteConfig{
		MatchConfig: pcre2c.MatchConfig{
			Options: pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended,
		},
	})
	wantGlobal := "[" + strings.Repeat("X", 1500) + ":hello] [" + strings.Repeat("X", 1500) + ":world]"
	if subGlobal.ErrorCode != 0 || subGlobal.Count != 2 || string(subGlobal.Output) != wantGlobal {
		t.Fatalf("global Substitute = (err=%d, count=%d, len=%d), want count=2, len=%d",
			subGlobal.ErrorCode, subGlobal.Count, len(subGlobal.Output), len(wantGlobal))
	}

	// Malformed replacement string reports negative ErrorCode and ErrorOffset.
	subErr := pat.Substitute([]byte("hello"), []byte("${unclosed"), pcre2c.SubstituteConfig{})
	if subErr.ErrorCode >= 0 || subErr.ErrorOffset < 0 {
		t.Fatalf("expected negative ErrorCode and non-negative ErrorOffset on bad replacement, got %+v", subErr)
	}
}

func TestErrorTaxonomyStructure(t *testing.T) {
	errMethods := []structural.Method{
		structural.PointerMethodOf[func() string]("Error"),
		structural.PointerMethodOf[func(error) bool]("Is"),
		structural.PointerMethodOf[func() error]("Unwrap"),
	}

	structural.Implements[error](t, (*pcre.CompileError)(nil))
	structural.ExportedDataWithMethods[pcre.CompileError](t, []structural.Field{
		structural.FieldOf[pcre.CompileErrorCode]("Code"),
		structural.FieldOf[int]("Offset"),
		structural.FieldOf[string]("Message"),
	}, errMethods...)

	structural.Implements[error](t, (*pcre.LimitError)(nil))
	structural.ExportedDataWithMethods[pcre.LimitError](t, []structural.Field{
		structural.FieldOf[pcre.OperationPhase]("Phase"),
		structural.FieldOf[pcre.LimitKind]("Kind"),
		structural.FieldOf[uint64]("Limit"),
		structural.FieldOf[bool]("FromPatternDirective"),
		structural.FieldOf[string]("Message"),
	}, errMethods...)

	structural.Implements[error](t, (*pcre.ConfigError)(nil))
	structural.ExportedDataWithMethods[pcre.ConfigError](t, []structural.Field{
		structural.FieldOf[pcre.ConfigErrorKind]("Kind"),
		structural.FieldOf[pcre.OptInt]("Byte"),
		structural.FieldOf[int]("Offset"),
		structural.FieldOf[string]("Message"),
	}, errMethods...)

	structural.Implements[error](t, (*pcre.CalloutError)(nil))
	structural.ExportedDataWithMethods[pcre.CalloutError](t, []structural.Field{
		structural.FieldOf[int]("AbortCode"),
		structural.FieldOf[error]("Cause"),
		structural.FieldOf[uint32]("CalloutNumber"),
		structural.FieldOf[int]("PatternPosition"),
		structural.FieldOf[int]("SubjectOffset"),
		structural.FieldOf[string]("Message"),
	}, errMethods...)

	structural.Implements[error](t, (*pcre.PatternRuntimeError)(nil))
	structural.ExportedDataWithMethods[pcre.PatternRuntimeError](t, []structural.Field{
		structural.FieldOf[pcre.PatternRuntimeErrorKind]("Kind"),
		structural.FieldOf[int]("SubjectOffset"),
		structural.FieldOf[string]("Message"),
	}, errMethods...)

	structural.Implements[error](t, (*pcre.ReplacementError)(nil))
	structural.ExportedDataWithMethods[pcre.ReplacementError](t, []structural.Field{
		structural.FieldOf[pcre.ReplacementErrorKind]("Kind"),
		structural.FieldOf[int]("Offset"),
		structural.FieldOf[string]("Message"),
	}, errMethods...)

	structural.Implements[error](t, (*pcre.MatchSpanError)(nil))
	structural.ExportedDataWithMethods[pcre.MatchSpanError](t, []structural.Field{
		structural.FieldOf[int]("Start"),
		structural.FieldOf[int]("End"),
		structural.FieldOf[int]("PriorEnd"),
		structural.FieldOf[string]("Message"),
	}, errMethods...)
}

func TestCompilePhaseConfigStructure(t *testing.T) {
	structural.ExportedData[pcre.CompileConfig](t,
		structural.FieldOf[bool]("UTF"),
		structural.FieldOf[bool]("UCP"),
		structural.FieldOf[bool]("NoUTFCheck"),
		structural.FieldOf[bool]("MatchInvalidUTF"),
		structural.FieldOf[bool]("NeverUTF"),
		structural.FieldOf[bool]("NeverUCP"),
		structural.FieldOf[bool]("NeverBackslashC"),
		structural.FieldOf[bool]("Caseless"),
		structural.FieldOf[bool]("CaselessRestrict"),
		structural.FieldOf[bool]("TurkishCasing"),
		structural.FieldOf[bool]("ASCIIBSD"),
		structural.FieldOf[bool]("ASCIIBSS"),
		structural.FieldOf[bool]("ASCIIBSW"),
		structural.FieldOf[bool]("ASCIIPOSIX"),
		structural.FieldOf[bool]("ASCIIDigit"),
		structural.FieldOf[bool]("Anchored"),
		structural.FieldOf[bool]("EndAnchored"),
		structural.FieldOf[bool]("FirstLine"),
		structural.FieldOf[bool]("Multiline"),
		structural.FieldOf[bool]("DollarEndOnly"),
		structural.FieldOf[bool]("AltCircumflex"),
		structural.FieldOf[bool]("DotAll"),
		structural.FieldOf[bool]("MatchWord"),
		structural.FieldOf[bool]("MatchLine"),
		structural.FieldOf[bool]("Literal"),
		structural.FieldOf[bool]("Extended"),
		structural.FieldOf[bool]("ExtendedMore"),
		structural.FieldOf[bool]("Ungreedy"),
		structural.FieldOf[bool]("NoAutoCapture"),
		structural.FieldOf[bool]("DupNames"),
		structural.FieldOf[bool]("MatchUnsetBackref"),
		structural.FieldOf[bool]("AllowEmptyClass"),
		structural.FieldOf[bool]("AltExtendedClass"),
		structural.FieldOf[bool]("AltBsUX"),
		structural.FieldOf[bool]("ExtraAltBsUX"),
		structural.FieldOf[bool]("BadEscapeIsLiteral"),
		structural.FieldOf[bool]("EscapedCrIsLf"),
		structural.FieldOf[bool]("AllowSurrogateEscapes"),
		structural.FieldOf[bool]("PythonOctal"),
		structural.FieldOf[bool]("NoBs0"),
		structural.FieldOf[bool]("AllowLookaroundBsK"),
		structural.FieldOf[bool]("AltVerbNames"),
		structural.FieldOf[bool]("AutoCallout"),
		structural.FieldOf[bool]("NeverCallout"),
		structural.FieldOf[bool]("UseOffsetLimit"),
		structural.FieldOf[bool]("NoAutoPossess"),
		structural.FieldOf[bool]("NoDotStarAnchor"),
		structural.FieldOf[bool]("NoStartOptimize"),
		structural.FieldOf[pcre.NewlineMode]("Newline"),
		structural.FieldOf[pcre.BSRMode]("BSR"),
		structural.FieldOf[pcre.OptUint32]("ParensNestLimit"),
		structural.FieldOf[pcre.OptInt]("MaxPatternLength"),
		structural.FieldOf[pcre.OptUint32]("MaxVarLookbehind"),
		structural.FieldOf[*pcre.Tables]("Tables"),
	)
	structural.ExportedData[pcre.EffectiveOptions](t,
		structural.FieldOf[bool]("UTF"),
		structural.FieldOf[bool]("UCP"),
		structural.FieldOf[bool]("NoUTFCheck"),
		structural.FieldOf[bool]("MatchInvalidUTF"),
		structural.FieldOf[bool]("NeverUTF"),
		structural.FieldOf[bool]("NeverUCP"),
		structural.FieldOf[bool]("NeverBackslashC"),
		structural.FieldOf[bool]("Caseless"),
		structural.FieldOf[bool]("CaselessRestrict"),
		structural.FieldOf[bool]("TurkishCasing"),
		structural.FieldOf[bool]("ASCIIBSD"),
		structural.FieldOf[bool]("ASCIIBSS"),
		structural.FieldOf[bool]("ASCIIBSW"),
		structural.FieldOf[bool]("ASCIIPOSIX"),
		structural.FieldOf[bool]("ASCIIDigit"),
		structural.FieldOf[bool]("Anchored"),
		structural.FieldOf[bool]("EndAnchored"),
		structural.FieldOf[bool]("FirstLine"),
		structural.FieldOf[bool]("Multiline"),
		structural.FieldOf[bool]("DollarEndOnly"),
		structural.FieldOf[bool]("AltCircumflex"),
		structural.FieldOf[bool]("DotAll"),
		structural.FieldOf[bool]("MatchWord"),
		structural.FieldOf[bool]("MatchLine"),
		structural.FieldOf[bool]("Literal"),
		structural.FieldOf[bool]("Extended"),
		structural.FieldOf[bool]("ExtendedMore"),
		structural.FieldOf[bool]("Ungreedy"),
		structural.FieldOf[bool]("NoAutoCapture"),
		structural.FieldOf[bool]("DupNames"),
		structural.FieldOf[bool]("MatchUnsetBackref"),
		structural.FieldOf[bool]("AllowEmptyClass"),
		structural.FieldOf[bool]("AltExtendedClass"),
		structural.FieldOf[bool]("AltBsUX"),
		structural.FieldOf[bool]("ExtraAltBsUX"),
		structural.FieldOf[bool]("BadEscapeIsLiteral"),
		structural.FieldOf[bool]("EscapedCrIsLf"),
		structural.FieldOf[bool]("AllowSurrogateEscapes"),
		structural.FieldOf[bool]("PythonOctal"),
		structural.FieldOf[bool]("NoBs0"),
		structural.FieldOf[bool]("AllowLookaroundBsK"),
		structural.FieldOf[bool]("AltVerbNames"),
		structural.FieldOf[bool]("AutoCallout"),
		structural.FieldOf[bool]("NeverCallout"),
		structural.FieldOf[bool]("UseOffsetLimit"),
		structural.FieldOf[bool]("NoAutoPossess"),
		structural.FieldOf[bool]("NoDotStarAnchor"),
		structural.FieldOf[bool]("NoStartOptimize"),
		structural.FieldOf[bool]("NotEmpty"),
		structural.FieldOf[bool]("NotEmptyAtStart"),
		structural.FieldOf[pcre.NewlineMode]("Newline"),
		structural.FieldOf[pcre.BSRMode]("BSR"),
	)
	structural.ExportedData[pcre.ConvertConfig](t,
		structural.FieldOf[pcre.ConvertMode]("Mode"),
		structural.FieldOf[bool]("UTF"),
		structural.FieldOf[bool]("NoUTFCheck"),
		structural.FieldOf[bool]("GlobNoWildSeparator"),
		structural.FieldOf[bool]("GlobNoStarStar"),
		structural.FieldOf[byte]("GlobSeparator"),
		structural.FieldOf[pcre.GlobEscape]("GlobEscape"),
		structural.FieldOf[pcre.OptInt]("MaxOutputLength"),
	)
}

func TestMatchPhaseConfigStructure(t *testing.T) {
	structural.ExportedData[pcre.MatchConfig](t,
		structural.FieldOf[bool]("Anchored"),
		structural.FieldOf[bool]("EndAnchored"),
		structural.FieldOf[bool]("NotBOL"),
		structural.FieldOf[bool]("NotEOL"),
		structural.FieldOf[bool]("NotEmpty"),
		structural.FieldOf[bool]("NotEmptyAtStart"),
		structural.FieldOf[bool]("NoUTFCheck"),
		structural.FieldOf[bool]("CopyMatchedSubject"),
		structural.FieldOf[bool]("DisableRecurseLoopCheck"),
		structural.FieldOf[bool]("LinearFallback"),
		structural.FieldOf[int]("StartOffset"),
		structural.FieldOf[pcre.OptInt]("OffsetLimit"),
		structural.FieldOf[pcre.CalloutHandler]("Callout"),
	)
	structural.ExportedData[pcre.PartialMatchConfig](t,
		structural.FieldOf[pcre.PartialMode]("Mode"),
		structural.FieldOf[bool]("Anchored"),
		structural.FieldOf[bool]("NotBOL"),
		structural.FieldOf[bool]("NotEOL"),
		structural.FieldOf[bool]("NotEmpty"),
		structural.FieldOf[bool]("NotEmptyAtStart"),
		structural.FieldOf[bool]("NoUTFCheck"),
		structural.FieldOf[bool]("CopyMatchedSubject"),
		structural.FieldOf[bool]("DisableRecurseLoopCheck"),
		structural.FieldOf[int]("StartOffset"),
		structural.FieldOf[pcre.OptInt]("OffsetLimit"),
		structural.FieldOf[pcre.CalloutHandler]("Callout"),
	)
	structural.ExportedData[pcre.DFAMatchConfig](t,
		structural.FieldOf[bool]("Anchored"),
		structural.FieldOf[bool]("EndAnchored"),
		structural.FieldOf[bool]("NotBOL"),
		structural.FieldOf[bool]("NotEOL"),
		structural.FieldOf[bool]("NotEmpty"),
		structural.FieldOf[bool]("NotEmptyAtStart"),
		structural.FieldOf[bool]("NoUTFCheck"),
		structural.FieldOf[bool]("Shortest"),
		structural.FieldOf[bool]("Restart"),
		structural.FieldOf[bool]("CopyMatchedSubject"),
		structural.FieldOf[int]("StartOffset"),
		structural.FieldOf[pcre.OptInt]("OffsetLimit"),
		structural.FieldOf[pcre.OptInt]("MaxResults"),
		structural.FieldOf[*pcre.DFAWorkspace]("Workspace"),
		structural.FieldOf[pcre.CalloutHandler]("Callout"),
	)
	structural.ExportedData[pcre.DFAPartialMatchConfig](t,
		structural.FieldOf[pcre.PartialMode]("Mode"),
		structural.FieldOf[bool]("Anchored"),
		structural.FieldOf[bool]("NotBOL"),
		structural.FieldOf[bool]("NotEOL"),
		structural.FieldOf[bool]("NotEmpty"),
		structural.FieldOf[bool]("NotEmptyAtStart"),
		structural.FieldOf[bool]("NoUTFCheck"),
		structural.FieldOf[bool]("Shortest"),
		structural.FieldOf[bool]("Restart"),
		structural.FieldOf[bool]("CopyMatchedSubject"),
		structural.FieldOf[int]("StartOffset"),
		structural.FieldOf[pcre.OptInt]("OffsetLimit"),
		structural.FieldOf[pcre.OptInt]("MaxResults"),
		structural.FieldOf[*pcre.DFAWorkspace]("Workspace"),
		structural.FieldOf[pcre.CalloutHandler]("Callout"),
	)
	structural.ExportedData[pcre.SubstituteConfig](t,
		structural.FieldOf[bool]("Global"),
		structural.FieldOf[bool]("Extended"),
		structural.FieldOf[bool]("Literal"),
		structural.FieldOf[bool]("UnsetEmpty"),
		structural.FieldOf[bool]("UnknownUnset"),
		structural.FieldOf[bool]("ReplacementOnly"),
		structural.FieldOf[bool]("Anchored"),
		structural.FieldOf[bool]("EndAnchored"),
		structural.FieldOf[bool]("NotBOL"),
		structural.FieldOf[bool]("NotEOL"),
		structural.FieldOf[bool]("NotEmpty"),
		structural.FieldOf[bool]("NotEmptyAtStart"),
		structural.FieldOf[bool]("NoUTFCheck"),
		structural.FieldOf[bool]("CopyMatchedSubject"),
		structural.FieldOf[bool]("DisableRecurseLoopCheck"),
		structural.FieldOf[int]("StartOffset"),
		structural.FieldOf[pcre.OptInt]("OffsetLimit"),
		structural.FieldOf[pcre.CalloutHandler]("Callout"),
		structural.FieldOf[pcre.SubstituteCalloutHandler]("SubstituteCallout"),
	)
	structural.ExportedData[pcre.SubstituteFuncConfig](t,
		structural.FieldOf[bool]("Global"),
		structural.FieldOf[bool]("ReplacementOnly"),
		structural.FieldOf[bool]("Anchored"),
		structural.FieldOf[bool]("EndAnchored"),
		structural.FieldOf[bool]("NotBOL"),
		structural.FieldOf[bool]("NotEOL"),
		structural.FieldOf[bool]("NotEmpty"),
		structural.FieldOf[bool]("NotEmptyAtStart"),
		structural.FieldOf[bool]("NoUTFCheck"),
		structural.FieldOf[bool]("CopyMatchedSubject"),
		structural.FieldOf[bool]("DisableRecurseLoopCheck"),
		structural.FieldOf[int]("StartOffset"),
		structural.FieldOf[pcre.OptInt]("OffsetLimit"),
		structural.FieldOf[pcre.CalloutHandler]("Callout"),
		structural.FieldOf[pcre.SubstituteCalloutHandler]("SubstituteCallout"),
	)
	structural.ExportedData[pcre.ExpandConfig](t,
		structural.FieldOf[bool]("Extended"),
		structural.FieldOf[bool]("Literal"),
		structural.FieldOf[bool]("UnsetEmpty"),
		structural.FieldOf[bool]("UnknownUnset"),
		structural.FieldOf[bool]("NoUTFCheck"),
	)
}

func recvBaseTypeName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return recvBaseTypeName(e.X)
	case *ast.IndexExpr:
		return recvBaseTypeName(e.X)
	case *ast.IndexListExpr:
		return recvBaseTypeName(e.X)
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return e.Sel.Name
	default:
		return ""
	}
}

func TestExportedPackageSurfaceAllowlist(t *testing.T) {
	structural.ExportedData[pcre.CompilePolicyLimits](t,
		structural.FieldOf[pcre.Limit[uint64]]("MaxWork"),
		structural.FieldOf[pcre.Limit[uint64]]("MaxMemoryBytes"),
		structural.FieldOf[pcre.Limit[uint32]]("MaxParensNest"),
	)
	structural.ExportedData[pcre.ExecPolicyLimits](t,
		structural.FieldOf[pcre.Limit[uint64]]("MaxWork"),
		structural.FieldOf[pcre.Limit[uint64]]("MaxDepth"),
		structural.FieldOf[pcre.Limit[uint64]]("MaxMemoryBytes"),
	)
	structural.ExportedData[pcre.CharProps](t,
		structural.FieldOf[bool]("Space"),
		structural.FieldOf[bool]("XDigit"),
		structural.FieldOf[bool]("Digit"),
		structural.FieldOf[bool]("Upper"),
		structural.FieldOf[bool]("Lower"),
		structural.FieldOf[bool]("Word"),
		structural.FieldOf[bool]("Graph"),
		structural.FieldOf[bool]("Print"),
		structural.FieldOf[bool]("Punct"),
		structural.FieldOf[bool]("Cntrl"),
	)
	structural.ExportedData[pcre.TableSpec](t,
		structural.FieldOf[[256]byte]("Lower"),
		structural.FieldOf[[256]byte]("Upper"),
		structural.FieldOf[[256]pcre.CharProps]("Props"),
	)
	structural.ExportedDataWithMethods[pcre.Span](t, []structural.Field{
		structural.FieldOf[int]("Start"),
		structural.FieldOf[int]("End"),
	},
		structural.ValueMethodOf[func() bool]("IsSet"),
		structural.ValueMethodOf[func() int]("Len"),
		structural.ValueMethodOf[func(string) (string, bool)]("SliceString"),
		structural.ValueMethodOf[func([]byte) ([]byte, bool)]("SliceBytes"),
	)
	structural.ExportedData[pcre.StudyInfo](t,
		structural.FieldOf[bool]("Studied"),
		structural.FieldOf[int]("MinMatchLen"),
		structural.FieldOf[bool]("IsAnchored"),
		structural.FieldOf[bool]("IsPureLiteral"),
		structural.FieldOf[[]byte]("LiteralPrefix"),
		structural.FieldOf[[]byte]("LiteralSubstr"),
		structural.FieldOf[int]("LiteralSubstrMinOffset"),
		structural.FieldOf[pcre.OptInt]("LiteralSubstrMaxOffset"),
		structural.FieldOf[[]byte]("ASCIIFoldedPrefix"),
		structural.FieldOf[[]byte]("ASCIIFoldedSubstr"),
		structural.FieldOf[int]("ASCIIFoldedSubstrMinOffset"),
		structural.FieldOf[pcre.OptInt]("ASCIIFoldedSubstrMaxOffset"),
		structural.FieldOf[[][]byte]("RequiredAnyOf"),
		structural.FieldOf[bool]("RequiredAnyOfASCIIFolded"),
	)

	allowedTypes := map[string]bool{
		"AnchoredByteDFA": true, "BSRMode": true, "CalloutAction": true, "CalloutError": true, "CalloutHandler": true,
		"CalloutSnapshot": true, "CalloutView": true, "CharProps": true, "CompileConfig": true,
		"CompileError": true, "CompileErrorCode": true, "CompilePolicy": true,
		"CompilePolicyLimits": true, "ConfigError": true, "ConfigErrorKind": true, "ConvertConfig": true,
		"ConvertMode": true, "DFAMatchConfig": true,
		"DFAMatchResult": true, "DFAPartialMatchConfig": true, "DFAPartialMatchResult": true, "DFAWorkspace": true,
		"EffectiveOptions": true, "ExecPolicy": true, "ExecPolicyLimits": true, "ExpandConfig": true,
		"GlobEscape": true, "Iterator": true, "Limit": true,
		"LimitError": true, "LimitKind": true, "Match": true, "MatchConfig": true,
		"MatchSpanError": true, "Matcher": true, "NewlineMode": true, "OperationPhase": true,
		"OptInt": true, "OptUint32": true, "PartialMatchConfig": true, "PartialMatchOutcome": true,
		"PartialMatchResult": true, "PartialMode": true, "Pattern": true, "PatternLimits": true,
		"PatternRuntimeError": true, "PatternRuntimeErrorKind": true, "ReplacementError": true, "ReplacementErrorKind": true,
		"Span": true, "StudyInfo": true, "SubstituteCalloutAction": true, "SubstituteCalloutHandler": true, "SubstituteCalloutView": true,
		"SubstituteConfig": true, "SubstituteFuncConfig": true, "TableSpec": true, "Tables": true,
	}
	allowedFieldStructs := map[string]bool{
		"CalloutError": true, "CharProps": true, "CompileConfig": true, "CompileError": true,
		"CompilePolicyLimits": true, "ConfigError": true, "ConvertConfig": true, "DFAMatchConfig": true,
		"DFAPartialMatchConfig": true, "EffectiveOptions": true, "ExecPolicyLimits": true, "ExpandConfig": true,
		"LimitError": true, "MatchConfig": true, "MatchSpanError": true, "PartialMatchConfig": true,
		"PatternRuntimeError": true, "ReplacementError": true, "Span": true, "StudyInfo": true, "SubstituteConfig": true,
		"SubstituteFuncConfig": true, "TableSpec": true,
	}
	allowedVars := map[string]bool{
		"ErrCalloutAbort": true, "ErrCompile": true, "ErrInvalidConfig": true, "ErrLimitExceeded": true,
		"ErrMatchSpan": true, "ErrPatternRuntime": true, "ErrReplacement": true,
	}
	allowedFuncs := map[string]bool{
		"BoundedLimit": true, "CalloutAbort": true, "CalloutAbortError": true, "CalloutFail": true, "CalloutPass": true,
		"Compile": true, "CompileBytes": true,
		"ConvertPattern": true, "ConvertPatternBytes": true, "DefaultCompilePolicy": true, "DefaultExecPolicy": true,
		"DefaultGlobEscape": true, "DefaultTableSpec": true, "DefaultTables": true, "GlobEscapeByte": true,
		"NewCompilePolicy": true, "NewDFAWorkspace": true, "NewExecPolicy": true, "NewSpan": true,
		"NewTables": true, "NoGlobEscape": true, "NoInt": true, "NoUint32": true,
		"QuoteMeta": true, "QuoteMetaBytes": true, "SomeInt": true, "SomeUint32": true,
		"UnlimitedCompilePolicy": true, "UnlimitedExecPolicy": true, "UnlimitedLimit": true, "UnsetSpan": true,
	}
	allowedMethods := map[string]bool{
		"AnchoredByteDFA.IsAccept": true, "AnchoredByteDFA.IsDead": true,
		"AnchoredByteDFA.Matches": true, "AnchoredByteDFA.MatchesString": true,
		"AnchoredByteDFA.Root": true, "AnchoredByteDFA.SeekGE": true,
		"AnchoredByteDFA.StateCount": true, "AnchoredByteDFA.Step": true,
		"BSRMode.String":          true,
		"CalloutAction.AbortCode": true, "CalloutAction.AbortError": true, "CalloutAction.IsFail": true, "CalloutAction.IsPass": true, "CalloutAction.String": true,
		"CalloutError.Error": true, "CalloutError.Is": true, "CalloutError.Unwrap": true,
		"CalloutSnapshot.BacktrackOccurred": true, "CalloutSnapshot.CalloutNumber": true, "CalloutSnapshot.CalloutString": true,
		"CalloutSnapshot.CalloutStringBytes": true, "CalloutSnapshot.CalloutStringOffset": true, "CalloutSnapshot.Capture": true,
		"CalloutSnapshot.CaptureLast": true, "CalloutSnapshot.CaptureTop": true, "CalloutSnapshot.Captures": true,
		"CalloutSnapshot.CurrentPosition": true, "CalloutSnapshot.Mark": true,
		"CalloutSnapshot.MarkBytes": true, "CalloutSnapshot.NeverBacktrack": true, "CalloutSnapshot.NextItemLength": true,
		"CalloutSnapshot.PatternPosition": true, "CalloutSnapshot.StartMatch": true, "CalloutSnapshot.StartMatchChanged": true,
		"CalloutView.BacktrackOccurred": true, "CalloutView.CalloutNumber": true, "CalloutView.CalloutString": true,
		"CalloutView.CalloutStringBytes": true, "CalloutView.CalloutStringOffset": true, "CalloutView.Capture": true,
		"CalloutView.CaptureLast": true, "CalloutView.CaptureTop": true, "CalloutView.Captures": true,
		"CalloutView.CurrentPosition": true, "CalloutView.Mark": true,
		"CalloutView.MarkBytes": true, "CalloutView.NeverBacktrack": true, "CalloutView.NextItemLength": true,
		"CalloutView.PatternPosition": true, "CalloutView.Snapshot": true, "CalloutView.StartMatch": true,
		"CalloutView.StartMatchChanged": true,
		"CompileError.Error":            true, "CompileError.Is": true, "CompileError.Unwrap": true,
		"CompileErrorCode.String":     true,
		"CompilePolicy.IsInitialized": true, "CompilePolicy.Limits": true,
		"ConfigError.Error": true, "ConfigError.Is": true, "ConfigError.Unwrap": true,
		"ConfigErrorKind.String": true,
		"ConvertMode.String":     true,
		"DFAMatchResult.At":      true, "DFAMatchResult.Bytes": true, "DFAMatchResult.CopiedSubject": true,
		"DFAMatchResult.CopiedSubjectString": true, "DFAMatchResult.Count": true, "DFAMatchResult.LeftCharOffset": true,
		"DFAMatchResult.Overflow": true, "DFAMatchResult.RightCharOffset": true, "DFAMatchResult.Span": true,
		"DFAMatchResult.SpanBytes": true, "DFAMatchResult.SpanString": true,
		"DFAMatchResult.Spans": true, "DFAMatchResult.StartCharOffset": true, "DFAMatchResult.Text": true,
		"DFAPartialMatchResult.CopiedSubject": true, "DFAPartialMatchResult.CopiedSubjectString": true,
		"DFAPartialMatchResult.LeftCharOffset": true, "DFAPartialMatchResult.LookbehindOffset": true,
		"DFAPartialMatchResult.Match": true, "DFAPartialMatchResult.Outcome": true, "DFAPartialMatchResult.PartialSpan": true,
		"DFAPartialMatchResult.RightCharOffset": true, "DFAPartialMatchResult.StartCharOffset": true,
		"DFAWorkspace.MaxStates":   true,
		"ExecPolicy.IsInitialized": true, "ExecPolicy.Limits": true,
		"GlobEscape.Byte": true, "GlobEscape.IsCustom": true,
		"Iterator.Close": true, "Iterator.Err": true, "Iterator.Match": true, "Iterator.Next": true,
		"Limit.IsSet": true, "Limit.IsUnlimited": true, "Limit.Max": true,
		"LimitError.Error": true, "LimitError.Is": true, "LimitError.Unwrap": true,
		"LimitKind.String": true,
		"Match.Bytes":      true, "Match.CopiedSubject": true, "Match.CopiedSubjectString": true, "Match.Group": true,
		"Match.GroupByName": true, "Match.GroupByNameBytes": true, "Match.GroupByNameString": true, "Match.GroupBytes": true,
		"Match.GroupCount": true, "Match.GroupString": true, "Match.Groups": true, "Match.GroupsByName": true,
		"Match.Mark": true, "Match.MarkBytes": true, "Match.Pattern": true, "Match.Span": true,
		"Match.StartChar": true, "Match.Text": true,
		"MatchSpanError.Error": true, "MatchSpanError.Is": true, "MatchSpanError.Unwrap": true,
		"Matcher.Find": true, "Matcher.FindBytes": true, "Matcher.Matches": true,
		"Matcher.MatchesBytes": true, "Matcher.Pattern": true,
		"NewlineMode.String":    true,
		"OperationPhase.String": true,
		"OptInt.Get":            true, "OptInt.IsSet": true, "OptInt.ValueOr": true,
		"OptUint32.Get": true, "OptUint32.IsSet": true, "OptUint32.ValueOr": true,
		"PartialMatchOutcome.String":       true,
		"PartialMatchResult.CopiedSubject": true, "PartialMatchResult.CopiedSubjectString": true,
		"PartialMatchResult.LookbehindOffset": true, "PartialMatchResult.Match": true,
		"PartialMatchResult.Outcome": true, "PartialMatchResult.PartialSpan": true,
		"PartialMode.String": true,
		"Pattern.All":        true, "Pattern.AllBytes": true, "Pattern.CaptureCount": true,
		"Pattern.CompileAnchoredByteDFA": true,
		"Pattern.DFAMatch":               true, "Pattern.DFAMatchBytes": true, "Pattern.DFAPartialMatch": true, "Pattern.DFAPartialMatchBytes": true,
		"Pattern.EffectiveBSR":     true,
		"Pattern.EffectiveNewline": true, "Pattern.EffectiveOptions": true,
		"Pattern.Expand": true, "Pattern.ExpandBytes": true, "Pattern.Find": true,
		"Pattern.FindAll": true, "Pattern.FindAllBytes": true, "Pattern.FindBytes": true,
		"Pattern.FindIter": true, "Pattern.FindIterBytes": true, "Pattern.FindPartial": true, "Pattern.FindPartialBytes": true,
		"Pattern.GroupNames": true, "Pattern.GroupNumbers": true, "Pattern.Matches": true, "Pattern.MatchesBytes": true,
		"Pattern.MaxLookbehind": true, "Pattern.MinMatchLength": true, "Pattern.NewMatcher": true, "Pattern.PatternLimits": true,
		"Pattern.Split": true, "Pattern.SplitBytes": true, "Pattern.StudyInfo": true, "Pattern.Substitute": true, "Pattern.SubstituteBytes": true,
		"Pattern.SubstituteFunc": true, "Pattern.SubstituteFuncBytes": true, "Pattern.Tables": true,
		"PatternLimits.DepthLimit": true, "PatternLimits.HeapLimitKiB": true, "PatternLimits.MatchLimit": true,
		"PatternRuntimeError.Error": true, "PatternRuntimeError.Is": true, "PatternRuntimeError.Unwrap": true,
		"PatternRuntimeErrorKind.String": true,
		"ReplacementError.Error":         true, "ReplacementError.Is": true, "ReplacementError.Unwrap": true,
		"ReplacementErrorKind.String": true,
		"Span.IsSet":                  true, "Span.Len": true, "Span.SliceBytes": true, "Span.SliceString": true,
		"SubstituteCalloutAction.String": true,
		"SubstituteCalloutView.Match":    true, "SubstituteCalloutView.Output": true,
		"SubstituteCalloutView.OutputSpan": true, "SubstituteCalloutView.OutputString": true, "SubstituteCalloutView.SubsCount": true,
		"Tables.FlipCase": true, "Tables.IsASCII": true, "Tables.IsAlnum": true,
		"Tables.IsAlpha": true, "Tables.IsBlank": true, "Tables.IsCntrl": true, "Tables.IsDigit": true,
		"Tables.IsGraph": true, "Tables.IsLower": true, "Tables.IsPrint": true, "Tables.IsPunct": true,
		"Tables.IsSpace": true, "Tables.IsUpper": true, "Tables.IsWord": true, "Tables.IsXDigit": true,
		"Tables.Props": true, "Tables.Spec": true, "Tables.ToLower": true, "Tables.ToUpper": true,
	}
	allowedConsts := map[string]bool{
		"BSRAnyCRLF": true, "BSRDefault": true, "BSRUnicode": true,
		"ConfigErrorForeignMatch": true, "ConfigErrorInvalidOffset": true, "ConfigErrorInvalidOption": true,
		"ConfigErrorInvalidPolicy": true, "ConfigErrorInvalidTables": true, "ConfigErrorInvalidUTF8": true,
		"ConvertModeGlob": true, "ConvertModePosixBasic": true, "ConvertModePosixExtended": true,
		"DefaultCalloutAbortCode": true, "DefaultDFAWorkspaceStates": true,
		"DefaultMaxCompileMemoryBytes": true, "DefaultMaxCompileWork": true,
		"DefaultMaxExecDepth": true, "DefaultMaxExecMemoryBytes": true, "DefaultMaxExecWork": true, "DefaultMaxParensNest": true,
		"CompileErrAlphaAssertionUnknown": true, "CompileErrBackslashCInLookbehind": true, "CompileErrBackslashCRequiresPrintable": true,
		"CompileErrBackslashKInLookaround": true, "CompileErrBackslashNInClass": true, "CompileErrBackslashNURequiresUTF": true,
		"CompileErrBadRelativeReference": true, "CompileErrBadSubpatternReference": true, "CompileErrBadUTF8Pattern": true,
		"CompileErrCalloutBadDelimiter": true, "CompileErrCalloutNoCloseDelimiter": true, "CompileErrCalloutNotAllowed": true,
		"CompileErrCalloutNumberTooBig": true, "CompileErrCharCodeDisallowedInNonUTF": true, "CompileErrCharacterValueTooLarge": true,
		"CompileErrClassInvalidRange": true, "CompileErrClassRangeOrder": true, "CompileErrClosingParenthesisExpected": true,
		"CompileErrConditionAssertionExpected": true, "CompileErrConditionSyntaxError": true, "CompileErrConvertSyntax": true,
		"CompileErrDifferentNamesSameNumber": true, "CompileErrDigitsMissingInXBrace": true, "CompileErrDuplicateSubpatternName": true,
		"CompileErrEClassEmptyExpression": true, "CompileErrEClassExpectedOperand": true, "CompileErrEClassInvalidOperator": true,
		"CompileErrEClassMissingClosingBracket": true, "CompileErrEClassMissingClosingParen": true, "CompileErrEClassNestTooDeep": true,
		"CompileErrEClassPrecedenceAmbiguous": true, "CompileErrEClassUnexpectedChar": true, "CompileErrEClassUnexpectedExpression": true,
		"CompileErrEClassUnexpectedOperator": true, "CompileErrEndBackslash": true, "CompileErrEndBackslashC": true,
		"CompileErrEscapeInvalidInClass": true, "CompileErrEscapeInvalidInVerb": true, "CompileErrExpectedCaptureGroup": true,
		"CompileErrGroupNameStartsWithDigit": true, "CompileErrHyphenAfterCaretInOptions": true, "CompileErrInternalUnexpectedRepeat": true,
		"CompileErrInvalidAfterParensQuery": true, "CompileErrInvalidOctalEscape": true, "CompileErrLookbehindNotFixedLength": true,
		"CompileErrLookbehindTooComplicated": true, "CompileErrLookbehindTooLong": true, "CompileErrMalformedUnicodeProperty": true,
		"CompileErrMarkMissingArgument": true, "CompileErrMissingBraceAfterO": true, "CompileErrMissingClosingParenthesis": true,
		"CompileErrMissingCommentClosing": true, "CompileErrMissingConditionClosing": true, "CompileErrMissingGOpenBrace": true,
		"CompileErrMissingGroupNameStart": true, "CompileErrMissingKDelimiter": true, "CompileErrMissingNameTerminator": true,
		"CompileErrMissingNumberTerminator": true, "CompileErrMissingOpeningParenthesis": true, "CompileErrMissingSquareBracket": true,
		"CompileErrNameTooLongInMarkOrVerb": true, "CompileErrNoBs0": true, "CompileErrNonHexCharacterInXBrace": true,
		"CompileErrOctalByteTooBig": true, "CompileErrPOSIXClassNotInClass": true, "CompileErrPOSIXNoSupportCollation": true,
		"CompileErrParensQueryRMissingClosing": true, "CompileErrParenthesesNestedTooDeeply": true, "CompileErrPatternStringTooLong": true,
		"CompileErrPatternTooLarge": true, "CompileErrPythonOctalTooBig": true, "CompileErrQuantifierInvalid": true,
		"CompileErrQuantifierOutOfOrder": true, "CompileErrQuantifierTooBig": true, "CompileErrSubpatternNameExpected": true,
		"CompileErrSubpatternNameTooLong": true, "CompileErrSubpatternNumberTooBig": true, "CompileErrSubroutineMustBeSingle": true,
		"CompileErrTooManyCapturingGroups": true, "CompileErrTooManyConditionBranches": true, "CompileErrTooManyNamedSubpatterns": true,
		"CompileErrTurkishCasingAndCaselessRestrictConflict": true, "CompileErrTurkishCasingNotSupportedIn8BitNonUTF": true,
		"CompileErrTurkishCasingRequiresUTFOrUCP": true, "CompileErrUCPOptionNotAllowed": true, "CompileErrUTFOptionNotAllowed": true,
		"CompileErrUnknownEscape": true, "CompileErrUnknownPOSIXClass": true, "CompileErrUnknownUnicodeProperty": true,
		"CompileErrUnmatchedClosingParenthesis": true, "CompileErrUnsupportedEscapeSequence": true, "CompileErrUsingBackslashCDisabled": true,
		"CompileErrVariableLookbehindTooLong": true, "CompileErrVerbUnknownOrMalformed": true, "CompileErrZeroRelativeReference": true,
		"LimitDepth": true, "LimitMemory": true, "LimitParensNest": true, "LimitWork": true,
		"NewlineAny": true, "NewlineAnyCRLF": true, "NewlineCR": true, "NewlineCRLF": true,
		"NewlineDefault": true, "NewlineLF": true, "NewlineNUL": true,
		"PartialHard": true, "PartialOutcomeComplete": true, "PartialOutcomeNoMatch": true,
		"PartialOutcomePartial": true, "PartialSoft": true,
		"PhaseCompile": true, "PhaseMatch": true, "PhaseSubstitute": true,
		"ReplacementErrorBadEscape": true, "ReplacementErrorMissingBrace": true, "ReplacementErrorSyntax": true,
		"ReplacementErrorUnknownGroup": true, "ReplacementErrorUnsetGroup": true,
		"RuntimeErrorBadBackslashK": true, "RuntimeErrorDFABadRestart": true, "RuntimeErrorDFARecurse": true,
		"RuntimeErrorDFAUCond": true, "RuntimeErrorDFAUInvalidUTF": true, "RuntimeErrorDFAUItem": true,
		"RuntimeErrorDFAWSSize": true, "RuntimeErrorRecurseLoop": true,
		"SubstituteCalloutAccept": true, "SubstituteCalloutSkip": true, "SubstituteCalloutStop": true,
		"TargetPCRE2Version": true, "TargetUnicodeVersion": true,
	}

	rootDir := "../../.."
	entries, err := os.ReadDir(rootDir)
	if err != nil {
		t.Fatalf("read root dir: %v", err)
	}
	fset := token.NewFileSet()
	seenTypes := make(map[string]bool)
	seenVars := make(map[string]bool)
	seenConsts := make(map[string]bool)
	seenFuncs := make(map[string]bool)
	seenMethods := make(map[string]bool)
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".go") || strings.HasSuffix(ent.Name(), "_test.go") {
			continue
		}
		fileAST, err := parser.ParseFile(fset, filepath.Join(rootDir, ent.Name()), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", ent.Name(), err)
		}
		for _, decl := range fileAST.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				if d.Recv == nil || len(d.Recv.List) == 0 {
					seenFuncs[d.Name.Name] = true
					if !allowedFuncs[d.Name.Name] {
						t.Errorf("unexpected exported function %s in %s", d.Name.Name, ent.Name())
					}
					continue
				}
				recvName := recvBaseTypeName(d.Recv.List[0].Type)
				if ast.IsExported(recvName) {
					key := recvName + "." + d.Name.Name
					seenMethods[key] = true
					if !allowedMethods[key] {
						t.Errorf("unexpected exported method %s in %s", key, ent.Name())
					}
				}
			case *ast.GenDecl:
				switch d.Tok {
				case token.TYPE:
					for _, sp := range d.Specs {
						ts := sp.(*ast.TypeSpec)
						if !ts.Name.IsExported() {
							continue
						}
						seenTypes[ts.Name.Name] = true
						if !allowedTypes[ts.Name.Name] {
							t.Errorf("unexpected exported type %s in %s", ts.Name.Name, ent.Name())
						}
						if st, isStruct := ts.Type.(*ast.StructType); isStruct && st.Fields != nil {
							for _, fl := range st.Fields.List {
								if len(fl.Names) == 0 {
									t.Errorf("exported struct %s must not use anonymous field embedding (%s) in %s", ts.Name.Name, recvBaseTypeName(fl.Type), ent.Name())
									continue
								}
								if !allowedFieldStructs[ts.Name.Name] {
									for _, fn := range fl.Names {
										if fn.IsExported() {
											t.Errorf("opaque exported struct %s must not expose field %s in %s", ts.Name.Name, fn.Name, ent.Name())
										}
									}
								}
							}
						}
					}
				case token.VAR:
					for _, sp := range d.Specs {
						vs := sp.(*ast.ValueSpec)
						for _, id := range vs.Names {
							if id.IsExported() {
								seenVars[id.Name] = true
								if !allowedVars[id.Name] {
									t.Errorf("unexpected exported var %s in %s (use const or unexport)", id.Name, ent.Name())
								}
							}
						}
					}
				case token.CONST:
					for _, sp := range d.Specs {
						vs := sp.(*ast.ValueSpec)
						for _, id := range vs.Names {
							if id.IsExported() {
								seenConsts[id.Name] = true
								if !allowedConsts[id.Name] {
									t.Errorf("unexpected exported const %s in %s", id.Name, ent.Name())
								}
							}
						}
					}
				}
			}
		}
	}

	for name := range allowedTypes {
		if !seenTypes[name] {
			t.Errorf("expected exported type %s is missing", name)
		}
	}
	for name := range allowedVars {
		if !seenVars[name] {
			t.Errorf("expected exported sentinel var %s is missing", name)
		}
	}
	for name := range allowedConsts {
		if !seenConsts[name] {
			t.Errorf("expected exported const %s is missing", name)
		}
	}
	for name := range allowedFuncs {
		if !seenFuncs[name] {
			t.Errorf("expected exported function %s is missing", name)
		}
	}
	for name := range allowedMethods {
		if !seenMethods[name] {
			t.Errorf("expected exported method %s is missing", name)
		}
	}
}

func TestNoPatternSerialization(t *testing.T) {
	structural.NoImport(t, "github.com/greatliontech/pcre-go", "encoding/gob", "encoding/json", "encoding/binary")
	structural.FunctionSignature[func(context.Context, pcre.CompilePolicy, string, pcre.CompileConfig) (*pcre.Pattern, error)](t, pcre.Compile)
	structural.FunctionSignature[func(context.Context, pcre.CompilePolicy, []byte, pcre.CompileConfig) (*pcre.Pattern, error)](t, pcre.CompileBytes)

	pt := reflect.TypeFor[*pcre.Pattern]()
	for i := 0; i < pt.NumMethod(); i++ {
		name := pt.Method(i).Name
		switch name {
		case "MarshalBinary", "UnmarshalBinary", "MarshalText", "UnmarshalText", "GobEncode", "GobDecode", "Serialize", "Deserialize":
			t.Fatalf("*pcre.Pattern must not expose serialization method %s", name)
		}
	}
}

func TestExhaustiveUCDRecordsMatchCOracle(t *testing.T) {
	for cp := uint32(0); cp <= ucp.MaxCodePoint; cp++ {
		goRec := ucp.Lookup(rune(cp))
		cRec := pcre2c.LookupUCD(cp)
		if goRec.Script != cRec.Script ||
			goRec.Chartype != cRec.Chartype ||
			goRec.GbProp != cRec.GbProp ||
			goRec.Caseset != cRec.Caseset ||
			goRec.OtherCase != cRec.OtherCase ||
			goRec.ScriptxBidiClass != cRec.ScriptxBidiClass ||
			goRec.Bprops != cRec.Bprops {
			t.Fatalf("UCD record mismatch at U+%04X: Go=%+v, C=%+v", cp, goRec, cRec)
		}
	}
}

func TestJITMatchPartialDoesNotMutatePatternAndNoJITEnforced(t *testing.T) {
	pat, err := pcre2c.Compile([]byte(`(|(?<a>0))\k<a>`), pcre2c.CompileConfig{
		Options: pcre2c.OptAnchored | pcre2c.OptAutoCallout,
	})
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	defer pat.Close()

	if sz := pat.JITSize(); sz != 0 {
		t.Fatalf("fresh pattern JITSize = %d, want 0", sz)
	}

	jitRes, ok := pat.JITMatchPartial([]byte("0"), pcre2c.MatchConfig{
		StartOffset:    1,
		Options:        pcre2c.OptPartialHard,
		RecordCallouts: true,
	})
	if !ok || !jitRes.Partial || jitRes.CalloutCount != 5 {
		t.Fatalf("JITMatchPartial = (ok=%v, partial=%v, count=%d), want (true, true, 5)", ok, jitRes.Partial, jitRes.CalloutCount)
	}
	if sz := pat.JITSize(); sz != 0 {
		t.Fatalf("JITMatchPartial mutated shared pattern: JITSize = %d, want 0", sz)
	}

	// Explicitly JIT-compiling pat must still leave interpreter methods on the
	// non-JIT interpreter path (which sets StartMatchChanged on callout 0, while
	// PCRE2 JIT leaves callout flags zeroed).
	if err := pat.JITCompile(); err != nil {
		t.Fatalf("JITCompile failed: %v", err)
	}
	if sz := pat.JITSize(); sz == 0 {
		t.Fatalf("JITSize after JITCompile = 0, want > 0")
	}

	mAll, err := pat.MatchAll([]byte("00"), pcre2c.MatchConfig{RecordCallouts: true})
	if err != nil || len(mAll) != 1 {
		t.Fatalf("MatchAll after JITCompile = (len=%d, err=%v), want (1, nil)", len(mAll), err)
	}
	if len(mAll[0].Callouts) == 0 || !mAll[0].Callouts[0].StartMatchChanged {
		t.Fatalf("MatchAll after JITCompile lost interpreter callout flags (ran JIT?): %+v", mAll[0].Callouts)
	}

	subPat, err := pcre2c.Compile([]byte(`a`), pcre2c.CompileConfig{Options: pcre2c.OptAutoCallout})
	if err != nil {
		t.Fatalf("Compile(a) failed: %v", err)
	}
	defer subPat.Close()
	if err := subPat.JITCompile(); err != nil {
		t.Fatalf("subPat.JITCompile failed: %v", err)
	}
	subAll, err := subPat.MatchAll([]byte("aa"), pcre2c.MatchConfig{RecordCallouts: true})
	if err != nil || len(subAll) != 2 {
		t.Fatalf("subPat.MatchAll after JITCompile = (len=%d, err=%v), want (2, nil)", len(subAll), err)
	}
	for i, m := range subAll {
		if len(m.Callouts) == 0 || !m.Callouts[0].StartMatchChanged {
			t.Fatalf("subPat.MatchAll[%d] after JITCompile lost interpreter callout flags (ran JIT?): %+v", i, m.Callouts)
		}
	}

	// JITMatchPartial must return ok=false when PCRE2 falls back to the C
	// interpreter (e.g., (*NO_JIT) directive or match-time OptAnchored).
	noJITPat, err := pcre2c.Compile([]byte(`(*NO_JIT)(|(?<a>0))\k<a>`), pcre2c.CompileConfig{
		Options: pcre2c.OptAnchored | pcre2c.OptAutoCallout,
	})
	if err != nil {
		t.Fatalf("Compile((*NO_JIT)) failed: %v", err)
	}
	defer noJITPat.Close()
	if _, ok := noJITPat.JITMatchPartial([]byte("0"), pcre2c.MatchConfig{StartOffset: 1, Options: pcre2c.OptPartialHard}); ok {
		t.Fatalf("JITMatchPartial returned ok=true for (*NO_JIT) pattern")
	}
	if _, ok := pat.JITMatchPartial([]byte("0"), pcre2c.MatchConfig{StartOffset: 1, Options: pcre2c.OptPartialHard | pcre2c.OptAnchored}); ok {
		t.Fatalf("JITMatchPartial returned ok=true when match-time OptAnchored forced interpreter fallback")
	}
	// Early pcre2_match_8 validation failure immediately after a successful JIT
	// match (recycling the freed match_data block) must see reset matchedby and
	// return ok=false rather than reading stale PCRE2_MATCHEDBY_JIT.
	for i := 0; i < 4; i++ {
		if res, ok := pat.JITMatchPartial([]byte("0"), pcre2c.MatchConfig{StartOffset: 1, Options: pcre2c.OptPartialHard}); !ok || !res.Partial {
			t.Fatalf("iter %d: expected JITMatchPartial success, got (ok=%v, partial=%v)", i, ok, res.Partial)
		}
		if res, ok := pat.JITMatchPartial([]byte("0"), pcre2c.MatchConfig{StartOffset: 99, Options: pcre2c.OptPartialHard}); ok {
			t.Fatalf("iter %d: JITMatchPartial returned ok=true (err=%d) on early BADOFFSET error after tcache reuse", i, res.ErrorCode)
		}
	}
	subRes := subPat.Substitute([]byte("aa"), []byte("b"), pcre2c.SubstituteConfig{
		MatchConfig: pcre2c.MatchConfig{Options: pcre2c.OptSubstituteGlobal},
	})
	if subRes.ErrorCode != 0 || string(subRes.Output) != "bb" {
		t.Fatalf("Substitute after JITCompile = (%q, err=%d), want (\"bb\", 0)", subRes.Output, subRes.ErrorCode)
	}
	subMatchedRes := subPat.Substitute([]byte("aa"), []byte("b"), pcre2c.SubstituteConfig{
		MatchConfig: pcre2c.MatchConfig{Options: pcre2c.OptSubstituteMatched},
	})
	if subMatchedRes.ErrorCode != 0 || string(subMatchedRes.Output) != "ba" {
		t.Fatalf("Substitute(Matched) after JITCompile = (%q, err=%d), want (\"ba\", 0)", subMatchedRes.Output, subMatchedRes.ErrorCode)
	}
	subPerMatchRes := subPat.SubstitutePerMatch([]byte("aa"), []byte(`\Q$0`), pcre2c.SubstituteConfig{
		MatchConfig: pcre2c.MatchConfig{Options: pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended},
	})
	if subPerMatchRes.ErrorCode != 0 || string(subPerMatchRes.Output) != "$0$0" {
		t.Fatalf("SubstitutePerMatch after JITCompile = (%q, err=%d), want (\"$0$0\", 0)", subPerMatchRes.Output, subPerMatchRes.ErrorCode)
	}

	// Behavioral proof that Substitute and SubstitutePerMatch run the C interpreter
	// (PCRE2_NO_JIT) rather than JIT: interpreter enforces HeapLimit=0 at entry
	// (ErrorHeapLimit), whereas PCRE2 JIT ignores HeapLimit and succeeds.
	subHeapRes := subPat.Substitute([]byte("aa"), []byte("b"), pcre2c.SubstituteConfig{
		MatchConfig: pcre2c.MatchConfig{Options: pcre2c.OptSubstituteGlobal, HasHeapLimit: true, HeapLimit: 0},
	})
	if subHeapRes.ErrorCode != pcre2c.ErrorHeapLimit {
		t.Fatalf("Substitute(HeapLimit=0) after JITCompile err = %d, want ErrorHeapLimit (%d) (ran JIT?)", subHeapRes.ErrorCode, pcre2c.ErrorHeapLimit)
	}
	subPerMatchHeapRes := subPat.SubstitutePerMatch([]byte("aa"), []byte(`\Q$0`), pcre2c.SubstituteConfig{
		MatchConfig: pcre2c.MatchConfig{Options: pcre2c.OptSubstituteGlobal | pcre2c.OptSubstituteExtended, HasHeapLimit: true, HeapLimit: 0},
	})
	if subPerMatchHeapRes.ErrorCode != pcre2c.ErrorHeapLimit {
		t.Fatalf("SubstitutePerMatch(HeapLimit=0) after JITCompile err = %d, want ErrorHeapLimit (%d) (ran JIT?)", subPerMatchHeapRes.ErrorCode, pcre2c.ErrorHeapLimit)
	}
}

func TestRepeatedJITUTFValidationAndMatchAllRepeated(t *testing.T) {
	utfPat, err := pcre2c.Compile([]byte(`\p{Lu}\p{Ll}+`), pcre2c.CompileConfig{
		Options: pcre2c.OptUTF | pcre2c.OptUCP,
	})
	if err != nil {
		t.Fatalf("Compile(utfPat) failed: %v", err)
	}
	defer utfPat.Close()
	if err := utfPat.JITCompile(); err != nil {
		t.Fatalf("JITCompile(utfPat) failed: %v", err)
	}

	validSubj := []byte("Привет мир Αθήνα")
	if rc := utfPat.MatchRepeatedJITC(validSubj, pcre2c.MatchConfig{}, 3); rc <= 0 {
		t.Fatalf("MatchRepeatedJITC(valid, checked) = %d, want > 0", rc)
	}
	if rc := utfPat.MatchRepeatedJITC(validSubj, pcre2c.MatchConfig{Options: pcre2c.OptNoUTFCheck}, 3); rc <= 0 {
		t.Fatalf("MatchRepeatedJITC(valid, NoUTFCheck) = %d, want > 0", rc)
	}
	// Negative control: invalid UTF-8 must be rejected when OptNoUTFCheck is unset.
	invalidSubj := []byte{0xff, 'A', 'b'}
	if rc := utfPat.MatchRepeatedJITC(invalidSubj, pcre2c.MatchConfig{}, 2); rc >= 0 || rc == pcre2c.ErrorNoMatch {
		t.Fatalf("MatchRepeatedJITC(invalid UTF-8, checked) = %d, want UTF error < -1", rc)
	}
	if rc := utfPat.MatchAllRepeatedC(validSubj, pcre2c.MatchConfig{}, 2); rc != 2 {
		t.Fatalf("MatchAllRepeatedC(utf) = %d, want 2", rc)
	}
	if rc := utfPat.MatchAllRepeatedJITC(validSubj, pcre2c.MatchConfig{}, 2); rc != 2 {
		t.Fatalf("MatchAllRepeatedJITC(utf, checked) = %d, want 2", rc)
	}
	if rc := utfPat.MatchAllRepeatedJITC(invalidSubj, pcre2c.MatchConfig{}, 2); rc >= 0 || rc == pcre2c.ErrorNoMatch {
		t.Fatalf("MatchAllRepeatedJITC(invalid UTF-8, checked) = %d, want UTF error < -1", rc)
	}

	// Non-UTF multi-match including empty-match advancement via pcre2_next_match_8.
	kvPat, err := pcre2c.Compile([]byte(`^|([a-z]+)=([0-9]+)`), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(kvPat) failed: %v", err)
	}
	defer kvPat.Close()
	if err := kvPat.JITCompile(); err != nil {
		t.Fatalf("JITCompile(kvPat) failed: %v", err)
	}
	kvSubj := []byte("a=1 b=2 c=3")
	if rc := kvPat.MatchAllRepeatedC(kvSubj, pcre2c.MatchConfig{}, 3); rc != 4 {
		t.Fatalf("MatchAllRepeatedC(kv) = %d, want 4", rc)
	}
	if rc := kvPat.MatchAllRepeatedJITC(kvSubj, pcre2c.MatchConfig{}, 3); rc != 4 {
		t.Fatalf("MatchAllRepeatedJITC(kv) = %d, want 4", rc)
	}

	// Uncompiled JIT pattern must fail cleanly rather than falling back to interpreter.
	noJIT, err := pcre2c.Compile([]byte(`abc`), pcre2c.CompileConfig{Options: pcre2c.OptUTF})
	if err != nil {
		t.Fatalf("Compile(noJIT) failed: %v", err)
	}
	defer noJIT.Close()
	if rc := noJIT.MatchRepeatedJITC([]byte("abc"), pcre2c.MatchConfig{}, 1); rc >= 0 {
		t.Fatalf("MatchRepeatedJITC without JITCompile = %d, want negative error", rc)
	}
	if rc := noJIT.MatchAllRepeatedJITC([]byte("abc"), pcre2c.MatchConfig{}, 1); rc >= 0 {
		t.Fatalf("MatchAllRepeatedJITC without JITCompile = %d, want negative error", rc)
	}

	batch := pcre2c.PackBatch([][]byte{[]byte("a=1"), []byte("nope"), []byte("b=22")})
	if rc := kvPat.MatchBatchRepeatedC(batch, pcre2c.MatchConfig{}, 2); rc != 3 {
		t.Fatalf("MatchBatchRepeatedC = %d, want 3 (all 3 match ^|...)", rc)
	}
	strictKV, err := pcre2c.Compile([]byte(`^[a-z]+=[0-9]+$`), pcre2c.CompileConfig{Options: pcre2c.OptUTF})
	if err != nil {
		t.Fatalf("Compile(strictKV): %v", err)
	}
	defer strictKV.Close()
	if rc := strictKV.MatchBatchRepeatedJITC(batch, pcre2c.MatchConfig{Options: pcre2c.OptNoUTFCheck}, 1); rc >= 0 {
		t.Fatalf("MatchBatchRepeatedJITC without JITCompile = %d, want negative error", rc)
	}
	missBatch := pcre2c.PackBatch([][]byte{[]byte("nope_1"), []byte("nope_2")})
	if rc := strictKV.MatchBatchRepeatedJITC(missBatch, pcre2c.MatchConfig{}, 1); rc >= 0 {
		t.Fatalf("MatchBatchRepeatedJITC(missBatch, checked UTF) without JITCompile = %d, want negative error", rc)
	}
	if err := strictKV.JITCompile(); err != nil {
		t.Fatalf("JITCompile(strictKV): %v", err)
	}
	if rc := strictKV.MatchBatchRepeatedC(batch, pcre2c.MatchConfig{Options: pcre2c.OptNoUTFCheck}, 3); rc != 2 {
		t.Fatalf("MatchBatchRepeatedC(strictKV) = %d, want 2", rc)
	}
	if rc := strictKV.MatchBatchRepeatedJITC(batch, pcre2c.MatchConfig{Options: pcre2c.OptNoUTFCheck}, 3); rc != 2 {
		t.Fatalf("MatchBatchRepeatedJITC(strictKV) = %d, want 2", rc)
	}
	if rc := strictKV.MatchBatchRepeatedJITC(batch, pcre2c.MatchConfig{}, 2); rc != 2 {
		t.Fatalf("MatchBatchRepeatedJITC(strictKV, checked UTF) = %d, want 2", rc)
	}
}

func TestHasStartOptimizeCaseBugClassification(t *testing.T) {
	var nilPat *pcre2c.Pattern
	if nilPat.HasStartOptimizeCaseBug() {
		t.Fatalf("nil Pattern.HasStartOptimizeCaseBug() = true, want false")
	}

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

	cases := []struct {
		name   string
		pat    []byte
		opts   uint32
		tables *[1088]byte
		want   bool
	}{
		{"study_overlap", []byte(`A?(?=A)(?:(?i:a))`), 0, nil, true},
		{"study_overlap_no_start_opt", []byte(`A?(?=A)(?:(?i:a))`), pcre2c.OptNoStartOptimize, nil, false},
		{"study_overlap_verb_no_start_opt", []byte(`(*NO_START_OPT)A?(?=A)(?:(?i:a))`), 0, nil, false},
		{"asserted_overlap_unanchored", []byte(`(?=A)b?(?i:a)`), 0, nil, true},
		{"asserted_overlap_anchored_caret_after_assert", []byte(`(?=A)^(?:(?i:a)|[ab](?i:a))`), 0, nil, true},
		{"asserted_overlap_opt_anchored_minlen2", []byte(`(?=A)(?:(?i:a)|[ab](?i:a))`), pcre2c.OptAnchored, nil, true},
		{"anchored_disjoint_two_char_alt", []byte(`(?=A)^(?C1)(?:(?i:a)b|cd)`), 0, nil, false},
		{"anchored_disjoint_bsk_alt", []byte(`(?=A)^(?:(?i:a)b|c\Kd)`), 0, nil, false},
		{"anchored_disjoint_trailing_char", []byte(`(?=A)^(?:(?i:a)|b)c`), 0, nil, false},
		{"define_group_direct_firstcu", []byte(`(?=(?i:a))(?C1)(?(DEFINE)(?<x>z))A(?i:a)`), 0, nil, false},
		{"empty_zero_quant_group_direct_firstcu", []byte(`(?=(?i:a))(?C1)(?:){0}A`), 0, nil, false},
		{"nonempty_zero_quant_group_two_chars", []byte(`(?=(?i:a))(?C1)(?:z){0}A(?i:a)`), 0, nil, false},
		{"nonempty_zero_quant_group_single_char_overlap", []byte(`(?=(?i:a))(?C1)(?:z){0}A`), 0, nil, true},
		{"erased_zero_quant_char_overlap", []byte(`(?=A)a{0}(?i:a)`), 0, nil, true},
		{"erased_zero_quant_nongroup_before_matching_firstcu", []byte(`(?=A)(?C1)z{0}A(?i:a)`), 0, nil, true},
		{"erased_zero_quant_class_before_matching_firstcu", []byte(`(?=A)[xy]{0}A\K(?i:a)`), 0, nil, true},
		{"erased_zero_quant_in_alt_group_before_matching_firstcu", []byte(`(?=A)(?:z{0}|)A(?i:a)`), 0, nil, true},
		{"direct_firstcu_without_zero_quant_prefix", []byte(`(?=A)(?C1)A(?i:a)`), 0, nil, false},
		{"mixed_caseful_caseless_asserted_firstcu", []byte(`(?=a|(?i)a)(?i:[ab])z`), 0, nil, true},
		{"nested_mixed_asserted_outer_alt_demoted", []byte(`(?:(?=a|(?i)a)(?i:[ab])z|(?=a)cz)`), 0, nil, true},
		{"nested_mixed_asserted_outer_alt_empty_match", []byte(`(?:(?=a|(?i)a)|(?=a))`), 0, nil, true},
		{"nested_mixed_asserted_outer_alt_uncased_digit", []byte(`(?:(?=1|(?i)1)(?C1)[23]|(?=1)(?C1)4)`), 0, nil, true},
		{"caret_before_assert_not_promoted_by_c", []byte(`^(?=A)(?:(?i:a)|[ab](?i:a))`), 0, nil, false},
		{"ucp_8bit_latin1_overlap", []byte(`\xc0?(?=\xc0)(?:(?i:\xe0))`), pcre2c.OptUCP, nil, true},
		{"ucp_8bit_0xff_non_overlap", []byte(`x?(?=x)(?:(?i:\xff))`), pcre2c.OptUCP, nil, false},
		{"custom_0xff_caseless_firstcu", []byte{'(', '?', 'i', ')', 0xFF}, 0, &binDEFF, true},
		{"custom_0xff_caseful_firstcu", []byte{0xFF}, 0, &binDEFF, false},
		{"custom_0xff_caseless_reqcu", []byte{'a', '.', '*', '(', '?', 'i', ':', 0xFF, ')'}, 0, &binDEFF, true},
		{"custom_0xff_direct_0xde_first_caseless_0xff_req", []byte{0xDE, '(', '?', 'C', '1', ')', '(', '?', 'i', ':', 0xFF, ')'}, 0, &binDEFF, true},
		{"custom_0xff_caseful_req_after_opt_caseless", []byte(`a(?C1)(?:(?i:\xff)b)?\xff`), 0, &binDEFF, false},
		{"custom_0xff_caseful_first_after_lookahead", []byte(`(?=(?i:\xff)z|a)(?C1)\xffa`), 0, &binDEFF, false},
		{"custom_0xde_starter_0xff_caseless_req", []byte(`\xde?(?=\xde)(?:(?i:\xff))`), 0, &binDEFF, true},
		{"custom_ascii_utf_start_bits", []byte(`(?i)(?:a0|c1)`), pcre2c.OptUTF, &binASCII, true},
		{"custom_ascii_ucp_start_bits", []byte(`(?i)(?:a0|c1)`), pcre2c.OptUCP, &binASCII, true},
		{"custom_ascii_utf_promote_pair", []byte(`(?i)(?:a0|B1)`), pcre2c.OptUTF, &binASCII, true},
		{"custom_ascii_utf_direct_firstcu_sound_in_c", []byte(`(?i)a0`), pcre2c.OptUTF, &binASCII, false},
		{"ordinary_disjoint_first_req", []byte(`ab`), 0, nil, false},
		{"ordinary_same_first_req_nul_k", []byte("\x00\\K0\x00"), 0, nil, false},
		{"ordinary_direct_first_caseless_req_k", []byte(`a\K0(?i:A)`), 0, nil, false},
		{"ordinary_lookahead_plus_direct_first_anchored", []byte(`(?=(?i:a)b)A\K`), pcre2c.OptAnchored, nil, false},
		{"ordinary_anchored_two_chars", []byte(`^ab`), 0, nil, false},
		{"ordinary_caseless_two_chars", []byte(`(?i)ab`), 0, nil, false},
		{"caseful_same_cleared_by_c", []byte(`A?A`), 0, nil, false},
	}

	for _, tc := range cases {
		cp, err := pcre2c.Compile(tc.pat, pcre2c.CompileConfig{
			Options: tc.opts,
			Tables:  tc.tables,
		})
		if err != nil {
			t.Fatalf("%s: Compile failed: %v", tc.name, err)
		}
		got := cp.HasStartOptimizeCaseBug()
		cloned, clonedOK := cp.CloneWithSoundStartOpt()
		if cloned != nil {
			cloned.Close()
		}
		cp.Close()
		if got != tc.want || clonedOK != tc.want {
			t.Fatalf("%s (%q): HasStartOptimizeCaseBug()=%v CloneWithSoundStartOpt()=%v, want %v", tc.name, tc.pat, got, clonedOK, tc.want)
		}
	}

	// Subslice beginning with a UTF-8 continuation byte (0x8a) preceded by '\n' in
	// the Go backing array must be isolated from pcre2_newline.c:174 BACKCHAR underflow.
	cpInv, err := pcre2c.Compile([]byte(`(?m)^`), pcre2c.CompileConfig{
		Options: pcre2c.OptAnchored | pcre2c.OptEndAnchored | pcre2c.OptMatchInvalidUTF | pcre2c.OptAutoCallout | pcre2c.OptUTF | pcre2c.OptUCP,
		Newline: pcre2c.NewlineAny,
	})
	if err != nil {
		t.Fatalf("Compile(invalid UTF subslice) failed: %v", err)
	}
	defer cpInv.Close()
	backing := []byte("\n\x8a0\x88\x88")
	subslice := backing[1:]
	fresh := append([]byte(nil), subslice...)
	resSub := cpInv.Match(subslice, pcre2c.MatchConfig{Options: pcre2c.OptNotEOL, RecordCallouts: true})
	resFresh := cpInv.Match(fresh, pcre2c.MatchConfig{Options: pcre2c.OptNotEOL, RecordCallouts: true})
	if len(resSub.Callouts) != 2 || len(resFresh.Callouts) != 2 {
		t.Fatalf("subslice vs fresh callouts = (%d, %d), want (2, 2)", len(resSub.Callouts), len(resFresh.Callouts))
	}
}

func TestHasScanSubstringNotEOLBugClassification(t *testing.T) {
	cases := []struct {
		name      string
		pat       []byte
		opts      uint32
		extra     uint32
		wantBug   bool
		wantJIT   bool
		wantClone bool
	}{
		{"no_scs_dollar", []byte(`(a)$`), 0, 0, false, false, false},
		{"scs_without_dollar", []byte(`(a)(*scs:(1)a)`), 0, 0, false, true, false},
		{"scs_inner_dollar_only", []byte(`(..)(*scs:(1)ab$)`), pcre2c.OptMatchInvalidUTF, 0, false, false, false},
		{"scs_outer_singleline_dollar", []byte(`(a)(*scs:(1)a)$`), 0, 0, true, true, true},
		{"scs_extra_match_word", []byte(`(\C)(*scs:(1))`), pcre2c.OptUTF, 0x04, false, true, false},
		{"scs_extra_match_line", []byte(`(\C)(*scs:(1))`), pcre2c.OptUTF, 0x08, true, true, true},
		{"scs_inner_and_outer_singleline_dollar", []byte(`(a)(*scs:(1)a$)$`), 0, 0, true, false, true},
		{"scs_outer_multiline_dollar", []byte(`(?m)(..)(*scs:(1)ab)$`), pcre2c.OptMatchInvalidUTF, 0, true, true, false},
		{"scs_inner_dollar_with_recurse", []byte(`(a)(*scs:(1)a$)(?0)?`), 0, 0, true, false, false},
		{"nested_scs_outer_dollar", []byte(`(ab)(*scs:(1)(*scs:(1)ab))a*$`), 0, 0, true, true, true},
	}
	for _, tc := range cases {
		cp, err := pcre2c.Compile(tc.pat, pcre2c.CompileConfig{
			Options:      tc.opts,
			ExtraOptions: tc.extra,
		})
		if err != nil {
			t.Fatalf("%s: Compile failed: %v", tc.name, err)
		}
		gotBug := cp.HasScanSubstringNotEOLBug()
		gotJIT := cp.CanCrossCheckScanSubstringNotEOLWithJIT()
		cloned, gotClone := cp.CloneWithNotEOLOuterDollarFail()
		if cloned != nil {
			if cloned.HasScanSubstringNotEOLBug() {
				cloned.Close()
				cp.Close()
				t.Fatalf("%s: cloned outer-dollar-fail pattern still reports HasScanSubstringNotEOLBug()", tc.name)
			}
			cloned.Close()
		}
		cp.Close()
		if gotBug != tc.wantBug || gotJIT != tc.wantJIT || gotClone != tc.wantClone {
			t.Fatalf("%s (%q): got (bug=%v, jit=%v, clone=%v), want (%v, %v, %v)",
				tc.name, tc.pat, gotBug, gotJIT, gotClone, tc.wantBug, tc.wantJIT, tc.wantClone)
		}
	}

	// Verify CloneWithNotEOLOuterDollarFail and JITMatchAll reject false outer-$ matches.
	cpOuter, err := pcre2c.Compile([]byte(`(a)(*scs:(1)a$)$`), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(inner+outer $) failed: %v", err)
	}
	defer cpOuter.Close()
	rawRes := cpOuter.Match([]byte("a"), pcre2c.MatchConfig{Options: pcre2c.OptNotEOL})
	if !rawRes.Matched {
		t.Fatalf("expected upstream pcre2_match.c:6463 false positive on raw pattern, got %+v", rawRes)
	}
	repaired, ok := cpOuter.CloneWithNotEOLOuterDollarFail()
	if !ok {
		t.Fatal("CloneWithNotEOLOuterDollarFail returned false")
	}
	defer repaired.Close()
	if repRes := repaired.Match([]byte("a"), pcre2c.MatchConfig{Options: pcre2c.OptNotEOL}); repRes.Matched {
		t.Fatalf("repaired pattern matched with OptNotEOL: %+v", repRes)
	}

	cpInv, err := pcre2c.Compile([]byte(`(?m)(..)(*scs:(1)ab)$`), pcre2c.CompileConfig{Options: pcre2c.OptMatchInvalidUTF})
	if err != nil {
		t.Fatalf("Compile(OptMatchInvalidUTF scs+$) failed: %v", err)
	}
	defer cpInv.Close()
	if rawInv := cpInv.Match([]byte("ab\x80cde"), pcre2c.MatchConfig{}); !rawInv.Matched {
		t.Fatalf("expected upstream pcre2_match.c:6463 false positive on invalid-UTF fragment, got %+v", rawInv)
	}
	jitAll, jitErr, jitOK := cpInv.JITMatchAll([]byte("ab\x80cde\nxx\x80ab"), pcre2c.MatchConfig{})
	if !jitOK || jitErr != nil || len(jitAll) != 1 || jitAll[0].Ovector[0] != (pcre2c.Span{Start: 10, End: 12, Set: true}) {
		t.Fatalf("JITMatchAll = (ok=%v, err=%v, res=%+v), want single terminal match [10,12)", jitOK, jitErr, jitAll)
	}

	// Custom-table pattern closed before CloneWithNotEOLOuterDollarFail() matches must
	// retain its own deep-copied character tables (regression for shallow pcre2_code_copy_8).
	spec := pcre.DefaultTableSpec()
	spec.Lower[0xC0] = 0xE0
	spec.Upper[0xE0] = 0xC0
	spec.Props[0xC0] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Props[0xE0] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}
	customTbl, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables(custom 0xC0/0xE0) failed: %v", err)
	}
	customBin := tablebin.Encode(customTbl)
	cpCustomSCS, err := pcre2c.Compile([]byte("(?i)(?:(\xc0)(*scs:(1)\xe0)$|^\xc0\xe0)"), pcre2c.CompileConfig{
		Tables: &customBin,
	})
	if err != nil {
		t.Fatalf("Compile(custom tables scs+$) failed: %v", err)
	}
	if rawCustom := cpCustomSCS.Match([]byte{0xE0}, pcre2c.MatchConfig{Options: pcre2c.OptNotEOL}); !rawCustom.Matched {
		cpCustomSCS.Close()
		t.Fatalf("expected raw custom-table pattern to hit upstream NOTEOL false positive, got %+v", rawCustom)
	}
	clonedCustomSCS, ok := cpCustomSCS.CloneWithNotEOLOuterDollarFail()
	if !ok {
		cpCustomSCS.Close()
		t.Fatal("CloneWithNotEOLOuterDollarFail(custom tables) returned false")
	}
	defer clonedCustomSCS.Close()
	// Close parent immediately and churn default-table allocations before matching on the clone.
	cpCustomSCS.Close()
	defaultBin := tablebin.Encode(pcre.DefaultTables())
	for range 16 {
		churn, cErr := pcre2c.Compile([]byte("a"), pcre2c.CompileConfig{Tables: &defaultBin})
		if cErr != nil {
			t.Fatalf("churn Compile failed: %v", cErr)
		}
		churn.Close()
	}
	if repSingle := clonedCustomSCS.Match([]byte{0xE0}, pcre2c.MatchConfig{Options: pcre2c.OptNotEOL}); repSingle.Matched {
		t.Fatalf("clonedCustomSCS falsely matched single byte under OptNotEOL: %+v", repSingle)
	}
	repPair := clonedCustomSCS.Match([]byte{0xE0, 0xC0}, pcre2c.MatchConfig{Options: pcre2c.OptNotEOL})
	if !repPair.Matched || repPair.Ovector[0] != (pcre2c.Span{Start: 0, End: 2, Set: true}) {
		t.Fatalf("clonedCustomSCS lost custom 0xC0<->0xE0 table after parent Close(): %+v", repPair)
	}

	// Concurrent JITMatchPartial, JITMatchAll, and CloneWithNotEOLOuterDollarFail on a
	// CloneWithSoundStartOpt() handle (PCRE2_DEREF_TABLES set) must own independent
	// character-table copies rather than racing on a shared non-atomic ref_count.
	cpSoundSCS, err := pcre2c.Compile([]byte(`A?(?=A)(?i:(a)(*scs:(1)a))$`), pcre2c.CompileConfig{})
	if err != nil {
		t.Fatalf("Compile(sound start-opt + scs+$) failed: %v", err)
	}
	defer cpSoundSCS.Close()
	soundSCS, ok := cpSoundSCS.CloneWithSoundStartOpt()
	if !ok {
		t.Fatal("CloneWithSoundStartOpt(A?(?=A)(?i:(a)(*scs:(1)a))$) returned false")
	}
	defer soundSCS.Close()
	var wg sync.WaitGroup
	errCh := make(chan string, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 12 {
				cNotEOL, cOK := soundSCS.CloneWithNotEOLOuterDollarFail()
				if !cOK {
					errCh <- "CloneWithNotEOLOuterDollarFail on soundSCS returned false"
					return
				}
				if m := cNotEOL.Match([]byte("A"), pcre2c.MatchConfig{Options: pcre2c.OptNotEOL}); m.Matched {
					cNotEOL.Close()
					errCh <- "cNotEOL matched under OptNotEOL"
					return
				}
				cNotEOL.Close()

				jPart, jOK := soundSCS.JITMatchPartial([]byte("A"), pcre2c.MatchConfig{Options: pcre2c.OptPartialSoft})
				if !jOK || !jPart.Matched {
					errCh <- "JITMatchPartial on soundSCS did not match \"A\""
					return
				}
				jAll, jErr, jAllOK := soundSCS.JITMatchAll([]byte("A"), pcre2c.MatchConfig{})
				if !jAllOK || jErr != nil || len(jAll) != 1 {
					errCh <- "JITMatchAll on soundSCS failed on \"A\""
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Fatal(msg)
	}
}

func TestSoundAutoPossessOracleRepair(t *testing.T) {
	cases := []struct {
		name      string
		pat       []byte
		opts      uint32
		subj      []byte
		wantBug   bool
		wantMatch bool
		wantEnd   int
	}{
		{
			name:      "ucp_word_mn",
			pat:       []byte(`\w+\p{Mn}`),
			opts:      pcre2c.OptUTF | pcre2c.OptUCP,
			subj:      []byte("a\u0301"),
			wantBug:   true,
			wantMatch: true,
			wantEnd:   3,
		},
		{
			name:      "hiragana_katakana_scx",
			pat:       []byte(`\p{Hiragana}+\p{Katakana}`),
			opts:      pcre2c.OptUTF,
			subj:      []byte("あー"),
			wantBug:   true,
			wantMatch: true,
			wantEnd:   6,
		},
		{
			name:      "space_cf_u180e",
			pat:       []byte(`\s+\p{Cf}`),
			opts:      pcre2c.OptUTF | pcre2c.OptUCP,
			subj:      []byte("\u180e\u180e"),
			wantBug:   true,
			wantMatch: true,
			wantEnd:   6,
		},
		{
			name:      "not_lu_not_ll",
			pat:       []byte(`\P{Lu}+\P{Ll}`),
			opts:      pcre2c.OptUTF,
			subj:      []byte("00"),
			wantBug:   true,
			wantMatch: true,
			wantEnd:   2,
		},
		{
			name:      "sound_letter_digit",
			pat:       []byte(`\p{L}+\p{N}`),
			opts:      pcre2c.OptUTF,
			subj:      []byte("a1"),
			wantBug:   false,
			wantMatch: true,
			wantEnd:   2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp, err := pcre2c.Compile(tc.pat, pcre2c.CompileConfig{Options: tc.opts})
			if err != nil {
				t.Fatalf("Compile failed: %v", err)
			}
			defer cp.Close()
			if !cp.HasAutoPossessBugCandidate() {
				t.Fatalf("HasAutoPossessBugCandidate(%q) = false, want true", tc.pat)
			}
			np, err := pcre2c.Compile(tc.pat, pcre2c.CompileConfig{Options: tc.opts | pcre2c.OptNoAutoPossess})
			if err != nil {
				t.Fatalf("Compile(OptNoAutoPossess) failed: %v", err)
			}
			defer np.Close()
			rep, ok := cp.CloneWithSoundAutoPossess(np)
			if ok != tc.wantBug {
				if rep != nil {
					rep.Close()
				}
				t.Fatalf("CloneWithSoundAutoPossess(%q) ok = %v, want %v", tc.pat, ok, tc.wantBug)
			}
			target := cp
			if ok {
				defer rep.Close()
				target = rep
			}
			res := target.Match(tc.subj, pcre2c.MatchConfig{})
			if res.Matched != tc.wantMatch || (tc.wantMatch && res.Ovector[0].End != tc.wantEnd) {
				t.Fatalf("Match(%q, %q) = (%v, %+v), want (%v, end=%d)", tc.pat, tc.subj, res.Matched, res.Ovector, tc.wantMatch, tc.wantEnd)
			}
		})
	}
}
