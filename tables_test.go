package pcre_test

import (
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/quick"

	"github.com/greatliontech/pcre-go"
	"github.com/greatliontech/pcre-go/internal/tablebin"
	"github.com/greatliontech/pcre-go/internal/ucp"
)

func TestTargetMetadataAndPinnedUnicode(t *testing.T) {
	if pcre.TargetPCRE2Version != "10.49" {
		t.Fatalf("TargetPCRE2Version = %q, want %q", pcre.TargetPCRE2Version, "10.49")
	}
	if pcre.TargetUnicodeVersion != "17.0.0" {
		t.Fatalf("TargetUnicodeVersion = %q, want %q", pcre.TargetUnicodeVersion, "17.0.0")
	}
	if pcre.TargetUnicodeVersion != ucp.UnicodeVersion {
		t.Fatalf("TargetUnicodeVersion (%q) != ucp.UnicodeVersion (%q)", pcre.TargetUnicodeVersion, ucp.UnicodeVersion)
	}
	if err := quick.Check(func(raw uint32) bool {
		cp := rune(raw % (ucp.MaxCodePoint + 1))
		rec := ucp.Lookup(cp)
		other := ucp.OtherCase(cp)
		return other >= 0 && other <= ucp.MaxCodePoint && rec.Category() == ucp.Lookup(cp).Category()
	}, nil); err != nil {
		t.Fatalf("PinnedUnicode property failed: %v", err)
	}
}

func checkPureGoModuleDir(root string) (int, error) {
	gomod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return 0, fmt.Errorf("read go.mod: %w", err)
	}
	if strings.Contains(string(gomod), "require") {
		return 0, fmt.Errorf("root go.mod must not have external dependencies:\n%s", gomod)
	}

	goFiles := 0
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() {
			if rel == "verify" || strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			switch strings.ToLower(filepath.Ext(d.Name())) {
			case ".c", ".h", ".s", ".cc", ".cpp", ".cxx", ".syso", ".a", ".o", ".so", ".dylib", ".dll", ".lib":
				return fmt.Errorf("%s is a native/non-Go source or object file; root module must be pure Go", rel)
			}
			return nil
		}
		goFiles++
		f, err := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			pkgPath := strings.Trim(imp.Path.Value, `"`)
			if pkgPath == "C" || pkgPath == "unsafe" {
				return fmt.Errorf("%s imports %q; root module must be pure Go without cgo or unsafe", rel, pkgPath)
			}
		}
		return nil
	})
	if err != nil {
		return goFiles, err
	}
	if goFiles == 0 {
		return 0, errors.New("walked 0 .go files in root module")
	}
	return goFiles, nil
}

func TestPureGoNoCgoOrUnsafe(t *testing.T) {
	goFiles, err := checkPureGoModuleDir(".")
	if err != nil {
		t.Fatalf("checkPureGoModuleDir(\".\") failed: %v", err)
	}
	if goFiles < 20 {
		t.Fatalf("checkPureGoModuleDir(\".\") inspected only %d .go files, want >= 20", goFiles)
	}

	// Negative controls in an isolated temp directory.
	tmp := t.TempDir()
	cleanMod := "module example.com/p\n\ngo 1.24\n"
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(cleanMod), 0o644); err != nil {
		t.Fatal(err)
	}
	// 1. Zero .go files must fail (prevents vacuous SkipDir regressions).
	if _, err := checkPureGoModuleDir(tmp); err == nil {
		t.Fatal("accepted directory with 0 .go files")
	}
	if err := os.WriteFile(filepath.Join(tmp, "p.go"), []byte("package p\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Ignored verify/ and dot-directories do not trigger false positives.
	for _, ignored := range []string{
		filepath.Join(tmp, "verify", "cgo.go"),
		filepath.Join(tmp, ".task", "stray.c"),
	} {
		if err := os.MkdirAll(filepath.Dir(ignored), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ignored, []byte("package v\nimport \"C\"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := checkPureGoModuleDir(tmp); err != nil || got != 1 {
		t.Fatalf("clean fixture = (%d, %v), want (1, nil)", got, err)
	}
	// 2. import "unsafe" rejected.
	badUnsafe := filepath.Join(tmp, "bad_unsafe.go")
	if err := os.WriteFile(badUnsafe, []byte("package p\nimport _ \"unsafe\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := checkPureGoModuleDir(tmp); err == nil {
		t.Fatal("accepted import \"unsafe\"")
	}
	_ = os.Remove(badUnsafe)
	// 3. import "C" rejected.
	badCgo := filepath.Join(tmp, "bad_cgo.go")
	if err := os.WriteFile(badCgo, []byte("package p\nimport \"C\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := checkPureGoModuleDir(tmp); err == nil {
		t.Fatal("accepted import \"C\"")
	}
	_ = os.Remove(badCgo)
	// 4. Native source/archive in root module rejected.
	strayNative := filepath.Join(tmp, "sub", "native.c")
	if err := os.MkdirAll(filepath.Dir(strayNative), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strayNative, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := checkPureGoModuleDir(tmp); err == nil {
		t.Fatal("accepted native .c file in root module")
	}
	_ = os.Remove(strayNative)
	// 5. External dependency in go.mod rejected.
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(cleanMod+"\nrequire example.com/dep v1.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := checkPureGoModuleDir(tmp); err == nil {
		t.Fatal("accepted require directive in root go.mod")
	}
}

func TestDefaultTablesAndDerivedClasses(t *testing.T) {
	dt := pcre.DefaultTables()
	if dt == nil {
		t.Fatal("DefaultTables() returned nil")
	}
	spec := pcre.DefaultTableSpec()
	if dt.Spec() != spec {
		t.Fatal("DefaultTables().Spec() != DefaultTableSpec()")
	}

	// Nil receiver falls back to DefaultTables.
	var nilTables *pcre.Tables
	if nilTables.Spec() != spec {
		t.Fatal("(*Tables)(nil).Spec() != DefaultTableSpec()")
	}
	if tablebin.Encode(nilTables) != tablebin.Encode(dt) {
		t.Fatal("tablebin.Encode((*Tables)(nil)) != tablebin.Encode(DefaultTables())")
	}

	for i := 0; i < 256; i++ {
		b := byte(i)
		wantLower := b
		if b >= 'A' && b <= 'Z' {
			wantLower = b + 32
		}
		wantUpper := b
		if b >= 'a' && b <= 'z' {
			wantUpper = b - 32
		}
		wantFlip := b
		if b >= 'A' && b <= 'Z' {
			wantFlip = b + 32
		} else if b >= 'a' && b <= 'z' {
			wantFlip = b - 32
		}
		if got := dt.ToLower(b); got != wantLower {
			t.Fatalf("ToLower(0x%02x) = 0x%02x, want 0x%02x", b, got, wantLower)
		}
		if got := dt.ToUpper(b); got != wantUpper {
			t.Fatalf("ToUpper(0x%02x) = 0x%02x, want 0x%02x", b, got, wantUpper)
		}
		if got := dt.FlipCase(b); got != wantFlip {
			t.Fatalf("FlipCase(0x%02x) = 0x%02x, want 0x%02x", b, got, wantFlip)
		}

		isAlpha := (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
		isDigit := b >= '0' && b <= '9'
		isAlnum := isAlpha || isDigit
		isBlank := b == ' ' || b == '\t'
		isASCII := b < 0x80

		if got := dt.IsAlpha(b); got != isAlpha {
			t.Fatalf("IsAlpha(0x%02x) = %v, want %v", b, got, isAlpha)
		}
		if got := dt.IsAlnum(b); got != isAlnum {
			t.Fatalf("IsAlnum(0x%02x) = %v, want %v", b, got, isAlnum)
		}
		if got := dt.IsBlank(b); got != isBlank {
			t.Fatalf("IsBlank(0x%02x) = %v, want %v", b, got, isBlank)
		}
		if got := dt.IsASCII(b); got != isASCII {
			t.Fatalf("IsASCII(0x%02x) = %v, want %v", b, got, isASCII)
		}
	}

	if err := quick.Check(func(b byte) bool {
		p := dt.Props(b)
		isAlpha := p.Lower || p.Upper
		isAlnum := p.Lower || p.Upper || p.Digit
		isBlank := b == ' ' || b == '\t'
		isASCII := b < 0x80
		return dt.IsAlpha(b) == isAlpha &&
			dt.IsAlnum(b) == isAlnum &&
			dt.IsBlank(b) == isBlank &&
			dt.IsASCII(b) == isASCII &&
			dt.ToLower(dt.ToUpper(b)) == dt.ToLower(b) &&
			dt.ToUpper(dt.ToLower(b)) == dt.ToUpper(b) &&
			dt.FlipCase(dt.FlipCase(b)) == b
	}, nil); err != nil {
		t.Fatalf("DefaultTables property failed: %v", err)
	}
}

func TestCustomTablesAndValidation(t *testing.T) {
	// Valid custom table: add ISO-8859-1 pair 0xC0 ('À') <-> 0xE0 ('à').
	spec := pcre.DefaultTableSpec()
	spec.Lower[0xC0] = 0xE0
	spec.Upper[0xE0] = 0xC0
	spec.Props[0xC0] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Props[0xE0] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}

	custom, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables(valid ISO-8859-1 pair) failed: %v", err)
	}
	if custom.Spec() != spec {
		t.Fatalf("custom.Spec() did not round-trip modified ISO-8859-1 TableSpec")
	}
	if custom.ToLower(0xC0) != 0xE0 || custom.ToUpper(0xE0) != 0xC0 {
		t.Fatalf("custom case mapping failed: ToLower(0xC0)=0x%02x, ToUpper(0xE0)=0x%02x",
			custom.ToLower(0xC0), custom.ToUpper(0xE0))
	}
	if custom.FlipCase(0xC0) != 0xE0 || custom.FlipCase(0xE0) != 0xC0 {
		t.Fatalf("custom FlipCase failed: FlipCase(0xC0)=0x%02x, FlipCase(0xE0)=0x%02x",
			custom.FlipCase(0xC0), custom.FlipCase(0xE0))
	}
	if !custom.IsAlpha(0xC0) || !custom.IsAlpha(0xE0) || !custom.IsAlnum(0xC0) {
		t.Fatalf("custom 0xC0/0xE0 should be alpha and alnum")
	}

	// Construct a valid TableSpec from scratch without calling DefaultTableSpec(),
	// exercising all 10 fundamental CharProps fields across distinct bytes.
	var scratch pcre.TableSpec
	for i := 0; i < 256; i++ {
		scratch.Lower[i] = byte(i)
		scratch.Upper[i] = byte(i)
	}
	scratch.Props[0x00] = pcre.CharProps{Cntrl: true}
	scratch.Props['\t'] = pcre.CharProps{Space: true, Cntrl: true}
	scratch.Props[' '] = pcre.CharProps{Space: true, Print: true}
	scratch.Props['!'] = pcre.CharProps{Punct: true, Graph: true, Print: true}
	scratch.Props['_'] = pcre.CharProps{Word: true, Punct: true, Graph: true, Print: true}
	scratch.Lower[0xC0] = 0xE0
	scratch.Upper[0xE0] = 0xC0
	scratch.Props[0xC0] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	scratch.Props[0xE0] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}
	scratch.Props['0'] = pcre.CharProps{Digit: true, XDigit: true, Word: true, Graph: true, Print: true}
	scratchTbl, err := pcre.NewTables(scratch)
	if err != nil {
		t.Fatalf("NewTables(from-scratch TableSpec) failed: %v", err)
	}
	if scratchTbl.Spec() != scratch {
		t.Fatalf("scratchTbl.Spec() did not round-trip from-scratch TableSpec")
	}
	if scratchTbl.ToLower(0xC0) != 0xE0 || scratchTbl.ToUpper(0xE0) != 0xC0 || !scratchTbl.IsAlnum('0') {
		t.Fatalf("from-scratch TableSpec unexpected behavior")
	}

	// Invalid cases must return *pcre.ConfigError matching pcre.ErrInvalidConfig.
	invalidCases := []struct {
		name   string
		mutate func(*pcre.TableSpec)
	}{
		{
			name: "both Lower and Upper",
			mutate: func(s *pcre.TableSpec) {
				s.Props['a'].Upper = true
			},
		},
		{
			name: "3-element case chain",
			mutate: func(s *pcre.TableSpec) {
				s.Lower[0xC0] = 0xD0
				s.Upper[0xC0] = 0xE0
				s.Props[0xC0] = pcre.CharProps{Upper: true, Word: true}
			},
		},
		{
			name: "non-reciprocal Lower",
			mutate: func(s *pcre.TableSpec) {
				s.Lower[0xC0] = 0xE0
				s.Props[0xC0] = pcre.CharProps{Upper: true, Word: true}
				s.Props[0xE0] = pcre.CharProps{Lower: true, Word: true}
			},
		},
		{
			name: "non-reciprocal Upper",
			mutate: func(s *pcre.TableSpec) {
				s.Upper[0xE0] = 0xC0
				s.Props[0xC0] = pcre.CharProps{Upper: true, Word: true}
				s.Props[0xE0] = pcre.CharProps{Lower: true, Word: true}
			},
		},
		{
			name: "cross-ASCII Lower",
			mutate: func(s *pcre.TableSpec) {
				s.Lower['A'] = 0xE0
				s.Upper['a'] = 'a'
				s.Upper[0xE0] = 'A'
				s.Props[0xE0] = pcre.CharProps{Lower: true, Word: true}
			},
		},
		{
			name: "cross-ASCII Upper",
			mutate: func(s *pcre.TableSpec) {
				s.Upper['a'] = 0xC0
				s.Lower['A'] = 'A'
				s.Lower[0xC0] = 'a'
				s.Props[0xC0] = pcre.CharProps{Upper: true, Word: true}
			},
		},
		{
			name: "Lower[b] != b without Upper on b",
			mutate: func(s *pcre.TableSpec) {
				s.Props['A'].Upper = false
			},
		},
		{
			name: "Lower[b] != b without Lower on target",
			mutate: func(s *pcre.TableSpec) {
				s.Lower[0xC0] = 0xE0
				s.Upper[0xE0] = 0xC0
				s.Props[0xC0] = pcre.CharProps{Upper: true, Word: true}
				s.Props[0xE0] = pcre.CharProps{Word: true}
			},
		},
		{
			name: "Upper[b] != b without Lower on b",
			mutate: func(s *pcre.TableSpec) {
				s.Props['a'].Lower = false
			},
		},
		{
			name: "Upper[b] != b without Upper on target",
			mutate: func(s *pcre.TableSpec) {
				s.Upper[0xC0] = 0xE0
				s.Lower[0xE0] = 0xC0
				s.Props[0xC0] = pcre.CharProps{Lower: true, Word: true}
				s.Props[0xE0] = pcre.CharProps{Word: true}
			},
		},
		{
			name: "underscore without Word",
			mutate: func(s *pcre.TableSpec) {
				s.Props['_'].Word = false
			},
		},
		{
			name: "underscore with Lower",
			mutate: func(s *pcre.TableSpec) {
				s.Props['_'].Lower = true
			},
		},
		{
			name: "letter without Word",
			mutate: func(s *pcre.TableSpec) {
				s.Props['a'].Word = false
			},
		},
		{
			name: "digit combined with Lower",
			mutate: func(s *pcre.TableSpec) {
				s.Props['0'].Lower = true
			},
		},
		{
			name: "digit without XDigit",
			mutate: func(s *pcre.TableSpec) {
				s.Props['0'].XDigit = false
			},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			s := pcre.DefaultTableSpec()
			tc.mutate(&s)
			got, err := pcre.NewTables(s)
			if err == nil || got != nil {
				t.Fatalf("NewTables(%s) succeeded, want error", tc.name)
			}
			if !errors.Is(err, pcre.ErrInvalidConfig) {
				t.Fatalf("errors.Is(%v, ErrInvalidConfig) = false, want true", err)
			}
			var cfgErr *pcre.ConfigError
			if !errors.As(err, &cfgErr) {
				t.Fatalf("errors.As(%v, *ConfigError) = false, want true", err)
			}
			if cfgErr.Kind != pcre.ConfigErrorInvalidTables {
				t.Fatalf("ConfigError.Kind = %v, want %v", cfgErr.Kind, pcre.ConfigErrorInvalidTables)
			}
			if cfgErr.Error() == "" {
				t.Fatal("ConfigError.Error() is empty")
			}
		})
	}
}

func TestTablesImmutabilityAndConcurrency(t *testing.T) {
	spec := pcre.DefaultTableSpec()
	tbl, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables failed: %v", err)
	}
	origSpec := tbl.Spec()
	origBin := tablebin.Encode(tbl)

	// Mutate caller's spec after NewTables returns.
	spec.Lower['A'] = 'A'
	spec.Upper['a'] = 'a'
	spec.Props['A'] = pcre.CharProps{}
	if tbl.ToLower('A') != 'a' || tbl.ToUpper('a') != 'A' || tbl.Spec() != origSpec || tablebin.Encode(tbl) != origBin {
		t.Fatal("mutating caller TableSpec affected constructed *Tables")
	}

	// Mutate returned Spec() and tablebin.Encode() copies.
	retSpec := tbl.Spec()
	retSpec.Lower['A'] = 'A'
	retBin := tablebin.Encode(tbl)
	retBin[0] = 0xFF
	if tbl.ToLower('A') != 'a' || tbl.Spec() != origSpec || tablebin.Encode(tbl) != origBin {
		t.Fatal("mutating returned Spec() or tablebin.Encode() affected *Tables")
	}

	// Concurrent reads across goroutines under -race.
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 256; i++ {
				b := byte(i)
				_ = tbl.ToLower(b)
				_ = tbl.ToUpper(b)
				_ = tbl.FlipCase(b)
				_ = tbl.Props(b)
				_ = tbl.IsAlpha(b)
				_ = tbl.IsAlnum(b)
				_ = tbl.IsBlank(b)
				_ = tbl.IsASCII(b)
			}
			_ = tbl.Spec()
			_ = tablebin.Encode(tbl)
		}()
	}
	wg.Wait()

	if err := quick.Check(func(b byte, mask byte) bool {
		sp := tbl.Spec()
		sp.Lower[b] ^= mask
		sp.Upper[b] ^= mask
		sp.Props[b].Word = !sp.Props[b].Word
		bin := tablebin.Encode(tbl)
		bin[int(b)] ^= mask
		return tbl.Spec() == origSpec && tablebin.Encode(tbl) == origBin && tbl.ToLower('A') == 'a' && tbl.ToUpper('a') == 'A'
	}, nil); err != nil {
		t.Fatalf("TablesImmutability property failed: %v", err)
	}
}
