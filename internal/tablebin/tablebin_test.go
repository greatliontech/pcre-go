package tablebin_test

import (
	"testing"

	"github.com/greatliontech/pcre-go"
	"github.com/greatliontech/pcre-go/internal/tablebin"
)

func TestEncodeDefaultAndCustomTables(t *testing.T) {
	defBin := tablebin.Encode(pcre.DefaultTables())
	if len(defBin) != tablebin.Size {
		t.Fatalf("len(defBin) = %d, want %d", len(defBin), tablebin.Size)
	}
	if tablebin.Encode(nil) != defBin {
		t.Fatal("tablebin.Encode(nil) != tablebin.Encode(DefaultTables())")
	}
	if tablebin.Encode(&pcre.Tables{}) != defBin {
		t.Fatal("tablebin.Encode(&Tables{}) != tablebin.Encode(DefaultTables())")
	}

	// Verify lcc ('A' -> 'a'), fcc ('A' -> 'a', 'a' -> 'A'), and ctypes ('A' = letter|word, 'a' = lcletter|letter|word).
	if defBin['A'] != 'a' || defBin['a'] != 'a' {
		t.Fatalf("lcc['A'/'a'] = (0x%02x, 0x%02x), want ('a', 'a')", defBin['A'], defBin['a'])
	}
	if defBin[256+'A'] != 'a' || defBin[256+'a'] != 'A' {
		t.Fatalf("fcc['A'/'a'] = (0x%02x, 0x%02x), want ('a', 'A')", defBin[256+'A'], defBin[256+'a'])
	}
	if defBin[832+'A'] != 0x12 || defBin[832+'a'] != 0x16 || defBin[832+'_'] != 0x10 {
		t.Fatalf("ctypes['A'/'a'/'_'] = (0x%02x, 0x%02x, 0x%02x), want (0x12, 0x16, 0x10)",
			defBin[832+'A'], defBin[832+'a'], defBin[832+'_'])
	}

	spec := pcre.DefaultTableSpec()
	spec.Lower[0xC0] = 0xE0
	spec.Upper[0xE0] = 0xC0
	spec.Props[0xC0] = pcre.CharProps{Upper: true, Word: true, Graph: true, Print: true}
	spec.Props[0xE0] = pcre.CharProps{Lower: true, Word: true, Graph: true, Print: true}
	custom, err := pcre.NewTables(spec)
	if err != nil {
		t.Fatalf("NewTables: %v", err)
	}
	customBin := tablebin.Encode(custom)
	if customBin[0xC0] != 0xE0 || customBin[256+0xC0] != 0xE0 || customBin[256+0xE0] != 0xC0 {
		t.Fatalf("custom lcc/fcc mismatch for 0xC0/0xE0")
	}
}
