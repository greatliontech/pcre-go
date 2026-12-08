// Package tablebin encodes [pcre.Tables] values into upstream PCRE2's internal
// 1,088-byte binary character-table layout for the C reference oracle in verify/.
package tablebin

import "github.com/greatliontech/pcre-go"

// Size is the byte length of a PCRE2 8-bit character table (TABLES_LENGTH = 1088).
const Size = 1088

const (
	lccOffset    = 0
	fccOffset    = 256
	cbitsOffset  = 512
	ctypesOffset = 832

	ctypeSpace    = 0x01
	ctypeLetter   = 0x02
	ctypeLcLetter = 0x04
	ctypeDigit    = 0x08
	ctypeWord     = 0x10
)

// Encode serializes t (or pcre.DefaultTables() when t is nil or uninitialized)
// into PCRE2's 1,088-byte lcc/fcc/cbits/ctypes layout for pcre2_set_character_tables().
func Encode(t *pcre.Tables) [Size]byte {
	if t == nil {
		t = pcre.DefaultTables()
	}
	var bin [Size]byte
	for i := range 256 {
		b := byte(i)
		bin[lccOffset+i] = t.ToLower(b)
		bin[fccOffset+i] = t.FlipCase(b)

		p := t.Props(b)
		classes := [10]bool{
			p.Space,
			p.XDigit,
			p.Digit,
			p.Upper,
			p.Lower,
			p.Word,
			p.Graph,
			p.Print,
			p.Punct,
			p.Cntrl,
		}
		for idx, member := range classes {
			if member {
				bin[cbitsOffset+idx*32+(i>>3)] |= byte(1 << (i & 7))
			}
		}

		var ct byte
		if p.Space {
			ct |= ctypeSpace
		}
		if p.Word && !p.Digit && b != '_' {
			ct |= ctypeLetter
		}
		if p.Lower {
			ct |= ctypeLcLetter
		}
		if p.Digit {
			ct |= ctypeDigit
		}
		if p.Word {
			ct |= ctypeWord
		}
		bin[ctypesOffset+i] = ct
	}
	return bin
}
