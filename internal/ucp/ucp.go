// Package ucp provides Unicode Character Property (UCP) tables and lookup
// operations generated from the pinned PCRE2 10.49 release (Unicode 17.0.0).
//
// Generating these tables directly from PCRE2's UCD records rather than the
// Go runtime's unicode package guarantees identical behavior for \p{...},
// \P{...}, \X extended grapheme clusters, script runs (*sr:...), and caseless
// UTF-8 equivalence sets across all Go toolchain versions.
package ucp

import "math/bits"

//go:generate go run ./gen

const (
	// BlockSize is the two-stage UCD lookup block size (UCD_BLOCK_SIZE).
	BlockSize = 128
	// MaxCodePoint is the maximum valid Unicode code point (MAX_UTF_CODE_POINT).
	MaxCodePoint = 0x10FFFF
	// notAChar separates multi-character caseless equivalence sets in CaselessSets.
	notAChar = 0xFFFFFFFF
	// runeError is U+FFFD, returned on ill-formed UTF-8 byte sequences.
	runeError = '\uFFFD'

	// ScriptXMask extracts the 10-bit script-extension offset from ScriptxBidiClass.
	ScriptXMask = 0x3FF
	// BidiClassShift shifts ScriptxBidiClass to extract the 5-bit bidi class.
	BidiClassShift = 11
	// BPropsMask extracts the 12-bit boolean-property bitmap offset from Bprops.
	BPropsMask = 0xFFF
)

// CaselessSet returns the sorted code-point slice for the multi-character
// caseless equivalence set starting at offset in CaselessSets, or nil when
// offset is out of range or points at a separator slot.
func CaselessSet(offset uint32) []uint32 {
	if offset >= uint32(len(CaselessSets)) {
		return nil
	}
	n := uint32(caselessSetLen[offset])
	if n == 0 {
		return nil
	}
	return CaselessSets[offset : offset+n]
}

// Property type codes matching PCRE2's PT_* constants.
const (
	PTLamp      uint16 = 0
	PTGC        uint16 = 1
	PTPC        uint16 = 2
	PTSC        uint16 = 3
	PTSCX       uint16 = 4
	PTAlnum     uint16 = 5
	PTSpace     uint16 = 6
	PTPXSpace   uint16 = 7
	PTWord      uint16 = 8
	PTClist     uint16 = 9
	PTUCNC      uint16 = 10
	PTBidiCl    uint16 = 11
	PTBool      uint16 = 12
	PTAny       uint16 = 13
	PTPXGraph   uint16 = 14
	PTPXPrint   uint16 = 15
	PTPXPunct   uint16 = 16
	PTPXXDigit  uint16 = 17
	PTNotScript uint16 = 255
)

// Record holds the PCRE2 ucd_record fields for a Unicode code point.
type Record struct {
	Script           uint8
	Chartype         uint8
	GbProp           uint8
	Caseset          uint8
	OtherCase        int32
	ScriptxBidiClass uint16
	Bprops           uint16
}

// Category returns the general category (UcpC..UcpZ) for r.Chartype.
func (r Record) Category() uint8 {
	return GenType[r.Chartype]
}

// ScriptX returns the offset into ScriptSets for r.
func (r Record) ScriptX() uint16 {
	return r.ScriptxBidiClass & ScriptXMask
}

// BidiClass returns the bidi class (UcpBidiAL..UcpBidiWS) for r.
func (r Record) BidiClass() uint8 {
	return uint8(r.ScriptxBidiClass >> BidiClassShift)
}

// BoolPropsOffset returns the offset into BoolPropSets for r.
func (r Record) BoolPropsOffset() uint16 {
	return r.Bprops & BPropsMask
}

// DummyRecord is the fallback UCD record for code points outside 0..0x10FFFF.
var DummyRecord = Record{
	Script:           uint8(UcpUnknown),
	Chartype:         uint8(UcpCn),
	GbProp:           uint8(UcpGbOther),
	Caseset:          0,
	OtherCase:        0,
	ScriptxBidiClass: UcpBidiL << BidiClassShift,
	Bprops:           0,
}

// Lookup returns the PCRE2 UCD record for code point ch.
// Code points outside 0..MaxCodePoint return DummyRecord.
func Lookup(ch rune) Record {
	u := uint32(ch)
	if u > MaxCodePoint {
		return DummyRecord
	}
	idx := Stage2[uint32(Stage1[u>>7])<<7|(u&0x7F)]
	return Records[idx]
}

// OtherCase returns the single-codepoint case partner of ch, or ch itself if none.
func OtherCase(ch rune) rune {
	rec := Lookup(ch)
	if rec.OtherCase == 0 {
		return ch
	}
	return ch + rune(rec.OtherCase)
}

// HasBoolProp reports whether r has boolean property bprop (UcpASCII..UcpXIDStart).
func (r Record) HasBoolProp(bprop uint16) bool {
	if bprop >= UcpBpropCount {
		return false
	}
	off := int(r.BoolPropsOffset()) + int(bprop/32)
	return (BoolPropSets[off] & (uint32(1) << (bprop % 32))) != 0
}

// HasBoolProp reports whether code point ch has boolean property bprop (UcpASCII..UcpXIDStart).
func HasBoolProp(ch rune, bprop uint16) bool {
	return Lookup(ch).HasBoolProp(bprop)
}

// HasScriptX reports whether r belongs to script either as its primary
// Script or in its Script_Extensions bitmap.
func (r Record) HasScriptX(script uint16) bool {
	if script >= UcpScriptCount {
		return false
	}
	if uint16(r.Script) == script {
		return true
	}
	if script >= UcpUnknown {
		return false
	}
	off := int(r.ScriptX()) + int(script/32)
	return (ScriptSets[off] & (uint32(1) << (script % 32))) != 0
}

// HasScriptX reports whether code point ch belongs to script either as its primary
// Script or in its Script_Extensions bitmap.
func HasScriptX(ch rune, script uint16) bool {
	return Lookup(ch).HasScriptX(script)
}

// PropEntry maps a normalized property name to its PCRE2 PT_* type and value.
type PropEntry struct {
	Name  string
	Type  uint16
	Value uint16
}

// ResolveProperty resolves a raw property specification (the content inside \p{...}
// or single-letter \pX) using PCRE2's normalization and prefix rules.
// It returns (ptype, pdata, negated, malformed, unrecognized).
func ResolveProperty(raw string) (ptype uint16, pdata uint16, negated bool, malformed bool, unrecognized bool) {
	// PCRE2's get_ucp (pcre2_compile.c) normalizes into a buffer that permits
	// at most 48 normalized characters before the closing '}'; longer names
	// fail with ERR46 (malformed \P or \p sequence), while an empty normalized
	// name fails table lookup with ERR47 (unknown property).
	var norm [48]byte
	n := 0
	sepIdx := -1
	seenCaret := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '_' || c == '-' || c == ' ' || (c >= '\t' && c <= '\r') {
			continue
		}
		if n == 0 && !seenCaret && c == '^' {
			negated = true
			seenCaret = true
			continue
		}
		if c < '&' || c > 'z' {
			return 0, 0, false, true, false
		}
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		} else if (c == ':' || c == '=') && sepIdx < 0 {
			sepIdx = n
		}
		if n >= len(norm) {
			return 0, 0, false, true, false
		}
		norm[n] = c
		n++
	}
	if n == 0 {
		return 0, 0, false, false, true
	}

	ptscript := PTNotScript
	var lookupKey string
	if sepIdx >= 0 {
		prefix := string(norm[:sepIdx])
		val := string(norm[sepIdx+1 : n])
		switch prefix {
		case "bidiclass", "bc":
			lookupKey = "bidi" + val
		case "script", "sc":
			ptscript = PTSC
			lookupKey = val
		case "scriptextensions", "scx":
			ptscript = PTSCX
			lookupKey = val
		default:
			return 0, 0, false, false, true
		}
	} else {
		lookupKey = string(norm[:n])
	}

	// Binary search PropertyTable.
	lo, hi := 0, len(PropertyTable)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		entry := PropertyTable[mid]
		if lookupKey == entry.Name {
			pdata = entry.Value
			if sepIdx < 0 || ptscript == PTNotScript {
				return entry.Type, pdata, negated, false, false
			}
			switch entry.Type {
			case PTSC:
				return PTSC, pdata, negated, false, false
			case PTSCX:
				return ptscript, pdata, negated, false, false
			default:
				return 0, 0, false, false, true
			}
		}
		if lookupKey > entry.Name {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return 0, 0, false, false, true
}

// IsAnyI reports whether ch is one of the four Turkish-casing i/I code points
// ('i', 'I', U+0130, U+0131), matching UCD_ANY_I in pcre2_internal.h.
func IsAnyI(ch rune) bool {
	return ch == 'i' || ch == 'I' || ch == 0x0130 || ch == 0x0131
}

// IsDottedI reports whether ch is 'i' (0x69) or 'İ' (U+0130), matching
// UCD_DOTTED_I in pcre2_internal.h.
func IsDottedI(ch rune) bool {
	return ch == 'i' || ch == 0x0130
}

// IsUCPWord reports whether ch is a Unicode word character (Category L or N,
// or Chartype Mn or Pc), matching PT_WORD in pcre2_match.c and pcre2_xclass.c.
func IsUCPWord(ch rune) bool {
	rec := Lookup(ch)
	cat := rec.Category()
	return cat == uint8(UcpL) || cat == uint8(UcpN) ||
		rec.Chartype == uint8(UcpMn) || rec.Chartype == uint8(UcpPc)
}

// IsHSpace reports whether ch is a horizontal whitespace code point (\h).
func IsHSpace(ch rune) bool {
	switch ch {
	case 0x09, 0x20, 0xA0, 0x1680, 0x180E,
		0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A,
		0x202F, 0x205F, 0x3000:
		return true
	default:
		return false
	}
}

// IsVSpace reports whether ch is a vertical whitespace code point (\v).
func IsVSpace(ch rune) bool {
	switch ch {
	case 0x0A, 0x0B, 0x0C, 0x0D, 0x85, 0x2028, 0x2029:
		return true
	default:
		return false
	}
}

// MatchProperty reports whether ch satisfies the PCRE2 Unicode property
// (ptype, pdata), matching PRIV(xclass) in pcre2_xclass.c and OP_PROP in pcre2_match.c.
func MatchProperty(ch rune, ptype, pdata uint16) bool {
	switch ptype {
	case PTAny:
		return true

	case PTLamp:
		ct := uint16(Lookup(ch).Chartype)
		return ct == UcpLu || ct == UcpLl || ct == UcpLt

	case PTGC:
		return uint16(Lookup(ch).Category()) == pdata

	case PTPC:
		return uint16(Lookup(ch).Chartype) == pdata

	case PTSC:
		return uint16(Lookup(ch).Script) == pdata

	case PTSCX:
		return Lookup(ch).HasScriptX(pdata)

	case PTAlnum:
		cat := uint16(Lookup(ch).Category())
		return cat == UcpL || cat == UcpN

	case PTSpace, PTPXSpace:
		if IsHSpace(ch) || IsVSpace(ch) {
			return true
		}
		if uint32(ch) < 0x80 {
			return false
		}
		return uint16(Lookup(ch).Category()) == UcpZ

	case PTWord:
		rec := Lookup(ch)
		cat := uint16(rec.Category())
		ct := uint16(rec.Chartype)
		return cat == UcpL || cat == UcpN || ct == UcpMn || ct == UcpPc

	case PTClist:
		for _, cp := range CaselessSet(uint32(pdata)) {
			if uint32(ch) == cp {
				return true
			}
			if uint32(ch) < cp {
				return false
			}
		}
		return false

	case PTUCNC:
		if ch < 0xa0 {
			return ch == '$' || ch == '@' || ch == '`'
		}
		return ch < 0xd800 || ch > 0xdfff

	case PTBidiCl:
		return uint16(Lookup(ch).BidiClass()) == pdata

	case PTBool:
		return Lookup(ch).HasBoolProp(pdata)

	case PTPXGraph:
		rec := Lookup(ch)
		cat := uint16(rec.Category())
		ct := uint16(rec.Chartype)
		return cat != UcpZ && (cat != UcpC || (ct == UcpCf &&
			ch != 0x061c && ch != 0x180e && (ch < 0x2066 || ch > 0x2069)))

	case PTPXPrint:
		rec := Lookup(ch)
		cat := uint16(rec.Category())
		ct := uint16(rec.Chartype)
		return ct != UcpZl && ct != UcpZp && (cat != UcpC || (ct == UcpCf &&
			ch != 0x061c && (ch < 0x2066 || ch > 0x2069)))

	case PTPXPunct:
		cat := uint16(Lookup(ch).Category())
		return cat == UcpP || (ch < 128 && cat == UcpS)

	case PTPXXDigit:
		return (ch >= '0' && ch <= '9') ||
			(ch >= 'A' && ch <= 'F') ||
			(ch >= 'a' && ch <= 'f') ||
			(ch >= 0xff10 && ch <= 0xff19) ||
			(ch >= 0xff21 && ch <= 0xff26) ||
			(ch >= 0xff41 && ch <= 0xff46)

	default:
		return false
	}
}

const validUTF8LeadMask uint64 = 0x001FFFFFFFFFFFFC // lead bytes 0xC2..0xF4 relative to 0xC0

var (
	latin1GCBitmaps      [UcpZ + 1][32]byte
	latin1PCBitmaps      [UcpZs + 1][32]byte
	latin1SCBitmaps      [UcpScriptCount][32]byte
	latin1SCXBitmaps     [UcpScriptCount][32]byte
	latin1BidiBitmaps    [UcpBidiWS + 1][32]byte
	latin1BoolBitmaps    [UcpBpropCount][32]byte
	latin1LampBitmap     [32]byte
	latin1AlnumBitmap    [32]byte
	latin1SpaceBitmap    [32]byte
	latin1WordBitmap     [32]byte
	latin1UCNCBitmap     [32]byte
	latin1PXGraphBitmap  [32]byte
	latin1PXPrintBitmap  [32]byte
	latin1PXPunctBitmap  [32]byte
	latin1PXXDigitBitmap [32]byte

	utf8LeadGC       [UcpZ + 1][2]uint64
	utf8LeadPC       [UcpZs + 1][2]uint64
	utf8LeadSC       [UcpScriptCount][2]uint64
	utf8LeadSCX      [UcpScriptCount][2]uint64
	utf8LeadBidi     [UcpBidiWS + 1][2]uint64
	utf8LeadBool     [UcpBpropCount][2]uint64
	utf8LeadLamp     [2]uint64
	utf8LeadAlnum    [2]uint64
	utf8LeadSpace    [2]uint64
	utf8LeadWord     [2]uint64
	utf8LeadUCNC     [2]uint64
	utf8LeadPXGraph  [2]uint64
	utf8LeadPXPrint  [2]uint64
	utf8LeadPXPunct  [2]uint64
	utf8LeadPXXDigit [2]uint64
	utf8LeadAny      [2]uint64

	highPureRecIndices       []uint16
	highNonSpecialRecIndices []uint16
)

func utf8LeadBit(lead byte) uint64 {
	return uint64(1) << (lead - 0xC0)
}

func utf8LeadByteForNonASCII(cp uint32) byte {
	if cp < 0x800 {
		return byte(0xC0 | (cp >> 6))
	}
	if cp < 0x10000 {
		return byte(0xE0 | (cp >> 12))
	}
	return byte(0xF0 | (cp >> 18))
}

func init() {
	for i := 0; i < 256; i++ {
		r := rune(i)
		byteIdx := i >> 3
		bit := byte(1 << (uint(i) & 7))

		rec := Lookup(r)
		if cat := uint16(rec.Category()); cat <= UcpZ {
			latin1GCBitmaps[cat][byteIdx] |= bit
		}
		if ct := uint16(rec.Chartype); ct <= UcpZs {
			latin1PCBitmaps[ct][byteIdx] |= bit
		}
		if sc := uint16(rec.Script); sc < UcpScriptCount {
			latin1SCBitmaps[sc][byteIdx] |= bit
		}
		for sc := uint16(0); sc < UcpScriptCount; sc++ {
			if rec.HasScriptX(sc) {
				latin1SCXBitmaps[sc][byteIdx] |= bit
			}
		}
		if bc := uint16(rec.BidiClass()); bc <= UcpBidiWS {
			latin1BidiBitmaps[bc][byteIdx] |= bit
		}
		for bp := uint16(0); bp < UcpBpropCount; bp++ {
			if rec.HasBoolProp(bp) {
				latin1BoolBitmaps[bp][byteIdx] |= bit
			}
		}
		if MatchProperty(r, PTLamp, 0) {
			latin1LampBitmap[byteIdx] |= bit
		}
		if MatchProperty(r, PTAlnum, 0) {
			latin1AlnumBitmap[byteIdx] |= bit
		}
		if MatchProperty(r, PTSpace, 0) {
			latin1SpaceBitmap[byteIdx] |= bit
		}
		if MatchProperty(r, PTWord, 0) {
			latin1WordBitmap[byteIdx] |= bit
		}
		if MatchProperty(r, PTUCNC, 0) {
			latin1UCNCBitmap[byteIdx] |= bit
		}
		if MatchProperty(r, PTPXGraph, 0) {
			latin1PXGraphBitmap[byteIdx] |= bit
		}
		if MatchProperty(r, PTPXPrint, 0) {
			latin1PXPrintBitmap[byteIdx] |= bit
		}
		if MatchProperty(r, PTPXPunct, 0) {
			latin1PXPunctBitmap[byteIdx] |= bit
		}
		if MatchProperty(r, PTPXXDigit, 0) {
			latin1PXXDigitBitmap[byteIdx] |= bit
		}
	}

	initUTF8LeadMasks()
}

var codePointDependentBlockStarts = [...]uint32{
	0x0080, 0x0600, 0x1680, 0x1800, 0x2000, 0x3000, 0xFF00,
}

func isCodePointDependentBlock(blk uint32) bool {
	switch blk {
	case 0x0080 >> 7, 0x0600 >> 7, 0x1680 >> 7, 0x1800 >> 7, 0x2000 >> 7, 0x3000 >> 7, 0xFF00 >> 7:
		return true
	default:
		return false
	}
}

func initUTF8LeadMasks() {
	recLeadMask := make([]uint64, len(Records))
	nonSpecialRecLeadMask := make([]uint64, len(Records))
	highRecSeen := make([]bool, len(Records))

	// Block 1 (0x80..0xFF) splits across UTF-8 lead bytes 0xC2 (0x80..0xBF) and 0xC3 (0xC0..0xFF).
	for cp := uint32(0x80); cp < 0x100; cp++ {
		lb := utf8LeadBit(utf8LeadByteForNonASCII(cp))
		idx := Stage2[uint32(Stage1[cp>>7])<<7|(cp&0x7F)]
		recLeadMask[idx] |= lb
	}

	// Blocks 2..15 (0x0100..0x07FF) have 64 code points per UTF-8 lead byte (0xC4..0xDF).
	for cp := uint32(0x100); cp < 0x800; cp++ {
		lb := utf8LeadBit(utf8LeadByteForNonASCII(cp))
		idx := Stage2[uint32(Stage1[cp>>7])<<7|(cp&0x7F)]
		recLeadMask[idx] |= lb
		highRecSeen[idx] = true
		if !isCodePointDependentBlock(cp >> 7) {
			nonSpecialRecLeadMask[idx] |= lb
		}
	}

	// Blocks 16..8703 (0x0800..0x10FFFF): each 128-rune block lies within a single UTF-8 lead byte (0xE0..0xF4).
	seenStage1 := make([]bool, (len(Stage2)>>7)+1)
	var curLead byte
	for blk := uint32(0x800 >> 7); blk <= MaxCodePoint>>7; blk++ {
		cp0 := blk << 7
		lead := utf8LeadByteForNonASCII(cp0)
		if lead != curLead {
			clear(seenStage1)
			curLead = lead
		}
		s1 := Stage1[blk]
		special := isCodePointDependentBlock(blk)
		if !special && seenStage1[s1] {
			continue
		}
		if !special {
			seenStage1[s1] = true
		}
		lb := utf8LeadBit(lead)
		base := uint32(s1) << 7
		for off := uint32(0); off < BlockSize; off++ {
			idx := Stage2[base|off]
			recLeadMask[idx] |= lb
			highRecSeen[idx] = true
			if !special {
				nonSpecialRecLeadMask[idx] |= lb
			}
		}
	}

	for recIdx, seen := range highRecSeen {
		if seen {
			highPureRecIndices = append(highPureRecIndices, uint16(recIdx))
		}
		if nonSpecialRecLeadMask[recIdx] != 0 {
			highNonSpecialRecIndices = append(highNonSpecialRecIndices, uint16(recIdx))
		}
	}

	utf8LeadAny = [2]uint64{validUTF8LeadMask, 0}

	for recIdx, rMask := range recLeadMask {
		if rMask == 0 {
			continue
		}
		rec := Records[recIdx]
		cat := uint16(rec.Category())
		ct := uint16(rec.Chartype)
		sc := uint16(rec.Script)
		bc := uint16(rec.BidiClass())

		for g := uint16(0); g <= UcpZ; g++ {
			if cat == g {
				utf8LeadGC[g][0] |= rMask
			} else {
				utf8LeadGC[g][1] |= rMask
			}
		}
		for p := uint16(0); p <= UcpZs; p++ {
			if ct == p {
				utf8LeadPC[p][0] |= rMask
			} else {
				utf8LeadPC[p][1] |= rMask
			}
		}
		for s := uint16(0); s < UcpScriptCount; s++ {
			if sc == s {
				utf8LeadSC[s][0] |= rMask
			} else {
				utf8LeadSC[s][1] |= rMask
			}
			if rec.HasScriptX(s) {
				utf8LeadSCX[s][0] |= rMask
			} else {
				utf8LeadSCX[s][1] |= rMask
			}
		}
		for b := uint16(0); b <= UcpBidiWS; b++ {
			if bc == b {
				utf8LeadBidi[b][0] |= rMask
			} else {
				utf8LeadBidi[b][1] |= rMask
			}
		}
		for bp := uint16(0); bp < UcpBpropCount; bp++ {
			if rec.HasBoolProp(bp) {
				utf8LeadBool[bp][0] |= rMask
			} else {
				utf8LeadBool[bp][1] |= rMask
			}
		}

		isLamp := ct == UcpLu || ct == UcpLl || ct == UcpLt
		if isLamp {
			utf8LeadLamp[0] |= rMask
		} else {
			utf8LeadLamp[1] |= rMask
		}

		isAlnum := cat == UcpL || cat == UcpN
		if isAlnum {
			utf8LeadAlnum[0] |= rMask
		} else {
			utf8LeadAlnum[1] |= rMask
		}

		isWord := cat == UcpL || cat == UcpN || ct == UcpMn || ct == UcpPc
		if isWord {
			utf8LeadWord[0] |= rMask
		} else {
			utf8LeadWord[1] |= rMask
		}
	}

	// Code-point-dependent properties for ch >= 0x80: combine nonSpecialRecLeadMask
	// with exact rune-by-rune evaluation on the 7 special 128-rune blocks.
	for recIdx, nsMask := range nonSpecialRecLeadMask {
		if nsMask == 0 {
			continue
		}
		rec := Records[recIdx]
		cat := uint16(rec.Category())
		ct := uint16(rec.Chartype)

		if cat == UcpZ {
			utf8LeadSpace[0] |= nsMask
		} else {
			utf8LeadSpace[1] |= nsMask
		}

		isGraph := cat != UcpZ && (cat != UcpC || ct == UcpCf)
		if isGraph {
			utf8LeadPXGraph[0] |= nsMask
		} else {
			utf8LeadPXGraph[1] |= nsMask
		}

		isPrint := ct != UcpZl && ct != UcpZp && (cat != UcpC || ct == UcpCf)
		if isPrint {
			utf8LeadPXPrint[0] |= nsMask
		} else {
			utf8LeadPXPrint[1] |= nsMask
		}
	}
	for _, blkStart := range codePointDependentBlockStarts {
		for cp := blkStart; cp < blkStart+BlockSize; cp++ {
			r := rune(cp)
			lb := utf8LeadBit(utf8LeadByteForNonASCII(cp))
			if MatchProperty(r, PTSpace, 0) {
				utf8LeadSpace[0] |= lb
			} else {
				utf8LeadSpace[1] |= lb
			}
			if MatchProperty(r, PTPXGraph, 0) {
				utf8LeadPXGraph[0] |= lb
			} else {
				utf8LeadPXGraph[1] |= lb
			}
			if MatchProperty(r, PTPXPrint, 0) {
				utf8LeadPXPrint[0] |= lb
			} else {
				utf8LeadPXPrint[1] |= lb
			}
		}
	}

	// PTUCNC: on ch >= 0x80, false only on 0x80..0x9F (lead 0xC2) and 0xD800..0xDFFF (lead 0xED);
	// both 0xC2 (0xA0..0xBF) and 0xED (0xD000..0xD7FF) also contain matching code points.
	utf8LeadUCNC[0] = validUTF8LeadMask
	utf8LeadUCNC[1] = utf8LeadBit(0xC2) | utf8LeadBit(0xED)

	// PTPXPunct: for ch >= 0x80, ch < 128 is false so MatchProperty equals Category == UcpP.
	utf8LeadPXPunct = utf8LeadGC[UcpP]

	// PTPXXDigit: for ch >= 0x80, matches only fullwidth hex digits U+FF10..U+FF46 (lead 0xEF).
	utf8LeadPXXDigit[0] = utf8LeadBit(0xEF)
	utf8LeadPXXDigit[1] = validUTF8LeadMask
}

func orLatin1Bitmap(dst, src *[32]byte, negated bool) {
	if negated {
		for i := range dst {
			dst[i] |= ^src[i]
		}
		return
	}
	for i := range dst {
		dst[i] |= src[i]
	}
}

func orASCIIAndUTF8Lead(dst *[32]byte, latin1Src *[32]byte, leadPair [2]uint64, negated bool) {
	var lead uint64
	if negated {
		for i := 0; i < 16; i++ {
			dst[i] |= ^latin1Src[i]
		}
		lead = leadPair[1]
	} else {
		for i := 0; i < 16; i++ {
			dst[i] |= latin1Src[i]
		}
		lead = leadPair[0]
	}
	for i := 0; i < 8; i++ {
		dst[24+i] |= byte(lead >> (uint(i) * 8))
	}
}

func orAllLatin1Bits(dst *[32]byte) {
	for i := range dst {
		dst[i] = 0xFF
	}
}

func orAllValidUTF8LeadBits(dst *[32]byte) {
	for i := 0; i < 16; i++ {
		dst[i] = 0xFF
	}
	lead := validUTF8LeadMask
	for i := 0; i < 8; i++ {
		dst[24+i] |= byte(lead >> (uint(i) * 8))
	}
}

// OrLatin1PropertyBitmap sets bit b in dst for every Latin-1 code point
// b in 0..255 where MatchProperty(rune(b), ptype, pdata) != negated,
// preserving all previously set bits in dst.
func OrLatin1PropertyBitmap(dst *[32]byte, ptype, pdata uint16, negated bool) {
	switch ptype {
	case PTAny:
		if !negated {
			orAllLatin1Bits(dst)
		}
	case PTLamp:
		orLatin1Bitmap(dst, &latin1LampBitmap, negated)
	case PTGC:
		if pdata < uint16(len(latin1GCBitmaps)) {
			orLatin1Bitmap(dst, &latin1GCBitmaps[pdata], negated)
		} else if negated {
			orAllLatin1Bits(dst)
		}
	case PTPC:
		if pdata < uint16(len(latin1PCBitmaps)) {
			orLatin1Bitmap(dst, &latin1PCBitmaps[pdata], negated)
		} else if negated {
			orAllLatin1Bits(dst)
		}
	case PTSC:
		if pdata < uint16(len(latin1SCBitmaps)) {
			orLatin1Bitmap(dst, &latin1SCBitmaps[pdata], negated)
		} else if negated {
			orAllLatin1Bits(dst)
		}
	case PTSCX:
		if pdata < uint16(len(latin1SCXBitmaps)) {
			orLatin1Bitmap(dst, &latin1SCXBitmaps[pdata], negated)
		} else if negated {
			orAllLatin1Bits(dst)
		}
	case PTBidiCl:
		if pdata < uint16(len(latin1BidiBitmaps)) {
			orLatin1Bitmap(dst, &latin1BidiBitmaps[pdata], negated)
		} else if negated {
			orAllLatin1Bits(dst)
		}
	case PTBool:
		if pdata < uint16(len(latin1BoolBitmaps)) {
			orLatin1Bitmap(dst, &latin1BoolBitmaps[pdata], negated)
		} else if negated {
			orAllLatin1Bits(dst)
		}
	case PTAlnum:
		orLatin1Bitmap(dst, &latin1AlnumBitmap, negated)
	case PTSpace, PTPXSpace:
		orLatin1Bitmap(dst, &latin1SpaceBitmap, negated)
	case PTWord:
		orLatin1Bitmap(dst, &latin1WordBitmap, negated)
	case PTUCNC:
		orLatin1Bitmap(dst, &latin1UCNCBitmap, negated)
	case PTPXGraph:
		orLatin1Bitmap(dst, &latin1PXGraphBitmap, negated)
	case PTPXPrint:
		orLatin1Bitmap(dst, &latin1PXPrintBitmap, negated)
	case PTPXPunct:
		orLatin1Bitmap(dst, &latin1PXPunctBitmap, negated)
	case PTPXXDigit:
		orLatin1Bitmap(dst, &latin1PXXDigitBitmap, negated)
	default:
		for i := 0; i < 256; i++ {
			if MatchProperty(rune(i), ptype, pdata) != negated {
				dst[i>>3] |= 1 << (uint(i) & 7)
			}
		}
	}
}

// OrPropertyStarterBitmap sets bit b in dst for every starter byte b that can
// begin a valid character satisfying MatchProperty(ch, ptype, pdata) != negated
// (8-bit code units 0..255 when utf is false; ASCII 0x00..0x7F and UTF-8 lead
// bytes 0xC2..0xF4 over 0..MaxCodePoint when utf is true).
func OrPropertyStarterBitmap(dst *[32]byte, ptype, pdata uint16, negated, utf bool) bool {
	if !utf {
		OrLatin1PropertyBitmap(dst, ptype, pdata, negated)
		return true
	}
	switch ptype {
	case PTAny:
		if !negated {
			orAllValidUTF8LeadBits(dst)
		}
		return true
	case PTLamp:
		orASCIIAndUTF8Lead(dst, &latin1LampBitmap, utf8LeadLamp, negated)
		return true
	case PTGC:
		if pdata < uint16(len(latin1GCBitmaps)) {
			orASCIIAndUTF8Lead(dst, &latin1GCBitmaps[pdata], utf8LeadGC[pdata], negated)
		} else if negated {
			orAllValidUTF8LeadBits(dst)
		}
		return true
	case PTPC:
		if pdata < uint16(len(latin1PCBitmaps)) {
			orASCIIAndUTF8Lead(dst, &latin1PCBitmaps[pdata], utf8LeadPC[pdata], negated)
		} else if negated {
			orAllValidUTF8LeadBits(dst)
		}
		return true
	case PTSC:
		if pdata < uint16(len(latin1SCBitmaps)) {
			orASCIIAndUTF8Lead(dst, &latin1SCBitmaps[pdata], utf8LeadSC[pdata], negated)
		} else if negated {
			orAllValidUTF8LeadBits(dst)
		}
		return true
	case PTSCX:
		if pdata < uint16(len(latin1SCXBitmaps)) {
			orASCIIAndUTF8Lead(dst, &latin1SCXBitmaps[pdata], utf8LeadSCX[pdata], negated)
		} else if negated {
			orAllValidUTF8LeadBits(dst)
		}
		return true
	case PTBidiCl:
		if pdata < uint16(len(latin1BidiBitmaps)) {
			orASCIIAndUTF8Lead(dst, &latin1BidiBitmaps[pdata], utf8LeadBidi[pdata], negated)
		} else if negated {
			orAllValidUTF8LeadBits(dst)
		}
		return true
	case PTBool:
		if pdata < uint16(len(latin1BoolBitmaps)) {
			orASCIIAndUTF8Lead(dst, &latin1BoolBitmaps[pdata], utf8LeadBool[pdata], negated)
		} else if negated {
			orAllValidUTF8LeadBits(dst)
		}
		return true
	case PTAlnum:
		orASCIIAndUTF8Lead(dst, &latin1AlnumBitmap, utf8LeadAlnum, negated)
		return true
	case PTSpace, PTPXSpace:
		orASCIIAndUTF8Lead(dst, &latin1SpaceBitmap, utf8LeadSpace, negated)
		return true
	case PTWord:
		orASCIIAndUTF8Lead(dst, &latin1WordBitmap, utf8LeadWord, negated)
		return true
	case PTUCNC:
		orASCIIAndUTF8Lead(dst, &latin1UCNCBitmap, utf8LeadUCNC, negated)
		return true
	case PTPXGraph:
		orASCIIAndUTF8Lead(dst, &latin1PXGraphBitmap, utf8LeadPXGraph, negated)
		return true
	case PTPXPrint:
		orASCIIAndUTF8Lead(dst, &latin1PXPrintBitmap, utf8LeadPXPrint, negated)
		return true
	case PTPXPunct:
		orASCIIAndUTF8Lead(dst, &latin1PXPunctBitmap, utf8LeadPXPunct, negated)
		return true
	case PTPXXDigit:
		orASCIIAndUTF8Lead(dst, &latin1PXXDigitBitmap, utf8LeadPXXDigit, negated)
		return true
	case PTClist:
		set := CaselessSet(uint32(pdata))
		if len(set) == 0 {
			if negated {
				orAllValidUTF8LeadBits(dst)
			}
			return true
		}
		if negated {
			// A caseless equivalence set contains at most 4 code points, so every
			// multi-byte UTF-8 lead byte (>= 64 code points) remains reachable;
			// compute exact ASCII 0..127 exclusions.
			var asciiSet [32]byte
			for _, cp := range set {
				if cp < 0x80 {
					asciiSet[cp>>3] |= 1 << (cp & 7)
				}
			}
			orASCIIAndUTF8Lead(dst, &asciiSet, [2]uint64{0, validUTF8LeadMask}, true)
			return true
		}
		for _, cp := range set {
			if cp < 0x80 {
				dst[cp>>3] |= 1 << (cp & 7)
			} else if cp <= MaxCodePoint {
				lb := utf8LeadByteForNonASCII(cp)
				dst[lb>>3] |= 1 << (lb & 7)
			}
		}
		return true
	default:
		return false
	}
}

func isHighCodePointDependentProp(ptype uint16) bool {
	switch ptype {
	case PTSpace, PTPXSpace, PTPXGraph, PTPXPrint, PTPXXDigit:
		return true
	default:
		return false
	}
}

func matchRecordNonSpecial(rec Record, ptype, pdata uint16) bool {
	switch ptype {
	case PTAny:
		return true
	case PTLamp:
		ct := uint16(rec.Chartype)
		return ct == UcpLu || ct == UcpLl || ct == UcpLt
	case PTGC:
		return uint16(rec.Category()) == pdata
	case PTPC:
		return uint16(rec.Chartype) == pdata
	case PTSC:
		return uint16(rec.Script) == pdata
	case PTSCX:
		return rec.HasScriptX(pdata)
	case PTAlnum:
		cat := uint16(rec.Category())
		return cat == UcpL || cat == UcpN
	case PTSpace, PTPXSpace:
		return uint16(rec.Category()) == UcpZ
	case PTWord:
		cat := uint16(rec.Category())
		ct := uint16(rec.Chartype)
		return cat == UcpL || cat == UcpN || ct == UcpMn || ct == UcpPc
	case PTUCNC:
		return uint16(rec.Chartype) != UcpCs
	case PTBidiCl:
		return uint16(rec.BidiClass()) == pdata
	case PTBool:
		return rec.HasBoolProp(pdata)
	case PTPXGraph:
		cat := uint16(rec.Category())
		ct := uint16(rec.Chartype)
		return cat != UcpZ && (cat != UcpC || ct == UcpCf)
	case PTPXPrint:
		cat := uint16(rec.Category())
		ct := uint16(rec.Chartype)
		return ct != UcpZl && ct != UcpZp && (cat != UcpC || ct == UcpCf)
	case PTPXPunct:
		return uint16(rec.Category()) == UcpP
	case PTPXXDigit:
		return false
	default:
		return false
	}
}

func clistDisjointFrom(clistData uint16, ptypeOther, pdataOther uint16, negOther, utf bool) bool {
	for _, cp := range CaselessSet(uint32(clistData)) {
		if cp > MaxCodePoint || (!utf && cp > 0xFF) {
			continue
		}
		if MatchProperty(rune(cp), ptypeOther, pdataOther) != negOther {
			return false
		}
	}
	return true
}

// PropertiesDisjoint reports whether no code point in [0..0xFF] (when utf is
// false) or [0..MaxCodePoint] (when utf is true) satisfies both
// (MatchProperty(ch, ptype1, pdata1) != neg1) and
// (MatchProperty(ch, ptype2, pdata2) != neg2).
// For negated PTClist against a non-complementary property, it conservatively
// returns false; for all other property combinations it is exact.
func PropertiesDisjoint(ptype1, pdata1 uint16, neg1 bool, ptype2, pdata2 uint16, neg2 bool, utf bool) bool {
	if ptype1 == ptype2 && pdata1 == pdata2 && neg1 != neg2 {
		return true
	}
	if ptype1 == PTClist {
		if neg1 {
			return false
		}
		return clistDisjointFrom(pdata1, ptype2, pdata2, neg2, utf)
	}
	if ptype2 == PTClist {
		if neg2 {
			return false
		}
		return clistDisjointFrom(pdata2, ptype1, pdata1, neg1, utf)
	}

	if utf {
		var sb1, sb2 [32]byte
		if OrPropertyStarterBitmap(&sb1, ptype1, pdata1, neg1, true) &&
			OrPropertyStarterBitmap(&sb2, ptype2, pdata2, neg2, true) {
			overlap := false
			for i := 0; i < 32; i++ {
				if (sb1[i] & sb2[i]) != 0 {
					overlap = true
					break
				}
			}
			if !overlap {
				return true
			}
		}
	}

	var bm1, bm2 [32]byte
	OrLatin1PropertyBitmap(&bm1, ptype1, pdata1, neg1)
	OrLatin1PropertyBitmap(&bm2, ptype2, pdata2, neg2)
	for i := 0; i < 32; i++ {
		if (bm1[i] & bm2[i]) != 0 {
			return false
		}
	}
	if !utf {
		return true
	}

	if isHighCodePointDependentProp(ptype1) || isHighCodePointDependentProp(ptype2) {
		for _, blkStart := range codePointDependentBlockStarts[1:] {
			for cp := blkStart; cp < blkStart+BlockSize; cp++ {
				r := rune(cp)
				if (MatchProperty(r, ptype1, pdata1) != neg1) &&
					(MatchProperty(r, ptype2, pdata2) != neg2) {
					return false
				}
			}
		}
		for _, recIdx := range highNonSpecialRecIndices {
			rec := Records[recIdx]
			if (matchRecordNonSpecial(rec, ptype1, pdata1) != neg1) &&
				(matchRecordNonSpecial(rec, ptype2, pdata2) != neg2) {
				return false
			}
		}
		return true
	}

	for _, recIdx := range highPureRecIndices {
		rec := Records[recIdx]
		if (matchRecordNonSpecial(rec, ptype1, pdata1) != neg1) &&
			(matchRecordNonSpecial(rec, ptype2, pdata2) != neg2) {
			return false
		}
	}
	return true
}

func appendCoalescedRangeFrom(dst [][2]rune, origLen int, lo, hi rune) [][2]rune {
	if lo > hi {
		return dst
	}
	if len(dst) > origLen && dst[len(dst)-1][1]+1 >= lo {
		if hi > dst[len(dst)-1][1] {
			dst[len(dst)-1][1] = hi
		}
		return dst
	}
	return append(dst, [2]rune{lo, hi})
}

// AppendScalarSpanFrom appends the non-surrogate Unicode scalar sub-intervals
// of [lo, hi] (clamped to [0, MaxCodePoint] and excluding 0xD800..0xDFFF) onto
// dst, coalescing with any adjacent or overlapping trailing entry at index >= origLen.
func AppendScalarSpanFrom(dst [][2]rune, origLen int, lo, hi rune) [][2]rune {
	if lo < 0 {
		lo = 0
	}
	if hi > MaxCodePoint {
		hi = MaxCodePoint
	}
	if lo > hi {
		return dst
	}
	if hi < 0xD800 || lo > 0xDFFF {
		return appendCoalescedRangeFrom(dst, origLen, lo, hi)
	}
	if lo < 0xD800 {
		dst = appendCoalescedRangeFrom(dst, origLen, lo, 0xD7FF)
	}
	if hi > 0xDFFF {
		dst = appendCoalescedRangeFrom(dst, origLen, 0xE000, hi)
	}
	return dst
}

func appendComplementScalarRangesFrom(dst [][2]rune, origLen int, pos [][2]rune) [][2]rune {
	cur := rune(0)
	for _, rg := range pos {
		if rg[0] > cur {
			dst = AppendScalarSpanFrom(dst, origLen, cur, rg[0]-1)
		}
		if rg[1]+1 > cur {
			cur = rg[1] + 1
		}
	}
	if cur <= MaxCodePoint {
		dst = AppendScalarSpanFrom(dst, origLen, cur, MaxCodePoint)
	}
	return dst
}

var hspaceRunes = [...]rune{
	0x09, 0x20, 0xA0, 0x1680, 0x180E,
	0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A,
	0x202F, 0x205F, 0x3000,
}

var vspaceRunes = [...]rune{
	0x0A, 0x0B, 0x0C, 0x0D, 0x85, 0x2028, 0x2029,
}

// HSpaceDisjointFromProp reports whether horizontal whitespace (\h) has zero
// overlap with (MatchProperty(ch, ptype, pdata) != propNegated) over [0..0xFF]
// (when utf is false) or [0..MaxCodePoint] (when utf is true).
func HSpaceDisjointFromProp(ptype, pdata uint16, propNegated, utf bool) bool {
	for _, cp := range hspaceRunes {
		if !utf && cp > 0xFF {
			break
		}
		if MatchProperty(cp, ptype, pdata) != propNegated {
			return false
		}
	}
	return true
}

// VSpaceDisjointFromProp reports whether vertical whitespace (\v) has zero
// overlap with (MatchProperty(ch, ptype, pdata) != propNegated) over [0..0xFF]
// (when utf is false) or [0..MaxCodePoint] (when utf is true).
func VSpaceDisjointFromProp(ptype, pdata uint16, propNegated, utf bool) bool {
	for _, cp := range vspaceRunes {
		if !utf && cp > 0xFF {
			break
		}
		if MatchProperty(cp, ptype, pdata) != propNegated {
			return false
		}
	}
	return true
}

// AppendHSpaceRuneRanges appends sorted, coalesced, non-surrogate Unicode
// scalar intervals where IsHSpace(ch) != negated.
func AppendHSpaceRuneRanges(dst [][2]rune, negated bool) [][2]rune {
	origLen := len(dst)
	var posBuf [8][2]rune
	pos := posBuf[:0]
	for _, cp := range hspaceRunes {
		if IsHSpace(cp) {
			pos = appendCoalescedRangeFrom(pos, 0, cp, cp)
		}
	}
	if !negated {
		for _, rg := range pos {
			dst = AppendScalarSpanFrom(dst, origLen, rg[0], rg[1])
		}
		return dst
	}
	return appendComplementScalarRangesFrom(dst, origLen, pos)
}

// AppendVSpaceRuneRanges appends sorted, coalesced, non-surrogate Unicode
// scalar intervals where IsVSpace(ch) != negated.
func AppendVSpaceRuneRanges(dst [][2]rune, negated bool) [][2]rune {
	origLen := len(dst)
	var posBuf [4][2]rune
	pos := posBuf[:0]
	for _, cp := range vspaceRunes {
		if IsVSpace(cp) {
			pos = appendCoalescedRangeFrom(pos, 0, cp, cp)
		}
	}
	if !negated {
		for _, rg := range pos {
			dst = AppendScalarSpanFrom(dst, origLen, rg[0], rg[1])
		}
		return dst
	}
	return appendComplementScalarRangesFrom(dst, origLen, pos)
}

func appendBlockBitsFrom(dst [][2]rune, origLen int, cp0 rune, mask [2]uint64) [][2]rune {
	for wIdx := 0; wIdx < 2; wIdx++ {
		w := mask[wIdx]
		base := cp0 + rune(wIdx*64)
		for w != 0 {
			tz := bits.TrailingZeros64(w)
			w >>= uint(tz)
			run := bits.TrailingZeros64(^w)
			lo := base + rune(tz)
			hi := lo + rune(run-1)
			dst = appendCoalescedRangeFrom(dst, origLen, lo, hi)
			base += rune(tz + run)
			if run == 64 {
				w = 0
			} else {
				w >>= uint(run)
			}
		}
	}
	return dst
}

// AppendPropertyRuneRanges appends sorted, coalesced, non-surrogate Unicode
// scalar value intervals [lo, hi] (0 <= lo <= hi <= MaxCodePoint, excluding
// 0xD800..0xDFFF) where MatchProperty(ch, ptype, pdata) != negated.
func AppendPropertyRuneRanges(dst [][2]rune, ptype, pdata uint16, negated bool) [][2]rune {
	origLen := len(dst)
	if ptype == PTAny {
		if negated {
			return dst
		}
		return AppendScalarSpanFrom(dst, origLen, 0, MaxCodePoint)
	}
	if ptype == PTClist {
		set := CaselessSet(uint32(pdata))
		if !negated {
			for _, cp := range set {
				if cp <= MaxCodePoint && (cp < 0xD800 || cp > 0xDFFF) {
					dst = appendCoalescedRangeFrom(dst, origLen, rune(cp), rune(cp))
				}
			}
			return dst
		}
		cur := rune(0)
		for _, cp := range set {
			if cp > MaxCodePoint {
				break
			}
			r := rune(cp)
			if r > cur {
				dst = AppendScalarSpanFrom(dst, origLen, cur, r-1)
			}
			cur = r + 1
		}
		if cur <= MaxCodePoint {
			dst = AppendScalarSpanFrom(dst, origLen, cur, MaxCodePoint)
		}
		return dst
	}

	for cp := rune(0); cp < 0x100; cp++ {
		if MatchProperty(cp, ptype, pdata) != negated {
			dst = appendCoalescedRangeFrom(dst, origLen, cp, cp)
		}
	}

	numS2 := (len(Stage2) >> 7) + 1
	var seenInline [512]bool
	var bitsInline [512][2]uint64
	var seen []bool
	var s2Bits [][2]uint64
	if numS2 <= len(seenInline) {
		seen = seenInline[:numS2]
		s2Bits = bitsInline[:numS2]
	} else {
		seen = make([]bool, numS2)
		s2Bits = make([][2]uint64, numS2)
	}

	const allOnes = ^uint64(0)
	for blk := uint32(0x100 >> 7); blk <= MaxCodePoint>>7; blk++ {
		if blk >= (0xD800>>7) && blk <= (0xDFFF>>7) {
			continue
		}
		cp0 := rune(blk << 7)
		special := isCodePointDependentBlock(blk)
		s1 := Stage1[blk]
		var m [2]uint64
		if !special && seen[s1] {
			m = s2Bits[s1]
		} else {
			for off := uint32(0); off < BlockSize; off++ {
				if MatchProperty(cp0+rune(off), ptype, pdata) != negated {
					m[off>>6] |= uint64(1) << (off & 63)
				}
			}
			if !special {
				seen[s1] = true
				s2Bits[s1] = m
			}
		}
		if m[0] == 0 && m[1] == 0 {
			continue
		}
		if m[0] == allOnes && m[1] == allOnes {
			dst = appendCoalescedRangeFrom(dst, origLen, cp0, cp0+BlockSize-1)
			continue
		}
		dst = appendBlockBitsFrom(dst, origLen, cp0, m)
	}
	return dst
}

// DecodeTwoByteRune decodes a 2-byte UTF-8 sequence with 0x80 <= b0 < 0xE0.
func DecodeTwoByteRune[S ~[]byte | ~string](s S, b0 byte) (rune, int) {
	if b0 < 0xC2 || len(s) < 2 {
		return runeError, 1
	}
	b1 := s[1]
	if (b1 & 0xC0) != 0x80 {
		return runeError, 1
	}
	return rune(b0&0x1F)<<6 | rune(b1&0x3F), 2
}

// Decode34ByteRune decodes a 3- or 4-byte UTF-8 sequence whose lead byte is >= 0xE0.
// Callers must pass a non-empty slice or string with s[0] >= 0xE0.
func Decode34ByteRune[S ~[]byte | ~string](s S) (rune, int) {
	b0 := s[0]
	if b0 < 0xF0 {
		if len(s) < 3 {
			return runeError, 1
		}
		b1, b2 := s[1], s[2]
		if (b1&0xC0) != 0x80 || (b2&0xC0) != 0x80 || (b0 == 0xE0 && b1 < 0xA0) {
			return runeError, 1
		}
		// Preserves 0xED 0xA0..0xBF surrogate decoding when NO_UTF_CHECK is active.
		return rune(b0&0x0F)<<12 | rune(b1&0x3F)<<6 | rune(b2&0x3F), 3
	}
	if b0 <= 0xF4 && len(s) >= 4 {
		b1, b2, b3 := s[1], s[2], s[3]
		if (b1&0xC0) == 0x80 && (b2&0xC0) == 0x80 && (b3&0xC0) == 0x80 &&
			(b0 != 0xF0 || b1 >= 0x90) && (b0 != 0xF4 || b1 < 0x90) {
			return rune(b0&0x07)<<18 | rune(b1&0x3F)<<12 | rune(b2&0x3F)<<6 | rune(b3&0x3F), 4
		}
	}
	return runeError, 1
}

// DecodeLastMultiByteRune decodes the UTF-8 sequence ending at s[len(s)-1].
// Callers must pass a non-empty slice or string with s[len(s)-1] >= 0x80.
//
//go:noinline
func DecodeLastMultiByteRune[S ~[]byte | ~string](s S) (rune, int) {
	n := len(s)
	bLast := s[n-1]
	if (bLast & 0xC0) != 0x80 {
		return runeError, 1
	}
	if n >= 2 {
		b1 := s[n-2]
		if b1 >= 0xC2 && b1 < 0xE0 {
			return rune(b1&0x1F)<<6 | rune(bLast&0x3F), 2
		}
		if (b1&0xC0) == 0x80 && n >= 3 {
			b0 := s[n-3]
			if b0 >= 0xE0 && b0 < 0xF0 {
				if b0 == 0xE0 && b1 < 0xA0 {
					return runeError, 1
				}
				return rune(b0&0x0F)<<12 | rune(b1&0x3F)<<6 | rune(bLast&0x3F), 3
			}
			if (b0&0xC0) == 0x80 && n >= 4 {
				bLead := s[n-4]
				if bLead >= 0xF0 && bLead <= 0xF4 &&
					(bLead != 0xF0 || b0 >= 0x90) &&
					(bLead != 0xF4 || b0 < 0x90) {
					return rune(bLead&0x07)<<18 | rune(b0&0x3F)<<12 | rune(b1&0x3F)<<6 | rune(bLast&0x3F), 4
				}
			}
		}
	}
	return runeError, 1
}

// DecodeLastUTF8Rune decodes the trailing UTF-8 code point of a non-empty slice or string.
func DecodeLastUTF8Rune[S ~[]byte | ~string](s S) (rune, int) {
	b0 := s[len(s)-1]
	if b0 < 0x80 {
		return rune(b0), 1
	}
	return DecodeLastMultiByteRune(s)
}

// DecodeMultiByteRune decodes a UTF-8 sequence starting with lead byte b0 >= 0x80 at s[0].
//
//go:noinline
func DecodeMultiByteRune[S ~[]byte | ~string](s S, b0 byte) (rune, int) {
	if b0 < 0xE0 {
		return DecodeTwoByteRune(s, b0)
	}
	return Decode34ByteRune(s)
}

// DecodeUTF8Rune decodes the leading UTF-8 code point of a non-empty slice or string.
func DecodeUTF8Rune[S ~[]byte | ~string](s S) (rune, int) {
	b0 := s[0]
	if b0 < 0x80 {
		return rune(b0), 1
	}
	return DecodeMultiByteRune(s, b0)
}

// Subject borrows a string or []byte buffer for UTF-8 or 8-bit decoding without closures.
type Subject struct {
	s       string
	b       []byte
	isBytes bool
	utf     bool
}

// NewStringSubject constructs a Subject backed by s.
func NewStringSubject(s string, utf bool) Subject {
	return Subject{s: s, utf: utf}
}

// NewBytesSubject constructs a Subject backed by b.
func NewBytesSubject(b []byte, utf bool) Subject {
	return Subject{b: b, isBytes: true, utf: utf}
}

func (v Subject) len() int {
	if v.isBytes {
		return len(v.b)
	}
	return len(v.s)
}

func (v *Subject) decodeAt(i, end int) (rune, int) {
	if i >= end {
		return 0, 0
	}
	if !v.utf {
		if v.isBytes {
			return rune(v.b[i]), 1
		}
		return rune(v.s[i]), 1
	}
	if v.isBytes {
		return DecodeUTF8Rune(v.b[i:end])
	}
	return DecodeUTF8Rune(v.s[i:end])
}

func (v *Subject) decodeBefore(i int) (rune, int) {
	if i <= 0 {
		return 0, 0
	}
	if !v.utf {
		if v.isBytes {
			return rune(v.b[i-1]), 1
		}
		return rune(v.s[i-1]), 1
	}
	if v.isBytes {
		return DecodeLastUTF8Rune(v.b[:i])
	}
	return DecodeLastUTF8Rune(v.s[:i])
}

// ScanStatus reports whether a bounded UCP scan completed normally or stopped
// on cancellation or work-step exhaustion.
type ScanStatus uint8

const (
	ScanOK ScanStatus = iota
	ScanCancelled
	ScanWorkLimit
)

// ErrChecker is satisfied by context.Context without importing context.
type ErrChecker interface {
	Err() error
}

// ScanTickLimit returns the cumulative scan-tick value at which a 64-tick work
// step charge would first exceed maxWork (or ^uint64(0) when !workLimited).
func ScanTickLimit(scanTicks uint32, workLimited bool, workUsed, maxWork uint64) uint64 {
	if !workLimited {
		return ^uint64(0)
	}
	if workUsed > maxWork {
		return uint64(scanTicks)
	}
	rem := maxWork - workUsed
	baseBlocks := uint64(scanTicks) >> 6
	if rem >= (^uint64(0)>>6)-baseBlocks {
		return ^uint64(0)
	}
	return (baseBlocks + rem + 1) << 6
}

func advanceScanTick(ctx ErrChecker, ticks *uint64, limitTick uint64) ScanStatus {
	t := *ticks + 1
	*ticks = t
	if ctx != nil && (t&255) == 0 {
		if ctx.Err() != nil {
			return ScanCancelled
		}
	}
	if t >= limitTick {
		return ScanWorkLimit
	}
	return ScanOK
}

// InitialGbProp returns the initial Grapheme_Cluster_Break property for the
// starter rune of an extended grapheme cluster.
func InitialGbProp(firstChar rune) uint16 {
	if firstChar >= 0x20 && firstChar < 0x7F {
		return UcpGbOther
	}
	return uint16(Lookup(firstChar).GbProp)
}

// GraphemeBreaksBefore returns nextChar's Grapheme_Cluster_Break property and
// whether a base grapheme boundary occurs between lgb and nextChar before ZWJ
// or Regional_Indicator pair rules.
func GraphemeBreaksBefore(lgb uint16, nextChar rune) (rgb uint16, breaks bool) {
	if nextChar >= 0x20 && nextChar < 0x7F && lgb != UcpGbPrepend {
		return UcpGbOther, true
	}
	rgb = uint16(Lookup(nextChar).GbProp)
	return rgb, (GbTable[lgb] & (uint32(1) << rgb)) == 0
}

// MatchExtUni advances past an extended grapheme cluster starting with firstChar
// (whose continuation begins at eptr), matching PRIV(extuni) in pcre2_extuni.c.
func MatchExtUni(
	ctx ErrChecker,
	subj Subject,
	firstChar rune,
	eptr, checkSubject, endSubject int,
	scanTicks uint32,
	limitTick uint64,
) (int, uint64, ScanStatus) {
	ticks := uint64(scanTicks)
	if endSubject > subj.len() {
		endSubject = subj.len()
	}
	if eptr >= endSubject {
		return eptr, ticks, ScanOK
	}
	limited := ctx != nil || limitTick != ^uint64(0)
	wasEpZWJ := false
	lgb := InitialGbProp(firstChar)
	for eptr < endSubject {
		if limited {
			if st := advanceScanTick(ctx, &ticks, limitTick); st != ScanOK {
				return 0, ticks, st
			}
		}
		c, sz := subj.decodeAt(eptr, endSubject)
		if sz <= 0 {
			break
		}
		rgb, breaks := GraphemeBreaksBefore(lgb, c)
		if breaks {
			break
		}
		if lgb == UcpGbZWJ && rgb == UcpGbExtendedPictographic && !wasEpZWJ {
			break
		}
		if lgb == UcpGbRegionalIndicator && rgb == UcpGbRegionalIndicator {
			ricount := 0
			if limited {
				if st := advanceScanTick(ctx, &ticks, limitTick); st != ScanOK {
					return 0, ticks, st
				}
			}
			_, prevSz := subj.decodeBefore(eptr)
			if prevSz <= 0 {
				break
			}
			bptr := eptr - prevSz
			stopped := false
			for bptr > checkSubject {
				if limited {
					if st := advanceScanTick(ctx, &ticks, limitTick); st != ScanOK {
						return 0, ticks, st
					}
				}
				prevC, sz2 := subj.decodeBefore(bptr)
				if sz2 <= 0 {
					stopped = true
					break
				}
				bptr -= sz2
				if uint16(Lookup(prevC).GbProp) != UcpGbRegionalIndicator {
					break
				}
				ricount++
			}
			if stopped || (ricount&1) != 0 {
				break
			}
		}
		wasEpZWJ = (lgb == UcpGbExtendedPictographic && rgb == UcpGbZWJ)
		if rgb != UcpGbExtend || lgb != UcpGbExtendedPictographic {
			lgb = rgb
		}
		eptr += sz
	}
	return eptr, ticks, ScanOK
}

func digitSetIndex(cu uint32) int {
	if cu <= DigitSets[0] {
		return 0
	}
	bot := 0
	top := len(DigitSets) - 1
	for top > bot+1 {
		mid := int(uint(top+bot) >> 1)
		if cu <= DigitSets[mid] {
			top = mid
		} else {
			bot = mid
		}
	}
	return top
}

// CheckScriptRun reports whether the substring [startPos, endPos) of subj forms
// a valid Unicode script run, matching PRIV(script_run) in pcre2_script_run.c.
func CheckScriptRun(
	ctx ErrChecker,
	subj Subject,
	startPos, endPos int,
	scanTicks uint32,
	limitTick uint64,
) (bool, uint64, ScanStatus) {
	const (
		scriptUnset = iota
		scriptMap
		scriptHanPending
		scriptHanHirakata
		scriptHanBopomofo
		scriptHanHangul
	)
	const (
		ucdMapSize  = int(UcpUnknown)/32 + 1
		fullMapSize = int(UcpScriptCount)/32 + 1
	)
	const (
		foundBopomofo = 1
		foundHiragana = 2
		foundKatakana = 4
		foundHangul   = 8
	)

	ticks := uint64(scanTicks)
	subjLen := subj.len()
	if endPos > subjLen {
		endPos = subjLen
	}
	ptr := startPos
	if ptr >= endPos {
		return true, ticks, ScanOK
	}
	limited := ctx != nil || limitTick != ^uint64(0)
	if limited {
		if st := advanceScanTick(ctx, &ticks, limitTick); st != ScanOK {
			return false, ticks, st
		}
	}
	c, sz := subj.decodeAt(ptr, subjLen)
	if sz <= 0 {
		return false, ticks, ScanOK
	}
	ptr += sz
	if ptr >= endPos {
		return true, ticks, ScanOK
	}

	requireState := scriptUnset
	var requireMap [fullMapSize]uint32
	var charMap [fullMapSize]uint32
	hasDigitset := false
	requireDigitset := 0

	for {
		ucd := Lookup(c)
		script := uint16(ucd.Script)
		if script == UcpUnknown {
			return false, ticks, ScanOK
		}

		scriptx := ucd.ScriptX()
		if scriptx != 0 || (script != UcpInherited && script != UcpCommon) {
			for i := 0; i < ucdMapSize; i++ {
				charMap[i] = ScriptSets[int(scriptx)+i]
			}
			for i := ucdMapSize; i < fullMapSize; i++ {
				charMap[i] = 0
			}
			if script != UcpCommon && script != UcpInherited {
				charMap[script/32] |= uint32(1) << (script % 32)
			}

			switch requireState {
			case scriptUnset:
				switch script {
				case UcpHan:
					requireState = scriptHanPending
				case UcpHiragana, UcpKatakana:
					requireState = scriptHanHirakata
				case UcpBopomofo:
					requireState = scriptHanBopomofo
				case UcpHangul:
					requireState = scriptHanHangul
				default:
					requireMap = charMap
					requireState = scriptMap
				}

			case scriptHanPending:
				if script != UcpHan {
					var chspecial uint32
					if scriptMapHasBit(&charMap, UcpBopomofo) {
						chspecial |= foundBopomofo
					}
					if scriptMapHasBit(&charMap, UcpHiragana) {
						chspecial |= foundHiragana
					}
					if scriptMapHasBit(&charMap, UcpKatakana) {
						chspecial |= foundKatakana
					}
					if scriptMapHasBit(&charMap, UcpHangul) {
						chspecial |= foundHangul
					}
					if chspecial == 0 {
						return false, ticks, ScanOK
					}
					if chspecial == foundBopomofo {
						requireState = scriptHanBopomofo
					} else if chspecial == (foundHiragana | foundKatakana) {
						requireState = scriptHanHirakata
					}
				}

			case scriptHanHirakata:
				if !scriptMapHasBit(&charMap, UcpHan) && !scriptMapHasBit(&charMap, UcpHiragana) && !scriptMapHasBit(&charMap, UcpKatakana) {
					return false, ticks, ScanOK
				}

			case scriptHanBopomofo:
				if !scriptMapHasBit(&charMap, UcpHan) && !scriptMapHasBit(&charMap, UcpBopomofo) {
					return false, ticks, ScanOK
				}

			case scriptHanHangul:
				if !scriptMapHasBit(&charMap, UcpHan) && !scriptMapHasBit(&charMap, UcpHangul) {
					return false, ticks, ScanOK
				}

			case scriptMap:
				ok := false
				for i := 0; i < fullMapSize; i++ {
					if (requireMap[i] & charMap[i]) != 0 {
						ok = true
						break
					}
				}
				if !ok {
					return false, ticks, ScanOK
				}
				switch script {
				case UcpHan:
					requireState = scriptHanPending
				case UcpHiragana, UcpKatakana:
					requireState = scriptHanHirakata
				case UcpBopomofo:
					requireState = scriptHanBopomofo
				case UcpHangul:
					requireState = scriptHanHangul
				default:
					for i := 0; i < fullMapSize; i++ {
						requireMap[i] &= charMap[i]
					}
				}
			}
		}

		if uint16(ucd.Chartype) == UcpNd {
			ds := digitSetIndex(uint32(c))
			if !hasDigitset {
				hasDigitset = true
				requireDigitset = ds
			} else if ds != requireDigitset {
				return false, ticks, ScanOK
			}
		}

		if ptr >= endPos {
			return true, ticks, ScanOK
		}
		if limited {
			if st := advanceScanTick(ctx, &ticks, limitTick); st != ScanOK {
				return false, ticks, st
			}
		}
		c, sz = subj.decodeAt(ptr, subjLen)
		if sz <= 0 {
			return false, ticks, ScanOK
		}
		ptr += sz
	}
}

func scriptMapHasBit(m *[int(UcpScriptCount)/32 + 1]uint32, s uint16) bool {
	return (m[s/32] & (uint32(1) << (s % 32))) != 0
}
