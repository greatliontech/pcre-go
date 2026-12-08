package pcre

const quoteMetaHex = "0123456789abcdef"

// QuoteMeta returns a pattern string that matches s literally under all
// non-[CompileConfig.Literal] PCRE2 syntax modes (including
// [CompileConfig.Extended] and [CompileConfig.ExtendedMore]) by quoting or
// escaping PCRE2 metacharacters, '#', extended-mode whitespace characters, and
// NUL bytes (0x00 encoded as \x00).
func QuoteMeta(s string) string {
	out := make([]byte, 0, len(s)*2)
	for i := 0; i < len(s); {
		if s[i] >= 0x80 {
			j := i + 1
			for j < len(s) && s[j] >= 0x80 {
				j++
			}
			out = append(out, '\\', 'Q')
			out = append(out, s[i:j]...)
			out = append(out, '\\', 'E')
			i = j
			continue
		}
		out = appendQuotedASCIIByte(out, s[i])
		i++
	}
	return string(out)
}

// QuoteMetaBytes returns a pattern byte slice that matches b literally under
// all non-[CompileConfig.Literal] PCRE2 syntax modes (including
// [CompileConfig.Extended] and [CompileConfig.ExtendedMore]) by quoting or
// escaping PCRE2 metacharacters, '#', extended-mode whitespace characters, and
// NUL bytes (0x00 encoded as \x00).
func QuoteMetaBytes(b []byte) []byte {
	out := make([]byte, 0, len(b)*2)
	for i := 0; i < len(b); {
		if b[i] >= 0x80 {
			j := i + 1
			for j < len(b) && b[j] >= 0x80 {
				j++
			}
			out = append(out, '\\', 'Q')
			out = append(out, b[i:j]...)
			out = append(out, '\\', 'E')
			i = j
			continue
		}
		out = appendQuotedASCIIByte(out, b[i])
		i++
	}
	return out
}

func appendQuotedASCIIByte(dst []byte, c byte) []byte {
	switch {
	case c == '\t':
		return append(dst, '\\', 't')
	case c == '\n':
		return append(dst, '\\', 'n')
	case c == '\f':
		return append(dst, '\\', 'f')
	case c < 0x20 || c == 0x7f:
		return append(dst, '\\', 'x', quoteMetaHex[c>>4], quoteMetaHex[c&0x0f])
	case (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
		return append(dst, c)
	default:
		return append(dst, '\\', c)
	}
}
