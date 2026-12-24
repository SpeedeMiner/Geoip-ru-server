package state

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// PlanningJSON returns the deterministic compact form used by state merge
// tie breakers and maintenance planning.
func PlanningJSON(v any, ascii bool) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		panic(err)
	}
	raw := strings.TrimSuffix(b.String(), "\n")
	var out strings.Builder
	inString := false
	for i := 0; i < len(raw); {
		if inString && raw[i] == '\\' {
			if !ascii && strings.HasPrefix(raw[i:], "\\u2028") {
				out.WriteRune('\u2028')
				i += 6
				continue
			}
			if !ascii && strings.HasPrefix(raw[i:], "\\u2029") {
				out.WriteRune('\u2029')
				i += 6
				continue
			}
			out.WriteString(raw[i : i+2])
			i += 2
			continue
		}
		r, n := utf8.DecodeRuneInString(raw[i:])
		i += n
		switch {
		case r == '"':
			inString = !inString
			out.WriteRune(r)
		case ascii && r >= 0x7f && r <= 0xffff:
			fmt.Fprintf(&out, "\\u%04x", r)
		case ascii && r > 0xffff:
			hi, lo := utf16.EncodeRune(r)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", hi, lo)
		default:
			out.WriteRune(r)
			if ascii && !inString && (r == ':' || r == ',') {
				out.WriteByte(' ')
			}
		}
	}
	return out.String()
}
