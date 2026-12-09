package envelope

import (
	"bytes"
	"strings"
)

// Redact scrubs trading-partner PII (N1 name/ID, N2, N3, N4, PER) and monetary
// prices/totals (PO104, IT104, TDS, SAC05, AMT02) while preserving exact element
// byte lengths, delimiters, and control/trailer counts.
func Redact(raw []byte) ([]byte, error) {
	ic, err := Parse(raw)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	out.Grow(len(raw))

	elemSep := ic.Delimiters.Element
	term := ic.Delimiters.Segment

	// Preserve line ending style if input had CRLF/LF after segment terminators
	hadLF := bytes.Contains(raw, []byte{term, '\n'}) && term != '\n'
	hadCRLF := bytes.Contains(raw, []byte{term, '\r', '\n'}) && term != '\n' && term != '\r'

	for i, seg := range ic.RawSegments {
		elems := make([]string, len(seg.Elements))
		copy(elems, seg.Elements)

		switch seg.ID {
		case "N1":
			redactElem(elems, 2, 'X')
			redactElem(elems, 4, '9')
		case "N2", "N3":
			for idx := 1; idx < len(elems); idx++ {
				redactElem(elems, idx, 'X')
			}
		case "N4":
			redactElem(elems, 1, 'X')
			redactElem(elems, 3, '9')
		case "PER":
			redactElem(elems, 2, 'X')
			for idx := 4; idx < len(elems); idx += 2 {
				redactElem(elems, idx, '9')
			}
		case "PO1", "IT1":
			redactNumericPreserveDecimal(elems, 4)
		case "TDS":
			for idx := 1; idx < len(elems); idx++ {
				redactNumericPreserveDecimal(elems, idx)
			}
		case "SAC":
			redactNumericPreserveDecimal(elems, 5)
		case "AMT":
			redactNumericPreserveDecimal(elems, 2)
		}

		out.WriteString(strings.Join(elems, string(elemSep)))
		out.WriteByte(term)
		if i < len(ic.RawSegments)-1 || bytes.HasSuffix(bytes.TrimRight(raw, "\r\n"), []byte{term}) {
			if hadCRLF {
				out.WriteString("\r\n")
			} else if hadLF {
				out.WriteByte('\n')
			}
		}
	}
	return out.Bytes(), nil
}

func redactElem(elems []string, idx int, mask byte) {
	if idx <= 0 || idx >= len(elems) || elems[idx] == "" {
		return
	}
	buf := make([]byte, len(elems[idx]))
	for i := 0; i < len(elems[idx]); i++ {
		c := elems[idx][i]
		if c == ' ' || c == '-' {
			buf[i] = c
		} else {
			buf[i] = mask
		}
	}
	elems[idx] = string(buf)
}

func redactNumericPreserveDecimal(elems []string, idx int) {
	if idx <= 0 || idx >= len(elems) || elems[idx] == "" {
		return
	}
	buf := make([]byte, len(elems[idx]))
	for i := 0; i < len(elems[idx]); i++ {
		c := elems[idx][i]
		switch {
		case c >= '0' && c <= '9':
			buf[i] = '1'
		case c == '.' || c == '-':
			buf[i] = c
		default:
			buf[i] = '1'
		}
	}
	elems[idx] = string(buf)
}
