package envelope

import (
	"bytes"
	"strings"
)

// RedactOptions customizes PII and commercial redaction behavior.
type RedactOptions struct {
	// KeepSegments skips redaction for listed segment IDs (uppercase, e.g. "REF", "PID").
	KeepSegments map[string]bool
}

// Redact scrubs trading-partner PII, identifiers (ISA06/08, GS02/03, N1-N4, PER,
// G61, NTE/MSG/PID/G69, REF/N9/L11, MS1), and monetary amounts (PO1/IT1/CTP/TDS/SAC/AMT/TXI/L3/L1)
// while preserving exact element byte lengths, delimiters, and control/trailer counts.
func Redact(raw []byte) ([]byte, error) {
	return RedactWithOptions(raw, RedactOptions{})
}

// RedactWithOptions scrubs sensitive fields using opts across one or more interchanges.
func RedactWithOptions(raw []byte, opts RedactOptions) ([]byte, error) {
	ics, err := ParseAll(raw)
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	out.Grow(len(raw))

	for icIdx, ic := range ics {
		elemSep := ic.Delimiters.Element
		term := ic.Delimiters.Segment

		hadLF := bytes.Contains(raw, []byte{term, '\n'}) && term != '\n'
		hadCRLF := bytes.Contains(raw, []byte{term, '\r', '\n'}) && term != '\n' && term != '\r'

		for i, seg := range ic.RawSegments {
			elems := make([]string, len(seg.Elements))
			copy(elems, seg.Elements)

			if !opts.KeepSegments[seg.ID] {
				switch seg.ID {
				case "ISA":
					redactElem(elems, 2, 'X')
					redactElem(elems, 4, 'X')
					redactElem(elems, 6, 'X')
					redactElem(elems, 8, 'X')
				case "GS":
					redactElem(elems, 2, 'X')
					redactElem(elems, 3, 'X')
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
					for idx := 4; idx <= 8 && idx < len(elems); idx += 2 {
						redactElem(elems, idx, '9')
					}
					redactElem(elems, 9, 'X')
				case "G61":
					redactElem(elems, 2, 'X')
					redactElem(elems, 4, '9')
					redactElem(elems, 5, 'X')
				case "NTE":
					redactElem(elems, 2, 'X')
				case "MSG", "G69":
					redactElem(elems, 1, 'X')
				case "PID":
					redactElem(elems, 5, 'X')
				case "REF", "N9":
					redactElem(elems, 2, '9')
					redactElem(elems, 3, 'X')
				case "L11":
					redactElem(elems, 1, '9')
					redactElem(elems, 3, 'X')
				case "MS1":
					redactElem(elems, 1, 'X')
					redactElem(elems, 4, '9')
					redactElem(elems, 5, '9')
				case "PO1", "IT1":
					redactNumericPreserveDecimal(elems, 4)
				case "CTP":
					redactNumericPreserveDecimal(elems, 3)
					redactNumericPreserveDecimal(elems, 7)
				case "TDS":
					for idx := 1; idx < len(elems); idx++ {
						redactNumericPreserveDecimal(elems, idx)
					}
				case "SAC":
					redactNumericPreserveDecimal(elems, 5)
					redactNumericPreserveDecimal(elems, 7)
					redactNumericPreserveDecimal(elems, 8)
					redactElem(elems, 15, 'X')
				case "AMT":
					redactNumericPreserveDecimal(elems, 2)
				case "TXI":
					redactNumericPreserveDecimal(elems, 2)
					redactElem(elems, 9, '9')
				case "L3":
					redactNumericPreserveDecimal(elems, 5)
					redactNumericPreserveDecimal(elems, 7)
					redactNumericPreserveDecimal(elems, 8)
				case "L1":
					redactNumericPreserveDecimal(elems, 2)
					redactNumericPreserveDecimal(elems, 4)
					redactNumericPreserveDecimal(elems, 5)
					redactNumericPreserveDecimal(elems, 6)
					redactElem(elems, 12, 'X')
				}
			}

			out.WriteString(strings.Join(elems, string(elemSep)))
			out.WriteByte(term)
			isVeryLast := icIdx == len(ics)-1 && i == len(ic.RawSegments)-1
			if !isVeryLast || bytes.HasSuffix(bytes.TrimRight(raw, "\r\n"), []byte{term}) {
				if hadCRLF {
					out.WriteString("\r\n")
				} else if hadLF {
					out.WriteByte('\n')
				}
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
