package conformance

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/dnoe/x12lint/pkg/envelope"
)

var requestIDPattern = regexp.MustCompile(`^req_[0-9a-fA-F]+$`)

func isDigitsASCII(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// NormalizeJSONResponse validates dynamic response metadata (`request_id`,
// `parse_time_us`, and embedded `ack_x12` interchanges) and rewrites only those
// non-deterministic runtime values to canonical constants before golden comparison.
func NormalizeJSONResponse(raw []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var doc map[string]any
	if err := dec.Decode(&doc); err != nil {
		return "", fmt.Errorf("decode JSON response: %w", err)
	}
	if reqID, ok := doc["request_id"]; ok {
		s, isStr := reqID.(string)
		if !isStr || !requestIDPattern.MatchString(s) {
			return "", fmt.Errorf("invalid request_id %v (expected req_<hex>)", reqID)
		}
		doc["request_id"] = "req_<normalized>"
	}
	if pt, ok := doc["parse_time_us"]; ok {
		num, isNum := pt.(json.Number)
		if !isNum {
			return "", fmt.Errorf("invalid parse_time_us type %T", pt)
		}
		v, err := num.Int64()
		if err != nil || v < 0 {
			return "", fmt.Errorf("invalid parse_time_us value %q", num.String())
		}
		doc["parse_time_us"] = json.Number("0")
	}
	if ackRaw, ok := doc["ack_x12"]; ok {
		s, isStr := ackRaw.(string)
		if !isStr {
			return "", fmt.Errorf("invalid ack_x12 type %T", ackRaw)
		}
		if strings.TrimSpace(s) != "" {
			normAck, err := NormalizeAckX12(s)
			if err != nil {
				return "", fmt.Errorf("normalize embedded ack_x12: %w", err)
			}
			doc["ack_x12"] = normAck
		}
	}

	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// NormalizeAckX12 verifies that raw is one or more valid X12 acknowledgment
// interchanges using pkg/envelope, checks ISA09/ISA10 and GS04/GS05 timestamp
// formats, and normalizes only those wall-clock date/time fields to valid fixed
// X12 dates/times ("260101"/"0000" and "20260101"/"0000") so golden files remain
// valid X12 payloads.
func NormalizeAckX12(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		return "", fmt.Errorf("empty ack X12 payload")
	}
	ics, err := envelope.ParseAll([]byte(raw))
	if err != nil {
		return "", fmt.Errorf("ack failed envelope.ParseAll: %w", err)
	}
	for idx, ic := range ics {
		rep := envelope.ValidateDetailed(ic)
		if envelope.HasErrors(rep.All()) {
			return "", fmt.Errorf("ack interchange #%d failed envelope.ValidateDetailed: %s", idx+1, rep.All()[0].Message)
		}
		if len(ic.ISA) < 17 {
			return "", fmt.Errorf("ack interchange #%d missing full ISA header", idx+1)
		}
	}

	var out strings.Builder
	out.Grow(len(raw))

	rest := raw
	icIdx := 0
	for len(rest) > 0 {
		// Copy leading UTF-8 BOM and ASCII whitespace before/between interchanges.
		lead := 0
		for lead < len(rest) {
			if strings.HasPrefix(rest[lead:], "\xef\xbb\xbf") {
				lead += 3
				continue
			}
			if rest[lead] == ' ' || rest[lead] == '\t' || rest[lead] == '\r' || rest[lead] == '\n' {
				lead++
				continue
			}
			break
		}
		if lead > 0 {
			out.WriteString(rest[:lead])
			rest = rest[lead:]
		}
		if len(rest) == 0 {
			break
		}
		if icIdx >= len(ics) {
			out.WriteString(rest)
			break
		}
		delims := ics[icIdx].Delimiters
		icIdx++

		pos := 0
		for pos < len(rest) {
			termIdx := strings.IndexByte(rest[pos:], delims.Segment)
			var segRaw, suffix string
			if termIdx < 0 {
				segRaw = rest[pos:]
				pos = len(rest)
			} else {
				segRaw = rest[pos : pos+termIdx]
				suffix = string(delims.Segment)
				pos = pos + termIdx + 1
				for pos < len(rest) && (rest[pos] == '\r' || rest[pos] == '\n') && rest[pos] != delims.Segment {
					suffix += string(rest[pos])
					pos++
				}
			}

			// Preserve leading CR/LF inside a segment if segment terminator is not \r/\n.
			segLead := 0
			for segLead < len(segRaw) && ((segRaw[segLead] == '\r' && delims.Segment != '\r') || (segRaw[segLead] == '\n' && delims.Segment != '\n')) {
				segLead++
			}
			if segLead > 0 {
				out.WriteString(segRaw[:segLead])
			}
			segBody := segRaw[segLead:]
			elems := strings.Split(segBody, string(delims.Element))
			segID := elems[0]

			switch segID {
			case "ISA":
				if len(elems) < 17 {
					return "", fmt.Errorf("ISA has %d elements, want 17", len(elems))
				}
				if !isDigitsASCII(elems[9], 6) {
					return "", fmt.Errorf("invalid ISA09 timestamp %q", elems[9])
				}
				if !isDigitsASCII(elems[10], 4) {
					return "", fmt.Errorf("invalid ISA10 timestamp %q", elems[10])
				}
				elems[9] = "260101"
				elems[10] = "0000"
				out.WriteString(strings.Join(elems, string(delims.Element)))
			case "GS":
				if len(elems) < 9 {
					return "", fmt.Errorf("GS has %d elements, want 9", len(elems))
				}
				if !isDigitsASCII(elems[4], 8) {
					return "", fmt.Errorf("invalid GS04 date %q", elems[4])
				}
				if !isDigitsASCII(elems[5], 4) && !isDigitsASCII(elems[5], 6) && !isDigitsASCII(elems[5], 7) && !isDigitsASCII(elems[5], 8) {
					return "", fmt.Errorf("invalid GS05 time %q", elems[5])
				}
				elems[4] = "20260101"
				elems[5] = "0000"
				out.WriteString(strings.Join(elems, string(delims.Element)))
			default:
				out.WriteString(segBody)
			}
			out.WriteString(suffix)

			if segID == "IEA" {
				break
			}
		}
		rest = rest[pos:]
	}

	return out.String(), nil
}

// UnifiedLineDiff formats a readable contextual comparison when actual output
// differs from golden expectations.
func UnifiedLineDiff(wantLabel, gotLabel, want, got string) string {
	wantLines := strings.Split(strings.TrimRight(want, "\n"), "\n")
	gotLines := strings.Split(strings.TrimRight(got, "\n"), "\n")

	maxLen := len(wantLines)
	if len(gotLines) > maxLen {
		maxLen = len(gotLines)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "--- %s\n+++ %s\n", wantLabel, gotLabel)
	shown := 0
	for i := 0; i < maxLen; i++ {
		var wLine, gLine string
		hasW := i < len(wantLines)
		hasG := i < len(gotLines)
		if hasW {
			wLine = wantLines[i]
		}
		if hasG {
			gLine = gotLines[i]
		}
		if hasW && hasG && wLine == gLine {
			continue
		}
		fmt.Fprintf(&b, "@@ line %d @@\n", i+1)
		if hasW {
			fmt.Fprintf(&b, "-%s\n", wLine)
		}
		if hasG {
			fmt.Fprintf(&b, "+%s\n", gLine)
		}
		shown++
		if shown >= 30 {
			b.WriteString("... (diff truncated)\n")
			break
		}
	}
	return b.String()
}
