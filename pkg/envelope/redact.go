package envelope

import (
	"bytes"
	"errors"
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

func skipInterchangeGapIdx(buf []byte, pos int) int {
	for pos < len(buf) {
		if buf[pos] == ' ' || buf[pos] == '\t' || buf[pos] == '\r' || buf[pos] == '\n' {
			pos++
			continue
		}
		if pos+3 <= len(buf) && buf[pos] == 0xEF && buf[pos+1] == 0xBB && buf[pos+2] == 0xBF {
			pos += 3
			continue
		}
		break
	}
	return pos
}

func normalizeRedactSegID(raw []byte, term byte) (string, bool) {
	start := 0
	end := len(raw)
	for start < end && (raw[start] == ' ' || raw[start] == '\t' || (raw[start] == '\r' && term != '\r') || (raw[start] == '\n' && term != '\n')) {
		start++
	}
	for end > start && (raw[end-1] == ' ' || raw[end-1] == '\t' || (raw[end-1] == '\r' && term != '\r') || (raw[end-1] == '\n' && term != '\n')) {
		end--
	}
	n := end - start
	if n == 0 || n > 8 {
		return "", false
	}
	var upper [8]byte
	for i := 0; i < n; i++ {
		c := raw[start+i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		upper[i] = c
	}
	return string(upper[:n]), true
}

// RedactWithOptions scrubs sensitive fields using opts across one or more interchanges
// by mutating a copy of raw in place, guaranteeing exact byte-length and delimiter preservation.
func RedactWithOptions(raw []byte, opts RedactOptions) ([]byte, error) {
	ics, err := ParseAll(raw)
	if err != nil {
		return nil, err
	}
	for _, ic := range ics {
		if !ic.HasIEA {
			return nil, errors.New("incomplete X12 interchange: missing IEA trailer")
		}
		if ic.HasTrailingData {
			return nil, errors.New("unparsed trailing data after IEA trailer")
		}
	}

	out := append([]byte(nil), raw...)
	pos := skipInterchangeGapIdx(out, 0)

	spansBuf := make([][2]int, 0, 32)
	for pos < len(out) {
		delims, _, err := ExtractDelimiters(out[pos:])
		if err != nil {
			return nil, err
		}
		elemSep := delims.Element
		compSep := delims.Component
		repSep := delims.Repetition
		term := delims.Segment

		foundIEA := false
		for pos < len(out) {
			idx := bytes.IndexByte(out[pos:], term)
			var sliceEnd, nextPos int
			if idx < 0 {
				sliceEnd = len(out)
				nextPos = len(out)
			} else {
				sliceEnd = pos + idx
				nextPos = pos + idx + 1
			}

			tStart, tEnd := trimSegmentNoiseBounds(out, pos, sliceEnd, term)
			pos = nextPos
			if tStart >= tEnd {
				continue
			}

			idEnd := tEnd
			if sep := bytes.IndexByte(out[tStart:tEnd], elemSep); sep >= 0 {
				idEnd = tStart + sep
			}
			if rawID := out[tStart:idEnd]; len(rawID) == 3 && rawID[0] == 'I' && rawID[1] == 'E' && rawID[2] == 'A' {
				foundIEA = true
				break
			}
			segID, ok := normalizeRedactSegID(out[tStart:idEnd], term)
			if !ok {
				continue
			}
			if !needsRedaction([]byte(segID)) {
				continue
			}
			if len(opts.KeepSegments) > 0 && opts.KeepSegments[segID] {
				continue
			}

			spansBuf = splitElemSpansInto(spansBuf, out, tStart, tEnd, elemSep)
			redactSegmentSpans(out, spansBuf, segID, compSep, repSep)
		}
		if !foundIEA {
			return nil, errors.New("incomplete X12 interchange: missing IEA trailer")
		}

		pos = skipInterchangeGapIdx(out, pos)
		if pos >= len(out) {
			break
		}
		if pos+3 > len(out) || out[pos] != 'I' || out[pos+1] != 'S' || out[pos+2] != 'A' {
			return nil, errors.New("unparsed trailing data after IEA trailer")
		}
	}

	return out, nil
}

func needsRedaction(id []byte) bool {
	switch len(id) {
	case 2:
		switch string(id) {
		case "GS", "N1", "N2", "N3", "N4", "K1", "N9", "B2", "L3", "L1", "HI":
			return true
		}
	case 3:
		switch string(id) {
		case "ISA", "PER", "G61", "NTE", "MSG", "G69", "PID", "REF", "MAN",
			"BEG", "BAK", "BIG", "BSN", "PRF", "W05", "W06", "OID", "B10",
			"L11", "MS1", "PO1", "IT1", "CTP", "TDS", "SAC", "AMT", "TXI",
			"BPR", "TRN", "RMR", "ADX", "BCH", "BCA", "POC", "BIA", "BGN",
			"NM1", "DMG", "CLM", "CLP", "CAS", "SVD", "SBR", "INS", "PAT":
			return true
		}
	}
	return false
}

func splitElemSpansInto(dst [][2]int, buf []byte, start, end int, elemSep byte) [][2]int {
	dst = dst[:0]
	cur := start
	for i := start; i < end; i++ {
		if buf[i] == elemSep {
			dst = append(dst, [2]int{cur, i})
			cur = i + 1
		}
	}
	dst = append(dst, [2]int{cur, end})
	return dst
}

func spanEquals(buf []byte, spans [][2]int, idx int, want string) bool {
	if idx < 0 || idx >= len(spans) {
		return false
	}
	b := bytes.TrimSpace(buf[spans[idx][0]:spans[idx][1]])
	return len(b) == len(want) && string(b) == want
}

func redactSegmentSpans(buf []byte, spans [][2]int, segID string, compSep, repSep byte) {
	switch segID {
	case "ISA":
		redactSpan(buf, spans, 2, 'X', compSep, repSep)
		redactSpan(buf, spans, 4, 'X', compSep, repSep)
		redactSpan(buf, spans, 6, 'X', compSep, repSep)
		redactSpan(buf, spans, 8, 'X', compSep, repSep)
	case "GS":
		redactSpan(buf, spans, 2, 'X', compSep, repSep)
		redactSpan(buf, spans, 3, 'X', compSep, repSep)
	case "N1":
		redactSpan(buf, spans, 2, 'X', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "N2", "N3":
		for idx := 1; idx < len(spans); idx++ {
			redactSpan(buf, spans, idx, 'X', compSep, repSep)
		}
	case "N4":
		redactSpan(buf, spans, 1, 'X', compSep, repSep)
		redactSpan(buf, spans, 3, '9', compSep, repSep)
		redactSpan(buf, spans, 6, '9', compSep, repSep)
	case "PER":
		redactSpan(buf, spans, 2, 'X', compSep, repSep)
		for idx := 4; idx <= 8 && idx < len(spans); idx += 2 {
			redactSpan(buf, spans, idx, '9', compSep, repSep)
		}
		redactSpan(buf, spans, 9, 'X', compSep, repSep)
	case "G61":
		redactSpan(buf, spans, 2, 'X', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
		redactSpan(buf, spans, 5, 'X', compSep, repSep)
	case "NTE", "K1":
		redactSpan(buf, spans, 1, 'X', compSep, repSep)
		redactSpan(buf, spans, 2, 'X', compSep, repSep)
	case "MSG", "G69":
		redactSpan(buf, spans, 1, 'X', compSep, repSep)
	case "PID":
		redactSpan(buf, spans, 5, 'X', compSep, repSep)
	case "REF":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactSpan(buf, spans, 3, 'X', compSep, repSep)
		redactCompositeValuesSpan(buf, spans, 4, '9', compSep, repSep)
	case "N9":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactSpan(buf, spans, 3, 'X', compSep, repSep)
		redactCompositeValuesSpan(buf, spans, 7, '9', compSep, repSep)
	case "MAN":
		if spanEquals(buf, spans, 1, "CP") {
			redactSpan(buf, spans, 2, '9', compSep, repSep)
			redactSpan(buf, spans, 3, '9', compSep, repSep)
		}
		if spanEquals(buf, spans, 4, "CP") {
			redactSpan(buf, spans, 5, '9', compSep, repSep)
			redactSpan(buf, spans, 6, '9', compSep, repSep)
		}
	case "BEG", "BAK":
		redactSpan(buf, spans, 3, '9', compSep, repSep)
	case "BIG":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "BSN":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
	case "PRF":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
	case "W05":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactSpan(buf, spans, 3, '9', compSep, repSep)
	case "W06":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
		redactSpan(buf, spans, 5, '9', compSep, repSep)
		redactSpan(buf, spans, 6, '9', compSep, repSep)
	case "B2":
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "OID", "B10":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
		redactSpan(buf, spans, 2, '9', compSep, repSep)
	case "L11":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
		redactSpan(buf, spans, 3, 'X', compSep, repSep)
	case "MS1":
		redactSpan(buf, spans, 1, 'X', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
		redactSpan(buf, spans, 5, '9', compSep, repSep)
	case "PO1", "IT1":
		redactNumericSpan(buf, spans, 4, compSep, repSep)
	case "CTP":
		redactNumericSpan(buf, spans, 3, compSep, repSep)
		redactNumericSpan(buf, spans, 7, compSep, repSep)
	case "TDS":
		for idx := 1; idx < len(spans); idx++ {
			redactNumericSpan(buf, spans, idx, compSep, repSep)
		}
	case "SAC":
		redactNumericSpan(buf, spans, 5, compSep, repSep)
		redactNumericSpan(buf, spans, 7, compSep, repSep)
		redactNumericSpan(buf, spans, 8, compSep, repSep)
		redactSpan(buf, spans, 15, 'X', compSep, repSep)
	case "AMT", "TXI":
		redactNumericSpan(buf, spans, 2, compSep, repSep)
		if segID == "TXI" {
			redactSpan(buf, spans, 9, '9', compSep, repSep)
		}
	case "L3":
		redactNumericSpan(buf, spans, 5, compSep, repSep)
		redactNumericSpan(buf, spans, 7, compSep, repSep)
		redactNumericSpan(buf, spans, 8, compSep, repSep)
	case "L1":
		redactNumericSpan(buf, spans, 2, compSep, repSep)
		redactNumericSpan(buf, spans, 4, compSep, repSep)
		redactNumericSpan(buf, spans, 5, compSep, repSep)
		redactNumericSpan(buf, spans, 6, compSep, repSep)
		redactSpan(buf, spans, 12, 'X', compSep, repSep)
	case "BPR":
		redactNumericSpan(buf, spans, 2, compSep, repSep)
		redactSpan(buf, spans, 7, '9', compSep, repSep)
		redactSpan(buf, spans, 9, '9', compSep, repSep)
		redactSpan(buf, spans, 10, '9', compSep, repSep)
		redactSpan(buf, spans, 11, '9', compSep, repSep)
		redactSpan(buf, spans, 13, '9', compSep, repSep)
		redactSpan(buf, spans, 15, '9', compSep, repSep)
	case "TRN":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactSpan(buf, spans, 3, '9', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "RMR":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactNumericSpan(buf, spans, 4, compSep, repSep)
		redactNumericSpan(buf, spans, 5, compSep, repSep)
		redactNumericSpan(buf, spans, 6, compSep, repSep)
	case "ADX":
		redactNumericSpan(buf, spans, 1, compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "BCH", "BCA":
		redactSpan(buf, spans, 3, '9', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "POC":
		redactNumericSpan(buf, spans, 6, compSep, repSep)
	case "BIA":
		redactSpan(buf, spans, 3, '9', compSep, repSep)
	case "BGN":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
	case "NM1":
		for idx := 3; idx <= 7; idx++ {
			redactSpan(buf, spans, idx, 'X', compSep, repSep)
		}
		redactSpan(buf, spans, 9, '9', compSep, repSep)
	case "DMG":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
	case "CLM":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
		redactNumericSpan(buf, spans, 2, compSep, repSep)
	case "CLP":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
		redactNumericSpan(buf, spans, 3, compSep, repSep)
		redactNumericSpan(buf, spans, 4, compSep, repSep)
		redactNumericSpan(buf, spans, 5, compSep, repSep)
		redactSpan(buf, spans, 7, '9', compSep, repSep)
	case "CAS":
		for idx := 3; idx <= 18 && idx < len(spans); idx += 3 {
			redactNumericSpan(buf, spans, idx, compSep, repSep)
		}
	case "SVD":
		redactNumericSpan(buf, spans, 2, compSep, repSep)
	case "SBR":
		redactSpan(buf, spans, 3, '9', compSep, repSep)
		redactSpan(buf, spans, 4, 'X', compSep, repSep)
	case "INS":
		redactSpan(buf, spans, 12, '9', compSep, repSep)
	case "PAT":
		redactSpan(buf, spans, 6, '9', compSep, repSep)
		redactNumericSpan(buf, spans, 8, compSep, repSep)
	case "HI":
		for idx := 1; idx < len(spans); idx++ {
			redactCompositeValuesSpan(buf, spans, idx, '9', compSep, repSep)
		}
	}
}

func redactSpan(buf []byte, spans [][2]int, idx int, mask, compSep, repSep byte) {
	if idx <= 0 || idx >= len(spans) {
		return
	}
	s, e := spans[idx][0], spans[idx][1]
	for i := s; i < e; i++ {
		c := buf[i]
		if c == ' ' || c == '-' || (compSep != 0 && c == compSep) || (repSep != 0 && c == repSep) {
			continue
		}
		buf[i] = mask
	}
}

func redactNumericSpan(buf []byte, spans [][2]int, idx int, compSep, repSep byte) {
	if idx <= 0 || idx >= len(spans) {
		return
	}
	s, e := spans[idx][0], spans[idx][1]
	for i := s; i < e; i++ {
		c := buf[i]
		if c == '.' || c == '-' || (compSep != 0 && c == compSep) || (repSep != 0 && c == repSep) {
			continue
		}
		buf[i] = '1'
	}
}

func redactCompositeValuesSpan(buf []byte, spans [][2]int, idx int, mask, compSep, repSep byte) {
	if idx <= 0 || idx >= len(spans) {
		return
	}
	s, e := spans[idx][0], spans[idx][1]
	if s >= e {
		return
	}
	if compSep == 0 || bytes.IndexByte(buf[s:e], compSep) < 0 {
		redactSpan(buf, spans, idx, mask, compSep, repSep)
		return
	}
	compIdx := 0
	for i := s; i < e; i++ {
		c := buf[i]
		if repSep != 0 && c == repSep {
			compIdx = 0
			continue
		}
		if c == compSep {
			compIdx++
			continue
		}
		if compIdx%2 == 1 && c != ' ' && c != '-' {
			buf[i] = mask
		}
	}
}
