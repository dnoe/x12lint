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
// G61, NTE/MSG/PID/G69, REF/N9/L11, MS1, ENT, DTP, BHT, K1-K3, MTX, PWK, PLB, MIA/MOA,
// ACT, EB/III, STC, BIN/BDS, B3, SPO, L5, N7, M7, SLN, ITA, ITD12, FOB03/07, SN/VV),
// and monetary amounts (zero-filled to keep 837/810 balances intact) while preserving
// exact element byte lengths, delimiters, NPI/SSCC-18 check digits, and control/trailer counts.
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
			segStart := pos
			for segStart < len(out) && ((out[segStart] == '\r' && term != '\r') || (out[segStart] == '\n' && term != '\n')) {
				segStart++
			}
			if segStart >= len(out) {
				break
			}

			// Length-prefixed binary segments (BIN / BDS): scrub raw payload bytes with 'X'.
			if matched, _, dStart, dEnd, sEnd, binErr := matchBinarySegment(out, segStart, delims, DefaultLimits.MaxBinaryElementBytes); binErr != nil {
				return nil, binErr
			} else if matched {
				segID := string(out[segStart : segStart+3])
				if !(len(opts.KeepSegments) > 0 && opts.KeepSegments[segID]) {
					for i := dStart; i < dEnd; i++ {
						out[i] = 'X'
					}
				}
				pos = sEnd
				continue
			}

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
		if !isISAPrefix(out[pos:]) {
			return nil, errors.New("unparsed trailing data after IEA trailer")
		}
	}

	return out, nil
}

func needsRedaction(id []byte) bool {
	switch len(id) {
	case 2:
		switch string(id) {
		case "GS", "N1", "N2", "N3", "N4", "K1", "K2", "K3", "N9", "B2", "B3",
			"L3", "L1", "L5", "N7", "M7", "HI", "EB":
			return true
		}
	case 3:
		switch string(id) {
		case "ISA", "PER", "G61", "NTE", "MSG", "G69", "PID", "REF", "MAN",
			"BEG", "BAK", "BIG", "BSN", "PRF", "W05", "W06", "W01", "W12",
			"OID", "B10", "L11", "MS1", "PO1", "IT1", "LIN", "CTP", "TDS",
			"SAC", "AMT", "TXI", "BPR", "TRN", "RMR", "ADX", "BCH", "BCA",
			"POC", "BIA", "BGN", "BHT", "NM1", "DMG", "CLM", "CLP", "CAS",
			"SVD", "SV1", "SV2", "SV3", "SVC", "SBR", "INS", "PAT", "ENT",
			"DTP", "MTX", "PWK", "PLB", "MIA", "MOA", "ACT", "III", "STC",
			"SPO", "SLN", "ITA", "ITD", "FOB":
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

func spanEqualsAny(buf []byte, spans [][2]int, idx int, wants ...string) bool {
	if idx < 0 || idx >= len(spans) {
		return false
	}
	b := bytes.TrimSpace(buf[spans[idx][0]:spans[idx][1]])
	for _, w := range wants {
		if len(b) == len(w) && string(b) == w {
			return true
		}
	}
	return false
}

func redactSSCC18Span(buf []byte, spans [][2]int, idx int) {
	if idx <= 0 || idx >= len(spans) {
		return
	}
	s, e := spans[idx][0], spans[idx][1]
	raw := buf[s:e]
	// Find trimmed bounds inside [s:e] to preserve any padding spaces.
	ts, te := s, e
	for ts < te && buf[ts] == ' ' {
		ts++
	}
	for te > ts && buf[te-1] == ' ' {
		te--
	}
	trimmed := buf[ts:te]
	startOffset := 0
	if len(trimmed) == 20 && trimmed[0] == '0' && trimmed[1] == '0' {
		startOffset = 2
	}
	if len(trimmed)-startOffset == 18 {
		allDigits := true
		for i := startOffset; i < len(trimmed); i++ {
			if trimmed[i] < '0' || trimmed[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			// Fill first 17 digits with '9' and compute exact GS1 Mod-10 check digit.
			sum := 0
			for i := 0; i < 17; i++ {
				trimmed[startOffset+i] = '9'
				if i%2 == 0 {
					sum += 9 * 3
				} else {
					sum += 9
				}
			}
			check := byte('0' + (10-(sum%10))%10)
			trimmed[startOffset+17] = check
			return
		}
	}
	_ = raw
	redactSpan(buf, spans, idx, '9', 0, 0)
}

func redactNPISpan(buf []byte, spans [][2]int, idx int) {
	if idx <= 0 || idx >= len(spans) {
		return
	}
	ts, te := spans[idx][0], spans[idx][1]
	for ts < te && buf[ts] == ' ' {
		ts++
	}
	for te > ts && buf[te-1] == ' ' {
		te--
	}
	if te-ts == 10 {
		allDigits := true
		for i := ts; i < te; i++ {
			if buf[i] < '0' || buf[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			for i := 0; i < 9; i++ {
				buf[ts+i] = '9'
			}
			if check, ok := computeNPICheckDigit(buf[ts : ts+9]); ok {
				buf[ts+9] = check
			}
			return
		}
	}
	redactSpan(buf, spans, idx, '9', 0, 0)
}

// redactC003DescSpan masks only component 7 (index 6, free-text description) of C003 composites.
func redactC003DescSpan(buf []byte, spans [][2]int, idx int, compSep, repSep byte) {
	if idx <= 0 || idx >= len(spans) || compSep == 0 {
		return
	}
	s, e := spans[idx][0], spans[idx][1]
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
		if compIdx >= 6 && c != ' ' && c != '-' {
			buf[i] = 'X'
		}
	}
}

// redactHICompositeSpan preserves C022-01 (qualifier, idx 0) and C022-03 (date fmt qual, idx 2),
// zero-fills C022-05 (monetary amount, idx 4), and masks C022-02/04/06/07/08.
func redactHICompositeSpan(buf []byte, spans [][2]int, idx int, compSep, repSep byte) {
	if idx <= 0 || idx >= len(spans) {
		return
	}
	s, e := spans[idx][0], spans[idx][1]
	if s >= e {
		return
	}
	if compSep == 0 || bytes.IndexByte(buf[s:e], compSep) < 0 {
		redactSpan(buf, spans, idx, '9', compSep, repSep)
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
		switch compIdx {
		case 0, 2:
			// Preserve code list qualifier (C022-01) and date format qualifier (C022-03).
		case 4:
			// C022-05 Monetary Amount: zero-fill digits preserving '.' and '-'.
			if c != '.' && c != '-' && c != ' ' {
				buf[i] = '0'
			}
		default:
			if c != ' ' && c != '-' && c != '.' {
				buf[i] = '9'
			}
		}
	}
}

func redactQualifierIDPairs(buf []byte, spans [][2]int, startQualIdx, endQualIdx int, compSep, repSep byte) {
	for qIdx := startQualIdx; qIdx <= endQualIdx && qIdx+1 < len(spans); qIdx += 2 {
		if spanEqualsAny(buf, spans, qIdx, "SN", "VV") {
			redactSpan(buf, spans, qIdx+1, '9', compSep, repSep)
		}
	}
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
	case "K2", "K3":
		redactSpan(buf, spans, 1, 'X', compSep, repSep)
	case "MTX":
		redactSpan(buf, spans, 2, 'X', compSep, repSep)
		redactSpan(buf, spans, 3, 'X', compSep, repSep)
	case "PWK":
		redactSpan(buf, spans, 6, '9', compSep, repSep)
		redactSpan(buf, spans, 7, 'X', compSep, repSep)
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
		if spanEquals(buf, spans, 1, "GM") {
			redactSSCC18Span(buf, spans, 2)
		} else if spanEqualsAny(buf, spans, 1, "CP", "SN", "VV") {
			redactSpan(buf, spans, 2, '9', compSep, repSep)
			redactSpan(buf, spans, 3, '9', compSep, repSep)
		}
		if spanEquals(buf, spans, 4, "GM") {
			redactSSCC18Span(buf, spans, 5)
		} else if spanEqualsAny(buf, spans, 4, "CP", "SN", "VV") {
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
	case "W01":
		redactQualifierIDPairs(buf, spans, 4, 6, compSep, repSep)
		redactQualifierIDPairs(buf, spans, 15, 15, compSep, repSep)
	case "W12":
		redactQualifierIDPairs(buf, spans, 7, 7, compSep, repSep)
		redactQualifierIDPairs(buf, spans, 17, 17, compSep, repSep)
		redactQualifierIDPairs(buf, spans, 21, 21, compSep, repSep)
	case "B2":
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "B3":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactSpan(buf, spans, 3, '9', compSep, repSep)
		redactZeroNumericSpan(buf, spans, 7, compSep, repSep)
	case "SPO":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
		redactSpan(buf, spans, 2, '9', compSep, repSep)
	case "L5":
		redactSpan(buf, spans, 2, 'X', compSep, repSep)
		redactSpan(buf, spans, 6, 'X', compSep, repSep)
	case "N7":
		redactSpan(buf, spans, 1, 'X', compSep, repSep)
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactSpan(buf, spans, 18, '9', compSep, repSep)
	case "M7":
		for idx := 1; idx <= 4 && idx < len(spans); idx++ {
			redactSpan(buf, spans, idx, '9', compSep, repSep)
		}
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
		redactZeroNumericSpan(buf, spans, 4, compSep, repSep)
		redactQualifierIDPairs(buf, spans, 6, 24, compSep, repSep)
	case "LIN":
		redactQualifierIDPairs(buf, spans, 2, 30, compSep, repSep)
	case "SLN":
		redactZeroNumericSpan(buf, spans, 6, compSep, repSep)
		redactQualifierIDPairs(buf, spans, 9, 27, compSep, repSep)
	case "CTP":
		redactZeroNumericSpan(buf, spans, 3, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 7, compSep, repSep)
	case "TDS":
		for idx := 1; idx < len(spans); idx++ {
			redactZeroNumericSpan(buf, spans, idx, compSep, repSep)
		}
	case "SAC":
		redactZeroNumericSpan(buf, spans, 5, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 7, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 8, compSep, repSep)
		redactSpan(buf, spans, 15, 'X', compSep, repSep)
	case "ITA":
		redactZeroNumericSpan(buf, spans, 6, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 7, compSep, repSep)
		redactSpan(buf, spans, 13, 'X', compSep, repSep)
	case "ITD":
		redactSpan(buf, spans, 12, 'X', compSep, repSep)
	case "FOB":
		redactSpan(buf, spans, 3, 'X', compSep, repSep)
		redactSpan(buf, spans, 7, 'X', compSep, repSep)
	case "AMT", "TXI":
		redactZeroNumericSpan(buf, spans, 2, compSep, repSep)
		if segID == "TXI" {
			redactSpan(buf, spans, 9, '9', compSep, repSep)
		}
	case "L3":
		redactZeroNumericSpan(buf, spans, 5, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 7, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 8, compSep, repSep)
	case "L1":
		redactZeroNumericSpan(buf, spans, 2, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 4, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 5, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 6, compSep, repSep)
		redactSpan(buf, spans, 12, 'X', compSep, repSep)
	case "BPR":
		redactZeroNumericSpan(buf, spans, 2, compSep, repSep)
		redactSpan(buf, spans, 7, '9', compSep, repSep)
		redactSpan(buf, spans, 9, '9', compSep, repSep)
		redactSpan(buf, spans, 10, '9', compSep, repSep)
		redactSpan(buf, spans, 11, '9', compSep, repSep)
		redactSpan(buf, spans, 13, '9', compSep, repSep)
		redactSpan(buf, spans, 15, '9', compSep, repSep)
		redactSpan(buf, spans, 16, '9', compSep, repSep)
		redactSpan(buf, spans, 18, '9', compSep, repSep)
		redactSpan(buf, spans, 19, '9', compSep, repSep)
		redactSpan(buf, spans, 20, '9', compSep, repSep)
		redactSpan(buf, spans, 21, '9', compSep, repSep)
	case "TRN":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactSpan(buf, spans, 3, '9', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "RMR":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		redactZeroNumericSpan(buf, spans, 4, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 5, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 6, compSep, repSep)
	case "ADX":
		redactZeroNumericSpan(buf, spans, 1, compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "BCH", "BCA":
		redactSpan(buf, spans, 3, '9', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
	case "POC":
		redactZeroNumericSpan(buf, spans, 6, compSep, repSep)
		redactQualifierIDPairs(buf, spans, 8, 26, compSep, repSep)
	case "BIA":
		redactSpan(buf, spans, 3, '9', compSep, repSep)
	case "BGN":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
	case "BHT":
		redactSpan(buf, spans, 3, '9', compSep, repSep)
	case "ENT":
		redactSpan(buf, spans, 4, '9', compSep, repSep)
		redactSpan(buf, spans, 7, '9', compSep, repSep)
	case "DTP":
		redactSpan(buf, spans, 3, '9', compSep, repSep)
	case "NM1":
		for idx := 3; idx <= 7; idx++ {
			redactSpan(buf, spans, idx, 'X', compSep, repSep)
		}
		if spanEquals(buf, spans, 8, "XX") {
			redactNPISpan(buf, spans, 9)
		} else {
			redactSpan(buf, spans, 9, '9', compSep, repSep)
		}
	case "DMG":
		redactSpan(buf, spans, 2, '9', compSep, repSep)
	case "CLM":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
		redactZeroNumericSpan(buf, spans, 2, compSep, repSep)
	case "SV1":
		redactC003DescSpan(buf, spans, 1, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 2, compSep, repSep)
	case "SV2":
		redactC003DescSpan(buf, spans, 2, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 3, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 7, compSep, repSep)
	case "SV3":
		redactC003DescSpan(buf, spans, 1, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 2, compSep, repSep)
	case "SVC":
		redactC003DescSpan(buf, spans, 1, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 2, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 3, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 5, compSep, repSep)
		redactC003DescSpan(buf, spans, 6, compSep, repSep)
	case "PLB":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
		redactSpan(buf, spans, 2, '9', compSep, repSep)
		for idx := 3; idx <= 13 && idx < len(spans); idx += 2 {
			redactCompositeValuesSpan(buf, spans, idx, '9', compSep, repSep)
			if idx+1 < len(spans) {
				redactZeroNumericSpan(buf, spans, idx+1, compSep, repSep)
			}
		}
	case "MIA":
		for _, idx := range []int{1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 24} {
			redactZeroNumericSpan(buf, spans, idx, compSep, repSep)
		}
		for _, idx := range []int{5, 20, 21, 22, 23} {
			redactSpan(buf, spans, idx, 'X', compSep, repSep)
		}
	case "MOA":
		redactZeroNumericSpan(buf, spans, 1, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 2, compSep, repSep)
		for idx := 3; idx <= 7 && idx < len(spans); idx++ {
			redactSpan(buf, spans, idx, 'X', compSep, repSep)
		}
		redactZeroNumericSpan(buf, spans, 8, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 9, compSep, repSep)
	case "ACT":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
		redactSpan(buf, spans, 2, 'X', compSep, repSep)
		redactSpan(buf, spans, 4, '9', compSep, repSep)
		redactSpan(buf, spans, 6, '9', compSep, repSep)
		redactSpan(buf, spans, 7, 'X', compSep, repSep)
	case "EB":
		redactSpan(buf, spans, 5, 'X', compSep, repSep)
		redactZeroNumericSpan(buf, spans, 7, compSep, repSep)
	case "III":
		for idx := 3; idx <= 9 && idx < len(spans); idx++ {
			redactSpan(buf, spans, idx, 'X', compSep, repSep)
		}
	case "STC":
		redactZeroNumericSpan(buf, spans, 4, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 5, compSep, repSep)
		redactSpan(buf, spans, 7, '9', compSep, repSep)
		redactSpan(buf, spans, 8, '9', compSep, repSep)
		redactSpan(buf, spans, 9, '9', compSep, repSep)
		redactSpan(buf, spans, 12, 'X', compSep, repSep)
	case "CLP":
		redactSpan(buf, spans, 1, '9', compSep, repSep)
		redactZeroNumericSpan(buf, spans, 3, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 4, compSep, repSep)
		redactZeroNumericSpan(buf, spans, 5, compSep, repSep)
		redactSpan(buf, spans, 7, '9', compSep, repSep)
	case "CAS":
		for idx := 3; idx <= 18 && idx < len(spans); idx += 3 {
			redactZeroNumericSpan(buf, spans, idx, compSep, repSep)
		}
	case "SVD":
		redactZeroNumericSpan(buf, spans, 2, compSep, repSep)
	case "SBR":
		redactSpan(buf, spans, 3, '9', compSep, repSep)
		redactSpan(buf, spans, 4, 'X', compSep, repSep)
	case "INS":
		redactSpan(buf, spans, 12, '9', compSep, repSep)
	case "PAT":
		redactSpan(buf, spans, 6, '9', compSep, repSep)
		redactZeroNumericSpan(buf, spans, 8, compSep, repSep)
	case "HI":
		for idx := 1; idx < len(spans); idx++ {
			redactHICompositeSpan(buf, spans, idx, compSep, repSep)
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

func redactZeroNumericSpan(buf []byte, spans [][2]int, idx int, compSep, repSep byte) {
	if idx <= 0 || idx >= len(spans) {
		return
	}
	s, e := spans[idx][0], spans[idx][1]
	for i := s; i < e; i++ {
		c := buf[i]
		if c == '.' || c == '-' || c == ' ' || (compSep != 0 && c == compSep) || (repSep != 0 && c == repSep) {
			continue
		}
		buf[i] = '0'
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
