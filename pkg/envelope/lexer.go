package envelope

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

var (
	ErrEmptyInput       = errors.New("empty X12 input")
	ErrMissingISA       = errors.New("input must begin with 106-byte fixed ISA header")
	ErrTruncatedISA     = errors.New("truncated ISA header: missing 16 elements or segment terminator")
	ErrInvalidDelimiter = errors.New("invalid ISA delimiters")
	ErrLimitsExceeded   = errors.New("X12 structural limit exceeded")
)

// trimInterchangeGap removes leading ASCII whitespace (space, tab, CR, LF)
// and UTF-8 BOM sequences between or before X12 interchanges.
func trimInterchangeGap(raw []byte) []byte {
	for len(raw) > 0 {
		if raw[0] == ' ' || raw[0] == '\t' || raw[0] == '\r' || raw[0] == '\n' {
			raw = raw[1:]
			continue
		}
		if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
			raw = raw[3:]
			continue
		}
		break
	}
	return raw
}

// StripBOMAndLeadingWhitespace removes leading UTF-8 BOM and ASCII whitespace bytes.
func StripBOMAndLeadingWhitespace(raw []byte) []byte {
	return trimInterchangeGap(raw)
}

func trimLeadingCRLF(raw []byte) []byte {
	return trimInterchangeGap(raw)
}

func isAlphaNumOrSpace(b byte) bool {
	return (b >= '0' && b <= '9') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		b == ' '
}

// ExtractDelimiters inspects byte 0..ISA16+1 to extract element, component,
// segment, and repetition separators without assuming fixed offset 105.
func isPrintableASCIIDelim(b byte) bool {
	return b >= 0x21 && b <= 0x7E && !isAlphaNumOrSpace(b)
}

func isASCIIInfoSep(b byte) bool {
	return b >= 0x1C && b <= 0x1F
}

// isValidDelim accepts printable non-alphanumeric ASCII punctuation and the four
// ASC X12.6 ASCII Information Separators (0x1C FS, 0x1D GS, 0x1E RS, 0x1F US).
func isValidDelim(b byte) bool {
	return isPrintableASCIIDelim(b) || isASCIIInfoSep(b)
}

func isValidSegTerm(b byte) bool {
	return isValidDelim(b) || b == '\r' || b == '\n'
}

func ExtractDelimiters(buf []byte) (Delimiters, []string, error) {
	if len(buf) == 0 {
		return Delimiters{}, nil, ErrEmptyInput
	}
	if len(buf) < 4 || buf[0] != 'I' || buf[1] != 'S' || buf[2] != 'A' {
		return Delimiters{}, nil, ErrMissingISA
	}
	elemSep := buf[3]
	if !isValidDelim(elemSep) {
		return Delimiters{}, nil, ErrInvalidDelimiter
	}

	sepCount := 0
	isa16Idx := -1
	maxScan := len(buf)
	if maxScan > 256 {
		maxScan = 256
	}
	for i := 3; i < maxScan; i++ {
		if buf[i] == '\r' || buf[i] == '\n' {
			return Delimiters{}, nil, ErrTruncatedISA
		}
		if buf[i] == elemSep {
			sepCount++
			if sepCount == 16 {
				isa16Idx = i + 1
				break
			}
		}
	}
	if isa16Idx < 0 || isa16Idx+1 >= len(buf) {
		return Delimiters{}, nil, ErrTruncatedISA
	}

	compSep := buf[isa16Idx]
	segTerm := buf[isa16Idx+1]
	// Reject multi-character ISA16 before the segment terminator instead of silently
	// interpreting ISA16's second character as the segment terminator.
	if isa16Idx+2 < len(buf) {
		b2 := buf[isa16Idx+2]
		if !isValidSegTerm(segTerm) && isValidSegTerm(b2) {
			return Delimiters{}, nil, ErrInvalidDelimiter
		}
		if segTerm != '\r' && segTerm != '\n' && b2 != '\r' && b2 != '\n' && !isValidSegTerm(segTerm) {
			return Delimiters{}, nil, ErrInvalidDelimiter
		}
	}
	// If ISA16 contains extra characters before a real terminator (e.g. ISA*...*>>~ or ISA*...*>:~),
	// detect that ISA16 length != 1 and return ErrInvalidDelimiter rather than picking byte 2 as segTerm.
	if isValidDelim(compSep) && isValidDelim(segTerm) && compSep == segTerm {
		return Delimiters{}, nil, ErrInvalidDelimiter
	}
	if compSep == elemSep || !isValidDelim(compSep) {
		return Delimiters{}, nil, ErrInvalidDelimiter
	}
	if segTerm == elemSep || segTerm == compSep || !isValidSegTerm(segTerm) {
		return Delimiters{}, nil, ErrInvalidDelimiter
	}
	// Check whether the next bytes after ISA16+1 look like a valid segment start or EOF
	// (prevents treating 2nd char of a multi-char ISA16 like "GS" or ":\n" wrongly when ISA16="::").
	if isa16Idx+2 < len(buf) && isValidDelim(segTerm) && isAlphaNumOrSpace(buf[isa16Idx+2]) {
		// Standard case: e.g. ":~GS" -> buf[isa16Idx+2] is 'G'.
	}
	if isa16Idx+2 < len(buf) && isValidDelim(segTerm) && isValidDelim(buf[isa16Idx+2]) {
		// Reject multi-char ISA16 using any valid delimiter bytes before the real terminator
		// (e.g. ISA*...*:!~GS, ISA*...*^^~GS, ISA*...*>.~GS), while allowing blank segment
		// terminators (b2 == segTerm).
		if buf[isa16Idx+2] != segTerm && buf[isa16Idx+2] != elemSep {
			return Delimiters{}, nil, ErrInvalidDelimiter
		}
	}

	isaElems := splitByte(string(buf[:isa16Idx+1]), elemSep)
	if len(isaElems) != 17 {
		return Delimiters{}, nil, ErrTruncatedISA
	}

	var repSep byte
	var repStr string
	if isaVersionHasRepSep(isaElems[12]) {
		if len(isaElems[11]) == 1 && isaElems[11][0] != 'U' && isaElems[11][0] != ' ' {
			cand := isaElems[11][0]
			if cand == elemSep || cand == compSep || cand == segTerm {
				return Delimiters{}, nil, ErrInvalidDelimiter
			}
			if isValidDelim(cand) {
				repSep = cand
				repStr = formatDelimDisplay(repSep)
			}
			// Leave Repetition=0 on alphanumeric ISA11 (e.g. "A") so validateISA
			// reports TA105 code "016" instead of hard-failing delimiter extraction.
		}
	}

	d := Delimiters{
		Element:    elemSep,
		Component:  compSep,
		Segment:    segTerm,
		Repetition: repSep,
		ElementStr: formatDelimDisplay(elemSep),
		CompStr:    formatDelimDisplay(compSep),
		SegStr:     formatDelimDisplay(segTerm),
		RepStr:     repStr,
	}
	return d, isaElems, nil
}

func isaVersionHasRepSep(ver string) bool {
	v := strings.TrimSpace(ver)
	if len(v) != 5 {
		return false
	}
	for i := 0; i < 5; i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return v >= "00402"
}

func formatDelimDisplay(b byte) string {
	switch b {
	case '\n':
		return `\n`
	case '\r':
		return `\r`
	case 0x1C:
		return `\x1c`
	case 0x1D:
		return `\x1d`
	case 0x1E:
		return `\x1e`
	case 0x1F:
		return `\x1f`
	default:
		return string(b)
	}
}

func isISAPrefix(buf []byte) bool {
	return len(buf) >= 4 && buf[0] == 'I' && buf[1] == 'S' && buf[2] == 'A' && isValidDelim(buf[3])
}

// matchBinarySegment detects length-prefixed ASC X12 BIN or BDS segments at buf[pos:].
// BIN format: BIN<elem><len><elem><raw L bytes><term>
// BDS format: BDS<elem><filter><elem><len><elem><raw L bytes><term>
// Returns (true, elemCount, dataStart, dataEnd, segEnd, err) when a valid BIN/BDS prefix is matched.
// When err != nil (e.g. declared length exceeds MaxBinaryElementBytes or buffer), the caller returns err.
func matchBinarySegment(buf []byte, pos int, delims Delimiters, maxBinBytes int) (matched bool, elemCount int, dataStart int, dataEnd int, segEnd int, err error) {
	if pos+4 > len(buf) || buf[pos+3] != delims.Element {
		return false, 0, 0, 0, 0, nil
	}
	b0, b1, b2 := buf[pos], buf[pos+1], buf[pos+2]
	var lenFieldIdx int
	if b0 == 'B' && b1 == 'I' && b2 == 'N' {
		lenFieldIdx = 1
		elemCount = 3
	} else if b0 == 'B' && b1 == 'D' && b2 == 'S' {
		lenFieldIdx = 2
		elemCount = 4
	} else {
		return false, 0, 0, 0, 0, nil
	}

	cur := pos + 4
	for f := 1; f < lenFieldIdx; f++ {
		rel := bytes.IndexByte(buf[cur:], delims.Element)
		if rel < 0 {
			return false, 0, 0, 0, 0, nil
		}
		// Ensure we didn't cross a segment terminator before the length element.
		if bytes.IndexByte(buf[cur:cur+rel], delims.Segment) >= 0 {
			return false, 0, 0, 0, 0, nil
		}
		cur += rel + 1
	}
	lenEndRel := bytes.IndexByte(buf[cur:], delims.Element)
	if lenEndRel <= 0 || lenEndRel > 18 {
		return false, 0, 0, 0, 0, nil
	}
	lenBytes := buf[cur : cur+lenEndRel]
	var binLen int64
	for _, c := range lenBytes {
		if c < '0' || c > '9' {
			return false, 0, 0, 0, 0, nil
		}
		binLen = binLen*10 + int64(c-'0')
		if binLen > int64(maxBinBytes) {
			return true, 0, 0, 0, 0, fmt.Errorf("%w: binary segment length %d exceeds max %d bytes", ErrLimitsExceeded, binLen, maxBinBytes)
		}
	}
	dataStart = cur + lenEndRel + 1
	if int64(len(buf)-dataStart) < binLen+1 {
		// Not enough bytes for binary payload + segment terminator; fall back to normal scan.
		return false, 0, 0, 0, 0, nil
	}
	dataEnd = dataStart + int(binLen)
	if buf[dataEnd] != delims.Segment {
		return false, 0, 0, 0, 0, nil
	}
	return true, elemCount, dataStart, dataEnd, dataEnd + 1, nil
}

func splitByte(s string, sep byte) []string {
	n := 1
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			n++
		}
	}
	out := make([]string, 0, n)
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func trimSegmentNoiseBounds(buf []byte, start, end int, segTerm byte) (int, int) {
	for start < end && ((buf[start] == '\r' && segTerm != '\r') || (buf[start] == '\n' && segTerm != '\n')) {
		start++
	}
	for end > start && ((buf[end-1] == '\r' && segTerm != '\r') || (buf[end-1] == '\n' && segTerm != '\n')) {
		end--
	}
	return start, end
}

type segSpan struct {
	trimStart  int
	trimEnd    int
	segEnd     int
	elemCount  int
	binDataPos int // >0 when BIN02 or BDS03 length-prefixed payload starts here
	binDataEnd int // exclusive end of length-prefixed binary payload
}

// Parse lexes the first X12 interchange in raw using DefaultLimits.
func Parse(raw []byte) (*Interchange, error) {
	return ParseWithLimits(raw, DefaultLimits)
}

// ParseWithLimits lexes the first X12 interchange in raw with bounded allocations.
func ParseWithLimits(raw []byte, limits ParseLimits) (*Interchange, error) {
	limits = limits.withDefaults()
	buf := StripBOMAndLeadingWhitespace(raw)
	ic, consumed, _, err := parseSingleInterchange(buf, limits)
	if err != nil {
		return nil, err
	}
	rest := trimInterchangeGap(buf[consumed:])
	if len(rest) > 0 {
		if isISAPrefix(rest) {
			ic.HasTrailingISA = true
		} else {
			ic.HasTrailingData = true
		}
	}
	return ic, nil
}

// ParseAll lexes one or more concatenated X12 interchanges from raw using DefaultLimits.
func ParseAll(raw []byte) ([]*Interchange, error) {
	return ParseAllWithLimits(raw, DefaultLimits)
}

// ParseAllWithLimits lexes all concatenated interchanges in raw while enforcing
// cumulative segment and element budgets across the full payload.
func ParseAllWithLimits(raw []byte, limits ParseLimits) ([]*Interchange, error) {
	limits = limits.withDefaults()
	buf := StripBOMAndLeadingWhitespace(raw)
	if len(buf) == 0 {
		return nil, ErrEmptyInput
	}
	rem := limits
	var out []*Interchange
	for len(buf) > 0 {
		ic, consumed, totalElems, err := parseSingleInterchange(buf, rem)
		if err != nil {
			return nil, err
		}
		out = append(out, ic)
		rem.MaxSegments -= len(ic.RawSegments)
		rem.MaxTotalElements -= totalElems

		rest := trimInterchangeGap(buf[consumed:])
		if len(rest) == 0 {
			break
		}
		if isISAPrefix(rest) {
			if rem.MaxSegments <= 0 || rem.MaxTotalElements <= 0 {
				return nil, fmt.Errorf("%w: cumulative segment or element budget exceeded", ErrLimitsExceeded)
			}
			buf = rest
			continue
		}
		ic.HasTrailingData = true
		break
	}
	return out, nil
}

func parseSingleInterchange(buf []byte, limits ParseLimits) (*Interchange, int, int, error) {
	delims, _, err := ExtractDelimiters(buf)
	if err != nil {
		return nil, 0, 0, err
	}

	// Pass 1: Scan byte slice with zero allocations to count segments/elements and find IEA.
	var spans []segSpan
	totalElems := 0
	icEnd := len(buf)

	pos := 0
	for pos < len(buf) {
		segStart := pos
		// Skip leading CR/LF noise before checking BIN/BDS or duplicate ISA.
		for segStart < len(buf) && ((buf[segStart] == '\r' && delims.Segment != '\r') || (buf[segStart] == '\n' && delims.Segment != '\n')) {
			segStart++
		}
		if segStart >= len(buf) {
			break
		}

		// Duplicate unclosed ISA: stop the current interchange cleanly before the second ISA
		// so the first interchange fails with ERR_MISSING_IEA (TA105=023) and ParseAll parses both.
		if len(spans) > 0 && isISAPrefix(buf[segStart:]) {
			icEnd = segStart
			break
		}

		// Check length-prefixed binary segments (BIN / BDS).
		if matched, binElems, dStart, dEnd, sEnd, binErr := matchBinarySegment(buf, segStart, delims, limits.MaxBinaryElementBytes); binErr != nil {
			return nil, 0, 0, binErr
		} else if matched {
			if len(spans)+1 > limits.MaxSegments {
				return nil, 0, 0, fmt.Errorf("%w: segment count exceeds max %d", ErrLimitsExceeded, limits.MaxSegments)
			}
			totalElems += binElems
			if totalElems > limits.MaxTotalElements {
				return nil, 0, 0, fmt.Errorf("%w: total element count exceeds max %d", ErrLimitsExceeded, limits.MaxTotalElements)
			}
			spans = append(spans, segSpan{
				trimStart:  segStart,
				trimEnd:    dEnd,
				segEnd:     sEnd,
				elemCount:  binElems,
				binDataPos: dStart,
				binDataEnd: dEnd,
			})
			pos = sEnd
			continue
		}

		idx := bytes.IndexByte(buf[pos:], delims.Segment)
		var sliceEnd, nextPos int
		if idx < 0 {
			sliceEnd = len(buf)
			nextPos = len(buf)
		} else {
			sliceEnd = pos + idx
			nextPos = pos + idx + 1
		}

		tStart, tEnd := trimSegmentNoiseBounds(buf, pos, sliceEnd, delims.Segment)
		pos = nextPos
		if tStart >= tEnd {
			continue
		}

		if len(spans)+1 > limits.MaxSegments {
			return nil, 0, 0, fmt.Errorf("%w: segment count exceeds max %d", ErrLimitsExceeded, limits.MaxSegments)
		}

		elemCount := 1
		elemStart := tStart
		var firstElem []byte
		for i := tStart; i < tEnd; i++ {
			if buf[i] == delims.Element {
				if firstElem == nil {
					firstElem = buf[elemStart:i]
				}
				if i-elemStart > limits.MaxElementBytes {
					return nil, 0, 0, fmt.Errorf("%w: element length exceeds max %d bytes", ErrLimitsExceeded, limits.MaxElementBytes)
				}
				elemCount++
				if elemCount > limits.MaxElementsPerSegment {
					return nil, 0, 0, fmt.Errorf("%w: segment element count exceeds max %d", ErrLimitsExceeded, limits.MaxElementsPerSegment)
				}
				elemStart = i + 1
			}
		}
		if firstElem == nil {
			firstElem = buf[elemStart:tEnd]
		}
		if tEnd-elemStart > limits.MaxElementBytes {
			return nil, 0, 0, fmt.Errorf("%w: element length exceeds max %d bytes", ErrLimitsExceeded, limits.MaxElementBytes)
		}
		totalElems += elemCount
		if totalElems > limits.MaxTotalElements {
			return nil, 0, 0, fmt.Errorf("%w: total element count exceeds max %d", ErrLimitsExceeded, limits.MaxTotalElements)
		}

		spans = append(spans, segSpan{
			trimStart: tStart,
			trimEnd:   tEnd,
			segEnd:    nextPos,
			elemCount: elemCount,
		})

		if len(firstElem) == 3 && firstElem[0] == 'I' && firstElem[1] == 'E' && firstElem[2] == 'A' {
			icEnd = nextPos
			break
		}
	}

	// Pass 2: One contiguous string allocation for the interchange slice + pooled element headers.
	inputStr := string(buf[:icEnd])
	rawSegs := make([]Segment, len(spans))
	elemPool := make([]string, totalElems)

	elemCursor := 0
	for i, sp := range spans {
		rawStr := inputStr[sp.trimStart:sp.trimEnd]
		elems := elemPool[elemCursor : elemCursor+sp.elemCount : elemCursor+sp.elemCount]
		elemCursor += sp.elemCount

		if sp.binDataPos > 0 {
			// Split only header elements before binDataPos; preserve raw binary payload verbatim.
			hdrStr := inputStr[sp.trimStart : sp.binDataPos-1]
			eIdx := 0
			start := 0
			for j := 0; j < len(hdrStr); j++ {
				if hdrStr[j] == delims.Element {
					elems[eIdx] = hdrStr[start:j]
					eIdx++
					start = j + 1
				}
			}
			elems[eIdx] = hdrStr[start:]
			eIdx++
			elems[eIdx] = inputStr[sp.binDataPos:sp.binDataEnd]
		} else {
			eIdx := 0
			start := 0
			for j := 0; j < len(rawStr); j++ {
				if rawStr[j] == delims.Element {
					elems[eIdx] = rawStr[start:j]
					eIdx++
					start = j + 1
				}
			}
			elems[eIdx] = rawStr[start:]
		}

		rawSegs[i] = Segment{
			ID:       elems[0],
			Elements: elems,
			Raw:      rawStr,
		}
	}

	var isaElems []string
	if len(rawSegs) > 0 {
		isaElems = rawSegs[0].Elements
	}

	ic := &Interchange{
		Delimiters:  delims,
		ISA:         isaElems,
		RawSegments: rawSegs,
		ByteLen:     icEnd,
	}

	// Build functional group and transaction set hierarchy using subslices of rawSegs.
	type setMeta struct {
		st01, st02, st03   string
		startIdx, endIdx   int
		stStartByte        int
		seEndByte          int
		hasSE              bool
		declSE01, declSE02 string
	}
	type grpMeta struct {
		gsIdx              int
		hasGS, hasGE       bool
		gs01, gs02, gs03   string
		gs04, gs05, gs06   string
		gs07, gs08         string
		declGE01, declGE02 string
		sets               []setMeta
		strayIndices       []int
	}

	var groups []grpMeta
	curGrpIdx := -1
	curSetGrpIdx := -1
	curSetIdx := -1
	seenGS := false

	ensureGroupForOrphanST := func() int {
		groups = append(groups, grpMeta{})
		return len(groups) - 1
	}

	closeOpenSet := func(endSegIdx int, endByte int) {
		if curSetGrpIdx < 0 || curSetIdx < 0 {
			return
		}
		sm := &groups[curSetGrpIdx].sets[curSetIdx]
		sm.endIdx = endSegIdx
		if !sm.hasSE {
			sm.seEndByte = endByte
		}
		curSetGrpIdx = -1
		curSetIdx = -1
	}

	for i := range rawSegs {
		seg := &rawSegs[i]
		sp := spans[i]

		switch seg.ID {
		case "ISA":
			if curSetGrpIdx >= 0 {
				closeOpenSet(i, sp.trimStart)
			}
			curGrpIdx = -1

		case "GS":
			if curSetGrpIdx >= 0 {
				closeOpenSet(i, sp.trimStart)
			}
			seenGS = true
			groups = append(groups, grpMeta{
				gsIdx: i,
				hasGS: true,
				gs01:  seg.Elem(1),
				gs02:  seg.Elem(2),
				gs03:  seg.Elem(3),
				gs04:  seg.Elem(4),
				gs05:  seg.Elem(5),
				gs06:  seg.Elem(6),
				gs07:  seg.Elem(7),
				gs08:  seg.Elem(8),
			})
			curGrpIdx = len(groups) - 1

		case "ST":
			if curSetGrpIdx >= 0 {
				closeOpenSet(i, sp.trimStart)
			}
			if curGrpIdx < 0 {
				curGrpIdx = ensureGroupForOrphanST()
			}
			seg.PosInSet = 1
			gm := &groups[curGrpIdx]
			gm.sets = append(gm.sets, setMeta{
				st01:        seg.Elem(1),
				st02:        seg.Elem(2),
				st03:        seg.Elem(3),
				startIdx:    i,
				stStartByte: sp.trimStart,
			})
			curSetGrpIdx = curGrpIdx
			curSetIdx = len(gm.sets) - 1

		case "SE":
			if curSetGrpIdx >= 0 {
				gm := &groups[curSetGrpIdx]
				sm := &gm.sets[curSetIdx]
				seg.PosInSet = (i - sm.startIdx) + 1
				sm.hasSE = true
				sm.declSE01 = seg.Elem(1)
				sm.declSE02 = seg.Elem(2)
				sm.seEndByte = sp.segEnd
				closeOpenSet(i+1, sp.segEnd)
			} else if curGrpIdx >= 0 {
				groups[curGrpIdx].strayIndices = append(groups[curGrpIdx].strayIndices, i)
			} else {
				ic.StraySegments = append(ic.StraySegments, *seg)
			}

		case "GE":
			if curSetGrpIdx >= 0 {
				closeOpenSet(i, sp.trimStart)
			}
			if curGrpIdx >= 0 && groups[curGrpIdx].hasGS {
				gm := &groups[curGrpIdx]
				gm.hasGE = true
				gm.declGE01 = seg.Elem(1)
				gm.declGE02 = seg.Elem(2)
				curGrpIdx = -1
			} else {
				ic.StraySegments = append(ic.StraySegments, *seg)
			}

		case "IEA":
			if curSetGrpIdx >= 0 {
				closeOpenSet(i, sp.trimStart)
			}
			curGrpIdx = -1
			ic.HasIEA = true
			ic.DeclaredIEA01 = seg.Elem(1)
			ic.DeclaredIEA02 = seg.Elem(2)

		case "TA1":
			if curSetGrpIdx >= 0 {
				sm := &groups[curSetGrpIdx].sets[curSetIdx]
				seg.PosInSet = (i - sm.startIdx) + 1
				ic.MisplacedTA1Segments = append(ic.MisplacedTA1Segments, *seg)
			} else if curGrpIdx >= 0 {
				ic.MisplacedTA1Segments = append(ic.MisplacedTA1Segments, *seg)
			} else if seenGS {
				// Per ASC X12.5 §4.1.3, TA1 is only valid before the first GS.
				ic.MisplacedTA1Segments = append(ic.MisplacedTA1Segments, *seg)
			} else {
				ic.TA1Segments = append(ic.TA1Segments, *seg)
			}

		default:
			if curSetGrpIdx >= 0 {
				sm := &groups[curSetGrpIdx].sets[curSetIdx]
				seg.PosInSet = (i - sm.startIdx) + 1
			} else if curGrpIdx >= 0 {
				groups[curGrpIdx].strayIndices = append(groups[curGrpIdx].strayIndices, i)
			} else {
				ic.StraySegments = append(ic.StraySegments, *seg)
			}
		}
	}

	if curSetGrpIdx >= 0 {
		closeOpenSet(len(rawSegs), icEnd)
	}

	ic.Groups = make([]FunctionalGroup, len(groups))
	for gi, gm := range groups {
		fg := FunctionalGroup{
			GS01:            gm.gs01,
			GS02:            gm.gs02,
			GS03:            gm.gs03,
			GS04:            gm.gs04,
			GS05:            gm.gs05,
			GS06:            gm.gs06,
			GS07:            gm.gs07,
			GS08:            gm.gs08,
			HasGS:           gm.hasGS,
			HasGE:           gm.hasGE,
			DeclaredGE01:    gm.declGE01,
			DeclaredGE02:    gm.declGE02,
			TransactionSets: make([]TransactionSet, len(gm.sets)),
		}
		if gm.hasGS {
			fg.GSSegment = rawSegs[gm.gsIdx]
		}
		if len(gm.strayIndices) > 0 {
			fg.StraySegments = make([]Segment, len(gm.strayIndices))
			for k, idx := range gm.strayIndices {
				fg.StraySegments[k] = rawSegs[idx]
			}
		}
		for si, sm := range gm.sets {
			byteLen := 0
			if sm.seEndByte >= sm.stStartByte {
				byteLen = sm.seEndByte - sm.stStartByte
			}
			fg.TransactionSets[si] = TransactionSet{
				ST01:         sm.st01,
				ST02:         sm.st02,
				ST03:         sm.st03,
				Segments:     rawSegs[sm.startIdx:sm.endIdx:sm.endIdx],
				ByteLen:      byteLen,
				HasSE:        sm.hasSE,
				DeclaredSE01: sm.declSE01,
				DeclaredSE02: sm.declSE02,
			}
		}
		ic.Groups[gi] = fg
	}

	return ic, icEnd, totalElems, nil
}
