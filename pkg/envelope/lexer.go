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

func isValidSegTerm(b byte) bool {
	if isPrintableASCIIDelim(b) {
		return true
	}
	return b == '\r' || b == '\n' || (b >= 0x1C && b <= 0x1F)
}

func ExtractDelimiters(buf []byte) (Delimiters, []string, error) {
	if len(buf) == 0 {
		return Delimiters{}, nil, ErrEmptyInput
	}
	if len(buf) < 4 || buf[0] != 'I' || buf[1] != 'S' || buf[2] != 'A' {
		return Delimiters{}, nil, ErrMissingISA
	}
	elemSep := buf[3]
	if !isPrintableASCIIDelim(elemSep) {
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
	if compSep == elemSep || !isPrintableASCIIDelim(compSep) {
		return Delimiters{}, nil, ErrInvalidDelimiter
	}
	if segTerm == elemSep || segTerm == compSep || !isValidSegTerm(segTerm) {
		return Delimiters{}, nil, ErrInvalidDelimiter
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
			if !isPrintableASCIIDelim(cand) || cand == elemSep || cand == compSep || cand == segTerm {
				return Delimiters{}, nil, ErrInvalidDelimiter
			}
			repSep = cand
			repStr = string(repSep)
		}
	}

	d := Delimiters{
		Element:    elemSep,
		Component:  compSep,
		Segment:    segTerm,
		Repetition: repSep,
		ElementStr: string(elemSep),
		CompStr:    string(compSep),
		SegStr:     formatTermDisplay(segTerm),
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

func formatTermDisplay(b byte) string {
	switch b {
	case '\n':
		return `\n`
	case '\r':
		return `\r`
	case 0x1C:
		return `\x1c`
	default:
		return string(b)
	}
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
	trimStart int
	trimEnd   int
	segEnd    int
	elemCount int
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
		if len(rest) >= 3 && rest[0] == 'I' && rest[1] == 'S' && rest[2] == 'A' {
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
		if len(rest) >= 3 && rest[0] == 'I' && rest[1] == 'S' && rest[2] == 'A' {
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
			} else if curGrpIdx >= 0 {
				groups[curGrpIdx].strayIndices = append(groups[curGrpIdx].strayIndices, i)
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
