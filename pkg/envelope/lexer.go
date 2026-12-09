package envelope

import (
	"bytes"
	"errors"
	"strings"
)

var (
	ErrEmptyInput       = errors.New("empty X12 input")
	ErrMissingISA       = errors.New("input must begin with 106-byte fixed ISA header")
	ErrTruncatedISA     = errors.New("truncated ISA header: missing 16 elements or segment terminator")
	ErrInvalidDelimiter = errors.New("invalid ISA delimiters")
)

// StripBOMAndLeadingWhitespace removes a leading UTF-8 BOM and leading CR/LF bytes.
func StripBOMAndLeadingWhitespace(raw []byte) []byte {
	if len(raw) >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF {
		raw = raw[3:]
	}
	for len(raw) > 0 && (raw[0] == '\r' || raw[0] == '\n') {
		raw = raw[1:]
	}
	return raw
}

// ExtractDelimiters inspects byte 0..ISA16+1 to extract element, component,
// segment, and repetition separators without assuming fixed offset 105.
func ExtractDelimiters(buf []byte) (Delimiters, []string, error) {
	if len(buf) == 0 {
		return Delimiters{}, nil, ErrEmptyInput
	}
	if len(buf) < 4 || buf[0] != 'I' || buf[1] != 'S' || buf[2] != 'A' {
		return Delimiters{}, nil, ErrMissingISA
	}
	elemSep := buf[3]
	if elemSep == '\r' || elemSep == '\n' {
		return Delimiters{}, nil, ErrInvalidDelimiter
	}

	sepCount := 0
	isa16Idx := -1
	for i := 3; i < len(buf); i++ {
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
	if segTerm == elemSep {
		return Delimiters{}, nil, ErrInvalidDelimiter
	}

	isaElems := splitByte(string(buf[:isa16Idx+1]), elemSep)
	var repSep byte
	var repStr string
	if len(isaElems) > 12 && strings.TrimSpace(isaElems[12]) == "00501" {
		if len(isaElems[11]) == 1 && isaElems[11][0] != 'U' {
			repSep = isaElems[11][0]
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

func trimSegmentNoise(b []byte, segTerm byte) []byte {
	for len(b) > 0 && ((b[0] == '\r' && segTerm != '\r') || (b[0] == '\n' && segTerm != '\n')) {
		b = b[1:]
	}
	for len(b) > 0 && ((b[len(b)-1] == '\r' && segTerm != '\r') || (b[len(b)-1] == '\n' && segTerm != '\n')) {
		b = b[:len(b)-1]
	}
	return b
}

// Parse lexes raw X12 interchange bytes into framed groups and transaction sets.
func Parse(raw []byte) (*Interchange, error) {
	buf := StripBOMAndLeadingWhitespace(raw)
	delims, isaElems, err := ExtractDelimiters(buf)
	if err != nil {
		return nil, err
	}

	ic := &Interchange{
		Delimiters: delims,
		ISA:        isaElems,
		ByteLen:    len(buf),
	}

	var curGroup *FunctionalGroup
	var curSet *TransactionSet
	stStartOffset := -1

	pos := 0
	for pos < len(buf) {
		origPos := pos
		idx := bytes.IndexByte(buf[pos:], delims.Segment)
		var segEnd int
		var rawSlice []byte
		if idx < 0 {
			rawSlice = buf[pos:]
			segEnd = len(buf)
			pos = len(buf)
		} else {
			rawSlice = buf[pos : pos+idx]
			segEnd = pos + idx + 1
			pos = segEnd
		}

		segStartOffset := origPos
		trimmed := trimSegmentNoise(rawSlice, delims.Segment)
		if len(trimmed) == 0 {
			continue
		}
		// Adjust stStartOffset on ST to start of actual trimmed ST segment
		rawStr := string(trimmed)
		elems := splitByte(rawStr, delims.Element)
		id := ""
		if len(elems) > 0 {
			id = elems[0]
		}
		seg := Segment{
			ID:       id,
			Elements: elems,
			Raw:      rawStr,
		}

		switch id {
		case "GS":
			if curSet != nil {
				if curGroup == nil {
					ic.Groups = append(ic.Groups, FunctionalGroup{TransactionSets: []TransactionSet{*curSet}})
				} else {
					curGroup.TransactionSets = append(curGroup.TransactionSets, *curSet)
				}
				curSet = nil
			}
			if curGroup != nil {
				ic.Groups = append(ic.Groups, *curGroup)
			}
			curGroup = &FunctionalGroup{
				GS01:      seg.Elem(1),
				GS02:      seg.Elem(2),
				GS03:      seg.Elem(3),
				GS04:      seg.Elem(4),
				GS05:      seg.Elem(5),
				GS06:      seg.Elem(6),
				GS07:      seg.Elem(7),
				GS08:      seg.Elem(8),
				HasGS:     true,
				GSSegment: seg,
			}

		case "ST":
			if curSet != nil {
				if curGroup == nil {
					ic.Groups = append(ic.Groups, FunctionalGroup{TransactionSets: []TransactionSet{*curSet}})
				} else {
					curGroup.TransactionSets = append(curGroup.TransactionSets, *curSet)
				}
			}
			stStartOffset = segStartOffset
			seg.PosInSet = 1
			curSet = &TransactionSet{
				ST01:     seg.Elem(1),
				ST02:     seg.Elem(2),
				ST03:     seg.Elem(3),
				Segments: []Segment{seg},
			}

		case "SE":
			if curSet != nil {
				seg.PosInSet = len(curSet.Segments) + 1
				curSet.Segments = append(curSet.Segments, seg)
				curSet.HasSE = true
				curSet.DeclaredSE01 = seg.Elem(1)
				curSet.DeclaredSE02 = seg.Elem(2)
				if stStartOffset >= 0 && segEnd >= stStartOffset {
					curSet.ByteLen = segEnd - stStartOffset
				}
				if curGroup == nil {
					ic.Groups = append(ic.Groups, FunctionalGroup{TransactionSets: []TransactionSet{*curSet}})
				} else {
					curGroup.TransactionSets = append(curGroup.TransactionSets, *curSet)
				}
				curSet = nil
				stStartOffset = -1
			}

		case "GE":
			if curSet != nil {
				if curGroup == nil {
					ic.Groups = append(ic.Groups, FunctionalGroup{TransactionSets: []TransactionSet{*curSet}})
				} else {
					curGroup.TransactionSets = append(curGroup.TransactionSets, *curSet)
				}
				curSet = nil
			}
			if curGroup != nil {
				curGroup.HasGE = true
				curGroup.DeclaredGE01 = seg.Elem(1)
				curGroup.DeclaredGE02 = seg.Elem(2)
				ic.Groups = append(ic.Groups, *curGroup)
				curGroup = nil
			}

		case "IEA":
			if curSet != nil {
				if curGroup == nil {
					ic.Groups = append(ic.Groups, FunctionalGroup{TransactionSets: []TransactionSet{*curSet}})
				} else {
					curGroup.TransactionSets = append(curGroup.TransactionSets, *curSet)
				}
				curSet = nil
			}
			if curGroup != nil {
				ic.Groups = append(ic.Groups, *curGroup)
				curGroup = nil
			}
			ic.HasIEA = true
			ic.DeclaredIEA01 = seg.Elem(1)
			ic.DeclaredIEA02 = seg.Elem(2)

		default:
			if curSet != nil {
				seg.PosInSet = len(curSet.Segments) + 1
				curSet.Segments = append(curSet.Segments, seg)
			}
		}

		ic.RawSegments = append(ic.RawSegments, seg)
	}

	// Flush any unclosed ST/GS at EOF
	if curSet != nil {
		if stStartOffset >= 0 && len(buf) >= stStartOffset {
			curSet.ByteLen = len(buf) - stStartOffset
		}
		if curGroup == nil {
			ic.Groups = append(ic.Groups, FunctionalGroup{TransactionSets: []TransactionSet{*curSet}})
		} else {
			curGroup.TransactionSets = append(curGroup.TransactionSets, *curSet)
		}
	}
	if curGroup != nil {
		ic.Groups = append(ic.Groups, *curGroup)
	}

	return ic, nil
}
