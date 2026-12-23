package envelope

import (
	"bytes"
	"errors"
)

// Format normalizes segment line breaks in an X12 interchange.
// When singleLine is true, segments are joined immediately after their terminator;
// otherwise each segment is emitted on its own line.
func Format(raw []byte, singleLine bool) ([]byte, error) {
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
	var out bytes.Buffer
	out.Grow(len(raw) + len(ics)*32)
	for _, ic := range ics {
		term := ic.Delimiters.Segment
		for _, seg := range ic.RawSegments {
			out.WriteString(seg.Raw)
			if term == '\n' {
				out.WriteByte('\n')
				continue
			}
			if term == '\r' {
				out.WriteByte('\r')
				if !singleLine {
					out.WriteByte('\n')
				}
				continue
			}
			out.WriteByte(term)
			if !singleLine {
				out.WriteByte('\n')
			}
		}
	}
	return out.Bytes(), nil
}
