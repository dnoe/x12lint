package envelope

import "bytes"

// Format normalizes segment line breaks in an X12 interchange.
// When singleLine is true, segments are joined immediately after their terminator;
// otherwise each segment is emitted on its own line.
func Format(raw []byte, singleLine bool) ([]byte, error) {
	ics, err := ParseAll(raw)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Grow(len(raw) + len(ics)*32)
	for idx, ic := range ics {
		term := ic.Delimiters.Segment
		if !singleLine && idx > 0 && term != '\n' && term != '\r' && term != 0 {
			out.WriteByte('\n')
		}
		for i, seg := range ic.RawSegments {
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
			if !singleLine && (i < len(ic.RawSegments)-1 || idx == len(ics)-1) {
				out.WriteByte('\n')
			}
		}
	}
	return out.Bytes(), nil
}
