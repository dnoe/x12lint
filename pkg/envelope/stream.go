package envelope

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// StreamOptions configures constant-memory streaming validation.
type StreamOptions struct {
	MaxIssues int // Maximum issues retained in StreamReport.Issues (default 1000).
}

// StreamReport summarizes a constant-memory streaming validation pass.
type StreamReport struct {
	Delimiters    Delimiters `json:"delimiters"`
	Bytes         int64      `json:"bytes"`
	Interchanges  int        `json:"interchanges"`
	Groups        int        `json:"groups"`
	Sets          int        `json:"sets"`
	Segments      int64      `json:"segments"`
	Claims        int64      `json:"claims"`
	ServiceLines  int64      `json:"service_lines"`
	NPIsChecked   int64      `json:"npis_checked"`
	TotalErrors   int64      `json:"total_errors"`
	TotalWarnings int64      `json:"total_warnings"`
	Truncated     bool       `json:"truncated,omitempty"`
	Issues        []Issue    `json:"issues,omitempty"`
}

// VerifyNPI validates a 10-digit US National Provider Identifier using the
// ISO 7812 Luhn algorithm with the CMS "80840" health-care prefix (constant 24).
func VerifyNPI(b []byte) bool {
	if len(b) != 10 {
		return false
	}
	// Constant sum contribution of prefix "80840" with Luhn doubling on positions
	// 1, 3, 5 (0-based from right of 15-digit string "80840" + 10-digit NPI) is 24.
	sum := 24
	for i := 0; i < 9; i++ {
		c := b[i]
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if i%2 == 0 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	last := b[9]
	if last < '0' || last > '9' {
		return false
	}
	check := (10 - (sum % 10)) % 10
	return int(last-'0') == check
}

// parseMoneyCents parses an ASCII decimal amount (e.g. "125.50", "100", "-12.5")
// into exact int64 minor units (cents) with zero heap allocations.
func parseMoneyCents(b []byte) (int64, bool) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return 0, false
	}
	neg := false
	i := 0
	if b[0] == '-' {
		neg = true
		i = 1
	} else if b[0] == '+' {
		i = 1
	}
	if i >= len(b) {
		return 0, false
	}
	var whole int64
	var frac int64
	fracDigits := 0
	seenDot := false
	seenDigit := false
	for ; i < len(b); i++ {
		c := b[i]
		if c == '.' {
			if seenDot {
				return 0, false
			}
			seenDot = true
			continue
		}
		if c < '0' || c > '9' {
			return 0, false
		}
		seenDigit = true
		d := int64(c - '0')
		if !seenDot {
			if whole > 9_000_000_000_000 {
				return 0, false
			}
			whole = whole*10 + d
		} else {
			if fracDigits < 2 {
				frac = frac*10 + d
				fracDigits++
			} else if d != 0 {
				// Sub-cent non-zero digit: reject exact-cent parse.
				return 0, false
			}
		}
	}
	if !seenDigit {
		return 0, false
	}
	if fracDigits == 1 {
		frac *= 10
	}
	cents := whole*100 + frac
	if neg {
		cents = -cents
	}
	return cents, true
}

// nthElem returns the 0-based element slice from seg separated by sep without allocating.
// Index 0 is the segment ID; index 1 is element 01, etc.
func nthElem(seg []byte, sep byte, target int) []byte {
	cur := 0
	start := 0
	for i := 0; i < len(seg); i++ {
		if seg[i] == sep {
			if cur == target {
				return seg[start:i]
			}
			cur++
			start = i + 1
		}
	}
	if cur == target {
		return seg[start:]
	}
	return nil
}

func isValidSegIDBytes(b []byte) bool {
	if len(b) < 2 || len(b) > 3 {
		return false
	}
	for i := 0; i < len(b); i++ {
		c := b[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

const (
	maxStreamSegBytes = 4 << 20
	maxDiagSnippetLen = 64
)

func truncateForDiag(b []byte, maxLen int) string {
	if maxLen <= 0 {
		maxLen = maxDiagSnippetLen
	}
	if len(b) <= maxLen {
		return string(b)
	}
	return string(b[:maxLen]) + "..."
}

func truncateStrForDiag(s string, maxLen int) string {
	if maxLen <= 0 {
		maxLen = maxDiagSnippetLen
	}
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func checkStreamSegmentBounds(seg []byte, elemSep byte) (tooManyElems bool, elemTooLong bool, badElemPos int) {
	elemIdx := 0
	start := 0
	for i := 0; i < len(seg); i++ {
		if seg[i] == elemSep {
			if i-start > DefaultLimits.MaxElementBytes {
				return false, true, elemIdx
			}
			elemIdx++
			if elemIdx >= DefaultLimits.MaxElementsPerSegment {
				return true, false, elemIdx
			}
			start = i + 1
		}
	}
	if len(seg)-start > DefaultLimits.MaxElementBytes {
		return false, true, elemIdx
	}
	return false, false, 0
}

func readSegment(br *bufio.Reader, segTerm byte, scratch *[]byte) ([]byte, int64, error) {
	line, err := br.ReadSlice(segTerm)
	if err == nil {
		if len(line)-1 > maxStreamSegBytes {
			return nil, int64(len(line)), fmt.Errorf("%w: single segment exceeds 4 MiB", ErrLimitsExceeded)
		}
		return line[:len(line)-1], int64(len(line)), nil
	}
	if !errors.Is(err, bufio.ErrBufferFull) {
		if errors.Is(err, io.EOF) {
			if len(line) > maxStreamSegBytes {
				return nil, int64(len(line)), fmt.Errorf("%w: single segment exceeds 4 MiB", ErrLimitsExceeded)
			}
			return line, int64(len(line)), io.EOF
		}
		return nil, 0, err
	}
	buf := (*scratch)[:0]
	buf = append(buf, line...)
	for {
		chunk, err2 := br.ReadSlice(segTerm)
		buf = append(buf, chunk...)
		if len(buf) > maxStreamSegBytes {
			return nil, int64(len(buf)), fmt.Errorf("%w: single segment exceeds 4 MiB", ErrLimitsExceeded)
		}
		if err2 == nil {
			*scratch = buf
			return buf[:len(buf)-1], int64(len(buf)), nil
		}
		if !errors.Is(err2, bufio.ErrBufferFull) {
			*scratch = buf
			if errors.Is(err2, io.EOF) {
				return buf, int64(len(buf)), io.EOF
			}
			return nil, 0, err2
		}
	}
}

func trimSegBytes(b []byte, segTerm byte) []byte {
	start := 0
	end := len(b)
	for start < end && ((b[start] == '\r' && segTerm != '\r') || (b[start] == '\n' && segTerm != '\n')) {
		start++
	}
	for end > start && ((b[end-1] == '\r' && segTerm != '\r') || (b[end-1] == '\n' && segTerm != '\n')) {
		end--
	}
	return b[start:end]
}

// StreamValidate performs a constant-memory (O(1) RAM) streaming validation pass
// over one or more concatenated X12 interchanges from r.
//
// It verifies ISA/GS/ST/SE/GE/IEA envelope framing, control-number matching,
// segment/set/group counts, GS01<->ST01 functional IDs, HL sequential & parent
// ordering, HIPAA 837 CLM-to-SV1/SV2/SV3 int64 cent balancing, NM1*XX NPI Luhn
// check digits, and SSCC-18 Modulo-10 check digits.
func StreamValidate(r io.Reader, opts StreamOptions) (*StreamReport, error) {
	maxIssues := opts.MaxIssues
	if maxIssues <= 0 {
		maxIssues = 1000
	}
	br := bufio.NewReaderSize(r, 256*1024)
	rep := &StreamReport{}

	addIssue := func(iss Issue) {
		if iss.Severity == "warning" {
			rep.TotalWarnings++
		} else {
			rep.TotalErrors++
		}
		if len(rep.Issues) < maxIssues {
			rep.Issues = append(rep.Issues, iss)
		} else {
			rep.Truncated = true
		}
	}

	// Skip optional UTF-8 BOM sequences and leading ASCII whitespace before/between ISAs.
	skipLeading := func() error {
		for {
			peek, err := br.Peek(3)
			if err != nil && !errors.Is(err, io.EOF) && len(peek) == 0 {
				return err
			}
			if len(peek) >= 3 && peek[0] == 0xEF && peek[1] == 0xBB && peek[2] == 0xBF {
				_, _ = br.Discard(3)
				rep.Bytes += 3
				continue
			}
			b, err := br.ReadByte()
			if err != nil {
				if errors.Is(err, io.EOF) {
					return io.EOF
				}
				return err
			}
			if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
				rep.Bytes++
				continue
			}
			_ = br.UnreadByte()
			return nil
		}
	}

	if err := skipLeading(); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, ErrEmptyInput
		}
		return nil, err
	}

	var scratch []byte
	var delims Delimiters
	var inInterchange bool
	var isa13 string
	var groupsInIC int

	var inGroup bool
	var gs01, gs06 string
	var setsInGroup int
	var seenST02 map[string]struct{}

	var inSet bool
	var st01, st02 string
	var segsInSet int
	var expectedHLSeq int
	var hlCountInSet int
	var lineItemCount int

	// Active 837 claim balancing state (O(1) RAM).
	var inClaim bool
	var claimID string
	var claimSegPos int
	var claimTotalCents int64
	var claimTotalValid bool
	var claimLinesSum int64
	var claimLineCount int

	flushClaim := func() {
		if !inClaim {
			return
		}
		if claimTotalValid && claimLineCount > 0 && claimLinesSum != claimTotalCents {
			addIssue(Issue{
				SegmentPos: claimSegPos,
				SegmentID:  "CLM",
				ElementPos: 2,
				Code:       "ERR_CLM_BALANCE_MISMATCH",
				Severity:   "error",
				Category:   "business",
				Scope:      "set",
				Message: fmt.Sprintf(
					"Claim %s (seg #%d): CLM02 total %d.%02d != sum of %d service lines %d.%02d",
					claimID, claimSegPos,
					claimTotalCents/100, absInt64(claimTotalCents%100),
					claimLineCount,
					claimLinesSum/100, absInt64(claimLinesSum%100),
				),
			})
		}
		inClaim = false
		claimID = ""
		claimTotalCents = 0
		claimTotalValid = false
		claimLinesSum = 0
		claimLineCount = 0
	}

	readNextISA := func() (bool, error) {
		if err := skipLeading(); err != nil {
			if errors.Is(err, io.EOF) {
				return false, nil
			}
			return false, err
		}
		peek, err := br.Peek(256)
		if err != nil && !errors.Is(err, io.EOF) && len(peek) == 0 {
			return false, err
		}
		if len(peek) == 0 {
			return false, nil
		}
		d, isaElems, err := ExtractDelimiters(peek)
		if err != nil {
			return false, err
		}
		if rep.Interchanges == 0 {
			rep.Delimiters = d
		}
		delims = d
		// Consume the ISA segment itself up to its terminator.
		_, n, err := readSegment(br, delims.Segment, &scratch)
		rep.Bytes += n
		if err != nil && !errors.Is(err, io.EOF) {
			return false, err
		}
		rep.Interchanges++
		rep.Segments++
		inInterchange = true
		isa13 = strings.TrimSpace(isaElems[13])
		groupsInIC = 0

		// Run existing ISA field validation on this 17-element header.
		icStub := &Interchange{Delimiters: d, ISA: isaElems}
		for _, iss := range validateISA(icStub) {
			addIssue(iss)
		}
		return true, nil
	}

	ok, err := readNextISA()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrEmptyInput
	}

	for {
		rawSeg, n, err := readSegment(br, delims.Segment, &scratch)
		rep.Bytes += n
		eof := errors.Is(err, io.EOF)
		if err != nil && !eof {
			return nil, err
		}

		seg := trimSegBytes(rawSeg, delims.Segment)
		if len(seg) == 0 {
			if eof {
				break
			}
			continue
		}

		rep.Segments++
		elemSep := delims.Element
		if tooMany, tooLong, badPos := checkStreamSegmentBounds(seg, elemSep); tooMany {
			segIDDiag := truncateForDiag(nthElem(seg, elemSep, 0), 16)
			addIssue(Issue{
				SegmentPos: segsInSet + 1,
				SegmentID:  segIDDiag,
				ElementPos: badPos,
				Code:       "ERR_TOO_MANY_ELEMENTS",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Segment %q at global segment #%d exceeds max %d elements", segIDDiag, rep.Segments, DefaultLimits.MaxElementsPerSegment),
			})
			if inSet {
				segsInSet++
			}
			if eof {
				break
			}
			continue
		} else if tooLong {
			segIDDiag := truncateForDiag(nthElem(seg, elemSep, 0), 16)
			addIssue(Issue{
				SegmentPos: segsInSet + 1,
				SegmentID:  segIDDiag,
				ElementPos: badPos,
				Code:       "ERR_ELEMENT_TOO_LONG",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Segment %q element #%d at global segment #%d exceeds max %d bytes", segIDDiag, badPos, rep.Segments, DefaultLimits.MaxElementBytes),
			})
			if inSet {
				segsInSet++
			}
			if eof {
				break
			}
			continue
		}
		segID := nthElem(seg, elemSep, 0)
		if !isValidSegIDBytes(segID) {
			segIDDiag := truncateForDiag(segID, maxDiagSnippetLen)
			addIssue(Issue{
				SegmentPos: segsInSet + 1,
				SegmentID:  segIDDiag,
				AK3Code:    "1",
				Code:       "ERR_INVALID_SEGMENT_ID",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Invalid segment ID %q at global segment #%d", segIDDiag, rep.Segments),
			})
			if eof {
				break
			}
			continue
		}

		// Fast dispatch on segment ID length & first bytes (zero allocations).
		switch len(segID) {
		case 2:
			switch {
			case segID[0] == 'G' && segID[1] == 'S':
				if inSet {
					flushClaim()
					addIssue(Issue{
						SegmentPos: segsInSet,
						SegmentID:  "SE",
						AK5Code:    "2",
						Code:       "ERR_MISSING_SE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST*%s*%s missing SE trailer before next GS", st01, st02),
					})
					inSet = false
				}
				if inGroup {
					addIssue(Issue{
						SegmentID: "GE",
						AK9Code:   "2",
						Code:      "ERR_MISSING_GE",
						Severity:  "error",
						Category:  "syntax",
						Scope:     "group",
						Message:   fmt.Sprintf("GS*%s*%s missing GE trailer before next GS", gs01, gs06),
					})
				}
				inGroup = true
				groupsInIC++
				rep.Groups++
				setsInGroup = 0
				seenST02 = make(map[string]struct{}, 16)
				gs01 = truncateForDiag(bytes.TrimSpace(nthElem(seg, elemSep, 1)), 8)
				gs06 = truncateForDiag(bytes.TrimSpace(nthElem(seg, elemSep, 6)), 16)
				gs04Bytes := bytes.TrimSpace(nthElem(seg, elemSep, 4))
				gs05Bytes := bytes.TrimSpace(nthElem(seg, elemSep, 5))
				gs04 := string(gs04Bytes)
				gs05 := string(gs05Bytes)
				if gs04 != "" && !isValidYYYYMMDD(gs04) {
					addIssue(Issue{
						SegmentID:  "GS",
						ElementPos: 4,
						Code:       "ERR_GS_DATE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "group",
						Message:    fmt.Sprintf("Invalid GS04 date %q (expected YYYYMMDD)", truncateForDiag(gs04Bytes, maxDiagSnippetLen)),
					})
				}
				if gs05 != "" && !isValidGSTime(gs05) {
					addIssue(Issue{
						SegmentID:  "GS",
						ElementPos: 5,
						Code:       "ERR_GS_TIME",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "group",
						Message:    fmt.Sprintf("Invalid GS05 time %q", truncateForDiag(gs05Bytes, maxDiagSnippetLen)),
					})
				}

			case segID[0] == 'S' && segID[1] == 'T':
				if inSet {
					flushClaim()
					addIssue(Issue{
						SegmentPos: segsInSet,
						SegmentID:  "SE",
						AK5Code:    "2",
						Code:       "ERR_MISSING_SE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST*%s*%s missing SE trailer before next ST", st01, st02),
					})
				}
				inSet = true
				setsInGroup++
				rep.Sets++
				segsInSet = 1
				expectedHLSeq = 1
				hlCountInSet = 0
				lineItemCount = 0
				st01 = truncateForDiag(bytes.TrimSpace(nthElem(seg, elemSep, 1)), 16)
				st02Bytes := bytes.TrimSpace(nthElem(seg, elemSep, 2))
				st02 = truncateForDiag(st02Bytes, maxDiagSnippetLen)
				if expGS := expectedGS01ForST01(st01); expGS != "" && gs01 != "" && gs01 != expGS {
					addIssue(Issue{
						SegmentPos: 1,
						SegmentID:  "ST",
						ElementPos: 1,
						AK5Code:    "1",
						Code:       "ERR_GS01_ST01_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST01=%s expects GS01=%s, got GS01=%s", st01, expGS, gs01),
					})
				}
				if len(st02Bytes) == 0 {
					addIssue(Issue{
						SegmentPos: 1,
						SegmentID:  "ST",
						ElementPos: 2,
						AK5Code:    "3",
						Code:       "ERR_ST_MISSING_CONTROL",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    "ST02 transaction set control number is empty",
					})
				} else if len(st02Bytes) > 9 {
					addIssue(Issue{
						SegmentPos: 1,
						SegmentID:  "ST",
						ElementPos: 2,
						AK5Code:    "3",
						BadVal:     st02,
						Code:       "ERR_ST02_INVALID",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST02 control number %q exceeds max 9 characters", st02),
					})
				} else if seenST02 != nil {
					if _, dup := seenST02[st02]; dup {
						addIssue(Issue{
							SegmentPos: 1,
							SegmentID:  "ST",
							ElementPos: 2,
							AK5Code:    "6",
							Code:       "ERR_ST_DUPLICATE_CONTROL",
							Severity:   "error",
							Category:   "syntax",
							Scope:      "set",
							Message:    fmt.Sprintf("Duplicate ST02 control number %q within GS*%s", st02, gs06),
						})
					} else if len(seenST02) < 100_000 {
						seenST02[st02] = struct{}{}
					}
				}

			case segID[0] == 'S' && segID[1] == 'E':
				if !inSet {
					addIssue(Issue{
						SegmentID: "SE",
						Code:      "ERR_STRAY_SE",
						Severity:  "error",
						Category:  "syntax",
						Message:   "SE segment encountered outside of an open ST..SE transaction set",
					})
					break
				}
				flushClaim()
				segsInSet++
				se01 := bytes.TrimSpace(nthElem(seg, elemSep, 1))
				se02Bytes := bytes.TrimSpace(nthElem(seg, elemSep, 2))
				se02Diag := truncateForDiag(se02Bytes, maxDiagSnippetLen)
				if decl, err := strconv.Atoi(string(se01)); err != nil || decl != segsInSet {
					addIssue(Issue{
						SegmentPos: segsInSet,
						SegmentID:  "SE",
						ElementPos: 1,
						AK5Code:    "4",
						Code:       "ERR_SE01_COUNT_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("SE01 declares %q segments, actual count is %d (ST02=%s)", truncateForDiag(se01, maxDiagSnippetLen), segsInSet, st02),
					})
				}
				if len(se02Bytes) > 9 || string(se02Bytes) != st02 {
					addIssue(Issue{
						SegmentPos: segsInSet,
						SegmentID:  "SE",
						ElementPos: 2,
						AK5Code:    "3",
						Code:       "ERR_SE02_CONTROL_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("SE02 control number %q does not match ST02 %q", se02Diag, st02),
					})
				}
				inSet = false

			case segID[0] == 'G' && segID[1] == 'E':
				if inSet {
					flushClaim()
					addIssue(Issue{
						SegmentPos: segsInSet,
						SegmentID:  "SE",
						AK5Code:    "2",
						Code:       "ERR_MISSING_SE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST*%s*%s missing SE trailer before GE", st01, st02),
					})
					inSet = false
				}
				if !inGroup {
					addIssue(Issue{
						SegmentID: "GE",
						Code:      "ERR_STRAY_GE",
						Severity:  "error",
						Category:  "syntax",
						Message:   "GE segment encountered outside of an open GS..GE group",
					})
					break
				}
				ge01 := bytes.TrimSpace(nthElem(seg, elemSep, 1))
				ge02Bytes := bytes.TrimSpace(nthElem(seg, elemSep, 2))
				ge02Diag := truncateForDiag(ge02Bytes, maxDiagSnippetLen)
				if decl, err := strconv.Atoi(string(ge01)); err != nil || decl != setsInGroup {
					addIssue(Issue{
						SegmentID:  "GE",
						ElementPos: 1,
						AK9Code:    "5",
						Code:       "ERR_GE01_COUNT_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "group",
						Message:    fmt.Sprintf("GE01 declares %q transaction sets, actual count is %d", truncateForDiag(ge01, maxDiagSnippetLen), setsInGroup),
					})
				}
				if string(ge02Bytes) != gs06 {
					addIssue(Issue{
						SegmentID:  "GE",
						ElementPos: 2,
						AK9Code:    "4",
						Code:       "ERR_GE02_CONTROL_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "group",
						Message:    fmt.Sprintf("GE02 control number %q does not match GS06 %q", ge02Diag, gs06),
					})
				}
				inGroup = false
				seenST02 = nil

			case segID[0] == 'H' && segID[1] == 'L':
				if inSet {
					flushClaim()
					segsInSet++
					hlCountInSet++
					hl01 := bytes.TrimSpace(nthElem(seg, elemSep, 1))
					hl02 := bytes.TrimSpace(nthElem(seg, elemSep, 2))
					hl01Diag := truncateForDiag(hl01, maxDiagSnippetLen)
					hl02Diag := truncateForDiag(hl02, maxDiagSnippetLen)
					idNum, err := strconv.Atoi(string(hl01))
					if err != nil || idNum != expectedHLSeq {
						addIssue(Issue{
							SegmentPos: segsInSet,
							SegmentID:  "HL",
							ElementPos: 1,
							AK3Code:    "8",
							AK4Code:    "7",
							Code:       "ERR_HL_NON_SEQUENTIAL",
							Severity:   "error",
							Category:   "business",
							Scope:      "set",
							Message:    fmt.Sprintf("Seg #%d (HL): expected sequential HL01 '%d', got %q", segsInSet, expectedHLSeq, hl01Diag),
						})
					}
					if len(hl02) > 0 {
						pNum, pErr := strconv.Atoi(string(hl02))
						if pErr != nil || pNum <= 0 || pNum >= expectedHLSeq {
							code := "ERR_HL_ORPHAN_PARENT"
							if pErr == nil && pNum == idNum {
								code = "ERR_HL_CYCLE"
							}
							addIssue(Issue{
								SegmentPos: segsInSet,
								SegmentID:  "HL",
								ElementPos: 2,
								AK3Code:    "8",
								AK4Code:    "7",
								Code:       code,
								Severity:   "error",
								Category:   "business",
								Scope:      "set",
								Message:    fmt.Sprintf("Seg #%d (HL): invalid parent HL02 %q for HL01 %q", segsInSet, hl02Diag, hl01Diag),
							})
						}
					}
					expectedHLSeq++
				}

			default:
				if inSet {
					segsInSet++
				}
			}

		case 3:
			switch {
			case segID[0] == 'I' && segID[1] == 'E' && segID[2] == 'A':
				if inSet {
					flushClaim()
					addIssue(Issue{
						SegmentPos: segsInSet,
						SegmentID:  "SE",
						AK5Code:    "2",
						Code:       "ERR_MISSING_SE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST*%s*%s missing SE trailer before IEA", st01, st02),
					})
					inSet = false
				}
				if inGroup {
					addIssue(Issue{
						SegmentID: "GE",
						AK9Code:   "2",
						Code:      "ERR_MISSING_GE",
						Severity:  "error",
						Category:  "syntax",
						Scope:     "group",
						Message:   fmt.Sprintf("GS*%s*%s missing GE trailer before IEA", gs01, gs06),
					})
					inGroup = false
				}
				iea01 := bytes.TrimSpace(nthElem(seg, elemSep, 1))
				iea02Bytes := bytes.TrimSpace(nthElem(seg, elemSep, 2))
				iea02Diag := truncateForDiag(iea02Bytes, maxDiagSnippetLen)
				if decl, err := strconv.Atoi(string(iea01)); err != nil || decl != groupsInIC {
					addIssue(Issue{
						SegmentID:  "IEA",
						ElementPos: 1,
						TA1Code:    "021",
						Code:       "ERR_IEA01_COUNT_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "interchange",
						Message:    fmt.Sprintf("IEA01 declares %q groups, actual count is %d", truncateForDiag(iea01, maxDiagSnippetLen), groupsInIC),
					})
				}
				if string(iea02Bytes) != isa13 {
					addIssue(Issue{
						SegmentID:  "IEA",
						ElementPos: 2,
						TA1Code:    "001",
						Code:       "ERR_IEA02_CONTROL_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "interchange",
						Message:    fmt.Sprintf("IEA02 control number %q does not match ISA13 %q", iea02Diag, isa13),
					})
				}
				inInterchange = false
				if eof {
					break
				}
				// Check if another concatenated ISA follows.
				nextOK, err := readNextISA()
				if err != nil {
					return nil, err
				}
				if !nextOK {
					return rep, nil
				}

			case segID[0] == 'C' && segID[1] == 'L' && segID[2] == 'M':
				if inSet {
					flushClaim()
					segsInSet++
					rep.Claims++
					inClaim = true
					claimSegPos = segsInSet
					claimID = truncateForDiag(bytes.TrimSpace(nthElem(seg, elemSep, 1)), maxDiagSnippetLen)
					clm02 := nthElem(seg, elemSep, 2)
					cents, ok := parseMoneyCents(clm02)
					claimTotalCents = cents
					claimTotalValid = ok
					if !ok {
						addIssue(Issue{
							SegmentPos: segsInSet,
							SegmentID:  "CLM",
							ElementPos: 2,
							AK3Code:    "8",
							AK4Code:    "6",
							Code:       "ERR_CLM02_INVALID_AMOUNT",
							Severity:   "error",
							Category:   "syntax",
							Scope:      "set",
							Message:    fmt.Sprintf("Claim %s (seg #%d): invalid CLM02 amount %q", claimID, segsInSet, truncateForDiag(clm02, maxDiagSnippetLen)),
						})
					}
				}

			case segID[0] == 'S' && segID[1] == 'V' && (segID[2] == '1' || segID[2] == '2' || segID[2] == '3'):
				if inSet {
					segsInSet++
					rep.ServiceLines++
					if inClaim {
						chargePos := 2
						if segID[2] == '2' {
							chargePos = 3
						}
						amt := nthElem(seg, elemSep, chargePos)
						if cents, ok := parseMoneyCents(amt); ok {
							claimLinesSum += cents
							claimLineCount++
						} else {
							addIssue(Issue{
								SegmentPos: segsInSet,
								SegmentID:  string(segID),
								ElementPos: chargePos,
								AK3Code:    "8",
								AK4Code:    "6",
								Code:       "ERR_SV_INVALID_AMOUNT",
								Severity:   "error",
								Category:   "syntax",
								Scope:      "set",
								Message:    fmt.Sprintf("Claim %s (seg #%d): invalid %s%02d charge %q", claimID, segsInSet, string(segID), chargePos, truncateForDiag(amt, maxDiagSnippetLen)),
							})
						}
					}
				}

			case segID[0] == 'N' && segID[1] == 'M' && segID[2] == '1':
				if inSet {
					segsInSet++
					qual := bytes.TrimSpace(nthElem(seg, elemSep, 8))
					if len(qual) == 2 && qual[0] == 'X' && qual[1] == 'X' {
						npi := bytes.TrimSpace(nthElem(seg, elemSep, 9))
						rep.NPIsChecked++
						if !VerifyNPI(npi) {
							addIssue(Issue{
								SegmentPos: segsInSet,
								SegmentID:  "NM1",
								ElementPos: 9,
								AK3Code:    "8",
								AK4Code:    "7",
								Code:       "ERR_INVALID_NPI",
								Severity:   "error",
								Category:   "business",
								Scope:      "set",
								Message:    fmt.Sprintf("Seg #%d (NM1*XX): invalid 10-digit NPI check digit %q", segsInSet, truncateForDiag(npi, maxDiagSnippetLen)),
							})
						}
					}
				}

			case segID[0] == 'M' && segID[1] == 'A' && segID[2] == 'N':
				if inSet {
					segsInSet++
					qual := bytes.TrimSpace(nthElem(seg, elemSep, 1))
					if len(qual) == 2 && qual[0] == 'G' && qual[1] == 'M' {
						valBytes := bytes.TrimSpace(nthElem(seg, elemSep, 2))
						valDiag := truncateForDiag(valBytes, maxDiagSnippetLen)
						if res := VerifySSCC18(string(valBytes)); !res.Valid {
							addIssue(Issue{
								SegmentPos: segsInSet,
								SegmentID:  "MAN",
								ElementPos: 2,
								Code:       "ERR_SSCC18_CHECK_DIGIT",
								Severity:   "error",
								Category:   "business",
								Scope:      "set",
								Message:    fmt.Sprintf("Seg #%d (MAN*GM): invalid SSCC-18 %q (expected check digit %s)", segsInSet, valDiag, res.Expected),
							})
						}
					}
				}

			case segID[0] == 'P' && segID[1] == 'O' && segID[2] == '1',
				segID[0] == 'I' && segID[1] == 'T' && segID[2] == '1':
				if inSet {
					segsInSet++
					lineItemCount++
				}

			case segID[0] == 'C' && segID[1] == 'T' && segID[2] == 'T':
				if inSet {
					segsInSet++
					ctt01 := bytes.TrimSpace(nthElem(seg, elemSep, 1))
					if decl, err := strconv.Atoi(string(ctt01)); err == nil {
						expected := lineItemCount
						if st01 == "856" && hlCountInSet > 0 {
							expected = hlCountInSet
						}
						if expected > 0 && decl != expected {
							addIssue(Issue{
								SegmentPos: segsInSet,
								SegmentID:  "CTT",
								ElementPos: 1,
								Code:       "ERR_CTT01_COUNT_MISMATCH",
								Severity:   "error",
								Category:   "business",
								Scope:      "set",
								Message:    fmt.Sprintf("Seg #%d (CTT): CTT01=%d does not match expected count %d", segsInSet, decl, expected),
							})
						}
					}
				}

			default:
				if inSet {
					segsInSet++
				}
			}
		}

		if eof {
			break
		}
	}

	if inSet {
		flushClaim()
		addIssue(Issue{
			SegmentPos: segsInSet,
			SegmentID:  "SE",
			AK5Code:    "2",
			Code:       "ERR_MISSING_SE",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "set",
			Message:    fmt.Sprintf("ST*%s*%s missing SE trailer at EOF", st01, st02),
		})
	}
	if inGroup {
		addIssue(Issue{
			SegmentID: "GE",
			AK9Code:   "2",
			Code:      "ERR_MISSING_GE",
			Severity:  "error",
			Category:  "syntax",
			Scope:     "group",
			Message:   fmt.Sprintf("GS*%s*%s missing GE trailer at EOF", gs01, gs06),
		})
	}
	if inInterchange {
		addIssue(Issue{
			SegmentID: "IEA",
			TA1Code:   "022",
			Code:      "ERR_MISSING_IEA",
			Severity:  "error",
			Category:  "syntax",
			Scope:     "interchange",
			Message:   fmt.Sprintf("ISA*%s missing IEA trailer at EOF", isa13),
		})
	}
	return rep, nil
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
