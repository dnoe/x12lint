package envelope

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/big"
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

// computeNPICheckDigit returns the valid 10th Luhn check digit for a 9-digit NPI prefix.
func computeNPICheckDigit(prefix9 []byte) (byte, bool) {
	if len(prefix9) != 9 {
		return 0, false
	}
	sum := 24
	for i := 0; i < 9; i++ {
		c := prefix9[i]
		if c < '0' || c > '9' {
			return 0, false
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
	return byte('0' + (10-(sum%10))%10), true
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
	if b[0] < 'A' || b[0] > 'Z' {
		return false
	}
	for i := 1; i < len(b); i++ {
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
	maxStreamHLNodes  = 100_000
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

// streamReader wraps a single 256 KiB *bufio.Reader with a flat, reusable
// pushback buffer so malformed BIN/BDS recovery never nests bufio.Reader or
// io.MultiReader layers (guaranteeing O(1) memory and depth-1 stack).
type streamReader struct {
	br         *bufio.Reader
	pb         []byte
	pos        int
	peekBuf    []byte
	lastFromPB bool
	lastValid  bool
}

func newStreamReader(r io.Reader, size int) *streamReader {
	return &streamReader{br: bufio.NewReaderSize(r, size)}
}

func (sr *streamReader) Peek(n int) ([]byte, error) {
	rem := len(sr.pb) - sr.pos
	if rem == 0 {
		return sr.br.Peek(n)
	}
	if rem >= n {
		return sr.pb[sr.pos : sr.pos+n], nil
	}
	tail, err := sr.br.Peek(n - rem)
	sr.peekBuf = append(sr.peekBuf[:0], sr.pb[sr.pos:]...)
	sr.peekBuf = append(sr.peekBuf, tail...)
	return sr.peekBuf, err
}

func (sr *streamReader) Discard(n int) (int, error) {
	sr.lastValid = false
	if n <= 0 {
		return 0, nil
	}
	rem := len(sr.pb) - sr.pos
	if rem > 0 {
		if n <= rem {
			sr.pos += n
			if sr.pos == len(sr.pb) {
				sr.pb = sr.pb[:0]
				sr.pos = 0
			}
			return n, nil
		}
		sr.pb = sr.pb[:0]
		sr.pos = 0
		m, err := sr.br.Discard(n - rem)
		return rem + m, err
	}
	return sr.br.Discard(n)
}

func (sr *streamReader) ReadByte() (byte, error) {
	if sr.pos < len(sr.pb) {
		b := sr.pb[sr.pos]
		sr.pos++
		sr.lastFromPB = true
		sr.lastValid = true
		return b, nil
	}
	if len(sr.pb) > 0 {
		sr.pb = sr.pb[:0]
		sr.pos = 0
	}
	b, err := sr.br.ReadByte()
	if err == nil {
		sr.lastFromPB = false
		sr.lastValid = true
	} else {
		sr.lastValid = false
	}
	return b, err
}

func (sr *streamReader) UnreadByte() error {
	if !sr.lastValid {
		return bufio.ErrInvalidUnreadByte
	}
	sr.lastValid = false
	if sr.lastFromPB {
		sr.pos--
		return nil
	}
	return sr.br.UnreadByte()
}

func (sr *streamReader) Read(p []byte) (int, error) {
	sr.lastValid = false
	if sr.pos < len(sr.pb) {
		n := copy(p, sr.pb[sr.pos:])
		sr.pos += n
		if sr.pos == len(sr.pb) {
			sr.pb = sr.pb[:0]
			sr.pos = 0
		}
		return n, nil
	}
	return sr.br.Read(p)
}

func (sr *streamReader) ReadSlice(delim byte) ([]byte, error) {
	sr.lastValid = false
	if sr.pos < len(sr.pb) {
		rem := sr.pb[sr.pos:]
		if idx := bytes.IndexByte(rem, delim); idx >= 0 {
			line := rem[:idx+1]
			sr.pos += idx + 1
			if sr.pos == len(sr.pb) {
				sr.pb = sr.pb[:0]
				sr.pos = 0
			}
			return line, nil
		}
		sr.pos = len(sr.pb)
		return rem, bufio.ErrBufferFull
	}
	if len(sr.pb) > 0 {
		sr.pb = sr.pb[:0]
		sr.pos = 0
	}
	return sr.br.ReadSlice(delim)
}

// Prepend pushes unread bytes back ahead of the remaining cursor without wrapping sr.br.
// data must not alias sr.pb.
func (sr *streamReader) Prepend(data []byte) {
	sr.lastValid = false
	if len(data) == 0 {
		return
	}
	if sr.pos >= len(sr.pb) {
		sr.pb = append(sr.pb[:0], data...)
		sr.pos = 0
		return
	}
	if len(data) <= sr.pos {
		sr.pos -= len(data)
		copy(sr.pb[sr.pos:], data)
		return
	}
	rem := sr.pb[sr.pos:]
	need := len(data) + len(rem)
	if cap(sr.pb) >= need {
		copy(sr.pb[len(data):need], rem)
		copy(sr.pb[:len(data)], data)
		sr.pb = sr.pb[:need]
		sr.pos = 0
		return
	}
	combined := make([]byte, need)
	copy(combined, data)
	copy(combined[len(data):], rem)
	sr.pb = combined
	sr.pos = 0
}

// readStreamBinarySegment handles BIN*<len>*<raw>~ and BDS*<filter>*<len>*<raw>~ from br.
// When EOF occurs before the declared payload length completes or the byte at the declared
// terminator offset is not delims.Segment, it returns the already-read bytes in pushback
// so the caller can fall back to normal segment scanning (matching Parse in lexer.go).
func readStreamBinarySegment(br *streamReader, delims Delimiters, maxBinBytes int, scratch *[]byte) (raw []byte, readBytes int64, isBin bool, pushback []byte, err error) {
	peek, pErr := br.Peek(512)
	if pErr != nil && !errors.Is(pErr, io.EOF) && len(peek) == 0 {
		return nil, 0, false, nil, nil
	}
	if len(peek) < 4 || peek[3] != delims.Element {
		return nil, 0, false, nil, nil
	}
	var lenFieldIdx int
	if peek[0] == 'B' && peek[1] == 'I' && peek[2] == 'N' {
		lenFieldIdx = 1
	} else if peek[0] == 'B' && peek[1] == 'D' && peek[2] == 'S' {
		lenFieldIdx = 2
	} else {
		return nil, 0, false, nil, nil
	}

	cur := 4
	for f := 1; f < lenFieldIdx; f++ {
		rel := bytes.IndexByte(peek[cur:], delims.Element)
		if rel < 0 {
			return nil, 0, false, nil, nil
		}
		if bytes.IndexByte(peek[cur:cur+rel], delims.Segment) >= 0 {
			return nil, 0, false, nil, nil
		}
		cur += rel + 1
	}
	lenEndRel := bytes.IndexByte(peek[cur:], delims.Element)
	if lenEndRel <= 0 || lenEndRel > 18 {
		return nil, 0, false, nil, nil
	}
	var binLen int64
	for _, c := range peek[cur : cur+lenEndRel] {
		if c < '0' || c > '9' {
			return nil, 0, false, nil, nil
		}
		binLen = binLen*10 + int64(c-'0')
		if binLen > int64(maxBinBytes) {
			return nil, 0, true, nil, fmt.Errorf("%w: binary segment length %d exceeds max %d bytes", ErrLimitsExceeded, binLen, maxBinBytes)
		}
	}
	headerLen := cur + lenEndRel + 1
	totalNeed := int64(headerLen) + binLen + 1
	// Grow incrementally instead of upfront-allocating up to maxBinBytes on truncated inputs.
	const initCap = 4096
	const maxChunk = 64 * 1024
	wantInit := int(totalNeed)
	if wantInit > initCap {
		wantInit = initCap
	}
	buf := (*scratch)[:0]
	if cap(buf) < wantInit {
		buf = make([]byte, 0, wantInit)
	}
	for int64(len(buf)) < totalNeed {
		rem := totalNeed - int64(len(buf))
		toRead := int64(maxChunk)
		if rem < toRead {
			toRead = rem
		}
		avail := cap(buf) - len(buf)
		if avail == 0 {
			nextCap := cap(buf) * 2
			if nextCap < 4096 {
				nextCap = 4096
			}
			if int64(nextCap) > totalNeed {
				nextCap = int(totalNeed)
			}
			if nextCap < len(buf)+int(toRead) {
				nextCap = len(buf) + int(toRead)
			}
			nb := make([]byte, len(buf), nextCap)
			copy(nb, buf)
			buf = nb
			avail = cap(buf) - len(buf)
		}
		if int64(avail) < toRead {
			toRead = int64(avail)
		}
		n, readErr := br.Read(buf[len(buf) : len(buf)+int(toRead)])
		if n > 0 {
			buf = buf[:len(buf)+n]
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				if int64(len(buf)) < totalNeed {
					*scratch = buf
					return nil, 0, false, buf, nil
				}
				break
			}
			return nil, int64(len(buf)), false, nil, readErr
		}
	}
	if buf[len(buf)-1] != delims.Segment {
		*scratch = buf
		return nil, 0, false, buf, nil
	}
	*scratch = buf
	return buf[:len(buf)-1], int64(len(buf)), true, nil, nil
}

func readSegment(br *streamReader, segTerm byte, scratch *[]byte) ([]byte, int64, error) {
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

type streamHLMeta struct {
	levelCode string
	childCode string
	depth     int
	children  int
	segPos    int
}

// StreamValidate performs a bounded-memory streaming validation pass
// over one or more concatenated X12 interchanges from r, matching Validate
// rules and Issue/AK3/AK4/AK5/AK9/TA1 codes.
func StreamValidate(r io.Reader, opts StreamOptions) (*StreamReport, error) {
	maxIssues := opts.MaxIssues
	if maxIssues <= 0 {
		maxIssues = 1000
	}
	br := newStreamReader(r, 256*1024)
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
	var ta1InIC int
	var misplacedTA1InIC int
	var seenGS06 map[string]struct{}
	var seenGS bool

	var inGroup bool
	var gs01, gs06 string
	var setsInGroup int
	var seenST02 map[string]struct{}

	var inSet bool
	var st01, st02 string
	var segsInSet int
	var expectedHLSeq int
	var hlCountInSet int
	var hlNodes map[string]*streamHLMeta
	var hlOrder []string
	var maxDepthReported bool
	var po1Count, it1Count, linCount, pocCount int
	var hashTotal *big.Rat
	var hashRawQtys []string
	var hasHashQty bool
	var openLS string
	var openLSPos int

	// Active 837 claim balancing state.
	var inClaim bool
	var claimID string
	var claimSegPos int
	var claimTotal *big.Rat
	var claimTotalValid bool
	var claimLinesSum *big.Rat
	var claimLineCount int
	var claimHasInvalidSV bool

	addHashQty := func(raw string) {
		s := strings.TrimSpace(raw)
		if !isStrictX12Decimal(s) {
			return
		}
		if q, ok := parseExactMoneyRat(s); ok {
			if hashTotal == nil {
				hashTotal = new(big.Rat)
			}
			hashTotal.Add(hashTotal, q)
			hashRawQtys = append(hashRawQtys, s)
			hasHashQty = true
		}
	}

	flushClaim := func() {
		if !inClaim {
			return
		}
		if claimTotalValid && !claimHasInvalidSV {
			sum := claimLinesSum
			if sum == nil {
				sum = new(big.Rat)
			}
			if (claimLineCount > 0 && sum.Cmp(claimTotal) != 0) || (claimLineCount == 0 && claimTotal.Sign() != 0) {
				addIssue(Issue{
					SegmentPos: claimSegPos,
					SegmentID:  "CLM",
					ElementPos: 2,
					Code:       "ERR_CLM_BALANCE_MISMATCH",
					Severity:   "error",
					Category:   "business",
					Scope:      "set",
					Message: fmt.Sprintf(
						"Claim %s (seg #%d): CLM02 total %s != sum of %d service lines %s",
						claimID, claimSegPos, formatMoneyRat(claimTotal), claimLineCount, formatMoneyRat(sum),
					),
				})
			}
		}
		inClaim = false
		claimID = ""
		claimTotal = nil
		claimTotalValid = false
		claimLinesSum = nil
		claimLineCount = 0
		claimHasInvalidSV = false
	}

	flushHLChildren := func() {
		for _, id := range hlOrder {
			m := hlNodes[id]
			if m == nil {
				continue
			}
			if m.childCode == "0" && m.children > 0 {
				addIssue(Issue{
					SegmentPos: m.segPos,
					SegmentID:  "HL",
					ElementPos: 4,
					ElemRef:    "736",
					AK3Code:    "8",
					AK4Code:    "7",
					BadVal:     m.childCode,
					Code:       "ERR_HL04_CHILD_MISMATCH",
					Severity:   "error",
					Category:   "business",
					Scope:      "set",
					Message:    fmt.Sprintf("Seg #%d (HL#%s): HL04='0' indicates no children, but node has %d child(ren)", m.segPos, id, m.children),
				})
			} else if m.childCode == "1" && m.children == 0 {
				addIssue(Issue{
					SegmentPos: m.segPos,
					SegmentID:  "HL",
					ElementPos: 4,
					ElemRef:    "736",
					AK3Code:    "8",
					AK4Code:    "7",
					BadVal:     m.childCode,
					Code:       "ERR_HL04_CHILD_MISMATCH",
					Severity:   "error",
					Category:   "business",
					Scope:      "set",
					Message:    fmt.Sprintf("Seg #%d (HL#%s): HL04='1' indicates subordinate children exist, but node has 0 children", m.segPos, id),
				})
			}
		}
		hlNodes = nil
		hlOrder = nil
		maxDepthReported = false
	}

	resetSetState := func() {
		inSet = false
		segsInSet = 0
		openLS = ""
		openLSPos = 0
		hashTotal = nil
		hashRawQtys = nil
		hasHashQty = false
		po1Count = 0
		it1Count = 0
		linCount = 0
		pocCount = 0
		hlCountInSet = 0
		expectedHLSeq = 1
	}

	startInterchange := func(peek []byte) error {
		d, isaElems, err := ExtractDelimiters(peek)
		if err != nil {
			return err
		}
		if rep.Interchanges == 0 {
			rep.Delimiters = d
		}
		delims = d
		_, n, err := readSegment(br, delims.Segment, &scratch)
		rep.Bytes += n
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		rep.Interchanges++
		rep.Segments++
		inInterchange = true
		isa13 = isaElems[13]
		groupsInIC = 0
		ta1InIC = 0
		misplacedTA1InIC = 0
		seenGS = false
		seenGS06 = make(map[string]struct{}, 8)
		icStub := &Interchange{Delimiters: d, ISA: isaElems}
		for _, iss := range validateISA(icStub) {
			addIssue(iss)
		}
		return nil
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
		if !isISAPrefix(peek) {
			// Trailing garbage after IEA: record ERR_TRAILING_DATA_AFTER_IEA instead of returning fatal error.
			addIssue(Issue{
				SegmentID: "IEA",
				Code:      "ERR_TRAILING_DATA_AFTER_IEA",
				Severity:  "error",
				Category:  "syntax",
				Scope:     "interchange",
				TA1Code:   "022",
				Message:   "Unexpected trailing bytes present after IEA trailer",
			})
			return false, nil
		}
		if err := startInterchange(peek); err != nil {
			return false, err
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
		// Check for leading whitespace/CR/LF before peeking BIN/BDS or duplicate ISA.
		if delims.Segment != '\r' && delims.Segment != '\n' {
			for {
				b, bErr := br.ReadByte()
				if bErr != nil {
					break
				}
				if b == '\r' || b == '\n' {
					rep.Bytes++
					continue
				}
				_ = br.UnreadByte()
				break
			}
		}

		// Handle duplicate unclosed ISA before consuming it.
		if inInterchange {
			if peek, pErr := br.Peek(256); (pErr == nil || len(peek) >= 4) && isISAPrefix(peek) {
				if inSet {
					flushClaim()
					flushHLChildren()
					addIssue(Issue{
						SegmentPos: segsInSet + 1,
						SegmentID:  "SE",
						ElementPos: 1,
						ElemRef:    "96",
						AK5Code:    "2",
						Code:       "ERR_MISSING_SE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST*%s*%s missing SE trailer before next ISA", st01, st02),
					})
					resetSetState()
				}
				if inGroup {
					addIssue(Issue{
						SegmentID: "GE",
						AK9Code:   "3",
						Code:      "ERR_MISSING_GE",
						Severity:  "error",
						Category:  "syntax",
						Scope:     "group",
						Message:   fmt.Sprintf("GS*%s*%s missing GE trailer before next ISA", gs01, gs06),
					})
					inGroup = false
					seenST02 = nil
				}
				addIssue(Issue{
					SegmentID: "IEA",
					TA1Code:   "023",
					Code:      "ERR_MISSING_IEA",
					Severity:  "error",
					Category:  "syntax",
					Scope:     "interchange",
					Message:   fmt.Sprintf("ISA*%s missing IEA trailer before next ISA", isa13),
				})
				inInterchange = false
				if err := startInterchange(peek); err != nil {
					return nil, err
				}
				continue
			}
		}

		// Handle length-prefixed binary BIN / BDS segments.
		if rawBin, nBin, isBin, pushback, binErr := readStreamBinarySegment(br, delims, DefaultLimits.MaxBinaryElementBytes, &scratch); binErr != nil {
			return nil, binErr
		} else if len(pushback) > 0 {
			br.Prepend(pushback)
		} else if isBin {
			rep.Bytes += nBin
			rep.Segments++
			if inSet {
				segsInSet++
			} else if inGroup {
				addIssue(Issue{
					SegmentID: string(rawBin[:3]),
					Code:      "ERR_STRAY_SEGMENT",
					Severity:  "error",
					Category:  "syntax",
					Scope:     "group",
					AK9Code:   "2",
					Message:   fmt.Sprintf("Unexpected segment %q inside GS..GE outside ST..SE", string(rawBin[:3])),
				})
			} else {
				addIssue(Issue{
					SegmentID: string(rawBin[:3]),
					Code:      "ERR_STRAY_SEGMENT",
					Severity:  "error",
					Category:  "syntax",
					Scope:     "interchange",
					TA1Code:   "022",
					Message:   fmt.Sprintf("Unexpected segment %q outside functional group / transaction set", string(rawBin[:3])),
				})
			}
			continue
		}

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
		segPosForDiag := 0
		if inSet {
			segPosForDiag = segsInSet + 1
		}
		if tooMany, tooLong, badPos := checkStreamSegmentBounds(seg, elemSep); tooMany {
			segIDDiag := truncateForDiag(nthElem(seg, elemSep, 0), 16)
			addIssue(Issue{
				SegmentPos: segPosForDiag,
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
				SegmentPos: segPosForDiag,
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
				SegmentPos: segPosForDiag,
				SegmentID:  segIDDiag,
				AK3Code:    "1",
				BadVal:     segIDDiag,
				Code:       "ERR_INVALID_SEGMENT_ID",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Invalid segment ID %q at global segment #%d", segIDDiag, rep.Segments),
			})
			if inSet {
				segsInSet++
			}
			if eof {
				break
			}
			continue
		}

		isGS := len(segID) == 2 && segID[0] == 'G' && segID[1] == 'S'
		isGE := len(segID) == 2 && segID[0] == 'G' && segID[1] == 'E'
		isST := len(segID) == 2 && segID[0] == 'S' && segID[1] == 'T'
		isSE := len(segID) == 2 && segID[0] == 'S' && segID[1] == 'E'
		isIEA := len(segID) == 3 && segID[0] == 'I' && segID[1] == 'E' && segID[2] == 'A'
		isTA1 := len(segID) == 3 && segID[0] == 'T' && segID[1] == 'A' && segID[2] == '1'

		// Element-less segment check (no element separator at all).
		if bytes.IndexByte(seg, elemSep) < 0 && !isIEA {
			if inSet {
				segsInSet++
			}
			addIssue(Issue{
				SegmentPos: segPosForDiag,
				SegmentID:  string(segID),
				ElementPos: 1,
				AK3Code:    "8",
				AK4Code:    "1",
				Code:       "ERR_EMPTY_SEGMENT",
				Severity:   "error",
				Category:   "syntax",
				Scope:      mapScope(inSet, inGroup),
				Message:    fmt.Sprintf("Seg #%d (%s): Segment has no data elements", segPosForDiag, string(segID)),
			})
			if eof {
				break
			}
			continue
		}

		// Handle stray non-envelope segments outside ST..SE.
		if !inSet && !isGS && !isGE && !isST && !isIEA && !isTA1 {
			if inGroup {
				addIssue(Issue{
					SegmentID: string(segID),
					Code:      "ERR_STRAY_SEGMENT",
					Severity:  "error",
					Category:  "syntax",
					Scope:     "group",
					AK9Code:   "2",
					Message:   fmt.Sprintf("Unexpected segment %q inside GS..GE outside ST..SE", string(segID)),
				})
			} else {
				addIssue(Issue{
					SegmentID: string(segID),
					Code:      "ERR_STRAY_SEGMENT",
					Severity:  "error",
					Category:  "syntax",
					Scope:     "interchange",
					TA1Code:   "022",
					Message:   fmt.Sprintf("Unexpected segment %q outside functional group / transaction set", string(segID)),
				})
			}
			if eof {
				break
			}
			continue
		}

		switch len(segID) {
		case 2:
			switch {
			case isGS:
				if inSet {
					flushClaim()
					flushHLChildren()
					addIssue(Issue{
						SegmentPos: segsInSet + 1,
						SegmentID:  "SE",
						ElementPos: 1,
						ElemRef:    "96",
						AK5Code:    "2",
						Code:       "ERR_MISSING_SE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST*%s*%s missing SE trailer before next GS", st01, st02),
					})
					resetSetState()
				}
				if inGroup {
					addIssue(Issue{
						SegmentID: "GE",
						AK9Code:   "3",
						Code:      "ERR_MISSING_GE",
						Severity:  "error",
						Category:  "syntax",
						Scope:     "group",
						Message:   fmt.Sprintf("GS*%s*%s missing GE trailer before next GS", gs01, gs06),
					})
				}
				inGroup = true
				seenGS = true
				groupsInIC++
				rep.Groups++
				setsInGroup = 0
				seenST02 = make(map[string]struct{}, 16)
				gs01Raw := string(nthElem(seg, elemSep, 1))
				gs02Raw := string(nthElem(seg, elemSep, 2))
				gs03Raw := string(nthElem(seg, elemSep, 3))
				gs04Raw := string(nthElem(seg, elemSep, 4))
				gs05Raw := string(nthElem(seg, elemSep, 5))
				gs06Raw := string(nthElem(seg, elemSep, 6))
				gs07Raw := string(nthElem(seg, elemSep, 7))
				gs08Raw := string(nthElem(seg, elemSep, 8))
				gs01 = truncateStrForDiag(strings.TrimSpace(gs01Raw), 8)
				gs02 := strings.TrimSpace(gs02Raw)
				gs03 := strings.TrimSpace(gs03Raw)
				gs04 := strings.TrimSpace(gs04Raw)
				gs05 := strings.TrimSpace(gs05Raw)
				gs06 = strings.TrimSpace(gs06Raw)
				gs07 := strings.TrimSpace(gs07Raw)
				gs08 := strings.TrimSpace(gs08Raw)

				if len(gs01) != 2 {
					addIssue(Issue{
						SegmentID: "GS", ElementPos: 1, BadVal: truncateStrForDiag(gs01Raw, maxDiagSnippetLen),
						Code: "ERR_GS01_INVALID", Severity: "error", Category: "syntax",
						Scope: "group", AK9Code: "2",
						Message: fmt.Sprintf("GS01 functional ID code %q must be 2 characters", truncateStrForDiag(gs01Raw, maxDiagSnippetLen)),
					})
				}
				if len(gs02) < 2 || len(gs02) > 15 {
					addIssue(Issue{
						SegmentID: "GS", ElementPos: 2, BadVal: truncateStrForDiag(gs02Raw, maxDiagSnippetLen),
						Code: "ERR_GS02_INVALID", Severity: "error", Category: "syntax",
						Scope: "group", AK9Code: "2",
						Message: fmt.Sprintf("GS02 application sender code %q must be 2-15 characters", truncateStrForDiag(gs02Raw, maxDiagSnippetLen)),
					})
				}
				if len(gs03) < 2 || len(gs03) > 15 {
					addIssue(Issue{
						SegmentID: "GS", ElementPos: 3, BadVal: truncateStrForDiag(gs03Raw, maxDiagSnippetLen),
						Code: "ERR_GS03_INVALID", Severity: "error", Category: "syntax",
						Scope: "group", AK9Code: "2",
						Message: fmt.Sprintf("GS03 application receiver code %q must be 2-15 characters", truncateStrForDiag(gs03Raw, maxDiagSnippetLen)),
					})
				}
				if !isValidYYYYMMDD(gs04) && !isValidYYMMDD(gs04) {
					addIssue(Issue{
						SegmentID: "GS", ElementPos: 4, BadVal: truncateStrForDiag(gs04Raw, maxDiagSnippetLen),
						Code: "ERR_GS04_INVALID_DATE", Severity: "error", Category: "syntax",
						Scope: "group", AK9Code: "2",
						Message: fmt.Sprintf("GS04 functional group date %q must be valid CCYYMMDD/YYMMDD", truncateStrForDiag(gs04Raw, maxDiagSnippetLen)),
					})
				}
				if !isValidGSTime(gs05) {
					addIssue(Issue{
						SegmentID: "GS", ElementPos: 5, BadVal: truncateStrForDiag(gs05Raw, maxDiagSnippetLen),
						Code: "ERR_GS05_INVALID_TIME", Severity: "error", Category: "syntax",
						Scope: "group", AK9Code: "2",
						Message: fmt.Sprintf("GS05 functional group time %q must be valid HHMM[SS[DD]]", truncateStrForDiag(gs05Raw, maxDiagSnippetLen)),
					})
				}
				if len(gs06) == 0 || len(gs06) > 9 || !isAllDigits(gs06) {
					addIssue(Issue{
						SegmentID: "GS", ElementPos: 6, BadVal: truncateStrForDiag(gs06Raw, maxDiagSnippetLen),
						Code: "ERR_GS06_INVALID", Severity: "error", Category: "syntax",
						Scope: "group", AK9Code: "2",
						Message: fmt.Sprintf("GS06 group control number %q must be 1-9 digits", truncateStrForDiag(gs06Raw, maxDiagSnippetLen)),
					})
				}
				if gs07 != "X" && gs07 != "T" {
					addIssue(Issue{
						SegmentID: "GS", ElementPos: 7, BadVal: truncateStrForDiag(gs07Raw, maxDiagSnippetLen),
						Code: "ERR_GS07_INVALID", Severity: "error", Category: "syntax",
						Scope: "group", AK9Code: "2",
						Message: fmt.Sprintf("GS07 responsible agency code %q must be 'X' or 'T'", truncateStrForDiag(gs07Raw, maxDiagSnippetLen)),
					})
				}
				if len(gs08) < 1 || len(gs08) > 12 {
					addIssue(Issue{
						SegmentID: "GS", ElementPos: 8, BadVal: truncateStrForDiag(gs08Raw, maxDiagSnippetLen),
						Code: "ERR_GS08_INVALID", Severity: "error", Category: "syntax",
						Scope: "group", AK9Code: "2",
						Message: fmt.Sprintf("GS08 version/release code %q must be 1-12 characters", truncateStrForDiag(gs08Raw, maxDiagSnippetLen)),
					})
				}
				if gs06 != "" {
					if _, dup := seenGS06[gs06]; dup {
						addIssue(Issue{
							SegmentID: "GS", ElementPos: 6, BadVal: truncateStrForDiag(gs06, maxDiagSnippetLen),
							Code: "ERR_DUPLICATE_GS06", Severity: "error", Category: "syntax",
							Scope: "group", AK9Code: "6",
							Message: fmt.Sprintf("Duplicate functional group control number GS06=%q", truncateStrForDiag(gs06, maxDiagSnippetLen)),
						})
					} else if len(seenGS06) < 100_000 {
						seenGS06[gs06] = struct{}{}
					}
				}

			case isST:
				if inSet {
					flushClaim()
					flushHLChildren()
					addIssue(Issue{
						SegmentPos: segsInSet + 1,
						SegmentID:  "SE",
						ElementPos: 1,
						ElemRef:    "96",
						AK5Code:    "2",
						Code:       "ERR_MISSING_SE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST*%s*%s missing SE trailer before next ST", st01, st02),
					})
				}
				if !inGroup {
					addIssue(Issue{
						SegmentID: "GS",
						Code:      "ERR_ST_OUTSIDE_GS",
						Severity:  "error",
						Category:  "syntax",
						Scope:     "group",
						AK9Code:   "2",
						Message:   "Transaction set encountered outside GS..GE functional group",
					})
				}
				resetSetState()
				inSet = true
				setsInGroup++
				rep.Sets++
				segsInSet = 1
				st01 = truncateForDiag(bytes.TrimSpace(nthElem(seg, elemSep, 1)), 16)
				st02Bytes := bytes.TrimSpace(nthElem(seg, elemSep, 2))
				st02 = truncateForDiag(st02Bytes, maxDiagSnippetLen)
				if !isValidST01(st01) {
					addIssue(Issue{
						SegmentPos: 1,
						SegmentID:  "ST",
						ElementPos: 1,
						ElemRef:    "143",
						AK5Code:    "1",
						BadVal:     st01,
						Code:       "ERR_ST01_INVALID",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("Seg #1 (ST01): Transaction set identifier %q must be 3 uppercase alphanumerics", st01),
					})
				}
				if expGS := expectedGS01ForST01(st01); expGS != "" && inGroup && gs01 != expGS {
					addIssue(Issue{
						SegmentPos: 1,
						SegmentID:  "ST",
						ElementPos: 1,
						AK5Code:    "1",
						BadVal:     st01,
						Code:       "ERR_GS01_ST01_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("Seg #1 (ST01): Transaction set %q does not match functional group GS01=%q (expected %q)", st01, gs01, expGS),
					})
				}
				if len(st02Bytes) == 0 {
					addIssue(Issue{
						SegmentPos: 1,
						SegmentID:  "ST",
						ElementPos: 2,
						ElemRef:    "329",
						AK5Code:    "7",
						Code:       "ERR_ST_MISSING_CONTROL",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    "Seg #1 (ST02): Transaction set control number is empty",
					})
				} else if len(st02Bytes) > 9 {
					addIssue(Issue{
						SegmentPos: 1,
						SegmentID:  "ST",
						ElementPos: 2,
						ElemRef:    "329",
						AK5Code:    "7",
						BadVal:     st02,
						Code:       "ERR_ST02_INVALID",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("Seg #1 (ST02): Control number %q exceeds max 9 characters", st02),
					})
				} else if seenST02 != nil {
					if _, dup := seenST02[st02]; dup {
						addIssue(Issue{
							SegmentPos: 1,
							SegmentID:  "ST",
							ElementPos: 2,
							AK5Code:    "23",
							BadVal:     st02,
							Code:       "ERR_DUPLICATE_ST02",
							Severity:   "error",
							Category:   "syntax",
							Scope:      "set",
							Message:    fmt.Sprintf("Seg #1 (ST02): Duplicate transaction set control number %q within group", st02),
						})
					} else if len(seenST02) < 100_000 {
						seenST02[st02] = struct{}{}
					}
				}

			case isSE:
				if !inSet {
					scope := "interchange"
					ak9, ta1 := "", "022"
					if inGroup {
						scope = "group"
						ak9, ta1 = "2", ""
					}
					addIssue(Issue{
						SegmentID: "SE",
						Code:      "ERR_STRAY_SEGMENT",
						Severity:  "error",
						Category:  "syntax",
						Scope:     scope,
						AK9Code:   ak9,
						TA1Code:   ta1,
						Message:   "Unexpected segment \"SE\" outside transaction set",
					})
					break
				}
				if st01 == "837" {
					flushClaim()
				}
				segsInSet++
				if openLS != "" {
					addIssue(Issue{
						SegmentPos: segsInSet,
						SegmentID:  "LE",
						AK3Code:    "3",
						BadVal:     openLS,
						Code:       "ERR_LS_LE_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("Seg #%d (SE): Unclosed LS*%s loop opened at seg #%d", segsInSet, openLS, openLSPos),
					})
					openLS = ""
					openLSPos = 0
				}
				flushHLChildren()
				se01 := string(nthElem(seg, elemSep, 1))
				se02Bytes := nthElem(seg, elemSep, 2)
				se02Diag := truncateForDiag(se02Bytes, maxDiagSnippetLen)
				if decl, ok := parseUnsignedN0(se01); !ok || decl != segsInSet {
					addIssue(Issue{
						SegmentPos: segsInSet,
						SegmentID:  "SE",
						ElementPos: 1,
						ElemRef:    "96",
						AK5Code:    "4",
						BadVal:     truncateStrForDiag(se01, maxDiagSnippetLen),
						Code:       "ERR_SE01_COUNT_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("Seg #%d (SE01): Declared %s segments, actual ST..SE count is %d", segsInSet, truncateStrForDiag(se01, maxDiagSnippetLen), segsInSet),
					})
				}
				if len(se02Bytes) > 9 || string(se02Bytes) != st02 {
					addIssue(Issue{
						SegmentPos: segsInSet,
						SegmentID:  "SE",
						ElementPos: 2,
						ElemRef:    "329",
						AK5Code:    "3",
						BadVal:     se02Diag,
						Code:       "ERR_SE02_CONTROL_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("Seg #%d (SE02): Control number %q does not match ST02 %q", segsInSet, se02Diag, st02),
					})
				}
				resetSetState()

			case isGE:
				if inSet {
					flushClaim()
					flushHLChildren()
					addIssue(Issue{
						SegmentPos: segsInSet + 1,
						SegmentID:  "SE",
						ElementPos: 1,
						ElemRef:    "96",
						AK5Code:    "2",
						Code:       "ERR_MISSING_SE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST*%s*%s missing SE trailer before GE", st01, st02),
					})
					resetSetState()
				}
				if !inGroup {
					addIssue(Issue{
						SegmentID: "GE",
						Code:      "ERR_STRAY_SEGMENT",
						Severity:  "error",
						Category:  "syntax",
						Scope:     "interchange",
						TA1Code:   "022",
						Message:   "Unexpected segment \"GE\" outside functional group / transaction set",
					})
					break
				}
				ge01 := string(nthElem(seg, elemSep, 1))
				ge02 := string(nthElem(seg, elemSep, 2))
				if decl, ok := parseUnsignedN0(ge01); !ok || decl != setsInGroup {
					addIssue(Issue{
						SegmentID:  "GE",
						ElementPos: 1,
						AK9Code:    "5",
						BadVal:     truncateStrForDiag(ge01, maxDiagSnippetLen),
						Code:       "ERR_GE01_COUNT_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "group",
						Message:    fmt.Sprintf("GE01 declares %q transaction sets, actual count is %d", truncateStrForDiag(ge01, maxDiagSnippetLen), setsInGroup),
					})
				}
				if ge02 != gs06 {
					addIssue(Issue{
						SegmentID:  "GE",
						ElementPos: 2,
						AK9Code:    "4",
						BadVal:     truncateStrForDiag(ge02, maxDiagSnippetLen),
						Code:       "ERR_GE02_CONTROL_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "group",
						Message:    fmt.Sprintf("GE02 control number %q does not match GS06 %q", truncateStrForDiag(ge02, maxDiagSnippetLen), truncateStrForDiag(gs06, maxDiagSnippetLen)),
					})
				}
				inGroup = false
				seenST02 = nil

			case segID[0] == 'L' && segID[1] == 'S':
				if inSet {
					segsInSet++
					ls01 := strings.TrimSpace(string(nthElem(seg, elemSep, 1)))
					if ls01 == "" {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "LS", ElementPos: 1, ElemRef: "447",
							AK3Code: "8", AK4Code: "1", Code: "ERR_LS_LE_MISMATCH",
							Severity: "error", Category: "syntax", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (LS): Mandatory LS01 loop identifier missing", segsInSet),
						})
					} else if openLS != "" {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "LS", ElementPos: 1, ElemRef: "447",
							AK3Code: "2", BadVal: truncateStrForDiag(ls01, maxDiagSnippetLen), Code: "ERR_LS_LE_MISMATCH",
							Severity: "error", Category: "syntax", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (LS*%s): Nested LS opened before closing LS*%s (seg #%d)", segsInSet, truncateStrForDiag(ls01, maxDiagSnippetLen), openLS, openLSPos),
						})
					} else {
						openLS = truncateStrForDiag(ls01, 16)
						openLSPos = segsInSet
					}
				}

			case segID[0] == 'L' && segID[1] == 'E':
				if inSet {
					segsInSet++
					le01 := strings.TrimSpace(string(nthElem(seg, elemSep, 1)))
					if openLS == "" {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "LE", ElementPos: 1, ElemRef: "447",
							AK3Code: "2", BadVal: truncateStrForDiag(le01, maxDiagSnippetLen), Code: "ERR_LS_LE_MISMATCH",
							Severity: "error", Category: "syntax", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (LE*%s): Unexpected LE segment with no open LS loop", segsInSet, truncateStrForDiag(le01, maxDiagSnippetLen)),
						})
					} else if le01 != openLS {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "LE", ElementPos: 1, ElemRef: "447",
							AK3Code: "8", AK4Code: "7", BadVal: truncateStrForDiag(le01, maxDiagSnippetLen), Code: "ERR_LS_LE_MISMATCH",
							Severity: "error", Category: "syntax", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (LE*%s): LE01 does not match open LS01 %q (seg #%d)", segsInSet, truncateStrForDiag(le01, maxDiagSnippetLen), openLS, openLSPos),
						})
						openLS = ""
						openLSPos = 0
					} else {
						openLS = ""
						openLSPos = 0
					}
				}

			case segID[0] == 'H' && segID[1] == 'L':
				if inSet {
					if st01 == "837" {
						flushClaim()
					}
					segsInSet++
					hlCountInSet++
					hl01 := strings.TrimSpace(string(nthElem(seg, elemSep, 1)))
					hl02 := strings.TrimSpace(string(nthElem(seg, elemSep, 2)))
					hl03 := strings.TrimSpace(string(nthElem(seg, elemSep, 3)))
					hl04 := strings.TrimSpace(string(nthElem(seg, elemSep, 4)))
					hl01Diag := truncateStrForDiag(hl01, maxDiagSnippetLen)
					hl02Diag := truncateStrForDiag(hl02, maxDiagSnippetLen)

					if hl03 == "" {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "HL", ElementPos: 3, ElemRef: "735",
							AK3Code: "8", AK4Code: "1", Code: "ERR_HL_MISSING_LEVEL",
							Severity: "error", Category: "syntax", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (HL): Mandatory HL03 hierarchical level code missing", segsInSet),
						})
					}
					if hl04 != "" && hl04 != "0" && hl04 != "1" {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "HL", ElementPos: 4, ElemRef: "736",
							AK3Code: "8", AK4Code: "7", BadVal: truncateStrForDiag(hl04, maxDiagSnippetLen),
							Code: "ERR_HL04_INVALID", Severity: "error", Category: "syntax", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (HL): HL04 child code %q must be '0' or '1'", segsInSet, truncateStrForDiag(hl04, maxDiagSnippetLen)),
						})
					}
					if hl01 == "" {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "HL", ElementPos: 1, ElemRef: "628",
							AK3Code: "8", AK4Code: "1", Code: "ERR_HL_MISSING_ID",
							Severity: "error", Category: "syntax", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (HL): Mandatory HL01 hierarchical ID missing", segsInSet),
						})
						break
					}
					if hl01 != strconv.Itoa(expectedHLSeq) {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "HL", ElementPos: 1, ElemRef: "628",
							AK3Code: "8", AK4Code: "7", BadVal: hl01Diag, Code: "ERR_HL_NON_SEQUENTIAL",
							Severity: "error", Category: "business", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (HL): Expected sequential HL01 '%d', got '%s'", segsInSet, expectedHLSeq, hl01Diag),
						})
					}
					expectedHLSeq++

					if hlNodes == nil {
						hlNodes = make(map[string]*streamHLMeta, 16)
					}
					if _, dup := hlNodes[hl01]; dup {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "HL", ElementPos: 1, ElemRef: "628",
							AK3Code: "8", AK4Code: "7", BadVal: hl01Diag, Code: "ERR_HL_DUPLICATE_ID",
							Severity: "error", Category: "business", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (HL): Duplicate HL01 ID '%s'", segsInSet, hl01Diag),
						})
					}
					meta := &streamHLMeta{
						levelCode: truncateStrForDiag(hl03, 8),
						childCode: truncateStrForDiag(hl04, 4),
						depth:     1,
						segPos:    segsInSet,
					}
					if _, exists := hlNodes[hl01]; !exists && len(hlNodes) < maxStreamHLNodes {
						hlNodes[hl01] = meta
						hlOrder = append(hlOrder, hl01)
					}
					if hl02 == "" {
						break
					}
					if hl02 == hl01 {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "HL", ElementPos: 2, ElemRef: "734",
							AK3Code: "8", AK4Code: "7", BadVal: hl02Diag, Code: "ERR_HL_CYCLE",
							Severity: "error", Category: "business", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (HL*%s*%s*%s): Self-referential HL02 parent cycle", segsInSet, hl01Diag, hl02Diag, truncateStrForDiag(hl03, 8)),
						})
						break
					}
					parent, ok := hlNodes[hl02]
					if !ok {
						addIssue(Issue{
							SegmentPos: segsInSet, SegmentID: "HL", ElementPos: 2, ElemRef: "734",
							AK3Code: "8", AK4Code: "7", BadVal: hl02Diag, Code: "ERR_HL_ORPHAN_PARENT",
							Severity: "error", Category: "business", Scope: "set",
							Message: fmt.Sprintf("Seg #%d (HL*%s*%s*%s): Orphaned HL02 parent ID '%s' does not exist in prior HL hierarchy", segsInSet, hl01Diag, hl02Diag, truncateStrForDiag(hl03, 8), hl02Diag),
						})
						break
					}
					curDepth := parent.depth + 1
					meta.depth = curDepth
					if curDepth > MaxHLDepth {
						if !maxDepthReported {
							maxDepthReported = true
							addIssue(Issue{
								SegmentPos: segsInSet, SegmentID: "HL", ElementPos: 2, ElemRef: "734",
								AK3Code: "8", AK4Code: "7", BadVal: hl02Diag, Code: "ERR_HL_MAX_DEPTH",
								Severity: "error", Category: "business", Scope: "set",
								Message: fmt.Sprintf("Seg #%d (HL*%s*%s*%s): HL hierarchy depth %d exceeds maximum allowed depth %d", segsInSet, hl01Diag, hl02Diag, truncateStrForDiag(hl03, 8), curDepth, MaxHLDepth),
							})
						}
						break
					}
					parent.children++
					if pRank, pOK := hlLevelRank(parent.levelCode); pOK {
						if cRank, cOK := hlLevelRank(hl03); cOK && cRank <= pRank {
							addIssue(Issue{
								SegmentPos: segsInSet, SegmentID: "HL", ElementPos: 3, ElemRef: "735",
								AK3Code: "8", AK4Code: "7", BadVal: truncateStrForDiag(hl03, 8), Code: "WARN_HL_INVERTED_LEVEL",
								Severity: "warning", Category: "business", Scope: "set",
								Message: fmt.Sprintf("Seg #%d (HL*%s*%s*%s): Child level '%s' is not deeper than parent level '%s'", segsInSet, hl01Diag, hl02Diag, truncateStrForDiag(hl03, 8), truncateStrForDiag(hl03, 8), parent.levelCode),
							})
						}
					}
				}

			default:
				if inSet {
					segsInSet++
				}
			}

		case 3:
			switch {
			case isTA1:
				if inSet {
					segsInSet++
					misplacedTA1InIC++
					addIssue(Issue{
						SegmentPos: segsInSet, SegmentID: "TA1", AK3Code: "2",
						Code: "ERR_MISPLACED_TA1", Severity: "error", Category: "syntax", Scope: "set",
						Message: "TA1 segment is only valid at interchange level before the first GS segment (ASC X12.5 §4.1.3)",
					})
				} else if inGroup || seenGS {
					misplacedTA1InIC++
					addIssue(Issue{
						SegmentID: "TA1", TA1Code: "022",
						Code: "ERR_MISPLACED_TA1", Severity: "error", Category: "syntax", Scope: "interchange",
						Message: "TA1 segment is only valid at interchange level before the first GS segment (ASC X12.5 §4.1.3)",
					})
				} else {
					ta1InIC++
					ta1Seg := Segment{ID: "TA1", Elements: strings.Split(string(seg), string(elemSep))}
					if iss := validateTA1Segment(ta1Seg); iss != nil {
						addIssue(*iss)
					}
				}

			case isIEA:
				if inSet {
					flushClaim()
					flushHLChildren()
					addIssue(Issue{
						SegmentPos: segsInSet + 1,
						SegmentID:  "SE",
						ElementPos: 1,
						ElemRef:    "96",
						AK5Code:    "2",
						Code:       "ERR_MISSING_SE",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "set",
						Message:    fmt.Sprintf("ST*%s*%s missing SE trailer before IEA", st01, st02),
					})
					resetSetState()
				}
				if inGroup {
					addIssue(Issue{
						SegmentID: "GE",
						AK9Code:   "3",
						Code:      "ERR_MISSING_GE",
						Severity:  "error",
						Category:  "syntax",
						Scope:     "group",
						Message:   fmt.Sprintf("GS*%s*%s missing GE trailer before IEA", gs01, gs06),
					})
					inGroup = false
					seenST02 = nil
				}
				if groupsInIC == 0 && ta1InIC == 0 && misplacedTA1InIC == 0 {
					addIssue(Issue{
						SegmentID: "ISA",
						Code:      "ERR_EMPTY_INTERCHANGE",
						Severity:  "error",
						Category:  "syntax",
						Scope:     "interchange",
						TA1Code:   "022",
						Message:   "Interchange contains neither a GS..GE functional group nor a TA1 segment",
					})
				}
				iea01 := string(nthElem(seg, elemSep, 1))
				iea02 := string(nthElem(seg, elemSep, 2))
				if decl, ok := parseUnsignedN0(iea01); !ok || decl != groupsInIC {
					addIssue(Issue{
						SegmentID:  "IEA",
						ElementPos: 1,
						TA1Code:    "021",
						BadVal:     truncateStrForDiag(iea01, maxDiagSnippetLen),
						Code:       "ERR_IEA01_COUNT_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "interchange",
						Message:    fmt.Sprintf("IEA01 declares %q functional groups, actual count is %d", truncateStrForDiag(iea01, maxDiagSnippetLen), groupsInIC),
					})
				}
				if iea02 != isa13 {
					addIssue(Issue{
						SegmentID:  "IEA",
						ElementPos: 2,
						TA1Code:    "001",
						BadVal:     truncateStrForDiag(iea02, maxDiagSnippetLen),
						Code:       "ERR_IEA02_CONTROL_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "interchange",
						Message:    fmt.Sprintf("IEA02 control number %q does not match ISA13 %q", truncateStrForDiag(iea02, maxDiagSnippetLen), isa13),
					})
				}
				inInterchange = false
				if eof {
					break
				}
				nextOK, err := readNextISA()
				if err != nil {
					return nil, err
				}
				if !nextOK {
					return rep, nil
				}

			case segID[0] == 'C' && segID[1] == 'L' && segID[2] == 'M':
				if inSet {
					segsInSet++
					if st01 == "837" {
						flushClaim()
						rep.Claims++
						inClaim = true
						claimSegPos = segsInSet
						claimID = truncateForDiag(bytes.TrimSpace(nthElem(seg, elemSep, 1)), maxDiagSnippetLen)
						clm02 := strings.TrimSpace(string(nthElem(seg, elemSep, 2)))
						if r, ok := parseExactMoneyRat(clm02); ok {
							claimTotal = r
							claimTotalValid = true
						} else {
							addIssue(Issue{
								SegmentPos: segsInSet,
								SegmentID:  "CLM",
								ElementPos: 2,
								AK3Code:    "8",
								AK4Code:    "6",
								BadVal:     truncateStrForDiag(clm02, maxDiagSnippetLen),
								Code:       "ERR_CLM02_INVALID_AMOUNT",
								Severity:   "error",
								Category:   "syntax",
								Scope:      "set",
								Message:    fmt.Sprintf("Claim %s (seg #%d): invalid CLM02 amount %q", claimID, segsInSet, truncateStrForDiag(clm02, maxDiagSnippetLen)),
							})
						}
					}
				}

			case segID[0] == 'S' && segID[1] == 'V' && (segID[2] == '1' || segID[2] == '2' || segID[2] == '3'):
				if inSet {
					segsInSet++
					if st01 == "837" {
						rep.ServiceLines++
						if inClaim {
							chargePos := 2
							if segID[2] == '2' {
								chargePos = 3
							}
							amt := strings.TrimSpace(string(nthElem(seg, elemSep, chargePos)))
							if r, ok := parseExactMoneyRat(amt); ok {
								if claimLinesSum == nil {
									claimLinesSum = new(big.Rat)
								}
								claimLinesSum.Add(claimLinesSum, r)
								claimLineCount++
							} else {
								claimHasInvalidSV = true
								addIssue(Issue{
									SegmentPos: segsInSet,
									SegmentID:  string(segID),
									ElementPos: chargePos,
									AK3Code:    "8",
									AK4Code:    "6",
									BadVal:     truncateStrForDiag(amt, maxDiagSnippetLen),
									Code:       "ERR_SV_INVALID_AMOUNT",
									Severity:   "error",
									Category:   "syntax",
									Scope:      "set",
									Message:    fmt.Sprintf("Claim %s (seg #%d): invalid %s%02d charge %q", claimID, segsInSet, string(segID), chargePos, truncateStrForDiag(amt, maxDiagSnippetLen)),
								})
							}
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
								BadVal:     truncateForDiag(npi, maxDiagSnippetLen),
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
								ElemRef:    "87",
								AK3Code:    "8",
								AK4Code:    "7",
								BadVal:     valDiag,
								Code:       "ERR_SSCC18_MOD10",
								Severity:   "error",
								Category:   "business",
								Scope:      "set",
								Message:    fmt.Sprintf("Seg #%d (MAN*GM): Invalid GS1 SSCC-18 Mod-10 check digit — expected '%s', got '%s'", segsInSet, res.Expected, res.Got),
							})
						}
					}
				}

			case segID[0] == 'P' && segID[1] == 'O' && segID[2] == '1':
				if inSet {
					segsInSet++
					po1Count++
					if st01 == "850" || st01 == "855" {
						addHashQty(string(nthElem(seg, elemSep, 2)))
					}
				}

			case segID[0] == 'I' && segID[1] == 'T' && segID[2] == '1':
				if inSet {
					segsInSet++
					it1Count++
					if st01 == "810" {
						addHashQty(string(nthElem(seg, elemSep, 2)))
					}
				}

			case segID[0] == 'L' && segID[1] == 'I' && segID[2] == 'N':
				if inSet {
					segsInSet++
					linCount++
				}

			case segID[0] == 'P' && segID[1] == 'O' && segID[2] == 'C':
				if inSet {
					segsInSet++
					pocCount++
					if st01 == "860" || st01 == "865" {
						addHashQty(string(nthElem(seg, elemSep, 3)))
					}
				}

			case segID[0] == 'Q' && segID[1] == 'T' && segID[2] == 'Y':
				if inSet {
					segsInSet++
					if st01 == "846" {
						addHashQty(string(nthElem(seg, elemSep, 2)))
					}
				}

			case segID[0] == 'S' && segID[1] == 'N' && segID[2] == '1':
				if inSet {
					segsInSet++
					if st01 == "856" {
						addHashQty(string(nthElem(seg, elemSep, 2)))
					}
				}

			case segID[0] == 'C' && segID[1] == 'T' && segID[2] == 'T':
				if inSet {
					segsInSet++
					ctt01 := strings.TrimSpace(string(nthElem(seg, elemSep, 1)))
					if ctt01 != "" {
						decl, ok := parseUnsignedN0(ctt01)
						expected := -1
						switch st01 {
						case "856":
							expected = hlCountInSet
						case "850", "855":
							expected = po1Count
						case "810":
							expected = it1Count
						case "846", "852", "832":
							expected = linCount
						case "860", "865":
							expected = pocCount
						}
						if !ok || (expected >= 0 && decl != expected) {
							addIssue(Issue{
								SegmentPos: segsInSet,
								SegmentID:  "CTT",
								ElementPos: 1,
								ElemRef:    "354",
								AK3Code:    "8",
								AK4Code:    "7",
								BadVal:     truncateStrForDiag(ctt01, maxDiagSnippetLen),
								Code:       "ERR_CTT01_COUNT_MISMATCH",
								Severity:   "error",
								Category:   "business",
								Scope:      "set",
								Message:    fmt.Sprintf("Seg #%d (CTT01): Declared count %q, expected %d", segsInSet, truncateStrForDiag(ctt01, maxDiagSnippetLen), expected),
							})
						}
					}
					ctt02 := strings.TrimSpace(string(nthElem(seg, elemSep, 2)))
					if ctt02 != "" && (st01 == "850" || st01 == "855" || st01 == "810" || st01 == "856" || st01 == "846" || st01 == "860" || st01 == "865") {
						declHash, ok := parseExactMoneyRat(ctt02)
						want := hashTotal
						if !hasHashQty {
							want = new(big.Rat)
						}
						if !ok || (declHash.Cmp(want) != 0 && !isValidDE347HashTotal(ctt02, hashRawQtys)) {
							sumStr := "0.00"
							if hashTotal != nil {
								sumStr = formatMoneyRat(hashTotal)
							}
							addIssue(Issue{
								SegmentPos: segsInSet,
								SegmentID:  "CTT",
								ElementPos: 2,
								ElemRef:    "347",
								AK3Code:    "8",
								AK4Code:    "7",
								BadVal:     truncateStrForDiag(ctt02, maxDiagSnippetLen),
								Code:       "WARN_CTT02_HASH_MISMATCH",
								Severity:   "warning",
								Category:   "business",
								Scope:      "set",
								Message:    fmt.Sprintf("Seg #%d (CTT02): Declared hash total %q does not match summed line quantities (%s)", segsInSet, truncateStrForDiag(ctt02, maxDiagSnippetLen), sumStr),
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
		if st01 == "837" {
			flushClaim()
		}
		if openLS != "" {
			addIssue(Issue{
				SegmentPos: segsInSet,
				SegmentID:  "LE",
				AK3Code:    "3",
				BadVal:     openLS,
				Code:       "ERR_LS_LE_MISMATCH",
				Severity:   "error",
				Category:   "syntax",
				Scope:      "set",
				Message:    fmt.Sprintf("Unclosed LS*%s loop opened at seg #%d before EOF", openLS, openLSPos),
			})
		}
		flushHLChildren()
		addIssue(Issue{
			SegmentPos: segsInSet + 1,
			SegmentID:  "SE",
			ElementPos: 1,
			ElemRef:    "96",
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
			AK9Code:   "3",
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
			TA1Code:   "023",
			Code:      "ERR_MISSING_IEA",
			Severity:  "error",
			Category:  "syntax",
			Scope:     "interchange",
			Message:   fmt.Sprintf("ISA*%s missing IEA trailer at EOF", isa13),
		})
	}
	return rep, nil
}

func mapScope(inSet, inGroup bool) string {
	if inSet {
		return "set"
	}
	if inGroup {
		return "group"
	}
	return "interchange"
}
