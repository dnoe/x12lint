package envelope

// ParseLimits bounds lexer memory and CPU work on untrusted payloads.
type ParseLimits struct {
	MaxSegments           int
	MaxElementsPerSegment int
	MaxElementBytes       int
	MaxBinaryElementBytes int
	MaxTotalElements      int
}

// DefaultLimits defines safe defaults for untrusted inputs up to 10-20 MiB.
var DefaultLimits = ParseLimits{
	MaxSegments:           200_000,
	MaxElementsPerSegment: 512,
	MaxElementBytes:       65_536,
	MaxBinaryElementBytes: 8 << 20,
	MaxTotalElements:      1_000_000,
}

func (l ParseLimits) withDefaults() ParseLimits {
	if l.MaxSegments <= 0 {
		l.MaxSegments = DefaultLimits.MaxSegments
	}
	if l.MaxElementsPerSegment <= 0 {
		l.MaxElementsPerSegment = DefaultLimits.MaxElementsPerSegment
	}
	if l.MaxElementBytes <= 0 {
		l.MaxElementBytes = DefaultLimits.MaxElementBytes
	}
	if l.MaxBinaryElementBytes <= 0 {
		l.MaxBinaryElementBytes = DefaultLimits.MaxBinaryElementBytes
	}
	if l.MaxTotalElements <= 0 {
		l.MaxTotalElements = DefaultLimits.MaxTotalElements
	}
	return l
}

// Delimiters holds the interchange separators extracted from the ISA header.
type Delimiters struct {
	Element    byte   `json:"element"`
	Component  byte   `json:"sub_element"`
	Segment    byte   `json:"segment"`
	Repetition byte   `json:"-"`
	ElementStr string `json:"-"`
	CompStr    string `json:"-"`
	SegStr     string `json:"-"`
	RepStr     string `json:"repetition,omitempty"`
}

// Segment represents a single parsed X12 segment.
// Elements[0] is the segment ID, Elements[1] is element 01, etc.
type Segment struct {
	ID       string
	Elements []string
	Raw      string
	PosInSet int // 1-based position inside ST..SE (ST == 1); 0 outside ST..SE
}

// Elem safely returns element pos (1-based, e.g., 1 for SEG01) or empty string.
func (s Segment) Elem(pos int) string {
	if pos < 0 || pos >= len(s.Elements) {
		return ""
	}
	return s.Elements[pos]
}

// TransactionSet represents an ST..SE block.
// Segments is a subslice sharing Interchange.RawSegments's backing array.
type TransactionSet struct {
	ST01         string
	ST02         string
	ST03         string
	Segments     []Segment
	ByteLen      int
	HasSE        bool
	DeclaredSE01 string
	DeclaredSE02 string
}

// FunctionalGroup represents a GS..GE block.
type FunctionalGroup struct {
	GS01            string
	GS02            string
	GS03            string
	GS04            string
	GS05            string
	GS06            string
	GS07            string
	GS08            string
	TransactionSets []TransactionSet
	StraySegments   []Segment
	HasGS           bool
	HasGE           bool
	DeclaredGE01    string
	DeclaredGE02    string
	GSSegment       Segment
}

// Interchange represents an ISA..IEA X12 transmission.
type Interchange struct {
	Delimiters           Delimiters
	ISA                  []string // ISA[0]=="ISA", ISA[1]..ISA[16]
	Groups               []FunctionalGroup
	RawSegments          []Segment
	TA1Segments          []Segment
	MisplacedTA1Segments []Segment
	StraySegments        []Segment
	HasIEA               bool
	HasTrailingISA       bool
	HasTrailingData      bool
	DeclaredIEA01        string
	DeclaredIEA02        string
	ByteLen              int
}

// Issue describes a syntax, structural, or business diagnostic.
type Issue struct {
	SegmentPos int    `json:"segment_pos"`
	SegmentID  string `json:"segment_id"`
	ElementPos int    `json:"element_pos,omitempty"`
	ElemRef    string `json:"elem_ref,omitempty"`
	AK3Code    string `json:"ak3_code,omitempty"`
	AK4Code    string `json:"ak4_code,omitempty"`
	AK5Code    string `json:"ak5_code,omitempty"`
	AK9Code    string `json:"ak9_code,omitempty"`
	TA1Code    string `json:"ta1_code,omitempty"`
	BadVal     string `json:"bad_val,omitempty"`
	Code       string `json:"code"`
	Severity   string `json:"severity"`           // "error" or "warning"
	Category   string `json:"category,omitempty"` // "syntax" or "business"
	Scope      string `json:"scope,omitempty"`    // "interchange", "group", or "set"
	GroupIdx   int    `json:"group_idx,omitempty"`
	SetIdx     int    `json:"set_idx,omitempty"`
	Message    string `json:"message"`
}

// ValidationReport separates interchange, group, and transaction-set diagnostics
// so 997/999 synthesis never attributes errors to the wrong set or group.
type ValidationReport struct {
	InterchangeIssues []Issue
	GroupIssues       [][]Issue   // indexed by [groupIdx]
	SetIssues         [][][]Issue // indexed by [groupIdx][setIdx]
	SetHLTrees        [][]*HLTree // indexed by [groupIdx][setIdx]; non-nil when BuildHLTree ran
}

// All returns every diagnostic in a flat slice preserving interchange -> group -> set order.
func (r ValidationReport) All() []Issue {
	var total int
	total += len(r.InterchangeIssues)
	for _, gi := range r.GroupIssues {
		total += len(gi)
	}
	for _, gs := range r.SetIssues {
		for _, si := range gs {
			total += len(si)
		}
	}
	if total == 0 {
		return nil
	}
	out := make([]Issue, 0, total)
	out = append(out, r.InterchangeIssues...)
	n := len(r.GroupIssues)
	if len(r.SetIssues) > n {
		n = len(r.SetIssues)
	}
	for gIdx := 0; gIdx < n; gIdx++ {
		if gIdx < len(r.GroupIssues) {
			out = append(out, r.GroupIssues[gIdx]...)
		}
		if gIdx < len(r.SetIssues) {
			for sIdx := range r.SetIssues[gIdx] {
				out = append(out, r.SetIssues[gIdx][sIdx]...)
			}
		}
	}
	return out
}

// HLNode is a node in an 856 hierarchical level DAG.
const (
	hlOrphanMissingParent uint8 = iota + 1
	hlOrphanCycle
	hlOrphanMaxDepth
)

// HLNode is a node in an 856 hierarchical level DAG.
type HLNode struct {
	ID         string    `json:"id"`
	ParentID   string    `json:"parent_id,omitempty"`
	LevelCode  string    `json:"level_code"`
	SegmentPos int       `json:"segment_pos"`
	Orphaned   bool      `json:"orphaned,omitempty"`
	Children   []*HLNode `json:"children,omitempty"`
	Details    []Segment `json:"-"`
	depth      int
	childCode  byte
	orphanKind uint8
}

// HLTree holds the reconstructed 856 hierarchy and any orphaned nodes.
type HLTree struct {
	Roots   []*HLNode
	Orphans []*HLNode
	ByID    map[string]*HLNode
	Order   []*HLNode
}

// SSCCResult holds the outcome of a GS1 SSCC-18 Modulo-10 verification.
type SSCCResult struct {
	Valid    bool   `json:"valid"`
	Expected string `json:"expected"`
	Got      string `json:"got"`
	SSCC     string `json:"sscc"`
}
