package envelope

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
	HasGS           bool
	HasGE           bool
	DeclaredGE01    string
	DeclaredGE02    string
	GSSegment       Segment
}

// Interchange represents an ISA..IEA X12 transmission.
type Interchange struct {
	Delimiters    Delimiters
	ISA           []string // ISA[0]=="ISA", ISA[1]..ISA[16]
	Groups        []FunctionalGroup
	RawSegments   []Segment
	HasIEA        bool
	DeclaredIEA01 string
	DeclaredIEA02 string
	ByteLen       int
}

// Issue describes a syntax, structural, or chargeback diagnostic.
type Issue struct {
	SegmentPos int    `json:"segment_pos"`
	SegmentID  string `json:"segment_id"`
	ElementPos int    `json:"element_pos,omitempty"`
	ElemRef    string `json:"elem_ref,omitempty"`
	AK3Code    string `json:"ak3_code,omitempty"`
	AK4Code    string `json:"ak4_code,omitempty"`
	BadVal     string `json:"bad_val,omitempty"`
	Code       string `json:"code"`
	Severity   string `json:"severity"` // "error" or "warning"
	Message    string `json:"message"`
}

// HLNode is a node in an 856 hierarchical level DAG.
type HLNode struct {
	ID         string    `json:"id"`
	ParentID   string    `json:"parent_id,omitempty"`
	LevelCode  string    `json:"level_code"`
	SegmentPos int       `json:"segment_pos"`
	Orphaned   bool      `json:"orphaned,omitempty"`
	Children   []*HLNode `json:"children,omitempty"`
	Details    []Segment `json:"-"`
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
