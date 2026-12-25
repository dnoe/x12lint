package envelope

import (
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"
)

const MaxHLDepth = 32

// VerifySSCC18 validates an 18-digit SSCC-18 or 20-digit (00 AI + SSCC-18)
// using the GS1 3-1-3-1 Modulo-10 check digit algorithm.
func VerifySSCC18(raw string) SSCCResult {
	clean := strings.TrimSpace(raw)
	sscc := clean
	if len(clean) == 20 && strings.HasPrefix(clean, "00") {
		sscc = clean[2:]
	}
	if len(sscc) != 18 {
		return SSCCResult{Valid: false, Expected: "18 digits", Got: clean, SSCC: clean}
	}
	sum := 0
	for i := 0; i < 18; i++ {
		c := sscc[i]
		if c < '0' || c > '9' {
			return SSCCResult{Valid: false, Expected: "18 digits", Got: clean, SSCC: clean}
		}
		if i < 17 {
			d := int(c - '0')
			if i%2 == 0 {
				sum += d * 3
			} else {
				sum += d
			}
		}
	}
	expected := strconv.Itoa((10 - (sum % 10)) % 10)
	got := sscc[17:18]
	return SSCCResult{
		Valid:    expected == got,
		Expected: expected,
		Got:      got,
		SSCC:     sscc,
	}
}

func hlLevelRank(code string) (int, bool) {
	switch strings.ToUpper(strings.TrimSpace(code)) {
	case "V":
		return 0, true
	case "S":
		return 1, true
	case "O":
		return 2, true
	case "T":
		return 3, true
	case "P":
		return 4, true
	case "I":
		return 5, true
	default:
		return 0, false
	}
}

// BuildHLTree builds the HL DAG for an 856 (or other HL-based set) and returns
// structural errors and hierarchy warnings.
func BuildHLTree(ts *TransactionSet) (*HLTree, []Issue) {
	if ts == nil {
		return &HLTree{ByID: make(map[string]*HLNode)}, nil
	}
	hlCount := 0
	for _, seg := range ts.Segments {
		if seg.ID == "HL" {
			hlCount++
		}
	}
	tree := &HLTree{
		ByID:  make(map[string]*HLNode, hlCount),
		Order: make([]*HLNode, 0, hlCount),
	}
	nodePool := make([]HLNode, hlCount)
	poolIdx := 0
	var issues []Issue

	var curNode *HLNode
	expectedSeq := 1
	maxDepthReported := false

	for _, seg := range ts.Segments {
		if seg.ID != "HL" {
			if curNode != nil && seg.ID != "CTT" && seg.ID != "SE" {
				curNode.Details = append(curNode.Details, seg)
			}
			continue
		}

		hlID := strings.TrimSpace(seg.Elem(1))
		parentID := strings.TrimSpace(seg.Elem(2))
		levelCode := strings.TrimSpace(seg.Elem(3))
		childCode := strings.TrimSpace(seg.Elem(4))

		node := &nodePool[poolIdx]
		poolIdx++
		node.ID = hlID
		node.ParentID = parentID
		node.LevelCode = levelCode
		if len(childCode) == 1 {
			node.childCode = childCode[0]
		} else if len(childCode) > 1 {
			node.childCode = '?'
		}
		node.SegmentPos = seg.PosInSet
		tree.Order = append(tree.Order, node)
		curNode = node

		if levelCode == "" {
			issues = append(issues, Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  "HL",
				ElementPos: 3,
				ElemRef:    "735",
				AK3Code:    "8",
				AK4Code:    "1",
				Code:       "ERR_HL_MISSING_LEVEL",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Seg #%d (HL): Mandatory HL03 hierarchical level code missing", seg.PosInSet),
			})
		}
		if childCode != "" && childCode != "0" && childCode != "1" {
			issues = append(issues, Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  "HL",
				ElementPos: 4,
				ElemRef:    "736",
				AK3Code:    "8",
				AK4Code:    "7",
				BadVal:     childCode,
				Code:       "ERR_HL04_INVALID",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Seg #%d (HL): HL04 child code %q must be '0' or '1'", seg.PosInSet, childCode),
			})
		}

		if hlID == "" {
			issues = append(issues, Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  "HL",
				ElementPos: 1,
				ElemRef:    "628",
				AK3Code:    "8",
				AK4Code:    "1",
				Code:       "ERR_HL_MISSING_ID",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Seg #%d (HL): Mandatory HL01 hierarchical ID missing", seg.PosInSet),
			})
			continue
		}

		if hlID != strconv.Itoa(expectedSeq) {
			issues = append(issues, Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  "HL",
				ElementPos: 1,
				ElemRef:    "628",
				AK3Code:    "8",
				AK4Code:    "7",
				BadVal:     hlID,
				Code:       "ERR_HL_NON_SEQUENTIAL",
				Severity:   "error",
				Category:   "business",
				Message:    fmt.Sprintf("Seg #%d (HL): Expected sequential HL01 '%d', got '%s'", seg.PosInSet, expectedSeq, hlID),
			})
		}
		expectedSeq++

		if _, dup := tree.ByID[hlID]; dup {
			issues = append(issues, Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  "HL",
				ElementPos: 1,
				ElemRef:    "628",
				AK3Code:    "8",
				AK4Code:    "7",
				BadVal:     hlID,
				Code:       "ERR_HL_DUPLICATE_ID",
				Severity:   "error",
				Category:   "business",
				Message:    fmt.Sprintf("Seg #%d (HL): Duplicate HL01 ID '%s'", seg.PosInSet, hlID),
			})
		} else {
			tree.ByID[hlID] = node
		}

		if parentID == "" {
			node.depth = 1
			tree.Roots = append(tree.Roots, node)
			continue
		}

		if parentID == hlID {
			node.Orphaned = true
			node.orphanKind = hlOrphanCycle
			tree.Orphans = append(tree.Orphans, node)
			issues = append(issues, Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  "HL",
				ElementPos: 2,
				ElemRef:    "734",
				AK3Code:    "8",
				AK4Code:    "7",
				BadVal:     parentID,
				Code:       "ERR_HL_CYCLE",
				Severity:   "error",
				Category:   "business",
				Message:    fmt.Sprintf("Seg #%d (HL*%s*%s*%s): Self-referential HL02 parent cycle", seg.PosInSet, hlID, parentID, levelCode),
			})
			continue
		}

		parent, ok := tree.ByID[parentID]
		if !ok {
			node.Orphaned = true
			node.orphanKind = hlOrphanMissingParent
			tree.Orphans = append(tree.Orphans, node)
			issues = append(issues, Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  "HL",
				ElementPos: 2,
				ElemRef:    "734",
				AK3Code:    "8",
				AK4Code:    "7",
				BadVal:     parentID,
				Code:       "ERR_HL_ORPHAN_PARENT",
				Severity:   "error",
				Category:   "business",
				Message:    fmt.Sprintf("Seg #%d (HL*%s*%s*%s): Orphaned HL02 parent ID '%s' does not exist in prior HL hierarchy", seg.PosInSet, hlID, parentID, levelCode, parentID),
			})
			continue
		}

		parentDepth := parent.depth
		if parentDepth <= 0 {
			parentDepth = 1
		}
		curDepth := parentDepth + 1
		node.depth = curDepth
		if curDepth > MaxHLDepth {
			node.Orphaned = true
			node.orphanKind = hlOrphanMaxDepth
			if !maxDepthReported {
				maxDepthReported = true
				tree.Orphans = append(tree.Orphans, node)
				issues = append(issues, Issue{
					SegmentPos: seg.PosInSet,
					SegmentID:  "HL",
					ElementPos: 2,
					ElemRef:    "734",
					AK3Code:    "8",
					AK4Code:    "7",
					BadVal:     parentID,
					Code:       "ERR_HL_MAX_DEPTH",
					Severity:   "error",
					Category:   "business",
					Message:    fmt.Sprintf("Seg #%d (HL*%s*%s*%s): HL hierarchy depth %d exceeds maximum allowed depth %d", seg.PosInSet, hlID, parentID, levelCode, curDepth, MaxHLDepth),
				})
			}
			continue
		}
		parent.Children = append(parent.Children, node)

		if pRank, pOK := hlLevelRank(parent.LevelCode); pOK {
			if cRank, cOK := hlLevelRank(levelCode); cOK && cRank <= pRank {
				issues = append(issues, Issue{
					SegmentPos: seg.PosInSet,
					SegmentID:  "HL",
					ElementPos: 3,
					ElemRef:    "735",
					AK3Code:    "8",
					AK4Code:    "7",
					BadVal:     levelCode,
					Code:       "WARN_HL_INVERTED_LEVEL",
					Severity:   "warning",
					Category:   "business",
					Message:    fmt.Sprintf("Seg #%d (HL*%s*%s*%s): Child level '%s' is not deeper than parent level '%s'", seg.PosInSet, hlID, parentID, levelCode, levelCode, parent.LevelCode),
				})
			}
		}
	}

	for _, node := range tree.Order {
		if node.childCode == '0' && len(node.Children) > 0 {
			issues = append(issues, Issue{
				SegmentPos: node.SegmentPos,
				SegmentID:  "HL",
				ElementPos: 4,
				ElemRef:    "736",
				AK3Code:    "8",
				AK4Code:    "7",
				BadVal:     "0",
				Code:       "ERR_HL04_CHILD_MISMATCH",
				Severity:   "error",
				Category:   "business",
				Message:    fmt.Sprintf("Seg #%d (HL#%s): HL04='0' indicates no children, but node has %d child(ren)", node.SegmentPos, node.ID, len(node.Children)),
			})
		} else if node.childCode == '1' && len(node.Children) == 0 {
			issues = append(issues, Issue{
				SegmentPos: node.SegmentPos,
				SegmentID:  "HL",
				ElementPos: 4,
				ElemRef:    "736",
				AK3Code:    "8",
				AK4Code:    "7",
				BadVal:     "1",
				Code:       "ERR_HL04_CHILD_MISMATCH",
				Severity:   "error",
				Category:   "business",
				Message:    fmt.Sprintf("Seg #%d (HL#%s): HL04='1' indicates subordinate children exist, but node has 0 children", node.SegmentPos, node.ID),
			})
		}
	}

	return tree, issues
}

type hlRenderFrame struct {
	node      *HLNode
	depth     int
	indentLen int
	isLast    bool
	isRoot    bool
}

// RenderHLTreeASCII renders a readable 2D ASCII diagram of an 856 HL tree.
func RenderHLTreeASCII(ts *TransactionSet, tree *HLTree) string {
	if ts == nil || tree == nil || len(tree.Order) == 0 {
		return "// No HL segments parsed"
	}

	var bsn Segment
	for _, s := range ts.Segments {
		if s.ID == "BSN" {
			bsn = s
			break
		}
	}

	var b strings.Builder
	prefixBuf := make([]byte, 0, MaxHLDepth*7)
	stack := make([]hlRenderFrame, 0, 64)

	runStack := func() {
		for len(stack) > 0 {
			f := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if f.node == nil {
				continue
			}
			prefixBuf = prefixBuf[:f.indentLen]
			summary := summarizeHLNodeWithBSN(bsn, f.node)
			if f.isRoot {
				fmt.Fprintf(&b, "[%s] HL#%s %s\n", f.node.LevelCode, f.node.ID, summary)
			} else {
				branch := "├── "
				if f.isLast {
					branch = "└── "
				}
				b.Write(prefixBuf)
				b.WriteString(branch)
				fmt.Fprintf(&b, "[%s] HL#%s %s\n", f.node.LevelCode, f.node.ID, summary)
			}
			if len(f.node.Children) > 0 && f.depth < MaxHLDepth {
				nextIndentLen := f.indentLen
				if !f.isRoot {
					if f.isLast {
						prefixBuf = append(prefixBuf, "     "...)
					} else {
						prefixBuf = append(prefixBuf, "│    "...)
					}
					nextIndentLen = len(prefixBuf)
				}
				for i := len(f.node.Children) - 1; i >= 0; i-- {
					stack = append(stack, hlRenderFrame{
						node:      f.node.Children[i],
						depth:     f.depth + 1,
						indentLen: nextIndentLen,
						isLast:    i == len(f.node.Children)-1,
						isRoot:    false,
					})
				}
			}
		}
	}

	for i, root := range tree.Roots {
		stack = append(stack[:0], hlRenderFrame{
			node:      root,
			depth:     0,
			indentLen: 0,
			isLast:    i == len(tree.Roots)-1,
			isRoot:    true,
		})
		runStack()
	}
	for _, orph := range tree.Orphans {
		switch orph.orphanKind {
		case hlOrphanCycle:
			fmt.Fprintf(&b, "[!] CYCLIC SUBTREE: HL#%s (level %s) references itself via HL02='%s'\n", orph.ID, orph.LevelCode, orph.ParentID)
		case hlOrphanMaxDepth:
			fmt.Fprintf(&b, "[!] MAX DEPTH EXCEEDED: HL#%s (level %s) under parent HL02='%s' exceeds depth %d\n", orph.ID, orph.LevelCode, orph.ParentID, MaxHLDepth)
		default:
			fmt.Fprintf(&b, "[!] ORPHANED SUBTREE: HL#%s (level %s) points to missing parent HL02='%s'\n", orph.ID, orph.LevelCode, orph.ParentID)
		}
		if len(orph.Children) > 0 {
			prefixBuf = append(prefixBuf[:0], "     "...)
			stack = stack[:0]
			for i := len(orph.Children) - 1; i >= 0; i-- {
				stack = append(stack, hlRenderFrame{
					node:      orph.Children[i],
					depth:     1,
					indentLen: len(prefixBuf),
					isLast:    i == len(orph.Children)-1,
					isRoot:    false,
				})
			}
			runStack()
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func summarizeHLNodeWithBSN(bsn Segment, n *HLNode) string {
	var parts []string
	switch n.LevelCode {
	case "S":
		parts = append(parts, "Shipment")
		if bsn.Elem(2) != "" {
			parts = append(parts, bsn.Elem(2))
		}
		for _, d := range n.Details {
			if d.ID == "REF" && d.Elem(2) != "" {
				parts = append(parts, d.Elem(2))
			}
			if d.ID == "TD5" && d.Elem(3) != "" {
				parts = append(parts, "SCAC:"+d.Elem(3))
			}
		}
	case "O":
		parts = append(parts, "Order")
		for _, d := range n.Details {
			if d.ID == "PRF" && d.Elem(1) != "" {
				parts = append(parts, d.Elem(1))
			}
		}
	case "T":
		parts = append(parts, "Tare / Pallet")
	case "P":
		parts = append(parts, "Pack / Carton")
	case "I":
		parts = append(parts, "Item")
	default:
		parts = append(parts, "Level "+n.LevelCode)
	}

	for _, d := range n.Details {
		switch d.ID {
		case "MAN":
			if d.Elem(1) == "GM" && d.Elem(2) != "" {
				res := VerifySSCC18(d.Elem(2))
				if res.Valid {
					parts = append(parts, fmt.Sprintf("SSCC-18:%s [MOD10 OK]", d.Elem(2)))
				} else {
					parts = append(parts, fmt.Sprintf("SSCC-18:%s [MOD10 FAIL expected '%s' got '%s']", d.Elem(2), res.Expected, res.Got))
				}
			}
		case "LIN":
			if d.Elem(3) != "" {
				parts = append(parts, "UPC:"+d.Elem(3))
			}
			if d.Elem(5) != "" {
				parts = append(parts, d.Elem(5))
			}
		case "SN1":
			if d.Elem(2) != "" {
				parts = append(parts, d.Elem(2)+" "+d.Elem(3))
			}
		}
	}
	return strings.Join(parts, " | ")
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidYYMMDD(s string) bool {
	if len(s) != 6 || !isAllDigits(s) {
		return false
	}
	yy := int(s[0]-'0')*10 + int(s[1]-'0')
	mm := int(s[2]-'0')*10 + int(s[3]-'0')
	dd := int(s[4]-'0')*10 + int(s[5]-'0')
	t := time.Date(2000+yy, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
	return t.Year() == 2000+yy && int(t.Month()) == mm && t.Day() == dd
}

func parseUnsignedN0(s string) (int, bool) {
	if !isAllDigits(s) {
		return 0, false
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

func isStrictX12Decimal(s string) bool {
	if s == "" || strings.ContainsAny(s, "/eE+") {
		return false
	}
	if s[0] == '-' {
		s = s[1:]
	}
	if s == "" {
		return false
	}
	dot := false
	fracDigits := 0
	intDigits := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '.' {
			if dot {
				return false
			}
			dot = true
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
		if dot {
			fracDigits++
		} else {
			intDigits++
		}
	}
	if intDigits == 0 && fracDigits == 0 {
		return false
	}
	if dot && fracDigits == 0 {
		return false
	}
	return true
}

func parseExactMoneyRat(s string) (*big.Rat, bool) {
	if !isStrictX12Decimal(s) {
		return nil, false
	}
	if len(s) > 32 {
		return nil, false
	}
	r, ok := new(big.Rat).SetString(s)
	return r, ok
}

func formatMoneyRat(r *big.Rat) string {
	if r == nil {
		return "0.00"
	}
	if r.Sign() < 0 {
		abs := new(big.Rat).Abs(r)
		return "-" + formatPositiveMoneyRat(abs)
	}
	return formatPositiveMoneyRat(r)
}

func formatPositiveMoneyRat(r *big.Rat) string {
	// Preserve at least 2 decimal places, and up to actual precision for sub-cent values.
	f := r.FloatString(2)
	scaled := new(big.Rat).Mul(r, big.NewRat(100, 1))
	if scaled.IsInt() {
		return f
	}
	// Find exact minimal decimal representation up to 6 fractional digits.
	for dec := 3; dec <= 6; dec++ {
		mul := big.NewInt(1)
		for i := 0; i < dec; i++ {
			mul.Mul(mul, big.NewInt(10))
		}
		sc := new(big.Rat).Mul(r, new(big.Rat).SetInt(mul))
		if sc.IsInt() {
			return r.FloatString(dec)
		}
	}
	return r.FloatString(6)
}

func isValidDE347HashTotal(ctt02 string, rawQtys []string) bool {
	if !isStrictX12Decimal(ctt02) || len(ctt02) > 10 {
		return false
	}
	// ASC X12 DE 347: unsigned sum of quantity digits with decimal points stripped, modulo 10^10.
	var modTen10 = new(big.Int).Exp(big.NewInt(10), big.NewInt(10), nil)
	sum := new(big.Int)
	for _, raw := range rawQtys {
		s := strings.TrimSpace(raw)
		if !isStrictX12Decimal(s) {
			continue
		}
		var digits strings.Builder
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= '0' && c <= '9' {
				digits.WriteByte(c)
			}
		}
		if digits.Len() == 0 {
			continue
		}
		val, ok := new(big.Int).SetString(digits.String(), 10)
		if !ok {
			continue
		}
		sum.Add(sum, val)
	}
	sum.Mod(sum, modTen10)
	// Also compare unsigned decimal-stripped CTT02.
	var declDigits strings.Builder
	for i := 0; i < len(ctt02); i++ {
		if c := ctt02[i]; c >= '0' && c <= '9' {
			declDigits.WriteByte(c)
		}
	}
	if declVal, ok := new(big.Int).SetString(declDigits.String(), 10); ok {
		declVal.Mod(declVal, modTen10)
		if declVal.Cmp(sum) == 0 {
			return true
		}
	}
	return false
}

func isValidST01(st01 string) bool {
	if len(st01) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		c := st01[i]
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

func isValidYYYYMMDD(s string) bool {
	if len(s) != 8 || !isAllDigits(s) {
		return false
	}
	yyyy := int(s[0]-'0')*1000 + int(s[1]-'0')*100 + int(s[2]-'0')*10 + int(s[3]-'0')
	if yyyy < 1900 || yyyy > 2999 {
		return false
	}
	mm := int(s[4]-'0')*10 + int(s[5]-'0')
	dd := int(s[6]-'0')*10 + int(s[7]-'0')
	t := time.Date(yyyy, time.Month(mm), dd, 0, 0, 0, 0, time.UTC)
	return t.Year() == yyyy && int(t.Month()) == mm && t.Day() == dd
}

func isValidGSTime(s string) bool {
	if (len(s) != 4 && len(s) != 6 && len(s) != 7 && len(s) != 8) || !isAllDigits(s) {
		return false
	}
	hh := int(s[0]-'0')*10 + int(s[1]-'0')
	mm := int(s[2]-'0')*10 + int(s[3]-'0')
	if hh > 23 || mm > 59 {
		return false
	}
	if len(s) >= 6 {
		ss := int(s[4]-'0')*10 + int(s[5]-'0')
		if ss > 59 {
			return false
		}
	}
	return true
}

func isValidHHMM(s string) bool {
	if len(s) != 4 || !isAllDigits(s) {
		return false
	}
	hh := int(s[0]-'0')*10 + int(s[1]-'0')
	mm := int(s[2]-'0')*10 + int(s[3]-'0')
	return hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59
}

func isValidSegmentID(id string) bool {
	if len(id) < 2 || len(id) > 3 {
		return false
	}
	if id[0] < 'A' || id[0] > 'Z' {
		return false
	}
	for i := 1; i < len(id); i++ {
		c := id[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func expectedGS01ForST01(st01 string) string {
	switch st01 {
	case "850":
		return "PO"
	case "855":
		return "PR"
	case "856":
		return "SH"
	case "810":
		return "IN"
	case "940":
		return "OW"
	case "945":
		return "SW"
	case "204":
		return "SM"
	case "214":
		return "QM"
	case "997", "999":
		return "FA"
	case "846":
		return "IB"
	case "210":
		return "IM"
	case "852":
		return "PD"
	case "812":
		return "CD"
	case "832":
		return "SC"
	case "753":
		return "RF"
	case "754":
		return "RG"
	case "820":
		return "RA"
	case "860":
		return "PC"
	case "865":
		return "CA"
	case "837":
		return "HC"
	case "835":
		return "HP"
	case "270":
		return "HS"
	case "271":
		return "HB"
	case "276":
		return "HR"
	case "277":
		return "HN"
	case "278":
		return "HI"
	case "834":
		return "BE"
	case "275":
		return "PI"
	default:
		return ""
	}
}

func validateISA(ic *Interchange) []Issue {
	var issues []Issue
	if len(ic.ISA) < 17 {
		issues = append(issues, Issue{
			SegmentID: "ISA",
			Code:      "ERR_ISA_ELEMENT_COUNT",
			Severity:  "error",
			Category:  "syntax",
			Scope:     "interchange",
			TA1Code:   "022",
			Message:   fmt.Sprintf("ISA header requires 16 elements, got %d", len(ic.ISA)-1),
		})
		return issues
	}

	isa01 := ic.ISA[1]
	switch isa01 {
	case "00", "01", "02", "03", "04", "05", "06":
	default:
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 1,
			BadVal:     isa01,
			Code:       "ERR_ISA01_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "010",
			Message:    fmt.Sprintf("ISA01 authorization qualifier %q must be one of '00'..'06'", isa01),
		})
	}
	isa03 := ic.ISA[3]
	if isa03 != "00" && isa03 != "01" {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 3,
			BadVal:     isa03,
			Code:       "ERR_ISA03_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "012",
			Message:    fmt.Sprintf("ISA03 security qualifier %q must be '00' or '01'", isa03),
		})
	}
	for _, spec := range []struct {
		pos   int
		width int
		name  string
	}{
		{2, 10, "ISA02"},
		{4, 10, "ISA04"},
		{6, 15, "ISA06"},
		{8, 15, "ISA08"},
	} {
		if len(ic.ISA[spec.pos]) != spec.width {
			issues = append(issues, Issue{
				SegmentID:  "ISA",
				ElementPos: spec.pos,
				BadVal:     ic.ISA[spec.pos],
				Code:       "WARN_ISA_FIELD_WIDTH",
				Severity:   "warning",
				Category:   "syntax",
				Scope:      "interchange",
				Message:    fmt.Sprintf("%s fixed width should be %d bytes, got %d", spec.name, spec.width, len(ic.ISA[spec.pos])),
			})
		}
	}
	if !isValidYYMMDD(ic.ISA[9]) {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 9,
			BadVal:     ic.ISA[9],
			Code:       "ERR_ISA09_INVALID_DATE",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "014",
			Message:    fmt.Sprintf("ISA09 date %q must be valid YYMMDD", ic.ISA[9]),
		})
	}
	if !isValidHHMM(ic.ISA[10]) {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 10,
			BadVal:     ic.ISA[10],
			Code:       "ERR_ISA10_INVALID_TIME",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "015",
			Message:    fmt.Sprintf("ISA10 time %q must be valid HHMM", ic.ISA[10]),
		})
	}
	isa05 := ic.ISA[5]
	if len(isa05) != 2 || strings.TrimSpace(isa05) != isa05 {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 5,
			BadVal:     ic.ISA[5],
			Code:       "ERR_ISA05_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "005",
			Message:    fmt.Sprintf("ISA05 sender ID qualifier %q must be 2 characters", ic.ISA[5]),
		})
	}
	isa07 := ic.ISA[7]
	if len(isa07) != 2 || strings.TrimSpace(isa07) != isa07 {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 7,
			BadVal:     ic.ISA[7],
			Code:       "ERR_ISA07_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "007",
			Message:    fmt.Sprintf("ISA07 receiver ID qualifier %q must be 2 characters", ic.ISA[7]),
		})
	}
	isa11 := ic.ISA[11]
	isa12 := ic.ISA[12]
	if len(isa12) != 5 || !isAllDigits(isa12) {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 12,
			BadVal:     isa12,
			Code:       "ERR_ISA12_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "017",
			Message:    fmt.Sprintf("ISA12 interchange control version %q must be 5 digits", isa12),
		})
	} else if isaVersionHasRepSep(isa12) {
		if len(isa11) != 1 || !isValidDelim(isa11[0]) || isa11[0] == ic.Delimiters.Element || isa11[0] == ic.Delimiters.Component || isa11[0] == ic.Delimiters.Segment {
			ta1Code := "016"
			if len(isa11) == 1 && (isa11[0] == ic.Delimiters.Element || isa11[0] == ic.Delimiters.Component || isa11[0] == ic.Delimiters.Segment) {
				ta1Code = "022"
			}
			issues = append(issues, Issue{
				SegmentID:  "ISA",
				ElementPos: 11,
				BadVal:     isa11,
				Code:       "ERR_ISA11_INVALID_REP_SEP",
				Severity:   "error",
				Category:   "syntax",
				Scope:      "interchange",
				TA1Code:    ta1Code,
				Message:    fmt.Sprintf("ISA11 repetition separator %q invalid for ISA12=%s (must be 1 distinct printable punctuation or ASCII separator 0x1C-0x1F byte)", isa11, isa12),
			})
		}
	} else if isa11 != "U" {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 11,
			BadVal:     isa11,
			Code:       "ERR_ISA11_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "016",
			Message:    fmt.Sprintf("ISA11 standards identifier %q must be 'U' for ISA12=%s", isa11, isa12),
		})
	}
	isa13 := ic.ISA[13]
	if len(isa13) != 9 || !isAllDigits(isa13) {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 13,
			BadVal:     ic.ISA[13],
			Code:       "ERR_ISA13_FORMAT",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "018",
			Message:    fmt.Sprintf("ISA13 interchange control number %q must be 9 digits", ic.ISA[13]),
		})
	}
	if ic.ISA[14] != "0" && ic.ISA[14] != "1" {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 14,
			BadVal:     ic.ISA[14],
			Code:       "ERR_ISA14_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "019",
			Message:    fmt.Sprintf("ISA14 acknowledgment requested %q must be '0' or '1'", ic.ISA[14]),
		})
	}
	if ic.ISA[15] != "P" && ic.ISA[15] != "T" && ic.ISA[15] != "I" {
		issues = append(issues, Issue{
			SegmentID:  "ISA",
			ElementPos: 15,
			BadVal:     ic.ISA[15],
			Code:       "ERR_ISA15_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Scope:      "interchange",
			TA1Code:    "020",
			Message:    fmt.Sprintf("ISA15 usage indicator %q must be 'P', 'T', or 'I'", ic.ISA[15]),
		})
	}
	return issues
}

func validateTA1Segment(seg Segment) *Issue {
	if len(seg.Elements) < 6 {
		return &Issue{
			SegmentID: "TA1",
			Code:      "ERR_TA1_INVALID",
			Severity:  "error",
			Category:  "syntax",
			Scope:     "interchange",
			Message:   fmt.Sprintf("TA1 requires 5 elements (TA101..TA105), got %d", len(seg.Elements)-1),
		}
	}
	ta101 := strings.TrimSpace(seg.Elem(1))
	ta102 := strings.TrimSpace(seg.Elem(2))
	ta103 := strings.TrimSpace(seg.Elem(3))
	ta104 := strings.TrimSpace(seg.Elem(4))
	ta105 := strings.TrimSpace(seg.Elem(5))
	if len(ta101) != 9 || !isAllDigits(ta101) {
		return &Issue{
			SegmentID: "TA1", ElementPos: 1, BadVal: seg.Elem(1),
			Code: "ERR_TA1_INVALID", Severity: "error", Category: "syntax", Scope: "interchange",
			Message: fmt.Sprintf("TA101 interchange control number %q must be 9 digits", seg.Elem(1)),
		}
	}
	if !isValidYYMMDD(ta102) {
		return &Issue{
			SegmentID: "TA1", ElementPos: 2, BadVal: seg.Elem(2),
			Code: "ERR_TA1_INVALID", Severity: "error", Category: "syntax", Scope: "interchange",
			Message: fmt.Sprintf("TA102 interchange date %q must be valid YYMMDD", seg.Elem(2)),
		}
	}
	if !isValidHHMM(ta103) {
		return &Issue{
			SegmentID: "TA1", ElementPos: 3, BadVal: seg.Elem(3),
			Code: "ERR_TA1_INVALID", Severity: "error", Category: "syntax", Scope: "interchange",
			Message: fmt.Sprintf("TA103 interchange time %q must be valid HHMM", seg.Elem(3)),
		}
	}
	if ta104 != "A" && ta104 != "E" && ta104 != "R" {
		return &Issue{
			SegmentID: "TA1", ElementPos: 4, BadVal: seg.Elem(4),
			Code: "ERR_TA1_INVALID", Severity: "error", Category: "syntax", Scope: "interchange",
			Message: fmt.Sprintf("TA104 acknowledgment code %q must be A, E, or R", seg.Elem(4)),
		}
	}
	if len(ta105) != 3 || !isAllDigits(ta105) {
		return &Issue{
			SegmentID: "TA1", ElementPos: 5, BadVal: seg.Elem(5),
			Code: "ERR_TA1_INVALID", Severity: "error", Category: "syntax", Scope: "interchange",
			Message: fmt.Sprintf("TA105 note code %q must be 3 digits", seg.Elem(5)),
		}
	}
	return nil
}

// Validate checks envelope trailers, formats, CTT counts, SSCC-18 check digits, and 856 HL DAG invariants.
func Validate(ic *Interchange) []Issue {
	return ValidateDetailed(ic).All()
}

// ValidateDetailed returns interchange, group, and per-set issues separated by scope.
func ValidateDetailed(ic *Interchange) ValidationReport {
	var rep ValidationReport
	if ic == nil {
		return rep
	}

	rep.InterchangeIssues = append(rep.InterchangeIssues, validateISA(ic)...)

	if ic.HasTrailingISA {
		rep.InterchangeIssues = append(rep.InterchangeIssues, Issue{
			SegmentID: "ISA",
			Code:      "ERR_MULTIPLE_INTERCHANGES",
			Severity:  "error",
			Category:  "syntax",
			Scope:     "interchange",
			Message:   "Multiple ISA..IEA interchanges detected in single-interchange parse",
		})
	}
	if ic.HasTrailingData {
		rep.InterchangeIssues = append(rep.InterchangeIssues, Issue{
			SegmentID: "IEA",
			Code:      "ERR_TRAILING_DATA_AFTER_IEA",
			Severity:  "error",
			Category:  "syntax",
			Scope:     "interchange",
			TA1Code:   "022",
			Message:   "Unexpected trailing bytes present after IEA trailer",
		})
	}
	for _, seg := range ic.TA1Segments {
		if iss := validateTA1Segment(seg); iss != nil {
			rep.InterchangeIssues = append(rep.InterchangeIssues, *iss)
		}
	}
	for _, seg := range ic.MisplacedTA1Segments {
		scope := "interchange"
		ak3 := ""
		ta1Code := "022"
		if seg.PosInSet > 0 {
			scope = "set"
			ak3 = "2"
			ta1Code = ""
		}
		rep.InterchangeIssues = append(rep.InterchangeIssues, Issue{
			SegmentPos: seg.PosInSet,
			SegmentID:  "TA1",
			AK3Code:    ak3,
			TA1Code:    ta1Code,
			Code:       "ERR_MISPLACED_TA1",
			Severity:   "error",
			Category:   "syntax",
			Scope:      scope,
			Message:    "TA1 segment is only valid at interchange level before the first GS segment (ASC X12.5 §4.1.3)",
		})
	}
	for _, seg := range ic.StraySegments {
		rep.InterchangeIssues = append(rep.InterchangeIssues, Issue{
			SegmentID: seg.ID,
			Code:      "ERR_STRAY_SEGMENT",
			Severity:  "error",
			Category:  "syntax",
			Scope:     "interchange",
			TA1Code:   "022",
			Message:   fmt.Sprintf("Unexpected segment %q outside functional group / transaction set", seg.ID),
		})
	}

	isa13 := ""
	if len(ic.ISA) > 13 {
		isa13 = ic.ISA[13]
	}
	realGroupCount := 0
	for i := range ic.Groups {
		if ic.Groups[i].HasGS {
			realGroupCount++
		}
	}
	if !ic.HasIEA {
		rep.InterchangeIssues = append(rep.InterchangeIssues, Issue{
			SegmentID: "IEA",
			Code:      "ERR_MISSING_IEA",
			Severity:  "error",
			Category:  "syntax",
			Scope:     "interchange",
			TA1Code:   "023",
			Message:   "Missing IEA interchange trailer segment",
		})
	} else {
		if realGroupCount == 0 && len(ic.Groups) == 0 && len(ic.TA1Segments) == 0 && len(ic.MisplacedTA1Segments) == 0 {
			rep.InterchangeIssues = append(rep.InterchangeIssues, Issue{
				SegmentID: "ISA",
				Code:      "ERR_EMPTY_INTERCHANGE",
				Severity:  "error",
				Category:  "syntax",
				Scope:     "interchange",
				TA1Code:   "022",
				Message:   "Interchange contains neither a GS..GE functional group nor a TA1 segment",
			})
		}
		if n, ok := parseUnsignedN0(ic.DeclaredIEA01); !ok || n != realGroupCount {
			rep.InterchangeIssues = append(rep.InterchangeIssues, Issue{
				SegmentID:  "IEA",
				ElementPos: 1,
				BadVal:     ic.DeclaredIEA01,
				Code:       "ERR_IEA01_COUNT_MISMATCH",
				Severity:   "error",
				Category:   "syntax",
				Scope:      "interchange",
				TA1Code:    "021",
				Message:    fmt.Sprintf("IEA01 declares %q functional groups, actual count is %d", ic.DeclaredIEA01, realGroupCount),
			})
		}
		if ic.DeclaredIEA02 != isa13 {
			rep.InterchangeIssues = append(rep.InterchangeIssues, Issue{
				SegmentID:  "IEA",
				ElementPos: 2,
				BadVal:     ic.DeclaredIEA02,
				Code:       "ERR_IEA02_CONTROL_MISMATCH",
				Severity:   "error",
				Category:   "syntax",
				Scope:      "interchange",
				TA1Code:    "001",
				Message:    fmt.Sprintf("IEA02 control number %q does not match ISA13 %q", ic.DeclaredIEA02, isa13),
			})
		}
	}

	rep.GroupIssues = make([][]Issue, len(ic.Groups))
	rep.SetIssues = make([][][]Issue, len(ic.Groups))
	rep.SetHLTrees = make([][]*HLTree, len(ic.Groups))
	seenGS06 := make(map[string]bool, len(ic.Groups))

	for gIdx := range ic.Groups {
		grp := &ic.Groups[gIdx]
		var gIssues []Issue

		if !grp.HasGS {
			gIssues = append(gIssues, Issue{
				SegmentID: "GS",
				Code:      "ERR_ST_OUTSIDE_GS",
				Severity:  "error",
				Category:  "syntax",
				Scope:     "group",
				GroupIdx:  gIdx,
				AK9Code:   "2",
				Message:   "Transaction set encountered outside GS..GE functional group",
			})
		} else {
			gs01 := strings.TrimSpace(grp.GS01)
			gs02 := strings.TrimSpace(grp.GS02)
			gs03 := strings.TrimSpace(grp.GS03)
			gs04 := strings.TrimSpace(grp.GS04)
			gs05 := strings.TrimSpace(grp.GS05)
			gs06 := strings.TrimSpace(grp.GS06)
			gs07 := strings.TrimSpace(grp.GS07)
			gs08 := strings.TrimSpace(grp.GS08)

			if len(gs01) != 2 {
				gIssues = append(gIssues, Issue{
					SegmentID: "GS", ElementPos: 1, BadVal: grp.GS01,
					Code: "ERR_GS01_INVALID", Severity: "error", Category: "syntax",
					Scope: "group", GroupIdx: gIdx, AK9Code: "2",
					Message: fmt.Sprintf("GS01 functional ID code %q must be 2 characters", grp.GS01),
				})
			}
			if len(gs02) < 2 || len(gs02) > 15 {
				gIssues = append(gIssues, Issue{
					SegmentID: "GS", ElementPos: 2, BadVal: grp.GS02,
					Code: "ERR_GS02_INVALID", Severity: "error", Category: "syntax",
					Scope: "group", GroupIdx: gIdx, AK9Code: "2",
					Message: fmt.Sprintf("GS02 application sender code %q must be 2-15 characters", grp.GS02),
				})
			}
			if len(gs03) < 2 || len(gs03) > 15 {
				gIssues = append(gIssues, Issue{
					SegmentID: "GS", ElementPos: 3, BadVal: grp.GS03,
					Code: "ERR_GS03_INVALID", Severity: "error", Category: "syntax",
					Scope: "group", GroupIdx: gIdx, AK9Code: "2",
					Message: fmt.Sprintf("GS03 application receiver code %q must be 2-15 characters", grp.GS03),
				})
			}
			if !isValidYYYYMMDD(gs04) && !isValidYYMMDD(gs04) {
				gIssues = append(gIssues, Issue{
					SegmentID: "GS", ElementPos: 4, BadVal: grp.GS04,
					Code: "ERR_GS04_INVALID_DATE", Severity: "error", Category: "syntax",
					Scope: "group", GroupIdx: gIdx, AK9Code: "2",
					Message: fmt.Sprintf("GS04 functional group date %q must be valid CCYYMMDD/YYMMDD", grp.GS04),
				})
			}
			if !isValidGSTime(gs05) {
				gIssues = append(gIssues, Issue{
					SegmentID: "GS", ElementPos: 5, BadVal: grp.GS05,
					Code: "ERR_GS05_INVALID_TIME", Severity: "error", Category: "syntax",
					Scope: "group", GroupIdx: gIdx, AK9Code: "2",
					Message: fmt.Sprintf("GS05 functional group time %q must be valid HHMM[SS[DD]]", grp.GS05),
				})
			}
			if len(gs06) == 0 || len(gs06) > 9 || !isAllDigits(gs06) {
				gIssues = append(gIssues, Issue{
					SegmentID: "GS", ElementPos: 6, BadVal: grp.GS06,
					Code: "ERR_GS06_INVALID", Severity: "error", Category: "syntax",
					Scope: "group", GroupIdx: gIdx, AK9Code: "2",
					Message: fmt.Sprintf("GS06 group control number %q must be 1-9 digits", grp.GS06),
				})
			}
			if gs07 != "X" && gs07 != "T" {
				gIssues = append(gIssues, Issue{
					SegmentID: "GS", ElementPos: 7, BadVal: grp.GS07,
					Code: "ERR_GS07_INVALID", Severity: "error", Category: "syntax",
					Scope: "group", GroupIdx: gIdx, AK9Code: "2",
					Message: fmt.Sprintf("GS07 responsible agency code %q must be 'X' or 'T'", grp.GS07),
				})
			}
			if len(gs08) < 1 || len(gs08) > 12 {
				gIssues = append(gIssues, Issue{
					SegmentID: "GS", ElementPos: 8, BadVal: grp.GS08,
					Code: "ERR_GS08_INVALID", Severity: "error", Category: "syntax",
					Scope: "group", GroupIdx: gIdx, AK9Code: "2",
					Message: fmt.Sprintf("GS08 version/release code %q must be 1-12 characters", grp.GS08),
				})
			}
			if gs06 != "" && seenGS06[gs06] {
				gIssues = append(gIssues, Issue{
					SegmentID:  "GS",
					ElementPos: 6,
					BadVal:     grp.GS06,
					Code:       "ERR_DUPLICATE_GS06",
					Severity:   "error",
					Category:   "syntax",
					Scope:      "group",
					GroupIdx:   gIdx,
					AK9Code:    "6",
					Message:    fmt.Sprintf("Duplicate functional group control number GS06=%q", grp.GS06),
				})
			}
			if gs06 != "" {
				seenGS06[gs06] = true
			}

			if !grp.HasGE {
				gIssues = append(gIssues, Issue{
					SegmentID: "GE",
					Code:      "ERR_MISSING_GE",
					Severity:  "error",
					Category:  "syntax",
					Scope:     "group",
					GroupIdx:  gIdx,
					AK9Code:   "3",
					Message:   fmt.Sprintf("Missing GE trailer for GS control #%s", grp.GS06),
				})
			} else {
				if n, ok := parseUnsignedN0(grp.DeclaredGE01); !ok || n != len(grp.TransactionSets) {
					gIssues = append(gIssues, Issue{
						SegmentID:  "GE",
						ElementPos: 1,
						BadVal:     grp.DeclaredGE01,
						Code:       "ERR_GE01_COUNT_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "group",
						GroupIdx:   gIdx,
						AK9Code:    "5",
						Message:    fmt.Sprintf("GE01 declares %q transaction sets, actual count is %d", grp.DeclaredGE01, len(grp.TransactionSets)),
					})
				}
				if grp.DeclaredGE02 != gs06 {
					gIssues = append(gIssues, Issue{
						SegmentID:  "GE",
						ElementPos: 2,
						BadVal:     grp.DeclaredGE02,
						Code:       "ERR_GE02_CONTROL_MISMATCH",
						Severity:   "error",
						Category:   "syntax",
						Scope:      "group",
						GroupIdx:   gIdx,
						AK9Code:    "4",
						Message:    fmt.Sprintf("GE02 control number %q does not match GS06 %q", grp.DeclaredGE02, grp.GS06),
					})
				}
			}
		}

		for _, seg := range grp.StraySegments {
			gIssues = append(gIssues, Issue{
				SegmentID: seg.ID,
				Code:      "ERR_STRAY_SEGMENT",
				Severity:  "error",
				Category:  "syntax",
				Scope:     "group",
				GroupIdx:  gIdx,
				AK9Code:   "2",
				Message:   fmt.Sprintf("Unexpected segment %q inside GS..GE outside ST..SE", seg.ID),
			})
		}

		rep.GroupIssues[gIdx] = gIssues
		rep.SetIssues[gIdx] = make([][]Issue, len(grp.TransactionSets))
		rep.SetHLTrees[gIdx] = make([]*HLTree, len(grp.TransactionSets))
		seenST02 := make(map[string]bool, len(grp.TransactionSets))

		for sIdx := range grp.TransactionSets {
			ts := &grp.TransactionSets[sIdx]
			rep.SetIssues[gIdx][sIdx], rep.SetHLTrees[gIdx][sIdx] = validateTransactionSetWithContext(ts, grp, gIdx, sIdx, seenST02)
		}
	}

	return rep
}

// ValidateTransactionSet validates a single ST..SE transaction set.
func ValidateTransactionSet(ts *TransactionSet) []Issue {
	issues, _ := validateTransactionSetWithContext(ts, nil, 0, 0, nil)
	return issues
}

func validateTransactionSetWithContext(ts *TransactionSet, grp *FunctionalGroup, gIdx, sIdx int, seenST02 map[string]bool) ([]Issue, *HLTree) {
	var issues []Issue
	if ts == nil {
		return issues, nil
	}

	add := func(iss Issue) {
		iss.Scope = "set"
		iss.GroupIdx = gIdx
		iss.SetIdx = sIdx
		issues = append(issues, iss)
	}

	st01 := strings.TrimSpace(ts.ST01)
	if !isValidST01(st01) {
		add(Issue{
			SegmentPos: 1,
			SegmentID:  "ST",
			ElementPos: 1,
			ElemRef:    "143",
			AK5Code:    "1",
			BadVal:     ts.ST01,
			Code:       "ERR_ST01_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Message:    fmt.Sprintf("Seg #1 (ST01): Transaction set identifier %q must be 3 uppercase alphanumerics", ts.ST01),
		})
	}
	if grp != nil && grp.HasGS {
		if wantGS01 := expectedGS01ForST01(st01); wantGS01 != "" && strings.TrimSpace(grp.GS01) != wantGS01 {
			add(Issue{
				SegmentPos: 1,
				SegmentID:  "ST",
				ElementPos: 1,
				AK5Code:    "1",
				BadVal:     ts.ST01,
				Code:       "ERR_GS01_ST01_MISMATCH",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Seg #1 (ST01): Transaction set %q does not match functional group GS01=%q (expected %q)", ts.ST01, grp.GS01, wantGS01),
			})
		}
	}
	st02 := strings.TrimSpace(ts.ST02)
	if st02 == "" {
		add(Issue{
			SegmentPos: 1,
			SegmentID:  "ST",
			ElementPos: 2,
			ElemRef:    "329",
			AK5Code:    "7",
			Code:       "ERR_ST_MISSING_CONTROL",
			Severity:   "error",
			Category:   "syntax",
			Message:    "Seg #1 (ST02): Transaction set control number is empty",
		})
	} else if len(st02) > 9 {
		add(Issue{
			SegmentPos: 1,
			SegmentID:  "ST",
			ElementPos: 2,
			ElemRef:    "329",
			AK5Code:    "7",
			BadVal:     ts.ST02,
			Code:       "ERR_ST02_INVALID",
			Severity:   "error",
			Category:   "syntax",
			Message:    fmt.Sprintf("Seg #1 (ST02): Control number %q exceeds max 9 characters", ts.ST02),
		})
	} else if seenST02 != nil {
		if seenST02[st02] {
			add(Issue{
				SegmentPos: 1,
				SegmentID:  "ST",
				ElementPos: 2,
				AK5Code:    "23",
				BadVal:     ts.ST02,
				Code:       "ERR_DUPLICATE_ST02",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Seg #1 (ST02): Duplicate transaction set control number %q within group", ts.ST02),
			})
		}
		seenST02[st02] = true
	}

	var hlCount, po1Count, it1Count, linCount, pocCount int
	var hashTotal *big.Rat
	var hashRawQtys []string
	hasHashQty := false
	addHashQty := func(raw string) {
		s := strings.TrimSpace(raw)
		if !isStrictX12Decimal(s) {
			return
		}
		if r, ok := parseExactMoneyRat(s); ok {
			if hashTotal == nil {
				hashTotal = new(big.Rat)
			}
			hashTotal.Add(hashTotal, r)
			hashRawQtys = append(hashRawQtys, s)
			hasHashQty = true
		}
	}

	// LS / LE loop pairing state.
	var openLS string
	var openLSPos int

	// 837 CLM balancing state (gated strictly to st01 == "837").
	is837 := st01 == "837"
	var inClaim bool
	var claimID string
	var claimSegPos int
	var claimTotal *big.Rat
	var claimTotalValid bool
	var claimLinesSum *big.Rat
	var claimLineCount int
	var claimHasInvalidSV bool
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
				add(Issue{
					SegmentPos: claimSegPos,
					SegmentID:  "CLM",
					ElementPos: 2,
					Code:       "ERR_CLM_BALANCE_MISMATCH",
					Severity:   "error",
					Category:   "business",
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

	for _, seg := range ts.Segments {
		if !isValidSegmentID(seg.ID) {
			add(Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  seg.ID,
				AK3Code:    "1",
				BadVal:     seg.ID,
				Code:       "ERR_INVALID_SEGMENT_ID",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Seg #%d: Invalid segment identifier %q (must be 2-3 uppercase alphanumerics)", seg.PosInSet, seg.ID),
			})
			continue
		}
		if len(seg.Elements) < 2 {
			add(Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  seg.ID,
				ElementPos: 1,
				AK3Code:    "8",
				AK4Code:    "1",
				Code:       "ERR_EMPTY_SEGMENT",
				Severity:   "error",
				Category:   "syntax",
				Message:    fmt.Sprintf("Seg #%d (%s): Segment has no data elements", seg.PosInSet, seg.ID),
			})
			continue
		}
		switch seg.ID {
		case "LS":
			ls01 := strings.TrimSpace(seg.Elem(1))
			if ls01 == "" {
				add(Issue{
					SegmentPos: seg.PosInSet,
					SegmentID:  "LS",
					ElementPos: 1,
					ElemRef:    "447",
					AK3Code:    "8",
					AK4Code:    "1",
					Code:       "ERR_LS_LE_MISMATCH",
					Severity:   "error",
					Category:   "syntax",
					Message:    fmt.Sprintf("Seg #%d (LS): Mandatory LS01 loop identifier missing", seg.PosInSet),
				})
			} else if openLS != "" {
				add(Issue{
					SegmentPos: seg.PosInSet,
					SegmentID:  "LS",
					ElementPos: 1,
					ElemRef:    "447",
					AK3Code:    "2",
					BadVal:     ls01,
					Code:       "ERR_LS_LE_MISMATCH",
					Severity:   "error",
					Category:   "syntax",
					Message:    fmt.Sprintf("Seg #%d (LS*%s): Nested LS opened before closing LS*%s (seg #%d)", seg.PosInSet, ls01, openLS, openLSPos),
				})
			} else {
				openLS = ls01
				openLSPos = seg.PosInSet
			}
		case "LE":
			le01 := strings.TrimSpace(seg.Elem(1))
			if openLS == "" {
				add(Issue{
					SegmentPos: seg.PosInSet,
					SegmentID:  "LE",
					ElementPos: 1,
					ElemRef:    "447",
					AK3Code:    "2",
					BadVal:     le01,
					Code:       "ERR_LS_LE_MISMATCH",
					Severity:   "error",
					Category:   "syntax",
					Message:    fmt.Sprintf("Seg #%d (LE*%s): Unexpected LE segment with no open LS loop", seg.PosInSet, le01),
				})
			} else if le01 != openLS {
				add(Issue{
					SegmentPos: seg.PosInSet,
					SegmentID:  "LE",
					ElementPos: 1,
					ElemRef:    "447",
					AK3Code:    "8",
					AK4Code:    "7",
					BadVal:     le01,
					Code:       "ERR_LS_LE_MISMATCH",
					Severity:   "error",
					Category:   "syntax",
					Message:    fmt.Sprintf("Seg #%d (LE*%s): LE01 does not match open LS01 %q (seg #%d)", seg.PosInSet, le01, openLS, openLSPos),
				})
				openLS = ""
				openLSPos = 0
			} else {
				openLS = ""
				openLSPos = 0
			}
		case "HL":
			if is837 {
				flushClaim()
			}
			hlCount++
		case "LIN":
			linCount++
		case "POC":
			pocCount++
			if st01 == "860" || st01 == "865" {
				addHashQty(seg.Elem(3))
			}
		case "QTY":
			if st01 == "846" {
				addHashQty(seg.Elem(2))
			}
		case "PO1":
			po1Count++
			if st01 == "850" || st01 == "855" {
				addHashQty(seg.Elem(2))
			}
		case "IT1":
			it1Count++
			if st01 == "810" {
				addHashQty(seg.Elem(2))
			}
		case "SN1":
			if st01 == "856" {
				addHashQty(seg.Elem(2))
			}
		case "CLM":
			if is837 {
				flushClaim()
				inClaim = true
				claimSegPos = seg.PosInSet
				claimID = truncateStrForDiag(strings.TrimSpace(seg.Elem(1)), maxDiagSnippetLen)
				clm02 := strings.TrimSpace(seg.Elem(2))
				if r, ok := parseExactMoneyRat(clm02); ok {
					claimTotal = r
					claimTotalValid = true
				} else {
					add(Issue{
						SegmentPos: seg.PosInSet,
						SegmentID:  "CLM",
						ElementPos: 2,
						AK3Code:    "8",
						AK4Code:    "6",
						BadVal:     clm02,
						Code:       "ERR_CLM02_INVALID_AMOUNT",
						Severity:   "error",
						Category:   "syntax",
						Message:    fmt.Sprintf("Claim %s (seg #%d): invalid CLM02 amount %q", claimID, seg.PosInSet, truncateStrForDiag(clm02, maxDiagSnippetLen)),
					})
				}
			}
		case "SV1", "SV2", "SV3":
			if is837 && inClaim {
				chargePos := 2
				if seg.ID == "SV2" {
					chargePos = 3
				}
				amt := strings.TrimSpace(seg.Elem(chargePos))
				if r, ok := parseExactMoneyRat(amt); ok {
					if claimLinesSum == nil {
						claimLinesSum = new(big.Rat)
					}
					claimLinesSum.Add(claimLinesSum, r)
					claimLineCount++
				} else {
					claimHasInvalidSV = true
					add(Issue{
						SegmentPos: seg.PosInSet,
						SegmentID:  seg.ID,
						ElementPos: chargePos,
						AK3Code:    "8",
						AK4Code:    "6",
						BadVal:     amt,
						Code:       "ERR_SV_INVALID_AMOUNT",
						Severity:   "error",
						Category:   "syntax",
						Message:    fmt.Sprintf("Claim %s (seg #%d): invalid %s%02d charge %q", claimID, seg.PosInSet, seg.ID, chargePos, truncateStrForDiag(amt, maxDiagSnippetLen)),
					})
				}
			}
		case "NM1":
			if strings.TrimSpace(seg.Elem(8)) == "XX" {
				npi := strings.TrimSpace(seg.Elem(9))
				if !VerifyNPI([]byte(npi)) {
					add(Issue{
						SegmentPos: seg.PosInSet,
						SegmentID:  "NM1",
						ElementPos: 9,
						AK3Code:    "8",
						AK4Code:    "7",
						BadVal:     npi,
						Code:       "ERR_INVALID_NPI",
						Severity:   "error",
						Category:   "business",
						Message:    fmt.Sprintf("Seg #%d (NM1*XX): invalid 10-digit NPI check digit %q", seg.PosInSet, truncateStrForDiag(npi, maxDiagSnippetLen)),
					})
				}
			}
		case "MAN":
			if seg.Elem(1) == "GM" {
				res := VerifySSCC18(seg.Elem(2))
				if !res.Valid {
					add(Issue{
						SegmentPos: seg.PosInSet,
						SegmentID:  "MAN",
						ElementPos: 2,
						ElemRef:    "87",
						AK3Code:    "8",
						AK4Code:    "7",
						BadVal:     seg.Elem(2),
						Code:       "ERR_SSCC18_MOD10",
						Severity:   "error",
						Category:   "business",
						Message:    fmt.Sprintf("Seg #%d (MAN*GM): Invalid GS1 SSCC-18 Mod-10 check digit — expected '%s', got '%s'", seg.PosInSet, res.Expected, res.Got),
					})
				}
			}
		case "CTT":
			if ctt01 := strings.TrimSpace(seg.Elem(1)); ctt01 != "" {
				declared, ok := parseUnsignedN0(ctt01)
				expected := -1
				switch st01 {
				case "856":
					expected = hlCount
				case "850", "855":
					expected = po1Count
				case "810":
					expected = it1Count
				case "846", "852", "832":
					expected = linCount
				case "860", "865":
					expected = pocCount
				}
				if !ok || (expected >= 0 && declared != expected) {
					add(Issue{
						SegmentPos: seg.PosInSet,
						SegmentID:  "CTT",
						ElementPos: 1,
						ElemRef:    "354",
						AK3Code:    "8",
						AK4Code:    "7",
						BadVal:     ctt01,
						Code:       "ERR_CTT01_COUNT_MISMATCH",
						Severity:   "error",
						Category:   "business",
						Message:    fmt.Sprintf("Seg #%d (CTT01): Declared count %q, expected %d", seg.PosInSet, ctt01, expected),
					})
				}
			}
			if ctt02 := strings.TrimSpace(seg.Elem(2)); ctt02 != "" && (st01 == "850" || st01 == "855" || st01 == "810" || st01 == "856" || st01 == "846" || st01 == "860" || st01 == "865") {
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
					add(Issue{
						SegmentPos: seg.PosInSet,
						SegmentID:  "CTT",
						ElementPos: 2,
						ElemRef:    "347",
						AK3Code:    "8",
						AK4Code:    "7",
						BadVal:     ctt02,
						Code:       "WARN_CTT02_HASH_MISMATCH",
						Severity:   "warning",
						Category:   "business",
						Message:    fmt.Sprintf("Seg #%d (CTT02): Declared hash total %q does not match summed line quantities (%s)", seg.PosInSet, ctt02, sumStr),
					})
				}
			}
		case "SE":
			if is837 {
				flushClaim()
			}
			if openLS != "" {
				add(Issue{
					SegmentPos: seg.PosInSet,
					SegmentID:  "LE",
					AK3Code:    "3",
					BadVal:     openLS,
					Code:       "ERR_LS_LE_MISMATCH",
					Severity:   "error",
					Category:   "syntax",
					Message:    fmt.Sprintf("Seg #%d (SE): Unclosed LS*%s loop opened at seg #%d", seg.PosInSet, openLS, openLSPos),
				})
				openLS = ""
				openLSPos = 0
			}
		}
	}
	if is837 {
		flushClaim()
	}
	if openLS != "" && !ts.HasSE {
		add(Issue{
			SegmentPos: len(ts.Segments),
			SegmentID:  "LE",
			AK3Code:    "3",
			BadVal:     openLS,
			Code:       "ERR_LS_LE_MISMATCH",
			Severity:   "error",
			Category:   "syntax",
			Message:    fmt.Sprintf("Unclosed LS*%s loop opened at seg #%d before end of transaction set", openLS, openLSPos),
		})
	}

	var hlTree *HLTree
	if st01 == "856" || hlCount > 0 {
		var hlIssues []Issue
		hlTree, hlIssues = BuildHLTree(ts)
		for _, hi := range hlIssues {
			add(hi)
		}
	}

	if !ts.HasSE {
		add(Issue{
			SegmentPos: len(ts.Segments) + 1,
			SegmentID:  "SE",
			ElementPos: 1,
			ElemRef:    "96",
			AK5Code:    "2",
			Code:       "ERR_MISSING_SE",
			Severity:   "error",
			Category:   "syntax",
			Message:    fmt.Sprintf("Missing SE trailer segment for ST*%s*%s", ts.ST01, ts.ST02),
		})
		return issues, hlTree
	}

	actualSegs := len(ts.Segments)
	if n, ok := parseUnsignedN0(ts.DeclaredSE01); !ok || n != actualSegs {
		add(Issue{
			SegmentPos: actualSegs,
			SegmentID:  "SE",
			ElementPos: 1,
			ElemRef:    "96",
			AK5Code:    "4",
			BadVal:     ts.DeclaredSE01,
			Code:       "ERR_SE01_COUNT_MISMATCH",
			Severity:   "error",
			Category:   "syntax",
			Message:    fmt.Sprintf("Seg #%d (SE01): Declared %s segments, actual ST..SE count is %d", actualSegs, ts.DeclaredSE01, actualSegs),
		})
	}
	if ts.DeclaredSE02 != st02 {
		add(Issue{
			SegmentPos: actualSegs,
			SegmentID:  "SE",
			ElementPos: 2,
			ElemRef:    "329",
			AK5Code:    "3",
			BadVal:     ts.DeclaredSE02,
			Code:       "ERR_SE02_CONTROL_MISMATCH",
			Severity:   "error",
			Category:   "syntax",
			Message:    fmt.Sprintf("Seg #%d (SE02): Control number %q does not match ST02 %q", actualSegs, ts.DeclaredSE02, ts.ST02),
		})
	}

	return issues, hlTree
}

// HasErrors reports whether any issue has Severity == "error".
func HasErrors(issues []Issue) bool {
	for _, iss := range issues {
		if iss.Severity == "error" || iss.Severity == "" {
			return true
		}
	}
	return false
}
