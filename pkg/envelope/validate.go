package envelope

import (
	"fmt"
	"strconv"
	"strings"
)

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
	tree := &HLTree{
		ByID: make(map[string]*HLNode),
	}
	var issues []Issue
	if ts == nil {
		return tree, issues
	}

	var curNode *HLNode
	expectedSeq := 1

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

		node := &HLNode{
			ID:         hlID,
			ParentID:   parentID,
			LevelCode:  levelCode,
			SegmentPos: seg.PosInSet,
		}
		tree.Order = append(tree.Order, node)
		curNode = node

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
				Message:    fmt.Sprintf("Seg #%d (HL): Duplicate HL01 ID '%s'", seg.PosInSet, hlID),
			})
		} else {
			tree.ByID[hlID] = node
		}

		if parentID == "" {
			tree.Roots = append(tree.Roots, node)
			continue
		}

		if parentID == hlID {
			node.Orphaned = true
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
				Message:    fmt.Sprintf("Seg #%d (HL*%s*%s*%s): Self-referential HL02 parent cycle", seg.PosInSet, hlID, parentID, levelCode),
			})
			continue
		}

		parent, ok := tree.ByID[parentID]
		if !ok {
			node.Orphaned = true
			tree.Orphans = append(tree.Orphans, node)
			issues = append(issues, Issue{
				SegmentPos: seg.PosInSet,
				SegmentID:  "HL",
				ElementPos: 2,
				ElemRef:    "734",
				AK3Code:    "8",
				AK4Code:    "6",
				BadVal:     parentID,
				Code:       "ERR_HL_ORPHAN_PARENT",
				Severity:   "error",
				Message:    fmt.Sprintf("Seg #%d (HL*%s*%s*%s): Orphaned HL02 parent ID '%s' does not exist in prior HL hierarchy", seg.PosInSet, hlID, parentID, levelCode, parentID),
			})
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
					Message:    fmt.Sprintf("Seg #%d (HL*%s*%s*%s): Child level '%s' is not deeper than parent level '%s'", seg.PosInSet, hlID, parentID, levelCode, levelCode, parent.LevelCode),
				})
			}
		}
	}

	return tree, issues
}

// RenderHLTreeASCII renders a readable 2D ASCII diagram of an 856 HL tree.
func RenderHLTreeASCII(ts *TransactionSet, tree *HLTree) string {
	if ts == nil || tree == nil || len(tree.Order) == 0 {
		return "// No HL segments parsed"
	}

	var b strings.Builder
	var renderNode func(n *HLNode, prefix string, isLast bool, isRoot bool)
	renderNode = func(n *HLNode, prefix string, isLast bool, isRoot bool) {
		summary := summarizeHLNode(ts, n)
		if isRoot {
			fmt.Fprintf(&b, "[%s] HL#%s %s\n", n.LevelCode, n.ID, summary)
		} else {
			branch := "├── "
			if isLast {
				branch = "└── "
			}
			fmt.Fprintf(&b, "%s%s[%s] HL#%s %s\n", prefix, branch, n.LevelCode, n.ID, summary)
		}
		nextPrefix := prefix
		if !isRoot {
			if isLast {
				nextPrefix += "     "
			} else {
				nextPrefix += "│    "
			}
		}
		for i, ch := range n.Children {
			renderNode(ch, nextPrefix, i == len(n.Children)-1, false)
		}
	}

	for i, root := range tree.Roots {
		renderNode(root, "", i == len(tree.Roots)-1, true)
	}
	for _, orph := range tree.Orphans {
		fmt.Fprintf(&b, "[!] ORPHANED SUBTREE: HL#%s (level %s) points to missing parent HL02='%s'\n", orph.ID, orph.LevelCode, orph.ParentID)
		for i, ch := range orph.Children {
			renderNode(ch, "     ", i == len(orph.Children)-1, false)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

func summarizeHLNode(ts *TransactionSet, n *HLNode) string {
	var parts []string
	findInSet := func(id string) Segment {
		for _, s := range ts.Segments {
			if s.ID == id {
				return s
			}
		}
		return Segment{}
	}
	switch n.LevelCode {
	case "S":
		bsn := findInSet("BSN")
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

// Validate checks envelope trailers (ISA/IEA, GS/GE, ST/SE), CTT counts,
// GS1 SSCC-18 Mod-10 check digits, and 856 HL DAG invariants.
func Validate(ic *Interchange) []Issue {
	if ic == nil {
		return nil
	}
	var issues []Issue

	isa13 := ""
	if len(ic.ISA) > 13 {
		isa13 = strings.TrimSpace(ic.ISA[13])
	}
	if !ic.HasIEA {
		issues = append(issues, Issue{
			SegmentID: "IEA",
			Code:      "ERR_MISSING_IEA",
			Severity:  "error",
			Message:   "Missing IEA interchange trailer segment",
		})
	} else {
		if n, err := strconv.Atoi(strings.TrimSpace(ic.DeclaredIEA01)); err != nil || n != len(ic.Groups) {
			issues = append(issues, Issue{
				SegmentID:  "IEA",
				ElementPos: 1,
				BadVal:     ic.DeclaredIEA01,
				Code:       "ERR_IEA01_COUNT_MISMATCH",
				Severity:   "error",
				Message:    fmt.Sprintf("IEA01 declares %q functional groups, actual count is %d", ic.DeclaredIEA01, len(ic.Groups)),
			})
		}
		if strings.TrimSpace(ic.DeclaredIEA02) != isa13 {
			issues = append(issues, Issue{
				SegmentID:  "IEA",
				ElementPos: 2,
				BadVal:     ic.DeclaredIEA02,
				Code:       "ERR_IEA02_CONTROL_MISMATCH",
				Severity:   "error",
				Message:    fmt.Sprintf("IEA02 control number %q does not match ISA13 %q", ic.DeclaredIEA02, isa13),
			})
		}
	}

	for _, grp := range ic.Groups {
		if !grp.HasGS {
			issues = append(issues, Issue{
				SegmentID: "GS",
				Code:      "ERR_ST_OUTSIDE_GS",
				Severity:  "error",
				Message:   "Transaction set encountered outside GS..GE functional group",
			})
		} else if !grp.HasGE {
			issues = append(issues, Issue{
				SegmentID: "GE",
				Code:      "ERR_MISSING_GE",
				Severity:  "error",
				Message:   fmt.Sprintf("Missing GE trailer for GS control #%s", grp.GS06),
			})
		} else {
			if n, err := strconv.Atoi(strings.TrimSpace(grp.DeclaredGE01)); err != nil || n != len(grp.TransactionSets) {
				issues = append(issues, Issue{
					SegmentID:  "GE",
					ElementPos: 1,
					BadVal:     grp.DeclaredGE01,
					Code:       "ERR_GE01_COUNT_MISMATCH",
					Severity:   "error",
					Message:    fmt.Sprintf("GE01 declares %q transaction sets, actual count is %d", grp.DeclaredGE01, len(grp.TransactionSets)),
				})
			}
			if strings.TrimSpace(grp.DeclaredGE02) != strings.TrimSpace(grp.GS06) {
				issues = append(issues, Issue{
					SegmentID:  "GE",
					ElementPos: 2,
					BadVal:     grp.DeclaredGE02,
					Code:       "ERR_GE02_CONTROL_MISMATCH",
					Severity:   "error",
					Message:    fmt.Sprintf("GE02 control number %q does not match GS06 %q", grp.DeclaredGE02, grp.GS06),
				})
			}
		}

		for i := range grp.TransactionSets {
			ts := &grp.TransactionSets[i]
			issues = append(issues, ValidateTransactionSet(ts)...)
		}
	}

	return issues
}

// ValidateTransactionSet validates a single ST..SE transaction set.
func ValidateTransactionSet(ts *TransactionSet) []Issue {
	var issues []Issue
	if ts == nil {
		return issues
	}

	var hlCount, po1Count, it1Count int
	for _, seg := range ts.Segments {
		switch seg.ID {
		case "HL":
			hlCount++
		case "PO1":
			po1Count++
		case "IT1":
			it1Count++
		case "MAN":
			if seg.Elem(1) == "GM" {
				res := VerifySSCC18(seg.Elem(2))
				if !res.Valid {
					issues = append(issues, Issue{
						SegmentPos: seg.PosInSet,
						SegmentID:  "MAN",
						ElementPos: 2,
						ElemRef:    "87",
						AK3Code:    "8",
						AK4Code:    "7",
						BadVal:     seg.Elem(2),
						Code:       "ERR_SSCC18_MOD10",
						Severity:   "error",
						Message:    fmt.Sprintf("Seg #%d (MAN*GM): Invalid GS1 SSCC-18 Mod-10 check digit — expected '%s', got '%s'", seg.PosInSet, res.Expected, res.Got),
					})
				}
			}
		case "CTT":
			if ctt01 := strings.TrimSpace(seg.Elem(1)); ctt01 != "" {
				declared, err := strconv.Atoi(ctt01)
				expected := -1
				switch ts.ST01 {
				case "856":
					if hlCount > 0 {
						expected = hlCount
					}
				case "850", "855":
					expected = po1Count
				case "810":
					expected = it1Count
				}
				if err != nil || (expected >= 0 && declared != expected) {
					issues = append(issues, Issue{
						SegmentPos: seg.PosInSet,
						SegmentID:  "CTT",
						ElementPos: 1,
						ElemRef:    "354",
						AK3Code:    "8",
						AK4Code:    "7",
						BadVal:     ctt01,
						Code:       "ERR_CTT01_COUNT_MISMATCH",
						Severity:   "error",
						Message:    fmt.Sprintf("Seg #%d (CTT01): Declared count %q, expected %d", seg.PosInSet, ctt01, expected),
					})
				}
			}
		}
	}

	if ts.ST01 == "856" || hlCount > 0 {
		_, hlIssues := BuildHLTree(ts)
		issues = append(issues, hlIssues...)
	}

	if !ts.HasSE {
		issues = append(issues, Issue{
			SegmentPos: len(ts.Segments) + 1,
			SegmentID:  "SE",
			ElementPos: 1,
			ElemRef:    "96",
			AK3Code:    "3",
			AK4Code:    "1",
			Code:       "ERR_MISSING_SE",
			Severity:   "error",
			Message:    fmt.Sprintf("Missing SE trailer segment for ST*%s*%s", ts.ST01, ts.ST02),
		})
		return issues
	}

	actualSegs := len(ts.Segments)
	if n, err := strconv.Atoi(strings.TrimSpace(ts.DeclaredSE01)); err != nil || n != actualSegs {
		issues = append(issues, Issue{
			SegmentPos: actualSegs,
			SegmentID:  "SE",
			ElementPos: 1,
			ElemRef:    "96",
			AK3Code:    "8",
			AK4Code:    "5",
			BadVal:     ts.DeclaredSE01,
			Code:       "ERR_SE01_COUNT_MISMATCH",
			Severity:   "error",
			Message:    fmt.Sprintf("Seg #%d (SE01): Declared %s segments, actual ST..SE count is %d", actualSegs, ts.DeclaredSE01, actualSegs),
		})
	}
	if strings.TrimSpace(ts.DeclaredSE02) != strings.TrimSpace(ts.ST02) {
		issues = append(issues, Issue{
			SegmentPos: actualSegs,
			SegmentID:  "SE",
			ElementPos: 2,
			ElemRef:    "329",
			AK3Code:    "8",
			AK4Code:    "7",
			BadVal:     ts.DeclaredSE02,
			Code:       "ERR_SE02_CONTROL_MISMATCH",
			Severity:   "error",
			Message:    fmt.Sprintf("Seg #%d (SE02): Control number %q does not match ST02 %q", actualSegs, ts.DeclaredSE02, ts.ST02),
		})
	}

	return issues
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
