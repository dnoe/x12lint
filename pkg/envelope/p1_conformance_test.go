package envelope

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func hasIssueCode(issues []Issue, code string) bool {
	for _, iss := range issues {
		if iss.Code == code {
			return true
		}
	}
	return false
}

func findIssue(issues []Issue, code string) (Issue, bool) {
	for _, iss := range issues {
		if iss.Code == code {
			return iss, true
		}
	}
	return Issue{}, false
}

func TestNIT_CPN_DuplicateUnclosedISAAndMisplacedTA1(t *testing.T) {
	isa1 := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000001*0*P*>~"
	grp1 := "GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST*850*0001~BEG*00*NE*PO-1**20261208~SE*3*0001~GE*1*1~"
	isa2 := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1201*U*00401*000000002*0*P*>~"
	grp2 := "GS*PO*ACME*TARGET*20261208*1201*2*X*004010~ST*850*0002~BEG*00*NE*PO-2**20261208~SE*3*0002~GE*1*2~IEA*1*000000002~"

	raw := []byte(isa1 + grp1 + isa2 + grp2)
	ics, err := ParseAll(raw)
	if err != nil {
		t.Fatalf("ParseAll failed: %v", err)
	}
	if len(ics) != 2 {
		t.Fatalf("expected 2 interchanges, got %d", len(ics))
	}
	iss1 := Validate(ics[0])
	missIEA, ok := findIssue(iss1, "ERR_MISSING_IEA")
	if !ok {
		t.Fatalf("expected ERR_MISSING_IEA on unclosed first interchange, got %+v", iss1)
	}
	if missIEA.TA1Code != "023" {
		t.Fatalf("expected TA105=023 for ERR_MISSING_IEA, got %q", missIEA.TA1Code)
	}
	if sRep, err := StreamValidate(bytes.NewReader(raw), StreamOptions{}); err != nil {
		t.Fatalf("StreamValidate failed: %v", err)
	} else if sIss, ok := findIssue(sRep.Issues, "ERR_MISSING_IEA"); !ok || sIss.TA1Code != "023" {
		t.Fatalf("StreamValidate missing ERR_MISSING_IEA/023: %+v", sRep.Issues)
	}

	// Misplaced TA1 inside ST..SE and after GE.
	misplacedInSet := isa1 + "GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST*850*0001~TA1*000000001*261208*1200*A*000~BEG*00*NE*PO-1**20261208~SE*4*0001~GE*1*1~IEA*1*000000001~"
	misplacedAfterGE := isa1 + grp1 + "TA1*000000001*261208*1200*A*000~IEA*1*000000001~"
	for name, doc := range map[string]string{"in_set": misplacedInSet, "after_ge": misplacedAfterGE} {
		ic, err := Parse([]byte(doc))
		if err != nil {
			t.Fatalf("%s parse failed: %v", name, err)
		}
		if !hasIssueCode(Validate(ic), "ERR_MISPLACED_TA1") {
			t.Fatalf("%s: expected ERR_MISPLACED_TA1, got %+v", name, Validate(ic))
		}
		if sRep, err := StreamValidate(strings.NewReader(doc), StreamOptions{}); err != nil || !hasIssueCode(sRep.Issues, "ERR_MISPLACED_TA1") {
			t.Fatalf("%s stream: expected ERR_MISPLACED_TA1, err=%v issues=%+v", name, err, sRep.Issues)
		}
	}
}

func TestNIT_CPN_TA105CodesEmptyEnvelopeST01ST02AndBINBDS(t *testing.T) {
	// All 7 fixed ASC X12.5 TA105 codes.
	badISA := "ISA*99*          *99*          *ZZ*ACME           *ZZ*TARGET         *269999*9999*A*ABCDE*000000001*0*P*>~" +
		"GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST*850*0001~BEG*00*NE*PO-1**20261208~SE*3*0001~GE*1*1~IEA*1*000000001~"
	ic, err := Parse([]byte(badISA))
	if err != nil {
		t.Fatalf("Parse badISA failed: %v", err)
	}
	issues := Validate(ic)
	wantTA1 := map[string]string{
		"ERR_ISA01_INVALID":      "010",
		"ERR_ISA03_INVALID":      "012",
		"ERR_ISA09_INVALID_DATE": "014",
		"ERR_ISA10_INVALID_TIME": "015",
		"ERR_ISA12_INVALID":      "017",
	}
	for code, want := range wantTA1 {
		iss, ok := findIssue(issues, code)
		if !ok || iss.TA1Code != want {
			t.Fatalf("%s: want TA1Code=%q, got ok=%v code=%q", code, want, ok, iss.TA1Code)
		}
	}

	// ISA11 alphanumeric in 00501 -> TA105=016 (no hard ExtractDelimiters error).
	badRepSep := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*A*00501*000000001*0*P*:~" +
		"GS*PO*ACME*TARGET*20261208*1200*1*X*005010~ST*850*0001~BEG*00*NE*PO-1**20261208~SE*3*0001~GE*1*1~IEA*1*000000001~"
	icRep, err := Parse([]byte(badRepSep))
	if err != nil {
		t.Fatalf("Parse badRepSep failed: %v", err)
	}
	if iss, ok := findIssue(Validate(icRep), "ERR_ISA11_INVALID_REP_SEP"); !ok || iss.TA1Code != "016" {
		t.Fatalf("expected ERR_ISA11_INVALID_REP_SEP TA1Code=016, got %+v", Validate(icRep))
	}

	// Empty ISA..IEA, empty ST01/ST02, element-less segment BEG~.
	isa := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000001*0*P*>~"
	emptyIC, _ := Parse([]byte(isa + "IEA*0*000000001~"))
	if !hasIssueCode(Validate(emptyIC), "ERR_EMPTY_INTERCHANGE") {
		t.Fatalf("expected ERR_EMPTY_INTERCHANGE, got %+v", Validate(emptyIC))
	}
	badSet, _ := Parse([]byte(isa + "GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST**~BEG~SE*3*~GE*1*1~IEA*1*000000001~"))
	badSetIss := Validate(badSet)
	for _, code := range []string{"ERR_ST01_INVALID", "ERR_ST_MISSING_CONTROL", "ERR_EMPTY_SEGMENT"} {
		if !hasIssueCode(badSetIss, code) {
			t.Fatalf("expected %s, got %+v", code, badSetIss)
		}
	}

	// Length-prefixed BIN / BDS segments containing '~', '*', '\r', '\n', and >64 KiB payload.
	binPayload := append(bytes.Repeat([]byte("A~B*\r\n"), 12_000), []byte("END")...)
	bdsPayload := []byte("raw~data*with\r\nnewlines")
	rawBin := fmt.Sprintf("%sGS*PI*ACME*TARGET*20261208*1200*1*X*004010~ST*275*0001~BIN*%d*%s~BDS*Z*%d*%s~SE*4*0001~GE*1*1~IEA*1*000000001~",
		isa, len(binPayload), binPayload, len(bdsPayload), bdsPayload)
	icBin, err := Parse([]byte(rawBin))
	if err != nil {
		t.Fatalf("Parse BIN/BDS failed: %v", err)
	}
	if HasErrors(Validate(icBin)) {
		t.Fatalf("expected BIN/BDS interchange valid, got %+v", Validate(icBin))
	}
	if len(icBin.Groups[0].TransactionSets[0].Segments[1].Elem(2)) != len(binPayload) {
		t.Fatalf("BIN02 length mismatch")
	}
	if sRep, err := StreamValidate(strings.NewReader(rawBin), StreamOptions{}); err != nil || sRep.TotalErrors != 0 {
		t.Fatalf("StreamValidate BIN/BDS failed: err=%v rep=%+v", err, sRep)
	}
}

func TestNIT_CPN_HL04_LSLE_CTT02_AndReportAll(t *testing.T) {
	isa := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000001*0*P*>~"
	// HL04='0' with child and HL04='1' without child.
	badHL04 := isa + "GS*SH*ACME*TARGET*20261208*1200*1*X*004010~ST*856*0001~BSN*00*ASN1*20261208*1200*0001~HL*1**S*0~HL*2*1*O*1~CTT*2~SE*6*0001~GE*1*1~IEA*1*000000001~"
	icHL, _ := Parse([]byte(badHL04))
	if !hasIssueCode(Validate(icHL), "ERR_HL04_CHILD_MISMATCH") {
		t.Fatalf("expected ERR_HL04_CHILD_MISMATCH, got %+v", Validate(icHL))
	}

	// RenderHLTreeASCII distinguishes cycle from missing parent.
	cycleDoc := isa + "GS*SH*ACME*TARGET*20261208*1200*1*X*004010~ST*856*0001~BSN*00*ASN1*20261208*1200*0001~HL*1*1*S~SE*4*0001~GE*1*1~IEA*1*000000001~"
	icCycle, _ := Parse([]byte(cycleDoc))
	repCycle := ValidateDetailed(icCycle)
	if txt := RenderHLTreeASCII(&icCycle.Groups[0].TransactionSets[0], repCycle.SetHLTrees[0][0]); !strings.Contains(txt, "CYCLIC") {
		t.Fatalf("expected CYCLIC label in RenderHLTreeASCII, got %q", txt)
	}

	// LS / LE mismatch.
	badLSLE := isa + "GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST*850*0001~LS*2120~BEG*00*NE*PO-1**20261208~LE*9999~SE*5*0001~GE*1*1~IEA*1*000000001~"
	icLS, _ := Parse([]byte(badLSLE))
	if !hasIssueCode(Validate(icLS), "ERR_LS_LE_MISMATCH") {
		t.Fatalf("expected ERR_LS_LE_MISMATCH, got %+v", Validate(icLS))
	}

	// DE 347 hash total: 1.25 + 2.50 stripped of decimals = 125 + 250 = 375.
	cttDE347 := isa + "GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST*850*0001~BEG*00*NE*PO-1**20261208~PO1*1*1.25*EA*10.00~PO1*2*2.50*EA*10.00~CTT*2*375~SE*6*0001~GE*1*1~IEA*1*000000001~"
	icCTT, _ := Parse([]byte(cttDE347))
	if hasIssueCode(Validate(icCTT), "WARN_CTT02_HASH_MISMATCH") {
		t.Fatalf("expected valid DE 347 CTT02 hash total, got %+v", Validate(icCTT))
	}

	// ValidationReport.All() keeps GroupIssues even when len(SetIssues) < len(GroupIssues).
	vr := ValidationReport{
		GroupIssues: [][]Issue{{}, {{Code: "G_EXTRA"}}},
		SetIssues:   [][][]Issue{{}},
	}
	if all := vr.All(); len(all) != 1 || all[0].Code != "G_EXTRA" {
		t.Fatalf("ValidationReport.All() dropped trailing GroupIssues: %+v", all)
	}
}

func TestNIT_CPM_ValidateAndStreamValidateParity(t *testing.T) {
	isa := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000001*0*P*>~"

	// Rail CLM inside non-837 set MUST NOT trigger ERR_CLM_BALANCE_MISMATCH.
	rail := isa + "GS*QM*ACME*TARGET*20261208*1200*1*X*004010~ST*214*0001~CLM*RAILCAR1*NOTMONEY~SE*3*0001~GE*1*1~IEA*1*000000001~"
	icRail, _ := Parse([]byte(rail))
	if HasErrors(Validate(icRail)) {
		t.Fatalf("Validate falsely flagged rail CLM: %+v", Validate(icRail))
	}
	if sRep, _ := StreamValidate(strings.NewReader(rail), StreamOptions{}); sRep.TotalErrors != 0 {
		t.Fatalf("StreamValidate falsely flagged rail CLM: %+v", sRep.Issues)
	}

	// Negative sub-dollar CLM balance error formatting (-0.50, never 0.50).
	negCLM := isa + "GS*HC*ACME*TARGET*20261208*1200*1*X*005010X222A1~ST*837*0001~CLM*C1*-0.50~SV1*HC>99213*1.00~SE*4*0001~GE*1*1~IEA*1*000000001~"
	icNeg, _ := Parse([]byte(negCLM))
	vIss, ok := findIssue(Validate(icNeg), "ERR_CLM_BALANCE_MISMATCH")
	if !ok || !strings.Contains(vIss.Message, "-0.50") {
		t.Fatalf("Validate negative sub-dollar formatting wrong: %+v", vIss)
	}
	sNeg, _ := StreamValidate(strings.NewReader(negCLM), StreamOptions{})
	sIss, ok := findIssue(sNeg.Issues, "ERR_CLM_BALANCE_MISMATCH")
	if !ok || !strings.Contains(sIss.Message, "-0.50") {
		t.Fatalf("StreamValidate negative sub-dollar formatting wrong: %+v", sIss)
	}

	// Invalid SV line suppresses cascading ERR_CLM_BALANCE_MISMATCH.
	badSV := isa + "GS*HC*ACME*TARGET*20261208*1200*1*X*005010X222A1~ST*837*0001~CLM*C1*100.00~SV1*HC>99213*50.00~SV1*HC>99214*BAD~SE*5*0001~GE*1*1~IEA*1*000000001~"
	sBadSV, _ := StreamValidate(strings.NewReader(badSV), StreamOptions{})
	if hasIssueCode(sBadSV.Issues, "ERR_CLM_BALANCE_MISMATCH") || !hasIssueCode(sBadSV.Issues, "ERR_SV_INVALID_AMOUNT") {
		t.Fatalf("expected ERR_SV_INVALID_AMOUNT without cascade, got %+v", sBadSV.Issues)
	}

	// Trailing data after IEA returns report with ERR_TRAILING_DATA_AFTER_IEA (no fatal ErrMissingISA).
	trail := isa + "GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST*850*0001~BEG*00*NE*PO-1**20261208~SE*3*0001~GE*1*1~IEA*1*000000001~JUNK"
	sTrail, err := StreamValidate(strings.NewReader(trail), StreamOptions{})
	if err != nil {
		t.Fatalf("StreamValidate should not hard-error on trailing data: %v", err)
	}
	if !hasIssueCode(sTrail.Issues, "ERR_TRAILING_DATA_AFTER_IEA") {
		t.Fatalf("expected ERR_TRAILING_DATA_AFTER_IEA, got %+v", sTrail.Issues)
	}

	// ST outside GS, stray segment, bad seg ID starting with digit.
	mixed := isa + "ST*850*0001~99A*BAD~SE*3*0001~IEA*0*000000001~"
	icMix, _ := Parse([]byte(mixed))
	sMix, _ := StreamValidate(strings.NewReader(mixed), StreamOptions{})
	vCodes := map[string]bool{}
	for _, iss := range Validate(icMix) {
		vCodes[iss.Code] = true
	}
	sCodes := map[string]bool{}
	for _, iss := range sMix.Issues {
		sCodes[iss.Code] = true
	}
	for _, want := range []string{"ERR_ST_OUTSIDE_GS", "ERR_INVALID_SEGMENT_ID"} {
		if !vCodes[want] || !sCodes[want] {
			t.Fatalf("parity mismatch for %s: validate=%v stream=%v", want, vCodes, sCodes)
		}
	}
}

func TestNIT_CPK_RedactPHIACHFreightAndPreserveValidity(t *testing.T) {
	raw837 := strings.Join([]string{
		"ISA*00*          *00*          *ZZ*SUBMITTER01    *ZZ*PAYER01        *261208*2145*^*00501*000000901*0*P*:~",
		"GS*HC*SUBMITTER01*PAYER01*20261208*2145*901*X*005010X222A1~",
		"ST*837*0001*005010X222A1~",
		"BHT*0019*00*ENC-SECRET-77*20261208*2145*CH~",
		"NM1*85*2*ACME CLINIC*****XX*1234567893~",
		"ENT*1*2J*34*123456789~",
		"DTP*472*D8*20261201~",
		"HI*BE:01:::1250.75:5:V1:CODE~",
		"CLM*CLAIM99*150.00***11:B:1*Y*A*Y*Y~",
		"SV1*HC:99213:::::OFFICE VISIT NOTE*100.00*UN*1***1~",
		"SV2*0300*HC:80053:::::LAB PANEL*50.00*UN*1***10.00~",
		"BPR*C*150.00*C*ACH*CCP*01*111000025*DA*1234567890*1234567890**01*222000033*DA*9876543210*20261208*01*333000044*DA*5555666677~",
		"SE*11*0001~",
		"GE*1*901~",
		"IEA*1*000000901~",
	}, "")

	redacted, err := Redact([]byte(raw837))
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if len(redacted) != len(raw837) {
		t.Fatalf("byte length changed: got %d want %d", len(redacted), len(raw837))
	}
	out := string(redacted)
	for _, secret := range []string{
		"1234567893", "123456789", "ENC-SECRET-77", "20261201",
		"1250.75", "OFFICE VISIT NOTE", "LAB PANEL", "333000044", "5555666677",
	} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret %q leaked in redacted output:\n%s", secret, out)
		}
	}
	ic, err := Parse(redacted)
	if err != nil {
		t.Fatalf("Parse redacted failed: %v", err)
	}
	if HasErrors(Validate(ic)) {
		t.Fatalf("redacted 837 failed Validate: %+v\n%s", Validate(ic), out)
	}
	sRep, err := StreamValidate(bytes.NewReader(redacted), StreamOptions{})
	if err != nil || sRep.TotalErrors != 0 {
		t.Fatalf("redacted 837 failed StreamValidate: err=%v issues=%+v\n%s", err, sRep.Issues, out)
	}

	// Commercial freight + SN/VV serial numbers + MAN*GM SSCC-18 check digit preservation.
	raw856 := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000001*0*P*>~" +
		"GS*SH*ACME*TARGET*20261208*1200*1*X*004010~" +
		"ST*856*0001~BSN*00*ASN1*20261208*1200*0001~HL*1**S~MAN*GM*000012345600000018~LIN**SN*SER123456*VV*1HGBH41JXMN109186~B3**INV99*SHP88***20261208*45000~M7*SEAL123~N7*TRLU*123456~" +
		"SE*9*0001~GE*1*1~IEA*1*000000001~"
	red856, err := Redact([]byte(raw856))
	if err != nil {
		t.Fatalf("Redact 856 failed: %v", err)
	}
	s856 := string(red856)
	for _, secret := range []string{"000012345600000018", "SER123456", "1HGBH41JXMN109186", "INV99", "SHP88", "45000", "SEAL123", "TRLU"} {
		if strings.Contains(s856, secret) {
			t.Fatalf("secret %q leaked in redacted 856:\n%s", secret, s856)
		}
	}
	ic856, err := Parse(red856)
	if err != nil || HasErrors(Validate(ic856)) {
		t.Fatalf("redacted 856 failed Validate (SSCC-18 check digit?): err=%v issues=%+v\n%s", err, Validate(ic856), s856)
	}
}
