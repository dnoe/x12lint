package envelope

import (
	"bytes"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

const valid856 = "ISA*00*          *00*          *ZZ*ACMESUPPLIER   *01*006949550      *261208*2145*U*00401*000000842*0*P*>~" +
	"GS*SH*ACMESUPPLIER*006949550*20261208*2145*842*X*004010~" +
	"ST*856*0001~" +
	"BSN*00*ASN-90412*20261208*2145*0001~" +
	"HL*1**S~" +
	"TD5*B*2*FEDX*M*FEDEX GROUND~" +
	"REF*BM*BOL-778120~" +
	"DTM*011*20261208~" +
	"N1*ST*TARGET DC 0558*92*0558~" +
	"HL*2*1*O~" +
	"PRF*PO-4491820***20261201~" +
	"HL*3*2*T~" +
	"MAN*GM*000012345600000018~" +
	"HL*4*3*P~" +
	"MAN*GM*000012345600000025~" +
	"HL*5*4*I~" +
	"LIN**UP*012345678905*VP*SKU-4410~" +
	"SN1**24*EA~" +
	"CTT*5~" +
	"SE*18*0001~" +
	"GE*1*842~" +
	"IEA*1*000000842~"

func TestParseDelimitersGoldenTerminators(t *testing.T) {
	variants := []struct {
		name string
		raw  []byte
		term byte
	}{
		{"tilde_stream", []byte(valid856), '~'},
		{"tilde_lf", []byte(strings.ReplaceAll(valid856, "~", "~\n")), '~'},
		{"tilde_crlf", []byte(strings.ReplaceAll(valid856, "~", "~\r\n")), '~'},
		{"lf_terminator", []byte(strings.ReplaceAll(valid856, "~", "\n")), '\n'},
		{"fs_0x1c_terminator", []byte(strings.ReplaceAll(valid856, "~", "\x1c")), 0x1C},
		{"utf8_bom_and_leading_crlf", append([]byte("\xEF\xBB\xBF\r\n"), []byte(valid856)...), '~'},
	}

	for _, tc := range variants {
		t.Run(tc.name, func(t *testing.T) {
			ic, err := Parse(tc.raw)
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			if ic.Delimiters.Segment != tc.term {
				t.Fatalf("expected seg term %q, got %q", tc.term, ic.Delimiters.Segment)
			}
			if !ic.HasIEA || len(ic.Groups) != 1 || len(ic.Groups[0].TransactionSets) != 1 {
				t.Fatalf("framing broken: groups=%d hasIEA=%v", len(ic.Groups), ic.HasIEA)
			}
			issues := Validate(ic)
			if HasErrors(issues) {
				t.Fatalf("expected zero errors, got: %+v", issues)
			}
		})
	}
}

func TestShiftedISAHeaderTolerated(t *testing.T) {
	// Unpadded ISA06/ISA08 shifting ISA16 from offset 104 to 92 (or extra spaces shifting to 107/108)
	shifted108 := "ISA*00*          *00*          *ZZ*ACMESUPPLIER     *01*006949550        *261208*2145*^*00501*000000842*0*P*:~" +
		"GS*PO*ACMESUPPLIER*006949550*20261208*2145*842*X*005010~" +
		"ST*850*0001~" +
		"BEG*00*NE*PO-1**20261208~" +
		"SE*3*0001~" +
		"GE*1*842~" +
		"IEA*1*000000842~"

	ic, err := Parse([]byte(shifted108))
	if err != nil {
		t.Fatalf("Parse shifted ISA failed: %v", err)
	}
	if ic.Delimiters.Component != ':' || ic.Delimiters.Segment != '~' || ic.Delimiters.Repetition != '^' {
		t.Fatalf("unexpected delimiters: %+v", ic.Delimiters)
	}
	if issues := Validate(ic); HasErrors(issues) {
		t.Fatalf("expected valid shifted 005010 interchange, got %+v", issues)
	}
}

func TestBroken856ThreeFaultsAndRepair(t *testing.T) {
	broken := strings.Replace(valid856, "MAN*GM*000012345600000018~", "MAN*GM*000012345600000019~", 1)
	broken = strings.Replace(broken, "HL*4*3*P~", "HL*4*99*P~", 1)
	broken = strings.Replace(broken, "SE*18*0001~", "SE*21*0001~", 1)

	ic, err := Parse([]byte(broken))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	issues := Validate(ic)
	if len(issues) != 3 {
		t.Fatalf("expected 3 issues, got %d: %+v", len(issues), issues)
	}

	codes := map[string]bool{}
	for _, iss := range issues {
		codes[iss.Code] = true
	}
	for _, want := range []string{"ERR_SSCC18_MOD10", "ERR_HL_ORPHAN_PARENT", "ERR_SE01_COUNT_MISMATCH"} {
		if !codes[want] {
			t.Fatalf("missing expected error code %s in %+v", want, issues)
		}
	}

	tree, _ := BuildHLTree(&ic.Groups[0].TransactionSets[0])
	ascii := RenderHLTreeASCII(&ic.Groups[0].TransactionSets[0], tree)
	if !strings.Contains(ascii, "ORPHANED SUBTREE") || !strings.Contains(ascii, "MOD10 FAIL") {
		t.Fatalf("unexpected ASCII tree:\n%s", ascii)
	}
}

func TestVerifySSCC18_18And20Digits(t *testing.T) {
	if r := VerifySSCC18("000012345600000018"); !r.Valid {
		t.Fatalf("expected 18-digit SSCC valid, got %+v", r)
	}
	if r := VerifySSCC18("00000012345600000018"); !r.Valid {
		t.Fatalf("expected 20-digit (00 AI) SSCC valid, got %+v", r)
	}
	if r := VerifySSCC18("000012345600000019"); r.Valid || r.Expected != "8" || r.Got != "9" {
		t.Fatalf("expected invalid check digit expected 8 got 9, got %+v", r)
	}
}

func TestRedactPreservesBytesAndScrubsPII(t *testing.T) {
	raw810 := "ISA*00*          *00*          *ZZ*ACMESUPPLIER   *01*006949550      *261208*2210*U*00401*000000890*0*P*>~\n" +
		"GS*IN*ACMESUPPLIER*006949550*20261208*2210*890*X*004010~\n" +
		"ST*810*0001~\n" +
		"BIG*20261208*INV-88210*20261201*PO-4491820~\n" +
		"N1*BT*ACME PRIVATE BUYER CORP*92*987654~\n" +
		"N3*123 SECRET WAREHOUSE BLVD~\n" +
		"N4*PITTSBURGH*PA*15213*US~\n" +
		"IT1*1*24*EA*12.50**UP*012345678905*VP*SKU-4410~\n" +
		"SAC*C*D240***1500**********FREIGHT CHARGE~\n" +
		"TDS*31500~\n" +
		"CTT*1~\n" +
		"SE*10*0001~\n" +
		"GE*1*890~\n" +
		"IEA*1*000000890~\n"

	redacted, err := Redact([]byte(raw810))
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if len(redacted) != len(raw810) {
		t.Fatalf("expected exact byte length preservation %d, got %d", len(raw810), len(redacted))
	}
	out := string(redacted)
	for _, leaked := range []string{"ACME PRIVATE BUYER CORP", "123 SECRET WAREHOUSE BLVD", "PITTSBURGH", "15213", "12.50", "31500", "1500"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("redacted output leaked %q:\n%s", leaked, out)
		}
	}
	ic, err := Parse(redacted)
	if err != nil {
		t.Fatalf("redacted output failed Parse: %v", err)
	}
	if issues := Validate(ic); HasErrors(issues) {
		t.Fatalf("redacted output failed Validate: %+v", issues)
	}
}

func TestFormatRoundTrip(t *testing.T) {
	formatted, err := Format([]byte(valid856), false)
	if err != nil {
		t.Fatalf("Format multiline failed: %v", err)
	}
	if !bytes.Contains(formatted, []byte("~\nGS*")) {
		t.Fatalf("expected multiline formatted X12")
	}
	stream, err := Format(formatted, true)
	if err != nil {
		t.Fatalf("Format singleLine failed: %v", err)
	}
	if string(stream) != valid856 {
		t.Fatalf("single-line roundtrip mismatch")
	}
}

func FuzzEnvelope(f *testing.F) {
	f.Add([]byte(valid856))
	f.Add([]byte("ISA*"))
	f.Add([]byte(""))
	f.Add([]byte("\xEF\xBB\xBFISA*00* *00* *ZZ*A*ZZ*B*261208*1200*U*00401*000000001*0*P*>~GS*PO*A*B*20261208*1200*1*X*004010~ST*850*0001~SE*2*0001~GE*1*1~IEA*1*000000001~"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 64*1024 {
			return
		}
		ic, err := Parse(data)
		if err == nil && ic != nil {
			_ = Validate(ic)
			for i := range ic.Groups {
				for j := range ic.Groups[i].TransactionSets {
					ts := &ic.Groups[i].TransactionSets[j]
					tree, _ := BuildHLTree(ts)
					_ = RenderHLTreeASCII(ts, tree)
				}
			}
		}
		_, _ = Format(data, false)
		_, _ = Format(data, true)
		_, _ = Redact(data)
	})
}

func TestLexerBoundsAndLowMemoryOnPathologicalPayloads(t *testing.T) {
	isaPrefix := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P*>~GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST*850*0001~"

	cases := []struct {
		name string
		body []byte
	}{
		{"10MiB_tiny_segments", append([]byte(isaPrefix), bytes.Repeat([]byte("A~"), (10<<20)/2-200)...)},
		{"10MiB_many_elements", append([]byte(isaPrefix), bytes.Repeat([]byte("*"), (10<<20)-200)...)},
		{"100KB_single_element", append([]byte(isaPrefix+"REF*ZZ*"), append(bytes.Repeat([]byte("X"), 100*1024), []byte("~SE*4*0001~GE*1*1~IEA*1*000000777~")...)...)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runtime.GC()
			var m0, m1 runtime.MemStats
			runtime.ReadMemStats(&m0)
			_, err := Parse(tc.body)
			runtime.ReadMemStats(&m1)
			if !errors.Is(err, ErrLimitsExceeded) {
				t.Fatalf("expected ErrLimitsExceeded, got %v", err)
			}
			allocMiB := (m1.TotalAlloc - m0.TotalAlloc) >> 20
			if allocMiB >= 64 {
				t.Fatalf("pathological payload allocated %d MiB (want < 64 MiB)", allocMiB)
			}
		})
	}
}

func TestDelimiterCollisionsAndAlphanumericRejected(t *testing.T) {
	badHeaders := []string{
		"ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P*~~GS*PO~",
		"ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P*AAG*PO~",
		"ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P***GS*PO~",
		"ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*^*00501*000000777*0*P*^~GS*PO~",
		// Non-separator C0 control bytes (e.g. 0x00, 0x07, 0x1B) remain rejected.
		"ISA\x0000\x00          \x0000\x00          \x00ZZ\x00ACME           \x00ZZ\x00TARGET         \x00261208\x001200\x00U\x0000401\x00000000777\x000\x00P\x00>~GS\x00PO~",
		"ISA\x1b00\x1b          \x1b00\x1b          \x1bZZ\x1bACME           \x1bZZ\x1bTARGET         \x1b261208\x1b1200\x1bU\x1b00401\x1b000000777\x1b0\x1bP\x1b>~GS\x1bPO~",
		"ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P*\x07~GS*PO~",
		// Duplicate ASCII Information Separators must still be rejected.
		"ISA\x1d00\x1d          \x1d00\x1d          \x1dZZ\x1dACME           \x1dZZ\x1dTARGET         \x1d261208\x1d1200\x1d\x1e\x1d00501\x1d000000777\x1d0\x1dP\x1d\x1d\x1cGS\x1dPO\x1c",
		"ISA\x1d00\x1d          \x1d00\x1d          \x1dZZ\x1dACME           \x1dZZ\x1dTARGET         \x1d261208\x1d1200\x1d\x1d\x1d00501\x1d000000777\x1d0\x1dP\x1d\x1f\x1cGS\x1dPO\x1c",
		// Multi-char ISA16 using arbitrary valid delimiter bytes before the real terminator.
		"ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P*^!~GS*PO~",
		"ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P*.^~GS*PO~",
		"ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P*:\x1f~GS*PO~",
	}
	for _, hdr := range badHeaders {
		if _, _, err := ExtractDelimiters([]byte(hdr)); !errors.Is(err, ErrInvalidDelimiter) {
			t.Fatalf("expected ErrInvalidDelimiter for %q, got %v", hdr[:107], err)
		}
	}
}

func TestASCIIInfoSeparatorDelimiters(t *testing.T) {
	// Standard ASC X12.6 non-printable delimiter quad (FedEx / DoD DLMS):
	// Element=0x1D (GS), Repetition=0x1E (RS), Component=0x1F (US), Segment=0x1C (FS).
	base5010 := "ISA*00*          *00*          *ZZ*ACMESUPPLIER   *01*006949550      *261208*2145*^*00501*000000842*0*P*:~" +
		"GS*PO*ACMESUPPLIER*006949550*20261208*2145*842*X*005010~" +
		"ST*850*0001~" +
		"BEG*00*NE*PO-1D**20261208~" +
		"N1*ST*TARGET DC 0558*92*0558~" +
		"PO1*1*2*EA*10.50~CTT*1~SE*6*0001~GE*1*842~IEA*1*000000842~"

	r := strings.NewReplacer("*", "\x1d", "^", "\x1e", ":", "\x1f", "~", "\x1c")
	wire := []byte(r.Replace(base5010))

	ic, err := Parse(wire)
	if err != nil {
		t.Fatalf("Parse(0x1D/0x1E/0x1F/0x1C) failed: %v", err)
	}
	if ic.Delimiters.Element != 0x1D || ic.Delimiters.Repetition != 0x1E || ic.Delimiters.Component != 0x1F || ic.Delimiters.Segment != 0x1C {
		t.Fatalf("unexpected raw delimiters: %+v", ic.Delimiters)
	}
	if ic.Delimiters.ElementStr != `\x1d` || ic.Delimiters.RepStr != `\x1e` || ic.Delimiters.CompStr != `\x1f` || ic.Delimiters.SegStr != `\x1c` {
		t.Fatalf("unexpected display delimiters: %+v", ic.Delimiters)
	}
	if issues := Validate(ic); HasErrors(issues) {
		t.Fatalf("expected valid 0x1D/0x1E/0x1F/0x1C interchange, got %+v", issues)
	}

	// Verify ParseAll, Format, Redact, and StreamValidate across two concatenated 0x1D interchanges.
	wire2 := bytes.ReplaceAll(wire, []byte("000000842"), []byte("000000843"))
	multi := append(append([]byte(nil), wire...), wire2...)
	ics, err := ParseAll(multi)
	if err != nil || len(ics) != 2 {
		t.Fatalf("ParseAll multi-0x1D: len=%d err=%v", len(ics), err)
	}
	redacted, err := Redact(multi)
	if err != nil {
		t.Fatalf("Redact multi-0x1D failed: %v", err)
	}
	if len(redacted) != len(multi) {
		t.Fatalf("Redact changed byte length: got %d want %d", len(redacted), len(multi))
	}
	formatted, err := Format(wire, false)
	if err != nil {
		t.Fatalf("Format(0x1D) failed: %v", err)
	}
	if _, err := Parse(formatted); err != nil {
		t.Fatalf("re-parse after Format(0x1D) failed: %v", err)
	}
	rep, err := StreamValidate(bytes.NewReader(multi), StreamOptions{})
	if err != nil || rep.Interchanges != 2 || rep.TotalErrors != 0 {
		t.Fatalf("StreamValidate multi-0x1D: rep=%+v err=%v", rep, err)
	}
}

func TestParseAllMultiInterchangeAndDetailedValidation(t *testing.T) {
	isa := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P*>~"
	setGood := "ST*850*0001~BEG*00*NE*PO-1**20261208~PO1*1*1*EA*1.00~CTT*1~SE*5*0001~"
	setBadSE := "ST*850*0002~BEG*00*NE*PO-2**20261208~PO1*1*1*EA*1.00~CTT*1~SE*9*0002~"
	ic1 := isa + "GS*PO*ACME*TARGET*20261208*1200*1*X*004010~" + setGood + setBadSE + "GE*2*1~IEA*1*000000777~"
	ic2 := strings.Replace(isa+"GS*PO*ACME*TARGET*20261208*1200*1*X*004010~"+setGood+"GE*1*1~IEA*1*000000777~", "000000777", "000000888", 2)

	// Single Parse rejects merging second interchange into first
	single, err := Parse([]byte(ic1 + ic2))
	if err != nil {
		t.Fatal(err)
	}
	rep := ValidateDetailed(single)
	if len(rep.InterchangeIssues) == 0 || rep.InterchangeIssues[0].Code != "ERR_MULTIPLE_INTERCHANGES" {
		t.Fatalf("expected ERR_MULTIPLE_INTERCHANGES, got %+v", rep.InterchangeIssues)
	}
	// Set 0 has no errors; set 1 has SE01 mismatch with AK5Code=4
	if len(rep.SetIssues[0][0]) != 0 {
		t.Fatalf("expected set 0 clean, got %+v", rep.SetIssues[0][0])
	}
	if len(rep.SetIssues[0][1]) != 1 || rep.SetIssues[0][1][0].Code != "ERR_SE01_COUNT_MISMATCH" || rep.SetIssues[0][1][0].AK5Code != "4" {
		t.Fatalf("expected set 1 AK5Code=4 SE01 mismatch, got %+v", rep.SetIssues[0][1])
	}

	// ParseAll parses both independently without errors on ic2
	all, err := ParseAll([]byte(ic1 + ic2))
	if err != nil || len(all) != 2 {
		t.Fatalf("ParseAll failed: len=%d err=%v", len(all), err)
	}
	if HasErrors(Validate(all[1])) {
		t.Fatalf("expected second interchange valid, got %+v", Validate(all[1]))
	}

	// Envelope gaps: ISA bad date/control, GS01/ST01 mismatch, duplicate ST02, stray segment, bad seg ID
	badEnv := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *999999*2599*U*00401*BADCTRL*9*Z*>~" +
		"STRAY*OUT~GS*SH*ACME*TARGET*20261208*1200*1*X*004010~" +
		"ST*850*0001~ BEG*00*NE*PO-1**20261208~SE*3*0001~" +
		"ST*850*0001~BEG*00*NE*PO-2**20261208~SE*3*0001~GE*2*1~IEA*1*BADCTRL~"
	badIC, err := Parse([]byte(badEnv))
	if err != nil {
		t.Fatal(err)
	}
	badAll := Validate(badIC)
	wantCodes := map[string]bool{
		"ERR_ISA09_INVALID_DATE": false,
		"ERR_ISA10_INVALID_TIME": false,
		"ERR_ISA13_FORMAT":       false,
		"ERR_ISA14_INVALID":      false,
		"ERR_ISA15_INVALID":      false,
		"ERR_STRAY_SEGMENT":      false,
		"ERR_GS01_ST01_MISMATCH": false,
		"ERR_DUPLICATE_ST02":     false,
	}
	hasBadSeg := false
	for _, iss := range badAll {
		if _, ok := wantCodes[iss.Code]; ok {
			wantCodes[iss.Code] = true
		}
		if iss.Code == "ERR_INVALID_SEGMENT_ID" {
			hasBadSeg = true
		}
	}
	for k, v := range wantCodes {
		if !v {
			t.Fatalf("missing expected issue %s in %+v", k, badAll)
		}
	}
	if !hasBadSeg {
		t.Fatalf("expected ERR_INVALID_SEGMENT_ID for ' BEG', got %+v", badAll)
	}
}

func TestRedactExpandedPIIAndKeepAllowlist(t *testing.T) {
	raw940 := "ISA*00*          *00*          *12*8005551212     *ZZ*TARGETSECRET   *261208*1200*U*00401*000000777*0*P*>~" +
		"GS*OW*8005551212*TARGETSECRET*20261208*1200*1*X*004010~" +
		"ST*940*0001~W05*N*ORD-1*PO-1~" +
		"N1*ST*JANE DOE*92*0558~N3*12 ELM ST~N4*PITTSBURGH*PA*15213~" +
		"G61*IC*JANE DOE*TE*4125551234~" +
		"N9*CN*1Z999AA10123456784~REF*BM*BOL998877~L11*PRO5566*CN~" +
		"W66*CC*M********UPSN~LX*1~W01*1*EA*012345678905*VN*SKU-1~" +
		"G69*PRIVATE WIDGET DESC~NTE*DEL*Call Jane at 412-555-1234~" +
		"W76*1~SE*16*0001~GE*1*1~IEA*1*000000777~"

	red, err := Redact([]byte(raw940))
	if err != nil {
		t.Fatal(err)
	}
	if len(red) != len(raw940) {
		t.Fatalf("byte length changed: want %d got %d", len(raw940), len(red))
	}
	out := string(red)
	for _, secret := range []string{"8005551212", "TARGETSECRET", "JANE DOE", "4125551234", "412-555-1234", "1Z999AA10123456784", "BOL998877", "PRO5566", "PRIVATE WIDGET DESC"} {
		if strings.Contains(out, secret) {
			t.Fatalf("redacted 940 leaked %q:\n%s", secret, out)
		}
	}
	ic, err := Parse(red)
	if err != nil || HasErrors(Validate(ic)) {
		t.Fatalf("redacted output failed validation: err=%v issues=%+v", err, Validate(ic))
	}

	// Keep REF allowlist
	kept, err := RedactWithOptions([]byte(raw940), RedactOptions{KeepSegments: map[string]bool{"REF": true}})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(kept), "BOL998877") || strings.Contains(string(kept), "JANE DOE") {
		t.Fatalf("unexpected --keep REF behavior:\n%s", string(kept))
	}
}

func TestTA1InterchangeAcknowledgment(t *testing.T) {
	isa := "ISA*00*          *00*          *ZZ*TARGET         *ZZ*ACME           *261209*1435*U*00401*000000777*0*P*>~\n"
	gs := "GS*FA*TARGET*ACME*20261209*1435*777*X*004010~\nST*997*0001~\nAK1*PO*400~\nAK2*850*0001~\nAK5*A~\nAK9*A*1*1*1~\nSE*6*0001~\nGE*1*777~\n"

	// 1. Valid TA1 before GS
	validWithGS := isa + "TA1*000001106*261208*1000*R*001~\n" + gs + "IEA*1*000000777~\n"
	ic, err := Parse([]byte(validWithGS))
	if err != nil {
		t.Fatalf("Parse valid TA1+GS failed: %v", err)
	}
	if len(ic.TA1Segments) != 1 || len(ic.StraySegments) != 0 {
		t.Fatalf("expected 1 TA1Segment and 0 StraySegments, got ta1=%d stray=%d", len(ic.TA1Segments), len(ic.StraySegments))
	}
	if iss := Validate(ic); HasErrors(iss) {
		t.Fatalf("unexpected validation errors for valid TA1+GS: %+v", iss)
	}

	// 2. Valid standalone ISA + TA1 + IEA*0
	standalone := isa + "TA1*000001106*261208*1000*R*020~\nIEA*0*000000777~\n"
	icSolo, err := Parse([]byte(standalone))
	if err != nil {
		t.Fatalf("Parse standalone TA1 failed: %v", err)
	}
	if iss := Validate(icSolo); HasErrors(iss) {
		t.Fatalf("unexpected validation errors for standalone TA1: %+v", iss)
	}

	// 3. Malformed TA1
	badTA1 := isa + "TA1*BAD*261208*1000*R*001~\n" + gs + "IEA*1*000000777~\n"
	icBad, err := Parse([]byte(badTA1))
	if err != nil {
		t.Fatal(err)
	}
	badIssues := Validate(icBad)
	if !HasErrors(badIssues) || badIssues[0].Code != "ERR_TA1_INVALID" {
		t.Fatalf("expected ERR_TA1_INVALID, got %+v", badIssues)
	}

	// 4. TA1 misplaced inside GS..GE (outside ST..SE) must still be flagged as group stray segment.
	misplaced := isa + "GS*FA*TARGET*ACME*20261209*1435*777*X*004010~\nTA1*000001106*261208*1000*R*001~\nST*997*0001~\nAK1*PO*400~\nAK2*850*0001~\nAK5*A~\nAK9*A*1*1*1~\nSE*6*0001~\nGE*1*777~\nIEA*1*000000777~\n"
	icMis, err := Parse([]byte(misplaced))
	if err != nil {
		t.Fatal(err)
	}
	misIssues := Validate(icMis)
	if !HasErrors(misIssues) {
		t.Fatalf("expected misplaced TA1 inside GS..GE to fail validation")
	}
}

func TestNIT630AndNIT631EnvelopeHardening(t *testing.T) {
	// 1. 100k-deep HL chain stops cleanly at MaxHLDepth and stays <5 MiB.
	var sb strings.Builder
	sb.WriteString("ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000777*0*P*>~GS*SH*ACME*TARGET*20261208*1200*1*X*004010~ST*856*0001~BSN*00*ASN-DEEP*20261208*1200*0001~")
	for i := 1; i <= 100000; i++ {
		if i == 1 {
			sb.WriteString("HL*1**S~")
		} else {
			sb.WriteString("HL*")
			sb.WriteString(strconv.Itoa(i))
			sb.WriteByte('*')
			sb.WriteString(strconv.Itoa(i - 1))
			sb.WriteString("*P~")
		}
	}
	sb.WriteString("SE*100003*0001~GE*1*1~IEA*1*000000777~")
	deepIC, err := Parse([]byte(sb.String()))
	if err != nil {
		t.Fatalf("Parse deep 856 failed: %v", err)
	}
	tsDeep := &deepIC.Groups[0].TransactionSets[0]
	runtime.GC()
	var m0, m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m0)
	tree, hlIssues := BuildHLTree(tsDeep)
	runtime.ReadMemStats(&m1)
	ascii := RenderHLTreeASCII(tsDeep, tree)
	runtime.ReadMemStats(&m2)
	hasMaxDepthErr := false
	for _, iss := range hlIssues {
		if iss.Code == "ERR_HL_MAX_DEPTH" {
			hasMaxDepthErr = true
			break
		}
	}
	if !hasMaxDepthErr {
		t.Fatalf("expected ERR_HL_MAX_DEPTH in %d issues, got first=%+v", len(hlIssues), hlIssues[:min(3, len(hlIssues))])
	}
	if ascii == "" {
		t.Fatal("expected non-empty ASCII tree")
	}
	renderMiB := (m2.TotalAlloc - m1.TotalAlloc) >> 20
	treeMiB := (m1.TotalAlloc - m0.TotalAlloc) >> 20
	if renderMiB >= 2 {
		t.Fatalf("RenderHLTreeASCII on deep 856 allocated %d MiB (want < 2 MiB)", renderMiB)
	}
	if treeMiB >= 20 {
		t.Fatalf("BuildHLTree on 100k nodes allocated %d MiB (want < 20 MiB)", treeMiB)
	}

	// 2. Format preserves multiple interchanges.
	icA := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000001*0*P*>~GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST*850*0001~BEG*00*NE*PO-1**20261208~SE*3*0001~GE*1*1~IEA*1*000000001~"
	icB := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1201*U*00401*000000002*0*P*>~GS*PO*ACME*TARGET*20261208*1201*2*X*004010~ST*850*0002~BEG*00*NE*PO-2**20261208~SE*3*0002~GE*1*2~IEA*1*000000002~"
	fmtMulti, err := Format([]byte(icA+icB), true)
	if err != nil {
		t.Fatalf("Format multi-interchange failed: %v", err)
	}
	if !strings.Contains(string(fmtMulti), "000000001") || !strings.Contains(string(fmtMulti), "000000002") {
		t.Fatalf("Format dropped second interchange:\n%s", fmtMulti)
	}

	// 3. Truncated ISA must not bleed across newline into GS.
	truncISA := "ISA*00*          *00*          *ZZ*ACME\nGS*PO*ACME*TARGET*20261208*1200*1*X*004010~" + strings.Repeat("*X", 16) + ">~"
	if _, _, err := ExtractDelimiters([]byte(truncISA)); !errors.Is(err, ErrTruncatedISA) {
		t.Fatalf("expected ErrTruncatedISA on newline inside ISA, got %v", err)
	}

	// 4. Version-aware ISA11 repetition separator (00402 and 00502), ISA01 01..06 valid, ISA03 rejects 02, GS validation.
	for _, ver := range []string{"00402", "00502"} {
		hdr := "ISA*06*AUTHINFO  *01*SECINFO   *ZZ*ACME           *ZZ*TARGET         *240229*1200*^*" + ver + "*000000010*0*P*>~" +
			"GS*PO*ACME*TARGET*20240229*1200*10*X*005010~ST*850*0001~BEG*00*NE*PO-1**20240229~SE*3*0001~GE*1*10~IEA*1*000000010~"
		parsed, perr := Parse([]byte(hdr))
		if perr != nil {
			t.Fatalf("ver=%s Parse failed: %v", ver, perr)
		}
		if parsed.Delimiters.Repetition != '^' {
			t.Fatalf("ver=%s expected repetition '^', got %+v", ver, parsed.Delimiters)
		}
		if iss := Validate(parsed); HasErrors(iss) {
			t.Fatalf("ver=%s expected valid ISA01=06/ISA03=01/240229 leap day, got %+v", ver, iss)
		}
	}

	badHeaders := "ISA*00*          *02*          *ZZ*ACME           *ZZ*TARGET         *260231*1200*U*00401*000000011*0*P*>~" +
		"GS*P*A*B*20250229*2599*BAD*Z*004010~ST*850*0001~BEG*00*NE*PO-1**20261208~SE*3*0001~GE*1*BAD~IEA*1*000000011~"
	icBad, err := Parse([]byte(badHeaders))
	if err != nil {
		t.Fatal(err)
	}
	allBad := Validate(icBad)
	gotCodes := make(map[string]bool)
	for _, iss := range allBad {
		gotCodes[iss.Code] = true
	}
	for _, want := range []string{"ERR_ISA03_INVALID", "ERR_ISA09_INVALID_DATE", "ERR_GS01_INVALID", "ERR_GS02_INVALID", "ERR_GS03_INVALID", "ERR_GS04_INVALID_DATE", "ERR_GS05_INVALID_TIME", "ERR_GS06_INVALID", "ERR_GS07_INVALID"} {
		if !gotCodes[want] {
			t.Fatalf("missing expected code %s in %+v", want, allBad)
		}
	}
}

func TestCTT02HashAndInPlaceRedaction(t *testing.T) {
	// 1. CTT02 hash total verification on 850 (match vs mismatch)
	isa := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*^*00501*000000777*0*P*>~"
	ok850 := isa + "GS*PO*ACME*TARGET*20261208*1200*1*X*005010~ST*850*0001~BEG*00*NE*PO-SECRET-99**20261208~PO1*1*10.5*EA*2.00~PO1*2*4.5*EA*3.00~CTT*2*15~SE*6*0001~GE*1*1~IEA*1*000000777~\n"
	icOK, err := Parse([]byte(ok850))
	if err != nil {
		t.Fatal(err)
	}
	for _, iss := range Validate(icOK) {
		if iss.Code == "WARN_CTT02_HASH_MISMATCH" {
			t.Fatalf("unexpected CTT02 warning on exact match 15: %+v", iss)
		}
	}

	badCTT := strings.Replace(ok850, "CTT*2*15~", "CTT*2*99~", 1)
	icBad, _ := Parse([]byte(badCTT))
	foundCTT02 := false
	for _, iss := range Validate(icBad) {
		if iss.Code == "WARN_CTT02_HASH_MISMATCH" {
			foundCTT02 = true
		}
	}
	if !foundCTT02 {
		t.Fatal("expected WARN_CTT02_HASH_MISMATCH")
	}

	// 2. Single-line X12 with single trailing '\n': byte length & terminators must stay identical, no mid-stream '\n' inserted.
	// Also verifies delimiter preservation on REF04/N907 composites & MAN*CP, K1, BEG03 scrubbing.
	streamWithLF := isa +
		"GS*PO*ACME*TARGET*20261208*1200*1*X*005010~" +
		"ST*850*0001~BEG*00*NE*PO-SECRET-99**20261208~" +
		"REF*BM*BOL-SECRET*DESC*01>PRIVVALUE1^02>PRIVVALUE2~" +
		"N9*CN*CARRIERREF*NOTES****Z0>SECRET99~" +
		"K1*FREE TEXT SECRET 1*FREE TEXT SECRET 2~" +
		"PO1*1*10*EA*2.00~" +
		"MAN*CP*CARRIERPKG123*SUB99~" +
		"CTT*1*10~SE*9*0001~GE*1*1~IEA*1*000000777~\n"

	red, err := Redact([]byte(streamWithLF))
	if err != nil {
		t.Fatalf("Redact streamWithLF failed: %v", err)
	}
	if len(red) != len(streamWithLF) {
		t.Fatalf("expected exact byte length %d, got %d:\n%s", len(streamWithLF), len(red), string(red))
	}
	if strings.Count(string(red), "\n") != 1 {
		t.Fatalf("expected exactly 1 trailing LF (no inserted mid-stream LFs), got:\n%q", string(red))
	}
	out := string(red)
	for _, leak := range []string{"PO-SECRET-99", "BOL-SECRET", "PRIVVALUE1", "PRIVVALUE2", "CARRIERREF", "SECRET99", "FREE TEXT SECRET", "CARRIERPKG123"} {
		if strings.Contains(out, leak) {
			t.Fatalf("redacted output leaked %q:\n%s", leak, out)
		}
	}
	if !strings.Contains(out, "REF*BM*999-999999*XXXX*01>9999999999^02>9999999999~") {
		t.Fatalf("expected REF04 composite qualifiers and delimiters '>' '^' preserved:\n%s", out)
	}
	if !strings.Contains(out, "N9*CN*9999999999*XXXXX****Z0>99999999~") {
		t.Fatalf("expected N907 composite qualifier and '>' preserved:\n%s", out)
	}
	icRed, err := Parse(red)
	if err != nil || HasErrors(Validate(icRed)) {
		t.Fatalf("redacted payload failed Parse/Validate: err=%v issues=%+v", err, Validate(icRed))
	}
}

func TestValidateDetailedPopulatesSetHLTrees(t *testing.T) {
	ic856, err := Parse([]byte(valid856))
	if err != nil {
		t.Fatal(err)
	}
	rep856 := ValidateDetailed(ic856)
	if len(rep856.SetHLTrees) != 1 || len(rep856.SetHLTrees[0]) != 1 || rep856.SetHLTrees[0][0] == nil {
		t.Fatalf("expected non-nil SetHLTrees[0][0] for 856, got %+v", rep856.SetHLTrees)
	}
	if got := len(rep856.SetHLTrees[0][0].Order); got != 5 {
		t.Fatalf("expected 5 HL nodes in SetHLTrees[0][0], got %d", got)
	}
	if ascii := RenderHLTreeASCII(&ic856.Groups[0].TransactionSets[0], rep856.SetHLTrees[0][0]); !strings.Contains(ascii, "Shipment") {
		t.Fatalf("expected valid ASCII tree from cached SetHLTrees, got %q", ascii)
	}

	raw850 := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000001*0*P*>~GS*PO*ACME*TARGET*20261208*1200*1*X*004010~ST*850*0001~BEG*00*NE*PO-1**20261208~PO1*1*1*EA*1.00~CTT*1~SE*5*0001~GE*1*1~IEA*1*000000001~"
	ic850, err := Parse([]byte(raw850))
	if err != nil {
		t.Fatal(err)
	}
	rep850 := ValidateDetailed(ic850)
	if len(rep850.SetHLTrees) != 1 || len(rep850.SetHLTrees[0]) != 1 || rep850.SetHLTrees[0][0] != nil {
		t.Fatalf("expected nil SetHLTrees[0][0] for 850, got %+v", rep850.SetHLTrees)
	}
}

func BenchmarkRedactUntouchedSegments(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("ISA*00*          *00*          *ZZ*ACMESUPPLIER   *01*006949550      *261208*2145*U*00401*000000842*0*P*>~")
	sb.WriteString("GS*SH*ACMESUPPLIER*006949550*20261208*2145*842*X*004010~")
	sb.WriteString("ST*856*0001~BSN*00*ASN-90412*20261208*2145*0001~HL*1**S~TD5*B*2*FEDX*M*FEDEX GROUND~DTM*011*20261208~")
	hlID := 2
	for i := 0; i < 200; i++ {
		sb.WriteString("HL*" + strconv.Itoa(hlID) + "*1*I~")
		sb.WriteString("LIN**UP*012345678905*VP*SKU-4410~")
		sb.WriteString("SN1**24*EA~")
		sb.WriteString("DTM*011*20261208~")
		hlID++
	}
	sb.WriteString("CTT*" + strconv.Itoa(hlID-1) + "~SE*" + strconv.Itoa(5+200*4+2) + "*0001~GE*1*842~IEA*1*000000842~")
	payload := []byte(sb.String())

	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		red, err := Redact(payload)
		if err != nil {
			b.Fatal(err)
		}
		if len(red) != len(payload) {
			b.Fatal("length mismatch")
		}
	}
}

func TestRedactFinancialAndPHISegments(t *testing.T) {
	raw := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*^*00501*000000777*0*P*:~" +
		"GS*RA*ACME*TARGET*20261208*1200*1*X*005010~" +
		"ST*820*0001~" +
		"BPR*C*12345.67*C*ACH*CCP*01*021000021*DA*9876543210*1234567890*99*01*043000096*DA*1122334455*20261208~" +
		"TRN*1*TRACE9988*1234567890*ORIGID99~" +
		"RMR*IV*INV-7788*PO*500.25*490.00*10.25~" +
		"ADX*-10.25*CM*REF*ADJ999~" +
		"BCH*00*SA*PO-CHG-1*REL-1*20261208~" +
		"BCA*00*AC*PO-ACK-1*REL-2*20261208~" +
		"POC*1*DI*10*EA*0*42.50~" +
		"BIA*00*MB*INVREF-77*20261208~" +
		"BGN*00*ROUTE-88*20261208~" +
		"N4*PITTSBURGH*PA*15213*US*ZZ*LOC999~" +
		"NM1*IL*1*SMITH*JANE*M**JR*MI*SSN123456789~" +
		"DMG*D8*19850412*F~" +
		"CLM*PATCTRL1*2500.50~" +
		"CLP*CLM99*1*2500.50*1800.00*200.00*MB*ICN555~" +
		"CAS*CO*45*500.50*1*PR*100.00~" +
		"SVD*PAYER1*1800.00~" +
		"SBR*P*18*GRP12345*ACME HEALTH PLAN~" +
		"INS*Y*18*001*20*A******D8*20260101~" +
		"PAT*19****D8*20250101*01*165.5~" +
		"HI*BK:25000*BF:4019~" +
		"SE*22*0001~GE*1*1~IEA*1*000000777~"

	out, err := Redact([]byte(raw))
	if err != nil {
		t.Fatalf("Redact failed: %v", err)
	}
	if len(out) != len(raw) {
		t.Fatalf("length changed: got %d want %d", len(out), len(raw))
	}
	s := string(out)
	leaks := []string{
		"12345.67", "021000021", "9876543210", "1234567890", "043000096", "1122334455",
		"TRACE9988", "ORIGID99", "INV-7788", "500.25", "490.00", "10.25", "ADJ999",
		"PO-CHG-1", "REL-1", "PO-ACK-1", "REL-2", "42.50", "INVREF-77", "ROUTE-88", "LOC999",
		"SMITH", "JANE", "SSN123456789", "19850412", "PATCTRL1", "2500.50", "CLM99",
		"1800.00", "200.00", "ICN555", "500.50", "100.00", "GRP12345", "ACME HEALTH PLAN",
		"20260101", "20250101", "165.5", "25000", "4019",
	}
	for _, leak := range leaks {
		if strings.Contains(s, leak) {
			t.Errorf("expected %q to be redacted, got:\n%s", leak, s)
		}
	}
	// Diagnosis code qualifiers stay intact
	if !strings.Contains(s, "HI*BK:99999*BF:9999~") {
		t.Errorf("expected HI qualifiers preserved and codes masked, got:\n%s", s)
	}
}

func TestExpectedGS01ForNewSets(t *testing.T) {
	cases := map[string]string{
		"753": "RF",
		"754": "RG",
		"820": "RA",
		"860": "PC",
		"865": "CA",
	}
	for st01, want := range cases {
		if got := expectedGS01ForST01(st01); got != want {
			t.Errorf("expectedGS01ForST01(%q) = %q, want %q", st01, got, want)
		}
	}
	raw := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*U*00401*000000001*0*P*>~" +
		"GS*RN*ACME*TARGET*20261208*1200*1*X*004010~" +
		"ST*753*0001~BGN*00*R1*20261208~SE*3*0001~GE*1*1~IEA*1*000000001~"
	ic, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	issues := Validate(ic)
	found := false
	for _, iss := range issues {
		if iss.Code == "ERR_GS01_ST01_MISMATCH" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected ERR_GS01_ST01_MISMATCH for GS*RN with ST*753, got %+v", issues)
	}
}

func TestRedactAndFormatMultiInterchangeGapsAndFailClosed(t *testing.T) {
	// NIT-CNX exact reproducer: trailing space + newline before second ISA + BOM.
	multi := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*^*00501*000000001*0*P*:~IEA*0*000000001~ \t\r\n\xef\xbb\xbf" +
		"ISA*00*          *00*          *ZZ*SECRETCLINIC   *ZZ*PAYER          *261208*1200*^*00501*000000002*0*P*:~" +
		"GS*HC*SECRETCLINIC*PAYER*20261208*1200*1*X*005010X222A1~" +
		"ST*837*0001*005010X222A1~ \nnm1*IL*1*SMITH*JANE****34*123456789~SE*3*0001~GE*1*1~IEA*1*000000002~"

	redacted, err := Redact([]byte(multi))
	if err != nil {
		t.Fatalf("Redact failed on space/tab/BOM-separated interchanges: %v", err)
	}
	redStr := string(redacted)
	for _, secret := range []string{"SECRETCLINIC", "SMITH", "JANE", "123456789"} {
		if strings.Contains(redStr, secret) {
			t.Fatalf("Redact leaked plaintext %q in:\n%s", secret, redStr)
		}
	}

	formatted, err := Format([]byte(multi), false)
	if err != nil {
		t.Fatalf("Format failed on space/tab/BOM-separated interchanges: %v", err)
	}
	if strings.Count(string(formatted), "ISA*") != 2 {
		t.Fatalf("Format dropped an interchange:\n%s", string(formatted))
	}

	// Trailing non-ISA garbage must fail closed in both Redact and Format.
	garbage := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*^*00501*000000001*0*P*:~IEA*0*000000001~TRAILING_PHI"
	if _, err := Redact([]byte(garbage)); err == nil {
		t.Fatal("expected Redact to fail closed on trailing non-ISA data")
	}
	if _, err := Format([]byte(garbage), false); err == nil {
		t.Fatal("expected Format to fail closed on trailing non-ISA data")
	}

	// Missing IEA must fail closed in both Redact and Format.
	noIEA := "ISA*00*          *00*          *ZZ*ACME           *ZZ*TARGET         *261208*1200*^*00501*000000001*0*P*:~GS*PO*ACME*TARGET*20261208*1200*1*X*004010~"
	if _, err := Redact([]byte(noIEA)); err == nil {
		t.Fatal("expected Redact to fail closed on missing IEA")
	}
	if _, err := Format([]byte(noIEA), false); err == nil {
		t.Fatal("expected Format to fail closed on missing IEA")
	}
}

func TestExpectedGS01AndCTTFor210_852_812_832(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "210_valid_IM",
			raw:  "ISA*00*          *00*          *ZZ*CARRIER        *ZZ*SHIPPER        *261225*1200*U*00401*000000210*0*P*>~GS*IM*CARRIER*SHIPPER*20261225*1200*210*X*004010~ST*210*0001~B3**INV210*SHIP1*PP*L*20261225*15000**20261226*SCAC~SE*3*0001~GE*1*210~IEA*1*000000210~",
		},
		{
			name: "210_bad_GS01",
			raw:  "ISA*00*          *00*          *ZZ*CARRIER        *ZZ*SHIPPER        *261225*1200*U*00401*000000211*0*P*>~GS*IN*CARRIER*SHIPPER*20261225*1200*211*X*004010~ST*210*0001~B3**INV210*SHIP1*PP*L*20261225*15000**20261226*SCAC~SE*3*0001~GE*1*211~IEA*1*000000211~",
			want: "ERR_GS01_ST01_MISMATCH",
		},
		{
			name: "852_valid_PD_CTT",
			raw:  "ISA*00*          *00*          *ZZ*RETAILER       *ZZ*VENDOR         *261225*1200*U*00401*000000852*0*P*>~GS*PD*RETAILER*VENDOR*20261225*1200*852*X*004010~ST*852*0001~XQ*H*20261225~LIN*1*UP*012345678905~ZA*QS*10*EA~CTT*1~SE*6*0001~GE*1*852~IEA*1*000000852~",
		},
		{
			name: "852_CTT_mismatch",
			raw:  "ISA*00*          *00*          *ZZ*RETAILER       *ZZ*VENDOR         *261225*1200*U*00401*000000853*0*P*>~GS*PD*RETAILER*VENDOR*20261225*1200*853*X*004010~ST*852*0001~XQ*H*20261225~LIN*1*UP*012345678905~ZA*QS*10*EA~CTT*2~SE*6*0001~GE*1*853~IEA*1*000000853~",
			want: "ERR_CTT01_COUNT_MISMATCH",
		},
		{
			name: "812_valid_CD",
			raw:  "ISA*00*          *00*          *ZZ*RETAILER       *ZZ*VENDOR         *261225*1200*U*00401*000000812*0*P*>~GS*CD*RETAILER*VENDOR*20261225*1200*812*X*004010~ST*812*0001~BCD*20261225*ADJ1*I*2500*C~SE*3*0001~GE*1*812~IEA*1*000000812~",
		},
		{
			name: "812_bad_GS01",
			raw:  "ISA*00*          *00*          *ZZ*RETAILER       *ZZ*VENDOR         *261225*1200*U*00401*000000813*0*P*>~GS*IN*RETAILER*VENDOR*20261225*1200*813*X*004010~ST*812*0001~BCD*20261225*ADJ1*I*2500*C~SE*3*0001~GE*1*813~IEA*1*000000813~",
			want: "ERR_GS01_ST01_MISMATCH",
		},
		{
			name: "832_valid_SC_CTT",
			raw:  "ISA*00*          *00*          *ZZ*VENDOR         *ZZ*RETAILER       *261225*1200*U*00401*000000832*0*P*>~GS*SC*VENDOR*RETAILER*20261225*1200*832*X*004010~ST*832*0001~BCT*PC*CAT1~LIN*1*UP*012345678905~CTP**RES*19.99~CTT*1~SE*6*0001~GE*1*832~IEA*1*000000832~",
		},
		{
			name: "832_CTT_mismatch",
			raw:  "ISA*00*          *00*          *ZZ*VENDOR         *ZZ*RETAILER       *261225*1200*U*00401*000000833*0*P*>~GS*SC*VENDOR*RETAILER*20261225*1200*833*X*004010~ST*832*0001~BCT*PC*CAT1~LIN*1*UP*012345678905~CTP**RES*19.99~CTT*3~SE*6*0001~GE*1*833~IEA*1*000000833~",
			want: "ERR_CTT01_COUNT_MISMATCH",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ic, err := Parse([]byte(tc.raw))
			if err != nil {
				t.Fatalf("Parse: %v", err)
			}
			issues := Validate(ic)
			sRep, err := StreamValidate(strings.NewReader(tc.raw), StreamOptions{})
			if err != nil {
				t.Fatalf("StreamValidate: %v", err)
			}
			streamIssues := sRep.Issues
			if tc.want == "" {
				if HasErrors(issues) || HasErrors(streamIssues) {
					t.Fatalf("expected no errors, validate=%+v stream=%+v", issues, streamIssues)
				}
				return
			}
			hasCode := func(list []Issue, code string) bool {
				for _, iss := range list {
					if iss.Code == code {
						return true
					}
				}
				return false
			}
			if !hasCode(issues, tc.want) || !hasCode(streamIssues, tc.want) {
				t.Fatalf("expected %s in both validate and stream: validate=%+v stream=%+v", tc.want, issues, streamIssues)
			}
		})
	}
}
