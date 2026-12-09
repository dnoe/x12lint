package envelope

import (
	"bytes"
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
