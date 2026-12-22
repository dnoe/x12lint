package envelope

import (
	"strings"
	"testing"
)

const sampleValid837P = "" +
	"ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~" +
	"GS*HC*SENDER123*PAYER456*20261222*0900*1*X*005010X222A1~" +
	"ST*837*0001*005010X222A1~" +
	"BHT*0019*00*0123*20261222*0900*CH~" +
	"NM1*41*2*ACME BILLING*****46*123456789~" +
	"HL*1**20*1~" +
	"NM1*85*2*ACME CLINIC*****XX*1234567893~" +
	"HL*2*1*22*0~" +
	"NM1*IL*1*DOE*JANE****MI*MEM0001~" +
	"CLM*CLM0001*150.50***11:B:1*Y*A*Y*I~" +
	"SV1*HC:99213*100.00*UN*1***1~" +
	"SV1*HC:81002*50.50*UN*1***1~" +
	"SE*11*0001~" +
	"GE*1*1~" +
	"IEA*1*000000001~"

func TestVerifyNPI(t *testing.T) {
	if !VerifyNPI([]byte("1234567893")) {
		t.Fatal("expected 1234567893 to be a valid NPI")
	}
	if VerifyNPI([]byte("1234567890")) {
		t.Fatal("expected 1234567890 to be invalid NPI")
	}
	if VerifyNPI([]byte("12345")) {
		t.Fatal("expected short NPI to be invalid")
	}
}

func TestStreamValidateValid837P(t *testing.T) {
	rep, err := StreamValidate(strings.NewReader(sampleValid837P), StreamOptions{})
	if err != nil {
		t.Fatalf("StreamValidate failed: %v", err)
	}
	if rep.TotalErrors != 0 {
		t.Fatalf("expected 0 errors, got %d: %+v", rep.TotalErrors, rep.Issues)
	}
	if rep.Interchanges != 1 || rep.Groups != 1 || rep.Sets != 1 {
		t.Fatalf("unexpected envelope counts: %+v", rep)
	}
	if rep.Claims != 1 || rep.ServiceLines != 2 || rep.NPIsChecked != 1 {
		t.Fatalf("unexpected 837 counts: claims=%d lines=%d npis=%d", rep.Claims, rep.ServiceLines, rep.NPIsChecked)
	}
}

func TestStreamValidateDetects837Errors(t *testing.T) {
	bad := strings.Replace(sampleValid837P, "CLM*CLM0001*150.50*", "CLM*CLM0001*999.00*", 1)
	bad = strings.Replace(bad, "XX*1234567893~", "XX*1234567890~", 1)
	bad = strings.Replace(bad, "SE*11*0001~", "SE*99*0001~", 1)

	rep, err := StreamValidate(strings.NewReader(bad), StreamOptions{})
	if err != nil {
		t.Fatalf("StreamValidate error: %v", err)
	}
	if rep.TotalErrors < 3 {
		t.Fatalf("expected >= 3 errors, got %d: %+v", rep.TotalErrors, rep.Issues)
	}
	seen := map[string]bool{}
	for _, iss := range rep.Issues {
		seen[iss.Code] = true
	}
	for _, want := range []string{"ERR_CLM_BALANCE_MISMATCH", "ERR_INVALID_NPI", "ERR_SE01_COUNT_MISMATCH"} {
		if !seen[want] {
			t.Errorf("expected diagnostic %s, got %+v", want, rep.Issues)
		}
	}
}
