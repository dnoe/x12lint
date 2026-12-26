package envelope

import (
	"bytes"
	"runtime"
	"strconv"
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

func TestStreamValidateBoundedMemoryOversizedST02AndElements(t *testing.T) {
	// Stream 200 ST sets with 128 KiB ST02 values (~25 MiB raw input if retained)
	// and verify heap alloc delta stays well under 32 MiB and diagnostics truncate cleanly.
	var buf bytes.Buffer
	buf.WriteString("ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~")
	buf.WriteString("GS*PO*SENDER123*PAYER456*20261222*0900*1*X*005010~")
	bigST02 := strings.Repeat("9", 128*1024)
	for i := 0; i < 200; i++ {
		buf.WriteString("ST*850*")
		buf.WriteString(bigST02)
		buf.WriteString("~SE*2*0001~")
	}
	buf.WriteString("GE*200*1~IEA*1*000000001~")
	raw := buf.Bytes()

	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)

	rep, err := StreamValidate(bytes.NewReader(raw), StreamOptions{MaxIssues: 500})
	if err != nil {
		t.Fatalf("StreamValidate error: %v", err)
	}

	runtime.GC()
	runtime.ReadMemStats(&mAfter)
	if mAfter.HeapAlloc > mBefore.HeapAlloc+32*1024*1024 {
		t.Fatalf("heap grew excessively: before=%d after=%d", mBefore.HeapAlloc, mAfter.HeapAlloc)
	}

	sawTooLong := false
	for _, iss := range rep.Issues {
		if iss.Code == "ERR_ELEMENT_TOO_LONG" {
			sawTooLong = true
		}
		if len(iss.Message) > 512 || len(iss.BadVal) > 128 {
			t.Fatalf("untruncated issue string: code=%s msgLen=%d badValLen=%d", iss.Code, len(iss.Message), len(iss.BadVal))
		}
	}
	if !sawTooLong {
		t.Fatalf("expected ERR_ELEMENT_TOO_LONG, got %d issues", len(rep.Issues))
	}

	// Also test ST02 > 9 bytes but <= MaxElementBytes triggers ERR_ST02_INVALID.
	badST02 := "ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~" +
		"GS*PO*SENDER123*PAYER456*20261222*0900*1*X*005010~" +
		"ST*850*123456789012345~SE*2*123456789012345~GE*1*1~IEA*1*000000001~"
	rep2, err := StreamValidate(strings.NewReader(badST02), StreamOptions{})
	if err != nil {
		t.Fatalf("StreamValidate badST02 error: %v", err)
	}
	sawST02 := false
	for _, iss := range rep2.Issues {
		if iss.Code == "ERR_ST02_INVALID" {
			sawST02 = true
			break
		}
	}
	if !sawST02 {
		t.Fatalf("expected ERR_ST02_INVALID, got %+v", rep2.Issues)
	}

	// Segment exceeding 4 MiB must fail even if terminator appears at the end of the chunk.
	var huge bytes.Buffer
	huge.WriteString("ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~")
	huge.WriteString("N9*ZZ*")
	huge.Write(bytes.Repeat([]byte("A"), 4<<20+1024))
	huge.WriteByte('~')
	if _, err := StreamValidate(bytes.NewReader(huge.Bytes()), StreamOptions{}); err == nil {
		t.Fatal("expected ErrLimitsExceeded for >4 MiB segment")
	}
}

func TestStreamValidateTruncatedBINAndLongMatchingGS06(t *testing.T) {
	// 1. Truncated BIN declaring 8 MiB payload must not allocate 8 MiB or return fatal EOF.
	truncBIN := "ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~" +
		"GS*PO*SENDER123*PAYER456*20261222*0900*1*X*005010~" +
		"ST*850*0001~" +
		"BIN*8388608*x"
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	rep, err := StreamValidate(strings.NewReader(truncBIN), StreamOptions{})
	runtime.ReadMemStats(&m1)
	if err != nil {
		t.Fatalf("StreamValidate(truncBIN) returned fatal error: %v", err)
	}
	if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc >= 4<<20 {
		t.Fatalf("truncated BIN allocated %d bytes (expected < 4 MiB)", alloc)
	}
	if rep.Interchanges != 1 || rep.Groups != 1 || rep.Sets != 1 {
		t.Fatalf("unexpected counts for truncated BIN: %+v", rep)
	}

	// 2. BIN whose declared offset lacks a segment terminator falls back cleanly like Parse.
	badTermBIN := "ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~" +
		"GS*PO*SENDER123*PAYER456*20261222*0900*1*X*005010~" +
		"ST*850*0001~BIN*5*abcdeFOO~SE*3*0001~GE*1*1~IEA*1*000000001~"
	repBadTerm, err := StreamValidate(strings.NewReader(badTermBIN), StreamOptions{})
	if err != nil {
		t.Fatalf("StreamValidate(badTermBIN) returned fatal error: %v", err)
	}
	icBadTerm, err := Parse([]byte(badTermBIN))
	if err != nil {
		t.Fatalf("Parse(badTermBIN) failed: %v", err)
	}
	if repBadTerm.Segments != int64(len(icBadTerm.RawSegments)) {
		t.Fatalf("segment count mismatch: stream=%d parse=%d", repBadTerm.Segments, len(icBadTerm.RawSegments))
	}

	// 3. Matching >16-char GS06/GE02 must emit ERR_GS06_INVALID but NOT false-positive ERR_GE02_CONTROL_MISMATCH.
	longCtrl := "12345678901234567890"
	longGS := "ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~" +
		"GS*PO*SENDER123*PAYER456*20261222*0900*" + longCtrl + "*X*005010~" +
		"ST*850*0001~SE*2*0001~GE*1*" + longCtrl + "~IEA*1*000000001~"
	repLong, err := StreamValidate(strings.NewReader(longGS), StreamOptions{})
	if err != nil {
		t.Fatalf("StreamValidate(longGS) failed: %v", err)
	}
	var sawGS06Invalid, sawGE02Mismatch bool
	for _, iss := range repLong.Issues {
		if iss.Code == "ERR_GS06_INVALID" {
			sawGS06Invalid = true
		}
		if iss.Code == "ERR_GE02_CONTROL_MISMATCH" {
			sawGE02Mismatch = true
		}
	}
	if !sawGS06Invalid || sawGE02Mismatch {
		t.Fatalf("expected ERR_GS06_INVALID=true and ERR_GE02_CONTROL_MISMATCH=false, got issues=%+v", repLong.Issues)
	}
}

func TestStreamValidateMalformedBINFlatMemoryAndLongBDSHeader(t *testing.T) {
	// 1. 1 MiB of repeated malformed BIN*1*X!~ must stay O(1) RAM (< 2 MiB total alloc) with flat pushback.
	hdr := "ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~" +
		"GS*PI*SENDER123*PAYER456*20261222*0900*1*X*005010~ST*275*0001~"
	const unit = "BIN*1*X!~"
	reps := (1024 * 1024) / len(unit)
	var b strings.Builder
	b.Grow(len(hdr) + reps*len(unit) + 64)
	b.WriteString(hdr)
	for i := 0; i < reps; i++ {
		b.WriteString(unit)
	}
	b.WriteString("SE*" + strconv.Itoa(reps+2) + "*0001~GE*1*1~IEA*1*000000001~")
	payload := b.String()

	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	rep, err := StreamValidate(strings.NewReader(payload), StreamOptions{MaxIssues: 50})
	runtime.ReadMemStats(&m1)
	if err != nil {
		t.Fatalf("StreamValidate(malformed BIN storm) failed: %v", err)
	}
	alloc := m1.TotalAlloc - m0.TotalAlloc
	if alloc >= 2*1024*1024 {
		t.Fatalf("malformed BIN storm allocated %d bytes (expected < 2 MiB)", alloc)
	}
	if rep.Segments != int64(reps+6) {
		t.Fatalf("expected %d segments, got %d", reps+6, rep.Segments)
	}

	// 2. Valid BDS segment with BDS01 filter identifier + BDS02 length > 64 bytes and embedded '~' in raw payload.
	longFilter := strings.Repeat("Z", 120)
	binPayload := "abc~def*ghi~jkl"
	bdsDoc := "ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~" +
		"GS*PI*SENDER123*PAYER456*20261222*0900*1*X*005010~ST*275*0001~" +
		"BDS*" + longFilter + "*" + strconv.Itoa(len(binPayload)) + "*" + binPayload + "~" +
		"SE*3*0001~GE*1*1~IEA*1*000000001~"
	repBDS, err := StreamValidate(strings.NewReader(bdsDoc), StreamOptions{})
	if err != nil {
		t.Fatalf("StreamValidate(long BDS header) failed: %v", err)
	}
	if repBDS.TotalErrors != 0 {
		t.Fatalf("expected 0 errors for valid long-header BDS, got %d: %+v", repBDS.TotalErrors, repBDS.Issues)
	}
	if repBDS.Segments != 7 {
		t.Fatalf("expected 7 segments for long-header BDS, got %d", repBDS.Segments)
	}
}
