package main

import (
	"bufio"
	"flag"
	"fmt"
	"os"
)

// gen837 generates a realistic synthetic X12 005010X222A1 (837P) file of a target
// size in MiB for streaming validator benchmarks (~15 segments per claim).
func main() {
	sizeMB := flag.Int64("size-mb", 100, "target file size in MiB")
	outPath := flag.String("out", "bench_837p.edi", "output file path")
	claimsPerSet := flag.Int("claims-per-set", 5000, "claims per ST..SE transaction set")
	injectErrors := flag.Int("inject-errors", 0, "number of deliberate CLM balance errors to inject")
	flag.Parse()

	f, err := os.Create(*outPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "create error: %v\n", err)
		os.Exit(1)
	}
	defer f.Close()

	bw := bufio.NewWriterSize(f, 1<<20)
	targetBytes := *sizeMB * 1024 * 1024
	var written int64

	writeStr := func(s string) {
		n, _ := bw.WriteString(s)
		written += int64(n)
	}

	writeStr("ISA*00*          *00*          *ZZ*BENCHSRC       *ZZ*BENCHDEST      *261222*0900*^*00501*000000001*0*P*:~")
	writeStr("GS*HC*BENCHSRC*BENCHDEST*20261222*0900*1*X*005010X222A1~")

	setNum := 0
	totalClaims := 0
	totalSegs := int64(2) // ISA + GS
	injected := 0

	for written < targetBytes {
		setNum++
		stCtrl := fmt.Sprintf("%09d", setNum)
		segsInSet := 0

		writeStr(fmt.Sprintf("ST*837*%s*005010X222A1~", stCtrl))
		writeStr(fmt.Sprintf("BHT*0019*00*%s*20261222*0900*CH~", stCtrl))
		writeStr("NM1*41*2*ACME BILLING*****46*123456789~")
		writeStr("PER*IC*BILLING*TE*8005551212~")
		writeStr("NM1*40*2*PAYER CORP*****46*987654321~")
		writeStr("HL*1**20*1~")
		writeStr("PRV*BI*PXC*207Q00000X~")
		writeStr("NM1*85*2*ACME CLINIC*****XX*1234567893~")
		writeStr("N3*100 MAIN ST~")
		writeStr("N4*PITTSBURGH*PA*15213~")
		writeStr("REF*EI*123456789~")
		segsInSet += 11
		hlSeq := 2

		for c := 0; c < *claimsPerSet && written < targetBytes; c++ {
			totalClaims++
			clmAmt := "175.50"
			if injected < *injectErrors && (c == *claimsPerSet/2 || written+4096 >= targetBytes) {
				clmAmt = "999.00" // deliberate CLM02 vs SV1 sum mismatch
				injected++
			}
			writeStr(fmt.Sprintf("HL*%d*1*22*0~", hlSeq))
			writeStr("SBR*P*18*******CI~")
			writeStr(fmt.Sprintf("NM1*IL*1*DOE*JANE****MI*MEM%08d~", totalClaims))
			writeStr("N3*200 OAK AVE~")
			writeStr("N4*PITTSBURGH*PA*15213~")
			writeStr("DMG*D8*19850412*F~")
			writeStr("NM1*PR*2*ACME HEALTH*****PI*99999~")
			writeStr(fmt.Sprintf("CLM*CLM%09d*%s***11:B:1*Y*A*Y*I~", totalClaims, clmAmt))
			writeStr("HI*ABK:J069~")
			writeStr("LX*1~")
			writeStr("SV1*HC:99213*125.00*UN*1***1~")
			writeStr("DTP*472*D8*20261220~")
			writeStr("LX*2~")
			writeStr("SV1*HC:81002*50.50*UN*1***1~")
			writeStr("DTP*472*D8*20261220~")
			segsInSet += 15
			hlSeq++
		}

		segsInSet++ // SE itself
		writeStr(fmt.Sprintf("SE*%d*%s~", segsInSet, stCtrl))
		totalSegs += int64(segsInSet)
	}

	writeStr(fmt.Sprintf("GE*%d*1~", setNum))
	writeStr("IEA*1*000000001~")
	totalSegs += 2

	if err := bw.Flush(); err != nil {
		fmt.Fprintf(os.Stderr, "flush error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Generated %s: %.1f MiB, %d sets, %d claims, %d segments (injected_errors=%d)\n",
		*outPath, float64(written)/(1024*1024), setNum, totalClaims, totalSegs, injected)
}
