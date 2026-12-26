package envelope

import (
	"bytes"
	"runtime"
	"strings"
	"testing"
	"time"
)

func FuzzStreamValidateBINAllocBudget(f *testing.F) {
	hdr := "ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~" +
		"GS*PI*SENDER123*PAYER456*20261222*0900*1*X*005010~ST*275*0001~"
	f.Add([]byte(hdr + strings.Repeat("BIN*1*X!~", 1024) + "SE*1026*0001~GE*1*1~IEA*1*000000001~"))
	f.Add([]byte(hdr + "BDS*" + strings.Repeat("Z", 120) + "*8*abc~defg~SE*3*0001~GE*1*1~IEA*1*000000001~"))
	f.Add([]byte(hdr + "BIN*999999999*trunc"))
	f.Add([]byte(hdr + strings.Repeat("BDS*F*2*abX~", 512) + "SE*514*0001~GE*1*1~IEA*1*000000001~"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128*1024 {
			return
		}
		start := time.Now()
		_, _ = StreamValidate(bytes.NewReader(data), StreamOptions{MaxIssues: 50})
		elapsed := time.Since(start)
		const maxElapsed = 250 * time.Millisecond
		if elapsed > maxElapsed {
			// Re-time once to filter OS scheduler preemption spikes under parallel fuzz workers.
			s2 := time.Now()
			_, _ = StreamValidate(bytes.NewReader(data), StreamOptions{MaxIssues: 50})
			if e2 := time.Since(s2); e2 > maxElapsed {
				t.Fatalf("StreamValidate exceeded time budget on %d bytes: %v (retry=%v)", len(data), elapsed, e2)
			}
		}
	})
}

func TestStreamValidateBINAllocBudget(t *testing.T) {
	hdr := "ISA*00*          *00*          *ZZ*SENDER123      *ZZ*PAYER456       *261222*0900*^*00501*000000001*0*P*:~" +
		"GS*PI*SENDER123*PAYER456*20261222*0900*1*X*005010~ST*275*0001~"
	payload := []byte(hdr + strings.Repeat("BIN*1*X!~", 16384) + "SE*16386*0001~GE*1*1~IEA*1*000000001~")
	runtime.GC()
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	start := time.Now()
	_, err := StreamValidate(bytes.NewReader(payload), StreamOptions{MaxIssues: 50})
	elapsed := time.Since(start)
	runtime.ReadMemStats(&m1)
	if err != nil {
		t.Fatalf("StreamValidate failed: %v", err)
	}
	if elapsed > 250*time.Millisecond {
		t.Fatalf("StreamValidate exceeded 250ms budget: %v", elapsed)
	}
	if alloc := m1.TotalAlloc - m0.TotalAlloc; alloc >= 2*1024*1024 {
		t.Fatalf("StreamValidate exceeded 2 MiB alloc budget: %d bytes", alloc)
	}
}
