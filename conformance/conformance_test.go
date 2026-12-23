package conformance

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/x12lint/pkg/envelope"
)

func TestGoldenFixturesIntegrity(t *testing.T) {
	var x12Count, jsonCount int
	err := fs.WalkDir(EmbeddedTestdata, "testdata", func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		raw, err := EmbeddedTestdata.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(raw)
		for _, forbidden := range []string{"x12_live_", "SG.", "sk_live_", "rk_live_"} {
			if strings.Contains(text, forbidden) {
				t.Errorf("fixture %s contains forbidden token %q", path, forbidden)
			}
		}

		if strings.HasSuffix(path, ".json") {
			jsonCount++
			if !json.Valid(raw) && !strings.HasSuffix(path, "invalid_json.json") {
				t.Errorf("invalid JSON in %s", path)
			}
		}

		if strings.HasSuffix(path, ".x12") {
			x12Count++
			// Golden ack and golden generate fixtures must always parse & validate cleanly with pkg/envelope.
			if strings.Contains(path, ".golden.x12") {
				ics, perr := envelope.ParseAll(raw)
				if perr != nil {
					t.Errorf("golden X12 %s failed envelope.ParseAll: %v", path, perr)
					return nil
				}
				for idx, ic := range ics {
					rep := envelope.ValidateDetailed(ic)
					if envelope.HasErrors(rep.All()) {
						t.Errorf("golden X12 %s interchange #%d has envelope errors: %s", path, idx+1, rep.All()[0].Message)
					}
				}
			}
			// Clean 856 fixtures must pass SSCC-18 Mod-10 and HL DAG validation.
			if strings.Contains(path, "856") && strings.Contains(path, "clean") {
				ic, perr := envelope.Parse(raw)
				if perr != nil {
					t.Errorf("clean 856 %s failed Parse: %v", path, perr)
					return nil
				}
				rep := envelope.ValidateDetailed(ic)
				if envelope.HasErrors(rep.All()) {
					t.Errorf("clean 856 %s failed ValidateDetailed: %s", path, rep.All()[0].Message)
				}
				if len(ic.Groups) > 0 && len(ic.Groups[0].TransactionSets) > 0 {
					ts := &ic.Groups[0].TransactionSets[0]
					_, hlIssues := envelope.BuildHLTree(ts)
					if envelope.HasErrors(hlIssues) {
						t.Errorf("clean 856 %s failed BuildHLTree: %s", path, hlIssues[0].Message)
					}
					for _, seg := range ts.Segments {
						if seg.ID == "MAN" && seg.Elem(1) == "GM" {
							if res := envelope.VerifySSCC18(seg.Elem(2)); !res.Valid {
								t.Errorf("clean 856 %s invalid SSCC %q: want check digit %s got %s", path, seg.Elem(2), res.Expected, res.Got)
							}
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir failed: %v", err)
	}
	if x12Count == 0 || jsonCount == 0 {
		t.Fatalf("expected fixtures in embedded testdata, got x12=%d json=%d", x12Count, jsonCount)
	}
}

func TestNormalizers(t *testing.T) {
	ack1 := "ISA*00*          *00*          *ZZ*TARGET         *ZZ*ACME           *261209*1435*U*00401*000000777*0*P*>~\n" +
		"TA1*000001106*261208*1000*R*020~\n" +
		"GS*FA*TARGET*ACME*20261209*1435*777*X*004010~\n" +
		"ST*997*0001~\n" +
		"AK1*PO*400~\n" +
		"AK2*850*0001~\n" +
		"AK5*A~\n" +
		"AK9*A*1*1*1~\n" +
		"SE*6*0001~\n" +
		"GE*1*777~\n" +
		"IEA*1*000000777~\n"

	multi := ack1 + ack1
	norm, err := NormalizeAckX12(multi)
	if err != nil {
		t.Fatalf("NormalizeAckX12 failed: %v", err)
	}
	if strings.Contains(norm, "261209") || strings.Contains(norm, "20261209") || strings.Contains(norm, "1435") {
		t.Fatalf("wall-clock timestamps were not normalized:\n%s", norm)
	}
	if !strings.Contains(norm, "*260101*0000*U*") || !strings.Contains(norm, "*20260101*0000*777*") {
		t.Fatalf("expected normalized timestamps in ack:\n%s", norm)
	}
	if strings.Count(norm, "TA1*000001106*261208*1000*R*020~") != 2 {
		t.Fatalf("TA1 segment should remain preserved:\n%s", norm)
	}

	rawJSON := []byte(`{"request_id":"req_0123abcdef","parse_time_us":2450,"ok":true,"ack_x12":` +
		`"ISA*00*          *00*          *ZZ*TARGET         *ZZ*ACME           *261209*1435*U*00401*000000777*0*P*>~\nGS*FA*TARGET*ACME*20261209*1435*777*X*004010~\nST*997*0001~\nAK1*PO*1~\nAK2*850*0001~\nAK5*A~\nAK9*A*1*1*1~\nSE*6*0001~\nGE*1*777~\nIEA*1*000000777~\n"` +
		`}`)
	normJSON, err := NormalizeJSONResponse(rawJSON)
	if err != nil {
		t.Fatalf("NormalizeJSONResponse failed: %v", err)
	}
	if !strings.Contains(normJSON, `"request_id": "req_<normalized>"`) || !strings.Contains(normJSON, `"parse_time_us": 0`) {
		t.Fatalf("unexpected normalized JSON:\n%s", normJSON)
	}

	if _, err := NormalizeJSONResponse([]byte(`{"request_id":"bad_id"}`)); err == nil {
		t.Fatalf("expected invalid request_id to fail")
	}
	if _, err := NormalizeAckX12("ISA*BAD~"); err == nil {
		t.Fatalf("expected malformed ack X12 to fail")
	}
}

func TestLiveConformance(t *testing.T) {
	baseURL := strings.TrimSpace(os.Getenv("X12HOOK_E2E_URL"))
	if baseURL == "" {
		t.Skip("set X12HOOK_E2E_URL to run live protocol conformance tests")
	}
	webURL := strings.TrimSpace(os.Getenv("X12HOOK_E2E_WEB_URL"))
	apiKey := strings.TrimSpace(os.Getenv("X12HOOK_API_KEY"))
	profEnv := strings.TrimSpace(os.Getenv("X12HOOK_E2E_PROFILE"))
	var profiles []string
	if profEnv != "" {
		profiles = strings.Split(profEnv, ",")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	rep, err := Run(ctx, Config{
		BaseURL:       baseURL,
		WebURL:        webURL,
		APIKey:        apiKey,
		Profiles:      profiles,
		StrictBilling: apiKey != "",
	})
	if err != nil {
		t.Fatalf("conformance.Run failed: %v", err)
	}
	t.Log("\n" + FormatText(rep))
	if rep.Failed > 0 {
		t.Fatalf("%d conformance case(s) failed", rep.Failed)
	}
}

func TestNIT_CPT_NormalizeAndRunnerChecks(t *testing.T) {
	// BOM-prefixed ack with 6-digit, 7-digit, and 8-digit GS05 times.
	for _, gs05 := range []string{"143509", "1435091", "14350912"} {
		ack := "\xef\xbb\xbfISA*00*          *00*          *ZZ*TARGET         *ZZ*ACME           *261209*1435*U*00401*000000777*0*P*>~\n" +
			"GS*FA*TARGET*ACME*20261209*" + gs05 + "*777*X*004010~\n" +
			"ST*997*0001~\nAK1*PO*400~\nAK2*850*0001~\nAK5*A~\nAK9*A*1*1*1~\nSE*6*0001~\nGE*1*777~\nIEA*1*000000777~\n"
		norm, err := NormalizeAckX12(ack)
		if err != nil {
			t.Fatalf("NormalizeAckX12(GS05=%s) failed: %v", gs05, err)
		}
		if !strings.Contains(norm, "*260101*0000*U*") || !strings.Contains(norm, "*20260101*0000*777*") {
			t.Fatalf("BOM/GS05=%s not normalized:\n%s", gs05, norm)
		}
	}

	// web_discovery_and_budget must fail when server ignores Accept-Encoding: gzip.
	uncompressedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "/openapi.json":
			_, _ = w.Write([]byte(`{"paths":{}}`))
		default:
			_, _ = w.Write([]byte("plain text not gzipped"))
		}
	}))
	defer uncompressedSrv.Close()

	rep, err := Run(context.Background(), Config{
		BaseURL:  uncompressedSrv.URL,
		WebURL:   uncompressedSrv.URL,
		Profiles: []string{"public"},
		Filter:   "web_discovery_and_budget",
	})
	if err != nil {
		t.Fatalf("Run unexpected error: %v", err)
	}
	if rep.Failed != 1 {
		t.Fatalf("expected web_discovery_and_budget to fail on uncompressed body, got %+v", rep)
	}

	// doReq must fail on oversized (>20 MiB) response.
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := strings.Repeat("x", 1024*1024)
		for i := 0; i < 21; i++ {
			_, _ = w.Write([]byte(chunk))
		}
	}))
	defer bigSrv.Close()
	rn := &runner{ctx: context.Background(), client: bigSrv.Client(), ua: "test"}
	if _, _, _, err := rn.doReq(bigSrv.Client(), http.MethodGet, bigSrv.URL, nil, false, nil); err == nil {
		t.Fatalf("expected doReq to reject >20 MiB response")
	}
}
