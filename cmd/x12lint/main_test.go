package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const sampleValid856 = "ISA*00*          *00*          *ZZ*ACMESUPPLIER   *01*006949550      *261208*2145*U*00401*000000842*0*P*>~" +
	"GS*SH*ACMESUPPLIER*006949550*20261208*2145*842*X*004010~" +
	"ST*856*0001~" +
	"BSN*00*ASN-90412*20261208*2145*0001~" +
	"HL*1**S~" +
	"HL*2*1*O~" +
	"PRF*PO-4491820***20261201~" +
	"HL*3*2*T~" +
	"MAN*GM*000012345600000018~" +
	"HL*4*3*P~" +
	"HL*5*4*I~" +
	"CTT*5~" +
	"SE*11*0001~" +
	"GE*1*842~" +
	"IEA*1*000000842~"

func TestCLICheckTreeFmtRedact(t *testing.T) {
	dir := t.TempDir()
	validPath := filepath.Join(dir, "valid.x12")
	if err := os.WriteFile(validPath, []byte(sampleValid856), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := run([]string{"check", validPath}, strings.NewReader(""), &out, &errBuf, nil); code != 0 {
		t.Fatalf("expected exit 0, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "OK:") {
		t.Fatalf("unexpected check output: %s", out.String())
	}

	// Broken check -> exit 1
	broken := strings.Replace(sampleValid856, "HL*4*3*P~", "HL*4*99*P~", 1)
	brokenPath := filepath.Join(dir, "broken.x12")
	_ = os.WriteFile(brokenPath, []byte(broken), 0o644)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", brokenPath}, strings.NewReader(""), &out, &errBuf, nil); code != 1 {
		t.Fatalf("expected exit 1 on broken file, got %d", code)
	}

	// Tree -> exit 1 on orphan
	out.Reset()
	if code := run([]string{"tree", brokenPath}, strings.NewReader(""), &out, &errBuf, nil); code != 1 || !strings.Contains(out.String(), "ORPHANED SUBTREE") {
		t.Fatalf("unexpected tree exit=%d out=%s", code, out.String())
	}

	// Fmt & Redact
	out.Reset()
	if code := run([]string{"fmt", validPath}, strings.NewReader(""), &out, &errBuf, nil); code != 0 || !strings.Contains(out.String(), "~\nGS*") {
		t.Fatalf("fmt failed: code=%d", code)
	}
	redactedPath := filepath.Join(dir, "redacted.x12")
	if code := run([]string{"redact", "-o", redactedPath, validPath}, strings.NewReader(""), &out, &errBuf, nil); code != 0 {
		t.Fatalf("redact failed: code=%d", code)
	}
	// Redact with --keep preserves MAN
	out.Reset()
	if code := run([]string{"redact", "--keep", "ISA,GS", validPath}, strings.NewReader(""), &out, &errBuf, nil); code != 0 || !strings.Contains(out.String(), "ACMESUPPLIER") {
		t.Fatalf("redact --keep failed: code=%d out=%s", code, out.String())
	}
}

func TestCLIParseAPICodes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer x12_live_ok":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ok":true}`))
		case "Bearer x12_live_cap":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error_code":"ERR_SPEND_CAP_REACHED"}`))
		case "Bearer x12_live_hipaa":
			w.WriteHeader(http.StatusUnprocessableEntity)
			_, _ = w.Write([]byte(`{"error_code":"ERR_HIPAA_PROHIBITED"}`))
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	t.Setenv("X12HOOK_API_KEY", "")
	if code := run([]string{"parse", "--api", "--endpoint", srv.URL}, strings.NewReader(sampleValid856), &out, &errBuf, srv.Client()); code != 3 {
		t.Fatalf("expected exit 3 without key, got %d", code)
	}

	t.Setenv("X12HOOK_API_KEY", "x12_live_ok")
	out.Reset()
	if code := run([]string{"parse", "--api", "--endpoint", srv.URL}, strings.NewReader(sampleValid856), &out, &errBuf, srv.Client()); code != 0 {
		t.Fatalf("expected exit 0 on ok API call, got %d", code)
	}

	t.Setenv("X12HOOK_API_KEY", "x12_live_cap")
	errBuf.Reset()
	if code := run([]string{"parse", "--api", "--endpoint", srv.URL}, strings.NewReader(sampleValid856), &out, &errBuf, srv.Client()); code != 3 {
		t.Fatalf("expected exit 3 on 429 spend cap, got %d", code)
	}

	t.Setenv("X12HOOK_API_KEY", "x12_live_hipaa")
	errBuf.Reset()
	if code := run([]string{"parse", "--api", "--endpoint", srv.URL}, strings.NewReader(sampleValid856), &out, &errBuf, srv.Client()); code != 2 {
		t.Fatalf("expected exit 2 on HIPAA 422, got %d", code)
	}
}

func TestMCPStdioServer(t *testing.T) {
	t.Setenv("X12HOOK_API_KEY", "")
	reqs := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"x12_check_envelope","arguments":{"x12":` + jsonString(sampleValid856) + `}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"x12_parse_to_json","arguments":{"x12":` + jsonString(sampleValid856) + `}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"ping"}`,
		`{invalid_json`,
	}, "\n") + "\n"

	var out, errBuf bytes.Buffer
	code := run([]string{"mcp"}, strings.NewReader(reqs), &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("mcp exited %d: %s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 JSON-RPC responses, got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[2], `"ok": true`) && !strings.Contains(lines[2], `\"ok\": true`) {
		t.Fatalf("expected ok:true from x12_check_envelope: %s", lines[2])
	}
	if !strings.Contains(lines[3], "https://x12hook.dev") {
		t.Fatalf("expected sandbox key prompt with x12hook.dev: %s", lines[3])
	}
	if !strings.Contains(lines[4], `"id":5`) || !strings.Contains(lines[4], `"result":{}`) {
		t.Fatalf("expected ping empty result response, got: %s", lines[4])
	}
	if !strings.Contains(lines[5], `"id":null`) || !strings.Contains(lines[5], `-32700`) {
		t.Fatalf("expected parse error with id:null and -32700, got: %s", lines[5])
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestDefaultHTTPClientAndQueryEncoding(t *testing.T) {
	c := defaultHTTPClient()
	if c.Timeout != 30*time.Second {
		t.Fatalf("expected 30s default timeout, got %v", c.Timeout)
	}

	var gotRawQuery string
	var gotAck string
	var gotStrict string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRawQuery = r.URL.RawQuery
		gotAck = r.URL.Query().Get("ack")
		gotStrict = r.URL.Query().Get("strict")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	t.Setenv("X12HOOK_API_KEY", "x12_live_ok")
	var out, errBuf bytes.Buffer
	code := run([]string{"parse", "--api", "--endpoint", srv.URL, "--ack", "997&inject=1", "--strict"}, strings.NewReader(sampleValid856), &out, &errBuf, srv.Client())
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (%s)", code, errBuf.String())
	}
	if gotAck != "997&inject=1" || gotStrict != "true" {
		t.Fatalf("unexpected decoded query ack=%q strict=%q (raw=%q)", gotAck, gotStrict, gotRawQuery)
	}
	if strings.Contains(gotRawQuery, "&inject=") {
		t.Fatalf("ack parameter was not URL-encoded: %q", gotRawQuery)
	}
}
