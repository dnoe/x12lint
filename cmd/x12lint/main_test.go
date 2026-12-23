package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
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

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestNIT_CPT_CLIAndMCPHardening(t *testing.T) {
	// 1. callX12HookAPI catches mid-stream read errors and >20 MiB responses.
	errClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(errReader{err: io.ErrUnexpectedEOF}),
		}, nil
	})}
	var out, errBuf bytes.Buffer
	t.Setenv("X12HOOK_API_KEY", "x12_live_ok")
	if code := callX12HookAPI(errClient, "https://example.invalid/v1/parse", "x12_live_ok", "text/plain", "", []byte("x"), &out, &errBuf); code != 2 {
		t.Fatalf("expected exit 2 on mid-stream EOF, got %d (%s)", code, errBuf.String())
	}

	bigClient := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(io.LimitReader(strings.NewReader(strings.Repeat("a", (20<<20)+10)), (20<<20)+10)),
		}, nil
	})}
	out.Reset()
	errBuf.Reset()
	if code := callX12HookAPI(bigClient, "https://example.invalid/v1/parse", "x12_live_ok", "text/plain", "", []byte("x"), &out, &errBuf); code != 2 || !strings.Contains(errBuf.String(), "exceeds") {
		t.Fatalf("expected exit 2 on >20MiB response, got %d (%s)", code, errBuf.String())
	}

	// 2. cmdCheck: -- separator with leading-dash filename, duplicate '-', multi-file JSON array + missing file.
	dir := t.TempDir()
	dashFile := filepath.Join(dir, "-dash.x12")
	validFile := filepath.Join(dir, "valid.x12")
	if err := os.WriteFile(dashFile, []byte(sampleValid856), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(validFile, []byte(sampleValid856), 0o644); err != nil {
		t.Fatal(err)
	}
	oldWD, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(oldWD) }()

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--json", "--", "-dash.x12"}, strings.NewReader(""), &out, &errBuf, nil); code != 0 {
		t.Fatalf("expected exit 0 on -- -dash.x12, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"issues":[]`) {
		t.Fatalf("expected non-null empty issues array: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "-", "-"}, strings.NewReader(sampleValid856), &out, &errBuf, nil); code != 2 {
		t.Fatalf("expected exit 2 on duplicate stdin '-', got %d", code)
	}

	out.Reset()
	errBuf.Reset()
	missingFile := filepath.Join(dir, "missing.x12")
	if code := run([]string{"check", "--json", validFile, missingFile}, strings.NewReader(""), &out, &errBuf, nil); code != 2 {
		t.Fatalf("expected exit 2 when one file is missing in multi-file --json, got %d", code)
	}
	var reports []map[string]any
	if err := json.Unmarshal(out.Bytes(), &reports); err != nil || len(reports) != 2 {
		t.Fatalf("expected 2-element JSON array for multi-file check, got err=%v out=%s", err, out.String())
	}
	if reports[0]["ok"] != true || reports[1]["ok"] != false {
		t.Fatalf("unexpected multi-file reports: %+v", reports)
	}

	// 3. cmdCheck auto-streams stdin > 20 MiB without failing with 20 MiB limit.
	var bigBuf bytes.Buffer
	const bigTarget = (20 << 20) + 1024
	for bigBuf.Len() < bigTarget {
		bigBuf.WriteString(sampleValid856)
	}
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", "--json", "-"}, bytes.NewReader(bigBuf.Bytes()), &out, &errBuf, nil); code != 0 {
		t.Fatalf("expected >20MiB stdin to auto-stream cleanly, got %d (out=%s err=%s)", code, out.String(), errBuf.String())
	}
	var streamRep map[string]any
	if err := json.Unmarshal(out.Bytes(), &streamRep); err != nil || streamRep["stream"] != true || streamRep["ok"] != true {
		t.Fatalf("expected stream:true ok:true JSON report, got err=%v out=%s", err, out.String())
	}

	// 4. MCP: oversized line survival, Content-Length framing, JSON-RPC -32600, batch, invalid ack, option forwarding, empty payload, multi-interchange delimiters.
	var gotQuery string
	var gotCap string
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery = r.URL.RawQuery
		gotCap = r.Header.Get("X-Spend-Cap-USD")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer apiSrv.Close()
	t.Setenv("X12HOOK_API_URL", apiSrv.URL)

	oversized := `{"jsonrpc":"2.0","id":9,"method":"ping","params":{"pad":"` + strings.Repeat("x", maxMCPMessageBytes+32) + `"}}`
	secondIC := strings.ReplaceAll(strings.ReplaceAll(sampleValid856, "*", "|"), "~", "!")
	reqs := strings.Join([]string{
		oversized,
		`{}`,
		`{"id":1}`,
		`[]`,
		`[{"jsonrpc":"2.0","id":10,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]`,
		`{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"x12_parse_to_json","arguments":{"x12":` + jsonString(sampleValid856) + `,"ack":"998"}}}`,
		`{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"x12_parse_to_json","arguments":{"x12":` + jsonString(sampleValid856) + `,"ack":"997","strict":true,"profile":"walmart","business_in_ack":true,"spend_cap_usd":"25"}}}`,
		`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"x12_generate_from_json","arguments":{"payload":null}}}`,
		`{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"x12_check_envelope","arguments":{"x12":` + jsonString(sampleValid856+secondIC) + `}}}`,
	}, "\n") + "\n"

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mcp"}, strings.NewReader(reqs), &out, &errBuf, apiSrv.Client()); code != 0 {
		t.Fatalf("mcp exited %d: %s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 9 {
		t.Fatalf("expected 9 MCP responses, got %d:\n%s", len(lines), out.String())
	}
	for i, want := range []string{"-32600", "-32600", "-32600", "-32600", `"id":10`, "invalid ack", `"isError":false`, "non-empty JSON object", "interchange_delimiters"} {
		if !strings.Contains(lines[i], want) {
			t.Fatalf("MCP response[%d] missing %q: %s", i, want, lines[i])
		}
	}
	if !strings.Contains(gotQuery, "ack=997") || !strings.Contains(gotQuery, "strict=true") || !strings.Contains(gotQuery, "profile=walmart") || !strings.Contains(gotQuery, "business_in_ack=true") || gotCap != "25" {
		t.Fatalf("unexpected forwarded MCP API params query=%q cap=%q", gotQuery, gotCap)
	}

	// Content-Length framing round-trip.
	clReq := `{"jsonrpc":"2.0","id":20,"method":"ping"}`
	framedIn := fmt.Sprintf("Content-Length: %d\r\n\r\n%s", len(clReq), clReq)
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"mcp"}, strings.NewReader(framedIn), &out, &errBuf, nil); code != 0 {
		t.Fatalf("mcp Content-Length exited %d: %s", code, errBuf.String())
	}
	if !strings.HasPrefix(out.String(), "Content-Length: ") || !strings.Contains(out.String(), `"id":20`) {
		t.Fatalf("unexpected Content-Length MCP response: %q", out.String())
	}
}
