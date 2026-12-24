package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dnoe/x12lint/pkg/envelope"
)

var (
	version = "0.3.11"
	commit  = "dev"
)

const (
	defaultAPIBase     = "https://api.x12hook.dev"
	defaultHTTPTimeout = 30 * time.Second
)

func defaultHTTPClient() *http.Client {
	return &http.Client{Timeout: defaultHTTPTimeout}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr, defaultHTTPClient()))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "x12lint %s (%s)\n", version, commit)
		return 0
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "fmt":
		return cmdFmt(rest, stdin, stdout, stderr)
	case "check":
		return cmdCheck(rest, stdin, stdout, stderr)
	case "tree":
		return cmdTree(rest, stdin, stdout, stderr)
	case "redact":
		return cmdRedact(rest, stdin, stdout, stderr)
	case "parse":
		return cmdParseAPI(rest, stdin, stdout, stderr, client)
	case "generate":
		return cmdGenerateAPI(rest, stdin, stdout, stderr, client)
	case "mcp":
		return cmdMCP(stdin, stdout, stderr, client)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n", sub)
		printUsage(stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `x12lint — Fast ANSI X12 CLI, PII redactor & MCP server

Usage:
  x12lint check [--json] [--stream] [file] Verify ISA framing, trailers, CTT counts, HL DAG, NPIs & CLM balance
  x12lint fmt [--single-line] [-o out]    Format X12 segments (one per line or single-line stream)
  x12lint tree [file]                     Render ASCII 856 HL hierarchy tree & flag orphaned nodes
  x12lint redact [--keep A,B] [-o out]   Scrub PII, contacts, IDs, free text & prices (keep allowlist)
  x12lint parse --api [--ack 997|999]     Translate via api.x12hook.dev ($X12HOOK_API_KEY)
  x12lint generate --api [file.json]      Generate raw X12 from canonical JSON via api.x12hook.dev
  x12lint mcp                             Run JSON-RPC 2.0 Model Context Protocol stdio server
  x12lint --version                       Print version`)
}

const maxInputBytes = 20 << 20

func readStreamLimited(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxInputBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxInputBytes {
		return nil, fmt.Errorf("input exceeds %d MiB limit", maxInputBytes>>20)
	}
	return data, nil
}

func readFileLimited(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxInputBytes {
		return nil, fmt.Errorf("%s exceeds %d MiB limit (%d bytes)", path, maxInputBytes>>20, fi.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readStreamLimited(f)
}

func readInput(args []string, stdin io.Reader) ([]byte, error) {
	if len(args) > 1 {
		return nil, fmt.Errorf("expected at most 1 input file, got %d", len(args))
	}
	if len(args) == 0 || args[0] == "-" {
		return readStreamLimited(stdin)
	}
	return readFileLimited(args[0])
}

func writeOutput(outPath string, data []byte, stdout io.Writer) error {
	if outPath == "" || outPath == "-" {
		_, err := stdout.Write(data)
		return err
	}
	return os.WriteFile(outPath, data, 0o644)
}

func cmdFmt(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fmt", flag.ContinueOnError)
	fs.SetOutput(stderr)
	single := fs.Bool("single-line", false, "emit single-line stream")
	outPath := fs.String("o", "", "output file path")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	formatted, err := envelope.Format(raw, *single)
	if err != nil {
		fmt.Fprintf(stderr, "format error: %v\n", err)
		return 1
	}
	if err := writeOutput(*outPath, formatted, stdout); err != nil {
		fmt.Fprintf(stderr, "write error: %v\n", err)
		return 2
	}
	return 0
}

func cmdCheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "output JSON report")
	streamMode := fs.Bool("stream", false, "use constant-memory O(1)-RAM streaming validator (auto-enabled for files > 20 MiB)")
	maxIssues := fs.Int("max-issues", 1000, "maximum issues retained in streaming mode")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	seenStdin := false
	for _, path := range files {
		if path == "-" {
			if seenStdin {
				fmt.Fprintln(stderr, "usage error: stdin ('-') specified more than once")
				return 2
			}
			seenStdin = true
		}
	}

	multiFile := len(files) > 1
	var jsonReports []map[string]any
	exitCode := 0

	emitJSON := func(obj map[string]any) {
		if multiFile {
			jsonReports = append(jsonReports, obj)
			return
		}
		_ = json.NewEncoder(stdout).Encode(obj)
	}

	runStream := func(path string, r io.Reader) {
		rep, err := envelope.StreamValidate(r, envelope.StreamOptions{MaxIssues: *maxIssues})
		if err != nil {
			if *jsonOut {
				emitJSON(map[string]any{
					"file":   path,
					"stream": true,
					"ok":     false,
					"error":  err.Error(),
					"issues": []envelope.Issue{},
				})
			} else {
				fmt.Fprintf(stderr, "ERROR (%s): %v\n", path, err)
			}
			exitCode = 1
			return
		}
		issues := rep.Issues
		if issues == nil {
			issues = []envelope.Issue{}
		}
		hasErr := rep.TotalErrors > 0
		if *jsonOut {
			emitJSON(map[string]any{
				"file":           path,
				"stream":         true,
				"ok":             !hasErr,
				"delimiters":     rep.Delimiters,
				"bytes":          rep.Bytes,
				"interchanges":   rep.Interchanges,
				"groups":         rep.Groups,
				"sets":           rep.Sets,
				"segments":       rep.Segments,
				"claims":         rep.Claims,
				"service_lines":  rep.ServiceLines,
				"npis_checked":   rep.NPIsChecked,
				"total_errors":   rep.TotalErrors,
				"total_warnings": rep.TotalWarnings,
				"truncated":      rep.Truncated,
				"issues":         issues,
			})
		} else {
			if multiFile {
				fmt.Fprintf(stdout, "==> %s <==\n", path)
			}
			fmt.Fprintf(stdout, "ISA elem=%q comp=%q seg=%q interchanges=%d groups=%d sets=%d segments=%d claims=%d lines=%d npis=%d bytes=%d\n",
				rep.Delimiters.ElementStr, rep.Delimiters.CompStr, rep.Delimiters.SegStr,
				rep.Interchanges, rep.Groups, rep.Sets, rep.Segments, rep.Claims, rep.ServiceLines, rep.NPIsChecked, rep.Bytes)
			if rep.TotalErrors == 0 && rep.TotalWarnings == 0 {
				fmt.Fprintln(stdout, "OK: streaming envelope, trailer, HL, NPI, and CLM/SV balance checks passed")
			} else {
				for _, iss := range issues {
					fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(iss.Severity), iss.Code, iss.Message)
				}
				if rep.Truncated {
					fmt.Fprintf(stdout, "... truncated (%d total errors, %d total warnings)\n", rep.TotalErrors, rep.TotalWarnings)
				}
			}
		}
		if hasErr && exitCode == 0 {
			exitCode = 1
		}
	}

	for _, path := range files {
		useStream := *streamMode
		var preloaded []byte
		var openFile *os.File

		if path == "-" {
			if !useStream {
				buf, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
				if err != nil {
					if *jsonOut {
						emitJSON(map[string]any{"file": path, "ok": false, "error": err.Error(), "issues": []envelope.Issue{}})
						exitCode = 2
						continue
					}
					fmt.Fprintf(stderr, "read error: %v\n", err)
					return 2
				}
				if len(buf) > maxInputBytes {
					useStream = true
					runStream(path, io.MultiReader(bytes.NewReader(buf), stdin))
					continue
				}
				preloaded = buf
			} else {
				runStream(path, stdin)
				continue
			}
		} else {
			fi, err := os.Stat(path)
			if err != nil {
				if *jsonOut {
					emitJSON(map[string]any{"file": path, "ok": false, "error": err.Error(), "issues": []envelope.Issue{}})
					exitCode = 2
					continue
				}
				fmt.Fprintf(stderr, "read error: %v\n", err)
				return 2
			}
			if !useStream && fi.Mode().IsRegular() && fi.Size() > maxInputBytes {
				useStream = true
			}
			openFile, err = os.Open(path)
			if err != nil {
				if *jsonOut {
					emitJSON(map[string]any{"file": path, "ok": false, "error": err.Error(), "issues": []envelope.Issue{}})
					exitCode = 2
					continue
				}
				fmt.Fprintf(stderr, "read error: %v\n", err)
				return 2
			}
			if useStream {
				runStream(path, openFile)
				_ = openFile.Close()
				continue
			}
			if !fi.Mode().IsRegular() {
				// FIFOs, process substitutions, pipes report size 0: buffer up to limit+1 and auto-stream if larger.
				buf, rerr := io.ReadAll(io.LimitReader(openFile, maxInputBytes+1))
				if rerr != nil {
					_ = openFile.Close()
					if *jsonOut {
						emitJSON(map[string]any{"file": path, "ok": false, "error": rerr.Error(), "issues": []envelope.Issue{}})
						exitCode = 2
						continue
					}
					fmt.Fprintf(stderr, "read error: %v\n", rerr)
					return 2
				}
				if len(buf) > maxInputBytes {
					runStream(path, io.MultiReader(bytes.NewReader(buf), openFile))
					_ = openFile.Close()
					continue
				}
				preloaded = buf
				_ = openFile.Close()
			} else {
				buf, rerr := readStreamLimited(openFile)
				_ = openFile.Close()
				if rerr != nil {
					if *jsonOut {
						emitJSON(map[string]any{"file": path, "ok": false, "error": rerr.Error(), "issues": []envelope.Issue{}})
						exitCode = 2
						continue
					}
					fmt.Fprintf(stderr, "read error: %v\n", rerr)
					return 2
				}
				preloaded = buf
			}
		}

		ics, err := envelope.ParseAll(preloaded)
		if err != nil {
			if *jsonOut {
				emitJSON(map[string]any{
					"file":   path,
					"ok":     false,
					"error":  err.Error(),
					"issues": []envelope.Issue{},
				})
			} else {
				fmt.Fprintf(stderr, "ERROR (%s): %v\n", path, err)
			}
			if exitCode == 0 {
				exitCode = 1
			}
			continue
		}
		issues := []envelope.Issue{}
		totalGroups := 0
		totalBytes := 0
		for _, ic := range ics {
			issues = append(issues, envelope.Validate(ic)...)
			totalGroups += len(ic.Groups)
			totalBytes += ic.ByteLen
		}
		hasErr := envelope.HasErrors(issues)
		if *jsonOut {
			repObj := map[string]any{
				"file":         path,
				"ok":           !hasErr,
				"delimiters":   ics[0].Delimiters,
				"interchanges": len(ics),
				"groups":       totalGroups,
				"issues":       issues,
			}
			if len(ics) > 1 {
				delimsList := make([]envelope.Delimiters, len(ics))
				for i, ic := range ics {
					delimsList[i] = ic.Delimiters
				}
				repObj["interchange_delimiters"] = delimsList
			}
			emitJSON(repObj)
		} else {
			if multiFile {
				fmt.Fprintf(stdout, "==> %s <==\n", path)
			}
			fmt.Fprintf(stdout, "ISA elem=%q comp=%q seg=%q interchanges=%d groups=%d bytes=%d\n",
				ics[0].Delimiters.ElementStr, ics[0].Delimiters.CompStr, ics[0].Delimiters.SegStr, len(ics), totalGroups, totalBytes)
			if len(issues) == 0 {
				fmt.Fprintln(stdout, "OK: all envelope, trailer, CTT, HL, and SSCC-18 checks passed")
			} else {
				for _, iss := range issues {
					fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(iss.Severity), iss.Code, iss.Message)
				}
			}
		}
		if hasErr && exitCode == 0 {
			exitCode = 1
		}
	}
	if *jsonOut && multiFile {
		if jsonReports == nil {
			jsonReports = []map[string]any{}
		}
		_ = json.NewEncoder(stdout).Encode(jsonReports)
	}
	return exitCode
}

func cmdTree(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tree", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	files := fs.Args()
	if len(files) == 0 {
		files = []string{"-"}
	}
	hasErr := false
	for _, path := range files {
		var raw []byte
		var err error
		if path == "-" {
			raw, err = readStreamLimited(stdin)
		} else {
			raw, err = readFileLimited(path)
		}
		if err != nil {
			fmt.Fprintf(stderr, "read error: %v\n", err)
			return 2
		}
		ics, err := envelope.ParseAll(raw)
		if err != nil {
			fmt.Fprintf(stderr, "parse error (%s): %v\n", path, err)
			hasErr = true
			continue
		}
		if len(files) > 1 {
			fmt.Fprintf(stdout, "==> %s <==\n", path)
		}
		for _, ic := range ics {
			for _, g := range ic.Groups {
				for i := range g.TransactionSets {
					ts := &g.TransactionSets[i]
					tree, issues := envelope.BuildHLTree(ts)
					fmt.Fprintf(stdout, "=== ST*%s*%s (%d bytes) ===\n", ts.ST01, ts.ST02, ts.ByteLen)
					fmt.Fprintln(stdout, envelope.RenderHLTreeASCII(ts, tree))
					for _, iss := range issues {
						fmt.Fprintf(stdout, "[%s] %s: %s\n", strings.ToUpper(iss.Severity), iss.Code, iss.Message)
						if iss.Severity == "error" {
							hasErr = true
						}
					}
				}
			}
		}
	}
	if hasErr {
		return 1
	}
	return 0
}

func parseKeepList(list []string) map[string]bool {
	if len(list) == 0 {
		return nil
	}
	m := make(map[string]bool, len(list))
	for _, s := range list {
		for _, part := range strings.Split(s, ",") {
			if p := strings.ToUpper(strings.TrimSpace(part)); p != "" {
				m[p] = true
			}
		}
	}
	return m
}

func cmdRedact(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outPath := fs.String("o", "", "output file path")
	keep := fs.String("keep", "", "comma-separated segment IDs to preserve unredacted")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	redacted, err := envelope.RedactWithOptions(raw, envelope.RedactOptions{
		KeepSegments: parseKeepList([]string{*keep}),
	})
	if err != nil {
		fmt.Fprintf(stderr, "redact error: %v\n", err)
		return 1
	}
	if err := writeOutput(*outPath, redacted, stdout); err != nil {
		fmt.Fprintf(stderr, "write error: %v\n", err)
		return 2
	}
	return 0
}

func apiEndpoint(override string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimRight(strings.TrimSpace(override), "/")
	}
	if v := strings.TrimSpace(os.Getenv("X12HOOK_API_URL")); v != "" {
		return strings.TrimRight(v, "/")
	}
	return defaultAPIBase
}

func cmdParseAPI(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("parse", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "call hosted x12hook translation API")
	ack := fs.String("ack", "", "synthesize ack: 997 or 999")
	strict := fs.Bool("strict", false, "enable strict mode")
	profile := fs.String("profile", "", "retailer strictness profile (walmart, target, amazon, homedepot)")
	businessInAck := fs.Bool("business-in-ack", false, "include business validation errors in 997/999 ack")
	endpoint := fs.String("endpoint", "", "API base URL override")
	spendCap := fs.String("spend-cap", "", "optional X-Spend-Cap-USD header")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*useAPI {
		fmt.Fprintln(stderr, "parse requires --api (use 'x12lint check' or 'x12lint tree' for offline inspection)")
		return 2
	}
	apiKey := strings.TrimSpace(os.Getenv("X12HOOK_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(stderr, "X12HOOK_API_KEY is not set. Get a free 100-set/mo sandbox key at https://x12hook.dev")
		return 3
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}

	u := apiEndpoint(*endpoint) + "/v1/parse"
	q := url.Values{}
	if *ack != "" {
		q.Set("ack", *ack)
	}
	if *strict {
		q.Set("strict", "true")
	}
	if strings.TrimSpace(*profile) != "" {
		q.Set("profile", strings.TrimSpace(*profile))
	}
	if *businessInAck {
		q.Set("business_in_ack", "true")
	}
	if encoded := q.Encode(); encoded != "" {
		u += "?" + encoded
	}
	return callX12HookAPI(client, u, apiKey, "text/plain; charset=utf-8", *spendCap, raw, stdout, stderr)
}

func cmdGenerateAPI(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	useAPI := fs.Bool("api", false, "call hosted x12hook generation API")
	profile := fs.String("profile", "", "retailer strictness profile (walmart, target, amazon, homedepot)")
	endpoint := fs.String("endpoint", "", "API base URL override")
	spendCap := fs.String("spend-cap", "", "optional X-Spend-Cap-USD header")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*useAPI {
		fmt.Fprintln(stderr, "generate requires --api")
		return 2
	}
	apiKey := strings.TrimSpace(os.Getenv("X12HOOK_API_KEY"))
	if apiKey == "" {
		fmt.Fprintln(stderr, "X12HOOK_API_KEY is not set. Get a free 100-set/mo sandbox key at https://x12hook.dev")
		return 3
	}
	raw, err := readInput(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "read error: %v\n", err)
		return 2
	}
	u := apiEndpoint(*endpoint) + "/v1/generate"
	if strings.TrimSpace(*profile) != "" {
		u += "?profile=" + url.QueryEscape(strings.TrimSpace(*profile))
	}
	return callX12HookAPI(client, u, apiKey, "application/json", *spendCap, raw, stdout, stderr)
}

func callX12HookAPI(client *http.Client, targetURL, apiKey, contentType, spendCap string, body []byte, stdout, stderr io.Writer) int {
	if client == nil {
		client = defaultHTTPClient()
	}
	req, err := http.NewRequest(http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		fmt.Fprintf(stderr, "request build error: %v\n", err)
		return 2
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "x12lint/"+version)
	if spendCap != "" {
		req.Header.Set("X-Spend-Cap-USD", spendCap)
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "API error: %v\n", err)
		return 2
	}
	const maxAPIResponseBytes = 20 << 20
	defer resp.Body.Close()
	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if readErr != nil {
		fmt.Fprintf(stderr, "response read error: %v\n", readErr)
		return 2
	}
	if len(respBody) > maxAPIResponseBytes {
		fmt.Fprintf(stderr, "response exceeds %d MiB limit\n", maxAPIResponseBytes>>20)
		return 2
	}

	switch resp.StatusCode {
	case http.StatusOK:
		_, _ = stdout.Write(respBody)
		if len(respBody) > 0 && respBody[len(respBody)-1] != '\n' {
			_, _ = stdout.Write([]byte{'\n'})
		}
		return 0
	case http.StatusUnauthorized, http.StatusTooManyRequests:
		fmt.Fprintf(stderr, "HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(respBody)))
		return 3
	case http.StatusUnprocessableEntity:
		fmt.Fprintf(stderr, "HTTP 422: %s\n", strings.TrimSpace(string(respBody)))
		if bytes.Contains(respBody, []byte("ERR_HIPAA_PROHIBITED")) {
			return 2
		}
		return 1
	default:
		fmt.Fprintf(stderr, "HTTP %d: %s\n", resp.StatusCode, strings.TrimSpace(string(respBody)))
		return 1
	}
}

// --- Pure stdlib JSON-RPC 2.0 MCP Server ---

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

const maxMCPMessageBytes = 32 << 20

func readMCPMessage(r *bufio.Reader) (payload []byte, framed bool, tooLarge bool, err error) {
	for {
		line, isPrefix, rerr := r.ReadLine()
		if rerr != nil {
			if errors.Is(rerr, io.EOF) && len(line) == 0 {
				return nil, false, false, io.EOF
			}
			return nil, false, false, rerr
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 && !isPrefix {
			continue
		}
		// Detect Content-Length header framing (LSP / MCP stdio variant).
		lower := bytes.ToLower(trimmed)
		if !isPrefix && bytes.HasPrefix(lower, []byte("content-length:")) {
			clStr := strings.TrimSpace(string(trimmed[len("content-length:"):]))
			cl, convErr := strconv.ParseInt(clStr, 10, 64)
			if convErr != nil || cl < 0 {
				// Drain remaining headers until blank line.
				for {
					hdr, hPrefix, herr := r.ReadLine()
					if herr != nil {
						return nil, true, false, herr
					}
					if !hPrefix && len(bytes.TrimSpace(hdr)) == 0 {
						break
					}
				}
				return nil, true, false, errors.New("invalid Content-Length header")
			}
			for {
				hdr, hPrefix, herr := r.ReadLine()
				if herr != nil {
					return nil, true, false, herr
				}
				if !hPrefix && len(bytes.TrimSpace(hdr)) == 0 {
					break
				}
			}
			if cl > maxMCPMessageBytes {
				if _, cerr := io.CopyN(io.Discard, r, cl); cerr != nil {
					return nil, true, true, cerr
				}
				return nil, true, true, nil
			}
			buf := make([]byte, cl)
			if _, rfullErr := io.ReadFull(r, buf); rfullErr != nil {
				return nil, true, false, rfullErr
			}
			return bytes.TrimSpace(buf), true, false, nil
		}

		// NDJSON line framing: accumulate until !isPrefix without killing the server on oversized lines.
		var buf bytes.Buffer
		oversized := false
		buf.Write(line)
		if buf.Len() > maxMCPMessageBytes {
			oversized = true
			buf.Reset()
		}
		for isPrefix {
			chunk, more, cerr := r.ReadLine()
			if cerr != nil {
				if errors.Is(cerr, io.EOF) {
					if oversized {
						return nil, false, true, nil
					}
					return bytes.TrimSpace(buf.Bytes()), false, false, nil
				}
				return nil, false, oversized, cerr
			}
			if !oversized {
				if buf.Len()+len(chunk) > maxMCPMessageBytes {
					oversized = true
					buf.Reset()
				} else {
					buf.Write(chunk)
				}
			}
			isPrefix = more
		}
		if oversized {
			return nil, false, true, nil
		}
		return bytes.TrimSpace(buf.Bytes()), false, false, nil
	}
}

func writeMCPMessage(w io.Writer, payload []byte, framed bool) {
	if framed {
		fmt.Fprintf(w, "Content-Length: %d\r\n\r\n", len(payload))
		_, _ = w.Write(payload)
		return
	}
	_, _ = w.Write(payload)
	_, _ = w.Write([]byte{'\n'})
}

func processMCPItem(raw json.RawMessage, client *http.Client) *rpcResponse {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32600, Message: "invalid request"},
		}
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "parse error"},
		}
	}
	var req rpcRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32600, Message: "invalid request"},
		}
	}
	rawID, hasID := fields["id"]
	errID := json.RawMessage("null")
	if hasID && len(bytes.TrimSpace(rawID)) > 0 {
		errID = rawID
	}
	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		return &rpcResponse{
			JSONRPC: "2.0",
			ID:      errID,
			Error:   &rpcError{Code: -32600, Message: "invalid request"},
		}
	}
	if req.Method == "notifications/initialized" || !hasID || len(bytes.TrimSpace(rawID)) == 0 {
		return nil
	}
	resp := handleMCPRequest(req, client)
	return &resp
}

func cmdMCP(stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	if client == nil {
		client = defaultHTTPClient()
	}
	reader := bufio.NewReaderSize(stdin, 64*1024)

	for {
		msg, framed, tooLarge, err := readMCPMessage(reader)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return 0
			}
			if errors.Is(err, io.ErrUnexpectedEOF) {
				fmt.Fprintf(stderr, "mcp stdin error: %v\n", err)
				return 2
			}
			b, _ := json.Marshal(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: err.Error()},
			})
			writeMCPMessage(stdout, b, framed)
			continue
		}
		if tooLarge {
			b, _ := json.Marshal(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32600, Message: "request exceeds maximum size"},
			})
			writeMCPMessage(stdout, b, framed)
			continue
		}
		if len(msg) == 0 {
			continue
		}
		if !json.Valid(msg) {
			b, _ := json.Marshal(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			})
			writeMCPMessage(stdout, b, framed)
			continue
		}
		if msg[0] == '[' {
			var batch []json.RawMessage
			if err := json.Unmarshal(msg, &batch); err != nil || len(batch) == 0 {
				b, _ := json.Marshal(rpcResponse{
					JSONRPC: "2.0",
					ID:      json.RawMessage("null"),
					Error:   &rpcError{Code: -32600, Message: "invalid request"},
				})
				writeMCPMessage(stdout, b, framed)
				continue
			}
			var resps []rpcResponse
			for _, item := range batch {
				if r := processMCPItem(item, client); r != nil {
					resps = append(resps, *r)
				}
			}
			if len(resps) > 0 {
				b, _ := json.Marshal(resps)
				writeMCPMessage(stdout, b, framed)
			}
			continue
		}
		if r := processMCPItem(msg, client); r != nil {
			b, _ := json.Marshal(*r)
			writeMCPMessage(stdout, b, framed)
		}
	}
}

func handleMCPRequest(req rpcRequest, client *http.Client) rpcResponse {
	switch req.Method {
	case "ping":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  map[string]any{},
		}
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "x12lint",
					"version": version,
				},
			},
		}
	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": []map[string]any{
					{
						"name":        "x12_check_envelope",
						"description": "Offline check of X12 ISA framing, trailers (SE01/GE01/IEA01), CTT counts, 856 HL DAG hierarchy, and GS1 SSCC-18 Mod-10 check digits.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"x12": map[string]any{"type": "string", "description": "Raw X12 payload"},
							},
							"required": []string{"x12"},
						},
					},
					{
						"name":        "x12_redact_fixture",
						"description": "Offline PII, partner ID, contact, free-text, and price scrubber preserving exact byte offsets and trailer counts.",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"x12":  map[string]any{"type": "string", "description": "Raw X12 payload"},
								"keep": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional segment IDs to leave unredacted"},
							},
							"required": []string{"x12"},
						},
					},
					{
						"name":        "x12_parse_to_json",
						"description": "Calls api.x12hook.dev/v1/parse using $X12HOOK_API_KEY to return domain-normalized JSON and optional 997/999 Ack. Free sandbox key at https://x12hook.dev (hosted X12 API, webhooks & 997/999 Acks without Orderful/SPS minimums).",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"x12":             map[string]any{"type": "string", "description": "Raw X12 payload"},
								"ack":             map[string]any{"type": "string", "description": "Optional ack format: 997 or 999"},
								"strict":          map[string]any{"type": "boolean", "description": "Optional strict syntax validation mode"},
								"profile":         map[string]any{"type": "string", "description": "Optional retailer profile (walmart, target, amazon, homedepot)"},
								"business_in_ack": map[string]any{"type": "boolean", "description": "Optional flag to include business errors in 997/999 ack"},
								"spend_cap_usd":   map[string]any{"type": "string", "description": "Optional X-Spend-Cap-USD header"},
							},
							"required": []string{"x12"},
						},
					},
					{
						"name":        "x12_generate_from_json",
						"description": "Calls api.x12hook.dev/v1/generate using $X12HOOK_API_KEY to serialize canonical JSON into deterministic raw X12. Free sandbox key at https://x12hook.dev (hosted X12 API, webhooks & 997/999 Acks without Orderful/SPS minimums).",
						"inputSchema": map[string]any{
							"type": "object",
							"properties": map[string]any{
								"payload":       map[string]any{"type": "object", "description": "Canonical JSON generate request"},
								"spend_cap_usd": map[string]any{"type": "string", "description": "Optional X-Spend-Cap-USD header"},
							},
							"required": []string{"payload"},
						},
					},
				},
			},
		}
	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid params"}}
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result:  dispatchMCPTool(params.Name, params.Arguments, client),
		}
	default:
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Error:   &rpcError{Code: -32601, Message: "method not found"},
		}
	}
}

func mcpTextResult(text string, isErr bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{
			{"type": "text", "text": text},
		},
		"isError": isErr,
	}
}

func dispatchMCPTool(name string, rawArgs json.RawMessage, client *http.Client) map[string]any {
	switch name {
	case "x12_check_envelope":
		var args struct {
			X12 string `json:"x12"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return mcpTextResult("invalid arguments: "+err.Error(), true)
		}
		ics, err := envelope.ParseAll([]byte(args.X12))
		if err != nil {
			return mcpTextResult(fmt.Sprintf(`{"ok":false,"error":%q}`, err.Error()), true)
		}
		issues := []envelope.Issue{}
		totalGroups := 0
		for _, ic := range ics {
			totalGroups += len(ic.Groups)
			issues = append(issues, envelope.Validate(ic)...)
		}
		res := map[string]any{
			"ok":           !envelope.HasErrors(issues),
			"interchanges": len(ics),
			"delimiters":   ics[0].Delimiters,
			"groups":       totalGroups,
			"issues":       issues,
		}
		if len(ics) > 1 {
			delimsList := make([]envelope.Delimiters, len(ics))
			for i, ic := range ics {
				delimsList[i] = ic.Delimiters
			}
			res["interchange_delimiters"] = delimsList
		}
		out, _ := json.MarshalIndent(res, "", "  ")
		return mcpTextResult(string(out), envelope.HasErrors(issues))

	case "x12_redact_fixture":
		var args struct {
			X12  string   `json:"x12"`
			Keep []string `json:"keep"`
		}
		if err := json.Unmarshal(rawArgs, &args); err != nil {
			return mcpTextResult("invalid arguments: "+err.Error(), true)
		}
		redacted, err := envelope.RedactWithOptions([]byte(args.X12), envelope.RedactOptions{
			KeepSegments: parseKeepList(args.Keep),
		})
		if err != nil {
			return mcpTextResult("redact error: "+err.Error(), true)
		}
		return mcpTextResult(string(redacted), false)

	case "x12_parse_to_json", "x12_generate_from_json":
		apiKey := strings.TrimSpace(os.Getenv("X12HOOK_API_KEY"))
		if apiKey == "" {
			return mcpTextResult("X12HOOK_API_KEY is not set. Grab a free 100-set/mo sandbox API key at https://x12hook.dev and export X12HOOK_API_KEY before calling "+name+".", true)
		}
		var targetPath string
		var ctype string
		var spendCap string
		var body []byte
		if name == "x12_parse_to_json" {
			var args struct {
				X12           string `json:"x12"`
				Ack           string `json:"ack"`
				Strict        bool   `json:"strict"`
				Profile       string `json:"profile"`
				BusinessInAck bool   `json:"business_in_ack"`
				SpendCapUSD   string `json:"spend_cap_usd"`
			}
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				return mcpTextResult("invalid arguments: "+err.Error(), true)
			}
			ackVal := strings.TrimSpace(args.Ack)
			if ackVal != "" && ackVal != "997" && ackVal != "999" {
				return mcpTextResult(fmt.Sprintf("invalid ack value %q (must be \"997\" or \"999\")", ackVal), true)
			}
			targetPath = "/v1/parse"
			q := url.Values{}
			if ackVal != "" {
				q.Set("ack", ackVal)
			}
			if args.Strict {
				q.Set("strict", "true")
			}
			if p := strings.TrimSpace(args.Profile); p != "" {
				q.Set("profile", p)
			}
			if args.BusinessInAck {
				q.Set("business_in_ack", "true")
			}
			if encQ := q.Encode(); encQ != "" {
				targetPath += "?" + encQ
			}
			spendCap = strings.TrimSpace(args.SpendCapUSD)
			ctype = "text/plain; charset=utf-8"
			body = []byte(args.X12)
		} else {
			var args struct {
				Payload     json.RawMessage `json:"payload"`
				SpendCapUSD string          `json:"spend_cap_usd"`
			}
			if err := json.Unmarshal(rawArgs, &args); err != nil {
				return mcpTextResult("invalid arguments: "+err.Error(), true)
			}
			trimmedPayload := bytes.TrimSpace(args.Payload)
			if len(trimmedPayload) == 0 || bytes.Equal(trimmedPayload, []byte("null")) || trimmedPayload[0] != '{' {
				return mcpTextResult("invalid arguments: payload must be a non-empty JSON object", true)
			}
			spendCap = strings.TrimSpace(args.SpendCapUSD)
			targetPath = "/v1/generate"
			ctype = "application/json"
			body = trimmedPayload
		}
		var outBuf, errBuf bytes.Buffer
		code := callX12HookAPI(client, apiEndpoint("")+targetPath, apiKey, ctype, spendCap, body, &outBuf, &errBuf)
		if code != 0 {
			return mcpTextResult(errBuf.String(), true)
		}
		return mcpTextResult(outBuf.String(), false)

	default:
		return mcpTextResult("unknown tool: "+name, true)
	}
}
