package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/dnoe/x12lint/conformance"
)

var (
	version = "0.3.12"
	commit  = "dev"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func run(args []string) int {
	fs := flag.NewFlagSet("x12conform", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	baseURL := fs.String("base-url", envOr("X12HOOK_BASE_URL", "https://api.x12hook.dev"), "Target x12hook API base URL")
	webURL := fs.String("web-url", envOr("X12HOOK_WEB_URL", ""), "Target web docs base URL (defaults to https://x12hook.dev for api.x12hook.dev, else --base-url)")
	apiKey := fs.String("api-key", envOr("X12HOOK_API_KEY", ""), "Optional x12hook API key (x12_test_... or x12_live_...)")
	profileStr := fs.String("profile", "", "Comma-separated profiles: public,hipaa,ack,negative,parse,generate,roundtrip,zero-cost,all (default: all if --api-key set, else public)")
	filter := fs.String("filter", "", "Case-insensitive substring filter on test case names")
	requireAuth := fs.Bool("require-auth", false, "Fail instead of skipping if authenticated profiles are requested without --api-key")
	strictBilling := fs.Bool("strict-billing", false, "Verify GET /v1/usage delta matches total billed units across the run")
	pacingMs := fs.Int("pacing-ms", 0, "Optional delay in milliseconds between HTTP test requests")
	format := fs.String("format", "text", "Output format: text or json")
	updateGolden := fs.Bool("update-golden", false, "Rewrite golden files under --testdata-dir (loopback targets only unless --allow-remote-update)")
	allowRemoteUpdate := fs.Bool("allow-remote-update", false, "Allow --update-golden against non-loopback URLs")
	testdataDir := fs.String("testdata-dir", "", "Override embedded golden testdata directory on disk")
	timeout := fs.Duration("timeout", 90*time.Second, "Overall suite timeout")
	showVer := fs.Bool("version", false, "Print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVer {
		fmt.Printf("x12conform %s (%s)\n", version, commit)
		return 0
	}

	var profiles []string
	if strings.TrimSpace(*profileStr) != "" {
		profiles = strings.Split(*profileStr, ",")
	}
	if strings.TrimSpace(*apiKey) != "" && !*strictBilling && len(profiles) == 0 {
		*strictBilling = true
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	cfg := conformance.Config{
		BaseURL:           *baseURL,
		WebURL:            *webURL,
		APIKey:            *apiKey,
		Profiles:          profiles,
		Filter:            *filter,
		RequireAuth:       *requireAuth,
		StrictBilling:     *strictBilling,
		UpdateGolden:      *updateGolden,
		AllowRemoteUpdate: *allowRemoteUpdate,
		TestdataDir:       *testdataDir,
		Pacing:            time.Duration(*pacingMs) * time.Millisecond,
		HTTPClient:        &http.Client{Timeout: 30 * time.Second},
		UserAgent:         fmt.Sprintf("x12conform/%s", version),
	}

	rep, err := conformance.Run(ctx, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "x12conform error: %v\n", err)
		if strings.Contains(err.Error(), "unknown conformance profile") || strings.Contains(err.Error(), "testdata-dir") {
			return 2
		}
		return 1
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	case "text", "":
		fmt.Print(conformance.FormatText(rep))
	default:
		fmt.Fprintf(os.Stderr, "unsupported --format %q (use text or json)\n", *format)
		return 2
	}

	if rep.Failed > 0 {
		return 1
	}
	return 0
}
