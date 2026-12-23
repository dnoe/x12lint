package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dnoe/x12lint/pkg/envelope"
)

func resolveProfiles(cfg Config) ([]string, error) {
	raw := cfg.Profiles
	if len(raw) == 0 {
		if strings.TrimSpace(cfg.APIKey) != "" {
			raw = []string{ProfileAll}
		} else {
			raw = []string{ProfilePublic}
		}
	}
	seen := make(map[string]bool)
	var out []string
	add := func(p string) {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, item := range raw {
		for _, tok := range strings.Split(item, ",") {
			p := strings.ToLower(strings.TrimSpace(tok))
			switch p {
			case "":
				continue
			case ProfilePublic, ProfileHIPAA, ProfileAck, ProfileNegative, ProfileParse, ProfileGenerate, ProfileRoundtrip:
				add(p)
			case ProfileZeroCost:
				add(ProfilePublic)
				add(ProfileHIPAA)
				add(ProfileAck)
				add(ProfileNegative)
			case ProfileAll:
				add(ProfilePublic)
				add(ProfileHIPAA)
				add(ProfileAck)
				add(ProfileNegative)
				add(ProfileParse)
				add(ProfileGenerate)
				add(ProfileRoundtrip)
			default:
				return nil, fmt.Errorf("unknown conformance profile %q", p)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no valid conformance profiles selected")
	}
	return out, nil
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func hasProfile(list []string, target string) bool {
	for _, p := range list {
		if p == target {
			return true
		}
	}
	return false
}

// Run executes the requested conformance profiles against cfg.BaseURL and cfg.WebURL.
func Run(ctx context.Context, cfg Config) (*SuiteReport, error) {
	if strings.TrimSpace(cfg.BaseURL) == "" {
		cfg.BaseURL = "https://api.x12hook.dev"
	}
	cfg.BaseURL = strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if strings.TrimSpace(cfg.WebURL) == "" {
		if strings.HasPrefix(cfg.BaseURL, "https://api.x12hook.dev") {
			cfg.WebURL = "https://x12hook.dev"
		} else {
			cfg.WebURL = cfg.BaseURL
		}
	}
	cfg.WebURL = strings.TrimRight(strings.TrimSpace(cfg.WebURL), "/")

	if cfg.UpdateGolden {
		if !cfg.AllowRemoteUpdate && !isLoopbackURL(cfg.BaseURL) {
			return nil, fmt.Errorf("refusing --update-golden against non-loopback host %q (pass --allow-remote-update to override)", cfg.BaseURL)
		}
		if strings.TrimSpace(cfg.TestdataDir) == "" {
			return nil, errors.New("--testdata-dir must be set when --update-golden is enabled")
		}
	}

	profiles, err := resolveProfiles(cfg)
	if err != nil {
		return nil, err
	}

	needAuth := false
	for _, p := range profiles {
		if p != ProfilePublic {
			needAuth = true
			break
		}
	}
	if cfg.RequireAuth && strings.TrimSpace(cfg.APIKey) == "" {
		return nil, errors.New("API key is required (--api-key or X12HOOK_API_KEY) when --require-auth is set")
	}

	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	noRedirClient := *client
	noRedirClient.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	ua := strings.TrimSpace(cfg.UserAgent)
	if ua == "" {
		ua = "x12conform/0.3.10"
	}

	r := &runner{
		ctx:           ctx,
		cfg:           cfg,
		client:        client,
		noRedirClient: &noRedirClient,
		ua:            ua,
		generatedX12:  make(map[string]string),
	}

	start := time.Now()
	rep := &SuiteReport{
		BaseURL:   cfg.BaseURL,
		WebURL:    cfg.WebURL,
		Profiles:  profiles,
		StartedAt: start.UTC().Format(time.RFC3339),
	}

	if needAuth && strings.TrimSpace(cfg.APIKey) != "" {
		snap, uerr := r.fetchUsage()
		if uerr != nil {
			return nil, fmt.Errorf("preflight GET /v1/usage failed: %w", uerr)
		}
		rep.UsageBefore = snap
		r.usageBefore = snap
	}

	record := func(res CaseResult) {
		switch res.Status {
		case "pass":
			rep.Passed++
		case "fail":
			rep.Failed++
		case "skip":
			rep.Skipped++
		}
		rep.TotalUnitsBilled += res.UnitsBilled
		rep.Results = append(rep.Results, res)
	}

	if hasProfile(profiles, ProfilePublic) {
		for _, fn := range r.buildPublicCases() {
			if !r.matchesFilter(fn.name) {
				continue
			}
			record(r.execCase(fn.name, ProfilePublic, fn.fn))
		}
	}

	runAuthProfile := func(prof string, cases []namedCase) {
		for _, tc := range cases {
			if !r.matchesFilter(tc.name) {
				continue
			}
			if strings.TrimSpace(cfg.APIKey) == "" {
				record(CaseResult{
					Name:    tc.name,
					Profile: prof,
					Status:  "skip",
					Reason:  "API key not provided",
				})
				continue
			}
			record(r.execCase(tc.name, prof, tc.fn))
		}
	}

	if hasProfile(profiles, ProfileHIPAA) {
		runAuthProfile(ProfileHIPAA, r.buildHIPAACases())
	}
	if hasProfile(profiles, ProfileAck) {
		runAuthProfile(ProfileAck, r.buildAckCases())
	}
	if hasProfile(profiles, ProfileNegative) {
		runAuthProfile(ProfileNegative, r.buildNegativeCases())
	}
	if hasProfile(profiles, ProfileParse) {
		runAuthProfile(ProfileParse, r.buildParseCases())
	}
	if hasProfile(profiles, ProfileGenerate) {
		runAuthProfile(ProfileGenerate, r.buildGenerateCases())
	}
	if hasProfile(profiles, ProfileRoundtrip) {
		runAuthProfile(ProfileRoundtrip, r.buildRoundtripCases())
	}

	if rep.UsageBefore != nil && cfg.APIKey != "" {
		snap, uerr := r.fetchUsage()
		if uerr != nil {
			record(CaseResult{
				Name:    "billing/usage_after",
				Profile: "billing",
				Status:  "fail",
				Reason:  fmt.Sprintf("GET /v1/usage after suite failed: %v", uerr),
			})
		} else {
			rep.UsageAfter = snap
			if cfg.StrictBilling {
				delta := snap.UnitsUsed - rep.UsageBefore.UnitsUsed
				if delta != rep.TotalUnitsBilled {
					record(CaseResult{
						Name:    "billing/usage_reconciliation",
						Profile: "billing",
						Status:  "fail",
						Reason:  fmt.Sprintf("usage delta mismatch: /v1/usage incremented by %d units (%d -> %d), but responses reported %d billable_units", delta, rep.UsageBefore.UnitsUsed, snap.UnitsUsed, rep.TotalUnitsBilled),
					})
				} else {
					record(CaseResult{
						Name:    "billing/usage_reconciliation",
						Profile: "billing",
						Status:  "pass",
						Reason:  fmt.Sprintf("exact match: %d units (%d -> %d)", delta, rep.UsageBefore.UnitsUsed, snap.UnitsUsed),
					})
				}
			}
		}
	}

	rep.DurationMs = time.Since(start).Milliseconds()
	return rep, nil
}

type namedCase struct {
	name string
	fn   func() (httpStatus int, units int64, skipReason string, diff string, err error)
}

type runner struct {
	ctx           context.Context
	cfg           Config
	client        *http.Client
	noRedirClient *http.Client
	ua            string
	usageBefore   *UsageSnapshot
	generatedX12  map[string]string
}

func (r *runner) matchesFilter(name string) bool {
	if strings.TrimSpace(r.cfg.Filter) == "" {
		return true
	}
	return strings.Contains(strings.ToLower(name), strings.ToLower(strings.TrimSpace(r.cfg.Filter)))
}

func (r *runner) readFile(rel string) ([]byte, error) {
	if r.cfg.TestdataDir != "" {
		return os.ReadFile(filepath.Join(r.cfg.TestdataDir, rel))
	}
	return EmbeddedTestdata.ReadFile("testdata/" + rel)
}

func (r *runner) writeGolden(rel string, data []byte) error {
	target := filepath.Join(r.cfg.TestdataDir, rel)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return os.WriteFile(target, data, 0o644)
}

func (r *runner) execCase(name, profile string, fn func() (int, int64, string, string, error)) CaseResult {
	if r.cfg.Pacing > 0 {
		select {
		case <-time.After(r.cfg.Pacing):
		case <-r.ctx.Done():
			return CaseResult{Name: name, Profile: profile, Status: "fail", Reason: r.ctx.Err().Error()}
		}
	}
	t0 := time.Now()
	status, units, skipReason, diff, err := fn()
	dur := time.Since(t0).Milliseconds()
	if skipReason != "" {
		return CaseResult{
			Name:       name,
			Profile:    profile,
			Status:     "skip",
			DurationMs: dur,
			HTTPStatus: status,
			Reason:     skipReason,
		}
	}
	if err != nil {
		return CaseResult{
			Name:        name,
			Profile:     profile,
			Status:      "fail",
			DurationMs:  dur,
			HTTPStatus:  status,
			UnitsBilled: units,
			Reason:      err.Error(),
			Diff:        diff,
		}
	}
	return CaseResult{
		Name:        name,
		Profile:     profile,
		Status:      "pass",
		DurationMs:  dur,
		HTTPStatus:  status,
		UnitsBilled: units,
	}
}

func (r *runner) doReq(c *http.Client, method, fullURL string, body []byte, auth bool, headers map[string]string) (int, http.Header, []byte, error) {
	var bodyReader io.Reader
	if body != nil {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(r.ctx, method, fullURL, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", r.ua)
	if auth {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(r.cfg.APIKey))
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	const maxConformanceRespBytes = 20 << 20
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxConformanceRespBytes+1))
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	if len(raw) > maxConformanceRespBytes {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("response body exceeds %d MiB limit", maxConformanceRespBytes>>20)
	}
	return resp.StatusCode, resp.Header, raw, nil
}

func (r *runner) fetchUsage() (*UsageSnapshot, error) {
	code, _, raw, err := r.doReq(r.client, http.MethodGet, r.cfg.BaseURL+"/v1/usage", nil, true, nil)
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", code, strings.TrimSpace(string(raw)))
	}
	var snap UsageSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func decodeJSONMap(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	return m, nil
}

func extractJSONInt64(m map[string]any, key string) (int64, bool) {
	v, ok := m[key]
	if !ok {
		return 0, false
	}
	num, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	n, err := num.Int64()
	return n, err == nil
}

func verifyTelemetryHeaders(hdr http.Header, wantUnits int64) error {
	if strings.TrimSpace(hdr.Get("X-Request-Id")) == "" {
		return errors.New("missing X-Request-Id response header")
	}
	ptStr := strings.TrimSpace(hdr.Get("X-Parse-Time-Us"))
	pt, err := strconv.ParseInt(ptStr, 10, 64)
	if err != nil || pt < 0 {
		return fmt.Errorf("invalid X-Parse-Time-Us header %q", ptStr)
	}
	mStr := strings.TrimSpace(hdr.Get("X-Meter-Units"))
	mVal, err := strconv.ParseInt(mStr, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid X-Meter-Units header %q", mStr)
	}
	if mVal != wantUnits {
		return fmt.Errorf("X-Meter-Units header %d != body billable_units %d", mVal, wantUnits)
	}
	return nil
}

func verifyErrorJSON(raw []byte, wantCode string) error {
	m, err := decodeJSONMap(raw)
	if err != nil {
		return fmt.Errorf("expected JSON error body: %w (raw=%s)", err, strings.TrimSpace(string(raw)))
	}
	if wantCode != "" {
		got, _ := m["error_code"].(string)
		if got != wantCode {
			return fmt.Errorf("error_code=%q, want %q (body=%s)", got, wantCode, strings.TrimSpace(string(raw)))
		}
	}
	if u, ok := extractJSONInt64(m, "billable_units"); ok && u != 0 {
		return fmt.Errorf("expected billable_units=0 on error response, got %d", u)
	}
	return nil
}

func (r *runner) compareOrUpdateGolden(goldenRel, gotNorm string) (string, error) {
	if r.cfg.UpdateGolden {
		if err := r.writeGolden(goldenRel, []byte(gotNorm)); err != nil {
			return "", fmt.Errorf("write golden %s: %w", goldenRel, err)
		}
		return "", nil
	}
	wantBytes, err := r.readFile(goldenRel)
	if err != nil {
		return "", fmt.Errorf("read golden %s: %w", goldenRel, err)
	}
	wantNorm := string(wantBytes)
	if gotNorm != wantNorm {
		diff := UnifiedLineDiff("golden/"+goldenRel, "actual", wantNorm, gotNorm)
		return diff, fmt.Errorf("output differs from golden/%s", goldenRel)
	}
	return "", nil
}

func (r *runner) buildPublicCases() []namedCase {
	cases := []namedCase{
		{
			name: "public/healthz",
			fn: func() (int, int64, string, string, error) {
				code, _, raw, err := r.doReq(r.client, http.MethodGet, r.cfg.BaseURL+"/healthz", nil, false, nil)
				if err != nil {
					return code, 0, "", "", err
				}
				if code != http.StatusOK {
					return code, 0, "", "", fmt.Errorf("GET /healthz returned %d", code)
				}
				m, jerr := decodeJSONMap(raw)
				if jerr != nil {
					return code, 0, "", "", jerr
				}
				if okv, _ := m["ok"].(bool); !okv {
					return code, 0, "", "", fmt.Errorf("/healthz ok!=true: %s", string(raw))
				}
				return code, 0, "", "", nil
			},
		},
		{
			name: "public/web_discovery_and_budget",
			fn: func() (int, int64, string, string, error) {
				gzHdr := map[string]string{"Accept-Encoding": "gzip"}
				c1, h1, htmlGz, err := r.doReq(r.client, http.MethodGet, r.cfg.WebURL+"/", nil, false, gzHdr)
				if err != nil || c1 != 200 {
					return c1, 0, "", "", fmt.Errorf("GET / status=%d err=%v", c1, err)
				}
				if !strings.Contains(strings.ToLower(h1.Get("Content-Encoding")), "gzip") || len(htmlGz) < 2 || htmlGz[0] != 0x1f || htmlGz[1] != 0x8b {
					return c1, 0, "", "", fmt.Errorf("GET / expected gzip Content-Encoding and magic bytes, got %q (%d B)", h1.Get("Content-Encoding"), len(htmlGz))
				}
				c2, h2, jsGz, err := r.doReq(r.client, http.MethodGet, r.cfg.WebURL+"/inspector.js", nil, false, gzHdr)
				if err != nil || c2 != 200 {
					return c2, 0, "", "", fmt.Errorf("GET /inspector.js status=%d err=%v", c2, err)
				}
				if !strings.Contains(strings.ToLower(h2.Get("Content-Encoding")), "gzip") || len(jsGz) < 2 || jsGz[0] != 0x1f || jsGz[1] != 0x8b {
					return c2, 0, "", "", fmt.Errorf("GET /inspector.js expected gzip Content-Encoding and magic bytes, got %q (%d B)", h2.Get("Content-Encoding"), len(jsGz))
				}
				if len(htmlGz)+len(jsGz) >= 38*1024 {
					return 200, 0, "", "", fmt.Errorf("cold gzipped landing payload (%d + %d = %d B) exceeds 38 KiB budget", len(htmlGz), len(jsGz), len(htmlGz)+len(jsGz))
				}
				for _, p := range []string{"/favicon.svg", "/terms", "/privacy", "/docs", "/llms.txt", "/robots.txt"} {
					sc, _, _, perr := r.doReq(r.client, http.MethodGet, r.cfg.WebURL+p, nil, false, nil)
					if perr != nil || sc != 200 {
						return sc, 0, "", "", fmt.Errorf("GET %s status=%d err=%v", p, sc, perr)
					}
				}
				scAPI, _, oaiRaw, oerr := r.doReq(r.client, http.MethodGet, r.cfg.WebURL+"/openapi.json", nil, false, nil)
				if oerr != nil || scAPI != 200 {
					return scAPI, 0, "", "", fmt.Errorf("GET /openapi.json status=%d err=%v", scAPI, oerr)
				}
				oai, jerr := decodeJSONMap(oaiRaw)
				if jerr != nil {
					return scAPI, 0, "", "", fmt.Errorf("invalid /openapi.json: %w", jerr)
				}
				if _, ok := oai["paths"]; !ok {
					return scAPI, 0, "", "", errors.New("/openapi.json missing paths")
				}
				scSM, _, smRaw, serr := r.doReq(r.client, http.MethodGet, r.cfg.WebURL+"/sitemap.xml", nil, false, nil)
				if serr != nil || scSM != 200 {
					return scSM, 0, "", "", fmt.Errorf("GET /sitemap.xml status=%d err=%v", scSM, serr)
				}
				var sm struct {
					URLs []struct {
						Loc string `xml:"loc"`
					} `xml:"url"`
				}
				if xerr := xml.Unmarshal(smRaw, &sm); xerr != nil || len(sm.URLs) < 10 {
					return scSM, 0, "", "", fmt.Errorf("invalid /sitemap.xml (urls=%d err=%v)", len(sm.URLs), xerr)
				}
				return 200, 0, "", "", nil
			},
		},
		{
			name: "public/ops_endpoints_fail_closed",
			fn: func() (int, int64, string, string, error) {
				targets := []string{r.cfg.BaseURL + "/varz", r.cfg.BaseURL + "/statusz"}
				if r.cfg.WebURL != r.cfg.BaseURL {
					targets = append(targets, r.cfg.WebURL+"/statusz")
				}
				for _, u := range targets {
					sc, hdr, _, err := r.doReq(r.noRedirClient, http.MethodGet, u, nil, false, nil)
					if err != nil {
						return sc, 0, "", "", fmt.Errorf("GET %s err=%v", u, err)
					}
					if sc != http.StatusForbidden {
						return sc, 0, "", "", fmt.Errorf("GET %s unauthenticated status=%d, want 403", u, sc)
					}
					if !strings.Contains(hdr.Get("Cache-Control"), "no-store") {
						return sc, 0, "", "", fmt.Errorf("GET %s Cache-Control=%q, want no-store", u, hdr.Get("Cache-Control"))
					}
				}
				return http.StatusForbidden, 0, "", "", nil
			},
		},
		{
			name: "public/unauthenticated_401",
			fn: func() (int, int64, string, string, error) {
				checks := [][2]string{
					{http.MethodPost, "/v1/parse"},
					{http.MethodPost, "/v1/generate"},
					{http.MethodPost, "/v1/ack"},
					{http.MethodGet, "/v1/usage"},
					{http.MethodPut, "/v1/usage/cap"},
					{http.MethodPost, "/v1/billing/portal"},
				}
				for _, chk := range checks {
					sc, _, raw, err := r.doReq(r.client, chk[0], r.cfg.BaseURL+chk[1], nil, false, nil)
					if err != nil {
						return sc, 0, "", "", err
					}
					if sc != http.StatusUnauthorized {
						return sc, 0, "", "", fmt.Errorf("%s %s status=%d, want 401", chk[0], chk[1], sc)
					}
					if verr := verifyErrorJSON(raw, "ERR_UNAUTHORIZED"); verr != nil {
						return sc, 0, "", "", fmt.Errorf("%s %s: %w", chk[0], chk[1], verr)
					}
				}
				return http.StatusUnauthorized, 0, "", "", nil
			},
		},
	}

	for _, dc := range demoCases {
		dc := dc
		cases = append(cases, namedCase{
			name: dc.Name,
			fn: func() (int, int64, string, string, error) {
				inBytes, err := r.readFile(dc.InputFile)
				if err != nil {
					return 0, 0, "", "", err
				}
				sc, _, raw, err := r.doReq(r.client, http.MethodPost, r.cfg.BaseURL+"/v1/demo/inspect", inBytes, false, nil)
				if err != nil {
					return sc, 0, "", "", err
				}
				if sc != dc.WantStatus {
					return sc, 0, "", "", fmt.Errorf("status=%d, want %d (body=%s)", sc, dc.WantStatus, strings.TrimSpace(string(raw)))
				}
				if dc.GoldenFile == "" {
					m, jerr := decodeJSONMap(raw)
					if jerr != nil {
						return sc, 0, "", "", jerr
					}
					if okv, _ := m["ok"].(bool); okv {
						return sc, 0, "", "", errors.New("expected ok=false on malformed demo payload")
					}
					return sc, 0, "", "", nil
				}
				gotNorm, nerr := NormalizeJSONResponse(raw)
				if nerr != nil {
					return sc, 0, "", "", nerr
				}
				diff, cerr := r.compareOrUpdateGolden(dc.GoldenFile, gotNorm)
				return sc, 0, "", diff, cerr
			},
		})
	}
	return cases
}

func (r *runner) buildHIPAACases() []namedCase {
	var cases []namedCase
	for _, hc := range hipaaCases {
		hc := hc
		cases = append(cases, namedCase{
			name: hc.Name,
			fn: func() (int, int64, string, string, error) {
				inBytes, err := r.readFile(hc.InputFile)
				if err != nil {
					return 0, 0, "", "", err
				}
				sc, _, raw, err := r.doReq(r.client, http.MethodPost, r.cfg.BaseURL+hc.Endpoint, inBytes, true, nil)
				if err != nil {
					return sc, 0, "", "", err
				}
				if sc != hc.WantStatus {
					return sc, 0, "", "", fmt.Errorf("status=%d, want %d (body=%s)", sc, hc.WantStatus, strings.TrimSpace(string(raw)))
				}
				if hc.WantCode != "" {
					if verr := verifyErrorJSON(raw, hc.WantCode); verr != nil {
						return sc, 0, "", "", verr
					}
				}
				return sc, 0, "", "", nil
			},
		})
	}
	return cases
}

func (r *runner) buildAckCases() []namedCase {
	var cases []namedCase
	for _, ac := range ackCases {
		ac := ac
		cases = append(cases, namedCase{
			name: ac.Name,
			fn: func() (int, int64, string, string, error) {
				inBytes, err := r.readFile(ac.InputFile)
				if err != nil {
					return 0, 0, "", "", err
				}
				endpoint := r.cfg.BaseURL + "/v1/ack"
				if ac.Query != "" {
					endpoint += "?" + ac.Query
				}
				sc, hdr, raw, err := r.doReq(r.client, http.MethodPost, endpoint, inBytes, true, nil)
				if err != nil {
					return sc, 0, "", "", err
				}
				if sc != ac.WantStatus {
					return sc, 0, "", "", fmt.Errorf("status=%d, want %d (body=%s)", sc, ac.WantStatus, strings.TrimSpace(string(raw)))
				}
				if ac.WantStatus != 200 {
					return sc, 0, "", "", verifyErrorJSON(raw, ac.WantCode)
				}
				m, jerr := decodeJSONMap(raw)
				if jerr != nil {
					return sc, 0, "", "", jerr
				}
				units, ok := extractJSONInt64(m, "billable_units")
				if !ok || units != 0 {
					return sc, units, "", "", fmt.Errorf("/v1/ack billable_units=%d, want 0", units)
				}
				if herr := verifyTelemetryHeaders(hdr, 0); herr != nil {
					return sc, 0, "", "", herr
				}
				ackRaw, _ := m["ack_x12"].(string)
				normAck, nerr := NormalizeAckX12(ackRaw)
				if nerr != nil {
					return sc, 0, "", "", nerr
				}
				diff, cerr := r.compareOrUpdateGolden(ac.GoldenFile, normAck)
				return sc, 0, "", diff, cerr
			},
		})
	}
	return cases
}

func (r *runner) buildNegativeCases() []namedCase {
	negatives := []negativeCase{
		{Name: "negative/parse_malformed_isa", Method: http.MethodPost, Path: "/v1/parse", InputFile: "negative/parse_malformed_isa.x12", WantStatus: 400, WantCode: "ERR_MALFORMED_ISA"},
		{Name: "negative/parse_delimiter_collision", Method: http.MethodPost, Path: "/v1/parse", InputFile: "negative/parse_delimiter_collision.x12", WantStatus: 400, WantCode: "ERR_MALFORMED_ISA"},
		{Name: "negative/parse_empty_interchange", Method: http.MethodPost, Path: "/v1/parse", InputFile: "negative/parse_empty_interchange.x12", WantStatus: 400, WantCode: "ERR_NO_TRANSACTION_SETS"},
		{Name: "negative/parse_unsupported_set", Method: http.MethodPost, Path: "/v1/parse", InputFile: "negative/parse_unsupported_set.x12", WantStatus: 422, WantCode: "ERR_UNSUPPORTED_SET"},
		{
			Name:       "negative/parse_strict_rejects_broken_856",
			Method:     http.MethodPost,
			Path:       "/v1/parse?strict=true&ack=997&isa13=000000777&gs06=777&st02=1",
			InputFile:  "parse/856_004010_broken_chargebacks.x12",
			WantStatus: 422,
			WantCode:   "ERR_STRICT_VALIDATION",
			VerifyBody: func(raw []byte) error {
				m, err := decodeJSONMap(raw)
				if err != nil {
					return err
				}
				setsArr, ok := m["transaction_sets"].([]any)
				if !ok || len(setsArr) != 1 {
					return fmt.Errorf("expected transaction_sets in strict error response")
				}
				if firstSet, ok := setsArr[0].(map[string]any); ok {
					if doc, exists := firstSet["document"]; exists && doc != nil {
						return fmt.Errorf("strict 422 response must not include translated document payload")
					}
				}
				ackRaw, _ := m["ack_x12"].(string)
				norm, err := NormalizeAckX12(ackRaw)
				if err != nil {
					return err
				}
				if !strings.Contains(norm, "AK5*R*") {
					return fmt.Errorf("expected AK5*R* in strict 997, got:\n%s", norm)
				}
				return nil
			},
		},
		{Name: "negative/parse_ack999_on_004010", Method: http.MethodPost, Path: "/v1/parse?ack=999", InputFile: "ack/997_clean_850.x12", WantStatus: 422, WantCode: "ERR_ACK_VERSION_MISMATCH"},
		{Name: "negative/parse_bad_spend_cap_header", Method: http.MethodPost, Path: "/v1/parse", Headers: map[string]string{"X-Spend-Cap-USD": "not-a-number"}, InputFile: "ack/997_clean_850.x12", WantStatus: 400, WantCode: "ERR_BAD_HEADER"},
		{Name: "negative/parse_spend_cap_override_429", Method: http.MethodPost, Path: "/v1/parse", Headers: map[string]string{"X-Spend-Cap-USD": "0.01"}, InputFile: "ack/997_clean_850.x12", WantStatus: 429, WantCode: "ERR_SPEND_CAP_REACHED", SkipIfPlan: "edi_suite"},
		{Name: "negative/generate_invalid_json", Method: http.MethodPost, Path: "/v1/generate", InputFile: "negative/generate_invalid_json.json", WantStatus: 400, WantCode: "ERR_INVALID_JSON"},
		{Name: "negative/generate_delimiter_injection", Method: http.MethodPost, Path: "/v1/generate", InputFile: "negative/generate_delimiter_injection.json", WantStatus: 422, WantCode: "ERR_DELIMITER_IN_DATA"},
		{Name: "negative/generate_invalid_envelope", Method: http.MethodPost, Path: "/v1/generate", InputFile: "negative/generate_invalid_envelope.json", WantStatus: 422, WantCode: "ERR_INVALID_ENVELOPE"},
		{Name: "negative/generate_unsupported_set", Method: http.MethodPost, Path: "/v1/generate", InputFile: "negative/generate_unsupported_set.json", WantStatus: 422, WantCode: "ERR_GENERATE_FAILED"},
	}

	var cases []namedCase
	for _, nc := range negatives {
		nc := nc
		cases = append(cases, namedCase{
			name: nc.Name,
			fn: func() (int, int64, string, string, error) {
				if nc.SkipIfPlan != "" && r.usageBefore != nil && strings.EqualFold(r.usageBefore.Plan, nc.SkipIfPlan) {
					return 0, 0, fmt.Sprintf("skipped on plan %q", r.usageBefore.Plan), "", nil
				}
				inBytes, err := r.readFile(nc.InputFile)
				if err != nil {
					return 0, 0, "", "", err
				}
				sc, _, raw, err := r.doReq(r.client, nc.Method, r.cfg.BaseURL+nc.Path, inBytes, true, nc.Headers)
				if err != nil {
					return sc, 0, "", "", err
				}
				if sc != nc.WantStatus {
					return sc, 0, "", "", fmt.Errorf("status=%d, want %d (body=%s)", sc, nc.WantStatus, strings.TrimSpace(string(raw)))
				}
				if verr := verifyErrorJSON(raw, nc.WantCode); verr != nil {
					return sc, 0, "", "", verr
				}
				if nc.VerifyBody != nil {
					if berr := nc.VerifyBody(raw); berr != nil {
						return sc, 0, "", "", berr
					}
				}
				return sc, 0, "", "", nil
			},
		})
	}
	return cases
}

func (r *runner) buildParseCases() []namedCase {
	var cases []namedCase
	for _, pc := range parseCases {
		pc := pc
		cases = append(cases, namedCase{
			name: pc.Name,
			fn: func() (int, int64, string, string, error) {
				inBytes, err := r.readFile(pc.InputFile)
				if err != nil {
					return 0, 0, "", "", err
				}
				endpoint := r.cfg.BaseURL + "/v1/parse"
				if pc.Query != "" {
					endpoint += "?" + pc.Query
				}
				sc, hdr, raw, err := r.doReq(r.client, http.MethodPost, endpoint, inBytes, true, nil)
				if err != nil {
					return sc, 0, "", "", err
				}
				m, jerr := decodeJSONMap(raw)
				var units int64
				if jerr == nil {
					units, _ = extractJSONInt64(m, "billable_units")
				}
				if sc != http.StatusOK {
					return sc, units, "", "", fmt.Errorf("status=%d, want 200 (body=%s)", sc, strings.TrimSpace(string(raw)))
				}
				if units != pc.WantUnits {
					return sc, units, "", "", fmt.Errorf("billable_units=%d, want %d", units, pc.WantUnits)
				}
				if herr := verifyTelemetryHeaders(hdr, units); herr != nil {
					return sc, units, "", "", herr
				}
				gotNorm, nerr := NormalizeJSONResponse(raw)
				if nerr != nil {
					return sc, units, "", "", nerr
				}
				diff, cerr := r.compareOrUpdateGolden(pc.GoldenFile, gotNorm)
				return sc, units, "", diff, cerr
			},
		})
	}
	return cases
}

func (r *runner) buildGenerateCases() []namedCase {
	var cases []namedCase
	for _, gc := range generateCases {
		gc := gc
		cases = append(cases, namedCase{
			name: gc.Name,
			fn: func() (int, int64, string, string, error) {
				inBytes, err := r.readFile(gc.InputFile)
				if err != nil {
					return 0, 0, "", "", err
				}
				sc, hdr, raw, err := r.doReq(r.client, http.MethodPost, r.cfg.BaseURL+"/v1/generate", inBytes, true, map[string]string{
					"Content-Type": "application/json",
				})
				if err != nil {
					return sc, 0, "", "", err
				}
				m, jerr := decodeJSONMap(raw)
				var units int64
				if jerr == nil {
					units, _ = extractJSONInt64(m, "billable_units")
				}
				if sc != http.StatusOK {
					return sc, units, "", "", fmt.Errorf("status=%d, want 200 (body=%s)", sc, strings.TrimSpace(string(raw)))
				}
				if units != gc.WantUnits {
					return sc, units, "", "", fmt.Errorf("billable_units=%d, want %d", units, gc.WantUnits)
				}
				if herr := verifyTelemetryHeaders(hdr, units); herr != nil {
					return sc, units, "", "", herr
				}
				x12Out, ok := m["x12"].(string)
				if !ok || strings.TrimSpace(x12Out) == "" {
					return sc, units, "", "", errors.New("missing non-empty x12 field")
				}
				ic, perr := envelope.Parse([]byte(x12Out))
				if perr != nil {
					return sc, units, "", "", fmt.Errorf("generated x12 failed envelope.Parse: %w", perr)
				}
				rep := envelope.ValidateDetailed(ic)
				if envelope.HasErrors(rep.All()) {
					return sc, units, "", "", fmt.Errorf("generated x12 failed envelope.ValidateDetailed: %s", rep.All()[0].Message)
				}
				r.generatedX12[gc.Name] = x12Out
				diff, cerr := r.compareOrUpdateGolden(gc.GoldenFile, x12Out)
				return sc, units, "", diff, cerr
			},
		})
	}
	return cases
}

func (r *runner) buildRoundtripCases() []namedCase {
	var cases []namedCase
	for _, rc := range roundtripCases {
		rc := rc
		cases = append(cases, namedCase{
			name: "roundtrip/" + rc.Set,
			fn: func() (int, int64, string, string, error) {
				x12Input, ok := r.generatedX12[rc.GenName]
				if !ok {
					b, err := r.readFile(strings.TrimPrefix(rc.GenName, "") + ".golden.x12")
					if err != nil {
						return 0, 0, "", "", fmt.Errorf("missing generated golden for %s: %w", rc.GenName, err)
					}
					x12Input = string(b)
				}
				endpoint := r.cfg.BaseURL + "/v1/parse?strict=true&ack=997&isa13=000000777&gs06=777&st02=1"
				sc, hdr, raw, err := r.doReq(r.client, http.MethodPost, endpoint, []byte(x12Input), true, nil)
				if err != nil {
					return sc, 0, "", "", err
				}
				m, jerr := decodeJSONMap(raw)
				var units int64
				if jerr == nil {
					units, _ = extractJSONInt64(m, "billable_units")
				}
				if sc != http.StatusOK {
					return sc, units, "", "", fmt.Errorf("strict roundtrip parse failed status=%d (body=%s)", sc, strings.TrimSpace(string(raw)))
				}
				if units != 1 {
					return sc, units, "", "", fmt.Errorf("billable_units=%d, want 1", units)
				}
				if herr := verifyTelemetryHeaders(hdr, units); herr != nil {
					return sc, units, "", "", herr
				}
				if okv, _ := m["ok"].(bool); !okv {
					return sc, units, "", "", fmt.Errorf("expected ok=true on roundtrip")
				}
				if ackSt, _ := m["ack_status"].(string); ackSt != "A" {
					return sc, units, "", "", fmt.Errorf("ack_status=%q, want A", ackSt)
				}
				ackRaw, _ := m["ack_x12"].(string)
				normAck, aerr := NormalizeAckX12(ackRaw)
				if aerr != nil {
					return sc, units, "", "", fmt.Errorf("roundtrip ack invalid: %w", aerr)
				}
				if !strings.Contains(normAck, "AK5*A~") || !strings.Contains(normAck, "AK9*A*1*1*1~") {
					return sc, units, "", "", fmt.Errorf("roundtrip ack did not cleanly accept set:\n%s", normAck)
				}
				gotNorm, nerr := NormalizeJSONResponse(raw)
				if nerr != nil {
					return sc, units, "", "", nerr
				}
				diff, cerr := r.compareOrUpdateGolden(rc.GoldenFile, gotNorm)
				return sc, units, "", diff, cerr
			},
		})
	}
	return cases
}

// FormatText returns a human-readable summary of a SuiteReport.
func FormatText(rep *SuiteReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "x12conform target=%s web=%s profiles=%s duration=%dms\n",
		rep.BaseURL, rep.WebURL, strings.Join(rep.Profiles, ","), rep.DurationMs)
	for _, res := range rep.Results {
		tag := "PASS"
		switch res.Status {
		case "fail":
			tag = "FAIL"
		case "skip":
			tag = "SKIP"
		}
		if res.UnitsBilled > 0 {
			fmt.Fprintf(&b, "  [%s] %-46s %3dms  %d unit(s)\n", tag, res.Name, res.DurationMs, res.UnitsBilled)
		} else {
			fmt.Fprintf(&b, "  [%s] %-46s %3dms\n", tag, res.Name, res.DurationMs)
		}
		if res.Reason != "" {
			fmt.Fprintf(&b, "         %s\n", res.Reason)
		}
		if res.Diff != "" {
			for _, ln := range strings.Split(strings.TrimRight(res.Diff, "\n"), "\n") {
				fmt.Fprintf(&b, "         %s\n", ln)
			}
		}
	}
	fmt.Fprintf(&b, "Summary: passed=%d failed=%d skipped=%d billed_units=%d",
		rep.Passed, rep.Failed, rep.Skipped, rep.TotalUnitsBilled)
	if rep.UsageBefore != nil && rep.UsageAfter != nil {
		fmt.Fprintf(&b, " usage=%d->%d (plan=%s)",
			rep.UsageBefore.UnitsUsed, rep.UsageAfter.UnitsUsed, rep.UsageBefore.Plan)
	}
	b.WriteByte('\n')
	return b.String()
}
