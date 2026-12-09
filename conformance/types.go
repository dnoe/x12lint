package conformance

import (
	"net/http"
	"time"
)

const (
	ProfilePublic    = "public"
	ProfileHIPAA     = "hipaa"
	ProfileAck       = "ack"
	ProfileNegative  = "negative"
	ProfileParse     = "parse"
	ProfileGenerate  = "generate"
	ProfileRoundtrip = "roundtrip"
	ProfileZeroCost  = "zero-cost"
	ProfileAll       = "all"
)

// Config controls how the protocol conformance suite executes against a target
// x12hook server (production, staging, local x12hookd, or httptest.Server).
type Config struct {
	BaseURL           string
	WebURL            string
	APIKey            string
	Profiles          []string
	Filter            string
	RequireAuth       bool
	StrictBilling     bool
	UpdateGolden      bool
	AllowRemoteUpdate bool
	TestdataDir       string
	Pacing            time.Duration
	HTTPClient        *http.Client
	UserAgent         string
}

// UsageSnapshot captures non-mutating billing counters from GET /v1/usage.
type UsageSnapshot struct {
	TenantID         string `json:"tenant_id,omitempty"`
	Plan             string `json:"plan,omitempty"`
	PeriodKey        string `json:"period_key,omitempty"`
	UnitsUsed        int64  `json:"units_used"`
	HardUnitCap      *int64 `json:"hard_unit_cap,omitempty"`
	IncludedUnits    int64  `json:"included_units,omitempty"`
	EstimatedBillUSD string `json:"estimated_invoice_usd,omitempty"`
}

// CaseResult records the outcome of a single conformance test case.
type CaseResult struct {
	Name        string `json:"name"`
	Profile     string `json:"profile"`
	Status      string `json:"status"` // "pass", "fail", "skip"
	DurationMs  int64  `json:"duration_ms"`
	HTTPStatus  int    `json:"http_status,omitempty"`
	UnitsBilled int64  `json:"units_billed"`
	Reason      string `json:"reason,omitempty"`
	Diff        string `json:"diff,omitempty"`
}

// SuiteReport summarizes an entire conformance run.
type SuiteReport struct {
	BaseURL          string         `json:"base_url"`
	WebURL           string         `json:"web_url"`
	Profiles         []string       `json:"profiles"`
	StartedAt        string         `json:"started_at"`
	DurationMs       int64          `json:"duration_ms"`
	Passed           int            `json:"passed"`
	Failed           int            `json:"failed"`
	Skipped          int            `json:"skipped"`
	TotalUnitsBilled int64          `json:"total_units_billed"`
	UsageBefore      *UsageSnapshot `json:"usage_before,omitempty"`
	UsageAfter       *UsageSnapshot `json:"usage_after,omitempty"`
	Results          []CaseResult   `json:"results"`
}
