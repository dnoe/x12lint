package conformance

import "embed"

// EmbeddedTestdata bundles all golden inputs and expected outputs for offline,
// local, staging, and production conformance runs.
//
//go:embed testdata
var EmbeddedTestdata embed.FS
