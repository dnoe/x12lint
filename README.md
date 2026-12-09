# x12lint

Zero-dependency ANSI X12 EDI diagnostic CLI, Go envelope kernel (`pkg/envelope`), PII/price redactor, local stdio MCP server, and open-source golden protocol conformance suite (`conformance` + `x12conform`).

## Install

```bash
brew install dnoe/tap/x12lint
# or
go install github.com/dnoe/x12lint/cmd/x12lint@latest
go install github.com/dnoe/x12lint/cmd/x12conform@latest
```

## Subcommands (`x12lint`)

```bash
# Auto-detect ISA delimiters, check ISA/GS/ST/SE/GE/IEA trailers, CTT counts, HL DAGs & GS1 SSCC-18 Mod-10
x12lint check inbound_856.x12

# Pretty-print one segment per line (or --single-line stream)
x12lint fmt inbound_856.x12

# Render 856 HL parent-child ASCII tree & flag SOTPI/SOPI inversions or orphaned nodes
x12lint tree inbound_856.x12

# Scrub N1/N2/N3/N4/PER PII and PO1/IT1/TDS/SAC/AMT prices while preserving byte offsets
x12lint redact inbound_856.x12 -o safe_fixture.x12

# Optional hosted translation & 997/999 Ack API bridge (https://x12hook.dev)
export X12HOOK_API_KEY="x12_live_..."
x12lint parse inbound_856.x12 --api --ack 997
x12lint generate canonical.json --api

# Model Context Protocol (stdio JSON-RPC 2.0) server for coding agents
x12lint mcp
```

## Protocol Conformance Suite (`x12conform` & `conformance`)

The `github.com/dnoe/x12lint/conformance` package embeds 50+ golden X12/JSON/997/999 protocol fixtures and can be run against:

1. **Live production (`x12hook.dev` / `api.x12hook.dev`) — zero secrets, zero mutations:**

```bash
# Zero-auth public smoke, SEO/OpenAPI discovery, 403 fail-closed checks, 401 auth checks, & /v1/demo/inspect golden checks:
x12conform --base-url https://api.x12hook.dev --web-url https://x12hook.dev --profile public

# With your own sandbox key (100 sets/mo free; zero-cost profiles consume 0 units, full suite consumes 36 units):
export X12HOOK_API_KEY="x12_test_..."
x12conform --profile zero-cost --strict-billing
x12conform --profile all --strict-billing
```

2. **Any pending staging or local `x12hookd` instance:**

```bash
x12conform --base-url http://127.0.0.1:8080 --api-key "$X12HOOK_API_KEY" --profile all --require-auth --strict-billing
```

## Exit Codes (`x12lint`)

- `0`: Valid envelope and structural checks passed.
- `1`: Structural, check-digit, HL hierarchy, or trailer count errors detected.
- `2`: CLI usage/I/O error or `ERR_HIPAA_PROHIBITED`.
- `3`: API spend cap reached (`429`) or invalid API key (`401`).
