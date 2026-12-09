# x12lint

Zero-dependency ANSI X12 EDI diagnostic CLI, Go envelope kernel (`pkg/envelope`), PII/price redactor, and local stdio MCP server.

## Install

```bash
brew install dnoe/tap/x12lint
# or
go install github.com/dnoe/x12lint/cmd/x12lint@latest
```

## Subcommands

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

## Exit Codes

- `0`: Valid envelope and structural checks passed.
- `1`: Structural, check-digit, HL hierarchy, or trailer count errors detected.
- `2`: CLI usage/I/O error or `ERR_HIPAA_PROHIBITED`.
- `3`: API spend cap reached (`429`) or invalid API key (`401`).
