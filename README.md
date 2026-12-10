# x12lint

Zero-dependency ANSI X12 EDI diagnostic CLI, Go envelope kernel (`pkg/envelope`), PII/price redactor, local stdio MCP server, and open-source golden protocol conformance suite (`conformance` + `x12conform`).

**[x12hook.dev](https://x12hook.dev)** (Live X12 Workbench) · **[Protocol Docs](https://x12hook.dev/docs)** · **[LLMs.txt](https://x12hook.dev/llms.txt)**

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

## Protocol Reference Guides (`x12hook.dev/docs`)

- [Headless X12 API vs. SPS Commerce, Orderful & $4,500/yr OEM SDKs](https://x12hook.dev/docs/headless-x12-api-vs-sps-commerce-orderful)
- [X12 997 / 999 `AK3`, `AK4` & `AK5` Error Codes](https://x12hook.dev/docs/x12-997-ak3-ak4-ak5-error-codes)
- [X12 856 ASN `HL` Hierarchy: `SOPI` vs `SOTPI`](https://x12hook.dev/docs/x12-856-asn-hl-hierarchy-sopi-vs-sotpi)
- [106-Byte Fixed `ISA` Header & CRLF Delimiters](https://x12hook.dev/docs/x12-isa-106-byte-fixed-header-crlf-delimiters)
- [GS1 SSCC-18 (`MAN*GM`) Modulo-10 Check Digit](https://x12hook.dev/docs/gs1-sscc-18-man-gm-modulo-10-check-digit)
- [X12 810 `TDS` Implied Decimals (`N2` vs `R`)](https://x12hook.dev/docs/x12-810-tds-implied-decimal-n2-vs-r)
- [Complete X12 Docs Index](https://x12hook.dev/docs) · [LLMs.txt](https://x12hook.dev/llms.txt)

## Free Local CLI (`x12lint`) vs. Hosted API (`x12hook.dev`)

| Capability | `x12lint` (MIT CLI / MCP, `$0`) | `x12hook.dev` Hosted API |
| --- | --- | --- |
| Best for | Offline ISA/GS/ST checks, 856 `HL` ASCII trees, byte-preserving PII redaction & `x12lint mcp` | Production X12 `850`/`855`/`856`/`810`/`940`/`945`/`204`/`214` <-> Domain JSON & `997`/`999` Acks |
| Hosted Capabilities | Structural validation & redaction only | Deterministic Domain JSON (`/v1/parse`), raw X12 serialization (`/v1/generate`), standalone `/v1/ack`, optional Connected EDI Suite (`+$29/mo` over AS2 from `$68/mo`) |
| Pricing & OEM Rights | `$0` (MIT open source) | `$0/mo` Sandbox (100 sets/mo); `$9/mo` (`$90/yr`) base (1,500 sets incl. + `$0.008 -> $0.0015`/set); `$0/yr` SaaS/OEM embedding |

## Exit Codes (`x12lint`)

- `0`: Valid envelope and structural checks passed.
- `1`: Structural, check-digit, HL hierarchy, or trailer count errors detected.
- `2`: CLI usage/I/O error or `ERR_HIPAA_PROHIBITED`.
- `3`: API spend cap reached (`429`) or invalid API key (`401`).
