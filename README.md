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
# Auto-detect ISA delimiters, check ISA/GS/ST/SE/GE/IEA trailers, GS01/ST01 (incl. 210/852/812/832), CTT counts, HL DAGs & GS1 SSCC-18 Mod-10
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

## GitHub Action (Offline CI/CD)

Validate X12 EDI fixtures, test payloads, and partner samples directly in GitHub Actions — **100% offline** inside the runner with **zero API keys** and **zero network egress** (payloads never leave your runner).

```yaml
name: Lint X12 EDI
on: [push, pull_request]

jobs:
  x12lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dnoe/x12lint@v0
        with:
          files: |
            fixtures/**/*.x12
            testdata/856_asn.x12
```

- **PR annotations & Job Summary:** Emits inline `::error` / `::warning` annotations on failing files and publishes a Markdown results table to `$GITHUB_STEP_SUMMARY`.
- **Outputs:** `checked` (total files linted) and `failed` (number of failing files).

| Input | Required | Default | Description |
| --- | --- | --- | --- |
| `files` | Yes | — | Newline- or space-separated file paths, directories, or globs (`**` supported). |
| `extra-args` | No | `""` | Additional flags passed to `x12lint check`. |
| `version` | No | `latest` | Release tag (e.g. `v0.3.13`), `latest`, or `source` to build from source. |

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

## Streaming Mode (`--stream`) & 1 GiB 837P Benchmark

For multi-hundred-megabyte or gigabyte X12 batches, `x12lint check --stream` (automatically enabled for files larger than `20 MiB`) validates segments in a single `O(1)`-RAM pass using `bufio.Reader` without loading an in-memory DOM.

Checks performed in streaming mode:
- **SNIP 1–2 Envelope & Framing:** `ISA`/`GS`/`ST`/`SE`/`GE`/`IEA` structure, control-number matching, exact segment/set/group counts, `GS01`↔`ST01` functional ID checks, duplicate `ST02` detection, and valid segment IDs.
- **Hierarchy & Check Digits:** `HL` sequential/parent ordering, `NM1*XX` 10-digit NPI ISO 7812 Luhn (`80840` prefix), `MAN*GM` GS1 SSCC-18 Modulo-10, and `CTT01` counts.
- **HIPAA 837 Claim Balancing (partial SNIP 3):** Exact `int64` minor-unit (`cents`) check that `CLM02` equals the sum of its `SV102`/`SV203`/`SV302` service lines. *(Note: full SNIP 4 situational inter-segment rules and payer database lookups are outside offline streaming scope.)*

Measured single-threaded on GitHub Actions `ubuntu-latest` (`Intel Xeon 6975P-C`) using the included synthetic generator (`cmd/gen837`):

| File | Claims | Segments | Wall Time | Throughput | Peak RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| **100 MiB clean 837P** | 328,869 | 4,933,831 | **0.15 s** | ~667 MiB/s | **10.6 MB** |
| **1 GiB clean 837P** | 3,367,618 | 50,522,362 | **1.52 s** | **~674 MiB/s** | **12.1 MB** |
| **1 GiB 837P (3 injected CLM errors)** | 3,367,618 | 50,522,362 | **1.54 s** | ~665 MiB/s | **12.4 MB** |

Reproduce locally:

```bash
go run ./cmd/gen837 --size-mb 1024 --inject-errors 3 --out /tmp/bench_1gb.edi
/usr/bin/time -v go run ./cmd/x12lint check --stream /tmp/bench_1gb.edi
```

## Protocol Reference Guides (`x12hook.dev/docs`)

- [Headless X12 API vs. SPS Commerce, Orderful & $4,500/yr OEM SDKs](https://x12hook.dev/docs/headless-x12-api-vs-sps-commerce-orderful)
- [X12 997 / 999 `AK3`, `AK4` & `AK5` Error Codes](https://x12hook.dev/docs/x12-997-ak3-ak4-ak5-error-codes)
- [X12 856 ASN `HL` Hierarchy: `SOPI` vs `SOTPI`](https://x12hook.dev/docs/x12-856-asn-hl-hierarchy-sopi-vs-sotpi)
- [106-Byte Fixed `ISA` Header & CRLF Delimiters](https://x12hook.dev/docs/x12-isa-106-byte-fixed-header-crlf-delimiters)
- [GS1 SSCC-18 (`MAN*GM`) Modulo-10 Check Digit](https://x12hook.dev/docs/gs1-sscc-18-man-gm-modulo-10-check-digit)
- [X12 810 `TDS` Implied Decimals (`N2` vs `R`)](https://x12hook.dev/docs/x12-810-tds-implied-decimal-n2-vs-r)
- [Complete X12 Docs Index](https://x12hook.dev/docs) · [LLMs.txt](https://x12hook.dev/llms.txt)

## Free Local CLI & GitHub Action (`x12lint`) vs. Hosted API (`x12hook.dev`)

| Capability | `x12lint` (MIT CLI / GitHub Action / MCP, `$0`) | [`x12hook.dev`](https://x12hook.dev) Hosted API |
| --- | --- | --- |
| Best for | Offline CI/CD linting (`dnoe/x12lint@v0`), ISA/GS/ST checks, 856 `HL` ASCII trees, byte-preserving PII redaction & `x12lint mcp` | Production X12 `850`/`855`/`856`/`810`/`940`/`945`/`204`/`214`/commercial `820`/`846`/`860`/`865`/`753`/`754`/inbound & outbound `997`/`999` <-> Domain JSON & Acks (16 sets) |
| Hosted Capabilities | Structural validation & redaction only | Deterministic Domain JSON (`/v1/parse`), raw X12 serialization (`/v1/generate`), standalone `/v1/ack`, optional Connected EDI Suite (`+$29/mo` over `as2hook.dev` `$49/mo`, from `$78/mo`) |
| Pricing & OEM Rights | `$0` (MIT open source) | `$0/mo` Sandbox (100 sets/mo); `$39/mo` (`$390/yr`) Metered Pro (2,500 sets incl., single-org); `$199/mo` (`$1,990/yr`) Platform/OEM (50,000 sets incl., SaaS/OEM embedding) |

## Exit Codes (`x12lint`)

- `0`: Valid envelope and structural checks passed.
- `1`: Structural, check-digit, HL hierarchy, or trailer count errors detected.
- `2`: CLI usage/I/O error or `ERR_HIPAA_PROHIBITED`.
- `3`: API spend cap reached (`429`) or invalid API key (`401`).

## Composable Webhook Pipeline & Related Tools

`x12lint` and [`x12hook.dev`](https://x12hook.dev) are part of the [isomerica.net](https://isomerica.net) suite of single-purpose protocol and webhook tools:

- **Webhook Pipeline Mix-ins:** [`sievehook.dev`](https://sievehook.dev) / [`sievelint`](https://github.com/dnoe/sievelint) (JSONPath filtering, deduplication & HMAC verification) · [`maphook.dev`](https://maphook.dev) / [`maplint`](https://github.com/dnoe/maplint) (deterministic JSON-to-JSON schema mapping) · [`spoolhook.dev`](https://spoolhook.dev) / [`spoolctl`](https://github.com/dnoe/spoolctl) (durable webhook buffering, retries & replay)
- **EDI, Transport & Procurement:** [`edifacthook.dev`](https://edifacthook.dev) ([`edifactlint`](https://github.com/dnoe/edifactlint)) · [`cxmlhook.dev`](https://cxmlhook.dev) ([`cxmllint`](https://github.com/dnoe/cxmllint)) · [`as2hook.dev`](https://as2hook.dev) ([`as2send`](https://github.com/dnoe/as2send)) · [`zughook.dev`](https://zughook.dev)
- **Logistics, Industrial & Finance:** [`cargohook.dev`](https://cargohook.dev) ([`cargolint`](https://github.com/dnoe/cargolint)) · [`gpshook.dev`](https://gpshook.dev) ([`gpslint`](https://github.com/dnoe/gpslint)) · [`ocpphook.dev`](https://ocpphook.dev) ([`ocpplint`](https://github.com/dnoe/ocpplint)) · [`ledeshook.dev`](https://ledeshook.dev) ([`ledeslint`](https://github.com/dnoe/ledeslint)) · [`xerhook.dev`](https://xerhook.dev) ([`xerlint`](https://github.com/dnoe/xerlint))
