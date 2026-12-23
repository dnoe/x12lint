FROM --platform=$BUILDPLATFORM golang:1.25-alpine AS builder
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src
COPY . .
ARG VERSION=0.3.10
ARG COMMIT=dev
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/x12lint ./cmd/x12lint

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.source="https://github.com/dnoe/x12lint"
LABEL org.opencontainers.image.description="ANSI X12 EDI linter, 850/856/810/997 validator, SSCC-18 check & PII redactor MCP server."
LABEL io.modelcontextprotocol.server.name="io.github.dnoe/x12lint"
COPY --from=builder /out/x12lint /usr/local/bin/x12lint
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/x12lint", "mcp"]
