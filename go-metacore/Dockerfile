# syntax=docker/dockerfile:1
# MetaCore — Go coordinator of the Chronos V3 swarm (NFR-23).
# Multi-stage build: static binary from golang:1.25-alpine, distroless runtime.
FROM golang:1.25-alpine AS build
WORKDIR /src
# Dependency layer first for optimal build cache (NFR-27).
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/metacore .

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="chronos-v3-metacore" \
      org.opencontainers.image.description="MetaCore — coordinator of the Sovereign Agent Swarm (Go, gRPC, PostgreSQL+pgvector)" \
      org.opencontainers.image.source="https://github.com/Sega757/Chronos-V3-and-the-Architecture-of-Conjunctive-Transparency" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /out/metacore /metacore
ENV METACORE_BIND_ADDR=0.0.0.0:50051 \
    HEALTH_BIND_ADDR=0.0.0.0:9090
EXPOSE 50051 9090
USER nonroot
# distroless has no shell: the binary performs its own HTTP probe (NFR-14).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/metacore", "-probe", "http://127.0.0.1:9090/healthz"]
ENTRYPOINT ["/metacore"]
