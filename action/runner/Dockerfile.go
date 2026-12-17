# Starter verifier (gates-only) runner image for Go repositories.
# Includes Go 1.27.4, Python 3.13 (required by the verifier process wrapper), and git.
# Note: this image is for offline verification gates (`factory baseline`, `factory gate run`),
# not live agent runs (which also need the agent CLI; see `action/runner/Dockerfile.agent`).
# gcc is not installed, so cgo is disabled and `go test -race` will not run unless you add gcc.
#
# Build from your repository root using the image tag written into `.factory/runners/default.yaml`
# (typically `<repo>-factory-runner:latest`). Add a `.dockerignore` excluding `.git`:
#   docker build -f action/runner/Dockerfile.go -t <repo>-factory-runner:latest .
FROM golang:1.27.4-bookworm@sha256:ce59b41415e2524ae99926fe1f37ce48ba8c194dcbd2a56a65436cdcefa2bd34 AS go

FROM python:3.13-slim@sha256:7249d5587b78209a006dc4a3b5340678f84ea729239193aa559962cd8c1fce50
COPY --from=go /usr/local/go /usr/local/go
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /opt/gomodcache
ENV PATH="/usr/local/go/bin:${PATH}" \
    GOMODCACHE=/opt/gomodcache \
    GOTOOLCHAIN=local
# Pre-warm the Go module cache outside the offline sandbox (uncomment for your repo):
# COPY go.mod go.sum ./
# RUN go mod download && chmod -R a+rX /opt/gomodcache
ENV HOME=/tmp \
    GOPATH=/tmp/go \
    GOCACHE=/tmp/go-build \
    GOFLAGS=-mod=readonly \
    GOPROXY=off
USER 65534:65534
