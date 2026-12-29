# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
# Repair the actual builder OS before downloading or invoking other tools.
RUN apk upgrade --no-cache \
    && apk add --no-cache "busybox>=1.38.0-r13" "busybox-binsh>=1.38.0-r13" "ssl_client>=1.38.0-r13"
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOMAXPROCS=2
COPY go.mod go.sum ./
RUN --mount=type=cache,id=ai-order-go-mod,target=/go/pkg/mod \
    go mod download
RUN --mount=type=cache,id=ai-order-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=ai-order-go-build,target=/root/.cache/go-build \
    go mod verify \
    && go test -mod=readonly github.com/go-jose/go-jose/v4/... \
        github.com/caddyserver/caddy/v2/modules/caddypki/... \
        github.com/go-chi/chi/v5/middleware go.step.sm/crypto/jose/... golang.org/x/net/html
COPY main.go ./
RUN --mount=type=cache,id=ai-order-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=ai-order-go-build,target=/root/.cache/go-build \
    go mod verify \
    && go build -mod=readonly -trimpath -ldflags='-s -w' -o /out/caddy . \
    && mkdir -p /build-inputs \
    && go list -mod=readonly -m -f '{{.Path}} {{.Version}}{{with .Replace}} => {{.Path}} {{.Version}}{{end}}' all > /build-inputs/go-modules.txt \
    && go mod graph > /build-inputs/go-module-edges.txt \
    && go list -mod=readonly -deps -f '{{with .Module}}{{.Path}} {{.Version}}{{with .Replace}} => {{.Path}} {{.Version}}{{end}}{{end}}' . > /build-inputs/go-build-selected.txt.unsorted \
    && sort -u /build-inputs/go-build-selected.txt.unsorted > /build-inputs/go-build-selected.txt \
    && rm /build-inputs/go-build-selected.txt.unsorted \
    && go list -mod=readonly -deps -test -f '{{with .Module}}{{.Path}} {{.Version}}{{with .Replace}} => {{.Path}} {{.Version}}{{end}}{{end}}' github.com/go-jose/go-jose/v4/... github.com/caddyserver/caddy/v2/modules/caddypki/... github.com/go-chi/chi/v5/middleware go.step.sm/crypto/jose/... golang.org/x/net/html > /build-inputs/go-test-selected.txt.unsorted \
    && sort -u /build-inputs/go-test-selected.txt.unsorted > /build-inputs/go-test-selected.txt \
    && rm /build-inputs/go-test-selected.txt.unsorted

# Preserve the upstream image's default command, directories and environment.
FROM caddy:2.11.7-alpine@sha256:e70b164da81ef698b3ad19af799ea6086ce6d9e48ed4079eb9fe26f6fbf14ee5 AS runtime-system
RUN apk upgrade --no-cache
COPY --from=build /out/caddy /usr/bin/caddy
RUN caddy version
FROM runtime-system AS runtime
ARG VCS_REF=development
LABEL org.opencontainers.image.revision=$VCS_REF \
    org.opencontainers.image.version="2.11.9" \
    com.ai-order.security.caddy="v2.11.9" \
    com.ai-order.security.compress="v1.20.2" \
    com.ai-order.security.go-jose="v4.1.9" \
    com.ai-order.security.certificates="v0.30.3-0.20261105204752-cddde30af36e" \
    com.ai-order.security.x-crypto="v0.60.0" \
    com.ai-order.security.x-net="v0.64.0"
