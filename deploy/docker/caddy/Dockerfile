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
    && rm /build-inputs/go-test-selected.txt.unsorted \
    && (set -eu; cache_ok=1; \
        if [ "$(go env GOMODCACHE)" != /go/pkg/mod ]; then cache_ok=0; fi; \
        for spec in github.com/aws/aws-sdk-go@v1.55.7 github.com/go-jose/go-jose/v3@v3.0.5 github.com/gorilla/websocket@v1.5.1 github.com/prometheus/prometheus@v0.51.0 go.etcd.io/etcd/client/pkg/v3@v3.6.8 go.etcd.io/etcd/server/v3@v3.6.8 go.etcd.io/etcd/v3@v3.6.8 ; do \
          module="${spec%@*}"; version="${spec##*@}"; good="$cache_ok"; \
          for parent in /go /go/pkg /go/pkg/mod /go/pkg/mod/cache /go/pkg/mod/cache/download; do \
            if [ ! -d "$parent" ] || [ -L "$parent" ]; then good=0; fi; \
          done; \
          parent=/go/pkg/mod/cache/download; extracted_parent=/go/pkg/mod; \
          for part in $(printf '%s' "$module" | tr / ' '); do \
            parent="$parent/$part"; extracted_parent="$extracted_parent/$part"; \
            if [ ! -d "$parent" ] || [ -L "$parent" ] || [ -L "$extracted_parent" ] \
                || { [ -e "$extracted_parent" ] && [ ! -d "$extracted_parent" ]; }; then good=0; fi; \
          done; \
          parent="$parent/@v"; base="$parent/$version"; extracted="/go/pkg/mod/$spec"; \
          if [ ! -d "$parent" ] || [ -L "$parent" ]; then good=0; fi; \
          for f in "$base" "$base.zip" "$base.ziphash" "$base.zip.partial" "$extracted"; do \
            if [ -e "$f" ] || [ -L "$f" ]; then good=0; fi; \
          done; \
          for f in "$base".*; do \
            if [ -e "$f" ] || [ -L "$f" ]; then \
              case "$f" in \
                "$base.mod"|"$base.info") ;; \
                "$base.lock") \
                  if [ ! -f "$f" ] || [ -L "$f" ] || [ -s "$f" ]; then good=0; fi ;; \
                *) good=0 ;; \
              esac; \
            fi; \
          done; \
          for f in "$base.mod" "$base.info"; do \
            if [ ! -f "$f" ] || [ -L "$f" ] || [ "$(stat -c %h "$f")" != 1 ]; then good=0; fi; \
          done; \
          if [ "$good" = 1 ]; then \
            mh=$(sha256sum "$base.mod"); ih=$(sha256sum "$base.info"); \
            printf '%s %s metadata-only %s %s\n' "$module" "$version" "${mh%% *}" "${ih%% *}"; \
          else printf '%s %s unproved - -\n' "$module" "$version"; fi; \
        done) > /build-inputs/go-reviewed-metadata-only.txt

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
