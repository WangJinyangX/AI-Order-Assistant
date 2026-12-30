# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
# Repair the actual builder OS before downloading or invoking other tools.
RUN apk upgrade --no-cache \
    && apk add --no-cache "busybox>=1.38.0-r13" "busybox-binsh>=1.38.0-r13" "ssl_client>=1.38.0-r13"
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOMAXPROCS=2
ADD --checksum=sha256:81e69f87954aedb557ed67d9ef0218a1c0c9b9e0c3184c9ddffe07bd247239fc https://codeload.github.com/prometheus/alertmanager/tar.gz/e8349048265ccc0871c3d0d668b05eacc68baf50 /tmp/source.tar.gz
ADD --checksum=sha256:3d6b13c5af094724e0bed8f757399e08af44d40d6c6cd87392a1f8ee6ed1e457 https://github.com/prometheus/alertmanager/releases/download/v0.34.2/alertmanager-web-ui-0.34.2.tar.gz /tmp/ui.tar.gz
RUN --mount=type=cache,id=ai-order-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=ai-order-go-build,target=/root/.cache/go-build \
    tar -xzf /tmp/source.tar.gz --strip-components=1 \
    && tar -xzf /tmp/ui.tar.gz -C ui/app \
    && go get github.com/klauspost/compress@v1.20.2 golang.org/x/net@v0.64.0 golang.org/x/crypto@v0.60.0 \
        go.opentelemetry.io/otel/sdk@v1.48.0 go.opentelemetry.io/otel/trace@v1.48.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlptrace@v1.48.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc@v1.48.0 \
        go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp@v1.48.0 \
        github.com/go-jose/go-jose/v4@v4.1.9 github.com/sirupsen/logrus@v1.10.2 golang.org/x/image@v0.45.0 \
    && go mod tidy \
    && go mod verify \
    && go test -mod=readonly golang.org/x/net/html golang.org/x/crypto/bcrypt
RUN --mount=type=cache,id=ai-order-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=ai-order-go-build,target=/root/.cache/go-build \
    go build -mod=readonly -p 2 -tags netgo -trimpath \
    -ldflags='-s -w -X github.com/prometheus/common/version.Version=0.34.2 -X github.com/prometheus/common/version.Revision=e8349048265ccc0871c3d0d668b05eacc68baf50 -X github.com/prometheus/common/version.Branch=security-xnet0.64.0-xcrypto0.60.0' \
    -o /out/ ./cmd/alertmanager ./cmd/amtool \
    && mkdir -p /build-inputs \
    && go list -mod=readonly -m -f '{{.Path}} {{.Version}}{{with .Replace}} => {{.Path}} {{.Version}}{{end}}' all > /build-inputs/go-modules.txt \
    && go mod graph > /build-inputs/go-module-edges.txt \
    && go list -mod=readonly -tags netgo -deps -f '{{with .Module}}{{.Path}} {{.Version}}{{with .Replace}} => {{.Path}} {{.Version}}{{end}}{{end}}' ./cmd/alertmanager ./cmd/amtool > /build-inputs/go-build-selected.txt.unsorted \
    && sort -u /build-inputs/go-build-selected.txt.unsorted > /build-inputs/go-build-selected.txt \
    && rm /build-inputs/go-build-selected.txt.unsorted \
    && go list -mod=readonly -deps -test -f '{{with .Module}}{{.Path}} {{.Version}}{{with .Replace}} => {{.Path}} {{.Version}}{{end}}{{end}}' golang.org/x/net/html golang.org/x/crypto/bcrypt > /build-inputs/go-test-selected.txt.unsorted \
    && sort -u /build-inputs/go-test-selected.txt.unsorted > /build-inputs/go-test-selected.txt \
    && rm /build-inputs/go-test-selected.txt.unsorted

# Retain the upstream user, storage layout, entrypoint and default configuration.
FROM prom/alertmanager:v0.34.2@sha256:39d8bb3966c694a124428a3a88fbcffd40bd069129ecd47c059f8a3f17c55f3b
COPY --from=build /out/alertmanager /bin/alertmanager
COPY --from=build /out/amtool /bin/amtool
ARG VCS_REF=development
LABEL org.opencontainers.image.revision=$VCS_REF \
    com.ai-order.security.compress="v1.20.2" \
    com.ai-order.security.x-net="v0.64.0" \
    com.ai-order.security.x-crypto="v0.60.0" \
    com.ai-order.security.otel="v1.48.0"
