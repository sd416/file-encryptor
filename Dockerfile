# Build on the runner's native architecture, including the shared browser engine.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder
RUN apk add --no-cache make
WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY web ./web
COPY Makefile .
COPY pkg ./pkg
RUN make web-assets

ARG TARGETARCH
ARG VERSION=4.3
ARG GIT_COMMIT=unknown
ARG BUILD_TIME=unknown
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -tags web \
    -ldflags "-X main.Version=${VERSION} -X main.GitCommit=${GIT_COMMIT} -X main.BuildTime=${BUILD_TIME}" \
    -o file-encryptor ./cmd/file-encryptor

# The executable contains the web UI. No shell, package manager or BusyBox
# applets are required at runtime. Keep the application files root-owned.
FROM scratch
COPY --from=builder /app/file-encryptor /app/file-encryptor
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY file-encryptor.yaml /app/file-encryptor.yaml

USER 1001:1001
WORKDIR /data
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/app/file-encryptor", "--version"]

ENTRYPOINT ["/app/file-encryptor"]
CMD ["--help"]
