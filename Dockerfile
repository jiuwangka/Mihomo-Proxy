# Stage 1: build static Go gateway binary
FROM golang:1.24-alpine AS builder
ARG GOPROXY=https://goproxy.cn,https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY web/ ./web/
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/mihomo-proxy ./cmd/mihomo-proxy

# Stage 2: official Mihomo runtime image (already bundles /mihomo, ca-certificates, tzdata, wget)
FROM metacubex/mihomo:latest
WORKDIR /app
COPY --from=builder /out/mihomo-proxy /usr/local/bin/mihomo-proxy

ENV LISTEN_HOST=0.0.0.0 \
    LISTEN_PORT=7890 \
    WEB_LISTEN_HOST=0.0.0.0 \
    WEB_LISTEN_PORT=17890 \
    MIHOMO_BIN=/mihomo \
    MIHOMO_CONFIG_DIR=/app/mihomo \
    MIHOMO_INTERNAL_HOST=127.0.0.1 \
    MIHOMO_INTERNAL_PORT=27890 \
    MIHOMO_API_PORT=19090 \
    DATA_DIR=/app/data

EXPOSE 7890 17890
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -qO- http://127.0.0.1:17890/health >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/mihomo-proxy"]
