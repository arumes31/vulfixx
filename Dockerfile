# The builder runs on the build machine's own platform and cross-compiles, so arm64 needs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine3.25@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
RUN apk add --no-cache ca-certificates nodejs npm tzdata

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY package.json package-lock.json ./
RUN npm ci

COPY . .
RUN npx tailwindcss -i ./input.css -o ./static/css/main.css --minify
ARG TARGETARCH
RUN --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/cve-tracker ./cmd/healthcheck

FROM scratch
LABEL org.opencontainers.image.source=https://github.com/arumes31/vulfixx
WORKDIR /app
COPY --from=builder --chown=10001:10001 /out/cve-tracker ./cve-tracker
COPY --from=builder --chown=10001:10001 /out/healthcheck ./healthcheck
COPY --from=builder --chown=10001:10001 /app/templates ./templates
COPY --from=builder --chown=10001:10001 /app/static ./static
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /usr/share/zoneinfo /usr/share/zoneinfo

USER 10001:10001

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD ["./healthcheck"]
CMD ["./cve-tracker"]
