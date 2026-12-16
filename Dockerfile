FROM golang:1.26-bookworm AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends build-essential git && rm -rf /var/lib/apt/lists/*

COPY go.mod go.sum ./

RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=none
ARG BUILD_DATE=unknown

# CGO stays on because the plugin host loads C-ABI shared libraries.
RUN CGO_ENABLED=1 GOOS=linux go build -buildvcs=false -ldflags="-s -w -X 'main.Version=${VERSION}' -X 'main.Commit=${COMMIT}' -X 'main.BuildDate=${BUILD_DATE}'" -o ./CLIProxyAPI ./cmd/server/ \
 && CGO_ENABLED=0 GOOS=linux go build -buildvcs=false -ldflags="-s -w" -o ./healthcheck ./cmd/healthcheck/

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends tzdata ca-certificates && rm -rf /var/lib/apt/lists/*

# Run as an unprivileged user. UID/GID 1000 lines up with rootless Podman's
# --userns=keep-id:uid=1000,gid=1000 and with most host users, so bind mounts stay writable.
ARG APP_UID=1000
ARG APP_GID=1000
RUN groupadd --gid ${APP_GID} cpa \
 && useradd --uid ${APP_UID} --gid ${APP_GID} --home-dir /home/cpa --create-home --shell /usr/sbin/nologin cpa \
 && mkdir -p /CLIProxyAPI/logs /CLIProxyAPI/plugins /home/cpa/.cli-proxy-api \
 && chown -R cpa:cpa /CLIProxyAPI /home/cpa

COPY --from=builder --chown=cpa:cpa /app/CLIProxyAPI /CLIProxyAPI/CLIProxyAPI
COPY --from=builder /app/healthcheck /usr/local/bin/cpa-healthcheck
COPY --chown=cpa:cpa config.example.yaml /CLIProxyAPI/config.example.yaml

WORKDIR /CLIProxyAPI
USER cpa

# Go reads TZ at runtime when tzdata is present; override with -e TZ=Asia/Manila.
ENV HOME=/home/cpa \
    TZ=UTC

EXPOSE 8317

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["cpa-healthcheck"]

CMD ["./CLIProxyAPI"]
