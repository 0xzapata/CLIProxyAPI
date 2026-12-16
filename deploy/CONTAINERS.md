# Running in containers (Docker, Podman, Coolify)

This fork's image runs as an unprivileged user (`cpa`, uid/gid 1000) on `debian:bookworm-slim`,
ships a tiny `cpa-healthcheck` probe for `/healthz`, and reads `TZ` at runtime (default `UTC`).

## What changed from upstream

| Area | Upstream | This fork |
| --- | --- | --- |
| User | root | `cpa` (1000:1000) |
| Auth dir in container | `/root/.cli-proxy-api` | `/home/cpa/.cli-proxy-api` |
| Base image | `debian:bookworm` | `debian:bookworm-slim` |
| Time zone | baked to `Asia/Shanghai` | `TZ` env, default `UTC` |
| Health check | none | `HEALTHCHECK` via `cpa-healthcheck` |
| Compose image | always pulls `eceasy/cli-proxy-api` | builds this checkout unless `CLI_PROXY_IMAGE` is set |
| Hardening | none | `cap_drop: ALL`, `no-new-privileges` |
| SELinux | no labels | `:Z` on bind mounts |

If you move from the upstream compose file, point your auth volume at `/home/cpa/.cli-proxy-api`
and make sure the host folders are owned by uid 1000 (`sudo chown -R 1000:1000 auths logs plugins config.yaml`).

## Docker

```bash
cp config.example.yaml config.yaml   # set access.api-keys and management.secret-key
mkdir -p auths logs plugins
docker compose up -d --build
docker compose ps                    # STATUS shows (healthy) after ~20s
```

## Podman (rootless)

```bash
mkdir -p auths logs plugins && cp config.example.yaml config.yaml
podman build -t localhost/cliproxyapi:local .
podman run -d --name cliproxyapi \
  --userns=keep-id:uid=1000,gid=1000 \
  -p 8317:8317 \
  -v ./config.yaml:/CLIProxyAPI/config.yaml:Z \
  -v ./auths:/home/cpa/.cli-proxy-api:Z \
  -v ./logs:/CLIProxyAPI/logs:Z \
  -v ./plugins:/CLIProxyAPI/plugins:Z \
  localhost/cliproxyapi:local
```

`podman compose up -d` also works with the same compose file. If the bind-mounted files are owned
by your host user, run `export PODMAN_USERNS=keep-id:uid=1000,gid=1000` first; Podman reads it when
it creates the container.
For a systemd-managed service, use the Quadlet unit in `deploy/podman/cliproxyapi.container`.

## Coolify

Use the "Docker Compose" build pack pointed at this repo and branch. Put `config.yaml` in a
persistent storage mount, and keep the auth volume persistent so OAuth logins survive redeploys.

## Notes

- If you change `server.port` or turn on TLS, set `CLIPROXY_HEALTHCHECK_URL`
  (for example `http://127.0.0.1:9000/healthz`).
- The OAuth callback ports only matter while you run a `--*-login` flow inside the container.
  Logging in on your own machine and copying the auth JSON into `auths/` also works.
- `GOMEMLIMIT` is exposed in compose. In a quick test the idle process sat near 110 MB RSS
  with or without it, so most of that is the binary and catalogs, not garbage.
