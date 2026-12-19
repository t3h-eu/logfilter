# Docker Compose Deployment Guide

LogFilter provides a ready-to-run `docker-compose.yml` stack containing four services:

| Service | Image / Build | Purpose |
| --- | --- | --- |
| `scorer` | Built from `Dockerfile` | Dynamic-baseline EWMA z-score scorer listening on `scorer:9600` (internal network only) |
| `vector` | `timberio/vector:0.64.0-alpine` (digest-pinned) | Syslog TCP `:5514` + NDJSON ingest, normalization & template enrichment |
| `api` | Built from `Dockerfile` | FastAPI dashboard, live SSE heatmap, multi-tenant & backfill API on `127.0.0.1:8443` |
| `maintenance` | Built from `Dockerfile` | Runs `logfilter-json-intake` (1m), `logfilter-handoff` (5m), and `logfilter-prune` (1h) |

The Python image is `python:3.12-slim` pinned by digest. Runtime packages are installed from the hashed lockfile `requirements.lock`.

## 1. Quick Start

```bash
git clone https://github.com/t3h-eu/logfilter.git
cd logfilter
cp .env.example .env
docker compose up -d --build
```

The API is published on **localhost only** (`127.0.0.1:8443`). Default `LOGFILTER_OPEN_READ_FROM` is `127.0.0.1,::1`. Because Docker NATs published ports, a browser on the host usually does **not** appear as `127.0.0.1` inside the API container. For local dashboard access, either:

- create a Bearer token and paste it into the UI, or
- set `LOGFILTER_OPEN_READ_FROM=*` in `.env` **only** on a trusted workstation where port 8443 is bound to localhost.

Check container health:
```bash
docker compose ps
curl -s http://127.0.0.1:8443/health
```

`GET /health` returns `{"status":"ok"}`. Detailed diagnostics require authentication on `GET /api/v1/status`.

## 2. Sending Test Events

### Syslog (TCP 5514)
```bash
printf '<131>1 %s fw-edge-01 sshd - - - Failed password for invalid user root from 192.0.2.99 port 44210 ssh2\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" | nc -q 1 127.0.0.1 5514
```

Firewall `5514/tcp` so that only intended syslog senders can reach Vector. Do not expose `5514/tcp` to the public Internet.

### NDJSON Drop-In
```bash
docker compose exec api sh -c 'mkdir -p /srv/logfilter/in/incoming/myapp && echo "{\"@timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"host\":\"app-01\",\"severity\":\"error\",\"message\":\"Database connection timeout\"}" > /srv/logfilter/in/incoming/myapp/test.ndjson'
```

View CLI statistics inside the container:
```bash
docker compose exec api logfilter-stats --since -15m
docker compose exec api logfilter-stats --since -15m --full-recompute
docker compose exec api logfilter-stats --since -7d --json --top 15
```

## 3. Production Hardening in Docker

1. **Keep the API on localhost** (`127.0.0.1:8443`) or place it behind a reverse proxy. Do not publish `8443` on `0.0.0.0`.
2. **Restrict open dashboard access:** keep `LOGFILTER_OPEN_READ_FROM` at `127.0.0.1,::1` or leave it empty and use Bearer tokens / a trusted reverse proxy.
3. **Firewall `5514/tcp`** to known syslog sources (central rsyslog, network devices). Compose publishes this port because senders must reach Vector.
4. **Mount `api_tokens.json` and `tenants.json`:** Create your production config files from `config/*.example` and mount them read-only into the `api` service. Token files must be mode `0600`:
   ```yaml
   services:
     api:
       volumes:
         - logfilter-data:/srv/logfilter
         - ./api_tokens.json:/etc/logfilter/api_tokens.json:ro
         - ./tenants.json:/etc/logfilter/tenants.json:ro
   ```
5. **Terminate TLS at a reverse proxy** (Nginx, Caddy, Traefik, or Nginx Proxy Manager) with buffering disabled for `/api/v1/heatmap/stream`, or mount TLS certs into `/etc/logfilter/tls` and set `LOGFILTER_TLS_CERT` / `LOGFILTER_TLS_KEY` in `.env`. Private keys must be mode `0600`. When native TLS is enabled, the API sends HSTS.
6. **Forward to an external SIEM (optional):** Set `LOGFILTER_SYSLOG_HOST` and `LOGFILTER_SYSLOG_TARGET_PORT` in `.env`. The scorer joins an outbound network for this path; `/ingest` stays on the internal Docker network.
7. Compose already drops Linux capabilities, sets `no-new-privileges`, uses a read-only root filesystem with tmpfs `/tmp`, and applies memory limits.

## 4. Network Layout

| Network | Internal | Members | Purpose |
| --- | --- | --- | --- |
| `frontend` | no | `vector`, `api` | Published syslog (`5514`) and localhost API (`8443`) |
| `backend` | yes | `scorer`, `vector`, `maintenance` | Vector → scorer `/ingest` on `9600` |
| `outbound` | no | `scorer`, `api` | Optional SIEM syslog and archive SSH |

`scorer:9600` is not published on the host.

## 5. Persistence & Backups

All LogFilter state (EWMA baseline `models/baseline.json`, daily `out/poc-sink/`, `features/`, `audit/`, `state/`) lives in the named volume `logfilter-data`.

To back up the EWMA baseline and state:
```bash
docker run --rm -v logfilter_logfilter-data:/data:ro -v "$(pwd)":/backup alpine \
  tar czf /backup/logfilter-state-$(date +%Y%m%d).tar.gz -C /data models state audit
```
