# Docker Compose Deployment Guide

LogFilter provides a ready-to-run `docker-compose.yml` stack containing four services:

| Service | Image / Build | Purpose |
| --- | --- | --- |
| `scorer` | Built from `Dockerfile` | Dynamic-baseline EWMA z-score scorer listening on `scorer:9600` |
| `vector` | `timberio/vector:0.44.0-alpine` | Syslog TCP `:5514` + NDJSON ingest, normalization & template enrichment |
| `api` | Built from `Dockerfile` | FastAPI dashboard, live SSE heatmap, multi-tenant & backfill API on `:8443` |
| `maintenance` | Built from `Dockerfile` | Runs `logfilter-json-intake` (1m), `logfilter-handoff` (5m), and `logfilter-prune` (1h) |

## 1. Quick Start

```bash
git clone https://github.com/t3h-eu/logfilter.git
cd logfilter
cp .env.example .env
docker compose up -d --build
```

Check container health:
```bash
docker compose ps
curl -s http://127.0.0.1:8443/health
```

## 2. Sending Test Events

### Syslog (TCP 5514)
```bash
printf '<131>1 %s fw-edge-01 sshd - - - Failed password for invalid user root from 192.0.2.99 port 44210 ssh2\n' \
  "$(date -u +%Y-%m-%dT%H:%M:%SZ)" | nc -q 1 127.0.0.1 5514
```

### NDJSON Drop-In
```bash
docker compose exec api sh -c 'mkdir -p /srv/logfilter/in/incoming/myapp && echo "{\"@timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"host\":\"app-01\",\"severity\":\"error\",\"message\":\"Database connection timeout\"}" > /srv/logfilter/in/incoming/myapp/test.ndjson'
```

View CLI statistics inside the container:
```bash
docker compose exec api logfilter-stats --since -15m
```

## 3. Production Hardening in Docker

1. **Restrict open dashboard access:** In `.env`, remove `*` from `LOGFILTER_OPEN_READ_FROM` (set it to `127.0.0.1` or empty).
2. **Mount `api_tokens.json` and `tenants.json`:** Create your production config files from `config/*.example` and mount them read-only into the `api` service:
   ```yaml
   services:
     api:
       volumes:
         - logfilter-data:/srv/logfilter
         - ./api_tokens.json:/etc/logfilter/api_tokens.json:ro
         - ./tenants.json:/etc/logfilter/tenants.json:ro
   ```
3. **Terminate TLS at a reverse proxy** (Nginx, Caddy, Traefik, or Nginx Proxy Manager) with buffering disabled for `/api/v1/heatmap/stream`, or mount TLS certs into `/etc/logfilter/tls` and set `LOGFILTER_TLS_CERT` / `LOGFILTER_TLS_KEY` in `.env`.
4. **Forward to an external SIEM (optional):** Set `LOGFILTER_SYSLOG_HOST` and `LOGFILTER_SYSLOG_TARGET_PORT` in `.env`.

## 4. Persistence & Backups

All LogFilter state (EWMA baseline `models/baseline.json`, daily `out/poc-sink/`, `features/`, `audit/`, `state/`) lives in the named volume `logfilter-data`.

To back up the EWMA baseline and state:
```bash
docker run --rm -v logfilter_logfilter-data:/data:ro -v "$(pwd)":/backup alpine \
  tar czf /backup/logfilter-state-$(date +%Y%m%d).tar.gz -C /data models state audit
```
