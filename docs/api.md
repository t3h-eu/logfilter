# REST API & SSE Reference

`logfilter-api` listens on port `8443` (HTTPS when TLS certs are configured, HTTP otherwise). OpenAPI/Swagger docs are disabled by default (`docs_url=None`).

## Authentication

- **Dashboard & read endpoints:** Trusted proxy user header (`X-Remote-User`), `Authorization: Bearer <token>`, or client IP listed in `open_read_from`.
- **Incident backfill endpoints:** Always require `Authorization: Bearer <token>` with `preview` (dry-run) or `send` (live run) scope and a tenant with `allow_backfill: true`.

## Endpoints

### Health
- `GET /health` and `GET /api/v1/health`
  - Returns `{"status": "ok", ...}` (minimal `{"status": "ok"}` when called through a trusted reverse proxy).

### Dashboard & Multi-Tenant Read API
- `GET /` — Lightweight SIEM single-page web UI (with strict per-load CSP hashes).
- `GET /favicon.svg` — Shield + pulse SVG icon.
- `GET /api/v1/whoami` — Returns current viewer identity, tenant label, permissions, and available tenant list (for admins).
- `GET /api/v1/stats?since=1h[&tenant=...][&source=...]`
  - `since`: `15m`, `1h`, `6h`, `24h`, or `7d`.
  - Returns EPS metrics (`current`, `avg`, `min`, `p95`, `max`), reduction ratios, window counts, top templates, and breakdowns by host, reason, severity, and source.
- `GET /api/v1/events?limit=100[&reason=...][&host=...][&q=...][&tenant=...][&source=...]`
  - Scans recent sink files (newest first) and returns matching events with full raw JSON payload.
  - `reason`: `critical`, `anomaly`, `allowlist`, `summary`, or `incident_backfill`.
- `GET /api/v1/status` *(requires `allow_status: true`)*
  - Returns API version, archive SSH reachability (`archive_ssh`), systemd unit states (when available), disk usage of `LOGFILTER_BASE`, scorer counters, raw archive index summary, and latest sink event timestamp.

### Live Heatmap & Server-Sent Events (SSE)
- `GET /api/v1/heatmap?minutes=60` *(requires `allow_status: true`)*
  - `minutes`: `30`, `60`, or `180`.
  - Returns the top 48 most active hosts and per-minute buckets (raw count, forwarded count, anomaly flag, max z-score, critical flag).
- `GET /api/v1/heatmap/stream?minutes=60` *(requires `allow_status: true`)*
  - Server-Sent Events stream (`text/event-stream`, `Cache-Control: no-cache`, `X-Accel-Buffering: no`).
  - Pushes updated heatmap snapshots every 3 seconds.
  - Enforces a concurrency cap of **8 simultaneous SSE streams** (returns `429 Too Many Requests` when exceeded). The web UI automatically falls back to 5-second polling if SSE is unavailable or when authenticating with a Bearer token.

### Incident Backfill API
- `POST /api/v1/incidents/{incident_id}/backfill`
  - Starts a backfill job from the remote raw-log archive.
  - Guardrails: max window `7` days, `dry_run: true` preview mandatory for windows > 1 hour (matched by query hash), `confirm: true` required for live runs, 1 active job at a time, 10 requests/min/token, full JSONL audit trail in `/srv/logfilter/audit/`.
- `GET /api/v1/jobs/{job_id}` — Job status, matched/sent counts, sample lines (for previews), and output paths.
- `POST /api/v1/jobs/{job_id}/cancel` — Cancels a queued or running backfill job.
- `GET /api/v1/incidents/{incident_id}` — Lists all jobs and generated output files for an incident.

## Example `curl` Commands

```bash
# Health check
curl -s http://127.0.0.1:8443/health | jq .

# Dashboard stats with Bearer token
curl -s -H "Authorization: Bearer $LOGFILTER_TOKEN"   "https://logfilter.example.com:8443/api/v1/stats?since=1h" | jq .

# Preview an incident backfill (dry_run)
curl -s -X POST -H "Authorization: Bearer $LOGFILTER_TOKEN"   -H "Content-Type: application/json"   -d '{
    "from": "2026-12-18T10:00:00Z",
    "to": "2026-12-18T12:00:00Z",
    "hosts": ["fw-edge-01"],
    "contains": "192.0.2.55",
    "dry_run": true
  }'   "https://logfilter.example.com:8443/api/v1/incidents/INC-2026-001/backfill" | jq .
```
