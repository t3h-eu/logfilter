# Configuration Reference

LogFilter reads JSON configuration files from `/etc/logfilter/` by default, and supports overriding key settings via environment variables (used by Docker Compose and optional in systemd).

## 1. Scorer Configuration (`/etc/logfilter/scorer.json`)

Copy from [`config/scorer.json.example`](../config/scorer.json.example). Set `LOGFILTER_SCORER_CONFIG` to use a different path.

| Key | Default | Description |
| --- | --- | --- |
| `listen` | `127.0.0.1` | HTTP bind address for Vector `/ingest` |
| `port` | `9600` | HTTP bind port |
| `base` | `/srv/logfilter` | Base data directory |
| `window_secs` | `60` | Tumbling window duration in seconds |
| `grace_secs` | `3` | Wait time before closing a window |
| `warmup_windows` | `10` | Minimum windows per key before flagging anomalies |
| `z_threshold` | `4.0` | Minimum `max \|z\|` score to flag a window as anomalous |
| `alpha` | `0.1` | EWMA smoothing factor for normal windows |
| `alpha_anomalous` | `0.02` | Reduced EWMA smoothing factor for anomalous windows |
| `template_min_count` | `20` | Minimum template count in a window to evaluate per-template z-score |
| `new_template_min_count` | `5` | Minimum count of a never-seen template to trigger an anomaly |
| `max_ingest_bytes` | `16777216` | Maximum `/ingest` request body (16 MiB). Larger bodies return HTTP 413 |
| `max_baseline_keys` | `4096` | Maximum `(source, host)` baseline/window keys; least-recently-used keys are evicted |
| `syslog_target` | `["127.0.0.1", 1514]` | `[host, port]` for RFC 5424 TCP output, or `null` to disable |
| `spool` | `true` | Write hourly spool files to `out/spool/` |
| `spool_prefix` | `logfilter` | Filename prefix for hourly spool files |
| `sd_id` | `logfilter@32473` | RFC 5424 structured-data ID |
| `critical_severities` | `["emerg", ..., "err"]` | Severities forwarded immediately |
| `allow_fg_types` | `["utm"]` | FortiGate `type` values forwarded immediately |
| `allow_fg_subtypes` | `["vpn", "system", "ha"]` | FortiGate `subtype` values forwarded immediately |
| `allow_appnames` | `["audit"]` | Syslog `appname` values forwarded immediately |
| `allow_regex` | `["sshd\\[\\d+\\]: ..."]` | Regex list matched against raw message for immediate forwarding |

RFC 5424 output sanitizes CR, LF, and other control characters in host, timestamp, structured-data values, and message text so a single event cannot inject extra syslog records.

**Environment overrides:** `LOGFILTER_SCORER_CONFIG`, `LOGFILTER_BASE`, `LOGFILTER_SCORER_LISTEN`, `LOGFILTER_SCORER_PORT`, `LOGFILTER_SYSLOG_HOST`, `LOGFILTER_SYSLOG_PORT`, `LOGFILTER_SPOOL_PREFIX`, `LOGFILTER_SD_ID`.

## 2. API Configuration (`/etc/logfilter/api.json`)

Copy from [`config/api.json.example`](../config/api.json.example). Set `LOGFILTER_API_CONFIG` to use a different path.

| Key | Default | Description |
| --- | --- | --- |
| `listen` | `0.0.0.0` | Bind address |
| `port` | `8443` | Bind port |
| `base` | `/srv/logfilter` | Base data directory |
| `tls_cert` / `tls_key` | `/etc/logfilter/tls/logfilter.{crt,key}` | Native TLS cert & key. If empty or missing, API serves plain HTTP (useful behind a TLS-terminating reverse proxy or in Docker). When native TLS is enabled the API sends `Strict-Transport-Security`. |
| `tokens` | `/etc/logfilter/api_tokens.json` | Path to SHA-256 Bearer token registry |
| `tenants_file` | `/etc/logfilter/tenants.json` | Path to multi-tenant & proxy identity config |
| `open_read_from` | `["127.0.0.1", "::1"]` | Client IPs allowed read-only admin access without auth (supports `"*"` for isolated local experiments only) |
| `max_window_days` | `7` | Maximum time span for a backfill job |
| `preview_required_hours` | `1` | Windows longer than this require a prior `dry_run=true` preview |
| `max_events_default` / `hard` | `100000` / `1000000` | Backfill event caps |
| `rate_eps_default` / `max` | `200` / `1000` | Syslog replay rate limit (EPS) |
| `regex_timeout_secs` | `0.05` | Per-line timeout when the `regex` fallback engine is used |
| `backfill_job_timeout_secs` | `600` | Overall wall-clock timeout for a backfill job |
| `stats_cache_max` | `64` | Maximum in-memory `/api/v1/stats` cache entries (LRU) |
| `stats_req_per_min` | `30` | Per-viewer rate limit for `/api/v1/stats` |
| `stats_recompute_per_min` | `2` | Global rate limit for admin-only `recompute=full` / `incremental=false` cache rebuilds on `/api/v1/stats` (also enforced single-flight) |
| `stats_timeout_secs` | `300` | Wall-clock timeout for the `logfilter-stats` subprocess used by `/api/v1/stats`. Cold multi-day cache builds and `recompute=full` can exceed the old 90 s limit; raise this if needed. Override with `LOGFILTER_STATS_TIMEOUT_SECS`. |
| *(stats incremental cache)* | `$LOGFILTER_BASE/state/stats-cache/` | On-disk per-file SQLite cache (`*.v5.sqlite`) used by `logfilter-stats` and `/api/v1/stats`. Events are stored as 1-minute rollup tables; strings are interned and queries aggregate those rollups so warm 7d/30d queries stay sub-second while cache size and RSS stay bounded. Cached event windows snap to 60 s minutes when `since`/`until` fall mid-minute; summary lower bounds snap down as well. An aligned `until` includes events exactly at that instant. `--no-cache` still uses exact timestamps. Override the directory with `LOGFILTER_STATS_CACHE` or `logfilter-stats --cache-dir`. The directory lives under `LOGFILTER_BASE` so Docker `read_only: true` and systemd `ReadWritePaths=/srv/logfilter` keep working. Legacy `*.v2.json` / `*.v3.sqlite` / `*.v4.sqlite` cache files are removed on prune. |
| `archive_ssh_host` | `""` | Optional remote raw-log archive host (empty disables SSH check/backfill) |
| `archive_ssh_port` | `22` | SSH port on remote archive host |
| `archive_ssh_user` | `logread` | Restricted SSH user on remote archive host |
| `archive_ssh_key` | `/etc/logfilter/logread_ed25519` | Private SSH key path (mode `0600`) |
| `archive_known_hosts` | `/etc/logfilter/known_hosts` | Pinned SSH host key file |
| `archive_dir` | `/var/log/remote` | Remote archive directory (metadata) |

Backfill `filter.regex` is compiled with Google RE2 (linear time). If RE2 is unavailable, the `regex` module is used with a per-line timeout. Standard-library `re` is not used for user patterns.

**Environment overrides:** `LOGFILTER_API_CONFIG`, `LOGFILTER_BASE`, `LOGFILTER_API_LISTEN`, `LOGFILTER_API_PORT`, `LOGFILTER_TLS_CERT`, `LOGFILTER_TLS_KEY`, `LOGFILTER_TOKENS_FILE`, `LOGFILTER_TENANTS_FILE`, `LOGFILTER_UI_DIR`, `LOGFILTER_OPEN_READ_FROM` (comma-separated), `LOGFILTER_SYSLOG_HOST`, `LOGFILTER_SYSLOG_PORT`, `LOGFILTER_ARCHIVE_SSH_HOST`, `LOGFILTER_ARCHIVE_SSH_PORT`, `LOGFILTER_ARCHIVE_SSH_USER`, `LOGFILTER_ARCHIVE_SSH_KEY`, `LOGFILTER_ARCHIVE_KNOWN_HOSTS`, `LOGFILTER_ARCHIVE_DIR`, `LOGFILTER_STATS_CACHE`, `LOGFILTER_STATS_TIMEOUT_SECS`.

## 3. Bearer Tokens (`/etc/logfilter/api_tokens.json`)

Only SHA-256 hex digests are stored on disk — never plaintext tokens.

Generate a token and its SHA-256 hash:
```bash
TOKEN=$(openssl rand -hex 32)
echo "Plaintext token (save securely): $TOKEN"
printf '%s' "$TOKEN" | sha256sum
```

Put the hash in `/etc/logfilter/api_tokens.json` (mode `0600`, owner `logfilter:logfilter`):
```json
{
  "tokens": [
    {
      "id": "admin",
      "sha256": "<64-char-hex-digest>",
      "scopes": ["preview", "send"],
      "tenant": "admin"
    }
  ]
}
```

The API warns when `api_tokens.json`, the TLS private key, or the archive SSH key is more permissive than `0600`, and refuses to load a world-readable token file.

## 4. Multi-Tenant & Reverse Proxy Identity (`/etc/logfilter/tenants.json`)

Copy from [`config/tenants.json.example`](../config/tenants.json.example). The file is hot-reloaded automatically on `mtime` change without restarting `logfilter-api`.

Identity resolution order for read-only dashboard endpoints:
1. **Trusted Proxy (`trusted_proxies`):** If the TCP peer IP is in `trusted_proxies`, `proxy_key_sha256` **must** be a non-empty SHA-256 hex digest of the shared proxy key. The API verifies `proxy_key_header` against that digest, reads the username from `user_headers` (default `["X-Remote-User"]`), and maps it via `users` to a tenant. Unknown/missing users get `403` (default deny). Bearer tokens are not accepted through trusted proxies. Do not list `X-Forwarded-User` unless a trusted proxy overwrites it; the Nginx example strips that header.
2. **Bearer Token:** Valid `Authorization: Bearer <token>` maps to the token's `tenant` (default `admin_tenant`).
3. **Open Read List (`open_read_from`):** Direct connections from listed IPs receive `admin_tenant` read-only access.
4. Otherwise `401 Unauthorized`.

Each tenant defines:
- `all`: `true` for full visibility. When `all` is `false`, **every non-empty** scope dimension is required (logical AND):
  - `hosts`: exact host names and/or glob patterns (`fw-*`, `sw-?`). Globs in `hosts` are matched the same way as `host_globs`.
  - `host_globs`: additional host glob patterns (kept for compatibility).
  - `sources`: allowed `log.source` values (for example `["syslog"]`).
  - If `all` is `false` and `hosts`, `host_globs`, and `sources` are all empty, the tenant sees **nothing** (fail closed).
- Example: `"hosts": ["fw-*"], "sources": ["syslog"]` matches syslog events from hosts whose name starts with `fw-`. A `json:app` event from `fw-edge-01` is excluded, and a syslog event from `db-01` is excluded.
- `allow_status`: grants access to `/api/v1/status`, `/api/v1/heatmap`, and `/api/v1/heatmap/stream`.
- `allow_backfill`: required for incident backfill endpoints (still requires a Bearer token with `preview` / `send` scopes). Job and incident GET endpoints are limited to the requesting token, the same tenant, or an admin tenant.

Unauthenticated `GET /health` and `GET /api/v1/health` return only `{"status":"ok"}`. Detailed diagnostics, including archive SSH probes, are on authenticated `GET /api/v1/status`.
