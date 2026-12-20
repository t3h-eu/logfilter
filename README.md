# LogFilter — Lightweight SIEM & Dynamic-Baseline Log Pre-Filter

**LogFilter** is a lightweight, self-hosted log pre-filter and anomaly-detection SIEM built on [Vector](https://vector.dev/) and Python (stdlib + FastAPI). It sits in front of (or alongside) a central syslog archive or full SIEM, dramatically reducing routine log noise while immediately forwarding critical events, allowlisted security events, and statistically anomalous 60-second windows.

## Key Features

- **Dynamic "Video Baseline" Anomaly Detection (EWMA z-score):** Groups incoming syslog and NDJSON events into 60-second tumbling windows per `(source, host)`, computes feature vectors (event count, per-template counts, unique src/dst IPs & ports), and compares each window against an online EWMA baseline. Normal repetitive traffic is summarized into one record per window; spikes, new templates, and unexpected silence trigger anomaly forwarding.
- **Immediate Critical & Allowlist Pass-Through:** Critical severities (`emerg`..`err`), security/VPN/HA/audit messages, and configurable regex rules (e.g. SSH auth) bypass batching and are forwarded immediately.
- **Lightweight SIEM Web Dashboard & Live SSE Heatmap:** Single-page web UI (`/ui/index.html`) with dark/light themes, strict CSP, EPS KPIs, event/anomaly inspector, and a live `<canvas>` per-host 60s heatmap streamed over Server-Sent Events (`GET /api/v1/heatmap/stream`) with automatic polling fallback.
- **Multi-Tenant Scopes:** Server-side host and source filtering via `tenants.json` (non-empty dimensions combine with AND; empty restricted scopes fail closed) using trusted reverse-proxy identity headers (`X-Remote-User` plus a required proxy key), Bearer tokens (SHA-256 hashed), or trusted client IPs.
- **On-Demand Raw Archive Backfill:** Optional REST API (`/api/v1/incidents/{id}/backfill`) that reads historical raw logs (plain or `.xz`) from a central archive server over a restricted SSH forced command (`logfilter-export`) with preview guardrails, rate limiting, and audit logging.
- **Zero-Dependency Core:** `scorer.py`, `indexer.py`, and all CLI/maintenance scripts (`logfilter-stats`, `logfilter-handoff`, `logfilter-json-intake`, `logfilter-prune`, `logfilter-export`) use only the Python standard library. Only `api.py` requires FastAPI/Uvicorn/Pydantic.
- **Incremental SQLite Stats Cache:** `logfilter-stats` stores per-file 1-minute rollups in `$LOGFILTER_BASE/state/stats-cache/*.v5.sqlite` so warm 7d/30d Overview queries stay sub-second. On systemd hosts, `logfilter-stats-warm.timer` refreshes that cache every 5 minutes.

## Architecture

```mermaid
flowchart LR
    subgraph Sources["Log Sources"]
        S1["Syslog senders / central rsyslog tee (TCP 5514)"]
        S2["NDJSON drop-in (/srv/logfilter/in/incoming)"]
    end

    subgraph LogFilter["LogFilter Host / Docker Stack"]
        V["Vector<br/>Normalize + Template Enrichment<br/>(disk buffer)"]
        SC["logfilter-scorer (:9600)<br/>60s windows · EWMA z-score<br/>critical / allowlist / anomaly / summary"]
        STORE["/srv/logfilter<br/>poc-sink · spool · ready · features · models"]
        API["logfilter-api (:8443)<br/>FastAPI Dashboard · Live SSE Heatmap<br/>Multi-Tenant · Backfill API"]
        MNT["Timers / Maintenance<br/>handoff · json-intake · prune · index"]
    end

    subgraph Outputs["Consumers & Optional Archive"]
        SIEM["External SIEM / Local Syslog Sink (:1514)"]
        UI["Operators & Tenants (Browser / Reverse Proxy)"]
        ARCH["Optional Central Raw Archive<br/>(SSH forced-command: logfilter-export)"]
    end

    S1 --> V
    S2 --> MNT --> V
    V -->|HTTP POST /ingest| SC
    SC --> STORE
    SC -->|RFC 5424 TCP| SIEM
    STORE --> API
    MNT --> STORE
    UI <-->|HTTPS / SSE| API
    API -.->|SSH list / stream| ARCH
```

## Requirements

### Software & Runtime
| Component | Requirement | Notes |
| --- | --- | --- |
| **OS** | Linux (x86_64 or arm64) | Tested on Rocky Linux 9 / RHEL 9, Debian 12/13, Ubuntu 24.04+ |
| **Python** | **Python 3.11+** (3.12 recommended) | Required for native systemd install; bundled in Docker image |
| **Python packages** | `fastapi`, `uvicorn[standard]`, `pydantic`, `starlette`, `h11`, `google-re2`, `regex` | Install from hashed [`requirements.lock`](requirements.lock); only needed by `api.py` |
| **Vector** | **Vector >= 0.40** | Installed natively or via digest-pinned `timberio/vector:0.64.0-alpine` in Docker |
| **Docker** *(optional)* | Docker Engine >= 24 + Docker Compose v2 | Only for containerized deployment |
| **Optional tools** | `rsyslog`, `openssh-client`, `xz-utils` | Needed for local syslog sink and remote archive backfill |

### Hardware & Ports
- **CPU / RAM:** 2 vCPU, 2–4 GB RAM (handles thousands of EPS comfortably; systemd units cap scorer at 2 GB, API at 1 GB, Vector at 1 GB).
- **Disk:** 20 GB minimum (50–200 GB recommended depending on retention; `logfilter-prune` enforces 80% soft / 90% hard disk caps).
- **Network Ports:**
  - `5514/tcp` — Syslog ingest (Vector). Firewall this port to known senders; do not expose it publicly.
  - `8443/tcp` — Web dashboard, REST API & SSE heatmap (`logfilter-api`). Docker Compose binds this to `127.0.0.1` by default.
  - `9600/tcp` — Internal HTTP ingest between Vector and `logfilter-scorer` (loopback / Docker internal network only).
  - `1514/tcp` *(optional)* — Outbound RFC 5424 syslog target (external SIEM or local rsyslog sink).
  - `9598/tcp` *(optional)* — Vector Prometheus metrics (loopback only).
  - `22/tcp` *(optional, outbound)* — Restricted SSH to a remote raw-log archive host for incident backfill.

## Quick Start (Docker Compose)

1. Clone the repository and create your `.env` file:
   ```bash
   git clone https://github.com/t3h-eu/logfilter.git
   cd logfilter
   cp .env.example .env
   ```
2. Start the stack (Vector, Scorer, API, and Maintenance):
   ```bash
   docker compose up -d --build
   ```
3. Send a test syslog event (TCP 5514):
   ```bash
   printf '<131>1 %s test-host sshd - - - Failed password for invalid user admin from 192.0.2.55 port 51234 ssh2\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" | nc -q 1 127.0.0.1 5514
   ```
4. Check health and open the dashboard:
   - `curl http://127.0.0.1:8443/health` returns `{"status":"ok"}`.
   - The API is published on **http://127.0.0.1:8443**. Docker NATs the client address, so create a Bearer token (see [`docs/configuration.md`](docs/configuration.md)) or, on a trusted workstation only, set `LOGFILTER_OPEN_READ_FROM=*` in `.env`.

> **Security note:** `.env.example` defaults `LOGFILTER_OPEN_READ_FROM` to `127.0.0.1,::1` and Compose binds the API to localhost. Firewall `5514/tcp` to intended syslog senders. Configure Bearer tokens or a trusted reverse proxy before exposing LogFilter (see [`docs/configuration.md`](docs/configuration.md) and [`docs/install-docker.md`](docs/install-docker.md)).

For detailed Docker setup (TLS, reverse proxy, custom configs, backups), see **[docs/install-docker.md](docs/install-docker.md)**.

## Native Installation (systemd Services)

LogFilter ships with hardened `systemd` unit and timer files in [`systemd/`](systemd/) (`ProtectSystem=strict`, `NoNewPrivileges=yes`, `MemoryMax`, dedicated `logfilter` user).

See the complete step-by-step guide in **[docs/install-systemd.md](docs/install-systemd.md)**.

## Documentation

- **[Architecture & Scoring Model](docs/architecture.md)** — Pipeline, Vector enrichment, EWMA z-score math, data layout, live heatmap/SSE, and backfill flow.
- **[Configuration Reference](docs/configuration.md)** — `scorer.json`, `api.json`, `tenants.json`, `api_tokens.json`, `vector.yaml`, and environment variables.
- **[REST API & SSE Reference](docs/api.md)** — Endpoints, authentication modes, multi-tenant isolation, and `curl` examples.
- **[Native systemd Installation Guide](docs/install-systemd.md)** — Full Linux installation as systemd services and timers, TLS, Nginx reverse proxy (`X-Accel-Buffering: no`), and firewall rules.
- **[Docker Compose Deployment Guide](docs/install-docker.md)** — Running, configuring, testing, and backing up the containerized stack.

## CLI Statistics

Run `logfilter-stats` directly on the host (or via `docker compose exec api logfilter-stats`) for on-demand terminal summaries:

```bash
logfilter-stats --since -1h
logfilter-stats --since -24h --tenant network-ops --json
logfilter-stats --since -1h --full-recompute --json
```

By default `logfilter-stats` reuses a compact per-file SQLite cache in `$LOGFILTER_BASE/state/stats-cache/` (`*.v5.sqlite` 1-minute rollups) and only re-parses new, appended, or replaced sink files. Cached queries snap mid-minute `since`/`until` event bounds to whole 60 s minutes and use the snapped lower bound for summaries; an aligned `until` includes events exactly at that instant. `--no-cache` still uses exact timestamps. Use `--full-recompute` to rescan every selected file and refresh the cache, or `--no-cache` to skip the cache entirely. The dashboard Overview refresh is incremental by default and offers **Plný přepočet** for a full recompute. `/api/v1/stats` waits up to `stats_timeout_secs` (default 300 s) for the subprocess. On systemd hosts, enable `logfilter-stats-warm.timer` so the 7 d cache is refreshed every 5 minutes outside the API cgroup.

## Releasing

Official releases are published by the [`release`](.github/workflows/release.yml) workflow when a semver tag such as `v0.1.0` is pushed.

1. Set the same version in [`pyproject.toml`](pyproject.toml) (`project.version`) and [`logfilter/__init__.py`](logfilter/__init__.py) (`__version__`).
2. Merge the version bump to `main`.
3. Create and push an annotated tag:

```bash
git checkout main
git pull origin main
git tag -a v0.1.0 -m "v0.1.0"
git push origin v0.1.0
```

The workflow checks that the tag (without the leading `v`) matches `project.version`, runs `pytest`, builds `logfilter-<version>.tar.gz`, a Python wheel, and `SHA256SUMS`, then publishes a GitHub Release with generated notes. Use **Actions → release → Run workflow** for a dry-run build that does not publish a release.

## License

Copyright (C) 2026 t3h-eu contributors.

This project is licensed under the **GNU General Public License v3.0 or later (GPL-3.0-or-later)** — see the [LICENSE](LICENSE) file for the full text.
