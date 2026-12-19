# Architecture & Scoring Model

LogFilter acts as a **shadow-mode pre-filter and Lightweight SIEM**. It never modifies or deletes your primary raw log archive; instead, it receives a copy of incoming logs, scores them in real time, forwards only high-signal events and compact window summaries, and offers an on-demand backfill path when an incident requires full raw logs.

## Data Flow

1. **Ingest (Vector):**
   - **Syslog TCP (`:5514`)**: Accepts RFC 5424 and RFC 3164 messages (for example, via an rsyslog `omfwd` tee with a disk-assisted queue and `timeoutEnqueue="0"` so the central archive is never blocked).
   - **NDJSON Files (`/srv/logfilter/in/json/<source>/*.ndjson`)**: Drop-in JSON logs moved from `in/incoming/` by `logfilter-json-intake` (regular files only; archived as copies in `in/done/` and removed by Vector 300 s after EOF).
2. **Normalization & Template Enrichment (Vector VRL):**
   - Normalizes timestamps to UTC ISO-8601, extracts `host.name`, `event.severity`, `log.source`, and `message`.
   - Parses FortiGate key-value logs (`devname=` & `logid=`) into structured `.fg` fields and a semantic template (`fg/<type>/<subtype>/<action>/<level>/<logdesc>`).
   - Generalizes all other messages by replacing IPv4 addresses with `<IP>`, hex strings with `<HEX>`, and numbers with `<N>`, producing a normalized template and 12-char MD5 `template_id`.
   - Batches up to 2,000 events (or 1 s timeout) over HTTP POST to `logfilter-scorer` with a 1 GB disk buffer.
3. **Dynamic Baseline Scorer (`logfilter-scorer`, `:9600`):**
   - **Immediate pass-through:** Events matching `critical_severities`, `allow_fg_types` / `allow_fg_subtypes`, `allow_appnames`, or `allow_regex` are emitted immediately with reason `critical` or `allowlist`.
   - **60-second tumbling windows:** Events are grouped per `(log.source, host.name)` in processing time with a 3 s grace period.
   - **Feature vector & EWMA z-score:** When a window closes, the scorer computes total event count, per-template counts, and unique src/dst IP/port counts. Each metric is compared against an exponentially weighted moving average (EWMA) mean and variance (`alpha=0.1` for normal windows, `alpha_anomalous=0.02` for anomalous windows to avoid poisoning the baseline).
   - **Decision:** After `warmup_windows` (default 10), if `max |z| >= z_threshold` (default `4.0`) — or if a new template exceeds `new_template_min_count` — the window is flagged `anomaly` and its events are forwarded. Known active hosts that emit zero events in a closed window trigger a silence record.
   - **Summary:** Every closed window emits one compact `summary` record containing the window's raw/forwarded/dropped counts, score, and top features.
4. **Outputs & Storage (`/srv/logfilter`):**
   - `out/poc-sink/YYYYMMDD.ndjson[.gz]` — Daily NDJSON sink read by the dashboard, API, and `logfilter-stats`.
   - `out/spool/<prefix>-YYYYmmddTHH.ndjson` — Hourly spool handed off by `logfilter-handoff` every 5 minutes to `out/ready/*.ndjson.gz` with `.sha256` and `.manifest.json`.
   - `features/YYYYMMDD.ndjson` — Per-window feature records used by the live heatmap and offline analysis.
   - `models/baseline.json` & `state/counters.json` — Persisted EWMA state and cumulative counters.
   - **RFC 5424 Syslog (optional):** Forwarded events and summaries can be sent over TCP to an external SIEM or local rsyslog receiver (`syslog_target`) with structured data `[logfilter@32473 score="..." window="..." decision="..." reason="..." tpl="..."]`.
5. **Web Dashboard, Live Heatmap & Backfill API (`logfilter-api`, `:8443`):**
   - Serves the single-page UI (`/`) with dynamic CSP SHA-256 hashes computed for inline `<style>` and `<script>`.
   - **Overview stats:** `GET /api/v1/stats` shells out to `logfilter-stats` with a configurable `stats_timeout_secs` (default 300 s). Incremental mode (default) reuses a per-file SQLite cache in `state/stats-cache/`, keyed by `(dev, ino, size, mtime_ns)`, and re-parses only appended or replaced sink files. Strings are interned and events are stored as 1-minute rollup tables (`evt_min`, `tpl_min`, `fg_min`) so warm 7d/30d queries aggregate minutes instead of scanning one row per event. Cached event windows snap to 60 s minutes when `since`/`until` fall mid-minute, with the same lower bound for summaries; an aligned upper bound includes events exactly at that instant. `--no-cache` still uses exact timestamps. Tenant/host/source filters remain exact. Callers can request `recompute=full` for a complete rescan. On systemd hosts, `logfilter-stats-warm.timer` refreshes the 7 d cache every 5 minutes outside the API cgroup.
   - **Live Heatmap:** `GET /api/v1/heatmap` and SSE `GET /api/v1/heatmap/stream` (with `X-Accel-Buffering: no`, 3 s update cadence, max 8 concurrent streams returning `429` above limit) render the top 48 hosts across 30 min / 60 min / 3 h of 60-second windows in raw activity (log scale) or anomaly (z-score) mode.
   - **Incident Backfill:** Reads `state/raw-index.json` (maintained by `indexer.py`), streams matching time-window files from a remote archive host via restricted SSH (`logfilter-export`), filters events, and delivers them to `out/ready/incidents/`, the local sink, and optionally RFC 5424 syslog.

## Directory Layout under `/srv/logfilter`

| Path | Purpose |
| --- | --- |
| `in/incoming/` | Drop-in directory for external NDJSON producers |
| `in/json/<source>/` | Active ingest directory watched by Vector |
| `in/done/` | Copied archive of ingested NDJSON files |
| `out/poc-sink/` | Daily NDJSON files (current day plain, older days `.gz`) |
| `out/spool/` | Open hourly spool files written by `scorer.py` |
| `out/ready/` | Closed hourly `.ndjson.gz` + `.sha256` + `.manifest.json` packages |
| `out/ready/incidents/` | Backfill incident output packages |
| `features/` | Daily per-window feature vectors (60 s granularity) |
| `models/` | Persisted EWMA baseline (`baseline.json`) |
| `state/` | `counters.json`, `raw-index.json`, `jobs/*.json`, and `stats-cache/` (incremental per-file `*.v5.sqlite` Overview/stats rollup cache) |
| `audit/` | Append-only JSONL API audit trail |
