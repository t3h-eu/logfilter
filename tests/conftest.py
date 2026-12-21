"""Shared fixtures for LogFilter regression tests."""
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

TMP = Path(tempfile.mkdtemp(prefix="logfilter-test-"))
BASE = TMP / "srv"
ETC = TMP / "etc"
for d in (
    BASE / "audit", BASE / "features", BASE / "models", BASE / "state" / "jobs",
    BASE / "out" / "poc-sink", BASE / "out" / "ready" / "incidents", BASE / "out" / "spool",
    BASE / "in" / "incoming", BASE / "in" / "json", BASE / "in" / "done",
    ETC,
):
    d.mkdir(parents=True, exist_ok=True)

TOKENS_PATH = ETC / "api_tokens.json"
TENANTS_PATH = ETC / "tenants.json"
API_CFG_PATH = ETC / "api.json"
SCORER_CFG_PATH = ETC / "scorer.json"

ADMIN_TOKEN = "admin-token-value-do-not-use-in-prod"
OPS_TOKEN = "ops-token-value-do-not-use-in-prod"
OTHER_TOKEN = "other-token-value-do-not-use-in-prod"
PROXY_KEY = "proxy-shared-key-do-not-use-in-prod"


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def write_secret(path: Path, obj) -> None:
    path.write_text(json.dumps(obj, indent=2) + "\n")
    os.chmod(path, 0o600)


def default_tenants():
    return {
        "trusted_proxies": [],
        "open_read_from": [],
        "user_headers": ["X-Remote-User"],
        "allow_basic_user_from_trusted_proxy": False,
        "proxy_key_header": "X-Logfilter-Proxy-Key",
        "proxy_key_sha256": sha256_hex(PROXY_KEY),
        "admin_tenant": "admin",
        "tenants": {
            "admin": {"label": "Admin", "all": True, "allow_status": True, "allow_backfill": True},
            "network-ops": {
                "label": "Network Ops",
                "all": False,
                "hosts": ["fw-*", "sw-*", "router-*"],
                "host_globs": [],
                "sources": ["syslog"],
                "allow_status": False,
                "allow_backfill": False,
            },
            "backfill-ops": {
                "label": "Backfill Ops",
                "all": False,
                "hosts": ["fw-*"],
                "sources": ["syslog"],
                "allow_status": False,
                "allow_backfill": True,
            },
            "empty-scope": {
                "label": "Empty",
                "all": False,
                "hosts": [],
                "host_globs": [],
                "sources": [],
                "allow_status": False,
                "allow_backfill": False,
            },
        },
        "users": {"alice": "admin", "bob": "network-ops"},
    }


write_secret(TOKENS_PATH, {
    "tokens": [
        {"id": "admin", "sha256": sha256_hex(ADMIN_TOKEN), "scopes": ["preview", "send"], "tenant": "admin"},
        {"id": "ops", "sha256": sha256_hex(OPS_TOKEN), "scopes": ["preview", "send"], "tenant": "backfill-ops"},
        {"id": "other", "sha256": sha256_hex(OTHER_TOKEN), "scopes": ["preview", "send"], "tenant": "backfill-ops"},
        {"id": "nobackfill", "sha256": sha256_hex("nobackfill-token"), "scopes": ["preview"], "tenant": "network-ops"},
    ]
})
TENANTS_PATH.write_text(json.dumps(default_tenants(), indent=2) + "\n")
API_CFG_PATH.write_text(json.dumps({
    "listen": "127.0.0.1",
    "port": 8443,
    "base": str(BASE),
    "tls_cert": "",
    "tls_key": "",
    "tokens": str(TOKENS_PATH),
    "tenants_file": str(TENANTS_PATH),
    "open_read_from": [],
    "stats_cache_secs": 15,
    "stats_cache_max": 64,
    "stats_req_per_min": 30,
    "req_per_min": 1000,
}) + "\n")
SCORER_CFG_PATH.write_text(json.dumps({
    "listen": "127.0.0.1",
    "port": 9600,
    "base": str(BASE),
    "syslog_target": None,
    "spool": True,
    "max_ingest_bytes": 16 * 1024 * 1024,
    "max_baseline_keys": 8,
    "warmup_windows": 1,
}) + "\n")

os.environ["LOGFILTER_BASE"] = str(BASE)
os.environ["LOGFILTER_API_CONFIG"] = str(API_CFG_PATH)
os.environ["LOGFILTER_TOKENS_FILE"] = str(TOKENS_PATH)
os.environ["LOGFILTER_TENANTS_FILE"] = str(TENANTS_PATH)
os.environ["LOGFILTER_UI_DIR"] = str(ROOT / "logfilter" / "ui")
os.environ["LOGFILTER_SCORER_CONFIG"] = str(SCORER_CFG_PATH)
os.environ["LOGFILTER_STATS_BIN"] = str(ROOT / "scripts" / "logfilter-stats")
os.environ["LOGFILTER_OPEN_READ_FROM"] = ""
os.environ["LOGFILTER_TLS_CERT"] = ""
os.environ["LOGFILTER_TLS_KEY"] = ""


@pytest.fixture(scope="session")
def repo_root():
    return ROOT


@pytest.fixture(scope="session")
def api_mod():
    import logfilter.api as api
    api.CFG["base"] = str(BASE)
    api.BASE = str(BASE)
    api.CFG["tokens"] = str(TOKENS_PATH)
    api.CFG["tenants_file"] = str(TENANTS_PATH)
    api.CFG["tls_cert"] = ""
    api.CFG["tls_key"] = ""
    api._TEN["mtime"] = None
    api._TEN["data"] = None
    return api


@pytest.fixture
def client(api_mod):
    from fastapi.testclient import TestClient
    TENANTS_PATH.write_text(json.dumps(default_tenants(), indent=2) + "\n")
    api_mod._TEN["mtime"] = None
    api_mod._TEN["data"] = None
    api_mod.RATE.clear()
    api_mod.STATS_RATE.clear()
    api_mod.STATS_RECOMPUTE_RATE.clear()
    api_mod.STATS_CACHE.clear()
    api_mod.JOBS.clear()
    api_mod.CFG["stats_req_per_min"] = 30
    api_mod.CFG["stats_recompute_per_min"] = 2
    api_mod.CFG["tls_cert"] = ""
    api_mod.CFG["tls_key"] = ""
    return TestClient(api_mod.app)


@pytest.fixture
def admin_headers():
    return {"Authorization": "Bearer " + ADMIN_TOKEN}


@pytest.fixture
def ops_headers():
    return {"Authorization": "Bearer " + OPS_TOKEN}


@pytest.fixture
def other_headers():
    return {"Authorization": "Bearer " + OTHER_TOKEN}


def write_sink(records):
    path = BASE / "out" / "poc-sink" / "20261219.ndjson"
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records))
    return path


@pytest.fixture
def sink_records():
    recs = [
        {"@timestamp": "2026-12-19T12:00:00.000000Z", "host": {"name": "fw-edge-01"},
         "log": {"source": "syslog"}, "event": {"severity": "err"},
         "message": "Failed password", "logfilter": {"decision": "pass", "reason": "critical",
         "forwarded_at": "2026-12-19T12:00:01.000000Z", "window_id": "2026-12-19T12:00:00Z/syslog/fw-edge-01"}},
        {"@timestamp": "2026-12-19T12:00:02.000000Z", "host": {"name": "db-01"},
         "log": {"source": "syslog"}, "event": {"severity": "err"},
         "message": "db error", "logfilter": {"decision": "pass", "reason": "critical",
         "forwarded_at": "2026-12-19T12:00:03.000000Z", "window_id": "2026-12-19T12:00:00Z/syslog/db-01"}},
        {"@timestamp": "2026-12-19T12:00:04.000000Z", "host": {"name": "fw-edge-01"},
         "log": {"source": "json:app"}, "event": {"severity": "info"},
         "message": "app log", "logfilter": {"decision": "pass", "reason": "allowlist",
         "forwarded_at": "2026-12-19T12:00:05.000000Z", "window_id": "2026-12-19T12:00:00Z/json:app/fw-edge-01"}},
        {"@timestamp": "2026-12-19T12:01:00.000000Z", "host": {"name": "fw-edge-01"},
         "log": {"source": "syslog"}, "event": {"severity": "info"},
         "message": "logfilter window summary",
         "logfilter": {"decision": "summary", "reason": "summary", "window_id": "2026-12-19T12:00:00Z/syslog/fw-edge-01",
                       "window_start": "2026-12-19T12:00:00Z", "forwarded": 1, "would_drop": 4,
                       "features": {"count": 5}, "forwarded_at": "2026-12-19T12:01:00.000000Z"}},
    ]
    write_sink(recs)
    return recs
