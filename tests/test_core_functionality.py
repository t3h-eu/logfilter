"""Core functionality: UI, whoami, events, heatmap, stats, prune, handoff."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from tests.conftest import ADMIN_TOKEN, BASE, PROXY_KEY, ROOT, TENANTS_PATH, default_tenants


def test_ui_and_favicon(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "LogFilter" in r.text
    assert "Content-Security-Policy" in r.headers
    r = client.get("/favicon.svg")
    assert r.status_code == 200
    assert "svg" in r.text


def test_whoami_admin_token(client, admin_headers, api_mod):
    tenants = default_tenants()
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    r = client.get("/api/v1/whoami", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["viewer"]["tenant"] == "admin"
    assert body["viewer"]["all"] is True
    ids = {t["id"] for t in body["tenants"]}
    assert "network-ops" in ids


def test_events_and_stats(client, admin_headers, sink_records):
    r = client.get("/api/v1/events?limit=10", headers=admin_headers)
    assert r.status_code == 200, r.text
    events = r.json()["events"]
    assert len(events) >= 3
    r = client.get("/api/v1/stats?since=7d", headers=admin_headers)
    assert r.status_code in (200, 502), r.text
    if r.status_code == 200:
        data = r.json()
        assert "eps" in data
        assert data["viewer"]["tenant"] == "admin"


def test_heatmap_snapshot(client, admin_headers):
    feat = BASE / "features" / "20261219.ndjson"
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(time.time() // 60 * 60)))
    feat.write_text(json.dumps({
        "window_id": now + "/syslog/fw-edge-01",
        "window_start": now,
        "source": "syslog",
        "host": "fw-edge-01",
        "decision": "normal",
        "anomaly_score": 0.2,
        "features": {"count": 12},
    }) + "\n")
    r = client.get("/api/v1/heatmap?minutes=60", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert "hosts" in body and "cells" in body and "minutes" in body


def test_heatmap_requires_allow_status(client, api_mod):
    tenants = default_tenants()
    tenants["trusted_proxies"] = ["testclient"]
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    r = client.get("/api/v1/heatmap?minutes=60", headers={
        "X-Remote-User": "bob",
        "X-Logfilter-Proxy-Key": PROXY_KEY,
    })
    assert r.status_code == 403


def test_unauthenticated_dashboard_denied_without_open_read(client, api_mod):
    tenants = default_tenants()
    tenants["trusted_proxies"] = []
    tenants["open_read_from"] = []
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    r = client.get("/api/v1/whoami")
    assert r.status_code == 401


def test_stats_cli_unfiltered(sink_records):
    out = subprocess.check_output(
        [sys.executable, str(ROOT / "scripts" / "logfilter-stats"),
         "--base", str(BASE), "--since", "-7d", "--json"],
        text=True,
    )
    data = json.loads(out)
    assert data["events"]["forwarded"] >= 1


def test_prune_dry_run(tmp_path):
    base = tmp_path / "p"
    (base / "out" / "poc-sink").mkdir(parents=True)
    (base / "models").mkdir()
    old = base / "out" / "poc-sink" / "old.ndjson"
    old.write_text("x\n")
    past = time.time() - 40 * 86400
    os.utime(old, (past, past))
    out = subprocess.check_output(
        [sys.executable, str(ROOT / "scripts" / "logfilter-prune"), "--base", str(base), "--dry-run"],
        text=True,
    )
    assert "old.ndjson" in out


def test_json_example_files_and_compose(repo_root):
    subprocess.check_call(
        ["docker", "compose", "-f", str(repo_root / "docker-compose.yml"), "config"],
        cwd=str(repo_root),
        stdout=subprocess.DEVNULL,
    )
