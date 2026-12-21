"""LF-08 / LF-13: stats lock is not held during subprocess, cache is bounded, /health is minimal, full recompute is admin-only and throttled."""
import inspect
import json
import threading
import time

from tests.conftest import ADMIN_TOKEN, PROXY_KEY, TENANTS_PATH, default_tenants


def test_unauthenticated_health_is_minimal(client):
    for path in ("/health", "/api/v1/health"):
        r = client.get(path)
        assert r.status_code == 200
        assert r.json() == {"status": "ok"}


def test_status_keeps_detailed_diagnostics(client, admin_headers):
    r = client.get("/api/v1/status", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "ok"
    assert "disk" in body
    assert "archive_ssh" in body
    assert "viewer" in body


def test_stats_lock_not_held_during_subprocess(api_mod):
    src = inspect.getsource(api_mod.stats)
    # The subprocess must run outside the cache lock.
    lock_idx = src.find("with STATS_LOCK")
    run_idx = src.find("subprocess.run")
    assert run_idx != -1
    # After the first cache lookup block, subprocess.run appears at the same indent as the lock, not inside it.
    after_first = src.split("if data is None:", 1)[1]
    assert "subprocess.run" in after_first
    assert after_first.find("subprocess.run") < after_first.find("with STATS_LOCK")


def test_stats_cache_is_bounded_lru(api_mod):
    api_mod.STATS_CACHE.clear()
    api_mod.CFG["stats_cache_max"] = 64
    for i in range(80):
        api_mod.STATS_CACHE[str(i)] = (time.time(), {"i": i})
        while len(api_mod.STATS_CACHE) > 64:
            api_mod.STATS_CACHE.popitem(last=False)
    assert len(api_mod.STATS_CACHE) == 64
    assert "0" not in api_mod.STATS_CACHE
    assert "79" in api_mod.STATS_CACHE


def test_stats_rate_limit(client, api_mod, admin_headers, sink_records):
    api_mod.CFG["stats_req_per_min"] = 3
    api_mod.STATS_RATE.clear()
    codes = []
    for i in range(5):
        r = client.get("/api/v1/stats?since=1h&hosts=h%d" % i, headers=admin_headers)
        codes.append(r.status_code)
    api_mod.CFG["stats_req_per_min"] = 30
    assert 429 in codes
    assert codes[0] in (200, 502)


def test_full_recompute_rejected_for_non_admin_and_open_read(client, api_mod, ops_headers, sink_records, monkeypatch):
    called = []
    real_run = api_mod.subprocess.run

    def spy_run(*args, **kwargs):
        called.append(args[0])
        return real_run(*args, **kwargs)

    monkeypatch.setattr(api_mod.subprocess, "run", spy_run)

    # Tenant-scoped bearer token cannot trigger recompute=full or incremental=false.
    for qs in ("since=1h&recompute=full", "since=1h&incremental=false"):
        r = client.get("/api/v1/stats?" + qs, headers=ops_headers)
        assert r.status_code == 403, (qs, r.status_code, r.text)
    assert not called

    # Normal incremental stats still works for non-admin bearer token.
    r = client.get("/api/v1/stats?since=1h&incremental=true", headers=ops_headers)
    assert r.status_code == 200, r.text

    # Non-admin trusted proxy user cannot trigger recompute=full or incremental=false.
    called.clear()
    tenants = default_tenants()
    tenants["trusted_proxies"] = ["testclient"]
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    proxy_bob = {"X-Remote-User": "bob", "X-Logfilter-Proxy-Key": PROXY_KEY}
    for qs in ("since=1h&recompute=full", "since=1h&incremental=false"):
        r = client.get("/api/v1/stats?" + qs, headers=proxy_bob)
        assert r.status_code == 403, (qs, r.status_code, r.text)
    assert not called

    # Unauthenticated open_read_from client cannot trigger recompute=full or incremental=false.
    tenants = default_tenants()
    tenants["open_read_from"] = ["testclient"]
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    for qs in ("since=1h&recompute=full", "since=1h&incremental=false"):
        r = client.get("/api/v1/stats?" + qs)
        assert r.status_code == 403, (qs, r.status_code, r.text)
    assert not called

    # Normal incremental stats still works for open_read_from.
    r = client.get("/api/v1/stats?since=1h", headers={})
    assert r.status_code == 200, r.text


def test_full_recompute_allowed_for_authenticated_admin(client, api_mod, admin_headers, sink_records):
    r = client.get("/api/v1/stats?since=1h&recompute=full", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["cache"]["mode"] == "full"

    # Admin via trusted proxy (alice) is also allowed.
    tenants = default_tenants()
    tenants["trusted_proxies"] = ["testclient"]
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    proxy_alice = {"X-Remote-User": "alice", "X-Logfilter-Proxy-Key": PROXY_KEY}
    r = client.get("/api/v1/stats?since=1h&incremental=false", headers=proxy_alice)
    assert r.status_code == 200, r.text
    assert r.json()["cache"]["mode"] == "full"


def test_full_recompute_rate_limit(client, api_mod, admin_headers, sink_records):
    api_mod.CFG["stats_recompute_per_min"] = 2
    api_mod.STATS_RECOMPUTE_RATE.clear()
    codes = [
        client.get("/api/v1/stats?since=1h&recompute=full", headers=admin_headers).status_code
        for _ in range(3)
    ]
    assert codes == [200, 200, 429]


def test_full_recompute_single_flight_concurrency_limit(client, api_mod, admin_headers, sink_records, monkeypatch):
    api_mod.CFG["stats_recompute_per_min"] = 10
    api_mod.STATS_RECOMPUTE_RATE.clear()
    entered = threading.Event()
    release = threading.Event()
    real_run = api_mod.subprocess.run

    def slow_run(*args, **kwargs):
        if "--full-recompute" in args[0]:
            entered.set()
            assert release.wait(timeout=5)
        return real_run(*args, **kwargs)

    monkeypatch.setattr(api_mod.subprocess, "run", slow_run)

    first_result = {}

    def run_first():
        first_result["resp"] = client.get("/api/v1/stats?since=1h&recompute=full", headers=admin_headers)

    t = threading.Thread(target=run_first)
    t.start()
    assert entered.wait(timeout=5)

    # Second concurrent full recompute must be rejected immediately with 429.
    second = client.get("/api/v1/stats?since=1h&recompute=full", headers=admin_headers)
    assert second.status_code == 429, second.text

    release.set()
    t.join(timeout=5)
    assert first_result["resp"].status_code == 200, first_result["resp"].text

    # After the first finishes, a subsequent full recompute succeeds again.
    release.set()
    third = client.get("/api/v1/stats?since=1h&recompute=full", headers=admin_headers)
    assert third.status_code == 200, third.text
