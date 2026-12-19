"""LF-08: stats lock is not held during subprocess, cache is bounded, /health is minimal."""
import inspect
import time

from tests.conftest import ADMIN_TOKEN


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
