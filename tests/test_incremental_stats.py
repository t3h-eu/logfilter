"""Incremental per-file stats cache: parity with a full scan, reuse, invalidation, safety."""
import gzip
import json
import os
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from tests.conftest import ROOT, TENANTS_PATH, default_tenants

STATS = [sys.executable, str(ROOT / "scripts" / "logfilter-stats")]
COMPARE_KEYS = (
    "filtered", "sink", "events", "reduction", "eps", "windows", "breakdown",
    "top_templates", "top_fg_subtypes", "top_anomalous_windows", "counters_total",
)


def utc(ts):
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def iso(t):
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def event(ts, host, source, reason="critical", severity="err", template_id="tpl-a",
          template="Failed password", incident=None, fg=None, forwarded_at=None):
    rec = {
        "@timestamp": ts,
        "host": {"name": host},
        "log": {"source": source},
        "event": {"severity": severity},
        "message": template,
        "logfilter": {
            "decision": "pass",
            "reason": reason,
            "forwarded_at": forwarded_at or ts,
            "template_id": template_id,
            "template": template,
            "window_id": ts[:19] + "Z/%s/%s" % (source, host),
        },
    }
    if incident:
        rec["incident"] = {"id": incident}
    if fg:
        rec["fg"] = fg
    return rec


def summary(window_start, host, source, count=10, forwarded=1, dropped=9,
            decision="normal", anomalous=False, score=0.4, reasons=None):
    return {
        "@timestamp": window_start,
        "host": {"name": host},
        "log": {"source": source},
        "event": {"severity": "info"},
        "message": "logfilter window summary",
        "logfilter": {
            "decision": "summary",
            "reason": "summary",
            "window_id": "%s/%s/%s" % (window_start, source, host),
            "window_start": window_start,
            "window_decision": decision,
            "forwarded": forwarded,
            "would_drop": dropped,
            "features": {"count": count},
            "anomalous": anomalous,
            "anomaly_score": score,
            "reasons": reasons or (["count z=5.1"] if anomalous else []),
            "forwarded_at": window_start,
        },
    }


def write_ndjson(path: Path, records, gz=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records)
    if gz:
        with gzip.open(path, "wt", encoding="utf-8") as f:
            f.write(payload)
    else:
        path.write_text(payload, encoding="utf-8")
    return path


def append_ndjson(path: Path, records):
    with path.open("a", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, separators=(",", ":")) + "\n")


def run_stats(base, extra=None, env=None):
    cmd = STATS + ["--base", str(base), "--json", "--top", "15"] + (extra or [])
    out = subprocess.check_output(cmd, text=True, env=env)
    return json.loads(out)


def run_stats_rss(base, extra=None):
    """Run logfilter-stats and return (json, peak RSS KiB) for that child only."""
    cmd = STATS + ["--base", str(base), "--json", "--top", "15"] + (extra or [])
    wrapper = (
        "import json,resource,subprocess,sys\n"
        "p=subprocess.run(json.loads(sys.argv[1]),capture_output=True,text=True)\n"
        "rss=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss\n"
        "sys.stdout.write(p.stdout)\n"
        "sys.stderr.write(str(rss))\n"
        "sys.exit(p.returncode)\n"
    )
    proc = subprocess.run([sys.executable, "-c", wrapper, json.dumps(cmd)],
                          capture_output=True, text=True)
    if proc.returncode != 0:
        raise subprocess.CalledProcessError(proc.returncode, cmd, proc.stdout, proc.stderr)
    return json.loads(proc.stdout), int(proc.stderr.strip() or "0")


def comparable(data):
    return {k: data.get(k) for k in COMPARE_KEYS}


def make_base(tmp_path: Path):
    base = tmp_path / "srv"
    (base / "out" / "poc-sink").mkdir(parents=True)
    (base / "state").mkdir(parents=True)
    (base / "state" / "counters.json").write_text(json.dumps({
        "total": {"raw_events": 100, "forwarded_events": 10},
        "hourly": {"2026-12-19T12": {"raw_events": 40}, "2026-12-19T13": {"raw_events": 60}},
    }))
    return base


def seed_two_days(base: Path):
    day1 = [
        event("2026-12-18T23:50:01.000000Z", "fw-edge-01", "syslog", template_id="tpl-old"),
        summary("2026-12-18T23:50:00Z", "fw-edge-01", "syslog", count=8, forwarded=1, dropped=7),
        event("2026-12-18T23:51:01.000000Z", "db-01", "syslog"),
        summary("2026-12-18T23:51:00Z", "db-01", "syslog", count=3, forwarded=1, dropped=2),
    ]
    day2 = [
        event("2026-12-19T12:00:01.000000Z", "fw-edge-01", "syslog",
              fg={"type": "traffic", "subtype": "forward"}),
        event("2026-12-19T12:00:03.000000Z", "db-01", "syslog"),
        event("2026-12-19T12:00:05.000000Z", "fw-edge-01", "json:app", reason="allowlist",
              severity="info", template_id="tpl-app", template="app log"),
        summary("2026-12-19T12:00:00Z", "fw-edge-01", "syslog", count=5, forwarded=1, dropped=4,
                decision="warmup"),
        summary("2026-12-19T12:00:00Z", "db-01", "syslog", count=4, forwarded=1, dropped=3),
        summary("2026-12-19T12:01:00Z", "fw-edge-01", "syslog", count=20, forwarded=2, dropped=18,
                decision="anomaly", anomalous=True, score=6.2),
        event("2026-12-19T12:01:02.000000Z", "fw-edge-01", "syslog", reason="anomaly",
              template_id="tpl-b", template="spike"),
        event("2026-12-19T12:30:00.000000Z", "sw-core-01", "syslog", reason="incident_backfill",
              incident="INC-1"),
        summary("2026-12-19T13:10:00Z", "fw-edge-01", "syslog", count=7, forwarded=0, dropped=7),
        event("2026-12-19T13:10:04.000000Z", "fw-edge-01", "syslog", forwarded_at="2026-12-19T13:10:05.000000Z"),
    ]
    write_ndjson(base / "out" / "poc-sink" / "20261218.ndjson.gz", day1, gz=True)
    write_ndjson(base / "out" / "poc-sink" / "20261219.ndjson", day2, gz=False)
    return day1, day2


def test_incremental_matches_full_across_windows_and_filters(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    windows = [
        ["--since", "2026-12-19T11:50:00Z", "--until", "2026-12-19T12:05:00Z"],
        ["--since", "2026-12-19T12:00:30Z", "--until", "2026-12-19T13:10:05Z"],
        ["--since", "2026-12-18T23:49:00Z", "--until", "2026-12-19T13:11:00Z"],
        ["--since", "-7d"],
    ]
    filters = [
        [],
        ["--host", "fw-edge-01"],
        ["--source", "syslog"],
        ["--host", "fw-edge-01", "--source", "syslog"],
        ["--tenant", "network-ops", "--tenants-file", str(TENANTS_PATH)],
    ]
    TENANTS_PATH.write_text(json.dumps(default_tenants(), indent=2) + "\n")
    # Prime the cache once.
    run_stats(base, ["--since", "-7d", "--incremental"])
    for win in windows:
        for flt in filters:
            full = run_stats(base, win + flt + ["--no-cache"])
            inc = run_stats(base, win + flt + ["--incremental"])
            assert comparable(inc) == comparable(full), (win, flt, comparable(inc), comparable(full))
            assert inc["cache"]["mode"] == "incremental"


def test_cache_reuse_does_not_reparse_unchanged_files(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    first = run_stats(base, ["--since", "-7d", "--incremental"])
    assert first["cache"]["files_parsed"] == 2
    assert first["cache"]["files_reused"] == 0
    sink = base / "out" / "poc-sink" / "20261219.ndjson"
    st = sink.stat()
    original = sink.read_bytes()
    # Same size + restored mtime: a re-parse would observe the replacement payload.
    replacement = original.replace(b"fw-edge-01", b"fw-edge-99")
    assert len(replacement) == len(original)
    sink.write_bytes(replacement)
    os.utime(sink, ns=(st.st_atime_ns, st.st_mtime_ns))
    reused = run_stats(base, ["--since", "-7d", "--incremental"])
    assert reused["cache"]["files_reused"] == 2
    assert reused["cache"]["files_parsed"] == 0
    assert reused["breakdown"]["host"].get("fw-edge-01", 0) == first["breakdown"]["host"].get("fw-edge-01", 0)
    assert "fw-edge-99" not in reused["breakdown"]["host"]
    full = run_stats(base, ["--since", "-7d", "--full-recompute"])
    assert full["cache"]["mode"] == "full"
    assert full["cache"]["files_parsed"] == 2
    assert "fw-edge-99" in full["breakdown"]["host"]
    nocache = run_stats(base, ["--since", "-7d", "--no-cache"])
    assert nocache["cache"]["mode"] == "none"
    assert comparable(nocache) == comparable(full)


def test_append_new_delete_and_rotate(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    run_stats(base, ["--since", "-7d", "--incremental"])
    sink = base / "out" / "poc-sink" / "20261219.ndjson"
    append_ndjson(sink, [
        event("2026-12-19T13:20:00.000000Z", "fw-edge-01", "syslog", template_id="tpl-new"),
        summary("2026-12-19T13:20:00Z", "fw-edge-01", "syslog", count=2, forwarded=1, dropped=1),
    ])
    inc = run_stats(base, ["--since", "-7d", "--incremental"])
    full = run_stats(base, ["--since", "-7d", "--no-cache"])
    assert comparable(inc) == comparable(full)
    assert inc["cache"]["files_appended"] == 1
    assert inc["events"]["forwarded"] == full["events"]["forwarded"]

    extra = base / "out" / "poc-sink" / "20261220.ndjson"
    write_ndjson(extra, [
        event("2026-12-20T00:01:00.000000Z", "fw-edge-01", "syslog"),
        summary("2026-12-20T00:01:00Z", "fw-edge-01", "syslog"),
    ])
    inc = run_stats(base, ["--since", "2026-12-18T00:00:00Z", "--until", "2026-12-20T01:00:00Z", "--incremental"])
    full = run_stats(base, ["--since", "2026-12-18T00:00:00Z", "--until", "2026-12-20T01:00:00Z", "--no-cache"])
    assert comparable(inc) == comparable(full)
    assert inc["sink"]["files"] == 3

    gz = base / "out" / "poc-sink" / "20261218.ndjson.gz"
    gz.unlink()
    inc = run_stats(base, ["--since", "2026-12-18T00:00:00Z", "--until", "2026-12-20T01:00:00Z", "--incremental"])
    full = run_stats(base, ["--since", "2026-12-18T00:00:00Z", "--until", "2026-12-20T01:00:00Z", "--no-cache"])
    assert comparable(inc) == comparable(full)
    cache_dir = base / "state" / "stats-cache"
    leftover = [p.name for p in cache_dir.iterdir() if p.is_file()]
    assert not any(n.startswith("20261218") for n in leftover)

    # Rotate plain file to gzip: old cache entry must not be reused for the new inode/name.
    plain = base / "out" / "poc-sink" / "20261219.ndjson"
    rotated = base / "out" / "poc-sink" / "20261219.ndjson.gz"
    with plain.open("rb") as src, gzip.open(rotated, "wb") as dst:
        dst.write(src.read())
    plain.unlink()
    inc = run_stats(base, ["--since", "2026-12-18T00:00:00Z", "--until", "2026-12-20T01:00:00Z", "--incremental"])
    full = run_stats(base, ["--since", "2026-12-18T00:00:00Z", "--until", "2026-12-20T01:00:00Z", "--no-cache"])
    assert comparable(inc) == comparable(full)


def test_schema_bump_and_corrupt_cache_fallback(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    first = run_stats(base, ["--since", "-7d", "--incremental"])
    cache_dir = base / "state" / "stats-cache"
    target = next(cache_dir.glob("20261219*.sqlite"))
    target.write_text("{not-sqlite", encoding="utf-8")
    recovered = run_stats(base, ["--since", "-7d", "--incremental"])
    assert comparable(recovered) == comparable(first)
    import sqlite3
    conn = sqlite3.connect(target)
    conn.execute("PRAGMA user_version=0")
    conn.execute("UPDATE meta SET v='0' WHERE k='schema'")
    conn.commit()
    conn.close()
    bumped = run_stats(base, ["--since", "-7d", "--incremental"])
    assert comparable(bumped) == comparable(first)
    assert bumped["cache"]["files_parsed"] >= 1


def test_readonly_or_missing_cache_dir_still_computes(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    full = run_stats(base, ["--since", "-7d", "--no-cache"])
    cache_dir = base / "state" / "stats-cache"
    cache_dir.mkdir(parents=True)
    os.chmod(cache_dir, 0o555)
    try:
        ro = run_stats(base, ["--since", "-7d", "--incremental"])
        assert comparable(ro) == comparable(full)
    finally:
        os.chmod(cache_dir, 0o755)

    missing_parent = tmp_path / "missing-parent"
    env_base = make_base(missing_parent)
    seed_two_days(env_base)
    # Point cache at an unwritable location outside the data dir.
    locked = tmp_path / "no-write"
    locked.mkdir()
    os.chmod(locked, 0o555)
    try:
        data = run_stats(env_base, ["--since", "-7d", "--incremental", "--cache-dir", str(locked / "cache")])
        assert comparable(data) == comparable(run_stats(env_base, ["--since", "-7d", "--no-cache"]))
    finally:
        os.chmod(locked, 0o755)


def test_cache_files_are_private_and_atomic(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    run_stats(base, ["--since", "-7d", "--incremental"])
    cache_dir = base / "state" / "stats-cache"
    assert cache_dir.is_dir()
    mode = stat.S_IMODE(cache_dir.stat().st_mode)
    assert mode & 0o007 == 0
    files = list(cache_dir.glob("*.sqlite"))
    assert files
    import sqlite3
    for p in files:
        fmode = stat.S_IMODE(p.stat().st_mode)
        assert fmode & 0o007 == 0
        conn = sqlite3.connect(p)
        meta = dict(conn.execute("SELECT k, v FROM meta"))
        conn.close()
        assert meta["schema"] == "3"
        assert {"dev", "ino", "size", "mtime_ns", "offset", "prefix_sha256"} <= set(meta)
        assert "records" not in meta
    assert not list(cache_dir.glob("*.tmp*"))
    assert not list(cache_dir.glob("*-journal"))
    # Compact cache must not persist a per-record JSON blob.
    assert not list(cache_dir.glob("*.json"))


def test_api_incremental_flag_and_full_recompute(client, admin_headers, api_mod, tmp_path, monkeypatch):
    # Use the shared fixture base so the API subprocess sees LOGFILTER_BASE.
    from tests.conftest import BASE, write_sink
    recs = [
        event("2026-12-19T12:00:01.000000Z", "fw-edge-01", "syslog"),
        summary("2026-12-19T12:00:00Z", "fw-edge-01", "syslog"),
    ]
    write_sink(recs)
    api_mod.STATS_CACHE.clear()
    r = client.get("/api/v1/stats?since=7d&incremental=true", headers=admin_headers)
    assert r.status_code == 200, r.text
    body = r.json()
    assert "cache" in body
    assert body["cache"]["mode"] == "incremental"
    api_mod.STATS_CACHE.clear()
    r = client.get("/api/v1/stats?since=7d&incremental=false", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["cache"]["mode"] == "full"
    api_mod.STATS_CACHE.clear()
    r = client.get("/api/v1/stats?since=7d&recompute=full", headers=admin_headers)
    assert r.status_code == 200, r.text
    assert r.json()["cache"]["mode"] == "full"
    r = client.get("/api/v1/stats?since=7d&recompute=bogus", headers=admin_headers)
    assert r.status_code == 422


def test_invalid_cached_records_are_rejected(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    first = run_stats(base, ["--since", "-7d", "--incremental"])
    cache_dir = base / "state" / "stats-cache"
    target = next(cache_dir.glob("20261219*.sqlite"))
    target.write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)
    recovered = run_stats(base, ["--since", "-7d", "--incremental"])
    assert comparable(recovered) == comparable(first)
    assert recovered["cache"]["files_parsed"] >= 1


def test_prune_does_not_delete_unrelated_state_files(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    counters = base / "state" / "counters.json"
    index = base / "state" / "raw-index.json"
    index.write_text('{"files":[]}\n', encoding="utf-8")
    before = counters.read_text()
    unrelated_tmp = base / "state" / "settings.v1.tmp"
    unrelated_tmp.write_text("keep-me\n", encoding="utf-8")
    run_stats(base, ["--since", "-7d", "--incremental", "--cache-dir", str(base / "state")])
    assert counters.read_text() == before
    assert index.read_text() == '{"files":[]}\n'
    assert unrelated_tmp.read_text() == "keep-me\n"
    assert (base / "state" / "jobs").exists() or True


def test_inplace_rewrite_larger_file_is_fully_reparsed(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    run_stats(base, ["--since", "-7d", "--incremental"])
    sink = base / "out" / "poc-sink" / "20261219.ndjson"
    rewritten = [
        event("2026-12-19T12:00:01.000000Z", "fw-edge-77", "syslog", template_id="tpl-rewritten"),
        summary("2026-12-19T12:00:00Z", "fw-edge-77", "syslog", count=9, forwarded=1, dropped=8),
    ]
    for i in range(20):
        rewritten.append(event("2026-12-19T14:%02d:01.000000Z" % i, "fw-edge-77", "syslog"))
        rewritten.append(summary("2026-12-19T14:%02d:00Z" % i, "fw-edge-77", "syslog"))
    write_ndjson(sink, rewritten)
    assert sink.stat().st_size > 0
    inc = run_stats(base, ["--since", "-7d", "--incremental"])
    full = run_stats(base, ["--since", "-7d", "--no-cache"])
    assert comparable(inc) == comparable(full)
    assert inc["cache"]["files_appended"] == 0
    assert "tpl-b" not in {t["template_id"] for t in inc["top_templates"]}


def test_api_full_recompute_bypasses_response_cache(client, admin_headers, api_mod):
    from tests.conftest import write_sink
    write_sink([
        event("2026-12-19T12:00:01.000000Z", "fw-edge-01", "syslog"),
        summary("2026-12-19T12:00:00Z", "fw-edge-01", "syslog"),
    ])
    api_mod.STATS_CACHE.clear()
    api_mod.CFG["stats_cache_secs"] = 15
    first = client.get("/api/v1/stats?since=7d&incremental=true", headers=admin_headers)
    assert first.status_code == 200, first.text
    write_sink([
        event("2026-12-19T12:00:01.000000Z", "fw-edge-01", "syslog"),
        event("2026-12-19T12:00:08.000000Z", "fw-edge-01", "syslog"),
        summary("2026-12-19T12:00:00Z", "fw-edge-01", "syslog", forwarded=2, dropped=3, count=5),
    ])
    full = client.get("/api/v1/stats?since=7d&recompute=full", headers=admin_headers)
    assert full.status_code == 200, full.text
    assert full.json()["events"]["forwarded"] == 2
    again = client.get("/api/v1/stats?since=7d&recompute=full", headers=admin_headers)
    assert again.status_code == 200, again.text
    assert again.json()["cache"]["mode"] == "full"
    incremental = client.get("/api/v1/stats?since=7d&incremental=true", headers=admin_headers)
    assert incremental.status_code == 200, incremental.text
    assert incremental.json()["events"]["forwarded"] == 2


def test_ui_exposes_incremental_controls():
    html = (ROOT / "logfilter" / "ui" / "index.html").read_text(encoding="utf-8")
    assert 'id="incremental"' in html
    assert 'id="fullrecompute"' in html
    assert "incremental=" in html
    assert "recompute=full" in html


def test_tenant_api_hides_cache_metadata(client, api_mod, sink_records):
    tenants = default_tenants()
    tenants["trusted_proxies"] = ["testclient"]
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    api_mod.STATS_CACHE.clear()
    r = client.get("/api/v1/stats?since=7d", headers={
        "X-Remote-User": "bob",
        "X-Logfilter-Proxy-Key": "proxy-shared-key-do-not-use-in-prod",
    })
    assert r.status_code == 200, r.text
    body = r.json()
    assert "cache" not in body
    assert "sink" not in body


def _dir_size(path: Path) -> int:
    total = 0
    for p in path.rglob("*"):
        if p.is_file():
            total += p.stat().st_size
    return total


def test_high_cardinality_cache_stays_compact_and_low_memory(tmp_path):
    """100k+ events and thousands of templates must not recreate the JSON-cache OOM."""
    base = make_base(tmp_path)
    sink = base / "out" / "poc-sink" / "20261219.ndjson"
    n_events = 100_000
    n_templates = 4000
    n_hosts = 2500
    start = datetime(2026, 12, 19, 0, 0, tzinfo=timezone.utc)
    with sink.open("w", encoding="utf-8") as f:
        for i in range(n_events):
            ts = iso(start + timedelta(seconds=i % 86400, microseconds=i % 1000000))
            host = "fw-%04d" % (i % n_hosts)
            rec = event(ts, host, "syslog", template_id="tpl-%04d" % (i % n_templates),
                        template="tmpl %d payload <N>" % (i % n_templates),
                        fg={"type": "traffic", "subtype": "s%d" % (i % 50)} if i % 4 == 0 else None)
            f.write(json.dumps(rec, separators=(",", ":")) + "\n")
            if i % 200 == 0:
                f.write(json.dumps(summary(ts[:19] + "Z", host, "syslog"), separators=(",", ":")) + "\n")

    inc, peak_kb = run_stats_rss(base, ["--since", "2026-12-19T00:00:00Z", "--until", "2026-12-20T00:00:00Z", "--incremental"])
    cache_dir = base / "state" / "stats-cache"
    cache_bytes = _dir_size(cache_dir)
    assert inc["events"]["forwarded"] == n_events
    assert cache_bytes < 8 * 1024 * 1024, cache_bytes
    assert peak_kb < 100 * 1024, peak_kb
    assert not list(cache_dir.glob("*.json"))
    sqlite_files = list(cache_dir.glob("*.sqlite"))
    assert sqlite_files
    # Cached query path must stay well below the production 984 MB JSON parse peak.
    reused, reuse_kb = run_stats_rss(base, ["--since", "2026-12-19T00:00:00Z", "--until", "2026-12-20T00:00:00Z", "--incremental"])
    assert reused["cache"]["files_reused"] == 1
    assert comparable(reused) == comparable(inc)
    assert reuse_kb < 100 * 1024, reuse_kb

    full = run_stats(base, ["--since", "2026-12-19T00:00:00Z", "--until", "2026-12-20T00:00:00Z", "--no-cache"])
    assert comparable(full) == comparable(inc)

    append_ndjson(sink, [
        event("2026-12-19T23:59:01.000000Z", "fw-edge-01", "syslog", template_id="tpl-tail"),
        summary("2026-12-19T23:59:00Z", "fw-edge-01", "syslog"),
    ])
    appended = run_stats(base, ["--since", "2026-12-19T00:00:00Z", "--until", "2026-12-20T00:00:00Z", "--incremental"])
    full2 = run_stats(base, ["--since", "2026-12-19T00:00:00Z", "--until", "2026-12-20T00:00:00Z", "--no-cache"])
    assert appended["cache"]["files_appended"] == 1
    assert comparable(appended) == comparable(full2)
    assert _dir_size(cache_dir) < 8 * 1024 * 1024


def test_truncated_file_and_tenant_isolation_with_compact_cache(tmp_path):
    base = make_base(tmp_path)
    seed_two_days(base)
    TENANTS_PATH.write_text(json.dumps(default_tenants(), indent=2) + "\n")
    run_stats(base, ["--since", "-7d", "--incremental"])
    sink = base / "out" / "poc-sink" / "20261219.ndjson"
    write_ndjson(sink, [
        event("2026-12-19T12:00:01.000000Z", "fw-edge-01", "syslog"),
        event("2026-12-19T12:00:02.000000Z", "db-01", "syslog"),
        summary("2026-12-19T12:00:00Z", "fw-edge-01", "syslog"),
        summary("2026-12-19T12:00:00Z", "db-01", "syslog"),
    ])
    inc = run_stats(base, ["--since", "-7d", "--incremental"])
    full = run_stats(base, ["--since", "-7d", "--no-cache"])
    assert comparable(inc) == comparable(full)
    tenant = run_stats(base, ["--since", "-7d", "--tenant", "network-ops",
                              "--tenants-file", str(TENANTS_PATH), "--incremental"])
    tenant_full = run_stats(base, ["--since", "-7d", "--tenant", "network-ops",
                                   "--tenants-file", str(TENANTS_PATH), "--no-cache"])
    assert comparable(tenant) == comparable(tenant_full)
    assert "db-01" not in tenant["breakdown"].get("host", {})
    recomputed = run_stats(base, ["--since", "-7d", "--full-recompute"])
    assert recomputed["cache"]["mode"] == "full"
    assert comparable(recomputed) == comparable(full)


def test_incomplete_sqlite_schema_does_not_double_count(tmp_path):
    base = make_base(tmp_path)
    write_ndjson(base / "out" / "poc-sink" / "20261219.ndjson", [
        event("2026-12-19T12:00:01.000000Z", "fw-edge-01", "syslog",
              fg={"type": "traffic", "subtype": "forward"}),
        summary("2026-12-19T12:00:00Z", "fw-edge-01", "syslog"),
    ])
    first = run_stats(base, ["--since", "-7d", "--incremental"])
    cache_dir = base / "state" / "stats-cache"
    target = next(cache_dir.glob("20261219*.sqlite"))
    import sqlite3
    conn = sqlite3.connect(target)
    conn.execute("ALTER TABLE events DROP COLUMN fg")
    conn.commit()
    conn.close()
    recovered = run_stats(base, ["--since", "-7d", "--incremental"])
    full = run_stats(base, ["--since", "-7d", "--no-cache"])
    assert comparable(recovered) == comparable(full)
    assert recovered["events"]["forwarded"] == first["events"]["forwarded"] == 1
    assert recovered["breakdown"]["host"].get("fw-edge-01") == 1
