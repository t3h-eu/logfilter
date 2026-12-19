"""LF-01: tenant isolation uses AND across scope dimensions and fails closed."""
import json
import subprocess
import sys
from pathlib import Path

from tests.conftest import BASE, ROOT, default_tenants, TENANTS_PATH


def test_and_scope_example_config_does_not_leak_all_syslog(api_mod):
    scope = {"hosts": ["fw-*", "sw-*", "router-*"], "host_globs": [], "sources": ["syslog"]}
    assert api_mod.match(scope, [], [], "fw-edge-01", "syslog") is True
    assert api_mod.match(scope, [], [], "db-01", "syslog") is False
    assert api_mod.match(scope, [], [], "fw-edge-01", "json:app") is False


def test_or_regression_sources_alone_cannot_bypass_host_globs(api_mod):
    scope = {"hosts": ["fw-*"], "sources": ["syslog"]}
    # Old OR logic would accept any syslog host because sources matched.
    assert api_mod.match(scope, [], [], "unrelated-host", "syslog") is False


def test_host_globs_field_still_works(api_mod):
    scope = {"hosts": [], "host_globs": ["sw-*"], "sources": ["syslog"]}
    assert api_mod.match(scope, [], [], "sw-core-01", "syslog") is True
    assert api_mod.match(scope, [], [], "fw-edge-01", "syslog") is False


def test_hosts_only_and_sources_only(api_mod):
    assert api_mod.match({"hosts": ["db-01"], "sources": []}, [], [], "db-01", "json:app") is True
    assert api_mod.match({"hosts": [], "sources": ["json:app"]}, [], [], "anything", "json:app") is True
    assert api_mod.match({"hosts": [], "sources": ["json:app"]}, [], [], "anything", "syslog") is False


def test_empty_restricted_scope_fails_closed(api_mod):
    scope = {"hosts": [], "host_globs": [], "sources": []}
    assert api_mod.match(scope, [], [], "fw-edge-01", "syslog") is False
    assert api_mod.match(None, [], [], "fw-edge-01", "syslog") is True


def test_query_filters_still_apply_on_top_of_scope(api_mod):
    scope = {"hosts": ["fw-*"], "sources": ["syslog"]}
    assert api_mod.match(scope, ["fw-edge-01"], [], "fw-edge-01", "syslog") is True
    assert api_mod.match(scope, ["fw-other"], [], "fw-edge-01", "syslog") is False


def test_stats_cli_and_fail_closed(sink_records, api_mod):
    tenants = default_tenants()
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    cmd = [sys.executable, str(ROOT / "scripts" / "logfilter-stats"),
           "--base", str(BASE), "--tenants-file", str(TENANTS_PATH),
           "--since", "-7d", "--tenant", "network-ops", "--json"]
    env = dict(**{k: v for k, v in __import__("os").environ.items()})
    out = subprocess.check_output(cmd, env=env, text=True)
    data = json.loads(out)
    hosts = data["breakdown"].get("host", {})
    assert "fw-edge-01" in hosts
    assert "db-01" not in hosts
    sources = data["breakdown"].get("source", {})
    assert "json:app" not in sources

    cmd[-2] = "empty-scope"
    out = subprocess.check_output(cmd, env=env, text=True)
    empty = json.loads(out)
    assert empty["events"]["forwarded"] == 0
    assert empty["events"]["summary_records"] == 0


def test_events_endpoint_enforces_and_scope(client, api_mod, sink_records):
    tenants = default_tenants()
    tenants["open_read_from"] = []
    tenants["trusted_proxies"] = ["testclient"]
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    r = client.get("/api/v1/events", headers={
        "X-Remote-User": "bob",
        "X-Logfilter-Proxy-Key": "proxy-shared-key-do-not-use-in-prod",
    })
    assert r.status_code == 200, r.text
    hosts = {e["host"] for e in r.json()["events"]}
    sources = {e["source"] for e in r.json()["events"]}
    assert hosts <= {"fw-edge-01"}
    assert "db-01" not in hosts
    assert sources <= {"syslog"}
    assert "json:app" not in sources


def test_example_and_docs_describe_and_semantics(repo_root):
    example = json.loads((repo_root / "config" / "tenants.json.example").read_text())
    ops = example["tenants"]["network-ops"]
    assert ops["all"] is False
    assert ops["hosts"]
    assert "syslog" in ops["sources"]
    docs = (repo_root / "docs" / "configuration.md").read_text()
    assert "logical AND" in docs
    assert "fail closed" in docs
    stats = (repo_root / "scripts" / "logfilter-stats").read_text()
    assert "fail closed" in stats
