"""LF-11: secret file modes and tightened incident_id regex."""
import json
import os

from tests.conftest import TOKENS_PATH, sha256_hex, ADMIN_TOKEN, write_secret


def test_incident_re_rejects_leading_punctuation(api_mod):
    assert api_mod.INCIDENT_RE.match("INC-2026-001")
    assert api_mod.INCIDENT_RE.match("A")
    assert not api_mod.INCIDENT_RE.match("-INC")
    assert not api_mod.INCIDENT_RE.match(".hidden")
    assert not api_mod.INCIDENT_RE.match("_x")
    assert not api_mod.INCIDENT_RE.match("")
    assert not api_mod.INCIDENT_RE.match("a" * 65)


def test_backfill_rejects_bad_incident_id(client, admin_headers):
    r = client.post(
        "/api/v1/incidents/-bad/backfill",
        headers=admin_headers,
        json={"from": "2026-12-18T10:00:00Z", "to": "2026-12-18T10:30:00Z", "dry_run": True},
    )
    assert r.status_code == 422


def test_docs_require_0600(repo_root):
    docs = (repo_root / "docs" / "configuration.md").read_text()
    inst = (repo_root / "docs" / "install-systemd.md").read_text()
    assert "0600" in docs
    assert "chmod 0600 /etc/logfilter/api_tokens.json" in inst
    assert "chmod 0600 /etc/logfilter/tls/logfilter.key" in inst
    assert "chmod 0600 /etc/logfilter/logread_ed25519" in inst


def test_world_readable_tokens_are_refused(api_mod, tmp_path):
    path = tmp_path / "api_tokens.json"
    path.write_text(json.dumps({"tokens": [
        {"id": "admin", "sha256": sha256_hex(ADMIN_TOKEN), "scopes": ["preview"], "tenant": "admin"}
    ]}))
    os.chmod(path, 0o644)
    old = api_mod.CFG["tokens"]
    api_mod.CFG["tokens"] = str(path)
    try:
        assert api_mod.load_tokens() == {}
    finally:
        api_mod.CFG["tokens"] = old
        write_secret(TOKENS_PATH, json.loads(TOKENS_PATH.read_text()))


def test_mode_0600_tokens_load(api_mod):
    os.chmod(TOKENS_PATH, 0o600)
    toks = api_mod.load_tokens()
    assert sha256_hex(ADMIN_TOKEN) in toks
