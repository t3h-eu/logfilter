"""LF-06: trusted proxies require a proxy key and default to X-Remote-User."""
import json

from tests.conftest import PROXY_KEY, TENANTS_PATH, default_tenants, sha256_hex


def test_example_defaults_narrow_headers_and_require_key(repo_root):
    example = json.loads((repo_root / "config" / "tenants.json.example").read_text())
    assert example["user_headers"] == ["X-Remote-User"]
    assert "X-Forwarded-User" not in example["user_headers"]
    assert example["proxy_key_sha256"]
    docs = (repo_root / "docs" / "install-systemd.md").read_text()
    assert 'proxy_set_header X-Forwarded-User "";' in docs
    cfg = (repo_root / "docs" / "configuration.md").read_text()
    assert "proxy_key_sha256" in cfg
    assert "must" in cfg.lower()


def test_trusted_proxy_without_key_is_denied(client, api_mod):
    tenants = default_tenants()
    tenants["trusted_proxies"] = ["testclient"]
    tenants["proxy_key_sha256"] = None
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    r = client.get("/api/v1/whoami", headers={"X-Remote-User": "alice"})
    assert r.status_code == 403


def test_trusted_proxy_with_valid_key_and_user(client, api_mod):
    tenants = default_tenants()
    tenants["trusted_proxies"] = ["testclient"]
    tenants["proxy_key_sha256"] = sha256_hex(PROXY_KEY)
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    r = client.get("/api/v1/whoami", headers={
        "X-Remote-User": "alice",
        "X-Logfilter-Proxy-Key": PROXY_KEY,
        "X-Forwarded-User": "bob",
    })
    assert r.status_code == 200, r.text
    assert r.json()["viewer"]["user"] == "alice"
    assert r.json()["viewer"]["tenant"] == "admin"


def test_forwarded_user_alone_is_not_accepted(client, api_mod):
    tenants = default_tenants()
    tenants["trusted_proxies"] = ["testclient"]
    TENANTS_PATH.write_text(json.dumps(tenants) + "\n")
    api_mod._TEN["mtime"] = None
    r = client.get("/api/v1/whoami", headers={
        "X-Forwarded-User": "alice",
        "X-Logfilter-Proxy-Key": PROXY_KEY,
    })
    assert r.status_code == 403
