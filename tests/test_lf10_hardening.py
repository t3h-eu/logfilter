"""LF-10: container/systemd hardening and HSTS when native TLS is enabled."""
from pathlib import Path

import yaml


def test_compose_sandboxing(repo_root):
    data = yaml.safe_load((repo_root / "docker-compose.yml").read_text())
    for name, svc in data["services"].items():
        assert svc.get("cap_drop") == ["ALL"], name
        assert "no-new-privileges:true" in svc.get("security_opt", []), name
        assert svc.get("read_only") is True, name
        assert svc.get("mem_limit"), name
        assert svc.get("tmpfs"), name


def test_systemd_and_docs_ownership(repo_root):
    api_unit = (repo_root / "systemd" / "logfilter-api.service").read_text()
    assert "User=logfilter" in api_unit
    assert "ProtectHome=yes" in api_unit
    docs = (repo_root / "docs" / "install-systemd.md").read_text()
    assert "chown root:logfilter /opt/logfilter /etc/logfilter" in docs


def test_hsts_when_tls_enabled(client, api_mod, tmp_path, monkeypatch):
    cert = tmp_path / "logfilter.crt"
    key = tmp_path / "logfilter.key"
    cert.write_text("cert\n")
    key.write_text("key\n")
    api_mod.CFG["tls_cert"] = str(cert)
    api_mod.CFG["tls_key"] = str(key)
    try:
        r = client.get("/health")
        assert r.headers.get("strict-transport-security", "").startswith("max-age=")
    finally:
        api_mod.CFG["tls_cert"] = ""
        api_mod.CFG["tls_key"] = ""


def test_no_hsts_without_tls(client, api_mod):
    api_mod.CFG["tls_cert"] = ""
    api_mod.CFG["tls_key"] = ""
    r = client.get("/health")
    assert "strict-transport-security" not in {k.lower() for k in r.headers.keys()}
