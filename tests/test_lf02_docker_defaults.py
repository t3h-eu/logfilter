"""LF-02: Docker Compose defaults bind locally and isolate the scorer."""
from pathlib import Path

import yaml


def test_compose_defaults_are_not_open(repo_root):
    text = (repo_root / "docker-compose.yml").read_text()
    data = yaml.safe_load(text)
    api = data["services"]["api"]
    env = api["environment"]
    assert env["LOGFILTER_OPEN_READ_FROM"] == "${LOGFILTER_OPEN_READ_FROM:-127.0.0.1,::1}"
    ports = api["ports"]
    assert any(str(p).startswith("127.0.0.1:") for p in ports)
    assert not any(str(p) in ("${LOGFILTER_API_PORT:-8443}:8443/tcp", "8443:8443") for p in ports)

    networks = data["networks"]
    assert networks["backend"]["internal"] is True
    scorer_nets = data["services"]["scorer"]["networks"]
    assert "backend" in scorer_nets
    assert "frontend" not in scorer_nets
    assert "ports" not in data["services"]["scorer"]

    env_example = (repo_root / ".env.example").read_text()
    assert "LOGFILTER_OPEN_READ_FROM=127.0.0.1,::1" in env_example
    assert "LOGFILTER_OPEN_READ_FROM=*" not in env_example


def test_docs_require_firewalling_syslog(repo_root):
    docker_docs = (repo_root / "docs" / "install-docker.md").read_text()
    readme = (repo_root / "README.md").read_text()
    assert "5514/tcp" in docker_docs and "Firewall" in docker_docs
    assert "5514/tcp" in readme
