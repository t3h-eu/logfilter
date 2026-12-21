"""LF-07 / LF-12 / LF-14: image pins, hashed lockfiles, patched dependency floors, and hardened CI/release workflows."""
import json
import re
from pathlib import Path

import yaml


def test_docker_images_are_upgraded_and_pinned(repo_root):
    compose = (repo_root / "docker-compose.yml").read_text()
    docker = (repo_root / "Dockerfile").read_text()
    assert "timberio/vector:0.44.0-alpine" not in compose
    assert "timberio/vector:0.64.0-alpine@sha256:27d3b143120b514d456d5bb0efbce544971321cbefe158c57995506fe45608c7" in compose
    assert "python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14" in docker
    assert "requirements.lock" in docker
    assert "--require-hashes" in docker


def test_lockfile_has_hashes_and_security_floors(repo_root):
    lock = (repo_root / "requirements.lock").read_text()
    assert "--hash=sha256:" in lock
    h11 = re.search(r"^h11==([0-9.]+)", lock, re.M)
    starlette = re.search(r"^starlette==([0-9.]+)", lock, re.M)
    assert h11 and tuple(int(x) for x in h11.group(1).split(".")[:3]) >= (0, 16, 0)
    assert starlette and tuple(int(x) for x in starlette.group(1).split(".")[:3]) >= (1, 3, 1)
    assert re.search(r"^fastapi==", lock, re.M)
    assert re.search(r"^uvicorn", lock, re.M)
    assert re.search(r"^pydantic==", lock, re.M)
    assert "google-re2==" in lock
    req = (repo_root / "requirements.txt").read_text()
    assert "h11>=0.16.0" in req
    assert "starlette>=1.3.1,<2.0.0" in req
    pyproject = (repo_root / "pyproject.toml").read_text()
    assert "starlette>=1.3.1,<2.0.0" in pyproject


def test_dev_lockfile_has_hashes_and_build_tools(repo_root):
    dev_lock = (repo_root / "requirements-dev.lock").read_text()
    runtime_lock = (repo_root / "requirements.lock").read_text()
    assert "--hash=sha256:" in dev_lock
    for pkg in ("build", "setuptools", "wheel", "pytest", "httpx", "pyyaml"):
        assert re.search(rf"^{re.escape(pkg)}==", dev_lock, re.M), f"{pkg} missing from requirements-dev.lock"
    # Every package pinned in requirements.lock must match requirements-dev.lock exactly.
    runtime_pins = dict(re.findall(r"^([A-Za-z0-9_.\-\[\]]+)==([^\s\\]+)", runtime_lock, re.M))
    dev_pins = dict(re.findall(r"^([A-Za-z0-9_.\-\[\]]+)==([^\s\\]+)", dev_lock, re.M))
    for pkg, ver in runtime_pins.items():
        assert dev_pins.get(pkg) == ver, f"version mismatch for {pkg}: {ver} vs {dev_pins.get(pkg)}"


def test_release_workflow_uses_hashed_pip_installs_and_no_isolation_build(repo_root):
    for name in ("release.yml", "test.yml"):
        text = (repo_root / ".github" / "workflows" / name).read_text()
        assert "--upgrade pip" not in text, f"{name} must not run unpinned pip --upgrade"
        # Every shell `pip install` command must pass --require-hashes.
        for line in text.splitlines():
            if "pip install" in line:
                assert "--require-hashes" in line, f"unhashed pip install in {name}: {line.strip()}"
        # No unhashed pip install inside inline Python subprocess calls.
        assert '"pip", "install"' not in text, f"unhashed subprocess pip install in {name}"
        assert "'pip', 'install'" not in text, f"unhashed subprocess pip install in {name}"

    release_text = (repo_root / ".github" / "workflows" / "release.yml").read_text()
    assert '"-m", "build", "--no-isolation"' in release_text
    assert "requirements-dev.lock" in release_text


def test_dependabot_config_covers_pip_and_github_actions(repo_root):
    cfg = yaml.safe_load((repo_root / ".github" / "dependabot.yml").read_text())
    assert cfg["version"] == 2
    ecosystems = {u["package-ecosystem"]: u for u in cfg["updates"]}
    assert "pip" in ecosystems
    assert "github-actions" in ecosystems
    for eco in ("pip", "github-actions"):
        assert ecosystems[eco]["schedule"]["interval"] == "weekly"


def test_example_json_files_parse(repo_root):
    for path in (repo_root / "config").rglob("*.json.example"):
        json.loads(path.read_text())
