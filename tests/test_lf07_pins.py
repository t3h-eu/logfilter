"""LF-07: image pins, hashed lockfile, and patched dependency floors."""
import json
import re
from pathlib import Path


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
    assert starlette and tuple(int(x) for x in starlette.group(1).split(".")[:3]) >= (0, 49, 1)
    assert re.search(r"^fastapi==", lock, re.M)
    assert re.search(r"^uvicorn", lock, re.M)
    assert re.search(r"^pydantic==", lock, re.M)
    assert "google-re2==" in lock
    req = (repo_root / "requirements.txt").read_text()
    assert "h11>=0.16.0" in req
    assert "starlette>=0.49.1" in req


def test_example_json_files_parse(repo_root):
    for path in (repo_root / "config").rglob("*.json.example"):
        json.loads(path.read_text())
