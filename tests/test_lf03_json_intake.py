"""LF-03: json-intake runs unprivileged, rejects symlinks, and copies instead of hardlinking."""
import importlib.machinery
import importlib.util
import os
import stat
import time
from pathlib import Path

from tests.conftest import BASE, ROOT


def load_intake():
    path = ROOT / "scripts" / "logfilter-json-intake"
    loader = importlib.machinery.SourceFileLoader("logfilter_json_intake", str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    mod.BASE = str(BASE)
    return mod


def test_systemd_unit_runs_as_logfilter(repo_root):
    unit = (repo_root / "systemd" / "logfilter-json-intake.service").read_text()
    assert "User=logfilter" in unit
    assert "User=root" not in unit
    assert "ProtectHome=yes" in unit
    assert "PrivateTmp=yes" in unit
    assert "NoNewPrivileges=yes" in unit


def test_intake_copies_regular_file_and_does_not_hardlink(tmp_path, monkeypatch):
    intake = load_intake()
    src_dir = BASE / "in" / "incoming" / "myapp"
    src_dir.mkdir(parents=True, exist_ok=True)
    src = src_dir / "batch.ndjson"
    src.write_text('{"message":"hello"}\n')
    old = time.time() - 60
    os.utime(src, (old, old))
    intake.main()
    dest = BASE / "in" / "json" / "myapp" / "batch.ndjson"
    assert dest.is_file()
    assert dest.read_text() == '{"message":"hello"}\n'
    archived = list((BASE / "in" / "done" / "myapp").rglob("batch.ndjson"))
    assert archived
    assert archived[0].stat().st_ino != dest.stat().st_ino
    assert not src.exists()


def test_intake_rejects_symlink(tmp_path):
    intake = load_intake()
    secret = tmp_path / "secret.txt"
    secret.write_text("classified\n")
    src_dir = BASE / "in" / "incoming" / "evil"
    src_dir.mkdir(parents=True, exist_ok=True)
    link = src_dir / "trap.ndjson"
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to(secret)
    old = time.time() - 60
    os.utime(link, (old, old), follow_symlinks=False)
    intake.main()
    assert link.is_symlink()
    assert not (BASE / "in" / "json" / "evil" / "trap.ndjson").exists()
    done = BASE / "in" / "done" / "evil"
    if done.exists():
        leaked = [p for p in done.rglob("*") if p.is_file() and "classified" in p.read_text()]
        assert leaked == []


def test_intake_rejects_directory_and_fifo():
    intake = load_intake()
    src_dir = BASE / "in" / "incoming" / "special"
    src_dir.mkdir(parents=True, exist_ok=True)
    nested = src_dir / "nested.ndjson"
    nested.mkdir(exist_ok=True)
    fifo = src_dir / "pipe.ndjson"
    if fifo.exists():
        fifo.unlink()
    os.mkfifo(fifo)
    intake.main()
    assert nested.is_dir()
    assert stat.S_ISFIFO(os.lstat(fifo).st_mode)
    assert not (BASE / "in" / "json" / "special" / "pipe.ndjson").exists()
