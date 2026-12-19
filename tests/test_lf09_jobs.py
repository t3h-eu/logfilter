"""LF-09: job/incident ownership, allow_backfill, and 90-day job retention."""
import json
import os
import time
from pathlib import Path

from tests.conftest import BASE, ROOT


def test_allow_backfill_always_required(client):
    r = client.post(
        "/api/v1/incidents/INC2026001/backfill",
        headers={"Authorization": "Bearer nobackfill-token"},
        json={"from": "2026-12-18T10:00:00Z", "to": "2026-12-18T10:30:00Z", "dry_run": True},
    )
    assert r.status_code == 403


def test_job_get_is_owner_or_tenant_scoped(client, api_mod, admin_headers, ops_headers, other_headers):
    job = {
        "job_id": "abc123def456",
        "incident_id": "INC2026001",
        "client": "ops",
        "tenant": "backfill-ops",
        "status": "done",
        "dry_run": True,
        "matched": 0,
    }
    api_mod.JOBS[job["job_id"]] = job
    r = client.get("/api/v1/jobs/" + job["job_id"], headers=ops_headers)
    assert r.status_code == 200
    r = client.get("/api/v1/jobs/" + job["job_id"], headers=other_headers)
    assert r.status_code == 200  # same tenant
    r = client.get("/api/v1/jobs/" + job["job_id"], headers=admin_headers)
    assert r.status_code == 200  # admin tenant

    foreign = dict(job, job_id="ffffeeee1111", client="admin", tenant="admin")
    api_mod.JOBS[foreign["job_id"]] = foreign
    r = client.get("/api/v1/jobs/" + foreign["job_id"], headers=ops_headers)
    assert r.status_code == 404


def test_incident_get_hides_foreign_jobs(client, api_mod, ops_headers, admin_headers):
    api_mod.JOBS.clear()
    api_mod.JOBS["j1"] = {"job_id": "j1", "incident_id": "INCSECRET", "client": "admin",
                          "tenant": "admin", "status": "done"}
    r = client.get("/api/v1/incidents/INCSECRET", headers=ops_headers)
    assert r.status_code == 404
    r = client.get("/api/v1/incidents/INCSECRET", headers=admin_headers)
    assert r.status_code == 200
    assert r.json()["jobs"]


def test_prune_retains_jobs_for_90_days(tmp_path):
    prune = ROOT / "scripts" / "logfilter-prune"
    text = prune.read_text()
    assert '("state/jobs", 90)' in text

    base = tmp_path / "base"
    jobs = base / "state" / "jobs"
    jobs.mkdir(parents=True)
    (base / "models").mkdir()
    old = jobs / "oldjob.json"
    new = jobs / "newjob.json"
    old.write_text("{}\n")
    new.write_text("{}\n")
    past = time.time() - 91 * 86400
    os.utime(old, (past, past))
    import subprocess, sys
    subprocess.check_call([sys.executable, str(prune), "--base", str(base), "--dry-run"])
    # dry-run should mention the old job
    out = subprocess.check_output([sys.executable, str(prune), "--base", str(base), "--dry-run"], text=True)
    assert "oldjob.json" in out
    assert "newjob.json" not in out
