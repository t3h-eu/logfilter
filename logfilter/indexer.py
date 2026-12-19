#!/usr/bin/env python3
"""logfilter-index - index of raw archive files on a remote archive host for incident backfill.

Runs "list" through a restricted SSH account (forced command logfilter-export) and writes
<BASE>/state/raw-index.json: per-file first timestamp, end timestamp, and usable flag.
"""
import datetime as dt, json, os, subprocess, sys

CFG = {
    "base": "/srv/logfilter",
    "archive_ssh_host": "",
    "archive_ssh_port": 22,
    "archive_ssh_user": "logread",
    "archive_ssh_key": "/etc/logfilter/logread_ed25519",
    "archive_known_hosts": "/etc/logfilter/known_hosts",
}
_cfg_path = os.environ.get("LOGFILTER_API_CONFIG", "/etc/logfilter/api.json")
if os.path.exists(_cfg_path):
    with open(_cfg_path) as _f:
        CFG.update(json.load(_f))
for _env, _key, _cast in [
    ("LOGFILTER_BASE", "base", str),
    ("LOGFILTER_ARCHIVE_SSH_HOST", "archive_ssh_host", str),
    ("LOGFILTER_ARCHIVE_SSH_PORT", "archive_ssh_port", int),
    ("LOGFILTER_ARCHIVE_SSH_USER", "archive_ssh_user", str),
    ("LOGFILTER_ARCHIVE_SSH_KEY", "archive_ssh_key", str),
    ("LOGFILTER_ARCHIVE_KNOWN_HOSTS", "archive_known_hosts", str),
]:
    if _env in os.environ:
        CFG[_key] = _cast(os.environ[_env])

BASE = CFG["base"]


def main():
    if not CFG.get("archive_ssh_host"):
        sys.exit("LOGFILTER_ARCHIVE_SSH_HOST / archive_ssh_host is not configured")
    ssh = [
        "ssh", "-i", CFG["archive_ssh_key"], "-p", str(CFG["archive_ssh_port"]),
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={CFG['archive_known_hosts']}",
        "-o", "ConnectTimeout=10",
        f"{CFG['archive_ssh_user']}@{CFG['archive_ssh_host']}",
    ]
    r = subprocess.run(ssh + ["list"], capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        sys.exit("list failed rc=%d: %s" % (r.returncode, r.stderr.strip()[:300]))
    data = json.loads(r.stdout)
    files = data["files"]
    for f in files:
        f["usable"] = bool(f.get("readable") and not f.get("shadowed") and f.get("first_ts"))
        if f.get("shadowed"):
            f["note"] = "unfinished/broken .xz next to its original - original is used"
        elif not f.get("readable"):
            f["note"] = "not readable for archive user"
    usable = sorted((f for f in files if f["usable"]), key=lambda x: x["first_ts"])
    for i, f in enumerate(usable):
        f["end_ts"] = f.get("last_ts") or (usable[i + 1]["first_ts"] if i + 1 < len(usable) else None)
    out = {
        "generated": dt.datetime.now(dt.timezone.utc).isoformat(),
        "source": f"{CFG['archive_ssh_user']}@{CFG['archive_ssh_host']}:{data['dir']}",
        "files": files,
    }
    os.makedirs(os.path.join(BASE, "state"), exist_ok=True)
    tmp = os.path.join(BASE, "state/raw-index.json.tmp")
    with open(tmp, "w") as fp:
        json.dump(out, fp, indent=1)
    os.replace(tmp, os.path.join(BASE, "state/raw-index.json"))
    print("indexed %d files (%d usable)" % (len(files), len(usable)))


if __name__ == "__main__":
    main()
