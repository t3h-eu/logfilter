#!/usr/bin/env python3
"""logfilter-api - dashboard, live SSE heatmap, multi-tenant and incident backfill REST API for LogFilter.

Provides a read-only Lightweight SIEM dashboard (GET /, /api/v1/whoami|stats|events|status|heatmap[/stream])
with per-tenant scopes (/etc/logfilter/tenants.json) and optional on-demand raw-log incident backfill
from a remote archive host via restricted SSH forced-command (logfilter-export, supporting plain and .xz).

Auth: Authorization: Bearer <token>; only SHA-256 hashes in api_tokens.json:
  {"tokens": [{"id": "admin", "sha256": "<hex>", "scopes": ["preview", "send"]}, ...]}
Guardrails: dry_run preview, confirm=true for live runs, preview mandatory for windows > 1 h (same
query hash) and a live run without preview stops at 10 000 matches, max 7 d window, max_events cap,
rate_eps for syslog, 1 job at a time, 10 requests/min/token, audit log.
"""
import asyncio, base64, collections, datetime as dt, fnmatch, gzip, hashlib, hmac, json, os, queue, re, shlex, signal, socket, stat, subprocess
import syslog, threading, time, uuid
from typing import List, Optional

try:
    import re2 as _re2
except ImportError:  # pragma: no cover - optional linear-time engine
    _re2 = None
try:
    import regex as _regex
except ImportError:  # pragma: no cover
    _regex = None

import uvicorn
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool
from pydantic import BaseModel, ConfigDict, Field

_DEFAULT_UI = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui")
CFG = {"listen": "0.0.0.0", "port": 8443, "base": "/srv/logfilter",
       "tls_cert": "/etc/logfilter/tls/logfilter.crt", "tls_key": "/etc/logfilter/tls/logfilter.key",
       "tokens": "/etc/logfilter/api_tokens.json", "max_window_days": 7, "preview_required_hours": 1,
       "preview_required_events": 10000, "max_events_default": 100000, "max_events_hard": 1000000,
       "rate_eps_default": 200, "rate_eps_max": 1000, "req_per_min": 10, "syslog_target": ["127.0.0.1", 1514],
       "sample_lines": 5, "stop_after_secs": 600,
       "open_read_from": ["127.0.0.1", "::1"],
       "ui_dir": _DEFAULT_UI if os.path.isdir(_DEFAULT_UI) else "/opt/logfilter/ui",
       "stats_cache_secs": 15, "stats_cache_max": 64, "stats_req_per_min": 30,
       "stats_recompute_per_min": 2,
       "stats_timeout_secs": 300,
       "events_scan_bytes": 32 * 1024 * 1024,
       "regex_timeout_secs": 0.05, "backfill_job_timeout_secs": 600,
       "tenants_file": "/etc/logfilter/tenants.json",
       "archive_ssh_host": "", "archive_ssh_port": 22, "archive_ssh_user": "logread",
       "archive_ssh_key": "/etc/logfilter/logread_ed25519",
       "archive_known_hosts": "/etc/logfilter/known_hosts",
       "archive_dir": "/var/log/remote",
       "status_units": ["vector", "logfilter-scorer", "logfilter-api", "rsyslog",
                        "logfilter-handoff.timer", "logfilter-index.timer",
                        "logfilter-prune.timer", "logfilter-json-intake.timer",
                        "logfilter-stats-warm.timer"]}
_API_CFG_PATH = os.environ.get("LOGFILTER_API_CONFIG", "/etc/logfilter/api.json")
if os.path.exists(_API_CFG_PATH):
    with open(_API_CFG_PATH) as _f:
        CFG.update(json.load(_f))
for _env, _key, _cast in [
    ("LOGFILTER_BASE", "base", str),
    ("LOGFILTER_API_LISTEN", "listen", str),
    ("LOGFILTER_API_PORT", "port", int),
    ("LOGFILTER_TLS_CERT", "tls_cert", str),
    ("LOGFILTER_TLS_KEY", "tls_key", str),
    ("LOGFILTER_TOKENS_FILE", "tokens", str),
    ("LOGFILTER_TENANTS_FILE", "tenants_file", str),
    ("LOGFILTER_UI_DIR", "ui_dir", str),
    ("LOGFILTER_ARCHIVE_SSH_HOST", "archive_ssh_host", str),
    ("LOGFILTER_ARCHIVE_SSH_PORT", "archive_ssh_port", int),
    ("LOGFILTER_ARCHIVE_SSH_USER", "archive_ssh_user", str),
    ("LOGFILTER_ARCHIVE_SSH_KEY", "archive_ssh_key", str),
    ("LOGFILTER_ARCHIVE_KNOWN_HOSTS", "archive_known_hosts", str),
    ("LOGFILTER_ARCHIVE_DIR", "archive_dir", str),
    ("LOGFILTER_STATS_TIMEOUT_SECS", "stats_timeout_secs", int),
]:
    if _env in os.environ:
        CFG[_key] = _cast(os.environ[_env])
if "LOGFILTER_OPEN_READ_FROM" in os.environ:
    CFG["open_read_from"] = [x.strip() for x in os.environ["LOGFILTER_OPEN_READ_FROM"].split(",") if x.strip()]
if "LOGFILTER_SYSLOG_HOST" in os.environ:
    _sh = os.environ["LOGFILTER_SYSLOG_HOST"].strip()
    CFG["syslog_target"] = [_sh, int(os.environ.get("LOGFILTER_SYSLOG_PORT", "1514"))] if _sh else None
BASE = CFG["base"]
SSH = (["ssh", "-i", CFG["archive_ssh_key"], "-p", str(CFG["archive_ssh_port"]),
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={CFG['archive_known_hosts']}",
        "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=30",
        f"{CFG['archive_ssh_user']}@{CFG['archive_ssh_host']}"] if CFG.get("archive_ssh_host") else None)
INCIDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
GLOB_META = re.compile(r"[*?[]")
SECRET_MODE = 0o600
KV_RE = re.compile(r'(\w+)=("([^"]*)"|\S+)')
SEV = {"emerg": 0, "emergency": 0, "alert": 1, "crit": 2, "critical": 2, "err": 3, "error": 3, "warning": 4,
       "warn": 4, "notice": 5, "info": 6, "information": 6, "debug": 7}
JOBS = {}
JOBQ = queue.Queue()
LOCK = threading.Lock()
RATE = collections.defaultdict(collections.deque)
STATS_RATE = collections.defaultdict(collections.deque)
STATS_RECOMPUTE_RATE = collections.deque()
STATS_RECOMPUTE_LOCK = threading.Lock()
syslog.openlog("logfilter-api", 0, syslog.LOG_LOCAL4)


def warn_secret_perms(path, kind):
    """Warn when a secret file is more permissive than 0600. Returns True if the file is usable."""
    if not path or not os.path.exists(path):
        return True
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        return True
    if mode & 0o077:
        msg = "%s %s has mode %04o; expected 0600" % (kind, path, mode)
        try:
            syslog.syslog(syslog.LOG_WARNING, msg)
        except OSError:
            pass
        print("logfilter-api: WARNING: " + msg, flush=True)
        if mode & 0o004:
            return False
    return True


def compile_filter_regex(pattern):
    """Compile a user regex with a linear-time engine (RE2) or regex with timeout fallback."""
    if not pattern:
        return None
    if _re2 is not None:
        return ("re2", _re2.compile(pattern))
    if _regex is not None:
        return ("regex", _regex.compile(pattern))
    raise RuntimeError("no safe regex engine available (install google-re2 or regex)")


def regex_search(compiled, text):
    if not compiled:
        return True
    kind, rx = compiled
    if kind == "re2":
        return rx.search(text) is not None
    try:
        return rx.search(text, timeout=float(CFG.get("regex_timeout_secs", 0.05))) is not None
    except Exception:
        return False


def is_glob(pat):
    return bool(GLOB_META.search(pat or ""))


def host_in_scope(host, hosts, host_globs):
    h = str(host or "").lower()
    exact, globs = set(), []
    for item in list(hosts or []) + list(host_globs or []):
        s = str(item).lower()
        if is_glob(s):
            globs.append(s)
        else:
            exact.add(s)
    if not exact and not globs:
        return None
    return h in exact or any(fnmatch.fnmatchcase(h, g) for g in globs)


def utcnow():
    return dt.datetime.now(dt.timezone.utc)


def load_tokens():
    path = CFG.get("tokens")
    if not path or not os.path.exists(path):
        return {}
    if not warn_secret_perms(path, "api_tokens.json"):
        audit(event="secret_perms", path=path, why="world-readable api_tokens.json refused")
        return {}
    with open(path) as f:
        return {t["sha256"].lower(): t for t in json.load(f).get("tokens", [])}


def audit(**kw):
    kw["ts"] = utcnow().isoformat()
    line = json.dumps(kw, ensure_ascii=False, separators=(",", ":"))
    os.makedirs(os.path.join(BASE, "audit"), exist_ok=True)
    fd = os.open(os.path.join(BASE, "audit/api-audit.log"), os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        os.write(fd, (line + "\n").encode())
    finally:
        os.close(fd)
    try:
        syslog.syslog(syslog.LOG_INFO, line[:1800])
    except OSError:
        pass


class Filter(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: List[str] = []
    ip: List[str] = []
    srcip: List[str] = []
    dstip: List[str] = []
    policyid: List[str] = []
    service: List[str] = []
    severity_min: Optional[str] = None
    contains: Optional[str] = Field(None, max_length=256)
    regex: Optional[str] = Field(None, max_length=256)


class BackfillReq(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)
    from_: dt.datetime = Field(alias="from")
    to: dt.datetime
    filter: Filter = Filter()
    output: List[str] = ["syslog", "ndjson"]
    dry_run: bool = True
    max_events: int = CFG["max_events_default"]
    rate_eps: int = CFG["rate_eps_default"]
    confirm: bool = False
    force: bool = False


def client(request: Request, authorization: Optional[str] = Header(None)):
    ip = request.client.host if request.client else "?"
    if not authorization or not authorization.startswith("Bearer "):
        audit(event="auth_failed", ip=ip, path=request.url.path, why="missing bearer")
        raise HTTPException(401, "missing bearer token", headers={"WWW-Authenticate": "Bearer"})
    h = hashlib.sha256(authorization[7:].strip().encode()).hexdigest()
    tok = load_tokens().get(h)
    if not tok:
        audit(event="auth_failed", ip=ip, path=request.url.path, why="unknown token")
        raise HTTPException(401, "invalid token", headers={"WWW-Authenticate": "Bearer"})
    with LOCK:
        dq = RATE[tok["id"]]
        now = time.time()
        while dq and dq[0] < now - 60:
            dq.popleft()
        if len(dq) >= CFG["req_per_min"]:
            raise HTTPException(429, "rate limit %d requests/min" % CFG["req_per_min"])
        dq.append(now)
    ten = tenants()
    tname = tok.get("tenant") or ten.get("admin_tenant", "admin")
    t = ten.get("tenants", {}).get(tname) or {}
    if not t.get("allow_backfill"):
        audit(event="auth_denied", ip=ip, path=request.url.path, why="tenant without backfill")
        raise HTTPException(403, "forbidden")
    return {"id": tok["id"], "scopes": tok.get("scopes", []), "ip": ip, "tenant": tname,
            "admin": bool(t.get("all"))}


def utc(t):
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


def query_hash(incident, req):
    q = {"incident": incident, "from": utc(req.from_).isoformat(), "to": utc(req.to).isoformat(),
         "filter": req.filter.model_dump()}
    return hashlib.sha256(json.dumps(q, sort_keys=True).encode()).hexdigest()[:16]


def load_index():
    with open(os.path.join(BASE, "state/raw-index.json")) as f:
        return json.load(f)


def ptime(s):
    try:
        return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None


def select_files(t0, t1):
    idx = load_index()
    sel = []
    for f in idx["files"]:
        if not f.get("usable"):
            continue
        a, b = ptime(f.get("first_ts")), ptime(f.get("end_ts")) if f.get("end_ts") else None
        if a is None or a >= t1:
            continue
        if b is not None and b < t0:
            continue
        sel.append(f)
    return sorted(sel, key=lambda f: f["first_ts"])


def prefilter(flt):
    if flt.contains:
        return flt.contains
    if len(flt.srcip) == 1 and not flt.ip:
        return "srcip=" + flt.srcip[0]
    if len(flt.dstip) == 1 and not flt.ip:
        return "dstip=" + flt.dstip[0]
    if len(flt.ip) == 1:
        return flt.ip[0]
    if len(flt.host) == 1:
        return flt.host[0]
    return None


class Matcher:
    def __init__(self, flt, t0, t1):
        self.f, self.t0, self.t1 = flt, t0, t1
        self.rx = compile_filter_regex(flt.regex) if flt.regex else None
        self.sevmax = SEV.get(flt.severity_min.lower()) if flt.severity_min else None

    def match(self, line):
        parts = line.split(" ", 2)
        if len(parts) < 3:
            return None
        t = ptime(parts[0])
        if t is None:
            return None
        if t < self.t0 or t >= self.t1:
            return ("late" if t >= self.t1 else None)
        host, msg = parts[1], parts[2]
        f = self.f
        if f.host and host not in f.host:
            return None
        if f.contains and f.contains not in msg:
            return None
        kv = {}
        if "devname=" in msg:
            kv = {m.group(1): (m.group(3) if m.group(3) is not None else m.group(2)) for m in KV_RE.finditer(msg)}
        if f.srcip and kv.get("srcip") not in f.srcip:
            return None
        if f.dstip and kv.get("dstip") not in f.dstip:
            return None
        if f.ip and not (kv.get("srcip") in f.ip or kv.get("dstip") in f.ip or
                         any(re.search(r"(?<![\d.])%s(?![\d.])" % re.escape(i), msg) for i in f.ip)):
            return None
        if f.policyid and kv.get("policyid") not in f.policyid:
            return None
        if f.service:
            prog = re.match(r"([\w./-]+)(\[\d+\])?:", msg)
            if kv.get("service") not in f.service and not (prog and prog.group(1) in f.service):
                return None
        if self.sevmax is not None:
            lvl = SEV.get(str(kv.get("level", "")).lower())
            if lvl is None or lvl > self.sevmax:
                return None
        if self.rx and not regex_search(self.rx, msg):
            return None
        return (t, host, msg, kv)


def record(job, fname, t, host, msg, kv):
    fg = {k: kv[k] for k in ("type", "subtype", "level", "action", "srcip", "srcport", "dstip", "dstport",
                              "service", "policyid", "srcintf", "dstintf", "devname", "logid") if k in kv}
    r = {"@timestamp": t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "host": {"name": host},
         "log": {"source": "archive", "file": fname}, "event": {"severity": kv.get("level", "unknown")},
         "message": msg, "incident": {"id": job["incident_id"]},
         "logfilter": {"decision": "pass", "reason": "incident_backfill", "job_id": job["job_id"],
                       "forwarded_at": utcnow().strftime("%Y-%m-%dT%H:%M:%S.%fZ")}}
    if fg:
        r["fg"] = fg
    return r


_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_syslog_text(v):
    """Strip CR/LF and other control characters so RFC 5424 records cannot be split or injected."""
    return _CTRL.sub(" ", str(v if v is not None else ""))


def sd(v):
    s = sanitize_syslog_text(v)
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def format_backfill_syslog(pri, timestamp, host, incident_id, job_id, seq, total, filename, msg):
    """RFC 5424 backfill record with control characters removed from every interpolated field."""
    return ("<%d>1 %s %s logfilter-backfill - backfill [incident@32473 id=\"%s\" job=\"%s\" seq=\"%d\" total=\"%s\" file=\"%s\"] %s\n" % (
        pri,
        sanitize_syslog_text(timestamp),
        re.sub(r"[^!-~]", "_", sanitize_syslog_text(host))[:255] or "-",
        sd(incident_id),
        sd(job_id),
        seq,
        sd(total),
        sd(filename),
        sanitize_syslog_text(msg)))


def save_job(job):
    d = os.path.join(BASE, "state/jobs")
    os.makedirs(d, exist_ok=True)
    pub = {k: v for k, v in job.items() if not k.startswith("_")}
    with open(os.path.join(d, job["job_id"] + ".json.tmp"), "w") as f:
        json.dump(pub, f, indent=1, default=str)
    os.replace(os.path.join(d, job["job_id"] + ".json.tmp"), os.path.join(d, job["job_id"] + ".json"))


def run_job(job):
    if not SSH:
        job["status"] = "failed"
        job["error"] = "archive_ssh_host is not configured"
        job["finished"] = utcnow().isoformat()
        save_job(job)
        return
    req = job["_req"]
    t0, t1 = utc(req.from_), utc(req.to)
    m = Matcher(req.filter, t0, t1)
    dry = req.dry_run
    files = select_files(t0, t1)
    job.update(status="scanning", files=[{"name": f["name"], "size": f["size"]} for f in files],
               bytes_to_read=sum(f["size"] for f in files), started=utcnow().isoformat())
    save_job(job)
    pre = prefilter(req.filter)
    sock = gz = None
    gz_tmp = None
    stamp = utcnow().strftime("%Y%m%dT%H%M%SZ")
    sink = os.path.join(BASE, "out/poc-sink", utcnow().strftime("%Y%m%d") + ".ndjson")
    limit_preview = (not dry) and not job.get("preview_job")
    if not dry:
        if "syslog" in req.output:
            sock = socket.create_connection(tuple(CFG["syslog_target"]), timeout=5)
        if "ndjson" in req.output:
            sp = os.path.join(BASE, "out/spool/incidents")
            os.makedirs(sp, exist_ok=True)
            gz_tmp = os.path.join(sp, "%s_%s.ndjson.gz" % (job["incident_id"], stamp))
            gz = gzip.open(gz_tmp, "wb")
        job["status"] = "sending"
    matched = 0
    tmin = tmax = None
    samples = []
    sink_buf = []
    t_start = time.time()
    job_timeout = float(CFG.get("backfill_job_timeout_secs", 600))
    try:
        for f in files:
            if time.time() - t_start > job_timeout:
                raise TimeoutError("backfill job exceeded %d s" % int(job_timeout))
            cmd = SSH + ["stream", shlex.quote(f["name"])] + (["--fixed", shlex.quote(pre)] if pre else [])
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            job["_proc"] = p
            late_since = None
            try:
                for raw in p.stdout:
                    job["bytes_read"] = job.get("bytes_read", 0) + len(raw)
                    if job.get("_cancel"):
                        raise InterruptedError
                    if time.time() - t_start > job_timeout:
                        raise TimeoutError("backfill job exceeded %d s" % int(job_timeout))
                    line = raw.decode("utf-8", "replace").rstrip("\n")
                    r = m.match(line)
                    if r is None:
                        continue
                    if r == "late":
                        late_since = late_since or time.time()
                        # archive is in time order (+ small skew) -> stop once well past the window
                        lt = ptime(line.split(" ", 1)[0])
                        if lt and lt >= t1 + dt.timedelta(seconds=CFG["stop_after_secs"]):
                            break
                        continue
                    t, host, msg, kv = r
                    matched += 1
                    tmin = t if tmin is None or t < tmin else tmin
                    tmax = t if tmax is None or t > tmax else tmax
                    if len(samples) < CFG["sample_lines"]:
                        samples.append(line[:500])
                    if matched >= req.max_events:
                        job["truncated"] = True
                        break
                    if limit_preview and matched > CFG["preview_required_events"]:
                        raise PermissionError("more than %d matches - run a dry_run preview first"
                                              % CFG["preview_required_events"])
                    if dry:
                        continue
                    rec = record(job, f["name"], t, host, msg, kv)
                    if gz:
                        gz.write((json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode())
                    sink_buf.append(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
                    if len(sink_buf) >= 500:
                        _append(sink, sink_buf)
                    if sock:
                        sev = SEV.get(str(kv.get("level", "")).lower(), 6)
                        sock.sendall(format_backfill_syslog(
                            20 * 8 + sev, rec["@timestamp"], host, job["incident_id"], job["job_id"], matched,
                            job.get("expected_total", "-"), f["name"], msg).encode("utf-8", "replace"))
                        # rate limit (EPS)
                        ahead = matched / max(req.rate_eps, 1) - (time.time() - t_start)
                        if ahead > 0:
                            time.sleep(ahead)
                    job["sent"] = matched
            finally:
                try:
                    p.kill()
                except OSError:
                    pass
                p.wait()
            if job.get("truncated"):
                break
        _append(sink, sink_buf)
        job["matched"] = matched
        job["time_range"] = [tmin.isoformat() if tmin else None, tmax.isoformat() if tmax else None]
        job["samples"] = samples
        if gz:
            gz.close()
            gz = None
            h = hashlib.sha256()
            with open(gz_tmp, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
            rd = os.path.join(BASE, "out/ready/incidents")
            os.makedirs(rd, exist_ok=True)
            name = os.path.basename(gz_tmp)
            man = {"incident_id": job["incident_id"], "job_id": job["job_id"], "query": job["query"],
                   "query_hash": job["query_hash"], "records": matched, "time_range": job["time_range"],
                   "source_files": [f["name"] for f in files], "source": f"{CFG['archive_ssh_user']}@{CFG['archive_ssh_host']}:{CFG['archive_dir']}",
                   "requested_by": job["client"], "created": utcnow().isoformat(), "sha256": h.hexdigest(),
                   "truncated": bool(job.get("truncated"))}
            with open(os.path.join(rd, "." + name + ".manifest.tmp"), "w") as fh:
                json.dump(man, fh, indent=1)
            with open(os.path.join(rd, "." + name + ".sha256.tmp"), "w") as fh:
                fh.write("%s  %s\n" % (h.hexdigest(), name))
            os.replace(gz_tmp, os.path.join(rd, name))
            os.replace(os.path.join(rd, "." + name + ".sha256.tmp"), os.path.join(rd, name + ".sha256"))
            os.replace(os.path.join(rd, "." + name + ".manifest.tmp"), os.path.join(rd, name + ".manifest.json"))
            job["outputs"] = {"ndjson": os.path.join(rd, name), "sha256": h.hexdigest(),
                              "manifest": os.path.join(rd, name + ".manifest.json")}
        job["status"] = "done"
    except InterruptedError:
        job["status"] = "cancelled"
    except PermissionError as e:
        job["status"] = "failed"
        job["error"] = str(e)
    except TimeoutError as e:
        job["status"] = "failed"
        job["error"] = str(e)
    except Exception as e:  # noqa
        job["status"] = "failed"
        job["error"] = repr(e)[:500]
    finally:
        if gz:
            gz.close()
        if gz_tmp and job["status"] != "done" and os.path.exists(gz_tmp):
            os.unlink(gz_tmp)
        if sock:
            sock.close()
        job.pop("_proc", None)
        job["finished"] = utcnow().isoformat()
        job["matched"] = matched
        save_job(job)
        audit(event="job_finished", job_id=job["job_id"], incident=job["incident_id"], client=job["client"],
              dry_run=dry, status=job["status"], matched=matched, error=job.get("error"))


def _append(path, buf):
    if not buf:
        return
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        os.write(fd, "".join(buf).encode())
    finally:
        os.close(fd)
    buf.clear()


def worker():
    while True:
        job = JOBQ.get()
        if job.get("_cancel"):
            job["status"] = "cancelled"
            save_job(job)
            continue
        run_job(job)


app = FastAPI(title="LogFilter API", version="0.1.0", docs_url=None, redoc_url=None,
              openapi_url=None)


def tls_configured():
    cert, key = CFG.get("tls_cert"), CFG.get("tls_key")
    return bool(cert and key and os.path.exists(cert) and os.path.exists(key))


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    if tls_configured() or request.url.scheme == "https":
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    return resp


def health_body():
    try:
        idx = load_index()
        idx_info = {"generated": idx["generated"], "files": len(idx["files"]),
                    "usable": sum(1 for f in idx["files"] if f.get("usable"))}
    except (OSError, ValueError, KeyError):
        idx_info = None
    if CFG.get("archive_ssh_host"):
        try:
            socket.create_connection((CFG["archive_ssh_host"], int(CFG.get("archive_ssh_port", 22))), timeout=2).close()
            archive_ssh = True
        except OSError:
            archive_ssh = False
    else:
        archive_ssh = None
    return {"status": "ok", "archive_ssh": archive_ssh, "raw_index": idx_info, "queued": JOBQ.qsize(),
            "running": [j["job_id"] for j in JOBS.values() if j["status"] in ("scanning", "sending")]}


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/v1/health")
def health_v1():
    return {"status": "ok"}


# ---------------------------------------------------------------------------------------------
# Read-only dashboard (Lightweight SIEM SPA) + "multitenant-like" scopes (/etc/logfilter/tenants.json).
# Identity per request (viewer()):
#   1. peer in trusted_proxies (e.g. Nginx/NPM reverse proxy): proxy_key_sha256 is required and the
#      proxy key header must match; user from user_headers (default X-Remote-User);
#      missing or unknown user -> 403 (default deny). Bearer tokens are not accepted from proxies.
#   2. valid bearer token -> its tenant (token field "tenant", default admin_tenant).
#   3. peer in open_read_from (tenants.json, else CFG; supports '*' for local/dev setups) -> admin_tenant.
#   4. otherwise 401.
# The scope is enforced on the server for stats, events and status; backfill (/api/v1/incidents/*,
# /api/v1/jobs/*) still needs a bearer token (client()) and a tenant with allow_backfill.
# ---------------------------------------------------------------------------------------------
STATS_WINDOWS = {"15m": "-15m", "1h": "-1h", "6h": "-6h", "24h": "-24h", "7d": "-7d"}
STATS_CACHE = collections.OrderedDict()
STATS_LOCK = threading.Lock()
STATS_CACHE_MAX = 64
SINK_RE = re.compile(r"^\d{8}\.ndjson(\.gz)?$")
NAME_RE = re.compile(r"^[A-Za-z0-9._:@*-]{1,128}$")
EVENT_REASONS = {"critical", "anomaly", "allowlist", "summary", "incident_backfill"}
STATUS_UNITS = CFG.get("status_units", ["vector", "logfilter-scorer", "logfilter-api", "rsyslog",
                "logfilter-handoff.timer", "logfilter-index.timer", "logfilter-prune.timer",
                "logfilter-json-intake.timer", "logfilter-stats-warm.timer"])
_TEN = {"mtime": None, "data": None}
TENANTS_DEFAULT = {"trusted_proxies": [], "user_headers": ["X-Remote-User"], "admin_tenant": "admin",
                   "proxy_key_sha256": None,
                   "tenants": {"admin": {"label": "Admin", "all": True, "allow_status": True,
                                         "allow_backfill": True}}, "users": {}}


def tenants():
    p = CFG["tenants_file"]
    try:
        m = os.stat(p).st_mtime
        if _TEN["mtime"] != m:
            with open(p) as f:
                _TEN["data"], _TEN["mtime"] = json.load(f), m
    except (OSError, ValueError):
        if _TEN["data"] is None:
            _TEN["data"] = TENANTS_DEFAULT
    return _TEN["data"]


def tenant_scope(name, user, via):
    t = tenants()["tenants"].get(name)
    if t is None:
        raise HTTPException(403, "forbidden")
    return {"user": user, "tenant": name, "label": t.get("label", name), "all": bool(t.get("all")),
            "hosts": list(t.get("hosts", [])), "host_globs": list(t.get("host_globs", [])),
            "sources": list(t.get("sources", [])), "allow_status": bool(t.get("allow_status")),
            "allow_backfill": bool(t.get("allow_backfill")), "via": via}


def peer(request):
    return request.client.host if request.client else "?"


def deny(request, code, why, **kw):
    audit(event="auth_denied", ip=peer(request), path=request.url.path, code=code, why=why, **kw)
    if code == 401:
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
    raise HTTPException(403, "forbidden")


def basic_user(authorization):
    try:
        if authorization and authorization.lower().startswith("basic "):
            return base64.b64decode(authorization[6:].strip()).decode("utf-8", "replace").split(":", 1)[0]
    except (ValueError, UnicodeError):
        pass
    return None


def viewer(request: Request, authorization: Optional[str] = Header(None)):
    ip, ten = peer(request), tenants()
    if ip in ten.get("trusted_proxies", []):
        want = (ten.get("proxy_key_sha256") or "").strip()
        if not want:
            deny(request, 403, "proxy_key_sha256 required for trusted proxies")
        got = request.headers.get(ten.get("proxy_key_header", "X-Logfilter-Proxy-Key"), "")
        if not hmac.compare_digest(hashlib.sha256(got.encode()).hexdigest(), want.lower()):
            deny(request, 403, "proxy key mismatch")
        user = None
        for h in ten.get("user_headers") or ["X-Remote-User"]:
            v = request.headers.get(h, "").strip()
            if v:
                user = v
                break
        if not user and ten.get("allow_basic_user_from_trusted_proxy"):
            user = basic_user(authorization)
        if not user:
            deny(request, 403, "no user header from proxy")
        tname = ten.get("users", {}).get(user)
        if not tname:
            deny(request, 403, "unknown user", user=user[:64] if NAME_RE.match(user) else "?")
        return tenant_scope(tname, user, "proxy")
    if authorization and authorization.startswith("Bearer "):
        tok = load_tokens().get(hashlib.sha256(authorization[7:].strip().encode()).hexdigest())
        if not tok:
            deny(request, 401, "unknown token (read)")
        return tenant_scope(tok.get("tenant", ten.get("admin_tenant", "admin")), "token:" + tok["id"], "token")
    _open = ten.get("open_read_from", CFG["open_read_from"])
    if "*" in _open or ip in _open:
        return tenant_scope(ten.get("admin_tenant", "admin"), "open:" + ip, "open")
    deny(request, 401, "no credentials (read)")


def public_viewer(v):
    out = {k: v[k] for k in ("user", "tenant", "label", "all", "allow_status", "via")}
    if not v["all"]:
        out["scope"] = {"hosts": v["hosts"], "host_globs": v["host_globs"], "sources": v["sources"]}
    return out


def effective_scope(v, tenant):
    """Scope dict for logfilter-stats / event matching, or None for everything."""
    if not v["all"]:
        if tenant and tenant != v["tenant"]:
            raise HTTPException(403, "forbidden")
        return {"hosts": v["hosts"], "host_globs": v["host_globs"], "sources": v["sources"]}
    if tenant:
        t = tenants()["tenants"].get(tenant)
        if t is None:
            raise HTTPException(422, "unknown tenant")
        return None if t.get("all") else {"hosts": t.get("hosts", []), "host_globs": t.get("host_globs", []),
                                          "sources": t.get("sources", [])}
    return None


def split_names(s):
    out = [x.strip() for x in (s or "").split(",") if x.strip()]
    if len(out) > 20 or any(not NAME_RE.match(x) for x in out):
        raise HTTPException(422, "bad host/source list")
    return out


def match(scope, hosts, sources, host, source):
    h, s = str(host or "").lower(), str(source or "")
    if scope is not None:
        host_ok = host_in_scope(h, scope.get("hosts"), scope.get("host_globs"))
        srcs = list(scope.get("sources") or [])
        if host_ok is None and not srcs:
            return False  # all:false with empty scope -> fail closed
        if host_ok is False:
            return False
        if srcs and s not in srcs:
            return False
    if hosts and h not in {x.lower() for x in hosts}:
        return False
    if sources and s not in sources:
        return False
    return True


def load_ui():
    with open(os.path.join(CFG["ui_dir"], "index.html"), encoding="utf-8") as f:
        page = f.read()

    def h(tag):
        m = re.search(r"<%s>(.*?)</%s>" % (tag, tag), page, re.S)
        return "'sha256-" + base64.b64encode(hashlib.sha256(m.group(1).encode()).digest()).decode() + "'"
    csp = ("default-src 'none'; script-src %s; style-src %s; connect-src 'self'; img-src 'self'; base-uri 'none'; "
           "form-action 'none'; frame-ancestors 'none'" % (h("script"), h("style")))
    return page, csp


try:
    UI_PAGE, UI_CSP = load_ui()
except (OSError, AttributeError):
    UI_PAGE, UI_CSP = "<!doctype html><title>logfilter</title><p>UI missing</p>", "default-src 'none'"


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
def ui():
    return HTMLResponse(UI_PAGE, headers={"Content-Security-Policy": UI_CSP, "X-Content-Type-Options": "nosniff",
                                          "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
                                          "X-Frame-Options": "DENY"})


def load_favicon():
    try:
        with open(os.path.join(CFG["ui_dir"], "favicon.svg"), "rb") as f:
            return f.read()
    except OSError:
        return b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>'


FAVICON = load_favicon()


@app.get("/favicon.svg", include_in_schema=False)
def favicon():
    return Response(FAVICON, media_type="image/svg+xml",
                    headers={"Cache-Control": "public, max-age=86400", "X-Content-Type-Options": "nosniff",
                             "Content-Security-Policy": "default-src 'none'"})


@app.get("/favicon.ico", include_in_schema=False)
def favicon_ico():
    return RedirectResponse("/favicon.svg", status_code=308)


def recent_pairs(max_bytes=8 * 1024 * 1024):
    """(source, host) pairs known to the scorer baseline (all raw hosts) plus the recent sink tail."""
    pairs = set()
    try:
        with open(CFG.get("baseline_file", "/srv/logfilter/models/baseline.json")) as f:
            for k in json.load(f).get("keys", {}):
                src, _, host = k.partition("|")
                pairs.add((src, host))
    except (OSError, ValueError):
        pass
    files = sink_files()
    if files:
        for ln, _n in tail_lines(files[0], max_bytes):
            try:
                r = json.loads(ln)
            except ValueError:
                continue
            pairs.add((str((r.get("log") or {}).get("source", "")), str((r.get("host") or {}).get("name", ""))))
    return {(s, h) for s, h in pairs if s and h}


def names_in(scope, pairs):
    """Hosts and sources a scope (None = everything) can see, for the header dropdown."""
    sel = [(s, h) for s, h in pairs if match(scope, [], [], h, s)]
    return sorted({h for _s, h in sel}), sorted({s for s, _h in sel})


@app.get("/api/v1/whoami")
def whoami(v=Depends(viewer)):
    out = {"viewer": public_viewer(v)}
    pairs = recent_pairs()
    if v["all"]:
        out["tenants"] = []
        for k, t in sorted(tenants()["tenants"].items()):
            item = {"id": k, "label": t.get("label", k), "all": bool(t.get("all"))}
            if not t.get("all"):
                item["hosts"], item["sources"] = names_in(effective_scope(v, k), pairs)
            out["tenants"].append(item)
        out["hosts"], out["sources"] = names_in(None, pairs)
    else:
        out["hosts"], out["sources"] = names_in(effective_scope(v, ""), pairs)
    return out


@app.get("/api/v1/stats")
def stats(since: str = "1h", tenant: str = Query("", max_length=64), hosts: str = Query("", max_length=1024),
          source: str = Query("", max_length=1024), incremental: bool = Query(True),
          recompute: str = Query("", max_length=16), v=Depends(viewer)):
    if since not in STATS_WINDOWS:
        raise HTTPException(422, "since must be one of " + ", ".join(STATS_WINDOWS))
    rec = (recompute or "").strip().lower()
    if rec not in ("", "full", "incremental"):
        raise HTTPException(422, "recompute must be full or incremental")
    full = (not incremental) or rec == "full"
    if full and (not v["all"] or v.get("via") == "open"):
        audit(event="stats_recompute_denied", user=v.get("user"), tenant=v.get("tenant"), via=v.get("via"))
        raise HTTPException(403, "full recompute requires admin privileges")
    scope = effective_scope(v, tenant)
    hl, sl = split_names(hosts), split_names(source)
    args = [os.environ.get("LOGFILTER_STATS_BIN") or ("/usr/local/bin/logfilter-stats" if os.path.exists("/usr/local/bin/logfilter-stats") else os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scripts", "logfilter-stats")), "--since", STATS_WINDOWS[since], "--json", "--top", "15", "--base", CFG["base"]]
    if full:
        args.append("--full-recompute")
    else:
        args.append("--incremental")
    if scope is not None:
        args += ["--scope", json.dumps(scope, sort_keys=True)]
    for x in hl:
        args += ["--host", x]
    for x in sl:
        args += ["--source", x]
    key = json.dumps(args)
    vid = v.get("user") or v.get("tenant") or "anon"
    now = time.time()
    with LOCK:
        dq = STATS_RATE[vid]
        while dq and dq[0] < now - 60:
            dq.popleft()
        limit = int(CFG.get("stats_req_per_min", 30))
        if len(dq) >= limit:
            raise HTTPException(429, "rate limit %d stats requests/min" % limit)
        dq.append(now)
    recompute_acquired = False
    if full:
        if not STATS_RECOMPUTE_LOCK.acquire(blocking=False):
            raise HTTPException(429, "full stats recompute already in progress")
        recompute_acquired = True
    try:
        if full:
            with LOCK:
                while STATS_RECOMPUTE_RATE and STATS_RECOMPUTE_RATE[0] < now - 60:
                    STATS_RECOMPUTE_RATE.popleft()
                rlimit = max(1, int(CFG.get("stats_recompute_per_min", 2)))
                if len(STATS_RECOMPUTE_RATE) >= rlimit:
                    raise HTTPException(429, "rate limit %d full stats recomputes/min" % rlimit)
                STATS_RECOMPUTE_RATE.append(now)
        data = None
        if not full:
            with STATS_LOCK:
                hit = STATS_CACHE.get(key)
                if hit and now - hit[0] < CFG["stats_cache_secs"]:
                    STATS_CACHE.move_to_end(key)
                    data = hit[1]
        if data is None:
            try:
                timeout = max(1, int(CFG.get("stats_timeout_secs", 300)))
                p = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=True)
                data = json.loads(p.stdout)
            except (subprocess.SubprocessError, ValueError, OSError) as e:
                raise HTTPException(502, "logfilter-stats failed: %s" % type(e).__name__)
            with STATS_LOCK:
                STATS_CACHE[key] = (time.time(), data)
                STATS_CACHE.move_to_end(key)
                if full:
                    inc_key = json.dumps([("--incremental" if x == "--full-recompute" else x) for x in args])
                    STATS_CACHE.pop(inc_key, None)
                max_entries = int(CFG.get("stats_cache_max", STATS_CACHE_MAX))
                while len(STATS_CACHE) > max_entries:
                    STATS_CACHE.popitem(last=False)
                stale = [k for k, (t, _d) in STATS_CACHE.items() if time.time() - t > 300]
                for k in stale:
                    STATS_CACHE.pop(k, None)
    finally:
        if recompute_acquired:
            STATS_RECOMPUTE_LOCK.release()
    data = dict(data)
    if not v["all"]:
        for k in ("sink", "counters_total", "cache"):
            data.pop(k, None)
        data["reduction"] = {k: x for k, x in data.get("reduction", {}).items() if k != "raw_events_hourly_counters"}
    data["viewer"] = public_viewer(v)
    data["filter"] = {"tenant": tenant or (v["tenant"] if not v["all"] else ""), "hosts": hl, "sources": sl}
    return data


def sink_files():
    d = os.path.join(BASE, "out/poc-sink")
    return [os.path.join(d, n) for n in sorted((n for n in os.listdir(d) if SINK_RE.match(n)), reverse=True)]


def tail_lines(path, max_bytes):
    """Lines of a sink file, newest first. Plain files: only the last max_bytes; .gz: last 50 000 lines."""
    if path.endswith(".gz"):
        dq = collections.deque(maxlen=50000)
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
            for ln in f:
                dq.append(ln)
        for ln in reversed(dq):
            yield ln, len(ln)
        return
    size = os.path.getsize(path)
    start = max(0, size - max_bytes)
    with open(path, "rb") as f:
        f.seek(start)
        data = f.read()
    lines = data.decode("utf-8", "replace").split("\n")
    if start > 0:
        lines = lines[1:]
    for ln in reversed(lines):
        if ln:
            yield ln, len(ln)


@app.get("/api/v1/events")
def events(limit: int = Query(200, ge=1, le=500), reason: str = Query("", max_length=32),
           host: str = Query("", max_length=128), q: str = Query("", max_length=128),
           tenant: str = Query("", max_length=64), hosts: str = Query("", max_length=1024),
           source: str = Query("", max_length=1024), v=Depends(viewer)):
    if reason and reason not in EVENT_REASONS:
        raise HTTPException(422, "reason must be one of " + ", ".join(sorted(EVENT_REASONS)))
    scope = effective_scope(v, tenant)
    hl, sl = split_names(hosts), split_names(source)
    hs, ql = host.lower(), q.lower()
    out, scanned, truncated = [], 0, False
    for path in sink_files()[:3]:
        for ln, n in tail_lines(path, CFG["events_scan_bytes"]):
            scanned += n
            low = ln.lower() if (hs or ql) else ""
            if (hs and hs not in low) or (ql and ql not in low):
                continue
            try:
                rec = json.loads(ln)
            except ValueError:
                continue
            lf = rec.get("logfilter") or {}
            rh, rs = (rec.get("host") or {}).get("name"), (rec.get("log") or {}).get("source")
            if not match(scope, hl, sl, rh, rs):
                continue
            if reason and lf.get("reason") != reason:
                continue
            if hs and hs not in str(rh or "").lower():
                continue
            out.append({"ts": rec.get("@timestamp"), "host": rh, "source": rs,
                        "severity": (rec.get("event") or {}).get("severity"), "reason": lf.get("reason"),
                        "template": lf.get("template"), "message": str(rec.get("message", ""))[:500], "rec": rec})
            if len(out) >= limit:
                break
        if len(out) >= limit:
            break
        if scanned >= CFG["events_scan_bytes"] * 3:
            truncated = True
            break
    return {"events": out, "scanned_bytes": scanned, "truncated": truncated and len(out) < limit,
            "viewer": public_viewer(v)}


def unit_states():
    try:
        p = subprocess.run(["systemctl", "is-active"] + STATUS_UNITS, capture_output=True, text=True, timeout=5)
        states = p.stdout.split()
        return dict(zip(STATUS_UNITS, states)) if len(states) == len(STATUS_UNITS) else {}
    except (subprocess.SubprocessError, OSError):
        return {}


@app.get("/api/v1/status")
def status(v=Depends(viewer)):
    if not v["allow_status"]:
        raise HTTPException(403, "forbidden")
    body = health_body()
    st = os.statvfs(BASE)
    total, free = st.f_blocks * st.f_frsize, st.f_bavail * st.f_frsize
    body["disk"] = {"total": total, "free": free, "used": total - free, "used_pct": round(100.0 * (total - free) / total, 1) if total else None}
    body["services"] = unit_states()
    body["version"] = app.version
    body["viewer"] = public_viewer(v)
    try:
        with open(os.path.join(BASE, "state/counters.json")) as f:
            body["counters"] = json.load(f).get("total")
    except (OSError, ValueError):
        body["counters"] = None
    try:
        idx = load_index()
        body["raw_index"] = {"generated": idx["generated"], "files": len(idx["files"]),
                             "usable": sum(1 for x in idx["files"] if x.get("usable")),
                             "first_ts": min((x["first_ts"] for x in idx["files"] if x.get("first_ts")), default=None),
                             "last_ts": max((x["last_ts"] for x in idx["files"] if x.get("last_ts")), default=None)}
    except (OSError, ValueError, KeyError):
        body["raw_index"] = None
    body["sink_file"] = body["sink_size"] = body["last_event"] = None
    files = sink_files()
    if files:
        body["sink_file"], body["sink_size"] = os.path.basename(files[0]), os.path.getsize(files[0])
        for ln, _n in tail_lines(files[0], 65536):
            try:
                body["last_event"] = json.loads(ln).get("@timestamp")
                break
            except ValueError:
                continue
    return body


# ---------------------------------------------------------------------------------------------
# Live heatmap ("Stav služeb" tab, admin only = allow_status): hosts x minutes. Closed 60 s windows come from
# features/YYYYMMDD.ndjson (raw count, anomaly score, decision); the forwarded counts come from the summary and
# pass records of out/poc-sink/ (incrementally read from a byte offset, only regex on the logfilter block).
# Open (not yet closed) minutes have raw = -1 (the scorer keeps open windows in memory) and only show what was
# forwarded so far. GET /api/v1/heatmap = snapshot, GET /api/v1/heatmap/stream = SSE (async, one thread-pool hop
# per snapshot, so the event loop never blocks); both share a 2 s in-memory cache.
# ---------------------------------------------------------------------------------------------
HM_STRIDE = 5  # per host and minute: raw, forwarded, max score, anomalous (0/1), critical forwarded
HM_RE_PASS = re.compile(rb'"decision":"(pass|summary)","reason":"(\w+)","window_id":"([^"]+)"')
HM_RE_FWD = re.compile(rb'"forwarded":(\d+)')
HM_LOCK = threading.Lock()
HM_CACHE = {}
HM_SINK = {"path": None, "off": 0, "fw": {}}
HM_STREAMS = {"n": 0}
HM_EPOCH = {}


def hm_epoch(s):
    t = HM_EPOCH.get(s)
    if t is None:
        try:
            t = int(dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp())
        except ValueError:
            t = 0
        if len(HM_EPOCH) > 20000:
            HM_EPOCH.clear()
        HM_EPOCH[s] = t
    return t


def hm_line(ln):
    i = ln.find(b'"logfilter":{')
    if i < 0:
        return
    seg = ln[i:]
    m = HM_RE_PASS.search(seg, 0, 2000)
    if not m:
        return
    kind, reason, wid = m.group(1), m.group(2), m.group(3).decode("utf-8", "replace")
    e = HM_SINK["fw"].get(wid)
    if e is None:
        e = HM_SINK["fw"][wid] = [0, 0, -1]  # pass events, critical pass events, forwarded per summary
    if kind == b"summary":
        f = HM_RE_FWD.search(seg)
        if f:
            e[2] = int(f.group(1))
    else:
        e[0] += 1
        if reason == b"critical":
            e[1] += 1


def hm_feed(path, start, skip_partial):
    """Feed the complete lines of a sink file from byte offset start; returns the offset after the last full line."""
    pos, buf, first = start, b"", skip_partial
    with open(path, "rb") as f:
        f.seek(start)
        while True:
            chunk = f.read(4 << 20)
            if not chunk:
                break
            if first:
                first = False
                j = chunk.find(b"\n")
                if j < 0:
                    pos += len(chunk)
                    continue
                pos += j + 1
                chunk = chunk[j + 1:]
            buf += chunk
            k = buf.rfind(b"\n")
            if k < 0:
                continue
            part, buf = buf[:k + 1], buf[k + 1:]
            for ln in part.split(b"\n"):
                if ln:
                    hm_line(ln)
            pos += len(part)
    return pos


def hm_sink_update(now):
    boot = CFG.get("heatmap_boot_bytes", 192 * 1024 * 1024)
    plain = [p for p in sink_files() if not p.endswith(".gz")]
    if not plain:
        return
    cur, S = plain[0], HM_SINK
    if S["path"] is None:
        size = os.path.getsize(cur)
        if size < boot and len(plain) > 1:
            prev = plain[1]
            psize = os.path.getsize(prev)
            hm_feed(prev, max(0, psize - (boot - size)), psize > boot - size)
        S["path"], S["off"] = cur, hm_feed(cur, max(0, size - boot), size > boot)
    else:
        if S["path"] != cur:  # UTC day rollover: finish the old file, then start the new one
            try:
                hm_feed(S["path"], S["off"], False)
            except OSError:
                pass
            S["path"], S["off"] = cur, 0
        if os.path.getsize(cur) < S["off"]:
            S["off"] = 0
        S["off"] = hm_feed(cur, S["off"], False)
    lim = now - 4.5 * 3600
    for wid in [w for w in S["fw"] if hm_epoch(w.split("/", 1)[0]) < lim]:
        del S["fw"][wid]


def hm_features(t0):
    """Feature records (closed windows) with window_start >= t0, newest file first, reading only the tail."""
    d = os.path.join(BASE, "features")
    names = sorted((n for n in os.listdir(d) if re.match(r"^\d{8}\.ndjson$", n)), reverse=True)[:2]
    out = []
    for n in names:
        path, size, chunk = os.path.join(d, n), 0, 4 << 20
        size = os.path.getsize(path)
        while True:
            start = max(0, size - chunk)
            with open(path, "rb") as f:
                f.seek(start)
                data = f.read()
            lines = data.split(b"\n")
            if start > 0:
                lines = lines[1:]
            recs = []
            for ln in lines:
                if ln:
                    try:
                        recs.append(json.loads(ln))
                    except ValueError:
                        continue
            oldest = min((hm_epoch(r.get("window_start", "")) for r in recs), default=0)
            if start == 0 or oldest < t0 or chunk >= (64 << 20):
                out.extend(recs)
                reached = start == 0 or oldest < t0
                break
            chunk *= 2
        if reached and oldest < t0:
            break
    return out


def hm_build(minutes, now):
    cur = int(now // 60 * 60)
    mins = [cur - 60 * (minutes - 1 - i) for i in range(minutes)]
    idx = {m: i for i, m in enumerate(mins)}
    rows, closed = {}, 0
    hm_sink_update(now)

    def row(h):
        r = rows.get(h)
        if r is None:
            r = rows[h] = [[0, 0, 0.0, 0, 0] for _ in mins]
        return r
    for rec in hm_features(mins[0]):
        st = hm_epoch(rec.get("window_start", ""))
        i = idx.get(st)
        if i is None or not rec.get("host"):
            continue
        closed = max(closed, st)
        c = row(str(rec["host"]))[i]
        c[0] += int((rec.get("features") or {}).get("count", 0))
        c[2] = max(c[2], float(rec.get("anomaly_score") or 0.0))
        if rec.get("decision") == "anomaly":
            c[3] = 1
    for wid, (p, cr, sf) in list(HM_SINK["fw"].items()):
        parts = wid.split("/", 2)
        i = idx.get(hm_epoch(parts[0])) if len(parts) == 3 else None
        if i is None:
            continue
        fwd = sf if sf >= 0 else p
        if fwd <= 0 and cr <= 0 and parts[2] not in rows:
            continue
        c = row(parts[2])[i]
        c[1] += fwd
        c[4] += cr
    for r in rows.values():
        for i, m in enumerate(mins):
            if m > closed:
                r[i][0] = -1
    ranked = []
    for h, r in rows.items():
        act = sum(max(c[0], 0) + c[1] for c in r)
        if act <= 0 and not any(c[3] for c in r):
            continue
        ranked.append((-act, h))
    ranked.sort()
    hosts = [h for _a, h in ranked[:CFG.get("heatmap_max_hosts", 48)]]
    cells = [[round(x, 2) if k % HM_STRIDE == 2 else x for c in rows[h] for k, x in enumerate(c)] for h in hosts]
    return {"ts": round(now, 3), "minutes": mins, "closed": closed, "stride": HM_STRIDE,
            "fields": ["raw", "forwarded", "score", "anomalous", "critical"], "hosts": hosts, "cells": cells}


def hm_snapshot(minutes):
    with HM_LOCK:
        now = time.time()
        c = HM_CACHE.get(minutes)
        if c and now - c[0] < CFG.get("heatmap_cache_secs", 2):
            return c[1]
        data = hm_build(minutes, now)
        HM_CACHE[minutes] = (now, data)
        for k in [k for k, v in HM_CACHE.items() if now - v[0] > 60]:
            del HM_CACHE[k]
        return data


def hm_tail(snap, n=4):
    """Only the last n minute columns (the ones that can still change) for the stream's incremental events."""
    m, s = snap["minutes"][-n:], snap["stride"]
    return {"ts": snap["ts"], "minutes": m, "closed": snap["closed"], "stride": s, "hosts": snap["hosts"],
            "cells": [r[-n * s:] for r in snap["cells"]]}


@app.get("/api/v1/heatmap")
async def heatmap(minutes: int = Query(60, ge=15, le=180), v=Depends(viewer)):
    if not v["allow_status"]:
        raise HTTPException(403, "forbidden")
    snap = await run_in_threadpool(hm_snapshot, minutes)
    return JSONResponse(snap, headers={"Cache-Control": "no-store"})


@app.get("/api/v1/heatmap/stream")
async def heatmap_stream(request: Request, minutes: int = Query(60, ge=15, le=180), v=Depends(viewer)):
    if not v["allow_status"]:
        raise HTTPException(403, "forbidden")
    if HM_STREAMS["n"] >= CFG.get("heatmap_max_streams", 8):
        raise HTTPException(429, "too many open heatmap streams")

    HM_STREAMS["n"] += 1  # counted here (no await since the check above), released when the generator ends

    async def gen():
        try:
            yield "retry: 5000\n\n"
            end, first = time.time() + CFG.get("heatmap_stream_max_secs", 1800), True
            while time.time() < end and not await request.is_disconnected():
                snap = await run_in_threadpool(hm_snapshot, minutes)
                body = snap if first else hm_tail(snap)
                yield "event: %s\ndata: %s\n\n" % ("heatmap" if first else "tail", json.dumps(body, separators=(",", ":")))
                first = False
                await asyncio.sleep(CFG.get("heatmap_interval_secs", 3))
            yield "event: bye\ndata: {}\n\n"  # EventSource reconnects after the retry delay (fresh viewer() check)
        finally:
            HM_STREAMS["n"] -= 1
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", "Connection": "keep-alive",
                                      "X-Content-Type-Options": "nosniff"})



@app.post("/api/v1/incidents/{incident_id}/backfill", status_code=202)
def backfill(incident_id: str, req: BackfillReq, request: Request, c=Depends(client)):
    if not INCIDENT_RE.match(incident_id):
        raise HTTPException(422, "incident_id must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
    t0, t1 = utc(req.from_), utc(req.to)
    q = json.loads(req.model_dump_json(by_alias=True))
    qh = query_hash(incident_id, req)
    base_audit = dict(client=c["id"], ip=c["ip"], incident=incident_id, query=q, query_hash=qh)

    def deny(code, msg):
        audit(event="backfill_denied", status=code, why=msg, **base_audit)
        raise HTTPException(code, msg)
    if t1 <= t0:
        deny(422, "'to' must be after 'from'")
    if t1 - t0 > dt.timedelta(days=CFG["max_window_days"]):
        deny(422, "window longer than %d days" % CFG["max_window_days"])
    if not 1 <= req.max_events <= CFG["max_events_hard"]:
        deny(422, "max_events must be 1..%d" % CFG["max_events_hard"])
    if not 1 <= req.rate_eps <= CFG["rate_eps_max"]:
        deny(422, "rate_eps must be 1..%d" % CFG["rate_eps_max"])
    if set(req.output) - {"syslog", "ndjson"}:
        deny(422, "output must be syslog and/or ndjson")
    if req.filter.regex:
        try:
            compile_filter_regex(req.filter.regex)
        except Exception as e:
            deny(422, "bad regex: %s" % e)
    if req.filter.severity_min and req.filter.severity_min.lower() not in SEV:
        deny(422, "unknown severity_min")
    preview_job = None
    if not req.dry_run:
        if "send" not in c["scopes"]:
            deny(403, "token has no 'send' scope")
        if not req.confirm:
            deny(409, "live run needs confirm=true")
        with LOCK:
            prev = [j for j in JOBS.values() if j["query_hash"] == qh and j["status"] == "done"]
        preview_job = next((j for j in prev if j["dry_run"]), None)
        if t1 - t0 > dt.timedelta(hours=CFG["preview_required_hours"]) and not preview_job:
            deny(409, "window > %d h: run the same query with dry_run=true first" % CFG["preview_required_hours"])
        if any(not j["dry_run"] for j in prev) and not req.force:
            deny(409, "same live query already done (query_hash %s); use force=true to repeat" % qh)
    elif "preview" not in c["scopes"]:
        deny(403, "token has no 'preview' scope")
    job_id = uuid.uuid4().hex[:12]
    job = {"job_id": job_id, "incident_id": incident_id, "client": c["id"], "tenant": c.get("tenant"),
           "dry_run": req.dry_run, "query": q,
           "query_hash": qh, "status": "queued", "created": utcnow().isoformat(), "matched": 0, "sent": 0,
           "preview_job": preview_job["job_id"] if preview_job else None, "_req": req}
    if preview_job:
        job["expected_total"] = preview_job.get("matched")
    with LOCK:
        JOBS[job_id] = job
    save_job(job)
    JOBQ.put(job)
    audit(event="backfill_queued", job_id=job_id, dry_run=req.dry_run, **base_audit)
    return {"job_id": job_id, "status": "queued", "dry_run": req.dry_run, "query_hash": qh}


def job_visible(job, c):
    if not job:
        return False
    if c.get("admin"):
        return True
    if job.get("client") == c.get("id"):
        return True
    if job.get("tenant") and job.get("tenant") == c.get("tenant"):
        return True
    return False


@app.get("/api/v1/jobs/{job_id}")
def get_job(job_id: str, c=Depends(client)):
    job = JOBS.get(job_id)
    if not job or not job_visible(job, c):
        raise HTTPException(404, "no such job")
    return {k: v for k, v in job.items() if not k.startswith("_")}


@app.delete("/api/v1/jobs/{job_id}")
def cancel_job(job_id: str, c=Depends(client)):
    job = JOBS.get(job_id)
    if not job or not job_visible(job, c):
        raise HTTPException(404, "no such job")
    if "send" not in c["scopes"] and job["client"] != c["id"] and not c.get("admin"):
        raise HTTPException(403, "not your job")
    job["_cancel"] = True
    p = job.get("_proc")
    if p:
        try:
            p.kill()
        except OSError:
            pass
    audit(event="job_cancel", job_id=job_id, client=c["id"], ip=c["ip"])
    return {"job_id": job_id, "status": "cancelling" if job["status"] in ("scanning", "sending", "queued") else job["status"]}


@app.get("/api/v1/incidents/{incident_id}")
def incident(incident_id: str, c=Depends(client)):
    if not INCIDENT_RE.match(incident_id):
        raise HTTPException(422, "bad incident_id")
    jobs = [{k: v for k, v in j.items() if not k.startswith("_") and k not in ("samples",)}
            for j in JOBS.values() if j["incident_id"] == incident_id and job_visible(j, c)]
    rd = os.path.join(BASE, "out/ready/incidents")
    outs = []
    if jobs and os.path.isdir(rd):
        outs = sorted(f for f in os.listdir(rd) if f.startswith(incident_id + "_"))
    if not jobs and not c.get("admin"):
        raise HTTPException(404, "no such incident")
    return {"incident_id": incident_id, "jobs": jobs, "outputs": outs}


def load_jobs():
    d = os.path.join(BASE, "state/jobs")
    if not os.path.isdir(d):
        return
    for fn in os.listdir(d):
        if fn.endswith(".json"):
            try:
                with open(os.path.join(d, fn)) as f:
                    j = json.load(f)
                if j.get("status") in ("queued", "scanning", "sending"):
                    j["status"] = "failed"
                    j["error"] = "api restarted"
                JOBS[j["job_id"]] = j
            except (OSError, ValueError, KeyError):
                pass


if __name__ == "__main__":
    warn_secret_perms(CFG.get("tokens"), "api_tokens.json")
    warn_secret_perms(CFG.get("tls_key"), "tls_key")
    warn_secret_perms(CFG.get("archive_ssh_key"), "archive_ssh_key")
    load_jobs()
    threading.Thread(target=worker, daemon=True).start()
    ssl_kw = {}
    if tls_configured():
        if not warn_secret_perms(CFG["tls_key"], "tls_key"):
            raise SystemExit("refusing to start: TLS private key is world-readable")
        ssl_kw = {"ssl_certfile": CFG["tls_cert"], "ssl_keyfile": CFG["tls_key"]}
    uvicorn.run(app, host=CFG["listen"], port=CFG["port"], **ssl_kw,
                log_level="info", access_log=False, proxy_headers=False, server_header=False)
