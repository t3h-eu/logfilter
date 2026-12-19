#!/usr/bin/env python3
"""logfilter-scorer - dynamic "video baseline" EWMA z-score anomaly scorer for LogFilter.

Vector POSTs JSON arrays of normalized events to http://127.0.0.1:9600/ingest.
Events are grouped into 60 s tumbling windows (processing time) per (log.source, host.name).
Each closed window is turned into a feature vector (event count, per-template counts, unique
src/dst IPs and ports) and compared against an online EWMA baseline (mean/variance per key and
per template). Score = max |z|; after a warm-up the window is anomalous when score >= threshold.

Routing (shadow mode, nothing is deleted - your central archive keeps 100% of raw logs):
  * critical / allowlisted events  -> forwarded immediately          (reason critical|allowlist)
  * anomalous window               -> its events (all, or only the anomalous templates)
                                       are forwarded                   (reason anomaly)
  * every window                   -> one summary record              (reason summary)
  * everything else                -> counted as dropped (would_drop)
Forwarded records go to the PoC sink out/poc-sink/YYYYMMDD.ndjson, the hourly SIEM spool
out/spool/ (handed off to out/ready/ by logfilter-handoff) and as RFC 5424 syslog to the local
test receiver 127.0.0.1:1514. Window features -> features/YYYYMMDD.ndjson, counters ->
state/counters.json, baseline -> models/baseline.json.
"""
import collections, datetime as dt, json, math, os, re, signal, socket, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODEL_VERSION = "ewma-zscore-v1"
DEFAULTS = {
    "listen": "127.0.0.1", "port": 9600, "base": "/srv/logfilter",
    "window_secs": 60, "grace_secs": 3,
    "warmup_windows": 10, "alpha": 0.1, "alpha_anomalous": 0.02,
    "z_threshold": 4.0, "template_min_count": 20, "new_template_min_count": 5,
    "max_buffer_per_window": 50000, "max_forward_per_window": 20000,
    "silence_keys_hours": 24, "max_templates_per_key": 500,
    "max_ingest_bytes": 16 * 1024 * 1024, "max_baseline_keys": 4096,
    "syslog_target": ["127.0.0.1", 1514], "spool": True, "spool_prefix": "logfilter", "sd_id": "logfilter@32473",
    "critical_severities": ["emerg", "emergency", "alert", "crit", "critical", "err", "error"],
    "allow_fg_types": ["utm"], "allow_fg_subtypes": ["vpn", "system", "ha"],
    "allow_appnames": ["audit"],
    "allow_fg_ignore_actions": ["pass", "passthrough", "accept", "info", "close", "allow"],
    "allow_regex": [r"sshd\[\d+\]: (Accepted|Failed|Invalid user)"],
}
SEVNUM = {"emerg": 0, "emergency": 0, "alert": 1, "crit": 2, "critical": 2, "err": 3, "error": 3,
          "warning": 4, "warn": 4, "notice": 5, "info": 6, "information": 6, "debug": 7}


def load_cfg():
    cfg = dict(DEFAULTS)
    path = os.environ.get("LOGFILTER_SCORER_CONFIG", "/etc/logfilter/scorer.json")
    if os.path.exists(path):
        with open(path) as f:
            cfg.update(json.load(f))
    if os.environ.get("LOGFILTER_BASE"):
        cfg["base"] = os.environ["LOGFILTER_BASE"]
    if os.environ.get("LOGFILTER_SCORER_LISTEN"):
        cfg["listen"] = os.environ["LOGFILTER_SCORER_LISTEN"]
    if os.environ.get("LOGFILTER_SCORER_PORT"):
        cfg["port"] = int(os.environ["LOGFILTER_SCORER_PORT"])
    if "LOGFILTER_SYSLOG_HOST" in os.environ:
        h = os.environ["LOGFILTER_SYSLOG_HOST"].strip()
        cfg["syslog_target"] = [h, int(os.environ.get("LOGFILTER_SYSLOG_PORT", "1514"))] if h else None
    if os.environ.get("LOGFILTER_SPOOL_PREFIX"):
        cfg["spool_prefix"] = os.environ["LOGFILTER_SPOOL_PREFIX"]
    if os.environ.get("LOGFILTER_SD_ID"):
        cfg["sd_id"] = os.environ["LOGFILTER_SD_ID"]
    return cfg


CFG = load_cfg()
BASE = CFG["base"]
ALLOW_RE = [re.compile(r) for r in CFG["allow_regex"]]
LOCK = threading.RLock()
STOP = threading.Event()


def utcnow():
    return dt.datetime.now(dt.timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.%fZ") if isinstance(t, dt.datetime) else \
        dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def atomic_json(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, separators=(",", ":"))
    os.replace(tmp, path)


def append_lines(path, records):
    if not records:
        return
    os.makedirs(os.path.dirname(path), exist_ok=True)
    data = "".join(json.dumps(r, separators=(",", ":"), ensure_ascii=False) + "\n" for r in records)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o640)
    try:
        os.write(fd, data.encode())  # one write() per batch -> whole lines, safe next to logfilter-api
    finally:
        os.close(fd)


_CTRL = re.compile(r"[\x00-\x1f\x7f]")


def sanitize_syslog_text(v):
    """Strip CR/LF and other control characters so RFC 5424 records cannot be split or injected."""
    return _CTRL.sub(" ", str(v if v is not None else ""))


def g(ev, *path, default=None):
    for p in path:
        if not isinstance(ev, dict):
            return default
        ev = ev.get(p)
    return default if ev is None else ev


# ---------------------------------------------------------------- syslog (RFC 5424) to local sink
class Syslog:
    def __init__(self, host, port):
        self.addr = (host, port)
        self.sock = None
        self.errors = 0

    @staticmethod
    def sd(v):
        s = sanitize_syslog_text(v)
        return s.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")

    def send(self, lines):
        if not lines or not self.addr[0]:
            return
        data = "".join(lines).encode("utf-8", "replace")
        for _ in range(2):
            try:
                if self.sock is None:
                    self.sock = socket.create_connection(self.addr, timeout=3)
                self.sock.sendall(data)
                return
            except OSError:
                self.errors += 1
                try:
                    self.sock and self.sock.close()
                except OSError:
                    pass
                self.sock = None

    def fmt(self, rec, msgid):
        lf = rec.get("logfilter", {})
        sev = SEVNUM.get(str(g(rec, "event", "severity", default="info")).lower(), 6)
        pri = 20 * 8 + sev  # facility local4
        sd = ('[' + CFG.get("sd_id", "logfilter@32473") + ' score="%s" window="%s" decision="%s" reason="%s" tpl="%s"]') % tuple(
            self.sd(x) for x in (lf.get("anomaly_score", ""), lf.get("window_id", ""), lf.get("decision", ""),
                                 lf.get("reason", ""), lf.get("template_id", "")))
        host = re.sub(r"[^!-~]", "_", str(g(rec, "host", "name", default="-")))[:255] or "-"
        msg = rec.get("message", "") if msgid != "summary" else json.dumps(lf.get("features", {}), separators=(",", ":"))
        msg = sanitize_syslog_text(msg)
        ts = sanitize_syslog_text(rec.get("@timestamp") or iso(utcnow()))
        msgid = sanitize_syslog_text(msgid) or "-"
        return "<%d>1 %s %s logfilter - %s %s %s\n" % (pri, ts, host, msgid, sd, msg)


# ---------------------------------------------------------------- counters
class Counters:
    KEYS = ("raw_events", "forwarded_events", "dropped_events", "summary_records", "critical_events",
            "anomalous_windows", "normal_windows", "warmup_windows", "silent_windows", "overflow_events")

    def __init__(self, path):
        self.path = path
        self.data = {"since": iso(utcnow()), "total": {k: 0 for k in self.KEYS}, "hourly": {}, "by_source": {}}
        if os.path.exists(path):
            try:
                with open(path) as f:
                    old = json.load(f)
                self.data.update(old)
                for k in self.KEYS:
                    self.data["total"].setdefault(k, 0)
            except (OSError, ValueError):
                pass

    def add(self, key, n=1, source=None):
        if not n:
            return
        hour = utcnow().strftime("%Y-%m-%dT%H")
        self.data["total"][key] = self.data["total"].get(key, 0) + n
        h = self.data["hourly"].setdefault(hour, {})
        h[key] = h.get(key, 0) + n
        if source is not None:
            s = self.data["by_source"].setdefault(source, {})
            s[key] = s.get(key, 0) + n
            hs = h.setdefault("by_source", {}).setdefault(source, {})
            hs[key] = hs.get(key, 0) + n

    def save(self, extra):
        cutoff = (utcnow() - dt.timedelta(days=90)).strftime("%Y-%m-%dT%H")
        self.data["hourly"] = {k: v for k, v in self.data["hourly"].items() if k >= cutoff}
        self.data["updated"] = iso(utcnow())
        self.data["model_version"] = MODEL_VERSION
        self.data.update(extra)
        atomic_json(self.path, self.data)


# ---------------------------------------------------------------- baseline
def ewma(stat, x, alpha):
    """stat = [mean, var]; returns z of x before the update, then updates in place."""
    m, v = stat
    sd = max(math.sqrt(max(v, 0.0)), math.sqrt(max(m, 0.0)), 1.0)
    z = (x - m) / sd
    d = x - m
    inc = alpha * d
    stat[0] = m + inc
    stat[1] = (1 - alpha) * (v + d * inc)
    return z


class Window:
    __slots__ = ("start", "source", "host", "count", "tpl", "tpl_text", "sev", "action", "subtype",
                 "srcip", "dstip", "dstport", "events", "overflow")

    def __init__(self, start, source, host):
        self.start, self.source, self.host = start, source, host
        self.count = 0
        self.tpl = collections.Counter()
        self.tpl_text = {}
        self.sev = collections.Counter()
        self.action = collections.Counter()
        self.subtype = collections.Counter()
        self.srcip, self.dstip, self.dstport = set(), set(), set()
        self.events = []
        self.overflow = 0


class Scorer:
    def __init__(self):
        for d in ("out/poc-sink/syslog", "out/spool", "features", "state", "models"):
            os.makedirs(os.path.join(BASE, d), exist_ok=True)
        self.counters = Counters(os.path.join(BASE, "state/counters.json"))
        self.model_path = os.path.join(BASE, "models/baseline.json")
        self.baseline = {}
        if os.path.exists(self.model_path):
            try:
                with open(self.model_path) as f:
                    self.baseline = json.load(f).get("keys", {})
            except (OSError, ValueError):
                self.baseline = {}
        self.windows = {}
        self.key_lru = collections.OrderedDict()
        for bkey, meta in self.baseline.items():
            src, _, host = bkey.partition("|")
            self.key_lru[(src, host)] = meta.get("last_seen", 0)
        self._evict_keys()
        self.syslog = Syslog(*(CFG["syslog_target"] or (None, 0)))
        self.last_window = None

    def _evict_keys(self):
        cap = int(CFG.get("max_baseline_keys", 4096))
        while len(self.key_lru) > cap:
            (src, host), _ = self.key_lru.popitem(last=False)
            self.baseline.pop("%s|%s" % (src, host), None)
            for wk in [k for k in self.windows if k[1] == src and k[2] == host]:
                self.windows.pop(wk, None)

    def touch_key(self, source, host):
        k = (source, host)
        if k in self.key_lru:
            self.key_lru.move_to_end(k)
        else:
            self.key_lru[k] = time.time()
            self._evict_keys()

    # ------------------------------------------------------------ ingest
    def classify(self, ev):
        sev = str(g(ev, "event", "severity", default="")).lower()
        if sev in CFG["critical_severities"]:
            return "critical"
        fg = ev.get("fg") or {}
        if fg.get("type") in CFG["allow_fg_types"] and fg.get("action") not in CFG["allow_fg_ignore_actions"]:
            return "allowlist"
        if fg.get("subtype") in CFG["allow_fg_subtypes"]:
            return "allowlist"
        app = str(g(ev, "log", "syslog", "appname", default=""))
        if app in CFG["allow_appnames"]:
            return "allowlist"
        msg = str(ev.get("message", ""))
        if any(r.search(msg) for r in ALLOW_RE):
            return "allowlist"
        return None

    def ingest(self, events):
        now = time.time()
        ws = CFG["window_secs"]
        start = int(now // ws * ws)
        out = []
        with LOCK:
            for ev in events:
                if not isinstance(ev, dict):
                    continue
                source = str(g(ev, "log", "source", default="unknown"))
                host = str(g(ev, "host", "name", default="unknown"))
                self.touch_key(source, host)
                key = (start, source, host)
                w = self.windows.get(key)
                if w is None:
                    w = self.windows[key] = Window(start, source, host)
                w.count += 1
                tid = str(g(ev, "logfilter", "template_id", default="-"))
                w.tpl[tid] += 1
                if tid not in w.tpl_text:
                    w.tpl_text[tid] = str(g(ev, "logfilter", "template", default=""))[:200]
                w.sev[str(g(ev, "event", "severity", default="-"))] += 1
                fg = ev.get("fg") or {}
                if fg:
                    w.action[str(fg.get("action", "-"))] += 1
                    w.subtype["%s/%s" % (fg.get("type", "-"), fg.get("subtype", "-"))] += 1
                    for attr, fld in ((w.srcip, "srcip"), (w.dstip, "dstip"), (w.dstport, "dstport")):
                        v = fg.get(fld)
                        if v is not None and len(attr) < 20000:
                            attr.add(v)
                self.counters.add("raw_events", 1, source)
                reason = self.classify(ev)
                wid = "%s/%s/%s" % (iso(start), source, host)
                if reason:
                    rec = self.decorate(ev, reason, wid, None)
                    out.append(rec)
                    self.counters.add("forwarded_events", 1, source)
                    if reason == "critical":
                        self.counters.add("critical_events", 1, source)
                    ev["_fwd"] = True
                if len(w.events) < CFG["max_buffer_per_window"]:
                    w.events.append(ev)
                else:
                    w.overflow += 1
            self.emit(out)

    def decorate(self, ev, reason, wid, score):
        rec = {k: v for k, v in ev.items() if not k.startswith("_")}
        lf = dict(rec.get("logfilter") or {})
        lf.update({"decision": "pass", "reason": reason, "window_id": wid, "model_version": MODEL_VERSION,
                   "forwarded_at": iso(utcnow())})
        if score is not None:
            lf["anomaly_score"] = round(score, 3)
        rec["logfilter"] = lf
        return rec

    def emit(self, records):
        if not records:
            return
        now = utcnow()
        append_lines(os.path.join(BASE, "out/poc-sink", now.strftime("%Y%m%d") + ".ndjson"), records)
        if CFG["spool"]:
            append_lines(os.path.join(BASE, "out/spool", now.strftime(CFG.get("spool_prefix", "logfilter") + "-%Y%m%dT%H.ndjson")), records)
        lines = []
        for r in records:
            lf = r.get("logfilter", {})
            msgid = {"summary": "summary", "anomaly": "anomaly"}.get(lf.get("reason"), "pass")
            lines.append(self.syslog.fmt(r, msgid))
        self.syslog.send(lines)

    # ------------------------------------------------------------ windows
    def close_due(self, final=False):
        ws = CFG["window_secs"]
        now = time.time()
        with LOCK:
            due = [k for k in self.windows if final or k[0] + ws + CFG["grace_secs"] <= now]
            closed_starts = set(k[0] for k in due)
            for k in sorted(due):
                self.close(self.windows.pop(k))
            # silence detection: known, warmed-up keys without a single event in a closed window
            for start in sorted(closed_starts):
                active = {(k[1], k[2]) for k in due if k[0] == start}
                for bkey, b in self.baseline.items():
                    src, host = bkey.split("|", 1)
                    if (src, host) in active or b.get("n", 0) < CFG["warmup_windows"]:
                        continue
                    if now - b.get("last_seen", 0) > CFG["silence_keys_hours"] * 3600:
                        continue
                    if b.get("last_window", 0) >= start:
                        continue
                    self.close(Window(start, src, host), silent=True)
            if due:
                self.save_state()

    def close(self, w, silent=False):
        a_norm, a_anom = CFG["alpha"], CFG["alpha_anomalous"]
        bkey = "%s|%s" % (w.source, w.host)
        self.touch_key(w.source, w.host)
        b = self.baseline.setdefault(bkey, {"n": 0, "count": [0.0, 0.0], "srcip": [0.0, 0.0],
                                            "dstip": [0.0, 0.0], "dstport": [0.0, 0.0], "tpl": {}})
        warm = b["n"] >= CFG["warmup_windows"]
        feats = {"count": w.count, "uniq_srcip": len(w.srcip), "uniq_dstip": len(w.dstip),
                 "uniq_dstport": len(w.dstport), "templates": len(w.tpl)}
        # z-scores against the baseline *before* updating it (computed on a copy)
        reasons, tpl_anom = [], set()
        snap = json.loads(json.dumps({k: b[k] for k in ("count", "srcip", "dstip", "dstport")}))
        zs = {"count": ewma(snap["count"], w.count, 0), "uniq_srcip": ewma(snap["srcip"], len(w.srcip), 0),
              "uniq_dstip": ewma(snap["dstip"], len(w.dstip), 0), "uniq_dstport": ewma(snap["dstport"], len(w.dstport), 0)}
        score = 0.0
        for name, z in zs.items():
            if abs(z) > score:
                score = abs(z)
            if warm and abs(z) >= CFG["z_threshold"]:
                reasons.append("%s z=%.1f" % (name, z))
        tz = {}
        for tid in set(w.tpl) | set(b["tpl"]):
            c = w.tpl.get(tid, 0)
            st = b["tpl"].get(tid)
            if st is None:
                z = float(c) if (warm and c >= CFG["new_template_min_count"]) else 0.0
                if warm and c >= CFG["new_template_min_count"]:
                    reasons.append("new template %s (%d)" % (tid, c))
                    tpl_anom.add(tid)
            else:
                m, v = st
                sd = max(math.sqrt(max(v, 0.0)), math.sqrt(max(m, 0.0)), 1.0)
                z = (c - m) / sd
                big = max(c, m) >= CFG["template_min_count"]
                if warm and big and abs(z) >= CFG["z_threshold"]:
                    reasons.append("template %s z=%.1f" % (tid, z))
                    if z > 0:
                        tpl_anom.add(tid)
            tz[tid] = z
            score = max(score, abs(z) if (st is not None or warm) else 0.0)
        anomalous = warm and bool(reasons)
        decision = "warmup" if not warm else ("anomaly" if anomalous else "normal")
        # update baseline (slowly while anomalous so a lasting change becomes the new normal)
        alpha = a_anom if anomalous else a_norm
        if b["n"] == 0:
            b["count"] = [float(w.count), float(w.count)]
            b["srcip"], b["dstip"], b["dstport"] = ([float(x), float(x)] for x in (len(w.srcip), len(w.dstip), len(w.dstport)))
            b["tpl"] = {t: [float(c), float(c)] for t, c in w.tpl.items()}
        else:
            ewma(b["count"], w.count, alpha)
            ewma(b["srcip"], len(w.srcip), alpha)
            ewma(b["dstip"], len(w.dstip), alpha)
            ewma(b["dstport"], len(w.dstport), alpha)
            for tid in set(w.tpl) | set(b["tpl"]):
                st = b["tpl"].setdefault(tid, [0.0, 0.0])
                ewma(st, w.tpl.get(tid, 0), alpha)
            if len(b["tpl"]) > CFG["max_templates_per_key"]:
                keep = sorted(b["tpl"].items(), key=lambda kv: -kv[1][0])[:CFG["max_templates_per_key"]]
                b["tpl"] = dict(keep)
        b["n"] += 1
        b["last_window"] = w.start
        if not silent:
            b["last_seen"] = time.time()
        b.setdefault("tpl_text", {}).update({t: x for t, x in w.tpl_text.items() if t in b["tpl"]})
        b["tpl_text"] = {t: x for t, x in b["tpl_text"].items() if t in b["tpl"]}

        wid = "%s/%s/%s" % (iso(w.start), w.source, w.host)
        out, fwd = [], 0
        if anomalous:
            count_level = any(r.split()[0] in zs for r in reasons)
            for ev in w.events:
                if ev.get("_fwd"):
                    continue
                if not count_level and str(g(ev, "logfilter", "template_id", default="-")) not in tpl_anom:
                    continue
                if fwd >= CFG["max_forward_per_window"]:
                    break
                out.append(self.decorate(ev, "anomaly", wid, score))
                fwd += 1
        already = sum(1 for ev in w.events if ev.get("_fwd"))
        dropped = w.count - fwd - already
        top = [{"template_id": t, "count": c, "z": round(tz.get(t, 0.0), 2), "template": w.tpl_text.get(t, "")}
               for t, c in w.tpl.most_common(5)]
        features = dict(feats, severity=dict(w.sev), action=dict(w.action.most_common(10)),
                        subtype=dict(w.subtype.most_common(10)), top_templates=top,
                        z={k: round(v, 2) for k, v in zs.items()})
        summary = {"@timestamp": iso(w.start + CFG["window_secs"]), "host": {"name": w.host},
                   "log": {"source": w.source}, "event": {"severity": "info"},
                   "message": "logfilter window %s %s: %d events, %s, score %.2f" % (wid, decision, w.count,
                                                                                   "; ".join(reasons) or "no anomaly", score),
                   "logfilter": {"decision": "summary", "reason": "summary", "window_id": wid,
                                 "window_start": iso(w.start), "window_secs": CFG["window_secs"],
                                 "anomalous": anomalous, "window_decision": decision,
                                 "anomaly_score": round(score, 3), "reasons": reasons, "features": features,
                                 "forwarded": fwd + already, "would_drop": dropped, "overflow": w.overflow,
                                 "model_version": MODEL_VERSION, "forwarded_at": iso(utcnow()),
                                 "baseline_windows": b["n"]}}
        out.append(summary)
        self.emit(out)
        append_lines(os.path.join(BASE, "features", utcnow().strftime("%Y%m%d") + ".ndjson"),
                     [{"window_id": wid, "window_start": iso(w.start), "source": w.source, "host": w.host,
                       "decision": decision, "anomaly_score": round(score, 3), "reasons": reasons,
                       "features": features, "baseline": {"n": b["n"], "count_mean": round(b["count"][0], 2),
                                                          "count_sd": round(math.sqrt(max(b["count"][1], 0)), 2)}}])
        c = self.counters
        c.add("forwarded_events", fwd, w.source)
        c.add("dropped_events", max(dropped, 0), w.source)
        c.add("overflow_events", w.overflow, w.source)
        c.add("summary_records", 1, w.source)
        c.add({"warmup": "warmup_windows", "anomaly": "anomalous_windows", "normal": "normal_windows"}[decision], 1, w.source)
        if silent:
            c.add("silent_windows", 1, w.source)
        self.last_window = {"window_id": wid, "decision": decision, "score": round(score, 2), "count": w.count}

    def save_state(self):
        atomic_json(self.model_path, {"model_version": MODEL_VERSION, "updated": iso(utcnow()), "keys": self.baseline})
        self.counters.save({"open_windows": len(self.windows), "syslog_errors": self.syslog.errors,
                            "last_window": self.last_window, "baseline_keys": len(self.baseline)})

    def status(self):
        with LOCK:
            return {"model_version": MODEL_VERSION, "total": self.counters.data["total"],
                    "open_windows": len(self.windows), "baseline_keys": {k: v["n"] for k, v in self.baseline.items()},
                    "last_window": self.last_window, "syslog_errors": self.syslog.errors}


SCORER = None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/ingest":
            return self.reply(404, {"error": "not found"})
        try:
            n = int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            return self.reply(400, {"error": "bad content-length"})
        cap = int(CFG.get("max_ingest_bytes", 16 * 1024 * 1024))
        if n < 0 or n > cap:
            return self.reply(413, {"error": "payload too large"})
        raw = self.rfile.read(n)
        try:
            data = json.loads(raw)
        except ValueError:
            return self.reply(400, {"error": "bad json"})
        if isinstance(data, dict):
            data = [data]
        SCORER.ingest(data)
        self.reply(200, {"accepted": len(data)})

    def do_GET(self):
        if self.path in ("/status", "/health"):
            return self.reply(200, SCORER.status())
        self.reply(404, {"error": "not found"})


def ticker():
    while not STOP.wait(2):
        try:
            SCORER.close_due()
        except Exception as e:  # keep running, log to journal
            print("close_due error: %r" % e, file=sys.stderr, flush=True)


def main():
    global SCORER
    SCORER = Scorer()
    srv = ThreadingHTTPServer((CFG["listen"], CFG["port"]), Handler)
    srv.daemon_threads = True
    t = threading.Thread(target=ticker, daemon=True)
    t.start()

    def stop(*_):
        STOP.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print("logfilter-scorer %s listening on %s:%d" % (MODEL_VERSION, CFG["listen"], CFG["port"]), flush=True)
    srv.serve_forever()
    # open (partial) windows are not scored on shutdown - a partial count would skew the baseline
    with LOCK:
        SCORER.save_state()


if __name__ == "__main__":
    main()
