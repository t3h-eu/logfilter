"""LF-05: scorer/backfill log sanitization, ingest body cap, and key cardinality LRU."""
import json
import threading
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer

import logfilter.api as api
import logfilter.scorer as scorer


def test_syslog_fmt_strips_crlf_and_controls():
    s = scorer.Syslog(None, 0)
    rec = {
        "@timestamp": "2026-12-19T12:00:00Z\nINJECT",
        "host": {"name": "fw-edge-01\r\nbad"},
        "event": {"severity": "err"},
        "message": "hello\nworld\r\ninjected\x00tail",
        "logfilter": {"anomaly_score": "1\n2", "window_id": "w\rid", "decision": "pass",
                      "reason": "critical", "template_id": "t"},
    }
    line = s.fmt(rec, "pass")
    assert line.endswith("\n")
    assert line.count("\n") == 1
    assert "\r" not in line
    assert "\x00" not in line
    assert "INJECT" in line  # sanitized onto the same record, not a new syslog line
    body = line[:-1]
    assert "\n" not in body


def test_backfill_syslog_strips_crlf_and_controls_in_msg_and_host():
    line = api.format_backfill_syslog(
        20 * 8 + 3,
        "2026-12-19T12:00:00.000000Z\nINJECT-TS",
        "fw-edge-01\r\nbad\x00host\x7f",
        "INC-1\nspoof",
        "job\rid",
        1,
        "3\n4",
        "raw\nfile.log",
        "hello\nworld\r\ninjected\x00tail\x1f\x7f",
    )
    assert line.endswith("\n")
    assert line.count("\n") == 1
    assert "\r" not in line
    assert "\x00" not in line
    assert "\x1f" not in line
    assert "\x7f" not in line
    body = line[:-1]
    assert "\n" not in body
    assert "INJECT-TS" in body
    assert "fw-edge-01" in body
    assert "hello world" in body
    # HOSTNAME sits immediately before APP-NAME and must stay a single printable field
    hostname = body.split(" logfilter-backfill ", 1)[0].rsplit(" ", 1)[1]
    assert hostname == "fw-edge-01__bad_host_"
    assert " " not in hostname
    assert all(33 <= ord(ch) <= 126 for ch in hostname)


def test_ingest_rejects_oversized_body():
    scorer.SCORER = scorer.Scorer()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), scorer.Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        host, port = srv.server_address
        conn = HTTPConnection(host, port, timeout=5)
        cap = int(scorer.CFG.get("max_ingest_bytes", 16 * 1024 * 1024))
        conn.putrequest("POST", "/ingest")
        conn.putheader("Content-Length", str(cap + 1))
        conn.endheaders()
        resp = conn.getresponse()
        assert resp.status == 413
        payload = json.loads(resp.read())
        assert payload["error"] == "payload too large"
    finally:
        srv.shutdown()
        srv.server_close()


def test_ingest_accepts_small_batch():
    scorer.SCORER = scorer.Scorer()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), scorer.Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        host, port = srv.server_address
        conn = HTTPConnection(host, port, timeout=5)
        body = json.dumps([{
            "@timestamp": "2026-12-19T12:00:00Z",
            "host": {"name": "fw-edge-01"},
            "log": {"source": "syslog"},
            "event": {"severity": "err"},
            "message": "Failed password",
        }]).encode()
        conn.request("POST", "/ingest", body=body, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        assert resp.status == 200
        assert json.loads(resp.read())["accepted"] == 1
    finally:
        srv.shutdown()
        srv.server_close()


def test_baseline_key_lru_evicts():
    scorer.CFG["max_baseline_keys"] = 3
    s = scorer.Scorer()
    s.baseline.clear()
    s.key_lru.clear()
    s.windows.clear()
    for i in range(6):
        s.touch_key("syslog", "host-%d" % i)
        s.baseline["syslog|host-%d" % i] = {"n": 1, "last_seen": i}
    assert len(s.key_lru) == 3
    assert ("syslog", "host-0") not in s.key_lru
    assert ("syslog", "host-5") in s.key_lru
    assert "syslog|host-0" not in s.baseline
