"""LF-04: user-supplied backfill regex cannot stall the worker."""
import time

from logfilter.api import Filter, Matcher
import datetime as dt


def test_pathological_regex_returns_quickly():
    flt = Filter(regex=r"(a+)+$")
    t0 = dt.datetime(2026, 12, 19, 11, 0, tzinfo=dt.timezone.utc)
    t1 = dt.datetime(2026, 12, 19, 13, 0, tzinfo=dt.timezone.utc)
    m = Matcher(flt, t0, t1)
    line = "2026-12-19T12:00:00Z host " + ("a" * 28) + "!"
    start = time.monotonic()
    result = m.match(line)
    elapsed = time.monotonic() - start
    assert elapsed < 1.0, "regex match stalled for %.3fs" % elapsed
    assert result is None


def test_normal_regex_still_matches():
    flt = Filter(regex=r"Failed password")
    t0 = dt.datetime(2026, 12, 19, 11, 0, tzinfo=dt.timezone.utc)
    t1 = dt.datetime(2026, 12, 19, 13, 0, tzinfo=dt.timezone.utc)
    m = Matcher(flt, t0, t1)
    line = "2026-12-19T12:00:00Z fw-edge-01 Failed password for invalid user"
    assert m.match(line) is not None


def test_backfill_job_timeout_configured(api_mod):
    assert float(api_mod.CFG.get("backfill_job_timeout_secs", 0)) > 0
    src = (api_mod.__file__)
    text = open(src).read()
    assert "backfill_job_timeout_secs" in text
    assert "compile_filter_regex" in text
