"""v0.5.0 issue #14: bounded, private, route-specific log aggregation."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from repocache.core import Settings, _metrics_repo_prefix, metrics


NOW = datetime(2026, 10, 18, 0, 0, tzinfo=timezone.utc)


def _write(tmp_path, rows):
    path = tmp_path / "metrics.jsonl"
    path.write_text("\n".join(json.dumps(row) for row in rows) + "\n", encoding="utf-8")
    return Settings(metrics_log=path)


def _record(path=None, *, cache="HIT", when="2026-10-17T23:00:00Z", **extra):
    record = {"time_iso8601": when, "status": 200,
              "upstream_cache_status": cache, "body_bytes_sent": 123}
    if path is not None:
        record["request_uri"] = path
    record.update(extra)
    return record


def test_repo_filter_matches_only_anchored_prefix_without_query_string(tmp_path):
    settings = _write(tmp_path, [
        _record("/debian/pool/a.deb"),
        _record("/debian/pool/b.deb?next=/other/&auth=secret", cache="MISS"),
        _record("/else/debian/pool/c.deb"),
        _record("/debianish/pool/d.deb"),
        _record("/other/pkg?target=/debian/pool/e.deb"),
        _record("/debian%2fother/pkg"),
        _record("/debian/../other/pkg"),
    ])
    result = metrics(settings, hours=24, repo="/debian/", now=NOW)
    assert result["requests"] == 2
    assert result["hit"] == 1
    assert result["miss"] == 1
    assert result["hit_rate"] == 50.0
    assert result["bytes_sent"] == 246
    assert result["coverage"] == "sampled"


def test_route_label_log_format_needs_no_request_uri(tmp_path):
    settings = _write(tmp_path, [
        _record(repocache_repository="/debian/", cache="BYPASS"),
        _record(repocache_repository="/almalinux/"),
        _record("/other/?repo=/debian/", repocache_repository="/other/"),
    ])
    result = metrics(settings, repo="debian", hours=24, now=NOW)
    assert result["requests"] == 1
    assert result["hit"] == 0
    assert result["bypass"] == 1
    assert result["hit_rate"] == 0.0
    assert result["errors_5xx"] == 0


@pytest.mark.parametrize("value", ["", "/", "foo//bar", "../debian", "/foo/../debian/",
                                   "/foo?token=yes/", "/foo\\bar/", "debian:stable"])
def test_invalid_route_filters_return_no_metrics(tmp_path, value):
    result = metrics(_write(tmp_path, [_record("/debian/a")]), repo=value, now=NOW)
    assert result["available"] is False
    assert result["coverage"] == "unavailable"
    assert "Invalid repository" in result["detail"]
    for key in ("requests", "hit", "miss", "bypass", "errors_5xx"):
        assert result[key] is None


def test_future_records_are_not_counted(tmp_path):
    settings = _write(tmp_path, [_record("/debian/a", when="2026-10-18T00:03:00Z")])
    report = metrics(settings, now=NOW, repo="/debian/")
    assert report["available"] is False
    assert report["coverage"] == "no_observations"


@pytest.mark.parametrize(("contents", "coverage", "ignored", "files_read"), [
    ("", "no_observations", 0, 1),
    ("bad JSON\n", "invalid", 1, 1),
    (None, "partial", 0, 0),
])
def test_no_valid_request_has_no_event_counts(tmp_path, monkeypatch, contents, coverage,
                                             ignored, files_read):
    from repocache import core

    path = tmp_path / "metrics.jsonl"
    path.write_text(contents or "", encoding="utf-8")
    if contents is None:
        def unreadable(*args, **kwargs):
            raise PermissionError("synthetic read denial")
        monkeypatch.setattr(core, "_tail_bytes", unreadable)

    result = metrics(Settings(metrics_log=path), now=NOW)
    assert result["available"] is False
    assert result["coverage"] == coverage
    assert result["history_files_read"] == files_read
    assert result["rotation_incomplete"] is (contents is None)
    assert result["ignored_records"] == ignored
    assert result["series"] == []
    for key in ("requests", "hit", "miss", "bypass", "errors_5xx"):
        assert result[key] is None
    for key in ("cache_observed", "statuses_observed", "bytes_observed"):
        assert result[key] == 0


@pytest.mark.parametrize(("fields", "cache_count", "errors", "rate"), [
    ({}, None, None, None),
    ({"cache_status": "STALE"}, 0, None, 0.0),
    ({"status": 204}, None, 0, None),
])
def test_optional_counts_require_their_own_observations(tmp_path, fields, cache_count,
                                                        errors, rate):
    result = metrics(_write(tmp_path, [{"timestamp": NOW.isoformat(), **fields}]), now=NOW)
    assert result["available"] is True
    assert result["requests"] == 1
    assert (result["hit"], result["miss"], result["bypass"]) == (cache_count,) * 3
    assert result["errors_5xx"] == errors
    assert result["hit_rate"] == rate
    assert result["cache_observed"] == int("cache_status" in fields)
    assert result["statuses_observed"] == int("status" in fields)


def test_invalid_records_do_not_imply_complete_sample(tmp_path):
    path = tmp_path / "metrics.jsonl"
    path.write_text('not-json\n' + json.dumps(_record("/debian/a")) + "\n")
    result = metrics(Settings(metrics_log=path), now=NOW, repo="debian")
    assert result["requests"] == 1
    assert result["ignored_records"] == 1
    assert result["coverage"] == "partial"


def test_optional_metrics_do_not_coerce_fractional_or_boolean_values(tmp_path):
    result = metrics(_write(tmp_path, [
        _record(status=500.7, body_bytes_sent=True, request_time=True),
        _record(status="5_00", body_bytes_sent=12.5, request_time=False),
    ]), now=NOW)
    assert result["requests"] == 2
    assert result["statuses_observed"] == 0
    assert result["errors_5xx"] is None
    assert result["bytes_observed"] == 0
    assert result["bytes_sent"] is None
    assert result["avg_request_ms"] is None


def test_native_quoted_fields_and_integer_byte_counts_are_exact(tmp_path):
    native_bytes = 2**53 + 1
    result = metrics(_write(tmp_path, [
        _record(status="503", body_bytes_sent=str(native_bytes), request_time="0.100"),
        _record(status=200, body_bytes_sent=2, request_time=0.3),
    ]), now=NOW)
    assert result["statuses_observed"] == 2
    assert result["errors_5xx"] == 1
    assert result["bytes_observed"] == 2
    assert result["bytes_sent"] == native_bytes + 2
    assert result["avg_request_ms"] == 200.0


def test_truncated_sample_is_explicit(tmp_path, monkeypatch):
    from repocache import core
    settings = _write(tmp_path, [_record("/debian/a")])
    monkeypatch.setattr(core, "_tail_bytes",
                        lambda *args, **kwargs: ([json.dumps(_record("/debian/a"))], True))
    result = metrics(settings, now=NOW, repo="/debian/")
    assert result["requests"] == 1
    assert result["truncated"] is True
    assert result["coverage"] == "truncated"
    assert (result["hit"], result["miss"], result["bypass"], result["errors_5xx"]) == (1, 0, 0, 0)


def test_missing_and_symlinked_logs_are_unavailable(tmp_path):
    target = tmp_path / "target.jsonl"
    target.write_text(json.dumps(_record("/debian/a")) + "\n")
    link = tmp_path / "metrics-link"
    link.symlink_to(target)
    for path in (tmp_path / "missing", link):
        result = metrics(Settings(metrics_log=path), now=NOW)
        assert not result["available"]
        assert result["coverage"] == "unavailable"
        for key in ("requests", "hit", "miss", "bypass", "errors_5xx"):
            assert result[key] is None


def test_tui_recent_activity_never_exposes_raw_paths_or_malformed_text():
    pytest.importorskip("textual")
    from repocache.tui import RepoCacheApp

    original = json.dumps(_record(
        "/debian/private/customer-a?access_token=TOP_SECRET",
        upstream_cache_status="BYPASS"))
    rendered = RepoCacheApp._short_event(original)
    assert "23:00:00" in rendered
    assert "BYPASS" in rendered
    assert "TOP_SECRET" not in rendered
    assert "customer-a" not in rendered
    assert "/debian/" not in rendered

    malformed = RepoCacheApp._short_event("token=TOP_SECRET from /private")
    assert "TOP_SECRET" not in malformed
    assert "token=" not in malformed

def test_reads_bounded_numbered_rotation_history(tmp_path):
    current = tmp_path / "metrics.jsonl"
    current.write_text(json.dumps(_record("/debian/new", cache="MISS")) + "\n")
    (tmp_path / "metrics.jsonl.1").write_text(
        json.dumps(_record("/debian/older")) + "\n")
    result = metrics(Settings(metrics_log=current), hours=24, repo="/debian/", now=NOW)
    assert result["requests"] == 2
    assert result["hit"] == 1
    assert result["miss"] == 1
    assert result["history_files_read"] == 2
    assert result["rotation_incomplete"] is False


def test_rotation_gaps_and_compressed_history_remain_explicitly_partial(tmp_path):
    current = tmp_path / "metrics.jsonl"
    current.write_text(json.dumps(_record("/debian/new")) + "\n")
    (tmp_path / "metrics.jsonl.3").write_text(
        json.dumps(_record("/debian/old")) + "\n")
    (tmp_path / "metrics.jsonl.2.gz").write_bytes(b"not actually gzip")
    result = metrics(Settings(metrics_log=current), now=NOW)
    assert result["requests"] == 2
    assert result["coverage"] == "partial"
    assert result["rotation_incomplete"] is True


@pytest.mark.parametrize("hours", [1, 6, 24, 168, 720])
def test_window_boundaries_do_not_invent_out_of_range_samples(tmp_path, hours):
    from datetime import timedelta
    in_window = (NOW - timedelta(minutes=25)).isoformat()
    outside = (NOW - timedelta(hours=hours, minutes=1)).isoformat()
    settings = _write(tmp_path, [
        _record("/debian/inside", when=in_window),
        _record("/debian/outside", when=outside)
    ])
    result = metrics(settings, hours=hours, now=NOW, repo="/debian/")
    assert result["requests"] == 1
    assert result["series_unit"] == ("hour" if hours <= 24 else "day")


def test_hit_body_estimate_counts_joint_observations_and_only_sums_hits(tmp_path):
    large = 2**53 + 1
    outcomes = ("MISS", "BYPASS", "EXPIRED", "STALE", "UPDATING", "REVALIDATED")
    rows = [_record(status="200", body_bytes_sent=str(large)),
            _record(body_bytes_sent=7)]
    rows.extend(_record(cache=outcome, body_bytes_sent=size)
                for size, outcome in enumerate(outcomes, 10))
    result = metrics(_write(tmp_path, rows), now=NOW)
    assert result["hit_body_observed"] == 8
    assert result["estimated_hit_body_bytes"] == large + 7
    assert result["hit_rate"] == 25.0
    assert result["bytes_sent"] == large + 7 + sum(range(10, 16))


@pytest.mark.parametrize("cache,size", [("HIT", "0"), ("MISS", 100), ("REVALIDATED", 500)])
def test_hit_body_estimate_distinguishes_observed_zero(tmp_path, cache, size):
    result = metrics(_write(tmp_path, [_record(cache=cache, body_bytes_sent=size)]), now=NOW)
    assert result["hit_body_observed"] == 1
    assert result["estimated_hit_body_bytes"] == 0


def test_hit_body_estimate_requires_valid_fields_on_the_same_record(tmp_path):
    rows = [_record(status=value) for value in (None, True, 200.0, 204, 206, 304, 500)]
    rows.extend(_record(cache=value) for value in (None, "UNKNOWN"))
    rows.extend(_record(body_bytes_sent=value) for value in
                (None, True, -1, 1.5, "12.5", "1_000", "9" * 19))
    for alias in ("bytes_sent", "response_bytes"):
        legacy = _record(**{alias: 100})
        del legacy["body_bytes_sent"]
        rows.append(legacy)
    result = metrics(_write(tmp_path, rows), now=NOW)
    assert result["available"] is True
    assert result["bytes_observed"] > 0 and result["hit"] > 0
    assert result["hit_body_observed"] == 0
    assert result["estimated_hit_body_bytes"] is None


def test_hit_body_estimate_respects_route_window_and_partial_rotations(tmp_path):
    settings = _write(tmp_path, [
        _record(repocache_repository="/debian/", body_bytes_sent=30),
        _record(repocache_repository="/alma/", body_bytes_sent=70),
        _record("/debian/a", cache="BYPASS", body_bytes_sent=90),
        _record("/debian/b", when="2026-10-16T00:00:00Z", body_bytes_sent=120),
        _record("/debian/c", body_bytes_sent=None),
    ])
    (tmp_path / "metrics.jsonl.1").write_text(
        json.dumps(_record("/debian/d", body_bytes_sent=10)) + "\nmalformed\n")
    for route, observed, estimate in [(None, 4, 110), ("debian", 3, 40), ("alma", 1, 70)]:
        result = metrics(settings, repo=route, hours=24, now=NOW)
        assert result["coverage"] == "partial"
        assert result["hit_body_observed"] == observed
        assert result["estimated_hit_body_bytes"] == estimate


def test_hit_body_estimate_unavailable_without_a_sample(tmp_path):
    settings = Settings(metrics_log=tmp_path / "absent")
    for result in (metrics(settings, now=NOW),
                   metrics(_write(tmp_path, [_record()]), repo="../unsafe", now=NOW),
                   metrics(_write(tmp_path, []), now=NOW)):
        assert result["hit_body_observed"] == 0
        assert result["estimated_hit_body_bytes"] is None
