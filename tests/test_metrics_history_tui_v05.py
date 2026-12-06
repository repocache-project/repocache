"""Bounded gzip rotation and per-repository TUI coverage (#14)."""
from __future__ import annotations

import asyncio
import gzip
import json
from datetime import datetime, timezone

import pytest

from repocache.core import Settings, metrics

NOW = datetime(2026, 10, 18, tzinfo=timezone.utc)


def _log(path, uri, cache):
    return json.dumps({
        "time_iso8601": "2026-10-17T23:00:00Z",
        "request_uri": uri,
        "status": 200,
        "upstream_cache_status": cache,
        "body_bytes_sent": 128,
    }) + "\n"


def test_bounded_gzip_history_and_repository_attribution(tmp_path):
    active = tmp_path / "metrics.jsonl"
    active.write_text(_log(active, "/debian/now", "MISS"))
    with gzip.open(tmp_path / "metrics.jsonl.1.gz", "wt") as stream:
        stream.write(_log(active, "/debian/previous", "HIT"))
        stream.write(_log(active, "/alma/elsewhere", "HIT"))
    report = metrics(Settings(metrics_log=active), now=NOW, repo="/debian/", hours=24)
    assert report["requests"] == 2
    assert report["hit"] == 1 and report["miss"] == 1
    assert report["history_files_read"] == 2
    assert not report["rotation_incomplete"]
    assert report["bytes_sent"] == 256


def test_corrupt_gzip_and_symlink_rotation_do_not_leak_or_fake_history(tmp_path):
    active = tmp_path / "metrics.jsonl"
    active.write_text(_log(active, "/debian/now", "HIT"))
    (tmp_path / "metrics.jsonl.1.gz").write_bytes(b"not gzip")
    (tmp_path / "metrics.jsonl.2").symlink_to(tmp_path / "outside")
    report = metrics(Settings(metrics_log=active), now=NOW)
    assert report["requests"] == 1
    assert report["rotation_incomplete"] is True
    assert report["coverage"] == "partial"


def test_gzip_decompression_is_bounded(tmp_path):
    active = tmp_path / "metrics.jsonl"
    active.write_text(_log(active, "/debian/now", "MISS"))
    with gzip.open(tmp_path / "metrics.jsonl.1.gz", "wb") as stream:
        stream.write(b"A" * 8_000_000)
    report = metrics(Settings(metrics_log=active), now=NOW)
    assert report["truncated"] is True
    assert report["requests"] == 1
    assert report["coverage"] == "truncated"


@pytest.mark.parametrize("with_requests", [False, True])
def test_metrics_observations_match_cli_status_and_tui(tmp_path, monkeypatch, with_requests):
    from typer.testing import CliRunner

    pytest.importorskip("textual")
    from textual.widgets import DataTable, Static, TabbedContent
    from repocache import cli, core, tui

    settings = Settings(metrics_log=tmp_path / "metrics.ndjson")
    if with_requests:
        records = [
            {"timestamp": NOW.isoformat(), "request_uri": "/debian/private?token=SYNTHETIC_SECRET"},
            {"timestamp": NOW.isoformat(), "repocache_repository": "/alma/",
             "cache_status": "MISS", "status": 204, "body_bytes_sent": 0},
        ]
        settings.metrics_log.write_text("".join(json.dumps(row) + "\n" for row in records))

    class FixedClock(datetime):
        @classmethod
        def now(cls, tz=None):
            return NOW.astimezone(tz) if tz else NOW.replace(tzinfo=None)

    dump = {"stdout": "location /debian/ { proxy_pass https://example.invalid/debian/; }",
            "ok": True, "validated": False, "source": "synthetic", "partial": False,
            "warnings": [], "stderr": ""}
    monkeypatch.setattr(core, "datetime", FixedClock)
    monkeypatch.setattr(core, "nginx_config", lambda _: dump)
    monkeypatch.setattr(core, "service_status", lambda: "active")
    monkeypatch.setattr(core, "disk_status", lambda _: {"ok": False})
    monkeypatch.setattr(cli, "settings", lambda: settings)
    monkeypatch.setattr(tui, "Settings", lambda: settings)
    monkeypatch.setattr(tui, "health", lambda *a, **kw: {"checks": []})

    keys = ("requests", "hit", "miss", "bypass", "errors_5xx")
    cli_labels = ("Requests", "Cache HIT", "Cache MISS", "Cache BYPASS", "HTTP 5xx")

    def numbers(report):
        return tuple(report[key] for key in keys)

    def shown(value):
        return "N/A" if value is None else str(value)

    def rows(output):
        return {tuple(cell.strip() for cell in line.split("│")[1:-1])
                for line in output.splitlines() if line.startswith("│")}

    def check_private(output):
        assert "/debian/private" not in output
        assert "SYNTHETIC_SECRET" not in output

    runner = CliRunner()
    global_counts = (2, 0, 1, 0, 0) if with_requests else (None,) * 5
    repo_counts = (1, None, None, None, None) if with_requests else (None,) * 5
    quality = "sampled" if with_requests else "unavailable"
    for repo_args, expected in (([], global_counts), (["--repo", "/debian/"], repo_counts)):
        for command in (["metrics", "show"], ["metrics"]):
            result = runner.invoke(cli.app, [*command, *repo_args, "--json"])
            assert result.exit_code == 0, result.output
            report = json.loads(result.stdout)
            assert report["schema_version"] == 1 and report["ok"] is True
            assert numbers(report) == expected
            assert report["coverage"] == quality
            assert report["bytes_sent"] == (0 if with_requests and not repo_args else None)
            check_private(result.stdout)

            result = runner.invoke(cli.app, [*command, *repo_args])
            assert result.exit_code == 0, result.output
            assert set(zip(cli_labels, map(shown, expected))) <= rows(result.stdout)
            assert quality in result.stdout
            check_private(result.stdout)

    for command in (["system", "status"], ["status"]):
        result = runner.invoke(cli.app, [*command, "--json"])
        assert result.exit_code == 0, result.output
        assert numbers(json.loads(result.stdout)["metrics"]) == global_counts
        check_private(result.stdout)
        result = runner.invoke(cli.app, command)
        assert result.exit_code == 0, result.output
        assert ("Requests (24h sample)", shown(global_counts[0])) in rows(result.stdout)
        check_private(result.stdout)

    async def exercise():
        app = tui.RepoCacheApp(auto_refresh=False)
        async with app.run_test(size=(130, 44)) as pilot:
            def assert_rendered(expected):
                requests, hit, miss, bypass, errors = map(shown, expected)
                overview = str(app.query_one("#cache", Static).render())
                assert f"HIT: {hit}  |  MISS: {miss}  |  BYPASS: {bypass}" in overview
                assert f"HTTP 5xx: {errors}" in overview
                stats = str(app.query_one("#metric-info", Static).render())
                assert f"Requests (sample): {requests}" in stats
                assert f"HIT: {hit}    MISS: {miss}    BYPASS: {bypass}" in stats
                assert f"5xx: {errors}" in stats
                details = str(app.query_one("#metric-details", Static).render())
                assert f"Sample quality: {quality}" in details
                check_private(overview + stats + details + str(app.query_one("#activity", Static).render()))

            await app.workers.wait_for_complete()
            assert_rendered(global_counts)
            await pilot.press("2")
            app.query_one("#repo-table", DataTable).focus()
            await pilot.press("enter")
            await app.workers.wait_for_complete()
            assert app._repo_activity["/debian/"].startswith(
                "yes; last observed" if with_requests else "unknown (metrics log unavailable)")
            await pilot.press("f")
            await app.workers.wait_for_complete()
            assert app.query_one(TabbedContent).active == "metrics"
            assert app._latest["metrics"]["repo"] == "/debian/"
            assert_rendered(repo_counts)
            await pilot.press("g")
            await app.workers.wait_for_complete()
            assert app._latest["metrics"]["repo"] is None
            assert_rendered(global_counts)

    asyncio.run(exercise())
