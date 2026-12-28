"""Presentation and compatibility with controlled diagnostic inputs."""
from __future__ import annotations

import asyncio
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest
from typer.testing import CliRunner

from repocache import cli, core, tui


@pytest.fixture
def observations(monkeypatch, tmp_path, request):
    monkeypatch.chdir(tmp_path)
    config = core.Settings(
        cache_dir=Path(getattr(request, "param", "cache[bold]")),
        metrics_log=Path("metrics[bold].json"),
        nginx_bin="fixture[bold]-nginx",
        nginx_conf=Path("nginx[bold].conf"),
    )
    config.cache_dir.mkdir()
    config.nginx_conf.write_text("location /fixture/ { proxy_pass https://fixture.invalid; }\n")
    now = datetime(2026, 12, 12, 12, tzinfo=timezone.utc)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return now.astimezone(tz) if tz else now.replace(tzinfo=None)

    def write_record():
        config.metrics_log.write_text(json.dumps({
            "timestamp": now.isoformat(), "status": 200, "cache_status": "MISS",
            "bytes_sent": 0, "uri": "/private?token=SYNTHETIC_SECRET",
        }) + "\n")

    calls = []
    state = {"vendor": "inactive", "dump_ok": True, "syntax_ok": True,
             "usage": (1024, 1024, 0), "disk_calls": 0}

    def command(argv, timeout):
        calls.append(tuple(argv))
        vendor = state["vendor"]
        if argv == ["systemctl", "is-active", "nginx"]:
            return {"ok": vendor == "active", "code": 0 if vendor == "active" else 3,
                    "stdout": vendor or "", "stderr": ""}
        if argv == [config.nginx_bin, "-T"]:
            return {"ok": state["dump_ok"], "code": 0 if state["dump_ok"] else 1,
                    "stdout": ("location /vendor/ { proxy_pass https://vendor.invalid; }"
                               if state["dump_ok"] else ""),
                    "stderr": "" if state["dump_ok"] else "Permission denied"}
        if argv == [config.nginx_bin, "-t"]:
            return {"ok": state["syntax_ok"], "code": 0 if state["syntax_ok"] else 1,
                    "stdout": "", "stderr": "synthetic syntax result"}
        pytest.fail(f"Unexpected command: {argv}")

    def disk_usage(path):
        assert path == config.cache_dir
        state["disk_calls"] += 1
        if state["usage"] is None:
            raise OSError("disk unavailable")
        return core.shutil._ntuple_diskusage(*state["usage"])

    write_record()
    monkeypatch.setattr(cli, "settings", lambda: config)
    monkeypatch.setattr(tui, "Settings", lambda: config)
    monkeypatch.setattr(core, "datetime", Clock)
    monkeypatch.setattr(core, "command", command)
    monkeypatch.setattr(cli, "command", command)
    monkeypatch.setattr(core.shutil, "disk_usage", disk_usage)
    return config, state, calls, write_record


@pytest.mark.parametrize(("vendor", "owned_scenario", "expected"), [
    ("active", "inactive", "active"),
    ("inactive", "active", "inactive"),
    ("active", "active", "active"),
    (None, "unknown", "unknown"),
])
def test_status_labels_vendor_and_preserves_wire_report(observations, vendor, owned_scenario, expected):
    config, state, calls, _ = observations
    state["vendor"] = vendor
    runner = CliRunner()
    expected_report = core.snapshot(config)
    assert expected_report["service"] == expected
    assert expected_report["disk"]["free"] == 0
    assert expected_report["metrics"]["hit"] == 0
    assert expected_report["metrics"]["bytes_sent"] == 0

    for args in (["status"], ["system", "status"]):
        calls.clear()
        text = runner.invoke(cli.app, args)
        wire = runner.invoke(cli.app, [*args, "--json"])
        assert text.exit_code == wire.exit_code == 0, (owned_scenario, text.output, wire.output)
        assert not wire.stderr
        assert json.loads(wire.stdout) == {"schema_version": 1, "ok": True, **expected_report}
        assert "Vendor NGINX (nginx.service)" in text.stdout
        assert expected in text.stdout
        assert "Managed NGINX observation: unverified" in text.stdout
        assert "Cache filesystem" in text.stdout and "cache[bold]" in text.stdout
        assert "Free: 0.0 B" in text.stdout
        assert "Log sample source" in text.stdout and "metrics[bold].json" in text.stdout
        assert "fixture[bold]-nginx -T" in text.stdout
        assert config.nginx_conf.name not in text.stdout
        assert "SYNTHETIC_SECRET" not in text.stdout
        assert calls == [(config.nginx_bin, "-T"), ("systemctl", "is-active", "nginx")] * 2


def test_missing_free_measurement_is_not_inferred():
    summary = cli.diagnostic_disk({"used": 700, "total": 1000, "percent": 70})
    assert "Free: N/A" in summary


@pytest.mark.parametrize("args", [["status"], ["system", "status"], ["cache", "stats"]])
def test_filesystem_reports_measured_free_space_and_recovers(observations, args):
    config, state, calls, _ = observations
    runner = CliRunner()
    stats = args == ["cache", "stats"]
    for usage, expected in [
        ((0, 0, 0), "Free: 0.0 B"),
        (None, "disk unavailable" if stats else "N/A"),
        ((1000, 700, 200), "Free: 200.0 B"),
    ]:
        state.update(usage=usage, disk_calls=0)
        calls.clear()
        text = runner.invoke(cli.app, args)
        wire = runner.invoke(cli.app, [*args, "--json"])
        assert text.exit_code == (1 if stats and usage is None else 0)
        assert wire.exit_code == 0
        assert config.cache_dir.name in text.stdout and expected in text.stdout
        assert "None%" not in text.stdout
        assert state["disk_calls"] == 2
        assert calls == ([] if stats else [(config.nginx_bin, "-T"), ("systemctl", "is-active", "nginx")] * 2)
        report = json.loads(wire.stdout)
        disk = report if stats else report["disk"]
        assert disk["free"] == (usage[2] if usage else None)
        if usage is None:
            assert "Free: 0.0 B" not in text.stdout
            assert any("Cache filesystem" in line and expected in line for line in text.stdout.splitlines())
        elif usage[0]:
            assert "Used: 700.0 B (70.0%)" in text.stdout and "Total: 1000.0 B" in text.stdout
            assert "300.0 B" not in text.stdout
        else:
            assert disk["percent"] is None


def test_discovery_rendering_uses_selected_executable_fallback_or_dump(observations, monkeypatch):
    from dataclasses import replace

    config, state, calls, _ = observations
    runner = CliRunner()

    def check_repos(path, source, validated):
        for args in (["repos", "list"], ["repos", "ls"]):
            result = runner.invoke(cli.app, args)
            assert result.exit_code == 0 and source in " ".join(result.stdout.split())
            wire = runner.invoke(cli.app, [*args, "--json"])
            report = json.loads(wire.stdout)
            assert report["validated"] is validated
            assert [r["path"] for r in report["repos"]] == ([path] if path else [])

    check_repos("/vendor/", "fixture[bold]-nginx -T", True)
    state["dump_ok"] = False
    check_repos("/fixture/", "Direct read from", False)
    config.nginx_conf.unlink()
    check_repos(None, "direct read unsuccessful", False)
    override = Path("a[bold].dump")
    override.write_text("location /override/ { proxy_pass https://override.invalid; }")
    monkeypatch.setattr(cli, "settings", lambda: replace(config, nginx_dump_file=str(override)))
    calls.clear()
    check_repos("/override/", "Dump override:", False)
    show = runner.invoke(cli.app, ["config", "show"])
    assert "Dump override:" in show.stdout and override.name in show.stdout
    assert config.nginx_conf.name not in show.stdout
    override.unlink()
    check_repos(None, "Dump override:", False)
    assert calls == []


def test_default_context_does_not_claim_fallback_path():
    config = core.Settings(nginx_bin="nginx", nginx_dump_file="")
    assert cli.diagnostic_discovery(config, "nginx -T") == "nginx -T (executable's default context)"
    assert str(config.nginx_conf) not in cli.diagnostic_discovery(config, "nginx -T (partial)")
    # A diagnostic error can contain arbitrary command text. It cannot supply
    # the collector's structured success prefix.
    _, detail = cli.diagnostic_check_text({
        "name": "Repository discovery",
        "detail": "Cannot access configuration: 1 proxy_pass routes · source: NGINX files (direct read)",
    }, config)
    assert "direct read unsuccessful" in detail
    assert str(config.nginx_conf) not in detail


def test_health_and_individual_text_actions_preserve_exits(observations):
    config, state, calls, _ = observations
    runner = CliRunner()
    state.update(dump_ok=False, syntax_ok=False)
    for args in (["health"], ["system", "check"]):
        calls.clear()
        result = runner.invoke(cli.app, args, terminal_width=120)
        wire = runner.invoke(cli.app, [*args, "--json"])
        assert result.exit_code == wire.exit_code == 1
        report = json.loads(wire.stdout)
        assert report["ok"] is False
        assert report["error"]["code"] == "OPERATION_FAILED"
        assert [x["name"] for x in report["checks"]] == [
            "NGINX service", "NGINX syntax", "Filesystem cache", "Disk usage", "Metrics log",
            "Repository discovery",
        ]
        for label in ("Vendor NGINX", "executable's default context", "Metrics log file/access check",
                      "Direct read from", "Managed NGINX observation: unverified"):
            assert label in " ".join(result.stdout.split())
        assert calls == [("systemctl", "is-active", "nginx"), (config.nginx_bin, "-t"),
                         (config.nginx_bin, "-T")] * 2

    checked = runner.invoke(cli.app, ["config", "check"])
    assert checked.exit_code == 1 and "fixture[bold]-nginx -t" in checked.stdout
    assert config.nginx_conf.name not in checked.stdout
    service = runner.invoke(cli.app, ["service", "status"])
    assert service.exit_code == 1 and "Vendor NGINX (nginx.service)" in service.stdout
    assert "Managed NGINX observation: unverified" in service.stdout
    config.cache_dir.rmdir()
    unavailable = runner.invoke(cli.app, ["cache", "stats"])
    wire = runner.invoke(cli.app, ["cache", "stats", "--json"])
    assert unavailable.exit_code == 1 and "cache[bold]" in unavailable.stdout
    assert wire.exit_code == 0 and json.loads(wire.stdout)["free"] is None


def test_log_source_and_unavailable_empty_partial_or_zero(observations):
    config, _, calls, write_record = observations
    runner = CliRunner()
    for quality in ("unavailable", "no_observations", "partial", "sampled"):
        if quality == "unavailable":
            config.metrics_log.unlink()
        elif quality == "no_observations":
            config.metrics_log.touch()
        elif quality == "partial":
            write_record()
            rotation = config.metrics_log.with_name(config.metrics_log.name + ".2")
            rotation.touch()
        else:
            rotation.unlink()
        for args in (["metrics"], ["metrics", "show"]):
            result = runner.invoke(cli.app, args)
            wire = runner.invoke(cli.app, [*args, "--json"])
            assert result.exit_code == wire.exit_code == 0
            assert "Log sample source:" in result.stdout and config.metrics_log.name in result.stdout
            assert quality in result.stdout and "SYNTHETIC_SECRET" not in result.stdout
            report = json.loads(wire.stdout)
            measured = quality in ("partial", "sampled")
            assert report["coverage"] == quality
            assert report["hit"] == (0 if measured else None)
            assert report["requests"] == (1 if measured else None)
            assert report["source"] == str(config.metrics_log)
    assert calls == []


@pytest.mark.parametrize("observations", ["cache[bold]".ljust(200, "x")], indirect=True)
def test_tui_long_cache_path_keeps_measurements_on_screen(observations):
    from html import unescape
    import re

    _, state, _, _ = observations
    state["usage"] = (1000, 700, 200)

    async def exercise():
        app = tui.RepoCacheApp(auto_refresh=False)
        async with app.run_test(size=(80, 32)) as pilot:
            await app.workers.wait_for_complete()
            await pilot.pause()
            screen = unescape(app.export_screenshot()).replace("\xa0", " ")
            assert "Used: 700.0 B (70.0%)" in screen
            assert "Total: 1000.0 B" in screen
            assert "Free: 200.0 B" in screen
            assert re.search(r"Path: cache\[bold\]x+…", screen)

    asyncio.run(exercise())


def test_tui_fresh_and_cached_attribution(observations):
    from textual.widgets import DataTable, Static

    config, state, calls, _ = observations
    state["dump_ok"] = False

    async def exercise():
        app = tui.RepoCacheApp(auto_refresh=False)
        async with app.run_test(size=(80, 32)) as pilot:
            await app.workers.wait_for_complete()

            def rendered(widget):
                return str(app.query_one(widget, Static).render())

            def disk_panel():
                panel = app.query_one("#disk", Static)
                assert panel.content_region.bottom <= app.size.height
                return "\n".join(panel.render_line(y).text for y in range(panel.size.height))

            await pilot.pause()
            assert "Free: 0.0 B" in disk_panel()
            assert state["disk_calls"] == 2  # snapshot and health
            assert "INACTIVE" in rendered("#kpi-nginx")
            assert "nginx.service" in rendered("#kpi-nginx")
            assert "Managed: unverified" in rendered("#kpi-nginx")
            assert "Cache" in rendered("#disk").title()
            assert config.cache_dir.name in rendered("#disk")
            assert config.metrics_log.name in rendered("#activity")
            assert "SYNTHETIC_SECRET" not in rendered("#activity")
            assert config.nginx_conf.name in rendered("#repo-note")
            assert "HIT: 0" in rendered("#metric-info")
            assert config.metrics_log.name in rendered("#metric-details")
            table = app.query_one("#health-table", DataTable)
            assert "Vendor NGINX (nginx.service)" == str(table.get_row_at(0)[0])
            assert "Metrics log file/access check" in [
                str(table.get_row_at(idx)[0]) for idx in range(table.row_count)
            ]
            assert calls == [(config.nginx_bin, "-T"), ("systemctl", "is-active", "nginx"),
                             ("systemctl", "is-active", "nginx"), (config.nginx_bin, "-t"),
                             (config.nginx_bin, "-T")]

            calls.clear()
            state["vendor"] = None
            state["usage"] = None
            config.metrics_log.unlink()
            app.poll()
            await app.workers.wait_for_complete()
            await pilot.pause()
            assert "UNKNOWN" in rendered("#kpi-nginx")
            assert "Unavailable" in disk_panel() and "Free: 0.0 B" not in disk_panel()
            assert state["disk_calls"] == 3
            assert "Managed: unverified" in rendered("#kpi-nginx")
            assert "Cannot access the metrics log" in rendered("#activity")
            assert "HIT: N/A" in rendered("#metric-info")
            assert config.nginx_conf.name in rendered("#repo-note")
            assert config.metrics_log.name in rendered("#metric-details")
            assert calls == [("systemctl", "is-active", "nginx")]

            for usage, expected in [((0, 0, 0), "Free: 0.0 B"), ((1000, 700, 200), "Free: 200.0 B")]:
                state["usage"] = usage
                app.poll()
                await app.workers.wait_for_complete()
                await pilot.pause()
                assert expected in disk_panel() and "None%" not in disk_panel()
                assert config.cache_dir.name in disk_panel()
            assert state["disk_calls"] == 5
            assert calls == [("systemctl", "is-active", "nginx")] * 3

    asyncio.run(exercise())
