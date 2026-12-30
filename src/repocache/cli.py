"""REPOCACHE server command-line interface."""
from __future__ import annotations

import json
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

import typer
from typer.core import TyperGroup

# Typer 0.26+ embeds Click; earlier supported Typer releases use Click directly.
try:
    from typer._click.exceptions import UsageError as _UsageError
except ImportError:
    from click.exceptions import UsageError as _UsageError

from rich.console import Console
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn
from rich.table import Table
from rich.text import Text

from repocache import __version__
from repocache.core import (
    Settings, check_upstream, command, discover_repos, disk_status, health as health_report,
    metrics as metrics_report, nginx_config, service_status, snapshot, _tail_bytes,
)

class _StructuredErrorGroup(TyperGroup):
    """Emit one JSON error for parser failures without dispatching a command.

    The legacy text parser remains unchanged. Typer versions can use Click
    directly or Typer's vendored Click; only usage exceptions are intercepted.
    """

    def main(self, args=None, prog_name=None, complete_var=None,
             standalone_mode=True, **extra):
        arguments = list(sys.argv[1:] if args is None else args)
        if "--json" not in arguments:
            return super().main(args=args, prog_name=prog_name,
                                complete_var=complete_var,
                                standalone_mode=standalone_mode, **extra)
        try:
            result = super().main(args=arguments, prog_name=prog_name,
                                  complete_var=complete_var,
                                  standalone_mode=False, **extra)
        except _UsageError as exc:
            emit_json({"schema_version": 1, "ok": False, "error": {
                "code": "INVALID_ARGUMENT", "message": exc.format_message()}})
            if standalone_mode:
                raise SystemExit(2) from None
            raise typer.Exit(2) from None
        if isinstance(result, int) and result:
            if standalone_mode:
                raise SystemExit(result)
            raise typer.Exit(result)
        return result


app = typer.Typer(cls=_StructuredErrorGroup,
                  help="REPOCACHE Control Center | NGINX proxy CLI/TUI management",
                  add_completion=True, rich_markup_mode="rich", invoke_without_command=True)
repos_app = typer.Typer(help="Inspect and test repositories", no_args_is_help=True)
cache_app = typer.Typer(help="Inspect cache and storage", no_args_is_help=True)
system_app = typer.Typer(help="Inspect server state and run diagnostics", no_args_is_help=True)
metrics_app = typer.Typer(help="Inspect request and cache metrics", no_args_is_help=False)
logs_app = typer.Typer(help="Read and follow logs", no_args_is_help=True)
service_app = typer.Typer(help="NGINX status and safe operations", no_args_is_help=True)
update_app = typer.Typer(help="Discover trusted GitHub Releases and manage server upgrades", no_args_is_help=False)
config_app = typer.Typer(help="Configuration checks and discovery", no_args_is_help=True)
deployment_app = typer.Typer(help="Native deployment diagnostics and controlled recovery", no_args_is_help=True)
catalog_app = typer.Typer(help="Explicitly approved read-only repository catalog", no_args_is_help=True)
app.add_typer(repos_app, name="repos")
app.add_typer(repos_app, name="repo", hidden=True)
app.add_typer(cache_app, name="cache")
app.add_typer(system_app, name="system")
app.add_typer(metrics_app, name="metrics")
app.add_typer(logs_app, name="logs")
app.add_typer(logs_app, name="log", hidden=True)
app.add_typer(service_app, name="service")
app.add_typer(config_app, name="config")
app.add_typer(deployment_app, name="deployment")
app.add_typer(catalog_app, name="catalog")
app.add_typer(update_app, name="update")
console = Console()


def _json_enabled(ctx: typer.Context, local: bool = False) -> bool:
    """Honor root-level and action-level --json without shared global state."""
    root = ctx.find_root()
    global_json = (root.obj.get("json", False)
                   if isinstance(root.obj, dict) else False)
    return bool(local or global_json)


def _require_text_output(ctx: typer.Context) -> None:
    """Fail before side effects for a command without a finite JSON contract."""
    if _json_enabled(ctx):
        emit_json({"schema_version": 1, "ok": False, "error": {
            "code": "UNSUPPORTED_OUTPUT_MODE",
            "message": "This command does not support --json."}})
        raise typer.Exit(2)


def _cli_error(ctx: typer.Context, code: str, message: str,
               status: int = 1, local_json: bool = False) -> None:
    if _json_enabled(ctx, local_json):
        emit_json({"schema_version": 1, "ok": False,
                   "error": {"code": code, "message": message}})
    else:
        typer.echo(f"ERROR [{code}]: {message}", err=True)
    raise typer.Exit(status)


def settings() -> Settings:
    return Settings()


def emit_json(data: Dict[str, Any], *, compact: bool = False) -> None:
    """Add v1 fields without discarding the operation's established fields."""
    result = {"schema_version": 1, **data}
    result.setdefault("ok", not bool(result.get("error")))
    if result["ok"] is False:
        error = result.get("error")
        if not isinstance(error, dict):
            code = {"busy": "BUSY", "offline": "OFFLINE",
                    "authentication-required": "AUTHENTICATION_REQUIRED"}.get(
                        result.get("status"), "OPERATION_FAILED")
            result["error"] = {
                "code": code,
                "message": str(error) if error is not None
                else "Operation reported a required failure.",
            }
    if compact:
        print(json.dumps(result, ensure_ascii=False, separators=(",", ":"), default=str))
    else:
        print(json.dumps(result, ensure_ascii=False, indent=2, default=str))


def human_bytes(value: Any) -> str:
    if value is None:
        return "N/A"
    amount = float(value)
    for unit in ["B", "KiB", "MiB", "GiB", "TiB"]:
        if abs(amount) < 1024 or unit == "TiB":
            return f"{amount:.1f} {unit}"
        amount /= 1024
    return "N/A"


def hit_body_estimate(report: Dict[str, Any]) -> str:
    size = human_bytes(report.get("estimated_hit_body_bytes"))
    return f"{size} (qualifying rows: {report.get('hit_body_observed', 0)})"


def indicator(value: str) -> Text:
    color = "green" if value in {"OK", "active"} else ("red" if value in {"FAIL", "failed"} else "yellow")
    return Text(value, style=f"bold {color}")


def tui_launch(auto_refresh: bool = True, interval: int = 15) -> None:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        console.print("[yellow]The TUI requires an interactive terminal. Run 'repocache status'.[/yellow]")
        raise typer.Exit(2)
    try:
        from repocache.tui import RepoCacheApp
    except ImportError as error:
        console.print(f"[red]Textual is unavailable: {error}[/red]")
        console.print("Reinstall the package with ./install.sh.")
        raise typer.Exit(2)
    RepoCacheApp(auto_refresh=auto_refresh, refresh_interval=interval).run()


@app.callback()
def main(ctx: typer.Context,
         version: bool = typer.Option(False, "--version", help="Show the version", is_eager=True),
         json_output: bool = typer.Option(False, "--json", help="Machine-readable output")) -> None:
    ctx.ensure_object(dict)["json"] = json_output
    if version:
        console.print(f"REPOCACHE Control Center {__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        if not json_output and sys.stdout.isatty() and sys.stdin.isatty():
            tui_launch()
        else:
            show_status(ctx, json_output=True)


@app.command("dashboard")
def dashboard(ctx: typer.Context, auto: bool = typer.Option(True, "--auto/--no-auto", help="Refresh automatically"),
              interval: int = typer.Option(15, "--interval", help="5, 15, 30 or 60 seconds")) -> None:
    """Open the interactive terminal/SSH dashboard."""
    _require_text_output(ctx)
    if interval not in (5, 15, 30, 60):
        raise typer.BadParameter("Interval must be 5, 15, 30 or 60 seconds")
    tui_launch(auto_refresh=auto, interval=interval)


VENDOR_NGINX_LABEL = "Vendor NGINX (nginx.service)"
MANAGED_NGINX_NOTE = "Managed NGINX observation: unverified"
DIRECT_CONFIG_SOURCE = "NGINX files (direct read)"


def diagnostic_value(value: object) -> str:
    """Keep displayed source values on one line and free of control characters."""
    return "".join(char if char.isprintable() else "�" for char in str(value))


def diagnostic_disk(disk: Dict[str, Any]) -> str:
    """Report available space directly because the filesystem may reserve blocks."""
    percent = disk.get("percent")
    suffix = f" ({percent}%)" if percent is not None else ""
    return (f"Used: {human_bytes(disk.get('used'))}{suffix}\n"
            f"Total: {human_bytes(disk.get('total'))}\n"
            f"Free: {human_bytes(disk.get('free'))}")


def nginx_default_context(config: Settings, flag: str) -> str:
    return f"{diagnostic_value(config.nginx_bin)} {flag} (executable's default context)"


def diagnostic_discovery(config: Settings, source: str) -> str:
    if config.nginx_dump_file:
        return f"Dump override: {diagnostic_value(config.nginx_dump_file)}"
    if source == DIRECT_CONFIG_SOURCE:
        return f"Direct read from {diagnostic_value(config.nginx_conf)}"
    if source == "nginx -T":
        return nginx_default_context(config, "-T")
    if source == "nginx -T (partial)":
        return f"Partial dump: {nginx_default_context(config, '-T')}"
    if source == "unavailable":
        return f"Unavailable ({nginx_default_context(config, '-T')}; direct read unsuccessful)"
    return "Unknown discovery source"


def diagnostic_check_text(item: Dict[str, str], config: Settings) -> tuple[str, str]:
    name, detail = item["name"], diagnostic_value(item["detail"])
    if name == "NGINX service":
        return VENDOR_NGINX_LABEL, detail
    if name == "NGINX syntax":
        detail = detail.removesuffix(". Run sudo repocache config check")
        return name, f"{nginx_default_context(config, '-t')} · {detail}"
    if name == "Filesystem cache":
        return "Cache filesystem", f"{diagnostic_value(config.cache_dir)} · {detail}"
    if name == "Metrics log":
        return "Metrics log file/access check", detail
    if name == "Repository discovery":
        if config.nginx_dump_file:
            return name, f"{diagnostic_discovery(config, '')} · {detail}"
        count, marker, summary = detail.partition(" proxy_pass routes · source: ")
        if marker and count.isascii() and count.isdecimal():
            source, separator, qualifiers = summary.partition(" · ")
            discovery = diagnostic_discovery(config, source)
            return name, f"{discovery} · {count} proxy_pass routes{separator}{qualifiers}"
        return name, f"{diagnostic_discovery(config, 'unavailable')} · {detail}"
    return name, detail


@app.command("status")
def show_status(ctx: typer.Context, json_output: bool = typer.Option(False, "--json", help="JSON format")) -> None:
    """Show NGINX, repository, disk and metrics status."""
    config = settings()
    report = snapshot(config)
    if _json_enabled(ctx, json_output):
        emit_json(report)
        return
    table = Table(title="◈ REPOCACHE · Overview", border_style="cyan")
    table.add_column("Component", style="cyan", no_wrap=True)
    table.add_column("Status / value", overflow="fold")
    table.add_row(VENDOR_NGINX_LABEL, indicator(report["service"]))
    table.add_row("Proxy repositories", str(len(report["repos"])) if report["nginx_config_readable"] else "N/A (discovery unavailable)")
    disk = report["disk"]
    table.add_row("Cache filesystem", diagnostic_disk(disk) if disk["ok"] else "N/A")
    table.add_row("Cache path", Text(diagnostic_value(disk.get("path", config.cache_dir))))
    m = report["metrics"]
    table.add_row("Requests (24h sample)", str(m["requests"]) if m["requests"] is not None else "N/A")
    table.add_row("Cache HIT (24h sample)", f"{m['hit_rate']}%" if m["hit_rate"] is not None else "N/A")
    table.add_row("Est. HIT body (24h sample)", hit_body_estimate(m))
    table.add_row("Log sample source", Text(diagnostic_value(m.get("source", config.metrics_log))))
    discovery = diagnostic_discovery(config, report["nginx_config_source"])
    validation = "" if report["nginx_config_validated"] else " · syntax unverified"
    table.add_row("NGINX discovery", Text(discovery + validation))
    console.print(table)
    console.print(Text(MANAGED_NGINX_NOTE, style="dim"))


@system_app.command("status")
def system_status(ctx: typer.Context,
                  json_output: bool = typer.Option(False, "--json", help="JSON format")) -> None:
    """Show aggregated server state without modifying the host."""
    show_status(ctx, json_output=json_output)


@repos_app.command("ls", hidden=True)
@repos_app.command("list")
def repos_list(ctx: typer.Context, json_output: bool = typer.Option(False, "--json")) -> None:
    """Discover proxy_pass routes (nginx -T or direct include-file reads)."""
    config = settings()
    data = nginx_config(config)
    repos = discover_repos(data["stdout"])
    if _json_enabled(ctx, json_output):
        emit_json({"ok": data["ok"], "validated": data["validated"],
                   "source": data["source"], "partial": data["partial"],
                   "warnings": data["warnings"], "repos": repos,
                   "error": data["stderr"] if not data["validated"] else ""})
        return
    validation = "syntax validated" if data["validated"] else "syntax unverified"
    console.print(Text(f"Discovery: {diagnostic_discovery(config, data['source'])} · {validation}"))
    if not data["ok"]:
        console.print(Text("Could not read configuration: " +
                           (data["stderr"] or "; ".join(data["warnings"])), style="yellow"))
    if data["partial"]:
        console.print(Text("Warning: only some NGINX include files could be read.", style="yellow"))
    table = Table(title="◈ Configured repositories", border_style="blue")
    table.add_column("Name", style="cyan")
    table.add_column("Location")
    table.add_column("proxy_pass")
    for repo in repos:
        table.add_row(*(Text(diagnostic_value(repo[key])) for key in ("name", "path", "upstream")))
    console.print(table)
    if not repos:
        console.print("[yellow]No proxy_pass locations found. The configuration may use dynamic upstreams or be inaccessible.[/yellow]")


def find_repo(ctx: typer.Context, name: str) -> Dict[str, str]:
    result = nginx_config(settings())
    repos = discover_repos(result["stdout"])
    matches = [item for item in repos if item["name"] == name or item["path"] == name]
    if not matches:
        # Discovery failure or partial results are not proof of absence.
        if not result["ok"] or result.get("partial"):
            _cli_error(ctx, "REPOSITORY_LOOKUP_UNAVAILABLE",
                       "Repository discovery is unavailable or incomplete.")
        _cli_error(ctx, "REPOSITORY_NOT_FOUND", f"Repository '{name}' not found.")
    return matches[0]


@repos_app.command("info", hidden=True)
@repos_app.command("show")
def repo_info(ctx: typer.Context, name: str, json_output: bool = typer.Option(False, "--json")) -> None:
    """Show a repository location and its upstream."""
    repo = find_repo(ctx, name)
    if _json_enabled(ctx, json_output):
        emit_json({"ok": True, "repo": repo})
        return
    table = Table(title=repo["name"], show_header=False)
    for label, key in [("Location", "path"), ("Upstream", "upstream")]:
        table.add_row(label, Text(repo[key]))
    console.print(table)


@repos_app.command("test")
def repo_test(ctx: typer.Context, name: str, json_output: bool = typer.Option(False, "--json")) -> None:
    """Test upstream DNS, HTTP and TLS; does NOT test the local proxy end to end."""
    repo = find_repo(ctx, name)
    result = check_upstream(repo)
    data = {"repo": repo, **result}
    if _json_enabled(ctx, json_output):
        emit_json(data)
    else:
        console.print(Panel(f"[{('green' if result['result']=='OK' else 'yellow' if result['result']=='WARN' else 'red')}]{result['result']}[/] — {result['detail']}", title="Upstream diagnostics"))
        console.print("[dim]This test contacts the upstream; it does not verify the local proxy route.[/dim]")
    if result["result"] == "FAIL":
        raise typer.Exit(1)


@cache_app.command("stats")
def cache_stats(ctx: typer.Context, json_output: bool = typer.Option(False, "--json")) -> None:
    """Show filesystem usage for the cache mount (not cache file sizes)."""
    config = settings()
    data = disk_status(config.cache_dir)
    if _json_enabled(ctx, json_output):
        emit_json(data)
        return
    path = diagnostic_value(data.get("path", config.cache_dir))
    if not data["ok"]:
        console.print(Text(f"Cache filesystem at {path}: {diagnostic_value(data.get('reason', 'Unavailable'))}",
                           style="red"))
        raise typer.Exit(1)
    body = Text(path + "\n", style="cyan")
    body.append(diagnostic_disk(data) + "\n")
    body.append(data["note"], style="dim")
    console.print(Panel(body, title="Cache filesystem", border_style="cyan"))


def parse_period(period: str) -> int:
    options = {"1h": 1, "6h": 6, "24h": 24, "7d": 168, "30d": 720}
    if period not in options:
        raise typer.BadParameter("Use: 1h, 6h, 24h, 7d or 30d")
    return options[period]


@metrics_app.callback(invoke_without_command=True)
def metrics_legacy(ctx: typer.Context,
                   period: str = typer.Option("24h", "--period", "-p",
                                              help="Legacy metrics period"),
                   repo: Optional[str] = typer.Option(None, "--repo",
                                                       help="Legacy repository filter"),
                   json_output: bool = typer.Option(False, "--json",
                                                    help="JSON format")) -> None:
    """Preserve the prior bare 'metrics' invocation during CLI migration."""
    if ctx.invoked_subcommand is None:
        show_metrics(ctx, period=period, repo=repo, json_output=json_output)


@metrics_app.command("show")
def show_metrics(ctx: typer.Context, period: str = typer.Option("24h", "--period", "-p", help="1h / 6h / 24h / 7d / 30d"),
                 repo: Optional[str] = typer.Option(None, "--repo", help="Filter by repository path"),
                 json_output: bool = typer.Option(False, "--json")) -> None:
    """Display request statistics and histogram from JSON logs."""
    config = settings()
    data = metrics_report(config, hours=parse_period(period), repo=repo)
    if _json_enabled(ctx, json_output):
        emit_json(data)
        return
    title = f"◈ Metrics · {period} (log sample)" if data["available"] else "Metrics unavailable"
    console.print(Text(f"Log sample source: {diagnostic_value(data.get('source', config.metrics_log))}",
                       style="dim"))
    table = Table(title=title, border_style="cyan" if data["available"] else "yellow", show_header=False)
    for label, key in [("Requests", "requests"), ("Cache HIT", "hit"),
                       ("Cache MISS", "miss"), ("Cache BYPASS", "bypass")]:
        count = data[key]
        table.add_row(label, str(count) if count is not None else "N/A")
    for label, value in [("Sample quality", data.get("coverage", "unknown")),
                         ("HIT rate", f"{data['hit_rate']}%" if data["hit_rate"] is not None else "N/A"),
                         ("HTTP 5xx", str(data["errors_5xx"]) if data["errors_5xx"] is not None else "N/A"),
                         ("Bytes served (when recorded)", human_bytes(data["bytes_sent"])),
                         ("Estimated HIT body", hit_body_estimate(data)),
                         ("Average request time", f"{data['avg_request_ms']} ms" if data["avg_request_ms"] is not None else "N/A")]:
        table.add_row(label, value)
    console.print(table)
    rows = data["series"]
    if rows:
        nonzero = max(row["requests"] for row in rows)
        unit = "day (UTC, partial boundary days)" if data["series_unit"] == "day" else "hour · UTC"
        graph = Table(title=f"Requests / {unit}", show_header=False, box=None)
        for row in rows[-32:] if data["series_unit"] == "day" else rows[-24:]:
            count = row["requests"]
            bar_size = round(count / nonzero * 25) if nonzero else 0
            label = row["hour"][5:10] if data["series_unit"] == "day" else row["hour"][5:16].replace("T", " ")
            graph.add_row(label, Text("█" * bar_size, style="cyan"), str(count))
        console.print(graph)
    console.print(f"[dim]{data['detail']}[/dim]")
    if data["truncated"]:
        console.print("[yellow]Log sample was truncated; history may be incomplete.[/yellow]")


@app.command("health")
def health(ctx: typer.Context, deep: bool = typer.Option(False, "--deep", help="Include external upstream probes"),
           json_output: bool = typer.Option(False, "--json")) -> None:
    """Check NGINX, logs and cache; --deep performs external requests."""
    config = settings()
    data = health_report(config, deep=deep)
    if _json_enabled(ctx, json_output):
        emit_json(data)
    else:
        table = Table(title="◈ REPOCACHE Diagnostics", border_style="cyan")
        table.add_column("Check", style="cyan")
        table.add_column("Result")
        table.add_column("Details", overflow="fold")
        for item in data["checks"]:
            name, detail = diagnostic_check_text(item, config)
            table.add_row(Text(name), indicator(item["result"]), Text(detail or "-"))
        console.print(table)
        console.print(Text(MANAGED_NGINX_NOTE, style="dim"))
        if deep:
            console.print("[dim]Upstream probes do not verify access through the REPOCACHE address.[/dim]")
    if not data["ok"]:
        raise typer.Exit(1)


@system_app.command("check")
def system_check(ctx: typer.Context,
                 deep: bool = typer.Option(False, "--deep", help="Probe upstreams"),
                 json_output: bool = typer.Option(False, "--json", help="JSON format")) -> None:
    """Run server diagnostics (upstream probes only with --deep)."""
    health(ctx, deep=deep, json_output=json_output)


@logs_app.command("tail")
def logs_tail(ctx: typer.Context, lines: int = typer.Option(15, "--lines", "-n", min=1, max=200),
              json_output: bool = typer.Option(False, "--json")) -> None:
    """Display the last NDJSON lines from the metrics log."""
    path = settings().metrics_log
    try:
        content, _ = _tail_bytes(path)
    except OSError as error:
        _cli_error(ctx, "LOG_READ_FAILED", "Could not read the metrics log.")
    selected = content[-lines:]
    if _json_enabled(ctx, json_output):
        emit_json({"lines": selected, "path": str(path)})
    else:
        for line in selected:
            try:
                value = json.loads(line)
                console.print_json(json.dumps(value, ensure_ascii=False))
            except ValueError:
                console.print(Text(line))


@logs_app.command("follow")
def logs_follow(ctx: typer.Context) -> None:
    """Follow the log (including rotation); press Ctrl+C to stop."""
    _require_text_output(ctx)
    path = settings().metrics_log
    console.print(f"[cyan]Following {path}[/cyan] — Ctrl+C to quit")
    stream = None
    try:
        while True:
            try:
                stat = path.stat()
                if stream is None or os.fstat(stream.fileno()).st_ino != stat.st_ino:
                    if stream:
                        stream.close()
                    stream = path.open("r", encoding="utf-8", errors="replace")
                    stream.seek(0, os.SEEK_END)
                line = stream.readline()
                if line:
                    console.print(Text(line.rstrip("\n")))
                else:
                    if stream.tell() > stat.st_size:
                        stream.seek(0)
                    time.sleep(0.3)
            except FileNotFoundError:
                if stream:
                    stream.close()
                    stream = None
                time.sleep(1)
    except KeyboardInterrupt:
        return
    except PermissionError as error:
        console.print(f"[red]Read error: {error}[/red]")
        raise typer.Exit(1)
    finally:
        if stream:
            stream.close()


@service_app.command("status")
def service_show(ctx: typer.Context) -> None:
    """Show NGINX status via systemctl."""
    _require_text_output(ctx)
    state = service_status()
    console.print(VENDOR_NGINX_LABEL + ":", indicator(state))
    console.print(Text(MANAGED_NGINX_NOTE, style="dim"))
    if state != "active":
        raise typer.Exit(1)


def _has_managed_nginx_control() -> bool:
    for path in (
        "/usr/libexec/repocache/server-control-worker",
        "/run/repocache/server-control.sock",
        "/var/lib/repocache/server",
        "/etc/nginx/conf.d/repocache-managed.conf",
    ):
        try:
            os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError:
            # An inaccessible managed installation must not silently fall
            # back to direct, operator-owned NGINX service commands.
            return True
        return True
    return False


@service_app.command("reload")
def service_reload(ctx: typer.Context, yes: bool = typer.Option(False, "--yes", help="Explicit, non-interactive acknowledgement")) -> None:
    """Run nginx -t before reloading the NGINX service."""
    _require_text_output(ctx)
    if not yes:
        console.print("[yellow]Reload refused: pass --yes explicitly; no changes made.[/yellow]")
        raise typer.Exit(2)
    if _has_managed_nginx_control():
        try:
            from repocache.server_native_root_control_client_v1 import request_native_fixed_v2
        except ImportError:
            console.print("[red]Managed NGINX control is unavailable.[/red]")
            raise typer.Exit(1) from None
        try:
            request_native_fixed_v2("RELOAD_V2")
        except (OSError, ValueError):
            console.print("[red]Managed NGINX reload failed or could not be confirmed.[/red]")
            raise typer.Exit(1) from None
        console.print("[green]Reload completed successfully.[/green]")
        return
    console.print("[yellow]Operation: nginx -t → systemctl reload nginx[/yellow]")
    result = command([settings().nginx_bin, "-t"], timeout=12)
    if not result["ok"]:
        console.print(f"[red]Invalid NGINX configuration. Reload skipped. {result['stderr']}[/red]")
        raise typer.Exit(1)
    result = command(["systemctl", "reload", "nginx"], timeout=15)
    if result["ok"]:
        console.print("[green]Reload completed successfully.[/green]")
    else:
        console.print(f"[red]Reload failed: {result['stderr']}[/red]")
        raise typer.Exit(1)


@config_app.command("check")
def config_check(ctx: typer.Context) -> None:
    """Run nginx -t without modifying configuration."""
    _require_text_output(ctx)
    config = settings()
    result = command([config.nginx_bin, "-t"], timeout=12)
    console.print(Text(f"Syntax check: {nginx_default_context(config, '-t')}", style="dim"))
    console.print(Text(result["stderr"] or result["stdout"]))
    if not result["ok"]:
        raise typer.Exit(1)



def _read_server_install_request(
    ctx: typer.Context, file: Path, json_output: bool,
) -> dict:
    """Bounded read-only v1 JSON parser shared by validate and preflight.

    File failures are redacted before any host observation. A final symlink,
    directory or blocking special file is never accepted as configuration.
    """
    from repocache.server_install_v1 import (
        MAX_DOCUMENT_BYTES, InstallInputError, parse_install_bytes,
    )

    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(file, flags)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise OSError("Not a regular file")
            payload = stream.read(MAX_DOCUMENT_BYTES + 1)
    except (OSError, ValueError):
        _cli_error(ctx, "CONFIG_UNAVAILABLE", "Cannot read a regular configuration file.",
                   status=2, local_json=json_output)
    try:
        return parse_install_bytes(payload, for_apply=False)
    except (InstallInputError, ValueError):
        _cli_error(ctx, "CONFIG_INVALID", "Configuration failed strict v1 validation.",
                   status=2, local_json=json_output)


def _show_zone_targets(candidate: dict) -> None:
    from repocache.server_install_v1 import active_zone_targets

    count, default, total = active_zone_targets(candidate)
    console.print(f"Active zones in file: {count}")
    console.print(f"Default per zone: {default} bytes")
    console.print(f"Combined target: {total} bytes")
    if total > default:
        console.print("WARNING: Combined target exceeds the per-zone default.")
        console.print("Check available space and the free-space reserve before activation.")
    console.print("Targets exclude omitted repositories and retained data.")
    console.print("NGINX applies limits asynchronously. Disk usage can exceed the target.")


@config_app.command("validate")
def config_validate(
    ctx: typer.Context,
    file: Path = typer.Option(..., "--file", help="Read-only server-install v1 JSON input"),
    json_output: bool = typer.Option(False, "--json", help="One bounded v1 JSON result"),
) -> None:
    """Validate a complete proposed server configuration without applying it."""
    candidate = _read_server_install_request(ctx, file, json_output)
    summary = {
        "ok": True, "status": "VALIDATION_ONLY",
        "kind": "repocache.server.install",
        "repository_count": len(candidate["repositories"]),
        "active_intent_count": sum(
            repo["desired_state"] == "active" for repo in candidate["repositories"]
        ),
        "authorizes_installation": False,
    }
    if _json_enabled(ctx, json_output):
        emit_json(summary)
    else:
        console.print("Validated server-install v1 input (read-only; no activation).")
        console.print(f"Repositories: {summary['repository_count']}")
        _show_zone_targets(candidate)
        console.print("No NGINX configuration, service or catalog has been changed.")


@deployment_app.command("preflight")
def deployment_preflight(
    ctx: typer.Context,
    file: Path = typer.Option(..., "--file", help="Strict server-install v1 JSON input"),
    json_output: bool = typer.Option(False, "--json", help="One redacted v1 JSON result"),
) -> None:
    """Report local host observations; never authorize or perform installation."""
    # The configuration parser must succeed before *any* local host probing.
    candidate = _read_server_install_request(ctx, file, json_output)
    from repocache.server_host_checks_v1 import inspect_deployment_host
    from repocache.server_preflight_guidance_v1 import explain_native_preflight
    from repocache.server_install_v1 import InstallInputError

    try:
        report = inspect_deployment_host(candidate, intent="inspect")
        guidance = explain_native_preflight(report)
    except (InstallInputError, OSError, UnicodeError, TypeError, ValueError):
        _cli_error(ctx, "PREFLIGHT_UNAVAILABLE",
                   "Read-only native host observations could not be verified.",
                   status=1, local_json=json_output)

    # This stage deliberately cannot give a GO, even if every local probe PASSes:
    # native package trust (#27), rollout/state ownership and execution gates
    # are separate. A partial report must not be mistaken for a readiness token.
    status = "FAIL" if report.has_failures else "NOT_VERIFIED"
    message = ("Native preflight found a failed local check."
               if report.has_failures else
               "Native preflight is partial; installation is not authorized.")
    result = {
        "ok": False, "status": status,
        "kind": "repocache.server.native-preflight.partial",
        "can_install": False, "authorizes_installation": False,
        "checks": list(guidance),
        "error": {"code": "PREFLIGHT_NOT_READY", "message": message},
    }
    if _json_enabled(ctx, json_output):
        emit_json(result)
    else:
        console.print("Read-only deployment preflight (no installation or activation).")
        _show_zone_targets(candidate)
        for item in guidance:
            console.print(
                f"{item['status']} [{item['code']}]: {item['guidance']}"
            )
        typer.echo(f"ERROR [PREFLIGHT_NOT_READY]: {message}", err=True)
    raise typer.Exit(1)


@deployment_app.command("rollback")
def deployment_rollback(
    ctx: typer.Context,
    yes: bool = typer.Option(
        False, "--yes", help="Explicit non-interactive recovery acknowledgement",
    ),
    json_output: bool = typer.Option(
        False, "--json", help="One bounded v1 JSON result",
    ),
) -> None:
    """Recover only an interrupted native v2 WAL; never revert a released version.

    This delegates one fixed RECOVER_V2 request to the OS-authorized,
    root-owned socket. It has no direct service/NGINX/FS fallback, never
    retries a transport-unknown outcome, and cannot repair APT/DNF effects.
    """
    if not yes:
        _cli_error(
            ctx, "ACKNOWLEDGEMENT_REQUIRED",
            "Native recovery requires explicit --yes; no changes made.",
            status=2, local_json=json_output,
        )
    try:
        from repocache.server_native_root_control_client_v1 import (
            request_native_fixed_v2,
        )
        response = request_native_fixed_v2("RECOVER_V2")
    except (ImportError, OSError, ValueError):
        _cli_error(
            ctx, "NATIVE_RECOVERY_UNCONFIRMED",
            "Native recovery was refused or its outcome could not be confirmed; "
            "inspect the protected state before retrying.",
            status=1, local_json=json_output,
        )
    if (type(response) is not dict
            or response.get("status") not in ("CLEAN", "RECOVERED")
            or response.get("transaction_completed") is not True):
        _cli_error(
            ctx, "NATIVE_RECOVERY_UNCONFIRMED",
            "Native recovery outcome could not be confirmed.",
            status=1, local_json=json_output,
        )
    report = {
        "kind": "repocache.server.native-recovery",
        "status": response["status"],
        "native_operation": "RECOVER_V2",
        "transaction_completed": True,
        "pending_transaction_recovered": response["status"] == "RECOVERED",
        "reverts_completed_release": False,
        "authorizes_native_package_replay": False,
    }
    if _json_enabled(ctx, json_output):
        emit_json(report)
    elif response["status"] == "CLEAN":
        console.print("Native v2 state is clean; no recovery was necessary.")
    else:
        console.print("Interrupted native v2 transaction recovered.")


@config_app.command("show")
def config_show(ctx: typer.Context) -> None:
    """Show configuration sources and paths (without credentials)."""
    _require_text_output(ctx)
    config = settings()
    table = Table(show_header=False, title="REPOCACHE data sources")
    table.add_column()
    table.add_column(overflow="fold")
    table.add_row("Cache filesystem path", Text(diagnostic_value(config.cache_dir)))
    table.add_row("Log sample path", Text(diagnostic_value(config.metrics_log)))
    table.add_row("Syntax check", Text(nginx_default_context(config, "-t")))
    table.add_row("Repository discovery", Text(diagnostic_discovery(config, "nginx -T")))
    if not config.nginx_dump_file:
        table.add_row("Configured direct-read fallback", Text(diagnostic_value(config.nginx_conf)))
    console.print(table)



def _discover_updates(as_json: bool, *, list_all: bool) -> Optional[Dict[str, Any]]:
    """Return a successful report for text rendering. Handle JSON and refusals here."""
    from repocache import updater

    try:
        result = updater.list_versions() if list_all else updater.check()
    except updater.UpdateError:
        message = "Cannot verify the local installation. Check the installed manifest and version."
        if as_json:
            emit_json({"ok": False, "performed": False, "error": message}, compact=not list_all)
        else:
            typer.echo(message, err=True)
        raise typer.Exit(1)

    status = result["status"]
    code = {"up-to-date": 0, "update-available": 0, "authentication-required": 2,
            "offline": 3, "invalid-release": 4, "error": 5}.get(status, 5)
    if as_json:
        report = {**result, "ok": code == 0}
        if code:
            report["error"] = result["message"]
        emit_json(report, compact=not list_all)
    elif code:
        typer.echo(f"{status} · {result['message']}", err=True)
    if code:
        raise typer.Exit(code)
    return None if as_json else result


@update_app.command("check")
def update_check(ctx: typer.Context, json_output: bool = typer.Option(False, "--json")) -> None:
    """Compare the installed version with published stable release metadata (read-only)."""
    result = _discover_updates(_json_enabled(ctx, json_output), list_all=False)
    if result is not None:
        console.print(Text(
            f"Installed: {result['installed_version']} · Latest: {result['latest_version'] or 'unknown'}"
            f" · {result['status']} · {result['message']}"
        ))


@update_app.command("list")
def update_list(ctx: typer.Context, json_output: bool = typer.Option(False, "--json")) -> None:
    """List published stable release assets and conservative compatibility."""
    result = _discover_updates(_json_enabled(ctx, json_output), list_all=True)
    if result is not None:
        if result["releases"]:
            table = Table(title="◈ REPOCACHE · GitHub Releases")
            table.add_column("Version")
            table.add_column("Installed")
            table.add_column("Latest")
            table.add_column("Compatibility")
            for release in result["releases"]:
                table.add_row(release["version"], "yes" if release["installed"] else "",
                              "yes" if release["latest"] else "",
                              release["compatibility"] + ": " + release["compatibility_reason"])
            console.print(table)
        else:
            console.print(Text(result["status"] + " · " + result["message"], style="yellow"))
        if not any(x["installed"] for x in result["releases"]):
            console.print("Installed locally: " + result["installed_version"] + " (not in discoverable releases)")


@update_app.callback(invoke_without_command=True)
def update_main(ctx: typer.Context,
                version: Optional[str] = typer.Option(
                    None, "--version", help="Install the selected stable X.Y.Z release"),
                bundle: Optional[Path] = typer.Option(
                    None, "--bundle", help="Use an already obtained local tar.gz bundle"),
                checksum: Optional[Path] = typer.Option(
                    None, "--checksum", help="Matching local SHA-256 checksum file"),
                manifest: Optional[Path] = typer.Option(
                    None, "--manifest", help="Publisher-signed release manifest"),
                signature: Optional[Path] = typer.Option(
                    None, "--signature", help="Detached Ed25519 manifest signature"),
                wheels: Optional[Path] = typer.Option(
                    None, "--wheelhouse", help="Signed, hash-pinned offline dependencies"),
                yes: bool = typer.Option(
                    False, "--yes", help="Non-interactive acknowledgement (no prompts)"),
                json_output: bool = typer.Option(False, "--json", help="JSON status")) -> None:
    """Install a compatible, verified release; refuse uncertain downgrades."""
    if ctx.invoked_subcommand is not None:
        return
    _perform_signed_update(
        ctx, version=version, bundle=bundle, checksum=checksum,
        manifest=manifest, signature=signature, wheels=wheels,
        json_output=json_output)


def _perform_signed_update(ctx: typer.Context, *, version: Optional[str],
                           bundle: Optional[Path], checksum: Optional[Path],
                           manifest: Optional[Path], signature: Optional[Path],
                           wheels: Optional[Path], json_output: bool) -> None:
    """Single existing authenticated updater path for legacy and v1 CLI."""
    from repocache.updater import apply, UpdateError, UpdateBusyError
    from repocache.releases import DiscoveryError
    try:
        result = apply(version=version, bundle=bundle, checksum=checksum,
                       manifest=manifest, signature=signature, wheels=wheels)
    except (UpdateError, DiscoveryError, OSError) as exc:
        status = ("busy" if isinstance(exc, UpdateBusyError) else
                  exc.status if isinstance(exc, DiscoveryError) else "error")
        response = {"ok": False, "status": status, "error": str(exc),
                    "performed": False, "retryable": status == "busy"}
        if _json_enabled(ctx, json_output):
            emit_json(response)
        else:
            console.print(Text("Update refused: " + str(exc), style="red"))
        raise typer.Exit(75 if status == "busy" else 2)
    if _json_enabled(ctx, json_output):
        emit_json(result)
    else:
        console.print(f"REPOCACHE {result['version']}: {result['status']} "
                      f"(previously {result['previous_version']})")


@update_app.command("install")
def update_install(
        ctx: typer.Context,
        version: str = typer.Argument(..., help="Exact stable X.Y.Z release version"),
        bundle: Optional[Path] = typer.Option(
            None, "--bundle", help="Verified local release tar.gz bundle"),
        checksum: Optional[Path] = typer.Option(
            None, "--checksum", help="Matching local SHA-256 checksum"),
        manifest: Optional[Path] = typer.Option(
            None, "--manifest", help="Owner-signed release manifest"),
        signature: Optional[Path] = typer.Option(
            None, "--signature", help="Detached Ed25519 manifest signature"),
        wheels: Optional[Path] = typer.Option(
            None, "--wheelhouse", help="Signed, hash-pinned offline dependencies"),
        json_output: bool = typer.Option(False, "--json", help="JSON status")) -> None:
    """Install exactly one verified compatible release (no implicit latest)."""
    from repocache import releases

    # Validate before updater locks, network requests, filesystem writes or
    # installation. The updater still owns signing and compatibility checks.
    if (len(version) > 64 or version == "0.0.0" or
            releases._version("v" + version) is None):
        _cli_error(ctx, "INVALID_VERSION", "Expected a stable X.Y.Z version.",
                   status=2, local_json=json_output)
    _perform_signed_update(
        ctx, version=version, bundle=bundle, checksum=checksum,
        manifest=manifest, signature=signature, wheels=wheels,
        json_output=json_output)


@catalog_app.command("publish")
def catalog_publish(
        ctx: typer.Context,
        server: str = typer.Option(..., "--server", help="Public HTTPS origin of this cache server"),
        approvals: Path = typer.Option(..., "--approvals", help="Administrator-reviewed JSON allowlist"),
        output: Path = typer.Option(..., "--output", help="Static catalog.json file to replace"),
        json_output: bool = typer.Option(False, "--json", help="Machine-readable output")) -> None:
    """Atomically export approved HTTPS routes without changing NGINX."""
    from repocache.catalog import CatalogError, build_catalog, load_approvals, publish_catalog
    try:
        approved = load_approvals(approvals)
        data = build_catalog(nginx_config(settings()), approved, server)
        publish_catalog(data, output)
    except (CatalogError, OSError) as exc:
        if _json_enabled(ctx, json_output):
            emit_json({"ok": False, "error": str(exc)})
        else:
            console.print("[red]Catalog not published: " + str(exc) + "[/red]")
        raise typer.Exit(2)
    result = {"ok": True, "schema": data["schema"],
              "published_repositories": len(data["repositories"]), "output": str(output)}
    if _json_enabled(ctx, json_output):
        emit_json(result)
    else:
        console.print(f"[green]Published {result['published_repositories']} approved routes to {output}[/green]")


if __name__ == "__main__":
    app()
