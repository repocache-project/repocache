"""Client diagnostics are noninteractive, privacy-preserving and read-only."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call

import pytest

spec = importlib.util.spec_from_file_location(
    "public_client", Path(__file__).resolve().parents[1] / "client/repocache_client.py")
client = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(client)
SERVER = "https://cache.example.org"


@pytest.fixture
def host(tmp_path):
    apt = tmp_path / "etc/apt"
    (apt / "sources.list.d").mkdir(parents=True)
    (tmp_path / "etc/yum.repos.d").mkdir(parents=True)
    (tmp_path / "etc/os-release").write_text('ID=debian\nVERSION_ID="13"\n')
    (tmp_path / "etc/repocache-client").mkdir()
    (tmp_path / "etc/repocache-client/config.json").write_text(
        json.dumps({"server": SERVER}))
    (apt / "sources.list").write_text(
        "deb [arch=amd64] https://deb.debian.org/debian trixie main\n")
    (apt / "sources.list.d/disabled.sources").write_text(
        "Types: deb\nURIs: https://example.org/repo/\nEnabled: no\n")
    (tmp_path / "etc/yum.repos.d/cache.repo").write_text(
        "[cache]\nbaseurl=https://cache.example.org/linux/\nenabled=1\n"
        "[disabled]\nbaseurl=https://other.example.org/pkg/\nenabled=0\n")
    return tmp_path


def test_apt_and_dnf_read_only_inventory(host):
    repos = client.discover(host, SERVER)
    assert len(repos) == 4
    assert {r["name"]: r["route"] for r in repos}["cache"] == "repocache"
    assert not next(r for r in repos if r["name"].startswith("disabled.sources"))["enabled"]


@pytest.mark.parametrize("origin", [
    "http://cache.example.org", "https://account:pass@cache.example.org",
    "https://cache.example.org/path", "https://cache.example.org?x=y",
    "https://cache.example.org#part", "https://cache.example.org:0",
])
def test_server_is_https_origin_without_credentials(origin):
    with pytest.raises(client.ClientError):
        client._server(origin)


def test_export_never_includes_url_credentials_or_internal_hosts(host):
    (host / "etc/apt/sources.list").write_text(
        "deb https://guest:synthetic@example.org/repo?session=untrusted stable main\n")
    payload = client._payload(client._distro(host),
                              client.discover(host, SERVER),
                              SERVER)
    serialized = json.dumps(payload)
    assert all(word not in serialized for word in ["synthetic", "session=", "guest", "hostname"])
    assert any(x["url"] == "https://example.org/repo" for x in payload["repositories"])


def test_export_requires_exclusive_new_file_with_private_permissions(host, tmp_path):
    output = tmp_path / "inventory.json"
    assert client.run(["repos", "submit", "--output", str(output)], root=host) == 0
    assert output.stat().st_mode & 0o077 == 0
    assert json.loads(output.read_text())["schema"] == 1
    assert client.run(["repos", "submit", "--output", str(output)], root=host) == 2


def test_remote_submission_is_not_implicitly_authorized(host):
    assert client.run(["repos", "submit"], root=host) == 2
    assert client.run(["repos", "submit", "--token-file", "/nonexistent"], root=host) == 2


def test_check_preserves_configuration_even_with_catalog(monkeypatch, host, capsys):
    monkeypatch.setattr(client, "_connectivity", lambda _: [
        {"name": "dns", "ok": True, "detail": "ok"},
        {"name": "https", "ok": True, "detail": "ok"}])
    monkeypatch.setattr(client, "_catalog", lambda _: {"schema": 1, "repositories": [
        {"upstream": "https://deb.debian.org/debian/",
         "cache": "https://cache.example.org/debian/"}]})
    before = {str(p): p.read_bytes() for p in host.rglob("*") if p.is_file()}
    assert client.run(["--json", "check"], root=host) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is True
    fallback = next(check for check in data["checks"] if check["name"] == "fallback")
    assert fallback["ok"] is False
    assert fallback["required"] is False
    assert "NOT VERIFIED" in fallback["detail"]
    assert {str(p): p.read_bytes() for p in host.rglob("*") if p.is_file()} == before


@pytest.fixture
def diagnostic(monkeypatch):
    # Keep both the clock and the identity local to the imported client.
    clock = SimpleNamespace(now=10.0)
    monkeypatch.setattr(client, "time", SimpleNamespace(monotonic=lambda: clock.now))
    monkeypatch.setattr(client, "os", SimpleNamespace(
        getuid=lambda: 1001, geteuid=lambda: 1001, getgid=lambda: 1001,
        getegid=lambda: 1001, getgroups=lambda: []))
    monkeypatch.setattr(client.socket, "getaddrinfo", Mock(side_effect=AssertionError))
    monkeypatch.setattr(client.socket, "socket", Mock(side_effect=AssertionError))
    clock.worker = MagicMock(returncode=0)
    clock.worker.__enter__.return_value = clock.worker
    monkeypatch.setattr(client.subprocess, "Popen", Mock(return_value=clock.worker))
    return clock


def test_dns_timeout_skips_catalog_and_preserves_sources(
        diagnostic, host, capsys, monkeypatch):
    def start(argv, **kwargs):
        assert argv == ["/usr/bin/python3", "-ISB", "-c", client._DIAGNOSTIC_DNS]
        assert kwargs["cwd"] == "/" and kwargs["env"] == {"LC_ALL": "C"}
        assert kwargs["close_fds"] and kwargs["start_new_session"]
        assert kwargs["stdin"] == kwargs["stdout"] == client.subprocess.PIPE
        assert kwargs["stderr"] == client.subprocess.DEVNULL
        diagnostic.now += 0.5
        return diagnostic.worker

    def blocked(request, *, timeout):
        assert json.loads(request) == ["cache.example.org", 443]
        assert timeout == 3.5
        raise client.subprocess.TimeoutExpired("resolver", timeout, output=b"sensitive diagnostic")

    client.subprocess.Popen.side_effect = start
    diagnostic.worker.returncode = None
    diagnostic.worker.communicate.side_effect = blocked
    monkeypatch.setattr(client, "_catalog", Mock(side_effect=AssertionError))
    before = {p: p.read_bytes() for p in host.rglob("*") if p.is_file()}
    assert client.run(["--server", SERVER, "--json", "check"], root=host) == 1
    diagnostic.worker.kill.assert_called_once()
    diagnostic.worker.__exit__.assert_called_once()
    data = capsys.readouterr()
    assert not data.err and "sensitive" not in data.out
    report = json.loads(data.out)
    assert report["error"]["code"] == "REQUIRED_CHECK_FAILED"
    assert report["checks"][0] == {
        "name": "dns", "ok": False, "detail": "DNS resolution failed"}
    assert report["checks"][1]["detail"] == "Skipped"
    assert report["repositories"]
    assert {p: p.read_bytes() for p in host.rglob("*") if p.is_file()} == before


@pytest.mark.parametrize("reply", [
    b"invalid", b"[]", b'[["cache.example.org",443]]', b'[["192.0.2.1",444]]',
    b'[["::1",443,0,true]]', json.dumps([["192.0.2.1", 443]] * 33).encode(),
])
def test_bad_resolver_reply_stops_before_connect(reply, diagnostic):
    diagnostic.worker.communicate.return_value = (reply, None)
    assert client._connectivity(SERVER)[0]["ok"] is False


@pytest.mark.parametrize("privileged", [True, False])
def test_late_dns_answer_is_rejected(diagnostic, privileged):
    def late(*args, **kwargs):
        diagnostic.now += 4
        addr = ("192.0.2.1", 443)
        if privileged:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", addr)]
        return json.dumps([addr]).encode(), None

    if privileged:
        client.os.geteuid = client.os.getuid = lambda: 0
        client.socket.getaddrinfo.side_effect = late
    else:
        diagnostic.worker.communicate.side_effect = late
    assert client._connectivity(SERVER)[0]["ok"] is False
    assert client.subprocess.Popen.called is not privileged


@pytest.mark.parametrize("result", [
    "success", "connect-expired", "timeout", "late", "untrusted",
])
def test_one_budget_for_dns_addresses_and_tls(monkeypatch, diagnostic, result):
    first, second = ("2001:db8::1", 8443, 0, 0), ("192.0.2.1", 8443)

    def resolve(request, *, timeout):
        assert timeout == 4
        assert json.loads(request) == ["cache.example.org", 8443]
        diagnostic.now += 0.5
        return json.dumps([first, second, first]).encode(), None

    def unavailable(address):
        diagnostic.now += 3.5 if result == "connect-expired" else 1
        raise OSError

    def connected(address):
        diagnostic.now += 0.5

    def handshake():
        if result == "timeout":
            raise TimeoutError
        if result == "untrusted":
            raise client.ssl.SSLCertVerificationError
        if result == "late":
            diagnostic.now += 2.5

    diagnostic.worker.communicate.side_effect = resolve
    ipv6, ipv4, tls = MagicMock(), MagicMock(), MagicMock()
    ipv6.connect.side_effect = unavailable
    ipv4.connect.side_effect = connected
    client.socket.socket.side_effect = [ipv6, ipv4]
    context = Mock()
    context.wrap_socket.return_value = tls
    tls.__enter__.return_value = tls
    tls.do_handshake.side_effect = handshake
    monkeypatch.setattr(client.ssl, "create_default_context", Mock(return_value=context))

    dns, https = client._connectivity(SERVER + ":8443")
    assert dns["ok"] and https["ok"] == (result == "success")
    client.subprocess.Popen.assert_called_once()
    diagnostic.worker.communicate.assert_called_once()
    diagnostic.worker.kill.assert_not_called()
    ipv6.settimeout.assert_called_once_with(3.5 / 3)
    ipv6.connect.assert_called_once_with(first)
    ipv6.__exit__.assert_called_once()
    if result == "connect-expired":
        client.socket.socket.assert_called_once_with(socket.AF_INET6, socket.SOCK_STREAM)
        context.wrap_socket.assert_not_called()
        return
    assert client.socket.socket.call_args_list == [
        call(socket.AF_INET6, socket.SOCK_STREAM), call(socket.AF_INET, socket.SOCK_STREAM)]
    ipv4.settimeout.assert_called_once_with(2.5 / 2)
    ipv4.connect.assert_called_once_with(second)
    client.ssl.create_default_context.assert_called_once_with()
    context.wrap_socket.assert_called_once_with(
        ipv4, server_hostname="cache.example.org", do_handshake_on_connect=False)
    tls.settimeout.assert_called_once_with(2.0)
    tls.do_handshake.assert_called_once()
    tls.__exit__.assert_called_once()
    ipv4.__exit__.assert_called_once()


def test_first_tcp_timeout_leaves_time_for_second_address_and_tls(monkeypatch, diagnostic):
    addresses = [("2001:db8::1", 443, 0, 0), ("192.0.2.1", 443)]
    diagnostic.worker.communicate.return_value = (json.dumps(addresses).encode(), None)
    ipv6, ipv4, tls = MagicMock(), MagicMock(), MagicMock()
    client.socket.socket.side_effect = [ipv6, ipv4]

    def blackhole(address):
        diagnostic.now += ipv6.settimeout.call_args.args[0]
        raise TimeoutError

    def reachable(address):
        diagnostic.now += 0.25

    ipv6.connect.side_effect = blackhole
    ipv4.connect.side_effect = reachable
    context = MagicMock()
    context.wrap_socket.return_value.__enter__.return_value = tls
    monkeypatch.setattr(client.ssl, "create_default_context", Mock(return_value=context))

    dns, https = client._connectivity(SERVER)
    assert dns["ok"] and https["ok"]
    ipv6.connect.assert_called_once_with(addresses[0])
    ipv6.settimeout.assert_called_once_with(2.0)
    ipv4.connect.assert_called_once_with(addresses[1])
    ipv4.settimeout.assert_called_once_with(2.0)
    tls.settimeout.assert_called_once_with(1.75)
    tls.do_handshake.assert_called_once()


def test_missing_catalog_is_only_a_warning(monkeypatch, host, capsys):
    monkeypatch.setattr(client, "_connectivity", lambda _: [
        {"name": "dns", "ok": True, "detail": "ok"},
        {"name": "https", "ok": True, "detail": "ok"}])
    def unavailable(_):
        raise client.ClientError("No validated catalog")
    monkeypatch.setattr(client, "_catalog", unavailable)
    assert client.run(["--json", "check"], root=host) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["compatibility_summary"]["unavailable"] >= 1


def test_mirror_list_is_local_and_fallback_is_preserved(host):
    mirror = host / "etc/apt/mirrors"
    mirror.mkdir()
    (mirror / "safe.txt").write_text(
        "https://cache.example.org/debian/\nhttps://deb.debian.org/debian/\n")
    (host / "etc/apt/sources.list").write_text(
        "deb mirror+file:/etc/apt/mirrors/safe.txt trixie main\n")
    repo = client.discover(host, SERVER)[0]
    assert repo["route"] == "mixed" and len(repo["urls"]) == 2
    payload = client._payload(client._distro(host), [repo], SERVER)
    assert len(payload["repositories"]) == 1
    assert "cache.example.org" not in payload["repositories"][0]["url"]


def test_repository_sources_are_never_followed_through_file_symlinks(host, tmp_path):
    secret = tmp_path / "outside"
    secret.write_text("deb https://outside.example.org/repo stable main\n")
    (host / "etc/apt/sources.list.d/foreign.list").symlink_to(secret)
    assert not any("outside.example" in json.dumps(x)
                   for x in client.discover(host, SERVER))


def test_sync_apply_refused_before_contacting_catalog(monkeypatch, host):
    def should_not_call(_):
        raise AssertionError("Unsafe apply should have failed before network access")
    monkeypatch.setattr(client, "_catalog", should_not_call)
    assert client.run(["repos", "sync", "--apply"], root=host) == 2


@pytest.mark.parametrize("action", (
    ("check",), ("repos", "list"), ("repos", "submit"), ("repos", "sync"),
))
def test_missing_server_fails_before_source_discovery_or_network(
        monkeypatch, tmp_path, capsys, action):
    monkeypatch.setattr(client, "discover", lambda *_: pytest.fail(
        "Missing server must fail before reading local sources"))
    monkeypatch.setattr(client, "_connectivity", lambda *_: pytest.fail(
        "Missing server must not contact network"))
    assert client.run(["--json", *action], root=tmp_path) == 2
    response = json.loads(capsys.readouterr().out)
    assert response["schema_version"] == 1
    assert response["ok"] is False
    assert response["error"]["code"] == "OPERATION_FAILED"
    assert "explicitly configured" in response["error"]["message"]
    assert not list(tmp_path.iterdir())


def test_explicit_empty_server_does_not_fall_back_to_config(host, capsys):
    assert client.run(["--json", "repos", "list", "--server", ""], root=host) == 2
    response = json.loads(capsys.readouterr().out)
    assert response["error"]["code"] == "OPERATION_FAILED"


@pytest.mark.parametrize("origin", (
    "https://cache.example.org:", "https://cache.example.org.",
    "https://bad_host.example.org", "https://cache..example.org",
    "https://0x7f000001", "https://127.1",
    "https://cache.example.org%0a.evil.org", "https://☃.example.org",
    " https://cache.example.org", "https://ca\\che.example.org",
    "https://cache.example.org?", "https://cache.example.org#",
    "https://cache.example.org/?", "https://cache.example.org/#",
))
def test_server_rejects_ambiguous_or_noncanonical_origin(origin):
    with pytest.raises(client.ClientError):
        client._server(origin)


def test_check_does_not_claim_mixed_urls_prove_native_fallback(
        monkeypatch, host, capsys):
    mirrors = host / "etc/apt/mirrors"
    mirrors.mkdir()
    (mirrors / "two.txt").write_text(
        "https://cache.example.org/debian/\n"
        "https://deb.debian.org/debian/\n")
    (host / "etc/apt/sources.list").write_text(
        "deb mirror+file:/etc/apt/mirrors/two.txt trixie main\n")
    monkeypatch.setattr(client, "_connectivity", lambda _: [
        {"name": "dns", "ok": True, "detail": "ok"},
        {"name": "https", "ok": True, "detail": "ok"},
    ])
    monkeypatch.setattr(client, "_catalog", lambda _: {
        "schema": 1, "repositories": [
            {"upstream": "https://deb.debian.org/debian/",
             "cache": "https://cache.example.org/debian/"},
        ],
    })
    before = {str(p): p.read_bytes() for p in host.rglob("*") if p.is_file()}
    assert client.run(["--json", "check"], root=host) == 0
    response = json.loads(capsys.readouterr().out)
    assert any(r["route"] == "mixed" for r in response["repositories"])
    fallback = next(x for x in response["checks"] if x["name"] == "fallback")
    assert fallback["ok"] is False
    assert fallback["required"] is False
    assert "NOT VERIFIED" in fallback["detail"]
    assert response["ok"] is True  # advisory evidence is not a fatal check
    assert {str(p): p.read_bytes() for p in host.rglob("*") if p.is_file()} == before


def test_check_fallback_is_not_applicable_with_direct_only_sources(
        monkeypatch, host, capsys):
    (host / "etc/yum.repos.d/cache.repo").write_text(
        "[cache]\nbaseurl=https://cache.example.org/linux/\nenabled=0\n")
    monkeypatch.setattr(client, "_connectivity", lambda _: [
        {"name": "dns", "ok": True, "detail": "ok"},
        {"name": "https", "ok": True, "detail": "ok"},
    ])
    monkeypatch.setattr(client, "_catalog", lambda _: {
        "schema": 1, "repositories": [],
    })
    before = {str(p): p.read_bytes() for p in host.rglob("*") if p.is_file()}
    assert client.run(["--json", "check"], root=host) == 0
    response = json.loads(capsys.readouterr().out)
    fallback = next(x for x in response["checks"] if x["name"] == "fallback")
    assert fallback["ok"] is True
    assert fallback["required"] is False
    assert "Not applicable" in fallback["detail"]
    assert {str(p): p.read_bytes() for p in host.rglob("*") if p.is_file()} == before



def test_disabled_apply_refuses_before_config_sources_platform_or_network(
        monkeypatch, tmp_path, capsys):
    """A refused root-bound action cannot cause even read-side host discovery.

    This regression is narrower than a production apply implementation.
    """
    def forbidden(*_args, **_kwargs):
        pytest.fail("Disabled --apply attempted I/O or pre-authorization")
    for name in (
        "_installed_server_config", "_server", "discover", "_distro",
        "_select_repositories", "_catalog", "_sync_plan", "_connectivity",
    ):
        monkeypatch.setattr(client, name, forbidden)
    assert client.run(["--json", "repos", "sync", "--apply"], root=tmp_path) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["schema_version"] == 1
    assert payload["ok"] is False
    assert payload["error"] == {
        "code": "OPERATION_FAILED",
        "message": "Applying changes is disabled until reviewed",
    }
    assert list(tmp_path.iterdir()) == []


def test_disabled_apply_never_probes_even_with_untrusted_server_argument(
        monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(client, "_installed_server_config", lambda *_:
                        pytest.fail("No installed configuration read permitted"))
    monkeypatch.setattr(client, "_server", lambda *_:
                        pytest.fail("No server or catalog processing permitted"))
    assert client.run([
        "repos", "sync", "--json", "--apply", "--server",
        "https://untrusted.invalid",
    ], root=tmp_path) == 2
    result = json.loads(capsys.readouterr().out)
    assert result["error"]["code"] == "OPERATION_FAILED"
    assert "untrusted.invalid" not in json.dumps(result)
